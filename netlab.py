#!/usr/bin/env python3
"""Routing lab built from Linux network namespaces. Standard library only.

It reads an addressing plan (the JSON file netplan.py accepts) and builds, for
each router, its own network namespace; it joins the routers with a veth pair
per point-to-point link and a bridge per shared LAN, assigns the planned
addresses, turns on forwarding in each namespace, writes a BIRD 2 configuration
per router (router id, device and kernel protocols, OSPF version 2 on the lab
interfaces with the planned costs, and BGP sessions when the plan asks for BGP)
and starts one BIRD process per namespace with its own control socket.

The tool runs on Windows and drives a WSL 2 Linux system through
"wsl -u root -e ...", and runs unchanged when started inside Linux as root.

Every name built from the plan is prefixed with "nl-<plan>-" so it cannot be
confused with anything else, and every value that reaches a command line is
checked against a strict pattern and passed as a separate argument; no command
string is ever assembled from input.

Commands:
  up PLAN.json              build the lab (refused if one of that name is up)
  down NAME                 stop the processes it started and remove only what
                            its own state file records
  status [NAME]             namespaces, links, OSPF neighbours and BGP sessions
  exec NAME NODE -- CMD...   run one read-only program in a node's namespace
                            (ping, traceroute, ip, birdc show, tcpdump -c N)
  ping NAME FROM TO          ping a node's loopback from another node
  traceroute NAME FROM TO    traceroute to a node's loopback
  trace NAME FROM TO         walk the path the kernel would use, hop by hop
  fail NAME A B / heal NAME A B   take the link between two nodes down or up
  firewall NAME NODE --rule "chain FORWARD proto tcp source S dest D port P action DROP"
  nat NAME NODE --out IFACE   add masquerading on an interface
  capture NAME NODE IFACE --count N --write FILE   store packets as a pcap file
  web NAME [--port 8080]      a local browser interface (127.0.0.1, token only)

Example plan (give it to "up" as a JSON file):
  {"name": "lab",
   "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
   "igp": "ospf", "bgp": "none",
   "nodes": ["r1", "r2", "r3", "r4"],
   "links": [["r1", "r2"], ["r2", "r3"], ["r3", "r4"], ["r4", "r1"]]}

Examples:
  python netlab.py up lab.json
  python netlab.py status lab
  python netlab.py trace lab r1 r3
  python netlab.py down lab

Exit status: 0 normally, 1 for a run-time error, 2 for a usage error.
"""
import argparse
import html
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import http.server

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import netplan  # same folder; only build_plan(doc) and the plan keys are used

IS_WINDOWS = os.name == "nt"
RE_NAME = re.compile(r"\A[A-Za-z][A-Za-z0-9_.-]{0,62}\Z")
RE_IFACE = re.compile(r"\A[A-Za-z][A-Za-z0-9_.-]{0,14}\Z")
RE_TOKEN = re.compile(r"\A[A-Za-z0-9_-]{16,128}\Z")
RE_SAFE_ARG = re.compile(r"\A[A-Za-z0-9._:%/@,=+-]+\Z")
RUN_BASES = ("/run/netlab", "/tmp/netlab")


class LabError(Exception):
    pass


def clean(text):
    """Printable ASCII only: names come from files and from the network."""
    return "".join(ch if 32 < ord(ch) < 127 else "." for ch in str(text))


def ip_only(addr):
    """The address without its prefix length."""
    return str(addr).split("/", 1)[0]


# --------------------------------------------------------------- the runners
# A runner takes an argument list and optional input bytes and returns
# (returncode, stdout bytes, stderr bytes). On Windows the command is handed
# to WSL as root; inside Linux it is run directly. Both are injectable so the
# tests can stand in a recorder.

def wsl_argv(argv):
    return (["wsl", "-u", "root", "-e"] + list(argv)) if IS_WINDOWS else list(argv)


def real_runner(argv, data=None, timeout=60):
    try:
        done = subprocess.run(wsl_argv(argv), input=data, capture_output=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise LabError("cannot run %r: %s" % (argv[0], exc.strerror or exc))
    except subprocess.TimeoutExpired:
        raise LabError("command timed out: %s" % " ".join(clean(a) for a in argv[:4]))
    return done.returncode, done.stdout or b"", done.stderr or b""


def real_astart(argv):
    """Start a program and do not wait for it; its real pid is read back from a
    pid file it writes."""
    subprocess.Popen(wsl_argv(argv), stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ------------------------------------------------------------------ the model

def left_out(plan):
    """What the plan asks for and the lab does not build, as short texts."""
    used = []
    for what, keys in (("nodes", ("static", "neighbor_policy", "redistribute", "default_originate", "vrfs", "dhcp_pools",
                                  "lldp", "l3vpn", "labeled_unicast", "sixpe", "evpn", "sr_mpls", "srv6")), ("links", ("vlan", "vrf", "vrrp", "dhcp_relay", "bfd", "lag", "ldp"))):
        for item in (plan[what].values() if isinstance(plan[what], dict) else plan[what]):
            for key in keys:
                value = item.get(key)
                if any(value.values()) if isinstance(value, dict) else value:
                    used.append(key)
    return sorted(set(used))


def lab_model(plan):
    """A serialisable description of the lab, derived from a netplan plan. Every
    address is a string here; ipaddress objects are not stored."""
    name = plan["name"]
    if not RE_NAME.match(name):
        raise LabError("plan name %r is not usable" % clean(name))
    if plan["igp"] not in ("ospf", "none"):
        raise LabError("the lab runs BIRD, which has no %s; set igp to ospf or none" % clean(plan["igp"]))
    ns_prefix = "nl-" + name + "-"
    model = {"name": name, "ns_prefix": ns_prefix, "base": RUN_BASES[0],
             "dir": RUN_BASES[0] + "/" + name, "igp": plan["igp"], "bgp": plan["bgp"],
             "order": list(plan["order"]), "nodes": {}, "links": [], "bridges": []}
    for nm in plan["order"]:
        node = plan["nodes"][nm]
        ifaces = []
        for iface in node["interfaces"]:
            ifaces.append({"index": iface["index"], "name": "eth%d" % iface["index"],
                           "addresses": [str(a) for a in iface["addresses"]],
                           "cost": iface["cost"], "lan": bool(iface["lan"]),
                           "link": iface["link"], "peers": list(iface["peers"])})
        model["nodes"][nm] = {"ns": ns_prefix + nm, "router_id": node["router_id"],
                              "as": node["as"], "loopback": [str(a) for a in node["loopback"]],
                              "interfaces": ifaces}
    model["left_out"] = left_out(plan)
    for link in plan["links"]:
        entry = {"index": link["index"], "lan": bool(link["lan"]), "cost": link["cost"],
                 "ends": [[m, i] for m, i in link["ends"]],
                 "nets": [str(n) for n in link["nets"]], "bridge": None}
        if link["lan"]:
            entry["bridge"] = ns_prefix + "br%d" % link["index"]
            model["bridges"].append(entry["bridge"])
        model["links"].append(entry)
    return model


def brport(model, link_index, pos):
    return "%sp%d_%d" % (model["ns_prefix"], link_index, pos)


def device_names(model):
    names = list(model["bridges"])
    for link in model["links"]:
        if link["lan"]:
            for pos in range(len(link["ends"])):
                names.append(brport(model, link["index"], pos))
    return names


def check_device_names(model):
    for n in device_names(model):
        if len(n) > 15:
            raise LabError("device name %r is longer than the 15 characters Linux allows; "
                           "use a shorter plan name" % n)


# ----------------------------------------------------- building the commands

def topology_commands(model):
    """The ordered ip and bridge commands that build the topology, as argument
    lists without the WSL prefix. Forwarding is turned on by writing to the
    namespaced /proc entry, so its step carries input bytes."""
    steps = []  # each is (argv, input bytes or None)
    for nm in model["order"]:
        node = model["nodes"][nm]
        ns = node["ns"]
        steps.append((["ip", "netns", "add", ns], None))
        steps.append((["ip", "-n", ns, "link", "set", "lo", "up"], None))
        for lo in node["loopback"]:
            steps.append((["ip", "-n", ns, "addr", "add", lo, "dev", "lo"], None))
        steps.append((["ip", "netns", "exec", ns, "tee", "/proc/sys/net/ipv4/ip_forward"], b"1"))
        if any(":" in lo for lo in node["loopback"]):
            steps.append((["ip", "netns", "exec", ns, "tee", "/proc/sys/net/ipv6/conf/all/forwarding"], b"1"))
    for link in model["links"]:
        ends = link["ends"]
        if not link["lan"]:
            (a, ia), (b, ib) = ends
            nsa, nsb = model["nodes"][a]["ns"], model["nodes"][b]["ns"]
            da, db = "eth%d" % ia, "eth%d" % ib
            steps.append((["ip", "link", "add", da, "netns", nsa, "type", "veth",
                           "peer", "name", db, "netns", nsb], None))
            for nm2, idx, dev in ((a, ia, da), (b, ib, db)):
                for addr in model["nodes"][nm2]["interfaces"][_iface_pos(model, nm2, idx)]["addresses"]:
                    steps.append((["ip", "-n", model["nodes"][nm2]["ns"], "addr", "add", addr, "dev", dev], None))
                steps.append((["ip", "-n", model["nodes"][nm2]["ns"], "link", "set", dev, "up"], None))
        else:
            br = link["bridge"]
            steps.append((["ip", "link", "add", "name", br, "type", "bridge"], None))
            steps.append((["ip", "link", "set", br, "up"], None))
            for pos, (nm2, idx) in enumerate(ends):
                ns2 = model["nodes"][nm2]["ns"]
                dev = "eth%d" % idx
                port = brport(model, link["index"], pos)
                steps.append((["ip", "link", "add", dev, "netns", ns2, "type", "veth",
                               "peer", "name", port], None))
                steps.append((["ip", "link", "set", port, "master", br], None))
                steps.append((["ip", "link", "set", port, "up"], None))
                for addr in model["nodes"][nm2]["interfaces"][_iface_pos(model, nm2, idx)]["addresses"]:
                    steps.append((["ip", "-n", ns2, "addr", "add", addr, "dev", dev], None))
                steps.append((["ip", "-n", ns2, "link", "set", dev, "up"], None))
    return steps


def _iface_pos(model, node_name, index):
    for pos, iface in enumerate(model["nodes"][node_name]["interfaces"]):
        if iface["index"] == index:
            return pos
    raise LabError("node %s has no interface %d" % (node_name, index))


def bird_config(model, node_name):
    node = model["nodes"][node_name]
    out = ["router id %s;" % node["router_id"],
           'log "%s/%s.log" all;' % (model["dir"], node_name),
           "protocol device {", "    scan time 5;", "}",
           "protocol kernel {", "    ipv4 {", "        export all;", "    };", "    persist;", "}"]
    if model["bgp"] != "none":      # BGP announces the loopbacks; the links stay with the interior protocol
        out += ["protocol direct {", "    ipv4;", '    interface "lo";', "}"]

    def symbol(name):
        """BIRD names hold letters, digits and underscores only; the position keeps them apart."""
        plain = re.sub(r"[^A-Za-z0-9_]", "_", name)
        return name if plain == name else "%s_%d" % (plain, model["order"].index(name) + 1)
    announce = "        export where source ~ [ RTS_DEVICE, RTS_BGP ];"
    if model["igp"] == "ospf":
        out += ["protocol ospf v2 ospf4 {", "    ipv4 {", "        import all;", "        export none;",
                "    };", "    area 0 {", '        interface "lo" {', "            stub;", "        };"]
        for iface in node["interfaces"]:
            out += ['        interface "%s" {' % iface["name"], "            cost %d;" % iface["cost"],
                    "            type %s;" % ("broadcast" if iface["lan"] else "pointopoint"),
                    "            hello 1;", "            dead 4;", "        };"]
        out += ["    };", "}"]
    if model["bgp"] == "ibgp":
        for other in model["order"]:
            if other == node_name:
                continue
            peer = model["nodes"][other]
            out += ["protocol bgp ibgp_%s {" % symbol(other),
                    "    local %s as %d;" % (ip_only(node["loopback"][0]), node["as"]),
                    "    neighbor %s as %d;" % (ip_only(peer["loopback"][0]), peer["as"]),
                    "    ipv4 {", "        import all;", announce,
                    "        next hop self;", "    };", "}"]
    elif model["bgp"] == "ebgp":
        for iface in node["interfaces"]:
            link = model["links"][iface["link"] - 1]
            for other, oidx in link["ends"]:
                if other == node_name:
                    continue
                far = model["nodes"][other]["interfaces"][_iface_pos(model, other, oidx)]
                out += ["protocol bgp ebgp_%s_%s {" % (iface["name"], symbol(other)),
                        "    local as %d;" % node["as"],
                        "    neighbor %s as %d;" % (ip_only(far["addresses"][0]), model["nodes"][other]["as"]),
                        "    ipv4 {", "        import all;", announce, "    };", "}"]
    return "\n".join(out) + "\n"


def fail_commands(model, a, b, up):
    """Set the links between two nodes down (up=False) or up (up=True), both ends.
    Several direct links go together; a shared LAN is taken only without one."""
    state = "up" if up else "down"
    cmds = []
    for link in _links_between(model, a, b):
        for nm, idx in link["ends"]:
            if nm in (a, b):
                cmds.append(["ip", "-n", model["nodes"][nm]["ns"], "link", "set", "eth%d" % idx, state])
    return cmds


def _links_between(model, a, b):
    for name in (a, b):
        if name not in model["nodes"]:
            raise LabError("no node called %r in this lab" % clean(name))
    shared = [link for link in model["links"] if a != b and {a, b} <= {m for m, _i in link["ends"]}]
    if not shared:
        raise LabError("there is no link between %s and %s" % (a, b))
    return [link for link in shared if not link["lan"]] or shared


def firewall_command(model, node_name, rule):
    """Translate the small rule grammar into an iptables command. Raises on a
    rule that does not fit the grammar."""
    if node_name not in model["nodes"]:
        raise LabError("no node called %r in this lab" % clean(node_name))
    tokens = rule.split()
    if len(tokens) % 2 != 0:
        raise LabError("a rule is a list of key value pairs")
    fields = {}
    allowed = ("chain", "proto", "source", "dest", "port", "action")
    for i in range(0, len(tokens), 2):
        key, value = tokens[i].lower(), tokens[i + 1]
        if key not in allowed:
            raise LabError("unknown rule word %r (allowed: %s)" % (clean(key), ", ".join(allowed)))
        if key in fields:
            raise LabError("rule word %r given twice" % key)
        fields[key] = value
    if "chain" not in fields or "action" not in fields:
        raise LabError("a rule needs at least a chain and an action")
    chain = fields["chain"].upper()
    if chain not in ("FORWARD", "INPUT"):
        raise LabError("chain must be FORWARD or INPUT")
    action = fields["action"].upper()
    if action not in ("ACCEPT", "DROP"):
        raise LabError("action must be ACCEPT or DROP")
    argv = ["iptables", "-A", chain]
    proto = None
    if "proto" in fields:
        proto = fields["proto"].lower()
        if proto not in ("tcp", "udp", "icmp"):
            raise LabError("proto must be tcp, udp or icmp")
        argv += ["-p", proto]
    for key, flag in (("source", "-s"), ("dest", "-d")):
        if key in fields:
            try:
                ipaddress.ip_network(fields[key], strict=False)
            except ValueError:
                raise LabError("%s %r is not an address or network" % (key, clean(fields[key])))
            argv += [flag, fields[key]]
    if "port" in fields:
        if proto not in ("tcp", "udp"):
            raise LabError("port needs proto tcp or udp")
        if not fields["port"].isdigit() or not 1 <= int(fields["port"]) <= 65535:
            raise LabError("port must be a number from 1 to 65535")
        argv += ["--dport", fields["port"]]
    argv += ["-j", action]
    return ["ip", "netns", "exec", model["nodes"][node_name]["ns"]] + argv


def nat_command(model, node_name, iface):
    if node_name not in model["nodes"]:
        raise LabError("no node called %r in this lab" % clean(node_name))
    names = [i["name"] for i in model["nodes"][node_name]["interfaces"]] + ["lo"]
    if iface not in names:
        raise LabError("%s has no interface %r (it has %s)" % (node_name, clean(iface), ", ".join(names)))
    ns = model["nodes"][node_name]["ns"]
    return ["ip", "netns", "exec", ns, "iptables", "-t", "nat", "-A", "POSTROUTING",
            "-o", iface, "-j", "MASQUERADE"]


def capture_command(model, node_name, iface, count):
    if node_name not in model["nodes"]:
        raise LabError("no node called %r in this lab" % clean(node_name))
    names = [i["name"] for i in model["nodes"][node_name]["interfaces"]] + ["lo"]
    if iface not in names:
        raise LabError("%s has no interface %r (it has %s)" % (node_name, clean(iface), ", ".join(names)))
    if not 1 <= count <= 100000:
        raise LabError("--count must be a number from 1 to 100000")
    ns = model["nodes"][node_name]["ns"]
    return ["ip", "netns", "exec", ns, "tcpdump", "-i", iface, "-c", str(count), "-w", "-", "-U"]


# -------------------------------------------------- the read-only exec allow-list

def validate_exec(model, node_name, command):
    """Return the argument list to run, or raise. Only a small set of read-only
    programs is allowed."""
    if node_name not in model["nodes"]:
        raise LabError("no node called %r in this lab" % clean(node_name))
    if not command:
        raise LabError("give a command after --")
    prog = command[0]
    rest = command[1:]
    for tok in command:
        if not isinstance(tok, str) or not tok or not RE_SAFE_ARG.match(tok):
            raise LabError("argument %r has characters that are not allowed" % clean(tok))
    ns = model["nodes"][node_name]["ns"]
    # Each program accepts only the forms listed here. Anything else is refused,
    # so an option that writes a file, reads one or starts another program can
    # never be reached by naming it.

    def number(text, low, high, what):
        if not text.isdigit() or not low <= int(text) <= high:
            raise LabError("%s must be a whole number from %d to %d" % (what, low, high))
        return text

    def address(text):
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            raise LabError("%r is not an IP address" % clean(text))

    def interface(text):
        if not re.match(r"\A(lo|eth[0-9]{1,3})\Z", text):
            raise LabError("%r is not an interface of a lab node (lo, eth1, eth2, ...)" % clean(text))
        return text

    if prog == "ping":
        args, opts = list(rest), {"-c": "3"}
        while len(args) >= 2 and args[0] in ("-c", "-W"):
            opts[args[0]] = number(args[1], 1, 20 if args[0] == "-c" else 10, "the value of " + args[0])
            args = args[2:]
        if len(args) != 1:
            raise LabError("ping takes: [-c COUNT] [-W SECONDS] ADDRESS")
        flat = [x for pair in sorted(opts.items()) for x in pair]
        return ["ip", "netns", "exec", ns, "ping"] + flat + [address(args[0])]
    if prog == "traceroute":
        args = [a for a in rest if a != "-n"]
        if len(args) != 1 or len(rest) - len(args) > 1:
            raise LabError("traceroute takes: [-n] ADDRESS")
        return ["ip", "netns", "exec", ns, "traceroute", "-n", address(args[0])]
    if prog == "ip":
        args, lead = list(rest), []
        while args and args[0] in ("-4", "-6", "-s", "-br", "-j"):
            lead.append(args.pop(0))
        if not args or args[0] not in ("route", "addr", "address", "link", "neigh", "neighbour"):
            raise LabError("ip is allowed only to show routes, addresses, links and neighbours")
        what, tail = args[0], args[1:]
        if what == "route" and len(tail) == 2 and tail[0] == "get":
            tail = ["get", address(tail[1])]
        elif tail in ([], ["show"], ["list"]):
            pass
        elif len(tail) == 3 and tail[0] in ("show", "list") and tail[1] == "dev":
            tail = [tail[0], "dev", interface(tail[2])]
        else:
            raise LabError("ip %s takes: show, show dev IFACE%s" % (what, ", or get ADDRESS" if what == "route" else ""))
        return ["ip", "netns", "exec", ns, "ip"] + lead + [what] + tail
    if prog == "birdc":
        if not rest or rest[0].lower() != "show" or any(not re.match(r"\A[A-Za-z0-9._:/]+\Z", t) for t in rest):
            raise LabError("birdc is allowed only with a show command made of plain words")
        sock = "%s/%s.ctl" % (model["dir"], node_name)
        return ["ip", "netns", "exec", ns, "birdc", "-s", sock] + rest
    if prog == "tcpdump":
        args, opts, flags = list(rest), {}, []
        while args and args[0].startswith("-"):
            if args[0] in ("-i", "-c") and len(args) >= 2:
                opts[args[0]] = interface(args[1]) if args[0] == "-i" else number(args[1], 1, 1000, "the packet count")
                args = args[2:]
            elif args[0] in ("-n", "-e", "-v") and args[0] not in flags:
                flags.append(args.pop(0))
            else:
                raise LabError("tcpdump takes: -i IFACE -c COUNT [-n] [-e] [-v] [filter words]; "
                               "to save packets use the capture command")
        if "-i" not in opts or "-c" not in opts:
            raise LabError("tcpdump here needs an interface and a packet count, for example -i eth1 -c 10")
        if any(not re.match(r"\A[a-z0-9.:]+\Z", w) for w in args) or len(args) > 12:
            raise LabError("the tcpdump filter may hold only plain lower-case words, numbers and addresses")
        return ["ip", "netns", "exec", ns, "tcpdump", "-i", opts["-i"], "-c", opts["-c"]] + flags + args
    raise LabError("%r is not one of the allowed programs (ping, traceroute, ip, birdc, tcpdump)" % clean(prog))


def _reject_flags(args, forbidden):
    for a in args:
        if a in forbidden:
            raise LabError("the option %r is not allowed here" % clean(a))


# ------------------------------------------------------- parsing BIRD output

def parse_ospf_neighbors(text):
    rows = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)", line)
        if m:
            rows.append({"router_id": m.group(1), "state": m.group(2).split("/")[0],
                         "interface": m.group(3), "address": m.group(4)})
    return rows


def parse_bgp(text):
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "BGP":
            rows.append({"name": parts[0], "state": parts[3],
                         "info": parts[5] if len(parts) > 5 else ""})
    return rows


def parse_route_get(text):
    dev = re.search(r"\bdev (\S+)", text)
    via = re.search(r"\bvia (\S+)", text)
    return (dev.group(1) if dev else None), (via.group(1) if via else None)


def parse_proto(text):
    """Who put the route there: of all matching routes the one with the longest prefix counts."""
    best = (-1, "?")
    for line in text.splitlines():
        if line.strip() and not line[0].isspace():
            words = line.split()
            dest = words[1] if words[0] in ("blackhole", "unreachable", "prohibit") and len(words) > 1 else words[0]
            size = 0 if dest == "default" else int(dest.split("/")[1]) if re.search(r"/\d+\Z", dest) else 128
            m = re.search(r"\bproto (\S+)", line)
            if size > best[0]:
                best = (size, m.group(1) if m else "?")
    return best[1]


def address_owner(model):
    owner = {}
    for nm, node in model["nodes"].items():
        for lo in node["loopback"]:
            owner[ip_only(lo)] = nm
        for iface in node["interfaces"]:
            for addr in iface["addresses"]:
                owner[ip_only(addr)] = nm
    return owner


# -------------------------------------------------------------- the lab object

class Lab(object):
    def __init__(self, model, runner=None, astart=None):
        self.model = model
        self.run = runner or real_runner
        self.astart = astart or real_astart

    # -- helpers
    def _must(self, argv, data=None, timeout=60, what=""):
        rc, out, err = self.run(argv, data, timeout)
        if rc != 0:
            raise LabError("%s failed: %s" % (what or " ".join(clean(a) for a in argv[:4]),
                                              clean((err or out).decode("utf-8", "replace").strip())[:200]))
        return out

    def _state_path(self):
        return self.model["dir"] + "/state.json"

    def write_state(self, extra):
        state = dict(self.model)
        state.update(extra)
        data = (json.dumps(state, sort_keys=True) + "\n").encode("utf-8")
        self._must(["mkdir", "-p", self.model["dir"]], what="mkdir")
        self._must(["tee", self._state_path()], data=data, what="write state")

    # -- up
    def up(self):
        model = self.model
        check_device_names(model)
        if self._is_up():
            raise LabError("a lab called %s is already up; take it down first" % model["name"])
        base = None
        for cand in RUN_BASES:
            rc, _o, _e = self.run(["mkdir", "-p", cand])
            if rc == 0:
                base = cand
                break
        if base is None:
            raise LabError("cannot create a state folder under %s" % " or ".join(RUN_BASES))
        model["base"] = base
        model["dir"] = base + "/" + model["name"]
        self._must(["mkdir", "-p", model["dir"]], what="mkdir")
        started = []
        try:
            for argv, data in topology_commands(model):
                self._must(argv, data=data, what="build step")
            for nm in model["order"]:
                conf = bird_config(model, nm).encode("utf-8")
                self._must(["tee", "%s/%s.conf" % (model["dir"], nm)], data=conf, what="write config")
            pids = {}
            for nm in model["order"]:
                ns = model["nodes"][nm]["ns"]
                conf = "%s/%s.conf" % (model["dir"], nm)
                sock = "%s/%s.ctl" % (model["dir"], nm)
                pidf = "%s/%s.pid" % (model["dir"], nm)
                self.run(["rm", "-f", pidf])    # one left by a broken start would name another process
                self.astart(["ip", "netns", "exec", ns, "bird", "-c", conf, "-s", sock, "-P", pidf])
                started.append(nm)
                pids[nm] = self._wait_pid(pidf)
            self.write_state({"bird_pids": pids, "firewall": [], "nat": []})
        except Exception:
            self._teardown_model(best_effort=True)
            raise
        return pids

    def _wait_pid(self, pidf, deadline=10.0):
        stop = time.time() + deadline
        while time.time() < stop:
            rc, out, _e = self.run(["cat", pidf])
            text = out.decode("ascii", "replace").strip()
            if rc == 0 and text.isdigit():
                return int(text)
            time.sleep(0.2)
        raise LabError("a BIRD process did not report its pid in time")

    def _is_up(self):
        rc, out, _e = self.run(["cat", self._state_path()])
        if rc == 0 and out.strip():
            return True
        rc, out, _e = self.run(["ip", "netns", "list"])
        for line in out.decode("utf-8", "replace").splitlines():
            if line.split()[:1] and line.split()[0] in {n["ns"] for n in self.model["nodes"].values()}:
                return True
        return False

    # -- down
    def _teardown_model(self, best_effort=False):
        """Remove the lab using the model names only, checking the prefix."""
        model = self.model
        # kill any BIRD we may have started, by reading the pid files
        for nm in model["order"]:
            rc, out, _e = self.run(["cat", "%s/%s.pid" % (model["dir"], nm)])
            text = out.decode("ascii", "replace").strip()
            if rc == 0 and text.isdigit():
                self._kill_own_bird(text, model["dir"])
        self._remove_prefixed(model["ns_prefix"], [n["ns"] for n in model["nodes"].values()],
                              model["bridges"], best_effort)

    def _kill_own_bird(self, pid, directory):
        """Stop a process by its recorded ID, but only while that ID still
        belongs to a BIRD started for this lab: its command line must name
        bird and the lab's own folder. A recorded ID that now belongs to
        something else (the system reused it) is left alone."""
        rc, out, _e = self.run(["cat", "/proc/%s/cmdline" % pid])
        words = out.replace(bytes([0]), b" ")
        if rc == 0 and b"bird" in words and (directory + "/").encode("ascii", "replace") in words:
            self.run(["kill", pid])
            return True
        return False

    def down(self, state):
        prefix = state["ns_prefix"]
        for nm, pid in sorted(state.get("bird_pids", {}).items()):
            if not isinstance(pid, int):
                continue
            self._kill_own_bird(str(pid), state["dir"])
        namespaces = [state["nodes"][nm]["ns"] for nm in state["order"]]
        self._remove_prefixed(prefix, namespaces, state.get("bridges", []), best_effort=False)
        d = state["dir"]
        if not (d.startswith(RUN_BASES[0] + "/") or d.startswith(RUN_BASES[1] + "/")) \
                or d.rsplit("/", 1)[-1] != state["name"]:
            raise LabError("refusing to remove a state folder outside the lab area: %r" % clean(d))
        self.run(["rm", "-rf", d])

    def _remove_prefixed(self, prefix, namespaces, bridges, best_effort):
        rc, out, _e = self.run(["ip", "netns", "list"])
        present = set()
        for line in out.decode("utf-8", "replace").splitlines():
            tok = line.strip().split()
            if tok:
                present.add(tok[0])
        for ns in namespaces:
            if not ns.startswith(prefix):
                raise LabError("refusing to remove %r: it does not carry the lab prefix %r" % (clean(ns), prefix))
            if ns in present:
                rc, _o, err = self.run(["ip", "netns", "del", ns])
                if rc != 0 and not best_effort:
                    raise LabError("cannot remove namespace %s: %s" % (ns, clean(err.decode('utf-8', 'replace'))))
        for br in bridges:
            if not br.startswith(prefix):
                raise LabError("refusing to remove %r: it does not carry the lab prefix %r" % (clean(br), prefix))
            self.run(["ip", "link", "del", br])  # gone already is fine

    # -- status
    def status(self):
        model = self.model
        rc, out, _e = self.run(["ip", "netns", "list"])
        namespaces = sorted(t.strip().split()[0] for t in out.decode("utf-8", "replace").splitlines()
                            if t.strip() and t.split()[0] in {n["ns"] for n in model["nodes"].values()})
        report = {"name": model["name"], "namespaces": namespaces,
                  "links": [], "routers": {}}
        for link in model["links"]:
            report["links"].append({"index": link["index"], "lan": link["lan"],
                                    "nodes": [m for m, _i in link["ends"]], "cost": link["cost"]})
        for nm in model["order"]:
            ns = model["nodes"][nm]["ns"]
            sock = "%s/%s.ctl" % (model["dir"], nm)
            neigh, bgp = [], []
            rc, out, _e = self.run(["ip", "netns", "exec", ns, "birdc", "-s", sock, "show", "ospf", "neighbors"])
            if rc == 0:
                neigh = parse_ospf_neighbors(out.decode("utf-8", "replace"))
            rc, out, _e = self.run(["ip", "netns", "exec", ns, "birdc", "-s", sock, "show", "protocols"])
            if rc == 0:
                bgp = [r for r in parse_bgp(out.decode("utf-8", "replace"))]
            report["routers"][nm] = {"ospf_neighbors": neigh, "bgp": bgp}
        return report

    # -- ping / traceroute
    def ping_cmd(self, frm, to, count=3):
        self._need(frm)
        self._need(to)
        src = ip_only(self.model["nodes"][frm]["loopback"][0])
        dst = ip_only(self.model["nodes"][to]["loopback"][0])
        return ["ip", "netns", "exec", self.model["nodes"][frm]["ns"],
                "ping", "-c", str(count), "-W", "2", "-I", src, dst]

    def traceroute_cmd(self, frm, to):
        self._need(frm)
        self._need(to)
        src = ip_only(self.model["nodes"][frm]["loopback"][0])
        dst = ip_only(self.model["nodes"][to]["loopback"][0])
        return ["ip", "netns", "exec", self.model["nodes"][frm]["ns"],
                "traceroute", "-n", "-w", "1", "-q", "1", "-s", src, dst]

    def _need(self, nm):
        if nm not in self.model["nodes"]:
            raise LabError("no node called %r in this lab" % clean(nm))

    # -- trace walk
    def trace(self, frm, to):
        self._need(frm)
        self._need(to)
        owner = address_owner(self.model)
        dst = ip_only(self.model["nodes"][to]["loopback"][0])
        hops = []
        cur = frm
        seen = []
        while True:
            if cur == to:
                hops.append({"node": cur, "reached": True})
                return {"nodes": seen + [cur], "hops": hops, "ok": True}
            if cur in seen:
                hops.append({"node": cur, "note": "loop"})
                return {"nodes": seen + [cur], "hops": hops, "ok": False, "reason": "loop"}
            seen.append(cur)
            ns = self.model["nodes"][cur]["ns"]
            rc, out, _e = self.run(["ip", "netns", "exec", ns, "ip", "-o", "route", "get", dst])
            if rc != 0 or not out.strip():
                hops.append({"node": cur, "note": "no route"})
                return {"nodes": seen, "hops": hops, "ok": False, "reason": "no route"}
            dev, via = parse_route_get(out.decode("utf-8", "replace"))
            rc, pout, _e = self.run(["ip", "netns", "exec", ns, "ip", "route", "show", "to", "match", dst])
            proto = parse_proto(pout.decode("utf-8", "replace")) if rc == 0 else "?"
            nh = via or dst
            hops.append({"node": cur, "interface": dev, "next_hop": nh,
                         "connected": via is None, "proto": proto})
            nxt = owner.get(nh)
            if nxt is None:
                hops.append({"node": cur, "note": "next hop %s is not a lab address" % nh})
                return {"nodes": seen, "hops": hops, "ok": False, "reason": "dead end"}
            if nxt == cur:
                hops.append({"node": cur, "note": "next hop is itself"})
                return {"nodes": seen, "hops": hops, "ok": False, "reason": "dead end"}
            cur = nxt


# -------------------------------------------------------------- the web page

def topology_svg(model):
    ids = list(model["order"])
    n = len(ids)
    width, height = 640, 420
    import math
    pos = {}
    for i, nm in enumerate(ids):
        angle = 2 * math.pi * i / max(1, n) - math.pi / 2
        pos[nm] = (width / 2 + 0.36 * width * math.cos(angle),
                   height / 2 + 0.34 * height * math.sin(angle))
    out = ['<svg viewBox="0 0 %d %d" width="100%%" role="img" aria-label="topology" '
           'xmlns="http://www.w3.org/2000/svg" style="max-width:100%%;height:auto">' % (width, height),
           '<rect width="100%" height="100%" fill="#f6f8fb"/>']
    drawn = set()
    for link in model["links"]:
        members = [m for m, _i in link["ends"]]
        for a in members:
            for b in members:
                if a < b and (a, b) not in drawn and a in pos and b in pos:
                    drawn.add((a, b))
                    (x1, y1), (x2, y2) = pos[a], pos[b]
                    out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#8a97a8" stroke-width="2"/>'
                               % (x1, y1, x2, y2))
                    out.append('<text x="%.1f" y="%.1f" font-size="11" fill="#5a6676" text-anchor="middle">%s</text>'
                               % ((x1 + x2) / 2, (y1 + y2) / 2 - 3, html.escape(str(link["cost"]))))
    for nm in ids:
        x, y = pos[nm]
        out.append('<circle cx="%.1f" cy="%.1f" r="18" fill="#e3f2fd" stroke="#1565c0" stroke-width="2"/>' % (x, y))
        out.append('<text x="%.1f" y="%.1f" font-size="12" fill="#13263b" text-anchor="middle">%s</text>'
                   % (x, y + 4, html.escape(nm)))
    out.append("</svg>")
    return "\n".join(out)


WEB_ERROR_SCRIPT = (
    "<script>\n"
    "window.addEventListener('error', function (e) { showBanner('error: ' + (e.message || e.type)); });\n"
    "window.addEventListener('unhandledrejection', function (e) { showBanner('error: ' + (e.reason && e.reason.message || e.reason || 'rejected')); });\n"
    "function showBanner(msg) {\n"
    "  var b = document.getElementById('err'); if (!b) { b = document.createElement('div'); b.id = 'err';\n"
    "  b.style.cssText = 'position:fixed;left:0;right:0;top:0;background:#c62828;color:#fff;padding:8px;font-family:sans-serif;z-index:9999'; document.body.appendChild(b); }\n"
    "  b.textContent = String(msg);\n"
    "}\n"
    "</script>\n")


def web_page(model, token):
    nodes = model["order"]
    options = "".join('<option value="%s">%s</option>' % (html.escape(n), html.escape(n)) for n in nodes)
    link_opts = "".join(
        '<option value="%s">%s</option>' % (html.escape("%s,%s" % (link["ends"][0][0], link["ends"][1][0])),
                                            html.escape("%s - %s" % (link["ends"][0][0], link["ends"][1][0])))
        for link in model["links"] if not link["lan"])
    esc_token = html.escape(token)
    forms = []

    def form(action, label, fields):
        rows = ['<input type="hidden" name="token" value="%s">' % esc_token,
                '<input type="hidden" name="action" value="%s">' % action]
        for fname, flabel, opts in fields:
            rows.append('<label>%s <select name="%s">%s</select></label>' % (html.escape(flabel), fname, opts))
        rows.append('<button type="submit">%s</button>' % html.escape(label))
        return ('<form method="get" action="do" class="card"><h3>%s</h3>%s</form>'
                % (html.escape(label), "".join(rows)))

    forms.append(form("status", "Status", []))
    forms.append(form("ping", "Ping", [("from", "from", options), ("to", "to", options)]))
    forms.append(form("traceroute", "Traceroute", [("from", "from", options), ("to", "to", options)]))
    forms.append(form("trace", "Trace path", [("from", "from", options), ("to", "to", options)]))
    forms.append(form("fail", "Fail link", [("link", "link", link_opts)]))
    forms.append(form("heal", "Heal link", [("link", "link", link_opts)]))
    body = ("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>netlab %s</title>" % html.escape(model["name"]))
    body += ("<style>body{font-family:system-ui,Arial,sans-serif;margin:0;background:#eef2f7;color:#13263b}"
             "header{background:#13263b;color:#fff;padding:12px 16px}main{padding:16px;max-width:900px;margin:auto}"
             ".card{background:#fff;border:1px solid #d4dbe6;border-radius:8px;padding:12px;margin:10px 0}"
             "label{display:block;margin:6px 0}select{min-width:8em}button{margin-top:8px;padding:6px 14px}"
             ".grid{display:flex;flex-wrap:wrap;gap:10px}.grid .card{flex:1 1 240px}"
             "svg{background:#f6f8fb;border-radius:8px}</style></head><body>")
    body += WEB_ERROR_SCRIPT
    body += '<header><strong>netlab</strong> lab %s</header><main>' % html.escape(model["name"])
    body += '<div class="card">%s</div>' % topology_svg(model)
    body += '<div class="grid">%s</div>' % "".join(forms)
    body += "</main></body></html>"
    return body


class WebHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # silent-ok: the local server does not print a request log

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        from urllib.parse import urlparse, parse_qs
        parts = urlparse(self.path)
        query = parse_qs(parts.query)
        token = (query.get("token") or [""])[0]
        if not RE_TOKEN.match(token) or not secrets.compare_digest(token, self.server.token):
            self._send(403, "<h1>403</h1><p>a valid token is required</p>")
            return
        model = self.server.lab.model
        if parts.path in ("/", "/index.html"):
            self._send(200, web_page(model, self.server.token))
            return
        if parts.path == "/do":
            self._handle_action(model, query)
            return
        self._send(404, "<h1>404</h1>")

    def _handle_action(self, model, query):
        action = (query.get("action") or [""])[0]
        nodes = set(model["order"])

        def need_node(key):
            value = (query.get(key) or [""])[0]
            if value not in nodes:
                raise LabError("%s %r is not a node in this lab" % (key, clean(value)))
            return value

        def need_link():
            value = (query.get("link") or [""])[0]
            pair = value.split(",")
            if len(pair) != 2 or pair[0] not in nodes or pair[1] not in nodes:
                raise LabError("link %r is not a link in this lab" % clean(value))
            _links_between(model, pair[0], pair[1])
            return pair[0], pair[1]

        lab = self.server.lab
        try:
            if action == "status":
                result = json.dumps(lab.status(), indent=2, sort_keys=True)
            elif action in ("ping", "traceroute"):
                frm, to = need_node("from"), need_node("to")
                argv = lab.ping_cmd(frm, to) if action == "ping" else lab.traceroute_cmd(frm, to)
                rc, out, err = lab.run(argv, None, 30)
                result = (out or err).decode("utf-8", "replace")
            elif action == "trace":
                frm, to = need_node("from"), need_node("to")
                result = json.dumps(lab.trace(frm, to), indent=2)
            elif action in ("fail", "heal"):
                a, b = need_link()
                for argv in fail_commands(model, a, b, up=(action == "heal")):
                    lab.run(argv, None, 15)
                result = "%s %s %s done" % (action, a, b)
            else:
                self._send(400, "<h1>400</h1><p>unknown action</p>")
                return
        except LabError as exc:
            self._send(400, "<h1>400</h1><pre>%s</pre>" % html.escape(str(exc)))
            return
        token = html.escape(self.server.token)
        self._send(200, "<!doctype html><meta charset='utf-8'>"
                        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                        + WEB_ERROR_SCRIPT +
                        "<body style='font-family:system-ui,Arial,sans-serif;padding:16px'>"
                        "<p><a href='?token=%s'>back</a></p><pre style='white-space:pre-wrap'>%s</pre></body>"
                        % (token, html.escape(result)))


def make_web_server(lab, token, port):
    httpd = http.server.HTTPServer(("127.0.0.1", port), WebHandler)
    httpd.lab = lab
    httpd.token = token
    return httpd


# ---------------------------------------------------------------- loading state

def load_state(runner, name):
    if not RE_NAME.match(name):
        raise LabError("lab name %r is not usable" % clean(name))
    for base in RUN_BASES:
        rc, out, _e = runner(["cat", base + "/" + name + "/state.json"])
        if rc == 0 and out.strip():
            try:
                return json.loads(out.decode("utf-8", "replace"))
            except ValueError:
                raise LabError("the state file of lab %s is not valid JSON" % name)
    raise LabError("no lab called %s is up (no state file found)" % name)


def read_plan(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise LabError("cannot read %s: %s" % (path, exc.strerror or exc))
    except ValueError as exc:
        raise LabError("%s is not valid JSON: %s" % (path, exc))
    try:
        plan = netplan.build_plan(doc)
    except netplan.PlanError as exc:
        raise LabError("the plan is not usable: %s" % exc)
    return lab_model(plan)


# ---------------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(prog="netlab.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("up").add_argument("plan")
    sub.add_parser("down").add_argument("name")
    st = sub.add_parser("status")
    st.add_argument("name", nargs="?")
    ex = sub.add_parser("exec")
    ex.add_argument("name")
    ex.add_argument("node")
    ex.add_argument("command", nargs=argparse.REMAINDER)
    for verb in ("ping", "traceroute", "trace"):
        q = sub.add_parser(verb)
        q.add_argument("name")
        q.add_argument("frm")
        q.add_argument("to")
    for verb in ("fail", "heal"):
        q = sub.add_parser(verb)
        q.add_argument("name")
        q.add_argument("a")
        q.add_argument("b")
    fw = sub.add_parser("firewall")
    fw.add_argument("name")
    fw.add_argument("node")
    fw.add_argument("--rule", required=True)
    nt = sub.add_parser("nat")
    nt.add_argument("name")
    nt.add_argument("node")
    nt.add_argument("--out", required=True, dest="out")
    cap = sub.add_parser("capture")
    cap.add_argument("name")
    cap.add_argument("node")
    cap.add_argument("iface")
    cap.add_argument("--count", type=int, required=True)
    cap.add_argument("--write", required=True, dest="write")
    wb = sub.add_parser("web")
    wb.add_argument("name")
    wb.add_argument("--port", type=int, default=8080)
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.cmd:
        parser.error("give a command (up, down, status, exec, ping, traceroute, trace, "
                     "fail, heal, firewall, nat, capture, web)")
    try:
        return run(args)
    except LabError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run(args):
    if args.cmd == "up":
        model = read_plan(args.plan)
        lab = Lab(model)
        if model["left_out"]:
            print("note: in the plan, but not built here: %s" % ", ".join(model["left_out"]), file=sys.stderr)
        pids = lab.up()
        print("lab %s is up: %d routers, state in %s" % (model["name"], len(pids), model["dir"]))
        return 0
    if args.cmd == "down":
        state = load_state(real_runner, args.name)
        Lab(state).down(state)
        print("lab %s is down" % args.name)
        return 0
    if args.cmd == "status":
        if args.name:
            states = [load_state(real_runner, args.name)]
        else:
            states = _list_up()
            if not states:
                print("no lab is up")
                return 0
        for state in states:
            report = Lab(state).status()
            _print_status(report)
        return 0
    state = load_state(real_runner, args.name)
    lab = Lab(state)
    if args.cmd == "exec":
        command = list(args.command)
        if command and command[0] == "--":
            command = command[1:]
        argv = validate_exec(state, args.node, command)
        rc, out, err = lab.run(argv, None, 120)
        sys.stdout.write((out or b"").decode("utf-8", "replace"))
        sys.stderr.write((err or b"").decode("utf-8", "replace"))
        return rc
    if args.cmd in ("ping", "traceroute"):
        argv = lab.ping_cmd(args.frm, args.to) if args.cmd == "ping" else lab.traceroute_cmd(args.frm, args.to)
        rc, out, err = lab.run(argv, None, 60)
        sys.stdout.write((out or b"").decode("utf-8", "replace"))
        sys.stderr.write((err or b"").decode("utf-8", "replace"))
        return rc
    if args.cmd == "trace":
        result = lab.trace(args.frm, args.to)
        for hop in result["hops"]:
            if hop.get("reached"):
                print("reached %s (%s)" % (hop["node"], ip_only(state["nodes"][hop["node"]]["loopback"][0])))
            elif "note" in hop:
                print("%s: %s" % (hop["node"], hop["note"]))
            else:
                print("%s  dev %s  %s  proto %s" % (hop["node"], hop.get("interface"),
                      ("connected" if hop.get("connected") else "via %s" % hop.get("next_hop")), hop.get("proto")))
        return 0 if result["ok"] else 1
    if args.cmd in ("fail", "heal"):
        for argv in fail_commands(state, args.a, args.b, up=(args.cmd == "heal")):
            lab._must(argv, what="link change")
        print("%s %s %s %s" % (args.cmd, args.name, args.a, args.b))
        return 0
    if args.cmd == "firewall":
        argv = firewall_command(state, args.node, args.rule)
        lab._must(argv, what="firewall rule")
        state.setdefault("firewall", []).append({"node": args.node, "rule": args.rule})
        Lab(state).write_state({})
        print("rule added on %s" % args.node)
        return 0
    if args.cmd == "nat":
        argv = nat_command(state, args.node, args.out)
        lab._must(argv, what="nat rule")
        state.setdefault("nat", []).append({"node": args.node, "out": args.out})
        Lab(state).write_state({})
        print("masquerading added on %s %s" % (args.node, args.out))
        return 0
    if args.cmd == "capture":
        if os.path.lexists(args.write):
            raise LabError("%s already exists; choose a new name" % args.write)
        argv = capture_command(state, args.node, args.iface, args.count)
        rc, out, err = lab.run(argv, None, 120)
        if rc != 0 and not out:
            raise LabError("capture failed: %s" % clean((err or b"").decode("utf-8", "replace")))
        try:
            with open(args.write, "xb") as fh:
                fh.write(out)
        except FileExistsError:
            raise LabError("%s already exists; choose a new name" % args.write)
        print("%d bytes of capture written to %s" % (len(out), args.write))
        return 0
    if args.cmd == "web":
        if not 1 <= args.port <= 65535:
            raise LabError("--port must be a number from 1 to 65535")
        token = secrets.token_urlsafe(24)
        httpd = make_web_server(lab, token, args.port)
        url = "http://127.0.0.1:%d/?token=%s" % (httpd.server_address[1], token)
        print("open %s" % url)
        print("the token is required on every request; stop with Ctrl+C")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass  # silent-ok: Ctrl+C is how the server is meant to stop
        finally:
            httpd.server_close()
        return 0
    raise LabError("unknown command")


def _list_up():
    out = []
    for base in RUN_BASES:
        rc, data, _e = real_runner(["ls", base])
        if rc != 0:
            continue
        for name in data.decode("utf-8", "replace").split():
            if RE_NAME.match(name):
                try:
                    out.append(load_state(real_runner, name))
                except LabError as exc:
                    print("note: folder %r under %s is not a readable lab: %s" % (name, base, exc),
                          file=sys.stderr)
    return out


def _print_status(report):
    print("lab %s" % report["name"])
    print("  namespaces: %s" % (", ".join(report["namespaces"]) or "none"))
    for link in report["links"]:
        print("  link %d: %s%s cost %d" % (link["index"], " - ".join(link["nodes"]),
              " (LAN)" if link["lan"] else "", link["cost"]))
    for nm in sorted(report["routers"]):
        r = report["routers"][nm]
        full = sum(1 for x in r["ospf_neighbors"] if x["state"] == "Full")
        print("  %s: %d/%d OSPF neighbours Full" % (nm, full, len(r["ospf_neighbors"])))
        for x in r["ospf_neighbors"]:
            print("      ospf %s %s on %s" % (x["router_id"], x["state"], x["interface"]))
        for b in r["bgp"]:
            print("      bgp  %s %s %s" % (b["name"], b["state"], b["info"]))


# ----------------------------------------------------------------- selftest

EX_PLAN = {"name": "ex", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
           "igp": "ospf", "bgp": "none", "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}

SQ_PLAN = {"name": "sq", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
           "igp": "ospf", "bgp": "none", "nodes": ["r1", "r2", "r3", "r4"],
           "links": [["r1", "r2"], ["r2", "r3"], ["r1", "r4"], {"nodes": ["r4", "r3"], "cost": 50}]}


class FakeWSL(object):
    """A stand-in runner with a tiny file store and canned answers, so the
    behaviour can be checked without a real Linux system."""

    def __init__(self):
        self.vfs = {}
        self.calls = []
        self.namespaces = set()
        self.killed = []
        self.responses = {}

    def __call__(self, argv, data=None, timeout=60):
        a = list(argv)
        self.calls.append((a, data))
        if a[:2] == ["mkdir", "-p"]:
            return 0, b"", b""
        if a[0] == "tee":
            self.vfs[a[1]] = data or b""
            return 0, b"", b""
        if a[0] == "cat":
            return (0, self.vfs[a[1]], b"") if a[1] in self.vfs else (1, b"", b"no such file")
        if a[0] == "rm":
            return 0, b"", b""
        if a[0] == "ls":
            return 1, b"", b""
        if a[0] == "kill":
            self.killed.append(a[-1])
            return 0, b"", b""
        if a[:3] == ["ip", "netns", "list"]:
            return 0, ("\n".join(sorted(self.namespaces)) + "\n").encode(), b""
        if a[:3] == ["ip", "netns", "add"]:
            self.namespaces.add(a[3])
            return 0, b"", b""
        if a[:3] == ["ip", "netns", "del"]:
            self.namespaces.discard(a[3])
            return 0, b"", b""
        if a[:3] == ["ip", "link", "del"]:
            return 0, b"", b""
        key = tuple(a)
        if key in self.responses:
            rc, out = self.responses[key]
            return rc, out, b""
        return 0, b"", b""


def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    ex = lab_model(netplan.build_plan(EX_PLAN))

    # -- topology commands, exact
    steps = topology_commands(ex)
    argvs = [s[0] for s in steps]
    expected = [
        ["ip", "netns", "add", "nl-ex-r1"],
        ["ip", "-n", "nl-ex-r1", "link", "set", "lo", "up"],
        ["ip", "-n", "nl-ex-r1", "addr", "add", "10.0.0.1/32", "dev", "lo"],
        ["ip", "netns", "exec", "nl-ex-r1", "tee", "/proc/sys/net/ipv4/ip_forward"],
        ["ip", "netns", "add", "nl-ex-r2"],
        ["ip", "-n", "nl-ex-r2", "link", "set", "lo", "up"],
        ["ip", "-n", "nl-ex-r2", "addr", "add", "10.0.0.2/32", "dev", "lo"],
        ["ip", "netns", "exec", "nl-ex-r2", "tee", "/proc/sys/net/ipv4/ip_forward"],
        ["ip", "link", "add", "eth1", "netns", "nl-ex-r1", "type", "veth", "peer", "name", "eth1", "netns", "nl-ex-r2"],
        ["ip", "-n", "nl-ex-r1", "addr", "add", "10.1.0.0/31", "dev", "eth1"],
        ["ip", "-n", "nl-ex-r1", "link", "set", "eth1", "up"],
        ["ip", "-n", "nl-ex-r2", "addr", "add", "10.1.0.1/31", "dev", "eth1"],
        ["ip", "-n", "nl-ex-r2", "link", "set", "eth1", "up"]]
    check("topology commands", argvs == expected, repr(argvs))
    check("forwarding carries the value 1",
          [d for s, d in steps if s[-1] == "/proc/sys/net/ipv4/ip_forward"] == [b"1", b"1"])

    # -- BIRD configuration, exact for a router with no BGP
    want_r1 = (
        "router id 10.0.0.1;\n"
        'log "/run/netlab/ex/r1.log" all;\n'
        "protocol device {\n    scan time 5;\n}\n"
        "protocol kernel {\n    ipv4 {\n        export all;\n    };\n    persist;\n}\n"
        "protocol ospf v2 ospf4 {\n    ipv4 {\n        import all;\n        export none;\n    };\n"
        "    area 0 {\n        interface \"lo\" {\n            stub;\n        };\n"
        "        interface \"eth1\" {\n            cost 10;\n            type pointopoint;\n"
        "            hello 1;\n            dead 4;\n        };\n    };\n}\n")
    got_r1 = bird_config(ex, "r1")
    check("bird config r1", got_r1 == want_r1, repr(got_r1))
    check("bird config r2 uses its own router id and address",
          'router id 10.0.0.2;\n' in bird_config(ex, "r2")
          and 'log "/run/netlab/ex/r2.log" all;' in bird_config(ex, "r2"))

    # -- BGP configuration text
    ibgp = lab_model(netplan.build_plan(dict(EX_PLAN, bgp="ibgp", igp="ospf", **{"as": 65000})))
    cfg = bird_config(ibgp, "r1")
    check("ibgp config", "protocol bgp ibgp_r2 {" in cfg and "local 10.0.0.1 as 65000;" in cfg
          and "neighbor 10.0.0.2 as 65000;" in cfg and "next hop self;" in cfg, cfg)
    ebgp_plan = {"name": "ex", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
                 "igp": "ospf", "bgp": "ebgp",
                 "nodes": [{"name": "r1", "as": 65001}, {"name": "r2", "as": 65002}], "links": [["r1", "r2"]]}
    ecfg = bird_config(lab_model(netplan.build_plan(ebgp_plan)), "r1")
    check("ebgp config", "protocol bgp ebgp_eth1_r2 {" in ecfg and "local as 65001;" in ecfg
          and "neighbor 10.1.0.1 as 65002;" in ecfg, ecfg)

    # the loopbacks reach BGP without an interior protocol, and every name is one BIRD accepts
    odd = {"name": "ex", "pools": ebgp_plan["pools"], "igp": "none", "bgp": "ebgp", "links": [["r-1", "r_1"], ["r-1", "r_1"], ["r_1", "r3"]],
           "nodes": [{"name": "r-1", "as": 65001}, {"name": "r_1", "as": 65002}, {"name": "r3", "as": 65003}]}
    oplan = netplan.build_plan(odd)
    omodel = lab_model(oplan)
    ocfg = [bird_config(omodel, n) for n in omodel["order"]]
    names = re.findall(r"(?m)^protocol bgp (\S+) \{", ocfg[1])
    check("names in the bird configuration", names == ["ebgp_eth1_r_1_1", "ebgp_eth2_r_1_1", "ebgp_eth3_r3"], repr(names))
    check("loopbacks are announced", all("protocol direct {\n    ipv4;\n    interface \"lo\";\n}" in c and "RTS_DEVICE" in c for c in ocfg), ocfg[0])
    check("two links between two nodes fail together", len(fail_commands(omodel, "r-1", "r_1", up=False)) == 4
          and len(fail_commands(omodel, "r_1", "r3", up=False)) == 2)
    check("a plan with is-is is refused", _raises(lambda: lab_model(netplan.build_plan(dict(EX_PLAN, igp="isis")))))
    check("nothing is left out of a plain plan", omodel["left_out"] == [] == ex["left_out"], repr(omodel["left_out"]))
    extra = netplan.build_plan(dict(EX_PLAN, nodes=[{"name": "r1", "static": [{"prefix": "192.0.2.0/24", "via": "10.1.0.1"}]}, "r2"],
                                    links=[{"nodes": ["r1", "r2"], "vlan": 7, "bfd": True}]))
    check("what the lab does not build is named", lab_model(extra)["left_out"] == ["bfd", "static", "vlan"], repr(lab_model(extra)["left_out"]))

    # -- the read-only exec allow-list
    check("exec ping", validate_exec(ex, "r1", ["ping", "-c", "2", "10.0.0.2"])
          == ["ip", "netns", "exec", "nl-ex-r1", "ping", "-c", "2", "10.0.0.2"])
    check("exec birdc show adds the socket", validate_exec(ex, "r1", ["birdc", "show", "ospf", "neighbors"])
          == ["ip", "netns", "exec", "nl-ex-r1", "birdc", "-s", "/run/netlab/ex/r1.ctl", "show", "ospf", "neighbors"])
    check("exec tcpdump with a count", validate_exec(ex, "r1", ["tcpdump", "-i", "eth1", "-c", "5"])
          == ["ip", "netns", "exec", "nl-ex-r1", "tcpdump", "-i", "eth1", "-c", "5"])
    check("exec ip show", validate_exec(ex, "r1", ["ip", "route", "show"])
          == ["ip", "netns", "exec", "nl-ex-r1", "ip", "route", "show"])

    def refused(label, node, cmd):
        try:
            validate_exec(ex, node, cmd)
            check("exec refuses " + label, False, "was allowed")
        except LabError:
            check("exec refuses " + label, True)

    refused("an unknown program", "r1", ["rm", "-rf", "/"])
    refused("birdc configure", "r1", ["birdc", "configure"])
    refused("tcpdump without a count", "r1", ["tcpdump", "-i", "eth1"])
    refused("tcpdump that writes a file", "r1", ["tcpdump", "-w", "x", "-c", "1"])
    refused("ip that changes state", "r1", ["ip", "link", "add", "x"])
    refused("an argument with odd characters", "r1", ["ping", ";reboot"])
    refused("an unknown node", "r9", ["ping", "10.0.0.2"])

    # -- firewall grammar
    check("firewall rule", firewall_command(ex, "r1",
          "chain FORWARD proto tcp source 10.0.0.0/24 dest 10.0.0.2 port 80 action DROP")
          == ["ip", "netns", "exec", "nl-ex-r1", "iptables", "-A", "FORWARD", "-p", "tcp",
              "-s", "10.0.0.0/24", "-d", "10.0.0.2", "--dport", "80", "-j", "DROP"])
    check("firewall icmp rule", firewall_command(ex, "r1", "chain FORWARD proto icmp source 10.0.0.1 action DROP")
          == ["ip", "netns", "exec", "nl-ex-r1", "iptables", "-A", "FORWARD", "-p", "icmp", "-s", "10.0.0.1", "-j", "DROP"])

    def fw_bad(label, rule):
        try:
            firewall_command(ex, "r1", rule)
            check("firewall refuses " + label, False, "was allowed")
        except LabError:
            check("firewall refuses " + label, True)

    fw_bad("no chain", "proto tcp port 80 action DROP")
    fw_bad("a bad chain", "chain OUTPUT action DROP")
    fw_bad("a bad action", "chain FORWARD action LOG")
    fw_bad("a port without a protocol", "chain FORWARD port 80 action DROP")
    fw_bad("a bad address", "chain FORWARD source nothere action DROP")
    fw_bad("an odd number of words", "chain FORWARD action")
    fw_bad("a bad protocol", "chain FORWARD proto sctp action DROP")

    # -- nat and capture
    check("nat command", nat_command(ex, "r1", "eth1")
          == ["ip", "netns", "exec", "nl-ex-r1", "iptables", "-t", "nat", "-A", "POSTROUTING",
              "-o", "eth1", "-j", "MASQUERADE"])
    check("nat refuses an unknown interface", _raises(lambda: nat_command(ex, "r1", "eth9")))
    check("capture command", capture_command(ex, "r1", "eth1", 10)
          == ["ip", "netns", "exec", "nl-ex-r1", "tcpdump", "-i", "eth1", "-c", "10", "-w", "-", "-U"])
    check("capture refuses a bad count", _raises(lambda: capture_command(ex, "r1", "eth1", 0)))
    check("capture refuses an unknown interface", _raises(lambda: capture_command(ex, "r1", "eth7", 5)))

    # -- ping and traceroute command building
    check("ping command", ex and Lab(ex).ping_cmd("r1", "r2")
          == ["ip", "netns", "exec", "nl-ex-r1", "ping", "-c", "3", "-W", "2", "-I", "10.0.0.1", "10.0.0.2"])
    check("traceroute command", Lab(ex).traceroute_cmd("r1", "r2")
          == ["ip", "netns", "exec", "nl-ex-r1", "traceroute", "-n", "-w", "1", "-q", "1", "-s", "10.0.0.1", "10.0.0.2"])

    # -- fail and heal
    check("fail command, both ends", fail_commands(ex, "r1", "r2", up=False)
          == [["ip", "-n", "nl-ex-r1", "link", "set", "eth1", "down"],
              ["ip", "-n", "nl-ex-r2", "link", "set", "eth1", "down"]])
    check("heal command, both ends", fail_commands(ex, "r1", "r2", up=True)
          == [["ip", "-n", "nl-ex-r1", "link", "set", "eth1", "up"],
              ["ip", "-n", "nl-ex-r2", "link", "set", "eth1", "up"]])

    # -- parsing BIRD and ip output
    ospf_text = ("Router ID       Pri     State      DTime  Interface  Router IP\n"
                 "10.0.0.2          1 Full/PtP     00:33  eth1       10.1.0.1\n"
                 "10.0.0.4          1 Full/PtP     00:31  eth2       10.1.0.5\n")
    neigh = parse_ospf_neighbors(ospf_text)
    check("parse ospf neighbours", len(neigh) == 2 and neigh[0]["router_id"] == "10.0.0.2"
          and neigh[0]["state"] == "Full" and neigh[0]["interface"] == "eth1", repr(neigh))
    bgp_text = ("Name       Proto      Table      State  Since         Info\n"
                "ibgp_r2    BGP        ---        up     12:00:00.0    Established\n"
                "device1    Device     ---        up     12:00:00.0\n")
    bgp = parse_bgp(bgp_text)
    check("parse bgp", len(bgp) == 1 and bgp[0]["name"] == "ibgp_r2" and bgp[0]["info"] == "Established", repr(bgp))
    check("parse route get via", parse_route_get("10.0.0.3 via 10.1.0.1 dev eth1 src 10.1.0.0 uid 0")
          == ("eth1", "10.1.0.1"))
    check("parse route get connected", parse_route_get("10.1.0.1 dev eth1 src 10.1.0.0 uid 0")
          == ("eth1", None))
    check("parse proto", parse_proto("10.0.0.3 proto bird metric 32\n") == "bird"
          and parse_proto("10.1.0.0/31 dev eth1 proto kernel src 10.1.0.0\n") == "kernel")

    check("parse proto takes the route that counts", parse_proto("default via 10.1.0.1 dev eth1 proto static\n10.0.0.0/8 dev eth1 proto kernel\n"
          "10.0.0.3 proto bird metric 32\n\tnexthop via 10.1.0.1 dev eth1 weight 1\n") == "bird")

    # -- state round trip and down removal list
    sq = lab_model(netplan.build_plan(SQ_PLAN))
    fake = FakeWSL()
    lab = Lab(sq, fake)
    lab.write_state({"bird_pids": {"r1": 111, "r2": 222, "r3": 333, "r4": 444}, "firewall": [], "nat": []})
    loaded = load_state(fake, "sq")
    check("state round trip", loaded["name"] == "sq" and loaded["bird_pids"]["r3"] == 333
          and loaded["nodes"]["r1"]["ns"] == "nl-sq-r1", repr(loaded.get("bird_pids")))

    fake.namespaces = {"nl-sq-r1", "nl-sq-r2", "nl-sq-r3", "nl-sq-r4", "nl-sq-r9", "other-ns"}
    for pid, node in ((111, "r1"), (222, "r2"), (333, "r3")):
        fake.vfs["/proc/%d/cmdline" % pid] = bytes([0]).join(
            x.encode() for x in ("bird", "-c", "%s/%s.conf" % (loaded["dir"], node), "-P", "%s/%s.pid" % (loaded["dir"], node)))
    # the fourth recorded ID now belongs to an unrelated program, and must be left alone
    fake.vfs["/proc/444/cmdline"] = bytes([0]).join(x.encode() for x in ("python3", "server.py"))
    Lab(loaded, fake).down(loaded)
    check("down removes only the state namespaces", fake.namespaces == {"nl-sq-r9", "other-ns"},
          repr(fake.namespaces))
    check("down stops its own BIRD processes and nothing whose ID was reused", sorted(fake.killed) == ["111", "222", "333"],
          repr(fake.killed))

    near = FakeWSL()
    near.namespaces = {"nl-sq-2-r1"}
    check("a lab with a similar name is another lab", not Lab(sq, near)._is_up() and Lab(sq, near).status()["namespaces"] == [])
    near.namespaces = {"nl-sq-r2"}
    check("a lab that is there is seen", Lab(sq, near)._is_up())

    bad_state = json.loads(json.dumps(loaded))
    bad_state["nodes"]["r1"]["ns"] = "not-our-prefix-r1"
    check("down refuses a name without the lab prefix",
          _raises(lambda: Lab(bad_state, FakeWSL()).down(bad_state)))

    # -- trace walk with canned routes
    tfake = FakeWSL()
    tfake.responses[("ip", "netns", "exec", "nl-sq-r1", "ip", "-o", "route", "get", "10.0.0.3")] = \
        (0, b"10.0.0.3 via 10.1.0.1 dev eth1 src 10.1.0.0 uid 0")
    tfake.responses[("ip", "netns", "exec", "nl-sq-r1", "ip", "route", "show", "to", "match", "10.0.0.3")] = \
        (0, b"10.0.0.3 proto bird metric 20\n")
    tfake.responses[("ip", "netns", "exec", "nl-sq-r2", "ip", "-o", "route", "get", "10.0.0.3")] = \
        (0, b"10.0.0.3 via 10.1.0.3 dev eth2 src 10.1.0.2 uid 0")
    tfake.responses[("ip", "netns", "exec", "nl-sq-r2", "ip", "route", "show", "to", "match", "10.0.0.3")] = \
        (0, b"10.0.0.3 proto bird metric 10\n")
    walk = Lab(sq, tfake).trace("r1", "r3")
    check("trace walk follows next hops", walk["ok"] and walk["nodes"] == ["r1", "r2", "r3"], repr(walk["nodes"]))

    # -- the web handler: token required, node names validated
    wfake = FakeWSL()
    wfake.responses[tuple(Lab(sq).ping_cmd("r1", "r2"))] = (0, b"PING ok 1 received")
    token = secrets.token_urlsafe(24)
    httpd = make_web_server(Lab(sq, wfake), token, 0)
    port = httpd.server_address[1]
    server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    server_thread.start()
    try:
        import urllib.request
        import urllib.error

        def fetch(pathq):
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, pathq), timeout=5) as r:
                    return r.status, r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                return exc.code, exc.read().decode("utf-8", "replace")

        code, body = fetch("/")
        check("web refuses a request without a token", code == 403, repr(code))
        code, body = fetch("/?token=short")
        check("web refuses a bad token", code == 403, repr(code))
        code, body = fetch("/?token=%s" % token)
        check("web serves the page with the token", code == 200 and "netlab" in body
              and "unhandledrejection" in body and "viewport" in body, repr(code))
        code, body = fetch("/do?action=ping&from=r1&to=zzz&token=%s" % token)
        check("web refuses an unknown node", code == 400 and "not a node" in body, repr((code, body[:80])))
        code, body = fetch("/do?action=ping&from=r1&to=r2&token=%s" % token)
        check("web runs a validated action", code == 200 and "PING ok" in body, repr((code, body[:80])))
        code, body = fetch("/do?action=reboot&from=r1&to=r2&token=%s" % token)
        check("web refuses an unknown action", code == 400, repr(code))
    finally:
        httpd.shutdown()
        httpd.server_close()
        server_thread.join(timeout=3)

    # -- a plan whose device names would be too long is refused
    long_name = "a" * 40
    long_plan = {"name": long_name, "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24", "lan": "10.2.0.0/16"},
                 "igp": "ospf", "bgp": "none", "nodes": ["r1", "r2", "r3"],
                 "links": [{"nodes": ["r1", "r2", "r3"]}]}
    check("a lab name that makes device names too long is refused",
          _raises(lambda: check_device_names(lab_model(netplan.build_plan(long_plan)))))

    live_ran = live_selftest(check)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; the live part %s)"
          % (total[0], "ran against WSL with BIRD" if live_ran else "did not run: WSL with BIRD was not available"))
    return 0


def _raises(fn):
    try:
        fn()
        return False
    except LabError:
        return True


def _wait_until(fn, deadline, step=0.5):
    stop = time.time() + deadline
    while True:
        try:
            if fn():
                return True
        except LabError:
            pass  # silent-ok: a transient command error is retried until the deadline
        if time.time() >= stop:
            return False
        time.sleep(step)


def live_selftest(check):
    """Build a four-router square in WSL, watch it converge, test paths, a link
    failure and a firewall rule, then tear it down. Returns True when it ran."""
    rc, _o, _e = real_runner(["which", "bird"])
    if rc != 0:
        return False
    model = lab_model(netplan.build_plan(SQ_PLAN))
    lab = Lab(model)
    # make sure nothing of an earlier run is left
    try:
        Lab(load_state(real_runner, "sq")).down(load_state(real_runner, "sq"))
    except LabError:
        pass
    try:
        lab._teardown_model(best_effort=True)
    except LabError:
        pass
    started_pids = {}
    try:
        started_pids = lab.up()

        def all_full():
            report = lab.status()
            per = report["routers"]
            return all(len(per[n]["ospf_neighbors"]) == len(model["nodes"][n]["interfaces"])
                       and all(x["state"] == "Full" for x in per[n]["ospf_neighbors"])
                       for n in model["order"])

        check("live: OSPF reaches Full on every neighbour", _wait_until(all_full, 45))

        def ping_ok(frm, to):
            rc2, _o2, _e2 = lab.run(lab.ping_cmd(frm, to), None, 20)
            return rc2 == 0

        check("live: ping between loopbacks succeeds", _wait_until(lambda: ping_ok("r1", "r3"), 20))
        rc2, out2, _e2 = lab.run(lab.traceroute_cmd("r1", "r3"), None, 30)
        check("live: traceroute reaches the loopback", rc2 == 0 and "10.0.0.3" in out2.decode("utf-8", "replace"),
              out2.decode("utf-8", "replace"))
        check("live: trace walks r1 -> r2 -> r3",
              _wait_until(lambda: lab.trace("r1", "r3")["nodes"] == ["r1", "r2", "r3"], 20),
              repr(lab.trace("r1", "r3")["nodes"]))

        for argv in fail_commands(model, "r2", "r3", up=False):
            lab._must(argv, what="fail link")
        check("live: the path changes to the other way round after a failure",
              _wait_until(lambda: lab.trace("r1", "r3")["nodes"] == ["r1", "r4", "r3"], 30),
              repr(lab.trace("r1", "r3")["nodes"]))
        for argv in fail_commands(model, "r2", "r3", up=True):
            lab._must(argv, what="heal link")
        check("live: the path returns after healing",
              _wait_until(lambda: lab.trace("r1", "r3")["nodes"] == ["r1", "r2", "r3"], 30),
              repr(lab.trace("r1", "r3")["nodes"]))

        lab._must(firewall_command(model, "r2", "chain FORWARD proto icmp source 10.0.0.1 action DROP"),
                  what="drop rule")
        check("live: a DROP rule stops the ping", _wait_until(lambda: not ping_ok("r1", "r3"), 15))
    finally:
        state = None
        try:
            state = load_state(real_runner, "sq")
        except LabError:
            pass
        try:
            if state:
                Lab(state).down(state)
            else:
                lab._teardown_model(best_effort=True)
        except LabError:
            pass

    rc, out, _e = real_runner(["ip", "netns", "list"])
    left = [l for l in out.decode("utf-8", "replace").splitlines() if l.strip().startswith("nl-sq-")]
    check("live: no namespace of the lab remains after down", not left, repr(left))
    rc, out, _e = real_runner(["cat", model["dir"] + "/state.json"])
    check("live: the state folder is gone after down", rc != 0, repr(rc))
    alive = []
    for nm, pid in started_pids.items():
        rc2, _o2, _e2 = real_runner(["kill", "-0", str(pid)])
        if rc2 == 0:
            alive.append((nm, pid))
    check("live: no BIRD process the lab started remains", not alive, repr(alive))
    return True


if __name__ == "__main__":
    sys.exit(main())
