#!/usr/bin/env python3
"""Router configuration audit. Standard library only, works offline.

Reads configuration text in Cisco IOS or FRR style (one file per device, or a
folder of them) and checks the set as a whole:

  links          which interfaces share a subnet (the layer-3 links)
  addresses      an address used on two devices; two ends of a link that
                 disagree on the subnet mask
  MTU            the two ends of a link with different MTU
  OSPF           per link, whether the two routers can become neighbours:
                 area, area type, network type, hello and dead timers,
                 passive interfaces, duplicate router IDs
  BGP            per configured neighbour: no remote AS, the far end has no
                 matching neighbour statement, the AS numbers disagree
  references     a route-map, prefix-list, access-list, community-list,
                 as-path list or peer-group that is used but never defined,
                 or defined but never used
  access         a virtual terminal line with "no login": nobody asks for a password

It judges configuration only: it does not compute routes or forwarding, and
a neighbour whose address belongs to no device in the set is reported as
outside the set, not as an error.

Examples:
  python netaudit.py configs/
  python netaudit.py r1.cfg r2.cfg r3.cfg --links
  python netaudit.py configs/ --json
"""
import argparse
import contextlib
import heapq
import io
import ipaddress
import json
import os
import re
import sys
import tempfile

REF_KINDS = ("route-map", "prefix-list", "access-list", "community-list", "as-path list", "peer-group")


class AuditError(Exception):
    pass


def clean(value):
    return "".join(c if 32 <= ord(c) < 127 else "." for c in str(value))


def new_interface(name):
    return {"name": name, "addresses": [], "shutdown": False, "mtu": 1500, "vrf": "", "area": None,
            "hello": None, "dead": None, "network": None, "passive": None, "line": 0,
            "cost": None, "acl_in": None, "acl_out": None}


def parse_config(text, fallback):
    """One device. Lines that are not interpreted are counted, never guessed at."""
    dev = {"name": clean(fallback), "interfaces": {}, "ospf": None, "bgp": None,
           "defined": {}, "refs": [], "vty": [], "lines": 0, "ignored": 0,
           "static": [], "acls": {}, "aaa": False, "words": [], "redistributed": []}
    ctx, cur = None, None

    def define(kind, name, lineno):
        dev["defined"].setdefault((kind, clean(name)), lineno)

    def ref(kind, name, lineno, where):
        dev["refs"].append((kind, clean(name), lineno, where))

    def map_refs(words, lineno, where):
        """A route map may stand in many commands of a routing process or interface."""
        for at, word in enumerate(words[:-1]):
            if word == "route-map" and words[at - 1] != "no":
                ref("route-map", words[at + 1], lineno, where)

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("!", "#")):
            if not raw.startswith((" ", "\t")) and line.startswith("!"):
                ctx, cur = None, None
            continue
        dev["lines"] += 1
        words = line.split()
        dev["words"].append((lineno, words))
        top = not raw.startswith((" ", "\t"))
        if top:
            ctx, cur = None, None
            if words[0] == "hostname" and len(words) > 1:
                dev["name"] = clean(words[1])
            elif words[0] == "interface" and len(words) > 1:
                ctx = "interface"
                cur = dev["interfaces"].setdefault(clean(words[1]), new_interface(clean(words[1])))
                cur["line"] = lineno
                if "vrf" in words[2:-1]:
                    cur["vrf"] = clean(words[words.index("vrf") + 1])
            elif words[:2] == ["aaa", "new-model"]:
                dev["aaa"] = True
            elif words[:2] == ["router", "ospf"]:
                ctx = "ospf"
                dev["ospf"] = dev["ospf"] or {"router_id": None, "networks": [], "passive": set(),
                                              "active": set(), "passive_default": False, "area_type": {}}
            elif words[:2] == ["router", "bgp"] and len(words) > 2 and words[2].isdigit():
                ctx = "bgp"
                dev["bgp"] = dev["bgp"] or {"as": int(words[2]), "router_id": None, "neighbors": {}, "groups": {}}
            elif words[0] == "route-map" and len(words) > 1:
                ctx = "route-map"
                define("route-map", words[1], lineno)
            elif words[:2] == ["ip", "route"] and len(words) > 3:
                try:
                    if words[2] == "vrf" and len(words) > 5:
                        dev["static"].append(dict(static_route(words[:2] + words[4:], lineno), vrf=clean(words[3])))
                    else:
                        dev["static"].append(static_route(words, lineno))
                except (ValueError, IndexError):
                    raise AuditError("%s line %d: cannot read %r" % (dev["name"], lineno, clean(line)))
            elif words[:2] in (["ip", "prefix-list"], ["ipv6", "prefix-list"]) and len(words) > 2:
                define("prefix-list", words[2], lineno)
            elif words[:2] == ["ip", "access-list"] and len(words) > 3:
                define("access-list", words[3], lineno)
                if words[2] in ("standard", "extended"):
                    ctx = "acl"
                    cur = {"name": clean(words[3]), "kind": words[2],
                           "entries": dev["acls"].setdefault(clean(words[3]), [])}
            elif words[0] == "access-list" and len(words) > 1:
                define("access-list", words[1], lineno)
                kind = "extended" if numbered_acl_extended(words[1]) else "standard"
                entries = dev["acls"].setdefault(clean(words[1]), [])
                rest = words[2:]
                seq = None
                if rest[:1] == ["seq"] and len(rest) > 2 and rest[1].isdigit():  # FRR
                    seq, rest = int(rest[1]), rest[2:]
                if kind == "standard" and len(rest) > 1 and rest[1] in ("ip", "tcp", "udp", "icmp"):
                    kind = "extended"  # FRR names its lists and has no number range
                if rest and rest[0] in ("permit", "deny"):
                    add_entry(entries, acl_entry(rest, kind, lineno, len(entries) + 1, line), seq)
                elif rest and rest[0] != "remark":
                    dev["ignored"] += 1
            elif words[:2] in (["ip", "community-list"], ["bgp", "community-list"]) and len(words) > 2:
                name = words[3] if words[2] in ("standard", "expanded") and len(words) > 3 else words[2]
                define("community-list", name, lineno)
            elif words[:3] in (["ip", "as-path", "access-list"], ["bgp", "as-path", "access-list"]) and len(words) > 3:
                define("as-path list", words[3], lineno)
            elif words[:2] == ["line", "vty"]:
                ctx = "vty"
                cur = {"line": lineno, "login": None, "name": clean(" ".join(words[1:]))}
                dev["vty"].append(cur)
            else:
                dev["ignored"] += 1
            continue
        if ctx == "interface":
            try:
                map_refs(words, lineno, "interface %s" % cur["name"])
                if words[:3] in (["ip", "address", "dhcp"], ["ip", "address", "negotiated"], ["ip", "address", "pool"]):
                    pass  # the address is not in the configuration
                elif words[:2] == ["ip", "address"] and len(words) >= 3:
                    spec = words[2] if "/" in words[2] else "%s/%s" % (words[2], words[3])
                    cur["addresses"].append(ipaddress.ip_interface(spec))
                elif words[:2] == ["ipv6", "address"] and len(words) >= 3 and "/" in words[2]:
                    cur["addresses"].append(ipaddress.ip_interface(words[2]))
                elif words == ["shutdown"]:
                    cur["shutdown"] = True
                elif words == ["no", "shutdown"]:
                    cur["shutdown"] = False
                elif words[0] == "mtu" or words[:2] == ["ip", "mtu"]:
                    cur["mtu"] = int(words[-1])
                elif words[-2:-1] == ["forwarding"] and "vrf" in words:
                    cur["vrf"] = clean(words[-1])
                elif words[:2] == ["ip", "ospf"] and "area" in words:
                    cur["area"] = area_text(words[words.index("area") + 1])
                elif words[:3] == ["ip", "ospf", "hello-interval"]:
                    cur["hello"] = int(words[3])
                elif words[:4] == ["ip", "ospf", "dead-interval", "minimal"]:
                    cur["dead"], cur["hello"] = 1, 0  # several hellos a second; the count need not agree
                elif words[:3] == ["ip", "ospf", "dead-interval"]:
                    cur["dead"] = int(words[3])
                elif words[:3] == ["ip", "ospf", "network"]:
                    cur["network"] = clean(" ".join(words[3:]))
                elif words[:3] == ["ip", "ospf", "passive"]:
                    cur["passive"] = True
                elif words[:3] == ["ip", "ospf", "cost"]:
                    cur["cost"] = int(words[3])
                elif words[:2] == ["ip", "access-group"] and len(words) > 2:
                    ref("access-list", words[2], lineno, "interface %s" % cur["name"])
                    if len(words) > 3 and words[3] == "out":
                        cur["acl_out"] = clean(words[2])
                    else:
                        cur["acl_in"] = clean(words[2])
                elif words[0] not in ("description", "no", "duplex", "speed", "negotiation", "ip", "ipv6"):
                    dev["ignored"] += 1
            except (ValueError, IndexError):
                raise AuditError("%s line %d: cannot read %r" % (dev["name"], lineno, clean(line)))
        elif ctx == "ospf":
            o = dev["ospf"]
            map_refs(words, lineno, "router ospf")
            if words[0] in ("redistribute", "default-information") and len(words) > 1:
                dev["redistributed"].append("default route" if words[0] == "default-information" else clean(words[1]))
                continue
            if words[0] == "distribute-list" and len(words) > 2:
                at = 2 if words[1] in ("prefix", "route-map") else 1
                if words[1] != "route-map":  # that one is recorded above
                    ref("prefix-list" if at == 2 else "access-list", words[at], lineno, "router ospf")
                continue
            try:
                if words[-2:-1] == ["router-id"]:
                    o["router_id"] = str(ipaddress.ip_address(words[-1]))
                elif words[0] == "network" and "area" in words:
                    spec = words[1] if "/" in words[1] else "%s/%s" % (
                        words[1], ipaddress.ip_address(int(ipaddress.ip_address(words[2])) ^ 0xFFFFFFFF))
                    o["networks"].append((ipaddress.ip_network(spec, strict=False), area_text(words[words.index("area") + 1])))
                elif words[:2] == ["passive-interface", "default"]:
                    o["passive_default"] = True
                elif words[0] == "passive-interface" and len(words) > 1:
                    o["passive"].add(clean(words[1]))
                elif words[:2] == ["no", "passive-interface"] and len(words) > 2:
                    o["active"].add(clean(words[2]))
                elif words[0] == "area" and len(words) > 2 and words[2] in ("stub", "nssa"):
                    o["area_type"][area_text(words[1])] = words[2]
                else:
                    dev["ignored"] += 1
            except (ValueError, IndexError):
                raise AuditError("%s line %d: cannot read %r" % (dev["name"], lineno, clean(line)))
        elif ctx == "bgp":
            b = dev["bgp"]
            if words[0] != "neighbor":
                map_refs(words, lineno, "router bgp")
            if words[:2] == ["bgp", "router-id"] and len(words) > 2:
                b["router_id"] = clean(words[2])
            elif words[0] == "neighbor" and len(words) > 2:
                peer, what = clean(words[1]), words[2]
                try:
                    peer = str(ipaddress.ip_address(peer))
                    table = b["neighbors"]
                except ValueError:
                    table = b["groups"]
                entry = table.setdefault(peer, {"remote_as": None, "group": None, "line": lineno})
                if what == "remote-as" and len(words) > 3:
                    entry["remote_as"] = as_number(words[3])
                elif what == "default-originate":
                    map_refs(words, lineno, "neighbor %s" % peer)
                elif what == "peer-group" and len(words) == 3:
                    define("peer-group", peer, lineno)
                elif what == "peer-group" and len(words) > 3:
                    entry["group"] = clean(words[3])
                    ref("peer-group", words[3], lineno, "neighbor %s" % peer)
                elif what in ("route-map", "prefix-list") and len(words) > 3:
                    ref(what, words[3], lineno, "neighbor %s" % peer)
                elif what in ("filter-list",) and len(words) > 3:
                    ref("as-path list", words[3], lineno, "neighbor %s" % peer)
                elif what == "distribute-list" and len(words) > 3:
                    ref("access-list", words[3], lineno, "neighbor %s" % peer)
            elif words[0] not in ("address-family", "exit-address-family", "no", "network", "redistribute", "bgp", "timers"):
                dev["ignored"] += 1
        elif ctx == "acl":
            seq = None
            if words[0].isdigit() and len(words) > 1:  # "10 permit ip any any"
                seq, words = int(words[0]), words[1:]
            if words[0] in ("permit", "deny"):
                add_entry(cur["entries"], acl_entry(words, cur["kind"], lineno, len(cur["entries"]) + 1, line), seq)
            elif words[0] != "remark":
                dev["ignored"] += 1
        elif ctx == "route-map":
            name = "route-map"
            if words[0] == "match" and words[1:2] in (["ip"], ["ipv6"]) and "prefix-list" in words[3:]:
                for item in words[words.index("prefix-list") + 1:]:
                    ref("prefix-list", item, lineno, name)
            elif words[:3] == ["match", "ip", "address"] and words[3:4] not in (["prefix-len"],):
                for item in words[3:]:
                    ref("access-list", item, lineno, name)
            elif words[:2] == ["match", "community"]:
                for item in words[2:]:
                    if item not in ("exact-match", "any"):
                        ref("community-list", item, lineno, name)
            elif words[:2] == ["match", "as-path"]:
                for item in words[2:]:
                    ref("as-path list", item, lineno, name)
            elif words[0] == "call" and len(words) > 1:
                ref("route-map", words[1], lineno, name)
            elif words[0] not in ("set", "match", "description", "on-match", "call"):
                dev["ignored"] += 1
        elif ctx == "vty":
            if words[0] == "login":
                cur["login"] = True
            elif words[:2] == ["no", "login"]:
                cur["login"] = False
            elif words[:2] == ["access-class", ] + words[1:2] and len(words) > 1:
                ref("access-list", words[1], lineno, "line vty")
        else:
            dev["ignored"] += 1
    return dev


def add_entry(entries, entry, seq):
    """Lists with sequence numbers are kept in the order of the numbers; a line
    without one goes behind the last, ten higher."""
    entry["number"] = seq if seq is not None else (max([e["number"] for e in entries] or [0]) + 10)
    if seq is not None:
        entry["seq"] = seq
        entries[:] = [e for e in entries if e["number"] != seq]
    entries.append(entry)
    entries.sort(key=lambda e: e["number"])


def as_number(text):
    """65000, 1.10 (four-byte form) or the words internal and external."""
    if re.match(r"^\d+\.\d+$", text):
        high, low = text.split(".")
        return int(high) * 65536 + int(low)
    return int(text) if text.isdigit() else text if text in ("internal", "external") else None


def as_fits(wanted, own, far):
    """Does a configured remote AS accept the AS of the far end?"""
    return own == far if wanted == "internal" else own != far if wanted == "external" else wanted == far


def area_text(value):
    """Area 0 and area 0.0.0.0 are the same area: always dotted form."""
    value = str(value)
    if value.isdigit():
        return str(ipaddress.ip_address(int(value)))
    return str(ipaddress.ip_address(value))


MASK32 = 0xFFFFFFFF
PORT_NAMES = {"www": 80, "http": 80, "https": 443, "ftp": 21, "ftp-data": 20,
              "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "bgp": 179,
              "snmp": 161, "pop3": 110, "ntp": 123}


def is_ipv4(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False  # silent-ok: this answers whether the text is an address; False is the answer, not a dropped item


def static_route(words, lineno):
    """One 'ip route' line: network, next hop address, exit interface, distance.

    The network is written with a dotted mask or a prefix length. Behind it
    stands an address, an interface, or an interface and an address. The
    distance is the configured value when present, otherwise 1.
    """
    if "/" in words[2]:
        net = ipaddress.ip_network(words[2], strict=False)
        rest = words[3:]
    else:
        net = ipaddress.ip_network("%s/%s" % (words[2], words[3]), strict=False)
        rest = words[4:]
    egress, nexthop = None, None
    if is_ipv4(rest[0]):
        nexthop, rest = rest[0], rest[1:]
    else:
        egress, rest = rest[0], rest[1:]
        if rest and is_ipv4(rest[0]):
            nexthop, rest = rest[0], rest[1:]
    if nexthop and rest and not rest[0].isdigit() and rest[0] not in (
            "name", "tag", "track", "permanent", "global", "multicast", "label", "table", "metric", "nexthop-vrf", "onlink"):
        egress, rest = rest[0], rest[1:]  # FRR writes the interface behind the address
    distance = int(rest[0]) if rest and rest[0].isdigit() else 1
    return {"net": net, "nexthop": clean(nexthop) if nexthop else None, "egress": clean(egress) if egress else None,
            "distance": distance, "line": lineno, "vrf": ""}


def numbered_acl_extended(name):
    """True for the number ranges that name an extended list."""
    if not str(name).isdigit():
        return False
    n = int(name)
    return 100 <= n <= 199 or 2000 <= n <= 2699


def _port_num(tok):
    if tok.isdigit():
        n = int(tok)
    elif tok in PORT_NAMES:
        n = PORT_NAMES[tok]
    else:
        raise ValueError("unknown port name")
    if not 0 <= n <= 65535:
        raise ValueError("port out of range")
    return n


def _parse_port(words, i):
    op = words[i]
    if op == "eq":
        p = _port_num(words[i + 1])
        return (p, p), i + 2
    if op == "gt":
        return (_port_num(words[i + 1]) + 1, 65535), i + 2
    if op == "lt":
        return (0, _port_num(words[i + 1]) - 1), i + 2
    if op == "range":
        return (_port_num(words[i + 1]), _port_num(words[i + 2])), i + 3
    raise ValueError("not a port operator")


def _acl_addr(words, i, extended):
    """A source or destination address set as (base, wildcard) and the next index.

    'any' is the whole space, 'host X' is a single address, and a plain address
    with a wildcard mask keeps the mask bit for bit so a mask whose set bits are
    not one contiguous run is matched by the bitwise test, not by a prefix.
    """
    t = words[i]
    if "/" in t:  # FRR: a prefix instead of an address and a wildcard mask
        net = ipaddress.IPv4Network(t, strict=False)
        return (int(net.network_address), int(net.hostmask)), i + 1
    if t == "any":
        return (0, MASK32), i + 1
    if t == "host":
        return (int(ipaddress.ip_address(words[i + 1])), 0), i + 2
    base = int(ipaddress.ip_address(words[i]))
    if not extended and (i + 1 >= len(words) or not is_ipv4(words[i + 1])):
        return (base, 0), i + 1
    return (base, int(ipaddress.ip_address(words[i + 1]))), i + 2


def acl_entry(words, kind, lineno, seq, raw):
    """One permit or deny line. words begins at 'permit' or 'deny'.

    Fields that are modelled are read exactly. When a token is left over that is
    not modelled, the entry is marked so that matching and shadow analysis leave
    it alone instead of guessing permit or deny.
    """
    entry = {"line": lineno, "seq": seq, "action": words[0], "proto": "ip",
             "src": (0, MASK32), "dst": (0, MASK32), "dport": None,
             "established": False, "modelled": True, "raw": clean(raw)}
    while words[-1] in ("log", "log-input"):  # says what to report, not what to match
        words = words[:-1]
    try:
        if kind == "extended":
            entry["proto"] = words[1]
            entry["src"], i = _acl_addr(words, 2, True)
            entry["dst"], i = _acl_addr(words, i, True)
            if i < len(words) and words[i] in ("eq", "gt", "lt", "range"):
                entry["dport"], i = _parse_port(words, i)
            if i < len(words) and words[i] == "established":
                entry["established"] = True
                i += 1
            if i != len(words):
                entry["modelled"] = False
        else:
            entry["src"], i = _acl_addr(words, 1, False)
            if i != len(words):
                entry["modelled"] = False
    except (ValueError, IndexError):
        entry["modelled"] = False
    return entry


def acl_match(entry, proto, src_ip, dst_ip, dport):
    """True when a packet matches a modelled entry. The packet stands for the
    first one of a conversation, which an entry with established never matches."""
    if entry["established"]:
        return False
    if entry["proto"] != "ip" and entry["proto"] != proto:
        return False
    base, wild = entry["src"]
    if ((src_ip ^ base) & (~wild & MASK32)) != 0:
        return False
    base, wild = entry["dst"]
    if ((dst_ip ^ base) & (~wild & MASK32)) != 0:
        return False
    if entry["dport"] is not None:
        if dport is None:
            return False
        lo, hi = entry["dport"]
        if not lo <= dport <= hi:
            return False
    return True


def acl_eval(entries, proto, src_ip, dst_ip, dport):
    """Walk a list in order. Returns (action, seq, skipped) where seq is the
    position of the matching line, or None for the deny at the end of every
    list, and skipped counts entries that could not be modelled and were passed
    over rather than read as permit or deny. A list without any entry, or one
    that is applied but not defined, lets everything pass."""
    skipped = 0
    if not entries:
        return "permit", None, 0
    for entry in entries:
        if not entry["modelled"]:
            skipped += 1
            continue
        if acl_match(entry, proto, src_ip, dst_ip, dport):
            return entry["action"], entry["seq"], skipped
    return "deny", None, skipped


def _set_covers(set1, set2):
    """True when every address in set2 is also in set1. Both are (base, wildcard)
    pairs; the test is bitwise so a mask with gaps is handled correctly."""
    base1, wild1 = set1
    base2, wild2 = set2
    care1 = (~wild1) & MASK32
    if (care1 & wild2) != 0:
        return False
    return ((base1 ^ base2) & care1) == 0


def acl_covers(earlier, later):
    """True when the earlier entry matches every packet the later entry would,
    judged only on the fields the model represents. An entry carrying the
    established keyword is not used as a cover, because that condition is not
    modelled."""
    if earlier["established"]:
        return False
    if not (earlier["proto"] == "ip" or earlier["proto"] == later["proto"]):
        return False
    if not _set_covers(earlier["src"], later["src"]):
        return False
    if not _set_covers(earlier["dst"], later["dst"]):
        return False
    lo1, hi1 = earlier["dport"] if earlier["dport"] is not None else (0, 65535)
    lo2, hi2 = later["dport"] if later["dport"] is not None else (0, 65535)
    return lo1 <= lo2 and hi2 <= hi1


def load(paths):
    files = []
    for path in paths:
        if os.path.isdir(path):
            try:
                names = sorted(os.listdir(path))
            except OSError as exc:
                raise AuditError("cannot list %s: %s" % (path, exc.strerror or exc))
            inside = [os.path.join(path, n) for n in names if os.path.isfile(os.path.join(path, n))]
            if not inside:
                raise AuditError("%s holds no files" % path)
            files += inside
        else:
            files.append(path)
    devices = []
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            raise AuditError("cannot read %s: %s" % (path, exc.strerror or exc))
        if not text.strip():
            raise AuditError("%s is empty" % path)
        dev = parse_config(text, os.path.splitext(os.path.basename(path))[0])
        dev["file"] = path
        if not dev["interfaces"]:
            raise AuditError("%s holds no interface: it does not look like a router configuration" % path)
        devices.append(dev)
    names = [d["name"] for d in devices]
    twice = sorted(set(n for n in names if names.count(n) > 1))
    if twice:
        raise AuditError("two files describe a device called %s" % ", ".join(twice))
    return devices


# ------------------------------------------------------------------- checks

def default_network(name):
    """The OSPF network type an interface has without a command, by its kind."""
    return "point-to-point" if re.match(r"(?i)(serial|tunnel|dialer|multilink|virtual-template|pos|gre|wg|ppp)", name) else "broadcast"


def elects(network):
    """Network types that elect a designated router describe the link in another
    way than those that do not."""
    return network in ("broadcast", "non-broadcast")


def ospf_trouble(dev_a, if_a, dev_b, if_b):
    """Why the two ends do not become neighbours, or None. Both ends run OSPF."""
    oa, ob = ospf_view(dev_a, if_a), ospf_view(dev_b, if_b)
    if oa["passive"] or ob["passive"]:
        return "passive on %s only" % (dev_a["name"] if oa["passive"] else dev_b["name"])
    if oa["area"] != ob["area"]:
        return "area %s against %s" % (oa["area"], ob["area"])
    if router_id(dev_a) == router_id(dev_b):
        return "both routers use router ID %s" % router_id(dev_a)
    if oa["type"] != ob["type"]:
        return "area type %s against %s" % (oa["type"], ob["type"])
    if oa["hello"] != ob["hello"] and 0 not in (oa["hello"], ob["hello"]):
        return "hello interval %d s against %d s" % (oa["hello"], ob["hello"])
    if oa["dead"] != ob["dead"]:
        return "dead interval %d s against %d s" % (oa["dead"], ob["dead"])
    return None


def ospf_view(dev, iface):
    """What OSPF would use on this interface, or None when OSPF does not run on it."""
    o = dev["ospf"]
    area = iface["area"]
    if area is None and o:
        fits = [(net.prefixlen, net_area) for addr in iface["addresses"] for net, net_area in o["networks"]
                if addr.version == net.version and addr.ip in net]
        if fits:  # the most specific statement decides, wherever it stands
            area = max(fits, key=lambda f: f[0])[1]
    if area is None:
        return None
    o = o or {"router_id": None, "passive": set(), "active": set(), "passive_default": False, "area_type": {}}
    passive = iface["passive"]
    if passive is None:
        passive = iface["name"] in o["passive"] or (o["passive_default"] and iface["name"] not in o["active"])
    network = (iface["network"] or default_network(iface["name"])).replace("nonbroadcast", "non-broadcast")
    slow = network == "non-broadcast" or network.startswith("point-to-multipoint")
    hello = iface["hello"] if iface["hello"] is not None else 30 if slow else 10
    return {"area": area, "type": o["area_type"].get(area, "normal"), "network": network,
            "hello": hello, "dead": iface["dead"] if iface["dead"] is not None else 4 * hello, "passive": passive}


def router_id(dev):
    if dev["ospf"] and dev["ospf"]["router_id"]:
        return dev["ospf"]["router_id"]
    v4 = [(i["name"].lower().startswith("lo"), int(a.ip), str(a.ip)) for i in dev["interfaces"].values()
          if not i["shutdown"] for a in i["addresses"] if a.version == 4]
    return max(v4)[2] if v4 else None


def audit(devices):
    """Returns (links, findings). A finding is (severity, check, text)."""
    findings = []

    def add(severity, check, text):
        findings.append((severity, check, text))

    ends = []
    for dev in devices:
        for iface in dev["interfaces"].values():
            if iface["shutdown"]:
                continue
            for addr in iface["addresses"]:
                ends.append((dev, iface, addr))

    # every device may use the same link-local address, and it tells nothing about who shares a wire
    ends = [e for e in ends if not e[2].ip.is_link_local]
    owners = {}
    for dev, iface, addr in ends:
        owners.setdefault((str(addr.ip), iface["vrf"]), []).append((dev["name"], iface["name"]))
    for (ip, vrf), who in sorted(owners.items()):
        if len(set(n for n, _i in who)) > 1:
            add("PROBLEM", "address.duplicate", "%s is configured on %s" % (
                ip, " and ".join("%s %s" % w for w in sorted(who))))

    links, seen_pairs = [], set()
    for i, (dev_a, if_a, a) in enumerate(ends):
        for dev_b, if_b, b in ends[i + 1:]:
            if dev_a is dev_b or a.version != b.version or if_a["vrf"] != if_b["vrf"] or a.ip == b.ip:
                continue
            if a.network.prefixlen >= a.max_prefixlen or b.network.prefixlen >= b.max_prefixlen:
                continue
            if a.network == b.network:
                key = (dev_a["name"], if_a["name"], dev_b["name"], if_b["name"])
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    links.append((dev_a, if_a, a, dev_b, if_b, b))
            elif a.ip in b.network or b.ip in a.network:
                add("PROBLEM", "address.mask", "%s %s has %s but %s %s has %s: same wire, different subnet mask" % (
                    dev_a["name"], if_a["name"], a, dev_b["name"], if_b["name"], b))

    rids = {}
    for dev in devices:
        if dev["ospf"] or any(i["area"] is not None for i in dev["interfaces"].values()):
            rids.setdefault(router_id(dev), []).append(dev["name"])
    for rid, names in sorted(rids.items(), key=lambda kv: str(kv[0])):
        if rid and len(names) > 1:
            add("PROBLEM", "ospf.router_id", "OSPF router ID %s is used by %s" % (rid, " and ".join(sorted(names))))

    for dev_a, if_a, a, dev_b, if_b, b in links:
        where = "%s %s - %s %s (%s)" % (dev_a["name"], if_a["name"], dev_b["name"], if_b["name"], a.network)
        if if_a["mtu"] != if_b["mtu"]:
            add("PROBLEM", "mtu.mismatch", "%s: MTU %d against %d; OSPF will not finish forming the "
                "adjacency and large packets are dropped" % (where, if_a["mtu"], if_b["mtu"]))
        if a.version != 4:
            continue
        oa, ob = ospf_view(dev_a, if_a), ospf_view(dev_b, if_b)
        if oa is None and ob is None:
            continue
        if oa is None or ob is None:
            add("WARNING", "ospf.one_side", "%s: OSPF runs on %s only" % (
                where, dev_a["name"] if oa else dev_b["name"]))
            continue
        if oa["passive"] and ob["passive"]:
            add("INFO", "ospf.passive", "%s: no session: both ends are passive" % where)
            continue
        status = ospf_trouble(dev_a, if_a, dev_b, if_b)
        if status:
            add("PROBLEM", "ospf.session", "%s: OSPF neighbours cannot form, %s" % (where, status))
        elif elects(oa["network"]) != elects(ob["network"]):
            add("PROBLEM", "ospf.network_type", "%s: network type %s against %s: the neighbours form, but they describe "
                "the link in different ways and no route is installed across it" % (where, oa["network"], ob["network"]))

    ip_owner = {}
    for dev, iface, addr in ends:
        ip_owner.setdefault(str(addr.ip), dev)
    for dev in devices:
        b = dev["bgp"]
        if not b:
            continue
        mine = set(str(a.ip) for i in dev["interfaces"].values() for a in i["addresses"])
        for peer, n in sorted(b["neighbors"].items()):
            remote_as = n["remote_as"]
            if remote_as is None and n["group"]:
                remote_as = b["groups"].get(n["group"], {}).get("remote_as")
            who = "%s neighbor %s" % (dev["name"], peer)
            if remote_as is None:
                add("PROBLEM", "bgp.no_remote_as", "%s has no remote AS, so the session is never attempted" % who)
                continue
            far = ip_owner.get(peer)
            if far is None:
                add("INFO", "bgp.outside", "%s (AS %s): the address belongs to no device in this set" % (who, remote_as))
                continue
            if far is dev:
                add("PROBLEM", "bgp.self", "%s points at the device's own address" % who)
                continue
            fb = far["bgp"]
            if not fb:
                add("PROBLEM", "bgp.half_open", "%s: %s runs no BGP" % (who, far["name"]))
                continue
            back = [(p, x) for p, x in fb["neighbors"].items() if p in mine]
            if not back:
                add("PROBLEM", "bgp.half_open", "%s: %s has no neighbor statement pointing back" % (who, far["name"]))
                continue
            if not as_fits(remote_as, b["as"], fb["as"]):
                add("PROBLEM", "bgp.as_mismatch", "%s expects AS %s but %s is AS %d" % (who, remote_as, far["name"], fb["as"]))
            for back_peer, x in back:
                their = x["remote_as"] if x["remote_as"] is not None else fb["groups"].get(x["group"] or "", {}).get("remote_as")
                if their is not None and not as_fits(their, fb["as"], b["as"]):
                    add("PROBLEM", "bgp.as_mismatch", "%s neighbor %s expects AS %s but %s is AS %d" % (
                        far["name"], back_peer, their, dev["name"], b["as"]))

    for dev in devices:
        used = set((k, n) for k, n, _l, _w in dev["refs"])
        for kind, name, lineno, where in sorted(set(dev["refs"])):
            if (kind, name) not in dev["defined"]:
                add("PROBLEM", "reference.undefined", "%s line %d: %s %s is used by %s but never defined" % (
                    dev["name"], lineno, kind, name, where))
        for (kind, name), lineno in sorted(dev["defined"].items()):
            # other commands (NAT, SNMP, policy maps ...) name lists as well: any other place counts as use
            if (kind, name) not in used and not any(
                    name in words[1:] and not defines(words, name) for _n, words in dev["words"]):
                add("INFO", "reference.unused", "%s line %d: %s %s is defined but never used" % (
                    dev["name"], lineno, kind, name))
        for vty in dev["vty"]:
            # without a word about it a line asks for the password, and refuses everybody when none is set
            if vty["login"] is False and not dev["aaa"]:
                add("PROBLEM", "access.vty", "%s line %d: %s accepts a session without a login" % (
                    dev["name"], vty["line"], vty["name"]))
        for name, entries in sorted(dev["acls"].items()):
            for pos, entry in enumerate(entries):
                if not entry["modelled"]:
                    add("INFO", "acl.not_modelled", "%s access-list %s line %d uses a field this tool does not "
                        "model and was left out of matching: %s" % (dev["name"], name, entry["seq"], entry["raw"]))
                    continue
                for earlier in entries[:pos]:
                    if not earlier["modelled"]:
                        continue
                    if acl_covers(earlier, entry):
                        opposite = earlier["action"] != entry["action"]
                        add("WARNING" if opposite else "INFO", "acl.shadowed",
                            "%s access-list %s line %d (%s) can never match: line %d (%s) already covers it" % (
                                dev["name"], name, entry["seq"], entry["action"], earlier["seq"], earlier["action"]))
                        break
        if dev["ignored"]:
            add("INFO", "parse.ignored", "%s: %d of %d lines were not interpreted" % (
                dev["name"], dev["ignored"], dev["lines"]))

    by_ip = {}
    for dev in devices:
        for iface in dev["interfaces"].values():
            if not iface["shutdown"]:
                for addr in iface["addresses"]:
                    by_ip[str(addr.ip)] = dev
    for i, dev_a in enumerate(devices):
        for dev_b in devices[i + 1:]:
            a_routes = {str(s["net"]): s["nexthop"] for s in dev_a["static"] if s["nexthop"] and not s["vrf"]}
            b_routes = {str(s["net"]): s["nexthop"] for s in dev_b["static"] if s["nexthop"] and not s["vrf"]}
            for prefix in sorted(set(a_routes) & set(b_routes)):
                if by_ip.get(a_routes[prefix]) is dev_b and by_ip.get(b_routes[prefix]) is dev_a:
                    add("PROBLEM", "route.loop", "%s and %s both send %s at each other: a forwarding loop" % (
                        dev_a["name"], dev_b["name"], prefix))
    order = {"PROBLEM": 0, "WARNING": 1, "INFO": 2}
    findings = sorted(set(findings), key=lambda f: (order[f[0]], f[1], f[2]))
    return links, findings


def defines(words, name):
    """Is this line one that defines the list or map called name?"""
    return words[0] in ("route-map", "access-list") and words[1] == name or words[:1] == ["neighbor"] and words[1] == name or (
        words[0] in ("ip", "ipv6", "bgp") and words[1] in ("prefix-list", "access-list", "community-list", "as-path") and name in words[2:4])


def link_rows(links):
    return sorted(("%s %s" % (da["name"], ia["name"]), "%s %s" % (db["name"], ib["name"]), str(a.network))
                  for da, ia, a, db, ib, b in links)


# ------------------------------------------------------ routes and traceroute

def _iface_cost(iface):
    return iface["cost"] if iface["cost"] is not None else 10


def ospf_adjacency(devices, links):
    """Neighbour edges for the shortest-path computation. An edge is kept on a
    link whose two ends both run OSPF and become neighbours: the same tests as
    in the audit, the MTU included. Returns, for each area, a map from device
    name to a list of (neighbour name, egress interface name, next hop address,
    outgoing cost)."""
    areas = {}
    for dev_a, if_a, a, dev_b, if_b, b in links:
        if a.version != 4:
            continue
        oa, ob = ospf_view(dev_a, if_a), ospf_view(dev_b, if_b)
        if oa is None or ob is None or if_a["vrf"] or if_a["mtu"] != if_b["mtu"]:
            continue
        if ospf_trouble(dev_a, if_a, dev_b, if_b) or elects(oa["network"]) != elects(ob["network"]):
            continue
        adj = areas.setdefault(oa["area"], {d["name"]: [] for d in devices})
        adj[dev_a["name"]].append((dev_b["name"], if_a["name"], str(b.ip), _iface_cost(if_a)))
        adj[dev_b["name"]].append((dev_a["name"], if_b["name"], str(a.ip), _iface_cost(if_b)))
    return areas


def ospf_spf(source, adj):
    """Shortest paths from one device over the neighbour edges. Returns the cost
    to each device and, for each, the first hops on a shortest path; every
    equal-cost shortest path contributes its first hop so they are all kept."""
    dist = {source: 0}
    firsthop = {source: []}
    queue = [(0, source)]
    while queue:
        d, u = heapq.heappop(queue)
        if d > dist[u]:
            continue
        for neighbour, egress, nexthop, weight in adj[u]:
            nd = d + weight
            via = [(egress, nexthop)] if u == source else list(firsthop[u])
            if neighbour not in dist or nd < dist[neighbour]:
                dist[neighbour] = nd
                firsthop[neighbour] = list(via)
                heapq.heappush(queue, (nd, neighbour))
            elif nd == dist[neighbour]:
                for hop in via:
                    if hop not in firsthop[neighbour]:
                        firsthop[neighbour].append(hop)
    return dist, firsthop


def _better(table, key, cost, net, hops):
    """Keep the cheapest entry for a network, and the next hops of equal ones."""
    if key not in table or cost < table[key][0]:
        table[key] = [cost, net, list(hops)]
    elif cost == table[key][0]:
        table[key][2] += [h for h in hops if h not in table[key][2]]


def ospf_routes(dev, devices, links):
    """OSPF routes of one device as {network: [cost, network, next hops]}.

    Within an area the shortest path decides. Between areas traffic passes area
    0: a border router (one in area 0 and in another area) tells each side the
    networks of the other. A path inside an area wins over one through another
    area, whatever the costs (RFC 2328, 11 and 16.2)."""
    areas = ospf_adjacency(devices, links)
    member, nets = {}, {}
    for other in devices:
        for iface in other["interfaces"].values():
            view = None if iface["shutdown"] or iface["vrf"] else ospf_view(other, iface)
            if view:
                member.setdefault(other["name"], set()).add(view["area"])
                for addr in iface["addresses"]:
                    if addr.version == 4:
                        nets.setdefault((other["name"], view["area"]), []).append((addr.network, _iface_cost(iface)))
    zero, done = "0.0.0.0", {}

    def inside(name, area):
        """(networks of the area, distance and first hops to each of its routers)"""
        if (name, area) not in done:
            adj = areas.get(area, {d["name"]: [] for d in devices})
            dist, first = ospf_spf(name, adj)
            table = {}
            for other in dist:
                for net, cost in nets.get((other, area), []):
                    _better(table, str(net), dist[other] + cost, net, first[other])
            done[(name, area)] = (table, dist, first)
        return done[(name, area)]

    borders = [n for n, a in member.items() if zero in a and len(a) > 1]

    def best(name):
        """Every network as this router sees it: its own areas, then the others by way of the borders."""
        own = {}
        for area in member.get(name, ()):
            for key, (cost, net, hops) in inside(name, area)[0].items():
                _better(own, key, cost, net, hops)
        far = {}
        if zero in member.get(name, ()):
            _table, dist, first = inside(name, zero)
            for border in borders:
                if border in dist and border != name:
                    for area in member[border] - {zero}:
                        for key, (cost, net, _hops) in inside(border, area)[0].items():
                            _better(far, key, dist[border] + cost, net, first[border])
        else:
            for area in member.get(name, ()):
                _table, dist, first = inside(name, area)
                for border in borders:
                    if border in dist:
                        for key, (cost, net, _hops) in best(border).items():
                            _better(far, key, dist[border] + cost, net, first[border])
        return dict(far, **own)

    return best(dev["name"])


def routing_table(dev, devices, links):
    """The routing table of one device, without the interfaces in a VRF.
    Connected networks have distance 0. Static routes are installed when their
    next hop can be reached through another route, the default route excepted,
    with the configured distance or 1. OSPF routes have distance 110 and the
    path cost as the metric, with equal-cost next hops kept. BGP routes and
    routes redistributed into OSPF are not computed. Each route carries its next
    hops as (egress interface, next hop address); a connected route carries the
    egress interface and no next hop. A route to Null0 has no next hop at all."""
    routes = []
    live = {}
    for iface in dev["interfaces"].values():
        if iface["shutdown"] or iface["vrf"]:
            continue
        live[iface["name"]] = iface
        for addr in iface["addresses"]:
            if addr.version == 4:
                routes.append({"net": addr.network, "ad": 0, "metric": 0, "kind": "connected",
                               "hops": [(iface["name"], None)]})
    for cost, net, hops in ospf_routes(dev, devices, links).values():
        if hops:
            routes.append({"net": net, "ad": 110, "metric": cost, "kind": "ospf", "hops": hops})
    waiting = [r for r in dev["static"] if r["net"].version == 4 and not r["vrf"]]
    while True:
        # a next hop may be reached through another static route, so go on until nothing is added
        ready = []
        for route in waiting:
            if route["egress"] and route["egress"].lower() in ("null0", "blackhole", "reject"):
                hops = []
            elif route["egress"]:
                if route["egress"] not in live:
                    continue
                hops = [(route["egress"], route["nexthop"])]
            else:
                via = lookup([r for r in routes if r["net"].prefixlen], ipaddress.ip_address(route["nexthop"]))
                if via is None or not via["hops"]:
                    continue
                hops = [(egress, hop or route["nexthop"]) for egress, hop in via["hops"]]
            ready.append(route)
            routes.append({"net": route["net"], "ad": route["distance"], "metric": 0, "kind": "static", "hops": hops})
        waiting = [r for r in waiting if r not in ready]
        if not ready:
            break
    # several static routes of one distance to one network share the traffic
    merged, seen = [], {}
    for route in routes:
        key = (route["net"], route["ad"], route["kind"])
        if route["kind"] == "static" and key in seen:
            seen[key]["hops"] += [h for h in route["hops"] if h not in seen[key]["hops"]]
        else:
            seen[key] = route
            merged.append(route)
    return merged


def lookup(routes, dst_ip):
    """The best route for an address: longest prefix first, then lowest distance,
    then lowest metric. Returns the route or None."""
    ip = dst_ip if isinstance(dst_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(dst_ip)
    best, best_key = None, None
    for route in routes:
        if ip.version == route["net"].version and ip in route["net"]:
            key = (route["net"].prefixlen, -route["ad"], -route["metric"])
            if best_key is None or key > best_key:
                best, best_key = route, key
    return best


def _line_text(seq, action="deny", skipped=0):
    text = " line %d" % seq if seq is not None else " (the deny at the end of the list)" if action == "deny" else " (the list has no entry)"
    return text + (" (%d line(s) before it are not modelled)" % skipped if skipped else "")


def owner_maps(devices):
    """Address to device, and address to (device, interface), for live IPv4
    addresses only."""
    owner, owner_iface = {}, {}
    for dev in devices:
        for iface in dev["interfaces"].values():
            if iface["shutdown"] or iface["vrf"]:
                continue
            for addr in iface["addresses"]:
                if addr.version == 4:
                    owner[str(addr.ip)] = dev
                    owner_iface[str(addr.ip)] = (dev, iface)
    return owner, owner_iface


def device_addresses(dev):
    return [str(a.ip) for i in dev["interfaces"].values() if not i["shutdown"]
            for a in i["addresses"] if a.version == 4]


def target_address(dev):
    """A loopback address when there is one, otherwise the first address."""
    loop = [a for i in dev["interfaces"].values() if not i["shutdown"] and i["name"].lower().startswith("lo")
            for a in i["addresses"] if a.version == 4]
    if loop:
        return str(loop[0].ip)
    other = device_addresses(dev)
    return other[0] if other else None


def trace(devices, links, source_name, destination, proto="ip", dport=None, sport=None, source_address=None):
    """Follow the routing tables from a device to a destination address, hop by
    hop, applying the outbound list on each egress interface and the inbound
    list on each ingress interface. A packet with an address of the first device
    was made there, and a router does not filter its own packets on the way out;
    with another source address it only passes through. Returns a dict describing the end state and
    a human-readable log. End states: delivered, dropped, no route, loop, or
    leaves (the next hop is on no device)."""
    by_name = {d["name"]: d for d in devices}
    if source_name not in by_name:
        raise AuditError("no device called %s" % clean(source_name))
    try:
        dst_obj = ipaddress.ip_address(destination)
    except ValueError:
        raise AuditError("%s is not an address" % clean(destination))
    if dst_obj.version != 4:
        raise AuditError("trace follows IPv4 only")
    dst_int = int(dst_obj)
    owner, owner_iface = owner_maps(devices)
    tables = {d["name"]: routing_table(d, devices, links) for d in devices}
    if source_address is None:
        pick = [a for i in by_name[source_name]["interfaces"].values() if not i["shutdown"]
                and i["name"].lower().startswith("lo") for a in i["addresses"] if a.version == 4]
        if not pick:
            pick = [ipaddress.ip_interface("%s/32" % x) for x in device_addresses(by_name[source_name])]
        source_address = str(pick[0].ip) if pick else "0.0.0.0"
    try:
        src_int = int(ipaddress.ip_address(source_address))
    except ValueError:
        raise AuditError("%s is not an address" % clean(source_address))
    log = []
    cur = by_name[source_name]
    visited = [cur["name"]]
    while True:
        if str(dst_obj) in device_addresses(cur):
            log.append("delivered at %s" % cur["name"])
            return {"result": "delivered", "device": cur["name"], "log": log}
        route = lookup(tables[cur["name"]], dst_obj)
        if route is None:
            log.append("%s: no route to %s" % (cur["name"], destination))
            return {"result": "no route", "device": cur["name"], "log": log}
        if not route["hops"]:
            log.append("%s: %s route %s discards the packet" % (cur["name"], route["kind"], route["net"]))
            return {"result": "discarded", "device": cur["name"], "net": str(route["net"]), "log": log}
        egress_name, nexthop = route["hops"][0]
        nexthop_ip = str(dst_obj) if nexthop is None else nexthop
        egress_if = cur["interfaces"].get(egress_name)
        log.append("%s: %s route %s, next hop %s via %s" % (
            cur["name"], route["kind"], route["net"], nexthop_ip, egress_name))
        if egress_if and egress_if["acl_out"] and str(source_address) not in (device_addresses(cur) if len(visited) == 1 else ()):
            action, seq, skipped = acl_eval(cur["acls"].get(egress_if["acl_out"], []), proto, src_int, dst_int, dport)
            log.append("    out %s on %s: %s%s" % (egress_if["acl_out"], egress_name, action, _line_text(seq, action, skipped)))
            if action == "deny":
                return {"result": "dropped", "device": cur["name"], "list": egress_if["acl_out"],
                        "direction": "out", "seq": seq, "log": log}
        far = owner.get(nexthop_ip)
        if far is None:
            log.append("%s: next hop %s is on no device: leaves the modelled network" % (cur["name"], nexthop_ip))
            return {"result": "leaves", "device": cur["name"], "nexthop": nexthop_ip, "log": log}
        in_dev, in_if = owner_iface[nexthop_ip]
        if in_if["acl_in"]:
            action, seq, skipped = acl_eval(far["acls"].get(in_if["acl_in"], []), proto, src_int, dst_int, dport)
            log.append("    in %s on %s %s: %s%s" % (in_if["acl_in"], far["name"], in_if["name"], action, _line_text(seq, action, skipped)))
            if action == "deny":
                return {"result": "dropped", "device": far["name"], "list": in_if["acl_in"],
                        "direction": "in", "seq": seq, "log": log}
        if far["name"] in visited:
            visited.append(far["name"])
            log.append("loop: %s" % " -> ".join(visited))
            return {"result": "loop", "devices": visited, "log": log}
        visited.append(far["name"])
        cur = far


def trace_reason(result):
    kind = result["result"]
    if kind == "delivered":
        return "delivered at %s" % result["device"]
    if kind == "no route":
        return "no route at %s" % result["device"]
    if kind == "discarded":
        return "discarded at %s by the route %s" % (result["device"], result["net"])
    if kind == "loop":
        return "forwarding loop %s" % " -> ".join(result["devices"])
    if kind == "leaves":
        return "leaves the network at %s (next hop %s)" % (result["device"], result["nexthop"])
    return "dropped at %s by %s %s%s" % (result["device"], result["list"], result["direction"], _line_text(result["seq"]))


def reachability(devices, links):
    """For every ordered pair, whether the first device can reach the second's
    loopback (or first address). Returns a list of (source, destination, ok,
    reason)."""
    rows = []
    for src in devices:
        for dst in devices:
            if src is dst:
                continue
            target = target_address(dst)
            if target is None:
                rows.append((src["name"], dst["name"], False, "%s has no IPv4 address" % dst["name"]))
                continue
            result = trace(devices, links, src["name"], target)
            rows.append((src["name"], dst["name"], result["result"] == "delivered", trace_reason(result)))
    return rows


def test_acl(dev, name, spec):
    """Evaluate one packet against a named list. spec is 'PROTO SRC DST [DPORT]'
    with SRC and DST single addresses. Returns (action, seq, skipped)."""
    entries = dev["acls"].get(name)
    if entries is None:
        raise AuditError("%s has no access-list %s" % (dev["name"], clean(name)))
    parts = spec.split()
    if len(parts) < 3:
        raise AuditError("the packet needs at least PROTO SRC DST")
    try:
        src_int = int(ipaddress.ip_address(parts[1]))
        dst_int = int(ipaddress.ip_address(parts[2]))
    except ValueError:
        raise AuditError("SRC and DST must be addresses")
    dport = None
    if len(parts) > 3:
        if not parts[3].isdigit():
            raise AuditError("the destination port must be a number")
        dport = int(parts[3])
    return acl_eval(entries, parts[0], src_int, dst_int, dport)


def format_routes(dev, devices, links):
    routes = routing_table(dev, devices, links)
    out = ["routes for %s:" % dev["name"]]
    for route in sorted(routes, key=lambda r: (r["net"].version, int(r["net"].network_address),
                                               r["net"].prefixlen, r["ad"], r["metric"])):
        hops = ", ".join(("%s via %s" % (nexthop, egress)) if nexthop else ("directly connected, %s" % egress)
                         for egress, nexthop in route["hops"]) or "discards (Null0)"
        if route["kind"] == "ospf":
            out.append("    %-18s [%d/%d] %s %s" % (route["net"], route["ad"], route["metric"], route["kind"], hops))
        else:
            out.append("    %-18s [%d] %s %s" % (route["net"], route["ad"], route["kind"], hops))
    out.append("    BGP routes are not computed.")
    told = ["%s (%s)" % (d["name"], ", ".join(sorted(set(d["redistributed"])))) for d in devices if d["redistributed"]]
    if told:
        out.append("    Missing here: what these devices add to OSPF from elsewhere: %s." % "; ".join(told))
    if any(i["vrf"] for i in dev["interfaces"].values()):
        out.append("    Interfaces in a VRF are left out.")
    return out


def build_parser():
    p = argparse.ArgumentParser(prog="netaudit.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paths", nargs="*", help="configuration files, or folders of them")
    p.add_argument("--links", action="store_true", help="also list the layer-3 links that were found")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--routes", nargs="?", const="*", metavar="DEVICE",
                   help="print the routing table of one device, or of every device")
    p.add_argument("--trace", nargs=2, metavar=("SOURCE", "DESTINATION"),
                   help="follow the model from a device to a destination address")
    p.add_argument("--proto", default="ip", help="trace packet protocol (tcp, udp, icmp, or ip)")
    p.add_argument("--dport", type=int, default=None, help="trace packet destination port")
    p.add_argument("--sport", type=int, default=None, help="trace packet source port")
    p.add_argument("--source-address", default=None, help="trace packet source address")
    p.add_argument("--reach", action="store_true", help="say which devices can reach which others")
    p.add_argument("--test-acl", nargs=3, metavar=("DEVICE", "NAME", "PACKET"),
                   help="evaluate one 'PROTO SRC DST [DPORT]' packet against a named list")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.paths:
        parser.error("give configuration files or a folder")
    try:
        devices = load(args.paths)
        links, findings = audit(devices)
        by_name = {d["name"]: d for d in devices}
        if args.routes is not None:
            chosen = devices if args.routes == "*" else [by_name.get(args.routes)]
            if chosen == [None]:
                raise AuditError("no device called %s" % args.routes)
            for dev in chosen:
                for row in format_routes(dev, devices, links):
                    print(row)
            return 0
        if args.trace is not None:
            result = trace(devices, links, args.trace[0], args.trace[1], proto=args.proto,
                           dport=args.dport, sport=args.sport, source_address=args.source_address)
            for row in result["log"]:
                print(row)
            print("result: %s" % trace_reason(result))
            return 0
        if args.reach:
            rows = reachability(devices, links)
            failed = [r for r in rows if not r[2]]
            for src, dst, ok, reason in rows:
                print("%s -> %s: %s" % (src, dst, "reachable" if ok else "UNREACHABLE (%s)" % reason))
            print("%d of %d ordered pair(s) fail" % (len(failed), len(rows)))
            return 0
        if args.test_acl is not None:
            dev = by_name.get(args.test_acl[0])
            if dev is None:
                raise AuditError("no device called %s" % args.test_acl[0])
            action, seq, skipped = test_acl(dev, args.test_acl[1], args.test_acl[2])
            note = "" if not skipped else " (%d entry/entries could not be modelled and were skipped)" % skipped
            print("%s%s%s" % (action, _line_text(seq, action), note))
            return 0
    except AuditError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"devices": [d["name"] for d in devices], "links": link_rows(links),
                          "findings": [{"severity": s, "check": c, "text": t} for s, c, t in findings]}, sort_keys=True))
        return 0
    print("%d device(s), %d layer-3 link(s)" % (len(devices), len(links)))
    if args.links:
        for a, b, net in link_rows(links):
            print("    %s - %s (%s)" % (a, b, net))
    for severity, check, text in findings:
        print("[%s] %s: %s" % (severity, check, text))
    serious = sum(1 for f in findings if f[0] != "INFO")
    print("%d problem(s) and warning(s), %d note(s)" % (serious, len(findings) - serious))
    return 0


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def ios(name, lo, links, asn=None, peers=(), extra_if="", extra_ospf="", extra=""):
        out = ["hostname %s" % name, "!", "interface Loopback0", " ip address %s 255.255.255.255" % lo, "!"]
        for n, (addr, mask) in enumerate(links):
            out += ["interface GigabitEthernet0/%d" % n, " ip address %s %s" % (addr, mask), " no shutdown"]
            if n == 0 and extra_if:
                out += [" " + x for x in extra_if.split(";")]
            out += ["!"]
        out += ["router ospf 1", " router-id %s" % lo, " network 10.0.0.0 0.255.255.255 area 0"]
        out += [" " + x for x in extra_ospf.split(";") if x] + ["!"]
        if asn:
            out += ["router bgp %d" % asn] + [" neighbor %s remote-as %d" % p for p in peers] + ["!"]
        out += [extra, "line vty 0 4", " login local", "!"]
        return "\n".join(out) + "\n"

    def findings_of(configs):
        devices = [parse_config(text, "x%d" % i) for i, text in enumerate(configs)]
        links, found = audit(devices)
        return links, found, sorted(set(c for _s, c, _t in found))

    good = [ios("r1", "10.0.0.1", [("10.1.12.1", "255.255.255.252")], 65001, [("10.1.12.2", 65002)]),
            ios("r2", "10.0.0.2", [("10.1.12.2", "255.255.255.252")], 65002, [("10.1.12.1", 65001)])]
    links, found, kinds = findings_of(good)
    check("a sound pair has one link and no finding", len(links) == 1 and not found, repr(found))
    check("link listing", link_rows(links) == [("r1 GigabitEthernet0/0", "r2 GigabitEthernet0/0", "10.1.12.0/30")], repr(link_rows(links)))

    def broken(**change):
        base = dict(name="r2", lo="10.0.0.2", links=[("10.1.12.2", "255.255.255.252")], asn=65002, peers=[("10.1.12.1", 65001)])
        base.update(change)
        return findings_of([good[0], ios(**base)])

    for label, change, check_id, words in (
            ("mtu", dict(extra_if="mtu 9000"), "mtu.mismatch", "MTU 1500 against 9000"),
            ("hello timer", dict(extra_if="ip ospf hello-interval 30;ip ospf dead-interval 40"), "ospf.session", "hello interval 10 s against 30 s"),
            ("dead timer", dict(extra_if="ip ospf dead-interval 120"), "ospf.session", "dead interval 40 s against 120 s"),
            ("dead timer follows hello", dict(extra_if="ip ospf hello-interval 5"), "ospf.session", "hello interval 10 s against 5 s"),
            ("network type", dict(extra_if="ip ospf network point-to-point"), "ospf.network_type", "network type broadcast against point-to-point"),
            ("network type with other timers", dict(extra_if="ip ospf network non-broadcast"), "ospf.session", "hello interval 10 s against 30 s"),
            ("area", dict(extra_if="ip ospf 1 area 1"), "ospf.session", "area 0.0.0.0 against 0.0.0.1"),
            ("passive one side", dict(extra_ospf="passive-interface GigabitEthernet0/0"), "ospf.session", "passive on r2 only"),
            ("passive default", dict(extra_ospf="passive-interface default"), "ospf.session", "passive on r2 only"),
            ("passive default with exception", dict(extra_ospf="passive-interface default;no passive-interface GigabitEthernet0/0"), None, ""),
            ("duplicate router id", dict(lo="10.0.0.1"), "ospf.router_id", "router ID 10.0.0.1 is used by r1 and r2"),
            ("mask", dict(links=[("10.1.12.2", "255.255.255.0")]), "address.mask", "same wire, different subnet mask"),
            ("duplicate address", dict(links=[("10.1.12.1", "255.255.255.252")], peers=[]), "address.duplicate",
             "10.1.12.1 is configured on r1 GigabitEthernet0/0 and r2 GigabitEthernet0/0"),
            ("bgp wrong as", dict(peers=[("10.1.12.1", 65009)]), "bgp.as_mismatch", "r2 neighbor 10.1.12.1 expects AS 65009 but r1 is AS 65001"),
            ("bgp no statement back", dict(peers=[]), "bgp.half_open", "r1 neighbor 10.1.12.2: r2 has no neighbor statement pointing back"),
            ("bgp not running", dict(asn=None), "bgp.half_open", "r1 neighbor 10.1.12.2: r2 runs no BGP"),
            ("bgp outside the set", dict(peers=[("10.1.12.1", 65001), ("198.51.100.1", 64999)]), "bgp.outside", "belongs to no device in this set"),
            ("undefined route-map", dict(extra="router bgp 65002\n neighbor 10.1.12.1 route-map RM-IN in\n!"), "reference.undefined",
             "route-map RM-IN is used by neighbor 10.1.12.1 but never defined"),
            ("unused prefix-list", dict(extra="ip prefix-list PL-X seq 5 permit 10.0.0.0/8"), "reference.unused", "prefix-list PL-X is defined but never used"),
            ("route-map chain", dict(extra="ip prefix-list PL seq 5 permit 10.0.0.0/8\nroute-map RM permit 10\n match ip address prefix-list PL\n!\n"
                                     "router bgp 65002\n neighbor 10.1.12.1 route-map RM in\n!"), None, ""),
            ("shutdown end", dict(extra_if="shutdown"), "bgp.outside", "")):
        links, found, kinds = broken(**change)
        texts = " | ".join(t for _s, _c, t in found)
        if check_id is None:
            check("no finding: " + label, not [f for f in found if f[0] != "INFO"], texts)
        else:
            check("finding: " + label, check_id in kinds and words in texts, texts)
    links, found, kinds = findings_of([good[0], good[1].replace(" login local", " no login")])
    check("vty without login", "access.vty" in kinds, repr(found))
    links, found, kinds = findings_of([good[0], good[1].replace("line vty 0 4\n login local\n", "line vty 0 4\n transport input ssh\n")])
    check("a vty without a word about login asks for the password", "access.vty" not in kinds, repr(found))

    # ---- forms of real configurations
    def kinds_of(extra, base=good[1]):
        found = findings_of([good[0], base + extra])[1]
        return [(c, t) for _s, c, t in found if c not in ("parse.ignored",)]

    check("addresses that are not in the configuration", kinds_of("interface Gi0/8\n ip address dhcp\n!\ninterface Gi0/9\n ip address negotiated\n") == [])
    check("the most specific network statement gives the area", ospf_view(parse_config(
        "interface eth0\n ip address 10.1.0.1 255.255.0.0\nrouter ospf 1\n network 10.1.0.0 0.0.255.255 area 1\n network 0.0.0.0 255.255.255.255 area 0\n", "x"),
        {"addresses": [ipaddress.ip_interface("10.1.0.1/16")], "area": None, "passive": None, "name": "eth0", "hello": None, "dead": None,
         "network": None})["area"] == "0.0.0.1")
    got = kinds_of("route-map RM permit 10\n match ip address PL-A 20\n match community CL exact-match\n!\nip community-list standard CL permit 1:1\n"
                   "access-list 20 permit any\naccess-list 30 permit any\nsnmp-server community x RO 30\naccess-list 31 permit any\n"
                   "router ospf 1\n redistribute static subnets route-map RM\n redistribute connected route-map RM-NONE\n!\n")
    check("names used in other commands", [t.split(": ", 1)[1].split(" is ")[0] for _c, t in got]
          == ["access-list PL-A", "route-map RM-NONE", "access-list 31"], repr(got))
    for word, asn, ok in (("external", 65002, True), ("internal", 65002, False), ("internal", 65001, True), ("external", 65001, False), ("0.65001", 65002, True)):
        pair = [ios("r1", "10.0.0.1", [("10.1.12.1", "255.255.255.252")], 65001, [("10.1.12.2", asn)]),
                ios("r2", "10.0.0.2", [("10.1.12.2", "255.255.255.252")], asn, [("10.1.12.1", 65001)]).replace("remote-as 65001", "remote-as " + word)]
        got = findings_of(pair)[1]
        check("remote-as %s with AS %d" % (word, asn), ("bgp.as_mismatch" not in [c for _s, c, _t in got]) is ok and "no remote AS" not in repr(got), repr(got))
    local = ["hostname q%d\ninterface eth0\n ipv6 address fe80::1/64\n ipv6 address 2001:db8::%d/64\n" % (i, i) for i in (1, 2)]
    links, found, kinds = findings_of(local)
    check("the same link-local address on two devices is normal", not found and len(links) == 1, repr(found))

    # FRR style: prefix lengths, interface-level OSPF, area written as a number or dotted
    frr = ["hostname f%d\n!\ninterface eth0\n ip address 10.2.0.%d/31\n ip ospf area %s\n%s!\ninterface lo\n ip address 10.9.9.%d/32\n"
           " ip ospf area 0\n!\nrouter ospf\n ospf router-id 10.9.9.%d\n!\n" % (i, i, area, more, i, i)
           for i, area, more in ((0, "0", ""), (1, "0.0.0.0", ""))]
    links, found, kinds = findings_of(frr)
    check("frr style pair", len(links) == 1 and not [f for f in found if f[0] != "INFO"], repr(found))
    links, found, kinds = findings_of([frr[0], frr[1].replace("ip ospf area 0.0.0.0", "ip ospf area 0.0.0.5")])
    check("frr style area mismatch", "ospf.session" in kinds, repr(found))
    links, found, kinds = findings_of([frr[0], frr[1].replace(" ip ospf area 0.0.0.0\n", "")])
    check("ospf on one end only", "ospf.one_side" in kinds, repr(found))
    check("area forms", area_text("0") == area_text("0.0.0.0") == "0.0.0.0" and area_text("51") == "0.0.0.51")

    with tempfile.TemporaryDirectory() as tmp:
        folder = os.path.join(tmp, "configs")
        os.mkdir(folder)
        for i, text in enumerate(good):
            with open(os.path.join(folder, "r%d.cfg" % (i + 1)), "w", encoding="utf-8") as fh:
                fh.write(text)
        code, out, err = run(folder, "--links")
        check("folder of configs", code == 0 and "2 device(s), 1 layer-3 link(s)" in out
              and "r1 GigabitEthernet0/0 - r2 GigabitEthernet0/0 (10.1.12.0/30)" in out
              and "0 problem(s) and warning(s), 0 note(s)" in out, out + err)
        bad_path = os.path.join(tmp, "bad.cfg")
        with open(bad_path, "w", encoding="utf-8") as fh:
            fh.write(ios("r2", "10.0.0.2", [("10.1.12.2", "255.255.255.252")], 65002, [("10.1.12.1", 65001)], extra_if="mtu 9000"))
        code, out, err = run(os.path.join(folder, "r1.cfg"), bad_path, "--json")
        doc = json.loads(out) if code == 0 else {}
        check("--json", doc.get("devices") == ["r1", "r2"] and [f["check"] for f in doc.get("findings", [])] == ["mtu.mismatch"], out + err)

        def put(name, text):
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            return path

        os.mkdir(os.path.join(tmp, "empty"))
        for label, argv, want in (
                ("missing file", [os.path.join(tmp, "none.cfg")], "cannot read"),
                ("empty file", [put("e.cfg", "")], "is empty"),
                ("empty folder", [os.path.join(tmp, "empty")], "holds no files"),
                ("not a configuration", [put("n.cfg", "hello\nworld\n")], "holds no interface"),
                ("bad address", [put("b.cfg", "interface eth0\n ip address 10.0.0.300/24\n")], "cannot read"),
                ("same device twice", [os.path.join(folder, "r1.cfg"), put("again.cfg", good[0])], "two files describe")):
            code, out, err = run(*argv)
            check("bad input: " + label, code == 1 and want in err, "%r %r" % (code, err))
        code, out, err = run()
        check("no path", code == 2)
        hostile = parse_config("hostname r\x1b[2J\ninterface eth0\n ip address 10.0.0.1/24\n", "x")
        check("control bytes in names are made safe", hostile["name"] == "r.[2J")

    # ---- routes, traceroute, reachability, access-list analysis ----
    # A square of four routers r1-r2-r3-r4 with every side cost 10 and one
    # cheaper diagonal r1-r3 cost 5. From r2: r1 and r3 are one hop (10); r4 is
    # two hops either way (r2-r1-r4 = 20 and r2-r3-r4 = 20), so r4 is an
    # equal-cost pair. A loopback adds its own interface cost 10 to the path.
    def sq_rtr(name, lo, ifaces, costs):
        out = ["hostname %s" % name, "!", "interface Loopback0",
               " ip address %s 255.255.255.255" % lo, "!"]
        for ifn, addr in ifaces:
            out += ["interface %s" % ifn, " ip address %s 255.255.255.252" % addr, " no shutdown"]
            if ifn in costs:
                out += [" ip ospf cost %d" % costs[ifn]]
            out += ["!"]
        out += ["router ospf 1", " router-id %s" % lo,
                " network 10.0.0.0 0.255.255.255 area 0", "!"]
        return "\n".join(out) + "\n"

    square = {
        "r1": sq_rtr("r1", "10.0.0.1", [("Gi0/0", "10.1.12.1"), ("Gi0/1", "10.1.14.2"), ("Gi0/2", "10.1.13.1")], {"Gi0/2": 5}),
        "r2": sq_rtr("r2", "10.0.0.2", [("Gi0/0", "10.1.12.2"), ("Gi0/1", "10.1.23.1")], {}),
        "r3": sq_rtr("r3", "10.0.0.3", [("Gi0/0", "10.1.23.2"), ("Gi0/1", "10.1.34.1"), ("Gi0/2", "10.1.13.2")], {"Gi0/2": 5}),
        "r4": sq_rtr("r4", "10.0.0.4", [("Gi0/0", "10.1.34.2"), ("Gi0/1", "10.1.14.1")], {}),
    }
    sq_devs = [parse_config(square[n], n) for n in ("r1", "r2", "r3", "r4")]
    sq_links, _sq_found = audit(sq_devs)
    r2_routes = format_routes(sq_devs[1], sq_devs, sq_links)
    joined = "\n".join(r2_routes)
    # r2 -> 10.0.0.4/32: metric 20 (two hops) + 10 (loopback) = 30, two next hops.
    r4_line = [row for row in r2_routes if row.strip().startswith("10.0.0.4/32")]
    check("routes: equal-cost OSPF pair", bool(r4_line) and "[110/30]" in r4_line[0]
          and "10.1.12.1 via Gi0/0" in r4_line[0] and "10.1.23.2 via Gi0/1" in r4_line[0], joined)
    # r2 -> 10.0.0.3/32: one hop (10) + loopback (10) = 20.
    check("routes: single OSPF path cost", any(row.strip().startswith("10.0.0.3/32") and "[110/20]" in row for row in r2_routes), joined)
    check("routes: connected is distance 0", any("10.1.12.0/30" in row and "[0] connected" in row for row in r2_routes), joined)
    check("routes: BGP is named as not computed", "BGP routes are not computed." in joined, joined)

    with tempfile.TemporaryDirectory() as tmp2:
        def put2(name, text):
            path = os.path.join(tmp2, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            return path

        sq_dir = os.path.join(tmp2, "sq")
        os.mkdir(sq_dir)
        for n in square:
            with open(os.path.join(sq_dir, n + ".cfg"), "w", encoding="utf-8") as fh:
                fh.write(square[n])
        code, out, err = run(sq_dir, "--routes", "r2")
        check("--routes one device", code == 0 and "routes for r2:" in out and "10.0.0.4/32" in out and "[110/30]" in out, out + err)
        code, out, err = run(sq_dir, "--routes")
        check("--routes every device", code == 0 and "routes for r1:" in out and "routes for r4:" in out, out + err)
        # r2 -> r4 loopback follows r2-r1-r4 (first equal-cost hop) and is delivered.
        code, out, err = run(sq_dir, "--trace", "r2", "10.0.0.4")
        check("--trace delivered", code == 0 and "delivered at r4" in out, out + err)
        code, out, err = run(sq_dir, "--reach")
        check("--reach square all reachable", code == 0 and "0 of 12 ordered pair(s) fail" in out, out + err)
        code, out, err = run(sq_dir, "--trace", "r2", "nonsense")
        check("--trace bad address exits 1", code == 1 and "is not an address" in err, "%r %r" % (code, err))
        code, out, err = run(sq_dir, "--routes", "r9")
        check("--routes unknown device exits 1", code == 1 and "no device called r9" in err, "%r %r" % (code, err))

        # Pair ra-rb, OSPF so loopbacks are learned. ra filters eth0: BLOCK (in)
        # drops anything from rb's loopback; OUTB (out) drops telnet. ra also has
        # a static route whose next hop sits in a connected network but on no
        # device, so following it leaves the modelled network.
        ra = ("hostname ra\n!\ninterface Loopback0\n ip address 10.9.0.1 255.255.255.255\n ip ospf area 0\n!\n"
              "interface eth0\n ip address 10.0.0.1 255.255.255.252\n no shutdown\n ip ospf area 0\n"
              " ip access-group BLOCK in\n ip access-group OUTB out\n!\n"
              "interface eth1\n ip address 10.0.1.1 255.255.255.0\n no shutdown\n!\n"
              "ip access-list extended BLOCK\n deny ip host 10.9.0.2 any\n permit ip any any\n!\n"
              "ip access-list extended OUTB\n deny tcp any any eq 23\n permit ip any any\n!\n"
              "ip route 203.0.113.0 255.255.255.0 10.0.1.9\n"
              "router ospf 1\n router-id 10.9.0.1\n!\n")
        rb = ("hostname rb\n!\ninterface Loopback0\n ip address 10.9.0.2 255.255.255.255\n ip ospf area 0\n!\n"
              "interface eth0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\n ip ospf area 0\n!\n"
              "router ospf 1\n router-id 10.9.0.2\n!\n")
        ra_path, rb_path = put2("ra.cfg", ra), put2("rb.cfg", rb)
        code, out, err = run(ra_path, rb_path, "--trace", "ra", "10.9.0.2")
        check("--trace deliver over the pair", code == 0 and "delivered at rb" in out, out + err)
        # rb -> ra loopback: dropped inbound on ra by BLOCK line 1 (source is rb's loopback).
        code, out, err = run(ra_path, rb_path, "--trace", "rb", "10.9.0.1")
        check("--trace dropped inbound", code == 0 and "dropped at ra by BLOCK in line 1" in out, out + err)
        # the same telnet started on ra itself passes: a router does not filter its own packets on the way out
        code, out, err = run(ra_path, rb_path, "--trace", "ra", "10.9.0.2",
                             "--proto", "tcp", "--dport", "23", "--source-address", "10.9.0.1")
        check("--trace own packets are not filtered outbound", code == 0 and "delivered at rb" in out, out + err)
        # telnet of a host behind ra: dropped outbound on ra by OUTB line 1 (tcp eq 23).
        code, out, err = run(ra_path, rb_path, "--trace", "ra", "10.9.0.2",
                             "--proto", "tcp", "--dport", "23", "--source-address", "10.0.1.50")
        check("--trace dropped outbound", code == 0 and "dropped at ra by OUTB out line 1" in out, out + err)
        code, out, err = run(ra_path, rb_path, "--trace", "ra", "192.0.2.7")
        check("--trace no route", code == 0 and "no route at ra" in out, out + err)
        code, out, err = run(ra_path, rb_path, "--trace", "ra", "203.0.113.5")
        check("--trace leaves the network", code == 0 and "leaves the modelled network" in out
              and "leaves the network at ra" in out, out + err)
        # ra -> rb reachable; rb -> ra blocked inbound, so one ordered pair fails.
        code, out, err = run(ra_path, rb_path, "--reach")
        check("--reach one pair fails", code == 0 and "1 of 2 ordered pair(s) fail" in out
              and "rb -> ra: UNREACHABLE" in out, out + err)

        # Two routers whose static routes for one prefix point at each other.
        la = ("hostname la\n!\ninterface eth0\n ip address 10.0.0.1 255.255.255.252\n no shutdown\n!\n"
              "ip route 203.0.113.0 255.255.255.0 10.0.0.2\n")
        lb = ("hostname lb\n!\ninterface eth0\n ip address 10.0.0.2 255.255.255.252\n no shutdown\n!\n"
              "ip route 203.0.113.0 255.255.255.0 10.0.0.1\n")
        la_path, lb_path = put2("la.cfg", la), put2("lb.cfg", lb)
        code, out, err = run(la_path, lb_path, "--trace", "la", "203.0.113.9")
        check("--trace loop", code == 0 and "forwarding loop la -> lb -> la" in out, out + err)
        _ll, lfound, lkinds = findings_of([la, lb])
        check("route.loop finding", "route.loop" in lkinds, repr(lfound))
        _nl, nfound, nkinds = findings_of([good[0], good[1]])
        check("no route.loop on a sound pair", "route.loop" not in nkinds, repr(nfound))

        # One extended list with a shadowed deny (opposite action, WARNING), a
        # shadowed permit (same action, INFO) and a partly overlapping entry that
        # must NOT be reported. A second list carries a non-contiguous wildcard
        # (second and fourth octets free). A third holds an entry with a trailing
        # token the model does not represent. A numbered extended list is parsed.
        fw = ("hostname fw\n!\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n!\n"
              "ip access-list extended FILTER\n"
              " deny ip 10.1.0.0 0.0.255.255 any\n"
              " permit ip 10.1.5.0 0.0.0.255 any\n"
              " permit tcp any any eq 80\n"
              " permit tcp 10.2.0.0 0.0.0.255 any eq 80\n"
              " permit tcp 10.3.0.0 0.0.0.255 any\n"
              " deny ip any any\n!\n"
              "ip access-list extended NC\n"
              " permit ip 10.0.1.0 0.255.0.255 any\n!\n"
              "ip access-list extended UM\n"
              " permit tcp any any eq 80 fragments\n"
              " permit ip any any\n!\n"
              "access-list 100 permit tcp any any eq 22\n"
              "access-list 100 deny ip any any\n")
        fw_dev = parse_config(fw, "fw")
        _fl, ffound, fkinds = findings_of([fw])
        shadow = [t for _s, c, t in ffound if c == "acl.shadowed"]
        warn_shadow = [t for s, c, t in ffound if c == "acl.shadowed" and s == "WARNING"]
        info_shadow = [t for s, c, t in ffound if c == "acl.shadowed" and s == "INFO"]
        check("acl.shadowed opposite action is a WARNING", any("line 2" in t for t in warn_shadow), repr(shadow))
        check("acl.shadowed same action is a note", any("line 4" in t for t in info_shadow), repr(shadow))
        check("partial overlap is not reported shadowed", not any("line 5" in t for t in shadow), repr(shadow))
        check("acl.not_modelled is reported", "acl.not_modelled" in fkinds, repr(ffound))
        # test-acl: www packet matches the broad permit at FILTER line 3.
        check("test-acl permit line", test_acl(fw_dev, "FILTER", "tcp 10.9.9.9 192.0.2.4 80") == ("permit", 3, 0))
        check("test-acl deny line", test_acl(fw_dev, "FILTER", "ip 10.1.5.9 192.0.2.4") == ("deny", 1, 0))
        # Non-contiguous wildcard 0.255.0.255 fixes octet 1 and octet 3 only.
        check("non-contiguous wildcard matches", test_acl(fw_dev, "NC", "ip 10.50.1.99 192.0.2.4") == ("permit", 1, 0))
        check("non-contiguous wildcard rejects", test_acl(fw_dev, "NC", "ip 10.50.2.99 192.0.2.4") == ("deny", None, 0))
        # The unmodelled entry is skipped, not read as permit, so the packet falls through to line 2.
        check("unmodelled entry is skipped in matching", test_acl(fw_dev, "UM", "tcp 10.0.0.9 192.0.2.4 80") == ("permit", 2, 1))
        check("numbered extended list parsed", test_acl(fw_dev, "100", "tcp 10.0.0.9 192.0.2.4 22") == ("permit", 1, 0))
        more = parse_config("interface eth0\n ip address 10.0.0.1/24\n ip access-group NONE in\nip access-list extended N\n 20 deny ip any any log\n"
                            " 10 permit tcp any any eq 22 log-input\n!\nip access-list extended EST\n permit tcp any any established\n!\n"
                            "access-list F seq 10 deny 10.0.0.0/8\naccess-list F seq 5 permit 10.1.0.0/16\naccess-list F seq 20 permit any\n"
                            "access-list G permit ip 10.1.0.0/16 any\n", "m")
        for name, spec, want in (("N", "tcp 10.0.0.9 192.0.2.4 22", ("permit", 10, 0)), ("N", "udp 10.0.0.9 192.0.2.4 22", ("deny", 20, 0)),
                                 ("EST", "tcp 10.0.0.9 192.0.2.4 22", ("deny", None, 0)), ("F", "ip 10.1.2.3 192.0.2.4", ("permit", 5, 0)),
                                 ("F", "ip 10.2.2.3 192.0.2.4", ("deny", 10, 0)), ("G", "ip 10.1.2.3 192.0.2.4", ("permit", 1, 0))):
            check("list %s, %s" % (name, spec), test_acl(more, name, spec) == want, repr(test_acl(more, name, spec)))
        check("a list that is not defined lets everything pass", acl_eval(more["acls"].get("NONE", []), "ip", 1, 2, None)[0] == "permit")

        # ---- static routes: exit interface, Null0, a next hop behind another route, two for one network
        st = parse_config("interface eth0\n ip address 10.0.0.1 255.255.255.0\ninterface eth1\n ip address 10.0.1.1 255.255.255.0\n vrf forwarding M\n"
                          "ip route 10.5.0.0 255.255.0.0 10.0.0.2\nip route 10.6.0.0 255.255.0.0 10.5.0.9\nip route 10.7.0.0 255.255.0.0 Null0\n"
                          "ip route 10.7.1.0 255.255.255.0 eth0 10.0.0.3 200 name x\nip route 10.8.0.0/16 10.0.0.4 eth0\nip route 10.9.0.0/16 10.0.1.9\n"
                          "ip route vrf M 10.10.0.0 255.255.0.0 10.0.1.9\nip route 0.0.0.0 0.0.0.0 10.0.0.2\nip route 0.0.0.0 0.0.0.0 10.0.0.3\nip route 10.11.0.0/16 172.16.0.1\n", "st")
        got = {str(r["net"]): (r["ad"], r["hops"]) for r in routing_table(st, [st], [])}
        check("static routes", got == {
            "10.0.0.0/24": (0, [("eth0", None)]), "10.5.0.0/16": (1, [("eth0", "10.0.0.2")]), "10.6.0.0/16": (1, [("eth0", "10.0.0.2")]),
            "10.7.0.0/16": (1, []), "10.7.1.0/24": (200, [("eth0", "10.0.0.3")]), "10.8.0.0/16": (1, [("eth0", "10.0.0.4")]),
            "0.0.0.0/0": (1, [("eth0", "10.0.0.2"), ("eth0", "10.0.0.3")])}, repr(got))
        check("a route to Null0 discards", trace([st], [], "st", "10.7.2.2")["result"] == "discarded")

        # ---- three areas in a row: 1 - 0 - 2, and a cheap link that only looks like a short cut
        def rtr(name, ifaces):
            return parse_config("hostname %s\n" % name + "".join(
                "interface %s\n ip address %s\n ip ospf area %s\n ip ospf cost %d\n" % x for x in ifaces) + "router ospf 1\n router-id %s\n" % ifaces[0][1].split("/")[0], name)

        multi = [rtr("a", [("lo0", "10.0.0.1/32", 1, 1), ("e0", "10.1.1.1/30", 1, 10), ("e9", "10.9.9.1/30", 1, 1)]),
                 rtr("b", [("lo0", "10.0.0.2/32", 0, 1), ("e0", "10.1.1.2/30", 1, 10), ("e1", "10.1.0.1/30", 0, 10)]),
                 rtr("c", [("lo0", "10.0.0.3/32", 0, 1), ("e0", "10.1.0.2/30", 0, 10), ("e1", "10.1.2.1/30", 2, 10)]),
                 rtr("d", [("lo0", "10.0.0.4/32", 2, 1), ("e0", "10.1.2.2/30", 2, 10), ("e9", "10.9.9.2/30", 2, 1)])]
        mlinks, mfound = audit(multi)
        got = {str(r["net"]): (r["metric"], r["hops"]) for r in routing_table(multi[0], multi, mlinks) if r["kind"] == "ospf"}
        check("routes across three areas", got.get("10.0.0.4/32") == (31, [("e0", "10.1.1.2")]) and got.get("10.0.0.3/32") == (21, [("e0", "10.1.1.2")]), repr(got))
        check("areas that do not touch area 0 exchange nothing", "10.0.0.4/32" not in [
            str(r["net"]) for r in routing_table(multi[0], [multi[0], multi[3]], audit([multi[0], multi[3]])[0])])
        for iface in multi[1]["interfaces"].values():
            if iface["name"] == "e0":
                iface["mtu"] = 9000
        check("no route over a link whose neighbours cannot form",
              not [r for r in routing_table(multi[0], multi, audit(multi)[0]) if r["kind"] == "ospf"])
        fw_path = put2("fw.cfg", fw)
        code, out, err = run(fw_path, "--test-acl", "fw", "FILTER", "tcp 10.9.9.9 192.0.2.4 80")
        check("--test-acl flag", code == 0 and out.strip().startswith("permit") and "line 3" in out, out + err)
        code, out, err = run(fw_path, "--test-acl", "fw", "NOPE", "ip 10.0.0.1 192.0.2.1")
        check("--test-acl unknown list exits 1", code == 1 and "has no access-list NOPE" in err, "%r %r" % (code, err))

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; the configurations are written for the test, no real "
          "device configuration was used)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
