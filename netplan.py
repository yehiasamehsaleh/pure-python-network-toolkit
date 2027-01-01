#!/usr/bin/env python3
"""Addressing plan and starting configurations for a lab or a small network.
Standard library only.

From a short description of routers and links (a JSON file) it:
  - assigns IPv4 (and, when IPv6 pools are given, IPv6) addresses: a loopback
    per router, a /31 (/127) per point-to-point link, a /24 (/64) per shared LAN
  - writes a starting configuration per router, in FRR or Cisco IOS style:
    interfaces, addresses, OSPF or IS-IS, and BGP (one AS with a full mesh
    between loopbacks, or one AS per router with sessions on the links)
  - saves the planned network as a snapshot that nettopo.py reads, so paths
    and failures can be studied before anything is built
  - exports the plan as CSV

It also checks an existing address plan kept as CSV (--ipam): prefixes with
host bits set, duplicates, addresses outside every prefix or on a network or
broadcast address, and how full each prefix is; and it finds the next free
address (--next-ip) or the next free block (--next-prefix with --length).

Plan file:
  {"name": "lab",
   "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24", "lan": "10.2.0.0/16",
             "loopback6": "2001:db8::/64", "p2p6": "2001:db8:1::/64", "lan6": "2001:db8:2::/48"},
   "igp": "ospf",                    ospf, isis or none
   "bgp": "ibgp", "as": 65000,       ibgp, ebgp or none; ebgp takes "as" per node
   "nodes": ["r1", "r2", {"name": "r3", "as": 65003}],
   "links": [["r1", "r2"], {"nodes": ["r2", "r3"], "cost": 20}, {"nodes": ["r1", "r2", "r3"]}]}
  A link with three or more nodes is a shared LAN.

A node object may also carry routing policy keys:
  "static": [{"prefix": "203.0.113.0/24", "via": "10.1.0.1"}]
  "neighbor_policy": [{"peer": "r2", "in": "RM-IN", "out": "RM-OUT"}]
  "redistribute": {"igp": ["connected", {"protocol": "static", "route_map": "RM"}],
                   "bgp": ["connected"]}
  "default_originate": {"igp": true, "bgp": ["r2"]}
The shared lists the policy keys point at live in a top-level "policy" object:
  "policy": {
    "prefix_lists":    {"PL": [{"seq": 5, "action": "permit", "prefix": "203.0.113.0/24", "le": 24}]},
    "as_path_lists":   {"AP": [{"action": "permit", "regex": "^$"}]},
    "community_lists": {"CL": [{"action": "permit", "community": "64496:100"}]},
    "route_maps":      {"RM": [{"seq": 10, "action": "permit",
                                "match": {"prefix_list": "PL", "as_path": "AP", "community": "CL"},
                                "set": {"local_preference": 200, "metric": 50, "community": "64496:200"}}]}}
Every name a route map, neighbor policy or redistribution points at must be defined,
or the plan is rejected before any file is written.

IPAM file (CSV with a header): kind,value,name   where kind is prefix or address.

Examples:
  python netplan.py lab.json
  python netplan.py lab.json --configs out --style ios
  python netplan.py lab.json --snapshot lab-topology.json --csv lab-plan.csv
  python netplan.py --ipam plan.csv
  python netplan.py --ipam plan.csv --next-ip 10.1.0.0/24
  python netplan.py --ipam plan.csv --next-prefix 10.0.0.0/16 --length 24

Generated for both the frr and ios styles: interfaces, addresses, OSPFv2,
OSPFv3 (when the igp is ospf and an IPv6 loopback pool exists), IS-IS, BGP,
static routes, prefix lists, AS-path filters, community lists, route maps with
match and set clauses, route maps attached to a BGP neighbour in or out,
redistribution of connected and static into the IGP and into BGP (optionally
through a route map), and default-route origination to a BGP neighbour.
Default-route origination into the IGP is generated for OSPF only; for IS-IS it
is refused, because this tool does not emit a command form it is unsure of.
RIP version 2 and RIPng are generated for both styles. EIGRP is generated for
the ios style; in the frr style EIGRP is refused with a message, because this
tool does not emit an frr EIGRP form it is sure of. VLAN subinterfaces on a
link are generated for both styles (ios with encapsulation dot1Q, frr with a
Linux-style dotted name and a note in the plan text). VRF definitions with a
route distinguisher and route targets, plus interface membership, are generated
for the ios style; in the frr style they are refused with a message. An
interface in a vrf does not run the core IGP.
VRRP on a shared LAN and BFD on the IGP (ospf and is-is) and on BGP sessions are
generated for both styles. DHCP relay (ip helper-address), a DHCP server pool,
LLDP enablement and link aggregation (a port-channel) are generated for the ios
style; in the frr style each is refused with a message.
MPLS LDP on a core link, L3VPN (VPNv4 and VPNv6 between loopbacks with per-vrf
import and export), BGP labeled unicast and 6PE are generated for the ios style;
in the frr style each is refused with a message. EVPN with VXLAN (the L2VPN EVPN
address family and advertise-all-vni), segment routing MPLS (a prefix SID index
per loopback under ospf or is-is) and SRv6 locators are generated for the frr
style; in the ios style each is refused with a message.

Every feature this tool is unsure how to write in a given style is refused with
a message that names the feature and the style, never emitted as a guessed
command. A plan key for a construct this tool does not build is rejected, not
quietly ignored. Configurations are written to files; nothing is sent to a
device.
"""
import argparse
import contextlib
import csv
import io
import ipaddress
import json
import os
import re
import sys
import tempfile


class PlanError(Exception):
    pass


RE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,62}$")
# an AS-path regular expression that cannot carry a space, a newline or a
# second command onto a configuration line
RE_ASPATH = re.compile(r"^[0-9_^$\[\]()*+.|?-]{1,64}$")
# a community value: AS:value, or one of the four well-known names a router
# accepts in a community list
RE_COMMUNITY = re.compile(r"^(?:\d{1,10}:\d{1,10}|internet|local-AS|no-advertise|no-export)$")
# a route distinguisher or route target: ASN:value or A.B.C.D:value
RE_RD = re.compile(r"^(?:\d{1,10}:\d{1,5}|\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})$")

TOP_KEYS = {"name", "pools", "igp", "bgp", "as", "eigrp_as", "nodes", "links", "policy"}
NODE_KEYS = {"name", "as", "static", "neighbor_policy", "redistribute", "default_originate", "vrfs",
             "dhcp_pools", "lldp", "l3vpn", "labeled_unicast", "sixpe", "evpn", "sr_mpls", "srv6"}
LINK_KEYS = {"nodes", "cost", "vlan", "vrf", "vrrp", "dhcp_relay", "bfd", "lag", "ldp"}


def need_name(value, what):
    """Return value when it is a safe name, else reject the plan."""
    if not isinstance(value, str) or not RE_NAME.match(value):
        raise PlanError("%s %r: use letters, digits, dot, dash and underscore" % (what, value))
    return value


def whole(value, low, high, what):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise PlanError("%s must be a whole number from %d to %d" % (what, low, high))
    return value


def sequence(entry, before, step, high, what):
    """The sequence number of an entry: the given one, or one step behind the last."""
    seq = whole(entry.get("seq", (before[-1]["seq"] if before else 0) + step), 1, high, what)
    if any(e["seq"] == seq for e in before):
        raise PlanError("%s %d is used twice" % (what, seq))
    return seq


def one_of(value, choices, what):
    if value not in choices:
        raise PlanError("%s must be one of %s" % (what, ", ".join(choices)))
    return value


def a_prefix(value, what):
    try:
        net = ipaddress.ip_network(value, strict=True)
    except (ValueError, TypeError):
        raise PlanError("%s %r is not a network (host bits must be zero)" % (what, value))
    return net


def an_address(value, what):
    try:
        return ipaddress.ip_address(value)
    except (ValueError, TypeError):
        raise PlanError("%s %r is not an address" % (what, value))


def csv_safe(value):
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def pool(spec, key, version):
    try:
        net = ipaddress.ip_network(spec, strict=True)
    except (ValueError, TypeError):
        raise PlanError("pool %s: %r is not a network (host bits must be zero)" % (key, spec))
    if net.version != version:
        raise PlanError("pool %s must be an IPv%d network" % (key, version))
    return net


def build_policy(doc):
    """Validate the top-level policy object. Returns the normalised policy."""
    raw = doc.get("policy")
    empty = {"prefix_lists": {}, "as_path_lists": {}, "community_lists": {}, "route_maps": {}}
    if raw is None:
        return empty
    if not isinstance(raw, dict):
        raise PlanError("policy must be a JSON object")
    unknown = set(raw) - set(empty)
    if unknown:
        raise PlanError("policy has unknown key(s): %s" % ", ".join(sorted(unknown)))
    policy = {k: {} for k in empty}

    for name, entries in (raw.get("prefix_lists") or {}).items():
        need_name(name, "prefix list name")
        if not isinstance(entries, list) or not entries:
            raise PlanError("prefix list %s needs a non-empty list of entries" % name)
        out, version = [], None
        for e in entries:
            if not isinstance(e, dict):
                raise PlanError("prefix list %s: each entry is an object" % name)
            seq = sequence(e, out, 5, 4294967295, "prefix list %s seq" % name)
            action = one_of(e.get("action", "permit"), ("permit", "deny"), "prefix list %s action" % name)
            net = a_prefix(e.get("prefix"), "prefix list %s prefix" % name)
            if version is None:
                version = net.version
            elif net.version != version:
                raise PlanError("prefix list %s mixes IPv4 and IPv6 prefixes" % name)
            ge = e.get("ge")
            le = e.get("le")
            for label, val in (("ge", ge), ("le", le)):
                if val is not None:
                    whole(val, net.prefixlen, net.max_prefixlen, "prefix list %s %s" % (name, label))
            if ge is not None and le is not None and ge > le:
                raise PlanError("prefix list %s: ge %d is greater than le %d" % (name, ge, le))
            # routers want length < ge <= le; the same meaning without the equal cases
            if ge == net.prefixlen:
                ge, le = None, net.max_prefixlen if le is None else le
            if le == net.prefixlen:
                le = None
            out.append({"seq": seq, "action": action, "net": net, "ge": ge, "le": le})
        policy["prefix_lists"][name] = {"version": version, "entries": out}

    for name, entries in (raw.get("as_path_lists") or {}).items():
        need_name(name, "AS-path list name")
        if not isinstance(entries, list) or not entries:
            raise PlanError("AS-path list %s needs a non-empty list of entries" % name)
        out = []
        for e in entries:
            if not isinstance(e, dict):
                raise PlanError("AS-path list %s: each entry is an object" % name)
            action = one_of(e.get("action", "permit"), ("permit", "deny"), "AS-path list %s action" % name)
            regex = e.get("regex")
            if not isinstance(regex, str) or not RE_ASPATH.match(regex):
                raise PlanError("AS-path list %s: regex %r may use only digits and the characters "
                                "_ ^ $ [ ] ( ) * + . | ? -" % (name, regex))
            out.append({"action": action, "regex": regex})
        policy["as_path_lists"][name] = out

    for name, entries in (raw.get("community_lists") or {}).items():
        need_name(name, "community list name")
        if not isinstance(entries, list) or not entries:
            raise PlanError("community list %s needs a non-empty list of entries" % name)
        out = []
        for e in entries:
            if not isinstance(e, dict):
                raise PlanError("community list %s: each entry is an object" % name)
            action = one_of(e.get("action", "permit"), ("permit", "deny"), "community list %s action" % name)
            comm = e.get("community")
            if not isinstance(comm, str) or not RE_COMMUNITY.match(comm):
                raise PlanError("community list %s: community %r must be AS:value or a well-known name" % (name, comm))
            out.append({"action": action, "community": comm})
        policy["community_lists"][name] = out

    for name, clauses in (raw.get("route_maps") or {}).items():
        need_name(name, "route map name")
        if not isinstance(clauses, list) or not clauses:
            raise PlanError("route map %s needs a non-empty list of clauses" % name)
        out = []
        for c in clauses:
            if not isinstance(c, dict):
                raise PlanError("route map %s: each clause is an object" % name)
            seq = sequence(c, out, 10, 65535, "route map %s seq" % name)
            action = one_of(c.get("action", "permit"), ("permit", "deny"), "route map %s action" % name)
            match = c.get("match") or {}
            setc = c.get("set") or {}
            if not isinstance(match, dict) or not isinstance(setc, dict):
                raise PlanError("route map %s: match and set are objects" % name)
            bad = (set(match) - {"prefix_list", "as_path", "community"}) | (
                set(setc) - {"local_preference", "metric", "community"})
            if bad:
                raise PlanError("route map %s has unknown match/set key(s): %s" % (name, ", ".join(sorted(bad))))
            m = {}
            if "prefix_list" in match:
                pl = need_name(match["prefix_list"], "route map %s match prefix-list" % name)
                if pl not in policy["prefix_lists"]:
                    raise PlanError("route map %s matches prefix list %s, which is not defined in policy" % (name, pl))
                m["prefix_list"] = pl
            if "as_path" in match:
                ap = need_name(match["as_path"], "route map %s match as-path" % name)
                if ap not in policy["as_path_lists"]:
                    raise PlanError("route map %s matches AS-path list %s, which is not defined in policy" % (name, ap))
                m["as_path"] = ap
            if "community" in match:
                cl = need_name(match["community"], "route map %s match community" % name)
                if cl not in policy["community_lists"]:
                    raise PlanError("route map %s matches community list %s, which is not defined in policy" % (name, cl))
                m["community"] = cl
            s = {}
            if "local_preference" in setc:
                s["local_preference"] = whole(setc["local_preference"], 0, 4294967295, "route map %s set local-preference" % name)
            if "metric" in setc:
                s["metric"] = whole(setc["metric"], 0, 4294967295, "route map %s set metric" % name)
            if "community" in setc:
                cv = setc["community"]
                if not isinstance(cv, str) or not RE_COMMUNITY.match(cv):
                    raise PlanError("route map %s set community %r must be AS:value or a well-known name" % (name, cv))
                s["community"] = cv
            out.append({"seq": seq, "action": action, "match": m, "set": s})
        out.sort(key=lambda c: c["seq"])
        policy["route_maps"][name] = out
    return policy


def node_policy(item, node, policy, nodes, bgp, igp):
    """Validate a node's policy keys against the shared policy and the node set."""
    node["static"] = []
    node["neighbor_policy"] = {}
    node["redistribute"] = {"igp": [], "bgp": []}
    node["default_originate"] = {"igp": False, "bgp": []}
    node["vrfs"] = {}
    node["dhcp_pools"] = []
    node["lldp"] = False
    node["l3vpn"] = False
    node["labeled_unicast"] = False
    node["sixpe"] = False
    node["evpn"] = False
    node["sr_mpls"] = None
    node["srv6"] = None
    if not isinstance(item, dict):
        return
    unknown = set(item) - NODE_KEYS
    if unknown:
        raise PlanError("node %s has unknown key(s): %s" % (node["name"], ", ".join(sorted(unknown))))
    name = node["name"]

    raw_vrfs = item.get("vrfs") or {}
    if not isinstance(raw_vrfs, dict):
        raise PlanError("node %s vrfs must be an object of vrf definitions" % name)
    for vname, body in raw_vrfs.items():
        need_name(vname, "node %s vrf name" % name)
        if not isinstance(body, dict) or set(body) - {"rd", "import", "export"} or "rd" not in body:
            raise PlanError("node %s vrf %s needs rd and may set import and export" % (name, vname))
        rd = body["rd"]
        if not isinstance(rd, str) or not RE_RD.match(rd):
            raise PlanError("node %s vrf %s rd %r must be ASN:value or A.B.C.D:value" % (name, vname, rd))
        rts = {}
        for way in ("import", "export"):
            rts[way] = []
            targets = body.get(way) or []
            if not isinstance(targets, list):
                raise PlanError("node %s vrf %s %s must be a list of route targets" % (name, vname, way))
            for rt in targets:
                if not isinstance(rt, str) or not RE_RD.match(rt):
                    raise PlanError("node %s vrf %s %s route target %r must be ASN:value or A.B.C.D:value" % (name, vname, way, rt))
                rts[way].append(rt)
        node["vrfs"][vname] = {"rd": rd, "import": rts["import"], "export": rts["export"]}

    for r in item.get("static") or []:
        if not isinstance(r, dict) or set(r) - {"prefix", "via"} or "prefix" not in r or "via" not in r:
            raise PlanError("node %s static route needs a prefix and a via" % name)
        net = a_prefix(r["prefix"], "node %s static prefix" % name)
        via = an_address(r["via"], "node %s static via" % name)
        if net.version != via.version:
            raise PlanError("node %s static route %s via %s mixes IPv4 and IPv6" % (name, net, via))
        node["static"].append({"net": net, "via": via})

    def check_rm(rm, where):
        need_name(rm, where)
        if rm not in policy["route_maps"]:
            raise PlanError("%s names route map %s, which is not defined in policy" % (where, rm))
        return rm

    for p in item.get("neighbor_policy") or []:
        if not isinstance(p, dict) or "peer" not in p or set(p) - {"peer", "in", "out", "bfd"}:
            raise PlanError("node %s neighbor_policy entry needs a peer and may set in, out and bfd" % name)
        if bgp == "none":
            raise PlanError("node %s has neighbor_policy but bgp is none" % name)
        peer = need_name(p["peer"], "node %s neighbor_policy peer" % name)
        if peer == name or peer not in nodes:
            raise PlanError("node %s neighbor_policy peer %s is not another node" % (name, peer))
        entry = {}
        if "in" in p:
            entry["in"] = check_rm(p["in"], "node %s neighbor_policy in" % name)
        if "out" in p:
            entry["out"] = check_rm(p["out"], "node %s neighbor_policy out" % name)
        if p.get("bfd"):
            entry["bfd"] = True
        node["neighbor_policy"][peer] = entry

    redis = item.get("redistribute") or {}
    if not isinstance(redis, dict) or set(redis) - {"igp", "bgp"}:
        raise PlanError("node %s redistribute may set igp and bgp only" % name)
    for target in ("igp", "bgp"):
        for src in redis.get(target) or []:
            if isinstance(src, str):
                proto, rm = src, None
            elif isinstance(src, dict) and "protocol" in src and not set(src) - {"protocol", "route_map"}:
                proto, rm = src["protocol"], src.get("route_map")
            else:
                raise PlanError("node %s redistribute %s entry is a protocol name or {protocol, route_map}" % (name, target))
            one_of(proto, ("connected", "static"), "node %s redistribute %s protocol" % (name, target))
            if target == "igp" and igp == "none":
                raise PlanError("node %s redistributes into the igp but igp is none" % name)
            if target == "bgp" and bgp == "none":
                raise PlanError("node %s redistributes into bgp but bgp is none" % name)
            if rm is not None:
                rm = check_rm(rm, "node %s redistribute %s route_map" % (name, target))
            node["redistribute"][target].append({"protocol": proto, "route_map": rm})

    orig = item.get("default_originate") or {}
    if not isinstance(orig, dict) or set(orig) - {"igp", "bgp"}:
        raise PlanError("node %s default_originate may set igp and bgp only" % name)
    if orig.get("igp"):
        if igp != "ospf":
            raise PlanError("node %s asks for a default route in the igp, which this tool emits for ospf only" % name)
        node["default_originate"]["igp"] = True
    for peer in orig.get("bgp") or []:
        need_name(peer, "node %s default_originate bgp peer" % name)
        if bgp == "none":
            raise PlanError("node %s originates a default to a bgp peer but bgp is none" % name)
        if peer == name or peer not in nodes:
            raise PlanError("node %s default_originate bgp peer %s is not another node" % (name, peer))
        node["default_originate"]["bgp"].append(peer)

    node["lldp"] = bool(item.get("lldp"))
    node["l3vpn"] = bool(item.get("l3vpn"))
    node["labeled_unicast"] = bool(item.get("labeled_unicast"))
    node["sixpe"] = bool(item.get("sixpe"))
    if node["l3vpn"]:
        if bgp != "ibgp":
            raise PlanError("node %s l3vpn needs ibgp between loopbacks" % name)
        if not node["vrfs"]:
            raise PlanError("node %s l3vpn needs at least one vrf definition" % name)
    if node["labeled_unicast"] and bgp == "none":
        raise PlanError("node %s labeled_unicast needs bgp" % name)
    if node["sixpe"] and bgp == "none":
        raise PlanError("node %s sixpe needs bgp" % name)
    node["evpn"] = bool(item.get("evpn"))
    if node["evpn"] and bgp == "none":
        raise PlanError("node %s evpn needs bgp" % name)
    sr = item.get("sr_mpls")
    if sr is not None:
        if not isinstance(sr, dict) or set(sr) - {"index"} or "index" not in sr:
            raise PlanError("node %s sr_mpls needs an index" % name)
        whole(sr["index"], 0, 1048575, "node %s sr_mpls index" % name)
        if igp not in ("ospf", "isis"):
            raise PlanError("node %s sr_mpls: a prefix SID goes under ospf or is-is, not %s" % (name, igp))
        node["sr_mpls"] = {"index": sr["index"]}
    srv6 = item.get("srv6")
    if srv6 is not None:
        if not isinstance(srv6, dict) or set(srv6) - {"locator"} or "locator" not in srv6:
            raise PlanError("node %s srv6 needs a locator prefix" % name)
        loc = a_prefix(srv6["locator"], "node %s srv6 locator" % name)
        if loc.version != 6:
            raise PlanError("node %s srv6 locator %s must be an IPv6 prefix" % (name, loc))
        node["srv6"] = {"locator": loc}
    for p in item.get("dhcp_pools") or []:
        if not isinstance(p, dict) or "name" not in p or "network" not in p or set(p) - {"name", "network", "default_router"}:
            raise PlanError("node %s dhcp pool needs a name and a network and may set default_router" % name)
        pname = need_name(p["name"], "node %s dhcp pool name" % name)
        net = a_prefix(p["network"], "node %s dhcp pool %s network" % (name, pname))
        if net.version != 4:
            raise PlanError("node %s dhcp pool %s: a dhcp pool serves IPv4 only" % (name, pname))
        gw = None
        if "default_router" in p:
            gw = an_address(p["default_router"], "node %s dhcp pool %s default_router" % (name, pname))
            if gw.version != 4 or gw not in net:
                raise PlanError("node %s dhcp pool %s default_router %s is not inside %s" % (name, pname, gw, net))
        node["dhcp_pools"].append({"name": pname, "network": net, "default_router": gw})


def build_plan(doc):
    """Validate the description and assign every address. Returns the plan."""
    if not isinstance(doc, dict):
        raise PlanError("the plan must be a JSON object")
    unknown_top = set(doc) - TOP_KEYS
    if unknown_top:
        raise PlanError("the plan has unknown key(s): %s" % ", ".join(sorted(map(str, unknown_top))))
    name = str(doc.get("name", "network"))
    if not RE_NAME.match(name):
        raise PlanError("name %r: use letters, digits, dot, dash and underscore" % name)
    igp, bgp = doc.get("igp", "ospf"), doc.get("bgp", "none")
    if igp not in ("ospf", "isis", "rip", "eigrp", "none"):
        raise PlanError("igp must be ospf, isis, rip, eigrp or none")
    eigrp_as = doc.get("eigrp_as")
    if igp == "eigrp":
        eigrp_as = whole(eigrp_as if eigrp_as is not None else 0, 1, 65535, "eigrp_as (needed for an eigrp igp)")
    elif eigrp_as is not None:
        raise PlanError("eigrp_as is set but the igp is not eigrp")
    if bgp not in ("ibgp", "ebgp", "none"):
        raise PlanError("bgp must be ibgp, ebgp or none")
    if bgp == "ibgp" and igp == "none":
        raise PlanError("ibgp between loopbacks needs an igp to reach them")
    raw_pools = doc.get("pools")
    if not isinstance(raw_pools, dict):
        raise PlanError("pools is missing")
    unknown = set(raw_pools) - {"loopback", "p2p", "lan", "loopback6", "p2p6", "lan6"}
    if unknown:
        raise PlanError("unknown pool name(s): %s" % ", ".join(sorted(map(str, unknown))))
    pools = {k: pool(v, k, 6 if k.endswith("6") else 4) for k, v in raw_pools.items()}
    for a in sorted(pools):
        for b in sorted(pools):
            if a < b and pools[a].version == pools[b].version and pools[a].overlaps(pools[b]):
                raise PlanError("pools %s and %s overlap" % (a, b))
    if "loopback" not in pools:
        raise PlanError("a loopback pool is required")

    nodes, order, raw_items = {}, [], {}
    for item in doc.get("nodes") or []:
        node = {"name": item} if isinstance(item, str) else dict(item) if isinstance(item, dict) else None
        if node is None or not RE_NAME.match(str(node.get("name", ""))):
            raise PlanError("node %r: a node is a name, or an object with a name" % (item,))
        if node["name"] in nodes:
            raise PlanError("node %s is listed twice" % node["name"])
        asn = node.get("as", doc.get("as"))
        if bgp != "none":
            if not isinstance(asn, int) or isinstance(asn, bool) or not 1 <= asn <= 4294967295:
                raise PlanError("node %s needs an AS number for %s" % (node["name"], bgp))
        nodes[node["name"]] = {"name": node["name"], "as": asn if bgp != "none" else None, "interfaces": []}
        raw_items[node["name"]] = item
        order.append(node["name"])
    if not nodes:
        raise PlanError("the plan lists no nodes")
    if bgp == "ibgp" and len(set(n["as"] for n in nodes.values())) != 1:
        raise PlanError("ibgp needs one AS number for all nodes")
    if bgp == "ebgp" and len(set(n["as"] for n in nodes.values())) != len(nodes):
        raise PlanError("ebgp needs a different AS number on every node")
    policy = build_policy(doc)
    for node_name in order:
        node_policy(raw_items[node_name], nodes[node_name], policy, nodes, bgp, igp)

    def take(key, prefixlen, what):
        """Next unused block of that size from the pool."""
        if key not in pools:
            raise PlanError("%s needs a %s pool" % (what, key))
        net = pools[key]
        if prefixlen < net.prefixlen:
            raise PlanError("pool %s (%s) is smaller than one /%d" % (key, net, prefixlen))
        index = used.get((key, prefixlen), 0)
        if index >= 2 ** (prefixlen - net.prefixlen):
            raise PlanError("pool %s (%s) is full: no /%d left for %s" % (key, net, prefixlen, what))
        used[(key, prefixlen)] = index + 1
        size = 2 ** (net.max_prefixlen - prefixlen)
        return ipaddress.ip_network((int(net.network_address) + index * size, prefixlen))

    used = {}
    v6 = "loopback6" in pools
    for i, node_name in enumerate(order):
        node = nodes[node_name]
        # the first block of the loopback pool is its network address: start at the second
        if i == 0:
            used[("loopback", 32)] = 1
            if v6:
                used[("loopback6", 128)] = 1
        lo = [ipaddress.ip_interface(take("loopback", 32, "the loopback of %s" % node_name))]
        if v6:
            lo.append(ipaddress.ip_interface(take("loopback6", 128, "the loopback of %s" % node_name)))
        node["loopback"] = lo
        node["router_id"] = str(lo[0].ip)

    links = []
    for n, item in enumerate(doc.get("links") or [], 1):
        link = {"nodes": item} if isinstance(item, list) else dict(item) if isinstance(item, dict) else None
        if link is None or not isinstance(link.get("nodes"), list) or len(link["nodes"]) < 2:
            raise PlanError("link %d: a link is a list of at least two node names" % n)
        unknown_link = set(link) - LINK_KEYS
        if unknown_link:
            raise PlanError("link %d has unknown key(s): %s" % (n, ", ".join(sorted(map(str, unknown_link)))))
        members = link["nodes"]
        for m in members:
            if m not in nodes:
                raise PlanError("link %d names %r, which is not a node" % (n, m))
        if len(set(members)) != len(members):
            raise PlanError("link %d connects a node to itself" % n)
        cost = link.get("cost", 10)
        if not isinstance(cost, int) or isinstance(cost, bool) or not 1 <= cost <= 65535:
            raise PlanError("link %d: cost must be a whole number from 1 to 65535" % n)
        vlan = link.get("vlan")
        if vlan is not None:
            whole(vlan, 1, 4094, "link %d vlan" % n)
        vrf = link.get("vrf")
        if vrf is not None:
            need_name(vrf, "link %d vrf" % n)
            for m in members:
                if vrf not in nodes[m]["vrfs"]:
                    raise PlanError("link %d is in vrf %s, which node %s does not define" % (n, vrf, m))
        bfd = bool(link.get("bfd"))
        ldp = bool(link.get("ldp"))
        lag = link.get("lag")
        if lag is not None:
            whole(lag, 1, 4094, "link %d lag" % n)
            if vlan is not None or vrf is not None:
                raise PlanError("link %d: a link aggregation group cannot also carry a vlan or a vrf" % n)
        relay = link.get("dhcp_relay")
        if relay is not None:
            if not isinstance(relay, list) or not relay:
                raise PlanError("link %d dhcp_relay must be a non-empty list of server addresses" % n)
            relay = [an_address(s, "link %d dhcp_relay server" % n) for s in relay]
            if any(s.version != 4 for s in relay):
                raise PlanError("link %d dhcp_relay serves IPv4 only" % n)
        lan = len(members) > 2
        nets = [take("lan" if lan else "p2p", 24 if lan else 31, "link %d" % n)]
        if ("lan6" if lan else "p2p6") in pools:
            nets.append(take("lan6" if lan else "p2p6", 64 if lan else 127, "link %d" % n))
        vrrp = link.get("vrrp")
        if vrrp is not None:
            if not lan:
                raise PlanError("link %d: vrrp needs a shared LAN of three or more nodes" % n)
            if not isinstance(vrrp, dict) or "group" not in vrrp or "virtual" not in vrrp or set(vrrp) - {"group", "virtual", "priorities"}:
                raise PlanError("link %d vrrp needs a group and a virtual address and may set priorities" % n)
            whole(vrrp["group"], 1, 255, "link %d vrrp group" % n)
            virtual = an_address(vrrp["virtual"], "link %d vrrp virtual" % n)
            if virtual.version != 4 or virtual not in nets[0]:
                raise PlanError("link %d vrrp virtual %s is not inside the LAN subnet %s" % (n, virtual, nets[0]))
            if virtual in (nets[0].network_address, nets[0].broadcast_address) or int(virtual) - int(nets[0].network_address) <= len(members):
                raise PlanError("link %d vrrp virtual %s is the network, the broadcast or a node's own address" % (n, virtual))
            prios = vrrp.get("priorities") or {}
            if not isinstance(prios, dict):
                raise PlanError("link %d vrrp priorities must map a node name to a number" % n)
            for who, pr in prios.items():
                if who not in members:
                    raise PlanError("link %d vrrp priority names %s, which is not on this link" % (n, who))
                whole(pr, 1, 254, "link %d vrrp priority for %s" % (n, who))
            vrrp = {"group": vrrp["group"], "virtual": virtual, "priorities": prios}
        entry = {"index": n, "lan": lan, "cost": cost, "nets": nets, "ends": [], "vlan": vlan, "vrf": vrf or "",
                 "bfd": bfd, "ldp": ldp, "lag": lag, "dhcp_relay": relay or [], "vrrp": vrrp}
        for pos, m in enumerate(members):
            addrs = []
            for net in nets:
                host = int(net.network_address) + pos + (1 if lan else 0)
                if host > int(net.broadcast_address) - (1 if lan and net.version == 4 else 0):
                    raise PlanError("link %d: %s has no room for %d nodes" % (n, net, len(members)))
                addrs.append(ipaddress.ip_interface((host, net.prefixlen)))
            ifindex = len(nodes[m]["interfaces"]) + 1
            others = [x for x in members if x != m]
            my_vrrp = None
            if vrrp is not None:
                my_vrrp = {"group": vrrp["group"], "virtual": vrrp["virtual"],
                           "priority": vrrp["priorities"].get(m)}
            iface = {"index": ifindex, "addresses": addrs, "cost": cost, "lan": lan, "link": n,
                     "peers": others, "description": "to " + ", ".join(others), "vlan": vlan, "vrf": vrf or "",
                     "bfd": bfd, "ldp": ldp, "lag": lag, "dhcp_relay": relay or [], "vrrp": my_vrrp}
            nodes[m]["interfaces"].append(iface)
            entry["ends"].append((m, ifindex))
        links.append(entry)

    every = [a.ip for n in nodes.values() for a in n["loopback"]] + \
            [a.ip for n in nodes.values() for i in n["interfaces"] for a in i["addresses"]]
    assert len(set(every)) == len(every), "an address was assigned twice"

    # a policy may only point at a BGP neighbour that actually exists: with ibgp
    # every other node is a neighbour, with ebgp only a node on a shared link
    for node_name in order:
        node = nodes[node_name]
        if bgp == "ibgp":
            reachable = set(order) - {node_name}
        elif bgp == "ebgp":
            reachable = set()
            for iface in node["interfaces"]:
                for other, _idx in links[iface["link"] - 1]["ends"] if not iface["vrf"] else ():
                    if other != node_name:
                        reachable.add(other)
        else:
            reachable = set()
        for peer in list(node["neighbor_policy"]) + node["default_originate"]["bgp"]:
            if peer not in reachable:
                raise PlanError("node %s has a policy for peer %s, but they are not BGP neighbours" % (node_name, peer))

    return {"name": name, "igp": igp, "bgp": bgp, "pools": pools, "nodes": nodes,
            "order": order, "links": links, "policy": policy, "eigrp_as": eigrp_as}


def ifname(style, index):
    return "eth%d" % index if style == "frr" else "GigabitEthernet0/%d" % index


def loname(style):
    return "lo" if style == "frr" else "Loopback0"


def used_policy(plan, node):
    """The policy objects this node uses, with the lists each route map needs."""
    policy = plan["policy"]
    rms = set()
    for entry in node["neighbor_policy"].values():
        rms.update(entry.get(k) for k in ("in", "out") if k in entry)
    for target in ("igp", "bgp"):
        for item in node["redistribute"][target]:
            if item["route_map"]:
                rms.add(item["route_map"])
    pls, aps, cls = set(), set(), set()
    for rm in rms:
        for clause in policy["route_maps"][rm]:
            m = clause["match"]
            if "prefix_list" in m:
                pls.add(m["prefix_list"])
            if "as_path" in m:
                aps.add(m["as_path"])
            if "community" in m:
                cls.add(m["community"])
    return rms, pls, aps, cls


def policy_def_lines(plan, node, style):
    """Definitions of exactly the policy objects this node refers to."""
    policy = plan["policy"]
    rms, pls, aps, cls = used_policy(plan, node)
    lines = []
    for name in sorted(pls):
        pl = policy["prefix_lists"][name]
        kw = "ip" if pl["version"] == 4 else "ipv6"
        for e in pl["entries"]:
            parts = ["%s prefix-list %s seq %d %s %s" % (kw, name, e["seq"], e["action"], e["net"])]
            if e["ge"] is not None:
                parts.append("ge %d" % e["ge"])
            if e["le"] is not None:
                parts.append("le %d" % e["le"])
            lines.append(" ".join(parts))
    aspath_kw = "ip" if style == "ios" else "bgp"
    for name in sorted(aps):
        for e in policy["as_path_lists"][name]:
            lines.append("%s as-path access-list %s %s %s" % (aspath_kw, name, e["action"], e["regex"]))
    comm_kw = "ip" if style == "ios" else "bgp"
    for name in sorted(cls):
        for e in policy["community_lists"][name]:
            lines.append("%s community-list standard %s %s %s" % (comm_kw, name, e["action"], e["community"]))
    for name in sorted(rms):
        for clause in policy["route_maps"][name]:
            lines.append("route-map %s %s %d" % (name, clause["action"], clause["seq"]))
            m = clause["match"]
            if "prefix_list" in m:
                af = "ip" if policy["prefix_lists"][m["prefix_list"]]["version"] == 4 else "ipv6"
                lines.append(" match %s address prefix-list %s" % (af, m["prefix_list"]))
            if "as_path" in m:
                lines.append(" match as-path %s" % m["as_path"])
            if "community" in m:
                lines.append(" match community %s" % m["community"])
            s = clause["set"]
            if "local_preference" in s:
                lines.append(" set local-preference %d" % s["local_preference"])
            if "metric" in s:
                lines.append(" set metric %d" % s["metric"])
            if "community" in s:
                lines.append(" set community %s" % s["community"])
            lines.append("!")
    return lines


def static_lines(node, style):
    lines = []
    for r in node["static"]:
        net, via = r["net"], r["via"]
        if net.version == 6:
            lines.append("ipv6 route %s %s" % (net, via))
        elif style == "ios":
            lines.append("ip route %s %s %s" % (net.network_address, net.netmask, via))
        else:
            lines.append("ip route %s %s" % (net, via))
    return lines


def redistribute_lines(node, target, before="", behind=""):
    lines = []
    for item in node["redistribute"][target]:
        text = " redistribute %s%s%s" % (before, item["protocol"], behind)
        if item["route_map"]:
            text += " route-map %s" % item["route_map"]
        lines.append(text)
    return lines


def classful_v4(ip):
    """The classful major network address a RIP or EIGRP network statement uses."""
    first = int(ip) >> 24
    plen = 8 if first < 128 else 16 if first < 192 else 24
    return str(ipaddress.ip_network((int(ip), plen), strict=False).network_address)


def node_v4_networks(node):
    """The distinct classful networks under every IPv4 address of the node."""
    seen = []
    for a in [x for x in node["loopback"] if x.version == 4] + \
             [x for i in node["interfaces"] for x in i["addresses"] if x.version == 4]:
        net = classful_v4(a.ip)
        if net not in seen:
            seen.append(net)
    return sorted(seen, key=lambda s: int(ipaddress.ip_address(s)))


def vrf_def_lines(node, v6):
    """ios vrf definitions with a route distinguisher and route targets."""
    lines = []
    for vname in sorted(node["vrfs"]):
        v = node["vrfs"][vname]
        lines.append("vrf definition %s" % vname)
        lines.append(" rd %s" % v["rd"])
        for af in ["ipv4"] + (["ipv6"] if v6 else []):
            lines.append(" address-family %s" % af)
            for rt in v["export"]:
                lines.append("  route-target export %s" % rt)
            for rt in v["import"]:
                lines.append("  route-target import %s" % rt)
            lines.append(" exit-address-family")
        lines.append("!")
    return lines


def services_lines(node, style):
    """ios DHCP server pools and LLDP; refused in the frr style."""
    if style == "frr":
        if node["dhcp_pools"]:
            raise PlanError("a dhcp server pool is generated for the ios style only")
        if node["lldp"]:
            raise PlanError("lldp enablement has no form this tool is sure of in the frr style; "
                            "a separate daemon handles it there")
        return []
    lines = []
    for p in node["dhcp_pools"]:
        if p["default_router"]:  # or the pool would offer the router's own address to a client
            lines.append("ip dhcp excluded-address %s" % p["default_router"])
        lines.append("ip dhcp pool %s" % p["name"])
        lines.append(" network %s %s" % (p["network"].network_address, p["network"].netmask))
        if p["default_router"]:
            lines.append(" default-router %s" % p["default_router"])
        lines.append("!")
    if node["lldp"]:
        lines.append("lldp run")
    return lines


def render_config(plan, node_name, style="frr"):
    node = plan["nodes"][node_name]
    igp, bgp = plan["igp"], plan["bgp"]
    out = ["hostname %s" % node_name, "!"]
    tag = plan["name"]
    v6 = "loopback6" in plan["pools"]
    # OSPFv3 runs alongside OSPFv2 when the igp is ospf and an IPv6 pool is used
    v6_ospf = igp == "ospf" and v6
    # the IS-IS system ID is the loopback address written as twelve digits
    digits = "".join("%03d" % int(x) for x in node["router_id"].split("."))
    net_id = "49.0001.%s.%s.%s.00" % (digits[0:4], digits[4:8], digits[8:12])
    if node["vrfs"] and style == "frr":
        raise PlanError("a vrf definition with a route distinguisher and route targets has no form this "
                        "tool is sure of in the frr style; use the ios style")
    out += vrf_def_lines(node, v6)
    has_ldp = any(i["ldp"] for i in node["interfaces"])
    if has_ldp and style == "frr":
        raise PlanError("mpls ldp has no form this tool is sure of in the frr style; use the ios style")
    if has_ldp:
        out += ["mpls label protocol ldp", "!"]

    def address_lines(addresses):
        lines = []
        for a in addresses:
            if a.version == 6:
                lines.append(" ipv6 address %s" % a)
            elif style == "frr":
                lines.append(" ip address %s" % a)
            else:
                lines.append(" ip address %s %s" % (a.ip, a.netmask))
        return lines

    def igp_lines(cost, p2p, loopback):
        if igp == "ospf":
            lines = [" ip ospf area 0" if style == "frr" else " ip ospf 1 area 0"]
            if not loopback:
                lines.append(" ip ospf cost %d" % cost)
                if p2p:
                    lines.append(" ip ospf network point-to-point")
            return lines
        if igp == "isis":
            lines = [" ip router isis %s" % tag] + ([" ipv6 router isis %s" % tag] if v6 else [])
            if not loopback:
                lines.append(" isis metric %d" % cost)
                if p2p:
                    lines.append(" isis network point-to-point")
            return lines
        return []

    def ospf6_lines(addresses, cost=None, p2p=False):
        """OSPFv3 with the same cost and network type, so that both versions take the same paths."""
        if v6_ospf and any(a.version == 6 for a in addresses):
            word = "ospf6" if style == "frr" else "ospf"
            lines = [" ipv6 ospf6 area 0" if style == "frr" else " ipv6 ospf 1 area 0"]
            if cost is not None:
                lines.append(" ipv6 %s cost %d" % (word, cost))
            if p2p:
                lines.append(" ipv6 %s network point-to-point" % word)
            return lines
        return []

    def ripng_ios_lines(addresses):
        # IOS turns RIPng on per interface; FRR lists the interface under router ripng
        if style == "ios" and igp == "rip" and v6 and any(a.version == 6 for a in addresses):
            return [" ipv6 rip %s enable" % tag]
        return []

    def iface_name(iface):
        base = ifname(style, iface["index"])
        return "%s.%d" % (base, iface["vlan"]) if iface["vlan"] else base

    def rip_frr_ifaces(version):
        names = []
        if any(a.version == version for a in node["loopback"]):
            names.append(loname(style))
        for i in node["interfaces"]:
            if any(a.version == version for a in i["addresses"]) and not i["vrf"] and not i["lag"]:
                names.append(iface_name(i))
        return names

    def bfd_igp_lines(iface):
        if not iface["bfd"]:
            return []
        timers = [" bfd interval 300 min_rx 300 multiplier 3"] if style == "ios" else []  # no session without them on ios
        if igp == "ospf":
            return timers + [" ip ospf bfd"]
        if igp == "isis":
            return timers + [" isis bfd"]
        raise PlanError("bfd on the igp is generated for ospf and is-is only, not %s" % igp)

    def vrrp_lines(iface):
        v = iface["vrrp"]
        if not v:
            return []
        lines = [" vrrp %d ip %s" % (v["group"], v["virtual"])]
        if v["priority"] is not None:
            lines.append(" vrrp %d priority %d" % (v["group"], v["priority"]))
        return lines

    def relay_lines(iface):
        if not iface["dhcp_relay"]:
            return []
        if style == "frr":
            raise PlanError("dhcp relay (ip helper-address) has no form this tool is sure of in the frr style; "
                            "use the ios style")
        return [" ip helper-address %s" % s for s in iface["dhcp_relay"]]

    def ldp_lines(iface):
        # the frr refusal already fired in the top-level mpls check
        return [" mpls ip"] if iface["ldp"] else []

    def sr_mpls_lines():
        if not node["sr_mpls"]:
            return []
        if style == "ios":
            raise PlanError("segment routing mpls has no form this tool is sure of in the ios style; "
                            "use the frr style")
        return [" segment-routing on",
                " segment-routing prefix %s/32 index %d" % (node["loopback"][0].ip, node["sr_mpls"]["index"])]

    if style == "ios" and v6:
        out += ["ipv6 unicast-routing", "!"]
    out += ["interface %s" % loname(style)] + address_lines(node["loopback"]) + igp_lines(0, False, True) \
        + ospf6_lines(node["loopback"]) + ripng_ios_lines(node["loopback"]) + ["!"]
    for iface in node["interfaces"]:
        if iface["lag"] and style == "frr":
            raise PlanError("link aggregation has no form in the frr style; bonding is a system setting there, "
                            "not an frr command")
        routed = []
        if not iface["vrf"]:
            routed += igp_lines(iface["cost"], not iface["lan"], False)
            routed += ospf6_lines(iface["addresses"], iface["cost"], not iface["lan"]) + ripng_ios_lines(iface["addresses"])
            routed += bfd_igp_lines(iface) + ldp_lines(iface)
        routed += vrrp_lines(iface) + relay_lines(iface)
        if iface["lag"]:
            # the Port-channel carries the address and the routing; the physical joins it
            out += ["interface Port-channel%d" % iface["lag"], " description %s" % iface["description"]]
            out += address_lines(iface["addresses"]) + routed + [" no shutdown", "!"]
            out += ["interface %s" % ifname(style, iface["index"]),
                    " channel-group %d mode active" % iface["lag"], " no shutdown", "!"]
            continue
        if iface["vlan"] and style == "ios":  # the subinterface is down as long as its parent is
            out += ["interface %s" % ifname(style, iface["index"]), " no shutdown", "!"]
        out += ["interface %s" % iface_name(iface), " description %s" % iface["description"]]
        if iface["vlan"] and style == "ios":
            out.append(" encapsulation dot1Q %d" % iface["vlan"])
        if iface["vrf"]:
            out.append(" vrf forwarding %s" % iface["vrf"])
        out += address_lines(iface["addresses"]) + routed + [" no shutdown", "!"]
    if igp == "ospf":
        block = ["router ospf" if style == "frr" else "router ospf 1",
                 " %srouter-id %s" % ("ospf " if style == "frr" else "", node["router_id"])]
        if node["sr_mpls"]:
            block.append(" capability opaque")  # segment routing travels in opaque LSAs
        block += redistribute_lines(node, "igp", "", " subnets" if style == "ios" else "")
        if node["default_originate"]["igp"]:
            own = any(r["net"].prefixlen == 0 and r["net"].version == 4 for r in node["static"])
            # without a default route of its own the router would announce nothing
            block.append(" default-information originate" + ("" if own else " always"))
        block += sr_mpls_lines()
        out += block + ["!"]
    elif igp == "isis":
        block = ["router isis %s" % tag, " net %s" % net_id, " is-type level-2-only"]
        if style == "ios":
            block.append(" metric-style wide")  # the narrow style ends at 63
            block += redistribute_lines(node, "igp", "", " level-2")
        else:
            block += redistribute_lines(node, "igp", "ipv4 ", " level-2")
        block += sr_mpls_lines()
        out += block + ["!"]
    elif igp == "rip":
        if style == "ios":
            block = ["router rip", " version 2", " no auto-summary"]
            block += [" network %s" % net for net in node_v4_networks(node)]
        else:
            block = ["router rip", " version 2"]
            block += [" network %s" % name for name in rip_frr_ifaces(4)]
        block += redistribute_lines(node, "igp")
        out += block + ["!"]
        if v6:
            if style == "frr":
                out += ["router ripng"] + [" network %s" % name for name in rip_frr_ifaces(6)] + ["!"]
            else:
                out += ["ipv6 router rip %s" % tag, "!"]
    elif igp == "eigrp":
        if style == "frr":
            raise PlanError("eigrp has no configuration form this tool is sure of in the frr style; "
                            "use the ios style or a different igp")
        block = ["router eigrp %d" % plan["eigrp_as"], " no auto-summary"]
        block += [" network %s" % net for net in node_v4_networks(node)]
        block += redistribute_lines(node, "igp")
        out += block + ["!"]
    if v6_ospf:
        if style == "frr":
            out += ["router ospf6", " ospf6 router-id %s" % node["router_id"], "!"]
        else:
            out += ["ipv6 router ospf 1", " router-id %s" % node["router_id"], "!"]
    if bgp != "none":
        out += ["router bgp %d" % node["as"], " bgp router-id %s" % node["router_id"]]
        if style == "frr" and bgp == "ebgp":
            # frr exchanges nothing with another AS until both directions carry a policy, unless told so
            out.append(" no bgp ebgp-requires-policy")
        policy = plan["policy"]
        sends = style == "ios" and (policy["community_lists"] or any(
            "community" in c["set"] for clauses in policy["route_maps"].values() for c in clauses))
        neighbors = []
        if bgp == "ibgp":
            for other in plan["order"]:
                if other != node_name:
                    neighbors.append((plan["nodes"][other]["loopback"][0].ip, other, node["as"], True))
        else:
            for iface in node["interfaces"]:
                link = plan["links"][iface["link"] - 1]
                if iface["vrf"]:
                    continue  # its far end cannot be reached from the global table
                for other, other_index in link["ends"]:
                    if other != node_name:
                        far = plan["nodes"][other]["interfaces"][other_index - 1]["addresses"][0].ip
                        neighbors.append((far, other, plan["nodes"][other]["as"], False))
        origin = set(node["default_originate"]["bgp"])
        for addr, peer, peer_as, is_ibgp in neighbors:
            out.append(" neighbor %s remote-as %d" % (addr, peer_as))
            if is_ibgp:
                out.append(" neighbor %s update-source %s" % (addr, loname(style)))
            pol = node["neighbor_policy"].get(peer, {})
            if pol.get("bfd"):
                out.append(" neighbor %s %sbfd" % (addr, "fall-over " if style == "ios" else ""))
            if sends:
                out.append(" neighbor %s send-community" % addr)
            if "in" in pol:
                out.append(" neighbor %s route-map %s in" % (addr, pol["in"]))
            if "out" in pol:
                out.append(" neighbor %s route-map %s out" % (addr, pol["out"]))
            if peer in origin:
                out.append(" neighbor %s default-originate" % addr)
        if bgp == "ebgp":
            out.append(" network %s" % (node["loopback"][0].network if style == "frr"
                                        else "%s mask 255.255.255.255" % node["loopback"][0].ip))
        out += redistribute_lines(node, "bgp")
        if node["labeled_unicast"] or node["sixpe"] or node["l3vpn"]:
            if style == "frr":
                raise PlanError("the mpls bgp address families (l3vpn, labeled unicast, 6pe) have no form "
                                "this tool is sure of in the frr style; use the ios style")
            peer_addrs = [addr for addr, _p, _a, _i in neighbors]
            af = []
            if node["labeled_unicast"]:
                af.append("address-family ipv4")
                for a in peer_addrs:
                    af += [" neighbor %s activate" % a, " neighbor %s send-label" % a]
                af.append("exit-address-family")
            if node["sixpe"]:
                af.append("address-family ipv6")
                for a in peer_addrs:
                    af += [" neighbor %s activate" % a, " neighbor %s send-label" % a]
                af.append("exit-address-family")
            if node["l3vpn"]:
                for family in ["vpnv4"] + (["vpnv6"] if v6 else []):
                    af.append("address-family %s" % family)
                    for a in peer_addrs:
                        af.append(" neighbor %s activate" % a)
                    af.append("exit-address-family")
                for vname in sorted(node["vrfs"]):
                    for family in ["ipv4"] + (["ipv6"] if v6 else []):
                        af += ["address-family %s vrf %s" % (family, vname),
                               " redistribute connected", "exit-address-family"]
            out += [" " + line for line in af]
        if node["evpn"]:
            if style == "ios":
                raise PlanError("evpn has no form this tool is sure of in the ios style; use the frr style")
            evpn = ["address-family l2vpn evpn"]
            for addr, _p, _a, _i in neighbors:
                evpn.append(" neighbor %s activate" % addr)
            evpn += [" advertise-all-vni", "exit-address-family"]
            out += [" " + line for line in evpn]
        out.append("!")
    out += policy_def_lines(plan, node, style)
    out += static_lines(node, style)
    out += services_lines(node, style)
    if node["srv6"]:
        if style == "ios":
            raise PlanError("srv6 has no form this tool is sure of in the ios style; use the frr style")
        loc = node["srv6"]["locator"]
        out += ["segment-routing", " srv6", "  locators", "   locator default",
                "    prefix %s" % loc, "!"]
    if style == "ios":
        out += ["line vty 0 4", " login local", " transport input ssh", "!"]
    return "\n".join(out) + "\n"


def render_text(plan):
    out = ["Plan %s: %d nodes, %d links, igp %s, bgp %s" % (
        plan["name"], len(plan["nodes"]), len(plan["links"]), plan["igp"], plan["bgp"])]
    for name in plan["order"]:
        node = plan["nodes"][name]
        out.append("%s%s" % (name, "  (AS %d)" % node["as"] if node["as"] else ""))
        out.append("    %-8s %s" % ("loopback", ", ".join(str(a) for a in node["loopback"])))
        for iface in node["interfaces"]:
            out.append("    %-8s %-40s %s, cost %d" % ("eth%d" % iface["index"], ", ".join(str(a) for a in iface["addresses"]),
                                                       iface["description"], iface["cost"]))
    out.append("Pools:")
    for key, used, size in pool_use(plan):
        out.append("    %-10s %-22s %d of %d addresses assigned (%.1f%%)" % (key, plan["pools"][key], used, size,
                                                                              100.0 * used / size))
    if any(link["vlan"] for link in plan["links"]):
        out.append("Note: a VLAN subinterface such as eth1.100 assumes the VLAN device already exists on an FRR host.")
    if any(plan["nodes"][n]["evpn"] for n in plan["order"]):
        out.append("Note: EVPN advertises every locally-configured VNI; the VNI to VLAN or VRF mapping and the "
                   "VXLAN device are host system settings on an FRR host.")
    return "\n".join(out)


def pool_use(plan):
    rows = []
    every = [a for n in plan["nodes"].values() for a in n["loopback"]] + \
            [a for n in plan["nodes"].values() for i in n["interfaces"] for a in i["addresses"]]
    for key in sorted(plan["pools"]):
        net = plan["pools"][key]
        rows.append((key, sum(1 for a in every if a.version == net.version and a.ip in net), net.num_addresses))
    return rows


def plan_rows(plan):
    rows = [["kind", "value", "name"]]
    for key in sorted(plan["pools"]):
        rows.append(["prefix", str(plan["pools"][key]), csv_safe("pool " + key)])
    for link in plan["links"]:
        for net in link["nets"]:
            rows.append(["prefix", str(net), csv_safe("link %d" % link["index"])])
    for name in plan["order"]:
        node = plan["nodes"][name]
        for a in node["loopback"]:
            rows.append(["address", str(a), csv_safe("%s loopback" % name)])
        for iface in node["interfaces"]:
            for a in iface["addresses"]:
                rows.append(["address", str(a), csv_safe("%s eth%d" % (name, iface["index"]))])
    return rows


def snapshot(plan):
    """The planned network in the form nettopo.py loads."""
    nodes, edges = {}, []
    for name in plan["order"]:
        node = plan["nodes"][name]
        prefixes = {str(a.network): 0 for a in node["loopback"] if a.version == 4}
        for iface in node["interfaces"]:
            if iface["vrf"]:
                continue
            prefixes[str(iface["addresses"][0].network)] = iface["cost"]
        nodes[node["router_id"]] = {"name": name, "kind": "router", "prefixes": prefixes, "areas": ["0.0.0.0"], "seen": True}
    for link in plan["links"]:
        if link["vrf"]:
            continue  # no routing protocol runs there
        ends = [(plan["nodes"][m]["router_id"], str(plan["nodes"][m]["interfaces"][i - 1]["addresses"][0].ip))
                for m, i in link["ends"]]
        if link["lan"]:
            lan = "net:%s" % ends[0][1]
            nodes[lan] = {"name": "lan %s" % link["nets"][0], "kind": "net", "prefixes": {}, "areas": [], "seen": True}
            for rid, addr in ends:
                edges += [[rid, lan, link["cost"], addr], [lan, rid, 0, ""]]
        else:
            (a, addr_a), (b, addr_b) = ends
            edges += [[a, b, link["cost"], addr_a], [b, a, link["cost"], addr_b]]
    return {"format": "nettopo-snapshot", "version": 1, "source": plan["name"], "nodes": nodes, "edges": sorted(edges)}


# --------------------------------------------------------------------- IPAM

def read_ipam(path):
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.reader(fh))
    except OSError as exc:
        raise PlanError("cannot read %s: %s" % (path, exc.strerror or exc))
    if not rows:
        raise PlanError("%s is empty" % path)
    head = [h.strip().lower() for h in rows[0]]
    if head[:2] != ["kind", "value"]:
        raise PlanError("%s: the first line must be the header kind,value,name" % path)
    prefixes, addresses, findings = [], [], []
    for lineno, row in enumerate(rows[1:], 2):
        if not row or not any(c.strip() for c in row):
            continue
        if len(row) < 2:
            raise PlanError("%s line %d: expected kind,value" % (path, lineno))
        kind, value = row[0].strip().lower(), row[1].strip().lstrip("'")
        label = row[2].strip() if len(row) > 2 else ""
        try:
            if kind == "prefix":
                net = ipaddress.ip_network(value, strict=False)
                if str(net) != str(ipaddress.ip_interface(value)):
                    findings.append("line %d: prefix %s has host bits set; the network is %s" % (lineno, value, net))
                prefixes.append((net, label, lineno))
            elif kind == "address":
                addresses.append((ipaddress.ip_interface(value), label, lineno))
            else:
                raise PlanError("%s line %d: kind must be prefix or address, got %r" % (path, lineno, row[0]))
        except ValueError:
            raise PlanError("%s line %d: %r is not a valid %s" % (path, lineno, value, kind))
    if not prefixes and not addresses:
        raise PlanError("%s holds no prefixes and no addresses" % path)
    return prefixes, addresses, findings


def parent_of(item, prefixes):
    """The narrowest prefix that holds the address or the (smaller) prefix."""
    best = None
    for net, _label, _line in prefixes:
        if net.version != item.version:
            continue
        inside = (item in net) if not isinstance(item, type(net)) else (item != net and item.subnet_of(net))
        if inside and (best is None or net.prefixlen > best.prefixlen):
            best = net
    return best


class PrefixIndex(object):
    """Finds the narrowest listed prefix around an address or a prefix by
    trying each prefix length that occurs, longest first, so the cost of one
    lookup does not grow with the number of prefixes."""

    def __init__(self, networks):
        self.by_length = {}
        for net in networks:
            self.by_length.setdefault((net.version, net.prefixlen), {})[int(net.network_address)] = net
        self.lengths = {}
        for version, length in self.by_length:
            self.lengths.setdefault(version, []).append(length)
        for version in self.lengths:
            self.lengths[version].sort(reverse=True)

    def _find(self, version, value, bits, below):
        for length in self.lengths.get(version, ()):
            if length >= below:
                continue
            hit = self.by_length[(version, length)].get(value >> (bits - length) << (bits - length))
            if hit is not None:
                return hit
        return None

    def of_address(self, ip):
        return self._find(ip.version, int(ip), ip.max_prefixlen, ip.max_prefixlen + 1)

    def of_network(self, net):
        return self._find(net.version, int(net.network_address), net.max_prefixlen, net.prefixlen)


def ipam_report(prefixes, addresses, findings):
    out = list(findings)
    seen = {}
    for net, _label, lineno in prefixes:
        if net in seen:
            out.append("line %d: prefix %s is listed twice (first on line %d)" % (lineno, net, seen[net]))
        seen.setdefault(net, lineno)
    seen = {}
    index = PrefixIndex(p[0] for p in prefixes)
    for addr, _label, lineno in addresses:
        if addr.ip in seen:
            out.append("line %d: address %s is listed twice (first on line %d)" % (lineno, addr.ip, seen[addr.ip]))
        seen.setdefault(addr.ip, lineno)
        home = index.of_address(addr.ip)
        if home is None:
            out.append("line %d: address %s lies in no listed prefix" % (lineno, addr.ip))
            continue
        if addr.network.prefixlen != home.prefixlen and addr.network.prefixlen != addr.max_prefixlen:
            out.append("line %d: address %s is written with /%d but its prefix %s is a /%d" % (
                lineno, addr.ip, addr.network.prefixlen, home, home.prefixlen))
        if home.version == 4 and home.prefixlen < 31 and addr.ip in (home.network_address, home.broadcast_address):
            out.append("line %d: address %s is the %s address of %s" % (
                lineno, addr.ip, "network" if addr.ip == home.network_address else "broadcast", home))
    unique = sorted(set(p[0] for p in prefixes), key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    table = []
    children_of, hosts_of = {}, {}
    for net in unique:
        children_of.setdefault(index.of_network(net), []).append(net)
    for a, _l, _n in addresses:
        hosts_of.setdefault(index.of_address(a.ip), set()).add(a.ip)
    for net in unique:
        children = children_of.get(net, [])
        hosts = hosts_of.get(net, set())
        size = net.num_addresses
        if net.version == 4 and net.prefixlen < 31 and not children:
            size -= 2  # network and broadcast cannot be assigned
        used = sum(c.num_addresses for c in children) + len(hosts)
        depth = sum(1 for o in unique if o != net and o.version == net.version and net.subnet_of(o))
        table.append((depth, net, used, size))
    return out, table


def free_address(prefix, prefixes, addresses):
    net = ipaddress.ip_network(prefix, strict=True)
    taken = set(a.ip for a, _l, _n in addresses)
    children = [p for p, _l, _n in prefixes if p != net and p.version == net.version and p.subnet_of(net)]
    first = int(net.network_address) + (1 if net.version == 4 and net.prefixlen < 31 else 0)
    last = int(net.broadcast_address) - (1 if net.version == 4 and net.prefixlen < 31 else 0)
    candidate = first
    while candidate <= last:
        ip = ipaddress.ip_address(candidate)
        block = next((c for c in children if ip in c), None)
        if block is not None:
            candidate = int(block.broadcast_address) + 1  # a child prefix is spoken for as a whole
        elif ip in taken:
            candidate += 1
        else:
            return ip
    return None


def free_prefix(parent, length, prefixes):
    net = ipaddress.ip_network(parent, strict=True)
    if not net.prefixlen <= length <= net.max_prefixlen:
        raise PlanError("--length must be between %d and %d for %s" % (net.prefixlen, net.max_prefixlen, net))
    taken = [p for p, _l, _n in prefixes if p != net and p.version == net.version and p.overlaps(net)]
    size = 2 ** (net.max_prefixlen - length)
    candidate = int(net.network_address)
    while candidate <= int(net.broadcast_address):
        block = ipaddress.ip_network((candidate, length))
        clash = [p for p in taken if p.overlaps(block)]
        if not clash:
            return block
        # continue after the largest block in the way, on a boundary of the wanted size
        beyond = max(int(p.broadcast_address) for p in clash) + 1
        candidate = max(candidate + size, -(-beyond // size) * size)
    return None


# ---------------------------------------------------------------------- CLI

def write_new(path, text):
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    except FileExistsError:
        raise PlanError("%s already exists; choose a new name" % path)
    except OSError as exc:
        raise PlanError("cannot write %s: %s" % (path, exc.strerror or exc))


def build_parser():
    p = argparse.ArgumentParser(prog="netplan.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("plan", nargs="?", help="the plan file (JSON)")
    p.add_argument("--configs", metavar="DIR", help="write one configuration per node into this new folder")
    p.add_argument("--style", choices=("frr", "ios"), default="frr", help="configuration style (default frr)")
    p.add_argument("--snapshot", metavar="FILE", help="save the planned topology for nettopo.py")
    p.add_argument("--csv", metavar="FILE", help="export prefixes and addresses as CSV")
    p.add_argument("--json", action="store_true", help="print the plan as JSON")
    p.add_argument("--ipam", metavar="FILE", help="check an address plan kept as CSV")
    p.add_argument("--next-ip", metavar="PREFIX", help="with --ipam: first free address in this prefix")
    p.add_argument("--next-prefix", metavar="PREFIX", help="with --ipam and --length: first free block in this prefix")
    p.add_argument("--length", type=int, metavar="N", help="prefix length of the block --next-prefix looks for")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if bool(args.plan) == bool(args.ipam):
        parser.error("give a plan file, or --ipam FILE")
    if (args.next_ip or args.next_prefix or args.length is not None) and not args.ipam:
        parser.error("--next-ip, --next-prefix and --length go with --ipam")
    if bool(args.next_prefix) != (args.length is not None):
        parser.error("--next-prefix and --length go together")
    if args.ipam and (args.configs or args.snapshot or args.csv or args.json):
        parser.error("--ipam cannot be combined with the plan outputs")
    try:
        if args.ipam:
            return run_ipam(args)
        return run_plan(args)
    except PlanError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run_ipam(args):
    prefixes, addresses, findings = read_ipam(args.ipam)
    try:
        if args.next_ip:
            ip = free_address(args.next_ip, prefixes, addresses)
            print(ip if ip is not None else "no free address in %s" % args.next_ip)
            return 0 if ip is not None else 1
        if args.next_prefix:
            block = free_prefix(args.next_prefix, args.length, prefixes)
            print(block if block is not None else "no free /%d in %s" % (args.length, args.next_prefix))
            return 0 if block is not None else 1
    except ValueError:
        raise PlanError("%r is not a network (host bits must be zero)" % (args.next_ip or args.next_prefix))
    problems, table = ipam_report(prefixes, addresses, findings)
    print("%d prefix(es), %d address(es)" % (len(prefixes), len(addresses)))
    for depth, net, used, size in table:
        print("    %s%-28s %d of %d used (%.1f%%)" % ("  " * depth, net, used, size, 100.0 * used / size if size else 0.0))
    print("%d finding(s)" % len(problems))
    for line in problems:
        print("    " + line)
    return 0


def run_plan(args):
    try:
        with open(args.plan, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise PlanError("cannot read %s: %s" % (args.plan, exc.strerror or exc))
    except RecursionError:
        raise PlanError("%s is nested too deeply to be a plan" % args.plan)
    except ValueError as exc:
        raise PlanError("%s is not valid JSON: %s" % (args.plan, exc))
    plan = build_plan(doc)
    for target in (args.snapshot, args.csv):
        if target and os.path.lexists(target):
            raise PlanError("%s already exists; choose a new name" % target)
    if args.configs:
        try:
            os.mkdir(args.configs)
        except FileExistsError:
            raise PlanError("%s already exists; give a folder that does not exist yet" % args.configs)
        except OSError as exc:
            raise PlanError("cannot create %s: %s" % (args.configs, exc.strerror or exc))
        for name in plan["order"]:
            write_new(os.path.join(args.configs, name + ".cfg"), render_config(plan, name, args.style))
        print("%d configuration(s) written to %s" % (len(plan["order"]), args.configs), file=sys.stderr)
    if args.snapshot:
        write_new(args.snapshot, json.dumps(snapshot(plan), indent=1, sort_keys=True) + "\n")
        print("topology snapshot written to %s" % args.snapshot, file=sys.stderr)
    if args.csv:
        with io.StringIO(newline="") as buf:
            csv.writer(buf, lineterminator="\n").writerows(plan_rows(plan))
            write_new(args.csv, buf.getvalue())
        print("plan exported to %s" % args.csv, file=sys.stderr)
    if args.json:
        print(json.dumps({"name": plan["name"], "nodes": [
            {"name": n, "as": plan["nodes"][n]["as"], "loopback": [str(a) for a in plan["nodes"][n]["loopback"]],
             "interfaces": [{"name": "eth%d" % i["index"], "addresses": [str(a) for a in i["addresses"]],
                             "cost": i["cost"], "peers": i["peers"]} for i in plan["nodes"][n]["interfaces"]]}
            for n in plan["order"]]}, sort_keys=True))
    else:
        print(render_text(plan))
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

    lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24", "lan": "10.2.0.0/16",
                                    "loopback6": "2001:db8::/64", "p2p6": "2001:db8:1::/64", "lan6": "2001:db8:2::/48"},
           "igp": "ospf", "bgp": "ibgp", "as": 65000, "nodes": ["r1", "r2", "r3", "r4"],
           "links": [["r1", "r2"], {"nodes": ["r2", "r3"], "cost": 20}, ["r3", "r4"], ["r4", "r1"],
                     {"nodes": ["r1", "r2", "r3"], "cost": 5}]}
    plan = build_plan(lab)
    n = plan["nodes"]
    check("loopbacks", [str(n[x]["loopback"][0]) for x in plan["order"]] == ["10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32", "10.0.0.4/32"]
          and str(n["r1"]["loopback"][1]) == "2001:db8::1/128")
    check("point-to-point links take consecutive /31 blocks",
          [str(l["nets"][0]) for l in plan["links"][:4]] == ["10.1.0.0/31", "10.1.0.2/31", "10.1.0.4/31", "10.1.0.6/31"]
          and [str(a) for a in n["r1"]["interfaces"][0]["addresses"]] == ["10.1.0.0/31", "2001:db8:1::/127"]
          and [str(a) for a in n["r2"]["interfaces"][0]["addresses"]] == ["10.1.0.1/31", "2001:db8:1::1/127"])
    check("a shared lan takes a /24 and skips the network address",
          str(plan["links"][4]["nets"][0]) == "10.2.0.0/24" and str(n["r1"]["interfaces"][2]["addresses"][0]) == "10.2.0.1/24"
          and str(n["r3"]["interfaces"][2]["addresses"][0]) == "10.2.0.3/24" and str(plan["links"][4]["nets"][1]) == "2001:db8:2::/64")
    check("pool use", [(k, u) for k, u, _s in pool_use(plan)] == [("lan", 3), ("lan6", 3), ("loopback", 4), ("loopback6", 4), ("p2p", 8), ("p2p6", 8)],
          repr(pool_use(plan)))
    frr = render_config(plan, "r2", "frr")
    check("frr configuration", "interface eth1\n description to r1\n ip address 10.1.0.1/31\n ipv6 address 2001:db8:1::1/127\n"
          " ip ospf area 0\n ip ospf cost 10\n ip ospf network point-to-point\n ipv6 ospf6 area 0\n ipv6 ospf6 cost 10\n"
          " ipv6 ospf6 network point-to-point\n no shutdown\n" in frr
          and "router ospf\n ospf router-id 10.0.0.2\n" in frr
          and " neighbor 10.0.0.1 remote-as 65000\n neighbor 10.0.0.1 update-source lo\n" in frr
          and frr.count("remote-as") == 3 and "ip ospf cost 5\n ipv6 ospf6 area 0\n ipv6 ospf6 cost 5\n no shutdown" in frr, frr)
    ios = render_config(plan, "r2", "ios")
    check("ios configuration", "interface GigabitEthernet0/1\n description to r1\n ip address 10.1.0.1 255.255.255.254\n" in ios
          and " ip ospf 1 area 0\n" in ios and "router ospf 1\n router-id 10.0.0.2\n" in ios and "line vty 0 4\n login local\n" in ios, ios)
    ebgp = dict(lab, bgp="ebgp", igp="isis", nodes=[{"name": "r%d" % i, "as": 65000 + i} for i in (1, 2, 3, 4)])
    ebgp.pop("as")
    text = render_config(build_plan(ebgp), "r1", "frr")
    check("ebgp and is-is configuration", "router bgp 65001\n" in text and " neighbor 10.1.0.1 remote-as 65002\n" in text
          and " neighbor 10.1.0.6 remote-as 65004\n" in text and " neighbor 10.2.0.2 remote-as 65002\n" in text
          and "router isis lab\n net 49.0001.0100.0000.0001.00\n" in text and " ip router isis lab\n ipv6 router isis lab\n isis metric 10\n" in text
          and "router-id 10.0.0.1\n no bgp ebgp-requires-policy\n" in text, text)

    # OSPFv3: the igp is ospf and the lab has IPv6 pools, so r2 above also runs ospf6
    check("ospf6 frr", " ip ospf area 0\n ipv6 ospf6 area 0\n!" in frr
          and " ipv6 ospf6 cost 5\n no shutdown\n!" in frr
          and "router ospf6\n ospf6 router-id 10.0.0.2\n!" in frr, frr)
    check("ospf6 ios", " ip ospf 1 area 0\n ipv6 ospf 1 area 0\n!" in ios
          and " ipv6 ospf 1 area 0\n ipv6 ospf cost 10\n ipv6 ospf network point-to-point\n no shutdown\n!" in ios
          and ios.count("ipv6 unicast-routing\n") == 1 and "ipv6 unicast-routing" not in frr
          and "ipv6 router ospf 1\n router-id 10.0.0.2\n!" in ios, ios)
    # the is-is lab has the same IPv6 pools but no ospf6, because the igp is not ospf
    check("no ospf6 when the igp is is-is", "ospf6" not in text)

    # a plan that uses none of the new keys is byte for byte the earlier output
    ipv4 = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
            "igp": "ospf", "bgp": "ibgp", "as": 65000, "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}
    expected = "\n".join([
        "hostname r1", "!", "interface lo", " ip address 10.0.0.1/32", " ip ospf area 0", "!",
        "interface eth1", " description to r2", " ip address 10.1.0.0/31", " ip ospf area 0",
        " ip ospf cost 10", " ip ospf network point-to-point", " no shutdown", "!",
        "router ospf", " ospf router-id 10.0.0.1", "!",
        "router bgp 65000", " bgp router-id 10.0.0.1",
        " neighbor 10.0.0.2 remote-as 65000", " neighbor 10.0.0.2 update-source lo", "!"]) + "\n"
    ipv4_out = render_config(build_plan(ipv4), "r1", "frr")
    check("a plan without the new keys is unchanged, byte for byte", ipv4_out == expected, ipv4_out)

    # ------------------------------------------------------------- routing policy
    pol_lab = {"name": "pol", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
               "igp": "ospf", "bgp": "ebgp",
               "nodes": [
                   {"name": "r1", "as": 64496,
                    "static": [{"prefix": "203.0.113.0/24", "via": "10.1.0.1"}],
                    "neighbor_policy": [{"peer": "r2", "in": "RM-IN", "out": "RM-OUT"}],
                    "redistribute": {"igp": ["connected"], "bgp": [{"protocol": "static", "route_map": "RM-OUT"}]},
                    "default_originate": {"igp": True, "bgp": ["r2"]}},
                   {"name": "r2", "as": 64497}],
               "links": [["r1", "r2"]],
               "policy": {
                   "prefix_lists": {"PL-NET": [{"seq": 5, "action": "permit", "prefix": "203.0.113.0/24", "le": 24}]},
                   "as_path_lists": {"AP-LOCAL": [{"action": "permit", "regex": "^$"}]},
                   "community_lists": {"CL-NO": [{"action": "permit", "community": "64496:100"}]},
                   "route_maps": {
                       "RM-IN": [{"seq": 10, "action": "permit", "match": {"prefix_list": "PL-NET"},
                                  "set": {"local_preference": 200}}],
                       "RM-OUT": [{"seq": 10, "action": "permit", "match": {"as_path": "AP-LOCAL", "community": "CL-NO"},
                                   "set": {"metric": 50, "community": "64496:200"}}]}}}
    pol_plan = build_plan(pol_lab)
    pol_frr = render_config(pol_plan, "r1", "frr")
    pol_ios = render_config(pol_plan, "r1", "ios")
    check("policy route maps, matches and sets (frr)",
          "ip prefix-list PL-NET seq 5 permit 203.0.113.0/24\n" in pol_frr
          and "bgp as-path access-list AP-LOCAL permit ^$\n" in pol_frr
          and "bgp community-list standard CL-NO permit 64496:100\n" in pol_frr
          and "route-map RM-IN permit 10\n match ip address prefix-list PL-NET\n set local-preference 200\n!" in pol_frr
          and "route-map RM-OUT permit 10\n match as-path AP-LOCAL\n match community CL-NO\n"
              " set metric 50\n set community 64496:200\n!" in pol_frr, pol_frr)
    check("policy static route, neighbour route maps, redistribution, default origination (frr)",
          "ip route 203.0.113.0/24 10.1.0.1\n" in pol_frr
          and " neighbor 10.1.0.1 route-map RM-IN in\n neighbor 10.1.0.1 route-map RM-OUT out\n" in pol_frr
          and " neighbor 10.1.0.1 default-originate\n" in pol_frr
          and "router ospf\n ospf router-id 10.0.0.1\n redistribute connected\n default-information originate always\n!" in pol_frr
          and " redistribute static route-map RM-OUT\n" in pol_frr, pol_frr)
    check("policy lists and static route in ios form",
          "ip as-path access-list AP-LOCAL permit ^$\n" in pol_ios
          and "ip community-list standard CL-NO permit 64496:100\n" in pol_ios
          and "ip prefix-list PL-NET seq 5 permit 203.0.113.0/24\n" in pol_ios
          and "ip route 203.0.113.0 255.255.255.0 10.1.0.1\n" in pol_ios
          and "router ospf 1\n router-id 10.0.0.1\n redistribute connected subnets\n default-information originate always\n!" in pol_ios
          and " neighbor 10.1.0.1 send-community\n" in pol_ios and "send-community" not in pol_frr, pol_ios)
    forms = {"name": "f", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "isis", "bgp": "none", "nodes": [
        {"name": "r1", "redistribute": {"igp": [{"protocol": "static", "route_map": "RM"}]}, "static": [{"prefix": "0.0.0.0/0", "via": "10.1.0.1"}]}, "r2"],
        "links": [{"nodes": ["r1", "r2"], "cost": 500, "vlan": 7}],
        "policy": {"prefix_lists": {"PL": [{"prefix": "10.0.0.0/8", "ge": 8}, {"prefix": "192.0.2.0/24", "ge": 25, "le": 30}, {"prefix": "0.0.0.0/0", "ge": 0, "le": 0}]},
                   "route_maps": {"RM": [{"match": {"prefix_list": "PL"}}, {"action": "deny"}]}}}
    got = {st: render_config(build_plan(forms), "r1", st) for st in ("frr", "ios")}
    check("is-is redistribution and metrics", " redistribute ipv4 static level-2 route-map RM\n" in got["frr"]
          and " metric-style wide\n redistribute static level-2 route-map RM\n" in got["ios"], repr(got))
    check("entries without a number keep their order", "seq 5 permit 10.0.0.0/8 le 32\nip prefix-list PL seq 10 permit 192.0.2.0/24 ge 25 le 30\n"
          "ip prefix-list PL seq 15 permit 0.0.0.0/0\nroute-map RM permit 10\n" in got["frr"] and "route-map RM deny 20\n" in got["frr"], got["frr"])
    check("the parent of a subinterface is up (ios)", "interface GigabitEthernet0/1\n no shutdown\n!\ninterface GigabitEthernet0/1.7\n" in got["ios"], got["ios"])
    own = render_config(build_plan(dict(forms, igp="ospf", nodes=[dict(forms["nodes"][0], default_originate={"igp": True}), "r2"])), "r1", "frr")
    check("a default route of its own is announced while it exists", " default-information originate\n" in own, own)

    def pol_rejects(label, want, mutate):
        doc = json.loads(json.dumps(pol_lab))
        mutate(doc)
        try:
            build_plan(doc)
            check("policy rejects: " + label, False, "the plan was accepted")
        except PlanError as exc:
            check("policy rejects: " + label, want in str(exc), str(exc))

    pol_rejects("a sequence number used twice", "seq 7 is used twice",
                lambda d: d["policy"]["prefix_lists"].update(PX=[{"seq": 7, "prefix": "10.0.0.0/8"}, {"seq": 7, "prefix": "11.0.0.0/8"}]))
    pol_rejects("a route map that matches an undefined prefix list", "not defined in policy",
                lambda d: d["policy"]["route_maps"]["RM-IN"][0]["match"].update({"prefix_list": "NOPE"}))
    pol_rejects("a neighbour policy that names an undefined route map", "not defined in policy",
                lambda d: d["nodes"][0]["neighbor_policy"][0].update({"in": "NOPE"}))
    pol_rejects("redistribution through an undefined route map", "not defined in policy",
                lambda d: d["nodes"][0]["redistribute"]["bgp"].append({"protocol": "connected", "route_map": "NOPE"}))
    pol_rejects("a default route in the igp when the igp is is-is", "emits for ospf only",
                lambda d: d.update({"igp": "isis"}))
    pol_rejects("a neighbour policy when bgp is none", "bgp is none",
                lambda d: d.update({"bgp": "none"}))
    pol_rejects("an AS-path regex with a space", "may use only digits",
                lambda d: d["policy"]["as_path_lists"]["AP-LOCAL"].__setitem__(0, {"action": "permit", "regex": "rm -rf"}))
    pol_rejects("a community that is not AS:value", "must be AS:value",
                lambda d: d["policy"]["community_lists"]["CL-NO"].__setitem__(0, {"action": "permit", "community": "bad!"}))
    pol_rejects("a neighbour policy for a node that is not a neighbour", "is not another node",
                lambda d: d["nodes"][0]["neighbor_policy"][0].update({"peer": "r9"}))
    pol_rejects("an unknown top-level key", "unknown key",
                lambda d: d.update({"vrfs": {}}))
    pol_rejects("an unknown node key", "unknown key",
                lambda d: d["nodes"][0].update({"vlan": 10}))

    # ebgp peers that share no link are not neighbours, so a policy for them is refused
    gap = {"name": "gap", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
           "igp": "ospf", "bgp": "ebgp",
           "nodes": [{"name": "r1", "as": 64496, "neighbor_policy": [{"peer": "r3", "in": "RM"}]},
                     {"name": "r2", "as": 64497}, {"name": "r3", "as": 64498}],
           "links": [["r1", "r2"], ["r2", "r3"]],
           "policy": {"prefix_lists": {"PL": [{"prefix": "203.0.113.0/24"}]},
                      "route_maps": {"RM": [{"match": {"prefix_list": "PL"}}]}}}
    try:
        build_plan(gap)
        check("a policy for a non-adjacent ebgp peer is refused", False, "accepted")
    except PlanError as exc:
        check("a policy for a non-adjacent ebgp peer is refused", "not BGP neighbours" in str(exc), str(exc))

    # --------------------------------------------------------- RIP, RIPng, EIGRP
    rip_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24",
                                        "loopback6": "2001:db8::/64", "p2p6": "2001:db8:1::/64"},
               "igp": "rip", "bgp": "none", "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}
    rip_plan = build_plan(rip_lab)
    rip_frr = render_config(rip_plan, "r1", "frr")
    rip_ios = render_config(rip_plan, "r1", "ios")
    check("rip version 2 and ripng (frr)",
          "router rip\n version 2\n network lo\n network eth1\n!" in rip_frr
          and "router ripng\n network lo\n network eth1\n!" in rip_frr, rip_frr)
    check("rip version 2 and ripng (ios)",
          "router rip\n version 2\n no auto-summary\n network 10.0.0.0\n!" in rip_ios
          and "ipv6 router rip lab\n!" in rip_ios
          and " ipv6 rip lab enable\n no shutdown\n" in rip_ios, rip_ios)
    eigrp_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
                 "igp": "eigrp", "eigrp_as": 100, "bgp": "none", "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}
    eigrp_plan = build_plan(eigrp_lab)
    eigrp_ios = render_config(eigrp_plan, "r1", "ios")
    check("eigrp (ios)", "router eigrp 100\n no auto-summary\n network 10.0.0.0\n!" in eigrp_ios, eigrp_ios)
    try:
        render_config(eigrp_plan, "r1", "frr")
        check("eigrp is refused in the frr style", False, "it was generated")
    except PlanError as exc:
        check("eigrp is refused in the frr style", "eigrp" in str(exc) and "frr" in str(exc), str(exc))
    for label, want, doc in (
            ("eigrp needs eigrp_as", "needed for an eigrp igp",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "eigrp",
              "bgp": "none", "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}),
            ("eigrp_as without an eigrp igp", "not eigrp",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf",
              "eigrp_as": 100, "bgp": "none", "nodes": ["r1", "r2"], "links": [["r1", "r2"]]})):
        try:
            build_plan(doc)
            check("rejects: " + label, False, "accepted")
        except PlanError as exc:
            check("rejects: " + label, want in str(exc), str(exc))

    # ------------------------------------------------------ VRFs and VLAN subinterfaces
    vrf_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24",
                                        "loopback6": "2001:db8::/64", "p2p6": "2001:db8:1::/64"},
               "igp": "ospf", "bgp": "ibgp", "as": 65000,
               "nodes": [{"name": "r1", "vrfs": {"CUST": {"rd": "65000:1", "import": ["65000:1"], "export": ["65000:1"]}}},
                         {"name": "r2", "vrfs": {"CUST": {"rd": "65000:1", "import": ["65000:1"], "export": ["65000:1"]}}}],
               "links": [{"nodes": ["r1", "r2"], "vlan": 100, "vrf": "CUST"}, ["r1", "r2"]]}
    vrf_plan = build_plan(vrf_lab)
    vrf_ios = render_config(vrf_plan, "r1", "ios")
    check("vrf definition with rd and route targets (ios)",
          "vrf definition CUST\n rd 65000:1\n address-family ipv4\n  route-target export 65000:1\n"
          "  route-target import 65000:1\n exit-address-family\n address-family ipv6\n"
          "  route-target export 65000:1\n  route-target import 65000:1\n exit-address-family\n!" in vrf_ios, vrf_ios)
    check("vlan subinterface and vrf membership, no core igp on it (ios)",
          "interface GigabitEthernet0/1.100\n description to r2\n encapsulation dot1Q 100\n"
          " vrf forwarding CUST\n ip address 10.1.0.0 255.255.255.254\n ipv6 address 2001:db8:1::/127\n"
          " no shutdown\n" in vrf_ios, vrf_ios)
    try:
        render_config(vrf_plan, "r1", "frr")
        check("vrf is refused in the frr style", False, "it was generated")
    except PlanError as exc:
        check("vrf is refused in the frr style", "vrf" in str(exc) and "frr" in str(exc), str(exc))
    for label, want, mutate in (
            ("a link vrf the node does not define", "does not define",
             lambda d: d["links"].append({"nodes": ["r1", "r2"], "vrf": "NONE"})),
            ("a vrf rd that is not ASN:value", "must be ASN:value",
             lambda d: d["nodes"][0]["vrfs"]["CUST"].update({"rd": "bad"})),
            ("a route target that is not ASN:value", "must be ASN:value",
             lambda d: d["nodes"][0]["vrfs"]["CUST"].update({"export": ["bad"]}))):
        doc = json.loads(json.dumps(vrf_lab))
        mutate(doc)
        try:
            build_plan(doc)
            check("rejects: " + label, False, "accepted")
        except PlanError as exc:
            check("rejects: " + label, want in str(exc), str(exc))

    # ------------------------------------- VRRP, DHCP relay, DHCP pool, BFD, LLDP, LAG
    fhrp_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24", "lan": "10.2.0.0/16"},
                "igp": "ospf", "bgp": "ebgp",
                "nodes": [{"name": "r1", "as": 64496, "neighbor_policy": [{"peer": "r2", "bfd": True}]},
                          {"name": "r2", "as": 64497}, {"name": "r3", "as": 64498}],
                "links": [{"nodes": ["r1", "r2", "r3"], "vrrp": {"group": 1, "virtual": "10.2.0.254",
                                                                 "priorities": {"r1": 110, "r2": 100}}},
                          {"nodes": ["r1", "r2"], "bfd": True}]}
    fhrp_plan = build_plan(fhrp_lab)
    for st in ("frr", "ios"):
        cfg = render_config(fhrp_plan, "r1", st)
        check("vrrp and bfd (%s)" % st,
              " vrrp 1 ip 10.2.0.254\n vrrp 1 priority 110\n no shutdown\n" in cfg
              and " ip ospf bfd\n" in cfg
              and all(" neighbor %s %sbfd\n" % (x, "fall-over " if st == "ios" else "") in cfg for x in ("10.2.0.2", "10.1.0.1"))
              and ((" bfd interval 300 min_rx 300 multiplier 3\n ip ospf bfd\n" in cfg) is (st == "ios")), cfg)
    svc_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24", "lan": "10.2.0.0/16"},
               "igp": "ospf", "bgp": "none",
               "nodes": [{"name": "r1", "lldp": True,
                          "dhcp_pools": [{"name": "USERS", "network": "10.2.0.0/24", "default_router": "10.2.0.254"}]},
                         {"name": "r2"}, {"name": "r3"}],
               "links": [{"nodes": ["r1", "r2", "r3"], "dhcp_relay": ["203.0.113.9"]}, {"nodes": ["r1", "r2"], "lag": 5}]}
    svc_plan = build_plan(svc_lab)
    svc_ios = render_config(svc_plan, "r1", "ios")
    check("dhcp relay, dhcp pool and lldp (ios)",
          " ip helper-address 203.0.113.9\n no shutdown\n" in svc_ios
          and "ip dhcp pool USERS\n network 10.2.0.0 255.255.255.0\n default-router 10.2.0.254\n!" in svc_ios
          and "lldp run" in svc_ios, svc_ios)
    check("link aggregation port-channel (ios)",
          "interface Port-channel5\n description to r2\n ip address 10.1.0.0 255.255.255.254\n ip ospf 1 area 0\n"
          " ip ospf cost 10\n ip ospf network point-to-point\n no shutdown\n!" in svc_ios
          and "interface GigabitEthernet0/2\n channel-group 5 mode active\n no shutdown\n!" in svc_ios, svc_ios)
    for label, want, doc in (
            ("lldp in frr", "lldp enablement has no form",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": [{"name": "r1", "lldp": True}, "r2"], "links": [["r1", "r2"]]}),
            ("dhcp pool in frr", "ios style only",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": [{"name": "r1", "dhcp_pools": [{"name": "P", "network": "10.2.0.0/24"}]}, "r2"],
              "links": [["r1", "r2"]]}),
            ("dhcp relay in frr", "dhcp relay",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": ["r1", "r2"], "links": [{"nodes": ["r1", "r2"], "dhcp_relay": ["203.0.113.9"]}]}),
            ("lag in frr", "link aggregation has no form",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": ["r1", "r2"], "links": [{"nodes": ["r1", "r2"], "lag": 5}]}),
            ("bfd on a rip igp", "ospf and is-is only",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "rip", "bgp": "none",
              "nodes": ["r1", "r2"], "links": [{"nodes": ["r1", "r2"], "bfd": True}]})):
        try:
            render_config(build_plan(doc), "r1", "frr")
            check("refuses in frr: " + label, False, "it was generated")
        except PlanError as exc:
            check("refuses in frr: " + label, want in str(exc), str(exc))
    for label, want, doc in (
            ("vrrp on a point-to-point link", "needs a shared LAN",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": ["r1", "r2"], "links": [{"nodes": ["r1", "r2"], "vrrp": {"group": 1, "virtual": "10.1.0.0"}}]}),
            ("vrrp virtual outside the subnet", "not inside the LAN subnet",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "lan": "10.2.0.0/16"}, "igp": "ospf", "bgp": "none",
              "nodes": ["r1", "r2", "r3"], "links": [{"nodes": ["r1", "r2", "r3"],
                                                      "vrrp": {"group": 1, "virtual": "203.0.113.1"}}]}),
            ("lag with a vlan", "cannot also carry a vlan or a vrf",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": ["r1", "r2"], "links": [{"nodes": ["r1", "r2"], "lag": 5, "vlan": 100}]})):
        try:
            build_plan(doc)
            check("rejects: " + label, False, "accepted")
        except PlanError as exc:
            check("rejects: " + label, want in str(exc), str(exc))

    # ------------------------------------- MPLS LDP, L3VPN, BGP labeled unicast, 6PE
    vpn = {"CUST": {"rd": "65000:1", "import": ["65000:1"], "export": ["65000:1"]}}
    mpls_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24",
                                         "loopback6": "2001:db8::/64", "p2p6": "2001:db8:1::/64"},
                "igp": "ospf", "bgp": "ibgp", "as": 65000,
                "nodes": [{"name": "r1", "vrfs": vpn, "l3vpn": True, "labeled_unicast": True, "sixpe": True},
                          {"name": "r2", "vrfs": vpn, "l3vpn": True}],
                "links": [{"nodes": ["r1", "r2"], "ldp": True}, {"nodes": ["r1", "r2"], "vrf": "CUST"}]}
    mpls_plan = build_plan(mpls_lab)
    mpls_ios = render_config(mpls_plan, "r1", "ios")
    check("mpls ldp on a core link (ios)",
          "mpls label protocol ldp\n!" in mpls_ios and " mpls ip\n no shutdown\n" in mpls_ios, mpls_ios)
    check("bgp labeled unicast and 6pe (ios)",
          " address-family ipv4\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 send-label\n exit-address-family\n" in mpls_ios
          and " address-family ipv6\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 send-label\n exit-address-family\n" in mpls_ios, mpls_ios)
    check("l3vpn vpnv4 and vpnv6 between loopbacks with per-vrf redistribution (ios)",
          " address-family vpnv4\n  neighbor 10.0.0.2 activate\n exit-address-family\n" in mpls_ios
          and " address-family vpnv6\n  neighbor 10.0.0.2 activate\n exit-address-family\n" in mpls_ios
          and " address-family ipv4 vrf CUST\n  redistribute connected\n exit-address-family\n" in mpls_ios
          and " address-family ipv6 vrf CUST\n  redistribute connected\n exit-address-family\n" in mpls_ios, mpls_ios)
    for label, want, doc in (
            ("mpls ldp in frr", "mpls ldp has no form",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": ["r1", "r2"], "links": [{"nodes": ["r1", "r2"], "ldp": True}]}),
            ("l3vpn address families in frr", "mpls bgp address families",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "ibgp",
              "as": 65000, "nodes": [{"name": "r1", "labeled_unicast": True}, "r2"], "links": [["r1", "r2"]]})):
        try:
            render_config(build_plan(doc), "r1", "frr")
            check("refuses in frr: " + label, False, "it was generated")
        except PlanError as exc:
            check("refuses in frr: " + label, want in str(exc), str(exc))
    for label, want, doc in (
            ("l3vpn needs ibgp", "needs ibgp",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "ebgp",
              "nodes": [{"name": "r1", "as": 64496, "vrfs": vpn, "l3vpn": True}, {"name": "r2", "as": 64497}],
              "links": [["r1", "r2"]]}),
            ("l3vpn needs a vrf", "needs at least one vrf",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "ibgp",
              "as": 65000, "nodes": [{"name": "r1", "l3vpn": True}, "r2"], "links": [["r1", "r2"]]})):
        try:
            build_plan(doc)
            check("rejects: " + label, False, "accepted")
        except PlanError as exc:
            check("rejects: " + label, want in str(exc), str(exc))

    # ------------------------------------- EVPN with VXLAN, segment routing, SRv6
    evpn_lab = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24",
                                         "loopback6": "2001:db8::/64", "p2p6": "2001:db8:1::/64"},
                "igp": "ospf", "bgp": "ibgp", "as": 65000,
                "nodes": [{"name": "r1", "evpn": True, "sr_mpls": {"index": 1}, "srv6": {"locator": "2001:db8:a::/48"}},
                          {"name": "r2", "evpn": True, "sr_mpls": {"index": 2}}],
                "links": [["r1", "r2"]]}
    evpn_plan = build_plan(evpn_lab)
    evpn_frr = render_config(evpn_plan, "r1", "frr")
    check("segment routing mpls prefix sid (frr)",
          "router ospf\n ospf router-id 10.0.0.1\n capability opaque\n segment-routing on\n"
          " segment-routing prefix 10.0.0.1/32 index 1\n!" in evpn_frr, evpn_frr)
    check("evpn l2vpn address family with advertise-all-vni (frr)",
          " address-family l2vpn evpn\n  neighbor 10.0.0.2 activate\n  advertise-all-vni\n exit-address-family\n" in evpn_frr, evpn_frr)
    check("srv6 locator (frr)",
          "segment-routing\n srv6\n  locators\n   locator default\n    prefix 2001:db8:a::/48\n!" in evpn_frr, evpn_frr)
    for label, want, doc in (
            ("evpn in ios", "evpn has no form",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "ibgp",
              "as": 65000, "nodes": [{"name": "r1", "evpn": True}, "r2"], "links": [["r1", "r2"]]}),
            ("segment routing mpls in ios", "segment routing mpls has no form",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": [{"name": "r1", "sr_mpls": {"index": 1}}, "r2"], "links": [["r1", "r2"]]}),
            ("srv6 in ios", "srv6 has no form",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": [{"name": "r1", "srv6": {"locator": "2001:db8:a::/48"}}, "r2"], "links": [["r1", "r2"]]})):
        try:
            render_config(build_plan(doc), "r1", "ios")
            check("refuses in ios: " + label, False, "it was generated")
        except PlanError as exc:
            check("refuses in ios: " + label, want in str(exc), str(exc))
    for label, want, doc in (
            ("sr_mpls under a rip igp", "under ospf or is-is",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "rip", "bgp": "none",
              "nodes": [{"name": "r1", "sr_mpls": {"index": 1}}, "r2"], "links": [["r1", "r2"]]}),
            ("srv6 locator that is not IPv6", "must be an IPv6 prefix",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": [{"name": "r1", "srv6": {"locator": "203.0.113.0/24"}}, "r2"], "links": [["r1", "r2"]]}),
            ("evpn without bgp", "evpn needs bgp",
             {"name": "l", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
              "nodes": [{"name": "r1", "evpn": True}, "r2"], "links": [["r1", "r2"]]})):
        try:
            build_plan(doc)
            check("rejects: " + label, False, "accepted")
        except PlanError as exc:
            check("rejects: " + label, want in str(exc), str(exc))

    here = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory() as tmp:
        def path(name):
            return os.path.join(tmp, name)

        def put(name, value):
            with open(path(name), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(value if isinstance(value, str) else json.dumps(value))
            return path(name)

        put("lab.json", lab)
        code, out, err = run(path("lab.json"))
        check("text plan", code == 0 and out.splitlines()[0] == "Plan lab: 4 nodes, 5 links, igp ospf, bgp ibgp"
              and "    p2p        10.1.0.0/24            8 of 256 addresses assigned (3.1%)" in out, out + err)
        code, out, err = run(path("lab.json"), "--json")
        doc = json.loads(out) if code == 0 else {}
        check("--json", [x["name"] for x in doc.get("nodes", [])] == ["r1", "r2", "r3", "r4"]
              and doc["nodes"][0]["interfaces"][0] == {"name": "eth1", "addresses": ["10.1.0.0/31", "2001:db8:1::/127"], "cost": 10, "peers": ["r2"]}, out)
        for style in ("frr", "ios"):
            code, out, err = run(path("lab.json"), "--configs", path("cfg_" + style), "--style", style)
            check("--configs --style " + style, code == 0 and sorted(os.listdir(path("cfg_" + style))) == ["r1.cfg", "r2.cfg", "r3.cfg", "r4.cfg"], err)
            code, out, err = run(path("lab.json"), "--configs", path("cfg_" + style))
            check("an existing folder is not written into (%s)" % style, code == 1 and "already exists" in err, err)
            audit_path = os.path.join(here, "netaudit.py")
            if os.path.exists(audit_path):  # the audit tool must accept what this tool generates
                import importlib.util
                spec = importlib.util.spec_from_file_location("netaudit_for_selftest", audit_path)
                auditor = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(auditor)
                links, found = auditor.audit(auditor.load([path("cfg_" + style)]))
                serious = [f for f in found if f[0] != "INFO"]
                # 4 point-to-point links, and the 3 pairs of routers on the shared lan
                check("generated %s configurations pass the audit" % style, not serious and len(links) == 7, repr(serious) + " %d" % len(links))
                # the same cross-check for a plan that uses routing policy: every
                # route map, prefix list, AS-path and community list it emits must
                # be defined, so netaudit must report no reference.undefined
                pol_devs = [auditor.parse_config(render_config(pol_plan, nm, style), nm) for nm in pol_plan["order"]]
                _pol_links, pol_found = auditor.audit(pol_devs)
                pol_serious = [f for f in pol_found if f[0] != "INFO"]
                check("generated %s policy configurations pass the audit" % style, not pol_serious, repr(pol_serious))
                # RIP/FHRP (both), EIGRP/VRF/VLAN/services/mpls (ios), EVPN+SR (frr) must audit cleanly
                igp_plans = [rip_plan, fhrp_plan]
                igp_plans += [eigrp_plan, vrf_plan, svc_plan, mpls_plan] if style == "ios" else [evpn_plan]
                for extra in igp_plans:
                    extra_devs = [auditor.parse_config(render_config(extra, nm, style), nm) for nm in extra["order"]]
                    _el, extra_found = auditor.audit(extra_devs)
                    extra_serious = [f for f in extra_found if f[0] != "INFO"]
                    check("generated %s %s configurations pass the audit" % (style, extra["igp"]),
                          not extra_serious, repr(extra_serious))
        code, out, err = run(path("lab.json"), "--snapshot", path("topo.json"), "--csv", path("plan.csv"))
        snap = json.load(open(path("topo.json"), encoding="utf-8")) if code == 0 else {}
        check("--snapshot", snap.get("format") == "nettopo-snapshot" and len(snap["nodes"]) == 5 and len(snap["edges"]) == 8 + 6
              and ["10.0.0.2", "10.0.0.3", 20, "10.1.0.2"] in snap["edges"], err)
        topo_path = os.path.join(here, "nettopo.py")
        if os.path.exists(topo_path):  # the topology tool must load what this tool saves
            import importlib.util
            spec = importlib.util.spec_from_file_location("nettopo_for_selftest", topo_path)
            topo_tool = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(topo_tool)
            topo, _log = topo_tool.load(path("topo.json"))
            found = topo_tool.shortest(topo.usable(), topo.resolve("r2"), topo.resolve("r3"))
            # r2 to r3 directly costs 20; over the shared lan it costs 5
            check("the saved topology gives the planned costs", found["cost"] == 5 and found["count"] == 1, repr(found))
        rows = list(csv.reader(open(path("plan.csv"), encoding="utf-8", newline=""))) if code == 0 else []
        check("--csv", rows[0] == ["kind", "value", "name"] and ["prefix", "10.1.0.0/31", "link 1"] in rows
              and ["address", "10.0.0.1/32", "r1 loopback"] in rows and len(rows) == 1 + 6 + 10 + 8 + 22, "%d" % len(rows))
        code, out, err = run("--ipam", path("plan.csv"))
        check("the exported plan passes the address check", code == 0 and "0 finding(s)" in out
              and "    10.1.0.0/24                  8 of 256 used (3.1%)" in out and "      10.1.0.0/31                  2 of 2 used (100.0%)" in out, out + err)
        code, out, err = run(path("lab.json"), "--csv", path("plan.csv"))
        check("an existing export is not replaced", code == 1 and "already exists" in err, err)

        ipam = ("kind,value,name\nprefix,10.0.0.0/16,site\nprefix,10.0.1.0/24,users\nprefix,10.0.1.7/24,typo\n"
                "prefix,10.0.2.0/24,servers\naddress,10.0.1.1/24,gw\naddress,10.0.1.1/24,again\naddress,10.0.1.0/24,net\n"
                "address,10.0.1.255/24,bcast\naddress,10.0.2.5/25,wrong mask\naddress,192.0.2.1/24,stray\n\n")
        put("ipam.csv", ipam)
        code, out, err = run("--ipam", path("ipam.csv"))
        for words in ("line 4: prefix 10.0.1.7/24 has host bits set; the network is 10.0.1.0/24",
                      "line 4: prefix 10.0.1.0/24 is listed twice (first on line 3)",
                      "line 7: address 10.0.1.1 is listed twice (first on line 6)",
                      "line 8: address 10.0.1.0 is the network address of 10.0.1.0/24",
                      "line 9: address 10.0.1.255 is the broadcast address of 10.0.1.0/24",
                      "line 10: address 10.0.2.5 is written with /25 but its prefix 10.0.2.0/24 is a /24",
                      "line 11: address 192.0.2.1 lies in no listed prefix",
                      "    10.0.0.0/16                  512 of 65536 used (0.8%)",
                      "      10.0.2.0/24                  1 of 254 used (0.4%)", "7 finding(s)"):
            check("address check: " + words[:44], code == 0 and words in out, out + err)
        for argv, want in ((["--next-ip", "10.0.2.0/24"], "10.0.2.1"), (["--next-ip", "10.0.1.0/24"], "10.0.1.2"),
                           (["--next-ip", "10.0.0.0/16"], "10.0.0.1"), (["--next-prefix", "10.0.0.0/16", "--length", "24"], "10.0.0.0/24"),
                           (["--next-prefix", "10.0.0.0/16", "--length", "22"], "10.0.4.0/22"),
                           (["--next-prefix", "10.0.0.0/16", "--length", "23"], "10.0.4.0/23")):
            code, out, err = run("--ipam", path("ipam.csv"), *argv)
            check("next free %s" % " ".join(argv[1:]), code == 0 and out.strip() == want, out + err)
        put("full.csv", "kind,value\nprefix,10.9.0.0/30\naddress,10.9.0.1/30\naddress,10.9.0.2/30\nprefix,10.8.0.0/24\nprefix,10.8.0.0/25\nprefix,10.8.0.128/25\n")
        code, out, err = run("--ipam", path("full.csv"), "--next-ip", "10.9.0.0/30")
        check("a full prefix", code == 1 and "no free address" in out, out)
        code, out, err = run("--ipam", path("full.csv"), "--next-prefix", "10.8.0.0/24", "--length", "26")
        check("a prefix with no free block", code == 1 and "no free /26" in out, out)

        def bad_plan(label, want, **change):
            doc = json.loads(json.dumps(lab))
            doc.update(change)
            code, out, err = run(put("bad.json", doc))
            check("bad plan: " + label, code == 1 and want in err, "%r %r" % (code, err))

        bad_plan("unknown node in a link", "is not a node", links=[["r1", "zz"]])
        bad_plan("node twice", "listed twice", nodes=["r1", "r1"])
        bad_plan("link to itself", "connects a node to itself", links=[["r1", "r1"]])
        bad_plan("one-node link", "at least two node names", links=[["r1"]])
        bad_plan("bad cost", "cost must be", links=[{"nodes": ["r1", "r2"], "cost": 0}])
        bad_plan("pool too small", "is full", pools=dict(lab["pools"], p2p="10.1.0.0/30"))
        bad_plan("overlapping pools", "overlap", pools=dict(lab["pools"], p2p="10.0.0.0/25"))
        bad_plan("pool with host bits", "is not a network", pools=dict(lab["pools"], p2p="10.1.0.1/24"))
        bad_plan("unknown pool", "unknown pool name", pools=dict(lab["pools"], wan="10.5.0.0/24"))
        bad_plan("no nodes", "lists no nodes", nodes=[])
        bad_plan("bad node name", "a node is a name", nodes=["r1", "bad name;rm"])
        bad_plan("unknown igp", "igp must be", igp="bogus")
        bad_plan("ibgp without igp", "needs an igp", igp="none")
        bad_plan("ebgp with one as", "different AS number", bgp="ebgp")
        bad_plan("missing lan pool", "needs a lan pool", pools={"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"})
        bad_plan("unknown link key", "link 1 has unknown key", links=[{"nodes": ["r1", "r2"], "nonsense": 1}])
        for label, argv, want, status in (
                ("missing plan", [path("none.json")], "cannot read", 1),
                ("plan that is not json", [put("x.json", "{")], "not valid JSON", 1),
                ("plan that is a list", [put("l.json", "[]")], "must be a JSON object", 1),
                ("ipam without header", ["--ipam", put("h.csv", "10.0.0.0/8\n")], "first line must be the header", 1),
                ("ipam with a bad value", ["--ipam", put("v.csv", "kind,value\nprefix,10.0.0.0/33\n")], "is not a valid prefix", 1),
                ("ipam with a bad kind", ["--ipam", put("k.csv", "kind,value\nvlan,10\n")], "kind must be prefix or address", 1),
                ("empty ipam", ["--ipam", put("e.csv", "")], "is empty", 1),
                ("ipam with a header only", ["--ipam", put("o.csv", "kind,value\n")], "holds no prefixes", 1),
                ("next-ip with host bits", ["--ipam", path("ipam.csv"), "--next-ip", "10.0.2.9/24"], "is not a network", 1),
                ("bad length", ["--ipam", path("ipam.csv"), "--next-prefix", "10.0.0.0/16", "--length", "8"], "--length must be between", 1),
                ("neither plan nor ipam", [], "", 2), ("both", [path("lab.json"), "--ipam", path("ipam.csv")], "", 2),
                ("next-ip without ipam", [path("lab.json"), "--next-ip", "10.0.0.0/24"], "", 2),
                ("length without next-prefix", ["--ipam", path("ipam.csv"), "--length", "24"], "", 2)):
            code, out, err = run(*argv)
            check("bad input: " + label, code == status and want in err, "%r %r" % (code, err))
        check("spreadsheet formulas are neutralised", csv_safe("=cmd") == "'=cmd" and csv_safe("r1 eth1") == "r1 eth1")

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; generated configurations were checked by netaudit.py and nettopo.py "
          "when those files sit beside this one, not loaded on a router)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
