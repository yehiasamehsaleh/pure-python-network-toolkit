#!/usr/bin/env python3
"""Routing topology analyser: turns a link-state database into a network model.

Works offline, with no access to the routers. Standard library only.

Inputs (detected from the content):
  - text of "show ip ospf database router" (Cisco IOS and FRR layouts)
  - text of "show isis database detail" (Cisco IOS and FRR layouts)
  - a snapshot saved by this tool with --save
  - an LSA log: one JSON object per line, as written by
    "sniffer.py --lsdb-out", which records every Router LSA seen on the wire
    with its arrival time. A log holds the history of the network.

What it answers:
  --summary              routers, links, networks
  --path SRC DST         cost, number of equal-cost paths, the paths
  --fail-link A,B        take a link out of service on the model (repeatable;
                         A,B,ADDRESS picks one of several parallel links)
  --fail-node N          take a router out of service on the model (repeatable)
                         With --path: before and after. Alone: which router
                         pairs lose their path or get a longer one.
  --compare OTHER        what differs between two states
  --timeline             (LSA log) every topology change with its time
  --at T                 (LSA log) the network as it was at time T
  --spof                 links and routers whose loss splits the network
  --check                one-way links, different metrics per direction, more
  --svg FILE, --dot FILE draw the model; --save FILE store it as a snapshot

Times for --at and --compare-at: seconds since the epoch, or +N for N seconds
after the first entry of the log (so +3 and +5 are T+3 s and T+5 s).

Examples:
  python nettopo.py lsdb.txt --path pe15 pe30
  python nettopo.py lsdb.txt --path pe15 pe30 --fail-link core10,core30
  python nettopo.py lsdb.txt --fail-node core10
  python nettopo.py lsas.jsonl --timeline
  python nettopo.py lsas.jsonl --at +3 --path pe15 pe30
  python nettopo.py lsas.jsonl --at +3 --compare lsas.jsonl --compare-at +5
  python nettopo.py lsdb.txt --spof --check --svg net.svg
"""
import argparse
import contextlib
import heapq
import html
import io
import ipaddress
import itertools
import json
import math
import os
import re
import sys
import tempfile

MAX_PATHS_SHOWN = 16
MAX_AGE = 3600  # an LSA at this age is being withdrawn (RFC 2328, MaxAge)


class TopoError(Exception):
    pass


def clean(text):
    """Printable ASCII only: names come from files and from the network."""
    return "".join(ch if 32 < ord(ch) < 127 else "." for ch in str(text))


class Topology(object):
    """Routers, the networks they attach to, and directed links with a cost.

    nodes: id -> {"name", "kind" ("router" or "net"), "prefixes": {prefix: metric}, "areas": [..]}
    edges: list of (src, dst, metric, label). The label tells parallel links
    apart (the interface address for OSPF)."""

    def __init__(self):
        self.nodes = {}
        self.edges = []
        self.source = ""

    def node(self, ident, kind="router"):
        ident = clean(ident)
        if ident not in self.nodes:
            # seen: the node's own LSA is in the data (False for a router
            # that only its neighbours mention)
            self.nodes[ident] = {"name": ident, "kind": kind, "prefixes": {}, "areas": [],
                                 "seen": kind == "net"}
        return self.nodes[ident]

    def add_edge(self, src, dst, metric, label=""):
        if isinstance(metric, bool) or not isinstance(metric, int) or not 0 <= metric <= 0xFFFFFFFF:
            raise TopoError("link %s -> %s has the cost %r; a cost is a whole number from 0 to 4294967295"
                            % (clean(src), clean(dst), metric))
        edge = (clean(src), clean(dst), int(metric), clean(label) if label else "")
        if edge not in self._edge_set():
            self.edges.append(edge)
            self._seen.add(edge)

    def _edge_set(self):
        if not hasattr(self, "_seen"):
            self._seen = set(self.edges)
        return self._seen

    def name(self, ident):
        return self.nodes[ident]["name"] if ident in self.nodes else ident

    def resolve(self, token):
        """Accept a router id or a name. Raises TopoError when unknown or ambiguous."""
        token = token.strip()
        if token in self.nodes:
            return token
        hits = sorted(i for i, n in self.nodes.items() if n["name"] == token)
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise TopoError("the name %r is used by several nodes: %s" % (token, ", ".join(hits)))
        low = token.lower()
        near = sorted(n["name"] for n in self.nodes.values() if low in n["name"].lower())[:6]
        raise TopoError("no router called %r in this topology%s" % (
            token, " (similar: %s)" % ", ".join(near) if near else ""))

    def routers(self):
        return sorted(i for i, n in self.nodes.items() if n["kind"] == "router" and n["seen"])

    # -- graph views
    def usable(self, fail_links=(), fail_nodes=()):
        """Adjacency after the two-way check that SPF applies: a link counts
        only when the far end also reports a link back. Returns
        {src: [(dst, metric, label)]}."""
        dead_nodes = set(fail_nodes)
        dead_pairs = set()
        dead_exact = set()
        for item in fail_links:
            a, b = item[0], item[1]
            if len(item) > 2 and item[2]:
                dead_exact.add((a, b, item[2]))
                dead_exact.add((b, a, item[2]))
            else:
                dead_pairs.add(frozenset((a, b)))
        alive = []
        for src, dst, metric, label in self.edges:
            if src in dead_nodes or dst in dead_nodes:
                continue
            if frozenset((src, dst)) in dead_pairs:
                continue
            alive.append((src, dst, metric, label))
        if dead_exact:
            # a named interface kills that one link in both directions: the
            # forward edge by its label, the reverse edge that pairs with it
            alive = self._without_links([e for e in alive if (e[0], e[1], e[3]) in dead_exact], alive)
        back = set((dst, src) for src, dst, _m, _l in alive)
        adj = {}
        for src, dst, metric, label in alive:
            if (src, dst) in back:
                adj.setdefault(src, []).append((dst, metric, label))
        for ident in self.nodes:
            if ident not in dead_nodes:
                adj.setdefault(ident, [])
        return adj

    @staticmethod
    def _without_links(dead, edges):
        """Remove the given edges and, for each, the edge of the same link in
        the other direction. Of several parallel links that is the one whose
        interface address is nearest: both ends of a link share a subnet."""
        def distance(a, b):
            try:
                return int(ipaddress.ip_address(a)) ^ int(ipaddress.ip_address(b))
            except ValueError:
                return 0  # silent-ok: unnumbered links carry no address to compare; any one of them is taken
        left = [e for e in edges if e not in dead]
        before = [(e[0], e[1]) for e in edges]
        for src, dst, _metric, label in dead:
            back = [e for e in left if (e[0], e[1]) == (dst, src)]
            # an end that was named itself, or a link reported by one side only, leaves nothing to remove
            if back and len(back) > before.count((src, dst)) - sum(1 for e in dead if (e[0], e[1]) == (src, dst)):
                left.remove(min(back, key=lambda e: (distance(e[3], label), e[3])))
        return left

    def one_way(self):
        have = set((s, d) for s, d, _m, _l in self.edges)
        return sorted((s, d, m) for s, d, m, _l in self.edges if (d, s) not in have)

    def to_json(self):
        return {"format": "nettopo-snapshot", "version": 1, "source": self.source,
                "nodes": self.nodes,
                "edges": [list(e) for e in sorted(self.edges)]}


# ------------------------------------------------------------------ parsing

RE_AREA = re.compile(r"Router Link States \(Area ([^)]+)\)")
RE_ADV = re.compile(r"^\s*Advertising Router:\s*(\S+)")
RE_AGE = re.compile(r"^\s*LS age:\s*(?:MAXAGE\()?(\d+)")
RE_LINK = re.compile(r"^\s*Link connected to:\s*(.+?)\s*$")
RE_ID = re.compile(r"^\s*\(Link ID\)[^:]*:\s*(\S+)")
RE_DATA = re.compile(r"^\s*\(Link Data\)[^:]*:\s*(\S+)")
RE_METRIC = re.compile(r"^\s*TOS 0 Metrics?:\s*(\d+)")
# FRR adds the length of the packet before the sequence number; behind the checksum stands the remaining lifetime
RE_LSP = re.compile(r"^(\S+)\.([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s*\*?\s+(?:\d+\s+)?0x[0-9A-Fa-f]+(?:\s+0x[0-9A-Fa-f]+\s+(\d+))?")
RE_IS_FRR = re.compile(r"^\s*(?:Extended|IS) Reachability:\s*(\S+)\.([0-9A-Fa-f]{2}) \(Metric: (\d+)\)")
RE_IP_FRR = re.compile(r"^\s*(?:Extended IP|IPv6|IP) Reachability:\s*(\S+) \(Metric: (\d+)\)")
RE_IS = re.compile(r"^\s*Metric:\s*(\d+)\s+IS(?:-Extended)?\s+(\S+)\.([0-9A-Fa-f]{2})\s*$")
RE_IP = re.compile(r"^\s*Metric:\s*(\d+)\s+IP(?:v6)?(?:-[A-Za-z]+)?\s+(\S+?)(?:\s+(\d+\.\d+\.\d+\.\d+))?\s*$")
RE_HOST = re.compile(r"^\s*Hostname:\s*(\S+)")


def _ip(text, where):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise TopoError("%s: %r is not an IP address" % (where, clean(text)))


def links_to_topology(lsas, source=""):
    """lsas: iterable of {"router", "area", "links": [{"type","id","data","metric"}]}.
    type is p2p, transit, stub or virtual."""
    topo = Topology()
    topo.source = source
    attached = {}
    for lsa in lsas:
        rid = lsa["router"]
        node = topo.node(rid)
        node["seen"] = True
        area = clean(lsa.get("area", ""))
        if area and area not in node["areas"]:
            node["areas"].append(area)
        for link in lsa["links"]:
            kind, ident, data, metric = link["type"], link["id"], link.get("data", ""), int(link["metric"])
            if kind in ("p2p", "virtual"):
                topo.node(ident)
                topo.add_edge(rid, ident, metric, data)
            elif kind == "transit":
                net = "net:" + ident
                topo.node(net, "net")["name"] = "lan " + ident
                topo.add_edge(rid, net, metric, data)
                attached.setdefault(net, set()).add(rid)
            elif kind == "stub":
                try:
                    prefix = str(ipaddress.ip_network("%s/%s" % (ident, data), strict=False))
                except ValueError:
                    raise TopoError("router %s: stub network %s %s is not valid" % (clean(rid), clean(ident), clean(data)))
                node["prefixes"][prefix] = metric
    # a transit network forwards to every router attached to it at no cost
    for net, members in attached.items():
        for rid in members:
            topo.add_edge(net, rid, 0, "")
    return topo


def parse_ospf_text(text):
    lsas, cur, link, area = [], None, None, ""
    skip = False

    def close_link(lineno):
        if link is None:
            return
        missing = [k for k in ("id", "metric") if k not in link]
        if missing:
            raise TopoError("line %d: the link of router %s that starts here has no %s"
                            % (link["line"], cur["router"] if cur else "?", " and no ".join(missing)))
        cur["links"].append(link)

    for lineno, raw in enumerate(text.splitlines(), 1):
        m = RE_AREA.search(raw)
        if m:
            area = m.group(1).strip()
            continue
        m = RE_AGE.match(raw)
        if m:  # a new LSA begins
            close_link(lineno)
            link = None
            cur = None
            skip = int(m.group(1)) >= MAX_AGE
            continue
        m = RE_ADV.match(raw)
        if m:
            cur = {"router": _ip(m.group(1), "line %d" % lineno), "area": area, "links": []}
            if not skip:
                lsas.append(cur)
            continue
        m = RE_LINK.match(raw)
        if m:
            if cur is None:
                raise TopoError("line %d: a link appears before any 'Advertising Router' line" % lineno)
            close_link(lineno)
            what = m.group(1).lower()
            kind = ("stub" if "stub" in what else "transit" if "transit" in what
                    else "virtual" if "virtual" in what else "p2p" if "router" in what else None)
            if kind is None:
                raise TopoError("line %d: unknown link kind %r" % (lineno, clean(m.group(1))))
            link = {"type": kind, "line": lineno}
            continue
        if link is None:
            continue
        m = RE_ID.match(raw)
        if m:
            link["id"] = _ip(m.group(1), "line %d" % lineno)
            continue
        m = RE_DATA.match(raw)
        if m:
            link["data"] = _ip(m.group(1), "line %d" % lineno)
            continue
        m = RE_METRIC.match(raw)
        if m:
            link["metric"] = int(m.group(1))
    close_link(0)
    if not lsas:
        raise TopoError("no Router LSA found: expected the output of 'show ip ospf database router'")
    return links_to_topology(lsas)


def parse_isis_text(text):
    topo = Topology()
    cur = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        m = RE_LSP.match(raw)
        if m:
            base, pseudo = m.group(1), m.group(2)
            if m.group(4) and int(m.group(4)) == 0:
                cur = None  # expired: the router or its lan is being removed
                continue
            if pseudo == "00":
                cur = base
                topo.node(cur)["seen"] = True
            else:
                cur = "%s.%s" % (base, pseudo)
                topo.node(cur, "net")["name"] = "lan %s.%s" % (base, pseudo)
            continue
        if cur is None:
            continue
        m = RE_HOST.match(raw)
        if m and topo.nodes[clean(cur)]["kind"] == "router":
            topo.nodes[clean(cur)]["name"] = clean(m.group(1))
            continue
        m = RE_IS.match(raw)
        frr = RE_IS_FRR.match(raw)
        if m or frr:
            metric, base, pseudo = (int(m.group(1)), m.group(2), m.group(3)) if m else (int(frr.group(3)), frr.group(1), frr.group(2))
            if pseudo == "00":
                far = base
                topo.node(far)
            else:
                far = "%s.%s" % (base, pseudo)
                topo.node(far, "net")["name"] = "lan " + far
            topo.add_edge(cur, far, metric, "")
            continue
        m = RE_IP.match(raw)
        frr = RE_IP_FRR.match(raw)
        if m or frr:
            metric = int(m.group(1) if m else frr.group(2))
            spec = frr.group(1) if frr else m.group(2) if not m.group(3) else "%s/%s" % (m.group(2), m.group(3))
            try:
                prefix = str(ipaddress.ip_network(spec, strict=False))
            except ValueError:
                raise TopoError("line %d: %r is not a network prefix" % (lineno, clean(spec)))
            topo.nodes[clean(cur)]["prefixes"][prefix] = metric
    if not topo.nodes:
        raise TopoError("no LSP found: expected the output of 'show isis database detail'")
    return topo


def parse_snapshot(doc):
    if doc.get("format") != "nettopo-snapshot" or not isinstance(doc.get("nodes"), dict):
        raise TopoError("this JSON file is not a snapshot saved by nettopo")
    topo = Topology()
    topo.source = clean(doc.get("source", ""))
    for ident, node in doc["nodes"].items():
        if not isinstance(node, dict):
            raise TopoError("snapshot: node %r is malformed" % clean(ident))
        new = topo.node(ident, "net" if node.get("kind") == "net" else "router")
        new["name"] = clean(node.get("name", ident))
        new["seen"] = bool(node.get("seen", True))
        new["areas"] = [clean(a) for a in node.get("areas", [])]
        for prefix, metric in dict(node.get("prefixes", {})).items():
            new["prefixes"][str(ipaddress.ip_network(prefix, strict=False))] = int(metric)
    for edge in doc.get("edges", []):
        if not (isinstance(edge, list) and len(edge) == 4):
            raise TopoError("snapshot: edge %r is malformed" % (edge,))
        if clean(edge[0]) not in topo.nodes or clean(edge[1]) not in topo.nodes:
            raise TopoError("snapshot: edge %r refers to a node that is not listed" % (edge,))
        topo.add_edge(*edge)
    return topo


def parse_log(text):
    """An LSA log: JSON lines {"ts", "router", "area", "age", "links"}. Returns
    the entries sorted by time. Every line is accepted or reported."""
    entries = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            row = json.loads(raw)
            entry = {"ts": float(row["ts"]), "router": _ip(str(row["router"]), "line %d" % lineno),
                     "area": str(row.get("area", "")), "age": int(row.get("age", 0)), "links": []}
            for link in row["links"]:
                if link["type"] not in ("p2p", "transit", "stub", "virtual"):
                    raise ValueError("link type %r" % link["type"])
                entry["links"].append({"type": link["type"], "id": _ip(str(link["id"]), "line %d" % lineno),
                                       "data": _ip(str(link.get("data", "0.0.0.0")), "line %d" % lineno),
                                       "metric": int(link["metric"])})
        except (ValueError, KeyError, TypeError) as exc:
            raise TopoError("line %d of the LSA log is not usable: %s" % (lineno, exc))
        if entry["ts"] != entry["ts"] or abs(entry["ts"]) == float("inf"):
            raise TopoError("line %d of the LSA log has no usable time" % lineno)
        entries.append(entry)
    if not entries:
        raise TopoError("the LSA log holds no entries")
    entries.sort(key=lambda e: e["ts"])
    return entries


def state_at(entries, when=None):
    """The topology built from the newest LSA of each router at or before 'when'."""
    newest = {}
    for entry in entries:
        if when is not None and entry["ts"] > when:
            break
        newest[(entry["router"], entry["area"])] = entry
    live = [e for e in newest.values() if e["age"] < MAX_AGE]
    if not live:
        raise TopoError("the log holds no LSA at or before that time")
    return links_to_topology(sorted(live, key=lambda e: (e["router"], e["area"])))


def parse_time(text, entries):
    text = text.strip()
    try:
        if text[:2].upper() == "T+":
            return entries[0]["ts"] + float(text[2:])
        if text.startswith("+"):
            return entries[0]["ts"] + float(text[1:])
        value = float(text)
    except ValueError:
        raise TopoError("%r is not a time: use seconds since the epoch, or +N" % clean(text))
    if value != value or abs(value) == float("inf"):
        raise TopoError("%r is not a time" % clean(text))
    return value


def timeline(entries):
    """Changes between consecutive LSAs of the same router: (ts, text)."""
    events, last = [], {}
    first = entries[0]["ts"]

    def keyed(entry):
        table = {}
        for link in entry["links"]:
            table[(link["type"], link["id"], link["data"])] = link["metric"]
        return table

    for entry in entries:
        key = (entry["router"], entry["area"])
        now = keyed(entry) if entry["age"] < MAX_AGE else {}
        if key not in last:
            last[key] = now
            events.append((entry["ts"], "router %s learned (%d links)" % (entry["router"], len(now))))
            continue
        before = last[key]
        if entry["age"] >= MAX_AGE and before:
            events.append((entry["ts"], "router %s withdrew its LSA" % entry["router"]))
        for item in sorted(set(before) | set(now)):
            kind, ident, data = item
            what = {"p2p": "link to router %s" % ident, "virtual": "virtual link to %s" % ident,
                    "transit": "link to lan %s" % ident,
                    "stub": "network %s" % _stub(ident, data)}[kind]
            via = "" if kind == "stub" else " (interface %s)" % data
            if item not in now:
                events.append((entry["ts"], "%s: %s DOWN%s, metric was %d" % (entry["router"], what, via, before[item])))
            elif item not in before:
                events.append((entry["ts"], "%s: %s UP%s, metric %d" % (entry["router"], what, via, now[item])))
            elif before[item] != now[item]:
                events.append((entry["ts"], "%s: %s metric %d -> %d%s" % (entry["router"], what, before[item], now[item], via)))
        last[key] = now
    return first, events


def _stub(ident, mask):
    try:
        return str(ipaddress.ip_network("%s/%s" % (ident, mask), strict=False))
    except ValueError:
        return "%s %s" % (ident, mask)


def load(path, at=None):
    """Returns (topology, log entries or None)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise TopoError("cannot read %s: %s" % (path, exc.strerror or exc))
    if not text.strip():
        raise TopoError("%s is empty" % path)
    head = text.lstrip()
    entries = None
    if head.startswith("{"):
        first_line = head.splitlines()[0]
        try:
            row = json.loads(first_line)
        except ValueError:
            row = None
        if isinstance(row, dict) and "router" in row and "links" in row:
            entries = parse_log(text)
            topo = state_at(entries, parse_time(at, entries) if at else None)
        else:
            try:
                doc = json.loads(text)
            except ValueError as exc:
                raise TopoError("%s is not valid JSON: %s" % (path, exc))
            topo = parse_snapshot(doc)
    elif "Router Link States" in text or "Link connected to:" in text or "Advertising Router:" in text:
        topo = parse_ospf_text(text)
    elif "LSPID" in text or "IS-IS" in text:
        topo = parse_isis_text(text)
    else:
        raise TopoError("%s is not recognised: expected OSPF or IS-IS database text, a "
                        "saved snapshot, or an LSA log" % path)
    if at and entries is None:
        raise TopoError("--at needs an LSA log; %s holds a single state" % path)
    topo.source = os.path.basename(path)
    return topo, entries


def apply_names(topo, path):
    """A names file: one 'ID NAME' pair per line; # starts a comment."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise TopoError("cannot read %s: %s" % (path, exc.strerror or exc))
    used, unknown = 0, []
    for lineno, raw in enumerate(lines, 1):
        parts = raw.split("#", 1)[0].split()
        if not parts:
            continue
        if len(parts) != 2:
            raise TopoError("%s line %d: expected 'ID NAME'" % (path, lineno))
        if parts[0] in topo.nodes:
            topo.nodes[parts[0]]["name"] = clean(parts[1])
            used += 1
        else:
            unknown.append(clean(parts[0]))
    return used, unknown


# ---------------------------------------------------------------------- SPF

def spf(adj, src):
    """Dijkstra. Returns {node: cost}."""
    dist = {src: 0}
    heap = [(0, src)]
    done = set()
    while heap:
        cost, node = heapq.heappop(heap)
        if node in done:
            continue
        done.add(node)
        for nxt, metric, _label in adj.get(node, ()):
            new = cost + metric
            if new < dist.get(nxt, float("inf")):
                dist[nxt] = new
                heapq.heappush(heap, (new, nxt))
    return dist


def shortest(adj, src, dst, limit=MAX_PATHS_SHOWN):
    """Returns None when unreachable, else {"cost", "count", "paths"}. Each
    path is a list of (node, label of the link taken to reach it)."""
    dist = spf(adj, src)
    if dst not in dist:
        return None
    # every link that lies on some shortest path, as predecessor lists
    preds = {}
    for node, links in adj.items():
        if node not in dist:
            continue
        for nxt, metric, label in links:
            if nxt in dist and dist[node] + metric == dist[nxt]:
                preds.setdefault(nxt, []).append((node, label))
    # count paths in an order where every predecessor comes first; links of
    # cost 0 can tie, so the order is found by removing ready nodes in turn
    waiting = {n: len(preds.get(n, ())) for n in dist}
    succ = {}
    for node, items in preds.items():
        for prev, _label in items:
            succ.setdefault(prev, []).append(node)
    count = {n: 0 for n in dist}
    count[src] = 1
    ready = [n for n, k in waiting.items() if k == 0]
    handled = 0
    while ready:
        node = ready.pop()
        handled += 1
        for nxt in succ.get(node, ()):
            count[nxt] += count[node]
            waiting[nxt] -= 1
            if waiting[nxt] == 0:
                ready.append(nxt)
    looped = handled != len(dist)  # a loop of zero-cost links: counts are a lower bound
    paths = []
    stack = [(dst, [(dst, "")])]
    while stack and len(paths) < limit:
        node, tail = stack.pop()
        if node == src:
            paths.append(tail)
            continue
        if len(tail) > len(dist):
            continue
        for prev, label in sorted(preds.get(node, ()), reverse=True):
            first = tail[0]
            stack.append((prev, [(prev, "")] + [(first[0], label)] + tail[1:]))
    return {"cost": dist[dst], "count": count[dst], "paths": paths, "zero_loop": looped}


def show_path(topo, path, parallel):
    parts = []
    for i, (node, label) in enumerate(path):
        text = topo.name(node)
        if topo.nodes.get(node, {}).get("kind") == "net":
            text = "(%s)" % text
        if i and label and (path[i - 1][0], node) in parallel:
            text = "[%s] %s" % (label, text)
        parts.append(text)
    return " -> ".join(parts)


def parallel_pairs(topo):
    seen, multi = {}, set()
    for src, dst, _m, _l in topo.edges:
        seen[(src, dst)] = seen.get((src, dst), 0) + 1
        if seen[(src, dst)] > 1:
            multi.add((src, dst))
    return multi


def components(adj, nodes):
    """Groups of routers that can reach each other (links taken as two-way)."""
    und = {}
    for src, links in adj.items():
        for dst, _m, _l in links:
            und.setdefault(src, set()).add(dst)
            und.setdefault(dst, set()).add(src)
    seen, groups = set(), []
    for start in sorted(nodes):
        if start in seen or start not in adj:
            continue
        group, todo = [], [start]
        seen.add(start)
        while todo:
            node = todo.pop()
            group.append(node)
            for nxt in und.get(node, ()):
                if nxt not in seen and nxt in adj:
                    seen.add(nxt)
                    todo.append(nxt)
        groups.append(sorted(group))
    return groups


def single_points(topo):
    """Links and routers whose loss alone splits the network. Found by
    removing each in turn, which is exact and fast enough for a few
    thousand links."""
    base_adj = topo.usable()
    routers = topo.routers()

    def split_count(adj):
        groups = [g for g in components(adj, adj) if any(topo.nodes[n]["kind"] == "router" and topo.nodes[n]["seen"] for n in g)]
        return len(groups), groups

    base, _ = split_count(base_adj)
    pairs = sorted(set(tuple(sorted((s, d))) for s, links in base_adj.items() for d, _m, _l in links))
    multi = parallel_pairs(topo)
    bad_links, bad_nodes = [], []
    for a, b in pairs:
        if (a, b) in multi or (b, a) in multi:
            continue  # a second physical link between the same two nodes remains
        n, groups = split_count(topo.usable(fail_links=[(a, b)]))
        if n > base:
            small = min(groups, key=len)
            bad_links.append((a, b, sorted(x for x in small if topo.nodes[x]["kind"] == "router")))
    for rid in routers:
        n, groups = split_count(topo.usable(fail_nodes=[rid]))
        if n > base:
            groups.sort(key=len)
            cut = sorted(x for g in groups[:-1] for x in g if topo.nodes[x]["kind"] == "router")
            bad_nodes.append((rid, cut))
    return bad_links, bad_nodes


def impact(topo, fail_links, fail_nodes):
    """Compare every router pair before and after the failures."""
    before, after = topo.usable(), topo.usable(fail_links, fail_nodes)
    routers = [r for r in topo.routers() if r not in set(fail_nodes)]
    lost, longer, same = [], [], 0
    for src in routers:
        d0, d1 = spf(before, src), spf(after, src)
        for dst in routers:
            if dst == src or dst not in d0:
                continue
            if dst not in d1:
                lost.append((src, dst, d0[dst]))
            elif d1[dst] != d0[dst]:
                longer.append((src, dst, d0[dst], d1[dst]))
            else:
                same += 1
    return lost, longer, same, components(after, after)


def compare(a, b):
    out = {"routers_added": sorted(set(b.routers()) - set(a.routers())),
           "routers_removed": sorted(set(a.routers()) - set(b.routers())),
           "links_added": [], "links_removed": [], "metric_changed": [],
           "prefixes_added": [], "prefixes_removed": []}
    ea = {(s, d, l): m for s, d, m, l in a.edges}
    eb = {(s, d, l): m for s, d, m, l in b.edges}
    for key in sorted(set(ea) | set(eb)):
        if key not in eb:
            out["links_removed"].append((key[0], key[1], key[2], ea[key]))
        elif key not in ea:
            out["links_added"].append((key[0], key[1], key[2], eb[key]))
        elif ea[key] != eb[key]:
            out["metric_changed"].append((key[0], key[1], key[2], ea[key], eb[key]))
    for rid in sorted(set(a.nodes) & set(b.nodes)):
        pa, pb = a.nodes[rid]["prefixes"], b.nodes[rid]["prefixes"]
        out["prefixes_added"] += [(rid, p) for p in sorted(set(pb) - set(pa))]
        out["prefixes_removed"] += [(rid, p) for p in sorted(set(pa) - set(pb))]
    return out


def checks(topo):
    """Things that are usually mistakes. Returns a list of text lines."""
    found = []
    for src, dst, metric in topo.one_way():
        found.append("one-way link: %s reports a link to %s (metric %d) but %s reports none back; "
                     "SPF ignores it" % (topo.name(src), topo.name(dst), metric, topo.name(dst)))
    best = {}
    for src, dst, metric, _label in topo.edges:
        if topo.nodes[src]["kind"] == "router" and topo.nodes[dst]["kind"] == "router":
            best[(src, dst)] = min(metric, best.get((src, dst), metric))
    for (src, dst), metric in sorted(best.items()):
        if src < dst and (dst, src) in best and best[(dst, src)] != metric:
            found.append("different metric per direction: %s -> %s is %d, %s -> %s is %d; traffic "
                         "can take a different way back" % (topo.name(src), topo.name(dst), metric,
                                                            topo.name(dst), topo.name(src), best[(dst, src)]))
    for rid, node in sorted(topo.nodes.items()):
        if node["kind"] == "router" and not node["seen"]:
            found.append("router %s is named by its neighbours but its own LSA is not in this data"
                         % topo.name(rid))
    adj = topo.usable()
    for rid in topo.routers():
        if not adj.get(rid):
            found.append("isolated router: %s has no usable link" % topo.name(rid))
    groups = [g for g in components(adj, adj) if any(topo.nodes[n]["kind"] == "router" and topo.nodes[n]["seen"] for n in g)]
    if len(groups) > 1:
        found.append("the network is split into %d parts that cannot reach each other" % len(groups))
    owners = {}
    for rid, node in topo.nodes.items():
        for prefix in node["prefixes"]:
            owners.setdefault(prefix, []).append(rid)
    neighbours = {r: set(d for d, _m, _l in links) for r, links in adj.items()}
    for prefix, rids in sorted(owners.items()):
        if len(rids) > 2:
            found.append("network %s is announced by %d routers: %s" % (
                prefix, len(rids), ", ".join(topo.name(r) for r in sorted(rids))))
        elif len(rids) == 2 and rids[1] not in neighbours.get(rids[0], ()):
            found.append("network %s is announced by %s and %s, which are not neighbours: possible "
                         "duplicate subnet" % (prefix, topo.name(rids[0]), topo.name(rids[1])))
    return found


# ------------------------------------------------------------------ drawing

def layout(topo, width=1000.0, height=700.0, rounds=300):
    """Force-directed placement, the same result on every run."""
    ids = sorted(topo.nodes)
    n = len(ids)
    if n == 0:
        return {}
    pos = {}
    for i, ident in enumerate(ids):
        angle = 2 * math.pi * i / n
        pos[ident] = [width / 2 + 0.4 * width * math.cos(angle), height / 2 + 0.4 * height * math.sin(angle)]
    if n == 1:
        return pos
    pairs = set(tuple(sorted((s, d))) for s, d, _m, _l in topo.edges if s != d)
    k = math.sqrt(width * height / n) * 0.8
    heat = width / 8.0
    for _ in range(rounds):
        move = {i: [0.0, 0.0] for i in ids}
        for a, b in itertools.combinations(ids, 2):
            dx, dy = pos[a][0] - pos[b][0], pos[a][1] - pos[b][1]
            d = math.hypot(dx, dy) or 0.01
            push = k * k / d
            move[a][0] += dx / d * push
            move[a][1] += dy / d * push
            move[b][0] -= dx / d * push
            move[b][1] -= dy / d * push
        for a, b in pairs:
            dx, dy = pos[a][0] - pos[b][0], pos[a][1] - pos[b][1]
            d = math.hypot(dx, dy) or 0.01
            pull = d * d / k
            move[a][0] -= dx / d * pull
            move[a][1] -= dy / d * pull
            move[b][0] += dx / d * pull
            move[b][1] += dy / d * pull
        for i in ids:
            d = math.hypot(*move[i]) or 0.01
            step = min(d, heat)
            pos[i][0] += move[i][0] / d * step
            pos[i][1] += move[i][1] / d * step
        heat *= 0.985
    # stretch the result to fill the frame, leaving room for labels
    for axis, low, high in ((0, 70.0, width - 70.0), (1, 60.0, height - 60.0)):
        values = [pos[i][axis] for i in ids]
        least, most = min(values), max(values)
        for i in ids:
            pos[i][axis] = (low + high) / 2 if most - least < 1e-9 else low + (pos[i][axis] - least) * (high - low) / (most - least)
    return pos


def render_svg(topo, highlight=(), failed_links=(), failed_nodes=(), title=""):
    width, height = 1000, 700
    pos = layout(topo, width, height)
    on_path = set()
    for path in highlight:
        for (a, _la), (b, _lb) in zip(path, path[1:]):
            on_path.add(frozenset((a, b)))
    dead = set(frozenset((x[0], x[1])) for x in failed_links)
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" font-family="Segoe UI, Arial, sans-serif">' % (width, height),
           '<rect width="100%" height="100%" fill="#ffffff"/>']
    if title:
        out.append('<text x="16" y="24" font-size="15" fill="#1f2933">%s</text>' % html.escape(title))
    metrics = {}
    for src, dst, metric, _label in topo.edges:
        metrics.setdefault((src, dst), []).append(metric)
    drawn = set()
    for (src, dst) in sorted(metrics):
        pair = frozenset((src, dst))
        if pair in drawn or src == dst:
            continue
        drawn.add(pair)
        (x1, y1), (x2, y2) = pos[src], pos[dst]
        gone = pair in dead or src in failed_nodes or dst in failed_nodes
        style = ('stroke="#c62828" stroke-width="2" stroke-dasharray="7 5"' if gone
                 else 'stroke="#1565c0" stroke-width="4"' if pair in on_path
                 else 'stroke="#9aa5b1" stroke-width="1.5"')
        out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" %s/>' % (x1, y1, x2, y2, style))
        for a, b in ((src, dst), (dst, src)):
            if (a, b) in metrics and topo.nodes[a]["kind"] == "router":
                ax, ay = pos[a]
                bx, by = pos[b]
                out.append('<text x="%.1f" y="%.1f" font-size="11" fill="#52606d" text-anchor="middle">%s</text>' % (
                    ax + (bx - ax) * 0.25, ay + (by - ay) * 0.25 - 4,
                    html.escape("/".join(str(m) for m in sorted(metrics[(a, b)])))))
    for ident in sorted(topo.nodes):
        x, y = pos[ident]
        node = topo.nodes[ident]
        gone = ident in failed_nodes
        if node["kind"] == "net":
            out.append('<rect x="%.1f" y="%.1f" width="14" height="14" fill="#e4e7eb" stroke="#7b8794"/>' % (x - 7, y - 7))
        else:
            out.append('<circle cx="%.1f" cy="%.1f" r="14" fill="%s" stroke="%s" stroke-width="2"/>' % (
                x, y, "#fdecea" if gone else "#e3f2fd", "#c62828" if gone else "#1565c0"))
        out.append('<text x="%.1f" y="%.1f" font-size="12" fill="#1f2933" text-anchor="middle">%s</text>' % (
            x, y + 30, html.escape(node["name"])))
    out.append("</svg>")
    return "\n".join(out)


def render_dot(topo, highlight=(), failed_links=(), failed_nodes=()):
    def q(text):
        return '"%s"' % str(text).replace("\\", "\\\\").replace('"', '\\"')
    on_path = set()
    for path in highlight:
        for (a, _la), (b, _lb) in zip(path, path[1:]):
            on_path.add((a, b))
    dead = set(frozenset((x[0], x[1])) for x in failed_links)
    out = ["digraph topology {", "  rankdir=LR;", "  node [shape=ellipse];"]
    for ident in sorted(topo.nodes):
        node = topo.nodes[ident]
        extra = ", shape=box" if node["kind"] == "net" else ""
        if ident in failed_nodes:
            extra += ", color=red, style=dashed"
        out.append("  %s [label=%s%s];" % (q(ident), q(node["name"]), extra))
    for src, dst, metric, _label in sorted(topo.edges):
        extra = ""
        if frozenset((src, dst)) in dead or src in failed_nodes or dst in failed_nodes:
            extra = ", color=red, style=dashed"
        elif (src, dst) in on_path:
            extra = ", color=blue, penwidth=3"
        out.append("  %s -> %s [label=%s%s];" % (q(src), q(dst), q(metric), extra))
    out.append("}")
    return "\n".join(out)


def write_new(path, text):
    """Create the file; never replace one that exists."""
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    except FileExistsError:
        raise TopoError("%s already exists; choose a new file name" % path)
    except OSError as exc:
        raise TopoError("cannot write %s: %s" % (path, exc.strerror or exc))


# ---------------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(prog="nettopo.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("snapshot", nargs="?", help="database text, saved snapshot, or LSA log")
    p.add_argument("--names", metavar="FILE", help="file of 'ID NAME' lines giving routers readable names")
    p.add_argument("--at", metavar="T", help="(LSA log) use the state at this time")
    p.add_argument("--summary", action="store_true", help="count routers, links and networks")
    p.add_argument("--path", nargs=2, metavar=("SRC", "DST"), help="shortest path between two routers")
    p.add_argument("--fail-link", action="append", default=[], metavar="A,B[,ADDRESS]",
                   help="take this link out of service on the model")
    p.add_argument("--fail-node", action="append", default=[], metavar="ROUTER",
                   help="take this router out of service on the model")
    p.add_argument("--compare", metavar="OTHER", help="list the differences to another state")
    p.add_argument("--compare-at", metavar="T", help="(LSA log) time of the state to compare with")
    p.add_argument("--timeline", action="store_true", help="(LSA log) list every change with its time")
    p.add_argument("--spof", action="store_true", help="list links and routers whose loss splits the network")
    p.add_argument("--check", action="store_true", help="look for one-way links and other mistakes")
    p.add_argument("--svg", metavar="FILE", help="draw the model as an SVG picture")
    p.add_argument("--dot", metavar="FILE", help="write the model in Graphviz DOT form")
    p.add_argument("--save", metavar="FILE", help="save the model as a snapshot")
    p.add_argument("--json", action="store_true", help="print results as one JSON object")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.snapshot:
        parser.error("give a database file, a snapshot or an LSA log")
    try:
        return run(args)
    except TopoError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run(args):
    topo, entries = load(args.snapshot, args.at)
    result = {"source": topo.source}
    lines = []
    if args.names:
        used, unknown = apply_names(topo, args.names)
        if unknown:
            print("note: %d name(s) refer to routers that are not in this topology: %s"
                  % (len(unknown), ", ".join(unknown[:8])), file=sys.stderr)
    if args.timeline and entries is None:
        raise TopoError("--timeline needs an LSA log; %s holds a single state" % args.snapshot)
    if args.compare_at and not args.compare:
        raise TopoError("--compare-at goes with --compare")

    fail_links = []
    for spec in args.fail_link:
        parts = [x.strip() for x in spec.split(",")]
        if len(parts) not in (2, 3) or not all(parts):
            raise TopoError("--fail-link takes A,B or A,B,ADDRESS; got %r" % clean(spec))
        a, b = topo.resolve(parts[0]), topo.resolve(parts[1])
        label = parts[2] if len(parts) == 3 else ""
        known = [l for s, d, _m, l in topo.edges if (s, d) in ((a, b), (b, a))]
        if not known:
            raise TopoError("there is no link between %s and %s" % (topo.name(a), topo.name(b)))
        if label and label not in known:
            raise TopoError("no link between %s and %s uses the address %s (known: %s)" % (
                topo.name(a), topo.name(b), clean(label), ", ".join(sorted(set(k for k in known if k))) or "none"))
        fail_links.append((a, b, label))
    fail_nodes = [topo.resolve(x) for x in args.fail_node]
    failing = bool(fail_links or fail_nodes)
    multi = parallel_pairs(topo)
    nothing = not (args.path or failing or args.compare or args.timeline or args.spof
                   or args.check or args.svg or args.dot or args.save)

    if args.summary or nothing:
        routers = topo.routers()
        nets = [i for i, n in topo.nodes.items() if n["kind"] == "net"]
        adj = topo.usable()
        links = len(set(frozenset((s, d)) for s, ls in adj.items() for d, _m, _l in ls
                        if topo.nodes[s]["kind"] == "router" and topo.nodes[d]["kind"] == "router"))
        prefixes = len(set(p for n in topo.nodes.values() for p in n["prefixes"]))
        result["summary"] = {"routers": len(routers), "router_links": links, "lans": len(nets), "networks": prefixes}
        lines.append("%s: %d routers, %d router-to-router links, %d shared LANs, %d announced networks"
                     % (topo.source, len(routers), links, len(nets), prefixes))

    highlight = []
    if args.path:
        src, dst = topo.resolve(args.path[0]), topo.resolve(args.path[1])
        if src in fail_nodes or dst in fail_nodes:
            raise TopoError("the path cannot start or end at a router that --fail-node removes")
        states = [("", topo.usable())]
        if failing:
            states = [("before: ", topo.usable()), ("after:  ", topo.usable(fail_links, fail_nodes))]
        result["path"] = []
        for label, adj in states:
            found = shortest(adj, src, dst)
            if found is None:
                lines.append("%s%s -> %s: NO PATH" % (label, topo.name(src), topo.name(dst)))
                result["path"].append(None)
                continue
            lines.append("%s%s -> %s: cost %d, %d equal-cost path%s" % (
                label, topo.name(src), topo.name(dst), found["cost"], found["count"],
                "" if found["count"] == 1 else "s"))
            for path in found["paths"]:
                lines.append("    " + show_path(topo, path, multi))
            if found["count"] > len(found["paths"]):
                lines.append("    (%d more not listed)" % (found["count"] - len(found["paths"])))
            if found["zero_loop"]:
                lines.append("    note: links of cost 0 form a loop here, so the path count is a lower bound")
            result["path"].append({"cost": found["cost"], "count": found["count"],
                                   "paths": [[topo.name(n) for n, _l in p] for p in found["paths"]]})
            highlight = found["paths"]
    if failing and not args.path:
        lost, longer, same, groups = impact(topo, fail_links, fail_nodes)
        result["impact"] = {"pairs_without_path": len(lost), "pairs_with_higher_cost": len(longer),
                            "pairs_unchanged": same, "parts": len(groups)}
        what = ", ".join(["link %s-%s" % (topo.name(a), topo.name(b)) for a, b, _l in fail_links]
                         + ["router %s" % topo.name(n) for n in fail_nodes])
        lines.append("With %s out of service:" % what)
        lines.append("    %d router pair(s) lose their path, %d get a higher cost, %d are unaffected"
                     % (len(lost), len(longer), same))
        router_groups = [[n for n in g if topo.nodes[n]["kind"] == "router"] for g in groups]
        router_groups = [g for g in router_groups if g]
        if len(router_groups) > 1:
            lines.append("    the network splits into %d parts:" % len(router_groups))
            for group in sorted(router_groups, key=len):
                lines.append("      - " + ", ".join(topo.name(n) for n in group[:12])
                             + (" (and %d more)" % (len(group) - 12) if len(group) > 12 else ""))
        for src, dst, was in lost[:10]:
            lines.append("    no path: %s -> %s (was cost %d)" % (topo.name(src), topo.name(dst), was))
        if len(lost) > 10:
            lines.append("    (and %d more pairs without a path)" % (len(lost) - 10))
        for src, dst, was, now in sorted(longer, key=lambda r: (r[2] - r[3], r[0], r[1]))[:10]:
            lines.append("    higher cost: %s -> %s %d -> %d" % (topo.name(src), topo.name(dst), was, now))
        if len(longer) > 10:
            lines.append("    (and %d more pairs with a higher cost)" % (len(longer) - 10))

    if args.timeline:
        first, events = timeline(entries)
        result["timeline"] = [{"ts": ts, "offset": round(ts - first, 6), "event": text} for ts, text in events]
        lines.append("Timeline (%d LSAs, times relative to the first):" % len(entries))
        for ts, text in events:
            lines.append("    T+%-10.3f %s" % (ts - first, text))

    if args.compare:
        other, other_entries = load(args.compare, args.compare_at)
        diff = compare(topo, other)
        result["compare"] = diff
        total = sum(len(v) for v in diff.values())
        lines.append("Differences from %s%s to %s%s: %d" % (
            topo.source, " at " + args.at if args.at else "", other.source,
            " at " + args.compare_at if args.compare_at else "", total))
        nm = topo.name
        on = other.name
        for rid in diff["routers_added"]:
            lines.append("    + router %s" % on(rid))
        for rid in diff["routers_removed"]:
            lines.append("    - router %s" % nm(rid))
        for s, d, l, m in diff["links_added"]:
            lines.append("    + link %s -> %s metric %d%s" % (on(s), on(d), m, " (%s)" % l if l else ""))
        for s, d, l, m in diff["links_removed"]:
            lines.append("    - link %s -> %s metric %d%s" % (nm(s), nm(d), m, " (%s)" % l if l else ""))
        for s, d, l, m0, m1 in diff["metric_changed"]:
            lines.append("    ~ link %s -> %s metric %d -> %d%s" % (nm(s), nm(d), m0, m1, " (%s)" % l if l else ""))
        for rid, prefix in diff["prefixes_added"]:
            lines.append("    + network %s on %s" % (prefix, on(rid)))
        for rid, prefix in diff["prefixes_removed"]:
            lines.append("    - network %s on %s" % (prefix, nm(rid)))

    if args.spof:
        bad_links, bad_nodes = single_points(topo)
        result["spof"] = {"links": [[topo.name(a), topo.name(b)] for a, b, _c in bad_links],
                          "routers": [topo.name(r) for r, _c in bad_nodes]}
        lines.append("Single points of failure: %d link(s), %d router(s)" % (len(bad_links), len(bad_nodes)))
        for a, b, cut in bad_links:
            lines.append("    link %s - %s: its loss cuts off %s" % (
                topo.name(a), topo.name(b), ", ".join(topo.name(x) for x in cut[:8])
                + (" (and %d more)" % (len(cut) - 8) if len(cut) > 8 else "")))
        for rid, cut in bad_nodes:
            lines.append("    router %s: its loss cuts off %s" % (
                topo.name(rid), ", ".join(topo.name(x) for x in cut[:8])
                + (" (and %d more)" % (len(cut) - 8) if len(cut) > 8 else "")))

    if args.check:
        found = checks(topo)
        result["check"] = found
        lines.append("Checks: %d finding(s)" % len(found))
        lines.extend("    " + text for text in found)

    if args.svg:
        write_new(args.svg, render_svg(topo, highlight, fail_links, fail_nodes, title=topo.source))
        lines.append("picture written to %s" % args.svg)
    if args.dot:
        write_new(args.dot, render_dot(topo, highlight, fail_links, fail_nodes))
        lines.append("DOT file written to %s" % args.dot)
    if args.save:
        write_new(args.save, json.dumps(topo.to_json(), indent=1, sort_keys=True))
        lines.append("snapshot saved to %s" % args.save)

    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("\n".join(lines))
    return 0


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    def run_cli(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    # two links between x and y: each goes down as a whole, whichever end is named
    two = links_to_topology([
        {"router": "10.0.0.1", "links": [{"type": "p2p", "id": "10.0.0.2", "data": "10.1.1.1", "metric": 1},
                                         {"type": "p2p", "id": "10.0.0.2", "data": "10.1.2.1", "metric": 2}]},
        {"router": "10.0.0.2", "links": [{"type": "p2p", "id": "10.0.0.1", "data": "10.1.2.2", "metric": 20},
                                         {"type": "p2p", "id": "10.0.0.1", "data": "10.1.1.2", "metric": 10}]}])
    for named, left in ((("10.0.0.1", "10.0.0.2", "10.1.1.1"), (2, 20)), (("10.0.0.2", "10.0.0.1", "10.1.1.2"), (2, 20)),
                        (("10.0.0.1", "10.0.0.2", "10.1.2.1"), (1, 10)), (("10.0.0.2", "10.0.0.1", "10.1.2.2"), (1, 10))):
        adj = two.usable(fail_links=[named])
        check("one of two links fails in both directions, named by %s" % named[2],
              ([m for _d, m, _l in adj["10.0.0.1"]], [m for _d, m, _l in adj["10.0.0.2"]]) == ([left[0]], [left[1]]), repr(adj))
    frr = ("Area lab:\nIS-IS Level-2 link-state database:\nLSP ID                  PduLen  SeqNumber   Chksum  Holdtime  ATT/P/OL\n"
           "r1.00-00             *    113   0x00000005  0x9a7b    1003    0/0/0\n  Protocols Supported: IPv4, IPv6\n  Hostname: r1\n"
           "  Extended Reachability: r2.00 (Metric: 7)\n  Extended IP Reachability: 10.0.0.1/32 (Metric: 3)\n  IPv6 Reachability: 2001:db8::1/128 (Metric: 4)\n"
           "r2.00-00                  90   0x00000004  0x1a7b     903    0/0/0\n  Hostname: r2\n  Extended Reachability: r1.00 (Metric: 9)\n"
           "r3.00-00                  90   0x00000004  0x0000       0    0/0/0\n  Hostname: r3\n  Extended Reachability: r1.00 (Metric: 1)\n")
    got = parse_isis_text(frr)
    check("is-is in the frr layout, and an expired entry is left out", sorted(got.edges) == [("r1", "r2", 7, ""), ("r2", "r1", 9, "")]
          and got.nodes["r1"]["prefixes"] == {"10.0.0.1/32": 3, "2001:db8::1/128": 4} and "r3" not in got.nodes, repr((got.edges, got.nodes)))

    # A ladder of six routers:  a - b - c
    #                           |   |   |      every rung and rail has cost 10,
    #                           d - e - f      except b-e which costs 5
    rid = {n: "10.0.0.%d" % (i + 1) for i, n in enumerate("abcdef")}
    wires = [("a", "b", 10), ("b", "c", 10), ("d", "e", 10), ("e", "f", 10),
             ("a", "d", 10), ("b", "e", 5), ("c", "f", 10)]

    nets = {}

    def ospf_text(wires, style="ios", skip=(), extra=""):
        per, times = {}, {}
        skip = [(x, rid[y]) for x, y in skip]
        for x, y, metric in wires:
            times[(x, y)] = times.get((x, y), 0) + 1
            n = nets.setdefault((x, y, times[(x, y)]), len(nets) + 1)  # same wire, same subnet, in every file
            per.setdefault(x, []).append((rid[y], "10.1.%d.1" % n, metric, "10.1.%d.0" % n))
            per.setdefault(y, []).append((rid[x], "10.1.%d.2" % n, metric, "10.1.%d.0" % n))
        out = ["", "            OSPF Router with ID (10.0.0.1) (Process ID 1)", "",
               "                Router Link States (Area 0)", ""]
        for name in sorted(per):
            out += ["  LS age: 120", "  Options: (No TOS-capability, DC)",
                    "  LS Type: %s" % ("Router Links" if style == "ios" else "router-LSA"),
                    "  Link State ID: %s" % rid[name], "  Advertising Router: %s" % rid[name],
                    "  LS Seq Number: 80000005", "  Checksum: 0x9BD4", "  Length: 60",
                    "  Number of Links: %d" % (2 * len(per[name])), ""]
            for far, addr, metric, net in per[name]:
                if (name, far) in skip:
                    continue
                out += ["    Link connected to: another Router (point-to-point)",
                        "     (Link ID) Neighboring Router ID: %s" % far,
                        "     (Link Data) Router Interface address: %s" % addr,
                        "      Number of %s metrics: 0" % ("MTID" if style == "ios" else "TOS"),
                        "       TOS 0 Metric%s: %d" % ("s" if style == "ios" else "", metric), "",
                        "    Link connected to: a Stub Network",
                        "     (Link ID) Network/subnet number: %s" % net,
                        "     (Link Data) Network Mask: 255.255.255.252",
                        "      Number of %s metrics: 0" % ("MTID" if style == "ios" else "TOS"),
                        "       TOS 0 Metric%s: %d" % ("s" if style == "ios" else "", metric), ""]
        return "\n".join(out) + extra

    def brute(wires, src, dst, dead=()):
        """Every simple path, by exhaustive search: the oracle for SPF."""
        adj = {}
        for x, y, metric in wires:
            if frozenset((x, y)) in dead:
                continue
            adj.setdefault(x, []).append((y, metric))
            adj.setdefault(y, []).append((x, metric))
        best, count = None, 0
        stack = [(src, 0, (src,))]
        while stack:
            node, cost, seen = stack.pop()
            if node == dst:
                if best is None or cost < best:
                    best, count = cost, 1
                elif cost == best:
                    count += 1
                continue
            for nxt, metric in adj.get(node, ()):
                if nxt not in seen:
                    stack.append((nxt, cost + metric, seen + (nxt,)))
        return best, count

    with tempfile.TemporaryDirectory() as tmp:
        def path(n):
            return os.path.join(tmp, n)

        def put(n, text):
            with open(path(n), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            return path(n)

        put("ladder.txt", ospf_text(wires))
        put("ladder_frr.txt", ospf_text(wires, style="frr"))
        put("names.txt", "".join("%s %s\n" % (v, k) for k, v in rid.items()) + "# comment\n10.9.9.9 ghost\n")
        topo, _ = load(path("ladder.txt"))
        apply_names(topo, path("names.txt"))
        check("parse ios", len(topo.routers()) == 6 and len(topo.edges) == 14, "%d %d" % (len(topo.routers()), len(topo.edges)))
        frr, _ = load(path("ladder_frr.txt"))
        check("frr layout gives the same model", sorted(frr.edges) == sorted(topo.edges) and frr.nodes.keys() == topo.nodes.keys())
        check("stub networks", topo.nodes[rid["a"]]["prefixes"] == {"10.1.1.0/30": 10, "10.1.5.0/30": 10}, repr(topo.nodes[rid["a"]]["prefixes"]))

        # SPF against exhaustive search, for every pair, intact and with each link removed
        adj = topo.usable()
        mismatches = []
        for dead in [()] + [(frozenset((x, y)),) for x, y, _m in wires]:
            fl = [(rid[min(d)], rid[max(d)], "") for d in dead]
            adj = topo.usable(fail_links=fl)
            for s in "abcdef":
                for t in "abcdef":
                    if s == t:
                        continue
                    want = brute(wires, s, t, dead)
                    got = shortest(adj, rid[s], rid[t])
                    got = (got["cost"], got["count"]) if got else (None, 0)
                    if got != want:
                        mismatches.append((s, t, sorted(map(sorted, dead)), got, want))
        check("spf equals exhaustive search for all pairs and all single link failures (240 cases)",
              not mismatches, repr(mismatches[:3]))

        code, out, err = run_cli(path("ladder.txt"), "--names", path("names.txt"), "--path", "a", "f")
        check("the oracle itself", brute(wires, "a", "f") == (25, 1)
              and brute(wires, "a", "f", (frozenset("be"),)) == (30, 2), repr(brute(wires, "a", "f")))
        check("--path", code == 0 and out.splitlines()[0] == "a -> f: cost 25, 1 equal-cost path"
              and "    a -> b -> e -> f" in out and "    a -> d -> e -> f" not in out, out + err)
        check("--names reports unknown ids", "10.9.9.9" in err, err)
        code, out, err = run_cli(path("ladder.txt"), "--names", path("names.txt"), "--path", "a", "f", "--fail-link", "b,e")
        check("--path with --fail-link", code == 0 and "before: a -> f: cost 25, 1 equal-cost path\n" in out
              and "after:  a -> f: cost 30, 2 equal-cost paths" in out
              and "    a -> b -> c -> f" in out and "    a -> d -> e -> f" in out, out + err)
        code, out, err = run_cli(path("ladder.txt"), "--path", rid["a"], rid["c"], "--fail-node", rid["b"])
        check("--path with --fail-node", code == 0 and "after:  10.0.0.1 -> 10.0.0.3: cost 40, 1 equal-cost path" in out, out + err)
        code, out, err = run_cli(path("ladder.txt"), "--names", path("names.txt"), "--fail-link", "b,e")
        check("--fail-link impact", code == 0 and "0 router pair(s) lose their path" in out
              and "higher cost: " in out and "splits" not in out, out + err)
        code, out, err = run_cli(path("ladder.txt"), "--names", path("names.txt"), "--summary", "--json")
        check("--summary --json", code == 0 and json.loads(out)["summary"] == {
            "routers": 6, "router_links": 7, "lans": 0, "networks": 7}, out + err)
        code, out, err = run_cli(path("ladder.txt"))
        check("summary is the default", code == 0 and "6 routers, 7 router-to-router links" in out, out + err)

        # a chain with a tail: x - y - z, plus the ladder joined at a - x
        tail = wires + [("a", "x", 10), ("x", "y", 10)]
        rid.update({"x": "10.0.0.7", "y": "10.0.0.8"})
        put("tail.txt", ospf_text(tail))
        put("names2.txt", "".join("%s %s\n" % (v, k) for k, v in rid.items()))
        code, out, err = run_cli(path("tail.txt"), "--names", path("names2.txt"), "--spof")
        check("--spof", code == 0 and "2 link(s), 2 router(s)" in out and "link a - x: its loss cuts off x, y" in out
              and "link x - y: its loss cuts off y" in out and "router a: its loss cuts off x, y" in out
              and "router b" not in out, out + err)
        code, out, err = run_cli(path("ladder.txt"), "--spof")
        check("--spof on a network with none", code == 0 and "0 link(s), 0 router(s)" in out, out)
        code, out, err = run_cli(path("tail.txt"), "--names", path("names2.txt"), "--fail-node", "x")
        check("--fail-node impact shows the split", code == 0 and "splits into 2 parts" in out
              and "router pair(s) lose their path" in out and "      - y" in out, out + err)

        # checks: a link reported by one end only, and a metric that differs per direction
        lopsided = ospf_text(wires, skip=[("c", "f")]).replace("TOS 0 Metrics: 5", "TOS 0 Metrics: 7", 1)
        put("lopsided.txt", lopsided)
        code, out, err = run_cli(path("lopsided.txt"), "--check")
        check("--check", code == 0 and "one-way link: 10.0.0.6 reports a link to 10.0.0.3" in out
              and "different metric per direction: 10.0.0.2 -> 10.0.0.5 is 7, 10.0.0.5 -> 10.0.0.2 is 5" in out, out + err)
        one = load(path("lopsided.txt"))[0]
        # without the direct link: c -> b (10), b -> e (7 in this file), e -> f (10)
        check("a one-way link is not used by spf", shortest(one.usable(), rid["c"], rid["f"])["cost"] == 27,
              repr(shortest(one.usable(), rid["c"], rid["f"])))
        code, out, err = run_cli(path("ladder.txt"), "--check")
        check("--check on a sound network", code == 0 and "Checks: 0 finding(s)" in out, out)

        # parallel links: two wires between a and b; failing one leaves the other
        twin = ospf_text(wires + [("a", "b", 10)])
        put("twin.txt", twin)
        t2 = load(path("twin.txt"))[0]
        check("parallel links are kept apart", shortest(t2.usable(), rid["a"], rid["b"])["count"] == 2)
        code, out, err = run_cli(path("twin.txt"), "--path", rid["a"], rid["b"], "--fail-link", "%s,%s,10.1.1.1" % (rid["a"], rid["b"]))
        check("failing one of two parallel links", code == 0 and "before: 10.0.0.1 -> 10.0.0.2: cost 10, 2 equal-cost paths" in out
              and "after:  10.0.0.1 -> 10.0.0.2: cost 10, 1 equal-cost path" in out
              and "[10.1.%d.1]" % nets[("a", "b", 2)] in out, out + err)
        code, out, err = run_cli(path("twin.txt"), "--path", rid["a"], rid["b"], "--fail-link", "%s,%s" % (rid["a"], rid["b"]))
        check("failing both parallel links", code == 0 and "after:  10.0.0.1 -> 10.0.0.2: cost 25, 1 equal-cost path" in out, out + err)

        # a shared LAN: three routers on one transit network
        lan = "\n".join(
            ["  Router Link States (Area 0)"] + sum([[
                "  LS age: 10", "  Advertising Router: 10.0.0.%d" % i,
                "    Link connected to: a Transit Network",
                "     (Link ID) Designated Router address: 10.2.0.1",
                "     (Link Data) Router Interface address: 10.2.0.%d" % i,
                "       TOS 0 Metrics: %d" % (3 * i)] for i in (1, 2, 3)], []))
        put("lan.txt", lan)
        code, out, err = run_cli(path("lan.txt"), "--path", "10.0.0.1", "10.0.0.3", "--summary")
        check("transit network", code == 0 and "3 routers, 0 router-to-router links, 1 shared LANs" in out
              and "10.0.0.1 -> 10.0.0.3: cost 3, 1 equal-cost path" in out
              and "10.0.0.1 -> (lan 10.2.0.1) -> 10.0.0.3" in out, out + err)

        # IS-IS text, with host names and a pseudonode
        isis = """IS-IS Level-2 Link State Database:
LSPID                 LSP Seq Num  LSP Checksum  LSP Holdtime      ATT/P/OL
r1.00-00            * 0x00000005   0x1A2B        1100              0/0/0
  Area Address: 49.0001
  Hostname: r1
  IP Address:   10.0.0.1
  Metric: 10         IS-Extended r2.00
  Metric: 10         IS-Extended r3.01
  Metric: 10         IP 10.1.12.0/30
r2.00-00              0x00000004   0x3C4D        1000              0/0/0
  Hostname: r2
  Metric: 10         IS-Extended r1.00
  Metric: 20         IS-Extended r3.00
  Metric: 10         IP 10.1.12.0 255.255.255.252
r3.00-00              0x00000004   0x5E6F        1000              0/0/0
  Hostname: r3
  Metric: 20         IS-Extended r2.00
  Metric: 10         IS-Extended r3.01
r3.01-00              0x00000002   0x7A8B        1000              0/0/0
  Metric: 0          IS-Extended r3.00
  Metric: 0          IS-Extended r1.00
"""
        put("isis.txt", isis)
        code, out, err = run_cli(path("isis.txt"), "--path", "r1", "r3", "--summary")
        check("is-is text", code == 0 and "3 routers, 2 router-to-router links, 1 shared LANs, 1 announced networks" in out
              and "r1 -> r3: cost 10, 1 equal-cost path" in out and "r1 -> (lan r3.01) -> r3" in out, out + err)
        code, out, err = run_cli(path("isis.txt"), "--path", "r1", "r3", "--fail-link", "r1,r3.01")
        check("is-is what-if", code == 0 and "after:  r1 -> r3: cost 30, 1 equal-cost path" in out, out + err)

        # save, reload, compare
        code, out, err = run_cli(path("ladder.txt"), "--save", path("ladder.json"))
        saved, _ = load(path("ladder.json"))
        plain, _ = load(path("ladder.txt"))
        check("--save round trip", code == 0 and sorted(saved.edges) == sorted(plain.edges) and saved.nodes == plain.nodes, out + err)
        code, out, err = run_cli(path("ladder.txt"), "--save", path("ladder.json"))
        check("an existing file is not replaced", code == 1 and "already exists" in err, err)
        code, out, err = run_cli(path("ladder.txt"), "--compare", path("ladder.json"))
        check("--compare equal states", code == 0 and out.strip().endswith(": 0"), out)
        put("changed.txt", ospf_text([w for w in wires if w[:2] != ("b", "c")]).replace("TOS 0 Metrics: 5", "TOS 0 Metrics: 9"))
        code, out, err = run_cli(path("ladder.txt"), "--compare", path("changed.txt"), "--json")
        diff = json.loads(out)["compare"] if code == 0 else {}
        check("--compare", len(diff.get("links_removed", [])) == 2 and len(diff.get("metric_changed", [])) == 2
              and diff["metric_changed"][0][3:] == [5, 9] and len(diff.get("prefixes_removed", [])) == 2, out + err)

        # LSA log: history, state at a time, timeline
        def lsa(ts, name, links, age=1):
            return json.dumps({"ts": ts, "router": rid[name], "area": "0", "age": age, "links": [
                {"type": "p2p", "id": rid[far], "data": "10.9.%d.%d" % (ord(name), ord(far)), "metric": m}
                for far, m in links]})

        log = [lsa(100.0, "a", [("b", 10), ("d", 10)]), lsa(100.0, "b", [("a", 10), ("e", 5)]),
               lsa(100.0, "d", [("a", 10), ("e", 10)]), lsa(100.0, "e", [("b", 5), ("d", 10)]),
               lsa(104.0, "b", [("a", 10)]), lsa(104.1, "e", [("d", 10)]),          # link b-e goes down
               lsa(110.0, "a", [("b", 10), ("d", 30)]),                             # metric change
               lsa(120.0, "b", [("a", 10), ("e", 5)]), lsa(120.2, "e", [("b", 5), ("d", 10)])]  # back up
        put("log.jsonl", "\n".join(reversed(log)) + "\n")  # stored out of order on purpose
        code, out, err = run_cli(path("log.jsonl"), "--timeline")
        check("--timeline", code == 0 and "T+4.000      10.0.0.2: link to router 10.0.0.5 DOWN (interface 10.9.98.101), metric was 5" in out
              and "T+4.100      10.0.0.5: link to router 10.0.0.2 DOWN" in out
              and "T+10.000     10.0.0.1: link to router 10.0.0.4 metric 10 -> 30" in out
              and "T+20.000     10.0.0.2: link to router 10.0.0.5 UP" in out, out + err)
        for when, want in (("+3", "cost 15, 1 equal-cost path"), ("+5", "cost 20, 1 equal-cost path"),
                           ("T+15", "cost 40, 1 equal-cost path"), ("121", "cost 15, 1 equal-cost path")):
            code, out, err = run_cli(path("log.jsonl"), "--at", when, "--path", rid["a"], rid["e"])
            check("--at " + when, code == 0 and want in out, out + err)
        code, out, err = run_cli(path("log.jsonl"), "--path", rid["a"], rid["e"])
        check("a log without --at gives the latest state", code == 0 and "cost 15" in out, out + err)
        code, out, err = run_cli(path("log.jsonl"), "--at", "+3", "--compare", path("log.jsonl"), "--compare-at", "+5")
        check("--compare-at", code == 0 and ": 2" in out.splitlines()[0] and out.count("    - link") == 2, out + err)
        put("withdraw.jsonl", "\n".join(log[:4] + [lsa(130.0, "d", [("a", 10), ("e", 10)], age=3600)]) + "\n")
        code, out, err = run_cli(path("withdraw.jsonl"), "--timeline", "--summary")
        check("a withdrawn lsa removes the router", code == 0 and "10.0.0.4 withdrew its LSA" in out
              and "3 routers" in out, out + err)
        # a router that is only named by a neighbour is not a second part of the network
        put("named.jsonl", lsa(100.0, "a", [("b", 10)]) + "\n")
        code, out, err = run_cli(path("named.jsonl"), "--check")
        check("a router known only by name does not count as a split", code == 0 and "split into" not in out
              and "is named by its neighbours" in out, out + err)
        code, out, err = run_cli(path("withdraw.jsonl"), "--check")
        check("a router without its own lsa is pointed out", code == 0
              and "router 10.0.0.4 is named by its neighbours but its own LSA is not in this data" in out, out + err)

        # drawing
        code, out, err = run_cli(path("ladder.txt"), "--names", path("names.txt"), "--path", "a", "f",
                                 "--fail-link", "c,f", "--svg", path("net.svg"), "--dot", path("net.dot"))
        svg = open(path("net.svg"), encoding="utf-8").read() if code == 0 else ""
        dot = open(path("net.dot"), encoding="utf-8").read() if code == 0 else ""
        check("--svg", svg.startswith("<svg ") and svg.count("<circle") == 6 and svg.count("<line") == 7
              and svg.count('stroke-dasharray') == 1 and svg.count('stroke-width="4"') == 3, err)
        check("--dot", dot.startswith("digraph topology {") and dot.count(" -> ") == 14
              and dot.count("color=red") == 2 and dot.count("color=blue") == 3, dot)
        hostile = Topology()
        hostile.node("10.0.0.1")["name"] = clean('<script>alert(1)</script>"&\x1b[2J')
        hostile.node("10.0.0.2")
        hostile.add_edge("10.0.0.1", "10.0.0.2", 1)
        hostile.add_edge("10.0.0.2", "10.0.0.1", 1)
        svg = render_svg(hostile)
        check("names are escaped in the picture", "<script" not in svg and "&lt;script&gt;" in svg and "\x1b" not in svg, svg)
        check("names are quoted in dot", '\\"' in render_dot(hostile))
        check("layout is repeatable", layout(topo) == layout(topo))

        # bad input: every case is an error with exit 1 and a reason
        put("empty.txt", "")
        put("other.txt", "hello world\n")
        put("no_metric.txt", "  LS age: 1\n  Advertising Router: 10.0.0.1\n    Link connected to: another Router (point-to-point)\n     (Link ID) Neighboring Router ID: 10.0.0.2\n")
        put("bad_ip.txt", "  LS age: 1\n  Advertising Router: 10.0.0.999\n")
        put("bad.json", '{"format": "something else"}')
        put("broken.json", '{"format": "nettopo-snapshot", ')
        put("bad_edge.json", json.dumps({"format": "nettopo-snapshot", "nodes": {"a": {}}, "edges": [["a", "zz", 1, ""]]}))
        put("bad_log.jsonl", log[0] + "\n{not json}\n")
        put("bad_log2.jsonl", json.dumps({"ts": "soon", "router": "10.0.0.1", "links": []}) + "\n")
        for name, argv, want in (
                ("missing file", [path("absent.txt")], "cannot read"),
                ("folder", [tmp], "cannot read"),
                ("empty file", [path("empty.txt")], "is empty"),
                ("unrecognised text", [path("other.txt")], "not recognised"),
                ("link without metric", [path("no_metric.txt")], "has no metric"),
                ("bad address", [path("bad_ip.txt")], "not an IP address"),
                ("wrong json", [path("bad.json")], "not a snapshot"),
                ("broken json", [path("broken.json")], "not valid JSON"),
                ("edge to unknown node", [path("bad_edge.json")], "not listed"),
                ("bad log line", [path("bad_log.jsonl")], "line 2 of the LSA log"),
                ("bad log time", [path("bad_log2.jsonl")], "line 1 of the LSA log"),
                ("unknown router", [path("ladder.txt"), "--path", "nobody", rid["a"]], "no router called"),
                ("unknown link", [path("ladder.txt"), "--fail-link", "%s,%s" % (rid["a"], rid["f"])], "no link between"),
                ("malformed --fail-link", [path("ladder.txt"), "--fail-link", "a"], "takes A,B"),
                ("unknown link address", [path("ladder.txt"), "--fail-link", "%s,%s,10.9.9.9" % (rid["a"], rid["b"])], "uses the address"),
                ("--at on a single state", [path("ladder.txt"), "--at", "+3"], "needs an LSA log"),
                ("--timeline on a single state", [path("ladder.txt"), "--timeline"], "needs an LSA log"),
                ("--at before the log starts", [path("log.jsonl"), "--at", "5"], "no LSA at or before"),
                ("bad time", [path("log.jsonl"), "--at", "yesterday"], "is not a time"),
                ("--compare-at alone", [path("log.jsonl"), "--compare-at", "+1"], "goes with --compare"),
                ("path from a failed router", [path("ladder.txt"), "--path", rid["a"], rid["b"], "--fail-node", rid["a"]], "cannot start or end"),
                ("names file missing", [path("ladder.txt"), "--names", path("absent.txt")], "cannot read"),
                ("compare file missing", [path("ladder.txt"), "--compare", path("absent.txt")], "cannot read")):
            code, out, err = run_cli(*argv)
            check("bad input: " + name, code == 1 and want in err, "%r %r" % (code, err))
        code, out, err = run_cli()
        check("no file given", code == 2, repr(code))
        code, out, err = run_cli(path("ladder.txt"), "--path", rid["a"], rid["f"], "--fail-node", rid["b"], "--fail-node", rid["d"])
        check("no path is said plainly", code == 0 and "after:  10.0.0.1 -> 10.0.0.6: NO PATH" in out, out + err)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
