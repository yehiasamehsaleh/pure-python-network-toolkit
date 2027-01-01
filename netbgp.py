#!/usr/bin/env python3
"""BGP monitoring collector: a BMP station and a BGP speaker, one decoder.

Receives routing information two ways and decodes it with one shared parser.
Standard library only. Never advertises a route; it only listens and reports.

Ways to receive:
  --bmp-listen HOST:PORT   act as a BMP station (RFC 7854). Routers connect and
                           send their view. Default 127.0.0.1:11019.
  --peer ADDRESS           open one BGP session to a router and read its UPDATEs
      --local-as N             our AS number (required with --peer)
      --remote-as N            the router's AS number (required with --peer)
      --router-id X            the BGP identifier we announce (an IPv4 address)
      --port N                 TCP port (default 179)
      --passive                wait for the router to connect to us; only its
                               address is let in
      --hold N                 hold time in seconds we propose (default 90)

What it decodes (both ways, the same code):
  BGP UPDATE: withdrawn routes, path attributes (ORIGIN, AS_PATH with 2-byte and
  4-byte AS numbers, NEXT_HOP, MED, LOCAL_PREF, communities, large communities,
  extended communities), IPv4 and IPv6 unicast prefixes, several paths per
  prefix (ADD-PATH) in BMP, EVPN route types 1 to 5, and BGP link-state node,
  link and prefix NLRI with their descriptors.

A BMP peer that goes down takes its routes with it, as RFC 7854 says. The
routes before and after the router's import policy are kept apart.

Output:
  an event line per change, with a time; a summary on exit.
  --json            one JSON object per event instead of text
  --routes          dump the route tables on exit
  --events FILE     append the event history as JSON lines to a new file
  --topology FILE   write the network learned through link-state as a snapshot
                    that nettopo.py can read
  --max-routes N    cap the total stored routes (default 500000); the rest are
                    counted as dropped
  --duration N      stop after N seconds (default: run until interrupted)

Examples:
  python netbgp.py --bmp-listen 127.0.0.1:11019 --topology net.json
  python netbgp.py --peer 192.0.2.1 --local-as 64496 --remote-as 64497 --routes
  python netbgp.py --selftest

Exit status: 0 normally, 1 for a runtime error, 2 for a usage error.
No message from the network is ever trusted: every length is bounds-checked and
a malformed message is counted and reported, never allowed to raise or loop.
"""
import argparse
import collections
import contextlib
import io
import ipaddress
import json
import os
import random
import select
import socket
import struct
import sys
import threading
import time

BMP_VERSION = 3
BGP_MARKER = b"\xff" * 16
MAX_BGP = 65535          # largest BGP message this reads
MAX_BMP = 1 << 24        # largest BMP message this reads
DEFAULT_MAX_ROUTES = 500000
MAX_EVENTS_KEPT = 200000  # the newest events held in memory; --events writes all of them
# Encapsulations whose EVPN label field is a 24-bit network number (RFC 8365):
# VXLAN, NVGRE, VXLAN-GPE, GENEVE. Otherwise the upper 20 bits are an MPLS label.
VNI_TUNNELS = (8, 9, 12, 19)

# Address family and subsequent family numbers this tool understands.
AFI_IPV4, AFI_IPV6, AFI_L2VPN, AFI_LS = 1, 2, 25, 16388
SAFI_UNICAST, SAFI_EVPN, SAFI_LS = 1, 70, 71

FAM_V4 = "IPv4 unicast"
FAM_V6 = "IPv6 unicast"
FAM_EVPN = "EVPN"
FAM_LS = "link-state"
FAMILIES = (FAM_V4, FAM_V6, FAM_EVPN, FAM_LS)


class BGPError(Exception):
    """A message from the network could not be parsed. Carries the reason."""


def clean(text):
    """Printable ASCII only. Every other byte becomes a dot, because names and
    strings here come from the network and are not trusted."""
    if isinstance(text, (bytes, bytearray)):
        return "".join(chr(c) if 32 <= c < 127 else "." for c in text)
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in str(text))


# --------------------------------------------------------------- byte reader

class Reader(object):
    """A forward byte cursor that refuses to read past the end. Every access
    that would run short raises BGPError, so no parser can walk off its data."""

    __slots__ = ("b", "pos", "n")

    def __init__(self, data):
        self.b = bytes(data)
        self.pos = 0
        self.n = len(self.b)

    def remaining(self):
        return self.n - self.pos

    def _need(self, k):
        if k < 0 or self.pos + k > self.n:
            raise BGPError("truncated: wanted %d byte(s) at offset %d of %d" % (k, self.pos, self.n))

    def u8(self):
        self._need(1)
        v = self.b[self.pos]
        self.pos += 1
        return v

    def u16(self):
        self._need(2)
        v = (self.b[self.pos] << 8) | self.b[self.pos + 1]
        self.pos += 2
        return v

    def u32(self):
        self._need(4)
        p = self.pos
        v = (self.b[p] << 24) | (self.b[p + 1] << 16) | (self.b[p + 2] << 8) | self.b[p + 3]
        self.pos += 4
        return v

    def take(self, k):
        self._need(k)
        v = self.b[self.pos:self.pos + k]
        self.pos += k
        return v

    def sub(self, k):
        return Reader(self.take(k))

    def rest(self):
        v = self.b[self.pos:self.n]
        self.pos = self.n
        return v


# ----------------------------------------------------------- format helpers

def fmt_ip(raw):
    try:
        if len(raw) == 4:
            return socket.inet_ntop(socket.AF_INET, raw)
        if len(raw) == 16:
            return socket.inet_ntop(socket.AF_INET6, raw)
    except (OSError, ValueError):
        pass  # silent-ok: an address of another length falls through to the hex form below
    return "0x" + raw.hex() if raw else "-"


def fmt_mac(raw):
    return ":".join("%02x" % c for c in raw)


def fmt_esi(raw):
    return ":".join("%02x" % c for c in raw)


def fmt_rd(raw):
    """A route distinguisher (8 bytes) in its usual two-number form."""
    if len(raw) != 8:
        return "0x" + raw.hex()
    kind = (raw[0] << 8) | raw[1]
    if kind == 0:
        return "%d:%d" % (struct.unpack("!H", raw[2:4])[0], struct.unpack("!I", raw[4:8])[0])
    if kind == 1:
        return "%s:%d" % (fmt_ip(raw[2:6]), struct.unpack("!H", raw[6:8])[0])
    if kind == 2:
        return "%d:%d" % (struct.unpack("!I", raw[2:6])[0], struct.unpack("!H", raw[6:8])[0])
    return "0x" + raw.hex()


def label_of(raw, vni):
    """The label field (3 bytes) as its name and value: a network number, or
    an MPLS label in the high 20 bits."""
    value = int.from_bytes(raw, "big")
    return ("vni", value) if vni else ("label", value >> 4)


def fmt_nexthop(raw):
    """A next hop; VPN families put 8 zero bytes in front, IPv6 may add a link-local address."""
    if len(raw) in (12, 24, 48):
        raw = raw[8:]
    return fmt_ip(raw[:16] if len(raw) >= 16 else raw) if len(raw) in (4, 16, 32, 40) else None


def fmt_router_id(raw):
    if len(raw) == 4:
        return fmt_ip(raw)
    if len(raw) == 8:   # an OSPF network: the designated router and its address there
        return "net:" + fmt_ip(raw[4:])
    if len(raw) in (6, 7):
        h = raw.hex()
        base = ".".join(h[i:i + 4] for i in range(0, 12, 4))
        return base + ("" if len(raw) == 6 else ".%02x" % raw[6])
    return "0x" + raw.hex()


def read_prefixes(r, maxbits, family, paths=False):
    """NLRI as length-prefixed bit strings. Returns a list of 'addr/bits'.
    With paths, each has a path number in front (RFC 7911)."""
    width = maxbits // 8
    out = []
    while r.remaining() > 0:
        path = " path %d" % r.u32() if paths else ""
        bits = r.u8()
        if bits > maxbits:
            raise BGPError("prefix length %d exceeds %d bits" % (bits, maxbits))
        nbytes = (bits + 7) // 8
        raw = r.take(nbytes)
        full = raw + bytes(width - nbytes)
        out.append("%s/%d%s" % (socket.inet_ntop(family, full), bits, path))
    return out


# ------------------------------------------------------------------- routes

class Route(object):
    """One advertised or withdrawn item: its family, a key unique within a peer
    (so a later withdraw matches the announce), a readable line, and decoded
    fields for JSON and the topology."""

    __slots__ = ("family", "key", "text", "fields")

    def __init__(self, family, key, text, fields=None):
        self.family = family
        self.key = key
        self.text = text
        self.fields = fields or {}


# --------------------------------------------------------- path attributes

ORIGIN_NAMES = {0: "IGP", 1: "EGP", 2: "INCOMPLETE"}


def decode_as_path(r, as4):
    """AS_PATH segments. 4-byte AS numbers when as4, otherwise 2-byte."""
    size = 4 if as4 else 2
    segments = []
    while r.remaining() > 0:
        segtype = r.u8()
        count = r.u8()
        ases = [r.u32() if size == 4 else r.u16() for _ in range(count)]
        segments.append((segtype, ases))
    parts = []
    for segtype, ases in segments:
        joined = " ".join(str(a) for a in ases)
        # sets in braces; inside a confederation ( ) for a sequence and [ ] for a set
        parts.append({1: "{%s}", 3: "(%s)", 4: "[%s]"}.get(segtype, "%s") % joined)
    return segments, " ".join(p for p in parts if p)


def merge_as4_path(old, new):
    """The real path from AS_PATH with 2-byte numbers and AS4_PATH (RFC 6793)."""
    def length(segments):
        return sum({1: 1, 2: len(a)}.get(t, 0) for t, a in segments)
    extra = length(old) - length(new)
    if extra < 0:
        return old
    out = []
    for kind, ases in old:      # what older routers put in front stays
        if extra <= 0:
            break
        size = {1: 1, 2: len(ases)}.get(kind, 0)
        out.append((kind, ases[:extra] if kind == 2 else ases))
        extra -= size
    if out and new and out[-1][0] == 2 == new[0][0]:
        return out[:-1] + [(2, out[-1][1] + new[0][1])] + list(new[1:])
    return out + list(new)


def path_text(segments):
    forms = {1: "{%s}", 3: "(%s)", 4: "[%s]"}
    return " ".join(forms.get(t, "%s") % " ".join(map(str, a)) for t, a in segments if a)


def decode_communities(r):
    out = []
    while r.remaining() >= 4:
        hi = r.u16()
        lo = r.u16()
        out.append("%d:%d" % (hi, lo))
    return out


def decode_large_communities(r):
    out = []
    while r.remaining() >= 12:
        out.append("%d:%d:%d" % (r.u32(), r.u32(), r.u32()))
    return out


def decode_ext_communities(r):
    out = []
    while r.remaining() >= 8:
        raw = r.take(8)
        out.append("0x%02x%02x:0x%s" % (raw[0], raw[1], raw[2:].hex()))
    return out


def parse_ls_attr(r):
    """The link-state attribute (path attribute 29): node name and metrics."""
    a = {}
    while r.remaining() > 0:
        tlv = r.u16()
        length = r.u16()
        v = r.sub(length)
        if tlv == 1026:
            a["node_name"] = clean(v.rest())
        elif tlv == 1095:
            a["igp_metric"] = int.from_bytes(v.rest(), "big")
        elif tlv == 1092:
            a["te_metric"] = int.from_bytes(v.rest(), "big")
        elif tlv == 1155:
            a["prefix_metric"] = int.from_bytes(v.rest(), "big")
    return a


def parse_path_attrs(r, as4, addpath=()):
    """Every path attribute. MP_REACH and MP_UNREACH turn into route lists kept
    under the private keys '_announce' and '_withdraw'."""
    attrs = {"_announce": [], "_withdraw": []}
    reach, as4_path = [], None
    while r.remaining() > 0:
        flags = r.u8()
        atype = r.u8()
        length = r.u16() if (flags & 0x10) else r.u8()
        v = r.sub(length)
        if atype == 1:
            attrs["origin"] = ORIGIN_NAMES.get(v.u8(), "unknown")
        elif atype == 2:
            segs, text = decode_as_path(v, as4)
            attrs["as_path"] = text
            attrs["as_path_segments"] = [[st, a] for st, a in segs]
        elif atype == 3:
            attrs["next_hop"] = fmt_ip(v.take(4))
        elif atype == 4:
            attrs["med"] = v.u32()
        elif atype == 5:
            attrs["local_pref"] = v.u32()
        elif atype == 6:
            attrs["atomic_aggregate"] = True
        elif atype == 7:
            raw = v.rest()
            size = 4 if as4 else 2
            if len(raw) != size + 4:
                raise BGPError("AGGREGATOR has %d bytes" % len(raw))
            attrs["aggregator"] = "%d %s" % (int.from_bytes(raw[:size], "big"), fmt_ip(raw[size:]))
        elif atype == 8:
            attrs["communities"] = decode_communities(v)
        elif atype == 14:
            reach.append(v)     # read below: how to read EVPN depends on the communities
        elif atype == 15:
            attrs["_withdraw"] += decode_mp_unreach(v, addpath)
        elif atype == 16:
            attrs["ext_communities"] = decode_ext_communities(v)
        elif atype == 17 and not as4:
            as4_path = decode_as_path(v, True)[0]
        elif atype == 29:
            attrs["ls_attr"] = parse_ls_attr(v)
        elif atype == 32:
            attrs["large_communities"] = decode_large_communities(v)
        # any other attribute type is accepted and its bytes are skipped
    if as4_path and "as_path" in attrs:
        merged = merge_as4_path([tuple(x) for x in attrs["as_path_segments"]], as4_path)
        attrs["as_path_segments"] = [[t, a] for t, a in merged]
        attrs["as_path"] = path_text(merged)
    vni = any(c.startswith("0x030c:") and int(c[-4:], 16) in VNI_TUNNELS for c in attrs.get("ext_communities", ()))
    for v in reach:
        attrs["_announce"] += decode_mp_reach(v, addpath, vni)
    return attrs


def family_label(afi, safi):
    table = {(AFI_IPV4, SAFI_UNICAST): FAM_V4, (AFI_IPV6, SAFI_UNICAST): FAM_V6,
             (AFI_L2VPN, SAFI_EVPN): FAM_EVPN, (AFI_LS, SAFI_LS): FAM_LS}
    return table.get((afi, safi), "AFI %d SAFI %d" % (afi, safi))


def decode_mp_reach(v, addpath=(), vni=False):
    afi = v.u16()
    safi = v.u8()
    nhlen = v.u8()
    nexthop = fmt_nexthop(v.take(nhlen))
    v.u8()  # reserved byte (an unused SNPA count)
    routes = decode_family_nlri(afi, safi, v, (afi, safi) in addpath, vni)
    for route in routes:
        if nexthop:
            route.fields["next_hop"] = nexthop
    return routes


def decode_mp_unreach(v, addpath=()):
    afi = v.u16()
    safi = v.u8()
    return decode_family_nlri(afi, safi, v, (afi, safi) in addpath)


def decode_family_nlri(afi, safi, v, paths=False, vni=False):
    label = family_label(afi, safi)
    if (afi, safi) == (AFI_IPV4, SAFI_UNICAST):
        return [Route(FAM_V4, p, p) for p in read_prefixes(v, 32, socket.AF_INET, paths)]
    if (afi, safi) == (AFI_IPV6, SAFI_UNICAST):
        return [Route(FAM_V6, p, p) for p in read_prefixes(v, 128, socket.AF_INET6, paths)]
    if (afi, safi) == (AFI_L2VPN, SAFI_EVPN):
        return decode_evpn(v, paths, vni)
    if (afi, safi) == (AFI_LS, SAFI_LS):
        return decode_linkstate(v, paths)
    # a family this tool does not model: consume the bytes, report none
    v.rest()
    return [Route(label, "unknown:%d:%d" % (afi, safi), "unsupported family %s" % label, {})]


# --------------------------------------------------------------------- EVPN

def _evpn_ip(raw):
    return fmt_ip(raw) if raw else "-"


def decode_evpn(r, paths=False, vni=False):
    """The keys hold what RFC 7432 counts to the identity of a route: the
    Ethernet tag and the address do, the segment of a MAC and the labels do not."""
    out = []
    while r.remaining() > 0:
        if paths:
            r.u32()
        rtype = r.u8()
        rlen = r.u8()
        v = r.sub(rlen)
        if rtype == 1:
            rd = v.take(8)
            esi = v.take(10)
            etag = v.u32()
            label = v.take(3)
            text = "EVPN A-D rd=%s esi=%s etag=%d" % (fmt_rd(rd), fmt_esi(esi), etag)
            out.append(Route(FAM_EVPN, "evpn1|%s|%s|%d" % (fmt_rd(rd), fmt_esi(esi), etag), text,
                             {"type": 1, "rd": fmt_rd(rd), "esi": fmt_esi(esi), "eth_tag": etag,
                              label_of(label, vni)[0]: label_of(label, vni)[1]}))
        elif rtype == 2:
            rd = v.take(8)
            esi = v.take(10)
            etag = v.u32()
            maclen = v.u8()
            mac = v.take(6)
            iplen = v.u8()
            ip = v.take(iplen // 8) if iplen else b""
            label1 = v.take(3)
            ipstr = _evpn_ip(ip)
            name, number = label_of(label1, vni)
            text = "EVPN MAC/IP rd=%s etag=%d mac=%s ip=%s %s=%d" % (fmt_rd(rd), etag, fmt_mac(mac), ipstr, name, number)
            out.append(Route(FAM_EVPN, "evpn2|%s|%d|%s|%s" % (fmt_rd(rd), etag, fmt_mac(mac), ipstr), text,
                             {"type": 2, "rd": fmt_rd(rd), "esi": fmt_esi(esi), "eth_tag": etag,
                              "mac": fmt_mac(mac), "ip": ipstr, name: number,
                              "mac_len": maclen, "ip_len": iplen}))
        elif rtype == 3:
            rd = v.take(8)
            etag = v.u32()
            iplen = v.u8()
            ip = v.take(iplen // 8) if iplen else b""
            ipstr = _evpn_ip(ip)
            text = "EVPN Inclusive-Multicast rd=%s etag=%d ip=%s" % (fmt_rd(rd), etag, ipstr)
            out.append(Route(FAM_EVPN, "evpn3|%s|%d|%s" % (fmt_rd(rd), etag, ipstr), text,
                             {"type": 3, "rd": fmt_rd(rd), "eth_tag": etag, "ip": ipstr}))
        elif rtype == 4:
            rd = v.take(8)
            esi = v.take(10)
            iplen = v.u8()
            ip = v.take(iplen // 8) if iplen else b""
            ipstr = _evpn_ip(ip)
            text = "EVPN Ethernet-Segment rd=%s esi=%s ip=%s" % (fmt_rd(rd), fmt_esi(esi), ipstr)
            out.append(Route(FAM_EVPN, "evpn4|%s|%s|%s" % (fmt_rd(rd), fmt_esi(esi), ipstr), text,
                             {"type": 4, "rd": fmt_rd(rd), "esi": fmt_esi(esi), "ip": ipstr}))
        elif rtype == 5:
            rd = v.take(8)
            esi = v.take(10)
            etag = v.u32()
            plen = v.u8()
            body = v.rest()
            if len(body) < 3:
                raise BGPError("EVPN type 5 route is too short")
            addrlen = (len(body) - 3) // 2
            if addrlen not in (4, 16) or len(body) != addrlen * 2 + 3:
                raise BGPError("EVPN type 5 route has an odd length")
            pfx = body[:addrlen]
            gw = body[addrlen:addrlen * 2]
            label = body[addrlen * 2:addrlen * 2 + 3]
            fam = socket.AF_INET if addrlen == 4 else socket.AF_INET6
            if plen > addrlen * 8:
                raise BGPError("EVPN type 5 prefix length %d is too large" % plen)
            prefix = "%s/%d" % (socket.inet_ntop(fam, pfx), plen)
            name, number = label_of(label, vni)
            text = "EVPN IP-Prefix rd=%s etag=%d prefix=%s gw=%s %s=%d" % (fmt_rd(rd), etag, prefix, fmt_ip(gw), name, number)
            out.append(Route(FAM_EVPN, "evpn5|%s|%d|%s" % (fmt_rd(rd), etag, prefix), text,
                             {"type": 5, "rd": fmt_rd(rd), "esi": fmt_esi(esi), "eth_tag": etag,
                              "prefix": prefix, "gateway": fmt_ip(gw), name: number}))
        else:
            out.append(Route(FAM_EVPN, "evpn%d|%d" % (rtype, r.pos), "EVPN route type %d" % rtype,
                             {"type": rtype}))
    return out


# -------------------------------------------------------------- link-state

def parse_node_descriptors(r):
    d = {}
    while r.remaining() > 0:
        tlv = r.u16()
        length = r.u16()
        v = r.sub(length)
        if tlv == 512:
            d["as"] = v.u32()
        elif tlv == 513:
            d["bgpls_id"] = v.u32()
        elif tlv == 514:
            d["area"] = v.u32()
        elif tlv == 515:
            d["router_id"] = v.rest()
    return d


def node_key(d):
    if "router_id" in d and d["router_id"]:
        return fmt_router_id(d["router_id"])
    parts = []
    if "as" in d:
        parts.append("AS%d" % d["as"])
    if "area" in d:
        parts.append("area%d" % d["area"])
    if "bgpls_id" in d:
        parts.append("id%d" % d["bgpls_id"])
    return ":".join(parts) or "unknown-node"


def decode_linkstate(r, paths=False):
    out = []
    while r.remaining() > 0:
        if paths:
            r.u32()
        ntype = r.u16()
        length = r.u16()
        v = r.sub(length)
        proto = v.u8()
        v.take(8)  # identifier (a routing-universe tag, not needed here)
        if ntype == 1:
            local = {}
            while v.remaining() > 0:
                tlv = v.u16()
                tl = v.u16()
                dv = v.sub(tl)
                if tlv == 256:
                    local = parse_node_descriptors(dv)
            key = node_key(local)
            out.append(Route(FAM_LS, "ls-node|%s" % key, "node %s" % key,
                             {"kind": "node", "node": key, "protocol": proto,
                              "as": local.get("as"), "area": local.get("area")}))
        elif ntype == 2:
            local = {}
            remote = {}
            lif = rif = ""
            mt = 0
            while v.remaining() > 0:
                tlv = v.u16()
                tl = v.u16()
                dv = v.sub(tl)
                if tlv == 256:
                    local = parse_node_descriptors(dv)
                elif tlv == 257:
                    remote = parse_node_descriptors(dv)
                elif tlv == 258:    # a link without addresses is told apart by its numbers
                    lif, rif = lif or "#%d" % dv.u32(), rif or "#%d" % dv.u32()
                elif tlv == 263:    # the topology, 2 for IPv6 in IS-IS
                    mt = dv.u16() & 0x0FFF
                elif tlv == 259:
                    lif = fmt_ip(dv.take(4))
                elif tlv == 260:
                    rif = fmt_ip(dv.take(4))
                elif tlv == 261:
                    lif = fmt_ip(dv.take(16))
                elif tlv == 262:
                    rif = fmt_ip(dv.take(16))
            lk = node_key(local)
            rk = node_key(remote)
            key = "ls-link|%s|%s|%s|%s|%d" % (lk, rk, lif, rif, mt)
            out.append(Route(FAM_LS, key, "link %s -> %s" % (lk, rk),
                             {"kind": "link", "local": lk, "remote": rk,
                              "local_if": lif, "remote_if": rif, "topology": mt, "protocol": proto}))
        elif ntype in (3, 4):
            local = {}
            prefix = ""
            while v.remaining() > 0:
                tlv = v.u16()
                tl = v.u16()
                dv = v.sub(tl)
                if tlv == 256:
                    local = parse_node_descriptors(dv)
                elif tlv == 265:
                    bits = dv.u8()
                    width = 4 if ntype == 3 else 16
                    fam = socket.AF_INET if ntype == 3 else socket.AF_INET6
                    if bits > width * 8:
                        raise BGPError("link-state prefix length %d is too large" % bits)
                    nbytes = (bits + 7) // 8
                    raw = dv.take(nbytes)
                    prefix = "%s/%d" % (socket.inet_ntop(fam, raw + bytes(width - nbytes)), bits)
            lk = node_key(local)
            key = "ls-prefix|%s|%s" % (lk, prefix)
            out.append(Route(FAM_LS, key, "prefix %s on %s" % (prefix, lk),
                             {"kind": "prefix", "local": lk, "prefix": prefix, "protocol": proto}))
        else:
            out.append(Route(FAM_LS, "ls-%d|%d" % (ntype, r.pos), "link-state NLRI type %d" % ntype,
                             {"kind": "other", "nlri_type": ntype}))
    return out


# ------------------------------------------------------------ UPDATE decode

def decode_update(data, as4, addpath=()):
    """A full BGP UPDATE body. Returns withdraws, announces and attributes.
    addpath holds the (AFI, SAFI) pairs whose routes carry a path number.
    Raises BGPError on any length problem; the caller counts and continues."""
    r = Reader(data)
    paths = (AFI_IPV4, SAFI_UNICAST) in addpath
    wlen = r.u16()
    wr = r.sub(wlen)
    withdraws = [Route(FAM_V4, p, p, {}) for p in read_prefixes(wr, 32, socket.AF_INET, paths)]
    palen = r.u16()
    pr = r.sub(palen)
    attrs = parse_path_attrs(pr, as4, addpath)
    announces = [Route(FAM_V4, p, p, {}) for p in read_prefixes(Reader(r.rest()), 32, socket.AF_INET, paths)]
    announces += attrs.pop("_announce")
    withdraws += attrs.pop("_withdraw")
    return {"withdraws": withdraws, "announces": announces, "attrs": attrs}


# --------------------------------------------------------- topology model

class Topo(object):
    """Nodes and directed links, saved in the snapshot form nettopo.py reads."""

    def __init__(self):
        self.nodes = {}
        self._edges = {}
        self.source = "netbgp"

    def node(self, ident, kind="router"):
        ident = clean(ident)
        if ident not in self.nodes:
            self.nodes[ident] = {"name": ident, "kind": kind, "prefixes": {}, "areas": [], "seen": False}
        return self.nodes[ident]

    def add_edge(self, src, dst, metric, label=""):
        self._edges[(clean(src), clean(dst), clean(label) if label else "")] = int(metric)

    @property
    def edges(self):
        return [(src, dst, metric, label) for (src, dst, label), metric in self._edges.items()]

    def to_json(self):
        return {"format": "nettopo-snapshot", "version": 1, "source": self.source,
                "nodes": self.nodes, "edges": [list(e) for e in sorted(self.edges)]}


def node_in(topo, name):
    """A node of the topology; the shared networks are nodes of their own."""
    lan = name.startswith("net:") or len(name) == 17 and name[14] == "."
    node = topo.node(name, "net" if lan else "router")
    if lan:
        node["seen"] = True
        if node["name"] == name:
            node["name"] = "lan " + name.replace("net:", "")
    return node


# ------------------------------------------------------------- the collector

NOTIFY_CODES = {1: "Message Header Error", 2: "OPEN Message Error", 3: "UPDATE Message Error",
                4: "Hold Timer Expired", 5: "Finite State Machine Error", 6: "Cease",
                7: "ROUTE-REFRESH Message Error"}
CEASE_SUBCODES = {1: "Maximum Number of Prefixes Reached", 2: "Administrative Shutdown",
                  3: "Peer De-configured", 4: "Administrative Reset", 5: "Connection Rejected",
                  6: "Other Configuration Change", 7: "Connection Collision Resolution",
                  8: "Out of Resources"}
PEER_DOWN_REASONS = {1: "local system closed, notification follows",
                     2: "local system closed, no notification",
                     3: "remote system closed, notification follows",
                     4: "remote system closed, no notification",
                     5: "peer de-configured", 6: "local system closed, information follows"}


def notify_name(code, sub):
    name = NOTIFY_CODES.get(code, "code %d" % code)
    if code == 6 and sub in CEASE_SUBCODES:
        return "%s/%s" % (name, CEASE_SUBCODES[sub])
    return "%s (%d/%d)" % (name, code, sub)


class Collector(object):
    """Holds every router, peer, session, route table, the learned topology,
    the event history and the counts. All changes go through its methods so the
    locking and the route cap are in one place."""

    def __init__(self, out, json_mode=False, events_fh=None, max_routes=DEFAULT_MAX_ROUTES):
        self.out = out
        self.json_mode = json_mode
        self.events_fh = events_fh
        self.max_routes = max_routes
        self.routers = {}       # router id -> {name, descr, peers: {peer -> holder}}
        self.sessions = {}      # peer address -> holder (for the speaker)
        self.events = collections.deque(maxlen=MAX_EVENTS_KEPT)
        self.malformed = 0
        self.malformed_reasons = {}
        self.total_routes = 0
        self.dropped = 0
        self.family_counts = {f: 0 for f in FAMILIES}
        self.stats = {}         # (router, peer) -> the newest counters
        self.mirrored = 0
        self.lock = threading.Lock()

    # -- events
    def emit(self, kind, text, **fields):
        with self.lock:
            now = time.time()
            stamp = time.strftime("%H:%M:%S", time.localtime(now))
            event = {"time": stamp, "epoch": round(now, 3), "event": kind}
            event.update(fields)
            self.events.append(event)
            if self.json_mode:
                line = json.dumps(event, sort_keys=True)
            else:
                line = "%s %s" % (stamp, text)
            print(line, file=self.out, flush=True)
            if self.events_fh is not None:
                self.events_fh.write(json.dumps(event, sort_keys=True) + "\n")
                self.events_fh.flush()

    def note_malformed(self, reason):
        reason = clean(reason)[:120]
        with self.lock:
            self.malformed += 1
            self.malformed_reasons[reason] = self.malformed_reasons.get(reason, 0) + 1

    # -- holders (a peer under a router, or a session)
    def _new_holder(self, label, base=None):
        """base: the peer itself, when label names one of its route tables."""
        return {"label": label, "base": base or label, "state": "idle", "as": None, "routes": {}, "addpath": ()}

    def _purge(self, holders):
        """Forget the routes of these tables; returns how many there were."""
        gone = 0
        for holder in holders:
            for route in list(holder["routes"].values()):
                gone += self._remove(holder, route)
        return gone

    def router(self, rid):
        with self.lock:
            if rid not in self.routers:
                self.routers[rid] = {"name": rid, "descr": "", "peers": {}, "connected": True}
            return self.routers[rid]

    def router_disconnected(self, rid):
        """The tables stay as they were at that time, until the router comes back."""
        rec = self.router(rid)
        with self.lock:
            rec["connected"] = False
        self.emit("router disconnected", "router %s disconnected" % rid, router=rid)

    def router_connected(self, rid):
        with self.lock:     # a router that comes back sends everything again, from another port
            for old in [r for r, rec in self.routers.items() if not rec["connected"]
                        and r.rpartition(":")[0] == rid.rpartition(":")[0]]:
                self._purge(self.routers.pop(old)["peers"].values())
        self.router(rid)
        self.emit("router connected", "router %s connected" % rid, router=rid)

    def router_init(self, rid, sysname, sysdescr):
        rec = self.router(rid)
        with self.lock:
            if sysname:
                rec["name"] = sysname
            if sysdescr:
                rec["descr"] = sysdescr
        self.emit("router initiation", "router %s is %s" % (rid, sysname or "(unnamed)"),
                  router=rid, sys_name=sysname, sys_descr=sysdescr)

    def router_term(self, rid, reason):
        self.emit("router termination", "router %s terminated: %s" % (rid, reason), router=rid, reason=reason)

    def peer_of(self, rid, peer, base=None):
        rec = self.router(rid)
        with self.lock:
            if peer not in rec["peers"]:
                rec["peers"][peer] = self._new_holder(peer, base)
            return rec["peers"][peer]

    def peer_up(self, rid, peer, remote_as, local_as, local_addr, info):
        holder = self.peer_of(rid, peer)
        with self.lock:
            self._purge(h for h in self.routers[rid]["peers"].values() if h["base"] == peer)
            holder["state"] = "up"
            holder["as"] = remote_as
            holder["addpath"] = info.get("addpath", ())
        self.emit("peer up", "peer %s up (AS %s, via %s)" % (peer, remote_as, local_addr),
                  router=rid, peer=peer, remote_as=remote_as, local_as=local_as, local_address=local_addr)

    def peer_down(self, rid, peer, reason):
        holder = self.peer_of(rid, peer)
        with self.lock:
            holder["state"] = "down"
            gone = self._purge(h for h in self.routers[rid]["peers"].values() if h["base"] == peer)
        self.emit("peer down", "peer %s down: %s (%d route(s) gone)" % (peer, reason, gone),
                  router=rid, peer=peer, reason=reason, routes_removed=gone)

    def count_stats(self, rid, peer, pairs):
        with self.lock:
            self.stats[(rid, peer)] = dict(pairs)
        self.emit("statistics", "peer %s statistics report (%d counter(s))" % (peer, len(pairs)),
                  router=rid, peer=peer, counters={str(k): v for k, v in pairs})

    def count_mirror(self, rid, peer):
        with self.lock:
            self.mirrored += 1
        self.emit("route mirroring", "peer %s route mirroring message" % peer, router=rid, peer=peer)

    # -- sessions (speaker)
    def start_session(self, peer, local_as, remote_as):
        with self.lock:
            self.sessions[peer] = self._new_holder(peer)
            self.sessions[peer]["as"] = remote_as
            self.sessions[peer]["local_as"] = local_as

    def session_open(self, peer, info):
        with self.lock:
            if peer in self.sessions:
                self.sessions[peer]["as"] = info.get("remote_as")
        self.emit("session open", "session to %s received OPEN (AS %s, hold %s)"
                  % (peer, info.get("remote_as"), info.get("hold")),
                  peer=peer, remote_as=info.get("remote_as"), hold=info.get("hold"),
                  bgp_id=info.get("bgp_id"))

    def session_established(self, peer):
        with self.lock:
            if peer in self.sessions:
                self.sessions[peer]["state"] = "established"
        self.emit("session established", "session to %s established" % peer, peer=peer)

    def session_closed(self, peer, reason, by_user=False):
        with self.lock:
            if peer in self.sessions and not by_user:   # the summary tells how the session stood at the end
                self.sessions[peer]["state"] = "closed"
        self.emit("session closed", "session to %s closed: %s" % (peer, reason), peer=peer, reason=reason)

    def session_notification(self, peer, code, sub, data=b""):
        with self.lock:
            if peer in self.sessions:
                self.sessions[peer]["state"] = "closed"
        self.emit("session notification", "session to %s notification %s" % (peer, notify_name(code, sub)),
                  peer=peer, code=code, subcode=sub, meaning=notify_name(code, sub))

    # -- routes and topology
    def _store(self, holder, route):
        existing = route.key in holder["routes"]
        if existing:
            holder["routes"][route.key] = route
            return "update"
        if self.total_routes >= self.max_routes:
            self.dropped += 1
            return "dropped"
        holder["routes"][route.key] = route
        self.total_routes += 1
        self.family_counts[route.family] = self.family_counts.get(route.family, 0) + 1
        return "new"

    def _remove(self, holder, route):
        if route.key in holder["routes"]:
            gone = holder["routes"].pop(route.key)
            self.total_routes -= 1
            self.family_counts[gone.family] = max(0, self.family_counts.get(gone.family, 0) - 1)
            return True
        return False

    def apply_update(self, who, holder, result):
        attrs = result["attrs"]
        for route in result["withdraws"]:
            with self.lock:
                present = self._remove(holder, route)
            self.emit("route withdrawn", "%s withdraw %s %s" % (who, route.family, route.text),
                      peer=who, family=route.family, route=route.text, present=present)
        for route in result["announces"]:
            with self.lock:
                if route.family == FAM_LS:
                    route.fields["ls_attr"] = attrs.get("ls_attr", {})
                action = self._store(holder, route)
            self.emit("route announced", "%s announce %s %s" % (who, route.family, route.text),
                      peer=who, family=route.family, route=route.text, action=action,
                      as_path=attrs.get("as_path"), next_hop=route.fields.get("next_hop") or attrs.get("next_hop"),
                      **{k: attrs[k] for k in ("origin", "med", "local_pref", "communities", "large_communities",
                                               "ext_communities", "aggregator") if k in attrs})

    def _holders(self):
        return [h for rec in self.routers.values() for h in rec["peers"].values()] + list(self.sessions.values())

    @property
    def topo(self):
        """The network as the link-state routes held now describe it."""
        topo = Topo()
        with self.lock:
            # the basic topology last, so that its metrics count where both are there
            for route in sorted((r for h in self._holders() for r in h["routes"].values() if r.family == FAM_LS),
                                key=lambda r: -r.fields.get("topology", 0)):
                self._apply_topology(topo, route)
        return topo

    @staticmethod
    def _apply_topology(topo, route):
        ls = route.fields["ls_attr"]
        kind = route.fields.get("kind")
        if kind == "node":
            node = node_in(topo, route.fields["node"])
            node["seen"] = True
            if ls.get("node_name"):
                node["name"] = ls["node_name"]
            area = route.fields.get("area")
            if area is not None and str(area) not in node["areas"]:
                node["areas"].append(str(area))
        elif kind == "link":
            node_in(topo, route.fields["local"])
            node_in(topo, route.fields["remote"])
            topo.add_edge(route.fields["local"], route.fields["remote"],
                               ls.get("igp_metric", 0), route.fields.get("local_if", ""))
        elif kind == "prefix" and route.fields.get("prefix"):
            node = node_in(topo, route.fields["local"])
            node["prefixes"][route.fields["prefix"]] = ls.get("prefix_metric", 0)

    # -- reporting
    def _peer_count(self):
        return len({(rid, h["base"]) for rid, rec in self.routers.items() for h in rec["peers"].values()})

    def summary_lines(self):
        peers = self._peer_count()
        up_peers = sum(1 for r in self.routers.values() for h in r["peers"].values() if h["state"] == "up")
        established = sum(1 for h in self.sessions.values() if h["state"] == "established")
        lines = ["summary: %d router(s), %d peer(s) (%d up), %d session(s) (%d established)"
                 % (len(self.routers), peers, up_peers, len(self.sessions), established)]
        lines.append("routes: " + ", ".join("%s=%d" % (f, self.family_counts.get(f, 0)) for f in FAMILIES)
                     + " (total %d, %d dropped over the cap)" % (self.total_routes, self.dropped))
        if self.malformed:
            reasons = ", ".join("%s x%d" % kv for kv in sorted(self.malformed_reasons.items()))
            lines.append("malformed messages: %d (%s)" % (self.malformed, reasons))
        else:
            lines.append("malformed messages: 0")
        return lines

    def summary_json(self):
        return {"routers": len(self.routers),
                "peers": self._peer_count(),
                "sessions": len(self.sessions),
                "established": sum(1 for h in self.sessions.values() if h["state"] == "established"),
                "routes": {f: self.family_counts.get(f, 0) for f in FAMILIES},
                "total_routes": self.total_routes, "dropped": self.dropped,
                "malformed": self.malformed, "malformed_reasons": self.malformed_reasons}

    def route_lines(self):
        lines = ["route tables:"]
        holders = []
        for rid, rec in sorted(self.routers.items()):
            for peer, holder in sorted(rec["peers"].items()):
                holders.append(("%s via %s" % (peer, rid), holder))
        for peer, holder in sorted(self.sessions.items()):
            holders.append(("session %s" % peer, holder))
        for label, holder in holders:
            lines.append("  %s (%d route(s)):" % (label, len(holder["routes"])))
            for key in sorted(holder["routes"]):
                route = holder["routes"][key]
                lines.append("    %-12s %s" % (route.family, route.text))
        return lines


# ------------------------------------------------------------ BMP messages

def parse_peer_header(data):
    """The 42-byte per-peer header. Returns a dict and the bytes that follow."""
    r = Reader(data)
    ptype = r.u8()
    flags = r.u8()
    rd = r.take(8)
    addr_raw = r.take(16)
    asn = r.u32()
    bgpid = r.take(4)
    ts = r.u32()
    r.u32()  # microseconds part of the timestamp
    loc_rib = ptype == 3       # the router's own table (RFC 9069); its flags have other meanings
    is_v6 = bool(flags & 0x80) and not loc_rib
    addr = fmt_ip(addr_raw if is_v6 else addr_raw[12:16])
    as4 = loc_rib or not (flags & 0x20)   # the A flag means the legacy 2-byte AS_PATH form
    post_policy = bool(flags & 0x40) and not loc_rib
    # one peer address can exist in several routing instances, and has a table
    # before and after the policy, and for what is sent to it (RFC 8671)
    peer = ("loc-rib" if loc_rib else addr) + (" rd %s" % fmt_rd(rd) if any(rd) else "")
    table = peer + (" sent" if flags & 0x10 and not loc_rib else "") + (" post-policy" if post_policy else "")
    return {"type": ptype, "flags": flags, "rd": fmt_rd(rd), "addr": addr, "as": asn,
            "bgp_id": fmt_ip(bgpid), "ts": ts, "as4": as4, "post_policy": post_policy,
            "v6": is_v6, "peer": peer, "table": table}, r.rest()


def parse_bmp_tlvs(data):
    r = Reader(data)
    out = []
    while r.remaining() > 0:
        tlv = r.u16()
        length = r.u16()
        out.append((tlv, r.take(length)))
    return out


def parse_open(body):
    r = Reader(body)
    ver = r.u8()
    asn = r.u16()
    hold = r.u16()
    bgpid = r.take(4)
    optlen = r.u8()
    wide = optlen == 255 and r.remaining() and r.b[r.pos] == 255    # RFC 9072: longer than 255 bytes
    if wide:
        r.u8()
        optlen = r.u16()
    opt = r.sub(optlen)
    info = {"version": ver, "asn": asn, "hold": hold, "bgp_id": fmt_ip(bgpid),
            "as4": False, "as4_num": None, "caps": [], "paths": {}}
    while opt.remaining() > 0:
        ptype = opt.u8()
        plen = opt.u16() if wide else opt.u8()
        pv = opt.sub(plen)
        if ptype == 2:
            while pv.remaining() > 0:
                code = pv.u8()
                clen = pv.u8()
                cv = pv.sub(clen)
                info["caps"].append(code)
                if code == 65 and clen >= 4:
                    info["as4"] = True
                    info["as4_num"] = cv.u32()
                elif code == 69:
                    while cv.remaining() >= 4:
                        family = (cv.u16(), cv.u8())
                        info["paths"][family] = cv.u8()     # 1 can receive, 2 can send, 3 both
    info["remote_as"] = info["as4_num"] if info["as4_num"] is not None else asn
    return info


def handle_bmp_body(collector, rid, mtype, body):
    """Decode one BMP message body. Raises BGPError on any malformed content."""
    if mtype == 4:                    # Initiation
        sysname = sysdescr = ""
        for tlv, value in parse_bmp_tlvs(body):
            if tlv == 1:
                sysdescr = clean(value)
            elif tlv == 2:
                sysname = clean(value)
        collector.router_init(rid, sysname, sysdescr)
    elif mtype == 5:                  # Termination
        reason = "unknown"
        for tlv, value in parse_bmp_tlvs(body):
            if tlv == 0:
                reason = clean(value)
            elif tlv == 1 and len(value) >= 2:
                reason = "reason %d" % struct.unpack("!H", value[:2])[0]
        collector.router_term(rid, reason)
    elif mtype == 3:                  # Peer Up
        ph, rest = parse_peer_header(body)
        r = Reader(rest)
        local_raw = r.take(16)
        r.take(4)  # the two ports
        local_addr = fmt_ip(local_raw if ph["v6"] else local_raw[12:16])
        sent = read_bgp_message(r)
        recv = read_bgp_message(r)
        info = parse_open(recv[19:]) if recv else {"remote_as": ph["as"]}
        own = parse_open(sent[19:]) if sent else {}
        info["addpath"] = tuple(f for f, can in own.get("paths", {}).items()
                                if can & 1 and info.get("paths", {}).get(f, 0) & 2)
        collector.peer_up(rid, ph["peer"], info["remote_as"], own.get("remote_as"), local_addr, info)
    elif mtype == 2:                  # Peer Down
        ph, rest = parse_peer_header(body)
        r = Reader(rest)
        code = r.u8()
        reason = PEER_DOWN_REASONS.get(code, "reason %d" % code)
        if code in (1, 3):
            msg = read_bgp_message(r)
            if msg and len(msg) >= 21:
                reason = "%s: %s" % (reason, notify_name(msg[19], msg[20]))
        elif code == 2 and r.remaining() >= 2:
            reason = "%s (FSM event %d)" % (reason, r.u16())
        collector.peer_down(rid, ph["peer"], reason)
    elif mtype == 0:                  # Route Monitoring
        ph, rest = parse_peer_header(body)
        message = read_bgp_message(Reader(rest))
        if len(message) < 19 or message[18] != 2:
            raise BGPError("route monitoring without a BGP UPDATE")
        base = collector.peer_of(rid, ph["peer"])
        result = decode_update(message[19:], ph["as4"], base["addpath"])
        who = "%s via %s" % (ph["table"], rid)
        holder = collector.peer_of(rid, ph["table"], ph["peer"])
        collector.apply_update(who, holder, result)
    elif mtype == 1:                  # Statistics Report
        ph, rest = parse_peer_header(body)
        r = Reader(rest)
        count = r.u32()
        pairs = []
        for _ in range(count):
            stype = r.u16()
            slen = r.u16()
            value = r.sub(slen)
            num = int.from_bytes(value.rest(), "big") if slen else 0
            pairs.append((stype, num))
        collector.count_stats(rid, ph["peer"], pairs)
    elif mtype == 6:                  # Route Mirroring
        ph, _rest = parse_peer_header(body)
        collector.count_mirror(rid, ph["peer"])
    else:
        raise BGPError("unknown BMP message type %d" % mtype)


def read_bgp_message(r):
    """Read one framed BGP message (marker, length, type, body) from a Reader.
    Returns the whole message bytes, or b'' when nothing is left."""
    if r.remaining() == 0:
        return b""
    header = r.take(19)
    length = struct.unpack("!H", header[16:18])[0]
    if length < 19 or length > MAX_BGP:
        raise BGPError("BGP message length %d is out of range" % length)
    body = r.take(length - 19)
    return header + body


# ------------------------------------------------------------- BMP station

def handle_router(collector, conn, addr, deadline=None, stop_event=None):
    rid = "%s:%d" % (addr[0], addr[1])
    collector.router_connected(rid)
    conn.settimeout(0.5)
    buf = b""
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if deadline is not None and time.time() > deadline:
                break
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                continue  # silent-ok: a receive timeout is the poll tick; the loop re-checks stop and deadline
            except OSError:
                break  # silent-ok: a socket error means this router's connection ended; stop reading it
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 6:
                if buf[0] != BMP_VERSION:
                    collector.note_malformed("BMP version %d is not supported" % buf[0])
                    return
                length = int.from_bytes(buf[1:5], "big")
                if length < 6 or length > MAX_BMP:
                    collector.note_malformed("BMP message length %d is out of range" % length)
                    return
                if len(buf) < length:
                    break
                message = buf[:length]
                buf = buf[length:]
                try:
                    handle_bmp_body(collector, rid, message[5], message[6:])
                except BGPError as exc:
                    collector.note_malformed(str(exc))
    finally:
        conn.close()
        collector.router_disconnected(rid)


def serve_bmp(collector, lsock, out, stop_event=None, deadline=None, once=False):
    lsock.settimeout(0.5)
    threads = []
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if deadline is not None and time.time() > deadline:
                break
            try:
                conn, addr = lsock.accept()
            except socket.timeout:
                continue  # silent-ok: an accept timeout is the poll tick; the loop re-checks stop and deadline
            except OSError:
                break  # silent-ok: the listening socket was closed; stop accepting
            if once:
                handle_router(collector, conn, addr, deadline, stop_event)
                break
            t = threading.Thread(target=handle_router, args=(collector, conn, addr, deadline, stop_event),
                                 daemon=True)
            t.start()
            threads.append(t)
    except KeyboardInterrupt:
        pass  # silent-ok: Ctrl+C stops the station; waiting threads below are joined and the summary still prints
    for t in threads:
        t.join(timeout=2)


# ------------------------------------------------------------- BGP speaker

def build_open(local_as, hold, rid_bytes):
    caps = b""
    for afi, safi in ((AFI_IPV4, SAFI_UNICAST), (AFI_IPV6, SAFI_UNICAST),
                      (AFI_L2VPN, SAFI_EVPN), (AFI_LS, SAFI_LS)):
        caps += bytes([1, 4]) + struct.pack("!HBB", afi, 0, safi)   # multiprotocol
    caps += bytes([65, 4]) + struct.pack("!I", local_as)           # 4-byte AS
    caps += bytes([2, 0])                                          # route refresh
    opt = bytes([2, len(caps)]) + caps
    asn16 = local_as if local_as <= 65535 else 23456              # 23456 is AS_TRANS
    body = struct.pack("!BHH", 4, asn16, hold) + rid_bytes + bytes([len(opt)]) + opt
    return BGP_MARKER + struct.pack("!HB", 19 + len(body), 1) + body


def build_keepalive():
    return BGP_MARKER + struct.pack("!HB", 19, 4)


def build_notification(code, sub):
    return BGP_MARKER + struct.pack("!HBBB", 21, 3, code, sub)


def wait_for_router(peer, port, stop_event, deadline, ls=None):
    """Listen on the address this machine uses towards the router and return
    the connection from it. Connections from anywhere else are closed."""
    own = ls is None
    family, _t, _p, _n, target = socket.getaddrinfo(peer, port, type=socket.SOCK_STREAM)[0]
    if own:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect(target)           # sends nothing; it only picks the local address
            local = probe.getsockname()
        ls = socket.socket(family, socket.SOCK_STREAM)
    try:
        if own:
            if os.name != "nt":     # on Windows this would let a second program share the port
                ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind((local[0], port) + tuple(local[2:]))
            ls.listen(1)
        ls.settimeout(0.5)
        want = ipaddress.ip_address(target[0].split("%")[0])
        while not (stop_event is not None and stop_event.is_set()) and not (deadline is not None and time.time() > deadline):
            try:
                conn, addr = ls.accept()
            except socket.timeout:
                continue  # silent-ok: an accept timeout is the poll tick; the loop re-checks stop and deadline
            if ipaddress.ip_address(addr[0].split("%")[0]) == want:
                return conn
            conn.close()
        return None
    finally:
        if own:
            ls.close()


def run_speaker(collector, peer, port, local_as, remote_as, rid_bytes, passive, hold, out,
                stop_event=None, deadline=None, listen_sock=None, connect_timeout=5.0):
    collector.start_session(peer, local_as, remote_as)
    try:
        if passive:
            conn = wait_for_router(peer, port, stop_event, deadline, listen_sock)
            if conn is None:
                collector.session_closed(peer, "the router did not connect")
                return
        else:
            conn = socket.create_connection((peer, port), timeout=connect_timeout)
    except OSError as exc:
        raise BGPError("cannot reach %s:%d: %s" % (peer, port, exc.strerror or exc))

    as4 = True
    opened = established = False
    interval = max(1, hold // 3) if hold else 0
    last_ka = heard = time.time()
    silence = 240       # until the OPEN arrives; then the smaller of both hold times (RFC 4271)
    buf = b""
    why, say = "", (6, 0)       # the reason for the end, and the notification to send: 6 is Cease
    try:
        conn.sendall(build_open(local_as, hold, rid_bytes))
        conn.sendall(build_keepalive())
        while not why:
            now = time.time()
            if (stop_event is not None and stop_event.is_set()) or (deadline is not None and now > deadline):
                why = "stopped here"
                break
            if silence and now - heard > silence:
                why, say = "nothing heard for %d s (hold time)" % silence, (4, 0)
                break
            if interval and now - last_ka >= interval:
                conn.sendall(build_keepalive())
                last_ka = now
            if not select.select([conn], [], [], 0.5)[0]:
                continue
            chunk = conn.recv(65536)
            if not chunk:
                why, say = "the router ended the connection", None
                break
            heard = time.time()
            buf += chunk
            while len(buf) >= 19 and not why:
                length = int.from_bytes(buf[16:18], "big")
                if length < 19 or length > MAX_BGP:
                    collector.note_malformed("BGP message length %d is out of range" % length)
                    why, say = "a message of %d bytes" % length, (1, 2)
                    break
                if len(buf) < length:
                    break
                mtype, body = buf[18], buf[19:length]
                buf = buf[length:]
                try:
                    if mtype == 1:
                        info = parse_open(body)
                        as4 = info["as4"]
                        collector.session_open(peer, info)
                        opened = True
                        if info["remote_as"] != remote_as:
                            why, say = "the router is in AS %d, not in AS %d" % (info["remote_as"], remote_as), (2, 2)
                        elif info["hold"] in (1, 2):
                            why, say = "a hold time of %d s is not allowed" % info["hold"], (2, 6)
                        silence = min(hold, info["hold"])
                        interval = max(1, silence // 3) if silence else 0
                    elif mtype == 4:
                        if opened and not established:
                            established = True
                            collector.session_established(peer)
                    elif mtype == 2:
                        collector.apply_update("session %s" % peer, collector.sessions[peer],
                                               decode_update(body, as4))
                    elif mtype == 3:
                        collector.session_notification(peer, *(tuple(body[:2]) + (0, 0))[:2])
                        say = None
                        return
                    # ROUTE-REFRESH (5): nothing is stored, this tool never sends routes
                except BGPError as exc:
                    collector.note_malformed(str(exc))
    except (OSError, ValueError) as exc:
        why, say = "the connection broke: %s" % exc, None
    except KeyboardInterrupt:
        why = "stopped here"
        raise
    finally:
        if say is not None:
            with contextlib.suppress(OSError):  # silent-ok: a last word to a router that may be gone already
                conn.sendall(build_notification(*say))
        conn.close()
        if why:
            collector.session_closed(peer, why, by_user=why == "stopped here")


# ------------------------------------------------------------------ writing

def write_new(path, text):
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    except FileExistsError:
        raise BGPError("%s already exists; choose a new file name" % path)
    except OSError as exc:
        raise BGPError("cannot write %s: %s" % (path, exc.strerror or exc))


def open_events(path):
    try:
        return open(path, "x", encoding="utf-8", newline="\n")
    except FileExistsError:
        raise BGPError("%s already exists; choose a new file name" % path)
    except OSError as exc:
        raise BGPError("cannot create %s: %s" % (path, exc.strerror or exc))


def report(collector, args):
    if args.json:
        print(json.dumps(collector.summary_json(), sort_keys=True), file=collector.out)
    else:
        for line in collector.summary_lines():
            print(line, file=collector.out)
    if args.routes:
        for line in collector.route_lines():
            print(line, file=collector.out)
    if args.topology:
        write_new(args.topology, json.dumps(collector.topo.to_json(), indent=1, sort_keys=True) + "\n")
        print("topology written to %s" % args.topology, file=collector.out)


# ---------------------------------------------------------------------- CLI

def split_hostport(text, default_port):
    host, sep, port = text.rpartition(":")
    if not sep:
        return text, default_port
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not port.isdigit() or not 0 <= int(port) <= 65535:
        raise ValueError("port in %r must be a number from 0 to 65535" % text)
    return host, int(port)


def router_id_bytes(text):
    try:
        return socket.inet_aton(text)
    except (OSError, ValueError):
        raise ValueError("--router-id %r is not an IPv4 address" % text)


def build_parser():
    p = argparse.ArgumentParser(prog="netbgp.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bmp-listen", metavar="HOST:PORT", help="act as a BMP station")
    p.add_argument("--peer", metavar="ADDRESS", help="open one BGP session to this router")
    p.add_argument("--local-as", type=int, help="our AS number (with --peer)")
    p.add_argument("--remote-as", type=int, help="the router's AS number (with --peer)")
    p.add_argument("--router-id", metavar="X", help="the BGP identifier we announce (with --peer)")
    p.add_argument("--port", type=int, default=179, help="TCP port for --peer (default 179)")
    p.add_argument("--passive", action="store_true", help="wait for the router to connect (with --peer)")
    p.add_argument("--hold", type=int, default=90, help="hold time we propose (default 90)")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--routes", action="store_true", help="dump the route tables on exit")
    p.add_argument("--events", metavar="FILE", help="append the event history as JSON lines to a new file")
    p.add_argument("--topology", metavar="FILE", help="write the link-state network as a nettopo snapshot")
    p.add_argument("--max-routes", type=int, default=DEFAULT_MAX_ROUTES,
                   help="cap the total stored routes (default %d)" % DEFAULT_MAX_ROUTES)
    p.add_argument("--duration", type=float, help="stop after this many seconds")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if bool(args.bmp_listen) == bool(args.peer):
        parser.error("give exactly one of --bmp-listen or --peer")
    if args.peer and (args.local_as is None or args.remote_as is None):
        parser.error("--peer needs --local-as and --remote-as")
    for name, value in (("--local-as", args.local_as), ("--remote-as", args.remote_as)):
        if value is not None and not 0 < value <= 0xFFFFFFFF:
            parser.error("%s must be from 1 to 4294967295" % name)
    if not 0 <= args.hold <= 65535 or args.hold == 1 or args.hold == 2:
        parser.error("--hold must be 0 or from 3 to 65535")
    if args.max_routes < 1:
        parser.error("--max-routes must be at least 1")
    if args.duration is not None and args.duration <= 0:
        parser.error("--duration must be positive")

    rid_bytes = b"\x00\x00\x00\x01"
    if args.peer:
        try:
            if args.router_id:
                rid_bytes = router_id_bytes(args.router_id)
            host = args.peer
            port = args.port
        except ValueError as exc:
            parser.error(str(exc))

    events_fh = None
    try:
        if args.events:
            events_fh = open_events(args.events)
        collector = Collector(sys.stdout, args.json, events_fh, args.max_routes)
        deadline = time.time() + args.duration if args.duration else None
        if args.bmp_listen:
            try:
                host, port = split_hostport(args.bmp_listen, 11019)
            except ValueError as exc:
                parser.error(str(exc))
            lsock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind((host, port))
            lsock.listen(16)
            print("listening for BMP on %s:%d (Ctrl+C to stop)" % (host, port), file=sys.stdout, flush=True)
            try:
                serve_bmp(collector, lsock, sys.stdout, deadline=deadline)
            except KeyboardInterrupt:
                pass  # silent-ok: Ctrl+C ends the station; the summary below still prints
            finally:
                lsock.close()
        else:
            try:
                run_speaker(collector, host, port, args.local_as, args.remote_as, rid_bytes,
                            args.passive, args.hold, sys.stdout, deadline=deadline)
            except KeyboardInterrupt:
                pass  # silent-ok: Ctrl+C ends the session; the summary below still prints
        report(collector, args)
    except BGPError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("error: %s" % (exc.strerror or exc), file=sys.stderr)
        return 1
    finally:
        if events_fh is not None:
            events_fh.close()
    return 0


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    # --- byte builders for the test (built by hand, not by the tool) ---
    def bgp(mtype, body):
        return BGP_MARKER + struct.pack("!HB", 19 + len(body), mtype) + body

    def attr(flags, atype, val):
        if flags & 0x10:
            return bytes([flags, atype]) + struct.pack("!H", len(val)) + val
        return bytes([flags, atype, len(val)]) + val

    def update(withdrawn=b"", attrs=b"", nlri=b""):
        return bgp(2, struct.pack("!H", len(withdrawn)) + withdrawn + struct.pack("!H", len(attrs)) + attrs + nlri)

    def pfx(bits, raw):
        return bytes([bits]) + raw

    def aton(a):
        return socket.inet_aton(a)

    def a6ton(a):
        return socket.inet_pton(socket.AF_INET6, a)

    def tlv16(t, v):
        return struct.pack("!HH", t, len(v)) + v

    def as_path4(ases, segtype=2):
        return attr(0x40, 2, bytes([segtype, len(ases)]) + b"".join(struct.pack("!I", a) for a in ases))

    def as_path2(ases, segtype=2):
        return attr(0x40, 2, bytes([segtype, len(ases)]) + b"".join(struct.pack("!H", a) for a in ases))

    # --- an IPv4 update exercising most path attributes ---
    ipv4_attrs = (attr(0x40, 1, bytes([0]))
                  + as_path4([64496, 64497])
                  + attr(0x40, 3, aton("192.0.2.9"))
                  + attr(0x80, 4, struct.pack("!I", 100))
                  + attr(0x40, 5, struct.pack("!I", 200))
                  + attr(0xC0, 8, struct.pack("!HH", 64496, 1) + struct.pack("!HH", 65535, 65281))
                  + attr(0xC0, 32, struct.pack("!III", 64496, 1, 2))
                  + attr(0xC0, 16, bytes([0x00, 0x02]) + struct.pack("!I", 64496)[1:] + b"\x00\x01\x01"))
    r4 = decode_update(update(attrs=ipv4_attrs, nlri=pfx(24, aton("192.0.2.0")[:3]))[19:], True)
    a4 = r4["attrs"]
    check("ipv4 origin", a4.get("origin") == "IGP", repr(a4.get("origin")))
    check("ipv4 as_path 4-byte", a4.get("as_path") == "64496 64497", repr(a4.get("as_path")))
    check("ipv4 next_hop", a4.get("next_hop") == "192.0.2.9", repr(a4.get("next_hop")))
    check("ipv4 med", a4.get("med") == 100, repr(a4.get("med")))
    check("ipv4 local_pref", a4.get("local_pref") == 200, repr(a4.get("local_pref")))
    check("ipv4 communities", a4.get("communities") == ["64496:1", "65535:65281"], repr(a4.get("communities")))
    check("ipv4 large communities", a4.get("large_communities") == ["64496:1:2"], repr(a4.get("large_communities")))
    check("ipv4 ext communities", len(a4.get("ext_communities", [])) == 1
          and a4["ext_communities"][0].startswith("0x0002:0x"), repr(a4.get("ext_communities")))
    check("ipv4 nlri announced", [r.text for r in r4["announces"]] == ["192.0.2.0/24"],
          repr([r.text for r in r4["announces"]]))

    # 2-byte AS_PATH decoded when the as4 flag is off
    r2 = decode_update(update(attrs=attr(0x40, 1, bytes([2])) + as_path2([64499]),
                              nlri=pfx(24, aton("198.51.100.0")[:3]))[19:], False)
    check("as_path 2-byte", r2["attrs"].get("as_path") == "64499"
          and r2["attrs"].get("origin") == "INCOMPLETE", repr(r2["attrs"]))
    check("as_path set braces", decode_update(update(attrs=as_path4([64500, 64501], segtype=1))[19:], True)
          ["attrs"]["as_path"] == "{64500 64501}")

    # --- IPv6 unicast via MP_REACH, withdraw via MP_UNREACH ---
    mp_v6 = attr(0x80, 14, struct.pack("!HBB", AFI_IPV6, SAFI_UNICAST, 16) + a6ton("2001:db8::9")
                 + b"\x00" + pfx(32, a6ton("2001:db8::")[:4]))
    r6 = decode_update(update(attrs=mp_v6)[19:], True)
    check("ipv6 mp_reach", [r.text for r in r6["announces"]] == ["2001:db8::/32"]
          and r6["announces"][0].fields.get("next_hop") == "2001:db8::9", repr([r.text for r in r6["announces"]]))
    mp_v6_un = attr(0x80, 15, struct.pack("!HB", AFI_IPV6, SAFI_UNICAST) + pfx(32, a6ton("2001:db8::")[:4]))
    ru = decode_update(update(attrs=mp_v6_un)[19:], True)
    check("ipv6 mp_unreach", [r.text for r in ru["withdraws"]] == ["2001:db8::/32"], repr(ru["withdraws"]))

    # --- EVPN type 2 and type 5 in one MP_REACH ---
    rd = b"\x00\x00" + struct.pack("!H", 64496) + struct.pack("!I", 1)
    esi = b"\x00" * 10
    evpn2 = bytes([2]) + bytes([0]) + b""  # placeholder, filled below
    e2_val = rd + esi + struct.pack("!I", 0) + bytes([48]) + bytes.fromhex("001122334455") + bytes([32]) + aton("192.0.2.5") + b"\x00\x01\x00"
    evpn2 = bytes([2, len(e2_val)]) + e2_val
    e5_val = rd + esi + struct.pack("!I", 0) + bytes([24]) + aton("203.0.113.0") + aton("192.0.2.254") + b"\x00\x02\x00"
    evpn5 = bytes([5, len(e5_val)]) + e5_val
    mp_evpn = attr(0x80, 14, struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 4) + aton("192.0.2.9") + b"\x00" + evpn2 + evpn5) \
        + attr(0xC0, 16, bytes.fromhex("030c000000000008"))
    rev = decode_update(update(attrs=mp_evpn)[19:], True)
    texts = [r.text for r in rev["announces"]]
    check("evpn type 2", any("MAC/IP" in t and "00:11:22:33:44:55" in t and "192.0.2.5" in t for t in texts), repr(texts))
    check("evpn type 5", any("IP-Prefix" in t and "203.0.113.0/24" in t and "192.0.2.254" in t for t in texts), repr(texts))
    e5fields = [r.fields for r in rev["announces"] if r.fields.get("type") == 5][0]
    check("evpn type 5 fields", e5fields["prefix"] == "203.0.113.0/24" and e5fields["vni"] == 512 and "label" not in e5fields, repr(e5fields))
    # type 1, 3 and 4 decode without error
    e1 = bytes([1]) + bytes([25]) + rd + esi + struct.pack("!I", 0) + b"\x00\x00\x00"
    e3 = bytes([3]) + bytes([8 + 4 + 1 + 4]) + rd + struct.pack("!I", 0) + bytes([32]) + aton("192.0.2.5")
    e4 = bytes([4]) + bytes([8 + 10 + 1 + 4]) + rd + esi + bytes([32]) + aton("192.0.2.5")
    mp_evpn134 = attr(0x80, 14, struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 0) + b"\x00" + e1 + e3 + e4)
    r134 = decode_update(update(attrs=mp_evpn134)[19:], True)
    check("evpn types 1 3 4", [r.fields.get("type") for r in r134["announces"]] == [1, 3, 4], repr(r134["announces"]))

    # --- BGP link-state node, link and prefix NLRI with the LS attribute ---
    def ls_node_nlri(rid_ip, proto=3):
        local = tlv16(256, tlv16(515, aton(rid_ip)))
        value = bytes([proto]) + b"\x00" * 8 + local
        return struct.pack("!HH", 1, len(value)) + value

    def ls_link_nlri(a_ip, b_ip, local_if, remote_if, proto=3):
        value = bytes([proto]) + b"\x00" * 8 + tlv16(256, tlv16(515, aton(a_ip))) \
            + tlv16(257, tlv16(515, aton(b_ip))) + tlv16(259, aton(local_if)) + tlv16(260, aton(remote_if))
        return struct.pack("!HH", 2, len(value)) + value

    def ls_prefix_nlri(a_ip, prefix_ip, bits, proto=3):
        nb = (bits + 7) // 8
        reach = bytes([bits]) + aton(prefix_ip)[:nb]
        value = bytes([proto]) + b"\x00" * 8 + tlv16(256, tlv16(515, aton(a_ip))) + tlv16(265, reach)
        return struct.pack("!HH", 3, len(value)) + value

    def mp_ls(nlri):
        return attr(0x80, 14, struct.pack("!HBB", AFI_LS, SAFI_LS, 4) + aton("192.0.2.9") + b"\x00" + nlri)

    ls_attr_nameA = attr(0x80, 29, tlv16(1026, b"rA"))
    ls_attr_nameB = attr(0x80, 29, tlv16(1026, b"rB"))
    ls_attr_metric = attr(0x80, 29, tlv16(1095, b"\x00\x00\x0a") + tlv16(1092, struct.pack("!I", 55)))
    ls_attr_pmetric = attr(0x80, 29, tlv16(1155, struct.pack("!I", 20)))

    rnodeA = decode_update(update(attrs=mp_ls(ls_node_nlri("192.0.2.1")) + ls_attr_nameA)[19:], True)
    check("ls node decode", rnodeA["announces"][0].fields["node"] == "192.0.2.1"
          and rnodeA["attrs"]["ls_attr"].get("node_name") == "rA", repr(rnodeA["announces"][0].fields))
    rlink = decode_update(update(attrs=mp_ls(ls_link_nlri("192.0.2.1", "192.0.2.2", "203.0.113.1", "203.0.113.2"))
                                 + ls_attr_metric)[19:], True)
    lf = rlink["announces"][0].fields
    check("ls link decode", lf["local"] == "192.0.2.1" and lf["remote"] == "192.0.2.2"
          and lf["local_if"] == "203.0.113.1" and rlink["attrs"]["ls_attr"]["igp_metric"] == 10
          and rlink["attrs"]["ls_attr"]["te_metric"] == 55, repr((lf, rlink["attrs"]["ls_attr"])))
    rpfx = decode_update(update(attrs=mp_ls(ls_prefix_nlri("192.0.2.1", "198.51.100.0", 24)) + ls_attr_pmetric)[19:], True)
    pf = rpfx["announces"][0].fields
    check("ls prefix decode", pf["prefix"] == "198.51.100.0/24" and pf["local"] == "192.0.2.1"
          and rpfx["attrs"]["ls_attr"]["prefix_metric"] == 20, repr((pf, rpfx["attrs"]["ls_attr"])))

    # an unknown address family is accounted, not dropped silently
    runk = decode_update(update(attrs=attr(0x80, 14, struct.pack("!HBB", 99, 99, 0) + b"\x00"))[19:], True)
    check("unsupported family accounted", runk["announces"]
          and "unsupported family" in runk["announces"][0].text, repr([r.text for r in runk["announces"]]))

    # --- a fake BMP router drives the station over 127.0.0.1 ---
    def peer_hdr(flags=0, addr="192.0.2.1", asn=64497):
        return bytes([0, flags]) + b"\x00" * 8 + (b"\x00" * 12 + aton(addr)) + struct.pack("!I", asn) \
            + aton("192.0.2.1") + struct.pack("!II", 0, 0)

    def bmp(mtype, body):
        return struct.pack("!BIB", BMP_VERSION, 6 + len(body), mtype) + body

    def bmp_open(asn, with_as4=True):
        caps = (bytes([65, 4]) + struct.pack("!I", asn)) if with_as4 else b""
        opt = (bytes([2, len(caps)]) + caps) if caps else b""
        body = struct.pack("!BHH", 4, asn if asn <= 65535 else 23456, 90) + aton("192.0.2.1") + bytes([len(opt)]) + opt
        return bgp(1, body)

    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    bmp_port = lsock.getsockname()[1]
    out = io.StringIO()

    import tempfile
    tmp = tempfile.mkdtemp(prefix="netbgp_")
    events_path = os.path.join(tmp, "events.jsonl")
    topo_path = os.path.join(tmp, "topo.json")
    collector = Collector(out, False, open(events_path, "x", encoding="utf-8", newline="\n"), 1000)

    stop = threading.Event()
    server = threading.Thread(target=serve_bmp,
                              args=(collector, lsock, out, stop, time.time() + 10, True), daemon=True)
    server.start()

    client = socket.create_connection(("127.0.0.1", bmp_port), timeout=5)
    stream = b""
    stream += bmp(4, tlv16(1, b"an example router") + tlv16(2, b"edge1"))
    stream += bmp(3, peer_hdr() + (b"\x00" * 12 + aton("192.0.2.2")) + struct.pack("!HH", 179, 50000)
                  + bmp_open(64496) + bmp_open(64497))
    stream += bmp(0, peer_hdr() + update(attrs=ipv4_attrs, nlri=pfx(24, aton("192.0.2.0")[:3])))
    stream += bmp(0, peer_hdr() + update(attrs=mp_v6))
    stream += bmp(0, peer_hdr() + update(attrs=mp_evpn))
    stream += bmp(0, peer_hdr() + update(attrs=mp_ls(ls_node_nlri("192.0.2.1")) + ls_attr_nameA))
    stream += bmp(0, peer_hdr() + update(attrs=mp_ls(ls_node_nlri("192.0.2.2")) + ls_attr_nameB))
    stream += bmp(0, peer_hdr() + update(attrs=mp_ls(ls_link_nlri("192.0.2.1", "192.0.2.2", "203.0.113.1", "203.0.113.2"))
                                         + ls_attr_metric))
    stream += bmp(0, peer_hdr() + update(attrs=mp_ls(ls_prefix_nlri("192.0.2.1", "198.51.100.0", 24)) + ls_attr_pmetric))
    stream += bmp(1, peer_hdr() + struct.pack("!I", 1) + struct.pack("!HH", 0, 4) + struct.pack("!I", 3))
    stream += bmp(6, peer_hdr() + tlv16(0, b"mirror"))
    stream += bmp(0, peer_hdr() + update(withdrawn=pfx(24, aton("192.0.2.0")[:3])))
    client.sendall(stream)
    time.sleep(0.6)
    client.close()
    stop.set()
    server.join(timeout=5)
    collector.events_fh.close()
    report(collector, argparse.Namespace(json=False, routes=True, topology=topo_path))
    text = out.getvalue()

    check("bmp router connected", any(e["event"] == "router connected" for e in collector.events))
    check("bmp initiation sysName", collector.routers["127.0.0.1:%d" % client.getsockname()[1] if False else
          list(collector.routers)[0]]["name"] == "edge1", repr(list(collector.routers.values())[0]["name"]))
    check("bmp peer up", any(e["event"] == "peer up" and e.get("remote_as") == 64497 for e in collector.events),
          repr([e for e in collector.events if e["event"] == "peer up"]))
    check("bmp announced ipv4", any(e["event"] == "route announced" and e.get("route") == "192.0.2.0/24"
                                    for e in collector.events))
    check("bmp announced evpn type2", any(e["event"] == "route announced" and "MAC/IP" in e.get("route", "")
                                          for e in collector.events))
    check("bmp withdrew ipv4", any(e["event"] == "route withdrawn" and e.get("route") == "192.0.2.0/24"
                                   and e.get("present") for e in collector.events))
    check("bmp statistics", any(e["event"] == "statistics" for e in collector.events))
    check("bmp mirroring", any(e["event"] == "route mirroring" for e in collector.events))
    termc = Collector(io.StringIO(), False, None, 10)
    handle_bmp_body(termc, "r", 5, tlv16(1, b"\x00\x01"))
    check("bmp termination", any(e["event"] == "router termination" and "reason 1" in e.get("reason", "")
                                 for e in termc.events), repr(termc.events))
    check("bmp route counts", collector.family_counts[FAM_V4] == 0 and collector.family_counts[FAM_V6] == 1
          and collector.family_counts[FAM_EVPN] == 2 and collector.family_counts[FAM_LS] == 4,
          repr(collector.family_counts))
    check("bmp routes dump present", "route tables:" in text and "192.0.2.5" in text, "")

    # the snapshot: two nodes, one edge with the IGP metric, a prefix on a node
    snap = json.loads(open(topo_path, encoding="utf-8").read())
    check("snapshot format", snap["format"] == "nettopo-snapshot" and snap["version"] == 1, repr(snap.get("format")))
    check("snapshot nodes", set(snap["nodes"]) == {"192.0.2.1", "192.0.2.2"}
          and snap["nodes"]["192.0.2.1"]["name"] == "rA" and snap["nodes"]["192.0.2.2"]["name"] == "rB",
          repr(snap["nodes"]))
    check("snapshot edge and metric", snap["edges"] == [["192.0.2.1", "192.0.2.2", 10, "203.0.113.1"]],
          repr(snap["edges"]))
    check("snapshot prefix", snap["nodes"]["192.0.2.1"]["prefixes"] == {"198.51.100.0/24": 20},
          repr(snap["nodes"]["192.0.2.1"]["prefixes"]))
    # the events file holds one JSON line per event
    ev_lines = [json.loads(l) for l in open(events_path, encoding="utf-8").read().splitlines()]
    check("events file", len(ev_lines) == len(collector.events) and all("event" in e for e in ev_lines),
          "%d vs %d" % (len(ev_lines), len(collector.events)))

    # --- a fake BGP peer; the tool speaks, we parse its OPEN and KEEPALIVE ---
    # a peer that goes down takes its routes and its part of the network along
    collector.events_fh = None
    first = list(collector.routers)[0]
    handle_bmp_body(collector, first, 2, peer_hdr() + bytes([3]) + bgp(3, bytes([6, 2])))
    check("bmp peer down", any(e["event"] == "peer down" and "Administrative Shutdown" in e.get("reason", "")
                               for e in collector.events), repr([e for e in collector.events if e["event"] == "peer down"]))
    check("bmp peer down removes its routes", collector.total_routes == 0 and not collector.topo.nodes
          and collector.events[-1]["routes_removed"] == 7, repr(collector.events[-1]))

    # --- route tables of one peer are kept apart; a router that comes back starts anew ---
    sep = Collector(io.StringIO(), False, None, 1000)

    def feed(mtype, flags, data, router="192.0.2.7:1000", **kw):
        handle_bmp_body(sep, router, mtype, peer_hdr(flags, **kw) + data)

    def tables(router="192.0.2.7:1000"):
        return {p: sorted(h["routes"]) for p, h in sep.routers[router]["peers"].items() if h["routes"]}

    one = update(attrs=ipv4_attrs, nlri=pfx(8, b"\x0a"))
    for fl in (0, 0x40, 0x10):
        feed(0, fl, one)
    feed(0, 0x40, update(withdrawn=pfx(8, b"\x0a")))
    check("before and after the policy are two tables", tables() == {"192.0.2.1": ["10.0.0.0/8"], "192.0.2.1 sent": ["10.0.0.0/8"]}
          and sep.summary_json()["peers"] == 1, repr(tables()))
    sep.router_disconnected("192.0.2.7:1000")
    check("routes stay when the router's connection ends", sep.total_routes == 2)
    sep.router_connected("192.0.2.7:1001")
    check("and go when it comes back", sep.total_routes == 0 and list(sep.routers) == ["192.0.2.7:1001"])

    # --- ADD-PATH: both OPENs of the peer decide whether a path number is there ---
    def open_with(asn, can):
        caps = bytes([65, 4]) + struct.pack("!I", asn) + bytes([69, 4]) + struct.pack("!HBB", 1, 1, can)
        return bgp(1, struct.pack("!BHH", 4, asn, 90) + aton("192.0.2.1") + bytes([len(caps) + 2, 2, len(caps)]) + caps)

    for sent, received, want in ((1, 2, ["10.0.0.0/8 path 7", "10.0.0.0/8 path 8"]), (3, 3, ["10.0.0.0/8 path 7", "10.0.0.0/8 path 8"]), (2, 1, None)):
        feed(3, 0, b"\x00" * 16 + bytes(4) + open_with(64496, sent) + open_with(64497, received), "192.0.2.7:1001")
        body = update(attrs=ipv4_attrs, nlri=b"".join(struct.pack("!I", n) + pfx(8, b"\x0a") for n in (7, 8)))
        feed(0, 0, body if want else one, "192.0.2.7:1001")
        check("add-path %d/%d" % (sent, received), tables("192.0.2.7:1001") == {"192.0.2.1": want or ["10.0.0.0/8"]}, repr(tables("192.0.2.7:1001")))
    up = [e for e in sep.events if e["event"] == "peer up"][-1]
    check("peer up names both systems", (up["local_as"], up["remote_as"]) == (64496, 64497), repr(up))
    big = bytes([255, 255]) + struct.pack("!H", 9) + bytes([2]) + struct.pack("!H", 6) + bytes([65, 4]) + struct.pack("!I", 70000)
    check("an OPEN with the long form of the options", parse_open(struct.pack("!BHH", 4, 23456, 90) + aton("192.0.2.1") + big)["remote_as"] == 70000)

    # --- attributes from routers with 2-byte numbers, and the aggregator ---
    old = decode_update(update(attrs=as_path2([65001, 23456, 23456]) + attr(0xC0, 7, struct.pack("!H", 65001) + aton("192.0.2.8"))
                               + attr(0xC0, 17, bytes([2, 2]) + struct.pack("!II", 70000, 70001)))[19:], False)["attrs"]
    check("AS4_PATH completes the path", old["as_path"] == "65001 70000 70001" and old["as_path_segments"] == [[2, [65001, 70000, 70001]]]
          and old["aggregator"] == "65001 192.0.2.8", repr(old))
    confed = attr(0x40, 2, bytes([3, 1]) + struct.pack("!I", 65010) + bytes([2, 1]) + struct.pack("!I", 64499))
    check("a confederation in brackets", decode_update(update(attrs=confed)[19:], True)["attrs"]["as_path"] == "(65010) 64499")
    mp4 = attr(0x80, 14, struct.pack("!HBB", 1, 1, 16) + a6ton("2001:db8::9") + b"\x00" + pfx(8, b"\x0a"))
    check("an ipv4 route with an ipv6 next hop", decode_update(update(attrs=mp4)[19:], True)["announces"][0].fields["next_hop"] == "2001:db8::9")
    plain = decode_update(update(attrs=attr(0x80, 14, struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 4) + aton("192.0.2.9") + b"\x00" + evpn2))[19:], True)
    check("without vxlan the field is an mpls label", plain["announces"][0].fields.get("label") == 16
          and plain["announces"][0].fields["next_hop"] == "192.0.2.9", repr(plain["announces"][0].fields))

    # --- the learned network follows changes and withdrawals ---
    net = Collector(io.StringIO(), False, None, 1000)
    hold_ls = net.peer_of("r", "p")
    link = ls_link_nlri("192.0.2.1", "192.0.2.2", "203.0.113.1", "203.0.113.2")
    for metric in (10, 20):
        net.apply_update("p", hold_ls, decode_update(update(attrs=mp_ls(link) + attr(0x80, 29, tlv16(1095, bytes([metric]))))[19:], True))
    check("a new metric replaces the old one", net.topo.edges == [("192.0.2.1", "192.0.2.2", 20, "203.0.113.1")], repr(net.topo.edges))
    net.apply_update("p", hold_ls, decode_update(update(attrs=attr(0x80, 15, struct.pack("!HB", AFI_LS, SAFI_LS) + link))[19:], True))
    check("a withdrawn link is gone", net.topo.edges == [])
    lan = bytes([3]) + bytes(8) + tlv16(256, tlv16(515, aton("192.0.2.1"))) + tlv16(257, tlv16(515, aton("192.0.2.2") + aton("203.0.113.2")))
    for number in (1, 2):
        v = lan + tlv16(258, struct.pack("!II", number, 0))
        net.apply_update("p", hold_ls, decode_update(update(attrs=mp_ls(struct.pack("!HH", 2, len(v)) + v) + ls_attr_metric)[19:], True))
    check("links without addresses, and a shared network", sorted(net.topo.edges) == [
        ("192.0.2.1", "net:203.0.113.2", 10, "#1"), ("192.0.2.1", "net:203.0.113.2", 10, "#2")]
          and net.topo.nodes["net:203.0.113.2"]["kind"] == "net", repr((net.topo.edges, net.topo.nodes)))

    def parse_tool_open(body):
        rr = Reader(body)
        ver = rr.u8()
        rr.u16()
        rr.u16()
        rr.take(4)
        optlen = rr.u8()
        opt = rr.sub(optlen)
        caps = []
        while opt.remaining() > 0:
            pt = opt.u8()
            pl = opt.u8()
            pv = opt.sub(pl)
            if pt == 2:
                while pv.remaining() > 0:
                    code = pv.u8()
                    cl = pv.u8()
                    pv.take(cl)
                    caps.append(code)
        return ver, caps

    peer_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    peer_ls.bind(("127.0.0.1", 0))
    peer_ls.listen(1)
    peer_port = peer_ls.getsockname()[1]
    speaker_seen = {}

    def fake_peer():
        peer_ls.settimeout(5)
        conn, _addr = peer_ls.accept()
        conn.settimeout(5)
        data = b""

        def read_msg():
            nonlocal data
            while len(data) < 19:
                more = conn.recv(4096)
                if not more:
                    return None
                data += more
            length = int.from_bytes(data[16:18], "big")
            while len(data) < length:
                more = conn.recv(4096)
                if not more:
                    return None
                data += more
            msg = data[:length]
            data = data[length:]
            return msg
        m1 = read_msg()
        speaker_seen["open_type"] = m1[18]
        speaker_seen["open"] = parse_tool_open(m1[19:])
        m2 = read_msg()
        speaker_seen["keepalive_type"] = m2[18] if m2 else None
        conn.sendall(bmp_open(64500) if False else None) if False else None
        # send our OPEN (with 4-byte AS), a KEEPALIVE, an UPDATE, then a NOTIFICATION
        conn.sendall(bgp(1, struct.pack("!BHH", 4, 64500, 90) + aton("192.0.2.1")
                         + bytes([len(bytes([2, 6]) + bytes([65, 4]) + struct.pack("!I", 64500))])
                         + bytes([2, 6]) + bytes([65, 4]) + struct.pack("!I", 64500)))
        conn.sendall(build_keepalive())
        time.sleep(0.2)
        conn.sendall(update(attrs=ipv4_attrs, nlri=pfx(24, aton("203.0.113.0")[:3])))
        time.sleep(0.2)
        conn.sendall(bgp(3, bytes([6, 2])))
        time.sleep(0.2)
        conn.close()

    out2 = io.StringIO()
    collector2 = Collector(out2, False, None, 1000)
    peer_thread = threading.Thread(target=fake_peer, daemon=True)
    peer_thread.start()
    time.sleep(0.1)
    run_speaker(collector2, "127.0.0.1", peer_port, 64496, 64500, aton("192.0.2.100"),
                False, 90, out2, deadline=time.time() + 8)
    peer_thread.join(timeout=5)
    peer_ls.close()

    check("speaker sent OPEN", speaker_seen.get("open_type") == 1 and speaker_seen["open"][0] == 4
          and 65 in speaker_seen["open"][1] and 1 in speaker_seen["open"][1] and 2 in speaker_seen["open"][1],
          repr(speaker_seen.get("open")))
    check("speaker sent KEEPALIVE", speaker_seen.get("keepalive_type") == 4, repr(speaker_seen.get("keepalive_type")))
    check("speaker session open event", any(e["event"] == "session open" and e.get("remote_as") == 64500
                                            for e in collector2.events), repr(collector2.events))
    check("speaker established", any(e["event"] == "session established" for e in collector2.events))
    check("speaker got update", any(e["event"] == "route announced" and e.get("route") == "203.0.113.0/24"
                                    for e in collector2.events))
    check("speaker notification", any(e["event"] == "session notification"
                                      and "Administrative Shutdown" in e.get("meaning", "")
                                      for e in collector2.events), repr([e for e in collector2.events if e["event"] == "session notification"]))
    check("speaker summary", collector2.sessions["127.0.0.1"]["state"] == "closed"
          and collector2.family_counts[FAM_V4] == 1, repr(collector2.family_counts))

    # --- robustness: truncations and random noise are counted, never raised ---
    samples = [update(attrs=ipv4_attrs, nlri=pfx(24, aton("192.0.2.0")[:3]))[19:],
               update(attrs=mp_v6)[19:], update(attrs=mp_evpn)[19:], update(attrs=mp_evpn134)[19:],
               update(attrs=mp_ls(ls_link_nlri("192.0.2.1", "192.0.2.2", "203.0.113.1", "203.0.113.2"))
                      + ls_attr_metric)[19:],
               update(withdrawn=pfx(24, aton("192.0.2.0")[:3]))[19:]]
    trunc_ok = True
    for sample in samples:
        for cut in range(len(sample)):
            try:
                decode_update(sample[:cut], True)
            except BGPError:
                pass
            except Exception as exc:  # any other exception is a failure
                trunc_ok = False
                failures.append("truncation raised %r on %r" % (exc, sample[:cut]))
    check("every truncation of every sample is handled", trunc_ok)

    bmp_samples = [(4, tlv16(2, b"edge1")), (3, peer_hdr() + (b"\x00" * 16) + struct.pack("!HH", 0, 0)
                                            + bmp_open(64496) + bmp_open(64497)),
                   (0, peer_hdr() + update(attrs=ipv4_attrs)), (2, peer_hdr() + bytes([4])),
                   (1, peer_hdr() + struct.pack("!I", 1) + struct.pack("!HH", 0, 4) + b"\x00\x00\x00\x01"),
                   (5, tlv16(1, b"\x00\x02")), (6, peer_hdr())]
    sink = Collector(io.StringIO(), False, None, 1000)
    bmp_ok = True
    for mtype, body in bmp_samples:
        for cut in range(len(body) + 1):
            try:
                handle_bmp_body(sink, "r", mtype, body[:cut])
            except BGPError:
                pass
            except Exception as exc:
                bmp_ok = False
                failures.append("bmp truncation raised %r (type %d, cut %d)" % (exc, mtype, cut))
    check("every truncation of every BMP body is handled", bmp_ok)

    rng = random.Random(1234567)
    rand_ok = True
    handled = 0
    for _ in range(4000):
        n = rng.randrange(0, 80)
        blob = bytes(rng.randrange(256) for _ in range(n))
        for fn in (lambda b: decode_update(b, True), lambda b: decode_update(b, False)):
            try:
                fn(blob)
                handled += 1
            except BGPError:
                handled += 1
            except Exception as exc:
                rand_ok = False
                failures.append("random blob raised %r on %r" % (exc, blob))
        try:
            handle_bmp_body(sink, "r", rng.choice([0, 1, 2, 3, 4, 5, 6, 9]), blob)
        except BGPError:
            pass
        except Exception as exc:
            rand_ok = False
            failures.append("random bmp blob raised %r on %r" % (exc, blob))
    check("thousands of random byte strings are handled, each counted (%d)" % handled, rand_ok)

    # --- the route cap counts what did not fit ---
    capped = Collector(io.StringIO(), False, None, 2)
    holder = capped._new_holder("p")
    res = {"attrs": {}, "withdraws": [], "announces": [Route(FAM_V4, "a", "a"), Route(FAM_V4, "b", "b"),
                                                        Route(FAM_V4, "c", "c")]}
    capped.apply_update("p", holder, res)
    check("route cap drops the overflow", capped.total_routes == 2 and capped.dropped == 1,
          repr((capped.total_routes, capped.dropped)))

    # --- CLI usage and file guards ---
    def run_cli(*argv):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, o.getvalue(), e.getvalue()

    for label, argv in (("no mode", []), ("both modes", ["--bmp-listen", "127.0.0.1:0", "--peer", "192.0.2.1"]),
                        ("peer without as", ["--peer", "192.0.2.1"]),
                        ("bad hold", ["--peer", "192.0.2.1", "--local-as", "64496", "--remote-as", "64497", "--hold", "1"]),
                        ("bad router id", ["--peer", "192.0.2.1", "--local-as", "64496", "--remote-as", "64497", "--router-id", "nope"]),
                        ("bad max routes", ["--bmp-listen", "127.0.0.1:0", "--max-routes", "0"]),
                        ("bad bmp port", ["--bmp-listen", "127.0.0.1:0"]) if False else
                        ("bad duration", ["--bmp-listen", "127.0.0.1:12345", "--duration", "0"])):
        code, _o, _e = run_cli(*argv)
        check("usage: " + label, code == 2, repr(code))

    # a short real run of each mode through main(), with a tiny duration, writing files
    ev2 = os.path.join(tmp, "run_events.jsonl")
    topo2 = os.path.join(tmp, "run_topo.json")
    code, o, e = run_cli("--bmp-listen", "127.0.0.1:0", "--duration", "0.2", "--events", ev2,
                         "--topology", topo2, "--routes")
    check("bmp-listen run exits cleanly and writes files", code == 0 and os.path.exists(ev2)
          and os.path.exists(topo2) and "summary:" in o, "%r %r" % (code, e))
    code, o, e = run_cli("--bmp-listen", "127.0.0.1:0", "--duration", "0.2", "--events", ev2)
    check("an existing events file is not replaced", code == 1 and "already exists" in e, e)
    code, o, e = run_cli("--peer", "127.0.0.1", "--port", "1", "--local-as", "64496", "--remote-as", "64497",
                         "--duration", "0.2")
    check("a peer that cannot be reached is a runtime error", code == 1 and "cannot reach" in e, "%r %r" % (code, e))
    code, o, e = run_cli("--bmp-listen", "127.0.0.1:0", "--duration", "0.2", "--json")
    check("--json summary", code == 0 and json.loads(o.splitlines()[-1]).get("routers") == 0, o)

    # --- the router is in another AS, falls silent, or ends the connection ---
    def session_with(remote_as, router_hold, act, passive=False):
        seen, c = [], Collector(io.StringIO(), False, None, 100)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def router():
            conn = srv.accept()[0]
            conn.settimeout(6)
            conn.sendall(bgp(1, struct.pack("!BHH", 4, 64500, router_hold) + aton("192.0.2.1") + bytes([0])) + build_keepalive())
            data, start = b"", time.time()
            if act == "close":
                time.sleep(0.3)
                conn.close()
                return
            try:
                while True:
                    more = conn.recv(4096)
                    if not more:
                        break
                    data += more
                    while len(data) >= 19 and len(data) >= int.from_bytes(data[16:18], "big"):
                        n = int.from_bytes(data[16:18], "big")
                        seen.append((data[18], data[19:n] if data[18] == 3 else b"", time.time() - start))
                        data = data[n:]
            except OSError as exc:
                seen.append((0, str(exc), 0))
            conn.close()
        t = threading.Thread(target=router, daemon=True)
        t.start()
        run_speaker(c, "127.0.0.1", srv.getsockname()[1], 64496, remote_as, aton("192.0.2.100"), False, 90, None, deadline=time.time() + 6)
        t.join(timeout=7)
        srv.close()
        return seen, c

    seen, c = session_with(64511, 90, "wait")
    check("a router in the wrong AS is refused", [x[:2] for x in seen if x[0] == 3] == [(3, bytes([2, 2]))]
          and "not in AS 64511" in c.events[-1].get("reason", ""), repr((seen, c.events[-1])))
    seen, c = session_with(64500, 3, "wait")
    check("the smaller hold time counts", len([x for x in seen if x[0] == 4]) >= 3 and [x[:2] for x in seen if x[0] == 3] == [(3, bytes([4, 0]))]
          and "hold time" in c.events[-1].get("reason", ""), repr((seen, c.events[-1])))
    seen, c = session_with(64500, 90, "close")
    check("an ended connection is reported", c.events[-1]["event"] == "session closed" and c.summary_json()["established"] == 0, repr(c.events[-1]))

    # --- passive speaker: the tool listens, a fake peer connects ---
    pls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    pls.bind(("127.0.0.1", 0))
    pls.listen(1)
    pport = pls.getsockname()[1]
    out3 = io.StringIO()
    collector3 = Collector(out3, False, None, 1000)

    def passive_peer():
        time.sleep(0.2)
        conn = socket.create_connection(("127.0.0.1", pport), timeout=5)
        conn.settimeout(5)
        data = b""

        def read_msg():
            nonlocal data
            while len(data) < 19:
                more = conn.recv(4096)
                if not more:
                    return None
                data += more
            length = int.from_bytes(data[16:18], "big")
            while len(data) < length:
                more = conn.recv(4096)
                if not more:
                    return None
                data += more
            m = data[:length]
            data = data[length:]
            return m
        read_msg()
        read_msg()
        conn.sendall(bgp(1, struct.pack("!BHH", 4, 64500, 90) + aton("192.0.2.1") + bytes([0])))
        conn.sendall(build_keepalive())
        time.sleep(0.2)
        conn.sendall(bgp(3, bytes([6, 4])))
        time.sleep(0.2)
        conn.close()

    pt = threading.Thread(target=passive_peer, daemon=True)
    pt.start()
    run_speaker(collector3, "127.0.0.1", pport, 64496, 64500, aton("192.0.2.100"), True, 90, out3,
                deadline=time.time() + 8, listen_sock=pls)
    free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    free.bind(("127.0.0.1", 0))
    free_port = free.getsockname()[1]
    free.close()
    got = []
    w = threading.Thread(target=lambda: got.append(wait_for_router("127.0.0.1", free_port, None, time.time() + 5)), daemon=True)
    w.start()
    for _ in range(40):
        try:
            caller = socket.create_connection(("127.0.0.1", free_port), timeout=1)
            break
        except OSError:
            time.sleep(0.05)  # silent-ok: the listener is not up yet; the check below fails if it never is
    w.join(timeout=6)
    check("it opens its own listener and returns the connection", got and got[0] is not None, repr(got))
    for item in (caller, got[0]):
        item.close()
    pt.join(timeout=5)
    pls.close()
    check("passive speaker established", any(e["event"] == "session established" for e in collector3.events)
          and any(e["event"] == "session notification" for e in collector3.events), repr(collector3.events))

    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; a fake BMP router and a fake BGP peer ran on 127.0.0.1 in threads, "
          "no real router was involved)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
