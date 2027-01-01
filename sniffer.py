#!/usr/bin/env python3
"""Packet sniffer and network troubleshooter.

Live capture (through scapy + Npcap) or capture-file replay (pcap and pcapng),
with a decoder and an analysis engine written on the standard library only.

Decodes Ethernet (with VLAN tags), ARP, IPv4, IPv6 (with extension headers),
TCP (with options), UDP, ICMP, ICMPv6, DNS (with answers), DHCP, HTTP/1.x
start lines and TLS (ClientHello server name, plaintext alerts).

Troubleshooting:
  --diagnose   report problems seen in the traffic: connections that got no
               answer or were refused, resets, retransmissions, zero windows,
               slow handshakes, DNS failures and timeouts, ICMP errors, path
               MTU trouble, address conflicts in ARP, DHCP failures, TLS alerts
  --stats      protocol breakdown, top talkers, top conversations, timings
  --probe      active check of one target: name lookup, then timed TCP
               connects to each address, with a verdict
  --netcheck   the same, preceded by local address, default gateway and a
               gateway ping, so the first failing layer is named

Examples:
  python sniffer.py --list
  python sniffer.py -i "Wi-Fi" --diagnose --stats -q --duration 30
  python sniffer.py -i "Wi-Fi" --bpf "tcp port 443" -w out.pcap
  python sniffer.py -r trace.pcapng --diagnose
  python sniffer.py -r out.pcap --proto dns --json
  python sniffer.py --probe example.com:443
  python sniffer.py --netcheck
  python sniffer.py --selftest

Capture only on networks you own or are authorized to monitor.
"""
import argparse
import collections
import contextlib
import copy
import csv
import errno
import html
import io
import ipaddress
import json
import os
import random
import re
import shlex
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

LINK_ETHERNET = 1
LINKS_LOOPBACK = (0, 108)
LINKS_RAW_IP = (12, 14, 101, 228, 229)
LINK_COOKED, LINK_COOKED2 = 113, 276   # Linux "any" interface captures
MAX_RECORD = 0x4000000  # a record length above 64 MiB means a corrupt file
M32 = 0xFFFFFFFF

# Analysis thresholds.
# WAIT is derived: RFC 6298 sets the initial TCP retransmission timeout to 1 s,
# so a request with no reply after 1 s has already been given up on once.
# The other three are provisional defaults, not measured values; the report
# always prints the numbers behind them so the reader can judge.
WAIT = 1.0
RETX_WARN = 0.02       # share of data segments retransmitted
RTT_WARN = 0.200       # median TCP handshake time, seconds
DNS_SLOW = 0.500       # one DNS answer time, seconds
REORDER_WINDOW = 0.003 # a gap filled this soon is reordering, when no handshake shows the round trip
COPY_WINDOW = 0.100    # a byte-identical TCP frame this soon is a second capture
# Flood detection, all provisional defaults that the report prints next to the
# measured values: a one-second window at or above FLOOD_PPS packets is rated
# MEDIUM, at twice that HIGH, at five times CRITICAL (--flood-pps changes it).
FLOOD_PPS = 50000
SCAN_TARGETS = 100     # distinct ports on one host, or hosts on one port, from one source
SPIKE_FACTOR = 10      # a window this many times the running average rate
SPIKE_FLOOR = 1000     # and at least this many packets, counts as a spike
FRAGMENT_TTL = 30.0    # seconds an incomplete fragmented datagram is kept
# UDP services that answer a small request with a large reply, which makes
# them usable to reflect traffic at a victim: source port -> name
AMP_PORTS = {53: "DNS", 123: "NTP", 11211: "Memcached", 1900: "SSDP", 389: "LDAP",
             161: "SNMP", 19: "CharGEN", 111: "RPC portmap", 3702: "WS-Discovery"}
OSPF_TYPES = {1: "hello", 2: "DB description", 3: "LS request", 4: "LS update", 5: "LS ack"}
OSPF_LINKS = {1: "p2p", 2: "transit", 3: "stub", 4: "virtual"}

TCP_FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"),
             (0x08, "PSH"), (0x20, "URG"))
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
             16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
              4: "NOTIMP", 5: "REFUSED"}
DNS_PORTS = (53, 5353, 5355)
ICMP_TYPES = {0: "echo reply", 3: "destination unreachable", 5: "redirect",
              8: "echo request", 11: "time exceeded"}
ICMP_KINDS = {8: "echo", 0: "reply", 3: "unreach", 11: "ttl", 5: "redirect"}
ICMP_UNREACH = {0: "network unreachable", 1: "host unreachable",
                2: "protocol unreachable", 3: "port unreachable",
                4: "fragmentation needed", 9: "administratively prohibited",
                10: "administratively prohibited",
                13: "administratively prohibited"}
ICMP6_TYPES = {1: "destination unreachable", 2: "packet too big",
               3: "time exceeded", 128: "echo request", 129: "echo reply",
               133: "router solicitation", 134: "router advertisement",
               135: "neighbor solicitation", 136: "neighbor advertisement"}
ICMP6_KINDS = {128: "echo", 129: "reply", 1: "unreach", 2: "toobig", 3: "ttl"}
ICMP6_UNREACH = {0: "no route", 1: "administratively prohibited",
                 3: "address unreachable", 4: "port unreachable"}
DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK",
              6: "NAK", 7: "RELEASE", 8: "INFORM"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ",
                b"PATCH ", b"CONNECT ")
TLS_ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
              40: "handshake_failure", 42: "bad_certificate",
              43: "unsupported_certificate", 44: "certificate_revoked",
              45: "certificate_expired", 46: "certificate_unknown",
              47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
              50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
              71: "insufficient_security", 80: "internal_error",
              86: "inappropriate_fallback", 90: "user_canceled",
              109: "missing_extension", 112: "unrecognized_name",
              116: "certificate_required", 120: "no_application_protocol"}
PROTOS = ("eth", "vlan", "arp", "ipv4", "ipv6", "tcp", "udp", "icmp", "icmpv6",
          "dns", "dhcp", "http", "tls", "tunnel", "ospf")


class Short(Exception):
    """The captured bytes end before the named header does."""


class PcapError(Exception):
    pass


class OutputClosed(Exception):
    """Whoever was reading standard output has gone away."""


def emit(text, stream):
    try:
        print(text, file=stream, flush=True)
    except OSError as exc:
        if isinstance(exc, BrokenPipeError) or exc.errno in (errno.EPIPE, errno.EINVAL):
            raise OutputClosed()
        raise


def stdout_gone():
    """Point standard output at the null device so the interpreter's final
    flush does not fail a second time. Returns the exit code to use."""
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError):
        pass  # silent-ok: no stream is left to report to
    return 0


def need(buf, n, what):
    if len(buf) < n:
        raise Short(what)


def printable(raw):
    """ASCII text with every non-printable byte replaced by a dot, so bytes
    taken from the network can never send control sequences to the terminal."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw)


def mac(raw):
    return ":".join("%02x" % b for b in raw)


def ip4(raw):
    return "%d.%d.%d.%d" % tuple(raw)


def ip6(raw):
    return ipaddress.IPv6Address(bytes(raw)).compressed


def sdiff(a, b):
    """Signed distance a - b between two 32-bit TCP sequence numbers, correct
    across the wrap from 0xFFFFFFFF to 0."""
    return ((a - b + 0x80000000) & M32) - 0x80000000


def endpoint(addr, port):
    if port is None:
        return addr
    return ("[%s]:%d" if ":" in addr else "%s:%d") % (addr, port)


# ---------------------------------------------------------------- decoding

class Frame(bytes):
    """Captured bytes that also know how long the frame was on the wire: a
    capture with a small snap length keeps only the start of each frame."""
    wire = 0


def frame(data, wire):
    data = Frame(data)
    data.wire = max(wire or 0, len(data))
    return data


class Reassembler(object):
    """Puts IPv4 and IPv6 fragments back together so that ports and content of
    a fragmented datagram are visible. Bounded: at most 256 datagrams in
    progress, each dropped after FRAGMENT_TTL seconds. Fragments that overlap
    discard the whole datagram, as RFC 5722 requires for IPv6 and careful
    stacks do for IPv4; an exact repeat of a fragment is ignored."""

    def __init__(self):
        self.table = collections.OrderedDict()
        self.dropped = 0

    def add(self, key, offset, more, body, ts):
        """Returns (payload, fragment count) when the datagram is complete."""
        while self.table:
            oldest = next(iter(self.table))
            if abs(ts - self.table[oldest]["ts"]) > FRAGMENT_TTL:
                del self.table[oldest]
                self.dropped += 1
            else:
                break
        entry = self.table.get(key)
        if entry is None:
            if len(self.table) >= 256:
                self.table.popitem(last=False)
                self.dropped += 1
            entry = self.table[key] = {"ts": ts, "parts": {}, "total": None}
        end = offset + len(body)
        if entry["parts"].get(offset) == body:
            return None
        clash = end > 65535 or any(offset < o + len(b) and o < end for o, b in entry["parts"].items())
        if clash or (not more and entry["total"] not in (None, end)):
            del self.table[key]
            self.dropped += 1
            return None
        entry["parts"][offset] = body
        if not more:
            entry["total"] = end
        if entry["total"] is None:
            return None
        at = 0
        for start in sorted(entry["parts"]):
            if start != at:
                return None
            at += len(entry["parts"][start])
        if at != entry["total"]:
            return None
        del self.table[key]
        return b"".join(entry["parts"][o] for o in sorted(entry["parts"])), len(entry["parts"])


def decode(linktype, data, reasm=None, ts=0.0):
    """Decode one captured frame. Never raises: a frame that ends early or
    has an unknown link type still yields a record that says so. With a
    Reassembler, fragmented IPv4 datagrams are decoded once complete."""
    pkt = {"layers": [], "proto": "?", "src": "", "dst": "", "sport": None,
           "dport": None, "info": "", "payload": b"", "len": getattr(data, "wire", len(data)),
           "_reasm": reasm, "_ts": ts}
    if pkt["len"] > len(data):
        pkt["cut"] = True
    try:
        if linktype == LINK_ETHERNET:
            _ethernet(pkt, data)
        elif linktype in LINKS_RAW_IP:
            _ip_any(pkt, data)
        elif linktype in LINKS_LOOPBACK:
            need(data, 4, "loopback header")
            _ip_any(pkt, data[4:])
        elif linktype in (LINK_COOKED, LINK_COOKED2):
            pkt["layers"].append("sll")
            pkt["proto"] = "SLL"
            size, at = (16, 14) if linktype == LINK_COOKED else (20, 0)
            need(data, size, "cooked capture header")
            etype = struct.unpack("!H", data[at:at + 2])[0]
            pkt["info"] = "ethertype=0x%04x len=%d" % (etype, len(data))
            _by_ethertype(pkt, etype, data[size:])
        else:
            pkt["proto"] = "LINK"
            pkt["info"] = "unsupported link type %d, %d bytes" % (linktype, len(data))
    except Short as exc:
        pkt["cut"] = True
        pkt["info"] = (pkt["info"] + " [cut short in %s]" % exc).strip()
    del pkt["_reasm"], pkt["_ts"]
    return pkt


def _ip_any(pkt, data):
    need(data, 1, "IP header")
    version = data[0] >> 4
    if version == 4:
        _ipv4(pkt, data)
    elif version == 6:
        _ipv6(pkt, data)
    else:
        pkt["proto"] = "IP?"
        pkt["info"] = "unknown IP version %d" % version


def _ethernet(pkt, data):
    pkt["layers"].append("eth")
    pkt["proto"] = "ETH"
    need(data, 14, "Ethernet header")
    pkt["dst"], pkt["src"] = mac(data[0:6]), mac(data[6:12])
    etype = struct.unpack("!H", data[12:14])[0]
    off = 14
    tags = 0
    while etype in (0x8100, 0x88A8):
        tags += 1
        if tags > 4:
            pkt["info"] = "more than 4 VLAN tags, not decoded further"
            return
        pkt["layers"].append("vlan")
        need(data, off + 4, "VLAN tag")
        etype = struct.unpack("!H", data[off + 2:off + 4])[0]
        off += 4
    pkt["info"] = "ethertype=0x%04x len=%d" % (etype, len(data))
    _by_ethertype(pkt, etype, data[off:])


def _by_ethertype(pkt, etype, body):
    if etype == 0x0800:
        _ipv4(pkt, body)
    elif etype == 0x86DD:
        _ipv6(pkt, body)
    elif etype == 0x0806:
        _arp(pkt, body)


def _arp(pkt, data):
    pkt["layers"].append("arp")
    pkt["proto"] = "ARP"
    pkt["info"] = ""
    need(data, 28, "ARP")
    op = struct.unpack("!H", data[6:8])[0]
    sha, spa, tpa = mac(data[8:14]), ip4(data[14:18]), ip4(data[24:28])
    pkt["src"], pkt["dst"] = spa, tpa
    pkt["arp"] = {"op": op, "sha": sha, "spa": spa, "tpa": tpa}
    if op == 1:
        pkt["info"] = "who-has %s tell %s" % (tpa, spa)
    elif op == 2:
        pkt["info"] = "%s is-at %s" % (spa, sha)
    else:
        pkt["info"] = "op=%d" % op


def _ipv4(pkt, data):
    pkt["layers"].append("ipv4")
    pkt["proto"] = "IPv4"
    pkt["info"] = ""
    need(data, 20, "IPv4 header")
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20:
        raise Short("IPv4 header (bad length field)")
    need(data, ihl, "IPv4 options")
    total, ident, frag, ttl, proto = struct.unpack("!HHHBB", data[2:10])
    pkt["src"], pkt["dst"] = ip4(data[12:16]), ip4(data[16:20])
    pkt["ttl"] = ttl
    # total == 0 happens with segmentation offload: trust the captured length
    body = data[ihl:total] if total >= ihl else data[ihl:]
    pkt["info"] = "proto=%d ttl=%d len=%d" % (proto, ttl, len(body))
    if frag & 0x3FFF:
        pkt["frag"] = True
        # a fragment captured only in part can never complete the datagram: show what the first one holds
        if pkt["_reasm"] is not None and total - ihl <= len(body):
            whole = pkt["_reasm"].add((pkt["src"], pkt["dst"], ident, proto), (frag & 0x1FFF) * 8,
                                      bool(frag & 0x2000), body, pkt["_ts"])
            if whole is None:
                pkt["info"] = "fragment offset=%d proto=%d len=%d (waiting for the rest)" % (
                    (frag & 0x1FFF) * 8, proto, len(body))
                return
            pkt["reassembled"] = whole[1]
            pkt["_wire"] = len(whole[0])
            _transport(pkt, proto, whole[0])
            pkt["info"] += " (reassembled from %d fragments)" % whole[1]
            return
    if frag & 0x1FFF:
        pkt["info"] = "fragment offset=%d proto=%d len=%d" % (
            (frag & 0x1FFF) * 8, proto, len(body))
        return
    # length of the transport segment on the wire, which a capture taken with
    # a small snap length does not hold in full
    pkt["_wire"] = total - ihl if total > ihl else None
    _transport(pkt, proto, body)


def _ipv6(pkt, data):
    pkt["layers"].append("ipv6")
    pkt["proto"] = "IPv6"
    pkt["info"] = ""
    need(data, 40, "IPv6 header")
    plen, nh, hop = struct.unpack("!HBB", data[4:8])
    pkt["src"], pkt["dst"] = ip6(data[8:24]), ip6(data[24:40])
    pkt["ttl"] = hop
    body = data[40:40 + plen] if plen else data[40:]
    wire = plen or None
    pkt["info"] = "next=%d hop=%d len=%d" % (nh, hop, len(body))
    for _ in range(8):
        if nh in (0, 43, 60):
            need(body, 8, "IPv6 extension header")
            size = (body[1] + 1) * 8
            need(body, size, "IPv6 extension header")
            nh, body = body[0], body[size:]
            wire = wire - size if wire else None
        elif nh == 44:
            need(body, 8, "IPv6 fragment header")
            field, head = struct.unpack("!H", body[2:4])[0], body[:8]
            nh, body = body[0], body[8:]
            wire = wire - 8 if wire else None
            pkt["frag"] = True
            if field & 0xFFF9 and pkt["_reasm"] is not None and wire is not None and wire <= len(body):
                whole = pkt["_reasm"].add((pkt["src"], pkt["dst"], head[4:8], "v6"), field & 0xFFF8,
                                          bool(field & 1), body, pkt["_ts"])
                if whole is None:
                    pkt["info"] = "fragment offset=%d next=%d len=%d (waiting for the rest)" % (field & 0xFFF8, nh, len(body))
                    return
                pkt["reassembled"], body, wire = whole[1], whole[0], len(whole[0])
                continue
            if field >> 3:
                pkt["info"] = "fragment offset=%d next=%d len=%d" % (
                    (field >> 3) * 8, nh, len(body))
                return
        else:
            break
    else:
        if nh in (0, 43, 44, 60):
            pkt["info"] = "more than 8 extension headers, not decoded further"
            return
    pkt["_wire"] = wire
    _transport(pkt, nh, body)
    if "reassembled" in pkt:
        pkt["info"] += " (reassembled from %d fragments)" % pkt["reassembled"]


def _transport(pkt, proto, body):
    if proto == 6:
        _tcp(pkt, body)
    elif proto == 17:
        _udp(pkt, body)
    elif proto == 1:
        _icmp(pkt, body, False)
    elif proto == 58:
        _icmp(pkt, body, True)
    elif proto in (4, 41, 47):
        _tunnel(pkt, proto, body)
    elif proto == 89:
        _ospf(pkt, body)


def _ospf(pkt, data):
    """OSPF version 2: hello parameters, and the Router LSAs carried in link
    state updates, which describe the topology."""
    pkt["layers"].append("ospf")
    pkt["proto"] = "OSPF"
    pkt["info"] = ""
    need(data, 24, "OSPF header")
    version, kind, length = struct.unpack("!BBH", data[:4])
    rec = {"type": OSPF_TYPES.get(kind, "type %d" % kind), "router": ip4(data[4:8]),
           "area": ip4(data[8:12]), "lsas": []}
    pkt["info"] = "%s router=%s area=%s" % (rec["type"], rec["router"], rec["area"])
    if version != 2:
        pkt["info"] = "version %d %s (only version 2 is decoded)" % (version, pkt["info"])
        return
    pkt["ospf"] = rec
    body = data[24:length] if 24 <= length <= len(data) else data[24:]
    if kind == 1:
        need(body, 20, "OSPF hello")
        hello, _options, _priority, dead = struct.unpack("!HBBI", body[4:12])
        bits = bin(struct.unpack("!I", body[:4])[0]).count("1")
        rec["hello"] = {"mask": bits, "hello": hello, "dead": dead, "dr": ip4(body[12:16]),
                        "neighbors": (min(len(body), 20 + 4 * 64) - 20) // 4}
        pkt["info"] += " mask=/%d hello=%d dead=%d dr=%s neighbors=%d" % (
            bits, hello, dead, rec["hello"]["dr"], rec["hello"]["neighbors"])
    elif kind == 4:
        need(body, 4, "OSPF link state update")
        count = min(struct.unpack("!I", body[:4])[0], 256)
        off, seen = 4, 0
        try:
            for _ in range(count):
                need(body, off + 20, "LSA header")
                age, _options, lstype = struct.unpack("!HBB", body[off:off + 4])
                seq, _cksum, size = struct.unpack("!IHH", body[off + 12:off + 20])
                if size < 20:
                    raise Short("LSA (bad length field)")
                need(body, off + size, "LSA body")
                seen += 1
                lsa = body[off + 20:off + size]
                if lstype == 1 and len(lsa) >= 4:
                    links, at = [], 4
                    for _link in range(min(struct.unpack("!H", lsa[2:4])[0], 1024)):
                        if at + 12 > len(lsa):
                            break
                        kind_no, tos, metric = struct.unpack("!BBH", lsa[at + 8:at + 12])
                        if kind_no in OSPF_LINKS:
                            links.append({"type": OSPF_LINKS[kind_no], "id": ip4(lsa[at:at + 4]),
                                          "data": ip4(lsa[at + 4:at + 8]), "metric": metric})
                        at += 12 + 4 * tos
                    rec["lsas"].append({"router": ip4(body[off + 8:off + 12]), "age": age & 0x7FFF,
                                        "seq": seq, "links": links})
                off += size
        except Short:
            pkt["cut"] = True  # silent-ok: the LSAs read so far are kept and the packet is marked as cut
        pkt["info"] += " lsas=%d (%d router)" % (seen, len(rec["lsas"]))


def _tunnel(pkt, proto, body):
    """IP-in-IP, IPv6-in-IP and plain GRE: decode the packet inside, so that
    filters and analysis see the real endpoints."""
    depth = pkt.get("_depth", 0) + 1
    if depth > 3:
        pkt["info"] = "more than 3 nested tunnels, not decoded further"
        return
    pkt["_depth"] = depth
    outer = (pkt["src"], pkt["dst"])
    kind = proto
    if proto == 47:
        pkt["proto"] = "GRE"
        pkt["info"] = ""
        need(body, 4, "GRE header")
        flags, etype = struct.unpack("!HH", body[:4])
        if flags & 0x4007:
            pkt["info"] = "GRE variant not decoded"
            return
        size = 4 + 4 * bool(flags & 0x8000) + 4 * bool(flags & 0x2000) + 4 * bool(flags & 0x1000)
        need(body, size, "GRE header")
        body = body[size:]
        kind = {0x0800: 4, 0x86DD: 41, 0x6558: "eth"}.get(etype)
        if kind is None:
            pkt["info"] = "GRE carrying ethertype 0x%04x" % etype
            return
    pkt["layers"].append("tunnel")
    pkt.setdefault("outer", []).extend(outer)
    pkt.setdefault("tunnel", "%s -> %s" % outer)
    if kind == 4:
        _ipv4(pkt, body)
    elif kind == 41:
        _ipv6(pkt, body)
    else:
        _ethernet(pkt, body)


def _tcp(pkt, data):
    pkt["layers"].append("tcp")
    pkt["proto"] = "TCP"
    pkt["info"] = ""
    need(data, 20, "TCP header")
    sport, dport, seq, ack, off_flags, win = struct.unpack("!HHIIHH", data[0:16])
    hlen = (off_flags >> 12) * 4
    if hlen < 20:
        raise Short("TCP header (bad length field)")
    pkt["sport"], pkt["dport"] = sport, dport
    need(data, hlen, "TCP options")
    mss = None
    off = 20
    while off < hlen:
        kind = data[off]
        if kind == 0:
            break
        if kind == 1:
            off += 1
            continue
        if off + 2 > hlen or data[off + 1] < 2:
            break
        if kind == 2 and data[off + 1] == 4 and off + 4 <= hlen:
            mss = struct.unpack("!H", data[off + 2:off + 4])[0]
        off += data[off + 1]
    payload = data[hlen:]
    pkt["payload"] = payload
    plen = len(payload)
    wire = pkt.get("_wire")
    if wire is not None and wire - hlen > plen:
        plen = wire - hlen  # the capture holds only part of this segment
        pkt["cut"] = True
    pkt["tcp"] = {"seq": seq, "ack": ack, "flags": off_flags & 0x3F,
                  "win": win, "plen": plen, "mss": mss}
    flags = ",".join(name for bit, name in TCP_FLAGS if off_flags & bit) or "none"
    info = "[%s] seq=%d ack=%d win=%d len=%d" % (flags, seq, ack, win, plen)
    if plen != len(payload):
        info += " (%d captured)" % len(payload)
    if mss is not None:
        info += " mss=%d" % mss
    app = None
    if payload:
        app = _http(pkt, payload) or _tls(pkt, payload) or _dns_tcp(pkt, payload)
    pkt["info"] = "%s %s" % (app, info) if app else info


def _http(pkt, payload):
    if payload.startswith(b"HTTP/1."):
        line = payload[:200].split(b"\r\n", 1)[0]
        parts = line.split(b" ", 2)
        status = None
        if len(parts) >= 2 and len(parts[1]) == 3 and parts[1].isdigit():
            status = int(parts[1])
        pkt["http"] = {"status": status}
        text = printable(line[:120])
    elif payload.startswith(HTTP_METHODS):
        head = payload[:2048]
        line = head.split(b"\r\n", 1)[0]
        if b" HTTP/1." not in line:
            return None
        pkt["http"] = {"status": None}
        text = printable(line[:120])
        at = head.lower().find(b"\r\nhost:")
        if at >= 0:
            host = head[at + 7:].split(b"\r\n", 1)[0].strip()[:80]
            if host:
                text += " host=" + printable(host)
    else:
        return None
    pkt["layers"].append("http")
    pkt["proto"] = "HTTP"
    return text


def _tls(pkt, p):
    if len(p) < 6 or p[0] not in (20, 21, 22, 23) or p[1] != 3 or p[2] > 4:
        return None
    rlen = struct.unpack("!H", p[3:5])[0]
    if rlen == 0 or rlen > 18432:
        return None
    tls = {}
    if p[0] == 21:
        if rlen == 2 and len(p) >= 7:
            name = TLS_ALERTS.get(p[6], "code %d" % p[6])
            level = "fatal" if p[5] == 2 else "warning"
            tls["alert"] = (level, name)
            text = "alert %s %s" % (level, name)
        else:
            text = "alert (encrypted)"
    elif p[0] == 20:
        text = "change cipher spec"
    elif p[0] == 23:
        text = "application data"
    elif p[5] == 1:
        text = "ClientHello"
        try:
            sni = _tls_sni(p)
        except Short:
            sni = None  # hello continues in a later segment or is malformed
        if sni:
            tls["sni"] = sni
            text += " sni=" + sni
    elif p[5] == 2:
        text = "ServerHello"
    elif p[5] == 11:
        text = "Certificate"
    else:
        text = "handshake"
    pkt["tls"] = tls
    pkt["layers"].append("tls")
    pkt["proto"] = "TLS"
    return text


def _tls_sni(p):
    off = 43  # record header 5, handshake header 4, version 2, random 32
    need(p, off + 1, "TLS hello")
    off += 1 + p[off]
    need(p, off + 2, "TLS hello")
    off += 2 + struct.unpack("!H", p[off:off + 2])[0]
    need(p, off + 1, "TLS hello")
    off += 1 + p[off]
    need(p, off + 2, "TLS hello")
    end = min(len(p), off + 2 + struct.unpack("!H", p[off:off + 2])[0])
    off += 2
    while off + 4 <= end:
        etype, elen = struct.unpack("!HH", p[off:off + 4])
        off += 4
        if etype == 0:
            need(p, off + 5, "TLS server name")
            nlen = struct.unpack("!H", p[off + 3:off + 5])[0]
            need(p, off + 5 + nlen, "TLS server name")
            return printable(p[off + 5:off + 5 + nlen])[:100]
        off += elen
    return None


def _udp(pkt, data):
    pkt["layers"].append("udp")
    pkt["proto"] = "UDP"
    pkt["info"] = ""
    need(data, 8, "UDP header")
    sport, dport = struct.unpack("!HH", data[0:4])
    pkt["sport"], pkt["dport"] = sport, dport
    payload = data[8:]
    pkt["payload"] = payload
    pkt["info"] = "len=%d" % len(payload)
    if sport in DNS_PORTS or dport in DNS_PORTS:
        try:
            info, record = _dns(payload)
        except Short:
            return  # silent-ok: not parseable as DNS, the packet stays reported as plain UDP
        pkt["layers"].append("dns")
        pkt["proto"] = "DNS"
        pkt["info"] = info
        pkt["dns"] = record
    elif sport in (67, 68) or dport in (67, 68):
        found = _dhcp(payload)
        if found:
            pkt["layers"].append("dhcp")
            pkt["proto"] = "DHCP"
            pkt["info"], pkt["dhcp"] = found


def _dns_tcp(pkt, payload):
    """A DNS message over TCP: two bytes of length, then the same message as
    over UDP. A segment from the middle of a long answer is left alone."""
    if 53 not in (pkt["sport"], pkt["dport"]) or len(payload) < 19:
        return None
    size, _ident, flags, count = struct.unpack("!HHHH", payload[:8])
    if size < 17 or flags & 0x7840 or count != 1:
        return None
    try:
        info, record = _dns(payload[2:2 + size])
    except Short:
        return None
    pkt["layers"].append("dns")
    pkt["proto"] = "DNS"
    pkt["dns"] = record
    return info


def _dns_name(buf, off):
    labels, jumps, after, total = [], 0, None, 0
    while True:
        need(buf, off + 1, "DNS name")
        size = buf[off]
        total += 1 + (size if size < 0xC0 else 0)
        if total > 255:  # RFC 1035 limit; also bounds the work per name
            raise Short("DNS name (longer than 255 bytes)")
        if size == 0:
            off += 1
            break
        if size & 0xC0 == 0xC0:
            need(buf, off + 2, "DNS name")
            if after is None:
                after = off + 2
            off = ((size & 0x3F) << 8) | buf[off + 1]
            jumps += 1
            if jumps > 10:
                raise Short("DNS name (pointer loop)")
            continue
        if size & 0xC0:
            raise Short("DNS name (bad label)")
        need(buf, off + 1 + size, "DNS name")
        labels.append(printable(buf[off + 1:off + 1 + size]))
        off += 1 + size
    return ".".join(labels) or ".", (after if after is not None else off)


def _dns(data):
    need(data, 12, "DNS header")
    ident, flags, qd, an = struct.unpack("!HHHH", data[0:8])
    resp = bool(flags & 0x8000)
    rcode = flags & 0x0F
    qname, qtype, off = "", None, 12
    for i in range(min(qd, 4)):
        name, off = _dns_name(data, off)
        need(data, off + 4, "DNS question")
        if i == 0:
            qname, qtype = name, struct.unpack("!H", data[off:off + 2])[0]
        off += 4
    question = ""
    if qtype is not None:
        question = " %s %s" % (DNS_TYPES.get(qtype, "TYPE%d" % qtype), qname)
    info = "%s%s id=0x%04x" % ("response" if resp else "query", question, ident)
    answers = []
    if resp:
        info += " rcode=%s answers=%d" % (DNS_RCODES.get(rcode, str(rcode)), an)
        try:
            for _ in range(min(an, 32) if qd <= 4 else 0):
                _name, off = _dns_name(data, off)
                need(data, off + 10, "DNS answer")
                rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                need(data, off + rdlen, "DNS answer")
                if rtype == 1 and rdlen == 4:
                    answers.append(ip4(data[off:off + 4]))
                elif rtype == 28 and rdlen == 16:
                    answers.append(ip6(data[off:off + 16]))
                elif rtype == 5:
                    answers.append("CNAME " + _dns_name(data, off)[0])
                off += rdlen
        except Short:
            pass  # silent-ok: answer section cut off, the count is still shown and what was read is kept
        if answers:
            shown = answers[:4] + (["+%d more" % (len(answers) - 4)] if len(answers) > 4 else [])
            info += " [%s]" % ", ".join(shown)
    return info, {"id": ident, "resp": resp, "rcode": rcode, "qname": qname,
                  "qtype": qtype, "answers": answers}


def _dhcp(p):
    if len(p) < 240 or p[236:240] != b"\x63\x82\x53\x63":
        return None
    xid = struct.unpack("!I", p[4:8])[0]
    client = mac(p[28:34])
    mtype, host, off = None, None, 240
    while off < len(p):
        code = p[off]
        if code == 255:
            break
        if code == 0:
            off += 1
            continue
        if off + 2 > len(p):
            break
        value = p[off + 2:off + 2 + p[off + 1]]
        off += 2 + p[off + 1]
        if code == 53 and value:
            mtype = value[0]
        elif code == 12:
            host = printable(value)[:40]
    name = DHCP_TYPES.get(mtype, "type %s" % mtype)
    info = "%s xid=0x%08x client=%s" % (name, xid, client)
    if mtype in (2, 5):
        info += " yiaddr=" + ip4(p[16:20])
    if host:
        info += " host=" + host
    return info, {"type": name, "client": client}


def _icmp(pkt, data, v6):
    label = "ICMPv6" if v6 else "ICMP"
    pkt["layers"].append(label.lower())
    pkt["proto"] = label
    pkt["info"] = ""
    need(data, 4, label + " header")
    kind_no, code = data[0], data[1]
    names, kinds = (ICMP6_TYPES, ICMP6_KINDS) if v6 else (ICMP_TYPES, ICMP_KINDS)
    kind = kinds.get(kind_no)
    rec = {"kind": kind, "code": code, "v6": v6, "id": None, "seq": None,
           "orig": None, "mtu": None, "reason": None}
    info = "%s code=%d" % (names.get(kind_no, "type %d" % kind_no), code)
    if kind in ("echo", "reply") and len(data) >= 8:
        rec["id"], rec["seq"] = struct.unpack("!HH", data[4:8])
        info += " id=%d seq=%d" % (rec["id"], rec["seq"])
    elif kind in ("unreach", "toobig", "ttl", "redirect"):
        rec["orig"] = _icmp_original(data[8:], v6)
        if kind == "unreach":
            rec["reason"] = (ICMP6_UNREACH if v6 else ICMP_UNREACH).get(code, "code %d" % code)
            info = "destination unreachable (%s)" % rec["reason"]
        if len(data) >= 8:
            if v6 and kind == "toobig":
                rec["mtu"] = struct.unpack("!I", data[4:8])[0]
            elif not v6 and kind == "unreach" and code == 4:
                rec["mtu"] = struct.unpack("!H", data[6:8])[0]
        if rec["mtu"] is not None:
            info += " mtu=%d" % rec["mtu"]
        if rec["orig"]:
            info += " for " + rec["orig"]
    pkt["payload"] = data[8:]
    pkt["icmp"] = rec
    pkt["info"] = info


def _icmp_original(inner, v6):
    """Describe the packet an ICMP error quotes: 'destination:port/proto'."""
    if v6:
        if len(inner) < 40 or inner[0] >> 4 != 6:
            return None
        dst, proto, rest = ip6(inner[24:40]), inner[6], inner[40:]
    else:
        if len(inner) < 20 or inner[0] >> 4 != 4:
            return None
        ihl = (inner[0] & 0x0F) * 4
        if ihl < 20:
            return None
        dst, proto, rest = ip4(inner[16:20]), inner[9], inner[ihl:]
    if proto in (6, 17) and len(rest) >= 4:
        return "%s/%s" % (endpoint(dst, struct.unpack("!H", rest[2:4])[0]),
                          "tcp" if proto == 6 else "udp")
    return dst


# ----------------------------------------------------------------- analysis

def classify_window(pps, tcp, udp, icmp, syn, top, threshold):
    """Name what a one-second window at or above the threshold looks like.
    top is ((protocol, port, reflected), packets) for the busiest port, or
    None. Returns (severity, kind), or (None, None) below the threshold."""
    if pps < threshold:
        return None, None
    lead = top and top[1] * 2 > pps
    if udp * 100 > 80 * pps:
        kind = "UDP flood"
        if lead and top[0][0] == "udp":
            kind = ("%s amplification" % AMP_PORTS[top[0][1]] if top[0][2]
                    else "UDP flood (port %d)" % top[0][1])
    elif tcp * 100 > 80 * pps:
        if syn * 2 > tcp:
            kind = "SYN flood"
        elif lead and top[0][0] == "tcp":
            kind = "TCP flood (port %d)" % top[0][1]
        else:
            kind = "TCP flood"
    elif icmp * 2 > pps:
        kind = "ICMP flood"
    else:
        kind = "mixed flood"
    severity = "CRITICAL" if pps >= 5 * threshold else "HIGH" if pps >= 2 * threshold else "MEDIUM"
    return severity, kind


class CountMin(object):
    """Approximate byte counts for an unlimited number of keys in fixed
    memory. An estimate is never below the true value; it can be above it
    when keys share counters."""

    def __init__(self, depth=4, width=4096):
        self.depth, self.width = depth, width
        self.rows = [[0] * width for _ in range(depth)]

    def add(self, key, amount):
        raw = key.encode("ascii", "replace")
        best = None
        for i, row in enumerate(self.rows):
            slot = zlib.crc32(raw, i * 0x9E3779B1 & M32) % self.width
            row[slot] += amount
            best = row[slot] if best is None else min(best, row[slot])
        return best


class _Dir(object):
    __slots__ = ("nxt", "holes", "last_ack", "last_win", "data", "retx", "ooo",
                 "gaps", "zero", "keep", "dup", "syn_retx", "guess")

    def __init__(self):
        self.nxt = self.last_ack = self.last_win = None
        self.holes = []
        self.data = self.retx = self.ooo = self.gaps = 0
        self.zero = self.keep = self.dup = self.syn_retx = 0
        self.guess = False       # nxt was taken from an empty segment


class _Flow(object):
    __slots__ = ("proto", "a", "b", "pkts", "bytes", "first", "last", "dirs",
                 "syn_ts", "syn_dir", "syn_seq", "syn_count", "synack_ts",
                 "est", "rst", "refused", "rst_est", "rtt", "round")

    def __init__(self, proto, a, b, ts):
        self.proto, self.a, self.b = proto, a, b
        self.pkts, self.bytes = [0, 0], [0, 0]
        self.first = self.last = ts
        self.dirs = (_Dir(), _Dir())
        self.new_connection()

    def new_connection(self):
        self.syn_ts = self.syn_dir = self.syn_seq = self.synack_ts = self.rtt = None
        self.round = None        # SYN to the last ACK of the handshake: the round trip, wherever the capture was taken
        self.syn_count = 0
        self.est = self.rst = self.refused = self.rst_est = False
        for d in self.dirs:
            d.nxt = d.last_ack = d.last_win = None
            d.holes = []
            d.guess = False

    def name(self, first=0):
        x, y = (self.a, self.b) if first == 0 else (self.b, self.a)
        return "%s -> %s" % (endpoint(*x), endpoint(*y))


class Analyzer(object):
    """Passive troubleshooting over decoded packets. Every table is capped,
    so hostile or very large traffic cannot grow memory without limit; what
    did not fit is counted and reported."""

    def __init__(self, max_flows=50000, max_items=20000, flood_pps=FLOOD_PPS):
        self.max_flows, self.max_items = max_flows, max_items
        self.flood_pps = flood_pps
        self.win = None          # the one-second window being filled
        self.windows = []        # closed windows: [second, packets, bytes, tcp, udp, icmp, sources]
        self.win_dropped = 0
        self.peak = (0, 0, None)  # bits, packets, second
        self.ewma = None
        self.floods = {}
        self.spikes = []
        self.ports = {}
        self.scans = {}
        self.ospf_hellos = {}
        self.sketch = CountMin()
        self.heavy = {}          # the largest senders among those the table had no room for
        self.on_window = None    # called with a summary each time a one-second window closes
        self.packets = self.bytes = 0
        self.first = self.last = None
        self.backwards = 0
        self.untracked = 0
        self.undecoded = 0
        self.cut = 0
        self.recent = collections.OrderedDict()
        self.copies = 0
        self.dns_answered = {}
        self.dns_conflicts = {}
        self.protos = {}
        self.talkers = {}
        self.flows = {}
        self.outcomes = {"unanswered": [], "refused": []}
        self.tcp_rst = 0
        self.rtts = []
        self.dns_q = self.dns_r = self.dns_retries = 0
        self.dns_pending = {}
        self.dns_rtts = []
        self.dns_errors = {}
        self.dns_slow = {}
        self.echo_pending = {}
        self.echo_rtts = []
        self.unreach = {}
        self.fragneeded = {}
        self.ttl_exceeded = {}
        self.redirects = 0
        self.arp_macs = {}
        self.arp_pending = {}
        self.dhcp = {}
        self.dhcp_discover = {}
        self.http_errors = {}
        self.tls_alerts = {}
        self.fragments = 0

    # -- bounded containers
    def _bump(self, table, key, amount=1):
        if key in table or len(table) < self.max_items:
            table[key] = table.get(key, 0) + amount
        else:
            self.untracked += 1

    def _sample(self, values, value):
        if len(values) < self.max_items:
            values.append(value)

    def feed(self, ts, pkt, digest=None):
        """digest: a hash of the raw frame, used to recognise a frame that
        was captured twice."""
        self.packets += 1
        self.bytes += pkt["len"]
        if pkt["proto"] in ("LINK", "?", "IP?", "SLL"):
            self.undecoded += 1
        if pkt.get("cut"):
            self.cut += 1
        # A real retransmission over IPv4 normally carries a new IP
        # identification and comes after a timeout. A TCP frame identical in
        # every byte to one seen a moment ago is the same frame captured twice;
        # it carries no new information and is kept out of the TCP analysis.
        copy = False
        if digest is not None and "tcp" in pkt and "ipv4" in pkt["layers"]:
            seen = self.recent.pop(digest, None)
            copy = seen is not None and 0 <= ts - seen < COPY_WINDOW
            self.recent[digest] = ts
            if len(self.recent) > 128:
                self.recent.popitem(last=False)
        if self.first is None:
            self.first = ts
        elif ts < self.last:
            self.backwards += 1
        self.last = ts if self.last is None else max(self.last, ts)
        entry = self.protos.setdefault(pkt["proto"], [0, 0])
        entry[0] += 1
        entry[1] += pkt["len"]
        if pkt["src"]:
            talker = self.talkers.get(pkt["src"])
            if talker is None and len(self.talkers) < self.max_items:
                talker = self.talkers[pkt["src"]] = [0, 0]
            if talker is None:
                self.untracked += 1
                estimate = self.sketch.add(pkt["src"], pkt["len"])
                if pkt["src"] in self.heavy or len(self.heavy) < 32:
                    self.heavy[pkt["src"]] = estimate
                else:
                    least = min(self.heavy, key=lambda k: (self.heavy[k], k))
                    if estimate > self.heavy[least]:
                        del self.heavy[least]
                        self.heavy[pkt["src"]] = estimate
            else:
                talker[0] += 1
                talker[1] += pkt["len"]
        if pkt.get("frag"):
            self.fragments += 1
        self._window(ts, pkt)
        if "ospf" in pkt and "hello" in pkt["ospf"] and pkt["src"]:
            if pkt["src"] in self.ospf_hellos or len(self.ospf_hellos) < 256:
                o = pkt["ospf"]
                self.ospf_hellos[pkt["src"]] = (o["router"], o["area"], o["hello"]["mask"],
                                                o["hello"]["hello"], o["hello"]["dead"])
            else:
                self.untracked += 1
        if "arp" in pkt:
            self._arp(ts, pkt["arp"])
        if pkt["sport"] is not None:
            proto = "tcp" if "tcp" in pkt["layers"] else "udp"
            src, dst = (pkt["src"], pkt["sport"]), (pkt["dst"], pkt["dport"])
            way = 0 if src <= dst else 1
            key = (proto, src, dst) if way == 0 else (proto, dst, src)
            flow = self.flows.get(key)
            if flow is None:
                if len(self.flows) < self.max_flows:
                    flow = self.flows[key] = _Flow(proto, key[1], key[2], ts)
                else:
                    self.untracked += 1
            if flow is not None:
                flow.pkts[way] += 1
                flow.bytes[way] += pkt["len"]
                flow.last = max(flow.last, ts)
                if "tcp" in pkt:
                    if copy:
                        self.copies += 1
                    else:
                        self._tcp(ts, pkt["tcp"], flow, way)
        if "dns" in pkt:
            self._dns(ts, pkt)
        if "icmp" in pkt:
            self._icmp(ts, pkt)
        if "dhcp" in pkt:
            kind, client = pkt["dhcp"]["type"], pkt["dhcp"]["client"]
            self._bump(self.dhcp, kind)
            if kind == "DISCOVER":
                self._bump(self.dhcp_discover, client)
            elif kind in ("OFFER", "ACK"):
                self.dhcp_discover.pop(client, None)
        if "http" in pkt and (pkt["http"]["status"] or 0) >= 400:
            self._bump(self.http_errors, "%d from %s" % (
                pkt["http"]["status"], endpoint(pkt["src"], pkt["sport"])))
        if "tls" in pkt and pkt["tls"].get("alert", ("", ""))[0] == "fatal":
            self._bump(self.tls_alerts, "%s sent by %s to %s" % (
                pkt["tls"]["alert"][1], endpoint(pkt["src"], pkt["sport"]),
                endpoint(pkt["dst"], pkt["dport"])))

    def _window(self, ts, pkt):
        sec = int(ts)
        w = self.win
        if w is None or sec > w["sec"]:
            if w is not None:
                self._close(w)
            w = self.win = {"sec": sec, "pkts": 0, "bytes": 0, "tcp": 0, "udp": 0, "icmp": 0,
                            "syn": 0, "src": {}, "ports": {}, "dst": {}}
        # a packet stamped earlier than the window is counted in the window
        w["pkts"] += 1
        w["bytes"] += pkt["len"]
        layers = pkt["layers"]
        proto = None
        if "tcp" in layers:
            proto = "tcp"
            w["tcp"] += 1
            if "tcp" in pkt and pkt["tcp"]["flags"] & 0x12 == 0x02:
                w["syn"] += 1
                seen = self.scans.get(pkt["src"])
                if seen is None and len(self.scans) < 2000:
                    seen = self.scans[pkt["src"]] = set()
                if seen is not None and len(seen) < 512:
                    seen.add((pkt["dst"], pkt["dport"]))
        elif "udp" in layers:
            proto = "udp"
            w["udp"] += 1
        elif "icmp" in layers or "icmpv6" in layers:
            w["icmp"] += 1
        if pkt["src"] and (pkt["src"] in w["src"] or len(w["src"]) < 5000):
            w["src"][pkt["src"]] = w["src"].get(pkt["src"], 0) + 1
        if pkt["dst"] and (pkt["dst"] in w["dst"] or len(w["dst"]) < 2000):
            w["dst"][pkt["dst"]] = w["dst"].get(pkt["dst"], 0) + 1
        if proto and pkt["sport"] is not None:
            reflected = proto == "udp" and pkt["sport"] in AMP_PORTS
            key = (proto, pkt["sport"] if reflected else pkt["dport"], reflected)
            if key in w["ports"] or len(w["ports"]) < 2000:
                w["ports"][key] = w["ports"].get(key, 0) + 1
            self._bump(self.ports, (proto, min(pkt["sport"], pkt["dport"])))

    def finish(self):
        """Close the window in progress; call once when the capture ends."""
        if self.win is not None:
            self._close(self.win)
            self.win = None

    def _close(self, w, notify=True):
        """Fold a finished one-second window into the history."""
        row = [w["sec"], w["pkts"], w["bytes"], w["tcp"], w["udp"], w["icmp"], len(w["src"])]
        if len(self.windows) < 86400:
            self.windows.append(row)
        else:
            self.win_dropped += 1
        if w["bytes"] * 8 > self.peak[0]:
            self.peak = (w["bytes"] * 8, w["pkts"], w["sec"])
        top = max(w["ports"].items(), key=lambda kv: (kv[1], str(kv[0]))) if w["ports"] else None
        severity, kind = classify_window(w["pkts"], w["tcp"], w["udp"], w["icmp"], w["syn"], top, self.flood_pps)
        if severity:
            target = max(w["dst"].items(), key=lambda kv: (kv[1], kv[0]))[0] if w["dst"] else "?"
            cur = self.floods.setdefault(kind, {"seconds": 0, "peak_pps": 0, "severity": severity,
                                                "first": w["sec"], "last": w["sec"], "target": target,
                                                "sources": 0})
            cur["seconds"] += 1
            cur["last"] = w["sec"]
            if w["pkts"] >= cur["peak_pps"]:
                cur.update(peak_pps=w["pkts"], severity=severity, target=target, sources=len(w["src"]))
        if (self.ewma is not None and len(self.windows) > 10 and w["pkts"] >= SPIKE_FLOOR
                and w["pkts"] > SPIKE_FACTOR * self.ewma and len(self.spikes) < 100):
            self.spikes.append((w["sec"], w["pkts"], self.ewma))
        self.ewma = w["pkts"] if self.ewma is None else self.ewma + 0.2 * (w["pkts"] - self.ewma)
        if notify and self.on_window:
            pkts = max(w["pkts"], 1)
            other = w["pkts"] - w["tcp"] - w["udp"] - w["icmp"]
            self.on_window({
                "second": w["sec"], "pps": w["pkts"], "bps": w["bytes"] * 8, "peak_bps": self.peak[0],
                "tcp_pct": 100 * w["tcp"] // pkts, "udp_pct": 100 * w["udp"] // pkts,
                "icmp_pct": 100 * w["icmp"] // pkts, "other_pct": 100 * other // pkts,
                "sources": len(w["src"]), "avg_packet": w["bytes"] // pkts,
                "top_sources": [[k, v] for k, v in sorted(w["src"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]],
                "top_ports": [[k[0], k[1], v] for k, v in sorted(w["ports"].items(), key=lambda kv: (-kv[1], str(kv[0])))[:5]],
                "severity": severity or "NORMAL", "kind": kind or ""})

    def _settle(self, flow, now):
        """Record how a connection attempt ended, if it failed."""
        if flow.syn_ts is None or flow.synack_ts is not None:
            return
        text = flow.name(flow.syn_dir)
        if flow.refused:
            self._sample(self.outcomes["refused"], text)
        elif not flow.rst and (flow.syn_count >= 2 or now - flow.syn_ts >= WAIT):
            self._sample(self.outcomes["unanswered"],
                         "%s (%d SYN%s)" % (text, flow.syn_count,
                                            "s" if flow.syn_count > 1 else ""))

    def _tcp(self, ts, t, flow, way):
        flags, seq, plen = t["flags"], t["seq"], t["plen"]
        syn, ack, fin, rst = flags & 2, flags & 16, flags & 1, flags & 4
        if rst:
            self.tcp_rst += 1
            if flow.est:
                flow.rst_est = True
            elif (flow.syn_ts is not None and way != flow.syn_dir
                  and flow.synack_ts is None):
                flow.refused = True
            flow.rst = True
            return
        if syn and not ack:
            if flow.syn_ts is not None and flow.syn_dir == way and flow.syn_seq == seq:
                flow.syn_count += 1
            else:
                if flow.syn_ts is not None:
                    self._settle(flow, ts)  # the same ports start a new connection
                    flow.new_connection()
                elif flow.dirs[0].nxt is not None or flow.dirs[1].nxt is not None:
                    flow.new_connection()   # the earlier one began before the capture
                flow.syn_dir, flow.syn_seq, flow.syn_count = way, seq, 1
            flow.syn_ts = ts
        elif syn and ack:
            if (flow.syn_ts is not None and flow.synack_ts is None
                    and way != flow.syn_dir):
                flow.synack_ts = ts
                flow.rtt = max(0.0, ts - flow.syn_ts)
                self._sample(self.rtts, flow.rtt)
        elif ack and flow.synack_ts is not None and way == flow.syn_dir:
            if not flow.est:
                flow.round = max(0.0, ts - flow.syn_ts)
            flow.est = True
        me, other = flow.dirs[way], flow.dirs[1 - way]
        seglen = plen + (1 if syn else 0) + (1 if fin else 0)
        if seglen:
            if plen:
                me.data += 1
            end = (seq + seglen) & M32
            if me.nxt is None:
                me.nxt = end
            else:
                delta = sdiff(seq, me.nxt)
                if me.guess and delta == 1:
                    delta = 0        # the empty segment was a keep-alive, one byte behind
                me.guess = False
                if delta == 0:
                    me.nxt = end
                elif delta > 0:
                    me.gaps += 1
                    if len(me.holes) < 16:
                        me.holes.append((me.nxt, seq, ts))
                    me.nxt = end
                else:
                    if plen == 1 and delta == -1 and not syn and not fin:
                        me.keep += 1
                    elif self._fills_hole(me, seq, end, ts, REORDER_WINDOW if flow.round is None else flow.round):
                        me.ooo += 1
                    elif syn:
                        me.syn_retx += 1
                    else:
                        me.retx += 1
                    if sdiff(end, me.nxt) > 0:
                        me.nxt = end
        elif ack:
            if me.nxt is None:
                me.nxt, me.guess = seq, True
            elif sdiff(seq, me.nxt) == -1:
                me.keep += 1
            elif (t["ack"] == me.last_ack and t["win"] == me.last_win
                  and other.nxt is not None and sdiff(other.nxt, t["ack"]) > 0):
                me.dup += 1
        if ack:
            me.last_ack, me.last_win = t["ack"], t["win"]
        if t["win"] == 0 and not syn:
            me.zero += 1

    @staticmethod
    def _fills_hole(me, seq, end, ts, window):
        """Does this segment fill a gap so soon that it was only overtaken on
        the way? A sender needs at least one round trip to learn of a loss, so
        what fills the gap later than that was sent again."""
        for i, (start, stop, since) in enumerate(me.holes):
            if sdiff(seq, stop) < 0 and sdiff(end, start) > 0:
                rest = []
                if sdiff(seq, start) > 0:
                    rest.append((start, seq, since))
                if sdiff(stop, end) > 0:
                    rest.append((end, stop, since))
                me.holes[i:i + 1] = rest
                return ts - since < window
        return False

    def _dns(self, ts, pkt):
        d = pkt["dns"]
        name = d["qname"].lower()
        if not d["resp"]:
            self.dns_q += 1
            key = (pkt["src"], pkt["sport"], pkt["dst"], pkt["dport"], d["id"], name)
            cur = self.dns_pending.get(key)
            if cur:
                cur[1] += 1
                self.dns_retries += 1
            elif len(self.dns_pending) < self.max_items:
                self.dns_pending[key] = [ts, 1]
            else:
                self.untracked += 1
            return
        self.dns_r += 1
        key = (pkt["dst"], pkt["dport"], pkt["src"], pkt["sport"], d["id"], name)
        cur = self.dns_pending.pop(key, None)
        # One question sent once must get one answer. A second, different
        # answer is what a forged reply racing the real server looks like.
        got = (d["rcode"],) + tuple(sorted(d["answers"]))
        first = self.dns_answered.get(key)
        if cur:
            if len(self.dns_answered) < self.max_items:
                self.dns_answered[key] = (got, cur[1])
            else:
                self.untracked += 1
        elif first and first[1] == 1 and first[0] != got:
            def show(ans):
                if ans[0]:
                    return DNS_RCODES.get(ans[0], "rcode %d" % ans[0])
                return ", ".join(ans[1:4]) or "no records"
            self._bump(self.dns_conflicts, "%s asked %s for %s: first %s, then %s" % (
                pkt["dst"], pkt["src"], name or "?", show(first[0]), show(got)))
        if cur:
            took = max(0.0, ts - cur[0])
            self._sample(self.dns_rtts, took)
            if took >= DNS_SLOW:
                key = "%s from %s" % (name, pkt["src"])
                if key in self.dns_slow or len(self.dns_slow) < self.max_items:
                    self.dns_slow[key] = max(took, self.dns_slow.get(key, 0.0))
        if d["rcode"]:
            self._bump(self.dns_errors, "%s for %s" % (
                DNS_RCODES.get(d["rcode"], "rcode %d" % d["rcode"]), name))

    def _icmp(self, ts, pkt):
        rec = pkt["icmp"]
        kind = rec["kind"]
        if kind == "echo" and rec["id"] is not None:
            key = (pkt["src"], pkt["dst"], rec["id"], rec["seq"])
            if key in self.echo_pending or len(self.echo_pending) < self.max_items:
                self.echo_pending.setdefault(key, ts)
            else:
                self.untracked += 1
        elif kind == "reply" and rec["id"] is not None:
            sent = self.echo_pending.pop((pkt["dst"], pkt["src"], rec["id"], rec["seq"]), None)
            if sent is not None:
                self._sample(self.echo_rtts, max(0.0, ts - sent))
        elif kind == "toobig" or (kind == "unreach" and rec["reason"] == "fragmentation needed"):
            self._bump(self.fragneeded, "%s says the limit is %s bytes%s" % (
                pkt["src"], rec["mtu"], " toward " + rec["orig"] if rec["orig"] else ""))
        elif kind == "unreach":
            self._bump(self.unreach, "%s: %s (reported by %s)" % (
                rec["orig"] or "unknown destination", rec["reason"], pkt["src"]))
        elif kind == "ttl":
            self._bump(self.ttl_exceeded, "%s dropped a packet%s" % (
                pkt["src"], " for " + rec["orig"] if rec["orig"] else ""))
        elif kind == "redirect":
            self.redirects += 1

    def _arp(self, ts, a):
        spa = a["spa"]
        if spa != "0.0.0.0":
            macs = self.arp_macs.get(spa)
            if macs is None and len(self.arp_macs) < self.max_items:
                macs = self.arp_macs[spa] = set()
            if macs is None:
                self.untracked += 1
            elif len(macs) < 8:
                macs.add(a["sha"])
            self.arp_pending.pop(spa, None)  # the sender evidently exists
        if a["op"] == 1 and a["tpa"] != spa:
            cur = self.arp_pending.get(a["tpa"])
            if cur:
                cur[0] += 1
            elif len(self.arp_pending) < self.max_items:
                self.arp_pending[a["tpa"]] = [1, ts]
            else:
                self.untracked += 1

    # -- reporting
    def report(self):
        """Build the report as plain data. Does not change the analyzer."""
        last = self.last or 0.0
        findings = []
        # close the window in progress for this report only, then put the state back
        keep = (self.win, len(self.windows), self.win_dropped, self.peak, self.ewma,
                copy.deepcopy(self.floods), list(self.spikes))
        if self.win is not None:
            self._close(self.win, False)
        rows, floods, spikes, peak = list(self.windows), self.floods, self.spikes, self.peak
        (self.win, size, self.win_dropped, self.peak, self.ewma, self.floods, self.spikes) = keep
        del self.windows[size:]
        start = rows[0][0] if rows else 0

        def add(severity, ident, title, why, items=()):
            items = list(items)
            if len(items) > 8:
                items = items[:8] + ["(and %d more)" % (len(items) - 8)]
            findings.append({"severity": severity, "id": ident, "title": title,
                             "why": why, "items": items})

        def ranked(table, fmt="%s (x%d)"):
            rows = sorted(table.items(), key=lambda kv: (-kv[1], kv[0]))
            return [fmt % kv if kv[1] > 1 else kv[0] for kv in rows]

        saved = {k: list(v) for k, v in self.outcomes.items()}
        tcp = {"connections": 0, "data_segments": 0, "retransmissions": 0,

               "out_of_order": 0, "gaps": 0, "duplicate_acks": 0,
               "zero_windows": 0, "keepalives": 0, "syn_retransmissions": 0,
               "resets": self.tcp_rst}
        worst, zero_at, reset_at = [], [], []
        for flow in self.flows.values():
            if flow.proto != "tcp":
                continue
            tcp["connections"] += 1
            self._settle(flow, last)
            retx = 0
            for way, d in enumerate(flow.dirs):
                tcp["data_segments"] += d.data
                tcp["retransmissions"] += d.retx
                tcp["out_of_order"] += d.ooo
                tcp["gaps"] += d.gaps
                tcp["duplicate_acks"] += d.dup
                tcp["zero_windows"] += d.zero
                tcp["keepalives"] += d.keep
                tcp["syn_retransmissions"] += d.syn_retx
                retx += d.retx
                if d.zero:
                    zero_at.append((d.zero, "%s advertised a zero window %d time%s" % (
                        endpoint(*(flow.a, flow.b)[way]), d.zero, "s" if d.zero > 1 else "")))
            if retx:
                worst.append((retx, "%s (%d retransmitted)" % (flow.name(), retx)))
            if flow.rst_est:
                reset_at.append(flow.name())
        outcomes, self.outcomes = self.outcomes, saved

        if outcomes["unanswered"]:
            add("PROBLEM", "tcp.syn_unanswered",
                "%d connection attempt(s) got no answer" % len(outcomes["unanswered"]),
                "A SYN went out and nothing came back: the host is down, the "
                "address or route is wrong, or a firewall drops the packets silently.",
                outcomes["unanswered"])
        if outcomes["refused"]:
            add("PROBLEM", "tcp.refused",
                "%d connection attempt(s) were refused" % len(outcomes["refused"]),
                "The SYN was answered with a reset: the host is reachable but "
                "nothing listens on that port, or a firewall rejects it.",
                outcomes["refused"])
        if reset_at:
            add("WARNING", "tcp.reset",
                "%d established connection(s) were reset" % len(reset_at),
                "One side aborted instead of closing normally: an application "
                "crash or timeout, or a middlebox cutting the connection.",
                sorted(reset_at))
        if tcp["retransmissions"]:
            share = tcp["retransmissions"] / float(max(tcp["data_segments"], 1))
            add("WARNING" if share >= RETX_WARN else "INFO", "tcp.retransmissions",
                "%d TCP segment(s) were sent again, against %d data segments (%.1f%%)" % (
                    tcp["retransmissions"], tcp["data_segments"], 100 * share),
                "Retransmission means loss or long delay on the path.",
                [text for _n, text in sorted(worst, key=lambda r: (-r[0], r[1]))])
        if tcp["zero_windows"]:
            add("WARNING", "tcp.zero_window",
                "%d zero-window announcement(s)" % tcp["zero_windows"],
                "The receiver's buffer is full, so the sender must pause: the "
                "receiving application is not reading fast enough.",
                [text for _n, text in sorted(zero_at, key=lambda r: (-r[0], r[1]))])
        if tcp["gaps"] or tcp["duplicate_acks"] or tcp["out_of_order"]:
            add("INFO", "tcp.loss_signals",
                "Signs of loss or reordering in TCP",
                "Gaps are segments missing from the capture, duplicate ACKs are "
                "a receiver asking again, out-of-order segments arrived late.",
                ["%d gap(s), %d duplicate ACK(s), %d out-of-order segment(s)" % (
                    tcp["gaps"], tcp["duplicate_acks"], tcp["out_of_order"])])
        if self.rtts and statistics.median(self.rtts) >= RTT_WARN:
            add("WARNING", "tcp.slow_handshake",
                "TCP handshakes are slow (median %.0f ms)" % (1000 * statistics.median(self.rtts)),
                "The time from SYN to SYN-ACK is one network round trip: the "
                "path is long, congested, or the server is slow to accept.",
                ["min %.0f ms, max %.0f ms over %d handshake(s)" % (
                    1000 * min(self.rtts), 1000 * max(self.rtts), len(self.rtts))])

        lost = sorted("%s asked %s (%d time%s)" % (k[0], k[5] or "?", v[1], "s" if v[1] > 1 else "")
                      for k, v in self.dns_pending.items()
                      if k[3] == 53 and (v[1] >= 2 or last - v[0] >= WAIT))
        if lost:
            add("PROBLEM", "dns.unanswered",
                "%d DNS question(s) got no answer" % len(lost),
                "The resolver did not reply: it is down, unreachable, or the "
                "reply is being dropped. Names will fail or be slow to resolve.", lost)
        if self.dns_errors:
            add("WARNING", "dns.errors", "DNS answered with errors",
                "NXDOMAIN means the name does not exist, SERVFAIL that the "
                "resolver could not complete the lookup, REFUSED that it will not serve this client.",
                ranked(self.dns_errors))
        if self.dns_slow:
            add("WARNING", "dns.slow",
                "%d DNS answer(s) took %.0f ms or longer" % (len(self.dns_slow), 1000 * DNS_SLOW),
                "Every new connection waits for its lookup, so a slow resolver "
                "makes everything feel slow.",
                ["%s: %.0f ms" % (k, 1000 * v) for k, v in
                 sorted(self.dns_slow.items(), key=lambda kv: (-kv[1], kv[0]))])
        if self.dns_conflicts:
            add("WARNING", "dns.conflicting_answers",
                "%d DNS question(s) received two different answers" % len(self.dns_conflicts),
                "The question was sent once and answered twice with different "
                "content. A forged answer racing the real server looks exactly "
                "like this; check which address is the genuine one.",
                ranked(self.dns_conflicts))
        if self.dns_retries:
            add("INFO", "dns.retries", "%d DNS question(s) were sent again" % self.dns_retries,
                "A client repeats a question when the first copy went unanswered "
                "in time; a capture point that sees each packet twice shows the same.")

        if self.unreach:
            add("PROBLEM", "icmp.unreachable", "Destinations reported unreachable",
                "A router or the host itself said the packet could not be "
                "delivered; the reason is given per destination.", ranked(self.unreach))
        if self.fragneeded:
            add("WARNING", "icmp.frag_needed", "Path MTU is smaller than the packets sent",
                "A router could not forward a packet without fragmenting it. If "
                "these messages are filtered somewhere, large transfers stall "
                "while small ones work.", ranked(self.fragneeded))
        if self.ttl_exceeded:
            add("WARNING", "icmp.ttl_exceeded", "Packets expired in transit",
                "The hop limit ran out before the destination: a routing loop, "
                "or simply a traceroute in progress.", ranked(self.ttl_exceeded))
        if self.redirects:
            add("INFO", "icmp.redirect", "%d ICMP redirect(s)" % self.redirects,
                "A router pointed a host at a better gateway. Unexpected "
                "redirects can also be an attempt to divert traffic.")
        silent = sorted("%s -> %s" % (k[0], k[1]) for k, sent in self.echo_pending.items()
                        if last - sent >= WAIT)
        if silent:
            add("WARNING", "icmp.echo_unanswered", "%d ping(s) got no reply" % len(silent),
                "The target is down, unreachable, or configured not to answer pings.",
                sorted(set(silent)))

        clash = sorted("%s is claimed by %s" % (ip, ", ".join(sorted(m)))
                       for ip, m in self.arp_macs.items() if len(m) > 1)
        if clash:
            add("PROBLEM", "arp.conflict", "%d IP address(es) claimed by more than one MAC" % len(clash),
                "Two devices use one address, or a device is impersonating "
                "another (ARP spoofing). Either way traffic reaches the wrong machine.", clash)
        absent = sorted("%s (asked %d times)" % (ip, v[0]) for ip, v in self.arp_pending.items()
                        if v[0] >= 2 and last - v[1] >= WAIT)
        if absent:
            add("WARNING", "arp.unanswered", "%d local address(es) did not answer ARP" % len(absent),
                "Nobody on this network segment owns the address: the device is "
                "off, on another VLAN, or the address is wrong.", absent)
        if self.dhcp.get("NAK"):
            add("WARNING", "dhcp.nak", "%d DHCP refusal(s) (NAK)" % self.dhcp["NAK"],
                "The server rejected a requested address, usually a lease from another network.")
        waiting = sorted("%s (%d DISCOVERs)" % kv for kv in self.dhcp_discover.items() if kv[1] >= 2)
        if waiting:
            add("PROBLEM", "dhcp.no_offer", "%d client(s) asked for an address and got no offer" % len(waiting),
                "No DHCP server answered: it is down, out of addresses, or not "
                "reachable from this segment.", waiting)
        if self.tls_alerts:
            add("WARNING", "tls.alerts", "TLS handshakes failed",
                "A fatal alert ends the connection. The alert name says why "
                "(certificate, protocol version, no shared cipher).", ranked(self.tls_alerts))
        if self.http_errors:
            add("INFO", "http.errors", "HTTP error responses", "Unencrypted HTTP "
                "replies with status 400 or above.", ranked(self.http_errors))
        if self.fragments:
            add("INFO", "ip.fragments", "%d fragmented IP packet(s)" % self.fragments,
                "Fragments are dropped by some firewalls; their ports are "
                "visible only in the first fragment.")
        if self.backwards:
            add("INFO", "capture.time_backwards",
                "%d packet(s) carry a timestamp earlier than the one before" % self.backwards,
                "Timings in this report are unreliable for those packets.")
        for kind, f in sorted(floods.items(), key=lambda kv: -kv[1]["peak_pps"]):
            add("PROBLEM", "traffic.flood",
                "%s: %d second(s) at or above %d packets/s, peak %d packets/s (%s)" % (
                    kind, f["seconds"], self.flood_pps, f["peak_pps"], f["severity"]),
                "The packet rate crossed the flood threshold and the protocol mix "
                "of those seconds gives the kind. One busy but legitimate transfer "
                "can look the same, so check the target and the sources.",
                ["main target %s, %d source address(es) in the peak second" % (f["target"], f["sources"]),
                 "from T+%d s to T+%d s" % (f["first"] - start, f["last"] - start)])
        if spikes:
            add("WARNING", "traffic.spike", "%d sudden jump(s) in packet rate" % len(spikes),
                "A second carried at least %d times the running average rate." % SPIKE_FACTOR,
                ["T+%d s: %d packets/s against an average of %.0f" % (s - start, p, e) for s, p, e in spikes])
        scans = []
        for source, seen in self.scans.items():
            by_host, by_port = {}, {}
            for host, port in seen:
                by_host[host] = by_host.get(host, 0) + 1
                by_port[port] = by_port.get(port, 0) + 1
            host, ports = max(by_host.items(), key=lambda kv: (kv[1], kv[0]))
            port, hosts = max(by_port.items(), key=lambda kv: (kv[1], kv[0]))
            if ports >= SCAN_TARGETS:
                scans.append("%s tried at least %d ports on %s" % (source, ports, host))
            if hosts >= SCAN_TARGETS:
                scans.append("%s tried port %d on at least %d hosts" % (source, port, hosts))
        if scans:
            add("WARNING", "scan.sources", "%d scanning pattern(s)" % len(scans),
                "One source opening connections to many ports or many hosts is "
                "mapping the network: a scanner, a monitoring system, or malware.", sorted(scans))
        pairs = []
        hellos = sorted(self.ospf_hellos.items())
        nets = {}
        for addr, (_rid, _area, mask, _h, _d) in hellos:
            nets[addr] = ipaddress.ip_network("%s/%d" % (addr, mask), strict=False)
        for i, (a, (rid_a, area_a, mask_a, hello_a, dead_a)) in enumerate(hellos):
            for b, (rid_b, area_b, mask_b, hello_b, dead_b) in hellos[i + 1:]:
                if not (ipaddress.ip_address(a) in nets[b] or ipaddress.ip_address(b) in nets[a]):
                    continue
                bad = []
                if rid_a == rid_b:
                    bad.append("both use router ID %s" % rid_a)
                if area_a != area_b:
                    bad.append("area %s vs %s" % (area_a, area_b))
                if mask_a != mask_b:
                    bad.append("subnet mask /%d vs /%d" % (mask_a, mask_b))
                if hello_a != hello_b:
                    bad.append("hello interval %d s vs %d s" % (hello_a, hello_b))
                if dead_a != dead_b:
                    bad.append("dead interval %d s vs %d s" % (dead_a, dead_b))
                if bad:
                    pairs.append("%s and %s: %s" % (a, b, ", ".join(bad)))
        if pairs:
            add("PROBLEM", "ospf.neighbor_mismatch", "%d pair(s) of OSPF routers cannot become neighbours" % len(pairs),
                "Routers on one segment must agree on area, hello and dead "
                "intervals and, except on point-to-point links, the subnet mask; "
                "router IDs must differ. These hellos do not agree.", pairs)
        if self.copies:
            add("INFO", "capture.duplicate_frames",
                "%d TCP frame(s) were captured twice" % self.copies,
                "Byte-for-byte copies, IP identification included, within %.0f ms "
                "of the original: the capture point sees the traffic twice (mirror "
                "port, virtual switch, bridge plus member) or there is a switching "
                "loop. The copies were left out of the TCP analysis." % (1000 * COPY_WINDOW))
        if self.undecoded:
            add("WARNING", "capture.undecoded",
                "%d of %d packet(s) could not be decoded" % (self.undecoded, self.packets),
                "Their link type or protocol is not supported, so nothing inside "
                "them was judged.")
        if self.cut:
            add("INFO", "capture.cut_short", "%d packet(s) were captured only in part" % self.cut,
                "The capture used a small snap length, or frames are damaged. "
                "TCP lengths are taken from the IP header, so loss analysis still "
                "holds; names and other content beyond the cut are unknown.")
        if self.untracked:
            add("WARNING", "capture.untracked",
                "%d item(s) were not tracked because a table was full" % self.untracked,
                "A very busy network, or a flood sent on purpose, filled the "
                "analysis tables. Every count is a lower bound and a missing "
                "finding proves nothing for this capture.")

        order = {"PROBLEM": 0, "WARNING": 1, "INFO": 2}
        findings.sort(key=lambda f: order[f["severity"]])

        def timing(values):
            if not values:
                return None
            return {"count": len(values), "min_ms": round(1000 * min(values), 3),
                    "median_ms": round(1000 * statistics.median(values), 3),
                    "max_ms": round(1000 * max(values), 3)}

        top_flows = sorted(self.flows.values(), key=lambda f: (-sum(f.bytes), f.a, f.b))[:10]
        return {
            "capture": {"packets": self.packets, "bytes": self.bytes,
                        "seconds": round(max(0.0, last - (self.first or 0.0)), 6),
                        "duplicate_frames": self.copies, "undecoded": self.undecoded,
                        "cut_short": self.cut, "untracked": self.untracked},
            "findings": findings,
            "protocols": {k: {"packets": v[0], "bytes": v[1]} for k, v in self.protos.items()},
            "talkers": sorted(
                [{"address": k, "packets": v[0], "bytes": v[1], "estimate": False} for k, v in self.talkers.items()]
                + [{"address": k, "packets": 0, "bytes": v, "estimate": True} for k, v in self.heavy.items()],
                key=lambda t: (-t["bytes"], t["address"]))[:10],
            "conversations": [{"proto": f.proto, "name": f.name(), "packets": sum(f.pkts),
                               "bytes": sum(f.bytes),
                               "seconds": round(max(0.0, f.last - f.first), 6)} for f in top_flows],
            "tcp": dict(tcp, handshake=timing(self.rtts)),
            "dns": {"questions": self.dns_q, "answers": self.dns_r, "timing": timing(self.dns_rtts)},
            "ping": timing(self.echo_rtts),
            "traffic": {
                "seconds_with_traffic": len(rows), "flood_threshold_pps": self.flood_pps,
                "peak_bits_per_second": peak[0], "peak_packets_per_second": max([r[1] for r in rows] or [0]),
                "peak_at": None if peak[2] is None else peak[2] - start,
                "mean_bits_per_second": int(self.bytes * 8 / max(last - (self.first or 0.0), 1.0)),
                "windows": [[r[0] - start] + r[1:] for r in rows[-3600:]],
                "top_ports": [{"proto": k[0], "port": k[1], "packets": v} for k, v in
                              sorted(self.ports.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
                "floods": [dict(v, kind=k) for k, v in sorted(floods.items())],
            },
        }


def render_diagnosis(rep):
    cap = rep["capture"]
    out = ["", "== Troubleshooting report ==",
           "Analysed %d packets, %d bytes, spanning %.3f s" % (
               cap["packets"], cap["bytes"], cap["seconds"])]
    for f in rep["findings"]:
        out.append("[%s] %s" % (f["severity"], f["title"]))
        out.append("    " + f["why"])
        out.extend("    - " + item for item in f["items"])
    if cap["packets"] == 0:
        out.append("NOTHING WAS ANALYSED: no packet was captured or none passed the "
                   "filters, so this report says nothing about the network.")
    elif not any(f["severity"] != "INFO" for f in rep["findings"]):
        out.append("No problem found in the analysed packets.")
    out.append("Checked: TCP connection setup, resets, retransmission, windows and "
               "handshake time; DNS answers and timing; ICMP errors and ping; ARP; "
               "DHCP; plaintext TLS alerts; HTTP status.")
    out.append("Limits: only captured packets that passed the filters are judged; "
               "encrypted content and DNS over TCP or HTTPS are not inspected; "
               "any host on the network can forge the packets these findings rest on.")
    return "\n".join(out)


def render_stats(rep):
    out = ["", "== Statistics =="]
    out.append("Protocols:")
    for name, v in sorted(rep["protocols"].items(), key=lambda kv: (-kv[1]["bytes"], kv[0])):
        out.append("    %-7s %8d packets %11d bytes" % (name, v["packets"], v["bytes"]))
    out.append("Top senders:")
    for t in rep["talkers"]:
        if t["estimate"]:
            out.append("    %-40s at most %11d bytes (estimate: the sender table was full)" % (t["address"], t["bytes"]))
        else:
            out.append("    %-40s %8d packets %11d bytes" % (t["address"], t["packets"], t["bytes"]))
    out.append("Top conversations:")
    for c in rep["conversations"]:
        out.append("    %s %-48s %6d packets %10d bytes %9.3f s" % (
            c["proto"], c["name"], c["packets"], c["bytes"], c["seconds"]))
    t = rep["tcp"]
    out.append("TCP: %d connections, %d data segments, %d retransmitted, %d out of "
               "order, %d duplicate ACKs, %d zero windows, %d resets" % (
                   t["connections"], t["data_segments"], t["retransmissions"],
                   t["out_of_order"], t["duplicate_acks"], t["zero_windows"], t["resets"]))
    for label, timing in (("TCP handshake", t["handshake"]),
                          ("DNS answer", rep["dns"]["timing"]), ("Ping", rep["ping"])):
        if timing:
            out.append("%s time: min %.1f ms, median %.1f ms, max %.1f ms (%d measured)" % (
                label, timing["min_ms"], timing["median_ms"], timing["max_ms"], timing["count"]))
    out.append("DNS: %d questions, %d answers" % (rep["dns"]["questions"], rep["dns"]["answers"]))
    t = rep["traffic"]
    if t["windows"]:
        out.append("Bandwidth: mean %s, peak %s (%d packets/s) at T+%d s" % (
            human_rate(t["mean_bits_per_second"]), human_rate(t["peak_bits_per_second"]),
            t["peak_packets_per_second"], t["peak_at"] or 0))
        out.append("Packets per second, last %d s with traffic: |%s| (each character one second, "
                   "scaled to the peak)" % (min(60, len(t["windows"])), sparkline([w[1] for w in t["windows"][-60:]])))
        out.append("Top ports: " + ", ".join("%s/%d %d packets" % (p["proto"], p["port"], p["packets"])
                                             for p in t["top_ports"][:8]))
    return "\n".join(out)


def format_second(s, mode="abs", first=None):
    """One closed second of traffic as a line."""
    if mode == "epoch":
        when = "%d" % s["second"]
    elif mode == "rel":
        when = "T+%d" % (s["second"] - (first if first is not None else s["second"]))
    else:
        when = format_time(float(s["second"]), "abs")[:8]
    top_source = "%s (%d)" % tuple(s["top_sources"][0]) if s["top_sources"] else "-"
    top_port = "%s/%d (%d)" % tuple(s["top_ports"][0]) if s["top_ports"] else "-"
    state = s["severity"] if s["severity"] == "NORMAL" else "%s %s" % (s["severity"], s["kind"])
    return ("%s  %s  %d pkt/s  tcp %d%% udp %d%% icmp %d%% other %d%%  sources %d  top source %s  top port %s  %s" % (
        when, human_rate(s["bps"]), s["pps"], s["tcp_pct"], s["udp_pct"], s["icmp_pct"], s["other_pct"],
        s["sources"], top_source, top_port, state))


def render_dashboard(history, title):
    """A full-screen text panel built from the last seconds of traffic."""
    now = history[-1]
    bar = lambda pct: "#" * (pct * 30 // 100)
    out = ["%s   %s, %d packets/s, peak %s" % (title, human_rate(now["bps"]), now["pps"], human_rate(now["peak_bps"])),
           "",
           "Packets per second, last %d s (each character one second, scaled to the highest)" % len(history),
           "|%s|" % sparkline([h["pps"] for h in history]), ""]
    for name in ("tcp", "udp", "icmp", "other"):
        out.append("%-6s %3d%% %s" % (name, now[name + "_pct"], bar(now[name + "_pct"])))
    out += ["", "%d source address(es), average packet %d bytes" % (now["sources"], now["avg_packet"]), "",
            "%-44s %s" % ("Top sources (packets)", "Top ports (packets)")]
    for i in range(5):
        left = "%-36s %6d" % tuple(now["top_sources"][i]) if i < len(now["top_sources"]) else ""
        right = "%s/%-6d %6d" % tuple(now["top_ports"][i]) if i < len(now["top_ports"]) else ""
        out.append("%-44s %s" % (left, right))
    state = "NORMAL: no flood" if now["severity"] == "NORMAL" else "%s: %s" % (now["severity"], now["kind"])
    out += ["", "Status  " + state]
    return "\n".join(out)


def human_rate(bits):
    for unit, size in (("Gbit/s", 1e9), ("Mbit/s", 1e6), ("kbit/s", 1e3)):
        if bits >= size:
            return "%.2f %s" % (bits / size, unit)
    return "%d bit/s" % bits


def sparkline(values):
    marks = " .:-=+*#%@"
    top = max(values) if values else 0
    if top <= 0:
        return " " * len(values)
    return "".join(marks[min(9, int(v * 9.999 / top))] if v else " " for v in values)


def render_dot(rep_flows):
    """Who talks to whom: one edge per pair of hosts, labelled with bytes."""
    pairs = {}
    for f in rep_flows:
        key = tuple(sorted((f.a[0], f.b[0])))
        pairs[key] = pairs.get(key, 0) + sum(f.bytes)

    def q(text):
        return '"%s"' % str(text).replace("\\", "\\\\").replace('"', '\\"')
    out = ["graph conversations {", "  node [shape=box];"]
    for (a, b), size in sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0])):
        width = 1 + min(6, len(str(size)) - 2 if size >= 100 else 0)
        out.append("  %s -- %s [label=%s, penwidth=%d];" % (q(a), q(b), q("%d bytes" % size), width))
    out.append("}")
    return "\n".join(out)


def csv_safe(value):
    """A cell that a spreadsheet would run as a formula gets a leading quote."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def flow_rows(flows):
    rows = [["protocol", "address_a", "port_a", "address_b", "port_b", "packets_a_to_b",
             "packets_b_to_a", "bytes_a_to_b", "bytes_b_to_a", "first_seen", "last_seen",
             "seconds", "tcp_state"]]
    for f in sorted(flows, key=lambda f: (-sum(f.bytes), f.a, f.b)):
        state = ""
        if f.proto == "tcp":
            state = ("refused" if f.refused else "reset" if f.rst else "established" if f.est
                     else "no answer" if f.syn_ts is not None and f.synack_ts is None else "open")
        rows.append([f.proto, csv_safe(f.a[0]), f.a[1], csv_safe(f.b[0]), f.b[1], f.pkts[0], f.pkts[1],
                     f.bytes[0], f.bytes[1], "%.6f" % f.first, "%.6f" % f.last,
                     "%.6f" % max(0.0, f.last - f.first), state])
    return rows


HTML_STYLE = """
:root{color-scheme:light dark;--surface:#ffffff;--page:#f9f9f9;--ink:#191919;--ink2:#666666;
--grid:#e7e7e7;--axis:#c2c2c2;--series:#257de0;--border:rgba(11,11,11,0.10);
--good:#0aac23;--warning:#fbb315;--critical:#dc3c3d}
@media (prefers-color-scheme:dark){:root{--surface:#191919;--page:#0b0b0b;--ink:#efefef;
--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--series:#338ced;--border:rgba(255,255,255,0.10)}}
*{box-sizing:border-box}
body{margin:0;padding:16px;background:var(--page);color:var(--ink);
font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:960px;margin:0 auto;display:grid;gap:16px;grid-template-columns:minmax(0,1fr)}
h1{font-size:20px;margin:0}h2{font-size:15px;margin:0 0 8px}
.sub{color:var(--ink2);margin:2px 0 0}
section{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px;min-width:0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px}
.tile .label{color:var(--ink2);font-size:12px}.tile .value{font-size:18px;font-weight:600;white-space:nowrap}
svg{display:block;width:100%;min-width:560px;height:auto}
svg text{fill:var(--ink2);font-size:11px;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:4px 12px 4px 0;border-bottom:1px solid var(--grid);white-space:nowrap}
th{color:var(--ink2);font-weight:500;font-size:12px}td.num,th.num{text-align:right}
.bars{display:grid;grid-template-columns:max-content minmax(0,1fr) max-content;gap:6px 10px;align-items:center}
.bars .track{height:16px}.bars .fill{height:16px;min-width:2px;background:var(--series);border-radius:0 4px 4px 0}
.bars .v{color:var(--ink2);font-variant-numeric:tabular-nums}
.finding{padding:8px 0;border-bottom:1px solid var(--grid)}.finding:last-child{border-bottom:0}
.sev{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.finding p{margin:4px 0;color:var(--ink2)}.finding ul{margin:4px 0 0 18px;padding:0}
details summary{cursor:pointer;color:var(--ink2);margin-top:8px}
"""


def render_html(rep, title):
    """A self-contained page: no script, no outside resources."""
    e = html.escape
    cap, t = rep["capture"], rep["traffic"]
    out = ['<!DOCTYPE html>', '<html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           '<title>%s</title><style>%s</style></head><body><main>' % (e(title), HTML_STYLE),
           '<header><h1>%s</h1><p class="sub">%d packets, %d bytes, spanning %.3f s</p></header>' % (
               e(title), cap["packets"], cap["bytes"], cap["seconds"])]
    tiles = [("Packets", "%d" % cap["packets"]), ("Mean rate", human_rate(t["mean_bits_per_second"])),
             ("Peak rate", human_rate(t["peak_bits_per_second"])),
             ("Peak packets per second", "%d" % t["peak_packets_per_second"]),
             ("TCP connections", "%d" % rep["tcp"]["connections"]),
             ("Problems found", "%d" % sum(1 for f in rep["findings"] if f["severity"] == "PROBLEM"))]
    out.append('<div class="tiles">%s</div>' % "".join(
        '<div class="tile"><div class="label">%s</div><div class="value">%s</div></div>' % (e(a), e(b))
        for a, b in tiles))

    # bit rate over time: one series, so no legend; gaps without traffic are zero
    windows = t["windows"]
    out.append('<section><h2>Bit rate over time</h2>')
    if windows:
        span = windows[-1][0] + 1
        step = max(1, -(-span // 600))
        bins = [0] * (-(-span // step))
        for w in windows:
            bins[w[0] // step] += w[2] * 8
        series = [b / float(step) for b in bins]
        top = max(series) or 1.0
        mag = 10 ** (len(str(int(top))) - 1)
        ceiling = next(m * mag for m in (1, 2, 4, 6, 8, 10) if m * mag >= top)
        left, right, upper, lower, wd, ht = 88, 14, 10, 24, 720, 220
        pw, ph = wd - left - right, ht - upper - lower
        def x(i):
            return left + (pw * i / float(max(len(series) - 1, 1)) if len(series) > 1 else pw / 2.0)
        def y(v):
            return upper + ph - ph * v / ceiling
        svg = ['<svg viewBox="0 0 %d %d" role="img" aria-label="Bit rate over time">' % (wd, ht)]
        for k in range(5):
            gy = y(ceiling * k / 4.0)
            svg.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="var(--%s)" stroke-width="1"/>' % (
                left, gy, wd - right, gy, "axis" if k == 0 else "grid"))
            svg.append('<text x="%d" y="%.1f" text-anchor="end">%s</text>' % (left - 6, gy + 4, e(human_rate(ceiling * k / 4.0))))
        pts = " ".join("%.1f,%.1f" % (x(i), y(v)) for i, v in enumerate(series))
        if len(series) > 1:
            svg.append('<polygon points="%.1f,%.1f %s %.1f,%.1f" fill="var(--series)" fill-opacity="0.10"/>' % (
                x(0), y(0), pts, x(len(series) - 1), y(0)))
            svg.append('<polyline points="%s" fill="none" stroke="var(--series)" stroke-width="2" '
                       'stroke-linejoin="round" stroke-linecap="round"/>' % pts)
        else:
            svg.append('<circle cx="%.1f" cy="%.1f" r="4" fill="var(--series)" stroke="var(--surface)" stroke-width="2"/>' % (x(0), y(series[0])))
        band = pw / float(max(len(series), 1))
        for i, v in enumerate(series):  # hover targets, wider than the mark
            svg.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="transparent"><title>T+%d s: %s</title></rect>' % (
                x(i) - band / 2.0, upper, band, ph, i * step, e(human_rate(v))))
        for i in sorted(set((0, len(series) // 2, len(series) - 1))):
            anchor = "start" if i == 0 else "end" if i == len(series) - 1 and len(series) > 1 else "middle"
            svg.append('<text x="%.1f" y="%d" text-anchor="%s">T+%d s</text>' % (x(i), ht - 6, anchor, i * step))
        svg.append("</svg>")
        out.append('<div class="scroll">%s</div>' % "".join(svg))
        out.append('<details><summary>Table view (%d rows, %d s each)</summary><div class="scroll"><table>'
                   '<tr><th class="num">From</th><th class="num">Bit rate</th></tr>%s</table></div></details>' % (
                       len(series), step, "".join('<tr><td class="num">T+%d s</td><td class="num">%s</td></tr>' % (
                           i * step, e(human_rate(v))) for i, v in enumerate(series))))
    else:
        out.append('<p class="sub">No packets were analysed.</p>')
    out.append("</section>")

    protos = sorted(rep["protocols"].items(), key=lambda kv: (-kv[1]["bytes"], kv[0]))
    if len(protos) > 8:
        rest = protos[7:]
        protos = protos[:7] + [("Other", {"bytes": sum(v["bytes"] for _k, v in rest),
                                          "packets": sum(v["packets"] for _k, v in rest)})]
    most = max([v["bytes"] for _k, v in protos] or [1]) or 1
    out.append('<section><h2>Bytes by protocol</h2><div class="bars">%s</div></section>' % "".join(
        '<div>%s</div><div class="track"><div class="fill" style="width:%.2f%%" title="%s: %d bytes in %d packets"></div></div>'
        '<div class="v">%d bytes</div>' % (e(k), 100.0 * v["bytes"] / most, e(k), v["bytes"], v["packets"], v["bytes"])
        for k, v in protos))

    def table(heading, head, rows):
        cells = "".join("<th%s>%s</th>" % (' class="num"' if num else "", e(h)) for h, num in head)
        body = "".join("<tr>%s</tr>" % "".join("<td%s>%s</td>" % (' class="num"' if head[i][1] else "", e(str(c)))
                                               for i, c in enumerate(r)) for r in rows)
        return '<section><h2>%s</h2><div class="scroll"><table><tr>%s</tr>%s</table></div></section>' % (
            e(heading), cells, body or '<tr><td colspan="%d">none</td></tr>' % len(head))

    out.append(table("Top senders", [("Address", 0), ("Packets", 1), ("Bytes", 1)],
                     [[x["address"] + (" (estimate, at most)" if x["estimate"] else ""),
                       "-" if x["estimate"] else x["packets"], x["bytes"]] for x in rep["talkers"]]))
    out.append(table("Top conversations", [("Protocol", 0), ("Endpoints", 0), ("Packets", 1), ("Bytes", 1), ("Seconds", 1)],
                     [[c["proto"], c["name"], c["packets"], c["bytes"], "%.3f" % c["seconds"]] for c in rep["conversations"]]))
    out.append(table("Top ports", [("Protocol", 0), ("Port", 1), ("Packets", 1)],
                     [[p["proto"], p["port"], p["packets"]] for p in t["top_ports"]]))
    colour = {"PROBLEM": "critical", "WARNING": "warning", "INFO": "good"}
    mark = {"PROBLEM": "Problem", "WARNING": "Warning", "INFO": "Note"}
    out.append('<section><h2>Findings</h2>')
    if not rep["findings"]:
        out.append('<p class="sub">%s</p>' % ("Nothing was analysed." if not cap["packets"] else "No finding in the analysed packets."))
    for f in rep["findings"]:
        out.append('<div class="finding"><span class="sev"><span class="dot" style="background:var(--%s)"></span>%s</span> '
                   '<strong>%s</strong><p>%s</p>%s</div>' % (
                       colour[f["severity"]], mark[f["severity"]], e(f["title"]), e(f["why"]),
                       "<ul>%s</ul>" % "".join("<li>%s</li>" % e(i) for i in f["items"]) if f["items"] else ""))
    out.append("</section></main></body></html>")
    return "\n".join(out)


def write_new(path, text):
    with open(path, "x", encoding="utf-8", newline="\n") as fh:
        fh.write(text + "\n")


class LsaLog(object):
    """Writes each new Router LSA as one JSON line: the history that
    nettopo.py replays. A copy of an LSA already written is skipped."""

    def __init__(self, path):
        self.path, self.fh, self.newest, self.written, self.skipped = path, None, {}, 0, 0

    def add(self, ts, area, lsa):
        key = (lsa["router"], area)
        seq = lsa["seq"] - (1 << 32) if lsa["seq"] >= (1 << 31) else lsa["seq"]  # sequence numbers are signed
        mark = (seq, lsa["age"] >= 3600)
        old = self.newest.get(key)
        if old is not None and (old == mark or seq < old[0]):
            return
        if old is None and len(self.newest) >= 100000:
            self.skipped += 1
            return
        self.newest[key] = mark
        if self.fh is None:
            self.fh = open(self.path, "x", encoding="ascii", newline="\n")
        self.fh.write(json.dumps({"ts": round(ts, 6), "router": lsa["router"], "area": area,
                                  "age": lsa["age"], "seq": lsa["seq"], "links": lsa["links"]},
                                 sort_keys=True) + "\n")
        self.written += 1

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None


# -------------------------------------------------------------- formatting

def split_ts(ts):
    sec = int(ts)
    usec = int(round((ts - sec) * 1e6))
    if usec >= 1000000:
        sec, usec = sec + 1, usec - 1000000
    return sec, usec


def describe(pkt):
    text = "%-6s %s -> %s %s" % (pkt["proto"], endpoint(pkt["src"], pkt["sport"]),
                                 endpoint(pkt["dst"], pkt["dport"]), pkt["info"])
    if "tunnel" in pkt:
        text += " (inside tunnel %s)" % pkt["tunnel"]
    return text


def format_time(ts, mode="abs", first=None):
    if mode == "rel":
        return "%11.6f" % (ts - (first if first is not None else ts))
    sec, usec = split_ts(ts)
    if mode == "abs":
        try:
            return "%s.%06d" % (time.strftime("%H:%M:%S", time.localtime(sec)), usec)
        except (OverflowError, OSError, ValueError):
            pass  # silent-ok: the platform clock cannot convert it, the raw number is printed below
    return "%d.%06d" % (sec, usec)


def format_ladder(when, pkt, left):
    """One packet as an arrow between two fixed sides, so a conversation
    reads as an exchange."""
    a, b = endpoint(pkt["src"], pkt["sport"]), endpoint(pkt["dst"], pkt["dport"])
    label = ("%s %s" % (pkt["proto"], pkt["info"])).strip()[:100]
    if pkt["src"] == left:
        return "%s %s --[%s]--> %s" % (when, a, label, b)
    return "%s %s <--[%s]-- %s" % (when, b, label, a)


def format_line(ts, pkt, mode="abs", first=None):
    return "%s %s" % (format_time(ts, mode, first), describe(pkt))


def hexdump(data):
    rows = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        rows.append("    %04x  %-47s  %s" % (
            off, " ".join("%02x" % b for b in chunk), printable(chunk)))
    return "\n".join(rows)


def matches(pkt, proto, host, port):
    """host must already be in canonical form (ipaddress .compressed)."""
    if proto and proto not in pkt["layers"]:
        return False
    if host and host not in (pkt["src"], pkt["dst"]) and host not in pkt.get("outer", ()):
        return False
    if port is not None and port not in (pkt["sport"], pkt["dport"]):
        return False
    return True


# ------------------------------------------------------------ capture files

def read_capture(path):
    """Yield (timestamp, linktype, bytes) for each packet of a pcap or pcapng
    file. Raises PcapError for a missing, empty, unrecognised or damaged file."""
    if path == "-":
        for item in read_stream(sys.stdin.buffer, "standard input"):
            yield item
        return
    try:
        fh = open(path, "rb")
    except OSError as exc:
        raise PcapError("cannot open %s: %s" % (path, exc.strerror or exc))
    with fh:
        for item in read_stream(fh, path):
            yield item


def read_stream(fh, path):
    """The same for an open binary stream, which may be a pipe: it is only
    ever read forward."""
    try:
        magic = fh.read(4)
        if not magic:
            raise PcapError("%s is empty" % path)
        reader = _read_pcapng if magic == b"\x0a\x0d\x0d\x0a" else _read_pcap
        count = 0
        for item in reader(fh, path, magic):
            count += 1
            yield item
        if count == 0:
            raise PcapError("%s holds no packets" % path)
    except OSError as exc:
        raise PcapError("cannot read %s: %s" % (path, exc.strerror or exc))


def _read_pcap(fh, path, magic4):
    head = magic4 + fh.read(20)
    if len(head) < 24:
        raise PcapError("%s is too short to be a capture file" % path)
    for endian in "<>":
        magic = struct.unpack(endian + "I", head[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            break
    else:
        raise PcapError("%s is not a pcap or pcapng file (unknown magic %s)"
                        % (path, head[:4].hex()))
    divisor = 1e9 if magic == 0xA1B23C4D else 1e6
    linktype = struct.unpack(endian + "I", head[20:24])[0] & 0x0FFFFFFF
    index = 0
    while True:
        rec = fh.read(16)
        if not rec:
            return
        index += 1
        if len(rec) < 16:
            raise PcapError("%s: record %d header is cut off" % (path, index))
        sec, frac, incl, orig = struct.unpack(endian + "IIII", rec)
        if incl > MAX_RECORD:
            raise PcapError("%s: record %d claims %d bytes, file is damaged"
                            % (path, index, incl))
        data = fh.read(incl)
        if len(data) < incl:
            raise PcapError("%s: record %d is cut off (%d of %d bytes)"
                            % (path, index, len(data), incl))
        yield sec + frac / divisor, linktype, frame(data, orig)


def _read_pcapng(fh, path, magic4):
    endian, ifaces, index = None, [], 0
    head = magic4 + fh.read(4)
    while head:
        index += 1
        where = "%s: block %d" % (path, index)
        if len(head) < 8:
            raise PcapError("%s header is cut off" % where)
        section = head[:4] == b"\x0a\x0d\x0d\x0a"
        if section:
            order = fh.read(4)
            if order == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif order == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("%s has no valid byte-order mark, file is damaged" % where)
            ifaces = []
        elif endian is None:
            raise PcapError("%s: no section header at the start" % path)
        btype, total = struct.unpack(endian + "II", head)
        if total < (28 if section else 12) or total % 4 or total > MAX_RECORD:
            raise PcapError("%s has impossible length %d, file is damaged" % (where, total))
        want = total - (16 if section else 12)
        body = fh.read(want)
        tail = fh.read(4)
        if len(body) < want or len(tail) < 4:
            raise PcapError("%s is cut off" % where)
        if struct.unpack(endian + "I", tail)[0] != total:
            raise PcapError("%s: closing length does not match, file is damaged" % where)
        if section:
            pass
        elif btype == 1:  # interface description
            if len(body) < 8:
                raise PcapError("%s: interface description too short" % where)
            units, off, shift = 10 ** 6, 8, 0
            while off + 4 <= len(body):
                code, size = struct.unpack(endian + "HH", body[off:off + 4])
                if code == 0:
                    break
                if code == 9 and size == 1 and off + 5 <= len(body):
                    raw = body[off + 4]
                    units = 2 ** (raw & 0x7F) if raw & 0x80 else 10 ** raw
                elif code == 14 and size == 8 and off + 12 <= len(body):  # seconds to add to every timestamp
                    shift = struct.unpack(endian + "q", body[off + 4:off + 12])[0]
                off += 4 + size + (-size % 4)
            if len(ifaces) >= 4096:
                raise PcapError("%s: more than 4096 interfaces described, file is damaged" % where)
            ifaces.append((struct.unpack(endian + "H", body[:2])[0], units, shift,
                           struct.unpack(endian + "I", body[4:8])[0]))
        elif btype in (6, 2):  # enhanced packet, and the obsolete packet block
            if len(body) < 20:
                raise PcapError("%s: packet block too short" % where)
            if btype == 6:
                iface, high, low, cap = struct.unpack(endian + "IIII", body[:16])
            else:
                iface, _drops, high, low, cap = struct.unpack(endian + "HHIII", body[:16])
            if iface >= len(ifaces):
                raise PcapError("%s refers to interface %d, which the file never "
                                "describes" % (where, iface))
            if cap > len(body) - 20:
                raise PcapError("%s claims %d packet bytes but holds %d"
                                % (where, cap, len(body) - 20))
            linktype, units, shift, _snap = ifaces[iface]
            orig = struct.unpack(endian + "I", body[16:20])[0]
            yield shift + ((high << 32) | low) / units, linktype, frame(body[20:20 + cap], orig)
        elif btype == 3:  # simple packet: no timestamp, first interface
            if len(body) < 4 or not ifaces:
                raise PcapError("%s: simple packet without a described interface" % where)
            orig = struct.unpack(endian + "I", body[:4])[0]
            cap = min(orig, ifaces[0][3] or orig, len(body) - 4)
            yield 0.0, ifaces[0][0], frame(body[4:4 + cap], orig)
        # every other block type (name resolution, statistics, secrets,
        # custom) carries no packets and is passed over
        head = fh.read(8)


class PcapWriter:
    """Writes a little-endian microsecond pcap. The file is created on the
    first packet and never replaces an existing file."""

    def __init__(self, path):
        self.path, self.fh, self.linktype = path, None, None
        self.written = self.size = 0

    def write(self, ts, linktype, data):
        """Return None on success, or the reason the packet cannot be stored."""
        sec, usec = split_ts(ts)
        if not 0 <= sec <= M32:
            return "its timestamp does not fit the pcap format"
        if not 0 <= linktype <= 0xFFFF:
            return "its link type is unknown"
        if self.fh is None:
            self.fh = open(self.path, "xb")
            self.linktype = linktype
            self.fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                      262144, linktype))
            self.fh.flush()
            self.size = 24
            # some names open without error yet store nothing (the null
            # device, also under names such as nul.pcap on Windows)
            if not os.path.isfile(self.path):
                self.fh.close()
                self.fh = None
                raise PcapError("%s is a device, not a file: nothing can be stored there" % self.path)
        elif linktype != self.linktype:
            return ("link type %d differs from the file's link type %d"
                    % (linktype, self.linktype))
        self.fh.write(struct.pack("<IIII", sec, usec, len(data), min(getattr(data, "wire", len(data)), M32)))
        self.fh.write(data)
        self.written += 1
        self.size += 16 + len(data)
        return None

    def close(self):
        """Close the file. Returns None, or what went wrong with the stored data."""
        if self.fh is None:
            return None
        self.fh.close()
        self.fh = None
        try:
            stored = os.path.getsize(self.path)
        except OSError as exc:
            return "%s is gone after writing (%s)" % (self.path, exc.strerror or exc)
        if stored != self.size:
            return "%s holds %d bytes, %d were written" % (self.path, stored, self.size)
        return None


class PcapngWriter(object):
    """Writes pcapng, little-endian, microsecond timestamps. One file can
    hold frames of several link types; each gets its own interface block. A
    statistics block per interface closes the file. Never replaces a file."""

    def __init__(self, path):
        self.path, self.fh, self.ifaces, self.counts = path, None, {}, []
        self.written = self.size = self.last = 0

    def _block(self, kind, body):
        body += bytes(-len(body) % 4)
        total = len(body) + 12
        self.fh.write(struct.pack("<II", kind, total) + body + struct.pack("<I", total))
        self.size += total

    def write(self, ts, linktype, data):
        """Return None on success, or the reason the packet cannot be stored."""
        micro = int(round(ts * 1e6))
        if not 0 <= micro < 1 << 64:
            return "its timestamp does not fit the pcapng format"
        if not 0 <= linktype <= 0xFFFF:
            return "its link type is unknown"
        if linktype not in self.ifaces and len(self.ifaces) >= 4096:
            return "the file already describes 4096 link types"
        if self.fh is None:
            self.fh = open(self.path, "xb")
            self._block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
            self.fh.flush()
            if not os.path.isfile(self.path):
                self.fh.close()
                self.fh = None
                raise PcapError("%s is a device, not a file: nothing can be stored there" % self.path)
        if linktype not in self.ifaces:
            self.ifaces[linktype] = len(self.ifaces)
            self.counts.append(0)
            self._block(1, struct.pack("<HHI", linktype, 0, 262144))
        ident = self.ifaces[linktype]
        self._block(6, struct.pack("<IIIII", ident, micro >> 32, micro & M32, len(data),
                                   min(getattr(data, "wire", len(data)), M32)) + data)
        self.counts[ident] += 1
        self.written += 1
        self.last = micro
        return None

    def close(self):
        """Close the file. Returns None, or what went wrong with the stored data."""
        if self.fh is None:
            return None
        for ident, count in enumerate(self.counts):
            # interface statistics: option 4 is the number of packets received, option 0 ends the list
            self._block(5, struct.pack("<III", ident, self.last >> 32, self.last & M32)
                        + struct.pack("<HHQ", 4, 8, count) + struct.pack("<HH", 0, 0))
        self.fh.close()
        self.fh = None
        try:
            stored = os.path.getsize(self.path)
        except OSError as exc:
            return "%s is gone after writing (%s)" % (self.path, exc.strerror or exc)
        if stored != self.size:
            return "%s holds %d bytes, %d were written" % (self.path, stored, self.size)
        return None


# ------------------------------------------------------------------ session

class Session:
    def __init__(self, proto=None, host=None, port=None, count=None,
                 hexdump_on=False, writer=None, out=None, err=None,
                 quiet=False, as_json=False, time_mode="abs", duration=None,
                 analyzer=None, ladder=False, lsa_log=None):
        self.proto, self.host, self.port = proto, host, port
        self.count, self.hexdump_on, self.writer = count, hexdump_on, writer
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        self.quiet, self.as_json, self.time_mode = quiet, as_json, time_mode
        self.duration, self.analyzer = duration, analyzer
        self.ladder, self.lsa_log = ladder, lsa_log
        self.monitor = None      # None, "lines" or "dashboard"
        self.seconds = collections.deque(maxlen=60)
        self.title = "capture"
        self.reasm = Reassembler()
        self.sides = {}
        self.first_ts = None
        self.seen = self.shown = self.left_out = 0
        self.by_proto = {}

    def handle(self, ts, linktype, data):
        """Process one frame. Returns True when the capture should stop."""
        if self.first_ts is None:
            self.first_ts = ts
        if self.duration is not None and ts - self.first_ts > self.duration:
            return True
        self.seen += 1
        pkt = decode(linktype, data, self.reasm, ts)
        if self.lsa_log and "ospf" in pkt:  # the topology history takes every LSA, whatever the filters
            for lsa in pkt["ospf"]["lsas"]:
                self.lsa_log.add(ts, pkt["ospf"]["area"], lsa)
        if not matches(pkt, self.proto, self.host, self.port):
            return False
        self.shown += 1
        self.by_proto[pkt["proto"]] = self.by_proto.get(pkt["proto"], 0) + 1
        if self.analyzer:
            self.analyzer.feed(ts, pkt, hash(data))
        if not self.quiet:
            if self.as_json:
                row = {"type": "packet", "ts": round(ts, 6), "proto": pkt["proto"],
                       "src": pkt["src"], "dst": pkt["dst"], "sport": pkt["sport"],
                       "dport": pkt["dport"], "len": pkt["len"], "info": pkt["info"]}
                if "tunnel" in pkt:
                    row["tunnel"] = pkt["tunnel"]
                if self.hexdump_on:
                    row["payload_hex"] = pkt["payload"].hex()
                emit(json.dumps(row), self.out)
            else:
                if self.ladder:
                    pair = frozenset((pkt["src"], pkt["dst"]))
                    if pair not in self.sides and len(self.sides) < 10000:
                        self.sides[pair] = pkt["src"]
                    left = self.sides.get(pair, min(pkt["src"], pkt["dst"]))
                    emit(format_ladder(format_time(ts, self.time_mode, self.first_ts), pkt, left), self.out)
                else:
                    emit(format_line(ts, pkt, self.time_mode, self.first_ts), self.out)
                if self.hexdump_on and pkt["payload"]:
                    emit(hexdump(pkt["payload"]), self.out)
        if self.writer:
            reason = self.writer.write(ts, linktype, data)
            if reason:
                self.left_out += 1
                print("note: packet %d left out of %s: %s"
                      % (self.seen, self.writer.path, reason), file=self.err)
        return self.count is not None and self.shown >= self.count

    def on_second(self, s):
        """Receives each closed one-second window from the analyzer."""
        if self.monitor is None:
            return
        if self.as_json:
            emit(json.dumps(dict(s, type="second"), sort_keys=True), self.out)
        elif self.monitor == "dashboard":
            if self.seconds:
                idle = {k: ([] if isinstance(v, list) else 0 if isinstance(v, int) else v) for k, v in s.items()}
                for gap in range(self.seconds[-1]["second"] + 1, min(s["second"], self.seconds[-1]["second"] + 60)):
                    self.seconds.append(dict(idle, second=gap, severity="NORMAL", kind=""))
            self.seconds.append(s)
            emit("\x1b[H\x1b[2J" + render_dashboard(list(self.seconds), self.title), self.out)
        else:
            if not self.seconds:
                self.seconds.append(s)
            emit(format_second(s, self.time_mode, self.seconds[0]["second"]), self.out)

    def summary(self, trouble=None):
        if self.reasm.dropped:
            print("note: %d fragmented datagram(s) were never completed or had overlapping "
                  "fragments, and were not decoded" % self.reasm.dropped, file=self.err)
        if self.lsa_log:
            if self.lsa_log.written:
                print("%d router LSA(s) written to %s" % (self.lsa_log.written, self.lsa_log.path), file=self.err)
            else:
                print("no OSPF router LSA was seen, %s was not created" % self.lsa_log.path, file=self.err)
            if self.lsa_log.skipped:
                print("note: %d LSA(s) left out of %s: more than 100000 routers"
                      % (self.lsa_log.skipped, self.lsa_log.path), file=self.err)
        parts = ", ".join("%s=%d" % kv for kv in sorted(self.by_proto.items()))
        print("%d of %d packets shown%s" % (self.shown, self.seen,
                                            " (" + parts + ")" if parts else ""),
              file=self.err)
        if self.writer:
            if trouble:
                print("NOT STORED: " + trouble, file=self.err)
            elif self.writer.written:
                print("%d packets written to %s" % (self.writer.written,
                                                    self.writer.path), file=self.err)
            else:
                print("no packet was stored, %s was not created" % self.writer.path,
                      file=self.err)


# ------------------------------------------------------------- live capture

def _load_scapy():
    import logging
    import warnings
    # scapy prints start-up warnings unrelated to capture (optional data
    # files, deprecated ciphers in its IPsec layer); real failures still raise
    logging.getLogger("scapy").setLevel(logging.ERROR)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import scapy.all as scapy_all
    except ImportError:
        raise PcapError("live capture needs scapy (pip install scapy) and, on "
                        "Windows, the Npcap driver; capture files work without them")
    return scapy_all


def list_interfaces(out):
    sc = _load_scapy()
    rows = sorted(sc.conf.ifaces.values(), key=lambda i: str(i.name))
    if not rows:
        raise PcapError("no capture interface found (is Npcap installed?)")
    for iface in rows:
        print("%-36s %-16s %-18s %s" % (iface.name, iface.ip or "-",
                                        iface.mac or "-", iface.description or ""),
              file=out)


def capture_live(iface, session, bpf=None, duration=None):
    sc = _load_scapy()
    state = {"done": False}

    def on_packet(p):
        try:
            linktype = sc.conf.l2types.layer2num[type(p)]
        except KeyError:
            linktype = -1  # decode() reports it as an unsupported link type
        raw = getattr(p, "original", None) or bytes(p)
        state["done"] = session.handle(float(p.time), linktype, frame(raw, getattr(p, "wirelen", None)))

    options = {"iface": iface, "prn": on_packet, "store": False,
               "stop_filter": lambda p: state["done"]}
    if bpf:
        # scapy only logs a filter that does not compile and then captures
        # everything, so the expression is compiled here first and a bad one stops the run
        try:
            from scapy.arch.common import compile_filter
            compile_filter(bpf, iface=iface)
        except (ImportError, OSError, ValueError, sc.Scapy_Exception) as exc:
            raise PcapError("the --bpf expression %r was not accepted: %s" % (bpf, exc))
        options["filter"] = bpf
    if duration:
        options["timeout"] = duration
    try:
        sc.sniff(**options)
    except (OSError, ValueError, sc.Scapy_Exception) as exc:
        raise PcapError("capture failed on %s: %s (check the name with --list "
                        "and the --bpf expression; an elevated terminal may be "
                        "required)" % (iface or "the default interface", exc))


RE_REMOTE_NAME = re.compile(r"^[A-Za-z0-9._%:\[\]-]+$")


def remote_command(target, iface="any", bpf=None, port=22, sudo=False):
    """The ssh argument list that runs tcpdump on another machine and sends
    the packets back on standard output. The ssh session itself is kept out
    of the capture, or it would record its own traffic without end."""
    user, at, host = target.rpartition("@")
    for part in ([user] if at else []) + [host]:
        if not part or part.startswith("-") or not RE_REMOTE_NAME.match(part):
            raise ValueError("%r is not a usable [user@]host" % target)
    if iface.startswith("-") or not re.match(r"^[A-Za-z0-9._:-]+$", iface):
        raise ValueError("%r is not a usable interface name" % iface)
    if bpf is not None and any(not 32 <= ord(c) < 127 for c in bpf):
        raise ValueError("the filter holds characters that are not printable ASCII")
    expr = "not tcp port %d" % port
    if bpf:
        expr = "(%s) and %s" % (bpf, expr)
    remote = "%stcpdump -U -n -s 0 -w - -i %s %s" % ("sudo -n " if sudo else "", shlex.quote(iface), shlex.quote(expr))
    return ["ssh", "-o", "BatchMode=yes", "-T", "-p", str(port), target, remote]


def capture_remote(cmd, session):
    """Run the command and decode the capture stream it writes."""
    with tempfile.TemporaryFile() as errors:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errors, stdin=subprocess.DEVNULL)
        except OSError as exc:
            raise PcapError("cannot run %s: %s" % (cmd[0], exc.strerror or exc))
        try:
            for ts, linktype, data in read_stream(proc.stdout, "the remote capture"):
                if session.handle(ts, linktype, data):
                    break
        except PcapError as exc:
            proc.kill()
            proc.wait()
            errors.seek(0)
            said = printable(errors.read()[-300:]).strip()
            raise PcapError("%s%s" % (exc, " (the remote side said: %s)" % said if said else ""))
        finally:
            if proc.poll() is None:
                proc.kill()  # the process this function started, nothing else
            proc.wait()
            proc.stdout.close()


# ------------------------------------------------------------ active checks

def parse_target(text, default_port=443):
    """Split 'host', 'host:port', '[v6]', '[v6]:port' or a bare IPv6 address."""
    text = text.strip()
    host, port = text, None
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError("unbalanced brackets in %r" % text)
        port = rest[1:] or None
    elif text.count(":") == 1:
        host, port = text.split(":")
    if port is None:
        port = default_port
    else:
        if not (port.isascii() and port.isdigit()) or not 1 <= int(port) <= 65535:
            raise ValueError("port must be a number from 1 to 65535")
        port = int(port)
    if (not host or len(host) > 253 or host.startswith("-")
            or any(not 33 <= ord(c) < 127 for c in host)):
        raise ValueError("%r is not a usable host name or address" % host)
    return host, port


def classify_connect_error(exc):
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    return "unreachable"


def probe(host, port, out, tries=3, timeout=3.0):
    """Look the name up, then time TCP connects to each address. Returns True
    when at least one address accepted a connection."""
    print("Target %s, TCP port %d" % (host, port), file=out)
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        print("  Name lookup: FAILED after %.0f ms (%s)" % (
            1000 * (time.perf_counter() - started), printable(str(exc).encode("ascii", "replace"))), file=out)
        print("Verdict: the name does not resolve. Check the spelling, then the "
              "DNS server; a capture with --diagnose --proto dns shows whether "
              "the resolver answers.", file=out)
        return False
    took = 1000 * (time.perf_counter() - started)
    seen, addrs = set(), []
    for family, _type, _proto, _canon, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6) and sockaddr[0] not in seen:
            seen.add(sockaddr[0])
            addrs.append((family, sockaddr))
    print("  Name lookup: %d address(es) in %.0f ms" % (len(addrs), took), file=out)
    if len(addrs) > 4:
        print("  note: only the first 4 of %d addresses are tested" % len(addrs), file=out)
    results = {}
    for family, sockaddr in addrs[:4]:
        times, failure = [], None
        for _ in range(tries):
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            begin = time.perf_counter()
            try:
                sock.connect(sockaddr)
                times.append(1000 * (time.perf_counter() - begin))
            except OSError as exc:
                failure = (classify_connect_error(exc), exc.strerror or str(exc))
            finally:
                sock.close()
            if failure and failure[0] == "refused":
                break  # a refusal is an answer; repeating it adds nothing
        label = endpoint(sockaddr[0], port)
        if times:
            state = "ok"
            print("  %-40s connected %d of %d, min %.1f ms, mean %.1f ms, max %.1f ms" % (
                label, len(times), tries, min(times), sum(times) / len(times), max(times)), file=out)
        else:
            state = failure[0]
            text = {"refused": "REFUSED: the host answered with a reset",
                    "timeout": "NO ANSWER within %.1f s" % timeout,
                    "unreachable": "UNREACHABLE (%s)" % printable(failure[1].encode("ascii", "replace"))}[state]
            print("  %-40s %s" % (label, text), file=out)
        results[(family, sockaddr[0])] = state
    states = set(results.values())
    v4 = [s for (fam, _a), s in results.items() if fam == socket.AF_INET]
    v6 = [s for (fam, _a), s in results.items() if fam == socket.AF_INET6]
    if not results:
        verdict = "the name resolved to no usable IPv4 or IPv6 address."
    elif "ok" in states:
        verdict = "reachable."
        if v4 and v6 and "ok" in v4 and "ok" not in v6:
            verdict = ("reachable over IPv4 only. IPv6 fails, so programs that "
                       "try IPv6 first stall before falling back.")
        elif v4 and v6 and "ok" in v6 and "ok" not in v4:
            verdict = "reachable over IPv6 only. IPv4 fails."
        elif states != {"ok"}:
            verdict = "reachable, but some of its addresses do not answer."
    elif states == {"refused"}:
        verdict = ("the host answers but nothing accepts connections on port %d: "
                   "the service is down, on another port, or a firewall rejects it." % port)
    elif states == {"timeout"}:
        verdict = ("no reply at all. A firewall drops the packets silently, the "
                   "host is down, or the route is broken. Capture with "
                   "--diagnose --host <address> to see whether the SYNs leave.")
    else:
        verdict = "not reachable (%s)." % ", ".join(sorted(states))
    print("Verdict: " + verdict, file=out)
    return "ok" in states


def ping(address):
    """True when the address answers a ping, False when it does not, None
    when the ping program could not be run."""
    address = str(ipaddress.ip_address(address))  # never pass free text to a program
    if os.name == "nt":
        cmd = ["ping", "-n", "2", "-w", "1000", address]
    else:
        cmd = ["ping", "-c", "2", "-W", "1", address]
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None  # silent-ok: the caller prints "not checked" for None
    return b"ttl=" in done.stdout.lower()


def netcheck(target, out):
    host, port = target
    print("Step 1: local address", file=out)
    local = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("192.0.2.1", 9))  # selects a route, sends nothing
            local = sock.getsockname()[0]
        finally:
            sock.close()
    except OSError as exc:
        print("  FAILED: no usable IPv4 route (%s)" % (exc.strerror or exc), file=out)
    if local:
        print("  %s" % local, file=out)
        if local.startswith("169.254."):
            print("  note: this is a self-assigned address, so DHCP did not answer", file=out)
    print("Step 2: default gateway", file=out)
    gateway = None
    try:
        gateway = _load_scapy().conf.route.route("0.0.0.0")[2]
    except Exception as exc:  # scapy absent or its route table unreadable
        print("  not checked: %s" % exc, file=out)
    else:
        if gateway in (None, "0.0.0.0"):
            gateway = None
            print("  FAILED: no default gateway is configured", file=out)
        else:
            answer = ping(gateway)
            print("  %s: %s" % (gateway, {True: "answers ping", False: "NO ANSWER to ping",
                                          None: "not checked, the ping program did not run"}[answer]), file=out)
            if answer is False:
                print("  note: some gateways ignore ping; step 3 decides", file=out)
    print("Step 3: name lookup and connection", file=out)
    ok = probe(host, port, out)
    if not ok and not local:
        print("First failing layer: this machine has no network connection.", file=out)
    elif not ok and gateway is None:
        print("First failing layer: no default gateway, so nothing beyond the "
              "local network is reachable.", file=out)
    return ok


# ---------------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(
        prog="sniffer.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--list", action="store_true", help="list capture interfaces")
    p.add_argument("-i", "--iface", help="interface to capture on (default: scapy's default)")
    p.add_argument("-r", "--read", metavar="FILE", help="read packets from a pcap or pcapng file; - reads standard input")
    p.add_argument("-w", "--write", metavar="FILE",
                   help="save shown packets to a new file: pcapng when the name ends in .pcapng, otherwise pcap")
    p.add_argument("-c", "--count", type=int, help="stop after this many shown packets")
    p.add_argument("--duration", type=float, metavar="SEC",
                   help="stop this many seconds after the first packet")
    p.add_argument("--bpf", metavar="EXPR",
                   help="capture filter applied by the driver, live capture only (example: 'tcp port 443')")
    p.add_argument("--proto", help="show only this protocol: " + ", ".join(PROTOS))
    p.add_argument("--host", help="show only packets from or to this IP address")
    p.add_argument("--port", type=int, help="show only packets from or to this port")
    p.add_argument("-x", "--hex", action="store_true", help="hex dump each payload")
    p.add_argument("-t", "--time", choices=("abs", "rel", "epoch"), default="abs",
                   help="timestamp style: clock time, seconds since the first packet, or epoch")
    p.add_argument("-q", "--quiet", action="store_true", help="do not print packets, only reports")
    p.add_argument("--json", action="store_true", help="print packets and reports as JSON lines")
    p.add_argument("--diagnose", action="store_true", help="print a troubleshooting report at the end")
    p.add_argument("--stats", action="store_true", help="print traffic statistics at the end")
    p.add_argument("--monitor", action="store_true",
                   help="bandwidth monitor: one line per second of traffic instead of one per packet "
                        "(with --json, one JSON object per second)")
    p.add_argument("--dashboard", action="store_true",
                   help="bandwidth monitor as a full-screen panel redrawn every second")
    p.add_argument("--remote", metavar="[USER@]HOST",
                   help="capture on another machine: runs tcpdump there through ssh (keys or agent, no password)")
    p.add_argument("--remote-iface", metavar="IFACE", default="any", help="interface on the remote machine (default any)")
    p.add_argument("--remote-port", type=int, default=22, metavar="N", help="ssh port of the remote machine (default 22)")
    p.add_argument("--remote-sudo", action="store_true", help="run the remote tcpdump through sudo -n")
    p.add_argument("--ladder", action="store_true",
                   help="print packets as arrows between two sides, to follow an exchange")
    p.add_argument("--report", metavar="FILE", help="write a self-contained HTML report with a bit rate graph")
    p.add_argument("--flows", metavar="FILE", help="write one CSV row per conversation")
    p.add_argument("--talk-dot", metavar="FILE", help="write who talks to whom as a Graphviz DOT graph")
    p.add_argument("--lsdb-out", metavar="FILE",
                   help="write every OSPF router LSA seen as a JSON line; nettopo.py reads this history")
    p.add_argument("--flood-pps", type=int, default=FLOOD_PPS, metavar="N",
                   help="packets per second from which a second counts as a flood (default %d)" % FLOOD_PPS)
    p.add_argument("--probe", metavar="HOST[:PORT]",
                   help="active check: name lookup and timed TCP connects (default port 443)")
    p.add_argument("--netcheck", metavar="HOST[:PORT]", nargs="?", const="example.com",
                   help="active check of each layer: local address, gateway, then --probe "
                        "of the target (default example.com:443)")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    active = args.probe or args.netcheck
    if active:
        if args.probe and args.netcheck:
            parser.error("use either --probe or --netcheck")
        if args.read or args.iface or args.list or args.write:
            parser.error("--probe and --netcheck run on their own, without -r, -i, -w or --list")
        try:
            target = parse_target(active)
        except ValueError as exc:
            parser.error(str(exc))
        ok = probe(target[0], target[1], sys.stdout) if args.probe else netcheck(target, sys.stdout)
        return 0 if ok else 1
    if args.read and (args.iface or args.list):
        parser.error("-r cannot be combined with -i or --list")
    if args.read and args.bpf and not args.remote:
        parser.error("--bpf applies to live capture; for files use --proto, --host, --port")
    if args.count is not None and args.count < 1:
        parser.error("-c must be at least 1")
    if args.duration is not None and not 0 < args.duration < 1e9:
        parser.error("--duration must be a positive number of seconds")
    if args.remote and (args.read or args.iface or args.list):
        parser.error("--remote cannot be combined with -r, -i or --list")
    if args.monitor and args.dashboard:
        parser.error("use either --monitor or --dashboard")
    if (args.monitor or args.dashboard) and args.ladder:
        parser.error("--ladder shows packets; --monitor and --dashboard replace the packet lines")
    if args.dashboard and args.json:
        parser.error("--dashboard is a text panel; for JSON per second use --monitor --json")
    if not 1 <= args.remote_port <= 65535:
        parser.error("--remote-port must be between 1 and 65535")
    remote_cmd = None
    if args.remote:
        try:
            remote_cmd = remote_command(args.remote, args.remote_iface, args.bpf, args.remote_port, args.remote_sudo)
        except ValueError as exc:
            parser.error(str(exc))
    if args.flood_pps < 1:
        parser.error("--flood-pps must be at least 1")
    if args.ladder and args.json:
        parser.error("--ladder is a text layout; it cannot be combined with --json")
    if args.port is not None and not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    proto = args.proto.lower() if args.proto else None
    if proto and proto not in PROTOS:
        parser.error("--proto must be one of: " + ", ".join(PROTOS))
    host = None
    if args.host:
        try:
            host = ipaddress.ip_address(args.host).compressed
        except ValueError:
            parser.error("--host must be an IPv4 or IPv6 address")
    try:
        if args.list:
            list_interfaces(sys.stdout)
            return 0
        writer = None
        if args.write:
            if os.path.lexists(args.write):
                raise PcapError("%s already exists; choose a new file name" % args.write)
            writer = (PcapngWriter if args.write.lower().endswith(".pcapng") else PcapWriter)(args.write)
        outputs = [x for x in (args.report, args.flows, args.talk_dot, args.lsdb_out) if x]
        for target in outputs:
            if os.path.lexists(target):
                raise PcapError("%s already exists; choose a new file name" % target)
        if len(set(os.path.abspath(x) for x in outputs + ([args.write] if args.write else []))) != len(outputs) + bool(args.write):
            raise PcapError("two outputs name the same file")
        analyzer = None
        if (args.diagnose or args.stats or args.report or args.flows or args.talk_dot
                or args.monitor or args.dashboard):
            analyzer = Analyzer(flood_pps=args.flood_pps)
        lsa_log = LsaLog(args.lsdb_out) if args.lsdb_out else None
        session = Session(proto, host, args.port, args.count, args.hex, writer,
                          quiet=args.quiet, as_json=args.json, time_mode=args.time,
                          duration=args.duration, analyzer=analyzer, ladder=args.ladder,
                          lsa_log=lsa_log)
        if args.monitor or args.dashboard:
            session.monitor = "dashboard" if args.dashboard else "lines"
            session.quiet = True
            session.title = os.path.basename(args.read or "") or args.remote or args.iface or "live capture"
            analyzer.on_window = session.on_second
            if args.dashboard and os.name == "nt":
                try:  # ask the Windows console to honour cursor-control sequences
                    import ctypes
                    kernel = ctypes.windll.kernel32
                    kernel.SetConsoleMode(kernel.GetStdHandle(-11), 7)
                except (OSError, AttributeError, ValueError):
                    pass  # silent-ok: an older console shows the panels one after another instead of in place
        try:
            if args.read:
                for ts, linktype, data in read_capture(args.read):
                    if session.handle(ts, linktype, data):
                        break
            elif remote_cmd:
                print("capturing on %s through ssh, Ctrl+C to stop" % args.remote, file=sys.stderr)
                capture_remote(remote_cmd, session)
            else:
                print("capturing on %s, Ctrl+C to stop"
                      % (args.iface or "the default interface"), file=sys.stderr)
                capture_live(args.iface, session, args.bpf, args.duration)
        except KeyboardInterrupt:
            pass  # silent-ok: Ctrl+C is the normal way to end a capture, the summary follows
        finally:
            trouble = writer.close() if writer else None
            if lsa_log:
                lsa_log.close()
            session.summary(trouble)
            if analyzer:
                analyzer.finish()
                rep = analyzer.report()
                if args.report:
                    write_new(args.report, render_html(rep, "Traffic report: %s" % os.path.basename(
                        args.read or args.iface or "live capture")))
                    print("report written to %s" % args.report, file=sys.stderr)
                if args.flows:
                    with open(args.flows, "x", encoding="utf-8", newline="") as fh:
                        csv.writer(fh).writerows(flow_rows(analyzer.flows.values()))
                    print("%d conversation(s) written to %s" % (len(analyzer.flows), args.flows), file=sys.stderr)
                if args.talk_dot:
                    write_new(args.talk_dot, render_dot(analyzer.flows.values()))
                    print("conversation graph written to %s" % args.talk_dot, file=sys.stderr)
                if args.json:
                    emit(json.dumps(dict(rep, type="report")), sys.stdout)
                else:
                    if args.diagnose:
                        emit(render_diagnosis(rep), sys.stdout)
                    if args.stats:
                        emit(render_stats(rep), sys.stdout)
        if trouble:
            raise PcapError(trouble)
        return 0
    except OutputClosed:
        return stdout_gone()
    except (PcapError, OSError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


# ----------------------------------------------------------------- selftest

def selftest():
    failures = []
    total = [0]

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

    A, B, C = "192.0.2.1", "192.0.2.2", "192.0.2.9"
    A6, B6 = "2001:db8::1", "2001:db8::2"
    MA, MB = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")

    def pack4(text):
        return ipaddress.IPv4Address(text).packed

    def eth(etype, body, tag=b"", src=MA):
        return MB + src + tag + struct.pack("!H", etype) + body

    def v4(proto, body, frag=0, src=A, dst=B, ident=0):
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, frag,
                           64, proto, 0, pack4(src), pack4(dst)) + body

    def v6(nh, body):
        return struct.pack("!IHBB16s16s", 0x60000000, len(body), nh, 64,
                           ipaddress.IPv6Address(A6).packed,
                           ipaddress.IPv6Address(B6).packed) + body

    def tcp(sport, dport, flags, payload=b"", seq=1000, ack=0, win=8192, opts=b""):
        return struct.pack("!HHIIHHHH", sport, dport, seq & M32, ack & M32,
                           ((5 + len(opts) // 4) << 12) | flags, win, 0, 0) + opts + payload

    def udp(sport, dport, payload):
        return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

    def dns(flags, name, an=0, ident=0x1234, rrs=b""):
        return (struct.pack("!HHHHHH", ident, flags, 1, an, 0, 0) + name
                + struct.pack("!HH", 1, 1) + rrs)

    name = b"\x07example\x03com\x00"
    p_tcp = eth(0x0800, v4(6, tcp(40000, 80, 0x02)))
    p_dns = eth(0x0800, v4(17, udp(40001, 53, dns(0x0100, name))))
    p_icmp = eth(0x0800, v4(1, struct.pack("!BBHHH", 8, 0, 0, 1, 7)))
    p_arp = eth(0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, MA, pack4(A), bytes(6), pack4(B)))
    p_udp6 = eth(0x86DD, v6(17, udp(5000, 6000, b"hello")))
    p_cut = eth(0x0800, v4(6, tcp(40000, 80, 0x02)))[:14 + 20 + 10]

    def d(frame, link=LINK_ETHERNET):
        return describe(decode(link, frame))

    # ---- decoder: exact text for each protocol
    check("tcp", d(p_tcp) == "TCP    192.0.2.1:40000 -> 192.0.2.2:80 [SYN] seq=1000 ack=0 win=8192 len=0", d(p_tcp))
    check("dns query", d(p_dns) == "DNS    192.0.2.1:40001 -> 192.0.2.2:53 query A example.com id=0x1234", d(p_dns))
    check("icmp", d(p_icmp) == "ICMP   192.0.2.1 -> 192.0.2.2 echo request code=0 id=1 seq=7", d(p_icmp))
    check("arp", d(p_arp) == "ARP    192.0.2.1 -> 192.0.2.2 who-has 192.0.2.2 tell 192.0.2.1", d(p_arp))
    check("udp6", d(p_udp6) == "UDP    [2001:db8::1]:5000 -> [2001:db8::2]:6000 len=5", d(p_udp6))
    check("cut tcp", d(p_cut) == "TCP    192.0.2.1 -> 192.0.2.2 [cut short in TCP header]", d(p_cut))
    rrs = (b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 2) + b"\xc0\x0c"
           + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + pack4("198.51.100.7"))
    r = d(eth(0x0800, v4(17, udp(53, 40001, dns(0x8180, name, an=2, rrs=rrs)), src=B, dst=A)))
    check("dns response with answers",
          r.endswith("response A example.com id=0x1234 rcode=NOERROR answers=2 [CNAME example.com, 198.51.100.7]"), r)
    r = d(eth(0x0800, v4(17, udp(53, 40001, dns(0x8183, name, an=3)))))
    check("dns answers cut off", r.endswith("id=0x1234 rcode=NXDOMAIN answers=3"), r)
    r = d(eth(0x0800, v4(6, tcp(1, 2, 0x12)), tag=struct.pack("!HH", 0x8100, 5)))
    check("vlan", r.startswith("TCP    192.0.2.1:1 -> 192.0.2.2:2 [SYN,ACK]"), r)
    check("vlan layer", "vlan" in decode(1, eth(0x0800, v4(6, tcp(1, 2, 2)), tag=struct.pack("!HH", 0x8100, 5)))["layers"])
    r = d(eth(0x0800, v4(6, tcp(1, 2, 2), frag=100)))
    check("ipv4 fragment", r == "IPv4   192.0.2.1 -> 192.0.2.2 fragment offset=800 proto=6 len=20", r)
    r = d(eth(0x86DD, v6(0, bytes([17, 0, 0, 0, 0, 0, 0, 0]) + udp(7, 9, b"ab"))))
    check("ipv6 extension header", r == "UDP    [2001:db8::1]:7 -> [2001:db8::2]:9 len=2", r)
    message = dns(0x0100, name)
    r = decode(1, eth(0x0800, v4(6, tcp(40001, 53, 0x18, struct.pack("!H", len(message)) + message))))
    check("dns over tcp", r["proto"] == "DNS" and r["info"].startswith("query A example.com id=0x1234 [ACK,PSH]"), r["info"])
    check("other data on port 53 stays tcp", decode(1, eth(0x0800, v4(6, tcp(53, 40001, 0x18, b"x" * 40))))["proto"] == "TCP")
    parts, join = udp(7, 9, b"ab" * 20), Reassembler()
    piece6 = [v6(44, bytes([17, 0]) + struct.pack("!HI", at | more, 77) + parts[at:at + 24]) for at, more in ((24, 0), (0, 1))]
    r = [describe(decode(1, eth(0x86DD, x), join, 1.0)) for x in piece6]
    check("ipv6 fragments are put together", "waiting for the rest" in r[0]
          and r[1] == "UDP    [2001:db8::1]:7 -> [2001:db8::2]:9 len=40 (reassembled from 2 fragments)", repr(r))
    r = decode(1, eth(0x0800, v4(17, parts, frag=0x2000))[:50], Reassembler())
    check("a fragment captured in part shows its ports", r["dport"] == 9, describe(r))
    chain = b"".join(bytes([0, 0, 0, 0, 0, 0, 0, 0]) for _ in range(9))
    r = decode(1, eth(0x86DD, v6(0, chain + udp(7, 53, b"ab"))))
    check("ipv6 long extension chain is reported, ports not guessed",
          r["sport"] is None and "more than 8 extension headers" in r["info"], r["info"])
    r = d(eth(0x86DD, v6(58, struct.pack("!BBHHH", 128, 0, 0, 3, 4))))
    check("icmpv6", r.endswith("echo request code=0 id=3 seq=4") and r.startswith("ICMPv6"), r)
    check("raw ip link", d(v4(6, tcp(40000, 80, 0x02)), 101) == d(p_tcp))
    check("null link", d(b"\x02\x00\x00\x00" + v4(6, tcp(40000, 80, 0x02)), 0) == d(p_tcp))
    check("unknown link", d(b"abc", 147) == "LINK    ->  unsupported link type 147, 3 bytes", d(b"abc", 147))
    check("unknown ethertype", d(eth(0x88CC, b"xy")).startswith("ETH    02:00:00:00:00:01 -> 02:00:00:00:00:02 ethertype=0x88cc"))
    r = d(eth(0x0800, v4(6, tcp(1, 2, 0x02, opts=struct.pack("!BBHBBBB", 2, 4, 1460, 1, 1, 1, 0)))))
    check("tcp mss option", r.endswith("len=0 mss=1460"), r)
    r = d(eth(0x0800, v4(6, tcp(40000, 80, 0x18, b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"))))
    check("http request", r == "HTTP   192.0.2.1:40000 -> 192.0.2.2:80 GET /a HTTP/1.1 host=example.com "
          "[ACK,PSH] seq=1000 ack=0 win=8192 len=38", r)
    r = decode(1, eth(0x0800, v4(6, tcp(80, 40000, 0x18, b"HTTP/1.1 503 Service Unavailable\r\n\r\n"))))
    check("http response", r["http"]["status"] == 503 and r["info"].startswith("HTTP/1.1 503 Service Unavailable ["), r["info"])
    check("not http", decode(1, eth(0x0800, v4(6, tcp(1, 2, 0x18, b"GET lost"))))["proto"] == "TCP")
    sni = b"example.com"
    ext = struct.pack("!HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    hello = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hello = b"\x01" + struct.pack("!I", len(hello))[1:] + hello
    hello = b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello
    r = d(eth(0x0800, v4(6, tcp(40000, 443, 0x18, hello))))
    check("tls client hello", r.startswith("TLS    192.0.2.1:40000 -> 192.0.2.2:443 ClientHello sni=example.com [ACK,PSH]"), r)
    r = decode(1, eth(0x0800, v4(6, tcp(443, 40000, 0x18, b"\x15\x03\x03\x00\x02\x02\x28"))))
    check("tls alert", r["tls"]["alert"] == ("fatal", "handshake_failure") and r["info"].startswith("alert fatal handshake_failure ["), r["info"])
    check("tls hello cut off keeps label", decode(1, eth(0x0800, v4(6, tcp(1, 443, 0x18, hello[:50]))))["info"].startswith("ClientHello ["))

    def dhcp(mtype, yiaddr="0.0.0.0", extra=b""):
        return (struct.pack("!BBBBIHH", 1, 1, 6, 0, 7, 0, 0) + bytes(4) + pack4(yiaddr) + bytes(8)
                + MA + bytes(10) + bytes(192) + b"\x63\x82\x53\x63" + bytes([53, 1, mtype]) + extra + b"\xff")

    r = d(eth(0x0800, v4(17, udp(68, 67, dhcp(1, extra=b"\x0c\x03pc\x1b")), src="0.0.0.0", dst="255.255.255.255")))
    check("dhcp discover", r == "DHCP   0.0.0.0:68 -> 255.255.255.255:67 DISCOVER xid=0x00000007 "
          "client=02:00:00:00:00:01 host=pc.", r)
    r = d(eth(0x0800, v4(17, udp(67, 68, dhcp(2, "192.0.2.50")))))
    check("dhcp offer", r.endswith("OFFER xid=0x00000007 client=02:00:00:00:00:01 yiaddr=192.0.2.50"), r)
    quoted = v4(17, udp(40001, 53, b""), dst=C)
    r = d(eth(0x0800, v4(1, struct.pack("!BBHI", 3, 3, 0, 0) + quoted, src=C, dst=A)))
    check("icmp unreachable", r == "ICMP   192.0.2.9 -> 192.0.2.1 destination unreachable (port unreachable) for 192.0.2.9:53/udp", r)
    r = d(eth(0x0800, v4(1, struct.pack("!BBHHH", 3, 4, 0, 0, 1400) + quoted, src=C, dst=A)))
    check("icmp fragmentation needed", "(fragmentation needed) mtu=1400 for 192.0.2.9:53/udp" in r, r)
    # hostile input: a name pointer to itself, and control bytes in every text field
    loop = decode(1, eth(0x0800, v4(17, udp(9, 53, dns(0x0100, b"\xc0\x0c")))))
    check("dns pointer loop", loop["proto"] == "UDP", loop["proto"])
    nasty = [d(eth(0x0800, v4(17, udp(9, 53, dns(0x0100, b"\x03a\x1bb\x00"))))),
             d(eth(0x0800, v4(6, tcp(1, 80, 0x18, b"GET /\x1b[2J\x07 HTTP/1.1\r\nHost: a\x1bb\r\n\r\n")))),
             d(eth(0x0800, v4(17, udp(68, 67, dhcp(1, extra=b"\x0c\x04a\x1b\x9bb")))))]
    hello_bad = hello.replace(b"example.com", b"exa\x1b\x00le.com")
    nasty.append(d(eth(0x0800, v4(6, tcp(1, 443, 0x18, hello_bad)))))
    check("control bytes never reach the output",
          all(all(32 <= ord(ch) < 127 for ch in text) for text in nasty), repr(nasty))
    check("sanitised text keeps its shape", "a.b" in nasty[0] and "host=a.b" in nasty[1] and "sni=exa..le.com" in nasty[3], repr(nasty))
    check("hexdump", hexdump(b"\x12\x34AB\x1b") == "    0000  12 34 41 42 1b                                   .4AB.", repr(hexdump(b"\x12\x34AB\x1b")))
    check("payload", decode(1, p_udp6)["payload"] == b"hello")

    # ---- decoder and analyzer must never raise: truncations and noise
    samples = [p_tcp, p_dns, p_icmp, p_arp, p_udp6,
               eth(0x0800, v4(6, tcp(1, 443, 0x18, hello))),
               eth(0x0800, v4(17, udp(68, 67, dhcp(1, extra=b"\x0c\x03abc")))),
               eth(0x0800, v4(17, udp(53, 40001, dns(0x8180, name, an=2, rrs=rrs)))),
               eth(0x0800, v4(1, struct.pack("!BBHI", 3, 3, 0, 0) + quoted))]
    try:
        noise = Analyzer(max_flows=50, max_items=50)
        for s in samples:
            for n in range(len(s) + 1):
                noise.feed(float(n), decode(1, s[:n]))
        rng = random.Random(1)
        for i in range(3000):
            blob = bytes(rng.randrange(256) for _ in range(rng.randrange(90)))
            frames = [(link, blob) for link in (0, 1, 101)]
            # noise behind valid headers reaches the inner parsers
            frames += [(1, eth(0x0800, v4(rng.choice((1, 6, 17)), blob))),
                       (1, eth(0x0800, v4(17, udp(53, 53, blob)))),
                       (1, eth(0x0800, v4(17, udp(67, 68, blob + bytes(240))))),
                       (1, eth(0x0800, v4(6, tcp(1, 443, 0x18, b"\x16\x03\x03\x00\x40\x01" + blob)))),
                       (1, eth(0x0800, v4(1, bytes([rng.choice((3, 5, 11)), rng.randrange(16)]) + blob))),
                       (1, eth(0x86DD, v6(rng.choice((0, 44, 58)), blob)))]
            for link, frame in frames:
                noise.feed(float(i), decode(link, frame))
        json.dumps(noise.report())
        render_diagnosis(noise.report())
        render_stats(noise.report())
        check("robustness", True)
    except Exception as exc:  # reported below as a failure
        check("robustness", False, repr(exc))

    # ---- filter: both classes for each criterion, host form must not matter
    k = decode(1, p_udp6)
    canon = ipaddress.ip_address("2001:DB8:0:0:0:0:0:1").compressed
    check("filter host same", matches(k, None, canon, None))
    check("filter host different", not matches(k, None, "2001:db8::9", None))
    check("filter port", matches(k, None, None, 6000) and not matches(k, None, None, 53))
    check("filter proto", matches(k, "udp", None, None) and not matches(k, "tcp", None, None))

    # ---- analysis: each finding on traffic that has the fault, and not on traffic without it
    def seg(t, from_client, flags, seq, ack, payload=b"", win=8192, cport=40000, sport=80, server=B):
        if from_client:
            return t, eth(0x0800, v4(6, tcp(cport, sport, flags, payload, seq, ack, win), src=A, dst=server))
        return t, eth(0x0800, v4(6, tcp(sport, cport, flags, payload, seq, ack, win), src=server, dst=A))

    def analyse(frames):
        an = Analyzer()
        for ts, frame in frames:
            an.feed(ts, decode(1, frame))
        rep = an.report()
        check("report is repeatable", rep == an.report())
        return rep, {f["id"]: f for f in rep["findings"]}

    SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x18, 0x11, 0x04
    shake = [seg(0.00, True, SYN, 100, 0), seg(0.05, False, SYN | ACK, 500, 101), seg(0.06, True, ACK, 101, 501)]
    clean = shake + [seg(0.10, True, PSH, 101, 501, b"x" * 100), seg(0.15, False, ACK, 501, 201),
                     seg(0.20, False, PSH, 501, 201, b"y" * 50), seg(0.25, True, ACK, 201, 551),
                     seg(0.30, True, FIN, 201, 551), seg(0.35, False, FIN, 551, 202), seg(0.36, True, ACK, 202, 552)]
    rep, f = analyse(clean)
    check("clean connection has no findings", not rep["findings"], repr(list(f)))
    check("handshake time", rep["tcp"]["handshake"] == {"count": 1, "min_ms": 50.0, "median_ms": 50.0, "max_ms": 50.0},
          repr(rep["tcp"]["handshake"]))
    check("clean text report", "No problem found" in render_diagnosis(rep))

    rep, f = analyse(clean[:4] + [seg(0.5, True, PSH, 101, 501, b"x" * 100)] + clean[4:])
    check("retransmission", rep["tcp"]["retransmissions"] == 1 and "tcp.retransmissions" in f
          and f["tcp.retransmissions"]["severity"] == "WARNING", repr(rep["tcp"]))
    rep, f = analyse(shake + [seg(0.2, True, PSH, 201, 501, b"b" * 100), seg(0.21, True, PSH, 101, 501, b"a" * 100)])
    check("out of order is not retransmission", rep["tcp"]["out_of_order"] == 1 and rep["tcp"]["retransmissions"] == 0
          and rep["tcp"]["gaps"] == 1, repr(rep["tcp"]))
    # the second of five segments is lost: the receiver acknowledges 201 once
    # normally and then three more times, one per later segment (RFC 5681)
    lossy = shake + [seg(0.2, True, PSH, 101, 501, b"a" * 100), seg(0.21, False, ACK, 501, 201)]
    for i, start in enumerate((301, 401, 501)):
        lossy += [seg(0.3 + i / 10.0, True, PSH, start, 501, b"a" * 100),
                  seg(0.31 + i / 10.0, False, ACK, 501, 201)]
    rep, f = analyse(lossy)
    check("duplicate acks", rep["tcp"]["duplicate_acks"] == 3 and rep["tcp"]["gaps"] == 1
          and rep["tcp"]["retransmissions"] == 0, repr(rep["tcp"]))
    # a capture beside the receiver never sees the lost segment, only the gap and, a round trip or more later, its second copy
    rep, f = analyse(lossy + [seg(0.7, True, PSH, 201, 501, b"a" * 100), seg(0.71, False, ACK, 501, 601)])
    check("a gap filled after a round trip is a retransmission", rep["tcp"]["retransmissions"] == 1
          and rep["tcp"]["out_of_order"] == 0 and "tcp.retransmissions" in f, repr(rep["tcp"]))
    rep, f = analyse(shake + [seg(0.2, True, PSH, 301, 501, b"b" * 100), seg(0.201, True, PSH, 101, 501, b"a" * 100),
                              seg(0.202, True, PSH, 201, 501, b"a" * 100)])
    check("two segments overtaken by one", rep["tcp"]["out_of_order"] == 2 and rep["tcp"]["retransmissions"] == 0, repr(rep["tcp"]))
    for start in (50, 90000):
        rep, f = analyse([seg(0.0, True, PSH, 1000, 501, b"a" * 9), seg(0.1, False, ACK, 501, 1009), seg(5.0, True, SYN, start, 0),
                          seg(5.05, False, SYN | ACK, 7, start + 1), seg(5.06, True, PSH, start + 1, 8, b"b" * 9)])
        check("a new connection on used ports is not loss", not any(
            rep["tcp"][k] for k in ("gaps", "retransmissions", "syn_retransmissions", "out_of_order")), repr(rep["tcp"]))
    rep, f = analyse([seg(0.0, False, ACK, 501, 101), seg(0.1, False, PSH, 601, 101, b"b" * 100)])
    check("a gap behind an empty segment is seen", rep["tcp"]["gaps"] == 1, repr(rep["tcp"]))
    rep, f = analyse([seg(0.0, False, ACK, 500, 101), seg(0.1, False, PSH, 501, 101, b"b" * 100)])
    check("a capture that begins with a keep-alive shows no gap", rep["tcp"]["gaps"] == 0, repr(rep["tcp"]))
    rep, f = analyse(shake + [seg(0.2, True, ACK, 101, 501), seg(0.3, True, ACK, 101, 501)])
    check("repeated ack with nothing outstanding is not a duplicate ack", rep["tcp"]["duplicate_acks"] == 0, repr(rep["tcp"]))
    rep, f = analyse(shake + [seg(0.2, False, ACK, 501, 101, win=0)])
    check("zero window", "tcp.zero_window" in f and "192.0.2.2:80 advertised" in f["tcp.zero_window"]["items"][0], repr(f))
    rep, f = analyse(shake + [seg(0.2, True, PSH, 101, 501, b"a" * 10), seg(60.0, True, ACK, 110, 501),
                              seg(60.1, True, ACK, 110, 501, b"\x00")])
    check("keepalive is not retransmission", rep["tcp"]["keepalives"] == 2 and rep["tcp"]["retransmissions"] == 0, repr(rep["tcp"]))
    high = 0xFFFFFF00
    wrap = [seg(0.0, True, SYN, high - 1, 0), seg(0.01, False, SYN | ACK, 500, high), seg(0.02, True, ACK, high, 501)]
    wrap += [seg(0.1 + i / 100.0, True, PSH, high + 100 * i, 501, b"z" * 100) for i in range(6)]
    rep, f = analyse(wrap)
    check("sequence wrap is not loss", rep["tcp"]["retransmissions"] == 0 and rep["tcp"]["gaps"] == 0
          and rep["tcp"]["data_segments"] == 6, repr(rep["tcp"]))
    rep, f = analyse(wrap + [seg(0.5, True, PSH, high + 200, 501, b"z" * 100)])
    check("retransmission across the wrap", rep["tcp"]["retransmissions"] == 1, repr(rep["tcp"]))

    rep, f = analyse([seg(0.0, True, SYN, 100, 0, server=C, sport=443), seg(1.0, True, SYN, 100, 0, server=C, sport=443),
                      seg(3.0, True, SYN, 100, 0, server=C, sport=443)])
    check("unanswered syn", f.get("tcp.syn_unanswered", {}).get("items") == ["192.0.2.1:40000 -> 192.0.2.9:443 (3 SYNs)"], repr(f))
    rep, f = analyse([seg(0.0, True, SYN, 100, 0)])
    check("a syn at the very end of a capture is not called unanswered", "tcp.syn_unanswered" not in f, repr(f))
    rep, f = analyse([seg(0.0, True, SYN, 100, 0), seg(0.01, False, RST | ACK, 0, 101)])
    check("refused", f.get("tcp.refused", {}).get("items") == ["192.0.2.1:40000 -> 192.0.2.2:80"]
          and "tcp.syn_unanswered" not in f and "tcp.reset" not in f, repr(f))
    rep, f = analyse(shake + [seg(0.5, False, RST, 501, 0)])
    check("reset of an established connection", "tcp.reset" in f and "tcp.refused" not in f, repr(f))
    slow = [seg(0.0, True, SYN, 100, 0), seg(0.4, False, SYN | ACK, 500, 101), seg(0.41, True, ACK, 101, 501)]
    rep, f = analyse(slow)
    check("slow handshake", "tcp.slow_handshake" in f, repr(f))
    # the same ports reused: the refused first attempt must still be reported
    rep, f = analyse([seg(0.0, True, SYN, 100, 0), seg(0.01, False, RST | ACK, 0, 101),
                      seg(5.0, True, SYN, 9000, 0), seg(5.05, False, SYN | ACK, 700, 9001), seg(5.06, True, ACK, 9001, 701)])
    check("port reuse keeps the earlier outcome", len(f.get("tcp.refused", {}).get("items", [])) == 1, repr(f))

    def q(t, ident=1, nm=name, server=B):
        return t, eth(0x0800, v4(17, udp(40001, 53, dns(0x0100, nm, ident=ident)), dst=server))

    def a(t, ident=1, nm=name, flags=0x8180, server=B):
        return t, eth(0x0800, v4(17, udp(53, 40001, dns(flags, nm, ident=ident)), src=server, dst=A))

    rep, f = analyse([q(0.0), a(0.02)])
    check("dns answered", not rep["findings"] and rep["dns"]["timing"]["median_ms"] == 20.0, repr(rep["dns"]))
    rep, f = analyse([q(0.0), q(1.0), q(3.0, ident=2), a(3.01, ident=2)])
    check("dns unanswered", f.get("dns.unanswered", {}).get("items") == ["192.0.2.1 asked example.com (2 times)"]
          and "dns.retries" in f, repr(f))
    rep, f = analyse([q(0.0), a(0.01, flags=0x8183)])
    check("dns nxdomain", f.get("dns.errors", {}).get("items") == ["NXDOMAIN for example.com"], repr(f))
    rep, f = analyse([q(0.0), a(0.9)])
    check("dns slow", f.get("dns.slow", {}).get("items") == ["example.com from 192.0.2.2: 900 ms"], repr(f))
    rep, f = analyse([q(0.0, nm=b"\x07EXAMPLE\x03COM\x00"), a(0.02)])
    check("dns name case does not break matching", not rep["findings"], repr(f))

    def echo(t, kind, src, dst, seq=1):
        return t, eth(0x0800, v4(1, struct.pack("!BBHHH", kind, 0, 0, 1, seq), src=src, dst=dst))

    rep, f = analyse([echo(0.0, 8, A, B), echo(0.03, 0, B, A)])
    check("ping answered", not rep["findings"] and rep["ping"]["median_ms"] == 30.0, repr(rep["ping"]))
    rep, f = analyse([echo(0.0, 8, A, C), echo(1.0, 8, A, C, 2), echo(2.5, 8, A, B, 3), echo(2.51, 0, B, A, 3)])
    check("ping unanswered", f.get("icmp.echo_unanswered", {}).get("items") == ["192.0.2.1 -> 192.0.2.9"], repr(f))
    rep, f = analyse([(0.0, eth(0x0800, v4(1, struct.pack("!BBHI", 3, 3, 0, 0) + quoted, src=C, dst=A)))])
    check("unreachable finding", f.get("icmp.unreachable", {}).get("items")
          == ["192.0.2.9:53/udp: port unreachable (reported by 192.0.2.9)"], repr(f))
    rep, f = analyse([(0.0, eth(0x0800, v4(1, struct.pack("!BBHHH", 3, 4, 0, 0, 1400) + quoted, src=C, dst=A)))])
    check("path mtu finding", "icmp.frag_needed" in f and "1400" in f["icmp.frag_needed"]["items"][0]
          and "icmp.unreachable" not in f, repr(f))

    def arp(t, op, mac_src, spa, tpa):
        return t, eth(0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, mac_src, pack4(spa), bytes(6), pack4(tpa)), src=mac_src)

    rep, f = analyse([arp(0.0, 2, MA, A, B), arp(0.1, 2, MB, A, B)])
    check("arp conflict", f.get("arp.conflict", {}).get("items")
          == ["192.0.2.1 is claimed by 02:00:00:00:00:01, 02:00:00:00:00:02"], repr(f))
    rep, f = analyse([arp(0.0, 2, MA, A, B), arp(0.1, 2, MA, A, B)])
    check("one mac repeating is not a conflict", "arp.conflict" not in f, repr(f))
    rep, f = analyse([arp(0.0, 1, MA, A, C), arp(1.0, 1, MA, A, C), arp(2.0, 1, MA, A, B), arp(2.01, 2, MB, B, A)])
    check("arp unanswered", f.get("arp.unanswered", {}).get("items") == ["192.0.2.9 (asked 2 times)"], repr(f))
    disc = eth(0x0800, v4(17, udp(68, 67, dhcp(1)), src="0.0.0.0", dst="255.255.255.255"))
    offer = eth(0x0800, v4(17, udp(67, 68, dhcp(2, "192.0.2.50"))))
    rep, f = analyse([(0.0, disc), (4.0, disc)])
    check("dhcp without offer", "dhcp.no_offer" in f, repr(f))
    rep, f = analyse([(0.0, disc), (4.0, disc), (4.1, offer)])
    check("dhcp with offer", "dhcp.no_offer" not in f, repr(f))
    rep, f = analyse([(0.0, eth(0x0800, v4(6, tcp(443, 40000, 0x18, b"\x15\x03\x03\x00\x02\x02\x30"), src=B, dst=A)))])
    check("tls alert finding", f.get("tls.alerts", {}).get("items") == ["unknown_ca sent by 192.0.2.2:443 to 192.0.2.1:40000"], repr(f))
    rep, f = analyse([(5.0, p_tcp), (4.0, p_dns)])
    check("backwards time is reported", "capture.time_backwards" in f and rep["capture"]["seconds"] == 0.0, repr(rep["capture"]))
    # tables are capped: what does not fit is counted, not stored
    small = Analyzer(max_flows=10, max_items=10)
    for i in range(300):
        small.feed(float(i), decode(1, eth(0x0800, v4(6, tcp(1024 + i, 80, SYN, seq=i), src="198.51.100.%d" % (i % 250)))))
    rep = small.report()
    # 300 flows, 10 kept: 290 packets untracked. 250 senders, 10 kept: of the
    # 300 packets, 20 come from kept senders (10 first time, 10 on the second lap)
    check("flow table is capped", len(small.flows) == 10 and len(small.talkers) == 10 and small.untracked == 290 + 280
          and any(x["id"] == "capture.untracked" for x in rep["findings"]), "%d %d %d" % (len(small.flows), len(small.talkers), small.untracked))
    check("a full table is a warning and ends any claim of health",
          [x["severity"] for x in rep["findings"] if x["id"] == "capture.untracked"] == ["WARNING"]
          and "No problem found" not in render_diagnosis(rep), render_diagnosis(rep))

    # ---- hostile input: bounded work, real endpoints, and never a false "healthy"
    bomb = decode(1, MB + MA + b"\x81\x00\x00\x00" * 5000 + b"\x08\x00")
    check("a pile of vlan tags is cut off", bomb["layers"].count("vlan") == 4
          and "more than 4 VLAN tags" in bomb["info"], bomb["info"])
    chained = (struct.pack("!HHHHHH", 1, 0x8180, 1, 32, 0, 0) + b"\x01a" * 30000 + b"\x00"
               + struct.pack("!HH", 1, 1) + (b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 2) + b"\xc0\x0c") * 32)
    began = time.perf_counter()
    bomb = decode(1, eth(0x0800, v4(17, udp(53, 40000, chained))))
    check("a dns name beyond 255 bytes is refused quickly", bomb["proto"] == "UDP"
          and time.perf_counter() - began < 1.0, "%s %.2f s" % (bomb["proto"], time.perf_counter() - began))
    at_limit = b"".join(b"\x3d" + b"a" * 61 for _ in range(4)) + b"\x00"
    check("a dns name at the size limit still decodes",
          decode(1, eth(0x0800, v4(17, udp(9, 53, dns(0x0100, at_limit)))))["proto"] == "DNS")

    def cooked(frame):
        return struct.pack("!HHH8sH", 0, 1, 6, MA + b"\x00\x00", 0x0800) + frame[14:]

    check("linux cooked capture", d(cooked(p_tcp), 113) == d(p_tcp), d(cooked(p_tcp), 113))
    cooked2 = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 1, 0, 6, MA + b"\x00\x00") + p_tcp[14:]
    check("linux cooked capture, version 2", d(cooked2, 276) == d(p_tcp), d(cooked2, 276))
    silent3 = [seg(0.0, True, SYN, 100, 0, server=C, sport=443), seg(1.0, True, SYN, 100, 0, server=C, sport=443),
               seg(3.0, True, SYN, 100, 0, server=C, sport=443)]
    an = Analyzer()
    for ts, frame in silent3:
        an.feed(ts, decode(113, cooked(frame)))
    check("faults are found in a cooked capture", [x["id"] for x in an.report()["findings"]] == ["tcp.syn_unanswered"])
    an = Analyzer()
    an.feed(0.0, decode(250, p_tcp))
    rep = an.report()
    check("undecoded packets are never reported as healthy",
          [(x["id"], x["severity"]) for x in rep["findings"]] == [("capture.undecoded", "WARNING")]
          and "No problem found" not in render_diagnosis(rep), render_diagnosis(rep))

    def a2(t, addr, ident=1):
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + pack4(addr)
        return t, eth(0x0800, v4(17, udp(53, 40001, dns(0x8180, name, an=1, ident=ident, rrs=rr)), src=B, dst=A))

    rep, f = analyse([q(0.0), a2(0.001, "203.0.113.66"), a2(0.02, "198.51.100.7")])
    check("two different answers to one question", f.get("dns.conflicting_answers", {}).get("items")
          == ["192.0.2.1 asked 192.0.2.2 for example.com: first 203.0.113.66, then 198.51.100.7"], repr(f))
    rep, f = analyse([q(0.0), a2(0.001, "198.51.100.7"), a2(0.02, "198.51.100.7")])
    check("the same answer twice is not a conflict", "dns.conflicting_answers" not in f, repr(f))
    rep, f = analyse([q(0.0), q(0.5), a2(0.51, "203.0.113.66"), a2(0.52, "198.51.100.7")])
    check("a question asked twice may be answered twice", "dns.conflicting_answers" not in f, repr(f))

    def analyse_raw(frames):
        an = Analyzer()
        for ts, frame in frames:
            an.feed(ts, decode(1, frame), hash(frame))
        rep = an.report()
        return rep, {x["id"]: x for x in rep["findings"]}

    rep, f = analyse_raw([(ts + extra, frame) for ts, frame in clean for extra in (0.0, 0.0005)])
    check("frames captured twice are not called loss", sorted(f) == ["capture.duplicate_frames"]
          and rep["capture"]["duplicate_frames"] == 10 and rep["tcp"] == analyse(clean)[0]["tcp"], repr(rep["tcp"]))
    data = eth(0x0800, v4(6, tcp(40000, 80, PSH, b"x" * 100, 101, 501), ident=5))
    again = eth(0x0800, v4(6, tcp(40000, 80, PSH, b"x" * 100, 101, 501), ident=6))
    rep, f = analyse_raw(shake + [(0.1, data), (0.4, again)])
    check("a resend with a new ip identification is loss", rep["tcp"]["retransmissions"] == 1
          and "capture.duplicate_frames" not in f, repr(rep["tcp"]))
    rep, f = analyse_raw(shake + [(0.1, data), (0.4, data)])
    check("an identical frame after a timeout is loss, not a copy", rep["tcp"]["retransmissions"] == 1
          and "capture.duplicate_frames" not in f, repr(rep["tcp"]))

    def clip(frames, size=54):
        return [(ts, frame[:size]) for ts, frame in frames]

    rep, f = analyse(clip(clean))
    check("a short snap length keeps tcp accounting exact", rep["tcp"] == analyse(clean)[0]["tcp"]
          and sorted(f) == ["capture.cut_short"], repr(rep["tcp"]))
    rep, f = analyse(clip(shake + [(0.1, data), (0.4, again)]))
    check("loss is still seen at a short snap length", rep["tcp"]["retransmissions"] == 1, repr(rep["tcp"]))
    check("a clipped segment shows both lengths", describe(decode(1, data[:54])).endswith("len=100 (0 captured)"),
          describe(decode(1, data[:54])))

    inner = v4(6, tcp(40000, 80, PSH, b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"),
               src="198.51.100.1", dst="198.51.100.2")
    t = decode(1, eth(0x0800, v4(4, inner)))
    check("ip-in-ip shows the inner packet", t["proto"] == "HTTP" and matches(t, None, None, 80)
          and matches(t, None, "198.51.100.2", None) and matches(t, None, "192.0.2.1", None)
          and matches(t, "tunnel", None, None) and not matches(t, None, "192.0.2.77", None)
          and describe(t).endswith("(inside tunnel 192.0.2.1 -> 192.0.2.2)"), describe(t))
    t = decode(1, eth(0x0800, v4(47, struct.pack("!HHI", 0x2000, 0x0800, 77) + inner)))
    check("gre with a key shows the inner packet", t["proto"] == "HTTP" and t["dport"] == 80, describe(t))
    t = decode(1, eth(0x0800, v4(41, v6(17, udp(7, 9, b"ab")))))
    check("ipv6 in ipv4", describe(t) == "UDP    [2001:db8::1]:7 -> [2001:db8::2]:9 len=2 (inside tunnel 192.0.2.1 -> 192.0.2.2)", describe(t))
    nest = inner
    for _ in range(5):
        nest = v4(4, nest)
    t = decode(1, eth(0x0800, nest))
    check("tunnels nested too deep are reported, ports not guessed", t["sport"] is None
          and "more than 3 nested tunnels" in t["info"], t["info"])

    class Gone(object):
        def __init__(self, exc):
            self.exc = exc

        def write(self, text):
            raise self.exc

        def flush(self):
            pass

    for label, exc, want in (("closed pipe", BrokenPipeError(), OutputClosed),
                             ("closed pipe on windows", OSError(errno.EINVAL, "Invalid argument"), OutputClosed),
                             ("full disk is still an error", OSError(errno.ENOSPC, "No space left"), OSError)):
        try:
            Session(out=Gone(exc), err=io.StringIO()).handle(0.0, 1, p_tcp)
            check(label, False, "no exception")
        except Exception as got:
            check(label, type(got) is want or (want is OSError and type(got) is OSError), repr(got))

    # ---- a small snap length: sizes are those on the wire, in the report and in a saved file
    with tempfile.TemporaryDirectory() as folder:
        cut = [os.path.join(folder, n) for n in ("a.pcap", "b.pcap", "c.pcapng")]
        with open(cut[0], "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 60, 1))
            for at in range(3):
                fh.write(struct.pack("<IIII", at, 0, 60, 1000) + data[:60])
        for source, target in ((cut[0], cut[1]), (cut[1], cut[2])):
            code, out, err = run("-r", source, "-w", target, "--stats", "-q")
            check("size on the wire", code == 0 and "3000 bytes" in out, out + err)
        check("size on the wire is kept in files", [(len(x[2]), x[2].wire) for x in read_capture(cut[2])] == [(60, 1000)] * 3)
        with open(os.path.join(folder, "d.pcapng"), "wb") as fh:
            for kind, body in ((0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
                               (1, struct.pack("<HHIHHqHH", 1, 0, 30, 14, 8, 1000, 0, 0)),
                               (3, struct.pack("<I", 90) + data[:30] + b"\0\0")):
                fh.write(struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12))
            body = struct.pack("<IIIII", 0, 0, 2000000, 4, 4) + b"abcd"
            fh.write(struct.pack("<II", 6, len(body) + 12) + body + struct.pack("<I", len(body) + 12))
        got = [(x[0], len(x[2]), x[2].wire) for x in read_capture(os.path.join(folder, "d.pcapng"))]
        check("pcapng snap length and time offset", got == [(0.0, 30, 90), (1002.0, 4, 4)], repr(got))

    # ---- OSPF: hello parameters and router LSAs
    def ospf(kind, router, body, area="0.0.0.0"):
        return struct.pack("!BBH4s4sHH8s", 2, kind, 24 + len(body), pack4(router), pack4(area), 0, 0, bytes(8)) + body

    def hello(router, source, mask="255.255.255.0", every=10, dead=40, area="0.0.0.0"):
        body = pack4(mask) + struct.pack("!HBBI", every, 2, 1, dead) + pack4(source) + pack4("0.0.0.0")
        return eth(0x0800, v4(89, ospf(1, router, body, area), src=source, dst="224.0.0.5"))

    def router_lsa(router, links, seq=0x80000001, age=1):
        body = struct.pack("!BBH", 0, 0, len(links)) + b"".join(
            pack4(ident) + pack4(data) + struct.pack("!BBH", kind, 0, metric) for kind, ident, data, metric in links)
        return struct.pack("!HBB4s4sIHH", age, 2, 1, pack4(router), pack4(router), seq, 0, 20 + len(body)) + body

    def lsu(source, router, lsas):
        return eth(0x0800, v4(89, ospf(4, router, struct.pack("!I", len(lsas)) + b"".join(lsas)), src=source, dst="224.0.0.5"))

    r = d(hello("10.0.0.1", "192.0.2.1"))
    check("ospf hello", r == "OSPF   192.0.2.1 -> 224.0.0.5 hello router=10.0.0.1 area=0.0.0.0 mask=/24 "
          "hello=10 dead=40 dr=192.0.2.1 neighbors=0", r)
    one_lsa = router_lsa("10.0.0.1", [(1, "10.0.0.2", "10.1.1.1", 10), (3, "10.1.1.0", "255.255.255.252", 10)])
    r = decode(1, lsu("192.0.2.1", "10.0.0.1", [one_lsa]))
    check("ospf router lsa", r["ospf"]["lsas"] == [{"router": "10.0.0.1", "age": 1, "seq": 0x80000001, "links": [
        {"type": "p2p", "id": "10.0.0.2", "data": "10.1.1.1", "metric": 10},
        {"type": "stub", "id": "10.1.1.0", "data": "255.255.255.252", "metric": 10}]}]
        and r["info"].endswith("lsas=1 (1 router)"), repr(r.get("ospf")))
    r = decode(1, lsu("192.0.2.1", "10.0.0.1", [one_lsa, one_lsa])[:-7])
    check("ospf update cut off keeps the complete lsa", len(r["ospf"]["lsas"]) == 1 and r.get("cut") is True, repr(r.get("ospf")))
    rep, f = analyse([(0.0, hello("10.0.0.1", "192.0.2.1")), (1.0, hello("10.0.0.2", "192.0.2.2", every=30, dead=120))])
    check("ospf hello mismatch", f.get("ospf.neighbor_mismatch", {}).get("items")
          == ["192.0.2.1 and 192.0.2.2: hello interval 10 s vs 30 s, dead interval 40 s vs 120 s"], repr(f))
    rep, f = analyse([(0.0, hello("10.0.0.1", "192.0.2.1")), (1.0, hello("10.0.0.2", "192.0.2.2"))])
    check("matching ospf hellos", not rep["findings"], repr(f))
    rep, f = analyse([(0.0, hello("10.0.0.1", "192.0.2.1")), (1.0, hello("10.0.0.2", "198.51.100.2", every=30))])
    check("routers on different subnets are not compared", not rep["findings"], repr(f))
    rep, f = analyse([(0.0, hello("10.0.0.1", "192.0.2.1")), (1.0, hello("10.0.0.1", "192.0.2.2", area="0.0.0.1"))])
    check("duplicate router id and area mismatch", f.get("ospf.neighbor_mismatch", {}).get("items")
          == ["192.0.2.1 and 192.0.2.2: both use router ID 10.0.0.1, area 0.0.0.0 vs 0.0.0.1"], repr(f))

    # ---- traffic windows: floods, scans, spikes
    for label, args, want in (
            ("below threshold", (49, 49, 0, 0, 49, None, 50), (None, None)),
            ("syn flood", (100, 100, 0, 0, 90, (("tcp", 80, False), 100), 50), ("HIGH", "SYN flood")),
            ("tcp flood on one port", (60, 60, 0, 0, 0, (("tcp", 443, False), 60), 50), ("MEDIUM", "TCP flood (port 443)")),
            ("tcp flood spread out", (60, 60, 0, 0, 0, (("tcp", 443, False), 10), 50), ("MEDIUM", "TCP flood")),
            ("reflection", (250, 0, 250, 0, 0, (("udp", 53, True), 240), 50), ("CRITICAL", "DNS amplification")),
            ("udp flood on one port", (60, 0, 60, 0, 0, (("udp", 9999, False), 40), 50), ("MEDIUM", "UDP flood (port 9999)")),
            ("udp flood spread out", (60, 0, 60, 0, 0, (("udp", 9999, False), 10), 50), ("MEDIUM", "UDP flood")),
            ("icmp flood", (60, 0, 0, 40, 0, None, 50), ("MEDIUM", "ICMP flood")),
            ("mixed", (60, 20, 20, 20, 0, None, 50), ("MEDIUM", "mixed flood"))):
        check("classify " + label, classify_window(*args) == want, repr(classify_window(*args)))

    def syn_from(i, t, dst=B, dport=80, source=None):
        return t, eth(0x0800, v4(6, tcp(1024 + i, dport, SYN, seq=i), src=source or "198.51.100.%d" % (i % 250 + 1), dst=dst))

    burst = [syn_from(i, 10.0 + i / 1000.0) for i in range(100)] + [(12.0, p_icmp)]
    for threshold, expect in ((50, True), (FLOOD_PPS, False)):
        an = Analyzer(flood_pps=threshold)
        for ts, frame in burst:
            an.feed(ts, decode(1, frame))
        rep = an.report()
        hit = [x for x in rep["findings"] if x["id"] == "traffic.flood"]
        check("flood found only above the threshold (%d)" % threshold, bool(hit) == expect and rep == an.report()
              and (not expect or (hit[0]["title"] == "SYN flood: 1 second(s) at or above 50 packets/s, peak 100 packets/s (HIGH)"
                                  and hit[0]["items"][0] == "main target 192.0.2.2, 100 source address(es) in the peak second")),
              repr(hit))
    check("traffic numbers", rep["traffic"]["peak_packets_per_second"] == 100 and rep["traffic"]["seconds_with_traffic"] == 2
          and rep["traffic"]["windows"][0][:2] == [0, 100] and rep["traffic"]["windows"][1][0] == 2
          and rep["traffic"]["top_ports"][0] == {"proto": "tcp", "port": 80, "packets": 100}, repr(rep["traffic"])[:300])
    rep, f = analyse([syn_from(1, 1.0 + i / 100.0, dport=1000 + i, source=A) for i in range(150)])
    check("port scan", f.get("scan.sources", {}).get("items") == ["192.0.2.1 tried at least 150 ports on 192.0.2.2"], repr(f.get("scan.sources")))
    rep, f = analyse([syn_from(1, 1.0 + i / 100.0, dport=1000 + i, source=A) for i in range(20)])
    check("twenty ports is not a scan", "scan.sources" not in f, repr(f.get("scan.sources")))
    rep, f = analyse([syn_from(1, 1.0 + i / 100.0, dst="203.0.113.%d" % (i + 1), dport=22, source=A) for i in range(120)])
    check("host sweep", f.get("scan.sources", {}).get("items") == ["192.0.2.1 tried port 22 on at least 120 hosts"], repr(f.get("scan.sources")))
    calm = [(float(s) + k / 10.0, p_icmp) for s in range(12) for k in range(5)]
    rep, f = analyse(calm + [(20.0 + i / 3000.0, p_udp6) for i in range(2000)] + [(22.0, p_icmp)])
    check("sudden jump in rate", "traffic.spike" in f and f["traffic.spike"]["items"][0].startswith("T+20 s: 2000 packets/s"), repr(f.get("traffic.spike")))
    rep, f = analyse(calm)
    check("steady traffic is not a spike", "traffic.spike" not in f)

    # ---- IPv4 fragments are put back together
    whole = udp(40001, 53, dns(0x0100, name))

    def piece(start, size, more, ident=77):
        return eth(0x0800, v4(17, whole[start:start + size], frag=(0x2000 if more else 0) | (start // 8), ident=ident))

    parts = [piece(0, 16, True), piece(16, 16, True), piece(32, 16, False)]
    for label, order in (("in order", (0, 1, 2)), ("out of order", (2, 0, 1)), ("with a repeated fragment", (0, 0, 1, 2))):
        re_ = Reassembler()
        got = [decode(1, parts[i], re_, 1.0) for i in order]
        check("fragments " + label, describe(got[-1]) == d(p_dns) + " (reassembled from 3 fragments)"
              and all(g["sport"] is None and "waiting for the rest" in g["info"] for g in got[:-1])
              and not re_.table and re_.dropped == 0, describe(got[-1]))
    check("without a reassembler the first fragment is decoded as before", decode(1, parts[0])["sport"] == 40001)
    re_ = Reassembler()
    decode(1, parts[0], re_, 1.0)
    decode(1, eth(0x0800, v4(17, b"x" * 16, frag=0x2000 | 1, ident=77)), re_, 1.0)
    last = decode(1, parts[2], re_, 1.0)
    check("overlapping fragments discard the datagram", re_.dropped == 1 and last["sport"] is None, describe(last))
    re_ = Reassembler()
    decode(1, parts[0], re_, 1.0)
    decode(1, parts[1], re_, 100.0)
    check("an incomplete datagram expires", re_.dropped == 1 and len(re_.table) == 1)
    re_ = Reassembler()
    for i in range(300):
        decode(1, piece(0, 16, True, ident=i), re_, 1.0)
    check("fragment table is capped", len(re_.table) == 256 and re_.dropped == 44, "%d %d" % (len(re_.table), re_.dropped))

    # ---- small formatters
    check("ladder forward", format_ladder("T", decode(1, shake[0][1]), A)
          == "T 192.0.2.1:40000 --[TCP [SYN] seq=100 ack=0 win=8192 len=0]--> 192.0.2.2:80")
    check("ladder back", format_ladder("T", decode(1, shake[1][1]), A)
          == "T 192.0.2.1:40000 <--[TCP [SYN,ACK] seq=500 ack=101 win=8192 len=0]-- 192.0.2.2:80")
    check("sparkline", sparkline([0, 5, 10]) == " =@" and sparkline([0, 0]) == "  ", repr(sparkline([0, 5, 10])))
    check("human rate", [human_rate(v) for v in (999, 1500, 2.5e6, 3e9)] == ["999 bit/s", "1.50 kbit/s", "2.50 Mbit/s", "3.00 Gbit/s"])
    check("spreadsheet formulas are neutralised", csv_safe("=1+1") == "'=1+1" and csv_safe("-x") == "'-x" and csv_safe("10.0.0.1") == "10.0.0.1")

    # ---- senders beyond the table are still ranked, by an estimate that is never too low
    cm = CountMin()
    cm.add("a", 5)
    check("count-min adds up", cm.add("a", 7) == 12 and cm.add("b", 1) >= 1)

    def echo_from(source, i):
        return decode(1, eth(0x0800, v4(1, struct.pack("!BBHHH", 8, 0, 0, 1, i & 0xFFFF), src=source)))

    tight = Analyzer(max_flows=10, max_items=10)
    for i in range(10):
        tight.feed(0.0, echo_from("198.51.100.%d" % (i + 1), i))
    big = eth(0x0800, v4(17, udp(9, 9, b"x" * 400), src="203.0.113.77"))
    for i in range(200):
        tight.feed(1.0, echo_from("203.0.113.%d" % (i % 60 + 100), i))
        if i % 4 == 0:
            tight.feed(1.0, decode(1, big))
    rep = tight.report()
    top, true = rep["talkers"][0], 50 * len(big)
    check("a large sender that arrived after the table filled is ranked first", top["address"] == "203.0.113.77"
          and top["estimate"] is True and true <= top["bytes"] <= true * 1.2, repr(top))
    check("an estimate is labelled as one", "203.0.113.77" in render_stats(rep) and "at most" in render_stats(rep)
          and "(estimate, at most)" in render_html(rep, "t"))
    tight = Analyzer(max_flows=10, max_items=10)
    for i in range(10):
        tight.feed(0.0, echo_from("198.51.100.%d" % (i + 1), i))
    check("no estimate while the table has room", all(t["estimate"] is False for t in tight.report()["talkers"]))

    # ---- one summary per second of traffic
    for threshold, state in ((FLOOD_PPS, "NORMAL"), (50, "HIGH SYN flood")):
        seen = []
        an = Analyzer(flood_pps=threshold)
        an.on_window = seen.append
        for ts, frame in burst:
            an.feed(ts, decode(1, frame))
        an.report()
        check("a report does not close the second in progress (%d)" % threshold, len(seen) == 1)
        an.finish()
        an.report()
        # 100 frames of 54 bytes are 43200 bits; the echo request is 42 bytes
        check("second summaries (%d)" % threshold, len(seen) == 2 and seen[0]["pps"] == 100 and seen[0]["bps"] == 43200
              and seen[0]["sources"] == 100 and seen[0]["top_ports"][0] == ["tcp", 80, 100]
              and seen[0]["top_sources"][0] == ["198.51.100.1", 1] and seen[1]["second"] == 12 and seen[1]["icmp_pct"] == 100, repr(seen)[:300])
        check("monitor line (%d)" % threshold, format_second(seen[0], "epoch")
              == "10  43.20 kbit/s  100 pkt/s  tcp 100% udp 0% icmp 0% other 0%  sources 100  "
                 "top source 198.51.100.1 (1)  top port tcp/80 (100)  " + state, format_second(seen[0], "epoch"))
    check("monitor line, relative time", format_second(seen[1], "rel", 10).startswith("T+2  336 bit/s  1 pkt/s  "), format_second(seen[1], "rel", 10))
    panel = render_dashboard(seen, "eth0")
    check("dashboard panel", panel.splitlines()[0] == "eth0   336 bit/s, 1 packets/s, peak 43.20 kbit/s"
          and "|@ |" in panel and "icmp   100% " + "#" * 30 in panel and "tcp      0% \n" in panel + "\n"
          and "Status  NORMAL: no flood" in panel and "192.0.2.1" in panel, panel)

    # ---- remote capture: the command that would run, and the stream it returns
    check("remote command", remote_command("admin@192.0.2.5", "eth0", "tcp port 443", 22, True) == [
        "ssh", "-o", "BatchMode=yes", "-T", "-p", "22", "admin@192.0.2.5",
        "sudo -n tcpdump -U -n -s 0 -w - -i eth0 '(tcp port 443) and not tcp port 22'"],
        repr(remote_command("admin@192.0.2.5", "eth0", "tcp port 443", 22, True)))
    check("remote command, defaults", remote_command("192.0.2.5", port=2222)[4:] == [
        "-p", "2222", "192.0.2.5", "tcpdump -U -n -s 0 -w - -i any 'not tcp port 2222'"])
    hostile = shlex.split(remote_command("192.0.2.5", bpf="x'; rm -rf / #")[-1])
    check("a filter cannot add a second remote command", len(hostile) == 10
          and hostile[-1] == "(x'; rm -rf / #) and not tcp port 22", repr(hostile))
    for args in (("-oProxyCommand=x",), ("a b",), ("user@",), ("host;id",), ("192.0.2.5", "-x"), ("192.0.2.5", "eth0;id"),
                 ("192.0.2.5", "any", "tcp\nport 80")):
        try:
            remote_command(*args)
            check("remote target rejected %r" % (args,), False)
        except ValueError:
            check("remote target rejected %r" % (args,), True)

    # ---- command line, end to end
    with tempfile.TemporaryDirectory() as tmp:
        def path(n):
            return os.path.join(tmp, n)

        def lines(text):
            return [ln for ln in text.splitlines() if ln]

        def save(fname, frames, link=LINK_ETHERNET):
            w = PcapWriter(path(fname))
            for ts, frame in frames:
                assert w.write(ts, link, frame) is None
            w.close()

        frames = [p_tcp, p_dns, p_icmp, p_arp, p_udp6, p_cut]
        save("six.pcap", [(1700000000.123456 + n, fr) for n, fr in enumerate(frames)])
        code, out, err = run("-r", path("six.pcap"))
        full = lines(out)
        check("read all", code == 0 and len(full) == 6 and "6 of 6 packets shown" in err, err)
        check("timestamp kept", all(".123456 " in ln for ln in full), out)
        check("read text", full and full[0].endswith(d(p_tcp)) and full[5].endswith(d(p_cut)))
        for label, argv, want in (
                ("--proto dns", ["--proto", "dns"], 1),
                ("--proto udp", ["--proto", "UDP"], 2),
                ("--proto tcp", ["--proto", "tcp"], 2),
                ("--host v4", ["--host", "192.0.2.2"], 5),
                ("--host v6 long form", ["--host", "2001:DB8:0:0:0:0:0:1"], 1),
                ("--host none", ["--host", "198.51.100.9"], 0),
                ("--port", ["--port", "80"], 1),
                ("-c", ["-c", "2"], 2),
                ("--duration", ["--duration", "2.5"], 3),
                ("combined", ["--proto", "udp", "--port", "53"], 1),
                ("-q", ["-q"], 0)):
            code, out, err = run("-r", path("six.pcap"), *argv)
            check(label, code == 0 and len(lines(out)) == want, "%r %r" % (code, out))
        code, out, err = run("-r", path("six.pcap"), "--proto", "dns", "-x")
        check("-x", code == 0 and "    0000  12 34 01 00 00 01" in out and "example" in out, out)
        code, out, err = run("-r", path("six.pcap"), "-t", "rel", "-c", "2")
        check("-t rel", [ln.split()[0] for ln in lines(out)] == ["0.000000", "1.000000"], out)
        code, out, err = run("-r", path("six.pcap"), "-t", "epoch", "-c", "1")
        check("-t epoch", out.startswith("1700000000.123456 TCP"), out)
        code, out, err = run("-r", path("six.pcap"), "--json", "-x", "--proto", "dns")
        row = json.loads(out) if code == 0 and len(lines(out)) == 1 else {}
        check("--json packet", row.get("type") == "packet" and row.get("proto") == "DNS" and row.get("dport") == 53
              and row.get("ts") == 1700000001.123456 and bytes.fromhex(row.get("payload_hex", "")) == dns(0x0100, name), out)

        # reports on a capture with a known fault and on one without
        bad = [seg(10.0, True, SYN, 100, 0, server=C, sport=443), seg(11.0, True, SYN, 100, 0, server=C, sport=443),
               q(11.5), a(11.52, flags=0x8183), seg(13.0, True, SYN, 100, 0, server=C, sport=443)]
        save("bad.pcap", bad)
        save("good.pcap", [(100.0 + t, fr) for t, fr in clean])
        code, out, err = run("-r", path("bad.pcap"), "--diagnose", "-q")
        check("--diagnose finds the faults", code == 0 and "[PROBLEM] 1 connection attempt(s) got no answer" in out
              and "192.0.2.1:40000 -> 192.0.2.9:443 (3 SYNs)" in out and "NXDOMAIN for example.com" in out
              and "No problem found" not in out, out)
        code, out, err = run("-r", path("good.pcap"), "--diagnose", "-q")
        check("--diagnose on a healthy capture", code == 0 and "No problem found" in out and "[PROBLEM]" not in out
              and "[WARNING]" not in out, out)
        code, out, err = run("-r", path("good.pcap"), "--stats", "-q")
        check("--stats", code == 0 and "tcp 192.0.2.1:40000 -> 192.0.2.2:80" in out and "10 packets" in out
              and "TCP handshake time: min 50.0 ms, median 50.0 ms, max 50.0 ms (1 measured)" in out
              and "Troubleshooting report" not in out, out)
        code, out, err = run("-r", path("bad.pcap"), "--diagnose", "--json", "-q")
        rep = json.loads(out) if code == 0 and len(lines(out)) == 1 else {}
        check("--json report", rep.get("type") == "report" and rep.get("capture", {}).get("packets") == 5
              and [x["id"] for x in rep.get("findings", [])] == ["tcp.syn_unanswered", "dns.errors"], out)
        code, out, err = run("-r", path("good.pcap"), "--diagnose", "-q", "--proto", "arp")
        check("an empty analysis is never reported as healthy", "NOTHING WAS ANALYSED" in out
              and "No problem found" not in out, out)
        code, out, err = run("-r", path("bad.pcap"), "--diagnose", "-q", "--proto", "dns")
        check("filters decide what is analysed", "got no answer" not in out and "NXDOMAIN" in out, out)

        # reassembly, OSPF history, reports and exports through the command line
        save("frag.pcap", [(1.0 + i, fr) for i, fr in enumerate(parts)] + [(5.0, p_tcp)])
        code, out, err = run("-r", path("frag.pcap"), "--port", "53")
        check("fragments are matched by port once whole", code == 0 and len(lines(out)) == 1
              and out.strip().endswith("(reassembled from 3 fragments)"), out + err)
        down = router_lsa("10.0.0.1", [(3, "10.1.1.0", "255.255.255.252", 10)], seq=0x80000002)
        save("ospf.pcap", [(100.0, lsu("192.0.2.1", "10.0.0.1", [one_lsa])),
                           (100.1, lsu("192.0.2.2", "10.0.0.2", [router_lsa("10.0.0.2", [(1, "10.0.0.1", "10.1.1.2", 10)])])),
                           (100.5, lsu("192.0.2.1", "10.0.0.1", [one_lsa])),          # the same LSA flooded again
                           (104.0, lsu("192.0.2.1", "10.0.0.1", [down]))])
        code, out, err = run("-r", path("ospf.pcap"), "-q", "--proto", "dns", "--lsdb-out", path("lsas.jsonl"))
        rows = [json.loads(ln) for ln in open(path("lsas.jsonl"), encoding="ascii")] if code == 0 else []
        check("--lsdb-out", len(rows) == 3 and "3 router LSA(s) written" in err
              and [r["ts"] for r in rows] == [100.0, 100.1, 104.0]
              and all({"ts", "router", "area", "age", "links"} <= set(r) for r in rows)
              and all({"type", "id", "data", "metric"} == set(l) and l["type"] in ("p2p", "transit", "stub", "virtual")
                      for r in rows for l in r["links"]), repr(rows) + err)
        beside = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nettopo.py")
        if os.path.exists(beside):  # the consumer of this file reads what was just written
            import importlib.util
            spec = importlib.util.spec_from_file_location("nettopo_for_selftest", beside)
            consumer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(consumer)
            entries = consumer.parse_log(open(path("lsas.jsonl"), encoding="ascii").read())
            events = [text for _ts, text in consumer.timeline(entries)[1]]
            check("the topology tool reads the lsa history", len(entries) == 3
                  and "10.0.0.1: link to router 10.0.0.2 DOWN (interface 10.1.1.1), metric was 10" in events, repr(events))
        code, out, err = run("-r", path("six.pcap"), "-q", "--lsdb-out", path("none.jsonl"))
        check("--lsdb-out without ospf", code == 0 and "was not created" in err and not os.path.exists(path("none.jsonl")), err)
        code, out, err = run("-r", path("good.pcap"), "--stats", "-q")
        check("--stats bandwidth", code == 0 and "(10 packets/s) at T+0 s" in out and "Top ports: tcp/80 10 packets" in out
              and "Bandwidth: mean %s, peak %s" % ((human_rate(8 * sum(len(fr) for _t, fr in clean)),) * 2) in out, out)
        evil_name = b"\x08<script>" + b"\x03com\x00"
        # the hostile name reaches the page through a finding: the resolver answers NXDOMAIN
        save("markup.pcap", bad + [q(14.0, ident=9, nm=evil_name), a(14.01, ident=9, nm=evil_name, flags=0x8183)])
        code, out, err = run("-r", path("markup.pcap"), "-q", "--report", path("r.html"), "--flows", path("f.csv"),
                             "--talk-dot", path("t.dot"))
        page = open(path("r.html"), encoding="utf-8").read() if code == 0 else ""
        check("--report", page.startswith("<!DOCTYPE html>") and "<svg " in page and "Bit rate over time" in page
              and "1 connection attempt(s) got no answer" in page and "<script" not in page
              and "&lt;script&gt;.com" in page and "http" not in page.replace("http://www.w3.org", ""), err)
        with open(path("f.csv"), encoding="utf-8", newline="") as fh:
            table = list(csv.reader(fh)) if code == 0 else []
        check("--flows", len(table) == 3 and table[0][:5] == ["protocol", "address_a", "port_a", "address_b", "port_b"]
              and ["tcp", "192.0.2.1", "40000", "192.0.2.9", "443", "3", "0"] in [r[:7] for r in table]
              and [r[12] for r in table if r[0] == "tcp"] == ["no answer"], repr(table))
        dot = open(path("t.dot"), encoding="utf-8").read() if code == 0 else ""
        check("--talk-dot", dot.startswith("graph conversations {") and '"192.0.2.1" -- "192.0.2.9"' in dot
              and dot.count(" -- ") == 2, dot)
        code, out, err = run("-r", path("good.pcap"), "-q", "--report", path("r.html"))
        check("an existing report is not replaced", code == 1 and "already exists" in err, err)
        code, out, err = run("-r", path("good.pcap"), "-q", "--report", path("same.x"), "--flows", path("same.x"))
        check("two outputs to one file are refused", code == 1 and "same file" in err, err)
        code, out, err = run("-r", path("good.pcap"), "--ladder", "-t", "rel", "-c", "2")
        check("--ladder", code == 0 and [ln.strip() for ln in lines(out)] == [
            "0.000000 192.0.2.1:40000 --[TCP [SYN] seq=100 ack=0 win=8192 len=0]--> 192.0.2.2:80",
            "0.050000 192.0.2.1:40000 <--[TCP [SYN,ACK] seq=500 ack=101 win=8192 len=0]-- 192.0.2.2:80"], out + err)
        save("burst.pcap", burst)
        code, out, err = run("-r", path("burst.pcap"), "--diagnose", "-q", "--flood-pps", "50")
        check("--flood-pps", code == 0 and "[PROBLEM] SYN flood: 1 second(s)" in out, out)
        code, out, err = run("-r", path("burst.pcap"), "--diagnose", "-q")
        check("default flood threshold", code == 0 and "flood" not in out, out)

        class Piped(object):
            buffer = io.BytesIO(open(path("six.pcap"), "rb").read())

        keep_stdin, sys.stdin = sys.stdin, Piped()
        try:
            code, out, err = run("-r", "-", "-c", "2")
        finally:
            sys.stdin = keep_stdin
        check("-r - reads standard input", code == 0 and len(lines(out)) == 2 and lines(out)[0].endswith(d(p_tcp)), out + err)
        relay = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(open(sys.argv[1], 'rb').read())", path("six.pcap")]
        s = Session(out=io.StringIO(), err=io.StringIO(), count=4)
        capture_remote(relay, s)
        check("a capture stream from another program is decoded", s.shown == 4 and s.seen == 4)
        for label, cmd, want in (
                ("a remote side that fails says why", [sys.executable, "-c", "import sys; sys.stderr.write('permission denied'); sys.exit(3)"], "permission denied"),
                ("a transport program that is missing", ["no-such-program-for-this-test"], "cannot run")):
            try:
                capture_remote(cmd, Session(out=io.StringIO(), err=io.StringIO()))
                check(label, False, "no error")
            except PcapError as exc:
                check(label, want in str(exc), str(exc))

        code, out, err = run("-r", path("burst.pcap"), "--monitor", "-t", "epoch")
        check("--monitor", code == 0 and lines(out) == [
            "10  43.20 kbit/s  100 pkt/s  tcp 100% udp 0% icmp 0% other 0%  sources 100  top source 198.51.100.1 (1)  top port tcp/80 (100)  NORMAL",
            "12  336 bit/s  1 pkt/s  tcp 0% udp 0% icmp 100% other 0%  sources 1  top source 192.0.2.1 (1)  top port -  NORMAL"], out + err)
        code, out, err = run("-r", path("burst.pcap"), "--monitor", "--json", "--flood-pps", "50")
        rows = [json.loads(ln) for ln in lines(out)] if code == 0 else []
        check("--monitor --json", [r["type"] for r in rows] == ["second", "second", "report"] and rows[0]["severity"] == "HIGH"
              and rows[0]["kind"] == "SYN flood" and rows[0]["pps"] == 100 and rows[1]["second"] == 12, out[:300] + err)
        code, out, err = run("-r", path("burst.pcap"), "--dashboard")
        check("--dashboard", code == 0 and out.count("\x1b[H\x1b[2J") == 2 and "Status  NORMAL: no flood" in out
              and "burst.pcap   336 bit/s, 1 packets/s" in out and "TCP " not in out, repr(out[-300:]) + err)

        # -w then read back: same lines as the filtered original
        code, out1, err = run("-r", path("six.pcap"), "--proto", "tcp", "-w", path("tcp.pcap"))
        check("-w", code == 0 and "2 packets written" in err, err)
        code, out2, err = run("-r", path("tcp.pcap"))
        check("-w round trip", code == 0 and out1 == out2 and len(lines(out2)) == 2, out2)
        before = open(path("tcp.pcap"), "rb").read()
        code, out, err = run("-r", path("six.pcap"), "-w", path("tcp.pcap"))
        check("-w existing file refused", code == 1 and "already exists" in err
              and open(path("tcp.pcap"), "rb").read() == before, err)
        w = PcapWriter(path("sized.pcap"))
        w.write(1.0, 1, p_tcp)
        w.size += 1
        check("the stored size is verified on close", "bytes" in (w.close() or ""))
        code, out, err = run("-r", path("six.pcap"), "--host", "198.51.100.9", "-w", path("none.pcap"))
        check("-w nothing matched", code == 0 and "was not created" in err
              and not os.path.exists(path("none.pcap")), err)

        # the other pcap variant: big-endian, nanosecond timestamps
        with open(path("be.pcap"), "wb") as fh:
            fh.write(struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
            fh.write(struct.pack(">IIII", 1700000000, 123456000, len(p_dns), len(p_dns)) + p_dns)
        code, out, err = run("-r", path("be.pcap"), "-t", "epoch")
        check("big-endian nanosecond pcap", code == 0 and lines(out) == ["1700000000.123456 " + d(p_dns)], out)

        # pcapng, both byte orders, two interfaces with different link types and clocks
        def block(e, btype, body):
            body += bytes(-len(body) % 4)
            return struct.pack(e + "II", btype, len(body) + 12) + body + struct.pack(e + "I", len(body) + 12)

        def pcapng(e):
            shb = block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
            idb_eth = block(e, 1, struct.pack(e + "HHI", 1, 0, 0))
            idb_raw = block(e, 1, struct.pack(e + "HHI", 101, 0, 0) + struct.pack(e + "HHB3x", 9, 1, 9) + struct.pack(e + "HH", 0, 0))
            usec = 1700000000123456
            nsec = 1700000001123456000
            raw_ip = v4(6, tcp(40000, 80, 0x02))
            epb1 = block(e, 6, struct.pack(e + "IIIII", 0, usec >> 32, usec & M32, len(p_dns), len(p_dns)) + p_dns)
            epb2 = block(e, 6, struct.pack(e + "IIIII", 1, nsec >> 32, nsec & M32, len(raw_ip), len(raw_ip)) + raw_ip)
            other = block(e, 4, b"\x00\x00\x00\x00")  # name resolution block: no packets
            spb = block(e, 3, struct.pack(e + "I", len(p_icmp)) + p_icmp)
            return shb, idb_eth, idb_raw, epb1, other, epb2, spb

        want = ["1700000000.123456 " + d(p_dns), "1700000001.123456 " + d(p_tcp), "0.000000 " + d(p_icmp)]
        for e, label in (("<", "little-endian"), (">", "big-endian")):
            with open(path("ng%s.pcapng" % label), "wb") as fh:
                fh.write(b"".join(pcapng(e)))
            code, out, err = run("-r", path("ng%s.pcapng" % label), "-t", "epoch")
            check("pcapng " + label, code == 0 and lines(out) == want, out + err)
        shb, idb_eth, idb_raw, epb1, other, epb2, spb = pcapng("<")
        code, out, err = run("-r", path("nglittle-endian.pcapng"), "-w", path("mixed.pcap"))
        check("mixed link types are reported, not lost silently", code == 0 and "2 packets written" in err
              and "packet 2 left out" in err and "link type 101 differs" in err, err)
        # pcapng output: frames of different link types stay together, and the file reads back the same
        code, first, err = run("-r", path("nglittle-endian.pcapng"), "-t", "epoch", "-w", path("out.pcapng"))
        blob = open(path("out.pcapng"), "rb").read() if code == 0 else b""
        kinds, at, sound, received = [], 0, True, []
        while at + 12 <= len(blob):
            kind, size = struct.unpack("<II", blob[at:at + 8])
            sound = sound and size >= 12 and size % 4 == 0 and blob[at + size - 4:at + size] == blob[at + 4:at + 8]
            if kind == 5:
                received.append(struct.unpack("<Q", blob[at + 24:at + 32])[0])
            kinds.append(kind)
            at += max(size, 12)
        check("-w pcapng", code == 0 and "3 packets written" in err and "left out" not in err and sound and at == len(blob)
              and kinds == [0x0A0D0D0A, 1, 6, 1, 6, 6, 5, 5] and received == [2, 1], "%r %r %s" % (kinds, received, err))
        code, again, err = run("-r", path("out.pcapng"), "-t", "epoch")
        check("-w pcapng reads back the same", code == 0 and again == first and len(lines(again)) == 3, again + err)
        code, out, err = run("-r", path("six.pcap"), "-w", path("out.pcapng"))
        check("an existing pcapng file is not replaced", code == 1 and "already exists" in err, err)


        # bad inputs: each must fail with exit 1 and a message naming the cause
        good = open(path("six.pcap"), "rb").read()
        bad_files = {
            "empty.pcap": (b"", "is empty"),
            "short.pcap": (good[:10], "too short"),
            "magic.pcap": (b"\x00" * 24, "not a pcap or pcapng file"),
            "header-only.pcap": (good[:24], "holds no packets"),
            "cut-record.pcap": (good[:-5], "is cut off"),
            "cut-header.pcap": (good[:24 + 16 + len(p_tcp) + 7], "header is cut off"),
            "huge.pcap": (good[:24] + struct.pack("<IIII", 0, 0, 0x7FFFFFFF, 0), "damaged"),
            "ng-no-packets.pcapng": (shb + idb_eth, "holds no packets"),
            "ng-bad-order.pcapng": (shb[:8] + b"\x00\x00\x00\x00" + shb[12:], "byte-order mark"),
            "ng-zero-length.pcapng": (shb + idb_eth + struct.pack("<II", 6, 0) + bytes(64), "impossible length"),
            "ng-odd-length.pcapng": (shb + idb_eth + struct.pack("<II", 6, 33) + bytes(64), "impossible length"),
            "ng-huge-length.pcapng": (shb + idb_eth + struct.pack("<II", 6, 0x7FFFFFF0), "impossible length"),
            "ng-cut.pcapng": (shb + idb_eth + epb1[:-6], "is cut off"),
            "ng-bad-trailer.pcapng": (shb + idb_eth + epb1[:-4] + b"\x00\x00\x00\x00", "closing length"),
            "ng-no-interface.pcapng": (shb + epb1, "never describes"),
            "ng-overlong-packet.pcapng": (shb + idb_eth + block("<", 6, struct.pack("<IIIII", 0, 0, 0, 5000, 5000) + b"abcd"), "claims 5000"),
            "ng-simple-no-interface.pcapng": (shb + spb, "simple packet without"),
            "ng-cut-section.pcapng": (shb[:6], "cut off"),
            "ng-interface-flood.pcapng": (shb + idb_eth * 4097 + epb1, "more than 4096 interfaces"),
        }
        for fname, (blob, want_text) in bad_files.items():
            with open(path(fname), "wb") as fh:
                fh.write(blob)
            code, out, err = run("-r", path(fname))
            check("bad input " + fname, code == 1 and want_text in err, "%r %r" % (code, err))
        code, out, err = run("-r", path("cut-record.pcap"), "--diagnose")
        check("packets before the damage are shown and analysed", len([ln for ln in lines(out) if ".123456 " in ln]) == 5
              and "Analysed 5 packets" in out and code == 1, out)
        code, out, err = run("-r", path("absent.pcap"))
        check("missing file", code == 1 and "cannot open" in err, err)
        code, out, err = run("-r", tmp)
        check("folder as input", code == 1 and "error:" in err, err)

        # a timestamp no clock can show, and one the pcap format cannot store
        far = block("<", 6, struct.pack("<IIIII", 0, 0x7FFFFFFF, 0, len(p_dns), len(p_dns)) + p_dns)
        with open(path("far.pcapng"), "wb") as fh:
            fh.write(shb + block("<", 1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HHB3x", 9, 1, 0)) + far)
        code, out, err = run("-r", path("far.pcapng"), "-w", path("far.pcap"), "--diagnose")
        check("timestamp beyond every clock", code == 0 and lines(out)[0].startswith("9223372032559808512.000000 DNS")
              and "does not fit the pcap format" in err and not os.path.exists(path("far.pcap")), out + err)

        # argument validation
        for label, argv in (("-r with -i", ["-r", "x", "-i", "y"]),
                            ("bad --host", ["-r", "x", "--host", "example.com"]),
                            ("bad --port", ["-r", "x", "--port", "70000"]),
                            ("bad -c", ["-r", "x", "-c", "0"]),
                            ("bad --duration", ["-r", "x", "--duration", "nan"]),
                            ("negative --duration", ["-r", "x", "--duration", "-1"]),
                            ("--bpf with -r", ["-r", "x", "--bpf", "tcp"]),
                            ("bad -t", ["-r", "x", "-t", "utc"]),
                            ("--probe with -r", ["-r", "x", "--probe", "localhost"]),
                            ("--probe with --netcheck", ["--probe", "a", "--netcheck", "b"]),
                            ("--probe bad port", ["--probe", "localhost:0"]),
                            ("--probe option-like host", ["--probe=-n"]),
                            ("bad --flood-pps", ["-r", "x", "--flood-pps", "0"]),
                            ("--monitor with --dashboard", ["-r", "x", "--monitor", "--dashboard"]),
                            ("--dashboard with --json", ["-r", "x", "--dashboard", "--json"]),
                            ("--monitor with --ladder", ["-r", "x", "--monitor", "--ladder"]),
                            ("--remote with -r", ["-r", "x", "--remote", "192.0.2.5"]),
                            ("bad --remote", ["--remote=a b"]),
                            ("bad --remote-port", ["--remote", "192.0.2.5", "--remote-port", "0"]),
                            ("--ladder with --json", ["-r", "x", "--ladder", "--json"]),
                            ("bad --proto", ["-r", "x", "--proto", "smtp"])):
            code, out, err = run(*argv)
            check(label, code == 2, "%r %r" % (code, err))

    # ---- active checks, against this machine only
    for text, want in (("example.com", ("example.com", 443)), ("example.com:80", ("example.com", 80)),
                       ("192.0.2.1:22", ("192.0.2.1", 22)), ("2001:db8::1", ("2001:db8::1", 443)),
                       ("[2001:db8::1]:8443", ("2001:db8::1", 8443)), ("[2001:db8::1]", ("2001:db8::1", 443))):
        check("target " + text, parse_target(text) == want, repr(parse_target(text)))
    for text in ("", "host:99999", "host:http", "[::1", "[::1]x", "a b", "-n", "a\x1b[2J", "x" * 300, "host:\u0661"):
        try:
            parse_target(text)
            check("target rejected " + repr(text), False)
        except ValueError:
            check("target rejected " + repr(text), True)
    check("classify refused", classify_connect_error(ConnectionRefusedError()) == "refused")
    check("classify timeout", classify_connect_error(socket.timeout()) == "timeout")
    check("classify unreachable", classify_connect_error(OSError(10051, "unreachable")) == "unreachable")
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    open_port = server.getsockname()[1]
    stop = threading.Event()

    def accept_loop():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                server.accept()[0].close()
            except OSError:
                continue  # silent-ok: accept timeout, the loop checks the stop flag

    worker = threading.Thread(target=accept_loop, daemon=True)
    worker.start()
    try:
        code, out, err = run("--probe", "127.0.0.1:%d" % open_port)
        check("--probe open port", code == 0 and "connected 3 of 3" in out and "Verdict: reachable." in out, out + err)
    finally:
        stop.set()
        worker.join()
        server.close()
    code, out, err = run("--probe", "127.0.0.1:%d" % open_port)  # the listener is gone now
    check("--probe closed port", code == 1 and "REFUSED" in out and "nothing accepts connections on port %d" % open_port in out, out + err)
    code, out, err = run("--probe", "a" * 70 + ".invalid")  # a 70-character label can never resolve
    check("--probe name that cannot resolve", code == 1 and "Name lookup: FAILED" in out
          and "does not resolve" in out, out + err)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; live capture, --list, --bpf, the gateway steps of --netcheck "
          "and --remote against a real machine are not covered here, they need a network)" % total[0])
    return 0


if __name__ == "__main__":
    exit_code = main()
    try:
        sys.stdout.flush()
    except OSError:
        exit_code = stdout_gone()
    sys.exit(exit_code)
