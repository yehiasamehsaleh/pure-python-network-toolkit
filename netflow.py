#!/usr/bin/env python3
"""Flow export collector and analyser. Standard library only.

Listens on UDP for flow export datagrams from routers and firewalls, decodes
them, and reports traffic per reporting interval. Can also replay a saved
capture offline.

Formats decoded, each from its published layout:
  NetFlow version 5   fixed 24-byte header, 48-byte records
  NetFlow version 9   templates, data flowsets, options templates and data
  IPFIX (version 10)  template, options-template and data sets, variable-length
                      and enterprise-specific fields, both directions of a
                      two-way flow record (RFC 5103)
  sFlow version 5     flow samples and expanded flow samples that carry a raw
                      packet header (Ethernet, optional VLAN tags, or plain IP;
                      IPv4 or IPv6, TCP, UDP or SCTP ports); counter samples and
                      samples without such a header are counted, not decoded

Sampled traffic is scaled back to the real amount. The rate comes from the
version 5 header, the sFlow sample, the flow record itself or the sampling
options a version 9 or IPFIX exporter sends from time to time; flows received
before the first of those options are counted as they are.

What it reports every interval (default 10 seconds):
  bits per second and packets per second, protocol share, top talkers, top
  destination ports, top conversations, the number of distinct sources, and a
  flood classification (threshold in packets per second).

Modes:
  --listen HOST:PORT   receive live (repeatable; default 0.0.0.0:2055)
  --read FILE          replay a capture written by --save
  --save FILE          while listening, also store every datagram for replay
  --count N            stop after N datagrams
  --duration SEC       stop after this many seconds (listen) or this many
                       seconds of capture time (read)
  --interval SEC       reporting interval (default 10)
  --flood-pps N        packets per second from which an interval is a flood
  --json               print one JSON object per interval and a final summary
  --csv FILE           write one row per decoded flow record to a new file

Examples:
  python netflow.py --listen 0.0.0.0:2055 --listen 0.0.0.0:4739 --listen 0.0.0.0:6343
  python netflow.py --listen 0.0.0.0:2055 --save today.cap --count 100000
  python netflow.py --read today.cap --interval 5 --json
  python netflow.py --read today.cap --csv flows.csv
  python netflow.py --selftest

Exit status: 0 normally, 1 for an input error (naming the cause), 2 for a
usage error.

Capture container written by --save and read by --read:
  a first line of ASCII bytes "netflow-capture 1\\n", then one record per
  datagram, each being:
    8 bytes   arrival time, IEEE double, big-endian
    1 byte    address family of the sender, 4 or 6
    4 or 16   sender address, as that family says
    2 bytes   sender UDP port, big-endian
    2 bytes   local UDP port the datagram arrived on, big-endian
    4 bytes   datagram length L, big-endian
    L bytes   the datagram
  Every length is bounds-checked when reading; a record that is cut short
  reports a truncated-capture error.

Per-second rates are computed over the nominal interval length. Flow records
that carry no packet or byte count contribute zero to the totals.
"""
import argparse
import contextlib
import csv
import io
import ipaddress
import json
import os
import random
import select
import socket
import struct
import sys
import tempfile
import threading
import time

# A reporting interval whose rate reaches FLOOD_PPS packets per second is rated
# MEDIUM, at twice that HIGH, at five times CRITICAL. --flood-pps changes it.
FLOOD_PPS = 50000
# UDP services that answer a small request with a large reply, so a source port
# drawn from this set marks traffic that was reflected off such a service.
AMP_PORTS = {53: "DNS", 123: "NTP", 11211: "Memcached", 1900: "SSDP", 389: "LDAP",
             161: "SNMP", 19: "CharGEN", 111: "RPC portmap", 3702: "WS-Discovery"}
PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP",
               58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
TCP_SYN = 0x02
TCP_ACK = 0x10

MAGIC = b"netflow-capture 1\n"
MAX_DGRAM = 65535          # a UDP datagram cannot exceed this
DEFAULT_MAX_ITEMS = 20000  # cap on talkers, conversations, ports and sources
DEFAULT_MAX_TEMPLATES = 4000

# IANA information element ids mapped to the field this tool keeps. Delta and
# total variants of the counters map to fields of their own; see _rec_to_flow.
_IE = {1: "bytes", 2: "packets", 23: "bytes_out", 24: "packets_out",
       34: "every", 50: "every", 48: "sampler", 302: "sampler", 60: "ipv",
       305: "taken", 306: "skipped", 309: "size", 310: "population", 4: "proto", 5: "tos", 6: "flags", 7: "sport",
       8: "src4", 10: "input", 11: "dport", 12: "dst4", 14: "output",
       15: "nexthop4", 21: "last", 22: "first", 27: "src6", 28: "dst6",
       85: "bytes_total", 86: "packets_total", 150: "first", 151: "last", 152: "first",
       153: "last"}


REVERSE = 29305  # the enterprise number that marks the fields of the way back, RFC 5103


class Reject(Exception):
    """A datagram that cannot be decoded. The message is the reason, one of a
    small fixed set so the summary can tally them."""


class FlowError(Exception):
    """An input error meant for the user: wrong file, truncated capture."""


def clean(text):
    """Printable ASCII only. Values come from the network and from files."""
    return "".join(c if 32 <= ord(c) < 127 else "." for c in str(text))


def proto_name(p):
    if p is None:
        return "none"
    return PROTO_NAMES.get(p, "proto %d" % p)


# -------------------------------------------------------------- byte reader

class _Reader(object):
    """A cursor over a bytes buffer. Every read is bounds-checked and advances
    the cursor, so a loop driven by it always makes progress or stops."""
    __slots__ = ("b", "o", "n")

    def __init__(self, b, start=0, end=None):
        self.b = b
        self.o = start
        self.n = len(b) if end is None else end

    def _need(self, k):
        if k < 0 or self.o + k > self.n:
            raise Reject("bad length")
        o = self.o
        self.o += k
        return o

    def u8(self):
        return self.b[self._need(1)]

    def u16(self):
        return struct.unpack_from("!H", self.b, self._need(2))[0]

    def u32(self):
        return struct.unpack_from("!I", self.b, self._need(4))[0]

    def raw(self, k):
        o = self._need(k)
        return self.b[o:o + k]

    def skip(self, k):
        self._need(k)

    def remaining(self):
        return self.n - self.o


def _ip(packed):
    """An IPv4 or IPv6 address from 4 or 16 packed bytes, else None."""
    if len(packed) in (4, 16):
        return str(ipaddress.ip_address(packed))
    return None


def _flow(src=None, dst=None, sport=None, dport=None, proto=None, packets=0,
          byts=0, flags=None, inp=None, outp=None, first=None, last=None):
    return {"src": src, "dst": dst, "sport": sport, "dport": dport,
            "proto": proto, "packets": packets, "bytes": byts, "flags": flags,
            "input": inp, "output": outp, "first": first, "last": last}


# ----------------------------------------------------------------- decoder

class Decoder(object):
    """Holds the template caches and turns a datagram into a list of flow
    records. decode raises Reject with a reason for a datagram it cannot use;
    it never raises any other exception for malformed input."""

    def __init__(self, max_templates=DEFAULT_MAX_TEMPLATES):
        self.max_templates = max_templates
        self.v9 = {}       # (exporter, source_id, template_id) -> [(field, length)]
        self.ipfix = {}    # (exporter, domain_id, template_id) -> [(field, length)]
        self.templates_learned = 0
        self.templates_dropped = 0
        self.options_templates = 0
        self.counter_samples = 0
        self.other_samples = 0     # flow samples without a packet header this tool reads
        self.unknown_sets = 0      # data sets that arrived before their template
        self.rates = {}            # (exporter, source or domain id, sampler id or None) -> packets per packet seen

    def _templates(self):
        return len(self.v9) + len(self.ipfix)

    def _store(self, cache, key, fields):
        if not fields:      # an IPFIX template without fields withdraws the earlier one; id 2 or 3 withdraws all
            for old in [k for k in cache if k == key or key[2] in (2, 3) and k[:2] == key[:2]]:
                del cache[old]
            return
        if key in cache:
            cache[key] = fields
            return
        if self._templates() >= self.max_templates:
            self.templates_dropped += 1
            return
        cache[key] = fields
        self.templates_learned += 1

    def decode(self, data, exporter):
        if len(data) < 2:
            raise Reject("too short")
        version = struct.unpack_from("!H", data, 0)[0]
        if version == 5:
            return self._v5(data)
        if version == 9:
            return self._v9(data, exporter)
        if version == 10:
            return self._ipfix(data, exporter)
        if len(data) >= 4 and struct.unpack_from("!I", data, 0)[0] == 5:
            return self._sflow(data)
        raise Reject("unknown version")

    # -- NetFlow version 5
    def _v5(self, data):
        rd = _Reader(data)
        rd.skip(2)                      # version, already read
        count = rd.u16()
        rd.skip(4 + 4 + 4 + 4 + 2)      # uptime, secs, nsecs, sequence, engine
        sampling = rd.u16() & 0x3FFF
        scale = sampling if sampling > 0 else 1
        flows = []
        for _ in range(count):
            src = _ip(rd.raw(4))
            dst = _ip(rd.raw(4))
            rd.skip(4)                  # next hop
            inp = rd.u16()
            outp = rd.u16()
            pkts = rd.u32()
            octets = rd.u32()
            first = rd.u32()
            last = rd.u32()
            sport = rd.u16()
            dport = rd.u16()
            rd.skip(1)                  # pad
            flags = rd.u8()
            prot = rd.u8()
            rd.skip(1)                  # tos
            rd.skip(2 + 2)              # source and destination AS
            rd.skip(1 + 1)             # source and destination mask
            rd.skip(2)                  # pad
            flows.append(_flow(src, dst, sport, dport, prot, pkts * scale,
                               octets * scale, flags, inp, outp, first, last))
        return flows

    # -- NetFlow version 9
    def _v9(self, data, exporter):
        rd = _Reader(data)
        rd.skip(2 + 2 + 4 + 4 + 4)      # version, count, uptime, secs, sequence
        source_id = rd.u32()
        flows = []
        saw_template = False
        saw_unknown = False
        while rd.remaining() >= 4:
            set_id = rd.u16()
            set_len = rd.u16()
            if set_len < 4:
                raise Reject("bad length")
            start = rd.o
            body_len = set_len - 4
            if start + body_len > rd.n:
                raise Reject("bad length")
            body = _Reader(data, start, start + body_len)
            rd.skip(body_len)
            if set_id == 0:
                self._v9_templates(body, exporter, source_id)
                saw_template = True
            elif set_id == 1:
                self._v9_options(body, exporter, source_id)
                self.options_templates += 1
                saw_template = True
            elif set_id >= 256:
                tmpl = self.v9.get((exporter, source_id, set_id))
                if tmpl is None:
                    saw_unknown = True
                    self.unknown_sets += 1
                else:
                    flows += self._records(body, tmpl, (exporter, source_id))
                    saw_template = True
            # set ids 2..255 are reserved and ignored
        if flows or saw_template:
            return flows
        if saw_unknown:
            raise Reject("data set without a known template")
        return flows

    def _v9_templates(self, body, exporter, source_id):
        while body.remaining() >= 4:
            tid = body.u16()
            field_count = body.u16()
            fields = []
            for _ in range(field_count):
                ftype = body.u16()
                flen = body.u16()
                fields.append((_IE.get(ftype), flen))
            self._store(self.v9, (exporter, source_id, tid), fields)

    def _v9_options(self, body, exporter, source_id):
        while body.remaining() >= 6:
            tid, about, options = body.u16(), body.u16(), body.u16()
            if tid < 256:
                return              # padding
            fields = [("options", 0)]
            for i in range((about + options) // 4):
                ftype, flen = body.u16(), body.u16()
                # the first fields say what the options are about, in a numbering of their own
                fields.append((_IE.get(ftype) if i >= about // 4 else None, flen))
            self._store(self.v9, (exporter, source_id, tid), fields)

    # -- IPFIX (version 10)
    def _ipfix(self, data, exporter):
        rd = _Reader(data)
        rd.skip(2)                      # version
        length = rd.u16()
        if length > len(data):
            raise Reject("bad length")
        rd.skip(4 + 4)                  # export time, sequence
        domain_id = rd.u32()
        flows = []
        saw_template = False
        saw_unknown = False
        while rd.remaining() >= 4:
            set_id = rd.u16()
            set_len = rd.u16()
            if set_len < 4:
                raise Reject("bad length")
            start = rd.o
            body_len = set_len - 4
            if start + body_len > rd.n:
                raise Reject("bad length")
            body = _Reader(data, start, start + body_len)
            rd.skip(body_len)
            if set_id == 2:
                self._ipfix_templates(body, exporter, domain_id)
                saw_template = True
            elif set_id == 3:
                self._ipfix_templates(body, exporter, domain_id, options=True)
                self.options_templates += 1
                saw_template = True
            elif set_id >= 256:
                tmpl = self.ipfix.get((exporter, domain_id, set_id))
                if tmpl is None:
                    saw_unknown = True
                    self.unknown_sets += 1
                else:
                    flows += self._records(body, tmpl, (exporter, domain_id))
                    saw_template = True
            # set ids 0, 1, 4..255 are reserved and ignored
        if flows or saw_template:
            return flows
        if saw_unknown:
            raise Reject("data set without a known template")
        return flows

    def _ipfix_templates(self, body, exporter, domain_id, options=False):
        while body.remaining() >= 4:
            tid = body.u16()
            field_count = body.u16()
            fields = []
            if options and field_count:
                body.skip(2)                # how many of the fields say what the options are about
                fields.append(("options", 0))
            for _ in range(field_count):
                ie = body.u16()
                flen = body.u16()
                if ie & 0x8000:
                    name = _IE.get(ie & 0x7FFF) if body.u32() == REVERSE else None
                    fields.append((name and "back_" + name, flen))
                else:
                    fields.append((_IE.get(ie), flen))
            self._store(self.ipfix, (exporter, domain_id, tid), fields)

    # -- one data set, against its template; shared by v9 and IPFIX
    def _records(self, body, tmpl, origin):
        minlen = sum(1 if length == 0xFFFF else length for _f, length in tmpl)
        if minlen <= 0:
            return []
        flows = []
        while body.remaining() >= minlen:
            before = body.o
            rec = {}
            for field, length in tmpl:
                if length == 0xFFFF:
                    length = body.u8()
                    if length == 255:
                        length = body.u16()
                val = body.raw(length)
                if field is not None:
                    rec[field] = val
            if body.o == before:
                break                       # an all-empty template cannot advance
            rate = self._rate(rec)
            if "options" in rec:
                if rate and len(self.rates) < self.max_templates:
                    self.rates[origin + (self._number(rec, "sampler"),)] = rate
                continue
            rate = rate or self.rates.get(origin + (self._number(rec, "sampler"),), 1)
            flows.append(self._rec_to_flow(rec, rate))
            back = {k[5:]: v for k, v in rec.items() if k.startswith("back_")}
            if "bytes" in back or "packets" in back:
                turned = {"src4": "dst4", "dst4": "src4", "src6": "dst6", "dst6": "src6", "sport": "dport",
                          "dport": "sport", "input": "output", "output": "input"}
                way = {turned.get(k, k): v for k, v in rec.items()
                       if k in turned or k in ("proto", "ipv", "first", "last")}
                flows.append(self._rec_to_flow(dict(way, **back), rate))
        return flows

    @staticmethod
    def _number(rec, key):
        return int.from_bytes(rec[key], "big") if key in rec else None

    def _rate(self, rec):
        """How many packets one counted packet stands for, if the record says so."""
        every, taken, skipped, size, population = (
            self._number(rec, k) for k in ("every", "taken", "skipped", "size", "population"))
        if every:
            return every
        if taken and skipped is not None:
            return (taken + skipped) / taken
        if size and population:
            return population / size
        return None

    @staticmethod
    def _rec_to_flow(rec, rate=1):
        def as_int(key):
            v = rec.get(key)
            return int.from_bytes(v, "big") if v is not None else None

        def as_ip(key):
            v = rec.get(key)
            return _ip(v) if v is not None else None

        def count(key):     # the increase since the last record, else the sum, else the count at the way out
            return round(rate * next((v for v in map(as_int, (key, key + "_total", key + "_out")) if v is not None), 0))

        # a template for both families leaves the addresses of the other one at zero
        six = as_int("ipv") == 6 or "src4" not in rec or "src6" in rec and not any(rec["src4"]) and any(rec["src6"])
        src, dst = (as_ip("src6"), as_ip("dst6")) if six else (as_ip("src4"), as_ip("dst4"))
        return _flow(src or as_ip("src4") or as_ip("src6"), dst or as_ip("dst4") or as_ip("dst6"),
                     as_int("sport"), as_int("dport"), as_int("proto"), count("packets"), count("bytes"),
                     as_int("flags"), as_int("input"), as_int("output"),
                     as_int("first"), as_int("last"))

    # -- sFlow version 5
    def _sflow(self, data):
        rd = _Reader(data)
        rd.skip(4)                      # version
        atype = rd.u32()
        if atype == 1:
            rd.skip(4)
        elif atype == 2:
            rd.skip(16)
        else:
            raise Reject("bad length")
        rd.skip(4 + 4 + 4)              # sub agent, sequence, uptime
        num = rd.u32()
        flows = []
        done = 0
        while done < num and rd.remaining() >= 8:
            stype = rd.u32()
            slen = rd.u32()
            start = rd.o
            if start + slen > rd.n:
                raise Reject("bad length")
            sub = _Reader(data, start, start + slen)
            rd.skip(slen)
            fmt = stype        # the upper 20 bits name a vendor, zero for the standard formats
            if fmt == 1:
                flows += self._sflow_sample(sub, expanded=False)
            elif fmt == 3:
                flows += self._sflow_sample(sub, expanded=True)
            elif fmt in (2, 4):
                self.counter_samples += 1
            done += 1
        return flows

    def _sflow_sample(self, sub, expanded):
        if expanded:
            sub.skip(4 + 4 + 4)         # sequence, source id type, source id index
            rate = sub.u32()
            sub.skip(4 + 4)            # sample pool, drops
            sub.skip(4)                 # input format
            inp = sub.u32()
            sub.skip(4)                 # output format
            outp = sub.u32()
            nrec = sub.u32()
        else:
            sub.skip(4)                 # sequence
            sub.skip(4)                 # source id
            rate = sub.u32()
            sub.skip(4 + 4)            # sample pool, drops
            inp = sub.u32()
            outp = sub.u32()
            nrec = sub.u32()
        if rate == 0:
            rate = 1
        flows = []
        done = 0
        while done < nrec and sub.remaining() >= 8:
            rtype = sub.u32()
            rlen = sub.u32()
            start = sub.o
            if start + rlen > sub.n:
                raise Reject("bad length")
            rsub = _Reader(sub.b, start, start + rlen)
            sub.skip(rlen)
            if rtype == 1:
                f = self._sflow_raw(rsub, rate, inp, outp)
                if f is not None:
                    flows.append(f)
            done += 1
        if not flows:
            self.other_samples += 1
        return flows

    def _sflow_raw(self, rsub, rate, inp, outp):
        protocol = rsub.u32()
        frame_len = rsub.u32()
        rsub.skip(4)                    # stripped byte count
        header_len = rsub.u32()
        if header_len > rsub.remaining():
            raise Reject("bad length")
        header = rsub.raw(header_len)
        if protocol == 1:
            return self._ethernet(header, rate, frame_len, inp, outp)
        if protocol == 11:
            return self._ipv4(header, 0, rate, frame_len, inp, outp)
        if protocol == 12:
            return self._ipv6(header, 0, rate, frame_len, inp, outp)
        return None

    def _ethernet(self, hdr, rate, frame_len, inp, outp):
        if len(hdr) < 14:
            return None
        off = 12
        eth = int.from_bytes(hdr[off:off + 2], "big")
        off += 2
        hops = 0
        while eth in (0x8100, 0x88A8, 0x9100) and len(hdr) - off >= 4 and hops < 4:
            eth = int.from_bytes(hdr[off + 2:off + 4], "big")
            off += 4
            hops += 1
        if eth == 0x0800:
            return self._ipv4(hdr, off, rate, frame_len, inp, outp)
        if eth == 0x86DD:
            return self._ipv6(hdr, off, rate, frame_len, inp, outp)
        return None

    def _ipv4(self, hdr, off, rate, frame_len, inp, outp):
        if len(hdr) - off < 20:
            return None
        ihl = (hdr[off] & 0x0F) * 4
        if ihl < 20:
            return None
        proto = hdr[off + 9]
        src = _ip(hdr[off + 12:off + 16])
        dst = _ip(hdr[off + 16:off + 20])
        if int.from_bytes(hdr[off + 6:off + 8], "big") & 0x1FFF:
            return _flow(src, dst, None, None, proto, rate, rate * frame_len, None, inp, outp)  # a later fragment has no ports
        return self._with_ports(hdr, off + ihl, src, dst, proto, rate, frame_len, inp, outp)

    def _ipv6(self, hdr, off, rate, frame_len, inp, outp):
        if len(hdr) - off < 40:
            return None
        nxt = hdr[off + 6]
        src = _ip(hdr[off + 8:off + 24])
        dst = _ip(hdr[off + 24:off + 40])
        l4 = off + 40
        while nxt in (0, 43, 44, 51, 60, 135) and len(hdr) - l4 >= 8:    # the headers before the transport
            if nxt == 44 and int.from_bytes(hdr[l4 + 2:l4 + 4], "big") >> 3:
                return _flow(src, dst, None, None, hdr[l4], rate, rate * frame_len, None, inp, outp)
            nxt, l4 = hdr[l4], l4 + (8 if nxt == 44 else 4 * (hdr[l4 + 1] + 2) if nxt == 51 else 8 * (hdr[l4 + 1] + 1))
        return self._with_ports(hdr, l4, src, dst, nxt, rate, frame_len, inp, outp)

    @staticmethod
    def _with_ports(hdr, l4, src, dst, proto, rate, frame_len, inp, outp):
        sport = dport = flags = None
        if proto in (6, 17, 132) and len(hdr) - l4 >= 4:
            sport = int.from_bytes(hdr[l4:l4 + 2], "big")
            dport = int.from_bytes(hdr[l4 + 2:l4 + 4], "big")
            if proto == 6 and len(hdr) - l4 >= 14:
                flags = hdr[l4 + 13]
        return _flow(src, dst, sport, dport, proto, rate, rate * frame_len,
                     flags, inp, outp)


def safe_decode(decoder, data, exporter):
    """Decode a datagram, returning (flows, None) or (None, reason). It never
    raises: a malformed datagram always comes back as a counted rejection."""
    try:
        return decoder.decode(data, exporter), None
    except Reject as exc:
        return None, str(exc)
    except Exception:
        # silent-ok: an unforeseen decode fault is reported as a rejected
        # datagram with a reason, which the summary tallies; it is not dropped.
        return None, "decoder error"


# ------------------------------------------------------------- flood naming

def classify_window(pps, tcp, udp, icmp, syn, top, threshold):
    """Name what an interval at or above the threshold looks like. top is
    ((protocol, port, reflected), packets) for the busiest port, or None.
    All amounts are packets per second. Returns (severity, kind), or
    (None, None) below the threshold."""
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


# ------------------------------------------------------------- aggregation

class Aggregator(object):
    """Accumulates flow records into fixed reporting intervals. Every per-key
    table is capped; keys that do not fit are counted in self.cap."""

    def __init__(self, interval, max_items, flood_pps):
        self.interval = interval
        self.max_items = max_items
        self.flood_pps = flood_pps
        self.index = None
        self.cur = None
        self.cap = {"sources": 0, "talkers": 0, "conversations": 0, "ports": 0}

    def _new(self, start):
        return {"start": start, "datagrams": 0, "flows": 0, "packets": 0,
                "bytes": 0, "tcp": 0, "udp": 0, "icmp": 0, "syn": 0,
                "proto": {}, "talkers": {}, "convo": {}, "ports": {},
                "salient": {}, "sources": set(),
                "src_drop": 0, "talk_drop": 0, "convo_drop": 0, "port_drop": 0}

    def tick(self, clock):
        """Mark a received datagram at this time and return any intervals that
        the time has now closed."""
        idx = int(clock // self.interval)
        done = []
        if self.index is None:
            self.index = idx
            self.cur = self._new(idx * self.interval)
        elif idx > self.index:
            done.append(self._finish(self.cur))
            self.index = idx
            self.cur = self._new(idx * self.interval)
        self.cur["datagrams"] += 1
        return done

    def close(self, clock):
        """Without a new datagram: return the interval that has ended by now."""
        if self.cur is None or int(clock // self.interval) <= self.index:
            return []
        self.index = None
        return self.finish()

    def add(self, f):
        b = self.cur
        pkts = f["packets"] or 0
        byts = f["bytes"] or 0
        b["flows"] += 1
        b["packets"] += pkts
        b["bytes"] += byts
        p = f["proto"]
        name = proto_name(p)
        b["proto"][name] = b["proto"].get(name, 0) + pkts
        if p == 6:
            b["tcp"] += pkts
            fl = f["flags"]
            if fl is not None and (fl & TCP_SYN) and not (fl & TCP_ACK):
                b["syn"] += pkts
        elif p == 17:
            b["udp"] += pkts
        elif p in (1, 58):
            b["icmp"] += pkts
        src = f["src"]
        dst = f["dst"]
        if src is not None:
            if src in b["sources"] or len(b["sources"]) < self.max_items:
                b["sources"].add(src)
            else:
                b["src_drop"] += 1
            self._bump(b["talkers"], src, pkts, byts, b, "talk_drop")
            if dst is not None:
                self._bump(b["convo"], (src, dst), pkts, byts, b, "convo_drop")
        pname = ("tcp" if p == 6 else "udp" if p == 17
                 else "icmp" if p in (1, 58) else "other")
        reflected = p == 17 and f["sport"] in AMP_PORTS
        port = f["sport"] if reflected else f["dport"]
        if port is None:
            port = 0
        key = (pname, port, reflected)
        b["salient"][key] = b["salient"].get(key, 0) + pkts
        dp = f["dport"]
        if dp is not None and p not in (1, 58):     # there it holds the ICMP type and code
            pk = (pname, dp)
            if pk in b["ports"] or len(b["ports"]) < self.max_items:
                b["ports"][pk] = b["ports"].get(pk, 0) + pkts
            else:
                b["port_drop"] += 1

    def _bump(self, table, key, pkts, byts, b, drop_field):
        row = table.get(key)
        if row is not None:
            row[0] += pkts
            row[1] += byts
        elif len(table) < self.max_items:
            table[key] = [pkts, byts]
        else:
            b[drop_field] += 1

    def finish(self):
        if self.cur is not None and self.cur["datagrams"] > 0:
            out = [self._finish(self.cur)]
            self.cur = None
            return out
        return []

    def _finish(self, b):
        self.cap["sources"] += b["src_drop"]
        self.cap["talkers"] += b["talk_drop"]
        self.cap["conversations"] += b["convo_drop"]
        self.cap["ports"] += b["port_drop"]
        seconds = self.interval
        packets = b["packets"]
        pps = packets / seconds
        bps = b["bytes"] * 8 / seconds
        total = packets if packets else 1
        protocols = [[name, pk, round(100.0 * pk / total, 1)]
                     for name, pk in sorted(b["proto"].items(), key=lambda kv: (-kv[1], kv[0]))]
        talkers = [[src, row[0], row[1]] for src, row in
                   sorted(b["talkers"].items(), key=lambda kv: (-kv[1][1], kv[0]))[:10]]
        ports = [[pn, port, pk] for (pn, port), pk in
                 sorted(b["ports"].items(), key=lambda kv: (-kv[1], kv[0]))[:10]]
        convo = [[a, c, row[0], row[1]] for (a, c), row in
                 sorted(b["convo"].items(), key=lambda kv: (-kv[1][1], kv[0]))[:10]]
        if b["salient"]:
            key, pk = max(b["salient"].items(), key=lambda kv: (kv[1], kv[0]))
            top = (key, pk / seconds)
        else:
            top = None
        severity, kind = classify_window(pps, b["tcp"] / seconds, b["udp"] / seconds, b["icmp"] / seconds,
                                         b["syn"] / seconds, top, self.flood_pps)
        return {"type": "interval", "start": round(b["start"], 3),
                "seconds": seconds, "datagrams": b["datagrams"], "flows": b["flows"],
                "packets": packets, "bytes": b["bytes"], "pps": round(pps, 1),
                "bps": round(bps, 1), "distinct_sources": len(b["sources"]),
                "sources_capped": b["src_drop"] > 0, "protocols": protocols,
                "top_talkers": talkers, "top_ports": ports,
                "top_conversations": convo,
                "flood": None if severity is None else {"severity": severity, "kind": kind}}


# --------------------------------------------------------------- counters

class Stats(object):
    def __init__(self):
        self.datagrams = 0
        self.accepted = 0
        self.rejected = 0
        self.reasons = {}
        self.flows = 0
        self.packets = 0
        self.byts = 0
        self.intervals = 0

    def accept(self, flows):
        self.accepted += 1
        self.flows += len(flows)
        for f in flows:
            self.packets += f["packets"] or 0
            self.byts += f["bytes"] or 0

    def reject(self, reason):
        self.rejected += 1
        self.reasons[reason] = self.reasons.get(reason, 0) + 1


# ----------------------------------------------------------------- output

def human_bytes(n):
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            return "%.1f %s" % (value, unit) if unit != "B" else "%d B" % n
        value /= 1000.0
    return "%d B" % n


def human_bits(n):
    value = float(n)
    for unit in ("bps", "Kbps", "Mbps", "Gbps", "Tbps"):
        if value < 1000 or unit == "Tbps":
            return "%.1f %s" % (value, unit)
        value /= 1000.0
    return "%.1f bps" % n


def interval_text(iv):
    stamp = time.strftime("%H:%M:%S", time.localtime(iv["start"]))
    end = time.strftime("%H:%M:%S", time.localtime(iv["start"] + iv["seconds"]))
    lines = ["[%s - %s] %d datagram(s), %d flow(s)" % (stamp, end, iv["datagrams"], iv["flows"])]
    lines.append("  rate: %s, %s" % (human_bits(iv["bps"]), ("%.1f pps" % iv["pps"])))
    if iv["protocols"]:
        lines.append("  protocols: " + ", ".join(
            "%s %.1f%%" % (name, pct) for name, _pk, pct in iv["protocols"]))
    lines.append("  distinct sources: %d%s" % (iv["distinct_sources"],
                 " (capped)" if iv["sources_capped"] else ""))
    if iv["top_talkers"]:
        lines.append("  top talkers: " + ", ".join(
            "%s (%s, %d pkts)" % (src, human_bytes(byts), pk) for src, pk, byts in iv["top_talkers"][:5]))
    if iv["top_ports"]:
        lines.append("  top ports: " + ", ".join(
            "%s/%d (%d pkts)" % (pn.upper(), port, pk) for pn, port, pk in iv["top_ports"][:5]))
    if iv["top_conversations"]:
        lines.append("  top conversations: " + ", ".join(
            "%s -> %s (%s)" % (a, c, human_bytes(byts)) for a, c, _pk, byts in iv["top_conversations"][:5]))
    if iv["flood"]:
        lines.append("  FLOOD: %s %s (%.0f pps)" % (iv["flood"]["severity"], iv["flood"]["kind"], iv["pps"]))
    return "\n".join(lines)


def make_emit(out, as_json):
    def emit(iv):
        if as_json:
            print(json.dumps(iv, sort_keys=True), file=out, flush=True)
        else:
            print(interval_text(iv), file=out, flush=True)
    return emit


def summary_object(stats, decoder, agg):
    return {"type": "summary", "datagrams": stats.datagrams,
            "accepted": stats.accepted, "rejected": stats.rejected,
            "reasons": dict(stats.reasons), "flows": stats.flows,
            "packets": stats.packets, "bytes": stats.byts,
            "intervals": stats.intervals,
            "counter_samples": decoder.counter_samples,
            "other_samples": decoder.other_samples,
            "unknown_sets": decoder.unknown_sets,
            "sampling_rates": len(decoder.rates),
            "options_templates": decoder.options_templates,
            "templates_learned": decoder.templates_learned,
            "templates_dropped": decoder.templates_dropped,
            "capped": dict(agg.cap)}


def print_summary(out, as_json, stats, decoder, agg):
    obj = summary_object(stats, decoder, agg)
    if as_json:
        print(json.dumps(obj, sort_keys=True), file=out, flush=True)
        return
    print("", file=out)
    print("Summary: %d datagram(s), %d accepted, %d rejected, %d flow(s), "
          "%d packets, %s over %d interval(s)" % (obj["datagrams"], obj["accepted"],
          obj["rejected"], obj["flows"], obj["packets"], human_bytes(obj["bytes"]),
          obj["intervals"]), file=out)
    if obj["reasons"]:
        print("  rejected: " + ", ".join("%s x%d" % kv for kv in sorted(obj["reasons"].items())), file=out)
    print("  counter samples: %d, options templates: %d, templates learned: %d (dropped %d)"
          % (obj["counter_samples"], obj["options_templates"], obj["templates_learned"],
             obj["templates_dropped"]), file=out)
    if obj["other_samples"] or obj["unknown_sets"]:
        print("  not decoded: %d flow sample(s) without a readable packet header, %d data set(s) ahead of their template"
              % (obj["other_samples"], obj["unknown_sets"]), file=out)
    cap = obj["capped"]
    if any(cap.values()):
        print("  dropped at caps: talkers %d, conversations %d, ports %d, sources %d"
              % (cap["talkers"], cap["conversations"], cap["ports"], cap["sources"]), file=out)


# --------------------------------------------------------------- capture io

class Saver(object):
    def __init__(self, handle):
        self.handle = handle
        handle.write(MAGIC)

    def write(self, ts, exporter, sport, dport, data):
        addr = ipaddress.ip_address(exporter.split("%")[0])
        fam = 4 if addr.version == 4 else 6
        self.handle.write(struct.pack("!dB", ts, fam) + addr.packed
                          + struct.pack("!HHI", sport & 0xFFFF, dport & 0xFFFF, len(data)) + data)


def read_capture(path):
    """Yield (ts, exporter, sport, dport, data) for every record. Raises
    FlowError on a bad header or a record cut short."""
    with open(path, "rb") as fh:
        head = fh.read(len(MAGIC))
        if head != MAGIC:
            raise FlowError("%s is not a capture file written by --save" % path)
        while True:
            prefix = fh.read(9)
            if not prefix:
                return
            if len(prefix) < 9:
                raise FlowError("%s is a truncated capture file" % path)
            ts, fam = struct.unpack("!dB", prefix)
            if fam == 4:
                ipb = fh.read(4)
            elif fam == 6:
                ipb = fh.read(16)
            else:
                raise FlowError("%s is a corrupt capture file" % path)
            if len(ipb) != (4 if fam == 4 else 16):
                raise FlowError("%s is a truncated capture file" % path)
            rest = fh.read(8)
            if len(rest) < 8:
                raise FlowError("%s is a truncated capture file" % path)
            sport, dport, length = struct.unpack("!HHI", rest)
            if length > MAX_DGRAM:
                raise FlowError("%s is a corrupt capture file" % path)
            data = fh.read(length)
            if len(data) != length:
                raise FlowError("%s is a truncated capture file" % path)
            yield ts, str(ipaddress.ip_address(ipb)), sport, dport, data


CSV_HEADER = ["time", "exporter", "src", "sport", "dst", "dport", "proto",
              "packets", "bytes", "flags", "input", "output"]


def _csv_cell(v):
    s = "" if v is None else str(v)
    bad = s[:1] in ("=", "+", "-", "@", "\t", "\r")
    s = clean(s)
    return "'" + s if bad else s


def csv_row(writer, ts, exporter, f):
    writer.writerow([_csv_cell(x) for x in (
        "%.3f" % ts, exporter, f["src"], f["sport"], f["dst"], f["dport"],
        proto_name(f["proto"]), f["packets"], f["bytes"],
        "" if f["flags"] is None else f["flags"], f["input"], f["output"])])


# ------------------------------------------------------------- the loop

def process(data, exporter, clock, decoder, agg, stats, emit, writer):
    for done in agg.tick(clock):
        stats.intervals += 1
        emit(done)
    stats.datagrams += 1
    flows, reason = safe_decode(decoder, data, exporter)
    if reason is not None:
        stats.reject(reason)
        return
    stats.accept(flows)
    for f in flows:
        agg.add(f)
        if writer is not None:
            csv_row(writer, clock, exporter, f)


def run_listen(socks, decoder, agg, stats, emit, writer, count, duration,
               saver=None, stop=None):
    for s in socks:
        s.setblocking(False)
    deadline = time.time() + duration if duration else None
    try:
        while True:
            if count is not None and stats.datagrams >= count:
                break
            if deadline is not None and time.time() >= deadline:
                break
            if stop is not None and stop.is_set():
                break
            ready, _w, _e = select.select(socks, [], [], 0.2)
            for done in agg.close(time.time()):
                stats.intervals += 1
                emit(done)
            for s in ready:
                # a bounded turn per socket: a busy one must not keep the others or --duration waiting
                for _ in range(1000):
                    try:
                        data, addr = s.recvfrom(MAX_DGRAM)
                    except BlockingIOError:
                        break  # silent-ok: no datagram is queued on this socket; drain is done
                    except OSError:
                        break  # silent-ok: the socket was closed during shutdown
                    now = time.time()
                    exporter = clean(addr[0].split("%")[0])
                    local = s.getsockname()[1]
                    if saver is not None:
                        saver.write(now, exporter, addr[1], local, data)
                    process(data, exporter, now, decoder, agg, stats, emit, writer)
                    if count is not None and stats.datagrams >= count:
                        break
                if count is not None and stats.datagrams >= count:
                    break
    except KeyboardInterrupt:
        pass  # silent-ok: Ctrl+C ends the run; the final summary still prints
    for done in agg.finish():
        stats.intervals += 1
        emit(done)


def run_read(path, decoder, agg, stats, emit, writer, count, duration):
    start = None
    for ts, exporter, _sport, _dport, data in read_capture(path):
        if start is None:
            start = ts
        if count is not None and stats.datagrams >= count:
            break
        if duration is not None and ts > start + duration:
            break
        process(data, clean(exporter), ts, decoder, agg, stats, emit, None if writer is None else writer)
    for done in agg.finish():
        stats.intervals += 1
        emit(done)


# ------------------------------------------------------------- listen specs

def parse_listen(spec):
    raw = spec.strip()
    if raw.startswith("["):
        host, sep, rest = raw[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise FlowError("--listen wants HOST:PORT, got %r" % clean(spec))
        port = rest[1:]
    else:
        host, _sep, port = raw.rpartition(":")
    if not host or not port.isdigit() or not 0 <= int(port) <= 65535:
        raise FlowError("--listen wants HOST:PORT with a port 0..65535, got %r" % clean(spec))
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return host, int(port), family


def open_sockets(specs):
    socks = []
    try:
        for spec in specs:
            host, port, family = parse_listen(spec)
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, port))
            except OSError as exc:
                s.close()
                raise FlowError("cannot listen on %s: %s" % (clean(spec), exc.strerror or exc))
            socks.append(s)
    except FlowError:
        for s in socks:
            s.close()
        raise
    return socks


# ----------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(prog="netflow.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", action="append", default=[], metavar="HOST:PORT",
                   help="receive live on this UDP address (repeatable; default 0.0.0.0:2055)")
    p.add_argument("--read", metavar="FILE", help="replay a capture written by --save")
    p.add_argument("--save", metavar="FILE", help="while listening, store every datagram to a new file")
    p.add_argument("--count", type=int, metavar="N", help="stop after N datagrams")
    p.add_argument("--duration", type=float, metavar="SEC", help="stop after this many seconds")
    p.add_argument("--interval", type=float, default=10.0, metavar="SEC",
                   help="reporting interval in seconds (default 10)")
    p.add_argument("--flood-pps", type=int, default=FLOOD_PPS, metavar="N",
                   help="packets per second from which an interval is a flood (default %d)" % FLOOD_PPS)
    p.add_argument("--max-items", type=int, default=DEFAULT_MAX_ITEMS, metavar="N",
                   help="cap on talkers, conversations, ports and sources per interval (default %d)" % DEFAULT_MAX_ITEMS)
    p.add_argument("--max-templates", type=int, default=DEFAULT_MAX_TEMPLATES, metavar="N",
                   help="cap on cached templates (default %d)" % DEFAULT_MAX_TEMPLATES)
    p.add_argument("--json", action="store_true", help="print one JSON object per interval and a summary")
    p.add_argument("--csv", metavar="FILE", help="write one row per flow record to a new file")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.read and args.listen:
        parser.error("use either --read or --listen, not both")
    if args.read and args.save:
        parser.error("--save stores live traffic; it has no effect with --read")
    if not 0 < args.interval <= 86400:
        parser.error("--interval must be positive and at most a day")
    if args.count is not None and args.count < 1:
        parser.error("--count must be at least 1")
    if args.duration is not None and args.duration <= 0:
        parser.error("--duration must be positive")
    if args.flood_pps < 1:
        parser.error("--flood-pps must be at least 1")
    if args.max_items < 1 or args.max_templates < 1:
        parser.error("--max-items and --max-templates must be at least 1")
    try:
        return run(args)
    except FlowError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run(args):
    decoder = Decoder(args.max_templates)
    agg = Aggregator(args.interval, args.max_items, args.flood_pps)
    stats = Stats()
    emit = make_emit(sys.stdout, args.json)
    csv_handle = writer = None
    if args.csv:
        try:
            csv_handle = open(args.csv, "x", encoding="utf-8", newline="")
        except FileExistsError:
            raise FlowError("%s already exists; choose a new file name" % args.csv)
        except OSError as exc:
            raise FlowError("cannot create %s: %s" % (args.csv, exc.strerror or exc))
        writer = csv.writer(csv_handle)
        writer.writerow(CSV_HEADER)
    try:
        if args.read:
            if not os.path.exists(args.read):
                raise FlowError("cannot read %s: no such file" % args.read)
            if os.path.isdir(args.read) or os.path.getsize(args.read) == 0:
                raise FlowError("%s is empty" % args.read if not os.path.isdir(args.read)
                                else "cannot read %s: it is a folder" % args.read)
            run_read(args.read, decoder, agg, stats, emit, writer, args.count, args.duration)
        else:
            specs = args.listen or ["0.0.0.0:2055"]
            socks = open_sockets(specs)
            saver = None
            save_handle = None
            if args.save:
                try:
                    save_handle = open(args.save, "xb")
                except FileExistsError:
                    for s in socks:
                        s.close()
                    raise FlowError("%s already exists; choose a new file name" % args.save)
                except OSError as exc:
                    for s in socks:
                        s.close()
                    raise FlowError("cannot create %s: %s" % (args.save, exc.strerror or exc))
                saver = Saver(save_handle)
            try:
                run_listen(socks, decoder, agg, stats, emit, writer, args.count,
                           args.duration, saver)
            finally:
                for s in socks:
                    s.close()
                if save_handle is not None:
                    save_handle.close()
    finally:
        if csv_handle is not None:
            csv_handle.close()
    print_summary(sys.stdout, args.json, stats, decoder, agg)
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

    def ip4(s):
        return ipaddress.ip_address(s).packed

    def ip6(s):
        return ipaddress.ip_address(s).packed

    # ---- datagram builders, each from the published layout --------------
    def nf5(records, sampling=0):
        hdr = struct.pack("!HHIIIIBBH", 5, len(records), 0, 0, 0, 0, 0, 0, sampling)
        return hdr + b"".join(records)

    def nf5_rec(src, dst, sport, dport, proto, pkts, octets, flags=0, inp=1, outp=2):
        return struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", ip4(src), ip4(dst), ip4("0.0.0.0"),
                           inp, outp, pkts, octets, 0, 0, sport, dport, 0, flags, proto,
                           0, 0, 0, 0, 0, 0)

    def nf9(source_id, flowsets):
        return struct.pack("!HHIIII", 9, 0, 0, 0, 0, source_id) + b"".join(flowsets)

    def nf9_tmpl(tid, fields):
        fs = struct.pack("!HH", tid, len(fields)) + b"".join(struct.pack("!HH", t, l) for t, l in fields)
        return struct.pack("!HH", 0, 4 + len(fs)) + fs

    def nf9_data(tid, payloads):
        payload = b"".join(payloads)
        return struct.pack("!HH", tid, 4 + len(payload)) + payload

    V9_FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (2, 4), (1, 4), (10, 2), (14, 2)]

    def v9_rec(src, dst, sport, dport, proto, flags, pkts, byts, inp=3, outp=4):
        return struct.pack("!4s4sHHBBIIHH", ip4(src), ip4(dst), sport, dport, proto, flags, pkts, byts, inp, outp)

    def ipfix(domain_id, sets):
        body = b"".join(sets)
        return struct.pack("!HHIII", 10, 16 + len(body), 0, 0, domain_id) + body

    def ipfix_tmpl(tid, fields):
        specs = b""
        for ie, ln, ent in fields:
            if ent is None:
                specs += struct.pack("!HH", ie, ln)
            else:
                specs += struct.pack("!HH", ie | 0x8000, ln) + struct.pack("!I", ent)
        payload = struct.pack("!HH", tid, len(fields)) + specs
        return struct.pack("!HH", 2, 4 + len(payload)) + payload

    def ipfix_opts(tid, key_fields, option_fields):
        payload = struct.pack("!HHH", tid, len(key_fields) + len(option_fields), len(key_fields))
        for ie, ln in key_fields + option_fields:
            payload += struct.pack("!HH", ie, ln)
        return struct.pack("!HH", 3, 4 + len(payload)) + payload

    def ipfix_data(tid, payload):
        return struct.pack("!HH", tid, 4 + len(payload)) + payload

    IPFIX_FIELDS = [(8, 4, None), (12, 4, None), (7, 2, None), (11, 2, None),
                    (4, 1, None), (6, 1, None), (2, 4, None), (1, 4, None),
                    (152, 8, None), (153, 8, None), (82, 0xFFFF, None), (1, 4, 9)]

    def ipfix_rec(src, dst, sport, dport, proto, flags, pkts, byts, first=0, last=0, label=b"abc"):
        fixed = struct.pack("!4s4sHHBBIIQQ", ip4(src), ip4(dst), sport, dport, proto, flags, pkts, byts, first, last)
        variable = struct.pack("!B", len(label)) + label
        enterprise = b"\x00\x00\x00\x00"
        return fixed + variable + enterprise

    def tcp(sport, dport, flags):
        return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, (5 << 4), flags, 0, 0, 0)

    def udp(sport, dport):
        return struct.pack("!HHHH", sport, dport, 8, 0)

    def ipv4(src, dst, proto, l4):
        return struct.pack("!BBHHHBBH4s4s", (4 << 4) | 5, 0, 20 + len(l4), 0, 0, 64, proto, 0,
                           ip4(src), ip4(dst)) + l4

    def ipv6(src, dst, nxt, l4):
        return struct.pack("!IHBB", (6 << 28), len(l4), nxt, 64) + ip6(src) + ip6(dst) + l4

    def eth(ethertype, l3, vlan=None):
        frame = b"\x00" * 12
        if vlan is not None:
            frame += struct.pack("!HHH", 0x8100, vlan, ethertype)
        else:
            frame += struct.pack("!H", ethertype)
        return frame + l3

    def sflow(samples, agent="192.0.2.1"):
        addr = ipaddress.ip_address(agent)
        atype = 1 if addr.version == 4 else 2
        return (struct.pack("!II", 5, atype) + addr.packed
                + struct.pack("!IIII", 0, 0, 0, len(samples)) + b"".join(samples))

    def sflow_raw(packet, frame_len=None):
        if frame_len is None:
            frame_len = len(packet)
        pad = (4 - (len(packet) % 4)) % 4
        body = struct.pack("!IIII", 1, frame_len, 0, len(packet)) + packet + b"\x00" * pad
        return struct.pack("!II", 1, len(body)) + body

    def sflow_flow(records, rate, expanded=False, inp=5, outp=6):
        if expanded:
            body = struct.pack("!IIIIII", 0, 0, 0, rate, 0, 0) + struct.pack("!IIIII", 0, inp, 0, outp, len(records))
        else:
            body = struct.pack("!IIIII", 0, 0, rate, 0, 0) + struct.pack("!III", inp, outp, len(records))
        body += b"".join(records)
        return struct.pack("!II", 3 if expanded else 1, len(body)) + body

    def sflow_counter():
        body = struct.pack("!I", 0)
        return struct.pack("!II", 2, len(body)) + body

    # ---- the concrete datagrams, with hand-computed field values --------
    dg_v5 = nf5([nf5_rec("192.0.2.1", "203.0.113.1", 12345, 80, 6, 10, 1000, flags=0x02),
                 nf5_rec("192.0.2.2", "203.0.113.1", 53, 33000, 17, 5, 500)])
    dg_v9_tmpl = nf9(7, [nf9_tmpl(256, V9_FIELDS)])
    dg_v9_data = nf9(7, [nf9_data(256, [v9_rec("192.0.2.1", "203.0.113.2", 1000, 443, 6, 0x10, 20, 2000),
                                        v9_rec("192.0.2.3", "203.0.113.2", 123, 5000, 17, 0, 7, 700)])])
    dg_ipfix_tmpl = ipfix(9, [ipfix_tmpl(256, IPFIX_FIELDS)])
    dg_ipfix_opts = ipfix(9, [ipfix_opts(257, [(1, 4)], [(2, 4)])])
    dg_ipfix_data = ipfix(9, [ipfix_data(256, ipfix_rec("198.51.100.1", "203.0.113.3", 2000, 22, 6, 0x02, 3, 300, 100, 200)
                                                + ipfix_rec("198.51.100.2", "203.0.113.3", 1900, 40000, 17, 0, 4, 400))])
    dg_sflow4 = sflow([sflow_flow([sflow_raw(eth(0x0800, ipv4("192.0.2.5", "203.0.113.4", 6, tcp(5555, 80, 0x02))), frame_len=64)], rate=100)])
    dg_sflow6 = sflow([sflow_flow([sflow_raw(eth(0x86DD, ipv6("2001:db8::1", "2001:db8::2", 6, tcp(6666, 443, 0x10)), vlan=100), frame_len=100)], rate=512, expanded=True)],
                      agent="2001:db8::ff")
    dg_sflow_counter = sflow([sflow_counter()])
    dg_short = b""
    dg_badver = struct.pack("!H", 8) + b"rest of a datagram"
    dg_badlen = nf5([nf5_rec("192.0.2.1", "203.0.113.1", 1, 1, 6, 1, 1)])[:40]  # header claims 1 record, body cut
    dg_data_first = ipfix(9, [ipfix_data(999, b"\x00" * 16)])  # template 999 never defined

    # ---- unit decode: assert every decoded field value ------------------
    dec = Decoder()
    check("v5 decodes two records", dec.decode(dg_v5, "192.0.2.254") == [
        _flow("192.0.2.1", "203.0.113.1", 12345, 80, 6, 10, 1000, 0x02, 1, 2, 0, 0),
        _flow("192.0.2.2", "203.0.113.1", 53, 33000, 17, 5, 500, 0, 1, 2, 0, 0)],
        repr(dec.decode(dg_v5, "192.0.2.254")))
    check("v5 sampling scales counts", dec.decode(nf5([nf5_rec("192.0.2.1", "203.0.113.1", 1, 1, 6, 10, 100)], sampling=1000), "192.0.2.254")[0]["packets"] == 10000)
    # v9: data before template is rejected, template is accepted, data after decodes
    d9 = Decoder()
    check("v9 data before its template is rejected", safe_decode(d9, dg_v9_data, "192.0.2.254") == (None, "data set without a known template"))
    check("v9 template set is accepted with no flows", d9.decode(dg_v9_tmpl, "192.0.2.254") == [])
    v9flows = d9.decode(dg_v9_data, "192.0.2.254")
    check("v9 data after its template decodes", v9flows == [
        _flow("192.0.2.1", "203.0.113.2", 1000, 443, 6, 20, 2000, 0x10, 3, 4, None, None),
        _flow("192.0.2.3", "203.0.113.2", 123, 5000, 17, 7, 700, 0, 3, 4, None, None)],
        repr(v9flows))
    # ipfix: variable length and enterprise fields skipped, time fields kept
    di = Decoder()
    check("ipfix data before its template is rejected", safe_decode(di, dg_ipfix_data, "192.0.2.254") == (None, "data set without a known template"))
    check("ipfix template accepted", di.decode(dg_ipfix_tmpl, "192.0.2.254") == [])
    check("ipfix options template accepted and counted", di.decode(dg_ipfix_opts, "192.0.2.254") == [] and di.options_templates == 1)
    iflows = di.decode(dg_ipfix_data, "192.0.2.254")
    check("ipfix data decodes past variable and enterprise fields", iflows == [
        _flow("198.51.100.1", "203.0.113.3", 2000, 22, 6, 3, 300, 0x02, None, None, 100, 200),
        _flow("198.51.100.2", "203.0.113.3", 1900, 40000, 17, 4, 400, 0, None, None, 0, 0)],
        repr(iflows))
    # sflow: ipv4 tcp, and vlan-tagged ipv6 tcp, with the sampling rate applied
    ds = Decoder()
    s4 = ds.decode(dg_sflow4, "192.0.2.254")
    check("sflow ipv4 tcp sample scaled by rate", s4 == [
        _flow("192.0.2.5", "203.0.113.4", 5555, 80, 6, 100, 6400, 0x02, 5, 6, None, None)], repr(s4))
    s6 = ds.decode(dg_sflow6, "192.0.2.254")
    check("sflow vlan-tagged ipv6 tcp expanded sample", s6 == [
        _flow("2001:db8::1", "2001:db8::2", 6666, 443, 6, 512, 51200, 0x10, 5, 6, None, None)], repr(s6))
    check("sflow counter sample accounted not decoded", ds.decode(dg_sflow_counter, "192.0.2.254") == [] and ds.counter_samples == 1)
    check("too short is rejected", safe_decode(ds, dg_short, "192.0.2.254") == (None, "too short"))
    check("unknown version is rejected", safe_decode(ds, dg_badver, "192.0.2.254") == (None, "unknown version"))
    check("bad length is rejected", safe_decode(ds, dg_badlen, "192.0.2.254") == (None, "bad length"))
    check("data without a known template is rejected", safe_decode(ds, dg_data_first, "192.0.2.254") == (None, "data set without a known template"))

    # ---- flood classifier, both classes ---------------------------------
    check("below threshold is not a flood", classify_window(40000, 0, 40000, 0, 0, (("udp", 80, False), 40000), 50000) == (None, None))
    check("udp flood named", classify_window(60000, 0, 60000, 0, 0, (("udp", 9999, False), 60000), 50000) == ("MEDIUM", "UDP flood (port 9999)"))
    check("dns amplification named", classify_window(120000, 0, 120000, 0, 0, (("udp", 53, True), 120000), 50000) == ("HIGH", "DNS amplification"))
    check("syn flood named", classify_window(300000, 300000, 0, 0, 300000, (("tcp", 80, False), 10), 50000) == ("CRITICAL", "SYN flood"))
    check("icmp flood named", classify_window(60000, 0, 0, 60000, 0, None, 50000) == ("MEDIUM", "ICMP flood"))

    # the share of a protocol does not depend on the length of the interval
    for seconds in (1, 10, 60):
        ag = Aggregator(seconds, 100, 100)
        ag.tick(0)
        ag.add(_flow("192.0.2.1", "203.0.113.1", 1, 443, 6, 170 * seconds, 1, 0x10))
        ag.add(_flow("192.0.2.1", "203.0.113.1", 1, 9999, 17, 30 * seconds, 1))
        ag.add(_flow("192.0.2.1", "203.0.113.1", 0, 2048, 1, seconds, 1))
        got = ag.close(seconds + 0.5)[0]
        check("85 percent tcp is no udp flood, %d s" % seconds, got["flood"] == {"severity": "HIGH", "kind": "TCP flood (port 443)"}, repr(got["flood"]))
        check("an icmp type is no port", [p[0] for p in got["top_ports"]] == ["tcp", "udp"], repr(got["top_ports"]))
        check("a closed interval is given once", ag.close(seconds * 9) == [] and ag.finish() == [])

    # ---- sampling announced in options, per exporter and sampler --------
    def amounts(decoder, datagram, exporter="192.0.2.254"):
        return [(f["packets"], f["bytes"]) for f in decoder.decode(datagram, exporter)]
    do = Decoder()
    do.decode(dg_v9_tmpl, "192.0.2.254")
    do.decode(dg_v9_tmpl, "192.0.2.253")
    opts = struct.pack("!HHHHHHHH", 1, 20, 257, 4, 4, 1, 4, 34) + struct.pack("!HH", 4, 0)
    check("v9 options template and data are accepted", do.decode(nf9(7, [opts]), "192.0.2.254") == []
          and do.decode(nf9(7, [nf9_data(257, [struct.pack("!II", 0, 100)])]), "192.0.2.254") == [] and do.options_templates == 1)
    check("v9 flows are scaled by the announced rate", amounts(do, dg_v9_data) == [(2000, 200000), (700, 70000)], repr(amounts(do, dg_v9_data)))
    check("another exporter keeps its own rate", amounts(do, dg_v9_data, "192.0.2.253") == [(20, 2000), (7, 700)])
    dp = Decoder()
    dp.decode(ipfix(1, [ipfix_opts(300, [(302, 2)], [(305, 4), (306, 4)]),
                        ipfix_data(300, struct.pack("!HII", 5, 2, 126) + struct.pack("!HII", 6, 1, 9)),
                        ipfix_tmpl(301, [(302, 2, None), (2, 4, None), (1, 4, None), (2, 4, REVERSE), (1, 4, REVERSE), (8, 4, None), (12, 4, None)])]), "x")
    pay = b"".join(struct.pack("!HIIII4s4s", i, 3, 300, 1, 50, ip4("192.0.2.1"), ip4("192.0.2.2")) for i in (5, 6, 0))
    two = dp.decode(ipfix(1, [ipfix_data(301, pay)]), "x")
    check("ipfix flows are scaled by their sampler, both ways", [(f["src"][-1], f["packets"], f["bytes"]) for f in two] == [
        ("1", 192, 19200), ("2", 64, 3200), ("1", 30, 3000), ("2", 10, 500), ("1", 3, 300), ("2", 1, 50)], repr(two))
    dp.decode(ipfix(1, [struct.pack("!HHHH", 2, 8, 301, 0)]), "x")
    check("a withdrawn template is forgotten", safe_decode(dp, ipfix(1, [ipfix_data(301, pay)]), "x")[1] == "data set without a known template"
          and dp.unknown_sets == 1)
    both = Decoder()
    both.decode(ipfix(1, [ipfix_tmpl(256, [(8, 4, None), (12, 4, None), (27, 16, None), (28, 16, None), (86, 4, None), (24, 4, None), (2, 4, None), (23, 4, None)])]), "x")
    got = both.decode(ipfix(1, [ipfix_data(256, bytes(8) + ip6("2001:db8::1") + ip6("2001:db8::2") + struct.pack("!IIII", 9, 8, 7, 6))]), "x")[0]
    check("a template for both families, and the counter that is used", (got["src"], got["dst"], got["packets"], got["bytes"])
          == ("2001:db8::1", "2001:db8::2", 7, 6), repr(got))
    # ---- sflow: vendor formats, plain ip, fragments, extension headers ---
    dx = Decoder()
    vendor = struct.pack("!II", (9 << 12) | 1, 4) + bytes(4)
    check("a vendor sample is not read as a standard one", dx.decode(sflow([vendor]), "x") == []
          and dx.decode(sflow([sflow_flow([vendor], 10)]), "x") == [] and dx.other_samples == 1)
    frag = bytearray(ipv4("192.0.2.5", "203.0.113.4", 17, udp(5555, 80)))
    frag[7] = 9
    hop = ipv6("2001:db8::1", "2001:db8::2", 0, bytes([44, 0]) + bytes(6) + bytes([17, 0, 0, 1, 0, 0, 0, 1]) + udp(53, 99))
    got = dx.decode(sflow([sflow_flow([sflow_raw(eth(0x0800, bytes(frag)))], 10), sflow_flow([sflow_raw(eth(0x86DD, hop))], 10)]), "x")
    check("fragments and ipv6 extension headers", [(f["proto"], f["sport"], f["dport"]) for f in got] == [(17, None, None), (17, 53, 99)], repr(got))
    plain = ipv4("192.0.2.5", "203.0.113.4", 17, udp(5555, 80))
    got = dx.decode(sflow([sflow_flow([struct.pack("!IIIIII", 1, 16 + len(plain), 11, len(plain), 0, len(plain)) + plain], 10)]), "x")
    check("a sample that starts with the ip header", [(f["src"], f["dport"], f["bytes"]) for f in got] == [("192.0.2.5", 80, 280)], repr(got))

    # ---- robustness: every truncation and random datagrams --------------
    samples = [dg_v5, dg_v9_tmpl, dg_v9_data, dg_ipfix_tmpl, dg_ipfix_opts,
               dg_ipfix_data, dg_sflow4, dg_sflow6, dg_sflow_counter, dg_badver, dg_badlen, dg_data_first]
    rob = Decoder()
    handled = 0
    unexpected = []
    began = time.time()
    for d in samples:
        for k in range(len(d) + 1):
            handled += 1
            try:
                rob.decode(d[:k], "192.0.2.1")
            except Reject:
                pass
            except Exception as exc:  # a bug in bounds checking would land here
                unexpected.append("%s[:%d] %r" % (type(exc).__name__, k, exc))
    rnd = random.Random(20240607)
    for _ in range(6000):
        handled += 1
        n = rnd.randrange(0, 64)
        d = bytes(rnd.randrange(256) for _ in range(n))
        try:
            rob.decode(d, "192.0.2.1")
        except Reject:
            pass
        except Exception as exc:
            unexpected.append("random %r" % exc)
    elapsed = time.time() - began
    check("every truncation and random datagram handled without an unexpected exception", not unexpected, repr(unexpected[:3]))
    check("robustness pass finished quickly", elapsed < 20.0, "%.2fs" % elapsed)
    check("robustness pass covered every case", handled == sum(len(d) + 1 for d in samples) + 6000, repr(handled))

    # ---- live receive over UDP, with the aggregated numbers -------------
    s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s1.bind(("127.0.0.1", 0))
    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s2.bind(("127.0.0.1", 0))
    p1 = s1.getsockname()[1]
    p2 = s2.getsockname()[1]
    live_dec = Decoder()
    live_agg = Aggregator(10.0, DEFAULT_MAX_ITEMS, FLOOD_PPS)
    live_stats = Stats()
    collected = []
    stop = threading.Event()
    with tempfile.TemporaryDirectory() as tmp:
        save_path = os.path.join(tmp, "live.cap")
        save_handle = open(save_path, "xb")
        saver = Saver(save_handle)
        worker = threading.Thread(target=run_listen, kwargs=dict(
            socks=[s1, s2], decoder=live_dec, agg=live_agg, stats=live_stats,
            emit=collected.append, writer=None, count=None, duration=8.0,
            saver=saver, stop=stop))
        worker.start()
        # socket 1 keeps template ahead of data; socket 2 proves a second listener works
        ordered = [dg_v9_tmpl, dg_v9_data, dg_ipfix_tmpl, dg_ipfix_data, dg_v5,
                   dg_sflow4, dg_sflow6, dg_short, dg_badver, dg_badlen, dg_data_first]
        extra = [nf5([nf5_rec("192.0.2.9", "203.0.113.9", 1, 1, 6, 1, 100)])]
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        time.sleep(0.3)
        for d in ordered:
            client.sendto(d, ("127.0.0.1", p1))
            time.sleep(0.004)
        for d in extra:
            client.sendto(d, ("127.0.0.1", p2))
            time.sleep(0.004)
        client.close()
        target = len(ordered) + len(extra)
        waited = 0.0
        while live_stats.datagrams < target and waited < 5.0:
            time.sleep(0.05)
            waited += 0.05
        stop.set()
        worker.join(timeout=5)
        save_handle.close()

        check("every datagram was received", live_stats.datagrams == target, repr(live_stats.datagrams))
        check("accepted and rejected counts", (live_stats.accepted, live_stats.rejected) == (8, 4),
              repr((live_stats.accepted, live_stats.rejected)))
        check("reject reasons tallied", live_stats.reasons == {
            "too short": 1, "unknown version": 1, "bad length": 1, "data set without a known template": 1},
            repr(live_stats.reasons))
        # hand-computed totals: v5 (10+5), v9 (20+7), ipfix (3+4), sflow4 (100), sflow6 (512), extra (1)
        check("flow count", live_stats.flows == 9, repr(live_stats.flows))
        check("total packets", live_stats.packets == 662, repr(live_stats.packets))
        # bytes: 1000+500 +2000+700 +300+400 +6400 +51200 +100
        check("total bytes", live_stats.byts == 62600, repr(live_stats.byts))
        ivs = live_agg.finish()
        check("one interval remained to flush", len(ivs) == 1 or len(collected) >= 1, repr((len(ivs), len(collected))))
        iv = ivs[0] if ivs else collected[-1]
        check("interval packet and flow totals", iv["packets"] == 662 and iv["flows"] == 9, repr((iv["packets"], iv["flows"])))
        check("interval byte total", iv["bytes"] == 62600, repr(iv["bytes"]))
        # distinct sources: 192.0.2.1, .2, .3, .5, .9, 198.51.100.1, .2, 2001:db8::1
        check("distinct sources", iv["distinct_sources"] == 8, repr(iv["distinct_sources"]))
        protos = dict((name, pk) for name, pk, _pct in iv["protocols"])
        # TCP packets: 10 +20 +3 +100(sflow4) +512(sflow6) +1 = 646 ; UDP: 5 +7 +4 = 16
        check("protocol packet shares", protos.get("TCP") == 646 and protos.get("UDP") == 16, repr(protos))
        check("top talker is the sampled ipv6 host", iv["top_talkers"][0][0] == "2001:db8::1"
              and iv["top_talkers"][0][2] == 51200, repr(iv["top_talkers"][:2]))

        # ---- --save round trip: replay reproduces the same totals -------
        code, out, err = run_cli("--read", save_path, "--json")
        objs = [json.loads(line) for line in out.splitlines()]
        summ = [o for o in objs if o["type"] == "summary"][0]
        check("replay matches the live totals", code == 0 and summ["accepted"] == 8 and summ["rejected"] == 4
              and summ["flows"] == 9 and summ["packets"] == 662 and summ["bytes"] == 62600, out + err)

        # ---- --csv one row per flow -------------------------------------
        csv_path = os.path.join(tmp, "flows.csv")
        code, out, err = run_cli("--read", save_path, "--csv", csv_path)
        rows = list(csv.reader(open(csv_path, encoding="utf-8", newline="")))
        check("csv has a header and one row per flow", code == 0 and rows[0] == CSV_HEADER
              and len(rows) == 1 + 9, repr(len(rows)))
        check("csv carries decoded values", any(r[2] == "192.0.2.5" and r[6] == "TCP" and r[7] == "100" for r in rows[1:]), repr(rows[1:3]))
        code, out, err = run_cli("--read", save_path, "--csv", csv_path)
        check("csv is not overwritten", code == 1 and "already exists" in err, err)

        # ---- deterministic intervals from a crafted capture -------------
        two_path = os.path.join(tmp, "two.cap")
        with open(two_path, "xb") as fh:
            sv = Saver(fh)
            sv.write(1000.1, "192.0.2.254", 2055, 2055, dg_v9_tmpl)   # interval 100
            sv.write(1000.5, "192.0.2.254", 2055, 2055, dg_v9_data)   # interval 100
            sv.write(1012.0, "192.0.2.254", 2055, 2055, dg_v5)        # interval 101
        code, out, err = run_cli("--read", two_path, "--interval", "10", "--json")
        objs = [json.loads(line) for line in out.splitlines()]
        intervals = [o for o in objs if o["type"] == "interval"]
        check("two reporting intervals", code == 0 and len(intervals) == 2, out + err)
        check("first interval has the v9 flows", intervals[0]["flows"] == 2 and intervals[0]["datagrams"] == 2
              and intervals[0]["packets"] == 27, repr(intervals[0]))
        check("second interval has the v5 flows", intervals[1]["flows"] == 2 and intervals[1]["packets"] == 15, repr(intervals[1]))
        check("first interval pps uses the interval length", abs(intervals[0]["pps"] - 2.7) < 1e-6, repr(intervals[0]["pps"]))

        # ---- --count and --duration in read mode ------------------------
        code, out, err = run_cli("--read", two_path, "--count", "2", "--json")
        summ = [json.loads(line) for line in out.splitlines() if json.loads(line)["type"] == "summary"][0]
        check("--count stops after N datagrams", code == 0 and summ["datagrams"] == 2, out + err)
        code, out, err = run_cli("--read", two_path, "--duration", "5", "--json")
        summ = [json.loads(line) for line in out.splitlines() if json.loads(line)["type"] == "summary"][0]
        check("--duration stops at capture time", code == 0 and summ["datagrams"] == 2, out + err)

        # ---- flood through the aggregation path with a low threshold ----
        flood_path = os.path.join(tmp, "flood.cap")
        with open(flood_path, "xb") as fh:
            sv = Saver(fh)
            sv.write(2000.0, "192.0.2.254", 2055, 2055,
                     nf5([nf5_rec("192.0.2.10", "203.0.113.20", 40000, 9999, 17, 200, 20000)]))
        code, out, err = run_cli("--read", flood_path, "--interval", "10", "--flood-pps", "15", "--json")
        iv = [json.loads(line) for line in out.splitlines() if json.loads(line)["type"] == "interval"][0]
        check("flood detected through aggregation", code == 0 and iv["flood"] is not None
              and "UDP flood" in iv["flood"]["kind"], repr(iv.get("flood")))

        # ---- caps are enforced and reported -----------------------------
        cap_path = os.path.join(tmp, "cap.cap")
        with open(cap_path, "xb") as fh:
            sv = Saver(fh)
            recs = [nf5_rec("192.0.2.%d" % (i + 1), "203.0.113.1", 1, 1, 6, 1, 10) for i in range(5)]
            sv.write(3000.0, "192.0.2.254", 2055, 2055, nf5(recs))
        code, out, err = run_cli("--read", cap_path, "--max-items", "2", "--json")
        iv = [json.loads(line) for line in out.splitlines() if json.loads(line)["type"] == "interval"][0]
        summ = [json.loads(line) for line in out.splitlines() if json.loads(line)["type"] == "summary"][0]
        check("source table is capped", iv["distinct_sources"] == 2 and iv["sources_capped"], repr(iv["distinct_sources"]))
        check("cap drops are reported", summ["capped"]["talkers"] >= 1, repr(summ["capped"]))

        # ---- template cache cap -----------------------------------------
        capdec = Decoder(max_templates=1)
        capdec.decode(nf9(1, [nf9_tmpl(256, V9_FIELDS)]), "192.0.2.1")
        capdec.decode(nf9(2, [nf9_tmpl(300, V9_FIELDS)]), "192.0.2.1")
        check("template cache cap drops the second template", capdec.templates_learned == 1 and capdec.templates_dropped == 1,
              repr((capdec.templates_learned, capdec.templates_dropped)))

        # ---- text output smoke ------------------------------------------
        code, out, err = run_cli("--read", save_path)
        check("text output prints a summary", code == 0 and "Summary:" in out and "rejected:" in out, out + err)

        # ---- a text interval renders every section ----------------------
        text = interval_text(iv)
        check("interval text has rate and protocols", "rate:" in text and "protocols:" in text, text)

        # ---- csv formula-injection guard --------------------------------
        check("csv guard neutralizes a leading equals", _csv_cell("=HACK()") == "'=HACK()")
        check("csv guard neutralizes a leading plus", _csv_cell("+1") == "'+1")
        check("csv guard leaves a plain value alone", _csv_cell("192.0.2.1") == "192.0.2.1")

        # ---- read-mode input errors -------------------------------------
        empty_path = os.path.join(tmp, "empty.cap")
        open(empty_path, "xb").close()
        bad_magic = os.path.join(tmp, "bad.cap")
        with open(bad_magic, "xb") as fh:
            fh.write(b"not a capture file at all\n")
        trunc = os.path.join(tmp, "trunc.cap")
        with open(trunc, "xb") as fh:
            fh.write(MAGIC + struct.pack("!dB", 1.0, 4) + ip4("192.0.2.1") + struct.pack("!HHI", 1, 1, 100) + b"short")
        for name, argv, want in (
                ("missing file", ["--read", os.path.join(tmp, "nope.cap")], "no such file"),
                ("empty file", ["--read", empty_path], "is empty"),
                ("folder", ["--read", tmp], "folder"),
                ("bad magic", ["--read", bad_magic], "not a capture file"),
                ("truncated", ["--read", trunc], "truncated")):
            code, out, err = run_cli(*argv)
            check("input error: " + name, code == 1 and want in err, "%r %r" % (code, err))

    # ---- a live listen smoke test, no traffic ---------------------------
    code, out, err = run_cli("--listen", "127.0.0.1:0", "--duration", "0.3", "--json")
    check("listen runs and summarizes with no traffic", code == 0 and '"type": "summary"' in out, out + err)

    # ---- usage errors ---------------------------------------------------
    for name, argv in (("read and listen together", ["--read", "x", "--listen", "127.0.0.1:1"]),
                       ("save with read", ["--read", "x", "--save", "y"]),
                       ("zero interval", ["--read", "x", "--interval", "0"]),
                       ("zero count", ["--read", "x", "--count", "0"]),
                       ("negative duration", ["--read", "x", "--duration", "-1"]),
                       ("bad flood", ["--read", "x", "--flood-pps", "0"]),
                       ("bad listen spec", ["--listen", "noport", "--duration", "0.1"]),
                       ("bad listen port", ["--listen", "127.0.0.1:0x10", "--duration", "0.1"])):
        code, out, err = run_cli(*argv)
        if name in ("bad listen spec", "bad listen port"):
            check("usage: " + name, code == 1 and "error:" in err, "%r %r" % (code, err))
        else:
            check("usage: " + name, code == 2, "%r %r" % (code, err))

    s1.close()
    s2.close()

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; decoders and aggregation are exercised over UDP on "
          "127.0.0.1 and from saved captures; not tested against a real router, firewall "
          "or sFlow agent)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
