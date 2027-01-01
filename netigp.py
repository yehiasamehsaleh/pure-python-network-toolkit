#!/usr/bin/env python3
"""OSPF collector: becomes a neighbour of one router and receives the whole
link-state database, then every later change. Standard library only.

A capture can only overhear the updates that happen to cross the wire. This
tool takes part in the protocol instead: it sends hellos, goes through the
database exchange with the router next to it, requests every LSA, and stays
a neighbour so that each new LSA is flooded to it. What it learns is written
as one JSON line per Router LSA, the history format that nettopo.py reads:

  python netigp.py --address 10.9.0.2/30 --lsdb-out lsas.jsonl
  python nettopo.py lsas.jsonl --summary
  python nettopo.py lsas.jsonl --timeline

It is a listener only. It originates no LSA of its own, so no router ever
computes a path through it, and it announces no network.

Needs: a raw socket for IP protocol 89, which means root on Linux or an
administrator on Windows, and an address on a link where a router runs OSPF
version 2 without authentication. The area, the hello and dead intervals,
the subnet mask and the MTU must equal the router's, as for any neighbour.
Stub and not-so-stubby areas are recognised from the router's hello. On a link
with several routers the collector joins the designated router or its backup,
because only those two exchange their database with everyone.
The collector always takes the slave role of the database exchange, which
needs a router ID lower than the neighbour's; the default 0.0.0.1 is lower
than any real one.

Options: --address A/LEN (required), --area, --router-id, --hello, --dead,
--mtu, --lsdb-out FILE, --duration SEC, --json, --selftest.
"""
import argparse
import contextlib
import heapq
import io
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import tempfile
import time

ALL_ROUTERS = "224.0.0.5"
MAX_AGE = 3600
HELLO, DBD, LSR, LSU, ACK = 1, 2, 3, 4, 5
FLAG_INIT, FLAG_MORE, FLAG_MASTER = 4, 2, 1
LINK_KINDS = {1: "p2p", 2: "transit", 3: "stub", 4: "virtual"}
MAX_LSAS = 200000   # the database held in memory is capped; what does not fit is counted


class IgpError(Exception):
    pass


def ip4(raw):
    return "%d.%d.%d.%d" % tuple(raw)


def pack4(text):
    return socket.inet_aton(text)


def checksum(data):
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build(kind, router_id, area, body):
    head = struct.pack("!BBH4s4sHH8s", 2, kind, 24 + len(body), pack4(router_id), pack4(area), 0, 0, bytes(8))
    packet = head + body
    return packet[:12] + struct.pack("!H", checksum(packet)) + packet[14:]


def parse(packet):
    """Returns (kind, router id, area, body), or None for anything that is
    not a sound OSPF version 2 packet without authentication."""
    if len(packet) < 24:
        return None
    version, kind, length = struct.unpack("!BBH", packet[:4])
    if version != 2 or not 24 <= length <= len(packet) or kind not in (HELLO, DBD, LSR, LSU, ACK):
        return None
    packet = packet[:length]
    if struct.unpack("!H", packet[14:16])[0] != 0:
        return None  # authentication in use: this collector does not take part
    if checksum(packet[:16] + packet[24:]) != 0:
        return None
    return kind, ip4(packet[4:8]), ip4(packet[8:12]), packet[24:]


def signed(seq):
    """LSA sequence numbers are signed 32-bit values that only grow."""
    return seq - (1 << 32) if seq >= (1 << 31) else seq


def lsa_headers(body):
    """Split a run of 20-byte LSA headers: [(key, sequence, age, raw header)]."""
    out = []
    for at in range(0, len(body) - 19, 20):
        age, _options, kind = struct.unpack("!HBB", body[at:at + 4])
        seq = struct.unpack("!I", body[at + 12:at + 16])[0]
        key = (kind, ip4(body[at + 4:at + 8]), ip4(body[at + 8:at + 12]))
        out.append((key, seq, age & 0x7FFF, body[at:at + 20]))
    return out


def router_links(lsa):
    """Links of a Router LSA given whole (header included)."""
    body, links = lsa[20:], []
    if len(body) < 4:
        return links
    at = 4
    for _ in range(min(struct.unpack("!H", body[2:4])[0], 4096)):
        if at + 12 > len(body):
            break
        kind, tos, metric = struct.unpack("!BBH", body[at + 8:at + 12])
        if kind in LINK_KINDS:
            links.append({"type": LINK_KINDS[kind], "id": ip4(body[at:at + 4]), "data": ip4(body[at + 4:at + 8]),
                          "metric": metric})
        at += 12 + 4 * tos
    return links


class Collector(object):
    """The protocol logic, free of sockets: feed it received packets and the
    clock, and it returns the packets to send. States follow RFC 2328
    section 10.1: down, init, exstart, exchange, loading, full."""

    def __init__(self, address, router_id="0.0.0.1", area="0.0.0.0", hello=10, dead=40, mtu=1500):
        self.iface = ipaddress.ip_interface(address)
        self.me, self.area, self.hello, self.dead, self.mtu = router_id, area, hello, dead, mtu
        self.state = "down"
        self.nbr = self.nbr_addr = None
        self.nbr_dr = "0.0.0.0"
        self.last_heard = self.next_hello = self.next_resend = 0.0
        self.dd_seq = 0
        self.last_dbd = None
        self.wanted = {}
        self.asked = ()        # the LSAs of the request that is on its way
        self.options = 0x02    # the kind of area: 0x02 normal, 0x08 not-so-stubby, neither stub
        self.db = {}           # key -> (sequence, age, checksum)
        self.events = []       # (time, text)
        self.records = []      # router LSAs ready to be written: dicts in the nettopo history form
        self.rejected = 0
        self.dropped = 0

    def note(self, now, text):
        self.events.append((now, text))

    def _set(self, now, state, why=""):
        if state != self.state:
            self.note(now, "neighbour %s: %s -> %s%s" % (self.nbr or "?", self.state, state, " (%s)" % why if why else ""))
            self.state = state

    def _hello(self):
        mask = pack4(str(self.iface.netmask))
        body = mask + struct.pack("!HBBI", self.hello, self.options, 0, self.dead) + pack4(self.nbr_dr) + pack4("0.0.0.0")
        if self.nbr:
            body += pack4(self.nbr)
        return (ALL_ROUTERS, build(HELLO, self.me, self.area, body))

    def _dbd(self, flags, seq):
        packet = build(DBD, self.me, self.area, struct.pack("!HBBI", self.mtu, self.options & 0x02, flags, seq))
        self.last_dbd = packet
        return (self.nbr_addr, packet)

    def _requests(self):
        keys = self.asked = heapq.nsmallest(80, self.wanted)
        body = b"".join(struct.pack("!I", k[0]) + pack4(k[1]) + pack4(k[2]) for k in keys)
        return (self.nbr_addr, build(LSR, self.me, self.area, body))

    def _down(self, now, why):
        self._set(now, "down", why)
        self.nbr = self.nbr_addr = None
        self.nbr_dr = "0.0.0.0"
        self.wanted = {}

    def _newer(self, key, seq, age, check):
        """Whether an LSA is newer than the copy held, RFC 2328 section 13.1."""
        if key not in self.db:
            return age < MAX_AGE    # the withdrawal of something never held is no news
        have_seq, have_age, have_check = self.db[key]
        if seq != have_seq or check != have_check:
            return (signed(seq), check) > (signed(have_seq), have_check)
        return age >= MAX_AGE > have_age

    def tick(self, now):
        """Timers. Returns packets to send."""
        out = []
        if self.state != "down" and now - self.last_heard > self.dead:
            self._down(now, "no hello for %d s" % self.dead)
        if now >= self.next_hello:
            out.append(self._hello())
            self.next_hello = now + self.hello
        if now >= self.next_resend:
            self.next_resend = now + 5
            if self.state == "exstart":
                out.append(self._dbd(FLAG_INIT | FLAG_MORE | FLAG_MASTER, self.dd_seq))
            elif self.state == "loading" and self.wanted:
                out.append(self._requests())
        return out

    def receive(self, now, source, packet):
        """One received OSPF packet (without the IP header). Returns packets to send."""
        try:
            return self._receive(now, source, packet)
        except (struct.error, IndexError, ValueError, OSError):
            self.rejected += 1  # a malformed packet is counted and otherwise ignored
            return []

    def _receive(self, now, source, packet):
        parsed = parse(packet)
        if parsed is None:
            self.rejected += 1
            return []
        kind, rid, area, body = parsed
        if rid == self.me or area != self.area or ipaddress.ip_address(source) not in self.iface.network:
            self.rejected += 1
            return []
        out = []
        if kind == HELLO:
            if len(body) < 20:
                self.rejected += 1
                return []
            every, options, _priority, dead = struct.unpack("!HBBI", body[4:12])
            wrong = []
            if every != self.hello:
                wrong.append("hello interval %d s, ours %d s" % (every, self.hello))
            if dead != self.dead:
                wrong.append("dead interval %d s, ours %d s" % (dead, self.dead))
            if body[:4] != pack4(str(self.iface.netmask)) and self.iface.network.prefixlen < 31:
                wrong.append("subnet mask %s, ours %s" % (ip4(body[:4]), self.iface.netmask))
            if wrong:
                self.note(now, "hello from %s ignored: %s" % (rid, "; ".join(wrong)))
                return []
            leaders = (ip4(body[12:16]), ip4(body[16:20]))     # the designated router and its backup
            if leaders != ("0.0.0.0", "0.0.0.0") and source not in leaders:
                if rid == self.nbr:
                    self._down(now, "it is not the designated router, that is %s" % leaders[0])
                return []   # it exchanges nothing with us
            self.options = options & 0x0A
            if self.nbr is None:
                self.nbr, self.nbr_addr = rid, source
                self._set(now, "init")
                out.append(self._hello())  # answer at once so the router sees us without waiting a full interval
            if rid != self.nbr:
                return out  # one neighbour at a time; others on the link are left alone
            self.last_heard = now
            self.nbr_dr = ip4(body[12:16])
            listed = any(ip4(body[i:i + 4]) == self.me for i in range(20, len(body) - 3, 4))
            if listed and self.state == "init":
                self.dd_seq = int(now) & 0x7FFFFFFF
                self._set(now, "exstart")
                out.append(self._dbd(FLAG_INIT | FLAG_MORE | FLAG_MASTER, self.dd_seq))
                self.next_resend = now + 5
            elif not listed and self.state not in ("down", "init"):
                self._set(now, "init", "the router no longer lists this collector")
                self.wanted = {}
            return out
        if rid != self.nbr or self.state in ("down", "init"):
            return out
        if kind == DBD:
            if len(body) < 8:
                self.rejected += 1
                return out
            mtu, _options, flags, seq = struct.unpack("!HBBI", body[:8])
            if self.state in ("exchange", "loading", "full"):
                if seq == self.dd_seq and self.last_dbd:
                    out.append((self.nbr_addr, self.last_dbd))  # the router repeated itself: repeat the answer
                    return out
                if flags & FLAG_INIT:
                    self._set(now, "exstart", "the router restarted the exchange")
                    self.wanted = {}
            if self.state == "exstart":
                if not (flags & FLAG_INIT and flags & FLAG_MASTER):
                    return out
                if pack4(rid) <= pack4(self.me):
                    self.note(now, "router %s has the lower router ID, so it will not lead the exchange; "
                                   "start this collector with a lower --router-id" % rid)
                    return out
                if mtu != self.mtu:
                    self.note(now, "router %s announces MTU %d, ours is %d; the exchange cannot proceed until "
                                   "--mtu matches" % (rid, mtu, self.mtu))
                    return out
                self.dd_seq = seq
                self._set(now, "exchange")
                out.append(self._dbd(0, seq))
                return out
            if self.state == "exchange":
                if seq != (self.dd_seq + 1) & 0xFFFFFFFF or not flags & FLAG_MASTER:
                    return out
                for key, lsa_seq, age, raw in lsa_headers(body[8:]):
                    if self._newer(key, lsa_seq, age, raw[16:18]):
                        if key in self.wanted or len(self.wanted) < MAX_LSAS:
                            self.wanted[key] = lsa_seq
                        else:
                            self.dropped += 1  # counted and shown in the summary
                self.dd_seq = seq
                out.append(self._dbd(0, seq))
                if not flags & FLAG_MORE:
                    if self.wanted:
                        self._set(now, "loading", "%d LSA(s) to request" % len(self.wanted))
                        out.append(self._requests())
                        self.next_resend = now + 5
                    else:
                        self._set(now, "full")
                return out
            return out
        if kind == LSU:
            if len(body) < 4:
                self.rejected += 1
                return out
            acks, at = [], 4
            for _ in range(min(struct.unpack("!I", body[:4])[0], 1024)):
                if at + 20 > len(body):
                    break
                size = struct.unpack("!H", body[at + 18:at + 20])[0]
                if size < 20 or at + size > len(body):
                    self.rejected += 1
                    break
                lsa = body[at:at + size]
                at += size
                (key, seq, age, raw), = lsa_headers(lsa[:20])
                acks.append(raw)
                self.wanted.pop(key, None)
                if not self._newer(key, seq, age, raw[16:18]):
                    continue  # a copy of what is already held
                if key not in self.db and len(self.db) >= MAX_LSAS:
                    self.dropped += 1
                    continue
                if age >= MAX_AGE:
                    del self.db[key]    # a router that comes back counts from the start again
                else:
                    self.db[key] = (seq, age, raw[16:18])
                if key[0] == 1:
                    self.records.append({"ts": round(now, 6), "router": key[2], "area": self.area, "age": age,
                                         "seq": seq, "links": router_links(lsa)})
            if acks:
                out.append((self.nbr_addr, build(ACK, self.me, self.area, b"".join(acks))))
            if self.state == "loading":
                if self.wanted:
                    # one request at a time; what stays away is asked for again by the timer
                    if not any(key in self.wanted for key in self.asked):
                        out.append(self._requests())
                        self.next_resend = now + 5
                else:
                    self._set(now, "full", "%d LSA(s) held" % len(self.db))
        return out


def open_socket(local):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, 89)
    except PermissionError:
        raise IgpError("a raw socket needs root (Linux) or an administrator terminal (Windows)")
    except OSError as exc:
        raise IgpError("cannot open a raw socket for IP protocol 89: %s" % (exc.strerror or exc))
    try:
        if os.name == "nt":
            sock.bind((local, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, pack4(ALL_ROUTERS) + pack4(local))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, pack4(local))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
    except OSError as exc:
        sock.close()
        raise IgpError("cannot use %s for OSPF: %s (is the address configured on an interface?)"
                       % (local, exc.strerror or exc))
    sock.settimeout(0.5)
    return sock


def run(collector, sock, out, log_path=None, duration=None, as_json=False, clock=time.time):
    """The loop around the protocol logic. Returns the collector."""
    log = None
    shown = written = 0
    began = clock()
    try:
        while duration is None or clock() - began < duration:
            now = clock()
            sends = collector.tick(now)
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                data = None
            except OSError as exc:
                raise IgpError("receiving failed: %s" % (exc.strerror or exc))
            if data:
                size = (data[0] & 0x0F) * 4  # a raw IPv4 socket hands over the IP header too
                if data[0] >> 4 == 4 and len(data) > size and peer[0] != str(collector.iface.ip):
                    sends += collector.receive(clock(), peer[0], data[size:])
            for dest, packet in sends:
                try:
                    sock.sendto(packet, (dest, 0))
                except OSError as exc:
                    collector.note(clock(), "could not send to %s: %s" % (dest, exc.strerror or exc))
            for when, text in collector.events[shown:]:
                stamp = time.strftime("%H:%M:%S", time.localtime(when))
                print(json.dumps({"ts": round(when, 3), "event": text}) if as_json else "%s %s" % (stamp, text),
                      file=out, flush=True)
            shown = len(collector.events)
            if log_path and collector.records[written:]:
                if log is None:
                    log = open(log_path, "x", encoding="ascii", newline="\n")
                for record in collector.records[written:]:
                    log.write(json.dumps(record, sort_keys=True) + "\n")
                log.flush()
            written = len(collector.records)
            if len(collector.records) > 100000:  # written already: keep memory flat
                del collector.records[:written]
                written = 0
    except KeyboardInterrupt:
        pass  # silent-ok: Ctrl+C ends the session, the summary follows
    finally:
        if log is not None:
            log.close()
    return collector


def summary(c, out, log_path):
    routers = sum(1 for k in c.db if k[0] == 1)
    print("state %s, neighbour %s, %d LSA(s) held, %d of them router LSAs, %d packet(s) not accepted%s" % (
        c.state, c.nbr or "none", len(c.db), routers, c.rejected,
        ", %d LSA(s) not stored (limit of %d reached)" % (c.dropped, MAX_LSAS) if c.dropped else ""), file=out)
    if log_path:
        print("router LSAs were written to %s" % log_path if routers else
              "no router LSA was received, %s was not created" % log_path, file=out)


def build_parser():
    p = argparse.ArgumentParser(prog="netigp.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--address", metavar="A/LEN", help="this machine's address on the link, with prefix length")
    p.add_argument("--area", default="0", help="OSPF area, number or dotted (default 0)")
    p.add_argument("--router-id", default="0.0.0.1", help="router ID to present (default 0.0.0.1)")
    p.add_argument("--hello", type=int, default=10, help="hello interval in seconds (default 10)")
    p.add_argument("--dead", type=int, default=40, help="dead interval in seconds (default 40)")
    p.add_argument("--mtu", type=int, default=1500, help="interface MTU to announce (default 1500)")
    p.add_argument("--lsdb-out", metavar="FILE", help="write router LSAs as JSON lines to this new file")
    p.add_argument("--duration", type=float, metavar="SEC", help="stop after this many seconds")
    p.add_argument("--json", action="store_true", help="print events as JSON lines")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.address:
        parser.error("--address is required")
    try:
        iface = ipaddress.ip_interface(args.address)
        if iface.version != 4 or "/" not in args.address:
            raise ValueError
        area = str(ipaddress.ip_address(int(args.area))) if args.area.isdigit() else str(ipaddress.IPv4Address(args.area))
        router_id = str(ipaddress.IPv4Address(args.router_id))
    except ValueError:
        parser.error("--address needs an IPv4 address with prefix length; --area and --router-id are numbers or dotted")
    if not (1 <= args.hello <= 65535 and args.hello < args.dead <= 4 * 65535 and 68 <= args.mtu <= 65535):
        parser.error("--hello must be 1 to 65535, --dead larger than --hello, --mtu 68 to 65535")
    if args.duration is not None and not 0 < args.duration < 1e9:
        parser.error("--duration must be a positive number of seconds")
    try:
        if args.lsdb_out and os.path.lexists(args.lsdb_out):
            raise IgpError("%s already exists; choose a new file name" % args.lsdb_out)
        sock = open_socket(str(iface.ip))
        try:
            collector = Collector(args.address, router_id, area, args.hello, args.dead, args.mtu)
            print("listening for OSPF on %s, area %s, as router %s; Ctrl+C to stop" % (iface, area, router_id),
                  file=sys.stderr)
            run(collector, sock, sys.stdout, args.lsdb_out, args.duration, args.json)
        finally:
            sock.close()
        summary(collector, sys.stderr, args.lsdb_out)
        return 0 if collector.db else 1
    except IgpError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    def cli(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    # the checksum against the worked example of RFC 1071 section 3
    check("internet checksum", checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D, hex(checksum(bytes.fromhex("0001f203f4f5f6f7"))))
    check("sequence order", signed(0x80000001) < signed(0x80000002) < signed(0) < signed(0x7FFFFFFF))

    R, RADDR, ME, MASK = "10.0.0.9", "10.9.0.1", "0.0.0.1", "255.255.255.252"

    # packets of the router side are assembled here field by field, with their own checksum routine
    def csum(data):
        total_ = 0
        for i in range(0, len(data) - 1, 2):
            total_ += (data[i] << 8) | data[i + 1]
        if len(data) % 2:
            total_ += data[-1] << 8
        total_ = (total_ & 0xFFFF) + (total_ >> 16)
        total_ = (total_ & 0xFFFF) + (total_ >> 16)
        return (~total_) & 0xFFFF

    def router_packet(kind, body, rid=R, area="0.0.0.0", autype=0):
        head = bytes([2, kind]) + struct.pack("!H", 24 + len(body)) + pack4(rid) + pack4(area) + b"\x00\x00" + struct.pack("!H", autype) + bytes(8)
        raw = head + body
        return raw[:12] + struct.pack("!H", csum(raw)) + raw[14:]

    def hello(neighbours=(), every=10, dead=40, mask=MASK, rid=R, options=2, leaders=("0.0.0.0", "0.0.0.0")):
        body = pack4(mask) + struct.pack("!HBBI", every, options, 1, dead) + b"".join(pack4(x) for x in leaders) + b"".join(pack4(n) for n in neighbours)
        return router_packet(HELLO, body, rid)

    def lsa(adv, links, seq=0x80000001, age=5):
        body = struct.pack("!BBH", 0, 0, len(links)) + b"".join(
            pack4(i) + pack4(d) + struct.pack("!BBH", k, 0, m) for k, i, d, m in links)
        return struct.pack("!HBB", age, 2, 1) + pack4(adv) + pack4(adv) + struct.pack("!IHH", seq, 0, 20 + len(body)) + body

    def dbd(flags, seq, headers=b"", mtu=1500):
        return router_packet(DBD, struct.pack("!HBBI", mtu, 2, flags, seq) + headers)

    def kinds(sends):
        return [(dest, parse(p)[0]) for dest, p in sends]

    a = lsa("10.0.0.9", [(1, "10.0.0.8", "10.1.0.1", 10), (3, "10.1.0.0", "255.255.255.254", 10)])
    b = lsa("10.0.0.8", [(1, "10.0.0.9", "10.1.0.0", 10)])
    net = struct.pack("!HBB", 5, 2, 2) + pack4("10.2.0.1") + pack4("10.0.0.9") + struct.pack("!IHH", 0x80000001, 0, 28) + pack4("255.255.255.0") + pack4("10.0.0.9")

    c = Collector("10.9.0.2/30")
    sends = c.tick(100.0)
    kind, rid, area, body = parse(sends[0][1])
    check("first hello", kinds(sends) == [(ALL_ROUTERS, HELLO)] and rid == ME and body[:4] == pack4(MASK)
          and struct.unpack("!HBBI", body[4:12]) == (10, 2, 0, 40) and len(body) == 20 and csum(sends[0][1]) == 0, repr(sends))
    sends = c.receive(100.5, RADDR, hello())
    check("a hello that does not list us: init, answered at once naming the router", c.state == "init"
          and kinds(sends) == [(ALL_ROUTERS, HELLO)] and parse(sends[0][1])[3][20:24] == pack4(R), c.state)
    sends = c.receive(101.0, RADDR, hello([ME]))
    kind, rid, area, body = parse(sends[0][1])
    check("listed by the router: exstart, first database description sent", c.state == "exstart" and kinds(sends) == [(RADDR, DBD)]
          and struct.unpack("!HBB", body[:4]) == (1500, 2, 7), c.state)
    sends = c.receive(101.1, RADDR, dbd(7, 5000))
    kind, rid, area, body = parse(sends[0][1])
    check("the router leads: its sequence number is adopted, flags cleared", c.state == "exchange"
          and struct.unpack("!HBBI", body) == (1500, 2, 0, 5000), c.state)
    again = c.receive(101.2, RADDR, dbd(7, 5000))
    check("a repeated first description gets the same answer again and restarts nothing", c.state == "exchange"
          and kinds(again) == [(RADDR, DBD)] and parse(again[0][1])[3] == body, c.state)
    sends = c.receive(101.3, RADDR, dbd(3, 5001, a[:20] + net[:20]))
    check("more to come: acknowledged, still exchanging", c.state == "exchange" and kinds(sends) == [(RADDR, DBD)]
          and struct.unpack("!I", parse(sends[0][1])[3][4:8])[0] == 5001 and len(c.wanted) == 2, c.state)
    dup = c.receive(101.35, RADDR, dbd(3, 5001, a[:20] + net[:20]))
    check("a repeated description packet is answered again and changes nothing", kinds(dup) == [(RADDR, DBD)] and len(c.wanted) == 2)
    sends = c.receive(101.4, RADDR, dbd(1, 5002, b[:20]))
    req = parse(sends[1][1])[3]
    check("last description: loading, every LSA requested", c.state == "loading" and kinds(sends) == [(RADDR, DBD), (RADDR, LSR)]
          and len(req) == 36 and req[:12] == struct.pack("!I", 1) + pack4("10.0.0.8") + pack4("10.0.0.8"), c.state)
    sends = c.receive(101.5, RADDR, router_packet(LSU, struct.pack("!I", 2) + a + net))
    check("part of the database arrives: acknowledged, the rest is still on its way", c.state == "loading"
          and kinds(sends) == [(RADDR, ACK)] and parse(sends[0][1])[3] == a[:20] + net[:20], c.state)
    check("what stays away is requested again after 5 s", [len(parse(p)[3]) for _d, p in c.tick(106.6) if parse(p)[0] == LSR] == [12])
    sends = c.receive(101.6, RADDR, router_packet(LSU, struct.pack("!I", 1) + b))
    check("database complete: full", c.state == "full" and kinds(sends) == [(RADDR, ACK)] and len(c.db) == 3, c.state)
    check("router LSAs are recorded in the history form", [(r["router"], r["seq"], len(r["links"])) for r in c.records]
          == [("10.0.0.9", 0x80000001, 2), ("10.0.0.8", 0x80000001, 1)]
          and c.records[0]["links"][0] == {"type": "p2p", "id": "10.0.0.8", "data": "10.1.0.1", "metric": 10}
          and c.records[0]["ts"] == 101.5 and c.records[0]["area"] == "0.0.0.0", repr(c.records))
    newer = lsa("10.0.0.9", [(3, "10.1.0.0", "255.255.255.254", 10)], seq=0x80000002)
    sends = c.receive(150.0, RADDR, router_packet(LSU, struct.pack("!I", 1) + newer))
    check("a later change is flooded to us, stored and acknowledged", kinds(sends) == [(RADDR, ACK)] and len(c.records) == 3
          and c.records[2]["seq"] == 0x80000002 and len(c.records[2]["links"]) == 1)
    sends = c.receive(151.0, RADDR, router_packet(LSU, struct.pack("!I", 1) + a))
    check("an older copy is acknowledged and not recorded again", kinds(sends) == [(RADDR, ACK)] and len(c.records) == 3)
    gone = lsa("10.0.0.8", [(1, "10.0.0.9", "10.1.0.0", 10)], age=3600)
    c.receive(152.0, RADDR, router_packet(LSU, struct.pack("!I", 1) + gone))
    check("a withdrawn LSA is recorded with its age", len(c.records) == 4 and c.records[3]["age"] == 3600 and len(c.db) == 2)
    c.receive(152.5, RADDR, router_packet(LSU, struct.pack("!I", 1) + gone))
    check("a repeated withdrawal is recorded once", len(c.records) == 4)
    c.receive(153.0, RADDR, router_packet(LSU, struct.pack("!I", 1) + b))
    check("a router that comes back with the first sequence number is taken", len(c.records) == 5 and len(c.db) == 3)
    restart = c.receive(155.0, RADDR, dbd(7, 7000))
    check("the router starting over is followed: a new exchange begins", c.state == "exchange"
          and struct.unpack("!I", parse(restart[0][1])[3][4:8])[0] == 7000, c.state)
    c.receive(155.1, RADDR, dbd(1, 7001, a[:20]))
    check("nothing new in the second exchange: full without requests", c.state == "full", c.state)
    c.receive(160.0, RADDR, hello([ME]))
    check("still full while hellos arrive", c.tick(190.0) is not None and c.state == "full")
    c.tick(201.0)
    check("no hello for the dead interval: down", c.state == "down" and c.nbr is None, c.state)
    texts = [t for _w, t in c.events]
    check("state changes are reported in order", [t.split(": ", 1)[1].split(" (")[0] for t in texts if "->" in t] == [
        "down -> init", "init -> exstart", "exstart -> exchange", "exchange -> loading", "loading -> full",
        "full -> exstart", "exstart -> exchange", "exchange -> full", "full -> down"], repr(texts))

    # the history file is what the topology tool reads
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "lsas.jsonl")

        class Wire(object):
            """Stands in for the socket: replays the router's packets, then stays silent."""
            def __init__(self, script):
                self.script, self.sent = list(script), []

            def recvfrom(self, _size):
                if not self.script:
                    raise socket.timeout()
                return b"\x45" + bytes(19) + self.script.pop(0), (RADDR, 0)

            def sendto(self, packet, dest):
                self.sent.append((dest[0], parse(packet)[0]))

        script = [hello(), hello([ME]), dbd(7, 9), dbd(1, 10, a[:20] + b[:20]), router_packet(LSU, struct.pack("!I", 2) + a + b)]
        ticks = iter([1000.0 + i * 0.1 for i in range(10000)])
        out = io.StringIO()
        done = run(Collector("10.9.0.2/30"), Wire(script), out, path, duration=3.0, clock=lambda: next(ticks))
        lines = open(path, encoding="ascii").read().splitlines()
        check("the session loop writes the history file", done.state == "full" and len(lines) == 2
              and set(json.loads(lines[0])) == {"ts", "router", "area", "age", "seq", "links"}
              and "loading -> full" in out.getvalue(), out.getvalue())
        beside = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nettopo.py")
        if os.path.exists(beside):
            import importlib.util
            spec = importlib.util.spec_from_file_location("nettopo_for_selftest", beside)
            reader = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(reader)
            topo, _log = reader.load(path)
            found = reader.shortest(topo.usable(), "10.0.0.9", "10.0.0.8")
            check("the topology tool builds the network from the collected history", found is not None and found["cost"] == 10
                  and len(topo.routers()) == 2, repr(found))
        err = io.StringIO()
        summary(done, err, path)
        check("summary", "state full, neighbour 10.0.0.9, 2 LSA(s) held, 2 of them router LSAs" in err.getvalue(), err.getvalue())
        try:
            run(Collector("10.9.0.2/30"), Wire([hello(), hello([ME]), dbd(7, 9), dbd(1, 10, a[:20]),
                                                 router_packet(LSU, struct.pack("!I", 1) + a)]),
                io.StringIO(), path, duration=3.0, clock=lambda: next(ticks))
            check("an existing history file is not replaced", False, "no error")
        except FileExistsError:
            check("an existing history file is not replaced", True)

    # what must be refused
    def fresh():
        c = Collector("10.9.0.2/30")
        c.tick(1.0)
        return c

    for label, packet, source, expect in (
            ("different hello interval", hello(every=30), RADDR, "hello interval 30 s, ours 10 s"),
            ("different dead interval", hello(dead=120), RADDR, "dead interval 120 s, ours 40 s"),
            ("different mask", hello(mask="255.255.255.0"), RADDR, "subnet mask 255.255.255.0, ours 255.255.255.252")):
        c = fresh()
        c.receive(2.0, source, packet)
        check("refused: " + label, c.state == "down" and any(expect in t for _w, t in c.events), repr(c.events))
    for label, packet, source in (("another area", router_packet(HELLO, hello()[24:], area="0.0.0.7"), RADDR),
                                  ("a sender outside the subnet", hello(), "192.0.2.77"),
                                  ("authentication in use", router_packet(HELLO, hello()[24:], autype=1), RADDR),
                                  ("a damaged checksum", hello()[:30] + b"\xff" + hello()[31:], RADDR),
                                  ("our own router ID", hello(rid=ME), RADDR),
                                  ("a short packet", hello()[:20], RADDR)):
        c = fresh()
        c.receive(2.0, source, packet)
        check("not accepted: " + label, c.state == "down" and c.rejected == 1, "%s %d" % (c.state, c.rejected))
    c = fresh()
    c.receive(2.0, RADDR, hello([ME]))
    c.receive(2.1, RADDR, dbd(7, 1, mtu=9000))
    check("a different MTU stops the exchange and says why", c.state == "exstart" and any("MTU 9000" in t for _w, t in c.events))
    c = Collector("10.9.0.2/30", router_id="10.0.0.200")
    c.tick(1.0)
    c.receive(2.0, RADDR, hello(["10.0.0.200"]))
    c.receive(2.1, RADDR, dbd(7, 1))
    check("a collector with the higher router ID says what to change", c.state == "exstart"
          and any("lower --router-id" in t for _w, t in c.events))
    c = fresh()
    c.receive(2.0, RADDR, hello([ME]))
    c.receive(2.1, RADDR, dbd(7, 1))
    c.receive(2.2, RADDR, hello([]))
    check("dropped from the router's hello: back to init", c.state == "init")

    # several routers on the link: only the designated one and its backup take part in an exchange
    c = fresh()
    c.receive(2.0, "10.9.0.3", hello([ME], rid="10.0.0.3", leaders=(RADDR, "0.0.0.0")))
    check("a router that is neither is passed over", c.nbr is None and c.state == "down")
    c.receive(2.1, RADDR, hello([ME], leaders=(RADDR, "0.0.0.0")))
    check("the designated router is joined", c.nbr == R and c.state == "exstart")
    c.receive(3.0, RADDR, hello([ME], leaders=("10.9.0.3", "0.0.0.0")))
    check("and left when another one takes over", c.nbr is None and c.state == "down", c.state)
    for options in (0, 2, 8):
        c = fresh()
        sends = c.receive(2.0, RADDR, hello(options=options))
        sends += c.receive(2.1, RADDR, hello([ME], options=options))
        check("area of kind %d" % options, [parse(p)[3][6 if parse(p)[0] == HELLO else 2] for _d, p in sends] == [options, options & 2], repr(sends))

    # a large database is fetched with one request at a time
    c = fresh()
    c.receive(2.0, RADDR, hello([ME]))
    c.receive(2.1, RADDR, dbd(7, 1))
    many = [lsa("10.3.%d.%d" % (i // 250, i % 250 + 1), []) for i in range(400)]
    c.receive(2.2, RADDR, dbd(3, 2, b"".join(x[:20] for x in many[:70])))
    for n, at in enumerate(range(70, 400, 70)):
        sends = c.receive(2.3, RADDR, dbd(3 if at + 70 < 400 else 1, 3 + n, b"".join(x[:20] for x in many[at:at + 70])))
    asked, queue = 0, [p for _d, p in sends if parse(p)[0] == LSR]
    while queue and asked < 1000:
        body = parse(queue.pop(0))[3]
        asked += 1
        ids = {ip4(body[i + 4:i + 8]) for i in range(0, len(body), 12)}
        have = [x for x in many if ip4(x[4:8]) in ids]
        for i in range(0, len(have), 20):
            part = have[i:i + 20]
            queue += [p for _d, p in c.receive(3.0, RADDR, router_packet(LSU, struct.pack("!I", len(part)) + b"".join(part))) if parse(p)[0] == LSR]
    check("400 LSAs take 5 requests", (c.state, len(c.db), asked) == ("full", 400, 5), repr((c.state, len(c.db), asked)))

    # malformed input never raises
    rng = random.Random(7)
    c = fresh()
    c.receive(2.0, RADDR, hello([ME]))
    c.receive(2.1, RADDR, dbd(7, 1))
    samples = [hello([ME]), dbd(3, 2, a[:20]), router_packet(LSU, struct.pack("!I", 2) + a + b), router_packet(LSR, bytes(12))]
    try:
        for s in samples:
            for n in range(len(s) + 1):
                c.receive(3.0, RADDR, s[:n])
        for _ in range(4000):
            blob = bytes(rng.randrange(256) for _ in range(rng.randrange(120)))
            c.receive(3.0, RADDR, blob)
            c.receive(3.0, RADDR, router_packet(rng.choice((1, 2, 3, 4, 5)), blob))
        huge = router_packet(LSU, struct.pack("!I", 0xFFFFFFFF) + a)
        c.receive(3.0, RADDR, huge)
        check("malformed packets are counted, never raised", c.rejected > 0)
    except Exception as exc:
        check("malformed packets are counted, never raised", False, repr(exc))

    for label, argv in (("no address", []), ("address without length", ["--address", "10.9.0.2"]),
                        ("ipv6 address", ["--address", "2001:db8::1/64"]), ("bad area", ["--address", "10.9.0.2/30", "--area", "x"]),
                        ("dead not above hello", ["--address", "10.9.0.2/30", "--hello", "10", "--dead", "10"]),
                        ("bad mtu", ["--address", "10.9.0.2/30", "--mtu", "10"]),
                        ("bad duration", ["--address", "10.9.0.2/30", "--duration", "0"])):
        code, out, err = cli(*argv)
        check("usage: " + label, code == 2, repr(code))

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; the protocol logic ran against a scripted router in memory, "
          "no raw socket and no real router were involved)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
