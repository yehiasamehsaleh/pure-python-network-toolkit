"""Antagonist harness: hostile inputs against sniffer.py. Usage: attack.py <sniffer.py> <workdir>"""
import importlib.util
import io
import ipaddress
import json
import os
import struct
import subprocess
import sys
import time
import tracemalloc

SNIFFER, WORK = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("sniffer", SNIFFER)
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
os.makedirs(WORK, exist_ok=True)
results = []


def record(name, verdict, detail):
    results.append((name, verdict, detail))
    print("%-8s %-34s %s" % (verdict, name, detail), flush=True)


def p(name):
    return os.path.join(WORK, name)


MA, MB = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
A, B, C = "192.0.2.1", "192.0.2.2", "192.0.2.9"


def pack4(t):
    return ipaddress.IPv4Address(t).packed


def eth(etype, body, src=MA):
    return MB + src + struct.pack("!H", etype) + body


def v4(proto, body, src=A, dst=B, frag=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, min(20 + len(body), 65535), 0, frag, 64, proto, 0,
                       pack4(src), pack4(dst)) + body


def tcp(sport, dport, flags, payload=b"", seq=1000, ack=0, win=8192):
    return struct.pack("!HHIIHHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (5 << 12) | flags, win, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, min(8 + len(payload), 65535), 0) + payload


def write_pcap(path, frames, link=1):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link))
        for ts, fr in frames:
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)), len(fr), len(fr)) + fr)


def cli(*argv, env=None, timeout=300):
    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run([sys.executable, SNIFFER] + list(argv), capture_output=True, env=e, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def timed(fn):
    t = time.perf_counter()
    out = fn()
    return time.perf_counter() - t, out


SYN, ACK, PSH, FIN = 2, 16, 24, 17


def seg(t, c2s, flags, seq, ack, payload=b"", server=B, sport=80, cport=40000):
    if c2s:
        return t, eth(0x0800, v4(6, tcp(cport, sport, flags, payload, seq, ack), src=A, dst=server))
    return t, eth(0x0800, v4(6, tcp(sport, cport, flags, payload, seq, ack), src=server, dst=A))


clean = [seg(0.0, True, SYN, 100, 0), seg(0.05, False, SYN | ACK, 500, 101), seg(0.06, True, ACK, 101, 501),
         seg(0.1, True, PSH, 101, 501, b"x" * 400), seg(0.15, False, ACK, 501, 501),
         seg(0.2, True, PSH, 501, 501, b"x" * 400), seg(0.25, False, ACK, 501, 901),
         seg(0.3, False, PSH, 501, 901, b"y" * 300), seg(0.35, True, ACK, 901, 801)]


def findings(frames, link=1):
    an = S.Analyzer()
    for ts, fr in frames:
        an.feed(ts, S.decode(link, fr), hash(fr))
    rep = an.report()
    return rep, [f["id"] for f in rep["findings"]]


# ---- 1. CPU: one frame that makes a parser loop for a long time
def cpu(name, frame, limit=0.05):
    took, pkt = timed(lambda: S.decode(1, frame))
    per_mb = took / (len(frame) / 1e6)
    record(name, "FAIL" if took > limit else "ok",
           "%d-byte frame decoded in %.3f s (%.2f s per MB, %d layers)" % (len(frame), took, per_mb, len(pkt["layers"])))


cpu("cpu.vlan_tag_bomb", MB + MA + b"\x81\x00\x00\x00" * 500000 + b"\x08\x00")
dh = bytes(236) + b"\x63\x82\x53\x63" + bytes(2000000)
cpu("cpu.dhcp_padding_bomb", eth(0x0800, v4(17, udp(68, 67, dh))))
longname = b"\x01a" * 30000 + b"\x00"
body = struct.pack("!HHHHHH", 1, 0x8180, 1, 32, 0, 0) + longname + struct.pack("!HH", 1, 1)
body += (b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 2) + b"\xc0\x0c") * 32
cpu("cpu.dns_name_bomb", eth(0x0800, v4(17, udp(53, 40000, body))))
ext = b"".join(struct.pack("!HH", 0xFFFF, 0) for _ in range(16000))
hello = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" + struct.pack("!H", len(ext)) + ext
hello = b"\x16\x03\x01\x40\x00\x01\x00\x40\x00" + hello
cpu("cpu.tls_extension_bomb", eth(0x0800, v4(6, tcp(1, 443, 24, hello))))
cpu("cpu.http_long_line", eth(0x0800, v4(6, tcp(1, 80, 24, b"GET /" + b"a" * 4000000 + b" HTTP/1.1\r\n"))))

# ---- 2. memory: floods against the analysis tables and the file readers
def flood(name, make, n, expect_cap=True):
    an = S.Analyzer()
    tracemalloc.start()
    t = time.perf_counter()
    for i in range(n):
        an.feed(i / 1000.0, S.decode(1, make(i)))
    rep = an.report()
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    took = time.perf_counter() - t
    ids = [f["id"] for f in rep["findings"]]
    text = S.render_diagnosis(rep)
    return an, rep, ids, text, peak, took


def ipn(i, base=0x0A000000):
    return str(ipaddress.IPv4Address(base + i))


an, rep, ids, text, peak, took = flood("flows", lambda i: eth(0x0800, v4(6, tcp(1024 + i % 60000, 80, ACK, b"d", seq=i), src=ipn(i))), 200000)
record("mem.flow_flood", "ok" if peak < 200e6 and "capture.untracked" in ids else "FAIL",
       "200000 flows: peak %.0f MB, %.1f s, %d flows kept, untracked=%d" % (peak / 1e6, took, len(an.flows), an.untracked))
record("truth.flood_then_clean_claim", "FAIL" if "No problem found" in text else "ok",
       "after tables overflowed the report %s 'No problem found'" % ("still says" if "No problem found" in text else "does not say"))


def arp(op, mac_src, spa, tpa):
    return eth(0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, mac_src, pack4(spa), bytes(6), pack4(tpa)), src=mac_src)


an = S.Analyzer()
for i in range(25000):
    an.feed(i / 1000.0, S.decode(1, arp(2, MA, ipn(i), B)))
an.feed(30.0, S.decode(1, arp(2, MA, "192.168.1.1", B)))
an.feed(30.1, S.decode(1, arp(2, MB, "192.168.1.1", B)))
rep = an.report()
ids = [f["id"] for f in rep["findings"]]
sev = {f["id"]: f["severity"] for f in rep["findings"]}
record("evade.arp_table_exhaustion", "FAIL" if "arp.conflict" not in ids and sev.get("capture.untracked") != "WARNING" and "No problem found" in S.render_diagnosis(rep) else "ok",
       "25000 fake ARP senders then a real spoof: conflict %s; untracked severity=%s; clean claim=%s" % (
           "reported" if "arp.conflict" in ids else "MISSED", sev.get("capture.untracked"), "No problem found" in S.render_diagnosis(rep)))

# pcapng with a flood of interface descriptions
def block(btype, body):
    body += bytes(-len(body) % 4)
    return struct.pack("<II", btype, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
idb = block(1, struct.pack("<HHI", 1, 0, 0))
fr = eth(0x0800, v4(6, tcp(1, 2, SYN)))
epb = block(6, struct.pack("<IIIII", 0, 0, 0, len(fr), len(fr)) + fr)
with open(p("idb_flood.pcapng"), "wb") as fh:
    fh.write(shb + idb * 600000 + epb)
tracemalloc.start()
try:
    t, n = timed(lambda: sum(1 for _ in S.read_capture(p("idb_flood.pcapng"))))
    err = ""
except S.PcapError as exc:
    t, n, err = 0, 0, str(exc)[-60:]
peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
size = os.path.getsize(p("idb_flood.pcapng"))
record("mem.pcapng_interface_flood", "FAIL" if peak > 3 * size and not err else "ok",
       "%.0f MB file with 600000 interface blocks: peak %.0f MB (%s)" % (size / 1e6, peak / 1e6, err or "%d packets, %.1f s" % (n, t)))

# one million empty records
with open(p("empty_records.pcap"), "wb") as fh:
    fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1) + struct.pack("<IIII", 0, 0, 0, 0) * 1000000)
t, (code, out, errb) = timed(lambda: cli("-r", p("empty_records.pcap"), "-q", "--diagnose"))
record("cpu.million_empty_records", "ok" if code == 0 and t < 60 else "FAIL", "exit %d in %.1f s" % (code, t))

# ---- 3. truth: inputs that make the report say something false
short = [(ts, fr[:54]) for ts, fr in clean]   # capture taken with a 54-byte snap length
rep, ids = findings(short)
record("truth.snaplen_truncation", "FAIL" if ids != ["capture.cut_short"] or rep["tcp"]["data_segments"] != 3 else "ok",
       "healthy connection captured with 54-byte snaplen -> findings %s, gaps=%d retx=%d" % (ids, rep["tcp"]["gaps"], rep["tcp"]["retransmissions"]))

sll = [(ts, struct.pack("!HHH8sH", 0, 1, 6, MA + b"\x00\x00", 0x0800) + fr[14:]) for ts, fr in
       [seg(0.0, True, SYN, 100, 0, server=C), seg(1.0, True, SYN, 100, 0, server=C), seg(3.0, True, SYN, 100, 0, server=C)]]
write_pcap(p("sll.pcap"), sll, link=113)
code, out, errb = cli("-r", p("sll.pcap"), "--diagnose", "-q")
txt = out.decode("ascii", "replace")
record("truth.linux_cooked_capture", "FAIL" if "No problem found" in txt else "ok",
       "Linux 'any' interface capture with 3 unanswered SYNs -> %s" % (
           "'No problem found' (nothing was decoded)" if "No problem found" in txt else "unanswered SYN reported" if "got no answer" in txt else "flagged as undecoded"))

an = S.Analyzer()
for ts, fr in [(0.0, eth(0x0800, v4(6, tcp(1, 2, SYN)))), (0.1, b"\x00" * 20)]:
    an.feed(ts, S.decode(250, fr))
txt = S.render_diagnosis(an.report())
record("truth.undecodable_link_type", "FAIL" if "No problem found" in txt else "ok",
       "2 packets of an unsupported link type -> report %s" % ("claims no problem" if "No problem found" in txt else "says they were not decoded"))

dup = [(ts + extra, fr) for ts, fr in clean for extra in (0.0, 0.0004)]
rep, ids = findings(dup)
record("truth.duplicate_capture", "FAIL" if "tcp.retransmissions" in ids or "capture.duplicate_frames" not in ids else "ok",
       "every frame captured twice -> %d 'retransmissions', findings %s" % (rep["tcp"]["retransmissions"], ids))

forged = [seg(0.0, True, SYN, 100, 0, server=C), seg(0.01, False, SYN | ACK, 9, 101, server=C), seg(1.0, True, SYN, 100, 0, server=C), seg(3.0, True, SYN, 100, 0, server=C)]
rep, ids = findings(forged)
record("evade.forged_synack", "LIMIT" if "tcp.syn_unanswered" not in ids else "ok",
       "third party injects one SYN-ACK (bad checksum, real host ignores it) -> unanswered SYN %s" % ("HIDDEN" if "tcp.syn_unanswered" not in ids else "still reported"))

inner = v4(6, tcp(40000, 80, PSH, b"GET / HTTP/1.1\r\nHost: hidden\r\n\r\n"))
pk = S.decode(1, eth(0x0800, v4(4, inner)))
record("evade.ip_in_ip_tunnel", "LIMIT" if not S.matches(pk, None, None, 80) else "ok",
       "HTTP inside IP-in-IP: --port 80 %s it, shown as %r" % ("misses" if not S.matches(pk, None, None, 80) else "matches", pk["proto"]))

frag2 = eth(0x0800, v4(6, b"GET /secret", frag=3))
pk = S.decode(1, frag2)
record("evade.ip_fragment", "LIMIT" if not S.matches(pk, None, None, 80) else "ok",
       "non-first IP fragment: --port filter %s it (%s)" % ("misses" if not S.matches(pk, None, None, 80) else "matches", pk["info"]))

def q(t, ident, server=B):
    return t, eth(0x0800, v4(17, udp(40001, 53, struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)), dst=server))


def ans(t, ident, addr, server=B):
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + pack4(addr)
    return t, eth(0x0800, v4(17, udp(53, 40001, struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1) + rr), src=server, dst=A))


rep, ids = findings([q(0.0, 7), ans(0.001, 7, "203.0.113.66"), ans(0.02, 7, "198.51.100.7")])
record("detect.dns_two_answers", "FAIL" if not any(i.startswith("dns.") for i in ids) else "ok",
       "one question, two different answers (cache-poisoning race) -> findings %s" % ids)

# ---- 4. output: control bytes, JSON validity, encodings, pipes
evil = b"\x1b[2J\x1b]0;owned\x07\r\x08\x00\x9b\x7f"
host_frames = [
    (0.0, eth(0x0800, v4(17, udp(9, 53, struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + bytes([len(evil)]) + evil + b"\x00" + struct.pack("!HH", 1, 1))))),
    (0.1, eth(0x0800, v4(6, tcp(1, 80, 24, b"GET /" + evil + b" HTTP/1.1\r\nHost: " + evil + b"\r\n\r\n")))),
    (0.2, eth(0x0800, v4(6, tcp(80, 1, 24, b"HTTP/1.1 500 " + evil + b"\r\n\r\n"), src=B, dst=A))),
    (0.3, eth(0x0800, v4(17, udp(68, 67, bytes(236) + b"\x63\x82\x53\x63\x35\x01\x01\x0c" + bytes([len(evil)]) + evil + b"\xff")))),
    (0.4, eth(0x0800, v4(17, udp(53, 9, struct.pack("!HHHHHH", 1, 0x8183, 1, 1, 0, 0) + bytes([len(evil)]) + evil + b"\x00" + struct.pack("!HH", 1, 1)
                                 + b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 1, len(evil) + 2) + bytes([len(evil)]) + evil + b"\x00"), src=B, dst=A))),
]
write_pcap(p("evil.pcap"), host_frames)
bad = []
for mode in ([], ["-x"], ["--json", "-x"], ["--diagnose", "--stats"], ["--json", "--diagnose"], ["-t", "rel"]):
    code, out, errb = cli("-r", p("evil.pcap"), *mode)
    for stream in (out, errb):
        ctl = sorted(set(b for b in stream if (b < 32 and b not in (10, 13)) or b >= 127))
        if ctl:
            bad.append((mode, ctl))
    if "--json" in mode:
        try:
            for line in out.splitlines():
                json.loads(line)
        except ValueError as exc:
            bad.append((mode, "invalid JSON: %s" % exc))
    if code != 0:
        bad.append((mode, "exit %d %r" % (code, errb[-200:])))
record("output.control_bytes", "FAIL" if bad else "ok", "hostile text in DNS, HTTP, DHCP across 6 output modes: %s" % (bad or "no control byte reached output, JSON valid"))

code, out, errb = cli("-r", p("\u0444\u0430\u0439\u043b-\u4e2d.pcap"), env={"PYTHONIOENCODING": "cp1252"})
record("output.unencodable_path", "FAIL" if b"Traceback" in errb else "ok", "missing file with a non-Latin name, cp1252 output: exit %d, %s" % (code, "TRACEBACK " + errb.decode("ascii", "replace").strip().splitlines()[-1] if b"Traceback" in errb else "clean error"))

write_pcap(p("big.pcap"), [(i / 100.0, clean[i % len(clean)][1]) for i in range(60000)])
proc = subprocess.Popen([sys.executable, SNIFFER, "-r", p("big.pcap")], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
proc.stdout.readline()
proc.stdout.close()
errb = proc.stderr.read()
proc.wait(timeout=120)
record("output.closed_pipe", "FAIL" if b"Traceback" in errb or b"Exception ignored" in errb else "ok",
       "reader closes the pipe after one line: exit %d, stderr %r" % (proc.returncode, errb.decode("ascii", "replace").strip()[-160:]))

# ---- 5. files and arguments
for dev in ("NUL", "CON", "COM1", p("nul.pcap")):
    if os.path.isfile(dev):
        os.remove(dev)
    code, out, errb = cli("-r", p("evil.pcap"), "-q", "-w", dev, timeout=60)
    stored = os.path.isfile(dev) and os.path.getsize(dev) > 24
    record("file.write_device_%s" % os.path.basename(dev), "FAIL" if b"Traceback" in errb or (code == 0 and b"written" in errb and not stored) else "ok",
           "exit %d: %s" % (code, errb.decode("ascii", "replace").strip().splitlines()[-1][:110]))
code, out, errb = cli("-r", "NUL")
record("file.read_device_NUL", "FAIL" if b"Traceback" in errb or code == 0 else "ok", "exit %d: %s" % (code, errb.decode("ascii", "replace").strip()[:100]))
code, out, errb = cli("-r", p("evil.pcap"), "-q", "-w", p("evil.pcap"))
record("file.write_onto_input", "ok" if code == 1 else "FAIL", "exit %d" % code)
with open(p("weird_ts.pcap"), "wb") as fh:
    fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    for sec, usec in ((0xFFFFFFFF, 0xFFFFFFFF), (0, 0), (5, 999999999)):
        fh.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)
for mode in (["-t", "abs"], ["-t", "rel"], ["--json"], ["--diagnose", "--stats"], ["-w", p("weird_out_%d.pcap" % time.time_ns())]):
    code, out, errb = cli("-r", p("weird_ts.pcap"), *mode)
    if b"Traceback" in errb or code != 0:
        record("file.absurd_timestamps", "FAIL", "%s -> exit %d %s" % (mode, code, errb.decode("ascii", "replace").strip().splitlines()[-1][:120]))
        break
else:
    record("file.absurd_timestamps", "ok", "timestamps 0xFFFFFFFF.0xFFFFFFFF, 0, out-of-range microseconds: no crash in 5 modes")
for args in (["--probe", "127.0.0.1:1;calc"], ["--probe", "$(calc)"], ["--probe", "127.0.0.1 -t"], ["--netcheck", "--version"], ["--probe", "a" * 5000],
             ["--probe", "localhost:80:80"], ["--probe", "[::1]:80]"], ["--probe", "%00"], ["--port", "-1", "-r", "x"], ["-c", "99999999999999999999999", "-r", p("evil.pcap")]):
    try:
        code, out, errb = cli(*args, timeout=60)
    except subprocess.TimeoutExpired:
        record("args %r" % args[:2], "FAIL", "hung for 60 s")
        continue
    if b"Traceback" in errb or b"Traceback" in out:
        record("args %s" % " ".join(a[:20] for a in args), "FAIL", errb.decode("ascii", "replace").strip().splitlines()[-1][:120])
    else:
        record("args %s" % " ".join(a[:20] for a in args), "ok", "exit %d" % code)

t, (code, out, errb) = timed(lambda: cli("-r", p("big.pcap"), "-q", "--diagnose", "--stats"))
record("speed.analysis_throughput", "ok" if code == 0 else "FAIL", "60000 packets decoded and analysed in %.1f s (%.0f packets per second, includes start-up)" % (t, 60000 / t))
print()
print("TOTAL %d experiments: %d FAIL, %d LIMIT, %d ok" % (len(results), sum(r[1] == "FAIL" for r in results),
      sum(r[1] == "LIMIT" for r in results), sum(r[1] == "ok" for r in results)))
