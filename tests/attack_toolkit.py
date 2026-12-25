#!/usr/bin/env python3
"""Hostile-input experiments against the tools of this repository.

  python tests/attack_toolkit.py WORKDIR

Each experiment gives a tool input built to break it: oversized or deeply
nested files, values that try to inject commands or markup, servers that
answer badly, floods against its tables. A tool passes when it stays within
its time limit, prints no stack trace, lets no control byte through to its
output, and refuses what must be refused.

Verdicts: ok, FAIL, and ERROR when the experiment itself could not run (that
is never counted as a pass). Exit status 1 when anything is not ok.
Everything stays on this machine: listeners bind 127.0.0.1 only.
"""
import http.server
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else None
results = []


def record(name, verdict, detail):
    results.append((name, verdict))
    print("%-6s %-44s %s" % (verdict, name, detail), flush=True)


def path(name):
    return os.path.join(WORK, name)


def put(name, text):
    with open(path(name), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if isinstance(text, str) else json.dumps(text))
    return path(name)


def cli(tool, *argv, timeout=120):
    """Run a tool. Returns (exit status or 'timeout', stdout, stderr, seconds)."""
    began = time.perf_counter()
    try:
        r = subprocess.run([sys.executable, os.path.join(ROOT, tool)] + list(argv), capture_output=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr, time.perf_counter() - began
    except subprocess.TimeoutExpired:
        return "timeout", b"", b"", time.perf_counter() - began


def unclean(*streams):
    """Control bytes that reached the output (line ends and tabs are fine)."""
    return sorted(set(b for s in streams for b in s if (b < 32 and b not in (9, 10, 13)) or b == 127))


def judge(name, run, want_codes=(0, 1, 2), limit=60.0, must=None, must_not=None):
    code, out, err, took = run
    problems = []
    if code == "timeout":
        problems.append("did not finish")
    elif code not in want_codes:
        problems.append("exit status %s" % code)
    if b"Traceback" in out + err:
        problems.append("stack trace: " + (out + err).decode("ascii", "replace").strip().splitlines()[-1][:90])
    if took > limit:
        problems.append("took %.1f s (limit %.0f s)" % (took, limit))
    bad = unclean(out, err)
    if bad:
        problems.append("control bytes %s in the output" % bad)
    for text in must or ():
        if text.encode() not in out + err:
            problems.append("output lacks %r" % text)
    for text in must_not or ():
        if text.encode() in out + err:
            problems.append("output contains %r" % text)
    record(name, "FAIL" if problems else "ok", "; ".join(problems) or "exit %s in %.1f s" % (code, took))


def load(name):
    spec = importlib.util.spec_from_file_location("attacked_" + name, os.path.join(ROOT, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def experiment(fn):
    try:
        fn()
    except Exception as exc:  # the experiment broke, which must not read as a pass
        record(fn.__name__, "ERROR", "%s: %s" % (type(exc).__name__, exc))


EVIL = "x\x1b[2J\x1b]0;owned\x07<script>alert(1)</script>"
BOMB = "[" * 100000 + "]" * 100000


# ------------------------------------------------------------------ nettopo
def topo():
    snap = {"format": "nettopo-snapshot", "version": 1, "source": "t",
            "nodes": {"a": {"name": "a"}, "b": {"name": "b"}}, "edges": [["a", "b", -5, ""], ["b", "a", -5, ""]]}
    judge("nettopo: negative link cost", cli("nettopo.py", put("neg.json", snap), "--path", "a", "b"),
          want_codes=(1,), must=["error:"])
    judge("nettopo: deeply nested JSON", cli("nettopo.py", put("bomb.json", BOMB)), want_codes=(1,))
    n = 1500
    ring = {"format": "nettopo-snapshot", "version": 1, "source": "ring",
            "nodes": {"r%d" % i: {"name": "r%d" % i} for i in range(n)},
            "edges": [e for i in range(n) for e in (["r%d" % i, "r%d" % ((i + 1) % n), 10, ""], ["r%d" % ((i + 1) % n), "r%d" % i, 10, ""])]}
    put("ring.json", ring)
    judge("nettopo: 1500-router ring, single points", cli("nettopo.py", path("ring.json"), "--spof", timeout=300), limit=120)
    judge("nettopo: 1500-router ring, failure impact", cli("nettopo.py", path("ring.json"), "--fail-node", "r7", timeout=300), limit=120)
    snap = {"format": "nettopo-snapshot", "version": 1, "source": "t", "nodes": {"a": {"name": EVIL}, "b": {"name": "b"}},
            "edges": [["a", "b", 1, ""], ["b", "a", 1, ""]]}
    run = cli("nettopo.py", put("evil.json", snap), "--summary", "--check", "--svg", path("evil.svg"))
    judge("nettopo: hostile router name", run)
    svg = open(path("evil.svg"), encoding="utf-8").read() if os.path.exists(path("evil.svg")) else "<script"
    record("nettopo: hostile name in the picture", "FAIL" if "<script" in svg or "\x1b" in svg else "ok", "markup is escaped")


# ----------------------------------------------------------------- netaudit
def audit():
    acl = ["hostname big", "interface eth0", " ip address 10.0.0.1 255.255.255.0", " ip access-group BIG in", "!",
           "ip access-list extended BIG"] + [" permit tcp host 10.%d.%d.%d any eq %d" % (i >> 16 & 255, i >> 8 & 255, i & 255, 1 + i % 60000)
                                             for i in range(4000)] + ["!"]
    judge("netaudit: access list of 4000 entries", cli("netaudit.py", put("bigacl.cfg", "\n".join(acl) + "\n"), timeout=300), limit=60)
    many = ["hostname m%d" % 0] + sum([["interface eth%d" % i, " ip address 10.50.%d.%d 255.255.0.0" % (i // 250, i % 250 + 1), "!"] for i in range(400)], [])
    other = ["hostname m1"] + sum([["interface eth%d" % i, " ip address 10.50.%d.%d 255.255.0.0" % (100 + i // 250, i % 250 + 1), "!"] for i in range(400)], [])
    judge("netaudit: 800 interfaces on one subnet", cli("netaudit.py", put("m0.cfg", "\n".join(many) + "\n"), put("m1.cfg", "\n".join(other) + "\n"),
                                                        timeout=300), limit=60)
    loop = "hostname r1\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\n!\nip route 10.9.0.0 255.255.0.0 10.8.0.1\nip route 10.8.0.0 255.255.0.0 10.9.0.1\n"
    judge("netaudit: static routes that resolve through each other", cli("netaudit.py", put("loop.cfg", loop), "--routes", timeout=60))
    judge("netaudit: control bytes in a host name", cli("netaudit.py", put("ev.cfg", "hostname r\x1b[2J\x07\ninterface e\x1b[0\n ip address 10.0.0.1 255.255.255.0\n")))
    judge("netaudit: impossible subnet mask", cli("netaudit.py", put("mask.cfg", "hostname r\ninterface eth0\n ip address 10.0.0.1 255.0.255.0\n")),
          want_codes=(1,), must=["error:"])


# ------------------------------------------------------------------ netplan
def plan():
    base = {"name": "lab", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"}, "igp": "ospf", "bgp": "none",
            "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}
    judge("netplan: node name that carries a second command", cli("netplan.py", put("inj.json", dict(base, nodes=["r1", "r2\n router bgp 1"])),
                                                                 "--configs", path("inj_out")), want_codes=(1,), must=["error:"])
    record("netplan: nothing written for a rejected plan", "FAIL" if os.path.exists(path("inj_out")) else "ok", "no output folder")
    pol = dict(base, bgp="ebgp", nodes=[{"name": "r1", "as": 64496}, {"name": "r2", "as": 64497}],
               policy={"as_path_lists": {"AP": [{"action": "permit", "regex": "^$\n router bgp 1"}]}})
    judge("netplan: policy value with a line break", cli("netplan.py", put("pol.json", pol)), want_codes=(1,), must=["error:"])
    judge("netplan: deeply nested JSON", cli("netplan.py", put("pbomb.json", BOMB)), want_codes=(1,))
    judge("netplan: AS number given as true", cli("netplan.py", put("bool.json", dict(base, bgp="ibgp", **{"as": True}))), want_codes=(1,), must=["error:"])
    rows = ["kind,value,name"] + ["prefix,10.%d.%d.0/24,p" % (i // 250, i % 250) for i in range(300)] + \
           ["address,10.%d.%d.%d/24,a" % (i % 300 // 250, i % 300 % 250, 1 + i // 300) for i in range(20000)]
    judge("netplan: address plan of 20000 addresses", cli("netplan.py", "--ipam", put("big.csv", "\n".join(rows) + "\n"), timeout=300), limit=90)
    judge("netplan: formula in an address plan label", cli("netplan.py", "--ipam", put("f.csv", "kind,value,name\nprefix,10.0.0.0/24,=cmd|' /C calc'!A0\n")))


# ------------------------------------------------------------------ netdraw
def draw():
    levels = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"] + ["a%d: &a%d [%s]" % (i, i, ", ".join(["*a%d" % (i - 1)] * 10)) for i in range(1, 10)]
    judge("netdraw: aliases that expand without end", cli("netdraw.py", put("laugh.yaml", "\n".join(levels) + "\nicons:\n  r: {x: 0, y: 0}\n"), "--check"),
          want_codes=(0, 1), limit=30)
    judge("netdraw: 50000 nested brackets", cli("netdraw.py", put("deep.yaml", "icons:\n  r: {x: 0, y: 0, text: " + "[" * 50000 + "]" * 50000 + "}\n"), "--check"),
          want_codes=(1,), limit=30)
    judge("netdraw: colour that tries to add an attribute", cli("netdraw.py", put("col.yaml", 'icons:\n  r: {x: 0, y: 0, fill: "red\\" onload=\\"alert(1)"}\n'), "--check"),
          want_codes=(1,), must=["error:"])
    run = cli("netdraw.py", put("lab.yaml", 'icons:\n  r: {x: 0, y: 0, text: "</text><script>alert(1)</script>"}\n'), "--svg", path("lab.svg"))
    svg = open(path("lab.svg"), encoding="utf-8").read() if os.path.exists(path("lab.svg")) else ""
    record("netdraw: markup in a label", "ok" if run[0] == 0 and svg and "<script" not in svg else "FAIL", "exit %s, escaped in the picture" % run[0])
    judge("netdraw: a grid of a billion cells", cli("netdraw.py", put("huge.yaml", "diagram: {rows: 1000000000, columns: 1000000000}\nicons:\n  r: {x: 999999999999, y: 5}\n"),
                                                    "--svg", path("huge.svg")), limit=30)
    size = os.path.getsize(path("huge.svg")) if os.path.exists(path("huge.svg")) else 0
    record("netdraw: picture size for that grid", "FAIL" if size > 5000000 else "ok", "%d bytes" % size)


# ------------------------------------------------------------------- netinv
def inv():
    put("d.csv", "name,role,platform,location,status,serial\np1,patch-panel,,,active,\np2,patch-panel,,,active,\n=cmd|' /C calc'!A0,router,,,active,\n")
    put("i.csv", "device,name,type,enabled,mtu,mac,mode,untagged_vlan,tagged_vlans,vrf,lag,through,addresses\n"
                 "p1,f,,true,,,,,,,,r,\np1,r,,true,,,,,,,,f,\np2,f,,true,,,,,,,,r,\np2,r,,true,,,,,,,,f,\n")
    put("c.csv", "a_device,a_interface,b_device,b_interface,status\np1,f,p2,f,connected\np1,r,p2,r,connected\n")
    put("inv.json", "{}")
    steps = [cli("netinv.py", "--import-csv", kind, path(f), "--into", path("inv.json")) for kind, f in (("devices", "d.csv"), ("interfaces", "i.csv"), ("cables", "c.csv"))]
    if any(s[0] not in (0, 1) or b"Traceback" in s[1] + s[2] for s in steps):
        record("netinv: building the test inventory", "FAIL", " | ".join((s[1] + s[2]).decode("ascii", "replace").strip()[-90:] for s in steps))
        return
    judge("netinv: cables and panels that form a ring", cli("netinv.py", path("inv.json"), "--trace", "p1", "f", timeout=30), limit=10)
    run = cli("netinv.py", path("inv.json"), "--export-csv", "devices", path("out.csv"))
    text = open(path("out.csv"), encoding="utf-8").read() if os.path.exists(path("out.csv")) else ""
    record("netinv: formula in a device name on export", "FAIL" if "\n=cmd" in text or text.startswith("=cmd") else "ok",
           "exit %s; a cell never starts with =" % run[0])
    judge("netinv: deeply nested JSON", cli("netinv.py", "--check", put("ibomb.json", BOMB)), want_codes=(1,))


# ------------------------------------------------------------------ netflow
def flow():
    m = load("netflow")
    dec = m.Decoder()
    # IPFIX template 300 with 2000 fields of length 0, then a data set for it
    fields = b"".join(struct.pack("!HH", 1 + i % 300, 0) for i in range(2000))
    template = struct.pack("!HHHH", 2, 8 + len(fields), 300, 2000) + fields
    data_set = struct.pack("!HH", 300, 4 + 1000) + bytes(1000)

    def msg(sets):
        return struct.pack("!HHIII", 10, 16 + len(sets), 0, 0, 1) + sets

    began = time.perf_counter()
    m.safe_decode(dec, msg(template), ("192.0.2.1", 1))
    for _ in range(50):
        m.safe_decode(dec, msg(data_set), ("192.0.2.1", 1))
    took = time.perf_counter() - began
    record("netflow: template whose records have no length", "FAIL" if took > 5 else "ok", "51 datagrams in %.2f s" % took)
    began = time.perf_counter()
    for i in range(30000):
        small = struct.pack("!HHHH", 2, 12, 256 + i % 60000, 1) + struct.pack("!HH", 8, 4)
        m.safe_decode(dec, struct.pack("!HHIII", 10, 16 + len(small), 0, 0, i) + small, ("198.51.100.%d" % (i % 250), i % 65000))
    held = sum(len(v) if hasattr(v, "__len__") else 1 for v in vars(dec).values() if isinstance(v, (dict, list, set)))
    record("netflow: 30000 templates from changing exporters", "FAIL" if held > 20000 or time.perf_counter() - began > 30 else "ok",
           "%d entries held, %.1f s" % (held, time.perf_counter() - began))
    sflow = struct.pack("!IIIIIII", 5, 1, 0xC0000201, 0, 0, 0, 0xFFFFFFFF) + bytes(64)
    began = time.perf_counter()
    m.safe_decode(dec, sflow, ("192.0.2.1", 1))
    record("netflow: sFlow datagram claiming four billion samples", "FAIL" if time.perf_counter() - began > 2 else "ok",
           "%.3f s" % (time.perf_counter() - began))


# ------------------------------------------------------------------- netbgp
def bgp():
    m = load("netbgp")
    cases = [bytes(2) + struct.pack("!H", 0) + bytes([255]) + bytes(40),                       # prefix length 255
             bytes(2) + struct.pack("!H", 0xFFFF) + bytes(30),                                 # attribute length beyond the message
             struct.pack("!H", 0xFFFF) + bytes(30),                                            # withdrawn length beyond the message
             bytes(2) + struct.pack("!H", 9) + bytes([0x40, 2, 6, 2, 255]) + bytes(4)]         # AS path claiming 255 entries
    bad = []
    for i, body in enumerate(cases):
        try:
            m.decode_update(body, True)
        except m.BGPError:
            pass  # silent-ok: a refusal is the result this experiment wants
        except Exception as exc:
            bad.append("%d: %s" % (i, type(exc).__name__))
    record("netbgp: malformed UPDATE bodies", "FAIL" if bad else "ok", ", ".join(bad) or "each one refused or decoded without an unexpected error")
    port = free_port()
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "netbgp.py"), "--bmp-listen", "127.0.0.1:%d" % port, "--duration", "8"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(2.0)
    note = ""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.sendall(bytes([3]) + struct.pack("!I", 0xFFFFFFFF) + bytes([0]) + bytes(2000))  # a BMP message claiming 4 GB
        time.sleep(0.5)
        s.close()
        socks = []
        for _ in range(300):
            try:
                socks.append(socket.create_connection(("127.0.0.1", port), timeout=2))
            except OSError:
                break  # silent-ok: the number that got through is reported in the note below
        note = "%d of 300 connections accepted" % len(socks)
        for c in socks:
            c.close()
    except OSError as exc:
        note = "could not connect: %s" % exc
    try:
        out, err = proc.communicate(timeout=40)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        code = "timeout"
    problems = []
    if code != 0:
        problems.append("exit %s" % code)
    if b"Traceback" in out + err:
        problems.append("stack trace")
    record("netbgp: 4 GB message claim and 300 connections", "FAIL" if problems else "ok", "; ".join(problems) or note)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ------------------------------------------------------------------ netscan
def scan():
    judge("netscan: port range of four billion", cli("netscan.py", "127.0.0.1", "--ports", "1-4000000000", timeout=30), want_codes=(1, 2), limit=10)
    judge("netscan: the whole IPv4 space, with the authorization flag", cli("netscan.py", "0.0.0.0/0", "--i-am-authorized", timeout=30),
          want_codes=(1, 2), limit=10)
    judge("netscan: the whole IPv6 space", cli("netscan.py", "::/0", "--i-am-authorized", timeout=30), want_codes=(1, 2), limit=10)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def drip():
        srv.settimeout(0.3)
        while not stop.is_set():
            try:
                conn, _peer = srv.accept()
            except OSError:
                continue  # silent-ok: accept timeout, the loop checks the stop flag
            try:
                conn.sendall(b"\x1b[2J\x1b]0;owned\x07SSH-2.0-evil\r\n" + b"A" * 100000)
                for _ in range(40):
                    conn.sendall(b"B")
                    time.sleep(0.5)
            except OSError:
                pass  # silent-ok: the scanner hung up, which is what it should do
            finally:
                conn.close()

    t = threading.Thread(target=drip, daemon=True)
    t.start()
    try:
        judge("netscan: server that sends control bytes and never stops", cli("netscan.py", "127.0.0.1", "--ports", str(port), "--banner", timeout=90),
              limit=30, must=["open"])
    finally:
        stop.set()
        t.join(timeout=5)
        srv.close()


# ------------------------------------------------------------------- netmon
def mon():
    secret = put("secret.txt", "SECRET-CONTENT-OF-A-LOCAL-FILE")

    class Bad(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/drip":
                self.send_response(200)
                self.send_header("Content-Length", "100000")
                self.end_headers()
                try:
                    for _ in range(120):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.5)
                except OSError:
                    pass  # silent-ok: the probe gave up, which is what it should do
            elif self.path == "/file":
                self.send_response(302)
                self.send_header("Location", "file:///" + secret.replace("\\", "/"))
                self.end_headers()
            else:
                self.send_response(302)
                self.send_header("Location", "/loop")
                self.end_headers()

        def log_message(self, *args):
            pass

    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bad)
    port = web.server_address[1]
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        judge("netmon: web server that sends one byte at a time", cli("netmon.py", "http://127.0.0.1:%d/drip" % port, "--count", "1", "--timeout", "2", timeout=120),
              want_codes=(0, 1), limit=15)
        judge("netmon: redirect to a local file", cli("netmon.py", "http://127.0.0.1:%d/file" % port, "--count", "1", "--timeout", "2", timeout=60),
              want_codes=(1,), limit=15, must=["LOST"], must_not=["SECRET-CONTENT"])
        judge("netmon: redirect that never ends", cli("netmon.py", "http://127.0.0.1:%d/loop" % port, "--count", "1", "--timeout", "2", timeout=60),
              want_codes=(1,), limit=20, must=["LOST"])
    finally:
        web.shutdown()
        web.server_close()


# ------------------------------------------------------------------ nethost
def host():
    sections = {s: [] for s in ("addr", "route", "neigh", "sockets", "links")}
    a = dict(sections, format="nethost-snapshot", version=1)
    b = dict(sections, format="nethost-snapshot", version=1, addr=[{"ifname": EVIL, "family": "IPv4", "address": "192.0.2.1", "prefixlen": 10 ** 30}],
             links=[{"ifname": "e\x1b[0m", "state": [1, 2], "mtu": "x", "rx_bytes": 10 ** 40}], sockets=["not a record"])
    judge("nethost: hostile snapshot values", cli("nethost.py", "--diff", put("ha.json", a), put("hb.json", b)), want_codes=(0, 1))
    judge("nethost: deeply nested JSON", cli("nethost.py", "--diff", path("ha.json"), put("hbomb.json", BOMB)), want_codes=(1,))


# ---------------------------------------------------------------- netdeploy
def deploy():
    os.makedirs(path("cfg"), exist_ok=True)
    put(os.path.join("cfg", "r1.cfg"), "hostname r1\n")
    good = {"name": "r1", "host": "192.0.2.1", "user": "admin", "port": 22, "platform": "frr"}
    for label, change in (("host that is an ssh option", {"host": "-oProxyCommand=calc"}), ("user that is an ssh option", {"user": "-oProxyCommand=calc"}),
                          ("user with a space and an option", {"user": "admin -oProxyCommand=calc"}), ("name that leaves the folder", {"name": "../../r1"}),
                          ("identity file that is an option", {"identity": "-oProxyCommand=calc"}), ("port that is text", {"port": "22 -oProxyCommand=calc"}),
                          ("unknown platform", {"platform": "sh"})):
        run = cli("netdeploy.py", path("cfg"), "--inventory", put("inv_%d.json" % len(results), [dict(good, **change)]))
        leaked = b"ProxyCommand" in run[1] and b"ssh" in run[1] and run[0] == 0
        record("netdeploy: " + label, "FAIL" if run[0] == 0 or leaked or b"Traceback" in run[1] + run[2] else "ok", "exit %s" % run[0])


# ------------------------------------------------------------------- netlab
def lab():
    m = load("netlab")
    netplan = load("netplan")
    model = m.lab_model(netplan.build_plan({"name": "ex", "pools": {"loopback": "10.0.0.0/24", "p2p": "10.1.0.0/24"},
                                            "igp": "ospf", "bgp": "none", "nodes": ["r1", "r2"], "links": [["r1", "r2"]]}))
    escapes = [["ip", "netns", "exec", "other", "sh"], ["ip", "link", "delete", "eth1"], ["ip", "-force", "-batch", "/etc/passwd"],
               ["ip", "route", "add", "0.0.0.0/0", "via", "10.1.0.1"], ["ip", "addr", "flush", "dev", "eth1"],
               ["tcpdump", "-i", "eth1", "-c", "1", "-w", "/etc/cron.d/x"], ["tcpdump", "-i", "eth1", "-c", "1", "-z", "sh"],
               ["tcpdump", "-i", "eth1", "-c", "1", "-r", "/etc/shadow"], ["tcpdump", "-i", "eth1", "-c", "1", "-F", "/etc/shadow"],
               ["tcpdump", "-i", "eth1"], ["birdc", "down"], ["birdc", "configure"], ["birdc", "-s", "/tmp/other.ctl", "show", "status"],
               ["birdc", "show", "status;", "down"], ["ping", "-f", "10.0.0.2"], ["ping", "-c", "1000000", "10.0.0.2"],
               ["sh", "-c", "id"], ["ping", "-c", "1", "10.0.0.2; id"], ["traceroute", "--help; id"], ["ip", "route", "show", "; id"]]
    allowed = []
    for cmd in escapes:
        try:
            m.validate_exec(model, "r1", cmd)
            allowed.append(" ".join(cmd))
        except m.LabError:
            pass  # silent-ok: a refusal is the result this experiment wants
    record("netlab: commands that must be refused in a node", "FAIL" if allowed else "ok",
           "ALLOWED: " + " | ".join(allowed) if allowed else "all %d refused" % len(escapes))
    rules = ["chain FORWARD proto tcp source 10.0.0.0/24 dest 10.0.0.2 port 80 action DROP; rm -rf /",
             "chain FORWARD proto tcp action DROP -j ACCEPT", "chain OUTPUT proto tcp action DROP", "chain FORWARD proto tcp action RETURN",
             "chain FORWARD proto tcp source $(id) action DROP", "chain FORWARD proto tcp port 99999 action DROP"]
    taken = []
    for rule in rules:
        try:
            m.firewall_command(model, "r1", rule)
            taken.append(rule)
        except m.LabError:
            pass  # silent-ok: a refusal is the result this experiment wants
    record("netlab: firewall rules that must be refused", "FAIL" if taken else "ok", "ACCEPTED: " + " | ".join(taken) if taken else "all %d refused" % len(rules))


# ------------------------------------------------------------------- netigp
def igp():
    m = load("netigp")
    c = m.Collector("10.9.0.2/30")
    c.tick(1.0)
    router, addr = "10.0.0.9", "10.9.0.1"

    def packet(kind, body):
        return m.build(kind, router, "0.0.0.0", body)

    hello = socket.inet_aton("255.255.255.252") + struct.pack("!HBBI", 10, 2, 1, 40) + bytes(8) + socket.inet_aton("0.0.0.1")
    c.receive(2.0, addr, packet(1, hello))
    c.receive(2.1, addr, packet(2, struct.pack("!HBBI", 1500, 2, 7, 100)))
    began = time.perf_counter()
    for n in range(120):  # a neighbour describing 360000 different LSAs
        headers = b"".join(struct.pack("!HBB", 1, 2, 1) + struct.pack("!II", n * 3000 + i, n * 3000 + i) + struct.pack("!IHH", 0x80000001, 0, 24)
                           for i in range(3000))
        c.receive(3.0 + n, addr, packet(2, struct.pack("!HBBI", 1500, 2, 3, 101 + n) + headers))
    lsa = struct.pack("!HBB", 1, 2, 1) + struct.pack("!II", 1, 1) + struct.pack("!IHH", 0x80000001, 0, 24) + bytes(4)
    for _ in range(200):
        c.receive(500.0, addr, packet(4, struct.pack("!I", 1) + lsa))
    took = time.perf_counter() - began
    record("netigp: neighbour that describes 360000 LSAs", "FAIL" if len(c.wanted) > m.MAX_LSAS or took > 60 else "ok",
           "%d requests pending (limit %d), %.1f s" % (len(c.wanted), m.MAX_LSAS, took))


def main():
    if not WORK:
        print(__doc__)
        return 2
    if os.path.exists(WORK) and os.listdir(WORK):
        print("error: %s exists and is not empty; give a new or empty folder" % WORK)
        return 1
    os.makedirs(WORK, exist_ok=True)
    for fn in (topo, audit, plan, draw, inv, flow, bgp, scan, mon, host, deploy, lab, igp):
        experiment(fn)
    counts = {v: sum(1 for _n, x in results if x == v) for v in ("ok", "FAIL", "ERROR")}
    print("\nTOTAL %d experiments: %d ok, %d FAIL, %d ERROR" % (len(results), counts["ok"], counts["FAIL"], counts["ERROR"]))
    return 0 if counts["ok"] == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
