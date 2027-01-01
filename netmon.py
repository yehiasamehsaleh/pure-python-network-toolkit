#!/usr/bin/env python3
"""Latency and packet-loss monitor. Standard library only.

Runs probes against one or more targets at a fixed interval and reports, per
target: answers and losses, loss percentage, minimum, mean and maximum
latency, and jitter.

Target forms:
  ping:HOST                 one echo request through the system ping program
  tcp:HOST:PORT             time to complete a TCP connection
  dns:NAME                  time for the system resolver to answer
  dns:NAME@SERVER[:PORT]    time for that DNS server to answer an A query
  http://... or https://... time for a GET, of a long page the first 64 KiB;
                            status 400 and above is a failure
  HOST                      same as ping:HOST

Examples:
  python netmon.py ping:192.0.2.1 tcp:example.com:443 https://example.com/
  python netmon.py dns:example.com@192.0.2.53 --interval 5 --count 60 --csv dns.csv
  python netmon.py tcp:example.com:443 --alert-loss 5 --alert-ms 200
  python netmon.py --selftest

Exit status: 0 normally, 1 when an alert threshold was crossed or a target
never answered, 2 for a usage error.

Jitter is the smoothed mean difference between consecutive latencies,
J = J + (|D| - J) / 16, the estimator of RFC 3550 section 6.4.1.
TLS certificates are always verified.
"""
import argparse
import concurrent.futures
import contextlib
import csv
import http.client
import http.server
import io
import os
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

RE_PING_MS = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)


class Target(object):
    def __init__(self, text):
        raw = text.strip()
        if not raw or any(not 32 < ord(c) < 127 for c in raw):
            raise ValueError("%r is not a usable target" % text)
        self.label = raw
        low = raw.lower()
        if low.startswith(("http://", "https://")):
            self.kind, self.url = "http", raw
        elif low.startswith("tcp:"):
            host, _sep, port = raw[4:].rpartition(":")
            self.kind, self.host, self.port = "tcp", _host(host.strip("[]")), _port(port)
        elif low.startswith("dns:"):
            name, sep, server = raw[4:].partition("@")
            self.kind, self.name, self.server, self.port = "dns", _host(name), None, 53
            if sep:
                host, has_port, port = server.rpartition(":")
                if has_port and port.isdigit() and host.count(":") == 0:
                    self.server, self.port = _host(host), _port(port)
                else:
                    self.server = _host(server.strip("[]"))
        elif ":" in raw and not low.startswith("ping:") and raw.count(":") == 1:
            raise ValueError("%r: write tcp:HOST:PORT, dns:NAME, ping:HOST or a URL" % text)
        else:
            self.kind, self.host = "ping", _host(raw[5:] if low.startswith("ping:") else raw)


def _host(text):
    if not text or len(text) > 253 or text.startswith("-") or not re.match(r"^[A-Za-z0-9._:%-]+$", text):
        raise ValueError("%r is not a usable host name or address" % text)
    return text


def _port(text):
    if not (text.isascii() and text.isdigit()) or not 1 <= int(text) <= 65535:
        raise ValueError("port must be a number from 1 to 65535, got %r" % text)
    return int(text)


# ------------------------------------------------------------------- probes
# each returns (milliseconds, None) on success or (None, reason) on failure

def probe_ping(t, timeout):
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), t.host]
    else:
        # the wait is in seconds on Linux and in milliseconds on macOS
        wait = int(timeout * 1000) if sys.platform == "darwin" else max(1, int(round(timeout)))
        cmd = ["ping", "-c", "1", "-W", str(wait), t.host]
    began = time.perf_counter()
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        return None, "no reply"
    except OSError as exc:
        return None, "ping program did not run: %s" % (exc.strerror or exc)
    took = 1000 * (time.perf_counter() - began)
    return ping_answer(done.stdout.decode("ascii", "replace"), took)


def ping_answer(text, took):
    """Read the output of the ping program. Only an answer has a time in it;
    a TTL is missing in the answers of IPv6 on Windows."""
    found = RE_PING_MS.search(text)
    if not found and "ttl=" not in text.lower():
        return None, "no reply"
    # the program prints the round trip; fall back to the measured run time
    return (float(found.group(1).replace(",", ".")) if found else took), None


def probe_tcp(t, timeout):
    """Time the connection alone: the name is looked up before the clock
    starts. Of each address family the first address is tried."""
    try:
        infos = socket.getaddrinfo(t.host, t.port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return None, "name lookup failed"
    reason = "no address"
    first = {}
    for info in infos:
        first.setdefault(info[0], info)
    for family, kind, proto, _name, address in first.values():
        sock = socket.socket(family, kind, proto)
        sock.settimeout(timeout)
        began = time.perf_counter()
        try:
            sock.connect(address)
            return 1000 * (time.perf_counter() - began), None
        except ConnectionRefusedError:
            reason = "refused"
        except (socket.timeout, TimeoutError):
            reason = "no reply"
        except OSError as exc:
            reason = _reason(exc)
        finally:
            sock.close()
    return None, reason


def probe_dns(t, timeout):
    began = time.perf_counter()
    if t.server is None:
        try:
            socket.getaddrinfo(t.name, None)
        except (socket.gaierror, UnicodeError) as exc:
            return None, _reason(exc)
        return 1000 * (time.perf_counter() - began), None
    ident = random.randrange(65536)
    try:
        labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in t.name.rstrip(".").split("."))
        query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)
        family, _k, _p, _n, address = socket.getaddrinfo(t.server, t.port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect(address)       # only packets from this server are received
            began = time.perf_counter()
            sock.send(query)
            while True:
                data = sock.recv(4096)
                if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == ident and data[2] & 0x80:
                    break  # an answer to another question is not ours
                if time.perf_counter() - began > timeout:
                    return None, "no reply"
    except (socket.timeout, TimeoutError):
        return None, "no reply"
    except ConnectionError:
        return None, "refused"
    except (OSError, ValueError) as exc:
        return None, _reason(exc)
    took = 1000 * (time.perf_counter() - began)
    rcode = data[3] & 0x0F
    if rcode:
        return None, {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(rcode, "rcode %d" % rcode)
    return took, None


def probe_http(t, timeout):
    began = time.perf_counter()
    request = urllib.request.Request(t.url, headers={"User-Agent": "netmon"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            # the timeout above limits each wait, not the whole transfer: a server that
            # sends one byte at a time would hold the probe for hours, so the body is
            # read in pieces against one deadline, and at most 64 KiB of it
            got = 0
            while got < 65536:
                if time.perf_counter() - began > 2 * timeout:
                    return None, "no complete reply within %.0f s" % (2 * timeout)
                piece = reply.read1(4096)
                if not piece:
                    break
                got += len(piece)
    except urllib.error.HTTPError as exc:
        exc.close()
        return None, "HTTP %d" % exc.code
    except (socket.timeout, TimeoutError):
        return None, "no reply"
    except http.client.HTTPException as exc:
        return None, "not a valid HTTP reply (%s)" % exc.__class__.__name__
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return None, _reason(getattr(exc, "reason", exc))
    return 1000 * (time.perf_counter() - began), None


PROBES = {"ping": probe_ping, "tcp": probe_tcp, "dns": probe_dns, "http": probe_http}


def _reason(exc):
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "no reply"
    text = getattr(exc, "strerror", None) or str(exc) or exc.__class__.__name__
    return "".join(c if 32 <= ord(c) < 127 else "." for c in str(text))[:80]


# -------------------------------------------------------------------- stats

class Stats(object):
    def __init__(self):
        self.sent = self.lost = 0
        self.low = self.high = self.last = None
        self.total = 0.0
        self.jitter = 0.0
        self.reasons = {}

    def add(self, ms, reason):
        self.sent += 1
        if ms is None:
            self.lost += 1
            self.reasons[reason] = self.reasons.get(reason, 0) + 1
            return
        if self.last is not None:
            self.jitter += (abs(ms - self.last) - self.jitter) / 16.0
        self.last = ms
        self.total += ms
        self.low = ms if self.low is None else min(self.low, ms)
        self.high = ms if self.high is None else max(self.high, ms)

    @property
    def answered(self):
        return self.sent - self.lost

    @property
    def loss(self):
        return 100.0 * self.lost / self.sent if self.sent else 0.0

    @property
    def mean(self):
        return self.total / self.answered if self.answered else None


def monitor(targets, interval, count, timeout, out, log=None, sleep=time.sleep):
    stats = {t.label: Stats() for t in targets}
    rounds = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(targets))) as pool:
        try:
            while count is None or rounds < count:
                began = time.time()
                results = list(pool.map(lambda t: PROBES[t.kind](t, timeout), targets))
                stamp = time.strftime("%H:%M:%S", time.localtime(began))
                for t, (ms, reason) in zip(targets, results):
                    stats[t.label].add(ms, reason)
                    print("%s %-40s %s" % (stamp, t.label, "%.1f ms" % ms if ms is not None else "LOST (%s)" % reason),
                          file=out, flush=True)
                    if log:
                        log.writerow(["%.3f" % began, t.label, "1" if ms is not None else "0",
                                      "" if ms is None else "%.3f" % ms, reason or ""])
                rounds += 1
                if count is None or rounds < count:
                    sleep(max(0.0, interval - (time.time() - began)))
        except KeyboardInterrupt:
            pass  # silent-ok: Ctrl+C ends the run, the summary below still prints
    return stats


def summary(stats, out, alert_loss=None, alert_ms=None):
    """Print the table. Returns the list of alert lines."""
    alerts = []
    print("", file=out)
    print("%-40s %5s %5s %7s %9s %9s %9s %9s" % ("target", "sent", "lost", "loss", "min ms", "mean ms", "max ms", "jitter"),
          file=out)
    for label, s in stats.items():
        if s.answered:
            cells = ("%.1f" % s.low, "%.1f" % s.mean, "%.1f" % s.high, "%.1f" % s.jitter)
        else:
            cells = ("-", "-", "-", "-")
        print("%-40s %5d %5d %6.1f%% %9s %9s %9s %9s" % ((label, s.sent, s.lost, s.loss) + cells), file=out)
        if s.reasons:
            print("    failures: " + ", ".join("%s x%d" % kv for kv in sorted(s.reasons.items())), file=out)
        if s.sent and not s.answered:
            alerts.append("%s never answered" % label)
        elif alert_loss is not None and s.loss >= alert_loss:
            alerts.append("%s lost %.1f%% (limit %.1f%%)" % (label, s.loss, alert_loss))
        if alert_ms is not None and s.answered and s.mean >= alert_ms:
            alerts.append("%s mean latency %.1f ms (limit %.1f ms)" % (label, s.mean, alert_ms))
    for line in alerts:
        print("ALERT: " + line, file=out)
    return alerts


def build_parser():
    p = argparse.ArgumentParser(prog="netmon.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("targets", nargs="*", help="what to probe (see the forms above)")
    p.add_argument("--interval", type=float, default=1.0, help="seconds between rounds (default 1)")
    p.add_argument("--count", type=int, help="number of rounds (default: until Ctrl+C)")
    p.add_argument("--timeout", type=float, default=3.0,
                   help="seconds to wait for one answer (default 3; Windows reports a refused "
                        "connection only after about 2 s, so a shorter wait calls it 'no reply')")
    p.add_argument("--csv", metavar="FILE", help="also write every probe result to a new CSV file")
    p.add_argument("--alert-loss", type=float, metavar="PCT", help="alert when a target loses this share or more")
    p.add_argument("--alert-ms", type=float, metavar="MS", help="alert when a target's mean latency reaches this")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.targets:
        parser.error("give at least one target")
    if not 0 < args.interval <= 86400 or not 0 < args.timeout <= 300:
        parser.error("--interval and --timeout must be positive (at most a day, and 300 s)")
    if args.count is not None and args.count < 1:
        parser.error("--count must be at least 1")
    try:
        targets = [Target(t) for t in args.targets]
    except ValueError as exc:
        parser.error(str(exc))
    if len(set(t.label for t in targets)) != len(targets):
        parser.error("the same target is listed twice")
    handle, log = None, None
    if args.csv:
        try:
            handle = open(args.csv, "x", encoding="utf-8", newline="")
        except OSError as exc:
            print("error: cannot create %s: %s" % (args.csv, exc.strerror or exc), file=sys.stderr)
            return 1
        log = csv.writer(handle)
        log.writerow(["epoch", "target", "answered", "milliseconds", "failure"])
    try:
        stats = monitor(targets, args.interval, args.count, args.timeout, sys.stdout, log)
    finally:
        if handle:
            handle.close()
    alerts = summary(stats, sys.stdout, args.alert_loss, args.alert_ms)
    return 1 if alerts else 0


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

    # target forms
    for text, want in (("ping:192.0.2.1", ("ping", "192.0.2.1")), ("192.0.2.1", ("ping", "192.0.2.1")),
                       ("2001:db8::1", ("ping", "2001:db8::1")), ("tcp:example.com:443", ("tcp", "example.com", 443)),
                       ("tcp:[2001:db8::1]:22", ("tcp", "2001:db8::1", 22)), ("dns:example.com", ("dns", "example.com", None, 53)),
                       ("dns:example.com@192.0.2.53", ("dns", "example.com", "192.0.2.53", 53)),
                       ("dns:example.com@192.0.2.53:5353", ("dns", "example.com", "192.0.2.53", 5353)),
                       ("https://example.com/a?b=1", ("http", "https://example.com/a?b=1"))):
        t = Target(text)
        got = {"ping": lambda: (t.kind, t.host), "tcp": lambda: (t.kind, t.host, t.port),
               "dns": lambda: (t.kind, t.name, t.server, t.port), "http": lambda: (t.kind, t.url)}[t.kind]()
        check("target " + text, got == want, repr(got))
    for text in ("", "tcp:example.com", "tcp:example.com:0", "tcp:example.com:http", "ping:-n", "dns:", "a b",
                 "example.com:443", "tcp:exa mple.com:1", "ping:a;b", "x\x1b[2J", "ftp://example.com/"):
        try:
            Target(text)
            check("target rejected " + repr(text), False)
        except ValueError:
            check("target rejected " + repr(text), True)

    # what the ping program prints, on several systems and in several languages
    for text, want in (("Reply from 192.0.2.1: bytes=32 time=12ms TTL=57\r\n    Minimum = 12ms, Maximum = 12ms, Average = 12ms", 12.0),
                       ("Reply from 2001:db8::1: time<1ms \r\n", 1.0), ("Antwort von 192.0.2.1: Bytes=32 Zeit=7ms TTL=57", 7.0),
                       ("64 bytes from 192.0.2.1: icmp_seq=1 ttl=57 time=0.045 ms\nrtt min/avg/max/mdev = 0.045/0.045/0.045/0.000 ms", 0.045),
                       ("Reply from 192.0.2.9: Destination host unreachable.\r\n Packets: Sent = 1, Received = 1, Lost = 0 (0% loss)", None),
                       ("Request timed out.\r\n", None), ("1 packets transmitted, 0 received, 100% packet loss, time 0ms", None)):
        check("ping output %r" % text[:30], ping_answer(text, 99.0)[0] == want, repr(ping_answer(text, 99.0)))

    # statistics: known answers
    s = Stats()
    for ms in (10.0, 20.0, 10.0):
        s.add(ms, None)
    s.add(None, "no reply")
    check("stats", (s.sent, s.lost, s.low, s.high, s.mean, s.loss) == (4, 1, 10.0, 20.0, 40.0 / 3, 25.0), repr(vars(s)))
    check("jitter", abs(s.jitter - 1.2109375) < 1e-12, repr(s.jitter))  # 0 -> 10/16 -> 0.625 + (10 - 0.625)/16
    empty = Stats()
    check("stats with nothing sent", empty.loss == 0.0 and empty.mean is None)

    # local services: a TCP listener, an HTTP server, a DNS responder
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    tcp_port = listener.getsockname()[1]
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code = 503 if self.path == "/fail" else 200
            self.send_response(code)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    web = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    web_port = web.server_address[1]
    resolver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    resolver.bind(("127.0.0.1", 0))
    resolver.settimeout(0.2)
    dns_port = resolver.getsockname()[1]
    stop = threading.Event()

    def answer_dns():
        while not stop.is_set():
            try:
                data, peer = resolver.recvfrom(512)
            except OSError:
                continue  # silent-ok: receive timeout, the loop checks the stop flag
            name_is_bad = b"\x07missing" in data
            silent = b"\x06silent" in data
            if silent:
                continue  # silent-ok: this fixture name is deliberately left unanswered
            # first a reply to a different question, which the probe must ignore
            resolver.sendto(struct.pack("!H", (struct.unpack("!H", data[:2])[0] + 1) & 0xFFFF) + b"\x81\x80" + data[4:], peer)
            resolver.sendto(data[:2] + (b"\x81\x83" if name_is_bad else b"\x81\x80") + data[4:], peer)

    def accept_tcp():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                listener.accept()[0].close()
            except OSError:
                continue  # silent-ok: accept timeout, the loop checks the stop flag

    workers = [threading.Thread(target=answer_dns, daemon=True), threading.Thread(target=accept_tcp, daemon=True),
               threading.Thread(target=web.serve_forever, daemon=True)]
    for w in workers:
        w.start()
    try:
        ms, why = probe_tcp(Target("tcp:127.0.0.1:%d" % tcp_port), 2.0)
        check("tcp probe to an open port", ms is not None and 0 <= ms < 2000 and why is None, repr((ms, why)))
        check("tcp probe to a closed port", probe_tcp(Target("tcp:127.0.0.1:%d" % closed_port), 5.0) == (None, "refused"))
        check("tcp probe with a name that cannot resolve", probe_tcp(Target("tcp:" + "a" * 70 + ".invalid:80"), 2.0) == (None, "name lookup failed"))
        ms, why = probe_dns(Target("dns:example.com@127.0.0.1:%d" % dns_port), 2.0)
        check("dns probe answered, stray reply ignored", ms is not None and why is None, repr((ms, why)))
        check("dns probe with an error answer", probe_dns(Target("dns:missing.example.com@127.0.0.1:%d" % dns_port), 2.0) == (None, "NXDOMAIN"))
        check("dns probe without an answer", probe_dns(Target("dns:silent.example.com@127.0.0.1:%d" % dns_port), 0.5) == (None, "no reply"))
        ms, why = probe_dns(Target("dns:localhost"), 2.0)
        check("dns probe through the system resolver", ms is not None, repr(why))
        check("dns probe with a name that cannot resolve", probe_dns(Target("dns:" + "a" * 70 + ".invalid"), 2.0)[0] is None)
        ms, why = probe_http(Target("http://127.0.0.1:%d/ok" % web_port), 2.0)
        check("http probe", ms is not None and why is None, repr((ms, why)))
        check("http probe with an error status", probe_http(Target("http://127.0.0.1:%d/fail" % web_port), 2.0) == (None, "HTTP 503"))
        check("dns probe to a closed port", probe_dns(Target("dns:example.com@127.0.0.1:%d" % closed_port), 2.0) == (None, "refused"))
        odd = socket.create_server(("127.0.0.1", 0))

        def nonsense():
            conn = odd.accept()[0]
            conn.recv(4096)
            conn.sendall(b"this is not http\r\n\r\n")
            conn.close()
        worker = threading.Thread(target=nonsense, daemon=True)
        worker.start()
        ms, why = probe_http(Target("http://127.0.0.1:%d/" % odd.getsockname()[1]), 2.0)
        check("http probe answered with something else", ms is None and "not a valid HTTP reply" in why, repr((ms, why)))
        worker.join(timeout=3)
        odd.close()
        check("http probe to a closed port", probe_http(Target("http://127.0.0.1:%d/" % closed_port), 2.0)[0] is None)
        ms, why = probe_ping(Target("ping:127.0.0.1"), 2.0)
        check("ping probe to this machine", ms is not None and ms < 2000, repr((ms, why)))

        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "log.csv")
            good = ["tcp:127.0.0.1:%d" % tcp_port, "http://127.0.0.1:%d/ok" % web_port,
                    "dns:example.com@127.0.0.1:%d" % dns_port]
            code, out, err = run(*good, "--count", "3", "--interval", "0.05", "--csv", log)
            rows = list(csv.reader(open(log, encoding="utf-8", newline="")))
            check("a healthy run", code == 0 and out.count(" ms\n") == 9 and "ALERT" not in out
                  and out.count("    3     0    0.0%") == 3, out + err)
            check("--csv", len(rows) == 10 and rows[0] == ["epoch", "target", "answered", "milliseconds", "failure"]
                  and all(r[2] == "1" and float(r[3]) >= 0 and r[4] == "" for r in rows[1:]), repr(rows[:3]))
            code, out, err = run(*good, "--count", "1", "--csv", log)
            check("an existing csv file is not replaced", code == 1 and "cannot create" in err, err)
            bad = "tcp:127.0.0.1:%d" % closed_port
            code, out, err = run(good[0], bad, "--count", "2", "--interval", "0.05", "--timeout", "5")
            check("a dead target", code == 1 and "LOST (refused)" in out and "failures: refused x2" in out
                  and "ALERT: %s never answered" % bad in out and "    2     2  100.0%" in out, out + err)
            code, out, err = run(good[0], "--count", "2", "--interval", "0.05", "--alert-ms", "0.000001")
            check("--alert-ms", code == 1 and "mean latency" in out, out)
            code, out, err = run(good[0], "--count", "2", "--interval", "0.05", "--alert-ms", "100000", "--alert-loss", "50")
            check("thresholds not crossed", code == 0 and "ALERT" not in out, out)
            # a target that fails half the time: the loss threshold decides
            flaky = {"n": 0}

            def half(_t, _timeout):
                flaky["n"] += 1
                return (5.0, None) if flaky["n"] % 2 else (None, "no reply")

            PROBES["tcp"] = half
            try:
                for limit, want in (("50", 1), ("51", 0)):
                    flaky["n"] = 0
                    code, out, err = run(good[0], "--count", "4", "--interval", "0.01", "--alert-loss", limit)
                    check("--alert-loss %s" % limit, code == want and ("lost 50.0%" in out) == bool(want), out)
            finally:
                PROBES["tcp"] = probe_tcp
            for label, argv in (("no target", []), ("bad target", ["tcp:x"]), ("zero interval", ["x", "--interval", "0"]),
                                ("zero count", ["x", "--count", "0"]), ("repeated target", ["x", "x"]),
                                ("negative timeout", ["x", "--timeout", "-1"])):
                code, out, err = run(*argv)
                check("usage: " + label, code == 2, repr(code))
    finally:
        stop.set()
        web.shutdown()
        web.server_close()
        for w in workers:
            w.join(timeout=3)
        listener.close()
        resolver.close()

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; every probe ran against services on this machine only, "
          "https and remote targets are not covered here)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
