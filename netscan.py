#!/usr/bin/env python3
"""Network mapper and TCP-connect port scanner. Standard library only.

Scan only networks you own or are authorized to test. This tool makes ordinary
connections; it sends no raw packets and changes nothing on the targets.

A target is one or more of:
  ADDRESS            a single IPv4 or IPv6 address (192.0.2.10, 2001:db8::1)
  CIDR               a block (192.0.2.0/24); the usable host addresses are used
  RANGE              a-b, either full (192.0.2.1-192.0.2.20) or the last part
                     only (192.0.2.1-20; for IPv6 in hexadecimal, 2001:db8::1-1f)

What it does:
  host discovery     a ping sweep through the system ping program, a TCP-connect
                     probe on a few common ports for hosts that ignore ping, the
                     local neighbour table for MAC addresses, and reverse DNS
  --ports SPEC       a TCP-connect scan. SPEC is a list and ranges (22,80,
                     443,8000-8100) or the word "top" for about 100 common ports.
                     Each port is reported open, closed (refused) or filtered
                     (no answer). --banner reads a short greeting after connect
                     and sends a HEAD request on 80 and 8080.
  --udp              probe DNS (53), NTP (123) and SNMP (161) with a valid
                     request each and report "answered" or "no answer"; silence
                     is never reported as closed.
  --svg FILE         draw this machine, the default gateway and each live host
  --dot FILE         the same model in Graphviz DOT form

Output is text, or --json for one JSON object, and --csv FILE writes a table.
A file is only created when it does not already exist.

Limits: --rate caps probes per second, --timeout sets the wait for one answer,
--workers bounds the concurrent probes. Scanning more than 1024 addresses, or a
range that is not a private network you own, needs --i-am-authorized.

Examples:
  python netscan.py 192.0.2.0/24
  python netscan.py 192.0.2.10 --ports top --banner
  python netscan.py 192.0.2.0/28 --ports 22,80,443 --svg net.svg --json
  python netscan.py 192.0.2.10 --udp
  python netscan.py --selftest

Exit status: 0 normally, 1 for a missing or unusable input or a file that
already exists, 2 for a usage error or a refused authorization check.
"""
import argparse
import concurrent.futures
import contextlib
import csv
import html
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

MAX_ADDRESSES = 1024          # refuse a larger sweep unless authorized
HARD_ADDRESS_CEILING = 65536  # never build more address objects than this
MAX_OPEN_SHOWN = 256          # per host, in text output
HTTP_PORTS = frozenset({80, 8080})
UDP_SERVICES = (53, 123, 161)
DISCOVERY_PORTS = (80, 443, 22, 445, 3389)
DEFAULT_RATE = 200.0
# Windows repeats a connection attempt that was answered with a reset and reports
# the refusal only after about 2 s; with a shorter wait a closed port would be
# taken for a filtered one. Other systems report a refusal at once.
DEFAULT_TIMEOUT = 3.0 if os.name == "nt" else 1.0
DEFAULT_WORKERS = 64
WORKER_CEILING = 256

TOP_PORTS = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (26, "rsftp"),
    (37, "time"), (53, "domain"), (79, "finger"), (80, "http"), (81, "hosts2-ns"),
    (88, "kerberos"), (106, "pop3pw"), (110, "pop3"), (111, "rpcbind"), (113, "ident"),
    (119, "nntp"), (135, "msrpc"), (139, "netbios-ssn"), (143, "imap"), (144, "news"),
    (179, "bgp"), (199, "smux"), (389, "ldap"), (427, "svrloc"), (443, "https"),
    (444, "snpp"), (445, "microsoft-ds"), (465, "smtps"), (513, "login"), (514, "shell"),
    (515, "printer"), (543, "klogin"), (544, "kshell"), (548, "afp"), (554, "rtsp"),
    (587, "submission"), (631, "ipp"), (646, "ldp"), (873, "rsync"), (990, "ftps"),
    (993, "imaps"), (995, "pop3s"), (1025, "nfs-or-iis"), (1026, "lsa-or-nterm"),
    (1027, "ils"), (1029, "ms-lsa"), (1110, "nfsd-status"), (1433, "ms-sql-s"),
    (1720, "h323q931"), (1723, "pptp"), (1755, "wms"), (1900, "upnp"),
    (2000, "cisco-sccp"), (2001, "dc"), (2049, "nfs"), (2121, "ccproxy-ftp"),
    (2717, "pn-requester"), (3000, "ppp"), (3128, "squid-http"), (3306, "mysql"),
    (3389, "ms-wbt-server"), (3986, "mapper-ws"), (4899, "radmin"), (5000, "upnp"),
    (5009, "airport-admin"), (5051, "ida-agent"), (5060, "sip"), (5101, "admdog"),
    (5190, "aol"), (5357, "wsdapi"), (5432, "postgresql"), (5631, "pcanywheredata"),
    (5666, "nrpe"), (5800, "vnc-http"), (5900, "vnc"), (6000, "x11"), (6001, "x11-1"),
    (6646, "unknown"), (7070, "realserver"), (8000, "http-alt"), (8008, "http"),
    (8009, "ajp13"), (8080, "http-proxy"), (8081, "blackice-icecap"), (8443, "https-alt"),
    (8888, "sun-answerbook"), (9100, "jetdirect"), (9999, "abyss"),
    (10000, "snet-sensor-mgmt"), (32768, "filenet-tms"), (49152, "win-rpc-0"),
    (49153, "win-rpc-1"), (49154, "win-rpc-2"), (49155, "win-rpc-3"),
    (49156, "win-rpc-4"), (49157, "win-rpc-5"),
]
PORT_NAMES = dict(TOP_PORTS)
PORT_NAMES.update({123: "ntp", 161: "snmp"})  # the UDP service ports named for the udp mode

RE_PING_MS = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)  # the word in front is in the language of the system
RE_MAC_DASH = re.compile(r"^[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}$")
RE_MAC_COLON = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

# addresses this tool treats as yours to probe without extra confirmation
PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
UNIQUE_LOCAL_V6 = ipaddress.ip_network("fc00::/7")


class ScanError(Exception):
    """A problem that ends the run with a message and an exit status."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def clean(value):
    """Printable ASCII only, with the space kept: text from the network and from
    command output is not trusted."""
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in str(value))


def csv_safe(value):
    """A cell that a spreadsheet would run as a formula is turned into plain text
    by a leading quote. The input is cleaned first."""
    text = clean(value)
    if text[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def reason_text(exc):
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "no answer"
    text = getattr(exc, "strerror", None) or str(exc) or exc.__class__.__name__
    return clean(text)[:80]


def service_name(port):
    return PORT_NAMES.get(port, "unknown")


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False  # silent-ok: a parse failure is exactly the False this predicate reports


# --------------------------------------------------------------- target input

def owned_address(addr):
    """True when the address is a loopback, link-local or private address that a
    user operates, false for documentation and global addresses."""
    if addr.is_loopback or addr.is_link_local:
        return True
    if addr.version == 4:
        return any(addr in net for net in PRIVATE_V4)
    return addr in UNIQUE_LOCAL_V6


def expand_spec(spec):
    """One target word to a list of ipaddress objects. Raises ScanError."""
    spec = spec.strip()
    if not spec:
        raise ScanError("an empty target was given", code=1)
    if any(ord(c) < 32 or ord(c) > 126 for c in spec):
        raise ScanError("target %r has characters that are not allowed" % clean(spec), code=2)
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise ScanError("%r is not a valid network: %s" % (spec, exc), code=2)
        if net.num_addresses > HARD_ADDRESS_CEILING + 2:
            # checked before any address is listed: a /0 would otherwise be built in memory first
            raise ScanError("the network %s covers %d addresses, more than the limit of %d; narrow it"
                            % (net, net.num_addresses, HARD_ADDRESS_CEILING), code=2)
        hosts = list(net.hosts())
        return hosts if hosts else [net.network_address]
    if "-" in spec and not is_ip(spec):
        low, _sep, high = spec.partition("-")
        low = low.strip()
        high = high.strip()
        try:
            start = ipaddress.ip_address(low)
            if is_ip(high):
                end = ipaddress.ip_address(high)
            elif start.version == 4 and high.isdecimal() and int(high) <= 255:
                end = ipaddress.ip_address(int(start) - (int(start) & 0xFF) + int(high))
            elif start.version == 6 and re.match(r"[0-9A-Fa-f]{1,4}\Z", high):
                end = ipaddress.ip_address(int(start) - (int(start) & 0xFFFF) + int(high, 16))
            else:
                raise ValueError("range end %r is not a number or address" % high)
        except ValueError as exc:
            raise ScanError("%r is not a valid range: %s" % (spec, exc), code=2)
        if end.version != start.version or int(end) < int(start):
            raise ScanError("%r is not a valid range: the end is before the start" % spec, code=2)
        if int(end) - int(start) + 1 > HARD_ADDRESS_CEILING:
            raise ScanError("the range %r covers too many addresses" % spec, code=2)
        return [ipaddress.ip_address(v) for v in range(int(start), int(end) + 1)]
    try:
        return [ipaddress.ip_address(spec)]
    except ValueError:
        raise ScanError("%r is not an address, a network or a range" % clean(spec), code=2)


def resolve_targets(specs, authorized):
    """Turn the target words into an ordered, de-duplicated list of address
    strings. Enforces the count limit and the private-network check. Returns
    (addresses, notes)."""
    if not specs:
        raise ScanError("give at least one target", code=2)
    seen = {}
    needs_auth_for = []
    for spec in specs:
        for addr in expand_spec(spec):
            key = str(addr)
            if key not in seen:
                seen[key] = addr
                if not owned_address(addr):
                    needs_auth_for.append(key)
            if len(seen) > HARD_ADDRESS_CEILING:
                raise ScanError("the target covers more than %d addresses; narrow it" % HARD_ADDRESS_CEILING, code=2)
    addresses = list(seen)
    notes = []
    if not authorized:
        if len(addresses) > MAX_ADDRESSES:
            raise ScanError("this target has %d addresses; scanning more than %d needs --i-am-authorized "
                            "(scan only networks you own or are authorized to test)"
                            % (len(addresses), MAX_ADDRESSES), code=2)
        if needs_auth_for:
            raise ScanError("%d address(es) are outside the private ranges you operate, for example %s; "
                            "scanning them needs --i-am-authorized (scan only networks you own or are "
                            "authorized to test)" % (len(needs_auth_for), needs_auth_for[0]), code=2)
    else:
        if len(addresses) > MAX_ADDRESSES:
            notes.append("scanning %d addresses under --i-am-authorized" % len(addresses))
        if needs_auth_for:
            notes.append("scanning %d address(es) outside your private ranges under --i-am-authorized"
                         % len(needs_auth_for))
    return addresses, notes


def parse_ports(spec):
    """A port specification to a sorted list of unique port numbers. Raises
    ScanError on anything invalid or empty."""
    spec = spec.strip()
    if not spec:
        raise ScanError("no ports were given", code=2)
    if spec.lower() == "top":
        return [p for p, _n in TOP_PORTS]
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ScanError("the port list has an empty item", code=2)
        if "-" in part:
            low, _sep, high = part.partition("-")
            if not (low.strip().isdecimal() and high.strip().isdecimal()):
                raise ScanError("%r is not a port range" % part, code=2)
            a, b = int(low), int(high)
            if a > b:
                raise ScanError("%r is backwards" % part, code=2)
            for p in range(a, b + 1):
                if not 1 <= p <= 65535:
                    raise ScanError("port %d is outside 1 to 65535" % p, code=2)
                ports.add(p)
        else:
            if not part.isdecimal():
                raise ScanError("%r is not a port number" % part, code=2)
            p = int(part)
            if not 1 <= p <= 65535:
                raise ScanError("port %d is outside 1 to 65535" % p, code=2)
            ports.add(p)
    if not ports:
        raise ScanError("no ports were given", code=2)
    return sorted(ports)


# ------------------------------------------------------------------- rate gate

class RateLimiter(object):
    """Spaces probe starts so that no more than a set number begin each second.
    Safe to call from many threads."""

    def __init__(self, per_second):
        self.gap = 1.0 / per_second if per_second and per_second > 0 else 0.0
        self.lock = threading.Lock()
        self.next_at = 0.0

    def wait(self):
        if self.gap <= 0:
            return
        with self.lock:
            now = time.perf_counter()
            start = max(now, self.next_at)
            self.next_at = start + self.gap
            delay = start - now
        if delay > 0:
            time.sleep(delay)


def clamp_workers(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return DEFAULT_WORKERS
    return max(1, min(WORKER_CEILING, value))


# ------------------------------------------------------------- outside programs

def run_program(cmd, timeout=10):
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise ScanError("the program %s is not available on this machine" % cmd[0])
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanError("%s did not complete: %s" % (cmd[0], reason_text(exc)))
    return done.stdout.decode("utf-8", "replace")


def parse_neighbours(text, windows):
    """Lines of the neighbour table to {address: mac}. Unmatched lines are left
    out on purpose: the table also holds headers and incomplete entries.
    Group addresses such as the broadcast belong to no single host."""
    table = {}
    for line in text.splitlines():
        cols = line.split()
        if not cols or not is_ip(cols[0]):
            continue  # silent-ok: header and non-address lines are not neighbour entries
        address = cols[0]
        if windows:
            if len(cols) >= 2 and RE_MAC_DASH.match(cols[1]):
                table[address] = cols[1].replace("-", ":").lower()
        else:
            if "lladdr" in cols:
                mac = cols[cols.index("lladdr") + 1]
                if RE_MAC_COLON.match(mac):
                    table[address] = mac.lower()
    return {a: mac for a, mac in table.items() if not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00"}


def neighbour_table():
    """The local address-to-MAC table, or ({}, note) when it cannot be read."""
    windows = os.name == "nt"
    cmd = ["arp", "-a"] if windows else ["ip", "neigh"]
    try:
        text = run_program(cmd)
    except ScanError as exc:
        return {}, "neighbour table unavailable: %s" % exc
    return parse_neighbours(text, windows), ""


def default_gateway():
    """The next hop for the default route, or None when it cannot be read."""
    try:
        if os.name == "nt":
            text = run_program(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                                "Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 -ExpandProperty NextHop"])
            lines = [x.strip() for x in text.splitlines() if x.strip()]
            gw = lines[0] if lines else ""
        else:
            text = run_program(["ip", "route"])
            gw = ""
            for line in text.splitlines():
                cols = line.split()
                if len(cols) >= 3 and cols[0] == "default" and cols[1] == "via":
                    gw = cols[2]
                    break
    except ScanError:
        return None  # silent-ok: a gateway that cannot be read is left out of the map
    return gw if gw and is_ip(gw) else None


def local_address(target):
    """The source address this machine would use to reach the target. A UDP
    socket is connected for the route lookup only; no datagram is sent."""
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect((target, 9))
        return sock.getsockname()[0]
    except OSError:
        return None  # silent-ok: the source address is a convenience for the map, not required
    finally:
        sock.close()


def reverse_name(address):
    """The reverse DNS name of an address, cleaned, or "" when there is none.
    How long this takes is up to the resolver of the system."""
    try:
        return clean(socket.gethostbyaddr(address)[0])
    except (OSError, UnicodeError):
        return ""  # silent-ok: a missing reverse name is a normal result, reported as empty


# ----------------------------------------------------------------- host probes

def ping_once(address, timeout):
    """(round-trip ms, "ping") when the address answers an echo request, else
    (None, None). The address is validated and passed as an argument, never
    through a shell."""
    if not is_ip(address):
        raise ScanError("ping was asked for %r, which is not an address" % clean(address))
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), address]
    else:
        # the wait is in seconds on Linux and in milliseconds on macOS
        wait = int(timeout * 1000) if sys.platform == "darwin" else max(1, int(round(timeout)))
        cmd = ["ping", "-n", "-c", "1", "-W", str(wait), address]
    began = time.perf_counter()
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        return None, None
    except OSError:
        return None, None  # silent-ok: a missing ping program only means this detector found nothing
    took = 1000 * (time.perf_counter() - began)
    text = done.stdout.decode("ascii", "replace").lower()
    if done.returncode != 0:
        return None, None
    found = RE_PING_MS.search(text)
    if "ttl=" not in text and "hlim" not in text and not found:
        return None, None
    return (float(found.group(1).replace(",", ".")) if found else took), "ping"


def tcp_discover(address, ports, timeout, rate):
    """(round-trip ms, "tcp") when a common port answers with a handshake or a
    refusal, else (None, None). Both answers prove the host is present. Windows
    reports a refusal only after several attempts, so there it gives no time."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    for port in ports:
        rate.wait()
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        began = time.perf_counter()
        try:
            sock.connect((address, port))
            return 1000 * (time.perf_counter() - began), "tcp"
        except ConnectionRefusedError:
            return None if os.name == "nt" else 1000 * (time.perf_counter() - began), "tcp"
        except (socket.timeout, TimeoutError):
            continue  # silent-ok: no answer on this port only means try the next one
        except OSError:
            continue  # silent-ok: an unreachable error on one port only means try the next
        finally:
            sock.close()
    return None, None


def discover(addresses, timeout, workers, rate, neigh=None):
    """Probe every address. Returns (live hosts, note). Each live host is a dict
    address, mac, name, method, rtt_ms. The neighbour table is read after the
    probes: they fill it, also for a host that answers none of them."""

    def work(address):
        rate.wait()
        rtt, method = ping_once(address, timeout)
        if method is None:
            rtt, method = tcp_discover(address, DISCOVERY_PORTS, timeout, rate)
        return address, rtt, method

    live = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        probed = list(pool.map(work, addresses))
    note = ""
    if neigh is None:
        neigh, note = neighbour_table()
    for address, rtt, method in probed:
        mac = neigh.get(address, "")
        if method or mac:
            live.append({"address": address, "mac": mac, "method": method or "neighbour",
                         "rtt_ms": None if rtt is None else round(rtt, 3), "name": ""})

    def add_name(host):
        host["name"] = reverse_name(host["address"])
        return host

    if live:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            live = list(pool.map(add_name, live))
    live.sort(key=lambda h: ipaddress.ip_address(h["address"]))
    return live, note


# ----------------------------------------------------------------- port probes

def connect_tcp(address, port, timeout):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((address, port))
    except OSError:
        sock.close()
        raise
    return sock


def grab_banner(sock, port, http_ports):
    """Up to 256 bytes read within a 2 second window after connect. On 80 and
    8080 a HEAD request is sent first. Returns the decoded text, not yet cleaned."""
    window = 2.0
    deadline = time.perf_counter() + window
    if port in http_ports:
        peer = sock.getpeername()[0]
        request = "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % ("[%s]" % peer if ":" in peer else peer)
        sock.sendall(request.encode("ascii", "replace"))
    data = b""
    while len(data) < 256:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(256 - len(data))
        except (socket.timeout, TimeoutError):
            break  # silent-ok: the read window ended, whatever arrived is the banner
        except OSError:
            break  # silent-ok: the peer closed or reset, whatever arrived is the banner
        if not chunk:
            break
        data += chunk
    return data[:256].decode("ascii", "replace")


def scan_tcp_port(address, port, timeout, banner=False, http_ports=HTTP_PORTS, connector=connect_tcp):
    """One port. Returns a dict port, state (open, closed or filtered), service,
    banner, reason, rtt_ms."""
    result = {"port": port, "state": "", "service": service_name(port), "banner": "",
              "reason": "", "rtt_ms": None}
    began = time.perf_counter()
    try:
        sock = connector(address, port, timeout)
    except ConnectionRefusedError:
        result["state"] = "closed"
        result["reason"] = "refused"
        if os.name != "nt":     # Windows reports it only after several attempts
            result["rtt_ms"] = round(1000 * (time.perf_counter() - began), 3)
        return result
    except (socket.timeout, TimeoutError):
        result["state"] = "filtered"
        result["reason"] = "no answer"
        return result
    except OSError as exc:
        result["state"] = "filtered"
        result["reason"] = reason_text(exc)
        return result
    result["state"] = "open"
    result["rtt_ms"] = round(1000 * (time.perf_counter() - began), 3)
    if banner:
        try:
            result["banner"] = clean(grab_banner(sock, port, http_ports))
        except OSError:
            result["banner"] = ""  # silent-ok: the connection already proved the port open
    try:
        sock.close()
    except OSError:
        pass  # silent-ok: a socket that is already gone needs no close
    return result


def scan_ports(hosts, ports, timeout, workers, rate, banner):
    """Scan every port on every host. Returns {address: [port results]}. Every
    port is given a state."""
    tasks = [(h["address"], p) for h in hosts for p in ports]

    def work(task):
        address, port = task
        rate.wait()
        return address, scan_tcp_port(address, port, timeout, banner=banner)

    out = {h["address"]: [] for h in hosts}
    if tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for address, result in pool.map(work, tasks):
                out[address].append(result)
    for address in out:
        out[address].sort(key=lambda r: r["port"])
    return out


# ------------------------------------------------------------------ udp probes

def build_udp_request(port):
    """(request bytes, identity bytes or None) for one service port. The identity
    is the first two bytes an answer must repeat, used for DNS."""
    if port == 53:
        ident = os.urandom(2)
        header = ident + bytes([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        question = b"\x07example\x03com\x00" + bytes([0x00, 0x01, 0x00, 0x01])
        return header + question, ident
    if port == 123:
        return bytes([0x1b]) + b"\x00" * 47, None
    if port == 161:
        return bytes([0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
                      0xa0, 0x1c, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
                      0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
                      0x05, 0x00]), None
    return b"\x00", None


def udp_probe(address, port, timeout, request=None, ident=None):
    """("answered"|"no answer", reason). Silence or an error answer is never
    reported as closed, only as "no answer"."""
    if request is None:
        request, ident = build_udp_request(port)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(request, (address, port))
        deadline = time.perf_counter() + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return "no answer", ""
            sock.settimeout(remaining)
            data, _peer = sock.recvfrom(4096)
            if ident is None or (len(data) >= 2 and data[:2] == ident):
                return "answered", ""
    except (socket.timeout, TimeoutError):
        return "no answer", ""  # silent-ok: a timeout is the no-answer result this probe reports
    except (ConnectionRefusedError, OSError) as exc:
        return "no answer", reason_text(exc)
    finally:
        sock.close()


def scan_udp(hosts, timeout, workers, rate, services=UDP_SERVICES):
    tasks = [(h["address"], p) for h in hosts for p in services]

    def work(task):
        address, port = task
        rate.wait()
        state, reason = udp_probe(address, port, timeout)
        return address, {"port": port, "service": service_name(port), "state": state, "reason": reason}

    out = {h["address"]: [] for h in hosts}
    if tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for address, result in pool.map(work, tasks):
                out[address].append(result)
    for address in out:
        out[address].sort(key=lambda r: r["port"])
    return out


# ---------------------------------------------------------------------- output

def write_new(path, text):
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    except FileExistsError:
        raise ScanError("%s already exists; choose a new file name" % path, code=1)
    except OSError as exc:
        raise ScanError("cannot write %s: %s" % (path, reason_text(exc)), code=1)


def map_nodes(result):
    """Live hosts with their open ports, for the drawing."""
    nodes = []
    for host in result["hosts"]:
        opens = [r["port"] for r in result["ports"].get(host["address"], []) if r["state"] == "open"]
        nodes.append({"address": host["address"], "name": host["name"], "open": sorted(opens)})
    return nodes


def render_dot(result):
    def q(text):
        # a line break is meant as one; everything else is taken as it is
        return '"%s"' % "\\n".join(clean(part).replace("\\", "\\\\").replace('"', '\\"') for part in text.split("\n"))

    machine = result["this_machine"] or "this machine"
    gateway = result["gateway"]
    out = ["digraph netscan {", "  rankdir=LR;", "  node [shape=box];"]
    out.append("  %s [label=%s, style=filled, fillcolor=\"#e3f2fd\"];" % (q("_self"), q("this machine\n" + machine)))
    if gateway:
        out.append("  %s [label=%s, style=filled, fillcolor=\"#fff3e0\"];" % (q("_gw"), q("gateway\n" + gateway)))
    for node in map_nodes(result):
        label = node["address"]
        if node["name"]:
            label += "\n" + node["name"]
        if node["open"]:
            label += "\nopen: " + ",".join(str(p) for p in node["open"][:12])
        out.append("  %s [label=%s];" % (q(node["address"]), q(label)))
    parent = "_gw" if gateway else "_self"
    if gateway:
        out.append("  %s -> %s;" % (q("_self"), q("_gw")))
    for node in map_nodes(result):
        out.append("  %s -> %s;" % (q(parent), q(node["address"])))
    out.append("}")
    return "\n".join(out)


def render_svg(result):
    nodes = map_nodes(result)
    machine = result["this_machine"] or "this machine"
    gateway = result["gateway"]
    width = 1000
    top = 150
    per_row = 3
    rows = (len(nodes) + per_row - 1) // per_row if nodes else 1
    height = top + 60 + rows * 90 + 40
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
           'font-family="Segoe UI, Arial, sans-serif">' % (width, height),
           '<rect width="100%" height="100%" fill="#ffffff"/>']
    self_x, self_y = 80, 50
    gw_x, gw_y = 80, top
    out.append('<rect x="%d" y="%d" width="200" height="54" rx="6" fill="#e3f2fd" stroke="#1565c0"/>'
               % (self_x, self_y))
    out.append('<text x="%d" y="%d" font-size="13" fill="#1f2933">this machine</text>' % (self_x + 10, self_y + 22))
    out.append('<text x="%d" y="%d" font-size="12" fill="#52606d">%s</text>'
               % (self_x + 10, self_y + 42, html.escape(clean(machine))))
    parent_x, parent_y = self_x + 100, self_y + 54
    if gateway:
        out.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#9aa5b1" stroke-width="2"/>'
                   % (self_x + 100, self_y + 54, gw_x + 100, gw_y))
        out.append('<rect x="%d" y="%d" width="200" height="54" rx="6" fill="#fff3e0" stroke="#ef6c00"/>'
                   % (gw_x, gw_y))
        out.append('<text x="%d" y="%d" font-size="13" fill="#1f2933">gateway</text>' % (gw_x + 10, gw_y + 22))
        out.append('<text x="%d" y="%d" font-size="12" fill="#52606d">%s</text>'
                   % (gw_x + 10, gw_y + 42, html.escape(clean(gateway))))
        parent_x, parent_y = gw_x + 100, gw_y + 54
    base_y = top + 90
    for i, node in enumerate(nodes):
        col = i % per_row
        row = i // per_row
        x = 120 + col * 290
        y = base_y + row * 90
        out.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#9aa5b1" stroke-width="1.5"/>'
                   % (parent_x, parent_y, x + 100, y))
        out.append('<rect x="%d" y="%d" width="200" height="66" rx="6" fill="#f5f7fa" stroke="#7b8794"/>'
                   % (x, y))
        out.append('<text x="%d" y="%d" font-size="13" fill="#1f2933">%s</text>'
                   % (x + 10, y + 20, html.escape(clean(node["address"]))))
        if node["name"]:
            out.append('<text x="%d" y="%d" font-size="11" fill="#52606d">%s</text>'
                       % (x + 10, y + 38, html.escape(node["name"][:30])))
        if node["open"]:
            ports = ",".join(str(p) for p in node["open"][:8])
            out.append('<text x="%d" y="%d" font-size="11" fill="#1565c0">open: %s</text>'
                       % (x + 10, y + 56, html.escape(ports)))
    out.append("</svg>")
    return "\n".join(out)


def write_csv(path, result):
    try:
        handle = open(path, "x", encoding="utf-8", newline="")
    except FileExistsError:
        raise ScanError("%s already exists; choose a new file name" % path, code=1)
    except OSError as exc:
        raise ScanError("cannot create %s: %s" % (path, reason_text(exc)), code=1)
    with handle:
        writer = csv.writer(handle)
        writer.writerow(["type", "address", "mac", "name", "method", "rtt_ms",
                         "port", "proto", "state", "service", "banner"])
        for host in result["hosts"]:
            writer.writerow([csv_safe(x) for x in
                             ["host", host["address"], host["mac"], host["name"], host["method"],
                              "" if host["rtt_ms"] is None else host["rtt_ms"], "", "", "", "", ""]])
        for host in result["hosts"]:
            for r in result["ports"].get(host["address"], []):
                writer.writerow([csv_safe(x) for x in
                                 ["port", host["address"], "", "", "", "" if r["rtt_ms"] is None else r["rtt_ms"],
                                  r["port"], "tcp", r["state"], r["service"], r["banner"]]])
            for r in result["udp"].get(host["address"], []):
                writer.writerow([csv_safe(x) for x in
                                 ["udp", host["address"], "", "", "", "",
                                  r["port"], "udp", r["state"], r["service"], ""]])


def render_text(result):
    lines = []
    for note in result["notes"]:
        lines.append("note: " + note)
    lines.append("Discovery of %s (%d addresses): %d live"
                 % (result["target"], result["address_count"], len(result["hosts"])))
    for host in result["hosts"]:
        rtt = "-" if host["rtt_ms"] is None else "%.1f ms" % host["rtt_ms"]
        bits = [host["address"]]
        if host["mac"]:
            bits.append("mac %s" % host["mac"])
        if host["name"]:
            bits.append("name %s" % host["name"])
        bits.append("via %s" % host["method"])
        bits.append(rtt)
        lines.append("    " + "  ".join(bits))
    for host in result["hosts"]:
        results = result["ports"].get(host["address"])
        if results is None:
            continue  # silent-ok: this host was not port-scanned, so it has no port section
        states = {"open": 0, "closed": 0, "filtered": 0}
        opens = []
        for r in results:
            states[r["state"]] = states.get(r["state"], 0) + 1
            if r["state"] == "open":
                opens.append(r)
        lines.append("Ports on %s: %d open, %d closed, %d filtered (%d scanned)"
                     % (host["address"], states["open"], states["closed"], states["filtered"], len(results)))
        for r in opens[:MAX_OPEN_SHOWN]:
            text = "    %d/tcp open %s" % (r["port"], r["service"])
            if r["banner"]:
                text += "  [%s]" % r["banner"][:80]
            lines.append(text)
        if len(opens) > MAX_OPEN_SHOWN:
            lines.append("    (and %d more open ports not listed)" % (len(opens) - MAX_OPEN_SHOWN))
    for host in result["hosts"]:
        udp = result["udp"].get(host["address"])
        if not udp:
            continue  # silent-ok: this host has no udp results to show
        lines.append("UDP on %s:" % host["address"])
        for r in udp:
            lines.append("    %d/udp %s %s" % (r["port"], r["service"], r["state"]))
    for path in result["files"]:
        lines.append("written: " + path)
    return "\n".join(lines)


# -------------------------------------------------------------------- the run

def run(args):
    addresses, notes = resolve_targets(args.target, args.i_am_authorized)
    rate = RateLimiter(args.rate)
    workers = clamp_workers(args.workers)
    timeout = args.timeout

    hosts, neigh_note = discover(addresses, timeout, workers, rate)
    if neigh_note:
        notes.append(neigh_note)

    scan_set = hosts
    if args.ports and not hosts and len(addresses) == 1:
        # a single named target is scanned even when discovery saw no answer
        scan_set = [{"address": addresses[0], "mac": "", "name": "", "method": "named", "rtt_ms": None}]
        hosts = scan_set

    ports_result = {}
    if args.ports:
        port_list = parse_ports(args.ports)
        ports_result = scan_ports(scan_set, port_list, timeout, workers, rate, args.banner)

    udp_result = {}
    if args.udp:
        udp_result = scan_udp(scan_set, timeout, workers, rate)

    result = {
        "target": " ".join(args.target),
        "address_count": len(addresses),
        "notes": notes,
        "hosts": hosts,
        "ports": ports_result,
        "udp": udp_result,
        "gateway": None,
        "this_machine": None,
        "files": [],
    }

    if args.svg or args.dot:
        result["gateway"] = default_gateway()
        result["this_machine"] = local_address(addresses[0]) if addresses else None

    if args.svg:
        write_new(args.svg, render_svg(result))
        result["files"].append(args.svg)
    if args.dot:
        write_new(args.dot, render_dot(result))
        result["files"].append(args.dot)
    if args.csv:
        write_csv(args.csv, result)
        result["files"].append(args.csv)

    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(render_text(result))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="netscan.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", nargs="*", help="address, CIDR block or range (see the forms above)")
    p.add_argument("--ports", metavar="SPEC", help="TCP ports to scan: a list and ranges, or 'top'")
    p.add_argument("--banner", action="store_true", help="read a short banner after connect")
    p.add_argument("--udp", action="store_true", help="probe DNS, NTP and SNMP over UDP")
    p.add_argument("--svg", metavar="FILE", help="draw the network as an SVG picture")
    p.add_argument("--dot", metavar="FILE", help="write the network in Graphviz DOT form")
    p.add_argument("--json", action="store_true", help="print one JSON object")
    p.add_argument("--csv", metavar="FILE", help="write a CSV table to a new file")
    p.add_argument("--rate", type=float, default=DEFAULT_RATE, help="most probes per second (default %g)" % DEFAULT_RATE)
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                   help="seconds to wait for one answer (default %g)" % DEFAULT_TIMEOUT)
    p.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                   help="concurrent probes, 1 to %d (default %d)" % (WORKER_CEILING, DEFAULT_WORKERS))
    p.add_argument("--i-am-authorized", dest="i_am_authorized", action="store_true",
                   help="confirm you own or may test a large or non-private target")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.target:
        parser.error("give at least one target (an address, a CIDR block or a range)")
    if not 0 < args.timeout <= 300:
        parser.error("--timeout must be positive and at most 300 seconds")
    if args.rate < 0:
        parser.error("--rate cannot be negative")
    try:
        return run(args)
    except ScanError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return exc.code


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

    # text cleaning: a control byte is replaced, printable text is kept
    check("clean replaces control bytes", clean("ab\x00\x1b\x7fc") == "ab...c", clean("ab\x00\x1b\x7fc"))
    check("clean keeps printable", clean("ok 1-2.3") == "ok 1-2.3")
    check("csv_safe guards a formula", csv_safe("=1+1") == "'=1+1" and csv_safe("+x") == "'+x"
          and csv_safe("-x") == "'-x" and csv_safe("@x") == "'@x")
    check("csv_safe leaves plain text", csv_safe("80/tcp") == "80/tcp")

    # target forms and the authorization checks, both classes
    addrs, _ = resolve_targets(["127.0.0.1"], False)
    check("single address", addrs == ["127.0.0.1"], repr(addrs))
    addrs, _ = resolve_targets(["127.0.0.1-127.0.0.3"], False)
    check("full range", addrs == ["127.0.0.1", "127.0.0.2", "127.0.0.3"], repr(addrs))
    addrs, _ = resolve_targets(["127.0.0.1-5"], False)
    check("short range", addrs == ["127.0.0.%d" % i for i in range(1, 6)], repr(addrs))
    addrs, _ = resolve_targets(["127.0.0.0/30"], False)
    check("cidr gives usable hosts", addrs == ["127.0.0.1", "127.0.0.2"], repr(addrs))
    addrs, _ = resolve_targets(["127.0.0.0/24"], False)
    check("a private block within the limit is allowed", len(addrs) == 254, repr(len(addrs)))
    try:
        resolve_targets(["127.0.0.0/21"], False)
        check("too many addresses is refused", False)
    except ScanError as exc:
        check("too many addresses is refused", exc.code == 2 and "needs --i-am-authorized" in str(exc), str(exc))
    addrs, notes = resolve_targets(["127.0.0.0/21"], True)
    check("too many addresses is allowed with the flag", len(addrs) == 2046 and notes, repr(len(addrs)))
    try:
        resolve_targets(["192.0.2.0/24"], False)
        check("a non-private range is refused", False)
    except ScanError as exc:
        check("a non-private range is refused", exc.code == 2 and "needs --i-am-authorized" in str(exc), str(exc))
    addrs, notes = resolve_targets(["192.0.2.0/24"], True)
    check("a non-private range is allowed with the flag", len(addrs) == 254 and notes, repr(len(addrs)))
    addrs, _ = resolve_targets(["fe80::9-c"], False)
    check("short range of IPv6 is hexadecimal", addrs == ["fe80::9", "fe80::a", "fe80::b", "fe80::c"], repr(addrs))
    for bad in ("10.0.0.1-300", "", "   ", "999.1.1.1", "192.0.2.0/33", "1-2-3", "example.com"):
        try:
            resolve_targets([bad], True)
            check("bad target rejected %r" % bad, False)
        except ScanError:
            check("bad target rejected %r" % bad, True)

    # port specifications, both classes
    check("ports list", parse_ports("22,80,443") == [22, 80, 443])
    check("ports range", parse_ports("20-22,80") == [20, 21, 22, 80])
    check("ports top", len(parse_ports("top")) == len(TOP_PORTS) and 80 in parse_ports("top"))
    for bad in ("", "0", "70000", "abc", "22-20", "22,,80", "5-", chr(0xB2)):
        try:
            parse_ports(bad)
            check("bad ports rejected %r" % bad, False)
        except ScanError:
            check("bad ports rejected %r" % bad, True)

    # worker clamp
    check("workers clamp low", clamp_workers(0) == 1 and clamp_workers(-5) == 1)
    check("workers clamp high", clamp_workers(100000) == WORKER_CEILING)
    check("workers in range", clamp_workers(10) == 10)

    # rate limiter: five starts at 50 per second take at least four gaps
    rl = RateLimiter(50.0)
    began = time.perf_counter()
    for _ in range(5):
        rl.wait()
    elapsed = time.perf_counter() - began
    check("rate limiter spaces probes", elapsed >= 4 * (1.0 / 50.0) * 0.8, repr(elapsed))
    check("rate limiter off does not wait", RateLimiter(0).gap == 0.0)

    # neighbour table parsing, both formats, both classes
    win = "Interface: 127.0.0.1 --- 0x2\n  192.0.2.1   aa-bb-cc-dd-ee-ff   dynamic\n  junk line here\n"
    check("windows neighbour parse", parse_neighbours(win, True) == {"192.0.2.1": "aa:bb:cc:dd:ee:ff"},
          repr(parse_neighbours(win, True)))
    lin = "192.0.2.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n198.51.100.2 dev eth0  FAILED\n"
    check("linux neighbour parse", parse_neighbours(lin, False) == {"192.0.2.1": "aa:bb:cc:dd:ee:ff"},
          repr(parse_neighbours(lin, False)))

    group = "  192.0.2.255   ff-ff-ff-ff-ff-ff   static\n  224.0.0.22   01-00-5e-00-00-16   static\n"
    check("group addresses are no hosts", parse_neighbours(win + group, True) == {"192.0.2.1": "aa:bb:cc:dd:ee:ff"})
    order, keep = [], (ping_once, tcp_discover, neighbour_table)
    try:
        globals().update(ping_once=lambda a, t: (order.append(a), (1.5, "ping") if a.endswith(".1") else (None, None))[1],
                         tcp_discover=lambda *a: (None, None),
                         neighbour_table=lambda: (order.append("table"), ({"127.0.9.1": "aa:aa:aa:aa:aa:aa", "127.0.9.2": "aa:aa:aa:aa:aa:ab"}, ""))[1])
        found, _n = discover(["127.0.9.1", "127.0.9.2", "127.0.9.3"], 1.0, 1, RateLimiter(0))
    finally:
        globals().update(ping_once=keep[0], tcp_discover=keep[1], neighbour_table=keep[2])
    check("the neighbour table is read after the probes", order[-1] == "table" and [(h["address"], h["method"], h["mac"][-2:]) for h in found]
          == [("127.0.9.1", "ping", "aa"), ("127.0.9.2", "neighbour", "ab")], repr((order, found)))
    check("the time of a ping in another language", RE_PING_MS.search("Antwort von 192.0.2.1: Bytes=32 Zeit=7ms TTL=57").group(1) == "7")

    # udp request builders
    req53, ident = build_udp_request(53)
    check("dns request", req53[:2] == ident and b"\x07example\x03com\x00" in req53 and req53[-4:] == b"\x00\x01\x00\x01")
    check("ntp request", build_udp_request(123) == (bytes([0x1b]) + b"\x00" * 47, None))
    req161, _ = build_udp_request(161)
    check("snmp request", req161[0] == 0x30 and b"public" in req161 and req161[-2:] == b"\x05\x00")

    # the port-state detector against real local sockets and an injected timeout
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    open_port = listener.getsockname()[1]
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()

    # a greeting server (sends a banner on connect) and an http server (answers HEAD)
    greet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    greet.bind(("127.0.0.1", 0))
    greet.listen(16)
    greet_port = greet.getsockname()[1]
    http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    http.bind(("127.0.0.1", 0))
    http.listen(16)
    http_port = http.getsockname()[1]
    # a silent udp port and an echo udp responder
    silent_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent_udp.bind(("127.0.0.1", 0))
    silent_udp_port = silent_udp.getsockname()[1]
    echo_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_udp.bind(("127.0.0.1", 0))
    echo_udp.settimeout(0.3)
    echo_udp_port = echo_udp.getsockname()[1]
    stop = threading.Event()

    def accept_plain():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                listener.accept()[0].close()
            except OSError:
                continue  # silent-ok: accept timeout, the loop checks the stop flag

    def accept_greet():
        greet.settimeout(0.2)
        while not stop.is_set():
            try:
                conn = greet.accept()[0]
            except OSError:
                continue  # silent-ok: accept timeout, the loop checks the stop flag
            try:
                conn.sendall(b"=SSH-2.0-Test banner\r\n")
            except OSError:
                pass  # silent-ok: the probe may close before the banner is sent
            finally:
                conn.close()

    def accept_http():
        http.settimeout(0.2)
        while not stop.is_set():
            try:
                conn = http.accept()[0]
            except OSError:
                continue  # silent-ok: accept timeout, the loop checks the stop flag
            try:
                conn.settimeout(1.0)
                conn.recv(256)
                conn.sendall(b"HTTP/1.0 200 OK\r\nServer: testd\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass  # silent-ok: a probe that closes early leaves nothing to answer
            finally:
                conn.close()

    def answer_udp():
        while not stop.is_set():
            try:
                data, peer = echo_udp.recvfrom(4096)
            except OSError:
                continue  # silent-ok: receive timeout, the loop checks the stop flag
            try:
                echo_udp.sendto(data, peer)
            except OSError:
                pass  # silent-ok: the probe may have stopped listening already

    workers_t = [threading.Thread(target=accept_plain, daemon=True),
                 threading.Thread(target=accept_greet, daemon=True),
                 threading.Thread(target=accept_http, daemon=True),
                 threading.Thread(target=answer_udp, daemon=True)]
    for w in workers_t:
        w.start()

    def timeout_connector(address, port, timeout):
        raise socket.timeout("injected")

    def refused_connector(address, port, timeout):
        raise ConnectionRefusedError("injected")

    try:
        r = scan_tcp_port("127.0.0.1", open_port, 2.0)
        check("tcp scan open", r["state"] == "open" and r["rtt_ms"] is not None, repr(r))
        # a refusal maps to closed: once with a supplied refusal, once with a real closed
        # port and a wait long enough for every system to report the refusal
        r = scan_tcp_port("127.0.0.1", closed_port, 2.0, connector=refused_connector)
        check("tcp scan closed on a refusal", r["state"] == "closed" and r["reason"] == "refused", repr(r))
        r = scan_tcp_port("127.0.0.1", closed_port, 6.0)
        check("tcp scan of a real closed port", r["state"] == "closed" and r["reason"] == "refused", repr(r))
        check("the default wait is long enough to tell closed from filtered on this system",
              scan_tcp_port("127.0.0.1", closed_port, DEFAULT_TIMEOUT)["state"] == "closed")
        r = scan_tcp_port("127.0.0.1", 9, 2.0, connector=timeout_connector)
        check("tcp scan filtered on no answer", r["state"] == "filtered" and r["reason"] == "no answer", repr(r))

        r = scan_tcp_port("127.0.0.1", greet_port, 2.0, banner=True)
        check("banner from a greeting is captured and cleaned", r["state"] == "open"
              and "SSH-2.0-Test banner" in r["banner"] and "\r" not in r["banner"], repr(r))
        r = scan_tcp_port("127.0.0.1", http_port, 2.0, banner=True, http_ports=frozenset({http_port}))
        check("http head banner is captured", r["state"] == "open" and "HTTP/1.0 200" in r["banner"]
              and "Server: testd" in r["banner"], repr(r))
        r = scan_tcp_port("127.0.0.1", greet_port, 2.0, banner=False)
        check("no banner is read when not asked", r["state"] == "open" and r["banner"] == "", repr(r))

        state, _ = udp_probe("127.0.0.1", echo_udp_port, 1.0, request=b"\x00\x01probe", ident=None)
        check("udp answered when a reply comes back", state == "answered", state)
        req, ident = build_udp_request(53)
        state, _ = udp_probe("127.0.0.1", echo_udp_port, 1.0, request=req, ident=ident)
        check("udp dns answered with a matching identity", state == "answered", state)
        state, reason = udp_probe("127.0.0.1", silent_udp_port, 0.3)
        check("udp no answer on silence, never closed", state == "no answer", (state, reason))

        rtt, method = ping_once("127.0.0.1", 2.0)
        check("ping finds this machine", method == "ping" and rtt is not None, repr((rtt, method)))
        rtt, method = tcp_discover("127.0.0.1", (open_port,), 2.0, RateLimiter(0))
        check("tcp discovery finds an open port", method == "tcp" and rtt is not None, repr((rtt, method)))

        with tempfile.TemporaryDirectory() as tmp:
            def p(name):
                return os.path.join(tmp, name)

            ports_spec = "%d,%d" % (open_port, closed_port)

            # discovery only, text and json
            code, out, err = run_cli("127.0.0.1", "--rate", "1000", "--timeout", "1")
            check("discovery run", code == 0 and "127.0.0.1" in out and "1 live" in out, out + err)
            code, out, err = run_cli("127.0.0.1", "--json", "--rate", "1000")
            data = json.loads(out) if code == 0 else {}
            check("discovery json", code == 0 and data.get("hosts") and data["hosts"][0]["address"] == "127.0.0.1",
                  out + err)

            # port scan end to end: the open port reads open, the port with no listener
            # reads closed or filtered (this machine times it out), and both are reported
            code, out, err = run_cli("127.0.0.1", "--ports", ports_spec, "--json", "--rate", "1000")
            data = json.loads(out) if code == 0 else {}
            by_port = {r["port"]: r["state"] for r in data.get("ports", {}).get("127.0.0.1", [])}
            check("port scan reports the open port and the dead port", code == 0
                  and by_port.get(open_port) == "open"
                  and by_port.get(closed_port) in ("closed", "filtered")
                  and len(by_port) == 2, repr(by_port) + err)

            code, out, err = run_cli("127.0.0.1", "--ports", "top", "--rate", "100000")
            check("top port scan reports a bounded table", code == 0
                  and "scanned)" in out and ("Ports on 127.0.0.1" in out), out[:200] + err)

            # banner through the cli with csv injection guard
            code, out, err = run_cli("127.0.0.1", "--ports", str(greet_port), "--banner",
                                      "--csv", p("scan.csv"), "--rate", "1000")
            rows = list(csv.reader(open(p("scan.csv"), encoding="utf-8", newline="")))
            banner_cells = [c for row in rows for c in row if "SSH-2.0-Test" in c]
            check("csv written with header", code == 0 and rows[0][0] == "type"
                  and any(row[0] == "port" for row in rows[1:]), repr(rows[:2]) + err)
            check("csv neutralises a banner that starts with a formula char",
                  bool(banner_cells) and all(c.startswith("'=") for c in banner_cells), repr(banner_cells))
            code, out, err = run_cli("127.0.0.1", "--ports", str(greet_port), "--csv", p("scan.csv"), "--rate", "1000")
            check("an existing csv is not replaced", code == 1 and "already exists" in err, err)

            # udp through the cli: talks only to loopback service ports
            code, out, err = run_cli("127.0.0.1", "--udp", "--timeout", "0.3", "--rate", "1000")
            check("udp run lists the three services", code == 0 and "53/udp domain" in out
                  and "123/udp ntp" in out and "161/udp snmp" in out
                  and ("no answer" in out or "answered" in out), out + err)

            # map drawing: svg and dot
            code, out, err = run_cli("127.0.0.1", "--ports", str(open_port), "--svg", p("net.svg"),
                                     "--dot", p("net.dot"), "--rate", "1000")
            svg = open(p("net.svg"), encoding="utf-8").read() if code == 0 else ""
            dot = open(p("net.dot"), encoding="utf-8").read() if code == 0 else ""
            check("svg drawn", code == 0 and svg.startswith("<svg ") and "this machine" in svg
                  and "127.0.0.1" in svg and svg.rstrip().endswith("</svg>"), err)
            check("dot drawn", dot.startswith("digraph netscan {") and "127.0.0.1" in dot
                  and dot.rstrip().endswith("}"), dot[:120])
            code, out, err = run_cli("127.0.0.1", "--svg", p("net.svg"), "--rate", "1000")
            check("an existing svg is not replaced", code == 1 and "already exists" in err, err)

            # an untrusted name is escaped in the picture
            hostile = {"target": "x", "address_count": 1, "notes": [], "this_machine": "127.0.0.1",
                       "gateway": None, "files": [],
                       "hosts": [{"address": "192.0.2.5", "mac": "", "method": "ping", "rtt_ms": 1.0,
                                  "name": clean("<script>a</script>")}],
                       "ports": {"192.0.2.5": [{"port": 80, "state": "open", "service": "http",
                                                "banner": "", "reason": "", "rtt_ms": 1.0}]},
                       "udp": {}}
            svg = render_svg(hostile)
            check("names are escaped in the svg", "<script" not in svg and "&lt;script&gt;" in svg, svg[-400:])
            hostile["hosts"][0]["name"] = 'a"b\\c'
            check("dot quotes a label and keeps its line breaks", '"192.0.2.5\\na\\"b\\\\c\\nopen: 80"' in render_dot(hostile), render_dot(hostile))

            # usage and input errors
            code, out, err = run_cli()
            check("no target is a usage error", code == 2, repr(code))
            code, out, err = run_cli("127.0.0.1", "--ports", "0")
            check("a bad port spec is a usage error", code == 2, repr(code) + err)
            code, out, err = run_cli("192.0.2.0/24")
            check("a non-private target without the flag is refused", code == 2 and "i-am-authorized" in err, err)
            code, out, err = run_cli("", "--rate", "1000")
            check("an empty target word is an input error", code in (1, 2), repr(code) + err)
            code, out, err = run_cli("127.0.0.1", "--timeout", "0")
            check("a zero timeout is a usage error", code == 2, repr(code))
    finally:
        stop.set()
        for w in workers_t:
            w.join(timeout=3)
        listener.close()
        greet.close()
        http.close()
        silent_udp.close()
        echo_udp.close()

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; every probe ran against services on this machine only; real remote "
          "hosts, a real default gateway, and IPv6 ping are not covered here)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
