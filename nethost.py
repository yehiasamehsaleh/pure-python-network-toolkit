#!/usr/bin/env python3
"""What this machine's network stack looks like, read-only. Standard library only.

One view on Windows and Linux of what the ip and ss commands show on Linux:

  --addr            addresses per interface
  --route           the routing table
  --route-get DEST  which route, gateway and source address a packet to DEST would use
  --neigh           the neighbour (ARP and IPv6 neighbour discovery) table with entry state
  --sockets         listening TCP and bound UDP sockets, with the owning program
  --links           interfaces: state, MTU, traffic, error and drop counters
  --counters        host-wide protocol counters (TCP, UDP, IP, ICMP; on Linux
                    also listen-queue overflows and drops)
  --tcp-info        per-connection TCP details for established connections
  --queues          traffic-control queue statistics per interface (Linux only)
  --rules           routing policy rules (Linux only)
  --snapshot FILE   save addresses, routes, neighbours, sockets, links and the
                    counters to a new JSON file
  --diff OLD NEW    compare two snapshots: what appeared, what went away, how
                    the interface counters moved, and how the protocol counters
                    moved (retransmissions, resets, errors and overflows are
                    pointed out)
  --watch SECONDS   take a snapshot every SECONDS and print what changed since
                    the previous one, each line stamped with a clock time, until
                    Ctrl+C or, with --count N, after N rounds

With no option, everything except tcp-info, queues and rules is shown.
--json prints the data as JSON.

How the data is obtained: on Linux by running "ip -j", "ss", "tc" and by reading
/proc/net/snmp, /proc/net/snmp6 and /proc/net/netstat; on Windows by running the PowerShell
cmdlets Get-NetIPAddress, Get-NetRoute, Find-NetRoute, Get-NetNeighbor,
Get-NetTCPConnection and Get-NetAdapter, by asking .NET for the traffic of each
interface, and by running "netstat" for the bound sockets and the protocol counters.
The metric of a Windows route includes that of its interface, as the system adds both.
Nothing is changed. Programs owned by other users are named only when this runs
with administrator rights.

Examples:
  python nethost.py --route-get 192.0.2.1
  python nethost.py --sockets
  python nethost.py --counters
  python nethost.py --tcp-info
  python nethost.py --watch 5 --count 3
  python nethost.py --snapshot before.json     (change something, then)
  python nethost.py --snapshot after.json
  python nethost.py --diff before.json after.json
"""
import argparse
import contextlib
import errno
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time

SECTIONS = ("addr", "route", "neigh", "sockets", "links")


class HostError(Exception):
    pass


def clean(value):
    """Control characters become dots; letters of every language stay, since
    Windows names interfaces in the language of the system."""
    return "".join(c if c.isprintable() else "." for c in str(value))


def run_program(cmd, timeout=60):
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise HostError("the program %s is not available on this machine" % cmd[0])
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HostError("%s did not complete: %s" % (cmd[0], exc))
    if done.returncode != 0:
        raise HostError("%s failed: %s" % (cmd[0], clean(done.stderr.decode("utf-8", "replace").strip()[:200]) or
                                           "exit status %d" % done.returncode))
    return done.stdout.decode("utf-8", "replace")


def as_list(text, what):
    """Parse JSON that may be empty, one object, or a list of objects."""
    text = text.strip().lstrip("\ufeff")
    if not text:
        return []
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise HostError("the %s listing was not valid JSON" % what)
    return data if isinstance(data, list) else [data]


# ------------------------------------------------------------------ Windows

PS = {
    "addr": "Get-NetIPAddress | ForEach-Object { [pscustomobject]@{ifname=$_.InterfaceAlias; family=\"$($_.AddressFamily)\"; "
            "address=$_.IPAddress; prefixlen=[int]$_.PrefixLength} }",
    "route": "Get-NetRoute | ForEach-Object { [pscustomobject]@{dst=$_.DestinationPrefix; gateway=$_.NextHop; "
             "ifname=$_.InterfaceAlias; metric=[int]$_.RouteMetric + [int]$_.InterfaceMetric} }",
    "neigh": "Get-NetNeighbor | ForEach-Object { [pscustomobject]@{address=$_.IPAddress; lladdr=$_.LinkLayerAddress; "
             "state=\"$($_.State)\"; ifname=$_.InterfaceAlias} }",
    "sockets": "$n=@{}; Get-Process | ForEach-Object { $n[[int]$_.Id]=$_.ProcessName }; "
               # netstat, because the cmdlets leave out some sockets: Get-NetUDPEndpoint names only one of several
               # programs on a port. A listening TCP socket is known by its far end, the word for it is translated.
               "netstat -ano | ForEach-Object { if ($_ -match "
               "'^\\s*(TCP|UDP)\\s+(\\S+):(\\d+)\\s+(?:(?:0\\.0\\.0\\.0|\\[::\\]):0\\s+\\S+|\\*:\\*)\\s+(\\d+)\\s*$') { "
               "[pscustomobject]@{proto=$Matches[1].ToLower(); local=$Matches[2].Trim([char[]]'[]'); "
               "port=[int]$Matches[3]; pid=[int]$Matches[4]; program=$n[[int]$Matches[4]]} } }",
    # the statistics of the system itself: some network drivers give none to Get-NetAdapterStatistics
    "links": "$s=@{}; [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { "
             "$s[$_.Name]=$_.GetIPStatistics() }; Get-NetAdapter | ForEach-Object { "
             "$x=$s[$_.Name]; [pscustomobject]@{ifname=$_.Name; state=\"$($_.Status)\"; mtu=[int]$_.MtuSize; "
             "speed=\"$($_.LinkSpeed)\"; rx_bytes=[long]$x.BytesReceived; tx_bytes=[long]$x.BytesSent; "
             "rx_packets=[long]$x.UnicastPacketsReceived + [long]$x.NonUnicastPacketsReceived; "
             "tx_packets=[long]$x.UnicastPacketsSent + [long]$x.NonUnicastPacketsSent; "
             "rx_errors=[long]$x.IncomingPacketsWithErrors; tx_errors=[long]$x.OutgoingPacketsWithErrors; "
             "rx_dropped=[long]$x.IncomingPacketsDiscarded; tx_dropped=[long]$x.OutgoingPacketsDiscarded} }",
}


def powershell(script, what):
    exe = "powershell" if os.name == "nt" else "pwsh"
    text = run_program([exe, "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; @(%s) | ConvertTo-Json -Compress -Depth 3" % script])
    return as_list(text, what)


def windows_section(name):
    return [normalise(name, row) for row in powershell(PS[name], name)]


def windows_route_get(dest):
    script = ("$r=Find-NetRoute -RemoteIPAddress '%s'; [pscustomobject]@{dst='%s'; "
              "source=\"$(($r | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress)\"; "
              "gateway=\"$(($r | Where-Object { $_.NextHop } | Select-Object -First 1).NextHop)\"; "
              "ifname=\"$(($r | Select-Object -First 1).InterfaceAlias)\"}" % (dest, dest))
    return normalise("route_get", powershell(script, "route lookup")[0])


# -------------------------------------------------------------------- Linux

def linux_addr(rows):
    out = []
    for link in rows:
        for info in link.get("addr_info", []):
            out.append(normalise("addr", {"ifname": link.get("ifname"), "address": info.get("local"),
                                          "family": {"inet": "IPv4", "inet6": "IPv6"}.get(info.get("family"), info.get("family")),
                                          "prefixlen": info.get("prefixlen")}))
    return out


def linux_route(rows):
    """One record per next hop. A route that discards packets shows its kind in
    place of the gateway; a gateway of the other family stands under 'via'."""
    out = []
    for r in rows:
        for hop in r.get("nexthops") or [r]:
            kind = r.get("type", "unicast")
            gateway = hop.get("gateway") or (hop.get("via") or {}).get("host") or ("" if kind == "unicast" else kind)
            out.append(normalise("route", {"dst": r.get("dst"), "gateway": gateway, "ifname": hop.get("dev"),
                                           "metric": r.get("metric", 0)}))
    return out


def linux_neigh(rows):
    return [normalise("neigh", {"address": r.get("dst"), "lladdr": r.get("lladdr", ""), "ifname": r.get("dev"),
                                "state": "/".join(r.get("state", [])).capitalize()}) for r in rows]


def linux_links(rows):
    out = []
    for r in rows:
        rx, tx = r.get("stats64", {}).get("rx", {}), r.get("stats64", {}).get("tx", {})
        out.append(normalise("links", {
            "ifname": r.get("ifname"), "state": str(r.get("operstate", "")).capitalize(), "mtu": r.get("mtu", 0), "speed": "",
            "rx_bytes": rx.get("bytes", 0), "tx_bytes": tx.get("bytes", 0), "rx_packets": rx.get("packets", 0),
            "tx_packets": tx.get("packets", 0), "rx_errors": rx.get("errors", 0), "tx_errors": tx.get("errors", 0),
            "rx_dropped": rx.get("dropped", 0), "tx_dropped": tx.get("dropped", 0)}))
    return out


RE_SS_USER = re.compile(r'users:\(\("([^"]*)",pid=(\d+)')


def linux_sockets(text):
    """Lines of 'ss -H -tulpn': netid state recv-q send-q local:port peer:port [process]."""
    out, left = [], []
    for line in text.splitlines():
        cols = line.split()
        if not cols:
            continue
        if len(cols) < 5 or ":" not in cols[4] or cols[0] not in ("tcp", "udp"):
            left.append(clean(line)[:80])
            continue
        local, _sep, port = cols[4].rpartition(":")
        who = RE_SS_USER.search(line)
        if not port.isdigit():
            left.append(clean(line)[:80])
            continue
        out.append(normalise("sockets", {"proto": cols[0], "local": local.strip("[]"), "port": int(port),
                                         "pid": int(who.group(2)) if who else 0, "program": who.group(1) if who else ""}))
    return out, left


def linux_section(name):
    if name == "addr":
        return linux_addr(as_list(run_program(["ip", "-j", "addr"]), name))
    if name == "route":
        return linux_route(as_list(run_program(["ip", "-j", "route"]), name)
                           + as_list(run_program(["ip", "-j", "-6", "route"]), name))
    if name == "neigh":
        return linux_neigh(as_list(run_program(["ip", "-j", "neigh"]), name))
    if name == "links":
        return linux_links(as_list(run_program(["ip", "-s", "-j", "link"]), name))
    rows, left = linux_sockets(run_program(["ss", "-H", "-tulpn"]))
    for line in left:
        print("note: socket line not understood and left out: %s" % line, file=sys.stderr)
    return rows


def linux_route_get(dest):
    rows = as_list(run_program(["ip", "-j", "route", "get", dest]), "route lookup")
    if not rows:
        raise HostError("no route to %s" % dest)
    r = rows[0]
    return normalise("route_get", {"dst": dest, "source": r.get("prefsrc", ""), "gateway": r.get("gateway") or (r.get("via") or {}).get("host", ""),
                                   "ifname": r.get("dev", "")})


# ------------------------------------------------------------------- common

FIELDS = {
    "addr": (("ifname", str), ("family", str), ("address", str), ("prefixlen", int)),
    "route": (("dst", str), ("gateway", str), ("ifname", str), ("metric", int)),
    "neigh": (("address", str), ("lladdr", str), ("state", str), ("ifname", str)),
    "sockets": (("proto", str), ("local", str), ("port", int), ("pid", int), ("program", str)),
    "links": (("ifname", str), ("state", str), ("mtu", int), ("speed", str), ("rx_bytes", int), ("tx_bytes", int),
              ("rx_packets", int), ("tx_packets", int), ("rx_errors", int), ("tx_errors", int),
              ("rx_dropped", int), ("tx_dropped", int)),
    "route_get": (("dst", str), ("source", str), ("gateway", str), ("ifname", str)),
}
KEYS = {"addr": ("ifname", "address"), "route": ("dst", "gateway", "ifname"), "neigh": ("address", "ifname"),
        "sockets": ("proto", "local", "port", "program"), "links": ("ifname",)}
COUNTERS = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")

# Host-wide protocol counters kept in a snapshot, in a fixed order.
CNAMES = ("tcp_segs_in", "tcp_segs_out", "tcp_retrans", "tcp_estab_resets", "tcp_out_resets",
          "tcp_attempt_fails", "udp_in", "udp_out", "udp_in_errors", "udp_no_ports",
          "ip_in_discards", "ip_out_discards", "icmp_in", "icmp_out",
          "listen_overflows", "listen_drops")
# The counters whose rise means trouble; a rise in these is pointed out in a diff.
CALARM = frozenset(("tcp_retrans", "tcp_estab_resets", "tcp_out_resets", "tcp_attempt_fails",
                    "udp_in_errors", "udp_no_ports", "ip_in_discards", "ip_out_discards",
                    "listen_overflows", "listen_drops"))
# Human labels for the counters, used only when printing.
CLABEL = {"tcp_segs_in": "TCP segments received", "tcp_segs_out": "TCP segments sent",
          "tcp_retrans": "TCP segments retransmitted", "tcp_estab_resets": "TCP connections reset",
          "tcp_out_resets": "TCP resets sent", "tcp_attempt_fails": "TCP failed connection attempts",
          "udp_in": "UDP datagrams received", "udp_out": "UDP datagrams sent",
          "udp_in_errors": "UDP receive errors", "udp_no_ports": "UDP datagrams to no port",
          "ip_in_discards": "IP packets discarded in", "ip_out_discards": "IP packets discarded out",
          "icmp_in": "ICMP messages received", "icmp_out": "ICMP messages sent",
          "listen_overflows": "TCP listen queue overflows", "listen_drops": "TCP listen queue drops"}
# The counters that are never available on a given platform, so their absence is not a fault.
EXPECTED_MISSING = {"nt": frozenset(("tcp_out_resets", "listen_overflows", "listen_drops"))}


def normalise(section, row):
    """One record with exactly the fields of its section, in plain types."""
    if not isinstance(row, dict):
        raise HostError("the %s listing holds something that is not a record" % section)
    out = {}
    for name, kind in FIELDS[section]:
        value = row.get(name)
        if kind is int:
            try:
                out[name] = int(value or 0)
            except (TypeError, ValueError):
                out[name] = 0
        else:
            out[name] = "" if value is None else clean(value)
    if section == "addr":
        out["family"] = {"2": "IPv4", "23": "IPv6"}.get(out["family"], out["family"])
        out["address"] = out["address"].split("%")[0]
    return out


def collect(section):
    rows = windows_section(section) if os.name == "nt" else linux_section(section)
    rows = list({tuple(r.values()): r for r in rows}.values())     # a program can open the same socket many times
    return sorted(rows, key=lambda r: [str(r[k]) for k in KEYS[section]])


def route_get(dest):
    try:
        dest = str(ipaddress.ip_address(dest))  # an address only: it is passed to another program
    except ValueError:
        raise HostError("--route-get takes an IP address, got %r" % clean(dest))
    return windows_route_get(dest) if os.name == "nt" else linux_route_get(dest)


TITLES = {"addr": "Addresses", "route": "Routes", "neigh": "Neighbours", "sockets": "Listening sockets",
          "links": "Interfaces"}


def render(section, rows):
    out = ["%s (%d)" % (TITLES[section], len(rows))]
    if section == "addr":
        out += ["    %-34s %-5s %s/%d" % (r["ifname"], r["family"], r["address"], r["prefixlen"]) for r in rows]
    elif section == "route":
        out += ["    %-40s via %-28s %-30s metric %d" % (r["dst"], r["gateway"] or "-", r["ifname"], r["metric"]) for r in rows]
    elif section == "neigh":
        out += ["    %-40s %-18s %-12s %s" % (r["address"], r["lladdr"] or "-", r["state"], r["ifname"]) for r in rows]
    elif section == "sockets":
        out += ["    %-4s %-40s %5d  %s" % (r["proto"], r["local"], r["port"],
                                             "%s (pid %d)" % (r["program"] or "?", r["pid"]) if r["pid"] else "-") for r in rows]
    else:
        for r in rows:
            out.append("    %-34s %-13s mtu %-5d %s" % (r["ifname"], r["state"], r["mtu"], r["speed"]))
            out.append("        received %d bytes in %d packets, %d errors, %d dropped" % (
                r["rx_bytes"], r["rx_packets"], r["rx_errors"], r["rx_dropped"]))
            out.append("        sent     %d bytes in %d packets, %d errors, %d dropped" % (
                r["tx_bytes"], r["tx_packets"], r["tx_errors"], r["tx_dropped"]))
    return "\n".join(out)


def load_snapshot(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise HostError("cannot read %s: %s" % (path, exc.strerror or exc))
    except (ValueError, RecursionError):
        raise HostError("%s is not valid JSON" % path)
    if not isinstance(doc, dict) or doc.get("format") != "nethost-snapshot":
        raise HostError("%s is not a snapshot saved by nethost" % path)
    for section in SECTIONS:
        if not isinstance(doc.get(section), list):
            raise HostError("%s has no %s section" % (path, section))
        doc[section] = [normalise(section, row) for row in doc[section]]
    counters = doc.get("counters")
    doc["counters"] = normalise_counters(counters) if isinstance(counters, dict) else None
    return doc


def diff(old, new):
    """Lines describing what changed between two snapshots."""
    out = []
    for section in SECTIONS:
        def index(doc):
            return {tuple(r[k] for k in KEYS[section]): r for r in doc[section]}
        a, b = index(old), index(new)
        for key in sorted(set(b) - set(a), key=str):
            out.append("+ %s %s" % (section, " ".join(str(k) for k in key)))
        for key in sorted(set(a) - set(b), key=str):
            out.append("- %s %s" % (section, " ".join(str(k) for k in key)))
        for key in sorted(set(a) & set(b), key=str):
            before, after = a[key], b[key]
            if section == "links":
                moved = {c: after[c] - before[c] for c in COUNTERS}
                if any(moved.values()):
                    out.append("  link %s: received %d bytes, sent %d bytes" % (key[0], moved["rx_bytes"], moved["tx_bytes"]))
                bad = ["%s +%d" % (c.replace("_", " "), moved[c]) for c in COUNTERS[4:] if moved[c] > 0]
                if bad:
                    out.append("! link %s: %s" % (key[0], ", ".join(bad)))
                if any(v < 0 for v in moved.values()):
                    out.append("  link %s: counters went down, the interface was reset between the snapshots" % key[0])
                for field in ("state", "mtu"):
                    if before[field] != after[field]:
                        out.append("~ link %s: %s %s -> %s" % (key[0], field, before[field], after[field]))
            else:
                changed = ["%s %s -> %s" % (f, before[f], after[f]) for f, _k in FIELDS[section]
                           if before[f] != after[f] and f not in KEYS[section]]
                if changed:
                    out.append("~ %s %s: %s" % (section, " ".join(str(k) for k in key), ", ".join(changed)))
    co, cn = old.get("counters") or {}, new.get("counters") or {}
    for name in CNAMES:
        before, after = co.get(name), cn.get(name)
        if before is None or after is None:
            continue
        moved = after - before
        if moved == 0:
            continue
        mark = "!" if name in CALARM else "*"
        out.append("%s counter %s: %+d (%d -> %d)" % (mark, name, moved, before, after))
    return out


# -------------------------------------------------------- number conversions

def to_int(value):
    """The integer value, or None when it is not a plain integer."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        # silent-ok: None is the result, not a swallow; the caller carries it on
        # and every counter or metric that is None is printed as "unavailable" or "-".
        return None


def to_float(value):
    """The floating value, or None when it is not a plain number."""
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        # silent-ok: None is the result, not a swallow; the caller carries it on
        # and every metric that is None is printed as "-".
        return None


def to_bps(token):
    """The bit-per-second value from a token like '39074614496bps', or None."""
    token = str(token).strip()
    if token.endswith("bps"):
        token = token[:-3]
    return to_int(token)


def fmt(value):
    return "-" if value is None else str(value)


# ----------------------------------------------------- protocol counters

def read_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise HostError("cannot read %s: %s" % (path, exc.strerror or exc))


def parse_columns(text):
    """Read the two-line-per-protocol form of /proc/net/snmp and /proc/net/netstat.

    Each protocol prints a line of column names, then a line of values with the
    same prefix. Return {(prefix, name): int} and the list of prefixes that had
    names but no values line, so a truncated file is reported rather than hidden.
    """
    table, names_by = {}, {}
    for line in text.splitlines():
        head, sep, rest = line.partition(":")
        if not sep or not rest.strip():
            # silent-ok: a line with no "prefix: values" shape carries no counter;
            # a names line left without its values line is reported through names_by.
            continue
        tokens = rest.split()
        if head not in names_by:
            names_by[head] = tokens
            continue
        names = names_by.pop(head)
        for name, value in zip(names, tokens):
            table[(head, name)] = to_int(value)
    return table, sorted(names_by)


def counters_from_table(table):
    """Map the parsed /proc counters to the fixed counter names."""
    def get(prefix, name):
        return table.get((prefix, name))
    return {"tcp_segs_in": get("Tcp", "InSegs"), "tcp_segs_out": get("Tcp", "OutSegs"),
            "tcp_retrans": get("Tcp", "RetransSegs"), "tcp_estab_resets": get("Tcp", "EstabResets"),
            "tcp_out_resets": get("Tcp", "OutRsts"), "tcp_attempt_fails": get("Tcp", "AttemptFails"),
            "udp_in": get("Udp", "InDatagrams"), "udp_out": get("Udp", "OutDatagrams"),
            "udp_in_errors": get("Udp", "InErrors"), "udp_no_ports": get("Udp", "NoPorts"),
            "ip_in_discards": get("Ip", "InDiscards"), "ip_out_discards": get("Ip", "OutDiscards"),
            "icmp_in": get("Icmp", "InMsgs"), "icmp_out": get("Icmp", "OutMsgs"),
            "listen_overflows": get("TcpExt", "ListenOverflows"), "listen_drops": get("TcpExt", "ListenDrops")}


def add_ipv6(counters, text):
    """Linux counts UDP, ICMP and IP of version 6 in a file of their own; TCP holds both."""
    six = dict(line.split()[:2] for line in text.splitlines() if len(line.split()) >= 2)
    for name, label in (("udp_in", "Udp6InDatagrams"), ("udp_out", "Udp6OutDatagrams"), ("udp_in_errors", "Udp6InErrors"),
                        ("udp_no_ports", "Udp6NoPorts"), ("ip_in_discards", "Ip6InDiscards"),
                        ("ip_out_discards", "Ip6OutDiscards"), ("icmp_in", "Icmp6InMsgs"), ("icmp_out", "Icmp6OutMsgs")):
        if counters.get(name) is not None and to_int(six.get(label)) is not None:
            counters[name] += to_int(six[label])
    return counters


def linux_counters():
    text = read_file("/proc/net/snmp") + "\n" + read_file("/proc/net/netstat")
    table, truncated = parse_columns(text)
    for prefix in truncated:
        print("note: the %s counters had names but no values and were left out" % prefix, file=sys.stderr)
    counters = counters_from_table(table)
    if os.path.exists("/proc/net/snmp6"):       # absent when IPv6 is switched off
        add_ipv6(counters, read_file("/proc/net/snmp6"))
    return normalise_counters(counters), "/proc/net/snmp, snmp6 and netstat"


# English labels of the netstat -s sections. The output is localized; a label in
# another language is not recognised, and its counter is then reported as
# unavailable rather than guessed.
NETSTAT_IP = {"Received Packets Discarded": "ip_in_discards", "Discarded Output Packets": "ip_out_discards"}
NETSTAT_TCP = {"Segments Received": "tcp_segs_in", "Segments Sent": "tcp_segs_out",
               "Segments Retransmitted": "tcp_retrans", "Reset Connections": "tcp_estab_resets",
               "Failed Connection Attempts": "tcp_attempt_fails"}
NETSTAT_UDP = {"Datagrams Received": "udp_in", "Datagrams Sent": "udp_out",
               "Receive Errors": "udp_in_errors", "No Ports": "udp_no_ports"}


def counters_from_netstat(text):
    """Sum the wanted counters across the IPv4 and IPv6 sections of netstat -s."""
    acc = {}

    def add(name, value):
        if value is not None:
            acc[name] = acc.get(name, 0) + value

    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.endswith("Statistics") or "Statistics for" in stripped or "Statistics" == stripped:
            if stripped.startswith("IPv4") or stripped.startswith("IPv6"):
                section = "ip"
            elif stripped.startswith("ICMP"):
                section = "icmp"
            elif stripped.startswith("TCP"):
                section = "tcp"
            elif stripped.startswith("UDP"):
                section = "udp"
            else:
                section = None
            continue
        if "=" in line:
            label, _sep, value = line.partition("=")
            label, value = label.strip(), value.strip()
            mapping = {"ip": NETSTAT_IP, "tcp": NETSTAT_TCP, "udp": NETSTAT_UDP}.get(section)
            if mapping and label in mapping:
                add(mapping[label], to_int(value))
        elif section == "icmp":
            parts = stripped.split()
            if len(parts) >= 3 and parts[0] == "Messages" and to_int(parts[1]) is not None and to_int(parts[2]) is not None:
                add("icmp_in", to_int(parts[1]))
                add("icmp_out", to_int(parts[2]))
    return normalise_counters({name: acc.get(name) for name in CNAMES})


def windows_counters():
    text = run_program(["netstat", "-s"])
    return counters_from_netstat(text), "netstat -s"


def collect_counters():
    """Return (counters, source, unexpected_missing). On a read failure the
    counters are all unavailable and the reason is the source string."""
    try:
        counters, source = windows_counters() if os.name == "nt" else linux_counters()
    except HostError as exc:
        counters = normalise_counters({})
        source = "unavailable (%s)" % exc
    expected = EXPECTED_MISSING.get(os.name, frozenset())
    missing = [name for name in CNAMES if counters.get(name) is None and name not in expected]
    return counters, source, missing


def normalise_counters(values):
    """A dict with exactly the counter names, each an integer or None."""
    out = {}
    for name in CNAMES:
        value = values.get(name)
        out[name] = None if value is None else to_int(value)
    return out


def render_counters(counters, source):
    out = ["Protocol counters (from %s)" % source]
    for name in CNAMES:
        value = counters.get(name)
        out.append("    %-34s %s" % (CLABEL[name], "unavailable" if value is None else value))
    return "\n".join(out)


# ------------------------------------------------- per-connection TCP details

def parse_tcp_metrics(line, record):
    """Fill a connection record from an ss -i continuation line. Keys appear as
    'key:value' or, for the rates, as a bare word followed by its value."""
    tokens = line.split()
    # the options of the connection stand in front of the name of the congestion control
    lead = [t for t in tokens if t not in ("ts", "sack", "ecn", "ecnseen", "fastopen")]
    if lead and ":" not in lead[0] and not lead[0].endswith("bps"):
        record["cc"] = clean(lead[0])
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("send", "pacing_rate", "delivery_rate") and index + 1 < len(tokens):
            if token == "pacing_rate":
                record["pacing_bps"] = to_bps(tokens[index + 1])
            index += 2
            continue
        if ":" in token:
            key, _sep, value = token.partition(":")
            if key == "rtt":
                rtt, _slash, rttvar = value.partition("/")
                record["rtt_ms"] = to_float(rtt)
                record["rttvar_ms"] = to_float(rttvar) if rttvar else None
            elif key == "rto":
                record["rto_ms"] = to_float(value)
            elif key == "cwnd":
                record["cwnd"] = to_int(value)
            elif key == "ssthresh":
                record["ssthresh"] = to_int(value)
            elif key == "retrans":
                record["retrans"] = clean(value)
            elif key == "bytes_acked":
                record["bytes_acked"] = to_int(value)
            elif key == "bytes_received":
                record["bytes_received"] = to_int(value)
        index += 1


def new_tcp_record(state, local, peer):
    return {"state": clean(state), "local": clean(local), "peer": clean(peer), "cc": "",
            "rtt_ms": None, "rttvar_ms": None, "rto_ms": None, "cwnd": None, "ssthresh": None,
            "retrans": None, "bytes_acked": None, "bytes_received": None, "pacing_bps": None}


def linux_tcp_info(text):
    """Parse 'ss -i -t -n'. A connection is a header line (state, local, peer)
    followed by indented lines of metrics. Return the records and the list of
    lines that did not fit either form, so they are reported rather than hidden."""
    rows, left, current = [], [], None
    for line in text.splitlines():
        if not line.strip():
            continue  # silent-ok: a blank line carries no connection or metric
        if line[0].isspace():
            if current is None:
                left.append(clean(line.strip())[:80])
                continue
            parse_tcp_metrics(line, current)
            continue
        cols = line.split()
        if cols[0] == "State":
            continue  # silent-ok: the ss column header is not a connection row
        if len(cols) < 5 or ":" not in cols[3] or ":" not in cols[4]:
            left.append(clean(line)[:80])
            current = None
            continue
        current = new_tcp_record(cols[0], cols[3], cols[4])
        rows.append(current)
    return rows, left


def windows_tcp_info():
    script = ("$n=@{}; Get-Process | ForEach-Object { $n[[int]$_.Id]=$_.ProcessName }; "
              "Get-NetTCPConnection -State Established | ForEach-Object { [pscustomobject]@{"
              "local=\"$($_.LocalAddress):$($_.LocalPort)\"; peer=\"$($_.RemoteAddress):$($_.RemotePort)\"; "
              "state=\"$($_.State)\"; pid=[int]$_.OwningProcess; program=$n[[int]$_.OwningProcess]} }")
    rows = []
    for row in powershell(script, "established connections"):
        rows.append({"local": clean(row.get("local") or ""), "peer": clean(row.get("peer") or ""),
                     "state": clean(row.get("state") or ""), "pid": to_int(row.get("pid")) or 0,
                     "program": clean(row.get("program") or "")})
    return sorted(rows, key=lambda r: (r["local"], r["peer"]))


def render_tcp_info_linux(rows):
    out = ["TCP connection details (%d, from ss -i)" % len(rows)]
    for r in rows:
        out.append("    %s -> %s %s" % (r["local"], r["peer"], r["state"]))
        out.append("        cc %s rtt %s/%s ms rto %s ms cwnd %s ssthresh %s retrans %s" % (
            r["cc"] or "?", fmt(r["rtt_ms"]), fmt(r["rttvar_ms"]), fmt(r["rto_ms"]),
            fmt(r["cwnd"]), fmt(r["ssthresh"]), r["retrans"] or "-"))
        out.append("        bytes acked %s, bytes received %s, pacing rate %s bps" % (
            fmt(r["bytes_acked"]), fmt(r["bytes_received"]), fmt(r["pacing_bps"])))
    return "\n".join(out)


def render_tcp_info_windows(rows):
    out = ["TCP connection details (%d, from Get-NetTCPConnection)" % len(rows),
           "    rtt, rttvar, rto, cwnd, ssthresh, retrans, bytes_acked, bytes_received and pacing rate "
           "are not available per socket on Windows"]
    for r in rows:
        owner = "%s (pid %d)" % (r["program"] or "?", r["pid"]) if r["pid"] else "-"
        out.append("    %-42s -> %-42s %-12s %s" % (r["local"], r["peer"], r["state"], owner))
    return "\n".join(out)


# ---------------------------------------------- traffic-control queues (Linux)

def queues_from_list(raw):
    rows = []
    for r in raw:
        if not isinstance(r, dict):
            raise HostError("the qdisc listing holds something that is not a record")
        where = "root" if r.get("root") else ("parent %s" % clean(r.get("parent"))) if r.get("parent") else ""
        rows.append({"kind": clean(r.get("kind") or ""), "dev": clean(r.get("dev") or ""),
                     "handle": clean(r.get("handle") or ""), "where": where,
                     "bytes": to_int(r.get("bytes")) or 0, "packets": to_int(r.get("packets")) or 0,
                     "drops": to_int(r.get("drops")) or 0, "overlimits": to_int(r.get("overlimits")) or 0,
                     "requeues": to_int(r.get("requeues")) or 0, "backlog": to_int(r.get("backlog")) or 0})
    return rows


def linux_queues():
    return queues_from_list(as_list(run_program(["tc", "-s", "-j", "qdisc", "show"]), "qdisc"))


def render_queues(rows):
    out = ["Queueing disciplines (%d, from tc -s -j qdisc show)" % len(rows)]
    for r in rows:
        out.append("    %-12s dev %-10s %-12s handle %s" % (r["kind"], r["dev"], r["where"] or "-", r["handle"]))
        out.append("        sent %d bytes in %d packets, drops %d, overlimits %d, requeues %d, backlog %d" % (
            r["bytes"], r["packets"], r["drops"], r["overlimits"], r["requeues"], r["backlog"]))
    return "\n".join(out)


# ------------------------------------------------ routing policy rules (Linux)

def rules_from_list(raw):
    rows = []
    for r in raw:
        if not isinstance(r, dict):
            raise HostError("the rule listing holds something that is not a record")
        rows.append({"priority": to_int(r.get("priority")) or 0, "src": clean(r.get("src") or "all"),
                     "table": clean(r.get("table") or ""), "iif": clean(r.get("iif") or ""),
                     "oif": clean(r.get("oif") or ""), "fwmark": clean(str(r.get("fwmark")) if r.get("fwmark") is not None else "")})
    return rows


def linux_rules():
    return rules_from_list(as_list(run_program(["ip", "-j", "rule"]), "rules"))


def render_rules(rows):
    out = ["Routing policy rules (%d, from ip -j rule)" % len(rows)]
    for r in rows:
        extra = ""
        if r["iif"]:
            extra += " iif %s" % r["iif"]
        if r["oif"]:
            extra += " oif %s" % r["oif"]
        if r["fwmark"]:
            extra += " fwmark %s" % r["fwmark"]
        out.append("    priority %-6d from %-18s lookup %s%s" % (r["priority"], r["src"], r["table"] or "-", extra))
    return "\n".join(out)


# --------------------------------------------------------- watch (live monitor)

def gather_snapshot():
    """An in-memory snapshot with the same shape a saved snapshot has for a diff."""
    doc = {section: collect(section) for section in SECTIONS}
    counters, _source, _missing = collect_counters()
    doc["counters"] = counters
    return doc


def run_watch(interval, count):
    previous = gather_snapshot()
    done = 0
    try:
        while count is None or done < count:
            time.sleep(interval)
            current = gather_snapshot()
            stamp = time.strftime("%H:%M:%S")
            lines = diff(previous, current)
            if lines:
                for line in lines:
                    print("[%s] %s" % (stamp, line))
            else:
                print("[%s] no change" % stamp)
            sys.stdout.flush()
            previous = current
            done += 1
    except KeyboardInterrupt:
        print("watch stopped", file=sys.stderr)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="nethost.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--addr", action="store_true", help="addresses")
    p.add_argument("--route", action="store_true", help="routing table")
    p.add_argument("--route-get", metavar="DEST", help="route a packet to this address would take")
    p.add_argument("--neigh", action="store_true", help="neighbour table")
    p.add_argument("--sockets", action="store_true", help="listening sockets and their programs")
    p.add_argument("--links", action="store_true", help="interfaces and counters")
    p.add_argument("--counters", action="store_true", help="host-wide protocol counters")
    p.add_argument("--tcp-info", action="store_true", dest="tcp_info",
                   help="per-connection TCP details for established connections")
    p.add_argument("--queues", action="store_true", help="traffic-control queue statistics (Linux only)")
    p.add_argument("--rules", action="store_true", help="routing policy rules (Linux only)")
    p.add_argument("--snapshot", metavar="FILE", help="save everything to a new JSON file")
    p.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="compare two snapshots")
    p.add_argument("--watch", metavar="SECONDS", type=float,
                   help="print what changes every SECONDS until Ctrl+C or --count rounds")
    p.add_argument("--count", metavar="N", type=int, help="with --watch, stop after N rounds")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")    # a terminal without some letter shows a question mark
    try:
        if args.diff:
            lines = diff(load_snapshot(args.diff[0]), load_snapshot(args.diff[1]))
            if args.json:
                print(json.dumps({"changes": lines}))
            else:
                print("\n".join(lines) if lines else "no difference")
            return 0
        if args.watch is not None:
            if not 0 < args.watch <= 86400 or (args.count is not None and args.count < 1):
                parser.error("--watch takes more than 0 and at most 86400 seconds, --count at least 1")
            return run_watch(args.watch, args.count)
        if args.queues:
            if os.name == "nt":
                raise HostError("this machine has no traffic-control queue statistics; --queues is Linux only")
            rows = linux_queues()
            print(json.dumps({"queues": rows}, sort_keys=True) if args.json else render_queues(rows))
            return 0
        if args.rules:
            if os.name == "nt":
                raise HostError("this machine has no routing policy rule table; --rules is Linux only")
            rows = linux_rules()
            print(json.dumps({"rules": rows}, sort_keys=True) if args.json else render_rules(rows))
            return 0
        if args.tcp_info:
            if os.name == "nt":
                rows = windows_tcp_info()
                print(json.dumps({"tcp_info": rows}, sort_keys=True) if args.json else render_tcp_info_windows(rows))
            else:
                rows, left = linux_tcp_info(run_program(["ss", "-H", "-t", "-i", "-n"]))
                for line in left:
                    print("note: tcp-info line not understood and left out: %s" % line, file=sys.stderr)
                print(json.dumps({"tcp_info": rows}, sort_keys=True) if args.json else render_tcp_info_linux(rows))
            return 0
        result = {}
        if args.route_get:
            result["route_get"] = route_get(args.route_get)
        chosen = [s for s in SECTIONS if getattr(args, s)]
        want_counters = args.counters
        if args.snapshot or not (chosen or args.route_get or want_counters):
            chosen = list(SECTIONS)
            want_counters = True
        for section in chosen:
            result[section] = collect(section)
        counters = source = None
        if want_counters:
            counters, source, missing = collect_counters()
            for name in missing:
                print("note: counter %s is unavailable from %s" % (name, source), file=sys.stderr)
        if args.snapshot:
            doc = dict(result, format="nethost-snapshot", version=1, taken=round(time.time(), 3))
            doc.pop("route_get", None)
            doc["counters"] = counters
            doc["counters_source"] = source
            try:
                with open(args.snapshot, "x", encoding="utf-8", newline="\n") as fh:
                    json.dump(doc, fh, indent=1, sort_keys=True)
            except FileExistsError:
                raise HostError("%s already exists; choose a new file name" % args.snapshot)
            except OSError as exc:
                raise HostError("cannot write %s: %s" % (args.snapshot, exc.strerror or exc))
            print("snapshot saved to %s (%s)" % (args.snapshot, ", ".join(
                "%d %s" % (len(doc[s]), s) for s in SECTIONS)), file=sys.stderr)
            return 0
        if args.json:
            if want_counters:
                result["counters"] = counters
                result["counters_source"] = source
            print(json.dumps(result, sort_keys=True))
            return 0
        if "route_get" in result:
            r = result["route_get"]
            print("A packet to %s leaves through %s, from source address %s, %s" % (
                r["dst"], r["ifname"] or "?", r["source"] or "?",
                "directly (the destination is on that network)" if r["gateway"] in ("", "0.0.0.0", "::")
                else "by way of the gateway %s" % r["gateway"]))
        for section in chosen:
            print(render(section, result[section]))
        if want_counters:
            print(render_counters(counters, source))
        return 0
    except HostError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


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

    # Linux: output of the real programs, shortened
    ip_addr = json.loads('[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN",'
                         '"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"label":"lo"},'
                         '{"family":"inet6","local":"::1","prefixlen":128}]},'
                         '{"ifindex":2,"ifname":"eth0","mtu":1500,"operstate":"UP","addr_info":'
                         '[{"family":"inet","local":"192.0.2.10","prefixlen":24}]}]')
    got = linux_addr(ip_addr)
    check("linux addresses", got == [
        {"ifname": "lo", "family": "IPv4", "address": "127.0.0.1", "prefixlen": 8},
        {"ifname": "lo", "family": "IPv6", "address": "::1", "prefixlen": 128},
        {"ifname": "eth0", "family": "IPv4", "address": "192.0.2.10", "prefixlen": 24}], repr(got))
    got = linux_route(json.loads('[{"dst":"default","gateway":"192.0.2.1","dev":"eth0","protocol":"kernel","flags":[]},'
                                 '{"dst":"192.0.2.0/24","dev":"eth0","protocol":"kernel","prefsrc":"192.0.2.10","flags":[]}]'))
    check("linux routes", got == [{"dst": "default", "gateway": "192.0.2.1", "ifname": "eth0", "metric": 0},
                                  {"dst": "192.0.2.0/24", "gateway": "", "ifname": "eth0", "metric": 0}], repr(got))
    got = linux_neigh(json.loads('[{"dst":"192.0.2.1","dev":"eth0","lladdr":"00:00:5e:00:53:12","state":["REACHABLE"]},'
                                 '{"dst":"192.0.2.9","dev":"eth0","state":["FAILED"]}]'))
    check("linux neighbours", got == [
        {"address": "192.0.2.1", "lladdr": "00:00:5e:00:53:12", "state": "Reachable", "ifname": "eth0"},
        {"address": "192.0.2.9", "lladdr": "", "state": "Failed", "ifname": "eth0"}], repr(got))
    got = linux_links(json.loads('[{"ifindex":2,"ifname":"eth0","mtu":1500,"operstate":"UP","stats64":{"rx":{"bytes":364,"packets":6,'
                                 '"errors":1,"dropped":2,"over_errors":0,"multicast":0},"tx":{"bytes":1008,"packets":14,"errors":0,'
                                 '"dropped":0,"carrier_errors":0,"collisions":0}}}]'))
    check("linux links", got == [{"ifname": "eth0", "state": "Up", "mtu": 1500, "speed": "", "rx_bytes": 364, "tx_bytes": 1008,
                                  "rx_packets": 6, "tx_packets": 14, "rx_errors": 1, "tx_errors": 0, "rx_dropped": 2,
                                  "tx_dropped": 0}], repr(got))
    ss_text = ('udp UNCONN 0      0       127.0.0.53%lo:53  0.0.0.0:*\n'
               'tcp LISTEN 0      128           0.0.0.0:22  0.0.0.0:*    users:(("sshd",pid=812,fd=3))\n'
               'tcp LISTEN 0      128              [::]:22     [::]:*    users:(("sshd",pid=812,fd=4))\n'
               'something else entirely\n\n')
    got, left = linux_sockets(ss_text)
    check("linux sockets", got == [
        {"proto": "udp", "local": "127.0.0.53%lo", "port": 53, "pid": 0, "program": ""},
        {"proto": "tcp", "local": "0.0.0.0", "port": 22, "pid": 812, "program": "sshd"},
        {"proto": "tcp", "local": "::", "port": 22, "pid": 812, "program": "sshd"}]
        and left == ["something else entirely"], repr((got, left)))

    # Windows: the shapes the PowerShell snippets emit, including one object alone and nothing at all
    got = linux_route([{"dst": "192.0.2.0/24", "metric": 5, "nexthops": [{"gateway": "10.5.0.2", "dev": "e1", "weight": 1},
                                                                         {"gateway": "10.5.0.3", "dev": "e2", "weight": 2}]},
                       {"type": "blackhole", "dst": "198.51.100.0/24"},
                       {"dst": "203.0.113.0/24", "via": {"family": "inet6", "host": "fe80::1"}, "dev": "e1"}])
    check("linux routes with several next hops, without one, and with one of the other family",
          [(r["dst"], r["gateway"], r["ifname"], r["metric"]) for r in got] == [
              ("192.0.2.0/24", "10.5.0.2", "e1", 5), ("192.0.2.0/24", "10.5.0.3", "e2", 5),
              ("198.51.100.0/24", "blackhole", "", 0), ("203.0.113.0/24", "fe80::1", "e1", 0)], repr(got))
    got = add_ipv6({"udp_in": 5, "udp_out": None, "icmp_in": 1, "tcp_segs_in": 7}, "Udp6InDatagrams   \t10\nIcmp6InMsgs  \t2\nUdp6OutDatagrams 3\n")
    check("linux counters of both IP versions", got == {"udp_in": 15, "udp_out": None, "icmp_in": 3, "tcp_segs_in": 7}, repr(got))
    got = new_tcp_record("ESTAB", "a:1", "b:2")
    parse_tcp_metrics("\t ts sack ecn bbr wscale:7,7 rto:204 rtt:0.5/0.2", got)
    check("the congestion control behind the options", got["cc"] == "bbr" and got["rto_ms"] == 204, repr(got))
    check("letters of every language stay", clean("caff" + chr(0xE8) + chr(7)) == "caff" + chr(0xE8) + ".")
    for argv in (["--watch", "0"], ["--watch", "-1"], ["--watch", "nan"], ["--watch", "1", "--count", "0"]):
        check("usage: " + " ".join(argv), run(*argv)[0] == 2)

    check("one object is treated as a list", as_list('{"a":1}', "x") == [{"a": 1}] and as_list("", "x") == []
          and as_list('\ufeff[{"a":1}]', "x") == [{"a": 1}])
    try:
        as_list("not json", "addr")
        check("bad json is an error", False)
    except HostError:
        check("bad json is an error", True)
    got = normalise("addr", {"ifname": "Wi-Fi", "family": "IPv6", "address": "fe80::1%12", "prefixlen": 64, "extra": 1})
    check("windows address", got == {"ifname": "Wi-Fi", "family": "IPv6", "address": "fe80::1", "prefixlen": 64}, repr(got))
    got = normalise("sockets", {"proto": "tcp", "local": "0.0.0.0", "port": 445, "pid": 4, "program": None})
    check("missing program name", got["program"] == "" and got["pid"] == 4)
    got = normalise("links", {"ifname": "Eth\x1b[2J", "state": "Up", "mtu": "1500", "rx_bytes": None})
    check("odd values are made safe", got["ifname"] == "Eth.[2J" and got["mtu"] == 1500 and got["rx_bytes"] == 0, repr(got))
    for name, script in PS.items():
        check("powershell snippet for %s names every field" % name,
              all(("%s=" % field) in script for field, _k in FIELDS[name]), name)

    # rendering and snapshots
    base = {"format": "nethost-snapshot", "version": 1, "taken": 1.0,
            "addr": [{"ifname": "eth0", "family": "IPv4", "address": "192.0.2.10", "prefixlen": 24}],
            "route": [{"dst": "default", "gateway": "192.0.2.1", "ifname": "eth0", "metric": 0}],
            "neigh": [{"address": "192.0.2.1", "lladdr": "00:00:5e:00:53:12", "state": "Reachable", "ifname": "eth0"}],
            "sockets": [{"proto": "tcp", "local": "0.0.0.0", "port": 22, "pid": 812, "program": "sshd"}],
            "links": [{"ifname": "eth0", "state": "Up", "mtu": 1500, "speed": "1 Gbps", "rx_bytes": 1000, "tx_bytes": 500,
                       "rx_packets": 10, "tx_packets": 5, "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}]}
    check("render sockets", render("sockets", base["sockets"]).splitlines()[1].split() == ["tcp", "0.0.0.0", "22", "sshd", "(pid", "812)"])
    check("render links", "received 1000 bytes in 10 packets, 0 errors, 0 dropped" in render("links", base["links"]))
    later = json.loads(json.dumps(base))
    later["links"][0].update(rx_bytes=5000, tx_bytes=900, rx_errors=3, rx_dropped=7, mtu=1400)
    later["sockets"].append({"proto": "tcp", "local": "0.0.0.0", "port": 8080, "pid": 99, "program": "python"})
    later["neigh"][0]["state"] = "Stale"
    later["route"] = []
    with tempfile.TemporaryDirectory() as tmp:
        def put(name, doc):
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(doc if isinstance(doc, str) else json.dumps(doc))
            return path

        a, b = put("a.json", base), put("b.json", later)
        code, out, err = run("--diff", a, b)
        check("--diff", code == 0 and out.splitlines() == [
            "- route default 192.0.2.1 eth0",
            "~ neigh 192.0.2.1 eth0: state Reachable -> Stale",
            "+ sockets tcp 0.0.0.0 8080 python",
            "  link eth0: received 4000 bytes, sent 400 bytes",
            "! link eth0: rx errors +3, rx dropped +7",
            "~ link eth0: mtu 1500 -> 1400"], out + err)
        code, out, err = run("--diff", a, a)
        check("--diff of equal snapshots", code == 0 and out.strip() == "no difference", out)
        code, out, err = run("--diff", b, a, "--json")
        check("--diff --json", code == 0 and "  link eth0: counters went down, the interface was reset between the snapshots"
              in json.loads(out)["changes"], out)
        for label, argv, want in (("missing snapshot", ["--diff", a, os.path.join(tmp, "none.json")], "cannot read"),
                                  ("snapshot that is not json", ["--diff", a, put("c.json", "{")], "not valid JSON"),
                                  ("json that is not a snapshot", ["--diff", a, put("d.json", {"x": 1})], "not a snapshot"),
                                  ("snapshot missing a section", ["--diff", a, put("e.json", {"format": "nethost-snapshot"})], "has no addr section"),
                                  ("route lookup of a name", ["--route-get", "example.com"], "takes an IP address"),
                                  ("route lookup of an option", ["--route-get=-x"], "takes an IP address")):
            code, out, err = run(*argv)
            check("bad input: " + label, code == 1 and want in err, "%r %r" % (code, err))

        # this machine, through the real programs
        code, out, err = run("--json", "--addr", "--route", "--route-get", "127.0.0.1")
        live = json.loads(out) if code == 0 else {}
        check("live: addresses and routes of this machine", code == 0 and len(live.get("addr", [])) >= 1
              and any(r["address"] in ("127.0.0.1", "::1") for r in live["addr"]) and len(live.get("route", [])) >= 1
              and set(live["route_get"]) == {"dst", "source", "gateway", "ifname"}, (out[:200] + err))
        snap = os.path.join(tmp, "live.json")
        code, out, err = run("--snapshot", snap)
        check("live: --snapshot", code == 0 and "snapshot saved" in err and all(
            isinstance(load_snapshot(snap)[s], list) for s in SECTIONS), err)
        code, out, err = run("--snapshot", snap)
        check("an existing snapshot is not replaced", code == 1 and "already exists" in err, err)
        code, out, err = run("--diff", snap, snap)
        check("live: a snapshot equals itself", code == 0 and out.strip() == "no difference", out[:300])
        code, out, err = run()
        check("live: everything in text form", code == 0 and all(TITLES[s] + " (" in out for s in SECTIONS), out[:200] + err)

    # ---- Linux protocol counters, from recorded /proc/net/snmp and netstat ----
    proc_text = (
        "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos "
        "InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs "
        "ReasmFails FragOKs FragFails FragCreates OutTransmits\n"
        "Ip: 2 64 6 0 0 0 0 0 6 8 0 0 0 0 0 0 0 0 0 8\n"
        "Icmp: InMsgs InErrors InCsumErrors InDestUnreachs InTimeExcds InParmProbs InSrcQuenchs InRedirects "
        "InEchos InEchoReps InTimestamps InTimestampReps InAddrMasks InAddrMaskReps OutMsgs OutErrors "
        "OutRateLimitGlobal OutRateLimitHost OutDestUnreachs OutTimeExcds OutParmProbs OutSrcQuenchs "
        "OutRedirects OutEchos OutEchoReps OutTimestamps OutTimestampReps OutAddrMasks OutAddrMaskReps\n"
        "Icmp: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets "
        "CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n"
        "Tcp: 1 200 120000 -1 1 0 0 0 0 2 4 0 0 0 0\n"
        "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors "
        "IgnoredMulti MemErrors\n"
        "Udp: 4 0 0 4 0 0 0 0 0\n"
        # a trimmed TcpExt pair, real two-line form, with listen-queue counters made non-zero by hand
        "TcpExt: SyncookiesSent DelayedACKLost ListenOverflows ListenDrops TCPHPHits\n"
        "TcpExt: 0 0 3 2 100\n")
    table, truncated = parse_columns(proc_text)
    got = counters_from_table(table)
    want = {"tcp_segs_in": 2, "tcp_segs_out": 4, "tcp_retrans": 0, "tcp_estab_resets": 0, "tcp_out_resets": 0,
            "tcp_attempt_fails": 0, "udp_in": 4, "udp_out": 4, "udp_in_errors": 0, "udp_no_ports": 0,
            "ip_in_discards": 0, "ip_out_discards": 0, "icmp_in": 0, "icmp_out": 0,
            "listen_overflows": 3, "listen_drops": 2}
    check("linux counters from /proc", got == want and truncated == [], repr((got, truncated)))
    _t, trunc = parse_columns("Foo: a b c\n")
    check("a names line with no values line is reported", trunc == ["Foo"], repr(trunc))

    # ---- Windows protocol counters, from recorded netstat -s (English) ----
    netstat_text = (
        "IPv4 Statistics\n"
        "  Packets Received                   = 1000\n"
        "  Received Packets Discarded         = 7\n"
        "  Discarded Output Packets           = 3\n"
        "IPv6 Statistics\n"
        "  Received Packets Discarded         = 2\n"
        "  Discarded Output Packets           = 0\n"
        "ICMPv4 Statistics\n"
        "                            Received    Sent\n"
        "  Messages                  10          20\n"
        "  Destination Unreachable   5           6\n"
        "ICMPv6 Statistics\n"
        "                            Received    Sent\n"
        "  Messages                  1           2\n"
        "TCP Statistics for IPv4\n"
        "  Active Opens                        = 100\n"
        "  Failed Connection Attempts          = 11\n"
        "  Reset Connections                   = 9\n"
        "  Segments Received                   = 500\n"
        "  Segments Sent                       = 400\n"
        "  Segments Retransmitted              = 12\n"
        "TCP Statistics for IPv6\n"
        "  Failed Connection Attempts          = 1\n"
        "  Reset Connections                   = 2\n"
        "  Segments Received                   = 50\n"
        "  Segments Sent                       = 40\n"
        "  Segments Retransmitted              = 3\n"
        "UDP Statistics for IPv4\n"
        "  Datagrams Received    = 300\n"
        "  No Ports              = 30\n"
        "  Receive Errors        = 4\n"
        "  Datagrams Sent        = 200\n"
        "UDP Statistics for IPv6\n"
        "  Datagrams Received    = 5\n"
        "  No Ports              = 0\n"
        "  Receive Errors        = 1\n"
        "  Datagrams Sent        = 6\n")
    got = counters_from_netstat(netstat_text)
    want = {"tcp_segs_in": 550, "tcp_segs_out": 440, "tcp_retrans": 15, "tcp_estab_resets": 11,
            "tcp_out_resets": None, "tcp_attempt_fails": 12, "udp_in": 305, "udp_out": 206,
            "udp_in_errors": 5, "udp_no_ports": 30, "ip_in_discards": 9, "ip_out_discards": 3,
            "icmp_in": 11, "icmp_out": 22, "listen_overflows": None, "listen_drops": None}
    check("windows counters from netstat -s", got == want, repr(got))
    check("render counters", "TCP segments received" in render_counters(got, "netstat -s")
          and "unavailable" in render_counters(got, "netstat -s"))

    # ---- counter diff: a counter that rose is pointed out, one that did not is not ----
    empty = {s: [] for s in SECTIONS}
    before_doc = dict(empty)
    before_doc["counters"] = {n: 0 for n in CNAMES}
    before_doc["counters"].update(tcp_segs_in=100, tcp_retrans=5)
    before_doc["counters"]["listen_overflows"] = None
    after_doc = dict(empty)
    after_doc["counters"] = dict(before_doc["counters"])
    after_doc["counters"].update(tcp_segs_in=100, tcp_retrans=12, tcp_segs_out=9)
    lines = diff(before_doc, after_doc)
    check("diff points out a risen alarm counter",
          any(ln.startswith("!") and "tcp_retrans" in ln and "+7" in ln and "(5 -> 12)" in ln for ln in lines), repr(lines))
    check("diff shows a risen plain counter",
          any("tcp_segs_out" in ln and "+9" in ln for ln in lines), repr(lines))
    check("diff is silent about a counter that did not move",
          not any("tcp_segs_in" in ln for ln in lines), repr(lines))
    check("diff skips a counter unavailable on both sides",
          not any("listen_overflows" in ln for ln in lines), repr(lines))

    # ---- per-connection TCP details, from recorded ss -i output ----
    ss_info = (
        "ESTAB 0      0          127.0.0.1:45648    127.0.0.1:43959\n"
        "\t cubic wscale:7,7 rto:204 rtt:0.217/0.121 ato:40 mss:53056 pmtu:65535 rcvmss:3000 advmss:65483 "
        "cwnd:10 bytes_sent:5000 bytes_acked:5001 bytes_received:3000 segs_out:4 segs_in:3 data_segs_out:1 "
        "data_segs_in:1 send 19559815668bps lastsnd:404 pacing_rate 39074614496bps delivery_rate 6529969224bps "
        "delivered:2 app_limited rcv_space:65495 rcv_ssthresh:97865 minrtt:0.065\n"
        "ESTAB 0      0          127.0.0.1:43959    127.0.0.1:45648\n"
        "\t cubic rto:204 rtt:0.044/0.017 cwnd:10 bytes_acked:3000 bytes_received:5000 "
        "pacing_rate 174564902504bps minrtt:0.044\n"
        "ESTAB 0      0            10.0.0.1:1000       10.0.0.2:2000\n"
        "\t cubic rto:220 rtt:12.5/6.2 cwnd:7 ssthresh:5 bytes_acked:100 bytes_received:200 retrans:0/3 "
        "pacing_rate 1000bps\n"
        "weird unparsed line\n")
    rows, left = linux_tcp_info(ss_info)
    check("linux tcp-info parse", rows == [
        {"state": "ESTAB", "local": "127.0.0.1:45648", "peer": "127.0.0.1:43959", "cc": "cubic",
         "rtt_ms": 0.217, "rttvar_ms": 0.121, "rto_ms": 204.0, "cwnd": 10, "ssthresh": None, "retrans": None,
         "bytes_acked": 5001, "bytes_received": 3000, "pacing_bps": 39074614496},
        {"state": "ESTAB", "local": "127.0.0.1:43959", "peer": "127.0.0.1:45648", "cc": "cubic",
         "rtt_ms": 0.044, "rttvar_ms": 0.017, "rto_ms": 204.0, "cwnd": 10, "ssthresh": None, "retrans": None,
         "bytes_acked": 3000, "bytes_received": 5000, "pacing_bps": 174564902504},
        {"state": "ESTAB", "local": "10.0.0.1:1000", "peer": "10.0.0.2:2000", "cc": "cubic",
         "rtt_ms": 12.5, "rttvar_ms": 6.2, "rto_ms": 220.0, "cwnd": 7, "ssthresh": 5, "retrans": "0/3",
         "bytes_acked": 100, "bytes_received": 200, "pacing_bps": 1000}]
        and left == ["weird unparsed line"], repr((rows, left)))
    check("render tcp-info linux", "cc cubic" in render_tcp_info_linux(rows)
          and "pacing rate 39074614496 bps" in render_tcp_info_linux(rows))
    check("render tcp-info windows names the unavailable columns",
          "not available per socket on Windows" in render_tcp_info_windows(
              [{"local": "a:1", "peer": "b:2", "state": "Established", "pid": 4, "program": "svc"}]))

    # ---- traffic-control queues, from recorded tc -s -j qdisc show ----
    tc_rows = queues_from_list(json.loads(
        '[{"kind":"noqueue","handle":"0:","dev":"lo","root":true,"bytes":0,"packets":0,"drops":0,'
        '"overlimits":0,"requeues":0,"backlog":0},'
        '{"kind":"mq","handle":"0:","dev":"eth0","root":true,"bytes":1012,"packets":14,"drops":0,'
        '"overlimits":0,"requeues":0,"backlog":0},'
        '{"kind":"pfifo_fast","handle":"0:","dev":"eth0","parent":":5","bytes":272,"packets":4,"drops":1,'
        '"overlimits":0,"requeues":0,"backlog":0}]'))
    check("linux queues parse", tc_rows == [
        {"kind": "noqueue", "dev": "lo", "handle": "0:", "where": "root", "bytes": 0, "packets": 0,
         "drops": 0, "overlimits": 0, "requeues": 0, "backlog": 0},
        {"kind": "mq", "dev": "eth0", "handle": "0:", "where": "root", "bytes": 1012, "packets": 14,
         "drops": 0, "overlimits": 0, "requeues": 0, "backlog": 0},
        {"kind": "pfifo_fast", "dev": "eth0", "handle": "0:", "where": "parent :5", "bytes": 272, "packets": 4,
         "drops": 1, "overlimits": 0, "requeues": 0, "backlog": 0}], repr(tc_rows))
    check("render queues", "sent 1012 bytes in 14 packets, drops 0" in render_queues(tc_rows), render_queues(tc_rows))

    # ---- routing policy rules, from recorded ip -j rule ----
    rule_rows = rules_from_list(json.loads(
        '[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"},'
        '{"priority":32767,"src":"all","table":"default"},'
        '{"priority":100,"src":"192.0.2.0/24","table":"200","iif":"eth0","fwmark":"0x1"}]'))
    check("linux rules parse", rule_rows == [
        {"priority": 0, "src": "all", "table": "local", "iif": "", "oif": "", "fwmark": ""},
        {"priority": 32766, "src": "all", "table": "main", "iif": "", "oif": "", "fwmark": ""},
        {"priority": 32767, "src": "all", "table": "default", "iif": "", "oif": "", "fwmark": ""},
        {"priority": 100, "src": "192.0.2.0/24", "table": "200", "iif": "eth0", "oif": "", "fwmark": "0x1"}],
        repr(rule_rows))
    rendered_rules = render_rules(rule_rows)
    check("render rules", "priority 0" in rendered_rules and "lookup local" in rendered_rules
          and "iif eth0" in rendered_rules and "fwmark 0x1" in rendered_rules, rendered_rules)

    # ---- live on this machine: the new views this platform supports ----
    if os.name == "nt":
        code, out, err = run("--counters")
        check("live: --counters on Windows", code == 0 and "Protocol counters (from netstat -s)" in out
              and "TCP segments sent" in out, out[:200] + err)
        code, out, err = run("--tcp-info")
        check("live: --tcp-info on Windows", code == 0 and "not available per socket on Windows" in out, out[:200] + err)
        code, out, err = run("--queues")
        check("live: --queues on Windows says Linux only", code == 1 and "Linux only" in err, repr((code, err)))
        code, out, err = run("--rules")
        check("live: --rules on Windows says Linux only", code == 1 and "Linux only" in err, repr((code, err)))
    else:
        code, out, err = run("--counters")
        check("live: --counters on Linux", code == 0 and "Protocol counters (from /proc" in out, out[:200] + err)
        code, out, err = run("--tcp-info")
        check("live: --tcp-info on Linux", code == 0 and "TCP connection details (" in out, out[:200] + err)
        code, out, err = run("--queues")
        check("live: --queues on Linux", code == 0 and "Queueing disciplines (" in out, out[:200] + err)
        code, out, err = run("--rules")
        check("live: --rules on Linux", code == 0 and "Routing policy rules (" in out, out[:200] + err)
    code, out, err = run("--watch", "0.1", "--count", "1")
    check("live: --watch runs a round with a clock time",
          code == 0 and re.search(r"\[\d\d:\d\d:\d\d\] ", out) is not None, out[:200] + err)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    live_programs = "PowerShell cmdlets and netstat -s" if os.name == "nt" else "ip, ss, tc, netstat and /proc"
    recorded_platform = "Linux ip/ss/tc/proc" if os.name == "nt" else "Windows PowerShell and netstat -s"
    print("SELFTEST OK (%d checks. Live on this machine through %s: the five sections, route lookup, "
          "snapshot, counters, tcp-info, watch, and the Linux-only message for queues and rules. "
          "Recorded output only: the %s parsers for addresses, routes, neighbours, sockets, links, "
          "counters, tcp-info, queues and rules.)" % (total[0], live_programs, recorded_platform))
    return 0


def _cli():
    """Run main; when whoever reads the output has gone away, end quietly."""
    try:
        code = main()
        sys.stdout.flush()
    except OSError as exc:
        if not isinstance(exc, BrokenPipeError) and exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass  # silent-ok: no stream is left to report to
        code = 0
    return code


if __name__ == "__main__":
    sys.exit(_cli())
