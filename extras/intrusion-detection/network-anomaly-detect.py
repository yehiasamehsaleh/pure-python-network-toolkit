#!/usr/bin/env python3
"""
network-anomaly-detect.py - Network anomaly detector for ATT&CK C2/Exfiltration/Lateral Movement indicators.

Analyzes network connection data (CSV, JSON, or netstat-like stdin) for suspicious
patterns mapped to MITRE ATT&CK techniques.

Defensive blue-team tool - stdlib only, no external dependencies.
"""

import argparse
import csv
import io
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv4Network

# ---------------------------------------------------------------------------
# Finding dataclass-like dict builder
# ---------------------------------------------------------------------------

def finding(rule_name, severity, description, evidence, attack_id, action):
    return {
        "rule_name": rule_name,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "attack_technique": attack_id,
        "recommended_action": action,
    }

# ---------------------------------------------------------------------------
# Entropy helper
# ---------------------------------------------------------------------------

def shannon_entropy(s):
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

# ---------------------------------------------------------------------------
# IP classification helpers
# ---------------------------------------------------------------------------

_PRIVATE_NETS = [
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
    IPv4Network("127.0.0.0/8"),
]

_BOGON_NETS = [
    IPv4Network("0.0.0.0/8"),
    IPv4Network("100.64.0.0/10"),
    IPv4Network("169.254.0.0/16"),
    IPv4Network("192.0.0.0/24"),
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.18.0.0/15"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
    IPv4Network("224.0.0.0/4"),
    IPv4Network("240.0.0.0/4"),
]

# Rough geo heuristic: known Tor entry/relay ranges (sample CIDRs for detection demo)
_TOR_SAMPLE_RANGES = [
    IPv4Network("185.220.100.0/24"),
    IPv4Network("185.220.101.0/24"),
    IPv4Network("185.220.102.0/24"),
    IPv4Network("199.249.230.0/24"),
    IPv4Network("204.85.191.0/24"),
    IPv4Network("171.25.193.0/24"),
]

# Rare-destination heuristic: IP blocks loosely associated with uncommon geos
# (This is a DEMO heuristic, not a real GeoIP DB - production use needs MaxMind etc.)
_RARE_GEO_RANGES = [
    (IPv4Network("5.61.0.0/16"), "bulletproof-hosting-DE"),
    (IPv4Network("91.214.0.0/16"), "UA-hosting"),
    (IPv4Network("193.176.0.0/16"), "IR-range"),
    (IPv4Network("77.81.0.0/16"), "RU-hosting"),
]


def is_private(ip_str):
    try:
        addr = IPv4Address(ip_str)
    except Exception:
        return False
    return any(addr in net for net in _PRIVATE_NETS)


def is_tor_range(ip_str):
    try:
        addr = IPv4Address(ip_str)
    except Exception:
        return False
    return any(addr in net for net in _TOR_SAMPLE_RANGES)


def rare_geo_tag(ip_str):
    try:
        addr = IPv4Address(ip_str)
    except Exception:
        return None
    for net, tag in _RARE_GEO_RANGES:
        if addr in net:
            return tag
    return None

# ---------------------------------------------------------------------------
# Known suspicious ports
# ---------------------------------------------------------------------------

C2_PORTS = {4444, 5555, 8080, 8888, 1337, 6666, 9999, 31337, 12345, 54321}
STANDARD_HTTP = {80, 443, 8080, 8443}
DNS_PORT = 53
SOCKS_PORTS = {1080, 9050, 9150}
SMB_PORT = 445
WINRM_PORTS = {5985, 5986}
WMI_PORT = 135
RDP_PORT = 3389
ICMP_PROTO = "icmp"

# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def parse_csv_input(text):
    """Parse CSV with headers: src_ip, src_port, dst_ip, dst_port, protocol,
    bytes_sent, bytes_recv, duration, timestamp, domain, dns_query, tls_sni,
    http_host, icmp_size.  Missing columns are None."""
    reader = csv.DictReader(io.StringIO(text))
    rows = []
    for r in reader:
        row = {}
        for key in r:
            row[key.strip().lower()] = r[key].strip() if r[key] else None
        rows.append(_normalize_row(row))
    return rows


def parse_json_input(text):
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("connections") or data.get("records") or [data]
    rows = []
    for r in data:
        row = {k.strip().lower(): (str(v).strip() if v is not None else None) for k, v in r.items()}
        rows.append(_normalize_row(row))
    return rows


def parse_netstat_input(text):
    """Parse netstat -an style output (TCP/UDP lines)."""
    rows = []
    for line in text.strip().splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        if len(parts) >= 5 and parts[1].isdigit() and parts[2].isdigit():
            parts = parts[:1] + parts[3:]  # Linux prints Recv-Q and Send-Q first
        local, remote = parts[1], parts[2]
        state = parts[3] if len(parts) > 3 else ""
        src_ip, src_port = _split_addr(local)
        dst_ip, dst_port = _split_addr(remote)
        row = {
            "src_ip": src_ip, "src_port": src_port,
            "dst_ip": dst_ip, "dst_port": dst_port,
            "protocol": proto.replace("6", ""),
            "state": state,
        }
        rows.append(_normalize_row(row))
    return rows


def _split_addr(addr):
    if not addr:
        return (None, None)
    # Handle [::]:port and ip:port
    if "]:" in addr:
        parts = addr.rsplit(":", 1)
        return (parts[0].strip("[]"), parts[1])
    if addr.count(":") == 1:
        ip, port = addr.rsplit(":", 1)
        return (ip, port)
    return (addr, None)


def _normalize_row(row):
    """Ensure numeric fields are ints/floats where possible."""
    for field in ("src_port", "dst_port", "bytes_sent", "bytes_recv", "icmp_size"):
        if row.get(field):
            try:
                row[field] = int(row[field])
            except (ValueError, TypeError):
                row[field] = None
    if row.get("duration"):
        try:
            row["duration"] = float(row["duration"])
        except (ValueError, TypeError):
            row["duration"] = None
    if row.get("timestamp"):
        row["_ts"] = _parse_ts(row["timestamp"])
    else:
        row["_ts"] = None
    return row


def _parse_ts(ts_str):
    if re.fullmatch(r"\d{9,10}(\.\d+)?", str(ts_str)):  # seconds since 1970, as in Zeek logs
        return datetime(1970, 1, 1) + timedelta(seconds=float(ts_str))
    m = re.fullmatch(r"(.*\d)([+-])(\d\d):?(\d\d)", str(ts_str))
    if m and "T" in m[1]:  # with a time zone: convert to UTC
        base = _parse_ts(m[1])
        shift = timedelta(hours=int(m[3]), minutes=int(m[4]))
        return base and (base - shift if m[2] == "+" else base + shift)
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.strptime(ts_str, fmt)
        except (ValueError, TypeError):
            continue
    return None

# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

def detect_beaconing(connections):
    """T1071 - Regular interval connections to same dest (C2 beaconing)."""
    findings = []
    # Group by (src_ip, dst_ip, dst_port)
    groups = defaultdict(list)
    for c in connections:
        if c.get("_ts") and c.get("src_ip") and c.get("dst_ip"):
            key = (c["src_ip"], c["dst_ip"], c.get("dst_port"))
            groups[key].append(c["_ts"])

    for key, timestamps in groups.items():
        if len(timestamps) < 5:
            continue
        timestamps.sort()
        intervals = [(timestamps[i+1] - timestamps[i]).total_seconds()
                      for i in range(len(timestamps) - 1)]
        if not intervals:
            continue
        mean_interval = sum(intervals) / len(intervals)
        if mean_interval < 1:
            continue
        variance = sum((x - mean_interval) ** 2 for x in intervals) / len(intervals)
        std_dev = math.sqrt(variance) if variance > 0 else 0
        # Jitter ratio: low jitter = likely beacon
        jitter_ratio = std_dev / mean_interval if mean_interval > 0 else 999
        if jitter_ratio < 0.15 and mean_interval < 3600:
            src, dst, port = key
            findings.append(finding(
                "beaconing_detected",
                "high",
                "Regular interval connections detected (possible C2 beaconing). "
                "Mean interval: {:.1f}s, jitter ratio: {:.3f}, {} connections".format(
                    mean_interval, jitter_ratio, len(timestamps)),
                {"src": src, "dst": dst, "dst_port": port,
                 "mean_interval_sec": round(mean_interval, 1),
                 "jitter_ratio": round(jitter_ratio, 3),
                 "connection_count": len(timestamps)},
                "T1071 (Application Layer Protocol) / T1573 (Encrypted Channel)",
                "Investigate destination IP reputation, review process making connections, "
                "block if confirmed C2."
            ))
    return findings


def detect_dns_tunneling(connections):
    """T1071.004 - DNS tunneling indicators."""
    findings = []
    dns_queries = [c for c in connections if c.get("dns_query")]

    # Long subdomain labels
    for c in dns_queries:
        query = c["dns_query"]
        labels = query.split(".")
        for label in labels:
            if len(label) > 30:
                findings.append(finding(
                    "dns_long_subdomain",
                    "high",
                    "DNS query with unusually long subdomain label ({} chars) - "
                    "possible DNS tunneling".format(len(label)),
                    {"query": query, "label_length": len(label),
                     "src": c.get("src_ip")},
                    "T1071.004 (DNS)",
                    "Inspect DNS traffic for data exfiltration, check for "
                    "known DNS tunneling tools (iodine, dnscat2, dns2tcp)."
                ))
                break

    # High-entropy subdomains
    for c in dns_queries:
        query = c["dns_query"]
        labels = query.split(".")
        if len(labels) >= 2:
            subdomain = labels[0]
            if len(subdomain) > 8:
                ent = shannon_entropy(subdomain)
                if ent > 3.5:
                    findings.append(finding(
                        "dns_high_entropy_subdomain",
                        "high",
                        "DNS query with high-entropy subdomain (entropy={:.2f}) - "
                        "possible DNS tunneling or DGA domain".format(ent),
                        {"query": query, "entropy": round(ent, 2),
                         "src": c.get("src_ip")},
                        "T1071.004 (DNS) / T1568.002 (DGA)",
                        "Check if domain is legitimate, look for DGA patterns, "
                        "investigate associated process."
                    ))

    # High volume DNS from single source
    dns_by_src = Counter(c.get("src_ip") for c in dns_queries if c.get("src_ip"))
    for src, count in dns_by_src.items():
        if count > 100:
            findings.append(finding(
                "dns_high_volume",
                "medium",
                "High volume DNS queries ({}) from single source - "
                "possible DNS tunneling or reconnaissance".format(count),
                {"src": src, "query_count": count},
                "T1071.004 (DNS)",
                "Review DNS query patterns, check for tunneling payloads in query names."
            ))

    # TXT record queries (often used for tunneling)
    txt_queries = [c for c in connections
                   if c.get("dns_query") and (c.get("protocol") or "").lower() == "dns-txt"]
    if len(txt_queries) > 10:
        findings.append(finding(
            "dns_txt_abuse",
            "medium",
            "Unusual volume of DNS TXT record queries ({}) - "
            "possible DNS tunneling via TXT records".format(len(txt_queries)),
            {"count": len(txt_queries),
             "sample_queries": [c.get("dns_query") for c in txt_queries[:5]]},
            "T1071.004 (DNS)",
            "Inspect TXT record responses for encoded data, block suspicious domains."
        ))

    return findings


def detect_suspicious_ports(connections):
    """T1571 - Non-Standard Port usage for C2."""
    findings = []
    for c in connections:
        dst_port = c.get("dst_port")
        if dst_port and dst_port in C2_PORTS and not is_private(c.get("dst_ip", "")):
            findings.append(finding(
                "suspicious_c2_port",
                "high",
                "Connection to known C2 port {} on external host".format(dst_port),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"),
                 "dst_port": dst_port},
                "T1571 (Non-Standard Port)",
                "Investigate destination, identify originating process, "
                "block port if not business-justified."
            ))

    # High ports with persistent connections
    high_port_conns = defaultdict(list)
    for c in connections:
        dp = c.get("dst_port")
        dur = c.get("duration")
        if dp and dp > 10000 and dur and dur > 3600:
            if not is_private(c.get("dst_ip", "")):
                key = (c.get("src_ip"), c.get("dst_ip"), dp)
                high_port_conns[key].append(dur)

    for key, durations in high_port_conns.items():
        src, dst, port = key
        findings.append(finding(
            "persistent_high_port_connection",
            "medium",
            "Persistent connection (>{:.0f}s) to external high port {}".format(
                max(durations), port),
            {"src": src, "dst": dst, "port": port,
             "max_duration_sec": round(max(durations), 1)},
            "T1571 (Non-Standard Port) / T1573 (Encrypted Channel)",
            "Identify application using this port, verify legitimacy."
        ))

    return findings


def detect_data_exfiltration(connections):
    """T1041 - Data exfiltration indicators."""
    findings = []
    # Large outbound transfers to external hosts
    outbound = [c for c in connections
                 if c.get("bytes_sent") and not is_private(c.get("dst_ip", ""))]

    for c in outbound:
        sent = c.get("bytes_sent", 0) or 0
        if sent > 10_000_000:  # >10 MB
            findings.append(finding(
                "large_outbound_transfer",
                "high",
                "Large outbound data transfer ({:.1f} MB) to external host".format(
                    sent / 1_000_000),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"),
                 "bytes_sent": sent, "dst_port": c.get("dst_port")},
                "T1041 (Exfiltration Over C2 Channel) / T1048 (Exfiltration Over Alternative Protocol)",
                "Verify transfer is authorized, check for sensitive data, "
                "review destination reputation."
            ))

    # Chunked uploads: many connections with similar sizes to same dest
    dest_sizes = defaultdict(list)
    for c in outbound:
        sent = c.get("bytes_sent", 0) or 0
        if sent > 1000:
            key = (c.get("src_ip"), c.get("dst_ip"))
            dest_sizes[key].append(sent)

    for key, sizes in dest_sizes.items():
        if len(sizes) >= 10:
            mean_size = sum(sizes) / len(sizes)
            if mean_size > 0:
                variance = sum((s - mean_size) ** 2 for s in sizes) / len(sizes)
                cv = math.sqrt(variance) / mean_size if mean_size > 0 else 999
                if cv < 0.2:  # very similar chunk sizes
                    src, dst = key
                    findings.append(finding(
                        "chunked_exfiltration",
                        "high",
                        "Possible chunked data exfiltration: {} transfers of ~{:.0f} bytes "
                        "each (low size variance, CV={:.3f})".format(
                            len(sizes), mean_size, cv),
                        {"src": src, "dst": dst, "transfer_count": len(sizes),
                         "avg_chunk_bytes": round(mean_size),
                         "coefficient_of_variation": round(cv, 3)},
                        "T1030 (Data Transfer Size Limits) / T1041",
                        "Investigate data being transferred, check for staging activity."
                    ))

    return findings


def detect_icmp_anomalies(connections):
    """T1095 - ICMP tunneling indicators."""
    findings = []
    icmp = [c for c in connections
            if (c.get("protocol", "") or "").lower() in ("icmp", "1")]

    # Large ICMP packets
    for c in icmp:
        size = c.get("icmp_size") or c.get("bytes_sent") or 0
        if size > 800:
            findings.append(finding(
                "icmp_large_packet",
                "high",
                "Unusually large ICMP packet ({} bytes) - possible ICMP tunneling".format(size),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"), "size": size},
                "T1095 (Non-Application Layer Protocol)",
                "Check for ICMP tunneling tools (icmpsh, ptunnel), "
                "inspect ICMP payload data."
            ))

    # High ICMP volume from single source
    icmp_by_src = Counter(c.get("src_ip") for c in icmp if c.get("src_ip"))
    for src, count in icmp_by_src.items():
        if count > 50:
            findings.append(finding(
                "icmp_high_volume",
                "medium",
                "High volume ICMP traffic ({} packets) from {} - "
                "possible tunneling or scanning".format(count, src),
                {"src": src, "packet_count": count},
                "T1095 (Non-Application Layer Protocol) / T1018 (Remote System Discovery)",
                "Investigate source host, review ICMP payload sizes and patterns."
            ))

    return findings


def detect_domain_fronting(connections):
    """T1090.004 - Domain fronting indicators."""
    findings = []
    for c in connections:
        sni = c.get("tls_sni")
        host = c.get("http_host")
        if sni and host and sni.lower().rstrip(".") != re.sub(r":\d+$", "", host.lower()).rstrip("."):  # Host can carry the port
            findings.append(finding(
                "domain_fronting",
                "critical",
                "TLS SNI ({}) does not match HTTP Host header ({}) - "
                "possible domain fronting".format(sni, host),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"),
                 "tls_sni": sni, "http_host": host},
                "T1090.004 (Domain Fronting)",
                "Investigate immediately - domain fronting is a strong C2 indicator. "
                "Block the connection and review host."
            ))
    return findings


def detect_lateral_movement_net(connections):
    """T1021 - Lateral movement via network patterns."""
    findings = []
    for c in connections:
        src = c.get("src_ip", "")
        dst = c.get("dst_ip", "")
        dp = c.get("dst_port")
        if not (is_private(src) and is_private(dst)):
            continue

        # SMB workstation-to-workstation
        if dp == SMB_PORT:
            findings.append(finding(
                "lateral_smb",
                "medium",
                "Internal SMB connection (port 445) - possible lateral movement",
                {"src": src, "dst": dst, "dst_port": dp},
                "T1021.002 (SMB/Windows Admin Shares)",
                "Verify if source is a legitimate admin workstation, check for "
                "PsExec/admin share usage."
            ))

        # WinRM
        if dp in WINRM_PORTS:
            findings.append(finding(
                "lateral_winrm",
                "medium",
                "Internal WinRM connection (port {}) - possible remote management/lateral movement".format(dp),
                {"src": src, "dst": dst, "dst_port": dp},
                "T1021.006 (Windows Remote Management)",
                "Check if WinRM is authorized between these hosts, "
                "review PowerShell remoting logs."
            ))

        # RDP workstation-to-workstation
        if dp == RDP_PORT:
            findings.append(finding(
                "lateral_rdp",
                "medium",
                "Internal RDP connection - possible lateral movement",
                {"src": src, "dst": dst, "dst_port": dp},
                "T1021.001 (Remote Desktop Protocol)",
                "Verify RDP is authorized between these hosts, check for unusual login times."
            ))

        # WMI
        if dp == WMI_PORT:
            findings.append(finding(
                "lateral_wmi",
                "medium",
                "Internal WMI/DCOM connection (port 135) - possible lateral movement",
                {"src": src, "dst": dst, "dst_port": dp},
                "T1021.003 (DCOM) / T1047 (WMI)",
                "Review WMI activity on destination host, check for remote process creation."
            ))

    return findings


def detect_port_scanning(connections):
    """T1046 - Internal port scanning."""
    findings = []
    # Group by src -> set of (dst, dst_port)
    src_targets = defaultdict(set)
    for c in connections:
        src = c.get("src_ip")
        dst = c.get("dst_ip")
        dp = c.get("dst_port")
        if src and dst and dp:
            src_targets[src].add((dst, dp))

    for src, targets in src_targets.items():
        # Many different ports on same destination
        dst_ports = defaultdict(set)
        for dst, port in targets:
            dst_ports[dst].add(port)

        for dst, ports in dst_ports.items():
            if len(ports) > 20:
                findings.append(finding(
                    "port_scan_detected",
                    "high",
                    "Possible port scan: {} connected to {} unique ports on {}".format(
                        src, len(ports), dst),
                    {"src": src, "dst": dst, "port_count": len(ports),
                     "sample_ports": sorted(list(ports))[:20]},
                    "T1046 (Network Service Discovery)",
                    "Investigate source host for compromise, review for "
                    "reconnaissance tools (nmap, masscan)."
                ))

        # Many different destinations on same port (horizontal scan)
        port_dsts = defaultdict(set)
        for dst, port in targets:
            port_dsts[port].add(dst)

        for port, dsts in port_dsts.items():
            if len(dsts) > 15:
                findings.append(finding(
                    "horizontal_scan_detected",
                    "high",
                    "Possible horizontal scan: {} connected to {} hosts on port {}".format(
                        src, len(dsts), port),
                    {"src": src, "port": port, "host_count": len(dsts),
                     "sample_hosts": sorted(list(dsts))[:10]},
                    "T1046 (Network Service Discovery)",
                    "Check for worm-like propagation, review source host for compromise."
                ))

    return findings


def detect_tor_proxy(connections):
    """T1090.003 - Tor/proxy usage detection."""
    findings = []
    for c in connections:
        dst = c.get("dst_ip", "")
        dp = c.get("dst_port")

        if is_tor_range(dst):
            findings.append(finding(
                "tor_connection",
                "high",
                "Connection to known Tor relay/entry node IP range",
                {"src": c.get("src_ip"), "dst": dst, "dst_port": dp},
                "T1090.003 (Multi-hop Proxy / Tor)",
                "Investigate host for Tor browser/tools, review data exfiltration risk."
            ))

        if dp in SOCKS_PORTS:
            findings.append(finding(
                "socks_proxy_connection",
                "medium",
                "Connection to SOCKS proxy port {} - possible proxy/Tor usage".format(dp),
                {"src": c.get("src_ip"), "dst": dst, "dst_port": dp},
                "T1090 (Proxy) / T1090.003 (Multi-hop Proxy)",
                "Check if SOCKS proxy is authorized, review for anonymization tools."
            ))

    return findings


def detect_protocol_anomalies(connections):
    """T1571 / T1001 - Protocol on unexpected ports."""
    findings = []
    for c in connections:
        proto = (c.get("protocol") or "").lower()
        dp = c.get("dst_port")
        domain = c.get("domain") or c.get("http_host")

        # HTTP traffic on non-standard ports
        if domain and dp and dp not in STANDARD_HTTP and proto in ("tcp", "http"):
            findings.append(finding(
                "http_non_standard_port",
                "medium",
                "HTTP-like traffic (domain: {}) on non-standard port {}".format(domain, dp),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"),
                 "port": dp, "domain": domain},
                "T1571 (Non-Standard Port)",
                "Verify application legitimacy, check for C2 using HTTP on unusual ports."
            ))

        # DNS on non-53 ports
        if c.get("dns_query") and dp and dp != DNS_PORT:
            findings.append(finding(
                "dns_non_standard_port",
                "high",
                "DNS query on non-standard port {} (query: {})".format(
                    dp, c.get("dns_query")),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"),
                 "port": dp, "query": c.get("dns_query")},
                "T1571 (Non-Standard Port) / T1071.004 (DNS)",
                "Investigate DNS-over-HTTPS/TLS or DNS tunneling tool usage."
            ))

    return findings


def detect_long_connections(connections):
    """T1573 / T1071 - Long-duration connections suggesting C2."""
    findings = []
    for c in connections:
        dur = c.get("duration")
        dst = c.get("dst_ip", "")
        if dur and dur > 86400 and not is_private(dst):  # >24 hours
            findings.append(finding(
                "long_duration_connection",
                "medium",
                "Very long connection ({:.1f} hours) to external host".format(dur / 3600),
                {"src": c.get("src_ip"), "dst": dst,
                 "dst_port": c.get("dst_port"),
                 "duration_hours": round(dur / 3600, 1)},
                "T1573 (Encrypted Channel) / T1071 (Application Layer Protocol)",
                "Investigate purpose of persistent connection, check for C2 or tunneling."
            ))
    return findings


def detect_connection_spikes(connections):
    """T1041 / T1071 - Sudden spikes in outbound connections."""
    findings = []
    ts_conns = [c for c in connections if c.get("_ts")]
    if len(ts_conns) < 20:
        return findings

    # Bucket by hour
    hourly = Counter()
    for c in ts_conns:
        hour_key = c["_ts"].strftime("%Y-%m-%d %H:00")
        hourly[hour_key] += 1

    if not hourly:
        return findings

    counts = list(hourly.values())
    mean_c = sum(counts) / len(counts)
    if mean_c < 1:
        return findings
    std_c = math.sqrt(sum((x - mean_c) ** 2 for x in counts) / len(counts)) if len(counts) > 1 else 0

    for hour, count in hourly.items():
        if std_c > 0 and (count - mean_c) / std_c > 3:
            findings.append(finding(
                "connection_spike",
                "medium",
                "Connection spike at {} ({} connections, mean={:.0f}, "
                "{:.1f} std devs above mean)".format(
                    hour, count, mean_c, (count - mean_c) / std_c),
                {"hour": hour, "count": count, "mean": round(mean_c, 1),
                 "z_score": round((count - mean_c) / std_c, 2)},
                "T1041 (Exfiltration Over C2) / T1071 (Application Layer Protocol)",
                "Correlate spike with process and user activity."
            ))

    return findings


def detect_rare_geo(connections):
    """T1583/T1584 - Connections to unusual geo-destinations."""
    findings = []
    for c in connections:
        dst = c.get("dst_ip", "")
        tag = rare_geo_tag(dst)
        if tag and not is_private(dst):
            findings.append(finding(
                "rare_geo_destination",
                "medium",
                "Connection to IP range associated with uncommon/risky geo ({})".format(tag),
                {"src": c.get("src_ip"), "dst": dst, "geo_tag": tag,
                 "dst_port": c.get("dst_port")},
                "T1583 (Acquire Infrastructure) / T1590 (Gather Victim Network Information)",
                "Verify destination is business-justified, check IP reputation."
            ))
    return findings


def detect_encrypted_unexpected(connections):
    """T1573 - Encrypted channels on unexpected ports."""
    findings = []
    for c in connections:
        sni = c.get("tls_sni")
        dp = c.get("dst_port")
        if sni and dp and dp not in (443, 8443, 993, 995, 465, 587, 636, 989, 990):
            findings.append(finding(
                "encrypted_unexpected_port",
                "medium",
                "TLS/encrypted connection (SNI: {}) on unexpected port {}".format(sni, dp),
                {"src": c.get("src_ip"), "dst": c.get("dst_ip"),
                 "port": dp, "tls_sni": sni},
                "T1573 (Encrypted Channel)",
                "Investigate application using encryption on non-standard port, "
                "check for C2 tunneling."
            ))
    return findings


def detect_nonstandard_dns(connections):
    """T1583.002 - Queries to non-corporate/non-standard DNS resolvers."""
    findings = []
    # Standard public DNS servers (not suspicious by themselves but queries
    # to truly unusual resolvers are)
    standard_dns = {
        "8.8.8.8", "8.8.4.4",          # Google
        "1.1.1.1", "1.0.0.1",          # Cloudflare
        "9.9.9.9", "149.112.112.112",  # Quad9
        "208.67.222.222", "208.67.220.220",  # OpenDNS
    }

    dns_conns = [c for c in connections
                 if c.get("dst_port") == DNS_PORT or c.get("dns_query")]

    # Find DNS queries going to non-private, non-standard-public resolvers
    non_standard = defaultdict(int)
    for c in dns_conns:
        dst = c.get("dst_ip", "")
        if dst and not is_private(dst) and dst not in standard_dns:
            non_standard[(c.get("src_ip"), dst)] += 1

    for (src, dst), count in non_standard.items():
        if count >= 5:
            findings.append(finding(
                "nonstandard_dns_resolver",
                "medium",
                "DNS queries ({}) sent to non-standard resolver {}".format(count, dst),
                {"src": src, "resolver": dst, "query_count": count},
                "T1583.002 (DNS Server) / T1071.004 (DNS)",
                "Verify if this DNS resolver is authorized, check for DNS hijacking "
                "or tunneling infrastructure."
            ))

    return findings

# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

ALL_RULES = [
    detect_beaconing,
    detect_dns_tunneling,
    detect_suspicious_ports,
    detect_data_exfiltration,
    detect_icmp_anomalies,
    detect_domain_fronting,
    detect_lateral_movement_net,
    detect_port_scanning,
    detect_tor_proxy,
    detect_protocol_anomalies,
    detect_long_connections,
    detect_connection_spikes,
    detect_rare_geo,
    detect_encrypted_unexpected,
    detect_nonstandard_dns,
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def analyze(connections):
    all_findings = []
    for rule_fn in ALL_RULES:
        try:
            results = rule_fn(connections)
            all_findings.extend(results)
        except Exception as e:
            all_findings.append(finding(
                "rule_error",
                "info",
                "Rule {} raised an error: {}".format(rule_fn.__name__, e),
                {"rule": rule_fn.__name__, "error": str(e)},
                "N/A",
                "Review rule implementation."
            ))
    # Sort by severity
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))
    return all_findings


def print_findings(findings, output_format="text"):
    if output_format == "json":
        print(json.dumps(findings, indent=2, default=str))
        return

    if not findings:
        print("[*] No anomalies detected.")
        return

    sev_counts = Counter(f["severity"] for f in findings)
    print("=" * 78)
    print("NETWORK ANOMALY DETECTION REPORT")
    print("=" * 78)
    print("Total findings: {}  (critical={}, high={}, medium={}, low={}, info={})".format(
        len(findings),
        sev_counts.get("critical", 0), sev_counts.get("high", 0),
        sev_counts.get("medium", 0), sev_counts.get("low", 0),
        sev_counts.get("info", 0)))
    print("-" * 78)

    for i, f in enumerate(findings, 1):
        sev = f["severity"].upper()
        tag = {"CRITICAL": "[!!!]", "HIGH": "[!! ]", "MEDIUM": "[ ! ]",
               "LOW": "[ . ]", "INFO": "[ i ]"}.get(sev, "[   ]")
        print("\n{} #{} [{}] {} - ATT&CK: {}".format(
            tag, i, sev, f["rule_name"], f["attack_technique"]))
        print("    {}".format(f["description"]))
        print("    Evidence: {}".format(json.dumps(f["evidence"], default=str)))
        print("    Action: {}".format(f["recommended_action"]))

    print("\n" + "=" * 78)

# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def run_selftest():
    print("[selftest] Building synthetic connection data with known anomalies...")
    connections = []

    # 1. Beaconing: 20 connections at ~60s intervals
    base_ts = datetime(2024, 6, 15, 10, 0, 0)
    for i in range(20):
        connections.append({
            "src_ip": "192.168.1.50", "dst_ip": "203.0.113.99",
            "dst_port": 443, "protocol": "tcp",
            "timestamp": (base_ts + timedelta(seconds=60 * i + (i % 3))).isoformat(),
            "_ts": base_ts + timedelta(seconds=60 * i + (i % 3)),
            "bytes_sent": 512, "bytes_recv": 1024, "duration": 2,
        })

    # 2. DNS tunneling: long subdomain + high entropy
    connections.append({
        "src_ip": "192.168.1.50",
        "dns_query": "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsby5leGFt.evil.com",
        "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "udp",
        "_ts": None,
    })
    connections.append({
        "src_ip": "192.168.1.50", "dns_query": "x8k3mz9q4p2w7r.tunnel.bad.net",
        "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": "udp",
        "_ts": None,
    })

    # 3. Suspicious C2 port
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "45.33.32.100",
        "dst_port": 4444, "protocol": "tcp",
        "_ts": None,
    })

    # 4. Large outbound transfer (exfiltration)
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "104.20.0.1",
        "dst_port": 443, "protocol": "tcp",
        "bytes_sent": 50_000_000, "bytes_recv": 1000,
        "_ts": None,
    })

    # 5. ICMP large packet
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "10.0.0.1",
        "protocol": "icmp", "icmp_size": 1400,
        "_ts": None,
    })

    # 6. Domain fronting
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "151.101.1.69",
        "dst_port": 443, "protocol": "tcp",
        "tls_sni": "cdn.microsoft.com", "http_host": "evil-c2.attacker.com",
        "_ts": None,
    })

    # 7. Lateral movement SMB
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "192.168.1.100",
        "dst_port": 445, "protocol": "tcp",
        "_ts": None,
    })

    # 8. Port scan: 25 ports on same dest
    for p in range(1, 26):
        connections.append({
            "src_ip": "192.168.1.50", "dst_ip": "192.168.1.200",
            "dst_port": p * 100, "protocol": "tcp",
            "_ts": None,
        })

    # 9. Tor range
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "185.220.100.10",
        "dst_port": 9001, "protocol": "tcp",
        "_ts": None,
    })

    # 10. DNS on non-standard port
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "1.1.1.1",
        "dst_port": 5353, "protocol": "udp",
        "dns_query": "test.example.com",
        "_ts": None,
    })

    # 11. Long connection
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "198.51.100.5",
        "dst_port": 8443, "protocol": "tcp",
        "duration": 100000,
        "_ts": None,
    })

    # 12. Encrypted on unexpected port
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "10.10.10.10",
        "dst_port": 8888, "protocol": "tcp",
        "tls_sni": "secret.tunnel.io",
        "_ts": None,
    })

    # 13. Non-standard DNS resolver
    for _ in range(10):
        connections.append({
            "src_ip": "192.168.1.50", "dst_ip": "45.90.28.100",
            "dst_port": 53, "protocol": "udp",
            "dns_query": "lookup.example.com",
            "_ts": None,
        })

    # 14. Rare geo destination
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "5.61.10.20",
        "dst_port": 443, "protocol": "tcp",
        "_ts": None,
    })

    # 15. Lateral WinRM
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "192.168.1.101",
        "dst_port": 5985, "protocol": "tcp",
        "_ts": None,
    })

    # 16. SOCKS proxy port
    connections.append({
        "src_ip": "192.168.1.50", "dst_ip": "104.20.0.2",
        "dst_port": 9050, "protocol": "tcp",
        "_ts": None,
    })

    # Run analysis
    findings = analyze(connections)

    # Verify expected rules fired
    rule_names = set(f["rule_name"] for f in findings)

    expected = [
        "beaconing_detected",
        "dns_long_subdomain",
        "suspicious_c2_port",
        "large_outbound_transfer",
        "icmp_large_packet",
        "domain_fronting",
        "lateral_smb",
        "port_scan_detected",
        "tor_connection",
        "dns_non_standard_port",
        "long_duration_connection",
        "encrypted_unexpected_port",
        "nonstandard_dns_resolver",
        "rare_geo_destination",
        "lateral_winrm",
        "socks_proxy_connection",
    ]

    missing = []
    for r in expected:
        if r not in rule_names:
            missing.append(r)

    if missing:
        print("[FAIL] Missing expected detections: {}".format(", ".join(missing)))
        print("[DEBUG] Fired rules: {}".format(sorted(rule_names)))
        sys.exit(1)

    # Verify severity ordering
    for i in range(len(findings) - 1):
        a = SEVERITY_ORDER.get(findings[i]["severity"], 99)
        b = SEVERITY_ORDER.get(findings[i + 1]["severity"], 99)
        assert a <= b, "Findings not sorted by severity at index {}".format(i)

    # Verify all findings have required keys
    required_keys = {"rule_name", "severity", "description", "evidence",
                     "attack_technique", "recommended_action"}
    for f in findings:
        missing_keys = required_keys - set(f.keys())
        assert not missing_keys, "Finding missing keys: {}".format(missing_keys)

    # Verify severities are valid
    for f in findings:
        assert f["severity"] in SEVERITY_ORDER, \
            "Invalid severity: {}".format(f["severity"])

    # Verify attack technique is non-empty
    for f in findings:
        assert f["attack_technique"], "Empty ATT&CK technique in finding"

    # Test parsers
    csv_text = "src_ip,dst_ip,dst_port,protocol,bytes_sent\n192.168.1.1,10.0.0.1,80,tcp,100\n"
    csv_rows = parse_csv_input(csv_text)
    assert len(csv_rows) == 1, "CSV parser failed"
    assert csv_rows[0]["src_ip"] == "192.168.1.1"

    json_text = json.dumps([{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443}])
    json_rows = parse_json_input(json_text)
    assert len(json_rows) == 1, "JSON parser failed"

    netstat_text = "tcp  192.168.1.1:12345  10.0.0.1:443  ESTABLISHED\n"
    net_rows = parse_netstat_input(netstat_text)
    assert len(net_rows) == 1, "Netstat parser failed"
    assert net_rows[0]["src_ip"] == "192.168.1.1"
    assert net_rows[0]["dst_port"] == 443

    # Test entropy
    assert shannon_entropy("aaaa") < 0.01, "Entropy for uniform string should be ~0"
    assert shannon_entropy("abcdefgh") > 2.5, "Entropy for varied string should be high"
    assert shannon_entropy("") == 0.0, "Entropy for empty string should be 0"

    # Test IP classification
    assert is_private("192.168.1.1") is True
    assert is_private("8.8.8.8") is False
    assert is_tor_range("185.220.100.5") is True
    assert is_tor_range("1.2.3.4") is False

    print("[selftest] {} findings generated, {} unique rules fired".format(
        len(findings), len(rule_names)))
    print("[selftest] All {} expected detections verified".format(len(expected)))
    assert _parse_ts("1767225600.5") == datetime(2026, 1, 1, 0, 0, 0, 500000)
    assert _parse_ts("2026-01-01T02:00:00+02:00") == datetime(2026, 1, 1)
    assert parse_netstat_input("tcp 0 0 10.0.0.5:5000 203.0.113.9:4444 ESTABLISHED")[0]["dst_port"] == 4444
    assert not detect_domain_fronting([{"tls_sni": "a.example", "http_host": "a.example:443"}])
    print("SELFTEST OK")
    sys.exit(0)

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Network anomaly detector - ATT&CK C2/Exfil/Lateral indicators")
    parser.add_argument("--input", "-i", help="Input file (CSV/JSON/netstat)")
    parser.add_argument("--format", "-f", choices=["csv", "json", "netstat"],
                        default=None, help="Input format (auto-detected if omitted)")
    parser.add_argument("--output", "-o", choices=["text", "json"],
                        default="text", help="Output format")
    parser.add_argument("--selftest", action="store_true",
                        help="Run self-test with synthetic data")
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return

    if args.input:
        with open(args.input, "r", encoding="utf-8") as fh:
            raw = fh.read()
    else:
        raw = sys.stdin.read()

    if not raw.strip():
        print("[!] No input data provided.", file=sys.stderr)
        sys.exit(1)

    # Auto-detect format
    fmt = args.format
    if not fmt:
        stripped = raw.strip()
        if stripped.startswith("[") or stripped.startswith("{"):
            fmt = "json"
        elif "," in stripped.split("\n")[0] and not stripped.startswith("tcp"):
            fmt = "csv"
        else:
            fmt = "netstat"

    if fmt == "csv":
        connections = parse_csv_input(raw)
    elif fmt == "json":
        connections = parse_json_input(raw)
    else:
        connections = parse_netstat_input(raw)

    if not connections:
        print("[!] No connections parsed from input.", file=sys.stderr)
        sys.exit(1)

    print("[*] Parsed {} connections, running {} detection rules...".format(
        len(connections), len(ALL_RULES)), file=sys.stderr)

    findings = analyze(connections)
    print_findings(findings, args.output)


if __name__ == "__main__":
    main()
