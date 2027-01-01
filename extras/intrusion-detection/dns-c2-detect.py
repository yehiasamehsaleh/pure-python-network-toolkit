#!/usr/bin/env python3
"""dns-c2-detect.py - Detect DNS-based C2 / tunneling / exfil / beaconing.

Parses Zeek dns.log (TSV), Suricata EVE JSON, or generic CSV (ts,query,qtype).
Auto-detects format. Stdlib only (no numpy/sklearn/tldextract).

Analyses per query:
  - Shannon entropy of the longest subdomain label (pure-python log2)
  - Subdomain length and digit/consonant ratio
  - English-bigram DGA score (Norvig-style embedded table)
  - Known C2 tool regex signatures (Iodine, dnscat2, dns2tcp, Cobalt Strike, Sliver)

Aggregate analyses:
  - Beaconing: CV of inter-arrival intervals per domain
  - Exfil volume: total subdomain bytes per base domain

Usage:
    python dns-c2-detect.py --file dns.log
    python dns-c2-detect.py --file eve.json --format suricata
    python dns-c2-detect.py --file queries.csv --format csv --json
    python dns-c2-detect.py --selftest

  Domain-NAME risk scoring (no capture needed - score a domain string + optional
  WHOIS/telemetry for TLD abuse, typosquat/typo-DGA, and the strategically-aged signal):
    python dns-c2-detect.py --domain micr0soft-login.tk
    python dns-c2-detect.py --domains domains.txt --json
    python dns-c2-detect.py --domain aged.example --age-days 900 --dormant-days 300 --spike 9
"""

import argparse
import csv
import io
import json
import math
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime


# ---------------------------------------------------------------------------
# Pure-python math helpers
# ---------------------------------------------------------------------------

def _log2(x):
    """log base 2 via stdlib math.log."""
    if x <= 0:
        return 0.0
    return math.log(x) / math.log(2)


def shannon_entropy(data):
    """Shannon entropy in bits/char for a string."""
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * _log2(c / n) for c in counts.values())


def _mean(vals):
    if not vals:
        return 0.0
    return sum(vals) / len(vals)


def _stdev_pop(vals):
    """Population standard deviation (no Bessel correction)."""
    if len(vals) < 2:
        return 0.0
    m = _mean(vals)
    return math.sqrt(sum((v - m) ** 2 for v in vals) / len(vals))


def _cv(vals):
    """Coefficient of variation = stdev / mean.  Returns float('inf') when mean==0."""
    m = _mean(vals)
    if m == 0:
        return float("inf")
    return _stdev_pop(vals) / m


# ---------------------------------------------------------------------------
# English bigram table (Norvig-style, top ~50)
# ---------------------------------------------------------------------------

ENGLISH_BIGRAMS = {
    "th": 0.0356, "he": 0.0307, "in": 0.0243, "er": 0.0205,
    "an": 0.0199, "re": 0.0185, "on": 0.0176, "at": 0.0149,
    "en": 0.0145, "nd": 0.0135, "ti": 0.0134, "es": 0.0134,
    "or": 0.0128, "te": 0.0120, "of": 0.0117, "ed": 0.0117,
    "is": 0.0113, "it": 0.0112, "al": 0.0109, "ar": 0.0107,
    "st": 0.0105, "to": 0.0104, "nt": 0.0104, "ng": 0.0095,
    "se": 0.0093, "ha": 0.0093, "as": 0.0087, "ou": 0.0087,
    "io": 0.0083, "le": 0.0083, "ve": 0.0083, "co": 0.0079,
    "me": 0.0079, "de": 0.0076, "hi": 0.0076, "ri": 0.0073,
    "ro": 0.0073, "ic": 0.0070, "ne": 0.0069, "ea": 0.0069,
    "ra": 0.0062, "ce": 0.0065, "li": 0.0062, "ch": 0.0060,
    "ll": 0.0058, "be": 0.0058, "ma": 0.0057, "si": 0.0055,
    "om": 0.0055, "ur": 0.0054,
}


def bigram_dga_score(label):
    """Mean English-bigram frequency for label.  Low = likely DGA/random."""
    label = label.lower()
    if len(label) < 2:
        return 0.0
    bigrams = [label[i:i + 2] for i in range(len(label) - 1)]
    return sum(ENGLISH_BIGRAMS.get(bg, 0.0) for bg in bigrams) / len(bigrams)


# ---------------------------------------------------------------------------
# Tool signatures: regex + entropy range + expected qtypes
# ---------------------------------------------------------------------------

TOOL_SIGNATURES = {
    "iodine": {
        "pattern": re.compile(r"^[a-z0-9]{1,4}\.[a-z0-9]{10,}", re.IGNORECASE),
        "qtypes": {"TXT", "NULL"},
        "entropy_min": 3.5,
        "entropy_max": 4.5,
        "description": "Iodine DNS tunnel (IPv4-over-DNS)",
    },
    "dnscat2": {
        "pattern": re.compile(r"^[0-9a-f]{16,}", re.IGNORECASE),
        "qtypes": {"CNAME", "TXT", "MX"},
        "entropy_min": 3.2,
        "entropy_max": 4.5,
        "description": "dnscat2 encrypted C2 channel",
    },
    "dns2tcp": {
        "pattern": re.compile(r"^[a-z0-9+/]{20,}", re.IGNORECASE),
        "qtypes": {"KEY", "TXT"},
        "entropy_min": 3.5,
        "entropy_max": 4.2,
        "description": "dns2tcp TCP-over-DNS tunnel",
    },
    "cobalt_strike_dns": {
        "pattern": re.compile(r"^[a-f0-9]{2}\.", re.IGNORECASE),
        "qtypes": {"A", "AAAA"},
        "entropy_min": 0.0,  # short 2-char hex label has inherently low entropy
        "entropy_max": 4.0,
        "description": "Cobalt Strike DNS beacon",
    },
    "sliver": {
        "pattern": re.compile(r"^_[a-z0-9]{8,}\._tcp\.", re.IGNORECASE),
        "qtypes": {"TXT", "SRV"},
        "entropy_min": 3.0,
        "entropy_max": 4.5,
        "description": "Sliver C2 DNS implant",
    },
}


# ---------------------------------------------------------------------------
# Whitelist for FP reduction
# ---------------------------------------------------------------------------

WHITELIST_SUFFIXES = [
    ".akamaiedge.net",
    ".akadns.net",
    ".cloudfront.net",
    ".googleapis.com",
    ".windows.net",
    ".1e100.net",
    ".azure-dns.com",
    ".azure-dns.net",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".gstatic.com",
    ".amazonaws.com",
    ".azureedge.net",
    ".trafficmanager.net",
    ".windowsupdate.com",
    ".microsoft.com",
    ".office365.com",
    ".office.com",
    ".live.com",
    ".outlook.com",
    ".google.com",
    ".apple.com",
    ".icloud.com",
    "._domainkey.",
    "._dmarc.",
    "._spf.",
]


def _is_whitelisted(fqdn):
    low = fqdn.lower().rstrip(".")
    for suffix in WHITELIST_SUFFIXES:
        if suffix.startswith("._"):  # a mail record label anywhere in the name
            if suffix in "." + low + ".":
                return True
            continue
        suffix = suffix.lower().strip(".")
        # the domain itself or a name below it; google.com.evil.example only contains the text
        if low == suffix or low.endswith("." + suffix):
            return True
    return False


# ---------------------------------------------------------------------------
# Domain decomposition (stdlib, no tldextract)
# ---------------------------------------------------------------------------

_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}


def _extract_parts(fqdn):
    """Return (longest_subdomain_label, subdomain_flat, base_domain).

    Simple heuristic: the last two dot-separated labels form the base domain;
    everything before them is subdomain territory.  Good enough for detection
    (tldextract would be better for real TLDs, but we are stdlib-only).
    """
    fqdn = fqdn.lower().rstrip(".")
    parts = fqdn.split(".")
    keep = 2
    if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        keep = 3  # example.co.uk
    if len(parts) <= keep:
        return "", "", fqdn
    sub_labels = parts[:-keep]
    base = ".".join(parts[-keep:])
    flat = "".join(sub_labels)
    longest = max(sub_labels, key=len) if sub_labels else ""
    return longest, flat, base


# ---------------------------------------------------------------------------
# Timestamp parsing
# ---------------------------------------------------------------------------

_TS_FMTS = [
    "%Y-%m-%dT%H:%M:%S.%fZ",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
]


def _parse_ts(raw):
    """Return epoch float from various timestamp representations."""
    if not raw or raw == "-":
        return None
    # Zeek epoch float
    try:
        return float(raw)
    except (ValueError, TypeError):
        pass
    for fmt in _TS_FMTS:
        try:
            dt = datetime.strptime(raw, fmt)
            return dt.timestamp()
        except (ValueError, TypeError):
            continue
    return None


# ---------------------------------------------------------------------------
# Log parsers
# ---------------------------------------------------------------------------

def _detect_format(filepath):
    """Auto-detect log format by peeking at the first few lines."""
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#separator") or stripped.startswith("#fields"):
                return "zeek"
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    if "event_type" in obj:
                        return "suricata"
                except json.JSONDecodeError:
                    pass
            # If it looks like a header row with commas
            low = stripped.lower()
            if "," in low and ("query" in low or "qtype" in low or "domain" in low):
                return "csv"
            # Zeek TSV without preamble (rare but possible)
            if "\t" in stripped and not stripped.startswith("#"):
                return "zeek"
            break
    return "csv"  # fallback


def parse_zeek(filepath):
    """Parse Zeek dns.log (TSV with #fields header)."""
    records = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        headers = None
        for line in fh:
            line = line.rstrip("\n\r")
            if line.startswith("#fields"):
                headers = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line:
                continue
            fields = line.split("\t")
            if headers and len(fields) >= len(headers):
                rec = dict(zip(headers, fields))
            elif len(fields) >= 10:
                rec = {
                    "ts": fields[0],
                    "query": fields[9] if len(fields) > 9 else "",
                    "qtype_name": fields[13] if len(fields) > 13 else "",
                }
            else:
                continue
            q = rec.get("query", "")
            if q and q != "-":
                records.append({
                    "ts": rec.get("ts", ""),
                    "query": q,
                    "qtype": rec.get("qtype_name", rec.get("qtype", "")),
                })
    return records


def parse_suricata(filepath):
    """Parse Suricata EVE JSON (one JSON object per line, event_type==dns)."""
    records = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("event_type") != "dns":
                continue
            dns = obj.get("dns", {})
            if dns.get("type") in ("answer", "response"):
                continue  # the question has its own event; counting both hides a regular interval
            q = dns.get("rrname", dns.get("query", ""))
            if not q and isinstance(dns.get("queries"), list) and dns["queries"]:  # newer EVE layout
                dns = dns["queries"][0]
                q = dns.get("rrname", "")
            if isinstance(q, str) and q:
                records.append({
                    "ts": obj.get("timestamp", ""),
                    "query": q,
                    "qtype": str(dns.get("rrtype", dns.get("type", ""))),
                })
    return records


def parse_csv_dns(filepath):
    """Parse generic CSV with ts,query,qtype columns (flexible header names)."""
    records = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            q = row.get("query", row.get("domain", row.get("qname", "")))
            if q:
                records.append({
                    "ts": row.get("ts", row.get("timestamp", "")),
                    "query": q,
                    "qtype": row.get("qtype", row.get("type", row.get("qtype_name", ""))),
                })
    return records


def load_records(filepath, fmt):
    """Load DNS query records from a log file."""
    if fmt == "auto":
        fmt = _detect_format(filepath)
    parsers = {"zeek": parse_zeek, "suricata": parse_suricata, "csv": parse_csv_dns}
    parser = parsers.get(fmt)
    if parser is None:
        print(f"[!] Unknown format: {fmt}", file=sys.stderr)
        sys.exit(1)
    return parser(filepath), fmt


# ---------------------------------------------------------------------------
# Per-query analysis
# ---------------------------------------------------------------------------

def analyze_query(fqdn, qtype):
    """Analyze a single FQDN. Returns a list of finding dicts (may be empty)."""
    if _is_whitelisted(fqdn):
        return []

    longest_label, sub_flat, base = _extract_parts(fqdn)
    if not longest_label:
        return []

    findings = []

    ent = shannon_entropy(longest_label)
    label_len = len(longest_label)
    sub_len = len(sub_flat)

    # digit / consonant ratio on the longest label
    digits = sum(1 for c in longest_label if c.isdigit())
    consonants = sum(1 for c in longest_label if c.lower() in "bcdfghjklmnpqrstvwxyz")
    alpha = sum(1 for c in longest_label if c.isalpha())
    digit_ratio = digits / label_len if label_len else 0
    consonant_ratio = consonants / alpha if alpha else 0

    bg_score = bigram_dga_score(longest_label)

    qtype_up = qtype.upper() if qtype else ""

    # --- tool-signature matching ---
    for tool_name, sig in TOOL_SIGNATURES.items():
        # Match the regex against the subdomain portion of the FQDN
        # (everything before the base domain), with a trailing dot to
        # represent the label boundary so patterns like ^[a-f0-9]{2}\. work.
        sub_portion = fqdn.lower().rstrip(".")
        # strip the base domain to get subdomain text for matching
        if base and sub_portion.endswith("." + base):
            sub_portion = sub_portion[: -(len(base) + 1)]
        if not sub_portion:
            continue
        # append dot to represent the label boundary to the base domain
        sub_with_dot = sub_portion + "."

        if sig["pattern"].search(sub_with_dot):
            # qtype check: if we know the qtype, verify it matches
            qtype_match = (not qtype_up) or (qtype_up in sig["qtypes"])
            ent_match = sig["entropy_min"] <= ent <= sig["entropy_max"] or ent > sig["entropy_max"]
            if qtype_match and ent_match:
                findings.append({
                    "type": "tool-signature",
                    "query": fqdn,
                    "domain": base,
                    "tool": tool_name,
                    "score": round(ent, 4),
                    "evidence": (
                        f"regex={sig['pattern'].pattern}, "
                        f"entropy={ent:.3f}, qtype={qtype_up or '?'}, "
                        f"desc={sig['description']}"
                    ),
                })
                break  # one tool match per query

    # --- high entropy ---
    if ent > 3.5 and label_len >= 10:
        findings.append({
            "type": "high-entropy",
            "query": fqdn,
            "domain": base,
            "score": round(ent, 4),
            "evidence": (
                f"entropy={ent:.3f}, label_len={label_len}, "
                f"digit_ratio={digit_ratio:.2f}, consonant_ratio={consonant_ratio:.2f}"
            ),
        })

    # --- DGA score ---
    if bg_score < 0.002 and label_len >= 6 and ent > 2.5:
        findings.append({
            "type": "dga",
            "query": fqdn,
            "domain": base,
            "score": round(bg_score, 6),
            "evidence": (
                f"bigram_score={bg_score:.6f}, entropy={ent:.3f}, "
                f"label_len={label_len}"
            ),
        })

    return findings


# ---------------------------------------------------------------------------
# Beaconing detection
# ---------------------------------------------------------------------------

def detect_beacons(records, cv_threshold=0.20):
    """Group by base domain, compute inter-arrival CV, flag periodic beacons."""
    groups = defaultdict(list)
    for rec in records:
        fqdn = rec["query"].lower().rstrip(".")
        if _is_whitelisted(fqdn):
            continue
        ts = _parse_ts(rec.get("ts", ""))
        if ts is None:
            continue
        _, _, base = _extract_parts(fqdn)
        groups[base].append(ts)

    findings = []
    for domain, ts_list in groups.items():
        if len(ts_list) < 5:
            continue
        ts_list.sort()
        intervals = [ts_list[i + 1] - ts_list[i] for i in range(len(ts_list) - 1)]
        intervals = [iv for iv in intervals if iv > 0]
        if len(intervals) < 4:
            continue

        mean_iv = _mean(intervals)
        if mean_iv < 1.0:
            continue  # sub-second is likely DNS caching
        sd = _stdev_pop(intervals)
        cv_val = sd / mean_iv if mean_iv > 0 else float("inf")

        if cv_val < cv_threshold:
            findings.append({
                "type": "beacon",
                "domain": domain,
                "query": f"*.{domain}",
                "score": round(cv_val, 6),
                "evidence": (
                    f"count={len(ts_list)}, mean_interval={mean_iv:.2f}s, "
                    f"stdev={sd:.2f}s, CV={cv_val:.4f}"
                ),
            })

    return findings


# ---------------------------------------------------------------------------
# Exfil-volume detection
# ---------------------------------------------------------------------------

def detect_exfil_volume(records, byte_threshold=5000):
    """Flag domains receiving a large total volume of subdomain bytes."""
    domain_bytes = defaultdict(int)
    domain_count = defaultdict(int)
    for rec in records:
        fqdn = rec["query"].lower().rstrip(".")
        if _is_whitelisted(fqdn):
            continue
        _, sub_flat, base = _extract_parts(fqdn)
        domain_bytes[base] += len(sub_flat)
        domain_count[base] += 1

    findings = []
    for domain, total in domain_bytes.items():
        if total >= byte_threshold and domain_count[domain] >= 10:
            findings.append({
                "type": "exfil-volume",
                "domain": domain,
                "query": f"*.{domain}",
                "score": total,
                "evidence": (
                    f"total_subdomain_bytes={total}, "
                    f"query_count={domain_count[domain]}"
                ),
            })
    return findings


# ---------------------------------------------------------------------------
# Domain-NAME risk scoring (net-new): TLD-abuse, typosquat / typo-DGA, and the
# strategically-aged-domain signal. Complements the DNS-LOG detectors above -
# these score a domain STRING (+ optional WHOIS/telemetry) rather than a capture,
# so they run with no pcap/log (e.g. over a newly-observed-domain feed).
# ---------------------------------------------------------------------------

# Abuse-weighted TLDs (heuristic 0..1): Freenom free TLDs + cheap gTLDs that
# dominate malicious registrations. Not exhaustive; tune to your own telemetry.
HIGH_ABUSE_TLDS = {
    "tk": 0.85, "ml": 0.85, "ga": 0.85, "cf": 0.85, "gq": 0.85,   # Freenom (free)
    "zw": 0.85, "top": 0.60, "xyz": 0.50, "icu": 0.60, "cyou": 0.65,
    "sbs": 0.65, "cfd": 0.60, "quest": 0.60, "monster": 0.60, "surf": 0.60,
    "rest": 0.50, "club": 0.50, "online": 0.50, "buzz": 0.50, "work": 0.50,
    "country": 0.60, "kim": 0.50, "fit": 0.50, "bar": 0.50, "wang": 0.60,
    "loan": 0.70, "men": 0.65, "gdn": 0.60, "download": 0.60, "stream": 0.55,
    "review": 0.55,
}

# Brand / high-value keywords that typosquats imitate (>=4 chars). Override with
# --brands <wordlist>. Lowercase, no TLD.
DEFAULT_BRANDS = [
    "google", "microsoft", "apple", "amazon", "paypal", "facebook", "netflix",
    "office", "outlook", "windows", "login", "secure", "account", "update",
    "support", "verify", "signin", "bank", "wallet", "coinbase", "binance",
    "instagram", "whatsapp", "linkedin", "dropbox", "github", "chase",
    "wellsfargo", "amex", "icloud", "steam", "discord", "twitter", "youtube",
]

# Common digit/symbol-for-letter homoglyph swaps used in squats.
_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                            "7": "t", "8": "b", "9": "g", "$": "s", "@": "a"})


def _homoglyph_norm(s):
    return s.translate(_HOMOGLYPH)


def _within_edit1(a, b):
    """True if Damerau-Levenshtein distance(a, b) <= 1 (sub / ins / del / transpose)."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if a == b:
        return True
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if (len(diffs) == 2 and diffs[1] == diffs[0] + 1
                and a[diffs[0]] == b[diffs[0] + 1]
                and a[diffs[0] + 1] == b[diffs[0]]):
            return True
        return False
    # lengths differ by exactly 1 -> test for one insertion/deletion
    if la > lb:
        a, b, la, lb = b, a, lb, la
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            if skipped:
                return False
            skipped = True
            j += 1
    return True


def _f(x):
    """Parse an optional float field (blank / '-' / None -> None)."""
    try:
        return float(x) if x not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def tld_abuse_score(fqdn):
    """Return (tld, weight) for the domain's final label."""
    tld = fqdn.lower().rstrip(".").rsplit(".", 1)[-1]
    return tld, HIGH_ABUSE_TLDS.get(tld, 0.0)


def typosquat_check(sld, brands=None):
    """Return (brand, kind) if the SLD imitates a brand, else None.

    kind: 'homoglyph' (digit/symbol swap re-forms the brand), 'edit1' (one
    insertion/deletion/substitution/transposition - covers the typo-DGA
    "dictionary word minus a char" case), or 'embed' (brand is a token inside a
    multi-token SLD, e.g. login-microsoft). Exact equality to a brand is NOT a
    squat (could be the real owner or an unrelated word).
    """
    brands = brands or DEFAULT_BRANDS
    sld = sld.lower()
    norm = _homoglyph_norm(sld)
    tokens = re.split(r"[-_.]", sld)
    for brand in brands:
        if len(brand) < 4:
            continue
        if sld == brand:
            return None
        if norm == brand and sld != brand:
            return (brand, "homoglyph")
        if _within_edit1(sld, brand) or _within_edit1(norm, brand):
            return (brand, "edit1")
    if len(tokens) > 1:
        for t in tokens:
            if t in brands and sld != t:
                return (t, "embed")
    return None


def score_aged_domain(age_days=None, dormant_days=None, activation_spike=None,
                      subdomain_dga_rate=None):
    """Score the 'strategically aged' signal from optional WHOIS/telemetry.

    The evasion: an OLD domain (beats newly-registered-domain blocks) that was
    DORMANT, then shows a sudden ACTIVATION spike. Returns (score 0..1, reasons).
    """
    score = 0.0
    reasons = []
    if age_days is not None and age_days >= 365:
        score += 0.2
        reasons.append(f"aged>={int(age_days)}d (evades NRD blocks)")
    if dormant_days is not None and dormant_days >= 180:
        score += 0.3
        reasons.append(f"dormant {int(dormant_days)}d before use")
    if activation_spike is not None and activation_spike >= 5.0:
        score += 0.3
        reasons.append(f"activation spike x{activation_spike:g}")
    if subdomain_dga_rate is not None and subdomain_dga_rate > 0.3676:
        score += 0.2
        reasons.append(f"DGA-subdomain rate {subdomain_dga_rate:.2%} (>36.76%)")
    if (age_days and age_days >= 365 and dormant_days and dormant_days >= 180
            and activation_spike and activation_spike >= 5.0):
        score = max(score, 0.9)
        reasons.append("classic strategically-aged pattern (old + dormant + spike)")
    return min(score, 1.0), reasons


def score_domain(fqdn, brands=None, age_days=None, dormant_days=None,
                 activation_spike=None, subdomain_dga_rate=None):
    """Combined domain-NAME risk score (noisy-OR of components). Returns a finding dict."""
    fqdn = fqdn.lower().rstrip(".")
    _, _, base = _extract_parts(fqdn)
    sld = base.split(".")[0] if base else fqdn
    components = {}
    reasons = []

    tld, tld_w = tld_abuse_score(fqdn)
    if tld_w > 0:
        components["tld_abuse"] = tld_w
        reasons.append(f"abuse-prone TLD .{tld} (w={tld_w})")

    squat = typosquat_check(sld, brands)
    if squat:
        components["typosquat"] = 0.8
        reasons.append(f"typosquat of '{squat[0]}' ({squat[1]})")

    ent = shannon_entropy(sld)
    bg = bigram_dga_score(sld)
    if len(sld) >= 8 and bg < 0.002 and ent > 2.5:
        components["name_dga"] = 0.7
        reasons.append(f"DGA-like SLD (bigram={bg:.5f}, entropy={ent:.2f})")

    aged, aged_reasons = score_aged_domain(age_days, dormant_days,
                                           activation_spike, subdomain_dga_rate)
    if aged > 0:
        components["aged"] = round(aged, 3)
        reasons.extend(aged_reasons)

    risk = 1.0
    for v in components.values():
        risk *= (1.0 - min(max(v, 0.0), 1.0))
    risk = round(1.0 - risk, 4)

    return {
        "type": "domain-risk",
        "domain": base,
        "query": fqdn,
        "score": risk,
        "components": components,
        "evidence": "; ".join(reasons) if reasons else "no name-based risk signals",
    }


def run_domain_scoring(args):
    """CLI handler for --domain / --domains (domain-NAME risk scoring)."""
    brands = None
    if getattr(args, "brands", None):
        with open(args.brands, "r", encoding="utf-8", errors="replace") as fh:
            brands = [w.strip().lower() for w in fh if w.strip()]
    findings = []
    if args.domain:
        findings.append(score_domain(
            args.domain, brands=brands, age_days=args.age_days,
            dormant_days=args.dormant_days, activation_spike=args.spike,
            subdomain_dga_rate=args.sub_dga_rate))
    if args.domains:
        with open(args.domains, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.readline()
        if "," in head and "domain" in head.lower():
            with open(args.domains, "r", encoding="utf-8", errors="replace") as fh:
                for row in csv.DictReader(fh):
                    findings.append(score_domain(
                        row.get("domain", ""), brands=brands,
                        age_days=_f(row.get("age_days")),
                        dormant_days=_f(row.get("dormant_days")),
                        activation_spike=_f(row.get("spike")),
                        subdomain_dga_rate=_f(row.get("sub_dga_rate"))))
        else:
            with open(args.domains, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    d = line.strip()
                    if d:
                        findings.append(score_domain(d, brands=brands))
    shown = findings if args.json else [f for f in findings if f["score"] > 0]
    print_findings(shown, as_json=args.json)
    return 0


# ---------------------------------------------------------------------------
# Main analysis pipeline
# ---------------------------------------------------------------------------

def run_analysis(records, cv_threshold=0.20):
    """Run all detections and return a merged list of findings."""
    findings = []

    # Per-query analysis
    for rec in records:
        fqdn = rec.get("query", "")
        qtype = rec.get("qtype", "")
        findings.extend(analyze_query(fqdn, qtype))

    # Aggregate: beaconing
    findings.extend(detect_beacons(records, cv_threshold=cv_threshold))

    # Aggregate: exfil volume
    findings.extend(detect_exfil_volume(records))

    return findings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def print_findings(findings, as_json=False):
    if as_json:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print("[*] No suspicious DNS activity detected.")
            return
        print(f"[*] {len(findings)} finding(s):\n")
        for f in findings:
            print(f"  [{f['type'].upper():>16s}]  domain={f.get('domain','?'):30s}  "
                  f"score={f.get('score','')}  evidence={f.get('evidence','')}")
        print()


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def selftest():
    """Offline self-test with synthetic data and hard assertions."""
    passed = 0
    failed = 0

    def check(cond, label):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print(f"  FAIL: {label}", file=sys.stderr)

    # ---- math helpers ----

    # entropy of "aaaa" should be 0 (one unique symbol)
    check(shannon_entropy("aaaa") == 0.0, "entropy('aaaa') == 0")

    # entropy of "ab" with two equally likely chars = 1.0
    check(abs(shannon_entropy("ab") - 1.0) < 1e-9, "entropy('ab') == 1.0")

    # entropy of "abcd" = 2.0
    check(abs(shannon_entropy("abcd") - 2.0) < 1e-9, "entropy('abcd') == 2.0")

    # empty string
    check(shannon_entropy("") == 0.0, "entropy('') == 0")

    # CV of constant intervals = 0
    check(_cv([60, 60, 60, 60]) == 0.0, "CV of constant intervals == 0")

    # CV of [60, 60, 60, 60, 60] == 0
    check(_cv([60] * 10) == 0.0, "CV of 10 x 60 == 0")

    # stdev of [1, 3] = 1.0 (population)
    check(abs(_stdev_pop([1, 3]) - 1.0) < 1e-9, "stdev_pop([1,3]) == 1.0")

    # bigram DGA score of "the" should be high (English)
    eng_score = bigram_dga_score("theresa")
    rand_score = bigram_dga_score("xkqzjvwm")
    check(eng_score > rand_score, "bigram: 'theresa' > 'xkqzjvwm'")
    check(rand_score < 0.002, "bigram: random string < 0.002")

    # ---- synthetic log tests ----

    tmpdir = tempfile.mkdtemp(prefix="dnsc2_selftest_")

    # (a) Iodine-style high-entropy subdomain in Zeek format
    zeek_path = os.path.join(tmpdir, "test_zeek.log")
    iodine_sub = "a1b2.z9x8w7v6u5t4s3r2q1p0o9n8m7l6k5j4i3h2g1f0"
    with open(zeek_path, "w") as fh:
        fh.write("#separator \\x09\n")
        fh.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t"
                 "proto\ttrans_id\trtt\tquery\tqclass\tqclass_name\tqtype\t"
                 "qtype_name\trcode\trcode_name\tAA\tTC\tRD\tRA\tZ\t"
                 "answers\tTTLs\trejected\n")
        fh.write(f"1609459200.000000\tCuid1\t10.0.0.1\t12345\t8.8.8.8\t53\t"
                 f"udp\t1\t0.01\t{iodine_sub}.evil.com\tC_INTERNET\t1\t16\t"
                 f"TXT\t0\tNOERROR\tF\tF\tT\tT\t0\t-\t-\tF\n")
        # normal query
        fh.write(f"1609459201.000000\tCuid2\t10.0.0.1\t12346\t8.8.8.8\t53\t"
                 f"udp\t2\t0.01\twww.google.com\tC_INTERNET\t1\t1\t"
                 f"A\t0\tNOERROR\tF\tF\tT\tT\t0\t1.2.3.4\t60\tF\n")

    records, detected_fmt = load_records(zeek_path, "auto")
    check(detected_fmt == "zeek", "auto-detect Zeek format")
    check(len(records) == 2, f"Zeek: parsed 2 records (got {len(records)})")

    findings = run_analysis(records)
    iodine_findings = [f for f in findings if f.get("tool") == "iodine"]
    high_ent = [f for f in findings if f["type"] == "high-entropy"
                and "evil.com" in f.get("query", "")]
    google_findings = [f for f in findings
                       if "google.com" in f.get("query", "")
                       or "google.com" in f.get("domain", "")]

    check(len(iodine_findings) > 0, "Iodine tool-signature detected")
    check(len(high_ent) > 0, "high-entropy flagged for Iodine subdomain")
    check(len(google_findings) == 0, "www.google.com NOT flagged (whitelist)")

    # (b) Beaconing: 20 queries at fixed 60s intervals in CSV format
    csv_path = os.path.join(tmpdir, "test_beacon.csv")
    with open(csv_path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ts", "query", "qtype"])
        base_ts = 1609459200.0
        for i in range(20):
            writer.writerow([str(base_ts + i * 60), f"q{i}.beacon-test.net", "A"])

    records_b, fmt_b = load_records(csv_path, "auto")
    check(fmt_b == "csv", "auto-detect CSV format")
    check(len(records_b) == 20, f"CSV: parsed 20 records (got {len(records_b)})")

    findings_b = run_analysis(records_b)
    beacon_findings = [f for f in findings_b if f["type"] == "beacon"
                       and "beacon-test.net" in f.get("domain", "")]
    check(len(beacon_findings) > 0, "beacon detected for fixed-interval domain")
    if beacon_findings:
        cv_val = beacon_findings[0]["score"]
        check(cv_val < 0.01, f"beacon CV near 0 (got {cv_val})")

    # (c) Suricata EVE format test
    suri_path = os.path.join(tmpdir, "test_eve.json")
    with open(suri_path, "w") as fh:
        dnscat_sub = "deadbeefcafebabe0123456789abcdef"
        obj = {
            "timestamp": "2021-01-01T00:00:00.000000+0000",
            "event_type": "dns",
            "src_ip": "10.0.0.5",
            "dns": {
                "rrname": f"{dnscat_sub}.malware.org",
                "rrtype": "TXT",
            },
        }
        fh.write(json.dumps(obj) + "\n")
        # non-dns event (should be skipped)
        fh.write(json.dumps({"event_type": "flow", "src_ip": "1.2.3.4"}) + "\n")

    records_s, fmt_s = load_records(suri_path, "auto")
    check(fmt_s == "suricata", "auto-detect Suricata format")
    check(len(records_s) == 1, f"Suricata: parsed 1 DNS record (got {len(records_s)})")

    findings_s = run_analysis(records_s)
    dnscat_findings = [f for f in findings_s if f.get("tool") == "dnscat2"]
    check(len(dnscat_findings) > 0, "dnscat2 tool-signature detected in Suricata log")

    # (d) DGA detection: random-looking domain
    dga_sub = "xkqzjvwmprtbflnscdy"
    dga_fqdn = f"{dga_sub}.suspicious.org"
    dga_findings = analyze_query(dga_fqdn, "A")
    dga_typed = [f for f in dga_findings if f["type"] == "dga"]
    check(len(dga_typed) > 0, f"DGA flagged for '{dga_sub}'")

    # (e) Whitelisted domain should produce no findings
    wl_findings = analyze_query("cdn123.akamaiedge.net", "A")
    check(len(wl_findings) == 0, "akamaiedge.net whitelisted, no findings")
    wl2 = analyze_query("something.cloudfront.net", "A")
    check(len(wl2) == 0, "cloudfront.net whitelisted, no findings")

    # (f) Exfil volume: many queries with large subdomains
    exfil_csv = os.path.join(tmpdir, "test_exfil.csv")
    with open(exfil_csv, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ts", "query", "qtype"])
        for i in range(100):
            big_sub = f"{'a' * 50}{i:04d}"
            writer.writerow([str(1609459200 + i), f"{big_sub}.exfil-target.org", "TXT"])
    records_e, _ = load_records(exfil_csv, "csv")
    findings_e = run_analysis(records_e)
    exfil_vol = [f for f in findings_e if f["type"] == "exfil-volume"
                 and "exfil-target.org" in f.get("domain", "")]
    check(len(exfil_vol) > 0, "exfil-volume flagged for large subdomain traffic")

    # (g) Cobalt Strike pattern
    cs_findings = analyze_query("a1.cs-domain.example", "A")
    cs_tool = [f for f in cs_findings if f.get("tool") == "cobalt_strike_dns"]
    check(len(cs_tool) > 0, "Cobalt Strike DNS signature detected")

    # (h) Sliver pattern
    sliver_findings = analyze_query("_abcdefgh12._tcp.sliver-c2.example", "TXT")
    sliver_tool = [f for f in sliver_findings if f.get("tool") == "sliver"]
    check(len(sliver_tool) > 0, "Sliver DNS signature detected")

    # (i) dns2tcp pattern
    dns2tcp_sub = "abcdefghijklmnopqrstuvwxyz1234567890abcd"
    dns2tcp_findings = analyze_query(f"{dns2tcp_sub}.d2t.example", "TXT")
    dns2tcp_tool = [f for f in dns2tcp_findings if f.get("tool") == "dns2tcp"]
    check(len(dns2tcp_tool) > 0, "dns2tcp tool signature detected")

    # (j) JSON output round-trip
    test_findings = [{"type": "test", "domain": "x.com", "query": "a.x.com",
                      "score": 1.23, "evidence": "test"}]
    buf = io.StringIO()
    json.dump(test_findings, buf)
    buf.seek(0)
    loaded = json.load(buf)
    check(loaded == test_findings, "JSON round-trip intact")

    # ---- net-new: domain-NAME risk scoring ----
    # edit-distance-1 correctness (sub / del / ins / transpose; distance-2 rejected)
    check(_within_edit1("abc", "abc"), "edit1: equal")
    check(_within_edit1("abc", "abd"), "edit1: substitution")
    check(_within_edit1("abc", "ab"), "edit1: deletion")
    check(_within_edit1("abc", "abcd"), "edit1: insertion")
    check(_within_edit1("abc", "acb"), "edit1: transposition")
    check(not _within_edit1("abc", "axy"), "edit1: distance-2 rejected")

    # TLD-abuse weighting
    check(tld_abuse_score("evil.tk")[1] >= 0.8, "tld_abuse: .tk high")
    check(tld_abuse_score("example.com")[1] == 0.0, "tld_abuse: .com zero")

    # typosquat / typo-DGA
    check(typosquat_check("gooogle") is not None, "typosquat: gooogle (insertion)")
    check(typosquat_check("micr0soft") is not None, "typosquat: micr0soft (homoglyph)")
    check(typosquat_check("paypa1") is not None, "typosquat: paypa1 (homoglyph)")
    check(typosquat_check("googe") is not None, "typosquat: googe (deletion = typo-DGA)")
    check(typosquat_check("google") is None, "typosquat: exact 'google' NOT flagged")
    check(typosquat_check("banana") is None, "typosquat: unrelated word NOT flagged")
    check(typosquat_check("login-microsoft") is not None, "typosquat: embedded brand token")

    # strategically-aged scoring
    aged_hi, _ar = score_aged_domain(age_days=800, dormant_days=400, activation_spike=12.0)
    aged_lo, _ar2 = score_aged_domain(age_days=10, dormant_days=0, activation_spike=1.0)
    check(aged_hi >= 0.85, f"aged: old+dormant+spike high (got {aged_hi})")
    check(aged_lo == 0.0, f"aged: fresh domain zero (got {aged_lo})")

    # combined score_domain
    r_bad = score_domain("micr0soft-login.tk")
    check(r_bad["score"] > 0.8, f"score_domain: squat+abuse-TLD high (got {r_bad['score']})")
    r_good = score_domain("www.github.com")
    check(r_good["score"] == 0.0, f"score_domain: clean domain zero (got {r_good['score']})")
    r_aged = score_domain("example.org", age_days=900, dormant_days=300, activation_spike=8.0)
    check(r_aged["score"] > 0.8, "score_domain: aged telemetry raises score")
    check("components" in r_bad and r_bad["components"], "score_domain: components populated")

    # --domains CSV mode end-to-end (exercise the file path + telemetry parse)
    dcsv = os.path.join(tmpdir, "domains.csv")
    with open(dcsv, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["domain", "age_days", "dormant_days", "spike", "sub_dga_rate"])
        w.writerow(["aged-c2.example", "900", "300", "9", "0.5"])
        w.writerow(["clean.com", "", "", "", ""])
    scored = []
    with open(dcsv, "r") as fh:
        for row in csv.DictReader(fh):
            scored.append(score_domain(
                row["domain"], age_days=_f(row.get("age_days")),
                dormant_days=_f(row.get("dormant_days")),
                activation_spike=_f(row.get("spike")),
                subdomain_dga_rate=_f(row.get("sub_dga_rate"))))
    check(any(f["score"] > 0.8 for f in scored) and any(f["score"] == 0.0 for f in scored),
          "--domains CSV: aged row high, clean row zero")

    # Cleanup temp files
    for fname in os.listdir(tmpdir):
        os.remove(os.path.join(tmpdir, fname))
    os.rmdir(tmpdir)

    # Report
    total = passed + failed
    print(f"\nSelf-test: {passed}/{total} assertions passed, {failed} failed.")
    if failed == 0:
        assert _is_whitelisted("www.google.com") and _is_whitelisted("s1._domainkey.example.com")
        assert not _is_whitelisted("www.google.com.evil.example") and not _is_whitelisted("notgoogle.com")
        assert _extract_parts("a.one.co.uk")[2] == "one.co.uk"
        print("SELFTEST OK")
        return 0
    else:
        print("SELFTEST FAILED", file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="dns-c2-detect: detect DNS C2 / tunneling / exfil / beaconing"
    )
    parser.add_argument("--file", help="Path to DNS log file")
    parser.add_argument("--format", choices=["auto", "zeek", "suricata", "csv"],
                        default="auto", help="Log format (default: auto-detect)")
    parser.add_argument("--cv-threshold", type=float, default=0.20,
                        help="CV threshold for beacon detection (default: 0.20)")
    parser.add_argument("--json", action="store_true",
                        help="Output findings as JSON")
    parser.add_argument("--selftest", action="store_true",
                        help="Run offline self-test with synthetic data")
    parser.add_argument("--domain",
                        help="Score a single domain NAME (TLD abuse, typosquat/typo-DGA, aged)")
    parser.add_argument("--domains",
                        help="Score a list of domains: one per line, or CSV with "
                             "domain[,age_days,dormant_days,spike,sub_dga_rate]")
    parser.add_argument("--brands",
                        help="Optional wordlist of brand/keywords for typosquat matching")
    parser.add_argument("--age-days", type=float, dest="age_days",
                        help="WHOIS age in days (for --domain aged scoring)")
    parser.add_argument("--dormant-days", type=float, dest="dormant_days",
                        help="Days dormant before first activity")
    parser.add_argument("--spike", type=float,
                        help="Activation traffic spike ratio (e.g. 9 for 9x)")
    parser.add_argument("--sub-dga-rate", type=float, dest="sub_dga_rate",
                        help="Fraction of subdomains that look DGA (0..1)")
    args = parser.parse_args()

    if args.selftest:
        sys.exit(selftest())

    if args.domain or args.domains:
        sys.exit(run_domain_scoring(args))

    if not args.file:
        parser.error("--file is required (or use --selftest)")

    records, detected = load_records(args.file, args.format)
    if args.format == "auto":
        print(f"[*] Auto-detected format: {detected}", file=sys.stderr)
    print(f"[*] Loaded {len(records)} DNS records", file=sys.stderr)

    findings = run_analysis(records, cv_threshold=args.cv_threshold)
    print_findings(findings, as_json=args.json)


if __name__ == "__main__":
    main()
