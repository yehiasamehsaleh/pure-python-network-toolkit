#!/usr/bin/env python3
"""tls-cert-fingerprint.py - fingerprint malware C2 by its self-signed TLS cert.

C2 servers rotate IPs and domains, but operators reuse lazy / default certificate
generators, so the Issuer/Subject distinguished name (DN) is a STABLE family
fingerprint when the IP and domain are useless. This classifies a cert's DN
against known malware-family patterns and emits ready hunt filters.

Encoded family patterns (self-signed C2 certs):
  trickbot       OpenSSL defaults: C=AU, ST=Some-State, O=Internet Widgits Pty Ltd
  emotet         C=GB, L=London, O=Global Security, OU=IT Department, CN/email example.com
  ursnif         junk single-char fields: C=XX and ST/L/O/OU/CN all "1"
  dridex         valid country code whose L is that country's capital city (self-signed)
  qakbot         random high-entropy gibberish in O / CN
  cobalt_strike  mostly-empty DN on a self-signed cert (keytool/profile default)

Pure stdlib (argparse/base64 + a tiny ASN.1 DER walker). No cryptography/openssl dep,
no network. Survives a bare folder move.

Usage:
  python tls-cert-fingerprint.py --issuer "/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd"
  python tls-cert-fingerprint.py --issuer "CN=x,O=Global Security,OU=IT Department,L=London,C=GB"
  python tls-cert-fingerprint.py --pem server.pem        # parse issuer+subject from a cert
  python tls-cert-fingerprint.py --der server.der --json
  python tls-cert-fingerprint.py --filters               # emit per-family tshark/zeek hunt filters
  python tls-cert-fingerprint.py --selftest
"""
import argparse
import base64
import json
import os
import re
import sys

# OID -> short attribute name
_OID_ATTR = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.9.1": "emailAddress",
}

# country code -> capital (subset; for the Dridex "country + its capital" pattern)
_CAPITALS = {
    "US": "washington", "GB": "london", "FR": "paris", "DE": "berlin",
    "RU": "moscow", "IT": "rome", "ES": "madrid", "NL": "amsterdam",
    "CA": "ottawa", "AU": "canberra", "JP": "tokyo", "CN": "beijing",
    "BR": "brasilia", "IN": "newdelhi", "PL": "warsaw", "UA": "kyiv",
    "SE": "stockholm", "CH": "bern", "AT": "vienna", "BE": "brussels",
    "NO": "oslo", "FI": "helsinki", "DK": "copenhagen", "IE": "dublin",
}

HUNT_FILTERS = {
    "trickbot": {
        "tshark": 'tls.handshake.certificate && x509sat.printableString contains "Internet Widgits"',
        "zeek": 'x509.log: certificate.issuer contains "Internet Widgits Pty Ltd" (OpenSSL default)',
    },
    "emotet": {
        "tshark": 'x509sat.printableString contains "Global Security" && x509sat.printableString contains "IT Department"',
        "zeek": 'x509.log: issuer has O="Global Security", OU="IT Department", L="London"',
    },
    "ursnif": {
        "tshark": 'x509if.rdnSequence && x509sat.printableString == "1"',
        "zeek": 'x509.log: issuer C=XX and ST/L/O/OU/CN all == "1"',
    },
    "dridex": {
        "tshark": 'ssl.handshake.type == 11 (inspect issuer: valid C + capital city as L, self-signed)',
        "zeek": 'x509.log: issuer C is a country and L is that country\'s capital; certificate.issuer == certificate.subject',
    },
    "qakbot": {
        "tshark": 'tls.handshake.certificate (inspect: high-entropy random O/CN, self-signed)',
        "zeek": 'x509.log: issuer O/CN is random gibberish (high entropy), self-signed',
    },
    "cobalt_strike": {
        "tshark": 'tls.handshake.certificate && !x509ce.dNSName (mostly-empty self-signed DN; also JA3/JARM)',
        "zeek": 'x509.log: near-empty issuer/subject DN on a self-signed cert (keytool default)',
    },
}


# --------------------------------------------------------------------------- DN parsing
def parse_dn(dn):
    """Parse an openssl slash-DN or an RFC4514 comma-DN into {attr: value}.

    Last-writer-wins per attribute (good enough for fingerprinting). Case of the
    attribute key is normalised to the canonical short form.
    """
    if dn is None:
        return {}
    dn = dn.strip()
    out = {}
    if dn.startswith("/"):
        # a slash inside a value is followed by no "NAME="
        pairs = [p.lstrip("/") for p in re.split(r"/(?=[A-Za-z][\w.]*=)", dn) if p]
    else:
        # RFC4514: split on commas not preceded by a backslash
        pairs, cur, esc = [], "", False
        for ch in dn:
            if esc:
                cur += ch
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == ",":
                pairs.append(cur)
                cur = ""
            else:
                cur += ch
        if cur:
            pairs.append(cur)
    canon = {k.upper(): v for k, v in
             {"CN": "CN", "C": "C", "L": "L", "ST": "ST", "S": "ST", "O": "O",
              "OU": "OU", "EMAILADDRESS": "emailAddress", "E": "emailAddress"}.items()}
    for p in pairs:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        k = k.strip().upper()
        k = canon.get(k, k)
        out[k] = v.strip()
    return out


def _shannon(s):
    if not s:
        return 0.0
    from collections import Counter
    import math
    n = len(s)
    return -sum((c / n) * (math.log(c / n) / math.log(2)) for c in Counter(s).values())


# --------------------------------------------------------------------------- classify
def classify(issuer, subject=None):
    """Classify a cert from its parsed issuer (+ optional subject) DN dicts.

    Returns dict {family, confidence, self_signed, reasons:[...]}.
    family == None means no malware pattern matched.
    """
    subject = subject if subject is not None else {}
    self_signed = bool(issuer) and bool(subject) and issuer == subject
    # if subject unknown, we cannot confirm self-signed; treat as unknown (None)
    if not subject:
        self_signed = None

    I = {k: (v or "") for k, v in issuer.items()}
    reasons = []

    def g(k):
        return I.get(k, "").strip()

    # trickbot: OpenSSL snakeoil defaults
    if g("C").upper() == "AU" and g("ST").lower() == "some-state" \
            and "internet widgits" in g("O").lower():
        return _res("trickbot", "high", self_signed,
                    ["OpenSSL default DN (C=AU, ST=Some-State, O=Internet Widgits)"])

    # emotet: distinctive multi-field set (check before dridex; shares GB/London)
    if "global security" in g("O").lower() and "it department" in g("OU").lower():
        return _res("emotet", "high", self_signed,
                    ['O="Global Security", OU="IT Department"'
                     + (", L=London" if g("L").lower() == "london" else "")])

    # ursnif: junk single-char fields
    junk = [g(k) for k in ("ST", "L", "O", "OU", "CN") if g(k) != ""]
    if g("C").upper() == "XX" and junk and all(x == "1" for x in junk):
        return _res("ursnif", "high", self_signed,
                    ['C=XX with ST/L/O/OU/CN == "1" (junk filler)'])

    # dridex: valid country code + that country's capital as L (self-signed)
    c = g("C").upper()
    # a certificate of a real issuer with a capital in it is an ordinary one: Dridex signs its own
    if c in _CAPITALS and g("L").lower().replace(" ", "") == _CAPITALS[c] and self_signed is not False:
        conf = "medium" if self_signed else "low"
        return _res("dridex", conf, self_signed,
                    [f"C={c} + L={g('L')} (country's capital)"
                     + {True: ", self-signed", None: ", self-signed or not is unknown"}[self_signed]])

    # qakbot: high-entropy random O or CN (gibberish)
    for k in ("O", "CN"):
        v = g(k)
        if v and " " not in v and len(v) >= 8 and _shannon(v) >= 3.3 \
                and any(ch.isdigit() for ch in v) and any(ch.isalpha() for ch in v):
            return _res("qakbot", "medium", self_signed,
                        [f"{k}={v!r} is high-entropy gibberish (entropy={_shannon(v):.2f})"])

    # cobalt_strike: mostly-empty DN on a self-signed cert
    nonempty = [k for k in ("CN", "O", "OU", "L", "ST", "C") if g(k) != ""]
    if self_signed and len(nonempty) <= 1:
        return _res("cobalt_strike", "medium", self_signed,
                    [f"near-empty self-signed DN (only {nonempty or 'no'} fields set)"])

    # generic suspicious self-signed (info only)
    if self_signed:
        return _res(None, "info", self_signed, ["self-signed but no known family pattern"])

    return _res(None, "none", self_signed, ["no malware-family pattern matched"])


def _res(family, confidence, self_signed, reasons):
    return {"family": family, "confidence": confidence,
            "self_signed": self_signed, "reasons": reasons}


def cert_anomalies(issuer, subject, not_before=None, not_after=None, max_days=825):
    """Flag TLS-cert hygiene anomalies from the DN + optional validity dates.

    Anomalies (each a {anomaly, detail} dict): self_signed (issuer DN == subject DN),
    empty_issuer / placeholder_fields (missing or 1/XX junk), expired (notAfter in the past),
    overly_long_validity (notAfter-notBefore > max_days; long-lived certs are favoured by malware).
    Dates accept YYYY-MM-DD, ISO, OpenSSL (Jun 1 00:00:00 2020 GMT) or ASN.1 (YYYYMMDDHHMMSSZ).
    """
    import datetime
    out = []
    if issuer and subject and issuer == subject:
        out.append({"anomaly": "self_signed", "detail": "issuer DN == subject DN"})
    nonempty = {k: v.strip() for k, v in (issuer or {}).items() if (v or "").strip()}
    if issuer is not None and not nonempty:
        out.append({"anomaly": "empty_issuer", "detail": "issuer DN has no populated fields"})
    elif nonempty and all(v.lower() in ("1", "xx", "x", "n/a", "-", ".") for v in nonempty.values()):
        out.append({"anomaly": "placeholder_fields", "detail": "issuer DN fields are placeholders (1/XX/...)"})

    def _parse(d):
        d = (d or "").strip()
        if not d:
            return None
        if re.fullmatch(r"\d{12}Z|\d{14}Z", d):   # ASN.1 UTCTime (2-digit year) and GeneralizedTime: the length tells
            try:
                return datetime.datetime.strptime(d, "%y%m%d%H%M%SZ" if len(d) == 13 else "%Y%m%d%H%M%SZ")
            except ValueError:
                pass   # silent-ok: reported below
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                    "%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y"):
            try:
                return datetime.datetime.strptime(d, fmt)
            except ValueError:
                pass   # silent-ok: the next form is tried, and the end reports it
        print("date %r could not be read: it was not checked" % d, file=sys.stderr)
        return None

    nb, na = _parse(not_before), _parse(not_after)
    now = datetime.datetime.utcnow()
    if na is not None and na < now:
        out.append({"anomaly": "expired", "detail": "notAfter %s is in the past" % not_after})
    if nb is not None and na is not None:
        days = (na - nb).days
        if days > max_days:
            out.append({"anomaly": "overly_long_validity",
                        "detail": "validity %d days > %d (long-lived certs favoured by malware)" % (days, max_days)})
    return out


# --------------------------------------------------------------------------- DER/PEM
class _DERError(Exception):
    pass


def _read_tlv(data, i):
    """Read one TLV at offset i. Return (tag, constructed, content, end_index)."""
    if i >= len(data):
        raise _DERError("truncated")
    tag = data[i]
    constructed = bool(tag & 0x20)
    i += 1
    if i >= len(data):
        raise _DERError("truncated length")
    ln = data[i]
    i += 1
    if ln & 0x80:
        nbytes = ln & 0x7F
        if nbytes == 0 or i + nbytes > len(data):
            raise _DERError("bad long length")
        ln = int.from_bytes(data[i:i + nbytes], "big")
        i += nbytes
    end = i + ln
    if end > len(data):
        raise _DERError("content past end")
    return tag, constructed, data[i:end], end


def _children(content):
    """Return the list of TLVs (tag, constructed, content) inside a constructed value."""
    out, i = [], 0
    while i < len(content):
        tag, cons, inner, i = _read_tlv(content, i)
        out.append((tag, cons, inner))
    return out


def _decode_oid(content):
    if not content:
        return ""
    first = content[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for b in content[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _decode_name(name_content):
    """Decode an X.501 Name (SEQUENCE OF RDN) content bytes -> {attr: value}."""
    dn = {}
    for _t, _c, rdn in _children(name_content):          # each RDN is a SET
        for _t2, _c2, atv in _children(rdn):             # each ATV is a SEQUENCE
            items = _children(atv)
            if len(items) < 2:
                continue
            oid = _decode_oid(items[0][2])
            enc = {0x1E: "utf-16-be", 0x14: "latin-1"}.get(items[1][0], "utf-8")   # BMPString, TeletexString
            val = items[1][2].decode(enc, "replace")
            dn[_OID_ATTR.get(oid, oid)] = val
    return dn


def parse_cert_der(der):
    """Extract (issuer_dn, subject_dn) from a DER X.509 certificate."""
    _t, _c, cert_content, _end = _read_tlv(der, 0)
    top = _children(cert_content)
    if not top:
        raise _DERError("empty certificate")
    tbs = _children(top[0][2])                           # tbsCertificate children
    # version [0] EXPLICIT is optional (present for v3). issuer/subject indices shift.
    has_version = bool(tbs) and tbs[0][0] == 0xA0
    issuer_idx = 3 if has_version else 2
    subject_idx = 5 if has_version else 4
    if subject_idx >= len(tbs):
        raise _DERError("tbsCertificate too short")
    issuer = _decode_name(tbs[issuer_idx][2])
    subject = _decode_name(tbs[subject_idx][2])
    return issuer, subject


def cert_validity(der):
    """(notBefore, notAfter) of a DER certificate as ASN.1 time strings."""
    tbs = _children(_children(_read_tlv(der, 0)[2])[0][2])
    times = _children(tbs[4 if tbs[0][0] == 0xA0 else 3][2])
    return tuple(t[2].decode("ascii", "replace") for t in times[:2])


def pem_to_der(text):
    """The first certificate of a PEM file (a chain has the server's own one first)."""
    m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)
    return base64.b64decode(m.group(1) if m else "".join(ln for ln in text.splitlines() if "-----" not in ln))


def parse_cert_pem(text):
    return parse_cert_der(pem_to_der(text))


# --------------------------------------------------------------------------- render
def render(result, issuer, subject, as_json):
    out = dict(result)
    out["issuer"] = issuer
    out["subject"] = subject
    if as_json:
        return json.dumps(out, indent=2)
    fam = out["family"] or "(none)"
    lines = [f"family     : {fam}",
             f"confidence : {out['confidence']}",
             f"self_signed: {out['self_signed']}",
             f"issuer     : {issuer}",
             f"subject    : {subject or '(not provided)'}",
             "reasons    :"]
    lines += [f"  - {r}" for r in out["reasons"]]
    if out["family"] and out["family"] in HUNT_FILTERS:
        lines.append("hunt       :")
        lines.append(f"  tshark: {HUNT_FILTERS[out['family']]['tshark']}")
        lines.append(f"  zeek  : {HUNT_FILTERS[out['family']]['zeek']}")
    return "\n".join(lines)


def render_filters(as_json):
    if as_json:
        return json.dumps(HUNT_FILTERS, indent=2)
    lines = []
    for fam, f in HUNT_FILTERS.items():
        lines.append(f"[{fam}]")
        lines.append(f"  tshark: {f['tshark']}")
        lines.append(f"  zeek  : {f['zeek']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- selftest
def _enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, content):
    return bytes([tag]) + _enc_len(len(content)) + content


def _enc_oid(dotted):
    nums = [int(x) for x in dotted.split(".")]
    body = bytes([nums[0] * 40 + nums[1]])
    for n in nums[2:]:
        if n == 0:
            body += bytes([0])
            continue
        chunk = []
        while n:
            chunk.insert(0, n & 0x7F)
            n >>= 7
        for k in range(len(chunk) - 1):
            chunk[k] |= 0x80
        body += bytes(chunk)
    return _tlv(0x06, body)


_ATTR_OID = {v: k for k, v in _OID_ATTR.items()}


def _enc_name(dn):
    rdns = b""
    for attr, val in dn.items():
        oid = _ATTR_OID.get(attr, "2.5.4.3")
        atv = _tlv(0x30, _enc_oid(oid) + _tlv(0x0C, val.encode("utf-8")))  # SEQ{OID, UTF8String}
        rdns += _tlv(0x31, atv)                                            # SET
    return _tlv(0x30, rdns)                                                # SEQUENCE


def _enc_min_cert(issuer, subject):
    """Build a minimal but structurally-valid DER X.509 v3 cert for parser testing."""
    version = _tlv(0xA0, _tlv(0x02, b"\x02"))                 # [0] { INTEGER 2 }
    serial = _tlv(0x02, b"\x01")
    sigalg = _tlv(0x30, _enc_oid("1.2.840.113549.1.1.11"))   # sha256WithRSA
    validity = _tlv(0x30, _tlv(0x17, b"240101000000Z") + _tlv(0x17, b"250101000000Z"))
    spki = _tlv(0x30, _tlv(0x30, _enc_oid("1.2.840.113549.1.1.1")) + _tlv(0x03, b"\x00\x30\x00"))
    tbs = _tlv(0x30, version + serial + sigalg + _enc_name(issuer)
               + validity + _enc_name(subject) + spki)
    cert = _tlv(0x30, tbs + sigalg + _tlv(0x03, b"\x00"))
    return cert


def selftest():
    ok = True

    def check(cond, label):
        nonlocal ok
        print(f"  [{'ok' if cond else 'FAIL'}] {label}")
        if not cond:
            ok = False

    # --- DN parsing: both formats to the same dict ---
    a = parse_dn("/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd")
    check(a == {"C": "AU", "ST": "Some-State", "O": "Internet Widgits Pty Ltd"},
          "parse_dn: openssl slash format")
    b = parse_dn("O=Internet Widgits Pty Ltd, ST=Some-State, C=AU")
    check(b == a, "parse_dn: RFC4514 comma format == slash format")

    # --- classification per family ---
    tb = classify(parse_dn("/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd"))
    check(tb["family"] == "trickbot", f"classify trickbot (got {tb['family']})")

    em = classify(parse_dn("CN=x,O=Global Security,OU=IT Department,L=London,C=GB"))
    check(em["family"] == "emotet", f"classify emotet (got {em['family']})")

    ur = classify(parse_dn("/C=XX/ST=1/L=1/O=1/OU=1/CN=1"))
    check(ur["family"] == "ursnif", f"classify ursnif (got {ur['family']})")

    # dridex: France + Paris, self-signed (issuer==subject)
    dr_dn = parse_dn("/C=FR/ST=France/L=Paris/O=Acme")
    dr = classify(dr_dn, dr_dn)
    check(dr["family"] == "dridex", f"classify dridex (got {dr['family']})")
    # GB/London must stay emotet, not dridex (ordering)
    check(em["family"] == "emotet", "emotet wins over dridex for GB/London")

    qk = classify(parse_dn("/O=x8f3kq9zr2ab7/CN=d1f8a9c0b3e2"))
    check(qk["family"] == "qakbot", f"classify qakbot (got {qk['family']})")

    cs_dn = parse_dn("/CN=")
    cs = classify(cs_dn, cs_dn)
    check(cs["family"] == "cobalt_strike", f"classify cobalt_strike (got {cs['family']})")

    # legit CA must NOT be a malware family
    legit = classify(parse_dn("/C=US/O=DigiCert Inc/CN=DigiCert Global Root G2"),
                     parse_dn("/C=US/O=Some Server/CN=www.example.com"))
    check(legit["family"] is None, f"legit CA -> no family (got {legit['family']})")
    check(legit["self_signed"] is False, "legit cert not self-signed (issuer != subject)")

    # --- DER/PEM round-trip: parser recovers the DN the encoder put in ---
    iss = {"C": "AU", "ST": "Some-State", "O": "Internet Widgits Pty Ltd"}
    der = _enc_min_cert(iss, iss)
    pi, ps = parse_cert_der(der)
    check(pi == iss, f"DER parse recovers issuer (got {pi})")
    check(ps == iss, "DER parse recovers subject")
    rr = classify(pi, ps)
    check(rr["family"] == "trickbot" and rr["self_signed"] is True,
          "parsed self-signed trickbot cert classified + self_signed=True")

    # PEM wrapper round-trip
    pem = ("-----BEGIN CERTIFICATE-----\n"
           + base64.encodebytes(der).decode().strip()
           + "\n-----END CERTIFICATE-----\n")
    pi2, ps2 = parse_cert_pem(pem)
    check(pi2 == iss, "PEM parse recovers issuer")

    # OID decode sanity
    check(_decode_oid(_enc_oid("2.5.4.3")[2:]) == "2.5.4.3", "OID encode/decode round-trip")

    # --- render + filters smoke ---
    txt = render(tb, a, a, False)
    check("trickbot" in txt and "tshark" in txt, "render text includes family + hunt filter")
    j = json.loads(render(tb, a, a, True))
    check(j["family"] == "trickbot", "render json parses")
    check("trickbot" in render_filters(False) and "emotet" in render_filters(False),
          "render_filters lists families")

    # --- cert_anomalies scorer ---
    dn = {"CN": "evil", "O": "evil"}
    an = cert_anomalies(dn, dn, not_before="2020-01-01", not_after="2030-01-01")  # self-signed + 10y
    names = [a["anomaly"] for a in an]
    check("self_signed" in names and "overly_long_validity" in names,
          "cert_anomalies: self-signed + overly-long validity flagged")
    import datetime

    def day(n):  # relative to today: a fixed date would run out
        return (datetime.date.today() + datetime.timedelta(n)).isoformat()

    ca = cert_anomalies({"CN": "real.example.com", "O": "DigiCert Inc", "C": "US"},
                        {"CN": "shop.example.com", "O": "Example Ltd"},
                        not_before=day(-10), not_after=day(80))  # 90 days, in date, not self-signed
    check(ca == [], "cert_anomalies: real 90-day in-date cert is clean")
    exp = cert_anomalies(dn, {"CN": "other"}, not_after="2000-01-01")
    check(any(a["anomaly"] == "expired" for a in exp), "cert_anomalies: expired cert flagged")
    ph = cert_anomalies({"C": "XX", "ST": "1", "O": "1"}, None)
    check(any(a["anomaly"] == "placeholder_fields" for a in ph), "cert_anomalies: placeholder DN flagged")
    # ASN.1 UTCTime (2-digit year) notAfter must be parsed (real certs use it for years < 2050)
    utc = cert_anomalies({"CN": "x"}, {"CN": "y"}, not_after="250101000000Z")
    check(any(a["anomaly"] == "expired" for a in utc), "cert_anomalies: UTCTime (2-digit yr) expired parsed")

    soon = datetime.date.today() + datetime.timedelta(80)
    check(cert_anomalies({"CN": "x"}, {"CN": "y"}, not_before="261221000000Z", not_after="270301000000Z", max_days=100) == []
          or soon > datetime.date(2027, 3, 1), "UTCTime 261221... is the year 2026, not 2612")
    check(cert_validity(der) == ("240101000000Z", "250101000000Z"), "validity dates are read from the certificate")
    check(parse_cert_pem(pem + pem.replace("MII", "AAA", 1)) == (iss, iss), "PEM chain: the first certificate counts")
    check(parse_dn("/C=US/O=A/B Corp/CN=x") == {"C": "US", "O": "A/B Corp", "CN": "x"}, "parse_dn: slash inside a value")
    ns = classify(dr_dn, parse_dn("/CN=www.example.com"))
    check(ns["family"] != "dridex", "a capital in a certificate of another issuer is no sign of dridex")

    print("SELFTEST OK" if ok else "SELFTEST FAILED")
    return 0 if ok else 1


# --------------------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description="Fingerprint malware C2 by self-signed TLS cert DN.")
    ap.add_argument("--issuer", help="Issuer DN (openssl /C=.. or RFC4514 CN=..,.. format)")
    ap.add_argument("--subject", help="Subject DN (optional; enables self-signed check)")
    ap.add_argument("--pem", help="Path to a PEM certificate")
    ap.add_argument("--der", help="Path to a DER certificate")
    ap.add_argument("--filters", action="store_true", help="Emit per-family tshark/zeek hunt filters")
    ap.add_argument("--not-before", help="Cert notBefore date (anomaly scorer): YYYY-MM-DD / ISO / OpenSSL / ASN.1")
    ap.add_argument("--not-after", help="Cert notAfter date (anomaly scorer)")
    ap.add_argument("--max-days", type=int, default=825, help="Max acceptable validity in days (default 825)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--selftest", action="store_true", help="Run self-test and exit")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())
    if args.filters:
        print(render_filters(args.json))
        sys.exit(0)

    issuer, subject = {}, {}
    if args.pem or args.der:
        path = args.pem or args.der
        if not os.path.isfile(path):
            ap.error(f"file not found: {path}")
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            der = pem_to_der(raw.decode("utf-8", "replace")) if args.pem else raw
            issuer, subject = parse_cert_der(der)
            begin, end = cert_validity(der)
            args.not_before = args.not_before or begin
            args.not_after = args.not_after or end
        except Exception as e:  # noqa: BLE001 - surface any parse failure cleanly
            ap.error(f"could not parse certificate: {e}")
    elif args.issuer:
        issuer = parse_dn(args.issuer)
        subject = parse_dn(args.subject) if args.subject else {}
    else:
        ap.error("need --issuer, --pem, --der, --filters, or --selftest")

    result = classify(issuer, subject if subject else None)
    anomalies = cert_anomalies(issuer, subject if subject else None,
                               args.not_before, args.not_after, args.max_days)
    if args.json:
        out = json.loads(render(result, issuer, subject, True))
        out["anomalies"] = anomalies
        print(json.dumps(out, indent=2))
    else:
        print(render(result, issuer, subject, False))
        if anomalies:
            print("Cert anomalies:")
            for a in anomalies:
                print("  [!] %s: %s" % (a["anomaly"], a["detail"]))
    sys.exit(0 if (result["family"] is None and not anomalies) else 1)


if __name__ == "__main__":
    main()
