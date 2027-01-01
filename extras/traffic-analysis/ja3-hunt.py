#!/usr/bin/env python3
"""ja3-hunt.py - hunt C2 / malware TLS clients in Zeek ssl.log by JA3 fingerprint.

JA3 hashes the TLS ClientHello (version, cipher list, extensions, curves, formats) into an MD5 that
fingerprints the CLIENT stack - so malware using a custom/consistent TLS library stands out even when
the traffic is encrypted and the destination rotates. This analyzes a Zeek `ssl.log` and surfaces the
three signals a hunter uses: a JA3 that matches a known-bad threat-intel list, a RARE JA3 (seen on very
few connections = a non-browser/custom client), and a FAN-OUT JA3 (one fingerprint reaching many
distinct destinations = beaconing / scanning). Frequency analysis is self-contained (no external data);
known-bad matching loads YOUR threat-intel list (--blocklist) - no JA3 hashes are hardcoded, because a
wrong fingerprint is a false accusation.

Input: Zeek `ssl.log` as JSON (one object per line - the `jq '.ja3'` format) or classic TSV (with the
`#fields` header). A file or a directory (recurses *.log/*.json). Pure Python stdlib (json), offline.

Usage:
  python3 ja3-hunt.py <ssl.log|dir> [--blocklist bad_ja3.txt] [--rare 3] [--fanout 10] [--min LOW] [--json]
  python3 ja3-hunt.py --list        # what it detects + Zeek field mapping + where to get a JA3 blocklist
  python3 ja3-hunt.py --selftest
Exit: 1 if any finding >= --min (default LOW), else 0.
"""
import sys
import os
import json

SEV = {"INFO": 0, "LOW": 1, "MED": 2, "HIGH": 3}


UNREAD = []  # one entry (the file) per line that could not be read


def parse_zeek(path):
    """Yield dict records from a Zeek ssl.log (JSON-lines or TSV). Minimal, stdlib-only."""
    recs = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    fields = None
    sep = "\t"
    for ln in lines:
        s = ln.strip("\ufeff")
        if not s:
            continue
        if s[0] == "{":  # JSON-lines
            try:
                recs.append(json.loads(s))
            except json.JSONDecodeError:
                UNREAD.append(path)
            continue
        if s.startswith("#"):  # TSV header directives
            if s.startswith("#fields"):
                parts = s.split("\t")
                fields = parts[1:] if len(parts) > 1 else s.split()[1:]
            elif s.startswith("#separator"):
                val = s.split(None, 1)[1] if " " in s else "\t"
                if val.startswith("\\x"):
                    try:
                        sep = chr(int(val[2:], 16))
                    except ValueError:
                        sep = "\t"
            continue
        if fields:  # TSV data row
            vals = s.split(sep)
            recs.append({f: (vals[i] if i < len(vals) else "") for i, f in enumerate(fields)})
    return recs


def load(path):
    if os.path.isdir(path):
        out = []
        def failed(e):
            print("NOT READ: %s" % e, file=sys.stderr)
        for root, _d, files in os.walk(path, onerror=failed):
            for fn in files:
                if fn.lower().endswith((".log", ".json", ".ndjson")):
                    out += load(os.path.join(root, fn))
        return out
    return parse_zeek(path)


def _g(rec, *names):
    for n in names:
        if n in rec and rec[n] not in (None, "", "-"):
            return rec[n]
    return ""


def load_blocklist(path):
    """A JA3 blocklist: lines of `<32-hex-md5>` optionally `<md5><sep><label>`. '#' comments."""
    bad = {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.replace(",", " ").replace("\t", " ").split(None, 1)
            h = parts[0].lower()
            if len(h) == 32 and all(c in "0123456789abcdef" for c in h):
                bad[h] = parts[1].strip() if len(parts) > 1 else "listed"
    return bad


def analyze(records, blocklist=None, rare=3, fanout=10):
    blocklist = blocklist or {}
    # per-JA3: connection count, distinct dest IPs, sample SNI, whether SNI ever absent
    stat = {}
    for r in records:
        ja3 = str(_g(r, "ja3")).lower()
        if not ja3:
            continue
        dst = _g(r, "id.resp_h", "resp_h", "daddr", "server")
        sni = _g(r, "server_name", "sni")
        d = stat.setdefault(ja3, {"n": 0, "dests": set(), "sni": set(), "no_sni": 0})
        d["n"] += 1
        if dst:
            d["dests"].add(dst)
        if sni:
            d["sni"].add(sni)
        else:
            d["no_sni"] += 1

    findings = []
    for ja3, d in stat.items():
        ndest = len(d["dests"])
        sni_ex = next(iter(d["sni"]), "")
        if ja3 in blocklist:
            findings.append({"severity": "HIGH", "signal": "known-bad JA3", "ja3": ja3,
                             "conns": d["n"], "dests": ndest,
                             "detail": "matches blocklist: %s" % blocklist[ja3], "sni": sni_ex})
        if ndest >= fanout:
            findings.append({"severity": "MED", "signal": "fan-out JA3", "ja3": ja3,
                             "conns": d["n"], "dests": ndest,
                             "detail": "one client fingerprint -> %d distinct destinations (beacon/scan)" % ndest,
                             "sni": sni_ex})
        if d["n"] <= rare:
            findings.append({"severity": "MED", "signal": "rare JA3", "ja3": ja3,
                             "conns": d["n"], "dests": ndest,
                             "detail": "seen on only %d connection(s) - non-browser / custom TLS stack" % d["n"],
                             "sni": sni_ex})
        if d["no_sni"] == d["n"] and d["n"] >= 3:
            findings.append({"severity": "LOW", "signal": "JA3 without SNI", "ja3": ja3,
                             "conns": d["n"], "dests": ndest,
                             "detail": "all %d conn(s) have no server_name (SNI) - IP-literal TLS, common in C2" % d["n"],
                             "sni": ""})
    return findings


def report(findings, min_sev, as_json):
    minv = SEV.get(min_sev.upper(), 1)
    shown = [f for f in findings if SEV[f["severity"]] >= minv]
    shown.sort(key=lambda f: (-SEV[f["severity"]], -f["dests"], -f["conns"]))
    if as_json:
        print(json.dumps(shown, indent=2))
    else:
        for f in shown:
            print("[%s] %s  ja3=%s" % (f["severity"], f["signal"], f["ja3"]))
            print("      conns=%d dests=%d%s" % (f["conns"], f["dests"], ("  sni=" + f["sni"]) if f["sni"] else ""))
            print("      -> %s" % f["detail"])
        print("--- %d finding(s) >= %s ---" % (len(shown), min_sev.upper()))
    return len(shown)


def cmd_list():
    print("ja3-hunt - what it flags in a Zeek ssl.log:")
    print("  HIGH  known-bad JA3    - matches your --blocklist (threat-intel JA3 md5 list)")
    print("  MED   fan-out JA3      - one JA3 -> >= --fanout distinct dest IPs (beacon / scan / C2)")
    print("  MED   rare JA3         - JA3 on <= --rare connections (custom / non-browser TLS client)")
    print("  LOW   JA3 without SNI  - TLS to IP literals with no server_name (common in C2)")
    print("\nZeek ssl.log fields read: ja3, id.resp_h (dest), server_name (SNI). JSON-lines or TSV.")
    print("Get a JA3 blocklist from your threat-intel (e.g. abuse.ch SSLBL JA3 feed) as `<md5> <label>`")
    print("per line, pass with --blocklist. No JA3 hashes are hardcoded (a wrong one = false accusation).")


def selftest():
    f = 0
    def ck(name, cond):
        nonlocal f
        print(("ok   " if cond else "FAIL ") + name)
        if not cond:
            f += 1

    def r(ja3, dst, sni="example.com"):
        return {"ja3": ja3, "id.resp_h": dst, "server_name": sni}

    # fan-out: one JA3 to 12 dests
    recs = [r("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "10.0.0.%d" % i) for i in range(12)]
    fs = analyze(recs, rare=2, fanout=10)
    ck("fan-out JA3 -> MED", any(x["signal"] == "fan-out JA3" and x["severity"] == "MED" for x in fs))

    # rare: a JA3 on 1 connection
    fs = analyze([r("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "1.2.3.4")], rare=3, fanout=99)
    ck("rare JA3 (1 conn) -> MED", any(x["signal"] == "rare JA3" for x in fs))

    # common browser JA3 (many conns, few dests) -> not rare, not fan-out
    common = [r("cccccccccccccccccccccccccccccccc", "1.1.1.1") for _ in range(50)]
    fs = analyze(common, rare=3, fanout=10)
    ck("common JA3 (50 conns, 1 dest) -> no finding", len(fs) == 0)

    # known-bad via blocklist
    bl = {"dddddddddddddddddddddddddddddddd": "CobaltStrike-test"}
    fs = analyze([r("dddddddddddddddddddddddddddddddd", "9.9.9.9")], blocklist=bl, rare=0, fanout=99)
    ck("blocklisted JA3 -> HIGH", any(x["signal"] == "known-bad JA3" and x["severity"] == "HIGH" for x in fs))

    # no-SNI C2 pattern: 15 conns all without SNI
    nosni = [{"ja3": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "id.resp_h": "8.8.8.%d" % i, "server_name": ""} for i in range(15)]
    fs = analyze(nosni, rare=2, fanout=99)  # high fanout so only the no-SNI (+fan-out off) fires
    ck("all-no-SNI JA3 -> LOW no-SNI finding", any(x["signal"] == "JA3 without SNI" for x in fs))

    # parsing: JSON-lines
    import tempfile
    tf = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    tf.write(json.dumps({"ja3": "ffffffffffffffffffffffffffffffff", "id.resp_h": "2.2.2.2", "server_name": "x"}) + "\n")
    tf.write(json.dumps({"ja3": "ffffffffffffffffffffffffffffffff", "id.resp_h": "2.2.2.3"}) + "\n")
    tf.close()
    jr = load(tf.name)
    ck("parse JSON-lines ssl.log", len(jr) == 2 and jr[0].get("ja3", "").startswith("ffff"))
    os.unlink(tf.name)

    # parsing: Zeek TSV
    tv = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    tv.write("#separator \\x09\n#fields\tts\tid.resp_h\tserver_name\tja3\n")
    tv.write("1.0\t3.3.3.3\tevil.test\t11111111111111111111111111111111\n")
    tv.close()
    tr = parse_zeek(tv.name)
    ck("parse Zeek TSV ssl.log", len(tr) == 1 and tr[0].get("ja3") == "1" * 32 and tr[0].get("id.resp_h") == "3.3.3.3")
    os.unlink(tv.name)

    # blocklist loader ignores comments / bad lines, keeps 32-hex
    bf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    bf.write("# comment\n%s Trickbot-test\nnothex\n%s\n" % ("a" * 32, "b" * 32))
    bf.close()
    bl2 = load_blocklist(bf.name)
    ck("blocklist loader keeps 2 valid md5s", len(bl2) == 2 and bl2["a" * 32] == "Trickbot-test")
    os.unlink(bf.name)

    # --min filter
    mixed = analyze([r("dddddddddddddddddddddddddddddddd", "9.9.9.9")], blocklist=bl, rare=0, fanout=99)
    ck("blocklist hit survives --min HIGH", any(SEV[x["severity"]] >= SEV["HIGH"] for x in mixed))

    # a log without ja3 values, or with a broken line, must not read as clean
    import subprocess
    for name, text, code, word in (("log without ja3", '{"id.resp_h": "2.2.2.2"}\n', 2, "NOT ANALYZED"),
                                   ("broken line", '{"ja3": "%s", "id.resp_h": "2.2.2.2"}\n{"ja3": x\n' % ("c" * 32), 1, "broken JSON")):
        t = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        t.write(text)
        t.close()
        p = subprocess.run([sys.executable, os.path.abspath(__file__), t.name], capture_output=True, text=True)
        os.unlink(t.name)
        ck(name, p.returncode == code and word in p.stderr)

    print("SELFTEST OK" if f == 0 else "SELFTEST FAILED (%d)" % f)
    sys.exit(1 if f else 0)


def main():
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__); sys.exit(2)
    if "--selftest" in a:
        selftest()
    if "--list" in a:
        cmd_list(); sys.exit(0)
    blocklist = {}; rare = 3; fanout = 10; min_sev = "LOW"; as_json = False; paths = []
    i = 0
    while i < len(a):
        x = a[i]
        if x == "--blocklist":
            blocklist = load_blocklist(a[i + 1]); i += 2; continue
        if x == "--rare":
            rare = int(a[i + 1]); i += 2; continue
        if x == "--fanout":
            fanout = int(a[i + 1]); i += 2; continue
        if x == "--min":
            min_sev = a[i + 1]; i += 2; continue
        if x == "--json":
            as_json = True; i += 1; continue
        if x.startswith("--"):
            print("unknown option %s" % x, file=sys.stderr); sys.exit(2)
        paths.append(x); i += 1
    if not paths:
        print("no ssl.log path given"); sys.exit(2)
    recs = []
    for p in paths:
        try:
            recs += load(p)
        except (OSError, ValueError) as e:
            print("NOT ANALYZED: cannot read %s: %s" % (p, e), file=sys.stderr)
    if UNREAD:
        print("%d line(s) are broken JSON and were left out, first in %s" % (len(UNREAD), UNREAD[0]), file=sys.stderr)
    with_ja3 = sum(1 for r in recs if _g(r, "ja3"))
    if recs and not with_ja3:
        print("NOT ANALYZED: no record has a ja3 value (Zeek writes it only with the ja3 package)", file=sys.stderr)
        sys.exit(2)
    if not as_json:
        print("loaded %d ssl.log record(s)" % len(recs))
    n = report(analyze(recs, blocklist, rare, fanout), min_sev, as_json)
    if not recs:
        print("NOT ANALYZED: no records in the input", file=sys.stderr)
    sys.exit(1 if n else 0 if recs else 2)


if __name__ == "__main__":
    main()
