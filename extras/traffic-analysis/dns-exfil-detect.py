#!/usr/bin/env python3
"""dns-exfil-detect.py - DNS tunneling / exfiltration detector.

Blue-team / DFIR / CTF-forensics. Flags DNS-based C2/exfil (iodine, dnscat2, dns2tcp) by
scoring each parent domain on: query volume, unique-subdomain ratio, subdomain label entropy
and length, and abused record types (TXT/NULL/CNAME). Pure stdlib, runs host or VM.

Input: DNS query log. Supported:
  --csv <file>   columns: timestamp,src,qname[,qtype][,rcode]  (header optional)
  --names <file> one qname per line (optionally "qname qtype [rcode]")
  reads stdin as one-qname-per-line if no file.
  rcode is the DNS response code (NXDOMAIN/NOERROR/...); when present it adds a per-parent NXDOMAIN-rate
  signal (a flood of unique subdomains mostly answered NXDOMAIN is a strong tunneling/DGA tell). Optional and
  backward-compatible: with no rcode column the score is unchanged.

  python3 dns-exfil-detect.py --csv dns.csv [--min-queries 20] [--score 0.6]
  python3 dns-exfil-detect.py --selftest
"""
import sys, math, collections, csv

PUBLIC_SUFFIX_2 = {'co.uk', 'com.au', 'co.jp', 'org.uk', 'gov.uk', 'ac.uk', 'com.br', 'co.in'}

def parent_domain(qname):
    q = qname.strip('.').lower()
    parts = q.split('.')
    if len(parts) <= 2: return q
    last2 = '.'.join(parts[-2:])
    if last2 in PUBLIC_SUFFIX_2 and len(parts) >= 3:
        return '.'.join(parts[-3:])
    return last2

def subdomain(qname, parent):
    q = qname.strip('.').lower()
    if q.endswith('.' + parent): return q[:-(len(parent)+1)]
    return ''

def entropy(s):
    if not s: return 0.0
    s = s.replace('.', '')
    if not s: return 0.0
    counts = collections.Counter(s)
    n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

NXDOMAIN_CODES = ('NXDOMAIN', 'NX', 'NAME_ERROR', '3')

def score_domain(subs, qtypes, min_q, rcodes=None):
    n = len(subs)
    if n < min_q:
        return None
    uniq = len(set(subs))
    uniq_ratio = uniq / n
    ents = [entropy(s) for s in subs if s]
    avg_ent = sum(ents)/len(ents) if ents else 0.0
    lens = [len(s) for s in subs if s]
    avg_len = sum(lens)/len(lens) if lens else 0.0
    rare_rr = sum(1 for t in qtypes if t.upper() in ('TXT', 'NULL', 'CNAME')) / n
    # NXDOMAIN rate: a flood of unique subdomains under one parent that mostly return NXDOMAIN (the data is in
    # the QUERY, not an answer) is a strong tunneling/DGA tell the entropy+volume signals under-weight. Only
    # computed when response codes are supplied; absent -> 0.0, so the base score is unchanged (backward compat).
    nx_rate = 0.0
    if rcodes:
        rc_known = [rc for rc in rcodes if rc]
        if rc_known:
            nx_rate = sum(1 for rc in rc_known if rc.upper() in NXDOMAIN_CODES) / len(rc_known)
    # normalize each signal to [0,1]
    s_ent = min(1.0, avg_ent / 3.5)       # random base32/64 label ~ 4-5 bits/char; >3.5 is high
    s_len = min(1.0, avg_len / 30.0)      # tunnels pack long labels; >30 chars avg is high
    s_uniq = uniq_ratio                   # near 1.0 = every query a unique chunk
    s_vol = min(1.0, math.log10(n) / 3.0) # volume confidence
    base = 0.35*s_ent + 0.25*s_len + 0.2*s_uniq + 0.1*rare_rr + 0.1*s_vol
    total = round(min(1.0, base + 0.15*nx_rate), 3)   # NXDOMAIN rate is a capped bonus
    return {'queries': n, 'unique': uniq, 'uniq_ratio': round(uniq_ratio, 2),
            'avg_entropy': round(avg_ent, 2), 'avg_sublen': round(avg_len, 1),
            'rare_rr': round(rare_rr, 2), 'nxdomain_rate': round(nx_rate, 2), 'score': total}

def analyze(rows, min_q=20, thr=0.6):
    by_parent = collections.defaultdict(lambda: ([], [], []))
    for row in rows:
        qname, qtype = row[0], (row[1] if len(row) > 1 else 'A')
        rcode = row[2] if len(row) > 2 else None
        p = parent_domain(qname)
        sub = subdomain(qname, p)
        by_parent[p][0].append(sub)
        by_parent[p][1].append(qtype or 'A')
        by_parent[p][2].append(rcode)
    out = []
    for p, (subs, qtypes, rcodes) in by_parent.items():
        r = score_domain(subs, qtypes, min_q, rcodes)
        if r and r['score'] >= thr:
            r['parent'] = p
            out.append(r)
    out.sort(key=lambda r: r['score'], reverse=True)
    return out

def selftest():
    import random
    random.seed(3)
    e = 0
    def ok(c, m):
        nonlocal e
        print('ok   ' + m if c else 'FAIL: ' + m)
        if not c: e += 1
    ok(parent_domain('a.b.badsite.test') == 'badsite.test', 'parent_domain: badsite.test')
    ok(parent_domain('x.y.site.co.uk') == 'site.co.uk', 'parent_domain: handles co.uk 2-level suffix')
    ok(entropy('aaaaaa') < 0.1, 'entropy: repeated chars ~0')
    ok(entropy('a7Fq9Zx2Kp4Lm8Qw') > 3.0, 'entropy: random string high')
    # TUNNEL: 60 unique high-entropy long labels under one parent, TXT records
    import base64
    tun = []
    for _ in range(60):
        chunk = base64.b32encode(bytes(random.getrandbits(8) for _ in range(20))).decode().strip('=').lower()
        tun.append((chunk + '.tunnel.badsite.test', 'TXT'))
    # NORMAL: few common domains, short low-entropy labels, A records
    norm = []
    for _ in range(60):
        host = random.choice(['www', 'mail', 'cdn', 'api', 'img'])
        dom = random.choice(['google.com', 'microsoft.com', 'cloudflare.com'])
        norm.append(('%s.%s' % (host, dom), 'A'))
    tr = analyze(tun, min_q=20, thr=0.6)
    nr = analyze(norm, min_q=20, thr=0.6)
    ok(any(h['parent'] == 'badsite.test' for h in tr), 'analyze: flags the DNS tunnel (badsite.test)')
    ok(not nr, 'analyze: normal DNS not flagged')
    sd = score_domain([s[0].split('.')[0] for s in tun], ['TXT']*60, 20)
    ok(sd['avg_entropy'] > 3.0, 'tunnel: high avg subdomain entropy (%.2f)' % sd['avg_entropy'])
    ok(sd['uniq_ratio'] > 0.9, 'tunnel: near-unique subdomains (%.2f)' % sd['uniq_ratio'])
    ok(sd['score'] > 0.6, 'tunnel: score above threshold (%.2f)' % sd['score'])
    ok(score_domain(['www','mail'], ['A','A'], 20) is None, 'guard: < min-queries returns None')
    # --- NXDOMAIN-rate signal (new, optional, backward-compatible) ---
    tun_subs = [s[0].split('.')[0] for s in tun]
    base = score_domain(tun_subs, ['TXT']*60, 20)
    nx_all = score_domain(tun_subs, ['TXT']*60, 20, rcodes=['NXDOMAIN']*60)
    noerr = score_domain(tun_subs, ['TXT']*60, 20, rcodes=['NOERROR']*60)
    ok(base['nxdomain_rate'] == 0.0 and base['score'] == score_domain(tun_subs, ['TXT']*60, 20)['score'],
       'nxdomain: no rcodes -> rate 0, base score unchanged (backward compat)')
    ok(nx_all['nxdomain_rate'] == 1.0, 'nxdomain: all-NXDOMAIN -> rate 1.0')
    ok(noerr['nxdomain_rate'] == 0.0, 'nxdomain: all-NOERROR -> rate 0.0 (negative control)')
    ok(nx_all['score'] >= base['score'], 'nxdomain: NXDOMAIN flood never lowers the score')
    # borderline: a lower-signal domain lifted by a high NXDOMAIN rate
    mild = ['chunk%02d' % i for i in range(30)]
    m_base = score_domain(mild, ['A']*30, 20)
    m_nx = score_domain(mild, ['A']*30, 20, rcodes=['NXDOMAIN']*30)
    ok(m_nx['score'] > m_base['score'], 'nxdomain: borderline domain lifted by NXDOMAIN rate (%.2f -> %.2f)' % (m_base['score'], m_nx['score']))
    # end-to-end: rcode flows through 3-column rows
    tun_rows = [(s[0], s[1], 'NXDOMAIN') for s in tun]
    ar = analyze(tun_rows, min_q=20, thr=0.6)
    ok(any(h['parent'] == 'badsite.test' and h['nxdomain_rate'] == 1.0 for h in ar), 'analyze: nxdomain_rate flows through rcode rows')
    # 2-tuple rows still work (backward compat for existing callers)
    ok(any(h['parent'] == 'badsite.test' for h in analyze(tun, min_q=20, thr=0.6)), 'analyze: 2-column rows still work')
    print('')
    import subprocess
    for bad in (['no-such-file'], ['--no-such-option', '1']):
        r = subprocess.run([sys.executable, __file__, *bad], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if r.returncode != 2 or 'NOT ANALYZED' not in r.stderr:
            e += 1; print('FAIL wrong call %r -> exit %s' % (bad, r.returncode))
    r = subprocess.run([sys.executable, __file__, *['--score', '1']], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.returncode != 2:
        e += 1; print('FAIL empty input -> exit %s' % r.returncode)
    print('SELFTEST OK' if e == 0 else 'SELFTEST FAILED (%d errors)' % e)
    sys.exit(0 if e == 0 else 1)

def read_rows(a):
    rows, seen = [], 0
    if '--csv' in a:
        with open(a[a.index('--csv')+1], encoding='utf-8-sig', errors='replace', newline='') as fh:
            for cells in csv.reader(fh):   # a cell may be in quotes
                p = [x.strip() for x in cells]
                if not any(p) or p[0].lower() in ('timestamp','ts','time'): continue
                seen += 1
                if len(p) < 3: continue
                rows.append((p[2], p[3] if len(p) > 3 else 'A', p[4] if len(p) > 4 else None))
    else:
        fh = open(a[a.index('--names')+1], encoding='utf-8-sig', errors='replace') if '--names' in a else sys.stdin
        for line in fh:
            line = line.strip()
            if not line: continue
            seen += 1
            parts = line.split()
            rows.append((parts[0], parts[1] if len(parts) > 1 else 'A', parts[2] if len(parts) > 2 else None))
    _account('DNS records', seen, len(rows))
    return rows

def _check_args(a, valued, switches=()):
    """A wrong call or an empty input must not read as "nothing found": exit 2."""
    i = 0
    while i < len(a):
        if a[i] in valued:
            if i + 1 >= len(a):
                sys.exit('%s needs a value' % a[i])
            i += 2
        elif a[i] in switches:
            i += 1
        else:
            print('NOT ANALYZED: unknown argument %r (known: %s; or data on stdin)' % (a[i], ', '.join([*valued, *switches])), file=sys.stderr)
            sys.exit(2)


def _account(kind, seen, used):
    """Report lines that were not understood; exit 2 when none was."""
    if used < seen:
        print('%d of %d %s could not be read as such and were left out' % (seen - used, seen, kind), file=sys.stderr)
    if not used:
        print('NOT ANALYZED: no usable input', file=sys.stderr)
        sys.exit(2)


def main():
    a = sys.argv[1:]
    if not a or '--selftest' in a:
        return selftest()
    _check_args(a, ('--csv', '--names', '--min-queries', '--score'), ())
    min_q = int(a[a.index('--min-queries')+1]) if '--min-queries' in a else 20
    thr = float(a[a.index('--score')+1]) if '--score' in a else 0.6
    hits = analyze(read_rows(a), min_q, thr)
    if not hits:
        print('No DNS tunneling/exfil >= %.2f (parents with >= %d queries scored).' % (thr, min_q)); return
    print('%-28s %7s %7s %9s %8s %7s %7s %6s' % ('PARENT', 'QUERIES', 'UNIQUE', 'AVG_ENT', 'AVG_LEN', 'RARE_RR', 'NX_RATE', 'SCORE'))
    for h in hits:
        print('%-28s %7d %7d %9.2f %8.1f %7.2f %7.2f %6.2f' % (h['parent'], h['queries'], h['unique'], h['avg_entropy'], h['avg_sublen'], h['rare_rr'], h['nxdomain_rate'], h['score']))

if __name__ == '__main__':
    main()
