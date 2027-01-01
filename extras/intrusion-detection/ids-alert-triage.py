#!/usr/bin/env python3
"""ids-alert-triage.py - triage + prioritize Suricata/Snort IDS alerts.

Blue-team / SOC / network-intrusion analysis. Parses Suricata eve.json (event_type=alert) or
Snort/Suricata fast.log, groups by signature, and prioritizes: highest severity first, then
rarest (a single high-severity hit is often the real intrusion amid a sea of noisy low-sev
alerts). Surfaces top talkers per signature. Pure stdlib.

  python3 ids-alert-triage.py --eve eve.json
  python3 ids-alert-triage.py --fast fast.log [--top 20]
  python3 ids-alert-triage.py --selftest
"""
import sys, json, re, collections

SEEN = [0, 0]  # lines read, lines understood (an EVE file also holds events that are no alerts)


def parse_eve(lines):
    alerts = []
    for line in lines:
        line = line.strip()
        if not line: continue
        SEEN[0] += 1
        try: d = json.loads(line)
        except ValueError: continue  # silent-ok: counted in SEEN and reported by main
        if not isinstance(d, dict): continue
        SEEN[1] += 1
        if d.get('event_type') != 'alert': continue
        al = d.get('alert', {})
        alerts.append({'sig': al.get('signature', '?'), 'sev': al.get('severity', 3),
                       'cat': al.get('category', ''), 'src': d.get('src_ip', ''), 'dst': d.get('dest_ip', '')})
    return alerts

FAST_RX = re.compile(r'\[\*\*\]\s*\[\d+:\d+:\d+\]\s*(.+?)\s*\[\*\*\].*?\[Priority:\s*(\d+)\].*?\{([^}]+)\}\s*(\S+?)(?::\d+)?\s*->\s*(\S+?)(?::\d+)?\s*$')

def parse_fast(lines):
    alerts = []
    for line in lines:
        if not line.strip(): continue
        SEEN[0] += 1
        m = FAST_RX.search(line.strip())
        if not m: continue
        SEEN[1] += 1
        cat = re.search(r'\[Classification:\s*([^\]]*)\]', line)
        alerts.append({'sig': m.group(1), 'sev': int(m.group(2)), 'cat': cat.group(1) if cat else m.group(3),
                       'src': m.group(4), 'dst': m.group(5)})
    return alerts

def triage(alerts):
    groups = {}
    for a in alerts:
        g = groups.setdefault(a['sig'], {'count': 0, 'sev': a['sev'], 'srcs': collections.Counter(), 'dsts': collections.Counter(), 'cat': a['cat']})
        g['count'] += 1
        g['sev'] = min(g['sev'], a['sev'])   # suricata: 1 = most severe
        g['srcs'][a['src']] += 1
        g['dsts'][a['dst']] += 1
    rows = []
    for sig, g in groups.items():
        rows.append({'signature': sig, 'severity': g['sev'], 'count': g['count'], 'category': g['cat'],
                     'top_src': g['srcs'].most_common(1)[0][0] if g['srcs'] else '',
                     'top_dst': g['dsts'].most_common(1)[0][0] if g['dsts'] else ''})
    # priority: most severe (lowest sev number) first, then RAREST (low count = likely the real one)
    rows.sort(key=lambda r: (r['severity'], r['count']))
    return rows

def selftest():
    e = 0
    def ok(c, m):
        nonlocal e
        print('ok   ' + m if c else 'FAIL: ' + m); e += 0 if c else 1
    eve = [
        json.dumps({'event_type': 'alert', 'src_ip': '10.0.0.5', 'dest_ip': '1.2.3.4',
                    'alert': {'signature': 'ET MALWARE CobaltStrike Beacon', 'severity': 1, 'category': 'A Network Trojan was Detected'}}),
        json.dumps({'event_type': 'flow', 'src_ip': 'x'}),  # not an alert
    ] + [json.dumps({'event_type': 'alert', 'src_ip': '10.0.0.9', 'dest_ip': '8.8.8.8',
                     'alert': {'signature': 'ET INFO DNS Query', 'severity': 3, 'category': 'Misc'}}) for _ in range(50)]
    al = parse_eve(eve)
    ok(len(al) == 51, 'eve: parsed 51 alerts, skipped the flow (%d)' % len(al))
    rows = triage(al)
    ok(rows[0]['signature'].startswith('ET MALWARE CobaltStrike'), 'triage: severity-1 beacon ranked FIRST (above 50 noisy sev-3)')
    ok(rows[0]['count'] == 1 and rows[0]['severity'] == 1, 'triage: the rare high-sev alert surfaced')
    ok(rows[0]['top_src'] == '10.0.0.5', 'triage: top source recorded')
    # fast.log
    fast = [
        '01/01-00:00:00.000 [**] [1:2024897:3] ET MALWARE Suspicious [**] [Classification: trojan] [Priority: 1] {TCP} 10.0.0.5:4444 -> 1.2.3.4:80',
        '01/01-00:00:01.000 [**] [1:2013028:5] ET SCAN Nmap [**] [Classification: scan] [Priority: 2] {TCP} 9.9.9.9:1234 -> 10.0.0.1:22',
    ]
    fa = parse_fast(fast)
    ok(len(fa) == 2, 'fast.log: parsed 2 alerts')
    ok(any('ET MALWARE' in a['sig'] and a['sev'] == 1 for a in fa), 'fast.log: signature + priority parsed')
    ok(fa[0]['src'] == '10.0.0.5' and fa[0]['dst'] == '1.2.3.4', 'fast.log: src/dst parsed (port stripped)')
    import subprocess
    for bad in (['no-such-file'], ['--no-such-option', '1']):
        r = subprocess.run([sys.executable, __file__, *bad], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if r.returncode != 2 or 'NOT ANALYZED' not in r.stderr:
            e += 1; print('FAIL wrong call %r -> exit %s' % (bad, r.returncode))
    r = subprocess.run([sys.executable, __file__, *['--top', '1']], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.returncode != 2:
        e += 1; print('FAIL empty input -> exit %s' % r.returncode)
    v6 = parse_fast(['x [**] [1:2:3] ET x [**] [Classification: Recon] [Priority: 2] {IPv6-ICMP} 2001:db8::1:0 -> 2001:db8::2:0'])
    ok(len(v6) == 1 and v6[0]['cat'] == 'Recon', 'fast.log: protocol names with a hyphen, category')
    print(''); print('SELFTEST OK' if e == 0 else 'SELFTEST FAILED (%d errors)' % e)
    sys.exit(0 if e == 0 else 1)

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
    if not a or '--selftest' in a: return selftest()
    _check_args(a, ('--eve', '--fast', '--top'), ())
    top = int(a[a.index('--top')+1]) if '--top' in a else 30
    if '--eve' in a: alerts = parse_eve(open(a[a.index('--eve')+1], errors='replace'))
    elif '--fast' in a: alerts = parse_fast(open(a[a.index('--fast')+1], errors='replace'))
    else: alerts = parse_eve(sys.stdin)
    _account('lines', *SEEN)
    rows = triage(alerts)
    if not rows: print('No IDS alerts in %d events.' % SEEN[1]); return
    print('%-4s %-6s %-40s %-16s %-16s' % ('SEV', 'COUNT', 'SIGNATURE', 'TOP_SRC', 'TOP_DST'))
    for r in rows[:top]:
        print('%-4s %-6d %-40s %-16s %-16s' % (r['severity'], r['count'], r['signature'][:40], r['top_src'], r['top_dst']))

if __name__ == '__main__':
    main()
