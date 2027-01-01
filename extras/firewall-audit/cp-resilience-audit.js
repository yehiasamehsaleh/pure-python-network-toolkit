#!/usr/bin/env node
/*
 * cp-resilience-audit.js - audit a router/firewall/host config for the guardrails that keep a SCAN (nmap/
 * masscan) from exhausting the control plane or the session/ARP table (a network-infra DoS). Node stdlib
 * only, zero deps, offline. Your own / authorized configs.
 *
 * A fast scan creates one new flow per probe: it fills the stateful firewall's session/conntrack table,
 * burns control-plane CPU on session setup + ACL lookups + ICMP-unreachable generation, and (on a subnet
 * scan) churns the ARP/NDP table. The defenses are a CONTROL SET - this reports which are present vs missing
 * in a config, and (--estimate) models how fast a given scan rate fills a session table.
 *
 * INPUT: a config / sysctl snippet (Linux sysctl + iptables/nftables, Cisco IOS, FortiGate, PAN-OS). Auto-
 * detects platform; the fix text covers the common platforms.
 *
 * Usage:
 *   node cp-resilience-audit.js --file router.cfg           # audit a config
 *   cat /etc/sysctl.conf | node cp-resilience-audit.js -     # audit stdin
 *   node cp-resilience-audit.js --estimate --table-size 1000000 --timeout 120 --rate 50000
 *   node cp-resilience-audit.js --selftest
 */
'use strict';

// Each control: a detector regex (any platform's form) + the fix to add. Absence = a scan-DoS gap.
const CONTROLS = [
  { key: 'control-plane-policing', name: 'Control-plane policing (CoPP/CPPr)',
    re: /control-plane[\s\S]{0,200}(service-policy|policy-map)|\bCoPP\b|control plane protection|CPPr/i,
    fix: 'Cisco: policy-map COPP + "service-policy input COPP" under "control-plane" (rate-limit CPU-punted traffic). PAN: zone-protection; Forti: CPU-use threshold. Caps scan traffic reaching the control plane.' },
  { key: 'syn-flood-protection', name: 'SYN-flood / half-open protection',
    re: /tcp_syncookies\s*=\s*1|ip tcp intercept|synproxy|SYN[- ]?flood|set\s+syn-flood/i,
    fix: 'Linux: net.ipv4.tcp_syncookies=1 (+ nftables synproxy); Cisco: ip tcp intercept; Forti/PAN: SYN-flood DoS/flood profile. Stops a SYN scan filling the half-open table.' },
  { key: 'state-table-sizing', name: 'Session/conntrack table sizing + timeouts',
    re: /nf_conntrack_max\s*=\s*\d+|ip tcp intercept max-incomplete|set session-ttl|nf_conntrack_tcp_timeout/i,
    fix: 'Linux: size net.netfilter.nf_conntrack_max + SHORTEN nf_conntrack_tcp_timeout_syn_recv/established; Cisco: ip tcp intercept max-incomplete; Forti: session-ttl. Bounds/ages the table so a scan cannot fill it.' },
  { key: 'icmp-rate-limit', name: 'ICMP-unreachable rate-limit',
    re: /icmp_ratelimit\s*=\s*\d+|icmp_msgs_per_sec|ip icmp rate-limit|icmp-rate/i,
    fix: 'Linux: net.ipv4.icmp_ratelimit / icmp_msgs_per_sec; Cisco: ip icmp rate-limit unreachable. Caps the CPU spent generating ICMP unreachables when a scan hits closed ports/protocols.' },
  { key: 'arp-ndp-protection', name: 'ARP/NDP table protection',
    re: /ip arp inspection|arp inspection limit|neigh\.[^=\n]*gc_thresh\d\s*=|arp_ignore\s*=|set arp-inspection/i,
    fix: 'Cisco: ip arp inspection (DAI) + "ip arp inspection limit rate"; Linux: size net.ipv4.neigh.default.gc_thresh1-3 + arp_ignore. Stops a subnet scan churning the ARP/NDP table.' },
  { key: 'urpf-antispoof', name: 'uRPF / anti-spoof (BCP38)',
    re: /rp_filter\s*=\s*[12]|ip verify unicast source reachable-via|uRPF/i,
    fix: 'Linux: net.ipv4.conf.all.rp_filter=1; Cisco: ip verify unicast source reachable-via rx. Drops spoofed scan sources (see bcp38-acl.js).' },
  { key: 'scan-dos-policy', name: 'Scan/recon detection + throttle policy',
    re: /DoS[- ]?policy|zone-protection|reconnaissance protection|hashlimit|recent\s+--(set|update)|--limit\s|detection_filter|sfportscan|portscan/i,
    fix: 'Forti: config firewall DoS-policy (port-scan/flood anomaly); PAN: zone-protection recon+flood; nft/iptables: hashlimit or "recent" module; Snort/Suricata: sfPortscan feeding a block. Detects + throttles the scan at the edge.' },
];

function detectPlatform(text) {
  if (/config firewall|set syn-flood|fortigate|config system/i.test(text)) return 'fortigate';
  if (/zone-protection|set deviceconfig|panorama|pan-os/i.test(text)) return 'panos';
  if (/interface (Gigabit|Ten|Fast)?Ethernet|ip tcp intercept|control-plane|ios|line vty/i.test(text)) return 'cisco';
  if (/net\.(ipv4|ipv6|netfilter)|sysctl|iptables|nft add|nftables/i.test(text)) return 'linux';
  return 'unknown';
}

function audit(text) {
  const platform = detectPlatform(text);
  // a commented line or "no ..." configures nothing
  text = text.split(/\r?\n/).filter((l) => !/^\s*(?:[#!;]|no\s)/i.test(l)).join('\n');
  const controls = CONTROLS.map((c) => {
    const m = text.match(c.re);
    return { key: c.key, name: c.name, present: !!m, evidence: m ? m[0].trim().slice(0, 80) : null, fix: c.fix };
  });
  const missing = controls.filter((c) => !c.present);
  return { platform, controls, presentCount: controls.length - missing.length, total: controls.length, missing: missing.map((c) => c.key), protected: missing.length === 0 };
}

// Model: a scan creating `rate` new flows/sec, each held `timeout` s. Steady-state occupancy = rate*timeout.
function estimate(tableSize, timeout, rate) {
  const steadyOccupancy = rate * timeout;
  const willExhaust = steadyOccupancy >= tableSize;
  const timeToFillSec = willExhaust ? +(tableSize / rate).toFixed(2) : null;
  return { tableSize, timeout, rate, steadyOccupancy, willExhaust, timeToFillSec,
    reason: willExhaust
      ? `at ${rate} new flows/sec held ${timeout}s, steady occupancy ${steadyOccupancy.toLocaleString()} >= table size ${tableSize.toLocaleString()} - the table EXHAUSTS; it fills in ~${timeToFillSec}s, after which new legitimate connections are dropped.`
      : `at ${rate} new flows/sec held ${timeout}s, steady occupancy ${steadyOccupancy.toLocaleString()} < table size ${tableSize.toLocaleString()} - the table holds (headroom ${(tableSize - steadyOccupancy).toLocaleString()}). Shorten the timeout or raise the table to keep headroom.` };
}

function usage() {
  return 'cp-resilience-audit.js - audit a config for scan-induced control-plane / session-table exhaustion guardrails\n' +
    'usage: node cp-resilience-audit.js --file <config>|-  [--json]\n' +
    '       node cp-resilience-audit.js --estimate --table-size N --timeout S --rate R   (time-to-exhaust model)\n' +
    'checks: CoPP, SYN-flood protection, session-table sizing+timeouts, ICMP rate-limit, ARP/NDP protection, uRPF, scan/DoS policy.';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (a) a HARDENED config -> all 7 controls present, protected
  const hardened = [
    'net.ipv4.tcp_syncookies = 1',
    'net.netfilter.nf_conntrack_max = 2000000',
    'net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 20',
    'net.ipv4.icmp_ratelimit = 1000',
    'net.ipv4.conf.all.rp_filter = 1',
    'net.ipv4.neigh.default.gc_thresh3 = 8192',
    'ip arp inspection vlan 10',
    'control-plane',
    ' service-policy input COPP',
    'config firewall DoS-policy',
  ].join('\n');
  const ha = audit(hardened);
  ck('a: hardened config -> all 7 present', ha.protected && ha.presentCount === 7, JSON.stringify(ha.missing));

  // (b) a BARE config -> all missing, flags the gaps (proves it can report "dirty")
  const bare = 'interface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown';
  const ba = audit(bare);
  ck('b: bare config -> 0 present, 7 gaps', ba.presentCount === 0 && ba.missing.length === 7, JSON.stringify(ba));
  ck('b2: platform detected cisco', ba.platform === 'cisco', ba.platform);

  // (c) per-control sanity: conntrack present but icmp missing
  const partial = audit('net.netfilter.nf_conntrack_max = 1000000\nnet.ipv4.tcp_syncookies = 1');
  ck('c: partial -> state-table + syn present, icmp missing', partial.missing.includes('icmp-rate-limit') && !partial.missing.includes('state-table-sizing'), JSON.stringify(partial.missing));
  ck('c2: platform detected linux', partial.platform === 'linux');

  // (d) estimate: a masscan-rate scan EXHAUSTS a 1M table (120s timeout); a trickle does not
  const bad = estimate(1000000, 120, 50000);
  ck('d: 50k flows/s vs 1M table/120s -> exhausts', bad.willExhaust === true && bad.timeToFillSec === 20, JSON.stringify({ e: bad.willExhaust, t: bad.timeToFillSec }));
  const ok = estimate(1000000, 120, 100);
  ck('d2: 100 flows/s -> table holds (no exhaust)', ok.willExhaust === false && ok.timeToFillSec === null);
  // boundary: exactly at capacity
  ck('d3: steady == table -> exhaust (>=)', estimate(1200000, 120, 10000).willExhaust === true);

  if (audit('# net.ipv4.tcp_syncookies = 1\nno ip arp inspection vlan 10\n').presentCount !== 0) { fails++; console.log('FAIL commented and negated lines are no controls'); }
  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
const json = argv.includes('--json');

if (argv.includes('--estimate')) {
  const ts = parseInt(opt('--table-size'), 10), to = parseFloat(opt('--timeout')), rate = parseFloat(opt('--rate'));
  if (!(ts > 0 && to > 0 && rate >= 0)) { console.error('need --table-size N --timeout S --rate R (all > 0)'); process.exit(2); }
  const e = estimate(ts, to, rate);
  console.log(json ? JSON.stringify(e, null, 2) : `${e.willExhaust ? '[!] SESSION TABLE EXHAUSTS' : 'ok - table holds'}\n  ${e.reason}`);
  process.exit(e.willExhaust ? 1 : 0);
}

let text = '';
try { const f = argv.find((a) => !a.startsWith('--')); text = (f && f !== '-') ? require('fs').readFileSync(f, 'utf8') : require('fs').readFileSync(0, 'utf8'); }
catch (e) { console.log(usage()); process.exit(2); }
const res = audit(text);
if (json) { console.log(JSON.stringify(res, null, 2)); process.exit(res.protected ? 0 : 1); }
console.log(`platform: ${res.platform}   controls present: ${res.presentCount}/${res.total}`);
for (const c of res.controls) {
  console.log(`  [${c.present ? 'OK ' : '!! '}] ${c.name}${c.present ? '  (' + c.evidence + ')' : ''}`);
  if (!c.present) console.log(`         fix: ${c.fix}`);
}
console.log(res.protected ? '\n-> all scan-DoS guardrails present.' : `\n[!] ${res.missing.length} scan-DoS guardrail(s) missing - a fast scan can exhaust the control plane / session table.`);
process.exit(res.protected ? 0 : 1);
