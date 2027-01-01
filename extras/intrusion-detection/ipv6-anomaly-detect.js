#!/usr/bin/env node
/*
 * ipv6-anomaly-detect.js - detect IPv6 attacks from a capture summary. Node stdlib only, zero deps, offline.
 * Authorized captures only.
 *
 * Covers IPv6-specific tells: extension-header (EH) chain abuse, Traffic-Class / Flow-Label covert channels,
 * fragmentation Next-Header mismatch (IDS-evasion), IPv6-in-IPv4 tunneling (ISATAP/6to4/Teredo), and NDP
 * spoofing (NA/RA abuse = the IPv6 equivalent of ARP poisoning / rogue router). Sibling of ip-anomaly-detect.js.
 *
 * INPUT: header TSV (any subset):
 *   frame ipv6.src ipv6.dst eh_count tclass flow frag_id frag_off frag_nh icmpv6.type target lladdr
 *   ip.proto udp.dstport ip.dst        (the last three carry the IPv4-side tunneling indicators)
 *   eh_count = number of IPv6 extension headers; frag_nh = Next Header of a fragment; target/lladdr = NDP
 *   Neighbor target address + advertised link-layer address; icmpv6.type 134=RA 135=NS 136=NA.
 *   tshark's own names are understood too: ipv6.tclass, ipv6.fraghdr.ident / .offset / .nxt,
 *   icmpv6.nd.na.target_address, icmpv6.opt.linkaddr.
 *
 * Usage:
 *   node ipv6-anomaly-detect.js <capture.tsv>|-  [--json] [--allow-router fe80::1]
 *   node ipv6-anomaly-detect.js --selftest
 */
'use strict';

// The names tshark itself prints with -E header=y
const ALIAS = {
  'frame.number': 'frame',
  'ipv6.tclass': 'tclass',
  'ipv6.flow': 'flow',
  'ipv6.fraghdr.ident': 'frag_id',
  'ipv6.fraghdr.offset': 'frag_off',
  'ipv6.fraghdr.nxt': 'frag_nh',
  'icmpv6.nd.na.target_address': 'target',
  'icmpv6.opt.linkaddr': 'lladdr',
};
function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const n = h.trim().toLowerCase(); return ALIAS[n] || n; });
  return lines.slice(1).map((l) => { const c = split(l); const r = {}; header.forEach((h, j) => { if (!r[h]) r[h] = (c[j] || '').split(',')[0].trim(); }); return r; });
}
const num = (v) => { const n = /^0x/i.test(v) ? parseInt(v, 16) : parseInt(v, 10); return Number.isFinite(n) ? n : null; };

function detect(rows, opts) {
  const allowRouter = (opts && opts.allowRouter) || null;
  const findings = [];
  const fragNh = new Map();       // frag_id -> { base: nh at offset 0, others: [...] }
  const ndpTarget = new Map();    // NDP target -> Set of advertised link-layer addrs (from NA only)
  const rogueRA = new Set();      // deduped RA source addresses
  let ehAbuse = false, covert = false, tun41 = false, tunTeredo = false, tun6to4 = false;

  for (const r of rows) {
    const eh = num(r['eh_count']);
    if (eh !== null && eh >= 9) ehAbuse = true;
    // Traffic Class non-zero (without QoS) is the covert tell; a non-zero Flow Label alone is NOT flagged
    // because RFC 6437 recommends randomized flow labels, so modern traffic routinely carries one.
    const tc = num(r['tclass']);
    if (tc !== null && tc !== 0) covert = true;

    // fragmentation Next-Header mismatch (per frag id)
    if (r['frag_id'] && r['frag_nh']) {
      const off = num(r['frag_off']);
      const nh = num(r['frag_nh']);
      const id = r['frag_id'];
      if (!fragNh.has(id)) fragNh.set(id, { base: null, others: [] });
      const e = fragNh.get(id);
      if (off === 0 || off === null) { if (e.base === null) e.base = nh; }
      else e.others.push(nh);
    }

    // IPv4-side tunneling indicators (accumulate -> deduped push after the loop)
    if (num(r['ip.proto']) === 41) tun41 = true;
    if (num(r['udp.dstport']) === 3544) tunTeredo = true;
    if ((r['ip.dst'] || '') === '192.88.99.1') tun6to4 = true;

    // NDP spoofing: build the target -> link-layer map from Neighbor ADVERTISEMENTS (type 136) ONLY. In a
    // Neighbor Solicitation (type 135) the link-layer option is the QUERIER's MAC, not the target's, so many
    // hosts soliciting the same target would otherwise look like a spoof.
    const t = num(r['icmpv6.type']);
    if (t === 136 && r['target'] && r['lladdr']) {
      if (!ndpTarget.has(r['target'])) ndpTarget.set(r['target'], new Set());
      ndpTarget.get(r['target']).add(r['lladdr']);
    }
    if (t === 134 && allowRouter && r['ipv6.src'] && !allowRouter.includes(r['ipv6.src'])) rogueRA.add(r['ipv6.src']);
  }

  if (ehAbuse) findings.push({ rule: 'ipv6-eh-abuse', severity: 'high', evidence: 'an IPv6 datagram carries >= 9 extension headers (e.g. Destination-Options chain) - RA-Guard/IDS evasion and DoS.' });
  if (covert) findings.push({ rule: 'ipv6-covert-channel', severity: 'low', evidence: 'non-zero IPv6 Traffic Class (expected 0 without QoS) - possible covert channel.' });
  if (tun41) findings.push({ rule: 'ipv6-tunnel-proto41', severity: 'medium', evidence: 'IPv4 protocol 41 (6to4 / ISATAP IPv6-in-IPv4 tunnel) - may bypass IPv4-only egress controls.' });
  if (tunTeredo) findings.push({ rule: 'ipv6-tunnel-teredo', severity: 'medium', evidence: 'IPv4 UDP/3544 (Teredo IPv6 tunnel) - may bypass IPv4-only egress controls.' });
  if (tun6to4) findings.push({ rule: 'ipv6-tunnel-6to4-anycast', severity: 'medium', evidence: 'traffic to the 6to4 anycast relay 192.88.99.1 - IPv6-in-IPv4 tunneling.' });
  for (const src of rogueRA) findings.push({ rule: 'ipv6-rogue-ra', severity: 'high', evidence: `IPv6 Router Advertisement (type 134) from ${src}, not an allow-listed router - rogue-router MITM. Mitigate with RA-Guard / SEND.` });
  for (const [id, e] of fragNh) {
    if (e.base !== null && e.others.some((nh) => nh !== null && nh !== e.base)) {
      findings.push({ rule: 'ipv6-frag-nh-mismatch', severity: 'high', evidence: `IPv6 fragment id ${id}: a non-first fragment has a Next-Header differing from the offset-0 fragment (base ${e.base}) - reassembly uses the offset-0 NH, so a crafted NH makes an IDS misparse the L4 boundary.` });
    }
  }
  for (const [target, set] of ndpTarget) {
    if (set.size > 1) findings.push({ rule: 'ipv6-ndp-spoof', severity: 'high', evidence: `NDP target ${target} advertised with ${set.size} different link-layer addresses - Neighbor Advertisement spoofing (IPv6 ARP-poisoning equivalent).` });
  }
  return findings;
}

function usage() {
  return 'ipv6-anomaly-detect.js - detect IPv6 attacks (EH abuse, covert channel, frag NH mismatch, tunneling, NDP spoof)\n' +
    'usage: node ipv6-anomaly-detect.js <capture.tsv>|- [--json] [--allow-router fe80::1,...]\n' +
    'input header TSV columns: frame ipv6.src ipv6.dst eh_count tclass flow frag_id frag_off frag_nh icmpv6.type target lladdr ip.proto udp.dstport ip.dst';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (a) EH abuse: 9 extension headers -> flagged; 1 -> silent
  ck('a: eh_count 9 -> flagged', detect(parseTable('eh_count\n9'), {}).some((f) => f.rule === 'ipv6-eh-abuse'));
  ck('a2: eh_count 1 -> silent', !detect(parseTable('eh_count\n1'), {}).some((f) => f.rule === 'ipv6-eh-abuse'));
  // (b) fragment NH mismatch: offset-0 nh=60, non-first nh=6 -> flagged; matching -> silent
  ck('b: frag NH mismatch -> flagged', detect(parseTable('frag_id\tfrag_off\tfrag_nh\n5\t0\t60\n5\t184\t6'), {}).some((f) => f.rule === 'ipv6-frag-nh-mismatch'), '');
  ck('b2: frag NH consistent -> silent', !detect(parseTable('frag_id\tfrag_off\tfrag_nh\n5\t0\t6\n5\t184\t6'), {}).some((f) => f.rule === 'ipv6-frag-nh-mismatch'));
  // (c) tunneling: ip.proto 41 -> flagged; normal v4 -> silent
  ck('c: ip.proto 41 -> tunnel', detect(parseTable('ip.proto\n41'), {}).some((f) => f.rule === 'ipv6-tunnel-proto41'));
  ck('c2: udp 3544 -> teredo', detect(parseTable('udp.dstport\n3544'), {}).some((f) => f.rule === 'ipv6-tunnel-teredo'));
  ck('c3: 6to4 anycast -> flagged', detect(parseTable('ip.dst\n192.88.99.1'), {}).some((f) => f.rule === 'ipv6-tunnel-6to4-anycast'));
  ck('c4: normal v4 proto 6 -> silent', !detect(parseTable('ip.proto\n6'), {}).some((f) => /tunnel/.test(f.rule)));
  // (d) NDP spoof: one target, two link-layer addrs via NEIGHBOR ADVERTISEMENT (136) -> flagged
  ck('d: NA (136) target with 2 lladdrs -> spoof', detect(parseTable('icmpv6.type\ttarget\tlladdr\n136\tfe80::5\taa:aa:aa:aa:aa:aa\n136\tfe80::5\tbb:bb:bb:bb:bb:bb'), {}).some((f) => f.rule === 'ipv6-ndp-spoof'), '');
  ck('d2: NA target with 1 lladdr -> silent', !detect(parseTable('icmpv6.type\ttarget\tlladdr\n136\tfe80::5\taa:aa:aa:aa:aa:aa'), {}).some((f) => f.rule === 'ipv6-ndp-spoof'));
  // REGRESSION (adversarial): two Neighbor SOLICITATIONS (135) for the same target (different queriers) must NOT spoof
  ck('d3: NS (135) same target, 2 queriers -> NOT spoof', !detect(parseTable('icmpv6.type\ttarget\tlladdr\n135\tfe80::1\taa:aa:aa:aa:aa:01\n135\tfe80::1\tbb:bb:bb:bb:bb:02'), {}).some((f) => f.rule === 'ipv6-ndp-spoof'), '');
  // (e) rogue RA from non-allow-listed router (deduped)
  ck('e: RA from non-router -> rogue-ra', detect(parseTable('icmpv6.type\tipv6.src\n134\tfe80::66'), { allowRouter: ['fe80::1'] }).some((f) => f.rule === 'ipv6-rogue-ra'));
  ck('e2: RA from allowed router -> silent', !detect(parseTable('icmpv6.type\tipv6.src\n134\tfe80::1'), { allowRouter: ['fe80::1'] }).some((f) => f.rule === 'ipv6-rogue-ra'));
  // (f) covert channel: non-zero Traffic Class flags; a non-zero Flow Label ALONE does not (RFC 6437 noise)
  ck('f: non-zero traffic class -> covert', detect(parseTable('tclass\n4'), {}).some((f) => f.rule === 'ipv6-covert-channel'));
  ck('f2: non-zero flow label ALONE -> NOT covert (RFC 6437)', !detect(parseTable('flow\n725841'), {}).some((f) => f.rule === 'ipv6-covert-channel'));
  // (g) tunnel/RA findings deduped (3 proto-41 frames -> 1 finding)
  ck('g: 3 proto-41 frames -> one tunnel finding', detect(parseTable('ip.proto\n41\n41\n41'), {}).filter((f) => f.rule === 'ipv6-tunnel-proto41').length === 1);

  ck('h: the names tshark prints, hexadecimal traffic class', detect(parseTable('ipv6.tclass\ticmpv6.type\ticmpv6.nd.na.target_address\ticmpv6.opt.linkaddr\n0x000000b8\t136\tfe80::9\taa\n0x00000000\t136\tfe80::9\tbb'), {}).map((f) => f.rule).sort().join() === 'ipv6-covert-channel,ipv6-ndp-spoof');
  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
let text = '';
try { const f = argv.find((a) => !a.startsWith('--')); text = (f && f !== '-') ? require('fs').readFileSync(f, 'utf8') : require('fs').readFileSync(0, 'utf8'); }
catch (e) { console.error('read error: ' + e.message); process.exit(2); }
const findings = detect(parseTable(text), { allowRouter: opt('--allow-router') ? opt('--allow-router').split(',').map((s) => s.trim()) : null });
if (argv.includes('--json')) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no IPv6 anomalies detected.'); process.exit(0); }
console.log(`[!] ${findings.length} IPv6 anomaly indicator(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.rule}: ${f.evidence}`);
process.exit(0);
