#!/usr/bin/env node
/*
 * icmp-abuse-detect.js - detect ICMP recon / DoS / redirect / tunneling from a capture summary. Node stdlib
 * only, zero deps, offline. Authorized captures only.
 *
 * Covers ICMP abuse the exfil decoder did not: Address-Mask (type 17/18) and Timestamp (type 13/14) recon,
 * Smurf reflection (echo-request to a broadcast + an echo-reply flood converging on one victim), ICMP
 * Redirect abuse (type 5/code 1 with an attacker gateway), and ptunnel (magic 0xD5200880 / request-reply
 * imbalance / request-vs-reply length mismatch). Sibling of icmp-exfil-decoder.js (which stays echo-payload
 * exfil focused).
 *
 * INPUT: header TSV (tshark `-T fields -E header=y`). Recognized columns (any subset):
 *   frame ip.src ip.dst icmp.type icmp.code data.len redir_gw(icmp.redir_gw) data(hex)
 * Example:
 *   tshark -r cap.pcap -T fields -E header=y -e frame.number -e ip.src -e ip.dst -e icmp.type -e icmp.code \
 *     -e data.len -e icmp.redir_gw -e data
 *
 * Usage:
 *   node icmp-abuse-detect.js <capture.tsv>|-  [--json] [--allow-gw 10.0.0.1]
 *   node icmp-abuse-detect.js --selftest
 */
'use strict';

const PTUNNEL_MAGIC = 'd5200880';   // ptunnel default magic number (0xD5200880)

function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  // tshark writes the full field name into the header
  const short = { 'frame.number': 'frame', 'icmp.redir_gw': 'redir_gw', 'data.data': 'data' };
  const header = split(lines[0]).map((h) => short[h.trim()] || h.trim());
  return lines.slice(1).map((l) => { const c = split(l); const r = {}; header.forEach((h, j) => { r[h] = (c[j] || '').trim(); });
    // an ICMP error quotes the packet it is about, and tshark then lists both values: the first is the outer one
    for (const h of ['ip.src', 'ip.dst', 'icmp.type', 'icmp.code']) if (r[h]) r[h] = r[h].split(',')[0];
    return r; });
}
const num = (v) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; };
const isBroadcast = (ip) => /\.255$/.test(ip || '') || ip === '255.255.255.255' || /^ff0/i.test(ip || '');

function detect(rows, opts) {
  const allowGw = (opts && opts.allowGw) || null;
  const findings = [];
  const echoReplyPerDst = new Map();     // dst -> Set of distinct reply SOURCES (reflectors)
  let echoReq = 0, echoRep = 0;
  const reqLens = [], repLens = [];
  let smurfBroadcast = false;
  let maskRecon = false, tsRecon = false;
  const redirGws = new Map();

  for (const r of rows) {
    const t = num(r['icmp.type']), c = num(r['icmp.code']);
    const dlen = num(r['data.len']);
    if (t === 17 || t === 18) maskRecon = true;
    if (t === 13 || t === 14) tsRecon = true;
    if (t === 8) { echoReq++; if (dlen !== null) reqLens.push(dlen); if (isBroadcast(r['ip.dst'])) smurfBroadcast = true; }
    if (t === 0) { echoRep++; if (dlen !== null) repLens.push(dlen); if (r['ip.dst']) { if (!echoReplyPerDst.has(r['ip.dst'])) echoReplyPerDst.set(r['ip.dst'], new Set()); if (r['ip.src']) echoReplyPerDst.get(r['ip.dst']).add(r['ip.src']); } }
    if (t === 5 && c === 1) { const gw = r['redir_gw'] || '(unknown)'; redirGws.set(gw, (redirGws.get(gw) || 0) + 1); }
    const data = (r['data'] || '').toLowerCase().replace(/[^0-9a-f]/g, '');
    if (data.startsWith(PTUNNEL_MAGIC)) {
      findings.push({ rule: 'ptunnel-magic', severity: 'high', frame: r['frame'] || null,
        evidence: `ICMP payload begins with the ptunnel magic 0x${PTUNNEL_MAGIC.toUpperCase()} - ICMP tunnel (ptunnel).` });
    }
  }

  if (maskRecon) findings.push({ rule: 'icmp-addressmask-recon', severity: 'medium', evidence: 'ICMP Address Mask Request/Reply (type 17/18) - subnet-mask reconnaissance (ping alternative when echo is filtered).' });
  if (tsRecon) findings.push({ rule: 'icmp-timestamp-recon', severity: 'medium', evidence: 'ICMP Timestamp Request/Reply (type 13/14) - host/time reconnaissance.' });

  // Smurf: an echo-request to a broadcast, OR a large echo-reply flood converging on one victim
  if (smurfBroadcast) findings.push({ rule: 'smurf-broadcast', severity: 'high', evidence: 'ICMP echo-request (type 8) sent to a broadcast address - Smurf amplification trigger.' });
  // Smurf victim = MANY DISTINCT reflectors converging on one host. A normal ping has a single replier, so
  // require source diversity (>= 8 distinct reply sources), not raw reply count (which a plain ping trips).
  for (const [dst, srcs] of echoReplyPerDst) {
    if (srcs.size >= 8) findings.push({ rule: 'smurf-reflection', severity: 'high', count: srcs.size, evidence: `${srcs.size} distinct hosts send ICMP echo-replies (type 0) to ${dst} - reflected/amplified flood (Smurf) victim.` });
  }

  // ICMP Redirect abuse
  for (const [gw, n] of redirGws) {
    if (allowGw) { if (!allowGw.includes(gw)) findings.push({ rule: 'icmp-redirect-abuse', severity: 'high', evidence: `ICMP Redirect (type 5/code 1) points at gateway ${gw}, not in the allow-list [${allowGw.join(', ')}] - route hijack / MITM.` }); }
    else if (n >= 5) findings.push({ rule: 'icmp-redirect-abuse', severity: 'high', count: n, evidence: `${n} ICMP Redirect (type 5/code 1) to gateway ${gw} - likely forged redirects (route hijack). Pass --allow-gw to pin the real router.` });
  }

  // ptunnel structural tells: request/reply count imbalance, or request-vs-reply mean length mismatch
  if (echoReq + echoRep >= 10) {
    const ratio = echoReq === 0 ? Infinity : echoRep / echoReq;
    if (ratio > 1.8 || ratio < 0.55) findings.push({ rule: 'icmp-tunnel-imbalance', severity: 'medium', evidence: `ICMP echo request/reply count imbalance (${echoReq} req vs ${echoRep} reply) - a legit ping is 1:1; imbalance suggests a tunnel.` });
    const mean = (a) => a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0;
    if (reqLens.length && repLens.length && Math.abs(mean(reqLens) - mean(repLens)) > 16) {
      findings.push({ rule: 'icmp-tunnel-lenmismatch', severity: 'medium', evidence: `ICMP echo request vs reply payload lengths differ (mean ${mean(reqLens).toFixed(0)} vs ${mean(repLens).toFixed(0)}); a legit reply echoes the request payload, so a mismatch suggests a tunnel.` });
    }
  }
  return findings;
}

function usage() {
  return 'icmp-abuse-detect.js - detect ICMP recon/Smurf/redirect/tunneling from a capture summary\n' +
    'usage: node icmp-abuse-detect.js <capture.tsv>|- [--json] [--allow-gw ip,ip]\n' +
    'input header TSV columns: frame ip.src ip.dst icmp.type icmp.code data.len redir_gw data(hex)';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (a) Address-Mask recon; a plain echo stays clean
  ck('a: type 17 -> address-mask recon', detect(parseTable('icmp.type\n17'), {}).some((f) => f.rule === 'icmp-addressmask-recon'));
  ck('a2: type 13 -> timestamp recon', detect(parseTable('icmp.type\n13'), {}).some((f) => f.rule === 'icmp-timestamp-recon'));
  ck('a3: plain echo request -> no recon finding', !detect(parseTable('icmp.type\n8'), {}).some((f) => /recon/.test(f.rule)));

  // (b) Smurf: 10 echo-replies converging on one victim; a single pair stays clean
  let smurf = 'ip.src\tip.dst\ticmp.type\n';
  for (let i = 0; i < 10; i++) smurf += `10.0.0.${i}\t192.168.1.5\t0\n`;
  ck('b: 10 echo-replies to one victim -> smurf-reflection', detect(parseTable(smurf), {}).some((f) => f.rule === 'smurf-reflection'), '');
  ck('b2: echo to broadcast -> smurf-broadcast', detect(parseTable('ip.dst\ticmp.type\n192.168.1.255\t8'), {}).some((f) => f.rule === 'smurf-broadcast'));
  ck('b3: one echo request+reply -> no smurf', !detect(parseTable('ip.src\tip.dst\ticmp.type\n1.1.1.1\t2.2.2.2\t8\n2.2.2.2\t1.1.1.1\t0'), {}).some((f) => /smurf/.test(f.rule)));
  // REGRESSION (adversarial #1): a normal ping (8 replies from ONE source) must NOT trip smurf-reflection
  let ping = 'ip.src\tip.dst\ticmp.type\n';
  for (let i = 0; i < 8; i++) ping += '8.8.8.8\t192.168.1.50\t0\n';
  ck('b4: 8 replies from ONE source (normal ping) -> no smurf', !detect(parseTable(ping), {}).some((f) => f.rule === 'smurf-reflection'), '');

  // (c) ICMP Redirect abuse: a redirect gateway outside the allow-list; and >=5 without allow-list
  ck('c: redirect to bad gw (allow-list) -> flagged', detect(parseTable('icmp.type\ticmp.code\tredir_gw\n5\t1\t10.6.6.6'), { allowGw: ['10.0.0.1'] }).some((f) => f.rule === 'icmp-redirect-abuse'));
  let redir = 'icmp.type\ticmp.code\tredir_gw\n';
  for (let i = 0; i < 6; i++) redir += '5\t1\t10.6.6.6\n';
  ck('c2: 6 redirects (no allow-list) -> flagged', detect(parseTable(redir), {}).some((f) => f.rule === 'icmp-redirect-abuse'));
  ck('c3: redirect to allowed gw -> not flagged', !detect(parseTable('icmp.type\ticmp.code\tredir_gw\n5\t1\t10.0.0.1'), { allowGw: ['10.0.0.1'] }).some((f) => f.rule === 'icmp-redirect-abuse'));

  // the header as tshark writes it, with the quoted packet's addresses
  const real = 'frame.number\tip.src\tip.dst\ticmp.type\ticmp.code\tdata.len\ticmp.redir_gw\tdata\n1\t10.0.0.1,10.0.0.5\t10.0.0.5,9.9.9.9\t5\t1\t\t10.0.0.1\t\n';
  ck('c4: tshark header, allowed gateway -> not flagged', detect(parseTable(real), { allowGw: ['10.0.0.1'] }).length === 0);
  ck('c5: tshark header, foreign gateway is named', /10\.0\.0\.1/.test((detect(parseTable(real), { allowGw: ['10.0.0.2'] })[0] || {}).evidence));

  // (d) ptunnel magic in payload; a normal ping payload stays clean
  ck('d: ptunnel magic d5200880 -> flagged', detect(parseTable('data\nd520088000112233'), {}).some((f) => f.rule === 'ptunnel-magic'));
  ck('d2: normal ping payload -> no ptunnel-magic', !detect(parseTable('data\n0001020304050607'), {}).some((f) => f.rule === 'ptunnel-magic'));

  // (e) tunnel imbalance: many requests, almost no replies
  let imb = 'icmp.type\n';
  for (let i = 0; i < 15; i++) imb += '8\n';   // 15 requests, 0 replies
  ck('e: request/reply imbalance -> flagged', detect(parseTable(imb), {}).some((f) => f.rule === 'icmp-tunnel-imbalance'));
  // balanced ping -> no imbalance
  let bal = 'icmp.type\n';
  for (let i = 0; i < 8; i++) bal += '8\n0\n';
  ck('e2: balanced ping -> no imbalance', !detect(parseTable(bal), {}).some((f) => f.rule === 'icmp-tunnel-imbalance'));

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
const findings = detect(parseTable(text), { allowGw: opt('--allow-gw') ? opt('--allow-gw').split(',').map((s) => s.trim()) : null });
if (argv.includes('--json')) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no ICMP abuse detected.'); process.exit(0); }
console.log(`[!] ${findings.length} ICMP abuse indicator(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.rule}: ${f.evidence}`);
process.exit(0);
