#!/usr/bin/env node
/*
 * l2-switch-attack-detect.js - detect Layer-2 switched-network attacks from a capture summary.
 * Node stdlib only, zero deps, offline. Authorized / your own captures only.
 *
 * Covers the L2 attacks the existing pack did not: CAM/MAC-table flooding (macof/Yersinia),
 * DHCP starvation (random-MAC DISCOVER flood), rogue DHCP (unexpected offered gateway/DNS),
 * and VLAN hopping via double-tagging (two stacked 802.1Q headers). ARP spoofing is already
 * covered by the ARP section + tcp-hijack tooling, so it is NOT re-implemented here.
 *
 * INPUT: TAB- or whitespace-separated text with a HEADER row naming columns (tshark
 *   `-T fields -E header=y`). Recognized columns (any subset; unknown columns ignored):
 *     time         frame epoch seconds (frame.time_epoch)   [optional; absent -> single window]
 *     eth.src      source MAC (eth.src)
 *     eth.dst      destination MAC (eth.dst)
 *     vlan.tags    COUNT of 802.1Q tags on the frame (0/1/2...). With tshark `-e vlan.id` the
 *                  comma-separated ids are counted.
 *     dhcp.type    DHCP message type int (1=DISCOVER 2=OFFER 3=REQUEST 5=ACK) (dhcp.option.dhcp)
 *     dhcp.router  offered gateway IP in an OFFER/ACK (dhcp.option.router)
 *     dhcp.dns     offered DNS IP in an OFFER/ACK (dhcp.option.domain_name_server)
 *     arp.opcode   ARP opcode (reserved for future; not scored here)
 *
 * Example:
 *   tshark -r cap.pcap -T fields -E header=y -e frame.time_epoch -e eth.src -e eth.dst \
 *     -e vlan.id -e dhcp.option.dhcp -e dhcp.option.router -e dhcp.option.domain_name_server \
 *     | node l2-switch-attack-detect.js --allow-gw 10.0.0.1 --allow-dns 10.0.0.1
 *
 * Usage:
 *   node l2-switch-attack-detect.js <capture.tsv>            # or pipe tshark output on stdin
 *   node l2-switch-attack-detect.js cap.tsv --json
 *   node l2-switch-attack-detect.js cap.tsv --allow-gw 10.0.0.1 --allow-dns 10.0.0.1,10.0.0.2
 *   node l2-switch-attack-detect.js --window 2 --mac-flood 50 --dhcp-flood 30 cap.tsv
 *   node l2-switch-attack-detect.js --selftest
 */
'use strict';

// ---- defaults (tunable via flags); documented thresholds, not magic numbers ----
const DEF = {
  window: 2,        // seconds per analysis bucket
  macFlood: 50,     // flag when MORE THAN this many distinct source MACs appear in one window (macof-style)
  dhcpFlood: 30,    // flag when MORE THAN this many DHCPDISCOVER in one window with high client-MAC diversity
  vlanTags: 2,      // AT OR ABOVE this many stacked 802.1Q tags => VLAN double-tag hop
};

// Parse a header TSV / whitespace table into row objects keyed by column name.
// The names tshark itself prints with -E header=y
const ALIAS = {
  'frame.time_epoch': 'time',
  'vlan.id': 'vlan.ids',
  'dhcp.option.dhcp': 'dhcp.type',
  'dhcp.option.router': 'dhcp.router',
  'dhcp.option.domain_name_server': 'dhcp.dns',
};
function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const n = h.trim(); return ALIAS[n] || n; });
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = split(lines[i]);
    const row = {};
    header.forEach((h, j) => { row[h] = (cells[j] !== undefined ? cells[j] : '').trim(); });
    if (row['vlan.ids'] !== undefined && row['vlan.tags'] === undefined) row['vlan.tags'] = String(row['vlan.ids'].split(',').filter(Boolean).length);
    rows.push(row);
  }
  return rows;
}

const num = (v) => { const n = parseFloat(v); return Number.isFinite(n) ? n : null; };

// Core detector. rows: array of {time,'eth.src',...}. opts: thresholds + allow-lists.
function detect(rows, opts) {
  const o = Object.assign({}, DEF, opts || {});
  const findings = [];
  if (!rows.length) return findings;

  const hasTime = rows.some((r) => num(r['time']) !== null);
  const bucketOf = (r) => {
    const t = num(r['time']);
    return (hasTime && t !== null) ? Math.floor(t / o.window) : 0;
  };

  // --- CAM / MAC-table flood: distinct eth.src per window ---
  if (rows.some((r) => r['eth.src'])) {
    const perBucket = new Map();
    for (const r of rows) {
      if (!r['eth.src']) continue;
      const b = bucketOf(r);
      if (!perBucket.has(b)) perBucket.set(b, new Set());
      perBucket.get(b).add(r['eth.src'].toLowerCase());
    }
    let worst = 0;
    for (const set of perBucket.values()) worst = Math.max(worst, set.size);
    if (worst > o.macFlood) {
      findings.push({ rule: 'cam-mac-flood', severity: 'high', count: worst,
        evidence: `${worst} distinct source MACs within a ${o.window}s window (fires above ${o.macFlood}); CAM-table overflow floods the switch (macof/Yersinia). Mitigate with port-security max-MAC.` });
    }
  }

  // --- DHCP starvation: DISCOVER flood with diverse client MACs per window ---
  const discovers = rows.filter((r) => num(r['dhcp.type']) === 1);
  if (discovers.length) {
    const perBucket = new Map();
    for (const r of discovers) {
      const b = bucketOf(r);
      if (!perBucket.has(b)) perBucket.set(b, { count: 0, macs: new Set() });
      const e = perBucket.get(b); e.count++; if (r['eth.src']) e.macs.add(r['eth.src'].toLowerCase());
    }
    let worst = null;
    for (const e of perBucket.values()) {
      const diverse = e.macs.size === 0 || e.macs.size >= 0.8 * e.count;
      if (e.count > o.dhcpFlood && diverse && (!worst || e.count > worst.count)) worst = e;
    }
    if (worst) {
      findings.push({ rule: 'dhcp-starvation', severity: 'high', count: worst.count,
        evidence: `${worst.count} DHCPDISCOVER in a ${o.window}s window with ${worst.macs.size} distinct client MACs (threshold ${o.dhcpFlood}); drains the DHCP pool. Mitigate with DHCP snooping + rate-limit.` });
    }
  }

  // --- Rogue DHCP: offered gateway/DNS outside the allow-list, or >1 DHCP server seen ---
  const offers = rows.filter((r) => { const t = num(r['dhcp.type']); return t === 2 || t === 5; });
  if (offers.length) {
    const gws = new Set(), dnss = new Set();
    for (const r of offers) { for (const g of (r['dhcp.router'] || '').split(',')) if (g) gws.add(g); for (const d of (r['dhcp.dns'] || '').split(',')) if (d) dnss.add(d); }
    const allowGw = (opts && opts.allowGw) || null;
    const allowDns = (opts && opts.allowDns) || null;
    if (allowGw) {
      for (const g of gws) if (!allowGw.includes(g)) findings.push({ rule: 'rogue-dhcp', severity: 'high',
        evidence: `DHCP server offered gateway ${g}, not in the allow-list [${allowGw.join(', ')}]; a rogue DHCP server is setting itself as the gateway (MITM). Mitigate with DHCP snooping trusted ports.` });
    } else if (gws.size > 1) {
      findings.push({ rule: 'rogue-dhcp', severity: 'high', count: gws.size,
        evidence: `${gws.size} distinct offered gateways seen (${[...gws].join(', ')}); more than one DHCP server is answering (possible rogue). Pass --allow-gw to pin the sanctioned gateway.` });
    }
    if (allowDns) {
      for (const d of dnss) if (!allowDns.includes(d)) findings.push({ rule: 'rogue-dhcp-dns', severity: 'high',
        evidence: `DHCP offered DNS ${d}, not in the allow-list [${allowDns.join(', ')}]; rogue DNS enables redirection/MITM.` });
    }
  }

  // --- VLAN double-tag (VLAN hopping) ---
  const doubleTagged = rows.filter((r) => (num(r['vlan.tags']) || 0) >= o.vlanTags);
  if (doubleTagged.length) {
    findings.push({ rule: 'vlan-double-tag', severity: 'high', count: doubleTagged.length,
      evidence: `${doubleTagged.length} frame(s) carry >= ${o.vlanTags} stacked 802.1Q tags; double-tagging hops VLANs when the trunk native VLAN equals the attacker VLAN. Mitigate: access ports with DTP nonegotiate + a native VLAN used by no access port.` });
  }

  return findings;
}

function parseArgs(argv) {
  const opts = {}; const files = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--window') opts.window = parseFloat(argv[++i]);
    else if (a === '--mac-flood') opts.macFlood = parseFloat(argv[++i]);
    else if (a === '--dhcp-flood') opts.dhcpFlood = parseFloat(argv[++i]);
    else if (a === '--allow-gw') opts.allowGw = argv[++i].split(',').map((s) => s.trim());
    else if (a === '--allow-dns') opts.allowDns = argv[++i].split(',').map((s) => s.trim());
    else if (!a.startsWith('--')) files.push(a);
  }
  return { opts, files };
}

function usage() {
  return 'l2-switch-attack-detect.js - detect L2 switched-network attacks (CAM flood, DHCP starvation, rogue DHCP, VLAN double-tag)\n' +
    'usage: node l2-switch-attack-detect.js <capture.tsv>|-  [--json] [--allow-gw ip,ip] [--allow-dns ip,ip]\n' +
    '       [--window S] [--mac-flood N] [--dhcp-flood N]   (reads stdin if no file)\n' +
    'input: header TSV from `tshark -T fields -E header=y -e frame.time_epoch -e eth.src -e eth.dst\n' +
    '       -e vlan.id -e dhcp.option.dhcp -e dhcp.option.router -e dhcp.option.domain_name_server`\n' +
    '       (rename vlan.id count to a vlan.tags column, or pass a vlan.tags integer column)';
}

// ---- --selftest : both-class (every rule fires on a dirty fixture AND stays silent on a clean one) ----
function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // clean baseline: a few hosts, one sanctioned DHCP server, single tags -> ZERO findings
  const cleanHdr = 'time\teth.src\tdhcp.type\tdhcp.router\tvlan.tags';
  const cleanRows = [];
  for (let i = 0; i < 10; i++) cleanRows.push(`${i}\taa:bb:cc:00:00:0${i}\t\t\t1`);
  cleanRows.push('5\t00:11:22:33:44:55\t2\t10.0.0.1\t1');   // legit OFFER from allowed gw
  const clean = parseTable(cleanHdr + '\n' + cleanRows.join('\n'));
  const cf = detect(clean, { allowGw: ['10.0.0.1'] });
  ck('clean baseline -> no findings', cf.length === 0, JSON.stringify(cf));

  // dirty CAM flood: 60 distinct MACs in window 0
  let macRows = 'time\teth.src\n';
  for (let i = 0; i < 60; i++) macRows += `0\tde:ad:be:ef:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}\n`;
  const macF = detect(parseTable(macRows), {});
  ck('cam flood (60 MACs) -> flagged', macF.some((f) => f.rule === 'cam-mac-flood'), JSON.stringify(macF));
  ck('cam flood count correct', macF.find((f) => f.rule === 'cam-mac-flood').count === 60);

  // dirty DHCP starvation: 40 DISCOVER with distinct client MACs in window 0
  let dhRows = 'time\teth.src\tdhcp.type\n';
  for (let i = 0; i < 40; i++) dhRows += `0\t02:00:00:00:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}\t1\n`;
  const dh = detect(parseTable(dhRows), {});
  ck('dhcp starvation (40 DISCOVER) -> flagged', dh.some((f) => f.rule === 'dhcp-starvation'), JSON.stringify(dh));
  // negative control: a few legit DISCOVER must NOT flag starvation
  const dhOk = detect(parseTable('time\teth.src\tdhcp.type\n0\taa:aa:aa:aa:aa:aa\t1\n1\tbb:bb:bb:bb:bb:bb\t1'), {});
  ck('few DISCOVER -> no starvation', !dhOk.some((f) => f.rule === 'dhcp-starvation'));

  // dirty rogue DHCP: an OFFER with a gateway outside the allow-list
  const rogue = detect(parseTable('dhcp.type\tdhcp.router\n2\t10.0.0.66'), { allowGw: ['10.0.0.1'] });
  ck('rogue dhcp (bad gw, allow-list) -> flagged', rogue.some((f) => f.rule === 'rogue-dhcp'), JSON.stringify(rogue));
  // rogue via multiple servers, no allow-list
  const twoSrv = detect(parseTable('dhcp.type\tdhcp.router\n2\t10.0.0.1\n5\t10.0.0.66'), {});
  ck('two DHCP servers (no allow-list) -> flagged', twoSrv.some((f) => f.rule === 'rogue-dhcp'));
  // negative: offer from the allowed gw only
  const okGw = detect(parseTable('dhcp.type\tdhcp.router\n2\t10.0.0.1'), { allowGw: ['10.0.0.1'] });
  ck('allowed gw only -> no rogue finding', !okGw.some((f) => f.rule.startsWith('rogue')));

  // dirty VLAN double-tag
  const vlan = detect(parseTable('eth.src\tvlan.tags\naa:aa:aa:aa:aa:aa\t2'), {});
  ck('vlan double-tag -> flagged', vlan.some((f) => f.rule === 'vlan-double-tag'), JSON.stringify(vlan));
  const vlanOk = detect(parseTable('eth.src\tvlan.tags\naa:aa:aa:aa:aa:aa\t1'), {});
  ck('single tag -> no vlan finding', !vlanOk.some((f) => f.rule === 'vlan-double-tag'));

  // window threshold respected: 60 MACs spread across many windows must NOT flood
  let spread = 'time\teth.src\n';
  for (let i = 0; i < 60; i++) spread += `${i * 10}\tde:ad:be:ef:00:${(i & 255).toString(16).padStart(2, '0')}\n`;
  const spreadF = detect(parseTable(spread), { window: 2 });
  ck('60 MACs across windows -> no flood (windowing works)', !spreadF.some((f) => f.rule === 'cam-mac-flood'));

  const own = detect(parseTable('frame.time_epoch\tvlan.id\tdhcp.option.dhcp\tdhcp.option.router\n1\t1,20\t2\t10.0.0.66'), { allowGw: ['10.0.0.1'] }).map((f) => f.rule).sort().join();
  ck('the column names tshark prints', own === 'rogue-dhcp,vlan-double-tag', own);
  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

// ---- main ----
const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
const { opts, files } = parseArgs(argv);
let text = '';
try {
  if (files.length && files[0] !== '-') text = require('fs').readFileSync(files[0], 'utf8');
  else text = require('fs').readFileSync(0, 'utf8');
} catch (e) { console.error('read error: ' + e.message); process.exit(2); }
const findings = detect(parseTable(text), opts);
if (opts.json) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no L2 switched-network attacks detected.'); process.exit(0); }
console.log(`[!] ${findings.length} L2 attack indicator(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.rule}: ${f.evidence}`);
process.exit(0);
