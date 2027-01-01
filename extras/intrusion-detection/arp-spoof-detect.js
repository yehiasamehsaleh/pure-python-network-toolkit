#!/usr/bin/env node
'use strict';

/*
 * arp-spoof-detect.js - detect ARP spoofing / MITM from an ARP capture summary.
 * Node stdlib only, zero deps, offline. Authorized / your own captures only.
 *
 * ARP has no authentication: any host can reply "IP X is at MAC Y". An attacker poisons
 * victims (and often the gateway) so traffic flows through them - the classic LAN MITM.
 * The on-the-wire signatures are: one IP suddenly claimed by a second MAC, a flood of
 * unsolicited (gratuitous) replies, the GATEWAY's MAC changing, and one MAC answering for
 * many IPs. This flags all four. It is the ARP counterpart to l2-switch-attack-detect.js
 * (CAM flood / DHCP / VLAN), which deliberately leaves ARP to this tool.
 *
 * INPUT: TAB- or whitespace-separated text with a HEADER row naming columns (tshark
 *   `-T fields -E header=y`). Recognized columns (any subset; unknown columns ignored):
 *     time               frame epoch seconds (frame.time_epoch)   [optional]
 *     arp.opcode         1=request, 2=reply (arp.opcode)
 *     arp.src.hw_mac     sender MAC (arp.src.hw_mac)
 *     arp.src.proto_ipv4 sender IP  (arp.src.proto_ipv4)
 *     arp.dst.proto_ipv4 target IP  (arp.dst.proto_ipv4)
 *   A gratuitous ARP is detected when sender IP == target IP (announcing yourself).
 *
 * Example:
 *   tshark -r cap.pcap -Y arp -T fields -E header=y -e frame.time_epoch -e arp.opcode \
 *     -e arp.src.hw_mac -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 \
 *     | node arp-spoof-detect.js --gateway 10.0.0.1
 *
 * Usage:
 *   node arp-spoof-detect.js <capture.tsv>            # or pipe tshark output on stdin
 *   node arp-spoof-detect.js cap.tsv --gateway 10.0.0.1
 *   node arp-spoof-detect.js cap.tsv --json
 *   node arp-spoof-detect.js --window 5 --grat-flood 20 cap.tsv
 *   node arp-spoof-detect.js --selftest
 *
 * Options:
 *   --gateway IP    pin the real gateway IP; any MAC change for it is flagged high
 *   --window S      seconds per bucket for the gratuitous-flood rule (default 5)
 *   --grat-flood N  flag more than N gratuitous replies from one MAC in a window (default 20)
 *   --many-ips N    flag one MAC announcing more than N distinct IPs (default 5)
 *   --suppress-handover  downgrade a single, non-persistent IP->MAC change (a likely
 *                   DHCP/failover/HA-VIP move) from a high conflict to a low handover
 *                   note; keeps alternating (>=2 turns) or persistent (>=5 re-announce)
 *                   takeovers at high. Default off (every >1-MAC case is a high conflict).
 *   --json          machine-readable findings
 *   --selftest      built-in both-class tests
 */

const fs = require('fs');

const DEF = { window: 5, gratFlood: 20, manyIps: 5 };

function num(v) { const n = parseFloat(v); return Number.isFinite(n) ? n : null; }
const normMac = (m) => String(m || '').trim().toLowerCase();

// Parse a header+rows TSV/whitespace table into row objects keyed by column name.
function parseTable(text) {
  const lines = text.split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.trim() !== '');
  if (lines.length === 0) return [];
  const split = (l) => (l.includes('\t') ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => (h.trim() === 'frame.time_epoch' ? 'time' : h.trim())); // tshark's own name
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = split(lines[i]);
    const row = {};
    header.forEach((h, j) => { row[h] = (cells[j] !== undefined ? cells[j] : '').trim(); });
    rows.push(row);
  }
  return rows;
}

// Core analysis. rows: array of {time?, 'arp.opcode', 'arp.src.hw_mac', 'arp.src.proto_ipv4', 'arp.dst.proto_ipv4'}
function analyze(rows, opts = {}) {
  const o = { ...DEF, ...opts };
  const findings = [];

  // ip -> Set(mac) seen as the SENDER of a reply/announcement (who claims to own the IP)
  const ipToMacs = new Map();
  // ip -> time-ordered [{time, mac}] claims, for the turn-taking discriminator
  const ipTimeline = new Map();
  // mac -> Set(ip) it announces (for the "one MAC, many IPs" rule)
  const macToIps = new Map();
  // gratuitous replies per mac per time-window
  const gratByMacWindow = new Map();
  // ordered (time, ip, mac) for gateway-flip detection
  const gwTimeline = [];
  const gw = opts.gateway || null;

  for (const r of rows) {
    const op = r['arp.opcode'];
    const mac = normMac(r['arp.src.hw_mac']);
    const sip = (r['arp.src.proto_ipv4'] || '').trim();
    const tip = (r['arp.dst.proto_ipv4'] || '').trim();
    if (!mac || !sip) continue;
    const isReply = op === '2' || op === 2;
    const isGratuitous = sip === tip && tip !== '';

    // A reply (or a gratuitous announcement) is a claim that sip is owned by mac.
    if (isReply || isGratuitous) {
      if (!ipToMacs.has(sip)) ipToMacs.set(sip, new Set());
      ipToMacs.get(sip).add(mac);
      if (!ipTimeline.has(sip)) ipTimeline.set(sip, []);
      ipTimeline.get(sip).push({ time: num(r.time), mac });
      if (!macToIps.has(mac)) macToIps.set(mac, new Set());
      macToIps.get(mac).add(sip);
      if (gw && sip === gw) gwTimeline.push({ time: num(r.time), mac });
    }
    if (isGratuitous) {
      const t = num(r.time) || 0;
      if (!gratByMacWindow.has(mac)) gratByMacWindow.set(mac, []);
      gratByMacWindow.get(mac).push(t);
    }
  }

  // RULE 1: one IP claimed by more than one MAC = ARP spoofing of that host.
  // Turn-taking discriminator: an address handed over ONCE is normal (DHCP lease
  // reassignment, NIC failover, an HA cluster VIP moving). Two owners TAKING TURNS
  // (alternating >=2 times), or a late MAC that keeps re-announcing (>=5 times),
  // is active poisoning. With --suppress-handover a single, non-persistent handover
  // is downgraded to a low 'ip-mac-handover' note instead of a high conflict, cutting
  // the main false positive. Default OFF: every >1-MAC case stays a high conflict.
  for (const [ip, macs] of ipToMacs) {
    if (macs.size <= 1) continue;
    const seq = (ipTimeline.get(ip) || []).slice()
      .sort((a, b) => (Number.isFinite(a.time) && Number.isFinite(b.time) ? a.time - b.time : 0));
    let turns = 0;
    for (let i = 1; i < seq.length; i++) if (seq[i].mac !== seq[i - 1].mac) turns++;
    const lateMac = seq.length ? seq[seq.length - 1].mac : [...macs][macs.size - 1];
    const lateCount = seq.filter((e) => e.mac === lateMac).length;
    const persistent = turns >= 2 || lateCount >= 5;
    const pattern = persistent
      ? (turns >= 2 ? `alternating ownership (${turns} turns) - active cache poisoning` : `a second MAC re-announced ${lateCount}x - persistent takeover`)
      : `a single handover (${turns} turn, latest MAC seen ${lateCount}x) - could be a DHCP/failover/HA-VIP move, verify before calling it an attack`;
    if (o.suppressHandover && !persistent) {
      findings.push({
        rule: 'ip-mac-handover', severity: 'low', ip, macs: [...macs], turns, lateCount,
        evidence: `IP ${ip} was claimed by ${macs.size} MACs (${[...macs].join(', ')}), but as ${pattern}. ` +
          `Surfaced as low because --suppress-handover is on; a real poisoning would alternate or persist.`,
      });
    } else {
      findings.push({
        rule: 'ip-mac-conflict', severity: 'high', ip, macs: [...macs], turns, lateCount,
        evidence: `IP ${ip} is claimed by ${macs.size} different MACs (${[...macs].join(', ')}); ` +
          `ARP has no authentication, so a second MAC answering for an IP is the core ARP-poisoning signature. Pattern: ${pattern}.`,
      });
    }
  }

  // RULE 2: the pinned gateway's MAC changed during the capture = gateway MITM.
  if (gw) {
    const macs = [...new Set(gwTimeline.map((e) => e.mac))];
    if (macs.length > 1) {
      findings.push({
        rule: 'gateway-mac-change', severity: 'high', ip: gw, macs,
        evidence: `The gateway ${gw} was announced by ${macs.length} MACs (${macs.join(' -> ')}); ` +
          `poisoning the default gateway routes every host's egress through the attacker.`,
      });
    }
  }

  // RULE 3: gratuitous-ARP flood from one MAC in a window.
  let worstGrat = null;
  for (const [mac, times] of gratByMacWindow) { // the fullest window of that length, wherever it begins
    times.sort((a, b) => a - b);
    let count = 0;
    for (let i = 0, from = 0; i < times.length; i++) { while (times[i] - times[from] >= o.window) from++; count = Math.max(count, i - from + 1); }
    if (count > o.gratFlood && (!worstGrat || count > worstGrat.count)) worstGrat = { mac, count };
  }
  if (worstGrat) {
    findings.push({
      rule: 'gratuitous-arp-flood', severity: 'medium', mac: worstGrat.mac, count: worstGrat.count,
      evidence: `${worstGrat.count} gratuitous ARP replies from ${worstGrat.mac} within a ${o.window}s window ` +
        `(fires above ${o.gratFlood}); aggressive unsolicited announcements continuously overwrite victim caches.`,
    });
  }

  // RULE 4: one MAC announcing many IPs = spoofing many hosts at once.
  for (const [mac, ips] of macToIps) {
    if (ips.size > o.manyIps) {
      findings.push({
        rule: 'one-mac-many-ips', severity: 'medium', mac, count: ips.size,
        evidence: `MAC ${mac} announced ownership of ${ips.size} distinct IPs (fires above ${o.manyIps}); ` +
          `one host impersonating many addresses is bulk ARP poisoning (or a misconfigured proxy-ARP device).`,
      });
    }
  }

  // highest severity first, then by rule name for stability
  const sev = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => (sev[a.severity] - sev[b.severity]) || a.rule.localeCompare(b.rule));
  return findings;
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') o.json = true;
    else if (a === '--selftest') o.selftest = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a === '--gateway') o.gateway = argv[++i];
    else if (a === '--window') o.window = parseFloat(argv[++i]);
    else if (a === '--grat-flood') o.gratFlood = parseFloat(argv[++i]);
    else if (a === '--many-ips') o.manyIps = parseFloat(argv[++i]);
    else if (a === '--suppress-handover') o.suppressHandover = true;
    else o._.push(a);
  }
  return o;
}

function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.selftest) return process.exit(selftest());
  if (o.help) { process.stdout.write(fs.readFileSync(__filename, 'utf8').split('\n').slice(3, 46).join('\n') + '\n'); return; }

  let text;
  if (o._[0] && o._[0] !== '-') {
    try { text = fs.readFileSync(o._[0], 'utf8'); } catch (e) { console.error('cannot read input:', e.message); process.exit(2); }
  } else if (!process.stdin.isTTY) {
    text = fs.readFileSync(0, 'utf8');
  } else { console.error('need a capture.tsv file or piped tshark output (see --help)'); process.exit(2); }

  const rows = parseTable(text);
  const findings = analyze(rows, o);
  if (o.json) { console.log(JSON.stringify({ arpRows: rows.length, findings }, null, 2)); process.exit(findings.length ? 1 : 0); }
  console.log(`# analyzed ${rows.length} ARP row(s)`);
  if (findings.length === 0) { console.log('RESULT: clean - no ARP-spoofing indicators'); process.exit(0); }
  console.log(`RESULT: ${findings.length} indicator(s)`);
  for (const f of findings) console.log(`\n[${f.severity.toUpperCase()}] ${f.rule}\n  ${f.evidence}`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Selftest (both classes: clean capture -> silent, poisoned capture -> flagged)
// ---------------------------------------------------------------------------

function selftest() {
  let fails = 0;
  const ok = (c, m) => { if (!c) { console.log('  FAIL:', m); fails++; } else console.log('  ok  :', m); };
  const rule = (fs, name) => fs.find((f) => f.rule === name);

  // CLEAN capture: each IP answered by exactly one stable MAC (negative control).
  const clean = parseTable([
    'time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4',
    '1\t2\taa:aa:aa:00:00:01\t10.0.0.1\t10.0.0.5',
    '2\t2\taa:aa:aa:00:00:02\t10.0.0.2\t10.0.0.5',
    '3\t1\taa:aa:aa:00:00:05\t10.0.0.5\t10.0.0.1',
  ].join('\n'));
  ok(analyze(clean, { gateway: '10.0.0.1' }).length === 0, 'clean capture -> no findings (negative control)');

  // RULE 1: 10.0.0.1 claimed by two MACs.
  const conflict = parseTable([
    'time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4',
    '1\t2\taa:aa:aa:00:00:01\t10.0.0.1\t10.0.0.5',   // real gateway
    '2\t2\tbb:bb:bb:00:00:99\t10.0.0.1\t10.0.0.5',   // attacker claims the gateway IP
  ].join('\n'));
  let f = analyze(conflict);
  ok(rule(f, 'ip-mac-conflict'), 'two MACs for one IP -> ip-mac-conflict');
  ok(rule(f, 'ip-mac-conflict').macs.length === 2, 'conflict lists both competing MACs');

  // RULE 2: gateway MAC change (with --gateway pinned).
  f = analyze(conflict, { gateway: '10.0.0.1' });
  ok(rule(f, 'gateway-mac-change') && rule(f, 'gateway-mac-change').ip === '10.0.0.1', 'pinned gateway MAC change flagged');

  // RULE 3: gratuitous-ARP flood from one MAC in a window.
  const flood = ['time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4'];
  for (let i = 0; i < 25; i++) flood.push(`1\t2\tcc:cc:cc:00:00:01\t10.0.0.9\t10.0.0.9`); // sip==tip => gratuitous
  f = analyze(parseTable(flood.join('\n')), { window: 5, gratFlood: 20 });
  ok(rule(f, 'gratuitous-arp-flood') && rule(f, 'gratuitous-arp-flood').count === 25, '25 gratuitous replies -> flood flagged');
  // below threshold must NOT fire
  const few = ['time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4'];
  for (let i = 0; i < 5; i++) few.push(`1\t2\tcc:cc:cc:00:00:01\t10.0.0.9\t10.0.0.9`);
  ok(!rule(analyze(parseTable(few.join('\n'))), 'gratuitous-arp-flood'), '5 gratuitous replies stays under threshold (no false positive)');

  // RULE 4: one MAC announcing many IPs.
  const many = ['time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4'];
  for (let i = 1; i <= 8; i++) many.push(`1\t2\tdd:dd:dd:00:00:01\t10.0.0.${i}\t10.0.0.250`);
  f = analyze(parseTable(many.join('\n')));
  ok(rule(f, 'one-mac-many-ips') && rule(f, 'one-mac-many-ips').count === 8, 'one MAC for 8 IPs -> one-mac-many-ips');

  // whitespace (non-tab) input parses too
  const ws = parseTable('arp.opcode arp.src.hw_mac arp.src.proto_ipv4 arp.dst.proto_ipv4\n2 ab:cd:ef:00:00:01 10.0.0.1 10.0.0.5\n2 ab:cd:ef:00:00:02 10.0.0.1 10.0.0.5');
  ok(rule(analyze(ws), 'ip-mac-conflict'), 'whitespace-separated input also parsed');

  // severity ordering: high before medium
  const mixed = analyze(parseTable([
    'time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4',
    '1\t2\taa:aa:aa:00:00:01\t10.0.0.1\t10.0.0.5',
    '1\t2\tbb:bb:bb:00:00:02\t10.0.0.1\t10.0.0.5',
    ...Array.from({ length: 25 }, () => '1\t2\tcc:cc:cc:00:00:03\t10.0.0.9\t10.0.0.9'),
  ].join('\n')));
  ok(mixed[0].severity === 'high', 'findings sorted high-severity first');

  // RULE 1 turn-taking discriminator (--suppress-handover), both classes.
  // Default (flag off): the two-MAC conflict above still fires high (regression guard).
  ok(rule(analyze(conflict), 'ip-mac-conflict') && !rule(analyze(conflict), 'ip-mac-handover'),
    'default: a single 2-MAC change is still a high ip-mac-conflict (behavior preserved)');
  // With the flag: a single, non-persistent handover is downgraded to a low note.
  const sh = analyze(conflict, { suppressHandover: true });
  ok(!rule(sh, 'ip-mac-conflict') && rule(sh, 'ip-mac-handover') && rule(sh, 'ip-mac-handover').severity === 'low',
    'suppress-handover: a single handover -> low ip-mac-handover, not a high conflict');
  // But alternating ownership (>=2 turns) stays a high conflict even with the flag.
  const alt = parseTable([
    'time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4',
    '1\t2\taa:aa:aa:00:00:01\t10.0.0.1\t10.0.0.5',
    '2\t2\tbb:bb:bb:00:00:99\t10.0.0.1\t10.0.0.5',
    '3\t2\taa:aa:aa:00:00:01\t10.0.0.1\t10.0.0.5',
    '4\t2\tbb:bb:bb:00:00:99\t10.0.0.1\t10.0.0.5',
  ].join('\n'));
  ok(rule(analyze(alt, { suppressHandover: true }), 'ip-mac-conflict'),
    'suppress-handover: alternating ownership (turn-taking) still fires high (not suppressed)');
  // And a late MAC that re-announces persistently (>=5x) stays a high conflict.
  const persist = ['time\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4',
    '1\t2\taa:aa:aa:00:00:01\t10.0.0.1\t10.0.0.5'];
  for (let i = 2; i <= 6; i++) persist.push(`${i}\t2\tbb:bb:bb:00:00:99\t10.0.0.1\t10.0.0.5`);
  ok(rule(analyze(parseTable(persist.join('\n')), { suppressHandover: true }), 'ip-mac-conflict'),
    'suppress-handover: a persistent re-announcing takeover (5x) still fires high');

  if (fails) { console.log(`\nSELFTEST FAILED (${fails})`); return 1; }
  const announce = (step) => parseTable('frame.time_epoch\tarp.opcode\tarp.src.hw_mac\tarp.src.proto_ipv4\tarp.dst.proto_ipv4\n' + Array.from({ length: 24 }, (_, i) => `${3.2 + i * step}\t2\taa\t10.0.0.1\t10.0.0.1`).join('\n'));
  if (analyze(announce(4)).length !== 0 || analyze(announce(0.15)).map((f) => f.rule).join() !== 'gratuitous-arp-flood') { console.error('SELFTEST FAILED: time column of tshark, burst across a window border'); return 1; }
  console.log('\nSELFTEST OK (clean->silent, poisoned->flagged across all 4 rules + turn-taking discriminator, both classes)');
  return 0;
}

if (require.main === module) main();

module.exports = { parseTable, analyze };
