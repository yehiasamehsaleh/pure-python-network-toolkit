#!/usr/bin/env node
'use strict';
/*
 * scan-flood-detect.js - detect port scans, host sweeps and SYN floods from FLOW /
 * connection records (Zeek conn.log, nfdump, tshark, any CSV/TSV). Node stdlib only,
 * zero deps, offline. Authorized captures only.
 *
 * WHAT IT IS. Scanning and SYN-flood are CARDINALITY/RATE patterns across many flows,
 * not a property of one packet or one flow, so they need a flow-level view:
 *   - vertical scan  one SRC probes many PORTS on one DST   (map a host's services)
 *   - host sweep     one SRC probes one PORT on many DSTS   (find that service everywhere)
 *   - SYN flood      many SYN-no-data flows to one DST:PORT at high rate (fill the backlog)
 * A "probe" is a connection that did not carry data back - a SYN with no reply, a reset,
 * or an explicit resp_bytes of 0. Counting DISTINCT ports/dsts among probe flows, not all
 * flows, is what separates a scan from a busy server. (This is the flow-cardinality layer;
 * single-flow flag anomalies are flow-tcp-flags.js, web-log recon is recon-detect.py, and
 * host-log/connection ATT&CK rules are network-anomaly-detect.py - this fills the port-scan/
 * sweep/flood fan-out those do not.)
 *
 * WHY probe-only. A web server legitimately has thousands of flows to :443 from many
 * clients; counting ALL flows would flag it. Restricting to flows that got NO data back
 * (the hallmark of a probe that is mapping, not using, a service) is the discriminator.
 *
 * WHEN IT FAILS. If the records carry no state/resp_bytes/flags signal, the tool cannot
 * tell a probe from a real connection and counts every flow (noisier) - it says so. A slow
 * scan under the thresholds, or a scan spread across sources, is missed; a clean result is
 * not proof of safety.
 *
 * INPUT. Header row + rows (TSV or CSV). Recognized columns (any subset; others ignored):
 *     time       flow start epoch seconds           (ts, frame.time_epoch)   [for flood rate]
 *     src        originator IP                       (id.orig_h, ip.src)
 *     dst        responder IP                        (id.resp_h, ip.dst)
 *     dport      responder port                      (id.resp_p, dcerpc... no: tcp.dstport)
 *     proto      tcp/udp                             [optional]
 *     resp_bytes bytes the responder sent back       (resp_bytes, orig is NOT used) [probe if 0]
 *     state      Zeek conn_state (S0/REJ/RSTOS0/SF/..)                              [probe if no-reply]
 *     flags      OR-ed TCP flags int or SiLK letters                               [probe if SYN-only]
 *   Zeek example:
 *     cat conn.log | zeek-cut ts id.orig_h id.resp_h id.resp_p proto resp_bytes conn_state \
 *       | (echo "time\tsrc\tdst\tdport\tproto\tresp_bytes\tstate"; cat) | node scan-flood-detect.js
 *
 * USAGE
 *   node scan-flood-detect.js <flows.tsv>            # or pipe on stdin
 *   node scan-flood-detect.js flows.tsv --json
 *   node scan-flood-detect.js --vertical 15 --sweep 12 --flood 300 --flood-rate 50 flows.tsv
 *   node scan-flood-detect.js --selftest
 *
 * Exit: 0 no findings (or selftest ok), 1 findings present (or selftest fail), 2 usage error.
 */

const fs = require('fs');

const DEF = { vertical: 15, sweep: 12, flood: 300, floodRate: 50 };

// A Zeek conn_state that means the responder never delivered data (a probe).
const NO_REPLY_STATES = new Set(['S0', 'REJ', 'RSTOS0', 'RSTR', 'SH', 'SHR', 'OTH']);

// -------------------------------------------------------------- parse
function mapColumns(low) {
  const alias = {
    time: ['time', 'ts', 'frame.time_epoch', 'timestamp'],
    src: ['src', 'id.orig_h', 'ip.src', 'source', 'srcip'],
    dst: ['dst', 'id.resp_h', 'ip.dst', 'dest', 'dstip'],
    dport: ['dport', 'id.resp_p', 'tcp.dstport', 'dstport', 'port'],
    proto: ['proto', 'protocol'],
    resp_bytes: ['resp_bytes', 'resp_ip_bytes', 'bytes_resp', 'respbytes'],
    state: ['state', 'conn_state', 'connstate'],
    flags: ['flags', 'tcp.flags', 'tcpflags'],
  };
  const idx = {};
  for (const [canon, names] of Object.entries(alias)) {
    const at = low.findIndex((c) => names.includes(c));
    if (at >= 0) idx[canon] = at;
  }
  if (idx.src === undefined || idx.dst === undefined || idx.dport === undefined) return null;
  return idx;
}

function parse(text) {
  const lines = text.split(/\r?\n/);
  let header = null;
  const rows = [];
  const skipped = [];
  let haveProbeSignal = false;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (raw.trim() === '' || raw.startsWith('#')) continue;
    const cells = raw.includes('\t') ? raw.split('\t') : raw.split(',');
    const low = cells.map((c) => c.trim().toLowerCase());
    if (header === null) {
      const idx = mapColumns(low);
      if (idx) { header = idx; haveProbeSignal = idx.resp_bytes !== undefined || idx.state !== undefined || idx.flags !== undefined; continue; }
      skipped.push({ line: i + 1, reason: 'no recognizable header (need columns naming src, dst, dport)' });
      header = false; continue;
    }
    if (header === false) { skipped.push({ line: i + 1, reason: 'no header was recognized' }); continue; }
    const get = (n) => (header[n] !== undefined && header[n] < cells.length ? cells[header[n]].trim() : '');
    const src = get('src'), dst = get('dst'), dportRaw = get('dport');
    if (!src || !dst) { skipped.push({ line: i + 1, reason: 'missing src or dst' }); continue; }
    const dport = parseInt(dportRaw, 10);
    if (!Number.isInteger(dport)) { skipped.push({ line: i + 1, reason: `non-integer dport ${JSON.stringify(dportRaw)}` }); continue; }
    const respBytes = header.resp_bytes !== undefined ? parseInt(get('resp_bytes'), 10) : NaN;
    const state = get('state');
    const flags = get('flags');
    rows.push({
      time: parseFloat(get('time')), src, dst, dport, proto: (get('proto') || '').toLowerCase(),
      respBytes, state, flags,
    });
  }
  return { rows, skipped, haveProbeSignal, header: header && header !== false };
}

// Is this flow a "probe" (no data came back)? Uses whatever signal is present.
function isProbe(r, haveSignal) {
  if (!haveSignal) return true; // no signal: treat every flow as a candidate (noisier - caller is told)
  if (Number.isInteger(r.respBytes)) return r.respBytes === 0;
  if (r.state) return NO_REPLY_STATES.has(r.state.toUpperCase());
  if (r.flags !== '') {
    // SYN set (bit 2 / letter S) but not ACK (bit 16 / letter A) = unanswered SYN
    const n = parseInt(r.flags, 10);
    if (Number.isInteger(n)) return (n & 0x02) !== 0 && (n & 0x10) === 0;
    const up = r.flags.toUpperCase();
    return up.includes('S') && !up.includes('A');
  }
  return false;
}

// -------------------------------------------------------------- detect
function detect(parsed, opts = {}) {
  const o = { ...DEF, ...opts };
  const probes = parsed.rows.filter((r) => isProbe(r, parsed.haveProbeSignal));
  const findings = [];
  const uniq = (a) => [...new Set(a)];

  // vertical scan: one src -> one dst, many distinct ports
  const bySrcDst = new Map();
  for (const r of probes) { const k = `${r.src}|${r.dst}`; (bySrcDst.get(k) || bySrcDst.set(k, []).get(k)).push(r); }
  for (const [k, l] of bySrcDst) {
    const ports = uniq(l.map((r) => r.dport));
    if (ports.length < o.vertical) continue;
    const [src, dst] = k.split('|');
    const open = uniq(parsed.rows.filter((r) => r.src === src && r.dst === dst && !isProbe(r, parsed.haveProbeSignal)).map((r) => r.dport)).sort((a, b) => a - b);
    findings.push({ rule: 'port-scan', severity: 'medium', mitre: ['T1046', 'Network Service Discovery'], src, dst,
      ports: ports.length, open, count: l.length,
      evidence: `${src} probed ${ports.length} distinct ports on ${dst} without data in reply` + (open.length ? `; found open: ${open.slice(0, 12).join(', ')}` : '') + '.' });
  }

  // host sweep: one src -> one port, many distinct dsts
  const bySrcPort = new Map();
  for (const r of probes) { const k = `${r.src}|${r.dport}`; (bySrcPort.get(k) || bySrcPort.set(k, []).get(k)).push(r); }
  for (const [k, l] of bySrcPort) {
    const dsts = uniq(l.map((r) => r.dst));
    if (dsts.length < o.sweep) continue;
    const [src, port] = k.split('|');
    findings.push({ rule: 'host-sweep', severity: 'medium', mitre: ['T1046', 'Network Service Discovery'], src, dport: +port,
      dsts: dsts.length, count: l.length,
      evidence: `${src} probed port ${port} on ${dsts.length} distinct hosts (looking for that service across the network).` });
  }

  // SYN flood: many probe flows to one dst:port at high rate
  const byDstPort = new Map();
  for (const r of probes) { const k = `${r.dst}|${r.dport}`; (byDstPort.get(k) || byDstPort.set(k, []).get(k)).push(r); }
  for (const [k, l] of byDstPort) {
    if (l.length < o.flood) continue;
    const times = l.map((r) => r.time).filter((t) => Number.isFinite(t));
    const span = times.length >= 2 ? Math.max(1e-6, Math.max(...times) - Math.min(...times)) : null;
    const rate = span ? l.length / span : null;
    if (rate !== null && rate < o.floodRate) continue; // have timing and it is below rate -> not a flood
    const [dst, port] = k.split('|');
    const srcs = uniq(l.map((r) => r.src));
    findings.push({ rule: 'syn-flood', severity: 'high', mitre: ['T1498.001', 'Direct Network Flood'], dst, dport: +port,
      count: l.length, sources: srcs.length, rate: rate ? Math.round(rate) : null,
      evidence: `${l.length} unanswered connection attempts to ${dst}:${port} from ${srcs.length} source${srcs.length > 1 ? 's' : ''}` + (rate ? `, about ${Math.round(rate)}/s` : ' (no timestamps, rate unknown)') + '.' });
  }

  const sev = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sev[a.severity] - sev[b.severity]);
  return { findings, stats: { flows: parsed.rows.length, probes: probes.length, probe_signal: parsed.haveProbeSignal, skipped: parsed.skipped.length } };
}

// -------------------------------------------------------------- cli
function render(res, parsed) {
  const L = [];
  L.push(`${res.stats.flows} flows (${res.stats.probes} probe/no-reply${res.stats.probe_signal ? '' : ' - NO probe signal column, every flow counted as a candidate (noisier)'}), ${res.stats.skipped} skipped.`);
  if (!res.findings.length) { L.push('No scan/sweep/flood findings. (A clean result is not proof: a slow or distributed scan can stay under the thresholds.)'); return L.join('\n'); }
  for (const f of res.findings) {
    L.push('');
    L.push(`[${f.severity}] ${f.rule} (${f.mitre[0]} ${f.mitre[1]})`);
    L.push(`  ${f.evidence}`);
  }
  return L.join('\n');
}

function main(argv) {
  const opts = {}; let file = null; let json = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--selftest') return selftest();
    else if (a === '--json') json = true;
    else if (a === '--vertical') opts.vertical = int(argv[++i], a);
    else if (a === '--sweep') opts.sweep = int(argv[++i], a);
    else if (a === '--flood') opts.flood = int(argv[++i], a);
    else if (a === '--flood-rate') opts.floodRate = int(argv[++i], a);
    else if (a === '-h' || a === '--help') { process.stdout.write(helpText()); return 0; }
    else if (a.startsWith('-')) return usage(`unknown option ${a}`);
    else file = a;
  }
  if (opts._err) return usage(opts._err);
  let text;
  try { text = file ? fs.readFileSync(file, 'utf8') : fs.readFileSync(0, 'utf8'); } catch (e) { return usage(`cannot read input: ${e.code || e.message}`); }
  if (text.trim() === '') return usage('empty input (pass a flow TSV/CSV or pipe it on stdin)');
  const parsed = parse(text);
  const res = detect(parsed, opts);
  if (json) process.stdout.write(JSON.stringify({ findings: res.findings, stats: res.stats, skipped: parsed.skipped }, null, 2) + '\n');
  else {
    process.stdout.write(render(res, parsed) + '\n');
    if (parsed.skipped.length) process.stderr.write(parsed.skipped.map((s) => `skipped line ${s.line}: ${s.reason}`).join('\n') + '\n');
  }
  return res.findings.length ? 1 : 0;
}
function int(v, flag) { const n = parseInt(v, 10); if (!Number.isInteger(n) || n < 1) { /* defer error */ return NaN; } return n; }
function usage(msg) { process.stderr.write(`scan-flood-detect: ${msg}\nRun with --help for usage.\n`); return 2; }
function helpText() {
  return 'scan-flood-detect.js - port scan / host sweep / SYN flood from flow records\n' +
    '  node scan-flood-detect.js <flows.tsv> [--vertical N] [--sweep N] [--flood N] [--flood-rate R] [--json]\n' +
    '  node scan-flood-detect.js --selftest\n' +
    'Input: header + rows (TSV/CSV) naming src, dst, dport (+ time/resp_bytes/state/flags).\n';
}

// -------------------------------------------------------------- self-test
function selftest() {
  let checks = 0; const fails = [];
  const ok = (c, m) => { checks++; if (!c) fails.push(m); };
  const run = (text, opts) => detect(parse(text), opts);
  const rules = (res) => res.findings.map((f) => f.rule).sort();
  const H = 'time\tsrc\tdst\tdport\tresp_bytes';
  const row = (t, s, d, p, rb) => `${t}\t${s}\t${d}\t${p}\t${rb}`;

  // vertical scan: 20 ports probed (resp_bytes 0), one open (resp_bytes>0) -> port-scan; 5 ports -> nothing
  const scan = [H]; for (let p = 1; p <= 20; p++) scan.push(row(p / 10, 'A', 'B', p, p === 7 ? 120 : 0));
  let r = run(scan.join('\n'));
  ok(rules(r).includes('port-scan'), 'vertical: 20 probed ports -> port-scan');
  ok(r.findings.find((f) => f.rule === 'port-scan').open.includes(7), 'vertical: the one replying port (7) reported as open');
  const few = [H]; for (let p = 1; p <= 5; p++) few.push(row(p, 'A', 'B', p, 0));
  ok(run(few.join('\n')).findings.length === 0, 'vertical: 5 ports is NOT a scan (clean negative control)');

  // host sweep: one src, port 445, 15 dsts -> host-sweep; 5 dsts -> nothing
  const sweep = [H]; for (let i = 1; i <= 15; i++) sweep.push(row(i, 'A', `10.0.0.${i}`, 445, 0));
  ok(rules(run(sweep.join('\n'))).includes('host-sweep'), 'sweep: port 445 on 15 hosts -> host-sweep');
  const sweepFew = [H]; for (let i = 1; i <= 5; i++) sweepFew.push(row(i, 'A', `10.0.0.${i}`, 445, 0));
  ok(run(sweepFew.join('\n')).findings.length === 0, 'sweep: 5 hosts is NOT a sweep (clean negative control)');

  // SYN flood: 400 unanswered to B:80 in 2s (rate 200/s) -> syn-flood; 400 over 100s (4/s) -> not
  const flood = [H]; for (let i = 0; i < 400; i++) flood.push(row(i * 0.005, `198.51.100.${i % 250}`, 'B', 80, 0));
  ok(rules(run(flood.join('\n'))).includes('syn-flood'), 'flood: 400 unanswered @200/s -> syn-flood');
  const slow = [H]; for (let i = 0; i < 400; i++) slow.push(row(i * 0.25, `198.51.100.${i % 250}`, 'B', 80, 0));
  ok(!rules(run(slow.join('\n'))).includes('syn-flood'), 'flood: 400 unanswered @4/s is under the rate (no false positive)');

  // probe discriminator: a busy server (many flows WITH replies) to :443 is NOT flagged
  const busy = [H]; for (let i = 0; i < 400; i++) busy.push(row(i * 0.005, `198.51.100.${i % 250}`, 'B', 443, 5000));
  ok(run(busy.join('\n')).findings.length === 0, 'probe discriminator: 400 answered flows to a server -> nothing (the key FP guard)');

  // conn_state signal (no resp_bytes column): S0 = no reply = probe
  const stateScan = ['src\tdst\tdport\tstate']; for (let p = 1; p <= 20; p++) stateScan.push(`A\tB\t${p}\tS0`);
  ok(rules(run(stateScan.join('\n'))).includes('port-scan'), 'state signal: 20 S0 flows -> port-scan (conn_state path)');
  const stateSf = ['src\tdst\tdport\tstate']; for (let p = 1; p <= 20; p++) stateSf.push(`A\tB\t${p}\tSF`);
  ok(run(stateSf.join('\n')).findings.length === 0, 'state signal: 20 SF (established+data) flows -> nothing');

  // no probe-signal column: every flow counted, flagged + stats say so
  const noSig = ['src\tdst\tdport']; for (let p = 1; p <= 20; p++) noSig.push(`A\tB\t${p}`);
  const nr = run(noSig.join('\n'));
  ok(rules(nr).includes('port-scan') && nr.stats.probe_signal === false, 'no-signal: counts all flows + flags probe_signal=false');

  // input accounting: malformed rows skipped, not dropped silently
  const bad = run(['src\tdst\tdport\tresp_bytes', 'A\tB\t80\t0', 'A\t\t80\t0', 'A\tB\tNOTPORT\t0'].join('\n'));
  ok(bad.stats.skipped === 2, 'accounting: missing-dst and non-integer-port rows both skipped');

  if (fails.length) { process.stdout.write(`SELFTEST FAILED (${fails.length}/${checks})\n` + fails.map((f) => '  - ' + f).join('\n') + '\n'); return 1; }
  process.stdout.write(`SELFTEST OK (${checks} checks)\n`); return 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { parse, detect, isProbe };
