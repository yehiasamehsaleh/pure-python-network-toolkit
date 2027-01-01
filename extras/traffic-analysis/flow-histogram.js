#!/usr/bin/env node
/*
 * flow-histogram.js - time-based and distribution histograms over NetFlow / IPFIX / SiLK flow records,
 * for traffic-pattern analysis. Node stdlib only, zero deps, offline. Authorized logs only.
 *
 * Input is a header TSV, one flow per line. Column names are matched case-insensitively against a set of
 * common aliases, and any subset may be present:
 *   src IP   : saddr | src_ip | srcaddr | sip | srcip | src | source
 *   dst IP   : daddr | dst_ip | dstaddr | dip | dstip | dst | dest | destination
 *   src port : sport | src_port | srcport | spt
 *   dst port : dport | dst_port | dstport | dpt
 *   proto    : proto | protocol | pr
 *   start    : start | stime | starttime | start_time | first | ts | timestamp | time
 *   end      : end | etime | endtime | end_time | last
 *   packets  : packets | pkts | pkt | packet
 *   bytes    : bytes | octets | byte | bytecount
 * Times are epoch seconds, epoch milliseconds (auto-detected), or an ISO-8601 string. An ISO string with
 * no timezone is read as UTC, and all bin labels are emitted in UTC, so output is timezone-independent.
 *
 * Modes (pick one; default is time-bins):
 *   --time-bins [interval]   bin flows by start time; interval = 1m|5m|15m|1h|1d (default 5m). Empty bins
 *                            between the first and last populated bin are shown with zero counts.
 *   --top-talkers <N>        top N IPs, ranked by --by flows|bytes|packets (default bytes),
 *                            over --direction src|dst|both (default src).
 *   --port-dist              port distribution, top ports by flow count, --direction src|dst|both (default dst).
 *   --protocol-dist          protocol distribution bucketed into tcp / udp / icmp / other.
 * Common: --filter <expr>  pre-filter, e.g. "proto=tcp", "dport=80", "saddr=192.0.2.10/192.0.2.11"
 *                          (conditions joined by , or ; are AND-ed; values joined by / are OR-ed).
 *         --json           machine-readable output. For --time-bins this is an array of bin objects.
 *         --width <N>      ASCII bar width (default 32).  --input <file> | -i <file>  (else reads stdin).
 *
 * Usage:
 *   node flow-histogram.js flows.tsv --time-bins 5m
 *   node flow-histogram.js -i flows.tsv --top-talkers 10 --by bytes --direction src
 *   node flow-histogram.js flows.tsv --port-dist --json
 *   node flow-histogram.js flows.tsv --protocol-dist --filter "saddr=192.0.2.10"
 *   node flow-histogram.js --selftest
 */
'use strict';

// ---- column aliases (canonical -> accepted header names, all lower-case) ----
const COLS = {
  saddr:   ['saddr', 'src_ip', 'srcaddr', 'sip', 'srcip', 'src', 'source', 'sa', 'id.orig_h'],
  daddr:   ['daddr', 'dst_ip', 'dstaddr', 'dip', 'dstip', 'dst', 'dest', 'destination', 'da', 'id.resp_h'],
  sport:   ['sport', 'src_port', 'srcport', 'spt', 'sp', 'id.orig_p'],
  dport:   ['dport', 'dst_port', 'dstport', 'dpt', 'dp', 'id.resp_p'],
  proto:   ['proto', 'protocol', 'pr', 'pro'],
  start:   ['start', 'stime', 'starttime', 'start_time', 'first', 'ts', 'timestamp', 'time'],
  end:     ['end', 'etime', 'endtime', 'end_time', 'last', 'te'],
  packets: ['packets', 'pkts', 'pkt', 'packet', 'ipkt'],
  bytes:   ['bytes', 'octets', 'byte', 'bytecount', 'ibyt'],
};
const ALIAS_TO_CANON = (() => { const m = {}; for (const c in COLS) for (const a of COLS[c]) m[a] = c; return m; })();

const INTERVALS = { '1m': 60, '5m': 300, '15m': 900, '1h': 3600, '1d': 86400 };
const PROTO_NUM = { '6': 'tcp', '17': 'udp', '1': 'icmp', '58': 'ipv6-icmp', '47': 'gre', '50': 'esp' };

// ---- parsing helpers ----
function parseInterval(s) {
  const k = String(s).trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(INTERVALS, k)) return INTERVALS[k];
  const m = k.match(/^(\d+)(s|m|h|d)$/);
  if (m) return parseInt(m[1], 10) * ({ s: 1, m: 60, h: 3600, d: 86400 })[m[2]];
  return NaN;
}

// epoch seconds, epoch milliseconds, or ISO-8601 -> epoch SECONDS (float). NaN when unparseable.
function parseTime(v) {
  if (v === undefined || v === null) return NaN;
  const s = String(v).trim();
  if (s === '') return NaN;
  if (/^-?\d+(\.\d+)?$/.test(s)) {
    let n = parseFloat(s);
    if (n > 1e11) n = n / 1000; // 11+ digit integer is epoch milliseconds
    return n;
  }
  // SiLK writes 2024/01/15T08:00:00, nfdump 2024-01-15 08:00:00; both without a zone, read as UTC
  let iso = s.replace(/^(\d{4})\/(\d{1,2})\/(\d{1,2})/, '$1-$2-$3').replace(' ', 'T');
  if (iso.indexOf('T') !== -1 && !/([zZ]|[+-]\d{2}:?\d{2})$/.test(iso)) iso += 'Z'; // force UTC
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? NaN : ms / 1000;
}

function numOr0(s) { const n = parseFloat(s); return Number.isFinite(n) ? n : 0; }

function normProto(p) {
  const s = String(p === undefined || p === null ? '' : p).trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(PROTO_NUM, s) ? PROTO_NUM[s] : s;
}
function protoBucket(p) {
  const n = normProto(p);
  return (n === 'tcp' || n === 'udp' || n === 'icmp') ? n : 'other';
}

// ---- formatting ----
function fmtBin(epochSec) {
  const d = new Date(epochSec * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`;
}
function fmtBytes(b) {
  if (!Number.isFinite(b)) b = 0;
  if (b < 1024) return `${Math.round(b)} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let v = b / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${units[i]}`;
}
// number of '#' characters for a value relative to max, within width; a non-zero value always shows >= 1.
function barFor(value, max, width) {
  if (max <= 0 || value <= 0) return 0;
  let n = Math.round((value / max) * width);
  if (n < 1) n = 1;
  if (n > width) n = width;
  return n;
}
function barStr(value, max, width) {
  const n = barFor(value, max, width);
  return '#'.repeat(n) + ' '.repeat(width - n);
}

// ---- flow record parsing ----
function parseFlows(text) {
  // Zeek has its column names in the #fields line
  const lines = String(text).replace(/^#fields\t/m, '').split(/\r?\n/).filter((l) => l.trim() !== '' && !l.trim().startsWith('#'));
  if (!lines.length) return { flows: [], idx: {}, header: [] };
  const delim = lines[0].includes('\t') ? '\t' : lines[0].includes('|') ? '|' : ','; // | = rwcut of SiLK, comma = nfdump
  const header = lines[0].split(delim).map((h) => h.trim().toLowerCase());
  const idx = {};
  header.forEach((h, i) => { const c = ALIAS_TO_CANON[h]; if (c !== undefined && idx[c] === undefined) idx[c] = i; });
  const flows = [];
  for (let i = 1; i < lines.length; i++) {
    const f = lines[i].split(delim);
    const get = (c) => (idx[c] !== undefined && f[idx[c]] !== undefined ? String(f[idx[c]]).trim() : '');
    flows.push({
      saddr: get('saddr'), daddr: get('daddr'),
      sport: get('sport'), dport: get('dport'),
      proto: get('proto'),
      start: parseTime(get('start')),
      end: parseTime(get('end')),
      packets: numOr0(get('packets')),
      bytes: numOr0(get('bytes')),
    });
  }
  return { flows, idx, header };
}

// ---- filter ----
function parseFilter(expr) {
  const conds = [];
  for (const part of String(expr).split(/[,;]/).map((s) => s.trim()).filter(Boolean)) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const raw = part.slice(0, eq).trim().toLowerCase();
    const field = ALIAS_TO_CANON[raw] || raw;
    const vals = part.slice(eq + 1).split('/').map((s) => s.trim().toLowerCase()).filter((s) => s !== '');
    if (vals.length) conds.push({ field, vals });
  }
  return conds;
}
function matchFilter(flow, conds) {
  for (const c of conds) {
    let fv, vals;
    if (c.field === 'proto') { fv = normProto(flow.proto); vals = c.vals.map(normProto); }
    else { fv = String(flow[c.field] === undefined ? '' : flow[c.field]).toLowerCase(); vals = c.vals; }
    if (!vals.includes(fv)) return false;
  }
  return true;
}
function applyFilter(flows, expr) {
  if (!expr) return flows;
  const conds = parseFilter(expr);
  if (!conds.length) return flows;
  return flows.filter((f) => matchFilter(f, conds));
}

// ---- modes ----
const MAX_BINS = 1e6;
function timeBins(flows, interval) {
  const map = new Map();
  let minB = Infinity, maxB = -Infinity, skipped = 0;
  for (const f of flows) {
    const t = f.start;
    if (!Number.isFinite(t)) { skipped++; continue; }
    const b = Math.floor(t / interval) * interval;
    if (!map.has(b)) map.set(b, { flows: 0, packets: 0, bytes: 0 });
    const o = map.get(b);
    o.flows += 1; o.packets += f.packets; o.bytes += f.bytes;
    if (b < minB) minB = b;
    if (b > maxB) maxB = b;
  }
  if (minB === Infinity) return { bins: [], skipped };
  const nBins = (maxB - minB) / interval + 1;
  if (nBins > MAX_BINS) return { bins: [], skipped, error: `time span needs ${Math.round(nBins)} bins (> ${MAX_BINS}); use a larger --time-bins interval` };
  const bins = [];
  for (let b = minB; b <= maxB; b += interval) {
    const o = map.get(b) || { flows: 0, packets: 0, bytes: 0 };
    bins.push({ bin: b, label: fmtBin(b), flows: o.flows, packets: o.packets, bytes: o.bytes });
  }
  return { bins, skipped };
}

function aggregateBy(flows, keyFn) {
  const map = new Map();
  for (const f of flows) {
    const keys = keyFn(f);
    for (const k of keys) {
      if (k === '' || k === undefined || k === null) continue;
      if (!map.has(k)) map.set(k, { flows: 0, bytes: 0, packets: 0 });
      const o = map.get(k);
      o.flows += 1; o.bytes += f.bytes; o.packets += f.packets;
    }
  }
  return map;
}

function topTalkers(flows, n, by, direction) {
  const metric = (by === 'flows' || by === 'packets') ? by : 'bytes';
  const dir = direction || 'src';
  const map = aggregateBy(flows, (f) => {
    const k = [];
    if (dir === 'src' || dir === 'both') k.push(f.saddr);
    if (dir === 'dst' || dir === 'both') k.push(f.daddr);
    return k;
  });
  const arr = [...map.entries()].map(([ip, o]) => ({ ip, flows: o.flows, bytes: o.bytes, packets: o.packets }));
  arr.sort((a, b) => (b[metric] - a[metric]) || (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0));
  return arr.slice(0, n);
}

function portDist(flows, n, direction) {
  const dir = direction || 'dst';
  const map = aggregateBy(flows, (f) => {
    const k = [];
    if (dir === 'src' || dir === 'both') k.push(f.sport);
    if (dir === 'dst' || dir === 'both') k.push(f.dport);
    return k;
  });
  const arr = [...map.entries()].map(([port, o]) => ({ port, flows: o.flows, bytes: o.bytes, packets: o.packets }));
  arr.sort((a, b) => (b.flows - a.flows) || (parseInt(a.port, 10) - parseInt(b.port, 10)) || (a.port < b.port ? -1 : 1));
  return n && n > 0 ? arr.slice(0, n) : arr;
}

function protocolDist(flows) {
  const map = aggregateBy(flows, (f) => [protoBucket(f.proto)]);
  const arr = [...map.entries()].map(([proto, o]) => ({ proto, flows: o.flows, bytes: o.bytes, packets: o.packets }));
  arr.sort((a, b) => (b.flows - a.flows) || (a.proto < b.proto ? -1 : a.proto > b.proto ? 1 : 0));
  return arr;
}

// ---- text rendering ----
function renderTimeBins(bins, width) {
  if (!bins.length) return '(no flows with a parseable start time)';
  let max = 0; for (const b of bins) if (b.flows > max) max = b.flows;
  return bins.map((b) => `${b.label}  |${barStr(b.flows, max, width)}| ${b.flows} flows  ${fmtBytes(b.bytes)}`).join('\n');
}
function renderTalkers(talkers, by, width) {
  if (!talkers.length) return '(no matching flows)';
  const metric = (by === 'flows' || by === 'packets') ? by : 'bytes';
  let max = 0; for (const t of talkers) if (t[metric] > max) max = t[metric];
  return talkers.map((t, i) =>
    `${String(i + 1).padStart(3)}  ${t.ip.padEnd(15)} |${barStr(t[metric], max, width)}| ${fmtBytes(t.bytes)}  (${t.flows} flows, ${t.packets} pkts)`).join('\n');
}
function renderPorts(ports, width) {
  if (!ports.length) return '(no ports found)';
  let max = 0; for (const p of ports) if (p.flows > max) max = p.flows;
  return ports.map((p) =>
    `port ${String(p.port).padStart(5)}  |${barStr(p.flows, max, width)}| ${p.flows} flows  ${fmtBytes(p.bytes)}`).join('\n');
}
function renderProtos(protos, width) {
  if (!protos.length) return '(no flows)';
  let max = 0, total = 0; for (const p of protos) { if (p.flows > max) max = p.flows; total += p.flows; }
  return protos.map((p) => {
    const pct = total ? (100 * p.flows / total).toFixed(1) : '0.0';
    return `${p.proto.padEnd(6)} |${barStr(p.flows, max, width)}| ${p.flows} flows (${pct}%)  ${fmtBytes(p.bytes)}`;
  }).join('\n');
}

function usage() {
  return [
    'flow-histogram.js - time-based & distribution histograms over NetFlow/IPFIX/SiLK flow TSV records',
    'usage:',
    '  node flow-histogram.js [file] [--time-bins 1m|5m|15m|1h|1d]   (default mode, default 5m)',
    '  node flow-histogram.js [file] --top-talkers N [--by flows|bytes|packets] [--direction src|dst|both]',
    '  node flow-histogram.js [file] --port-dist [--direction src|dst|both]',
    '  node flow-histogram.js [file] --protocol-dist',
    'common: --filter "proto=tcp,dport=80" --json --width N --input/-i file (else stdin) --selftest --help',
  ].join('\n');
}

// ---- argv ----
function parseArgs(argv) {
  const o = { json: false, mode: null, interval: '5m', topN: 10, by: 'bytes', direction: null, filter: null, width: 32, input: null };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '--json': o.json = true; break;
      case '--time-bins': { o.mode = 'time-bins'; const v = argv[i + 1]; if (v && /^\d+[smhd]$/.test(v)) { o.interval = v; i++; } break; }
      case '--top-talkers': { o.mode = 'top-talkers'; const v = argv[i + 1]; if (v && /^\d+$/.test(v)) { o.topN = parseInt(v, 10); i++; } break; }
      case '--port-dist': o.mode = 'port-dist'; break;
      case '--protocol-dist': o.mode = 'protocol-dist'; break;
      case '--by': o.by = (argv[++i] || '').toLowerCase(); break;
      case '--direction': o.direction = (argv[++i] || '').toLowerCase(); break;
      case '--filter': o.filter = argv[++i]; break;
      case '--width': { const n = parseInt(argv[++i], 10); if (Number.isFinite(n) && n > 0) o.width = n; break; }
      case '--input': case '-i': o.input = argv[++i]; break;
      default: rest.push(a);
    }
  }
  if (!o.input) { const pos = rest.find((r) => !r.startsWith('-')); if (pos) o.input = pos; }
  if (!o.mode) o.mode = 'time-bins';
  if (!o.direction) o.direction = (o.mode === 'port-dist') ? 'dst' : 'src';
  return o;
}

function run(text, o) {
  const parsed = parseFlows(text);
  if (parsed.header.length && !Object.keys(parsed.idx).length) return { kind: 'error', error: 'NOT ANALYZED: no known column in the header line: ' + parsed.header.join(' ').slice(0, 100) };
  const parts = o.filter ? String(o.filter).split(/[,;]/).filter((p) => p.trim()) : [];
  const unread = parts.filter((p) => !parseFilter(p).some((c) => COLS[c.field]));
  if (unread.length) return { kind: 'error', error: `filter "${unread[0].trim()}" is not of the form column=value (columns: ${Object.keys(COLS).join(' ')})` };
  const flows = applyFilter(parsed.flows, o.filter);
  if (o.mode === 'top-talkers') {
    const t = topTalkers(flows, o.topN, o.by, o.direction);
    return { kind: 'top-talkers', data: t, text: () => `top ${o.topN} talkers by ${(o.by === 'flows' || o.by === 'packets') ? o.by : 'bytes'} (${o.direction}):  ${flows.length} flows\n` + renderTalkers(t, o.by, o.width) };
  }
  if (o.mode === 'port-dist') {
    const p = portDist(flows, o.topN, o.direction);
    return { kind: 'port-dist', data: p, text: () => `port distribution (${o.direction}):  ${flows.length} flows\n` + renderPorts(p, o.width) };
  }
  if (o.mode === 'protocol-dist') {
    const p = protocolDist(flows);
    return { kind: 'protocol-dist', data: p, text: () => `protocol distribution:  ${flows.length} flows\n` + renderProtos(p, o.width) };
  }
  // default: time-bins
  const interval = parseInterval(o.interval);
  if (!Number.isFinite(interval)) return { kind: 'error', error: `bad interval "${o.interval}" (use 1m|5m|15m|1h|1d)` };
  const r = timeBins(flows, interval);
  if (r.error) return { kind: 'error', error: r.error };
  return { kind: 'time-bins', data: r.bins, skipped: r.skipped, text: () => `time-bins (${o.interval}): ${r.bins.length} bins  ${flows.length} flows  (${r.skipped} skipped, no start time)\n` + renderTimeBins(r.bins, o.width) };
}

// ---- selftest ----
function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d === undefined ? '' : JSON.stringify(d)))); if (!c) fails++; };

  // RFC 5737 documentation addresses only.
  const tsv = [
    'saddr\tdaddr\tsport\tdport\tproto\tstime\tetime\tpkts\tbytes',
    '192.0.2.10\t203.0.113.5\t1234\t80\ttcp\t1700000000\t1700000005\t10\t1500',
    '192.0.2.10\t203.0.113.5\t1235\t443\ttcp\t1700000030\t1700000031\t20\t3000',
    '192.0.2.11\t203.0.113.6\t1236\t53\tudp\t1700000090\t1700000091\t5\t500',
    '198.51.100.2\t203.0.113.5\t1237\t80\ttcp\t1700000305\t1700000306\t2\t200',
    '198.51.100.2\t203.0.113.7\t0\t0\ticmp\t1700000310\t1700000311\t1\t64',
  ].join('\n');
  const { flows } = parseFlows(tsv);

  // (1) parse: 5 flows, columns resolved via aliases (stime/pkts)
  ck('1: parsed 5 flows', flows.length === 5, flows.length);
  ck('1b: stime alias -> start parsed', flows[0].start === 1700000000, flows[0].start);
  ck('1c: pkts alias -> packets', flows[0].packets === 10 && flows[1].packets === 20, flows[1].packets);

  // (2) interval parsing
  ck('2a: 1m=60', parseInterval('1m') === 60);
  ck('2b: 5m=300', parseInterval('5m') === 300);
  ck('2c: 15m=900', parseInterval('15m') === 900);
  ck('2d: 1h=3600', parseInterval('1h') === 3600);
  ck('2e: 1d=86400', parseInterval('1d') === 86400);
  ck('2f: bad interval -> NaN', Number.isNaN(parseInterval('frob')));

  // (3) time-bins grouping at 5m: 2 populated bins, consecutive
  const tb = timeBins(flows, 300);
  ck('3a: 2 bins', tb.bins.length === 2, tb.bins.length);
  ck('3b: bin0 flow count = 3', tb.bins[0].flows === 3, tb.bins[0].flows);
  ck('3c: bin1 flow count = 2', tb.bins[1].flows === 2, tb.bins[1].flows);

  // (4) per-bin bytes / packets sums
  ck('4a: bin0 bytes = 5000', tb.bins[0].bytes === 5000, tb.bins[0].bytes);
  ck('4b: bin0 packets = 35', tb.bins[0].packets === 35, tb.bins[0].packets);
  ck('4c: bin1 bytes = 264', tb.bins[1].bytes === 264, tb.bins[1].bytes);
  ck('4d: bin1 packets = 3', tb.bins[1].packets === 3, tb.bins[1].packets);

  // (5) empty bins filled with zeros between first and last populated bin (1m over a 10-min gap)
  const gap = parseFlows(['ts\tbytes\tpkts', '0\t100\t1', '600\t200\t2'].join('\n'));
  const tbg = timeBins(gap.flows, 60);
  ck('5a: gap -> 11 bins (0..600 step 60)', tbg.bins.length === 11, tbg.bins.length);
  ck('5b: only 2 populated', tbg.bins.filter((b) => b.flows > 0).length === 2);
  ck('5c: an interior bin is empty (zero)', tbg.bins[5].flows === 0 && tbg.bins[5].bytes === 0);

  // (6) single flow -> single bin
  const one = parseFlows(['stime\tbytes', '1700000000\t10'].join('\n'));
  ck('6: single flow -> 1 bin, 1 flow', timeBins(one.flows, 300).bins.length === 1 && timeBins(one.flows, 300).bins[0].flows === 1);

  // (7) all same timestamp -> 1 bin, summed
  const same = parseFlows(['stime\tbytes\tpkts', '1700000000\t10\t1', '1700000000\t20\t2', '1700000000\t30\t3'].join('\n'));
  const tsame = timeBins(same.flows, 300);
  ck('7: same ts -> 1 bin, bytes 60, pkts 6', tsame.bins.length === 1 && tsame.bins[0].bytes === 60 && tsame.bins[0].packets === 6);

  // (8) top-talkers by bytes, direction src
  const ttb = topTalkers(flows, 10, 'bytes', 'src');
  ck('8a: top src by bytes = 192.0.2.10', ttb[0].ip === '192.0.2.10' && ttb[0].bytes === 4500, ttb[0]);
  ck('8b: ordering 10 > 11 > 198.51.100.2', ttb[0].ip === '192.0.2.10' && ttb[1].ip === '192.0.2.11' && ttb[2].ip === '198.51.100.2', ttb.map((t) => t.ip));

  // (9) top-talkers by flows with a tie -> deterministic IP tie-break
  const ttf = topTalkers(flows, 10, 'flows', 'src');
  ck('9: flows tie (2,2,1) broken by IP asc', ttf[0].ip === '192.0.2.10' && ttf[0].flows === 2 && ttf[1].ip === '198.51.100.2' && ttf[2].ip === '192.0.2.11', ttf.map((t) => [t.ip, t.flows]));

  // (10) top-talkers direction dst
  const ttd = topTalkers(flows, 10, 'bytes', 'dst');
  ck('10: top dst by bytes = 203.0.113.5 (4700, 3 flows)', ttd[0].ip === '203.0.113.5' && ttd[0].bytes === 4700 && ttd[0].flows === 3, ttd[0]);

  // (11) top N truncation
  ck('11: --top-talkers 1 returns 1 row', topTalkers(flows, 1, 'bytes', 'src').length === 1);

  // (12) port-dist (dst) by flow count
  const pd = portDist(flows, 0, 'dst');
  ck('12a: top dst port = 80 with 2 flows', pd[0].port === '80' && pd[0].flows === 2, pd[0]);
  ck('12b: port tie-break numeric asc (0,53,443)', pd[1].port === '0' && pd[2].port === '53' && pd[3].port === '443', pd.map((p) => p.port));

  // (13) protocol-dist
  const prd = protocolDist(flows);
  const tcp = prd.find((p) => p.proto === 'tcp');
  ck('13a: tcp = 3 flows', tcp && tcp.flows === 3, tcp);
  ck('13b: udp = 1, icmp = 1', prd.find((p) => p.proto === 'udp').flows === 1 && prd.find((p) => p.proto === 'icmp').flows === 1);
  ck('13c: tcp ranked first', prd[0].proto === 'tcp', prd.map((p) => p.proto));

  // (14) filter: proto=tcp
  ck('14a: filter proto=tcp -> 3 flows', applyFilter(flows, 'proto=tcp').length === 3);
  ck('14b: filter dport=80 -> 2 flows', applyFilter(flows, 'dport=80').length === 2);
  ck('14c: filter saddr OR (X/Y) -> 3 flows', applyFilter(flows, 'saddr=192.0.2.10/192.0.2.11').length === 3);
  ck('14d: AND of two conditions', applyFilter(flows, 'proto=tcp,dport=443').length === 1);

  // (15) filter negative control: matches nothing, and the same predicate DOES match when present
  ck('15a: filter proto=gre -> 0 flows (clean)', applyFilter(flows, 'proto=gre').length === 0);
  ck('15b: same filter fires on a gre flow (dirty)', applyFilter(parseFlows(['proto\tbytes', 'gre\t9'].join('\n')).flows, 'proto=gre').length === 1);

  // (16) numeric proto normalization in filter (6 == tcp)
  const numProto = parseFlows(['proto\tbytes', '6\t10', '17\t20'].join('\n')).flows;
  ck('16: numeric proto 6 matches proto=tcp', applyFilter(numProto, 'proto=tcp').length === 1);

  // (17) ISO vs epoch time parsing (UTC, timezone-independent)
  const expected = Date.UTC(2024, 0, 15, 8, 0, 0) / 1000;
  ck('17a: ISO with Z', parseTime('2024-01-15T08:00:00Z') === expected, parseTime('2024-01-15T08:00:00Z'));
  ck('17b: ISO space, no tz -> UTC', parseTime('2024-01-15 08:00:00') === expected, parseTime('2024-01-15 08:00:00'));
  ck('17c: epoch seconds', parseTime('1700000000') === 1700000000);
  ck('17d: epoch milliseconds auto-detected', parseTime('1700000000000') === 1700000000);
  const iso = parseFlows(['start\tbytes', '2024-01-15T08:00:00Z\t10', '2024-01-15T08:03:00Z\t20'].join('\n'));
  ck('17e: ISO flows bin together at 5m', timeBins(iso.flows, 300).bins.length === 1 && timeBins(iso.flows, 300).bins[0].flows === 2);

  // (18) ASCII bar scaling
  ck('18a: full value -> full width', barFor(100, 100, 32) === 32);
  ck('18b: half value -> half width', barFor(50, 100, 32) === 16);
  ck('18c: zero -> empty bar', barFor(0, 100, 32) === 0);
  ck('18d: tiny non-zero -> at least 1', barFor(1, 100000, 32) === 1);
  ck('18e: max 0 guard -> 0', barFor(5, 0, 32) === 0);
  ck('18f: barStr length == width', barStr(50, 100, 32).length === 32 && barStr(0, 100, 32).length === 32);

  // (19) fmtBin (UTC) and fmtBytes
  ck('19a: fmtBin UTC', fmtBin(expected) === '2024-01-15 08:00', fmtBin(expected));
  ck('19b: fmtBytes small', fmtBytes(500) === '500 B', fmtBytes(500));
  ck('19c: fmtBytes KB', fmtBytes(1500) === '1.5 KB', fmtBytes(1500));
  ck('19d: fmtBytes MB', fmtBytes(5 * 1024 * 1024) === '5.0 MB', fmtBytes(5 * 1024 * 1024));

  // (20) empty / negative-control input
  ck('20a: empty text -> 0 flows', parseFlows('').flows.length === 0);
  ck('20b: header only -> 0 flows', parseFlows('saddr\tdaddr').flows.length === 0);
  ck('20c: time-bins on no-start flows -> all skipped, 0 bins', (() => { const r = timeBins(parseFlows(['saddr\tbytes', '192.0.2.1\t10'].join('\n')).flows, 300); return r.bins.length === 0 && r.skipped === 1; })());

  // (21) column aliases: a completely different header maps to the same canonical fields
  const alias = parseFlows(['src_ip\tdst_ip\tsrc_port\tdst_port\tprotocol\tfirst\tlast\tpackets\toctets',
    '192.0.2.10\t203.0.113.5\t1\t80\ttcp\t1700000000\t1700000001\t4\t400'].join('\n'));
  ck('21a: alias header parsed', alias.flows.length === 1 && alias.flows[0].saddr === '192.0.2.10' && alias.flows[0].bytes === 400, alias.flows[0]);
  ck('21b: alias protocol/first resolved', alias.flows[0].proto === 'tcp' && alias.flows[0].start === 1700000000);

  // (22) rendering smoke tests (no crash, expected shape)
  const chart = renderTimeBins(tb.bins, 32);
  ck('22a: time-bins chart has bar + flows label', /\|#* *\| \d+ flows/.test(chart.split('\n')[0]), chart.split('\n')[0]);
  ck('22b: chart line count == bin count', chart.split('\n').length === tb.bins.length);
  ck('22c: talkers render non-empty', renderTalkers(ttb, 'bytes', 32).split('\n').length === ttb.length);
  ck('22d: ports render non-empty', renderPorts(pd, 32).split('\n').length === pd.length);
  ck('22e: protos render non-empty', renderProtos(prd, 32).split('\n').length === prd.length);

  // (23) run() end-to-end: JSON time-bins is an array of bin objects
  const rj = run(tsv, { mode: 'time-bins', interval: '5m', width: 32, direction: 'src', by: 'bytes' });
  ck('23a: run time-bins -> array of 2 bins', Array.isArray(rj.data) && rj.data.length === 2 && 'label' in rj.data[0] && 'bytes' in rj.data[0], rj.data[0]);
  const rp = run(tsv, { mode: 'protocol-dist', width: 32 });
  ck('23b: run protocol-dist -> tcp first', rp.data[0].proto === 'tcp');
  const rf = run(tsv, { mode: 'time-bins', interval: '5m', width: 32, direction: 'src', by: 'bytes', filter: 'proto=udp' });
  ck('23c: run with filter proto=udp -> 1 flow, 1 bin', rf.data.length === 1 && rf.data[0].flows === 1, rf.data);

  // (24) bad interval surfaced as an error, not a crash
  ck('24: run bad interval -> error kind', run(tsv, { mode: 'time-bins', interval: 'nope', width: 32 }).kind === 'error');

  {
    const silk = 'sIP|dIP|sPort|dPort|pro|packets|bytes|sTime|\n10.0.0.5|192.0.2.1|40000|443|6|1|40|2024/01/15T08:10:00.000|\n';
    const bins = run(silk, { mode: 'time-bins', interval: '1h', width: 10 }).data;
    ck('rwcut output', bins.length === 1 && bins[0].label === '2024-01-15 08:00' && bins[0].bytes === 40, bins);
    ck('a filter that cannot be read is an error', run(silk, { mode: 'protocol-dist', filter: 'proto:tcp' }).kind === 'error' && run(silk, { mode: 'protocol-dist', filter: 'foo=1' }).kind === 'error');
    ck('a filter by column works', run(silk, { mode: 'protocol-dist', filter: 'proto=tcp' }).data.length === 1 && run(silk, { mode: 'protocol-dist', filter: 'proto=udp' }).data.length === 0);
    ck('unknown columns are an error', run('foo\tbar\n1\t2\n', { mode: 'protocol-dist' }).kind === 'error');
  }

  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

// ---- CLI ----
const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }

const o = parseArgs(argv);
let text;
try {
  if (o.input) text = require('fs').readFileSync(o.input, 'utf8');
  else text = require('fs').readFileSync(0, 'utf8');
} catch (e) {
  console.error('read error: ' + e.message + '\n');
  console.error(usage());
  process.exit(2);
}
if (!text || !text.trim()) { console.error('[!] no input (give a TSV file path or pipe one on stdin)\n'); console.error(usage()); process.exit(2); }

const res = run(text, o);
if (res.kind === 'error') { console.error('[!] ' + res.error); process.exit(2); }
if (o.json) { console.log(JSON.stringify(res.data, null, 2)); process.exit(0); }
console.log(res.text());
process.exit(0);
