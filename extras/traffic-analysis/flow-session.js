#!/usr/bin/env node
'use strict';
/*
 * flow-session.js - reassemble individual NetFlow / IPFIX / SiLK flow records into application-level
 * sessions. Node stdlib only, zero deps, offline.
 *
 * A flow exporter emits one record per unidirectional flow (and often several records for one long
 * conversation when the active/inactive timers expire). To reason about a conversation you first have
 * to stitch those records back together: group every record that shares the same 5-tuple regardless of
 * direction (A->B and B->A are one conversation), split the group into sessions on an idle gap, and
 * close a TCP session when a FIN or RST is seen. This reads a TSV of flow records (header row, any
 * subset of the known columns) and prints one row per reassembled session: the client/server split
 * (the lower, better-known port is the server), the duration, the packets and bytes in each direction,
 * how many flow records fed the session, and the direction ratio. --anomaly surfaces long single-flow
 * sessions, high flow-count sessions, and lopsided (>10:1) transfers.
 *
 * Input columns (header names, any subset, either alias accepted):
 *   saddr/src_ip  daddr/dst_ip  sport/src_port  dport/dst_port  proto/protocol
 *   start/stime   end/etime (epoch seconds, epoch ms, or ISO)   packets/pkts   bytes/octets
 *   flags/tcp_flags (integer, SiLK letter string like "FS PA", or names like "SYN,ACK")
 *
 * Usage:
 *   node flow-session.js flows.tsv                 # session table (default)
 *   node flow-session.js - --gap 300               # read stdin, 300s idle gap
 *   node flow-session.js flows.tsv --summary       # aggregate stats
 *   node flow-session.js flows.tsv --detail        # per-session + constituent flows
 *   node flow-session.js flows.tsv --anomaly       # only flagged sessions
 *   node flow-session.js flows.tsv --json          # machine-readable
 *   node flow-session.js --selftest ; --help
 * Exit: 0 ok, 2 usage error, 1 selftest failure.
 */

const fs = require('fs');

// ---------------------------------------------------------------------------
// thresholds for --anomaly (named constants; documented in --help)
const DEFAULT_GAP = 120;              // idle seconds that split one 5-tuple into separate sessions
const LONG_SINGLE_FLOW_SECONDS = 3600; // a one-record session lasting this long is notable (tunnel/beacon)
const HIGH_FLOW_COUNT = 20;            // a session reassembled from this many records is chatty/suspicious
const ASYMMETRY_RATIO = 10;            // bytes (or packets) ratio between the two directions over this = lopsided

// ---------------------------------------------------------------------------
// TCP flag bits (SiLK display order F S R P A U E C N); we only need FIN/RST for termination.
const FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32, ECE = 64, CWR = 128, NS = 256;
const NAME_BIT = { FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, NS };
const LETTER_BIT = { F: FIN, S: SYN, R: RST, P: PSH, A: ACK, U: URG, E: ECE, C: CWR, N: NS };

// Parse a flags cell into an OR-ed integer. Accepts an integer, a name list ("SYN,ACK" / "SYN ACK"),
// or a SiLK/letter string ("FSPA" / "FS PA" / "..S.A..."). Dots and spaces are padding, ignored.
function parseFlagBits(input) {
  if (input === null || input === undefined || input === '') return 0;
  const s = String(input).trim();
  if (/^\d+$/.test(s)) return parseInt(s, 10) >>> 0;
  const upper = s.toUpperCase();
  let n = 0;
  if (/\b(FIN|SYN|RST|PSH|ACK|URG|ECE|CWR|NS)\b/.test(upper)) {
    for (const tok of upper.split(/[\s,|+]+/).filter(Boolean)) {
      if (NAME_BIT[tok]) n |= NAME_BIT[tok];
    }
    if (n) return n;
  }
  for (const ch of upper) if (LETTER_BIT[ch]) n |= LETTER_BIT[ch];
  return n;
}

// ---------------------------------------------------------------------------
// column aliasing: map a header name to a canonical field.
const ALIASES = {
  'id.orig_h': 'saddr', 'id.resp_h': 'daddr', 'id.orig_p': 'sport', 'id.resp_p': 'dport',
  saddr: 'saddr', src_ip: 'saddr', srcip: 'saddr', src_addr: 'saddr', sa: 'saddr', srcaddr: 'saddr', sip: 'saddr',
  daddr: 'daddr', dst_ip: 'daddr', dstip: 'daddr', dst_addr: 'daddr', da: 'daddr', dstaddr: 'daddr', dip: 'daddr',
  sport: 'sport', src_port: 'sport', srcport: 'sport', sp: 'sport',
  dport: 'dport', dst_port: 'dport', dstport: 'dport', dp: 'dport',
  proto: 'proto', protocol: 'proto', pr: 'proto', pro: 'proto', ip_proto: 'proto',
  start: 'start', stime: 'start', ts: 'start', start_time: 'start', first: 'start', starttime: 'start',
  end: 'end', etime: 'end', te: 'end', end_time: 'end', last: 'end', endtime: 'end',
  packets: 'packets', pkts: 'packets', ipkt: 'packets', pkt: 'packets', packet: 'packets',
  bytes: 'bytes', octets: 'bytes', ibyt: 'bytes', byte: 'bytes', octet: 'bytes',
  flags: 'flags', flg: 'flags', tcp_flags: 'flags', tcpflags: 'flags', flag: 'flags', fl: 'flags',
};

const PROTO_NAMES = { 1: 'icmp', 2: 'igmp', 6: 'tcp', 17: 'udp', 58: 'icmp6', 132: 'sctp' };
function normProto(v) {
  if (v === null || v === undefined || v === '') return '';
  const s = String(v).trim().toLowerCase();
  if (/^\d+$/.test(s)) { const n = +s; return PROTO_NAMES[n] || ('proto' + n); }
  if (s === 'ipv6-icmp') return 'icmp6';
  return s;
}

function parsePort(v) {
  if (v === null || v === undefined || v === '') return 0;
  const n = parseInt(String(v).trim(), 10);
  return Number.isNaN(n) ? 0 : n;
}
function parseNum(v) {
  if (v === null || v === undefined || v === '') return 0;
  const n = Number(String(v).trim());
  return Number.isNaN(n) ? 0 : n;
}
// epoch seconds, epoch milliseconds, or ISO -> seconds (float); null when unparseable/empty.
function parseTime(v) {
  if (v === null || v === undefined || v === '') return null;
  const s = String(v).trim();
  if (/^\d+(\.\d+)?$/.test(s)) { let n = parseFloat(s); if (n > 1e12) n = n / 1000; return n; }
  // SiLK writes 2024/01/15T08:00:00, nfdump 2024-01-15 08:00:00; both without a zone, read as UTC
  let iso = s.replace(/^(\d{4})\/(\d{1,2})\/(\d{1,2})/, '$1-$2-$3').replace(' ', 'T');
  if (iso.includes('T') && !/([zZ]|[+-]\d{2}:?\d{2})$/.test(iso)) iso += 'Z';
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t / 1000;
}

// ---------------------------------------------------------------------------
// Parse a TSV (header row). Tab-delimited when the header has a tab; otherwise split on runs of
// whitespace (a fallback for simple space-aligned dumps, which do not carry space-bearing flag cells).
function parseTSV(text) {
  const lines = String(text).split(/\r?\n/).filter((l) => l.length > 0);
  if (!lines.length) return [];
  // tab; | as rwcut of SiLK writes it; comma as nfdump -o csv does; else runs of spaces
  const delim = lines[0].includes('\t') ? '\t' : lines[0].includes('|') ? '|' : lines[0].includes(',') ? ',' : /\s+/;
  const header = lines[0].split(delim).map((h) => h.trim().toLowerCase());
  const field = header.map((h) => ALIASES[h] || null);
  if (!field.includes('saddr') && !field.includes('daddr')) throw new Error('no address column in the header line: ' + lines[0].slice(0, 100));
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(delim);
    const rec = {};
    for (let c = 0; c < field.length; c++) if (field[c]) rec[field[c]] = (cols[c] !== undefined ? cols[c].trim() : '');
    const saddr = rec.saddr || '', daddr = rec.daddr || '';
    if (!saddr && !daddr) continue; // not a flow record
    rows.push({
      saddr, daddr,
      sport: parsePort(rec.sport), dport: parsePort(rec.dport),
      proto: normProto(rec.proto),
      start: parseTime(rec.start), end: parseTime(rec.end),
      packets: parseNum(rec.packets), bytes: parseNum(rec.bytes),
      flagBits: parseFlagBits(rec.flags),
    });
  }
  return rows;
}

// ---------------------------------------------------------------------------
// canonical, direction-independent 5-tuple key (orders the two endpoints).
function canonKey(r) {
  const e1 = r.saddr + '|' + r.sport;
  const e2 = r.daddr + '|' + r.dport;
  const lo = e1 <= e2 ? e1 : e2;
  const hi = e1 <= e2 ? e2 : e1;
  return r.proto + '#' + lo + '#' + hi;
}
// client/server split for a flow's two endpoints: the lower (better-known) port is the server; ties
// break on the lower address so the choice is deterministic.
function clientServer(r) {
  const a = { addr: r.saddr, port: r.sport };
  const b = { addr: r.daddr, port: r.dport };
  if (a.port !== b.port) {
    const server = a.port < b.port ? a : b;
    const client = a.port < b.port ? b : a;
    return { client, server };
  }
  const server = a.addr <= b.addr ? a : b;
  const client = a.addr <= b.addr ? b : a;
  return { client, server };
}
const sameEp = (ep, addr, port) => ep.addr === addr && ep.port === port;

function round(x, d) { const p = Math.pow(10, d); return Math.round(x * p) / p; }
// directional asymmetry: larger / smaller (Infinity when one side is zero and the other is not).
function asymmetry(a, b) {
  const hi = Math.max(a, b), lo = Math.min(a, b);
  if (hi === 0) return 1;
  if (lo === 0) return Infinity;
  return hi / lo;
}
// "N:1" / "1:N" display (client-to-server : server-to-client), reduced so the smaller side is 1.
function ratioStr(c2s, s2c) {
  if (c2s === 0 && s2c === 0) return '0:0';
  if (s2c === 0) return c2s + ':0';
  if (c2s === 0) return '0:' + s2c;
  if (c2s >= s2c) return round(c2s / s2c, 1) + ':1';
  return '1:' + round(s2c / c2s, 1);
}

// ---------------------------------------------------------------------------
// Reassemble records into sessions.
function buildSessions(records, gapSec) {
  const groups = new Map();
  for (const r of records) {
    const k = canonKey(r);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(r);
  }
  const sessions = [];
  for (const [key, flows] of groups) {
    flows.sort((a, b) => (a.start == null ? 0 : a.start) - (b.start == null ? 0 : b.start));
    const { client, server } = clientServer(flows[0]);
    const isTcp = flows[0].proto === 'tcp';
    let cur = null;
    const open = (f) => ({
      key, proto: f.proto, client, server, flows: [],
      startMin: null, endMax: null, terminated: false, closedAt: null,
      c2sPackets: 0, c2sBytes: 0, s2cPackets: 0, s2cBytes: 0,
    });
    const add = (s, f) => {
      s.flows.push(f);
      const fs = f.start == null ? 0 : f.start;
      const fe = f.end == null ? fs : f.end;
      if (s.startMin == null || fs < s.startMin) s.startMin = fs;
      if (s.endMax == null || fe > s.endMax) s.endMax = fe;
      const forward = sameEp(client, f.saddr, f.sport); // source is the client
      if (forward) { s.c2sPackets += f.packets; s.c2sBytes += f.bytes; }
      else { s.s2cPackets += f.packets; s.s2cBytes += f.bytes; }
      if (isTcp && (f.flagBits & FIN || f.flagBits & RST)) {
        s.terminated = true;
        if (s.closedAt == null || fe > s.closedAt) s.closedAt = fe;
      }
    };
    for (const f of flows) {
      const fs = f.start == null ? 0 : f.start;
      if (cur) {
        const gapOk = (fs - cur.endMax) <= gapSec;
        // The two directions are separate records that both carry the FIN: only what starts AFTER the close is new
        if (!gapOk || (cur.terminated && fs > cur.closedAt)) { sessions.push(cur); cur = null; }
      }
      if (!cur) cur = open(f);
      add(cur, f);
    }
    if (cur) sessions.push(cur);
  }
  // finalize: deterministic ordering and ids, derived metrics, anomaly tags
  sessions.sort((a, b) => (a.startMin - b.startMin) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  sessions.forEach((s, i) => {
    s.id = 'S' + String(i + 1).padStart(4, '0');
    s.duration = round((s.endMax - s.startMin) || 0, 3);
    s.flowCount = s.flows.length;
    s.ratio = ratioStr(s.c2sBytes, s.s2cBytes);
    const byBytes = (s.c2sBytes + s.s2cBytes) > 0;
    s.asym = byBytes ? asymmetry(s.c2sBytes, s.s2cBytes) : asymmetry(s.c2sPackets, s.s2cPackets);
    const an = [];
    if (s.flowCount === 1 && s.duration >= LONG_SINGLE_FLOW_SECONDS) an.push('long-single-flow');
    if (s.flowCount >= HIGH_FLOW_COUNT) an.push('high-flow-count');
    if (s.asym > ASYMMETRY_RATIO) an.push('asymmetric');
    s.anomalies = an;
  });
  return sessions;
}

function summarize(records, sessions, gapSec) {
  const byProto = {};
  let totalBytes = 0, totalPackets = 0;
  for (const s of sessions) {
    byProto[s.proto] = (byProto[s.proto] || 0) + 1;
    totalBytes += s.c2sBytes + s.s2cBytes;
    totalPackets += s.c2sPackets + s.s2cPackets;
  }
  return {
    flows: records.length,
    sessions: sessions.length,
    totalPackets, totalBytes,
    byProto,
    anomalous: sessions.filter((s) => s.anomalies.length).length,
    gap: gapSec,
  };
}

function analyze(text, opts) {
  const gapSec = opts && opts.gap != null ? opts.gap : DEFAULT_GAP;
  const records = parseTSV(text);
  const sessions = buildSessions(records, gapSec);
  return { records, sessions, summary: summarize(records, sessions, gapSec) };
}

// ---------------------------------------------------------------------------
// text rendering (functions return strings so the selftest can exercise them without printing)
function sessionJson(s) {
  return {
    id: s.id, proto: s.proto, key: s.key,
    client: { ip: s.client.addr, port: s.client.port },
    server: { ip: s.server.addr, port: s.server.port },
    start: s.startMin, end: s.endMax, duration: s.duration,
    flowCount: s.flowCount,
    c2s: { packets: s.c2sPackets, bytes: s.c2sBytes },
    s2c: { packets: s.s2cPackets, bytes: s.s2cBytes },
    directionRatio: s.ratio,
    asymmetry: s.asym === Infinity ? null : round(s.asym, 2),
    anomalies: s.anomalies,
  };
}

function renderTable(sessions) {
  const head = ['ID', 'PROTO', 'CLIENT', 'SERVER', 'DUR(s)', 'FLOWS', 'C2S(pkt/byte)', 'S2C(pkt/byte)', 'RATIO'];
  const rows = sessions.map((s) => [
    s.id, s.proto,
    s.client.addr + ':' + s.client.port,
    s.server.addr + ':' + s.server.port,
    String(s.duration), String(s.flowCount),
    s.c2sPackets + '/' + s.c2sBytes, s.s2cPackets + '/' + s.s2cBytes,
    s.ratio + (s.anomalies.length ? '  [' + s.anomalies.join(',') + ']' : ''),
  ]);
  const w = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  const fmt = (r) => r.map((c, i) => c.padEnd(w[i])).join('  ');
  return [fmt(head), ...rows.map(fmt)].join('\n');
}

function renderDetail(sessions) {
  const out = [];
  for (const s of sessions) {
    out.push(`${s.id}  ${s.proto}  ${s.client.addr}:${s.client.port} (client) <-> ${s.server.addr}:${s.server.port} (server)`);
    out.push(`  duration=${s.duration}s  flows=${s.flowCount}  ratio=${s.ratio}` +
      (s.anomalies.length ? `  anomalies=${s.anomalies.join(',')}` : ''));
    out.push(`  client->server: ${s.c2sPackets} pkts / ${s.c2sBytes} bytes`);
    out.push(`  server->client: ${s.s2cPackets} pkts / ${s.s2cBytes} bytes`);
    for (const f of s.flows) {
      out.push(`    flow ${f.saddr}:${f.sport} -> ${f.daddr}:${f.dport}  ${f.start == null ? '-' : f.start}..${f.end == null ? '-' : f.end}  ${f.packets}pkt ${f.bytes}B`);
    }
  }
  return out.join('\n');
}

function renderSummary(sum) {
  const protos = Object.keys(sum.byProto).sort().map((p) => `${p}=${sum.byProto[p]}`).join(' ');
  return [
    `flow records:   ${sum.flows}`,
    `sessions:       ${sum.sessions}`,
    `total packets:  ${sum.totalPackets}`,
    `total bytes:    ${sum.totalBytes}`,
    `by protocol:    ${protos || '-'}`,
    `anomalous:      ${sum.anomalous}`,
    `idle gap:       ${sum.gap}s`,
  ].join('\n');
}

function usage() {
  return [
    'flow-session.js - reassemble NetFlow/IPFIX/SiLK flow records into application-level sessions',
    'usage: node flow-session.js <file|-> [--gap N] [--summary] [--detail] [--anomaly] [--json]',
    '  <file>|-    TSV with a header row (reads stdin when -)',
    '  --gap N     idle seconds that split one 5-tuple into separate sessions (default ' + DEFAULT_GAP + ')',
    '  --summary   aggregate stats instead of / before the session table',
    '  --detail    per-session view including each constituent flow record',
    '  --anomaly   show only flagged sessions (long single-flow >= ' + LONG_SINGLE_FLOW_SECONDS + 's,',
    '              high flow-count >= ' + HIGH_FLOW_COUNT + ', direction ratio > ' + ASYMMETRY_RATIO + ':1)',
    '  --json      machine-readable output',
    '  --selftest  run built-in tests  |  --help',
    'columns (any subset; either alias): saddr/src_ip daddr/dst_ip sport/src_port dport/dst_port',
    '  proto/protocol start/stime end/etime packets/pkts bytes/octets flags/tcp_flags',
  ].join('\n');
}

// ---------------------------------------------------------------------------
function selftest() {
  let n = 0; const fails = [];
  const ok = (c, l) => { n++; if (!c) fails.push(l); };
  const eq = (g, w, l) => ok(g === w, `${l} (got ${JSON.stringify(g)} want ${JSON.stringify(w)})`);
  const H = ['saddr', 'sport', 'daddr', 'dport', 'proto', 'start', 'end', 'packets', 'bytes', 'flags'];
  const mk = (rows) => H.join('\t') + '\n' + rows.map((r) => r.join('\t')).join('\n') + '\n';
  const run = (rows, gap) => analyze(mk(rows), { gap: gap == null ? DEFAULT_GAP : gap }).sessions;

  // (1) two TCP flows, same tuple, within gap -> one session, two flows
  let s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 10, 1500, 'S'],
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1005, 1008, 20, 3000, 'PA'],
  ]);
  eq(s.length, 1, '1: two in-gap flows -> 1 session');
  eq(s[0].flowCount, 2, '1b: constituent flow count 2');

  // (2) gap exceeded -> two sessions
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1000, 5, 500, 'S'],
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1300, 1300, 5, 500, 'S'],
  ]);
  eq(s.length, 2, '2: 300s gap > default 120 -> 2 sessions');

  // (3) direction-aware: A->B and B->A merge into one session, aggregated per direction
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 10, 1500, 'S'],
    ['198.51.100.5', 443, '192.0.2.10', 49512, 'tcp', 1000, 1003, 8, 20000, 'SA'],
  ]);
  eq(s.length, 1, '3: reverse-direction flow joins same session');
  eq(s[0].server.addr, '198.51.100.5', '3b: server is the :443 endpoint (lower port)');
  eq(s[0].client.addr, '192.0.2.10', '3c: client is the ephemeral-port endpoint');
  eq(s[0].c2sBytes, 1500, '3d: client->server bytes aggregated');
  eq(s[0].s2cBytes, 20000, '3e: server->client bytes aggregated');
  eq(s[0].c2sPackets, 10, '3f: client->server packets');
  eq(s[0].s2cPackets, 8, '3g: server->client packets');

  // (4) TCP FIN terminates: next in-gap flow starts a new session
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 10, 1500, 'FA'],
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1004, 1006, 10, 1500, 'S'],
  ]);
  eq(s.length, 2, '4: FIN closes the session, next flow is new');

  // (5) TCP RST terminates likewise
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 10, 1500, 'R'],
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1004, 1006, 10, 1500, 'S'],
  ]);
  eq(s.length, 2, '5: RST closes the session');

  // (6) UDP ignores flags-style termination; splits on gap only
  s = run([
    ['192.0.2.20', 51000, '198.51.100.9', 53, 'udp', 1000, 1000, 1, 80, ''],
    ['198.51.100.9', 53, '192.0.2.20', 51000, 'udp', 1000, 1000, 1, 200, ''],
  ]);
  eq(s.length, 1, '6: UDP request+reply within gap -> one session');
  eq(s[0].proto, 'udp', '6b: proto udp');

  // (7) ICMP: gap only
  s = run([
    ['192.0.2.30', 0, '203.0.113.7', 0, 'icmp', 1000, 1000, 1, 64, ''],
    ['203.0.113.7', 0, '192.0.2.30', 0, 'icmp', 1001, 1001, 1, 64, ''],
    ['192.0.2.30', 0, '203.0.113.7', 0, 'icmp', 2000, 2000, 1, 64, ''],
  ]);
  eq(s.length, 2, '7: ICMP splits on the 999s gap, first two merge');

  // (8) client/server determination is independent of record direction
  const a = run([['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1, 1, 1, 1, 'S']]);
  const b = run([['198.51.100.5', 443, '192.0.2.10', 49512, 'tcp', 1, 1, 1, 1, 'SA']]);
  eq(a[0].server.port, 443, '8: lower port is server (forward record)');
  eq(b[0].server.port, 443, '8b: lower port is server (reverse record)');
  eq(a[0].key, b[0].key, '8c: both directions map to one canonical key');

  // (9) duration from min start / max end across constituent flows
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1004, 5, 500, 'S'],
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1002, 1010, 5, 500, 'PA'],
  ]);
  eq(s[0].duration, 10, '9: duration = maxEnd(1010) - minStart(1000)');

  // (10) column aliases: src_ip/dst_ip/src_port/dst_port/protocol/stime/etime/pkts/octets/tcp_flags
  const altH = ['src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'stime', 'etime', 'pkts', 'octets', 'tcp_flags'];
  const altText = altH.join('\t') + '\n' + ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 10, 1500, 'S'].join('\t') + '\n';
  const altS = analyze(altText, {}).sessions;
  eq(altS.length, 1, '10: aliased header columns parse');
  eq(altS[0].c2sBytes, 1500, '10b: octets alias -> bytes');
  eq(altS[0].server.port, 443, '10c: dst_port alias -> dport');

  // (11) numeric protocol code normalizes to a name
  s = run([['192.0.2.10', 49512, '198.51.100.5', 443, '6', 1, 1, 1, 1, 'S']]);
  eq(s[0].proto, 'tcp', '11: proto number 6 -> tcp');

  // (12) ISO timestamps
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', '2021-01-01T00:00:00Z', '2021-01-01T00:00:05Z', 5, 500, 'S'],
  ]);
  eq(s[0].duration, 5, '12: ISO start/end -> 5s duration');

  // (13) epoch-millisecond timestamps are detected and scaled to seconds
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1700000000000, 1700000003000, 5, 500, 'S'],
  ]);
  eq(s[0].duration, 3, '13: epoch-ms detected -> 3s duration');

  // (14) anomaly: long single-flow session
  s = run([['192.0.2.40', 40000, '203.0.113.8', 4444, 'tcp', 1000, 1000 + 7200, 50, 5000, 'SA']]);
  ok(s[0].anomalies.includes('long-single-flow'), '14: single 7200s flow flagged long-single-flow');
  s = run([['192.0.2.40', 40000, '203.0.113.8', 4444, 'tcp', 1000, 1100, 50, 5000, 'SA']]);
  ok(!s[0].anomalies.includes('long-single-flow'), '14b: 100s single flow not flagged long');

  // (15) anomaly: high flow-count (25 in-gap UDP records)
  const many = [];
  for (let i = 0; i < 25; i++) many.push(['192.0.2.50', 55000, '198.51.100.20', 161, 'udp', 1000 + i * 10, 1001 + i * 10, 1, 100, '']);
  s = run(many);
  eq(s.length, 1, '15: 25 in-gap flows -> one session');
  ok(s[0].anomalies.includes('high-flow-count'), '15b: 25 flows flagged high-flow-count');

  // (16) anomaly: asymmetric transfer (> 10:1 bytes)
  s = run([
    ['192.0.2.60', 50001, '203.0.113.9', 443, 'tcp', 1000, 1005, 100, 500, 'S'],
    ['203.0.113.9', 443, '192.0.2.60', 50001, 'tcp', 1000, 1005, 200, 100000, 'SA'],
  ]);
  ok(s[0].anomalies.includes('asymmetric'), '16: 100000:500 bytes flagged asymmetric');
  s = run([
    ['192.0.2.60', 50002, '203.0.113.9', 443, 'tcp', 1000, 1005, 100, 1000, 'S'],
    ['203.0.113.9', 443, '192.0.2.60', 50002, 'tcp', 1000, 1005, 100, 800, 'SA'],
  ]);
  ok(!s[0].anomalies.includes('asymmetric'), '16b: 1000:800 not flagged asymmetric');

  // (17) flags as an OR-ed integer: FIN bit (1) terminates
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 5, 500, '17'],
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1004, 1006, 5, 500, '2'],
  ]);
  eq(s.length, 2, '17: integer flags 17 (FIN+ACK) terminate');

  // (18) flag bit parsing: letters, names, integer
  eq(parseFlagBits('FS PA'), FIN | SYN | PSH | ACK, '18: SiLK letters "FS PA"');
  eq(parseFlagBits('SYN,ACK'), SYN | ACK, '18b: name list SYN,ACK');
  eq(parseFlagBits('27'), 27, '18c: integer passthrough');
  eq(parseFlagBits(''), 0, '18d: empty -> 0');

  // (19) direction ratio string
  eq(ratioStr(10000, 1000), '10:1', '19: 10000:1000 -> 10:1');
  eq(ratioStr(500, 20000), '1:40', '19b: 500:20000 -> 1:40');
  eq(ratioStr(100, 0), '100:0', '19c: one-way -> N:0');

  // (20) time parsing helpers
  eq(parseTime('1000'), 1000, '20: epoch seconds');
  eq(parseTime(''), null, '20b: empty time -> null');
  ok(Math.abs(parseTime('2021-01-01T00:00:00Z') - 1609459200) < 1, '20c: ISO -> epoch seconds');

  // (21) JSON shape and renderers do not throw and produce content
  s = run([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 1000, 1002, 10, 1500, 'S'],
    ['198.51.100.5', 443, '192.0.2.10', 49512, 'tcp', 1000, 1003, 8, 20000, 'SA'],
  ]);
  const j = sessionJson(s[0]);
  eq(j.client.ip, '192.0.2.10', '21: json client ip');
  eq(j.server.port, 443, '21b: json server port');
  ok(typeof j.directionRatio === 'string' && Array.isArray(j.anomalies), '21c: json ratio+anomalies fields');
  ok(renderTable(s).includes('S0001'), '21d: table renders a session id');
  ok(renderDetail(s).includes('client'), '21e: detail renders');
  ok(renderSummary(summarize(s[0].flows, s, 120)).includes('sessions:'), '21f: summary renders');

  // (22) whitespace-delimited fallback (no tabs in the header)
  const wsText = 'saddr sport daddr dport proto start end packets bytes flags\n' +
    '192.0.2.10 49512 198.51.100.5 443 tcp 1000 1002 10 1500 S\n';
  eq(analyze(wsText, {}).sessions.length, 1, '22: space-delimited fallback parses');

  // (23) ids are assigned in start-time order and are unique
  s = analyze(mk([
    ['192.0.2.10', 49512, '198.51.100.5', 443, 'tcp', 2000, 2001, 1, 1, 'S'],
    ['192.0.2.11', 49513, '198.51.100.6', 443, 'tcp', 1000, 1001, 1, 1, 'S'],
  ]), {}).sessions;
  eq(s[0].id, 'S0001', '23: earliest session gets S0001');
  eq(s[0].client.addr, '192.0.2.11', '23b: S0001 is the start=1000 session');

  // (24) empty / header-only input -> zero sessions, no throw (negative control)
  eq(analyze('', {}).sessions.length, 0, '24: empty input -> 0 sessions');
  eq(analyze(H.join('\t') + '\n', {}).sessions.length, 0, '24b: header-only input -> 0 sessions');
  eq(parseTSV('').length, 0, '24c: parseTSV("") -> 0 records');

  if (fails.length) { console.error('SELFTEST FAIL:\n  - ' + fails.join('\n  - ')); process.exit(1); }
  // Both directions of one TCP connection, each with FIN, are one session; a later one on the same ports is another
  {
    const h = 'saddr\tdaddr\tsport\tdport\tproto\tstart\tend\tpackets\tbytes\tflags\n';
    const a = '10.0.0.5\t192.0.2.1\t40000\t443\t6\t100\t110\t10\t1000\tFS PA\n', b = '192.0.2.1\t10.0.0.5\t443\t40000\t6\t100.1\t110\t12\t9000\tFS PA\n';
    const one = analyze(h + a + b, {}).sessions;
    ok(one.length === 1 && one[0].c2sBytes === 1000 && one[0].s2cBytes === 9000, 'two directions, one session');
    eq(analyze(h + a + b + a.replace('100\t110', '115\t120'), {}).sessions.length, 2, 'ports used again after the close');
    const silk = analyze('sIP|dIP|sPort|dPort|pro|packets|bytes|flags|sTime|duration|eTime|\n10.0.0.5|192.0.2.1|40000|443|6|1|40|S|2024/01/15T08:00:00.000|1.0|2024/01/15T08:00:01.000|\n', {}).sessions;
    ok(silk.length === 1 && silk[0].startMin === 1705305600 && silk[0].duration === 1, 'rwcut output');
    const nf = analyze('ts,te,sa,da,sp,dp,pr,flg,ipkt,ibyt\n2024-01-15 08:00:00,2024-01-15 08:00:01,10.0.0.5,192.0.2.1,40000,443,TCP,....S.,1,40\n', {}).sessions;
    ok(nf.length === 1 && nf[0].startMin === 1705305600 && nf[0].c2sBytes === 40, 'nfdump CSV');
    let refused = false; try { analyze('foo\tbar\n1\t2\n', {}); } catch (e) { refused = true; }
    ok(refused, 'a table without address column is an error');
    if (fails.length) { console.error('SELFTEST FAILED: ' + fails.join('; ')); process.exit(1); }
  }
  console.log('SELFTEST OK (' + n + ' assertions; reassembly, direction-aware grouping, TCP FIN/RST ' +
    'termination, aliases, time parsing, anomalies, renderers)');
}

// ---------------------------------------------------------------------------
function readInput(file) {
  if (file && file !== '-') return fs.readFileSync(file, 'utf8');
  return fs.readFileSync(0, 'utf8'); // stdin
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--selftest')) return selftest();
  if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); return; }

  let gap = DEFAULT_GAP, file = null;
  const flags = { summary: false, detail: false, anomaly: false, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--gap') { gap = parseFloat(argv[++i]); if (Number.isNaN(gap)) { console.error('error: --gap needs a number'); process.exit(2); } }
    else if (a === '--summary') flags.summary = true;
    else if (a === '--detail') flags.detail = true;
    else if (a === '--anomaly') flags.anomaly = true;
    else if (a === '--json') flags.json = true;
    else if (a === '-' || !a.startsWith('--')) file = a;
    else { console.error('error: unknown option ' + a + '\n'); console.error(usage()); process.exit(2); }
  }

  if (!file && process.stdin.isTTY) { console.error(usage()); process.exit(2); }

  let text;
  try { text = readInput(file); } catch (e) { console.error('error reading input: ' + e.message); process.exit(2); }

  let result;
  try { result = analyze(text, { gap }); } catch (e) { console.error('NOT ANALYZED: ' + e.message); process.exit(2); }
  const { sessions, summary } = result;
  const shown = flags.anomaly ? sessions.filter((s) => s.anomalies.length) : sessions;

  if (flags.json) {
    console.log(JSON.stringify({ gap, summary, sessions: shown.map(sessionJson) }, null, 2));
    return;
  }

  if (flags.summary) console.log(renderSummary(summary));
  const needTable = flags.detail || flags.anomaly || !flags.summary;
  if (needTable) {
    if (flags.summary) console.log('');
    if (!shown.length) console.log(flags.anomaly ? '(no anomalous sessions)' : '(no sessions)');
    else console.log(flags.detail ? renderDetail(shown) : renderTable(shown));
  }
}

if (require.main === module) main();
module.exports = { parseTSV, buildSessions, analyze, parseFlagBits, parseTime, ratioStr, canonKey, clientServer, summarize };
