#!/usr/bin/env node
/*
 * heartbleed-detect.js - detect OpenSSL Heartbleed (CVE-2014-0160) from a TLS capture summary, and emit a
 * Suricata signature. Node stdlib only, zero deps, offline. Authorized captures only.
 *
 * Heartbleed is visible on the wire and leaves NO application-log trace, so the packet signature is the only
 * detection: a TLS Heartbeat record (content type 24) whose declared heartbeat payload length is LARGER than
 * the bytes the record actually carries (an over-read request), answered by an oversized heartbeat response
 * record of up to ~64 KB (leaked server memory). Vulnerable OpenSSL 1.0.1 through 1.0.1f, fixed 1.0.1g.
 *
 * INPUT: header TSV (tshark `-T fields -E header=y`). Recognized columns (any subset):
 *   frame        frame.number
 *   ip.src ip.dst
 *   ct           tls.record.content_type   (24 = heartbeat)
 *   rec_len      tls.record.length
 *   hb_len       tls.heartbeat_message.payload_length   (the DECLARED payload length)
 * Example:
 *   tshark -r cap.pcap -T fields -E header=y -e frame.number -e ip.src -e ip.dst \
 *     -e tls.record.content_type -e tls.record.length -e tls.heartbeat_message.payload_length \
 *     | node heartbleed-detect.js
 *
 * Usage:
 *   node heartbleed-detect.js <capture.tsv>|-   [--json] [--resp-threshold 1000]
 *   node heartbleed-detect.js --sig              # print a Suricata signature instead of analyzing
 *   node heartbleed-detect.js --selftest
 */
'use strict';

const DEF_RESP = 1000;   // a heartbeat record larger than this is an oversized (leaked-memory) response

// The names tshark itself prints with -E header=y
const ALIAS = {
  'frame.number': 'frame',
  'tls.record.content_type': 'ct',
  'tls.record.length': 'rec_len',
  'tls.heartbeat_message.payload_length': 'hb_len',
};
function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const n = h.trim(); return ALIAS[n] || n; });
  return lines.slice(1).map((l) => { const c = split(l); const r = {}; header.forEach((h, j) => { r[h] = (c[j] || '').trim(); }); return r; });
}
const num = (v) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; };

function detect(rows, opts) {
  const respT = (opts && opts.respThreshold) || DEF_RESP;
  const findings = [];
  for (const r of rows.flatMap((row) => { // a frame can carry several records: "23,24"
    const list = (k) => (row[k] || '').split(','), ct = list('ct'), len = list('rec_len'), hb = list('hb_len'); let k = 0;
    return ct.map((c, i) => ({ ...row, ct: c, rec_len: len[i], hb_len: num(c) === 24 ? hb[k++] : '' }));
  })) {
    if (num(r['ct']) !== 24) continue;                 // only TLS heartbeat records
    const recLen = num(r['rec_len']);
    const hbLen = num(r['hb_len']);
    const flow = `${r['ip.src'] || '?'} -> ${r['ip.dst'] || '?'}`;
    // over-read REQUEST: declared payload length exceeds what the record actually carries
    if (hbLen !== null && recLen !== null && hbLen > recLen) {
      findings.push({ frame: r['frame'] || null, flow, declared_len: hbLen, record_len: recLen, severity: 'high',
        verdict: 'heartbleed-request', detail: `heartbeat declares payload_length ${hbLen} but the record carries only ${recLen} bytes (over-read request)` });
    } else if (recLen !== null && recLen > respT) {    // oversized RESPONSE = leaked memory
      findings.push({ frame: r['frame'] || null, flow, declared_len: hbLen, record_len: recLen, severity: 'high',
        verdict: 'heartbleed-response', detail: `oversized heartbeat record ${recLen} bytes (> ${respT}) - likely leaked server memory` });
    }
  }
  return findings;
}

const SURICATA_SIG =
  'alert tls any any -> any any (msg:"Heartbleed over-read (CVE-2014-0160)"; flow:established; ' +
  'content:"|18 03|"; depth:2; byte_test:2,>,200,4,relative; threshold:type limit,track by_src,count 1,seconds 60; ' +
  'classtype:attempted-recon; sid:1000160; rev:1;)';

function usage() {
  return 'heartbleed-detect.js - detect Heartbleed (CVE-2014-0160) from a TLS capture summary + Suricata sig\n' +
    'usage: node heartbleed-detect.js <capture.tsv>|- [--json] [--resp-threshold N]  |  --sig\n' +
    'input: header TSV with columns frame, ip.src, ip.dst, ct (tls.record.content_type), rec_len, hb_len';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (a) over-read request: declared 65535 but record only 40 -> flagged
  const a = detect(parseTable('frame\tip.src\tip.dst\tct\trec_len\thb_len\n1\t1.1.1.1\t2.2.2.2\t24\t40\t65535'), {});
  ck('a: over-read request flagged', a.some((f) => f.verdict === 'heartbleed-request'), JSON.stringify(a));
  // (b) oversized response: record 16384 -> flagged
  const b = detect(parseTable('frame\tct\trec_len\thb_len\n2\t24\t16384\t18'), {});
  ck('b: oversized response flagged', b.some((f) => f.verdict === 'heartbleed-response'), JSON.stringify(b));
  // (c) normal heartbeat: payload 18, record 37 -> NOT flagged
  const c = detect(parseTable('frame\tct\trec_len\thb_len\n3\t24\t37\t18'), {});
  ck('c: normal heartbeat -> no finding', c.length === 0, JSON.stringify(c));
  // (d) non-heartbeat record (content type 23 app-data, huge) -> NOT flagged
  const d = detect(parseTable('frame\tct\trec_len\thb_len\n4\t23\t65535\t0'), {});
  ck('d: non-heartbeat record ignored', d.length === 0, JSON.stringify(d));
  // (e) suricata sig is emitted and well-formed
  ck('e: suricata sig present', /CVE-2014-0160/.test(SURICATA_SIG) && /sid:\d+/.test(SURICATA_SIG));

  const own = detect(parseTable('frame.number\ttls.record.content_type\ttls.record.length\ttls.heartbeat_message.payload_length\n1\t24,24\t35,3\t16,16384'));
  ck('f: the column names tshark prints; the second record of a frame', own.length === 1 && own[0].verdict === 'heartbleed-request' && own[0].record_len === 3, JSON.stringify(own));
  ck('g: signature reads the payload length, 4 bytes behind the match', /byte_test:2,>,200,4,relative/.test(SURICATA_SIG));
  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('--sig')) { console.log(SURICATA_SIG); process.exit(0); }
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
const opt = (f, d) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : d; };
let text = '';
try { const file = argv.find((a) => !a.startsWith('--')); text = (file && file !== '-') ? require('fs').readFileSync(file, 'utf8') : require('fs').readFileSync(0, 'utf8'); }
catch (e) { console.error('read error: ' + e.message); process.exit(2); }
const findings = detect(parseTable(text), { respThreshold: num(opt('--resp-threshold')) || DEF_RESP });
if (argv.includes('--json')) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no Heartbleed heartbeat anomaly detected.'); process.exit(0); }
console.log(`[!] ${findings.length} Heartbleed indicator(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.verdict} ${f.flow}: ${f.detail}`);
process.exit(0);
