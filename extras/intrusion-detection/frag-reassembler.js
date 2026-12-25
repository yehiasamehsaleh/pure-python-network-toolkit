#!/usr/bin/env node
'use strict';
/*
 * frag-reassembler.js - reconstruct an IP datagram from OVERLAPPING fragments under each of the
 * 5 classic host reassembly policies, and show where they DIVERGE. Node stdlib (Buffer) only,
 * zero deps, offline. Authorized captures / lab data only.
 *
 * WHY THIS MATTERS (target-based reassembly / IDS evasion):
 *   When fragments of one IP id overlap, RFC 791 does not mandate how to resolve the overlap, so
 *   different OS stacks keep different bytes. An IDS/IPS that reassembles one way while the target
 *   host reassembles another is EVADED (Ptacek & Newsham 1998; Shankar & Paxson active mapping;
 *   Snort frag3 / Suricata per-host "policy"). Feed the fragments of one datagram and this prints
 *   what EACH policy reconstructs so you can see the ambiguity an attacker hides in.
 *
 * THE 5 POLICIES are purely an ORDER of sparse seek+write (later writes overwrite earlier bytes;
 * never-written gaps stay NUL, matching a stream buffer):
 *   First       (Windows, SUN, MacOS, HPUX)  - arrival order REVERSED  (earliest arrival wins)
 *   Last/RFC791 (Cisco)                       - arrival order           (latest arrival wins)
 *   Linux                                     - sort by offset DESCENDING (stable)
 *   BSD         (AIX, FreeBSD, HPUX, VMS)      - sort by offset ASCENDING then REVERSED
 *   BSD-Right   (HP JetDirect)                 - sort by offset ASCENDING
 * (Ties on offset keep arrival order; JS Array.sort is stable on Node >= 12, matching Python's
 *  stable sorted().)
 *
 * INPUT: fragments of ONE datagram. offset is in BYTES (= IP fragment-offset field * 8).
 *   JSON array via --frags <file> or stdin: [{"offset":0,"ascii":"AAAA"}, {"offset":4,"hex":"4242"}]
 *   (each fragment: "ascii" OR "hex" payload). Or --demo for the canonical all-5-distinct pattern.
 *
 * OUTPUT: each policy's reconstruction (printable + hex), and how many DISTINCT results there are
 *   (>1 => the fragment set is ambiguous / evasion-capable). --json emits {policy: hex}.
 *
 * Usage:
 *   node frag-reassembler.js --demo
 *   node frag-reassembler.js --frags frags.json [--json]
 *   echo '[{"offset":0,"ascii":"AAAA"}]' | node frag-reassembler.js [--json]
 *   node frag-reassembler.js --help | --selftest
 *
 * Node >= 12 (stable Array.sort). Runtime: node.
 */

const fs = require('fs');

// ---- policy order functions (faithful to the reference reassembly engines) --------------------
const POLICIES = [
  { key: 'first',       label: 'First (Windows, SUN, MacOS, HPUX)', order: (fr) => fr.slice().reverse() },
  { key: 'last_rfc791', label: 'Last/RFC791 (Cisco)',               order: (fr) => fr.slice() },
  { key: 'linux',       label: 'Linux',                             order: (fr) => fr.slice().sort((a, b) => b.offset - a.offset) },
  { key: 'bsd',         label: 'BSD (AIX, FreeBSD, HPUX, VMS)',      order: (fr) => fr.slice().sort((a, b) => a.offset - b.offset).reverse() },
  { key: 'bsd_right',   label: 'BSD-Right (HP JetDirect)',          order: (fr) => fr.slice().sort((a, b) => a.offset - b.offset) },
];

// One fragment -> {offset:Number, buf:Buffer}. Accepts {offset, ascii} or {offset, hex}
// (if both "hex" and "ascii" are supplied, "hex" takes precedence).
function toFrag(f, i) {
  if (f == null || typeof f.offset !== 'number' || f.offset < 0 || !Number.isInteger(f.offset)) {
    throw new Error(`fragment ${i}: "offset" must be a non-negative integer (bytes)`);
  }
  let buf;
  if (typeof f.hex === 'string') {
    const h = f.hex.replace(/\s+/g, '');
    if (!/^[0-9a-fA-F]*$/.test(h) || h.length % 2 !== 0) throw new Error(`fragment ${i}: bad hex`);
    buf = Buffer.from(h, 'hex');
  } else if (typeof f.ascii === 'string') {
    buf = Buffer.from(f.ascii, 'latin1');
  } else {
    throw new Error(`fragment ${i}: needs an "ascii" or "hex" payload`);
  }
  return { offset: f.offset, buf };
}

// A real IP datagram reassembles to <= 65535 bytes; cap well above that but reject absurd offsets
// so a crafted/garbage offset is a clean error, not an unhandled Buffer-alloc RangeError.
const MAX_SIZE = 64 * 1024 * 1024;

// Reassemble under one ordering. Later writes overwrite; unwritten bytes stay NUL (0x00).
function reassemble(frags, orderFn) {
  const size = frags.reduce((m, f) => Math.max(m, f.offset + f.buf.length), 0);
  if (size > MAX_SIZE) throw new Error(`reassembled size ${size} exceeds max ${MAX_SIZE} (bad offset?)`);
  const out = Buffer.alloc(size); // zero-filled => NUL gaps, like a seek-past-end stream buffer
  for (const f of orderFn(frags)) f.buf.copy(out, f.offset);
  return out;
}

// Reassemble under all 5 policies. Returns { key: Buffer }.
function reassembleAll(frags) {
  const res = {};
  for (const p of POLICIES) res[p.key] = reassemble(frags, p.order);
  return res;
}

// Canonical "genjudyfrags" pattern - the classic set engineered so all 5 policies differ.
function judyFrags() {
  return [
    { offset: 0,  buf: Buffer.from('1'.repeat(24), 'latin1') },
    { offset: 32, buf: Buffer.from('2'.repeat(16), 'latin1') },
    { offset: 48, buf: Buffer.from('3'.repeat(24), 'latin1') },
    { offset: 8,  buf: Buffer.from('4'.repeat(32), 'latin1') },
    { offset: 48, buf: Buffer.from('5'.repeat(24), 'latin1') },
    { offset: 72, buf: Buffer.from('6'.repeat(24), 'latin1') },
  ];
}

function printable(buf) {
  let s = '';
  for (const b of buf) s += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
  return s;
}

function distinctCount(res) {
  return new Set(POLICIES.map((p) => res[p.key].toString('hex'))).size;
}

function render(frags, asJson) {
  const res = reassembleAll(frags);
  if (asJson) {
    const o = {};
    for (const p of POLICIES) o[p.key] = res[p.key].toString('hex');
    o.distinct = distinctCount(res);
    return JSON.stringify(o, null, 2);
  }
  const lines = [];
  for (const p of POLICIES) {
    lines.push(`Reassembled using policy: ${p.label}`);
    lines.push(`  ascii: ${printable(res[p.key])}`);
    lines.push(`  hex:   ${res[p.key].toString('hex')}`);
  }
  const n = distinctCount(res);
  lines.push('');
  lines.push(n > 1
    ? `[!] ${n} DISTINCT reconstructions - overlapping fragments are AMBIGUOUS (evasion-capable).`
    : `[ok] all policies agree (1 reconstruction) - no exploitable overlap.`);
  return lines.join('\n');
}

const USAGE = `frag-reassembler.js - IP fragment overlap reassembly under 5 OS policies (zero-dep).

  node frag-reassembler.js --demo               reassemble the canonical all-5-distinct pattern
  node frag-reassembler.js --frags frags.json   reassemble fragments from a JSON file
  echo '<json>' | node frag-reassembler.js      reassemble fragments from stdin
    JSON: [{"offset":<bytes>,"ascii":"..."}|{"offset":<bytes>,"hex":".."}, ...]
    (offset is BYTES = IP.frag field * 8)
  --json        machine-readable output {policy: hex, distinct: n}
  --help        this help
  --selftest    run built-in known-answer tests`;

// ---- selftest (known-answer, both-class) ------------------------------------------------------
function selftest() {
  const fail = (m) => { console.log('SELFTEST FAILED\n' + m); process.exit(1); };

  // Fixture A (DIRTY): genjudyfrags - overlapping, all 5 policies MUST differ. Ground truth
  // captured from the reference reassembler.py --demo (and independently re-derived).
  const EXPECT = {
    first:       '1'.repeat(24) + '4'.repeat(8)  + '2'.repeat(16) + '3'.repeat(24) + '6'.repeat(24),
    last_rfc791: '1'.repeat(8)  + '4'.repeat(32) + '2'.repeat(8)  + '5'.repeat(24) + '6'.repeat(24),
    linux:       '1'.repeat(24) + '4'.repeat(16) + '2'.repeat(8)  + '5'.repeat(24) + '6'.repeat(24),
    bsd:         '1'.repeat(24) + '4'.repeat(16) + '2'.repeat(8)  + '3'.repeat(24) + '6'.repeat(24),
    bsd_right:   '1'.repeat(8)  + '4'.repeat(24) + '2'.repeat(16) + '5'.repeat(24) + '6'.repeat(24),
  };
  const aRes = reassembleAll(judyFrags());
  for (const p of POLICIES) {
    const got = aRes[p.key].toString('latin1');
    if (got !== EXPECT[p.key]) fail(`A ${p.key}\n exp ${EXPECT[p.key]}\n got ${got}`);
  }
  if (distinctCount(aRes) !== 5) fail(`A: expected 5 distinct policy outputs, got ${distinctCount(aRes)}`);

  // Fixture B (CLEAN negative control): no overlap -> every policy identical.
  const b = [{ offset: 0, ascii: 'AAAA' }, { offset: 4, ascii: 'BBBB' }, { offset: 8, ascii: 'CCCC' }].map(toFrag);
  const bRes = reassembleAll(b);
  for (const p of POLICIES) {
    if (bRes[p.key].toString('latin1') !== 'AAAABBBBCCCC') fail(`B ${p.key}: ${bRes[p.key].toString('latin1')}`);
  }
  if (distinctCount(bRes) !== 1) fail(`B: non-overlapping frags must give 1 reconstruction, got ${distinctCount(bRes)}`);

  // Fixture C (single fragment): all policies == that fragment.
  const c = [{ offset: 0, ascii: 'ZZZZ' }].map(toFrag);
  const cRes = reassembleAll(c);
  for (const p of POLICIES) if (cRes[p.key].toString('latin1') !== 'ZZZZ') fail(`C ${p.key}`);

  // Fixture D (gap stays NUL): offsets 0 and 8, no overlap, [2,8) unwritten -> NUL bytes.
  const d = [{ offset: 0, ascii: 'AA' }, { offset: 8, ascii: 'BB' }].map(toFrag);
  const dBuf = reassembleAll(d).first;
  if (dBuf.length !== 10) fail(`D length ${dBuf.length}`);
  if (dBuf.toString('latin1') !== 'AA\x00\x00\x00\x00\x00\x00BB') fail(`D gap not NUL-filled: ${dBuf.toString('hex')}`);

  // Fixture E (hex payload + overlap divergence sanity): two 2-byte frags overlapping at offset 0.
  const e = [{ offset: 0, hex: '1111' }, { offset: 0, hex: '2222' }].map(toFrag);
  const eRes = reassembleAll(e);
  // arrival order: 1111 then 2222. last/rfc791 (arrival) -> 2222 wins; first (reversed) -> 1111 wins.
  if (eRes.last_rfc791.toString('hex') !== '2222') fail(`E last=${eRes.last_rfc791.toString('hex')}`);
  if (eRes.first.toString('hex') !== '1111') fail(`E first=${eRes.first.toString('hex')}`);

  // Fixture F (absurd offset -> clean throw via the size guard, not an unhandled RangeError).
  let big = false;
  try { reassembleAll([{ offset: 1e13, buf: Buffer.from('x') }]); } catch (_) { big = true; }
  if (!big) fail('absurd offset must throw (size guard)');

  // Malformed input rejected.
  let threw = false; try { toFrag({ offset: -1, ascii: 'x' }, 0); } catch (_) { threw = true; }
  if (!threw) fail('negative offset must throw');
  threw = false; try { toFrag({ offset: 0 }, 0); } catch (_) { threw = true; }
  if (!threw) fail('missing payload must throw');

  console.log('SELFTEST OK');
  process.exit(0);
}

// ---- CLI --------------------------------------------------------------------------------------
function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--selftest')) return selftest();
  if (argv.includes('--help') || argv.includes('-h')) { console.log(USAGE); return; }
  const asJson = argv.includes('--json');

  let frags;
  if (argv.includes('--demo')) {
    frags = judyFrags();
  } else {
    const fi = argv.indexOf('--frags');
    let raw;
    if (fi !== -1 && argv[fi + 1]) raw = fs.readFileSync(argv[fi + 1], 'utf8');
    else { try { raw = fs.readFileSync(0, 'utf8'); } catch (_) { raw = ''; } }
    if (!raw.trim()) { console.log(USAGE); process.exit(2); }
    let arr;
    try { arr = JSON.parse(raw); } catch (e) { console.error('bad JSON: ' + e.message); process.exit(2); }
    if (!Array.isArray(arr) || arr.length === 0) { console.error('expected a non-empty JSON array of fragments'); process.exit(2); }
    try { frags = arr.map(toFrag); } catch (e) { console.error(e.message); process.exit(2); }
  }
  try { console.log(render(frags, asJson)); }
  catch (e) { console.error(e.message); process.exit(2); }
}

main();
