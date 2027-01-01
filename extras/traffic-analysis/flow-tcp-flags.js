#!/usr/bin/env node
/*
 * flow-tcp-flags.js - decode / encode / classify the cumulative OR-ed TCP-flags field of a NETWORK FLOW
 * record (SiLK, nfdump, YAF, IPFIX). Node stdlib only, zero deps, offline.
 *
 * A flow record stores ONE flags field = the bitwise OR of every TCP flag seen across the whole flow, not
 * per packet. So a benign session shows SYN+ACK+PSH+FIN together, while a scan shows a telltale minimal or
 * illegal combination. This decodes the integer (or the SiLK letter string) into its constituent flags,
 * encodes the reverse, and classifies anomalous combinations. Packet-level tooling (tcp-hijack-detect.js)
 * does not cover this flow-field semantics.
 *
 * Bit map (TCP + SiLK display order F S R P A U E C):
 *   FIN=1  SYN=2  RST=4  PSH=8  ACK=16  URG=32  ECE=64  CWR=128   (NS=256 optional)
 *
 * Usage:
 *   node flow-tcp-flags.js --decode 27              # int -> flags + SiLK string
 *   node flow-tcp-flags.js --decode "FS PA"         # SiLK/letter string -> flags + int
 *   node flow-tcp-flags.js --encode FIN,SYN,PSH,ACK # names/letters -> int + SiLK
 *   node flow-tcp-flags.js --classify 2 --packets 2 --bytes 80   # verdict
 *   node flow-tcp-flags.js --selftest
 */
'use strict';

// SiLK display order: F S R P A U E C
const FLAGS = [
  { name: 'FIN', letter: 'F', bit: 1 },
  { name: 'SYN', letter: 'S', bit: 2 },
  { name: 'RST', letter: 'R', bit: 4 },
  { name: 'PSH', letter: 'P', bit: 8 },
  { name: 'ACK', letter: 'A', bit: 16 },
  { name: 'URG', letter: 'U', bit: 32 },
  { name: 'ECE', letter: 'E', bit: 64 },
  { name: 'CWR', letter: 'C', bit: 128 },
  { name: 'NS',  letter: 'N', bit: 256 },
];
const LETTER = {}; FLAGS.forEach((f) => { LETTER[f.letter] = f.bit; });
const has = (n, name) => (n & FLAGS.find((f) => f.name === name).bit) !== 0;

function decode(n) {
  const names = FLAGS.filter((f) => n & f.bit).map((f) => f.name);
  // SiLK positional display (F S R P A U E C), trailing spaces trimmed; append N when the NS bit is set so the
  // string still round-trips through parseFlags for values 256-511.
  let silk = FLAGS.slice(0, 8).map((f) => ((n & f.bit) ? f.letter : ' ')).join('').replace(/\s+$/, '');
  if (n & 256) silk += 'N';
  return { value: n, flags: names, silk };
}

// parse an int, a SiLK string ("FS PA"), or a name/letter list ("FIN,SYN" / "FSPA"); spaces/dots ignored.
function parseFlags(input) {
  const s = String(input).trim();
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  const upper = s.toUpperCase();
  // try full names first (FIN,SYN,...)
  if (/[,|]/.test(upper) || /\b(FIN|SYN|RST|PSH|ACK|URG|ECE|CWR|NS)\b/.test(upper)) {
    let n = 0;
    for (const tok of upper.split(/[\s,|]+/).filter(Boolean)) {
      const f = FLAGS.find((x) => x.name === tok);
      if (f) n |= f.bit;
      else if (LETTER[tok] && tok.length === 1) n |= LETTER[tok];
    }
    if (n) return n;
  }
  // letter string: sum each recognized letter, ignore spaces/dots
  let n = 0;
  for (const ch of upper) if (LETTER[ch]) n |= LETTER[ch];
  return n;
}

function classify(n, packets, bytes) {
  const syn = has(n, 'SYN'), ack = has(n, 'ACK'), fin = has(n, 'FIN'), rst = has(n, 'RST'),
    psh = has(n, 'PSH'), urg = has(n, 'URG');
  if (n === 0) return 'NULL scan (no flags set)';
  // The field holds the flags of ALL packets: with an ACK, SYN together with FIN or RST is a connection that was
  // opened and closed. Without one no connection existed.
  if (syn && ack && rst) return 'connection that was opened and reset (SYN+ACK+RST over the whole flow)';
  if (syn && ack && fin) return 'normal connection, opened and closed (SYN+ACK+FIN over the whole flow)';
  if (syn && fin) return 'illegal SYN+FIN (scan/evasion fingerprint)';
  if (syn && rst) return 'illegal SYN+RST (crafted/scan)';
  if (fin && psh && urg && !syn && !ack) return 'Xmas scan (FIN+PSH+URG)';
  // A probe is one small packet. More packets or data belong to a connection whose start stands in an earlier record
  // (an exporter closes a record after some minutes). Without the numbers both stay possible.
  const counted = packets !== undefined && packets !== null;
  const later = (counted && packets > 2) || (bytes !== undefined && bytes !== null && counted && bytes / packets > 80);
  const maybe = counted ? '' : '; or the rest of a connection from an earlier record: see the packet count';
  if (fin && ack && !syn && !rst && !psh && !urg) return later ? 'end of a connection that began in an earlier record (FIN+ACK, several packets or data)' : 'Maimon scan (FIN+ACK; nmap -sM, BSD-stack open/closed probe)' + maybe;
  if (fin && !syn && !ack && !psh) return 'lone FIN (FIN scan)';
  if (syn && ack && !rst) return 'normal handshake (SYN-ACK present)';
  if (ack && !syn && !fin && !rst && !psh && !urg) return later ? 'part of a connection from an earlier record (ACK, several packets or data)' : 'ACK/Window scan (lone ACK; nmap -sA/-sW firewall rule-mapping / stateless-filter probe)' + maybe;
  if (n === 2) {   // SYN only
    const few = packets !== undefined && packets !== null && packets <= 3;
    const low = bytes !== undefined && bytes !== null && bytes < 2048;
    if (few && low) return 'SYN-only sweep (scan: SYN set, 1-3 packets, low bytes, no handshake completion)';
    return 'SYN only (connection attempt with no reply)';
  }
  if (rst && !syn) return 'reset-bearing flow';
  return 'flags: ' + decode(n).flags.join('+');
}

function usage() {
  return 'flow-tcp-flags.js - decode/encode/classify the OR-ed TCP-flags field of a flow record (SiLK/nfdump)\n' +
    'usage: node flow-tcp-flags.js --decode <int|silk> | --encode <names/letters> | --classify <int> [--packets N] [--bytes N]\n' +
    'bits: FIN=1 SYN=2 RST=4 PSH=8 ACK=16 URG=32 ECE=64 CWR=128 (SiLK order F S R P A U E C)';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  ck('0: many ACK packets are no scan', /earlier record/.test(classify(16, 40, 60000)) && /^ACK\/Window scan/.test(classify(16, 1, 40)) && /see the packet count/.test(classify(17)));
  // (1) decode 27 -> {FIN,SYN,PSH,ACK} and SiLK "FS PA" (the deck's worked example)
  const d = decode(27);
  ck('1: decode 27 flags', JSON.stringify(d.flags) === JSON.stringify(['FIN', 'SYN', 'PSH', 'ACK']), JSON.stringify(d.flags));
  ck('1b: decode 27 SiLK form', d.silk === 'FS PA', JSON.stringify(d.silk));
  // (2) round-trip: SiLK string "FS PA" -> 27, and letter set "FSPA" -> 27
  ck('2: parse "FS PA" -> 27', parseFlags('FS PA') === 27, String(parseFlags('FS PA')));
  ck('2b: parse "FSPA" -> 27', parseFlags('FSPA') === 27);
  ck('2c: parse names FIN,SYN,PSH,ACK -> 27', parseFlags('FIN,SYN,PSH,ACK') === 27);
  ck('2d: encode/decode round-trips for all 0..511 (incl NS)', (() => { for (let i = 0; i < 512; i++) { if (i === 0) continue; if (parseFlags(decode(i).silk || '0') !== i) return false; } return true; })());
  // (3) classify
  ck('3: SYN+FIN (3) -> illegal', /illegal SYN\+FIN/.test(classify(3)), classify(3));
  ck('3a: whole sessions are no scan (27, 19, 31, 30)', [27, 19, 31, 30].every((n) => !/illegal|scan|crafted/.test(classify(n))), [27, 19, 31, 30].map((n) => classify(n)).join());
  ck('3b: SYN+ACK (18) -> normal handshake', /normal handshake/.test(classify(18)), classify(18));
  ck('3c: SYN only (2) + 2 pkts + low bytes -> sweep', /sweep/.test(classify(2, 2, 80)), classify(2, 2, 80));
  ck('3d: SYN only (2) no context -> connection attempt (not sweep)', /connection attempt/.test(classify(2)), classify(2));
  ck('3e: 0 -> NULL scan', /NULL scan/.test(classify(0)));
  ck('3f: Xmas (FIN+PSH+URG=41) -> Xmas', /Xmas/.test(classify(1 | 8 | 32)), classify(1 | 8 | 32));
  ck('3g: Maimon (FIN+ACK=17) -> Maimon scan', /Maimon/.test(classify(1 | 16)), classify(1 | 16));
  ck('3h: lone ACK (16) -> ACK/Window scan', /ACK\/Window scan/.test(classify(16)), classify(16));
  ck('3i: FIN scan (lone FIN=1) still classifies as FIN, not Maimon', /FIN scan/.test(classify(1)) && !/Maimon/.test(classify(1)), classify(1));

  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help') || !argv.length) { console.log(usage()); process.exit(argv.length ? 0 : 2); }
for (const f of ['--decode', '--encode', '--classify']) {
  const v = argv[argv.indexOf(f) + 1];
  if (argv.includes(f) && (v === undefined || (parseFlags(v) === 0 && !/^[0\s.-]*$/.test(v)))) { console.error(`no TCP flag in ${f} ${v}`); process.exit(2); }
}
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
if (opt('--decode') !== undefined) { console.log(JSON.stringify(decode(parseFlags(opt('--decode'))), null, 2)); process.exit(0); }
if (opt('--encode') !== undefined) { const n = parseFlags(opt('--encode')); console.log(JSON.stringify({ value: n, silk: decode(n).silk, flags: decode(n).flags }, null, 2)); process.exit(0); }
if (opt('--classify') !== undefined) {
  const n = parseFlags(opt('--classify'));
  const packets = opt('--packets') !== undefined ? parseInt(opt('--packets'), 10) : undefined;
  const bytes = opt('--bytes') !== undefined ? parseInt(opt('--bytes'), 10) : undefined;
  console.log(`flags ${n} (${decode(n).silk || '-'}): ${classify(n, packets, bytes)}`);
  process.exit(0);
}
console.log(usage()); process.exit(2);
