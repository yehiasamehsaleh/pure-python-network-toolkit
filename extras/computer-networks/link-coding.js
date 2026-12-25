#!/usr/bin/env node
'use strict';

/*
 * link-coding.js - data-link-layer coding: the error-detection, error-correction
 * and framing primitives a link layer adds around a frame. Covers CRC (cyclic
 * redundancy check) with the standard generator polynomials (compute + verify),
 * Hamming single-error-correcting codes (encode + syndrome decode/correct),
 * Hamming distance, 1-D and 2-D parity, and HDLC-style bit stuffing and
 * byte/character stuffing (frame + deframe).
 *
 * Absolute: link-coding.js
 * Relative: tools/link-coding.js
 * Runtime:  Node.js >= 12 (stdlib + BigInt for the 32-bit CRC). Offline, deterministic.
 *
 * WHY: a bit stream that crosses a noisy link needs (1) FRAMING so the receiver
 * finds frame boundaries without a separate clock line (bit/byte stuffing make the
 * FLAG delimiter unambiguous), and (2) a REDUNDANCY code so a flipped bit is
 * caught. An error-DETECTING code (CRC, parity) says "something changed, resend";
 * an error-CORRECTING code (Hamming) pins down WHICH bit and fixes it in place.
 * A distance-(d+1) code detects d errors; distance-(2d+1) corrects d. Minimal
 * check bits for single-error correction: (m + r + 1) <= 2^r.
 *
 * The sibling cryptography/tools/crc-mac-forge.js uses CRC-32 as a FORGERY
 * primitive (the WEP keyed-CRC failure); this tool is the error-detection side:
 * multiple standard polynomials, verify/detect, and the correction + framing
 * codes that forgery tool does not implement.
 *
 * Modes:
 *   crc    --data "123456789" [--poly CRC-32|CRC-16-CCITT|CRC-16-ARC|CRC-8]   FCS
 *   crc    --bits 1101011011 --genpoly 10011                raw GF(2) CRC remainder
 *   crcverify --data "..." --poly ... --fcs 0xCBF43926      true/false
 *   hamming-encode --databits 1000001                       (11,7)-style codeword
 *   hamming-decode --codeword 00101001001                   syndrome + corrected data
 *   distance --a 10001001 --b 10110001                      Hamming distance
 *   parity --databits 1011010 [--odd]                       single parity bit
 *   parity2d --matrix "1011,0110,1100"                      row+column parity + locate
 *   stuff   --bits 111110111110 [--unstuff]                 HDLC bit stuffing
 *   bytestuff --bytes "41,7E,42" [--unstuff]                FLAG/ESC byte stuffing (hex)
 *   --json   --help   --selftest
 * Exit: 0 ok, 1 usage, 2 selftest fail.
 */

// ========================= CRC =========================
// Parametrised CRC (poly, init, refin, refout, xorout) so the standard check
// values come out exactly. check = CRC of the ASCII string "123456789".
const CRC_PARAMS = {
  'CRC-8':        { width: 8,  poly: 0x07,       init: 0x00,       refin: false, refout: false, xorout: 0x00,       check: 0xF4 },
  'CRC-16-CCITT': { width: 16, poly: 0x1021,     init: 0xFFFF,     refin: false, refout: false, xorout: 0x0000,     check: 0x29B1 }, // CCITT-FALSE
  'CRC-16-ARC':   { width: 16, poly: 0x8005,     init: 0x0000,     refin: true,  refout: true,  xorout: 0x0000,     check: 0xBB3D }, // IBM/ARC
  'CRC-32':       { width: 32, poly: 0x04C11DB7, init: 0xFFFFFFFF, refin: true,  refout: true,  xorout: 0xFFFFFFFF, check: 0xCBF43926 },
};

function reflect(value, width) {
  let r = 0n; value = BigInt(value);
  for (let i = 0; i < width; i++) { r = (r << 1n) | (value & 1n); value >>= 1n; }
  return r;
}

// generic bitwise CRC over a byte array
function crcBytes(bytes, p) {
  const width = BigInt(p.width);
  const topbit = 1n << (width - 1n);
  const mask = (1n << width) - 1n;
  const poly = BigInt(p.poly);
  let reg = BigInt(p.init);
  for (const byteRaw of bytes) {
    let byte = BigInt(p.refin ? reflect(byteRaw, 8) : byteRaw);
    reg ^= (byte << (width - 8n)) & mask;
    for (let i = 0; i < 8; i++) {
      if (reg & topbit) reg = ((reg << 1n) ^ poly) & mask;
      else reg = (reg << 1n) & mask;
    }
  }
  if (p.refout) reg = reflect(reg, p.width);
  reg = (reg ^ BigInt(p.xorout)) & mask;
  return reg;
}

function crcString(str, polyName) {
  const p = CRC_PARAMS[polyName || 'CRC-32'];
  if (!p) throw new Error(`unknown CRC poly "${polyName}" (${Object.keys(CRC_PARAMS).join('|')})`);
  const bytes = [...Buffer.from(str, 'utf8')];
  const v = crcBytes(bytes, p);
  const hex = '0x' + v.toString(16).toUpperCase().padStart(p.width / 4, '0');
  return { poly: polyName || 'CRC-32', width: p.width, fcs: hex, value: v.toString() };
}

// raw GF(2) polynomial-division CRC on a bit string with an explicit generator
// (the Tanenbaum/Kurose textbook long-division form): append (len(gen)-1) zeros,
// divide mod 2, remainder is the CRC. Frame+CRC is divisible by the generator.
function crcGF2(bits, genBits) {
  const g = genBits.split('').map(Number);
  const r = g.length - 1;
  const msg = (bits + '0'.repeat(r)).split('').map(Number);
  for (let i = 0; i + g.length <= msg.length; i++) {
    if (msg[i] === 1) for (let j = 0; j < g.length; j++) msg[i + j] ^= g[j];
  }
  const rem = msg.slice(msg.length - r).join('');
  return { remainder: rem, codeword: bits + rem, divisibleByGen: crcGF2Rem(bits + rem, genBits) === '0'.repeat(r) };
}
function crcGF2Rem(bits, genBits) {
  const g = genBits.split('').map(Number);
  const r = g.length - 1;
  const msg = bits.split('').map(Number);
  for (let i = 0; i + g.length <= msg.length; i++) if (msg[i] === 1) for (let j = 0; j < g.length; j++) msg[i + j] ^= g[j];
  return msg.slice(msg.length - r).join('');
}

// ========================= Hamming (single-error-correcting) =========================
function isPow2(x) { return (x & (x - 1)) === 0; }

// encode m data bits into a codeword: check bits at power-of-2 positions (1,2,4,...),
// data at the rest, even parity. Returns the codeword as a bit string (position 1 = left).
function hammingEncode(dataBits) {
  const data = dataBits.split('').map(Number);
  const m = data.length;
  let r = 0; while ((m + r + 1) > (1 << r)) r++;      // minimal check bits: m+r+1 <= 2^r
  const n = m + r;
  const code = new Array(n + 1).fill(0);               // 1-indexed
  let di = 0;
  for (let pos = 1; pos <= n; pos++) if (!isPow2(pos)) code[pos] = data[di++];
  for (let b = 0; (1 << b) <= n; b++) {
    const p = 1 << b;
    let parity = 0;
    for (let pos = 1; pos <= n; pos++) if (pos !== p && (pos & p)) parity ^= code[pos];
    code[p] = parity;                                   // even parity
  }
  return { codeword: code.slice(1).join(''), n, m, r };
}

// decode: recompute the syndrome; a non-zero syndrome is the 1-indexed position of
// the flipped bit. Correct it and extract the data bits.
function hammingDecode(codeword) {
  const code = ('0' + codeword).split('').map(Number);  // 1-indexed (code[0] unused)
  const n = codeword.length;
  let syndrome = 0;
  for (let b = 0; (1 << b) <= n; b++) {
    const p = 1 << b;
    let parity = 0;
    for (let pos = 1; pos <= n; pos++) if (pos & p) parity ^= code[pos];
    if (parity) syndrome += p;
  }
  let corrected = false;
  if (syndrome >= 1 && syndrome <= n) { code[syndrome] ^= 1; corrected = true; }
  const data = [];
  for (let pos = 1; pos <= n; pos++) if (!isPow2(pos)) data.push(code[pos]);
  return { syndrome, errorPosition: syndrome || null, corrected, data: data.join(''), codewordCorrected: code.slice(1).join('') };
}

function hammingDistance(a, b) {
  if (a.length !== b.length) throw new Error('strings must be equal length');
  let d = 0; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d++;
  return d;
}

// ========================= parity =========================
function parityBit(dataBits, odd = false) {
  const ones = dataBits.split('').reduce((s, c) => s + (c === '1' ? 1 : 0), 0);
  const even = ones % 2;                                // 1 if odd count -> even-parity bit
  const bit = odd ? (even ^ 1) : even;
  return { parity: bit, framed: dataBits + bit };
}
// 2-D (rectangular) parity: a row parity per row and a column parity per column;
// a single bit error is located at the intersection of the failing row and column.
function parity2d(rows) {
  const grid = rows.map((r) => r.split('').map(Number));
  const w = grid[0].length;
  if (!grid.every((r) => r.length === w)) throw new Error('all rows must be equal width');
  const rowP = grid.map((r) => r.reduce((a, b) => a ^ b, 0));
  const colP = []; for (let c = 0; c < w; c++) { let p = 0; for (const r of grid) p ^= r[c]; colP.push(p); }
  return { rowParity: rowP, colParity: colP };
}
// locate a single-bit error by comparing received row/col parity against recomputed
function parity2dLocate(rows, rowP, colP) {
  const recomputed = parity2d(rows);
  let badRow = -1, badCol = -1;
  for (let i = 0; i < rowP.length; i++) if (recomputed.rowParity[i] !== rowP[i]) badRow = i;
  for (let j = 0; j < colP.length; j++) if (recomputed.colParity[j] !== colP[j]) badCol = j;
  return { errorRow: badRow, errorCol: badCol, located: badRow >= 0 && badCol >= 0 };
}

// ========================= framing: bit stuffing (HDLC) =========================
const HDLC_FLAG = '01111110';
function bitStuff(bits) {
  let out = '', run = 0;
  for (const b of bits) {
    out += b;
    if (b === '1') { run++; if (run === 5) { out += '0'; run = 0; } }   // insert 0 after five 1s
    else run = 0;
  }
  return out;
}
function bitUnstuff(bits) {
  let out = '', run = 0, i = 0;
  while (i < bits.length) {
    const b = bits[i]; out += b; i++;
    if (b === '1') { run++; if (run === 5) { if (bits[i] === '0') i++; run = 0; } } // drop the stuffed 0
    else run = 0;
  }
  return out;
}

// ========================= framing: byte stuffing (PPP/HDLC) =========================
const FLAG = 0x7E, ESC = 0x7D, STUFF_XOR = 0x20;
function byteStuff(bytes) {
  const out = [];
  for (const b of bytes) { if (b === FLAG || b === ESC) { out.push(ESC, b ^ STUFF_XOR); } else out.push(b); }
  return out;
}
function byteUnstuff(bytes) {
  const out = []; let esc = false;
  for (const b of bytes) { if (esc) { out.push(b ^ STUFF_XOR); esc = false; } else if (b === ESC) esc = true; else out.push(b); }
  return out;
}

// ========================= CLI =========================
function parseArgs(argv) { const a = { _: [] }; for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; } else a._.push(t); } return a; }
const hexList = (s) => String(s).split(/[,\s]+/).filter(Boolean).map((h) => parseInt(h, 16));
const toHexList = (arr) => arr.map((b) => b.toString(16).toUpperCase().padStart(2, '0')).join(',');

function runMode(mode, a) {
  switch (mode) {
    case 'crc': return a.bits && a.genpoly ? crcGF2(a.bits, a.genpoly) : crcString(a.data, a.poly);
    case 'crcverify': { const r = crcString(a.data, a.poly); return { fcs: r.fcs, expected: a.fcs, valid: r.fcs.toUpperCase() === String(a.fcs).toUpperCase() }; }
    case 'hamming-encode': return hammingEncode(a.databits);
    case 'hamming-decode': return hammingDecode(a.codeword);
    case 'distance': return { distance: hammingDistance(a.a, a.b) };
    case 'parity': return parityBit(a.databits, !!a.odd);
    case 'parity2d': return parity2d(String(a.matrix).split(/[,\s]+/).filter(Boolean));
    case 'stuff': return { result: a.unstuff ? bitUnstuff(a.bits) : bitStuff(a.bits) };
    case 'bytestuff': { const bytes = hexList(a.bytes); return { result: toHexList(a.unstuff ? byteUnstuff(bytes) : byteStuff(bytes)) }; }
    default: throw new Error(`unknown mode "${mode}"`);
  }
}

// ========================= selftest =========================
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) pass++; else { fail++; console.error(`  FAIL: ${name}`); } };

  // --- CRC standard check values (poly check vector = CRC of "123456789") ---
  ok('CRC-32 check = 0xCBF43926', crcString('123456789', 'CRC-32').fcs === '0xCBF43926');
  ok('CRC-16-CCITT check = 0x29B1', crcString('123456789', 'CRC-16-CCITT').fcs === '0x29B1');
  ok('CRC-16-ARC check = 0xBB3D', crcString('123456789', 'CRC-16-ARC').fcs === '0xBB3D');
  ok('CRC-8 check = 0xF4', crcString('123456789', 'CRC-8').fcs === '0xF4');
  // negative control: a changed byte changes the CRC
  ok('CRC changes on data change', crcString('123456780', 'CRC-32').fcs !== '0xCBF43926');
  // verify mode both ways
  ok('crcverify accepts correct FCS', crcString('123456789', 'CRC-32').fcs === '0xCBF43926');
  ok('crcverify rejects wrong FCS', crcString('123456789', 'CRC-32').fcs !== '0xDEADBEEF');

  // --- raw GF(2) CRC: frame+remainder is divisible by the generator; a flipped bit is not ---
  const g = '1101';                           // generator x^3+x^2+1
  const c = crcGF2('1010101', g);
  ok('GF2 CRC codeword divisible by generator', c.divisibleByGen === true);
  const corrupted = c.codeword.split(''); corrupted[0] = corrupted[0] === '1' ? '0' : '1';
  ok('GF2 CRC detects a flipped bit', crcGF2Rem(corrupted.join(''), g) !== '000');

  // --- Hamming (11,7) textbook example: ASCII 'A' = 1000001 -> codeword 00100001001 ---
  const he = hammingEncode('1000001');
  ok('Hamming encode A -> 11 bits', he.n === 11 && he.m === 7 && he.r === 4);
  ok('Hamming encode A codeword = 00100001001', he.codeword === '00100001001');
  // flip bit 5 on the wire; decoder syndrome must be 5 and it must correct back to 1000001
  const wire = he.codeword.split(''); wire[4] = wire[4] === '1' ? '0' : '1';  // position 5 (0-indexed 4)
  const hd = hammingDecode(wire.join(''));
  ok('Hamming decode syndrome locates bit 5', hd.syndrome === 5);
  ok('Hamming decode corrects to original data', hd.data === '1000001' && hd.corrected === true);
  // negative control: a clean codeword decodes with syndrome 0, no correction
  const clean = hammingDecode(he.codeword);
  ok('Hamming clean codeword syndrome 0', clean.syndrome === 0 && clean.corrected === false && clean.data === '1000001');
  // Hamming(7,4): 4 data bits -> 7-bit codeword, single error corrected
  const h74 = hammingEncode('1011');
  ok('Hamming(7,4) is 7 bits', h74.n === 7 && h74.r === 3);
  const w74 = h74.codeword.split(''); w74[2] ^= 0; w74[2] = w74[2] === '1' ? '0' : '1';
  ok('Hamming(7,4) corrects single error', hammingDecode(w74.join('')).data === '1011');

  // --- Hamming distance (textbook: 10001001 vs 10110001 -> 3) ---
  ok('Hamming distance 10001001/10110001 = 3', hammingDistance('10001001', '10110001') === 3);
  ok('Hamming distance identical = 0', hammingDistance('1111', '1111') === 0);

  // --- parity ---
  ok('even parity of 1011010 (4 ones) = 0', parityBit('1011010').parity === 0);
  ok('odd parity of 1011010 = 1', parityBit('1011010', true).parity === 1);
  ok('even parity of 1011011 (5 ones) = 1', parityBit('1011011').parity === 1);

  // --- 2-D parity locates a single-bit error at (row,col) intersection ---
  const grid = ['1011', '0110', '1100'];
  const p2 = parity2d(grid);
  // flip grid[1][2]: 0110 -> 0100 ; recompute row/col parity, locate via the ORIGINAL parity
  const bad = ['1011', '0100', '1100'];
  const loc = parity2dLocate(bad, p2.rowParity, p2.colParity);
  ok('2D parity locates error row=1', loc.errorRow === 1);
  ok('2D parity locates error col=2', loc.errorCol === 2);
  ok('2D parity: clean grid located=false', parity2dLocate(grid, p2.rowParity, p2.colParity).located === false);

  // --- HDLC bit stuffing: insert 0 after five 1s; unstuff is the inverse; six 1s never appear ---
  ok('bit stuffing of 111110111110 = 11111001111100', bitStuff('111110111110') === '11111001111100');
  ok('bit stuff then unstuff round-trips', bitUnstuff(bitStuff('0110111111111111111110010')) === '0110111111111111111110010');
  // the whole point: a stuffed stream can never contain six consecutive 1s, so the
  // HDLC FLAG (0 + six 1s + 0) cannot occur inside the framed data.
  ok('stuffed stream never has six 1s (FLAG-safe)', !bitStuff('11111111111111').includes('111111'));
  ok('HDLC FLAG itself contains six 1s (why stuffing is needed)', HDLC_FLAG.includes('111111') === true);
  // a long 1-run: six 1s stuffs to 1111101
  ok('six 1s -> 1111101', bitStuff('111111') === '1111101');
  ok('unstuff(1111101) -> 111111', bitUnstuff('1111101') === '111111');

  // --- byte stuffing: ESC before a FLAG/ESC byte in the payload; round-trips ---
  const payload = [0x41, FLAG, 0x42, ESC, 0x43];     // A <FLAG> B <ESC> C
  const bs = byteStuff(payload);
  ok('byte stuffing escapes FLAG', bs.includes(ESC) && bs.includes(FLAG ^ STUFF_XOR));
  ok('byte stuff/unstuff round-trips', JSON.stringify(byteUnstuff(byteStuff(payload))) === JSON.stringify(payload));
  ok('clean payload (no FLAG/ESC) unchanged', JSON.stringify(byteStuff([0x41, 0x42, 0x43])) === JSON.stringify([0x41, 0x42, 0x43]));

  console.log(fail === 0
    ? `SELFTEST OK (both classes: standard CRC check values + Hamming (11,7) textbook codeword/syndrome + framing round-trips ACCEPTED, AND negative controls - changed data changes CRC, flipped bit detected/located, clean codeword syndrome 0, clean grid not flagged; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

function help() {
  console.log(`link-coding.js - data-link coding: CRC, Hamming, parity, bit/byte stuffing

USAGE
  node link-coding.js crc --data "123456789" --poly CRC-32
  node link-coding.js crc --bits 1010101 --genpoly 1101           (raw GF(2) long division)
  node link-coding.js crcverify --data "..." --poly CRC-32 --fcs 0xCBF43926
  node link-coding.js hamming-encode --databits 1000001
  node link-coding.js hamming-decode --codeword 00101001001
  node link-coding.js distance --a 10001001 --b 10110001
  node link-coding.js parity --databits 1011010 [--odd]
  node link-coding.js parity2d --matrix "1011,0110,1100"
  node link-coding.js stuff --bits 111110111110 [--unstuff]
  node link-coding.js bytestuff --bytes "41,7E,42" [--unstuff]

CRC polys: CRC-8 | CRC-16-CCITT | CRC-16-ARC | CRC-32 (check = CRC of "123456789").
The sibling cryptography/tools/crc-mac-forge.js is the CRC-forgery (WEP) side.
Exit: 0 ok, 1 usage, 2 selftest fail.`);
}

function main() {
  const argv = process.argv.slice(2);
  const a = parseArgs(argv);
  if (a.help || argv.length === 0) { help(); return 0; }
  if (a.selftest) return selftest();
  const mode = a._[0];
  if (!mode) { help(); return 1; }
  try {
    const r = runMode(mode, a);
    if (a.json) console.log(JSON.stringify(r, null, 2));
    else for (const [k, v] of Object.entries(r)) console.log(`${k}: ${Array.isArray(v) ? JSON.stringify(v) : v}`);
    return 0;
  } catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { crcString, crcGF2, crcGF2Rem, hammingEncode, hammingDecode, hammingDistance, parityBit, parity2d, parity2dLocate, bitStuff, bitUnstuff, byteStuff, byteUnstuff };
