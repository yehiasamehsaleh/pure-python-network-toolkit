#!/usr/bin/env node
/*
 * clienthello-parse.js - parse a raw TLS ClientHello and compute JA3.
 *
 * Owning skill: network-traffic-analysis
 * Dependency-free: Node stdlib only (fs, crypto for MD5). No external packages.
 *
 * Extracts SNI (ext 0x0000), ALPN (ext 0x0010), cipher suites, the ordered
 * extension list, supported-groups (ext 0x000a) and ec-point-formats
 * (ext 0x000b), then builds the JA3 string
 *   SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
 * and its MD5. GREASE values (RFC 8701) are excluded from the JA3 ciphers,
 * extensions and curves fields, exactly as the JA3 spec requires.
 * JA3's SSLVersion is the ClientHello's OWN legacy_version (0x0303 for TLS1.2+,
 * which TLS 1.3 keeps), not the record-layer version.
 *
 * CLI:
 *   node clienthello-parse.js --hex <hex|--stdin> [--json]
 *   node clienthello-parse.js --file <binary>      [--json]
 *   node clienthello-parse.js --selftest
 *   node clienthello-parse.js --help
 *
 * Exit codes: 0 ok   1 malformed/unparseable   2 usage error
 */

'use strict';

const fs = require('fs');
const crypto = require('crypto');

/* ------------------------------------------------------------------ */
/* GREASE (RFC 8701): 0x0a0a,0x1a1a,...,0xfafa                         */
/* ------------------------------------------------------------------ */
function isGrease(v) {
  // Both bytes equal and of the form 0x?a where high and low nibble are equal.
  return (v & 0x0f0f) === 0x0a0a && ((v & 0xf000) >> 8) === (v & 0x00f0);
}

/* ------------------------------------------------------------------ */
/* Byte reader with bounds checking                                   */
/* ------------------------------------------------------------------ */
class Reader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  get remaining() { return this.buf.length - this.pos; }
  need(n) {
    if (this.pos + n > this.buf.length) {
      throw new ParseError(`truncated: need ${n} bytes at offset ${this.pos}, have ${this.remaining}`);
    }
  }
  u8() { this.need(1); return this.buf[this.pos++]; }
  u16() { this.need(2); const v = this.buf.readUInt16BE(this.pos); this.pos += 2; return v; }
  u24() { this.need(3); const v = (this.buf[this.pos] << 16) | (this.buf[this.pos + 1] << 8) | this.buf[this.pos + 2]; this.pos += 3; return v; }
  bytes(n) { this.need(n); const b = this.buf.subarray(this.pos, this.pos + n); this.pos += n; return b; }
}

class ParseError extends Error {}

/* ------------------------------------------------------------------ */
/* ClientHello parser                                                 */
/* ------------------------------------------------------------------ */

function parseClientHello(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 1) throw new ParseError('empty input');

  let hs;
  if (buf[0] === 0x16) {
    // TLS record: content_type(1)=0x16, version(2, ignored for JA3), length(2), then handshake bytes.
    // One handshake message may be spread over several records.
    const r = new Reader(buf);
    const parts = [];
    let have = 0, want = 4;
    while (have < want && r.remaining >= 5 && buf[r.pos] === 0x16) {
      r.bytes(3);
      const recLen = r.u16();
      parts.push(r.bytes(Math.min(recLen, r.remaining)));
      have += parts[parts.length - 1].length;
      const h = Buffer.concat(parts);
      if (have >= 4) want = 4 + h.readUIntBE(1, 3);
    }
    hs = new Reader(Buffer.concat(parts));
  } else if (buf[0] === 0x01) {
    // bare handshake message
    hs = new Reader(buf);
  } else {
    throw new ParseError(`not a ClientHello: first byte 0x${buf[0].toString(16)} is neither 0x16 (record) nor 0x01 (handshake)`);
  }

  const msgType = hs.u8();
  if (msgType !== 0x01) throw new ParseError(`handshake type ${msgType} is not ClientHello (1)`);
  const bodyLen = hs.u24();
  const body = new Reader(hs.bytes(bodyLen)); // a cut-off message has no JA3: the hash would be a wrong one

  const clientVersion = body.u16();          // JA3 SSLVersion
  body.bytes(32);                            // random
  const sidLen = body.u8();
  body.bytes(sidLen);                        // session id

  const csLen = body.u16();
  if (csLen % 2 !== 0) throw new ParseError('odd cipher_suites length');
  const csReader = new Reader(body.bytes(csLen));
  const cipherSuites = [];
  while (csReader.remaining >= 2) cipherSuites.push(csReader.u16());

  const compLen = body.u8();
  body.bytes(compLen);                       // compression methods

  const result = {
    tls_version: clientVersion,
    tls_version_hex: '0x' + clientVersion.toString(16).padStart(4, '0'),
    sni: null,
    alpn: [],
    cipher_suites: cipherSuites,
    extensions: [],
    supported_groups: [],
    ec_point_formats: [],
    malformed_extensions: [],   // could not be read to the end: SNI, ALPN or JA3 may lack values
  };

  // Extensions block is optional (absent in very old ClientHellos).
  if (body.remaining >= 2) {
    const extTotal = body.u16();
    const ext = new Reader(body.bytes(extTotal));
    while (ext.remaining >= 4) {
      const extType = ext.u16();
      const extLen = ext.u16();
      const extData = new Reader(ext.bytes(extLen));
      result.extensions.push(extType);
      // The bytes of a list; one that is shorter than it says is read as far as it goes, and reported
      const listBytes = (len) => {
        if (len > extData.remaining) result.malformed_extensions.push(extType);
        return extData.bytes(Math.min(len, extData.remaining));
      };

      if (extType === 0x0000) {
        // server_name
        try {
          const listLen = extData.u16();
          const list = new Reader(listBytes(listLen));
          while (list.remaining >= 3) {
            const nameType = list.u8();
            const nameLen = list.u16();
            const nameBytes = list.bytes(nameLen);
            if (nameType === 0x00 && result.sni === null) {
              result.sni = nameBytes.toString('utf8');
            }
          }
        } catch (_e) { result.malformed_extensions.push(extType); }
      } else if (extType === 0x0010) {
        // ALPN
        try {
          const listLen = extData.u16();
          const list = new Reader(listBytes(listLen));
          while (list.remaining >= 1) {
            const pLen = list.u8();
            result.alpn.push(list.bytes(pLen).toString('utf8'));
          }
        } catch (_e) { result.malformed_extensions.push(extType); }
      } else if (extType === 0x000a) {
        // supported_groups (elliptic curves)
        try {
          const listLen = extData.u16();
          const list = new Reader(listBytes(listLen));
          while (list.remaining >= 2) result.supported_groups.push(list.u16());
        } catch (_e) { result.malformed_extensions.push(extType); }
      } else if (extType === 0x000b) {
        // ec_point_formats
        try {
          const n = extData.u8();
          const list = new Reader(listBytes(n));
          while (list.remaining >= 1) result.ec_point_formats.push(list.u8());
        } catch (_e) { result.malformed_extensions.push(extType); }
      }
    }
  }

  const ja3 = buildJa3(result);
  result.ja3 = ja3;
  result.ja3_md5 = crypto.createHash('md5').update(ja3).digest('hex');
  return result;
}

/* JA3: SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
 * GREASE removed from ciphers, extensions, curves. Point formats keep all. */
function buildJa3(r) {
  const ciphers = r.cipher_suites.filter((v) => !isGrease(v));
  const exts = r.extensions.filter((v) => !isGrease(v));
  const curves = r.supported_groups.filter((v) => !isGrease(v));
  const fmts = r.ec_point_formats.slice();
  return [
    String(r.tls_version),
    ciphers.join('-'),
    exts.join('-'),
    curves.join('-'),
    fmts.join('-'),
  ].join(',');
}

/* ------------------------------------------------------------------ */
/* Input helpers                                                      */
/* ------------------------------------------------------------------ */
function hexToBuf(hex) {
  const clean = hex.replace(/0x/gi, '').replace(/[\s:,]/g, '');
  if (clean.length === 0) throw new ParseError('empty hex');
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new ParseError('input contains non-hex characters');
  if (clean.length % 2 !== 0) throw new ParseError('odd-length hex string');
  return Buffer.from(clean, 'hex');
}

function readStdin() {
  try { return fs.readFileSync(0, 'utf8'); } catch (_e) { return ''; /* silent-ok: empty input is refused as "empty hex" */ }
}

/* ------------------------------------------------------------------ */
/* CLI                                                                */
/* ------------------------------------------------------------------ */
const HELP = `clienthello-parse.js - parse a raw TLS ClientHello and compute JA3

USAGE
  node clienthello-parse.js --hex <hex|--stdin> [--json]
  node clienthello-parse.js --file <binary>      [--json]
  node clienthello-parse.js --selftest
  node clienthello-parse.js --help

INPUT
  --hex   Hex of a ClientHello: a full TLS record (starts 16 03 ..) or a bare
          handshake message (starts 01 00 00 ..). Auto-detected. Whitespace,
          colons and 0x prefixes are ignored. Use --stdin to read hex from stdin.
  --file  Read raw binary bytes from a file instead of hex.

OUTPUT (--json for machine-readable)
  tls_version, sni, alpn[], cipher_suites[], extensions[], supported_groups[],
  ec_point_formats[], ja3 (string), ja3_md5.
  GREASE values (RFC 8701) are excluded from the JA3 ciphers/extensions/curves.
  DTLS is out of scope.

EXIT CODES
  0 ok   1 malformed/unparseable   2 usage error`;

function printHuman(r) {
  console.log('TLS version   : ' + r.tls_version_hex + ' (' + r.tls_version + ')');
  console.log('SNI           : ' + (r.sni === null ? '(none)' : r.sni));
  console.log('ALPN          : ' + (r.alpn.length ? r.alpn.join(', ') : '(none)'));
  console.log('Cipher suites : ' + r.cipher_suites.map((v) => '0x' + v.toString(16).padStart(4, '0')).join(' '));
  console.log('Extensions    : ' + r.extensions.map((v) => '0x' + v.toString(16).padStart(4, '0')).join(' '));
  console.log('Groups        : ' + (r.supported_groups.length ? r.supported_groups.map((v) => '0x' + v.toString(16).padStart(4, '0')).join(' ') : '(none)'));
  console.log('EC pt formats : ' + (r.ec_point_formats.length ? r.ec_point_formats.join(' ') : '(none)'));
  console.log('JA3           : ' + r.ja3);
  console.log('JA3 MD5       : ' + r.ja3_md5);
  if (r.malformed_extensions.length) console.log('WARNING       : malformed extension(s) ' + r.malformed_extensions.join(', ') + ', values may be missing above');
}

function main(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) { console.log(HELP); return 0; }
  if (args.includes('--selftest')) return selftest();

  let hex = null, file = null, json = false, useStdin = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--hex') { const v = args[++i]; if (v === '--stdin' || v === '-') useStdin = true; else hex = v; }
    else if (a === '--stdin') { useStdin = true; }
    else if (a === '--file') { file = args[++i]; }
    else if (a === '--json') { json = true; }
    else { console.error('Unknown argument: ' + a); return 2; }
  }

  let buf;
  try {
    if (file) buf = fs.readFileSync(file);
    else if (useStdin) buf = hexToBuf(readStdin());
    else if (hex) buf = hexToBuf(hex);
    else { console.error('Error: provide --hex <hex>, --hex --stdin, or --file <binary>'); return 2; }
  } catch (e) {
    console.error('Input error: ' + e.message);
    return 2;
  }

  let result;
  try {
    result = parseClientHello(buf);
  } catch (e) {
    console.error('Malformed ClientHello: ' + e.message);
    return 1;
  }

  if (json) console.log(JSON.stringify(result, null, 2));
  else printHuman(result);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Selftest (both-classes, asserts on OUTPUT)                         */
/* ------------------------------------------------------------------ */
function selftest() {
  let failures = 0;
  const fail = (m) => { failures++; console.error('FAIL: ' + m); };
  const eq = (a, b, m) => { if (a !== b) fail(m + ' (got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b) + ')'); };
  const deq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(m + ' (got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b) + ')'); };

  // (a) POSITIVE: the spec known-answer ClientHello (single unbroken hex).
  const fixtureHex =
    '16030100550100005103030000000000000000000000000000000000000000000000000000000000000000000004002f0035010000240000000e000c0000096c6f63616c686f73740010000e000c02683208687474702f312e31';
  let r;
  try { r = parseClientHello(hexToBuf(fixtureHex)); }
  catch (e) { fail('fixture parse threw: ' + e.message); r = null; }
  if (r) {
    eq(r.sni, 'localhost', 'SNI');
    deq(r.alpn, ['h2', 'http/1.1'], 'ALPN');
    deq(r.cipher_suites, [47, 53], 'cipher_suites');
    deq(r.extensions, [0, 16], 'extensions');
    eq(r.ja3, '771,47-53,0-16,,', 'JA3 string');
    // Recompute MD5 of the JA3 string independently; must equal the known value.
    const md5 = crypto.createHash('md5').update(r.ja3).digest('hex');
    eq(md5, '22e3fcb77138605a9dc4c0fa28ffbd22', 'independently-recomputed JA3 MD5');
    eq(r.ja3_md5, md5, 'ja3_md5 field equals md5(ja3 string)');
    eq(r.ja3_md5, '22e3fcb77138605a9dc4c0fa28ffbd22', 'ja3_md5 known value');
  }

  // GREASE-stripping mechanism (the deciding code path for JA3 ciphers).
  // 0x0a0a/0x1a1a stripped from ciphers, 0x0a0a from extensions, 0x3a3a from
  // curves (leaving curves empty -> trailing ",,"), point formats also empty.
  eq(buildJa3({ tls_version: 771, cipher_suites: [0x0a0a, 47, 0x1a1a, 53], extensions: [0x0a0a, 0, 16], supported_groups: [0x3a3a], ec_point_formats: [] }),
    '771,47-53,0-16,,', 'GREASE stripped from ciphers/extensions/curves');
  // And a case where curves/formats are present (no trailing empties).
  eq(buildJa3({ tls_version: 771, cipher_suites: [47], extensions: [0], supported_groups: [0x001d, 0x2a2a], ec_point_formats: [0] }),
    '771,47,0,29,0', 'curves/formats populated, GREASE curve stripped');
  if (!isGrease(0x0a0a) || !isGrease(0x1a1a) || !isGrease(0xfafa) || !isGrease(0x3a3a)) fail('isGrease false negative');
  if (isGrease(0x002f) || isGrease(0x0a0b) || isGrease(0x1234)) fail('isGrease false positive');

  // (b) NEGATIVE: malformed / truncated ClientHellos must be reported, not crash.
  const bad = [
    { name: 'truncated mid-extensions', hex: fixtureHex.slice(0, 40) },
    { name: 'empty', hex: '' },
    { name: 'wrong first byte (not 16/01)', hex: '150301000a' },
    { name: 'handshake type not ClientHello', hex: '16030100040200000a' },
    { name: 'cipher length overruns buffer', hex: '160301000a0100000603030000ffff' },
  ];
  for (const b of bad) {
    let threw = false;
    try {
      let buf;
      try { buf = hexToBuf(b.hex); } catch (_e) { threw = true; buf = null; } // empty hex rejected at input stage
      if (buf) parseClientHello(buf);
    } catch (e) { threw = e instanceof ParseError; }
    if (!threw) fail('malformed input "' + b.name + '" did NOT raise a parse error');
  }

  // One handshake message spread over two records gives the same result; a message cut off anywhere is an error.
  const whole = hexToBuf(fixtureHex), msg = whole.subarray(5);
  const rec = (b) => Buffer.concat([Buffer.from([0x16, 3, 1, b.length >> 8, b.length & 255]), b]);
  eq(parseClientHello(Buffer.concat([rec(msg.subarray(0, 40)), rec(msg.subarray(40))])).ja3, '771,47-53,0-16,,', 'hello in two records');
  for (let n = 1; n < whole.length; n++) {
    let threw = false;
    try { parseClientHello(whole.subarray(0, n)); } catch (e) { threw = e instanceof ParseError; }
    if (!threw) fail('hello cut off after ' + n + ' bytes was accepted');
  }

  // A curve list that ends in the middle is reported, a good one is not
  const withExt = (hex) => parseClientHello(hexToBuf('01' + (43 + hex.length / 2).toString(16).padStart(6, '0') + '0303' + '00'.repeat(32) + '00' + '0002002f' + '0100' + (hex.length / 2).toString(16).padStart(4, '0') + hex));
  deq(withExt('000a00050004001d00').malformed_extensions, [10], 'curve list shorter than it says is reported');
  deq(withExt('000b00020100').malformed_extensions, [], 'a good point format list is not reported');
  deq(withExt('0010000400020568').malformed_extensions, [16], 'cut-off ALPN is reported');
  deq(r && r.malformed_extensions, [], 'good hello has no warning');

  // CLI contract: a malformed buffer path returns exit 1 (not a crash).
  // (verified by the parseClientHello throws above; main() maps that to exit 1)

  if (failures === 0) { console.log('SELFTEST OK'); return 0; }
  console.error('SELFTEST FAILED (' + failures + ' failures)');
  return 1;
}

if (require.main === module) {
  process.exit(main(process.argv));
}

module.exports = { parseClientHello, buildJa3, isGrease, ParseError };
