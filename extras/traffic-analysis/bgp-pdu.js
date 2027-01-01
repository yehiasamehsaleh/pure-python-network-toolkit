#!/usr/bin/env node
'use strict';
/*
 * bgp-pdu.js - BGP PDU parser/validator (RFC 4271, clean-room).
 *
 * Parses the BGP common header + OPEN/UPDATE/NOTIFICATION/KEEPALIVE/ROUTE-REFRESH
 * bodies and flags the malformed-length / optional-parameter-length inconsistencies
 * that are the FRR crash class (CVE-2022-40302 / CVE-2022-43681, found by the
 * Forescout bgp_boofuzzer). Defensive/analytical only - no fuzz engine, no live
 * target. Clean-room from RFC 4271 (+ RFC 9072 extended optional parameters) and
 * the public crash-PoC bytes.
 *
 * Common header: 16-byte marker (all 0xFF) | length u16 BE (total incl 19B header)
 * | type u8 (1 OPEN, 2 UPDATE, 3 NOTIFICATION, 4 KEEPALIVE, 5 ROUTE-REFRESH).
 * OPEN body: version(1) ASN(2 BE) holdTime(2 BE) bgpId(4) optParmLen(1) [params].
 *
 * Usage:
 *   node bgp-pdu.js --parse <hex>
 *   node bgp-pdu.js --selftest
 * Exit: 0 ok / selftest pass, 1 error / selftest fail.
 */

const TYPE_NAMES = { 1: 'OPEN', 2: 'UPDATE', 3: 'NOTIFICATION', 4: 'KEEPALIVE', 5: 'ROUTE-REFRESH' };
const HEADER_LEN = 19;
const MIN_LEN = 19, MAX_LEN = 4096, MAX_EXTENDED = 65535; // RFC 8654: all but OPEN and KEEPALIVE may be longer

// Optional parameters: type(1) length(1, or 2 in the RFC 9072 form) value
function checkOptParms(p, lenBytes, warnings) {
  let o = 0;
  while (o < p.length) {
    if (o + 1 + lenBytes > p.length) { warnings.push(`optional parameter header truncated at offset ${o}`); return; }
    const type = p[o], len = p.readUIntBE(o + 1, lenBytes);
    o += 1 + lenBytes;
    if (len > p.length - o) { warnings.push(`optional parameter type ${type} length ${len} exceeds remaining ${p.length - o} bytes`); return; }
    if (type === 2) { // capabilities (RFC 5492): code(1) length(1) value
      for (let c = o, end = o + len; c < end;) {
        if (c + 2 > end || c + 2 + p[c + 1] > end) { warnings.push(`capability ${p[c]} overruns its optional parameter`); break; }
        c += 2 + p[c + 1];
      }
    }
    o += len;
  }
}

// Path attributes: flags(1) type(1) length(1, or 2 when flag 0x10 is set) value
function parseAttributes(a, warnings) {
  const list = [];
  let o = 0;
  while (o < a.length) {
    const ext = (a[o] & 0x10) !== 0, head = ext ? 4 : 3;
    if (o + head > a.length) { warnings.push(`path attribute header truncated at offset ${o}`); break; }
    const len = ext ? a.readUInt16BE(o + 2) : a[o + 2];
    if (len > a.length - o - head) { warnings.push(`path attribute type ${a[o + 1]} length ${len} exceeds remaining ${a.length - o - head} bytes`); break; }
    list.push({ flags: a[o], type: a[o + 1], length: len });
    o += head + len;
  }
  return list;
}

// IPv4 prefixes: length in bits(1) and as many bytes as it needs; with ADD-PATH a 4-byte path id comes first.
function parsePrefixes(b, addPath) {
  const list = [];
  let o = 0;
  while (o < b.length) {
    if (addPath) o += 4;
    const bits = b[o], n = Math.ceil(bits / 8);
    if (bits === undefined || bits > 32 || o + 1 + n > b.length) return null;
    const ip = Buffer.alloc(4); b.copy(ip, 0, o + 1, o + 1 + n);
    list.push(`${ip.join('.')}/${bits}`);
    o += 1 + n;
  }
  return list;
}
function prefixes(b, what, warnings, out) {
  let list = parsePrefixes(b, false);
  // Path ids (RFC 7911) are announced in the OPEN only. Read them when nothing else fits, or when the plain
  // reading gives the default route several times: those are the zero bytes of small ids.
  if (!list || list.filter((p) => p === '0.0.0.0/0').length > 1) {
    const withIds = parsePrefixes(b, true);
    if (withIds) { list = withIds; out.addPath = true; }
  }
  if (!list) warnings.push(`${what}: prefix lengths do not fit the ${b.length} bytes`);
  return list || [];
}

function parseOpen(body, warnings) {
  const out = {};
  if (body.length < 10) {
    warnings.push(`OPEN body truncated: ${body.length} bytes, need >= 10`);
    return out;
  }
  out.version = body[0];
  out.asn = body.readUInt16BE(1);
  out.holdTime = body.readUInt16BE(3);
  out.bgpId = `${body[5]}.${body[6]}.${body[7]}.${body[8]}`;
  out.optParmLen = body[9];
  const remaining = body.length - 10;
  // RFC 9072 extended optional parameters: optParmLen==255 + first param type==255 + 2B ext length.
  if (out.optParmLen === 255 && remaining >= 3 && body[10] === 0xff) {
    out.extendedOptParm = true;
    out.optParmLenExtended = body.readUInt16BE(11);
    if (out.optParmLenExtended > remaining - 3) {
      warnings.push(`extended optParmLen ${out.optParmLenExtended} exceeds remaining ${remaining - 3} bytes`);
    } else {
      checkOptParms(body.subarray(13, 13 + out.optParmLenExtended), 2, warnings);
      if (out.optParmLenExtended < remaining - 3) warnings.push(`${remaining - 3 - out.optParmLenExtended} bytes after the optional parameters`);
    }
  } else if (out.optParmLen > remaining) {
    warnings.push(`optParmLen ${out.optParmLen} exceeds remaining ${remaining} bytes`);
  } else {
    checkOptParms(body.subarray(10, 10 + out.optParmLen), 1, warnings);
    if (out.optParmLen < remaining) warnings.push(`${remaining - out.optParmLen} bytes after the optional parameters`);
  }
  if (out.version !== 4) warnings.push(`unexpected BGP version ${out.version} (expected 4)`);
  if (out.holdTime === 1 || out.holdTime === 2) warnings.push(`invalid hold time ${out.holdTime} (must be 0 or >= 3)`);
  return out;
}

function parseUpdate(body, warnings) {
  const out = {};
  if (body.length < 4) {
    warnings.push(`UPDATE body truncated: ${body.length} bytes, need >= 4`);
    return out;
  }
  out.withdrawnRoutesLen = body.readUInt16BE(0);
  if (2 + out.withdrawnRoutesLen + 2 > body.length) {
    warnings.push(`withdrawnRoutesLen ${out.withdrawnRoutesLen} overruns body`);
    return out;
  }
  out.totalPathAttrLen = body.readUInt16BE(2 + out.withdrawnRoutesLen);
  if (2 + out.withdrawnRoutesLen + 2 + out.totalPathAttrLen > body.length) {
    warnings.push(`totalPathAttrLen ${out.totalPathAttrLen} overruns body`);
    return out;
  }
  const attrs = 4 + out.withdrawnRoutesLen, nlri = attrs + out.totalPathAttrLen;
  out.withdrawn = prefixes(body.subarray(2, 2 + out.withdrawnRoutesLen), 'withdrawn routes', warnings, out);
  out.attributes = parseAttributes(body.subarray(attrs, nlri), warnings);
  out.nlri = prefixes(body.subarray(nlri), 'NLRI', warnings, out);
  return out;
}

function parseNotification(body, warnings) {
  const out = {};
  if (body.length < 2) { warnings.push('NOTIFICATION body truncated: need >= 2'); return out; }
  out.errorCode = body[0];
  out.errorSubcode = body[1];
  out.data = body.slice(2).toString('hex');
  return out;
}

function parseRouteRefresh(body, warnings) {
  const out = {};
  if (body.length < 4) { warnings.push('ROUTE-REFRESH body truncated: need 4'); return out; }
  out.afi = body.readUInt16BE(0);
  out.reserved = body[2];
  out.safi = body[3];
  return out;
}

function hexBytes(text) {
  const h = String(text === undefined ? '' : text).replace(/0x|[\s:]/gi, '');
  if (!h || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error('--parse needs the message as hex');
  return Buffer.from(h, 'hex');
}

function parseBgp(bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : hexBytes(bytes);
  const warnings = [];
  if (buf.length < HEADER_LEN) {
    return { marker: buf.slice(0, Math.min(16, buf.length)).toString('hex'), length: null, type: null,
      typeName: null, body: {}, warnings: [`message shorter than 19-byte header (${buf.length} bytes)`] };
  }
  const marker = buf.slice(0, 16);
  const markerValid = marker.every((b) => b === 0xff);
  if (!markerValid) warnings.push('marker is not all 0xFF (RFC 4271 requires a 16-byte all-ones marker)');
  const length = buf.readUInt16BE(16);
  // A TCP segment can hold several messages: the next one starts with its own marker.
  const follows = length >= HEADER_LEN && buf.length >= length + HEADER_LEN && buf.subarray(length, length + 16).every((b) => b === 0xff);
  if (length !== buf.length && !follows) warnings.push(`length field ${length} does not match actual ${buf.length} bytes`);
  const type = buf[18];
  const maxLen = type === 1 || type === 4 ? MAX_LEN : MAX_EXTENDED;
  if (length < MIN_LEN || length > maxLen) warnings.push(`length ${length} outside valid range ${MIN_LEN}-${maxLen}`);
  const typeName = TYPE_NAMES[type] || null;
  if (!typeName) warnings.push(`unknown message type ${type}`);

  // Body spans from the header to the declared length (bounded by actual buffer).
  const end = Math.min(length > 0 ? length : buf.length, buf.length);
  const bodyBytes = buf.slice(HEADER_LEN, Math.max(HEADER_LEN, end));

  let body = {};
  switch (type) {
    case 1: body = parseOpen(bodyBytes, warnings); break;
    case 2: body = parseUpdate(bodyBytes, warnings); break;
    case 3: body = parseNotification(bodyBytes, warnings); break;
    case 4:
      if (bodyBytes.length !== 0) warnings.push(`KEEPALIVE must have empty body, got ${bodyBytes.length} bytes`);
      break;
    case 5: body = parseRouteRefresh(bodyBytes, warnings); break;
    default: body = { raw: bodyBytes.toString('hex') };
  }
  const out = { marker: marker.toString('hex'), markerValid, length, type, typeName, body, warnings };
  if (length > MAX_LEN && maxLen > MAX_LEN) out.extendedMessage = true; // valid only when both sides announced RFC 8654
  if (follows) out.rest = buf.subarray(length);
  return out;
}

// --------------------------------------------------------------------------
function assert(cond, msg) { if (!cond) throw new Error('ASSERT: ' + msg); }

function selftest() {
  // VERBATIM: valid KEEPALIVE from bgp_boofuzzer fuzz_open.py (FF*16 00 13 04).
  const ka = parseBgp('ff'.repeat(16) + '0013' + '04');
  assert(ka.type === 4 && ka.typeName === 'KEEPALIVE', 'keepalive type');
  assert(ka.length === 19, 'keepalive length 19');
  assert(ka.warnings.length === 0, `keepalive clean (got ${JSON.stringify(ka.warnings)})`);

  // VERBATIM: malformed OPEN crash PoC (CVE-2022-43681), hex from repo README.
  const poc = 'ffffffffffffffffffffffffffffffff001d0104000200f0c0a8386bff';
  const open = parseBgp(poc);
  assert(open.type === 1 && open.typeName === 'OPEN', 'open type');
  assert(open.body.version === 4, 'open version 4');
  assert(open.body.asn === 2, 'open asn 2');
  assert(open.body.holdTime === 240, 'open holdTime 240');
  assert(open.body.bgpId === '192.168.56.107', `open bgpId (${open.body.bgpId})`);
  assert(open.body.optParmLen === 255, 'open optParmLen 255');
  assert(open.warnings.some((w) => w.includes('optParmLen 255 exceeds remaining 0 bytes')),
    `opt-param overrun warned (got ${JSON.stringify(open.warnings)})`);
  assert(open.markerValid === true, 'poc marker valid');

  // NEGATIVE/both-class: non-0xFF marker raises a marker warning.
  const badMarker = parseBgp('00'.repeat(16) + '0013' + '04');
  assert(badMarker.warnings.some((w) => w.includes('not all 0xFF')), 'marker warning');

  // length mismatch raises a length warning (declared 0x0014=20, actual 19).
  const badLen = parseBgp('ff'.repeat(16) + '0014' + '04');
  assert(badLen.warnings.some((w) => w.includes('does not match actual')), 'length warning');

  // KEEPALIVE with a stray body byte -> non-empty warning (clean control above had none).
  const kaBody = parseBgp('ff'.repeat(16) + '0014' + '04' + 'aa');
  assert(kaBody.warnings.some((w) => w.includes('KEEPALIVE must have empty body')), 'keepalive non-empty');

  // Lengths inside the body
  const msg = (type, hex) => { const b = Buffer.from(hex, 'hex'), h = Buffer.alloc(19, 0xff); h.writeUInt16BE(19 + b.length, 16); h[18] = type; return Buffer.concat([h, b]); };
  const good = parseBgp(msg(2, '0000' + '0014' + '40010100' + '40020602010000fde9' + '4003040a000001' + '180a0102'));
  assert(good.warnings.length === 0 && good.body.nlri[0] === '10.1.2.0/24' && good.body.attributes.length === 3, 'good UPDATE: ' + JSON.stringify(good));
  const ap = parseBgp(msg(2, '00000000' + '00000001180a010200000002180a0103'));
  assert(ap.warnings.length === 0 && ap.body.addPath && ap.body.nlri[1] === '10.1.3.0/24', 'NLRI with ADD-PATH: ' + JSON.stringify(ap));
  for (const [name, type, hex] of [['UPDATE without body', 2, ''], ['attribute overruns', 2, '0000000440010900'], ['prefix of 40 bits', 2, '0000000028010203040506'],
    ['parameter overruns', 1, '040001005a01010101' + '04' + '02094104'], ['capability overruns', 1, '040001005a01010101' + '04' + '02024104'], ['bytes after the parameters', 1, '040001005a01010101' + '00' + '010203']]) {
    assert(parseBgp(msg(type, hex)).warnings.length > 0, name + ' is reported');
  }
  assert(parseBgp(msg(2, '0000' + '1774' + 'd0101770' + '00'.repeat(6000))).warnings.length === 0, 'extended message (RFC 8654)');
  const two = parseBgp(Buffer.concat([msg(4, ''), msg(4, '')]));
  assert(two.warnings.length === 0 && two.rest.length === 19, 'two messages in one segment');
  let refused = false; try { parseBgp('zz'); } catch (e) { refused = true; }
  assert(refused, 'text that is no hex is an error');

  console.log('SELFTEST OK');
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(`bgp-pdu.js - BGP PDU parser/validator (RFC 4271)
  --parse <hex>   parse a BGP message, report fields + malformed-length/opt-param warnings
  --selftest`);
    return 0;
  }
  if (args.includes('--selftest')) { selftest(); return 0; }
  if (args.includes('--parse')) {
    const i = args.indexOf('--parse');
    const messages = [];
    for (let next = args[i + 1]; next !== undefined || !messages.length;) {
      const m = parseBgp(next);
      next = m.rest;
      delete m.rest;
      messages.push(m);
    }
    const [first, ...following] = messages;
    console.log(JSON.stringify(following.length ? { ...first, following } : first, null, 2));
    return 0;
  }
  console.error('Unknown command. Use --help.');
  return 1;
}

module.exports = { parseBgp, TYPE_NAMES };

if (require.main === module) {
  try { process.exit(main()); }
  catch (e) { console.error(String(e.message || e)); process.exit(1); }
}
