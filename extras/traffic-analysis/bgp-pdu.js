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
const MIN_LEN = 19, MAX_LEN = 4096;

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
    }
  } else if (out.optParmLen > remaining) {
    warnings.push(`optParmLen ${out.optParmLen} exceeds remaining ${remaining} bytes`);
  }
  if (out.version !== 4) warnings.push(`unexpected BGP version ${out.version} (expected 4)`);
  if (out.holdTime === 1 || out.holdTime === 2) warnings.push(`invalid hold time ${out.holdTime} (must be 0 or >= 3)`);
  return out;
}

function parseUpdate(body, warnings) {
  const out = {};
  if (body.length < 4) {
    if (body.length !== 0) warnings.push(`UPDATE body truncated: ${body.length} bytes, need >= 4`);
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
  }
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

function parseBgp(bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, 'hex');
  const warnings = [];
  if (buf.length < HEADER_LEN) {
    return { marker: buf.slice(0, Math.min(16, buf.length)).toString('hex'), length: null, type: null,
      typeName: null, body: {}, warnings: [`message shorter than 19-byte header (${buf.length} bytes)`] };
  }
  const marker = buf.slice(0, 16);
  const markerValid = marker.every((b) => b === 0xff);
  if (!markerValid) warnings.push('marker is not all 0xFF (RFC 4271 requires a 16-byte all-ones marker)');
  const length = buf.readUInt16BE(16);
  if (length !== buf.length) warnings.push(`length field ${length} does not match actual ${buf.length} bytes`);
  if (length < MIN_LEN || length > MAX_LEN) warnings.push(`length ${length} outside valid range ${MIN_LEN}-${MAX_LEN}`);
  const type = buf[18];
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
  return { marker: marker.toString('hex'), markerValid, length, type, typeName, body, warnings };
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
    console.log(JSON.stringify(parseBgp(args[i + 1]), null, 2));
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
