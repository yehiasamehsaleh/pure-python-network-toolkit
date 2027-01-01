#!/usr/bin/env node
'use strict';

// gsm-sms-decode.js - GSM SMS PDU decoder for SMS-DELIVER and SMS-SUBMIT messages.
// Decodes GSM 7-bit (default alphabet), UCS-2, and 8-bit encoded SMS PDUs.
// Handles SMSC information, TP headers, timestamps, and user data.
// Also scans pcap files for embedded SMS PDUs (Nokia ISI, GTP-U, raw).
// Zero dependencies (Node.js stdlib only). For authorized forensic/CTF use.
//
// Absolute: gsm-sms-decode.js
// Relative: tools/gsm-sms-decode.js
//
// Usage:
//   node gsm-sms-decode.js <pdu-hex>
//   node gsm-sms-decode.js --file <capture.pcap>
//   node gsm-sms-decode.js --selftest

const fs = require('fs');

// GSM 7-bit default alphabet (3GPP TS 23.038)
const GSM7_BASIC = [
  '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì',
  'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
  'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ',
  'Σ', 'Θ', 'Ξ', '\x1b', 'Æ', 'æ', 'ß', 'É',
  ' ', '!', '"', '#', '¤', '%', '&', "'",
  '(', ')', '*', '+', ',', '-', '.', '/',
  '0', '1', '2', '3', '4', '5', '6', '7',
  '8', '9', ':', ';', '<', '=', '>', '?',
  '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G',
  'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
  'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W',
  'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
  '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g',
  'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
  'p', 'q', 'r', 's', 't', 'u', 'v', 'w',
  'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
];

// GSM 7-bit extension table (after escape 0x1b)
const GSM7_EXT = {
  0x0A: '\f',   // FORM FEED
  0x14: '^',
  0x28: '{',
  0x29: '}',
  0x2F: '\\',
  0x3C: '[',
  0x3D: '~',
  0x3E: ']',
  0x40: '|',
  0x65: '€', // EURO SIGN
};

// ---------------------------------------------------------------------------
// Decode GSM 7-bit packed data
// ---------------------------------------------------------------------------
function decodeGSM7(data, numSeptets, paddingBits) {
  // Unpack septets from the byte stream
  const septets = [];
  let bitPos = paddingBits || 0;

  for (let i = 0; i < numSeptets; i++) {
    const byteOffset = Math.floor(bitPos / 8);
    const bitOffset = bitPos % 8;

    if (byteOffset >= data.length) break;

    let septet;
    if (bitOffset + 7 <= 8) {
      septet = (data[byteOffset] >> bitOffset) & 0x7F;
    } else {
      const nextByte = byteOffset + 1 < data.length ? data[byteOffset + 1] : 0;
      septet = ((data[byteOffset] >> bitOffset) | (nextByte << (8 - bitOffset))) & 0x7F;
    }
    septets.push(septet);
    bitPos += 7;
  }

  // Convert septets to characters
  let result = '';
  let escape = false;
  for (const s of septets) {
    if (escape) {
      result += GSM7_EXT[s] || '';
      escape = false;
    } else if (s === 0x1B) {
      escape = true;
    } else {
      result += GSM7_BASIC[s] || '';
    }
  }

  return result;
}

// ---------------------------------------------------------------------------
// Decode phone number from BCD nibble-swapped format
// ---------------------------------------------------------------------------
function decodeBCDNumber(data, length) {
  let number = '';
  const numBytes = Math.ceil(length / 2);
  for (let i = 0; i < numBytes; i++) {
    const lo = data[i] & 0x0F;
    const hi = (data[i] >> 4) & 0x0F;
    // 10-14 are * # a b c, 15 fills up an odd number
    if (lo < 15 && number.length < length) number += '0123456789*#abc'[lo];
    if (hi < 15 && number.length < length) number += '0123456789*#abc'[hi];
  }
  return number;
}

// Address field: number of digits(1) type(1) digits. Type 5 is a name in 7-bit letters.
function decodeAddress(buf, pos) {
  const digits = buf[pos], ton = (buf[pos + 1] >> 4) & 0x07, bytes = Math.ceil(digits / 2);
  const data = buf.subarray(pos + 2, pos + 2 + bytes);
  const text = ton === 5 ? decodeGSM7(data, Math.floor(digits * 4 / 7), 0) : (ton === 1 ? '+' : '') + decodeBCDNumber(data, digits);
  return { text, next: digits > 0 ? pos + 2 + bytes : pos + 1 };
}

// ---------------------------------------------------------------------------
// Decode SMS-DELIVER or SMS-SUBMIT PDU
// ---------------------------------------------------------------------------
function decodeSMSPDU(hexStr) {
  const hex = hexStr.replace(/\s/g, '').toLowerCase();
  if (hex.length < 4 || !/^[0-9a-f]+$/.test(hex)) {
    return { error: 'Invalid hex string' };
  }

  const buf = Buffer.from(hex, 'hex');
  let pos = 0;

  // SMSC information
  const smscLen = buf[pos++];
  let smsc = '';
  if (smscLen > 0 && pos + smscLen <= buf.length) {
    const smscTypeOfAddr = buf[pos++];
    const smscNumPlan = smscTypeOfAddr & 0x0F;
    const smscType = (smscTypeOfAddr >> 4) & 0x07;
    const smscDigits = decodeBCDNumber(buf.subarray(pos, pos + smscLen - 1), (smscLen - 1) * 2);
    smsc = (smscType === 1 ? '+' : '') + smscDigits;
    pos += smscLen - 1;
  }

  if (pos >= buf.length) return { error: 'PDU too short after SMSC', smsc };

  // TP-MTI (Message Type Indicator) and flags
  const firstOctet = buf[pos++];
  const mti = firstOctet & 0x03;
  // 0x00 = SMS-DELIVER (mobile-terminated)
  // 0x01 = SMS-SUBMIT (mobile-originated)
  const mtiNames = { 0: 'SMS-DELIVER', 1: 'SMS-SUBMIT', 2: 'SMS-STATUS-REPORT', 3: 'Reserved' };

  const result = {
    smsc,
    type: mtiNames[mti] || `MTI-${mti}`,
    firstOctet: `0x${firstOctet.toString(16).padStart(2, '0')}`,
  };

  if (mti === 0) {
    // SMS-DELIVER
    // TP-OA (Originating Address)
    const from = decodeAddress(buf, pos);
    if (buf[pos] > 0) result.sender = from.text;
    pos = from.next;

    // TP-PID (Protocol Identifier)
    result.pid = buf[pos++];

    // TP-DCS (Data Coding Scheme)
    const dcs = buf[pos++];
    result.dcs = dcs;
    const encoding = decodeDCS(dcs);
    result.encoding = encoding.name;

    // TP-SCTS (Service Centre Time Stamp) - 7 bytes BCD
    if (pos + 7 <= buf.length) {
      result.timestamp = decodeSCTS(buf.subarray(pos, pos + 7));
      pos += 7;
    }

    // TP-UDL (User Data Length) and TP-UD (User Data)
    readUserData(result, buf, pos, encoding.type, firstOctet);

  } else if (mti === 1) {
    // SMS-SUBMIT
    result.messageRef = buf[pos++];

    // TP-DA (Destination Address)
    const to = decodeAddress(buf, pos);
    if (buf[pos] > 0) result.destination = to.text;
    pos = to.next;

    result.pid = buf[pos++];
    const dcs = buf[pos++];
    result.dcs = dcs;
    const encoding = decodeDCS(dcs);
    result.encoding = encoding.name;

    // TP-VP (Validity Period) - depends on VPF bits
    const vpf = (firstOctet >> 3) & 0x03;
    if (vpf === 2) { pos++; } // relative: 1 byte
    else if (vpf === 3 || vpf === 1) { pos += 7; } // absolute or enhanced: 7 bytes

    readUserData(result, buf, pos, encoding.type, firstOctet);
  }

  return result;
}

// Length(1) and text. With the header flag (0x40) the text starts with a header: length(1), then elements
// id(1) length(1) data. In 7-bit text the letters after it start at the next multiple of 7 bits.
function readUserData(result, buf, pos, type, firstOctet) {
  if (pos >= buf.length) { result.error = 'PDU too short: no user data length'; return; }
  const udl = buf[pos++];
  result.userDataLength = udl;
  const need = type === '7bit' ? Math.ceil(udl * 7 / 8) : udl;
  const ud = buf.subarray(pos, pos + need);
  if (ud.length < need) result.warning = `user data is cut off: ${need} bytes announced, ${ud.length} there`;
  result.userDataHex = ud.toString('hex');
  if ((firstOctet & 0x40) === 0 || !ud.length) { result.userData = decodeUserData(ud, udl, type); return; }

  const head = 1 + ud[0];
  for (let p = 1; p + 1 < head && p + 1 < ud.length; p += 2 + ud[p + 1]) {
    const d = ud.subarray(p + 2, p + 2 + ud[p + 1]);
    if (ud[p] === 0 && d.length === 3) result.part = `${d[2]} of ${d[1]} (reference ${d[0]})`;
    if (ud[p] === 8 && d.length === 4) result.part = `${d[3]} of ${d[2]} (reference ${d.readUInt16BE(0)})`;
  }
  if (type === '7bit') {
    const skip = Math.ceil(head * 8 / 7);
    result.userData = decodeGSM7(ud, Math.max(0, udl - skip), skip * 7);
  } else {
    result.userData = decodeUserData(ud.subarray(head), udl - head, type);
  }
}

function decodeDCS(dcs) {
  // General Data Coding Indication (3GPP TS 23.038)
  const group = (dcs >> 4) & 0x0F;
  if (group <= 0x07) {
    // General Data Coding Indication groups 00xx, and 01xx (message marked for deletion)
    const alphabet = (dcs >> 2) & 0x03;
    if (alphabet === 0) return { type: '7bit', name: 'GSM 7-bit' };
    if (alphabet === 1) return { type: '8bit', name: '8-bit data' };
    if (alphabet === 2) return { type: 'ucs2', name: 'UCS-2' };
    return { type: '7bit', name: 'GSM 7-bit (reserved)' };
  }
  if (group === 0x0E) return { type: 'ucs2', name: 'UCS-2 (message waiting)' };
  if (group === 0x0F) {
    // Data coding/message class
    const alphabet = (dcs >> 2) & 0x01;
    return alphabet === 0
      ? { type: '7bit', name: 'GSM 7-bit (class)' }
      : { type: '8bit', name: '8-bit data (class)' };
  }
  return { type: '7bit', name: 'GSM 7-bit (default)' };
}

function decodeUserData(data, udl, encodingType) {
  if (encodingType === '7bit') {
    return decodeGSM7(data, udl, 0);
  } else if (encodingType === 'ucs2') {
    // UDL is in octets for UCS-2; the high byte comes first
    const text = Buffer.from(data.subarray(0, Math.min(udl, data.length) & ~1));
    return text.swap16().toString('utf16le');
  } else {
    // 8-bit binary
    return data.subarray(0, udl).toString('hex');
  }
}

function decodeSCTS(data) {
  // Each byte is BCD with swapped nibbles
  const d = (b) => ((b & 0x0F) * 10) + ((b >> 4) & 0x0F);
  const year = 2000 + d(data[0]);
  const month = d(data[1]);
  const day = d(data[2]);
  const hour = d(data[3]);
  const min = d(data[4]);
  const sec = d(data[5]);
  const tz = d(data[6] & 0xF7); // timezone in quarter-hours
  const tzSign = (data[6] & 0x08) ? '-' : '+';
  return `${year}-${String(month).padStart(2,'0')}-${String(day).padStart(2,'0')} ${String(hour).padStart(2,'0')}:${String(min).padStart(2,'0')}:${String(sec).padStart(2,'0')} UTC${tzSign}${tz/4}`;
}

// ---------------------------------------------------------------------------
// Scan pcap for embedded SMS PDUs
// ---------------------------------------------------------------------------
function scanPcapForSMS(filePath) {
  const buf = fs.readFileSync(filePath);
  const results = [];

  // Strategy: find SMS-like byte patterns in the binary
  // Look for SMSC length byte followed by type-of-address (0x91 = international, 0x81 = national)
  // and valid SMS PDU structure

  // Also search for Nokia ISI protocol frames containing SMS data
  // ISI SMS messages have resource type 0x02 (SMS) or contain the SIM SMS interface

  // Scan for any hex sequence that looks like a valid PDU
  for (let i = 0; i < buf.length - 20; i++) {
    // Check for SMSC info pattern: length > 0, type = 0x91 or 0x81
    if (buf[i] >= 2 && buf[i] <= 12 && (buf[i+1] === 0x91 || buf[i+1] === 0x81)) {
      const smscLen = buf[i];
      const afterSmsc = i + 1 + smscLen;
      if (afterSmsc >= buf.length) continue;

      // First octet after SMSC should be a valid TP-MTI
      const fo = buf[afterSmsc];
      const mti = fo & 0x03;
      if (mti > 1) continue; // only SMS-DELIVER and SMS-SUBMIT

      // Try to decode
      const remaining = Math.min(buf.length - i, 200); // max reasonable SMS PDU
      const pduHex = buf.subarray(i, i + remaining).toString('hex');

      try {
        const decoded = decodeSMSPDU(pduHex);
        if (decoded.userData && decoded.userData.length > 2 && !decoded.error) {
          // Verify it looks like real text
          const printable = decoded.userData.replace(/[^\x20-\x7e]/g, '').length;
          if (printable > decoded.userData.length * 0.5 || decoded.encoding !== 'GSM 7-bit') {
            results.push({ offset: i, ...decoded });
          }
        }
      } catch (_) {
        // silent-ok: these bytes only looked like the start of a PDU
      }
    }
  }

  return results;
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------
function selftest() {
  let pass = 0, fail = 0;
  function assert(cond, msg) {
    if (cond) { pass++; }
    else { fail++; console.error(`  FAIL: ${msg}`); }
  }

  // Test 1: GSM 7-bit decoding - "Hello"
  const helloBuf = Buffer.from([0xC8, 0x32, 0x9B, 0xFD, 0x06]); // "Hello" in GSM 7-bit packed
  const helloText = decodeGSM7(helloBuf, 5, 0);
  assert(helloText === 'Hello', `GSM7 "Hello": expected "Hello", got "${helloText}"`);

  // Test 2: GSM 7-bit decoding - "hellohello" (10 septets)
  const hh = Buffer.from([0xE8, 0x32, 0x9B, 0xFD, 0x46, 0x97, 0xD9, 0xEC, 0x37]);
  const hhText = decodeGSM7(hh, 10, 0);
  assert(hhText === 'hellohello', `GSM7 "hellohello": expected "hellohello", got "${hhText}"`);

  // Test 3: BCD number decoding
  const bcdBuf = Buffer.from([0x21, 0x43, 0x65]);
  const bcdNum = decodeBCDNumber(bcdBuf, 6);
  assert(bcdNum === '123456', `BCD: expected "123456", got "${bcdNum}"`);

  // Test 4: BCD with odd number of digits
  const bcdOdd = Buffer.from([0x21, 0x43, 0xF5]);
  const bcdOddNum = decodeBCDNumber(bcdOdd, 5);
  assert(bcdOddNum === '12345', `BCD odd: expected "12345", got "${bcdOddNum}"`);

  // Test 5: Full SMS-DELIVER PDU decode
  // PDU with SMSC=+31653101730, sender=+31162345678, "Hello"
  // SMSC: 07 91 13 56 13 10 37 F0 -> BCD decode: 31653101730
  // OA: 0B 91 13 61 32 54 76 F8 -> BCD decode: 31162345678
  const testPDU = '07911356131037F0040B911361325476F800000250100173832305C8329BFD06';
  const decoded = decodeSMSPDU(testPDU);
  assert(!decoded.error, `PDU decode no error: ${decoded.error || 'ok'}`);
  assert(decoded.smsc === '+31653101730', `SMSC: expected +31653101730, got "${decoded.smsc}"`);
  assert(decoded.type === 'SMS-DELIVER', `Type: expected SMS-DELIVER, got "${decoded.type}"`);
  assert(decoded.sender === '+31162345678', `Sender: expected +31162345678, got "${decoded.sender}"`);
  assert(decoded.userData === 'Hello', `UserData: expected "Hello", got "${decoded.userData}"`);

  // Test 6: DCS decoding
  const dcs0 = decodeDCS(0x00);
  assert(dcs0.type === '7bit', `DCS 0x00 = 7bit`);
  const dcs8 = decodeDCS(0x04);
  assert(dcs8.type === '8bit', `DCS 0x04 = 8bit`);
  const dcsUCS2 = decodeDCS(0x08);
  assert(dcsUCS2.type === 'ucs2', `DCS 0x08 = ucs2`);

  // Test 7: Timestamp decoding
  const tsBuf = Buffer.from([0x52, 0x01, 0x01, 0x71, 0x83, 0x23, 0x00]);
  const ts = decodeSCTS(tsBuf);
  assert(ts.includes('2025'), `Timestamp year: ${ts}`);

  // Test 8: GSM 7-bit with special characters
  const atBuf = Buffer.from([0x00]); // '@' is code point 0
  const atText = decodeGSM7(atBuf, 1, 0);
  assert(atText === '@', `GSM7 '@': expected "@", got "${atText}"`);

  // Test 9: Invalid PDU
  const invalid = decodeSMSPDU('zzzz');
  assert(invalid.error, 'Invalid hex returns error');

  // Test 10: Empty/short PDU (SMSC length = 0 means no SMSC info)
  const shortPDU = decodeSMSPDU('0004');
  assert(shortPDU.smsc === '', `Short PDU SMSC empty: "${shortPDU.smsc}"`);

  // Test 11: SMS-SUBMIT decode
  // DA: 0B 91 13 61 32 54 76 F8 -> BCD: 31162345678
  const submitPDU = '0011000B911361325476F80000AA05C8329BFD06';
  const submit = decodeSMSPDU(submitPDU);
  assert(submit.type === 'SMS-SUBMIT', `Submit type: ${submit.type}`);
  assert(submit.destination === '+31162345678', `Submit dest: ${submit.destination}`);

  // Test 12: GSM 7-bit extension table (escape character)
  // Encoding of "[" (0x1B 0x3C in GSM7)
  // Two septets: 0x1B and 0x3C packed as 7-bit
  // 0x1B = 0011011, 0x3C = 0111100
  // Packed: 00011011 | (0111100 << 7 in next byte) = 0x1B | (0x3C << 7)
  // byte 0: 1B | (3C << 7) & 0xFF = 0x1B (low bit of 3C is 0, so no carry)
  // Actually: bit positions 0-6 = 0011011 (0x1B), 7-13 = 0111100 (0x3C)
  // byte 0 = bits 0-7: 00011011 | (0 << 7) = 0x1B ... wait
  // byte 0: bits 0-6 from septet 0 (0x1B = 0011011), bit 7 from septet 1 bit 0 (0x3C = 0111100, bit0 = 0)
  // => byte 0 = 0_0011011 = 0x1B
  // byte 1: bits 1-6 from septet 1 = 011110, then fill = 0 => 00011110 = 0x1E
  const bracketBuf = Buffer.from([0x1B, 0x1E]);
  const bracketText = decodeGSM7(bracketBuf, 2, 0);
  assert(bracketText === '[', `GSM7 "[": expected "[", got "${bracketText}"`);

  // Test 13: parts of the format beyond plain 7-bit text. Head: no SMSC, DELIVER, sender 1234, time
  const pdu = (first, dcs, udl, ud, sender) => decodeSMSPDU('00' + first + (sender || '04812143') + '00' + dcs + '20806291731408' + udl + ud);
  const ucs = '041f04400438'; // three Cyrillic letters, high byte first
  assert(pdu('04', '08', '06', ucs).userData === '\u041f\u0440\u0438', 'UCS-2 byte order');
  assert(pdu('04', 'e0', '06', ucs).userData === '\u041f\u0440\u0438' && pdu('04', '48', '06', ucs).userData === '\u041f\u0440\u0438', 'UCS-2 in the coding groups 0xE0 and 0x48');
  const part = pdu('44', '00', '09', '0500030c0201' + '9069'); // header of 6 bytes, 1 fill bit, "Hi"
  assert(part.userData === 'Hi' && part.part === '1 of 2 (reference 12)', 'long message, 7-bit: ' + JSON.stringify(part));
  assert(pdu('44', '08', '0c', '0500030c0202' + ucs).userData === '\u041f\u0440\u0438', 'long message, UCS-2');
  assert(pdu('04', '00', '02', 'c834', '04d0c834').sender === 'Hi', 'sender written as text');
  assert(decodeSMSPDU('000900048121430000' + '00000000000000' + '02c834').userData === 'Hi', 'submit with enhanced validity');
  assert(decodeSMSPDU('0004048121430000').error, 'a cut-off PDU is an error');
  assert(pdu('04', '00', '0a', 'c834').warning, 'cut-off text is reported');

  console.log(`\ngsm-sms-decode.js selftest: ${pass} passed, ${fail} failed`);
  if (fail === 0) console.log('SELFTEST OK');
  process.exit(fail > 0 ? 1 : 0);
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(`gsm-sms-decode.js - GSM SMS PDU decoder

Usage:
  node gsm-sms-decode.js <pdu-hex>         Decode a single SMS PDU
  node gsm-sms-decode.js --file <capture>   Scan pcap for embedded SMS PDUs
  node gsm-sms-decode.js --selftest         Run self-tests

PDU Input:
  Hex string of SMS-DELIVER or SMS-SUBMIT PDU including SMSC info.
  Example: 07911326040000F0040B911346610089F60000208062917314080CC8F71D14969741F977FD07

File scanning:
  Scans pcap/binary files for embedded SMS PDUs (Nokia ISI, GTP-U, raw).

Output:
  SMSC number, sender/destination, timestamp, encoding, decoded text.`);
    process.exit(0);
  }

  const fileIdx = args.indexOf('--file');
  if (fileIdx >= 0 && args[fileIdx + 1]) {
    const filePath = args[fileIdx + 1];
    if (!fs.existsSync(filePath)) {
      console.error('File not found:', filePath);
      process.exit(1);
    }
    const results = scanPcapForSMS(filePath);
    if (results.length === 0) {
      console.log('No SMS PDUs found in file.');
      console.log('Tip: Try extracting PDU hex manually and pass it as argument.');
    } else {
      for (const r of results) {
        console.log(`\n--- SMS at offset 0x${r.offset.toString(16)} ---`);
        delete r.offset;
        for (const [k, v] of Object.entries(r)) {
          if (k !== 'userDataHex') console.log(`  ${k}: ${v}`);
        }
        if (r.userDataHex) console.log(`  userDataHex: ${r.userDataHex}`);
      }
    }
    process.exit(0);
  }

  // Direct PDU hex input
  const pduHex = args.find(a => !a.startsWith('--'));
  if (!pduHex) {
    console.error('Error: provide a PDU hex string or --file <capture>');
    process.exit(1);
  }

  const result = decodeSMSPDU(pduHex);
  if (result.error) {
    console.error('Error:', result.error);
    process.exit(1);
  }

  for (const [k, v] of Object.entries(result)) {
    console.log(`${k}: ${v}`);
  }
}

main();
