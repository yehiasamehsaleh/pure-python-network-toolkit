#!/usr/bin/env node
'use strict';

// ethernet-parser.js - Parse raw Ethernet frame hex data.
// Extracts dst/src MACs, EtherType, VLAN tags, payload, and verifies CRC32 (FCS).
// Zero dependencies (Node stdlib only). For authorized forensic/CTF use.
//
// Usage:
//   node ethernet-parser.js <hex-string> [--json] [--no-crc] [--selftest]
//   node ethernet-parser.js --file <path>   (reads hex from file, strips whitespace)
//
// The Ethernet II frame: dst MAC (6) + src MAC (6) + EtherType (2) + payload (46-1500)
// Optional 802.1Q tag: dst (6) + src (6) + 0x8100 (2) + TCI (2) + real EtherType (2) + payload
// Optional FCS/CRC32 trailer (4 bytes) - verified if present and frame length suggests it.
//
// Technique: Ethernet frames are the L2 envelope for all wired LAN traffic. Parsing
// raw frames matters for: pcap-less CTF challenges that hand you hex, forensic
// reconstruction of damaged/patched frames (CRC mismatch pinpoints tampered bytes),
// ARP/VLAN analysis, and any scenario where you need to peel the L2 header manually
// (e.g. non-IP ethertypes like ARP 0x0806, IPv6 0x86DD, or proprietary protocols).
// Where else: Wireshark "raw frame" export, SPAN/mirror port captures, ICS/SCADA
// protocol analysis (Profinet/EtherCAT use Ethernet directly), forensic carving.

const fs = require('fs');

// ---------------------------------------------------------------------------
// CRC32 (Ethernet FCS) - standard polynomial 0xEDB88320 (reflected)
// ---------------------------------------------------------------------------
const CRC_TABLE = new Uint32Array(256);
(function buildCrcTable() {
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    CRC_TABLE[i] = c >>> 0;
  }
})();

function crc32(buf, start, end) {
  let crc = 0xFFFFFFFF;
  for (let i = start; i < end; i++) {
    crc = (CRC_TABLE[(crc ^ buf[i]) & 0xFF] ^ (crc >>> 8)) >>> 0;
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

// ---------------------------------------------------------------------------
// Well-known EtherType values
// ---------------------------------------------------------------------------
const ETHERTYPES = {
  0x0800: 'IPv4',
  0x0806: 'ARP',
  0x8100: '802.1Q VLAN',
  0x86DD: 'IPv6',
  0x8847: 'MPLS unicast',
  0x8848: 'MPLS multicast',
  0x88A8: '802.1ad (QinQ)',
  0x88CC: 'LLDP',
  0x88E5: '802.1AE (MACsec)',
  0x88F7: 'PTP (IEEE 1588)',
  0x8906: 'FCoE',
  0x9100: 'VLAN double-tag',
};

function etherTypeName(val) {
  if (val <= 1500) return `IEEE 802.3 length (${val} bytes, LLC follows)`;
  return ETHERTYPES[val] || `Unknown (0x${val.toString(16).padStart(4, '0')})`;
}

// ---------------------------------------------------------------------------
// MAC formatting
// ---------------------------------------------------------------------------
function formatMAC(buf, offset) {
  const bytes = [];
  for (let i = 0; i < 6; i++) {
    bytes.push(buf[offset + i].toString(16).padStart(2, '0'));
  }
  return bytes.join(':');
}

// ---------------------------------------------------------------------------
// Hex string to Buffer
// ---------------------------------------------------------------------------
function hexToBuffer(hex) {
  // Parse hex from various formats: pure hex, space-separated, hex dump with offsets + ASCII
  // Strategy: process line-by-line, strip offset prefix (4-8 hex digits + 2+ spaces),
  // strip ASCII column (2+ spaces + non-space at end), then collect hex chars.
  const lines = hex.split(/\r?\n/);
  let allHex = '';

  for (let line of lines) {
    line = line.trim();
    if (!line) continue;
    // A dump line starts with an offset: "0010  ", "00000010: " (xxd) or "0x0010:  " (tcpdump).
    // (single space after 2 hex chars is normal hex data, not an offset)
    const dump = line.match(/^(?:0x)?[0-9a-fA-F]{4,8}(?::\s*|\s{2,})/i);
    if (dump) {
      // Up to 16 bytes in groups of 1 or 2; the text column, which can look like hex itself, comes after them.
      // A gap of two spaces is allowed only in the middle, after 8 bytes.
      let rest = line.slice(dump[0].length), n = 0, m;
      while (n < 16 && (m = rest.match(/^(\s*)([0-9a-fA-F]{2}(?:[0-9a-fA-F]{2})?)(?=\s|$)/))) {
        if (n && (m[1].length > 2 || (m[1].length === 2 && n !== 8))) break;
        allHex += m[2];
        n += m[2].length / 2;
        rest = rest.slice(m[0].length);
      }
      continue;
    }
    // Strip a text column: 2+ spaces, then something that is not hex itself, at the end of the line
    line = line.replace(/\s{2,}(?![0-9a-fA-F]+$)\S+$/, '');
    // Collect all hex characters (strip spaces, colons, dashes)
    allHex += line.replace(/[^0-9a-fA-F]/g, '');
  }

  if (allHex.length % 2 !== 0) {
    throw new Error('Hex string has odd length after cleaning: ' + allHex.length);
  }
  if (allHex.length === 0) {
    throw new Error('No hex data found');
  }
  return Buffer.from(allHex, 'hex');
}

// Bytes of the packet inside the frame by its own header, or null when it has no such field.
function networkLength(buf, offset, etherType) {
  if (etherType <= 1500) return etherType;
  if (etherType === 0x0800 && buf.length >= offset + 20 && buf[offset] >> 4 === 4) return buf.readUInt16BE(offset + 2) || null;
  if (etherType === 0x86DD && buf.length >= offset + 40) return 40 + buf.readUInt16BE(offset + 4);
  if (etherType === 0x0806) return 28;
  return null;
}

// ---------------------------------------------------------------------------
// Parse one Ethernet frame
// ---------------------------------------------------------------------------
function parseEthernetFrame(buf) {
  if (buf.length < 14) {
    throw new Error('Frame too short: need at least 14 bytes (got ' + buf.length + ')');
  }

  const result = {
    dstMAC: formatMAC(buf, 0),
    srcMAC: formatMAC(buf, 6),
    vlan: null,
    etherType: 0,
    etherTypeName: '',
    payloadOffset: 14,
    payloadLength: 0,
    payload: null,
    payloadHex: '',
    frameLength: buf.length,
    crc: null,
  };

  let offset = 12;
  let etherType = buf.readUInt16BE(offset);
  offset += 2;

  // 802.1Q VLAN tag
  if (etherType === 0x8100 || etherType === 0x88A8 || etherType === 0x9100) {
    if (buf.length < 18) {
      throw new Error('Frame too short for VLAN tag: need 18 bytes (got ' + buf.length + ')');
    }
    const tci = buf.readUInt16BE(offset);
    result.vlan = {
      pcp: (tci >> 13) & 0x07,     // Priority Code Point
      dei: (tci >> 12) & 0x01,     // Drop Eligible Indicator
      vid: tci & 0x0FFF,           // VLAN Identifier
      outerType: etherType,
    };
    offset += 2;
    etherType = buf.readUInt16BE(offset);
    offset += 2;
    // further tags (QinQ): vlan is the outer one, innerVlans the ones inside it
    while ((etherType === 0x8100 || etherType === 0x88A8 || etherType === 0x9100) && offset + 4 <= buf.length) {
      const inner = buf.readUInt16BE(offset);
      (result.innerVlans = result.innerVlans || []).push({ pcp: inner >> 13, dei: (inner >> 12) & 1, vid: inner & 0x0FFF, outerType: etherType });
      etherType = buf.readUInt16BE(offset + 2);
      offset += 4;
    }
    result.payloadOffset = offset;
  }

  result.etherType = etherType;
  result.etherTypeName = etherTypeName(etherType);

  // Determine if the last 4 bytes are FCS (CRC32)
  // Heuristic: standard Ethernet minimum is 64 bytes with FCS (60 without).
  // If the frame is exactly the right length with a 4-byte trailer, check CRC.
  const payloadEnd = buf.length;
  const payloadEndNoCRC = buf.length - 4;

  if (payloadEndNoCRC > offset) {
    // Try CRC check on the frame excluding last 4 bytes
    const computedCRC = crc32(buf, 0, payloadEndNoCRC);
    const trailedCRC = buf.readUInt32LE(payloadEndNoCRC); // FCS is LE on the wire

    if (computedCRC === trailedCRC) {
      // Valid CRC found - last 4 bytes are FCS
      result.crc = {
        present: true,
        valid: true,
        computed: '0x' + computedCRC.toString(16).padStart(8, '0'),
        stored: '0x' + trailedCRC.toString(16).padStart(8, '0'),
      };
      result.payload = buf.subarray(offset, payloadEndNoCRC);
    } else {
      // CRC doesn't match - could be no FCS, or corrupted frame
      // Most captures hold no FCS: the length in the packet inside tells whether 4 more bytes are there.
      // When it does not tell, a frame of 64 bytes or more is taken as one with an FCS.
      const inside = networkLength(buf, offset, etherType);
      const without = inside === null ? null : Math.max(offset + inside, 60);
      const noFcs = without !== null && (buf.length === without || buf.length === offset + inside);
      if (buf.length >= 64 && !noFcs) {
        result.crc = {
          present: true,
          valid: false,
          computed: '0x' + computedCRC.toString(16).padStart(8, '0'),
          stored: '0x' + trailedCRC.toString(16).padStart(8, '0'),
          note: 'CRC MISMATCH - frame may be corrupted/patched',
        };
        result.payload = buf.subarray(offset, payloadEndNoCRC);
      } else {
        // Short frame, probably no FCS
        result.crc = { present: false };
        result.payload = buf.subarray(offset, payloadEnd);
      }
    }
  } else {
    result.crc = { present: false };
    result.payload = buf.subarray(offset, payloadEnd);
  }

  result.payloadLength = result.payload.length;
  result.payloadHex = result.payload.toString('hex');

  // Try to identify payload content
  if (etherType === 0x0800 && result.payload.length >= 20) {
    // IPv4 - extract basic info
    const ipVer = (result.payload[0] >> 4) & 0x0F;
    if (ipVer === 4) {
      const ihl = (result.payload[0] & 0x0F) * 4;
      const proto = result.payload[9];
      const srcIP = `${result.payload[12]}.${result.payload[13]}.${result.payload[14]}.${result.payload[15]}`;
      const dstIP = `${result.payload[16]}.${result.payload[17]}.${result.payload[18]}.${result.payload[19]}`;
      const protoNames = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 89: 'OSPF' };
      result.ipv4 = {
        srcIP, dstIP,
        protocol: proto,
        protocolName: protoNames[proto] || `Unknown(${proto})`,
        ihl,
        ttl: result.payload[8],
        totalLength: result.payload.readUInt16BE(2),
      };
    }
  } else if (etherType === 0x0806 && result.payload.length >= 28) {
    // ARP
    const op = result.payload.readUInt16BE(6);
    result.arp = {
      operation: op === 1 ? 'Request' : op === 2 ? 'Reply' : `Unknown(${op})`,
      senderMAC: formatMAC(result.payload, 8),
      senderIP: `${result.payload[14]}.${result.payload[15]}.${result.payload[16]}.${result.payload[17]}`,
      targetMAC: formatMAC(result.payload, 18),
      targetIP: `${result.payload[24]}.${result.payload[25]}.${result.payload[26]}.${result.payload[27]}`,
    };
  }

  return result;
}

// ---------------------------------------------------------------------------
// Compute correct CRC for a frame (useful for patched frame reconstruction)
// ---------------------------------------------------------------------------
function computeFrameCRC(buf, headerAndPayloadLength) {
  const computed = crc32(buf, 0, headerAndPayloadLength);
  return {
    crc: computed,
    crcHex: '0x' + computed.toString(16).padStart(8, '0'),
    crcBytes: Buffer.from([
      computed & 0xFF,
      (computed >> 8) & 0xFF,
      (computed >> 16) & 0xFF,
      (computed >> 24) & 0xFF,
    ]).toString('hex'),
  };
}

// ---------------------------------------------------------------------------
// Selftest
// ---------------------------------------------------------------------------
function selftest() {
  let assertions = 0;

  function assert(cond, msg) {
    if (!cond) {
      console.error('ASSERT FAIL: ' + msg);
      process.exit(1);
    }
    assertions++;
  }

  // Test 1: Basic Ethernet II frame with IPv4 (no FCS)
  // dst: aa:bb:cc:dd:ee:ff, src: 11:22:33:44:55:66, type: 0x0800, payload: 20+ bytes IPv4
  const ipPayload = Buffer.alloc(20);
  ipPayload[0] = 0x45; // version 4, IHL 5
  ipPayload.writeUInt16BE(20, 2); // total length
  ipPayload[8] = 64;   // TTL
  ipPayload[9] = 6;    // TCP
  ipPayload[12] = 10; ipPayload[13] = 0; ipPayload[14] = 0; ipPayload[15] = 1;
  ipPayload[16] = 10; ipPayload[17] = 0; ipPayload[18] = 0; ipPayload[19] = 2;

  const frame1 = Buffer.concat([
    Buffer.from('aabbccddeeff', 'hex'), // dst MAC
    Buffer.from('112233445566', 'hex'), // src MAC
    Buffer.from('0800', 'hex'),         // IPv4
    ipPayload,
  ]);

  const parsed1 = parseEthernetFrame(frame1);
  assert(parsed1.dstMAC === 'aa:bb:cc:dd:ee:ff', 'Dst MAC: ' + parsed1.dstMAC);
  assert(parsed1.srcMAC === '11:22:33:44:55:66', 'Src MAC: ' + parsed1.srcMAC);
  assert(parsed1.etherType === 0x0800, 'EtherType: ' + parsed1.etherType);
  assert(parsed1.etherTypeName === 'IPv4', 'EtherType name: ' + parsed1.etherTypeName);
  assert(parsed1.ipv4 !== undefined, 'IPv4 parsed');
  assert(parsed1.ipv4.srcIP === '10.0.0.1', 'IPv4 src: ' + parsed1.ipv4.srcIP);
  assert(parsed1.ipv4.dstIP === '10.0.0.2', 'IPv4 dst: ' + parsed1.ipv4.dstIP);
  assert(parsed1.ipv4.protocol === 6, 'IPv4 proto: ' + parsed1.ipv4.protocol);
  assert(parsed1.ipv4.ttl === 64, 'IPv4 TTL: ' + parsed1.ipv4.ttl);
  assert(parsed1.vlan === null, 'No VLAN');

  // Test 2: Hex string parsing
  const hexStr = 'aa bb cc dd ee ff 11 22 33 44 55 66 08 06 00 01 08 00 06 04 00 01 11 22 33 44 55 66 0a 00 00 01 00 00 00 00 00 00 0a 00 00 02';
  const buf2 = hexToBuffer(hexStr);
  const parsed2 = parseEthernetFrame(buf2);
  assert(parsed2.etherType === 0x0806, 'ARP ethertype: ' + parsed2.etherType);
  assert(parsed2.arp !== undefined, 'ARP parsed');
  assert(parsed2.arp.operation === 'Request', 'ARP op: ' + parsed2.arp.operation);
  assert(parsed2.arp.senderIP === '10.0.0.1', 'ARP sender IP');
  assert(parsed2.arp.targetIP === '10.0.0.2', 'ARP target IP');

  // Test 3: VLAN-tagged frame
  const vlanFrame = Buffer.concat([
    Buffer.from('ffffffffffff', 'hex'), // dst MAC (broadcast)
    Buffer.from('aabbccddeeff', 'hex'), // src MAC
    Buffer.from('8100', 'hex'),         // 802.1Q
    Buffer.from('0064', 'hex'),         // TCI: PCP=0, DEI=0, VID=100
    Buffer.from('0800', 'hex'),         // real EtherType: IPv4
    Buffer.alloc(20),                   // dummy payload
  ]);
  const parsed3 = parseEthernetFrame(vlanFrame);
  assert(parsed3.vlan !== null, 'VLAN present');
  assert(parsed3.vlan.vid === 100, 'VLAN ID: ' + parsed3.vlan.vid);
  assert(parsed3.etherType === 0x0800, 'Real ethertype after VLAN');

  // Test 4: CRC32 calculation
  const testData = Buffer.from('Hello, Ethernet!', 'ascii');
  const crcVal = crc32(testData, 0, testData.length);
  assert(typeof crcVal === 'number' && crcVal > 0, 'CRC32 computed: ' + crcVal);

  // Test 5: Frame with valid CRC
  const frameNoCRC = Buffer.concat([
    Buffer.from('ffffffffffff', 'hex'),
    Buffer.from('aabbccddeeff', 'hex'),
    Buffer.from('0800', 'hex'),
    Buffer.alloc(46), // min payload
  ]);
  const validCRC = crc32(frameNoCRC, 0, frameNoCRC.length);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32LE(validCRC, 0);
  const frameWithCRC = Buffer.concat([frameNoCRC, crcBuf]);
  const parsed5 = parseEthernetFrame(frameWithCRC);
  assert(parsed5.crc.present === true, 'CRC present');
  assert(parsed5.crc.valid === true, 'CRC valid');

  // Test 6: Frame with invalid CRC (corrupted/patched)
  const corruptedFrame = Buffer.from(frameWithCRC);
  corruptedFrame[20] = 0xFF; // corrupt a payload byte
  const parsed6 = parseEthernetFrame(corruptedFrame);
  assert(parsed6.crc.present === true, 'Corrupt CRC present');
  assert(parsed6.crc.valid === false, 'Corrupt CRC invalid: ' + JSON.stringify(parsed6.crc));

  // Test 7: computeFrameCRC
  const crcResult = computeFrameCRC(frameNoCRC, frameNoCRC.length);
  assert(crcResult.crcHex === '0x' + validCRC.toString(16).padStart(8, '0'), 'computeFrameCRC matches');

  // Test 8: Hex dump format with offsets
  const hexDump = '0000   aa bb cc dd ee ff 11 22   ........\n0008   33 44 55 66 08 00 45 00   3DUf..E.';
  const bufDump = hexToBuffer(hexDump);
  assert(bufDump.length === 16, 'Hex dump parsed length: ' + bufDump.length);
  assert(bufDump[0] === 0xaa, 'Hex dump first byte');

  // A captured frame without FCS keeps all its bytes; the same frame with a wrong FCS is reported
  const udp = Buffer.alloc(92, 0x41); udp[0] = 0x45; udp.writeUInt16BE(92, 2);
  const plain = Buffer.concat([frame1.subarray(0, 14), udp]);
  assert(parseEthernetFrame(plain).crc.present === false && parseEthernetFrame(plain).payloadLength === 92, 'no FCS: not called corrupted');
  assert(parseEthernetFrame(Buffer.concat([plain, Buffer.from('01020304', 'hex')])).crc.valid === false, 'wrong FCS is reported');
  const qinq = parseEthernetFrame(Buffer.concat([frame1.subarray(0, 12), Buffer.from('88a80064810000c80800', 'hex'), udp]));
  assert(qinq.vlan.vid === 100 && qinq.innerVlans[0].vid === 200 && qinq.ipv4.srcIP === '65.65.65.65', 'two VLAN tags');
  // dumps of xxd, tcpdump and tshark; the text column looks like hex
  for (const d of ['00000000: 6265 2061 2062 6164 2020 6361 6665 2020  be a bad  cafe  \n00000010: 6162                                     ab\n',
    '\t0x0000:  6265 2061 2062 6164 2020 6361 6665 2020\n\t0x0010:  6162\n',
    '0000  62 65 20 61 20 62 61 64  20 20 63 61 66 65 20 20   be a bad  cafe  \n0010  61 62                                              ab\n']) {
    assert(hexToBuffer(d).toString('latin1') === 'be a bad  cafe  ab', 'dump: ' + d.slice(0, 20));
  }

  // Test 9: Minimum frame too short
  let threw = false;
  try { parseEthernetFrame(Buffer.alloc(10)); } catch (e) { threw = true; }
  assert(threw, 'Should throw on short frame');

  // Test 10: Empty hex
  threw = false;
  try { hexToBuffer(''); } catch (e) { threw = true; }
  assert(threw, 'Should throw on empty hex');

  // Test 11: IPv6 ethertype
  const ipv6Frame = Buffer.concat([
    Buffer.from('aabbccddeeff', 'hex'),
    Buffer.from('112233445566', 'hex'),
    Buffer.from('86dd', 'hex'),
    Buffer.alloc(40), // IPv6 header is 40 bytes minimum
  ]);
  const parsed11 = parseEthernetFrame(ipv6Frame);
  assert(parsed11.etherType === 0x86DD, 'IPv6 ethertype');
  assert(parsed11.etherTypeName === 'IPv6', 'IPv6 name');

  console.log('SELFTEST OK (' + assertions + ' assertions)');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
function printFrame(parsed) {
  console.log('=== Ethernet Frame ===');
  console.log('Frame length:  ' + parsed.frameLength + ' bytes');
  console.log('Dst MAC:       ' + parsed.dstMAC);
  console.log('Src MAC:       ' + parsed.srcMAC);
  if (parsed.vlan) {
    console.log('VLAN ID:       ' + parsed.vlan.vid + ' (PCP=' + parsed.vlan.pcp + ', DEI=' + parsed.vlan.dei + ')');
  }
  for (const v of parsed.innerVlans || []) console.log('Inner VLAN ID: ' + v.vid + ' (PCP=' + v.pcp + ', DEI=' + v.dei + ')');
  console.log('EtherType:     0x' + parsed.etherType.toString(16).padStart(4, '0') + ' (' + parsed.etherTypeName + ')');
  console.log('Payload:       ' + parsed.payloadLength + ' bytes');
  if (parsed.crc && parsed.crc.present) {
    console.log('CRC32 (FCS):   ' + parsed.crc.stored + (parsed.crc.valid ? ' [VALID]' : ' [INVALID - computed: ' + parsed.crc.computed + ']'));
    if (!parsed.crc.valid && parsed.crc.note) {
      console.log('               ' + parsed.crc.note);
    }
  }
  if (parsed.ipv4) {
    console.log('--- IPv4 ---');
    console.log('  Src IP:      ' + parsed.ipv4.srcIP);
    console.log('  Dst IP:      ' + parsed.ipv4.dstIP);
    console.log('  Protocol:    ' + parsed.ipv4.protocolName + ' (' + parsed.ipv4.protocol + ')');
    console.log('  TTL:         ' + parsed.ipv4.ttl);
  }
  if (parsed.arp) {
    console.log('--- ARP ---');
    console.log('  Operation:   ' + parsed.arp.operation);
    console.log('  Sender:      ' + parsed.arp.senderMAC + ' / ' + parsed.arp.senderIP);
    console.log('  Target:      ' + parsed.arp.targetMAC + ' / ' + parsed.arp.targetIP);
  }
  if (parsed.payloadHex.length <= 200) {
    console.log('Payload hex:   ' + parsed.payloadHex);
  } else {
    console.log('Payload hex:   ' + parsed.payloadHex.substring(0, 200) + '... (truncated)');
  }
}

function main() {
  const args = process.argv.slice(2);

  if (args.includes('--selftest')) {
    selftest();
    return;
  }

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log('Usage: node ethernet-parser.js <hex-string> [--json] [--no-crc] [--compute-crc]');
    console.log('       node ethernet-parser.js --file <path> [--json]');
    console.log('       node ethernet-parser.js --selftest');
    console.log('');
    console.log('Parse a raw Ethernet frame from hex input.');
    console.log('Extracts: dst/src MACs, EtherType, VLAN tag, payload, CRC32 verification.');
    console.log('Hex input: spaces/colons/dashes stripped, hex-dump offsets handled.');
    process.exit(0);
  }

  const jsonMode = args.includes('--json');
  const computeCrc = args.includes('--compute-crc');

  let hexInput;
  const fileIdx = args.indexOf('--file');
  if (fileIdx !== -1 && fileIdx + 1 < args.length) {
    hexInput = fs.readFileSync(args[fileIdx + 1], 'utf8');
  } else {
    // Remaining args that aren't flags are the hex string
    hexInput = args.filter(a => !a.startsWith('--')).join(' ');
  }

  if (!hexInput || hexInput.trim().length === 0) {
    console.error('Error: no hex data provided.');
    process.exit(1);
  }

  const buf = hexToBuffer(hexInput);
  const parsed = parseEthernetFrame(buf);

  if (computeCrc) {
    const payloadEnd = parsed.crc && parsed.crc.present ? buf.length - 4 : buf.length;
    parsed.correctCRC = computeFrameCRC(buf, payloadEnd);
  }

  if (jsonMode) {
    // Remove Buffer from payload for JSON
    const out = Object.assign({}, parsed);
    delete out.payload;
    console.log(JSON.stringify(out, null, 2));
  } else {
    printFrame(parsed);
  }
}

if (require.main === module) main();

module.exports = {
  parseEthernetFrame,
  hexToBuffer,
  crc32,
  computeFrameCRC,
  formatMAC,
  etherTypeName,
};
