#!/usr/bin/env node
'use strict';
// icmp-exfil-decoder.js - ICMP exfiltration detector and payload decoder
// Zero dependencies (Node.js stdlib only)
// Absolute: icmp-exfil-decoder.js

const fs = require('fs');

// Constants
const PCAP_MAGIC_LE = 0xa1b2c3d4;
const PCAP_MAGIC_BE = 0xd4c3b2a1;
const ETHERTYPE_IPV4 = 0x0800;
const IPPROTO_ICMP = 1;
const ICMP_ECHO_REPLY = 0;
const ICMP_ECHO_REQUEST = 8;

function parsePcap(buf) {
  if (buf.length < 24) throw new Error('File too small for pcap header');
  const magic = buf.readUInt32LE(0);
  let be = false;
  let nano = false; // fraction of the time stamp in nanoseconds
  if (magic === PCAP_MAGIC_LE) be = false;
  else if (magic === PCAP_MAGIC_BE) be = true;
  else if (magic === 0xa1b23c4d) nano = true;
  else if (magic === 0x4d3cb2a1) be = nano = true;
  else throw new Error('Not a pcap file (bad magic); save a pcapng file as pcap first');

  const r32 = be ? (o) => buf.readUInt32BE(o) : (o) => buf.readUInt32LE(o);
  const r16 = be ? (o) => buf.readUInt16BE(o) : (o) => buf.readUInt16LE(o);
  const linkType = r32(20);
  // Bytes before the IP header: Ethernet (1), Linux cooked (113, 276), raw IP (101, 12, 14, 228), loopback (0, 108)
  const ethOffset = { 1: 14, 113: 16, 276: 20, 101: 0, 12: 0, 14: 0, 228: 0, 0: 4, 108: 4 }[linkType];
  if (ethOffset === undefined) throw new Error('link type ' + linkType + ' is not supported');

  const packets = [];
  let pos = 24;
  while (pos + 16 <= buf.length) {
    const tsSec = r32(pos);
    const tsUsec = nano ? r32(pos + 4) / 1000 : r32(pos + 4);
    const inclLen = r32(pos + 8);
    const origLen = r32(pos + 12);
    pos += 16;
    if (pos + inclLen > buf.length) break;
    const pktData = buf.slice(pos, pos + inclLen);
    packets.push({ tsSec, tsUsec, origLen, data: pktData, ethOffset });
    pos += inclLen;
  }
  return packets;
}

function parseICMP(pkt) {
  const { data, tsSec, tsUsec } = pkt;
  let { ethOffset } = pkt;
  if (data.length < ethOffset + 20) return null;

  // Check EtherType (for Ethernet frames)
  if (ethOffset === 14) {
    // VLAN tags come before the type
    while ([0x8100, 0x88a8, 0x9100].includes(data.readUInt16BE(ethOffset - 2)) && data.length >= ethOffset + 24) ethOffset += 4;
    const etherType = data.readUInt16BE(ethOffset - 2);
    if (etherType !== ETHERTYPE_IPV4) return null;
  }

  // Parse IPv4
  const ipStart = ethOffset;
  const ipVer = (data[ipStart] >> 4) & 0xf;
  if (ipVer !== 4) return null;
  const ipHdrLen = (data[ipStart] & 0xf) * 4;
  const ipProto = data[ipStart + 9];
  if (ipProto !== IPPROTO_ICMP) return null;
  const ipTotalLen = data.readUInt16BE(ipStart + 2);
  const srcIP = `${data[ipStart + 12]}.${data[ipStart + 13]}.${data[ipStart + 14]}.${data[ipStart + 15]}`;
  const dstIP = `${data[ipStart + 16]}.${data[ipStart + 17]}.${data[ipStart + 18]}.${data[ipStart + 19]}`;

  // Parse ICMP
  const icmpStart = ipStart + ipHdrLen;
  if (data.length < icmpStart + 8) return null;
  const icmpType = data[icmpStart];
  const icmpCode = data[icmpStart + 1];
  const icmpId = data.readUInt16BE(icmpStart + 4);
  const icmpSeq = data.readUInt16BE(icmpStart + 6);

  // ICMP payload (after 8-byte ICMP header)
  const payloadStart = icmpStart + 8;
  const payloadEnd = Math.min(ipStart + ipTotalLen, data.length);
  const payload = payloadEnd > payloadStart ? data.slice(payloadStart, payloadEnd) : Buffer.alloc(0);

  return {
    tsSec, tsUsec,
    srcIP, dstIP,
    icmpType, icmpCode, icmpId, icmpSeq,
    payload,
    payloadSize: payload.length
  };
}

function shannonEntropy(buf) {
  if (buf.length === 0) return 0;
  const freq = new Array(256).fill(0);
  for (let i = 0; i < buf.length; i++) freq[buf[i]]++;
  let ent = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue;
    const p = freq[i] / buf.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function detectEncoding(buf) {
  const str = buf.toString('ascii');
  // Check if it's printable ASCII
  const printable = str.replace(/[^\x20-\x7e\r\n\t]/g, '');
  if (printable.length < str.length * 0.9) return { encoding: 'binary', decoded: buf };

  // If it contains spaces or looks like natural language, it is ASCII
  const hasSpaces = str.includes(' ');
  const hasWords = /[a-zA-Z]{2,}\s+[a-zA-Z]{2,}/.test(str);
  if (hasSpaces || hasWords) return { encoding: 'ascii', decoded: buf, raw: str };

  // Try hex (no spaces, all hex digits)
  const hexClean = str.replace(/[\s\r\n:-]/g, '');
  if (/^[0-9a-fA-F]+$/.test(hexClean) && hexClean.length >= 4 && hexClean.length % 2 === 0) {
    try {
      const decoded = Buffer.from(hexClean, 'hex');
      return { encoding: 'hex', decoded, raw: str };
    } catch (e) { /* silent-ok: not this format, the next one is tried */ }
  }

  // Try base64 (must have padding or length divisible by 4 for a confident match)
  const b64Clean = str.replace(/[\s\r\n]/g, '');
  if (/^[A-Za-z0-9+/]+=+$/.test(b64Clean) ||
      (/^[A-Za-z0-9+/]+$/.test(b64Clean) && b64Clean.length >= 8 && b64Clean.length % 4 === 0)) {
    try {
      const decoded = Buffer.from(b64Clean, 'base64');
      if (decoded.length > 0) return { encoding: 'base64', decoded, raw: str };
    } catch (e) { /* silent-ok: not this format, the next one is tried */ }
  }

  // Try base32
  const b32Clean = str.replace(/[\s\r\n]/g, '').toUpperCase();
  if (/^[A-Z2-7]+=+$/.test(b32Clean) ||
      (/^[A-Z2-7]+$/.test(b32Clean) && b32Clean.length >= 8 && b32Clean.length % 8 === 0)) {
    try {
      const decoded = decodeBase32(b32Clean);
      if (decoded.length > 0) return { encoding: 'base32', decoded, raw: str };
    } catch (e) { /* silent-ok: not this format, the next one is tried */ }
  }

  return { encoding: 'ascii', decoded: buf, raw: str };
}

function decodeBase32(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.replace(/=+$/, '');
  const bytes = [];
  let bits = 0, value = 0;
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

/**
 * Is this an ordinary ping? ping sends the same filling again and again: the alphabet on Windows, counting bytes on
 * Linux, macOS and BSD. Only the first 16 bytes may hold the time. A tunnel sends new bytes each time.
 */
function ordinaryPing(icmpPackets) {
  const echo = icmpPackets.filter(p => p.icmpType === 0 || p.icmpType === 8);
  if (!echo.length || echo.length !== icmpPackets.length) return false;
  return echo.every((p) => {
    const d = p.payload || Buffer.alloc(0);
    if (!d.length) return true;
    if (d.every((c, i) => c === 0x61 + (i % 23))) return true;
    const from = Math.min(16, d.length);
    return d.length >= 24 && [0, 8].some((shift) => d.subarray(from).every((c, i) => c === ((from + i + shift) & 255)));
  });
}

function detectTunnelTool(icmpPackets) {
  const signatures = [];
  if (ordinaryPing(icmpPackets)) return signatures;
  // icmpsh: uses echo request/reply, usually large payloads, single ID
  const ids = new Set(icmpPackets.map(p => p.icmpId));
  if (ids.size <= 2 && icmpPackets.length > 10) {
    const avgSize = icmpPackets.reduce((s, p) => s + p.payloadSize, 0) / icmpPackets.length;
    if (avgSize > 50) signatures.push('icmpsh (consistent ID, large payloads)');
  }
  // ptunnel: uses echo request with sequence-based reassembly
  const seqs = icmpPackets.map(p => p.icmpSeq);
  const sequential = seqs.every((s, i) => i === 0 || s >= seqs[i - 1]);
  if (sequential && icmpPackets.length > 5) {
    signatures.push('ptunnel-like (sequential sequence numbers)');
  }
  // hans: uses non-standard ICMP types
  const nonStd = icmpPackets.filter(p => p.icmpType !== 0 && p.icmpType !== 8);
  if (nonStd.length > 0) {
    signatures.push(`Non-standard ICMP types detected: ${[...new Set(nonStd.map(p => p.icmpType))].join(',')}`);
  }
  return signatures;
}

function analyzeTimings(icmpPackets) {
  if (icmpPackets.length < 2) return { intervals: [], avgInterval: 0, stdDev: 0 };
  const intervals = [];
  for (let i = 1; i < icmpPackets.length; i++) {
    const dt = (icmpPackets[i].tsSec - icmpPackets[i - 1].tsSec) +
               (icmpPackets[i].tsUsec - icmpPackets[i - 1].tsUsec) / 1000000;
    intervals.push(dt);
  }
  const avg = intervals.reduce((a, b) => a + b, 0) / intervals.length;
  const variance = intervals.reduce((a, b) => a + (b - avg) ** 2, 0) / intervals.length;
  return { intervals, avgInterval: avg, stdDev: Math.sqrt(variance) };
}

function runSelftest() {
  let pass = 0, fail = 0;
  function assert(cond, msg) {
    if (cond) { pass++; console.log(`  PASS: ${msg}`); }
    else { fail++; console.log(`  FAIL: ${msg}`); }
  }

  console.log('Running selftest...\n');

  // Helper: build a minimal pcap with ICMP packets
  function buildPcap(icmpPayloads, opts = {}) {
    const { srcIP = [10, 0, 0, 1], dstIP = [10, 0, 0, 2], type = 8 } = opts;
    // Global header (24 bytes)
    const ghdr = Buffer.alloc(24);
    ghdr.writeUInt32LE(0xa1b2c3d4, 0); // magic
    ghdr.writeUInt16LE(2, 4); // major
    ghdr.writeUInt16LE(4, 6); // minor
    ghdr.writeUInt32LE(0, 8); // thiszone
    ghdr.writeUInt32LE(0, 12); // sigfigs
    ghdr.writeUInt32LE(65535, 16); // snaplen
    ghdr.writeUInt32LE(1, 20); // ethernet

    const pkts = [];
    let seq = 1;
    for (const payload of icmpPayloads) {
      const payBuf = typeof payload === 'string' ? Buffer.from(payload) : payload;
      // Ethernet (14) + IP (20) + ICMP (8) + payload
      const totalLen = 14 + 20 + 8 + payBuf.length;
      const pkt = Buffer.alloc(totalLen);

      // Ethernet header
      pkt.fill(0xff, 0, 6); // dst MAC
      pkt.fill(0xaa, 6, 12); // src MAC
      pkt.writeUInt16BE(0x0800, 12); // IPv4

      // IPv4 header
      pkt[14] = 0x45; // ver=4, ihl=5
      pkt.writeUInt16BE(20 + 8 + payBuf.length, 16); // total length
      pkt[23] = IPPROTO_ICMP; // protocol
      pkt[26] = srcIP[0]; pkt[27] = srcIP[1]; pkt[28] = srcIP[2]; pkt[29] = srcIP[3];
      pkt[30] = dstIP[0]; pkt[31] = dstIP[1]; pkt[32] = dstIP[2]; pkt[33] = dstIP[3];

      // ICMP header
      pkt[34] = type; // type
      pkt[35] = 0; // code
      pkt.writeUInt16BE(0x1234, 38); // id
      pkt.writeUInt16BE(seq++, 40); // seq
      payBuf.copy(pkt, 42);

      // Packet header (16 bytes)
      const phdr = Buffer.alloc(16);
      phdr.writeUInt32LE(1000 + seq, 0); // ts_sec
      phdr.writeUInt32LE(0, 4); // ts_usec
      phdr.writeUInt32LE(totalLen, 8); // incl_len
      phdr.writeUInt32LE(totalLen, 12); // orig_len

      pkts.push(Buffer.concat([phdr, pkt]));
    }
    return Buffer.concat([ghdr, ...pkts]);
  }

  // Test 1: Parse valid pcap
  const pcap1 = buildPcap(['Hello']);
  const packets1 = parsePcap(pcap1);
  assert(packets1.length === 1, 'parsePcap: single packet parsed');

  // Test 2: Parse ICMP from packet
  const icmp1 = parseICMP(packets1[0]);
  assert(icmp1 !== null, 'parseICMP: ICMP packet parsed');
  assert(icmp1.icmpType === 8, 'parseICMP: correct ICMP type (echo request)');

  // Test 3: ICMP payload extraction
  assert(icmp1.payload.toString() === 'Hello', 'parseICMP: correct payload extraction');

  // Test 4: Source/dest IP extraction
  assert(icmp1.srcIP === '10.0.0.1', 'parseICMP: correct source IP');
  assert(icmp1.dstIP === '10.0.0.2', 'parseICMP: correct dest IP');

  // Test 5: Multiple packets
  const pcap2 = buildPcap(['Part1', 'Part2', 'Part3']);
  const packets2 = parsePcap(pcap2);
  const icmpPkts2 = packets2.map(parseICMP).filter(Boolean);
  assert(icmpPkts2.length === 3, 'parsePcap: three ICMP packets parsed');

  // Test 6: Payload reassembly
  const combined = icmpPkts2.map(p => p.payload.toString()).join('');
  assert(combined === 'Part1Part2Part3', 'Payload reassembly: correct concatenation');

  // Test 7: Sequence numbers increment
  assert(icmpPkts2[0].icmpSeq === 1 && icmpPkts2[1].icmpSeq === 2 && icmpPkts2[2].icmpSeq === 3,
    'ICMP sequence numbers: sequential');

  // Test 8: Shannon entropy - low for ASCII text
  const lowEnt = shannonEntropy(Buffer.from('aaaaaaaaaa'));
  assert(lowEnt < 1.0, 'Shannon entropy: low for repeated chars');

  // Test 9: Shannon entropy - high for random-like data
  const highEntBuf = Buffer.alloc(256);
  for (let i = 0; i < 256; i++) highEntBuf[i] = i;
  const highEnt = shannonEntropy(highEntBuf);
  assert(highEnt > 7.0, 'Shannon entropy: high for uniform distribution');

  // Test 10: Encoding detection - ASCII
  const ascDet = detectEncoding(Buffer.from('Hello World'));
  assert(ascDet.encoding === 'ascii', 'detectEncoding: ASCII text detected');

  // Test 11: Encoding detection - hex
  const hexDet = detectEncoding(Buffer.from('48656c6c6f'));
  assert(hexDet.encoding === 'hex', 'detectEncoding: hex encoding detected');
  assert(hexDet.decoded.toString() === 'Hello', 'detectEncoding: hex correctly decoded');

  // Test 12: Encoding detection - base64
  const b64Det = detectEncoding(Buffer.from('SGVsbG8='));
  assert(b64Det.encoding === 'base64', 'detectEncoding: base64 detected');
  assert(b64Det.decoded.toString() === 'Hello', 'detectEncoding: base64 correctly decoded');

  // Test 13: Base32 decode
  const b32result = decodeBase32('JBSWY3DP');
  assert(b32result.toString() === 'Hello', 'decodeBase32: correct decode of Hello');

  // Test 14: Tunnel tool detection - sequential
  const pcap3 = buildPcap(['A'.repeat(100), 'B'.repeat(100), 'C'.repeat(100),
    'D'.repeat(100), 'E'.repeat(100), 'F'.repeat(100)]);
  const icmpPkts3 = parsePcap(pcap3).map(parseICMP).filter(Boolean);
  const sigs = detectTunnelTool(icmpPkts3);
  assert(sigs.length > 0, 'detectTunnelTool: detects suspicious patterns');

  {
    const echo = (make) => Array.from({ length: 12 }, (_, i) => { const payload = make(i); return { icmpType: 8, icmpId: 7, icmpSeq: i, payload, payloadSize: payload.length }; });
    const windows = echo(() => Buffer.from('abcdefghijklmnopqrstuvwabcdefghi'));
    const linux = echo((i) => Buffer.from(Array.from({ length: 56 }, (_, k) => (k < 16 ? (i * 37 + k) & 255 : k))));
    const bsd = echo((i) => Buffer.from(Array.from({ length: 56 }, (_, k) => (k < 8 ? (i * 37 + k) & 255 : k))));
    const tunnel = echo((i) => Buffer.from(Array.from({ length: 56 }, (_, k) => (i * 31 + k * 7) & 255)));
    assert([windows, linux, bsd].every((p) => !detectTunnelTool(p).length) && detectTunnelTool(tunnel).length > 0, 'an ordinary ping is no tunnel');
  }

  // Test 15: Timing analysis
  const timing = analyzeTimings(icmpPkts3);
  assert(typeof timing.avgInterval === 'number', 'analyzeTimings: returns average interval');

  // Test 16: Non-ICMP packets are filtered
  const nonIcmpBuf = Buffer.alloc(24 + 16 + 14 + 20 + 8);
  // Write pcap header
  nonIcmpBuf.writeUInt32LE(0xa1b2c3d4, 0);
  nonIcmpBuf.writeUInt16LE(2, 4);
  nonIcmpBuf.writeUInt16LE(4, 6);
  nonIcmpBuf.writeUInt32LE(65535, 16);
  nonIcmpBuf.writeUInt32LE(1, 20);
  // Packet header
  nonIcmpBuf.writeUInt32LE(14 + 20 + 8, 24 + 8);
  nonIcmpBuf.writeUInt32LE(14 + 20 + 8, 24 + 12);
  // Ethernet
  nonIcmpBuf.writeUInt16BE(0x0800, 24 + 16 + 12);
  // IPv4 with TCP (protocol 6)
  nonIcmpBuf[24 + 16 + 14] = 0x45;
  nonIcmpBuf.writeUInt16BE(28, 24 + 16 + 16);
  nonIcmpBuf[24 + 16 + 23] = 6; // TCP
  const tcpResult = parseICMP({ data: nonIcmpBuf.slice(40), ethOffset: 14, tsSec: 0, tsUsec: 0 });
  assert(tcpResult === null, 'parseICMP: returns null for TCP packet');

  // Test 17: Empty payload handling
  const emptyEnt = shannonEntropy(Buffer.alloc(0));
  assert(emptyEnt === 0, 'Shannon entropy: 0 for empty buffer');

  // The same packet in other capture forms
  {
    const ip = Buffer.from('4500001f000000004001000001020304050607080800000000070001414243', 'hex'); ip[3] = ip.length;
    const cap = (magic, link, pkt) => { const h = Buffer.alloc(40); h.writeUInt32LE(magic, 0); h.writeUInt32LE(link, 20); h.writeUInt32LE(pkt.length, 32); h.writeUInt32LE(pkt.length, 36); return Buffer.concat([h, pkt]); };
    const eth = (hex) => Buffer.concat([Buffer.alloc(12), Buffer.from(hex, 'hex'), ip]);
    for (const [name, file] of [['nanosecond', cap(0xa1b23c4d, 1, eth('0800'))], ['VLAN', cap(0xa1b2c3d4, 1, eth('810000050800'))], ['raw IP', cap(0xa1b2c3d4, 101, ip)]]) {
      const got = parsePcap(file).map(parseICMP);
      assert(got[0] && got[0].payload.toString() === 'ABC', 'capture form ' + name);
    }
    let refused = false; try { parsePcap(cap(0xa1b2c3d4, 105, ip)); } catch (e) { refused = true; }
    assert(refused, 'unknown link type is an error');
  }

  console.log(`\n${pass} passed, ${fail} failed out of ${pass + fail}`);
  if (fail > 0) process.exit(1);
  console.log('SELFTEST OK');
}

function usage() {
  console.log(`icmp-exfil-decoder.js - ICMP exfiltration detector and payload decoder

USAGE:
  node icmp-exfil-decoder.js <pcap-file> [options]

OPTIONS:
  --summary       ICMP traffic overview (packet counts, sizes, flows)
  --extract       Extract and reassemble ICMP payloads
  --decode        Auto-detect encoding and decode extracted data
  --entropy       Shannon entropy analysis of payloads
  --timing        Inter-packet timing analysis
  --requests      Extract only echo requests (type 8)
  --replies       Extract only echo replies (type 0)
  --src IP        Filter by source IP
  --dst IP        Filter by destination IP
  --json          JSON output
  --all           Full analysis (summary + extract + decode + entropy + timing)
  --selftest      Run self-test
  --help          Show this help

EXAMPLES:
  node icmp-exfil-decoder.js capture.pcap --summary
  node icmp-exfil-decoder.js capture.pcap --extract --decode
  node icmp-exfil-decoder.js capture.pcap --all --json
  node icmp-exfil-decoder.js capture.pcap --requests --src 10.0.0.1 --decode
`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return runSelftest();
  if (args.includes('--help') || args.includes('-h')) return usage();

  const file = args.find(a => !a.startsWith('--'));
  if (!file) { usage(); process.exit(1); }

  const showSummary = args.includes('--summary') || args.includes('--all');
  const showExtract = args.includes('--extract') || args.includes('--all');
  const showDecode = args.includes('--decode') || args.includes('--all');
  const showEntropy = args.includes('--entropy') || args.includes('--all');
  const showTiming = args.includes('--timing') || args.includes('--all');
  const requestsOnly = args.includes('--requests');
  const repliesOnly = args.includes('--replies');
  const jsonOut = args.includes('--json');
  const srcIdx = args.indexOf('--src');
  const srcFilter = srcIdx >= 0 ? args[srcIdx + 1] : null;
  const dstIdx = args.indexOf('--dst');
  const dstFilter = dstIdx >= 0 ? args[dstIdx + 1] : null;

  const buf = fs.readFileSync(file);
  const packets = parsePcap(buf);
  let icmpPackets = packets.map(parseICMP).filter(Boolean);

  // Apply filters
  if (requestsOnly) icmpPackets = icmpPackets.filter(p => p.icmpType === ICMP_ECHO_REQUEST);
  if (repliesOnly) icmpPackets = icmpPackets.filter(p => p.icmpType === ICMP_ECHO_REPLY);
  if (srcFilter) icmpPackets = icmpPackets.filter(p => p.srcIP === srcFilter);
  if (dstFilter) icmpPackets = icmpPackets.filter(p => p.dstIP === dstFilter);

  // Group by flow (src->dst)
  const flows = {};
  for (const pkt of icmpPackets) {
    const key = `${pkt.srcIP}->${pkt.dstIP}`;
    if (!flows[key]) flows[key] = [];
    flows[key].push(pkt);
  }

  // Combined payload
  const allPayload = Buffer.concat(icmpPackets.map(p => p.payload));
  const entropyVal = shannonEntropy(allPayload);
  const encodingInfo = allPayload.length > 0 ? detectEncoding(allPayload) : null;
  const toolSigs = detectTunnelTool(icmpPackets);
  const timingInfo = analyzeTimings(icmpPackets);

  if (jsonOut) {
    const result = {};
    if (showSummary) {
      result.summary = {
        totalPackets: packets.length,
        icmpPackets: icmpPackets.length,
        flows: Object.keys(flows).map(k => ({ flow: k, count: flows[k].length })),
        types: [...new Set(icmpPackets.map(p => p.icmpType))],
        avgPayloadSize: icmpPackets.length > 0 ?
          Math.round(icmpPackets.reduce((s, p) => s + p.payloadSize, 0) / icmpPackets.length) : 0,
        maxPayloadSize: icmpPackets.length > 0 ? Math.max(...icmpPackets.map(p => p.payloadSize)) : 0,
        toolSignatures: toolSigs
      };
    }
    if (showExtract) {
      result.extractedPayload = allPayload.toString('hex');
      result.extractedText = allPayload.toString('utf8').replace(/[^\x20-\x7e\r\n\t]/g, '.');
    }
    if (showDecode && encodingInfo) {
      result.encoding = encodingInfo.encoding;
      result.decodedText = encodingInfo.decoded.toString('utf8').replace(/[^\x20-\x7e\r\n\t]/g, '.');
      result.decodedHex = encodingInfo.decoded.toString('hex');
    }
    if (showEntropy) {
      result.entropy = { value: entropyVal, suspicious: entropyVal > 3.5 && !ordinaryPing(icmpPackets) };
    }
    if (showTiming) {
      result.timing = { avgInterval: timingInfo.avgInterval, stdDev: timingInfo.stdDev };
    }
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log('=== ICMP Exfiltration Decoder ===\n');

    if (showSummary) {
      console.log('--- Summary ---');
      console.log(`Total packets: ${packets.length}`);
      console.log(`ICMP packets: ${icmpPackets.length}`);
      console.log(`Flows:`);
      for (const [k, v] of Object.entries(flows)) {
        console.log(`  ${k}: ${v.length} packets`);
      }
      console.log(`ICMP types: ${[...new Set(icmpPackets.map(p => p.icmpType))].join(', ')}`);
      if (icmpPackets.length > 0) {
        const sizes = icmpPackets.map(p => p.payloadSize);
        console.log(`Payload sizes: min=${Math.min(...sizes)}, max=${Math.max(...sizes)}, avg=${Math.round(sizes.reduce((a, b) => a + b, 0) / sizes.length)}`);
      }
      if (toolSigs.length > 0) {
        console.log(`Tool signatures:`);
        for (const sig of toolSigs) console.log(`  [!] ${sig}`);
      }
      console.log();
    }

    if (showExtract) {
      console.log('--- Extracted Payload ---');
      console.log(`Total bytes: ${allPayload.length}`);
      const preview = allPayload.toString('utf8').replace(/[^\x20-\x7e\r\n\t]/g, '.').substring(0, 500);
      console.log(`Text preview:\n${preview}`);
      console.log();
    }

    if (showDecode && encodingInfo) {
      console.log('--- Decoded Data ---');
      console.log(`Detected encoding: ${encodingInfo.encoding}`);
      const decoded = encodingInfo.decoded.toString('utf8').replace(/[^\x20-\x7e\r\n\t]/g, '.');
      console.log(`Decoded (${encodingInfo.decoded.length} bytes):\n${decoded.substring(0, 1000)}`);
      console.log();
    }

    if (showEntropy) {
      console.log('--- Entropy Analysis ---');
      console.log(`Shannon entropy: ${entropyVal.toFixed(4)} bits/byte`);
      console.log(`Assessment: ${ordinaryPing(icmpPackets) ? 'ordinary ping: the usual filling, nothing hidden in it' : entropyVal > 6.0 ? 'HIGH - likely encrypted/compressed' :
        entropyVal > 3.5 ? 'MEDIUM - likely encoded data (base64/hex)' :
        'LOW - likely plaintext'}`);
      console.log();
    }

    if (showTiming) {
      console.log('--- Timing Analysis ---');
      console.log(`Average interval: ${timingInfo.avgInterval.toFixed(6)}s`);
      console.log(`Std deviation: ${timingInfo.stdDev.toFixed(6)}s`);
      console.log(`Assessment: ${timingInfo.stdDev < 0.01 ? 'Very regular - automated tool' :
        timingInfo.stdDev < 0.1 ? 'Regular - likely automated' : 'Irregular - manual or jittered'}`);
      console.log();
    }
  }
}

main();
