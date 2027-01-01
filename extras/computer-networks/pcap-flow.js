#!/usr/bin/env node
'use strict';

/*
 * pcap-flow.js - dependency-free TCP/UDP flow (conversation) analyzer for pcap
 * and pcapng captures. Enumerates connections with Wireshark-style stream indices,
 * builds a conversation table (endpoints, start/end time, packets, bytes), counts
 * UDP flows, and detects TCP sequence-gap loss (tcp.analysis.lost_segment).
 *
 * Absolute: pcap-flow.js
 * Relative: tools/pcap-flow.js
 * Runtime:  Node.js >= 14 (stdlib Buffer only, no dependencies, no tshark). Offline.
 *
 * Distinct from the forensic pcap tools (pcapng-parser.js reassembles streams for
 * CREDENTIAL extraction; pcap-extract.js shells out to tshark): this is a self-
 * contained conversation/loss analyzer.
 *
 * Modes:
 *   analyze  <file> [--json]   flow table + TCP/UDP conversation counts + loss
 *   --selftest                 synthetic known-answer + both-class checks
 */

const fs = require('fs');

// LINKTYPEs we decode down to IP
const LT_ETHERNET = 1, LT_RAW = 101, LT_LINUX_SLL = 113, LT_NULL = 0;
const IPPROTO_TCP = 6, IPPROTO_UDP = 17;

// ------------------------- capture parsing -------------------------
function parseCapture(buf) {
  const magic = buf.readUInt32BE(0);
  if (magic === 0x0a0d0d0a) return parsePcapng(buf);
  return parseClassicPcap(buf);
}

function parseClassicPcap(buf) {
  const m = buf.readUInt32LE(0);
  let le, nano = false;
  if (m === 0xa1b2c3d4) { le = true; }
  else if (m === 0xd4c3b2a1) { le = false; }
  else if (m === 0x4d3cb2a1) { le = true; nano = true; }
  else if (m === 0xa1b23c4d) { le = false; nano = true; }
  else throw new Error('not a classic pcap: magic ' + m.toString(16));
  const u16 = (o) => le ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const u32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const linktype = u32(20);
  const pkts = [];
  let off = 24;
  while (off + 16 <= buf.length) {
    const tsSec = u32(off), tsFrac = u32(off + 4), inclLen = u32(off + 8);
    off += 16;
    if (off + inclLen > buf.length) break;
    const data = buf.slice(off, off + inclLen);
    off += inclLen;
    pkts.push({ time: tsSec + tsFrac / (nano ? 1e9 : 1e6), data, linktype });
  }
  return pkts;
}

function parsePcapng(buf) {
  const pkts = [];
  let off = 0, le = true, linktype = LT_ETHERNET, tsresol = 1e6;
  while (off + 12 <= buf.length) {
    const btype = buf.readUInt32LE(off);
    // byte-order magic lives in the SHB
    if (btype === 0x0a0d0d0a) {
      const bom = buf.readUInt32LE(off + 8);
      le = (bom === 0x1a2b3c4d);
    }
    const blen = le ? buf.readUInt32LE(off + 4) : buf.readUInt32BE(off + 4);
    if (blen < 12 || off + blen > buf.length) break;
    const u16 = (o) => le ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
    const u32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
    if (btype === 0x00000001) {                     // Interface Description Block
      linktype = u16(off + 8);
    } else if (btype === 0x00000006) {              // Enhanced Packet Block
      const tsHi = u32(off + 12), tsLo = u32(off + 16), capLen = u32(off + 20);
      const data = buf.slice(off + 28, off + 28 + capLen);
      const ts = (tsHi * 4294967296 + tsLo) / tsresol;
      pkts.push({ time: ts, data, linktype });
    } else if (btype === 0x00000003) {              // Simple Packet Block
      const origLen = u32(off + 8);
      const data = buf.slice(off + 12, off + 12 + origLen);
      pkts.push({ time: 0, data, linktype });
    }
    off += blen;
  }
  return pkts;
}

// ------------------------- link/IP/transport decode -------------------------
function decode(pkt) {
  let d = pkt.data, lt = pkt.linktype, ethertype, l3off;
  if (lt === LT_ETHERNET) {
    if (d.length < 14) return null;
    ethertype = d.readUInt16BE(12); l3off = 14;
    while (ethertype === 0x8100 || ethertype === 0x88a8) {   // VLAN tag(s)
      ethertype = d.readUInt16BE(l3off + 2); l3off += 4;
    }
  } else if (lt === LT_LINUX_SLL) {
    if (d.length < 16) return null;
    ethertype = d.readUInt16BE(14); l3off = 16;
  } else if (lt === LT_RAW) {
    ethertype = (d[0] >> 4) === 6 ? 0x86dd : 0x0800; l3off = 0;
  } else if (lt === LT_NULL) {
    ethertype = d.readUInt32LE(0) === 2 ? 0x0800 : 0x86dd; l3off = 4;
  } else return null;

  let proto, srcIp, dstIp, l4off, ipPayloadLen;
  if (ethertype === 0x0800) {                        // IPv4
    const ihl = (d[l3off] & 0x0f) * 4;
    const total = d.readUInt16BE(l3off + 2);
    proto = d[l3off + 9];
    srcIp = [d[l3off + 12], d[l3off + 13], d[l3off + 14], d[l3off + 15]].join('.');
    dstIp = [d[l3off + 16], d[l3off + 17], d[l3off + 18], d[l3off + 19]].join('.');
    l4off = l3off + ihl;
    ipPayloadLen = total - ihl;
  } else if (ethertype === 0x86dd) {                 // IPv6 (walk a few ext headers)
    proto = d[l3off + 6];
    const plen = d.readUInt16BE(l3off + 4);
    srcIp = ipv6Str(d, l3off + 8); dstIp = ipv6Str(d, l3off + 24);
    l4off = l3off + 40;
    ipPayloadLen = plen;
    let hops = 0;
    while ([0, 43, 44, 60].includes(proto) && hops++ < 8) {   // hop-by-hop/routing/frag/dest-opt
      const next = d[l4off]; const hlen = (d[l4off + 1] + 1) * 8;
      proto = next; l4off += hlen;
    }
  } else return null;

  if (proto === IPPROTO_TCP) {
    const sp = d.readUInt16BE(l4off), dp = d.readUInt16BE(l4off + 2);
    const seq = d.readUInt32BE(l4off + 4);
    const dataOff = ((d[l4off + 12] >> 4) & 0x0f) * 4;
    const flags = d[l4off + 13];
    const payload = Math.max(0, ipPayloadLen - dataOff);
    return { proto: 'tcp', time: pkt.time, srcIp, dstIp, sp, dp, seq, dataOff, flags, payload,
      syn: !!(flags & 0x02), fin: !!(flags & 0x01), rst: !!(flags & 0x04) };
  }
  if (proto === IPPROTO_UDP) {
    const sp = d.readUInt16BE(l4off), dp = d.readUInt16BE(l4off + 2);
    return { proto: 'udp', time: pkt.time, srcIp, dstIp, sp, dp };
  }
  return null;
}
function ipv6Str(d, o) {
  const g = []; for (let i = 0; i < 8; i++) g.push(d.readUInt16BE(o + i * 2).toString(16));
  return g.join(':');
}

// ------------------------- flow analysis -------------------------
function convKey(a, b) { return [a, b].sort().join(' <-> '); }

function analyze(buf) {
  const pkts = parseCapture(buf);
  const segs = [];
  for (const p of pkts) { const s = decode(p); if (s) segs.push(s); }

  const tcp = new Map();   // key -> stream object
  const udp = new Map();
  let streamIdx = 0;

  for (const s of segs) {
    const ep1 = s.srcIp + ':' + s.sp, ep2 = s.dstIp + ':' + s.dp;
    const key = convKey(ep1, ep2);
    if (s.proto === 'tcp') {
      let st = tcp.get(key);
      if (!st) {
        st = { stream: streamIdx++, a: ep1, b: ep2, initiator: ep1, start: s.time, end: s.time,
          packets: 0, bytes: 0, next: {}, loss: false, retrans: false, synSeen: false };
        tcp.set(key, st);
      }
      st.packets++; st.bytes += s.payload;
      st.start = Math.min(st.start, s.time); st.end = Math.max(st.end, s.time);
      if (s.syn && !st.synSeen) { st.initiator = ep1; st.synSeen = true; } // SYN sender initiates
      // sequence-gap loss detection, per direction
      const dir = ep1;                                 // key the seq space by the sender endpoint
      const consumed = s.payload + (s.syn ? 1 : 0) + (s.fin ? 1 : 0);
      const expected = st.next[dir];
      if (expected != null) {
        // sequence numbers wrap at 2^32, so only the signed distance tells before from after
        const ahead = (s.seq - expected) | 0;
        if (ahead > 0) st.loss = true;          // gap => a segment was not captured/lost
        else if (ahead + consumed <= 0 && consumed > 0) st.retrans = true;
      }
      const end = (s.seq + consumed) >>> 0;
      if (expected == null || ((end - expected) | 0) > 0) st.next[dir] = end;
    } else {
      let fl = udp.get(key);
      if (!fl) { fl = { a: ep1, b: ep2, packets: 0, start: s.time, end: s.time }; udp.set(key, fl); }
      fl.packets++; fl.start = Math.min(fl.start, s.time); fl.end = Math.max(fl.end, s.time);
    }
  }

  const streams = [...tcp.values()].sort((a, b) => a.stream - b.stream).map(st => ({
    stream: st.stream, initiator: st.initiator, responder: st.initiator === st.a ? st.b : st.a,
    start: round(st.start, 6), end: round(st.end, 6), packets: st.packets,
    loss: st.loss, retransmission: st.retrans
  }));
  return {
    tcpConnections: tcp.size,
    udpFlows: udp.size,
    streamsWithLoss: streams.filter(s => s.loss).map(s => s.stream),
    streams
  };
}
function round(x, n) { const p = Math.pow(10, n); return Math.round(x * p) / p; }

// ------------------------- pcap builder (for selftest fixtures) -------------------------
function buildPcap(records, le) {
  le = le !== false;
  const hdr = Buffer.alloc(24);
  (le ? hdr.writeUInt32LE : hdr.writeUInt32BE).call(hdr, 0xa1b2c3d4, 0);
  (le ? hdr.writeUInt16LE : hdr.writeUInt16BE).call(hdr, 2, 4);
  (le ? hdr.writeUInt16LE : hdr.writeUInt16BE).call(hdr, 4, 6);
  (le ? hdr.writeUInt32LE : hdr.writeUInt32BE).call(hdr, 65535, 16);
  (le ? hdr.writeUInt32LE : hdr.writeUInt32BE).call(hdr, LT_ETHERNET, 20);
  const parts = [hdr];
  for (const r of records) {
    const rh = Buffer.alloc(16);
    const sec = Math.floor(r.time), usec = Math.round((r.time - sec) * 1e6);
    (le ? rh.writeUInt32LE : rh.writeUInt32BE).call(rh, sec, 0);
    (le ? rh.writeUInt32LE : rh.writeUInt32BE).call(rh, usec, 4);
    (le ? rh.writeUInt32LE : rh.writeUInt32BE).call(rh, r.data.length, 8);
    (le ? rh.writeUInt32LE : rh.writeUInt32BE).call(rh, r.data.length, 12);
    parts.push(rh, r.data);
  }
  return Buffer.concat(parts);
}
// build an Ethernet/IPv4/(TCP|UDP) frame
function frame(opt) {
  const eth = Buffer.from([0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0x08, 0x00]);
  const l4 = opt.proto === 'tcp' ? tcpSeg(opt) : udpSeg(opt);
  const ip = Buffer.alloc(20);
  ip[0] = 0x45; ip.writeUInt16BE(20 + l4.length, 2); ip[8] = 64;
  ip[9] = opt.proto === 'tcp' ? 6 : 17;
  opt.src.split('.').forEach((o, i) => ip[12 + i] = Number(o));
  opt.dst.split('.').forEach((o, i) => ip[16 + i] = Number(o));
  return Buffer.concat([eth, ip, l4]);
}
function tcpSeg(opt) {
  const payload = Buffer.alloc(opt.payload || 0);
  const t = Buffer.alloc(20);
  t.writeUInt16BE(opt.sp, 0); t.writeUInt16BE(opt.dp, 2);
  t.writeUInt32BE(opt.seq >>> 0, 4); t.writeUInt32BE(opt.ack || 0, 8);
  t[12] = 0x50; t[13] = opt.flags || 0x10;
  t.writeUInt16BE(65535, 14);
  return Buffer.concat([t, payload]);
}
function udpSeg(opt) {
  const payload = Buffer.alloc(opt.payload || 0);
  const u = Buffer.alloc(8);
  u.writeUInt16BE(opt.sp, 0); u.writeUInt16BE(opt.dp, 2); u.writeUInt16BE(8 + payload.length, 4);
  return Buffer.concat([u, payload]);
}

// ------------------------- selftest -------------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (n, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + n); } };
  const SYN = 0x02, ACK = 0x10;

  // Build a capture: 2 TCP connections + 2 UDP flows.
  // TCP stream 0 (clean): SYN, data seq=1 len=100, data seq=101 len=100 (no gap).
  // TCP stream 1 (LOSS):  SYN, data seq=1 len=100, data seq=301 len=100 (gap at 101..300).
  const recs = [
    { time: 1.0, data: frame({ proto: 'tcp', src: '10.0.0.1', dst: '10.0.0.2', sp: 4000, dp: 80, seq: 0, flags: SYN }) },
    { time: 1.1, data: frame({ proto: 'tcp', src: '10.0.0.1', dst: '10.0.0.2', sp: 4000, dp: 80, seq: 1, flags: ACK, payload: 100 }) },
    { time: 1.2, data: frame({ proto: 'tcp', src: '10.0.0.1', dst: '10.0.0.2', sp: 4000, dp: 80, seq: 101, flags: ACK, payload: 100 }) },
    { time: 2.0, data: frame({ proto: 'tcp', src: '10.0.0.3', dst: '10.0.0.4', sp: 5000, dp: 443, seq: 0, flags: SYN }) },
    { time: 2.1, data: frame({ proto: 'tcp', src: '10.0.0.3', dst: '10.0.0.4', sp: 5000, dp: 443, seq: 1, flags: ACK, payload: 100 }) },
    { time: 2.2, data: frame({ proto: 'tcp', src: '10.0.0.3', dst: '10.0.0.4', sp: 5000, dp: 443, seq: 301, flags: ACK, payload: 100 }) }, // GAP
    { time: 3.0, data: frame({ proto: 'udp', src: '10.0.0.1', dst: '10.0.0.9', sp: 1234, dp: 53, payload: 20 }) },
    { time: 3.1, data: frame({ proto: 'udp', src: '10.0.0.9', dst: '10.0.0.1', sp: 53, dp: 1234, payload: 40 }) }, // same flow (reverse)
    { time: 3.2, data: frame({ proto: 'udp', src: '10.0.0.5', dst: '10.0.0.6', sp: 7000, dp: 7001, payload: 10 }) }
  ];
  const cap = buildPcap(recs, true);
  const r = analyze(cap);

  ok('2 TCP connections', r.tcpConnections === 2);
  ok('2 UDP flows (reverse pkt is same flow)', r.udpFlows === 2);
  ok('stream 0 initiator 10.0.0.1:4000', r.streams[0].initiator === '10.0.0.1:4000');
  // both-class: clean stream 0 has NO loss, gapped stream 1 HAS loss
  ok('stream 0 clean: no loss', r.streams[0].loss === false);
  ok('stream 1 gapped: loss flagged', r.streams[1].loss === true);
  ok('streamsWithLoss = [1]', JSON.stringify(r.streamsWithLoss) === JSON.stringify([1]));

  // big-endian pcap parses identically
  const rBE = analyze(buildPcap(recs, false));
  ok('byte-order independent (BE == LE)', rBE.tcpConnections === 2 && rBE.udpFlows === 2 && rBE.streamsWithLoss.length === 1);

  // negative control: a capture with only clean TCP flags NO loss anywhere
  const clean = analyze(buildPcap(recs.slice(0, 3), true));
  ok('negative control: clean capture has no loss', clean.streamsWithLoss.length === 0);

  console.log(pass + '/' + (pass + fail) + ' checks passed');
  { const seg = (i, seq) => ({ time: i, data: frame({ proto: 'tcp', src: '10.0.0.1', dst: '10.0.0.2', sp: 5, dp: 80, seq: seq % 2 ** 32, flags: ACK, len: 700, payload: 700 }) });
    const st = analyze(buildPcap([0, 1, 2, 3].map((i) => seg(i, 2 ** 32 - 1000 + i * 700)), true)).streams[0];
    ok('a sequence number that wraps is neither loss nor retransmission', !st.loss && !st.retransmission); }
  if (fail) { console.log('SELFTEST FAILED'); process.exit(1); }
  for (const bad of [['no-such-file.pcap'], ['analyse', 'x']]) {
    const r = require('child_process').spawnSync(process.execPath, [__filename, ...bad], { encoding: 'utf8', input: '' });
    if (r.status !== 2) { console.log(`FAIL ${bad.join(' ')} -> exit ${r.status}`); process.exit(1); }
  }
  console.log('SELFTEST OK');
}

// ------------------------- CLI -------------------------
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (!args.length || args.includes('-h') || args.includes('--help')) {
    console.log(`pcap-flow.js - TCP/UDP flow analyzer
  node pcap-flow.js analyze capture.pcap
  node pcap-flow.js --selftest`);
    return;
  }
  if (args[0] === 'analyze') {
    const file = args[1];
    try {
      const r = analyze(fs.readFileSync(file));
      console.log(JSON.stringify(r, null, 2));
    } catch (e) { console.error('error: ' + e.message); process.exit(1); }
  } else { console.error(`unknown command: ${args[0]} (use: analyze <capture.pcap>)`); process.exit(2); }
}
if (require.main === module) main();
module.exports = { parseCapture, analyze, buildPcap, frame };
