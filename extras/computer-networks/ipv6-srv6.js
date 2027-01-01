#!/usr/bin/env node
'use strict';

/*
 * ipv6-srv6.js - IPv6 extension-header & Segment-Routing (SRv6) analyzer for
 * pcap/pcapng captures. Walks the IPv6 next-header chain, parses the Segment
 * Routing Header (routing type 4: segments-left, last-entry, segment list),
 * detects IPv6-in-IPv6 encapsulation (SRv6 H.Encaps), and reconstructs a
 * traceroute path from ICMPv6 Time-Exceeded / Destination-Unreachable messages.
 *
 * Absolute: ipv6-srv6.js
 * Relative: tools/ipv6-srv6.js
 * Runtime:  Node.js >= 14 (stdlib Buffer only, no dependencies). Offline.
 *
 * Modes:
 *   analyze <file>   SRv6 detection + segment lists + encapsulations + traceroute
 *   --selftest       synthetic known-answer + both-class checks
 *
 * IPv6 ext-header codes walked: 0 Hop-by-Hop, 43 Routing (SRH when type==4),
 * 44 Fragment, 60 Destination-Options, 41 IPv6 (encapsulation). L4: 58 ICMPv6.
 */

const fs = require('fs');
const LT_ETHERNET = 1, LT_RAW = 101, LT_RAW2 = 229;
const NH_HBH = 0, NH_ROUTING = 43, NH_FRAG = 44, NH_DSTOPT = 60, NH_IPV6 = 41, NH_ICMPV6 = 58;
const SRH_TYPE = 4;

// ------------------------- capture parsing (classic + pcapng) -------------------------
function parseCapture(buf) {
  if (buf.readUInt32BE(0) === 0x0a0d0d0a) return parsePcapng(buf);
  return parseClassic(buf);
}
function parseClassic(buf) {
  const m = buf.readUInt32LE(0);
  const le = (m === 0xa1b2c3d4 || m === 0x4d3cb2a1);
  if (!le && m !== 0xd4c3b2a1 && m !== 0xa1b23c4d) throw new Error('not a pcap: ' + m.toString(16));
  const u32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const lt = u32(20); const pkts = []; let off = 24;
  while (off + 16 <= buf.length) {
    const il = u32(off + 8); off += 16;
    if (off + il > buf.length) break;
    pkts.push({ linktype: lt, data: buf.slice(off, off + il) }); off += il;
  }
  return pkts;
}
function parsePcapng(buf) {
  const pkts = []; let off = 0, le = true, lt = LT_ETHERNET;
  while (off + 12 <= buf.length) {
    const bt = buf.readUInt32LE(off);
    if (bt === 0x0a0d0d0a) le = (buf.readUInt32LE(off + 8) === 0x1a2b3c4d);
    const blen = le ? buf.readUInt32LE(off + 4) : buf.readUInt32BE(off + 4);
    if (blen < 12 || off + blen > buf.length) break;
    const u16 = (o) => le ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
    const u32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
    if (bt === 1) lt = u16(off + 8);
    else if (bt === 6) pkts.push({ linktype: lt, data: buf.slice(off + 28, off + 28 + u32(off + 20)) });
    else if (bt === 3) pkts.push({ linktype: lt, data: buf.slice(off + 12, off + 12 + u32(off + 8)) });
    off += blen;
  }
  return pkts;
}

// ------------------------- IPv6 decode -------------------------
function ip6addr(d, o) {
  const g = []; for (let i = 0; i < 8; i++) g.push(d.readUInt16BE(o + i * 2).toString(16));
  return compress(g.join(':'));
}
function compress(addr) {
  // collapse the longest run of :0: groups into ::
  const g = addr.split(':');
  let bs = -1, bl = 0, cs = -1, cl = 0;
  for (let i = 0; i < g.length; i++) {
    if (g[i] === '0') { if (cs < 0) cs = i; cl++; if (cl > bl) { bl = cl; bs = cs; } }
    else { cs = -1; cl = 0; }
  }
  if (bl < 2) return addr;
  return g.slice(0, bs).join(':') + '::' + g.slice(bs + bl).join(':');
}

function l3offset(pkt) {
  const lt = pkt.linktype, d = pkt.data;
  if (lt === LT_ETHERNET) {
    if (d.length < 14) return -1;
    let et = d.readUInt16BE(12), off = 14;
    while (et === 0x8100 || et === 0x88a8) { et = d.readUInt16BE(off + 2); off += 4; }
    return et === 0x86dd ? off : -1;
  }
  if (lt === LT_RAW || lt === LT_RAW2) return (d[0] >> 4) === 6 ? 0 : -1;
  return -1;
}

// walk the IPv6 header chain from l3; returns the parse tree (handles one encap level)
function parseIp6(d, l3, depth) {
  depth = depth || 0;
  if (l3 + 40 > d.length) return null;
  const node = { src: ip6addr(d, l3 + 8), dst: ip6addr(d, l3 + 24), ext: [], srh: null, inner: null, icmp: null };
  let nh = d[l3 + 6], off = l3 + 40, guard = 0;
  while ([NH_HBH, NH_ROUTING, NH_FRAG, NH_DSTOPT, NH_IPV6].includes(nh) && guard++ < 16 && off + 8 <= d.length) {
    if (nh === NH_ROUTING) {
      const rtype = d[off + 2], segLeft = d[off + 3], lastEntry = d[off + 4];
      const segments = [];
      for (let i = 0; i <= lastEntry; i++) segments.push(ip6addr(d, off + 8 + 16 * i));
      node.ext.push('routing(type ' + rtype + ')');
      if (rtype === SRH_TYPE) node.srh = { routingType: rtype, segmentsLeft: segLeft, lastEntry, segments };
      nh = d[off]; off += (d[off + 1] + 1) * 8;
    } else if (nh === NH_IPV6) {               // IPv6-in-IPv6 encapsulation
      node.ext.push('encapsulation(IPv6)');
      node.inner = parseIp6(d, off, depth + 1);
      return node;                              // inner parsed recursively
    } else {
      const name = { 0: 'hop-by-hop', 44: 'fragment', 60: 'dest-options' }[nh];
      node.ext.push(name);
      nh = d[off]; off += (d[off + 1] + 1) * 8;
    }
  }
  if (nh === NH_ICMPV6 && off + 2 <= d.length) node.icmp = { type: d[off], code: d[off + 1] };
  node.l4proto = nh;
  return node;
}

// ------------------------- analysis -------------------------
function analyze(buf) {
  const pkts = parseCapture(buf);
  const segmentLists = [];
  const encapsulations = [];
  const hops = [];           // ICMPv6-derived traceroute path
  let srv6Detected = false;
  for (const p of pkts) {
    const l3 = l3offset(p); if (l3 < 0) continue;
    const node = parseIp6(p.data, l3); if (!node) continue;
    collect(node);
    function collect(n) {
      if (n.srh) { srv6Detected = true; segmentLists.push({ segmentsLeft: n.srh.segmentsLeft, segments: n.srh.segments }); }
      if (n.inner) { encapsulations.push({ outerSrc: n.src, outerDst: n.dst, innerSrc: n.inner.src, innerDst: n.inner.dst }); collect(n.inner); }
      if (n.icmp) {
        if (n.icmp.type === 3) hops.push({ hop: n.src, kind: 'time-exceeded' });
        else if (n.icmp.type === 1) hops.push({ hop: n.src, kind: 'destination-unreachable' });
      }
    }
  }
  // de-duplicate the traceroute path, preserving first-seen order
  const seen = new Set(); const path = [];
  for (const h of hops) { const k = h.hop + h.kind; if (!seen.has(k)) { seen.add(k); path.push(h); } }
  return {
    packets: pkts.length,
    srv6Detected,
    routingTechnique: srv6Detected ? 'Segment Routing over IPv6 (SRv6) - IPv6 Routing Header type 4' : (segmentLists.length ? 'IPv6 Routing Header (non-SR type)' : null),
    segmentLists,
    encapsulations,
    traceroutePath: path
  };
}

// ------------------------- frame builders (for selftest) -------------------------
function buildClassicPcap(frames) {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(262144, 16); hdr.writeUInt32LE(LT_ETHERNET, 20);
  const parts = [hdr];
  frames.forEach((f, i) => {
    const rh = Buffer.alloc(16);
    rh.writeUInt32LE(i, 0); rh.writeUInt32LE(0, 4); rh.writeUInt32LE(f.length, 8); rh.writeUInt32LE(f.length, 12);
    parts.push(rh, f);
  });
  return Buffer.concat(parts);
}
function addrBuf(a) {                           // "2042:12::2" -> 16 bytes
  let [h, t] = a.split('::');
  const hp = h ? h.split(':') : [], tp = t !== undefined ? (t ? t.split(':') : []) : null;
  let groups;
  if (tp === null) groups = hp;
  else groups = hp.concat(Array(8 - hp.length - tp.length).fill('0')).concat(tp);
  const b = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) b.writeUInt16BE(parseInt(groups[i] || '0', 16), i * 2);
  return b;
}
function ethV6() { return Buffer.concat([Buffer.alloc(12), Buffer.from([0x86, 0xdd])]); }
function ip6hdr(src, dst, nextHeader, payloadLen) {
  const h = Buffer.alloc(40);
  h.writeUInt32BE(0x60000000, 0); h.writeUInt16BE(payloadLen, 4); h[6] = nextHeader; h[7] = 64;
  addrBuf(src).copy(h, 8); addrBuf(dst).copy(h, 24);
  return h;
}
function srh(segments, segmentsLeft, nextHeader) {
  const lastEntry = segments.length - 1;
  const len = 8 + 16 * segments.length;
  const b = Buffer.alloc(len);
  b[0] = nextHeader; b[1] = (len / 8) - 1; b[2] = SRH_TYPE; b[3] = segmentsLeft; b[4] = lastEntry;
  segments.forEach((s, i) => addrBuf(s).copy(b, 8 + 16 * i));
  return b;
}
function icmp6(type, code) { const b = Buffer.alloc(8); b[0] = type; b[1] = code; return b; }

// ------------------------- selftest -------------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (n, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + n); } };

  // frame 1: IPv6 with SRH (segments seg a->b via 6), then UDP (nh 17, empty)
  const srhBlk = srh(['2042:5b::b', '2042:46::6'], 1, 17);
  const f1 = Buffer.concat([ethV6(), ip6hdr('2042:34::3', '2042:46::6', NH_ROUTING, srhBlk.length + 8), srhBlk, Buffer.alloc(8)]);
  // frame 2: ICMPv6 Time Exceeded from a hop
  const f2 = Buffer.concat([ethV6(), ip6hdr('2042:12::2', '2042:a1::a', NH_ICMPV6, 8), icmp6(3, 0)]);
  // frame 3: ICMPv6 Destination Unreachable (port) from destination
  const f3 = Buffer.concat([ethV6(), ip6hdr('2042:5b::b', '2042:a1::a', NH_ICMPV6, 8), icmp6(1, 4)]);
  // frame 4: IPv6-in-IPv6 encapsulation (outer 3->6 carrying inner a->b)
  const inner = Buffer.concat([ip6hdr('2042:a1::a', '2042:5b::b', 17, 0)]);
  const f4 = Buffer.concat([ethV6(), ip6hdr('2042:34::3', '2042:46::6', NH_IPV6, inner.length), inner]);
  // frame 5 (NEGATIVE control): plain IPv6/UDP, no SRH, no encap, no ICMPv6
  const f5 = Buffer.concat([ethV6(), ip6hdr('2001:db8::1', '2001:db8::2', 17, 8), Buffer.alloc(8)]);

  const r = analyze(buildClassicPcap([f1, f2, f3, f4, f5]));
  ok('SRv6 detected', r.srv6Detected === true);
  ok('routing technique = SRv6', /SRv6/.test(r.routingTechnique));
  ok('segment list extracted', r.segmentLists.length === 1 && r.segmentLists[0].segments.length === 2);
  ok('SRH segments include 2042:46::6', r.segmentLists[0].segments.includes('2042:46::6'));
  ok('SRH segmentsLeft = 1', r.segmentLists[0].segmentsLeft === 1);
  ok('encapsulation outer 3->6 inner a->b', r.encapsulations.length === 1 &&
    r.encapsulations[0].outerDst === '2042:46::6' && r.encapsulations[0].innerSrc === '2042:a1::a' && r.encapsulations[0].innerDst === '2042:5b::b');
  ok('traceroute hop time-exceeded 2042:12::2', r.traceroutePath.some(h => h.hop === '2042:12::2' && h.kind === 'time-exceeded'));
  ok('traceroute destination-unreachable 2042:5b::b', r.traceroutePath.some(h => h.hop === '2042:5b::b' && h.kind === 'destination-unreachable'));

  // both-class NEGATIVE control: a capture of only plain IPv6/UDP must NOT flag SRv6
  const clean = analyze(buildClassicPcap([f5]));
  ok('negative control: no SRH -> SRv6 not detected', clean.srv6Detected === false);
  ok('negative control: no encapsulation', clean.encapsulations.length === 0);
  ok('negative control: no traceroute hops', clean.traceroutePath.length === 0);

  // IPv6 address compression
  ok('compress 2042:0:0:0:0:0:0:1', ip6addr(addrBuf('2042::1'), 0) === '2042::1' || compress('2042:0:0:0:0:0:0:1') === '2042::1');

  console.log(pass + '/' + (pass + fail) + ' checks passed');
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
    console.log(`ipv6-srv6.js - IPv6 extension-header & SRv6 analyzer
  node ipv6-srv6.js analyze capture.pcap
  node ipv6-srv6.js --selftest`);
    return;
  }
  if (args[0] === 'analyze') {
    try { console.log(JSON.stringify(analyze(fs.readFileSync(args[1])), null, 2)); }
    catch (e) { console.error('error: ' + e.message); process.exit(1); }
  } else { console.error(`unknown command: ${args[0]} (use: analyze <capture.pcap>)`); process.exit(2); }
}
if (require.main === module) main();
module.exports = { parseCapture, analyze, parseIp6, buildClassicPcap };
