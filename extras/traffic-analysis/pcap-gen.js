#!/usr/bin/env node
'use strict';
/*
 * pcap-gen.js - build pcap capture files from scratch, for deterministic test
 * fixtures and detector validation. Node stdlib only, zero deps, offline.
 *
 * WHAT IT IS. A capture reader/detector can only be trusted if it has a KNOWN-ANSWER
 * input - a capture whose exact contents you decided. Real pcaps are messy and often
 * cannot be shared; this writes a correct little-endian pcap (link-type 1, Ethernet)
 * one frame at a time, with valid Ethernet / IPv4 (checksummed) / TCP / UDP / ARP, a
 * full-handshake TCP session helper, and a few attack scenarios whose expected finding
 * is documented. The output is the fixture: feed it to pcapng-parser.js, a scan/flood
 * detector, or your own reader, and you know what the answer must be.
 *
 * WHY from scratch. A generator you control makes BOTH-CLASS fixtures easy: a port-scan
 * pcap a detector must flag AND a benign-session pcap it must stay quiet on, with no
 * real addresses and no capture to sanitize. Everything in the scenarios is invented
 * (RFC 5737 documentation ranges, RFC 7042 documentation MACs).
 *
 * SCENARIOS (--scenario):
 *   tcp-session   one benign HTTP-shaped TCP session (SYN/SYN-ACK/ACK, data, FIN) - quiet
 *   dns-query     a DNS A query + response over UDP
 *   port-scan     one src sends SYN to 20 ports on one dst, no data back - a vertical scan
 *   syn-flood     400 SYN-no-data to one dst:port from many sources - a flood
 *   arp-spoof     two MACs alternately claim one IP - ARP cache poisoning
 *
 * USAGE
 *   node pcap-gen.js --scenario port-scan --out scan.pcap
 *   node pcap-gen.js --scenario tcp-session --stdout > session.pcap
 *   node pcap-gen.js --list
 *   node pcap-gen.js --selftest
 *
 * Exit: 0 ok, 2 usage error.
 */

const fs = require('fs');

// -------------------------------------------------------------- byte helpers
const ip2bytes = (s) => s.split('.').map((x) => parseInt(x, 10) & 0xff);
const mac2bytes = (s) => s.split(':').map((x) => parseInt(x, 16) & 0xff);
function ipChecksum(bytes) { // Internet checksum; the checksum field in bytes is zero
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) + (bytes[i + 1] || 0);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}

// -------------------------------------------------------------- builder
class Pcap {
  constructor(start = 1700000000) { this.t = start; this.recs = []; }
  // append one frame; t is epoch seconds (float)
  frame(t, bytes) { this.recs.push({ t, bytes: Uint8Array.from(bytes) }); }
  eth(smac, dmac, etype, payload) {
    return [...mac2bytes(dmac), ...mac2bytes(smac), (etype >> 8) & 0xff, etype & 0xff, ...payload];
  }
  ipv4(src, dst, proto, l4, { ttl = 64, id = 0 } = {}) {
    const total = 20 + l4.length;
    if (proto === 6 && l4.length >= 20 && !l4[16] && !l4[17]) { // TCP checksum over addresses, protocol, length and segment
      l4 = [...l4];
      const c = ipChecksum([...ip2bytes(src), ...ip2bytes(dst), 0, 6, (l4.length >> 8) & 0xff, l4.length & 0xff, ...l4]);
      l4[16] = c >> 8; l4[17] = c & 0xff;
    }
    const h = [0x45, 0, (total >> 8) & 0xff, total & 0xff, (id >> 8) & 0xff, id & 0xff, 0x40, 0, ttl, proto, 0, 0, ...ip2bytes(src), ...ip2bytes(dst)];
    const ck = ipChecksum(h); h[10] = (ck >> 8) & 0xff; h[11] = ck & 0xff;
    return [...h, ...l4];
  }
  tcp(sport, dport, seq, ack, flags, payload = []) {
    const w = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
    return [(sport >> 8) & 0xff, sport & 0xff, (dport >> 8) & 0xff, dport & 0xff, ...w(seq >>> 0), ...w(ack >>> 0), 0x50, flags, 0xff, 0xff, 0, 0, 0, 0, ...payload];
  }
  udp(sport, dport, payload) {
    const len = 8 + payload.length;
    return [(sport >> 8) & 0xff, sport & 0xff, (dport >> 8) & 0xff, dport & 0xff, (len >> 8) & 0xff, len & 0xff, 0, 0, ...payload];
  }
  arp(op, smac, sip, tmac, tip) {
    return [0, 1, 8, 0, 6, 4, 0, op, ...mac2bytes(smac), ...ip2bytes(sip), ...mac2bytes(tmac), ...ip2bytes(tip)];
  }
  // full benign TCP session: handshake, one data exchange, close. Returns end time.
  session(t, { smac, dmac, src, dst, sport, dport, data = 'GET / HTTP/1.1\r\n\r\n', resp = 'HTTP/1.1 200 OK\r\n\r\n' } = {}) {
    const F = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16 };
    let cs = 1000, ss = 5000;
    const send = (tt, dir, flags, pay) => {
      const [so, de, sp, dp, seq, ack] = dir === 0 ? [src, dst, sport, dport, cs, dir === 0 ? ss : cs] : [dst, src, dport, sport, ss, cs];
      const payload = pay ? [...Buffer.from(pay)] : [];
      this.frame(tt, this.eth(dir === 0 ? smac : dmac, dir === 0 ? dmac : smac, 0x0800,
        this.ipv4(so, de, 6, this.tcp(sp, dp, seq, ack, flags, payload))));
      if (dir === 0) cs = (cs + (payload.length || ((flags & (F.SYN | F.FIN)) ? 1 : 0))) >>> 0;
      else ss = (ss + (payload.length || ((flags & (F.SYN | F.FIN)) ? 1 : 0))) >>> 0;
    };
    send(t, 0, F.SYN); send(t += 0.001, 1, F.SYN | F.ACK); send(t += 0.001, 0, F.ACK);
    send(t += 0.002, 0, F.PSH | F.ACK, data); send(t += 0.01, 1, F.PSH | F.ACK, resp);
    send(t += 0.002, 0, F.FIN | F.ACK); send(t += 0.001, 1, F.FIN | F.ACK); send(t += 0.001, 0, F.ACK);
    return t;
  }
  toBuffer() {
    const body = this.recs.reduce((n, r) => n + 16 + r.bytes.length, 0);
    const buf = Buffer.alloc(24 + body);
    buf.writeUInt32LE(0xa1b2c3d4, 0); buf.writeUInt16LE(2, 4); buf.writeUInt16LE(4, 6);
    buf.writeUInt32LE(0, 8); buf.writeUInt32LE(0, 12); buf.writeUInt32LE(262144, 16); buf.writeUInt32LE(1, 20); // snaplen, linktype=1
    let o = 24;
    for (const r of this.recs) {
      buf.writeUInt32LE(Math.floor(r.t), o); buf.writeUInt32LE(Math.round((r.t % 1) * 1e6) % 1000000, o + 4);
      buf.writeUInt32LE(r.bytes.length, o + 8); buf.writeUInt32LE(r.bytes.length, o + 12);
      Buffer.from(r.bytes).copy(buf, o + 16); o += 16 + r.bytes.length;
    }
    return buf;
  }
}

// -------------------------------------------------------------- scenarios
const DM = '02:00:00:00:00:fe', SM = '02:00:00:00:00:01';
const SCENARIOS = {
  'tcp-session': () => { const p = new Pcap(); p.session(p.t, { smac: SM, dmac: DM, src: '192.0.2.10', dst: '198.51.100.20', sport: 49200, dport: 80 }); return p; },
  'dns-query': () => {
    const p = new Pcap(); const name = [3, ...Buffer.from('www'), 7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0];
    const q = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...name, 0, 1, 0, 1];
    p.frame(p.t, p.eth(SM, DM, 0x0800, p.ipv4('192.0.2.10', '192.0.2.1', 17, p.udp(50000, 53, q))));
    const a = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, ...name, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, ...ip2bytes('198.51.100.7')];
    p.frame(p.t + 0.01, p.eth(DM, SM, 0x0800, p.ipv4('192.0.2.1', '192.0.2.10', 17, p.udp(53, 50000, a))));
    return p;
  },
  'port-scan': () => {
    const p = new Pcap();
    for (let port = 1; port <= 20; port++) p.frame(p.t + port / 100, p.eth(SM, DM, 0x0800, p.ipv4('192.0.2.66', '198.51.100.20', 6, p.tcp(40000 + port, port, 1, 0, 2)))); // SYN only
    return p;
  },
  'syn-flood': () => {
    const p = new Pcap();
    for (let i = 0; i < 400; i++) p.frame(p.t + i * 0.005, p.eth(SM, DM, 0x0800, p.ipv4(`192.0.2.${i % 250}`, '198.51.100.20', 6, p.tcp(30000 + (i % 1000), 80, 1, 0, 2))));
    return p;
  },
  'arp-spoof': () => {
    const p = new Pcap(); const real = '02:00:00:00:00:0a', evil = '02:00:00:00:00:66';
    for (let i = 0; i < 6; i++) { p.frame(p.t + i, p.eth(real, 'ff:ff:ff:ff:ff:ff', 0x0806, p.arp(2, real, '192.0.2.1', real, '192.0.2.1'))); p.frame(p.t + i + 0.5, p.eth(evil, 'ff:ff:ff:ff:ff:ff', 0x0806, p.arp(2, evil, '192.0.2.1', evil, '192.0.2.1'))); }
    return p;
  },
};

// Minimal self-contained pcap reader for the round-trip selftest (does NOT import other tools).
function readPcap(buf) {
  if (buf.length < 24) throw new Error('too small');
  const magic = buf.readUInt32LE(0);
  const le = magic === 0xa1b2c3d4;
  if (!le && magic !== 0xd4c3b2a1) throw new Error('bad magic');
  const linktype = buf.readUInt32LE(20);
  const frames = []; let o = 24;
  while (o + 16 <= buf.length) {
    const inclLen = buf.readUInt32LE(o + 8);
    if (o + 16 + inclLen > buf.length) break;
    const data = buf.subarray(o + 16, o + 16 + inclLen);
    let f = { len: inclLen, etype: null, ipProto: null, sport: null, dport: null, src: null };
    if (linktype === 1 && inclLen >= 14) {
      f.etype = (data[12] << 8) | data[13];
      if (f.etype === 0x0800 && inclLen >= 34) {
        const ihl = (data[14] & 0x0f) * 4; f.ipProto = data[23]; f.src = `${data[26]}.${data[27]}.${data[28]}.${data[29]}`;
        const l4 = 14 + ihl;
        if ((f.ipProto === 6 || f.ipProto === 17) && inclLen >= l4 + 4) { f.sport = (data[l4] << 8) | data[l4 + 1]; f.dport = (data[l4 + 2] << 8) | data[l4 + 3]; if (f.ipProto === 6 && inclLen >= l4 + 14) f.flags = data[l4 + 13]; }
      }
    }
    frames.push(f); o += 16 + inclLen;
  }
  return { linktype, frames };
}

// -------------------------------------------------------------- cli
function main(argv) {
  let scenario = null, out = null, stdout = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--selftest') return selftest();
    else if (a === '--list') { process.stdout.write('scenarios: ' + Object.keys(SCENARIOS).join(', ') + '\n'); return 0; }
    else if (a === '--scenario') scenario = argv[++i];
    else if (a === '--out') out = argv[++i];
    else if (a === '--stdout') stdout = true;
    else if (a === '-h' || a === '--help') { process.stdout.write('pcap-gen.js --scenario <name> (--out file.pcap | --stdout) | --list | --selftest\n'); return 0; }
    else { process.stderr.write(`pcap-gen: unknown arg ${a}\n`); return 2; }
  }
  if (!scenario) { process.stderr.write('pcap-gen: need --scenario <name> (see --list)\n'); return 2; }
  if (!SCENARIOS[scenario]) { process.stderr.write(`pcap-gen: unknown scenario ${JSON.stringify(scenario)} (see --list)\n`); return 2; }
  if (!out && !stdout) { process.stderr.write('pcap-gen: need --out <file> or --stdout\n'); return 2; }
  const buf = SCENARIOS[scenario]().toBuffer();
  if (out) { fs.writeFileSync(out, buf); process.stderr.write(`pcap-gen: wrote ${buf.length} bytes to ${out} (${scenario})\n`); }
  else process.stdout.write(buf);
  return 0;
}

// -------------------------------------------------------------- self-test
function selftest() {
  let checks = 0; const fails = [];
  const ok = (c, m) => { checks++; if (!c) fails.push(m); };

  // every scenario produces a valid pcap that round-trips through an independent reader
  for (const name of Object.keys(SCENARIOS)) {
    const buf = SCENARIOS[name]().toBuffer();
    ok(buf.readUInt32LE(0) === 0xa1b2c3d4 && buf.readUInt32LE(20) === 1, `${name}: valid pcap header (magic + Ethernet linktype)`);
    let parsed; try { parsed = readPcap(buf); } catch (e) { fails.push(`${name}: round-trip read threw ${e.message}`); checks++; continue; }
    ok(parsed.frames.length > 0, `${name}: round-trips to >=1 frame`);
  }

  // tcp-session: 8 frames (handshake 3 + data 2 + close 3), first is a SYN to :80
  const sess = readPcap(SCENARIOS['tcp-session']().toBuffer());
  ok(sess.frames.length === 8, 'tcp-session: exactly 8 frames');
  ok(sess.frames[0].ipProto === 6 && sess.frames[0].dport === 80 && sess.frames[0].flags === 2, 'tcp-session: first frame is a SYN to port 80');
  ok(sess.frames.some((f) => f.dport === 80 && (f.flags & 8)), 'tcp-session: a PSH data frame to :80 is present');

  // dns-query: 2 UDP frames on port 53
  const dns = readPcap(SCENARIOS['dns-query']().toBuffer());
  ok(dns.frames.length === 2 && dns.frames.every((f) => f.ipProto === 17), 'dns-query: 2 UDP frames');
  ok(dns.frames[0].dport === 53 && dns.frames[1].sport === 53, 'dns-query: query to :53, response from :53');

  // port-scan: 20 SYN frames to 20 distinct ports on one dst
  const scan = readPcap(SCENARIOS['port-scan']().toBuffer());
  ok(scan.frames.length === 20 && scan.frames.every((f) => f.flags === 2), 'port-scan: 20 SYN-only frames');
  ok(new Set(scan.frames.map((f) => f.dport)).size === 20, 'port-scan: 20 distinct destination ports');

  // syn-flood: 400 SYN frames to one dst:port
  const flood = readPcap(SCENARIOS['syn-flood']().toBuffer());
  ok(flood.frames.length === 400 && flood.frames.every((f) => f.dport === 80 && f.flags === 2), 'syn-flood: 400 SYN frames to :80');

  // arp-spoof: 12 ARP frames, two MACs claim one IP (etype 0x0806)
  const arp = readPcap(SCENARIOS['arp-spoof']().toBuffer());
  ok(arp.frames.length === 12 && arp.frames.every((f) => f.etype === 0x0806), 'arp-spoof: 12 ARP frames');

  // IPv4 header checksum is correct (an independent recompute of a generated frame verifies to 0)
  const one = SCENARIOS['port-scan']();
  const b = one.toBuffer(); const p = readPcap(b);
  // pull the first frame's IP header (offset 24 global + 16 rec + 14 eth) and verify checksum folds to 0
  const ipStart = 24 + 16 + 14; const iph = [...b.subarray(ipStart, ipStart + 20)];
  let s = 0; for (let i = 0; i < 20; i += 2) s += (iph[i] << 8) + iph[i + 1]; while (s >> 16) s = (s & 0xffff) + (s >> 16);
  ok((s & 0xffff) === 0xffff, 'ipv4: generated header checksum verifies (ones-complement sum = 0xffff)');
  ok(p.frames[0].src === '192.0.2.66', 'ipv4: source address round-trips');

  // TCP checksum over the pseudo header, computed here on its own: it folds to 0xffff
  const seg = b.subarray(ipStart + 20, 24 + 16 + b.readUInt32LE(24 + 8));
  let t = 6 + seg.length; for (let i = 12; i < 20; i += 2) t += (iph[i] << 8) + iph[i + 1];
  for (let i = 0; i < seg.length; i += 2) t += (seg[i] << 8) + (seg[i + 1] || 0); while (t >> 16) t = (t & 0xffff) + (t >> 16);
  ok(t === 0xffff, 'tcp: generated checksum verifies');

  if (fails.length) { process.stdout.write(`SELFTEST FAILED (${fails.length}/${checks})\n` + fails.map((f) => '  - ' + f).join('\n') + '\n'); return 1; }
  process.stdout.write(`SELFTEST OK (${checks} checks)\n`); return 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { Pcap, SCENARIOS, readPcap };
