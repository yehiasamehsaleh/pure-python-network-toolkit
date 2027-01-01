#!/usr/bin/env node
'use strict';
/*
 * tcp-rst-oracle.js - TCP RST-injection sequence oracle + RST segment builder (attack AND defense).
 *
 * A TCP Reset attack tears down someone else's connection by injecting a spoofed segment with the
 * RST flag. The segment is only honoured if its SEQUENCE NUMBER lands where the receiver expects:
 *   - classic (RFC 793, before RFC 5961): the RST is accepted anywhere in the window
 *     RCV.NXT <= seq < RCV.NXT+RCV.WND (with a window of 0 only at RCV.NXT): the weakness of CVE-2004-0230;
 *   - RFC 5961 hardening: seq == RCV.NXT -> reset; seq merely IN the window (RCV.NXT..RCV.NXT+RCV.WND)
 *     but not exact -> send a challenge-ACK (NOT a reset); anything out of window -> drop.
 * So the attacker's problem is guessing RCV.NXT (easy on-path: it is the ACK field of a sniffed
 * packet; hard off-path: must land in the window), and RFC 5961 is the defence that shrinks the
 * off-path hit to an exact guess. All sequence math is modulo 2^32 (wraparound).
 *
 * This tool is the dependency-free core of that: the Internet checksum (RFC 1071), a TCP/IPv4 RST
 * segment byte-builder, and the acceptance oracle for both the classic and RFC 5961 rules. The live
 * sniff/inject (scapy on a real interface) is out of band - this computes the protocol facts.
 *
 * Dependency-free: Node.js standard library only (tested on Node v24). Offline, deterministic.
 *
 * Interface:
 *   node tcp-rst-oracle.js verdict --rcv-nxt 1000 --rcv-wnd 65535 --seg-seq 1000 --mode rfc5961
 *   node tcp-rst-oracle.js build --src-ip 10.0.0.1 --dst-ip 10.0.0.2 --src-port 80 --dst-port 54321 --seq 1000
 *   node tcp-rst-oracle.js checksum --bytes '[0,1,242,3,244,245,246,247]'
 *   node tcp-rst-oracle.js --help | --selftest
 */

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2); const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) out[key] = true; else { out[key] = next; i++; }
    } else out._.push(a);
  }
  return out;
}

// RFC 1071 Internet checksum: one's-complement sum of 16-bit big-endian words, folded, complemented.
function internetChecksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) {
    const hi = bytes[i] & 0xff;
    const lo = (i + 1 < bytes.length) ? (bytes[i + 1] & 0xff) : 0; // odd length -> pad with 0
    sum += (hi << 8) | lo;
  }
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16); // fold carries
  return (~sum) & 0xffff;
}

function ipToBytes(ip) {
  const parts = ip.split('.').map((x) => parseInt(x, 10));
  if (parts.length !== 4 || parts.some((p) => !(p >= 0 && p <= 255))) throw new Error(`bad IPv4 address: ${ip}`);
  return parts;
}

function u32(n) { return n >>> 0; }

// Build a bare TCP RST segment (20-byte header, no options/payload) with a correct checksum.
// Returns the TCP bytes, the checksum, and the IPv4 pseudo-header used.
function buildRst({ srcIp, dstIp, srcPort, dstPort, seq, ack = 0, window = 0 }) {
  if (!(srcPort >= 0 && srcPort <= 65535) || !(dstPort >= 0 && dstPort <= 65535)) throw new Error('port out of range');
  const s = ipToBytes(srcIp), d = ipToBytes(dstIp);
  const seqN = u32(seq), ackN = u32(ack);
  const flagsRST = ack ? 0x14 : 0x04; // RST (0x04), + ACK (0x10) if an ack is supplied
  const dataOffset = (5 << 4); // 5 32-bit words, no options
  const tcp = [
    (srcPort >> 8) & 0xff, srcPort & 0xff,
    (dstPort >> 8) & 0xff, dstPort & 0xff,
    (seqN >>> 24) & 0xff, (seqN >>> 16) & 0xff, (seqN >>> 8) & 0xff, seqN & 0xff,
    (ackN >>> 24) & 0xff, (ackN >>> 16) & 0xff, (ackN >>> 8) & 0xff, ackN & 0xff,
    dataOffset, flagsRST,
    (window >> 8) & 0xff, window & 0xff,
    0, 0, // checksum placeholder
    0, 0, // urgent pointer
  ];
  // IPv4 pseudo-header: src(4) dst(4) zero(1) proto(1=6) tcpLen(2)
  const tcpLen = tcp.length;
  const pseudo = [...s, ...d, 0, 6, (tcpLen >> 8) & 0xff, tcpLen & 0xff];
  const cksum = internetChecksum([...pseudo, ...tcp]);
  tcp[16] = (cksum >> 8) & 0xff;
  tcp[17] = cksum & 0xff;
  return { tcp, checksum: cksum, pseudo, hex: tcp.map((b) => b.toString(16).padStart(2, '0')).join('') };
}

// Would a RST with sequence segSeq be honoured, given the receiver's RCV.NXT and window?
// mode 'classic' -> boolean accepted (anywhere in the window). mode 'rfc5961' -> 'reset' | 'challenge-ack' | 'drop'.
function rstVerdict(rcvNxt, rcvWnd, segSeq, mode = 'rfc5961') {
  const nxt = u32(rcvNxt), seq = u32(segSeq), wnd = rcvWnd >>> 0;
  const exact = seq === nxt;
  const inWindow = u32(seq - nxt) < wnd; // unsigned 32-bit distance handles wraparound
  if (mode === 'classic') {
    const accepted = exact || inWindow;
    return { mode, accepted, effect: accepted ? 'reset' : 'drop', inWindow, exact };
  }
  if (mode === 'rfc5961') {
    const effect = exact ? 'reset' : (inWindow ? 'challenge-ack' : 'drop');
    return { mode, accepted: exact, effect, inWindow, exact };
  }
  throw new Error(`unknown mode ${mode} (classic|rfc5961)`);
}

const HELP = `tcp-rst-oracle.js - TCP RST sequence oracle + segment builder (attack + RFC 5961 defence)

Usage:
  node tcp-rst-oracle.js verdict --rcv-nxt 1000 --rcv-wnd 65535 --seg-seq 1000 --mode rfc5961
  node tcp-rst-oracle.js build --src-ip 10.0.0.1 --dst-ip 10.0.0.2 --src-port 80 --dst-port 54321 --seq 1000
  node tcp-rst-oracle.js checksum --bytes '[0,1,242,3,244,245,246,247]'
  node tcp-rst-oracle.js --selftest | --help

verdict.mode: classic (RFC 793: reset anywhere in the window) or rfc5961 (exact->reset, in-window->challenge-ack, else drop).
Exit 0 ok, 1 error.`;

function assert(c, m) { if (!c) throw new Error('ASSERT FAILED: ' + m); }

function selftest() {
  let n = 0; const ok = (m) => { n++; console.log('  ok  ' + m); };

  // RFC 1071 worked example: checksum of 00 01 f2 03 f4 f5 f6 f7 is 0x220d.
  assert(internetChecksum([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]) === 0x220d, 'rfc1071');
  ok('internetChecksum RFC 1071 example [00 01 f2 03 f4 f5 f6 f7] -> 0x220d');
  // odd-length padding and not-a-constant
  assert(internetChecksum([0xff, 0xff]) === 0x0000, 'checksum ffff -> 0');
  assert(internetChecksum([0x00, 0x00]) === 0xffff, 'checksum 0000 -> ffff');
  assert(internetChecksum([0x12]) !== internetChecksum([0x34]), 'checksum depends on input');
  ok('checksum folds carries, pads odd length, and varies with input (not constant)');

  // built RST verifies: recomputing the checksum over pseudo-header + segment (incl. checksum) == 0
  const r = buildRst({ srcIp: '10.0.0.1', dstIp: '10.0.0.2', srcPort: 80, dstPort: 54321, seq: 1000 });
  assert(internetChecksum([...r.pseudo, ...r.tcp]) === 0, 'rst checksum verifies to 0');
  assert(r.tcp.length === 20 && (r.tcp[13] & 0x04) === 0x04, 'RST flag set, 20-byte header');
  ok('buildRst emits a 20-byte RST whose checksum verifies to 0 (self-consistent)');
  // changing a field changes the checksum (mechanism, not hard-coded)
  const r2 = buildRst({ srcIp: '10.0.0.1', dstIp: '10.0.0.2', srcPort: 80, dstPort: 54321, seq: 1001 });
  assert(r.checksum !== r2.checksum, 'checksum changes with seq');
  ok('a one-off change in seq changes the RST checksum');

  // classic oracle: accepted anywhere in the window, not below it and not behind it
  assert(rstVerdict(1000, 65535, 1000, 'classic').accepted === true, 'classic exact accept');
  assert(rstVerdict(1000, 65535, 1001, 'classic').accepted === true, 'classic in-window accept');
  assert(rstVerdict(1000, 65535, 999, 'classic').accepted === false, 'classic below reject');
  assert(rstVerdict(1000, 500, 1500, 'classic').accepted === false && rstVerdict(1000, 0, 1000, 'classic').accepted === true, 'classic window end and window 0');
  ok('classic rule: RST accepted in the window (1000 and 1001 yes; 999 and the end no)');

  // rfc5961: exact -> reset; in-window-not-exact -> challenge-ack; out -> drop (all three directions)
  assert(rstVerdict(1000, 100, 1000, 'rfc5961').effect === 'reset', '5961 exact reset');
  assert(rstVerdict(1000, 100, 1050, 'rfc5961').effect === 'challenge-ack', '5961 in-window challenge');
  assert(rstVerdict(1000, 100, 2000, 'rfc5961').effect === 'drop', '5961 out drop');
  ok('rfc5961: exact->reset, in-window->challenge-ack, out-of-window->drop');

  // the window boundary: last in-window seq is nxt+wnd-1 (challenge), nxt+wnd is out (drop)
  assert(rstVerdict(1000, 100, 1099, 'rfc5961').effect === 'challenge-ack', '5961 last in-window');
  assert(rstVerdict(1000, 100, 1100, 'rfc5961').effect === 'drop', '5961 just past window');
  ok('rfc5961 window boundary: nxt+wnd-1 in (challenge), nxt+wnd out (drop)');

  // 32-bit sequence wraparound: window straddles the 2^32 boundary
  const nxt = 0xfffffffe; // near the top
  assert(rstVerdict(nxt, 10, 0xfffffffe, 'rfc5961').effect === 'reset', 'wrap exact');
  assert(rstVerdict(nxt, 10, 2, 'rfc5961').effect === 'challenge-ack', 'wrap in-window past 0');
  assert(rstVerdict(nxt, 10, 100, 'rfc5961').effect === 'drop', 'wrap out');
  ok('sequence math wraps at 2^32: a window from 0xFFFFFFFE includes seq 2 (challenge), excludes 100');

  // error handling
  let t = false; try { buildRst({ srcIp: 'nope', dstIp: '10.0.0.2', srcPort: 80, dstPort: 1, seq: 0 }); } catch (e) { t = true; }
  assert(t, 'bad ip throws');
  t = false; try { rstVerdict(1, 1, 1, 'weird'); } catch (e) { t = true; }
  assert(t, 'bad mode throws');
  ok('bad IPv4 / unknown mode rejected');

  console.log(`\nSELFTEST OK (${n} checks)`);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args.h) { console.log(HELP); return 0; }
  if (args.selftest) { selftest(); return 0; }
  const cmd = args._[0];
  if (cmd === 'checksum') {
    const bytes = JSON.parse(args.bytes);
    console.log(JSON.stringify({ checksum: internetChecksum(bytes), hex: internetChecksum(bytes).toString(16).padStart(4, '0') }));
    return 0;
  }
  if (cmd === 'build') {
    const r = buildRst({
      srcIp: args['src-ip'], dstIp: args['dst-ip'],
      srcPort: parseInt(args['src-port'], 10), dstPort: parseInt(args['dst-port'], 10),
      seq: parseInt(args.seq, 10), ack: args.ack !== undefined ? parseInt(args.ack, 10) : 0,
      window: args.window !== undefined ? parseInt(args.window, 10) : 0,
    });
    console.log(JSON.stringify({ hex: r.hex, checksum: r.checksum }));
    return 0;
  }
  if (cmd === 'verdict') {
    const v = rstVerdict(parseInt(args['rcv-nxt'], 10), parseInt(args['rcv-wnd'], 10), parseInt(args['seg-seq'], 10), args.mode || 'rfc5961');
    console.log(JSON.stringify(v));
    return 0;
  }
  console.error('error: use verdict | build | checksum | --selftest | --help'); return 1;
}

try { process.exit(main()); }
catch (e) { console.error('error: ' + e.message); process.exit(1); }
