#!/usr/bin/env node
'use strict';
// tcp-os-fprint.js - Passive TCP/IP OS fingerprinting via SYN signature matching.
// Given TCP SYN packet fields (window size, TTL, MSS, options, DF flag, etc.),
// matches against a p0f-style signature database to identify the OS.
// This is the MATCHING engine, not a packet capture tool.
// Node.js stdlib only, zero deps.

const SIGNATURES = [
  // Format: { os, ver, ttl, win, mss, opts, df, quirks }
  // ttl = initial TTL (rounded up to nearest power-of-2 boundary: 64, 128, 255)
  // opts = TCP option layout string: M=MSS, W=window-scale, N=NOP, S=SACK-permitted, T=timestamp, E=EOL
  { os: 'Linux', ver: '2.6+', ttl: 64, win: 5840, mss: 1460, opts: 'M,S,T,N,W', df: true },
  { os: 'Linux', ver: '3.x', ttl: 64, win: 14600, mss: 1460, opts: 'M,S,T,N,W', df: true },
  { os: 'Linux', ver: '4.x', ttl: 64, win: 29200, mss: 1460, opts: 'M,S,T,N,W', df: true },
  { os: 'Linux', ver: '4.20+', ttl: 64, win: 64240, mss: 1460, opts: 'M,S,T,N,W', df: true }, // 44 * MSS
  { os: 'Linux', ver: '5.x+', ttl: 64, win: 65535, mss: 1460, opts: 'M,S,T,N,W', df: true },
  { os: 'Linux', ver: '5.x/6.x', ttl: 64, win: 65535, mss: 1380, opts: 'M,S,T,N,W', df: true },
  { os: 'Linux', ver: 'generic', ttl: 64, win: null, mss: 1460, opts: 'M,S,T,N,W', df: true },
  { os: 'Windows', ver: 'XP', ttl: 128, win: 65535, mss: 1460, opts: 'M,N,N,S', df: true },
  { os: 'Windows', ver: 'Vista/7', ttl: 128, win: 8192, mss: 1460, opts: 'M,N,W,N,N,S', df: true },
  { os: 'Windows', ver: '10/11', ttl: 128, win: 64240, mss: 1460, opts: 'M,N,W,N,N,S', df: true }, // 44 * MSS
  { os: 'Windows', ver: '7/2008R2', ttl: 128, win: 8192, mss: 1460, opts: 'M,N,W,N,N,T,S', df: true },
  { os: 'Windows', ver: '8/10/11', ttl: 128, win: 65535, mss: 1460, opts: 'M,N,W,N,N,T,S', df: true },
  { os: 'Windows', ver: '10/11/Server2019+', ttl: 128, win: 65535, mss: 1460, opts: 'M,N,W,S,T', df: true },
  { os: 'Windows', ver: 'generic', ttl: 128, win: null, mss: 1460, opts: null, df: true },
  { os: 'macOS', ver: '10.14+', ttl: 64, win: 65535, mss: 1460, opts: 'M,N,W,N,N,T,S', df: true },
  { os: 'macOS', ver: 'generic', ttl: 64, win: 65535, mss: 1460, opts: 'M,N,W,T,S', df: true },
  { os: 'iOS', ver: '12+', ttl: 64, win: 65535, mss: 1460, opts: 'M,N,W,N,N,T,S', df: true },
  { os: 'FreeBSD', ver: '10+', ttl: 64, win: 65535, mss: 1460, opts: 'M,N,W,S,T', df: true },
  { os: 'OpenBSD', ver: 'generic', ttl: 64, win: 16384, mss: 1460, opts: 'M,N,N,S,N,W,N,N,T', df: true },
  { os: 'Solaris', ver: '10', ttl: 64, win: 49640, mss: 1460, opts: 'M,N,W,N,N,S', df: true },
  { os: 'AIX', ver: 'generic', ttl: 64, win: 16384, mss: 1460, opts: 'M', df: true },
  { os: 'Cisco IOS', ver: 'generic', ttl: 255, win: 4128, mss: 1460, opts: 'M', df: false },
  { os: 'Network Device', ver: 'printer/IoT', ttl: 64, win: 5840, mss: 1460, opts: 'M,S', df: false },
  { os: 'Network Device', ver: 'embedded', ttl: 128, win: 5840, mss: 536, opts: 'M', df: false },
  { os: 'Android', ver: 'generic', ttl: 64, win: 65535, mss: 1460, opts: 'M,S,T,N,W', df: true },
];

function nearestTTL(observed) {
  if (observed <= 32) return 32;
  if (observed <= 64) return 64;
  if (observed <= 128) return 128;
  return 255;
}

function matchSignature(packet) {
  const { ttl, win, mss, opts, df } = packet;
  const initTTL = nearestTTL(ttl);
  const matches = [];

  for (const sig of SIGNATURES) {
    let score = 0;
    let maxScore = 0;

    // TTL (initial TTL must match)
    maxScore += 3;
    if (sig.ttl === initTTL) score += 3;
    else if (Math.abs(sig.ttl - initTTL) <= 1) score += 1;
    else continue;

    // Window size
    maxScore += 2;
    if (sig.win === null) score += 1;
    else if (sig.win === win) score += 2;
    else if (Math.abs(sig.win - win) < 100) score += 1;

    // MSS
    maxScore += 2;
    if (sig.mss === mss) score += 2;
    else if (Math.abs(sig.mss - mss) <= 20) score += 1;

    // Options layout
    maxScore += 3;
    if (sig.opts === null) score += 1;
    else if (opts && sig.opts === opts) score += 3;
    else if (opts && sig.opts.split(',').every(o => opts.includes(o))) score += 2;

    // DF flag
    maxScore += 1;
    if (sig.df === df) score += 1;

    const confidence = Math.round((score / maxScore) * 100);
    if (confidence >= 50) {
      matches.push({ os: sig.os, version: sig.ver, confidence, score, maxScore });
    }
  }

  matches.sort((a, b) => b.confidence - a.confidence);
  return matches;
}

function parseInput(str) {
  const fields = {};
  const re = /(\w+)=([^\s]+)/g;
  let m;
  while ((m = re.exec(str)) !== null) {
    const key = m[1].toLowerCase();
    const v = m[2];
    if (key === 'ttl') fields.ttl = parseInt(v, 10);
    else if (key === 'win' || key === 'window') fields.win = parseInt(v, 10);
    else if (key === 'mss') fields.mss = parseInt(v, 10);
    else if (key === 'opts' || key === 'options') fields.opts = v;
    else if (key === 'df') fields.df = v === 'true' || v === '1' || v === 'yes';
  }
  return fields;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();

  if (args.includes('--help') || args.length < 1) {
    console.log(`Usage: node tcp-os-fprint.js "ttl=<N> win=<N> mss=<N> opts=<layout> df=<bool>"
       node tcp-os-fprint.js --ttl 64 --win 29200 --mss 1460 --opts M,S,T,N,W --df
       node tcp-os-fprint.js --file packets.txt [--json]

Options:
  --ttl <N>         Initial/observed TTL
  --win <N>         TCP window size
  --mss <N>         Maximum segment size
  --opts <layout>   TCP options: M=MSS, W=WScale, N=NOP, S=SACK, T=Timestamp, E=EOL
  --df              DF (Don't Fragment) flag set
  --no-df           DF flag clear
  --file <path>     Read packets from file (one "ttl=X win=Y ..." per line)
  --json            JSON output
  --db              Print the signature database
  --selftest        Run self-tests

Packet fields can be extracted from tcpdump/tshark:
  tshark -r capture.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \\
    -T fields -e ip.ttl -e tcp.window_size -e tcp.options.mss_val -e tcp.options`);
    process.exit(0);
  }

  if (args.includes('--db')) {
    console.log(JSON.stringify(SIGNATURES, null, 2));
    return;
  }

  const json = args.includes('--json');
  let file = null;
  const packets = [];

  // Parse CLI args
  const packet = { df: false };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--ttl' && args[i + 1]) { packet.ttl = parseInt(args[++i], 10); continue; }
    if (args[i] === '--win' && args[i + 1]) { packet.win = parseInt(args[++i], 10); continue; }
    if (args[i] === '--mss' && args[i + 1]) { packet.mss = parseInt(args[++i], 10); continue; }
    if (args[i] === '--opts' && args[i + 1]) { packet.opts = args[++i]; continue; }
    if (args[i] === '--df') { packet.df = true; continue; }
    if (args[i] === '--no-df') { packet.df = false; continue; }
    if (args[i] === '--file' && args[i + 1]) { file = args[++i]; continue; }
    if (args[i] === '--json' || args[i] === '--db') continue;
    // Inline format
    if (args[i].includes('=')) {
      const p = parseInput(args.slice(i).join(' '));
      Object.assign(packet, p);
      break;
    }
    console.error(`unknown or incomplete argument: ${args[i]} (see --help)`);
    process.exit(2);
  }

  if (file) {
    const fs = require('fs');
    const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
    for (const l of lines) {
      const t = l.trim();
      if (t && !t.startsWith('#')) packets.push(parseInput(t));
    }
  } else if (packet.ttl !== undefined) {
    packets.push(packet);
  }

  if (!packets.length) { console.error('NOT ANALYZED: no packet given (at least ttl is needed)'); process.exit(2); }
  const results = packets.map(p => ({ input: p, matches: matchSignature(p) }));

  if (json) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    for (const r of results) {
      const { ttl, win, mss, opts, df } = r.input;
      console.log(`\nPacket: TTL=${ttl} Win=${win} MSS=${mss} Opts=${opts || 'none'} DF=${df}`);
      if (r.matches.length === 0) { console.log('  No match'); continue; }
      for (const m of r.matches.slice(0, 5)) {
        console.log(`  ${m.os} ${m.version} (${m.confidence}% confidence)`);
      }
    }
  }
}

function selftest() {
  let pass = 0;
  const assert = (cond, msg) => { if (!cond) { console.error('FAIL: ' + msg); process.exit(1); } pass++; };

  // 1. nearestTTL
  assert(nearestTTL(64) === 64, 'TTL 64');
  assert(nearestTTL(60) === 64, 'TTL 60 -> 64');
  assert(nearestTTL(128) === 128, 'TTL 128');
  assert(nearestTTL(120) === 128, 'TTL 120 -> 128');
  assert(nearestTTL(255) === 255, 'TTL 255');
  assert(nearestTTL(250) === 255, 'TTL 250 -> 255');
  assert(nearestTTL(30) === 32, 'TTL 30 -> 32');

  // 2. Linux 4.x fingerprint
  const linux4 = matchSignature({ ttl: 64, win: 29200, mss: 1460, opts: 'M,S,T,N,W', df: true });
  assert(linux4.length > 0, 'Linux 4.x has matches');
  assert(linux4[0].os === 'Linux', 'Linux 4.x top match is Linux');
  assert(linux4[0].confidence >= 80, 'Linux 4.x high confidence');

  // 3. Windows 10/11
  const win10 = matchSignature({ ttl: 128, win: 65535, mss: 1460, opts: 'M,N,W,N,N,T,S', df: true });
  assert(win10.length > 0, 'Windows 10 has matches');
  assert(win10[0].os === 'Windows', 'Windows 10 top match is Windows');

  // 4. Cisco IOS (TTL 255, low window, no DF)
  const cisco = matchSignature({ ttl: 255, win: 4128, mss: 1460, opts: 'M', df: false });
  assert(cisco.length > 0, 'Cisco has matches');
  assert(cisco[0].os === 'Cisco IOS', 'Cisco top match');

  // 5. macOS
  const mac = matchSignature({ ttl: 64, win: 65535, mss: 1460, opts: 'M,N,W,N,N,T,S', df: true });
  assert(mac.length > 0, 'macOS has matches');
  assert(mac.some(m => m.os === 'macOS'), 'macOS in results');

  // 6. OpenBSD
  const obsd = matchSignature({ ttl: 64, win: 16384, mss: 1460, opts: 'M,N,N,S,N,W,N,N,T', df: true });
  assert(obsd.length > 0, 'OpenBSD has matches');
  assert(obsd[0].os === 'OpenBSD', 'OpenBSD top match');

  // 7. No match for impossible signature
  const none = matchSignature({ ttl: 1, win: 1, mss: 1, opts: 'X,Y,Z', df: false });
  assert(none.length === 0, 'impossible sig = no match');

  // 8. parseInput
  const p = parseInput('ttl=64 win=29200 mss=1460 opts=M,S,T,N,W df=true');
  assert(p.ttl === 64, 'parse ttl');
  assert(p.win === 29200, 'parse win');
  assert(p.mss === 1460, 'parse mss');
  assert(p.opts === 'M,S,T,N,W', 'parse opts');
  assert(p.df === true, 'parse df');

  // 9. Signature DB integrity
  assert(SIGNATURES.length >= 20, 'at least 20 signatures');
  assert(SIGNATURES.every(s => s.os && s.ttl > 0), 'all sigs have os and ttl');

  // 10. TTL-based OS family separation
  const linuxSigs = SIGNATURES.filter(s => s.os === 'Linux');
  assert(linuxSigs.every(s => s.ttl === 64), 'all Linux TTL=64');
  const winSigs = SIGNATURES.filter(s => s.os === 'Windows');
  assert(winSigs.every(s => s.ttl === 128), 'all Windows TTL=128');

  console.log(`SELFTEST OK (${pass} assertions passed)`);
  process.exit(0);
}

// an option this tool does not know must not be ignored: the result would look like the one asked for
for (const a of process.argv.slice(2)) {
  const name = (/^--([A-Za-z][\w-]*)/.exec(a) || [])[1];
  if (!name || name === 'help' || name === 'selftest') continue;
  const camel = name.replace(/-(\w)/g, (_, c) => c.toUpperCase());
  if (!new RegExp(`--${name}(?![\\w-])|['"\`]${name}['"\`]|\\.${camel}\\b`).test(require('fs').readFileSync(__filename, 'utf8'))) {
    console.error(`unknown option --${name} (see --help)`);
    process.exit(2);
  }
}
main();
