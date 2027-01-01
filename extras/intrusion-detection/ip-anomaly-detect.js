#!/usr/bin/env node
/*
 * ip-anomaly-detect.js - detect IPv4 IP-layer attacks/anomalies from a capture summary. Node stdlib only,
 * zero deps, offline. Authorized captures only.
 *
 * Covers IP-layer tells the packet-level tools did not: invalid IP version, IP-protocol scan (nmap -sO),
 * fragmentation stealth scan, Ping of Death, Teardrop / overlapping fragments, and anti-spoof martian/bogon
 * source rules. Sibling of tcp-hijack-detect.js / l2-switch-attack-detect.js / heartbleed-detect.js.
 *
 * INPUT: header TSV (tshark `-T fields -E header=y`). Recognized columns (any subset):
 *   frame time ip.version ip.proto ip.src ip.dst ip.id mf(ip.flags.mf) frag_off(ip.frag_offset) ip.len icmp.type icmp.code
 * Example:
 *   tshark -r cap.pcap -T fields -E header=y -e frame.number -e frame.time_epoch -e ip.version -e ip.proto \
 *     -e ip.src -e ip.dst -e ip.id -e ip.flags.mf -e ip.frag_offset -e ip.len -e icmp.type -e icmp.code
 *   (the names tshark prints are understood as they are; of a value like 1,17 - an ICMP error quotes the packet
 *   it answers - the first one counts)
 *
 * Usage:
 *   node ip-anomaly-detect.js <capture.tsv>|-  [--json] [--internal-cidr 10.0.0.0/8]
 *   node ip-anomaly-detect.js --selftest
 */
'use strict';

// The names tshark itself prints with -E header=y
const ALIAS = {
  'frame.number': 'frame',
  'frame.time_epoch': 'time',
  'ip.flags.mf': 'mf',
  'ip.frag_offset': 'frag_off',
};
function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const n = h.trim(); return ALIAS[n] || n; });
  return lines.slice(1).map((l) => { const c = split(l); const r = {}; header.forEach((h, j) => { if (!r[h]) r[h] = (c[j] || '').split(',')[0].trim(); }); return r; });
}
const num = (v) => { if (/^true$/i.test(v)) return 1; if (/^false$/i.test(v)) return 0; const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; }; // tshark 4 prints flags as True / False

function isMartianSrc(ip) {
  const m = ip && ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return false;
  return o[0] === 0 ||                          // "this host" as a source
    o[0] === 127 ||                             // loopback as a source on the wire
    o[0] >= 224 ||                              // multicast/experimental as a SOURCE is illegal
    (o[0] === 255 && o[1] === 255 && o[2] === 255 && o[3] === 255);
}

function detect(rows) {
  const findings = [];
  const frags = new Map();          // key ip.id|src|dst -> [{off,payload,mf}]
  const protosBySrc = new Map();    // src -> Set(proto)
  const portUnreachPair = new Map();// "target|scanner" -> count of ICMP type3/code3 (UDP port-unreachable)
  let protoUnreach = 0, reassemblyTimeExceeded = 0;

  for (const r of rows) {
    const ver = num(r['ip.version']);
    if (ver !== null && ver !== 4 && ver !== 6) {
      findings.push({ rule: 'invalid-ip-version', severity: 'high', frame: r['frame'] || null,
        evidence: `ip.version=${ver} (only 4 or 6 are valid); a crafted version field probes firewall/IDS behaviour.` });
    }
    if (r['ip.src'] && isMartianSrc(r['ip.src'])) {
      findings.push({ rule: 'martian-source', severity: 'medium', frame: r['frame'] || null,
        evidence: `source IP ${r['ip.src']} is a bogon/martian (loopback/multicast/this-host/broadcast as a source) - spoofed or crafted.` });
    }
    if (r['ip.src'] && r['ip.src'] === r['ip.dst'] && r['ip.src']) {
      findings.push({ rule: 'land-attack', severity: 'high', frame: r['frame'] || null,
        evidence: `source IP == destination IP (${r['ip.src']}) - LAND attack / crafted loop packet.` });
    }
    const proto = num(r['ip.proto']);
    if (proto !== null && r['ip.src']) {
      if (!protosBySrc.has(r['ip.src'])) protosBySrc.set(r['ip.src'], new Set());
      protosBySrc.get(r['ip.src']).add(proto);
    }
    const it = num(r['icmp.type']), ic = num(r['icmp.code']);
    if (it === 3 && ic === 2) protoUnreach++;        // protocol unreachable -> answers an -sO proto scan
    if (it === 3 && ic === 3 && r['ip.src'] && r['ip.dst']) {   // port unreachable -> answers a UDP port scan (-sU)
      const k = r['ip.src'] + '|' + r['ip.dst'];      // src = the scanned target, dst = the scanner
      portUnreachPair.set(k, (portUnreachPair.get(k) || 0) + 1);
    }
    if (it === 11 && ic === 1) reassemblyTimeExceeded++;  // fragment reassembly time exceeded -> frag scan tell

    // fragment reassembly bookkeeping (MF set OR non-zero offset means it is a fragment)
    const mf = num(r['mf']);
    const off = num(r['frag_off']);
    if ((mf === 1 || (off !== null && off > 0)) && r['ip.id']) {
      const key = r['ip.id'] + '|' + (r['ip.src'] || '') + '|' + (r['ip.dst'] || '');
      const payload = Math.max(0, (num(r['ip.len']) || 0) - 20);   // assume 20-byte IP header
      if (!frags.has(key)) frags.set(key, []);
      const part = { off: (off || 0) * 8, payload, mf };
      // the same fragment captured twice is no overlap
      if (!frags.get(key).some((p) => p.off === part.off && p.payload === part.payload && p.mf === part.mf)) frags.get(key).push(part);
    }
  }

  // IP-protocol scan: a source probing many protocol numbers, corroborated by protocol-unreachable replies
  for (const [src, set] of protosBySrc) {
    if (set.size >= 5 && protoUnreach > 0) {
      findings.push({ rule: 'ip-protocol-scan', severity: 'high',
        evidence: `source ${src} sent ${set.size} distinct IP protocol numbers and ${protoUnreach} ICMP protocol-unreachable (type3/code2) replies seen - nmap -sO protocol scan.` });
    }
  }
  // UDP port scan: a target replying with many ICMP port-unreachable (type3/code3) to one host = that host
  // (the scanner) swept the target's closed UDP ports (nmap -sU). Threshold keeps a few stray failures quiet.
  const UDP_SCAN_MIN = 10;
  for (const [k, n] of portUnreachPair) {
    if (n >= UDP_SCAN_MIN) {
      const [target, scanner] = k.split('|');
      findings.push({ rule: 'udp-port-scan', severity: 'high',
        evidence: `${scanner} received ${n} ICMP port-unreachable (type3/code3) replies from ${target} - a UDP port scan (nmap -sU) of ${target}'s closed ports.` });
    }
  }
  if (reassemblyTimeExceeded > 0) {
    findings.push({ rule: 'fragment-stealth-scan', severity: 'medium', count: reassemblyTimeExceeded,
      evidence: `${reassemblyTimeExceeded} ICMP "fragment reassembly time exceeded" (type11/code1) - incomplete fragment sets, a stealth scan / frag DoS tell.` });
  }

  // per-fragment-group: Ping of Death (reassembled > 65535) and Teardrop (overlapping offsets)
  for (const [key, parts] of frags) {
    parts.sort((a, b) => a.off - b.off);
    const dataTotal = Math.max(...parts.map((p) => p.off + p.payload));
    const total = dataTotal + 20;   // count the 20-byte IP header: the limit is on the whole PACKET, not payload
    if (total > 65535) {
      findings.push({ rule: 'ping-of-death', severity: 'high',
        evidence: `fragment set ${key.split('|')[0]} reassembles to ${total} bytes incl IP header (> 65535) - Ping of Death.` });
    }
    for (let i = 1, end = 0; i < parts.length; i++) {
      end = Math.max(end, parts[i - 1].off + parts[i - 1].payload);
      if (parts[i].off < end) {
        findings.push({ rule: 'teardrop-overlap', severity: 'high',
          evidence: `overlapping fragments in set ${key.split('|')[0]}: offset ${parts[i].off} < previous end ${end} - Teardrop/overlap (FragmentSmack class).` });
        break;
      }
    }
  }
  return findings;
}

function usage() {
  return 'ip-anomaly-detect.js - detect IPv4 IP-layer attacks (bad version, proto-scan, UDP port-scan, frag scan, PoD, teardrop, bogon src)\n' +
    'usage: node ip-anomaly-detect.js <capture.tsv>|- [--json]\n' +
    'input header TSV columns: frame time ip.version ip.proto ip.src ip.dst ip.id mf frag_off ip.len icmp.type icmp.code';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (a) invalid ip.version
  ck('a: ip.version=7 flagged', detect(parseTable('frame\tip.version\n1\t7')).some((f) => f.rule === 'invalid-ip-version'));
  ck('a2: clean ip.version=4 silent', detect(parseTable('frame\tip.version\n1\t4')).length === 0);
  // (b) teardrop overlap vs non-overlap (frag_off in 8-byte units; payload = ip.len-20)
  const td = detect(parseTable('ip.id\tmf\tfrag_off\tip.len\n99\t1\t0\t56\n99\t0\t3\t40'));  // frag0 payload36 (0-35), frag@24 overlaps
  ck('b: overlapping fragments -> teardrop', td.some((f) => f.rule === 'teardrop-overlap'), JSON.stringify(td));
  const ntd = detect(parseTable('ip.id\tmf\tfrag_off\tip.len\n99\t1\t0\t56\n99\t0\t5\t40'));  // frag@40, no overlap
  ck('b2: non-overlapping fragments -> no teardrop', !ntd.some((f) => f.rule === 'teardrop-overlap'), JSON.stringify(ntd));
  // (c) ping of death: frag at byte 65120 (frag_off 8140) + payload 1500 -> > 65535
  const pod = detect(parseTable('ip.id\tmf\tfrag_off\tip.len\n7\t0\t8140\t1520'));
  ck('c: reassembled > 65535 -> ping-of-death', pod.some((f) => f.rule === 'ping-of-death'), JSON.stringify(pod));
  const okfrag = detect(parseTable('ip.id\tmf\tfrag_off\tip.len\n7\t0\t0\t1500'));
  ck('c2: normal fragment -> no PoD', !okfrag.some((f) => f.rule === 'ping-of-death'));
  // REGRESSION (adversarial #4): data 65520 + 20-byte IP header = 65540 packet bytes > 65535 is a real PoD
  const podEdge = detect(parseTable('ip.id\tmf\tfrag_off\tip.len\n7\t0\t8184\t68'));  // byte 65472 + payload 48 = 65520 data
  ck('c3: data+header just over 65535 -> ping-of-death', podEdge.some((f) => f.rule === 'ping-of-death'), JSON.stringify(podEdge));
  // and a packet that reassembles to exactly 65535 total (data 65515) -> NOT PoD
  const podJust = detect(parseTable('ip.id\tmf\tfrag_off\tip.len\n7\t0\t8184\t63'));  // byte 65472 + payload 43 = 65515 data +20 = 65535
  ck('c4: exactly 65535 total -> no PoD', !podJust.some((f) => f.rule === 'ping-of-death'), JSON.stringify(podJust));
  // (d) ip-protocol scan: 5 protos from one src + a protocol-unreachable reply
  let ps = 'frame\tip.src\tip.proto\ticmp.type\ticmp.code\n';
  for (let p = 1; p <= 6; p++) ps += `${p}\t10.0.0.9\t${p}\t\t\n`;
  ps += '9\t10.0.0.1\t\t3\t2\n';
  ck('d: proto scan + unreachable -> flagged', detect(parseTable(ps)).some((f) => f.rule === 'ip-protocol-scan'), '');
  // negative: a few protos, no unreachable -> not flagged
  ck('d2: few protos, no unreachable -> silent', !detect(parseTable('ip.src\tip.proto\n10.0.0.9\t6\n10.0.0.9\t17')).some((f) => f.rule === 'ip-protocol-scan'));
  // (d3) UDP port scan: >=10 ICMP type3/code3 from target 10.0.0.5 to scanner 10.0.0.9
  let us = 'ip.src\tip.dst\ticmp.type\ticmp.code\n';
  for (let i = 0; i < 12; i++) us += '10.0.0.5\t10.0.0.9\t3\t3\n';
  const usf = detect(parseTable(us));
  ck('d3: 12 port-unreachable (type3/code3) -> udp-port-scan', usf.some((f) => f.rule === 'udp-port-scan'), JSON.stringify(usf));
  ck('d3b: udp-port-scan names scanner 10.0.0.9', usf.some((f) => f.rule === 'udp-port-scan' && /10\.0\.0\.9 received/.test(f.evidence)));
  // negative: a few port-unreachable (below threshold) -> silent; and proto-unreachable (code2) is NOT a udp-scan
  ck('d4: 3 port-unreachable -> silent (below threshold)', !detect(parseTable('ip.src\tip.dst\ticmp.type\ticmp.code\n10.0.0.5\t10.0.0.9\t3\t3\n10.0.0.5\t10.0.0.9\t3\t3\n10.0.0.5\t10.0.0.9\t3\t3')).some((f) => f.rule === 'udp-port-scan'));
  ck('d5: code2 (proto-unreach) is not a udp-port-scan', !detect(parseTable('ip.src\tip.dst\ticmp.type\ticmp.code\n10.0.0.5\t10.0.0.9\t3\t2')).some((f) => f.rule === 'udp-port-scan'));
  // (e) fragment reassembly time exceeded -> stealth scan
  ck('e: icmp type11/code1 -> fragment-stealth-scan', detect(parseTable('icmp.type\ticmp.code\n11\t1')).some((f) => f.rule === 'fragment-stealth-scan'));
  // (f) martian source + LAND
  ck('f: loopback source -> martian', detect(parseTable('ip.src\tip.dst\n127.0.0.1\t8.8.8.8')).some((f) => f.rule === 'martian-source'));
  ck('f2: src==dst -> land-attack', detect(parseTable('ip.src\tip.dst\n1.2.3.4\t1.2.3.4')).some((f) => f.rule === 'land-attack'));
  ck('f3: normal public src -> no martian', !detect(parseTable('ip.src\tip.dst\n8.8.8.8\t1.2.3.4')).some((f) => f.rule === 'martian-source'));

  const H = 'frame.number\tip.src\tip.dst\tip.id\tip.flags.mf\tip.frag_offset\tip.len\n', rules = (t) => detect(parseTable(H + t)).map((f) => f.rule).join();
  ck('g: the names and True/False tshark prints', rules('1\ta\tb\t7\tTrue\t0\t60\n2\ta\tb\t7\tFalse\t3\t28') === 'teardrop-overlap');
  ck('g2: one fragment captured twice is no overlap', rules('1\ta\tb\t7\tTrue\t0\t60\n2\ta\tb\t7\tTrue\t0\t60\n3\ta\tb\t7\tFalse\t5\t28') === '');
  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
let text = '';
try { const f = argv.find((a) => !a.startsWith('--')); text = (f && f !== '-') ? require('fs').readFileSync(f, 'utf8') : require('fs').readFileSync(0, 'utf8'); }
catch (e) { console.error('read error: ' + e.message); process.exit(2); }
const findings = detect(parseTable(text));
if (argv.includes('--json')) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no IPv4 IP-layer anomalies detected.'); process.exit(0); }
console.log(`[!] ${findings.length} IP-layer anomaly indicator(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.rule}: ${f.evidence}`);
process.exit(0);
