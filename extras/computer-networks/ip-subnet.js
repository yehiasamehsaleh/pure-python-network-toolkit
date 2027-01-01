#!/usr/bin/env node
'use strict';

/*
 * ip-subnet.js - IPv4/IPv6 addressing & link-layer forwarding toolkit.
 *
 * Absolute: ip-subnet.js
 * Relative: tools/ip-subnet.js
 * Runtime:  Node.js >= 14 (stdlib + BigInt only, no dependencies). Offline.
 *
 * Modes (first arg):
 *   subnet   analyse a CIDR: network, broadcast, first/last host, usable count, mask
 *   vlsm     dense variable-length subnet allocation: size each subnet to its host
 *            count (prefix = 32 - ceil(log2(hosts+2))), largest-first, aligned
 *   ipv6     compress / expand an IPv6 address, or allocate N /64s from a base
 *   lpm      longest-prefix-match forwarding: pick the most specific matching route
 *   revdns   reverse-DNS PTR name (in-addr.arpa / ip6.arpa) for an address
 *   arp      ARP who-has request + is-at reply (who broadcasts, who replies, MACs)
 *   hoptrace per-segment src/dst IP+MAC along a path (IP end-to-end, MAC per hop)
 *   domains  count broadcast & collision domains of a typed topology
 *   --selftest   known-answer + both-class checks (exit 0 ok / 1 fail)
 */

// ------------------------- IPv4 helpers -------------------------
function v4ToInt(ip) {
  const p = ip.split('.');
  if (p.length !== 4) throw new Error('bad IPv4: ' + ip);
  let n = 0;
  for (const o of p) { const b = Number(o); if (!/^\d{1,3}$/.test(o) || b > 255) throw new Error('bad octet: ' + ip); n = (n * 256) + b; }
  return n >>> 0;
}
function v4ToStr(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }
function v4Mask(prefix) { return prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0; }

function subnetV4(cidr) {
  const [ip, pfxS] = cidr.split('/');
  const prefix = Number(pfxS);
  if (!/^\d{1,2}$/.test(String(pfxS)) || prefix > 32) throw new Error('bad prefix: ' + cidr);
  const n = v4ToInt(ip);
  const mask = v4Mask(prefix);
  const network = (n & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const total = Math.pow(2, 32 - prefix);
  const usable = prefix >= 31 ? total : total - 2;    // /31,/32 special (RFC 3021)
  const first = prefix >= 31 ? network : (network + 1) >>> 0;
  const last = prefix >= 31 ? broadcast : (broadcast - 1) >>> 0;
  return {
    cidr: v4ToStr(network) + '/' + prefix,
    network: v4ToStr(network), broadcast: v4ToStr(broadcast),
    firstHost: v4ToStr(first), lastHost: v4ToStr(last),
    netmask: v4ToStr(mask), wildcard: v4ToStr(~mask >>> 0),
    totalAddresses: total, usableHosts: usable
  };
}

// prefix that fits `ifaces` interfaces + network + broadcast
function prefixForHosts(ifaces) {
  const need = ifaces + 2;                 // + network + broadcast
  let bits = 0;
  while ((1 << bits) < need) bits++;
  return 32 - bits;
}

// dense VLSM: subnets=[{name,ifaces}] -> allocations sorted largest-first from base
function vlsm(baseIp, subnets) {
  const ranked = subnets
    .map(s => ({ name: s.name, ifaces: s.ifaces, prefix: prefixForHosts(s.ifaces) }))
    .sort((a, b) => a.prefix - b.prefix);   // smallest prefix number = largest block first
  let cursor = v4ToInt(baseIp);
  const out = [];
  for (const s of ranked) {
    const size = Math.pow(2, 32 - s.prefix);
    // align cursor up to a multiple of the block size
    if (cursor % size !== 0) cursor = cursor + (size - (cursor % size));
    if (cursor + size > 2 ** 32) throw new Error('vlsm: no address space left after ' + baseIp + ' for "' + s.name + '"');
    const info = subnetV4(v4ToStr(cursor) + '/' + s.prefix);
    out.push({ name: s.name, ifaces: s.ifaces, prefix: s.prefix, ...info });
    cursor += size;
  }
  return out;
}

// ------------------------- IPv6 helpers -------------------------
// Groups of an IPv6 text, 8 x 16 bit. The last 32 bits may be written as IPv4 (::ffff:192.0.2.1).
function v6Parts(ip) {
  const bad = (why) => new Error('bad IPv6 (' + why + '): ' + ip);
  let text = String(ip).trim();
  const v4 = text.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) { const n = v4ToInt(v4[2]); text = v4[1] + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16); }
  const halves = text.split('::');
  if (halves.length > 2) throw bad('more than one "::"');
  const [h, t] = [halves[0], halves[1] || ''].map((s) => (s === '' ? [] : s.split(':')));
  if (halves.length === 1 ? h.length !== 8 : h.length + t.length > 7) throw bad('need 8 groups or ::');
  const all = h.concat(new Array(8 - h.length - t.length).fill('0'), t);
  if (!all.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) throw bad('a group is 1 to 4 hex digits');
  return all.map((g) => parseInt(g, 16));
}
function v6ToBig(ip) { return v6Parts(ip).reduce((a, g) => (a << 16n) + BigInt(g), 0n); }
function v6Groups(big) {
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(Number((big >> BigInt(i * 16)) & 0xFFFFn));
  return g;
}
function v6Expand(big) { return v6Groups(big).map(x => x.toString(16).padStart(4, '0')).join(':'); }
function v6Compress(big) {
  const g = v6Groups(big).map(x => x.toString(16));
  // find longest run of zero groups (>=2) to replace with ::
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (g[i] === '0') { if (curStart < 0) curStart = i; curLen++; if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; } }
    else { curStart = -1; curLen = 0; }
  }
  if (bestLen < 2) return g.join(':');
  const head = g.slice(0, bestStart).join(':');
  const tail = g.slice(bestStart + bestLen).join(':');
  return head + '::' + tail;
}

// ------------------------- longest prefix match -------------------------
function lpm(dst, table) {
  // table: [{cidr, nexthop}]; return the entry with the longest matching prefix
  const d = v4ToInt(dst);
  let best = null, bestLen = -1;
  for (const e of table) {
    const [ip, pfxS] = e.cidr.split('/');
    const prefix = Number(pfxS);
    const mask = v4Mask(prefix);
    if ((d & mask) >>> 0 === (v4ToInt(ip) & mask) >>> 0) {
      if (prefix > bestLen) { bestLen = prefix; best = e; }
    }
  }
  return best ? { match: best.cidr, nexthop: best.nexthop, prefixLen: bestLen } : { match: null, nexthop: null, prefixLen: -1 };
}

// ------------------------- reverse DNS -------------------------
function revDnsV4(ip) { return ip.split('.').reverse().join('.') + '.in-addr.arpa'; }
function revDnsV6(ip) {
  const nibbles = v6Expand(v6ToBig(ip)).replace(/:/g, '');
  return nibbles.split('').reverse().join('.') + '.ip6.arpa';
}

// ------------------------- ARP -------------------------
function arp(reqIp, reqMac, targetIp, hostTable) {
  const targetMac = hostTable[targetIp];
  return {
    request: { op: 'who-has', senderIp: reqIp, senderMac: reqMac, targetIp, l2dst: 'ff:ff:ff:ff:ff:ff', broadcast: true },
    reply: targetMac
      ? { op: 'is-at', senderIp: targetIp, senderMac: targetMac, targetIp: reqIp, l2dst: reqMac, broadcast: false }
      : null
  };
}

// ------------------------- per-hop addressing -------------------------
// macs: interface MACs in path order [hostA, r1in, r1out, r2in, r2out, ..., hostB]
// => segments pair (macs[2k], macs[2k+1]); IP stays end-to-end.
function hoptrace(srcIp, dstIp, macs) {
  if (macs.length % 2 !== 0) throw new Error('need an even number of interface MACs (2 per segment)');
  const segs = [];
  for (let k = 0; k * 2 + 1 < macs.length; k++) {
    segs.push({ segment: k + 1, srcIp, dstIp, srcMac: macs[2 * k], dstMac: macs[2 * k + 1] });
  }
  return segs;
}
// audit a claimed per-hop table: IP must be constant end-to-end, MAC must change each router hop
function hoptraceAudit(segs) {
  const findings = [];
  for (let i = 0; i < segs.length; i++) {
    if (segs[i].srcIp !== segs[0].srcIp || segs[i].dstIp !== segs[0].dstIp)
      findings.push({ segment: segs[i].segment, issue: 'L3 address changed per hop (IP is end-to-end)' });
    if (i > 0 && segs[i].srcMac === segs[i - 1].srcMac && segs[i].dstMac === segs[i - 1].dstMac)
      findings.push({ segment: segs[i].segment, issue: 'MAC pair did not change at a router hop' });
  }
  return findings;
}

// ------------------------- Internet checksum (RFC 1071) -------------------------
// 16-bit one's-complement sum of the data, carries folded in, then complemented.
// Used by IPv4/ICMP/UDP/TCP headers (TCP/UDP add a pseudo-header first).
function internetChecksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) {
    const hi = bytes[i] << 8;
    const lo = (i + 1 < bytes.length) ? bytes[i + 1] : 0;   // pad an odd final byte with 0
    sum += hi + lo;
  }
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);      // fold carries
  return (~sum) & 0xffff;
}
// verify: checksum over (data WITH its checksum field filled) must be 0
function checksumValid(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) + (i + 1 < bytes.length ? bytes[i + 1] : 0);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (sum & 0xffff) === 0xffff;
}
function hexToBytes(h) {
  h = h.replace(/[^0-9a-fA-F]/g, '');
  const b = []; for (let i = 0; i < h.length; i += 2) b.push(parseInt(h.substr(i, 2), 16));
  return b;
}

// ------------------------- broadcast / collision domains -------------------------
// nodes: {id:type}, edges: [[a,b],...]; split node types segment per-interface.
function countDomains(nodes, edges, splitTypes) {
  const parent = {};
  const find = x => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  const mk = x => { if (!(x in parent)) parent[x] = x; return x; };
  const union = (a, b) => { parent[find(mk(a))] = find(mk(b)); };
  const endpoint = (node, idx) => splitTypes.has(nodes[node]) ? node + '#' + idx : node;
  edges.forEach((e, i) => { union(endpoint(e[0], i), endpoint(e[1], i)); });
  const roots = new Set();
  for (const k of Object.keys(parent)) roots.add(find(k));
  return roots.size;
}
function domains(nodes, edges) {
  return {
    broadcastDomains: countDomains(nodes, edges, new Set(['router'])),
    collisionDomains: countDomains(nodes, edges, new Set(['router', 'switch']))
  };
}

// ------------------------- selftest -------------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (n, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + n); } };

  // subnet: 31.0.0.0/22
  const s = subnetV4('31.0.0.0/22');
  ok('subnet /22 broadcast 31.0.3.255', s.broadcast === '31.0.3.255');
  ok('subnet /22 lastHost 31.0.3.254', s.lastHost === '31.0.3.254');
  ok('subnet /22 usable 1022', s.usableHosts === 1022);
  ok('subnet /22 mask 255.255.252.0', s.netmask === '255.255.252.0');
  // negative control: /24 broadcast differs (detects a hard-coded mask)
  ok('negative: /24 broadcast 31.0.0.255', subnetV4('31.0.0.0/24').broadcast === '31.0.0.255');

  // prefix sizing: prefix = 32 - ceil(log2(interfaces + 2))
  ok('534 ifaces -> /22', prefixForHosts(534) === 22);
  ok('5 ifaces -> /29', prefixForHosts(5) === 29);
  ok('2 ifaces -> /30', prefixForHosts(2) === 30);

  // VLSM dense allocation from 31.0.0.0, largest subnet first
  const alloc = vlsm('31.0.0.0', [
    { name: 'SN2', ifaces: 534 }, { name: 'SN6', ifaces: 5 },
    { name: 'SN1', ifaces: 2 }, { name: 'SN3', ifaces: 2 }, { name: 'SN4', ifaces: 2 }, { name: 'SN5', ifaces: 2 }
  ]);
  const byName = {}; alloc.forEach(a => byName[a.name] = a.cidr);
  ok('VLSM SN2 = 31.0.0.0/22', byName.SN2 === '31.0.0.0/22');
  ok('VLSM SN6 = 31.0.4.0/29', byName.SN6 === '31.0.4.0/29');
  ok('VLSM SN1 = 31.0.4.8/30', byName.SN1 === '31.0.4.8/30');
  ok('VLSM SN3 = 31.0.4.12/30', byName.SN3 === '31.0.4.12/30');
  ok('VLSM SN4 = 31.0.4.16/30', byName.SN4 === '31.0.4.16/30');
  ok('VLSM SN5 = 31.0.4.20/30', byName.SN5 === '31.0.4.20/30');

  // IPv6 compress / expand
  ok('v6 compress 2001:db8::1', v6Compress(v6ToBig('2001:0db8:0000:0000:0000:0000:0000:0001')) === '2001:db8::1');
  ok('v6 expand', v6Expand(v6ToBig('2001:db8::1')) === '2001:0db8:0000:0000:0000:0000:0000:0001');
  ok('v6 /64 allocation (2001:db8:0:5::)', v6Compress(v6ToBig('2001:db8:0:0::') + (5n << 64n)) === '2001:db8:0:5::');

  // longest prefix match (L10 forwarding KAT)
  const table = [
    { cidr: '134.96.252.0/24', nexthop: 'A' }, { cidr: '134.96.0.0/16', nexthop: 'C' },
    { cidr: '134.96.240.0/20', nexthop: 'B' }, { cidr: '134.96.252.192/28', nexthop: 'B' },
    { cidr: '134.96.252.196/30', nexthop: 'A' }
  ];
  ok('lpm 134.96.254.2 -> B', lpm('134.96.254.2', table).nexthop === 'B');
  ok('lpm 134.96.240.200 -> B', lpm('134.96.240.200', table).nexthop === 'B');
  ok('lpm 134.96.239.200 -> C', lpm('134.96.239.200', table).nexthop === 'C');
  ok('lpm 134.96.252.191 -> A', lpm('134.96.252.191', table).nexthop === 'A');
  ok('lpm 134.96.252.200 -> B', lpm('134.96.252.200', table).nexthop === 'B');
  // negative control: unmatched dst (no default) -> no route
  ok('negative: lpm 8.8.8.8 -> none', lpm('8.8.8.8', table).nexthop === null);

  // reverse DNS
  ok('revdns v4', revDnsV4('130.149.220.23') === '23.220.149.130.in-addr.arpa');
  ok('revdns v6 ends ip6.arpa', revDnsV6('2001:db8::1').endsWith('.ip6.arpa'));

  // ARP who-has / is-at
  const a = arp('31.0.4.3', '07:44:3a:22:e0:85', '31.0.4.2', { '31.0.4.2': 'ae:10:8e:bb:9a:05' });
  ok('arp request broadcast ff:ff:ff:ff:ff:ff', a.request.l2dst === 'ff:ff:ff:ff:ff:ff');
  ok('arp reply is-at target MAC', a.reply.senderMac === 'ae:10:8e:bb:9a:05');
  ok('arp reply unicast to requester', a.reply.l2dst === '07:44:3a:22:e0:85');
  // negative control: unknown target -> no reply
  ok('negative: arp unknown target no reply', arp('1.1.1.1', 'aa', '9.9.9.9', {}).reply === null);

  // per-hop addressing: IP constant end-to-end, MAC per hop (2 routers, 3 segments)
  const segs = hoptrace('31.0.4.9', '31.0.4.2', ['aa:00', 'r1:01', 'r1:02', 'r2:03', 'r2:04', 'bb:05']);
  ok('hoptrace 3 segments', segs.length === 3);
  ok('hoptrace IP end-to-end constant', segs.every(x => x.srcIp === '31.0.4.9' && x.dstIp === '31.0.4.2'));
  ok('hoptrace seg2 src MAC = r1 egress', segs[1].srcMac === 'r1:02' && segs[1].dstMac === 'r2:03');
  // audit catches a wrong table where IP changes per hop
  const bad = [{ segment: 1, srcIp: '31.0.4.9', dstIp: '31.0.4.2', srcMac: 'a', dstMac: 'b' },
    { segment: 2, srcIp: '10.0.0.1', dstIp: '31.0.4.2', srcMac: 'c', dstMac: 'd' }];
  ok('hoptrace audit flags IP-changed-per-hop', hoptraceAudit(bad).some(f => /end-to-end/.test(f.issue)));
  ok('hoptrace audit clean on good table', hoptraceAudit(segs).length === 0);

  // broadcast / collision domains: R1-S1-{H1,H2} + R1-R2
  const nodes = { R1: 'router', R2: 'router', S1: 'switch', H1: 'host', H2: 'host' };
  const edges = [['R1', 'S1'], ['S1', 'H1'], ['S1', 'H2'], ['R1', 'R2']];
  const dm = domains(nodes, edges);
  ok('broadcast domains = 2', dm.broadcastDomains === 2);
  ok('collision domains = 4 (switch per-port)', dm.collisionDomains === 4);
  // replace switch with hub -> collision domains merge to 2 (hub = one collision domain)
  const dmHub = domains({ R1: 'router', R2: 'router', S1: 'hub', H1: 'host', H2: 'host' }, edges);
  ok('hub collapses collision domains to 2', dmHub.collisionDomains === 2);

  // Internet checksum (RFC 1071 canonical vector 00 01 f2 03 f4 f5 f6 f7 -> 0x220d)
  const cdata = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
  ok('internet checksum = 0x220d', internetChecksum(cdata) === 0x220d);
  // both-class: data WITH the correct checksum validates; corrupting one byte fails
  const cksum = internetChecksum(cdata);
  const frame = cdata.concat([(cksum >> 8) & 0xff, cksum & 0xff]);
  ok('checksum valid on correct frame', checksumValid(frame) === true);
  const badFrame = frame.slice(); badFrame[0] ^= 0xff;
  ok('checksum invalid on corrupted frame', checksumValid(badFrame) === false);

  ok('IPv4 tail in IPv6', v6Compress(v6ToBig('::ffff:1.2.3.4')) === '::ffff:102:304' && v6Compress(v6ToBig('64:ff9b::192.0.2.33')) === '64:ff9b::c000:221');
  ok('malformed addresses are errors', ['1..2.3/8', '0x10.0.0.1/8', '1.2.3.4/', '1.2.3.4/24.5'].every((s) => { try { subnetV4(s); return false; } catch { return true; } }) && ['12345::1', '1:2:3:4:5:6:7:8::', 'gg::1', '1::2::3'].every((s) => { try { v6ToBig(s); return false; } catch { return true; } }));
  ok('vlsm does not wrap around', ['255.255.255.0'].every((s) => { try { vlsm(s, [{ name: 'a', ifaces: 200 }, { name: 'b', ifaces: 200 }]); return false; } catch { return true; } }));
  console.log(pass + '/' + (pass + fail) + ' checks passed');
  if (fail) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

// ------------------------- CLI -------------------------
function getFlag(args, name, def) { const i = args.indexOf(name); return i >= 0 && i + 1 < args.length ? args[i + 1] : def; }
function help() {
  console.log(`ip-subnet.js - IPv4/IPv6 addressing & link forwarding
  node ip-subnet.js subnet 31.0.0.0/22
  node ip-subnet.js vlsm --base 31.0.0.0 --subnets "SN2=534 SN6=5 SN1=2 SN3=2 SN4=2 SN5=2"
  node ip-subnet.js ipv6 compress 2001:0db8:0000:0000:0000:0000:0000:0001
  node ip-subnet.js ipv6 expand 2001:db8::1
  node ip-subnet.js ipv6 alloc --base 2001:db8:: --count 6          # six /64s
  node ip-subnet.js lpm 134.96.254.2 --table "134.96.252.0/24=A 134.96.0.0/16=C 134.96.240.0/20=B"
  node ip-subnet.js revdns 130.149.220.23
  node ip-subnet.js arp --req 31.0.4.3@07:44:3a:22:e0:85 --target 31.0.4.2 --hosts "31.0.4.2=ae:10:8e:bb:9a:05"
  node ip-subnet.js hoptrace --src-ip 31.0.4.9 --dst-ip 31.0.4.2 --macs "aa,r1i,r1o,r2i,r2o,bb"
  node ip-subnet.js domains --nodes "R1=router R2=router S1=switch H1=host H2=host" --edges "R1-S1 S1-H1 S1-H2 R1-R2"
  node ip-subnet.js checksum --hex "0001f203f4f5f6f7"       # Internet checksum (RFC 1071)
  node ip-subnet.js --selftest`);
}
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (!args.length || args.includes('-h') || args.includes('--help')) return help();
  const mode = args[0];
  try {
    if (mode === 'subnet') {
      console.log(JSON.stringify(subnetV4(args[1]), null, 2));
    } else if (mode === 'vlsm') {
      const base = getFlag(args, '--base');
      const subs = getFlag(args, '--subnets').split(/\s+/).map(t => { const [name, n] = t.split('='); return { name, ifaces: Number(n) }; });
      console.log(JSON.stringify(vlsm(base, subs).map(a => ({ name: a.name, cidr: a.cidr, usableHosts: a.usableHosts, firstHost: a.firstHost, lastHost: a.lastHost })), null, 2));
    } else if (mode === 'ipv6') {
      const sub = args[1];
      if (sub === 'compress') console.log(v6Compress(v6ToBig(args[2])));
      else if (sub === 'expand') console.log(v6Expand(v6ToBig(args[2])));
      else if (sub === 'alloc') {
        const base = v6ToBig(getFlag(args, '--base')); const count = Number(getFlag(args, '--count', '1'));
        const out = []; for (let i = 0; i < count; i++) out.push(v6Compress(base + (BigInt(i) << 64n)) + '/64');
        console.log(JSON.stringify(out, null, 2));
      } else help();
    } else if (mode === 'lpm') {
      const dst = args[1];
      const table = getFlag(args, '--table').split(/\s+/).map(t => { const [cidr, nexthop] = t.split('='); return { cidr, nexthop }; });
      console.log(JSON.stringify(lpm(dst, table), null, 2));
    } else if (mode === 'revdns') {
      console.log(args[1].includes(':') ? revDnsV6(args[1]) : revDnsV4(args[1]));
    } else if (mode === 'arp') {
      const [reqIp, reqMac] = getFlag(args, '--req').split('@');
      const target = getFlag(args, '--target');
      const hosts = {}; (getFlag(args, '--hosts', '') || '').split(/\s+/).filter(Boolean).forEach(t => { const [ip, mac] = t.split('='); hosts[ip] = mac; });
      console.log(JSON.stringify(arp(reqIp, reqMac, target, hosts), null, 2));
    } else if (mode === 'hoptrace') {
      const macs = getFlag(args, '--macs').split(',');
      console.log(JSON.stringify(hoptrace(getFlag(args, '--src-ip'), getFlag(args, '--dst-ip'), macs), null, 2));
    } else if (mode === 'domains') {
      const nodes = {}; getFlag(args, '--nodes').split(/\s+/).forEach(t => { const [id, type] = t.split('='); nodes[id] = type; });
      const edges = getFlag(args, '--edges').split(/\s+/).map(t => t.split('-'));
      console.log(JSON.stringify(domains(nodes, edges), null, 2));
    } else if (mode === 'checksum') {
      const bytes = hexToBytes(getFlag(args, '--hex'));
      const c = internetChecksum(bytes);
      console.log(JSON.stringify({ checksum: '0x' + c.toString(16).padStart(4, '0'), valid: checksumValid(bytes) }, null, 2));
    } else { help(); process.exit(1); }
  } catch (e) { console.error('error: ' + e.message); process.exit(1); }
}
if (require.main === module) main();
module.exports = { subnetV4, prefixForHosts, vlsm, v6Compress, v6Expand, v6ToBig, lpm, revDnsV4, revDnsV6, arp, hoptrace, hoptraceAudit, domains, internetChecksum, checksumValid };
