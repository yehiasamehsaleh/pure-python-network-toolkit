#!/usr/bin/env node
/*
 * bcp38-acl.js - BCP38 (RFC 2827) source-address anti-spoofing: classify a source IP as legitimate vs
 * spoofed, and generate the permit-my-prefix / deny-rest ACL (stdlib, zero deps, IPv4).
 *
 * BCP38 kills IP source spoofing - the prerequisite for reflection/amplification DoS, SYN floods with
 * forged sources, and untraceable attacks - by filtering at a network edge: PERMIT a packet only if its
 * source IP falls inside the prefix(es) legitimately assigned downstream; DENY everything else. Deploy
 * close to the source (customer aggregation), where the legitimate prefix set is small and known; uRPF
 * strict mode is the dynamic equivalent. LIMIT: does not stop spoofing WITHIN a permitted prefix.
 *
 * Modes:
 *   classify <ip> --prefixes a.b.c.0/24,...   -> PERMIT (a legit source) / DENY-spoofed / DENY-bogon
 *   acl --prefixes a.b.c.0/24,... [--format ios|iptables]  -> the permit/deny ruleset + uRPF note
 *   bogons                                    -> the always-deny bogon/martian list (external ingress)
 *
 * USAGE:
 *   node bcp38-acl.js classify 204.69.207.5 --prefixes 204.69.207.0/24
 *   node bcp38-acl.js acl --prefixes 204.69.207.0/24,198.51.100.0/24 --format ios
 *   node bcp38-acl.js bogons [--json]
 *   node bcp38-acl.js --selftest
 *
 * Tools path (relative): tools/bcp38-acl.js
 * Tools path (absolute): bcp38-acl.js
 *
 * IPv4; the IPv6 equivalent is IPv6 Source Guard / uRPF (see server-hardening). Generates config text;
 * applies nothing. Defensive hardening / your own network. Cross-ref hunt-dos (reflection prerequisite),
 * server-hardening (BCP38/BCP84 doctrine), network-segmentation.
 */
'use strict';

// Bogon / martian IPv4 ranges - never a valid public source on an external ingress link.
const BOGONS = [
  ['0.0.0.0/8', 'this-network'], ['10.0.0.0/8', 'RFC1918'], ['100.64.0.0/10', 'CGN RFC6598'],
  ['127.0.0.0/8', 'loopback'], ['169.254.0.0/16', 'link-local'], ['172.16.0.0/12', 'RFC1918'],
  ['192.0.0.0/24', 'IETF protocol'], ['192.0.2.0/24', 'TEST-NET-1'], ['192.168.0.0/16', 'RFC1918'],
  ['198.18.0.0/15', 'benchmark'], ['198.51.100.0/24', 'TEST-NET-2'], ['203.0.113.0/24', 'TEST-NET-3'],
  ['224.0.0.0/4', 'multicast'], ['240.0.0.0/4', 'reserved'], ['255.255.255.255/32', 'broadcast'],
];

function ipToInt(ip) {
  const parts = String(ip).trim().split('.');
  if (parts.length !== 4) return null;
  let v = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = parseInt(p, 10);
    if (n > 255) return null;
    v = (v * 256) + n;
  }
  return v >>> 0;
}
function parseCidr(cidr) {
  const [base, bitsStr] = String(cidr).trim().split('/');
  const bits = bitsStr === undefined ? 32 : parseInt(bitsStr, 10);
  const baseInt = ipToInt(base);
  if (baseInt === null || !(bits >= 0 && bits <= 32)) return null;
  const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
  return { baseInt: (baseInt & mask) >>> 0, mask, bits };
}
function inCidr(ipInt, cidr) {
  const c = parseCidr(cidr);
  return c !== null && ((ipInt & c.mask) >>> 0) === c.baseInt;
}

// Classify a source IP relative to the legitimately-assigned prefixes.
function classify(ip, prefixes, opts = {}) {
  const external = opts.external !== false;  // default: this is an external ingress link
  const ipInt = ipToInt(ip);
  if (ipInt === null) return { ip, verdict: 'INVALID', reason: 'not a valid IPv4 address' };
  if (external) for (const [b, why] of BOGONS) if (inCidr(ipInt, b)) return { ip, verdict: 'DENY', class: 'bogon', reason: `bogon/martian (${why}) - never a valid public source`, matched: b };
  for (const pfx of prefixes) if (inCidr(ipInt, pfx)) return { ip, verdict: 'PERMIT', class: 'legitimate', reason: `source inside assigned prefix ${pfx}`, matched: pfx };
  return { ip, verdict: 'DENY', class: 'spoofed', reason: 'source not inside any assigned prefix (spoofed)' };
}

function genAcl(prefixes, format = 'ios') {
  const valid = prefixes.filter(p => parseCidr(p) !== null);
  const lines = [];
  if (format === 'iptables') {
    lines.push('# BCP38 anti-spoofing on the customer-facing ingress interface $IF');
    for (const p of valid) lines.push(`iptables -A FORWARD -i $IF -s ${p} -j ACCEPT`);
    lines.push('iptables -A FORWARD -i $IF -j DROP   # deny any other source (spoofed)');
  } else {
    lines.push('! BCP38 anti-spoofing ACL - apply inbound on the customer-facing interface');
    lines.push('ip access-list extended BCP38-IN');
    valid.forEach((p, i) => { const c = parseCidr(p); lines.push(` permit ip ${intToIp(c.baseInt)} ${intToIp((~c.mask) >>> 0)} any`); });
    lines.push(' deny   ip any any log   ! spoofed source, dropped and logged');
    lines.push('! Dynamic equivalent: `ip verify unicast source reachable-via rx` (uRPF strict mode)');
  }
  return lines.join('\n');
}
function intToIp(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.'); }

function selftest() {
  let n = 0;
  const ok = (c, m) => { if (!c) { console.error('SELFTEST FAIL: ' + m); process.exit(1); } n++; };

  // CIDR math
  ok(ipToInt('204.69.207.5') === ((204 << 24) | (69 << 16) | (207 << 8) | 5) >>> 0, 'ipToInt');
  ok(ipToInt('256.0.0.1') === null && ipToInt('a.b.c.d') === null, 'bad IP -> null');
  ok(inCidr(ipToInt('204.69.207.5'), '204.69.207.0/24') === true, '.5 in /24');
  ok(inCidr(ipToInt('204.69.208.5'), '204.69.207.0/24') === false, '.208 not in /24');

  // classify - both classes (the RFC fixture)
  const pfx = ['204.69.207.0/24'];
  ok(classify('204.69.207.5', pfx).verdict === 'PERMIT', 'legit source PERMIT');
  ok(classify('192.0.2.1', pfx).verdict === 'DENY' && classify('192.0.2.1', pfx).class === 'bogon', 'TEST-NET-1 is a bogon DENY');
  ok(classify('10.0.0.1', pfx).class === 'bogon', 'RFC1918 is a bogon DENY');
  ok(classify('8.8.8.8', pfx).verdict === 'DENY' && classify('8.8.8.8', pfx).class === 'spoofed', 'public IP outside my prefix = spoofed DENY');
  ok(classify('204.69.207.5', pfx).class === 'legitimate', 'legit class labeled');
  ok(classify('999.1.1.1', pfx).verdict === 'INVALID', 'invalid IP flagged');
  // internal link: bogons allowed (RFC1918 is legit internally)
  ok(classify('10.0.0.1', ['10.0.0.0/8'], { external: false }).verdict === 'PERMIT', 'internal link: 10/8 permitted when assigned');

  // ACL generation - both formats, permit-then-deny
  const ios = genAcl(['204.69.207.0/24'], 'ios');
  ok(/permit ip 204.69.207.0 0.0.0.255 any/.test(ios) && /deny\s+ip any any log/.test(ios) && /uRPF/.test(ios), 'IOS ACL: wildcard mask + deny + uRPF note');
  const ipt = genAcl(['204.69.207.0/24'], 'iptables');
  ok(/-s 204.69.207.0\/24 -j ACCEPT/.test(ipt) && /-j DROP/.test(ipt), 'iptables ACL');
  ok(genAcl(['bad/99'], 'ios').indexOf('permit') === -1, 'invalid prefix dropped from ACL');

  // bogons list
  ok(BOGONS.length >= 14 && BOGONS.every(([c]) => parseCidr(c) !== null), 'bogon list well-formed');
  ok(JSON.parse(JSON.stringify(classify('204.69.207.5', pfx))).verdict === 'PERMIT', 'JSON round-trips');

  console.log(`SELFTEST OK (${n} checks)`);
  process.exit(0);
}

function main() {
  const A = process.argv.slice(2);
  if (A.includes('--selftest')) return selftest();
  const asJson = A.includes('--json');
  const opt = (f) => { const i = A.indexOf(f); return i >= 0 ? A[i + 1] : undefined; };
  const prefixes = (opt('--prefixes') || '').split(',').map(s => s.trim()).filter(Boolean);
  const cmd = A[0];

  if (cmd === 'classify') {
    const ip = A[1];
    if (!ip || prefixes.length === 0) { console.error('usage: classify <ip> --prefixes a.b.c.0/24,...'); process.exit(2); }
    const r = classify(ip, prefixes, { external: !A.includes('--internal') });
    if (asJson) console.log(JSON.stringify(r, null, 2));
    else console.log(`${r.verdict}${r.class ? ' (' + r.class + ')' : ''}: ${r.ip} - ${r.reason}`);
    process.exit(r.verdict === 'PERMIT' ? 0 : 1);
  }
  if (cmd === 'acl') {
    if (prefixes.length === 0) { console.error('usage: acl --prefixes a.b.c.0/24,... [--format ios|iptables]'); process.exit(2); }
    console.log(genAcl(prefixes, opt('--format') || 'ios'));
    return;
  }
  if (cmd === 'bogons') {
    if (asJson) console.log(JSON.stringify(BOGONS.map(([cidr, why]) => ({ cidr, why })), null, 2));
    else for (const [cidr, why] of BOGONS) console.log(`${cidr.padEnd(20)} ${why}`);
    return;
  }
  console.log('Usage: node bcp38-acl.js <classify <ip> --prefixes ... | acl --prefixes ... | bogons> [--json] | --selftest');
  process.exit(2);
}

if (require.main === module) main();
module.exports = { ipToInt, parseCidr, inCidr, classify, genAcl, BOGONS };
