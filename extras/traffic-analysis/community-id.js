#!/usr/bin/env node
'use strict';
/*
 * community-id.js - compute the Community ID flow hash (v1 spec) for cross-tool event correlation.
 *
 * Community ID (the Corelight/Zeek standard) turns a flow 5-tuple into one deterministic, direction-
 * independent string so the SAME flow correlates across Suricata (eve.json), Zeek (conn.log), Arkime,
 * and Elastic. A SOC analyst pivots an alert to its full session by this id. The pack parses pcaps and
 * EVE/Zeek logs extensively but had no community_id computation - this fills that gap.
 *
 * Algorithm (v1): order the two endpoints so direction does not matter (swap so the smaller (addr,port)
 * is first), pack  seed(u16 BE) | addr1 | addr2 | proto(u8) | 0x00 | port1(u16 BE) | port2(u16 BE),
 * SHA1 it, base64 the digest, prefix "1:". ICMP/ICMPv6 use a type<->counterpart "port" mapping so an
 * echo request and its reply hash identically. IPv4 and IPv6 both supported.
 *
 * Node stdlib only (the built-in `crypto` module). Usage:
 *   node community-id.js --proto tcp --saddr 128.232.110.120 --sport 34855 --daddr 66.35.250.204 --dport 80
 *   node community-id.js --proto icmp --saddr 192.168.0.89 --daddr 192.168.0.1 --type 8 --code 0
 *   node community-id.js --json ... ; --seed N ; --selftest ; --help
 * Exit: 0 ok, 2 usage error.
 */
const crypto = require('crypto');
const net = require('net');

function ipToBytes(ip) {
  ip = String(ip).replace(/%.*$/, '');                     // fe80::1%eth0: the interface is not part of the address
  if (!net.isIP(ip)) throw new Error('bad IP address: ' + ip);
  if (ip.includes(':')) {
    // handle an embedded IPv4 tail (e.g. ::ffff:192.168.0.1) by converting the dotted quad to 2 hextets
    const mapped = ip.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (mapped) {
      const o = mapped[2].split('.').map(Number);
      if (o.some((x) => !(x >= 0 && x <= 255))) throw new Error('bad embedded IPv4: ' + ip);
      ip = mapped[1] + ((o[0] << 8 | o[1]).toString(16)) + ':' + ((o[2] << 8 | o[3]).toString(16));
    }
    // IPv6 - expand :: and hextets to 16 bytes
    let [head, tail] = ip.split('::');
    const h = head ? head.split(':') : [];
    const t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
    let groups;
    if (t === null) { groups = h; } else { const miss = 8 - h.length - t.length; groups = h.concat(Array(miss).fill('0'), t); }
    const b = Buffer.alloc(16);
    for (let i = 0; i < 8; i++) { const v = parseInt(groups[i] || '0', 16); b.writeUInt16BE(v & 0xffff, i * 2); }
    return b;
  }
  const parts = ip.split('.').map((x) => Number(x));
  if (parts.length !== 4 || parts.some((o) => !(o >= 0 && o <= 255))) throw new Error('bad IPv4: ' + ip);
  return Buffer.from(parts);
}

const PROTO_NUM = { icmp: 1, igmp: 2, tcp: 6, udp: 17, icmp6: 58, 'ipv6-icmp': 58, sctp: 132 };
const PORT_PROTOS = new Set([1, 6, 17, 58, 132]);
// ICMPv4 type -> counterpart (echo req/reply, ts, info, addrmask, router). v6 handled separately.
// canonical Community ID ICMP counterpart maps (corelight/pycommunityid). Only these types are
// treated as two-way (request<->reply); every other type is one-way (ports = type,code; no swap).
const ICMP4_MAP = { 8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 17: 18, 18: 17, 10: 9, 9: 10 };
const ICMP6_MAP = { 128: 129, 129: 128, 130: 131, 131: 130, 133: 134, 134: 133, 135: 136, 136: 135, 139: 140, 140: 139, 144: 145, 145: 144 };

function icmpPorts(proto, type, code) {
  const map = proto === 58 ? ICMP6_MAP : ICMP4_MAP;
  if (Object.prototype.hasOwnProperty.call(map, type)) return { p1: type, p2: map[type], oneWay: false };
  return { p1: type, p2: code, oneWay: true };
}

// compute the community id. proto is a number; for icmp(1)/icmp6(58) pass type/code as sport/dport.
function communityId(proto, saddr, sport, daddr, dport, seed) {
  seed = seed || 0;
  if (proto !== 1 && proto !== 58 && !(sport >= 0 && sport <= 65535 && dport >= 0 && dport <= 65535)) throw new Error('port out of range 0-65535');
  const a1b0 = ipToBytes(saddr), a2b0 = ipToBytes(daddr);
  if (a1b0.length !== a2b0.length) throw new Error('one address is IPv4 and the other IPv6');
  let p1 = sport >>> 0, p2 = dport >>> 0, oneWay = false;
  if (proto === 1 || proto === 58) { const r = icmpPorts(proto, sport, dport); p1 = r.p1; p2 = r.p2; oneWay = r.oneWay; }
  // order endpoints (unless one-way): smaller (addr,port) first
  let a1 = a1b0, a2 = a2b0, q1 = p1, q2 = p2;
  const addrcmp = Buffer.compare(a1b0, a2b0);
  const ordered = addrcmp < 0 || (addrcmp === 0 && p1 <= p2);
  if (!oneWay && !ordered) { a1 = a2b0; a2 = a1b0; q1 = p2; q2 = p1; }
  // protocols without ports (GRE, ESP, OSPF, IGMP ...) are hashed without the four port bytes
  const hasPorts = PORT_PROTOS.has(proto);
  const buf = Buffer.alloc(2 + a1.length + a2.length + 1 + 1 + (hasPorts ? 4 : 0));
  let o = 0;
  buf.writeUInt16BE(seed & 0xffff, o); o += 2;
  a1.copy(buf, o); o += a1.length;
  a2.copy(buf, o); o += a2.length;
  buf.writeUInt8(proto & 0xff, o); o += 1;
  buf.writeUInt8(0, o); o += 1; // padding
  if (hasPorts) { buf.writeUInt16BE(q1 & 0xffff, o); buf.writeUInt16BE(q2 & 0xffff, o + 2); }
  const digest = crypto.createHash('sha1').update(buf).digest();
  return '1:' + digest.toString('base64');
}

function selftest() {
  let n = 0; const fails = [];
  const ok = (c, l) => { n++; if (!c) fails.push(l); };
  const eq = (got, want, l) => ok(got === want, l + ' (got ' + got + ' want ' + want + ')');

  // published community-id v1 test vectors (seed 0)
  eq(communityId(6, '128.232.110.120', 34855, '66.35.250.204', 80), '1:LQU9qZlK+B5F3KDmev6m5PMibrg=', 'TCP vector');
  // direction independence: reversed tuple -> SAME id
  eq(communityId(6, '66.35.250.204', 80, '128.232.110.120', 34855), '1:LQU9qZlK+B5F3KDmev6m5PMibrg=', 'TCP reversed = same id (direction-independent)');
  eq(communityId(17, '192.168.1.52', 54585, '8.8.8.8', 53), '1:d/FP5EW3wiY1vCndhwleRRKHowQ=', 'UDP vector');
  eq(communityId(17, '8.8.8.8', 53, '192.168.1.52', 54585), '1:d/FP5EW3wiY1vCndhwleRRKHowQ=', 'UDP reversed = same id');
  // ICMP echo request <-> reply hash identically (type 8 <-> 0)
  const icmpReq = communityId(1, '192.168.0.89', 8, '192.168.0.1', 0);
  eq(icmpReq, '1:X0snYXpgwiv9TZtqg64sgzUn6Dk=', 'ICMP echo-request vector');
  eq(communityId(1, '192.168.0.1', 0, '192.168.0.89', 8), icmpReq, 'ICMP reply hashes same as request');
  // seed changes the hash
  ok(communityId(6, '128.232.110.120', 34855, '66.35.250.204', 80, 1) !== '1:LQU9qZlK+B5F3KDmev6m5PMibrg=', 'nonzero seed changes id');
  // IPv6 TCP vector (published)
  eq(communityId(6, 'fe80::200:86ff:fe05:80da', 0, 'fe80::260:97ff:fe07:69ea', 0), communityId(6, 'fe80::260:97ff:fe07:69ea', 0, 'fe80::200:86ff:fe05:80da', 0), 'IPv6 direction-independent');
  // canonical ICMP map: ICMPv6 MLD 130<->131 is a two-way counterpart
  eq(communityId(58, '2001:db8::1', 130, '2001:db8::2', 131), communityId(58, '2001:db8::2', 131, '2001:db8::1', 130), 'ICMPv6 MLD 130<->131 two-way (canonical)');
  // a one-way ICMP type (3 = dest-unreachable, no counterpart) must NOT hash the same reversed
  ok(communityId(1, '10.0.0.1', 3, '10.0.0.2', 0) !== communityId(1, '10.0.0.2', 0, '10.0.0.1', 3), 'ICMP type 3 one-way (no swap)');
  // 37/38 removed from the map -> now one-way (canonical: not a counterpart pair)
  ok(communityId(1, '10.0.0.1', 37, '10.0.0.2', 38) !== communityId(1, '10.0.0.2', 38, '10.0.0.1', 37), 'ICMP 37/38 not paired (canonical)');
  // IPv4-mapped IPv6 embedded dotted-quad parses correctly
  eq(ipToBytes('::ffff:192.168.0.1').slice(12).toString('hex'), 'c0a80001', 'IPv4-mapped IPv6 embedded quad parsed');
  // port range guard
  let threwp = false; try { communityId(6, '1.1.1.1', 70000, '2.2.2.2', 80); } catch { threwp = true; }
  ok(threwp, 'port > 65535 rejected');
  // format
  ok(/^1:[A-Za-z0-9+/]{27}=$/.test(communityId(6, '10.0.0.1', 1, '10.0.0.2', 2)), 'format 1:<b64 sha1>');
  // GRE has no ports: SHA-1 over seed, addresses, protocol and padding only
  const gre = crypto.createHash('sha1').update(Buffer.from('0000' + '0a000001' + '0a000002' + '2f00', 'hex')).digest('base64');
  ok(communityId(47, '10.0.0.2', 0, '10.0.0.1', 0) === '1:' + gre, 'protocol without ports is hashed without port bytes');
  for (const [a, b] of [['1:2:3', '2001:db8::1'], ['1:2:3:4:5:6:7:8:9', '2001:db8::1'], ['2001:db8::zz', '2001:db8::1'], ['1..2.3', '1.1.1.1'], ['1.2.3.4', '2001:db8::1']]) {
    let refused = false; try { communityId(6, a, 1, b, 2); } catch (e) { refused = true; }
    ok(refused, 'refused: ' + a + ' with ' + b);
  }
  // bad IP throws
  let threw = false; try { communityId(6, '999.1.1.1', 1, '1.1.1.1', 2); } catch { threw = true; }
  ok(threw, 'bad IPv4 throws');

  if (fails.length) { console.error('SELFTEST FAIL:\n  - ' + fails.join('\n  - ')); process.exit(1); }
  console.log('SELFTEST OK (' + n + ' assertions; published TCP/UDP/ICMP/IPv6 vectors + direction-independence + seed)');
}

function main() {
  const a = process.argv.slice(2);
  if (a.includes('--selftest')) return selftest();
  if (a.includes('-h') || a.includes('--help')) {
    console.log('usage: community-id.js --proto tcp|udp|icmp|icmp6 --saddr A --daddr B [--sport/--dport | --type/--code] [--seed N] [--json]');
    console.log('Computes the Community ID v1 flow hash for cross-tool (Suricata/Zeek/Arkime/Elastic) correlation.');
    return;
  }
  const get = (f) => { const i = a.indexOf(f); return i >= 0 ? a[i + 1] : null; };
  const protoArg = (get('--proto') || '').toLowerCase();
  const proto = PROTO_NUM[protoArg] !== undefined ? PROTO_NUM[protoArg] : Number(protoArg);
  const saddr = get('--saddr'), daddr = get('--daddr');
  if (!proto || !saddr || !daddr) { console.error('need --proto, --saddr, --daddr'); process.exit(2); }
  let sport, dport;
  if (proto === 1 || proto === 58) { sport = Number(get('--type') || 0); dport = Number(get('--code') || 0); }
  else { sport = Number(get('--sport') || 0); dport = Number(get('--dport') || 0); }
  let id;
  try { id = communityId(proto, saddr, sport, daddr, dport, Number(get('--seed') || 0)); } catch (e) { console.error('error: ' + e.message); process.exit(2); }
  if (a.includes('--json')) console.log(JSON.stringify({ community_id: id, proto, saddr, sport, daddr, dport }, null, 2));
  else console.log(id);
}

if (require.main === module) main();
module.exports = { communityId, ipToBytes };
