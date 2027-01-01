#!/usr/bin/env node
'use strict';

/*
 * mac-eui64.js - Layer-2 MAC + IPv6 interface-identifier address toolkit.
 *
 * Deterministic byte-math over Ethernet MAC-48 and IPv6 addresses. Covers the
 * address derivations that recon, forensic and spoof-detection work needs but
 * that a subnet/CIDR calculator does not: the I/G and U/L bit classification of
 * a MAC, modified-EUI-64 interface identifiers (RFC 4291 App. A), link-local
 * synthesis, solicited-node multicast (RFC 4291 2.7.1), the IPv6-multicast ->
 * Ethernet 33:33 mapping (RFC 2464 7), and recovery of the NIC MAC embedded in
 * an EUI-64 IPv6 address (a deanonymization / device-fingerprint signal).
 *
 * Absolute: mac-eui64.js
 * Relative: tools/mac-eui64.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline.
 *
 * Modes (first arg):
 *   mac <addr>            classify a MAC: canonical form, unicast/multicast
 *                         (I/G bit), universal/local (U/L bit), broadcast, OUI,
 *                         NIC, and well-known-prefix notes.
 *   eui64 <mac>           MAC -> modified-EUI-64 interface id + fe80:: link-local.
 *   solicited <ipv6>      unicast/anycast IPv6 -> solicited-node multicast
 *                         ff02::1:ffXX:XXXX + its 33:33:ff:XX:XX:XX Ethernet MAC.
 *   mcast-mac <ipv6mc>    IPv6 multicast (ff00::/8) -> 33:33 Ethernet MAC.
 *   ipv6 <addr>           classify IPv6 scope/type; if the interface id is
 *                         EUI-64 (ff:fe in the middle) recover the embedded MAC.
 *   --selftest            known-answer + both-class checks (exit 0 ok / 1 fail).
 *   --json                with any mode, emit the result object as JSON.
 *
 * MAC inputs accepted: aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff (Cisco),
 * aabbccddeeff, and space-separated; case-insensitive.
 */

// --------------------------- MAC helpers ---------------------------

// Parse any accepted MAC spelling to an array of 6 byte values (0..255).
function parseMac(s) {
  if (typeof s !== 'string') throw new Error('MAC must be a string');
  const hex = s.trim().toLowerCase().replace(/[:\-.\s]/g, '');
  if (!/^[0-9a-f]{12}$/.test(hex)) {
    throw new Error('bad MAC (need 48 bits / 12 hex digits): ' + s);
  }
  const b = [];
  for (let i = 0; i < 12; i += 2) b.push(parseInt(hex.slice(i, i + 2), 16));
  return b;
}

function macToStr(bytes) {
  return bytes.map((x) => x.toString(16).padStart(2, '0')).join(':');
}

// Well-known destination-MAC prefixes (purely informational notes).
function macPrefixNote(b) {
  const p3 = macToStr(b.slice(0, 3));
  if (b[0] === 0xff && b.every((x) => x === 0xff)) return 'broadcast (all stations)';
  if (p3 === '01:00:5e') return 'IPv4 multicast mapping (RFC 1112)';
  if (b[0] === 0x33 && b[1] === 0x33) return 'IPv6 multicast mapping (RFC 2464)';
  if (p3 === '01:80:c2') return 'IEEE 802.1 reserved (STP/LLDP/PAUSE)';
  if (p3 === '01:00:0c') return 'Cisco (CDP/VTP/PVST+)';
  return null;
}

function classifyMac(s) {
  const b = parseMac(s);
  const first = b[0];
  const igMulticast = (first & 0x01) === 0x01;   // least-significant bit of first octet
  const ulLocal = (first & 0x02) === 0x02;        // next bit: 1 = locally administered
  const broadcast = b.every((x) => x === 0xff);
  return {
    input: s,
    canonical: macToStr(b),
    cisco: b.slice(0, 2).map((x) => x.toString(16).padStart(2, '0')).join('') + '.' +
           b.slice(2, 4).map((x) => x.toString(16).padStart(2, '0')).join('') + '.' +
           b.slice(4, 6).map((x) => x.toString(16).padStart(2, '0')).join(''),
    cast: broadcast ? 'broadcast' : (igMulticast ? 'multicast' : 'unicast'),
    administration: ulLocal ? 'locally-administered' : 'universally-administered',
    // A universally-administered unicast MAC is burned-in (real OUI). A locally
    // administered one is set by software: a VM, a bonded interface, or a
    // randomized / spoofed address - a signal worth flagging in rogue-device
    // and MAC-randomization detection.
    spoofable_hint: (ulLocal && !igMulticast && !broadcast)
      ? 'locally-administered unicast: software-set (VM / randomized / spoofed), not a burned-in OUI'
      : null,
    oui: macToStr(b.slice(0, 3)),
    nic: macToStr(b.slice(3, 6)),
    ig_bit: igMulticast ? 1 : 0,
    ul_bit: ulLocal ? 1 : 0,
    note: macPrefixNote(b),
  };
}

// --------------------------- IPv6 helpers ---------------------------

// Parse an IPv6 literal to a 16-byte array. Accepts :: compression; rejects
// multiple "::", bad groups, and wrong length.
function parseV6(s) {
  if (typeof s !== 'string') throw new Error('IPv6 must be a string');
  let str = s.trim().toLowerCase();
  const v4 = str.match(/^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/); // last 32 bits written as IPv4
  if (v4) {
    const o = v4.slice(2).map(Number);
    if (o.some((x) => x > 255)) throw new Error('bad IPv4 part in IPv6: ' + s);
    str = v4[1] + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  if (str.indexOf('::') !== str.lastIndexOf('::')) {
    throw new Error('bad IPv6 (more than one "::"): ' + s);
  }
  let head, tail;
  if (str.includes('::')) {
    const [h, t] = str.split('::');
    head = h.length ? h.split(':') : [];
    tail = t.length ? t.split(':') : [];
  } else {
    head = str.split(':');
    tail = [];
  }
  if (head.length + tail.length > (str.includes('::') ? 7 : 8)) throw new Error('bad IPv6 (too many groups): ' + s);
  const groups = head.concat(Array(8 - head.length - tail.length).fill('0')).concat(tail);
  if (!str.includes('::') && groups.length !== 8) {
    throw new Error('bad IPv6 (need 8 groups or "::"): ' + s);
  }
  if (groups.length !== 8) throw new Error('bad IPv6 (wrong group count): ' + s);
  const bytes = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) throw new Error('bad IPv6 group "' + g + '": ' + s);
    const v = parseInt(g, 16);
    bytes.push((v >> 8) & 0xff, v & 0xff);
  }
  return bytes; // 16 bytes
}

function v6Groups(bytes) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push((bytes[i] << 8) | bytes[i + 1]);
  return g;
}

function v6Expand(bytes) {
  return v6Groups(bytes).map((x) => x.toString(16).padStart(4, '0')).join(':');
}

// RFC 5952 canonical compression: longest run of >=2 zero groups -> "::",
// leftmost on ties, lower-case, no leading zeros.
function v6Compress(bytes) {
  const g = v6Groups(bytes);
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (g[i] === 0) {
      if (curStart < 0) curStart = i;
      curLen++;
      if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
    } else { curStart = -1; curLen = 0; }
  }
  const parts = g.map((x) => x.toString(16));
  if (bestLen >= 2) {
    const before = parts.slice(0, bestStart).join(':');
    const after = parts.slice(bestStart + bestLen).join(':');
    return before + '::' + after;
  }
  return parts.join(':');
}

// --------------------------- EUI-64 ---------------------------

// MAC -> modified-EUI-64 interface identifier (8 bytes): insert ff:fe between
// OUI and NIC, then flip the U/L bit of the first byte (RFC 4291 Appendix A).
function macToEui64Bytes(macBytes) {
  const iid = [
    macBytes[0] ^ 0x02, macBytes[1], macBytes[2],
    0xff, 0xfe,
    macBytes[3], macBytes[4], macBytes[5],
  ];
  return iid;
}

function eui64(macStr) {
  const mac = parseMac(macStr);
  const iid = macToEui64Bytes(mac);
  const llBytes = [0xfe, 0x80, 0, 0, 0, 0, 0, 0].concat(iid);
  const iidGroups = [];
  for (let i = 0; i < 8; i += 2) {
    iidGroups.push(((iid[i] << 8) | iid[i + 1]).toString(16));
  }
  return {
    mac: macToStr(mac),
    ul_bit_flipped: true,
    interface_id: iidGroups.join(':'),
    link_local: v6Compress(llBytes),
  };
}

// --------------------------- solicited-node / multicast mapping ---------------------------

function solicitedNode(v6Str) {
  const b = parseV6(v6Str);
  // Solicited-node = ff02::1:ff + low-order 24 bits of the target address.
  const low = [b[13], b[14], b[15]];
  const snBytes = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, low[0], low[1], low[2]];
  return {
    address: v6Compress(b),
    solicited_node: v6Compress(snBytes),
    ethernet_mac: '33:33:ff:' + low.map((x) => x.toString(16).padStart(2, '0')).join(':'),
  };
}

// Any IPv6 multicast -> Ethernet MAC: 33:33 + low-order 32 bits (RFC 2464 7).
function multicastMac(v6Str) {
  const b = parseV6(v6Str);
  if (b[0] !== 0xff) throw new Error('not an IPv6 multicast address (must start ff00::/8): ' + v6Str);
  const low4 = [b[12], b[13], b[14], b[15]];
  return {
    address: v6Compress(b),
    ethernet_mac: '33:33:' + low4.map((x) => x.toString(16).padStart(2, '0')).join(':'),
  };
}

// --------------------------- IPv6 classification ---------------------------

function classifyV6(v6Str) {
  const b = parseV6(v6Str);
  const g = v6Groups(b);
  let type = 'global-unicast';
  const allZero = b.every((x) => x === 0);
  if (allZero) type = 'unspecified (::)';
  else if (b.slice(0, 15).every((x) => x === 0) && b[15] === 1) type = 'loopback (::1)';
  else if (b[0] === 0xff) type = 'multicast (ff00::/8)';
  else if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) type = 'link-local-unicast (fe80::/10)';
  else if ((b[0] & 0xfe) === 0xfc) type = 'unique-local (fc00::/7, ULA)';
  else if (g[0] === 0x2001 && g[1] === 0x0db8) type = 'documentation (2001:db8::/32)';
  else if (g[0] === 0x2002) type = '6to4 (2002::/16)';
  else if (g[0] === 0x0064 && g[1] === 0xff9b) type = 'NAT64 (64:ff9b::/96)';
  else if (b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) {
    type = 'IPv4-mapped (::ffff:0:0/96)';
  }

  // EUI-64 embedded-MAC recovery: a modified-EUI-64 interface id carries ff:fe
  // in the middle of its 8 bytes (iid bytes 3,4 == 0xff,0xfe). When present the
  // real NIC MAC can be reconstructed, which deanonymizes the host.
  const iid = b.slice(8); // last 64 bits = interface identifier (8 bytes)
  const iidGroups = [];
  for (let i = 0; i < 8; i += 2) iidGroups.push(((iid[i] << 8) | iid[i + 1]).toString(16));
  let embedded_mac = null;
  if (iid[3] === 0xff && iid[4] === 0xfe) {
    const mac = [iid[0] ^ 0x02, iid[1], iid[2], iid[5], iid[6], iid[7]];
    embedded_mac = macToStr(mac);
  }
  const multicastScope = b[0] === 0xff ? (b[1] & 0x0f) : null;
  const scopeName = {
    1: 'interface-local', 2: 'link-local', 4: 'admin-local', 5: 'site-local',
    8: 'organization-local', 14: 'global',
  };
  return {
    input: v6Str,
    canonical: v6Compress(b),
    expanded: v6Expand(b),
    type,
    multicast_scope: multicastScope === null ? null : (scopeName[multicastScope] || ('0x' + multicastScope.toString(16))),
    interface_id: iidGroups.join(':'),
    eui64_embedded: embedded_mac !== null,
    embedded_mac,
    deanon_note: embedded_mac
      ? 'interface id is modified-EUI-64: the NIC MAC ' + embedded_mac +
        ' (OUI ' + embedded_mac.slice(0, 8) + ') is recoverable from this address'
      : null,
  };
}

// --------------------------- selftest ---------------------------

function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) { pass++; } else { fail++; console.error('FAIL: ' + name); } };
  const throws = (name, fn) => { let t = false; try { fn(); } catch (e) { t = true; } ok(name, t); };

  // ---- MAC classification (both classes: valid variants + rejects) ----
  const m = classifyMac('2C:54:91:88:C9:E3');
  ok('mac canonical', m.canonical === '2c:54:91:88:c9:e3');
  ok('mac unicast', m.cast === 'unicast');
  ok('mac universal', m.administration === 'universally-administered');
  ok('mac oui', m.oui === '2c:54:91' && m.nic === '88:c9:e3');
  ok('mac no false spoof hint', m.spoofable_hint === null);
  ok('mac hyphen form', classifyMac('2c-54-91-88-c9-e3').canonical === '2c:54:91:88:c9:e3');
  ok('mac cisco-dotted form', classifyMac('2c54.9188.c9e3').canonical === '2c:54:91:88:c9:e3');
  ok('mac bare form', classifyMac('2c549188c9e3').canonical === '2c:54:91:88:c9:e3');

  const bc = classifyMac('ff:ff:ff:ff:ff:ff');
  ok('mac broadcast', bc.cast === 'broadcast' && bc.ig_bit === 1 && bc.ul_bit === 1);
  ok('mac broadcast note', bc.note === 'broadcast (all stations)');

  const mc = classifyMac('33:33:00:00:00:01');
  ok('mac multicast ig', mc.cast === 'multicast' && mc.ig_bit === 1);
  ok('mac v6-mcast note', /IPv6 multicast/.test(mc.note));

  const la = classifyMac('02:0c:29:0c:47:d5');
  ok('mac locally-administered', la.administration === 'locally-administered' && la.ul_bit === 1);
  ok('mac spoof hint fires', la.spoofable_hint !== null);

  const v4mc = classifyMac('01:00:5e:7f:00:01');
  ok('mac v4-mcast note', /IPv4 multicast/.test(v4mc.note));

  // clean negative controls: malformed MACs must throw, not classify
  throws('mac reject short', () => parseMac('2c:54:91:88:c9'));
  throws('mac reject nonhex', () => parseMac('zz:54:91:88:c9:e3'));
  throws('mac reject long', () => parseMac('2c:54:91:88:c9:e3:11'));

  // ---- EUI-64 (RFC 4291 App. A): flip U/L, insert ff:fe ----
  const e = eui64('00:0c:29:0c:47:d5');
  ok('eui64 iid', e.interface_id === '20c:29ff:fe0c:47d5');
  ok('eui64 link-local', e.link_local === 'fe80::20c:29ff:fe0c:47d5');
  const e2 = eui64('34:56:78:9a:bc:de'); // 0x34 -> flip 0x02 -> 0x36
  ok('eui64 iid2', e2.interface_id === '3656:78ff:fe9a:bcde');
  ok('eui64 link-local2', e2.link_local === 'fe80::3656:78ff:fe9a:bcde');

  // ---- solicited-node multicast (RFC 4291 2.7.1) + 33:33 MAC ----
  const sn = solicitedNode('2001:db8::2aa:ff:fe28:9c5a');
  ok('solicited addr', sn.solicited_node === 'ff02::1:ff28:9c5a');
  ok('solicited mac', sn.ethernet_mac === '33:33:ff:28:9c:5a');
  const sn2 = solicitedNode('fe80::20c:29ff:fe0c:47d5');
  ok('solicited addr2', sn2.solicited_node === 'ff02::1:ff0c:47d5');
  ok('solicited mac2', sn2.ethernet_mac === '33:33:ff:0c:47:d5');

  // ---- IPv6 multicast -> Ethernet MAC (RFC 2464) ----
  ok('mcast all-nodes', multicastMac('ff02::1').ethernet_mac === '33:33:00:00:00:01');
  ok('mcast all-routers', multicastMac('ff02::2').ethernet_mac === '33:33:00:00:00:02');
  ok('mcast solicited', multicastMac('ff02::1:ff28:9c5a').ethernet_mac === '33:33:ff:28:9c:5a');
  throws('mcast reject unicast', () => multicastMac('2001:db8::1'));

  // ---- IPv6 classification + EUI-64 deanon (both classes) ----
  const c1 = classifyV6('fe80::20c:29ff:fe0c:47d5');
  ok('v6 link-local type', c1.type === 'link-local-unicast (fe80::/10)');
  ok('v6 eui64 detected', c1.eui64_embedded === true);
  ok('v6 eui64 recovers MAC', c1.embedded_mac === '00:0c:29:0c:47:d5'); // round-trips eui64() above
  ok('v6 interface_id hex', c1.interface_id === '20c:29ff:fe0c:47d5');
  ok('v6 deanon note', /recoverable/.test(c1.deanon_note));

  const c2 = classifyV6('2001:db8::1'); // privacy/random-style, no ff:fe
  ok('v6 doc type', c2.type === 'documentation (2001:db8::/32)');
  ok('v6 no false eui64', c2.eui64_embedded === false && c2.embedded_mac === null);

  ok('v6 loopback', classifyV6('::1').type === 'loopback (::1)');
  ok('v6 unspecified', classifyV6('::').type === 'unspecified (::)');
  ok('v6 ula', classifyV6('fd12:3456::1').type === 'unique-local (fc00::/7, ULA)');
  ok('v6 multicast scope', classifyV6('ff02::1').multicast_scope === 'link-local');
  ok('v6 v4-mapped', classifyV6('::ffff:192.0.2.1'.replace('192.0.2.1', 'c000:201')).type === 'IPv4-mapped (::ffff:0:0/96)');

  // ---- compression round-trip (clean) ----
  ok('v6 compress', v6Compress(parseV6('2001:0db8:0000:0000:0000:0000:0000:0001')) === '2001:db8::1');
  ok('v6 expand', v6Expand(parseV6('fe80::1')) === 'fe80:0000:0000:0000:0000:0000:0000:0001');
  throws('v6 reject double-::', () => parseV6('2001::db8::1'));
  throws('v6 reject bad group', () => parseV6('2001:db8:zzzz::1'));

  ok('IPv4-mapped address', classifyV6('::ffff:1.2.3.4').type.startsWith('IPv4-mapped'));
  console.log((fail === 0 ? 'SELFTEST OK' : 'SELFTEST FAILED') + ' (' + pass + ' passed, ' + fail + ' failed)');
  return fail === 0 ? 0 : 1;
}

// --------------------------- CLI ---------------------------

function main(argv) {
  const args = argv.slice(2);
  const json = args.includes('--json');
  const rest = args.filter((a) => a !== '--json');
  const mode = rest[0];

  if (mode === '--selftest') { process.exit(selftest()); }

  let result;
  try {
    if (mode === 'mac') result = classifyMac(rest[1]);
    else if (mode === 'eui64') result = eui64(rest[1]);
    else if (mode === 'solicited') result = solicitedNode(rest[1]);
    else if (mode === 'mcast-mac') result = multicastMac(rest[1]);
    else if (mode === 'ipv6') result = classifyV6(rest[1]);
    else {
      console.error('usage: mac-eui64.js <mac|eui64|solicited|mcast-mac|ipv6> <addr> [--json]');
      console.error('       mac-eui64.js --selftest');
      process.exit(2);
    }
  } catch (e) {
    console.error('error: ' + e.message);
    process.exit(1);
  }

  if (json) { console.log(JSON.stringify(result, null, 2)); return; }
  for (const [k, v] of Object.entries(result)) {
    if (v === null || v === undefined) continue;
    console.log(k.padEnd(16) + ': ' + (Array.isArray(v) ? v.join(':') : v));
  }
}

if (require.main === module) main(process.argv);
module.exports = { parseMac, classifyMac, eui64, solicitedNode, multicastMac, classifyV6, parseV6, v6Compress, v6Expand };
