#!/usr/bin/env node
'use strict';

/*
 * vlan-tag-decode.js - 802.1Q / 802.1ad (QinQ) / VXLAN tag decoder with
 * double-tagging (VLAN-hopping) detection.
 *
 * A conversation/flow analyzer skips over VLAN tags to reach L3; this decodes
 * and reports them. It walks the 802.1Q tag stack of an Ethernet frame, reports
 * each tag's TPID / PCP / DEI / VID and the inner EtherType, and flags a stacked
 * (double-tagged) frame - the structure a double-tagging VLAN-hopping attack
 * uses to cross from the native VLAN into a target VLAN past a single switch.
 * Also classifies a VID against the reserved/normal/extended ranges and decodes
 * a VXLAN header (24-bit VNI), the L2-over-L3 overlay that replaces 12-bit VIDs
 * in multi-tenant fabrics.
 *
 * Absolute: vlan-tag-decode.js
 * Relative: tools/vlan-tag-decode.js
 * Runtime:  Node.js >= 14 (stdlib Buffer only, no dependencies). Offline.
 *
 * Modes (first arg):
 *   frame <hex>    decode an Ethernet frame's 802.1Q/QinQ tag stack + inner
 *                  EtherType; flags double_tagged (VLAN-hopping structure).
 *   tag <hex8>     decode one 4-byte 802.1Q tag (TPID+TCI = 8 hex digits).
 *   vxlan <hex16>  decode an 8-byte VXLAN header (flags + 24-bit VNI).
 *   vid <n>        classify a VLAN ID against reserved/normal/extended ranges.
 *   --selftest     known-answer + both-class checks (exit 0 ok / 1 fail).
 *   --json         emit the result object as JSON.
 *
 * Hex input may contain spaces/colons; case-insensitive.
 */

const TPID_8021Q = 0x8100;   // C-tag (customer)
const TPID_8021AD = 0x88a8;  // S-tag (service / QinQ outer)
const TPID_9100 = 0x9100;    // legacy QinQ
const VLAN_TPIDS = new Set([TPID_8021Q, TPID_8021AD, TPID_9100]);

function parseHex(s) {
  if (typeof s !== 'string') throw new Error('hex input must be a string');
  const h = s.trim().toLowerCase().replace(/[\s:]/g, '');
  if (h.length === 0 || h.length % 2 !== 0) throw new Error('hex must be an even number of digits: ' + s);
  if (!/^[0-9a-f]+$/.test(h)) throw new Error('non-hex characters in input: ' + s);
  return Buffer.from(h, 'hex');
}

function tpidName(tpid) {
  if (tpid === TPID_8021Q) return '802.1Q (C-tag 0x8100)';
  if (tpid === TPID_8021AD) return '802.1ad (S-tag 0x88a8)';
  if (tpid === TPID_9100) return 'legacy QinQ (0x9100)';
  return '0x' + tpid.toString(16).padStart(4, '0');
}

// Decode a 16-bit TCI into PCP (3b) / DEI (1b) / VID (12b).
function decodeTci(tci) {
  return {
    pcp: (tci >> 13) & 0x07,
    dei: (tci >> 12) & 0x01,
    vid: tci & 0x0fff,
  };
}

function classifyVid(vid) {
  if (vid < 0 || vid > 4095) throw new Error('VID out of range (0-4095): ' + vid);
  if (vid === 0) return 'reserved (0: priority-tagged, no VLAN)';
  if (vid === 1) return 'default VLAN (1: do not alter/delete)';
  if (vid >= 1002 && vid <= 1005) return 'reserved Token-Ring/FDDI (1002-1005)';
  if (vid === 4095) return 'reserved (4095)';
  if (vid >= 2 && vid <= 1001) return 'normal-range (2-1001, saved in vlan.dat)';
  return 'extended-range (1006-4094)';
}

// decode one 4-byte tag (TPID + TCI) from a buffer at offset off.
function decodeTagAt(buf, off) {
  const tpid = buf.readUInt16BE(off);
  const tci = buf.readUInt16BE(off + 2);
  const t = decodeTci(tci);
  return { tpid, tpid_name: tpidName(tpid), pcp: t.pcp, dei: t.dei, vid: t.vid, vid_class: classifyVid(t.vid) };
}

function decodeFrame(hex) {
  const b = parseHex(hex);
  if (b.length < 14) throw new Error('frame too short for an Ethernet header (14 bytes): ' + b.length + ' bytes');
  const dst = b.slice(0, 6).toString('hex').match(/../g).join(':');
  const src = b.slice(6, 12).toString('hex').match(/../g).join(':');
  let off = 12;
  let ethertype = b.readUInt16BE(off);
  const tags = [];
  while (VLAN_TPIDS.has(ethertype)) {
    if (off + 4 > b.length) throw new Error('truncated VLAN tag at offset ' + off);
    tags.push(decodeTagAt(b, off));
    off += 4;
    ethertype = b.readUInt16BE(off);
  }
  const innerEtherNames = { 0x0800: 'IPv4', 0x86dd: 'IPv6', 0x0806: 'ARP', 0x8847: 'MPLS' };
  return {
    dst_mac: dst,
    src_mac: src,
    tag_count: tags.length,
    tags,
    double_tagged: tags.length >= 2,
    vlan_hopping_hint: tags.length >= 2
      ? 'stacked 802.1Q tags (QinQ/double-tagging): legitimate for a provider S-tag, but the structure a double-tagging VLAN-hopping attack uses - verify the outer VID is not the trunk native VLAN'
      : null,
    inner_ethertype: '0x' + ethertype.toString(16).padStart(4, '0'),
    inner_protocol: innerEtherNames[ethertype] || 'unknown',
  };
}

function decodeSingleTag(hex) {
  const b = parseHex(hex);
  if (b.length !== 4) throw new Error('a single 802.1Q tag is 4 bytes / 8 hex digits, got ' + b.length + ' bytes');
  const tag = decodeTagAt(b, 0);
  if (!VLAN_TPIDS.has(tag.tpid)) {
    tag.warning = 'TPID ' + tag.tpid_name + ' is not a known VLAN TPID (expected 8100/88a8/9100)';
  }
  return tag;
}

function decodeVxlan(hex) {
  const b = parseHex(hex);
  if (b.length !== 8) throw new Error('a VXLAN header is 8 bytes / 16 hex digits, got ' + b.length + ' bytes');
  const flags = b[0];
  const iFlag = (flags & 0x08) === 0x08; // VXLAN I flag: VNI is valid
  const vni = (b[4] << 16) | (b[5] << 8) | b[6];
  return {
    flags: '0x' + flags.toString(16).padStart(2, '0'),
    i_flag: iFlag,
    vni,
    vni_valid: iFlag,
    note: iFlag ? null : 'I flag clear: VNI field should be ignored per RFC 7348',
  };
}

function selftest() {
  let pass = 0, fail = 0;
  const ok = (n, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + n); } };
  const throws = (n, fn) => { let t = false; try { fn(); } catch (e) { t = true; } ok(n, t); };

  // TCI for PCP=5, DEI=0, VID=10 -> (5<<13)|10 = 0xA00A
  // single-tagged IPv4 frame: dst + src + 8100 a00a 0800
  const single = 'ffffffffffff' + 'aabbccddeeff' + '8100a00a' + '0800';
  const f1 = decodeFrame(single);
  ok('single tag_count', f1.tag_count === 1);
  ok('single vid', f1.tags[0].vid === 10);
  ok('single pcp', f1.tags[0].pcp === 5 && f1.tags[0].dei === 0);
  ok('single tpid', f1.tags[0].tpid === 0x8100);
  ok('single not double', f1.double_tagged === false && f1.vlan_hopping_hint === null);
  ok('single inner ipv4', f1.inner_ethertype === '0x0800' && f1.inner_protocol === 'IPv4');
  ok('single macs', f1.dst_mac === 'ff:ff:ff:ff:ff:ff' && f1.src_mac === 'aa:bb:cc:dd:ee:ff');

  // double-tagged (QinQ): outer 88a8 VID 20, inner 8100 VID 30, then IPv6
  // TCI VID20 PCP0 = 0x0014 ; VID30 = 0x001e
  const dbl = '001122334455' + '66778899aabb' + '88a80014' + '8100001e' + '86dd';
  const f2 = decodeFrame(dbl);
  ok('double tag_count', f2.tag_count === 2);
  ok('double flagged', f2.double_tagged === true && /VLAN-hopping/.test(f2.vlan_hopping_hint));
  ok('double outer', f2.tags[0].tpid === 0x88a8 && f2.tags[0].vid === 20);
  ok('double inner tag', f2.tags[1].tpid === 0x8100 && f2.tags[1].vid === 30);
  ok('double inner proto', f2.inner_protocol === 'IPv6');

  // clean negative control: an untagged frame must report 0 tags, not a false VLAN
  const untagged = '001122334455' + '66778899aabb' + '0800' + 'deadbeef';
  const f3 = decodeFrame(untagged);
  ok('untagged 0 tags', f3.tag_count === 0 && f3.double_tagged === false);
  ok('untagged inner', f3.inner_protocol === 'IPv4');

  // single-tag decode
  const t = decodeSingleTag('8100a00a');
  ok('tag decode vid', t.vid === 10 && t.pcp === 5);
  ok('tag decode class', /normal-range/.test(t.vid_class));
  const tbad = decodeSingleTag('12340014'); // unknown TPID
  ok('tag unknown tpid warns', !!tbad.warning);

  // VID classification
  ok('vid 0', /reserved/.test(classifyVid(0)));
  ok('vid 1 default', /default/.test(classifyVid(1)));
  ok('vid 10 normal', /normal-range/.test(classifyVid(10)));
  ok('vid 1003 tokenring', /Token-Ring/.test(classifyVid(1003)));
  ok('vid 2000 extended', /extended-range/.test(classifyVid(2000)));
  ok('vid 4095 reserved', /reserved/.test(classifyVid(4095)));

  // VXLAN: flags 0x08 (I set), VNI 0x010203 = 66051
  const vx = decodeVxlan('0800000001020300');
  ok('vxlan vni', vx.vni === 66051 && vx.i_flag === true && vx.vni_valid === true);
  const vx0 = decodeVxlan('0000000000000a00'); // I flag clear
  ok('vxlan i-flag clear', vx0.i_flag === false && /ignored/.test(vx0.note));

  // reject malformed input (both-class: bad hex, short frame, wrong tag length)
  throws('reject odd hex', () => parseHex('abc'));
  throws('reject nonhex', () => parseHex('zz00'));
  throws('reject short frame', () => decodeFrame('aabbcc'));
  throws('reject wrong tag len', () => decodeSingleTag('8100'));
  throws('reject truncated tag', () => decodeFrame('001122334455667788990011' + '8100'));

  console.log((fail === 0 ? 'SELFTEST OK' : 'SELFTEST FAILED') + ' (' + pass + ' passed, ' + fail + ' failed)');
  return fail === 0 ? 0 : 1;
}

function main(argv) {
  const args = argv.slice(2);
  const json = args.includes('--json');
  const rest = args.filter((a) => a !== '--json');
  const mode = rest[0];
  if (mode === '--selftest') process.exit(selftest());

  let result;
  try {
    if (mode === 'frame') result = decodeFrame(rest[1]);
    else if (mode === 'tag') result = decodeSingleTag(rest[1]);
    else if (mode === 'vxlan') result = decodeVxlan(rest[1]);
    else if (mode === 'vid') result = { vid: Number(rest[1]), classification: classifyVid(Number(rest[1])) };
    else {
      console.error('usage: vlan-tag-decode.js <frame|tag|vxlan|vid> <value> [--json]');
      console.error('       vlan-tag-decode.js --selftest');
      process.exit(2);
    }
  } catch (e) {
    console.error('error: ' + e.message);
    process.exit(1);
  }
  if (json) { console.log(JSON.stringify(result, null, 2)); return; }
  console.log(JSON.stringify(result, null, 2));
}

if (require.main === module) main(process.argv);
module.exports = { decodeFrame, decodeSingleTag, decodeVxlan, classifyVid, decodeTci, parseHex };
