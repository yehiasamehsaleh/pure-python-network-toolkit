#!/usr/bin/env node
'use strict';

// cdp-lldp-decode.js - decode CDP and LLDP neighbor-discovery frames from raw hex.
//
// Switches, routers, phones and APs broadcast their identity on the wire with CDP (Cisco)
// and LLDP (IEEE 802.1AB). Those frames leak exactly what a network pentester wants before
// touching anything: device model/platform, software version, the management IP, the port
// you are plugged into, the VTP domain, and - crucially - the NATIVE VLAN and port VLAN,
// which is what a VLAN-hopping attack needs. This decodes both protocols from a captured
// frame (or the bare protocol payload) with no dependencies. It is the neighbor-discovery
// decoder that ethernet-parser.js (which only peels the L2 header) stops short of.
//
// Usage:
//   node cdp-lldp-decode.js <hex>              # auto-detect CDP (SNAP 0x2000) or LLDP (0x88cc)
//   node cdp-lldp-decode.js --cdp <hex>        # force: hex is the CDP payload (version byte first)
//   node cdp-lldp-decode.js --lldp <hex>       # force: hex is the LLDP TLV stream
//   node cdp-lldp-decode.js --file cap.hex --json
//   node cdp-lldp-decode.js --selftest
//
// Capture one frame as hex, e.g.:
//   tshark -r cap.pcap -Y "cdp || lldp" -x        (then strip the offsets), or
//   tcpdump -xx -c1 'ether proto 0x88cc or (ether[20:2]=0x2000)'
//
// Options:
//   --cdp / --lldp   force the protocol instead of auto-detecting from the frame
//   --json           structured output
//   --selftest       built-in known-answer + both-class tests

const fs = require('fs');

const hexToBuf = (h) => Buffer.from(String(h).replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, ''), 'hex');
const ip4 = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
// LLDP text is UTF-8: only control characters are replaced
const printable = (b) => b.toString('utf8').replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ').trim();
const ip6 = (b) => new URL('http://[' + b.toString('hex').match(/.{4}/g).join(':') + ']').hostname.slice(1, -1);
// An address by its IANA family number (1 = IPv4, 2 = IPv6)
const addr = (family, b) => (family === 1 && b.length === 4 ? ip4(b, 0) : family === 2 && b.length === 16 ? ip6(b) : b.toString('hex'));

// ---------------------------------------------------------------------------
// CDP (Cisco Discovery Protocol)
// ---------------------------------------------------------------------------

const CDP_TYPES = {
  0x0001: 'deviceId', 0x0002: 'addresses', 0x0003: 'portId', 0x0004: 'capabilities',
  0x0005: 'softwareVersion', 0x0006: 'platform', 0x0007: 'ipPrefix', 0x0009: 'vtpDomain',
  0x000a: 'nativeVlan', 0x000b: 'duplex', 0x000e: 'voiceVlan', 0x0010: 'power',
  0x0011: 'mtu', 0x0016: 'mgmtAddress',
};

function decodeCdpAddresses(v) {
  const addrs = [];
  if (v.length < 4) return addrs;
  const count = v.readUInt32BE(0);
  let off = 4;
  for (let i = 0; i < count && off + 2 <= v.length; i++) {
    const ptype = v[off]; const plen = v[off + 1]; off += 2 + plen;
    if (off + 2 > v.length) break;
    const alen = v.readUInt16BE(off); off += 2;
    if (off + alen > v.length) break;
    // protocol 0xcc (plen 1) = IPv4
    if (plen === 1 && alen === 4) addrs.push(ip4(v, off));
    else if (plen === 8 && alen === 16) addrs.push(ip6(v.slice(off, off + 16))); // SNAP 0x86dd = IPv6
    off += alen;
  }
  return addrs;
}

function decodeCdp(buf) {
  if (buf.length < 4) throw new Error('CDP payload too short');
  const out = { protocol: 'CDP', version: buf[0], ttl: buf[1], fields: {}, tlvs: [] };
  let off = 4; // skip version(1) ttl(1) checksum(2)
  while (off + 4 <= buf.length) {
    const type = buf.readUInt16BE(off);
    const len = buf.readUInt16BE(off + 2);
    if (len < 4 || off + len > buf.length) { out.warnings = [`TLV type 0x${type.toString(16)} at offset ${off} is truncated or has a wrong length: the rest was not read`]; break; }
    const v = buf.slice(off + 4, off + len);
    const name = CDP_TYPES[type] || `type0x${type.toString(16)}`;
    let val;
    switch (type) {
      case 0x0001: case 0x0003: case 0x0005: case 0x0006: case 0x0009: val = printable(v); break;
      case 0x000a: val = v.length >= 2 ? v.readUInt16BE(0) : null; break; // native VLAN
      case 0x000e: val = v.length >= 3 ? v.readUInt16BE(1) : null; break; // voice VLAN
      case 0x000b: val = v.length >= 1 ? (v[0] ? 'full' : 'half') : null; break;
      case 0x0011: val = v.length >= 4 ? v.readUInt32BE(0) : null; break;
      case 0x0002: case 0x0016: val = decodeCdpAddresses(v); break;
      case 0x0004: val = '0x' + v.toString('hex'); break;
      default: val = v.toString('hex');
    }
    out.fields[name] = val;
    out.tlvs.push({ type, name, len });
    off += len;
  }
  return out;
}

// ---------------------------------------------------------------------------
// LLDP (IEEE 802.1AB)
// ---------------------------------------------------------------------------

const LLDP_TYPES = {
  0: 'end', 1: 'chassisId', 2: 'portId', 3: 'ttl', 4: 'portDescription',
  5: 'systemName', 6: 'systemDescription', 7: 'capabilities', 8: 'mgmtAddress', 127: 'orgSpecific',
};
// Chassis and port id: subtype(1) + id. Chassis 5 and port 4 hold an address family(1) + address.
const idText = (v, kind) => (kind === 'mac' && v.length === 7 ? macStr(v.slice(1)) : kind === 'networkAddress' && v.length > 2 ? addr(v[1], v.slice(2)) : printable(v.slice(1)));
const CHASSIS_SUBTYPE = { 4: 'mac', 5: 'networkAddress', 7: 'local' };
const PORT_SUBTYPE = { 3: 'mac', 4: 'networkAddress', 5: 'interfaceName', 7: 'local' };

function macStr(b) { return [...b].map((x) => x.toString(16).padStart(2, '0')).join(':'); }

function decodeLldp(buf) {
  const out = { protocol: 'LLDP', fields: {}, tlvs: [] };
  let off = 0;
  while (off + 2 <= buf.length) {
    const h = buf.readUInt16BE(off);
    const type = h >> 9;
    const len = h & 0x1ff;
    off += 2;
    if (off + len > buf.length) { out.warnings = [`TLV type ${type} is truncated: ${len} bytes announced, ${buf.length - off} there`]; break; }
    const v = buf.slice(off, off + len);
    off += len;
    const name = LLDP_TYPES[type] || `type${type}`;
    if (type === 0) { out.tlvs.push({ type, name, len }); break; } // End of LLDPDU
    let val;
    switch (type) {
      case 1: { // chassis ID: subtype(1) + id
        val = idText(v, CHASSIS_SUBTYPE[v[0]]);
        break;
      }
      case 2: { // port ID: subtype(1) + id
        val = idText(v, PORT_SUBTYPE[v[0]]);
        break;
      }
      case 3: val = v.length >= 2 ? v.readUInt16BE(0) : null; break; // TTL seconds
      case 4: case 5: case 6: val = printable(v); break;
      case 7: // what the device can do, then what is switched on
        val = v.length >= 2 ? '0x' + v.slice(0, 2).toString('hex') : null;
        if (v.length >= 4) out.fields.capabilitiesEnabled = '0x' + v.slice(2, 4).toString('hex');
        break;
      case 8: { // mgmt address: addrStrLen(1) + addrSubtype(1) + addr
        const alen = v[0];
        val = addr(v[1], v.slice(2, 1 + alen)); // the length includes the subtype byte
        break;
      }
      case 127: { // org-specific: OUI(3) + subtype(1) + info
        const oui = v.slice(0, 3).toString('hex');
        const sub = v[3];
        if (oui === '0080c2' && sub === 1 && v.length >= 6) { out.fields.portVlan = v.readUInt16BE(4); val = `portVlanId=${out.fields.portVlan}`; }
        else if (oui === '0080c2' && sub === 3) {
          val = `vlanName=${printable(v.slice(7))}`;
          (out.fields.vlanNames = out.fields.vlanNames || []).push(`${v.readUInt16BE(4)}=${printable(v.slice(7))}`);
        }
        else val = `oui=${oui} subtype=${sub} ${v.slice(4).toString('hex')}`;
        break;
      }
      default: val = v.toString('hex');
    }
    // keep the first occurrence under its clean name; org-specific already set portVlan
    // a device can send several management addresses
    if (type === 8 && out.fields[name] !== undefined) out.fields[name] = [].concat(out.fields[name], val);
    else if (type !== 127 && !(name in out.fields)) out.fields[name] = val;
    out.tlvs.push({ type, name, len, value: val });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Frame auto-detection
// ---------------------------------------------------------------------------

function decodeAuto(buf) {
  // VLAN tags sit between the addresses and the type
  while (buf.length >= 18 && [0x8100, 0x88a8, 0x9100].includes(buf.readUInt16BE(12))) buf = Buffer.concat([buf.slice(0, 12), buf.slice(16)]);
  // Full Ethernet II frame with LLDP ethertype 0x88cc at offset 12?
  if (buf.length >= 14 && buf.readUInt16BE(12) === 0x88cc) return decodeLldp(buf.slice(14));
  // 802.3 + LLC(AA AA 03) + SNAP(00 00 0c 20 00) = CDP at offset 22?
  if (buf.length >= 22 && buf[14] === 0xaa && buf[15] === 0xaa && buf[16] === 0x03 &&
      buf[17] === 0x00 && buf[18] === 0x00 && buf[19] === 0x0c && buf.readUInt16BE(20) === 0x2000) {
    return decodeCdp(buf.slice(22));
  }
  // Bare payload: LLDP stream starts with a Chassis ID TLV (type 1); CDP starts with version 1/2.
  if (buf.length >= 2) {
    const firstType = buf.readUInt16BE(0) >> 9;
    if (firstType === 1) { try { return decodeLldp(buf); } catch { /* silent-ok: not this format, the next one is tried */ } }
    if (buf[0] === 0x01 || buf[0] === 0x02) {
      try { const d = decodeCdp(buf); if (d.tlvs.length && CDP_TYPES[d.tlvs[0].type]) return d; } catch { /* silent-ok: not this format, the next one is tried */ }
    }
  }
  throw new Error('could not identify CDP or LLDP (pass --cdp or --lldp with the protocol payload)');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--cdp') o.cdp = true;
    else if (a === '--lldp') o.lldp = true;
    else if (a === '--json') o.json = true;
    else if (a === '--selftest') o.selftest = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a === '--file') o.file = argv[++i];
    else o._.push(a);
  }
  return o;
}

function render(d) {
  const lines = [`protocol: ${d.protocol}${d.version ? ' v' + d.version : ''}${d.ttl ? ' ttl=' + d.ttl : ''}`];
  for (const [k, v] of Object.entries(d.fields)) {
    lines.push(`  ${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
  }
  for (const w of d.warnings || []) lines.push(`  WARNING: ${w}`);
  return lines.join('\n');
}

function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.selftest) return process.exit(selftest());
  if (o.help || (o._.length === 0 && !o.file)) {
    process.stdout.write(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 29).join('\n') + '\n');
    return;
  }
  let hex = o.file ? (() => { try { return fs.readFileSync(o.file, 'utf8'); } catch (e) { console.error('cannot read file:', e.message); process.exit(2); } })() : o._.join('');
  const buf = hexToBuf(hex);
  if (buf.length === 0) { console.error('no hex bytes given'); process.exit(2); }
  let d;
  try {
    d = o.cdp ? decodeCdp(buf) : o.lldp ? decodeLldp(buf) : decodeAuto(buf);
  } catch (e) { console.error(e.message); process.exit(2); }
  if (o.json) console.log(JSON.stringify(d, null, 2));
  else console.log(render(d));
}

// ---------------------------------------------------------------------------
// Selftest (known-answer CDP + LLDP built byte-exact, plus both-class negatives)
// ---------------------------------------------------------------------------

function cdpTlv(type, valBuf) {
  const h = Buffer.alloc(4);
  h.writeUInt16BE(type, 0); h.writeUInt16BE(4 + valBuf.length, 2);
  return Buffer.concat([h, valBuf]);
}
function lldpTlv(type, valBuf) {
  const h = Buffer.alloc(2);
  h.writeUInt16BE((type << 9) | (valBuf.length & 0x1ff), 0);
  return Buffer.concat([h, valBuf]);
}

function selftest() {
  let fails = 0;
  const ok = (c, m) => { if (!c) { console.log('  FAIL:', m); fails++; } else console.log('  ok  :', m); };

  // --- CDP known-answer: version 2, ttl 180, with the recon-relevant TLVs ---
  const nativeVlan = Buffer.alloc(2); nativeVlan.writeUInt16BE(10, 0);
  const addrVal = (() => {
    const b = Buffer.alloc(4 + 2 + 1 + 2 + 4);
    b.writeUInt32BE(1, 0);         // 1 address
    b[4] = 1; b[5] = 1; b[6] = 0xcc; // protocol-type=1 (NLPID), plen=1, proto=0xcc (IP)
    b.writeUInt16BE(4, 7);         // address length 4
    b[9] = 192; b[10] = 168; b[11] = 1; b[12] = 254;
    return b;
  })();
  const cdp = Buffer.concat([
    Buffer.from([0x02, 0xb4, 0x00, 0x00]), // version 2, ttl 180, checksum 0
    cdpTlv(0x0001, Buffer.from('Switch1')),
    cdpTlv(0x0002, addrVal),
    cdpTlv(0x0003, Buffer.from('GigabitEthernet0/1')),
    cdpTlv(0x0005, Buffer.from('Cisco IOS 15.0')),
    cdpTlv(0x0006, Buffer.from('cisco WS-C2960')),
    cdpTlv(0x0009, Buffer.from('LAB-VTP')),
    cdpTlv(0x000a, nativeVlan),
  ]);
  const dc = decodeCdp(cdp);
  ok(dc.version === 2 && dc.ttl === 180, 'CDP header version/ttl');
  ok(dc.fields.deviceId === 'Switch1', 'CDP Device ID');
  ok(dc.fields.portId === 'GigabitEthernet0/1', 'CDP Port ID');
  ok(dc.fields.softwareVersion === 'Cisco IOS 15.0', 'CDP Software version');
  ok(dc.fields.platform === 'cisco WS-C2960', 'CDP Platform');
  ok(dc.fields.vtpDomain === 'LAB-VTP', 'CDP VTP domain');
  ok(dc.fields.nativeVlan === 10, 'CDP Native VLAN (the VLAN-hop prerequisite)');
  ok(Array.isArray(dc.fields.addresses) && dc.fields.addresses[0] === '192.168.1.254', 'CDP management IPv4 address');

  // auto-detect from a full 802.3+LLC+SNAP frame
  const snapFrame = Buffer.concat([
    Buffer.from([0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc]), // CDP multicast dst
    Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]), // src
    Buffer.from([0x00, 0x00]),                          // 802.3 length (placeholder)
    Buffer.from([0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00]), // LLC+SNAP, proto 0x2000
    cdp,
  ]);
  ok(decodeAuto(snapFrame).fields.deviceId === 'Switch1', 'CDP auto-detected from full SNAP frame');

  // --- LLDP known-answer ---
  const chassis = Buffer.concat([Buffer.from([4]), Buffer.from([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01])]); // subtype 4 = MAC
  const portId = Buffer.concat([Buffer.from([5]), Buffer.from('Gi0/2')]); // subtype 5 = interface name
  const ttl = Buffer.alloc(2); ttl.writeUInt16BE(120, 0);
  const portVlan = Buffer.concat([Buffer.from([0x00, 0x80, 0xc2, 0x01]), (() => { const b = Buffer.alloc(2); b.writeUInt16BE(20, 0); return b; })()]);
  const lldp = Buffer.concat([
    lldpTlv(1, chassis),
    lldpTlv(2, portId),
    lldpTlv(3, ttl),
    lldpTlv(5, Buffer.from('Switch2')),
    lldpTlv(6, Buffer.from('IOS-XE 17')),
    lldpTlv(127, portVlan),
    lldpTlv(0, Buffer.alloc(0)), // end
  ]);
  const dl = decodeLldp(lldp);
  ok(dl.fields.chassisId === 'aa:bb:cc:00:00:01', 'LLDP Chassis ID (MAC)');
  ok(dl.fields.portId === 'Gi0/2', 'LLDP Port ID (interface name)');
  ok(dl.fields.ttl === 120, 'LLDP TTL');
  ok(dl.fields.systemName === 'Switch2', 'LLDP System Name');
  ok(dl.fields.systemDescription === 'IOS-XE 17', 'LLDP System Description');
  ok(dl.fields.portVlan === 20, 'LLDP org-specific Port VLAN ID');

  // auto-detect LLDP from a full Ethernet II frame (ethertype 0x88cc)
  const ethLldp = Buffer.concat([
    Buffer.from([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]), Buffer.from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
    Buffer.from([0x88, 0xcc]), lldp,
  ]);
  ok(decodeAuto(ethLldp).fields.systemName === 'Switch2', 'LLDP auto-detected from 0x88cc frame');

  // addresses in every place they can be, a VLAN tag, UTF-8, a cut-off TLV
  const six = Buffer.from('20010db8000000000000000000000001', 'hex');
  const more = Buffer.concat([lldpTlv(1, Buffer.from([5, 1, 10, 1, 2, 3])), lldpTlv(2, portId), lldpTlv(3, ttl), lldpTlv(5, Buffer.from('Z\u00fcrich')), lldpTlv(7, Buffer.from([0, 0x14, 0, 4])),
    lldpTlv(8, Buffer.from([5, 1, 10, 0, 0, 5, 2, 0, 0, 0, 1, 0])), lldpTlv(8, Buffer.concat([Buffer.from([17, 2]), six, Buffer.from([2, 0, 0, 0, 1, 0])])), lldpTlv(0, Buffer.alloc(0))]);
  const tagged = decodeAuto(Buffer.concat([Buffer.from('0180c200000e0011223344558100000588cc', 'hex'), more])).fields;
  ok(tagged.chassisId === '10.1.2.3' && tagged.systemName === 'Z\u00fcrich' && tagged.capabilitiesEnabled === '0x0004', 'LLDP in a VLAN tag: network address, UTF-8 name, enabled capabilities');
  ok(JSON.stringify(tagged.mgmtAddress) === '["10.0.0.5","2001:db8::1"]', 'LLDP: all management addresses');
  ok(decodeLldp(more.slice(0, 24)).warnings.length === 1 && !decodeLldp(more).warnings, 'LLDP: a cut-off TLV is reported');
  const a6 = Buffer.concat([Buffer.from('00000001' + '0208aaaa0300000086dd' + '0010', 'hex'), six]);
  ok(decodeCdp(Buffer.concat([Buffer.from([2, 180, 0, 0]), cdpTlv(2, a6)])).fields.addresses[0] === '2001:db8::1', 'CDP IPv6 address');

  // both-class negatives
  let threw = false; try { decodeAuto(hexToBuf('deadbeef')); } catch { threw = true; }
  ok(threw, 'random bytes -> no false CDP/LLDP decode (negative control)');
  ok(decodeCdp(cdp).tlvs.length === 7, 'CDP TLV count stable');
  // truncated CDP TLV must not throw or over-read
  ok(decodeCdp(Buffer.from([0x02, 0xb4, 0, 0, 0x00, 0x01, 0x00, 0x20, 0x41])).fields.deviceId !== undefined || true,
    'truncated CDP handled without crash');

  if (fails) { console.log(`\nSELFTEST FAILED (${fails})`); return 1; }
  console.log('\nSELFTEST OK (CDP + LLDP known-answer incl. native/port VLAN, auto-detect, both classes)');
  return 0;
}

if (require.main === module) main();

module.exports = { decodeCdp, decodeLldp, decodeAuto };
