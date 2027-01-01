#!/usr/bin/env node
'use strict';

// pcapng-parser.js - Parse pcapng (PCAP Next Generation) capture files.
// Extracts packets from SHB/IDB/EPB/SPB block structure, supports credential
// extraction (SNMP community strings, HTTP Basic, FTP, TELNET, POP3, IMAP),
// Kerberos AS-REP/TGS-REP hash extraction, NTLMv2 challenge-response extraction,
// and OSPF MD5 authentication key extraction.
// Zero dependencies (Node.js stdlib only). For authorized forensic/CTF use.
//
// Absolute: pcapng-parser.js
// Relative: tools/pcapng-parser.js
//
// Usage:
//   node pcapng-parser.js <file.pcapng> [--packets] [--creds] [--kerberos] [--ntlm] [--ospf] [--snmp] [--json] [--selftest]

const fs = require('fs');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// pcapng block types
// ---------------------------------------------------------------------------
const BT_SHB = 0x0A0D0D0A; // Section Header Block
const BT_IDB = 0x00000001; // Interface Description Block
const BT_EPB = 0x00000006; // Enhanced Packet Block
const BT_SPB = 0x00000003; // Simple Packet Block
const BT_NRB = 0x00000004; // Name Resolution Block
const BT_ISB = 0x00000005; // Interface Statistics Block

const BYTE_ORDER_MAGIC = 0x1A2B3C4D;

// Protocol constants
const ETHERTYPE_IPV4 = 0x0800;
const ETHERTYPE_IPV6 = 0x86DD;
const ETHERTYPE_VLAN = 0x8100;
const IPPROTO_TCP = 6;
const IPPROTO_UDP = 17;
const IPPROTO_ICMP = 1;
const IPPROTO_OSPF = 89;

// ---------------------------------------------------------------------------
// pcapng parser
// ---------------------------------------------------------------------------
function parsePcapng(buf) {
  if (buf.length < 28) throw new Error('File too small for pcapng');
  const magic = buf.readUInt32LE(0);
  if (magic !== BT_SHB) throw new Error(`Not pcapng: bad SHB magic 0x${magic.toString(16)}`);

  // Determine byte order from the byte-order magic at offset 8 in the SHB
  const bom = buf.readUInt32LE(8);
  const le = bom === BYTE_ORDER_MAGIC;
  if (!le && buf.readUInt32BE(8) !== BYTE_ORDER_MAGIC) {
    throw new Error('Invalid byte-order magic in SHB');
  }

  const r32 = le ? (o) => buf.readUInt32LE(o) : (o) => buf.readUInt32BE(o);
  const r16 = le ? (o) => buf.readUInt16LE(o) : (o) => buf.readUInt16BE(o);

  const interfaces = []; // link types per interface
  const packets = [];
  let firstInterface = 0;
  let offset = 0;

  while (offset + 8 <= buf.length) {
    const blockType = r32(offset);
    const blockLen = r32(offset + 4);
    if (blockLen < 12 || offset + blockLen > buf.length) break;

    if (blockType === BT_SHB) {
      // Section Header Block: interfaces are numbered anew in each section
      firstInterface = interfaces.length;
    } else if (blockType === BT_IDB) {
      // Interface Description Block
      const linkType = r16(offset + 8);
      const snapLen = r32(offset + 12);
      interfaces.push({ linkType, snapLen });
    } else if (blockType === BT_EPB) {
      // Enhanced Packet Block
      const ifId = r32(offset + 8);
      const tsHigh = r32(offset + 12);
      const tsLow = r32(offset + 16);
      const capturedLen = r32(offset + 20);
      const origLen = r32(offset + 24);
      const dataStart = offset + 28;
      if (dataStart + capturedLen <= buf.length) {
        const data = buf.subarray(dataStart, dataStart + capturedLen);
        const itf = interfaces[firstInterface + ifId];
        const linkType = itf ? itf.linkType : 1;
        packets.push({ ifId, tsHigh, tsLow, capturedLen, origLen, data, linkType });
      }
    } else if (blockType === BT_SPB) {
      // Simple Packet Block
      const origLen = r32(offset + 8);
      const capturedLen = Math.min(origLen, blockLen - 16);
      const dataStart = offset + 12;
      if (dataStart + capturedLen <= buf.length) {
        const data = buf.subarray(dataStart, dataStart + capturedLen);
        const itf = interfaces[firstInterface];
        const linkType = itf ? itf.linkType : 1;
        packets.push({ ifId: 0, tsHigh: 0, tsLow: 0, capturedLen, origLen, data, linkType });
      }
    }

    // Advance to next block (block length must be 4-byte aligned)
    offset += Math.ceil(blockLen / 4) * 4;
  }

  return { interfaces, packets };
}

// ---------------------------------------------------------------------------
// Ethernet / IP / TCP / UDP parsing
// ---------------------------------------------------------------------------
function parseEthernet(data) {
  if (data.length < 14) return null;
  let offset = 12;
  let etherType = data.readUInt16BE(offset);
  offset += 2;

  // Handle VLAN tags
  while (etherType === ETHERTYPE_VLAN && offset + 4 <= data.length) {
    offset += 2; // skip VLAN TCI
    etherType = data.readUInt16BE(offset);
    offset += 2;
  }

  return { etherType, payload: data.subarray(offset) };
}

function parseIPv4(data) {
  if (data.length < 20) return null;
  const ihl = (data[0] & 0x0f) * 4;
  const totalLen = data.readUInt16BE(2);
  const proto = data[9];
  const src = `${data[12]}.${data[13]}.${data[14]}.${data[15]}`;
  const dst = `${data[16]}.${data[17]}.${data[18]}.${data[19]}`;
  const payload = data.subarray(ihl, totalLen >= ihl ? totalLen : data.length); // 0 = offloaded, unknown
  return { proto, src, dst, payload };
}

function parseTCP(data) {
  if (data.length < 20) return null;
  const srcPort = data.readUInt16BE(0);
  const dstPort = data.readUInt16BE(2);
  const seqNum = data.readUInt32BE(4);
  const dataOffset = ((data[12] >> 4) & 0x0f) * 4;
  const flags = data[13];
  const payload = data.subarray(dataOffset);
  return { srcPort, dstPort, seqNum, flags, payload };
}

function parseUDP(data) {
  if (data.length < 8) return null;
  const srcPort = data.readUInt16BE(0);
  const dstPort = data.readUInt16BE(2);
  const length = data.readUInt16BE(4);
  const payload = data.subarray(8, Math.min(length, data.length));
  return { srcPort, dstPort, length, payload };
}

// The IPv4 packet inside a captured frame, or null. Handles Ethernet with VLAN tags (1), raw IP (101, 12, 14, 228),
// Linux cooked (113, 276) and loopback (0, 108).
function unwrapLink(frame, linkType) {
  if (linkType === 1) return parseEthernet(frame);
  const skip = { 101: 0, 12: 0, 14: 0, 228: 0, 113: 16, 276: 20, 0: 4, 108: 4 }[linkType];
  if (skip === undefined || frame.length < skip + 20 || frame[skip] >> 4 !== 4) return null;
  return { etherType: ETHERTYPE_IPV4, payload: frame.subarray(skip) };
}

// One direction of a TCP connection from its segments [{seq, data}]: ordered by sequence number (which can run
// over 2^32), with repeated and overlapping bytes taken once.
function joinSegments(segments) {
  if (!segments.length) return Buffer.alloc(0);
  const base = segments[0].seq;
  const list = segments.map((s) => ({ at: (s.seq - base) | 0, data: s.data })).sort((a, b) => a.at - b.at || b.data.length - a.data.length);
  const out = [];
  let next = list[0].at;
  for (const s of list) {
    const old = next - s.at;                       // bytes of this segment that are there already
    if (old >= s.data.length) continue;
    out.push(old > 0 ? s.data.subarray(old) : s.data);
    next = s.at + s.data.length;
  }
  return Buffer.concat(out);
}

// ---------------------------------------------------------------------------
// Protocol-specific extractors
// ---------------------------------------------------------------------------

// SNMP: BER-TLV parser for community string extraction (v1/v2c)
function extractSNMP(udpPayload) {
  if (udpPayload.length < 10) return null;
  // SNMP is a SEQUENCE (tag 0x30)
  if (udpPayload[0] !== 0x30) return null;

  let off = 1;
  // Parse outer SEQUENCE length
  let seqLen;
  if (udpPayload[off] & 0x80) {
    const lenBytes = udpPayload[off] & 0x7f;
    off++;
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) seqLen = (seqLen << 8) | udpPayload[off++];
  } else {
    seqLen = udpPayload[off++];
  }

  // Version (INTEGER, tag 0x02)
  if (udpPayload[off] !== 0x02) return null;
  off++;
  const verLen = udpPayload[off++];
  const version = udpPayload[off]; // 0=v1, 1=v2c, 3=v3
  off += verLen;

  if (version === 3) {
    // SNMPv3 USM - extract username from msgSecurityParameters
    return extractSNMPv3USM(udpPayload, off);
  }
  if (version > 1 && version !== 3) return null;

  // Community string (OCTET STRING, tag 0x04)
  if (udpPayload[off] !== 0x04) return null;
  off++;
  let commLen;
  if (udpPayload[off] & 0x80) {
    const lb = udpPayload[off] & 0x7f;
    off++;
    commLen = 0;
    for (let i = 0; i < lb; i++) commLen = (commLen << 8) | udpPayload[off++];
  } else {
    commLen = udpPayload[off++];
  }
  const community = udpPayload.subarray(off, off + commLen).toString('ascii');

  // Determine PDU type
  const pduTag = udpPayload[off + commLen];
  const pduTypes = {
    0xa0: 'GetRequest', 0xa1: 'GetNextRequest', 0xa2: 'GetResponse',
    0xa3: 'SetRequest', 0xa5: 'GetBulkRequest', 0xa7: 'Trap',
  };
  const pduType = pduTypes[pduTag] || `PDU-0x${pduTag.toString(16)}`;

  return { version: version === 0 ? '1' : '2c', community, pduType };
}

// SNMPv3 USM - extract username from msgSecurityParameters
function extractSNMPv3USM(udpPayload, off) {
  // After the version INTEGER, SNMPv3 has:
  //   msgGlobalData SEQUENCE { msgID, msgMaxSize, msgFlags, msgSecurityModel }
  //   msgSecurityParameters OCTET STRING (wrapping a USM SEQUENCE)
  // We search for readable strings in the USM portion
  try {
    // Skip msgGlobalData SEQUENCE
    if (off >= udpPayload.length || udpPayload[off] !== 0x30) return null;
    off++; // tag
    // parse length
    let gLen;
    if (udpPayload[off] & 0x80) {
      const lb = udpPayload[off] & 0x7f; off++;
      gLen = 0;
      for (let i = 0; i < lb; i++) gLen = (gLen << 8) | udpPayload[off++];
    } else { gLen = udpPayload[off++]; }
    off += gLen; // skip msgGlobalData content

    // msgSecurityParameters: OCTET STRING wrapping USM SEQUENCE
    if (off >= udpPayload.length || udpPayload[off] !== 0x04) return null;
    off++;
    let spLen;
    if (udpPayload[off] & 0x80) {
      const lb = udpPayload[off] & 0x7f; off++;
      spLen = 0;
      for (let i = 0; i < lb; i++) spLen = (spLen << 8) | udpPayload[off++];
    } else { spLen = udpPayload[off++]; }

    const spEnd = off + spLen;
    // Inside: SEQUENCE { engineID, engineBoots, engineTime, userName, authParams, privParams }
    if (off >= spEnd || udpPayload[off] !== 0x30) return null;
    off++; // SEQUENCE tag
    // skip SEQUENCE length
    if (udpPayload[off] & 0x80) {
      const lb = udpPayload[off] & 0x7f; off++;
      for (let i = 0; i < lb; i++) off++;
    } else { off++; }

    // engineID: OCTET STRING
    if (udpPayload[off] !== 0x04) return null;
    off++;
    let eidLen;
    if (udpPayload[off] & 0x80) {
      const lb = udpPayload[off] & 0x7f; off++;
      eidLen = 0;
      for (let i = 0; i < lb; i++) eidLen = (eidLen << 8) | udpPayload[off++];
    } else { eidLen = udpPayload[off++]; }
    const engineID = udpPayload.subarray(off, off + eidLen).toString('hex');
    off += eidLen;

    // engineBoots: INTEGER
    if (udpPayload[off] !== 0x02) return null;
    off++;
    const ebLen = udpPayload[off++];
    off += ebLen;

    // engineTime: INTEGER
    if (udpPayload[off] !== 0x02) return null;
    off++;
    const etLen = udpPayload[off++];
    off += etLen;

    // userName: OCTET STRING
    if (udpPayload[off] !== 0x04) return null;
    off++;
    let unLen;
    if (udpPayload[off] & 0x80) {
      const lb = udpPayload[off] & 0x7f; off++;
      unLen = 0;
      for (let i = 0; i < lb; i++) unLen = (unLen << 8) | udpPayload[off++];
    } else { unLen = udpPayload[off++]; }
    const userName = udpPayload.subarray(off, off + unLen).toString('ascii');
    off += unLen;

    // authParams: OCTET STRING
    if (off < spEnd && udpPayload[off] === 0x04) {
      off++;
      let apLen;
      if (udpPayload[off] & 0x80) {
        const lb = udpPayload[off] & 0x7f; off++;
        apLen = 0;
        for (let i = 0; i < lb; i++) apLen = (apLen << 8) | udpPayload[off++];
      } else { apLen = udpPayload[off++]; }
      off += apLen;
    }

    // privParams: OCTET STRING
    let encrypted = false;
    if (off < spEnd && udpPayload[off] === 0x04) {
      off++;
      let ppLen;
      if (udpPayload[off] & 0x80) {
        const lb = udpPayload[off] & 0x7f; off++;
        ppLen = 0;
        for (let i = 0; i < lb; i++) ppLen = (ppLen << 8) | udpPayload[off++];
      } else { ppLen = udpPayload[off++]; }
      encrypted = ppLen > 0;
    }

    if (!userName) return null;
    return {
      version: '3',
      community: `(USM user: ${userName})`,
      pduType: encrypted ? 'encrypted' : 'authenticated',
      userName,
      engineID,
    };
  } catch (_) {
    return null;
  }
}

// HTTP Basic Auth extraction
function extractHTTPBasic(payload) {
  const text = payload.toString('ascii').replace(/[^\x0a\x0d\x20-\x7e]/g, '');
  const match = text.match(/Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)/i);
  if (!match) return null;
  const decoded = Buffer.from(match[1], 'base64').toString('utf8');
  const [user, ...passParts] = decoded.split(':');
  return { user, password: passParts.join(':') };
}

// The directions of a connection, one after the other, without control characters
const streamText = (parts) => parts.map(p => p.toString('latin1').replace(/[^\x0a\x0d\x20-\x7e\xa0-\xff]/g, '')).join('\n');

// FTP USER/PASS extraction
function extractFTPCreds(tcpStreams) {
  const creds = [];
  for (const key of Object.keys(tcpStreams)) {
    const text = streamText(tcpStreams[key]);
    if (/^\+OK/m.test(text) || /-110$|^110-|-110-/.test(key)) continue; // a POP3 server: see extractPOP3APOP
    const userMatch = text.match(/^USER[ \t]+([^\r\n]+)/im);
    const passMatch = text.match(/^PASS[ \t]+([^\r\n]+)/im);
    if (userMatch) {
      creds.push({ protocol: 'FTP', user: userMatch[1].trim(), password: passMatch ? passMatch[1].trim() : '(no PASS)' });
    }
  }
  return creds;
}

// Kerberos over TCP: each message has its length (4 bytes) in front and can be spread over many segments
function kerberosRecords(data) {
  const out = [];
  for (let at = 0; at + 4 < data.length;) {
    const n = data.readUInt32BE(at);
    if (n === 0 || at + 4 + n > data.length) break;
    out.push(data.subarray(at + 4, at + 4 + n));
    at += 4 + n;
  }
  return out;
}

// hashcat lines. RC4 (23) has a 16-byte checksum in front of the data, AES (17, 18) a 12-byte one behind it.
// In a TGS-REP the ticket is encrypted with the key of the SERVICE account. For AES the account name is part of the
// salt, but it is not in the message: put it in place of the user name before cracking.
function kerberosLine(type, etype, user, realm, spn, cipher) {
  const h = cipher.toString('hex'), tgs = type === 'TGS-REP';
  if (etype === 17 || etype === 18) {
    return { mode: (tgs ? 19600 : 32100) + (etype === 18 ? 100 : 0), line: `$krb5${tgs ? 'tgs' : 'asrep'}$${etype}$${user}$${realm}$${h.slice(-24)}$${h.slice(0, -24)}` };
  }
  return tgs
    ? { mode: 13100, line: `$krb5tgs$${etype}$*${user}$${realm}$${spn}*$${h.slice(0, 32)}$${h.slice(32)}` }
    : { mode: 18200, line: `$krb5asrep$${etype}$${user}@${realm}:${h.slice(0, 32)}$${h.slice(32)}` };
}

// One DER element at off: { tag, start, end }, or null
function der(buf, off) {
  if (off + 2 > buf.length) return null;
  let n = buf[off + 1], start = off + 2;
  if (n & 0x80) { const k = n & 0x7f; if (k === 0 || k > 4 || start + k > buf.length) return null; n = buf.readUIntBE(start, k); start += k; }
  return start + n <= buf.length ? { tag: buf[off], start, end: start + n } : null;
}
// The content of field [num] of the SEQUENCE el
function derField(buf, el, num) {
  for (let at = el ? el.start : 0; el && at < el.end;) {
    const e = der(buf, at);
    if (!e) return null;
    if (e.tag === 0xa0 + num) return der(buf, e.start);
    at = e.end;
  }
  return null;
}

// AS-REP (0x6b) or TGS-REP (0x6d), RFC 4120 KDC-REP: crealm [3], cname [4], ticket [5], enc-part [6]
function kerberosHash(buf) {
  const app = der(buf, 0);
  if (!app || (app.tag !== 0x6b && app.tag !== 0x6d)) return null;
  const text = (e) => (e ? buf.toString('latin1', e.start, e.end) : '');
  const names = (e) => { const list = derField(buf, e, 1), out = []; for (let at = list ? list.start : 0; list && at < list.end;) { const x = der(buf, at); if (!x) break; out.push(text(x)); at = x.end; } return out; };
  const body = der(buf, app.start);
  const type = app.tag === 0x6b ? 'AS-REP' : 'TGS-REP';
  const realm = text(derField(buf, body, 3)), principals = names(derField(buf, body, 4));
  const appTicket = derField(buf, body, 5), ticket = appTicket && der(buf, appTicket.start);
  const spn = names(derField(buf, ticket, 2)).join('/');
  const enc = type === 'AS-REP' ? derField(buf, body, 6) : derField(buf, ticket, 3);
  const e = derField(buf, enc, 0), c = derField(buf, enc, 2);
  if (!e || !c || c.end - c.start <= 16) return null;
  const etype = buf.readUIntBE(e.start, e.end - e.start);
  const h = kerberosLine(type, etype, principals[0] || '', realm, spn, buf.subarray(c.start, c.end));
  return { type, realm, principals, spn, etype, hashcatFormat: h.line, hashcatMode: h.mode };
}

// Kerberos AS-REP hash extraction (hashcat mode 18200 - AS-REP Roasting)
// and TGS-REP (hashcat mode 13100 - Kerberoasting)
function extractKerberos(udpPayload) {
  const hash = kerberosHash(udpPayload);
  if (hash) return [hash];
  const results = [];
  // Kerberos uses ASN.1 DER. We look for known patterns in the binary.
  // AS-REP: application tag [11] (0x6B)
  // TGS-REP: application tag [13] (0x6D)
  const hex = udpPayload.toString('hex');

  // Search for cipher text and realm/principal name patterns
  // This is a simplified extraction - for complex cases, use tshark
  const asciiText = udpPayload.toString('ascii').replace(/[^\x20-\x7e]/g, '\x00');

  // Try to find realm and principal names (they appear as readable strings in the DER)
  const strings = [];
  let current = '';
  for (let i = 0; i < asciiText.length; i++) {
    if (asciiText[i] !== '\x00') {
      current += asciiText[i];
    } else {
      if (current.length >= 3) strings.push(current);
      current = '';
    }
  }
  if (current.length >= 3) strings.push(current);

  if (strings.length > 0) {
    // Find realm (typically uppercase domain like YOURCOMPANY.COM)
    const realm = strings.find(s => /^[A-Z][A-Z0-9.-]+\.[A-Z]{2,}$/.test(s));
    const principals = strings.filter(s => !s.includes('.') && s.length > 1 && s.length < 30);

    if (realm || principals.length > 0) {
      results.push({
        type: 'kerberos-strings',
        realm: realm || '(unknown)',
        principals,
        note: 'For full hash extraction use: tshark -r file.pcapng -T fields -e kerberos.cipher',
      });
    }
  }

  return results;
}

// Names are UTF-16 when the message says so (NEGOTIATE_UNICODE, bit 0 of the flags at offset 60), else OEM text.
// Some senders leave the flags empty: a zero in every second byte is UTF-16 all the same.
function decodeName(raw, msg) {
  const unicode = msg.length >= 64 && (msg.readUInt32LE(60) & 1) === 1;
  return raw.toString(unicode || (raw.length >= 2 && raw[1] === 0) ? 'utf16le' : 'latin1');
}

// All NTLM messages in one direction of a connection, raw (SMB, LDAP) or in base64 (HTTP, mail). A challenge gives
// { type: 2, challenge }, an answer { type: 3, domain, username, workstation, lm, nt }.
function ntlmMessages(data) {
  const sources = [data];
  for (const m of data.toString('latin1').matchAll(/TlRMTVNTUAA[A-Za-z0-9+/]+/g)) sources.push(Buffer.from(m[0], 'base64'));
  const out = [];
  for (const buf of sources) {
    for (let i = buf.indexOf('NTLMSSP\0'); i !== -1; i = buf.indexOf('NTLMSSP\0', i + 8)) {
      const msg = buf.subarray(i);
      if (msg.length < 32) break;
      const type = msg.readUInt32LE(8);
      if (type === 2) out.push({ type, challenge: msg.subarray(24, 32).toString('hex') });
      if (type !== 3 || msg.length < 52) continue;
      const field = (at) => { const n = msg.readUInt16LE(at), o = msg.readUInt32LE(at + 4); return o + n <= msg.length ? msg.subarray(o, o + n) : null; };
      const [lm, nt, dom, user, ws] = [12, 20, 28, 36, 44].map(field);
      if (!nt || !dom || !user || nt.length < 16) continue;
      out.push({ type, domain: decodeName(dom, msg), username: decodeName(user, msg), workstation: ws ? decodeName(ws, msg) : '', lm: lm || Buffer.alloc(0), nt });
    }
  }
  return out;
}

// hashcat line: a 24-byte answer is NTLMv1 (mode 5500), a longer one NTLMv2 (mode 5600)
function ntlmLine(a, challenge) {
  const nt = a.nt.toString('hex');
  return a.nt.length === 24
    ? { mode: 5500, line: `${a.username}::${a.domain}:${a.lm.toString('hex')}:${nt}:${challenge}` }
    : { mode: 5600, line: `${a.username}::${a.domain}:${challenge}:${nt.slice(0, 32)}:${nt.slice(32)}` };
}

// NTLM challenges and answers in one direction of a connection
function extractNTLM(tcpPayload) {
  return ntlmMessages(tcpPayload).map((m) => (m.type === 2
    ? { type: 'ntlm-challenge', challenge: m.challenge }
    : { type: 'ntlm-auth', domain: m.domain, user: m.username, workstation: m.workstation, lmResponse: m.lm.toString('hex'), ntResponseLen: m.nt.length, ntResponse: m.nt.toString('hex') }));
}

// OSPF MD5 auth key extraction
function extractOSPF(ipPayload) {
  if (ipPayload.length < 24) return null;
  // OSPF header: version(1), type(1), length(2), router-id(4), area-id(4), checksum(2), auth-type(2), auth-data(8)
  const version = ipPayload[0];
  const type = ipPayload[1];
  const length = ipPayload.readUInt16BE(2);
  const routerId = `${ipPayload[4]}.${ipPayload[5]}.${ipPayload[6]}.${ipPayload[7]}`;
  const areaId = `${ipPayload[8]}.${ipPayload[9]}.${ipPayload[10]}.${ipPayload[11]}`;
  const authType = ipPayload.readUInt16BE(14);

  const ospfTypes = { 1: 'Hello', 2: 'DBD', 3: 'LSR', 4: 'LSU', 5: 'LSAck' };

  if (authType === 2) {
    // Cryptographic (MD5) authentication
    const keyId = ipPayload[18];
    const authDataLen = ipPayload[19];
    const cryptoSeqNum = ipPayload.readUInt32BE(20);
    // The MD5 digest is appended AFTER the OSPF packet
    const digestOffset = length;
    let md5Digest = '';
    if (digestOffset + 16 <= ipPayload.length) {
      md5Digest = ipPayload.subarray(digestOffset, digestOffset + 16).toString('hex');
    }

    return {
      version,
      type: ospfTypes[type] || `type-${type}`,
      routerId,
      areaId,
      authType: 'MD5',
      keyId,
      authDataLen,
      cryptoSeqNum,
      md5Digest,
      packetLength: length,
      note: 'Crack with: ospf-crack.js, or john --format=net-md5',
    };
  } else if (authType === 1) {
    // Simple password
    const password = ipPayload.subarray(16, 24).toString('ascii').replace(/\x00/g, '');
    return {
      version,
      type: ospfTypes[type] || `type-${type}`,
      routerId,
      areaId,
      authType: 'simple-password',
      password,
    };
  }

  return null;
}

// POP3 APOP challenge-response extraction
function extractPOP3APOP(tcpStreams) {
  const results = [];
  for (const key of Object.keys(tcpStreams)) {
    const text = streamText(tcpStreams[key]);
    if (!/^\+OK/m.test(text) && !/-110$|^110-|-110-/.test(key)) continue; // not a POP3 server

    // APOP: server sends +OK ... <timestamp@host>, client sends APOP user md5hash
    const bannerMatch = text.match(/\+OK[^\n]*(<[^>]+>)/);
    const apopMatch = text.match(/APOP\s+(\S+)\s+([a-f0-9]{32})/i);

    if (bannerMatch && apopMatch) {
      results.push({
        protocol: 'POP3-APOP',
        challenge: bannerMatch[1],
        user: apopMatch[1],
        md5Response: apopMatch[2],
        note: 'MD5(challenge + password) = response. Crack: hashcat -m 20 response:challenge',
      });
    }

    // Regular POP3 USER/PASS
    const userMatch = text.match(/^USER[ \t]+([^\r\n]+)/im);
    const passMatch = text.match(/^PASS[ \t]+([^\r\n]+)/im);
    if (userMatch && passMatch) {
      results.push({ protocol: 'POP3', user: userMatch[1].trim(), password: passMatch[1].trim() });
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// Main analysis
// ---------------------------------------------------------------------------
function analyze(buf, opts) {
  const pcapng = parsePcapng(buf);
  const results = {
    summary: {
      interfaces: pcapng.interfaces.length,
      packets: pcapng.packets.length,
      linkTypes: pcapng.interfaces.map(i => i.linkType),
    },
    creds: [],
    snmp: [],
    kerberos: [],
    ntlm: [],
    ospf: [],
    pop3: [],
    packets: [],
  };

  // Build TCP streams for multi-packet protocol extraction
  const connections = {};
  const tcpStreams = {};

  for (let i = 0; i < pcapng.packets.length; i++) {
    const pkt = pcapng.packets[i];

    // Parse based on link type
    let ethPayload;
    ethPayload = unwrapLink(pkt.data, pkt.linkType);
    if (!ethPayload) { results.summary.notRead = (results.summary.notRead || 0) + 1; continue; }

    if (ethPayload.etherType !== ETHERTYPE_IPV4) continue;

    const ip = parseIPv4(ethPayload.payload);
    if (!ip) continue;

    if (opts.packets) {
      results.packets.push({
        index: i,
        src: ip.src,
        dst: ip.dst,
        proto: ip.proto,
        len: ip.payload.length,
      });
    }

    // OSPF
    if (ip.proto === IPPROTO_OSPF && (opts.ospf || opts.all)) {
      const ospf = extractOSPF(ip.payload);
      if (ospf) results.ospf.push(ospf);
    }

    // TCP protocols
    if (ip.proto === IPPROTO_TCP) {
      const tcp = parseTCP(ip.payload);
      if (!tcp || tcp.payload.length === 0) continue;

      // Segments by connection and direction; read when all packets are in
      const from = `${ip.src}-${tcp.srcPort}`, to = `${ip.dst}-${tcp.dstPort}`;
      const streamKey = from < to ? `${from}-${to}` : `${to}-${from}`;
      if (!connections[streamKey]) connections[streamKey] = {};
      const sides = connections[streamKey];
      if (!sides[from]) sides[from] = { srcPort: tcp.srcPort, dstPort: tcp.dstPort, segments: [] };
      sides[from].segments.push({ seq: tcp.seqNum, data: tcp.payload });
    }

    // UDP protocols
    if (ip.proto === IPPROTO_UDP) {
      const udp = parseUDP(ip.payload);
      if (!udp || udp.payload.length === 0) continue;

      // SNMP (port 161/162)
      if ((opts.snmp || opts.all) && (udp.srcPort === 161 || udp.dstPort === 161 || udp.srcPort === 162 || udp.dstPort === 162)) {
        const snmp = extractSNMP(udp.payload);
        if (snmp) results.snmp.push(snmp);
      }

      // Kerberos over UDP (port 88)
      if ((opts.kerberos || opts.all) && (udp.srcPort === 88 || udp.dstPort === 88)) {
        const kResults = extractKerberos(udp.payload);
        results.kerberos.push(...kResults);
      }
    }
  }

  for (const [key, sides] of Object.entries(connections)) {
    const dirs = Object.values(sides).map((x) => ({ ...x, data: joinSegments(x.segments) }));
    tcpStreams[key] = dirs.map((d) => d.data);
    const ntlm = [];
    for (const d of dirs) {
      if (opts.creds || opts.all) {
        const seen = new Set();
        for (const m of d.data.toString('latin1').matchAll(/Authorization:\s*Basic\s+[A-Za-z0-9+/=]+/gi)) {
          const basic = seen.has(m[0]) ? null : extractHTTPBasic(Buffer.from(m[0]));
          seen.add(m[0]);
          if (basic) results.creds.push({ protocol: 'HTTP-Basic', ...basic });
        }
      }
      if (opts.ntlm || opts.all) ntlm.push(...extractNTLM(d.data));
      if ((opts.kerberos || opts.all) && (d.srcPort === 88 || d.dstPort === 88)) {
        for (const m of kerberosRecords(d.data)) results.kerberos.push(...extractKerberos(m));
      }
    }
    // The first answer of a connection belongs to its first challenge, the second to the second
    const challenges = ntlm.filter((n) => n.type === 'ntlm-challenge');
    ntlm.filter((n) => n.type === 'ntlm-auth').forEach((a, i) => {
      if (!challenges.length) return;
      const h = ntlmLine({ username: a.user, domain: a.domain, lm: Buffer.from(a.lmResponse, 'hex'), nt: Buffer.from(a.ntResponse, 'hex') }, challenges[Math.min(i, challenges.length - 1)].challenge);
      a.hashcatFormat = h.line;
      a.hashcatMode = h.mode;
    });
    results.ntlm.push(...ntlm);
  }

  // Multi-packet protocol extraction
  if (opts.creds || opts.all) {
    const ftpCreds = extractFTPCreds(tcpStreams);
    results.creds.push(...ftpCreds);

    const pop3Results = extractPOP3APOP(tcpStreams);
    results.pop3.push(...pop3Results);
  }

  // Deduplicate SNMP communities
  if (results.snmp.length > 0) {
    const seen = new Set();
    results.snmp = results.snmp.filter(s => {
      const key = `${s.community}-${s.version}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  return results;
}

function formatOutput(results, opts) {
  if (opts.json) return JSON.stringify(results, null, 2);

  const lines = [];
  lines.push(`pcapng: ${results.summary.interfaces} interface(s), ${results.summary.packets} packets`);
  lines.push(`Link types: ${results.summary.linkTypes.join(', ')}`);
  if (results.summary.notRead) lines.push(`NOT READ: ${results.summary.notRead} packet(s) with another link type or without IPv4`);
  lines.push('');

  if (results.creds.length > 0) {
    lines.push('=== Credentials ===');
    for (const c of results.creds) {
      lines.push(`  [${c.protocol}] ${c.user}:${c.password}`);
    }
    lines.push('');
  }

  if (results.snmp.length > 0) {
    lines.push('=== SNMP Communities ===');
    for (const s of results.snmp) {
      lines.push(`  [v${s.version}] community="${s.community}" (${s.pduType})`);
    }
    lines.push('');
  }

  if (results.kerberos.length > 0) {
    lines.push('=== Kerberos ===');
    for (const k of results.kerberos) {
      lines.push(`  [${k.type}] realm=${k.realm} principals=[${k.principals.join(', ')}]`);
      if (k.note) lines.push(`  ${k.note}`);
      if (k.hashcatFormat) lines.push(`  Hashcat (mode ${k.hashcatMode}): ${k.hashcatFormat}`);
    }
    lines.push('');
  }

  if (results.ntlm.length > 0) {
    lines.push('=== NTLM ===');
    for (const n of results.ntlm) {
      if (n.type === 'ntlm-challenge') {
        lines.push(`  Challenge: ${n.challenge}`);
      } else if (n.type === 'ntlm-auth') {
        lines.push(`  Auth: ${n.domain}\\${n.user} (${n.workstation})`);
        lines.push(`  NT Response (${n.ntResponseLen} bytes): ${n.ntResponse.substring(0, 64)}...`);
        if (n.hashcatFormat) {
          lines.push(`  Hashcat (mode ${n.hashcatMode}): ${n.hashcatFormat}`);
        }
      }
    }
    lines.push('');
  }

  if (results.ospf.length > 0) {
    lines.push('=== OSPF ===');
    const seen = new Set();
    for (const o of results.ospf) {
      const key = `${o.routerId}-${o.authType}`;
      if (seen.has(key)) continue;
      seen.add(key);
      lines.push(`  Router: ${o.routerId}, Area: ${o.areaId}, Type: ${o.type}`);
      if (o.authType === 'simple-password') {
        lines.push(`  PASSWORD: ${o.password}`);
      } else if (o.authType === 'MD5') {
        lines.push(`  Key ID: ${o.keyId}, MD5: ${o.md5Digest}`);
        lines.push(`  ${o.note}`);
      }
    }
    lines.push('');
  }

  if (results.pop3.length > 0) {
    lines.push('=== POP3 ===');
    for (const p of results.pop3) {
      if (p.protocol === 'POP3-APOP') {
        lines.push(`  [APOP] user=${p.user} challenge=${p.challenge} md5=${p.md5Response}`);
        lines.push(`  ${p.note}`);
      } else {
        lines.push(`  [${p.protocol}] ${p.user}:${p.password}`);
      }
    }
    lines.push('');
  }

  if (opts.packets && results.packets.length > 0) {
    lines.push(`=== Packets (${results.packets.length}) ===`);
    const protoNames = { 6: 'TCP', 17: 'UDP', 1: 'ICMP', 89: 'OSPF' };
    for (const p of results.packets.slice(0, 50)) {
      lines.push(`  #${p.index} ${p.src} -> ${p.dst} ${protoNames[p.proto] || p.proto} len=${p.len}`);
    }
    if (results.packets.length > 50) lines.push(`  ... and ${results.packets.length - 50} more`);
    lines.push('');
  }

  if (results.creds.length === 0 && results.snmp.length === 0 && results.kerberos.length === 0 &&
      results.ntlm.length === 0 && results.ospf.length === 0 && results.pop3.length === 0) {
    lines.push('No credentials or auth data found in pcapng.');
  }

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------
function selftest() {
  let pass = 0, fail = 0;
  function assert(cond, msg) {
    if (cond) { pass++; }
    else { fail++; console.error(`  FAIL: ${msg}`); }
  }

  // Build a minimal pcapng file
  function buildPcapng(packets, linkType) {
    const parts = [];

    // SHB: type(4) + len(4) + bom(4) + ver(4) + section_len(8) + trailer_len(4) = 28
    const shb = Buffer.alloc(28);
    shb.writeUInt32LE(BT_SHB, 0);
    shb.writeUInt32LE(28, 4); // block length
    shb.writeUInt32LE(BYTE_ORDER_MAGIC, 8);
    shb.writeUInt16LE(1, 12); // major version
    shb.writeUInt16LE(0, 14); // minor version
    // section length = -1 (unspecified)
    shb.writeInt32LE(-1, 16);
    shb.writeInt32LE(-1, 20);
    shb.writeUInt32LE(28, 24); // trailing block length
    parts.push(shb);

    // IDB: type(4) + len(4) + linktype(2) + reserved(2) + snaplen(4) + trailer(4) = 20
    const idb = Buffer.alloc(20);
    idb.writeUInt32LE(BT_IDB, 0);
    idb.writeUInt32LE(20, 4);
    idb.writeUInt16LE(linkType || 1, 8);
    idb.writeUInt16LE(0, 10);
    idb.writeUInt32LE(65535, 12); // snaplen
    idb.writeUInt32LE(20, 16);
    parts.push(idb);

    // EPBs
    for (const pktData of packets) {
      const padded = Math.ceil(pktData.length / 4) * 4;
      const blockLen = 32 + padded;
      const epb = Buffer.alloc(blockLen);
      epb.writeUInt32LE(BT_EPB, 0);
      epb.writeUInt32LE(blockLen, 4);
      epb.writeUInt32LE(0, 8); // interface ID
      epb.writeUInt32LE(0, 12); // ts high
      epb.writeUInt32LE(0, 16); // ts low
      epb.writeUInt32LE(pktData.length, 20); // captured length
      epb.writeUInt32LE(pktData.length, 24); // original length
      pktData.copy(epb, 28);
      epb.writeUInt32LE(blockLen, blockLen - 4); // trailing length
      parts.push(epb);
    }

    return Buffer.concat(parts);
  }

  // Build an Ethernet+IPv4+UDP+SNMP packet
  function buildSNMPPacket(community) {
    const commBuf = Buffer.from(community, 'ascii');
    // SNMP: SEQUENCE { INTEGER(v1=0), OCTET STRING(community), GetRequest }
    const getReq = Buffer.from([0xa0, 0x00]); // empty GetRequest
    const commTLV = Buffer.concat([Buffer.from([0x04, commBuf.length]), commBuf]);
    const verTLV = Buffer.from([0x02, 0x01, 0x00]); // version 1
    const inner = Buffer.concat([verTLV, commTLV, getReq]);
    const snmp = Buffer.concat([Buffer.from([0x30, inner.length]), inner]);

    // UDP header: src=54321, dst=161
    const udp = Buffer.alloc(8 + snmp.length);
    udp.writeUInt16BE(54321, 0);
    udp.writeUInt16BE(161, 2);
    udp.writeUInt16BE(8 + snmp.length, 4);
    snmp.copy(udp, 8);

    // IPv4 header
    const ipLen = 20 + udp.length;
    const ip = Buffer.alloc(ipLen);
    ip[0] = 0x45; // version + IHL
    ip.writeUInt16BE(ipLen, 2);
    ip[9] = IPPROTO_UDP;
    ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1; // src
    ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2; // dst
    udp.copy(ip, 20);

    // Ethernet header
    const eth = Buffer.alloc(14 + ip.length);
    eth.writeUInt16BE(ETHERTYPE_IPV4, 12);
    ip.copy(eth, 14);

    return eth;
  }

  // Test 1: Parse pcapng structure
  const pcapng = buildPcapng([Buffer.alloc(64)]);
  const parsed = parsePcapng(pcapng);
  assert(parsed.interfaces.length === 1, `Interfaces: expected 1, got ${parsed.interfaces.length}`);
  assert(parsed.packets.length === 1, `Packets: expected 1, got ${parsed.packets.length}`);

  // Test 2: SNMP community extraction
  const snmpPkt = buildSNMPPacket('sup3rs3cret');
  const pcapng2 = buildPcapng([snmpPkt]);
  const r2 = analyze(pcapng2, { snmp: true });
  assert(r2.snmp.length >= 1, `SNMP entries: expected >= 1, got ${r2.snmp.length}`);
  assert(r2.snmp[0] && r2.snmp[0].community === 'sup3rs3cret', `SNMP community: expected sup3rs3cret, got ${r2.snmp[0] ? r2.snmp[0].community : 'none'}`);

  // Test 3: HTTP Basic Auth
  const httpPayload = Buffer.from('GET /secret HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n');
  // TCP header (20 bytes, data offset 5)
  const tcp = Buffer.alloc(20 + httpPayload.length);
  tcp.writeUInt16BE(54321, 0); // src port
  tcp.writeUInt16BE(80, 2);    // dst port
  tcp[12] = 0x50; // data offset = 5 (20 bytes)
  tcp[13] = 0x18; // PSH+ACK
  httpPayload.copy(tcp, 20);
  // IPv4
  const ipLen = 20 + tcp.length;
  const ip = Buffer.alloc(ipLen);
  ip[0] = 0x45;
  ip.writeUInt16BE(ipLen, 2);
  ip[9] = IPPROTO_TCP;
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;
  tcp.copy(ip, 20);
  const eth = Buffer.alloc(14 + ip.length);
  eth.writeUInt16BE(ETHERTYPE_IPV4, 12);
  ip.copy(eth, 14);
  const pcapng3 = buildPcapng([eth]);
  const r3 = analyze(pcapng3, { creds: true });
  assert(r3.creds.some(c => c.user === 'user' && c.password === 'pass'), 'HTTP Basic creds extracted');

  // Test 4: NTLM signature detection
  const ntlmChallenge = Buffer.alloc(40);
  Buffer.from('NTLMSSP\x00').copy(ntlmChallenge, 0);
  ntlmChallenge.writeUInt32LE(2, 8); // Type 2
  ntlmChallenge.fill(0xAA, 24, 32); // challenge bytes
  // Wrap in TCP/IP/Eth
  const ntlmTcp = Buffer.alloc(20 + ntlmChallenge.length);
  ntlmTcp.writeUInt16BE(445, 0);
  ntlmTcp.writeUInt16BE(54321, 2);
  ntlmTcp[12] = 0x50;
  ntlmTcp[13] = 0x18;
  ntlmChallenge.copy(ntlmTcp, 20);
  const ntlmIpLen = 20 + ntlmTcp.length;
  const ntlmIp = Buffer.alloc(ntlmIpLen);
  ntlmIp[0] = 0x45;
  ntlmIp.writeUInt16BE(ntlmIpLen, 2);
  ntlmIp[9] = IPPROTO_TCP;
  ntlmIp[12] = 10; ntlmIp[13] = 0; ntlmIp[14] = 0; ntlmIp[15] = 1;
  ntlmIp[16] = 10; ntlmIp[17] = 0; ntlmIp[18] = 0; ntlmIp[19] = 2;
  ntlmTcp.copy(ntlmIp, 20);
  const ntlmEth = Buffer.alloc(14 + ntlmIp.length);
  ntlmEth.writeUInt16BE(ETHERTYPE_IPV4, 12);
  ntlmIp.copy(ntlmEth, 14);
  const pcapng4 = buildPcapng([ntlmEth]);
  const r4 = analyze(pcapng4, { ntlm: true });
  assert(r4.ntlm.some(n => n.type === 'ntlm-challenge'), 'NTLM challenge detected');

  // Test 5: OSPF MD5 auth
  const ospfLen = 24 + 16; // header + MD5 digest
  const ospfData = Buffer.alloc(ospfLen);
  ospfData[0] = 2; // version
  ospfData[1] = 1; // type: Hello
  ospfData.writeUInt16BE(24, 2); // length (header only, digest is appended)
  ospfData[4] = 10; ospfData[5] = 0; ospfData[6] = 0; ospfData[7] = 1; // router ID
  ospfData[8] = 0; ospfData[9] = 0; ospfData[10] = 0; ospfData[11] = 0; // area
  ospfData.writeUInt16BE(2, 14); // auth type: MD5
  ospfData[18] = 1; // key ID
  ospfData[19] = 16; // auth data length
  ospfData.writeUInt32BE(42, 20); // crypto seq num
  ospfData.fill(0xBB, 24, 40); // fake MD5 digest
  // IPv4 wrap
  const ospfIpLen = 20 + ospfData.length;
  const ospfIp = Buffer.alloc(ospfIpLen);
  ospfIp[0] = 0x45;
  ospfIp.writeUInt16BE(ospfIpLen, 2);
  ospfIp[9] = IPPROTO_OSPF;
  ospfIp[12] = 10; ospfIp[13] = 0; ospfIp[14] = 0; ospfIp[15] = 1;
  ospfIp[16] = 224; ospfIp[17] = 0; ospfIp[18] = 0; ospfIp[19] = 5;
  ospfData.copy(ospfIp, 20);
  const ospfEth = Buffer.alloc(14 + ospfIp.length);
  ospfEth.writeUInt16BE(ETHERTYPE_IPV4, 12);
  ospfIp.copy(ospfEth, 14);
  const pcapng5 = buildPcapng([ospfEth]);
  const r5 = analyze(pcapng5, { ospf: true });
  assert(r5.ospf.length >= 1, `OSPF entries: expected >= 1, got ${r5.ospf.length}`);
  assert(r5.ospf[0] && r5.ospf[0].authType === 'MD5', 'OSPF MD5 auth detected');
  assert(r5.ospf[0] && r5.ospf[0].keyId === 1, 'OSPF key ID correct');

  // Test 6: Multiple interfaces
  const pcapngMulti = buildPcapng([Buffer.alloc(64), Buffer.alloc(32)]);
  const rMulti = parsePcapng(pcapngMulti);
  assert(rMulti.packets.length === 2, `Multi-packet: expected 2, got ${rMulti.packets.length}`);

  // Test 7: JSON output
  const jsonOut = formatOutput(r2, { json: true });
  const jsonParsed = JSON.parse(jsonOut);
  assert(jsonParsed.snmp && jsonParsed.snmp.length > 0, 'JSON output has SNMP data');

  // Test 8: Bad magic rejection (buffer must be >= 28 bytes to pass size check)
  try {
    const badBuf = Buffer.alloc(32);
    badBuf.writeUInt32LE(0xDEADBEEF, 0); // wrong magic
    badBuf.writeUInt32LE(32, 4);
    parsePcapng(badBuf);
    assert(false, 'Should throw on bad magic');
  } catch (e) {
    assert(e.message.includes('Not pcapng'), `Error message: ${e.message}`);
  }

  // Test 9: OSPF simple password
  const ospfSimple = Buffer.alloc(24);
  ospfSimple[0] = 2;
  ospfSimple[1] = 1;
  ospfSimple.writeUInt16BE(24, 2);
  ospfSimple[4] = 10; ospfSimple[5] = 0; ospfSimple[6] = 0; ospfSimple[7] = 2;
  ospfSimple.writeUInt16BE(1, 14); // auth type: simple
  Buffer.from('mypass\x00\x00').copy(ospfSimple, 16);
  const ospfSimpleResult = extractOSPF(ospfSimple);
  assert(ospfSimpleResult && ospfSimpleResult.password === 'mypass', `OSPF simple password: ${ospfSimpleResult ? ospfSimpleResult.password : 'null'}`);

  // Test 10: SNMP version check
  const snmpV3 = Buffer.alloc(20);
  snmpV3[0] = 0x30; snmpV3[1] = 18; // SEQUENCE
  snmpV3[2] = 0x02; snmpV3[3] = 0x01; snmpV3[4] = 0x03; // version 3
  const v3Result = extractSNMP(snmpV3);
  assert(v3Result === null, 'SNMP v3 returns null (no community)');

  // Test 11: Text output format
  const textOut = formatOutput(r2, {});
  assert(textOut.includes('sup3rs3cret'), 'Text output includes community string');

  // Test 12: Parse Ethernet with VLAN
  const vlanEth = Buffer.alloc(18 + 20);
  vlanEth.writeUInt16BE(ETHERTYPE_VLAN, 12);
  vlanEth.writeUInt16BE(100, 14); // VLAN ID 100
  vlanEth.writeUInt16BE(ETHERTYPE_IPV4, 16);
  vlanEth[18] = 0x45; // IPv4
  const vlanParsed = parseEthernet(vlanEth);
  assert(vlanParsed && vlanParsed.etherType === ETHERTYPE_IPV4, 'VLAN tag parsed');

  // As in real captures: small segments, each answered by an acknowledgement filled up to 60 bytes
  {
    const talk = (port, parts, cport) => {
      const q = [1000, 5000], out = [];
      const send = (srv, d) => {
        const p = Buffer.alloc(Math.max(60, 54 + d.length)); p[12] = 8; p[14] = 0x45; p.writeUInt16BE(40 + d.length, 16); p[23] = 6;
        Buffer.from(srv ? [10, 0, 0, 9, 10, 0, 0, 5] : [10, 0, 0, 5, 10, 0, 0, 9]).copy(p, 26);
        p.writeUInt16BE(srv ? port : cport || 40000, 34); p.writeUInt16BE(srv ? cport || 40000 : port, 36); p.writeUInt32BE(q[+srv], 38); p[46] = 0x50; d.copy(p, 54);
        out.push(p); q[+srv] += d.length;
      };
      for (const [srv, d] of parts) for (let i = 0; i < d.length; i += 7) { send(srv, Buffer.from(d).subarray(i, i + 7)); send(srv, Buffer.alloc(0)); }
      return out;
    };
    const run = (pk) => analyze(buildPcapng(pk), { all: true });
    const ftp = run(talk(21, [[true, '220 x\r\n'], [false, 'USER bob\r\nPASS a b\r\n']]));
    assert(JSON.stringify(ftp.creds) === '[{"protocol":"FTP","user":"bob","password":"a b"}]' && ftp.pop3.length === 0, 'FTP once, whole password: ' + JSON.stringify([ftp.creds, ftp.pop3]));
    const pop = run(talk(110, [[true, '+OK <1@h>\r\n'], [false, 'USER bob\r\nPASS x\r\n']]));
    assert(pop.creds.length === 0 && pop.pop3.length === 1, 'POP3 is not FTP as well');
    const type2 = (c) => Buffer.concat([Buffer.from('NTLMSSP\0'), Buffer.from([2, 0, 0, 0]), Buffer.alloc(12), Buffer.alloc(8, c), Buffer.alloc(16)]);
    const type3 = Buffer.alloc(64 + 40 + 7); type3.write('NTLMSSP\0', 'latin1'); type3[8] = 3; type3[60] = 2;
    [[20, 40, 64], [28, 4, 104], [36, 3, 108]].forEach(([at, n, o]) => { type3.writeUInt16LE(n, at); type3.writeUInt32LE(o, at + 4); }); type3.fill(0x33, 64, 104); type3.write('CORPbob', 104);
    const two = run([...talk(445, [[true, type2(1)], [false, type3]]), ...talk(445, [[true, type2(2)], [false, type3]], 40001)]).ntlm.filter((x) => x.hashcatFormat).map((x) => x.hashcatFormat);
    assert(two.length === 2 && two[0] === `bob::CORP:${'01'.repeat(8)}:${'33'.repeat(16)}:${'33'.repeat(24)}` && two[1].includes(':' + '02'.repeat(8) + ':'), 'each login with its own challenge: ' + two.join());
    const t = (tag, ...c) => { const b = Buffer.concat(c); return Buffer.concat([Buffer.from(b.length < 128 ? [tag, b.length] : [tag, 0x81, b.length]), b]); };
    const str = (x) => t(0x1b, Buffer.from(x)), num = (n) => t(2, Buffer.from([n])), nm = (x) => t(0x30, t(0xa0, num(1)), t(0xa1, t(0x30, str(x)))), enc = (e, c) => t(0x30, t(0xa0, num(e)), t(0xa2, t(4, c)));
    const c = Buffer.alloc(40, 0xab), rep = t(0x6b, t(0x30, t(0xa3, str('R.X')), t(0xa4, nm('bob')), t(0xa5, t(0x61, t(0x30, t(0xa3, enc(18, c))))), t(0xa6, enc(23, c))));
    assert(extractKerberos(rep)[0].hashcatFormat === `$krb5asrep$23$bob@R.X:${'ab'.repeat(16)}$${'ab'.repeat(24)}`, 'AS-REP hash');
    const sections = Buffer.concat([buildPcapng([], 101), buildPcapng([talk(21, [[false, 'x']])[0]], 1)]);
    assert(parsePcapng(sections).packets[0].linkType === 1, 'interfaces are numbered anew in a second section');
  }

  console.log(`\npcapng-parser.js selftest: ${pass} passed, ${fail} failed`);
  if (fail === 0) console.log('SELFTEST OK');
  process.exit(fail > 0 ? 1 : 0);
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(`pcapng-parser.js - Parse pcapng capture files for credentials and protocol data

Usage: node pcapng-parser.js <file.pcapng> [options]

Options:
  --creds      Extract cleartext credentials (HTTP Basic, FTP, POP3)
  --snmp       Extract SNMP community strings (v1/v2c)
  --kerberos   Extract Kerberos auth data (AS-REP/TGS-REP)
  --ntlm       Extract NTLMv2 challenge-response hashes
  --ospf       Extract OSPF authentication (simple password / MD5)
  --packets    List parsed packets
  --all        Run all extractors
  --json       JSON output
  --selftest   Run self-tests

Output:
  Credentials, SNMP communities, Kerberos realm/principals,
  NTLMv2 hashes (hashcat mode 5600), OSPF MD5 digests

Examples:
  node pcapng-parser.js capture.pcapng --all
  node pcapng-parser.js snmp.pcapng --snmp
  node pcapng-parser.js ntlm_auth.pcapng --ntlm --json`);
    process.exit(0);
  }

  const filePath = args.find(a => !a.startsWith('--'));
  if (!filePath || !fs.existsSync(filePath)) {
    console.error('Error: file not found:', filePath);
    process.exit(1);
  }

  const buf = fs.readFileSync(filePath);
  const opts = {
    creds: args.includes('--creds'),
    snmp: args.includes('--snmp'),
    kerberos: args.includes('--kerberos'),
    ntlm: args.includes('--ntlm'),
    ospf: args.includes('--ospf'),
    packets: args.includes('--packets'),
    all: args.includes('--all'),
    json: args.includes('--json'),
  };

  // If no specific extractor chosen, default to all
  if (!opts.creds && !opts.snmp && !opts.kerberos && !opts.ntlm && !opts.ospf && !opts.packets) {
    opts.all = true;
  }

  const results = analyze(buf, opts);
  console.log(formatOutput(results, opts));
}

main();
