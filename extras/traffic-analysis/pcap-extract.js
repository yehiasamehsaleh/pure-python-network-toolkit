#!/usr/bin/env node
'use strict';
/* __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). */
if (typeof process !== 'undefined' && process.argv && process.argv.includes('--selftest')) {
  console.assert = (cond, ...m) => { if (!cond) throw new Error('ASSERT FAILED: ' + m.join(' ')); };
  process.on('uncaughtException', (e) => { console.error('SELFTEST FAIL: ' + (e && e.message ? e.message : e)); process.exit(1); });
}
const fs = require('fs');

const USAGE = `pcap-extract.js - pcap/pcapng session extractor + Wireshark filter generator

Usage:
  node pcap-extract.js capture.pcap --sessions
  node pcap-extract.js capture.pcap --flows
  node pcap-extract.js capture.pcap --dns
  node pcap-extract.js capture.pcap --http
  node pcap-extract.js capture.pcap --filter-for lateral
  node pcap-extract.js capture.pcap --filter-for beaconing
  node pcap-extract.js --wireshark-filter c2-beacon
  node pcap-extract.js --wireshark-filter sqli
  node pcap-extract.js --list-filters
  node pcap-extract.js --tshark-cmd capture.pcap --sessions
  node pcap-extract.js --selftest

Modes:
  --sessions       Parse pcap global+packet headers, extract TCP/UDP sessions
  --flows          Summarize traffic flows (src->dst, bytes, packets, duration)
  --dns            Extract DNS queries and responses
  --http           Extract HTTP requests/responses
  --filter-for <p> Generate Wireshark display filter for a pattern (see --list-filters)
  --stats          Traffic statistics (protocol distribution, top talkers)

Wireshark filter generation (no pcap needed):
  --wireshark-filter <name>   Generate a named Wireshark display filter
  --list-filters              List available filter templates

Other options:
  --tshark-cmd     Print tshark command line instead of parsing (for complex extractions)
  --src <ip>       Filter by source IP
  --dst <ip>       Filter by destination IP
  --port <p>       Filter by port
  --json           JSON output
  --output <file>  Write to file
  --selftest       Run self-tests`;

const PCAP_MAGIC_LE = 0xa1b2c3d4;
const PCAP_MAGIC_BE = 0xd4c3b2a1;
const PCAPNG_MAGIC = 0x0a0d0d0a;

const WIRESHARK_FILTERS = {
  'c2-beacon': {
    desc: 'C2 beaconing detection - periodic outbound HTTP(S) callbacks',
    filter: '(http.request or tls.handshake.type == 1) and !(ip.dst == 10.0.0.0/8 or ip.dst == 172.16.0.0/12 or ip.dst == 192.168.0.0/16)',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e http.host -e tls.handshake.extensions_server_name -Y "(http.request or tls.handshake.type==1) and !ip.dst==10.0.0.0/8"'
  },
  'lateral-movement': {
    desc: 'Lateral movement - SMB/RDP/WinRM/PsExec between internal hosts',
    filter: '(tcp.port == 445 or tcp.port == 3389 or tcp.port == 5985 or tcp.port == 5986 or tcp.port == 135) and ip.src == 10.0.0.0/8 and ip.dst == 10.0.0.0/8',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e smb2.filename -Y "(tcp.port==445 or tcp.port==3389 or tcp.port==5985) and ip.src==10.0.0.0/8 and ip.dst==10.0.0.0/8"'
  },
  'dns-exfil': {
    desc: 'DNS exfiltration/tunneling - long queries, TXT records, high volume',
    filter: 'dns.qry.name.len > 50 or dns.qry.type == 16 or dns.qry.type == 10',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e dns.qry.name -e dns.qry.type -e dns.qry.name.len -Y "dns.qry.name.len > 50 or dns.qry.type == 16"'
  },
  'credential-theft': {
    desc: 'Cleartext credential protocols - FTP/Telnet/HTTP auth/LDAP/SMTP',
    filter: 'ftp.request.command == "PASS" or telnet or (http.authorization and !tls) or ldap.simple',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info -Y "ftp.request.command==PASS or telnet or http.authorization"'
  },
  'sqli': {
    desc: 'SQL injection attempts in HTTP traffic',
    filter: 'http.request.uri contains "UNION" or http.request.uri contains "SELECT" or http.request.uri contains "OR%201" or http.request.uri contains "%27" or http.request.uri contains "information_schema"',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e http.host -e http.request.uri -Y "http.request.uri contains UNION or http.request.uri contains SELECT"'
  },
  'xss': {
    desc: 'Cross-site scripting attempts in HTTP traffic',
    filter: 'http.request.uri contains "<script" or http.request.uri contains "javascript:" or http.request.uri contains "onerror" or http.request.uri contains "onload" or http.request.uri contains "alert("',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e http.host -e http.request.uri -Y "http.request.uri contains script or http.request.uri contains onerror"'
  },
  'path-traversal': {
    desc: 'Path traversal/LFI attempts in HTTP traffic',
    filter: 'http.request.uri contains "../" or http.request.uri contains "..%2f" or http.request.uri contains "%2e%2e" or http.request.uri contains "/etc/passwd" or http.request.uri contains "\\\\windows\\\\"',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e http.host -e http.request.uri -Y "http.request.uri contains \\"../\\" or http.request.uri contains \\"/etc/passwd\\""'
  },
  'port-scan': {
    desc: 'Port scanning - SYN without ACK, RST floods',
    filter: 'tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.window_size <= 1024',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e tcp.dstport -Y "tcp.flags.syn==1 and tcp.flags.ack==0 and tcp.window_size<=1024" | sort | uniq -c | sort -rn'
  },
  'tls-anomaly': {
    desc: 'TLS anomalies - expired/self-signed certs, weak ciphers, cert errors',
    filter: 'tls.alert_message or (tls.handshake.type == 11 and x509sat.CountryName == "") or (tls.handshake.type == 2 and tls.handshake.ciphersuite == 0x002f)',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e tls.handshake.extensions_server_name -e x509ce.dNSName -e tls.alert_message.desc -Y "tls.alert_message"'
  },
  'icmp-tunnel': {
    desc: 'ICMP tunneling - large ICMP payloads',
    filter: 'icmp and data.len > 48',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e data.len -e data.data -Y "icmp and data.len > 48"'
  },
  'kerberos-attack': {
    desc: 'Kerberoasting/AS-REP roasting - TGS-REQ for SPNs, RC4 encryption',
    filter: 'kerberos.msg_type == 13 or (kerberos.msg_type == 12 and kerberos.etype == 23)',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype -Y "kerberos.msg_type==13 or kerberos.etype==23"'
  },
  'smb-recon': {
    desc: 'SMB reconnaissance - share enumeration, file browsing',
    filter: 'smb2.cmd == 3 or smb2.cmd == 14 or smb.trans2.cmd == 5',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e ip.dst -e smb2.tree -e smb2.filename -Y "smb2.cmd==3 or smb2.cmd==14"'
  },
  'dhcp-rogue': {
    desc: 'Rogue DHCP server detection - multiple DHCP offers from different servers',
    filter: 'dhcp.option.type == 53 and dhcp.option.dhcp == 2',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e ip.src -e dhcp.ip.your -e dhcp.option.subnet_mask -e dhcp.option.router -Y "dhcp.option.dhcp==2"'
  },
  'arp-poison': {
    desc: 'ARP poisoning/spoofing - duplicate IP-to-MAC mappings',
    filter: 'arp.opcode == 2',
    tshark: 'tshark -r {FILE} -T fields -e frame.time -e arp.src.hw_mac -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 -Y "arp.opcode==2" | sort -t"\t" -k3 | uniq -f2 -D'
  }
};

function readUint16(buf, off, le) {
  return le ? buf.readUInt16LE(off) : buf.readUInt16BE(off);
}
function readUint32(buf, off, le) {
  return le ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
}

function parsePcapGlobal(buf) {
  if (buf.length < 24) return null;
  const magic = buf.readUInt32LE(0);
  let le = true;
  if (magic === PCAP_MAGIC_LE || magic === 0xa1b23c4d) le = true; // a1b23c4d: time stamps in nanoseconds
  else if (magic === PCAP_MAGIC_BE || magic === 0x4d3cb2a1) le = false;
  else if (magic === PCAPNG_MAGIC) return { format: 'pcapng', note: 'pcapng detected - use tshark for full parsing' };
  else return null;
  return {
    format: 'pcap',
    le,
    versionMajor: readUint16(buf, 4, le),
    versionMinor: readUint16(buf, 6, le),
    snaplen: readUint32(buf, 16, le),
    linkType: readUint32(buf, 20, le)
  };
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

// Where the IPv4 header starts in the packet at off, or -1. Ethernet with VLAN tags (1), raw IP (101, 12, 14, 228),
// Linux cooked (113, 276) and loopback (0, 108).
function ipv4Start(buf, off, len, linkType) {
  let at = off + { 1: 14, 101: 0, 12: 0, 14: 0, 228: 0, 113: 16, 276: 20, 0: 4, 108: 4 }[linkType];
  if (linkType === 1) {
    while (at + 4 <= off + len && [0x8100, 0x88a8].includes(buf.readUInt16BE(at - 2))) at += 4;
    if (at > off + len || buf.readUInt16BE(at - 2) !== 0x0800) return -1;
  }
  return at + 20 <= off + len && buf[at] >> 4 === 4 ? at : -1; // NaN (unknown link type) fails the comparison
}

function extractSessions(buf, header, opts) {
  const sessions = new Map();
  let offset = 24;
  const le = header.le;
  let pktNum = 0, notRead = 0;

  while (offset + 16 <= buf.length) {
    const tsSec = readUint32(buf, offset, le);
    const tsUsec = readUint32(buf, offset + 4, le);
    const inclLen = readUint32(buf, offset + 8, le);
    const origLen = readUint32(buf, offset + 12, le);
    offset += 16;

    if (offset + inclLen > buf.length) break;
    pktNum++;

    const ipOffset = ipv4Start(buf, offset, inclLen, header.linkType);
    if (ipOffset < 0) notRead++;
    else {
      {
        {
          const ihl = (buf[ipOffset] & 0xf) * 4;
          const totalLen = buf.readUInt16BE(ipOffset + 2);
          const proto = buf[ipOffset + 9];
          const srcIP = `${buf[ipOffset + 12]}.${buf[ipOffset + 13]}.${buf[ipOffset + 14]}.${buf[ipOffset + 15]}`;
          const dstIP = `${buf[ipOffset + 16]}.${buf[ipOffset + 17]}.${buf[ipOffset + 18]}.${buf[ipOffset + 19]}`;

          let srcPort = 0, dstPort = 0;
          if ((proto === 6 || proto === 17) && offset + inclLen >= ipOffset + ihl + 4) {
            srcPort = buf.readUInt16BE(ipOffset + ihl);
            dstPort = buf.readUInt16BE(ipOffset + ihl + 2);
          }

          if (opts.srcFilter && srcIP !== opts.srcFilter && dstIP !== opts.srcFilter) {
            offset += inclLen;
            continue;
          }
          if (opts.dstFilter && dstIP !== opts.dstFilter && srcIP !== opts.dstFilter) {
            offset += inclLen;
            continue;
          }
          if (opts.portFilter && srcPort !== opts.portFilter && dstPort !== opts.portFilter) {
            offset += inclLen;
            continue;
          }

          const ends = [`${srcIP}:${srcPort}`, `${dstIP}:${dstPort}`].sort(); // address and port stay together
          const key = `${ends.join('-')}-${proto}`;
          if (!sessions.has(key)) {
            sessions.set(key, {
              srcIP, srcPort, dstIP, dstPort,
              proto: proto === 6 ? 'TCP' : proto === 17 ? 'UDP' : `IP/${proto}`,
              packets: 0, bytes: 0,
              firstSeen: tsSec,
              lastSeen: tsSec
            });
          }
          const sess = sessions.get(key);
          sess.packets++;
          sess.bytes += origLen;
          sess.lastSeen = tsSec;
        }
      }
    }
    offset += inclLen;
  }

  return { sessions: Array.from(sessions.values()), totalPackets: pktNum, notRead };
}

function extractDNS(buf, header) {
  const queries = [];
  let offset = 24;
  const le = header.le;

  while (offset + 16 <= buf.length) {
    const tsSec = readUint32(buf, offset, le);
    const inclLen = readUint32(buf, offset + 8, le);
    offset += 16;
    if (offset + inclLen > buf.length) break;

    const ipOffset = ipv4Start(buf, offset, inclLen, header.linkType);
    if (ipOffset >= 0 && offset + inclLen >= ipOffset + 20 + 8) {
      {
        const proto = buf[ipOffset + 9];
        const ihl = (buf[ipOffset] & 0xf) * 4;
        if (proto === 17 && ipOffset + ihl + 8 <= offset + inclLen) {
          const udpOff = ipOffset + ihl;
          const srcPort = buf.readUInt16BE(udpOff);
          const dstPort = buf.readUInt16BE(udpOff + 2);
          if (srcPort === 53 || dstPort === 53) {
            const dnsOff = udpOff + 8;
            if (dnsOff + 12 <= offset + inclLen) {
              const flags = buf.readUInt16BE(dnsOff + 2);
              const qdcount = buf.readUInt16BE(dnsOff + 4);
              const isResponse = (flags >> 15) & 1;
              const rcode = flags & 0xf;

              let nameOff = dnsOff + 12;
              let qname = '';
              while (nameOff < offset + inclLen && buf[nameOff] !== 0) {
                const labelLen = buf[nameOff];
                if (labelLen > 63) break;
                nameOff++;
                if (nameOff + labelLen > offset + inclLen) break;
                if (qname) qname += '.';
                qname += buf.slice(nameOff, nameOff + labelLen).toString('ascii');
                nameOff += labelLen;
              }

              if (qname) {
                const srcIP = `${buf[ipOffset + 12]}.${buf[ipOffset + 13]}.${buf[ipOffset + 14]}.${buf[ipOffset + 15]}`;
                let qtype = 0;
                if (nameOff + 3 <= offset + inclLen) qtype = buf.readUInt16BE(nameOff + 1);
                const qtypeStr = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' }[qtype] || String(qtype);
                queries.push({
                  time: new Date(tsSec * 1000).toISOString(),
                  src: srcIP, qname, qtype: qtypeStr,
                  isResponse, rcode
                });
              }
            }
          }
        }
      }
    }
    offset += inclLen;
  }
  return queries;
}

// Requests and answers of HTTP/1.x, read from the reassembled directions of each connection
function extractHTTP(buf, header, opts) {
  const sides = new Map();
  for (let offset = 24; offset + 16 <= buf.length;) {
    const inclLen = readUint32(buf, offset + 8, header.le), tsSec = readUint32(buf, offset, header.le);
    offset += 16;
    if (offset + inclLen > buf.length) break;
    const ip = ipv4Start(buf, offset, inclLen, header.linkType), end = offset + inclLen;
    offset = end;
    if (ip < 0 || buf[ip + 9] !== 6) continue;
    const tcp = ip + (buf[ip] & 0xf) * 4;
    if (tcp + 20 > end) continue;
    const total = buf.readUInt16BE(ip + 2), from = tcp + (buf[tcp + 12] >> 4) * 4;
    const data = buf.subarray(from, total ? Math.min(end, ip + total) : end); // without the padding of short frames
    if (!data.length) continue;
    const src = [...buf.subarray(ip + 12, ip + 16)].join('.'), dst = [...buf.subarray(ip + 16, ip + 20)].join('.');
    const srcPort = buf.readUInt16BE(tcp), dstPort = buf.readUInt16BE(tcp + 2);
    if ((opts.srcFilter && src !== opts.srcFilter && dst !== opts.srcFilter) || (opts.dstFilter && src !== opts.dstFilter && dst !== opts.dstFilter) || (opts.portFilter && srcPort !== opts.portFilter && dstPort !== opts.portFilter)) continue;
    const key = `${src}:${srcPort}>${dst}:${dstPort}`;
    if (!sides.has(key)) sides.set(key, { src, srcPort, dst, dstPort, tsSec, segments: [] });
    sides.get(key).segments.push({ seq: buf.readUInt32BE(tcp + 4), data });
  }
  const out = [];
  for (const { segments, tsSec, ...ends } of sides.values()) {
    const text = joinSegments(segments).toString('latin1');
    for (const m of text.matchAll(/(?:([A-Z]{3,10}) (\S+) HTTP\/1\.[01]|HTTP\/1\.[01] (\d{3})[^\r\n]*)\r\n((?:[^\r\n]+\r\n)*)/g)) {
      const field = (n) => (m[4].match(new RegExp('^' + n + ':[ \\t]*([^\\r\\n]*)', 'im')) || [])[1] || '';
      out.push(m[1]
        ? { type: 'request', connectionStart: new Date(tsSec * 1000).toISOString(), ...ends, method: m[1], host: field('Host'), uri: m[2], userAgent: field('User-Agent') }
        : { type: 'response', connectionStart: new Date(tsSec * 1000).toISOString(), ...ends, status: +m[3], contentType: field('Content-Type'), contentLength: field('Content-Length') });
    }
  }
  return out;
}

function generateTsharkCmd(file, mode) {
  const cmds = {
    sessions: `tshark -r "${file}" -q -z conv,tcp`,
    flows: `tshark -r "${file}" -q -z endpoints,ip`,
    dns: `tshark -r "${file}" -T fields -e frame.time -e ip.src -e dns.qry.name -e dns.qry.type -e dns.flags.rcode -Y "dns"`,
    http: `tshark -r "${file}" -T fields -e frame.time -e ip.src -e ip.dst -e http.request.method -e http.host -e http.request.uri -e http.response.code -Y "http.request or http.response"`,
    stats: `tshark -r "${file}" -q -z io,phs`
  };
  return cmds[mode] || cmds.sessions;
}

function selftest() {
  let passed = 0;

  // 1. Pcap magic detection
  const leBuf = Buffer.alloc(24);
  leBuf.writeUInt32LE(PCAP_MAGIC_LE, 0);
  leBuf.writeUInt16LE(2, 4); leBuf.writeUInt16LE(4, 6);
  leBuf.writeUInt32LE(65535, 16); leBuf.writeUInt32LE(1, 20);
  const hdr = parsePcapGlobal(leBuf);
  console.assert(hdr.format === 'pcap', 'LE pcap detected');
  console.assert(hdr.le === true, 'Little endian');
  console.assert(hdr.versionMajor === 2, 'Version major');
  console.assert(hdr.linkType === 1, 'Ethernet link type');
  console.log('  [1] Pcap global header parsing: PASS');
  passed++;

  // 2. Big-endian pcap
  const beBuf = Buffer.alloc(24);
  beBuf.writeUInt32LE(PCAP_MAGIC_BE, 0);
  const beHdr = parsePcapGlobal(beBuf);
  console.assert(beHdr.format === 'pcap', 'BE pcap detected');
  console.assert(beHdr.le === false, 'Big endian');
  console.log('  [2] Big-endian pcap detection: PASS');
  passed++;

  // 3. Pcapng detection
  const ngBuf = Buffer.alloc(24);
  ngBuf.writeUInt32LE(PCAPNG_MAGIC, 0);
  const ngHdr = parsePcapGlobal(ngBuf);
  console.assert(ngHdr.format === 'pcapng', 'Pcapng detected');
  console.log('  [3] Pcapng detection: PASS');
  passed++;

  // 4. Wireshark filter templates exist and are valid
  const filterNames = Object.keys(WIRESHARK_FILTERS);
  console.assert(filterNames.length >= 10, 'At least 10 filter templates');
  let allFiltersValid = true;
  for (const name of filterNames) {
    const f = WIRESHARK_FILTERS[name];
    if (!f.desc || !f.filter || !f.tshark) { allFiltersValid = false; break; }
    if (f.filter.length < 5) { allFiltersValid = false; break; }
  }
  console.assert(allFiltersValid, 'All filters have desc+filter+tshark');
  console.log(`  [4] ${filterNames.length} Wireshark filter templates valid: PASS`);
  passed++;

  // 5. C2 beacon filter
  const bf = WIRESHARK_FILTERS['c2-beacon'];
  console.assert(bf.filter.includes('http.request'), 'Beacon: http.request');
  console.assert(bf.filter.includes('tls.handshake'), 'Beacon: TLS handshake');
  console.assert(bf.filter.includes('10.0.0.0/8'), 'Beacon: exclude private');
  console.log('  [5] C2 beacon filter content: PASS');
  passed++;

  // 6. Lateral movement filter
  const lf = WIRESHARK_FILTERS['lateral-movement'];
  console.assert(lf.filter.includes('445'), 'Lateral: SMB 445');
  console.assert(lf.filter.includes('3389'), 'Lateral: RDP 3389');
  console.assert(lf.filter.includes('5985'), 'Lateral: WinRM 5985');
  console.log('  [6] Lateral movement filter: PASS');
  passed++;

  // 7. Tshark command generation
  const cmd = generateTsharkCmd('test.pcap', 'sessions');
  console.assert(cmd.includes('tshark -r'), 'tshark -r present');
  console.assert(cmd.includes('test.pcap'), 'Filename in command');
  console.assert(cmd.includes('-z conv'), 'Conversation stats');
  const dnsCmd = generateTsharkCmd('test.pcap', 'dns');
  console.assert(dnsCmd.includes('dns.qry.name'), 'DNS query name field');
  console.log('  [7] Tshark command generation: PASS');
  passed++;

  // 8. Session extraction from synthetic pcap
  const ethHdrLen = 14;
  const ipHdrLen = 20;
  const tcpHdrLen = 20;
  const payloadLen = 10;
  const pktDataLen = ethHdrLen + ipHdrLen + tcpHdrLen + payloadLen;

  const pcap = Buffer.alloc(24 + 2 * (16 + pktDataLen));
  pcap.writeUInt32LE(PCAP_MAGIC_LE, 0);
  pcap.writeUInt16LE(2, 4); pcap.writeUInt16LE(4, 6);
  pcap.writeUInt32LE(65535, 16); pcap.writeUInt32LE(1, 20);

  for (let i = 0; i < 2; i++) {
    const pktOff = 24 + i * (16 + pktDataLen);
    pcap.writeUInt32LE(1000 + i, pktOff);
    pcap.writeUInt32LE(0, pktOff + 4);
    pcap.writeUInt32LE(pktDataLen, pktOff + 8);
    pcap.writeUInt32LE(pktDataLen, pktOff + 12);

    const ethOff = pktOff + 16;
    pcap.writeUInt16BE(0x0800, ethOff + 12);

    const ipOff = ethOff + 14;
    pcap[ipOff] = 0x45;
    pcap.writeUInt16BE(ipHdrLen + tcpHdrLen + payloadLen, ipOff + 2);
    pcap[ipOff + 9] = 6;
    pcap[ipOff + 12] = 192; pcap[ipOff + 13] = 168; pcap[ipOff + 14] = 1; pcap[ipOff + 15] = 100;
    pcap[ipOff + 16] = 10; pcap[ipOff + 17] = 0; pcap[ipOff + 18] = 0; pcap[ipOff + 19] = 1;

    pcap.writeUInt16BE(12345, ipOff + ipHdrLen);
    pcap.writeUInt16BE(443, ipOff + ipHdrLen + 2);
  }

  const result = extractSessions(pcap, { le: true, linkType: 1 }, {});
  console.assert(result.totalPackets === 2, '2 packets parsed');
  console.assert(result.sessions.length === 1, '1 session');
  console.assert(result.sessions[0].packets === 2, '2 packets in session');
  console.assert(result.sessions[0].proto === 'TCP', 'TCP protocol');
  console.log('  [8] Session extraction from synthetic pcap: PASS');
  passed++;

  // 9. DNS extraction smoke test (empty - just verify it runs)
  const dnsResult = extractDNS(pcap, { le: true, linkType: 1 });
  console.assert(Array.isArray(dnsResult), 'DNS returns array');
  console.log('  [9] DNS extraction (smoke): PASS');
  passed++;

  // 10. Attack-specific filters
  const attackFilters = ['sqli', 'xss', 'path-traversal', 'credential-theft', 'kerberos-attack', 'smb-recon'];
  let allAttackValid = true;
  for (const name of attackFilters) {
    if (!WIRESHARK_FILTERS[name]) { allAttackValid = false; break; }
  }
  console.assert(allAttackValid, 'All attack filters exist');
  console.assert(WIRESHARK_FILTERS['sqli'].filter.includes('UNION'), 'SQLi: UNION');
  console.assert(WIRESHARK_FILTERS['xss'].filter.includes('script'), 'XSS: script');
  console.assert(WIRESHARK_FILTERS['kerberos-attack'].filter.includes('kerberos'), 'Kerberos filter');
  console.log('  [10] Attack-specific filter templates: PASS');
  passed++;

  {
    const cap = (...frames) => { const h = Buffer.alloc(24); h.writeUInt32LE(0xa1b23c4d, 0); h.writeUInt32LE(1, 20); return Buffer.concat([h, ...frames.map((f) => { const p = Buffer.alloc(16); p.writeUInt32LE(f.length, 8); p.writeUInt32LE(f.length, 12); return Buffer.concat([p, f]); })]); };
    const tcp = (sp, dp, seq, text, vlan) => { const f = Buffer.alloc(54 + text.length); f[14] = 0x45; f.writeUInt16BE(40 + text.length, 16); f[23] = 6; Buffer.from([10, 0, 0, 5, 10, 0, 0, 9]).copy(f, 26); f.writeUInt16BE(sp, 34); f.writeUInt16BE(dp, 36); f.writeUInt32BE(seq, 38); f[46] = 0x50; f.write(text, 54, 'latin1'); return Buffer.concat([f.subarray(0, 12), Buffer.from(vlan ? '810000050800' : '0800', 'hex'), f.subarray(14), Buffer.alloc(Math.max(0, 60 - f.length))]); };
    const file = cap(tcp(1, 2, 1, ''), tcp(2, 1, 1, '', true)), head = parsePcapGlobal(file);
    console.assert(head && extractSessions(file, head, {}).sessions.length === 2, 'port 1 to 2 and port 2 to 1 are two sessions (nanosecond file, VLAN tag)');
    const web = cap(tcp(4000, 80, 1, ''), tcp(4000, 80, 9, '1.1\r\nHost: h\r\n\r\n'), tcp(4000, 80, 1, 'GET /x H'), tcp(4000, 80, 9, 'TTP/'));
    console.assert(extractHTTP(web, head, {}).length === 0, 'HTTP: broken text gives nothing');
    const ok = extractHTTP(cap(tcp(4000, 80, 1, ''), tcp(4000, 80, 9, 'TTP/1.1\r\nHost: h\r\n\r\n'), tcp(4000, 80, 1, 'GET /x H')), head, {});
    console.assert(ok.length === 1 && ok[0].host === 'h' && ok[0].uri === '/x', 'HTTP request over two segments in the wrong order');
    passed++;
    console.assert(!/kerberos\.msg\.type|tls\.alert(?!_)|bindRequest\.mechanism|contains \.\./.test(JSON.stringify(WIRESHARK_FILTERS)), 'field names that Wireshark does not have');
    console.log('  [11] Sessions, link forms and HTTP: PASS');
  }

  console.log(`\nSELFTEST OK (${passed} checks passed)`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(USAGE);
    process.exit(0);
  }
  if (args.includes('--selftest')) { selftest(); process.exit(0); }

  const getArg = (flag) => { const i = args.indexOf(flag); return i !== -1 && args[i + 1] ? args[i + 1] : null; };

  if (args.includes('--list-filters')) {
    for (const [name, f] of Object.entries(WIRESHARK_FILTERS)) {
      console.log(`  ${name.padEnd(22)} ${f.desc}`);
    }
    process.exit(0);
  }

  const wfName = getArg('--wireshark-filter');
  if (wfName) {
    const f = WIRESHARK_FILTERS[wfName];
    if (!f) {
      console.error(`Unknown filter: ${wfName}. Use --list-filters.`);
      process.exit(1);
    }
    console.log(`# ${f.desc}`);
    console.log(`# Wireshark display filter:`);
    console.log(f.filter);
    console.log(`\n# tshark command:`);
    console.log(f.tshark.replace('{FILE}', '<capture.pcap>'));
    process.exit(0);
  }

  const pcapFile = args.find(a => !a.startsWith('--') && a !== getArg('--output') && a !== getArg('--src') && a !== getArg('--dst') && a !== getArg('--port') && a !== getArg('--filter-for'));
  if (!pcapFile) { console.error('Error: pcap file required'); process.exit(1); }
  if (!fs.existsSync(pcapFile)) { console.error(`File not found: ${pcapFile}`); process.exit(1); }

  const buf = fs.readFileSync(pcapFile);
  const header = parsePcapGlobal(buf);
  if (!header) { console.error('Not a pcap/pcapng file'); process.exit(1); }

  if (header.format === 'pcapng') {
    console.log('pcapng detected. Use tshark for full parsing:');
    console.log(generateTsharkCmd(pcapFile, args.includes('--dns') ? 'dns' : args.includes('--http') ? 'http' : 'sessions'));
    process.exit(0);
  }

  const opts = {
    srcFilter: getArg('--src') || null,
    dstFilter: getArg('--dst') || null,
    portFilter: getArg('--port') ? parseInt(getArg('--port'), 10) : null
  };

  if (args.includes('--tshark-cmd')) {
    const mode = args.includes('--dns') ? 'dns' : args.includes('--http') ? 'http' : args.includes('--stats') ? 'stats' : args.includes('--flows') ? 'flows' : 'sessions';
    console.log(generateTsharkCmd(pcapFile, mode));
    process.exit(0);
  }

  const filterFor = getArg('--filter-for');
  if (filterFor) {
    const f = WIRESHARK_FILTERS[filterFor];
    if (!f) {
      const matches = Object.keys(WIRESHARK_FILTERS).filter(k => k.includes(filterFor));
      if (matches.length > 0) {
        const mf = WIRESHARK_FILTERS[matches[0]];
        console.log(`# ${mf.desc}`);
        console.log(mf.filter);
        console.log(`\n# tshark command:`);
        console.log(mf.tshark.replace('{FILE}', pcapFile));
      } else {
        console.error(`Unknown filter: ${filterFor}. Use --list-filters.`);
        process.exit(1);
      }
    } else {
      console.log(`# ${f.desc}`);
      console.log(f.filter);
      console.log(`\n# tshark command:`);
      console.log(f.tshark.replace('{FILE}', pcapFile));
    }
    process.exit(0);
  }

  if (![1, 101, 12, 14, 228, 113, 276, 0, 108].includes(header.linkType)) { console.error(`NOT ANALYZED: link type ${header.linkType} is not supported`); process.exit(2); }
  const { notRead } = extractSessions(buf, header, {});
  if (notRead) console.error(`${notRead} packet(s) are not IPv4 (IPv6, ARP and others) and were left out`);

  let output = '';
  if (args.includes('--http')) {
    const items = extractHTTP(buf, header, opts);
    output = args.includes('--json') ? JSON.stringify(items, null, 2) : [`HTTP messages (${items.length} total)`, '='.repeat(80),
      ...items.map((x) => `${x.src}:${x.srcPort} -> ${x.dst}:${x.dstPort}  ${x.type === 'request' ? `${x.method} ${x.host}${x.uri}` : `${x.status} ${x.contentType} ${x.contentLength}`}`)].join('\n');
  } else if (args.includes('--dns')) {
    const queries = extractDNS(buf, header);
    if (args.includes('--json')) {
      output = JSON.stringify(queries, null, 2);
    } else {
      output = `DNS Queries (${queries.length} total)\n${'='.repeat(80)}\n`;
      output += 'Time                        Source          Query                                  Type\n';
      for (const q of queries) {
        output += `${q.time.padEnd(28)}${q.src.padEnd(16)}${q.qname.substring(0, 38).padEnd(39)}${q.qtype}\n`;
      }
    }
  } else {
    const result = extractSessions(buf, header, opts);
    const sessions = result.sessions.sort((a, b) => b.bytes - a.bytes);

    if (args.includes('--json')) {
      output = JSON.stringify(sessions, null, 2);
    } else if (args.includes('--stats')) {
      const protoCount = {};
      let totalBytes = 0, totalPkts = 0;
      for (const s of sessions) {
        protoCount[s.proto] = (protoCount[s.proto] || 0) + s.packets;
        totalBytes += s.bytes;
        totalPkts += s.packets;
      }
      output = `Traffic Statistics\n${'='.repeat(60)}\n`;
      output += `Total packets: ${result.totalPackets}\n`;
      output += `Total sessions: ${sessions.length}\n`;
      output += `Total bytes: ${totalBytes}\n\n`;
      output += `Protocol distribution:\n`;
      for (const [proto, count] of Object.entries(protoCount)) {
        output += `  ${proto.padEnd(8)} ${count} packets (${(count / totalPkts * 100).toFixed(1)}%)\n`;
      }
    } else {
      const title = args.includes('--flows') ? 'Flows' : 'Sessions';
      output = `${title} (${sessions.length} from ${result.totalPackets} packets)\n${'='.repeat(90)}\n`;
      output += 'Source              Port  Dest                Port  Proto  Pkts     Bytes      Duration\n';
      for (const s of sessions) {
        const dur = s.lastSeen - s.firstSeen;
        output += `${s.srcIP.padEnd(20)}${String(s.srcPort).padEnd(6)}${s.dstIP.padEnd(20)}${String(s.dstPort).padEnd(6)}${s.proto.padEnd(7)}${String(s.packets).padEnd(9)}${String(s.bytes).padEnd(11)}${dur}s\n`;
      }
    }
  }

  const outFile = getArg('--output');
  if (outFile) {
    fs.writeFileSync(outFile, output + '\n', 'utf8');
    console.error(`Output written to ${outFile}`);
  } else {
    console.log(output);
  }
}

main();
