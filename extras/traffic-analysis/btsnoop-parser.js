#!/usr/bin/env node
'use strict';

// btsnoop-parser.js - Parse Bluetooth btsnoop capture files.
// Extracts device names, MAC addresses, OBEX file transfers, and L2CAP data.
// Zero dependencies (Node stdlib only). For authorized forensic/CTF use.
//
// Usage:
//   node btsnoop-parser.js <file.bin> [--obex] [--devices] [--summary] [--json] [--selftest]

const fs = require('fs');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// btsnoop file format (see BT Snoop File Format spec)
// ---------------------------------------------------------------------------
// Header: 16 bytes
//   8 bytes: magic "btsnoop\0"
//   4 bytes: version (big-endian, must be 1)
//   4 bytes: datalink type (1001=HCI unencapsulated, 1002=HCI UART, 1003=HCI BCSP, 1004=HCI serial)
//
// Each record:
//   4 bytes: original length (BE)
//   4 bytes: included length (BE)
//   4 bytes: packet flags (BE)
//     bit 0: 0=sent, 1=received
//     bit 1: 0=data, 1=command/event
//   4 bytes: cumulative drops (BE)
//   8 bytes: timestamp (BE, microseconds since Jan 1 0000)
//   N bytes: packet data

const BTSNOOP_MAGIC = Buffer.from('btsnoop\0');
const BTSNOOP_EPOCH_OFFSET = BigInt('0x00dcddb30f2f8000'); // microseconds from year 0 to Unix epoch

function parseBtsnoopHeader(buf) {
  if (buf.length < 16) throw new Error('File too short for btsnoop header');
  if (!buf.subarray(0, 8).equals(BTSNOOP_MAGIC)) {
    throw new Error('Not a btsnoop file (bad magic: ' + buf.subarray(0, 8).toString('hex') + ')');
  }
  const version = buf.readUInt32BE(8);
  const datalink = buf.readUInt32BE(12);
  return { version, datalink };
}

function* iterRecords(buf) {
  let off = 16;
  let idx = 0;
  while (off + 24 <= buf.length) {
    const origLen  = buf.readUInt32BE(off);
    const inclLen  = buf.readUInt32BE(off + 4);
    const flags    = buf.readUInt32BE(off + 8);
    const drops    = buf.readUInt32BE(off + 12);
    // Timestamp: 8 bytes big-endian microseconds since year 0
    const tsHi     = buf.readUInt32BE(off + 16);
    const tsLo     = buf.readUInt32BE(off + 20);
    const tsMicro  = (BigInt(tsHi) << 32n) | BigInt(tsLo);
    const tsUnix   = Number((tsMicro - BTSNOOP_EPOCH_OFFSET) / 1000000n);

    off += 24;
    if (off + inclLen > buf.length) break;
    const data = buf.subarray(off, off + inclLen);
    const sent = (flags & 1) === 0;
    const isCmd = (flags & 2) !== 0;
    yield { idx: idx++, origLen, inclLen, sent, isCmd, drops, tsUnix, data };
    off += inclLen;
  }
}

// ---------------------------------------------------------------------------
// HCI packet parsing
// ---------------------------------------------------------------------------
function parseHCIPacket(record) {
  const data = record.data;
  if (data.length < 1) return null;

  // For HCI UART (datalink 1002), first byte is packet indicator
  // 1=Command, 2=ACL, 3=SCO, 4=Event
  // For HCI unencapsulated (1001), the type comes from flags
  let type, payload;
  if (record.datalink === 1002) {
    type = data[0];
    payload = data.subarray(1);
  } else {
    // HCI unencapsulated - use flags to determine type
    if (record.isCmd && record.sent) type = 1;      // HCI Command (host -> controller)
    else if (record.isCmd && !record.sent) type = 4; // HCI Event (controller -> host)
    else type = 2; // ACL data (either direction)
    payload = data;
  }

  return { type, payload };
}

// ---------------------------------------------------------------------------
// Bluetooth name and address extraction
// ---------------------------------------------------------------------------
function extractDeviceInfo(records, datalink) {
  const devices = new Map(); // MAC -> { name, role, firstSeen }
  const names = [];
  const macs = [];

  for (const rec of records) {
    const hci = parseHCIPacket({ ...rec, datalink });
    if (!hci) continue;

    // HCI Event: Remote Name Request Complete (0x07)
    if (hci.type === 4 && hci.payload.length > 2) {
      const eventCode = hci.payload[0];
      if (eventCode === 0x07 && hci.payload.length >= 9) {
        // status(1) + bdaddr(6) + name(248)
        const status = hci.payload[2];
        if (status === 0) {
          const mac = Array.from(hci.payload.subarray(3, 9)).reverse()
            .map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
          let nameEnd = 9;
          while (nameEnd < hci.payload.length && hci.payload[nameEnd] !== 0) nameEnd++;
          const name = hci.payload.subarray(9, nameEnd).toString('utf8');
          if (name) {
            devices.set(mac, { name, firstSeen: rec.tsUnix });
            names.push({ mac, name });
          }
        }
      }

      // Connection Complete (0x03)
      if (eventCode === 0x03 && hci.payload.length >= 13) {
        const status = hci.payload[2];
        if (status === 0) {
          const handle = hci.payload.readUInt16LE(3);
          const mac = Array.from(hci.payload.subarray(5, 11)).reverse()
            .map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
          if (!devices.has(mac)) devices.set(mac, { firstSeen: rec.tsUnix });
          macs.push({ mac, handle });
        }
      }

      // Inquiry Result (0x02) or Extended Inquiry Result (0x2F)
      if ((eventCode === 0x02 || eventCode === 0x2F) && hci.payload.length >= 8) {
        const numResponses = hci.payload[2];
        // For standard inquiry, each response has 14 bytes starting at offset 3
        if (eventCode === 0x02 && numResponses > 0) {
          for (let i = 0; i < numResponses; i++) {
            const base = 3 + i * 14;
            if (base + 6 <= hci.payload.length) {
              const mac = Array.from(hci.payload.subarray(base, base + 6)).reverse()
                .map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
              if (!devices.has(mac)) devices.set(mac, { firstSeen: rec.tsUnix });
              macs.push({ mac });
            }
          }
        }
        // Extended Inquiry Result
        if (eventCode === 0x2F && hci.payload.length >= 17) {
          const mac = Array.from(hci.payload.subarray(3, 9)).reverse()
            .map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
          // EIR data starts at offset 17, look for Complete Local Name (type 0x09) or Shortened (0x08)
          let eirOff = 17;
          while (eirOff + 1 < hci.payload.length) {
            const eirLen = hci.payload[eirOff];
            if (eirLen === 0) break;
            if (eirOff + 1 + eirLen > hci.payload.length) break;
            const eirType = hci.payload[eirOff + 1];
            if ((eirType === 0x09 || eirType === 0x08) && eirLen > 1) {
              const name = hci.payload.subarray(eirOff + 2, eirOff + 1 + eirLen).toString('utf8');
              devices.set(mac, { ...(devices.get(mac) || {}), name, firstSeen: rec.tsUnix });
              names.push({ mac, name });
            }
            eirOff += 1 + eirLen;
          }
          if (!devices.has(mac)) devices.set(mac, { firstSeen: rec.tsUnix });
        }
      }
    }

    // ACL data: look for Bluetooth Name in SDP or L2CAP
    if (hci.type === 2 && hci.payload.length >= 4) {
      // L2CAP header: handle(2) + length(2) + L2CAP length(2) + CID(2)
      // Look for OBEX or RFCOMM data inside
      const aclData = hci.payload;
      // Search for readable device name strings
      const str = aclData.toString('utf8');
      // Look for common phone name patterns
      const phoneMatch = str.match(/([A-Z][a-z]+(?:\s+[A-Z][a-z]+)*(?:\s+[A-Z0-9]+)*)/);
      // Don't add noise - only specific patterns
    }
  }

  return { devices, names, macs };
}

// ---------------------------------------------------------------------------
// OBEX extraction
// ---------------------------------------------------------------------------
function extractOBEX(records, datalink) {
  const files = [];
  const obexData = [];

  for (const rec of records) {
    const hci = parseHCIPacket({ ...rec, datalink });
    if (!hci || hci.type !== 2) continue;

    const payload = hci.payload;
    if (payload.length < 8) continue;

    // ACL header: connection handle (2 LE) + data length (2 LE)
    const aclLen = payload.readUInt16LE(2) & 0x3FFF;
    if (4 + aclLen > payload.length) continue;

    // L2CAP header: length (2 LE) + channel ID (2 LE)
    if (payload.length < 8) continue;
    const l2capLen = payload.readUInt16LE(4);
    const cid = payload.readUInt16LE(6);

    // RFCOMM is on dynamic channels (CID >= 0x0040)
    // OBEX runs over RFCOMM
    const l2capData = payload.subarray(8, 8 + l2capLen);

    // Look for OBEX opcodes in the data
    // OBEX PUT: 0x02 (without final bit) or 0x82 (final)
    // OBEX GET: 0x03 or 0x83
    // OBEX CONNECT: 0x80
    if (l2capData.length < 3) continue;

    // RFCOMM header: address(1) + control(1) + length(1-2)
    // We need to look deeper for OBEX inside RFCOMM
    // Simple heuristic: search for OBEX headers in the data
    for (let i = 0; i < l2capData.length - 3; i++) {
      const byte = l2capData[i];
      // OBEX PUT Final (0x82) or PUT (0x02)
      if ((byte === 0x82 || byte === 0x02) && i + 3 < l2capData.length) {
        const obexLen = l2capData.readUInt16BE(i + 1);
        if (obexLen > 3 && obexLen <= l2capData.length - i) {
          const obexBody = l2capData.subarray(i + 3, i + obexLen);
          // Parse OBEX headers
          let j = 0;
          let fileName = null;
          let fileBody = null;
          while (j < obexBody.length) {
            const hdrId = obexBody[j];
            if (hdrId === 0x01 && j + 3 <= obexBody.length) {
              // Name header (Unicode)
              const hdrLen = obexBody.readUInt16BE(j + 1);
              if (j + hdrLen <= obexBody.length) {
                // UTF-16BE name, null-terminated
                const nameBytes = obexBody.subarray(j + 3, j + hdrLen);
                fileName = '';
                for (let k = 0; k + 1 < nameBytes.length; k += 2) {
                  const ch = nameBytes.readUInt16BE(k);
                  if (ch === 0) break;
                  fileName += String.fromCharCode(ch);
                }
                j += hdrLen;
              } else break;
            } else if ((hdrId === 0x48 || hdrId === 0x49) && j + 3 <= obexBody.length) {
              // Body (0x48) or End-of-Body (0x49)
              const hdrLen = obexBody.readUInt16BE(j + 1);
              if (j + hdrLen <= obexBody.length) {
                fileBody = obexBody.subarray(j + 3, j + hdrLen);
                j += hdrLen;
              } else break;
            } else if ((hdrId & 0xC0) === 0x00 || (hdrId & 0xC0) === 0x40) {
              // Unicode or byte sequence header
              if (j + 3 > obexBody.length) break;
              const hdrLen = obexBody.readUInt16BE(j + 1);
              if (hdrLen < 3 || j + hdrLen > obexBody.length) break;
              j += hdrLen;
            } else if ((hdrId & 0xC0) === 0x80) {
              // 1-byte header
              j += 2;
            } else if ((hdrId & 0xC0) === 0xC0) {
              // 4-byte header
              j += 5;
            } else {
              j++;
            }
          }
          if (fileName || fileBody) {
            files.push({ fileName, bodyLen: fileBody ? fileBody.length : 0, bodyHex: fileBody ? fileBody.toString('hex').substring(0, 100) : '' });
          }
        }
      }
    }

    // Also collect raw L2CAP data for manual inspection
    if (l2capData.length > 0) {
      obexData.push({ cid, len: l2capData.length, hexPreview: l2capData.subarray(0, Math.min(32, l2capData.length)).toString('hex') });
    }
  }

  return { files, obexData };
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
function analyzeBtsnoop(filePath, opts) {
  const buf = fs.readFileSync(filePath);
  const hdr = parseBtsnoopHeader(buf);
  const records = [...iterRecords(buf)];

  const result = {
    header: hdr,
    recordCount: records.length,
    devices: null,
    obex: null,
  };

  if (opts.devices || opts.summary) {
    result.devices = extractDeviceInfo(records, hdr.datalink);
  }

  if (opts.obex || opts.summary) {
    result.obex = extractOBEX(records, hdr.datalink);
  }

  return result;
}

function formatOutput(result, opts) {
  if (opts.json) {
    const out = {
      header: result.header,
      records: result.recordCount,
    };
    if (result.devices) {
      out.devices = {};
      for (const [mac, info] of result.devices.devices) {
        out.devices[mac] = info;
      }
    }
    if (result.obex) {
      out.obex = result.obex;
    }
    return JSON.stringify(out, null, 2);
  }

  const lines = [];
  lines.push(`btsnoop capture: version ${result.header.version}, datalink ${result.header.datalink}`);
  lines.push(`Records: ${result.recordCount}`);

  if (result.devices) {
    lines.push('');
    lines.push('=== Bluetooth Devices ===');
    if (result.devices.devices.size === 0) {
      lines.push('No device names found via HCI events.');
      if (result.devices.macs.length > 0) {
        lines.push('MAC addresses seen:');
        for (const m of result.devices.macs) {
          lines.push(`  ${m.mac}${m.handle !== undefined ? ' (handle: ' + m.handle + ')' : ''}`);
        }
      }
    } else {
      for (const [mac, info] of result.devices.devices) {
        lines.push(`  ${mac} - ${info.name || '(unknown)'}`);
      }
    }

    // SHA-1 hint for the challenge format
    if (result.devices.devices.size > 0) {
      lines.push('');
      lines.push('SHA-1 candidates (MAC+Name):');
      for (const [mac, info] of result.devices.devices) {
        if (info.name) {
          const input = mac + info.name;
          const sha1 = crypto.createHash('sha1').update(input).digest('hex');
          lines.push(`  SHA1("${input}") = ${sha1}`);
        }
      }
    }
  }

  if (result.obex) {
    lines.push('');
    lines.push('=== OBEX Transfers ===');
    if (result.obex.files.length === 0) {
      lines.push('No OBEX file transfers found.');
    } else {
      for (const f of result.obex.files) {
        lines.push(`  File: ${f.fileName || '(unnamed)'}, Body: ${f.bodyLen} bytes`);
        if (f.bodyHex) lines.push(`    Preview: ${f.bodyHex}`);
      }
    }
    if (opts.summary && result.obex.obexData.length > 0) {
      lines.push('');
      lines.push(`L2CAP data segments: ${result.obex.obexData.length}`);
      const cids = [...new Set(result.obex.obexData.map(d => d.cid))];
      lines.push(`Channel IDs: ${cids.map(c => '0x' + c.toString(16)).join(', ')}`);
    }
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

  // Test 1: btsnoop header parsing
  const hdrBuf = Buffer.alloc(16);
  BTSNOOP_MAGIC.copy(hdrBuf, 0);
  hdrBuf.writeUInt32BE(1, 8);    // version
  hdrBuf.writeUInt32BE(1001, 12); // datalink HCI unencapsulated
  const hdr = parseBtsnoopHeader(hdrBuf);
  assert(hdr.version === 1, `Version: expected 1, got ${hdr.version}`);
  assert(hdr.datalink === 1001, `Datalink: expected 1001, got ${hdr.datalink}`);

  // Test 2: Invalid magic detection
  const badBuf = Buffer.alloc(16);
  badBuf.write('notbtsnp', 0, 'ascii');
  try {
    parseBtsnoopHeader(badBuf);
    assert(false, 'Bad magic should throw');
  } catch (e) {
    assert(e.message.includes('Not a btsnoop'), `Bad magic error: ${e.message}`);
  }

  // Test 3: Build a minimal btsnoop with HCI Event (Remote Name Request Complete)
  function buildTestBtsnoop() {
    const header = Buffer.alloc(16);
    BTSNOOP_MAGIC.copy(header, 0);
    header.writeUInt32BE(1, 8);     // version
    header.writeUInt32BE(1001, 12); // HCI unencapsulated

    // HCI Event: Remote Name Request Complete
    // Event code 0x07, param length, status(0), BD_ADDR(6), name(up to 248)
    const name = Buffer.from('TestPhone');
    const bdAddr = Buffer.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // reversed in event
    const event = Buffer.alloc(2 + 1 + 6 + name.length + 1);
    event[0] = 0x07;  // event code
    event[1] = 1 + 6 + name.length + 1; // param length
    event[2] = 0;      // status success
    bdAddr.copy(event, 3); // BD_ADDR (in LSB order in HCI)
    name.copy(event, 9);
    event[9 + name.length] = 0; // null terminator

    // btsnoop record header
    const recHdr = Buffer.alloc(24);
    recHdr.writeUInt32BE(event.length, 0);  // original length
    recHdr.writeUInt32BE(event.length, 4);  // included length
    recHdr.writeUInt32BE(0x03, 8);          // flags: received (bit0=1) + command/event (bit1=1)
    recHdr.writeUInt32BE(0, 12);            // drops
    // Timestamp: use a known value
    const ts = BTSNOOP_EPOCH_OFFSET + BigInt(1000000000) * 1000000n; // 1 billion seconds after epoch
    recHdr.writeUInt32BE(Number(ts >> 32n), 16);
    recHdr.writeUInt32BE(Number(ts & 0xFFFFFFFFn), 20);

    return Buffer.concat([header, recHdr, event]);
  }

  const testBuf = buildTestBtsnoop();
  const tmpFile = require('path').join(require('os').tmpdir(), 'bt_test_' + process.pid + '.bin');
  fs.writeFileSync(tmpFile, testBuf);

  const result = analyzeBtsnoop(tmpFile, { devices: true, obex: true, summary: true });
  assert(result.recordCount === 1, `Record count: expected 1, got ${result.recordCount}`);
  assert(result.devices.devices.size === 1, `Devices: expected 1, got ${result.devices.devices.size}`);

  // The MAC should be reversed: 66:55:44:33:22:11
  const expectedMAC = '66:55:44:33:22:11';
  assert(result.devices.devices.has(expectedMAC), `MAC ${expectedMAC} found`);
  const devInfo = result.devices.devices.get(expectedMAC);
  assert(devInfo && devInfo.name === 'TestPhone', `Name: expected TestPhone, got ${devInfo ? devInfo.name : 'null'}`);

  // Test 4: SHA-1 computation
  const sha1 = crypto.createHash('sha1').update(expectedMAC + 'TestPhone').digest('hex');
  const output = formatOutput(result, {});
  assert(output.includes(sha1), `SHA-1 hash in output`);

  // Test 5: JSON output
  const jsonOut = formatOutput(result, { json: true });
  const parsed = JSON.parse(jsonOut);
  assert(parsed.records === 1, 'JSON record count');
  assert(parsed.devices[expectedMAC].name === 'TestPhone', 'JSON device name');

  // Test 6: Summary output formatting
  assert(output.includes('btsnoop capture'), 'Summary header present');
  assert(output.includes('Bluetooth Devices'), 'Devices section present');

  // Test 7: Empty file handling
  const emptyBuf = Buffer.alloc(16);
  BTSNOOP_MAGIC.copy(emptyBuf, 0);
  emptyBuf.writeUInt32BE(1, 8);
  emptyBuf.writeUInt32BE(1001, 12);
  fs.writeFileSync(tmpFile, emptyBuf);
  const emptyResult = analyzeBtsnoop(tmpFile, { devices: true, summary: true });
  assert(emptyResult.recordCount === 0, 'Empty: no records');

  // Cleanup
  try { fs.unlinkSync(tmpFile); } catch (_) {}

  console.log(`\nbtsnoop-parser.js selftest: ${pass} passed, ${fail} failed`);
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
    console.log(`btsnoop-parser.js - Parse Bluetooth btsnoop capture files

Usage: node btsnoop-parser.js <file.bin> [options]

Options:
  --devices    Extract device names and MAC addresses
  --obex       Extract OBEX file transfers
  --summary    Show all available information (default)
  --json       Output as JSON
  --selftest   Run self-tests

Examples:
  node btsnoop-parser.js capture.bin --summary
  node btsnoop-parser.js capture.bin --devices --json`);
    process.exit(0);
  }

  const filePath = args.find(a => !a.startsWith('--'));
  if (!filePath || !fs.existsSync(filePath)) {
    console.error('Error: file not found:', filePath);
    process.exit(1);
  }

  const opts = {
    devices: args.includes('--devices'),
    obex: args.includes('--obex'),
    summary: args.includes('--summary'),
    json: args.includes('--json'),
  };
  if (!opts.devices && !opts.obex && !opts.summary) {
    opts.summary = true;
    opts.devices = true;
    opts.obex = true;
  }
  if (opts.summary) {
    opts.devices = true;
    opts.obex = true;
  }

  const result = analyzeBtsnoop(filePath, opts);
  console.log(formatOutput(result, opts));
}

main();
