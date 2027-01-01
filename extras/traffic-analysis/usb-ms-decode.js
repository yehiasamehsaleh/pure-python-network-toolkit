#!/usr/bin/env node
'use strict';
/*
 * usb-ms-decode.js - carve a transferred file / block image from a USB Mass Storage
 * (Bulk-Only Transport, SCSI) packet capture.
 *
 * Sibling to usb-hid-decode.js (keyboard HID) in this skill: that tool decodes interrupt-endpoint
 * HID reports; this one reconstructs a block device image from bulk-endpoint mass-storage transfers.
 * USB BBB framing: a 31-byte Command Block Wrapper (signature 'USBC') carries a SCSI CDB
 * (READ(10)=0x28 / WRITE(10)=0x2A, LBA + block count), the data phase carries the sectors, and a
 * 13-byte Command Status Wrapper (signature 'USBS') ends the command. Sectors are placed by LBA
 * (not capture order) into a sparse image, then the leading magic identifies the carved file.
 *
 * Node stdlib only (fs, crypto) - zero dependencies.
 *
 *   node usb-ms-decode.js --pcap cap.pcap
 *   node usb-ms-decode.js --pcap cap.pcap --out image.bin --json
 *   node usb-ms-decode.js --pcap cap.pcap --op read
 *   node usb-ms-decode.js --selftest
 *
 * Forensics / authorized analysis of captures you own.
 */

const fs = require('fs');
const crypto = require('crypto');

// ---- SCSI opcodes we carve ----
const SCSI = { 0x88: 'READ16', 0x8A: 'WRITE16', 0xA8: 'READ12', 0xAA: 'WRITE12', 0x28: 'READ10', 0x2A: 'WRITE10', 0x08: 'READ6', 0x0A: 'WRITE6' };
const READ_OPS = new Set([0x28, 0x08, 0x88, 0xA8]);
const WRITE_OPS = new Set([0x2A, 0x0A, 0x8A, 0xAA]);

function isSig(buf, s) {
  return buf.length >= 4 && buf[0] === s.charCodeAt(0) && buf[1] === s.charCodeAt(1) &&
    buf[2] === s.charCodeAt(2) && buf[3] === s.charCodeAt(3);
}

// ---- pcap + usbmon URB parser (consistent with usb-hid-decode.js conventions) ----
function parsePcap(buf) {
  if (buf.length < 24) throw new Error('pcap too short');
  const magic = buf.readUInt32LE(0);
  let le;
  if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) le = true;        // us / ns little-endian
  else if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) le = false;  // byte-swapped
  else throw new Error('not a pcap (bad magic 0x' + magic.toString(16) + ')');
  const u32 = (o) => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  const linktype = u32(20);
  let urbHeaderSize;
  if (linktype === 220) urbHeaderSize = 64;      // DLT_USB_LINUX_MMAPPED
  else if (linktype === 189) urbHeaderSize = 48; // DLT_USB_LINUX
  else throw new Error('unsupported link type ' + linktype + ' (expected 189 or 220 for USB)');

  const records = [];
  let off = 24;
  while (off + 16 <= buf.length) {
    const inclLen = u32(off + 8);
    const pktStart = off + 16;
    if (pktStart + inclLen > buf.length) break;
    if (inclLen >= urbHeaderSize) {
      const type = buf[pktStart + 8];      // 'S'=0x53 submit, 'C'=0x43 complete
      const xferType = buf[pktStart + 9];  // 3 = bulk
      const epnum = buf[pktStart + 10];    // bit7 = IN
      const dataLen = le ? buf.readUInt32LE(pktStart + 36) : buf.readUInt32BE(pktStart + 36);
      const urbLen = u32(pktStart + 32);   // bytes really transferred; the capture may hold fewer
      const avail = Math.max(0, Math.min(dataLen, inclLen - urbHeaderSize));
      const data = buf.subarray(pktStart + urbHeaderSize, pktStart + urbHeaderSize + avail);
      records.push({ type, xferType, epnum, dirIn: (epnum & 0x80) !== 0, data, missing: Math.max(dataLen, urbLen) - avail });
    }
    off = pktStart + inclLen;
  }
  return { linktype, le, records };
}

// ---- carve block image from the mass-storage command/data/status flow ----
function carve(records, opts) {
  opts = opts || {};
  const opFilter = opts.op || 'both';   // read|write|both
  const defaultBs = opts.blockSize || 512;
  const ops = {};
  let cbwCount = 0;
  const placed = [];       // {lba, buf, bs}
  let pending = null;
  let missing = 0;

  const finalize = () => {
    if (pending && pending.chunks.length) {
      placed.push({ lba: pending.lba, buf: Buffer.concat(pending.chunks), bs: pending.bs });
    }
    pending = null;
  };

  for (const r of records) {
    // The byte-carrying record for a transfer: IN on completion, OUT on submission.
    const carries = (r.dirIn && r.type === 0x43) || (!r.dirIn && r.type === 0x53);
    if (!carries) continue;
    const d = r.data;

    if (d.length === 31 && isSig(d, 'USBC')) {
      finalize();
      cbwCount++;
      const op = d[15];
      const name = SCSI[op];
      if (!name) { pending = null; continue; }           // unsupported opcode -> no data phase
      ops[name] = (ops[name] || 0) + 1;
      if (opFilter === 'read' && !READ_OPS.has(op)) { pending = null; continue; }
      if (opFilter === 'write' && !WRITE_OPS.has(op)) { pending = null; continue; }
      const dtl = d.readUInt32LE(8);                     // dCBWDataTransferLength (USB wire = LE)
      let lba, blocks;
      if (op === 0x28 || op === 0x2A) {                  // READ(10)/WRITE(10): SCSI CDB is big-endian
        lba = d.readUInt32BE(17);                        // CDB[2..5]
        blocks = d.readUInt16BE(22);                     // CDB[7..8]
      } else if (op === 0xA8 || op === 0xAA) {           // READ(12)/WRITE(12)
        lba = d.readUInt32BE(17);
        blocks = d.readUInt32BE(21);
      } else if (op === 0x88 || op === 0x8A) {           // READ(16)/WRITE(16)
        lba = Number(d.readBigUInt64BE(17));
        blocks = d.readUInt32BE(25);
      } else {                                           // READ(6)/WRITE(6): 21-bit LBA, 8-bit length
        lba = ((d[16] & 0x1f) << 16) | (d[17] << 8) | d[18];
        blocks = d[19] === 0 ? 256 : d[19];
      }
      const bs = (!opts.blockSizeExplicit && blocks > 0 && dtl > 0 && dtl % blocks === 0)
        ? dtl / blocks : defaultBs;
      pending = (dtl > 0) ? { lba, remaining: dtl, bs, chunks: [] } : null;
      continue;
    }

    if (d.length === 13 && isSig(d, 'USBS')) { finalize(); continue; }  // CSW ends the command

    if (pending && pending.remaining > 0 && d.length > 0) {
      const take = Math.min(d.length, pending.remaining);
      pending.chunks.push(d.subarray(0, take));
      pending.remaining -= take;
      // Bytes the capture did not keep are filled with zeros, so that what follows stays at its place
      const gap = Math.min(r.missing > 0 ? r.missing : 0, pending.remaining);
      if (gap) { pending.chunks.push(Buffer.alloc(gap)); pending.remaining -= gap; missing += gap; }
      if (pending.remaining === 0) finalize();
    }
  }
  finalize();

  // Assemble the block image REBASED to the lowest LBA seen (single-file carving). Absolute
  // lba*bs placement would densely allocate up to a 64-bit sector offset on real media and crash;
  // rebasing yields just the transferred region and is a no-op when the capture includes LBA 0.
  let minLba = Infinity;
  for (const p of placed) minLba = Math.min(minLba, p.lba);
  if (!isFinite(minLba)) minLba = 0;
  let maxEnd = 0;
  for (const p of placed) maxEnd = Math.max(maxEnd, (p.lba - minLba) * p.bs + p.buf.length);
  const CEILING = 512 * 1024 * 1024; // 512 MiB guard against scattered / far-apart LBA spans
  if (maxEnd > CEILING) {
    throw new Error('reconstructed image span ' + maxEnd + ' bytes exceeds the ' + CEILING +
      '-byte ceiling (blocks span a large LBA range; narrow with --op or inspect the capture)');
  }
  const image = Buffer.alloc(maxEnd);
  for (const p of placed) p.buf.copy(image, (p.lba - minLba) * p.bs); // later writes overlay

  return { missing, cbwCount, ops, baseLba: minLba, blocks: placed.map((p) => ({ lba: p.lba, len: p.buf.length })), image };
}

function fileType(img) {
  if (img.length >= 8 && img[0] === 0x89 && img[1] === 0x50 && img[2] === 0x4E && img[3] === 0x47) return 'PNG';
  if (img.length >= 4 && img[0] === 0x50 && img[1] === 0x4B && img[2] === 0x03 && img[3] === 0x04) return 'ZIP';
  if (img.length >= 4 && img[0] === 0x7F && img[1] === 0x45 && img[2] === 0x4C && img[3] === 0x46) return 'ELF';
  if (img.length >= 4 && img[0] === 0x25 && img[1] === 0x50 && img[2] === 0x44 && img[3] === 0x46) return 'PDF';
  if (img.length >= 3 && img[0] === 0xFF && img[1] === 0xD8 && img[2] === 0xFF) return 'JPEG';
  if (img.length >= 2 && img[0] === 0x1F && img[1] === 0x8B) return 'GZIP';
  if (img.length >= 2 && img[0] === 0x4D && img[1] === 0x5A) return 'MZ/PE';
  if (img.length >= 0x200 && img[0x1FE] === 0x55 && img[0x1FF] === 0xAA) return 'disk-image (0x55AA boot sig)';
  return 'unknown';
}

function hexPreview(img, n) {
  const take = img.subarray(0, Math.min(n, img.length));
  const hex = take.toString('hex').replace(/(..)/g, '$1 ').trim();
  return hex;
}

// ---- cli ----
function parseArgs(argv) {
  const cfg = { pcap: null, blockSize: 512, blockSizeExplicit: false, out: null, op: 'both', json: false, mode: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '--pcap': cfg.pcap = argv[++i]; cfg.mode = cfg.mode || 'decode'; break;
      case '--block-size': cfg.blockSize = parseInt(argv[++i], 10); cfg.blockSizeExplicit = true; break;
      case '--out': cfg.out = argv[++i]; break;
      case '--op': cfg.op = argv[++i]; break;
      case '--json': cfg.json = true; break;
      case '--selftest': cfg.mode = 'selftest'; break;
      case '-h': case '--help': cfg.mode = 'help'; break;
      default: process.stderr.write('unknown arg: ' + a + '\n'); cfg.mode = 'usage-error';
    }
  }
  return cfg;
}

const HELP = [
  'usb-ms-decode.js - carve a file/block image from a USB Mass Storage (BBB/SCSI) pcap (network-traffic-analysis)',
  '',
  'USAGE',
  '  node usb-ms-decode.js --pcap <file.pcap> [--op read|write|both] [--block-size N] [--out img.bin] [--json]',
  '  node usb-ms-decode.js --selftest | --help',
  '',
  'WHAT IT DOES',
  '  Parses a Linux usbmon pcap (link type 189 or 220), finds Bulk-Only-Transport Command Block',
  '  Wrappers (31 bytes, signature USBC), reads the SCSI READ(10)/WRITE(10)/READ(6)/WRITE(6) LBA +',
  '  length, gathers the data-phase sectors, and places them BY LBA into a reconstructed image.',
  '',
  'OPTIONS',
  '  --op read|write|both   carve only READ, only WRITE, or both transfers (default both).',
  '  --block-size N         sector size for LBA offset math (default 512; normally inferred per command).',
  '  --out <file>           write the carved image and print its sha256.',
  '  --json                 structured output.',
  '',
  'EXIT CODES  0 = >=1 block carved; 1 = usage/parse error; 2 = pcap parsed OK but no block image',
  '            carved (no mass-storage CBW, or the --op filter matched nothing).',
  'Authorized/own captures only.',
].join('\n');

function runDecode(cfg) {
  let buf;
  try { buf = fs.readFileSync(cfg.pcap); }
  catch (e) { process.stderr.write('cannot read pcap: ' + cfg.pcap + '\n'); return 1; }
  let parsed;
  try { parsed = parsePcap(buf); }
  catch (e) { process.stderr.write('pcap parse error: ' + e.message + '\n'); return 1; }
  let res;
  try { res = carve(parsed.records, { op: cfg.op, blockSize: cfg.blockSize, blockSizeExplicit: cfg.blockSizeExplicit }); }
  catch (e) { process.stderr.write('carve error: ' + e.message + '\n'); return 1; }

  if (res.blocks.length === 0) {
    if (cfg.json) process.stdout.write(JSON.stringify({ cbw_count: res.cbwCount, ops: res.ops, blocks: [], image_size: 0, sha256: null, file_type: null }) + '\n');
    else process.stderr.write('no block image reconstructed (CBWs seen: ' + res.cbwCount + ', URB records: ' + parsed.records.length + ')\n');
    return 2;
  }

  const warnings = res.missing ? [`${res.missing} bytes are missing in the capture (cut-off packets) and are zeros in the image`] : [];
  for (const w of warnings) process.stderr.write('WARNING: ' + w + '\n');
  const ft = fileType(res.image);
  let sha = null;
  if (cfg.out) {
    try { fs.writeFileSync(cfg.out, res.image); } catch (e) { process.stderr.write('cannot write --out: ' + e.message + '\n'); return 1; }
    sha = crypto.createHash('sha256').update(res.image).digest('hex');
  }

  if (cfg.json) {
    process.stdout.write(JSON.stringify({
      cbw_count: res.cbwCount, ops: res.ops, base_lba: res.baseLba, blocks: res.blocks,
      image_size: res.image.length, sha256: sha, file_type: ft, warnings,
    }) + '\n');
  } else {
    process.stdout.write('CBWs: ' + res.cbwCount + '  ops: ' + JSON.stringify(res.ops) + '\n');
    const lbas = res.blocks.map((b) => b.lba);
    process.stdout.write('blocks: ' + res.blocks.length +
      (lbas.length ? ('  LBA range: ' + Math.min.apply(null, lbas) + '..' + Math.max.apply(null, lbas) +
        '  (image rebased to base LBA ' + res.baseLba + ')') : '') + '\n');
    process.stdout.write('image size: ' + res.image.length + ' bytes  file type: ' + ft + '\n');
    process.stdout.write('first bytes: ' + hexPreview(res.image, 16) + '\n');
    if (sha) process.stdout.write('wrote ' + cfg.out + '  sha256: ' + sha + '\n');
  }
  return 0;
}

// ---- selftest: build a synthetic usbmon pcap and assert exact reconstruction ----
function mkCBW(op, lba, blocks, dtl, dirIn) {
  const b = Buffer.alloc(31, 0);
  b.write('USBC', 0, 'ascii');
  b.writeUInt32LE(0x11223344, 4);
  b.writeUInt32LE(dtl, 8);
  b[12] = dirIn ? 0x80 : 0x00;
  b[13] = 0; b[14] = 10; b[15] = op;
  if (op === 0x28 || op === 0x2A) { b.writeUInt32BE(lba, 17); b.writeUInt16BE(blocks, 22); }
  else { b[16] = (lba >> 16) & 0x1f; b[17] = (lba >> 8) & 0xff; b[18] = lba & 0xff; b[19] = blocks & 0xff; }
  return b;
}
function mkCSW() {
  const b = Buffer.alloc(13, 0);
  b.write('USBS', 0, 'ascii'); b.writeUInt32LE(0x11223344, 4); b.writeUInt32LE(0, 8); b[12] = 0;
  return b;
}
function mkRecord(type, xfer, epnum, data, hdr) {
  const urb = Buffer.alloc(hdr || 64, 0);   // 64 = LT220 mmapped, 48 = LT189
  urb[8] = type; urb[9] = xfer; urb[10] = epnum; urb[11] = 1;
  urb.writeUInt32LE(data.length, 36);
  const incl = urb.length + data.length;
  const pkt = Buffer.alloc(16, 0);
  pkt.writeUInt32LE(incl, 8); pkt.writeUInt32LE(incl, 12);
  return Buffer.concat([pkt, urb, data]);
}
function mkPcap(records, lt) {
  const g = Buffer.alloc(24, 0);
  g.writeUInt32LE(0xa1b2c3d4, 0); g.writeUInt16LE(2, 4); g.writeUInt16LE(4, 6);
  g.writeUInt32LE(65535, 16); g.writeUInt32LE(lt || 220, 20);
  return Buffer.concat([g].concat(records));
}
// one WRITE(10) command: CBW (OUT submit) + data (OUT submit) + CSW (IN complete). hdr = URB header size.
function writeSeq(lba, data, hdr) {
  return [
    mkRecord(0x53, 3, 0x02, mkCBW(0x2A, lba, data.length / 512, data.length, false), hdr),
    mkRecord(0x53, 3, 0x02, data, hdr),
    mkRecord(0x43, 3, 0x81, mkCSW(), hdr),
  ];
}
// one WRITE(6) command (opcode 0x0A, 21-bit LBA) - exercises the 6-byte CDB decode branch
function writeSeq6(lba, data) {
  return [
    mkRecord(0x53, 3, 0x02, mkCBW(0x0A, lba, data.length / 512, data.length, false)),
    mkRecord(0x53, 3, 0x02, data),
    mkRecord(0x43, 3, 0x81, mkCSW()),
  ];
}

function runSelftest() {
  let fail = 0;
  const check = (name, cond) => { process.stdout.write((cond ? '  ok   ' : '  FAIL ') + name + '\n'); if (!cond) fail++; };

  const block0 = Buffer.alloc(512, 0); block0[0] = 0x89; block0[1] = 0x50; block0[2] = 0x4E; block0[3] = 0x47; // PNG
  const block1 = Buffer.alloc(512, 0xAA);
  const block2 = Buffer.alloc(512, 0xCC);

  // 1) KNOWN-ANSWER reconstruction (LBA0 PNG, LBA1 0xAA)
  {
    const pcap = mkPcap([].concat(writeSeq(0, block0), writeSeq(1, block1)));
    const res = carve(parsePcap(pcap).records, {});
    check('reconstruct image length == 1024', res.image.length === 1024);
    check('reconstruct block0 bytes[0:4] == PNG magic',
      res.image[0] === 0x89 && res.image[1] === 0x50 && res.image[2] === 0x4E && res.image[3] === 0x47);
    check('reconstruct block1 bytes[512:1024] all == 0xAA',
      res.image.subarray(512, 1024).every((b) => b === 0xAA));
    check('reconstruct file type == PNG', fileType(res.image) === 'PNG');
    check('two CBWs parsed, WRITE10 x2', res.cbwCount === 2 && res.ops.WRITE10 === 2);
  }

  // 2) ORDERING: LBA2 emitted BEFORE LBA0 -> placed by LBA, not arrival
  {
    const pcap = mkPcap([].concat(writeSeq(2, block2), writeSeq(0, block0)));
    const res = carve(parsePcap(pcap).records, {});
    check('ordering: image length == 1536 (max LBA governs)', res.image.length === 1536);
    check('ordering: block0 at offset 0', res.image[0] === 0x89);
    check('ordering: block2 at offset 1024', res.image.subarray(1024, 1536).every((b) => b === 0xCC));
  }

  // 3) BOTH-CLASSES NEGATIVE: only HID interrupt packets, no USBC -> exit 2, no blocks
  {
    const hid = [];
    for (let i = 0; i < 3; i++) hid.push(mkRecord(0x43, 1, 0x81, Buffer.alloc(8, 0x00)));
    const res = carve(parsePcap(mkPcap(hid)).records, {});
    check('negative: no CBW -> cbwCount 0', res.cbwCount === 0);
    check('negative: no blocks fabricated', res.blocks.length === 0 && res.image.length === 0);
    // through the CLI runDecode -> exit 2
    const tmp = require('os').tmpdir() + '/usbms_neg_' + process.pid + '.pcap';
    fs.writeFileSync(tmp, mkPcap(hid));
    const rc = runDecodeCaptured({ pcap: tmp, op: 'both', blockSize: 512, blockSizeExplicit: false, json: true });
    try { fs.unlinkSync(tmp); } catch (e) { /* ignore */ }
    check('negative: runDecode exit code 2', rc.rc === 2);
    check('negative: json reports image_size 0', JSON.parse(rc.out).image_size === 0);
  }

  // 4) MALFORMED/BOUNDARY: truncated CBW (<31) + unsupported opcode (0x00 TEST UNIT READY) -> no crash, 0 blocks
  {
    const trunc = mkRecord(0x53, 3, 0x02, Buffer.concat([Buffer.from('USBC'), Buffer.alloc(16)])); // 20 bytes
    const tur = mkRecord(0x53, 3, 0x02, mkCBW(0x00, 0, 0, 0, false));                                // valid CBW, op 0x00
    const res = carve(parsePcap(mkPcap([trunc, tur])).records, {});
    check('malformed: truncated-CBW not treated as CBW, unsupported op yields 0 blocks', res.blocks.length === 0);
    check('malformed: 0x00 counted as a CBW but carved nothing', res.cbwCount === 1);
  }

  // 5) --op filter (both classes): WRITE pcap with --op read => 0 blocks; --op write => full
  {
    const pcap = mkPcap(writeSeq(0, block0));
    const tmp = require('os').tmpdir() + '/usbms_op_' + process.pid + '.pcap';
    fs.writeFileSync(tmp, pcap);
    const rRead = runDecodeCaptured({ pcap: tmp, op: 'read', blockSize: 512, blockSizeExplicit: false, json: true });
    const rWrite = runDecodeCaptured({ pcap: tmp, op: 'write', blockSize: 512, blockSizeExplicit: false, json: true });
    try { fs.unlinkSync(tmp); } catch (e) { /* ignore */ }
    check('--op read on a WRITE capture -> exit 2, no image', rRead.rc === 2 && JSON.parse(rRead.out).image_size === 0);
    check('--op write on a WRITE capture -> exit 0, 512-byte image', rWrite.rc === 0 && JSON.parse(rWrite.out).image_size === 512);
  }

  // 6) --block-size explicit path + --out file + sha256
  {
    const pcap = mkPcap([].concat(writeSeq(0, block0), writeSeq(1, block1)));
    const tmp = require('os').tmpdir() + '/usbms_out_' + process.pid + '.pcap';
    const outp = require('os').tmpdir() + '/usbms_out_' + process.pid + '.bin';
    fs.writeFileSync(tmp, pcap);
    const r = runDecodeCaptured({ pcap: tmp, op: 'both', blockSize: 512, blockSizeExplicit: true, out: outp, json: true });
    const j = JSON.parse(r.out);
    const onDisk = fs.readFileSync(outp);
    const expSha = crypto.createHash('sha256').update(onDisk).digest('hex');
    try { fs.unlinkSync(tmp); fs.unlinkSync(outp); } catch (e) { /* ignore */ }
    check('--block-size explicit still reconstructs 1024', j.image_size === 1024 && r.rc === 0);
    check('--out wrote the image to disk (1024 bytes)', onDisk.length === 1024);
    check('--out sha256 matches file content', j.sha256 === expSha);
  }

  // 7) CLI dispatch exit codes (each asserted on its own, not short-circuited)
  {
    check('mainSync --help => exit 0', mainSync(['--help']) === 0);
    check('mainSync --bogus (unknown arg) => exit 1', mainSync(['--bogus']) === 1);
    check('mainSync no args => exit 1', mainSync([]) === 1);
    check('unreadable pcap => exit 1',
      runDecodeCaptured({ pcap: '/no/such/usbms_xyz.pcap', op: 'both', blockSize: 512, json: false }).rc === 1);
  }

  // 8) non-zero BASE LBA: rebased to the lowest LBA (not an lba*bs dense allocation)
  {
    const res = carve(parsePcap(mkPcap([].concat(writeSeq(100, block0), writeSeq(101, block1)))).records, {});
    check('base-LBA: rebased image is 1024 bytes (not a 68GB dense alloc)', res.image.length === 1024);
    check('base-LBA: baseLba reported as 100', res.baseLba === 100);
    check('base-LBA: block at LBA100 placed at offset 0', res.image[0] === 0x89);
  }

  // 9) far-apart LBAs over the ceiling -> clean throw caught by runDecode as exit 1 (no uncaught crash)
  {
    const tmp = require('os').tmpdir() + '/usbms_hi_' + process.pid + '.pcap';
    fs.writeFileSync(tmp, mkPcap([].concat(writeSeq(0, block0), writeSeq(2000000, block1))));
    const r = runDecodeCaptured({ pcap: tmp, op: 'both', blockSize: 512, blockSizeExplicit: false, json: false });
    try { fs.unlinkSync(tmp); } catch (e) { /* ignore */ }
    check('ceiling: oversized LBA span -> clean exit 1 (carve throw is caught)', r.rc === 1);
  }

  // 10) WRITE(6) opcode 0x0A, 21-bit LBA (the else-branch CDB decode)
  {
    const res = carve(parsePcap(mkPcap([].concat(writeSeq6(5, block0), writeSeq6(6, block1)))).records, {});
    check('WRITE(6): 1024-byte image, base LBA 5', res.image.length === 1024 && res.baseLba === 5);
    check('WRITE(6): block5 PNG at 0, block6 0xAA at 512',
      res.image[0] === 0x89 && res.image.subarray(512, 1024).every((b) => b === 0xAA));
    check('WRITE(6): counted as WRITE6 x2', res.ops.WRITE6 === 2);
  }

  // 11) link type 189 (48-byte URB header) parses + reconstructs
  {
    const res = carve(parsePcap(mkPcap(writeSeq(0, block0, 48), 189)).records, {});
    check('LT189: 48-byte URB header pcap reconstructs the PNG block', res.image.length === 512 && res.image[0] === 0x89);
  }

  // 12) multi-chunk data phase: one command, data split across two URBs, accumulates to one block
  {
    const recs = [
      mkRecord(0x53, 3, 0x02, mkCBW(0x2A, 0, 1, 512, false)),
      mkRecord(0x53, 3, 0x02, block0.subarray(0, 256)),
      mkRecord(0x53, 3, 0x02, block0.subarray(256, 512)),
      mkRecord(0x43, 3, 0x81, mkCSW()),
    ];
    const res = carve(parsePcap(mkPcap(recs)).records, {});
    check('multi-chunk: split data phase accumulates to one 512-byte block', res.image.length === 512 && res.image[0] === 0x89);
  }

  // 16- and 12-byte commands, a sector that starts like a status block, a cut-off packet
  {
    const cb = (cdb, len) => { const b = Buffer.alloc(31); b.write('USBC', 'latin1'); b.writeUInt32LE(len, 8); b[12] = 0x80; b[14] = cdb.length / 2; Buffer.from(cdb, 'hex').copy(b, 15); return { type: 0x53, xferType: 3, dirIn: false, data: b, missing: 0 }; };
    const inp = (data, lost) => ({ type: 0x43, xferType: 3, dirIn: true, data, missing: lost || 0 });
    const sec = Buffer.alloc(1024, 7); sec.write('USBS', 512, 'latin1');
    for (const [name, cdb] of [['READ(16)', '8800' + '0000000000000064' + '00000002' + '0000'], ['READ(12)', 'a800' + '00000064' + '00000002' + '0000'], ['READ(10)', '2800' + '00000064' + '00' + '0002' + '00']]) {
      const got = carve([cb(cdb, 1024), inp(sec.subarray(0, 512)), inp(sec.subarray(512))], {});
      check(name + ' at LBA 100', got.baseLba === 100 && got.image.equals(sec));
    }
    const cut = carve([cb('280000000064000002' + '00', 1024), inp(sec.subarray(0, 100), 412), inp(sec.subarray(512))], {});
    check('cut-off packet: the next sector stays at its place', cut.missing === 412 && cut.image.subarray(512).equals(sec.subarray(512)));
  }

  if (fail === 0) { process.stdout.write('SELFTEST OK\n'); return 0; }
  process.stdout.write('SELFTEST FAILED (' + fail + ')\n'); return 1;
}

// capture runDecode's stdout for the selftest
function runDecodeCaptured(cfg) {
  if (!cfg.pcap) return { out: '', rc: 1 };
  let out = '';
  const w = process.stdout.write;
  process.stdout.write = (s) => { out += s; return true; };
  let rc;
  try { rc = runDecode(cfg); } finally { process.stdout.write = w; }
  return { out, rc };
}

function mainSync(argv) {
  const cfg = parseArgs(argv);
  if (cfg.mode === 'help') { process.stdout.write(HELP + '\n'); return 0; }
  if (cfg.mode === 'usage-error') { process.stdout.write(HELP + '\n'); return 1; }
  if (cfg.mode === 'selftest') return runSelftest();
  if (cfg.mode === 'decode') return runDecode(cfg);
  process.stdout.write(HELP + '\n'); return 1;
}

if (require.main === module) {
  process.exit(mainSync(process.argv.slice(2)));
}

module.exports = { parsePcap, carve, fileType, mkCBW, mkCSW, mkRecord, mkPcap, writeSeq };
