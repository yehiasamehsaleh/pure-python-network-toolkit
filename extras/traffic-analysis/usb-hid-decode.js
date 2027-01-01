#!/usr/bin/env node
'use strict';

// usb-hid-decode.js - Reconstruct typed text from USB HID keyboard reports.
// Supports US QWERTY and French AZERTY layouts, hex input and pcap files.
// Zero dependencies (Node stdlib only). For authorized forensic/CTF use.

const fs = require('fs');
const path = require('path');

// ---------------------------------------------------------------------------
// USB HID Usage Table (page 0x07) - US QWERTY layout
// ---------------------------------------------------------------------------
const HID_KEY_MAP = {
  0x04: 'a', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e',
  0x09: 'f', 0x0A: 'g', 0x0B: 'h', 0x0C: 'i', 0x0D: 'j',
  0x0E: 'k', 0x0F: 'l', 0x10: 'm', 0x11: 'n', 0x12: 'o',
  0x13: 'p', 0x14: 'q', 0x15: 'r', 0x16: 's', 0x17: 't',
  0x18: 'u', 0x19: 'v', 0x1A: 'w', 0x1B: 'x', 0x1C: 'y',
  0x1D: 'z',
  0x1E: '1', 0x1F: '2', 0x20: '3', 0x21: '4', 0x22: '5',
  0x23: '6', 0x24: '7', 0x25: '8', 0x26: '9', 0x27: '0',
  0x28: '\n', 0x2A: '\b', 0x2B: '\t', 0x2C: ' ',
  0x2D: '-', 0x2E: '=', 0x2F: '[', 0x30: ']', 0x31: '\\',
  0x33: ';', 0x34: "'", 0x35: '`', 0x36: ',', 0x37: '.', 0x38: '/',
};

const HID_SHIFT_MAP = {
  0x04: 'A', 0x05: 'B', 0x06: 'C', 0x07: 'D', 0x08: 'E',
  0x09: 'F', 0x0A: 'G', 0x0B: 'H', 0x0C: 'I', 0x0D: 'J',
  0x0E: 'K', 0x0F: 'L', 0x10: 'M', 0x11: 'N', 0x12: 'O',
  0x13: 'P', 0x14: 'Q', 0x15: 'R', 0x16: 'S', 0x17: 'T',
  0x18: 'U', 0x19: 'V', 0x1A: 'W', 0x1B: 'X', 0x1C: 'Y',
  0x1D: 'Z',
  0x1E: '!', 0x1F: '@', 0x20: '#', 0x21: '$', 0x22: '%',
  0x23: '^', 0x24: '&', 0x25: '*', 0x26: '(', 0x27: ')',
  0x28: '\n', 0x2A: '\b', 0x2B: '\t', 0x2C: ' ',
  0x2D: '_', 0x2E: '+', 0x2F: '{', 0x30: '}', 0x31: '|',
  0x33: ':', 0x34: '"', 0x35: '~', 0x36: '<', 0x37: '>', 0x38: '?',
};

// ---------------------------------------------------------------------------
// French AZERTY layout - HID scan codes are positional
// ---------------------------------------------------------------------------
const AZERTY_KEY_MAP = {
  0x04: 'q', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e',
  0x09: 'f', 0x0A: 'g', 0x0B: 'h', 0x0C: 'i', 0x0D: 'j',
  0x0E: 'k', 0x0F: 'l', 0x10: ',', 0x11: 'n', 0x12: 'o',
  0x13: 'p', 0x14: 'a', 0x15: 'r', 0x16: 's', 0x17: 't',
  0x18: 'u', 0x19: 'v', 0x1A: 'z', 0x1B: 'x', 0x1C: 'y',
  0x1D: 'w',
  0x1E: '&', 0x1F: 'é', 0x20: '"', 0x21: "'", 0x22: '(',
  0x23: '-', 0x24: 'è', 0x25: '_', 0x26: 'ç', 0x27: 'à',
  0x28: '\n', 0x2A: '\b', 0x2B: '\t', 0x2C: ' ',
  0x2D: ')', 0x2E: '=', 0x2F: '^', 0x30: '$', 0x31: '*',
  0x33: 'm', 0x34: 'ù', 0x35: '²',
  0x36: ';', 0x37: ':', 0x38: '!',
};

const AZERTY_SHIFT_MAP = {
  0x04: 'Q', 0x05: 'B', 0x06: 'C', 0x07: 'D', 0x08: 'E',
  0x09: 'F', 0x0A: 'G', 0x0B: 'H', 0x0C: 'I', 0x0D: 'J',
  0x0E: 'K', 0x0F: 'L', 0x10: '?', 0x11: 'N', 0x12: 'O',
  0x13: 'P', 0x14: 'A', 0x15: 'R', 0x16: 'S', 0x17: 'T',
  0x18: 'U', 0x19: 'V', 0x1A: 'Z', 0x1B: 'X', 0x1C: 'Y',
  0x1D: 'W',
  0x1E: '1', 0x1F: '2', 0x20: '3', 0x21: '4', 0x22: '5',
  0x23: '6', 0x24: '7', 0x25: '8', 0x26: '9', 0x27: '0',
  0x28: '\n', 0x2A: '\b', 0x2B: '\t', 0x2C: ' ',
  0x2D: '°', 0x2E: '+', 0x2F: '¨', 0x30: '£', 0x31: 'µ',
  0x33: 'M', 0x34: '%', 0x35: '',
  0x36: '.', 0x37: '/', 0x38: '§',
};

// The key left of Z on ISO keyboards
HID_KEY_MAP[0x64] = '\\'; HID_SHIFT_MAP[0x64] = '|';
AZERTY_KEY_MAP[0x64] = '<'; AZERTY_SHIFT_MAP[0x64] = '>';

// Third character of a key (AltGr = right Alt)
const AZERTY_ALTGR_MAP = {
  0x1F: '~', 0x20: '#', 0x21: '{', 0x22: '[', 0x23: '|', 0x24: '`', 0x25: '\\', 0x26: '^', 0x27: '@',
  0x2D: ']', 0x2E: '}', 0x30: '\u00a4', 0x08: '\u20ac',
};

// Number pad with Num Lock on; the same on every layout
const KEYPAD_MAP = {
  0x54: '/', 0x55: '*', 0x56: '-', 0x57: '+', 0x58: '\n', 0x59: '1', 0x5A: '2', 0x5B: '3', 0x5C: '4', 0x5D: '5',
  0x5E: '6', 0x5F: '7', 0x60: '8', 0x61: '9', 0x62: '0', 0x63: '.', 0x67: '=',
};
const CAPS_LOCK = 0x39;

const LAYOUTS = {
  us: { normal: HID_KEY_MAP, shift: HID_SHIFT_MAP },
  azerty: { normal: AZERTY_KEY_MAP, shift: AZERTY_SHIFT_MAP, altgr: AZERTY_ALTGR_MAP },
};

// ---------------------------------------------------------------------------
// Decode a single 8-byte HID report
// ---------------------------------------------------------------------------
function decodeReport(reportBytes, layout) {
  if (reportBytes.length < 3) return [];
  const maps = LAYOUTS[layout || 'us'] || LAYOUTS.us;
  const modifiers = reportBytes[0];
  const shift = !!(modifiers & 0x22);
  const keys = [];
  for (let i = 2; i < Math.min(reportBytes.length, 8); i++) {
    const code = reportBytes[i];
    if (code === 0) continue;
    const altgr = !!(modifiers & 0x40) && maps.altgr;
    const map = altgr ? maps.altgr : shift ? maps.shift : maps.normal;
    const ch = map[code] !== undefined ? map[code] : altgr ? undefined : KEYPAD_MAP[code];
    // Ctrl, left Alt and the Windows key make a command of the key, not text (AltGr can come with left Ctrl)
    if ((modifiers & 0x9D) && !altgr) {
      keys.push({ code, char: null, shift, modifiers });
    } else if (ch !== undefined) {
      keys.push({ code, char: ch, shift });
    } else {
      keys.push({ code, char: null, shift });
    }
  }
  return keys;
}

// ---------------------------------------------------------------------------
// Parse hex report lines from text
// ---------------------------------------------------------------------------
function parseHexReports(text) {
  const reports = [];
  const lines = text.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    const hexStr = trimmed.replace(/[\s:]/g, '');
    if (!/^[0-9a-fA-F]+$/.test(hexStr)) continue;
    if (hexStr.length < 6) continue;
    const buf = Buffer.from(hexStr, 'hex');
    reports.push(buf);
  }
  return reports;
}

// ---------------------------------------------------------------------------
// Parse pcap file and extract USB HID keyboard reports
// ---------------------------------------------------------------------------
function parsePcapReports(pcapPath) {
  const data = fs.readFileSync(pcapPath);
  if (data.length < 24) throw new Error('File too small for pcap header');

  const magic = data.readUInt32LE(0);
  let le = true;
  if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) { // micro- or nanoseconds
    le = true;
  } else if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) {
    le = false;
  } else {
    throw new Error(`Not a pcap file (magic: 0x${magic.toString(16)})`);
  }

  const read16 = le ? (b, o) => b.readUInt16LE(o) : (b, o) => b.readUInt16BE(o);
  const read32 = le ? (b, o) => b.readUInt32LE(o) : (b, o) => b.readUInt32BE(o);

  const linktype = read32(data, 20);
  let urbHeaderSize;
  if (linktype === 220) {
    urbHeaderSize = 64; // DLT_USB_LINUX_MMAPPED
  } else if (linktype === 189) {
    urbHeaderSize = 48; // DLT_USB_LINUX
  } else {
    throw new Error(`Unsupported pcap link type: ${linktype} (expected 189 or 220 for USB)`);
  }

  const reports = [];
  let offset = 24; // skip global header
  let packetNum = 0;

  while (offset + 16 <= data.length) {
    const inclLen = read32(data, offset + 8);
    const pktStart = offset + 16;
    packetNum++;

    if (pktStart + urbHeaderSize > data.length) break;
    if (inclLen < urbHeaderSize) { offset = pktStart + inclLen; continue; }

    const urbType = data[pktStart + 8];    // 'S'=83 submit, 'C'=67 complete
    const xferType = data[pktStart + 9];   // 1 = interrupt
    const epNum = data[pktStart + 10];     // bit 7 = direction (1=IN)

    // For link type 220, data_len is at offset 36 from URB start
    // For link type 189, data_len is at offset 36 too (urb_len at 32, data_len at 36)
    const dataLen = read32(data, pktStart + 36);

    // Filter: complete callback, interrupt transfer, IN direction, 8 bytes of data
    if (urbType === 0x43 && xferType === 1 && (epNum & 0x80) && dataLen === 8) {
      const hidStart = pktStart + urbHeaderSize;
      if (hidStart + 8 <= data.length && hidStart + 8 <= pktStart + inclLen) {
        reports.push(data.slice(hidStart, hidStart + 8));
      }
    }

    offset = pktStart + inclLen;
  }

  return reports;
}

// ---------------------------------------------------------------------------
// Reconstruct text from a sequence of HID reports
// ---------------------------------------------------------------------------
function reconstructText(reports, layout) {
  const chars = [];
  let at = 0;      // the place where the next character goes
  const keystrokes = [];
  let prevCodes = new Set();
  let caps = false;

  for (const report of reports) {
    // Too many keys at once: every slot holds an error code (1-3) and the report says nothing about the keys
    if (report.length >= 3 && report[2] >= 1 && report[2] <= 3) continue;
    const decoded = decodeReport(report, layout);
    const currentCodes = new Set(decoded.map(d => d.code));

    for (const key of decoded) {
      if (prevCodes.has(key.code)) continue;
      if (key.code === CAPS_LOCK) {
        caps = !caps;
        keystrokes.push({ action: 'capslock', on: caps });
        continue;
      }
      if (key.modifiers) {
        keystrokes.push({ action: 'shortcut', code: key.code, modifiers: key.modifiers });
        continue;
      }
      // Caps Lock turns the case of the letters around
      if (caps && key.char !== null && /^[a-z]$/i.test(key.char)) key.char = key.shift ? key.char.toLowerCase() : key.char.toUpperCase();
      // Right, Left, Delete, Home, End (also on the number pad without Num Lock they have codes of their own)
      const moved = { 0x4F: 'right', 0x50: 'left', 0x4C: 'delete', 0x4A: 'home', 0x4D: 'end' }[key.code];
      if (moved) {
        const row = chars.lastIndexOf('\n', at - 1) + 1, rowEnd = chars.indexOf('\n', at);
        if (moved === 'right') at = Math.min(chars.length, at + 1);
        if (moved === 'left') at = Math.max(0, at - 1);
        if (moved === 'delete') chars.splice(at, 1);
        if (moved === 'home') at = at ? row : 0;
        if (moved === 'end') at = rowEnd === -1 ? chars.length : rowEnd;
        keystrokes.push({ action: moved, code: key.code });
        continue;
      }
      if (key.char === '\b') {
        if (at > 0) {
          const [removed] = chars.splice(--at, 1);
          keystrokes.push({ action: 'backspace', removed });
        }
      } else if (key.char !== null) {
        chars.splice(at++, 0, key.char);
        keystrokes.push({ action: 'type', char: key.char, code: key.code, shift: key.shift });
      } else {
        keystrokes.push({ action: 'unknown', code: key.code, shift: key.shift });
      }
    }
    prevCodes = currentCodes;
  }
  return { text: chars.join(''), keystrokes };
}

// ---------------------------------------------------------------------------
// Selftest
// ---------------------------------------------------------------------------
function selftest() {
  {
    // a c, left, b, home, x, end, d, left, delete
    const keys = [0x04, 0x06, 0x50, 0x05, 0x4A, 0x1B, 0x4D, 0x07, 0x50, 0x4C];
    const text = reconstructText(keys.flatMap((k) => [Buffer.from([0, 0, k, 0, 0, 0, 0, 0]), Buffer.alloc(8)])).text;
    if (text !== 'xabc') { console.error('SELFTEST FAIL: arrow keys and Delete: ' + text); process.exit(1); }
  }
  let assertions = 0;
  function assert(cond, msg) {
    if (!cond) { console.error('ASSERT FAIL: ' + msg); process.exit(1); }
    assertions++;
  }

  // --- US QWERTY tests (original 12) ---

  // Test 1: "Pass 1!"
  const reports1 = [
    Buffer.from([0x02, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x02, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  const result1 = reconstructText(reports1);
  assert(result1.text === 'Pass 1!', `T1: expected "Pass 1!", got "${result1.text}"`);

  // Test 2: Backspace
  const reports2 = [
    Buffer.from([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(reports2).text === 'ac', 'T2: backspace');

  // Test 3: hex-line parsing (spaces)
  const parsed3 = parseHexReports('00 00 04 00 00 00 00 00\n00 00 00 00 00 00 00 00\n00 00 05 00 00 00 00 00\n00 00 00 00 00 00 00 00');
  assert(parsed3.length === 4, 'T3: 4 reports');
  assert(reconstructText(parsed3).text === 'ab', 'T3: ab');

  // Test 4: hex-line parsing (colons)
  const parsed4 = parseHexReports('00:00:04:00:00:00:00:00\n00:00:00:00:00:00:00:00');
  assert(parsed4.length === 2, 'T4: 2 reports');
  assert(reconstructText(parsed4).text === 'a', 'T4: a');

  // Test 5: All letters a-z
  const alphaReports = [];
  for (let code = 0x04; code <= 0x1D; code++) {
    alphaReports.push(Buffer.from([0x00, 0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00]));
    alphaReports.push(Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
  }
  assert(reconstructText(alphaReports).text === 'abcdefghijklmnopqrstuvwxyz', 'T5: alphabet');

  // Test 6: Shifted symbols
  const symReports = [
    Buffer.from([0x02, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x02, 0x00, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x02, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(symReports).text === '@{:', 'T6: @{:');

  // Test 7: Digits 1-0
  const digitReports = [];
  for (let code = 0x1E; code <= 0x27; code++) {
    digitReports.push(Buffer.from([0x00, 0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00]));
    digitReports.push(Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
  }
  assert(reconstructText(digitReports).text === '1234567890', 'T7: digits');

  // Test 8: Right shift
  const rshiftReports = [
    Buffer.from([0x20, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(rshiftReports).text === 'A', 'T8: right shift');

  // Test 9: Enter key
  const enterReports = [
    Buffer.from([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(enterReports).text === 'a\nb', 'T9: enter');

  // Test 10: JSON output structure
  assert(result1.keystrokes.length === 7, 'T10: 7 keystrokes');
  assert(result1.keystrokes[0].action === 'type' && result1.keystrokes[0].char === 'P', 'T10: first P');

  // Test 11: Multiple keys in one report
  const multiReports = [
    Buffer.from([0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(multiReports).text === 'ab', 'T11: multi-key');

  // Test 12: Held key no repeat
  const holdReports = [
    Buffer.from([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(holdReports).text === 'a', 'T12: no repeat');

  // --- AZERTY tests ---

  // Test 13: AZERTY letter swaps (a<->q, z<->w)
  const azertyLetters = [
    Buffer.from([0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00]), // q-pos -> 'a'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x1A, 0x00, 0x00, 0x00, 0x00, 0x00]), // w-pos -> 'z'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]), // e-pos -> 'e'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00]), // r-pos -> 'r'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00]), // t-pos -> 't'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x00, 0x00]), // y-pos -> 'y'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(azertyLetters, 'azerty').text === 'azerty', 'T13: AZERTY letter swaps');

  // Same reports with US layout should produce 'qwerty'
  assert(reconstructText(azertyLetters, 'us').text === 'qwerty', 'T13b: same reports US = qwerty');

  // Test 14: AZERTY shifted digits (Shift+number row = digits on AZERTY)
  const azertyDigits = [];
  for (let code = 0x1E; code <= 0x27; code++) {
    azertyDigits.push(Buffer.from([0x02, 0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00]));
    azertyDigits.push(Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));
  }
  assert(reconstructText(azertyDigits, 'azerty').text === '1234567890', 'T14: AZERTY shift=digits');

  // Test 15: AZERTY unshifted number row = special chars
  const azertySpecial = [
    Buffer.from([0x00, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00]), // '&'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00]), // '('
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x2D, 0x00, 0x00, 0x00, 0x00, 0x00]), // ')'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(azertySpecial, 'azerty').text === '&()', 'T15: AZERTY unshifted specials');

  // Test 16: AZERTY 'm' at semicolon position
  const azertyM = [
    Buffer.from([0x00, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00]), // ;-pos -> 'm'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x02, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00]), // Shift+;-pos -> 'M'
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  assert(reconstructText(azertyM, 'azerty').text === 'mM', 'T16: AZERTY m/M');

  // --- pcap parsing test ---

  // Test 17: Build synthetic pcap and parse it
  const pcapFile = path.join(require('os').tmpdir(), '_usb_hid_test.pcap');
  function buildPcap(hidReports) {
    const parts = [];
    // Global header (link type 220 = USB Linux MMapped)
    const ghdr = Buffer.alloc(24);
    ghdr.writeUInt32LE(0xa1b2c3d4, 0); // magic
    ghdr.writeUInt16LE(2, 4); // major
    ghdr.writeUInt16LE(4, 6); // minor
    ghdr.writeUInt32LE(0, 8); // thiszone
    ghdr.writeUInt32LE(0, 12); // sigfigs
    ghdr.writeUInt32LE(65535, 16); // snaplen
    ghdr.writeUInt32LE(220, 20); // linktype
    parts.push(ghdr);

    for (const report of hidReports) {
      const urbHeader = Buffer.alloc(64, 0);
      urbHeader[8] = 0x43;   // type = Complete
      urbHeader[9] = 1;      // xfer_type = interrupt
      urbHeader[10] = 0x81;  // epnum = IN endpoint 1
      urbHeader[11] = 1;     // devnum
      urbHeader.writeUInt32LE(8, 36); // data_len = 8

      const inclLen = 64 + 8;
      const pktHdr = Buffer.alloc(16);
      pktHdr.writeUInt32LE(0, 0); // ts_sec
      pktHdr.writeUInt32LE(0, 4); // ts_usec
      pktHdr.writeUInt32LE(inclLen, 8); // incl_len
      pktHdr.writeUInt32LE(inclLen, 12); // orig_len

      parts.push(pktHdr, urbHeader, report);
    }
    return Buffer.concat(parts);
  }

  const testHidReports = [
    Buffer.from([0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x00]), // h
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00]), // i
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  fs.writeFileSync(pcapFile, buildPcap(testHidReports));

  const pcapReports = parsePcapReports(pcapFile);
  assert(pcapReports.length === 4, `T17: pcap reports: ${pcapReports.length}`);
  assert(reconstructText(pcapReports).text === 'hi', 'T17: pcap decode "hi"');

  // Test 18: pcap with non-HID packets mixed in (submit packets should be filtered out)
  const mixedPcap = Buffer.alloc(24 + 2 * (16 + 64 + 8));
  // Global header
  mixedPcap.writeUInt32LE(0xa1b2c3d4, 0);
  mixedPcap.writeUInt16LE(2, 4);
  mixedPcap.writeUInt16LE(4, 6);
  mixedPcap.writeUInt32LE(65535, 16);
  mixedPcap.writeUInt32LE(220, 20);
  // Packet 1: Submit (should be filtered out)
  let off = 24;
  mixedPcap.writeUInt32LE(72, off + 8); // incl_len
  mixedPcap.writeUInt32LE(72, off + 12);
  off += 16;
  mixedPcap[off + 8] = 0x53; // type = Submit ('S')
  mixedPcap[off + 9] = 1;
  mixedPcap[off + 10] = 0x81;
  mixedPcap.writeUInt32LE(8, off + 36);
  off += 72; // 64 header + 8 data
  // Packet 2: Complete (should be extracted)
  mixedPcap.writeUInt32LE(72, off + 8);
  mixedPcap.writeUInt32LE(72, off + 12);
  off += 16;
  mixedPcap[off + 8] = 0x43; // type = Complete ('C')
  mixedPcap[off + 9] = 1;
  mixedPcap[off + 10] = 0x81;
  mixedPcap.writeUInt32LE(8, off + 36);
  off += 64;
  // HID report: 'x'
  mixedPcap[off + 2] = 0x1B;
  const mixedFile = path.join(require('os').tmpdir(), '_usb_hid_mixed.pcap');
  fs.writeFileSync(mixedFile, mixedPcap);
  const mixedReports = parsePcapReports(mixedFile);
  assert(mixedReports.length === 1, 'T18: only Complete packets');
  assert(reconstructText(mixedReports).text === 'x', 'T18: filtered to x');

  // Test 19: pcap + AZERTY combined
  const azertyPcapReports = [
    Buffer.from([0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00]), // q-pos
    Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  ];
  fs.writeFileSync(pcapFile, buildPcap(azertyPcapReports));
  const azertyPcap = parsePcapReports(pcapFile);
  assert(reconstructText(azertyPcap, 'azerty').text === 'a', 'T19: pcap+AZERTY');
  assert(reconstructText(azertyPcap, 'us').text === 'q', 'T19b: pcap+US');

  try { fs.unlinkSync(pcapFile); } catch {}
  try { fs.unlinkSync(mixedFile); } catch {}

  // Caps Lock, number pad, too many keys, commands, AltGr
  {
    const rep = (code, mod) => Buffer.from([mod || 0, 0, code, 0, 0, 0, 0, 0]), up = Buffer.alloc(8);
    const typed = (layout, ...keys) => reconstructText(keys.flatMap((k) => [rep(...[].concat(k)), up]), layout).text;
    assert(typed('us', 0x39, 0x04, 0x1e, [0x04, 2], 0x39, 0x04) === 'A1aa', 'Caps Lock');
    assert(typed('us', 0x59, 0x57, 0x62) === '1+0', 'number pad');
    assert(typed('us', 0x04, [0x06, 1], [0x19, 0x10], 0x05) === 'ab', 'Ctrl+C and Ctrl+V are not text');
    assert(typed('azerty', [0x27, 0x40], [0x22, 0x41], 0x64) === '@[<', 'AZERTY AltGr');
    const held = Buffer.from([0, 0, 4, 5, 0, 0, 0, 0]);
    assert(reconstructText([held, Buffer.from([0, 0, 1, 1, 1, 1, 1, 1]), held, up]).text === 'ab', 'report with too many keys');
  }

  console.log(`SELFTEST OK (${assertions} assertions)`);
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
function main() {
  const args = process.argv.slice(2);

  if (args.includes('--selftest')) return selftest();

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log('Usage:');
    console.log('  node usb-hid-decode.js --hex-lines <file> [--layout azerty] [--json]');
    console.log('  node usb-hid-decode.js --hex "reports" [--layout azerty] [--json]');
    console.log('  node usb-hid-decode.js --pcap <file.pcap> [--layout azerty] [--json]');
    console.log('  node usb-hid-decode.js --selftest');
    console.log('');
    console.log('Reconstruct typed text from USB HID keyboard reports.');
    console.log('Layouts: us (default), azerty (French AZERTY)');
    console.log('Pcap: link types 189 (USB Linux) and 220 (USB Linux MMapped)');
    process.exit(0);
  }

  function getArg(flag) {
    const i = args.indexOf(flag);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
  }

  const jsonMode = args.includes('--json');
  const layout = getArg('--layout') || 'us';
  let reports = [];

  const pcapArg = getArg('--pcap');
  const hexLinesArg = getArg('--hex-lines');
  const hexArg = getArg('--hex');

  if (pcapArg) {
    reports = parsePcapReports(pcapArg);
  } else if (hexLinesArg) {
    reports = parseHexReports(fs.readFileSync(hexLinesArg, 'utf8'));
  } else if (hexArg) {
    const parts = hexArg.split(',');
    for (const part of parts) {
      const hexStr = part.trim().replace(/[\s:]/g, '');
      if (/^[0-9a-fA-F]+$/.test(hexStr) && hexStr.length >= 6) {
        reports.push(Buffer.from(hexStr, 'hex'));
      }
    }
  } else {
    console.error('Error: specify --pcap <file>, --hex-lines <file>, or --hex "<reports>"');
    process.exit(1);
  }

  if (reports.length === 0) {
    console.error('No valid HID reports found in input.');
    process.exit(1);
  }

  console.error(`Parsed ${reports.length} HID reports (layout: ${layout})`);
  const result = reconstructText(reports, layout);

  if (jsonMode) {
    console.log(JSON.stringify({
      text: result.text,
      keystrokes: result.keystrokes,
      reportCount: reports.length,
      layout,
    }, null, 2));
  } else {
    console.log(result.text);
  }
}

if (require.main === module) main();

module.exports = {
  decodeReport,
  parseHexReports,
  parsePcapReports,
  reconstructText,
  HID_KEY_MAP,
  HID_SHIFT_MAP,
  AZERTY_KEY_MAP,
  AZERTY_SHIFT_MAP,
  LAYOUTS,
};
