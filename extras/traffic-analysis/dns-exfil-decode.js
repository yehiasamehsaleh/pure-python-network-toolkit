#!/usr/bin/env node
'use strict';

const fs = require('fs');

function hexDecode(hexStr) {
  const clean = hexStr.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length % 2 !== 0) return null;
  const buf = Buffer.alloc(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    buf[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return buf;
}

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = str.replace(/[^A-Z2-7]/gi, '').toUpperCase();
  let bits = '';
  for (const c of clean) {
    const val = alphabet.indexOf(c);
    if (val < 0) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 7 < bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function base64Decode(str) {
  // host names cannot hold + and /: senders use the URL-safe alphabet with - and _
  const clean = str.replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z0-9+/=]/g, '');
  return Buffer.from(clean, 'base64');
}

function extractSubdomains(lines, opts) {
  opts = opts || {};
  const domain = opts.domain || null;
  const subs = [];
  const seen = new Set();
  let last = null;
  opts.dropped = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let hostname = null;

    const dnsMatch = trimmed.match(/(?:query|type|A|AAAA|TXT|CNAME|MX|NS)\s+\S*?([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})/i);
    if (dnsMatch) {
      hostname = dnsMatch[1];
    }

    if (!hostname) {
      const parts = trimmed.split(/\s+/);
      for (const p of parts) {
        if (p.includes('.') && /^[a-zA-Z0-9._-]+$/.test(p)) {
          hostname = p;
          break;
        }
      }
    }

    if (!hostname) {
      if (/^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$/.test(trimmed)) {
        hostname = trimmed;
      }
    }

    if (!hostname) continue;

    hostname = hostname.replace(/\.$/, '');

    // A log can show one lookup several times: the answer repeats the name, and a client asks for A and for AAAA.
    // A plain list of names has neither mark, and there every line counts.
    const key = hostname.toLowerCase();
    const answer = /\bresponse\b|\b(?:reply|cached|forwarded)\b/i.test(trimmed);
    const qtype = (trimmed.match(/\b(A|AAAA|TXT|CNAME|MX|NS|NULL|SRV|PTR|ANY|HTTPS)\b/) || [])[1] || null;
    const repeated = (answer && seen.has(key)) || (last && last.key === key && qtype && last.qtype && last.qtype !== qtype);
    seen.add(key);
    last = { key, qtype };
    if (repeated) { opts.dropped++; continue; }

    if (domain) {
      const suffix = '.' + domain.toLowerCase();
      if (hostname.toLowerCase().endsWith(suffix)) {
        const sub = hostname.slice(0, hostname.length - suffix.length);
        if (sub) subs.push(sub);
      }
    } else {
      const dotParts = hostname.split('.');
      if (dotParts.length >= 3) {
        subs.push(dotParts.slice(0, -2).join('.'));
      }
    }
  }

  return subs;
}

function decodeExfil(subdomains, opts) {
  opts = opts || {};
  const encoding = opts.encoding || 'auto';
  const separator = opts.separator || '.';

  let dataChunks;
  if (separator === 'none') {
    dataChunks = subdomains;
  } else {
    dataChunks = subdomains.flatMap(s => s.split(separator));
  }

  const joined = dataChunks.join('');

  if (encoding === 'hex' || (encoding === 'auto' && /^[0-9a-fA-F]+$/.test(joined) && joined.length % 2 === 0)) {
    const decoded = hexDecode(joined);
    if (decoded && decoded.length > 0) {
      const printable = decoded.filter(b => b >= 0x20 && b < 0x7F).length / decoded.length;
      if (encoding === 'hex' || printable > 0.6) {
        return { encoding: 'hex', data: decoded, text: decoded.toString('utf8') };
      }
    }
  }

  if (encoding === 'base32' || (encoding === 'auto' && /^[A-Z2-7]+=*$/i.test(joined))) {
    const decoded = base32Decode(joined);
    if (decoded && decoded.length > 0) {
      const printable = decoded.filter(b => b >= 0x20 && b < 0x7F).length / decoded.length;
      if (encoding === 'base32' || printable > 0.6) {
        return { encoding: 'base32', data: decoded, text: decoded.toString('utf8') };
      }
    }
  }

  if (encoding === 'base64' || (encoding === 'auto' && /^[A-Za-z0-9+/_-]+=*$/.test(joined))) {
    const decoded = base64Decode(joined);
    if (decoded && decoded.length > 0) {
      const printable = decoded.filter(b => b >= 0x20 && b < 0x7F).length / decoded.length;
      if (encoding === 'base64' || printable > 0.6) {
        return { encoding: 'base64', data: decoded, text: decoded.toString('utf8') };
      }
    }
  }

  // Packed or encrypted data is not printable in any encoding. Only hex digits, and among them some that
  // base32 does not have, still means hex.
  if (encoding === 'auto' && joined.length >= 16 && joined.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(joined) && /[0189]/.test(joined)) {
    const decoded = hexDecode(joined);
    return { encoding: 'hex', data: decoded, text: decoded.toString('utf8') };
  }

  return { encoding: 'raw', data: Buffer.from(joined), text: joined };
}

function selftest() {
  let n = 0;
  function assert(c, m) { if (!c) { console.error('FAIL: ' + m); process.exit(1); } n++; }

  // Test 1: Hex decoding
  const hex = hexDecode('48656c6c6f');
  assert(hex.toString() === 'Hello', 'hex decode Hello');

  // Test 2: Base32 decoding (JBSWY3DP = "Hello", MZXW6YTBOI = "foobar")
  const b32 = base32Decode('JBSWY3DP');
  assert(b32.toString() === 'Hello', `base32: ${b32.toString()}`);
  const b32b = base32Decode('MZXW6YTBOI');
  assert(b32b.toString() === 'foobar', `base32 foobar: ${b32b.toString()}`);

  // Test 3: Base64 decoding
  const b64 = base64Decode('SGVsbG8gV29ybGQ=');
  assert(b64.toString() === 'Hello World', 'base64 decode');

  // Test 4: Extract subdomains with known domain
  const lines4 = [
    'query 48656c6c6f.evil.com A',
    'query 576f726c64.evil.com A',
  ];
  const subs4 = extractSubdomains(lines4, { domain: 'evil.com' });
  assert(subs4.length === 2, `subs: ${subs4.length}`);
  assert(subs4[0] === '48656c6c6f', `sub0: ${subs4[0]}`);

  // Test 5: Decode hex exfiltration
  const result5 = decodeExfil(['48656c6c6f', '576f726c64'], { encoding: 'hex', separator: 'none' });
  assert(result5.encoding === 'hex', 'hex encoding detected');
  assert(result5.text === 'HelloWorld', `hex text: ${result5.text}`);

  // Test 6: Auto-detect hex
  const result6 = decodeExfil(['666c6167'], { separator: 'none' });
  assert(result6.encoding === 'hex', 'auto hex');
  assert(result6.text === 'flag', `auto hex text: ${result6.text}`);

  // Test 7: Subdomain dot separator
  const result7 = decodeExfil(['666c61.677b74.657374'], { encoding: 'hex' });
  assert(result7.text === 'flag{test', `dot sep: ${result7.text}`);

  // Test 8: Base32 exfil
  const result8 = decodeExfil(['JBSWY3DP'], { encoding: 'base32', separator: 'none' });
  assert(result8.text === 'Hello', 'base32 exfil');

  // Test 9: Full pipeline - lines to decoded text
  const lines9 = [
    '10:00:01 DNS query 524d7b.exfil.attacker.net A',
    '10:00:02 DNS query 746573.exfil.attacker.net A',
    '10:00:03 DNS query 747d00.exfil.attacker.net A',
  ];
  const subs9 = extractSubdomains(lines9, { domain: 'exfil.attacker.net' });
  assert(subs9.length === 3, `pipeline subs: ${subs9.length}`);
  const result9 = decodeExfil(subs9, { encoding: 'hex', separator: 'none' });
  assert(result9.data[0] === 0x52 && result9.data[1] === 0x4d, 'pipeline hex');

  // Test 10: Extract subdomains without domain filter
  const lines10 = ['data1.data2.example.com'];
  const subs10 = extractSubdomains(lines10);
  assert(subs10.length === 1, 'auto subdomain extract');
  assert(subs10[0] === 'data1.data2', `auto sub: ${subs10[0]}`);

  // Test 11: Empty / malformed input
  const empty = extractSubdomains([]);
  assert(empty.length === 0, 'empty input');

  // Test 12: Hex decode odd length returns null
  assert(hexDecode('abc') === null, 'odd hex returns null');

  // Test 13: Raw fallback
  const result13 = decodeExfil(['notvalidhex123z'], { separator: 'none' });
  assert(result13.encoding === 'raw', 'raw fallback');

  // Test 14: Base64 exfil
  const result14 = decodeExfil(['Zmxh', 'Zw=='], { encoding: 'base64', separator: 'none' });
  assert(result14.text === 'flag', `base64 exfil: ${result14.text}`);

  // One lookup shown several times is one chunk; a plain list keeps equal chunks
  const twice = ['1 query 6162.e.com A', '2 query 6162.e.com AAAA', '3 query 6364.e.com A', '4 query response 6364.e.com A 1.2.3.4'];
  assert(extractSubdomains(twice, { domain: 'e.com' }).join() === '6162,6364', 'repeated lookups are taken once');
  assert(extractSubdomains(['00.e.com', '00.e.com'], { domain: 'e.com' }).length === 2, 'equal chunks of a list are kept');
  const odd = Buffer.from('fbeffffefbff3e3f', 'hex');
  assert(decodeExfil([odd.toString('base64url')], { encoding: 'base64' }).data.equals(odd), 'URL-safe base64');
  assert(decodeExfil(['1f8b0800000000000003cb48'], {}).encoding === 'hex', 'packed data in hex');

  console.log(`SELFTEST OK (${n} assertions)`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (args.length === 0 || args.includes('--help')) {
    console.log('Usage: node dns-exfil-decode.js <dns-log> --domain attacker.com [--encoding hex|base32|base64|auto] [--separator .|none]');
    console.log('       node dns-exfil-decode.js --subs "sub1,sub2,sub3" [--encoding hex] [--separator .]');
    console.log('       node dns-exfil-decode.js --selftest');
    console.log('\nDecode data exfiltrated via DNS subdomain queries.');
    process.exit(0);
  }

  function getArg(flag, def) {
    const i = args.indexOf(flag);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : def;
  }

  const domain = getArg('--domain', null);
  const encoding = getArg('--encoding', 'auto');
  const separator = getArg('--separator', '.');
  const subsArg = getArg('--subs', null);

  let subdomains;
  if (subsArg) {
    subdomains = subsArg.split(',');
  } else {
    const inputFile = args.find(a => !a.startsWith('--'));
    if (!inputFile) { console.error('Specify input file or --subs'); process.exit(1); }
    const lines = fs.readFileSync(inputFile, 'utf8').split(/\r?\n/);
    const info = { domain };
    subdomains = extractSubdomains(lines, info);
    if (info.dropped) console.error(`${info.dropped} line(s) repeat a lookup already taken (answers, or A and AAAA for one name) and were left out`);
    console.log(`Extracted ${subdomains.length} subdomains`);
  }

  if (subdomains.length === 0) { console.log('No subdomains found'); process.exit(0); }

  console.log(`First 5 subdomains: ${subdomains.slice(0, 5).join(', ')}`);

  const result = decodeExfil(subdomains, { encoding, separator });
  console.log(`Encoding: ${result.encoding}`);
  console.log(`Decoded ${result.data.length} bytes`);

  const outFile = getArg('--output', null);
  if (outFile) {
    fs.writeFileSync(outFile, result.data);
    console.log(`Wrote to ${outFile}`);
  }

  if (result.text && !/[\x00-\x08\x0E-\x1F]/.test(result.text.slice(0, 200))) {
    console.log(`Text: ${result.text.slice(0, 500)}`);
  } else {
    console.log(`Hex: ${result.data.slice(0, 128).toString('hex')}`);
  }
}

main();
