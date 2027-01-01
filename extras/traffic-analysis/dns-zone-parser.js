#!/usr/bin/env node
'use strict';

// dns-zone-parser.js - Parse DNS zone transfer (AXFR) output for record enumeration.
// Zero dependencies (Node stdlib only). For authorized forensic/CTF use.
//
// Usage:
//   node dns-zone-parser.js <zone-file>                  (parse zone/AXFR output)
//   node dns-zone-parser.js --text "<paste>"              (parse from argument)
//   node dns-zone-parser.js --type A                      (filter by record type)
//   node dns-zone-parser.js --summary                     (type counts only)
//   node dns-zone-parser.js --json                        (JSON output)
//   node dns-zone-parser.js --selftest
//
// DNS zone transfers (AXFR, RFC 5936) return ALL records for a zone when queried
// against an authoritative nameserver that allows it. This is a recon goldmine:
// the full DNS inventory of a domain exposes every hostname, mail server, nameserver,
// service record, TXT verification token, and internal naming convention. AXFR
// should be restricted to secondary nameservers, but misconfigured servers allow
// anonymous AXFR (the challenge).
//
// Technique: `dig @ns.target.com target.com AXFR` or `host -l target.com ns.target.com`.
// Parse the output to enumerate: subdomains (A/AAAA), mail servers (MX), nameservers (NS),
// aliases (CNAME), services (SRV), text records (TXT), SOA parameters.
// Where else: any DNS reconnaissance, subdomain enumeration, infrastructure mapping,
// identifying internal hostnames leaked via DNS, finding SPF/DKIM/DMARC records.

const fs = require('fs');

// ---------------------------------------------------------------------------
// Record parsing
// ---------------------------------------------------------------------------

// Record types by name; TYPE65 and the like (RFC 3597) are accepted too.
const KNOWN_TYPES = new Set([
  'A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT',
  'CAA', 'DNSKEY', 'DS', 'HINFO', 'LOC', 'NAPTR', 'RRSIG', 'SPF',
  'SSHFP', 'TLSA', 'DNAME', 'RP', 'AFSDB', 'CERT', 'IPSECKEY',
  'NSEC', 'NSEC3', 'NSEC3PARAM', 'CDS', 'CDNSKEY', 'HTTPS', 'SVCB', 'OPENPGPKEY', 'SMIMEA', 'URI',
  'CSYNC', 'APL', 'DHCID', 'DLV', 'HIP', 'KEY', 'KX', 'SIG', 'WKS', 'EUI48', 'EUI64', 'ZONEMD', 'NULL', 'X25', 'ISDN', 'RT', 'PX', 'GPOS', 'NID', 'L32', 'L64', 'LP',
]);
const isType = (t) => t !== undefined && (KNOWN_TYPES.has(t.toUpperCase()) || /^TYPE\d+$/i.test(t));
const isClass = (t) => t !== undefined && /^(IN|CH|HS|ANY)$/i.test(t);

// "3600", or with units as in "1h30m" (seconds); null when it is no TTL
function parseTtl(t) {
  if (t === undefined || !/^(\d+|(\d+[wdhms])+)$/i.test(t)) return null;
  if (/^\d+$/.test(t)) return parseInt(t, 10);
  const unit = { w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
  return [...t.toLowerCase().matchAll(/(\d+)([wdhms])/g)].reduce((sum, m) => sum + m[1] * unit[m[2]], 0);
}

// Words of a line: a quoted text is one word (with its quotes), ";" outside quotes starts a comment.
function tokenize(line) {
  const out = [];
  const re = /"(?:[^"\\]|\\.)*"?|;.*|(?:[^\s";\\]|\\.)+/g;
  let m;
  while ((m = re.exec(line)) !== null) {
    if (m[0][0] === ';') break;
    out.push(m[0]);
  }
  return out;
}

const unquote = (t) => t.replace(/^"|"$/g, '').replace(/\\(\d{3}|.)/g, (_, c) => (c.length === 3 ? String.fromCharCode(+c) : c));

// Output of "host": sentences, one per record
const HOST_LINES = [
  [/^(\S+) has address (\S+)$/, 'A'], [/^(\S+) has IPv6 address (\S+)$/, 'AAAA'], [/^(\S+) name server (\S+)$/, 'NS'],
  [/^(\S+) is an alias for (\S+)$/, 'CNAME'], [/^(\S+) mail is handled by (\d+ \S+)$/, 'MX'], [/^(\S+) domain name pointer (\S+)$/, 'PTR'],
  [/^(\S+) descriptive text (.+)$/, 'TXT'],
];

// Parse a single DNS record line from dig/host/zone file format
// Formats handled:
//   name.  TTL  IN  TYPE  RDATA          (dig AXFR output; TTL and class in either order)
//   name   TTL  IN  TYPE  RDATA          (without trailing dot)
//   name        IN  TYPE  RDATA          (no TTL)
//   name   TYPE RDATA
//          TYPE RDATA                    (zone file: a line that starts with a space belongs to the name before)
//   name has address RDATA               (host -l output)
// ctx (optional) carries origin, default TTL and last name from line to line of a zone file.
function parseRecordLine(line, ctx) {
  ctx = ctx || {};
  const indented = /^\s/.test(line);
  line = line.trim();
  // Skip comments, empty lines, dig noise
  if (!line || line.startsWith(';') || line.startsWith('#')) return null;
  if (/^Trying\b|^Transfer size:|^Using domain server/i.test(line)) return null;

  let parts;
  const host = HOST_LINES.map(([re, t]) => [line.match(re), t]).find(([m]) => m);
  if (host) parts = [host[0][1], host[1], ...tokenize(host[0][2])];
  else parts = tokenize(line);

  // A name without a final dot is relative to $ORIGIN when the file has one
  const full = (n) => {
    if (n === undefined) return '';
    if (n === '@') return ctx.origin || '@';
    return n === '.' ? '.' : n.endsWith('.') ? n.slice(0, -1) : ctx.origin ? n + '.' + ctx.origin : n;
  };
  const startsRecord = (i) => { while (i < parts.length && (parseTtl(parts[i]) !== null || isClass(parts[i]))) i++; return isType(parts[i]); };

  let name, idx;
  if (indented && ctx.name !== undefined && startsRecord(0)) { name = ctx.name; idx = 0; }
  else { name = full(parts[0]); idx = 1; }
  let ttl = null;
  let cls = null;
  for (; idx < parts.length; idx++) {
    if (ttl === null && parseTtl(parts[idx]) !== null) ttl = parseTtl(parts[idx]);
    else if (cls === null && isClass(parts[idx])) cls = parts[idx].toUpperCase();
    else break;
  }

  if (!isType(parts[idx]) || idx + 1 >= parts.length) return null;
  const type = parts[idx].toUpperCase();
  ctx.name = name;
  if (ttl === null && ctx.ttl !== undefined) ttl = ctx.ttl;

  // RDATA is the rest
  const words = parts.slice(idx + 1);
  const rdata = words.join(' ').replace(/(\S)\.$/, '$1');

  const record = { name, type, rdata };
  if (ttl !== null) record.ttl = ttl;
  if (cls !== null) record.class = cls;

  // Parse type-specific fields
  switch (type) {
    case 'A':
    case 'AAAA':
      record.address = rdata;
      break;
    case 'CNAME':
    case 'NS':
    case 'PTR':
    case 'DNAME':
      record.target = full(words[0]);
      break;
    case 'MX': {
      const mxParts = words;
      record.priority = parseInt(mxParts[0], 10) || 0;
      record.exchange = full(mxParts[1]);
      break;
    }
    case 'SOA': {
      const soaParts = words;
      record.mname = full(soaParts[0]);
      record.rname = full(soaParts[1]);
      record.serial = parseInt(soaParts[2], 10) || 0;
      record.refresh = parseTtl(soaParts[3]) || 0;
      record.retry = parseTtl(soaParts[4]) || 0;
      record.expire = parseTtl(soaParts[5]) || 0;
      record.minimum = parseTtl(soaParts[6]) || 0;
      break;
    }
    case 'SRV': {
      const srvParts = words;
      record.priority = parseInt(srvParts[0], 10) || 0;
      record.weight = parseInt(srvParts[1], 10) || 0;
      record.port = parseInt(srvParts[2], 10) || 0;
      record.srvTarget = full(srvParts[3]);
      break;
    }
    case 'TXT': {
      // Several strings of one record are one text (RFC 7208 3.3)
      record.text = words.some((w) => w[0] === '"') ? words.map(unquote).join('') : rdata;
      // Identify common TXT record purposes
      const txt = record.text.toLowerCase();
      if (txt.startsWith('v=spf1')) record.purpose = 'SPF';
      else if (txt.startsWith('v=dkim1')) record.purpose = 'DKIM';
      else if (txt.startsWith('v=dmarc1')) record.purpose = 'DMARC';
      else if (txt.includes('google-site-verification')) record.purpose = 'Google Verify';
      else if (txt.includes('ms=')) record.purpose = 'Microsoft Verify';
      else if (txt.includes('docusign')) record.purpose = 'DocuSign Verify';
      else if (txt.includes('facebook')) record.purpose = 'Facebook Verify';
      break;
    }
    case 'CAA': {
      const caaParts = rdata.split(/\s+/);
      record.flags = parseInt(caaParts[0], 10) || 0;
      record.tag = caaParts[1] || '';
      record.value = (caaParts.slice(2).join(' ') || '').replace(/"/g, '');
      break;
    }
  }

  return record;
}

// ---------------------------------------------------------------------------
// Parse full zone transfer output
// ---------------------------------------------------------------------------
// skipped (optional array) receives the lines that are neither a record nor a comment.
function parseZoneTransfer(text, skipped) {
  const records = [];
  const ctx = {};
  let open = 0;
  let pending = '';
  for (const raw of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    // Parentheses let a record go over several lines
    let line = raw;
    if (open > 0 || (/[()]/.test(raw) && !/^\s*[;#]/.test(raw))) {
      const words = raw.match(/"(?:[^"\\]|\\.)*"?|;.*|[()]|\s+|(?:[^\s";()\\]|\\.)+/g) || [];
      for (const w of words) {
        if (w[0] === ';') break;
        if (w === '(') open++;
        else if (w === ')') open = Math.max(0, open - 1);
        else { pending += w; continue; }
        pending += ' ';
      }
      if (open > 0) { pending += ' '; continue; }
      line = pending;
      pending = '';
    }
    const dir = line.match(/^\$(ORIGIN|TTL)\s+(\S+)/i);
    if (dir) {
      if (dir[1].toUpperCase() === 'TTL') { const t = parseTtl(dir[2]); if (t !== null) ctx.ttl = t; }
      else ctx.origin = dir[2].endsWith('.') || !ctx.origin ? dir[2].replace(/\.$/, '') : dir[2] + '.' + ctx.origin;
      continue;
    }
    const record = parseRecordLine(line, ctx);
    if (record) records.push(record);
    else if (skipped && line.trim() && !/^\s*[;#]/.test(line)) skipped.push(line.trim());
  }
  if (open > 0 && skipped) skipped.push(pending.trim() + ' (parenthesis never closed)');
  return records;
}

// ---------------------------------------------------------------------------
// Analysis / summary
// ---------------------------------------------------------------------------
function summarizeRecords(records) {
  const typeCounts = {};
  const subdomains = new Set();
  const nameservers = [];
  const mailServers = [];
  const addresses = [];

  for (const r of records) {
    typeCounts[r.type] = (typeCounts[r.type] || 0) + 1;

    if (r.name && r.name !== '@') subdomains.add(r.name);

    switch (r.type) {
      case 'A':
      case 'AAAA':
        addresses.push({ name: r.name, address: r.address });
        break;
      case 'NS':
        nameservers.push(r.target);
        break;
      case 'MX':
        mailServers.push({ priority: r.priority, exchange: r.exchange });
        break;
    }
  }

  return {
    totalRecords: records.length,
    typeCounts,
    uniqueSubdomains: [...subdomains].sort(),
    subdomainCount: subdomains.size,
    nameservers: [...new Set(nameservers)].sort(),
    mailServers: mailServers.sort((a, b) => a.priority - b.priority),
    addresses: addresses.sort((a, b) => a.name.localeCompare(b.name)),
  };
}

// ---------------------------------------------------------------------------
// Selftest
// ---------------------------------------------------------------------------
function selftest() {
  let assertions = 0;

  function assert(cond, msg) {
    if (!cond) {
      console.error('ASSERT FAIL: ' + msg);
      process.exit(1);
    }
    assertions++;
  }

  // Test 1: Standard dig AXFR output
  const digOutput = [
    '; <<>> DiG 9.16.1 <<>> @ns1.example.com example.com AXFR',
    ';; ANSWER SECTION:',
    'example.com.        86400   IN  SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 86400',
    'example.com.        86400   IN  NS  ns1.example.com.',
    'example.com.        86400   IN  NS  ns2.example.com.',
    'example.com.        86400   IN  A   93.184.216.34',
    'example.com.        86400   IN  MX  10  mail.example.com.',
    'example.com.        86400   IN  MX  20  mail2.example.com.',
    'example.com.        86400   IN  TXT "v=spf1 include:_spf.example.com ~all"',
    'www.example.com.    86400   IN  CNAME   example.com.',
    'mail.example.com.   86400   IN  A   93.184.216.35',
    'ftp.example.com.    86400   IN  A   93.184.216.36',
    'dev.example.com.    86400   IN  A   10.0.0.50',
    'staging.example.com. 86400  IN  A   10.0.0.51',
    '_sip._tcp.example.com. 86400 IN SRV 10 60 5060 sip.example.com.',
    'example.com.        86400   IN  SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 86400',
  ].join('\n');

  const records = parseZoneTransfer(digOutput);
  assert(records.length >= 12, 'Parsed records: ' + records.length);

  const soaRec = records.find(r => r.type === 'SOA');
  assert(soaRec !== undefined, 'SOA found');
  assert(soaRec.serial === 2024010101, 'SOA serial: ' + soaRec.serial);
  assert(soaRec.mname === 'ns1.example.com', 'SOA mname');

  const nsRecs = records.filter(r => r.type === 'NS');
  assert(nsRecs.length >= 2, 'NS records: ' + nsRecs.length);

  const aRecs = records.filter(r => r.type === 'A');
  assert(aRecs.length >= 4, 'A records: ' + aRecs.length);
  const devA = aRecs.find(r => r.name === 'dev.example.com');
  assert(devA !== undefined, 'dev.example.com A record');
  assert(devA.address === '10.0.0.50', 'dev IP: ' + devA.address);

  const mxRecs = records.filter(r => r.type === 'MX');
  assert(mxRecs.length === 2, 'MX records: ' + mxRecs.length);
  assert(mxRecs[0].priority === 10 || mxRecs[1].priority === 10, 'MX priority 10');

  const txtRec = records.find(r => r.type === 'TXT');
  assert(txtRec !== undefined, 'TXT found');
  assert(txtRec.purpose === 'SPF', 'TXT purpose: ' + txtRec.purpose);

  const cnameRec = records.find(r => r.type === 'CNAME');
  assert(cnameRec !== undefined, 'CNAME found');
  assert(cnameRec.name === 'www.example.com', 'CNAME name');

  const srvRec = records.find(r => r.type === 'SRV');
  assert(srvRec !== undefined, 'SRV found');
  assert(srvRec.port === 5060, 'SRV port: ' + srvRec.port);

  // Test 2: Summary
  const summary = summarizeRecords(records);
  assert(summary.subdomainCount >= 5, 'Subdomains: ' + summary.subdomainCount);
  assert(summary.nameservers.length >= 2, 'Nameservers: ' + summary.nameservers.length);
  assert(summary.mailServers.length === 2, 'Mail servers: ' + summary.mailServers.length);

  // Test 3: host -l format (slightly different)
  const hostOutput = [
    'example.com name server ns1.example.com.',
    'example.com has address 93.184.216.34',
    'www.example.com is an alias for example.com.',
    'api.example.com  300  IN  A  93.184.216.37',
  ].join('\n');
  // host -l format lines like "has address" won't parse as standard records,
  // but the dig-like ones will
  const hostRecords = parseZoneTransfer(hostOutput);
  assert(hostRecords.length >= 1, 'Host output records: ' + hostRecords.length);

  // Test 4: Comments and noise skipped
  const noisy = [
    '; comment line',
    '# another comment',
    'Trying "example.com"',
    'Transfer size: 15 records',
    '',
    'valid.example.com.  300  IN  A  1.2.3.4',
  ].join('\n');
  const noisyRecords = parseZoneTransfer(noisy);
  assert(noisyRecords.length === 1, 'Noisy input: ' + noisyRecords.length + ' valid record');
  assert(noisyRecords[0].address === '1.2.3.4', 'Noisy record IP');

  // Test 5: TTL-less records
  const noTTL = 'sub.example.com.  IN  A  5.6.7.8';
  const noTTLRecs = parseZoneTransfer(noTTL);
  assert(noTTLRecs.length === 1, 'No-TTL record parsed');
  assert(noTTLRecs[0].address === '5.6.7.8', 'No-TTL address');
  assert(noTTLRecs[0].ttl === undefined || noTTLRecs[0].ttl === null, 'No TTL field');

  // Test 6: AAAA record
  const aaaa = 'ipv6.example.com.  86400  IN  AAAA  2001:db8::1';
  const aaaaRecs = parseZoneTransfer(aaaa);
  assert(aaaaRecs.length === 1, 'AAAA parsed');
  assert(aaaaRecs[0].address === '2001:db8::1', 'AAAA address');

  // Test 7: CAA record
  const caa = 'example.com.  86400  IN  CAA  0 issue "letsencrypt.org"';
  const caaRecs = parseZoneTransfer(caa);
  assert(caaRecs.length === 1, 'CAA parsed');
  assert(caaRecs[0].tag === 'issue', 'CAA tag');
  assert(caaRecs[0].value === 'letsencrypt.org', 'CAA value');

  // Test 8: Tab-separated zone file format
  const tabbed = 'admin.example.com.\t300\tIN\tA\t10.0.0.100';
  const tabbedRecs = parseZoneTransfer(tabbed);
  assert(tabbedRecs.length === 1, 'Tab-separated parsed');
  assert(tabbedRecs[0].name === 'admin.example.com', 'Tab name');

  // Test 9: Internal IP detection
  const internalIPs = records.filter(r => r.type === 'A' && r.address && /^10\.|^192\.168\.|^172\.(1[6-9]|2[0-9]|3[01])\./.test(r.address));
  assert(internalIPs.length >= 2, 'Internal IPs found: ' + internalIPs.length);

  // Test 10: DMARC/DKIM TXT classification
  const dmarcTxt = '_dmarc.example.com.  86400  IN  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"';
  const dmarcRecs = parseZoneTransfer(dmarcTxt);
  assert(dmarcRecs.length === 1, 'DMARC parsed');
  assert(dmarcRecs[0].purpose === 'DMARC', 'DMARC purpose: ' + dmarcRecs[0].purpose);

  // Zone file syntax: names from $ORIGIN and from the line before, TTL units, a record over several lines
  const zone = parseZoneTransfer('$ORIGIN example.com.\n$TTL 1h\n@ IN SOA ns1 admin (\n 7 ; serial\n 2h 15m 1w 300 )\n  IN NS ns1\nwww IN 5m A 192.0.2.1 ; web\n    AAAA 2001:db8::1\nt TXT "a; b" "  c"\nn NSEC o A RRSIG\n');
  assert(zone.map((x) => x.name + ' ' + x.type + ' ' + x.ttl).join() === 'example.com SOA 3600,example.com NS 3600,www.example.com A 300,www.example.com AAAA 3600,t.example.com TXT 3600,n.example.com NSEC 3600', 'zone: ' + JSON.stringify(zone));
  assert(zone[0].mname === 'ns1.example.com' && zone[0].serial === 7 && zone[0].refresh === 7200 && zone[0].minimum === 300, 'SOA over several lines');
  assert(zone[2].address === '192.0.2.1' && zone[4].text === 'a; b  c', 'comment is cut, text strings are joined');
  const hostOut = parseZoneTransfer('example.com has address 192.0.2.1\nwww.example.com is an alias for example.com.\nexample.com mail is handled by 10 mx.example.com.');
  assert(hostOut.map((x) => x.type).join() === 'A,CNAME,MX' && hostOut[2].exchange === 'mx.example.com', 'host output');
  const left = []; parseZoneTransfer('no record here\n; comment\n', left);
  assert(left.length === 1, 'a line that is no record is counted');

  console.log('SELFTEST OK (' + assertions + ' assertions)');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------
function printRecords(records, typeFilter) {
  if (typeFilter) {
    records = records.filter(r => r.type === typeFilter.toUpperCase());
  }

  if (records.length === 0) {
    console.log('No records found' + (typeFilter ? ' of type ' + typeFilter.toUpperCase() : '') + '.');
    return;
  }

  // Group by type
  const byType = {};
  for (const r of records) {
    if (!byType[r.type]) byType[r.type] = [];
    byType[r.type].push(r);
  }

  for (const [type, recs] of Object.entries(byType)) {
    console.log('\n--- ' + type + ' Records (' + recs.length + ') ---');
    for (const r of recs) {
      const ttlStr = r.ttl !== undefined ? '  TTL=' + r.ttl : '';
      console.log('  ' + r.name + ttlStr + '  ' + r.rdata);
    }
  }

  console.log('\nTotal: ' + records.length + ' record(s)');
}

function printSummary(summary) {
  console.log('=== Zone Transfer Summary ===');
  console.log('Total records: ' + summary.totalRecords);
  console.log('');

  console.log('Record type counts:');
  for (const [type, count] of Object.entries(summary.typeCounts).sort((a, b) => b[1] - a[1])) {
    console.log('  ' + type.padEnd(8) + count);
  }
  console.log('');

  console.log('Unique subdomains (' + summary.subdomainCount + '):');
  for (const sub of summary.uniqueSubdomains) {
    console.log('  ' + sub);
  }
  console.log('');

  if (summary.nameservers.length > 0) {
    console.log('Nameservers:');
    for (const ns of summary.nameservers) console.log('  ' + ns);
    console.log('');
  }

  if (summary.mailServers.length > 0) {
    console.log('Mail servers:');
    for (const mx of summary.mailServers) console.log('  [' + mx.priority + '] ' + mx.exchange);
    console.log('');
  }

  // Flag internal IPs
  const internal = summary.addresses.filter(a => /^10\.|^192\.168\.|^172\.(1[6-9]|2[0-9]|3[01])\.|^127\./.test(a.address));
  if (internal.length > 0) {
    console.log('** Internal/private IPs exposed:');
    for (const a of internal) console.log('  ' + a.name + ' -> ' + a.address);
  }
}

function main() {
  const args = process.argv.slice(2);

  if (args.includes('--selftest')) {
    selftest();
    return;
  }

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log('Usage: node dns-zone-parser.js <zone-file> [--type TYPE] [--summary] [--json]');
    console.log('       node dns-zone-parser.js --text "<axfr-output>" [--type TYPE]');
    console.log('       node dns-zone-parser.js --selftest');
    console.log('');
    console.log('Parse DNS zone transfer (AXFR) output. Enumerates records, identifies');
    console.log('internal IPs, classifies TXT records, and summarizes the zone.');
    process.exit(0);
  }

  const jsonMode = args.includes('--json');
  const summaryMode = args.includes('--summary');
  const typeIdx = args.indexOf('--type');
  const typeFilter = typeIdx !== -1 && typeIdx + 1 < args.length ? args[typeIdx + 1] : null;

  let text;
  const textIdx = args.indexOf('--text');
  if (textIdx !== -1 && textIdx + 1 < args.length) {
    text = args[textIdx + 1];
  } else {
    const filePath = args.find(a => !a.startsWith('--') && (typeIdx === -1 || args.indexOf(a) !== typeIdx + 1));
    if (!filePath) {
      console.error('Error: no zone file or --text provided.');
      process.exit(1);
    }
    text = fs.readFileSync(filePath, 'utf8');
  }

  const skipped = [];
  const records = parseZoneTransfer(text, skipped);
  if (skipped.length) console.error(`${skipped.length} line(s) were not understood and left out, first: ${skipped[0].slice(0, 100)}`);
  if (!records.length) { console.error('NOT ANALYZED: no DNS record in the input'); process.exitCode = 2; }

  if (jsonMode) {
    if (summaryMode) {
      console.log(JSON.stringify(summarizeRecords(records), null, 2));
    } else {
      const filtered = typeFilter ? records.filter(r => r.type === typeFilter.toUpperCase()) : records;
      console.log(JSON.stringify(filtered, null, 2));
    }
  } else if (summaryMode) {
    printSummary(summarizeRecords(records));
  } else {
    printRecords(records, typeFilter);
  }
}

if (require.main === module) main();

module.exports = { parseRecordLine, parseZoneTransfer, summarizeRecords };
