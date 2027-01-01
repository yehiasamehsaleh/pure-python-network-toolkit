#!/usr/bin/env node
/*
 * dns-less-conn.js - correlate a DNS log with a connection/flow log and flag outbound connections to a
 * destination IP that NO DNS response ever resolved (direct-to-IP = C2 / proxy-bypass indicator). Node
 * stdlib only, zero deps, offline. Authorized logs only.
 *
 * Normal clients resolve a name before connecting, so a public destination IP that never appears as a DNS
 * answer is suspicious (malware with a hard-coded IP, or a host that bypassed the resolver/proxy). Internal
 * (RFC1918/loopback/link-local) destinations and an optional CDN/infra allow-list are excluded.
 *
 * INPUT:
 *   --dns <file>    any DNS log; every IPv4 in it is treated as a resolved ANSWER IP (robust extraction).
 *   --conns <file>  header TSV/CSV with a `dst` (or dest/daddr/dst_ip/resp_h) column = the connection dest IP.
 *   --allow a.b.c.d,... optional allow-list of known-good direct-IP destinations.
 *
 * Usage:
 *   node dns-less-conn.js --dns dns.log --conns conns.tsv [--allow 1.1.1.1] [--json]
 *   node dns-less-conn.js --selftest
 */
'use strict';

function isInternal(ip) {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return true;                 // not a valid IPv4 -> ignore (treat as non-public)
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return true;
  return o[0] === 10 || o[0] === 127 || o[0] === 0 ||
    (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
    (o[0] === 192 && o[1] === 168) ||
    (o[0] === 169 && o[1] === 254) ||
    o[0] >= 224;                        // multicast/reserved
}

function resolvedSet(dnsText) {
  const set = new Set();
  const V4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  // Structured logs name the answers: JSON lines (Zeek "answers", Suricata "rdata"/"grouped") and Zeek TSV (#fields).
  const collect = (v) => { if (typeof v === 'string') { if (V4.test(v)) set.add(v); } else if (v && typeof v === 'object') Object.values(v).forEach(collect); };
  const walk = (o) => { if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) { if (/^(answers?|rdata|grouped)$/i.test(k)) collect(v); else walk(v); } };
  let col = -1, structured = false;
  for (const line of dnsText.split(/\r?\n/)) {
    if (/^\s*\{/.test(line)) { try { walk(JSON.parse(line)); structured = true; } catch (e) { /* silent-ok: no JSON after all, the text rules below read the line */ } continue; }
    if (line.startsWith('#fields')) { col = line.split('\t').indexOf('answers') - 1; structured = structured || col >= 0; continue; }
    if (col >= 0 && line && line[0] !== '#') (line.split('\t')[col] || '').split(',').forEach((x) => collect(x.trim()));
  }
  if (structured) return set;
  // dnsmasq ("reply name is 1.2.3.4") and host ("name has address 1.2.3.4")
  for (const x of dnsText.matchAll(/(?:\b(?:reply|cached)\s+\S+\s+is|\bhas address)\s+((?:\d{1,3}\.){3}\d{1,3})\b/gi)) set.add(x[1]);
  // Prefer true ANSWER IPs: an IPv4 that follows an A/AAAA record-type token (dig / tshark dns.a / Zeek answers).
  // This avoids whitelisting a C2 IP that merely appears in a PTR QUERY, an NXDOMAIN echo, or a logged client IP.
  const ans = /\b(?:A|AAAA)\s+((?:\d{1,3}\.){3}\d{1,3})\b/gi;
  let m;
  while ((m = ans.exec(dnsText)) !== null) set.add(m[1]);
  if (set.size === 0) {
    // fallback: a plain answer-IP list (one bare IPv4 per line, no record-type tokens present)
    for (const line of dnsText.split(/\r?\n/)) {
      const t = line.trim();
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(t)) set.add(t);
    }
  }
  return set;
}

function dstColumn(header) {
  const names = ['dst', 'dest', 'daddr', 'dst_ip', 'dest_ip', 'resp_h', 'id.resp_h', 'destination'];
  for (const n of names) { const i = header.indexOf(n); if (i >= 0) return i; }
  return -1;
}

function detect(dnsText, connsText, allow) {
  const resolved = resolvedSet(dnsText);
  const allowSet = new Set(allow || []);
  // a Zeek log has its column names in the #fields line
  connsText = connsText.replace(/^#fields\t/m, '');
  const lines = connsText.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return { findings: [], error: 'empty conns' };
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.split(','));
  const header = split(lines[0]).map((h) => h.trim().toLowerCase());
  const col = dstColumn(header);
  if (col < 0) return { findings: [], error: 'no dst/dest/daddr/resp_h column in the conns header' };
  const findings = [];
  const seen = new Set();
  const v6 = new Set();
  for (let i = 1; i < lines.length; i++) {
    const dst = (split(lines[i])[col] || '').trim();
    if (dst.includes(':')) v6.add(dst); // IPv6 is not judged here, only counted
    if (!dst || isInternal(dst) || resolved.has(dst) || allowSet.has(dst) || seen.has(dst)) continue;
    seen.add(dst);
    findings.push({ dst, severity: 'high', reason: 'public destination never resolved by DNS (direct-to-IP C2 / proxy-bypass indicator)' });
  }
  return { findings, resolvedCount: resolved.size, ipv6NotChecked: v6.size };
}

function usage() {
  return 'dns-less-conn.js - flag connections to a public IP that no DNS response resolved (direct-to-IP C2)\n' +
    'usage: node dns-less-conn.js --dns dns.log --conns conns.tsv [--allow ip,ip] [--json]\n' +
    'conns needs a dst/dest/daddr/resp_h column; every IPv4 in the DNS log is treated as a resolved answer.';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  const dns = 'q=good.com A 8.8.8.8\nq=cdn.com A 203.0.113.9\n';
  const conns = 'ts\tsrc\tdst\n1\t10.0.0.5\t8.8.8.8\n2\t10.0.0.5\t203.0.113.5\n3\t10.0.0.5\t10.0.0.9\n';
  const r = detect(dns, conns, []);
  // (1) flow to a resolved IP (8.8.8.8) -> NOT flagged
  ck('1: resolved dst not flagged', !r.findings.some((f) => f.dst === '8.8.8.8'), JSON.stringify(r.findings));
  // (2) flow to a public IP never resolved (203.0.113.5) -> flagged
  ck('2: unresolved public dst flagged', r.findings.some((f) => f.dst === '203.0.113.5'));
  // (3) flow to RFC1918 (10.0.0.9) -> NOT flagged
  ck('3: internal dst not flagged', !r.findings.some((f) => f.dst === '10.0.0.9'));
  // (4) allow-list suppresses a direct-IP
  ck('4: allow-list suppresses', !detect(dns, conns, ['203.0.113.5']).findings.some((f) => f.dst === '203.0.113.5'));
  // (5) a dst that IS resolved (203.0.113.9 appears in DNS) -> not flagged
  const conns2 = 'dst\n203.0.113.9\n';
  ck('5: resolved cdn IP not flagged', detect(dns, conns2, []).findings.length === 0);
  // (6) missing dst column -> clean error, no crash
  ck('6: no dst column -> error, no crash', detect(dns, 'ts\tsrc\n1\t2', []).error !== undefined);
  // (7) dedup: same unresolved dst twice -> one finding
  ck('7: dedup repeated dst', detect(dns, 'dst\n9.9.9.9\n9.9.9.9\n', []).findings.length === 1);
  // REGRESSION (adversarial): a PTR-query IP (not an A/AAAA answer) must NOT whitelist a C2 to that IP
  const ptrDns = 'client 10.0.0.5 query PTR 203.0.113.66 NXDOMAIN\n';
  ck('8: PTR-query IP does not suppress a direct-to-IP C2', detect(ptrDns, 'dst\n203.0.113.66\n', []).findings.some((f) => f.dst === '203.0.113.66'), JSON.stringify(detect(ptrDns, 'dst\n203.0.113.66\n', []).findings));
  // Zeek conn.log id.resp_h column recognized
  ck('8b: Zeek id.resp_h column recognized', detect(dns, 'id.orig_h\tid.resp_h\n10.0.0.5\t203.0.113.5\n', []).findings.some((f) => f.dst === '203.0.113.5'));

  // answers of Zeek (TSV, JSON), dnsmasq and host; a queried address is no answer
  const zeek = '#fields\tts\tquery\tanswers\n1\tgood.com\tcdn.net,203.0.113.7\n1\t203.0.113.5.in-addr.arpa\t-\n';
  for (const [name, log] of [['Zeek TSV', zeek], ['Zeek JSON', '{"query":"203.0.113.5","answers":["cdn.net","203.0.113.7"]}'], ['Suricata', '{"src_ip":"203.0.113.5","dns":{"grouped":{"A":["203.0.113.7"]}}}'],
    ['dnsmasq', 'query[A] 203.0.113.5 from 10.0.0.5\nreply good.com is 203.0.113.7'], ['host', 'good.com has address 203.0.113.7']]) {
    const got = detect(log, '#separator \\x09\n#fields\tid.orig_h\tid.resp_h\n10.0.0.5\t203.0.113.7\n10.0.0.5\t203.0.113.5\n10.0.0.5\t2001:db8::1\n', []);
    ck('9: ' + name, got.findings.map((f) => f.dst).join() === '203.0.113.5' && got.ipv6NotChecked === 1, JSON.stringify(got));
  }

  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help') || !argv.includes('--dns') || !argv.includes('--conns')) { console.log(usage()); process.exit(2); }
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
let dnsText, connsText;
try { dnsText = require('fs').readFileSync(opt('--dns'), 'utf8'); connsText = require('fs').readFileSync(opt('--conns'), 'utf8'); }
catch (e) { console.error('read error: ' + e.message); process.exit(2); }
const allow = opt('--allow') ? opt('--allow').split(',').map((s) => s.trim()) : [];
const res = detect(dnsText, connsText, allow);
if (res.error) { console.error('[!] ' + res.error); process.exit(2); }
if (!res.resolvedCount) console.error('[!] NOT USABLE: no DNS answer was recognised in the DNS log, so every public destination counts as unresolved and the list below says nothing. Check the log format.');
if (res.ipv6NotChecked) console.error(`[!] ${res.ipv6NotChecked} IPv6 destination(s) were not checked (IPv4 only)`);
if (argv.includes('--json')) { console.log(JSON.stringify(res, null, 2)); process.exit(0); }
if (!res.findings.length) { console.log(`[-] no direct-to-IP connections (all public dsts were resolved via DNS; ${res.resolvedCount} answer IPs).`); process.exit(0); }
console.log(`[!] ${res.findings.length} direct-to-IP destination(s) (no prior DNS):`);
for (const f of res.findings) console.log(`  * [${f.severity}] ${f.dst}  (${f.reason})`);
process.exit(0);
