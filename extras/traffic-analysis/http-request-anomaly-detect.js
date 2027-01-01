#!/usr/bin/env node
/*
 * http-request-anomaly-detect.js - flag malicious/scanner HTTP requests from an access log or capture
 * summary. Node stdlib only, zero deps, offline. Authorized logs only.
 *
 * Flags: scanner/tool User-Agents (sqlmap/nikto/nmap-NSE/acunetix/dirb/gobuster/ffuf/masscan/wpscan/wfuzz/
 * bare curl+python-requests), attack-pattern URIs (SQLi/XSS/traversal/command-injection), a Host that is a
 * bare IP literal rather than an FQDN, a non-standard HTTP port, and an over-long URI. Complements detect-web
 * (which owns the app-layer attack classes) by operationalizing the capture-side request triage.
 *
 * INPUT: header TSV (any subset of columns): method host uri ua(user_agent) port status
 *   tshark: `-e http.request.method -e http.host -e http.request.uri -e http.user_agent`
 *   Zeek http.log fields map directly; or a parsed access log.
 *
 * Usage:
 *   node http-request-anomaly-detect.js <log.tsv>|-  [--json] [--max-uri 512]
 *   node http-request-anomaly-detect.js --selftest
 */
'use strict';

const SCANNER_UA = /sqlmap|nikto|acunetix|nessus|nmap|\bNSE\b|dirbuster|\bdirb\b|gobuster|\bffuf\b|wfuzz|masscan|wpscan|zgrab|nuclei|\bhydra\b|\bsqlninja\b|python-requests|^curl\/|libwww-perl/i;
const SQLI = /(%27|')(\s|%20|\+)*(or|and|union|select)\b|\bunion(\s|%20|\+|\/\*.*?\*\/)+select\b|--\s|%2d%2d|\/\*.*\*\/|@@version|information_schema|\bsleep\(|benchmark\(/i;
const XSS = /<script|%3cscript|onerror\s*=|onload\s*=|javascript:|%3c%2fscript/i;
const TRAVERSAL = /(\.\.[\/\\]|%2e%2e[\/\\%]|\.\.%2f|%252e%252e)/i;
const CMDINJ = /(;|%3b|\||%7c|`|%60|\$\()\s*(cat|id|whoami|wget|curl|nc|bash|cmd|powershell)\b|\/bin\/(ba)?sh/i;
const IP_HOST = /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/;

// Field names as tshark and Zeek write them
const HEADER_ALIAS = {
  'http.request.method': 'method', 'http.host': 'host', 'http.request.uri': 'uri', 'http.request.full_uri': 'uri', 'http.user_agent': 'ua',
  'tcp.dstport': 'port', 'id.resp_p': 'port', 'http.response.code': 'status', status_code: 'status',
};
const COLUMNS = ['method', 'host', 'uri', 'ua', 'user_agent', 'port', 'status'];

function parseTable(text) {
  text = text.replace(/^#fields\t/m, ''); // Zeek: the line with the column names
  const lines = text.split(/\r?\n/).filter((l) => l.length && !l.startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const k = h.trim().toLowerCase(); return HEADER_ALIAS[k] || k; });
  if (!header.some((h) => COLUMNS.includes(h))) throw new Error('no known column in the header line: ' + lines[0].slice(0, 100));
  return lines.slice(1).map((l) => { const c = split(l); const r = {}; header.forEach((h, j) => { r[h] = (c[j] !== undefined ? c[j] : '').trim(); }); return r; });
}

function detect(rows, opts) {
  const maxUri = (opts && opts.maxUri) || 512;
  const findings = [];
  for (const r of rows) {
    const uri = r['uri'] || '', ua = r['ua'] || r['user_agent'] || '', host = r['host'] || '', port = r['port'] || '';
    const hit = [];
    if (ua && SCANNER_UA.test(ua)) hit.push(`scanner/tool User-Agent "${ua.slice(0, 40)}"`);
    if (SQLI.test(uri)) hit.push('SQLi pattern in URI');
    if (XSS.test(uri)) hit.push('XSS pattern in URI');
    if (TRAVERSAL.test(uri)) hit.push('path-traversal pattern in URI');
    if (CMDINJ.test(uri)) hit.push('command-injection pattern in URI');
    if (host && IP_HOST.test(host)) hit.push(`Host is a bare IP literal (${host}) not an FQDN`);
    if (port && !['80', '443', '8080', '8088', '8443', ''].includes(port)) hit.push(`non-standard HTTP port ${port}`);
    if (uri.length > maxUri) hit.push(`over-long URI (${uri.length} > ${maxUri} chars)`);
    if (hit.length) findings.push({ host, uri: uri.slice(0, 120), ua: ua.slice(0, 60), severity: hit.some((h) => /SQLi|traversal|command-inj|XSS/.test(h)) ? 'high' : 'medium', reasons: hit });
  }
  return findings;
}

function usage() {
  return 'http-request-anomaly-detect.js - flag scanner/attack HTTP requests from an access log / capture summary\n' +
    'usage: node http-request-anomaly-detect.js <log.tsv>|- [--json] [--max-uri N]\n' +
    'input header TSV columns (any subset): method host uri ua port status';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (1) scanner UA vs legit browser
  ck('1: sqlmap UA flagged', detect(parseTable('uri\tua\n/\tsqlmap/1.1.4#stable (http://sqlmap.org)'), {}).some((f) => f.reasons.some((x) => /scanner/.test(x))));
  ck('1b: Firefox UA clean', detect(parseTable('uri\tua\n/index.html\tMozilla/5.0 (Windows NT 10.0) Gecko Firefox/118.0'), {}).length === 0);
  // (2) SQLi URI vs benign
  ck('2: SQLi %27 URI flagged', detect(parseTable('uri\tua\n/news.php?id=26%27+OR+1=1\tMozilla/5.0'), {}).some((f) => f.reasons.some((x) => /SQLi/.test(x))));
  ck('2b: benign id URI clean', detect(parseTable('uri\tua\n/news.php?id=1\tMozilla/5.0'), {}).length === 0);
  // (3) Host is IP literal vs FQDN
  ck('3: host-is-IP flagged', detect(parseTable('host\turi\tua\n10.124.211.96\t/\tMozilla/5.0'), {}).some((f) => f.reasons.some((x) => /bare IP/.test(x))));
  ck('3b: FQDN host clean', detect(parseTable('host\turi\tua\nshop.example.com\t/\tMozilla/5.0'), {}).length === 0);
  // (4) traversal + XSS + cmd-injection
  ck('4: traversal flagged', detect(parseTable('uri\tua\n/download?f=../../../etc/passwd\tMozilla/5.0'), {}).some((f) => f.reasons.some((x) => /traversal/.test(x))));
  ck('4b: XSS flagged', detect(parseTable('uri\tua\n/q?s=<script>alert(1)</script>\tMozilla/5.0'), {}).some((f) => f.reasons.some((x) => /XSS/.test(x))));
  ck('4c: cmd-injection flagged', detect(parseTable('uri\tua\n/ping?h=1.1.1.1;cat /etc/passwd\tMozilla/5.0'), {}).some((f) => f.reasons.some((x) => /command-inj/.test(x))));
  // (5) non-standard port + over-long URI
  ck('5: non-standard port flagged', detect(parseTable('host\turi\tua\tport\nt.com\t/\tMozilla/5.0\t4444'), {}).some((f) => f.reasons.some((x) => /non-standard/.test(x))));
  ck('5b: long URI flagged', detect(parseTable('uri\tua\n/' + 'A'.repeat(600) + '\tMozilla/5.0'), { maxUri: 512 }).some((f) => f.reasons.some((x) => /over-long/.test(x))));
  ck('5c: standard port 443 clean', detect(parseTable('host\turi\tua\tport\nt.com\t/\tMozilla/5.0\t443'), {}).length === 0);
  // (6) severity: SQLi -> high
  const r6 = detect(parseTable('uri\tua\n/x?id=1%27+UNION+SELECT\tMozilla/5.0'), {});
  ck('6: SQLi severity high', r6.length > 0 && r6[0].severity === 'high', JSON.stringify(r6));

  // column names as tshark and Zeek write them; a table without any known column is an error
  const evil = "/i?id=1'%20OR%201=1--";
  ck('7: tshark header', detect(parseTable('http.host\thttp.request.uri\na.example\t' + evil), {}).length === 1);
  ck('7b: Zeek #fields line', detect(parseTable('#separator \\x09\n#fields\thost\turi\n#types\tstring\tstring\na.example\t' + evil), {}).length === 1);
  let refused = false; try { parseTable('foo\tbar\n1\t2'); } catch (e) { refused = true; }
  ck('7c: unknown columns are an error', refused);

  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
let text = '';
try { const f = argv.find((a) => !a.startsWith('--')); text = (f && f !== '-') ? require('fs').readFileSync(f, 'utf8') : require('fs').readFileSync(0, 'utf8'); }
catch (e) { console.error('read error: ' + e.message); process.exit(2); }
let rows;
try { rows = parseTable(text); } catch (e) { console.error('NOT ANALYZED: ' + e.message); process.exit(2); }
const findings = detect(rows, { maxUri: opt('--max-uri') ? parseInt(opt('--max-uri'), 10) : 512 });
if (argv.includes('--json')) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no HTTP request anomalies detected.'); process.exit(0); }
console.log(`[!] ${findings.length} suspicious HTTP request(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.host}${f.uri}  -> ${f.reasons.join('; ')}`);
process.exit(0);
