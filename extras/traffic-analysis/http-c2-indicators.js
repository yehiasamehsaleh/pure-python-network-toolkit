#!/usr/bin/env node
/*
 * http-c2-indicators.js - flag malware / C2 indicators in a host's OUTBOUND HTTP traffic from a capture
 * summary. Node stdlib only, zero deps, offline. Authorized captures only. Blue-team / DFIR.
 *
 * Distinct from http-request-anomaly-detect.js (which triages inbound scanner/attacker requests AGAINST
 * a server). THIS tool looks at an internal host talking to the internet and surfaces the malware-over-HTTP
 * tells that network-forensics training teaches but no existing tool covered:
 *   - post-without-get   : a client POSTing to a server it never sent a GET to = classic malware callback
 *                          (SSDP M-SEARCH and benign CONNECT are excluded). Verbatim course rule: "multiple
 *                          POST Request without a corresponding GET Request indicates malicious activity."
 *   - mz-pe-download     : an HTTP response body that is a Windows executable - magic 4D 5A ("MZ") / the
 *                          "This program cannot be run in DOS mode" stub, or an octet-stream/x-msdownload/
 *                          x-dosexec body over --min-exe bytes from a non-whitelisted host = dropper.
 *   - malware-ioc-uri    : known malware-family URI patterns (extensible). Ships Qakbot: /\d+\.zip$/ (initial
 *                          access) and /4{4,6}\.png$/ (executable stage).
 *   - binary-download-ua : a non-browser User-Agent (curl/wget/python/powershell) fetching a binary-ish URI.
 *
 * Request rows and response rows live in the SAME TSV; they are correlated by (src, host). A row is a request
 * if it has a method, a response if it has a content_type/clen/magic.
 *
 * INPUT: header TSV (tshark `-T fields -E header=y`). Recognized columns (any subset):
 *   frame src host method uri ua ctype clen magic
 *   tshark -r cap.pcap -T fields -E header=y -e frame.number -e ip.src -e http.host \
 *     -e http.request.method -e http.request.uri -e http.user_agent \
 *     -e http.content_type -e http.content_length -e http.file_data
 *   (http.file_data gives the body hex; this tool reads only its first 2 bytes for the MZ magic.)
 *
 * Usage:
 *   node http-c2-indicators.js <cap.tsv>|-  [--json] [--min-exe 1024] [--whitelist a.com,b.com]
 *   node http-c2-indicators.js --selftest
 */
'use strict';

// Qakbot (Qbot) URI IOCs, verbatim from the course + confirmed in the 2020-01-29 Qbot pcap.
const IOC_URI = [
  // a name of digits only, as 9312.zip: a lead. report2024.zip and v1.2.zip are ordinary names.
  { family: 'Qakbot', stage: 'initial-access (.zip)', re: /\/\d+\.zip(\?|$)/i, severity: 'medium' },
  { family: 'Qakbot', stage: 'executable (4{4,6}.png)', re: /\/[^\/?#]*?4{4,6}\.png(\?|$)/i },
];
const EXE_CTYPE = /application\/(octet-stream|x-msdownload|x-dosexec|x-msdos-program|vnd\.microsoft\.portable-executable)/i;
const NONBROWSER_UA = /^curl\/|^wget\/|python-requests|python-urllib|powershell|\bwininet\b(?!.*mozilla)|^$/i;
const BINARY_URI = /\.(exe|dll|dat|bin|cab|scr|ps1|hta|msi)(\?|$)/i;
// a request method we count for the GET/POST correlation (M-SEARCH/NOTIFY are SSDP multicast noise)
const REALMETHOD = /^(GET|POST|HEAD|PUT)$/i;

// Map tshark's real `-E header=y` field names (and a few aliases) to this tool's internal column names,
// so the DOCUMENTED tshark command works as-is. Unknown headers pass through unchanged.
const HEADER_ALIAS = {
  'frame.number': 'frame', 'ip.src': 'src', 'ip.dst': 'dst',
  'http.host': 'host', 'http.request.method': 'method', 'http.request.uri': 'uri',
  'http.user_agent': 'ua', 'http.content_type': 'ctype', 'http.content_length': 'clen',
  'http.file_data': 'magic', 'user_agent': 'ua', 'content_type': 'ctype', 'content_length': 'clen',
};
// Hosts/endpoints that are legitimately POST-only (OCSP responders, OS telemetry/metadata/update) - these
// must NOT trip post-without-get. Confirmed against the 2020-01-29 Qbot pcap, whose 9 POSTs were ALL benign
// (dmd.metaservices.microsoft.com, go.microsoft.com, ocsp.verisign.com) while the real C2 used a GET.
const BENIGN_POST_HOST = /(^|\.)(microsoft\.com|windowsupdate\.com|windows\.com|msftconnecttest\.com|digicert\.com|verisign\.com|symantec\.com|entrust\.net|sectigo\.com|letsencrypt\.org|google\.com|google-analytics\.com|analytics\.google\.com|googletagmanager\.com|doubleclick\.net|mozilla\.(com|org|net))$|(^|\.)ocsp\./i;

function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const k = h.trim().toLowerCase(); return HEADER_ALIAS[k] || k; });
  if (!header.some((h) => ['host', 'method', 'uri', 'ua', 'ctype', 'clen', 'magic'].includes(h))) throw new Error('no known column in the header line: ' + lines[0].slice(0, 100));
  return lines.slice(1).map((l) => {
    const c = split(l); const r = {};
    header.forEach((h, j) => { r[h] = (c[j] !== undefined ? c[j] : '').trim(); });
    return r;
  });
}

function detect(rows, opts) {
  const minExe = (opts && opts.minExe) || 1024;
  const whitelist = new Set(((opts && opts.whitelist) || []).map((h) => h.toLowerCase()));
  const extraBenign = new Set(((opts && opts.benignPostHosts) || []).map((h) => h.toLowerCase()));
  const findings = [];
  // (1) POST-without-GET: track per (src,host) whether a GET/HEAD was seen and how many POSTs.
  const seen = new Map(); // key src|host -> {get:0, post:0, uris:[]}
  const keyOf = (r) => `${r.src || '?'}|${(r.host || '?').toLowerCase()}`;

  for (const r of rows) {
    const method = (r.method || '').toUpperCase();
    const host = (r.host || '').toLowerCase();
    const uri = r.uri || '';
    const ua = r.ua || r.user_agent || '';
    const ctype = r.ctype || r.content_type || '';
    const clen = parseInt(r.clen || r.content_length || '', 10);
    const magic = (r.magic || '').replace(/^0x/i, '').replace(/[^0-9a-fA-F]/g, '').toLowerCase().slice(0, 4);

    // request-side correlation (post-without-get). OCSP and OS telemetry/update/metadata endpoints are
    // legitimately POST-only, so they are NOT counted - otherwise real benign traffic floods false positives.
    if (REALMETHOD.test(method)) {
      const k = keyOf(r);
      if (!seen.has(k)) seen.set(k, { src: r.src, host, get: 0, post: 0, uris: [] });
      const s = seen.get(k);
      if (method === 'GET' || method === 'HEAD') s.get++;
      if (method === 'POST' || method === 'PUT') {
        const isOcsp = /ocsp-request/i.test(ctype) || /\/ocsp(\/|$|\?)/i.test(uri);
        const benignHost = BENIGN_POST_HOST.test(host) || extraBenign.has(host);
        if (!isOcsp && !benignHost) { s.post++; s.uris.push(uri); }
      }
    }

    // (3) malware IOC URI
    for (const ioc of IOC_URI) {
      if (uri && ioc.re.test(uri)) {
        findings.push({ rule: 'malware-ioc-uri', severity: ioc.severity || 'high', src: r.src || null, host: host || null,
          evidence: `${ioc.family} ${ioc.stage} URI: ${uri}` });
      }
    }

    // (4) non-browser UA fetching a binary
    if (ua && NONBROWSER_UA.test(ua) && BINARY_URI.test(uri)) {
      findings.push({ rule: 'binary-download-ua', severity: 'medium', src: r.src || null, host: host || null,
        evidence: `non-browser UA "${ua}" requested binary ${uri}` });
    }

    // (2) MZ / PE dropper in a response body
    const isExeCtype = EXE_CTYPE.test(ctype);
    const isMzMagic = magic === '4d5a';
    if (isMzMagic || (isExeCtype && Number.isFinite(clen) && clen >= minExe)) {
      const src = (r.src || '').toLowerCase();
      if (!(whitelist.has(host) || whitelist.has(src))) {
        findings.push({ rule: 'mz-pe-download', severity: isMzMagic ? 'high' : 'medium',
          src: r.src || null, host: host || null,
          evidence: `executable download${isMzMagic ? ' (MZ magic 4d5a)' : ''} ctype=${ctype || 'n/a'} len=${Number.isFinite(clen) ? clen : '?'}${host ? ' from ' + host : ''}` });
      }
    }
  }

  for (const s of seen.values()) {
    if (s.post > 0 && s.get === 0 && !whitelist.has(s.host)) {
      // medium, not high: a LEAD. OCSP/telemetry are already excluded, but API/form endpoints can still be
      // legitimately POST-only, so this corroborates - it does not confirm - malware callback on its own.
      findings.push({ rule: 'post-without-get', severity: 'medium', src: s.src || null, host: s.host || null,
        evidence: `${s.post} POST(s) to ${s.host} with no preceding GET/HEAD (OCSP/telemetry already excluded) - malware-callback LEAD, corroborate (sample uri: ${s.uris[0] || 'n/a'})` });
    }
  }
  // stable order: severity then rule
  const sev = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => (sev[a.severity] - sev[b.severity]) || a.rule.localeCompare(b.rule));
  return findings;
}

function usage() {
  return 'http-c2-indicators.js - flag malware/C2 indicators in outbound HTTP (post-without-get, MZ/PE download, IOC URI, binary-download UA)\n' +
    'usage: node http-c2-indicators.js <cap.tsv>|-  [--json] [--min-exe 1024] [--whitelist a.com,b.com]\n' +
    '       tshark -r cap.pcap -T fields -E header=y -e frame.number -e ip.src -e http.host -e http.request.method \\\n' +
    '         -e http.request.uri -e http.user_agent -e http.content_type -e http.content_length -e http.file_data';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };
  const rules = (fs) => new Set(fs.map((f) => f.rule));
  // REAL tshark `-E header=y` field names - the documented producer. Columns:
  // frame.number ip.src http.host http.request.method http.request.uri http.user_agent http.content_type http.content_length http.file_data
  const H = 'frame.number\tip.src\thttp.host\thttp.request.method\thttp.request.uri\thttp.user_agent\thttp.content_type\thttp.content_length\thttp.file_data';

  // (A) DIRTY - modeled on the real IcedID/Qbot pcaps. Each malicious tell must fire.
  const dirty = [ H,
    // IcedID: GET to C2, then a 205KB octet-stream executable response (host blank on the response row)
    '6\t10.7.20.102\tg0zh8lb3.com\tGET\t/4adr/lotv.php?l=iadi7.cab\tMozilla/4.0\t\t\t',
    '240\t194.36.189.170\t\t\t\t\tapplication/octet-stream\t205312\t',
    // a PE served as image/png but with MZ magic in the body -> magic must win
    '241\t5.61.27.159\t\t\t\t\timage/png\t475136\t4d5a90000300',
    // Qbot: POSTs to the C2 bhatner.com with NO GET -> post-without-get lead; plus the Qakbot .zip/.png IOCs
    '300\t10.1.29.101\tbhatner.com\tPOST\t/t5\t\t\t\t',
    '301\t10.1.29.101\tbhatner.com\tPOST\t/t5\t\t\t\t',
    '248\t10.1.29.101\tcompromised.ex\tGET\t/wp-content/uploads/2020/01/ahead/9312.zip\tMozilla/5.0\t\t\t',
    '2498\t10.1.29.101\talphaenergyeng.com\tGET\t/wp-content/uploads/2020/01/ahead/444444.png\tHaskel\t\t\t',
    // curl fetching a binary
    '9\t10.0.0.77\t128.254.207.55\tGET\t/86607.dat\tcurl/7.83.1\t\t\t',
  ].join('\n');
  const dr = detect(parseTable(dirty), {});
  ck('A1: octet-stream dropper flagged (real tshark headers)', rules(dr).has('mz-pe-download'), JSON.stringify(dr));
  ck('A2: MZ-magic (image/png body) is HIGH severity', dr.some((f) => f.rule === 'mz-pe-download' && f.severity === 'high'));
  ck('A3: post-without-get lead for bhatner.com (medium)', dr.some((f) => f.rule === 'post-without-get' && f.host === 'bhatner.com' && f.severity === 'medium'));
  ck('A4: Qakbot .zip IOC flagged', dr.some((f) => f.rule === 'malware-ioc-uri' && /\.zip/i.test(f.evidence)));
  ck('A4b: only a name of digits', IOC_URI[0].re.test('/a/9312.zip') && !IOC_URI[0].re.test('/a/report2024.zip') && IOC_URI[0].severity === 'medium');
  ck('A5: Qakbot 444444.png IOC flagged', dr.some((f) => f.rule === 'malware-ioc-uri' && /444444\.png/i.test(f.evidence)));
  ck('A6: curl-fetches-.dat flagged', dr.some((f) => f.rule === 'binary-download-ua'));

  // (B) CLEAN - normal browsing + the real benign POSTs that MUST stay silent (specificity). These are the
  // ACTUAL benign POSTs from the Qbot pcap: OCSP + Microsoft metadata/fwlink - a naive rule false-flags them.
  const clean = [ H,
    '1\t10.0.0.9\twww.site.com\tGET\t/login\tMozilla/5.0\t\t\t',
    '2\t10.0.0.9\twww.site.com\tPOST\t/login\tMozilla/5.0\t\t\t',                                  // GET+POST same host
    '3\t93.184.216.34\twww.site.com\t\t\t\ttext/html\t5120\t3c21',                                 // html response
    '4\t93.184.216.34\twww.site.com\t\t\t\timage/png\t20480\t89504e47',                            // real PNG (magic 8950) not exe
    '5\t91.199.212.52\t\t\t\t\tapplication/x-x509-ca-cert\t983\t3082',                             // Qbot cert download, not a dropper
    '6\t10.1.29.101\tocsp.verisign.com\tPOST\t/ocsp/status\tMicrosoft-CryptoAPI/10.0\tapplication/ocsp-request\t83\t',  // OCSP POST
    '7\t10.1.29.101\tdmd.metaservices.microsoft.com\tPOST\t/metadata.svc\t\ttext/xml\t500\t',       // MS metadata POST
    '8\t10.1.29.101\tgo.microsoft.com\tPOST\t/fwlink/?LinkID=252669\t\ttext/xml\t1242\t',           // MS fwlink POST
    '9\t10.0.0.9\t239.255.255.250:1900\tM-SEARCH\t*\t\t\t\t',                                       // SSDP noise
    '10\tcdn.good.com\tcdn.good.com\t\t\t\tapplication/octet-stream\t500000\t504b0304',             // whitelisted large octet-stream
  ].join('\n');
  const cl = detect(parseTable(clean), { whitelist: ['cdn.good.com'] });
  ck('B1: clean + real benign OCSP/MS POSTs -> no findings', cl.length === 0, JSON.stringify(cl));

  // (C) per-rule negative controls (real header names)
  ck('C1: OCSP POST (by ctype) not a post-without-get', !detect(parseTable('ip.src\thttp.host\thttp.request.method\thttp.content_type\n10.0.0.1\tr.ca\tPOST\tapplication/ocsp-request'), {}).some((f) => f.rule === 'post-without-get'));
  ck('C2: microsoft.com POST-only not flagged', !detect(parseTable('ip.src\thttp.host\thttp.request.method\n10.0.0.1\tgo.microsoft.com\tPOST'), {}).some((f) => f.rule === 'post-without-get'));
  ck('C3: small octet-stream below --min-exe not a dropper', !detect(parseTable('ip.src\thttp.content_type\thttp.content_length\n1.2.3.4\tapplication/octet-stream\t500'), { minExe: 1024 }).some((f) => f.rule === 'mz-pe-download'));
  ck('C4: x509 cert ctype never a dropper', !detect(parseTable('ip.src\thttp.content_type\thttp.content_length\thttp.file_data\n1.2.3.4\tapplication/x-x509-ca-cert\t983\t3082'), {}).some((f) => f.rule === 'mz-pe-download'));
  ck('C5: browser UA fetching .dat not flagged', !detect(parseTable('ip.src\thttp.request.method\thttp.request.uri\thttp.user_agent\n1.1.1.1\tGET\t/x.dat\tMozilla/5.0 (Windows NT 10.0)'), {}).some((f) => f.rule === 'binary-download-ua'));
  ck('C6: a real malicious POST host IS still flagged', detect(parseTable('ip.src\thttp.host\thttp.request.method\n10.0.0.1\tevil-c2.net\tPOST'), {}).some((f) => f.rule === 'post-without-get'));
  // (D) false-positive regression tests - these must stay silent
  // F3: http.file_data can arrive 0x-prefixed; the magic parse must still see 4d5a (prev: 0x stripped to 04d5)
  ck('D1: 0x-prefixed file_data magic still flags MZ', detect(parseTable('ip.src\thttp.file_data\n9.9.9.9\t0x4d5a9000'), {}).some((f) => f.rule === 'mz-pe-download' && f.severity === 'high'));
  // F2: analytics beacons are legitimately POST-only - must not be a post-without-get FP
  ck('D2: google-analytics POST-only not flagged', !detect(parseTable('ip.src\thttp.host\thttp.request.method\thttp.request.uri\n10.0.0.5\twww.google-analytics.com\tPOST\t/g/collect?v=2'), {}).some((f) => f.rule === 'post-without-get'));

  let refused = false; try { parseTable('foo\tbar\n1\t2'); } catch (e) { refused = true; }
  ck('unknown columns are an error', refused);

  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  process.exit(fails ? 1 : 0);
}

const argv = process.argv.slice(2);
if (argv.includes('--selftest')) selftest();
if (argv.includes('-h') || argv.includes('--help')) { console.log(usage()); process.exit(0); }
const opt = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
const json = argv.includes('--json');
const opts = {
  minExe: parseInt(opt('--min-exe') || '1024', 10),
  whitelist: (opt('--whitelist') || '').split(',').map((s) => s.trim()).filter(Boolean),
  benignPostHosts: (opt('--benign-post-hosts') || '').split(',').map((s) => s.trim()).filter(Boolean),
};
let text = '';
try { const f = argv.find((a) => !a.startsWith('--') && a !== opt('--min-exe') && a !== opt('--whitelist') && a !== opt('--benign-post-hosts')); text = (f && f !== '-') ? require('fs').readFileSync(f, 'utf8') : require('fs').readFileSync(0, 'utf8'); }
catch (e) { console.log(usage()); process.exit(2); }
let rows;
try { rows = parseTable(text); } catch (e) { console.error('NOT ANALYZED: ' + e.message); process.exit(2); }
const res = detect(rows, opts);
if (json) { console.log(JSON.stringify(res, null, 2)); process.exit(res.length ? 1 : 0); }
if (!res.length) { console.log('no HTTP C2/malware indicators found.'); process.exit(0); }
for (const f of res) console.log(`[${f.severity.toUpperCase()}] ${f.rule}  src=${f.src || '?'} host=${f.host || '?'}\n    ${f.evidence}`);
console.log(`\n[!] ${res.length} HTTP C2/malware indicator(s).`);
process.exit(1);