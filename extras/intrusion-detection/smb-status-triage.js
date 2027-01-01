#!/usr/bin/env node
/*
 * smb-status-triage.js - triage SMB NT-status codes and anonymous RPC enumeration from a capture/log summary.
 * Node stdlib only, zero deps, offline. Authorized captures only.
 *
 * SMB NT_STATUS 0 = STATUS_OK; any other code warrants review. A burst of STATUS_ACCESS_DENIED /
 * LOGON_FAILURE / WRONG_PASSWORD from one source = brute force / recon. An anonymous (NULL) Session Setup
 * followed by SAMR EnumDomains / QueryDisplayInfo / EnumDomainUsers = anonymous user enumeration (Nmap
 * smb-enum-users). Complements lateral-movement-detect.py (which keys on admin-share access).
 *
 * INPUT: header TSV (any subset): src nt_status op auth
 *   src       IP of the client
 *             or tshark's own ip.src and ip.dst: a status is then counted for the client, the receiver of the answer
 *   nt_status SMB NT status hex (smb.nt_status / smb2.nt_status), e.g. 0x00000000 or 0xC0000022
 *   op        operation name (SMB command or SAMR op: EnumDomains / QueryDisplayInfo / EnumDomainUsers / ...)
 *   auth      "anonymous" / "null" for a NULL session, else authed
 *
 * Usage:
 *   node smb-status-triage.js <log.tsv>|-  [--json] [--burst 8]
 *   node smb-status-triage.js --selftest
 */
'use strict';

// SMB NT_STATUS auth-failure + lockout family (the burst signal): ACCESS_DENIED / LOGON_FAILURE /
// WRONG_PASSWORD / NO_SUCH_USER / ACCOUNT_LOCKED_OUT.
const BAD_AUTH = new Set(['0xc0000022', '0xc000006d', '0xc000006a', '0xc0000064', '0xc0000234']);
const SAMR_ENUM = /enumdomains|querydisplayinfo|enumdomainusers|lookupnames|lookupsids|querysecurity/i;

function normStatus(s) { s = String(s).trim().toLowerCase(); if (!s) return null; if (!s.startsWith('0x')) s = '0x' + s; return '0x' + s.slice(2).padStart(8, '0'); }

// The names tshark itself prints with -E header=y
const ALIAS = {
  'smb.nt_status': 'nt_status',
  'smb2.nt_status': 'nt_status',
  'ip.src': 'ip.src',
};
function parseTable(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (!lines.length) return [];
  const split = (l) => (l.indexOf('\t') !== -1 ? l.split('\t') : l.trim().split(/\s+/));
  const header = split(lines[0]).map((h) => { const n = h.trim().toLowerCase(); return ALIAS[n] || n; });
  return lines.slice(1).map((l) => { const c = split(l); const r = {}; header.forEach((h, j) => { if (!r[h]) r[h] = (c[j] || '').split(',')[0].trim(); }); return r; });
}

function detect(rows, opts) {
  const burst = (opts && opts.burst) || 8;
  const findings = [];
  // Correlate PER SOURCE: anonymous-session and SAMR-enum must come from the SAME src before firing, so a
  // benign anonymous session from host A plus a legitimate authed SAMR enum from host B does not false-positive.
  const bySrc = new Map();
  const get = (src) => { if (!bySrc.has(src)) bySrc.set(src, { authFail: 0, anon: false, samrOps: new Set() }); return bySrc.get(src); };

  for (const r of rows) {
    // A status travels in the server's answer: with tshark columns the client is the destination of that packet.
    const src = r['src'] || (r['nt_status'] ? r['ip.dst'] : r['ip.src']) || '(unknown)';
    const st = normStatus(r['nt_status']);
    if (st && st !== '0x00000000' && BAD_AUTH.has(st)) get(src).authFail++;
    if (/^(anonymous|null)$/i.test(r['auth'] || '')) get(src).anon = true;
    if (r['op'] && SAMR_ENUM.test(r['op'])) get(src).samrOps.add(r['op']);
  }

  for (const [src, e] of bySrc) {
    if (e.authFail >= burst) findings.push({ rule: 'smb-auth-failure-burst', severity: 'high', src, count: e.authFail,
      evidence: `${e.authFail} SMB auth-failure statuses (ACCESS_DENIED/LOGON_FAILURE/WRONG_PASSWORD/NO_SUCH_USER/LOCKED_OUT) from ${src} - brute force / password spray.` });
    if (e.anon && e.samrOps.size) findings.push({ rule: 'smb-null-session-enum', severity: 'high', src, ops: [...e.samrOps],
      evidence: `anonymous/NULL SMB session from ${src} running SAMR enumeration (${[...e.samrOps].join(', ')}) - anonymous user/domain enumeration (smb-enum-users).` });
  }
  return findings;
}

function usage() {
  return 'smb-status-triage.js - triage SMB NT-status bursts + anonymous SAMR enumeration\n' +
    'usage: node smb-status-triage.js <log.tsv>|- [--json] [--burst N]\n' +
    'input header TSV columns: src nt_status op auth';
}

function selftest() {
  let fails = 0;
  const ck = (n, c, d) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (c ? '' : '  ' + (d || ''))); if (!c) fails++; };

  // (1) 8x ACCESS_DENIED from one src -> burst; all STATUS_OK -> clean
  let denied = 'src\tnt_status\n';
  for (let i = 0; i < 8; i++) denied += '10.0.0.9\t0xC0000022\n';
  ck('1: 8x access-denied from one src -> burst', detect(parseTable(denied), {}).some((f) => f.rule === 'smb-auth-failure-burst'), '');
  let ok = 'src\tnt_status\n';
  for (let i = 0; i < 20; i++) ok += '10.0.0.9\t0x00000000\n';
  ck('1b: all STATUS_OK -> clean', detect(parseTable(ok), {}).length === 0);
  ck('1c: 7x denied (below burst) -> clean', !detect(parseTable('src\tnt_status\n' + '10.0.0.9\t0xC0000022\n'.repeat(7)), {}).some((f) => f.rule === 'smb-auth-failure-burst'));

  // (2) anonymous session + SAMR enum -> null-session enum; authed -> clean
  const anon = 'src\tauth\top\n10.0.0.9\tanonymous\tSessionSetup\n10.0.0.9\tanonymous\tEnumDomains\n10.0.0.9\tanonymous\tQueryDisplayInfo\n';
  ck('2: anonymous + SAMR enum -> null-session enum', detect(parseTable(anon), {}).some((f) => f.rule === 'smb-null-session-enum'), '');
  const authed = 'src\tauth\top\n10.0.0.9\tCORP\\bob\tEnumDomains\n';
  ck('2b: authed SAMR enum -> no null-session finding', !detect(parseTable(authed), {}).some((f) => f.rule === 'smb-null-session-enum'));
  ck('2c: anonymous WITHOUT samr enum -> no enum finding', !detect(parseTable('src\tauth\top\n10.0.0.9\tanonymous\tTreeConnect\n'), {}).some((f) => f.rule === 'smb-null-session-enum'));
  // REGRESSION (adversarial): anonymous from host A + authed SAMR enum from host B must NOT fire (per-src)
  const xsess = 'src\tauth\top\n10.0.0.1\tanonymous\tTreeConnect\n10.0.0.2\tCORP\\bob\tEnumDomainUsers\n';
  ck('2d: anon(A) + authed-SAMR(B) cross-session -> no finding', !detect(parseTable(xsess), {}).some((f) => f.rule === 'smb-null-session-enum'), JSON.stringify(detect(parseTable(xsess), {})));

  // (3) status hex normalization (0xc0000022 == C0000022 == c0000022)
  ck('3: status normalization', normStatus('C0000022') === '0xc0000022' && normStatus('0xC0000022') === '0xc0000022');

  const own = detect(parseTable('ip.src\tip.dst\tsmb2.nt_status\n' + 'srv\tclient\t0xc000006d\n'.repeat(9)));
  ck('4: tshark columns: the failure belongs to the client', own.length === 1 && own[0].src === 'client', JSON.stringify(own));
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
const findings = detect(parseTable(text), { burst: opt('--burst') ? parseInt(opt('--burst'), 10) : 8 });
if (argv.includes('--json')) { console.log(JSON.stringify({ findings }, null, 2)); process.exit(0); }
if (!findings.length) { console.log('[-] no SMB status anomalies detected.'); process.exit(0); }
console.log(`[!] ${findings.length} SMB indicator(s):`);
for (const f of findings) console.log(`  * [${f.severity}] ${f.rule}: ${f.evidence}`);
process.exit(0);
