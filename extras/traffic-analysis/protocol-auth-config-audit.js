#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

// Where the lines of a section end: at "!" or at the next section
const SECTION_START = /^\s*(?:line|interface|router|ip access-list|aaa|ntp|banner|crypto|policy-map|class-map|route-map|vlan|control-plane|end)\b|^\s*!/;

// The password of a BGP neighbor stands on a line of its own, or on that of its peer group
function bgpHasPassword(line, lines) {
  const name = (line.match(/neighbor\s+(\S+)/i) || [])[1];
  const about = (who, what) => lines.map(l => l.match(new RegExp('^\\s*neighbor\\s+' + who.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s+' + what, 'i'))).find(Boolean);
  const group = about(name, 'peer-group\\s+(\\S+)');
  return Boolean(about(name, '(?:password|ao)\\s') || (group && about(group[1], '(?:password|ao)\\s')));
}

const CHECKS = [
  {
    id: 'OSPF-MD5-WEAK',
    severity: 'HIGH',
    desc: 'OSPF using MD5 authentication - vulnerable to offline brute-force, upgrade to SHA-256 (RFC 7474) or IPsec',
    patterns: [/ip\s+ospf\s+authentication\s+message-digest/i],
  },
  {
    id: 'OSPF-CLEARTEXT',
    severity: 'CRITICAL',
    desc: 'OSPF cleartext authentication - password visible on the wire, any adjacent device can inject routes',
    patterns: [
      /ip\s+ospf\s+authentication\s*$/i,
      /ip\s+ospf\s+authentication-key\s+/i,
    ],
  },
  {
    id: 'OSPF-NO-AUTH',
    severity: 'HIGH',
    desc: 'OSPF area without any authentication - any device on the segment can inject routes',
    negative: true,
    section: /^\s*router\s+ospf/i,
    sectionEnd: SECTION_START,
    searchLine: /authentication/i,
    unlessAnywhere: /^\s*ip\s+ospf\s+authentication\b/i, // set on the interfaces instead of the area
  },
  {
    id: 'SNMPV3-NO-PRIV',
    severity: 'HIGH',
    desc: 'SNMPv3 user without privacy (encryption) - authentication credentials and data visible on wire',
    patterns: [/snmp-server\s+user\s+\S+\s+\S+\s+(remote\s+\S+\s+)?v3\b(?!.*\spriv\s)/i],
  },
  {
    id: 'SNMPV3-MD5-AUTH',
    severity: 'MEDIUM',
    desc: 'SNMPv3 authentication using MD5 - weak hash, upgrade to SHA',
    patterns: [/snmp-server\s+user\s+\S+\s+\S+\s+v3\s+(encrypted\s+)?auth\s+md5\s+/i],
  },
  {
    id: 'SNMPV3-DES-PRIV',
    severity: 'MEDIUM',
    desc: 'SNMPv3 privacy using DES - 56-bit key trivially breakable, upgrade to AES-128+',
    patterns: [/snmp-server\s+user\s+\S+\s+\S+\s+v3\s+(encrypted\s+)?auth\s+\S+\s+\S+\s+priv\s+des\s+/i],
  },
  {
    id: 'SNMPV2-COMMUNITY',
    severity: 'HIGH',
    desc: 'SNMPv2c/v1 community string in use - cleartext authentication, upgrade to SNMPv3 with authPriv',
    patterns: [/snmp-server\s+community\s+/i],
  },
  {
    id: 'SIP-DIGEST-MD5',
    severity: 'HIGH',
    desc: 'SIP digest authentication using MD5 - weak hash susceptible to offline brute-force',
    patterns: [
      /auth_.*algorithm\s*=\s*["']?md5["']?/i,
      /digest.*md5/i,
      /sip.*auth.*md5/i,
    ],
    antiPatterns: [/message-digest/i], // OSPF
  },
  {
    id: 'SIP-NO-TLS',
    severity: 'HIGH',
    desc: 'SIP transport over UDP/TCP without TLS - credentials and signaling in cleartext',
    patterns: [
      /transport\s*=\s*["']?(udp|tcp)["']?\s*$/i,
      /sip_transport\s*=\s*["']?(udp|tcp)["']?/i,
    ],
    antiPatterns: [/tls|sips/i],
  },
  {
    id: 'SIP-NO-SRTP',
    severity: 'MEDIUM',
    desc: 'SIP media without SRTP - voice/video content in cleartext, susceptible to eavesdropping',
    patterns: [
      /media_encryption\s*=\s*["']?none["']?/i,
      /srtp_enabled\s*=\s*["']?(no|false|0)["']?/i,
    ],
  },
  {
    id: 'SCRAM-SHA1',
    severity: 'MEDIUM',
    desc: 'SCRAM using SHA-1 - upgrade to SCRAM-SHA-256 for stronger authentication',
    patterns: [
      /SCRAM-SHA-1\b/,
      /mechanism\s*[:=]\s*["']?SCRAM-SHA-1["']?/i,
      /authMechanism\s*=\s*["']?SCRAM-SHA-1["']?/i,
    ],
  },
  {
    id: 'SCRAM-NO-CHANNEL-BIND',
    severity: 'MEDIUM',
    desc: 'SCRAM without channel binding (SCRAM-*-PLUS) - susceptible to credential forwarding attack',
    patterns: [
      /SCRAM-SHA-(1|256)\b(?!-PLUS)/,
    ],
  },
  {
    id: 'SCRAM-LOW-ITERATIONS',
    severity: 'HIGH',
    desc: 'SCRAM iteration count below 10000 - too few iterations for offline brute-force resistance',
    patterns: [
      /iterationCount\s*[:=]\s*(\d{1,4})\b/,
      /iterations?\s*[:=]\s*(\d{1,4})\b/,
    ],
    validate: (line) => {
      const m = line.match(/(?:iterationCount|iterations?)\s*[:=]\s*(\d+)/i);
      return m && parseInt(m[1], 10) < 10000;
    },
  },
  {
    id: 'BGP-NO-MD5',
    severity: 'HIGH',
    desc: 'BGP neighbor without TCP-MD5 or TCP-AO authentication - susceptible to session hijacking/reset',
    patterns: [/neighbor\s+[\d.]+\s+remote-as\s+/i],
    section: /^\s*router\s+bgp/i,
    exceptWhen: bgpHasPassword,
    sectionEnd: SECTION_START,
  },
];

function auditConfig(text, filePath) {
  // Comments (! # ;) and settings that are switched off ("no ...") say nothing; a lone "!" ends a section
  const lines = text.split(/\r?\n/).map(l => (/^\s*!\s*$/.test(l) ? '!' : /^\s*(?:[!#;]|no\s)/i.test(l) ? '' : l));
  const findings = [];

  for (const check of CHECKS) {
    if (check.unlessAnywhere && lines.some(l => check.unlessAnywhere.test(l))) continue;
    if (check.negative && check.section) {
      let inSection = false, sectionStart = 0, found = false;
      for (let i = 0; i < lines.length; i++) {
        if (check.section.test(lines[i])) {
          if (inSection && !found) {
            findings.push({ file: filePath, line: sectionStart + 1, rule: check.id, severity: check.severity, desc: check.desc, match: lines[sectionStart].trim().substring(0, 120) });
          }
          inSection = true; sectionStart = i; found = false;
          continue;
        }
        if (inSection && check.sectionEnd && check.sectionEnd.test(lines[i])) {
          if (!found) {
            findings.push({ file: filePath, line: sectionStart + 1, rule: check.id, severity: check.severity, desc: check.desc, match: lines[sectionStart].trim().substring(0, 120) });
          }
          inSection = false; continue;
        }
        if (inSection && check.searchLine.test(lines[i])) found = true;
      }
      if (inSection && !found) {
        findings.push({ file: filePath, line: sectionStart + 1, rule: check.id, severity: check.severity, desc: check.desc, match: lines[sectionStart].trim().substring(0, 120) });
      }
      continue;
    }

    if (check.section && !check.negative) {
      let inSection = false;
      for (let i = 0; i < lines.length; i++) {
        if (check.section.test(lines[i])) { inSection = true; continue; }
        if (inSection && check.sectionEnd && check.sectionEnd.test(lines[i])) { inSection = false; continue; }
        if (!inSection) continue;
        if (check.antiPatterns && check.antiPatterns.some(ap => ap.test(lines[i]))) continue;
        for (const pat of check.patterns) {
          if (pat.test(lines[i]) && !(check.exceptWhen && check.exceptWhen(lines[i], lines))) {
            findings.push({ file: filePath, line: i + 1, rule: check.id, severity: check.severity, desc: check.desc, match: lines[i].trim().substring(0, 120) });
            break;
          }
        }
      }
      continue;
    }

    for (let i = 0; i < lines.length; i++) {
      if (check.antiPatterns) {
        if (check.antiPatterns.some(ap => ap.test(lines[i]))) continue;
      }
      let matched = false;
      for (const pat of check.patterns) {
        if (pat.test(lines[i])) { matched = true; break; }
      }
      if (!matched) continue;
      if (check.validate && !check.validate(lines[i])) continue;
      findings.push({ file: filePath, line: i + 1, rule: check.id, severity: check.severity, desc: check.desc, match: lines[i].trim().substring(0, 120) });
    }
  }

  return findings;
}

function selftest() {
  let pass = 0, fail = 0;

  function check(label, config, expectId, expectPresent) {
    const f = auditConfig(config, 'test.conf');
    const hit = f.some(x => x.rule === expectId);
    if (hit === expectPresent) pass++;
    else { fail++; console.error(`FAIL [${label}]: expected ${expectId} ${expectPresent ? 'present' : 'absent'}, got ${hit ? 'present' : 'absent'}`); }
  }

  // OSPF cleartext
  check('ospf-clear', ' ip ospf authentication\n ip ospf authentication-key secret', 'OSPF-CLEARTEXT', true);
  check('ospf-md5', ' ip ospf authentication message-digest', 'OSPF-CLEARTEXT', false);

  // OSPF MD5 (better than cleartext but still weak)
  check('ospf-md5-flag', ' ip ospf authentication message-digest', 'OSPF-MD5-WEAK', true);

  // SNMPv3 no priv
  check('snmpv3-nopriv', 'snmp-server user admin grp1 v3 auth sha Secret', 'SNMPV3-NO-PRIV', true);
  check('snmpv3-priv', 'snmp-server user admin grp1 v3 auth sha Secret priv aes 128 PrivPass', 'SNMPV3-NO-PRIV', false);

  // SNMPv3 MD5 auth
  check('snmpv3-md5', 'snmp-server user admin grp1 v3 auth md5 Secret priv aes 128 P', 'SNMPV3-MD5-AUTH', true);
  check('snmpv3-sha', 'snmp-server user admin grp1 v3 auth sha Secret priv aes 128 P', 'SNMPV3-MD5-AUTH', false);

  // SNMPv2 community
  check('snmpv2', 'snmp-server community secret123 RO', 'SNMPV2-COMMUNITY', true);

  // SIP digest MD5
  check('sip-md5', 'auth_algorithm = md5', 'SIP-DIGEST-MD5', true);
  check('sip-sha256', 'auth_algorithm = sha256', 'SIP-DIGEST-MD5', false);

  // SCRAM-SHA-1
  check('scram-sha1', 'mechanism: SCRAM-SHA-1', 'SCRAM-SHA1', true);
  check('scram-sha256', 'mechanism: SCRAM-SHA-256', 'SCRAM-SHA1', false);

  // SCRAM no channel binding
  check('scram-no-plus', 'authMechanism=SCRAM-SHA-256', 'SCRAM-NO-CHANNEL-BIND', true);
  check('scram-plus', 'authMechanism=SCRAM-SHA-256-PLUS', 'SCRAM-NO-CHANNEL-BIND', false);

  // SCRAM low iterations
  check('scram-low-iter', 'iterationCount: 4096', 'SCRAM-LOW-ITERATIONS', true);
  check('scram-ok-iter', 'iterationCount: 15000', 'SCRAM-LOW-ITERATIONS', false);

  // Both-class
  const badConf = 'ip ospf authentication\nsnmp-server community public RO\nmechanism: SCRAM-SHA-1\nauth_algorithm = md5';
  const goodConf = 'ip ospf authentication message-digest\nsnmp-server user admin g1 v3 auth sha S priv aes 128 P\nauthMechanism=SCRAM-SHA-256-PLUS\niterationCount: 15000';
  const badF = auditConfig(badConf, 'bad.conf');
  const goodF = auditConfig(goodConf, 'good.conf');
  if (badF.length === 0) { fail++; console.error('FAIL: known-bad produced no findings'); }
  else pass++;
  const critGood = goodF.filter(f => f.severity === 'CRITICAL');
  if (critGood.length > 0) { fail++; console.error(`FAIL: known-good produced CRITICAL: ${critGood.map(f=>f.rule)}`); }
  else pass++;

  console.log(`SELFTEST: ${pass} passed, ${fail} failed`);
  if (fail > 0) { console.log('SELFTEST FAILED'); process.exit(1); }
  const bgp = 'router bgp 1\n neighbor 192.0.2.1 remote-as 2\n';
  check('bgp-password', bgp + ' neighbor 192.0.2.1 password x\n', 'BGP-NO-MD5', false);
  check('bgp-password-of-group', bgp + ' neighbor 192.0.2.1 peer-group G\n neighbor G password x\n', 'BGP-NO-MD5', false);
  check('bgp-other-has-password', bgp + ' neighbor 192.0.2.11 password x\n', 'BGP-NO-MD5', true);
  check('ospf-key-is-not-sip', ' ip ospf message-digest-key 1 md5 x', 'SIP-DIGEST-MD5', false);
  check('ospf-on-interface', 'interface G0\n ip ospf authentication message-digest\nrouter ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n', 'OSPF-NO-AUTH', false);
  check('ospf-none', 'router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n!\naaa authentication login default local\n', 'OSPF-NO-AUTH', true);
  check('snmpv3-access-list', 'snmp-server user u g v3 auth sha pw access 10', 'SNMPV3-NO-PRIV', true);
  check('snmpv3-no-auth', 'snmp-server user u g v3', 'SNMPV3-NO-PRIV', true);
  check('comment', '! snmp-server community public RO\nno snmp-server community x', 'SNMPV2-COMMUNITY', false);
  if (fail > 0) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

function main() {
  const args = process.argv.slice(2);

  if (args.includes('--help') || args.includes('-h')) {
    console.log(`protocol-auth-config-audit.js - Audit network protocol authentication configurations

Usage:
  node protocol-auth-config-audit.js <config-file>    Audit configuration
  node protocol-auth-config-audit.js --selftest        Run built-in validation
  node protocol-auth-config-audit.js --checks          List all checks

Options:
  --json         Output as JSON
  --severity S   Minimum severity: CRITICAL, HIGH, MEDIUM (default: MEDIUM)
  --selftest     Run selftest and exit

Checks OSPF, BGP, SNMPv2/v3, SIP, and SCRAM authentication configurations for
weak algorithms (MD5/DES), missing encryption, cleartext credentials, low iteration
counts, and absent channel binding.

Exit codes: 0 = no findings, 1 = findings or error`);
    process.exit(0);
  }

  if (args.includes('--selftest')) { selftest(); return; }

  if (args.includes('--checks')) {
    for (const c of CHECKS) console.log(`${c.id} [${c.severity}]: ${c.desc}`);
    process.exit(0);
  }

  const jsonOut = args.includes('--json');
  let minSev = 'MEDIUM';
  const sevIdx = args.indexOf('--severity');
  if (sevIdx !== -1 && args[sevIdx + 1]) minSev = args[sevIdx + 1].toUpperCase();
  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const minSevNum = sevOrder[minSev] !== undefined ? sevOrder[minSev] : 2;

  const target = args.find(a => !a.startsWith('--'));
  if (!target) { console.error('Error: provide a config file path'); process.exit(1); }

  const text = fs.readFileSync(target, 'utf8');
  const findings = auditConfig(text, target);
  const filtered = findings.filter(f => (sevOrder[f.severity] || 0) <= minSevNum);
  filtered.sort((a, b) => (sevOrder[a.severity] || 0) - (sevOrder[b.severity] || 0));

  if (jsonOut) console.log(JSON.stringify(filtered, null, 2));
  else {
    if (filtered.length === 0) console.log('No findings.');
    else {
      for (const f of filtered) {
        console.log(`[${f.severity}] ${f.rule} at ${f.file}:${f.line}`);
        console.log(`  ${f.desc}`);
        console.log(`  > ${f.match}`);
        console.log();
      }
      console.log(`${filtered.length} finding(s).`);
    }
  }
  process.exit(filtered.length > 0 ? 1 : 0);
}

main();
