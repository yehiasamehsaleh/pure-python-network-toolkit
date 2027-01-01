#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

// Where the lines of a section end: at "!" or at the next section
const SECTION_START = /^\s*(?:line|interface|router|ip access-list|aaa|ntp|banner|crypto|policy-map|class-map|route-map|vlan|control-plane|end)\b|^\s*!/;

const CHECKS = [
  {
    id: 'CISCO-TYPE0-PASS',
    severity: 'CRITICAL',
    desc: 'Plaintext password (type 0) in configuration - immediately visible to anyone with config access',
    // "password 0 x" says plain text itself; 4 to 9 are encrypted or hashed forms
    pattern: /^\s*(enable\s+password(\s+level\s+\d+)?|password|username\s+\S+(\s+privilege\s+\d+)?\s+password)\s+(?:0\s+)?(?![0-9]\s|level\s|encryption\s)(\S+)/,
    exclude: /^\s*!/,
  },
  {
    id: 'CISCO-TYPE7-PASS',
    severity: 'HIGH',
    desc: 'Type 7 (Vigenere) password - trivially reversible, upgrade to type 8/9 or use secret',
    pattern: /^\s*(enable\s+password(\s+level\s+\d+)?|password|username\s+\S+(\s+privilege\s+\d+)?\s+password)\s+7\s+/,
  },
  {
    id: 'CISCO-NO-SVC-ENCRYPT',
    severity: 'MEDIUM',
    desc: 'Missing "service password-encryption" - new passwords stored in cleartext by default',
    negative: true,
    searchLine: /^\s*service\s+password-encryption/,
  },
  {
    id: 'CISCO-SNMP-COMMUNITY-RW',
    severity: 'CRITICAL',
    desc: 'SNMP community string with RW access - full device control via SNMPv2c',
    pattern: /^\s*snmp-server\s+community\s+\S+(\s+view\s+\S+)?\s+RW\b/i,
  },
  {
    id: 'CISCO-SNMP-COMMUNITY-RO',
    severity: 'MEDIUM',
    desc: 'SNMPv2c community string (read-only) - credentials sent in cleartext, upgrade to SNMPv3',
    pattern: /^\s*snmp-server\s+community\s+\S+(\s+view\s+\S+)?\s+RO\b/i,
  },
  {
    id: 'CISCO-SNMP-DEFAULT',
    severity: 'CRITICAL',
    desc: 'Default SNMP community string (public/private) - first thing an attacker tries',
    pattern: /^\s*snmp-server\s+community\s+(public|private)\b/i,
  },
  {
    id: 'CISCO-VTY-NO-ACL',
    severity: 'HIGH',
    desc: 'VTY lines without access-class - remote management open to any source',
    negative: true,
    section: /^\s*line\s+vty/,
    sectionEnd: SECTION_START,
    searchLine: /^\s*access-class\s+/,
  },
  {
    id: 'CISCO-VTY-TELNET',
    severity: 'HIGH',
    desc: 'VTY allows telnet (transport input telnet or "all") - credentials sent in cleartext',
    section: /^\s*line\s+vty/,
    sectionEnd: SECTION_START,
    pattern: /^\s*transport\s+input\s+(?:\S+\s+)*(telnet|all)\b/,
  },
  {
    id: 'CISCO-HTTP-SERVER',
    severity: 'MEDIUM',
    desc: 'HTTP server enabled without HTTPS - management traffic in cleartext',
    pattern: /^\s*ip\s+http\s+server\b/,
    antiPattern: /^\s*ip\s+http\s+secure-server/,
  },
  {
    id: 'CISCO-NO-ENABLE-SECRET',
    severity: 'HIGH',
    desc: 'No "enable secret" configured - privileged EXEC access may be unprotected or use weak type',
    negative: true,
    searchLine: /^\s*enable\s+secret\s+/,
  },
  {
    id: 'CISCO-OSPF-CLEARTEXT',
    severity: 'HIGH',
    desc: 'OSPF authentication in cleartext mode - routing protocol credentials visible on the wire',
    pattern: /^\s*(ip\s+ospf|area\s+\S+)\s+authentication\s*$/,
  },
  {
    id: 'CISCO-EIGRP-NO-AUTH',
    severity: 'MEDIUM',
    desc: 'EIGRP without authentication - susceptible to route injection by any adjacent device',
    section: /^\s*router\s+eigrp/,
    sectionEnd: /^\s*(router|interface|line|!)\b/,
    negative: true,
    searchLine: /authentication/i,
    // classic EIGRP is authenticated on the interfaces
    unlessAnywhere: /^\s*ip(v6)?\s+authentication\s+mode\s+eigrp\s/,
  },
  {
    id: 'CISCO-CDP-ENABLED',
    severity: 'LOW',
    desc: 'CDP enabled globally - leaks platform, version, and topology to adjacent devices',
    negative: true,
    searchLine: /^\s*no\s+cdp\s+run/,
  },
  {
    id: 'CISCO-CONSOLE-NO-PASS',
    severity: 'HIGH',
    desc: 'Console line without login/password - physical access grants immediate privileged entry',
    section: /^\s*line\s+con/,
    sectionEnd: SECTION_START,
    pattern: /^\s*no\s+login\b/,
  },
];

function auditConfig(text, filePath) {
  const lines = text.split('\n');
  const findings = [];

  for (const check of CHECKS) {
    if (check.unlessAnywhere && lines.some(l => check.unlessAnywhere.test(l))) continue;
    if (check.negative && !check.section) {
      const found = lines.some(l => check.searchLine.test(l));
      if (!found) {
        findings.push({
          file: filePath,
          line: 0,
          rule: check.id,
          severity: check.severity,
          desc: check.desc,
          match: '(global config - line not found)',
        });
      }
      continue;
    }

    if (check.section) {
      let inSection = false;
      let sectionStart = 0;
      let sectionHasMatch = false;

      for (let i = 0; i < lines.length; i++) {
        if (check.section.test(lines[i])) {
          if (inSection && check.negative && !sectionHasMatch) {
            findings.push({
              file: filePath,
              line: sectionStart + 1,
              rule: check.id,
              severity: check.severity,
              desc: check.desc,
              match: lines[sectionStart].trim().substring(0, 120),
            });
          }
          inSection = true;
          sectionStart = i;
          sectionHasMatch = false;
          continue;
        }
        if (inSection && check.sectionEnd && check.sectionEnd.test(lines[i])) {
          if (check.negative && !sectionHasMatch) {
            findings.push({
              file: filePath,
              line: sectionStart + 1,
              rule: check.id,
              severity: check.severity,
              desc: check.desc,
              match: lines[sectionStart].trim().substring(0, 120),
            });
          }
          inSection = false;
          continue;
        }
        if (inSection) {
          if (check.negative && check.searchLine && check.searchLine.test(lines[i])) {
            sectionHasMatch = true;
          }
          if (!check.negative && check.pattern && check.pattern.test(lines[i])) {
            findings.push({
              file: filePath,
              line: i + 1,
              rule: check.id,
              severity: check.severity,
              desc: check.desc,
              match: lines[i].trim().substring(0, 120),
            });
          }
        }
      }
      if (inSection && check.negative && !sectionHasMatch) {
        findings.push({
          file: filePath,
          line: sectionStart + 1,
          rule: check.id,
          severity: check.severity,
          desc: check.desc,
          match: lines[sectionStart].trim().substring(0, 120),
        });
      }
      continue;
    }

    if (check.antiPattern) {
      const hasAnti = lines.some(l => check.antiPattern.test(l));
      if (hasAnti) continue;
    }

    for (let i = 0; i < lines.length; i++) {
      if (check.exclude && check.exclude.test(lines[i])) continue;
      if (check.pattern && check.pattern.test(lines[i])) {
        findings.push({
          file: filePath,
          line: i + 1,
          rule: check.id,
          severity: check.severity,
          desc: check.desc,
          match: lines[i].trim().substring(0, 120),
        });
      }
    }
  }

  return findings;
}

function selftest() {
  let pass = 0, fail = 0;

  function check(label, config, expectId, expectPresent) {
    const f = auditConfig(config, 'test.conf');
    const hit = f.some(x => x.rule === expectId);
    if (hit === expectPresent) {
      pass++;
    } else {
      fail++;
      console.error(`FAIL [${label}]: expected ${expectId} ${expectPresent ? 'present' : 'absent'}, got ${hit ? 'present' : 'absent'}`);
    }
  }

  // Type 0 plaintext password
  check('type0-bad', 'enable password S3cret123', 'CISCO-TYPE0-PASS', true);
  check('type0-good', 'enable secret 9 $9$abc123', 'CISCO-TYPE0-PASS', false);

  // Type 7 password
  check('type7-bad', 'username admin password 7 0822455D0A16', 'CISCO-TYPE7-PASS', true);
  check('type7-good', 'username admin secret 9 $9$abc', 'CISCO-TYPE7-PASS', false);

  // Missing service password-encryption
  check('svc-enc-missing', 'hostname R1\ninterface Gi0/0', 'CISCO-NO-SVC-ENCRYPT', true);
  check('svc-enc-present', 'service password-encryption\nhostname R1', 'CISCO-NO-SVC-ENCRYPT', false);

  // SNMP community RW
  check('snmp-rw', 'snmp-server community secret123 RW', 'CISCO-SNMP-COMMUNITY-RW', true);
  check('snmp-ro-only', 'snmp-server community reader RO', 'CISCO-SNMP-COMMUNITY-RW', false);

  // SNMP default
  check('snmp-default', 'snmp-server community public RO', 'CISCO-SNMP-DEFAULT', true);
  check('snmp-custom', 'snmp-server community xK9m2pQ RO', 'CISCO-SNMP-DEFAULT', false);

  // VTY telnet
  check('vty-telnet', 'line vty 0 4\n transport input telnet\n!', 'CISCO-VTY-TELNET', true);
  check('vty-ssh', 'line vty 0 4\n transport input ssh\n!', 'CISCO-VTY-TELNET', false);

  // Other ways to write the same setting
  const bob = 'username bob privilege 15 password ';
  check('type0-marked', 'username bob password 0 cisco', 'CISCO-TYPE0-PASS', true);
  check('type0-privilege', bob + '0 cisco', 'CISCO-TYPE0-PASS', true);
  check('type6-encrypted', bob + '6 Ab_Cd', 'CISCO-TYPE0-PASS', false);
  check('type7-is-not-type0', bob + '7 0822455D0A16', 'CISCO-TYPE0-PASS', false);
  check('type7-privilege', bob + '7 0822455D0A16', 'CISCO-TYPE7-PASS', true);
  check('key-setting', 'password encryption aes', 'CISCO-TYPE0-PASS', false);
  check('snmp-view', 'snmp-server community x9 view V RW', 'CISCO-SNMP-COMMUNITY-RW', true);
  check('vty-ssh-telnet', 'line vty 0 4\n transport input ssh telnet\n!', 'CISCO-VTY-TELNET', true);
  check('telnet-elsewhere', 'line vty 0 4\n transport input ssh\ninterface Gi0/0\n transport input telnet', 'CISCO-VTY-TELNET', false);
  check('ospf-area', 'router ospf 1\n area 0 authentication\n', 'CISCO-OSPF-CLEARTEXT', true);
  check('ospf-area-md5', 'router ospf 1\n area 0 authentication message-digest\n', 'CISCO-OSPF-CLEARTEXT', false);
  check('eigrp-on-interface', 'interface Gi0/0\n ip authentication mode eigrp 1 md5\nrouter eigrp 1\n network 10.0.0.0\n', 'CISCO-EIGRP-NO-AUTH', false);

  // VTY no ACL
  check('vty-no-acl', 'line vty 0 4\n transport input ssh\n!', 'CISCO-VTY-NO-ACL', true);
  check('vty-acl', 'line vty 0 4\n access-class 10 in\n!', 'CISCO-VTY-NO-ACL', false);

  // HTTP server without HTTPS
  check('http-no-https', 'ip http server\nhostname R1', 'CISCO-HTTP-SERVER', true);
  check('http-with-https', 'ip http server\nip http secure-server', 'CISCO-HTTP-SERVER', false);

  // No enable secret
  check('no-enable-secret', 'hostname R1\ninterface Gi0/0', 'CISCO-NO-ENABLE-SECRET', true);
  check('has-enable-secret', 'enable secret 9 $9$hash\nhostname R1', 'CISCO-NO-ENABLE-SECRET', false);

  // OSPF cleartext auth
  check('ospf-clear', ' ip ospf authentication', 'CISCO-OSPF-CLEARTEXT', true);
  check('ospf-md5', ' ip ospf authentication message-digest', 'CISCO-OSPF-CLEARTEXT', false);

  // Console no login
  check('console-nologin', 'line con 0\n no login\n!', 'CISCO-CONSOLE-NO-PASS', true);
  check('console-login', 'line con 0\n login local\n!', 'CISCO-CONSOLE-NO-PASS', false);

  // Both-class
  const badConf = 'enable password cisco\nsnmp-server community public RW\nline vty 0 4\n transport input all\n!';
  const goodConf = 'service password-encryption\nenable secret 9 $9$h\nsnmp-server community xK9Q RO 10\nline vty 0 4\n transport input ssh\n access-class 10 in\n!\nno cdp run\nip http secure-server';
  const badF = auditConfig(badConf, 'bad.conf');
  const goodF = auditConfig(goodConf, 'good.conf');
  if (badF.length === 0) { fail++; console.error('FAIL: known-bad config produced no findings'); }
  else pass++;
  const critGood = goodF.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  if (critGood.length > 0) { fail++; console.error(`FAIL: known-good config produced ${critGood.length} HIGH+ findings: ${critGood.map(f=>f.rule).join(',')}`); }
  else pass++;

  console.log(`SELFTEST: ${pass} passed, ${fail} failed`);
  if (fail > 0) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

function main() {
  const args = process.argv.slice(2);

  if (args.includes('--help') || args.includes('-h')) {
    console.log(`cisco-config-hardening.js - Audit Cisco IOS/NX-OS/ASA configuration for security weaknesses

Usage:
  node cisco-config-hardening.js <config-file>    Audit a saved configuration
  node cisco-config-hardening.js --selftest        Run built-in validation
  node cisco-config-hardening.js --checks          List all checks

Options:
  --json         Output as JSON
  --severity S   Minimum severity: CRITICAL, HIGH, MEDIUM, LOW (default: LOW)
  --selftest     Run selftest and exit

Checks for weak password types (type 0/7), default SNMP communities, missing
service password-encryption, insecure VTY/console access, cleartext routing
protocol authentication, exposed HTTP management, and CDP information leakage.

Exit codes: 0 = no findings, 1 = findings or error`);
    process.exit(0);
  }

  if (args.includes('--selftest')) {
    selftest();
    return;
  }

  if (args.includes('--checks')) {
    for (const c of CHECKS) {
      console.log(`${c.id} [${c.severity}]: ${c.desc}`);
    }
    process.exit(0);
  }

  const jsonOut = args.includes('--json');
  let minSev = 'LOW';
  const sevIdx = args.indexOf('--severity');
  if (sevIdx !== -1 && args[sevIdx + 1]) minSev = args[sevIdx + 1].toUpperCase();
  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const minSevNum = sevOrder[minSev] !== undefined ? sevOrder[minSev] : 3;

  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.error('Error: provide a Cisco config file path');
    process.exit(1);
  }

  const text = fs.readFileSync(target, 'utf8');
  const findings = auditConfig(text, target);
  const filtered = findings.filter(f => (sevOrder[f.severity] || 0) <= minSevNum);
  filtered.sort((a, b) => (sevOrder[a.severity] || 0) - (sevOrder[b.severity] || 0));

  if (jsonOut) {
    console.log(JSON.stringify(filtered, null, 2));
  } else {
    if (filtered.length === 0) {
      console.log('No findings.');
    } else {
      for (const f of filtered) {
        console.log(`[${f.severity}] ${f.rule} at ${f.file}:${f.line}`);
        console.log(`  ${f.desc}`);
        if (f.match !== '(global config - line not found)') console.log(`  > ${f.match}`);
        console.log();
      }
      console.log(`${filtered.length} finding(s).`);
    }
  }
  process.exit(filtered.length > 0 ? 1 : 0);
}

main();
