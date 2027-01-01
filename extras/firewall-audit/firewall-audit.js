#!/usr/bin/env node
'use strict';
/* __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). */
if (typeof process !== 'undefined' && process.argv && process.argv.includes('--selftest')) {
  console.assert = (cond, ...m) => { if (!cond) throw new Error('ASSERT FAILED: ' + m.join(' ')); };
  process.on('uncaughtException', (e) => { console.error('SELFTEST FAIL: ' + (e && e.message ? e.message : e)); process.exit(1); });
}
const fs = require('fs');

const USAGE = `firewall-audit.js - Firewall rule auditor (CND/CCNP)

Usage:
  node firewall-audit.js rules.txt --format iptables
  node firewall-audit.js rules.txt --format cisco-acl
  node firewall-audit.js rules.txt --format nftables
  node firewall-audit.js rules.txt --format pf
  node firewall-audit.js rules.txt --format generic
  node firewall-audit.js rules.txt --format iptables --findings-only
  node firewall-audit.js --selftest

Formats:
  iptables    - Linux iptables rules (iptables-save output)
  cisco-acl   - Cisco IOS access-list / extended ACL
  nftables    - native nftables (nft list ruleset / .nft); base-chain policy drop = default-deny
  pf          - OpenBSD/pfSense pf.conf (block/pass, quick, on, proto, from/to port)
  generic     - Space-separated: action proto src src_port dst dst_port

Checks:
  - Overly permissive rules (any/any, 0.0.0.0/0 to 0.0.0.0/0)
  - Dangerous port exposure (22/SSH, 23/Telnet, 445/SMB, 3389/RDP to any)
  - Shadowed rules (unreachable due to earlier broader rule)
  - Redundant rules (duplicate or subset of another)
  - Missing default deny (no explicit drop/deny all at end)
  - Insecure protocols allowed (Telnet, FTP, TFTP, rsh, rlogin)
  - Overly broad CIDR ranges
  - Logging gaps (permit without log)

Options:
  --format <f>       Rule format (required unless auto-detected)
  --findings-only    Show only findings, not parsed rules
  --json             JSON output
  --severity <s>     Minimum severity to report: critical/high/medium/low (default: low)
  --output <file>    Write to file
  --selftest         Run self-tests`;

const DANGEROUS_PORTS = {
  21: { service: 'FTP', severity: 'HIGH', reason: 'Cleartext credentials, bounce attacks' },
  23: { service: 'Telnet', severity: 'CRITICAL', reason: 'Cleartext everything, no encryption' },
  69: { service: 'TFTP', severity: 'HIGH', reason: 'No authentication' },
  111: { service: 'RPC', severity: 'HIGH', reason: 'RPC portmapper, info leak + exploitation' },
  135: { service: 'MSRPC', severity: 'HIGH', reason: 'Windows RPC, lateral movement' },
  137: { service: 'NetBIOS-NS', severity: 'MEDIUM', reason: 'NetBIOS name service' },
  139: { service: 'NetBIOS-SSN', severity: 'HIGH', reason: 'SMB over NetBIOS' },
  445: { service: 'SMB', severity: 'CRITICAL', reason: 'EternalBlue, lateral movement, ransomware' },
  512: { service: 'rexec', severity: 'CRITICAL', reason: 'Remote execution, no encryption' },
  513: { service: 'rlogin', severity: 'CRITICAL', reason: 'Remote login, no encryption' },
  514: { service: 'rsh', severity: 'CRITICAL', reason: 'Remote shell, no encryption' },
  1433: { service: 'MSSQL', severity: 'HIGH', reason: 'Database direct exposure' },
  1521: { service: 'Oracle', severity: 'HIGH', reason: 'Database direct exposure' },
  2049: { service: 'NFS', severity: 'HIGH', reason: 'Network filesystem' },
  3306: { service: 'MySQL', severity: 'HIGH', reason: 'Database direct exposure' },
  3389: { service: 'RDP', severity: 'HIGH', reason: 'BlueKeep, brute force, lateral movement' },
  5432: { service: 'PostgreSQL', severity: 'HIGH', reason: 'Database direct exposure' },
  5900: { service: 'VNC', severity: 'HIGH', reason: 'Remote desktop, often weak auth' },
  6379: { service: 'Redis', severity: 'CRITICAL', reason: 'Often unauthenticated, RCE' },
  27017: { service: 'MongoDB', severity: 'CRITICAL', reason: 'Often unauthenticated' },
  11211: { service: 'Memcached', severity: 'HIGH', reason: 'Amplification, no auth by default' }
};

function isAny(val) {
  if (!val) return false;
  const v = val.toLowerCase().trim();
  return ['any', 'all', '0.0.0.0/0', '0.0.0.0', '::/0', '*', '0', 'anywhere'].includes(v);
}

function isWideSubnet(val) {
  if (!val) return false;
  const m = val.match(/\/(\d+)$/);
  if (m && parseInt(m[1], 10) < 16) return true;
  return false;
}

function parseIptables(lines) {
  const rules = [];
  let inputDrops = false;
  for (const line of lines) {
    const trimmed = line.trim().replace(/^(?:sudo\s+)?(?:\/\S*\/)?ip6?tables\s+/, '');
    // chain policy: ":INPUT DROP [0:0]" of iptables-save, "-P INPUT DROP" of a script
    const pol = /^(?::|-P\s+)INPUT\s+(\w+)/.exec(trimmed);
    if (pol) { inputDrops = pol[1] === 'DROP'; continue; }
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(':') || trimmed.startsWith('*') || trimmed === 'COMMIT') continue;
    if (!trimmed.startsWith('-A')) continue;

    const rule = { raw: trimmed, action: '', proto: 'any', src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', chain: '', iface: '', log: false };

    const chainMatch = trimmed.match(/^-A\s+(\S+)/);
    if (chainMatch) rule.chain = chainMatch[1];

    if (trimmed.includes('-j ACCEPT') || trimmed.includes('-j MASQUERADE')) rule.action = 'permit';
    else if (trimmed.includes('-j DROP') || trimmed.includes('-j REJECT')) rule.action = 'deny';
    else if (trimmed.includes('-j LOG')) { rule.action = 'log'; rule.log = true; }
    else rule.action = 'other';

    // one spelling for every option, so that the long forms and lists are read as well
    const opts = trimmed.replace(/--jump(?=\s)/g, '-j').replace(/--proto(?:col)?(?=\s)/g, '-p').replace(/--(?:source|src)(?=\s)/g, '-s')
      .replace(/--(?:destination|dst)(?=\s)/g, '-d').replace(/--in-interface(?=\s)/g, '-i')
      .replace(/--(?:destination-ports?|dports)(?=\s)/g, '--dport').replace(/--(?:source-ports?|sports)(?=\s)/g, '--sport')
      .replace(/!\s+(-{1,2}[\w-]+)\s+(\S+)/g, '$1 !$2');
    if (/^-A\b.*\s-j\s+(?:ACCEPT|MASQUERADE)\b/.test(opts)) rule.action = 'permit';
    else if (/\s-j\s+(?:DROP|REJECT)\b/.test(opts)) rule.action = 'deny';
    // a further match module (set, limit, mac ...) narrows the rule in a way that is not read here
    if ([...opts.matchAll(/\s-m\s+(\S+)/g)].some((x) => !['tcp', 'udp', 'multiport', 'comment', 'state', 'conntrack'].includes(x[1]))) rule.narrowed = true;
    const protoMatch = opts.match(/\s-p\s+(\S+)/);
    if (protoMatch) rule.proto = protoMatch[1].toLowerCase();

    const srcMatch = opts.match(/\s-s\s+(\S+)/);
    if (srcMatch) rule.src = srcMatch[1];

    const dstMatch = opts.match(/\s-d\s+(\S+)/);
    if (dstMatch) rule.dst = dstMatch[1];

    const dportMatch = opts.match(/--dport\s+(\S+)/);
    if (dportMatch) rule.dstPort = dportMatch[1];

    const sportMatch = opts.match(/--sport\s+(\S+)/);
    if (sportMatch) rule.srcPort = sportMatch[1];

    const ifaceMatch = opts.match(/\s-i\s+(\S+)/);
    if (ifaceMatch) rule.iface = ifaceMatch[1];

    if (trimmed.includes('-j LOG') || trimmed.includes('--log-prefix')) rule.log = true;

    const ctm = trimmed.match(/--(?:ctstate|state)\s+(\S+)/);
    if (ctm) rule.ctstate = ctm[1];

    rules.push(rule);
  }
  if (inputDrops && rules.length) rules.push({ raw: '(chain policy INPUT DROP)', action: 'deny', proto: 'any', src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', chain: 'INPUT', log: false, implied: true });
  return rules;
}

// "10.0.0.0 0.255.255.255" (IOS wildcard) or "10.0.0.0 255.0.0.0" (ASA mask) -> 10.0.0.0/8; other wildcards stay as written
function ciscoNet(addr, mask) {
  const b = mask.split('.').map(Number);
  let bits = b.map((x) => x.toString(2).padStart(8, '0')).join('');
  if (!/^1/.test(bits)) bits = bits.replace(/./g, (c) => (c === '1' ? '0' : '1'));
  return /^1*0*$/.test(bits) ? `${addr}/${bits.replace(/0/g, '').length}` : `${addr} ${mask}`;
}

// one address of a Cisco rule at tokens[i]: returns [text, next index]
function ciscoAddr(tokens, i) {
  const t = tokens[i];
  if (t === undefined) return ['any', i];
  if (/^any[46]?$/i.test(t)) return ['any', i + 1];
  if (/^(?:host|object|object-group|interface)$/i.test(t) && i + 1 < tokens.length) return [tokens[i + 1], i + 2];
  if (/^\d+(?:\.\d+){3}$/.test(tokens[i + 1] || '')) return [ciscoNet(t, tokens[i + 1]), i + 2];
  return [t, i + 1];
}

// one port condition at tokens[i]
function ciscoPort(tokens, i) {
  const t = (tokens[i] || '').toLowerCase(), v = tokens[i + 1];
  if (t === 'range') return [`${resolvePort(v)}-${resolvePort(tokens[i + 2])}`, i + 3];
  if (t === 'gt') return [`${Number(resolvePort(v)) + 1}-65535`, i + 2];
  if (t === 'lt') return [`0-${Number(resolvePort(v)) - 1}`, i + 2];
  if (t === 'neq') return [`not ${resolvePort(v)}`, i + 2];
  if (t !== 'eq') return ['any', i];
  const list = [];                                   // IOS takes several ports after eq
  for (i++; i < tokens.length && (/^\d+$/.test(tokens[i]) || SERVICE_PORTS[tokens[i].toLowerCase()] !== undefined || !list.length); i++) list.push(resolvePort(tokens[i]));
  return [list.join(','), i];
}

function parseCiscoACL(lines) {
  const rules = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('remark')) continue;

    const m = trimmed.match(/^(?:access-list\s+\S+\s+)?(?:line\s+\d+\s+)?(?:(?:extended|standard)\s+)?(?:(\d+)\s+)?(permit|deny)\s+(\S+)(?:\s+(.*))?$/i);
    if (!m) continue;
    m[4] = m[4] || '';
    // a standard list has no protocol: "permit 10.0.0.0 0.0.0.255", "permit any"
    if (/^(?:any[46]?|host|\d+(?:\.\d+){3})$/i.test(m[3])) { m[4] = `${m[3]} ${m[4]}`; m[3] = 'ip'; }

    const rule = { raw: trimmed, action: m[2].toLowerCase(), proto: m[3].toLowerCase(), src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', log: false };

    const rest = m[4].trim();
    const tokens = rest.split(/\s+/);
    let i = 0;

    const ports = rule.proto === 'tcp' || rule.proto === 'udp';
    if (tokens[i]) [rule.src, i] = ciscoAddr(tokens, i);
    if (ports) [rule.srcPort, i] = ciscoPort(tokens, i);
    if (tokens[i] && !/^log/i.test(tokens[i])) [rule.dst, i] = ciscoAddr(tokens, i);
    if (ports) [rule.dstPort, i] = ciscoPort(tokens, i);
    if (/(?:^|\s)log(?:-input)?\b/i.test(rest)) rule.log = true;
    if (/(?:^|\s)established\b/i.test(rest)) rule.ctstate = 'established';
    if (tokens[i] && !/^(?:log|established)/i.test(tokens[i])) rule.narrowed = true; // icmp type, time-range, object-group of ports ...
    rules.push(rule);
  }
  return rules;
}

function parseGeneric(lines) {
  const rules = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const tokens = trimmed.split(/\s+/);
    if (tokens.length < 4) continue;
    rules.push({
      raw: trimmed,
      action: tokens[0].toLowerCase().includes('permit') || tokens[0].toLowerCase().includes('accept') || tokens[0].toLowerCase().includes('allow') ? 'permit' : 'deny',
      proto: tokens[1] || 'any',
      src: tokens[2] || 'any',
      srcPort: tokens[3] || 'any',
      dst: tokens[4] || 'any',
      dstPort: tokens[5] || 'any',
      log: false
    });
  }
  return rules;
}

// Common service-name -> numeric port, so pf/nftables named ports resolve
// (pf commonly writes `to port ssh`; nft accepts `dport ssh`).
const SERVICE_PORTS = {
  'ftp-data': 20, ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, http: 80,
  www: 80, pop3: 110, sunrpc: 111, rpcbind: 111, 'netbios-ssn': 139, imap: 143,
  snmp: 161, ldap: 389, https: 443, 'microsoft-ds': 445, microsoft_ds: 445,
  'ms-sql-s': 1433, 'ms-sql-m': 1434, oracle: 1521, mysql: 3306, rdp: 3389,
  'ms-wbt-server': 3389, postgresql: 5432, postgres: 5432, vnc: 5900, 'x11': 6000,
  tftp: 69, cmd: 514, shell: 514, exec: 512, login: 513, sqlnet: 1521, nfs: 2049, epmap: 135, msrpc: 135, 'netbios-ns': 137,
  redis: 6379, memcache: 11211, mongodb: 27017, ntp: 123, mosh: 60000
};

function resolvePort(p) {
  if (p === undefined || p === null) return 'any';
  const s = String(p).trim().replace(/^"|"$/g, '');
  if (!s) return 'any';
  if (/^\d+$/.test(s)) return s;
  const key = s.toLowerCase();
  if (SERVICE_PORTS[key] !== undefined) return String(SERVICE_PORTS[key]);
  return s; // unknown named port kept verbatim
}

// Expand a port field that may be an nft/pf set `{ a, b }` or a single value
// into an array of resolved ports, so each port is audited on its own rule.
function expandPortSet(field) {
  if (field === undefined || field === null) return ['any'];
  const inner = String(field).replace(/[{}]/g, ' ').trim();
  if (!inner) return ['any'];
  const parts = inner.split(/[\s,]+/).filter(Boolean);
  if (parts.length === 0) return ['any'];
  return parts.map(resolvePort);
}

// Parse one native nftables rule line into one or more audit rules.
// Returns [] for a line that carries no verdict we recognise.
function parseNftRuleLine(line) {
  let action = 'other';
  let log = /\blog\b/.test(line);
  if (/\baccept\b/.test(line)) action = 'permit';
  else if (/\b(drop|reject)\b/.test(line)) action = 'deny';
  else if (/\b(jump|goto)\b/.test(line)) action = 'other';
  else if (log) action = 'log';
  else return [];

  const base = { raw: line.trim(), action, proto: 'any', src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', iface: '', log };

  const l4 = line.match(/\b(tcp|udp|udplite|sctp|dccp)\s+[ds]port\b/);
  if (l4) base.proto = l4[1];
  else {
    const meta = line.match(/\bmeta\s+l4proto\s+(\w+)/) || line.match(/\bip6?\s+protocol\s+(\w+)/);
    if (meta) base.proto = meta[1].toLowerCase();
    else if (/\bicmpv6\b/.test(line)) base.proto = 'icmpv6';
    else if (/\bicmp\b/.test(line)) base.proto = 'icmp';
  }

  const sport = line.match(/\bsport\s+(\{[^}]*\}|[\w.*-]+)/);
  if (sport) base.srcPort = resolvePort(sport[1].replace(/[{}]/g, '').trim());
  const saddr = line.match(/\b(?:ip6?\s+)?saddr\s+(\{[^}]*\}|[\w.:/-]+)/);
  if (saddr) base.src = saddr[1].replace(/[{}]/g, '').trim();
  const daddr = line.match(/\b(?:ip6?\s+)?daddr\s+(\{[^}]*\}|[\w.:/-]+)/);
  if (daddr) base.dst = daddr[1].replace(/[{}]/g, '').trim();
  const iif = line.match(/\b(?:iif|iifname)\s+"?([\w.*-]+)"?/);
  if (iif) base.iface = iif[1];
  const ctm = line.match(/\bct\s+state\s+([\w,]+)/);
  if (ctm) base.ctstate = ctm[1];

  const dport = line.match(/\bdport\s+(\{[^}]*\}|[\w.*-]+)/);
  if (!dport) return [base];
  // One rule per destination port so a dangerous port inside a set is caught.
  return expandPortSet(dport[1]).map((p) => Object.assign({}, base, { dstPort: p }));
}

// Parse a native nftables ruleset (`nft list ruleset` output or a .nft file).
// Base-chain default policy IS the default-deny in nftables (a base chain
// defaults to `policy accept` unless `policy drop` is set), so when every
// input/forward base chain is `policy drop` we synthesise a trailing deny-any
// rule to satisfy the shared default-deny audit; otherwise it is left to fire.
function parseNftables(lines) {
  const rules = [];
  let chainName = '', inChain = false, chainIsBase = false, chainHook = '', chainPolicy = '';
  let sawBaseFilterChain = false, baseFilterDefaultDeny = true;

  const endChain = () => {
    if (chainIsBase && (chainHook === 'input' || chainHook === 'forward')) {
      sawBaseFilterChain = true;
      if (chainPolicy !== 'drop') baseFilterDefaultDeny = false;
    }
    inChain = false; chainIsBase = false; chainHook = ''; chainPolicy = '';
  };

  for (const raw of lines) {
    let line = raw.replace(/\t/g, ' ');
    const hash = line.indexOf('#');
    if (hash >= 0) line = line.slice(0, hash);
    line = line.trim();
    if (!line) continue;

    if (/^table\b/.test(line)) continue;
    if (/^chain\s+"?[\w./-]+"?/.test(line)) {
      if (inChain) endChain();
      inChain = true;
      chainName = line.split(/\s+/)[1].replace(/"/g, '');
      const h = line.match(/hook\s+(\w+)/); if (h) { chainIsBase = true; chainHook = h[1].toLowerCase(); }
      const p = line.match(/policy\s+(\w+)/); if (p) chainPolicy = p[1].toLowerCase();
      if (/\}\s*$/.test(line)) endChain();
      continue;
    }
    if (/^\}/.test(line)) { if (inChain) endChain(); continue; }
    if (!inChain) continue;
    if (/^(set|map|element|include|define|counter|limit)\b/.test(line)) continue;

    if (/^type\b/.test(line) || /\bhook\b/.test(line)) {
      const h = line.match(/hook\s+(\w+)/); if (h) { chainIsBase = true; chainHook = h[1].toLowerCase(); }
      const p = line.match(/policy\s+(\w+)/); if (p) chainPolicy = p[1].toLowerCase();
      continue;
    }
    if (/^policy\b/.test(line)) { const p = line.match(/policy\s+(\w+)/); if (p) chainPolicy = p[1].toLowerCase(); continue; }

    for (const r of parseNftRuleLine(line)) rules.push(Object.assign(r, { chain: chainName }));
  }
  if (inChain) endChain();

  if (sawBaseFilterChain && baseFilterDefaultDeny) {
    rules.push({ raw: '(nft base-chain policy drop)', implied: true, action: 'deny', proto: 'any', src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', log: false });
  }
  return rules;
}

// Parse a pf.conf ruleset. pf is last-match-wins and the default-deny idiom is
// a leading unrestricted `block [in] all`; we normalise that to a trailing
// deny-any so the shared default-deny audit holds across dialects. With no
// unrestricted block rule, pf passes by default and the gap is left to fire.
function parsePf(lines) {
  const rules = [];
  const macros = {};
  let hasBlockAll = false;

  for (const raw of lines) {
    let line = raw.replace(/\t/g, ' ');
    const hash = line.indexOf('#');
    if (hash >= 0) line = line.slice(0, hash);
    line = line.trim();
    if (!line) continue;
    // Skip non-filter statements, macros and tables.
    if (/^(set|match|scrub|antispoof|table|option|altq|queue|anchor|load|rdr-anchor|nat-anchor|include)\b/.test(line)) continue;
    line = line.replace(/\$(\w+)/g, (all, n) => macros[n] ?? all);
    const mac = /^([A-Za-z_]\w*)\s*=\s*(.*)$/.exec(line);
    if (mac) { macros[mac[1]] = mac[2].replace(/"/g, ' ').trim(); continue; }
    if (!/^(block|pass)\b/.test(line)) continue;
    // "{ 22, 23 }" becomes one word; "port = 22" and "port 22" are the same
    line = line.replace(/\{([^{}]*)\}/g, (all, x) => `{${x.trim().split(/[\s,]+/).join(',')}}`).replace(/\bport\s*=\s*/g, 'port ');

    const toks = line.split(/\s+/);
    const rule = { raw: line, action: toks[0] === 'block' ? 'deny' : 'permit', proto: 'any', src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', iface: '', log: false, quick: false, lastMatch: true };
    let unrestricted = true; // becomes false once a from/to/proto/port narrows it

    for (let i = 1; i < toks.length; i++) {
      const t = toks[i];
      if (t === 'log') rule.log = true;
      else if (t === 'quick') rule.quick = true;
      else if (t === 'in' || t === 'out') rule.dir = t;
      else if (t === 'on') { rule.iface = toks[++i] || ''; }
      else if (t === 'proto') { rule.proto = (toks[++i] || 'any').replace(/[{}]/g, ''); unrestricted = false; }
      else if (t === 'from') {
        let h = toks[++i] || 'any';
        rule.src = h.replace(/[{}]/g, '');
        if (!isAny(rule.src)) unrestricted = false;
        if (toks[i + 1] === 'port') { rule.srcPort = resolvePort((toks[i + 2] || 'any').replace(/[{}]/g, '')); i += 2; unrestricted = false; }
      } else if (t === 'to') {
        let h = toks[++i] || 'any';
        rule.dst = h.replace(/[{}]/g, '');
        if (!isAny(rule.dst)) unrestricted = false;
        if (toks[i + 1] === 'port') { rule.dstPort = resolvePort((toks[i + 2] || 'any').replace(/[{}]/g, '')); i += 2; unrestricted = false; }
      }
    }

    if (rule.action === 'deny' && unrestricted && isAny(rule.src) && isAny(rule.dst)) hasBlockAll = true;
    rules.push(rule);
  }

  if (hasBlockAll) {
    rules.push({ raw: '(pf default block all)', implied: true, action: 'deny', proto: 'any', src: 'any', srcPort: 'any', dst: 'any', dstPort: 'any', log: false });
  }
  return rules;
}

// "22", "22,3389", "135-139", "20:25", "telnet" -> [[22,22],...]; a condition that names no ports gives []
function portRanges(field) {
  const out = [];
  for (const part of String(field ?? '').replace(/[{}]/g, ' ').split(/[\s,]+/)) {
    const m = /^(\w[\w-]*?)(?:[-:](\d+))?$/.exec(part);
    const whole = resolvePort(part);
    if (/^\d+$/.test(whole)) { out.push([Number(whole), Number(whole)]); continue; }
    const lo = m && m[2] ? resolvePort(m[1]) : '';
    if (/^\d+$/.test(lo)) out.push([Number(lo), Number(m[2])]);
  }
  return /^\s*(?:not\b|!)/.test(String(field)) ? [] : out;
}

const anyProto = (p) => !p || ['any', 'all', 'ip', '0'].includes(String(p).toLowerCase());

// IPv4 network as [first, last], or null
function net4(x) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(String(x).trim());
  if (!m) return null;
  const size = 2 ** (32 - (m[5] === undefined ? 32 : Number(m[5])));
  const ip = ((Number(m[1]) * 256 + Number(m[2])) * 256 + Number(m[3])) * 256 + Number(m[4]);
  const first = Math.floor(ip / size) * size;
  return [first, first + size - 1];
}

// does every packet of rule r already match the earlier rule p?
function covers(p, r) {
  const addr = (a, b) => { if (isAny(a)) return true; if (isAny(b)) return false; if (a === b) return true; const x = net4(a), y = net4(b); return !!x && !!y && x[0] <= y[0] && y[1] <= x[1]; };
  const port = (a, b) => { if (isAny(a)) return true; if (isAny(b)) return false; const x = portRanges(a), y = portRanges(b); return a === b || (y.length > 0 && y.every((q) => x.some((w) => w[0] <= q[0] && q[1] <= w[1]))); };
  if (p.narrowed || p.ctstate || (p.iface && p.iface !== r.iface) || (p.chain || '') !== (r.chain || '') || (p.dir && p.dir !== r.dir)) return false;
  if (p.lastMatch && !p.quick) return false; // pf: the last matching rule decides unless it says quick
  return (anyProto(p.proto) || p.proto === r.proto) && addr(p.src, r.src) && addr(p.dst, r.dst) && port(p.srcPort, r.srcPort) && port(p.dstPort, r.dstPort);
}

function auditRules(rules) {
  const findings = [];

  for (let i = 0; i < rules.length; i++) {
    const r = rules[i];
    if (r.action === 'permit' && isAny(r.src) && isAny(r.dst) && (isAny(r.dstPort) || r.dstPort === 'any') && anyProto(r.proto) && isAny(r.srcPort || 'any') && !r.ctstate && !r.iface && !r.narrowed) {
      findings.push({ severity: 'CRITICAL', rule: i + 1, finding: 'Permit any-to-any (all traffic)', detail: r.raw, category: 'overly-permissive' });
    }

    if (r.action === 'permit' && (isAny(r.src) || isAny(r.dst))) {
      for (const [lo, hi] of r.ctstate && !/new/i.test(r.ctstate) ? [] : portRanges(r.dstPort)) {
        const hit = Object.keys(DANGEROUS_PORTS).map(Number).filter((p) => p >= lo && p <= hi);
        if (!hit.length) continue;
        const dp = hit.map((p) => DANGEROUS_PORTS[p]).sort((a, b) => SEV_ORDER[a.severity.toLowerCase()] - SEV_ORDER[b.severity.toLowerCase()])[0];
        findings.push({
          severity: dp.severity, rule: i + 1,
          finding: `${hit.map((p) => `${DANGEROUS_PORTS[p].service} (${p})`).join(', ')} open to ${isAny(r.src) ? 'any source' : 'any destination'}`,
          detail: `${dp.reason}. ${r.raw}`,
          category: 'dangerous-port'
        });
      }
    }

    if (r.action === 'permit' && isAny(r.src) && isWideSubnet(r.dst)) {
      findings.push({ severity: 'MEDIUM', rule: i + 1, finding: 'Wide destination subnet from any', detail: r.raw, category: 'overly-broad' });
    }
    if (r.action === 'permit' && isWideSubnet(r.src) && isAny(r.dst)) {
      findings.push({ severity: 'MEDIUM', rule: i + 1, finding: 'Wide source subnet to any', detail: r.raw, category: 'overly-broad' });
    }

    if (r.action === 'permit' && !r.log) {
      findings.push({ severity: 'LOW', rule: i + 1, finding: 'Permit without logging', detail: r.raw, category: 'logging-gap' });
    }

    for (let j = 0; j < i; j++) {
      const prev = rules[j];
      if (r.implied || !['permit', 'deny'].includes(prev.action) || !['permit', 'deny'].includes(r.action)) continue;
      if (covers(prev, r) && !(prev.action === r.action && covers(r, prev))) {
        findings.push({ severity: 'MEDIUM', rule: i + 1, finding: `Shadowed by broader rule ${j + 1}`, detail: `This rule: ${r.raw}\nShadowed by: ${prev.raw}`, category: 'shadowed' });
      }
    }
  }

  const hasDefaultDeny = rules.some((r, i) => {
    if (i < rules.length - 3) return false;
    return r.action === 'deny' && isAny(r.src) && isAny(r.dst);
  });
  if (!hasDefaultDeny && rules.length > 0) {
    findings.push({ severity: 'HIGH', rule: rules.length, finding: 'No default deny at end of ruleset', detail: 'Missing explicit deny all rule - implicit deny may not exist or may log differently', category: 'missing-default-deny' });
  }

  return findings.sort((a, b) => {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return (order[a.severity] !== undefined ? order[a.severity] : 4) - (order[b.severity] !== undefined ? order[b.severity] : 4);
  });
}

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
// Keep findings at or above the minimum severity. Uses ?? not || so the valid
// value 0 (critical) is not treated as "missing" - with || a CRITICAL finding
// (order 0) is silently dropped from every CLI run and --severity critical
// collapses to low.
function filterBySeverity(findings, minSev) {
  const minLevel = SEV_ORDER[String(minSev || 'low').toLowerCase()] ?? 3;
  return findings.filter(f => (SEV_ORDER[String(f.severity).toLowerCase()] ?? 4) <= minLevel);
}

function selftest() {
  let passed = 0;

  // 1. Iptables parsing
  const iptRules = parseIptables([
    '-A INPUT -p tcp -s 0.0.0.0/0 -d 0.0.0.0/0 --dport 22 -j ACCEPT',
    '-A INPUT -p tcp --dport 443 -j ACCEPT',
    '-A INPUT -j DROP'
  ]);
  console.assert(iptRules.length === 3, '3 iptables rules');
  console.assert(iptRules[0].action === 'permit', 'ACCEPT -> permit');
  console.assert(iptRules[0].dstPort === '22', 'Port 22');
  console.assert(iptRules[0].proto === 'tcp', 'TCP proto');
  console.assert(iptRules[2].action === 'deny', 'DROP -> deny');
  console.log('  [1] Iptables parsing: PASS');
  passed++;

  // 2. Cisco ACL parsing
  const ciscoRules = parseCiscoACL([
    'access-list 100 permit tcp any any eq 23',
    'access-list 100 permit tcp any host 10.1.1.1 eq 22',
    'access-list 100 deny ip any any log'
  ]);
  console.assert(ciscoRules.length === 3, '3 Cisco rules');
  console.assert(ciscoRules[0].dstPort === '23', 'Telnet port');
  console.assert(ciscoRules[0].action === 'permit', 'Permit');
  console.assert(ciscoRules[1].dst === '10.1.1.1', 'Host dest');
  console.assert(ciscoRules[2].log === true, 'Log flag');
  console.log('  [2] Cisco ACL parsing: PASS');
  passed++;

  // 3. Dangerous port detection
  const findings3 = auditRules(ciscoRules);
  console.assert(findings3.some(f => f.finding.includes('Telnet')), 'Telnet flagged');
  console.assert(findings3.some(f => f.severity === 'CRITICAL'), 'Critical severity');
  console.log('  [3] Dangerous port detection: PASS');
  passed++;

  // 4. Any-to-any detection
  const anyRules = parseGeneric([
    'permit any any any any any',
    'deny any any any any any'
  ]);
  const findings4 = auditRules(anyRules);
  console.assert(findings4.some(f => f.category === 'overly-permissive'), 'Any-to-any flagged');
  console.assert(findings4.some(f => f.severity === 'CRITICAL'), 'Critical for any-to-any');
  console.log('  [4] Any-to-any detection: PASS');
  passed++;

  // 5. Missing default deny
  const noDenyRules = parseIptables([
    '-A INPUT -p tcp --dport 80 -j ACCEPT',
    '-A INPUT -p tcp --dport 443 -j ACCEPT'
  ]);
  const findings5 = auditRules(noDenyRules);
  console.assert(findings5.some(f => f.category === 'missing-default-deny'), 'Missing deny flagged');
  console.log('  [5] Missing default deny detection: PASS');
  passed++;

  // 6. Default deny present (no finding)
  const withDeny = parseIptables([
    '-A INPUT -p tcp --dport 80 -j ACCEPT',
    '-A INPUT -s 0.0.0.0/0 -d 0.0.0.0/0 -j DROP'
  ]);
  const findings6 = auditRules(withDeny);
  console.assert(!findings6.some(f => f.category === 'missing-default-deny'), 'Deny present not flagged');
  console.log('  [6] Default deny recognition: PASS');
  passed++;

  // 7. Shadowed rule detection
  const shadowRules = parseGeneric([
    'permit any any any any any',
    'permit tcp 10.1.1.0/24 any 10.2.2.0/24 443'
  ]);
  const findings7 = auditRules(shadowRules);
  console.assert(findings7.some(f => f.category === 'shadowed'), 'Shadowed rule flagged');
  console.log('  [7] Shadowed rule detection: PASS');
  passed++;

  // 8. Logging gap detection
  const noLogRules = parseIptables([
    '-A INPUT -p tcp --dport 80 -j ACCEPT',
    '-A INPUT -j DROP'
  ]);
  const findings8 = auditRules(noLogRules);
  console.assert(findings8.some(f => f.category === 'logging-gap'), 'Logging gap flagged');
  console.log('  [8] Logging gap detection: PASS');
  passed++;

  // 9. Multiple dangerous ports in one ruleset
  const multiDanger = parseCiscoACL([
    'permit tcp any any eq 445',
    'permit tcp any any eq 3389',
    'permit tcp any any eq 6379',
    'deny ip any any'
  ]);
  const findings9 = auditRules(multiDanger);
  const dangerFindings = findings9.filter(f => f.category === 'dangerous-port');
  console.assert(dangerFindings.length >= 3, 'At least 3 dangerous ports');
  console.assert(dangerFindings.some(f => f.finding.includes('SMB')), 'SMB flagged');
  console.assert(dangerFindings.some(f => f.finding.includes('RDP')), 'RDP flagged');
  console.assert(dangerFindings.some(f => f.finding.includes('Redis')), 'Redis flagged');
  console.log('  [9] Multiple dangerous port detection: PASS');
  passed++;

  // 10. Finding severity ordering
  console.assert(findings9[0].severity === 'CRITICAL', 'Critical first');
  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  let ordered = true;
  for (let i = 1; i < findings9.length; i++) {
    if ((sevOrder[findings9[i].severity] ?? 4) < (sevOrder[findings9[i - 1].severity] ?? 4)) {
      ordered = false;
      break;
    }
  }
  console.assert(ordered, 'Findings sorted by severity');
  console.log('  [10] Finding severity ordering: PASS');
  passed++;

  // 11. nftables: base-chain `policy drop` recognised as default-deny (clean).
  //     Fixture is the common nftables default-deny shape: policy drop + conntrack + lo + inbound ssh.
  const nftClean = parseNftables([
    'table inet filter {',
    '  chain input {',
    '    type filter hook input priority 0; policy drop;',
    '    ct state established,related accept',
    '    iif "lo" accept',
    '    tcp dport 22 accept',
    '  }',
    '}'
  ]);
  const f11 = auditRules(nftClean);
  console.assert(!f11.some(f => f.category === 'missing-default-deny'), 'nft policy drop -> no missing-default-deny');
  console.assert(!f11.some(f => f.category === 'overly-permissive'), 'nft conntrack/lo accept NOT flagged any-to-any');
  console.assert(!f11.some(f => f.category === 'shadowed'), 'nft conntrack accept does not shadow dport rule');
  console.assert(nftClean.some(r => r.dstPort === '22' && r.action === 'permit'), 'nft dport 22 parsed');
  console.log('  [11] nftables default-deny (policy drop) + conntrack FP guard: PASS');
  passed++;

  // 12. nftables: base-chain `policy accept` flagged + telnet-from-any dangerous.
  const nftDirty = parseNftables([
    'table inet filter {',
    '  chain input {',
    '    type filter hook input priority 0; policy accept;',
    '    tcp dport 23 accept',
    '  }',
    '}'
  ]);
  const f12 = auditRules(nftDirty);
  console.assert(f12.some(f => f.category === 'missing-default-deny'), 'nft policy accept -> missing-default-deny');
  console.assert(f12.some(f => f.finding.includes('Telnet')), 'nft telnet-from-any flagged');
  console.log('  [12] nftables policy accept + dangerous port: PASS');
  passed++;

  // 13. nftables: a dangerous port INSIDE a dport set is caught (set expansion).
  const nftSet = parseNftables([
    'table inet filter {',
    '  chain input {',
    '    type filter hook input priority 0; policy drop;',
    '    tcp dport { 80, 443, 3389 } accept',
    '  }',
    '}'
  ]);
  const f13 = auditRules(nftSet);
  console.assert(f13.some(f => f.finding.includes('RDP')), 'nft RDP inside dport set flagged');
  console.assert(!f13.some(f => f.category === 'missing-default-deny'), 'nft set-fixture still default-deny');
  console.log('  [13] nftables dport-set expansion: PASS');
  passed++;

  // 14. pf: leading unrestricted `block in all` recognised as default-deny (clean).
  //     Fixture is the standard pf header shape (set skip on lo + block + pass quick).
  const pfClean = parsePf([
    'set skip on lo',
    'block in all',
    'pass in quick proto tcp from any to any port ssh',
    'pass out quick proto tcp to any port https'
  ]);
  const f14 = auditRules(pfClean);
  console.assert(!f14.some(f => f.category === 'missing-default-deny'), 'pf block all -> no missing-default-deny');
  console.assert(pfClean.some(r => r.dstPort === '22'), 'pf `port ssh` resolved to 22');
  console.log('  [14] pf default-deny (block all) + named-port resolve: PASS');
  passed++;

  // 15. pf: no block-all -> missing-default-deny; telnet exposure flagged.
  const pfDirty = parsePf([
    'pass in proto tcp from any to any port telnet',
    'pass in proto tcp from any to any port https'
  ]);
  const f15 = auditRules(pfDirty);
  console.assert(f15.some(f => f.category === 'missing-default-deny'), 'pf no block-all -> missing-default-deny');
  console.assert(f15.some(f => f.finding.includes('Telnet')), 'pf telnet exposure flagged');
  console.log('  [15] pf missing default-deny + dangerous port: PASS');
  passed++;

  // 16. pf: a RESTRICTED block is NOT mistaken for a default-deny (negative control).
  const pfRestricted = parsePf([
    'block in quick proto tcp from 192.0.2.0/24 to any',
    'pass in proto tcp from any to any port https'
  ]);
  const f16 = auditRules(pfRestricted);
  console.assert(f16.some(f => f.category === 'missing-default-deny'), 'pf restricted block is not a default-deny');
  console.log('  [16] pf restricted-block not mistaken for default-deny: PASS');
  passed++;

  // 17. iptables conntrack regression: an ESTABLISHED,RELATED accept is NOT any-to-any.
  const iptCt = parseIptables([
    '-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT',
    '-A INPUT -i lo -j ACCEPT',
    '-A INPUT -p tcp --dport 22 -j ACCEPT',
    '-A INPUT -j DROP'
  ]);
  const f17 = auditRules(iptCt);
  console.assert(!f17.some(f => f.category === 'overly-permissive'), 'iptables conntrack accept NOT flagged any-to-any');
  console.assert(!f17.some(f => f.category === 'shadowed'), 'iptables conntrack/lo accept does not shadow dport 22');
  console.log('  [17] iptables conntrack/lo FP guard: PASS');
  passed++;

  // 18. Severity filter must KEEP critical findings (valid-zero guard).
  //     A critical has order 0; with `|| 4` it was mis-ranked 4 and dropped from
  //     every CLI run, and `--severity critical` collapsed to low via `|| 3`.
  const sample = [
    { severity: 'CRITICAL', finding: 'c', category: 'x' },
    { severity: 'HIGH', finding: 'h', category: 'x' },
    { severity: 'LOW', finding: 'l', category: 'x' },
  ];
  const atLow = filterBySeverity(sample, 'low');
  console.assert(atLow.length === 3, 'low filter keeps all 3 incl critical');
  console.assert(atLow.some(f => f.severity === 'CRITICAL'), 'critical survives low filter');
  const atCrit = filterBySeverity(sample, 'critical');
  console.assert(atCrit.length === 1 && atCrit[0].severity === 'CRITICAL', 'critical filter keeps only critical');
  const atHigh = filterBySeverity(sample, 'high');
  console.assert(atHigh.length === 2 && !atHigh.some(f => f.severity === 'LOW'), 'high filter drops low, keeps critical+high');
  console.log('  [18] severity-filter valid-zero guard (critical not dropped): PASS');
  passed++;

  const seen = (rules) => auditRules(rules).map((f) => `${f.rule}:${f.finding}`).join('|');
  console.assert(/1:Permit any-to-any/.test(seen(parseCiscoACL(['access-list 1 permit ip any any']))), 'permit ip any any');
  console.assert(/Telnet \(23\)/.test(seen(parseCiscoACL(['access-list O extended permit tcp any any eq telnet']))) && /RDP/.test(seen(parseIptables(['-A INPUT -p tcp -m multiport --dports 22,3389 -j ACCEPT']))), 'named ports, ASA lines, port lists');
  console.assert(!/No default deny/.test(seen(parseIptables([':INPUT DROP [0:0]', '-A INPUT -p tcp --dport 80 -j ACCEPT']))), 'chain policy DROP is a default deny');
  console.assert(/2:Shadowed/.test(seen(parseCiscoACL(['permit tcp 10.0.0.0 0.255.255.255 any', 'permit tcp 10.1.0.0 0.0.255.255 any eq 80']))), 'narrower network behind a wider one');
  console.assert(/Redis/.test(seen(parsePf(['p = "{ 80 6379 }"', 'pass in proto tcp from any to any port $p']))), 'pf macros and lists with blanks');
  console.log(`\nSELFTEST OK (${passed} checks passed)`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(USAGE);
    process.exit(0);
  }
  if (args.includes('--selftest')) { selftest(); process.exit(0); }

  const getArg = (flag) => { const i = args.indexOf(flag); return i !== -1 && args[i + 1] ? args[i + 1] : null; };
  const file = args.find(a => !a.startsWith('--') && a !== getArg('--output') && a !== getArg('--format') && a !== getArg('--severity'));
  if (!file) { console.error('Error: rules file required'); process.exit(1); }
  if (!fs.existsSync(file)) { console.error(`File not found: ${file}`); process.exit(1); }

  const text = fs.readFileSync(file, 'utf8');
  const lines = text.split('\n');
  let format = getArg('--format');

  if (!format) {
    if (lines.some(l => l.trim().startsWith('-A '))) format = 'iptables';
    else if (lines.some(l => l.match(/^access-list/i))) format = 'cisco-acl';
    else if (lines.some(l => /^\s*(table\s+(inet|ip6?|bridge|arp|netdev)\b|chain\s)/.test(l)) &&
             lines.some(l => /\b(hook|policy|dport|ct state|iifname)\b/.test(l))) format = 'nftables';
    else if (lines.some(l => /^\s*(block|pass)\b/.test(l)) &&
             lines.some(l => /\b(quick|scrub|set skip|all)\b/.test(l) || /^\s*(block|pass)\s+(in|out)\b/.test(l))) format = 'pf';
    else format = 'generic';
  }

  let rules;
  switch (format) {
    case 'iptables': rules = parseIptables(lines); break;
    case 'cisco-acl': rules = parseCiscoACL(lines); break;
    case 'nftables': rules = parseNftables(lines); break;
    case 'pf': rules = parsePf(lines); break;
    default: rules = parseGeneric(lines);
  }

  const findings = auditRules(rules);
  const minSev = getArg('--severity') || 'low';
  const filtered = filterBySeverity(findings, minSev);

  let output;
  if (args.includes('--json')) {
    output = JSON.stringify({ rules: rules.length, findings: filtered }, null, 2);
  } else {
    const lines = [];
    if (!args.includes('--findings-only')) {
      lines.push(`Firewall Rule Audit (${format})`);
      lines.push('='.repeat(60));
      lines.push(`Rules parsed: ${rules.length}`);
      lines.push(`Findings: ${filtered.length}`);
      lines.push('');
    }
    if (filtered.length === 0) {
      lines.push('No findings at this severity level.');
    } else {
      for (const f of filtered) {
        const icon = f.severity === 'CRITICAL' ? '[!!!]' : f.severity === 'HIGH' ? '[!!]' : f.severity === 'MEDIUM' ? '[!]' : '[i]';
        lines.push(`${icon} ${f.severity.padEnd(9)} Rule ${f.rule}: ${f.finding}`);
        lines.push(`   ${f.detail.split('\n')[0].substring(0, 100)}`);
      }
    }
    const crit = filtered.filter(f => f.severity === 'CRITICAL').length;
    const high = filtered.filter(f => f.severity === 'HIGH').length;
    lines.push(`\nSummary: ${crit} critical, ${high} high, ${filtered.length} total findings from ${rules.length} rules`);
    output = lines.join('\n');
  }

  const outFile = getArg('--output');
  if (outFile) {
    fs.writeFileSync(outFile, output + '\n', 'utf8');
    console.error(`Audit written to ${outFile}`);
  } else {
    console.log(output);
  }
}

main();
