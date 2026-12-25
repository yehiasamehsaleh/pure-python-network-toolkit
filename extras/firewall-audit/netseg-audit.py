#!/usr/bin/env python3
"""netseg-audit.py - network segmentation configuration auditor (stdlib only).

Scans firewall rules, ACLs, security groups and network configs for
segmentation violations that let an attacker move laterally, and maps every
finding to MITRE ATT&CK (primary tactic TA0008 Lateral Movement).

Formats (a directory walk picks these up; an explicit file path is sniffed by content):
  .tf .hcl           Terraform: aws_security_group(_rule), aws_vpc_security_group_*_rule,
                     aws_network_acl(_rule/_association), aws_vpc, aws_subnet, aws_route(_table),
                     aws_route_table_association, aws_internet_gateway, aws_ec2_transit_gateway,
                     terraform-aws-modules/security-group inputs, azurerm_network_security_group,
                     azurerm_network_security_rule, azurerm_virtual_network/_subnet,
                     google_compute_firewall. var.* / local.* defaults are resolved.
  .yaml .yml .json   CloudFormation, Kubernetes NetworkPolicy, AWS CLI describe-security-groups
                     (wrapped, bare object, list or NDJSON), Azure NSG (ARM template incl.
                     // and /* */ comments, or az CLI), GCP firewall (gcloud JSON), generic
                     zone/rule policies incl. Ansible ufw tasks, switch-port inventories
  .conf .acl .rules  iptables-save or iptables commands (also rules.v4 / rules.v6, ufw
                     user.rules), nftables, OpenBSD pf, Cisco IOS / ASA ACLs and switch config

Severity: --list-rules shows each rule's highest severity; exposure findings are critical
when the source is the internet and high when it is a broad internal range or segment.
Limits (reported, never silent): Terraform dynamic blocks are not expanded (warning), an
unclosed HCL block or unparsable file is a warning, and a rule missing its required
protocol is treated as unknown rather than "all traffic". Cisco ACLs carry an implicit deny,
so SEG-NO-DEFAULT-DENY is not raised for them. Calico/Cilium policies are not parsed.

Usage:
  python netseg-audit.py <file-or-dir> [...]
  python netseg-audit.py --json <file-or-dir>
  python netseg-audit.py --severity critical,high <file-or-dir>
  python netseg-audit.py --list-rules [--json]
  python netseg-audit.py --selftest

Exit codes: 0 no findings, 1 findings reported, 2 usage error.
"""
import argparse
import bisect
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time

VERSION = '1.0.0'
SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SCAN_EXTS = {'.tf', '.hcl', '.yaml', '.yml', '.json', '.conf', '.acl', '.rules'}
SCAN_NAMES = {'rules.v4', 'rules.v6'}
SKIP_DIRS = {'.git', '.hg', '.svn', 'node_modules', '.terraform', '__pycache__',
             '.venv', 'venv', '.tox', 'dist', 'build'}
MAX_BYTES = 10 * 1024 * 1024

DB_PORTS = {1433: 'mssql', 1521: 'oracle', 3306: 'mysql', 5432: 'postgres',
            5984: 'couchdb', 6379: 'redis', 8086: 'influxdb', 9042: 'cassandra',
            9200: 'elasticsearch', 11211: 'memcached', 26257: 'cockroachdb',
            27017: 'mongodb', 50000: 'db2'}
ADMIN_PORTS = {22: 'ssh', 23: 'telnet', 3389: 'rdp', 5900: 'vnc', 5985: 'winrm',
               5986: 'winrm-https'}
LATERAL_PORTS = {135: 'msrpc', 139: 'netbios-ssn', 445: 'smb', 5985: 'winrm',
                 5986: 'winrm-https'}
BCAST_PORTS = {137: 'netbios-ns', 138: 'netbios-dgm', 1900: 'ssdp', 5353: 'mdns',
               5355: 'llmnr'}
DNS_PORTS = {53: 'dns'}
PORT_TECH = {22: 'T1021.004', 23: 'T1021', 3389: 'T1021.001', 5900: 'T1021.005',
             5985: 'T1021.006', 5986: 'T1021.006', 445: 'T1021.002', 139: 'T1021.002',
             135: 'T1021.003'}
SERVICE_NAMES = {
    'ssh': 22, 'telnet': 23, 'smtp': 25, 'domain': 53, 'dns': 53, 'http': 80, 'www': 80,
    'https': 443, 'msrpc': 135, 'epmap': 135, 'loc-srv': 135, 'netbios-ns': 137,
    'netbios-dgm': 138, 'netbios-ssn': 139, 'netbios-ss': 139, 'microsoft-ds': 445,
    'smb': 445, 'ms-sql-s': 1433, 'mssql': 1433, 'sqlnet': 1521, 'oracle': 1521,
    'mysql': 3306, 'ms-wbt-server': 3389, 'rdp': 3389, 'postgresql': 5432,
    'postgres': 5432, 'mdns': 5353, 'llmnr': 5355, 'ssdp': 1900, 'vnc': 5900,
    'wsman': 5985, 'winrm': 5985, 'wsmans': 5986, 'redis': 6379, 'mongodb': 27017,
    'ntp': 123, 'snmp': 161, 'ldap': 389, 'ldaps': 636, 'kerberos': 88, 'bootps': 67,
    'bootpc': 68, 'tftp': 69, 'ftp': 21,
}

TACTIC_IDS = {'Lateral Movement': 'TA0008', 'Initial Access': 'TA0001',
              'Persistence': 'TA0003', 'Discovery': 'TA0007',
              'Command and Control': 'TA0011', 'Exfiltration': 'TA0010',
              'Defense Evasion': 'TA0005', 'Credential Access': 'TA0006',
              'Collection': 'TA0009'}
# ATT&CK Enterprise technique ids (stable since v8+; names per v15/v16).
TECH = {
    'T1021': ('Remote Services', 'Lateral Movement'),
    'T1021.001': ('Remote Services: Remote Desktop Protocol', 'Lateral Movement'),
    'T1021.002': ('Remote Services: SMB/Windows Admin Shares', 'Lateral Movement'),
    'T1021.003': ('Remote Services: Distributed Component Object Model', 'Lateral Movement'),
    'T1021.004': ('Remote Services: SSH', 'Lateral Movement'),
    'T1021.005': ('Remote Services: VNC', 'Lateral Movement'),
    'T1021.006': ('Remote Services: Windows Remote Management', 'Lateral Movement'),
    'T1210': ('Exploitation of Remote Services', 'Lateral Movement'),
    'T1570': ('Lateral Tool Transfer', 'Lateral Movement'),
    'T1190': ('Exploit Public-Facing Application', 'Initial Access'),
    'T1133': ('External Remote Services', 'Initial Access, Persistence'),
    'T1046': ('Network Service Discovery', 'Discovery'),
    'T1018': ('Remote System Discovery', 'Discovery'),
    'T1095': ('Non-Application Layer Protocol', 'Command and Control'),
    'T1071.004': ('Application Layer Protocol: DNS', 'Command and Control'),
    'T1572': ('Protocol Tunneling', 'Command and Control'),
    'T1048': ('Exfiltration Over Alternative Protocol', 'Exfiltration'),
    'T1041': ('Exfiltration Over C2 Channel', 'Exfiltration'),
    'T1599': ('Network Boundary Bridging', 'Defense Evasion'),
    'T1557.001': ('Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay',
                  'Credential Access, Collection'),
    'T1557.002': ('Adversary-in-the-Middle: ARP Cache Poisoning',
                  'Credential Access, Collection'),
    'T1110': ('Brute Force', 'Credential Access'),
}


def _r(sev, title, tech, fix):
    return {'sev': sev, 'title': title, 'tech': tech, 'fix': fix}


RULES = {
    'SEG-ANY-ANY': _r('critical', 'Allow any-to-any rule (no segmentation)',
                      ['T1021', 'T1210', 'T1046'],
                      'Replace with explicit source/destination/service allow-lists and end with deny-all.'),
    'SEG-FLAT-NETWORK': _r('high', 'Flat network: all hosts share one subnet/VLAN',
                           ['T1210', 'T1021', 'T1557.002'],
                           'Split workloads into tiered subnets/VLANs (web/app/data/mgmt) filtered from each other.'),
    'SEG-DB-EXPOSED': _r('critical', 'Database port reachable from the internet or a broad range',
                         ['T1190', 'T1210'],
                         'Allow database ports only from the application tier (security-group reference or /32s).'),
    'SEG-MGMT-NOT-ISOLATED': _r('high', 'Management interface reachable from user networks',
                                ['T1021'],
                                'Allow SSH/RDP/WinRM only from a management subnet, bastion or PAW.'),
    'SEG-NO-EGRESS-FILTER': _r('medium', 'No outbound filtering (all egress allowed)',
                               ['T1041', 'T1048', 'T1572'],
                               'Default-deny egress; allow only required destinations (proxy, resolvers, mirrors).'),
    'SEG-CROSS-ZONE-ALLOW': _r('high', 'Broad allow between security zones (DMZ to internal)',
                               ['T1210', 'T1021', 'T1570'],
                               'Permit only specific DMZ-to-internal flows (one service, named hosts); deny the rest.'),
    'SEG-WIDE-CIDR': _r('medium', 'Overly broad CIDR (/16 or wider) in an allow rule',
                        ['T1046', 'T1021', 'T1210'],
                        'Narrow to the specific subnets or hosts (or security-group references) that need access.'),
    'SEG-PROD-DEV-MIXED': _r('high', 'Production and non-production share a network segment',
                             ['T1210', 'T1021', 'T1570'],
                             'Put prod and dev/test in separate VPCs/VNets/VLANs and deny traffic between them.'),
    'SEG-INTERNET-TO-INTERNAL': _r('critical', 'Internet reaches the internal network directly (no DMZ)',
                                   ['T1190', 'T1133', 'T1210'],
                                   'Terminate inbound traffic in a DMZ or reverse proxy; never forward it to internal hosts.'),
    'SEG-NO-DEFAULT-DENY': _r('high', 'Firewall has no explicit default-deny',
                              ['T1021', 'T1210', 'T1046'],
                              'Set the default policy to drop/deny or add a final deny-all rule.'),
    'SEG-MULTICAST-ENABLED': _r('medium', 'Multicast/broadcast forwarded across segments',
                                ['T1557.001', 'T1018'],
                                'Do not route multicast or directed broadcast between segments; block LLMNR/NBT-NS/mDNS/SSDP at segment edges.'),
    'SEG-VLAN-HOPPING': _r('high', 'Trunk or native VLAN not hardened (VLAN hopping)',
                           ['T1599'],
                           'Force access mode on edge ports, disable DTP (nonegotiate), use an unused native VLAN, prune trunk VLANs.'),
    'SEG-ADMIN-PORT-OPEN': _r('critical', 'Admin port (SSH/RDP/WinRM/Telnet/VNC) open broadly',
                              ['T1133', 'T1021', 'T1110'],
                              'Restrict admin ports to a bastion, VPN or management CIDR; prefer brokered access (SSM/IAP).'),
    'SEG-ICMP-UNRESTRICTED': _r('low', 'ICMP allowed without type restriction across zones',
                                ['T1018', 'T1095'],
                                'Allow only the ICMP types you need (echo-reply, unreachable, frag-needed) from specific sources.'),
    'SEG-DNS-UNRESTRICTED': _r('medium', 'DNS (53) open to any destination (exfiltration channel)',
                               ['T1071.004', 'T1048', 'T1572'],
                               'Allow DNS only to designated internal resolvers; block direct outbound 53.'),
    'SEG-JUMP-HOST-MISSING': _r('high', 'Direct admin access to a secure zone without a jump host',
                                ['T1021'],
                                'Route admin access to secure zones through a bastion/jump host and allow admin ports only from it.'),
    'SEG-LATERAL-PORTS': _r('high', 'Lateral-movement ports (SMB/RPC/NetBIOS/WinRM) open broadly',
                            ['T1021.002', 'T1021.003', 'T1021.006', 'T1210', 'T1570'],
                            'Block SMB/RPC/NetBIOS/WinRM from broad ranges and between workstations; allow only from admin hosts.'),
    'SEG-PUBLIC-SUBNET-IGW': _r('high', 'Public subnet routed to an internet gateway with no custom NACL',
                                ['T1190', 'T1133', 'T1210'],
                                'Associate a restrictive network ACL with public subnets (subnet-level defense in depth).'),
}
# Port/protocol-specific findings folded into a broader finding raised on the same rule
# (reported in the finding's "subsumes" list). Zone-crossing findings (CROSS-ZONE,
# INTERNET-TO-INTERNAL, PROD-DEV) are never folded: they say WHERE the hole leads.
SUBSUMED_BY = {
    'SEG-ANY-ANY': {'SEG-DB-EXPOSED', 'SEG-ADMIN-PORT-OPEN', 'SEG-LATERAL-PORTS',
                    'SEG-MGMT-NOT-ISOLATED', 'SEG-JUMP-HOST-MISSING', 'SEG-ICMP-UNRESTRICTED',
                    'SEG-DNS-UNRESTRICTED', 'SEG-WIDE-CIDR', 'SEG-MULTICAST-ENABLED',
                    'SEG-NO-EGRESS-FILTER'},
    'SEG-NO-EGRESS-FILTER': {'SEG-DNS-UNRESTRICTED', 'SEG-ICMP-UNRESTRICTED'},
}

# ---------------------------------------------------------------- labels / zones
_W = r'(?<![a-z0-9])(?:%s)(?![a-z0-9])'


def _z(words):
    return re.compile(_W % words)


Z_USER = _z(r'users?|workstations?|desktops?|laptops?|corp|corporate|office|employees?|staff|'
            r'clients?|guests?|wifi|wi fi|wlan|wireless|endpoints?|byod|vdi|helpdesk|lan')
Z_INET = _z(r'internet|untrust|untrusted|outside|wan|world|external|ext|ppp')
Z_DMZ = _z(r'dmz|perimeter|edge|screened')
Z_INTERNAL = _z(r'internal|intranet|inside|trust|trusted|private|backend|back end|core|lan|corp|'
                r'app tier|data|db|database|datastore|mgmt|management|secure|restricted|pci|cde|'
                r'vault|tier 0|domain controllers?|servers?|virtual network|vnet')
Z_INTERNAL_STRICT = _z(r'internal|intranet|private|backend|back end|core|db|database|datastore|'
                       r'rds|redis|mongo|mongodb|mysql|postgres|postgresql|mssql|mgmt|management|'
                       r'trusted|restricted|pci|cde|vault|ldap|domain controllers?')
Z_SECURE = _z(r'mgmt|management|oob|out of band|ipmi|bmc|ilo|idrac|db|database|datastore|pci|'
              r'cde|restricted|secure|secrets?|vault|tier 0|domain controllers?|hsm|payments?|finance')
Z_JUMP = _z(r'bastion|jump|jumphost|jumpbox|jumpserver|jump host|jump box|jump server|paw|'
            r'privileged access|pam|ssm')
Z_PROD = _z(r'prod|production|prd|live')
Z_NONPROD = _z(r'dev|devel|development|test|testing|tst|staging|stage|stg|qa|uat|sandbox|sbx|'
               r'nonprod|preprod|lab')
Z_FROM_USER = re.compile(r'(?<![a-z0-9])from (?:the )?(?:%s)(?![a-z0-9])' % (
    r'users?|workstations?|desktops?|laptops?|corp|corporate|office|employees?|staff|clients?|'
    r'guests?|wifi|wlan|wireless|endpoints?|vdi|lan'))


def norm_label(*parts):
    """Lower-case, split camelCase/digits, collapse punctuation; 'non-prod' -> 'nonprod'."""
    s = ' '.join(str(p) for p in parts if p not in (None, ''))
    s = re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', s).lower()
    s = re.sub(r'([a-z])(\d)', r'\1 \2', s)
    s = re.sub(r'[^a-z0-9]+', ' ', s)
    s = re.sub(r'(?<![a-z0-9])non ?prod(?:uction)?(?![a-z0-9])', 'nonprod', s)
    s = re.sub(r'(?<![a-z0-9])pre ?prod(?:uction)?(?![a-z0-9])', 'preprod', s)
    return ' ' + s.strip() + ' '


# ---------------------------------------------------------------- addresses / ports
ANY_TOKENS = {'any', '*', 'all', '0.0.0.0/0', '::/0', '0.0.0.0', 'any4', 'any6', '0/0',
              'internet', '0.0.0.0/0.0.0.0', 'any-ipv4', 'any-ipv6'}


def to_net(tok):
    t = str(tok).strip().strip('"\'')
    if not t or not re.match(r'^[0-9a-fA-F:.]+(/\d{1,3})?$', t) or ('.' not in t and ':' not in t):
        return None
    try:
        return ipaddress.ip_network(t, strict=False)
    except ValueError:
        return None


def is_any_tok(tok):
    t = str(tok).strip().strip('"\'').lower()
    if t in ANY_TOKENS:
        return True
    n = to_net(t)
    return n is not None and n.prefixlen == 0


def is_wide_net(n):
    return n is not None and ((n.version == 4 and 1 <= n.prefixlen <= 16)
                              or (n.version == 6 and 1 <= n.prefixlen <= 48))


def norm_proto(p):
    s = str(p if p is not None else 'any').strip().strip('"\'').lower()
    s = {'-1': 'any', 'all': 'any', '*': 'any', 'ip': 'any', 'ipv4': 'any', 'ipv6': 'any',
         '': 'any', 'any': 'any', '6': 'tcp', '17': 'udp', '1': 'icmp', '58': 'icmpv6',
         'ipv6-icmp': 'icmpv6', 'icmp6': 'icmpv6', 'ipv6icmp': 'icmpv6', '2': 'igmp',
         '103': 'pim'}.get(s, s)
    return s


def _port_piece(piece):
    piece = piece.strip().strip('"\'').lower()
    if piece in ('', '*', 'any', 'all', '-1', '0-65535', '1-65535', '0:65535', '1:65535'):
        return None
    m = re.fullmatch(r'(\d+)\s*[-:]\s*(\d+)', piece)
    if m:
        lo, hi = sorted((int(m.group(1)), int(m.group(2))))
        return (lo, hi)
    if piece.isdigit():
        return (int(piece), int(piece))
    if piece in SERVICE_NAMES:
        return (SERVICE_NAMES[piece], SERVICE_NAMES[piece])
    return 'unknown'


def port_ranges(spec):
    """None = every port; [] = unknown/unresolved; else list of (lo, hi)."""
    if spec is None:
        return None
    items = spec if isinstance(spec, (list, tuple)) else [spec]
    out = []
    for it in items:
        if isinstance(it, bool):
            continue
        if isinstance(it, int):
            if it < 0:
                return None
            out.append((it, it))
            continue
        for piece in re.split(r'[,\s]+', str(it).strip()) if str(it).strip() else ['']:
            r = _port_piece(piece)
            if r is None:
                return None
            if r != 'unknown':
                out.append(r)
    for lo, hi in out:
        if lo <= 1 and hi >= 65535:
            return None
    return out


def ports_from_to(lo, hi):
    try:
        lo, hi = int(lo), int(hi)
    except (TypeError, ValueError):
        return []
    if lo < 0 or hi < 0:
        return None
    lo, hi = min(lo, hi), max(lo, hi)
    if lo <= 1 and hi >= 65535:
        return None
    return [(lo, hi)]


def port_hits(rule, portmap, protos=('tcp', 'any')):
    if rule.protocol not in protos:
        return []
    if rule.ports is None:
        return sorted(portmap)
    return sorted(p for p in portmap if any(lo <= p <= hi for lo, hi in rule.ports))


def port_span(rule):
    if rule.ports is None:
        return 65535
    return sum(hi - lo + 1 for lo, hi in rule.ports)


def fmt_ports(rule):
    if rule.ports is None:
        return 'all ports'
    return ','.join(str(lo) if lo == hi else '%d-%d' % (lo, hi) for lo, hi in rule.ports) or '?'


class FwRule(object):
    """One normalized allow/deny rule from any input format."""

    def __init__(self, file, line, kind, action='allow', direction='ingress', protocol='any',
                 ports=None, src=None, dst=None, src_labels='', dst_labels='', ctx_labels='',
                 implicit_dst=False, desc='', raw='', any_is_internet=False,
                 icmp_restricted=False, flags=()):
        self.file, self.line, self.kind = file, line, kind
        self.action, self.direction = action, direction
        self.protocol, self.ports = norm_proto(protocol), ports
        self.src = [str(x) for x in (src if src is not None else ['any'])]
        self.dst = [str(x) for x in (dst if dst is not None else ([] if implicit_dst else ['any']))]
        self.src_labels, self.dst_labels, self.ctx_labels = src_labels, dst_labels, ctx_labels
        self.implicit_dst, self.desc, self.raw = implicit_dst, str(desc or ''), raw
        self.any_is_internet, self.icmp_restricted = any_is_internet, icmp_restricted
        self.flags = set(flags)


def make_finding(rid, file, line, msg, evidence='', severity=None, extra_tech=()):
    meta = RULES[rid]
    techs = list(dict.fromkeys(list(extra_tech) + meta['tech']))
    return {
        'rule': rid, 'severity': severity or meta['sev'], 'title': meta['title'],
        'file': file, 'line': int(line or 1), 'message': msg,
        'evidence': ' '.join(str(evidence).split())[:200],
        'attack': {'tactic': 'TA0008 Lateral Movement',
                   'techniques': [{'id': t, 'name': TECH[t][0], 'tactics': TECH[t][1]}
                                  for t in techs]},
        'remediation': meta['fix'],
    }


class Ctx(object):
    """Accumulates rules, inventory and findings across every scanned file."""

    def __init__(self):
        self.findings, self.rules, self.warnings, self.skipped = [], [], [], []
        self.vpcs, self.subnets = {}, []
        self.igws, self.public_rts, self.nacl_subnets = set(), set(), set()
        self.rt_assoc = []
        self.nsgs = {}
        self.k8s = {}
        self.tfscopes = {}
        self.files = 0

    def add(self, rid, file, line, msg, evidence='', severity=None, extra_tech=()):
        self.findings.append(make_finding(rid, file, line, msg, evidence, severity, extra_tech))


# ---------------------------------------------------------------- tree types shared by parsers
class HDict(dict):
    """dict with the source line of the mapping and of each key (klines)."""
    line = 0

    def __init__(self, *a, **k):
        dict.__init__(self, *a, **k)
        self.klines = {}


class HList(list):
    line = 0


class Ref(str):
    """An unquoted expression: Terraform reference / function call, CFN intrinsic, YAML alias."""


def flat(v):
    """Yield every scalar inside nested lists/dicts (dict values only)."""
    if isinstance(v, (list, tuple)):
        for x in v:
            for y in flat(x):
                yield y
    elif isinstance(v, dict):
        for x in v.values():
            for y in flat(x):
                yield y
    elif v is not None:
        yield v


def _unescape(s):
    return re.sub(r'\\(.)', lambda m: {'n': '\n', 't': '\t'}.get(m.group(1), m.group(1)), s)


def _atom(raw):
    if re.fullmatch(r'-?\d+', raw):
        return int(raw)
    if re.fullmatch(r'-?\d+\.\d+', raw):
        return float(raw)
    if raw in ('true', 'false'):
        return raw == 'true'
    if raw == 'null':
        return None
    return Ref(raw)


# ---------------------------------------------------------------- HCL (Terraform) parser
class HBlock(object):
    __slots__ = ('type', 'labels', 'attrs', 'alines', 'blocks', 'line')

    def __init__(self, btype, labels, line):
        self.type, self.labels, self.line = btype, labels, line
        self.attrs, self.alines, self.blocks = {}, {}, []

    def sub(self, name):
        return [b for b in self.blocks if b.type == name]

    def get(self, name, default=None):
        return self.attrs.get(name, default)


_IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_\-]*')
_FOR = re.compile(r'[\[{]\s*for\s')


class HclParser(object):
    def __init__(self, text):
        self.s, self.n, self.i = text, len(text), 0
        self.nl = [m.start() for m in re.finditer('\n', text)]
        self.errors = []

    def lineno(self, pos):
        return bisect.bisect_left(self.nl, pos) + 1

    def ws(self, newlines=True):
        s, n = self.s, self.n
        while self.i < n:
            c = s[self.i]
            if c in ' \t\r' or (newlines and c == '\n'):
                self.i += 1
            elif c == '#' or s.startswith('//', self.i):
                j = s.find('\n', self.i)
                self.i = n if j < 0 else j
            elif s.startswith('/*', self.i):
                j = s.find('*/', self.i + 2)
                self.i = n if j < 0 else j + 2
            else:
                break

    def scan_str(self, pos):
        """pos is at an opening quote; return the index just past the closing quote."""
        s, n = self.s, self.n
        i, depth = pos + 1, 0
        while i < n:
            c = s[i]
            if c == '\\':
                i += 2
                continue
            if depth == 0 and c == '"':
                return i + 1
            if c in '$%' and s.startswith('{', i + 1):
                depth += 1
                i += 2
                continue
            if depth:
                if c == '{':
                    depth += 1
                elif c == '}':
                    depth -= 1
                elif c == '"':
                    i = self.scan_str(i)
                    continue
            elif c == '\n':
                return i
            i += 1
        return n

    def scan_raw(self, pos):
        s, n = self.s, self.n
        i, depth = pos, 0
        while i < n:
            c = s[i]
            if c == '"':
                i = self.scan_str(i)
                continue
            if c in '([{':
                depth += 1
            elif c in ')]}':
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and (c in ',\n#' or s.startswith('//', i)):
                break
            i += 1
        return i

    def expr(self):
        self.ws(False)
        s, start = self.s, self.i
        if self.i >= self.n:
            return None
        c = s[self.i]
        if c == '"':
            end = self.scan_str(self.i)
            val = _unescape(s[self.i + 1:max(end - 1, self.i + 1)])
            self.i = end
        elif c in '[{' and not _FOR.match(s, self.i):
            val = self.list_() if c == '[' else self.obj()
        elif s.startswith('<<', self.i):
            return self.heredoc()
        else:
            self.i = self.scan_raw(self.i)
            return _atom(s[start:self.i].strip())
        j = self.i
        while j < self.n and s[j] in ' \t\r':
            j += 1
        if j < self.n and s[j] not in ',]})\n#' and not s.startswith('//', j) \
                and not s.startswith('/*', j):
            self.i = self.scan_raw(start)
            return Ref(s[start:self.i].strip())
        return val

    def list_(self):
        out = HList()
        out.line = self.lineno(self.i)
        self.i += 1
        while True:
            self.ws(True)
            if self.i >= self.n:
                break
            c = self.s[self.i]
            if c == ']':
                self.i += 1
                break
            if c == ',':
                self.i += 1
                continue
            before = self.i
            out.append(self.expr())
            if self.i == before:
                self.i += 1
        return out

    def key(self):
        if self.i >= self.n:
            return None
        c = self.s[self.i]
        if c == '"':
            end = self.scan_str(self.i)
            k = _unescape(self.s[self.i + 1:end - 1])
            self.i = end
            return k
        if c == '(':
            end = self.scan_raw(self.i)
            k = self.s[self.i:end]
            self.i = end
            return k
        m = re.compile(r'[A-Za-z_][\w.\-]*').match(self.s, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group(0)

    def obj(self):
        out = HDict()
        out.line = self.lineno(self.i)
        self.i += 1
        while True:
            self.ws(True)
            if self.i >= self.n:
                break
            c = self.s[self.i]
            if c == '}':
                self.i += 1
                break
            if c == ',':
                self.i += 1
                continue
            k = self.key()
            if k is None:
                self.i += 1
                continue
            self.ws(False)
            if self.i < self.n and self.s[self.i] in '=:':
                self.i += 1
                out[k] = self.expr()
        return out

    def heredoc(self):
        m = re.compile(r'<<-?\s*([A-Za-z_]\w*)[ \t]*\r?\n').match(self.s, self.i)
        if not m:
            end = self.scan_raw(self.i)
            v = Ref(self.s[self.i:end])
            self.i = end
            return v
        mm = re.compile(r'^[ \t]*' + re.escape(m.group(1)) + r'[ \t]*\r?$', re.M).search(
            self.s, m.end())
        if not mm:
            self.i = self.n
            return self.s[m.end():]
        self.i = mm.end()
        return self.s[m.end():mm.start()]

    def skip_line(self):
        j = self.s.find('\n', self.i)
        self.i = self.n if j < 0 else j + 1

    def body(self, blk):
        while True:
            self.ws(True)
            if self.i >= self.n:
                if blk.type != 'root':
                    self.errors.append('line %d: block "%s" is not closed (file truncated or '
                                       'unbalanced braces); its rules may be incomplete'
                                       % (blk.line, ' '.join([blk.type] + blk.labels)))
                return
            if self.s[self.i] == '}':
                self.i += 1
                return
            m = _IDENT.match(self.s, self.i)
            if not m:
                self.skip_line()
                continue
            name, line = m.group(0), self.lineno(self.i)
            self.i = m.end()
            self.ws(False)
            if self.i < self.n and self.s[self.i] == '=' and not self.s.startswith('==', self.i):
                self.i += 1
                blk.attrs[name] = self.expr()
                blk.alines[name] = line
                continue
            labels = []
            while self.i < self.n:
                self.ws(False)
                c = self.s[self.i] if self.i < self.n else ''
                if c == '"':
                    end = self.scan_str(self.i)
                    labels.append(_unescape(self.s[self.i + 1:end - 1]))
                    self.i = end
                elif c == '{':
                    self.i += 1
                    child = HBlock(name, labels, line)
                    self.body(child)
                    blk.blocks.append(child)
                    break
                else:
                    m2 = _IDENT.match(self.s, self.i)
                    if not m2:
                        self.skip_line()
                        break
                    labels.append(m2.group(0))
                    self.i = m2.end()


def parse_hcl(text):
    """Return (root block, list of structural error strings)."""
    root, p = HBlock('root', [], 1), HclParser(text)
    p.body(root)
    return root, p.errors


# ---------------------------------------------------------------- shared SG-style rule builder
def sym_labels(tokens):
    """Labels of the symbolic (non-address) tokens, e.g. zone names or SG references."""
    return ' '.join(str(t) for t in tokens if to_net(t) is None and not is_any_tok(t))


def _pick(a, *keys):
    for k in keys:
        v = a.get(k)
        if v not in (None, '', []):
            return v
    return None


def sg_entry(ctx, file, line, kind, direction, proto, lo, hi, peers, peer_labels, own_labels,
             desc='', raw='', action='allow', flags=(), icmp_type=None):
    """AWS SG / NACL style entry: `peers` is the remote side, the attached workload is implicit.
    The protocol is a required field in every source format; a missing one means a partial or
    dynamic definition, so it is treated as unknown (skipped), never as "all traffic"."""
    if not peers or proto is None:
        return None
    p = norm_proto(proto)
    flags = set(flags)
    icmp_r = False
    if p in ('icmp', 'icmpv6'):
        t = icmp_type if icmp_type is not None else lo
        icmp_r = t is not None and re.fullmatch(r'\d+', str(t).strip()) is not None
        ports = None
    elif p == 'any':
        ports = None
    else:
        ports = ports_from_to(lo, hi if hi is not None else lo)
    if 'stateless' in flags and ports and all(a >= 1024 for a, _ in ports) \
            and sum(b - a + 1 for a, b in ports) > 10000:
        flags.add('ephemeral')
    if direction == 'ingress':
        r = FwRule(file, line, kind, action, 'ingress', p, ports, src=peers, dst=[],
                   src_labels=peer_labels, dst_labels=own_labels, implicit_dst=True, desc=desc,
                   raw=raw, any_is_internet=True, icmp_restricted=icmp_r, flags=flags)
    else:
        r = FwRule(file, line, kind, action, 'egress', p, ports, src=['self'], dst=peers,
                   src_labels=own_labels, dst_labels=peer_labels, desc=desc, raw=raw,
                   any_is_internet=True, icmp_restricted=icmp_r, flags=flags)
    ctx.rules.append(r)
    return r


# ---------------------------------------------------------------- Terraform analyzer
TF_REF = re.compile(r'\b((?:aws|azurerm|google)_[a-z0-9_]+)\.([A-Za-z0-9_\-]+)')
_INTERP = re.compile(r'^\$\{(.+)\}$', re.S)


def tf_refs(v):
    return [m.group(1) + '.' + m.group(2) for item in flat(v) for m in TF_REF.finditer(str(item))]


def tf_scope_vars(ctx, scope):
    return ctx.tfscopes.setdefault(scope, {'var': {}, 'local': {}, 'cidr': {}, 'sg': {},
                                           'nsg_names': {}})


def tf_resolve(v, sv, depth=0):
    """Resolve var.X / local.X / aws_vpc.X.cidr_block to literal values where defined."""
    if depth > 8 or sv is None:
        return v
    if isinstance(v, list):
        out = HList()
        out.line = getattr(v, 'line', 0)
        for x in v:
            r = tf_resolve(x, sv, depth + 1)
            out.extend(r if isinstance(r, list) else [r])
        return out
    if isinstance(v, str):
        s = v.strip()
        m = _INTERP.match(s)
        if m and '${' not in m.group(1):
            s = m.group(1).strip()
        m = re.fullmatch(r'(var|local)\.([A-Za-z0-9_\-]+)', s)
        if m and m.group(2) in sv[m.group(1)]:
            return tf_resolve(sv[m.group(1)][m.group(2)], sv, depth + 1)
        m = re.fullmatch(r'((?:aws_vpc|aws_subnet)\.[A-Za-z0-9_\-]+)\.cidr_block', s)
        if m and m.group(1) in sv['cidr']:
            return tf_resolve(sv['cidr'][m.group(1)], sv, depth + 1)
    return v


def tf_collect(ctx, scope, root):
    """Pre-pass: variable defaults, locals, VPC/subnet CIDRs, SG and NSG names."""
    sv = tf_scope_vars(ctx, scope)
    for b in root.blocks:
        if b.type == 'variable' and b.labels and 'default' in b.attrs:
            sv['var'][b.labels[0]] = b.attrs['default']
        elif b.type == 'locals':
            sv['local'].update(b.attrs)
        elif b.type == 'resource' and len(b.labels) >= 2:
            addr = b.labels[0] + '.' + b.labels[1]
            if b.labels[0] in ('aws_vpc', 'aws_subnet') and 'cidr_block' in b.attrs:
                sv['cidr'][addr] = b.attrs['cidr_block']
            elif b.labels[0] == 'aws_security_group':
                sv['sg'][addr] = _tf_labels(b, b.labels[1], 'name', 'description')
            elif b.labels[0] == 'azurerm_network_security_group':
                nm = b.get('name')
                if isinstance(nm, str) and not isinstance(nm, Ref):
                    sv['nsg_names'][nm] = b.labels[1]


def tf_sg_label(v, sv):
    out = []
    for item in flat(v):
        s = str(item)
        refs = list(TF_REF.finditer(s))
        for m in refs:
            out.append(m.group(2))
            out.append(sv['sg'].get(m.group(1) + '.' + m.group(2), '') if sv else '')
        if not refs:
            out.append(s)
    return ' '.join(x for x in out if x)


def _tf_items(b, key):
    """Nested blocks named `key` plus attribute-syntax lists of objects (key = [{...}])."""
    items = [(x.attrs, x.line) for x in b.sub(key)]
    av = b.get(key)
    if isinstance(av, list):
        for d in av:
            if isinstance(d, dict):
                items.append((d, getattr(d, 'line', 0) or b.alines.get(key, b.line)))
    return items


def _tf_labels(b, name, *keys):
    vals = [name] + [b.get(k, '') for k in keys] + list(flat(b.get('tags') or {}))
    return ' '.join(str(v) for v in vals if v not in (None, ''))


TF_PEER_CIDR = ('cidr_blocks', 'ipv6_cidr_blocks', 'cidr_ipv4', 'cidr_ipv6')
TF_PEER_REF = ('security_groups', 'source_security_group_id', 'referenced_security_group_id',
               'prefix_list_ids', 'prefix_list_id')


def tf_sg_entry(ctx, f, line, a, direction, own, sv, kind='aws_sg'):
    peers, plabels, flags = [], [], set()
    for k in TF_PEER_CIDR:
        for v in flat(tf_resolve(a.get(k), sv)):
            peers.append(str(v))
            if to_net(v) is None and not is_any_tok(v):
                plabels.append(str(v))
    for k in TF_PEER_REF:
        for v in flat(a.get(k)):
            peers.append('ref:' + str(v))
            plabels.append(tf_sg_label(v, sv))
    if a.get('self') is True:
        peers.append('self')
        flags.add('self')
    sg_entry(ctx, f, line, kind, direction, a.get('protocol', a.get('ip_protocol')),
             a.get('from_port'), a.get('to_port'), peers, ' '.join(plabels), own,
             desc=a.get('description', ''), flags=flags)


def tf_h_sg(ctx, f, b, scope, sv, rtype, name):
    own = _tf_labels(b, name, 'name', 'name_prefix', 'description')
    for direction in ('ingress', 'egress'):
        for a, line in _tf_items(b, direction):
            tf_sg_entry(ctx, f, line, a, direction, own, sv)


def tf_h_sg_rule(ctx, f, b, scope, sv, rtype, name):
    if rtype == 'aws_security_group_rule':
        direction = 'egress' if str(b.get('type', 'ingress')).lower() == 'egress' else 'ingress'
    else:
        direction = 'egress' if rtype.endswith('egress_rule') else 'ingress'
    own = name + ' ' + tf_sg_label(b.get('security_group_id', ''), sv)
    tf_sg_entry(ctx, f, b.line, b.attrs, direction, own, sv)


def tf_h_nacl(ctx, f, b, scope, sv, rtype, name):
    for sid in tf_refs(b.get('subnet_ids')) + tf_refs(b.get('subnet_id')):
        ctx.nacl_subnets.add((scope, sid))
    if rtype == 'aws_network_acl_association':
        return
    own = _tf_labels(b, name)
    if rtype == 'aws_network_acl_rule':
        entries = [(b.attrs, b.line, 'egress' if b.get('egress') is True else 'ingress')]
    else:
        entries = [(a, line, d) for d in ('ingress', 'egress') for a, line in _tf_items(b, d)]
    for a, line, direction in entries:
        act = str(_pick(a, 'rule_action', 'action') or 'allow').lower()
        peers = [str(v) for k in ('cidr_block', 'ipv6_cidr_block')
                 for v in flat(tf_resolve(a.get(k), sv))]
        sg_entry(ctx, f, line, 'aws_nacl', direction, a.get('protocol'), a.get('from_port'),
                 a.get('to_port'), peers, '', own, action='allow' if act == 'allow' else 'deny',
                 flags={'stateless'}, icmp_type=a.get('icmp_type'))


def tf_add_subnet(ctx, key, vpc_key, cidrs, labels, public, multi, f, line):
    ctx.subnets.append({'key': key, 'vpc': vpc_key, 'cidrs': cidrs, 'labels': labels,
                        'public': public, 'multi': multi, 'file': f, 'line': line})


def tf_h_net(ctx, f, b, scope, sv, rtype, name):
    key = (scope, rtype + '.' + name)
    if rtype in ('aws_vpc', 'azurerm_virtual_network', 'google_compute_network'):
        raw = b.get('cidr_block') if rtype == 'aws_vpc' else b.get('address_space')
        ctx.vpcs[key] = {'cidrs': [str(c) for c in flat(tf_resolve(raw, sv))],
                         'labels': _tf_labels(b, name, 'name'), 'file': f, 'line': b.line}
        for a, line in _tf_items(b, 'subnet'):
            cid = [str(c) for c in flat(_pick(a, 'address_prefixes', 'address_prefix'))]
            tf_add_subnet(ctx, (scope, '%s.%s.%s' % (rtype, name, a.get('name', line))), key, cid,
                          ' '.join([name, str(a.get('name', ''))]), False, False, f, line)
        return
    if rtype == 'aws_subnet':
        vref, cid = tf_refs(b.get('vpc_id')), b.get('cidr_block')
    elif rtype == 'azurerm_subnet':
        vref, cid = tf_refs(b.get('virtual_network_name')), _pick(b.attrs, 'address_prefixes',
                                                                   'address_prefix')
    else:
        vref, cid = tf_refs(b.get('network')), b.get('ip_cidr_range')
    tf_add_subnet(ctx, key, (scope, vref[0]) if vref else None,
                  [str(c) for c in flat(tf_resolve(cid, sv))], _tf_labels(b, name, 'name'),
                  b.get('map_public_ip_on_launch') is True,
                  'count' in b.attrs or 'for_each' in b.attrs, f, b.line)


def _igw_default(a, k4, k6):
    dests = [str(a.get(k4) or ''), str(a.get(k6) or '')]
    return any(is_any_tok(d) for d in dests if d) and \
        any(r.startswith('aws_internet_gateway.') for r in tf_refs(a.get('gateway_id')))


def tf_h_route(ctx, f, b, scope, sv, rtype, name):
    if rtype == 'aws_internet_gateway':
        ctx.igws.add((scope, 'aws_internet_gateway.' + name))
    elif rtype == 'aws_route_table':
        if any(_igw_default(a, 'cidr_block', 'ipv6_cidr_block') for a, _ in _tf_items(b, 'route')):
            ctx.public_rts.add((scope, 'aws_route_table.' + name))
    elif rtype == 'aws_route':
        if _igw_default(b.attrs, 'destination_cidr_block', 'destination_ipv6_cidr_block'):
            for rt in tf_refs(b.get('route_table_id')):
                ctx.public_rts.add((scope, rt))
    elif rtype == 'aws_route_table_association':
        for sid in tf_refs(b.get('subnet_id')):
            for rt in tf_refs(b.get('route_table_id')):
                ctx.rt_assoc.append((scope, sid, rt))


def tf_h_tgw(ctx, f, b, scope, sv, rtype, name):
    if rtype.endswith('multicast_domain') or str(b.get('multicast_support', '')).lower() == 'enable':
        ctx.add('SEG-MULTICAST-ENABLED', f, b.line,
                'transit gateway %s routes multicast between attached VPCs/subnets' % name,
                rtype + '.' + name)


def az_rule(ctx, f, line, a, own, nsg, sv=None, kind='azure_nsg'):
    """Azure NSG rule; accepts Terraform snake_case and ARM / az CLI camelCase keys."""
    def res(v):
        return tf_resolve(v, sv) if sv else v
    def toks(*keys):
        return [str(x) for x in flat(res(_pick(a, *keys)))]
    action = 'allow' if str(_pick(a, 'access') or 'Allow').lower() == 'allow' else 'deny'
    direction = 'ingress' if str(_pick(a, 'direction') or 'Inbound').lower().startswith('in') \
        else 'egress'
    ports = port_ranges(toks('destination_port_range', 'destination_port_ranges',
                             'destinationPortRange', 'destinationPortRanges') or '*')
    src = toks('source_address_prefix', 'source_address_prefixes', 'sourceAddressPrefix',
               'sourceAddressPrefixes')
    src += ['asg:' + x for x in toks('source_application_security_group_ids',
                                     'sourceApplicationSecurityGroups')]
    dst = toks('destination_address_prefix', 'destination_address_prefixes',
               'destinationAddressPrefix', 'destinationAddressPrefixes')
    dst += ['asg:' + x for x in toks('destination_application_security_group_ids',
                                     'destinationApplicationSecurityGroups')]
    src, dst = src or ['*'], dst or ['*']
    desc = ' '.join(str(_pick(a, k) or '') for k in ('name', 'description'))
    d_any = all(is_any_tok(t) for t in dst)
    proto = _pick(a, 'protocol')
    if proto is None:
        return None  # required field missing: partial/dynamic rule, not "all protocols"
    if direction == 'ingress':
        r = FwRule(f, line, kind, action, 'ingress', proto, ports, src=src,
                   dst=[] if d_any else dst, src_labels=sym_labels(src),
                   dst_labels=own + ' ' + sym_labels(dst), implicit_dst=d_any, desc=desc,
                   any_is_internet=True)
    else:
        r = FwRule(f, line, kind, action, 'egress', proto, ports, src=src, dst=dst,
                   src_labels=own + ' ' + sym_labels(src), dst_labels=sym_labels(dst), desc=desc,
                   any_is_internet=True)
    ctx.rules.append(r)
    if nsg is not None and direction == 'ingress':
        if action == 'allow':
            nsg['allow_in'] = True
        elif all(is_any_tok(t) for t in src) and d_any and r.protocol == 'any' and ports is None:
            nsg['deny_all'] = True
    return r


def nsg_entry(ctx, key, f, line, name, defined):
    nsg = ctx.nsgs.setdefault(key, {'file': f, 'line': line, 'allow_in': False,
                                    'deny_all': False, 'name': name, 'defined': False})
    if defined:
        nsg.update(file=f, line=line, defined=True)
    return nsg


def tf_h_nsg(ctx, f, b, scope, sv, rtype, name):
    if rtype == 'azurerm_network_security_group':
        nsg = nsg_entry(ctx, (scope, name), f, b.line, name, True)
        own = _tf_labels(b, name, 'name')
        for a, line in _tf_items(b, 'security_rule'):
            az_rule(ctx, f, line, a, own, nsg, sv)
        return
    raw = b.get('network_security_group_name')
    ref = [r for r in tf_refs(raw) if r.startswith('azurerm_network_security_group.')]
    nm = ref[0].split('.', 1)[1] if ref else sv['nsg_names'].get(str(raw), str(raw))
    nsg = nsg_entry(ctx, (scope, nm), f, b.line, nm, False)
    az_rule(ctx, f, b.line, b.attrs, nm + ' ' + name, nsg, sv)


def gcp_rule(ctx, f, line, g):
    egress = str(g.get('direction') or 'INGRESS').upper() == 'EGRESS'
    own = ' '.join([g['name'], g['desc']] + g['tgt'])
    for action, entries in (('allow', g['allow']), ('deny', g['deny'])):
        for proto, ports in entries:
            if proto is None:
                continue
            p = norm_proto(proto)
            plist = [str(x) for x in flat(ports)]
            pr = None if (p == 'any' or not plist) else port_ranges(plist)
            if egress:
                r = FwRule(f, line, 'gcp_fw', action, 'egress', p, pr, src=['self'],
                           dst=g['dst'] or ['0.0.0.0/0'], src_labels=own,
                           dst_labels=sym_labels(g['dst']), desc=g['desc'], any_is_internet=True)
            else:
                srcs = g['src'] + ['tag:' + t for t in g['src_tags']]
                r = FwRule(f, line, 'gcp_fw', action, 'ingress', p, pr,
                           src=srcs or ['0.0.0.0/0'], dst=[],
                           src_labels=sym_labels(g['src']) + ' ' + ' '.join(g['src_tags']),
                           dst_labels=own, implicit_dst=True, desc=g['desc'],
                           any_is_internet=True)
            ctx.rules.append(r)


def tf_h_gcp_fw(ctx, f, b, scope, sv, rtype, name):
    if b.get('disabled') is True:
        return
    def lst(k, resolve=False):
        v = b.get(k)
        return [str(x) for x in flat(tf_resolve(v, sv) if resolve else v)]
    gcp_rule(ctx, f, b.line, {
        'name': str(b.get('name') or name), 'direction': b.get('direction'),
        'src': lst('source_ranges', True), 'dst': lst('destination_ranges', True),
        'src_tags': lst('source_tags') + lst('source_service_accounts'),
        'tgt': lst('target_tags') + lst('target_service_accounts'),
        'desc': str(b.get('description') or ''),
        'allow': [(x.get('protocol'), x.get('ports')) for x in (blk.attrs for blk in b.sub('allow'))],
        'deny': [(x.get('protocol'), x.get('ports')) for x in (blk.attrs for blk in b.sub('deny'))]})


# terraform-aws-modules/security-group named rules: name -> (from_port, to_port, protocol)
MODULE_RULES = {
    'all-all': (-1, -1, '-1'), 'all-tcp': (0, 65535, 'tcp'), 'all-udp': (0, 65535, 'udp'),
    'all-icmp': (-1, -1, 'icmp'), 'ssh-tcp': (22, 22, 'tcp'), 'rdp-tcp': (3389, 3389, 'tcp'),
    'rdp-udp': (3389, 3389, 'udp'), 'winrm-http-tcp': (5985, 5985, 'tcp'),
    'winrm-https-tcp': (5986, 5986, 'tcp'), 'mysql-tcp': (3306, 3306, 'tcp'),
    'postgresql-tcp': (5432, 5432, 'tcp'), 'mssql-tcp': (1433, 1433, 'tcp'),
    'oracle-db-tcp': (1521, 1521, 'tcp'), 'redis-tcp': (6379, 6379, 'tcp'),
    'mongodb-27017-tcp': (27017, 27017, 'tcp'), 'memcached-tcp': (11211, 11211, 'tcp'),
    'elasticsearch-rest-tcp': (9200, 9200, 'tcp'), 'cassandra-clients-tcp': (9042, 9042, 'tcp'),
    'dns-udp': (53, 53, 'udp'), 'dns-tcp': (53, 53, 'tcp'), 'http-80-tcp': (80, 80, 'tcp'),
    'https-443-tcp': (443, 443, 'tcp'), 'ntp-udp': (123, 123, 'udp'), 'ldap-tcp': (389, 389, 'tcp'),
}


def tf_module_sg(ctx, f, b, sv):
    if 'security-group' not in str(b.get('source', '')):
        return
    own = _tf_labels(b, b.labels[0] if b.labels else '', 'name', 'description')
    for d in ('ingress', 'egress'):
        cv = b.get(d + '_cidr_blocks')
        cidrs = [str(x) for x in flat(tf_resolve(cv, sv))] if cv is not None else \
            (['0.0.0.0/0'] if d == 'egress' else [])
        cidrs += [str(x) for x in flat(tf_resolve(b.get(d + '_ipv6_cidr_blocks'), sv))]
        line = b.alines.get(d + '_rules', b.line)
        for rn in flat(b.get(d + '_rules')):
            spec = MODULE_RULES.get(str(rn))
            if spec and cidrs:
                sg_entry(ctx, f, line, 'aws_sg_module', d, spec[2], spec[0], spec[1], cidrs,
                         sym_labels(cidrs), own, desc=str(rn))
        for key, is_sg in ((d + '_with_cidr_blocks', False),
                           (d + '_with_source_security_group_id', True)):
            for item in (b.get(key) or []):
                if not isinstance(item, dict):
                    continue
                spec = MODULE_RULES.get(str(item.get('rule', '')))
                lo, hi, proto = spec if spec else (item.get('from_port'), item.get('to_port'),
                                                   item.get('protocol'))
                iline = getattr(item, 'line', 0) or b.alines.get(key, b.line)
                if is_sg:
                    ref = item.get('source_security_group_id')
                    peers, plab = ['ref:' + str(ref)], tf_sg_label(ref, sv)
                else:
                    cb = item.get('cidr_blocks')
                    peers = [c.strip() for x in flat(tf_resolve(cb, sv)) for c in str(x).split(',')
                             if c.strip()] if cb is not None else cidrs
                    plab = sym_labels(peers)
                sg_entry(ctx, f, iline, 'aws_sg_module', d, proto, lo, hi, peers, plab, own,
                         desc=str(item.get('description', '')))


TF_HANDLERS = {
    'aws_security_group': tf_h_sg, 'aws_security_group_rule': tf_h_sg_rule,
    'aws_vpc_security_group_ingress_rule': tf_h_sg_rule,
    'aws_vpc_security_group_egress_rule': tf_h_sg_rule,
    'aws_network_acl': tf_h_nacl, 'aws_default_network_acl': tf_h_nacl,
    'aws_network_acl_rule': tf_h_nacl, 'aws_network_acl_association': tf_h_nacl,
    'aws_vpc': tf_h_net, 'aws_subnet': tf_h_net, 'azurerm_virtual_network': tf_h_net,
    'azurerm_subnet': tf_h_net, 'google_compute_network': tf_h_net,
    'google_compute_subnetwork': tf_h_net,
    'aws_internet_gateway': tf_h_route, 'aws_route_table': tf_h_route, 'aws_route': tf_h_route,
    'aws_route_table_association': tf_h_route,
    'aws_ec2_transit_gateway': tf_h_tgw, 'aws_ec2_transit_gateway_multicast_domain': tf_h_tgw,
    'azurerm_network_security_group': tf_h_nsg, 'azurerm_network_security_rule': tf_h_nsg,
    'google_compute_firewall': tf_h_gcp_fw,
}


def tf_analyze(ctx, f, root, scope):
    sv = tf_scope_vars(ctx, scope)
    for b in root.blocks:
        if b.type == 'module':
            tf_module_sg(ctx, f, b, sv)
        elif b.type == 'resource' and len(b.labels) >= 2 and b.labels[0] in TF_HANDLERS:
            for dyn in b.sub('dynamic'):
                ctx.warnings.append({'file': f, 'warning': 'line %d: dynamic "%s" block in %s.%s '
                                     'not evaluated (its rules come from for_each)' % (
                                         dyn.line, dyn.labels[0] if dyn.labels else '?',
                                         b.labels[0], b.labels[1])})
            TF_HANDLERS[b.labels[0]](ctx, f, b, scope, sv, b.labels[0], b.labels[1])


# ---------------------------------------------------------------- YAML subset parser
# Block mappings/sequences, flow [] {}, quoted/plain scalars, block scalars, comments,
# multi-document streams, anchors (ignored) and CloudFormation short tags (!Ref, !GetAtt, !Sub...).
def _apply_tag(tag, node, line=0):
    if not tag or tag.startswith('!!') or tag == '!':
        return node
    name, d = tag[1:], HDict()
    d.line = line
    if name == 'Ref':
        d['Ref'] = node
    elif name == 'GetAtt' and isinstance(node, str):
        d['Fn::GetAtt'] = node.split('.', 1)
    else:
        d['Fn::' + name] = node
    return d


def _scalar(tok, line=0):
    t = tok.strip()
    if t[:1] == '!':
        m = re.match(r'(!\S*)\s*(.*)$', t)
        return _apply_tag(m.group(1), _scalar(m.group(2), line) if m.group(2) else None, line)
    if t[:1] == '&':
        return _scalar(re.match(r'&\S*\s*(.*)$', t).group(1), line)
    if len(t) >= 2 and t[0] == t[-1] and t[0] in '"\'':
        inner = t[1:-1]
        return inner.replace("''", "'") if t[0] == "'" else _unescape(inner)
    if t in ('', '~', 'null', 'Null', 'NULL'):
        return None
    if t in ('true', 'True', 'TRUE'):
        return True
    if t in ('false', 'False', 'FALSE'):
        return False
    if re.fullmatch(r'[-+]?\d+', t):
        return int(t)
    if re.fullmatch(r'[-+]?\d+\.\d+', t):
        return float(t)
    return t


def _flow(s, line):
    p = [0]

    def ws():
        while p[0] < len(s) and s[p[0]] in ' \t\n':
            p[0] += 1

    def coll(close, out, is_map):
        p[0] += 1
        while True:
            ws()
            if p[0] >= len(s):
                return out
            if s[p[0]] == close:
                p[0] += 1
                return out
            if s[p[0]] == ',':
                p[0] += 1
                continue
            before = p[0]
            v = val()
            if is_map:
                ws()
                if p[0] < len(s) and s[p[0]] == ':':
                    p[0] += 1
                    out[str(v)] = val()
                else:
                    out[str(v)] = None
            else:
                out.append(v)
            if p[0] == before:
                p[0] += 1

    def val():
        ws()
        if p[0] >= len(s):
            return None
        c = s[p[0]]
        if c == '[':
            out = HList()
            out.line = line
            return coll(']', out, False)
        if c == '{':
            out = HDict()
            out.line = line
            return coll('}', out, True)
        if c in '"\'':
            j, buf = p[0] + 1, []
            while j < len(s):
                if s[j] == c:
                    if c == "'" and s[j + 1:j + 2] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    break
                if c == '"' and s[j] == '\\' and j + 1 < len(s):
                    buf.append(s[j + 1])
                    j += 2
                    continue
                buf.append(s[j])
                j += 1
            p[0] = j + 1
            return ''.join(buf)
        j = p[0]
        while j < len(s) and s[j] not in ',]}' and not (
                s[j] == ':' and (j + 1 >= len(s) or s[j + 1] in ' ,]}')):
            j += 1
        tok = s[p[0]:j]
        p[0] = j
        return _scalar(tok, line)
    return val()


def _flow_balanced(buf):
    depth, q = 0, None
    for c in buf:
        if q:
            if c == q:
                q = None
        elif c in '"\'':
            q = c
        elif c in '[{':
            depth += 1
        elif c in ']}':
            depth -= 1
    return depth <= 0


def _strip_comment(s):
    q = None
    for i, c in enumerate(s):
        if q:
            if c == q:
                q = None
        elif c in '"\'' and s[:i].rstrip()[-1:] in ('', ':', '-', '[', '{', ',', '?'):
            q = c
        elif c == '#' and (i == 0 or s[i - 1] in ' \t'):
            return s[:i]
    return s


def _split_key(text):
    if not text or text[0] in '[{':
        return None
    if text[0] in '"\'':
        q, j = text[0], 1
        while j < len(text):
            if text[j] == q:
                if q == "'" and text[j + 1:j + 2] == "'":
                    j += 2
                    continue
                break
            j += 2 if (q == '"' and text[j] == '\\') else 1
        rest = text[j + 1:].lstrip()
        if rest.startswith(':') and (len(rest) == 1 or rest[1] in ' \t'):
            return text[1:j], rest[1:].strip()
        return None
    m = re.match(r'([^#]*?):(?:\s+|$)', text)
    if not m or not m.group(1).strip() or text.startswith('- ') or text == '-':
        return None
    return m.group(1).strip(), text[m.end():].strip()


def _is_item(text):
    return text == '-' or text.startswith('- ')


class YamlParser(object):
    def __init__(self, lines):
        self.L, self.n = lines, len(lines)

    def parse(self):
        return self.block(0, self.L[0][0])[0] if self.L else None

    def block(self, i, ind):
        text = self.L[i][1]
        if _is_item(text):
            return self.seq(i, ind)
        if _split_key(text) is not None:
            return self.mapping(i, ind)
        return self.value(text, i + 1, ind, self.L[i][2])

    def value(self, rest, i, ind, no):
        tag = None
        while rest[:1] in ('&', '!'):
            m = re.match(r'([&!]\S*)\s*', rest)
            if m.group(1).startswith('!'):
                tag = m.group(1)
            rest = rest[m.end():]
        if rest == '':
            if i < self.n and (self.L[i][0] > ind or (self.L[i][0] == ind and _is_item(self.L[i][1]))):
                node, i = self.block(i, self.L[i][0])
            else:
                node = None
        elif rest[0] in '|>':
            parts = []
            while i < self.n and self.L[i][0] > ind:
                parts.append(self.L[i][1])
                i += 1
            node = ('\n' if rest[0] == '|' else ' ').join(parts)
        elif rest[0] in '[{':
            buf = rest
            while not _flow_balanced(buf) and i < self.n:
                buf += ' ' + self.L[i][1]
                i += 1
            node = _flow(buf, no)
        else:
            node = _scalar(rest, no)
            while i < self.n and self.L[i][0] > ind and _split_key(self.L[i][1]) is None \
                    and not _is_item(self.L[i][1]):
                node = '%s %s' % (node, self.L[i][1])
                i += 1
        return _apply_tag(tag, node, no), i

    def mapping(self, i, ind):
        out = HDict()
        out.line = self.L[i][2]
        while i < self.n:
            ci, text, no = self.L[i]
            if ci < ind or (ci == ind and _is_item(text)):
                break
            kv = _split_key(text) if ci == ind else None
            if kv is None:
                i += 1
                continue
            node, i = self.value(kv[1], i + 1, ind, no)
            if isinstance(node, (HDict, HList)):
                node.line = no  # a nested block is reported at its key line
            if kv[0] != '<<':
                out[kv[0]] = node
                out.klines[kv[0]] = no
        return out, i

    def seq(self, i, ind):
        out = HList()
        out.line = self.L[i][2]
        while i < self.n:
            ci, text, no = self.L[i]
            if ci < ind or (ci == ind and not _is_item(text)):
                break
            if ci > ind:
                i += 1
                continue
            item = text[1:].lstrip()
            if item == '':
                if i + 1 < self.n and self.L[i + 1][0] > ind:
                    node, i = self.block(i + 1, self.L[i + 1][0])
                else:
                    node, i = None, i + 1
            elif _split_key(item) is not None or _is_item(item):
                new_ind = ci + len(text) - len(item)
                self.L[i] = [new_ind, item, no]
                node, i = self.block(i, new_ind)
            else:
                node, i = self.value(item, i + 1, ci, no)
            out.append(node)
        return out, i


def parse_yaml_docs(text):
    docs, cur = [], []
    for no, raw in enumerate(text.splitlines(), 1):
        st = raw.strip()
        if st in ('---', '...') or raw.startswith('--- '):
            if cur:
                docs.append(cur)
            cur = []
            continue
        if raw.startswith('%'):
            continue
        s = _strip_comment(raw).rstrip()
        if not s.strip():
            continue
        cur.append([len(s) - len(s.lstrip(' ')), s.strip(), no])
    if cur:
        docs.append(cur)
    return [YamlParser(d).parse() for d in docs]


# ---------------------------------------------------------------- JSON parser with line numbers
# json.loads does the parsing at C speed; source lines are recovered afterwards. Objects and
# arrays are visited in pre-order, which is exactly the order of their opening "{" / "[" in the
# text once string contents are skipped, so the k-th object gets the line of the k-th "{".
_JTOK = re.compile(r'"(?:[^"\\]|\\.)*"|[{\[]', re.S)


class _Pairs(list):
    """object_pairs_hook result; keeps duplicate keys so brace positions stay aligned."""


def parse_json_lines(text, base=0):
    raw = json.loads(text, object_pairs_hook=_Pairs)
    if not isinstance(raw, list):
        return raw
    opens = {'{': [], '[': []}
    for m in _JTOK.finditer(text):
        if m.group(0) in opens:
            opens[m.group(0)].append(m.start())
    nl = [m.start() for m in re.finditer('\n', text)]
    taken = {'{': 0, '[': 0}

    def take(kind):
        k = taken[kind]
        if k >= len(opens[kind]):
            raise ValueError('JSON brace alignment failed')
        taken[kind] = k + 1
        return bisect.bisect_left(nl, opens[kind][k]) + 1 + base

    def mk(src):
        return HDict() if isinstance(src, _Pairs) else HList()
    root = mk(raw)
    stack = [(raw, root)]
    while stack:
        src, dst = stack.pop()
        is_map = isinstance(dst, HDict)
        dst.line = take('{' if is_map else '[')
        kids = []
        for item in src:
            k, v = item if is_map else (None, item)
            if isinstance(v, list):
                t = mk(v)
                kids.append((v, t))
                v = t
            if is_map:
                dst[k] = v
            else:
                dst.append(v)
        stack.extend(reversed(kids))
    if taken['{'] != len(opens['{']) or taken['['] != len(opens['[']):
        raise ValueError('JSON brace alignment failed')
    return root


_JSONC_TAIL = re.compile(r'(?:\s|//[^\n]*|/\*.*?\*/)*[}\]]', re.S)


def _strip_jsonc(text):
    """Blank // and /* */ comments and trailing commas outside strings; keeps line numbers."""
    out, i, n, instr = [], 0, len(text), False
    while i < n:
        c = text[i]
        if instr:
            out.append(c)
            if c == '\\' and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                instr = False
        elif c == '"':
            instr = True
            out.append(c)
        elif text.startswith('//', i) or text.startswith('/*', i):
            if text[i + 1] == '/':
                j = text.find('\n', i)
                j = n if j < 0 else j
            else:
                j = text.find('*/', i + 2)
                j = n if j < 0 else j + 2
            out.append(re.sub(r'[^\n]', ' ', text[i:j]))
            i = j
            continue
        elif c == ',' and _JSONC_TAIL.match(text, i + 1):
            out.append(' ')
        else:
            out.append(c)
        i += 1
    return ''.join(out)


def parse_json_any(text):
    """Strict JSON, then JSON with comments (ARM templates allow // and /* */), then NDJSON."""
    try:
        return [parse_json_lines(text)]
    except ValueError as e:
        first = e
    try:
        return [parse_json_lines(_strip_jsonc(text))]
    except ValueError:
        pass
    docs = []
    for no, ln in enumerate(text.splitlines()):
        if ln.strip():
            try:
                docs.append(parse_json_lines(ln, base=no))
            except ValueError:
                raise first
    if len(docs) < 2:
        raise first
    return docs


# ---------------------------------------------------------------- CloudFormation
def cfn_val(v, params):
    """Resolve a CFN value: parameter defaults for Ref, symbolic 'ref:X' for other refs."""
    if isinstance(v, dict):
        if 'Ref' in v:
            p = params.get(str(v['Ref']))
            if isinstance(p, dict) and 'Default' in p:
                return p['Default']
            return Ref('ref:%s' % v['Ref'])
        if 'Fn::GetAtt' in v:
            return Ref('ref:%s' % cfn_ref_name(v))
        if 'Fn::Sub' in v:
            s = v['Fn::Sub']
            return str(s[0] if isinstance(s, list) and s else s)
        return Ref('expr')
    return v


def cfn_ref_name(v):
    if isinstance(v, dict):
        if 'Ref' in v:
            return str(v['Ref'])
        if 'Fn::GetAtt' in v:
            ga = v['Fn::GetAtt']
            return str(ga[0] if isinstance(ga, list) and ga else str(ga).split('.')[0])
    return None


def cfn_sg_entry(ctx, f, e, direction, own, params, labels, line=None):
    peers, plab = [], []
    for k in ('CidrIp', 'CidrIpv6'):
        if e.get(k) is not None:
            v = cfn_val(e.get(k), params)
            peers.append(str(v))
            if to_net(v) is None and not is_any_tok(v):
                plab.append(str(v).replace('ref:', ''))
    for k in ('SourceSecurityGroupId', 'SourceSecurityGroupName', 'DestinationSecurityGroupId',
              'SourcePrefixListId', 'DestinationPrefixListId'):
        if e.get(k) is not None:
            rn = cfn_ref_name(e.get(k)) or str(cfn_val(e.get(k), params))
            peers.append('ref:' + rn)
            plab.append(rn + ' ' + labels.get(rn, ''))
    sg_entry(ctx, f, line or getattr(e, 'line', 1), 'cfn_sg', direction,
             cfn_val(e.get('IpProtocol'), params), cfn_val(e.get('FromPort'), params),
             cfn_val(e.get('ToPort'), params), peers, ' '.join(plab), own,
             desc=str(cfn_val(e.get('Description', ''), params)))


def cfn_analyze(ctx, f, doc):
    res = doc.get('Resources')
    if not isinstance(res, dict) or not any(
            isinstance(r, dict) and str(r.get('Type', '')).startswith('AWS::') for r in res.values()):
        return False
    params = doc.get('Parameters') if isinstance(doc.get('Parameters'), dict) else {}
    scope = os.path.abspath(f)
    labels = {}
    for lid, r in res.items():
        p = r.get('Properties') if isinstance(r, dict) else None
        if isinstance(p, dict):
            tags = [str(cfn_val(t.get('Value', ''), params)) for t in (p.get('Tags') or [])
                    if isinstance(t, dict)]
            labels[lid] = ' '.join([lid, str(cfn_val(p.get('GroupName', ''), params)),
                                    str(cfn_val(p.get('GroupDescription', ''), params))] + tags)
    for lid, r in res.items():
        if not isinstance(r, dict):
            continue
        t = str(r.get('Type', ''))
        p = r.get('Properties') if isinstance(r.get('Properties'), dict) else {}
        line = getattr(r, 'line', 1)
        if t == 'AWS::EC2::SecurityGroup':
            for key, d in (('SecurityGroupIngress', 'ingress'), ('SecurityGroupEgress', 'egress')):
                for e in (p.get(key) or []):
                    if isinstance(e, dict):
                        cfn_sg_entry(ctx, f, e, d, labels.get(lid, lid), params, labels)
        elif t in ('AWS::EC2::SecurityGroupIngress', 'AWS::EC2::SecurityGroupEgress'):
            gid = cfn_ref_name(p.get('GroupId')) or cfn_ref_name(p.get('GroupName')) or ''
            cfn_sg_entry(ctx, f, p, 'ingress' if t.endswith('Ingress') else 'egress',
                         lid + ' ' + labels.get(gid, gid), params, labels, line)
        elif t == 'AWS::EC2::NetworkAclEntry':
            pr = p.get('PortRange') if isinstance(p.get('PortRange'), dict) else {}
            icmp = p.get('Icmp') if isinstance(p.get('Icmp'), dict) else {}
            peers = [str(cfn_val(p.get(k), params)) for k in ('CidrBlock', 'Ipv6CidrBlock')
                     if p.get(k) is not None]
            act = str(cfn_val(p.get('RuleAction', 'allow'), params)).lower()
            egress = cfn_val(p.get('Egress', False), params) in (True, 'true', 'True')
            sg_entry(ctx, f, line, 'aws_nacl', 'egress' if egress else 'ingress',
                     cfn_val(p.get('Protocol'), params), cfn_val(pr.get('From'), params),
                     cfn_val(pr.get('To'), params), peers, '',
                     lid + ' ' + labels.get(cfn_ref_name(p.get('NetworkAclId')) or '', ''),
                     action='allow' if act == 'allow' else 'deny', flags={'stateless'},
                     icmp_type=icmp.get('Type'))
        elif t == 'AWS::EC2::SubnetNetworkAclAssociation':
            if cfn_ref_name(p.get('SubnetId')):
                ctx.nacl_subnets.add((scope, cfn_ref_name(p.get('SubnetId'))))
        elif t == 'AWS::EC2::VPC':
            ctx.vpcs[(scope, lid)] = {'cidrs': [str(cfn_val(p['CidrBlock'], params))]
                                      if p.get('CidrBlock') is not None else [],
                                      'labels': labels.get(lid, lid), 'file': f, 'line': line}
        elif t == 'AWS::EC2::Subnet':
            vid = cfn_ref_name(p.get('VpcId'))
            tf_add_subnet(ctx, (scope, lid), (scope, vid) if vid else None,
                          [str(cfn_val(p['CidrBlock'], params))] if p.get('CidrBlock') is not None
                          else [], labels.get(lid, lid),
                          cfn_val(p.get('MapPublicIpOnLaunch'), params) in (True, 'true', 'True'),
                          False, f, line)
        elif t == 'AWS::EC2::InternetGateway':
            ctx.igws.add((scope, lid))
        elif t == 'AWS::EC2::Route':
            gw, rt = cfn_ref_name(p.get('GatewayId')), cfn_ref_name(p.get('RouteTableId'))
            dest = str(cfn_val(p.get('DestinationCidrBlock') or p.get('DestinationIpv6CidrBlock')
                               or '', params))
            gw_t = res.get(gw, {}).get('Type', '') if gw and isinstance(res.get(gw), dict) else ''
            if rt and is_any_tok(dest) and gw_t == 'AWS::EC2::InternetGateway':
                ctx.public_rts.add((scope, rt))
        elif t == 'AWS::EC2::SubnetRouteTableAssociation':
            sid, rt = cfn_ref_name(p.get('SubnetId')), cfn_ref_name(p.get('RouteTableId'))
            if sid and rt:
                ctx.rt_assoc.append((scope, sid, rt))
        elif t == 'AWS::EC2::TransitGatewayMulticastDomain' or (
                t == 'AWS::EC2::TransitGateway' and
                str(p.get('MulticastSupport', '')).lower() == 'enable'):
            ctx.add('SEG-MULTICAST-ENABLED', f, line,
                    'transit gateway %s routes multicast between attached VPCs/subnets' % lid, t)
    return True


# ---------------------------------------------------------------- Kubernetes NetworkPolicy
def _kv(d):
    return ['%s=%s' % (k, v) for k, v in (d or {}).items()] if isinstance(d, dict) else []


def k8s_rule(ctx, f, rule, direction, own, line):
    rule = rule if isinstance(rule, dict) else {}
    rline = getattr(rule, 'line', 0) or line
    peers = rule.get('from' if direction == 'ingress' else 'to')
    toks, labs = [], []
    if not peers:
        toks = ['any']
    for p in peers or []:
        if not isinstance(p, dict):
            continue
        ipb = p.get('ipBlock')
        if isinstance(ipb, dict) and ipb.get('cidr'):
            toks.append(str(ipb['cidr']))
        nss, pods = p.get('namespaceSelector'), p.get('podSelector')
        nml = (nss or {}).get('matchLabels') if isinstance(nss, dict) else None
        if nss is not None and not nml and not (nss or {}).get('matchExpressions') and pods is None:
            toks.append('any')
        elif nss is not None:
            toks.append('ns:' + ','.join(_kv(nml)))
            labs.extend(str(v) for v in (nml or {}).values())
        if pods is not None:
            pml = (pods or {}).get('matchLabels') if isinstance(pods, dict) else None
            toks.append('pod:' + ','.join(_kv(pml)))
            labs.extend(str(v) for v in (pml or {}).values())
    ports = rule.get('ports')
    proto, pr = 'any', None
    if ports:
        protos, pr, allp = set(), [], False
        for pt in ports:
            if not isinstance(pt, dict):
                continue
            protos.add(norm_proto(pt.get('protocol', 'TCP')))
            if pt.get('port') is None:
                allp = True
                continue
            rr = ports_from_to(pt['port'], pt['endPort']) if pt.get('endPort') is not None \
                else port_ranges(pt['port'])
            if rr is None:
                allp = True
            else:
                pr.extend(rr)
        proto = protos.pop() if len(protos) == 1 else 'any'
        if allp:
            pr = None
    if direction == 'ingress':
        r = FwRule(f, rline, 'k8s_netpol', 'allow', 'ingress', proto, pr, src=toks, dst=[],
                   src_labels=' '.join(labs), dst_labels=own, implicit_dst=True)
    else:
        r = FwRule(f, rline, 'k8s_netpol', 'allow', 'egress', proto, pr, src=['self'], dst=toks,
                   src_labels=own, dst_labels=' '.join(labs))
    ctx.rules.append(r)


def k8s_analyze(ctx, f, doc):
    kind = str(doc.get('kind', ''))
    if kind.endswith('List'):
        for it in doc.get('items') or []:
            if isinstance(it, dict):
                k8s_analyze(ctx, f, it)
        return
    if kind != 'NetworkPolicy' or 'networking.k8s.io' not in str(doc.get('apiVersion', '')):
        return
    md = doc.get('metadata') if isinstance(doc.get('metadata'), dict) else {}
    spec = doc.get('spec') if isinstance(doc.get('spec'), dict) else {}
    ns, name, line = str(md.get('namespace') or 'default'), str(md.get('name') or ''), \
        getattr(doc, 'line', 1)
    psel = spec.get('podSelector') if isinstance(spec.get('podSelector'), dict) else {}
    ptypes = [str(x) for x in (spec.get('policyTypes') or [])] or \
        (['Ingress'] + (['Egress'] if 'egress' in spec else []))
    entry = ctx.k8s.setdefault(ns, {'file': f, 'line': line, 'deny': False})
    if not psel.get('matchLabels') and not psel.get('matchExpressions') \
            and 'Ingress' in ptypes and not spec.get('ingress'):
        entry['deny'] = True
    own = ' '.join([name, ns] + _kv(psel.get('matchLabels')))
    for key, direction in (('ingress', 'Ingress'), ('egress', 'Egress')):
        if direction in ptypes:
            for rule in spec.get(key) or []:
                k8s_rule(ctx, f, rule, key, own, line)


# ---------------------------------------------------------------- AWS CLI / Azure / GCP JSON
def awscli_analyze(ctx, f, doc):
    """describe-security-groups output, a bare SG object (jq -c '.SecurityGroups[]') or a list."""
    if isinstance(doc, dict) and isinstance(doc.get('SecurityGroups'), list):
        sgs = doc['SecurityGroups']
    elif isinstance(doc, dict) and 'IpPermissions' in doc:
        sgs = [doc]
    elif isinstance(doc, list) and doc and all(isinstance(x, dict) and 'IpPermissions' in x
                                               for x in doc):
        sgs = doc
    else:
        return False
    for sg in sgs:
        if not isinstance(sg, dict):
            continue
        own = ' '.join([str(sg.get(k, '')) for k in ('GroupName', 'GroupId', 'Description')] +
                       [str(t.get('Value', '')) for t in (sg.get('Tags') or []) if isinstance(t, dict)])
        for key, d in (('IpPermissions', 'ingress'), ('IpPermissionsEgress', 'egress')):
            for perm in sg.get(key) or []:
                if not isinstance(perm, dict):
                    continue
                peers, plab, desc = [], [], []
                for k, ck in (('IpRanges', 'CidrIp'), ('Ipv6Ranges', 'CidrIpv6')):
                    for rng in perm.get(k) or []:
                        if isinstance(rng, dict) and rng.get(ck):
                            peers.append(str(rng[ck]))
                            desc.append(str(rng.get('Description', '')))
                for pair in perm.get('UserIdGroupPairs') or []:
                    if isinstance(pair, dict):
                        peers.append('ref:%s' % pair.get('GroupId'))
                        plab.append(' '.join(str(pair.get(k, ''))
                                             for k in ('GroupName', 'GroupId', 'Description')))
                for pl in perm.get('PrefixListIds') or []:
                    if isinstance(pl, dict):
                        peers.append('ref:%s' % pl.get('PrefixListId'))
                sg_entry(ctx, f, getattr(perm, 'line', 1), 'aws_cli_sg', d,
                         perm.get('IpProtocol'), perm.get('FromPort'), perm.get('ToPort'),
                         peers, ' '.join(plab), own, desc=' '.join(x for x in desc if x))
    return True


def azure_analyze(ctx, f, doc):
    found, scope = False, os.path.abspath(f)

    def nsg_obj(obj, name, line):
        nsg = nsg_entry(ctx, (scope, name), f, line, name, True)
        props = obj.get('properties') if isinstance(obj.get('properties'), dict) else obj
        for rule in props.get('securityRules') or []:
            if isinstance(rule, dict):
                rp = dict(rule.get('properties') if isinstance(rule.get('properties'), dict)
                          else rule)
                rp.setdefault('name', rule.get('name'))
                az_rule(ctx, f, getattr(rule, 'line', line), rp, name, nsg)

    if isinstance(doc.get('securityRules'), list) or (
            isinstance(doc.get('properties'), dict) and
            isinstance(doc['properties'].get('securityRules'), list)):
        nsg_obj(doc, str(doc.get('name', 'nsg')), getattr(doc, 'line', 1))
        found = True
    for res in doc.get('resources') if isinstance(doc.get('resources'), list) else []:
        if not isinstance(res, dict):
            continue
        t = str(res.get('type', '')).lower()
        if t == 'microsoft.network/networksecuritygroups':
            nsg_obj(res, str(res.get('name', 'nsg')), getattr(res, 'line', 1))
            found = True
        elif t == 'microsoft.network/networksecuritygroups/securityrules':
            nm = str(res.get('name', '')).split('/')[0]
            nsg = nsg_entry(ctx, (scope, nm), f, getattr(res, 'line', 1), nm, False)
            rp = dict(res.get('properties') or {})
            rp.setdefault('name', res.get('name'))
            az_rule(ctx, f, getattr(res, 'line', 1), rp, nm, nsg)
            found = True
    return found


def gcp_json_analyze(ctx, f, doc):
    found = False
    for it in (doc if isinstance(doc, list) else [doc]):
        if not isinstance(it, dict) or not ('allowed' in it or 'denied' in it):
            continue
        found = True
        if it.get('disabled') is True:
            continue

        def lst(k):
            return [str(x) for x in flat(it.get(k))]
        gcp_rule(ctx, f, getattr(it, 'line', 1), {
            'name': str(it.get('name', '')), 'direction': it.get('direction'),
            'src': lst('sourceRanges'), 'dst': lst('destinationRanges'),
            'src_tags': lst('sourceTags') + lst('sourceServiceAccounts'),
            'tgt': lst('targetTags') + lst('targetServiceAccounts'),
            'desc': str(it.get('description', '')),
            'allow': [(a.get('IPProtocol'), a.get('ports')) for a in it.get('allowed') or []
                      if isinstance(a, dict)],
            'deny': [(a.get('IPProtocol'), a.get('ports')) for a in it.get('denied') or []
                     if isinstance(a, dict)]})
    return found


# ---------------------------------------------------------------- generic policies / switch ports
def norm_key(k):
    k = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', str(k))
    return re.sub(r'[^a-z0-9]+', '_', k.lower()).strip('_')


G_ACTION = ('action', 'access', 'policy', 'verdict', 'decision', 'permission', 'rule_action',
            'target', 'rule')
G_SRC = ('source', 'src', 'from', 'sources', 'source_address', 'source_addresses', 'src_addr',
         'src_address', 'source_ip', 'source_ips', 'source_cidr', 'source_cidrs', 'source_ranges',
         'src_ip', 'src_cidr', 'source_network', 'source_networks', 'from_ip')
G_SRC_ZONE = ('source_zone', 'src_zone', 'from_zone', 'from_zones', 'source_zones', 'zone_from',
              'srczone', 'src_zones')
G_DST = ('destination', 'dst', 'to', 'destinations', 'destination_address',
         'destination_addresses', 'dst_addr', 'dst_address', 'destination_ip', 'destination_ips',
         'destination_cidr', 'dst_ip', 'dst_cidr', 'dest', 'dest_ip', 'destination_network',
         'to_ip')
G_DST_ZONE = ('destination_zone', 'dst_zone', 'to_zone', 'to_zones', 'destination_zones',
              'zone_to', 'dstzone', 'dst_zones')
G_PORT = ('port', 'ports', 'dport', 'dst_port', 'dst_ports', 'destination_port',
          'destination_ports', 'dest_port', 'service', 'services', 'application', 'applications',
          'port_range')
G_PROTO = ('protocol', 'proto', 'ip_protocol')
G_DIR = ('direction', 'dir', 'chain', 'type', 'traffic_direction')
G_DEFAULT = ('default_action', 'default_policy', 'default', 'default_rule', 'default_inbound',
             'default_inbound_action', 'policy', 'default_verdict')
ALLOW_WORDS = {'allow', 'accept', 'permit', 'pass', 'allowed', 'limit'}
DENY_WORDS = {'deny', 'drop', 'reject', 'block', 'denied', 'discard'}
DIR_WORDS = {'ingress': 'ingress', 'inbound': 'ingress', 'in': 'ingress', 'input': 'ingress',
             'egress': 'egress', 'outbound': 'egress', 'out': 'egress', 'output': 'egress',
             'forward': 'forward'}


def _first(nd, keys):
    for k in keys:
        if k in nd and nd[k] not in (None, '', []):
            return nd[k]
    return None


def _tokens(v):
    return [t.strip() for x in flat(v) for t in str(x).split(',') if t.strip()]


def is_generic_rule(nd):
    act = _first(nd, G_ACTION)
    return isinstance(act, str) and act.strip().lower() in (ALLOW_WORDS | DENY_WORDS) and \
        any(k in nd for k in G_SRC + G_SRC_ZONE + G_DST + G_DST_ZONE + G_PORT)


def generic_rule(ctx, f, d, nd):
    action = 'allow' if str(_first(nd, G_ACTION)).strip().lower() in ALLOW_WORDS else 'deny'
    szones, dzones = _tokens(_first(nd, G_SRC_ZONE)), _tokens(_first(nd, G_DST_ZONE))
    src = _tokens(_first(nd, G_SRC)) + ['zone:' + z for z in szones]
    dst = _tokens(_first(nd, G_DST)) + ['zone:' + z for z in dzones]
    src = ['any' if t.startswith('zone:') and is_any_tok(t[5:]) else t for t in src] or ['any']
    dst = ['any' if t.startswith('zone:') and is_any_tok(t[5:]) else t for t in dst] or ['any']
    protos, pr = set(), []
    p_explicit = _first(nd, G_PROTO)
    port_v = _first(nd, G_PORT)
    if port_v is None:
        pr = None
    else:
        for it in _tokens(port_v):
            m = re.fullmatch(r'(tcp|udp|sctp|icmp)[/:](.+)', it, re.I) or None
            m2 = re.fullmatch(r'(.+)/(tcp|udp|sctp)', it, re.I) if not m else None
            if m:
                protos.add(m.group(1).lower())
                it = m.group(2)
            elif m2:
                protos.add(m2.group(2).lower())
                it = m2.group(1)
            rr = port_ranges(it)
            if rr is None:
                pr = None
                break
            pr.extend(rr)
    proto = norm_proto(p_explicit) if p_explicit is not None else \
        (protos.pop() if len(protos) == 1 else 'any')
    dv = _first(nd, G_DIR)
    direction = DIR_WORDS.get(str(dv).strip().lower(), 'any') if dv is not None else 'any'
    desc = ' '.join(str(nd.get(k) or '') for k in ('name', 'description', 'comment', 'remark'))
    r = FwRule(f, getattr(d, 'line', 1), 'generic', action, direction, proto, pr, src=src, dst=dst,
               src_labels=' '.join([sym_labels(src)] + szones),
               dst_labels=' '.join([sym_labels(dst)] + dzones), desc=desc)
    ctx.rules.append(r)


def generic_iface(d, nd):
    def sub(k):
        v = nd.get(k)
        return {norm_key(a): b for a, b in v.items()} if isinstance(v, dict) else {}
    sp, trunk, access = sub('switchport'), sub('trunk'), sub('access')
    mode = str(nd.get('mode') or nd.get('switchport_mode') or sp.get('mode') or '').lower()
    if not re.match(r'(trunk|access|dynamic)', mode):
        return None

    def get(*ks):
        for src in (nd, sp, trunk, access):
            for k in ks:
                if src.get(k) not in (None, ''):
                    return src[k]
        return None
    neg = get('dtp', 'negotiation', 'negotiate')
    return {'name': str(nd.get('name') or nd.get('interface') or ''),
            'desc': str(nd.get('description') or ''), 'mode': mode.replace('_', ' '),
            'native': get('native_vlan', 'trunk_native_vlan'),
            'allowed': get('allowed_vlans', 'trunk_allowed_vlans', 'allowed_vlan'),
            'nonegotiate': get('nonegotiate') is True or
            str(neg).lower() in ('false', 'off', 'disabled', 'no'),
            'access_vlan': get('access_vlan', 'vlan', 'vlan_id'),
            'shutdown': nd.get('shutdown') is True or nd.get('enabled') is False,
            'line': getattr(d, 'line', 1)}


def generic_analyze(ctx, f, doc):
    ifaces = []

    def walk(node, depth):
        if depth > 60:
            return
        if isinstance(node, dict):
            nd = {norm_key(k): v for k, v in node.items()}
            if is_generic_rule(nd):
                generic_rule(ctx, f, node, nd)
            else:
                it = generic_iface(node, nd)
                if it:
                    ifaces.append(it)
                rule_lists = [v for v in node.values() if isinstance(v, list) and any(
                    isinstance(x, dict) and is_generic_rule({norm_key(k): y for k, y in x.items()})
                    for x in v)]
                dv = _first(nd, G_DEFAULT)
                if isinstance(dv, dict):
                    dv = _first({norm_key(k): v for k, v in dv.items()}, G_ACTION)
                if rule_lists and isinstance(dv, str) and dv.strip().lower() in ALLOW_WORDS:
                    kl = getattr(node, 'klines', None) or {}
                    dline = next((kl[k] for k in node if norm_key(k) in G_DEFAULT and k in kl),
                                 getattr(node, 'line', 1))
                    ctx.add('SEG-NO-DEFAULT-DENY', f, dline,
                            'policy default action is "%s": traffic not matched by a rule is allowed'
                            % dv.strip(), 'default: %s' % dv)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    walk(v, depth + 1)
        elif isinstance(node, list):
            for v in node:
                if isinstance(v, (dict, list)):
                    walk(v, depth + 1)
    walk(doc, 0)
    if ifaces:
        switch_checks(ctx, f, ifaces, {})


def switch_checks(ctx, f, ifaces, vlan_names):
    """Shared by Cisco IOS config and generic switch-port inventories."""
    access = {}
    for it in ifaces:
        if it.get('shutdown'):
            continue
        name, mode = it['name'], it['mode']
        ev = '%s switchport mode %s' % (name, mode)
        if mode.startswith('dynamic'):
            ctx.add('SEG-VLAN-HOPPING', f, it['line'], 'interface %s negotiates trunking via DTP '
                    '(mode %s): switch-spoofing VLAN hopping' % (name, mode), ev)
        elif mode == 'unset':
            ctx.add('SEG-VLAN-HOPPING', f, it['line'], 'interface %s sets an access VLAN but not '
                    '"switchport mode access": DTP may still negotiate a trunk' % name, ev,
                    severity='medium')
        elif mode == 'trunk':
            probs = []
            if str(it.get('native') if it.get('native') is not None else '1').strip() in ('1', ''):
                probs.append('native VLAN is 1 (double-tagging)')
            if str(it.get('allowed') or 'all').strip().lower() in ('all', '1-4094', '1-4095'):
                probs.append('trunk carries all VLANs (no allowed-VLAN pruning)')
            if not it.get('nonegotiate'):
                probs.append('DTP not disabled (no nonegotiate)')
            if probs:
                ctx.add('SEG-VLAN-HOPPING', f, it['line'], 'trunk %s: %s' % (name, '; '.join(probs)),
                        ev)
        if mode in ('access', 'unset'):
            access.setdefault(str(it.get('access_vlan') or '1').strip(), []).append(it)
    n_access = sum(len(v) for v in access.values())
    if n_access >= 3 and len(access) == 1:
        vlan, members = next(iter(access.items()))
        ctx.add('SEG-FLAT-NETWORK', f, members[0]['line'], '%d access ports are all in VLAN %s: every '
                'host shares one broadcast domain' % (len(members), vlan),
                ', '.join(m['name'] for m in members[:6]))
    for vlan, members in access.items():
        prod = [m for m in members if Z_PROD.search(norm_label(m['desc'], m['name']))]
        dev = [m for m in members if Z_NONPROD.search(norm_label(m['desc'], m['name']))]
        vname = norm_label(vlan_names.get(vlan, ''))
        if (prod and dev) or (Z_PROD.search(vname) and Z_NONPROD.search(vname)):
            at = (dev or prod or members)[0]
            ctx.add('SEG-PROD-DEV-MIXED', f, at['line'], 'VLAN %s mixes production and non-production '
                    'hosts (%s)' % (vlan, ', '.join(m['desc'] or m['name'] for m in (prod + dev)[:6])),
                    'vlan %s' % vlan)


def structured_analyze(ctx, f, doc):
    if isinstance(doc, dict):
        if cfn_analyze(ctx, f, doc):
            return
        if 'apiVersion' in doc and 'kind' in doc:
            k8s_analyze(ctx, f, doc)
            return
        if azure_analyze(ctx, f, doc):
            return
    if isinstance(doc, (dict, list)):
        if awscli_analyze(ctx, f, doc) or gcp_json_analyze(ctx, f, doc):
            return
        generic_analyze(ctx, f, doc)


# ---------------------------------------------------------------- iptables (save format or commands)
IPT_CMD = re.compile(r'^(?:sudo\s+)?(?:\S*/)?ip6?tables(?:-legacy|-nft)?\s+(.*)$')
IPT_ALIAS = {'--source': '-s', '--src': '-s', '--destination': '-d', '--dst': '-d',
             '--protocol': '-p', '--in-interface': '-i', '--out-interface': '-o', '--jump': '-j',
             '--goto': '-j', '-g': '-j', '--match': '-m', '--destination-port': '--dport',
             '--destination-ports': '--dports', '--table': '-t', '--append': '-A',
             '--insert': '-I', '--policy': '-P'}
IPT_MATCH_KEYS = ('-s', '-d', '-p', '-i', '-o', '--dport', '--dports', '--state', '--ctstate',
                  '--match-set', '--src-range', '--dst-range', '--pkt-type', '--dst-type',
                  '--icmp-type', '--icmpv6-type', '--sport', '--sports', '--mac-source')


def ipt_opts(args):
    o, neg, i = {'!': set(), 'm': []}, False, 0
    while i < len(args):
        a = args[i]
        if a == '!':
            neg = True
            i += 1
            continue
        key = IPT_ALIAS.get(a, a)
        val = args[i + 1] if i + 1 < len(args) else ''
        if not key.startswith('-') or (val.startswith('-') and not re.match(r'-\d', val)) or not val:
            o.setdefault(key, True)
            i += 1
            neg = False
            continue
        if val == '!':
            neg = True
            val = args[i + 2] if i + 2 < len(args) else ''
            i += 1
        if neg:
            o['!'].add(key)
        if key == '-m':
            o['m'].append(val)
        elif key == '--match-set':
            o.setdefault(key, val + ' ' + (args[i + 2] if i + 2 < len(args) else ''))
            i += 1
        else:
            o.setdefault(key, val)
        i += 2
        neg = False
    return o


def chain_dir(chain):
    c = chain.lower()
    if 'input' in c or c == 'prerouting':
        return 'ingress'
    if 'output' in c:
        return 'egress'
    if 'forward' in c:
        return 'forward'
    return 'any'


def ipt_parse(ctx, f, text):
    table, policies, info, seen = 'filter', {}, {}, False
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith('#') or s == 'COMMIT':
            continue
        if s.startswith('*'):
            table = s[1:].strip()
            continue
        m = re.match(r'^:(\S+)\s+(\S+)', s)
        if m:
            seen = True
            if m.group(2) != '-':
                policies[(table, m.group(1))] = (m.group(2).upper(), no, s)
            continue
        cm = IPT_CMD.match(s)
        try:
            toks = shlex.split(cm.group(1) if cm else s)
        except ValueError:
            toks = (cm.group(1) if cm else s).split()
        tbl = 'filter' if cm else table
        for i, t in enumerate(toks):
            if IPT_ALIAS.get(t, t) == '-t' and i + 1 < len(toks):
                tbl = toks[i + 1]
                del toks[i:i + 2]
                break
        if not toks:
            continue
        op = IPT_ALIAS.get(toks[0], toks[0])
        if op == '-P' and len(toks) >= 3:
            seen = True
            policies[(tbl, toks[1])] = (toks[2].upper(), no, s)
            continue
        if op not in ('-A', '-I') or len(toks) < 2:
            continue
        seen = True
        chain, rest = toks[1], toks[2:]
        if op == '-I' and rest and rest[0].isdigit():
            rest = rest[1:]
        st = info.setdefault((tbl, chain), {'rules': 0, 'deny': False, 'catchall': False})
        st['rules'] += 1
        ipt_rule(ctx, f, no, s, tbl, chain, ipt_opts(rest), st)
    if not seen:
        return False
    # A fragment that only touches custom chains (ufw user.rules) does not define host policy.
    builtin = any(t == 'filter' and c in ('INPUT', 'FORWARD', 'OUTPUT')
                  for t, c in list(policies) + list(info))
    for chain in ('INPUT', 'FORWARD', 'OUTPUT'):
        st = info.get(('filter', chain), {'rules': 0, 'deny': False, 'catchall': False})
        pol = policies.get(('filter', chain))
        if pol is None and not st['rules'] and (chain != 'OUTPUT' or not builtin):
            continue
        pname, pline, praw = pol if pol else ('ACCEPT (default)', 1, 'no -P %s policy set' % chain)
        if not pname.startswith('ACCEPT'):
            continue
        if chain == 'OUTPUT':
            if not st['deny']:
                ctx.add('SEG-NO-EGRESS-FILTER', f, pline, 'OUTPUT chain policy is %s and no OUTPUT '
                        'rule drops traffic: all egress allowed' % pname, praw)
        elif not st['catchall']:
            ctx.add('SEG-NO-DEFAULT-DENY', f, pline, '%s chain policy is %s with no final '
                    'DROP/REJECT rule' % (chain, pname), praw)
    return True


def ipt_rule(ctx, f, no, raw, tbl, chain, o, st):
    target = str(o.get('-j', '')).upper()
    action = {'ACCEPT': 'allow', 'DROP': 'deny', 'REJECT': 'deny', 'DNAT': 'dnat'}.get(target)
    if action is None:
        return
    if action == 'deny':
        st['deny'] = True
        if not any(k in o for k in IPT_MATCH_KEYS):
            st['catchall'] = True
        return
    state = str(o.get('--state') or o.get('--ctstate') or '').upper()
    if state and 'NEW' not in state and not ({'--state', '--ctstate'} & o['!']):
        return
    lo_in = o.get('-i') in ('lo', 'lo+') and '-i' not in o['!']
    lo_out = o.get('-o') in ('lo', 'lo+') and '-o' not in o['!']
    if lo_in or lo_out:
        return
    in_if = '' if '-i' in o['!'] else str(o.get('-i', ''))
    out_if = '' if '-o' in o['!'] else str(o.get('-o', ''))

    def addrs(key, rng, side):
        if key in o['!'] or rng in o['!']:
            return ['any'], ''
        toks = [t for t in str(o[key]).split(',') if t] if key in o else []
        labs = []
        if rng in o:
            toks.append('range:%s' % o[rng])
        ms = str(o.get('--match-set', '')).split()
        if len(ms) == 2 and ms[1].split(',')[0] == side:
            toks.append('set:' + ms[0])
            labs.append(ms[0])
        return toks or ['any'], ' '.join(labs)
    src, slab = addrs('-s', '--src-range', 'src')
    dst, dlab = addrs('-d', '--dst-range', 'dst')
    proto = 'any' if '-p' in o['!'] else o.get('-p', 'any')
    ports = None
    pv = o.get('--dports', o.get('--dport'))
    if pv is not None and not ({'--dport', '--dports'} & o['!']):
        ports = port_ranges(str(pv).replace(':', '-'))
    flags, any_inet = set(), False
    if str(o.get('--pkt-type', '')).lower() in ('multicast', 'broadcast') or \
            str(o.get('--dst-type', '')).upper() in ('MULTICAST', 'BROADCAST'):
        flags.add('mcast')
    direction = chain_dir(chain)
    if action == 'dnat':
        to = str(o.get('--to-destination', ''))
        m = re.match(r'^\[?([0-9a-fA-F:.]+?)\]?(?::(\d+)(?:-\d+)?)?$', to)
        if not m:
            return
        dst, direction, any_inet = [m.group(1)], 'ingress', True
        if m.group(2) and ports is not None and not any(
                lo <= int(m.group(2)) <= hi for lo, hi in ports):
            ports = ports + [(int(m.group(2)), int(m.group(2)))]
    implicit = direction in ('ingress', 'egress') and dst == ['any'] and action != 'dnat' \
        and chain.upper() in ('INPUT', 'OUTPUT')
    r = FwRule(f, no, 'iptables', 'allow', direction, proto, ports,
               src=src if direction != 'egress' or chain.upper() != 'OUTPUT' else ['self'],
               dst=[] if (implicit and direction == 'ingress') else dst,
               src_labels=slab, dst_labels=' '.join([dlab, out_if]).strip(),
               ctx_labels=in_if, implicit_dst=implicit and direction == 'ingress',
               desc=str(o.get('--comment', '')), raw=raw, any_is_internet=any_inet,
               icmp_restricted=('--icmp-type' in o or '--icmpv6-type' in o), flags=flags)
    ctx.rules.append(r)


# ---------------------------------------------------------------- nftables ruleset
NFT_BLOCK = re.compile(r'^(table|chain|set|map|flowtable|counter|quota|limit|secmark|synproxy|'
                       r'ct\s+\w+)\b\s*(.*)$')
NFT_CATCHALL = re.compile(r'^(?:(?:counter(?:\s+packets\s+\d+\s+bytes\s+\d+)?|log(?:\s+prefix\s+'
                          r'"[^"]*")?(?:\s+level\s+\w+)?|limit\s+rate\s+\S+(?:\s+\S+)?)\s+)*'
                          r'(?:drop|reject(?:\s+with\s+.+)?)$')


def _nft_vals(s):
    s = s.strip().strip('"')
    if s.startswith('{'):
        return [x.strip().strip('"') for x in s.strip('{} ').split(',') if x.strip()]
    return [s]


def nft_stmt(ctx, f, cur, stmt, no):
    m = re.match(r'type\s+(\w+)\s+hook\s+(\w+)', stmt)
    if m:
        cur['type'], cur['hook'] = m.group(1), m.group(2)
        return
    m = re.match(r'policy\s+(\w+)', stmt)
    if m:
        cur['policy'] = m.group(1).lower()
        return
    verdicts = re.findall(r'\b(accept|drop|reject|dnat)\b', stmt)
    if not verdicts:
        return
    v = verdicts[-1]
    if v in ('drop', 'reject'):
        cur['deny'] = True
        if NFT_CATCHALL.match(stmt):
            cur['catchall'] = True
        return
    st = re.search(r'\bct\s+state\s+(\{[^}]*\}|\S+)', stmt)
    if st and 'new' not in st.group(1) and re.search(r'established|related|invalid', st.group(1)):
        return
    iif = re.search(r'\b(?:iif|iifname)\s+(\{[^}]*\}|"[^"]*"|\S+)', stmt)
    oif = re.search(r'\b(?:oif|oifname)\s+(\{[^}]*\}|"[^"]*"|\S+)', stmt)
    if (iif and _nft_vals(iif.group(1)) == ['lo']) or (oif and _nft_vals(oif.group(1)) == ['lo']):
        return

    def addr(kind):
        mm = re.search(r'\b(?:ip|ip6)\s+%s\s+(!=\s*)?(\{[^}]*\}|@\S+|\S+)' % kind, stmt)
        if not mm:
            return ['any'], ''
        if mm.group(1):
            return ['any'], ''
        if mm.group(2).startswith('@'):
            return ['set:' + mm.group(2)[1:]], mm.group(2)[1:]
        return _nft_vals(mm.group(2)), ''
    src, slab = addr('saddr')
    dst, dlab = addr('daddr')
    proto, ports = 'any', None
    pm = re.search(r'\b(tcp|udp|sctp|th)\s+dport\s+(!=\s*)?(\{[^}]*\}|@\S+|\S+)', stmt)
    if pm:
        proto = 'any' if pm.group(1) == 'th' else pm.group(1)
        if not pm.group(2) and not pm.group(3).startswith('@'):
            ports = port_ranges(_nft_vals(pm.group(3)))
        elif pm.group(3).startswith('@'):
            ports = []
    lp = re.search(r'\b(?:meta\s+l4proto|ip\s+protocol|ip6\s+nexthdr)\s+(\{[^}]*\}|\S+)', stmt)
    if lp and not pm:
        vals = _nft_vals(lp.group(1))
        proto = vals[0] if len(vals) == 1 else 'any'
    icmp_r = bool(re.search(r'\bicmp(?:v6)?\s+type\b', stmt))
    if icmp_r and proto == 'any':
        proto = 'icmpv6' if 'icmpv6' in stmt else 'icmp'
    flags = set()
    if re.search(r'\b(?:meta\s+pkttype|fib\s+daddr\s+type)\s+(\{[^}]*\}|\S+)', stmt) and \
            re.search(r'multicast|broadcast', stmt):
        flags.add('mcast')
    direction = {'input': 'ingress', 'output': 'egress', 'forward': 'forward',
                 'prerouting': 'ingress'}.get(cur.get('hook') or '', 'any')
    any_inet = False
    if v == 'dnat':
        dm = re.search(r'\bdnat\s+(?:ip6?\s+)?to\s+\[?([0-9a-fA-F:.]+?)\]?(?::(\d+))?(?:\s|$)', stmt)
        if not dm:
            return
        dst, direction, any_inet = [dm.group(1)], 'ingress', True
        if dm.group(2) and ports is not None and not any(
                lo <= int(dm.group(2)) <= hi for lo, hi in ports):
            ports = ports + [(int(dm.group(2)), int(dm.group(2)))]
    implicit = cur.get('hook') == 'input' and dst == ['any']
    ctx.rules.append(FwRule(
        f, no, 'nftables', 'allow', direction, proto, ports,
        src=['self'] if cur.get('hook') == 'output' else src, dst=[] if implicit else dst,
        src_labels=slab, dst_labels=' '.join([dlab] + (_nft_vals(oif.group(1)) if oif else [])),
        ctx_labels=' '.join(_nft_vals(iif.group(1))) if iif else '', implicit_dst=implicit,
        raw=stmt, any_is_internet=any_inet, icmp_restricted=icmp_r, flags=flags))


def nft_parse(ctx, f, text):
    stack, chains, cur, table = [], [], None, ''
    buf, depth, bline = '', 0, 1

    def flush(stmt):
        if stmt and stack and stack[-1] == 'chain' and cur is not None:
            nft_stmt(ctx, f, cur, stmt, bline)
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.split('#', 1)[0]
        for ch in s:
            if ch == '{':
                bm = NFT_BLOCK.match(buf.strip()) if depth == 0 else None
                if bm:
                    kind = bm.group(1).split()[0]
                    stack.append(kind)
                    if kind == 'table':
                        table = bm.group(2).strip()
                    elif kind == 'chain':
                        cur = {'name': bm.group(2).strip(), 'table': table, 'hook': None,
                               'policy': None, 'type': None, 'line': no, 'deny': False,
                               'catchall': False}
                        chains.append(cur)
                    buf = ''
                    continue
                depth += 1
                buf += ch
            elif ch == '}':
                if depth == 0:
                    flush(buf.strip())
                    buf = ''
                    if stack and stack.pop() == 'chain':
                        cur = None
                    continue
                depth -= 1
                buf += ch
            elif ch == ';' and depth == 0:
                flush(buf.strip())
                buf = ''
            else:
                if not buf.strip():
                    bline = no
                buf += ch
        if depth == 0:
            flush(buf.strip())
            buf = ''
        else:
            buf += ' '
    filt = [c for c in chains if c['type'] == 'filter' and c['hook']]
    for c in filt:
        pol = c['policy'] or 'accept'
        ev = 'chain %s hook %s policy %s' % (c['name'], c['hook'], pol)
        if c['hook'] in ('input', 'forward') and pol == 'accept' and not c['catchall']:
            ctx.add('SEG-NO-DEFAULT-DENY', f, c['line'], 'nftables %s chain "%s" has policy accept '
                    'and no final drop/reject rule' % (c['hook'], c['name']), ev)
        elif c['hook'] == 'output' and pol == 'accept' and not c['deny']:
            ctx.add('SEG-NO-EGRESS-FILTER', f, c['line'], 'nftables output chain "%s" accepts all '
                    'egress (policy accept, no drop rule)' % c['name'], ev)
    if filt and not any(c['hook'] == 'output' for c in filt):
        ctx.add('SEG-NO-EGRESS-FILTER', f, filt[0]['line'], 'ruleset has no output hook chain: all '
                'egress is allowed', 'table %s' % filt[0]['table'])
    return bool(chains)


# ---------------------------------------------------------------- OpenBSD pf
PF_SKIP_ARG = {'label', 'tag', 'tagged', 'queue', 'route-to', 'reply-to', 'dup-to', 'user', 'group',
               'tos', 'probability', 'rtable', 'max-mss', 'set', 'flags', 'os', 'divert-to',
               'divert-packet', 'af-to', 'prio', 'once'}


def pf_parse(ctx, f, text):
    macros, tables, lines, cont, cstart = {}, {}, [], '', 0
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.split('#', 1)[0].rstrip()
        if s.endswith('\\'):
            cstart = cstart or no
            cont += s[:-1] + ' '
            continue
        if cont:
            s, cont, start = cont + s, '', cstart
            cstart = 0
        else:
            start = no
        if s.strip():
            lines.append((start, s.strip()))
    rules, first_pass, block_in, block_out = 0, None, None, None
    egress_rule = False
    for no, s in lines:
        m = re.match(r'^([A-Za-z_]\w*)\s*=\s*"?(.*?)"?\s*$', s)
        if m and not re.match(r'^(pass|block|match|rdr|nat|binat)\b', s):
            macros[m.group(1)] = m.group(2)
            continue
        m = re.match(r'^table\s+<([^>]+)>[^{]*\{([^}]*)\}', s)
        if m:
            tables[m.group(1)] = [x for x in re.split(r'[\s,]+', m.group(2)) if x]
            continue
        kw = s.split()[0]
        if kw not in ('pass', 'block', 'rdr', 'match'):
            continue
        r = pf_rule(s, macros, tables)
        if r is None:
            continue
        rules += 1
        if kw == 'block':
            if r['all'] or not (r['from'] or r['to'] or r['proto'] or r['ports'] is not None):
                if r['dir'] in ('in', 'any'):
                    block_in = block_in or no
                if r['dir'] in ('out', 'any'):
                    block_out = block_out or no
            continue
        if kw == 'match' and not r['rdr']:
            continue
        first_pass = first_pass or no
        direction = 'ingress' if r['rdr'] else {'in': 'ingress', 'out': 'egress'}.get(r['dir'], 'any')
        if direction == 'egress' and r['dst'] == ['any'] and not r['proto'] and r['ports'] is None:
            egress_rule = True
        ctx.rules.append(FwRule(
            f, no, 'pf', 'allow', direction, r['proto'] or 'any', r['ports'],
            src=r['src'], dst=r['rdr'] or r['dst'], src_labels=r['slab'],
            dst_labels=r['dlab'] + (' ' + r['iflab'] if direction == 'egress' else ''),
            ctx_labels=r['iflab'] if direction != 'egress' else '', raw=s,
            any_is_internet=bool(r['rdr']), icmp_restricted=r['icmp'], flags=r['flags']))
    if not rules:
        return False
    if first_pass and not block_in:
        ctx.add('SEG-NO-DEFAULT-DENY', f, first_pass, 'pf ruleset has no default "block" rule: '
                'unmatched traffic passes', 'no "block all" / "block in all"')
    if block_in and not block_out and not egress_rule:
        ctx.add('SEG-NO-EGRESS-FILTER', f, block_in, 'pf blocks inbound by default but has no '
                '"block out" default: all egress passes', 'block in without block out')
    return True


def pf_rule(s, macros, tables):
    toks = re.findall(r'\{[^}]*\}|<[^>]+>|"[^"]*"|\S+', s)
    r = {'dir': 'any', 'proto': None, 'src': ['any'], 'dst': ['any'], 'ports': None, 'all': False,
         'from': False, 'to': False, 'rdr': None, 'icmp': False, 'slab': '', 'dlab': '',
         'iflab': '', 'flags': set()}

    def resolve(t):
        t = t.strip('"')
        if t.startswith('$'):
            name = t[1:]
            return [x for x in re.split(r'[\s,{}]+', macros.get(name, name)) if x], name
        if t.startswith('<') and t.endswith('>'):
            name = t[1:-1]
            return tables.get(name, ['table:' + name]), name
        if t.startswith('{'):
            vals, labs = [], []
            for x in re.split(r'[\s,]+', t.strip('{}')):
                if x:
                    v, lab = resolve(x)
                    vals += v
                    labs.append(lab)
            return vals, ' '.join(labs)
        return [t], (t if to_net(t) is None and not is_any_tok(t) else '')

    def ports_at(j):
        if j < len(toks) and toks[j] == 'port':
            j += 1
            op = toks[j] if j < len(toks) else ''
            if op in ('=', '!=', '<', '>', '<=', '>='):
                j += 1
                val = toks[j] if j < len(toks) else ''
                vals = port_ranges(resolve(val)[0])
                if op == '!=' or vals is None:
                    return None, j + 1
                if op in ('>', '>='):
                    return [(min(lo for lo, _ in vals) + (op == '>'), 65535)] if vals else [], j + 1
                if op in ('<', '<='):
                    return [(1, max(hi for _, hi in vals) - (op == '<'))] if vals else [], j + 1
                return vals, j + 1
            vals = port_ranges([x.replace(':', '-') for x in resolve(op)[0]])
            if j + 2 < len(toks) + 1 and j + 1 < len(toks) and toks[j + 1] in ('><', '<>', ':'):
                vals = ports_from_to(op, toks[j + 2]) if j + 2 < len(toks) else vals
                return vals, j + 3
            return vals, j + 1
        return 'none', j

    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ('in', 'out'):
            r['dir'] = t
        elif t == 'on':
            i += 1
            if i < len(toks) and toks[i] == '!':
                i += 1  # "on ! if": every interface but one, so no zone context
            else:
                vals, lab = resolve(toks[i]) if i < len(toks) else ([], '')
                if any(v in ('lo', 'lo0') for v in vals):
                    return None
                r['iflab'] += ' %s %s' % (' '.join(vals), lab)
                if 'egress' in vals:
                    r['iflab'] += ' wan'
        elif t == 'proto':
            i += 1
            vals = resolve(toks[i])[0] if i < len(toks) else []
            r['proto'] = norm_proto(vals[0]) if len(vals) == 1 else 'any'
        elif t == 'all':
            r['all'] = True
        elif t in ('from', 'to'):
            i += 1
            neg = i < len(toks) and toks[i] == '!'
            if neg:
                i += 1
            if i < len(toks) and toks[i] != 'port':
                vals, lab = resolve(toks[i])
                if any(v in ('urpf-failed', 'no-route') for v in vals):
                    return None
                r['src' if t == 'from' else 'dst'] = ['any'] if neg else vals
                r['slab' if t == 'from' else 'dlab'] = lab
                r[t] = True
                i += 1
            pv, j = ports_at(i)
            if pv != 'none':
                if t == 'to':
                    r['ports'] = pv
                r[t] = True
                i = j
            continue
        elif t in ('rdr-to', 'nat-to', 'binat-to', '->'):
            i += 1
            if i < len(toks) and t in ('rdr-to', '->'):
                tgt = resolve(toks[i])[0]
                if t == '->' and not s.startswith('rdr'):
                    tgt = None
                if tgt:
                    r['rdr'] = tgt
                    pv, j = ports_at(i + 1)
                    if pv not in ('none', None) and r['ports'] is not None:
                        r['ports'] = r['ports'] + pv
                    i = j if pv != 'none' else i + 1
                    continue
        elif t in ('icmp-type', 'icmp6-type'):
            r['icmp'] = True
            i += 1
        elif t in ('keep', 'modulate', 'synproxy'):
            i += 1
        elif t in PF_SKIP_ARG:
            i += 1
        i += 1
    return r


# ---------------------------------------------------------------- Cisco IOS / ASA
CISCO_HINT = re.compile(r'^(?:access-list\s|ip access-list\s|ipv6 access-list\s|object-group\s|'
                        r'interface\s+\S+|\s+switchport\s|hostname\s|ip multicast-routing)', re.M)
ICMP_KW = {'log', 'log-input', 'time-range', 'inactive', 'dscp', 'precedence', 'tos', 'ttl',
           'fragments', 'option', 'established'}


def mask_to_cidr(addr, mask):
    try:
        m = int(ipaddress.IPv4Address(mask))
    except ValueError:
        return addr
    if m in (0, 0xFFFFFFFF):
        return '0.0.0.0/0' if addr == '0.0.0.0' else addr + '/32'
    b = bin(m)[2:].zfill(32)
    if re.fullmatch(r'1+0*', b):
        plen = b.count('1')
    elif re.fullmatch(r'0+1+', b):
        plen = 32 - b.count('1')
    else:
        return addr + '/32'
    try:
        return str(ipaddress.ip_network('%s/%d' % (addr, plen), strict=False))
    except ValueError:
        return addr


def cisco_addr(toks, i, objs):
    if i >= len(toks):
        return ['any'], '', i
    t = toks[i].lower()
    if t in ('any', 'any4', 'any6'):
        return ['any'], '', i + 1
    if t == 'host' and i + 1 < len(toks):
        return [toks[i + 1] + ('/128' if ':' in toks[i + 1] else '/32')], '', i + 2
    if t in ('object-group', 'object', 'interface') and i + 1 < len(toks):
        name = toks[i + 1]
        return objs.get(name, ['obj:' + name]), name, i + 2
    if to_net(t) is not None and i + 1 < len(toks) and re.match(r'^\d+\.\d+\.\d+\.\d+$', toks[i + 1]):
        return [mask_to_cidr(t, toks[i + 1])], '', i + 2
    if to_net(t) is not None:
        return [t], '', i + 1
    return ['name:' + toks[i]], toks[i], i + 1


def cisco_ports(toks, i):
    def pv(x):
        x = x.lower()
        return int(x) if x.isdigit() else SERVICE_NAMES.get(x)
    t = toks[i].lower() if i < len(toks) else ''
    if t == 'eq':
        vals, j = [], i + 1
        while j < len(toks) and pv(toks[j]) is not None:
            vals.append(pv(toks[j]))
            j += 1
        return [(v, v) for v in vals], j
    if t == 'range' and i + 2 < len(toks):
        a, b = pv(toks[i + 1]), pv(toks[i + 2])
        return ([(min(a, b), max(a, b))] if a is not None and b is not None else []), i + 3
    if t in ('gt', 'lt') and i + 1 < len(toks):
        v = pv(toks[i + 1])
        if v is None:
            return [], i + 2
        return ([(v + 1, 65535)] if t == 'gt' else [(1, max(v - 1, 1))]), i + 2
    if t == 'neq':
        return None, i + 2
    return None, i


def cisco_ace(ctx, f, no, raw, toks, acl, objs, remark, acl_ctx):
    action = toks[0].lower()
    if action not in ('permit', 'deny') or len(toks) < 3:
        return None
    toks = toks[1:]
    proto = toks[0].lower()
    i = 1
    if proto in ('object-group', 'object'):
        proto, i = 'svc:' + toks[1], 2
    src, slab, i = cisco_addr(toks, i, objs)
    if proto in ('tcp', 'udp'):
        _, i = cisco_ports(toks, i)
    dst, dlab, i = cisco_addr(toks, i, objs)
    ports = None
    if proto in ('tcp', 'udp'):
        ports, i = cisco_ports(toks, i)
    rest = [t.lower() for t in toks[i:]]
    if 'established' in rest or 'inactive' in rest:
        return None
    icmp_r = proto in ('icmp', 'icmp6', 'ipv6-icmp') and bool(rest) and rest[0] not in ICMP_KW
    flags = set()
    if ports and all(lo >= 1024 for lo, _ in ports) and sum(hi - lo + 1 for lo, hi in ports) > 10000:
        flags.add('ephemeral')
    return {'line': no, 'raw': raw, 'acl': acl, 'action': 'allow' if action == 'permit' else 'deny',
            'proto': proto, 'ports': ports, 'src': src, 'dst': dst, 'slab': slab, 'dlab': dlab,
            'desc': remark, 'icmp': icmp_r, 'flags': flags}


def cisco_parse(ctx, f, text):
    if not CISCO_HINT.search(text):
        return False
    objs, aces, ifaces, vlan_names, acl_ctx = {}, [], [], {}, {}
    cur_if = cur_acl = cur_obj = cur_vlan = None
    remark = ''
    std_acl = False
    for no, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.strip().startswith('!'):
            if raw.strip().startswith('!'):
                cur_if = cur_acl = cur_obj = cur_vlan = None
            continue
        s = raw.strip()
        toks = s.split()
        low = s.lower()
        if raw[:1] not in (' ', '\t'):
            cur_if = cur_acl = cur_obj = cur_vlan = None
            if low.startswith('interface '):
                cur_if = {'name': s.split(None, 1)[1], 'desc': '', 'mode': None, 'access_vlan': None,
                          'native': None, 'allowed': None, 'nonegotiate': False, 'shutdown': False,
                          'line': no, 'sw': False}
                ifaces.append(cur_if)
            elif re.match(r'ipv?6? ?access-list\s', low):
                m = re.match(r'ipv?6?\s*access-list\s+(?:(extended|standard)\s+)?(\S+)', low)
                cur_acl, std_acl = toks[-1], bool(m and m.group(1) == 'standard')
            elif low.startswith('access-list '):
                acl = toks[1]
                rest = toks[2:]
                if rest and rest[0].lower() == 'remark':
                    remark = ' '.join(rest[1:])
                    continue
                if rest and rest[0].lower() in ('standard', 'webtype', 'ethertype'):
                    continue
                if rest and rest[0].lower() == 'extended':
                    rest = rest[1:]
                if acl.isdigit() and (int(acl) < 100 or 1300 <= int(acl) <= 1999):
                    continue
                ace = cisco_ace(ctx, f, no, s, rest, acl, objs, remark, acl_ctx) if rest else None
                if ace:
                    aces.append(ace)
                remark = ''
            elif re.match(r'object(-group)? network\s', low):
                cur_obj = toks[-1]
                objs.setdefault(cur_obj, [])
            elif re.match(r'vlan\s+\d+$', low):
                cur_vlan = toks[1]
            elif re.match(r'access-group\s+\S+\s+(in|out)\s+interface\s+\S+', low):
                acl_ctx.setdefault(toks[1], []).append(toks[4])
            elif low == 'ip multicast-routing' or low.startswith('ip multicast-routing '):
                ctx.add('SEG-MULTICAST-ENABLED', f, no, 'multicast routing is enabled globally: '
                        'multicast is forwarded between routed segments', s)
            continue
        if cur_if is not None:
            if low.startswith('description '):
                cur_if['desc'] = s.split(None, 1)[1]
            elif low.startswith('switchport'):
                cur_if['sw'] = True
                m = re.match(r'switchport mode (.+)$', low)
                if m:
                    cur_if['mode'] = m.group(1).strip()
                m = re.match(r'switchport access vlan (\d+)', low)
                if m:
                    cur_if['access_vlan'] = m.group(1)
                m = re.match(r'switchport trunk native vlan (\d+)', low)
                if m:
                    cur_if['native'] = m.group(1)
                m = re.match(r'switchport trunk allowed vlan (?:add |remove |except )?(.+)$', low)
                if m:
                    cur_if['allowed'] = m.group(1).strip()
                if low == 'switchport nonegotiate':
                    cur_if['nonegotiate'] = True
            elif low == 'shutdown':
                cur_if['shutdown'] = True
            elif low.startswith('nameif '):
                cur_if['desc'] += ' ' + toks[1]
                cur_if['nameif'] = toks[1]
            elif re.match(r'ip(v6)? access-group \S+ in', low):
                acl_ctx.setdefault(toks[2], []).append(cur_if['name'] + ' ' + cur_if['desc'])
            elif low == 'ip directed-broadcast' or low.startswith('ip pim '):
                ctx.add('SEG-MULTICAST-ENABLED', f, no, 'interface %s: %s forwards broadcast/'
                        'multicast across segments' % (cur_if['name'], s), s)
        elif cur_acl is not None and not std_acl:
            t2 = toks[1:] if toks[0].isdigit() else toks
            if t2 and t2[0].lower() == 'remark':
                remark = ' '.join(t2[1:])
                continue
            ace = cisco_ace(ctx, f, no, s, t2, cur_acl, objs, remark, acl_ctx) if t2 else None
            if ace:
                aces.append(ace)
            remark = ''
        elif cur_obj is not None:
            m = re.match(r'(?:network-object\s+)?host\s+(\S+)', low)
            if m:
                objs[cur_obj].append(m.group(1) + '/32')
            else:
                m = re.match(r'(?:network-object|subnet)\s+(\S+)\s+(\S+)', low)
                if m and to_net(m.group(1)) is not None:
                    objs[cur_obj].append(mask_to_cidr(m.group(1), m.group(2)))
                elif m and m.group(1) == 'object':
                    objs[cur_obj].extend(objs.get(m.group(2), ['obj:' + m.group(2)]))
        elif cur_vlan is not None and low.startswith('name '):
            vlan_names[cur_vlan] = s.split(None, 1)[1]
    for a in aces:
        if a['action'] != 'allow':
            continue
        cl = ' '.join([a['acl']] + acl_ctx.get(a['acl'], []))
        ctx.rules.append(FwRule(f, a['line'], 'cisco_acl', 'allow', 'any', a['proto'], a['ports'],
                                src=a['src'], dst=a['dst'], src_labels=a['slab'],
                                dst_labels=a['dlab'], ctx_labels=cl, desc=a['desc'], raw=a['raw'],
                                icmp_restricted=a['icmp'], flags=a['flags']))
    sw = []
    for it in ifaces:
        if not it['sw']:
            continue
        mode = it['mode'] or ('unset' if it['access_vlan'] else None)
        if mode is None:
            continue
        it['mode'] = mode
        sw.append(it)
    if sw:
        switch_checks(ctx, f, sw, vlan_names)
    return True


def text_analyze(ctx, f, text):
    found = False
    if re.search(r'^\s*(?:\*(?:filter|nat|mangle|raw)\b|:[A-Z][\w-]*\s+(?:ACCEPT|DROP|-)\s|-A\s+\S+|'
                 r'(?:sudo\s+)?(?:\S*/)?ip6?tables(?:-legacy|-nft)?\s+-)', text, re.M):
        found = ipt_parse(ctx, f, text) or found
    if re.search(r'^\s*table\s+(?:ip|ip6|inet|arp|bridge|netdev)\s+\S+\s*\{', text, re.M):
        found = nft_parse(ctx, f, text) or found
    if re.search(r'^\s*(?:pass|block)(?:\s+(?:in|out|log|quick|on|all|inet6?|drop|return|proto|from|'
                 r'to)\b|\s*$)|^\s*rdr\s+(?:pass\s+)?on\s', text, re.M):
        found = pf_parse(ctx, f, text) or found
    found = cisco_parse(ctx, f, text) or found
    return found


# ---------------------------------------------------------------- per-rule checks
ZONE_RES = (Z_USER, Z_DMZ, Z_INTERNAL, Z_JUMP, Z_PROD, Z_NONPROD, Z_SECURE)


def describe(r):
    dst = ','.join(r.dst) if r.dst else 'attached workload'
    return '%s %s %s %s from %s to %s' % (r.action, r.direction, r.protocol, fmt_ports(r),
                                          ','.join(r.src), dst)


def _private(tokens):
    for t in tokens:
        n = to_net(t)
        if n is not None and n.prefixlen > 0 and n.is_private:
            return True
    return False


def _names(ports, table):
    return ', '.join('%s/%d' % (table[p], p) for p in ports)


def eval_rule(r):
    """Return [{rid, sev, msg, tech, subsumes}] for one normalized allow rule."""
    if r.action != 'allow':
        return []
    out = []

    def add(rid, msg, sev=None, tech=()):
        out.append({'rid': rid, 'sev': sev, 'msg': msg, 'tech': list(tech), 'subsumes': []})
    ing = r.direction in ('ingress', 'forward', 'any')
    egr = r.direction in ('egress', 'forward', 'any')
    sl, cl, dl = norm_label(r.src_labels), norm_label(r.ctx_labels), norm_label(r.dst_labels)
    ctx_inet = bool(Z_INET.search(cl))
    ctx_scoped = any(z.search(cl) for z in ZONE_RES) and not ctx_inet
    s_any = any(is_any_tok(t) for t in r.src)
    s_wide = [t for t in r.src if is_wide_net(to_net(t))]
    d_wide = [t for t in r.dst if is_wide_net(to_net(t))]
    s_inet = (s_any and (r.any_is_internet or ctx_inet)) or bool(Z_INET.search(sl))
    s_inet_zone = s_inet or ctx_inet
    src_broad = (s_any and not ctx_scoped) or bool(s_wide) or s_inet
    s_user = bool(Z_USER.search(sl) or Z_USER.search(cl) or Z_FROM_USER.search(norm_label(r.desc)))
    s_jump = bool(Z_JUMP.search(sl) or Z_JUMP.search(cl))
    s_dmz = bool(Z_DMZ.search(sl) or Z_DMZ.search(cl))
    s_prod, s_dev = bool(Z_PROD.search(sl + cl)), bool(Z_NONPROD.search(sl + cl))
    d_explicit_any = not r.implicit_dst and any(is_any_tok(t) for t in r.dst)
    d_anyish = r.implicit_dst or not r.dst or d_explicit_any
    dst_broad = r.direction in ('forward', 'any') and (d_explicit_any or bool(d_wide))
    d_internal = bool(Z_INTERNAL_STRICT.search(dl)) if r.implicit_dst else \
        bool(Z_INTERNAL.search(dl) or _private(r.dst))
    d_dmz, d_secure = bool(Z_DMZ.search(dl)), bool(Z_SECURE.search(dl))
    d_prod, d_dev = bool(Z_PROD.search(dl)), bool(Z_NONPROD.search(dl))
    all_svc = r.protocol == 'any' and r.ports is None
    broad_svc = (r.ports is None and r.protocol in ('tcp', 'udp', 'sctp', 'any')) or \
        (r.ports is not None and port_span(r) > 100)
    eph = 'ephemeral' in r.flags
    src_txt = ','.join(r.src[:4]) + (' (%s)' % r.ctx_labels.strip() if r.ctx_labels.strip() else '')
    dst_txt = ','.join(r.dst[:4]) if r.dst else 'attached workload (%s)' % r.dst_labels.strip()[:60]
    mc_only = bool(r.dst) and all(to_net(t) is not None and to_net(t).is_multicast for t in r.dst)
    eph = eph or mc_only
    adm = [] if eph else port_hits(r, ADMIN_PORTS)
    adm_tech = [PORT_TECH[p] for p in adm]
    iface_scoped = bool(re.search(r'[a-z]', cl)) and not ctx_inet
    if ing and s_any and all_svc and d_anyish:
        sev = 'high' if iface_scoped else None
        add('SEG-ANY-ANY', 'allows all traffic from any source%s to %s' % (
            ' on %s' % r.ctx_labels.strip() if iface_scoped else '',
            'any destination' if d_explicit_any or not r.dst else dst_txt), sev)
    if ing and s_inet_zone and d_internal and not d_dmz:
        add('SEG-INTERNET-TO-INTERNAL', 'internet-facing source %s reaches internal destination %s '
            'directly on %s/%s' % (src_txt, dst_txt, r.protocol, fmt_ports(r)))
    if ing and adm and (src_broad or dst_broad):
        add('SEG-ADMIN-PORT-OPEN', '%s reachable from %s%s' % (
            _names(adm, ADMIN_PORTS), src_txt, ' to any destination' if dst_broad else ''),
            'critical' if s_inet else 'high', adm_tech)
    db = [] if eph else port_hits(r, DB_PORTS)
    if ing and db and src_broad:
        add('SEG-DB-EXPOSED', 'database port(s) %s open to %s' % (_names(db, DB_PORTS), src_txt),
            'critical' if s_inet else 'high')
    lat = [] if eph else port_hits(r, LATERAL_PORTS)
    if ing and lat and (src_broad or dst_broad or s_user):
        add('SEG-LATERAL-PORTS', 'lateral-movement port(s) %s allowed from %s to %s' % (
            _names(lat, LATERAL_PORTS), src_txt, 'any destination' if d_explicit_any else dst_txt),
            'critical' if s_inet else 'high', [PORT_TECH[p] for p in lat])
    if ing and adm and s_user and not s_jump:
        who = (r.src_labels or r.ctx_labels).strip() or 'per rule description "%s"' % r.desc.strip()
        add('SEG-MGMT-NOT-ISOLATED', '%s reachable from a user network (%s)' % (
            _names(adm, ADMIN_PORTS), who[:80]),
            None, adm_tech)
    fired = {x['rid'] for x in out}
    if ing and (adm or (all_svc and not eph)) and d_secure and not s_jump \
            and 'self' not in r.flags and not ({'SEG-ADMIN-PORT-OPEN', 'SEG-MGMT-NOT-ISOLATED'} & fired):
        add('SEG-JUMP-HOST-MISSING', 'direct %s access to secure zone %s from %s, not via a '
            'bastion/jump host' % (_names(adm, ADMIN_PORTS) if adm else 'all-service', dst_txt, src_txt),
            None, adm_tech)
    if ing and s_dmz and (d_internal or d_secure) and not d_dmz and broad_svc:
        add('SEG-CROSS-ZONE-ALLOW', 'DMZ source %s may reach internal %s on %s/%s' % (
            src_txt, dst_txt, r.protocol, fmt_ports(r)))
    wides = (s_wide if ing else []) + (d_wide if egr else [])
    if wides:
        add('SEG-WIDE-CIDR', 'allow rule uses broad range(s) %s' % ', '.join(sorted(set(wides))))
    if ing and broad_svc and ((s_prod and not s_dev and d_dev and not d_prod) or
                              (s_dev and not s_prod and d_prod and not d_dev)):
        add('SEG-PROD-DEV-MIXED', 'production and non-production segments exchange %s/%s freely '
            '(%s -> %s)' % (r.protocol, fmt_ports(r), src_txt, dst_txt))
    if r.direction == 'egress' and d_explicit_any and all_svc:
        add('SEG-NO-EGRESS-FILTER', 'egress rule allows all traffic to any destination')
    dns = [] if eph else port_hits(r, DNS_PORTS, ('tcp', 'udp', 'any'))
    if egr and dns and d_explicit_any:
        add('SEG-DNS-UNRESTRICTED', 'DNS (53/%s) allowed to any destination: hosts can resolve or '
            'tunnel through arbitrary external resolvers' % r.protocol)
    if r.protocol in ('icmp', 'icmpv6') and not r.icmp_restricted and \
            ((ing and src_broad) or (egr and d_explicit_any)):
        add('SEG-ICMP-UNRESTRICTED', 'all %s types allowed from %s to %s' % (
            r.protocol.upper(), src_txt, dst_txt))
    mc_dst = [t for t in r.dst if to_net(t) is not None and
              (to_net(t).is_multicast or str(to_net(t).network_address) == '255.255.255.255')]
    bc = [] if (eph or r.ports is None) else port_hits(r, BCAST_PORTS, ('udp', 'any'))
    host_kind = r.kind in ('iptables', 'nftables') and r.direction in ('ingress', 'egress')
    if not host_kind and (mc_dst or r.protocol in ('igmp', 'pim') or 'mcast' in r.flags or
                          (bc and (src_broad or s_user))):
        what = mc_dst or ([r.protocol] if r.protocol in ('igmp', 'pim') else []) or \
            ([_names(bc, BCAST_PORTS)] if bc else ['multicast/broadcast packet types'])
        add('SEG-MULTICAST-ENABLED', 'multicast/broadcast traffic (%s) permitted between segments'
            % ', '.join(what))
    ids = {x['rid'] for x in out}
    for top in ('SEG-ANY-ANY', 'SEG-NO-EGRESS-FILTER'):
        if top in ids:
            folded = [x['rid'] for x in out if x['rid'] in SUBSUMED_BY[top]]
            out = [x for x in out if x['rid'] not in SUBSUMED_BY[top]]
            for x in out:
                if x['rid'] == top and folded:
                    x['subsumes'] = sorted(set(folded))
                    x['msg'] += ' [also implies: %s]' % ', '.join(x['subsumes'])
            ids = {x['rid'] for x in out}
    return out


# ---------------------------------------------------------------- cross-file checks
def _nets(cidrs):
    return [n for n in (to_net(c) for c in cidrs) if n is not None]


def global_checks(ctx):
    by_vpc = {}
    for s in ctx.subnets:
        by_vpc.setdefault(s['vpc'], []).append(s)
    for vkey, v in ctx.vpcs.items():
        vn, subs = _nets(v['cidrs']), by_vpc.get(vkey, [])
        whole = [s for s in subs if any(n in vn for n in _nets(s['cidrs']))]
        name = v['labels'].split()[0] if v['labels'] else vkey[1]
        if whole:
            s = whole[0]
            ctx.add('SEG-FLAT-NETWORK', s['file'], s['line'], 'subnet %s spans the whole network '
                    'range %s of %s: no internal segmentation' % (s['key'][1], ','.join(s['cidrs']),
                                                                  name), s['key'][1])
        elif len(subs) == 1 and not subs[0]['multi']:
            s = subs[0]
            ctx.add('SEG-FLAT-NETWORK', s['file'], s['line'], 'network %s has a single subnet (%s) '
                    'in the scanned files: every workload shares one segment' % (name, s['key'][1]),
                    s['key'][1])
        vl = norm_label(v['labels'])
        if Z_PROD.search(vl) and Z_NONPROD.search(vl):
            ctx.add('SEG-PROD-DEV-MIXED', v['file'], v['line'], 'network %s is labelled both '
                    'production and non-production' % name, v['labels'])
    for i, s in enumerate(ctx.subnets):
        lab = norm_label(s['labels'])
        sp, sd = bool(Z_PROD.search(lab)), bool(Z_NONPROD.search(lab))
        v = ctx.vpcs.get(s['vpc'])
        vl = norm_label(v['labels']) if v else ' '
        vp, vd = bool(Z_PROD.search(vl)), bool(Z_NONPROD.search(vl))
        if sp and sd:
            ctx.add('SEG-PROD-DEV-MIXED', s['file'], s['line'], 'subnet %s is labelled both '
                    'production and non-production' % s['key'][1], s['labels'])
        elif (vp and not vd and sd and not sp) or (vd and not vp and sp and not sd):
            ctx.add('SEG-PROD-DEV-MIXED', s['file'], s['line'], 'subnet %s (%s) sits inside %s '
                    'network %s' % (s['key'][1], 'non-prod' if sd else 'prod',
                                    'production' if vp else 'non-production', s['vpc'][1]),
                    s['labels'])
        for o in ctx.subnets[i + 1:]:
            if o['key'][0] != s['key'][0]:
                continue
            ol = norm_label(o['labels'])
            op, od = bool(Z_PROD.search(ol)), bool(Z_NONPROD.search(ol))
            if ((sp and not sd and od and not op) or (sd and not sp and op and not od)) and any(
                    a.version == b.version and a.overlaps(b)
                    for a in _nets(s['cidrs']) for b in _nets(o['cidrs'])):
                ctx.add('SEG-PROD-DEV-MIXED', o['file'], o['line'], 'prod and non-prod subnets %s '
                        'and %s share address space (%s / %s)' % (
                            s['key'][1], o['key'][1], ','.join(s['cidrs']), ','.join(o['cidrs'])),
                        o['labels'])
    for s in ctx.subnets:
        scope, ref = s['key']
        routed = any(sc == scope and sid == ref and (scope, rt) in ctx.public_rts
                     for sc, sid, rt in ctx.rt_assoc)
        if (s['public'] or routed) and any(sc == scope for sc, _ in ctx.igws) \
                and (scope, ref) not in ctx.nacl_subnets:
            ctx.add('SEG-PUBLIC-SUBNET-IGW', s['file'], s['line'], 'public subnet %s (%s) reaches an '
                    'internet gateway but has no custom network ACL: only security groups filter it'
                    % (ref, 'default route to IGW' if routed else 'map_public_ip_on_launch'), ref)
    for key, n in ctx.nsgs.items():
        if n.get('defined') and n['allow_in'] and not n['deny_all']:
            ctx.add('SEG-NO-DEFAULT-DENY', n['file'], n['line'], 'NSG %s has inbound allow rules but '
                    'no explicit deny-all rule: the built-in AllowVnetInBound (65000) still permits '
                    'all VNet-internal traffic' % n['name'], key[1])
    for ns, e in ctx.k8s.items():
        if not e['deny']:
            ctx.add('SEG-NO-DEFAULT-DENY', e['file'], e['line'], 'namespace %s has NetworkPolicies but '
                    'no default-deny ingress policy (podSelector {}): pods no policy selects accept '
                    'all traffic' % ns, 'namespace ' + ns)


# ---------------------------------------------------------------- scanning
def read_text(path):
    with open(path, 'rb') as fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError('larger than %d bytes' % MAX_BYTES)
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16')
    if b'\x00' in data[:4096]:
        raise ValueError('binary file')
    try:
        return data.decode('utf-8-sig')
    except UnicodeDecodeError:
        return data.decode('latin-1')


def detect_kind(path, text):
    base = os.path.basename(path).lower()
    ext = os.path.splitext(base)[1]
    if ext in ('.tf', '.hcl'):
        return 'hcl'
    if ext == '.json':
        return 'json'
    if ext in ('.yaml', '.yml'):
        return 'yaml'
    if ext in ('.conf', '.acl', '.rules') or base in SCAN_NAMES:
        return 'text'
    st = text.lstrip()
    if st[:1] in ('{', '['):
        return 'json'
    if re.search(r'^\s*(?:resource|module|variable|locals)\b[^\n]*\{', text, re.M):
        return 'hcl'
    if re.search(r'^(?:apiVersion|kind|AWSTemplateFormatVersion|Resources)\s*:', text, re.M):
        return 'yaml'
    return 'text'


def collect_files(targets):
    files = []
    for t in targets:
        if os.path.isfile(t):
            files.append(t)
            continue
        for root, dirs, fns in os.walk(t):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fn in sorted(fns):
                if os.path.splitext(fn)[1].lower() in SCAN_EXTS or fn.lower() in SCAN_NAMES:
                    files.append(os.path.join(root, fn))
    return files


PARSE_ERRORS = (ValueError, RecursionError, IndexError, KeyError, TypeError, AttributeError)


def scan(targets):
    ctx, parsed = Ctx(), []
    for path in collect_files(targets):
        try:
            text = read_text(path)
        except (OSError, ValueError) as e:
            ctx.skipped.append({'file': path, 'reason': str(e)})
            continue
        kind = detect_kind(path, text)
        ctx.files += 1
        if not text.strip():
            continue
        try:
            if kind == 'hcl':
                tree, herrs = parse_hcl(text)
                ctx.warnings.extend({'file': path, 'warning': e} for e in herrs)
                tf_collect(ctx, os.path.dirname(os.path.abspath(path)), tree)
                parsed.append((path, kind, tree))
            elif kind == 'json':
                parsed.append((path, kind, parse_json_any(text)))
            elif kind == 'yaml':
                parsed.append((path, kind, parse_yaml_docs(text)))
            else:
                parsed.append((path, kind, text))
        except PARSE_ERRORS as e:
            ctx.warnings.append({'file': path, 'warning': 'parse error: %s' % e})
    for path, kind, obj in parsed:
        try:
            if kind == 'hcl':
                tf_analyze(ctx, path, obj, os.path.dirname(os.path.abspath(path)))
            elif kind in ('json', 'yaml'):
                for doc in obj:
                    structured_analyze(ctx, path, doc)
            elif not text_analyze(ctx, path, obj) and path in targets:
                ctx.skipped.append({'file': path, 'reason': 'no supported firewall/ACL syntax found'})
        except PARSE_ERRORS as e:
            ctx.warnings.append({'file': path, 'warning': 'analysis error: %s' % e})
    for r in ctx.rules:
        for x in eval_rule(r):
            fd = make_finding(x['rid'], r.file, r.line, x['msg'], r.raw or describe(r), x['sev'],
                              x['tech'])
            if x['subsumes']:
                fd['subsumes'] = x['subsumes']
            ctx.findings.append(fd)
    global_checks(ctx)
    seen, uniq = set(), []
    for fd in ctx.findings:
        k = (fd['rule'], fd['file'], fd['line'], fd['message'])
        if k not in seen:
            seen.add(k)
            uniq.append(fd)
    uniq.sort(key=lambda d: (d['file'], d['line'], SEV_RANK[d['severity']], d['rule']))
    ctx.findings = uniq
    return ctx


# ---------------------------------------------------------------- output / CLI
def summary(findings):
    by_sev = {s: 0 for s in SEVERITIES}
    by_rule = {}
    for fd in findings:
        by_sev[fd['severity']] += 1
        by_rule[fd['rule']] = by_rule.get(fd['rule'], 0) + 1
    return {'total': len(findings), 'by_severity': by_sev, 'by_rule': by_rule}


def rule_catalog():
    return [{'id': rid, 'severity': m['sev'], 'title': m['title'],
             'techniques': [{'id': t, 'name': TECH[t][0], 'tactics': TECH[t][1]} for t in m['tech']],
             'remediation': m['fix']} for rid, m in RULES.items()]


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='netseg-audit.py',
        description='Network segmentation auditor for firewall rules, ACLs, security groups and '
                    'network configs; findings map to MITRE ATT&CK (TA0008 Lateral Movement).')
    ap.add_argument('targets', nargs='*', help='files or directories to scan')
    ap.add_argument('--json', action='store_true', help='emit JSON instead of text')
    ap.add_argument('--severity', help='comma-separated severities to report: ' + ','.join(SEVERITIES))
    ap.add_argument('--list-rules', action='store_true', help='print the rule catalog and exit')
    ap.add_argument('--selftest', action='store_true', help='run the built-in self-test')
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.list_rules:
        cat = rule_catalog()
        if a.json:
            print(json.dumps(cat, indent=2))
        else:
            for c in cat:
                print('%-26s %-8s %s  [%s]' % (c['id'], c['severity'], c['title'],
                                               ','.join(t['id'] for t in c['techniques'])))
        return 0
    if not a.targets:
        ap.print_usage(sys.stderr)
        print('error: no files or directories given', file=sys.stderr)
        return 2
    sev = None
    if a.severity is not None:
        sev = {s.strip().lower() for s in a.severity.split(',') if s.strip()}
        if not sev or sev - set(SEVERITIES):
            print('error: --severity takes a comma list of %s (got %r)' % (
                ','.join(SEVERITIES), a.severity), file=sys.stderr)
            return 2
    missing = [t for t in a.targets if not os.path.exists(t)]
    if missing:
        print('error: path not found: %s' % ', '.join(missing), file=sys.stderr)
        return 2
    ctx = scan(a.targets)
    findings = [fd for fd in ctx.findings if sev is None or fd['severity'] in sev]
    if a.json:
        print(json.dumps({'tool': 'netseg-audit', 'version': VERSION, 'files_scanned': ctx.files,
                          'severity_filter': sorted(sev) if sev else None,
                          'summary': summary(findings), 'findings': findings,
                          'skipped': ctx.skipped, 'warnings': ctx.warnings}, indent=2))
    else:
        for fd in findings:
            print('%s:%d  %s  (%s)  %s  [ATT&CK %s]' % (
                fd['file'], fd['line'], fd['rule'], fd['severity'], fd['message'],
                ','.join(t['id'] for t in fd['attack']['techniques'])))
        sm = summary(findings)
        print('%d finding(s) in %d file(s): %s' % (sm['total'], ctx.files, ', '.join(
            '%s=%d' % (s, n) for s, n in sm['by_severity'].items() if n) or 'clean'))
        for w in ctx.warnings:
            print('warning: %s: %s' % (w['file'], w['warning']), file=sys.stderr)
        for s in ctx.skipped:
            print('skipped: %s: %s' % (s['file'], s['reason']), file=sys.stderr)
    return 1 if findings else 0


# ---------------------------------------------------------------- self-test
def L(*lines):
    return '\n'.join(lines) + '\n'


SG_ALL = L('resource "aws_security_group" "web" {', '  name = "web"', '  ingress {',
           '    from_port   = 0', '    to_port     = 0', '    protocol    = "-1"',
           '    cidr_blocks = ["0.0.0.0/0"]', '  }', '}')
NSG_RULE = ('  security_rule {', '    name                       = "%s"',
            '    priority                   = %d', '    direction                  = "Inbound"',
            '    access                     = "%s"', '    protocol                   = "%s"',
            '    source_port_range          = "*"', '    destination_port_range     = "%s"',
            '    source_address_prefix      = "%s"', '    destination_address_prefix = "*"', '  }')


def _nsg_rule(name, prio, access, proto, port, src):
    return [x % v if '%' in x else x for x, v in zip(
        NSG_RULE, ('', name, prio, '', access, proto, '', port, src, '', ''))]


SW_TRUNK_OK = L('interface GigabitEthernet0/1', ' switchport trunk native vlan 999',
                ' switchport trunk allowed vlan 10,20', ' switchport mode trunk',
                ' switchport nonegotiate', '!', 'interface GigabitEthernet0/2',
                ' switchport mode access', ' switchport access vlan 10', '!',
                'interface GigabitEthernet0/3', ' switchport mode access',
                ' switchport access vlan 20')
K8S_DNS = L('apiVersion: networking.k8s.io/v1', 'kind: NetworkPolicy', 'metadata:',
            '  name: api-egress', '  namespace: shop', 'spec:', '  podSelector:',
            '    matchLabels:', '      app: api', '  policyTypes:', '    - Egress', '  egress:',
            '    - ports:', '        - protocol: UDP', '          port: 53')
K8S_DNS_OK = L('apiVersion: networking.k8s.io/v1', 'kind: NetworkPolicy', 'metadata:',
               '  name: default-deny', '  namespace: shop', 'spec:', '  podSelector: {}',
               '  policyTypes: [Ingress, Egress]', '---', 'apiVersion: networking.k8s.io/v1',
               'kind: NetworkPolicy', 'metadata:', '  name: api-egress', '  namespace: shop',
               'spec:', '  podSelector:', '    matchLabels: {app: api}', '  policyTypes: [Egress]',
               '  egress:', '    - to:', '        - namespaceSelector:', '            matchLabels:',
               '              kubernetes.io/metadata.name: kube-system',
               '          podSelector:', '            matchLabels:', '              k8s-app: kube-dns',
               '      ports:', '        - protocol: UDP', '          port: 53')
NFT_BAD = L('table inet filter {', '  chain input {',
            '    type filter hook input priority 0; policy accept;',
            '    ct state established,related accept', '    tcp dport 443 accept', '  }',
            '  chain output {', '    type filter hook output priority 0; policy drop;',
            '    ip daddr 10.0.0.2 udp dport 53 accept', '  }', '}')
NFT_OK = L('table inet filter {', '  set admins {', '    type ipv4_addr',
           '    elements = { 10.9.0.5,', '                 10.9.0.6 }', '  }',
           '  chain input { type filter hook input priority 0; policy drop; }',
           '  chain forward {', '    type filter hook forward priority 0; policy drop;', '  }',
           '  chain output {', '    type filter hook output priority 0; policy accept;',
           '    ip daddr 0.0.0.0/0 tcp dport 25 drop', '    udp dport 53 accept', '  }', '}')
CISCO_EDGE = L('access-list 101 permit ip any any', 'ip access-list extended OUTSIDE_IN',
               ' permit tcp any host 10.1.1.10 eq 3389', ' permit icmp any any',
               ' permit udp any any eq domain', ' permit tcp any any established',
               'interface GigabitEthernet0/0', ' ip access-group OUTSIDE_IN in')
VPC_PUBLIC = ['resource "aws_vpc" "main" {', '  cidr_block = "10.0.0.0/16"', '}',
              'resource "aws_internet_gateway" "gw" {', '  vpc_id = aws_vpc.main.id', '}',
              'resource "aws_subnet" "public" {', '  vpc_id                  = aws_vpc.main.id',
              '  cidr_block              = "10.0.1.0/24"', '  map_public_ip_on_launch = true', '}',
              'resource "aws_subnet" "private" {', '  vpc_id     = aws_vpc.main.id',
              '  cidr_block = "10.0.2.0/24"', '}']


def _sg_one(name, port, peer_line, extra=()):
    return L(*(list(extra) + ['resource "aws_security_group" "%s" {' % name, '  name = "%s"' % name,
                              '  ingress {', '    from_port   = %d' % port, '    to_port     = %d' % port,
                              '    protocol    = "tcp"', '    %s' % peer_line, '  }', '}']))


def _subnets(a, ca, b, cb):
    return L('resource "aws_vpc" "main" {', '  cidr_block = "10.0.0.0/16"', '}',
             'resource "aws_subnet" "%s" {' % a.replace('-', '_'), '  vpc_id     = aws_vpc.main.id',
             '  cidr_block = "%s"' % ca, '  tags = { Name = "%s" }' % a, '}',
             'resource "aws_subnet" "%s" {' % b.replace('-', '_'), '  vpc_id     = aws_vpc.main.id',
             '  cidr_block = "%s"' % cb, '  tags = { Name = "%s" }' % b, '}')


SG_APP_BASTION = ['resource "aws_security_group" "app" {', '  name = "app"', '}',
                  'resource "aws_security_group" "bastion" {', '  name = "bastion"', '}']
AWSCLI = ('{"SecurityGroups": [{"GroupName": "file-servers", "GroupId": "sg-1", '
          '"Description": "smb shares",\n  "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 445, '
          '"ToPort": 445, "IpRanges": [{"CidrIp": "%s"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], '
          '"PrefixListIds": []}],\n  "IpPermissionsEgress": []}]}\n')
CFN_ICMP = ('AWSTemplateFormatVersion: "2010-09-09"', 'Resources:', '  PingSG:',
            '    Type: AWS::EC2::SecurityGroup', '    Properties:', '      GroupDescription: ping',
            '      SecurityGroupIngress:', '        - IpProtocol: icmp', '          FromPort: %s',
            '          ToPort: %s', '          CidrIp: %s')


def _cfn_icmp(fp, tp, cidr):
    return L(*[x % v if '%' in x else x for x, v in zip(
        CFN_ICMP, ('',) * 8 + (fp, tp, cidr))])


def selftest_cases():
    yaml_rule = L('policy:', '  default_action: deny', '  rules:', '    - name: %s',
                  '      action: allow', '      from_zone: %s', '      to_zone: servers',
                  '      service: %s')
    cases = [
        ('any_any_pos', {'main.tf': SG_ALL},
         [('SEG-ANY-ANY', 3, 'critical')], ['SEG-DB-EXPOSED', 'SEG-ADMIN-PORT-OPEN']),
        ('any_any_neg', {'main.tf': SG_ALL.replace('= 0\n', '= 443\n').replace('"-1"', '"tcp"')},
         [], ['SEG-ANY-ANY', 'SEG-ADMIN-PORT-OPEN']),
        ('db_pos', {'db.tf': L('variable "db_cidr" {', '  default = "0.0.0.0/0"', '}',
                               'resource "aws_security_group" "db" {', '  name        = "orders-db"',
                               '  description = "orders database"', '  ingress {',
                               '    description = "postgres"', '    from_port   = 5432',
                               '    to_port     = 5432', '    protocol    = "tcp"',
                               '    cidr_blocks = [var.db_cidr]', '  }', '  egress {',
                               '    from_port   = 443', '    to_port     = 443',
                               '    protocol    = "tcp"', '    cidr_blocks = ["10.20.30.40/32"]',
                               '  }', '}')},
         [('SEG-DB-EXPOSED', 7, 'critical'), ('SEG-INTERNET-TO-INTERNAL', 7)],
         ['SEG-ANY-ANY', 'SEG-NO-EGRESS-FILTER']),
        ('db_neg', {'db.tf': _sg_one('orders-db', 5432, 'security_groups = [aws_security_group.app.id]',
                                     SG_APP_BASTION[:3])},
         [], ['SEG-DB-EXPOSED', 'SEG-INTERNET-TO-INTERNAL']),
        ('mgmt_pos', {'policy.yaml': yaml_rule % ('users-to-servers-rdp', 'users', 'tcp/3389')},
         [('SEG-MGMT-NOT-ISOLATED', 4)], ['SEG-NO-DEFAULT-DENY', 'SEG-ADMIN-PORT-OPEN']),
        ('mgmt_neg', {'policy.yaml': yaml_rule % ('bastion-to-servers-ssh', 'bastion', 'tcp/22')},
         [], ['SEG-MGMT-NOT-ISOLATED', 'SEG-JUMP-HOST-MISSING']),
        ('default_allow_pos', {'fw.yml': L('firewall:', '  default_policy: allow', '  rules:',
                                           '    - action: deny', '      source: 0.0.0.0/0',
                                           '      destination: 10.0.0.0/8', '      port: 445')},
         [('SEG-NO-DEFAULT-DENY', 2)], ['SEG-LATERAL-PORTS']),
        ('egress_pos', {'app.tf': SG_ALL.replace('ingress', 'egress')},
         [('SEG-NO-EGRESS-FILTER', 3)], ['SEG-ANY-ANY']),
        ('cross_zone_pos', {'fw.rules': L('*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]',
                                          ':OUTPUT DROP [0:0]', '-A FORWARD -i dmz0 -o lan0 -j ACCEPT',
                                          '-A FORWARD -d 224.0.0.0/4 -j ACCEPT',
                                          '-A INPUT -i lo -j ACCEPT', 'COMMIT')},
         [('SEG-CROSS-ZONE-ALLOW', 5), ('SEG-MULTICAST-ENABLED', 6)],
         ['SEG-NO-DEFAULT-DENY', 'SEG-NO-EGRESS-FILTER', ('SEG-ANY-ANY', 7),
          ('SEG-ADMIN-PORT-OPEN', 6)]),
        ('cross_zone_neg', {'fw.rules': L('*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]',
                                          ':OUTPUT DROP [0:0]',
                                          '-A FORWARD -i dmz0 -o lan0 -p tcp -d 10.0.2.10 --dport 5432 -j ACCEPT',
                                          'COMMIT')},
         [], ['SEG-CROSS-ZONE-ALLOW', 'SEG-DB-EXPOSED', 'SEG-ANY-ANY', 'SEG-MULTICAST-ENABLED']),
        ('wide_pos', {'nsg.tf': L(*(['resource "azurerm_network_security_group" "app" {',
                                     '  name = "app-nsg"'] +
                                    _nsg_rule('allow-https', 100, 'Allow', 'Tcp', '443', '10.0.0.0/8') +
                                    _nsg_rule('deny-all-in', 4096, 'Deny', '*', '*', '*') + ['}']))},
         [('SEG-WIDE-CIDR', 3)], ['SEG-NO-DEFAULT-DENY']),
        ('wide_neg', {'nsg.tf': L(*(['resource "azurerm_network_security_group" "app" {',
                                     '  name = "app-nsg"'] +
                                    _nsg_rule('allow-https', 100, 'Allow', 'Tcp', '443', '10.1.2.0/24')
                                    + ['}']))},
         [('SEG-NO-DEFAULT-DENY', 1)], ['SEG-WIDE-CIDR']),
        ('prod_dev_pos', {'net.tf': _subnets('prod-app', '10.0.1.0/24', 'dev-app', '10.0.1.0/24')},
         [('SEG-PROD-DEV-MIXED', 9)], ['SEG-FLAT-NETWORK']),
        ('prod_dev_neg', {'net.tf': _subnets('prod-app', '10.0.1.0/24', 'non-prod-app', '10.0.2.0/24')},
         [], ['SEG-PROD-DEV-MIXED', 'SEG-FLAT-NETWORK']),
        ('i2i_pos', {'nat.rules': L('*nat', ':PREROUTING ACCEPT [0:0]',
                                    '-A PREROUTING -i wan0 -p tcp --dport 8080 -j DNAT --to-destination 192.168.10.5:80',
                                    'COMMIT', '*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]',
                                    ':OUTPUT DROP [0:0]',
                                    '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
                                    '-A FORWARD -i wan0 -o dmz0 -p tcp -d 172.16.5.10 --dport 443 -j ACCEPT',
                                    'COMMIT')},
         [('SEG-INTERNET-TO-INTERNAL', 3, 'critical')],
         [('SEG-INTERNET-TO-INTERNAL', 10), ('SEG-ANY-ANY', 9), 'SEG-NO-DEFAULT-DENY']),
        ('no_default_deny_pos', {'nftables.conf': NFT_BAD},
         [('SEG-NO-DEFAULT-DENY', 2)], ['SEG-NO-EGRESS-FILTER', 'SEG-DNS-UNRESTRICTED']),
        ('no_default_deny_neg', {'nftables.conf': NFT_OK},
         [('SEG-DNS-UNRESTRICTED', 14)], ['SEG-NO-DEFAULT-DENY', 'SEG-NO-EGRESS-FILTER']),
        ('multicast_pos', {'core.conf': L('hostname core1', 'ip multicast-routing', 'interface Vlan10',
                                          ' ip pim sparse-mode')},
         [('SEG-MULTICAST-ENABLED', 2), ('SEG-MULTICAST-ENABLED', 4)], []),
        ('multicast_neg', {'core.conf': L('hostname core1', 'no ip multicast-routing',
                                          'interface Vlan10', ' ip address 10.0.10.1 255.255.255.0')},
         [], ['SEG-MULTICAST-ENABLED']),
        ('vlan_hop_pos', {'sw1.conf': L('interface GigabitEthernet0/1', ' description uplink',
                                        ' switchport mode trunk', '!', 'interface GigabitEthernet0/2',
                                        ' switchport mode dynamic desirable', '!',
                                        'interface GigabitEthernet0/3', ' switchport access vlan 20')},
         [('SEG-VLAN-HOPPING', 1, 'high'), ('SEG-VLAN-HOPPING', 5), ('SEG-VLAN-HOPPING', 8, 'medium')],
         []),
        ('vlan_hop_neg', {'sw2.conf': SW_TRUNK_OK}, [], ['SEG-VLAN-HOPPING', 'SEG-FLAT-NETWORK']),
        ('flat_pos', {'sw3.conf': L(*[x for n in range(1, 5) for x in (
            'interface GigabitEthernet0/%d' % n, ' switchport mode access')]),
            'vpc.tf': L('resource "aws_vpc" "main" {', '  cidr_block = "10.0.0.0/16"', '}',
                        'resource "aws_subnet" "all" {', '  vpc_id     = aws_vpc.main.id',
                        '  cidr_block = "10.0.0.0/16"', '}')},
         [('SEG-FLAT-NETWORK', 1), ('SEG-FLAT-NETWORK', 4)], []),
        ('prod_dev_vlan_pos', {'sw4.conf': L('vlan 10', ' name SERVERS', 'interface GigabitEthernet0/1',
                                             ' description PROD-WEB-01', ' switchport mode access',
                                             ' switchport access vlan 10', 'interface GigabitEthernet0/2',
                                             ' description DEV-WEB-01', ' switchport mode access',
                                             ' switchport access vlan 10')},
         [('SEG-PROD-DEV-MIXED', 7)], ['SEG-VLAN-HOPPING']),
        ('admin_pos', {'gcp.tf': L('resource "google_compute_firewall" "ssh" {', '  name    = "allow-ssh"',
                                   '  network = "default"', '  allow {', '    protocol = "tcp"',
                                   '    ports    = ["22"]', '  }', '  source_ranges = ["0.0.0.0/0"]', '}')},
         [('SEG-ADMIN-PORT-OPEN', 1, 'critical')], ['SEG-ANY-ANY']),
        ('admin_neg', {'gcp.tf': L('resource "google_compute_firewall" "ssh" {', '  name    = "allow-ssh"',
                                   '  network = "default"', '  allow {', '    protocol = "tcp"',
                                   '    ports    = ["22"]', '  }',
                                   '  source_ranges = ["203.0.113.10/32"]', '}')},
         [], ['SEG-ADMIN-PORT-OPEN']),
        ('icmp_pos', {'cfn.yaml': _cfn_icmp('-1', '-1', '0.0.0.0/0')},
         [('SEG-ICMP-UNRESTRICTED', 8, 'low')], []),
        ('icmp_neg', {'cfn.yaml': _cfn_icmp('8', '0', '10.0.1.0/24')}, [], ['SEG-ICMP-UNRESTRICTED']),
        ('dns_pos', {'np.yaml': K8S_DNS},
         [('SEG-DNS-UNRESTRICTED', 13), ('SEG-NO-DEFAULT-DENY', 1)], []),
        ('dns_neg', {'np.yaml': K8S_DNS_OK}, [], ['SEG-DNS-UNRESTRICTED', 'SEG-NO-DEFAULT-DENY']),
        ('jump_pos', {'jump.tf': _sg_one('db', 22, 'security_groups = [aws_security_group.app.id]',
                                         SG_APP_BASTION)},
         [('SEG-JUMP-HOST-MISSING', 9)], ['SEG-ADMIN-PORT-OPEN']),
        ('jump_neg', {'jump.tf': _sg_one('db', 22, 'security_groups = [aws_security_group.bastion.id]',
                                         SG_APP_BASTION)},
         [], ['SEG-JUMP-HOST-MISSING']),
        ('lateral_pos', {'sg.json': AWSCLI % '10.0.0.0/8'},
         [('SEG-LATERAL-PORTS', 2, 'high'), ('SEG-WIDE-CIDR', 2)], []),
        ('lateral_neg', {'sg.json': AWSCLI % '10.0.5.10/32'}, [], ['SEG-LATERAL-PORTS', 'SEG-WIDE-CIDR']),
        ('public_igw_pos', {'vpc.tf': L(*VPC_PUBLIC)},
         [('SEG-PUBLIC-SUBNET-IGW', 7)], [('SEG-PUBLIC-SUBNET-IGW', 12), 'SEG-FLAT-NETWORK']),
        ('public_igw_neg', {'vpc.tf': L(*(VPC_PUBLIC + [
            'resource "aws_network_acl" "public" {', '  vpc_id     = aws_vpc.main.id',
            '  subnet_ids = [aws_subnet.public.id]', '  ingress {', '    rule_no    = 100',
            '    action     = "allow"', '    protocol   = "tcp"', '    from_port  = 1024',
            '    to_port    = 65535', '    cidr_block = "0.0.0.0/0"', '  }', '}']))},
         [], ['SEG-PUBLIC-SUBNET-IGW', 'SEG-ADMIN-PORT-OPEN', 'SEG-DB-EXPOSED', 'SEG-LATERAL-PORTS']),
        ('cfn_route_igw', {'net.yaml': L('Resources:', '  VPC:', '    Type: AWS::EC2::VPC',
                                         '    Properties:', '      CidrBlock: 10.1.0.0/16', '  IGW:',
                                         '    Type: AWS::EC2::InternetGateway', '  PublicRT:',
                                         '    Type: AWS::EC2::RouteTable', '    Properties:',
                                         '      VpcId: !Ref VPC', '  DefaultRoute:',
                                         '    Type: AWS::EC2::Route', '    Properties:',
                                         '      RouteTableId: !Ref PublicRT',
                                         '      DestinationCidrBlock: 0.0.0.0/0',
                                         '      GatewayId: !Ref IGW', '  WebSubnet:',
                                         '    Type: AWS::EC2::Subnet', '    Properties:',
                                         '      VpcId: !Ref VPC', '      CidrBlock: 10.1.1.0/24',
                                         '  WebAssoc:', '    Type: AWS::EC2::SubnetRouteTableAssociation',
                                         '    Properties:', '      SubnetId: !Ref WebSubnet',
                                         '      RouteTableId: !Ref PublicRT')},
         [('SEG-PUBLIC-SUBNET-IGW', 18)], []),
        ('cfn_json_param', {'db.json': L(
            '{', '  "Parameters": {"AllowedCidr": {"Type": "String", "Default": "0.0.0.0/0"}},',
            '  "Resources": {', '    "DbSG": {', '      "Type": "AWS::EC2::SecurityGroup",',
            '      "Properties": {', '        "GroupDescription": "mysql",',
            '        "SecurityGroupIngress": [',
            '          {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "CidrIp": {"Ref": "AllowedCidr"}}',
            '        ]', '      }', '    }', '  }', '}')},
         [('SEG-DB-EXPOSED', 9, 'critical')], []),
        ('pf_pos', {'pf.conf': L('ext_if = "em0"', 'user_if = "em2"', 'table <users> { 10.20.0.0/16 }',
                                 'set skip on lo', 'pass in on $ext_if proto tcp to port 22',
                                 'pass in on $user_if proto tcp from <users> to any port 3389',
                                 'pass out all')},
         [('SEG-ADMIN-PORT-OPEN', 5, 'critical'), ('SEG-MGMT-NOT-ISOLATED', 6), ('SEG-WIDE-CIDR', 6),
          ('SEG-NO-EGRESS-FILTER', 7), ('SEG-NO-DEFAULT-DENY', 5)], []),
        ('pf_neg', {'pf.conf': L('ext_if = "em0"', 'block all',
                                 'pass out on $ext_if proto tcp to port 443',
                                 'pass in on $ext_if proto tcp from 198.51.100.7 to port 22')},
         [], ['SEG-NO-DEFAULT-DENY', 'SEG-NO-EGRESS-FILTER', 'SEG-ADMIN-PORT-OPEN',
              'SEG-INTERNET-TO-INTERNAL']),
        ('tf_module', {'mod.tf': L('module "rdp_sg" {',
                                   '  source              = "terraform-aws-modules/security-group/aws"',
                                   '  name                = "rdp"',
                                   '  ingress_cidr_blocks = ["0.0.0.0/0"]',
                                   '  ingress_rules       = ["rdp-tcp"]',
                                   '  egress_rules        = ["all-all"]', '}')},
         [('SEG-ADMIN-PORT-OPEN', 5, 'critical'), ('SEG-NO-EGRESS-FILTER', 6)], []),
        ('azure_arm', {'arm.json': L(
            '{', '  "resources": [', '    {', '      "type": "Microsoft.Network/networkSecurityGroups",',
            '      "name": "web-nsg",', '      "properties": {', '        "securityRules": [',
            '          {', '            "name": "rdp-from-internet",',
            '            "properties": {"access": "Allow", "direction": "Inbound", "protocol": "Tcp",',
            '              "sourceAddressPrefix": "Internet", "destinationAddressPrefix": "*", '
            '"destinationPortRange": "3389"}',
            '          },', '          {', '            "name": "sql-to-vnet",',
            '            "properties": {"access": "Allow", "direction": "Inbound", "protocol": "*",',
            '              "sourceAddressPrefix": "*", "destinationAddressPrefix": "VirtualNetwork", '
            '"destinationPortRange": "1433"}',
            '          }', '        ]', '      }', '    }', '  ]', '}')},
         [('SEG-ADMIN-PORT-OPEN', 8, 'critical'), ('SEG-DB-EXPOSED', 13, 'critical'),
          ('SEG-INTERNET-TO-INTERNAL', 13), ('SEG-NO-DEFAULT-DENY', 3)],
         [('SEG-INTERNET-TO-INTERNAL', 8)]),
        ('gcp_json', {'gcp.json': L('[', '  {', '    "name": "allow-rdp",', '    "network": "default",',
                                    '    "direction": "INGRESS",', '    "sourceRanges": ["0.0.0.0/0"],',
                                    '    "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]',
                                    '  }', ']')},
         [('SEG-ADMIN-PORT-OPEN', 2, 'critical')], []),
        ('switch_yaml', {'switch.yaml': L('interfaces:', '  - name: Gi1/0/1', '    mode: trunk',
                                          '    trunk:', '      native_vlan: 1', '      allowed_vlans: all')},
         [('SEG-VLAN-HOPPING', 2)], []),
        ('cisco_edge', {'edge.acl': CISCO_EDGE},
         [('SEG-ANY-ANY', 1, 'critical'), ('SEG-INTERNET-TO-INTERNAL', 3),
          ('SEG-ADMIN-PORT-OPEN', 3, 'critical'), ('SEG-ICMP-UNRESTRICTED', 4),
          ('SEG-DNS-UNRESTRICTED', 5)],
         [('SEG-ANY-ANY', 6), ('SEG-LATERAL-PORTS', 6), ('SEG-INTERNET-TO-INTERNAL', 4)]),
        ('cisco_asa', {'asa.conf': L('object network DB01', ' host 10.2.2.2',
                                     'access-list OUTSIDE extended permit tcp any4 object DB01 eq 3306',
                                     'access-list OUTSIDE extended permit tcp 10.0.0.0 255.0.0.0 any eq 445',
                                     'access-list 150 permit tcp 172.16.0.0 0.15.255.255 any eq 22',
                                     'access-group OUTSIDE in interface outside')},
         [('SEG-DB-EXPOSED', 3, 'critical'), ('SEG-INTERNET-TO-INTERNAL', 3),
          ('SEG-LATERAL-PORTS', 4), ('SEG-WIDE-CIDR', 4), ('SEG-WIDE-CIDR', 5),
          ('SEG-ADMIN-PORT-OPEN', 5, 'high')], []),
        ('ipt_script', {'fw.conf': L('iptables -P INPUT ACCEPT',
                                     'iptables -A INPUT -p tcp --dport 3306 -j ACCEPT',
                                     'iptables -A INPUT -s 10.10.0.0/16 -p tcp -m multiport --dports 445,139 -j ACCEPT')},
         [('SEG-NO-DEFAULT-DENY', 1), ('SEG-NO-EGRESS-FILTER', 1), ('SEG-DB-EXPOSED', 2, 'high'),
          ('SEG-LATERAL-PORTS', 3)], []),
        ('rules_v4_name', {'rules.v4': L('*filter', ':INPUT ACCEPT [0:0]', ':FORWARD DROP [0:0]',
                                         ':OUTPUT DROP [0:0]', 'COMMIT')},
         [('SEG-NO-DEFAULT-DENY', 2)], ['SEG-NO-EGRESS-FILTER']),
        ('k8s_allow_all', {'open.yaml': L('apiVersion: networking.k8s.io/v1', 'kind: NetworkPolicy',
                                          'metadata:', '  name: allow-all', '  namespace: web', 'spec:',
                                          '  podSelector: {}', '  ingress:', '    - {}')},
         [('SEG-ANY-ANY', 9)], []),
        ('jsonc_arm', {'arm.json': L(
            '{', '  // ARM templates accept comments', '  "resources": [', '    {',
            '      "type": "Microsoft.Network/networkSecurityGroups",',
            '      "name": "jump-nsg", /* inline */ "note": "keep // this, ]",', '      "properties": {',
            '        "securityRules": [', '          {', '            "name": "rdp-in",',
            '            "properties": {"access": "Allow", "direction": "Inbound", "protocol": "Tcp",',
            '              "sourceAddressPrefix": "*", "destinationAddressPrefix": "*", '
            '"destinationPortRange": "3389",},', '          },', '        ]', '      }', '    }', '  ]',
            '}')},
         [('SEG-ADMIN-PORT-OPEN', 9, 'critical'), ('SEG-NO-DEFAULT-DENY', 4)], []),
        ('ndjson_sg', {'sgs.json': L(
            '{"GroupName": "web", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, '
            '"ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}',
            '{"GroupName": "smb", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 445, '
            '"ToPort": 445, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}')},
         [('SEG-LATERAL-PORTS', 2, 'critical')], [('SEG-LATERAL-PORTS', 1)]),
        ('sg_list', {'sglist.json': L(
            '[', '  {"GroupName": "rdp", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 3389, '
            '"ToPort": 3389,', '    "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}', ']')},
         [('SEG-ADMIN-PORT-OPEN', 2, 'critical')], []),
        ('tf_dynamic', {'dyn.tf': L(
            'resource "aws_security_group" "app" {', '  name = "app"', '  ingress {',
            '    from_port   = 22', '    to_port     = 22', '    protocol    = "tcp"',
            '    cidr_blocks = ["0.0.0.0/0"]', '  }', '  dynamic "ingress" {',
            '    for_each = var.extra', '    content {', '      from_port = ingress.value',
            '      to_port   = ingress.value', '      protocol  = "tcp"', '    }', '  }', '}')},
         [('SEG-ADMIN-PORT-OPEN', 3, 'critical')], [],
         {'warn': 'line 9: dynamic "ingress" block in aws_security_group.app not evaluated'}),
        ('ansible_ufw', {'playbook.yml': L(
            '- hosts: web', '  become: true', '  tasks:', '    - name: Allow SSH from anywhere',
            '      community.general.ufw:', '        rule: allow', "        port: '22'",
            '        proto: tcp', '    - name: Allow postgres from app subnet',
            '      community.general.ufw:', '        rule: allow', "        port: '5432'",
            '        proto: tcp', '        from_ip: 10.0.1.0/24')},
         [('SEG-ADMIN-PORT-OPEN', 5, 'high')], ['SEG-DB-EXPOSED']),
        ('docker_negated_iface', {'docker.rules': L(
            '*nat', ':PREROUTING ACCEPT [0:0]',
            '-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination 172.17.0.2:5432',
            'COMMIT', '*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT DROP [0:0]',
            '-A FORWARD -i docker0 ! -o docker0 -j ACCEPT',
            '-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 5432 -j ACCEPT',
            'COMMIT')},
         [('SEG-INTERNET-TO-INTERNAL', 3, 'critical'), ('SEG-ANY-ANY', 9, 'high'),
          ('SEG-DB-EXPOSED', 10, 'high')], [],
         {'msgs': [('SEG-INTERNET-TO-INTERNAL', 3, 'directly on tcp/5432', '5432,5432'),
                   ('SEG-DB-EXPOSED', 10, 'open to any', 'docker0'),
                   ('SEG-ANY-ANY', 9, 'on docker0', None)]}),
        ('pf_negated_iface', {'pf2.conf': L('block all', 'pass in on ! lo0 proto tcp to port 22')},
         [('SEG-ADMIN-PORT-OPEN', 2, 'high')], ['SEG-NO-DEFAULT-DENY'],
         {'msgs': [('SEG-ADMIN-PORT-OPEN', 2, 'from any', '!')]}),
        ('ufw_fragment', {'user.rules': L(
            '*filter', ':ufw-user-input - [0:0]', ':ufw-user-output - [0:0]',
            ':ufw-user-forward - [0:0]', '### RULES ###', '',
            '### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in',
            '-A ufw-user-input -p tcp --dport 22 -j ACCEPT', '### END RULES ###', 'COMMIT')},
         [('SEG-ADMIN-PORT-OPEN', 8, 'high')], ['SEG-NO-EGRESS-FILTER', 'SEG-NO-DEFAULT-DENY']),
        ('truncated_tf', {'broken.tf': L('resource "aws_security_group" "x" {', '  ingress {',
                                         '    cidr_blocks = ["0.0.0.0/0"')},
         [], ['SEG-ANY-ANY'], {'warn': 'line 2: block "ingress" is not closed'}),
        ('missing_protocol', {'p.tf': L('resource "aws_security_group" "x" {', '  ingress {',
                                        '    cidr_blocks = ["0.0.0.0/0"]', '  }', '}'),
                              'p.yaml': L('Resources:', '  SG:', '    Type: AWS::EC2::SecurityGroup',
                                          '    Properties:', '      GroupDescription: x',
                                          '      SecurityGroupIngress:', '        - CidrIp: 0.0.0.0/0')},
         [], ['SEG-ANY-ANY', 'SEG-ADMIN-PORT-OPEN']),
        ('empty_files', {'e.json': '', 'e.tf': '\n', 'e.yaml': '  \n', 'e.conf': ''}, [], ['SEG-ANY-ANY']),
    ]
    return cases


def _write(d, files):
    os.makedirs(d, exist_ok=True)
    for fn, content in files.items():
        with open(os.path.join(d, fn), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(content)


def _match(got, spec):
    spec = (spec,) if isinstance(spec, str) else spec
    return [g for g in got if g[0] == spec[0] and (len(spec) < 2 or g[1] == spec[1])
            and (len(spec) < 3 or g[2] == spec[2])]


def _cli(args):
    p = subprocess.run([sys.executable, os.path.abspath(__file__)] + args, capture_output=True,
                       text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


def selftest():
    fails, n = [], [0]

    def check(name, cond, detail=''):
        n[0] += 1
        if not cond:
            fails.append('%s %s' % (name, detail))

    check('catalog has 18+ rules', len(RULES) >= 18, str(len(RULES)))
    for rid, m in RULES.items():
        check('catalog %s complete' % rid, m['sev'] in SEVERITIES and m['title'] and m['fix'] and
              m['tech'] and all(t in TECH for t in m['tech']))
    with open(os.path.abspath(__file__), encoding='utf-8') as fh:
        src = fh.read()
    check('no em/en dashes in source', chr(0x2014) not in src and chr(0x2013) not in src)
    fired = set()
    with tempfile.TemporaryDirectory(prefix='netseg-selftest-') as base:
        js = parse_json_lines(_strip_jsonc('{"a": "x // y, ]", /* c */ "b": [1, 2,], } // end'))
        check('jsonc strips comments + trailing commas, keeps string content',
              js == {'a': 'x // y, ]', 'b': [1, 2]}, repr(js))
        jt = parse_json_lines('{\n "s": "{[ \\" x",\n "b": {\n  "c": [\n   {"d": 1}\n  ]\n }\n}')
        check('json line numbers survive braces/escaped quotes inside strings',
              (jt.line, jt['b'].line, jt['b']['c'].line, jt['b']['c'][0].line) == (1, 3, 4, 5),
              repr(jt))
        jd = parse_json_lines('{"a": {"x": [1]},\n "a": {"y": 2}}')
        check('json duplicate keys keep last value and alignment',
              jd == {'a': {'y': 2}} and jd['a'].line == 2, repr(jd))
        t0 = time.time()
        big = parse_json_lines('[' + ','.join(['{"n": %d}' % k for k in range(100000)]) + ']')
        took = time.time() - t0
        check('json parse of 100k objects is fast and complete (%.2fs)' % took,
              took < 10 and len(big) == 100000 and big[-1] == {'n': 99999}, '%.2fs' % took)
        for case in selftest_cases():
            name, files, must, must_not = case[:4]
            extra = case[4] if len(case) > 4 else {}
            d = os.path.join(base, name)
            _write(d, files)
            ctx = scan([d])
            got = [(x['rule'], x['line'], x['severity']) for x in ctx.findings]
            for spec in must:
                check('%s: expects %r' % (name, spec), _match(got, spec), 'got %r' % got)
                fired.add(spec if isinstance(spec, str) else spec[0])
            for spec in must_not:
                check('%s: must not raise %r' % (name, spec), not _match(got, spec),
                      'got %r' % _match(got, spec))
            if extra.get('warn'):
                check('%s: expected warning' % name, not ctx.skipped and any(
                    extra['warn'] in w['warning'] for w in ctx.warnings), repr(ctx.warnings))
            else:
                check('%s: no parse warnings' % name, not ctx.warnings and not ctx.skipped,
                      repr(ctx.warnings + ctx.skipped))
            for rid, line, has, hasnt in extra.get('msgs', []):
                ms = [x['message'] for x in ctx.findings if x['rule'] == rid and x['line'] == line]
                check('%s: message of %s:%d' % (name, rid, line), ms and all(
                    (not has or has in m) and (not hasnt or hasnt not in m) for m in ms), repr(ms))
            if name == 'any_any_pos':
                aa = [x for x in ctx.findings if x['rule'] == 'SEG-ANY-ANY']
                check('any_any subsumes port findings', aa and 'SEG-DB-EXPOSED' in aa[0].get('subsumes', []))
            if name == 'pf_pos':
                techs = [t['id'] for x in ctx.findings if x['rule'] == 'SEG-ADMIN-PORT-OPEN'
                         for t in x['attack']['techniques']]
                check('admin finding carries T1021.004 for ssh', 'T1021.004' in techs, repr(techs))
        missing = set(RULES) - fired
        check('every rule has a positive self-test', not missing, repr(sorted(missing)))
        # ---- CLI paths: --json, --severity, --list-rules, text output, exit codes, sniffing
        cli = os.path.join(base, 'cli')
        _write(cli, {'edge.acl': CISCO_EDGE, 'nftables.conf': NFT_BAD, 'notes.md': '# not scanned\n'})
        rc, out, err = _cli(['--json', cli])
        doc = json.loads(out) if rc == 1 else {}
        check('cli --json exit 1 + parses', rc == 1 and doc.get('tool') == 'netseg-audit', err)
        fds = doc.get('findings', [])
        check('cli --json findings complete', fds and all(
            set(fd) >= {'rule', 'severity', 'file', 'line', 'message', 'attack', 'remediation'} and
            fd['attack']['tactic'].startswith('TA0008') and fd['attack']['techniques'] for fd in fds))
        check('cli --json summary matches', doc.get('summary', {}).get('total') == len(fds) and
              doc.get('files_scanned') == 2, repr(doc.get('summary')))
        n_crit = sum(1 for fd in fds if fd['severity'] == 'critical')
        rc, out, err = _cli(['--json', '--severity', 'critical', cli])
        crit = json.loads(out).get('findings', []) if rc == 1 else []
        check('cli --severity critical filters exactly', n_crit > 0 and len(crit) == n_crit and
              all(fd['severity'] == 'critical' for fd in crit), '%d vs %d' % (len(crit), n_crit))
        rc, out, err = _cli(['--severity', 'high,critical', cli])
        lines = [x for x in out.splitlines() if ' SEG-' in x]
        pat = re.compile(r'^.+:\d+  SEG-[A-Z-]+  \((critical|high)\)  .+  \[ATT&CK T\d{4}')
        check('cli text output format + multi-severity filter', rc == 1 and lines and
              all(pat.match(x) for x in lines), out[:300])
        check('cli text summary line', re.search(r'^\d+ finding\(s\) in 2 file\(s\): ', out, re.M), out[-200:])
        rc, out, err = _cli(['--severity', 'info', cli])
        check('cli --severity with no match exits 0', rc == 0 and '0 finding(s)' in out, out + err)
        rc, out, err = _cli(['--severity', 'bogus', cli])
        check('cli bad --severity exits 2', rc == 2 and 'severity' in err, err)
        rc, out, err = _cli(['--list-rules'])
        check('cli --list-rules lists every rule', rc == 0 and all(r in out for r in RULES), out[:200])
        rc, out, err = _cli(['--list-rules', '--json'])
        cat = json.loads(out) if rc == 0 else []
        check('cli --list-rules --json', len(cat) == len(RULES) and
              {c['id'] for c in cat} == set(RULES), str(len(cat)))
        rc, out, err = _cli([])
        check('cli no targets exits 2', rc == 2, err)
        rc, out, err = _cli([os.path.join(base, 'does-not-exist')])
        check('cli missing path exits 2', rc == 2 and 'not found' in err, err)
        _write(os.path.join(base, 'sniff'), {'device.txt': CISCO_EDGE, 'notes.txt': 'hello world\n'})
        rc, out, err = _cli([os.path.join(base, 'sniff', 'device.txt')])
        check('cli explicit unknown-extension file is sniffed', rc == 1 and 'SEG-ANY-ANY' in out, out + err)
        rc, out, err = _cli([os.path.join(base, 'sniff', 'notes.txt')])
        check('cli unrecognized explicit file reported as skipped', rc == 0 and 'skipped:' in err, err)
        rc, out, err = _cli(['--json', os.path.join(base, 'dns_neg')])
        doc = json.loads(out) if rc in (0, 1) else {}
        check('cli clean config exits 0 with empty findings', rc == 0 and doc.get('findings') == [],
              out[:200])
    for f in fails:
        print('FAIL: ' + f)
    print('%d/%d checks passed' % (n[0] - len(fails), n[0]))
    if fails:
        print('SELFTEST FAILED')
        return 1
    print('SELFTEST OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
