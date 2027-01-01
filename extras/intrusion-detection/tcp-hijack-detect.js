#!/usr/bin/env node
'use strict';
/* __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). */
if (typeof process !== 'undefined' && process.argv && process.argv.includes('--selftest')) {
  console.assert = (cond, ...m) => { if (!cond) throw new Error('ASSERT FAILED: ' + m.join(' ')); };
  process.on('uncaughtException', (e) => { console.error('SELFTEST FAIL: ' + (e && e.message ? e.message : e)); process.exit(1); });
}
// tcp-hijack-detect.js - TCP session hijacking detection
// Generates IDS signatures (Suricata/Snort), Wireshark display filters,
// Zeek script snippets, and analyzes tshark TSV output for hijacking indicators.
// Zero dependencies (Node.js stdlib only).
// Absolute: tcp-hijack-detect.js
// For authorized defensive/forensic/CTF use only.

const fs = require('fs');

const USAGE = `Usage:
  node tcp-hijack-detect.js --signatures [suricata|snort|all]
  node tcp-hijack-detect.js --wireshark
  node tcp-hijack-detect.js --zeek
  node tcp-hijack-detect.js --analyze --file tshark_output.tsv
  node tcp-hijack-detect.js --indicators
  node tcp-hijack-detect.js --json   (combine with any mode)
  node tcp-hijack-detect.js --selftest

tshark input format (tab-separated, one header line then data):
  tshark -r capture.pcap -T fields -e frame.number -e ip.src -e ip.dst \\
    -e tcp.srcport -e tcp.dstport -e tcp.seq -e tcp.ack -e tcp.flags \\
    -e ip.ttl -e tcp.len -e ip.id -E header=y -E separator=/t`;

// --- Indicators ---
const INDICATORS = [
  {
    id: 'TTL_SHIFT',
    name: 'TTL shift mid-connection',
    description: 'A packet from the "same" source IP suddenly has a different TTL, '
      + 'indicating a different machine (the attacker) is spoofing that source address. '
      + 'Legitimate TTL changes are rare and small (routing change); a jump of 10+ hops is suspicious.',
    severity: 'HIGH',
    falsePositives: 'Load balancer rotation, route flap, ECN-capable routers',
    threshold: 'TTL delta >= 5 from established baseline for that src IP'
  },
  {
    id: 'IP_ID_DISCONTINUITY',
    name: 'IP identification field discontinuity',
    description: 'Most OS increment the IP ID field sequentially per destination. '
      + 'A sudden large jump or reset in IP ID for the same (src,dst) pair suggests '
      + 'packets from a different IP stack (the attacker) are interleaved.',
    severity: 'MEDIUM',
    falsePositives: 'Some OS use random IP IDs (Linux 4.1+); fragmented packets',
    threshold: 'IP ID delta > 1000 or reversal for src that was previously sequential'
  },
  {
    id: 'ACK_STORM',
    name: 'ACK storm (zero-length ACK flood)',
    description: 'After connection desynchronization, both endpoints flood corrective '
      + 'ACKs. Manifests as many zero-payload ACK-only packets in rapid succession '
      + 'between the same pair with non-advancing SEQ/ACK.',
    severity: 'HIGH',
    falsePositives: 'TCP keepalive, window probes, delayed ACK batching',
    threshold: '>= 20 zero-length ACKs in 2 seconds between the same 4-tuple with non-advancing SEQ'
  },
  {
    id: 'SEQ_OVERLAP',
    name: 'Overlapping sequence numbers with different data',
    description: 'Two packets from the "same" source carry data at the same sequence range '
      + 'but differ in content. The retransmission has different TTL/IP-ID, indicating '
      + 'an injected packet rather than a genuine retransmission.',
    severity: 'CRITICAL',
    falsePositives: 'True retransmissions (same TTL/content); TCP Fast Open',
    threshold: 'Same seq range, same 4-tuple, different TTL or IP ID'
  },
  {
    id: 'RST_OUT_OF_WINDOW',
    name: 'RST with out-of-window SEQ',
    description: 'A RST packet whose SEQ falls outside the expected receive window. '
      + 'An attacker guessing or sweeping SEQ values will generate many of these. '
      + 'RFC 5961 says the receiver should send a challenge ACK, not reset.',
    severity: 'MEDIUM',
    falsePositives: 'Stale connection state, NAT timeout, legitimate RST after long idle',
    threshold: 'RST SEQ outside [last_ack, last_ack + window]'
  },
  {
    id: 'RST_FLOOD',
    name: 'RST flood targeting one connection',
    description: 'Multiple RST packets targeting the same 4-tuple in quick succession. '
      + 'Characteristic of blind RST injection sweeping across the sequence space.',
    severity: 'HIGH',
    falsePositives: 'Port scan response, connection cleanup after crash',
    threshold: '>= 5 RSTs to same 4-tuple in 3 seconds'
  },
  {
    id: 'DATA_AFTER_RST',
    name: 'Data packet after RST on same connection',
    description: 'A data packet (PSH+ACK or similar) arrives on a 4-tuple that already '
      + 'received a RST. May indicate the RST was injected to tear down the real connection '
      + 'and the attacker is now sending replacement data.',
    severity: 'HIGH',
    falsePositives: 'Packets in flight crossing with a legitimate RST, TIME_WAIT reuse',
    threshold: 'Any data packet within 1s after a RST on the same 4-tuple'
  }
];

// --- Suricata/Snort signatures ---
function generateSignatures(format) {
  const sigs = [];
  const sid = (n) => 9100000 + n;

  sigs.push({
    id: 'ACK_STORM',
    rule: `alert tcp any any -> any any (msg:"TCP Hijack - Possible ACK Storm (high-rate zero-len ACK)"; `
      + `flags:A; dsize:0; threshold:type both, track by_src, count 20, seconds 2; `
      + `classtype:misc-attack; sid:${sid(1)}; rev:1;)`,
    note: 'Triggers on 20+ zero-payload ACKs from one source in 2s. Tune count/seconds for your baseline.'
  });

  sigs.push({
    id: 'RST_FLOOD',
    rule: `alert tcp any any -> any any (msg:"TCP Hijack - RST Flood (possible blind RST sweep)"; `
      + `flags:R; threshold:type both, track by_src, count 5, seconds 3; `
      + `classtype:misc-attack; sid:${sid(2)}; rev:1;)`,
    note: 'Triggers on 5+ RSTs from one source in 3s. Noisy on scan-heavy networks - pair with flow:established.'
  });

  sigs.push({
    id: 'RST_ESTABLISHED',
    rule: `alert tcp any any -> any any (msg:"TCP Hijack - RST on Established Flow"; `
      + `flags:R; flow:established; `
      + `classtype:misc-attack; sid:${sid(3)}; rev:1;)`,
    note: 'Any RST on an established connection. Very noisy alone - combine with TTL analysis in Zeek/SIEM.'
  });

  sigs.push({
    id: 'DATA_INJECT_TELNET',
    rule: `alert tcp any any -> any 23 (msg:"TCP Hijack - Possible Telnet Command Injection"; `
      + `flow:established,to_server; content:"|0a|"; dsize:<100; `
      + `threshold:type limit, track by_src, count 3, seconds 10; `
      + `classtype:misc-attack; sid:${sid(4)}; rev:1;)`,
    note: 'Small data to telnet with newline - common injection pattern. Refine content for specific commands.'
  });

  sigs.push({
    id: 'DATA_INJECT_HTTP',
    rule: `alert tcp any any -> any $HTTP_PORTS (msg:"TCP Hijack - Possible HTTP Request Injection"; `
      + `flow:established,to_server; content:"GET "; depth:4; `
      + `threshold:type limit, track by_src, count 2, seconds 5; `
      + `classtype:misc-attack; sid:${sid(5)}; rev:1;)`,
    note: 'HTTP request on established flow - detects injected HTTP requests. Very noisy without context; use flowbits to track prior legitimate requests.'
  });

  if (format === 'snort') {
    return sigs.map(s => ({
      ...s,
      rule: s.rule.replace(/classtype:misc-attack;/g, 'classtype:attempted-recon;')
    }));
  }
  return sigs;
}

// --- Wireshark display filters ---
function wiresharkFilters() {
  return [
    {
      id: 'ACK_STORM',
      filter: 'tcp.flags == 0x10 && tcp.len == 0',
      description: 'Zero-length ACK-only packets. Sort by time and look for rapid bursts between same pair.',
      followUp: 'Statistics > Conversations > TCP, sort by packets - pairs with anomalous ACK counts'
    },
    {
      id: 'RST_ANALYSIS',
      filter: 'tcp.flags.reset == 1',
      description: 'All RST packets. Check TTL (ip.ttl), IP ID (ip.id), and timing relative to connection.',
      followUp: 'Compare ip.ttl of RST vs established data packets from same source - mismatch = injected'
    },
    {
      id: 'TTL_MISMATCH',
      filter: 'ip.src == SUSPECT_IP',
      description: 'Filter to one source IP, then add ip.ttl as a column. Sort by time and look for TTL jumps.',
      followUp: 'Wireshark > Edit > Preferences > Columns > add ip.ttl; visual scan for discontinuities'
    },
    {
      id: 'RETRANSMISSION_ANOMALY',
      filter: 'tcp.analysis.retransmission || tcp.analysis.out_of_order',
      description: 'Retransmissions and out-of-order segments. Compare TTL/IP-ID of retransmission vs original.',
      followUp: 'If TTL differs by 5+ between original and retransmission, likely injected not retransmitted'
    },
    {
      id: 'SEQ_WINDOW_ANOMALY',
      filter: 'tcp.analysis.lost_segment || tcp.analysis.ack_lost_segment',
      description: 'Lost segments indicate the receiver saw a gap - expected data was either late or injected.',
      followUp: 'Check if "lost" segments have different TTL from the flow baseline'
    },
    {
      id: 'DUPLICATE_ACK_BURST',
      filter: 'tcp.analysis.duplicate_ack_num > 3',
      description: 'More than 3 duplicate ACKs - could be fast retransmit or ACK storm from desync.',
      followUp: 'Count per-second rate; normal fast retransmit is 3 dup-ACKs then data; storm is continuous'
    },
    {
      id: 'RST_THEN_DATA',
      filter: 'tcp.flags.reset == 1 || (tcp.flags.push == 1 && tcp.flags.ack == 1)',
      description: 'RST and PSH+ACK on same stream. Use Follow > TCP Stream then look for RST mid-conversation.',
      followUp: 'Data after RST from different TTL = attacker replaced the connection'
    }
  ];
}

// --- Zeek script snippets ---
function zeekScripts() {
  return [
    {
      id: 'TTL_SHIFT',
      name: 'ttl-shift-detector.zeek',
      description: 'Track per-connection TTL baseline and alert on shift (injected packets have different hop count)',
      script: `# ttl-shift-detector.zeek - detect TTL shifts within a TCP connection
# Deploy: zeek -r capture.pcap ttl-shift-detector.zeek
# Or add to local.zeek: @load ./ttl-shift-detector

module TCPHijackDetect;

export {
    redef enum Notice::Type += { TTL_Shift };
    const ttl_shift_threshold = 5 &redef;
}

type ConnTTL: record {
    first_ttl: count;
    count_seen: count &default = 0;
};

global conn_ttls: table[conn_id] of ConnTTL;

event new_packet(c: connection, pkt: pkt_hdr)
{
    if ( ! pkt?$ip ) return;
    local id = c$id;
    local ttl = pkt$ip$ttl;

    if ( id !in conn_ttls )
    {
        conn_ttls[id] = ConnTTL($first_ttl = ttl);
        return;
    }

    local rec = conn_ttls[id];
    rec$count_seen += 1;

    local delta = ttl > rec$first_ttl ? ttl - rec$first_ttl : rec$first_ttl - ttl;
    if ( delta >= ttl_shift_threshold && rec$count_seen > 3 )
    {
        NOTICE([
            $note = TTL_Shift,
            $msg = fmt("TTL shifted by %d (was %d, now %d) on connection %s",
                       delta, rec$first_ttl, ttl, id),
            $conn = c,
            $identifier = cat(id)
        ]);
    }
}`
    },
    {
      id: 'ACK_STORM',
      name: 'ack-storm-detector.zeek',
      description: 'Detect ACK storms: high rate of zero-payload ACKs on a single connection',
      script: `# ack-storm-detector.zeek - detect TCP ACK storms from session hijacking
module TCPHijackDetect;

export {
    redef enum Notice::Type += { ACK_Storm };
    const ack_storm_threshold = 20 &redef;
    const ack_storm_interval = 2sec &redef;
}

type AckCounter: record {
    count_acks: count &default = 0;
    window_start: time;
};

global ack_counters: table[conn_id] of AckCounter;

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count, ack: count, len: count)
{
    if ( len > 0 ) return;
    if ( "A" !in flags || "S" in flags || "F" in flags || "R" in flags ) return;

    local id = c$id;
    local now = network_time();

    if ( id !in ack_counters )
    {
        ack_counters[id] = AckCounter($window_start = now);
        return;
    }

    local rec = ack_counters[id];

    if ( now - rec$window_start > ack_storm_interval )
    {
        rec$count_acks = 0;
        rec$window_start = now;
    }

    rec$count_acks += 1;

    if ( rec$count_acks >= ack_storm_threshold )
    {
        NOTICE([
            $note = ACK_Storm,
            $msg = fmt("ACK storm detected: %d zero-len ACKs in %.1fs on %s",
                       rec$count_acks, interval_to_double(now - rec$window_start), id),
            $conn = c,
            $identifier = cat(id)
        ]);
        rec$count_acks = 0;
    }
}`
    },
    {
      id: 'RST_SWEEP',
      name: 'rst-sweep-detector.zeek',
      description: 'Detect blind RST sweep: multiple RSTs to same destination with incrementing SEQ',
      script: `# rst-sweep-detector.zeek - detect blind RST injection sweeps
module TCPHijackDetect;

export {
    redef enum Notice::Type += { RST_Sweep };
    const rst_sweep_count = 5 &redef;
    const rst_sweep_interval = 3sec &redef;
}

type RSTTracker: record {
    rst_count: count &default = 0;
    window_start: time;
    seqs: vector of count;
};

global rst_trackers: table[addr, port, addr, port] of RSTTracker;

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count, ack: count, len: count)
{
    if ( "R" !in flags ) return;

    local key = is_orig
        ? [c$id$orig_h, c$id$orig_p, c$id$resp_h, c$id$resp_p]
        : [c$id$resp_h, c$id$resp_p, c$id$orig_h, c$id$orig_p];
    local now = network_time();

    if ( key !in rst_trackers )
    {
        rst_trackers[key] = RSTTracker($window_start = now, $seqs = vector(seq));
        return;
    }

    local rec = rst_trackers[key];
    if ( now - rec$window_start > rst_sweep_interval )
    {
        rec$rst_count = 0;
        rec$window_start = now;
        rec$seqs = vector(seq);
    }

    rec$rst_count += 1;
    rec$seqs += seq;

    if ( rec$rst_count >= rst_sweep_count )
    {
        NOTICE([
            $note = RST_Sweep,
            $msg = fmt("RST sweep detected: %d RSTs in %.1fs targeting %s:%s from %s:%s",
                       rec$rst_count, interval_to_double(now - rec$window_start),
                       key[2], key[3], key[0], key[1]),
            $conn = c,
            $identifier = cat(key)
        ]);
        rec$rst_count = 0;
    }
}`
    }
  ];
}

// --- Analyze tshark TSV ---
function analyzeTshark(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.trim().split('\n');
  if (lines.length < 2) return { findings: [], summary: 'No data to analyze' };

  const header = lines[0].split('\t').map(h => h.trim());
  const idx = (name) => {
    const i = header.indexOf(name);
    if (i < 0) throw new Error('Missing column: ' + name + '. Required: frame.number, ip.src, ip.dst, tcp.srcport, tcp.dstport, tcp.seq, tcp.ack, tcp.flags, ip.ttl, tcp.len, ip.id');
    return i;
  };
  const FN = idx('frame.number'), SRC = idx('ip.src'), DST = idx('ip.dst');
  const SP = idx('tcp.srcport'), DP = idx('tcp.dstport');
  const SEQ = idx('tcp.seq'), ACK = idx('tcp.ack'), FLAGS = idx('tcp.flags');
  const TTL = idx('ip.ttl'), LEN = idx('tcp.len'), IPID = idx('ip.id');

  const packets = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split('\t');
    if (cols.length <= IPID) continue;
    packets.push({
      frame: +cols[FN], src: cols[SRC], dst: cols[DST],
      sp: +cols[SP], dp: +cols[DP],
      seq: parseInt(cols[SEQ]) || 0, ack: parseInt(cols[ACK]) || 0,
      flags: parseInt(cols[FLAGS], 16) || 0,
      ttl: +cols[TTL], len: +cols[LEN], ipId: parseInt(cols[IPID]) || 0
    });
  }

  const findings = [];
  const connKey = (p) => `${p.src}:${p.sp}->${p.dst}:${p.dp}`;

  // TTL shift detection
  const ttlBaseline = {};
  for (const p of packets) {
    const key = p.src;
    if (!(key in ttlBaseline)) { ttlBaseline[key] = { first: p.ttl, frame: p.frame }; continue; }
    const delta = Math.abs(p.ttl - ttlBaseline[key].first);
    if (delta >= 5) {
      findings.push({
        indicator: 'TTL_SHIFT', severity: 'HIGH', frame: p.frame,
        detail: `TTL shifted from ${ttlBaseline[key].first} to ${p.ttl} (delta ${delta}) for src ${p.src}`,
        connection: connKey(p)
      });
    }
  }

  // ACK storm detection
  const ackBursts = {}; // same connection, same SEQ and same ACK: an ordinary download also sends many empty ACKs, but they advance
  const RST = 0x04, ACK_FLAG = 0x10, SYN_FLAG = 0x02, FIN_FLAG = 0x01;
  for (const p of packets) {
    if (p.len > 0) continue;
    if (!(p.flags & ACK_FLAG) || (p.flags & (SYN_FLAG | FIN_FLAG | RST))) continue;
    const key = connKey(p);
    const still = `${key}|${p.seq}|${p.ack}`;
    if (!(still in ackBursts)) ackBursts[still] = [];
    ackBursts[still].push(p.frame);
  }
  for (const [still, frames] of Object.entries(ackBursts)) {
    const key = still.split('|')[0];
    if (frames.length >= 20) {
      findings.push({
        indicator: 'ACK_STORM', severity: 'HIGH',
        detail: `${frames.length} zero-length ACKs with unchanged SEQ and ACK on ${key} (frames ${frames[0]}-${frames[frames.length - 1]})`,
        connection: key, frames: frames.slice(0, 10)
      });
    }
  }

  // RST flood detection
  const rstBursts = {};
  for (const p of packets) {
    if (!(p.flags & RST)) continue;
    const key = connKey(p);
    if (!(key in rstBursts)) rstBursts[key] = [];
    rstBursts[key].push({ frame: p.frame, seq: p.seq });
  }
  for (const [key, rsts] of Object.entries(rstBursts)) {
    if (rsts.length >= 5) {
      findings.push({
        indicator: 'RST_FLOOD', severity: 'HIGH',
        detail: `${rsts.length} RSTs on ${key} - possible blind RST sweep`,
        connection: key,
        seqValues: rsts.map(r => r.seq)
      });
    }
  }

  // IP ID discontinuity detection
  const ipIdTrack = {};
  for (const p of packets) {
    if (p.ipId === 0) continue;
    const key = p.src;
    if (!(key in ipIdTrack)) { ipIdTrack[key] = { last: p.ipId, frame: p.frame }; continue; }
    const prev = ipIdTrack[key];
    const delta = p.ipId - prev.last;
    if (delta < 0 || delta > 1000) {
      findings.push({
        indicator: 'IP_ID_DISCONTINUITY', severity: 'MEDIUM', frame: p.frame,
        detail: `IP ID jumped from ${prev.last} (frame ${prev.frame}) to ${p.ipId} (delta ${delta}) for src ${p.src}`,
        connection: connKey(p)
      });
    }
    ipIdTrack[key] = { last: p.ipId, frame: p.frame };
  }

  findings.sort((a, b) => {
    const sev = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return (sev[a.severity] ?? 9) - (sev[b.severity] ?? 9);
  });

  return {
    packetsAnalyzed: packets.length,
    findingsCount: findings.length,
    findings,
    summary: findings.length === 0
      ? 'No TCP session hijacking indicators detected'
      : `Found ${findings.length} indicator(s) across ${new Set(findings.map(f => f.indicator)).size} categories`
  };
}

// --- Selftest ---
function selftest() {
  let pass = 0;

  // 1. Indicators catalog is populated
  console.assert(INDICATORS.length === 7, 'Indicators: 7 defined'); pass++;
  for (const ind of INDICATORS) {
    console.assert(ind.id && ind.name && ind.description && ind.severity, 'Indicator ' + ind.id + ' complete'); pass++;
  }

  // 2. Suricata signatures generate valid rules
  const suriSigs = generateSignatures('suricata');
  console.assert(suriSigs.length === 5, 'Suricata: 5 signatures'); pass++;
  for (const s of suriSigs) {
    console.assert(s.rule.includes('alert tcp'), 'Sig ' + s.id + ': starts with alert tcp'); pass++;
    console.assert(s.rule.includes('sid:'), 'Sig ' + s.id + ': has SID'); pass++;
    console.assert(s.rule.includes('msg:'), 'Sig ' + s.id + ': has msg'); pass++;
  }

  // 3. Snort signatures differ from Suricata (classtype swap)
  const snortSigs = generateSignatures('snort');
  console.assert(snortSigs.length === 5, 'Snort: 5 signatures'); pass++;
  console.assert(snortSigs[0].rule.includes('attempted-recon'), 'Snort: classtype swapped'); pass++;

  // 4. Wireshark filters
  const wsFilters = wiresharkFilters();
  console.assert(wsFilters.length === 7, 'Wireshark: 7 filters'); pass++;
  for (const f of wsFilters) {
    console.assert(f.filter && f.filter.length > 0, 'WS filter ' + f.id + ': non-empty'); pass++;
    console.assert(f.description && f.description.length > 0, 'WS filter ' + f.id + ': has description'); pass++;
  }

  // 5. Zeek scripts
  const zeekSnippets = zeekScripts();
  console.assert(zeekSnippets.length === 3, 'Zeek: 3 scripts'); pass++;
  for (const z of zeekSnippets) {
    console.assert(z.script.includes('module TCPHijackDetect'), 'Zeek ' + z.id + ': has module'); pass++;
    console.assert(z.script.includes('NOTICE'), 'Zeek ' + z.id + ': raises NOTICE'); pass++;
  }

  // 6. Analyze: build a synthetic tshark TSV with known hijacking indicators
  const tmpPath = require('os').tmpdir() + '/tcp-hijack-detect-selftest-' + process.pid + '.tsv';
  const header = 'frame.number\tip.src\tip.dst\ttcp.srcport\ttcp.dstport\ttcp.seq\ttcp.ack\ttcp.flags\tip.ttl\ttcp.len\tip.id';

  // 6a. TTL shift: same src, TTL jumps from 64 to 128
  const ttlRows = [];
  for (let i = 1; i <= 5; i++) ttlRows.push(`${i}\t10.0.0.1\t10.0.0.2\t1234\t80\t${1000 + i * 100}\t2000\t0x10\t64\t100\t${i}`);
  ttlRows.push('6\t10.0.0.1\t10.0.0.2\t1234\t80\t1600\t2000\t0x10\t128\t100\t6');
  fs.writeFileSync(tmpPath, header + '\n' + ttlRows.join('\n'));
  const r1 = analyzeTshark(tmpPath);
  console.assert(r1.findingsCount >= 1, 'Analyze TTL: found at least 1 finding'); pass++;
  console.assert(r1.findings.some(f => f.indicator === 'TTL_SHIFT'), 'Analyze TTL: TTL_SHIFT detected'); pass++;

  // 6b. ACK storm: 25 zero-length ACK-only packets
  const ackRows = [];
  for (let i = 1; i <= 25; i++) ackRows.push(`${i}\t10.0.0.1\t10.0.0.2\t1234\t80\t1000\t2000\t0x10\t64\t0\t${i}`);
  fs.writeFileSync(tmpPath, header + '\n' + ackRows.join('\n'));
  const r2 = analyzeTshark(tmpPath);
  console.assert(r2.findings.some(f => f.indicator === 'ACK_STORM'), 'Analyze ACK: ACK_STORM detected'); pass++;

  // 6c. RST flood: 6 RSTs to same target
  const rstRows = [];
  for (let i = 1; i <= 6; i++) rstRows.push(`${i}\t10.0.0.1\t10.0.0.2\t1234\t80\t${i * 10000}\t0\t0x04\t64\t0\t${i}`);
  fs.writeFileSync(tmpPath, header + '\n' + rstRows.join('\n'));
  const r3 = analyzeTshark(tmpPath);
  console.assert(r3.findings.some(f => f.indicator === 'RST_FLOOD'), 'Analyze RST: RST_FLOOD detected'); pass++;

  // 6d. IP ID discontinuity: sequential then big jump
  const ipidRows = [];
  for (let i = 1; i <= 5; i++) ipidRows.push(`${i}\t10.0.0.1\t10.0.0.2\t1234\t80\t${1000 + i}\t2000\t0x10\t64\t100\t${100 + i}`);
  ipidRows.push('6\t10.0.0.1\t10.0.0.2\t1234\t80\t1006\t2000\t0x10\t64\t100\t50000');
  fs.writeFileSync(tmpPath, header + '\n' + ipidRows.join('\n'));
  const r4 = analyzeTshark(tmpPath);
  console.assert(r4.findings.some(f => f.indicator === 'IP_ID_DISCONTINUITY'), 'Analyze IPID: discontinuity detected'); pass++;

  // 6e. Clean traffic: no findings expected
  const cleanRows = [];
  for (let i = 1; i <= 5; i++) cleanRows.push(`${i}\t10.0.0.1\t10.0.0.2\t1234\t80\t${1000 + i * 100}\t2000\t0x10\t64\t100\t${100 + i}`);
  fs.writeFileSync(tmpPath, header + '\n' + cleanRows.join('\n'));
  const r5 = analyzeTshark(tmpPath);
  console.assert(r5.findingsCount === 0, 'Analyze clean: no findings on normal traffic'); pass++;

  // Cleanup
  try { fs.unlinkSync(tmpPath); } catch (_) {}

  // 7. Severity ordering: CRITICAL/HIGH before MEDIUM
  const testFindings = [
    { indicator: 'X', severity: 'MEDIUM', frame: 1, detail: '', connection: '' },
    { indicator: 'Y', severity: 'HIGH', frame: 2, detail: '', connection: '' },
    { indicator: 'Z', severity: 'CRITICAL', frame: 3, detail: '', connection: '' }
  ];
  const sevMap = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  testFindings.sort((a, b) => (sevMap[a.severity] ?? 9) - (sevMap[b.severity] ?? 9));
  console.assert(testFindings[0].indicator === 'Z', 'Sort: CRITICAL first'); pass++;
  console.assert(testFindings[2].indicator === 'X', 'Sort: MEDIUM last'); pass++;

  // 8. All indicator IDs are unique
  const ids = INDICATORS.map(i => i.id);
  console.assert(new Set(ids).size === ids.length, 'Indicator IDs unique'); pass++;

  // 9. Signature IDs are unique
  const sids = suriSigs.map(s => { const m = s.rule.match(/sid:(\d+)/); return m ? m[1] : null; });
  console.assert(new Set(sids).size === sids.length, 'Signature SIDs unique'); pass++;

  { // the empty ACKs of a download advance; those of a storm stand still
    const f = require('path').join(require('os').tmpdir(), `tcp-hijack-selftest-${process.pid}.tsv`);
    const kinds = (ack) => { fs.writeFileSync(f, 'frame.number\tip.src\tip.dst\ttcp.srcport\ttcp.dstport\ttcp.seq\ttcp.ack\ttcp.flags\tip.ttl\ttcp.len\tip.id\n' + Array.from({ length: 40 }, (_, i) => `${i + 1}\ta\tb\t1\t2\t1\t${ack(i)}\t0x0010\t64\t0\t${i + 1}`).join('\n')); return analyzeTshark(f).findings.map((x) => x.indicator).join(); };
    try { console.assert(kinds((i) => i * 1000) === '' && kinds(() => 9) === 'ACK_STORM', 'download is no ACK storm'); pass++; } finally { fs.unlinkSync(f); }
  }
  console.log('SELFTEST OK: ' + pass + ' assertions passed');
  return pass;
}

// --- CLI ---
function formatText(obj) {
  if (typeof obj === 'string') return obj;
  const lines = [];
  function walk(o, indent) {
    for (const [k, v] of Object.entries(o)) {
      if (v === null || v === undefined) continue;
      if (Array.isArray(v)) {
        lines.push(indent + k + ':');
        v.forEach((item) => {
          if (typeof item === 'object') {
            for (const [ik, iv] of Object.entries(item)) {
              if (typeof iv === 'string' && iv.length > 120) {
                lines.push(indent + '  ' + ik + ':');
                iv.split('\n').forEach(l => lines.push(indent + '    ' + l));
              } else if (Array.isArray(iv)) {
                lines.push(indent + '  ' + ik + ':');
                iv.forEach(x => lines.push(indent + '    - ' + (typeof x === 'object' ? JSON.stringify(x) : x)));
              } else {
                lines.push(indent + '  ' + ik + ': ' + iv);
              }
            }
            lines.push('');
          } else {
            lines.push(indent + '  - ' + item);
          }
        });
      } else if (typeof v === 'object') {
        lines.push(indent + k + ':');
        walk(v, indent + '  ');
      } else {
        lines.push(indent + k + ': ' + v);
      }
    }
  }
  walk(obj, '');
  return lines.join('\n');
}

function main() {
  const args = {};
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const key = argv[i].slice(2);
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        args[key] = argv[++i];
      } else {
        args[key] = true;
      }
    }
  }
  const json = 'json' in args;
  const out = (obj) => console.log(json ? JSON.stringify(obj, null, 2) : formatText(obj));

  if ('selftest' in args) { selftest(); return; }
  if ('help' in args || Object.keys(args).length === 0) { console.log(USAGE); return; }

  try {
    if ('signatures' in args) {
      const fmt = typeof args.signatures === 'string' ? args.signatures : 'suricata';
      if (fmt === 'all') {
        out({ suricata: generateSignatures('suricata'), snort: generateSignatures('snort') });
      } else {
        out({ format: fmt, signatures: generateSignatures(fmt) });
      }
    }
    else if ('wireshark' in args) out({ filters: wiresharkFilters() });
    else if ('zeek' in args) out({ scripts: zeekScripts() });
    else if ('analyze' in args) {
      if (!args.file) throw new Error('--file required with --analyze');
      out(analyzeTshark(args.file));
    }
    else if ('indicators' in args) out({ indicators: INDICATORS });
    else { console.log(USAGE); }
  } catch (e) {
    console.error('Error: ' + e.message);
    process.exit(1);
  }
}

main();
