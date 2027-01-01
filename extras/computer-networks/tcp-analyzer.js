#!/usr/bin/env node
'use strict';

/*
 * tcp-analyzer.js - TCP connection mechanics: sequence/ack-number tracer,
 * RTT estimation (EWMA EstimatedRTT + DevRTT + RTO), and a Reno/Tahoe
 * congestion-control simulator (cwnd/ssthresh per round, phase labelling).
 *
 * Absolute: tcp-analyzer.js
 * Relative: tools/tcp-analyzer.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline, deterministic.
 *
 * Modes:
 *   seqtrace    trace seq/ack across a connection (handshake, data, close).
 *               SYN and FIN each consume one sequence number; data consumes its
 *               byte length; a sender's ack = next contiguous byte expected.
 *   rtt         EstimatedRTT_i = (1-a)E_{i-1} + a*S_i ; DevRTT_i = (1-b)D + b*|S-E_old|
 *               RTO = EstimatedRTT + 4*DevRTT   (a=0.125, b=0.25 default)
 *   congestion  Reno/Tahoe: slow start (double to ssthresh), congestion avoidance
 *               (+1/round), timeout (ssthresh=cwnd/2, cwnd=1), triple-dup-ACK
 *               (Reno: ssthresh=cwnd/2, cwnd=ssthresh+3 ; Tahoe: cwnd=1).
 *   --selftest  known-answer + both-class checks (exit 0 ok / 1 fail)
 */

// ------------------------- seq/ack tracer -------------------------
// events: array of {type, from?, bytes?}; type in syn|synack|ack|data|fin.
// endpoints 'C' (client) and 'S' (server). Returns the segment list.
const wrap = (n) => n % 2 ** 32; // sequence numbers are 32 bits wide and start again at 0
function seqtrace(cISN, sISN, events) {
  const ep = {
    C: { seq: cISN, rcvNext: null },
    S: { seq: sISN, rcvNext: null }
  };
  const other = s => (s === 'C' ? 'S' : 'C');
  const out = [];
  for (const e of events) {
    if (e.type === 'syn') {               // client -> server
      const seg = { from: 'C', to: 'S', flags: ['SYN'], seq: ep.C.seq };
      ep.S.rcvNext = wrap(ep.C.seq + 1);       // SYN consumes 1
      ep.C.seq = wrap(ep.C.seq + 1);
      out.push(seg);
    } else if (e.type === 'synack') {     // server -> client
      const seg = { from: 'S', to: 'C', flags: ['SYN', 'ACK'], seq: ep.S.seq, ack: ep.S.rcvNext };
      ep.C.rcvNext = wrap(ep.S.seq + 1);
      ep.S.seq = wrap(ep.S.seq + 1);
      out.push(seg);
    } else if (e.type === 'ack') {        // pure ack from e.from
      const s = e.from || 'C';
      out.push({ from: s, to: other(s), flags: ['ACK'], seq: ep[s].seq, ack: ep[s].rcvNext });
    } else if (e.type === 'data') {       // data from e.from, e.bytes bytes
      const s = e.from;
      const seg = { from: s, to: other(s), flags: ['ACK'], seq: ep[s].seq, ack: ep[s].rcvNext, len: e.bytes };
      ep[other(s)].rcvNext = wrap(ep[other(s)].rcvNext + e.bytes);
      ep[s].seq = wrap(ep[s].seq + e.bytes);
      out.push(seg);
    } else if (e.type === 'fin') {        // FIN from e.from
      const s = e.from;
      const seg = { from: s, to: other(s), flags: ['FIN', 'ACK'], seq: ep[s].seq, ack: ep[s].rcvNext };
      ep[other(s)].rcvNext = wrap(ep[other(s)].rcvNext + 1);         // FIN consumes 1
      ep[s].seq = wrap(ep[s].seq + 1);
      out.push(seg);
    } else throw new Error('unknown event type: ' + e.type);
  }
  return out;
}

// segment a bulk transfer: start seq, total bytes, MSS -> list of {seq,len}
function segmentize(startSeq, totalBytes, mss) {
  const segs = [];
  let seq = startSeq, remaining = totalBytes;
  while (remaining > 0) {
    const len = Math.min(mss, remaining);
    segs.push({ seq, len });
    seq = wrap(seq + len); remaining -= len;
  }
  return segs;
}

// ------------------------- RTT estimation -------------------------
function rttEstimate(samples, opt) {
  opt = opt || {};
  const a = opt.alpha == null ? 0.125 : opt.alpha;
  const b = opt.beta == null ? 0.25 : opt.beta;
  const rnd = opt.perStepRound;           // decimals to round at each step, or undefined for exact
  let E = opt.initEstimated == null ? samples[0] : opt.initEstimated;
  let D = opt.initDev == null ? 0 : opt.initDev;
  const round = x => (rnd == null ? x : Math.round(x * Math.pow(10, rnd)) / Math.pow(10, rnd));
  const rows = [];
  for (const S of samples) {
    const Eold = E;
    E = round((1 - a) * Eold + a * S);
    D = round((1 - b) * D + b * Math.abs(S - Eold));
    rows.push({ sample: S, estimatedRTT: E, devRTT: D, rto: round(E + 4 * D) });
  }
  return rows;
}

// ------------------------- congestion control -------------------------
// events: array of 'ack' | 'timeout' | '3dup' (one per round). variant 'reno'|'tahoe'.
function congestion(initCwnd, initSsthresh, events, variant) {
  variant = variant || 'reno';
  let cwnd = initCwnd, ssthresh = initSsthresh, cumulative = 0;
  const rows = [];
  events.forEach((ev, i) => {
    const round = i + 1;
    // slow start up to and including the round where cwnd reaches ssthresh (the
    // doubling that lands on ssthresh is still slow start); strictly above = CA.
    const phase = cwnd <= ssthresh ? 'slow-start' : 'congestion-avoidance';
    cumulative += cwnd;                   // cwnd segments sent this round
    rows.push({ round, phase, cwnd, ssthresh, cumulativeSegments: cumulative });
    // compute next round's cwnd/ssthresh from this round's event
    if (ev === 'timeout') { ssthresh = Math.max(1, Math.floor(cwnd / 2)); cwnd = 1; }
    else if (ev === '3dup') {
      ssthresh = Math.max(1, Math.floor(cwnd / 2));
      cwnd = variant === 'reno' ? ssthresh + 3 : 1;
    } else { // 'ack' - no loss
      cwnd = cwnd < ssthresh ? Math.min(cwnd * 2, ssthresh) : cwnd + 1;
    }
  });
  return rows;
}
// round in which the Nth cumulative segment is transmitted
function roundOfSegment(rows, n) {
  for (const r of rows) if (r.cumulativeSegments >= n) return r.round;
  return -1;
}

// ------------------------- selftest -------------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + name); } };

  // --- three-way handshake: client ISN=4800, server ISN=6000 ---
  const hs = seqtrace(4800, 6000, [{ type: 'syn' }, { type: 'synack' }, { type: 'ack', from: 'C' }]);
  ok('SYN seq=4800', hs[0].seq === 4800 && hs[0].flags.includes('SYN'));
  ok('SYN-ACK seq=6000 ack=4801', hs[1].seq === 6000 && hs[1].ack === 4801);
  ok('ACK seq=4801 ack=6001', hs[2].seq === 4801 && hs[2].ack === 6001);

  // --- request 640B + response 360B + four-way close ---
  const t = seqtrace(4800, 6000, [
    { type: 'syn' }, { type: 'synack' }, { type: 'ack', from: 'C' },
    { type: 'data', from: 'C', bytes: 640 },     // HEAD request
    { type: 'data', from: 'S', bytes: 360 },     // response
    { type: 'fin', from: 'C' }, { type: 'ack', from: 'S' }, { type: 'fin', from: 'S' }, { type: 'ack', from: 'C' }
  ]);
  const head = t[3], resp = t[4], finC = t[5], ackS = t[6], finS = t[7], ackC = t[8];
  ok('HEAD seq=4801 ack=6001 len=640', head.seq === 4801 && head.ack === 6001 && head.len === 640);
  ok('response seq=6001 ack=5441 len=360', resp.seq === 6001 && resp.ack === 5441 && resp.len === 360);
  ok('client FIN seq=5441 ack=6361', finC.seq === 5441 && finC.ack === 6361);
  ok('server ACK seq=6361 ack=5442', ackS.seq === 6361 && ackS.ack === 5442);
  ok('server FIN seq=6361 ack=5442', finS.seq === 6361 && finS.ack === 5442);
  ok('client ACK seq=5442 ack=6362', ackC.seq === 5442 && ackC.ack === 6362);

  // --- bulk transfer 6100B segmented at MSS=1200, starting from seq 4801 ---
  const segs = segmentize(4801, 6100, 1200);
  ok('segmentation 6 segments', segs.length === 6);
  ok('segment seqs 4801,6001,7201,8401,9601,10801', JSON.stringify(segs.map(s => s.seq)) === JSON.stringify([4801, 6001, 7201, 8401, 9601, 10801]));
  ok('last segment 100 bytes', segs[5].len === 100);
  ok('cumulative ack after all = 10901', 4801 + 6100 === 10901);

  // --- RTT EWMA: a=0.125, init 140, samples 130,150,230,260,420 (rounded to 3 decimals each step) ---
  const rtt = rttEstimate([130, 150, 230, 260, 420], { alpha: 0.125, initEstimated: 140, perStepRound: 3 });
  const est = rtt.map(r => r.estimatedRTT);
  ok('EWMA 138.75', est[0] === 138.75);
  ok('EWMA 140.156', est[1] === 140.156);
  ok('EWMA 151.387', est[2] === 151.387);
  ok('EWMA 164.964', est[3] === 164.964);
  ok('EWMA 196.844', est[4] === 196.844);
  // RTO sanity (L08): RTO = EstimatedRTT + 4*DevRTT, strictly > EstimatedRTT when DevRTT>0
  ok('RTO > EstimatedRTT', rtt[4].rto > rtt[4].estimatedRTT);

  // --- Reno congestion: init cwnd=1 ssthresh=32; losses at rounds 10(timeout),20(3dup),23(timeout),27(3dup) ---
  const ev = [];
  for (let r = 1; r <= 27; r++) ev.push(r === 10 ? 'timeout' : r === 20 ? '3dup' : r === 23 ? 'timeout' : r === 27 ? '3dup' : 'ack');
  const rows = congestion(1, 32, ev, 'reno');
  const at = r => rows[r - 1];
  ok('round1 cwnd=1 slow-start', at(1).cwnd === 1 && at(1).phase === 'slow-start');
  ok('round5 ssthresh=32', at(5).ssthresh === 32);
  ok('round6 cwnd=32 (ss->ca boundary)', at(6).cwnd === 32);
  ok('round10 cwnd=36', at(10).cwnd === 36);
  ok('round13 ssthresh=18 (after round10 timeout)', at(13).ssthresh === 18);
  ok('round16 cwnd=18', at(16).cwnd === 18);
  ok('round20 cwnd=22', at(20).cwnd === 22);
  ok('round21 ssthresh=11 (after round20 3dup)', at(21).ssthresh === 11);
  ok('round27 cwnd=8', at(27).cwnd === 8);
  // slow-start / congestion-avoidance interval labelling
  ok('rounds 1-5 slow-start', [1, 2, 3, 4, 5].every(r => at(r).phase === 'slow-start'));
  ok('rounds 7-10 congestion-avoidance', [7, 8, 9, 10].every(r => at(r).phase === 'congestion-avoidance'));
  ok('rounds 24-27 slow-start', [24, 25, 26, 27].every(r => at(r).phase === 'slow-start'));
  // 30th segment transmitted in round 5 (cumulative 1,3,7,15,31)
  ok('30th segment in round 5', roundOfSegment(rows, 30) === 5);

  // --- after round-27 3dup: Reno cwnd=7 (ssthresh+3), ssthresh=4 ---
  const after27 = congestion(8, 32, ['3dup', 'ack'], 'reno');
  ok('Reno after 3dup@8: ssthresh=4', after27[1].ssthresh === 4);
  ok('Reno after 3dup@8: cwnd=7', after27[1].cwnd === 7);
  // --- both-class: Tahoe drops to 1 on 3dup (not 7) ---
  const tahoe = congestion(8, 32, ['3dup', 'ack'], 'tahoe');
  ok('Tahoe after 3dup@8: cwnd=1', tahoe[1].cwnd === 1);
  ok('Tahoe differs from Reno on 3dup', tahoe[1].cwnd !== after27[1].cwnd);

  { const w = seqtrace(2 ** 32 - 1, 2 ** 32 - 100, [{ type: 'syn' }, { type: 'synack' }, { type: 'data', from: 'C', bytes: 500 }]); ok('sequence numbers wrap at 2^32', w[1].ack === 0 && w[2].seq === 0 && w[2].ack === 2 ** 32 - 99); }
  console.log(pass + '/' + (pass + fail) + ' checks passed');
  if (fail) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

// ------------------------- CLI -------------------------
function getFlag(args, name, def) { const i = args.indexOf(name); return i >= 0 && i + 1 < args.length ? args[i + 1] : def; }
function help() {
  console.log(`tcp-analyzer.js - TCP connection mechanics
  node tcp-analyzer.js seqtrace --cisn 4800 --sisn 6000 --events "syn synack ack C:data:640 S:data:360 C:fin S:ack S:fin C:ack"
  node tcp-analyzer.js segment --start 4801 --bytes 6100 --mss 1200
  node tcp-analyzer.js rtt --samples "130,150,230,260,420" --init 140 --alpha 0.125 [--round 3]
  node tcp-analyzer.js congestion --cwnd 1 --ssthresh 32 --events "ack x9 timeout ..." --variant reno|tahoe
      (events: one token per round; 'ack','timeout','3dup'; 'ack*9' repeats)
  node tcp-analyzer.js --selftest`);
}
function expandEvents(spec) {
  const out = [];
  for (const tok of spec.split(/\s+/).filter(Boolean)) {
    const m = tok.match(/^(ack|timeout|3dup)(?:[*x](\d+))?$/);
    if (!m) throw new Error('bad event token: ' + tok);
    const n = m[2] ? parseInt(m[2], 10) : 1;
    for (let i = 0; i < n; i++) out.push(m[1]);
  }
  return out;
}
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (!args.length || args.includes('-h') || args.includes('--help')) return help();
  const mode = args[0];
  try {
    if (mode === 'seqtrace') {
      const cisn = parseInt(getFlag(args, '--cisn'), 10), sisn = parseInt(getFlag(args, '--sisn'), 10);
      const events = getFlag(args, '--events').split(/\s+/).filter(Boolean).map(tok => {
        if (tok === 'syn') return { type: 'syn' };
        if (tok === 'synack') return { type: 'synack' };
        if (tok === 'ack') return { type: 'ack', from: 'C' };
        const parts = tok.split(':'); // from:data:bytes | from:fin | from:ack
        if (parts[1] === 'data') return { type: 'data', from: parts[0], bytes: parseInt(parts[2], 10) };
        if (parts[1] === 'fin') return { type: 'fin', from: parts[0] };
        if (parts[1] === 'ack') return { type: 'ack', from: parts[0] };
        throw new Error('bad event: ' + tok);
      });
      console.log(JSON.stringify(seqtrace(cisn, sisn, events), null, 2));
    } else if (mode === 'segment') {
      console.log(JSON.stringify(segmentize(parseInt(getFlag(args, '--start'), 10), parseInt(getFlag(args, '--bytes'), 10), parseInt(getFlag(args, '--mss'), 10)), null, 2));
    } else if (mode === 'rtt') {
      const samples = getFlag(args, '--samples').split(',').map(Number);
      const init = getFlag(args, '--init'); const r = getFlag(args, '--round');
      console.log(JSON.stringify(rttEstimate(samples, {
        alpha: parseFloat(getFlag(args, '--alpha', '0.125')), beta: parseFloat(getFlag(args, '--beta', '0.25')),
        initEstimated: init == null ? undefined : parseFloat(init), perStepRound: r == null ? undefined : parseInt(r, 10)
      }), null, 2));
    } else if (mode === 'congestion') {
      const rows = congestion(parseInt(getFlag(args, '--cwnd', '1'), 10), parseInt(getFlag(args, '--ssthresh'), 10),
        expandEvents(getFlag(args, '--events')), getFlag(args, '--variant', 'reno'));
      console.log(JSON.stringify(rows, null, 2));
    } else { help(); process.exit(1); }
  } catch (e) { console.error('error: ' + e.message); process.exit(1); }
}
if (require.main === module) main();
module.exports = { seqtrace, segmentize, rttEstimate, congestion, roundOfSegment };
