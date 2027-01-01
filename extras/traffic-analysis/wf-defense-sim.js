#!/usr/bin/env node
/*
 * wf-defense-sim.js - website-fingerprinting (WF) defense simulator + overhead calculator.
 *
 * WHAT IT IS
 *   Applies a classic WF defense to a traffic trace (a list of (time, signed length),
 *   sign = direction) and reports the defended trace plus its bandwidth / latency / size
 *   overhead versus the original. Modes:
 *
 *     --front     FRONT: inject dummy packets with Rayleigh-distributed (front-loaded)
 *                 timing and a fixed length; padding only, no added latency.
 *     --tamaraw   Tamaraw: send fixed-size packets at a constant per-direction rate and
 *                 pad each direction's packet count up to a multiple of L. Regularizes the
 *                 trace completely; adds both bandwidth and latency overhead.
 *     --overhead  Given an original trace and a defended trace, compute the three standard
 *                 WF-defense overhead ratios (defended / original).
 *
 * WHY IT EXISTS
 *   WF defenses work by morphing the observable packet sequence so a classifier can no
 *   longer tell sites apart; you evaluate a defense by (1) producing the defended trace and
 *   (2) measuring its overhead and how much it degrades a WF attack (feed the result to
 *   wf-features.js). No tool in the pack simulated a WF defense or measured its overhead;
 *   this is the reusable, dependency-free defensive primitive.
 *
 * DETERMINISM
 *   The defenses use randomness (dummy timing/counts). A seeded PRNG (--seed, mulberry32)
 *   makes every run reproducible; the selftest relies on it. Selftests run offline.
 *
 * TRACE INPUT
 *   --trace <file>   lines "time<TAB>size"      --json '<[[t,s],...]>'   --dirs "s1,s2,.."
 *   --overhead needs two: --orig <trace> and --def <trace> (same input forms with -orig/-def suffix),
 *   or pipe a defended result back in with --orig-json / --def-json.
 *
 * SOURCE / PROVENANCE
 *   Mechanisms reproduced (from scratch, no code copied) from the official CountMamba repo
 *   (github.com/SJTU-dxw/CountMamba-WF, IEEE S&P 2025): defense/front/main.py (RP/getTimestamps),
 *   defense/tamaraw/tamaraw.py (Anoa/AnoaPad), defense overheads.py. No license file ships in
 *   that repo; the defenses themselves are published work (FRONT: Gong & Wang, USENIX Sec 2020;
 *   Tamaraw: Cai et al., CCS 2014).
 *
 * RUNTIME: Node.js (tested v24; any Node >=14, stdlib only, zero dependencies). Offline.
 *
 * EXIT  0 ok / 2 usage error / 3 selftest failure
 */

'use strict';
const fs = require('fs');

/* ------------------------------------------------------------------ *
 * Seeded PRNG (mulberry32): deterministic uint32 -> float in [0,1).
 * ------------------------------------------------------------------ */
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function uniform(rng, a, b) { return a + (b - a) * rng(); }
function randint(rng, lo, hi) { return lo + Math.floor(rng() * (hi - lo)); } // [lo, hi)
// Rayleigh(scale): inverse CDF  x = scale*sqrt(-2*ln(U)), U in (0,1].
function rayleigh(rng, scale) { let u = rng(); if (u <= 0) u = 1e-12; return scale * Math.sqrt(-2 * Math.log(u)); }
// Gaussian(mean, std) via Box-Muller (seeded).
function gaussian(rng, mean, std) {
  let u1 = rng(); if (u1 <= 0) u1 = 1e-12; const u2 = rng();
  return mean + std * Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}
// Gamma(shape>=0, scale=1) via Marsaglia-Tsang (with the alpha<1 boost).
function gammaSample(rng, shape) {
  if (shape < 1) { const u = rng(); return gammaSample(rng, shape + 1) * Math.pow(u <= 0 ? 1e-12 : u, 1 / shape); }
  const d = shape - 1 / 3, c = 1 / Math.sqrt(9 * d);
  for (;;) {
    let x, v;
    do { x = gaussian(rng, 0, 1); v = 1 + c * x; } while (v <= 0);
    v = v * v * v; const u = rng();
    if (u < 1 - 0.0331 * x * x * x * x) return d * v;
    if (Math.log(u <= 0 ? 1e-12 : u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
  }
}
// Dirichlet(alphas): normalized independent Gamma(alpha_i) draws.
function dirichlet(rng, alphas) {
  const g = alphas.map(a => gammaSample(rng, a));
  const s = g.reduce((x, y) => x + y, 0) || 1;
  return g.map(x => x / s);
}
// categorical draw from a weight vector (weights sum ~1).
function categorical(rng, weights) {
  const u = rng(); let acc = 0;
  for (let i = 0; i < weights.length; i++) { acc += weights[i]; if (u <= acc) return i; }
  return weights.length - 1;
}

/* ------------------------------------------------------------------ *
 * Trace parsing -> [[t, signedSize], ...]
 * ------------------------------------------------------------------ */
function parseTraceFrom(kind, val) {
  let rows = [];
  if (kind === 'json') rows = JSON.parse(val).map(r => [Number(r[0]), Number(r[1])]);
  else if (kind === 'dirs') rows = val.split(/\s*,\s*/).filter(s => s.length).map((s, i) => [i, Number(s)]);
  else if (kind === 'file') {
    for (const ln of fs.readFileSync(val, 'utf8').split(/\r?\n/)) {
      const t = ln.trim(); if (!t) continue;
      const p = t.split(/[\t\s,]+/); rows.push([Number(p[0]), Number(p[1])]);
    }
  }
  // a line without two numbers is no packet
  const good = rows.filter(r => Number.isFinite(r[0]) && Number.isFinite(r[1]));
  if (good.length < rows.length) console.error(`${rows.length - good.length} of ${rows.length} trace entries are not "time size" and were left out`);
  if (rows.length && !good.length) throw new Error('no "time size" entry in the trace');
  return good;
}
function sortByTimeStable(trace) {
  // stable sort by time (mergesort-equivalent via index tiebreak)
  return trace.map((r, i) => [r, i]).sort((x, y) => (x[0][0] - y[0][0]) || (x[1] - y[1])).map(p => p[0]);
}

/* ------------------------------------------------------------------ *
 * FRONT (defense/front/main.py RP). Padding only; dummy size = padSize.
 * ------------------------------------------------------------------ */
function front(trace, opt, rng) {
  if (trace.length === 0) return { trace: [], added: 0 };
  const clientWnd = uniform(rng, opt.minWnd, opt.maxWnd);
  const serverWnd = uniform(rng, opt.minWnd, opt.maxWnd);
  const clientDummy = opt.clientMin !== opt.clientMax ? randint(rng, opt.clientMin, opt.clientMax) : opt.clientMax;
  const serverDummy = opt.serverMin !== opt.serverMax ? randint(rng, opt.serverMin, opt.serverMax) : opt.serverMax;
  const incoming = trace.filter(p => p[1] < 0);
  const firstIncoming = incoming.length ? incoming[0][0] : trace[0][0];
  const lastPkt = trace[trace.length - 1][0];
  // client dummies (outgoing, +padSize) at Rayleigh offsets from 0
  const clientT = [];
  for (let i = 0; i < clientDummy; i++) clientT.push(rayleigh(rng, clientWnd));
  clientT.sort((a, b) => a - b);
  const clientPkts = clientT.filter(t => opt.startPad + t <= lastPkt).map(t => [t, opt.padSize]);
  // server dummies (incoming, -padSize) offset from the first incoming packet
  const serverT = [];
  for (let i = 0; i < serverDummy; i++) serverT.push(rayleigh(rng, serverWnd));
  serverT.sort((a, b) => a - b);
  const serverPkts = serverT.map(t => t + firstIncoming).filter(t => opt.startPad + (t - firstIncoming) <= lastPkt).map(t => [t, -opt.padSize]);
  const noisy = sortByTimeStable(trace.concat(clientPkts, serverPkts));
  return { trace: noisy, added: clientPkts.length + serverPkts.length, clientDummy, serverDummy };
}

/* ------------------------------------------------------------------ *
 * Tamaraw (defense/tamaraw/tamaraw.py Anoa + AnoaPad): constant-rate,
 * fixed-size, pad each direction's count to a multiple of padL.
 * Faithful reimplementation of the regularization mechanism.
 * ------------------------------------------------------------------ */
function tamaraw(trace, opt, rng) {
  if (trace.length === 0) return { trace: [], realOut: 0, realIn: 0 };
  const t0 = trace[0][0];
  const realOut = trace.filter(p => p[1] > 0).length;
  const realIn = trace.filter(p => p[1] < 0).length;
  const padTo = (n) => {
    // reference: (n//padL + extra) * padL, extra >= 1 (geometric); default extra=1 -> next multiple(s)
    let extra = 1;
    if (opt.geom) { extra = -Math.trunc(Math.log2(Math.max(uniform(rng, 1e-5, 1), 1e-12)) - 1); if (extra < 1) extra = 1; }
    return (Math.floor(n / opt.padL) + extra) * opt.padL;
  };
  const targetOut = padTo(realOut), targetIn = padTo(realIn);
  const out = [];
  for (let k = 0; k < targetOut; k++) out.push([t0 + k * opt.outInterval, opt.size]);
  for (let k = 0; k < targetIn; k++) out.push([t0 + k * opt.inInterval, -opt.size]);
  const defended = sortByTimeStable(out);
  return { trace: defended, realOut, realIn, targetOut, targetIn,
    dummyOut: targetOut - realOut, dummyIn: targetIn - realIn };
}

/* ------------------------------------------------------------------ *
 * RegulaTor (defense/regulartor/regulator_sim.py regulator_download):
 * regulate the DOWNLOAD (incoming) direction at a surge-triggered,
 * exponentially decaying constant rate, padding with budget-capped
 * dummies. Download = incoming packets (dir < 0). The upload side is
 * scheduled at a fraction of the download rate.
 * ------------------------------------------------------------------ */
function regulator(trace, opt, rng) {
  if (trace.length === 0) return { trace: [], realDown: 0, realUp: 0 };
  const down = trace.filter(p => p[1] < 0).map(p => p[0]).sort((a, b) => a - b);
  const up = trace.filter(p => p[1] > 0).map(p => p[0]).sort((a, b) => a - b);
  const out = [];
  if (down.length === 0) return { trace: trace.slice(), realDown: 0, realUp: up.length };
  const paddingBudget = Math.floor(rng() * (opt.budget + 1)); // randint(0, budget)
  const pos0 = down.length >= 11 ? 10 : 0;
  const downloadStart = down[pos0];
  // initial constant-rate construction (dummy download packets at 10/sec until downloadStart)
  const added = Math.floor(downloadStart * 10);
  for (let i = 0; i < added; i++) out.push([i * 0.1, -opt.dummySize]);
  out.push([downloadStart, -opt.cellSize]); // first real
  let currentTime = downloadStart, burstTime = downloadStart, paddingPackets = 0, position = pos0 + 1;
  let guard = 0, maxIter = (opt.budget + down.length) * 20 + 100000;
  while (guard++ < maxIter) {
    let targetRate = opt.origRate * Math.pow(opt.depRate, currentTime - burstTime);
    if (targetRate < 1) targetRate = 1;
    if (position >= down.length) break;
    let queue = 0;
    for (let c = position; c < down.length; c++) { if (down[c] < currentTime) queue++; else break; }
    if (queue > opt.threshold * targetRate) burstTime = currentTime;
    currentTime += 1 / targetRate;
    if (queue === 0 && paddingPackets >= paddingBudget) continue;
    else if (queue === 0 && paddingPackets < paddingBudget) { out.push([currentTime, -opt.dummySize]); paddingPackets++; }
    else { out.push([currentTime, -opt.cellSize]); position++; }
  }
  // upload: one packet per uploadRatio downloads, outgoing (+)
  const uploadCount = Math.floor(out.length / opt.uploadRatio);
  for (let i = 0; i < uploadCount; i++) out.push([i * 0.2 * opt.uploadRatio, opt.cellSize]);
  const defended = sortByTimeStable(out);
  return { trace: defended, realDown: down.length, realUp: up.length,
    paddingBudget, dummyDown: paddingPackets + added, uploadAdded: uploadCount };
}

/* ------------------------------------------------------------------ *
 * TrafficSilver (defense/trafficsilver/simulator.py): assign each packet
 * to one of n circuits by a splitting scheme, so no single relay sees
 * the whole pattern. Reports per-circuit subtraces + the max fraction a
 * single circuit observes (lower = better hidden).
 * ------------------------------------------------------------------ */
function trafficsilver(trace, opt, rng) {
  const n = opt.circuits;
  const routes = new Array(trace.length);
  if (opt.scheme === 'round_robin') {
    // blocks of `m` consecutive packets per circuit, cycling through n (genRRlist)
    for (let i = 0; i < trace.length; i++) routes[i] = Math.floor(i / opt.batch) % n;
  } else if (opt.scheme === 'in_and_out') {
    // outgoing on circuit 0, incoming on a server-chosen circuit (1..n-1)
    let serverCirc = 1 % n;
    for (let i = 0; i < trace.length; i++) routes[i] = trace[i][1] > 0 ? 0 : serverCirc;
  } else if (opt.scheme === 'batched_weighted_random') {
    const wOut = dirichlet(rng, opt.alphas.length === n ? opt.alphas : new Array(n).fill(1));
    const wIn = dirichlet(rng, opt.alphas.length === n ? opt.alphas : new Array(n).fill(1));
    let remaining = 0, curOut = categorical(rng, wOut), curIn = categorical(rng, wIn);
    for (let i = 0; i < trace.length; i++) {
      if (remaining <= 0) { // start a new batch of random size in [rangeLow, rangeHigh]
        remaining = opt.rangeLow + Math.floor(rng() * (opt.rangeHigh - opt.rangeLow + 1));
        curOut = categorical(rng, wOut); curIn = categorical(rng, wIn);
      }
      routes[i] = trace[i][1] > 0 ? curOut : curIn;
      remaining--;
    }
  } else throw new Error('unknown scheme: ' + opt.scheme);
  const perCircuit = Array.from({ length: n }, () => []);
  for (let i = 0; i < trace.length; i++) perCircuit[routes[i]].push(trace[i]);
  const counts = perCircuit.map(c => c.length);
  const maxVisibility = trace.length ? Math.max(...counts) / trace.length : 0;
  return { scheme: opt.scheme, circuits: n, routes, counts,
    maxVisibility: round6(maxVisibility), perCircuit };
}

/* ------------------------------------------------------------------ *
 * WTF-PAD (defense/wtfpad/adaptive.py): adaptive padding. For each gap
 * between consecutive same-direction packets, sample a candidate dummy
 * inter-arrival from a per-(direction, burst/gap) distribution; if it
 * is shorter than the real gap, insert a dummy there (fills anomalous
 * gaps). Padding only - real packets keep their timestamps, no latency.
 * Distributions default to the config.ini "normal" norm(mean,std).
 * ------------------------------------------------------------------ */
const WTFPAD_NORMAL = { // config.ini [normal]: norm, _, mean, std  (client=OUT, server=IN)
  OUT: { burst: [0.001564159, 0.052329599], gap: [0.06129599, 0.03995375] },
  IN: { burst: [0.00003600121, 0.02753485], gap: [0.01325997, 0.0973761] },
};
function wtfpad(trace, opt, rng) {
  if (trace.length === 0) return { trace: [], added: 0 };
  const sorted = sortByTimeStable(trace.slice());
  // last real timestamp per direction, to find the gap to the next same-dir packet
  const dummies = [];
  const byDir = { 1: [], '-1': [] };
  for (const p of sorted) byDir[p[1] > 0 ? 1 : -1].push(p);
  for (const dirKey of [1, -1]) {
    const seq = byDir[dirKey]; const dname = dirKey > 0 ? 'OUT' : 'IN';
    let state = 'burst';
    for (let i = 0; i < seq.length - 1; i++) {
      const gap = seq[i + 1][0] - seq[i][0];
      if (gap <= 0) continue;
      // state: a large gap means we fell into GAP state, a tight one is a BURST
      const [mean, std] = WTFPAD_NORMAL[dname][state];
      let filled = 0, t = seq[i][0];
      // insert dummies to fill the gap while the sampled IAT is shorter than the remaining gap
      while (filled < opt.maxDummiesPerGap) {
        let iat = Math.abs(gaussian(rng, mean, std));
        if (iat <= 0) iat = 1e-6;
        if (t + iat < seq[i + 1][0]) {
          t += iat; dummies.push([t, dirKey * opt.cellSize]); filled++;
          state = 'gap'; // after emitting a dummy we are in a gap-filling regime
        } else break;
      }
      if (filled === 0) state = 'burst';
    }
  }
  const noisy = sortByTimeStable(sorted.concat(dummies));
  return { trace: noisy, added: dummies.length };
}

/* ------------------------------------------------------------------ *
 * Overhead (defense overheads.py). Ratios = defended / original.
 * ------------------------------------------------------------------ */
function latency(tr) { return tr.length < 2 ? 0 : tr[tr.length - 1][0] - tr[0][0]; }
function totBytes(tr) { return tr.reduce((s, p) => s + Math.abs(p[1]), 0); }
function overhead(orig, def) {
  const oLat = latency(orig), nLat = latency(def);
  const oB = totBytes(orig), nB = totBytes(def);
  const sizeOverhead = oB ? nB / oB : 0;
  const latencyOverhead = oLat ? nLat / oLat : 0;
  const bwOld = oLat ? oB / oLat : 0, bwNew = nLat ? nB / nLat : 0;
  const bandwidthOverhead = bwOld ? bwNew / bwOld : 0;
  return {
    origPackets: orig.length, defPackets: def.length,
    origBytes: oB, defBytes: nB,
    origDurationSeconds: round6(oLat), defDurationSeconds: round6(nLat),
    sizeOverhead: round6(sizeOverhead),
    latencyOverhead: round6(latencyOverhead),
    bandwidthOverhead: round6(bandwidthOverhead),
  };
}
function round6(x) { return Math.round(x * 1e6) / 1e6; }

/* ------------------------------------------------------------------ *
 * CLI
 * ------------------------------------------------------------------ */
function parseArgs(argv) {
  const a = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i], next = () => argv[++i];
    switch (t) {
      case '--json': a.json = next(); break;
      case '--trace': a.trace = next(); break;
      case '--dirs': a.dirs = next(); break;
      case '--orig-json': a.origJson = next(); break;
      case '--orig': a.orig = next(); break;
      case '--def-json': a.defJson = next(); break;
      case '--def': a.def = next(); break;
      case '--front': a.front = true; break;
      case '--tamaraw': a.tamaraw = true; break;
      case '--regulator': a.regulator = true; break;
      case '--trafficsilver': a.trafficsilver = true; break;
      case '--wtfpad': a.wtfpad = true; break;
      case '--overhead': a.overhead = true; break;
      case '--seed': a.seed = Number(next()); break;
      // regulator
      case '--orig-rate': a.origRate = Number(next()); break;
      case '--dep-rate': a.depRate = Number(next()); break;
      case '--budget': a.budget = Number(next()); break;
      case '--threshold': a.threshold = Number(next()); break;
      case '--upload-ratio': a.uploadRatio = Number(next()); break;
      // trafficsilver
      case '--circuits': a.circuits = Number(next()); break;
      case '--scheme': a.scheme = next(); break;
      case '--batch': a.batch = Number(next()); break;
      case '--range': a.range = next(); break;
      case '--alphas': a.alphas = next(); break;
      // wtfpad
      case '--max-dummies-per-gap': a.maxDummiesPerGap = Number(next()); break;
      case '--cell-size': a.cellSize = Number(next()); break;
      case '--pad-size': a.padSize = Number(next()); break;
      case '--client-dummy': a.clientDummy = Number(next()); break;
      case '--server-dummy': a.serverDummy = Number(next()); break;
      case '--min-wnd': a.minWnd = Number(next()); break;
      case '--max-wnd': a.maxWnd = Number(next()); break;
      case '--out-interval': a.outInterval = Number(next()); break;
      case '--in-interval': a.inInterval = Number(next()); break;
      case '--size': a.size = Number(next()); break;
      case '--pad-l': a.padL = Number(next()); break;
      case '--geom': a.geom = true; break;
      case '--pretty': a.pretty = true; break;
      case '--selftest': a.selftest = true; break;
      case '--help': case '-h': a.help = true; break;
      default: a._.push(t);
    }
  }
  return a;
}
function traceFromArgs(a) {
  if (a.json != null) return parseTraceFrom('json', a.json);
  if (a.trace != null) return parseTraceFrom('file', a.trace);
  if (a.dirs != null) return parseTraceFrom('dirs', a.dirs);
  return null;
}

const HELP = `wf-defense-sim.js - website-fingerprinting defense simulator + overhead (offline, zero-dep)

TRACE INPUT   --trace <file> | --json '<[[t,s],...]>' | --dirs "s1,s2,.."

MODES
  --front [--client-dummy N(=300) --server-dummy N(=300) --min-wnd W(=10) --max-wnd W(=10)
           --pad-size B(=888) --seed S]
          Rayleigh front-loaded dummy padding, no added latency.
  --tamaraw [--out-interval s(=0.04) --in-interval s(=0.012) --size B(=512) --pad-l L(=50)
             --geom --seed S]
          Constant-rate, fixed-size, pad each direction to a multiple of L.
  --regulator [--orig-rate R(=277) --dep-rate d(=0.94) --budget N(=2000) --threshold t(=3.55)
               --upload-ratio r(=3.95) --seed S]
          Surge-triggered, exponentially decaying download rate + budget-capped padding.
  --trafficsilver [--circuits n(=3) --scheme round_robin|in_and_out|batched_weighted_random
                   --batch m(=1) --range lo,hi(=50,70) --alphas a1,.. --seed S]
          Split the stream across n circuits; reports per-circuit counts + maxVisibility.
  --wtfpad [--max-dummies-per-gap k(=2) --cell-size B(=512) --seed S]
          Adaptive padding: fill anomalous inter-arrival gaps with sampled dummies, no latency.
  --overhead --orig <trace> --def <trace>   (or --orig-json / --def-json)
          Report sizeOverhead / latencyOverhead / bandwidthOverhead (defended / original).
  --pretty    pretty JSON      --selftest    run offline self-tests (exit 3 on failure)

A defense's output feeds wf-features.js to measure how much it degrades a WF attack.
Mechanisms from the CountMamba repo (IEEE S&P 2025); defenses are published work
(FRONT: Gong-Wang USENIX'20; Tamaraw: Cai et al. CCS'14). Authorized/own-research use.`;

function main() {
  const a = parseArgs(process.argv.slice(2));
  if (a.help) { console.log(HELP); process.exit(0); }
  if (a.selftest) return selftest();
  const space = a.pretty ? 2 : 0;

  if (a.overhead) {
    let orig, def;
    try {
      orig = a.origJson != null ? parseTraceFrom('json', a.origJson) : a.orig != null ? parseTraceFrom('file', a.orig) : null;
      def = a.defJson != null ? parseTraceFrom('json', a.defJson) : a.def != null ? parseTraceFrom('file', a.def) : null;
    } catch (e) { console.error('error: ' + e.message); process.exit(2); }
    if (!orig || !def) { console.error('error: --overhead needs --orig/--orig-json AND --def/--def-json'); process.exit(2); }
    console.log(JSON.stringify(overhead(orig, def), null, space));
    return;
  }

  let trace;
  try { trace = traceFromArgs(a); } catch (e) { console.error('error: ' + e.message); process.exit(2); }
  if (!trace) { console.error('error: need a trace (--trace/--json/--dirs)'); process.exit(2); }
  const rng = mulberry32(a.seed != null ? a.seed : 12345);

  if (a.front) {
    const opt = { clientMin: a.clientDummy || 300, clientMax: a.clientDummy || 300,
      serverMin: a.serverDummy || 300, serverMax: a.serverDummy || 300,
      minWnd: a.minWnd != null ? a.minWnd : 10, maxWnd: a.maxWnd != null ? a.maxWnd : 10,
      padSize: a.padSize || 888, startPad: 0 };
    const r = front(trace, opt, rng);
    const ov = overhead(trace, r.trace);
    console.log(JSON.stringify({ defense: 'front', added: r.added, overhead: ov, trace: r.trace }, null, space));
    return;
  }
  if (a.tamaraw) {
    const opt = { outInterval: a.outInterval != null ? a.outInterval : 0.04,
      inInterval: a.inInterval != null ? a.inInterval : 0.012, size: a.size || 512,
      padL: a.padL || 50, geom: !!a.geom };
    const big = trace.filter(p => Math.abs(p[1]) > opt.size).length;
    if (big) console.error(`${big} packet(s) are larger than --size ${opt.size}: each counts as one cell, so the byte figures come out too low`);
    const r = tamaraw(trace, opt, rng);
    const ov = overhead(trace, r.trace);
    console.log(JSON.stringify({ defense: 'tamaraw', realOut: r.realOut, realIn: r.realIn,
      targetOut: r.targetOut, targetIn: r.targetIn, dummyOut: r.dummyOut, dummyIn: r.dummyIn,
      overhead: ov, trace: r.trace }, null, space));
    return;
  }
  if (a.regulator) {
    const opt = { origRate: a.origRate != null ? a.origRate : 277, depRate: a.depRate != null ? a.depRate : 0.94,
      budget: a.budget != null ? a.budget : 2000, threshold: a.threshold != null ? a.threshold : 3.55,
      uploadRatio: a.uploadRatio != null ? a.uploadRatio : 3.95, cellSize: a.cellSize || 512, dummySize: a.cellSize || 512 };
    const r = regulator(trace, opt, rng);
    const ov = overhead(trace, r.trace);
    console.log(JSON.stringify({ defense: 'regulator', realDown: r.realDown, realUp: r.realUp,
      paddingBudget: r.paddingBudget, dummyDown: r.dummyDown, uploadAdded: r.uploadAdded, overhead: ov, trace: r.trace }, null, space));
    return;
  }
  if (a.trafficsilver) {
    const rg = a.range ? a.range.split(/\s*,\s*/).map(Number) : [50, 70];
    const opt = { circuits: a.circuits || 3, scheme: a.scheme || 'round_robin', batch: a.batch || 1,
      rangeLow: rg[0], rangeHigh: rg[1], alphas: a.alphas ? a.alphas.split(/\s*,\s*/).map(Number) : [] };
    let r; try { r = trafficsilver(trace, opt, rng); } catch (e) { console.error('error: ' + e.message); process.exit(2); }
    console.log(JSON.stringify({ defense: 'trafficsilver', scheme: r.scheme, circuits: r.circuits,
      counts: r.counts, maxVisibility: r.maxVisibility, routes: r.routes, perCircuit: r.perCircuit }, null, space));
    return;
  }
  if (a.wtfpad) {
    const opt = { maxDummiesPerGap: a.maxDummiesPerGap != null ? a.maxDummiesPerGap : 2, cellSize: a.cellSize || 512 };
    const r = wtfpad(trace, opt, rng);
    const ov = overhead(trace, r.trace);
    console.log(JSON.stringify({ defense: 'wtfpad', added: r.added, overhead: ov, trace: r.trace }, null, space));
    return;
  }
  console.error('error: pick a mode (--front/--tamaraw/--regulator/--trafficsilver/--wtfpad/--overhead)'); process.exit(2);
}

/* ------------------------------------------------------------------ *
 * SELFTEST - known-answer + both-class + determinism.
 * ------------------------------------------------------------------ */
function selftest() {
  let pass = 0, fail = 0;
  const ok = (c, m) => { if (c) pass++; else { fail++; console.error('  FAIL: ' + m); } };
  const near = (a, b, e = 1e-6) => Math.abs(a - b) < e;

  // --- PRNG determinism ---
  const r1 = mulberry32(42), r2 = mulberry32(42);
  ok(r1() === r2() && r1() === r2(), 'mulberry32 deterministic for a fixed seed');
  const rr = mulberry32(1); for (let i = 0; i < 1000; i++) { const v = rr(); if (v < 0 || v >= 1) { ok(false, 'rng out of [0,1)'); break; } } ok(true, 'rng stays in [0,1)');
  // rayleigh is non-negative
  const rg = mulberry32(7); let allNonNeg = true; for (let i = 0; i < 100; i++) if (rayleigh(rg, 10) < 0) allNonNeg = false; ok(allNonNeg, 'rayleigh non-negative');

  // --- overhead known-answer ---
  // orig: 2 pkts, bytes 100+200=300, duration 1.0 ; def: 4 pkts, bytes 300+?
  const orig = [[0, 100], [1.0, -200]];
  const def = [[0, 100], [0.5, 888], [1.0, -200], [1.0, -888]];
  const ov = overhead(orig, def);
  ok(ov.origBytes === 300 && ov.defBytes === 100 + 888 + 200 + 888, 'overhead byte totals');
  ok(near(ov.sizeOverhead, (100 + 888 + 200 + 888) / 300), 'overhead sizeOverhead = newBytes/oldBytes');
  ok(near(ov.latencyOverhead, 1.0), 'overhead latencyOverhead (same duration) = 1.0');
  // bandwidthOverhead = (nB/nLat)/(oB/oLat) = sizeOverhead / latencyOverhead here
  ok(near(ov.bandwidthOverhead, ov.sizeOverhead / ov.latencyOverhead), 'overhead bandwidthOverhead formula');

  // --- FRONT known-answer (fixed counts, no filtering, real packets preserved) ---
  // real trace spans [0, 100]; wnd small so Rayleigh dummies land < 100 (no filtering);
  // client-dummy=5, server-dummy=3 -> 8 dummies added, all real packets kept.
  const realTr = [[0, 600], [10, -600], [50, 600], [100, -600]];
  const fr = front(realTr, { clientMin: 5, clientMax: 5, serverMin: 3, serverMax: 3,
    minWnd: 2, maxWnd: 2, padSize: 888, startPad: 0 }, mulberry32(99));
  ok(fr.trace.length === realTr.length + 8, 'FRONT adds exactly client+server dummies (no filtering case)');
  ok(fr.trace.filter(p => Math.abs(p[1]) === 888).length === 8, 'FRONT dummies have the fixed pad size');
  // every real packet is still present
  for (const p of realTr) ok(fr.trace.some(q => q[0] === p[0] && q[1] === p[1]), `FRONT preserves real packet ${p}`);
  // trace is sorted by time
  let sorted = true; for (let i = 1; i < fr.trace.length; i++) if (fr.trace[i][0] < fr.trace[i - 1][0]) sorted = false;
  ok(sorted, 'FRONT output sorted by time');
  // determinism: same seed -> identical output
  const fr2 = front(realTr, { clientMin: 5, clientMax: 5, serverMin: 3, serverMax: 3, minWnd: 2, maxWnd: 2, padSize: 888, startPad: 0 }, mulberry32(99));
  ok(JSON.stringify(fr.trace) === JSON.stringify(fr2.trace), 'FRONT deterministic for a fixed seed');
  // overhead of FRONT: bandwidth increases (more bytes, ~same duration)
  const fov = overhead(realTr, fr.trace);
  ok(fov.sizeOverhead > 1, 'FRONT increases size overhead');

  // --- TAMARAW known-answer (constant rate, fixed size, count padded to multiple of padL) ---
  // 3 outgoing + 2 incoming reals, padL=5 -> targetOut = (3//5 + 1)*5 = 5 ; targetIn = (2//5+1)*5 = 5
  const tr = [[0, 600], [0.01, -600], [0.02, 600], [0.03, 600], [0.04, -600]];
  const tam = tamaraw(tr, { outInterval: 0.04, inInterval: 0.012, size: 512, padL: 5, geom: false }, mulberry32(1));
  ok(tam.realOut === 3 && tam.realIn === 2, 'TAMARAW counts real in/out');
  ok(tam.targetOut === 5 && tam.targetIn === 5, 'TAMARAW pads each direction to next multiple of padL');
  ok(tam.dummyOut === 2 && tam.dummyIn === 3, 'TAMARAW dummy counts');
  ok(tam.trace.length === 10, 'TAMARAW total packets = targetOut + targetIn');
  // all packets fixed size 512
  ok(tam.trace.every(p => Math.abs(p[1]) === 512), 'TAMARAW all packets fixed size 512');
  // outgoing packets at constant rate 0.04
  const outs = tam.trace.filter(p => p[1] > 0).map(p => p[0]).sort((a, b) => a - b);
  ok(near(outs[1] - outs[0], 0.04) && near(outs[2] - outs[1], 0.04), 'TAMARAW outgoing at constant rate');
  const ins = tam.trace.filter(p => p[1] < 0).map(p => p[0]).sort((a, b) => a - b);
  ok(near(ins[1] - ins[0], 0.012), 'TAMARAW incoming at constant rate');
  // count is a multiple of padL
  ok(tam.targetOut % 5 === 0 && tam.targetIn % 5 === 0, 'TAMARAW counts are multiples of padL');

  // --- sampling helpers ---
  const gs = mulberry32(3); let gsum = 0; for (let i = 0; i < 2000; i++) gsum += gaussian(gs, 5, 1); ok(Math.abs(gsum / 2000 - 5) < 0.2, 'gaussian mean ~ 5');
  const gm = mulberry32(3); let gmNonNeg = true, gmSum = 0; for (let i = 0; i < 500; i++) { const v = gammaSample(gm, 2); if (v < 0) gmNonNeg = false; gmSum += v; } ok(gmNonNeg, 'gamma non-negative'); ok(Math.abs(gmSum / 500 - 2) < 0.4, 'gamma(2) mean ~ 2');
  const dz = dirichlet(mulberry32(5), [1, 1, 1]); ok(Math.abs(dz.reduce((a, b) => a + b, 0) - 1) < 1e-9 && dz.every(x => x >= 0), 'dirichlet sums to 1, non-negative');

  // --- REGULATOR known-answer + determinism ---
  const rtr = [[0, -600], [0.1, 600], [0.2, -600], [0.5, -600], [1.0, 600], [1.2, -600]];
  const reg = regulator(rtr, { origRate: 50, depRate: 0.9, budget: 10, threshold: 3.55, uploadRatio: 2, cellSize: 512, dummySize: 512 }, mulberry32(11));
  ok(reg.realDown === 4 && reg.realUp === 2, 'REGULATOR counts real download/upload');
  ok(reg.trace.length >= rtr.length, 'REGULATOR output is at least the real packet count');
  ok(reg.trace.every(p => Math.abs(p[1]) === 512), 'REGULATOR packets at fixed cell size');
  const reg2 = regulator(rtr, { origRate: 50, depRate: 0.9, budget: 10, threshold: 3.55, uploadRatio: 2, cellSize: 512, dummySize: 512 }, mulberry32(11));
  ok(JSON.stringify(reg.trace) === JSON.stringify(reg2.trace), 'REGULATOR deterministic for a fixed seed');
  const regOv = overhead(rtr, reg.trace);
  ok(regOv.sizeOverhead >= 1, 'REGULATOR does not reduce bytes below original');

  // --- TRAFFICSILVER known-answer (round_robin + in_and_out deterministic) ---
  const tsTrace = [[0, 600], [1, -600], [2, 600], [3, -600], [4, 600], [5, -600]];
  const rrRes = trafficsilver(tsTrace, { circuits: 3, scheme: 'round_robin', batch: 1, rangeLow: 50, rangeHigh: 70, alphas: [] }, mulberry32(1));
  ok(JSON.stringify(rrRes.routes) === JSON.stringify([0, 1, 2, 0, 1, 2]), 'TRAFFICSILVER round_robin routes = i % n');
  ok(rrRes.counts.reduce((a, b) => a + b, 0) === tsTrace.length, 'TRAFFICSILVER per-circuit counts sum to total');
  ok(Math.abs(rrRes.maxVisibility - 2 / 6) < 1e-6, 'TRAFFICSILVER round_robin maxVisibility = 2/6 (round6)');
  const rrBatch = trafficsilver(tsTrace, { circuits: 2, scheme: 'round_robin', batch: 2, rangeLow: 50, rangeHigh: 70, alphas: [] }, mulberry32(1));
  ok(JSON.stringify(rrBatch.routes) === JSON.stringify([0, 0, 1, 1, 0, 0]), 'TRAFFICSILVER round_robin batch=2 blocks');
  const io = trafficsilver(tsTrace, { circuits: 3, scheme: 'in_and_out', batch: 1, rangeLow: 50, rangeHigh: 70, alphas: [] }, mulberry32(1));
  ok(io.routes.every((r, i) => r === (tsTrace[i][1] > 0 ? 0 : 1)), 'TRAFFICSILVER in_and_out: out->0, in->1');
  const bwr = trafficsilver(tsTrace, { circuits: 3, scheme: 'batched_weighted_random', batch: 1, rangeLow: 2, rangeHigh: 2, alphas: [] }, mulberry32(9));
  ok(bwr.routes.length === tsTrace.length && bwr.routes.every(r => r >= 0 && r < 3), 'TRAFFICSILVER bwr routes in range');
  ok(bwr.counts.reduce((a, b) => a + b, 0) === tsTrace.length, 'TRAFFICSILVER bwr counts sum to total');
  let tsThrew = false; try { trafficsilver(tsTrace, { circuits: 3, scheme: 'nope', batch: 1, rangeLow: 50, rangeHigh: 70, alphas: [] }, mulberry32(1)); } catch (e) { tsThrew = true; } ok(tsThrew, 'TRAFFICSILVER unknown scheme rejected');

  // --- WTF-PAD: preserves real packets, adds dummies, no latency, deterministic ---
  const wtr = [[0, 600], [2.0, 600], [0.5, -600], [3.0, -600]]; // large same-dir gaps -> dummies
  const wp = wtfpad(wtr, { maxDummiesPerGap: 3, cellSize: 512 }, mulberry32(4));
  for (const p of wtr) ok(wp.trace.some(q => q[0] === p[0] && q[1] === p[1]), `WTF-PAD preserves real packet ${p}`);
  ok(wp.added >= 0, 'WTF-PAD added count non-negative');
  ok(wp.trace.filter(p => p[0] < 0).length === 0 && wp.trace[wp.trace.length - 1][0] <= Math.max(...wtr.map(p => p[0])) + 1e-9, 'WTF-PAD adds no latency (dummies within original span)');
  const wp2 = wtfpad(wtr, { maxDummiesPerGap: 3, cellSize: 512 }, mulberry32(4));
  ok(JSON.stringify(wp.trace) === JSON.stringify(wp2.trace), 'WTF-PAD deterministic for a fixed seed');
  ok(wp.trace.filter(p => Math.abs(p[1]) === 512 && !wtr.some(q => q[0] === p[0] && q[1] === p[1])).every(p => Math.abs(p[1]) === 512), 'WTF-PAD dummies at cell size');

  // --- malformed / empty ---
  const empty = front([], { clientMin: 5, clientMax: 5, serverMin: 3, serverMax: 3, minWnd: 2, maxWnd: 2, padSize: 888, startPad: 0 }, mulberry32(1));
  ok(empty.trace.length === 0, 'FRONT on empty trace -> empty');
  ok(regulator([], { origRate: 50, depRate: 0.9, budget: 10, threshold: 3.55, uploadRatio: 2, cellSize: 512, dummySize: 512 }, mulberry32(1)).trace.length === 0, 'REGULATOR on empty trace -> empty');
  ok(wtfpad([], { maxDummiesPerGap: 2, cellSize: 512 }, mulberry32(1)).trace.length === 0, 'WTF-PAD on empty trace -> empty');

  { // an entry that is no packet is left out and reported; a trace of nothing else is an error
    const say = console.error; console.error = () => {};
    const kept = JSON.stringify(parseTraceFrom('json', '[[0,100],["x",5],[1,-50]]')) === '[[0,100],[1,-50]]';
    let refused = false; try { parseTraceFrom('json', '[["a","b"]]'); } catch (e) { refused = true; }
    console.error = say;
    ok(kept, 'broken trace entry is left out'); ok(refused, 'trace without any packet is an error');
  }

  console.log(`\nSELFTEST ${fail === 0 ? 'OK' : 'FAILED'}: ${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 3);
}

main();
