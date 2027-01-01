#!/usr/bin/env node
/*
 * wf-features.js - website-fingerprinting (WF) trace representation / feature extractor.
 *
 * WHAT IT IS
 *   Turns a traffic trace (a sequence of (timestamp, signed packet length), where the
 *   sign is the direction) into the classic website-fingerprinting feature
 *   representations that WF attacks and WF-defense evaluations consume. Four modes:
 *
 *     --cumul        CUMUL features: 4 base counts/sizes + 100 interpolated points of
 *                    the cumulative signed-size curve (Panchenko et al. CUMUL).
 *     --kfp          k-fingerprinting features: ~87 statistical features (packet counts,
 *                    size stats, 20-packet concentration chunks, first/last-30
 *                    concentration, per-second counts, inter-arrival-time stats, time
 *                    quartiles, and two 20-bin concentration vectors) (Hayes & Danezis k-FP).
 *     --countmatrix  The CountMamba coarse-grained Traffic Aggregation Matrix (TAM): bin
 *                    every packet by (size-cell x direction x time-window) and count it,
 *                    plus a window-gap row and a burst-cluster row; optional log1p.
 *     --stats        Basic trace stats (totals, in/out split, duration, bytes).
 *
 * WHY IT EXISTS
 *   WF is a traffic-analysis side channel: an observer who sees only encrypted packet
 *   sizes/directions/timing (a local eavesdropper, a Tor entry guard, a VPN operator)
 *   can classify which site a victim loads. These three feature families are the standard
 *   inputs to WF classifiers and the standard way to MEASURE how much a defense hides. No
 *   tool in the pack produced them; this is the reusable, dependency-free representation
 *   layer (the classifier itself - SVM/RF/Mamba - is out of scope and model-specific).
 *
 * TRACE INPUT (a trace is a list of (time, signed_length); sign = direction)
 *   --trace <file>   lines "time<TAB>size" or "time size" (the WF cell format)
 *   --json '<[[t,s],...]>'   inline JSON array of [time, signedLength]
 *   --dirs "s1,s2,.."         signed sizes only; time is taken as the packet index
 *   Direction convention is per-feature-family and documented at each mode (the two
 *   classic extractors use OPPOSITE sign->direction mappings; this tool reproduces each
 *   faithfully so its output matches the reference implementation).
 *
 * SOURCE / PROVENANCE
 *   Algorithms reproduced from the official CountMamba code (github.com/SJTU-dxw/
 *   CountMamba-WF, "CountMamba: A Generalized Website Fingerprinting Attack", IEEE S&P
 *   2025): ML-WF/CUMUL.py (extract_feauture), ML-WF/k-FP.py (extract_feauture),
 *   CountMamba/dataset.py (process_CountMatrix). No license file ships in that repo; only
 *   the target-agnostic ALGORITHMS are reimplemented here from scratch (no code copied),
 *   and the classic features themselves predate it (Panchenko CUMUL; Hayes & Danezis k-FP).
 *
 * RUNTIME: Node.js (tested v24; any Node >=14, stdlib only, zero dependencies). Offline.
 *
 * EXIT  0 ok / 2 usage error / 3 selftest failure
 */

'use strict';
const fs = require('fs');

/* ------------------------------------------------------------------ *
 * Numeric helpers (dependency-free equivalents of the numpy calls used).
 * ------------------------------------------------------------------ */
function mean(a) { return a.length ? a.reduce((s, x) => s + x, 0) / a.length : 0; }
function std(a) { // population std (numpy default ddof=0)
  if (!a.length) return 0;
  const m = mean(a); return Math.sqrt(a.reduce((s, x) => s + (x - m) * (x - m), 0) / a.length);
}
function median(a) { return percentile(a, 50); }
function percentile(a, q) { // numpy-style linear interpolation, q in [0,100]
  if (!a.length) return 0;
  const s = a.slice().sort((x, y) => x - y);
  if (s.length === 1) return s[0];
  const pos = (q / 100) * (s.length - 1);
  const lo = Math.floor(pos), hi = Math.ceil(pos), frac = pos - lo;
  return s[lo] + (s[hi] - s[lo]) * frac;
}
function diff(a) { const o = []; for (let i = 1; i < a.length; i++) o.push(a[i] - a[i - 1]); return o; }
function sign(x) { return x > 0 ? 1 : x < 0 ? -1 : 0; }
// np.interp(x, xp, fp): piecewise-linear interpolation; flat extrapolation at the ends.
function interp(x, xp, fp) {
  if (xp.length === 0) return 0;
  if (x <= xp[0]) return fp[0];
  if (x >= xp[xp.length - 1]) return fp[fp.length - 1];
  // binary search for the segment [xp[i], xp[i+1]] containing x
  let lo = 0, hi = xp.length - 1;
  while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (xp[mid] <= x) lo = mid; else hi = mid; }
  const x0 = xp[lo], x1 = xp[hi];
  if (x1 === x0) return fp[lo];
  return fp[lo] + (fp[hi] - fp[lo]) * (x - x0) / (x1 - x0);
}
function linspace(a, b, n) {
  if (n === 1) return [a];
  const o = []; for (let i = 0; i < n; i++) o.push(a + (b - a) * i / (n - 1)); return o;
}

/* ------------------------------------------------------------------ *
 * Trace parsing. Returns { times:[...], sizes:[...] } (signed sizes).
 * ------------------------------------------------------------------ */
function parseTrace(a) {
  let rows = [];
  if (a.json != null) {
    const arr = JSON.parse(a.json);
    rows = arr.map(r => [Number(r[0]), Number(r[1])]);
  } else if (a.trace != null) {
    const text = fs.readFileSync(a.trace, 'utf8');
    for (const ln of text.split(/\r?\n/)) {
      const t = ln.trim(); if (!t) continue;
      const parts = t.split(/[\t\s,]+/);
      rows.push([Number(parts[0]), Number(parts[1])]);
    }
  } else if (a.dirs != null) {
    const sizes = a.dirs.split(/\s*,\s*/).filter(s => s.length).map(Number);
    rows = sizes.map((s, i) => [i, s]);
  } else {
    throw new Error('need a trace: --trace <file> | --json <[[t,s],...]> | --dirs "s1,s2,.."');
  }
  // a line without two numbers is no packet
  const good = rows.filter(r => Number.isFinite(r[0]) && Number.isFinite(r[1]));
  if (good.length < rows.length) console.error(`${rows.length - good.length} of ${rows.length} trace entries are not "time size" and were left out`);
  if (rows.length && !good.length) throw new Error('no "time size" entry in the trace');
  const times = good.map(r => r[0]), sizes = good.map(r => r[1]);
  return { times, sizes };
}

/* ------------------------------------------------------------------ *
 * CUMUL (ML-WF/CUMUL.py extract_feauture). Input: signed sizes.
 * Convention in the reference: size>0 counted as "in", size<0 as "out".
 * Returns 4 base features + 100 interpolated cumulative points.
 * ------------------------------------------------------------------ */
function cumul(sizes) {
  const cum = [], total = [];
  let inSize = 0, outSize = 0, inCount = 0, outCount = 0;
  for (const s of sizes) {
    if (s > 0) {
      inSize += s; inCount += 1;
      if (cum.length === 0) { cum.push(s); total.push(s); }
      else { cum.push(cum[cum.length - 1] + s); total.push(total[total.length - 1] + Math.abs(s)); }
    } else if (s < 0) {
      outSize += Math.abs(s); outCount += 1;
      if (cum.length === 0) { cum.push(s); total.push(Math.abs(s)); }
      else { cum.push(cum[cum.length - 1] + s); total.push(total[total.length - 1] + Math.abs(s)); }
    }
  }
  const features = [inCount, outCount, outSize, inSize];
  if (cum.length === 0) return features.concat(new Array(100).fill(0));
  const xs = linspace(total[0], total[total.length - 1], 101);
  const cf = xs.map(x => interp(x, total, cum));
  for (let i = 1; i < cf.length; i++) features.push(cf[i]); // skip first -> 100
  return features;
}

/* ------------------------------------------------------------------ *
 * k-FP (ML-WF/k-FP.py extract_feauture). Input: signed sizes + times.
 * Convention in the reference: size<0 is "in", size>0 is "out".
 * Reproduces the reference feature order (incl. its known label quirks).
 * ------------------------------------------------------------------ */
function kfp(sizes, times) {
  const sz = sizes.map(Number), tm = times.map(Number);
  const inAbs = sz.filter(s => s < 0).map(Math.abs);
  const out = sz.filter(s => s > 0);
  const total = sz.length;
  const nIn = inAbs.length, nOut = out.length;
  // reference assigns these two fractions "crossed" - reproduced faithfully
  const inFrac = total ? nOut / total : 0;
  const outFrac = total ? nIn / total : 0;
  const f = [
    total, nIn, nOut, inFrac, outFrac,
    mean(inAbs), std(inAbs), mean(out), std(out),
  ];
  // 20-packet chunks: count outgoing (>0) per chunk
  const numChunks = Math.floor(sz.length / 20);
  const chunkSeq = [];
  for (let i = 0; i < numChunks; i++) {
    let c = 0; for (let k = i * 20; k < (i + 1) * 20; k++) if (sz[k] > 0) c++;
    chunkSeq.push(c);
  }
  f.push(std(chunkSeq), mean(chunkSeq), median(chunkSeq), chunkSeq.length ? Math.max(...chunkSeq) : 0);
  // first/last 30 concentration
  const first30 = sz.slice(0, 30), last30 = sz.slice(-30);
  f.push(first30.filter(s => s < 0).length, first30.filter(s => s > 0).length,
    last30.filter(s => s < 0).length, last30.filter(s => s > 0).length);
  // per-second counts
  const intTime = tm.map(t => Math.trunc(t));
  const maxSec = intTime.length ? Math.max(...intTime) : -1;
  const timeChunkSeq = [];
  for (let i = 0; i <= maxSec; i++) { let c = 0; for (let k = 0; k < intTime.length; k++) if (intTime[k] === i) c++; timeChunkSeq.push(c); }
  f.push(mean(timeChunkSeq), std(timeChunkSeq),
    timeChunkSeq.length ? Math.min(...timeChunkSeq) : 0,
    timeChunkSeq.length ? Math.max(...timeChunkSeq) : 0, median(timeChunkSeq));
  // inter-arrival times (with a leading 0), overall / in / out
  const IAT = [0, ...diff(tm)];
  const inIAT = [0, ...diff(tm.filter((_, i) => sz[i] < 0))];
  const outIAT = [0, ...diff(tm.filter((_, i) => sz[i] > 0))];
  const iatStats = (x) => [x.length ? Math.max(...x) : 0, mean(x), std(x), percentile(x, 75)];
  f.push(...iatStats(IAT), ...iatStats(inIAT), ...iatStats(outIAT));
  // time "quartiles" (reference uses tiny percentiles 0.25/0.5/0.75 then max) - reproduced
  const inT = tm.filter((_, i) => sz[i] < 0), outT = tm.filter((_, i) => sz[i] > 0);
  const tq = (x) => x.length ? [percentile(x, 0.25), percentile(x, 0.5), percentile(x, 0.75), Math.max(...x)] : [0, 0, 0, 0];
  f.push(...tq(tm), ...tq(inT), ...tq(outT));
  // two 20-bin concentration vectors (sum chunkSeq / timeChunkSeq split into 20 subsets)
  const altcon = split20Sum(chunkSeq), altcon2 = split20Sum(timeChunkSeq);
  f.push(...altcon, ...altcon2);
  return f.map(v => (Number.isFinite(v) ? v : 0));
}
function split20Sum(seq) {
  const sub = Math.floor(seq.length / 20), o = [];
  for (let i = 0; i < 20; i++) { let s = 0; for (let k = i * sub; k < (i + 1) * sub; k++) s += seq[k] || 0; o.push(s); }
  return o;
}

/* ------------------------------------------------------------------ *
 * CountMamba Traffic Aggregation Matrix (CountMamba/dataset.py
 * process_CountMatrix). Rows = 2 per size-cell (in/out) for cells 0..C,
 * plus a window-gap row and a burst-cluster row; cols = time windows.
 * ------------------------------------------------------------------ */
function countMatrix(sizes, times, opt) {
  const C = opt.cells, L = opt.matrixLen, T = opt.loadTime;
  const w = T / L;                      // seconds per time window
  const timeInterval = w * opt.intervalThreshold;
  const rows = 2 * (C + 2);             // 2*(C+1) size/dir rows + 2 special rows
  const feat = Array.from({ length: rows }, () => new Array(L).fill(0));
  let currentIndex = 0, currentTs = [];
  for (let k = 0; k < sizes.length; k++) {
    const lk = sizes[k], tk = times[k];
    if (tk === 0 && lk === 0) break;    // padding / end of sequence
    const dk = sign(lk);
    const ck = Math.min(Math.floor(Math.abs(lk) / 512), C);  // size-cell bucket [0,C]
    const fragment = dk < 0 ? 0 : 1;    // direction channel
    const i = 2 * ck + fragment;        // row [0, 2C+1]
    let j = Math.min(Math.floor(tk / w), L - 1);  // time-window column
    j = Math.max(j, 0);
    feat[i][j] += 1;
    if (j !== currentIndex) {
      feat[2 * C + 2][j] = Math.max(j - currentIndex, 0);      // window-gap row
      feat[2 * C + 3][currentIndex] = clusterCount(currentTs, timeInterval); // burst row
      currentIndex = j; currentTs = [tk];
    } else {
      currentTs.push(tk);
    }
  }
  feat[2 * C + 3][currentIndex] = clusterCount(currentTs, timeInterval);
  if (opt.log) for (let r = 0; r < rows; r++) for (let c = 0; c < L; c++) feat[r][c] = Math.log1p(feat[r][c]);
  return feat;
}
function clusterCount(ts, thr) {
  if (ts.length === 0) return 0;
  const d = diff(ts); let n = 0; for (const x of d) if (x > thr) n++; return n + 1;
}

/* ------------------------------------------------------------------ *
 * TAF / temporal feature (Holmes/temporal_extractor.py): a 2 x N
 * direction-by-time histogram over the trace duration. Row 0 = outgoing
 * (size>0), row 1 = incoming (size<0); column = floor(time / interval),
 * interval = maxTime / featLength.
 * ------------------------------------------------------------------ */
function taf(sizes, times, featLength) {
  const out = new Array(featLength).fill(0), inc = new Array(featLength).fill(0);
  let maxT = 0; for (const t of times) if (t > maxT) maxT = t;
  if (maxT <= 0) return [out, inc];
  const interval = maxT / featLength;
  for (let k = 0; k < sizes.length; k++) {
    const s = sizes[k], t = times[k];
    if (s === 0 && t === 0) continue;
    let order = Math.trunc(t / interval);
    if (order >= featLength) order = featLength - 1;
    if (order < 0) order = 0;
    if (s > 0) out[order] += 1; else if (s < 0) inc[order] += 1;
  }
  return [out, inc];
}

/* ------------------------------------------------------------------ *
 * Basic stats
 * ------------------------------------------------------------------ */
function traceStats(sizes, times) {
  const nIn = sizes.filter(s => s < 0).length, nOut = sizes.filter(s => s > 0).length;
  const bytesIn = sizes.filter(s => s < 0).reduce((a, s) => a + Math.abs(s), 0);
  const bytesOut = sizes.filter(s => s > 0).reduce((a, s) => a + s, 0);
  const dur = times.length ? times[times.length - 1] - times[0] : 0;
  return { packets: sizes.length, incoming: nIn, outgoing: nOut, bytesIn, bytesOut,
    totalBytes: bytesIn + bytesOut, durationSeconds: round6(dur) };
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
      case '--cumul': a.cumul = true; break;
      case '--kfp': a.kfp = true; break;
      case '--countmatrix': a.countmatrix = true; break;
      case '--taf': a.taf = true; break;
      case '--feat-length': a.featLength = Number(next()); break;
      case '--stats': a.stats = true; break;
      case '--cells': a.cells = Number(next()); break;
      case '--matrix-len': a.matrixLen = Number(next()); break;
      case '--load-time': a.loadTime = Number(next()); break;
      case '--interval-threshold': a.intervalThreshold = Number(next()); break;
      case '--log': a.log = true; break;
      case '--pretty': a.pretty = true; break;
      case '--selftest': a.selftest = true; break;
      case '--help': case '-h': a.help = true; break;
      default: a._.push(t);
    }
  }
  return a;
}

const HELP = `wf-features.js - website-fingerprinting trace representation / feature extractor (offline, zero-dep)

TRACE INPUT
  --trace <file>        lines "time<TAB>size" (WF cell format)
  --json '<[[t,s],...]>'  inline JSON [time, signedLength]
  --dirs "s1,s2,.."     signed sizes only (time = packet index)

MODES
  --cumul               CUMUL features (4 base + 100 interpolated cumulative points)
  --kfp                 k-FP features (~87 statistical features)
  --countmatrix         CountMamba Traffic Aggregation Matrix (count binning)
      --cells C(=2) --matrix-len L(=100) --load-time T(=10) --interval-threshold k(=0.1) --log
  --taf                 Holmes direction-by-time histogram (2 x N)   --feat-length N(=1000)
  --stats               basic trace stats
  --pretty              pretty JSON
  --selftest            run offline self-tests (exit 3 on failure)

Direction = sign of the length. The two classic extractors use OPPOSITE sign->direction
mappings; each mode reproduces its reference faithfully. Algorithms from the CountMamba
repo (IEEE S&P 2025); classic features predate it (Panchenko CUMUL, Hayes-Danezis k-FP).`;

function main() {
  const a = parseArgs(process.argv.slice(2));
  if (a.help) { console.log(HELP); process.exit(0); }
  if (a.selftest) return selftest();
  let tr;
  try { tr = parseTrace(a); } catch (e) { console.error('error: ' + e.message); process.exit(2); }
  const out = {};
  const space = a.pretty ? 2 : 0;
  if (a.stats) out.stats = traceStats(tr.sizes, tr.times);
  if (a.cumul) out.cumul = cumul(tr.sizes);
  if (a.kfp) out.kfp = kfp(tr.sizes, tr.times);
  if (a.countmatrix) {
    const opt = { cells: a.cells || 2, matrixLen: a.matrixLen || 100, loadTime: a.loadTime || 10,
      intervalThreshold: a.intervalThreshold != null ? a.intervalThreshold : 0.1, log: !!a.log };
    out.countmatrix = { shape: [2 * (opt.cells + 2), opt.matrixLen], params: opt, matrix: countMatrix(tr.sizes, tr.times, opt) };
  }
  if (a.taf) {
    const fl = a.featLength || 1000;
    out.taf = { shape: [2, fl], featLength: fl, matrix: taf(tr.sizes, tr.times, fl) };
  }
  if (Object.keys(out).length === 0) { console.error('error: pick a mode (--cumul/--kfp/--countmatrix/--taf/--stats)'); process.exit(2); }
  console.log(JSON.stringify(out, null, space));
}

/* ------------------------------------------------------------------ *
 * SELFTEST - known-answer (hand-computed) + both-class.
 * ------------------------------------------------------------------ */
function selftest() {
  let pass = 0, fail = 0;
  const ok = (c, m) => { if (c) pass++; else { fail++; console.error('  FAIL: ' + m); } };
  const near = (a, b, e = 1e-9) => Math.abs(a - b) < e;

  // --- helpers ---
  ok(near(mean([1, 2, 3]), 2), 'mean');
  ok(near(std([1, 2, 3]), Math.sqrt(2 / 3)), 'std (population)');
  ok(near(median([1, 2, 3, 4]), 2.5), 'median');
  ok(near(percentile([1, 2, 3, 4], 75), 3.25), 'percentile 75 (numpy linear)');
  ok(near(interp(1.5, [1, 2, 3], [10, 20, 30]), 15), 'interp midpoint');
  ok(near(interp(0, [1, 2, 3], [10, 20, 30]), 10), 'interp flat-left');
  ok(near(interp(9, [1, 2, 3], [10, 20, 30]), 30), 'interp flat-right');

  // --- CUMUL known-answer ---
  // sizes [100, -200, 300] (reference: >0 "in", <0 "out")
  // in: 100,300 -> inCount=2 inSize=400 ; out: 200 -> outCount=1 outSize=200
  // cum = [100, -100, 200] ; total = [100, 300, 600]
  const cf = cumul([100, -200, 300]);
  ok(cf[0] === 2 && cf[1] === 1 && cf[2] === 200 && cf[3] === 400, 'CUMUL base features in/out count+size');
  ok(cf.length === 104, 'CUMUL length 104 (4 base + 100 interp)');
  // interp of cum over total at linspace(100,600,101); first interp point (x=100)=cum[0]=100 is SKIPPED;
  // the 100th returned (x=600) = cum[-1] = 200
  ok(near(cf[103], 200), 'CUMUL last interp point = final cumulative signed size');
  // x halfway in first segment: total 100..300 maps cum 100..-100. At total=350 (in 2nd seg 300..600,
  // cum -100..200): frac=(350-300)/300 -> -100 + 300*(50/300)=-50
  ok(near(interp(350, [100, 300, 600], [100, -100, 200]), -50), 'CUMUL interp 2nd segment');

  // --- count-matrix known-answer ---
  // two packets: (t=0, len=+100 -> dir out, cell 0, row 2*0+1=1, col 0)
  //              (t=5, len=-600 -> dir in, cell 1 (600//512=1), row 2*1+0=2, col floor(5/(10/10))=5)
  // params: cells=2, matrixLen=10, loadTime=10 -> w=1
  const cm = countMatrix([100, -600], [0, 5], { cells: 2, matrixLen: 10, loadTime: 10, intervalThreshold: 0.1, log: false });
  ok(cm.length === 2 * (2 + 2) && cm[0].length === 10, 'count-matrix shape (2C+4) x L');
  ok(cm[1][0] === 1, 'count-matrix: out, cell0 -> row1 col0 = 1');
  ok(cm[2][5] === 1, 'count-matrix: in, cell1 (600B) -> row2 col5 = 1');
  ok(cm[0].reduce((s, x) => s + x, 0) === 0, 'count-matrix: row0 (in cell0) empty');
  // window-gap row (2C+2=6): when the 2nd packet jumps from col0 to col5, gap=5 recorded at col5
  ok(cm[6][5] === 5, 'count-matrix: window-gap row records the jump');
  // log1p variant
  const cmLog = countMatrix([100], [0], { cells: 2, matrixLen: 10, loadTime: 10, intervalThreshold: 0.1, log: true });
  ok(near(cmLog[1][0], Math.log1p(1)), 'count-matrix: log1p applied');

  // --- k-FP sanity + both-class ---
  const k1 = kfp([-100, 100, -100, 100, -100, 100], [0, 0.1, 0.2, 0.3, 0.4, 0.5]);
  ok(k1[0] === 6, 'k-FP total packets');
  ok(k1[1] === 3 && k1[2] === 3, 'k-FP in/out counts (in=neg,out=pos)');
  ok(k1.length === 86, 'k-FP feature vector length 86');
  // both-class: a very different trace yields a different vector
  const k2 = kfp([100, 100, 100, 100, 100, 100], [0, 1, 2, 3, 4, 5]);
  ok(JSON.stringify(k1) !== JSON.stringify(k2), 'k-FP: different traces -> different features');
  ok(k2[1] === 0 && k2[2] === 6, 'k-FP: all-outgoing trace has 0 incoming');

  // --- TAF known-answer ---
  // trace: out@t=0, in@t=5, out@t=10 ; maxT=10, featLength=10 -> interval=1
  // orders: 0, 5, 10->clamped 9
  const [tOut, tIn] = taf([100, -600, 100], [0, 5, 10], 10);
  ok(tOut.length === 10 && tIn.length === 10, 'TAF shape 2 x featLength');
  ok(tOut[0] === 1 && tOut[9] === 1, 'TAF outgoing binned by time (last clamped to N-1)');
  ok(tIn[5] === 1, 'TAF incoming binned at its time window');
  ok(tOut.reduce((s, x) => s + x, 0) === 2 && tIn.reduce((s, x) => s + x, 0) === 1, 'TAF counts match direction split');

  // --- stats ---
  const st = traceStats([100, -200, 300], [0, 0.5, 1.0]);
  ok(st.packets === 3 && st.incoming === 1 && st.outgoing === 2, 'stats counts');
  ok(st.bytesIn === 200 && st.bytesOut === 400 && st.totalBytes === 600, 'stats bytes');
  ok(near(st.durationSeconds, 1.0), 'stats duration');

  // --- malformed ---
  let threw = false; try { parseTrace({}); } catch (e) { threw = true; } ok(threw, 'no-trace rejected');

  { // an entry that is no packet is left out and reported; a trace of nothing else is an error
    const say = console.error; console.error = () => {};
    const kept = parseTrace({ json: '[[0,100],["x",5],[1,-50]]' }).sizes.join() === '100,-50';
    let refused = false; try { parseTrace({ json: '[["a","b"]]' }); } catch (e) { refused = true; }
    console.error = say;
    ok(kept, 'broken trace entry is left out'); ok(refused, 'trace without any packet is an error');
  }

  console.log(`\nSELFTEST ${fail === 0 ? 'OK' : 'FAILED'}: ${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 3);
}

main();
