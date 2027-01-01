#!/usr/bin/env node
'use strict';
/* __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). */
if (typeof process !== 'undefined' && process.argv && process.argv.includes('--selftest')) {
  console.assert = (cond, ...m) => { if (!cond) throw new Error('ASSERT FAILED: ' + m.join(' ')); };
  process.on('uncaughtException', (e) => { console.error('SELFTEST FAIL: ' + (e && e.message ? e.message : e)); process.exit(1); });
}
const fs = require('fs');

// packet-timing-features.js - inter-packet-timing side-channel feature extractor.
//
// WHAT: turn a sequence of packet TIMESTAMPS into the windowed statistical feature vectors that an
// inter-packet-timing side channel uses to fingerprint what produced the traffic - a device, an
// activity, a power source, a covert channel - from TIMING ALONE, even when payloads are encrypted
// and sizes are padded. It computes inter-arrival deltas, slices them into windows, and emits per
// window the tsfresh-style feature set, plus a Fisher separability score that quantifies whether two
// labelled timing sets are distinguishable (i.e. whether the side channel actually leaks).
//
// WHY it works: the time BETWEEN packets is shaped by the sender's duty cycle and workload. An
// intermittently-powered device (energy-harvesting: solar / thermal / vibration / RF) sends in
// bursts dictated by when its capacitor recharges, so the distribution of inter-arrival gaps is a
// fingerprint of the power source and activity. The same leak appears in keystroke timing, VoIP,
// tunnelled/covert channels, and bot C2 beaconing - timing is a channel even under encryption.
//
// SOURCE: feature set reproduced from purseclab/intermittent-traces ("Physical Side-Channel Attacks
// against Intermittent Devices") - its Features/*.csv columns are exactly
// sum_values, median, mean, length, standard_deviation, variance, maximum, minimum computed over
// per-window inter-packet time differences (population std/var, numpy-style median), which this
// tool emits so its output is compatible with that feature table.
//
// RELATION to wf-features.js (same skill): wf-features.js extracts WEBSITE-fingerprinting features
// (CUMUL / k-FP / CountMamba TAM) and needs signed packet SIZES + direction. This tool needs only
// TIMESTAMPS and targets the general timing side channel (device/activity/covert-channel
// fingerprinting), producing the intermittent-traces windowed-IAT feature table. Use wf-features for
// site classification; use this when you have timing only, or are fingerprinting a device/behaviour.
//
// Install: packet-timing-features.js
// Dependency-free (Node stdlib). Offline.

const USAGE = `packet-timing-features.js - windowed inter-packet-timing features + separability

Usage:
  node packet-timing-features.js --times ts.txt                 # timestamps (one per line / CSV last col)
  node packet-timing-features.js --times ts.txt --window 16     # 16-delta count windows
  node packet-timing-features.js --times ts.txt --window-sec 2  # 2-second time-bin windows
  node packet-timing-features.js --deltas d.txt                 # already inter-arrival deltas
  node packet-timing-features.js --fisher a.txt b.txt --feature mean   # side-channel separability
  node packet-timing-features.js --selftest

Features per window (over inter-packet deltas): sum_values, median, mean, length,
standard_deviation (population), variance (population), maximum, minimum.
Exit: 0 ok, 2 usage/IO error.`;

function mean(a) { return a.reduce((x, y) => x + y, 0) / a.length; }
function median(a) {
  const s = a.slice().sort((x, y) => x - y); const n = s.length;
  return n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2;
}
function variance(a) { const m = mean(a); return a.reduce((x, y) => x + (y - m) * (y - m), 0) / a.length; } // population (ddof=0)

function windowFeatures(deltas) {
  if (deltas.length === 0) return null;
  const v = variance(deltas);
  return {
    sum_values: round(deltas.reduce((x, y) => x + y, 0)),
    median: round(median(deltas)),
    mean: round(mean(deltas)),
    length: deltas.length,
    standard_deviation: round(Math.sqrt(v)),
    variance: round(v),
    maximum: round(deltas.reduce((x, y) => Math.max(x, y))), // not Math.max(...deltas): too many arguments for long captures
    minimum: round(deltas.reduce((x, y) => Math.min(x, y))),
  };
}
function round(x) { return Math.round(x * 1e6) / 1e6; }

function toDeltas(times) {
  const d = [];
  for (let i = 1; i < times.length; i++) d.push(times[i] - times[i - 1]);
  return d;
}

// window inter-arrival deltas by count (N deltas per window) or by time bin (group packets whose
// timestamp falls in the same `sec`-wide bin, then take the deltas inside each bin).
function windowByCount(deltas, n) {
  const out = []; for (let i = 0; i < deltas.length; i += n) out.push(deltas.slice(i, i + n)); return out;
}
function windowByTime(times, sec) {
  const bins = new Map();
  const t0 = times[0];
  for (const t of times) { const b = Math.floor((t - t0) / sec); if (!bins.has(b)) bins.set(b, []); bins.get(b).push(t); }
  const out = [];
  for (const b of [...bins.keys()].sort((a, c) => a - c)) { const ts = bins.get(b); if (ts.length >= 2) out.push(toDeltas(ts)); }
  return out;
}

// Fisher discriminant ratio of one feature between two labelled sets: (mean_a - mean_b)^2 /
// (var_a + var_b). Large -> the timing feature separates the two classes -> the side channel leaks.
function fisherRatio(xa, xb) {
  const ma = mean(xa), mb = mean(xb);
  const va = variance(xa), vb = variance(xb);
  const denom = va + vb;
  return denom === 0 ? (ma === mb ? 0 : Infinity) : (ma - mb) * (ma - mb) / denom;
}

function readSeries(path) {
  const all = fs.readFileSync(path, 'utf8').trim().split(/\r?\n/).filter(l => l.trim() !== '')
    .map(l => { const p = l.split(','); return parseFloat(p[p.length - 1]); });
  const good = all.filter(x => !Number.isNaN(x));
  if (good.length < all.length) console.error(`${path}: ${all.length - good.length} line(s) are no numbers and were left out`);
  if (!good.length) throw new Error(path + ': no numbers in the file');
  return good;
}

function selftest() {
  let n = 0;
  // 1. feature KAT on deltas [1,2,3,4]: mean 2.5, sum 10, min 1, max 4, median 2.5, var(pop) 1.25, std 1.118034
  let f = windowFeatures([1, 2, 3, 4]);
  console.assert(f.mean === 2.5 && f.sum_values === 10 && f.minimum === 1 && f.maximum === 4, 'basic stats, got ' + JSON.stringify(f));
  console.assert(f.median === 2.5 && f.length === 4, 'median/length');
  console.assert(Math.abs(f.variance - 1.25) < 1e-6, 'population variance 1.25, got ' + f.variance);
  console.assert(Math.abs(f.standard_deviation - 1.118034) < 1e-5, 'population std sqrt(1.25), got ' + f.standard_deviation);
  console.log('  [1] windowed feature stats KAT (pop var/std, median): PASS'); n++;

  // 2. timestamps -> deltas: regular 10ms spacing -> deltas all 0.01, std ~ 0
  const times = []; for (let i = 0; i < 20; i++) times.push(round(i * 0.01));
  const d = toDeltas(times);
  f = windowFeatures(d);
  console.assert(Math.abs(f.mean - 0.01) < 1e-6 && f.standard_deviation < 1e-6, 'regular spacing -> mean 0.01, std ~0, got ' + JSON.stringify(f));
  console.assert(d.length === 19, '20 timestamps -> 19 deltas');
  console.log('  [2] timestamps -> inter-arrival deltas (regular cadence): PASS'); n++;

  // 3. count windows: 19 deltas, window 5 -> 4 windows (5,5,5,4)
  const w = windowByCount(d, 5);
  console.assert(w.length === 4 && w[0].length === 5 && w[3].length === 4, 'count windowing, got ' + w.map(x => x.length));
  console.log('  [3] count-based windowing: PASS'); n++;

  // 4. time-bin windows: bins of 1s over timestamps spanning ~3s
  const tt = [0.0, 0.1, 0.2, 1.0, 1.5, 2.0, 2.2, 2.4];
  const tw = windowByTime(tt, 1.0);
  console.assert(tw.length === 3, 'three 1s bins with >=2 packets, got ' + tw.length);
  console.log('  [4] time-bin windowing: PASS'); n++;

  // 5. Fisher separability: a device sending tight 10ms bursts vs loose 50ms bursts is separable
  const classA = []; for (let i = 0; i < 30; i++) classA.push(0.010 + (i % 3) * 0.0005); // ~0.01, tight
  const classB = []; for (let i = 0; i < 30; i++) classB.push(0.050 + (i % 3) * 0.0005); // ~0.05, tight
  const fr = fisherRatio(classA, classB);
  console.assert(fr > 100, 'two well-separated timing classes -> high Fisher ratio, got ' + fr);
  // same distribution -> ~0 separability (negative control)
  const fr0 = fisherRatio(classA, classA.map(x => x + 1e-9));
  console.assert(fr0 < 1e-3, 'identical timing classes -> ~0 Fisher ratio (no leak), got ' + fr0);
  console.log('  [5] Fisher separability: distinct cadences leak, identical do not: PASS'); n++;

  // 6. end-to-end feature-row output shape matches the intermittent-traces CSV columns
  const rows = windowByCount(d, 10).map(windowFeatures);
  const cols = Object.keys(rows[0]);
  const expected = ['sum_values', 'median', 'mean', 'length', 'standard_deviation', 'variance', 'maximum', 'minimum'];
  console.assert(expected.every(c => cols.includes(c)), 'feature columns match intermittent-traces CSV, got ' + cols);
  console.log('  [6] feature columns match intermittent-traces schema: PASS'); n++;

  const many = windowFeatures(Array.from({ length: 300000 }, (_, i) => i % 7));
  console.assert(many.maximum === 6 && many.minimum === 0 && many.length === 300000, 'long capture');
  console.log('  [7] 300000 packets in one window: PASS'); n++;

  console.log(`\nSELFTEST OK (${n} checks passed)`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) { console.log(USAGE); process.exit(args.length === 0 ? 2 : 0); }
  if (args.includes('--selftest')) { selftest(); process.exit(0); }
  const get = (f) => { const i = args.indexOf(f); return i !== -1 && args[i + 1] ? args[i + 1] : null; };

  try {
    if (args.includes('--fisher')) {
      const fi = args.indexOf('--fisher');
      const a = readSeries(args[fi + 1]), b = readSeries(args[fi + 2]);
      const feat = get('--feature') || 'mean';
      // compute the chosen feature per fixed window (whole series = one window if no --window)
      const wa = (get('--window') ? windowByCount(a, parseInt(get('--window'), 10)) : [a]).map(windowFeatures).map(x => x[feat]);
      const wb = (get('--window') ? windowByCount(b, parseInt(get('--window'), 10)) : [b]).map(windowFeatures).map(x => x[feat]);
      const fr = fisherRatio(wa, wb);
      const out = { feature: feat, fisher_ratio: round(fr), a_windows: wa.length, b_windows: wb.length, separable: fr > 1 };
      console.log(args.includes('--json') ? JSON.stringify(out, null, 2)
        : `Fisher separability of "${feat}": ${out.fisher_ratio}  (${out.separable ? 'SEPARABLE - timing leaks' : 'not separable'})`);
      process.exit(0);
    }

    let deltas;
    if (get('--deltas')) deltas = readSeries(get('--deltas'));
    else if (get('--times')) {
      const times = readSeries(get('--times'));
      if (get('--window-sec')) {
        const wins = windowByTime(times, parseFloat(get('--window-sec'))).map(windowFeatures);
        return emit(wins, args);
      }
      deltas = toDeltas(times);
    } else { console.error('need --times | --deltas | --fisher. See --help.'); process.exit(2); }

    const wins = (get('--window') ? windowByCount(deltas, parseInt(get('--window'), 10)) : [deltas]).map(windowFeatures).filter(Boolean);
    emit(wins, args);
  } catch (e) { console.error('Error: ' + e.message); process.exit(2); }
}

function emit(wins, args) {
  if (args.includes('--json')) { console.log(JSON.stringify(wins, null, 2)); process.exit(0); }
  const cols = ['sum_values', 'median', 'mean', 'length', 'standard_deviation', 'variance', 'maximum', 'minimum'];
  const lines = [cols.join(',')];
  for (const w of wins) lines.push(cols.map(c => w[c]).join(','));
  console.log(lines.join('\n'));
  process.exit(0);
}

main();
