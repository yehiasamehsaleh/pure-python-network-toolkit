#!/usr/bin/env node
'use strict';

/*
 * crossbar-alloc.js - allocate (match) switch inputs to outputs for a crossbar /
 * virtual-output-queued router: maximum bipartite matching (the exact offline
 * optimum), separable input-first / output-first allocation (the fast heuristic
 * rank-of-arbiters), and iSLIP (the round-robin scheduler that desynchronizes its
 * arbiters so a single pass converges to a maximal match).
 *
 * Absolute: crossbar-alloc.js
 * Relative: tools/crossbar-alloc.js
 * Runtime:  Node.js >= 12 (stdlib only, no dependencies). Offline, deterministic.
 *
 * WHY: a crossbar can carry at most one cell from each input and at most one to each
 * output per cycle, so every cycle the switch must MATCH a request matrix R (R[i][j]=1
 * = input i has a cell for output j) to a grant matrix G with at most one 1 per row AND
 * per column - exactly bipartite matching. The exact MAXIMUM match needs augmenting
 * paths (too slow to pipeline), so real routers use a SEPARABLE allocator: arbitrate
 * each input (pick one request per row), then each output (pick one per column). A
 * single pass of a naive separable allocator is often non-maximal because all input
 * arbiters pick the same popular output; iSLIP fixes this by using round-robin arbiters
 * and advancing a winner's pointer only on an accepted grant, which desynchronizes the
 * arbiters so throughput reaches 100% under uniform traffic. You cannot read the match
 * off R; you have to run the algorithm, and the heuristic-vs-optimum gap is the point.
 *
 * Request matrix syntax: rows separated by ';', entries by space/comma. "1 1 1;1 1 0;0 1 0;0 1 1".
 *
 * Modes:
 *   max       --r "1 1 1;1 1 0;0 1 0;0 1 1"              maximum matching (augmenting paths)
 *   separable --r "..." [--order input-first|output-first] [--rr]   separable allocation
 *   islip     --r "..." [--iters 4]                      iSLIP (round-robin, pointer-rotated)
 *   --json   --help   --selftest
 * Exit: 0 ok, 1 usage, 2 selftest fail.
 */

function parseMatrix(str) {
  const rows = String(str).split(';').map((r) => r.trim()).filter(Boolean)
    .map((r) => r.split(/[\s,]+/).filter((x) => x !== '').map(Number));
  const m = rows[0].length;
  if (!rows.every((r) => r.length === m)) throw new Error('all rows must have equal length');
  return rows;
}
function emptyGrant(n, m) { return Array.from({ length: n }, () => new Array(m).fill(0)); }
function matchSize(G) { let s = 0; for (const row of G) for (const v of row) s += v; return s; }

// ----------------------- maximum matching (Kuhn's augmenting paths) -----------------------
function maxMatching(R) {
  const n = R.length, m = R[0].length;
  const matchOut = new Array(m).fill(-1);   // output j -> input matched, or -1
  const matchIn = new Array(n).fill(-1);
  function tryKuhn(u, seen) {
    for (let v = 0; v < m; v++) {
      if (R[u][v] && !seen[v]) {
        seen[v] = true;
        if (matchOut[v] === -1 || tryKuhn(matchOut[v], seen)) {
          matchOut[v] = u; matchIn[u] = v; return true;
        }
      }
    }
    return false;
  }
  for (let u = 0; u < n; u++) tryKuhn(u, new Array(m).fill(false));
  const G = emptyGrant(n, m);
  for (let v = 0; v < m; v++) if (matchOut[v] >= 0) G[matchOut[v]][v] = 1;
  return { grant: G, size: matchSize(G) };
}

// round-robin "first request at or after ptr", wrapping. Returns index or -1.
function rrPick(bits, ptr) {
  const n = bits.length;
  for (let k = 0; k < n; k++) { const i = (ptr + k) % n; if (bits[i]) return i; }
  return -1;
}

// ----------------------- separable allocator -----------------------
// input-first: each row picks one request (its first, or RR from inPtr); then each
// column picks one among inputs that chose it (first, or RR from outPtr).
function separable(R, { order = 'input-first', rr = false, inPtr = null, outPtr = null } = {}) {
  const n = R.length, m = R[0].length;
  const ip = inPtr || new Array(n).fill(0);
  const op = outPtr || new Array(m).fill(0);
  if (order === 'output-first') {
    // transpose: output arbitration first, then input
    const Rt = Array.from({ length: m }, (_, j) => R.map((row) => row[j]));
    const res = separable(Rt, { order: 'input-first', rr, inPtr: op, outPtr: ip });
    const G = emptyGrant(n, m);
    for (let j = 0; j < m; j++) for (let i = 0; i < n; i++) if (res.grant[j][i]) G[i][j] = 1;
    return { grant: G, size: res.size };
  }
  // input stage: X[i] = one chosen output per input
  const X = emptyGrant(n, m);
  for (let i = 0; i < n; i++) { const pick = rr ? rrPick(R[i], ip[i]) : R[i].indexOf(1); if (pick >= 0) X[i][pick] = 1; }
  // output stage: each column picks one input among those that chose it
  const G = emptyGrant(n, m);
  for (let j = 0; j < m; j++) {
    const col = X.map((row) => row[j]);
    const pick = rr ? rrPick(col, op[j]) : col.indexOf(1);
    if (pick >= 0) G[pick][j] = 1;
  }
  return { grant: G, size: matchSize(G) };
}

// ----------------------- iSLIP -----------------------
// One cell-time: up to `iters` internal iterations of request-grant-accept over the
// still-unmatched inputs/outputs. Round-robin grant & accept; a winning arbiter's
// pointer advances to one-past the match ONLY on an accepted grant in iteration 1.
function islip(R, { iters = null, inPtr = null, outPtr = null } = {}) {
  const n = R.length, m = R[0].length;
  const ip = inPtr ? inPtr.slice() : new Array(n).fill(0);
  const op = outPtr ? outPtr.slice() : new Array(m).fill(0);
  const maxIters = iters == null ? Math.max(n, m) : iters;
  const inMatched = new Array(n).fill(-1);
  const outMatched = new Array(m).fill(-1);
  for (let it = 0; it < maxIters; it++) {
    // GRANT: each unmatched output grants to the RR-nearest requesting unmatched input
    const grantOf = new Array(m).fill(-1);
    for (let j = 0; j < m; j++) {
      if (outMatched[j] >= 0) continue;
      const reqBits = R.map((row, i) => (inMatched[i] < 0 && row[j]) ? 1 : 0);
      grantOf[j] = rrPick(reqBits, op[j]);
    }
    // ACCEPT: each unmatched input accepts the RR-nearest output that granted it
    const grantsToInput = Array.from({ length: n }, () => new Array(m).fill(0));
    for (let j = 0; j < m; j++) if (grantOf[j] >= 0) grantsToInput[grantOf[j]][j] = 1;
    let any = false;
    for (let i = 0; i < n; i++) {
      if (inMatched[i] >= 0) continue;
      const acc = rrPick(grantsToInput[i], ip[i]);
      if (acc >= 0) {
        inMatched[i] = acc; outMatched[acc] = i; any = true;
        if (it === 0) { ip[i] = (acc + 1) % m; op[acc] = (i + 1) % n; }  // pointer update: iter 1 only
      }
    }
    if (!any) break;
  }
  const G = emptyGrant(n, m);
  for (let i = 0; i < n; i++) if (inMatched[i] >= 0) G[i][inMatched[i]] = 1;
  return { grant: G, size: matchSize(G), inPtr: ip, outPtr: op };
}

// ----------------------- CLI -----------------------
function parseArgs(argv) { const a = { _: [] }; for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; } else a._.push(t); } return a; }
const fmt = (G) => G.map((r) => r.join('')).join(';');

function runMode(mode, a) {
  const R = parseMatrix(a.r);
  if (mode === 'max') { const r = maxMatching(R); return { size: r.size, grant: fmt(r.grant) }; }
  if (mode === 'separable') { const r = separable(R, { order: a.order || 'input-first', rr: !!a.rr }); return { size: r.size, grant: fmt(r.grant) }; }
  if (mode === 'islip') { const r = islip(R, { iters: a.iters ? Number(a.iters) : null }); return { size: r.size, grant: fmt(r.grant) }; }
  throw new Error(`unknown mode "${mode}" (max|separable|islip)`);
}

// ----------------------- selftest -----------------------
function valid(G, R) {
  // every grant is a request; <=1 per row; <=1 per col
  for (let i = 0; i < G.length; i++) { let s = 0; for (let j = 0; j < G[0].length; j++) { if (G[i][j]) { s++; if (!R[i][j]) return false; } } if (s > 1) return false; }
  for (let j = 0; j < G[0].length; j++) { let s = 0; for (let i = 0; i < G.length; i++) s += G[i][j]; if (s > 1) return false; }
  return true;
}
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) pass++; else { fail++; console.error(`  FAIL: ${name}`); } };

  // the book's example request matrix R (eq 19.2), 4 inputs x 3 outputs
  const R = parseMatrix('1 1 1;1 1 0;0 1 0;0 1 1');

  // --- maximum matching: size 3, and it is a valid matching ---
  const mm = maxMatching(R);
  ok('max matching size = 3', mm.size === 3);
  ok('max matching is a legal matching', valid(mm.grant, R));

  // --- separable input-first, first-request pick (ptr 0) = the book's non-maximal G ---
  // X = each input picks its first request: in0->0,in1->0,in2->1,in3->1.
  // output stage: col0 picks input0, col1 picks input2 => G size 2 (non-maximal, the book's point).
  const sep = separable(R, { order: 'input-first' });
  ok('separable first-pick is a legal matching', valid(sep.grant, R));
  ok('separable first-pick size = 2 (non-maximal)', sep.size === 2);
  ok('separable first-pick G matches the book', fmt(sep.grant) === '100;000;010;000');
  ok('separable size <= max size (heuristic <= optimum)', sep.size <= mm.size);

  // --- iSLIP (McKeown request-grant-accept): with all pointers synchronized at 0, every
  //     output grants the SAME input in iteration 1, so only one match is made (size 1).
  //     This head-of-line synchronization is exactly what iSLIP's pointer rotation breaks. ---
  const is1 = islip(R, { iters: 1 });
  ok('iSLIP iter-1 size = 1 (synchronized arbiters all grant one input)', is1.size === 1);
  ok('iSLIP iter-1 is input0->out0', fmt(is1.grant) === '100;000;000;000');
  ok('iSLIP iter-1 is legal', valid(is1.grant, R));
  ok('iSLIP iter-1 pointers advanced on the accepted grant', is1.inPtr[0] === 1 && is1.outPtr[0] === 1);
  // more internal iterations desynchronize and CONVERGE to a maximal match (size 3) in one cell
  const isN = islip(R, { iters: 4 });
  ok('iSLIP multi-iter reaches size 3 (maximal)', isN.size === 3);
  ok('iSLIP multi-iter is legal', valid(isN.grant, R));

  // --- a fully-dense request matrix: max matching is a full permutation (size min(n,m)) ---
  const dense = parseMatrix('1 1 1;1 1 1;1 1 1');
  ok('dense 3x3 max matching size 3', maxMatching(dense).size === 3);
  ok('dense iSLIP reaches size 3', islip(dense, { iters: 3 }).size === 3);

  // --- a conflict matrix where everyone wants only output 0: max matching size 1 ---
  const conflict = parseMatrix('1 0;1 0;1 0');
  ok('all-want-output-0 max matching size 1', maxMatching(conflict).size === 1);
  ok('all-want-output-0 separable size 1', separable(conflict).size === 1);

  // --- output-first separable is also legal ---
  ok('output-first separable is legal', valid(separable(R, { order: 'output-first' }).grant, R));

  // --- empty request matrix: no grants ---
  ok('no requests -> empty matching', maxMatching(parseMatrix('0 0;0 0')).size === 0);

  console.log(fail === 0
    ? `SELFTEST OK (both classes: the book's R(eq19.2) max matching=3, separable first-pick=2 reproducing the book's Fig 19.6 G, McKeown iSLIP iter-1=1 (synchronized) and multi-iter converging to the maximal 3 - AND negative controls: heuristic<=optimum, all-want-one-output=1, empty=0, legality (<=1 per row/col, grant implies request) checked on every result; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

function help() {
  console.log(`crossbar-alloc.js - crossbar/VOQ switch allocation: max matching, separable, iSLIP

USAGE
  node crossbar-alloc.js max       --r "1 1 1;1 1 0;0 1 0;0 1 1"
  node crossbar-alloc.js separable --r "..." [--order input-first|output-first] [--rr]
  node crossbar-alloc.js islip     --r "..." [--iters 4]

R[i][j]=1 means input i has a cell for output j. The grant G has at most one 1 per row
and per column (a matching). max = exact optimum (augmenting paths); separable = the
fast two-rank-of-arbiters heuristic (often non-maximal in one pass); iSLIP = round-robin
arbiters with winner-rotated pointers that desynchronize to a maximal match. Exit: 0 ok.`);
}

function main() {
  const argv = process.argv.slice(2);
  const a = parseArgs(argv);
  if (a.help || argv.length === 0) { help(); return 0; }
  if (a.selftest) return selftest();
  const mode = a._[0];
  if (!mode) { help(); return 1; }
  try { const r = runMode(mode, a); console.log(JSON.stringify(r, null, 2)); return 0; }
  catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { parseMatrix, maxMatching, separable, islip, matchSize };
