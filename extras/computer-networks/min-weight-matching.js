#!/usr/bin/env node
/*
 * min-weight-matching.js - minimum-weight perfect matching on a general graph (bitmask DP, small n).
 *
 * Pairs up all 2k vertices into k disjoint pairs so the sum of pair weights is as small as possible,
 * on a GENERAL (not necessarily bipartite) complete weighted graph. It is a subset dynamic program:
 * dp[mask] = cheapest way to perfectly match the vertices in mask; to fill it, take the lowest
 * unmatched vertex and try pairing it with every other unmatched vertex. O(2^n * n). Exact, and the
 * right tool when n is small and even (roughly n <= 20); for large graphs use Blossom. This differs
 * from the pack's bipartite matcher (crossbar-alloc): here both endpoints come from one vertex set.
 *
 * minWeightPerfectMatching(cost) takes a symmetric n-by-n cost matrix (n even) and returns
 * {weight, pairs}. Use for pairing problems: couriers to couriers, points to points, duplicate
 * cancellation, minimum-total-distance pairing. Node stdlib only; no dependencies.
 *
 * Usage:  node min-weight-matching.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const { minWeightPerfectMatching } = require('./min-weight-matching.js');
 */
'use strict';

function minWeightPerfectMatching(cost) {
  const n = cost.length;
  if (n % 2 !== 0) throw new Error('perfect matching needs an even number of vertices');
  if (n === 0) return { weight: 0, pairs: [] };
  if (n > 22) throw new Error('bitmask DP is for small n (<= 22); use Blossom for large graphs');
  const FULL = (1 << n) - 1;
  const dp = new Float64Array(1 << n).fill(Infinity);
  // choice[nmask] encodes the pair (i,j) added to reach nmask as i*32 + j (-1 = unreached).
  const choice = new Int32Array(1 << n).fill(-1);
  dp[0] = 0;
  for (let mask = 0; mask <= FULL; mask++) {
    if (dp[mask] === Infinity) continue;
    // lowest unmatched vertex i.
    let i = -1;
    for (let b = 0; b < n; b++) if (!(mask & (1 << b))) { i = b; break; }
    if (i === -1) continue;                         // mask already full
    for (let j = i + 1; j < n; j++) {
      if (mask & (1 << j)) continue;
      const nmask = mask | (1 << i) | (1 << j);
      const cand = dp[mask] + cost[i][j];
      if (cand < dp[nmask]) { dp[nmask] = cand; choice[nmask] = i * 32 + j; }
    }
  }
  // reconstruct pairs by replaying the exact (i,j) added at each step from the full mask down.
  const pairs = [];
  let mask = FULL;
  while (mask) {
    const enc = choice[mask];
    const i = enc >> 5, j = enc & 31;               // 5-bit fields, valid for n <= 22
    pairs.push([i, j]);
    mask ^= (1 << i) | (1 << j);
  }
  pairs.sort((a, b) => a[0] - b[0]);
  return { weight: dp[FULL], pairs };
}

module.exports = { minWeightPerfectMatching };

/* ------------------------------------------------------------------ selftest */
function selftest() {
  let pass = 0; const fails = [];
  const eq = (n, got, want) => { if (got === want) pass++; else fails.push(`${n}: got ${got} want ${want}`); };
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };
  const throws = (n, fn) => { try { fn(); fails.push(n + ' (did not throw)'); } catch { pass++; } };

  // 2 vertices: the only pairing.
  eq('2 vertices weight', minWeightPerfectMatching([[0, 7], [7, 0]]).weight, 7);

  // 4 vertices, cost favors pairing (0,1) and (2,3) = 1+1 = 2 over the alternatives (>=10).
  const c4 = [[0, 1, 10, 10], [1, 0, 10, 10], [10, 10, 0, 1], [10, 10, 1, 0]];
  const r4 = minWeightPerfectMatching(c4);
  eq('4-vertex min weight = 2', r4.weight, 2);
  eq('4-vertex pairs', JSON.stringify(r4.pairs), JSON.stringify([[0, 1], [2, 3]]));

  // 4 vertices where the cross pairing (0,3)+(1,2) is cheapest.
  const cross = [[0, 9, 9, 1], [9, 0, 1, 9], [9, 1, 0, 9], [1, 9, 9, 0]];
  eq('cross matching weight = 2', minWeightPerfectMatching(cross).weight, 2);

  // reconstructed pairs are a valid perfect matching whose weight equals the reported weight.
  const validPairs = (cost, res) => { const seen = new Set(); let w = 0; for (const [a, b] of res.pairs) { if (seen.has(a) || seen.has(b)) return false; seen.add(a); seen.add(b); w += cost[a][b]; } return seen.size === cost.length && Math.abs(w - res.weight) < 1e-9; };
  ok('4-vertex pairs valid + weight-consistent', validPairs(c4, r4));

  // differential vs brute force over all pairings for n = 6 and n = 8.
  const bruteMatch = (cost) => {
    const n = cost.length; let best = Infinity;
    const rec = (used, w) => { if (used === (1 << n) - 1) { best = Math.min(best, w); return; } let i = -1; for (let b = 0; b < n; b++) if (!(used & (1 << b))) { i = b; break; } for (let j = i + 1; j < n; j++) if (!(used & (1 << j))) rec(used | (1 << i) | (1 << j), w + cost[i][j]); };
    rec(0, 0); return best;
  };
  const rng = (x => () => (x = (x * 1103515245 + 12345) & 0x7fffffff))(21);
  let allOk = true;
  for (let t = 0; t < 120; t++) {
    const n = (rng() % 2) ? 6 : 8;
    const cost = Array.from({ length: n }, () => new Array(n).fill(0));
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) { const w = rng() % 100; cost[i][j] = w; cost[j][i] = w; }
    const got = minWeightPerfectMatching(cost);
    const want = bruteMatch(cost);
    if (got.weight !== want || !validPairs(cost, got)) { allOk = false; fails.push(`mismatch n=${n}: got ${got.weight} want ${want}`); break; }
  }
  ok('120-case differential vs brute force (n=6,8) + valid pairs', allOk);

  throws('odd n throws', () => minWeightPerfectMatching([[0, 1, 2], [1, 0, 3], [2, 3, 0]]));

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (2/4-vertex KATs, cross matching, valid+consistent pairs, 120-case differential vs brute force, odd-n guard).`);
  return 0;
}
const HELP = `min-weight-matching.js - minimum-weight perfect matching on a general graph (bitmask DP).
  node min-weight-matching.js --selftest | --help
Library: const { minWeightPerfectMatching } = require('./min-weight-matching.js');  // symmetric cost matrix, even n`;
if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
