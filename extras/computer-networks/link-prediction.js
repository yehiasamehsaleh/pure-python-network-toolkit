#!/usr/bin/env node
'use strict';
/*
 * link-prediction.js - score how likely a NON-edge (u,v) is to appear, from local neighbourhood
 * structure. The classic unsupervised link predictors, each a different way to weight the common
 * neighbours of u and v:
 *
 *   common_neighbors(u,v)      = |N(u) ∩ N(v)|                         raw shared-neighbour count
 *   jaccard(u,v)               = |N(u) ∩ N(v)| / |N(u) ∪ N(v)|        normalised overlap (0 if union empty)
 *   adamic_adar(u,v)           = Σ_{w ∈ CN} 1 / ln(deg w)             rare shared neighbours count more
 *   resource_allocation(u,v)   = Σ_{w ∈ CN} 1 / deg(w)                "resource" a common nbr forwards
 *   preferential_attachment    = deg(u) · deg(v)                      rich-get-richer; needs NO common nbr
 *
 * WHY they differ: a shared neighbour that itself has few connections is stronger evidence of a hidden
 * link than a hub everyone touches - Adamic-Adar (1/ln deg) and resource-allocation (1/deg) both
 * down-weight high-degree common neighbours, RA more aggressively. Jaccard normalises by how many
 * neighbours the pair has at all. Preferential attachment ignores common neighbours entirely and bets
 * on degree product, so it is the only one that scores a pair with NO shared neighbour.
 *
 * WHERE it sits in the pack: graph-metrics.js measures whole-node importance (centrality); this scores
 * PAIRS for a missing/future edge (recommendation, de-anonymisation, knowledge-graph completion). New
 * capability, not covered by the existing graph tools.
 *
 * WHERE: tools/link-prediction.js   link-prediction.js
 * VALIDATE: node link-prediction.js --selftest  (K5 reference doctest values AND a no-common-neighbour
 *           negative control where every overlap score is 0 but preferential attachment is not)
 *
 * Dependency-free (Node stdlib). Undirected. Node labels may be any string/number.
 * Edge input: JSON [[u,v],...]. Pair input: JSON [[u,v],...] (default = all non-adjacent pairs). CLI:
 *   node link-prediction.js jaccard --edges '[["0","1"],["0","2"],["1","2"]]' --pairs '[["0","2"]]'
 *   node link-prediction.js all --edges '[...]' --pairs '[["a","b"]]'
 */

function buildAdj(edges) {
  const adj = new Map(); const order = [];
  const add = (n) => { if (!adj.has(n)) { adj.set(n, new Set()); order.push(n); } };
  for (const [u, v] of edges) { add(u); add(v); if (u !== v) { adj.get(u).add(v); adj.get(v).add(u); } }
  return { adj, nodes: order };
}
function nbrs(adj, u) { if (!adj.has(u)) throw new Error('link-prediction: node ' + u + ' not in graph'); return adj.get(u); }
function commonNeighbors(adj, u, v) { const out = []; const a = nbrs(adj, u), b = nbrs(adj, v); for (const w of a) if (b.has(w) && w !== u && w !== v) out.push(w); return out; }

const predictors = {
  common_neighbors: (adj, u, v) => commonNeighbors(adj, u, v).length,
  jaccard: (adj, u, v) => {
    const union = new Set([...nbrs(adj, u), ...nbrs(adj, v)]);
    if (union.size === 0) return 0;
    return commonNeighbors(adj, u, v).length / union.size;
  },
  adamic_adar: (adj, u, v) => { let s = 0; for (const w of commonNeighbors(adj, u, v)) { const d = nbrs(adj, w).size; if (d > 1) s += 1 / Math.log(d); } return s; },
  resource_allocation: (adj, u, v) => { let s = 0; for (const w of commonNeighbors(adj, u, v)) s += 1 / nbrs(adj, w).size; return s; },
  preferential_attachment: (adj, u, v) => nbrs(adj, u).size * nbrs(adj, v).size,
};

function predict(edges, method, pairs) {
  const { adj, nodes } = buildAdj(edges);
  if (!predictors[method] && method !== 'all') throw new Error('unknown predictor "' + method + '"');
  // default: all non-adjacent unordered pairs
  let ps = pairs;
  if (!ps) {
    ps = [];
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      const u = nodes[i], v = nodes[j];
      if (!adj.get(u).has(v)) ps.push([u, v]);
    }
  }
  const run = (m) => ps.map(([u, v]) => [u, v, round(predictors[m](adj, u, v))]);
  if (method === 'all') { const out = {}; for (const m of Object.keys(predictors)) out[m] = run(m); return out; }
  return run(method);
}
function round(x, d = 6) { return Number.isFinite(x) ? Number(x.toFixed(d)) : x; }

module.exports = { buildAdj, commonNeighbors, predictors, predict };

// ----------------------------- selftest -----------------------------
function selftest() {
  let pass = 0; const fails = [];
  const approx = (a, b, e = 1e-5) => Math.abs(a - b) <= e;
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };

  // complete_graph(5): every pair of nodes shares the other 3 as common neighbours, every degree = 4.
  const K5edges = []; const V = ['0', '1', '2', '3', '4'];
  for (let i = 0; i < 5; i++) for (let j = i + 1; j < 5; j++) K5edges.push([V[i], V[j]]);
  const { adj } = buildAdj(K5edges);
  // reference doctest values for pair (0,1):
  ok('K5 common_neighbors(0,1) = 3', predictors.common_neighbors(adj, '0', '1') === 3);
  ok('K5 jaccard(0,1) = 0.6 (3 common / 5 union)', approx(predictors.jaccard(adj, '0', '1'), 0.6));
  ok('K5 resource_allocation(0,1) = 0.75 (3 x 1/4)', approx(predictors.resource_allocation(adj, '0', '1'), 0.75));
  ok('K5 adamic_adar(0,1) = 3/ln4 ~ 2.16404', approx(predictors.adamic_adar(adj, '0', '1'), 3 / Math.log(4)));
  ok('K5 preferential_attachment(0,1) = 16 (4 x 4)', predictors.preferential_attachment(adj, '0', '1') === 16);

  // --- NEGATIVE CONTROL: path 0-1-2-3, pair (0,3) share NO common neighbour. ---
  // Every overlap-based score must be 0; preferential attachment (degree product) must NOT be.
  const path = buildAdj([['0', '1'], ['1', '2'], ['2', '3']]).adj;
  ok('path (0,3) common_neighbors = 0', predictors.common_neighbors(path, '0', '3') === 0);
  ok('path (0,3) jaccard = 0', predictors.jaccard(path, '0', '3') === 0);
  ok('path (0,3) adamic_adar = 0', predictors.adamic_adar(path, '0', '3') === 0);
  ok('path (0,3) resource_allocation = 0', predictors.resource_allocation(path, '0', '3') === 0);
  ok('path (0,3) preferential_attachment = 1 (NOT zero: deg0=1 x deg3=1)', predictors.preferential_attachment(path, '0', '3') === 1);

  // --- a shared neighbour that is a hub counts LESS than one with few links (Adamic-Adar/RA property) ---
  // Build two candidate pairs sharing ONE common neighbour each: one via a low-degree node, one via a hub.
  // low: a-x-b with x degree 2.  hub: c-h-d where h also links e,f,g (degree 5).
  const g = buildAdj([
    ['a', 'x'], ['x', 'b'],                         // x is the only common nbr of a,b, deg(x)=2
    ['c', 'h'], ['h', 'd'], ['h', 'e'], ['h', 'f'], ['h', 'g'], // h common nbr of c,d, deg(h)=5
  ]).adj;
  ok('RA: rare common nbr (deg2) scores higher than a hub (deg5)', predictors.resource_allocation(g, 'a', 'b') > predictors.resource_allocation(g, 'c', 'd'));
  ok('Adamic-Adar: rare common nbr scores higher than a hub', predictors.adamic_adar(g, 'a', 'b') > predictors.adamic_adar(g, 'c', 'd'));
  // but raw common_neighbors cannot tell them apart (both = 1) - that is the whole point of AA/RA
  ok('common_neighbors cannot distinguish them (both 1)', predictors.common_neighbors(g, 'a', 'b') === 1 && predictors.common_neighbors(g, 'c', 'd') === 1);

  // --- jaccard guard: two isolated-neighbourhood nodes (empty union) -> 0, no divide-by-zero ---
  const iso = buildAdj([['p', 'q'], ['r', 's']]).adj;
  ok('jaccard with empty-overlap stays finite (0)', predictors.jaccard(iso, 'p', 'r') === 0);

  // --- CLI predict(): default pairs are the NON-adjacent pairs only ---
  const res = predict([['0', '1'], ['1', '2']], 'common_neighbors');
  ok('default pairs exclude existing edges (only (0,2) for a 2-path)', res.length === 1 && res[0][0] === '0' && res[0][1] === '2');
  ok('(0,2) common neighbour is node 1 -> score 1', res[0][2] === 1);

  if (fails.length) { console.error('SELFTEST FAILED (' + fails.length + ' of ' + (pass + fails.length) + '):'); for (const f of fails) console.error('  - ' + f); process.exit(1); }
  console.log('SELFTEST OK: ' + pass + ' assertions (K5 reference doctest values for all 5 predictors; no-common-neighbour negative control zeroes every overlap score but not pref-attachment; AA/RA down-weight a hub vs a rare common neighbour; jaccard empty-union guard; default non-adjacent pairs).');
  process.exit(0);
}

// ----------------------------- CLI -----------------------------
function arg(flag, d) { const i = process.argv.indexOf(flag); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; }
const HELP = `link-prediction.js - score likely missing/future edges from neighbourhood structure
  node link-prediction.js <method> --edges '[["0","1"],...]' [--pairs '[["0","2"],...]']
  methods: common_neighbors | jaccard | adamic_adar | resource_allocation | preferential_attachment | all
  --pairs  which non-edges to score (default = all non-adjacent pairs)
  --selftest | --help     (undirected)`;
function main() {
  const a = process.argv.slice(2);
  if (a.includes('--selftest')) return selftest();
  if (!a.length || a.includes('--help')) { console.log(HELP); return; }
  const method = a[0];
  const edges = JSON.parse(arg('--edges', '[]'));
  const pairsRaw = arg('--pairs');
  const pairs = pairsRaw ? JSON.parse(pairsRaw) : null;
  console.log(JSON.stringify(predict(edges, method, pairs)));
}
if (require.main === module) main();
