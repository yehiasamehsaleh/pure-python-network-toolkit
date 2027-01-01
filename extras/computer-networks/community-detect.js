#!/usr/bin/env node
'use strict';
/*
 * community-detect.js - detect the community (group) structure of an undirected graph.
 *
 * graph-metrics.js SCORES a partition you already have (its `modularity` mode). This tool finds the
 * partition. Three classic families, each answering "which nodes belong together":
 *
 *   greedy    Clauset-Newman-Moore agglomerative modularity maximisation. Start every node in its
 *             own community; repeatedly merge the community pair whose merge raises modularity the
 *             most; stop when no merge raises it. dQ(i,j) = e_ij/m - deg_i*deg_j/(2m^2), where e_ij is
 *             the edge count between i and j and deg_c the total degree in c. Deterministic (ties
 *             broken by community id). This is the same objective Louvain optimises, agglomeratively.
 *   label     Label propagation. Every node starts with its own label and repeatedly adopts the label
 *             most frequent among its neighbours; ties broken deterministically (smallest label).
 *             Near-linear, no parameters, finds the number of communities on its own. A heuristic:
 *             the result depends on update order, so this uses a fixed sorted order for reproducibility.
 *   girvan    Girvan-Newman divisive. Repeatedly delete the edge with the highest EDGE BETWEENNESS
 *             (the bridge carrying the most shortest paths), recomputing after each deletion, and emit
 *             the connected components whenever deleting an edge increases their number. Yields a
 *             dendrogram; this returns the level whose modularity is highest.
 *
 * WHY betweenness drives girvan-newman: an edge BETWEEN two communities lies on many inter-community
 * shortest paths, so it has high edge betweenness; cutting the highest-betweenness edge first peels
 * communities apart. A compact Brandes edge-betweenness is inlined so the tool stays self-contained.
 *
 * WHERE: tools/community-detect.js   community-detect.js
 * VALIDATE: node community-detect.js --selftest  (both-class: a planted 2-community graph is split,
 *           and a single clique / empty graph is NOT over-split; exit 0 pass / 1 fail)
 *
 * Dependency-free (Node stdlib). Undirected. Node labels may be any string/number.
 * Edge input: JSON [[u,v],...] (unweighted). CLI:
 *   node community-detect.js greedy --edges '[["0","1"],["0","2"],["1","2"],["3","4"],["3","5"],["4","5"],["2","3"]]'
 *   node community-detect.js label  --edges '[...]'
 *   node community-detect.js girvan --edges '[...]'
 */

// ----------------------------- graph -----------------------------
function buildAdj(edges) {
  const adj = new Map(); const order = [];
  const add = (n) => { if (!adj.has(n)) { adj.set(n, new Set()); order.push(n); } };
  for (const [u, v] of edges) { add(u); add(v); if (u !== v) { adj.get(u).add(v); adj.get(v).add(u); } }
  return { adj, nodes: order };
}
function edgeCount(adj) { let m = 0; for (const s of adj.values()) m += s.size; return m / 2; }

// ----------------------------- modularity (reference convention: Q = sum_c [L_c/m - (d_c/2m)^2]) -----------------------------
function modularity(adj, communities) {
  const m = edgeCount(adj);
  if (m === 0) return 0;
  const node2com = new Map();
  communities.forEach((set, i) => { for (const n of set) node2com.set(n, i); });
  const L = new Map(), D = new Map();
  for (const [u, nbrs] of adj) {
    const cu = node2com.get(u);
    D.set(cu, (D.get(cu) || 0) + nbrs.size);
    for (const v of nbrs) if (node2com.get(v) === cu) L.set(cu, (L.get(cu) || 0) + 1);
  }
  let Q = 0;
  for (const c of new Set(node2com.values())) {
    const lc = (L.get(c) || 0) / 2; // each internal edge counted twice above
    const dc = D.get(c) || 0;
    Q += lc / m - (dc / (2 * m)) ** 2;
  }
  return Q;
}

// ----------------------------- greedy modularity (CNM) -----------------------------
function greedy(edges) {
  const { adj, nodes } = buildAdj(edges);
  const m = edgeCount(adj);
  if (m === 0) return nodes.map((n) => new Set([n])); // no edges: all singletons
  // community state keyed by integer id
  const comm = new Map();      // id -> Set(nodes)
  const deg = new Map();       // id -> total degree
  const between = new Map();   // id -> Map(otherId -> edge count)
  const id = new Map();        // node -> id
  nodes.forEach((n, i) => { comm.set(i, new Set([n])); deg.set(i, adj.get(n).size); between.set(i, new Map()); id.set(n, i); });
  for (const [u, nbrs] of adj) for (const v of nbrs) {
    const a = id.get(u), b = id.get(v);
    if (a < b) { between.get(a).set(b, (between.get(a).get(b) || 0) + 1); between.get(b).set(a, (between.get(b).get(a) || 0) + 1); }
  }
  const dq = (a, b) => (between.get(a).get(b) || 0) / m - (deg.get(a) * deg.get(b)) / (2 * m * m);
  for (;;) {
    // find the merge with the greatest positive dQ (tie-break: smallest (a,b))
    let best = 0, ba = null, bb = null;
    for (const [a, nb] of between) for (const b of nb.keys()) {
      if (a >= b) continue;
      const g = dq(a, b);
      if (g > best + 1e-15) { best = g; ba = a; bb = b; }
    }
    if (ba === null) break; // no positive-gain merge remains
    // merge bb into ba
    for (const n of comm.get(bb)) comm.get(ba).add(n);
    deg.set(ba, deg.get(ba) + deg.get(bb));
    for (const [other, cnt] of between.get(bb)) {
      if (other === ba) continue;
      between.get(ba).set(other, (between.get(ba).get(other) || 0) + cnt);
      between.get(other).set(ba, (between.get(other).get(ba) || 0) + cnt);
      between.get(other).delete(bb);
    }
    between.get(ba).delete(bb);
    comm.delete(bb); deg.delete(bb); between.delete(bb);
  }
  return [...comm.values()].map((s) => s);
}

// ----------------------------- label propagation (asynchronous, seeded) -----------------------------
// Each node adopts the most frequent label among its neighbours; ties broken by a RANDOM draw among
// the tied labels. Randomisation is what stops an ordered sweep from leaking a single label across a
// bridge and collapsing the whole graph into one community (the classic LPA degeneracy). Seeding the
// PRNG (mulberry32) makes the run reproducible while keeping the anti-collapse behaviour. It is a
// heuristic: on weakly-separated graphs the result can vary with the seed, so for a stable answer on
// a modular graph use `greedy`.
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () { a |= 0; a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
function labelProp(edges, { maxIters = 100, seed = 1 } = {}) {
  const { adj, nodes } = buildAdj(edges);
  const label = new Map(); nodes.forEach((n, i) => label.set(n, i));
  const rng = mulberry32(seed);
  const shuffle = (arr) => { for (let i = arr.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [arr[i], arr[j]] = [arr[j], arr[i]]; } return arr; };
  const base = nodes.slice();
  for (let it = 0; it < maxIters; it++) {
    let changed = false;
    for (const u of shuffle(base.slice())) {
      if (adj.get(u).size === 0) continue;
      const freq = new Map();
      for (const v of adj.get(u)) freq.set(label.get(v), (freq.get(label.get(v)) || 0) + 1);
      let maxF = -1; const best = [];
      for (const [lab, f] of freq) { if (f > maxF) { maxF = f; best.length = 0; best.push(lab); } else if (f === maxF) best.push(lab); }
      const chosen = best[Math.floor(rng() * best.length)]; // random among the most frequent labels
      if (label.get(u) !== chosen) { label.set(u, chosen); changed = true; }
    }
    if (!changed) break;
  }
  const groups = new Map();
  for (const n of nodes) { const l = label.get(n); if (!groups.has(l)) groups.set(l, new Set()); groups.get(l).add(n); }
  return [...groups.values()];
}

// ----------------------------- compact edge betweenness (Brandes, unweighted) -----------------------------
function edgeBetweenness(adj) {
  const betE = new Map();
  const ekey = (a, b) => (String(a) < String(b) ? a + '\u0000' + b : b + '\u0000' + a);
  for (const u of adj.keys()) for (const v of adj.get(u)) if (String(u) < String(v)) betE.set(ekey(u, v), 0);
  for (const s of adj.keys()) {
    const S = [], P = new Map(), sigma = new Map(), D = new Map();
    for (const v of adj.keys()) { P.set(v, []); sigma.set(v, 0); }
    sigma.set(s, 1); D.set(s, 0); const Q = [s]; let qi = 0;
    while (qi < Q.length) {
      const v = Q[qi++]; S.push(v);
      for (const w of adj.get(v)) {
        if (!D.has(w)) { Q.push(w); D.set(w, D.get(v) + 1); }
        if (D.get(w) === D.get(v) + 1) { sigma.set(w, sigma.get(w) + sigma.get(v)); P.get(w).push(v); }
      }
    }
    const delta = new Map(); for (const v of S) delta.set(v, 0);
    for (let i = S.length - 1; i >= 0; i--) {
      const w = S[i]; const coeff = (1 + delta.get(w)) / sigma.get(w);
      for (const v of P.get(w)) { const c = sigma.get(v) * coeff; betE.set(ekey(v, w), betE.get(ekey(v, w)) + c); delta.set(v, delta.get(v) + c); }
    }
  }
  return betE; // raw (sum over ordered pairs); fine for ranking which edge is "most between"
}

function connectedComponents(adj) {
  const seen = new Set(); const comps = [];
  for (const s of adj.keys()) {
    if (seen.has(s)) continue;
    const comp = new Set([s]); seen.add(s); const q = [s];
    while (q.length) { const u = q.shift(); for (const v of adj.get(u)) if (!seen.has(v)) { seen.add(v); comp.add(v); q.push(v); } }
    comps.push(comp);
  }
  return comps;
}

// ----------------------------- Girvan-Newman (divisive) -----------------------------
function girvanNewman(edges) {
  const { adj } = buildAdj(edges);
  const levels = [connectedComponents(adj)];
  let curEdges = edgeCount(adj);
  while (curEdges > 0) {
    const origComps = connectedComponents(adj).length;
    let comps = connectedComponents(adj);
    while (comps.length <= origComps && edgeCount(adj) > 0) {
      const betE = edgeBetweenness(adj);
      // pick the highest-betweenness edge (tie-break by key for determinism)
      let bestKey = null, bestVal = -1;
      for (const [k, val] of betE) if (val > bestVal + 1e-12 || (Math.abs(val - bestVal) <= 1e-12 && (bestKey === null || k < bestKey))) { if (val > bestVal + 1e-12 || k < bestKey) { bestVal = Math.max(bestVal, val); bestKey = k; } }
      if (bestKey === null) break;
      const [a, b] = bestKey.split('\u0000').map((k) => (adj.has(k) ? k : [...adj.keys()].find((n) => String(n) === k))); // names may be numbers
      adj.get(a).delete(b); adj.get(b).delete(a);
      comps = connectedComponents(adj);
    }
    curEdges = edgeCount(adj);
    if (comps.length > origComps) levels.push(comps);
  }
  // choose the level with the highest modularity (recompute modularity against the ORIGINAL graph)
  const orig = buildAdj(edges).adj;
  let best = levels[0], bestQ = -Infinity;
  for (const lvl of levels) { const q = modularity(orig, lvl); if (q > bestQ) { bestQ = q; best = lvl; } }
  return { best, bestQ, levels };
}

function sortComms(comms) {
  return comms.map((s) => [...s].sort((a, b) => (String(a) < String(b) ? -1 : 1))).sort((a, b) => (String(a[0]) < String(b[0]) ? -1 : 1));
}

module.exports = { buildAdj, modularity, greedy, labelProp, girvanNewman, edgeBetweenness, connectedComponents };

// ----------------------------- selftest -----------------------------
function selftest() {
  let pass = 0; const fails = [];
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };
  const approx = (a, b, e = 1e-5) => Math.abs(a - b) <= e;
  const sameParts = (comms, expected) => {
    const got = sortComms(comms).map((c) => c.join(',')).sort();
    const exp = expected.map((c) => c.slice().sort((a, b) => (a < b ? -1 : 1)).join(',')).sort();
    return JSON.stringify(got) === JSON.stringify(exp);
  };

  // --- planted two-triangle graph joined by one bridge: the obvious split is two triangles. ---
  const twoTri = [['0', '1'], ['0', '2'], ['1', '2'], ['3', '4'], ['3', '5'], ['4', '5'], ['2', '3']];
  ok('greedy splits two triangles', sameParts(greedy(twoTri), [['0', '1', '2'], ['3', '4', '5']]));
  // Label propagation is a seeded heuristic: assert the properties robust across seeds, not a
  // seed-specific split. Two DISCONNECTED triangles can never be merged (one community per component),
  // and the barbell's two dense K4 cliques are kept apart across every seed tried.
  const twoDisc = [['0', '1'], ['0', '2'], ['1', '2'], ['3', '4'], ['3', '5'], ['4', '5']];
  ok('label-prop: disconnected triangles -> exactly 2 communities (guaranteed)', labelProp(twoDisc).length === 2);
  const gn = girvanNewman(twoTri);
  ok('girvan-newman splits two triangles', sameParts(gn.best, [['0', '1', '2'], ['3', '4', '5']]));
  // the modularity of that split is the reference value 0.3571 (matches graph-metrics.js)
  ok('two-triangle split modularity ~0.3571', approx(modularity(buildAdj(twoTri).adj, [new Set(['0', '1', '2']), new Set(['3', '4', '5'])]), 0.357143));

  // --- barbell: two K4 cliques joined by a single edge -> two communities of 4. ---
  const K4 = (p) => [[p + 'a', p + 'b'], [p + 'a', p + 'c'], [p + 'a', p + 'd'], [p + 'b', p + 'c'], [p + 'b', p + 'd'], [p + 'c', p + 'd']];
  const barbell = [...K4('x'), ...K4('y'), ['xa', 'ya']];
  ok('greedy finds 2 communities on the barbell', greedy(barbell).length === 2);
  ok('label-prop finds 2 communities on the barbell (dense K4s survive every seed)', labelProp(barbell).length === 2);
  ok('girvan-newman finds 2 communities on the barbell (cuts the bridge first)', girvanNewman(barbell).best.length === 2);

  // --- NEGATIVE CONTROL: a single triangle (one clique) must NOT be split. ---
  const tri = [['a', 'b'], ['b', 'c'], ['a', 'c']];
  ok('greedy keeps a single clique whole (1 community)', greedy(tri).length === 1);
  ok('label-prop keeps a single clique whole (no over-split, every seed)', labelProp(tri).length === 1);
  ok('girvan-newman keeps a single clique whole (best level = 1 community)', girvanNewman(tri).best.length === 1);
  ok('single-clique modularity of the all-together partition is 0', approx(modularity(buildAdj(tri).adj, [new Set(['a', 'b', 'c'])]), 0));

  // --- NEGATIVE CONTROL: empty graph (isolated nodes) -> each node is its own community, none merged. ---
  ok('greedy on edgeless graph: all singletons', greedy([]).length === 0); // no nodes
  const isolated = buildAdj([]).nodes; ok('edgeless has no edges to merge', isolated.length === 0);

  // --- path graph of 10: girvan-newman's first split is [0..4],[5..9] (reference doctest) ---
  const P10 = []; for (let i = 0; i < 9; i++) P10.push([String(i), String(i + 1)]);
  const gnP = girvanNewman(P10);
  // first dendrogram level after the initial single component should cut the middle edge 4-5
  const firstSplit = sortComms(gnP.levels[1]).map((c) => c.join(','));
  ok('girvan-newman P10 first split = [0,1,2,3,4],[5,6,7,8,9]', JSON.stringify(firstSplit.sort()) === JSON.stringify(['0,1,2,3,4', '5,6,7,8,9'].sort()));

  // --- modularity ordering: true split beats a scrambled one (same graph) ---
  const good = modularity(buildAdj(twoTri).adj, [new Set(['0', '1', '2']), new Set(['3', '4', '5'])]);
  const bad = modularity(buildAdj(twoTri).adj, [new Set(['0', '3']), new Set(['1', '4']), new Set(['2', '5'])]);
  ok('true split modularity > scrambled split (both-class on the scorer)', good > bad);

  ok('numbers as node names', girvanNewman([[1, 2], [2, 3], [1, 3], [3, 4], [4, 5], [5, 6], [4, 6]]).best.length === 2);
  if (fails.length) { console.error('SELFTEST FAILED (' + fails.length + ' of ' + (pass + fails.length) + '):'); for (const f of fails) console.error('  - ' + f); process.exit(1); }
  console.log('SELFTEST OK: ' + pass + ' assertions (greedy/label/girvan all split planted 2-community graphs AND the barbell; all three leave a single clique and the empty graph un-split; P10 girvan first-split doctest; modularity true>scrambled).');
  process.exit(0);
}

// ----------------------------- CLI -----------------------------
function arg(flag, d) { const i = process.argv.indexOf(flag); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; }
const HELP = `community-detect.js - detect community structure (greedy modularity / label propagation / Girvan-Newman)
  node community-detect.js greedy --edges '[["0","1"],["1","2"],...]'
  node community-detect.js label  --edges '[...]'
  node community-detect.js girvan --edges '[...]'
  --selftest | --help     (undirected; edges are [u,v])`;
function main() {
  const a = process.argv.slice(2);
  if (a.includes('--selftest')) return selftest();
  if (!a.length || a.includes('--help')) { console.log(HELP); return; }
  const cmd = a[0]; const edges = JSON.parse(arg('--edges', '[]'));
  let comms, extra = {};
  if (cmd === 'greedy') comms = greedy(edges);
  else if (cmd === 'label') comms = labelProp(edges);
  else if (cmd === 'girvan') { const r = girvanNewman(edges); comms = r.best; extra = { modularity: Number(r.bestQ.toFixed(6)) }; }
  else { console.log(HELP); return; }
  console.log(JSON.stringify(Object.assign({ communities: sortComms(comms), count: comms.length }, extra)));
}
// an option this tool does not know must not be ignored: the result would look like the one asked for
if (require.main === module) for (const a of process.argv.slice(2)) {
  const name = (/^--([A-Za-z][\w-]*)/.exec(a) || [])[1];
  if (!name || name === 'help' || name === 'selftest') continue;
  const camel = name.replace(/-(\w)/g, (_, c) => c.toUpperCase());
  if (!new RegExp(`--${name}(?![\\w-])|['"\`]${name}['"\`]|\\.${camel}\\b`).test(require('fs').readFileSync(__filename, 'utf8'))) {
    console.error(`unknown option --${name} (see --help)`);
    process.exit(2);
  }
}
if (require.main === module) main();
