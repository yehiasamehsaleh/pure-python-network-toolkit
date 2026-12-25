#!/usr/bin/env node
/*
 * eulerian-path.js - find an Eulerian path or circuit in a directed multigraph, or prove none exists.
 *
 * WHAT: an Eulerian trail uses every edge exactly once. This checks the directed in/out-degree
 * condition, then builds the trail with an iterative stack walk (Hierholzer's algorithm): follow
 * unused outgoing edges until stuck, record a vertex when it has no unused outgoing edge left, and
 * reverse the recorded order to get the trail. Handles repeated edges and self-loops.
 * WHEN: ordering tasks that must traverse every connection once - sequence assembly, a single
 * continuous walk over every link or route, one-pass edge coverage on a directed network.
 * INVARIANT: when it returns exists:true, path is a vertex sequence of length edges.length+1 whose
 * consecutive pairs are exactly the input edges, each used once; circuit is true when the trail starts
 * and ends at the same vertex (every vertex balanced). When no such trail exists it returns
 * exists:false (degree imbalance beyond one start and one end, or the edges span more than one
 * connected component).
 *
 * A directed graph has an Eulerian trail iff all edges lie in one connected component and either every
 * vertex has in-degree == out-degree (a circuit exists), or exactly one vertex has
 * out-degree-minus-in-degree == 1 (the start) and exactly one has in-degree-minus-out-degree == 1
 * (the end).
 *
 * Node stdlib only; no dependencies.
 * Usage:  node eulerian-path.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const { eulerianPath } = require('./eulerian-path.js');
 *   eulerianPath(3, [[0,1],[1,2],[2,0]]);   // { exists, circuit, path }
 */
'use strict';

function eulerianPath(n, edges) {
  const out = Array.from({ length: n }, () => []);
  const indeg = new Array(n).fill(0);
  const outdeg = new Array(n).fill(0);
  for (const e of edges) {
    const u = e[0], v = e[1];
    out[u].push(v); outdeg[u]++; indeg[v]++;
  }
  const m = edges.length;
  if (m === 0) return { exists: true, circuit: true, path: [] };

  let nStart = 0, nEnd = 0, start = -1, bad = false;
  for (let v = 0; v < n; v++) {
    const diff = outdeg[v] - indeg[v];
    if (diff === 1) { nStart++; start = v; }
    else if (diff === -1) { nEnd++; }
    else if (diff !== 0) { bad = true; }
  }
  if (bad || nStart > 1 || nEnd > 1 || nStart !== nEnd) {
    return { exists: false, circuit: false, path: null };
  }

  const circuit = nStart === 0;
  if (circuit) {
    start = -1;
    for (let v = 0; v < n; v++) if (outdeg[v] > 0) { start = v; break; }
  }

  // Hierholzer: advance along unused edges via a pointer per vertex; emit on backtrack.
  const ptr = new Array(n).fill(0);
  const stack = [start];
  const rev = [];
  while (stack.length) {
    const u = stack[stack.length - 1];
    if (ptr[u] < out[u].length) stack.push(out[u][ptr[u]++]);
    else rev.push(stack.pop());
  }
  const path = rev.reverse();

  // A shorter path than m+1 means the edges were not all reachable (more than one component).
  if (path.length !== m + 1) return { exists: false, circuit, path: null };
  return { exists: true, circuit, path };
}

module.exports = { eulerianPath };

/* ------------------------------------------------------------------ selftest */
function usesEachEdgeOnce(path, edges) {
  if (!path || path.length !== edges.length + 1) return false;
  const count = new Map();
  const key = (u, v) => u + ',' + v;
  for (const e of edges) { const k = key(e[0], e[1]); count.set(k, (count.get(k) || 0) + 1); }
  for (let i = 0; i + 1 < path.length; i++) {
    const k = key(path[i], path[i + 1]);
    const c = count.get(k);
    if (!c) return false;
    count.set(k, c - 1);
  }
  for (const c of count.values()) if (c !== 0) return false;
  return true;
}

function selftest() {
  let pass = 0; const fails = [];
  const ok = (name, cond) => { if (cond) pass++; else fails.push(name); };
  const eq = (name, got, want) => { if (JSON.stringify(got) === JSON.stringify(want)) pass++; else fails.push(`${name}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); };

  // KAT: a directed triangle is a circuit.
  const r1 = eulerianPath(3, [[0, 1], [1, 2], [2, 0]]);
  ok('triangle exists', r1.exists === true);
  ok('triangle is a circuit', r1.circuit === true);
  ok('triangle path length 4', r1.path.length === 4);
  ok('triangle uses each edge once', usesEachEdgeOnce(r1.path, [[0, 1], [1, 2], [2, 0]]));

  // KAT: a directed chain is an open path 0->1->2.
  const r2 = eulerianPath(3, [[0, 1], [1, 2]]);
  ok('chain exists', r2.exists === true);
  ok('chain is not a circuit', r2.circuit === false);
  eq('chain path', r2.path, [0, 1, 2]);
  ok('chain uses each edge once', usesEachEdgeOnce(r2.path, [[0, 1], [1, 2]]));

  // KAT: degree condition violated (out-degree 2 at vertex 0) -> none.
  const r3 = eulerianPath(3, [[0, 1], [0, 2]]);
  ok('degree-violation reports none', r3.exists === false && r3.path === null);

  // both-class: degrees balanced but the edges form two separate components -> none.
  const r4 = eulerianPath(4, [[0, 1], [1, 0], [2, 3], [3, 2]]);
  ok('disconnected-but-balanced reports none', r4.exists === false);

  // empty graph is a trivial circuit.
  const r5 = eulerianPath(3, []);
  ok('empty graph trivial circuit', r5.exists === true && r5.circuit === true && r5.path.length === 0);

  // self-loops are valid multigraph edges.
  const r6 = eulerianPath(1, [[0, 0], [0, 0]]);
  ok('self-loops traversed', r6.exists === true && usesEachEdgeOnce(r6.path, [[0, 0], [0, 0]]));

  // differential: 100 graphs Eulerian by construction (a random closed walk is always balanced and
  // single-component over its edge set), so each must report exists:true and cover every edge once.
  const rng = (seed => () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff))(999);
  let diffOk = true;
  for (let trial = 0; trial < 100 && diffOk; trial++) {
    const n = 2 + rng() % 7;
    const steps = 1 + rng() % 20;
    const walk = [0];
    for (let i = 0; i < steps; i++) walk.push(rng() % n);
    walk.push(0);
    const edges = [];
    for (let i = 0; i + 1 < walk.length; i++) edges.push([walk[i], walk[i + 1]]);
    const res = eulerianPath(n, edges);
    if (!res.exists || !res.circuit || !usesEachEdgeOnce(res.path, edges)) diffOk = false;
  }
  ok('100 random closed-walk graphs: exists and cover every edge once', diffOk);

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (KAT circuit/chain/degree-violation/disconnected/empty/self-loop, 100 random closed-walk graphs differential with per-edge coverage check).`);
  return 0;
}

const HELP = `eulerian-path.js - Eulerian path/circuit in a directed multigraph (Hierholzer's algorithm).
  node eulerian-path.js --selftest | --help
Library: const { eulerianPath } = require('./eulerian-path.js');
  eulerianPath(n, edges)   // edges: [[u,v], ...]; returns { exists, circuit, path }
  path is a vertex sequence of length edges.length+1 when exists is true, else null.`;

if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
