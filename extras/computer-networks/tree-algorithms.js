#!/usr/bin/env node
/*
 * tree-algorithms.js - structural queries on an undirected tree given as an adjacency list.
 *
 * WHAT: the diameter (longest path, in edges) by two breadth-first searches, the one or two center
 * vertices by iteratively peeling leaves, the depth of each vertex from a chosen root, and the subtree
 * height of each vertex when the tree is rooted at a chosen vertex.
 * WHEN: analyzing a tree's shape - worst-case hop count (diameter), the best vertex to root at or to
 * place a single facility (center), the level of each node, or the deepest descendant below each node.
 * INVARIANT: the input adj is a tree (connected, n-1 edges, acyclic). treeDiameter returns the number
 * of edges on a longest path; treeCenters returns the 1 or 2 vertices whose greatest distance to any
 * other vertex is the minimum over all vertices, sorted ascending; rootedDepths[v] is the edge count
 * from root to v; heights[v] is the edge count from v down to its deepest descendant in the tree rooted
 * at the given root.
 *
 * Node stdlib only; no dependencies.
 * Usage:  node tree-algorithms.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const t = require('./tree-algorithms.js');
 *   t.treeDiameter(adj); t.treeCenters(adj); t.rootedDepths(adj, root); t.heights(adj, root);
 *   adj is an array of arrays listing the neighbors of each vertex.
 */
'use strict';

function bfs(adj, src) {
  const n = adj.length;
  const dist = new Array(n).fill(-1);
  dist[src] = 0;
  const q = [src];
  for (let h = 0; h < q.length; h++) {
    const u = q[h];
    for (const w of adj[u]) if (dist[w] === -1) { dist[w] = dist[u] + 1; q.push(w); }
  }
  let far = src;
  for (let v = 0; v < n; v++) if (dist[v] > dist[far]) far = v;
  return { dist, far };
}

function treeDiameter(adj) {
  const n = adj.length;
  if (n <= 1) return 0;
  const a = bfs(adj, 0).far;        // farthest from an arbitrary vertex is one end of a diameter
  const b = bfs(adj, a);            // farthest from that end spans the diameter
  return b.dist[b.far];
}

function treeCenters(adj) {
  const n = adj.length;
  if (n === 0) return [];
  if (n === 1) return [0];
  const deg = adj.map((a) => a.length);
  const removed = new Array(n).fill(false);
  let leaves = [];
  for (let v = 0; v < n; v++) if (deg[v] <= 1) leaves.push(v);
  let remaining = n;
  while (remaining > 2) {
    const next = [];
    for (const u of leaves) {
      removed[u] = true;
      remaining--;
      for (const w of adj[u]) if (!removed[w]) { deg[w]--; if (deg[w] === 1) next.push(w); }
    }
    leaves = next;
  }
  return leaves.slice().sort((x, y) => x - y);
}

function rootedDepths(adj, root) {
  const n = adj.length;
  const depth = new Array(n).fill(-1);
  if (n === 0) return depth;
  depth[root] = 0;
  const q = [root];
  for (let h = 0; h < q.length; h++) {
    const u = q[h];
    for (const w of adj[u]) if (depth[w] === -1) { depth[w] = depth[u] + 1; q.push(w); }
  }
  return depth;
}

function heights(adj, root) {
  root = root || 0;
  const n = adj.length;
  const ht = new Array(n).fill(0);
  if (n === 0) return ht;
  const parent = new Array(n).fill(-1);
  const order = [];
  const seen = new Array(n).fill(false);
  seen[root] = true;
  const q = [root];
  for (let h = 0; h < q.length; h++) {
    const u = q[h];
    order.push(u);
    for (const w of adj[u]) if (!seen[w]) { seen[w] = true; parent[w] = u; q.push(w); }
  }
  // process vertices from the deepest back toward the root; each lifts its parent's height.
  for (let i = order.length - 1; i >= 0; i--) {
    const u = order[i];
    const p = parent[u];
    if (p !== -1 && ht[u] + 1 > ht[p]) ht[p] = ht[u] + 1;
  }
  return ht;
}

module.exports = { treeDiameter, treeCenters, rootedDepths, heights };

/* ------------------------------------------------------------------ selftest */
function pathAdj(n) {
  const a = Array.from({ length: n }, () => []);
  for (let i = 0; i + 1 < n; i++) { a[i].push(i + 1); a[i + 1].push(i); }
  return a;
}

function selftest() {
  let pass = 0; const fails = [];
  const ok = (name, cond) => { if (cond) pass++; else fails.push(name); };
  const eq = (name, got, want) => { if (JSON.stringify(got) === JSON.stringify(want)) pass++; else fails.push(`${name}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); };

  // path 0-1-2-3-4
  const p5 = pathAdj(5);
  eq('path5 diameter', treeDiameter(p5), 4);
  eq('path5 single center', treeCenters(p5), [2]);
  eq('path5 depths from 0', rootedDepths(p5, 0), [0, 1, 2, 3, 4]);
  eq('path5 heights from 0', heights(p5, 0), [4, 3, 2, 1, 0]);

  // star 0 - {1,2,3}
  const star = [[1, 2, 3], [0], [0], [0]];
  eq('star diameter', treeDiameter(star), 2);
  eq('star center', treeCenters(star), [0]);
  eq('star heights from 0', heights(star, 0), [1, 0, 0, 0]);

  // path of 6 has a two-vertex center
  const p6 = pathAdj(6);
  eq('path6 two centers', treeCenters(p6), [2, 3]);
  eq('path6 diameter', treeDiameter(p6), 5);

  // differential: 100 random trees vs brute-force oracles
  const rng = (seed => () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff))(7);
  let diaOk = true, cenOk = true, depOk = true;
  for (let trial = 0; trial < 100 && diaOk && cenOk && depOk; trial++) {
    const n = 2 + rng() % 29;
    const a = Array.from({ length: n }, () => []);
    for (let i = 1; i < n; i++) { const par = rng() % i; a[i].push(par); a[par].push(i); }

    // brute diameter: max BFS distance over all source vertices
    let brute = 0;
    const ecc = new Array(n).fill(0);
    for (let v = 0; v < n; v++) {
      const d = bfs(a, v).dist;
      let mx = 0;
      for (let u = 0; u < n; u++) if (d[u] > mx) mx = d[u];
      ecc[v] = mx;
      if (mx > brute) brute = mx;
    }
    if (treeDiameter(a) !== brute) diaOk = false;

    // brute centers: vertices minimizing eccentricity
    let minE = Infinity;
    for (let v = 0; v < n; v++) if (ecc[v] < minE) minE = ecc[v];
    const bruteCenters = [];
    for (let v = 0; v < n; v++) if (ecc[v] === minE) bruteCenters.push(v);
    const cen = treeCenters(a);
    if (cen.length < 1 || cen.length > 2) cenOk = false;
    if (JSON.stringify(cen) !== JSON.stringify(bruteCenters)) cenOk = false;

    // rootedDepths matches a direct BFS from a random root
    const root = rng() % n;
    const got = rootedDepths(a, root);
    const want = bfs(a, root).dist;
    if (JSON.stringify(got) !== JSON.stringify(want)) depOk = false;
  }
  ok('100 random trees: diameter matches all-pairs brute force', diaOk);
  ok('100 random trees: centers are the min-eccentricity set (size 1 or 2)', cenOk);
  ok('100 random trees: rootedDepths matches BFS distances', depOk);

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (KAT path5/star/path6 diameter+centers+depths+heights, 100 random trees differential: diameter vs all-pairs, centers vs min-eccentricity, depths vs BFS).`);
  return 0;
}

const HELP = `tree-algorithms.js - diameter, centers, depths and heights of an undirected tree.
  node tree-algorithms.js --selftest | --help
Library: const t = require('./tree-algorithms.js');  // adj: array of neighbor arrays
  t.treeDiameter(adj)        // edges on a longest path
  t.treeCenters(adj)         // 1 or 2 center vertices, sorted
  t.rootedDepths(adj, root)  // depth of every vertex from root
  t.heights(adj, root)       // subtree height of every vertex when rooted at root`;

if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
