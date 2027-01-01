#!/usr/bin/env node
/**
 * graph-paths.js - Graph traversal and shortest-path algorithms.
 *
 * Over a directed or undirected graph (adjacency list, optional edge weights):
 *   bfs(s)              breadth-first layers; shortest paths in an UNWEIGHTED graph (a
 *                       plain FIFO queue suffices because vertices leave it in nondecreasing
 *                       distance). O(V+E).
 *   dfs()               depth-first in/out times -> topological sort (reverse out-time on a
 *                       DAG), cycle detection (a back edge = a gray vertex revisited), and
 *                       the scaffolding for SCCs. O(V+E).
 *   dijkstra(s)         single-source shortest path, NON-NEGATIVE weights, greedy with a
 *                       min-priority-queue. A negative edge silently breaks it. O(E log V).
 *   astar(s,g,h)        Dijkstra guided by a heuristic h; optimal iff h is admissible (never
 *                       overestimates). h=0 is exactly Dijkstra.
 *   bellmanFord(s)      shortest path that TOLERATES negative weights and DETECTS a negative
 *                       cycle (a V-th relaxation that still improves). O(V*E).
 *   floydWarshall()     ALL-PAIRS shortest paths (DP over intermediate vertices), negative edges
 *                       allowed, negative cycle iff some dist[v][v]<0, next-matrix reconstruction.
 *                       O(V^3). Use when every pair is needed at once. fwPath(fw,u,v) rebuilds a path.
 *   bipartite()         2-coloring via BFS; a graph is bipartite iff it has no odd cycle.
 *   scc()               strongly connected components (Tarjan), O(V+E).
 *
 * Dependency-free (Node stdlib). Node labels may be any string/number. CLI:
 *   node graph-paths.js dijkstra --edges '[["A","B",1],["B","C",1],["C","D",1],["A","D",10]]' --start A
 *   node graph-paths.js --selftest
 */
'use strict';

class Graph {
  constructor(directed = false) { this.directed = directed; this.adj = new Map(); }
  addNode(u) { if (!this.adj.has(u)) this.adj.set(u, []); }
  addEdge(u, v, w = 1) {
    this.addNode(u); this.addNode(v);
    this.adj.get(u).push({ to: v, w });
    if (!this.directed) this.adj.get(v).push({ to: u, w });
  }
  nodes() { return [...this.adj.keys()]; }
  static fromEdges(edges, directed = false, nodes = []) {
    const g = new Graph(directed);
    for (const n of nodes) g.addNode(n);
    for (const e of edges) g.addEdge(e[0], e[1], e.length > 2 ? e[2] : 1);
    return g;
  }
}

// minimal binary min-heap keyed by priority number
class MinHeap {
  constructor() { this.a = []; }
  get size() { return this.a.length; }
  push(p, v) { this.a.push({ p, v }); let i = this.a.length - 1; while (i > 0) { const par = (i - 1) >> 1; if (this.a[par].p <= this.a[i].p) break; [this.a[par], this.a[i]] = [this.a[i], this.a[par]]; i = par; } }
  pop() { const top = this.a[0]; const last = this.a.pop(); if (this.a.length) { this.a[0] = last; let i = 0; const n = this.a.length; for (;;) { let s = i; const l = 2 * i + 1, r = 2 * i + 2; if (l < n && this.a[l].p < this.a[s].p) s = l; if (r < n && this.a[r].p < this.a[s].p) s = r; if (s === i) break; [this.a[s], this.a[i]] = [this.a[i], this.a[s]]; i = s; } } return top; }
}

function bfs(g, start) {
  const dist = new Map(); const parent = new Map(); const order = [];
  dist.set(start, 0); parent.set(start, null);
  const q = [start];
  while (q.length) {
    const u = q.shift(); order.push(u);
    for (const { to } of g.adj.get(u) || []) {
      if (!dist.has(to)) { dist.set(to, dist.get(u) + 1); parent.set(to, u); q.push(to); }
    }
  }
  return { dist, parent, order };
}

function reconstruct(parent, dest) {
  if (!parent.has(dest)) return null;
  const path = []; let cur = dest;
  while (cur !== null && cur !== undefined) { path.push(cur); cur = parent.get(cur); }
  return path.reverse();
}

function dfs(g) {
  // with a stack of its own: recursion ends with an overflow on paths of some 10,000 nodes
  const inT = new Map(); const outT = new Map(); let t = 0; let hasCycle = false; const finishOrder = [];
  const color = new Map(); // white(undef)/gray/black
  for (const root of g.nodes()) {
    if (color.has(root)) continue;
    color.set(root, 'gray'); inT.set(root, t++);
    const stack = [{ u: root, i: 0, parent: null, cameBack: true }];
    while (stack.length) {
      const f = stack[stack.length - 1], nbrs = g.adj.get(f.u) || [];
      if (f.i < nbrs.length) {
        const { to } = nbrs[f.i++];
        if (!color.has(to)) { color.set(to, 'gray'); inT.set(to, t++); stack.push({ u: to, i: 0, parent: f.u, cameBack: false }); }
        else if (g.directed) { if (color.get(to) === 'gray') hasCycle = true; }
        else if (to === f.parent && !f.cameBack) f.cameBack = true; // the edge just used, listed at both ends; a second one is a cycle
        else hasCycle = true;
      } else { color.set(f.u, 'black'); outT.set(f.u, t++); finishOrder.push(f.u); stack.pop(); }
    }
  }
  const topo = finishOrder.slice().reverse(); // valid topological order iff DAG
  return { inTime: inT, outTime: outT, hasCycle, topo };
}

function dijkstra(g, start) {
  const dist = new Map(); const parent = new Map();
  dist.set(start, 0); parent.set(start, null);
  const h = new MinHeap(); h.push(0, start);
  const done = new Set();
  while (h.size) {
    const { v: u, p } = h.pop();
    if (done.has(u)) continue; done.add(u);
    for (const { to, w } of g.adj.get(u) || []) {
      if (w < 0) throw new Error('dijkstra requires non-negative weights; use bellmanFord');
      const nd = p + w;
      if (!dist.has(to) || nd < dist.get(to)) { dist.set(to, nd); parent.set(to, u); h.push(nd, to); }
    }
  }
  return { dist, parent };
}

function astar(g, start, goal, heuristic) {
  const gScore = new Map([[start, 0]]); const parent = new Map([[start, null]]);
  const open = new MinHeap(); open.push(heuristic(start), start);
  const done = new Set(); let expanded = 0;
  while (open.size) {
    const { v: u } = open.pop();
    if (done.has(u)) continue; done.add(u); expanded += 1;
    if (u === goal) return { cost: gScore.get(goal), path: reconstruct(parent, goal), expanded };
    for (const { to, w } of g.adj.get(u) || []) {
      const ng = gScore.get(u) + w;
      if (!gScore.has(to) || ng < gScore.get(to)) { gScore.set(to, ng); parent.set(to, u); open.push(ng + heuristic(to), to); }
    }
  }
  return { cost: Infinity, path: null, expanded };
}

function bellmanFord(g, start) {
  const dist = new Map(); const parent = new Map();
  for (const u of g.nodes()) dist.set(u, Infinity);
  dist.set(start, 0); parent.set(start, null);
  const edges = [];
  for (const u of g.nodes()) for (const { to, w } of g.adj.get(u)) edges.push([u, to, w]);
  const V = g.nodes().length;
  for (let i = 0; i < V - 1; i++) {
    for (const [u, v, w] of edges) if (dist.get(u) + w < dist.get(v)) { dist.set(v, dist.get(u) + w); parent.set(v, u); }
  }
  let negativeCycle = false;
  for (const [u, v, w] of edges) if (dist.get(u) + w < dist.get(v)) negativeCycle = true;
  return { dist, parent, negativeCycle };
}

function bipartite(g) {
  const color = new Map();
  for (const s of g.nodes()) {
    if (color.has(s)) continue;
    color.set(s, 0); const q = [s];
    while (q.length) {
      const u = q.shift();
      for (const { to } of g.adj.get(u)) {
        if (!color.has(to)) { color.set(to, 1 - color.get(u)); q.push(to); }
        else if (color.get(to) === color.get(u)) return { isBipartite: false, partA: null, partB: null };
      }
    }
  }
  const partA = []; const partB = [];
  for (const [u, c] of color) (c === 0 ? partA : partB).push(u);
  return { isBipartite: true, partA: partA.sort(), partB: partB.sort() };
}

function scc(g) { // Tarjan, with a stack of its own (see dfs)
  const index = new Map(); const low = new Map(); const onStack = new Set(); const stack = [];
  let idx = 0; const comps = [];
  const open = (u) => { index.set(u, idx); low.set(u, idx); idx += 1; stack.push(u); onStack.add(u); return { u, i: 0 }; };
  for (const root of g.nodes()) {
    if (index.has(root)) continue;
    const calls = [open(root)];
    while (calls.length) {
      const f = calls[calls.length - 1], u = f.u, nbrs = g.adj.get(u);
      if (f.i < nbrs.length) {
        const { to } = nbrs[f.i++];
        if (!index.has(to)) calls.push(open(to));
        else if (onStack.has(to)) low.set(u, Math.min(low.get(u), index.get(to)));
        continue;
      }
      calls.pop();
      if (calls.length) { const p = calls[calls.length - 1].u; low.set(p, Math.min(low.get(p), low.get(u))); }
      if (low.get(u) === index.get(u)) {
        const comp = []; let w;
        do { w = stack.pop(); onStack.delete(w); comp.push(w); } while (w !== u);
        comps.push(comp.sort());
      }
    }
  }
  return comps.map((c) => c).sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

// Floyd-Warshall: ALL-PAIRS shortest paths by the O(V^3) DP dist[i][j] = min(dist[i][j],
// dist[i][k] + dist[k][j]), k the outermost loop (allow routing through vertices 1..k). Tolerates
// negative edges; a NEGATIVE CYCLE is present iff some dist[v][v] ends negative. The next-matrix gives
// path reconstruction: next[i][j] is the first hop from i toward j. Complementary to the single-source
// dijkstra/bellmanFord above - use this when you need every pair at once (e.g. a full distance matrix,
// graph diameter, transitive closure). O(V^3) time, O(V^2) space. Nodes may be any label.
function floydWarshall(g) {
  const nodes = g.nodes();
  const dist = new Map(); const next = new Map();
  for (const u of nodes) {
    dist.set(u, new Map()); next.set(u, new Map());
    for (const v of nodes) { dist.get(u).set(v, u === v ? 0 : Infinity); next.get(u).set(v, null); }
  }
  // seed with the minimum-weight direct edge (handles parallel edges and negative self-loops)
  for (const u of nodes) for (const { to, w } of g.adj.get(u) || []) {
    if (w < dist.get(u).get(to)) { dist.get(u).set(to, w); next.get(u).set(to, to); }
  }
  for (const k of nodes) {
    for (const i of nodes) {
      const dik = dist.get(i).get(k);
      if (dik === Infinity) continue;                 // i cannot reach k, so k is no shortcut
      const row = dist.get(k);
      for (const j of nodes) {
        const alt = dik + row.get(j);
        if (alt < dist.get(i).get(j)) { dist.get(i).set(j, alt); next.get(i).set(j, next.get(i).get(k)); }
      }
    }
  }
  let negativeCycle = false;
  for (const u of nodes) if (dist.get(u).get(u) < 0) negativeCycle = true;
  return { nodes, dist, next, negativeCycle };
}

// Reconstruct the shortest path u..v from a floydWarshall() result; null if unreachable.
function fwPath(fw, u, v) {
  if (!fw.next.has(u) || !fw.next.has(v)) return null;
  if (u === v) return [u];
  if (fw.next.get(u).get(v) === null) return null;
  const path = [u]; let cur = u;
  while (cur !== v) { cur = fw.next.get(cur).get(v); if (cur === null || cur === undefined) return null; path.push(cur); }
  return path;
}

function usage() {
  console.log(`graph-paths.js - BFS / DFS / Dijkstra / A* / Bellman-Ford / Floyd-Warshall / bipartite / SCC

Commands:
  bfs|dijkstra|bellman --edges <JSON [[u,v,w?]...]> --start S [--directed]
  floyd --edges <JSON [[u,v,w?]...]> [--directed]   all-pairs distance matrix + negativeCycle
  bipartite --edges <JSON> [--directed]
  scc --edges <JSON> --directed
  --selftest
  --help
`);
}
function arg(flag, d) { const i = process.argv.indexOf(flag); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; }

function selftest() {
  let ok = true; const out = [];
  function chk(name, cond) { out.push((cond ? '  [OK] ' : '  [FAIL] ') + name); if (!cond) ok = false; }

  // BFS unweighted: chain A-B-C-D; dist and reconstructed path.
  const chain = Graph.fromEdges([['A', 'B'], ['B', 'C'], ['C', 'D']], false);
  const b = bfs(chain, 'A');
  chk('BFS dist A->D = 3', b.dist.get('D') === 3);
  chk('BFS path A->D = [A,B,C,D]', JSON.stringify(reconstruct(b.parent, 'D')) === JSON.stringify(['A', 'B', 'C', 'D']));

  // Dijkstra: lower-total-weight path with MORE edges beats the heavy direct edge.
  const wg = Graph.fromEdges([['A', 'B', 1], ['B', 'C', 1], ['C', 'D', 1], ['A', 'D', 10]], true);
  const dj = dijkstra(wg, 'A');
  chk('Dijkstra A->D = 3 (via B,C, not the weight-10 edge)', dj.dist.get('D') === 3);
  chk('Dijkstra path A->D = [A,B,C,D]', JSON.stringify(reconstruct(dj.parent, 'D')) === JSON.stringify(['A', 'B', 'C', 'D']));

  // Dijkstra refuses negative weights (fails loudly, not silently wrong).
  let threw = false; try { dijkstra(Graph.fromEdges([['A', 'B', -1]], true), 'A'); } catch (e) { threw = true; }
  chk('Dijkstra throws on a negative edge', threw);

  // Bellman-Ford handles a negative edge Dijkstra would get wrong: A->B(1),B->C(-2),A->C(0) -> C=-1.
  const neg = Graph.fromEdges([['A', 'B', 1], ['B', 'C', -2], ['A', 'C', 0]], true);
  const bf = bellmanFord(neg, 'A');
  chk('Bellman-Ford A->C = -1 (via B, the negative edge)', bf.dist.get('C') === -1);
  chk('Bellman-Ford reports no negative cycle here', bf.negativeCycle === false);

  // Negative cycle detection: A->B(1), B->A(-2) is a cycle summing to -1.
  const nc = Graph.fromEdges([['A', 'B', 1], ['B', 'A', -2]], true);
  chk('Bellman-Ford detects the negative cycle', bellmanFord(nc, 'A').negativeCycle === true);

  // A* with an admissible heuristic returns the SAME optimal cost as Dijkstra.
  // line graph A-B-C-D-E weight 1 each; heuristic = remaining hops to E (admissible, consistent).
  const line = Graph.fromEdges([['A', 'B', 1], ['B', 'C', 1], ['C', 'D', 1], ['D', 'E', 1]], true);
  const order = ['A', 'B', 'C', 'D', 'E'];
  const hpos = (u) => order.length - 1 - order.indexOf(u); // hops to E (admissible)
  const as = astar(line, 'A', 'E', hpos);
  const djLine = dijkstra(line, 'A');
  chk('A* cost A->E equals Dijkstra cost', as.cost === djLine.dist.get('E'));
  chk('A* path reaches E', as.path[as.path.length - 1] === 'E');
  // h=0 makes A* identical in cost to Dijkstra
  chk('A* with h=0 equals Dijkstra cost', astar(line, 'A', 'E', () => 0).cost === djLine.dist.get('E'));

  // Bipartite: 4-cycle is bipartite; triangle is not.
  const c4 = Graph.fromEdges([['A', 'B'], ['B', 'C'], ['C', 'D'], ['D', 'A']], false);
  const bp = bipartite(c4);
  chk('4-cycle is bipartite', bp.isBipartite);
  chk('4-cycle parts {A,C},{B,D}', JSON.stringify([bp.partA, bp.partB].map((p) => p.join('')).sort()) === JSON.stringify(['AC', 'BD']));
  chk('triangle is NOT bipartite', bipartite(Graph.fromEdges([['A', 'B'], ['B', 'C'], ['C', 'A']], false)).isBipartite === false);

  // DFS cycle detection + topo sort on a DAG.
  const dag = Graph.fromEdges([['A', 'B'], ['A', 'C'], ['B', 'D'], ['C', 'D']], true);
  const dd = dfs(dag);
  chk('undirected: tree without, triangle and double edge with a cycle', !dfs(Graph.fromEdges([['A', 'B'], ['B', 'C']])).hasCycle && dfs(Graph.fromEdges([['A', 'B'], ['B', 'C'], ['C', 'A']])).hasCycle && dfs(Graph.fromEdges([['A', 'B'], ['A', 'B']])).hasCycle);
  { const g = new Graph(true); for (let i = 0; i < 30000; i++) g.addEdge(i, i + 1); chk('a long path is no problem', dfs(g).topo.length === 30001 && scc(g).length === 30001); }
  chk('DFS: DAG has no cycle', dd.hasCycle === false);
  // topo order: A before B,C before D
  const pos = {}; dd.topo.forEach((u, i) => { pos[u] = i; });
  chk('DFS topo order respects edges', pos.A < pos.B && pos.A < pos.C && pos.B < pos.D && pos.C < pos.D);
  chk('DFS: directed 3-cycle has a cycle', dfs(Graph.fromEdges([['A', 'B'], ['B', 'C'], ['C', 'A']], true)).hasCycle === true);

  // SCC (Tarjan): {A,B,C} a cycle, D separate; expect two components.
  const sg = Graph.fromEdges([['A', 'B'], ['B', 'C'], ['C', 'A'], ['C', 'D']], true);
  const comps = scc(sg);
  chk('SCC finds 2 components', comps.length === 2);
  chk('SCC groups {A,B,C} together', comps.some((c) => JSON.stringify(c) === JSON.stringify(['A', 'B', 'C'])));
  chk('SCC isolates {D}', comps.some((c) => JSON.stringify(c) === JSON.stringify(['D'])));

  // Floyd-Warshall all-pairs on the weighted DAG A->B(1),B->C(1),C->D(1),A->D(10).
  const fw = floydWarshall(wg);
  chk('FW dist A->D = 3 (via B,C)', fw.dist.get('A').get('D') === 3);
  chk('FW dist A->C = 2', fw.dist.get('A').get('C') === 2);
  chk('FW dist B->D = 2', fw.dist.get('B').get('D') === 2);
  chk('FW self-distance A->A = 0', fw.dist.get('A').get('A') === 0);
  chk('FW path A->D = [A,B,C,D]', JSON.stringify(fwPath(fw, 'A', 'D')) === JSON.stringify(['A', 'B', 'C', 'D']));
  chk('FW no negative cycle on the DAG', fw.negativeCycle === false);
  // Unreachable: D has no out-edges, so D cannot reach A.
  chk('FW D->A unreachable = Infinity', fw.dist.get('D').get('A') === Infinity);
  chk('FW path D->A = null (unreachable)', fwPath(fw, 'D', 'A') === null);

  // FW agrees with Dijkstra for every source on a non-negative graph.
  let fwDijkstraOk = true;
  for (const s of wg.nodes()) {
    const dj2 = dijkstra(wg, s);
    for (const t2 of wg.nodes()) {
      const a2 = fw.dist.get(s).get(t2);
      const b2 = dj2.dist.has(t2) ? dj2.dist.get(t2) : Infinity;
      if (a2 !== b2) fwDijkstraOk = false;
    }
  }
  chk('FW all-pairs == Dijkstra per source (non-negative graph)', fwDijkstraOk);

  // FW agrees with Bellman-Ford on a negative-edge (no negative cycle) graph.
  const fwNeg = floydWarshall(neg);
  chk('FW dist A->C = -1 with a negative edge (matches Bellman-Ford)', fwNeg.dist.get('A').get('C') === -1 && bellmanFord(neg, 'A').dist.get('C') === -1);
  chk('FW no negative cycle on the negative-edge DAG', fwNeg.negativeCycle === false);

  // FW detects a negative cycle A->B(1), B->A(-2): some dist[v][v] goes negative.
  chk('FW detects the negative cycle', floydWarshall(nc).negativeCycle === true);

  console.log(out.join('\n'));
  console.log(ok ? 'SELFTEST OK' : 'SELFTEST FAILED');
  process.exit(ok ? 0 : 1);
}

function main() {
  const a = process.argv.slice(2);
  if (a.includes('--selftest')) return selftest();
  if (a.length === 0 || a.includes('--help')) { usage(); return; }
  const directed = a.includes('--directed');
  const g = Graph.fromEdges(JSON.parse(arg('--edges', '[]')), directed);
  const start = arg('--start');
  if (a[0] === 'bfs') { const r = bfs(g, start); console.log(JSON.stringify({ dist: [...r.dist], order: r.order })); return; }
  if (a[0] === 'dijkstra') { const r = dijkstra(g, start); console.log(JSON.stringify({ dist: [...r.dist] })); return; }
  if (a[0] === 'bellman') { const r = bellmanFord(g, start); console.log(JSON.stringify({ dist: [...r.dist], negativeCycle: r.negativeCycle })); return; }
  if (a[0] === 'floyd') { const r = floydWarshall(g); console.log(JSON.stringify({ dist: [...r.dist].map(([u, m]) => [u, [...m].map(([v, d]) => [v, d === Infinity ? null : d])]), negativeCycle: r.negativeCycle })); return; }
  if (a[0] === 'bipartite') { console.log(JSON.stringify(bipartite(g))); return; }
  if (a[0] === 'scc') { console.log(JSON.stringify(scc(g))); return; }
  usage();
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
module.exports = { Graph, bfs, dfs, dijkstra, astar, bellmanFord, floydWarshall, fwPath, bipartite, scc, reconstruct };
