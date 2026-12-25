#!/usr/bin/env node
/*
 * max-flow.js - maximum s-t flow and minimum cut on a capacitated directed graph (Dinic's algorithm).
 *
 * Builds a residual network of forward/backward edge pairs, then repeatedly: BFS a LEVEL graph from
 * the source, and send blocking flow along shortest augmenting paths with a DFS that uses an
 * iteration pointer per node to skip saturated/dead edges. O(E * V^2) in general, far better in
 * practice; this generalizes the pack's unit-capacity bipartite matcher (crossbar-alloc) to
 * arbitrary non-negative capacities AND extracts the minimum cut (max-flow min-cut theorem: the min
 * cut's capacity equals the max flow; the cut is the edges from the source-reachable set in the
 * residual graph to the rest).
 *
 * Applies to flow, min-cut, project selection, edge/vertex-disjoint paths (Menger), image
 * segmentation, and bipartite matching with capacities. Requires non-negative integer capacities
 * (floating capacities can loop); self-loops are ignored.
 *
 * Node stdlib only; no dependencies.
 * Usage:  node max-flow.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const { MaxFlow } = require('./max-flow.js');
 *   const mf = new MaxFlow(6); mf.addEdge(0,1,16); ...; mf.maxFlow(0,5);  mf.minCutEdges(0);
 */
'use strict';

class MaxFlow {
  constructor(n) { this.n = n; this.g = Array.from({ length: n }, () => []); }
  // addEdge(u,v,cap): a directed edge with capacity cap and its (0-cap) residual reverse edge.
  addEdge(u, v, cap) {
    if (cap < 0) throw new Error('capacity must be non-negative');
    if (u === v) return;                         // ignore self-loops
    this.g[u].push({ to: v, cap, flow: 0, rev: this.g[v].length });
    this.g[v].push({ to: u, cap: 0, flow: 0, rev: this.g[u].length - 1 });
  }
  _bfs(s, t) {
    this.level = new Array(this.n).fill(-1);
    this.level[s] = 0;
    const q = [s];
    while (q.length) { const u = q.shift(); for (const e of this.g[u]) if (e.cap - e.flow > 0 && this.level[e.to] < 0) { this.level[e.to] = this.level[u] + 1; q.push(e.to); } }
    return this.level[t] >= 0;
  }
  _dfs(u, t, pushed) {
    if (u === t) return pushed;
    for (; this.iter[u] < this.g[u].length; this.iter[u]++) {
      const e = this.g[u][this.iter[u]];
      if (e.cap - e.flow > 0 && this.level[e.to] === this.level[u] + 1) {
        const d = this._dfs(e.to, t, Math.min(pushed, e.cap - e.flow));
        if (d > 0) { e.flow += d; this.g[e.to][e.rev].flow -= d; return d; }
      }
    }
    return 0;
  }
  maxFlow(s, t) {
    if (s === t) throw new Error('source and sink must differ');
    let flow = 0;
    while (this._bfs(s, t)) {
      this.iter = new Array(this.n).fill(0);
      let f;
      while ((f = this._dfs(s, t, Infinity)) > 0) flow += f;
    }
    return flow;
  }
  // after maxFlow: nodes still reachable from s in the residual graph (the source side of a min cut).
  minCutReachable(s) {
    const vis = new Array(this.n).fill(false); vis[s] = true; const q = [s];
    while (q.length) { const u = q.shift(); for (const e of this.g[u]) if (e.cap - e.flow > 0 && !vis[e.to]) { vis[e.to] = true; q.push(e.to); } }
    return vis;
  }
  // the min-cut edges: original (cap>0) edges from the reachable set to the unreachable set.
  minCutEdges(s) {
    const r = this.minCutReachable(s); const edges = [];
    for (let u = 0; u < this.n; u++) if (r[u]) for (const e of this.g[u]) if (e.cap > 0 && !r[e.to]) edges.push([u, e.to, e.cap]);
    return edges;
  }
}

module.exports = { MaxFlow };

/* ------------------------------------------------------------------ selftest */
function selftest() {
  let pass = 0; const fails = [];
  const eq = (n, got, want) => { if (got === want) pass++; else fails.push(`${n}: got ${got} want ${want}`); };
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };

  // CLRS fig 26.1: known max flow 23.
  const mf = new MaxFlow(6);
  [[0, 1, 16], [0, 2, 13], [1, 2, 10], [2, 1, 4], [1, 3, 12], [3, 2, 9], [2, 4, 14], [4, 3, 7], [3, 5, 20], [4, 5, 4]].forEach(([u, v, c]) => mf.addEdge(u, v, c));
  eq('CLRS max flow = 23', mf.maxFlow(0, 5), 23);
  // max-flow min-cut theorem: the cut capacity equals the flow.
  const cut = mf.minCutEdges(0);
  eq('min-cut capacity equals max flow', cut.reduce((a, [, , c]) => a + c, 0), 23);
  const reach = mf.minCutReachable(0);
  ok('source side = {0,1,2,4}', reach[0] && reach[1] && reach[2] && reach[4] && !reach[3] && !reach[5]);

  // two parallel disjoint paths, cap 5 each -> 10.
  const p = new MaxFlow(4);
  p.addEdge(0, 1, 5); p.addEdge(1, 3, 5); p.addEdge(0, 2, 5); p.addEdge(2, 3, 5);
  eq('two parallel paths = 10', p.maxFlow(0, 3), 10);

  // bottleneck in the middle caps the flow.
  const b = new MaxFlow(4);
  b.addEdge(0, 1, 100); b.addEdge(1, 2, 1); b.addEdge(2, 3, 100);
  eq('bottleneck = 1', b.maxFlow(0, 3), 1);

  // disconnected sink -> 0.
  const d = new MaxFlow(6); d.addEdge(0, 1, 10); d.addEdge(1, 2, 10);
  eq('no s-t path = 0', d.maxFlow(0, 5), 0);

  // antiparallel-ish / back edges still correct (small known): s=0,t=3.
  const g = new MaxFlow(4);
  g.addEdge(0, 1, 3); g.addEdge(0, 2, 2); g.addEdge(1, 2, 1); g.addEdge(1, 3, 2); g.addEdge(2, 3, 3);
  // source out-capacity 3+2=5 all routes: 0-1-3:2, 0-2-3:2, 0-1-2-3:1.
  eq('small graph max flow = 5', g.maxFlow(0, 3), 5);

  ok('rejects s==t', (() => { try { new MaxFlow(2).maxFlow(0, 0); return false; } catch { return true; } })());
  ok('rejects negative cap', (() => { try { new MaxFlow(2).addEdge(0, 1, -1); return false; } catch { return true; } })());

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (CLRS=23 + min-cut=flow + source-side set, parallel=10, bottleneck=1, disconnected=0, guards).`);
  return 0;
}
const HELP = `max-flow.js - maximum s-t flow + minimum cut (Dinic's algorithm).
  node max-flow.js --selftest | --help
Library: const { MaxFlow } = require('./max-flow.js');
  const mf = new MaxFlow(n); mf.addEdge(u,v,cap); mf.maxFlow(s,t); mf.minCutEdges(s); mf.minCutReachable(s)`;
if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
