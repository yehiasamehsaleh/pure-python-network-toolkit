#!/usr/bin/env node
/*
 * min-cost-max-flow.js - minimum-cost maximum flow on a capacitated, cost-weighted directed graph.
 *
 * Pushes the maximum possible flow from source to sink while minimizing the total cost (sum of
 * flow*cost over used edges). It repeatedly finds a SHORTEST (by cost) augmenting path in the residual
 * graph with SPFA (a queue-based Bellman-Ford that tolerates the negative residual-edge costs that
 * appear once flow is sent back), then saturates it. Returns {flow, cost}. This is the weighted
 * generalization of plain max-flow: among all maximum flows it picks a cheapest one, and by capping
 * the demand it also solves min-cost flow of a fixed value and the assignment / transportation problem.
 *
 * Capacities and costs are integers; capacities non-negative. A negative-cost CYCLE is not supported
 * (SPFA assumes none in the residual graph, which holds when every original cost is non-negative).
 * Node stdlib only; no dependencies.
 *
 * Usage:  node min-cost-max-flow.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const { MinCostMaxFlow } = require('./min-cost-max-flow.js');
 *   const g = new MinCostMaxFlow(n); g.addEdge(u,v,cap,cost); g.solve(s,t); // {flow, cost}
 */
'use strict';

class MinCostMaxFlow {
  constructor(n) { this.n = n; this.g = Array.from({ length: n }, () => []); }
  // addEdge(u,v,cap,cost): directed edge with capacity cap and per-unit cost, plus its residual reverse.
  addEdge(u, v, cap, cost) {
    if (cap < 0) throw new Error('capacity must be non-negative');
    this.g[u].push({ to: v, cap, cost, flow: 0, rev: this.g[v].length });
    this.g[v].push({ to: u, cap: 0, cost: -cost, flow: 0, rev: this.g[u].length - 1 });
  }
  // solve(s,t): maximum flow of minimum total cost. maxFlowCap bounds the flow value (default unlimited).
  solve(s, t, maxFlowCap = Infinity) {
    if (s === t) throw new Error('source and sink must differ');
    let totalFlow = 0, totalCost = 0;
    const INF = Infinity;
    while (totalFlow < maxFlowCap) {
      // SPFA: shortest-cost path s->t in the residual graph.
      const dist = new Array(this.n).fill(INF);
      const inq = new Array(this.n).fill(false);
      const pe = new Array(this.n).fill(-1);   // edge index used to reach each node
      const pv = new Array(this.n).fill(-1);   // predecessor node
      dist[s] = 0;
      const q = [s]; inq[s] = true;
      while (q.length) {
        const u = q.shift(); inq[u] = false;
        const adj = this.g[u];
        for (let i = 0; i < adj.length; i++) {
          const e = adj[i];
          if (e.cap - e.flow > 0 && dist[u] + e.cost < dist[e.to]) {
            dist[e.to] = dist[u] + e.cost; pv[e.to] = u; pe[e.to] = i;
            if (!inq[e.to]) { inq[e.to] = true; q.push(e.to); }
          }
        }
      }
      if (dist[t] === INF) break;              // sink unreachable: done
      // bottleneck along the path.
      let push = maxFlowCap - totalFlow;
      for (let v = t; v !== s; v = pv[v]) { const e = this.g[pv[v]][pe[v]]; push = Math.min(push, e.cap - e.flow); }
      for (let v = t; v !== s; v = pv[v]) { const e = this.g[pv[v]][pe[v]]; e.flow += push; this.g[v][e.rev].flow -= push; }
      totalFlow += push; totalCost += push * dist[t];
    }
    return { flow: totalFlow, cost: totalCost };
  }
}

module.exports = { MinCostMaxFlow };

/* ------------------------------------------------------------------ selftest */
function selftest() {
  let pass = 0; const fails = [];
  const eq = (n, got, want) => { if (got === want) pass++; else fails.push(`${n}: got ${got} want ${want}`); };
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };

  // Two routes 0->3: cheap-but-thin (cap1 cost1 via 1) and fat-but-dear (cap2 cost3 via 2).
  // Max flow = 3. Min cost = 1*1 (cheap) + 2*3 (dear) = 7.
  let g = new MinCostMaxFlow(4);
  g.addEdge(0, 1, 1, 1); g.addEdge(1, 3, 1, 0);
  g.addEdge(0, 2, 2, 3); g.addEdge(2, 3, 2, 0);
  let r = g.solve(0, 3);
  eq('two-route flow = 3', r.flow, 3);
  eq('two-route min cost = 7', r.cost, 7);

  // Single path, cost accumulates per unit along the path.
  g = new MinCostMaxFlow(3);
  g.addEdge(0, 1, 5, 2); g.addEdge(1, 2, 5, 3);
  r = g.solve(0, 2);
  eq('single path flow = 5', r.flow, 5);
  eq('single path cost = 5*(2+3) = 25', r.cost, 25);

  // Assignment problem: 2 workers x 2 jobs, cost matrix [[1,2],[2,1]] -> optimal 1+1 = 2.
  // nodes: s=0, workers 1..2, jobs 3..4, t=5.
  g = new MinCostMaxFlow(6);
  g.addEdge(0, 1, 1, 0); g.addEdge(0, 2, 1, 0);
  g.addEdge(3, 5, 1, 0); g.addEdge(4, 5, 1, 0);
  const cm = [[1, 2], [2, 1]];
  for (let w = 0; w < 2; w++) for (let j = 0; j < 2; j++) g.addEdge(1 + w, 3 + j, 1, cm[w][j]);
  r = g.solve(0, 5);
  eq('assignment flow = 2', r.flow, 2);
  eq('assignment min cost = 2', r.cost, 2);

  // Prefer the cheaper diagonal even when the anti-diagonal is also feasible: [[1,5],[5,1]] -> 2.
  g = new MinCostMaxFlow(6);
  g.addEdge(0, 1, 1, 0); g.addEdge(0, 2, 1, 0); g.addEdge(3, 5, 1, 0); g.addEdge(4, 5, 1, 0);
  const cm2 = [[1, 5], [5, 1]];
  for (let w = 0; w < 2; w++) for (let j = 0; j < 2; j++) g.addEdge(1 + w, 3 + j, 1, cm2[w][j]);
  r = g.solve(0, 5);
  eq('assignment picks cheap diagonal cost = 2', r.cost, 2);

  // bounded flow: cap the demand at 1 unit on the two-route graph -> uses only the cheap route.
  g = new MinCostMaxFlow(4);
  g.addEdge(0, 1, 1, 1); g.addEdge(1, 3, 1, 0); g.addEdge(0, 2, 2, 3); g.addEdge(2, 3, 2, 0);
  r = g.solve(0, 3, 1);
  eq('bounded flow = 1', r.flow, 1);
  eq('bounded cost = 1 (cheap route only)', r.cost, 1);

  // disconnected sink.
  g = new MinCostMaxFlow(4); g.addEdge(0, 1, 5, 1);
  r = g.solve(0, 3);
  ok('disconnected sink -> flow 0 cost 0', r.flow === 0 && r.cost === 0);

  ok('rejects s==t', (() => { try { new MinCostMaxFlow(2).solve(0, 0); return false; } catch { return true; } })());

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (two-route min-cost, single-path accumulation, assignment-problem optimum x2, bounded flow, disconnected, guard).`);
  return 0;
}
const HELP = `min-cost-max-flow.js - minimum-cost maximum flow (SPFA shortest augmenting path).
  node min-cost-max-flow.js --selftest | --help
Library: const { MinCostMaxFlow } = require('./min-cost-max-flow.js');
  const g = new MinCostMaxFlow(n); g.addEdge(u,v,cap,cost); g.solve(s,t[,maxFlowCap]) // {flow, cost}`;
if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
