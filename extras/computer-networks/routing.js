#!/usr/bin/env node
'use strict';

/*
 * routing.js - routing algorithms over a network graph: Dijkstra shortest-path
 * tree + forwarding table + link-failure recompute, distance-vector/Bellman-Ford
 * all-pairs, RIP count-to-infinity (and the poisoned-reverse fix), articulation-
 * point single-point-of-failure, and node load (shortest-path betweenness).
 *
 * Absolute: routing.js
 * Relative: tools/routing.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline, deterministic.
 *
 * Topology input: a YAML-ish "nodes:/edges:" file (missing cost -> 1), or
 * a compact edge list "A-B:5,B-C:3,A-C:9" (":cost" optional, default 1).
 *
 * Modes:
 *   dijkstra   --topo FILE|--edges "..." --src X [--undirected]  (SPT + forwarding table)
 *   linkfail   dijkstra from --src, then remove --cut "A-B", recompute, diff
 *   distvector all-pairs shortest path (Bellman-Ford), the table DV converges to
 *   rip        RIP count-to-infinity demo on a 3-node line (--poison to fix)
 *   spof       articulation points (single points of failure) + bridges
 *   load       node load = number of shortest-path routes transiting each node
 *   --selftest known-answer + both-class checks (exit 0 ok / 1 fail)
 */

const INF = Infinity;
const RIP_INFINITY = 16;

// ------------------------- topology parsing -------------------------
function parseYamlTopo(text) {
  const nodes = new Set(); const edges = [];
  const lines = text.split(/\r?\n/);
  let section = null, cur = null;
  for (const raw of lines) {
    const line = raw.replace(/\t/g, '  ');
    if (/^nodes:/.test(line)) { section = 'nodes'; continue; }
    if (/^edges:/.test(line)) { section = 'edges'; continue; }
    if (section === 'nodes') {
      const m = line.match(/^\s{2}([^\s:][^:]*):\s*$/);
      if (m) nodes.add(m[1].trim());
    } else if (section === 'edges') {
      if (/^-\s/.test(line) || /^\s*-\s*$/.test(line)) { if (cur) edges.push(cur); cur = { cost: 1, directed: false }; }
      const m = line.match(/^\s*-?\s*(src|dst|cost|directed):\s*(.+?)\s*$/);
      if (m && cur) {
        const k = m[1]; let v = m[2];
        if (k === 'cost') cur.cost = Number(v);
        else if (k === 'directed') cur.directed = /true/i.test(v);
        else cur[k] = v;
      }
    }
  }
  if (cur) edges.push(cur);
  for (const e of edges) { nodes.add(e.src); nodes.add(e.dst); }
  return { nodes: [...nodes], edges };
}
function parseEdgeList(spec) {
  const nodes = new Set(); const edges = [];
  for (const tok of spec.split(',').map(s => s.trim()).filter(Boolean)) {
    const m = tok.match(/^(\S+?)-(\S+?)(?::([\d.]+))?$/);
    if (!m) throw new Error('bad edge: ' + tok);
    const cost = m[3] ? Number(m[3]) : 1;
    edges.push({ src: m[1], dst: m[2], cost, directed: false });
    nodes.add(m[1]); nodes.add(m[2]);
  }
  return { nodes: [...nodes], edges };
}
// adjacency: { node: [{to, cost}] }. undirected adds both directions.
function buildAdj(topo, undirected) {
  const adj = {}; for (const n of topo.nodes) adj[n] = [];
  for (const e of topo.edges) {
    adj[e.src].push({ to: e.dst, cost: e.cost });
    if (undirected || !e.directed) adj[e.dst].push({ to: e.src, cost: e.cost });
  }
  return adj;
}

// ------------------------- Dijkstra -------------------------
function dijkstra(adj, src) {
  const dist = {}, pred = {}, done = {};
  for (const n of Object.keys(adj)) { dist[n] = INF; pred[n] = null; }
  dist[src] = 0;
  const nodes = Object.keys(adj);
  for (let i = 0; i < nodes.length; i++) {
    let u = null, best = INF;
    for (const n of nodes) if (!done[n] && dist[n] < best) { best = dist[n]; u = n; }
    if (u === null) break;
    done[u] = true;
    for (const { to, cost } of adj[u]) {
      if (dist[u] + cost < dist[to]) { dist[to] = dist[u] + cost; pred[to] = u; }
    }
  }
  // forwarding table: first hop from src toward each dst
  const nexthop = {};
  for (const d of nodes) {
    if (d === src || dist[d] === INF) { nexthop[d] = (d === src ? '-' : null); continue; }
    let cur = d; while (pred[cur] !== src && pred[cur] != null) cur = pred[cur];
    nexthop[d] = cur;
  }
  return { dist, pred, nexthop };
}

// ------------------------- Bellman-Ford all-pairs -------------------------
function allPairs(adj) {
  const nodes = Object.keys(adj);
  const out = {};
  for (const s of nodes) out[s] = dijkstra(adj, s).dist;
  return out;
}

// ------------------------- RIP count-to-infinity -------------------------
// line A-B-C, destination A; break the A-B link; track B's estimate to A.
// Without poisoned reverse the estimate slowly "counts to infinity"; with it,
// C advertises infinity for A back to B, so B learns unreachable at once.
function ripCountToInfinity(poison, cBC, maxRounds) {
  cBC = cBC == null ? 1 : cBC;
  maxRounds = maxRounds || 100;
  let dBA = 1, dCA = 1 + cBC;   // pre-failure estimates (B direct=1, C via B)
  const estB = [];
  let roundsToInfinity = -1;
  for (let r = 1; r <= maxRounds; r++) {
    // after the break, B has no direct route to A; both must go via each other
    const advCtoB = poison ? INF : dCA;   // C poisons the route it learned via B
    const advBtoC = poison ? INF : dBA;
    const newB = Math.min(RIP_INFINITY, cBC + advCtoB);
    const newC = Math.min(RIP_INFINITY, cBC + advBtoC);
    dBA = newB; dCA = newC;
    estB.push(dBA);
    if (roundsToInfinity < 0 && dBA >= RIP_INFINITY) roundsToInfinity = r;
    if (dBA >= RIP_INFINITY && dCA >= RIP_INFINITY) break;
  }
  return { estimates: estB, roundsToInfinity, converged: estB[estB.length - 1] >= RIP_INFINITY };
}

// ------------------------- articulation points (SPOF) -------------------------
function articulationPoints(adj) {
  const disc = {}, low = {}, visited = {}, parent = {}, ap = new Set();
  let timer = 0;
  const bridges = [];
  const dfs = (u) => {
    visited[u] = true; disc[u] = low[u] = timer++; let children = 0;
    let back = parent[u] == null; // the link to the parent is listed here too: skip it once, a second one is a real way back
    for (const { to: v } of adj[u]) {
      if (!back && v === parent[u]) { back = true; continue; }
      if (!visited[v]) {
        children++; parent[v] = u; dfs(v);
        low[u] = Math.min(low[u], low[v]);
        if (parent[u] == null && children > 1) ap.add(u);
        if (parent[u] != null && low[v] >= disc[u]) ap.add(u);
        if (low[v] > disc[u]) bridges.push([u, v]);
      } else {
        low[u] = Math.min(low[u], disc[v]);
      }
    }
  };
  for (const n of Object.keys(adj)) if (!visited[n]) { parent[n] = null; dfs(n); }
  return { articulationPoints: [...ap], bridges };
}

// ------------------------- node load (shortest-path betweenness) -------------------------
function nodeLoad(adj) {
  const nodes = Object.keys(adj);
  const load = {}; for (const n of nodes) load[n] = 0;
  for (const s of nodes) {
    const { pred, dist } = dijkstra(adj, s);
    for (const t of nodes) {
      if (t === s || dist[t] === INF) continue;
      let cur = pred[t];                 // walk path s..t, counting interior nodes
      while (cur != null && cur !== s) { load[cur]++; cur = pred[cur]; }
    }
  }
  const ranked = nodes.slice().sort((a, b) => load[b] - load[a]);
  return { load, ranked };
}

// ------------------------- selftest -------------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (n, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + n); } };

  // undirected graph: A-B=1, A-C=4, B-C=2, B-D=5, C-D=1
  const g = parseEdgeList('A-B:1,A-C:4,B-C:2,B-D:5,C-D:1');
  const adj = buildAdj(g, true);

  // --- Dijkstra from A ---
  const dj = dijkstra(adj, 'A');
  ok('dijkstra dist B=1', dj.dist.B === 1);
  ok('dijkstra dist C=3 (via B)', dj.dist.C === 3);
  ok('dijkstra dist D=4 (via C)', dj.dist.D === 4);
  ok('dijkstra pred C=B', dj.pred.C === 'B');
  ok('dijkstra pred D=C', dj.pred.D === 'C');
  ok('forwarding A->D via B', dj.nexthop.D === 'B');
  ok('forwarding A->C via B', dj.nexthop.C === 'B');

  // --- link failure: remove B-C, recompute from A ---
  const g2 = parseEdgeList('A-B:1,A-C:4,B-D:5,C-D:1');
  const dj2 = dijkstra(buildAdj(g2, true), 'A');
  ok('after B-C cut: C=4 (direct A-C)', dj2.dist.C === 4);
  ok('after B-C cut: D=5 (via C)', dj2.dist.D === 5);
  ok('link failure changed C distance', dj2.dist.C !== dj.dist.C);

  // --- all-pairs (DV convergence target) matches Dijkstra ---
  const ap = allPairs(adj);
  ok('all-pairs A->D = 4', ap.A.D === 4);
  ok('all-pairs symmetric D->A = 4', ap.D.A === 4);

  // --- RIP count-to-infinity: slow without poison, immediate with poison ---
  const noPoison = ripCountToInfinity(false);
  const withPoison = ripCountToInfinity(true);
  ok('count-to-infinity reaches 16', noPoison.converged && noPoison.estimates.includes(16));
  ok('count-to-infinity is SLOW (>6 rounds)', noPoison.roundsToInfinity > 6);
  ok('poisoned reverse reaches infinity fast (<=2 rounds)', withPoison.roundsToInfinity <= 2);
  ok('poison converges faster than no-poison', withPoison.roundsToInfinity < noPoison.roundsToInfinity);

  // --- articulation points / SPOF ---
  // line A-B-C-D: B and C are single points of failure; cycle has none
  const line = buildAdj(parseEdgeList('A-B,B-C,C-D'), true);
  const sp = articulationPoints(line);
  ok('SPOF line: B is articulation point', sp.articulationPoints.includes('B'));
  ok('SPOF line: C is articulation point', sp.articulationPoints.includes('C'));
  ok('SPOF line: A is NOT (leaf)', !sp.articulationPoints.includes('A'));
  ok('SPOF line: 3 bridges', sp.bridges.length === 3);
  // both-class negative control: a cycle has NO single point of failure
  const cycle = buildAdj(parseEdgeList('A-B,B-C,C-D,D-A'), true);
  ok('SPOF cycle: none', articulationPoints(cycle).articulationPoints.length === 0);
  ok('SPOF cycle: no bridges', articulationPoints(cycle).bridges.length === 0);

  // --- node load ---
  // line A-B-C-D-E: interior C carries the most shortest-path transit
  const lineL = buildAdj(parseEdgeList('A-B,B-C,C-D,D-E'), true);
  const nl = nodeLoad(lineL);
  ok('node load: C is most loaded (center of line)', nl.ranked[0] === 'C');
  ok('node load: endpoints carry 0', nl.load.A === 0 && nl.load.E === 0);

  // --- directed-topology (asymmetric costs) parsing: YAML nodes/edges format ---
  const y = parseYamlTopo('nodes:\n  X:\n    label: X\n  Y:\n    label: Y\nedges:\n- src: X\n  dst: Y\n  cost: 4\n  directed: true\n- src: Y\n  dst: X\n  cost: 2\n  directed: true\n');
  ok('YAML parse: 2 nodes', y.nodes.length === 2);
  ok('YAML parse: asymmetric X->Y=4', y.edges.find(e => e.src === 'X' && e.dst === 'Y').cost === 4);
  ok('YAML parse: asymmetric Y->X=2', y.edges.find(e => e.src === 'Y' && e.dst === 'X').cost === 2);
  const dadj = buildAdj(y, false);          // respect direction
  ok('directed dijkstra X->Y=4', dijkstra(dadj, 'X').dist.Y === 4);
  ok('directed dijkstra Y->X=2', dijkstra(dadj, 'Y').dist.X === 2);
  // YAML default cost (missing cost -> 1)
  const y2 = parseYamlTopo('edges:\n- src: P\n  dst: Q\n  directed: true\n');
  ok('YAML missing cost defaults to 1', y2.edges[0].cost === 1);

  { const t = { nodes: ['A', 'B', 'C'], edges: [{ src: 'A', dst: 'B', cost: 1 }, { src: 'A', dst: 'B', cost: 1 }, { src: 'B', dst: 'C', cost: 1 }] };
    ok('a doubled link is no single point of failure', articulationPoints(buildAdj(t, true)).bridges.map((b) => b.join('')).join() === 'BC'); }
  console.log(pass + '/' + (pass + fail) + ' checks passed');
  if (fail) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

// ------------------------- CLI -------------------------
const fs = require('fs');
function getFlag(args, name, def) { const i = args.indexOf(name); return i >= 0 && i + 1 < args.length ? args[i + 1] : def; }
function loadTopo(args) {
  const tf = getFlag(args, '--topo'); const el = getFlag(args, '--edges');
  if (tf) return parseYamlTopo(fs.readFileSync(tf, 'utf8'));
  if (el) return parseEdgeList(el);
  throw new Error('need --topo FILE or --edges "A-B:5,..."');
}
function help() {
  console.log(`routing.js - routing algorithms
  node routing.js dijkstra --edges "A-B:1,A-C:4,B-C:2,C-D:1" --src A [--undirected]
  node routing.js dijkstra --topo u24-topology.txt --src 10.1.1.1
  node routing.js linkfail --edges "..." --src A --cut "B-C"
  node routing.js distvector --edges "..."
  node routing.js rip [--poison] [--cbc 1]
  node routing.js spof --edges "..."
  node routing.js load --edges "..."
  node routing.js --selftest`);
}
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (!args.length || args.includes('-h') || args.includes('--help')) return help();
  const mode = args[0];
  const undirected = args.includes('--undirected');
  try {
    if (mode === 'dijkstra') {
      const topo = loadTopo(args); const adj = buildAdj(topo, undirected);
      console.log(JSON.stringify(dijkstra(adj, getFlag(args, '--src')), null, 2));
    } else if (mode === 'linkfail') {
      const topo = loadTopo(args); const src = getFlag(args, '--src');
      const before = dijkstra(buildAdj(topo, undirected), src);
      const [a, b] = getFlag(args, '--cut').split('-');
      topo.edges = topo.edges.filter(e => !((e.src === a && e.dst === b) || (e.src === b && e.dst === a)));
      const after = dijkstra(buildAdj(topo, undirected), src);
      const changed = {};
      for (const n of Object.keys(after.dist)) if (before.dist[n] !== after.dist[n]) changed[n] = { before: before.dist[n], after: after.dist[n] };
      console.log(JSON.stringify({ before: before.dist, after: after.dist, changed }, null, 2));
    } else if (mode === 'distvector') {
      console.log(JSON.stringify(allPairs(buildAdj(loadTopo(args), undirected)), null, 2));
    } else if (mode === 'rip') {
      console.log(JSON.stringify(ripCountToInfinity(args.includes('--poison'), parseFloat(getFlag(args, '--cbc', '1'))), null, 2));
    } else if (mode === 'spof') {
      console.log(JSON.stringify(articulationPoints(buildAdj(loadTopo(args), true)), null, 2));
    } else if (mode === 'load') {
      console.log(JSON.stringify(nodeLoad(buildAdj(loadTopo(args), true)), null, 2));
    } else { help(); process.exit(1); }
  } catch (e) { console.error('error: ' + e.message); process.exit(1); }
}
if (require.main === module) main();
module.exports = { parseYamlTopo, parseEdgeList, buildAdj, dijkstra, allPairs, ripCountToInfinity, articulationPoints, nodeLoad };
