#!/usr/bin/env node
'use strict';
/*
 * betweenness.js - shortest-path BETWEENNESS centrality for nodes AND edges (Brandes' algorithm).
 *
 * Betweenness of a node v is the fraction of all-pairs shortest paths that pass through v:
 *   c_B(v) = (1/P) * sum_{s,t} sigma(s,t|v) / sigma(s,t)
 * where sigma(s,t) is the NUMBER of shortest s-t paths and sigma(s,t|v) is how many of them run
 * through v. Edge betweenness is the same with an edge e in place of the node. Brandes computes the
 * whole vector in O(V*E) (unweighted, BFS) or O(V*E + V^2 log V) (weighted, Dijkstra) by, for each
 * source s: (1) a single-source shortest-path pass that records the DAG of shortest paths - the stack
 * S of nodes in non-decreasing distance, the predecessor lists P, and the path counts sigma - then
 * (2) a back-accumulation of dependencies delta over S. The path-COUNT sigma is the crux: a crude
 * "walk one predecessor path and tally interior nodes" (what routing.js nodeLoad does) is NOT
 * betweenness - it ignores that a pair can have several equally short paths, splits no credit
 * fractionally, computes no edge betweenness, and applies no normalization.
 *
 * WHY it differs from the pack's existing graph tools: graph-metrics.js has degree/eigenvector/katz/
 * pagerank/closeness but defers betweenness; routing.js nodeLoad is a single-path approximation.
 * This is the exact Brandes measure and is the engine Girvan-Newman community detection needs
 * (community-detect.js --method girvan-newman reuses edgeBetweenness here).
 *
 * WHERE: tools/betweenness.js   betweenness.js
 *
 * VALIDATE: node betweenness.js --selftest   (both-class known answers lifted from the reference
 *           library's own doctests + hand-computed negatives; exit 0 pass / 1 fail)
 *
 * Dependency-free (Node stdlib). Deterministic. Node labels may be any string/number.
 * Edge input: JSON [[u,v],...] or [[u,v,w],...] (w = positive distance weight; omitted = 1).
 * CLI:
 *   node betweenness.js node --edges '[["0","1"],["1","2"]]'                 # node betweenness (normalized)
 *   node betweenness.js node --edges '[["0","1"],["1","2"]]' --raw --endpoints
 *   node betweenness.js edge --edges '[["0","1"],["1","2"]]' --directed
 *   node betweenness.js node --edges '[["a","b",1],["b","c",2]]' --weighted  # Dijkstra variant
 */

// ----------------------------- graph -----------------------------
function buildAdj(edges, { directed = false, weighted = false } = {}) {
  const adj = new Map(); // node -> Map(nbr -> weight)
  const order = [];
  const addNode = (n) => { if (!adj.has(n)) { adj.set(n, new Map()); order.push(n); } };
  for (const e of edges) {
    const u = e[0], v = e[1];
    const w = weighted && e.length > 2 ? Number(e[2]) : 1;
    if (weighted && w <= 0) throw new Error('betweenness: weighted edges must be > 0 (got ' + w + ')');
    addNode(u); addNode(v);
    // keep the minimum parallel-edge weight; a node links to itself is dropped (self-loops don't affect BC)
    if (u !== v) {
      const cur = adj.get(u).get(v);
      adj.get(u).set(v, cur === undefined ? w : Math.min(cur, w));
      if (!directed) { const c2 = adj.get(v).get(u); adj.get(v).set(u, c2 === undefined ? w : Math.min(c2, w)); }
    }
  }
  return { adj, nodes: order, directed };
}

// ----------------------------- single-source shortest-path DAG -----------------------------
// Returns S (stack, non-decreasing distance order), P (predecessor lists), sigma (path counts).
function ssspBFS(adj, s) {
  const S = [], P = new Map(), sigma = new Map(), D = new Map();
  for (const v of adj.keys()) { P.set(v, []); sigma.set(v, 0); }
  sigma.set(s, 1); D.set(s, 0);
  const Q = [s];
  let qi = 0;
  while (qi < Q.length) {
    const v = Q[qi++];
    S.push(v);
    const Dv = D.get(v), sv = sigma.get(v);
    for (const w of adj.get(v).keys()) {
      if (!D.has(w)) { Q.push(w); D.set(w, Dv + 1); }
      if (D.get(w) === Dv + 1) { sigma.set(w, sigma.get(w) + sv); P.get(w).push(v); }
    }
  }
  return { S, P, sigma };
}

// Weighted variant (Dijkstra, Eppstein-style with path counting on equal-length ties).
function ssspDijkstra(adj, s) {
  const S = [], P = new Map(), sigma = new Map(), D = new Map(), seen = new Map();
  for (const v of adj.keys()) { P.set(v, []); sigma.set(v, 0); }
  sigma.set(s, 1); seen.set(s, 0);
  // binary min-heap of [dist, counter, pred, node]
  const heap = []; let counter = 0;
  const hpush = (item) => { heap.push(item); let i = heap.length - 1; while (i > 0) { const p = (i - 1) >> 1; if (heap[p][0] <= heap[i][0]) break; [heap[p], heap[i]] = [heap[i], heap[p]]; i = p; } };
  const hpop = () => { const top = heap[0], last = heap.pop(); if (heap.length) { heap[0] = last; let i = 0; for (;;) { let m = i; const l = 2 * i + 1, r = 2 * i + 2; if (l < heap.length && heap[l][0] < heap[m][0]) m = l; if (r < heap.length && heap[r][0] < heap[m][0]) m = r; if (m === i) break; [heap[m], heap[i]] = [heap[i], heap[m]]; i = m; } } return top; };
  hpush([0, counter++, s, s]);
  while (heap.length) {
    const [dist, , pred, v] = hpop();
    if (D.has(v)) continue;
    sigma.set(v, sigma.get(v) + sigma.get(pred));
    S.push(v); D.set(v, dist);
    for (const [w, cost] of adj.get(v)) {
      const vw = dist + cost;
      if (!D.has(w) && (!seen.has(w) || vw < seen.get(w))) {
        seen.set(w, vw); hpush([vw, counter++, v, w]); sigma.set(w, 0); P.set(w, [v]);
      } else if (seen.has(w) && vw === seen.get(w)) {
        sigma.set(w, sigma.get(w) + sigma.get(v)); P.get(w).push(v);
      }
    }
  }
  return { S, P, sigma };
}

// ----------------------------- accumulation -----------------------------
function accumulateNodes(bet, S, P, sigma, s, endpoints) {
  const delta = new Map(); for (const v of S) delta.set(v, 0);
  if (endpoints) bet.set(s, bet.get(s) + (S.length - 1));
  for (let i = S.length - 1; i >= 0; i--) {
    const w = S[i];
    const coeff = (1 + delta.get(w)) / sigma.get(w);
    for (const v of P.get(w)) delta.set(v, delta.get(v) + sigma.get(v) * coeff);
    if (w !== s) bet.set(w, bet.get(w) + delta.get(w) + (endpoints ? 1 : 0));
  }
}

function edgeKey(u, v, directed) {
  return directed ? u + '\u0000' + v : (String(u) < String(v) ? u + '\u0000' + v : v + '\u0000' + u);
}

function accumulateEdges(betE, S, P, sigma, s, directed) {
  const delta = new Map(); for (const v of S) delta.set(v, 0);
  for (let i = S.length - 1; i >= 0; i--) {
    const w = S[i];
    const coeff = (1 + delta.get(w)) / sigma.get(w);
    for (const v of P.get(w)) {
      const c = sigma.get(v) * coeff;
      const k = edgeKey(v, w, directed);
      betE.set(k, (betE.get(k) || 0) + c);
      delta.set(v, delta.get(v) + c);
    }
  }
}

// ----------------------------- rescale (reference-library convention) -----------------------------
// N = n (endpoints) or n-1; normalized scale = 1/(N*(N-1)); non-normalized halves undirected
// (each unordered pair was counted in both directions), leaves directed unchanged.
function rescale(bet, n, { normalized, directed, endpoints }) {
  const N = endpoints ? n : n - 1;
  if (N < 2) return bet; // nothing to divide by
  let scale;
  if (normalized) scale = 1 / (N * (N - 1));
  else scale = directed ? 1 : 0.5;
  if (scale !== 1) for (const k of bet.keys()) bet.set(k, bet.get(k) * scale);
  return bet;
}

// ----------------------------- public API -----------------------------
function betweennessCentrality(edges, { directed = false, weighted = false, normalized = true, endpoints = false } = {}) {
  const { adj, nodes } = buildAdj(edges, { directed, weighted });
  const bet = new Map(); for (const v of nodes) bet.set(v, 0);
  for (const s of nodes) {
    const { S, P, sigma } = weighted ? ssspDijkstra(adj, s) : ssspBFS(adj, s);
    accumulateNodes(bet, S, P, sigma, s, endpoints);
  }
  rescale(bet, nodes.length, { normalized, directed, endpoints });
  return bet;
}

function edgeBetweennessCentrality(edges, { directed = false, weighted = false, normalized = true } = {}) {
  const { adj, nodes } = buildAdj(edges, { directed, weighted });
  const betE = new Map();
  // seed every edge at 0 so an edge on no shortest path still reports
  for (const u of adj.keys()) for (const v of adj.get(u).keys()) betE.set(edgeKey(u, v, directed), 0);
  for (const s of nodes) {
    const { S, P, sigma } = weighted ? ssspDijkstra(adj, s) : ssspBFS(adj, s);
    accumulateEdges(betE, S, P, sigma, s, directed);
  }
  // edge betweenness always counts endpoints -> N = n
  rescale(betE, nodes.length, { normalized, directed, endpoints: true });
  // present as {"u|v": value}
  const out = {};
  for (const [k, val] of betE) out[k.replace('\u0000', '|')] = round(val);
  return out;
}

function round(x, d = 6) { return Number.isFinite(x) ? Number(x.toFixed(d)) : x; }
function mapToObj(m) { const o = {}; for (const [k, v] of m) o[k] = round(v); return o; }

module.exports = { buildAdj, ssspBFS, ssspDijkstra, betweennessCentrality, edgeBetweennessCentrality };

// ----------------------------- selftest -----------------------------
function selftest() {
  let pass = 0; const fails = [];
  const approx = (a, b, eps = 1e-6) => Math.abs(a - b) <= eps;
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };
  const P3 = [['0', '1'], ['1', '2']]; // path graph of 3 nodes

  // --- node betweenness, undirected P3 (reference doctests) ---
  let b = betweennessCentrality(P3, { normalized: false, endpoints: false });
  ok('P3 raw node: {0:0,1:1,2:0}', b.get('0') === 0 && b.get('1') === 1 && b.get('2') === 0);
  b = betweennessCentrality(P3, { normalized: false, endpoints: true });
  ok('P3 raw node endpoints: {0:2,1:3,2:2}', b.get('0') === 2 && b.get('1') === 3 && b.get('2') === 2);
  b = betweennessCentrality(P3, { normalized: true, endpoints: false });
  ok('P3 norm node: {0:0,1:1,2:0}', approx(b.get('1'), 1) && b.get('0') === 0);
  b = betweennessCentrality(P3, { normalized: true, endpoints: true });
  ok('P3 norm node endpoints: 0->0.6667,1->1', approx(b.get('0'), 2 / 3) && approx(b.get('1'), 1) && approx(b.get('2'), 2 / 3));

  // --- node betweenness, DIRECTED P3 (reference doctests) ---
  b = betweennessCentrality(P3, { directed: true, normalized: false, endpoints: false });
  ok('P3 directed raw: {0:0,1:1,2:0}', b.get('1') === 1 && b.get('0') === 0);
  b = betweennessCentrality(P3, { directed: true, normalized: true, endpoints: true });
  ok('P3 directed norm endpoints: 0->0.3333,1->0.5', approx(b.get('0'), 1 / 3) && approx(b.get('1'), 0.5) && approx(b.get('2'), 1 / 3));
  b = betweennessCentrality(P3, { directed: true, normalized: true, endpoints: false });
  ok('P3 directed norm: {0:0,1:0.5,2:0}', approx(b.get('1'), 0.5) && b.get('0') === 0);

  // --- edge betweenness, undirected + directed P3 (reference doctests) ---
  let e = edgeBetweennessCentrality(P3, { normalized: false });
  ok('P3 edge raw: (0|1)=2,(1|2)=2', e['0|1'] === 2 && e['1|2'] === 2);
  e = edgeBetweennessCentrality(P3, { normalized: true });
  ok('P3 edge norm: 0.6667 each', approx(e['0|1'], 2 / 3) && approx(e['1|2'], 2 / 3));
  e = edgeBetweennessCentrality(P3, { directed: true, normalized: false });
  ok('P3 directed edge raw: 2 each', e['0|1'] === 2 && e['1|2'] === 2);
  e = edgeBetweennessCentrality(P3, { directed: true, normalized: true });
  ok('P3 directed edge norm: 0.3333 each', approx(e['0|1'], 1 / 3) && approx(e['1|2'], 1 / 3));

  // --- multiple shortest paths: the 4-cycle (sigma>1 splits credit). square 0-1-2-3-0 ---
  // Each opposite pair (0,2),(1,3) has TWO shortest paths; betweenness of every node is equal.
  const C4 = [['0', '1'], ['1', '2'], ['2', '3'], ['3', '0']];
  b = betweennessCentrality(C4, { normalized: false, endpoints: false });
  ok('C4 all nodes equal betweenness', approx(b.get('0'), b.get('1')) && approx(b.get('1'), b.get('2')) && approx(b.get('2'), b.get('3')));
  ok('C4 node betweenness = 0.5 (half credit from the two geodesics)', approx(b.get('0'), 0.5));

  // --- star K1,4: centre is on every pair's path, leaves on none ---
  const star = [['c', 'a'], ['c', 'b'], ['c', 'd'], ['c', 'e']];
  b = betweennessCentrality(star, { normalized: false, endpoints: false });
  ok('star centre betweenness = 6 (all C(4,2) leaf pairs)', approx(b.get('c'), 6));
  ok('star leaf betweenness = 0 (negative control)', b.get('a') === 0 && b.get('e') === 0);

  // --- weighted: a cheaper 2-hop detour beats the heavy direct edge, so the mid node gets credit ---
  // 0-1 (w1), 1-2 (w1), 0-2 (w5): shortest 0..2 is via 1, so node 1 is a broker.
  const wg = [['0', '1', 1], ['1', '2', 1], ['0', '2', 5]];
  b = betweennessCentrality(wg, { weighted: true, normalized: false, endpoints: false });
  ok('weighted: broker node 1 betweenness = 1', approx(b.get('1'), 1));
  ok('weighted: endpoints 0,2 betweenness = 0', b.get('0') === 0 && b.get('2') === 0);
  // if the direct edge is cheap (w1), there are TWO geodesics 0..2 and node 1 carries only half... actually
  // direct 0-2 is length 1 < via-1 length 2, so node 1 is on NO geodesic -> betweenness 0.
  const wg2 = [['0', '1', 1], ['1', '2', 1], ['0', '2', 1]];
  b = betweennessCentrality(wg2, { weighted: true, normalized: false, endpoints: false });
  ok('weighted: when direct edge is shortest, broker = 0', approx(b.get('1'), 0));

  // --- degenerate: single node / single edge do not throw and rescale to 0 ---
  ok('single edge: no interior broker', betweennessCentrality([['x', 'y']], { normalized: true }).get('x') === 0);
  ok('rejects non-positive weight', (() => { try { betweennessCentrality([['a', 'b', 0]], { weighted: true }); return false; } catch { return true; } })());

  if (fails.length) { console.error('SELFTEST FAILED (' + fails.length + ' of ' + (pass + fails.length) + '):'); for (const f of fails) console.error('  - ' + f); process.exit(1); }
  console.log('SELFTEST OK: ' + pass + ' assertions (node+edge betweenness, undirected+directed, normalized+raw+endpoints, sigma>1 path-splitting on C4, star centre vs leaf negative control, weighted broker + its negative, degenerate guards).');
  process.exit(0);
}

// ----------------------------- CLI -----------------------------
function arg(flag, d) { const i = process.argv.indexOf(flag); return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d; }
const HELP = `betweenness.js - Brandes shortest-path betweenness centrality (nodes + edges)
  node betweenness.js node --edges '[["0","1"],["1","2"]]' [--directed] [--weighted] [--raw] [--endpoints]
  node betweenness.js edge --edges '[["0","1"],["1","2"]]' [--directed] [--weighted] [--raw]
  --raw        non-normalized counts (default normalizes by the number of (s,t) pairs)
  --weighted   edges are [u,v,w] with positive distance weights (Dijkstra); default unweighted (BFS)
  --selftest   both-class known-answer checks | --help`;
function main() {
  const a = process.argv.slice(2);
  if (a.includes('--selftest')) return selftest();
  if (!a.length || a.includes('--help')) { console.log(HELP); return; }
  const cmd = a[0];
  const edges = JSON.parse(arg('--edges', '[]'));
  const opts = { directed: a.includes('--directed'), weighted: a.includes('--weighted'), normalized: !a.includes('--raw'), endpoints: a.includes('--endpoints') };
  if (cmd === 'node') console.log(JSON.stringify(mapToObj(betweennessCentrality(edges, opts))));
  else if (cmd === 'edge') console.log(JSON.stringify(edgeBetweennessCentrality(edges, opts)));
  else console.log(HELP);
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
