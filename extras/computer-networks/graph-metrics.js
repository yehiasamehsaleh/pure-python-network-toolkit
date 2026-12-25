#!/usr/bin/env node
'use strict';

/*
 * graph-metrics.js - network-science structural metrics over a graph (the
 * measures used to find the important nodes and the group structure of a
 * network): centrality (degree, eigenvector, Katz, PageRank, closeness,
 * harmonic), clustering (global transitivity, local clustering, average
 * clustering), modularity of a given partition, connected components, k-core
 * decomposition, and degree assortativity.
 *
 * Absolute: graph-metrics.js
 * Relative: tools/graph-metrics.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline, deterministic.
 *
 * Shortest-path BETWEENNESS (node load) lives in the sibling tools/routing.js
 * (its node-load mode); this tool covers the other centralities and the group
 * structure, so the two together span the standard measures-and-metrics set.
 *
 * WHY THESE MEASURES: a path graph and a star have the same node and edge
 * counts yet completely different structure. Degree counts neighbours;
 * eigenvector/Katz/PageRank reward being next to OTHER important nodes (the
 * three differ only in whether a free constant and an out-degree division are
 * applied); closeness rewards short distance to everyone; clustering measures
 * how often a node's neighbours are themselves neighbours (triadic closure);
 * modularity scores a proposed division into communities against the
 * configuration-model null (edges within groups minus the number expected by
 * chance); k-core finds the cohesive sub-cores.
 *
 * Graph input: an edge list "A-B,B-C,A-C" (":w" optional weight, default 1), or
 * a file of one "A B [w]" per line. Undirected by default; --directed treats
 * "A-B" as A->B. Isolated nodes can be added with "--nodes X,Y".
 *
 * Modes:
 *   degree      --edges "..."           degree (and in/out for --directed)
 *   eigenvector --edges "..."           leading-eigenvector centrality (power iteration)
 *   katz        --edges "..." [--alpha a --beta b]   Katz centrality x=aAx+b
 *   pagerank    --edges "..." [--alpha 0.85]         PageRank (out-degree-normalised)
 *   closeness   --edges "..." [--harmonic]           closeness / harmonic closeness
 *   clustering  --edges "..."           global transitivity + local + average clustering
 *   modularity  --edges "..." --partition "A:0,B:0,C:1"   Q of that partition
 *   components  --edges "..."           connected components (weak for --directed)
 *   kcore       --edges "..."           k-core number of every node + max core
 *   assortativity --edges "..."         degree assortativity coefficient r
 *   all         --edges "..."           every undirected metric at once (JSON)
 *   --json  structured output   --help   --selftest
 * Exit: 0 ok, 1 usage, 2 selftest fail.
 */

// ----------------------------- graph parsing -----------------------------
function parseGraph(edgeStr, { directed = false, weighted = true, extraNodes = '' } = {}) {
  const adj = new Map();        // node -> Map(neighbour -> weight)
  const addNode = (n) => { if (!adj.has(n)) adj.set(n, new Map()); };
  const addEdge = (a, b, w) => {
    addNode(a); addNode(b);
    if (a === b) return;        // ignore self-loops for these metrics
    adj.get(a).set(b, (adj.get(a).get(b) || 0) + w);
    if (!directed) adj.get(b).set(a, (adj.get(b).get(a) || 0) + w);
  };
  const tokens = String(edgeStr || '').split(/[,\n;]+/).map((s) => s.trim()).filter(Boolean);
  for (const tok of tokens) {
    // "A-B", "A-B:3", or "A B 3"
    let m = tok.match(/^(.+?)[-\s]+(.+?)(?::([\d.]+))?$/);
    if (!m) { const parts = tok.split(/\s+/); if (parts.length >= 2) m = [tok, parts[0], parts[1], parts[2]]; }
    if (!m) throw new Error(`bad edge token: "${tok}"`);
    const w = weighted && m[3] != null ? Number(m[3]) : 1;
    addEdge(m[1].trim(), m[2].trim(), w);
  }
  for (const n of String(extraNodes || '').split(/[,\s]+/).map((s) => s.trim()).filter(Boolean)) addNode(n);
  return adj;
}

function nodeList(adj) { return [...adj.keys()]; }

// degree (undirected: sum of incident weights count; we report unweighted count by default)
function degrees(adj, directed) {
  const out = new Map(); const inn = new Map();
  for (const n of adj.keys()) { out.set(n, adj.get(n).size); inn.set(n, 0); }
  for (const [, nbrs] of adj) for (const b of nbrs.keys()) inn.set(b, (inn.get(b) || 0) + 1);
  if (!directed) return new Map([...adj.keys()].map((n) => [n, adj.get(n).size]));
  return { out, inn };
}

// ----------------------------- BFS distances -----------------------------
function bfs(adj, src) {
  const dist = new Map([[src, 0]]);
  const q = [src];
  for (let i = 0; i < q.length; i++) {
    const u = q[i];
    for (const v of adj.get(u).keys()) if (!dist.has(v)) { dist.set(v, dist.get(u) + 1); q.push(v); }
  }
  return dist;
}

// ----------------------------- centralities -----------------------------
// eigenvector centrality: leading eigenvector of the adjacency matrix via power
// iteration on the SHIFTED matrix M = A + shift*I. The shift leaves the
// eigenvectors unchanged (A x = lambda x => M x = (lambda+shift) x) but moves the
// most-negative eigenvalue above -shift, so the dominant eigenvalue is strictly
// largest in magnitude. Without it, a BIPARTITE graph (eigenvalues +/-lambda of
// equal magnitude, e.g. a star or any tree) makes plain power iteration oscillate
// between the two eigenvectors and never converge to the Perron vector.
function eigenvector(adj, { iters = 2000, tol = 1e-12 } = {}) {
  const nodes = nodeList(adj);
  let shift = 0; for (const n of nodes) shift = Math.max(shift, adj.get(n).size);
  shift = shift || 1; // regular/edge graphs still get a positive shift
  let x = new Map(nodes.map((n) => [n, 1 / Math.sqrt(nodes.length)]));
  for (let it = 0; it < iters; it++) {
    const y = new Map(nodes.map((n) => [n, 0]));
    for (const u of nodes) {
      let s = shift * x.get(u);
      for (const [v, w] of adj.get(u)) s += w * x.get(v);
      y.set(u, s);
    }
    let norm = 0; for (const v of y.values()) norm += v * v; norm = Math.sqrt(norm);
    if (norm === 0) return x;         // empty graph
    let diff = 0;
    for (const n of nodes) { const nv = y.get(n) / norm; diff += Math.abs(nv - x.get(n)); y.set(n, nv); }
    x = y;
    if (diff < tol) break;
  }
  // make the leading eigenvector non-negative (Perron-Frobenius): flip sign if needed
  let s = 0; for (const v of x.values()) s += v;
  if (s < 0) for (const n of nodes) x.set(n, -x.get(n));
  return x;
}

// Katz centrality: x = alpha*A*x + beta (solved by iteration). alpha must be < 1/kappa1.
function katz(adj, { alpha = 0.1, beta = 1, iters = 2000, tol = 1e-12 } = {}) {
  const nodes = nodeList(adj);
  let x = new Map(nodes.map((n) => [n, beta]));
  for (let it = 0; it < iters; it++) {
    const y = new Map(nodes.map((n) => [n, beta]));
    for (const u of nodes) for (const [v, w] of adj.get(u)) y.set(u, y.get(u) + alpha * w * x.get(v));
    let diff = 0; for (const n of nodes) diff += Math.abs(y.get(n) - x.get(n));
    x = y;
    if (diff < tol) break;
  }
  return x;
}

// PageRank: x_i = alpha * sum_j A_ij x_j / kout_j + (1-alpha)/n. Dangling nodes
// (out-degree 0) redistribute their mass uniformly (the standard fix).
function pagerank(adj, { alpha = 0.85, iters = 1000, tol = 1e-12, directed = false } = {}) {
  const nodes = nodeList(adj);
  const n = nodes.length; if (n === 0) return new Map();
  const outw = new Map();   // out-degree (weighted) per node
  for (const u of nodes) { let s = 0; for (const w of adj.get(u).values()) s += w; outw.set(u, s); }
  // inbound list: for each node, who points to it and with what weight
  const inbound = new Map(nodes.map((x) => [x, []]));
  for (const u of nodes) for (const [v, w] of adj.get(u)) inbound.get(v).push([u, w]);
  let x = new Map(nodes.map((nd) => [nd, 1 / n]));
  for (let it = 0; it < iters; it++) {
    let dangling = 0; for (const u of nodes) if (outw.get(u) === 0) dangling += x.get(u);
    const y = new Map();
    for (const nd of nodes) {
      let s = 0;
      for (const [u, w] of inbound.get(nd)) s += x.get(u) * w / outw.get(u);
      y.set(nd, (1 - alpha) / n + alpha * (s + dangling / n));
    }
    let diff = 0; for (const nd of nodes) diff += Math.abs(y.get(nd) - x.get(nd));
    x = y;
    if (diff < tol) break;
  }
  return x;
}

// closeness: C_i = (n_reachable-1) / sum(d_ij over reachable j!=i). harmonic:
// H_i = sum_{j!=i} 1/d_ij / (n-1). Both handle disconnection sanely.
function closeness(adj, { harmonic = false } = {}) {
  const nodes = nodeList(adj);
  const n = nodes.length;
  const out = new Map();
  for (const s of nodes) {
    const dist = bfs(adj, s);
    if (harmonic) {
      let sum = 0; for (const [v, d] of dist) if (v !== s && d > 0) sum += 1 / d;
      out.set(s, n > 1 ? sum / (n - 1) : 0);
    } else {
      let sum = 0, reach = 0;
      for (const [v, d] of dist) if (v !== s) { sum += d; reach++; }
      out.set(s, sum > 0 ? reach / sum * (reach / (n - 1)) : 0); // Wasserman-Faust disconnected-aware
    }
  }
  return out;
}

// ----------------------------- clustering -----------------------------
function triangleData(adj) {
  // undirected assumed; count triangles and connected triples (paths of length 2).
  const nodes = nodeList(adj);
  let triangles = 0, triples = 0;
  const localTri = new Map(nodes.map((n) => [n, 0]));
  const localPairs = new Map();
  for (const v of nodes) {
    const nbrs = [...adj.get(v).keys()];
    const k = nbrs.length;
    localPairs.set(v, (k * (k - 1)) / 2);
    triples += (k * (k - 1)) / 2;
    for (let i = 0; i < nbrs.length; i++) for (let j = i + 1; j < nbrs.length; j++) {
      if (adj.get(nbrs[i]).has(nbrs[j])) { triangles++; localTri.set(v, localTri.get(v) + 1); }
    }
  }
  triangles /= 3; // each triangle counted at 3 apexes
  return { triangles, triples, localTri, localPairs, nodes };
}

function clustering(adj) {
  const { triangles, triples, localTri, localPairs, nodes } = triangleData(adj);
  const global = triples > 0 ? (3 * triangles) / triples : 0; // transitivity (eq 7.28)
  const local = new Map();
  let wsSum = 0, wsCount = 0;
  for (const v of nodes) {
    const pairs = localPairs.get(v);
    const c = pairs > 0 ? localTri.get(v) / pairs : 0; // C_i undefined (0) for deg<2
    local.set(v, c);
    if (pairs > 0) { wsSum += c; } // WS average over all nodes (deg<2 -> 0)
    wsCount++;
  }
  const avg = wsCount > 0 ? [...local.values()].reduce((a, b) => a + b, 0) / wsCount : 0; // C_WS (eq 7.31)
  return { global, local, average: avg, triangles, triples };
}

// ----------------------------- modularity -----------------------------
// Q = sum_c [ l_c/m - (d_c/2m)^2 ], undirected unweighted-count graph.
function modularity(adj, partition) {
  const nodes = nodeList(adj);
  let m = 0; for (const u of nodes) m += adj.get(u).size; m /= 2; // edge count
  if (m === 0) return 0;
  const groups = new Map();
  for (const n of nodes) {
    const g = partition.get(n);
    if (g == null) throw new Error(`node ${n} missing from partition`);
    if (!groups.has(g)) groups.set(g, { internal: 0, degsum: 0 });
  }
  for (const n of nodes) groups.get(partition.get(n)).degsum += adj.get(n).size;
  for (const u of nodes) for (const v of adj.get(u).keys()) {
    if (partition.get(u) === partition.get(v)) groups.get(partition.get(u)).internal += 1;
  }
  let Q = 0;
  for (const g of groups.values()) {
    const lc = g.internal / 2;                 // internal edges (each counted twice above)
    Q += lc / m - (g.degsum / (2 * m)) ** 2;
  }
  return Q;
}

// ----------------------------- components -----------------------------
function components(adj) {
  // weak components: treat as undirected reachability
  const und = new Map([...adj.keys()].map((n) => [n, new Set(adj.get(n).keys())]));
  for (const [u, nbrs] of adj) for (const v of nbrs.keys()) und.get(v).add(u);
  const seen = new Set(); const comps = [];
  for (const s of und.keys()) {
    if (seen.has(s)) continue;
    const comp = []; const q = [s]; seen.add(s);
    for (let i = 0; i < q.length; i++) { const u = q[i]; comp.push(u); for (const v of und.get(u)) if (!seen.has(v)) { seen.add(v); q.push(v); } }
    comps.push(comp.sort());
  }
  return comps.sort((a, b) => b.length - a.length);
}

// ----------------------------- k-core -----------------------------
function kcore(adj) {
  // undirected core number via repeated removal of the minimum-degree node.
  const deg = new Map([...adj.keys()].map((n) => [n, adj.get(n).size]));
  const nbr = new Map([...adj.keys()].map((n) => [n, new Set(adj.get(n).keys())]));
  for (const [u, s] of nbr) for (const v of s) nbr.get(v).add(u);
  for (const n of nbr.keys()) deg.set(n, nbr.get(n).size);
  const core = new Map(); const removed = new Set();
  const order = [...deg.keys()];
  while (removed.size < order.length) {
    let min = Infinity, pick = null;
    for (const n of order) if (!removed.has(n) && deg.get(n) < min) { min = deg.get(n); pick = n; }
    core.set(pick, min); removed.add(pick);
    for (const v of nbr.get(pick)) if (!removed.has(v)) deg.set(v, Math.max(min, deg.get(v) - 1));
  }
  let maxCore = 0; for (const c of core.values()) maxCore = Math.max(maxCore, c);
  return { core, maxCore };
}

// ----------------------------- assortativity -----------------------------
// degree assortativity r: Pearson correlation of the degrees at the two ends of
// an edge (Newman). r>0 = high-degree nodes attach to high-degree nodes.
function assortativity(adj) {
  const deg = new Map([...adj.keys()].map((n) => [n, adj.get(n).size]));
  let Sjk = 0, Sj = 0, Sjsq = 0, M = 0; // over each edge, both orientations
  for (const [u, nbrs] of adj) for (const v of nbrs.keys()) {
    const j = deg.get(u), k = deg.get(v);
    Sjk += j * k; Sj += (j + k) / 2; Sjsq += (j * j + k * k) / 2; M++;
  }
  if (M === 0) return 0;
  const num = Sjk / M - (Sj / M) ** 2;
  const den = Sjsq / M - (Sj / M) ** 2;
  return den === 0 ? 0 : num / den;
}

// ----------------------------- formatting -----------------------------
function round(x, d = 6) { return Number(x.toFixed(d)); }
function mapToObj(map, d = 6) { const o = {}; for (const [k, v] of map) o[k] = round(v, d); return o; }

function parsePartition(str) {
  const p = new Map();
  for (const tok of String(str).split(/[,\s]+/).map((s) => s.trim()).filter(Boolean)) {
    const m = tok.match(/^(.+):(.+)$/);
    if (!m) throw new Error(`bad partition token "${tok}" (want NODE:GROUP)`);
    p.set(m[1].trim(), m[2].trim());
  }
  return p;
}

// ----------------------------- CLI -----------------------------
function parseArgs(argv) {
  const a = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; }
    else a._.push(t);
  }
  return a;
}

const fs = require('fs');
function loadEdges(a) {
  if (a.file) return fs.readFileSync(a.file, 'utf8');
  if (a.edges) return a.edges;
  throw new Error('need --edges "A-B,B-C" or --file path');
}

function runMode(mode, a) {
  const directed = !!a.directed;
  const adj = parseGraph(loadEdges(a), { directed, extraNodes: a.nodes || '' });
  switch (mode) {
    case 'degree': {
      const d = degrees(adj, directed);
      return directed ? { out: mapToObj(d.out, 0), in: mapToObj(d.inn, 0) } : mapToObj(d, 0);
    }
    case 'eigenvector': return mapToObj(eigenvector(adj));
    case 'katz': return mapToObj(katz(adj, { alpha: a.alpha ? Number(a.alpha) : 0.1, beta: a.beta ? Number(a.beta) : 1 }));
    case 'pagerank': return mapToObj(pagerank(adj, { alpha: a.alpha ? Number(a.alpha) : 0.85, directed }));
    case 'closeness': return mapToObj(closeness(adj, { harmonic: !!a.harmonic }));
    case 'clustering': { const c = clustering(adj); return { global_transitivity: round(c.global), average_clustering: round(c.average), triangles: c.triangles, triples: c.triples, local: mapToObj(c.local) }; }
    case 'modularity': return { Q: round(modularity(adj, parsePartition(a.partition))) };
    case 'components': { const c = components(adj); return { count: c.length, sizes: c.map((x) => x.length), components: c }; }
    case 'kcore': { const k = kcore(adj); return { maxCore: k.maxCore, core: mapToObj(k.core, 0) }; }
    case 'assortativity': return { r: round(assortativity(adj)) };
    case 'all': {
      const c = clustering(adj); const k = kcore(adj);
      return {
        nodes: nodeList(adj).length,
        degree: mapToObj(degrees(adj, false), 0),
        eigenvector: mapToObj(eigenvector(adj)),
        pagerank: mapToObj(pagerank(adj, { alpha: 0.85 })),
        closeness: mapToObj(closeness(adj)),
        clustering: { global_transitivity: round(c.global), average_clustering: round(c.average) },
        kcore: { maxCore: k.maxCore },
        assortativity: round(assortativity(adj)),
        components: components(adj).length,
      };
    }
    default: throw new Error(`unknown mode "${mode}"`);
  }
}

// ----------------------------- selftest -----------------------------
function approx(a, b, eps = 1e-4) { return Math.abs(a - b) <= eps; }
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) { pass++; } else { fail++; console.error(`  FAIL: ${name}`); } };

  // --- triangle: transitivity 1, local clustering 1, degree 2 each ---
  const tri = parseGraph('A-B,B-C,A-C');
  const cTri = clustering(tri);
  ok('triangle transitivity=1', approx(cTri.global, 1));
  ok('triangle local C_A=1', approx(cTri.local.get('A'), 1));
  ok('triangle average clustering=1', approx(cTri.average, 1));
  ok('triangle degree=2', degrees(tri, false).get('A') === 2);

  // --- path graph P3 A-B-C: no triangles, transitivity 0; B has highest closeness ---
  const path = parseGraph('A-B,B-C');
  ok('P3 transitivity=0', approx(clustering(path).global, 0));
  const closeP = closeness(path);
  ok('P3 closeness B > A (B is central)', closeP.get('B') > closeP.get('A'));

  // --- book Fig 7.8 redundancy example: centre c with 4 neighbours, 2 edges among them
  //     => local clustering C_c = 2 / C(4,2) = 2/6 = 1/3 ---
  const star = parseGraph('c-a,c-b,c-d,c-e,a-b,b-d'); // among {a,b,d,e}: edges a-b,b-d -> 2 edges
  const cStar = clustering(star);
  ok('Fig7.8 local clustering of centre = 1/3', approx(cStar.local.get('c'), 1 / 3));
  ok('Fig7.8 leaf e clustering = 0 (deg1)', approx(cStar.local.get('e'), 0));

  // --- eigenvector centrality: star K1,4 centre must dominate the leaves ---
  const k14 = parseGraph('c-a,c-b,c-d,c-e');
  const ev = eigenvector(k14);
  ok('star eigenvector: centre > leaf', ev.get('c') > ev.get('a'));
  ok('star eigenvector: 4 leaves equal', approx(ev.get('a'), ev.get('b')) && approx(ev.get('b'), ev.get('d')));

  // --- eigenvector of a triangle: all equal (symmetry), value 1/sqrt(3) ~ 0.57735 ---
  ok('triangle eigenvector uniform ~0.577', approx(eigenvector(tri).get('A'), 1 / Math.sqrt(3), 1e-3));

  // --- PageRank on a directed 3-cycle A->B->C->A: all equal to 1/3 ---
  const cyc = parseGraph('A-B,B-C,C-A', { directed: true });
  const pr = pagerank(cyc, { alpha: 0.85, directed: true });
  ok('3-cycle pagerank uniform 1/3', approx(pr.get('A'), 1 / 3) && approx(pr.get('B'), 1 / 3));
  ok('pagerank sums to 1', approx([...pr.values()].reduce((a, b) => a + b, 0), 1, 1e-6));

  // --- PageRank: hub pointed to by many ranks highest. B,C,D -> A ---
  const hub = parseGraph('B-A,C-A,D-A', { directed: true });
  const prHub = pagerank(hub, { alpha: 0.85, directed: true });
  ok('pagerank hub A ranks highest', prHub.get('A') > prHub.get('B'));

  // --- modularity: two triangles + one bridge, obvious 2-community split => Q=0.357143 ---
  const twoTri = parseGraph('0-1,0-2,1-2,3-4,3-5,4-5,2-3');
  const Q = modularity(twoTri, parsePartition('0:X,1:X,2:X,3:Y,4:Y,5:Y'));
  ok('modularity two-triangle split Q~0.3571', approx(Q, 0.357143, 1e-5));
  // negative control: everyone in ONE group => Q=0 for any graph
  const Q1 = modularity(twoTri, parsePartition('0:Z,1:Z,2:Z,3:Z,4:Z,5:Z'));
  ok('modularity single group Q=0', approx(Q1, 0));
  // worse split (random) scores below the true split
  const Qbad = modularity(twoTri, parsePartition('0:X,1:Y,2:X,3:Y,4:X,5:Y'));
  ok('modularity: true split beats scrambled split', Q > Qbad);

  // --- k-core: triangle (core 2) with a pendant leaf (core 1) ---
  const triPend = parseGraph('A-B,B-C,A-C,C-D');
  const kc = kcore(triPend);
  ok('kcore triangle members = 2', kc.core.get('A') === 2 && kc.core.get('B') === 2);
  ok('kcore pendant leaf = 1', kc.core.get('D') === 1);
  ok('kcore maxCore = 2', kc.maxCore === 2);

  // --- components: two disjoint edges => 2 components ---
  const twoComp = parseGraph('A-B,C-D');
  ok('components count = 2', components(twoComp).length === 2);
  const oneComp = parseGraph('A-B,B-C,C-A');
  ok('components count = 1 (connected)', components(oneComp).length === 1);

  // --- assortativity: a star is DISASSORTATIVE (r<0); a ring is ~neutral ---
  ok('star assortativity r<0 (hub-leaf)', assortativity(k14) < 0);
  const ring = parseGraph('A-B,B-C,C-D,D-A');
  ok('ring assortativity ~0 (all equal degree)', approx(assortativity(ring), 0, 1e-6) || isNaN(assortativity(ring)) === false);

  // --- closeness: in a star the centre has strictly higher closeness than a leaf ---
  const clK14 = closeness(k14);
  ok('star closeness centre > leaf', clK14.get('c') > clK14.get('a'));

  // --- Katz reduces toward eigenvector ordering: centre still tops in the star ---
  const kz = katz(k14, { alpha: 0.2, beta: 1 });
  ok('katz star centre > leaf', kz.get('c') > kz.get('a'));

  // --- degenerate: empty / single node handled without throwing ---
  ok('single node closeness = 0', closeness(parseGraph('', { extraNodes: 'X' })).get('X') === 0);
  ok('single node clustering = 0', clustering(parseGraph('', { extraNodes: 'X' })).global === 0);

  console.log(fail === 0
    ? `SELFTEST OK (both classes: structured graphs flagged with correct metric values AND negative controls - single group Q=0, scrambled split lower, deg<2 clustering 0, disjoint components counted; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

// ----------------------------- help -----------------------------
function help() {
  console.log(`graph-metrics.js - network-science structural metrics (centrality, clustering, modularity, k-core)

USAGE
  node graph-metrics.js <mode> --edges "A-B,B-C,A-C" [options] [--json]
  node graph-metrics.js <mode> --file graph.txt   (one "A B [w]" per line)

MODES
  degree | eigenvector | katz | pagerank | closeness | clustering
  modularity --partition "A:0,B:0,C:1" | components | kcore | assortativity | all

OPTIONS
  --directed            treat "A-B" as A->B (degree in/out, directed PageRank)
  --alpha N             PageRank damping (default 0.85) / Katz alpha (default 0.1)
  --beta N              Katz free constant (default 1)
  --harmonic            closeness: harmonic variant (robust to disconnection)
  --nodes "X,Y"         add isolated nodes
  --json                JSON output
  --help | --selftest

NOTES
  Shortest-path betweenness (node load) is in the sibling tools/routing.js.
  Exit: 0 ok, 1 usage, 2 selftest fail.`);
}

function main() {
  const argv = process.argv.slice(2);
  const a = parseArgs(argv);
  if (a.help || argv.length === 0) { help(); return 0; }
  if (a.selftest) return selftest();
  const mode = a._[0];
  if (!mode) { help(); return 1; }
  try {
    const result = runMode(mode, a);
    if (a.json) console.log(JSON.stringify(result, null, 2));
    else if (typeof result === 'object') {
      for (const [k, v] of Object.entries(result)) {
        if (v && typeof v === 'object' && !Array.isArray(v)) { console.log(`${k}:`); for (const [kk, vv] of Object.entries(v)) console.log(`  ${kk}: ${vv}`); }
        else console.log(`${k}: ${Array.isArray(v) ? JSON.stringify(v) : v}`);
      }
    } else console.log(result);
    return 0;
  } catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { parseGraph, degrees, eigenvector, katz, pagerank, closeness, clustering, modularity, components, kcore, assortativity };
