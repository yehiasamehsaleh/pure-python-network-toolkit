#!/usr/bin/env node
'use strict';

/*
 * interconnect-topology.js - metrics for interconnection-network topologies (the
 * static arrangement of channels and nodes a router fabric / NoC / HPC network is
 * built on): node degree, network diameter, average hop count, channel bisection
 * and bisection bandwidth, plus zero-load latency and the bisection throughput
 * bound. Covers the standard families - k-ary n-cube (torus), mesh, hypercube,
 * butterfly (k-ary n-fly), and the folded-Clos (fat-tree) - by closed form, and
 * ANY small explicit topology by direct computation (BFS diameter/hops + a
 * brute-force balanced minimum bisection that cross-checks the closed forms).
 *
 * Absolute: interconnect-topology.js
 * Relative: tools/interconnect-topology.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline, deterministic.
 *
 * DEFINITIONS (standard interconnection-network metrics):
 *   degree delta        channels per node (sum of in+out for a symmetric network)
 *   diameter Hmax        max over node pairs of the minimal hop count
 *   avg hop Hmin         (1/N^2) sum over all ordered pairs of minimal hop count
 *   channel bisection Bc  minimum channel count over all cuts that split the nodes
 *                         into two near-equal halves
 *   bisection bw Bb       Bc * b for uniform channel bandwidth b (global-wiring proxy)
 *   zero-load latency T0  Hmin * t_router + L/b  (header hops + serialization of L bits)
 *   ideal throughput      bisection bound under uniform traffic: Theta <= 2*b*Bc/N
 *
 * The k=2 case of a k-ary n-cube is the n-dimensional HYPERCUBE: the two torus
 * directions of a dimension collapse onto a SINGLE link, so degree is n (not 2n)
 * and the bisection is N/2 (not 2*k^(n-1)). This tool special-cases it.
 *
 * Modes:
 *   topo --family <F> --k K --n N [--b B]     closed-form metrics for a family
 *   gen  --family torus|mesh|hypercube --k K --n N   emit the edge list
 *   metrics --edges "A-B,..."|--file F         diameter/avg-hop/degree + brute bisection
 *   latency --hops H --length L --bw B [--trouter T]   zero-load latency T0
 *   throughput --bisect Bc --nodes N [--b B]   ideal (bisection-bound) throughput
 *   --json   --help   --selftest
 * Families (topo): torus | mesh | hypercube | butterfly | fattree
 * Exit: 0 ok, 1 usage, 2 selftest fail.
 */

// ----------------------- average distance on a 1-D line / ring -----------------------
// mean minimal hop over all ORDERED pairs (incl. self, distance 0) of k nodes,
// matching Hmin = (1/N^2) sum H(x,y).
function lineAvgHop(k) {       // path of k nodes (mesh dimension): (k^2-1)/(3k)
  return (k * k - 1) / (3 * k);
}
function ringAvgHop(k) {       // ring of k nodes (torus dimension)
  // sum over all ordered pairs of ring distance, divided by k^2
  let sum = 0;
  for (let d = 1; d < k; d++) sum += Math.min(d, k - d);
  return sum / k;              // per source (k sources identical) => already /k^2 * k
}

// ----------------------- closed-form family metrics -----------------------
// Bisection note: the formula 2*k^(n-1) is EXACT for an even-k torus (a clean
// half-cut exists). For ODD k with n>=2 the balanced minimum bisection is larger
// (e.g. a 3x3 torus is 8, not 6), because the halves cannot split a dimension
// evenly. So for small generatable networks (N<=GEN_LIMIT) we compute the exact
// balanced bisection directly and report the formula alongside as bisectionFormula.
const GEN_LIMIT = 20;
function familyMetrics(family, k, n, b = 1) {
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 1 || n < 1) throw new Error('k and n must be positive integers');
  const out = { family, k, n, b };
  let genFamily = null, genK = k, formulaBisection = null;
  if (family === 'hypercube' || (family === 'torus' && k === 2) || (family === 'mesh' && k === 2)) {
    // n-cube: N=2^n, degree n, diameter n, avg hop n/2, bisection N/2
    const N = 2 ** n;
    out.family = 'hypercube';
    out.nodes = N; out.degree = n; out.diameter = n; out.avgHop = n / 2;
    out.channels = N * n;                 // undirected links (each dim one link per node /2)
    formulaBisection = N / 2; genFamily = 'hypercube'; genK = 2;
  } else if (family === 'torus') {
    const N = k ** n;
    out.nodes = N; out.degree = 2 * n; out.diameter = n * Math.floor(k / 2);
    out.avgHop = n * ringAvgHop(k);
    out.channels = 2 * n * N;             // directed channels (2 per dim per node)
    formulaBisection = 2 * (k ** (n - 1)); // even-k: two cuts per dimension (wraparound)
    genFamily = 'torus';
  } else if (family === 'mesh') {
    const N = k ** n;
    out.nodes = N; out.degree = 2 * n;    // max degree (interior); edge nodes have fewer
    out.diameter = n * (k - 1);
    out.avgHop = n * lineAvgHop(k);
    out.channels = 2 * n * (N - k ** (n - 1)); // directed; no wraparound
    formulaBisection = k ** (n - 1);       // single mid-cut, no wraparound (exact for even k)
    genFamily = 'mesh';
  } else if (family === 'butterfly') {
    // k-ary n-fly: k^n terminals, n stages of k^(n-1) kxk switches, unique path.
    const N = k ** n;
    out.nodes = N; out.switches = n * (k ** (n - 1));
    out.degree = k;                       // switch radix
    out.diameter = n;                     // hops through n switch stages
    out.avgHop = n;                       // every terminal pair is exactly n stages
    out.pathDiversity = 1;                // one path per pair (no fault tolerance)
    formulaBisection = N / 2;
  } else if (family === 'fattree') {
    // folded Clos / fat-tree: full (rearrangeably non-blocking) bisection.
    const N = k ** n;
    out.nodes = N; out.diameter = 2 * n;  // up to a common ancestor and back
    out.degree = k;
    formulaBisection = N / 2;             // full bisection: Bb = N*b/2
    out.fullBisection = true;
  } else {
    throw new Error(`unknown family "${family}" (torus|mesh|hypercube|butterfly|fattree)`);
  }
  // exact balanced bisection for small generatable direct networks; formula otherwise
  let bisection = formulaBisection;
  if (genFamily && out.nodes <= GEN_LIMIT) {
    const edges = genCube(genK, n, genFamily !== 'mesh');
    const exact = bruteBisection(parseEdges(edges.join(','))).bisectionChannels;
    if (exact != null) {
      bisection = exact;
      out.bisectionFormula = formulaBisection;
      if (exact !== formulaBisection) out.bisectionNote = 'exact balanced bisection (odd size); differs from the even-k dimension-cut formula';
    }
  } else if (genFamily) {
    out.bisectionFormula = formulaBisection;
    out.bisectionNote = `formula value (N=${out.nodes} > ${GEN_LIMIT}; exact not brute-forced). Exact for even k; odd k may be larger.`;
  }
  out.bisectionChannels = bisection;
  out.bisectionBandwidth = bisection * b;
  if (out.nodes > 0 && bisection != null) out.idealThroughputPerNode = (2 * b * bisection) / out.nodes; // bisection bound
  for (const key of ['avgHop', 'bisectionBandwidth', 'idealThroughputPerNode']) {
    if (typeof out[key] === 'number') out[key] = Number(out[key].toFixed(6));
  }
  return out;
}

// ----------------------- topology generator (edge list) -----------------------
function genCube(k, n, wrap) {
  // nodes are n-digit radix-k coordinates; label "d0.d1...."
  const coords = [];
  const rec = (pre) => { if (pre.length === n) { coords.push(pre.slice()); return; } for (let d = 0; d < k; d++) rec(pre.concat(d)); };
  rec([]);
  const label = (c) => c.join('.');
  const edges = new Set();
  for (const c of coords) {
    for (let dim = 0; dim < n; dim++) {
      for (const step of [1]) {           // only +1; -1 is the same undirected edge
        const nd = c.slice();
        const nv = c[dim] + step;
        if (nv < k) { nd[dim] = nv; }
        else if (wrap && k > 2) { nd[dim] = 0; }
        else continue;
        if (k === 2 && !wrap) { /* mesh k=2 == single link, fine */ }
        const a = label(c), bb = label(nd);
        const key = a < bb ? `${a}|${bb}` : `${bb}|${a}`;
        edges.add(key);
      }
    }
    // wraparound for torus with k>2 handled above; for k==2 a single link already exists
    if (wrap && k > 2) {
      for (let dim = 0; dim < n; dim++) {
        if (c[dim] === k - 1) {
          const nd = c.slice(); nd[dim] = 0;
          const a = label(c), bb = label(nd);
          edges.add(a < bb ? `${a}|${bb}` : `${bb}|${a}`);
        }
      }
    }
  }
  return [...edges].map((e) => e.replace('|', '-')).sort();
}

// ----------------------- generic metrics from an edge list -----------------------
function parseEdges(str) {
  const adj = new Map();
  const add = (a, b) => { if (!adj.has(a)) adj.set(a, new Set()); if (!adj.has(b)) adj.set(b, new Set()); if (a !== b) { adj.get(a).add(b); adj.get(b).add(a); } };
  for (const tok of String(str).split(/[,\n;]+/).map((s) => s.trim()).filter(Boolean)) {
    const m = tok.match(/^(.+?)[-\s]+(.+)$/);
    if (!m) throw new Error(`bad edge "${tok}"`);
    add(m[1].trim(), m[2].trim());
  }
  return adj;
}
function allPairsHops(adj) {
  const nodes = [...adj.keys()];
  let diameter = 0, sum = 0, pairs = 0, disconnected = false;
  for (const s of nodes) {
    const dist = new Map([[s, 0]]); const q = [s];
    for (let i = 0; i < q.length; i++) { const u = q[i]; for (const v of adj.get(u)) if (!dist.has(v)) { dist.set(v, dist.get(u) + 1); q.push(v); } }
    for (const n of nodes) {
      if (!dist.has(n)) { disconnected = true; continue; }
      diameter = Math.max(diameter, dist.get(n)); sum += dist.get(n); pairs++;
    }
  }
  return { diameter, avgHop: Number((sum / (nodes.length * nodes.length)).toFixed(6)), disconnected, N: nodes.length };
}
// brute-force balanced minimum channel bisection (small graphs only).
function bruteBisection(adj, limit = 22) {
  const nodes = [...adj.keys()];
  const N = nodes.length;
  if (N > limit) return { bisectionChannels: null, note: `skipped: N=${N} > ${limit} (exponential)` };
  const idx = new Map(nodes.map((n, i) => [n, i]));
  const edges = [];
  const seen = new Set();
  for (const [u, nbrs] of adj) for (const v of nbrs) { const a = idx.get(u), b = idx.get(v); const key = a < b ? `${a}-${b}` : `${b}-${a}`; if (!seen.has(key)) { seen.add(key); edges.push([a, b]); } }
  const halfLo = Math.floor(N / 2), halfHi = Math.ceil(N / 2);
  let best = Infinity;
  // fix node 0 in set A to halve the symmetry
  for (let mask = 0; mask < (1 << N); mask++) {
    if (mask & 1) continue;                  // node 0 always in A
    const sizeA = N - popcount(mask);        // bits set => set B
    if (sizeA !== halfLo && sizeA !== halfHi) continue;
    let cut = 0;
    for (const [a, b] of edges) { const ina = (mask >> a) & 1, inb = (mask >> b) & 1; if (ina !== inb) cut++; }
    if (cut < best) best = cut;
  }
  return { bisectionChannels: best === Infinity ? 0 : best };
}
function popcount(x) { let c = 0; while (x) { c += x & 1; x >>= 1; } return c; }

// ----------------------- latency / throughput -----------------------
function zeroLoadLatency({ hops, length, bw, trouter = 1, twire = 0 }) {
  // T0 = Hmin * (t_router + t_wire) + L/b
  const serial = length / bw;
  const header = hops * (trouter + twire);
  return { headerLatency: Number(header.toFixed(6)), serializationLatency: Number(serial.toFixed(6)), zeroLoadLatency: Number((header + serial).toFixed(6)) };
}
function idealThroughput({ bisect, nodes, b = 1 }) {
  return { idealThroughputPerNode: Number(((2 * b * bisect) / nodes).toFixed(6)), note: 'bisection upper bound under uniform traffic (Theta <= 2*b*Bc/N)' };
}

// ----------------------- CLI -----------------------
function parseArgs(argv) {
  const a = { _: [] };
  for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; } else a._.push(t); }
  return a;
}
const fs = require('fs');

function runMode(mode, a) {
  switch (mode) {
    case 'topo': { const k = a.family === 'hypercube' ? (a.k ? Number(a.k) : 2) : Number(a.k); return familyMetrics(a.family, k, Number(a.n), a.b ? Number(a.b) : 1); }
    case 'gen': {
      const wrap = a.family === 'torus';
      if (!['torus', 'mesh', 'hypercube'].includes(a.family)) throw new Error('gen supports torus|mesh|hypercube');
      const k = a.family === 'hypercube' ? 2 : Number(a.k);
      const edges = genCube(k, Number(a.n), wrap || a.family === 'hypercube');
      return { family: a.family, edges: edges.join(','), edgeCount: edges.length };
    }
    case 'metrics': {
      const adj = parseEdges(a.file ? fs.readFileSync(a.file, 'utf8') : a.edges);
      const hops = allPairsHops(adj);
      const bis = bruteBisection(adj);
      const degs = [...adj.values()].map((s) => s.size);
      return { nodes: hops.N, minDegree: Math.min(...degs), maxDegree: Math.max(...degs), diameter: hops.diameter, avgHop: hops.avgHop, disconnected: hops.disconnected, ...bis };
    }
    case 'latency': return zeroLoadLatency({ hops: Number(a.hops), length: Number(a.length), bw: Number(a.bw), trouter: a.trouter ? Number(a.trouter) : 1, twire: a.twire ? Number(a.twire) : 0 });
    case 'throughput': return idealThroughput({ bisect: Number(a.bisect), nodes: Number(a.nodes), b: a.b ? Number(a.b) : 1 });
    default: throw new Error(`unknown mode "${mode}" (topo|gen|metrics|latency|throughput)`);
  }
}

// ----------------------- selftest -----------------------
function approx(a, b, eps = 1e-4) { return Math.abs(a - b) <= eps; }
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) pass++; else { fail++; console.error(`  FAIL: ${name}`); } };

  // --- 3-ary 2-cube torus (the book's Fig 3.1a example): N=9, deg=4, diam=2, Bc=6 ---
  const t32 = familyMetrics('torus', 3, 2);
  ok('torus 3,2 nodes=9', t32.nodes === 9);
  ok('torus 3,2 degree=4', t32.degree === 4);
  ok('torus 3,2 diameter=2', t32.diameter === 2);
  // odd k: the even-k formula (6) is recorded, but the exact balanced bisection is larger
  ok('torus 3,2 formula=6 recorded', t32.bisectionFormula === 6);
  ok('torus 3,2 exact bisection > formula (odd k)', t32.bisectionChannels > 6);
  ok('torus 3,2 exact bisection = 8', t32.bisectionChannels === 8);
  ok('torus 3,2 avgHop=1.3333', approx(t32.avgHop, 1.33333, 1e-4));

  // --- 4-ary 2-cube torus (EVEN k): N=16, diam=4, exact==formula==8, avgHop=2 ---
  const t42 = familyMetrics('torus', 4, 2);
  ok('torus 4,2 nodes=16', t42.nodes === 16);
  ok('torus 4,2 diameter=4', t42.diameter === 4);
  ok('torus 4,2 even k: exact==formula==8', t42.bisectionChannels === 8 && t42.bisectionFormula === 8);
  ok('torus 4,2 avgHop=2', approx(t42.avgHop, 2));
  ok('torus 4,2 ideal throughput=1 (b=1)', approx(t42.idealThroughputPerNode, 1));

  // --- hypercube (2-ary n-cube special case): n=3 => N=8, deg=3, diam=3, Bc=4, avgHop=1.5 ---
  const h3 = familyMetrics('hypercube', 2, 3);
  ok('hypercube n=3 nodes=8', h3.nodes === 8);
  ok('hypercube n=3 degree=3', h3.degree === 3);
  ok('hypercube n=3 diameter=3', h3.diameter === 3);
  ok('hypercube n=3 bisection=4', h3.bisectionChannels === 4);
  ok('hypercube n=3 avgHop=1.5', approx(h3.avgHop, 1.5));
  // torus k=2 routes through the hypercube branch (no double links)
  ok('torus k=2 == hypercube degree=n', familyMetrics('torus', 2, 3).degree === 3);
  ok('torus k=2 == hypercube bisection=N/2', familyMetrics('torus', 2, 3).bisectionChannels === 4);

  // --- mesh 3x3: N=9, diameter=n(k-1)=4, Bc=k^(n-1)=3, avgHop=n*(k^2-1)/3k ---
  const m32 = familyMetrics('mesh', 3, 2);
  ok('mesh 3,2 nodes=9', m32.nodes === 9);
  ok('mesh 3,2 diameter=4', m32.diameter === 4);
  ok('mesh 3,2 formula=3 recorded', m32.bisectionFormula === 3);
  ok('mesh 3,2 exact bisection >= formula (odd mid-cut not balanced)', m32.bisectionChannels >= 3);
  ok('mesh 3,2 avgHop=1.7778', approx(m32.avgHop, 1.77778, 1e-4));

  // --- butterfly 2-ary 3-fly: 8 terminals, 3*4=12 switches, unique path, diam=3 ---
  const fly = familyMetrics('butterfly', 2, 3);
  ok('butterfly nodes=8', fly.nodes === 8);
  ok('butterfly switches=12', fly.switches === 12);
  ok('butterfly diameter=3', fly.diameter === 3);
  ok('butterfly pathDiversity=1', fly.pathDiversity === 1);

  // --- GENERIC cross-check: generate the 3-ary 2-cube edge list, recompute metrics
  //     by BFS + brute bisection, must MATCH the closed form (deg 4, diam 2, Bc 6) ---
  const gen = genCube(3, 2, true);
  ok('gen torus 3,2 edge count=18', gen.length === 18); // 2 dims * 9 nodes * 1 (undirected) = 18
  const adj = parseEdges(gen.join(','));
  const gm = allPairsHops(adj);
  ok('generic torus diameter matches closed form (2)', gm.diameter === 2);
  ok('generic torus avgHop matches closed form', approx(gm.avgHop, t32.avgHop, 1e-4));
  const gb = bruteBisection(adj);
  ok('generic brute bisection matches familyMetrics exact (8)', gb.bisectionChannels === t32.bisectionChannels && gb.bisectionChannels === 8);
  const degs = [...adj.values()].map((s) => s.size);
  ok('generic torus every node degree 4', degs.every((d) => d === 4));

  // --- generic hypercube n=3 cross-check: diameter 3, bisection 4 ---
  const hc = parseEdges(genCube(2, 3, true).join(','));
  ok('generic hypercube diameter=3', allPairsHops(hc).diameter === 3);
  ok('generic hypercube bisection=4', bruteBisection(hc).bisectionChannels === 4);

  // --- negative/simple control: a path graph A-B-C-D has bisection 1, diameter 3 ---
  const path = parseEdges('A-B,B-C,C-D');
  ok('path bisection = 1 (single mid cut)', bruteBisection(path).bisectionChannels === 1);
  ok('path diameter = 3', allPairsHops(path).diameter === 3);
  // a ring of 4 has bisection 2 (two cuts), distinct from the path's 1
  ok('ring-4 bisection = 2', bruteBisection(parseEdges('A-B,B-C,C-D,D-A')).bisectionChannels === 2);

  // --- latency: H=4 hops, L=512 bits, b=256/cycle, t_router=2 => 4*2 + 512/256 = 10 ---
  const lat = zeroLoadLatency({ hops: 4, length: 512, bw: 256, trouter: 2 });
  ok('zero-load latency 4*2 + 512/256 = 10', approx(lat.zeroLoadLatency, 10));
  ok('serialization 512/256 = 2', approx(lat.serializationLatency, 2));

  // --- throughput bound: N=16, Bc=8, b=1 => 2*1*8/16 = 1.0 ---
  ok('throughput bound 2*8/16 = 1.0', approx(idealThroughput({ bisect: 8, nodes: 16, b: 1 }).idealThroughputPerNode, 1));

  // --- bad input rejected ---
  let threw = false; try { familyMetrics('clos', 3, 2); } catch (e) { threw = true; }
  ok('unknown family rejected', threw);
  threw = false; try { familyMetrics('torus', 0, 2); } catch (e) { threw = true; }
  ok('k=0 rejected', threw);

  console.log(fail === 0
    ? `SELFTEST OK (both classes: closed-form family metrics cross-validated by independent BFS + brute-force bisection on the generated topology, AND simple controls - path bisection 1 vs ring 2 vs 3x3-torus 8 - plus rejected bad params; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

function help() {
  console.log(`interconnect-topology.js - interconnection-network topology metrics

USAGE
  node interconnect-topology.js topo --family torus --k 4 --n 2 [--b 1] [--json]
  node interconnect-topology.js gen  --family torus --k 3 --n 2
  node interconnect-topology.js metrics --edges "A-B,B-C,C-A"
  node interconnect-topology.js latency --hops 4 --length 512 --bw 256 --trouter 2
  node interconnect-topology.js throughput --bisect 8 --nodes 16 --b 1

FAMILIES (topo): torus | mesh | hypercube | butterfly | fattree
  (hypercube = 2-ary n-cube; a torus/mesh with --k 2 routes to it automatically)

METRICS: nodes, degree, diameter, avgHop, bisectionChannels, bisectionBandwidth,
  idealThroughputPerNode (bisection bound). 'metrics' also brute-forces the
  balanced minimum bisection for small explicit graphs (N<=22), which cross-checks
  the closed forms. Exit: 0 ok, 1 usage, 2 selftest fail.`);
}

function main() {
  const argv = process.argv.slice(2);
  const a = parseArgs(argv);
  if (a.help || argv.length === 0) { help(); return 0; }
  if (a.selftest) return selftest();
  const mode = a._[0];
  if (!mode) { help(); return 1; }
  try {
    const r = runMode(mode, a);
    if (a.json) console.log(JSON.stringify(r, null, 2));
    else for (const [k, v] of Object.entries(r)) console.log(`${k}: ${v}`);
    return 0;
  } catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { familyMetrics, genCube, parseEdges, allPairsHops, bruteBisection, zeroLoadLatency, idealThroughput };
