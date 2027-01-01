#!/usr/bin/env node
/**
 * graph-traverse.js - Successor-function graph traversal + reachability (BFS/DFS/topological order).
 *
 * WHAT: Traversal and reachability over a graph expressed as a SUCCESSOR FUNCTION
 *       successors(node) -> [nodes], the successor-function traversal model:
 *         forGraph(succ)  lazy traversal that visits each reachable node AT MOST ONCE
 *                         (keeps a visited set); terminates on cyclic/infinite graphs.
 *         forTree(succ)   lazy traversal with NO visited set (cheaper, no equals/hashCode);
 *                         a node reachable by >1 path is emitted more than once, and a
 *                         cyclic graph never terminates, so pull it with a limit.
 *       Each exposes three orders, each from ONE root or a SET of roots (a multi-root
 *       traversal behaves as if an extra root pointed at every start node, in order):
 *         breadthFirst         depth 0 nodes, then depth 1, ...
 *         depthFirstPreOrder   each node when first visited
 *         depthFirstPostOrder  each node when visited for the last time
 *       Plus the query helpers over an adjacency graph (directed OR undirected):
 *         hasCycle(g)                 any non-empty cycle, INCLUDING a self-loop; an
 *                                     undirected A-B is not a cycle (no edge reuse), a
 *                                     directed A->B->A is.
 *         transitiveClosure(g, strat) reachability supergraph; strat ADD_SELF_LOOPS_ALWAYS
 *                                     adds a self-loop to every node, ADD_SELF_LOOPS_FOR_CYCLES
 *                                     only to a node incident to a cycle.
 *         reachableNodes(g, node)     the set reachable from node, INCLUDING node itself.
 *
 * WHY: graph-paths.js (BFS/DFS/Dijkstra/A-star/Bellman-Ford/bipartite/SCC) covers single-source
 *      shortest paths and a whole-graph DFS, but its cycle flag fires for DIRECTED graphs only
 *      and it has no successor-function traversal, no pre/post-order-from-a-root sequence, no
 *      multi-root / tree-vs-graph distinction, no transitive closure and no reachable-set query.
 *      Those are the genuinely-missing pieces this tool adds; it does not re-implement paths.
 *
 * WHERE: tools/graph-traverse.js
 *        graph-traverse.js
 *
 * VALIDATE: node graph-traverse.js --selftest   (both-class known answers lifted from
 *           the reference test suite; exit 0 on pass, 1 on fail)
 *
 * Dependency-free (Node stdlib). Deterministic. Nodes may be any string/number.
 * CLI examples:
 *   node graph-traverse.js bfs       --succ '{"a":["b","c"],"b":["d"],"c":["d"],"d":[]}' --roots '["a"]'
 *   node graph-traverse.js preorder  --succ '{"a":["b","c"],"b":["d"],"c":["d"],"d":[]}' --roots '["a"]'
 *   node graph-traverse.js postorder --succ '{"a":["b","c"],"b":["d"],"c":["d"],"d":[]}' --roots '["a"]' --tree
 *   node graph-traverse.js hascycle  --edges '[["1","2"],["2","3"],["1","3"]]' --directed
 *   node graph-traverse.js closure   --edges '[["1","2"],["2","3"]]' --directed --strategy always
 *   node graph-traverse.js reachable --edges '[["a","b"],["a","c"],["b","d"],["c","d"]]' --directed --node a
 */
'use strict';

// Sentinels that cannot collide with any string/number graph node.
const NONE = Symbol('none'); // visitNext: top iterator exhausted this step
const END = Symbol('end'); // computeNext: traversal finished

// A minimal array-backed iterator (matches Java Iterator.hasNext/next).
function iter(arr) {
  let i = 0;
  return { hasNext: () => i < arr.length, next: () => arr[i++] };
}

/**
 * Build a traversal object over a successor function `succ(node) -> iterable of nodes`.
 * mode: 'graph' keeps a visited set (each node at most once); 'tree' does not.
 * All three traversals return a lazy generator, so an infinite graph is pulled with a limit.
 */
function makeTraverser(succ, mode) {
  const successorsOf = (node) => [...succ(node)];

  // visitNext over a horizon (deque of iterators). Returns the next unvisited node,
  // or NONE when the top iterator is exhausted (and removes it). Mirrors the reference traversal implementation.
  function makeVisitNext() {
    const visited = new Set();
    return function visitNext(horizon) {
      const top = horizon[0];
      if (mode === 'graph') {
        while (top.hasNext()) {
          const element = top.next();
          if (!visited.has(element)) {
            visited.add(element);
            return element;
          }
        }
        horizon.shift();
        return NONE;
      }
      // tree mode: no dedup
      if (top.hasNext()) return top.next();
      horizon.shift();
      return NONE;
    };
  }

  // Shared top-down driver: FRONT insertion = pre-order, BACK insertion = breadth-first.
  function* topDown(roots, insert /* 'front' | 'back' */) {
    const visitNext = makeVisitNext();
    const horizon = [iter(roots)];
    while (horizon.length) {
      const next = visitNext(horizon);
      if (next !== NONE) {
        const succs = iter(successorsOf(next));
        if (succs.hasNext()) {
          if (insert === 'front') horizon.unshift(succs);
          else horizon.push(succs);
        }
        yield next;
      }
    }
  }

  function* postOrder(roots) {
    const visitNext = makeVisitNext();
    const ancestorStack = [];
    const horizon = [iter(roots)];
    const computeNext = () => {
      for (let next = visitNext(horizon); next !== NONE; next = visitNext(horizon)) {
        const succs = iter(successorsOf(next));
        if (!succs.hasNext()) return next; // leaf: emit immediately
        horizon.unshift(succs); // addFirst
        ancestorStack.push(next);
      }
      if (ancestorStack.length) return ancestorStack.pop();
      return END;
    };
    for (;;) {
      const v = computeNext();
      if (v === END) return;
      yield v;
    }
  }

  // validate(): touch each root's successors so a root absent from the graph throws,
  // matching the IllegalArgumentException the reference implementation raises on an unknown start node.
  const validate = (roots) => {
    for (const r of roots) successorsOf(r);
    return roots;
  };

  return {
    breadthFirst: (roots) => topDown(validate(asRoots(roots)), 'back'),
    depthFirstPreOrder: (roots) => topDown(validate(asRoots(roots)), 'front'),
    depthFirstPostOrder: (roots) => postOrder(validate(asRoots(roots))),
  };
}

function asRoots(roots) {
  return Array.isArray(roots) ? roots.slice() : [roots];
}

function forGraph(succ) {
  return makeTraverser(succ, 'graph');
}
function forTree(succ) {
  return makeTraverser(succ, 'tree');
}

// Pull up to `limit` items from a generator (Infinity = all).
function take(gen, limit = Infinity) {
  const out = [];
  for (const x of gen) {
    out.push(x);
    if (out.length >= limit) break;
  }
  return out;
}

/* ------------------------------------------------------------------ *
 * Adjacency graph for the query helpers (directed/undirected).
 * The graph model has no parallel edges; a self-loop is one edge.
 * ------------------------------------------------------------------ */
class AdjGraph {
  constructor(directed) {
    this.directed = directed;
    this.adj = new Map(); // node -> array of successors (insertion order, deduped)
    this.edgeKeys = new Set();
  }
  addNode(n) {
    if (!this.adj.has(n)) this.adj.set(n, []);
  }
  addEdge(u, v) {
    this.addNode(u);
    this.addNode(v);
    const ek = this.directed ? `${u}\u0000${v}` : [`${u}`, `${v}`].sort().join('\u0000');
    if (this.edgeKeys.has(ek)) return; // dedup parallel edges
    this.edgeKeys.add(ek);
    this.adj.get(u).push(v);
    if (!this.directed && u !== v) this.adj.get(v).push(u);
  }
  successors(n) {
    if (!this.adj.has(n)) throw new Error(`Node ${n} is not an element of this graph`);
    return this.adj.get(n);
  }
  nodes() {
    return [...this.adj.keys()];
  }
  edgeCount() {
    return this.edgeKeys.size;
  }
  static fromEdges(edges, directed, extraNodes = []) {
    const g = new AdjGraph(directed);
    for (const n of extraNodes) g.addNode(n);
    for (const e of edges) g.addEdge(e[0], e[1]);
    return g;
  }
}

// hasCycle: any non-empty cycle incl. self-loop; undirected needs no-edge-reuse.
function hasCycle(graph) {
  if (graph.edgeCount() === 0) return false; // edge-free is acyclic
  if (!graph.directed && graph.edgeCount() >= graph.nodes().length) {
    return true; // undirected simple graph with >= n edges must contain a cycle
  }
  const state = new Map(); // node -> 'pending' | 'complete'
  for (const node of graph.nodes()) {
    if (subgraphHasCycle(graph, state, node, null)) return true;
  }
  return false;
}
function subgraphHasCycle(graph, state, node, previous) {
  const s = state.get(node);
  if (s === 'complete') return false;
  if (s === 'pending') return true;
  state.set(node, 'pending');
  for (const next of graph.successors(node)) {
    if (
      canTraverseWithoutReusingEdge(graph, next, previous) &&
      subgraphHasCycle(graph, state, next, node)
    ) {
      return true;
    }
  }
  state.set(node, 'complete');
  return false;
}
function canTraverseWithoutReusingEdge(graph, next, previous) {
  // Directed: a cycle is always found before an edge is reused. Undirected: do not
  // backtrack over the single edge we just arrived on (A->B then B->A is not a cycle).
  if (graph.directed || previous === null || `${previous}` !== `${next}`) return true;
  return false;
}

// reachableNodes: BFS-order set reachable from `node`, including `node`.
function reachableNodes(graph, node) {
  if (!graph.adj.has(node)) throw new Error(`Node ${node} is not an element of this graph`);
  return take(forGraph((n) => graph.successors(n)).breadthFirst(node));
}

// transitiveClosure: for each node, edges to every reachable node.
// strategy: 'always' (self-loop on every node) | 'cycles' (self-loop only via a cycle).
function transitiveClosure(graph, strategy = 'always') {
  const succ = (n) => graph.successors(n);
  const closure = new Map();
  for (const node of graph.nodes()) {
    if (!closure.has(node)) closure.set(node, new Set());
    let reach;
    if (strategy === 'always') {
      reach = take(forGraph(succ).breadthFirst(node)); // includes node
    } else {
      reach = take(forGraph(succ).breadthFirst(graph.successors(node))); // node only via a cycle
    }
    for (const r of reach) {
      closure.get(node).add(r);
      if (!graph.directed) {
        if (!closure.has(r)) closure.set(r, new Set());
        closure.get(r).add(node); // undirected closure is symmetric
      }
    }
  }
  // Normalize to a plain object {node: sorted[targets]} for deterministic comparison/output.
  const out = {};
  for (const n of graph.nodes()) {
    out[n] = [...(closure.get(n) || new Set())].sort();
  }
  return out;
}

/* ------------------------------------------------------------------ *
 * Selftest - both-class known answers lifted verbatim from the reference test suite.
 * ------------------------------------------------------------------ */
// Build a successor function from char-pair edges, as the reference createGraph does: successors
// are returned in natural (sorted) order; undirected adds both directions.
function charGraph(directed, edges) {
  const m = new Map();
  const ensure = (n) => {
    if (!m.has(n)) m.set(n, new Set());
  };
  for (const e of edges) {
    const a = e[0];
    const b = e[1];
    ensure(a);
    ensure(b);
    m.get(a).add(b);
    if (!directed) m.get(b).add(a);
  }
  return (node) => {
    if (!m.has(node)) throw new Error(`Node ${node} is not an element of this graph`);
    return [...m.get(node)].sort();
  };
}
function str(gen, limit) {
  return take(gen, limit).join('');
}

function selftest() {
  let ok = true;
  const out = [];
  const chk = (name, cond) => {
    out.push((cond ? '  [OK] ' : '  [FAIL] ') + name);
    if (!cond) ok = false;
  };

  // ---- forGraph known char graphs (reference test suite) ----
  // JAVADOC_GRAPH undirected: ba ad be ac ec cf
  const JAVADOC = charGraph(false, ['ba', 'ad', 'be', 'ac', 'ec', 'cf']);
  chk('forGraph BFS JAVADOC from a = abcdef', str(forGraph(JAVADOC).breadthFirst('a')) === 'abcdef');
  chk(
    'forGraph preOrder JAVADOC from a = abecfd',
    str(forGraph(JAVADOC).depthFirstPreOrder('a')) === 'abecfd'
  );
  chk(
    'forGraph postOrder JAVADOC from a = fcebda',
    str(forGraph(JAVADOC).depthFirstPostOrder('a')) === 'fcebda'
  );
  // pre-order and post-order MUST differ (and match their known sequences)
  chk(
    'preOrder != postOrder (abecfd vs fcebda)',
    str(forGraph(JAVADOC).depthFirstPreOrder('a')) !== str(forGraph(JAVADOC).depthFirstPostOrder('a'))
  );
  // multi-root BFS: equivalent to an extra root over {b,f}
  chk(
    'forGraph BFS JAVADOC from [b,f] = bfaecd',
    str(forGraph(JAVADOC).breadthFirst(['b', 'f'])) === 'bfaecd'
  );
  chk(
    'forGraph postOrder JAVADOC from [b,f] = efcdab',
    str(forGraph(JAVADOC).depthFirstPostOrder(['b', 'f'])) === 'efcdab'
  );

  // DIAMOND_GRAPH directed: ab ac bd cd
  const DIAMOND = charGraph(true, ['ab', 'ac', 'bd', 'cd']);
  chk('forGraph BFS DIAMOND from a = abcd', str(forGraph(DIAMOND).breadthFirst('a')) === 'abcd');
  chk(
    'forGraph preOrder DIAMOND from a = abdc',
    str(forGraph(DIAMOND).depthFirstPreOrder('a')) === 'abdc'
  );
  chk(
    'forGraph postOrder DIAMOND from a = dbca',
    str(forGraph(DIAMOND).depthFirstPostOrder('a')) === 'dbca'
  );

  // MULTI_GRAPH directed with self-loops: aa dd ab ac ca cd bd (dedup-safe BFS)
  const MULTI = charGraph(true, ['aa', 'dd', 'ab', 'ac', 'ca', 'cd', 'bd']);
  chk('forGraph BFS MULTI from c = cadb', str(forGraph(MULTI).breadthFirst('c')) === 'cadb');
  chk(
    'forGraph preOrder MULTI from c = cabd',
    str(forGraph(MULTI).depthFirstPreOrder('c')) === 'cabd'
  );

  // CYCLE_GRAPH directed: ab bc cd da (traversal must terminate despite the cycle)
  const CYCLE = charGraph(true, ['ab', 'bc', 'cd', 'da']);
  chk('forGraph BFS CYCLE from a = abcd (terminates)', str(forGraph(CYCLE).breadthFirst('a')) === 'abcd');
  chk(
    'forGraph postOrder CYCLE from a = dcba',
    str(forGraph(CYCLE).depthFirstPostOrder('a')) === 'dcba'
  );

  // TREE directed: hd he hg da db dc gf
  const TREE = charGraph(true, ['hd', 'he', 'hg', 'da', 'db', 'dc', 'gf']);
  chk('forGraph BFS TREE from h = hdegabcf', str(forGraph(TREE).breadthFirst('h')) === 'hdegabcf');
  chk(
    'forGraph preOrder TREE from h = hdabcegf',
    str(forGraph(TREE).depthFirstPreOrder('h')) === 'hdabcegf'
  );
  chk(
    'forGraph postOrder TREE from h = abcdefgh',
    str(forGraph(TREE).depthFirstPostOrder('h')) === 'abcdefgh'
  );

  // ---- forTree vs forGraph (dedup contrast, reference test suite *_infinite) ----
  // fixedSuccessors returning [1,2,3] for every node (a finite-fanout infinite graph)
  const fixed123 = () => [1, 2, 3];
  chk(
    'forGraph BFS fixed[1,2,3] from 0 limit 4 = 0,1,2,3 (dedup terminates)',
    take(forGraph(fixed123).breadthFirst(0), 4).join(',') === '0,1,2,3'
  );
  chk(
    'forTree BFS fixed[1,2,3] from 0 limit 8 = 0,1,2,3,1,2,3,1 (no dedup)',
    take(forTree(fixed123).breadthFirst(0), 8).join(',') === '0,1,2,3,1,2,3,1'
  );
  // tree pre-order on the same infinite graph goes down the first branch forever
  chk(
    'forTree preOrder fixed[1,2,3] from 0 limit 3 = 0,1,1',
    take(forTree(fixed123).depthFirstPreOrder(0), 3).join(',') === '0,1,1'
  );
  // forTree over a graph-shaped CYCLIC input still terminates where it is acyclic from the root
  // CYCLIC_GRAPH_CONTAINING_TREE directed: ab bc bd ed ef fe ; valid forTree input from a
  const CYC_TREE = charGraph(true, ['ab', 'bc', 'bd', 'ed', 'ef', 'fe']);
  chk('forTree BFS cyclic-containing-tree from a = abcd', str(forTree(CYC_TREE).breadthFirst('a')) === 'abcd');
  chk(
    'forTree postOrder cyclic-containing-tree from a = cdba',
    str(forTree(CYC_TREE).depthFirstPostOrder('a')) === 'cdba'
  );

  // validate(): a root absent from the graph throws (IllegalArgumentException analog)
  let threw = false;
  try {
    take(forGraph(DIAMOND).breadthFirst('z'));
  } catch (e) {
    threw = true;
  }
  chk('forGraph traversal from an absent root throws', threw);

  // ---- hasCycle both-class (reference test suite), directed AND undirected ----
  const hc = (edges, directed, extra = []) => hasCycle(AdjGraph.fromEdges(edges, directed, extra));
  // empty graph
  chk('hasCycle empty directed = false', hc([], true) === false);
  chk('hasCycle empty undirected = false', hc([], false) === false);
  // isolated nodes only
  chk('hasCycle isolated nodes directed = false', hc([], true, ['1', '2']) === false);
  chk('hasCycle isolated nodes undirected = false', hc([], false, ['1', '2']) === false);
  // one edge: acyclic both
  chk('hasCycle one edge directed = false', hc([['1', '2']], true) === false);
  chk('hasCycle one edge undirected = false', hc([['1', '2']], false) === false);
  // self-loop: cyclic in BOTH
  chk('hasCycle self-loop directed = true', hc([['1', '1']], true) === true);
  chk('hasCycle self-loop undirected = true', hc([['1', '1']], false) === true);
  // two cyclic directed edges 1<->2 : directed true, undirected false (same edge, no reuse)
  chk('hasCycle 1->2,2->1 directed = true', hc([['1', '2'], ['2', '1']], true) === true);
  chk('hasCycle 1-2,2-1 undirected = false (no edge reuse)', hc([['1', '2'], ['2', '1']], false) === false);
  // triangle edges 1-2,2-3,1-3 : directed acyclic, undirected cyclic
  chk('hasCycle triangle directed = false', hc([['1', '2'], ['2', '3'], ['1', '3']], true) === false);
  chk('hasCycle triangle undirected = true', hc([['1', '2'], ['2', '3'], ['1', '3']], false) === true);
  // triangle + isolated node (defeats the undirected >=n shortcut, exercises the DFS)
  chk(
    'hasCycle triangle+isolated undirected = true (via DFS not shortcut)',
    hc([['1', '2'], ['2', '3'], ['1', '3']], false, ['4']) === true
  );
  chk(
    'hasCycle triangle+isolated directed = false',
    hc([['1', '2'], ['2', '3'], ['1', '3']], true, ['4']) === false
  );
  // directed 3-cycle
  chk('hasCycle 1->2->3->1 directed = true', hc([['1', '2'], ['2', '3'], ['3', '1']], true) === true);
  // disconnected cyclic (1<->2 directed, node 3): directed true, undirected false
  chk(
    'hasCycle disconnected 1<->2 directed = true',
    hc([['1', '2'], ['2', '1']], true, ['3']) === true
  );
  chk(
    'hasCycle disconnected 1-2 undirected = false',
    hc([['1', '2'], ['2', '1']], false, ['3']) === false
  );
  // deep path (acyclic) vs deep cycle - also checks no stack blowup on a long chain
  const longPath = [];
  for (let i = 0; i < 2000; i++) longPath.push([`${i}`, `${i + 1}`]);
  chk('hasCycle deep path directed = false', hc(longPath, true) === false);
  const longCycle = longPath.slice();
  longCycle.push(['2000', '0']);
  chk('hasCycle deep cycle directed = true', hc(longCycle, true) === true);

  // ---- reachableNodes (includes the node itself) ----
  const diamondG = AdjGraph.fromEdges([['a', 'b'], ['a', 'c'], ['b', 'd'], ['c', 'd']], true);
  chk(
    'reachableNodes(diamond, a) = {a,b,c,d}',
    reachableNodes(diamondG, 'a').sort().join('') === 'abcd'
  );
  chk('reachableNodes(diamond, b) = {b,d}', reachableNodes(diamondG, 'b').sort().join('') === 'bd');
  chk('reachableNodes(diamond, d) = {d}', reachableNodes(diamondG, 'd').sort().join('') === 'd');
  // negative control: a disconnected node reaches only itself
  const discon = AdjGraph.fromEdges([['a', 'b']], true, ['z']);
  chk('reachableNodes disconnected node z = {z} only', reachableNodes(discon, 'z').join('') === 'z');

  // ---- transitiveClosure vs hand-computed reachability (reference test suite) ----
  // directed: 1->2, 1->3, 2->3 (+ isolated 4)
  const dg = AdjGraph.fromEdges([['1', '2'], ['1', '3'], ['2', '3']], true, ['4']);
  const tcAlways = transitiveClosure(dg, 'always');
  chk(
    'TC always directed: 1 -> {1,2,3}',
    tcAlways['1'].join(',') === '1,2,3'
  );
  chk('TC always directed: 2 -> {2,3}', tcAlways['2'].join(',') === '2,3');
  chk('TC always directed: 3 -> {3}', tcAlways['3'].join(',') === '3');
  chk('TC always directed: 4 -> {4} (isolated self-loop)', tcAlways['4'].join(',') === '4');
  const tcCycles = transitiveClosure(dg, 'cycles');
  chk('TC cycles directed: 1 -> {2,3} (no self-loop)', tcCycles['1'].join(',') === '2,3');
  chk('TC cycles directed: 2 -> {3}', tcCycles['2'].join(',') === '3');
  chk('TC cycles directed: 3 -> {} (no self-loop, no out)', tcCycles['3'].join(',') === '');
  chk('TC cycles directed: 4 -> {} (isolated, no self-loop)', tcCycles['4'].join(',') === '');
  // directed path 1->2->3->4 : closure reaches everything downstream
  const path = AdjGraph.fromEdges([['1', '2'], ['2', '3'], ['3', '4']], true);
  const tcPath = transitiveClosure(path, 'always');
  chk('TC always path: 1 -> {1,2,3,4}', tcPath['1'].join(',') === '1,2,3,4');
  chk('TC always path: 2 -> {2,3,4}', tcPath['2'].join(',') === '2,3,4');
  chk('TC always path: 4 -> {4}', tcPath['4'].join(',') === '4');
  // directed cycle 1->2->3->4->1 with FOR_CYCLES: every node reaches every node incl. self
  const cyc = AdjGraph.fromEdges([['1', '2'], ['2', '3'], ['3', '4'], ['4', '1']], true);
  const tcCyc = transitiveClosure(cyc, 'cycles');
  chk('TC cycles on directed cycle: 1 -> {1,2,3,4}', tcCyc['1'].join(',') === '1,2,3,4');
  chk('TC cycles on directed cycle: 3 -> {1,2,3,4}', tcCyc['3'].join(',') === '1,2,3,4');
  // undirected triangle + isolated 4, FOR_CYCLES: 1,2,3 get self-loop (incident to a cycle), 4 does not
  const utri = AdjGraph.fromEdges([['1', '2'], ['1', '3'], ['2', '3']], false, ['4']);
  const tcUtri = transitiveClosure(utri, 'cycles');
  chk('TC cycles undirected triangle: 1 -> {1,2,3}', tcUtri['1'].join(',') === '1,2,3');
  chk('TC cycles undirected triangle: 4 -> {} (isolated, no self-loop)', tcUtri['4'].join(',') === '');

  console.log(out.join('\n'));
  console.log(ok ? 'SELFTEST OK' : 'SELFTEST FAILED');
  process.exit(ok ? 0 : 1);
}

/* ------------------------------------------------------------------ *
 * CLI
 * ------------------------------------------------------------------ */
function usage() {
  console.log(`graph-traverse.js - successor-function traversal + reachability

Commands:
  bfs|preorder|postorder --succ <JSON {node:[succ,...]}> --roots <JSON [..]> [--tree] [--limit N]
  hascycle   --edges <JSON [[u,v],...]> [--directed]
  closure    --edges <JSON> [--directed] [--strategy always|cycles]
  reachable  --edges <JSON> [--directed] --node X
  --selftest
  --help

Notes:
  --tree selects forTree (no visited set; use --limit on cyclic/infinite graphs).
  Default (no --tree) is forGraph (each reachable node visited at most once).`);
}

function arg(flag, d) {
  const i = process.argv.indexOf(flag);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : d;
}

function runTraversal(cmd) {
  const succMap = JSON.parse(arg('--succ', '{}'));
  const roots = JSON.parse(arg('--roots', '[]'));
  const tree = process.argv.includes('--tree');
  const limitRaw = arg('--limit');
  const limit = limitRaw === undefined ? Infinity : Number(limitRaw);
  const succ = (n) => {
    if (!Object.prototype.hasOwnProperty.call(succMap, n)) {
      throw new Error(`Node ${n} is not an element of this graph`);
    }
    return succMap[n];
  };
  const t = tree ? forTree(succ) : forGraph(succ);
  let gen;
  if (cmd === 'bfs') gen = t.breadthFirst(roots);
  else if (cmd === 'preorder') gen = t.depthFirstPreOrder(roots);
  else gen = t.depthFirstPostOrder(roots);
  console.log(JSON.stringify(take(gen, limit)));
}

function main() {
  const a = process.argv.slice(2);
  if (a.includes('--selftest')) return selftest();
  if (a.length === 0 || a.includes('--help')) return usage();
  const cmd = a[0];
  const directed = a.includes('--directed');
  if (cmd === 'bfs' || cmd === 'preorder' || cmd === 'postorder') return runTraversal(cmd);
  if (cmd === 'hascycle') {
    const edges = JSON.parse(arg('--edges', '[]'));
    console.log(JSON.stringify({ hasCycle: hasCycle(AdjGraph.fromEdges(edges, directed)) }));
    return;
  }
  if (cmd === 'closure') {
    const edges = JSON.parse(arg('--edges', '[]'));
    const strategy = arg('--strategy', 'always');
    console.log(JSON.stringify(transitiveClosure(AdjGraph.fromEdges(edges, directed), strategy)));
    return;
  }
  if (cmd === 'reachable') {
    const edges = JSON.parse(arg('--edges', '[]'));
    const node = arg('--node');
    console.log(JSON.stringify({ reachable: reachableNodes(AdjGraph.fromEdges(edges, directed), node) }));
    return;
  }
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
module.exports = {
  forGraph,
  forTree,
  take,
  AdjGraph,
  hasCycle,
  transitiveClosure,
  reachableNodes,
};
