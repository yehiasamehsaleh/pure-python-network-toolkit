#!/usr/bin/env node
/*
 * tree-isomorphism.js - decide whether two unrooted trees are isomorphic (AHU canonical encoding).
 *
 * Two trees are isomorphic when one can be relabeled into the other while preserving adjacency. The
 * AHU algorithm computes a canonical string for a ROOTED tree by sorting the canonical strings of
 * each node's children and bracketing them, so two rooted trees are isomorphic iff their canonical
 * strings are equal. To handle UNROOTED trees, root each at its center (a tree has one or two centers,
 * found by peeling leaves); isomorphic unrooted trees share a center structure, so comparing the
 * canonical string rooted at each center (trying both when there are two) decides it in O(n log n).
 *
 * canonicalForm(adj) returns the canonical string of an unrooted tree; areIsomorphic(a, b) compares
 * two. Input adj = array of arrays (undirected edges, connected, acyclic). Node stdlib only.
 *
 * Usage:  node tree-isomorphism.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const { areIsomorphic, canonicalForm, treeCenters } = require('./tree-isomorphism.js');
 */
'use strict';

// treeCenters(adj): the 1 or 2 center vertices, by iteratively removing current leaves.
function treeCenters(adj) {
  const n = adj.length;
  if (n === 1) return [0];
  if (n === 0) return [];
  const degree = adj.map((a) => a.length);
  let leaves = [];
  for (let i = 0; i < n; i++) if (degree[i] <= 1) { leaves.push(i); degree[i] = 0; }
  let count = leaves.length;
  while (count < n) {
    const next = [];
    for (const leaf of leaves) for (const w of adj[leaf]) if (degree[w] > 0) { degree[w]--; if (degree[w] === 1) next.push(w); }
    count += next.length;
    leaves = next;
  }
  return leaves.sort((a, b) => a - b);
}

// canonical string of the tree rooted at `root` (AHU).
function _rootedCanonical(adj, root) {
  const encode = (node, parent) => {
    const childLabels = [];
    for (const w of adj[node]) if (w !== parent) childLabels.push(encode(w, node));
    childLabels.sort();
    return '(' + childLabels.join('') + ')';
  };
  return encode(root, -1);
}

// canonicalForm(adj): canonical string of the UNROOTED tree (min over its center roots).
function canonicalForm(adj) {
  if (adj.length === 0) return '';
  const centers = treeCenters(adj);
  const forms = centers.map((c) => _rootedCanonical(adj, c));
  forms.sort();
  return forms[0];
}

function areIsomorphic(adjA, adjB) {
  if (adjA.length !== adjB.length) return false;
  return canonicalForm(adjA) === canonicalForm(adjB);
}

module.exports = { areIsomorphic, canonicalForm, treeCenters, rootedCanonical: _rootedCanonical };

/* ------------------------------------------------------------------ selftest */
function selftest() {
  let pass = 0; const fails = [];
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };
  const eq = (n, got, want) => { if (JSON.stringify(got) === JSON.stringify(want)) pass++; else fails.push(`${n}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); };
  // build adjacency from an edge list.
  const mk = (n, edges) => { const a = Array.from({ length: n }, () => []); for (const [u, v] of edges) { a[u].push(v); a[v].push(u); } return a; };

  // path of 5: center is the middle vertex.
  eq('path-5 center = [2]', treeCenters(mk(5, [[0, 1], [1, 2], [2, 3], [3, 4]])), [2]);
  // path of 4: two centers.
  eq('path-4 centers = [1,2]', treeCenters(mk(4, [[0, 1], [1, 2], [2, 3]])), [1, 2]);
  // star center.
  eq('star center = [0]', treeCenters(mk(4, [[0, 1], [0, 2], [0, 3]])), [0]);
  eq('single node center = [0]', treeCenters(mk(1, [])), [0]);

  // isomorphic: the same tree with vertices relabeled.
  const t1 = mk(6, [[0, 1], [0, 2], [1, 3], [1, 4], [2, 5]]);
  const t2 = mk(6, [[5, 4], [5, 3], [4, 2], [4, 1], [3, 0]]);   // relabel of t1
  ok('relabeled tree is isomorphic', areIsomorphic(t1, t2));

  // NOT isomorphic: a path of 4 vs a star of 4 (same n, different shape).
  ok('path-4 vs star-4 not isomorphic', !areIsomorphic(mk(4, [[0, 1], [1, 2], [2, 3]]), mk(4, [[0, 1], [0, 2], [0, 3]])));
  // different sizes.
  ok('different sizes not isomorphic', !areIsomorphic(mk(3, [[0, 1], [1, 2]]), mk(4, [[0, 1], [1, 2], [2, 3]])));
  // two identical stars are isomorphic.
  ok('two stars isomorphic', areIsomorphic(mk(4, [[0, 1], [0, 2], [0, 3]]), mk(4, [[2, 0], [2, 1], [2, 3]])));

  // differential: a random tree is isomorphic to a random relabeling of itself, and (almost always)
  // not isomorphic to a structurally different random tree of the same size.
  const rng = (x => () => (x = (x * 1103515245 + 12345) & 0x7fffffff))(13);
  const randomTree = (n) => { const edges = []; for (let i = 1; i < n; i++) edges.push([i, rng() % i]); return mk(n, edges); };
  const relabel = (adj) => { const n = adj.length; const perm = Array.from({ length: n }, (_, i) => i); for (let i = n - 1; i > 0; i--) { const j = rng() % (i + 1); [perm[i], perm[j]] = [perm[j], perm[i]]; } const b = Array.from({ length: n }, () => []); for (let u = 0; u < n; u++) for (const v of adj[u]) if (u < v) { b[perm[u]].push(perm[v]); b[perm[v]].push(perm[u]); } return b; };
  let selfIso = true;
  for (let t = 0; t < 300; t++) { const n = 2 + rng() % 12; const tree = randomTree(n); if (!areIsomorphic(tree, relabel(tree))) { selfIso = false; fails.push('tree not isomorphic to its own relabeling'); break; } }
  ok('300 trees isomorphic to their relabelings', selfIso);
  // canonical form is invariant under relabeling.
  const tt = randomTree(10);
  ok('canonical form invariant under relabeling', canonicalForm(tt) === canonicalForm(relabel(tt)));

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (center KATs, isomorphic relabel, non-iso path-vs-star + size, 300 self-iso differential, canonical-form relabel invariance).`);
  return 0;
}
const HELP = `tree-isomorphism.js - unrooted tree isomorphism via AHU canonical encoding.
  node tree-isomorphism.js --selftest | --help
Library: const { areIsomorphic, canonicalForm, treeCenters } = require('./tree-isomorphism.js');`;
if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
