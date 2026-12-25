#!/usr/bin/env node
'use strict';

/*
 * deadlock-cdg.js - decide whether a routing function on an interconnection network
 * can DEADLOCK, by building its channel dependency graph (CDG) and testing it for a
 * cycle. A routing function is deadlock-free IFF its CDG is acyclic.
 *
 * Absolute: deadlock-cdg.js
 * Relative: tools/deadlock-cdg.js
 * Runtime:  Node.js >= 12 (stdlib only, no dependencies). Offline, deterministic.
 *
 * WHY: deadlock is catastrophic in a router fabric / NoC - a cycle of packets each
 * holding a channel (or buffer / virtual channel) and waiting on the next freezes the
 * network. A resource dependence c -> c' exists when a packet holding channel c may
 * next request channel c' (c' follows c on some allowed route). The CDG has a vertex
 * per channel and an edge for each dependence; a CYCLE in it is a necessary condition
 * for deadlock, so removing all cycles (by restricting which turns a route may take)
 * guarantees deadlock-freedom. The classic result this tool encodes: on a 2-D mesh,
 * UNRESTRICTED routing leaves the four-turn loop around any 2x2 block as a cycle (can
 * deadlock), while DIMENSION-ORDER (XY) routing forbids the Y->X turns and the
 * turn-model routes (west-first, north-last) forbid two turns each, all of which make
 * the CDG acyclic and the network provably deadlock-free. You cannot read this off the
 * topology; you have to build the dependency graph from the ROUTING, which is the gap.
 *
 * The same cycle test applies to SOFTWARE lock ordering: a thread that holds lock A
 * and then acquires lock B creates a dependence A->B; if another thread does B->A, the
 * lock-order graph has a cycle and the two can deadlock (the classic AB-BA deadlock).
 * Consistent global lock ordering = acyclic graph = no lock-ordering deadlock.
 *
 * Modes:
 *   cdg   --deps "u>v,v>w,w>x,x>u"            generic: edges are channel dependences
 *   mesh  --k 3 --policy xy|yx|unrestricted|west-first|north-last   build+test a k x k mesh
 *   locks --threads "T1: A,B; T2: B,A"        software lock-ordering deadlock (AB-BA)
 *   --json   --help   --selftest
 * A dependence "a>b" means a packet holding channel a may next request channel b.
 * In `locks`, each thread lists the locks it holds in acquisition order (it holds the
 * earlier ones while taking the later ones), which yields the lock-order edges.
 * Exit: 0 deadlock-free, 3 cycle found (can deadlock), 1 usage, 2 selftest fail.
 */

// ----------------------- cycle detection on a directed graph -----------------------
// returns null if acyclic, else a cycle as a list of vertices [v0, v1, ..., v0].
function findCycle(adj) {
  const WHITE = 0, GRAY = 1, BLACK = 2;
  const color = new Map([...adj.keys()].map((v) => [v, WHITE]));
  const parent = new Map();
  let cycle = null;
  const stack = [];
  function dfs(u) {
    color.set(u, GRAY); stack.push(u);
    for (const v of adj.get(u) || []) {
      if (cycle) return;
      if (color.get(v) === WHITE) { parent.set(v, u); dfs(v); }
      else if (color.get(v) === GRAY) {
        // back edge u->v: the cycle is v ... u -> v
        const idx = stack.indexOf(v);
        cycle = stack.slice(idx).concat([v]);
        return;
      }
    }
    color.set(u, BLACK); stack.pop();
  }
  for (const s of adj.keys()) { if (cycle) break; if (color.get(s) === WHITE) dfs(s); }
  return cycle;
}

function parseDeps(str) {
  const adj = new Map();
  const add = (a, b) => { if (!adj.has(a)) adj.set(a, []); if (!adj.has(b)) adj.set(b, []); adj.get(a).push(b); };
  for (const tok of String(str).split(/[,\n;]+/).map((s) => s.trim()).filter(Boolean)) {
    const m = tok.match(/^(.+?)\s*(?:>|->|≻)\s*(.+)$/);
    if (!m) throw new Error(`bad dependence "${tok}" (want "a>b")`);
    add(m[1].trim(), m[2].trim());
  }
  return adj;
}

// ----------------------- software lock ordering -----------------------
// each thread lists locks in acquisition order; consecutive pairs are lock-order edges
// (it holds the earlier lock while acquiring the next). A cycle = an AB-BA deadlock risk.
function parseLocks(str) {
  const adj = new Map();
  const add = (a, b) => { if (!adj.has(a)) adj.set(a, []); if (!adj.has(b)) adj.set(b, []); if (!adj.get(a).includes(b)) adj.get(a).push(b); };
  for (const block of String(str).split(';').map((s) => s.trim()).filter(Boolean)) {
    const m = block.match(/^([^:]+):\s*(.*)$/);
    const seq = (m ? m[2] : block).split(/[,>]+/).map((s) => s.trim()).filter(Boolean);
    for (let i = 0; i + 1 < seq.length; i++) add(seq[i], seq[i + 1]);
  }
  return adj;
}

// ----------------------- 2-D mesh channel dependency graph -----------------------
// Directions of travel. A channel is identified by "x,y->x2,y2".
const DIRS = { E: [1, 0], W: [-1, 0], N: [0, 1], S: [0, -1] };
const isX = (d) => d === 'E' || d === 'W';

// which turns (incoming travel dir -> outgoing travel dir) a policy allows.
// straight (d->d) is always allowed; 180-degree U-turns never. The rest is the policy.
function turnAllowed(policy, din, dout) {
  if (din === dout) return true;                 // straight through
  const opp = { E: 'W', W: 'E', N: 'S', S: 'N' };
  if (dout === opp[din]) return false;           // no U-turn
  switch (policy) {
    case 'unrestricted': return true;
    case 'xy': return isX(din) && !isX(dout);    // X first, then Y: only X->Y turns
    case 'yx': return !isX(din) && isX(dout);    // Y first, then X: only Y->X turns
    case 'west-first': return !(dout === 'W');   // forbid the two turns INTO west (N->W, S->W)
    case 'north-last': return !(din === 'N');    // forbid the two turns FROM north (N->E, N->W)
    default: throw new Error(`unknown policy "${policy}"`);
  }
}

function meshCDG(k, policy) {
  if (!Number.isInteger(k) || k < 2) throw new Error('k must be an integer >= 2');
  const inside = (x, y) => x >= 0 && x < k && y >= 0 && y < k;
  const chan = (x, y, x2, y2) => `${x},${y}->${x2},${y2}`;
  // build all directed channels
  const channels = [];
  for (let x = 0; x < k; x++) for (let y = 0; y < k; y++) {
    for (const d of Object.keys(DIRS)) {
      const [dx, dy] = DIRS[d];
      if (inside(x + dx, y + dy)) channels.push({ id: chan(x, y, x + dx, y + dy), fromX: x, fromY: y, toX: x + dx, toY: y + dy, dir: d });
    }
  }
  // CDG: channel (a->b) depends on (b->c) when the turn (dir of a->b) -> (dir of b->c)
  // is allowed by the policy and b->c exists.
  const adj = new Map(channels.map((c) => [c.id, []]));
  const byFrom = new Map();
  for (const c of channels) { const key = `${c.fromX},${c.fromY}`; if (!byFrom.has(key)) byFrom.set(key, []); byFrom.get(key).push(c); }
  for (const c of channels) {
    const outs = byFrom.get(`${c.toX},${c.toY}`) || [];   // channels leaving node b
    for (const o of outs) {
      if (turnAllowed(policy, c.dir, o.dir)) adj.get(c.id).push(o.id);
    }
  }
  return { adj, channelCount: channels.length };
}

// ----------------------- CLI -----------------------
function parseArgs(argv) { const a = { _: [] }; for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; } else a._.push(t); } return a; }

function analyze(adj, extra = {}) {
  const cycle = findCycle(adj);
  return { deadlockFree: cycle === null, cycle: cycle || null, vertices: adj.size, ...extra };
}

function runMode(mode, a) {
  if (mode === 'cdg') return analyze(parseDeps(a.deps));
  if (mode === 'mesh') { const { adj, channelCount } = meshCDG(Number(a.k), a.policy || 'xy'); return analyze(adj, { k: Number(a.k), policy: a.policy || 'xy', channels: channelCount }); }
  if (mode === 'locks') { const r = analyze(parseLocks(a.threads)); return { ...r, lockOrderingSafe: r.deadlockFree }; }
  throw new Error(`unknown mode "${mode}" (cdg|mesh|locks)`);
}

// ----------------------- selftest -----------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) pass++; else { fail++; console.error(`  FAIL: ${name}`); } };

  // --- generic CDG: the textbook 4-ring u>v>w>x>u is a cycle (can deadlock) ---
  const ring = parseDeps('u>v,v>w,w>x,x>u');
  const rc = findCycle(ring);
  ok('4-ring dependence has a cycle', rc !== null);
  ok('4-ring cycle closes on itself', rc && rc[0] === rc[rc.length - 1]);
  // break one dependence -> acyclic -> deadlock-free
  ok('4-ring minus one edge is acyclic', findCycle(parseDeps('u>v,v>w,w>x')) === null);

  // --- 2-D mesh: UNRESTRICTED routing can deadlock (cycle around a 2x2 block) ---
  const unrestricted = meshCDG(3, 'unrestricted');
  ok('mesh unrestricted has a cycle (deadlock possible)', findCycle(unrestricted.adj) !== null);

  // --- dimension-order (XY) routing is DEADLOCK-FREE (acyclic CDG) ---
  const xy = meshCDG(3, 'xy');
  ok('mesh XY is deadlock-free (acyclic)', findCycle(xy.adj) === null);
  // YX is the mirror image, also deadlock-free
  ok('mesh YX is deadlock-free (acyclic)', findCycle(meshCDG(3, 'yx').adj) === null);

  // --- turn-model routes are deadlock-free but LESS restrictive than XY (more edges) ---
  const wf = meshCDG(3, 'west-first');
  const nl = meshCDG(3, 'north-last');
  ok('mesh west-first is deadlock-free', findCycle(wf.adj) === null);
  ok('mesh north-last is deadlock-free', findCycle(nl.adj) === null);
  // west-first allows MORE turns than XY, so its CDG has strictly more edges (less restrictive)
  const edgeCount = (m) => [...m.values()].reduce((s, l) => s + l.length, 0);
  ok('west-first allows more turns than XY (less restrictive, still safe)', edgeCount(wf.adj) > edgeCount(xy.adj));

  // --- analyze() verdicts + exit-meaning ---
  ok('analyze: XY deadlockFree true', analyze(xy.adj).deadlockFree === true);
  ok('analyze: unrestricted deadlockFree false', analyze(unrestricted.adj).deadlockFree === false);
  ok('analyze: unrestricted reports a cycle path', Array.isArray(analyze(unrestricted.adj).cycle));

  // --- bigger mesh still classifies correctly (XY safe, unrestricted unsafe) ---
  ok('4x4 XY deadlock-free', findCycle(meshCDG(4, 'xy').adj) === null);
  ok('4x4 unrestricted can deadlock', findCycle(meshCDG(4, 'unrestricted').adj) !== null);

  // --- software lock ordering: the classic AB-BA deadlock ---
  ok('locks T1:A,B T2:B,A is a cycle (AB-BA deadlock risk)', findCycle(parseLocks('T1: A,B; T2: B,A')) !== null);
  // consistent global ordering (both take A then B) -> acyclic -> safe
  ok('locks consistent order A,B is safe', findCycle(parseLocks('T1: A,B; T2: A,B')) === null);
  // a 3-lock inconsistency: T1 B->C, T2 C->B -> cycle
  ok('locks 3-way inconsistency flagged', findCycle(parseLocks('T1: A,B,C; T2: C,B')) !== null);
  // a single thread cannot deadlock itself by ordering (acyclic chain)
  ok('locks single nested chain A,B,C is safe', findCycle(parseLocks('T1: A,B,C')) === null);

  // --- bad inputs rejected ---
  let threw = false; try { meshCDG(1, 'xy'); } catch (e) { threw = true; }
  ok('k=1 rejected', threw);
  threw = false; try { meshCDG(3, 'bogus'); } catch (e) { threw = true; }
  ok('bad policy rejected', threw);

  console.log(fail === 0
    ? `SELFTEST OK (both classes: cyclic CDGs flagged as deadlock-POSSIBLE - the 4-ring, unrestricted-mesh, and AB-BA lock ordering - AND acyclic CDGs cleared as deadlock-FREE - XY/YX/west-first/north-last, the ring minus an edge, and consistent lock ordering; turn-model shown less restrictive than XY yet still safe; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

function help() {
  console.log(`deadlock-cdg.js - channel dependency graph deadlock analysis for interconnect routing

USAGE
  node deadlock-cdg.js cdg   --deps "u>v,v>w,w>x,x>u"
  node deadlock-cdg.js mesh  --k 3 --policy xy|yx|unrestricted|west-first|north-last
  node deadlock-cdg.js locks --threads "T1: A,B; T2: B,A"   (software lock-ordering AB-BA)

A routing function is DEADLOCK-FREE iff its channel dependency graph is ACYCLIC. A
dependence "a>b" means a packet holding channel a may next request channel b. For a
2-D mesh, unrestricted routing can deadlock; XY (dimension-order) and the turn-model
routes (west-first, north-last) are deadlock-free. Exit: 0 deadlock-free, 3 cycle found.`);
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
    console.log(JSON.stringify(r, null, 2));
    return r.deadlockFree ? 0 : 3;
  } catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { findCycle, parseDeps, parseLocks, meshCDG, turnAllowed, analyze };
