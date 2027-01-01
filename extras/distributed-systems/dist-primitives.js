#!/usr/bin/env node
'use strict';

/*
 * dist-primitives.js - the deterministic primitives a distributed system is built
 * on: logical time (Lamport scalar clocks and vector clocks, with happens-before
 * and concurrency detection), consistent hashing (a key->node ring with virtual
 * nodes and minimal key movement on membership change), and weighted-voting quorum
 * systems (Gifford read/write quorums, the R+W>N and W>N/2 consistency rules, and
 * Byzantine fault tolerance N>=3f+1).
 *
 * Absolute: dist-primitives.js
 * Relative: tools/dist-primitives.js
 * Runtime:  Node.js >= 12 (stdlib only, no dependencies). Offline, deterministic.
 *
 * WHY: there is no global clock in a distributed system, so "happened before" is a
 * PARTIAL order, not wall-clock time. A Lamport clock gives a total order
 * consistent with causality (e -> e' implies L(e) < L(e'), but NOT the converse).
 * A VECTOR clock captures causality exactly: V(e) < V(e') iff e -> e', and two
 * events are CONCURRENT iff their vectors are incomparable - which is what you need
 * to detect conflicting updates. Consistent hashing keeps key placement stable as
 * nodes join and leave (only ~1/n of keys move, versus a rehash-everything modulo),
 * and virtual nodes smooth the load. Quorums let a replicated store stay correct
 * under partitions: as long as every read quorum intersects every write quorum
 * (R+W>N) and no two write quorums overlap (W>N/2), a read always sees the latest
 * committed write.
 *
 * Modes:
 *   clocks  --log "P1: a, b!m1, c ; P2: d, e?m1, f"   Lamport + vector timestamps
 *   compare --a "2,1,0" --b "3,1,0"                    happens-before / concurrent / equal
 *   chash lookup   --nodes "A@10,B@40,C@70" --mod 100 --keypos 25
 *   chash movement --nodes "A@10,B@40,C@70" --add D@30 --keys "5,25,55,80" --mod 100
 *   chash load     --nodes "A,B,C" --vnodes 50 --keys "k1,k2,..." --mod 65536
 *   quorum  --n 3 --r 2 --w 2 [--reachable "X:1,Y:1"]  consistency + partition verdict
 *   byzantine --n 7 --f 2                               N>=3f+1 and quorum size
 *   --json   --help   --selftest
 * Event syntax (clocks): "Pname: e1, e2!msgId (send), e3?msgId (recv), ...", processes
 * separated by ";". A send "x!m" is matched to the receive "y?m" with the same id.
 * Exit: 0 ok, 1 usage, 2 selftest fail.
 */

// ========================= logical clocks =========================
function parseLog(log) {
  const procs = [];
  for (const chunk of log.split(';')) {
    const m = chunk.match(/^\s*([^:]+):\s*(.*)$/s);
    if (!m) throw new Error(`bad process block: "${chunk}"`);
    const name = m[1].trim();
    const events = m[2].split(',').map((s) => s.trim()).filter(Boolean).map((tok) => {
      const sm = tok.match(/^([^!?]+)([!?])(.+)$/);
      if (sm) return { label: sm[1].trim(), kind: sm[2] === '!' ? 'send' : 'recv', msg: sm[3].trim() };
      return { label: tok, kind: 'local' };
    });
    procs.push({ name, events });
  }
  return procs;
}

function buildEvents(procs) {
  const procIndex = new Map(procs.map((p, i) => [p.name, i]));
  const events = [];
  const byMsgSend = new Map(), byMsgRecv = new Map();
  procs.forEach((p, pi) => p.events.forEach((e, ei) => {
    const id = `${p.name}:${e.label}`;
    const ev = { id, proc: p.name, pi, ei, label: e.label, kind: e.kind, msg: e.msg, L: null, V: null };
    events.push(ev);
    if (e.kind === 'send') byMsgSend.set(e.msg, ev);
    if (e.kind === 'recv') byMsgRecv.set(e.msg, ev);
  }));
  // dependency: previous-in-process, and matching send for a receive
  const prereqs = (ev) => {
    const deps = [];
    if (ev.ei > 0) deps.push(events.find((x) => x.proc === ev.proc && x.ei === ev.ei - 1));
    if (ev.kind === 'recv') { const s = byMsgSend.get(ev.msg); if (!s) throw new Error(`receive of "${ev.msg}" has no matching send`); deps.push(s); }
    return deps;
  };
  return { events, procIndex, prereqs, byMsgSend };
}

function lamportClocks(procs) {
  const { events, prereqs, byMsgSend } = buildEvents(procs);
  const done = new Set();
  let progress = true;
  while (done.size < events.length && progress) {
    progress = false;
    for (const ev of events) {
      if (done.has(ev.id)) continue;
      const deps = prereqs(ev);
      if (!deps.every((d) => done.has(d.id))) continue;
      const prevSameProc = events.find((x) => x.proc === ev.proc && x.ei === ev.ei - 1);
      let L = prevSameProc ? prevSameProc.L : 0;
      if (ev.kind === 'recv') { const s = byMsgSend.get(ev.msg); L = Math.max(L, s.L); }
      ev.L = L + 1;
      done.add(ev.id); progress = true;
    }
  }
  if (done.size < events.length) throw new Error('cyclic/unresolved dependencies in event log');
  return events;
}

function vectorClocks(procs) {
  const { events, procIndex, prereqs, byMsgSend } = buildEvents(procs);
  const n = procs.length;
  const done = new Set();
  const procV = new Map(procs.map((p) => [p.name, new Array(n).fill(0)]));
  let progress = true;
  while (done.size < events.length && progress) {
    progress = false;
    for (const ev of events) {
      if (done.has(ev.id)) continue;
      const deps = prereqs(ev);
      if (!deps.every((d) => done.has(d.id))) continue;
      const i = procIndex.get(ev.proc);
      const V = procV.get(ev.proc).slice();
      if (ev.kind === 'recv') { const s = byMsgSend.get(ev.msg); for (let k = 0; k < n; k++) V[k] = Math.max(V[k], s.V[k]); }
      V[i] += 1;                              // one tick for THIS event
      ev.V = V;
      procV.set(ev.proc, V.slice());
      done.add(ev.id); progress = true;
    }
  }
  if (done.size < events.length) throw new Error('cyclic/unresolved dependencies in event log');
  return { events, order: procs.map((p) => p.name) };
}

// compare two vector clocks: -1 a<b (a happened-before b), 1 a>b, 0 equal, null concurrent
function compareVectors(a, b) {
  if (a.length !== b.length) throw new Error('vectors must be same length');
  let aLe = true, bLe = true, eq = true;
  for (let i = 0; i < a.length; i++) { if (a[i] > b[i]) aLe = false; if (b[i] > a[i]) bLe = false; if (a[i] !== b[i]) eq = false; }
  if (eq) return { relation: 'equal', value: 0 };
  if (aLe) return { relation: 'a-before-b', value: -1 };   // a -> b
  if (bLe) return { relation: 'b-before-a', value: 1 };    // b -> a
  return { relation: 'concurrent', value: null };          // incomparable
}

// ========================= consistent hashing =========================
function fnv1a(str, mod) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0; }
  return h % mod;
}
// build the ring: [{pos, node}], sorted. nodes may be "name" (hashed) or "name@pos".
function buildRing(nodeSpecs, { mod = 65536, vnodes = 1 } = {}) {
  const ring = [];
  for (const spec of nodeSpecs) {
    const at = spec.indexOf('@');
    if (at >= 0) ring.push({ pos: Number(spec.slice(at + 1)) % mod, node: spec.slice(0, at) });
    else for (let v = 0; v < vnodes; v++) ring.push({ pos: fnv1a(`${spec}#${v}`, mod), node: spec });
  }
  ring.sort((a, b) => a.pos - b.pos || a.node.localeCompare(b.node));
  return ring;
}
// successor lookup: first ring point clockwise from the key position (wrap around)
function ringLookup(ring, keyPos, mod) {
  if (ring.length === 0) return null;
  const p = ((keyPos % mod) + mod) % mod;
  for (const point of ring) if (point.pos >= p) return point.node;
  return ring[0].node;                        // wrap to the smallest
}
function keyPos(key, mod) { return typeof key === 'number' ? ((key % mod) + mod) % mod : fnv1a(String(key), mod); }

function chashMovement(nodeSpecs, addSpec, keys, mod) {
  const before = buildRing(nodeSpecs, { mod });
  const after = buildRing(nodeSpecs.concat([addSpec]), { mod });
  const moved = [];
  for (const k of keys) {
    const p = keyPos(k, mod);
    const b = ringLookup(before, p, mod), a = ringLookup(after, p, mod);
    if (a !== b) moved.push({ key: k, from: b, to: a });
  }
  return { moved, movedCount: moved.length, totalKeys: keys.length, fraction: keys.length ? Number((moved.length / keys.length).toFixed(4)) : 0 };
}
function chashLoad(nodeSpecs, keys, { mod = 65536, vnodes = 1 } = {}) {
  const ring = buildRing(nodeSpecs, { mod, vnodes });
  const load = {};
  for (const k of keys) { const node = ringLookup(ring, keyPos(k, mod), mod); load[node] = (load[node] || 0) + 1; }
  return load;
}

// ========================= quorum (Gifford weighted voting) =========================
function quorumCheck(n, r, w, reachable) {
  const res = {
    n, r, w,
    readWriteConsistent: r + w > n,          // every read quorum intersects every write quorum
    writeWriteConsistent: w > n / 2,         // no two write quorums can form concurrently
  };
  res.consistent = res.readWriteConsistent && res.writeWriteConsistent;
  if (reachable) {
    const votes = Object.values(reachable).reduce((a, b) => a + b, 0);
    res.reachableVotes = votes;
    res.canRead = votes >= r;
    res.canWrite = votes >= w;
  }
  return res;
}
function byzantine(n, f) {
  return { n, f, tolerant: n >= 3 * f + 1, minNodesForF: 3 * f + 1, quorumSize: Math.ceil((n + f + 1) / 2), maxFaultyTolerated: Math.floor((n - 1) / 3) };
}

// ========================= CLI =========================
function parseArgs(argv) { const a = { _: [] }; for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; } else a._.push(t); } return a; }
const parseVec = (s) => String(s).split(/[,\s]+/).filter(Boolean).map(Number);
const parseKeys = (s) => String(s).split(/[,\s]+/).filter(Boolean).map((x) => (/^-?\d+$/.test(x) ? Number(x) : x));
const parseReach = (s) => { const o = {}; for (const t of String(s).split(/[,\s]+/).filter(Boolean)) { const [k, v] = t.split(':'); o[k] = Number(v || 1); } return o; };

function runMode(mode, sub, a) {
  switch (mode) {
    case 'clocks': {
      const procs = parseLog(a.log);
      const lam = lamportClocks(procs);
      const vec = vectorClocks(procs);
      const byId = new Map(vec.events.map((e) => [e.id, e.V]));
      return {
        order: vec.order,
        events: lam.map((e) => ({ id: e.id, kind: e.kind, lamport: e.L, vector: byId.get(e.id) })),
      };
    }
    case 'compare': return compareVectors(parseVec(a.a), parseVec(a.b));
    case 'chash': {
      const nodes = String(a.nodes).split(/[,\s]+/).filter(Boolean);
      const mod = a.mod ? Number(a.mod) : 65536;
      if (sub === 'lookup') return { node: ringLookup(buildRing(nodes, { mod, vnodes: a.vnodes ? Number(a.vnodes) : 1 }), Number(a.keypos), mod) };
      if (sub === 'movement') return chashMovement(nodes, a.add, parseKeys(a.keys), mod);
      if (sub === 'load') return chashLoad(nodes, parseKeys(a.keys), { mod, vnodes: a.vnodes ? Number(a.vnodes) : 1 });
      throw new Error('chash sub-mode: lookup|movement|load');
    }
    case 'quorum': return quorumCheck(Number(a.n), Number(a.r), Number(a.w), a.reachable ? parseReach(a.reachable) : null);
    case 'byzantine': return byzantine(Number(a.n), Number(a.f));
    default: throw new Error(`unknown mode "${mode}"`);
  }
}

// ========================= selftest =========================
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) pass++; else { fail++; console.error(`  FAIL: ${name}`); } };

  // --- Lamport + vector clocks on a 2-process log with one message ---
  // P1: a, b!m1 (send) ; P2: c?m1 (recv), d
  const procs = parseLog('P1: a, b!m1 ; P2: c?m1, d');
  const lam = lamportClocks(procs);
  const L = Object.fromEntries(lam.map((e) => [e.id, e.L]));
  ok('Lamport P1:a=1', L['P1:a'] === 1);
  ok('Lamport P1:b=2 (send)', L['P1:b'] === 2);
  ok('Lamport P2:c=3 (recv max(0,2)+1)', L['P2:c'] === 3);
  ok('Lamport P2:d=4', L['P2:d'] === 4);
  // a receive directly after a send of its own: the clock comes from the sender of that message
  const mixed = parseLog('P1: a, b, c!m1 ; P2: d!m2, e?m1');
  const at = (events) => events.find((e) => e.id === 'P2:e');
  ok('receive after an own send', at(lamportClocks(mixed)).L === 4 && at(vectorClocks(mixed).events).V.join() === '3,2');
  ok('Lamport respects happens-before (a<c across message)', L['P1:a'] < L['P2:c']);

  const vec = vectorClocks(parseLog('P1: a, b!m1 ; P2: c?m1, d'));
  const V = Object.fromEntries(vec.events.map((e) => [e.id, e.V]));
  ok('Vector P1:a=[1,0]', JSON.stringify(V['P1:a']) === '[1,0]');
  ok('Vector P1:b=[2,0]', JSON.stringify(V['P1:b']) === '[2,0]');
  ok('Vector P2:c=[2,1] (merge then tick)', JSON.stringify(V['P2:c']) === '[2,1]');
  ok('Vector P2:d=[2,2]', JSON.stringify(V['P2:d']) === '[2,2]');

  // --- vector comparison: a->c (causal) vs concurrent pair ---
  ok('V(a)<V(c): a happened-before c', compareVectors(V['P1:a'], V['P2:c']).relation === 'a-before-b');
  // concurrent: two independent first-events in separate processes with no message
  const conc = vectorClocks(parseLog('P1: a ; P2: x'));
  const Vc = Object.fromEntries(conc.events.map((e) => [e.id, e.V]));
  ok('V(a)=[1,0], V(x)=[0,1] are CONCURRENT', compareVectors(Vc['P1:a'], Vc['P2:x']).relation === 'concurrent');
  ok('equal vectors detected', compareVectors([2, 1], [2, 1]).relation === 'equal');
  ok('b-before-a direction', compareVectors([3, 1], [2, 1]).relation === 'b-before-a');

  // --- consistent hashing: explicit positions on a ring of 100 ---
  const ringNodes = ['A@10', 'B@40', 'C@70'];
  ok('key@25 -> successor B@40', ringLookup(buildRing(ringNodes, { mod: 100 }), 25, 100) === 'B');
  ok('key@75 wraps -> A@10', ringLookup(buildRing(ringNodes, { mod: 100 }), 75, 100) === 'A');
  ok('key@40 (exactly on B) -> B', ringLookup(buildRing(ringNodes, { mod: 100 }), 40, 100) === 'B');
  // add D@30: only keys in (10,30] move from B to D; key@25 moves, key@55 stays on C, key@5 stays A
  const mv = chashMovement(ringNodes, 'D@30', [5, 25, 55, 80], 100);
  ok('adding D@30 moves exactly key 25', mv.movedCount === 1 && mv.moved[0].key === 25 && mv.moved[0].from === 'B' && mv.moved[0].to === 'D');
  ok('key 55 (owned by C) does not move', !mv.moved.some((m) => m.key === 55));
  // load: with hashed virtual nodes, every key lands on some real node and the total is conserved
  const load = chashLoad(['A', 'B', 'C'], ['k1', 'k2', 'k3', 'k4', 'k5', 'k6', 'k7', 'k8', 'k9', 'k10'], { mod: 65536, vnodes: 50 });
  ok('chash load conserves keys', Object.values(load).reduce((a, b) => a + b, 0) === 10);
  ok('chash load spreads across >=2 nodes', Object.keys(load).length >= 2);

  // --- quorum: Gifford textbook example N=3, votes 1 each, R=W=2 ---
  const q = quorumCheck(3, 2, 2, null);
  ok('quorum R+W>N consistent (2+2>3)', q.readWriteConsistent === true);
  ok('quorum W>N/2 consistent (2>1.5)', q.writeWriteConsistent === true);
  ok('quorum fully consistent', q.consistent === true);
  // partition {X,Y}=2 votes can read AND write; {Z}=1 cannot
  const partXY = quorumCheck(3, 2, 2, { X: 1, Y: 1 });
  ok('partition {X,Y} can read and write', partXY.canRead === true && partXY.canWrite === true);
  const partZ = quorumCheck(3, 2, 2, { Z: 1 });
  ok('partition {Z} cannot read or write', partZ.canRead === false && partZ.canWrite === false);
  // NEGATIVE control: R=1,W=1,N=3 is NOT consistent (R+W=2 !> 3), allows stale reads
  const bad = quorumCheck(3, 1, 1, null);
  ok('R=1,W=1,N=3 is inconsistent', bad.consistent === false && bad.readWriteConsistent === false);

  // --- Byzantine: N=7 tolerates f=2 (7>=3*2+1); N=6 does not tolerate f=2 ---
  ok('N=7 tolerates f=2', byzantine(7, 2).tolerant === true);
  ok('N=6 does NOT tolerate f=2', byzantine(6, 2).tolerant === false);
  let shared = true; // two quorums must share at least one honest node, and the honest nodes alone must be able to form one
  for (let f = 0; f < 6; f++) for (let n = 3 * f + 1; n < 40; n++) { const q = byzantine(n, f).quorumSize; if (2 * q - n < f + 1 || q > n - f || 2 * (q - 1) - n >= f + 1) shared = false; }
  ok('Byzantine quorum: smallest size with an honest common node, 2f+1 for 3f+1 nodes, 7 for N=10 f=2', shared && byzantine(7, 2).quorumSize === 5 && byzantine(10, 2).quorumSize === 7);
  ok('N=7 max faulty tolerated = 2', byzantine(7, 2).maxFaultyTolerated === 2);
  ok('N=4 tolerates f=1 (3f+1)', byzantine(4, 1).tolerant === true);

  console.log(fail === 0
    ? `SELFTEST OK (both classes: textbook Lamport/vector timestamps + causal ordering, consistent-hashing minimal movement, Gifford quorum ACCEPTED, AND negative controls - concurrent events incomparable, non-moving keys, R=1/W=1 inconsistent, N=6/f=2 not tolerant; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

function help() {
  console.log(`dist-primitives.js - distributed-systems primitives: logical clocks, consistent hashing, quorum

USAGE
  node dist-primitives.js clocks --log "P1: a, b!m1 ; P2: c?m1, d"
  node dist-primitives.js compare --a "2,1,0" --b "3,1,0"
  node dist-primitives.js chash lookup   --nodes "A@10,B@40,C@70" --mod 100 --keypos 25
  node dist-primitives.js chash movement --nodes "A@10,B@40,C@70" --add D@30 --keys "5,25,55,80" --mod 100
  node dist-primitives.js chash load     --nodes "A,B,C" --vnodes 50 --keys "k1,k2,k3"
  node dist-primitives.js quorum --n 3 --r 2 --w 2 --reachable "X:1,Y:1"
  node dist-primitives.js byzantine --n 7 --f 2

Event log: "Pname: e1, e2!msg (send), e3?msg (recv)", processes separated by ";".
Exit: 0 ok, 1 usage, 2 selftest fail.`);
}

function main() {
  const argv = process.argv.slice(2);
  const a = parseArgs(argv);
  if (a.help || argv.length === 0) { help(); return 0; }
  if (a.selftest) return selftest();
  const mode = a._[0], sub = a._[1];
  if (!mode) { help(); return 1; }
  try {
    const r = runMode(mode, sub, a);
    if (a.json) console.log(JSON.stringify(r, null, 2));
    else console.log(JSON.stringify(r, null, 2));
    return 0;
  } catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { parseLog, lamportClocks, vectorClocks, compareVectors, buildRing, ringLookup, chashMovement, chashLoad, quorumCheck, byzantine };
