#!/usr/bin/env node
'use strict';
/*
 * concurrency-hole.js - find candidate race pairs in a distributed execution: operations on
 * the SAME resource that are CONCURRENT under the happens-before relation (no causal edge
 * orders them), with at least one write. Offline, deterministic, Node stdlib. Pairs with the
 * logical-clock tools in this skill (happens-before / vector clocks).
 *
 * WHY: a race in a distributed system / cloud control plane is two operations that touch a
 * shared resource with NO happens-before edge between them - the schedule may interleave
 * them either way. Given a happens-before graph (edges a->b meaning a happens-before b) and
 * each event's resource + op, this reports every unordered same-resource pair with a write,
 * classified as:
 *   atomicity-violation (write/write) - a lost update: two writes with no ordering.
 *   order-violation     (read/write)  - a stale/uncommitted read racing a write.
 * read/read pairs are NOT holes (no state change). This is the deterministic analysis core
 * of DAG-guided race detection; producing the happens-before graph itself needs tracing /
 * instrumentation (out of scope here - supply the graph).
 *
 * MODEL (JSON, --model):
 *   { "events": [ {"id":"e1","resource":"balance","op":"read"},
 *                 {"id":"e2","resource":"balance","op":"write"} ],
 *     "edges":  [ ["e1","e2"] ] }        // e1 happens-before e2 (transitively closed here)
 *
 * USAGE:
 *   node concurrency-hole.js --model model.json
 *   node concurrency-hole.js --model-json '{...}' --json
 *   node concurrency-hole.js --selftest
 * Exit: 0 = no hole, 1 = concurrency hole(s), 2 = usage.
 *
 * Tools path (relative):  tools/concurrency-hole.js
 * Tools path (absolute):  concurrency-hole.js
 */

const fs = require('fs');

// transitive closure of happens-before; reach[a] = set of events a happens-before.
function closure(events, edges) {
  const ids = events.map(e => e.id);
  const reach = new Map(ids.map(i => [i, new Set()]));
  for (const [a, b] of edges) { if (reach.has(a)) reach.get(a).add(b); }
  let changed = true;
  while (changed) {
    changed = false;
    for (const a of ids) {
      const ra = reach.get(a);
      for (const b of [...ra]) {
        for (const c of (reach.get(b) || [])) { if (!ra.has(c)) { ra.add(c); changed = true; } }
      }
    }
  }
  return reach;
}

function analyze(model) {
  const events = model.events || [];
  const edges = model.edges || [];
  const reach = closure(events, edges);
  const byId = {}; for (const e of events) byId[e.id] = e;
  const ordered = (a, b) => (reach.get(a) && reach.get(a).has(b)) || (reach.get(b) && reach.get(b).has(a));
  const holes = [];
  for (let i = 0; i < events.length; i++) {
    for (let j = i + 1; j < events.length; j++) {
      const x = events[i], y = events[j];
      if (x.resource !== y.resource) continue;
      const anyWrite = x.op === 'write' || y.op === 'write';
      if (!anyWrite) continue;                              // read/read is not a hole
      if (ordered(x.id, y.id)) continue;                    // causally ordered -> no race
      const type = (x.op === 'write' && y.op === 'write') ? 'atomicity-violation' : 'order-violation';
      holes.push({ pair: [x.id, y.id], resource: x.resource, ops: [x.op, y.op], type });
    }
  }
  return {
    holes, count: holes.length,
    atomicityViolations: holes.filter(h => h.type === 'atomicity-violation').length,
    orderViolations: holes.filter(h => h.type === 'order-violation').length,
    explain: holes.length
      ? `${holes.length} concurrency hole(s): ` + holes.map(h => `${h.pair[0]}~${h.pair[1]} on "${h.resource}" (${h.ops.join('/')}, ${h.type})`).join('; ') + '. Add a happens-before edge (lock / transaction / sequencing) to order each pair.'
      : 'no concurrency holes: every same-resource write is causally ordered against the other accesses.',
  };
}

// ---- CLI -------------------------------------------------------------------
const HELP = `concurrency-hole.js - find unordered same-resource op pairs (candidate races) in a happens-before graph.
USAGE:
  node concurrency-hole.js (--model <file.json> | --model-json '<json>') [--json]
  node concurrency-hole.js --selftest
Model: {events:[{id,resource,op:read|write}], edges:[[a,b]] (a happens-before b)}.
Exit 0 no hole, 1 hole(s), 2 usage.`;

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--help') || argv.includes('-h')) { console.log(HELP); process.exit(0); }
  if (argv.includes('--selftest')) process.exit(selftest() ? 0 : 1);
  const get = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
  let raw;
  if (get('--model-json')) raw = get('--model-json');
  else if (get('--model')) { try { raw = fs.readFileSync(get('--model'), 'utf8'); } catch (e) { console.error('cannot read model: ' + e.message); process.exit(2); } }
  else { console.error('error: need --model or --model-json\n' + HELP); process.exit(2); }
  let model; try { model = JSON.parse(raw); } catch (e) { console.error('error: model not valid JSON: ' + e.message); process.exit(2); }
  const r = analyze(model);
  if (argv.includes('--json')) { console.log(JSON.stringify(r, null, 2)); process.exit(r.count ? 1 : 0); }
  console.log(`concurrency-hole: ${r.count} hole(s) (atomicity ${r.atomicityViolations}, order ${r.orderViolations})`);
  console.log('  ' + r.explain);
  process.exit(r.count ? 1 : 0);
}

// ---- selftest: both classes + the order/atomicity split -------------------
function selftest() {
  let fails = 0;
  const ck = (n, c, extra) => { console.log((c ? 'ok   ' : 'FAIL ') + n + (extra && !c ? '  [' + extra + ']' : '')); if (!c) fails++; };

  // two concurrent writes to the same resource -> atomicity-violation (lost update)
  const ww = analyze({ events: [{ id: 'w1', resource: 'balance', op: 'write' }, { id: 'w2', resource: 'balance', op: 'write' }], edges: [] });
  ck('concurrent write/write -> hole (atomicity)', ww.count === 1 && ww.holes[0].type === 'atomicity-violation');

  // write then read WITH a happens-before edge -> ordered -> no hole
  const ordered = analyze({ events: [{ id: 'w', resource: 'r', op: 'write' }, { id: 'rd', resource: 'r', op: 'read' }], edges: [['w', 'rd']] });
  ck('ordered write->read -> no hole', ordered.count === 0);

  // concurrent read/write -> order-violation
  const rw = analyze({ events: [{ id: 'rd', resource: 'x', op: 'read' }, { id: 'w', resource: 'x', op: 'write' }], edges: [] });
  ck('concurrent read/write -> hole (order)', rw.count === 1 && rw.holes[0].type === 'order-violation');

  // concurrent read/read -> NOT a hole (no write)
  const rr = analyze({ events: [{ id: 'r1', resource: 'x', op: 'read' }, { id: 'r2', resource: 'x', op: 'read' }], edges: [] });
  ck('concurrent read/read -> no hole', rr.count === 0);

  // different resources -> no hole even if concurrent writes
  const diff = analyze({ events: [{ id: 'a', resource: 'x', op: 'write' }, { id: 'b', resource: 'y', op: 'write' }], edges: [] });
  ck('different resources -> no hole', diff.count === 0);

  // transitive ordering a->b->c removes the a~c hole
  const trans = analyze({ events: [{ id: 'a', resource: 'r', op: 'write' }, { id: 'b', resource: 'r', op: 'read' }, { id: 'c', resource: 'r', op: 'write' }], edges: [['a', 'b'], ['b', 'c']] });
  ck('transitive a->b->c ordered -> no hole', trans.count === 0, JSON.stringify(trans.holes));

  // mixed: one ordered pair + one concurrent write pair
  const mixed = analyze({
    events: [{ id: 'a', resource: 'r', op: 'write' }, { id: 'b', resource: 'r', op: 'write' }, { id: 'c', resource: 'r', op: 'write' }],
    edges: [['a', 'b']], // a-b ordered; c concurrent with both
  });
  ck('c concurrent with a and b -> 2 holes', mixed.count === 2 && mixed.atomicityViolations === 2);

  // CLI both classes
  const { spawnSync } = require('child_process');
  const run = (args) => spawnSync(process.execPath, [__filename, ...args], { encoding: 'utf8', timeout: 15000 });
  const c1 = run(['--model-json', JSON.stringify({ events: [{ id: 'w1', resource: 'b', op: 'write' }, { id: 'w2', resource: 'b', op: 'write' }], edges: [] })]);
  ck('CLI hole exits 1', c1.status === 1 && /atomicity/.test(c1.stdout));
  const c2 = run(['--model-json', JSON.stringify({ events: [{ id: 'w', resource: 'b', op: 'write' }, { id: 'r', resource: 'b', op: 'read' }], edges: [['w', 'r']] })]);
  ck('CLI no-hole exits 0', c2.status === 0 && /no concurrency holes/.test(c2.stdout));

  console.log(fails ? `SELFTEST FAILED (${fails})` : 'SELFTEST OK');
  return fails === 0;
}

if (require.main === module) main();
module.exports = { analyze, closure };
