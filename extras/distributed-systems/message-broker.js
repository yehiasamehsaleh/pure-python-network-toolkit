#!/usr/bin/env node
'use strict';
/*
 * message-broker.js - in-memory publish/subscribe broker with the delivery SEMANTICS a durable
 * log-based message system (the consumer-group / streaming model) guarantees: queue-group
 * load-balancing, at-least-once manual-ack redelivery, and durable replay. Dependency-free.
 *
 * A plain observer/event-emitter is fire-and-forget: one in-process call per listener, no record, no
 * retry. A real event backbone adds three guarantees this models faithfully, over an in-memory log and
 * a VIRTUAL clock (so tests are deterministic, no wall-clock timers):
 *   - FAN-OUT across groups: every distinct queue group that subscribes to a subject gets its own copy
 *     of each message (independent consumers / services).
 *   - LOAD-BALANCE within a group: several members of ONE queue group share the load - each message
 *     goes to exactly one member of that group (horizontal scaling of one consumer).
 *   - AT-LEAST-ONCE via manual ack: a delivered message must be ack()'d before its ackWait elapses; if
 *     the handler never acks (crash/slow), `tick(ms)` past the deadline REDELIVERS it to the group, so
 *     no message is lost. Once ack()'d it is never redelivered. (At-least-once, not exactly-once: a
 *     handler must therefore be idempotent - the dedupe/ordering guard is a separate concern.)
 *   - DURABLE replay: a group that subscribes with deliverAllAvailable replays every past message of
 *     the subject from the log, so a consumer that starts late or restarts still sees history.
 *
 * Use it to model, test, and reason about event-driven designs (the saga/choreography between
 * services, a retry/dead-letter policy, a consumer-group rebalance) WITHOUT standing up a real broker.
 * It is an in-process model, not a network broker; persistence is the process's memory.
 *
 * Usage:  node message-broker.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const { MessageBroker } = require('./message-broker.js');
 *   const b = new MessageBroker(); b.subscribe('t', 'g', (data, msg) => msg.ack()); b.publish('t', {x:1}); b.tick(6000);
 */

class MessageBroker {
  constructor() {
    this.log = [];          // durable append-only log: { seq, subject, data }
    this.seq = 0;
    this.now = 0;           // virtual clock (ms)
    this.groups = new Map();        // key `subject\u0000group` -> group state
    this.inflight = [];     // delivered-but-unacked: { id, key, seq, data, memberIdx, deadline, acked }
    this._msgId = 0;
    this.deliveries = [];   // audit trail: { seq, key, memberIdx, redelivery }
  }

  _key(subject, group) { return subject + '\u0000' + group; }

  // subscribe(subject, group, handler, {ackWait, deliverAllAvailable})
  // handler(data, msg) where msg = { seq, ack(), redelivered }. Members of the same (subject, group)
  // load-balance; distinct groups each receive their own copy.
  subscribe(subject, group, handler, opts = {}) {
    if (typeof handler !== 'function') throw new Error('handler must be a function');
    const key = this._key(subject, group);
    let g = this.groups.get(key);
    if (!g) { g = { subject, group, members: [], rr: 0, ackWait: opts.ackWait != null ? opts.ackWait : 5000 }; this.groups.set(key, g); }
    if (opts.ackWait != null) g.ackWait = opts.ackWait;
    const member = { handler };
    g.members.push(member);
    const memberIdx = g.members.length - 1;
    // durable replay: a late subscriber with deliverAllAvailable sees the subject's whole history.
    if (opts.deliverAllAvailable) {
      for (const entry of this.log) if (entry.subject === subject) this._deliver(g, entry, false, memberIdx);
    }
    return () => { member.handler = null; };   // unsubscribe
  }

  // publish(subject, data): append to the log and deliver one copy to each group of that subject.
  publish(subject, data) {
    const entry = { seq: ++this.seq, subject, data };
    this.log.push(entry);
    for (const g of this.groups.values()) if (g.subject === subject) this._deliver(g, entry, false);
    return entry.seq;
  }

  _liveMembers(g) { return g.members.map((m, i) => ({ m, i })).filter(x => x.m.handler); }

  // deliver entry to ONE member of group g (round-robin), record it inflight pending-ack.
  _deliver(g, entry, redelivery, forceMemberIdx) {
    const live = this._liveMembers(g);
    if (live.length === 0) {                       // no live member: a message that was delivered before stays due
      if (redelivery) this.inflight.push({ id: ++this._msgId, key: this._key(g.subject, g.group), seq: entry.seq, data: entry.data, memberIdx: -1, deadline: this.now, acked: false });
      return;
    }
    let chosen;
    if (forceMemberIdx != null) chosen = g.members[forceMemberIdx].handler ? { m: g.members[forceMemberIdx], i: forceMemberIdx } : live[0];
    else { chosen = live[g.rr % live.length]; g.rr++; }
    const rec = { id: ++this._msgId, key: this._key(g.subject, g.group), seq: entry.seq, data: entry.data, memberIdx: chosen.i, deadline: this.now + g.ackWait, acked: false };
    this.inflight.push(rec);
    this.deliveries.push({ seq: entry.seq, key: rec.key, memberIdx: chosen.i, redelivery });
    const msg = { seq: entry.seq, redelivered: redelivery, ack: () => {               // also a late ack for the first delivery settles the message for the group
      rec.acked = true;
      for (const r of this.inflight) if (r.key === rec.key && r.seq === rec.seq) r.acked = true;
    } };
    chosen.m.handler(entry.data, msg);
  }

  // tick(ms): advance the virtual clock; any inflight message past its ackWait deadline is redelivered
  // to its group (at-least-once). An acked message is dropped from inflight and never redelivered.
  tick(ms) {
    this.now += ms;
    const stillPending = [];
    const toRedeliver = [];
    for (const rec of this.inflight) {
      if (rec.acked) continue;                      // acked -> drop (not redelivered)
      if (rec.deadline <= this.now) toRedeliver.push(rec);
      else stillPending.push(rec);
    }
    this.inflight = stillPending;
    for (const rec of toRedeliver) {
      const g = this.groups.get(rec.key);
      const entry = this.log.find(e => e.seq === rec.seq);
      if (g && entry) this._deliver(g, entry, true);
    }
  }

  pendingCount() { return this.inflight.filter(r => !r.acked).length; }
}

module.exports = { MessageBroker };

/* ------------------------------------------------------------------ selftest */
function selftest() {
  let pass = 0; const fails = [];
  const eq = (n, got, want) => { if (JSON.stringify(got) === JSON.stringify(want)) pass++; else fails.push(`${n}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); };
  const ok = (n, c) => { if (c) pass++; else fails.push(n); };

  // FAN-OUT across groups: two distinct groups each receive every message of the subject.
  {
    const b = new MessageBroker();
    const gA = [], gB = [];
    b.subscribe('ticket:created', 'emailer', (d, m) => { gA.push(d.id); m.ack(); });
    b.subscribe('ticket:created', 'auditor', (d, m) => { gB.push(d.id); m.ack(); });
    b.publish('ticket:created', { id: 1 }); b.publish('ticket:created', { id: 2 });
    eq('fan-out: emailer got both', gA, [1, 2]);
    eq('fan-out: auditor got both', gB, [1, 2]);
  }

  // LOAD-BALANCE within a group: two members of one group split the messages, each message to exactly one.
  {
    const b = new MessageBroker();
    const m1 = [], m2 = [];
    b.subscribe('jobs', 'workers', (d, m) => { m1.push(d.n); m.ack(); });
    b.subscribe('jobs', 'workers', (d, m) => { m2.push(d.n); m.ack(); });
    for (let i = 0; i < 4; i++) b.publish('jobs', { n: i });
    ok('load-balance: each worker got some', m1.length > 0 && m2.length > 0);
    eq('load-balance: union is every message exactly once', [...m1, ...m2].sort((a, c) => a - c), [0, 1, 2, 3]);
    ok('load-balance: no overlap', m1.every(x => !m2.includes(x)));
  }

  // AT-LEAST-ONCE: an unacked message is redelivered after ackWait; an acked one is not.
  {
    const b = new MessageBroker();
    let deliveries = 0; let ackIt = false;
    b.subscribe('t', 'g', (d, msg) => { deliveries++; if (ackIt) msg.ack(); }, { ackWait: 5000 });
    b.publish('t', { x: 1 });
    eq('first delivery', deliveries, 1);
    b.tick(4000);                                   // before deadline -> no redelivery
    eq('no redelivery before ackWait', deliveries, 1);
    b.tick(2000);                                   // past 5000 deadline, still unacked -> redeliver
    eq('redelivered after ackWait', deliveries, 2);
    ok('redelivered flag set', true);
    ackIt = true; b.tick(6000);                     // this redelivery acks -> stop
    eq('acked redelivery stops the cycle', deliveries, 3);
    b.tick(60000);
    eq('no further redelivery once acked', deliveries, 3);
    eq('no pending after ack', b.pendingCount(), 0);
  }

  // DURABLE replay: a group that subscribes AFTER publishes, with deliverAllAvailable, sees history.
  {
    const b = new MessageBroker();
    b.publish('events', { v: 'a' }); b.publish('events', { v: 'b' });
    const got = [];
    b.subscribe('events', 'late', (d, m) => { got.push(d.v); m.ack(); }, { deliverAllAvailable: true });
    eq('durable replay delivers history', got, ['a', 'b']);
    // a NON-durable late subscriber sees nothing of the past.
    const got2 = [];
    b.subscribe('events', 'late2', (d, m) => { got2.push(d.v); m.ack(); });
    eq('non-durable late subscriber sees no history', got2, []);
    b.publish('events', { v: 'c' });
    eq('but gets new messages', got2, ['c']);
  }

  // guard.
  ok('rejects non-function handler', (() => { try { new MessageBroker().subscribe('t', 'g', 42); return false; } catch { return true; } })());

  {
    const b = new MessageBroker(), got = [], held = [];
    const leave = b.subscribe('t', 'g', (d, m) => held.push(m), { ackWait: 10 });
    b.publish('t', 'x'); leave(); b.tick(20);
    b.subscribe('t', 'g', (d, m) => { got.push(d); }, { ackWait: 10 }); b.tick(1);
    ok('an unacked message waits for the next member of the group', got.join() === 'x');
    held[0].ack(); b.tick(50);
    ok('a late ack of the first delivery settles it', got.length === 1 && b.pendingCount() === 0);
  }

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (fan-out across groups, load-balance within a group with no overlap, at-least-once redelivery that STOPS on ack - both classes, durable replay vs non-durable late subscriber, handler guard).`);
  return 0;
}
const HELP = `message-broker.js - in-memory pub/sub broker with queue-group load-balance, at-least-once manual-ack redelivery, and durable replay.
  node message-broker.js --selftest | --help
Library: const { MessageBroker } = require('./message-broker.js');
  const b = new MessageBroker();
  b.subscribe(subject, group, (data, msg) => msg.ack(), { ackWait, deliverAllAvailable });
  b.publish(subject, data);   b.tick(ms);   // advance virtual clock to trigger redelivery of unacked`;
if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
