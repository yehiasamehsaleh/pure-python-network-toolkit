#!/usr/bin/env node
'use strict';

/*
 * net-delay.js - network performance calculator: packet delay / RTT across a
 * store-and-forward path, bottleneck throughput, HTTP object-transfer time, and
 * max-min fair-share bandwidth allocation (including a non-responsive UDP flow
 * and per-flow rate caps).
 *
 * Absolute: net-delay.js
 * Relative: tools/net-delay.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline, deterministic.
 *
 * Model (one-way nodal delay of a packet over a path of N links, store-and-forward):
 *   d_nodal = d_proc + d_queue + SUM_links(d_trans) + SUM_links(d_prop)
 *   d_trans(link) = packet_bits / link_rate_bps          (serialisation onto the link)
 *   d_prop(link)  = link_length_m / propagation_speed    (speed default 2e8 m/s)
 * The packet is transmitted once per link it crosses (store-and-forward at each
 * intermediate node), so an A->router->C path transmits the packet twice.
 * RTT = forward one-way + reverse one-way; for a symmetric path with an equal-size
 * reply, RTT = 2 * d_nodal (queueing is then counted in both directions).
 *
 * Modes (first arg):
 *   delay      components + one-way + RTT from a full link list
 *   solve      given RTT and all-but-one component, solve for queue | size | length
 *   throughput end-to-end throughput = min(link rates) over a path (bottleneck)
 *   http       object-transfer time: non-persistent / persistent / parallel (RTT count)
 *   fairness   max-min fair share over a flow<->link incidence (+ non-responsive, +caps)
 *   --selftest run all known-answer + both-class checks (exit 0 ok / 1 fail)
 *
 * Units: lengths in metres (km helper accepted as "<n>km"), rates in bits/s
 * (accept "2Mbps"/"200Mbit"), sizes in bytes. Delays printed in ms.
 */

const EPS = 1e-9;

// ---- unit parsing ---------------------------------------------------------
function parseRate(s) {            // -> bits per second
  if (typeof s === 'number') return s;
  const m = String(s).trim().match(/^([\d.]+)\s*([a-zA-Z]*)$/);
  if (!m) throw new Error('bad rate: ' + s);
  const v = parseFloat(m[1]); const u = m[2].toLowerCase();
  const mul = { '': 1, 'bps': 1, 'bit': 1, 'bits': 1, 'b': 1,
    'kbps': 1e3, 'kbit': 1e3, 'k': 1e3,
    'mbps': 1e6, 'mbit': 1e6, 'm': 1e6,
    'gbps': 1e9, 'gbit': 1e9, 'g': 1e9 };
  if (!(u in mul)) throw new Error('bad rate unit: ' + s);
  return v * mul[u];
}
function parseLen(s) {             // -> metres
  if (typeof s === 'number') return s;
  const m = String(s).trim().match(/^([\d.]+)\s*([a-zA-Z]*)$/);
  if (!m) throw new Error('bad length: ' + s);
  const v = parseFloat(m[1]); const u = m[2].toLowerCase();
  const mul = { '': 1, 'm': 1, 'km': 1e3 };
  if (!(u in mul)) throw new Error('bad length unit: ' + s);
  return v * mul[u];
}

// ---- core delay model -----------------------------------------------------
// links: [{ lengthM, bps }], sizeBytes, procPerNode (s), queueTotal (s), speed (m/s)
function pathDelay(links, sizeBytes, opt) {
  opt = opt || {};
  const speed = opt.speed == null ? 2e8 : opt.speed;
  const proc = opt.procPerNode == null ? 0 : opt.procPerNode;
  const queue = opt.queueTotal == null ? 0 : opt.queueTotal;
  const bits = sizeBytes * 8;
  let dTrans = 0, dProp = 0;
  for (const l of links) {
    dTrans += bits / l.bps;
    dProp += l.lengthM / speed;
  }
  // processing happens at every node that forwards the packet onto a link;
  // for a path of N links, N transmissions each preceded by processing.
  const dProc = proc * links.length;
  const dNodal = dTrans + dProp + dProc + queue;
  return { dTrans, dProp, dProc, dQueue: queue, dNodal };
}

// solve for one unknown from a measured one-way delay `target` (seconds).
// kind: 'queue' | 'size' | 'length'. links describe the KNOWN links; for 'size'
// and 'length' all links share the same unknown where noted.
function solveUnknown(kind, target, links, sizeBytes, opt) {
  opt = opt || {};
  const speed = opt.speed == null ? 2e8 : opt.speed;
  const proc = (opt.procPerNode == null ? 0 : opt.procPerNode) * links.length;
  if (kind === 'queue') {
    const d = pathDelay(links, sizeBytes, { speed, procPerNode: opt.procPerNode, queueTotal: 0 });
    return target - d.dNodal;                       // one-way queueing delay (s)
  }
  if (kind === 'size') {
    // target = proc + queue + prop + bits*SUM(1/bps); solve bits
    const queue = opt.queueTotal || 0;
    let prop = 0, inv = 0;
    for (const l of links) { prop += l.lengthM / speed; inv += 1 / l.bps; }
    const bits = (target - proc - queue - prop) / inv;
    return bits / 8;                                 // bytes
  }
  if (kind === 'length') {
    // one unknown link length added to the fixed-length links; solve total extra length.
    // target = proc + queue + trans + (fixedProp + extraLen/speed); solve extraLen
    const queue = opt.queueTotal || 0;
    const bits = sizeBytes * 8;
    let trans = 0, fixedProp = 0;
    for (const l of links) { trans += bits / l.bps; fixedProp += l.lengthM / speed; }
    const extraMetres = (target - proc - queue - trans - fixedProp) * speed;
    return extraMetres;                              // metres
  }
  throw new Error('unknown solve kind: ' + kind);
}

// ---- throughput -----------------------------------------------------------
function bottleneck(rates) { return Math.min.apply(null, rates); }

// ---- HTTP object transfer -------------------------------------------------
// rttS: round-trip; objects: count; each object transmit time txS (optional).
// mode: 'nonpersistent' (2 RTT/object: 1 to open TCP, 1 for request+1st byte),
//       'persistent'    (1 RTT setup + 1 RTT per object, reusing the connection),
//       'parallel'      (non-persistent but P parallel connections).
function httpTransfer(mode, rttS, objects, txS, parallel) {
  txS = txS || 0; parallel = parallel || 1;
  if (mode === 'nonpersistent') {
    const per = 2 * rttS + txS;                     // open + request/response
    return { rtts: 2 * objects, seconds: objects * per };
  }
  if (mode === 'persistent') {                      // 1 setup RTT, then 1 RTT/object
    const seconds = rttS + objects * (rttS + txS);
    return { rtts: 1 + objects, seconds };
  }
  if (mode === 'parallel') {
    const rounds = Math.ceil(objects / parallel);
    const per = 2 * rttS + txS;
    return { rtts: 2 * rounds, seconds: rounds * per };
  }
  throw new Error('unknown http mode: ' + mode);
}

// ---- max-min fair share ---------------------------------------------------
// flows: [{ id, links:[linkId...], fixed?:rate (non-responsive/UDP), cap?:rate }]
// links: { linkId: capacity }
// Progressive filling: raise all un-frozen responsive flows equally until a link
// saturates; freeze flows bottlenecked there; repeat. Non-responsive (fixed) flows
// consume their fixed rate up front; capped flows freeze at their cap.
function maxMinFair(flows, linkCap) {
  const rate = {};            // id -> rate
  const frozen = {};          // id -> bool
  for (const f of flows) {
    if (f.fixed != null) { rate[f.id] = f.fixed; frozen[f.id] = true; }
    else { rate[f.id] = 0; frozen[f.id] = false; }
  }
  const used = {};            // linkId -> bandwidth already committed (frozen flows)
  for (const lk of Object.keys(linkCap)) used[lk] = 0;
  for (const f of flows) if (frozen[f.id]) for (const lk of f.links) used[lk] += rate[f.id];

  let guard = 0;
  while (flows.some(f => !frozen[f.id]) && guard++ < 10000) {
    // active flows per link (not frozen) and residual capacity
    const activeOn = {}; for (const lk of Object.keys(linkCap)) activeOn[lk] = 0;
    for (const f of flows) if (!frozen[f.id]) for (const lk of f.links) activeOn[lk]++;
    // smallest equal increment delta such that some link with active flows saturates
    let delta = Infinity, satLink = null;
    for (const lk of Object.keys(linkCap)) {
      if (activeOn[lk] === 0) continue;
      const residual = linkCap[lk] - used[lk];
      // current equal share baseline = min rate among active flows on lk (they are all equal
      // because we raise them together from a common level); use per-flow residual rise.
      const rise = residual / activeOn[lk];
      if (rise < delta - EPS) { delta = rise; satLink = lk; }
    }
    // also stop at the tightest cap among active flows
    let capFlow = null;
    for (const f of flows) {
      if (frozen[f.id] || f.cap == null) continue;
      const room = f.cap - rate[f.id];
      if (room < delta - EPS) { delta = room; capFlow = f; satLink = null; }
    }
    if (!isFinite(delta)) break;
    for (const f of flows) if (!frozen[f.id]) { rate[f.id] += delta; for (const lk of f.links) used[lk] += delta; }
    // freeze flows on the saturated link, or the capped flow
    if (capFlow) { frozen[capFlow.id] = true; }
    if (satLink != null) {
      for (const f of flows) if (!frozen[f.id] && f.links.includes(satLink)) frozen[f.id] = true;
    }
    // also freeze any flow that just hit its cap
    for (const f of flows) if (!frozen[f.id] && f.cap != null && rate[f.id] >= f.cap - EPS) frozen[f.id] = true;
  }
  return rate;
}

// ---- formatting -----------------------------------------------------------
function ms(s) { return (s * 1000); }
function round(x, n) { const p = Math.pow(10, n == null ? 4 : n); return Math.round(x * p) / p; }

// ---- selftest -------------------------------------------------------------
function approx(a, b, tol) { return Math.abs(a - b) <= (tol == null ? 1e-6 : tol); }
// sliding-window / ARQ pipelining efficiency. a = d_prop/d_trans; error-free line
// utilization U = min(1, W/(1+2a)): stop-and-wait is W=1 -> 1/(1+2a); Go-Back-N and
// Selective-Repeat have the SAME error-free utilization (they differ only in how
// many frames a loss forces to be resent). optimalWindow = ceil(1+2a) fills the pipe.
function arqEfficiency(a, window) {
  if (a < 0 || window < 1) throw new Error('a>=0 and window>=1 required');
  const denom = 1 + 2 * a;
  const utilization = Math.min(1, window / denom);
  return { a, window, utilization, optimalWindow: Math.ceil(denom) };
}

function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) { pass++; } else { fail++; console.error('FAIL: ' + name); } };

  // --- delay components: A->router->C, 250 B, 2 Mbit/s links, L1=1km L3=300km, s=1e8 ---
  const links_ac = [{ lengthM: 1000, bps: 2e6 }, { lengthM: 300000, bps: 2e6 }];
  const d = pathDelay(links_ac, 250, { speed: 1e8 });
  ok('delay: d_trans total = 2 ms', approx(ms(d.dTrans), 2, 1e-6));        // 2 links x 1 ms
  ok('delay: d_prop total = 3.01 ms', approx(ms(d.dProp), 3.01, 1e-6));    // 301 km / 1e8 m/s
  ok('delay: one-way no-queue = 5.01 ms', approx(ms(d.dNodal), 5.01, 1e-6));

  // --- solve queueing delay from a measured RTT=20 ms (one-way 10 ms) ---
  const qOneWay = solveUnknown('queue', 0.010, links_ac, 250, { speed: 1e8 });
  ok('solve: one-way queue (exact) = 4.99 ms', approx(ms(qOneWay), 4.99, 1e-6));
  ok('solve: RTT queue (exact) = 9.98 ms', approx(ms(2 * qOneWay), 9.98, 1e-6));
  // if propagation is rounded to 3 ms: one-way queue = 5 ms, RTT queue = 10 ms
  const dRound = pathDelay([{ lengthM: 300000, bps: 2e6 }, { lengthM: 0, bps: 2e6 }], 250, { speed: 1e8 });
  ok('solve: rounded-prop RTT queue = 10 ms', approx(ms(2 * (0.010 - dRound.dNodal)), 10, 1e-6));

  // --- solve packet size from RTT=65 ms (one-way 32.5 ms, prop 3 ms over 300 km, 2 links) ---
  const sz = solveUnknown('size', 0.0325, [{ lengthM: 300000, bps: 2e6 }, { lengthM: 0, bps: 2e6 }], 0, { speed: 1e8 });
  ok('solve: packet size = 3687.5 byte', approx(sz, 3687.5, 1e-3));        // 29500 bit

  // --- solve an unknown link length from RTT=32 ms (one-way 16 ms, 1000 B, other link 300 km) ---
  const len = solveUnknown('length', 0.016, [{ lengthM: 300000, bps: 2e6 }, { lengthM: 0, bps: 2e6 }], 1000, { speed: 1e8 });
  ok('solve: unknown link length = 500 km', approx(len, 500000, 1e-3));

  // --- throughput bottleneck ---
  ok('throughput = min(Rs,Rc)=2 Mbps', bottleneck([5e6, 2e6, 10e6]) === 2e6);

  // --- HTTP transfer: non-persistent vs persistent (10 objects, RTT=100 ms, tx~0) ---
  const np = httpTransfer('nonpersistent', 0.1, 10, 0);
  const ps = httpTransfer('persistent', 0.1, 10, 0);
  ok('HTTP non-persistent = 20 RTT', np.rtts === 20);
  ok('HTTP persistent = 11 RTT', ps.rtts === 11);
  ok('HTTP persistent faster', ps.seconds < np.seconds);

  // --- max-min fairness: X{A,B,C}=200, Y{A,D}=200 => A=B=C=66.67, D=133.33 ---
  const fa = maxMinFair(
    [{ id: 'A', links: ['X', 'Y'] }, { id: 'B', links: ['X'] }, { id: 'C', links: ['X'] }, { id: 'D', links: ['Y'] }],
    { X: 200, Y: 200 });
  ok('fair A=66.67', approx(fa.A, 200 / 3, 1e-3));
  ok('fair B=66.67', approx(fa.B, 200 / 3, 1e-3));
  ok('fair C=66.67', approx(fa.C, 200 / 3, 1e-3));
  ok('fair D=133.33', approx(fa.D, 400 / 3, 1e-3));

  // --- a non-responsive (UDP) flow grabs its link, starving responsive flows that share it ---
  const fb = maxMinFair(
    [{ id: 'A', links: ['Y'] }, { id: 'B', links: ['X'] }, { id: 'C', links: ['Y'] }, { id: 'D', links: ['Y'], fixed: 200 }],
    { X: 200, Y: 200 });
  ok('UDP D=200 (fixed)', approx(fb.D, 200, 1e-6));
  ok('UDP starves A=0', approx(fb.A, 0, 1e-6));
  ok('UDP starves C=0', approx(fb.C, 0, 1e-6));
  ok('B unaffected =200', approx(fb.B, 200, 1e-6));

  // --- a flow rate-capped below its fair share yields the slack; the others keep their share ---
  const fc = maxMinFair(
    [{ id: 'A', links: ['X'] }, { id: 'B', links: ['X'] }, { id: 'C', links: ['X'] }, { id: 'D', links: ['Y'], cap: 50 }],
    { X: 200, Y: 200 });
  ok('cap D=50', approx(fc.D, 50, 1e-6));
  ok('capped: A=66.67', approx(fc.A, 200 / 3, 1e-3));

  // --- both-class negative control: a flow alone on an idle link gets the FULL link, not a share ---
  const solo = maxMinFair([{ id: 'Z', links: ['W'] }], { W: 200 });
  ok('negative control: solo flow = full 200 (not throttled)', approx(solo.Z, 200, 1e-6));

  // --- ARQ / sliding-window pipelining efficiency: U = min(1, W/(1+2a)) ---
  ok('arq: stop-and-wait a=1 => U=1/3', approx(arqEfficiency(1, 1).utilization, 1 / 3, 1e-6));
  ok('arq: window 2, a=1 => U=2/3', approx(arqEfficiency(1, 2).utilization, 2 / 3, 1e-6));
  ok('arq: window 3, a=1 => U=1 (pipe exactly full)', approx(arqEfficiency(1, 3).utilization, 1, 1e-9));
  ok('arq: window 7, a=1 => U=1 (capped at 1)', approx(arqEfficiency(1, 7).utilization, 1, 1e-9));
  ok('arq: a=0 (no prop) => U=1 even for W=1', approx(arqEfficiency(0, 1).utilization, 1, 1e-9));
  ok('arq: optimal window a=1 => 3', arqEfficiency(1, 1).optimalWindow === 3);
  // negative control: a long fat link (large a) with a tiny window is very inefficient
  ok('arq control: a=10,W=1 => U<0.05 (inefficient)', arqEfficiency(10, 1).utilization < 0.05);

  console.log(pass + '/' + (pass + fail) + ' checks passed');
  if (fail) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

// ---- CLI ------------------------------------------------------------------
function getFlag(args, name, def) {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : def;
}
function parseLinks(spec) {
  // "1km@2Mbps,300km@2Mbps"
  return spec.split(',').map(s => {
    const [len, rate] = s.split('@');
    return { lengthM: parseLen(len), bps: parseRate(rate) };
  });
}
function help() {
  console.log(`net-delay.js - network performance calculator
Usage:
  node net-delay.js delay --links "1km@2Mbps,300km@2Mbps" --size 250 [--speed 1e8] [--proc 0] [--queue 0] [--rtt]
  node net-delay.js solve queue|size|length --rtt 20ms --links "..." [--size 250] [--speed 1e8]
  node net-delay.js throughput --rates "5Mbps,2Mbps,10Mbps"
  node net-delay.js http nonpersistent|persistent|parallel --rtt 100ms --objects 10 [--tx 0] [--parallel 6]
  node net-delay.js fairness --flows "A:X,Y B:X C:X D:Y" --links "X=200 Y=200" [--fixed D=200] [--cap D=50]
  node net-delay.js arq --a 1 --window 7            (sliding-window efficiency U=min(1,W/(1+2a)))
  node net-delay.js arq --links "300km@2Mbps" --size 1000 --window 1   (compute a from one link)
  node net-delay.js --selftest
Notes: delays reported in ms; propagation speed default 2e8 m/s (use --speed 1e8 where the medium propagates at 1e8 m/s).`);
}
function parseTime(s) { // "20ms"/"0.02"/"20" -> seconds
  const m = String(s).trim().match(/^([\d.eE+-]+)\s*(ms|s|us|ns)?$/);
  if (!m) throw new Error('bad time: ' + s);
  const v = parseFloat(m[1]); const u = m[2] || 's';
  return { ms: v / 1000, s: v, us: v / 1e6, ns: v / 1e9 }[u];
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) return help();
  const mode = args[0];
  try {
    if (mode === 'delay') {
      const links = parseLinks(getFlag(args, '--links'));
      const size = parseFloat(getFlag(args, '--size'));
      const speed = parseFloat(getFlag(args, '--speed', '2e8'));
      const proc = parseTime(getFlag(args, '--proc', '0'));
      const queue = parseTime(getFlag(args, '--queue', '0'));
      const d = pathDelay(links, size, { speed, procPerNode: proc, queueTotal: queue });
      console.log(JSON.stringify({
        d_trans_ms: round(ms(d.dTrans)), d_prop_ms: round(ms(d.dProp)),
        d_proc_ms: round(ms(d.dProc)), d_queue_ms: round(ms(d.dQueue)),
        one_way_ms: round(ms(d.dNodal)), rtt_ms: round(ms(2 * d.dNodal))
      }, null, 2));
    } else if (mode === 'solve') {
      const kind = args[1];
      const rtt = parseTime(getFlag(args, '--rtt'));
      const oneWay = rtt / 2;
      const links = parseLinks(getFlag(args, '--links'));
      const size = parseFloat(getFlag(args, '--size', '0'));
      const speed = parseFloat(getFlag(args, '--speed', '2e8'));
      const queue = parseTime(getFlag(args, '--queue', '0'));
      const r = solveUnknown(kind, oneWay, links, size, { speed, queueTotal: queue });
      if (kind === 'queue') console.log(JSON.stringify({ one_way_queue_ms: round(ms(r)), rtt_queue_ms: round(ms(2 * r)) }, null, 2));
      else if (kind === 'size') console.log(JSON.stringify({ size_bytes: round(r, 3), size_bits: round(r * 8, 1) }, null, 2));
      else console.log(JSON.stringify({ length_m: round(r, 3), length_km: round(r / 1000, 4) }, null, 2));
    } else if (mode === 'throughput') {
      const rates = getFlag(args, '--rates').split(',').map(parseRate);
      console.log(JSON.stringify({ throughput_bps: bottleneck(rates), throughput_mbps: round(bottleneck(rates) / 1e6, 4) }, null, 2));
    } else if (mode === 'http') {
      const sub = args[1];
      const rtt = parseTime(getFlag(args, '--rtt'));
      const objects = parseInt(getFlag(args, '--objects', '1'), 10);
      const tx = parseTime(getFlag(args, '--tx', '0'));
      const par = parseInt(getFlag(args, '--parallel', '1'), 10);
      const r = httpTransfer(sub, rtt, objects, tx, par);
      console.log(JSON.stringify({ rtts: r.rtts, seconds: round(r.seconds, 6), ms: round(r.seconds * 1000, 3) }, null, 2));
    } else if (mode === 'fairness') {
      const flows = getFlag(args, '--flows').split(/\s+/).map(tok => {
        const [id, ls] = tok.split(':'); return { id, links: ls.split(',') };
      });
      const linkCap = {};
      getFlag(args, '--links').split(/\s+/).forEach(tok => { const [k, v] = tok.split('='); linkCap[k] = parseFloat(v); });
      const fixedArg = getFlag(args, '--fixed', '');
      if (fixedArg) fixedArg.split(/\s+/).forEach(t => { const [id, v] = t.split('='); const f = flows.find(x => x.id === id); if (f) f.fixed = parseFloat(v); });
      const capArg = getFlag(args, '--cap', '');
      if (capArg) capArg.split(/\s+/).forEach(t => { const [id, v] = t.split('='); const f = flows.find(x => x.id === id); if (f) f.cap = parseFloat(v); });
      const rate = maxMinFair(flows, linkCap);
      const out = {}; for (const k of Object.keys(rate)) out[k] = round(rate[k], 4);
      console.log(JSON.stringify(out, null, 2));
    } else if (mode === 'arq') {
      let a;
      if (getFlag(args, '--a') != null) a = parseFloat(getFlag(args, '--a'));
      else {
        const links = parseLinks(getFlag(args, '--links'));
        const size = parseFloat(getFlag(args, '--size'));
        const speed = parseFloat(getFlag(args, '--speed', '2e8'));
        const d = pathDelay(links, size, { speed });
        a = d.dProp / d.dTrans;
      }
      const window = parseInt(getFlag(args, '--window', '1'), 10);
      const r = arqEfficiency(a, window);
      console.log(JSON.stringify({ a: round(r.a, 6), window, utilization: round(r.utilization, 6), throughput_fraction: round(r.utilization, 6), optimal_window: r.optimalWindow }, null, 2));
    } else {
      help(); process.exit(1);
    }
  } catch (e) { console.error('error: ' + e.message); process.exit(1); }
}

if (require.main === module) main();
module.exports = { pathDelay, solveUnknown, bottleneck, httpTransfer, maxMinFair, arqEfficiency, parseRate, parseLen };
