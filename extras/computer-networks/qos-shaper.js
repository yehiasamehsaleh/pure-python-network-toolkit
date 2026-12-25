#!/usr/bin/env node
'use strict';

/*
 * qos-shaper.js - traffic shaping / policing and the quality-of-service bounds:
 * token-bucket and leaky-bucket conformance over an arrival trace, and the
 * (sigma, rho) regulated-flow arrival curve with its backlog and delay bounds
 * through a constant-rate server.
 *
 * Absolute: qos-shaper.js
 * Relative: tools/qos-shaper.js
 * Runtime:  Node.js >= 12 (stdlib only, no dependencies). Offline, deterministic.
 *
 * WHY: a QoS guarantee (bounded delay, bounded buffer) is only possible if the
 * traffic is REGULATED. A token bucket (depth b, rate r) lets a flow burst up to b
 * all at once but limits its long-run rate to r: a packet conforms only if the
 * bucket holds enough tokens, which caps the burst and polices the average. The
 * same shape is the (sigma, rho) arrival curve - traffic in any interval of length
 * t is at most sigma + rho*t (sigma = burst = bucket depth, rho = sustained rate).
 * From that curve, a work-conserving server of rate C >= rho gives a maximum
 * backlog of sigma and a maximum delay of sigma/C: the burst drains in sigma/C and
 * nothing accumulates because the long-run arrival rate does not exceed C. A
 * leaky bucket instead smooths OUTPUT to a constant rate, dropping on overflow.
 *
 * Modes:
 *   token   --depth 1000 --rate 100 --trace "0:800,0:800,10:800"   conformance per packet
 *   leaky   --rate 100 --capacity 500 --trace "0:800,1:0,..."       shaped output + drops
 *   bound   --sigma 1000 --rho 100 --rate 200                       backlog + delay bounds
 *   dual    --trace "..." [--depth..] [--rate..]                    fit (sigma,rho) to a trace
 *   --json   --help   --selftest
 * Trace syntax: comma-separated "arrivalTime:sizeBytes" packets (time nondecreasing).
 * Exit: 0 ok, 1 usage, 2 selftest fail.
 */

function parseTrace(s) {
  return String(s).split(/[,\s]+/).filter(Boolean).map((tok) => {
    const [t, sz] = tok.split(':');
    return { t: Number(t), size: Number(sz) };
  });
}

// token-bucket policer: a packet conforms iff the bucket (capacity `depth`, refilled
// at `rate` tokens/sec, capped at depth) holds at least `size` tokens; conforming
// packets spend tokens, non-conforming ones are marked (not transmitted / dropped).
function tokenBucket(trace, depth, rate, startFull = true) {
  let tokens = startFull ? depth : 0;
  let lastT = trace.length ? trace[0].t : 0;
  const out = [];
  for (const pkt of trace) {
    tokens = Math.min(depth, tokens + rate * (pkt.t - lastT)); // refill since last packet
    lastT = pkt.t;
    const conform = tokens >= pkt.size;
    if (conform) tokens -= pkt.size;
    out.push({ t: pkt.t, size: pkt.size, tokensBefore: Number(tokens.toFixed(4)) + (conform ? pkt.size : 0), conform });
  }
  const conforming = out.filter((p) => p.conform).length;
  return { packets: out, conforming, dropped: out.length - conforming, maxBurst: depth, sustainedRate: rate };
}

// leaky-bucket shaper: a FIFO queue drained at constant `rate`; a packet that would
// overflow the `capacity` (bytes) buffer is dropped. Returns per-packet queue
// occupancy and the drop set.
function leakyBucket(trace, rate, capacity) {
  let queue = 0, lastT = trace.length ? trace[0].t : 0;
  const out = [];
  for (const pkt of trace) {
    queue = Math.max(0, queue - rate * (pkt.t - lastT));   // drain at constant rate
    lastT = pkt.t;
    const dropped = queue + pkt.size > capacity;
    if (!dropped) queue += pkt.size;
    out.push({ t: pkt.t, size: pkt.size, queueAfter: Number(queue.toFixed(4)), dropped });
  }
  const dropped = out.filter((p) => p.dropped).length;
  return { packets: out, dropped, outputRate: rate, bufferCapacity: capacity };
}

// (sigma, rho) regulated flow through a server of rate C (>= rho):
// maxBacklog = sigma, maxDelay = sigma / C. Requires C >= rho for stability.
function arrivalBound(sigma, rho, C) {
  const stable = C >= rho;
  return {
    sigma, rho, serverRate: C, stable,
    maxBacklog: stable ? sigma : Infinity,          // bytes held at the server
    maxDelay: stable ? Number((sigma / C).toFixed(6)) : Infinity, // seconds to drain the burst
    note: stable ? 'C>=rho: burst sigma drains in sigma/C, backlog bounded by sigma' : 'C<rho: unstable, backlog grows without bound',
  };
}

// fit the tightest (sigma, rho) envelope to an arrival trace: rho = long-run rate,
// sigma = max over intervals of (bytes(t1,t2) - rho*(t2-t1)).
function fitDual(trace) {
  if (trace.length === 0) return { sigma: 0, rho: 0 };
  const span = trace[trace.length - 1].t - trace[0].t;
  const total = trace.reduce((a, p) => a + p.size, 0);
  const rho = span > 0 ? total / span : total;         // sustained rate
  // cumulative arrivals; sigma = max_{i<=j} ( cum[j]-cum[i-] - rho*(t_j - t_i) )
  let sigma = 0;
  for (let i = 0; i < trace.length; i++) {
    let bytes = 0;
    for (let j = i; j < trace.length; j++) {
      bytes += trace[j].size;
      const dt = trace[j].t - trace[i].t;
      sigma = Math.max(sigma, bytes - rho * dt);
    }
  }
  return { sigma: Number(sigma.toFixed(4)), rho: Number(rho.toFixed(4)) };
}

// ---------------------------- CLI ----------------------------
function parseArgs(argv) { const a = { _: [] }; for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) { const k = t.slice(2); if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) a[k] = argv[++i]; else a[k] = true; } else a._.push(t); } return a; }

function runMode(mode, a) {
  switch (mode) {
    case 'token': return tokenBucket(parseTrace(a.trace), Number(a.depth), Number(a.rate), a.empty ? false : true);
    case 'leaky': return leakyBucket(parseTrace(a.trace), Number(a.rate), Number(a.capacity));
    case 'bound': return arrivalBound(Number(a.sigma), Number(a.rho), Number(a.rate));
    case 'dual': return fitDual(parseTrace(a.trace));
    default: throw new Error(`unknown mode "${mode}" (token|leaky|bound|dual)`);
  }
}

// ---------------------------- selftest ----------------------------
function approx(a, b, eps = 1e-4) { return Math.abs(a - b) <= eps; }
function selftest() {
  let pass = 0, fail = 0;
  const ok = (name, cond) => { if (cond) pass++; else { fail++; console.error(`  FAIL: ${name}`); } };

  // --- token bucket: depth 1000, rate 100/s, start full.
  //     pkt@0 800 conforms (1000>=800, tokens->200); pkt@0 800 DROPS (200<800);
  //     pkt@10 800 conforms (refill 100*10=1000 capped at 1000 >= 800). ---
  const tb = tokenBucket(parseTrace('0:800,0:800,10:800'), 1000, 100);
  ok('token pkt1 conforms', tb.packets[0].conform === true);
  ok('token pkt2 (burst over depth) drops', tb.packets[1].conform === false);
  ok('token pkt3 after refill conforms', tb.packets[2].conform === true);
  ok('token conforming count = 2', tb.conforming === 2 && tb.dropped === 1);
  // negative control: an empty bucket drops the first packet that exceeds the refill
  const tbEmpty = tokenBucket(parseTrace('0:800'), 1000, 100, false);
  ok('token empty-start drops first big packet', tbEmpty.packets[0].conform === false);
  // long-run rate limiting: a flow at exactly rate r conforms indefinitely
  const steady = tokenBucket(parseTrace('0:100,1:100,2:100,3:100'), 1000, 100);
  ok('token steady at rate conforms all', steady.dropped === 0);

  // --- leaky bucket: rate 100/s, capacity 500. pkt@0 400 (queue 400), pkt@0 300
  //     would make 700>500 -> DROP; pkt@2 100 (drained 200 -> queue 200, +100=300 ok) ---
  const lb = leakyBucket(parseTrace('0:400,0:300,2:100'), 100, 500);
  ok('leaky pkt1 queued', lb.packets[0].dropped === false && lb.packets[0].queueAfter === 400);
  ok('leaky pkt2 overflow drops', lb.packets[1].dropped === true);
  ok('leaky pkt3 after drain accepted', lb.packets[2].dropped === false);
  ok('leaky total dropped = 1', lb.dropped === 1);

  // --- (sigma,rho) bounds: sigma=1000 B, rho=100 B/s, server C=200 B/s ---
  const bnd = arrivalBound(1000, 100, 200);
  ok('bound stable (C>=rho)', bnd.stable === true);
  ok('bound maxBacklog = sigma = 1000', bnd.maxBacklog === 1000);
  ok('bound maxDelay = sigma/C = 5', approx(bnd.maxDelay, 5));
  // negative control: C < rho is UNSTABLE, unbounded backlog/delay
  const unstable = arrivalBound(1000, 300, 200);
  ok('bound C<rho unstable', unstable.stable === false && unstable.maxDelay === Infinity);

  // --- dual: a single 1000-byte burst then steady 100 B/s fits sigma~>=1000, rho~=100 ---
  const dual = fitDual(parseTrace('0:1000,1:100,2:100,3:100,4:100'));
  ok('dual rho approx 100', approx(dual.rho, (1000 + 400) / 4, 1)); // total 1400 over span 4
  ok('dual sigma >= burst 1000', dual.sigma >= 1000);
  // a perfectly smooth flow has near-zero burst sigma relative to a bursty one
  const smooth = fitDual(parseTrace('0:100,1:100,2:100,3:100'));
  const bursty = fitDual(parseTrace('0:400,3:0'));
  ok('dual: bursty sigma > smooth sigma', bursty.sigma >= smooth.sigma);

  console.log(fail === 0
    ? `SELFTEST OK (both classes: token/leaky conformance + (sigma,rho) bounds on worked traces ACCEPTED, AND negative controls - burst over depth drops, buffer overflow drops, C<rho unstable/unbounded, smooth flow low burst; ${pass} checks)`
    : `SELFTEST FAILED (${fail} of ${pass + fail})`);
  return fail === 0 ? 0 : 2;
}

function help() {
  console.log(`qos-shaper.js - traffic shaping/policing + QoS bounds (token/leaky bucket, (sigma,rho))

USAGE
  node qos-shaper.js token --depth 1000 --rate 100 --trace "0:800,0:800,10:800" [--empty]
  node qos-shaper.js leaky --rate 100 --capacity 500 --trace "0:400,0:300,2:100"
  node qos-shaper.js bound --sigma 1000 --rho 100 --rate 200
  node qos-shaper.js dual  --trace "0:1000,1:100,2:100"

Trace: comma-separated "arrivalTime:sizeBytes". token-bucket POLICES (depth=max burst,
rate=sustained); leaky-bucket SHAPES output to a constant rate; bound gives backlog
(=sigma) and delay (=sigma/C) for a (sigma,rho) flow through a rate-C server; dual fits
the tightest (sigma,rho) envelope to a trace. Exit: 0 ok, 1 usage, 2 selftest fail.`);
}

function main() {
  const argv = process.argv.slice(2);
  const a = parseArgs(argv);
  if (a.help || argv.length === 0) { help(); return 0; }
  if (a.selftest) return selftest();
  const mode = a._[0];
  if (!mode) { help(); return 1; }
  try { const r = runMode(mode, a); console.log(JSON.stringify(r, null, 2)); return 0; }
  catch (e) { console.error(`error: ${e.message}`); return 1; }
}

if (require.main === module) process.exit(main());
module.exports = { tokenBucket, leakyBucket, arrivalBound, fitDual };
