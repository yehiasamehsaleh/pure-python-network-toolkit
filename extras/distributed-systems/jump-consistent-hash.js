#!/usr/bin/env node
/*
 * jump-consistent-hash.js - Lamping & Veach's jump consistent hash.
 *
 * WHAT: consistentHash(key, buckets) maps a 64-bit key to a bucket in [0, buckets) using
 *   "A Fast, Minimal Memory, Consistent Hash Algorithm" (Lamping & Veach, 2014). It needs no
 *   stored ring and no per-node state: just the key and the current bucket count.
 * WHY: when you shard keys across N buckets (servers, partitions, shards) you want two things:
 *   an even spread, and minimal remapping when N changes. Plain `key mod N` spreads evenly but
 *   remaps almost everything when N changes. Jump hash guarantees that growing N from n to n+1
 *   moves EXACTLY the ~1/(n+1) fraction of keys that land on the new bucket, and moves NO key
 *   between two old buckets. It runs in O(ln N) time and O(1) memory. The trick: a seeded LCG
 *   replays the same pseudo-random "jump" sequence for a given key, and each jump either lands
 *   in range (advance the candidate bucket) or overshoots (stop); the final candidate is the
 *   bucket. It is deterministic and portable: the same key+bucket count gives the same bucket
 *   on every machine.
 * WHERE: sharding keys over a numbered, append/shrink-at-the-end set of buckets. Its LIMITATION
 *   is the flip side of its statelessness: buckets are integer indices 0..N-1, so you can only
 *   add/remove the HIGHEST-numbered bucket cheaply. Removing an arbitrary middle node (keeping a
 *   named server offline) is a poor fit - for that use a hash RING with virtual nodes (see
 *   distributed-systems/tools/dist-primitives.js, chash mode), which this complements.
 * VALIDATE: `node jump-consistent-hash.js --selftest` checks published golden values
 *   (consistentHash(i,100) for i=0..19, and specific 64-bit keys at 11 and 100001 buckets),
 *   the monotonic-remapping invariant (growing n->n+1 keeps a key on its bucket OR moves it to
 *   the new top bucket, never between two old ones), the ~1/(n+1) move fraction, an even spread,
 *   and that buckets<=0 is rejected.
 * DEFEND: jump hash is not keyed, so an attacker who controls keys can aim many at one bucket
 *   (load-skew DoS). If keys are adversarial, hash them through a keyed function first and feed
 *   the result as the key.
 *
 * LCG and rounding match the reference exactly: state' = 2862933555777941757*state + 1 (mod 2^64,
 * unsigned), and the scale is ((state >>> 33) + 1) / 2^31, so the per-step double is in (0, 1].
 *
 * Absolute: jump-consistent-hash.js
 * Relative: tools/jump-consistent-hash.js
 * Runtime:  Node.js >= 12 (stdlib only: BigInt). Offline, deterministic.
 *
 * CLI:
 *   node jump-consistent-hash.js hash --key 2 --buckets 100001          -> 80343
 *   node jump-consistent-hash.js spread --buckets 10 --keys 100000      -> per-bucket counts
 *   node jump-consistent-hash.js movement --from 10 --to 11 --keys 100000  -> fraction remapped
 *   node jump-consistent-hash.js --selftest | --help
 * Exit: 0 ok / selftest pass, 1 selftest fail, 2 usage error.
 */
'use strict';

const M64 = (1n << 64n) - 1n;
const A = 2862933555777941757n;
const TWO_POW_31 = 2147483648; // 2^31

// consistentHash(key, buckets): key is an unsigned 64-bit value (BigInt), buckets > 0 (int).
function consistentHash(key, buckets) {
  buckets = Number(buckets);
  if (!(Number.isInteger(buckets) && buckets > 0)) throw new Error('buckets must be a positive integer: ' + buckets);
  let state = BigInt.asUintN(64, typeof key === 'bigint' ? key : BigInt(key));
  let candidate = 0;
  for (;;) {
    state = (A * state + 1n) & M64;               // LCG next state (unsigned 64-bit)
    // toDouble: ((int)(state >>> 33) + 1) / 2^31  -> a double in (0, 1]
    const scale = (Number(state >> 33n) + 1) / TWO_POW_31;
    const generated = Math.trunc((candidate + 1) / scale);
    if (generated >= 0 && generated < buckets) candidate = generated;
    else return candidate;
  }
}

// fraction of keys that change bucket when the bucket count goes from `from` to `to`.
function movement(from, to, keys) {
  let moved = 0;
  for (let i = 0; i < keys; i++) {
    const k = BigInt(i) * 2654435761n + 12345n; // a spread of distinct 64-bit keys
    if (consistentHash(k, from) !== consistentHash(k, to)) moved++;
  }
  return { from, to, keys, moved, fraction: keys ? moved / keys : 0 };
}

function spread(buckets, keys) {
  const counts = new Array(buckets).fill(0);
  for (let i = 0; i < keys; i++) counts[consistentHash(BigInt(i) * 2654435761n + 12345n, buckets)]++;
  return counts;
}

// ---------------------------------------------------------------- selftest
function selftest() {
  let pass = 0; const fail = [];
  const eq = (name, got, want) => { if (got === want) pass++; else fail.push(`${name}: got ${got} want ${want}`); };
  const ok = (name, cond) => { if (cond) pass++; else fail.push(name); };

  // --- published golden values: consistentHash(i, 100) for i = 0..19 ---
  const golden100 = [0, 55, 62, 8, 45, 59, 86, 97, 82, 59, 73, 37, 17, 56, 86, 21, 90, 37, 38, 83];
  for (let i = 0; i < golden100.length; i++) eq(`consistentHash(${i},100)`, consistentHash(BigInt(i), 100), golden100[i]);
  // --- published golden values: specific 64-bit keys ---
  eq('consistentHash(10863919174838991,11)', consistentHash(10863919174838991n, 11), 6);
  eq('consistentHash(2016238256797177309,11)', consistentHash(2016238256797177309n, 11), 3);
  eq('consistentHash(1673758223894951030,11)', consistentHash(1673758223894951030n, 11), 5);
  eq('consistentHash(2,100001)', consistentHash(2n, 100001), 80343);
  eq('consistentHash(2201,100001)', consistentHash(2201n, 100001), 22152);
  eq('consistentHash(2202,100001)', consistentHash(2202n, 100001), 15018);

  // --- range invariant: result is always in [0, buckets) ---
  let inRange = true;
  for (let i = 0; i < 2000; i++) { const b = consistentHash(BigInt(i) * 777n + 5n, 37); if (b < 0 || b >= 37) inRange = false; }
  ok('result always in [0, buckets)', inRange);

  // --- monotonic-remapping invariant: growing n -> n+1, a key stays OR moves to the new top
  //     bucket n, NEVER to another old bucket (this is the defining consistency property) ---
  let monotone = true;
  for (let n = 1; n < 50 && monotone; n++) {
    for (let i = 0; i < 300; i++) {
      const k = BigInt(i) * 1099511628211n + 7n;
      const a = consistentHash(k, n), b = consistentHash(k, n + 1);
      if (!(b === a || b === n)) { monotone = false; break; }
    }
  }
  ok('monotone remap: grow keeps bucket or moves to the new one only', monotone);

  // --- ~1/(n+1) move fraction when going n -> n+1 ---
  const mv = movement(10, 11, 100000);
  ok(`move fraction ${mv.fraction.toFixed(4)} ~ 1/11=0.0909 (within 0.02)`, Math.abs(mv.fraction - 1 / 11) < 0.02);
  // NEGATIVE control: a key that did NOT move keeps its exact bucket (not merely "<= to")
  const kStay = 424242n;
  if (consistentHash(kStay, 10) !== 10 /* only moves if it lands on new bucket */) {
    ok('a non-moving key keeps its exact bucket across 10->11',
      consistentHash(kStay, 10) === consistentHash(kStay, 11) || consistentHash(kStay, 11) === 10);
  } else pass++;

  // --- even spread: no bucket wildly off the mean (within +-25% over 100k keys, 10 buckets) ---
  const counts = spread(10, 100000);
  const mean = 100000 / 10;
  ok('even spread within +-25% of mean', counts.every((c) => Math.abs(c - mean) < 0.25 * mean));
  ok('spread conserves all keys', counts.reduce((a, b) => a + b, 0) === 100000);

  // --- buckets <= 0 rejected ---
  let threw = false; try { consistentHash(5n, 0); } catch (_) { threw = true; } ok('buckets=0 rejected', threw);
  threw = false; try { consistentHash(5n, -3); } catch (_) { threw = true; } ok('buckets<0 rejected', threw);
  // buckets=1 always returns 0
  ok('buckets=1 always 0', [1n, 99n, 123456789n].every((k) => consistentHash(k, 1) === 0));

  if (fail.length) { console.error(`SELFTEST FAILED (${fail.length}):`); for (const f of fail) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (published golden values, range + monotone-remap invariants, ~1/(n+1) move fraction, even spread, buckets<=0 rejected).`);
  return 0;
}

// ---------------------------------------------------------------- CLI
const HELP = `jump-consistent-hash.js - Lamping-Veach jump consistent hash.
  node jump-consistent-hash.js hash --key 2 --buckets 100001
  node jump-consistent-hash.js spread --buckets 10 --keys 100000
  node jump-consistent-hash.js movement --from 10 --to 11 --keys 100000
  node jump-consistent-hash.js --selftest | --help
Library: const { consistentHash } = require('./jump-consistent-hash.js');  // key is a BigInt/number, buckets > 0`;

function main(argv) {
  if (argv.includes('--selftest')) return selftest();
  if (!argv.length || argv.includes('--help') || argv.includes('-h')) { console.log(HELP); return argv.length ? 0 : 2; }
  const get = (f, d) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : d; };
  const cmd = argv[0];
  try {
    if (cmd === 'hash') { console.log(consistentHash(BigInt(get('--key', '0')), parseInt(get('--buckets', '1'), 10))); return 0; }
    if (cmd === 'spread') { console.log(JSON.stringify(spread(parseInt(get('--buckets', '10'), 10), parseInt(get('--keys', '100000'), 10)))); return 0; }
    if (cmd === 'movement') { console.log(JSON.stringify(movement(parseInt(get('--from', '10'), 10), parseInt(get('--to', '11'), 10), parseInt(get('--keys', '100000'), 10)))); return 0; }
  } catch (e) { console.error('error: ' + e.message); return 2; }
  console.error('unknown command: ' + cmd); return 2;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { consistentHash, movement, spread };
