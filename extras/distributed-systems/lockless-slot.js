#!/usr/bin/env node
'use strict';
/*
 * lockless-slot.js - Lock-less shared-slot (transposition-table) XOR technique.
 *
 * A shared hash table written concurrently by many threads holds entries WIDER than one atomic word
 * (a key plus its data). Without a lock, two threads can interleave their writes so a reader sees one
 * thread's key beside another thread's data - a TORN read that would return a wrong value. The
 * lock-less XOR technique (Robert Hyatt & Tim Mann; the idea from Harry Nelson, ~1990-92) detects a
 * torn entry WITHOUT any lock, by storing a checksum instead of the raw key:
 *
 *   store:  slot.key  = key ^ data          // the stored "key" word is key XOR data
 *           slot.data = data
 *   probe:  (slot.key ^ slot.data) == key    // recover the key; equal => the entry is intact
 *
 * A torn write leaves slot.key and slot.data from DIFFERENT (key,data) pairs, so the recovered value
 * (slot.key ^ slot.data) does not equal the probed key and the reader treats it as a MISS - never a
 * wrong hit. The only residual is a ~2^-width "type-1" coincidence: for any slot contents there is
 * exactly ONE key value that passes (slot.key ^ slot.data), so a torn slot still spuriously matches
 * that single key. That is the rare collision the technique trades the lock for.
 *
 * This is the lock-FREE companion to concurrency-hole.js (which DETECTS a race in a happens-before
 * graph); here the torn read is detected at read time by the checksum, so no lock is needed.
 *
 * Dependency-free: Node.js standard library only (BigInt for exact 64-bit words). Deterministic.
 *
 * Interface:
 *   node lockless-slot.js --mode encode   --key 0xDEADBEEF --data 0x12345678
 *   node lockless-slot.js --mode verify   --stored-key 0xCC99E897 --data 0x12345678 --probe-key 0xDEADBEEF
 *   node lockless-slot.js --mode simulate --key-a 0xAAAA --data-a 0x1111 --key-b 0xBBBB --data-b 0x2222 [--bits 64]
 *   node lockless-slot.js --help
 *   node lockless-slot.js --selftest
 * Prints a JSON object (BigInts as 0x hex strings). Exit 0 on success, 1 on error / failed selftest.
 */

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) { out[key] = true; }
      else { out[key] = next; i++; }
    } else { out._.push(a); }
  }
  return out;
}

// Parse a non-negative integer word from hex (0x..) or decimal; validate it fits in `bits`.
function word(s, name, bits) {
  if (s === undefined || s === true) throw new Error(`--${name} required`);
  let v;
  try { v = BigInt(s); } catch (e) { throw new Error(`--${name} must be a non-negative integer (hex 0x.. or decimal), got ${s}`); }
  if (v < 0n) throw new Error(`--${name} must be non-negative, got ${s}`);
  const max = (1n << BigInt(bits)) - 1n;
  if (v > max) throw new Error(`--${name} ${s} does not fit in ${bits} bits`);
  return v;
}

function hex(v) { return '0x' + v.toString(16).toUpperCase(); }

// --- the primitives ---

// store: the checksum "key" word is key XOR data.
function encode(key, data) { return key ^ data; }

// probe: recover the key and compare. Returns true iff the entry is intact for this probe key.
function verify(storedKey, data, probeKey) { return (storedKey ^ data) === probeKey; }

// The UNIQUE key value that a given (storedKey, data) slot matches.
function matchingKey(storedKey, data) { return storedKey ^ data; }

// Model the four reachable slot states when writer B (keyB,dataB) overwrites a slot that consistently
// held (keyA,dataA), and report which probe each state satisfies.
function simulate(keyA, dataA, keyB, dataB) {
  const states = {
    consistentA: { storedKey: encode(keyA, dataA), data: dataA },     // intact A entry
    consistentB: { storedKey: encode(keyB, dataB), data: dataB },     // intact B entry (after a clean write)
    tornKeyFirst: { storedKey: encode(keyB, dataB), data: dataA },    // B's key word landed, B's data word did not
    tornDataFirst: { storedKey: encode(keyA, dataA), data: dataB },   // B's data word landed, B's key word did not
  };
  const out = {};
  for (const [name, slot] of Object.entries(states)) {
    const mk = matchingKey(slot.storedKey, slot.data);
    const probeA = verify(slot.storedKey, slot.data, keyA);
    const probeB = verify(slot.storedKey, slot.data, keyB);
    const torn = name.startsWith('torn');
    out[name] = {
      storedKey: hex(slot.storedKey), data: hex(slot.data), matchingKey: hex(mk),
      probeA, probeB,
      // a torn state is SAFELY DETECTED iff neither legitimate key matches it (reader sees a miss).
      detectedAsMiss: torn ? (!probeA && !probeB) : undefined,
    };
  }
  return out;
}

function runMode(args) {
  const mode = args.mode;
  const bits = args.bits !== undefined ? Number(args.bits) : 64;
  if (!Number.isInteger(bits) || bits < 1 || bits > 256) throw new Error('--bits must be an integer in [1,256]');
  if (mode === 'encode') {
    const key = word(args.key, 'key', bits), data = word(args.data, 'data', bits);
    return { mode, bits, key: hex(key), data: hex(data), storedKey: hex(encode(key, data)) };
  }
  if (mode === 'verify') {
    const sk = word(args['stored-key'], 'stored-key', bits), data = word(args.data, 'data', bits), pk = word(args['probe-key'], 'probe-key', bits);
    return { mode, bits, storedKey: hex(sk), data: hex(data), probeKey: hex(pk), match: verify(sk, data, pk), recoveredKey: hex(matchingKey(sk, data)) };
  }
  if (mode === 'simulate') {
    const keyA = word(args['key-a'], 'key-a', bits), dataA = word(args['data-a'], 'data-a', bits);
    const keyB = word(args['key-b'], 'key-b', bits), dataB = word(args['data-b'], 'data-b', bits);
    return { mode, bits, keyA: hex(keyA), dataA: hex(dataA), keyB: hex(keyB), dataB: hex(dataB),
      falseHitProbabilityPerProbe: `2^-${bits}`, states: simulate(keyA, dataA, keyB, dataB) };
  }
  throw new Error(`unknown --mode ${mode} (expected encode|verify|simulate)`);
}

const HELP = `lockless-slot.js - lock-less shared-slot XOR technique (Hyatt & Mann transposition table)

store: slot.key = key ^ data ; slot.data = data      probe: (slot.key ^ slot.data) == key
A torn write (key word and data word from different writers) fails the probe -> safe miss, not a
wrong hit. Residual: exactly one key value matches any slot contents (~2^-width type-1 collision).

Modes:
  encode   --key <w> --data <w>                                  -> storedKey = key ^ data
  verify   --stored-key <w> --data <w> --probe-key <w>           -> match? + recoveredKey
  simulate --key-a <w> --data-a <w> --key-b <w> --data-b <w>     -> torn-write analysis (both torn
           interleavings detected as a miss; consistent states accepted) [--bits N, default 64]
Words are hex (0x..) or decimal, non-negative, within --bits.

Usage:
  node lockless-slot.js --mode encode --key 0xDEADBEEF --data 0x12345678
  node lockless-slot.js --mode verify --stored-key 0xCC99E897 --data 0x12345678 --probe-key 0xDEADBEEF
  node lockless-slot.js --mode simulate --key-a 0xAAAA --data-a 0x1111 --key-b 0xBBBB --data-b 0x2222
  node lockless-slot.js --selftest
Output: JSON on stdout (0x hex). Exit 0 ok, 1 error.`;

// --- selftest ---
function assert(cond, msg) { if (!cond) throw new Error('ASSERT FAILED: ' + msg); }

function selftest() {
  let n = 0;
  const ok = (m) => { n++; console.log('  ok  ' + m); };

  // KAT 1: encode/verify round-trip - the right key matches, a wrong key does not (both classes).
  const key = 0xDEADBEEFn, data = 0x12345678n;
  const sk = encode(key, data);
  assert(sk === 0xCC99E897n, `encode ${hex(sk)} != 0xCC99E897`);
  assert(verify(sk, data, key) === true, 'verify accepts the correct key');
  assert(verify(sk, data, key + 1n) === false, 'verify rejects a wrong key');
  assert(verify(sk, data ^ 1n, key) === false, 'verify rejects corrupted data (data flipped one bit)');
  ok('encode 0xDEADBEEF^0x12345678=0xCC99E897; verify accepts key, rejects wrong key AND corrupted data');

  // KAT 2: torn-write detection. keyA/dataA intact, writer B tears -> both torn states miss both keys.
  const s = simulate(0xAAAAn, 0x1111n, 0xBBBBn, 0x2222n);
  assert(s.consistentB.probeB === true && s.consistentB.probeA === false, 'consistent B entry: probeB hits, probeA misses');
  assert(s.consistentA.probeA === true, 'consistent A entry: probeA hits');
  assert(s.tornKeyFirst.detectedAsMiss === true, `tornKeyFirst must be detected (miss both), got ${JSON.stringify(s.tornKeyFirst)}`);
  assert(s.tornDataFirst.detectedAsMiss === true, `tornDataFirst must be detected, got ${JSON.stringify(s.tornDataFirst)}`);
  // concrete recovered values: tornKeyFirst slot {0x9999,0x1111} -> matchingKey 0x8888 (neither A nor B)
  assert(s.tornKeyFirst.storedKey === '0x9999' && s.tornKeyFirst.matchingKey === '0x8888', `tornKeyFirst ${JSON.stringify(s.tornKeyFirst)}`);
  assert(s.tornDataFirst.storedKey === '0xBBBB' && s.tornDataFirst.matchingKey === '0x9999', `tornDataFirst ${JSON.stringify(s.tornDataFirst)}`);
  ok('torn write (both interleavings) detected as a miss; consistent A/B entries accepted');

  // KAT 3: the type-1 RESIDUAL - a torn slot still spuriously matches its one unique key (honest limit).
  // tornKeyFirst slot is {storedKey 0x9999, data 0x1111}; its matchingKey is 0x8888, so a reader that
  // happens to probe 0x8888 gets a (wrong-data) HIT. This is the ~2^-width collision the page names.
  assert(verify(0x9999n, 0x1111n, 0x8888n) === true, 'residual: the unique colliding key 0x8888 spuriously matches the torn slot');
  assert(verify(0x9999n, 0x1111n, 0xAAAAn) === false && verify(0x9999n, 0x1111n, 0xBBBBn) === false, 'residual: but the real keys A/B still miss');
  ok('type-1 residual: exactly one key (0x8888) matches the torn slot; real keys A/B miss (documented limit)');

  // KAT 4: 64-bit words survive exactly (BigInt, no float rounding).
  const bigKey = 0xFFFFFFFFFFFFFFFFn, bigData = 0x0123456789ABCDEFn;
  assert(verify(encode(bigKey, bigData), bigData, bigKey) === true, '64-bit round-trip exact');
  assert(encode(bigKey, bigData) === (bigKey ^ bigData), '64-bit encode == XOR');
  ok('64-bit words round-trip exactly (BigInt)');

  // KAT 5: xor self-inverse property e ^ data ^ data == e (the whole scheme rests on it)
  assert((encode(key, data) ^ data) === key, 'recover: (key^data)^data == key');
  ok('XOR self-inverse: (key^data)^data == key');

  // error handling (both directions)
  const throws = (fn) => { try { fn(); return false; } catch (e) { return true; } };
  assert(throws(() => runMode({ mode: 'encode', key: '0x1', data: '-5' })), 'negative word rejected');
  assert(throws(() => runMode({ mode: 'encode', key: '0x1FF', data: '0x1', bits: '8' })), 'word exceeding --bits rejected');
  assert(throws(() => runMode({ mode: 'encode', key: 'notanum', data: '0x1' })), 'non-numeric word rejected');
  assert(throws(() => runMode({ mode: 'verify', 'stored-key': '0x1', data: '0x2' })), 'missing --probe-key rejected');
  assert(throws(() => runMode({ mode: 'bogus' })), 'unknown mode rejected');
  ok('errors: negative / overflow / non-numeric / missing-arg / bad-mode rejected');

  console.log(`\nSELFTEST OK (${n} checks)`);
}

const VALID_FLAGS = new Set(['mode', 'key', 'data', 'stored-key', 'probe-key', 'key-a', 'data-a', 'key-b', 'data-b', 'bits', 'help', 'h', 'selftest', '_']);

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args.h) { console.log(HELP); return 0; }
  if (args.selftest) { selftest(); return 0; }
  const unknown = Object.keys(args).filter((k) => !VALID_FLAGS.has(k));
  if (unknown.length) { console.error(`error: unknown flag(s): ${unknown.map((k) => '--' + k).join(', ')}. Try --help.`); return 1; }
  if (!args.mode) { console.error('error: --mode required (encode|verify|simulate). Try --help.'); return 1; }
  console.log(JSON.stringify(runMode(args), null, 2));
  return 0;
}

module.exports = { encode, verify, matchingKey, simulate };

if (require.main === module) {
  try { process.exit(main()); }
  catch (e) { console.error('error: ' + e.message); process.exit(1); }
}
