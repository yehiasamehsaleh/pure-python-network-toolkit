#!/usr/bin/env node
'use strict';

/*
 * bgp-policy.js - inter-AS routing policy: the BGP best-path decision process,
 * Gao-Rexford relationship economics (customer > peer > provider), valley-free
 * export rules, relationship-based local-preference, AS-path prepending, and
 * valley-free path validation.
 *
 * Absolute: bgp-policy.js
 * Relative: tools/bgp-policy.js
 * Runtime:  Node.js >= 14 (stdlib only, no dependencies). Offline, deterministic.
 *
 * This is the POLICY / path-selection engine - distinct from the security route
 * sanitisers (RPKI/ROV bogon filtering in bgp-route-filter.js, wire-format PDU
 * parsing in bgp-pdu.js). It decides which route WINS and what a router may export.
 *
 * Modes:
 *   decision   pick the best route (local-pref > AS-path > MED > eBGP>iBGP > hot-potato > id)
 *   export     Gao-Rexford: may AS advertise a route learned from <from> to a <to> neighbor?
 *   localpref  relationship -> local preference (customer high, peer medium, provider low)
 *   prepend    AS-path prepending: lengthen own ASN N times
 *   valleyfree validate a path's per-hop relationships are valley-free (up* peer? down*)
 *   --selftest known-answer + both-class checks (exit 0 ok / 1 fail)
 */

// ------------------------- Gao-Rexford relationship preference -------------------------
const PREF = { customer: 200, peer: 100, provider: 50 };  // higher = more preferred
function localPrefFor(relationship) {
  if (!(relationship in PREF)) throw new Error('relationship must be customer|peer|provider');
  return PREF[relationship];
}

// Valley-free EXPORT rule: a route learned from `from` may be advertised to a
// neighbor of relationship `to` iff: routes from a CUSTOMER go to everyone;
// routes from a PEER or PROVIDER go ONLY to customers.
function mayExport(from, to) {
  const reason = {
    customer: 'learned from a customer: advertise to all (customers, peers, providers)',
    peer: 'learned from a peer: advertise to customers only',
    provider: 'learned from a provider: advertise to customers only'
  }[from];
  if (from === 'customer') return { export: true, reason };
  return { export: to === 'customer', reason };
}

// ------------------------- AS-path prepending -------------------------
function prepend(asPath, ownAsn, times) {
  const extra = []; for (let i = 0; i < times; i++) extra.push(ownAsn);
  return extra.concat(asPath);
}

// ------------------------- valley-free validation -------------------------
// hops: per-edge relationship from the local AS's perspective reading the path
// left-to-right, each in {c2p (to a provider / "up"), p2c (to a customer / "down"),
// p2p (peer)}. Valley-free = (c2p)* (p2p)? (p2c)* : up then at most one peer then down.
function isValleyFree(hops) {
  let phase = 'up';          // up -> peer -> down
  for (const h of hops) {
    if (h === 'c2p') { if (phase !== 'up') return { valleyFree: false, reason: 'provider hop after peer/customer hop (valley)' }; }
    else if (h === 'p2p') { if (phase !== 'up') return { valleyFree: false, reason: 'peer hop not in up phase (at most one peer, before any down hop)' }; phase = 'peer'; }
    else if (h === 'p2c') { phase = 'down'; }
    else throw new Error('hop must be c2p|p2p|p2c');
  }
  return { valleyFree: true, reason: 'up* peer? down*' };
}

// ------------------------- BGP best-path decision process -------------------------
// routes: [{ id, localPref, asPath:[...], med, ebgp:bool, igpCost, neighborAs, routerId }]
function decide(routes) {
  if (!routes.length) return { best: null, trace: [] };
  let cand = routes.slice();
  const trace = [];
  const step = (name, keyFn, cmp) => {
    if (cand.length <= 1) return;
    const vals = cand.map(keyFn);
    const best = vals.reduce((a, b) => (cmp(b, a) < 0 ? b : a));
    // keep candidates whose key ties the best (neither is strictly better)
    const next = cand.filter((_r, i) => cmp(vals[i], best) >= 0 && cmp(best, vals[i]) >= 0);
    if (next.length < cand.length) trace.push({ rule: name, kept: next.map(r => r.id) });
    cand = next;
  };
  const BIG = Number.MAX_SAFE_INTEGER;              // finite sentinel (avoids Inf-Inf = NaN)
  const num = (x, d) => (x == null ? d : x);
  // 1. highest local preference
  step('highest local-pref', r => num(r.localPref, 100), (a, b) => b - a);
  // 2. shortest AS-path
  step('shortest AS-path', r => r.asPath.length, (a, b) => a - b);
  // 3. lowest MED, but only comparable among routes from the SAME neighbour AS
  if (cand.length > 1) {
    const sameAs = cand.every(r => r.neighborAs === cand[0].neighborAs);
    if (sameAs) step('lowest MED', r => num(r.med, BIG), (a, b) => a - b);
    else trace.push({ rule: 'MED skipped (routes from different neighbour ASes)', kept: cand.map(r => r.id) });
  }
  // 4. eBGP over iBGP
  step('prefer eBGP over iBGP', r => (r.ebgp ? 0 : 1), (a, b) => a - b);
  // 5. lowest IGP cost to next-hop (hot potato)
  step('lowest IGP cost (hot potato)', r => num(r.igpCost, BIG), (a, b) => a - b);
  // 6. lowest router-id / peer IP (deterministic tiebreak)
  // router-ids are 32-bit numbers: as text 10.0.0.1 would come before 9.0.0.1
  const rid = (x) => { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(x); return m ? m.slice(1).reduce((s, o) => s * 256 + Number(o), 0) : /^\d+$/.test(x) ? Number(x) : x; };
  step('lowest router-id (tiebreak)', r => rid(String(r.routerId == null ? r.id : r.routerId)), (a, b) => { if (typeof a !== typeof b) { a = String(a); b = String(b); } return a < b ? -1 : a > b ? 1 : 0; });
  return { best: cand[0], trace };
}

// ------------------------- selftest -------------------------
function selftest() {
  let pass = 0, fail = 0;
  const ok = (n, c) => { if (c) pass++; else { fail++; console.error('FAIL: ' + n); } };

  // --- Gao-Rexford local preference ordering ---
  ok('customer > peer > provider pref', localPrefFor('customer') > localPrefFor('peer') && localPrefFor('peer') > localPrefFor('provider'));

  // --- valley-free export rule (may an AS advertise this route to that neighbour?) ---
  ok('customer route -> advertise to provider', mayExport('customer', 'provider').export === true);
  ok('customer route -> advertise to peer', mayExport('customer', 'peer').export === true);
  ok('provider route -> NOT to peer', mayExport('provider', 'peer').export === false);
  ok('provider route -> NOT to another provider', mayExport('provider', 'provider').export === false);
  ok('peer route -> NOT to provider', mayExport('peer', 'provider').export === false);
  ok('peer route -> to customer OK', mayExport('peer', 'customer').export === true);
  ok('provider route -> to customer OK', mayExport('provider', 'customer').export === true);

  // --- AS-path prepending ---
  ok('prepend 3x', JSON.stringify(prepend([100, 200], 65001, 3)) === JSON.stringify([65001, 65001, 65001, 100, 200]));
  ok('prepend lengthens path (less preferred)', prepend([100, 200], 65001, 2).length === 4);

  // --- valley-free validation ---
  ok('up,up,down,down valley-free', isValleyFree(['c2p', 'c2p', 'p2c', 'p2c']).valleyFree === true);
  ok('up,peer,down valley-free', isValleyFree(['c2p', 'p2p', 'p2c']).valleyFree === true);
  // both-class negative: a valley (provider hop after a down hop) is NOT valley-free
  ok('down then up = valley (invalid)', isValleyFree(['p2c', 'c2p']).valleyFree === false);
  ok('two peer hops = invalid', isValleyFree(['p2p', 'p2p']).valleyFree === false);

  // --- decision: highest local-pref wins even with a longer AS-path (Gao-Rexford customer route) ---
  const d1 = decide([
    { id: 'viaCustomer', localPref: 200, asPath: [10, 20, 30], ebgp: true, igpCost: 5, neighborAs: 10 },
    { id: 'viaProvider', localPref: 50, asPath: [40], ebgp: true, igpCost: 1, neighborAs: 40 }
  ]);
  ok('decision: customer route (high local-pref) wins over shorter provider path', d1.best.id === 'viaCustomer');
  ok('decision trace records local-pref rule', d1.trace[0].rule.includes('local-pref'));

  // --- decision: equal local-pref -> shortest AS-path ---
  const d2 = decide([
    { id: 'long', localPref: 100, asPath: [1, 2, 3], ebgp: true, neighborAs: 1 },
    { id: 'short', localPref: 100, asPath: [9], ebgp: true, neighborAs: 9 }
  ]);
  ok('decision: equal local-pref -> shortest AS-path', d2.best.id === 'short');

  // --- decision: equal LP + equal path length -> hot potato (lowest IGP) ---
  const d3 = decide([
    { id: 'far', localPref: 100, asPath: [5], ebgp: true, igpCost: 20, neighborAs: 5, routerId: '1.1.1.1' },
    { id: 'near', localPref: 100, asPath: [5], ebgp: true, igpCost: 2, neighborAs: 5, med: 10, routerId: '2.2.2.2' }
  ]);
  ok('decision: hot potato picks lowest IGP cost', d3.best.id === 'near');

  // --- decision: MED only compared within same neighbour AS ---
  const d4 = decide([
    { id: 'a', localPref: 100, asPath: [7], ebgp: true, med: 50, igpCost: 5, neighborAs: 7, routerId: '1.1.1.1' },
    { id: 'b', localPref: 100, asPath: [7], ebgp: true, med: 10, igpCost: 5, neighborAs: 7, routerId: '2.2.2.2' }
  ]);
  ok('decision: lowest MED wins within same AS', d4.best.id === 'b');

  // --- deterministic tiebreak by router-id ---
  const d5 = decide([
    { id: 'hi', localPref: 100, asPath: [8], ebgp: true, igpCost: 5, neighborAs: 8, routerId: '9.9.9.9' },
    { id: 'lo', localPref: 100, asPath: [8], ebgp: true, igpCost: 5, neighborAs: 8, routerId: '1.1.1.1' }
  ]);
  ok('decision: lowest router-id tiebreak', d5.best.id === 'lo');

  { const r = (id, routerId) => ({ id, routerId, asPath: [1], neighborAs: 1, ebgp: true }); ok('router-ids compare as numbers', decide([r('a', '10.0.0.1'), r('b', '9.0.0.1')]).best.id === 'b'); }
  console.log(pass + '/' + (pass + fail) + ' checks passed');
  if (fail) { console.log('SELFTEST FAILED'); process.exit(1); }
  console.log('SELFTEST OK');
}

// ------------------------- CLI -------------------------
function getFlag(args, name, def) { const i = args.indexOf(name); return i >= 0 && i + 1 < args.length ? args[i + 1] : def; }
function help() {
  console.log(`bgp-policy.js - inter-AS routing policy
  node bgp-policy.js export --from customer --to provider
  node bgp-policy.js localpref --rel customer
  node bgp-policy.js prepend --path "100,200" --asn 65001 --times 3
  node bgp-policy.js valleyfree --hops "c2p,c2p,p2c"
  node bgp-policy.js decision --routes '[{"id":"a","localPref":200,"asPath":[10,20],"ebgp":true,"neighborAs":10}, ...]'
  node bgp-policy.js --selftest`);
}
function main() {
  const args = process.argv.slice(2);
  if (args.includes('--selftest')) return selftest();
  if (!args.length || args.includes('-h') || args.includes('--help')) return help();
  const mode = args[0];
  try {
    if (mode === 'export') {
      console.log(JSON.stringify(mayExport(getFlag(args, '--from'), getFlag(args, '--to')), null, 2));
    } else if (mode === 'localpref') {
      console.log(JSON.stringify({ relationship: getFlag(args, '--rel'), localPref: localPrefFor(getFlag(args, '--rel')) }, null, 2));
    } else if (mode === 'prepend') {
      const path = getFlag(args, '--path').split(',').map(Number);
      console.log(JSON.stringify(prepend(path, Number(getFlag(args, '--asn')), parseInt(getFlag(args, '--times', '1'), 10))));
    } else if (mode === 'valleyfree') {
      console.log(JSON.stringify(isValleyFree(getFlag(args, '--hops').split(',')), null, 2));
    } else if (mode === 'decision') {
      console.log(JSON.stringify(decide(JSON.parse(getFlag(args, '--routes'))), null, 2));
    } else { help(); process.exit(1); }
  } catch (e) { console.error('error: ' + e.message); process.exit(1); }
}
if (require.main === module) main();
module.exports = { localPrefFor, mayExport, prepend, isValleyFree, decide };
