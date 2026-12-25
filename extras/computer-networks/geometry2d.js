#!/usr/bin/env node
/*
 * geometry2d.js - planar computational-geometry primitives on points given as [x, y] arrays.
 *
 * WHAT: a bundle of sign and sweep primitives - orientation of an ordered triple (sign of the cross
 * product), convex hull by the monotone-chain sweep, polygon area by the shoelace formula,
 * point-in-polygon by ray casting, segment intersection including collinear overlap, and the closest
 * pair of points by divide and conquer.
 * WHEN: geometry queries over a set of 2D points or a polygon - the hull of a point cloud, the area of
 * a region, hit testing, segment-crossing tests, or the nearest spacing between points.
 * INVARIANT: orientation returns +1 counter-clockwise, -1 clockwise, 0 collinear; convexHull returns
 * the hull vertices counter-clockwise with no repeated first/last point and with interior and
 * edge-collinear points dropped; polygonArea is non-negative; pointInPolygon counts a boundary point
 * as inside; segmentsIntersect is true when the closed segments share any point; closestPair returns
 * {d, a, b} where d is the smallest pairwise Euclidean distance and a, b are that pair.
 *
 * Node stdlib only; no dependencies.
 * Usage:  node geometry2d.js --selftest | --help
 * Exit: 0 ok/selftest passed, 1 selftest failed, 2 usage error.
 * Library: const g = require('./geometry2d.js');
 *   g.orientation(a, b, c); g.convexHull(points); g.polygonArea(poly);
 *   g.pointInPolygon(p, poly); g.segmentsIntersect(p1, p2, p3, p4); g.closestPair(points);
 */
'use strict';

function cross(o, a, b) {
  return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
}

function orientation(a, b, c) {
  const v = cross(a, b, c);
  return v > 0 ? 1 : (v < 0 ? -1 : 0);
}

function convexHull(points) {
  const pts = points.slice().sort((p, q) => p[0] - q[0] || p[1] - q[1]);
  const uniq = [];
  for (const p of pts) {
    const last = uniq[uniq.length - 1];
    if (!last || last[0] !== p[0] || last[1] !== p[1]) uniq.push(p);
  }
  const n = uniq.length;
  if (n <= 2) return uniq.slice();
  const lower = [];
  for (const p of uniq) {
    while (lower.length >= 2 && cross(lower[lower.length - 2], lower[lower.length - 1], p) <= 0) lower.pop();
    lower.push(p);
  }
  const upper = [];
  for (let i = n - 1; i >= 0; i--) {
    const p = uniq[i];
    while (upper.length >= 2 && cross(upper[upper.length - 2], upper[upper.length - 1], p) <= 0) upper.pop();
    upper.push(p);
  }
  lower.pop(); upper.pop();                // drop each chain's last point (shared with the other)
  return lower.concat(upper);              // counter-clockwise, no repeated endpoint
}

function polygonArea(points) {
  let s = 0;
  const n = points.length;
  for (let i = 0; i < n; i++) {
    const a = points[i], b = points[(i + 1) % n];
    s += a[0] * b[1] - b[0] * a[1];
  }
  return Math.abs(s) / 2;
}

function onSegment(p, a, b) {
  if (cross(a, b, p) !== 0) return false;
  const eps = 1e-12;
  return p[0] >= Math.min(a[0], b[0]) - eps && p[0] <= Math.max(a[0], b[0]) + eps &&
         p[1] >= Math.min(a[1], b[1]) - eps && p[1] <= Math.max(a[1], b[1]) + eps;
}

function pointInPolygon(p, poly) {
  const n = poly.length;
  for (let i = 0; i < n; i++) if (onSegment(p, poly[i], poly[(i + 1) % n])) return true;   // boundary is inside
  let inside = false;
  for (let i = 0, j = n - 1; i < n; j = i++) {
    const xi = poly[i][0], yi = poly[i][1], xj = poly[j][0], yj = poly[j][1];
    const crosses = (yi > p[1]) !== (yj > p[1]) && p[0] < ((xj - xi) * (p[1] - yi)) / (yj - yi) + xi;
    if (crosses) inside = !inside;
  }
  return inside;
}

function segmentsIntersect(p1, p2, p3, p4) {
  const o1 = orientation(p1, p2, p3);
  const o2 = orientation(p1, p2, p4);
  const o3 = orientation(p3, p4, p1);
  const o4 = orientation(p3, p4, p2);
  if (o1 !== o2 && o3 !== o4) return true;                     // proper crossing
  if (o1 === 0 && onSegment(p3, p1, p2)) return true;          // collinear touch/overlap cases
  if (o2 === 0 && onSegment(p4, p1, p2)) return true;
  if (o3 === 0 && onSegment(p1, p3, p4)) return true;
  if (o4 === 0 && onSegment(p2, p3, p4)) return true;
  return false;
}

function dist2(a, b) { const dx = a[0] - b[0], dy = a[1] - b[1]; return dx * dx + dy * dy; }

function closestPair(points) {
  const n = points.length;
  if (n < 2) return { d: Infinity, a: null, b: null };
  const px = points.slice().sort((u, v) => u[0] - v[0] || u[1] - v[1]);
  const rec = (arr) => {
    const m = arr.length;
    if (m <= 3) {
      let best = { d2: Infinity, a: null, b: null };
      for (let i = 0; i < m; i++) for (let j = i + 1; j < m; j++) {
        const dd = dist2(arr[i], arr[j]);
        if (dd < best.d2) best = { d2: dd, a: arr[i], b: arr[j] };
      }
      return best;
    }
    const mid = m >> 1;
    const midX = arr[mid][0];
    let best = rec(arr.slice(0, mid));
    const r = rec(arr.slice(mid));
    if (r.d2 < best.d2) best = r;
    const strip = [];
    for (const e of arr) { const dx = e[0] - midX; if (dx * dx < best.d2) strip.push(e); }
    strip.sort((u, v) => u[1] - v[1]);
    for (let i = 0; i < strip.length; i++) {
      for (let j = i + 1; j < strip.length; j++) {
        const dy = strip[j][1] - strip[i][1];
        if (dy * dy >= best.d2) break;
        const dd = dist2(strip[i], strip[j]);
        if (dd < best.d2) best = { d2: dd, a: strip[i], b: strip[j] };
      }
    }
    return best;
  };
  const res = rec(px);
  return { d: Math.sqrt(res.d2), a: res.a, b: res.b };
}

module.exports = { orientation, convexHull, polygonArea, pointInPolygon, segmentsIntersect, closestPair };

/* ------------------------------------------------------------------ selftest */
function bruteClosest(points) {
  let best = Infinity;
  for (let i = 0; i < points.length; i++) for (let j = i + 1; j < points.length; j++) {
    const dd = Math.sqrt(dist2(points[i], points[j]));
    if (dd < best) best = dd;
  }
  return best;
}

function selftest() {
  let pass = 0; const fails = [];
  const ok = (name, cond) => { if (cond) pass++; else fails.push(name); };
  const eq = (name, got, want) => { if (got === want) pass++; else fails.push(`${name}: got ${got} want ${want}`); };
  const near = (name, got, want) => { if (Math.abs(got - want) < 1e-9) pass++; else fails.push(`${name}: got ${got} want ${want}`); };

  // orientation signs
  eq('orientation ccw', orientation([0, 0], [1, 0], [0, 1]), 1);
  eq('orientation cw', orientation([0, 0], [0, 1], [1, 0]), -1);
  eq('orientation collinear', orientation([0, 0], [1, 1], [2, 2]), 0);

  // polygon area of the unit square
  near('unit square area', polygonArea([[0, 0], [1, 0], [1, 1], [0, 1]]), 1);

  // convex hull drops the interior point
  const hull = convexHull([[0, 0], [1, 0], [1, 1], [0, 1], [0.5, 0.5]]);
  eq('hull has 4 vertices', hull.length, 4);
  ok('hull omits the interior point', !hull.some(p => p[0] === 0.5 && p[1] === 0.5));
  // hull is counter-clockwise: all consecutive turns are left turns
  let ccwOk = true;
  for (let i = 0; i < hull.length; i++) {
    const a = hull[i], b = hull[(i + 1) % hull.length], c = hull[(i + 2) % hull.length];
    if (cross(a, b, c) <= 0) ccwOk = false;
  }
  ok('hull winds counter-clockwise', ccwOk);

  // segment intersection
  ok('clear crossing intersects', segmentsIntersect([0, 0], [2, 2], [0, 2], [2, 0]) === true);
  ok('parallel disjoint does not', segmentsIntersect([0, 0], [1, 0], [0, 1], [1, 1]) === false);
  ok('collinear overlap intersects', segmentsIntersect([0, 0], [2, 0], [1, 0], [3, 0]) === true);
  ok('collinear gap does not', segmentsIntersect([0, 0], [1, 0], [2, 0], [3, 0]) === false);

  // point in polygon (square), boundary counts as inside
  const sq = [[0, 0], [4, 0], [4, 4], [0, 4]];
  ok('interior point inside', pointInPolygon([2, 2], sq) === true);
  ok('outside point outside', pointInPolygon([5, 2], sq) === false);
  ok('boundary point inside', pointInPolygon([4, 2], sq) === true);
  ok('vertex point inside', pointInPolygon([0, 0], sq) === true);

  // closest pair KAT
  const cp = closestPair([[0, 0], [5, 5], [1, 1], [9, 9]]);
  near('closest pair distance', cp.d, Math.sqrt(2));

  // differential: closest pair vs O(n^2) brute, 200 integer point sets (n up to 40)
  const rng = (seed => () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff))(2024);
  let cpOk = true, hullOk = true;
  for (let trial = 0; trial < 200 && cpOk && hullOk; trial++) {
    const n = 2 + rng() % 39;
    const ps = Array.from({ length: n }, () => [rng() % 100, rng() % 100]);
    const got = closestPair(ps).d;
    if (Math.abs(got - bruteClosest(ps)) > 1e-9) cpOk = false;
    // hull property: every input point lies inside-or-on the computed hull
    const h = convexHull(ps);
    if (h.length >= 3) { for (const p of ps) if (!pointInPolygon(p, h)) hullOk = false; }
  }
  ok('200 sets: closestPair matches brute-force within 1e-9', cpOk);
  ok('200 sets: every point lies inside-or-on its convex hull', hullOk);

  if (fails.length) { console.error(`SELFTEST FAIL (${fails.length} of ${pass + fails.length}):`); for (const f of fails) console.error('  - ' + f); return 1; }
  console.log(`SELFTEST OK: ${pass} assertions (orientation signs, square area, hull drops interior + winds CCW, segment crossing/overlap/gap, point-in-polygon interior/outside/boundary/vertex, closestPair KAT, 200-set differential vs brute + hull containment).`);
  return 0;
}

const HELP = `geometry2d.js - planar geometry primitives on [x, y] points.
  node geometry2d.js --selftest | --help
Library: const g = require('./geometry2d.js');
  g.orientation(a, b, c)              // +1 ccw, -1 cw, 0 collinear
  g.convexHull(points)                // ccw hull vertices, no repeated endpoint
  g.polygonArea(poly)                 // shoelace, absolute
  g.pointInPolygon(p, poly)           // ray casting, boundary counts as inside
  g.segmentsIntersect(p1, p2, p3, p4) // closed-segment intersection incl. collinear overlap
  g.closestPair(points)               // { d, a, b }`;

if (require.main === module) {
  const a = process.argv[2];
  if (a === '--selftest') process.exit(selftest());
  if (a === '--help' || a === '-h') { console.log(HELP); process.exit(0); }
  console.error(HELP); process.exit(2);
}
