#!/usr/bin/env python3
"""bot-metadata.py - human-vs-bot discrimination from network/request metadata.

Technique captured from the SANS STI "BotOrNot" research (MIT-licensed:
github.com/whatfield-sti/BotOrNot): humans and bots differ in request *timing* and
*size* distributions, not in content. This tool extracts timing/size features from a
request log and applies the same statistical discriminators BotOrNot uses - a
two-sample Kolmogorov-Smirnov test, a Welch (unequal-variance) t-test, and the Cohen's
d effect size - to decide whether a session looks human or automated, or whether two
samples were drawn from the same distribution. Pure Python stdlib: no numpy/scipy, the
KS/t statistics are implemented here (Kolmogorov asymptotic series + regularized
incomplete beta), so the folder runs after a bare copy.

Cross-validated against scipy on BotOrNot's own datasets: Welch t + p, Cohen's d, and
the KS D statistic match scipy exactly; the KS p-value is the asymptotic approximation
(scipy switches to an exact small-sample p for n < ~15, so expect agreement on the
decision but a slightly different KS p on tiny samples).

Inputs are plain numeric files, one value per line (blank lines and '#' comments
ignored). For --analyze, values are request timestamps in epoch seconds (or any
monotonic unit). For --compare, each file is an independent numeric sample.

Usage:
  python bot-metadata.py --analyze timestamps.txt         # score one session by timing
  python bot-metadata.py --analyze ts.txt --sizes sz.txt  # also summarise sizes
  python bot-metadata.py --compare human.txt sample.txt   # KS + Welch t + Cohen's d
  python bot-metadata.py --analyze ts.txt --json          # JSON output
  python bot-metadata.py --selftest                       # built-in assertions
"""
import json
import math
import os
import sys


# ---------------------------------------------------------------------------
# Basic statistics (stdlib only)
# ---------------------------------------------------------------------------
def mean(xs):
    return sum(xs) / len(xs)


def variance(xs):
    """Sample variance (n-1 denominator)."""
    n = len(xs)
    if n < 2:
        return 0.0
    m = mean(xs)
    return sum((x - m) ** 2 for x in xs) / (n - 1)


def stdev(xs):
    return math.sqrt(variance(xs))


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2:
        return s[mid]
    return (s[mid - 1] + s[mid]) / 2.0


def clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


# ---------------------------------------------------------------------------
# Regularized incomplete beta  I_x(a, b)  -> t-distribution p-values
# (Numerical Recipes continued fraction, lgamma from stdlib math)
# ---------------------------------------------------------------------------
def _betacf(a, b, x):
    MAXIT = 300
    EPS = 3.0e-12
    FPMIN = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < FPMIN:
        d = FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        de = d * c
        h *= de
        if abs(de - 1.0) < EPS:
            break
    return h


def betai(a, b, x):
    """Regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    bt = math.exp(lbeta + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_two_tailed(t, df):
    """Two-tailed p-value P(|T| > |t|) for Student's t with df degrees of freedom."""
    if df <= 0:
        return float('nan')
    x = df / (df + t * t)
    return clamp(betai(df / 2.0, 0.5, x))


# ---------------------------------------------------------------------------
# Kolmogorov-Smirnov two-sample test (asymptotic, Numerical Recipes qks)
# ---------------------------------------------------------------------------
def _qks(alam):
    if alam < 1.0e-12:
        return 1.0
    EPS1 = 0.001
    EPS2 = 1.0e-8
    a2 = -2.0 * alam * alam
    fac = 2.0
    total = 0.0
    termbf = 0.0
    for j in range(1, 101):
        term = fac * math.exp(a2 * j * j)
        total += term
        if abs(term) <= EPS1 * termbf or abs(term) <= EPS2 * total:
            return clamp(total)
        fac = -fac
        termbf = abs(term)
    return 1.0


def ks_2samp(a, b):
    """Two-sample KS test -> (D, p). D is the max CDF gap; p is asymptotic."""
    sa = sorted(a)
    sb = sorted(b)
    n1 = len(sa)
    n2 = len(sb)
    i = j = 0
    fa = fb = 0.0
    d = 0.0
    while i < n1 and j < n2:
        # step over ALL copies of the next value in both samples before comparing: with equal values
        # (rounded times, packet sizes) a gap in between is none
        v = min(sa[i], sb[j])
        while i < n1 and sa[i] == v:
            i += 1
        while j < n2 and sb[j] == v:
            j += 1
        fa = i / n1
        fb = j / n2
        gap = abs(fa - fb)
        if gap > d:
            d = gap
    en = math.sqrt(n1 * n2 / (n1 + n2))
    lam = (en + 0.12 + 0.11 / en) * d
    return d, _qks(lam)


def cohens_d(a, b):
    """Pooled-SD Cohen's d effect size between two samples."""
    n1, n2 = len(a), len(b)
    if n1 < 2 or n2 < 2:
        return 0.0
    v1, v2 = variance(a), variance(b)
    sp2 = ((n1 - 1) * v1 + (n2 - 1) * v2) / (n1 + n2 - 2)
    if sp2 <= 0:   # two constant samples
        diff = mean(a) - mean(b)
        return math.copysign(math.inf, diff) if diff else 0.0
    return (mean(a) - mean(b)) / math.sqrt(sp2)


def welch_t(a, b):
    """Welch's unequal-variance t-test -> (t, df, p_two_tailed)."""
    n1, n2 = len(a), len(b)
    if n1 < 2 or n2 < 2:
        return 0.0, 0.0, float('nan')
    v1, v2 = variance(a), variance(b)
    se2 = v1 / n1 + v2 / n2
    if se2 <= 0:   # two constant samples: equal, or different beyond doubt
        diff = mean(a) - mean(b)
        return (math.copysign(math.inf, diff), float(n1 + n2 - 2), 0.0) if diff else (0.0, float(n1 + n2 - 2), 1.0)
    t = (mean(a) - mean(b)) / math.sqrt(se2)
    df = se2 * se2 / ((v1 / n1) ** 2 / (n1 - 1) + (v2 / n2) ** 2 / (n2 - 1))
    return t, df, student_t_two_tailed(t, df)


# ---------------------------------------------------------------------------
# Metadata feature extraction + bot scoring
# ---------------------------------------------------------------------------
def interarrivals(timestamps):
    s = sorted(timestamps)
    return [s[i + 1] - s[i] for i in range(len(s) - 1)]


def timing_features(timestamps):
    """Extract timing features from request timestamps (epoch seconds)."""
    s = sorted(timestamps)
    n = len(s)
    iats = interarrivals(s)
    duration = (s[-1] - s[0]) if n >= 2 else 0.0
    m = mean(iats) if iats else 0.0
    sd = stdev(iats) if len(iats) >= 2 else 0.0
    cv = (sd / m) if m > 0 else 0.0
    # Goh-Barabasi burstiness coefficient in [-1, 1]:
    #   -1 perfectly regular (metronome, bot-like), 0 Poisson, +1 very bursty.
    burst = ((sd - m) / (sd + m)) if (sd + m) > 0 else 0.0
    rate = (n / duration) if duration > 0 else 0.0
    med = median(iats) if iats else 0.0
    # regularity = fraction of gaps within 10% of the median gap (metronomic bots -> ~1.0)
    if iats and med > 0:
        regularity = sum(1 for g in iats if abs(g - med) <= 0.1 * med) / len(iats)
    elif iats:
        regularity = 1.0  # all gaps zero -> perfectly regular
    else:
        regularity = 0.0
    return {
        'count': n,
        'duration': duration,
        'mean_iat': m,
        'stdev_iat': sd,
        'cv_iat': cv,
        'burstiness': burst,
        'rate_per_sec': rate,
        'median_iat': med,
        'regularity': regularity,
    }


def shannon_entropy(values):
    """Shannon entropy (bits) of a value-frequency distribution.

    BotOrNot uses packet-size entropy as a human/bot separator: bots serving or
    requesting uniform content produce low-entropy size distributions; varied human
    interaction produces higher entropy.
    """
    n = len(values)
    if n == 0:
        return 0.0
    counts = {}
    for v in values:
        counts[v] = counts.get(v, 0) + 1
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def size_features(sizes):
    """Summarise response/packet sizes."""
    if not sizes:
        return {}
    sd = stdev(sizes) if len(sizes) >= 2 else 0.0
    m = mean(sizes)
    return {
        'size_count': len(sizes),
        'size_mean': m,
        'size_stdev': sd,
        'size_cv': (sd / m) if m > 0 else 0.0,
        'size_min': min(sizes),
        'size_max': max(sizes),
        'size_entropy': shannon_entropy(sizes),
    }


def bot_score(feat):
    """Transparent heuristic -> (score 0..1, label, reasons). Not ML.

    Three independent bot signals, any one of which is suspicious:
      - low timing variability (metronomic gaps): cv_iat near 0
      - high gap regularity: most gaps cluster on the median
      - sustained high request rate
    """
    cv = feat['cv_iat']
    reg = feat['regularity']
    rate = feat['rate_per_sec']
    low_cv_signal = clamp((0.30 - cv) / 0.30)     # 1.0 at cv=0, 0 at cv>=0.30
    reg_signal = clamp((reg - 0.60) / 0.40)       # 1.0 at reg=1.0, 0 at reg<=0.60
    rate_signal = clamp((rate - 5.0) / 15.0)      # ramps 5..20 req/s
    score = clamp(0.50 * low_cv_signal + 0.30 * reg_signal + 0.20 * rate_signal)
    reasons = []
    if low_cv_signal > 0.5:
        reasons.append(f'low timing variability (cv={cv:.3f})')
    if reg_signal > 0.5:
        reasons.append(f'metronomic gaps (regularity={reg:.2f})')
    if rate_signal > 0.5:
        reasons.append(f'high request rate ({rate:.1f}/s)')
    if feat['count'] < 3:
        reasons.append('too few requests for a confident verdict')
    if score >= 0.60:
        label = 'bot-like'
    elif score <= 0.30:
        label = 'human-like'
    else:
        label = 'inconclusive'
    return score, label, reasons


# ---------------------------------------------------------------------------
# I/O
# ---------------------------------------------------------------------------
def read_numbers(path):
    out = []
    skipped = 0
    with open(path, 'r', encoding='utf-8-sig', errors='replace') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            # tolerate "field,field" by taking the first numeric token
            tok = (line.replace(',', ' ').split() or [''])[0]
            try:
                out.append(float(tok))
            except ValueError:
                skipped += 1
    if skipped:
        print(f'{path}: {skipped} line(s) are no numbers and were left out', file=sys.stderr)
    return out


def finite(x):
    """JSON has no infinity: such a value becomes a string."""
    if isinstance(x, dict):
        return {k: finite(v) for k, v in x.items()}
    return x if not isinstance(x, float) or math.isfinite(x) else str(x)


def analyze(ts_path, sizes_path=None, as_json=False):
    ts = read_numbers(ts_path)
    if len(ts) < 2:
        print('ERROR: need at least 2 timestamps to analyze timing', file=sys.stderr)
        return False
    feat = timing_features(ts)
    if sizes_path:
        feat.update(size_features(read_numbers(sizes_path)))
    score, label, reasons = bot_score(feat)
    result = {'features': feat, 'bot_score': round(score, 4),
              'verdict': label, 'reasons': reasons}
    if as_json:
        print(json.dumps(finite(result), indent=2))
        return True
    print('Bot-vs-human metadata analysis')
    print('=' * 50)
    print(f'  requests        : {feat["count"]}')
    print(f'  duration (s)    : {feat["duration"]:.3f}')
    print(f'  mean gap (s)    : {feat["mean_iat"]:.4f}')
    print(f'  gap stdev (s)   : {feat["stdev_iat"]:.4f}')
    print(f'  gap CV          : {feat["cv_iat"]:.4f}')
    print(f'  burstiness      : {feat["burstiness"]:.4f}  (-1 regular .. +1 bursty)')
    print(f'  regularity      : {feat["regularity"]:.3f}')
    print(f'  rate (req/s)    : {feat["rate_per_sec"]:.3f}')
    if 'size_mean' in feat:
        print(f'  size mean/cv    : {feat["size_mean"]:.1f} / {feat["size_cv"]:.3f}')
    print('-' * 50)
    print(f'  bot score       : {score:.3f}')
    print(f'  VERDICT         : {label}')
    for r in reasons:
        print(f'    - {r}')
    return True


def compare(a_path, b_path, as_json=False):
    a = read_numbers(a_path)
    b = read_numbers(b_path)
    if len(a) < 2 or len(b) < 2:
        print('ERROR: each sample needs at least 2 values', file=sys.stderr)
        return False
    d, ks_p = ks_2samp(a, b)
    t, df, t_p = welch_t(a, b)
    eff = cohens_d(a, b)
    differ = (ks_p < 0.05) or (not math.isnan(t_p) and t_p < 0.05)
    result = {
        'n_a': len(a), 'n_b': len(b),
        'mean_a': mean(a), 'mean_b': mean(b),
        'ks_D': d, 'ks_p': ks_p,
        'welch_t': t, 'welch_df': df, 'welch_p': t_p,
        'cohens_d': eff,
        'distributions_differ': differ,
    }
    if as_json:
        print(json.dumps(finite(result), indent=2))
        return True
    print('Two-sample distribution comparison')
    print('=' * 50)
    print(f'  n (a / b)       : {len(a)} / {len(b)}')
    print(f'  mean (a / b)    : {mean(a):.4f} / {mean(b):.4f}')
    print(f'  KS    D={d:.4f}  p={ks_p:.4g}')
    print(f'  Welch t={t:.4f}  df={df:.2f}  p={t_p:.4g}')
    print(f"  Cohen's d       : {eff:.4f}")
    print('-' * 50)
    print('  VERDICT         : ' +
          ('distributions DIFFER (likely different populations)' if differ
           else 'consistent (no significant difference)'))
    return True


# ---------------------------------------------------------------------------
# Self-test: every mode + correctness assertions on output
# ---------------------------------------------------------------------------
def selftest():
    import io
    import tempfile
    checks = 0
    failed = 0

    def ok(cond, msg):
        nonlocal checks, failed
        checks += 1
        if not cond:
            failed += 1
            print(f'FAIL: {msg}')

    # --- incomplete beta boundary + known values
    ok(betai(2, 3, 0.0) == 0.0, 'betai x=0 must be 0')
    ok(betai(2, 3, 1.0) == 1.0, 'betai x=1 must be 1')
    ok(abs(betai(0.5, 0.5, 0.5) - 0.5) < 1e-9, 'betai(0.5,0.5,0.5) must be 0.5')

    # --- Student two-tailed p sanity
    ok(abs(student_t_two_tailed(0.0, 10) - 1.0) < 1e-9, 't=0 -> p=1')
    p28 = student_t_two_tailed(2.0, 8)
    ok(0.07 < p28 < 0.095, f't=2,df=8 two-tailed p should be ~0.0805, got {p28}')

    # --- Cohen's d hand-computed: [1..5] vs [3..7] -> -1.2649
    d = cohens_d([1, 2, 3, 4, 5], [3, 4, 5, 6, 7])
    ok(abs(d - (-1.2649)) < 1e-3, f"Cohen's d wrong: {d}")

    # --- Welch t hand-computed: t=-2.0, df=8.0, p~0.0805
    t, df, tp = welch_t([1, 2, 3, 4, 5], [3, 4, 5, 6, 7])
    ok(abs(t - (-2.0)) < 1e-9, f'Welch t should be -2.0, got {t}')
    ok(abs(df - 8.0) < 1e-9, f'Welch df should be 8.0, got {df}')
    ok(0.07 < tp < 0.095, f'Welch p should be ~0.0805, got {tp}')

    # --- KS identical samples -> D=0, p~1
    d0, p0 = ks_2samp([1, 2, 3, 4, 5], [1, 2, 3, 4, 5])
    ok(d0 == 0.0, f'KS D of identical must be 0, got {d0}')
    ok(p0 > 0.99, f'KS p of identical must be ~1, got {p0}')

    # --- KS fully separated -> D=1, p<0.05
    d1, p1 = ks_2samp([1, 2, 3, 4, 5], [6, 7, 8, 9, 10])
    ok(d1 == 1.0, f'KS D of disjoint must be 1.0, got {d1}')
    ok(p1 < 0.05, f'KS p of disjoint must be <0.05, got {p1}')

    # --- timing features on a metronomic (bot) series
    feat = timing_features([0, 1, 2, 3, 4, 5])
    ok(feat['stdev_iat'] == 0.0, f'regular series stdev must be 0, got {feat["stdev_iat"]}')
    ok(feat['cv_iat'] == 0.0, f'regular series cv must be 0, got {feat["cv_iat"]}')
    ok(abs(feat['burstiness'] - (-1.0)) < 1e-12,
       f'regular series burstiness must be -1, got {feat["burstiness"]}')
    ok(feat['regularity'] == 1.0, f'regular series regularity must be 1, got {feat["regularity"]}')
    score, label, _ = bot_score(feat)
    ok(label == 'bot-like', f'metronomic series must be bot-like, got {label} ({score})')

    # --- timing features on an irregular (human) series
    hf = timing_features([0, 0.4, 2.9, 3.1, 9.0, 20.0])
    ok(hf['cv_iat'] > 0.5, f'irregular series cv should be >0.5, got {hf["cv_iat"]}')
    hscore, hlabel, _ = bot_score(hf)
    ok(hlabel != 'bot-like', f'irregular series must not be bot-like, got {hlabel} ({hscore})')

    # --- size features
    sf = size_features([100, 100, 100, 100])
    ok(sf['size_cv'] == 0.0, f'constant sizes cv must be 0, got {sf["size_cv"]}')
    ok(sf['size_max'] == 100, 'size_max wrong')
    ok(sf['size_entropy'] == 0.0, f'constant sizes entropy must be 0, got {sf["size_entropy"]}')

    # --- Shannon entropy hand-computed
    ok(shannon_entropy([100, 100, 100, 100]) == 0.0, 'entropy of constant must be 0')
    ok(abs(shannon_entropy([1, 1, 2, 2]) - 1.0) < 1e-12, 'entropy of 2 equal values must be 1 bit')
    ok(abs(shannon_entropy([1, 2, 3, 4]) - 2.0) < 1e-12, 'entropy of 4 distinct must be 2 bits')
    ok(shannon_entropy([]) == 0.0, 'entropy of empty must be 0')

    # --- read_numbers tolerates comments / blanks / csv
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('# header\n1.0\n\n2.5, extra\n3\n')
        np = tf.name
    try:
        nums = read_numbers(np)
        ok(nums == [1.0, 2.5, 3.0], f'read_numbers parse wrong: {nums}')
    finally:
        os.unlink(np)

    # --- analyze() JSON mode end-to-end
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('\n'.join(str(x) for x in [0, 1, 2, 3, 4, 5]))
        ap = tf.name
    try:
        old = sys.stdout
        sys.stdout = io.StringIO()
        analyze(ap, as_json=True)
        out = sys.stdout.getvalue()
        sys.stdout = old
        parsed = json.loads(out)
        ok('features' in parsed and 'verdict' in parsed, 'analyze JSON missing keys')
        ok(parsed['verdict'] == 'bot-like', f'analyze JSON verdict wrong: {parsed["verdict"]}')
    finally:
        sys.stdout = old if 'old' in dir() else sys.stdout
        os.unlink(ap)

    # --- analyze() text mode
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('\n'.join(str(x) for x in [0, 1, 2, 3, 4, 5]))
        ap2 = tf.name
    try:
        old = sys.stdout
        sys.stdout = io.StringIO()
        analyze(ap2, as_json=False)
        txt = sys.stdout.getvalue()
        sys.stdout = old
        ok('VERDICT' in txt and 'bot score' in txt, 'analyze text output missing fields')
    finally:
        sys.stdout = old
        os.unlink(ap2)

    # --- compare() JSON mode end-to-end (disjoint -> differ)
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('\n'.join(str(x) for x in [1, 2, 3, 4, 5]))
        ca = tf.name
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('\n'.join(str(x) for x in [6, 7, 8, 9, 10]))
        cb = tf.name
    try:
        old = sys.stdout
        sys.stdout = io.StringIO()
        compare(ca, cb, as_json=True)
        out = sys.stdout.getvalue()
        sys.stdout = old
        parsed = json.loads(out)
        ok(parsed['distributions_differ'] is True, 'disjoint samples must differ')
        ok(parsed['ks_D'] == 1.0, 'compare ks_D wrong')
    finally:
        sys.stdout = old
        os.unlink(ca)
        os.unlink(cb)

    # --- compare() identical -> not differ
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('\n'.join(str(x) for x in [1, 2, 3, 4, 5, 6]))
        ea = tf.name
    with tempfile.NamedTemporaryFile('w', delete=False, suffix='.txt') as tf:
        tf.write('\n'.join(str(x) for x in [1, 2, 3, 4, 5, 6]))
        eb = tf.name
    try:
        old = sys.stdout
        sys.stdout = io.StringIO()
        compare(ea, eb, as_json=True)
        out = sys.stdout.getvalue()
        sys.stdout = old
        parsed = json.loads(out)
        ok(parsed['distributions_differ'] is False, 'identical samples must not differ')
    finally:
        sys.stdout = old
        os.unlink(ea)
        os.unlink(eb)

    # --- equal values: the gap between the two distributions, worked out by hand
    ok(ks_2samp([1, 1], [1])[0] == 0, 'KS D of equal values is 0')
    ok(abs(ks_2samp([1, 1, 2, 3], [1, 2, 2, 2])[0] - 0.25) < 1e-12, 'KS D with repeated values')
    # --- two constant samples
    ok(welch_t([5] * 3, [9] * 3)[2] == 0.0 and welch_t([5] * 3, [5] * 3)[2] == 1.0, 'Welch p of constant samples')
    ok(json.loads(json.dumps(finite({'a': {'t': -math.inf}})))['a']['t'] == '-inf', 'infinite values stay valid JSON')

    if failed:
        print(f'\n{checks} checks, {failed} FAILED')
        sys.exit(1)
    print(f'{checks} checks passed\nSELFTEST OK')
    sys.exit(0)


def main():
    args = sys.argv[1:]
    if '--selftest' in args:
        selftest()
        return
    if not args or '--help' in args or '-h' in args:
        print(__doc__.strip())
        return
    as_json = '--json' in args

    if '--compare' in args:
        i = args.index('--compare')
        rest = [a for a in args[i + 1:] if not a.startswith('--')]
        if len(rest) < 2:
            print('ERROR: --compare needs two files: --compare A.txt B.txt', file=sys.stderr)
            sys.exit(2)
        sys.exit(0 if compare(rest[0], rest[1], as_json=as_json) else 1)

    if '--analyze' in args:
        i = args.index('--analyze')
        after = [a for a in args[i + 1:] if not a.startswith('--')]
        if not after:
            print('ERROR: --analyze needs a timestamps file', file=sys.stderr)
            sys.exit(2)
        ts_path = after[0]
        sizes_path = None
        if '--sizes' in args:
            j = args.index('--sizes')
            safter = [a for a in args[j + 1:] if not a.startswith('--')]
            if safter:
                sizes_path = safter[0]
        sys.exit(0 if analyze(ts_path, sizes_path, as_json=as_json) else 1)

    print('ERROR: pick a mode: --analyze FILE | --compare A B | --selftest', file=sys.stderr)
    sys.exit(2)


if __name__ == '__main__':
    main()
