/**
 * Pure kernel oracle `timing-dose` (C13 S4; sync, zero-I/O, fail-closed). Confirms a linear sleep construct only
 * when randomized interleaved trials (>= 3 doses incl. zero, >= 6 samples each, no periodic schedule) show no
 * baseline drift, strictly monotonic medians, one-sided Mann-Whitney p < 0.01 for every dose vs. zero, and an
 * OLS dose-response with a realistic slope and R² >= 0.85. CPU-bound busy-waits (`sqlite_randomblob`) are banned.
 */

const TIMING_DOSE_ORACLE_ID = 'timing_dose' as const

export type TimingDoseReasonCode =
  | 'timing_dose_confirmed'
  | 'timing_dose_malformed_input'
  | 'timing_dose_mechanism_banned'
  | 'timing_dose_mechanism_unknown'
  | 'timing_dose_sample_cap_exceeded'
  | 'timing_dose_insufficient_doses'
  | 'timing_dose_missing_zero_baseline'
  | 'timing_dose_insufficient_samples'
  | 'timing_dose_non_interleaved_order'
  | 'timing_dose_baseline_drift'
  | 'timing_dose_non_monotonic_medians'
  | 'timing_dose_not_significant'
  | 'timing_dose_slope_out_of_bounds'
  | 'timing_dose_poor_linear_fit'

/** One host-timed trial: `seq` is the host send order, `doseSeconds` the requested delay. */
export interface TimingDoseTrial {
  readonly seq: number
  readonly doseSeconds: number
  readonly latencyMs: number
}
export interface TimingDoseInput {
  readonly mechanism: string
  readonly trials: readonly TimingDoseTrial[]
}
export interface TimingDoseVerdict {
  readonly oracle: typeof TIMING_DOSE_ORACLE_ID
  readonly confirmed: boolean
  readonly reasonCode: TimingDoseReasonCode
  readonly reason: string
  readonly needs: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

const TIMING_DOSE_MIN_DOSES = 3
const TIMING_DOSE_MIN_SAMPLES_PER_DOSE = 6
const TIMING_DOSE_ALPHA = 0.01
const TIMING_DOSE_MIN_SLOPE = 0.65
const TIMING_DOSE_MAX_SLOPE = 2
const TIMING_DOSE_MIN_R2 = 0.85
/** Physical bounds (trial volume, requested delay, observed latency) keep the evaluator O(n²)-cheap. */
const TRIAL_BOUND = 256
const DOSE_COUNT_BOUND = 8
const DOSE_SECONDS_BOUND = 30
const LATENCY_MS_BOUND = 300_000
const SAME_DOSE_RUN_BOUND = 2
const DRIFT_RHO_FLOOR = 0.6
const DRIFT_SPAN_FLOOR_MS = 250
const EXACT_MWU_GROUP_BOUND = 20

/** Linear wall-clock sleep primitives (delay scales 1:1 with the requested dose). */
const LINEAR_SLEEP_MECHANISMS: ReadonlySet<string> = new Set(
  'pg_sleep mysql_sleep mssql_waitfor_delay oracle_dbms_sleep shell_sleep server_js_sleep'.split(
    ' ',
  ),
)
/** CPU-bound / non-linear busy-wait primitives: latency is load-, size- and cache-dependent. */
const NONLINEAR_BUSY_WAIT_MECHANISMS: ReadonlySet<string> = new Set(
  'sqlite_randomblob mysql_benchmark cpu_busy_wait heavy_query regex_backtracking hash_iteration'.split(
    ' ',
  ),
)

const NEED_LINEAR = 'linear_sleep_mechanism'
const NEED_DOSES = 'three_or_more_distinct_doses_with_zero_baseline'
const NEED_SAMPLES = 'six_or_more_samples_per_dose'
const NEED_ORDER = 'randomized_interleaved_trial_order'
const NEED_STABLE = 'drift_free_zero_dose_baseline'
const NEED_MONO = 'strictly_monotonic_dose_medians'
const NEED_SIG = 'mann_whitney_p_below_alpha_every_dose'
const NEED_SLOPE = 'realistic_dose_response_slope'
const NEED_FIT = 'linear_dose_response_r2'

function verdict(
  confirmed: boolean,
  reasonCode: TimingDoseReasonCode,
  reason: string,
  needs: readonly string[],
  evidence: Record<string, unknown> = {},
): TimingDoseVerdict {
  return Object.freeze({
    oracle: TIMING_DOSE_ORACLE_ID,
    confirmed,
    reasonCode,
    reason,
    needs: Object.freeze([...needs]),
    evidence: Object.freeze({ ...evidence }),
  })
}
const reject = (
  code: TimingDoseReasonCode,
  need: string,
  reason: string,
  ev: Record<string, unknown> = {},
) => verdict(false, code, reason, [need], ev)

const isFiniteNonNeg = (v: unknown): v is number =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0

function median(sorted: readonly number[]): number {
  const n = sorted.length
  const mid = n >> 1
  return n % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2
}

/** 1-based average ranks (ties share the mean of their positions). */
function averageRanks(values: readonly number[]): number[] {
  const idx = values.map((v, i) => ({ v, i })).sort((a, b) => a.v - b.v)
  const ranks = new Array<number>(values.length).fill(0)
  for (let i = 0; i < idx.length;) {
    let j = i
    while (j + 1 < idx.length && idx[j + 1]!.v === idx[i]!.v) j += 1
    const avg = (i + j) / 2 + 1
    for (let k = i; k <= j; k += 1) ranks[idx[k]!.i] = avg
    i = j + 1
  }
  return ranks
}

/** Ordinary least squares y = a + b·x with coefficient of determination. */
function olsFit(xs: readonly number[], ys: readonly number[]) {
  const n = xs.length
  const mx = xs.reduce((a, b) => a + b, 0) / n
  const my = ys.reduce((a, b) => a + b, 0) / n
  let sxy = 0
  let sxx = 0
  let syy = 0
  for (let i = 0; i < n; i += 1) {
    sxy += (xs[i]! - mx) * (ys[i]! - my)
    sxx += (xs[i]! - mx) ** 2
    syy += (ys[i]! - my) ** 2
  }
  const slope = sxx === 0 ? 0 : sxy / sxx
  const intercept = my - slope * mx
  let ssRes = 0
  for (let i = 0; i < n; i += 1) ssRes += (ys[i]! - (intercept + slope * xs[i]!)) ** 2
  return { slope, intercept, r2: syy === 0 ? 0 : 1 - ssRes / syy }
}

/** Numerical Recipes `erfcc` coefficients (fractional error < 1.2e-7), highest order first. */
const ERFC_COEFFS: readonly number[] = Object.freeze([
  0.17087277, -0.82215223, 1.48851587, -1.13520398, 0.27886807, -0.18628806, 0.09678418, 0.37409196,
  1.00002368, -1.26551223,
])
function erfc(x: number): number {
  const z = Math.abs(x)
  const t = 1 / (1 + 0.5 * z)
  const r = t * Math.exp(-z * z + ERFC_COEFFS.reduce((acc, c) => acc * t + c, 0))
  return x >= 0 ? r : 2 - r
}

/** Exact null distribution of U (count of x > y pairs) for tie-free samples of sizes m, n. */
function exactUpperTail(m: number, n: number, u: number): number {
  // f[i][j][k] = #arrangements of i x's and j y's with U = k; rolled over i with full j rows.
  let prev: number[][] = []
  for (let j = 0; j <= n; j += 1) prev.push([1])
  for (let i = 1; i <= m; i += 1) {
    const cur: number[][] = [[1]]
    for (let j = 1; j <= n; j += 1) {
      const size = i * j + 1
      const row = new Array<number>(size).fill(0)
      const up = prev[j]!
      const left = cur[j - 1]!
      for (let k = 0; k < size; k += 1)
        row[k] = (k - j >= 0 ? (up[k - j] ?? 0) : 0) + (left[k] ?? 0)
      cur.push(row)
    }
    prev = cur
  }
  const dist = prev[n]!
  const total = dist.reduce((a, b) => a + b, 0)
  let tail = 0
  for (let k = Math.ceil(u - 1e-9); k < dist.length; k += 1) tail += dist[k]!
  return tail / total
}

/**
 * One-sided Mann-Whitney U (H1: `treated` stochastically greater than `control`). Exact null for
 * tie-free groups up to 20 each; otherwise normal approximation with tie + continuity correction.
 */
function mannWhitneyGreater(treated: readonly number[], control: readonly number[]) {
  const m = treated.length
  const n = control.length
  const ranks = averageRanks([...treated, ...control])
  const rSum = ranks.slice(0, m).reduce((a, b) => a + b, 0)
  const u = rSum - (m * (m + 1)) / 2
  const counts = new Map<number, number>()
  for (const r of ranks) counts.set(r, (counts.get(r) ?? 0) + 1)
  const hasTies = [...counts.values()].some(c => c > 1)
  if (!hasTies && m <= EXACT_MWU_GROUP_BOUND && n <= EXACT_MWU_GROUP_BOUND) {
    return { u, p: exactUpperTail(m, n, u), method: 'exact' as const }
  }
  const total = m + n
  let tieTerm = 0
  for (const c of counts.values()) tieTerm += c ** 3 - c
  const variance = ((m * n) / 12) * (total + 1 - tieTerm / (total * (total - 1)))
  if (!(variance > 0)) return { u, p: 1, method: 'normal' as const }
  const z = (u - (m * n) / 2 - 0.5) / Math.sqrt(variance)
  return { u, p: Math.min(1, 0.5 * erfc(z / Math.SQRT2)), method: 'normal' as const }
}

function maxSameDoseRun(doses: readonly number[]): number {
  let best = 0
  let run = 0
  for (let i = 0; i < doses.length; i += 1) {
    run = i > 0 && doses[i] === doses[i - 1] ? run + 1 : 1
    if (run > best) best = run
  }
  return best
}

function parseTrials(raw: unknown): TimingDoseTrial[] | null {
  if (!Array.isArray(raw)) return null
  const seen = new Set<number>()
  const out: TimingDoseTrial[] = []
  for (const t of raw as unknown[]) {
    if (!t || typeof t !== 'object') return null
    const { seq, doseSeconds, latencyMs } = t as Record<string, unknown>
    if (!isFiniteNonNeg(seq) || !Number.isInteger(seq) || seen.has(seq)) return null
    if (!isFiniteNonNeg(doseSeconds) || doseSeconds > DOSE_SECONDS_BOUND) return null
    if (!isFiniteNonNeg(latencyMs) || latencyMs > LATENCY_MS_BOUND) return null
    seen.add(seq)
    out.push({ seq, doseSeconds, latencyMs })
  }
  return out.sort((a, b) => a.seq - b.seq)
}

/** Evaluates a multi-dose randomized interleaved timing experiment. Pure and fail-closed. */
export function evaluateTimingDose(input: TimingDoseInput): TimingDoseVerdict {
  if (!input || typeof input !== 'object')
    return reject('timing_dose_malformed_input', NEED_DOSES, 'Input is not an object.')
  const mechanism = typeof input.mechanism === 'string' ? input.mechanism.trim().toLowerCase() : ''
  if (NONLINEAR_BUSY_WAIT_MECHANISMS.has(mechanism))
    return reject('timing_dose_mechanism_banned', NEED_LINEAR, 'CPU-bound busy-wait is non-linear.')
  if (!LINEAR_SLEEP_MECHANISMS.has(mechanism))
    return reject('timing_dose_mechanism_unknown', NEED_LINEAR, 'Unregistered delay mechanism.')
  const trialCount = Array.isArray(input.trials) ? input.trials.length : 0
  if (trialCount > TRIAL_BOUND)
    return reject('timing_dose_sample_cap_exceeded', NEED_SAMPLES, 'Too many trials.', {
      trialCount,
    })
  const trials = parseTrials(input.trials)
  if (!trials) return reject('timing_dose_malformed_input', NEED_SAMPLES, 'Malformed trial entry.')
  const groups = new Map<number, number[]>()
  for (const t of trials)
    groups.set(t.doseSeconds, [...(groups.get(t.doseSeconds) ?? []), t.latencyMs])
  const doses = [...groups.keys()].sort((a, b) => a - b)
  const doseCount = doses.length
  if (doseCount > DOSE_COUNT_BOUND)
    return reject('timing_dose_sample_cap_exceeded', NEED_DOSES, 'Too many doses.', { doseCount })
  if (doseCount < TIMING_DOSE_MIN_DOSES)
    return reject('timing_dose_insufficient_doses', NEED_DOSES, 'Fewer than 3 doses.', {
      doseCount,
    })
  if (doses[0] !== 0)
    return reject('timing_dose_missing_zero_baseline', NEED_DOSES, 'No zero-dose baseline arm.')
  const perDoseCounts = doses.map(d => groups.get(d)!.length)
  if (perDoseCounts.some(c => c < TIMING_DOSE_MIN_SAMPLES_PER_DOSE)) {
    const reason = 'Fewer than 6 samples per dose.'
    return reject('timing_dose_insufficient_samples', NEED_SAMPLES, reason, { perDoseCounts })
  }

  // Interleaving: no long same-dose runs, and every dose spread across both halves of the run.
  const orderDoses = trials.map(t => t.doseSeconds)
  const maxRun = maxSameDoseRun(orderDoses)
  const firstHalf = orderDoses.slice(0, Math.ceil(trials.length / 2))
  const balanced = doses.every((d, i) => {
    const early = firstHalf.filter(x => x === d).length
    const floor = Math.floor(perDoseCounts[i]! / 3)
    return early >= floor && perDoseCounts[i]! - early >= floor
  })
  // Periodic schedule: dose fixed by send position mod k aliases round-robin backends / periodic load.
  const ks = Array.from({ length: Math.min(DOSE_COUNT_BOUND, trials.length / 3) - 1 }, (_, i) => i + 2)
  const period = ks.find(k => orderDoses.every((d, p) => p < k || d === orderDoses[p - k]))
  if (maxRun > SAME_DOSE_RUN_BOUND || !balanced || period) {
    const ev = { maxSameDoseRun: maxRun, halfBalanced: balanced, period }
    return reject('timing_dose_non_interleaved_order', NEED_ORDER, 'Dose-blocked trial order.', ev)
  }

  // Tarpit / wall-clock drift: the zero-dose baseline must not trend upward over send order.
  const basePos = trials.flatMap((t, p) => (t.doseSeconds === 0 ? [p] : []))
  const baseLat = trials.flatMap(t => (t.doseSeconds === 0 ? [t.latencyMs] : []))
  const rankFit = olsFit(averageRanks(basePos), averageRanks(baseLat))
  const driftRho = Math.sign(rankFit.slope) * Math.sqrt(Math.max(0, rankFit.r2))
  const driftSpanMs = olsFit(basePos, baseLat).slope * (basePos[basePos.length - 1]! - basePos[0]!)
  if (driftRho >= DRIFT_RHO_FLOOR && driftSpanMs >= DRIFT_SPAN_FLOOR_MS) {
    const ev = { driftRho, driftSpanMs }
    return reject('timing_dose_baseline_drift', NEED_STABLE, 'Baseline drifts upward (tarpit).', ev)
  }

  const sortedGroups = doses.map(d => [...groups.get(d)!].sort((a, b) => a - b))
  const mediansMs = sortedGroups.map(median)
  if (mediansMs.some((m, i) => i > 0 && !(m > mediansMs[i - 1]!))) {
    const ev = { doses, mediansMs }
    return reject('timing_dose_non_monotonic_medians', NEED_MONO, 'Medians not increasing.', ev)
  }

  const tests = sortedGroups.slice(1).map(g => mannWhitneyGreater(g, sortedGroups[0]!))
  const pValues = tests.map(t => t.p)
  if (pValues.some(p => !(p < TIMING_DOSE_ALPHA)))
    return reject('timing_dose_not_significant', NEED_SIG, 'A dose has p >= 0.01.', {
      doses,
      pValues,
    })

  const fit = olsFit(doses, mediansMs)
  const slope = fit.slope / 1000
  const stats = {
    doses,
    perDoseCounts,
    mediansMs,
    pValues,
    slope,
    r2: fit.r2,
    driftRho,
    driftSpanMs,
  }
  if (!(slope >= TIMING_DOSE_MIN_SLOPE && slope <= TIMING_DOSE_MAX_SLOPE))
    return reject('timing_dose_slope_out_of_bounds', NEED_SLOPE, 'Slope outside [0.65, 2].', stats)
  if (!(fit.r2 >= TIMING_DOSE_MIN_R2))
    return reject('timing_dose_poor_linear_fit', NEED_FIT, 'Dose-response R² < 0.85.', stats)
  const reason =
    'Interleaved multi-dose trials show a significant, linear, dose-proportional delay.'
  const ev = { ...stats, mechanism, mwuMethods: tests.map(t => t.method) }
  return verdict(true, 'timing_dose_confirmed', reason, [], ev)
}
