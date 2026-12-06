/**
 * recall-aimd-controller: TCP-style Dynamic AIMD congestion control for scripts/recall-feeder.mjs.
 *
 * Two independent signals gate new worker spawns across the compute pool (`local`, `kovo-worker-1`,
 * `kovo-worker-2`):
 *   1. Per-node physical pressure (`evaluateNodeHealth`): free RAM, Linux PSI (memory/cpu `some avg10`),
 *      load average vs. cores, recent OOM kills, and a gate shield for the node running `worker-gate`.
 *      A hot node blocks ONLY itself; the other nodes stay eligible.
 *   2. A global congestion window (`updateAimdState`) driven by provider rate-limit / `<synthetic>`
 *      handoff events: multiplicative decrease (halve, floor 2) + 60s cooldown on >= 2 events inside a
 *      5-minute sliding window; additive increase (+2 per clean 60s) back up to the hard cap.
 *
 * `computeDynamicSlotBudget` folds both into `allowedNewSpawns`. Every function is pure (callers pass
 * `nowMs` and metrics), and the concurrency ceiling is never above `hardCap` (default 32).
 *
 * Zero dependencies.
 */

export const HARD_MAX_CONCURRENT = 32
export const MIN_CWND = 2
export const RATE_LIMIT_WINDOW_MS = 5 * 60_000
export const RATE_LIMIT_DECREASE_THRESHOLD = 2
export const COOLDOWN_MS = 60_000
export const CLEAN_INCREASE_INTERVAL_MS = 60_000
export const ADDITIVE_INCREASE_STEP = 2

export const DEFAULT_HEALTH_THRESHOLDS = Object.freeze({
  minFreeRamGB: 10,
  maxPsiMem: 15,
  maxPsiCpu: 60,
  maxLoadFactor: 1.25,
})

const SYNTHETIC_HANDOFF_RE = /<synthetic>/
const RATE_LIMIT_STATUS_RE = /^(?:429|529)$/

/**
 * Parse the `some avg10=<float>` value from `/proc/pressure/memory` or `/proc/pressure/cpu`.
 * Returns `null` when the input is missing, malformed, or lacks a `some` line.
 * @param {unknown} content
 * @returns {number | null}
 */
export function parseLinuxPsi(content) {
  if (typeof content !== 'string' || content.length === 0) return null
  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim()
    if (!line.startsWith('some ')) continue
    const match = /(?:^|\s)avg10=(\d+(?:\.\d+)?)(?:\s|$)/.exec(line)
    if (!match) return null
    const value = Number.parseFloat(match[1])
    return Number.isFinite(value) ? value : null
  }
  return null
}

/** @param {unknown} value */
function finiteOrNull(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

/** @param {unknown} value @param {string} name */
function assertPositiveInteger(value, name) {
  if (!Number.isInteger(value) || /** @type {number} */ (value) < 1) {
    throw new RangeError(`[recall-aimd] ${name} must be a positive integer (got ${String(value)})`)
  }
  return /** @type {number} */ (value)
}

/**
 * Decide whether a single node may accept new spawns based on physical pressure signals.
 * Non-finite individual metrics (e.g. PSI on a kernel without /proc/pressure) skip that check;
 * a missing metrics object or an explicitly unreachable node fails closed.
 * @param {Record<string, unknown> | null | undefined} nodeMetrics
 * @param {{ minFreeRamGB?: number, maxPsiMem?: number, maxPsiCpu?: number, maxLoadFactor?: number }} [opts]
 * @returns {{ eligible: boolean, reasons: string[] }}
 */
export function evaluateNodeHealth(nodeMetrics, opts = {}) {
  if (!nodeMetrics || typeof nodeMetrics !== 'object')
    return { eligible: false, reasons: ['no_metrics'] }
  const t = { ...DEFAULT_HEALTH_THRESHOLDS }
  for (const key of /** @type {(keyof typeof t)[]} */ (Object.keys(t))) {
    if (opts[key] !== undefined) t[key] = opts[key]
  }
  const reasons = []
  if (nodeMetrics.reachable === false) reasons.push('unreachable')
  const freeRamGB = finiteOrNull(nodeMetrics.freeRamGB)
  if (freeRamGB !== null && freeRamGB < t.minFreeRamGB) reasons.push('low_ram')
  const psiMem = finiteOrNull(nodeMetrics.psiMemSomeAvg10)
  if (psiMem !== null && psiMem >= t.maxPsiMem) reasons.push('mem_psi')
  const psiCpu = finiteOrNull(nodeMetrics.psiCpuSomeAvg10)
  if (psiCpu !== null && psiCpu >= t.maxPsiCpu) reasons.push('cpu_psi')
  const load1 = finiteOrNull(nodeMetrics.load1)
  const cores = finiteOrNull(nodeMetrics.cores)
  if (load1 !== null && cores !== null && cores > 0 && load1 >= cores * t.maxLoadFactor)
    reasons.push('high_load')
  const oomKills = finiteOrNull(nodeMetrics.recentOomKills)
  if (oomKills !== null && oomKills > 0) reasons.push('oom_kill')
  if (nodeMetrics.activeGate === true) reasons.push('gate_shield')
  return { eligible: reasons.length === 0, reasons }
}

/**
 * Normalize an event into `{ atMs, label }`. Accepts a status number (429), a string
 * ('529', 'model-mismatch:assistant:<synthetic>'), or an object with `status`/`code`/`type`/`reason`
 * and an optional `atMs` (defaults to `nowMs`).
 * @param {unknown} event @param {number} nowMs
 */
function normalizeEvent(event, nowMs) {
  if (typeof event === 'number' || typeof event === 'string')
    return { atMs: nowMs, label: String(event) }
  if (event && typeof event === 'object') {
    const e = /** @type {Record<string, unknown>} */ (event)
    const raw = e.status ?? e.code ?? e.type ?? e.reason ?? ''
    const atMs = finiteOrNull(e.atMs) ?? nowMs
    return { atMs, label: String(raw) }
  }
  return { atMs: nowMs, label: '' }
}

/**
 * True for provider congestion signals: HTTP 429 / 529 and `<synthetic>` model handoffs.
 * @param {unknown} event
 */
export function isRateLimitEvent(event) {
  const { label } = normalizeEvent(event, 0)
  const trimmed = label.trim()
  return RATE_LIMIT_STATUS_RE.test(trimmed) || SYNTHETIC_HANDOFF_RE.test(trimmed)
}

/**
 * @typedef {{ cwnd: number, hardCap: number, cooldownUntilMs: number, lastCleanIncreaseMs: number,
 *   recentRateLimits: number[] }} AimdState
 */

/**
 * @param {number} nowMs
 * @param {{ hardCap?: number }} [opts]
 * @returns {AimdState}
 */
export function createInitialAimdState(nowMs, opts = {}) {
  const hardCap = assertPositiveInteger(opts.hardCap ?? HARD_MAX_CONCURRENT, 'hardCap')
  return {
    cwnd: hardCap,
    hardCap,
    cooldownUntilMs: 0,
    lastCleanIncreaseMs: nowMs,
    recentRateLimits: [],
  }
}

/**
 * Pure AIMD transition. `prevState` may be null/undefined for the initial state.
 * Rate-limit timestamps that triggered a decrease are consumed so the next halving needs a fresh burst;
 * events arriving during cooldown are retained and can trigger the next decrease once it expires.
 * @param {AimdState | null | undefined} prevState
 * @param {unknown[] | null | undefined} events
 * @param {number} nowMs
 * @param {{ hardCap?: number }} [opts]
 * @returns {AimdState}
 */
export function updateAimdState(prevState, events, nowMs, opts = {}) {
  if (!Number.isFinite(nowMs))
    throw new RangeError(`[recall-aimd] nowMs must be finite (got ${String(nowMs)})`)
  const base = prevState ?? createInitialAimdState(nowMs, opts)
  const hardCap = assertPositiveInteger(
    opts.hardCap ?? base.hardCap ?? HARD_MAX_CONCURRENT,
    'hardCap',
  )
  const floor = Math.min(MIN_CWND, hardCap)
  let cwnd = Math.max(floor, Math.min(hardCap, Math.floor(finiteOrNull(base.cwnd) ?? hardCap)))
  let cooldownUntilMs = finiteOrNull(base.cooldownUntilMs) ?? 0
  let lastCleanIncreaseMs = finiteOrNull(base.lastCleanIncreaseMs) ?? nowMs

  const windowStart = nowMs - RATE_LIMIT_WINDOW_MS
  const incoming = (Array.isArray(events) ? events : [])
    .filter(isRateLimitEvent)
    .map(event => normalizeEvent(event, nowMs).atMs)
  let recent = [...(Array.isArray(base.recentRateLimits) ? base.recentRateLimits : []), ...incoming]
    .filter(atMs => Number.isFinite(atMs) && atMs > windowStart && atMs <= nowMs)
    .sort((a, b) => a - b)

  const inCooldown = nowMs < cooldownUntilMs
  if (!inCooldown && recent.length >= RATE_LIMIT_DECREASE_THRESHOLD) {
    cwnd = Math.max(floor, Math.floor(cwnd / 2))
    cooldownUntilMs = nowMs + COOLDOWN_MS
    lastCleanIncreaseMs = nowMs
    recent = []
  } else if (!inCooldown && nowMs - lastCleanIncreaseMs >= CLEAN_INCREASE_INTERVAL_MS) {
    const cleanSince = nowMs - CLEAN_INCREASE_INTERVAL_MS
    if (!recent.some(atMs => atMs > cleanSince)) {
      cwnd = Math.min(hardCap, cwnd + ADDITIVE_INCREASE_STEP)
      lastCleanIncreaseMs = nowMs
    }
  }
  return { cwnd, hardCap, cooldownUntilMs, lastCleanIncreaseMs, recentRateLimits: recent }
}

/**
 * Fold node health + the AIMD window into the number of workers the feeder may spawn right now.
 * @param {{ nodes: Array<Record<string, unknown> & { name?: string }>, runningCount: number,
 *   aimdState: AimdState, nowMs: number,
 *   opts?: { hardCap?: number, minFreeRamGB?: number, maxPsiMem?: number, maxPsiCpu?: number, maxLoadFactor?: number } }} input
 * @returns {{ allowedNewSpawns: number, effectiveLimit: number, eligibleNodes: string[],
 *   blockedNodes: Array<{ name: string, reasons: string[] }>, backoffActive: boolean, reason: string }}
 */
export function computeDynamicSlotBudget({ nodes, runningCount, aimdState, nowMs, opts = {} }) {
  if (!aimdState || typeof aimdState !== 'object')
    throw new TypeError('[recall-aimd] aimdState is required')
  const running = Math.max(0, Math.floor(finiteOrNull(runningCount) ?? 0))
  const hardCap = assertPositiveInteger(opts.hardCap ?? HARD_MAX_CONCURRENT, 'hardCap')
  /** @type {string[]} */
  const eligibleNodes = []
  /** @type {Array<{ name: string, reasons: string[] }>} */
  const blockedNodes = []
  for (const [index, node] of (Array.isArray(nodes) ? nodes : []).entries()) {
    const name = node && typeof node.name === 'string' && node.name ? node.name : `node-${index}`
    const health = evaluateNodeHealth(node, opts)
    if (health.eligible) eligibleNodes.push(name)
    else blockedNodes.push({ name, reasons: health.reasons })
  }
  const effectiveLimit = Math.max(
    0,
    Math.min(Math.floor(finiteOrNull(aimdState.cwnd) ?? 0), hardCap),
  )
  if (nowMs < (finiteOrNull(aimdState.cooldownUntilMs) ?? 0)) {
    return {
      allowedNewSpawns: 0,
      effectiveLimit,
      eligibleNodes,
      blockedNodes,
      backoffActive: true,
      reason: 'aimd_cooldown',
    }
  }
  if (eligibleNodes.length === 0) {
    return {
      allowedNewSpawns: 0,
      effectiveLimit,
      eligibleNodes,
      blockedNodes,
      backoffActive: false,
      reason: 'no_eligible_nodes',
    }
  }
  const allowedNewSpawns = Math.max(0, effectiveLimit - running)
  const reason = allowedNewSpawns === 0 ? 'at_capacity' : 'ok'
  return {
    allowedNewSpawns,
    effectiveLimit,
    eligibleNodes,
    blockedNodes,
    backoffActive: false,
    reason,
  }
}
