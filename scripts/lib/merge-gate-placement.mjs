/**
 * Merge-gate pool placement for scripts/merge-batch.mjs (scripts/merge-stream.sh mirrors the same
 * semantics in bash so its pinned `pick --lease-pid "$$"` call stays in the shell):
 *
 *   - Bounded placement wait: a transient capacity wait from `pool-scheduler.mjs pick --job merge-gate`
 *     (`pool_saturated`, `insufficient_cores`, `insufficient_ram`) re-polls every
 *     KOVO_MERGE_GATE_PLACE_POLL_SEC (default 15) until KOVO_MERGE_GATE_PLACE_WAIT_SEC (default 120);
 *     a non-transient wait (`no_eligible_node`, unparsable pick output) gives up at once. The caller
 *     then falls back to its local gate. One stderr line per wait decision.
 *   - Lease heartbeat: while a remote gate runs, renew its merge-gate placement lease every
 *     KOVO_MERGE_GATE_LEASE_RENEW_SEC (default 60). The lease TTL is 5 min but a remote merged-tree
 *     gate runs 10-20 min, so an unrenewed lease expires mid-gate and the node gets double-booked.
 *     A lease that is gone (expired / pruned / released) is logged once and the heartbeat stops; the
 *     gate itself is never failed by the heartbeat.
 *
 * These are tunables, not pipeline feature flags. Zero dependencies beyond ./pool-leases.mjs.
 */
import { renewPlacementLease } from './pool-leases.mjs'

export const TRANSIENT_WAIT_REASONS = Object.freeze([
  'pool_saturated',
  'insufficient_cores',
  'insufficient_ram',
])
const LEASE_ID_RE = /^[\w.-]{1,80}$/

const str = v => (typeof v === 'string' ? v : '')

/**
 * Pure: parse `pool-scheduler.mjs pick --json` stdout (last line) into
 * `{ action: 'place'|'wait', host, leaseId, node, reason, bestNode, bestHeadroom }`. `host` is '' unless a
 * remote (headless) node was placed. Unparsable output is a non-transient wait (`unparsable_pick_output`).
 */
export function parsePickDecision(stdout) {
  const line =
    String(stdout ?? '')
      .trim()
      .split('\n')
      .pop() || ''
  let d = null
  try {
    d = JSON.parse(line)
  } catch (err) {
    d = { action: 'wait', reason: `unparsable_pick_output:${err?.name || 'Error'}` }
  }
  if (!d || typeof d !== 'object') d = { action: 'wait', reason: 'unparsable_pick_output' }
  const placed = d.action === 'place'
  return {
    action: placed ? 'place' : 'wait',
    host: placed && d.local === false ? str(d.host) : '',
    leaseId: LEASE_ID_RE.test(str(d.leaseId)) ? d.leaseId : '',
    node: str(d.node),
    reason: str(d.reason),
    bestNode: str(d.bestNode),
    bestHeadroom: Number.isFinite(d.bestHeadroom) ? d.bestHeadroom : null,
  }
}

/** Pure: is this pick decision a transient capacity wait worth re-polling? */
export const isTransientWait = d =>
  d?.action === 'wait' && TRANSIENT_WAIT_REASONS.includes(d.reason)

/** Pure: placement tunables in seconds (missing / invalid values -> defaults; poll and renew >= 1). */
export function placementTunables(env = process.env) {
  const num = (v, dflt, min) => {
    const n = Number(v)
    return v !== undefined && v !== '' && Number.isFinite(n) && n >= min ? n : dflt
  }
  return {
    maxSec: num(env.KOVO_MERGE_GATE_PLACE_WAIT_SEC, 120, 0),
    pollSec: num(env.KOVO_MERGE_GATE_PLACE_POLL_SEC, 15, 1),
    renewSec: num(env.KOVO_MERGE_GATE_LEASE_RENEW_SEC, 60, 1),
  }
}

/** Pure: `<tag>: gate placement wait reason=<r> best=<node>:<pct> (<elapsed>s/<max>s)`. */
export function formatPlacementWait(tag, d, elapsedSec, maxSec) {
  const pct = d.bestHeadroom == null ? '-' : `${Math.round(d.bestHeadroom * 100)}%`
  const best = `${d.bestNode || '-'}:${pct}`
  return `${tag}: gate placement wait reason=${d.reason || 'unknown'} best=${best} (${elapsedSec}s/${maxSec}s)`
}

/**
 * Bounded placement wait. `pickOnce()` (sync or async) returns a parsePickDecision() decision; transient
 * waits re-poll every `pollSec` while `elapsed + pollSec <= maxSec`. Resolves the final decision: a
 * placement, or the wait the caller falls back from. `sleep(ms)` / `now()` are injectable for tests.
 */
export async function pickWithBoundedWait(pickOnce, opts = {}) {
  const t = placementTunables()
  const maxSec = opts.maxSec ?? t.maxSec
  const pollSec = opts.pollSec ?? t.pollSec
  const now = opts.now || Date.now
  const sleep = opts.sleep || (ms => new Promise(r => setTimeout(r, ms)))
  const log = opts.log || (m => process.stderr.write(`${m}\n`))
  const tag = opts.tag || 'merge-gate'
  const t0 = now()
  for (;;) {
    const d = await pickOnce()
    if (d.action === 'place') return d
    const elapsed = Math.round((now() - t0) / 1000)
    const retry = isTransientWait(d) && elapsed + pollSec <= maxSec
    const next = retry ? `re-polling in ${pollSec}s` : 'no remote placement'
    log(`${formatPlacementWait(tag, d, elapsed, maxSec)}; ${next}`)
    if (!retry) return d
    await sleep(pollSec * 1000)
  }
}

/**
 * Renew `leaseId` every `intervalMs` (default: placementTunables().renewSec) while a remote gate runs.
 * Returns an idempotent stop(). `renew(id)` (default pool-leases renewPlacementLease) returning null means
 * the lease is gone: logged once, heartbeat stops. A renew error (lock / IO) is logged and retried next
 * tick. The timer is unref'd, so it never keeps the process alive.
 */
export function startLeaseHeartbeat(leaseId, opts = {}) {
  if (!leaseId) return () => {}
  const renew = opts.renew || renewPlacementLease
  const log = opts.log || (m => process.stderr.write(`${m}\n`))
  const tag = opts.tag || 'merge-gate'
  const intervalMs = opts.intervalMs || placementTunables().renewSec * 1000
  const timer = setInterval(() => {
    let lease = null
    try {
      lease = renew(leaseId)
    } catch (err) {
      const msg = String(err?.message ?? err)
        .split('\n')[0]
        .slice(0, 160)
      log(
        `${tag}: lease heartbeat renew failed lease=${leaseId} (${err?.name || 'Error'}: ${msg}); retrying`,
      )
      return
    }
    if (lease) return
    log(
      `${tag}: lease heartbeat stopped: lease ${leaseId} not_found (expired or pruned); gate continues`,
    )
    clearInterval(timer)
  }, intervalMs)
  timer.unref?.()
  return () => clearInterval(timer)
}
