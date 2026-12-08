/**
 * pool-headroom: placement math for scripts/pool-scheduler.mjs (which re-exports every symbol here).
 * Pure functions over probed node state; zero dependencies beyond the sibling pool libs.
 *
 * Headroom (`computeHeadroom`):
 *  - reserve: interactive nodes (`local`) keep 40% of cores + 16 GiB for the desktop; headless keep 15% + 6 GiB.
 *  - CPU uses max(load1, untracked heavy reserve) + in-flight predicted cores. The untracked reserve is the per-kind
 *    ramped active-CPU weight of probed heavy groups (pool-heavy-procs.mjs `kindCores`) minus the `jobs` the caller
 *    already tracks in flight (the lightest groups are treated as tracked, so the estimate stays conservative).
 *    A legacy total-only census (old remote probes) falls back to HEAVY_PROC_BURST_CORES per group.
 *  - PSI: `/proc/pressure/{cpu,memory}` `some avg60` (local + remote) caps the ratios: cpu <= 1 - cpu%, ram <=
 *    1 - MEM_PSI_WEIGHT * mem% (memory stalls hurt more than run-queue waits). Unknown PSI never caps.
 *
 * Admission (`admissionRefusal`): online -> capabilities -> `headlessOnly` kinds never land on interactive nodes
 * (`headless_only`) -> disk floor (pool-disk-quota.mjs `diskAdmission`) -> Docker container ceiling (active ephemeral
 * containers only; resting warm-farm containers do not count).
 *
 * Selection (`selectNodeForProfile`): highest effectiveFreeRatio among nodes where the job fits; headless-first
 * while a headless node keeps >= HEADLESS_FIRST_MIN_RATIO; near-ties -> fewest slots, LRP, fewest in-flight cores,
 * pool order. Wait reasons: `no_eligible_node` (nothing capable), `pool_saturated` (best capable node below the
 * healthy bar), `insufficient_cores` / `insufficient_ram` (a healthy node exists but the job does not fit it now).
 */

import { HEAVY_KINDS } from './pool-heavy-procs.mjs'
import { diskAdmission, dockerAdmission } from './pool-disk-quota.mjs'
import { JOB_PROFILES, RESERVES } from './pool-profiles.mjs'

export const MIN_HEADROOM = 0.15
/** A job's predicted cost counts in full until load1 / MemAvailable catch up with it ... */
export const INFLIGHT_RAMP_MS = 60_000
/** ... then fades to this share, which stays reserved for its bursts (no double counting). */
export const INFLIGHT_RESIDUAL = 0.5
/** Flat per-group reserve for a legacy total-only heavy census (a settled coding worker's residual). */
export const HEAVY_PROC_BURST_CORES = JOB_PROFILES['coding-worker'].cores * INFLIGHT_RESIDUAL
/** Headless nodes at or above this headroom are preferred over interactive nodes (desktop protection). */
export const HEADLESS_FIRST_MIN_RATIO = 0.3
/** At or above this headroom a node is healthy: a job that does not fit is a sizing shortfall, not saturation. */
export const HEALTHY_HEADROOM_RATIO = HEADLESS_FIRST_MIN_RATIO
/** Candidates whose effectiveFreeRatio is within this of the best are tie-broken (slots, then LRP). */
export const NEAR_TIE_RATIO = 0.05
/** Memory PSI multiplier: 10% `some avg60` memory stall caps RAM headroom at 60%. */
export const MEM_PSI_WEIGHT = 4
/** Transient capacity waits: callers wait / apply their progress floor instead of failing the job. */
export const CAPACITY_WAIT_REASONS = Object.freeze([
  'pool_saturated',
  'insufficient_cores',
  'insufficient_ram',
])

const KB_PER_GB = 1024 * 1024
const clamp01 = v => (Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0)
const round = (v, d = 3) => Math.round(v * 10 ** d) / 10 ** d
const finite = v => (Number.isFinite(v) ? v : null)

// ---------------------------------------------------------------------------------------------
// Pressure stall information (PSI)
// ---------------------------------------------------------------------------------------------

/** `some avg60` (percent) of one /proc/pressure/* file, or null. */
export function parsePsiSomeAvg60(text) {
  const m = /^some\b.*\bavg60=(\d+(?:\.\d+)?)/m.exec(String(text ?? ''))
  return m ? Number(m[1]) : null
}

/**
 * Local PSI probe via the injected reader (`/proc/pressure/{cpu,memory}`). A kernel without PSI (or an unreadable
 * file) reads as null: surfaced as unknown in `status --json`, never guessed, never capping headroom.
 */
export function probeLocalPsi(readFile) {
  const read = path => {
    try {
      return parsePsiSomeAvg60(readFile(path))
    } catch {
      return null // advisory probe field: unknown (see doc above)
    }
  }
  return { psiCpuSome60: read('/proc/pressure/cpu'), psiMemSome60: read('/proc/pressure/memory') }
}

const REMOTE_PSI_AWK = `'/^some/{for(i=2;i<=NF;i++)if($i~/^avg60=/){sub(/^avg60=/,"",$i);print $i}}'`
/** POSIX sh fragments setting `pc` / `pm` (PSI some avg60 %, -1 unknown). Appended to REMOTE_PROBE_SCRIPT. */
export const REMOTE_PSI_PROBE_SH = Object.freeze(
  [
    ['pc', 'cpu'],
    ['pm', 'memory'],
  ].map(
    ([v, f]) =>
      `${v}=$(awk ${REMOTE_PSI_AWK} /proc/pressure/${f} 2>/dev/null); case "$${v}" in ''|*[!0-9.]*) ${v}=-1;; esac`,
  ),
)
/** Fields REMOTE_PSI_PROBE_SH contributes to the probe line, in order. */
export const REMOTE_PSI_PROBE_FIELDS = '$pc $pm'

/** Parse `[pc, pm]` remote PSI fields; negative / non-finite -> null. */
export function parseRemotePsiFields([pc, pm] = []) {
  const known = v => (Number.isFinite(v) && v >= 0 ? v : null)
  return { psiCpuSome60: known(pc), psiMemSome60: known(pm) }
}

// ---------------------------------------------------------------------------------------------
// Headroom
// ---------------------------------------------------------------------------------------------

function reserveFor(node) {
  const base = node.interactive ? RESERVES.interactive : RESERVES.headless
  return {
    coresRatio: node.reserveCoresRatio ?? base.coresRatio,
    ramGb: node.reserveRamGb ?? base.ramGb,
  }
}

/**
 * Untracked heavy reserve (cores): per-kind ramped weights with the `trackedJobs` lightest groups removed, or the
 * flat legacy burst when the census has no per-kind breakdown.
 */
export function untrackedHeavyCores(heavyProcs, trackedJobs = 0) {
  const total = finite(heavyProcs?.total) ?? 0
  const kindCores = heavyProcs?.kindCores
  if (!kindCores) return Math.max(0, total - trackedJobs) * HEAVY_PROC_BURST_CORES
  const groups = HEAVY_KINDS.filter(k => heavyProcs[k] > 0)
    .map(k => ({ n: heavyProcs[k], avg: (finite(kindCores[k]) ?? 0) / heavyProcs[k] }))
    .sort((a, b) => a.avg - b.avg)
  let skip = trackedJobs
  let cores = 0
  for (const g of groups) {
    const dropped = Math.min(g.n, skip)
    skip -= dropped
    cores += (g.n - dropped) * g.avg
  }
  return cores
}

/**
 * Headroom of one node after its reserve, live load, predicted in-flight cost ({ cores, ramGb, jobs }), the
 * untracked heavy reserve, and the PSI ceilings.
 */
export function computeHeadroom(node, inflight = {}) {
  const reserve = reserveFor(node)
  const inflightCores = inflight?.cores ?? 0
  const inflightRamGb = inflight?.ramGb ?? 0
  const trackedJobs = inflight?.jobs ?? 0
  const heavyProcs = finite(node.heavyProcs?.total) ?? 0
  const untrackedHeavy = Math.max(0, heavyProcs - trackedJobs)
  const heavyBurstCores = untrackedHeavyCores(node.heavyProcs, trackedJobs)
  const usableCores = node.nproc * (1 - reserve.coresRatio)
  const freeCores = usableCores - Math.max(node.load1 ?? 0, heavyBurstCores) - inflightCores
  const usableRamGb = node.memTotalKb / KB_PER_GB - reserve.ramGb
  const freeRamGb = node.memAvailKb / KB_PER_GB - reserve.ramGb - inflightRamGb
  const psiCpu = finite(node.psiCpuSome60)
  const psiMem = finite(node.psiMemSome60)
  const psiCpuCeiling = psiCpu == null ? 1 : clamp01(1 - psiCpu / 100)
  const psiMemCeiling = psiMem == null ? 1 : clamp01(1 - (MEM_PSI_WEIGHT * psiMem) / 100)
  const freeCpuRatio = Math.min(
    usableCores > 0 ? clamp01(freeCores / usableCores) : 0,
    psiCpuCeiling,
  )
  const freeRamRatio = Math.min(
    usableRamGb > 0 ? clamp01(freeRamGb / usableRamGb) : 0,
    psiMemCeiling,
  )
  return {
    reserveCoresRatio: reserve.coresRatio,
    reserveRamGb: reserve.ramGb,
    usableCores: round(usableCores, 2),
    freeCores: round(freeCores, 2),
    usableRamGb: round(usableRamGb, 2),
    freeRamGb: round(freeRamGb, 2),
    inflightCores: round(inflightCores, 2),
    inflightRamGb: round(inflightRamGb, 2),
    heavyProcs,
    heavyBurstCores: round(heavyBurstCores, 2),
    activeSlots: untrackedHeavy + trackedJobs,
    psiCpuCeiling: round(psiCpuCeiling),
    psiMemCeiling: round(psiMemCeiling),
    freeCpuRatio: round(freeCpuRatio),
    freeRamRatio: round(freeRamRatio),
    effectiveFreeRatio: round(Math.min(freeCpuRatio, freeRamRatio)),
  }
}

/** Weight of an in-flight job's predicted cost at `ageMs` (full, then fading to INFLIGHT_RESIDUAL). */
export function inflightWeight(
  ageMs,
  { rampMs = INFLIGHT_RAMP_MS, residual = INFLIGHT_RESIDUAL } = {},
) {
  if (!(ageMs > 0)) return 1
  return Math.max(residual, 1 - (ageMs / rampMs) * (1 - residual))
}

// ---------------------------------------------------------------------------------------------
// Admission + selection
// ---------------------------------------------------------------------------------------------

/** Why `node` can never take a job of profile `prof` right now (null = admitted). */
export function admissionRefusal(node, prof) {
  if (!node.online) return 'offline'
  if (prof.requiresClaude && !node.hasClaude) return 'requires_claude'
  if (prof.requiresDocker && !node.hasDocker) return 'requires_docker'
  if (prof.requiresKvm && !node.hasKvm) return 'requires_kvm'
  if (prof.headlessOnly && node.interactive) return 'headless_only'
  return diskAdmission(node, prof) ?? (prof.requiresDocker ? dockerAdmission(node) : null)
}

/**
 * Pick the node for one resolved job profile. `inflightByNode` maps node name -> { cores, ramGb, jobs };
 * `lastPlacedAt` maps node name -> epoch ms of its last placement (LRP tie-break).
 * Returns { action: 'place', node, ... } or { action: 'wait', reason, bestHeadroom, bestNode, rejected }.
 */
export function selectNodeForProfile(
  nodes,
  prof,
  inflightByNode = {},
  { minHeadroom = MIN_HEADROOM, lastPlacedAt = {} } = {},
) {
  const rejected = []
  const rows = []
  nodes.forEach((node, order) => {
    const why = admissionRefusal(node, prof)
    if (why) {
      rejected.push({ node: node.name, reason: why })
      return
    }
    const h = computeHeadroom(node, inflightByNode?.[node.name])
    const coresFit = h.freeCores >= Math.min(prof.cores, h.usableCores)
    const ramFit = h.freeRamGb >= Math.min(prof.ramGb, h.usableRamGb)
    const placedAt = Number(lastPlacedAt?.[node.name]) || 0
    const eligible = coresFit && ramFit && h.effectiveFreeRatio >= minHeadroom
    rows.push({ node, order, h, placedAt, coresFit, eligible })
  })
  if (rows.length === 0)
    return {
      action: 'wait',
      reason: 'no_eligible_node',
      bestHeadroom: null,
      bestNode: null,
      rejected,
    }
  const tieBreak = (a, b) =>
    a.h.activeSlots - b.h.activeSlots ||
    a.placedAt - b.placedAt ||
    a.h.inflightCores - b.h.inflightCores ||
    a.order - b.order
  rows.sort((a, b) => b.h.effectiveFreeRatio - a.h.effectiveFreeRatio || tieBreak(a, b))
  let pool = rows.filter(r => r.eligible)
  if (pool.length === 0) {
    const top = rows[0]
    const healthy = top.h.effectiveFreeRatio >= Math.max(minHeadroom, HEALTHY_HEADROOM_RATIO)
    const reason = !healthy
      ? 'pool_saturated'
      : top.coresFit
        ? 'insufficient_ram'
        : 'insufficient_cores'
    return {
      action: 'wait',
      reason,
      bestHeadroom: top.h.effectiveFreeRatio,
      bestNode: top.node.name,
      rejected,
    }
  }
  const headlessFirst = pool.filter(
    r => !r.node.interactive && r.h.effectiveFreeRatio >= HEADLESS_FIRST_MIN_RATIO,
  )
  if (headlessFirst.length > 0) pool = headlessFirst
  const top = pool[0].h.effectiveFreeRatio
  const best = pool
    .filter(r => top - r.h.effectiveFreeRatio <= NEAR_TIE_RATIO + 1e-9)
    .sort(tieBreak)[0]
  return {
    action: 'place',
    node: best.node.name,
    local: !!best.node.local,
    ...(best.node.host ? { host: best.node.host } : {}),
    effectiveFreeRatio: best.h.effectiveFreeRatio,
    headroom: best.h,
    rejected,
  }
}
