#!/usr/bin/env node
/**
 * pulse-cluster: the cluster bar + liveness block of `scripts/parallel-pulse.sh` (CLUSTER-LB S5).
 *
 *  - Liveness: the autonomous-lease non-parking check (room-manager SKILL §6) counts registry workers,
 *    `active-jobs/` markers, live pool placement leases, and local job processes matching
 *    LIVENESS_PROC_RE. Remote-only work (`kovo-dispatch` → `pool-scheduler remote-exec`, `recall-feeder`)
 *    has no local worker process, so it is matched explicitly and never trips a false LEASE_IDLE_VIOLATION.
 *  - Cluster: jobsByNode / headlessSkew / queueWaitMs / containersByNode / containersByApp / PSI from `pool-leases.json` +
 *    `pool-events.jsonl` (scripts/lib/pool-events.mjs), checked against the warm-farm topology resolved by
 *    the ONE canonical loader (scripts/lib/warm-farm-topology.mjs `loadWarmFarmTopology`: env override,
 *    `nodes.<n>.apps` + `appToNode`, DEFAULT_TOPOLOGY fallback, fail-closed validation), plus ACTION alerts.
 *
 *  - Utilization: CLUSTER_UNDERUTILIZED reads one `pool-scheduler.mjs status --json` snapshot (per-node
 *    headroom + active ephemeral containers; short SSH timeout, never a separate SSH path).
 *
 * Read-only apart from pool-leases' own expired-lease pruning and the status probe's `probe` journal lines.
 *
 * CLI (used by parallel-pulse.sh; `--skip-proc-scan` = hermetic: no ps scan and no pool status probe):
 *   node scripts/lib/pulse-cluster.mjs pulse --state-dir <dir> --now-epoch <s> [--skip-proc-scan]  -> JSON
 *   node scripts/lib/pulse-cluster.mjs render < <pulse JSON>                                       -> text
 */

import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { loadPoolConfig } from '../pool-scheduler.mjs'
import { leasesDisabled, readLeaseSnapshot } from './pool-leases.mjs'
import {
  computeClusterSkew,
  formatPoolEvents,
  formatPoolLeases,
  formatPoolTop,
  readPoolEvents,
} from './pool-events.mjs'
import * as warmFarmTopology from './warm-farm-topology.mjs'

/** Local processes that prove the room is working (incl. remote-only jobs driven from this host). */
export const LIVENESS_PROC_RE = new RegExp(
  [
    'dispatch-worker\\.mjs|run-batch\\.mjs|kovo-dispatch|recall-feeder|remote-exec',
    'kovo-redblue|kernel-redblue-loop|kovo-bench|benchmark-(realistic|recall|reason)|floor-repeat|oss-dogfood-vm',
  ].join('|'),
)

export const SKEW_ALERT_RATIO = 0.5
const SKEW_ALERT_MIN_DELTA = 2
const QUEUE_WAIT_ALERT_MS = 10 * 60_000
const PSI_ALERT = Object.freeze({ cpu: 60, mem: 10 })
const JOB_MARKER_MAX_AGE_MS = 2 * 3600 * 1000
const RECENT_EVENT_LINES = 3
const IDLE_ACTION = 'dispatch next bottleneck from nextQueue immediately'
/** CLUSTER_UNDERUTILIZED: every online headless node >= 60% free and fewer than 6 headless jobs. */
export const UNDERUTILIZED = Object.freeze({ minHeadroomPct: 60, maxHeadlessJobs: 6, minNodes: 2 })
const UNDERUTILIZED_ACTION =
  'run $0 --no-llm/clean-twin shadow sweep on idle Docker nodes and run next-council-gate.mjs --json to fill deliberation runway'
const POOL_STATUS_TIMEOUT_MS = 8000

/** Count `ps -eo pid=,args=` lines that match LIVENESS_PROC_RE (excluding grep and this process). */
export function countLivenessProcs(psText, selfPid = process.pid) {
  let n = 0
  for (const line of String(psText).split('\n')) {
    const m = /^\s*(\d+)\s+(.*)$/.exec(line)
    if (!m || Number(m[1]) === selfPid || /\bgrep\b/.test(m[2])) continue
    if (LIVENESS_PROC_RE.test(m[2])) n++
  }
  return n
}

const alive = pid => {
  try {
    process.kill(pid, 0)
    return true
  } catch (e) {
    return e?.code === 'EPERM'
  }
}

/** Autonomous lease state + live-job counts (the former inline block of parallel-pulse.sh). */
export function computeLeaseLiveness({ stateDir, nowMs, procJobs = 0, poolLeases = 0 }) {
  const out = {
    state: 'none',
    reason: null,
    goal: null,
    untilIso: null,
    remainingMinutes: null,
    queued: 0,
    nextItem: null,
  }
  Object.assign(out, {
    activeWorkers: 0,
    activeJobMarkers: 0,
    activeProcJobs: procJobs,
    activePoolLeases: poolLeases,
  })
  out.idleViolation = false
  let lease
  try {
    lease = JSON.parse(readFileSync(join(stateDir, 'autonomous-lease.json'), 'utf8'))
  } catch (e) {
    if (e?.code === 'ENOENT') return out
    lease = null
  }
  const untilMs = lease && typeof lease.untilIso === 'string' ? Date.parse(lease.untilIso) : NaN
  if (!lease || typeof lease !== 'object' || Array.isArray(lease) || !Number.isFinite(untilMs)) {
    out.state = 'invalid'
    out.reason =
      !lease || typeof lease !== 'object' || Array.isArray(lease)
        ? 'unparseable JSON object'
        : 'missing/invalid untilIso'
    return out
  }
  const queue = Array.isArray(lease.nextQueue)
    ? lease.nextQueue.filter(q => typeof q === 'string' && q.trim())
    : []
  const goal = typeof lease.goal === 'string' ? lease.goal : null
  Object.assign(out, {
    goal,
    untilIso: lease.untilIso,
    queued: queue.length,
    nextItem: queue[0] ?? null,
  })
  const cap = Number(lease.spendCapUsd)
  const spent = Number(lease.spentUsd)
  if (lease.goalMet === true) out.reason = 'goal met'
  else if (nowMs >= untilMs) out.reason = 'expired'
  else if (Number.isFinite(cap) && Number.isFinite(spent) && spent >= cap)
    out.reason = 'budget exhausted'
  else if (typeof lease.blocker === 'string' && lease.blocker.trim())
    Object.assign(out, { state: 'blocked', reason: 'external blocker' })
  else out.state = 'active'
  if (out.state === 'none') return out
  out.remainingMinutes = Math.max(0, Math.floor((untilMs - nowMs) / 60000))
  try {
    const reg = JSON.parse(readFileSync(join(stateDir, 'worker-registry.json'), 'utf8'))
    for (const w of Object.values(reg?.workers || {})) {
      if (w?.status === 'running' && Number.isInteger(w.pid) && w.pid > 0 && alive(w.pid))
        out.activeWorkers++
    }
  } catch (e) {
    if (e?.code !== 'ENOENT') out.registryError = e?.name ?? 'Error'
  }
  try {
    for (const name of readdirSync(join(stateDir, 'active-jobs'))) {
      const st = statSync(join(stateDir, 'active-jobs', name))
      if (st.isFile() && nowMs - st.mtimeMs < JOB_MARKER_MAX_AGE_MS) out.activeJobMarkers++
    }
  } catch (e) {
    if (e?.code !== 'ENOENT') out.jobMarkersError = e?.code ?? 'Error'
  }
  const live = out.activeWorkers + out.activeJobMarkers + out.activeProcJobs + out.activePoolLeases
  out.idleViolation = out.state === 'active' && live === 0
  return out
}

/**
 * `{ topology, error? }` through the canonical `loadWarmFarmTopology({ env })` (`mod` is injectable for
 * tests). A malformed topology file (`TopologyError`) degrades to `topology: null` + `error: 'invalid'`,
 * which the pulse prints; any other loader error propagates.
 */
export function resolveClusterTopology(env, mod = warmFarmTopology) {
  try {
    return { topology: mod.loadWarmFarmTopology({ env }) }
  } catch (e) {
    if (e instanceof mod.TopologyError) return { topology: null, error: 'invalid' }
    throw e
  }
}

/** `{ [node]: maxStandingContainers }` for topology nodes that declare a cap. */
function topologyCaps(topology) {
  const caps = {}
  for (const [node, v] of Object.entries(topology?.nodes ?? {}))
    if (v.maxStandingContainers !== null) caps[node] = v.maxStandingContainers
  return caps
}

/**
 * `{ [app]: { node, nodeStanding, nodeCap } }` for every pinned topology app: its home node, the standing warm
 * containers that node's latest probe reports (null = unprobed in the window), and the node's standing cap.
 * Probes count standing containers per node, so co-homed apps share their node's count (attribution, not a split).
 */
export function containersByApp(topology, containersByNode) {
  const out = {}
  for (const [node, v] of Object.entries(topology?.nodes ?? {}))
    for (const app of v.apps)
      out[app] = {
        node,
        nodeStanding: containersByNode[node]?.standing ?? null,
        nodeCap: v.maxStandingContainers ?? null,
      }
  return out
}

/**
 * ACTION/WARN alert lines for a skew snapshot (`computeClusterSkew`). Container alerts compare each node's
 * standing count with the canonical topology (`loadWarmFarmTopology` shape); skipped when topology is null.
 */
export function computeClusterAlerts(skew, nodes, topology) {
  const alerts = []
  const add = (code, line) => alerts.push({ code, line })
  const headless = nodes
    .filter(n => !n.interactive)
    .map(n => [n.name, skew.jobsByNode[n.name] ?? 0])
  if (headless.length > 1) {
    const sorted = [...headless].sort((a, b) => b[1] - a[1])
    const [hi, lo] = [sorted[0], sorted.at(-1)]
    if (skew.headlessSkew >= SKEW_ALERT_RATIO && hi[1] - lo[1] >= SKEW_ALERT_MIN_DELTA) {
      const spread = `${hi[0]} ${hi[1]}j vs ${lo[0]} ${lo[1]}j`
      const fix = `place the next batch with --pool auto; check ${lo[0]} is online`
      add(
        'CLUSTER_SKEW',
        `ACTION CLUSTER_SKEW: headlessSkew=${skew.headlessSkew} (${spread}) — ${fix}`,
      )
    }
  }
  const p95 = skew.queueWaitMs.p95
  if (p95 !== null && p95 >= QUEUE_WAIT_ALERT_MS) {
    const over = `p95=${Math.round(p95 / 60_000)}m over ${skew.queueWaitMs.n} placements`
    add(
      'CLUSTER_QUEUE_WAIT',
      `ACTION CLUSTER_QUEUE_WAIT: placement queue wait ${over} — pool saturated; shed or defer heavy kinds`,
    )
  }
  for (const [node, psi] of Object.entries(skew.psi)) {
    const hot = Object.keys(PSI_ALERT).filter(k => (psi[k] ?? 0) >= PSI_ALERT[k])
    if (hot.length)
      add(
        'CLUSTER_PSI',
        `WARN CLUSTER_PSI: ${node} pressure ${hot.map(k => `${k}=${psi[k]}`).join(' ')} (some avg60 %)`,
      )
  }
  if (topology) {
    for (const [node, c] of Object.entries(skew.containersByNode)) {
      const standing = c.standing ?? 0
      const home = topology.nodes[node]
      const cap = home?.maxStandingContainers ?? null
      if (standing > 0 && !home?.apps.length) {
        const why = `is home to no warm-farm app (topology ${topology.source})`
        add(
          'CONTAINERS_MISPLACED',
          `WARN CONTAINERS_MISPLACED: ${node} runs ${standing} standing warm container(s) but ${why}`,
        )
      } else if (standing > 0 && cap === null) {
        add(
          'CONTAINERS_UNCAPPED',
          `ACTION CONTAINERS_UNCAPPED: ${node} runs ${standing} standing containers, no maxStandingContainers in topology`,
        )
      } else if (cap !== null && standing > cap) {
        add(
          'CONTAINERS_OVER_CAP',
          `ACTION CONTAINERS_OVER_CAP: ${node} runs ${standing}/${cap} standing containers — GC per hygiene Playbook F`,
        )
      }
    }
  }
  if (skew.unleasedPlacements > 0) {
    const n = skew.unleasedPlacements
    add(
      'UNLEASED_PLACEMENTS',
      `ACTION UNLEASED_PLACEMENTS: ${n} placement(s) bypassed the lease ledger — use --pool auto`,
    )
  }
  return alerts
}

const pctOrNull = v =>
  typeof v === 'number' && Number.isFinite(v) ? Math.round(v * 1000) / 10 : null
const finiteOr = (v, d = null) => (typeof v === 'number' && Number.isFinite(v) ? v : d)

/**
 * Utilization rows `{ name, online, interactive, effectiveHeadroom, cpuHeadroom, hasDocker,
 * activeEphemeralContainers }` (headroom in %) from a `pool-scheduler.mjs status --json` snapshot.
 */
export function utilizationFromPoolStatus(status) {
  if (!status || !Array.isArray(status.nodes)) return null
  return status.nodes
    .filter(n => n && typeof n.name === 'string')
    .map(n => ({
      name: n.name,
      online: n.online === true,
      interactive: !!n.interactive,
      effectiveHeadroom: pctOrNull(n.headroom?.effectiveFreeRatio),
      cpuHeadroom: pctOrNull(n.headroom?.freeCpuRatio),
      hasDocker: n.hasDocker === true,
      activeEphemeralContainers: finiteOr(n.activeEphemeralContainers),
    }))
}

/**
 * Deterministic CLUSTER_UNDERUTILIZED alert (or null). Fires only when >= 2 online headless nodes are
 * ALL >= 60% free (effective headroom, else CPU headroom; unknown headroom never fires), headless jobs
 * < 6, and either every Docker-capable headless warm-farm node runs 0 ephemeral containers or there
 * are 0 headless jobs. Ephemeral counts fall back to the latest journal probe (`containersByNode`).
 */
export function computeUnderutilizedAlert(utilization, skew, topology = null) {
  if (!Array.isArray(utilization)) return null
  const t = UNDERUTILIZED
  const headless = utilization.filter(n => n.online && !n.interactive)
  if (headless.length < t.minNodes) return null
  const free = n => finiteOr(n.effectiveHeadroom) ?? finiteOr(n.cpuHeadroom)
  if (!headless.every(n => (free(n) ?? -1) >= t.minHeadroomPct)) return null
  const jobs = skew.headlessJobs ?? 0
  if (jobs >= t.maxHeadlessJobs) return null
  const warmFarm = n => !topology || (topology.nodes?.[n.name]?.apps?.length ?? 0) > 0
  const docker = headless.filter(n => n.hasDocker && warmFarm(n))
  const ephemeral = n =>
    finiteOr(n.activeEphemeralContainers) ?? finiteOr(skew.containersByNode?.[n.name]?.active)
  const dockerIdle = docker.length > 0 && docker.every(n => ephemeral(n) === 0)
  if (!dockerIdle && jobs !== 0) return null
  const why = `all headless nodes >=${t.minHeadroomPct}% free (${jobs} jobs, dockerIdle=${dockerIdle})`
  return {
    code: 'CLUSTER_UNDERUTILIZED',
    line: `ACTION CLUSTER_UNDERUTILIZED: ${why} — ${UNDERUTILIZED_ACTION}`,
  }
}

/** One `pool-scheduler.mjs status --json` snapshot (short SSH timeout); `{ status, error? }`, never throws. */
export function probePoolStatus(env = process.env) {
  const script = join(dirname(fileURLToPath(import.meta.url)), '..', 'pool-scheduler.mjs')
  try {
    const out = execFileSync(
      process.execPath,
      [script, 'status', '--json', '--ssh-timeout-ms', '1500'],
      {
        encoding: 'utf8',
        env,
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: POOL_STATUS_TIMEOUT_MS,
      },
    )
    return { status: JSON.parse(out) }
  } catch (e) {
    return { status: null, error: e?.code ?? e?.name ?? 'Error' }
  }
}

/** Full cluster report: node list, live leases, skew snapshot, alerts, and the rendered bar. */
export function buildClusterReport({ stateDir, nowMs, env = process.env, poolStatus = null }) {
  const scoped = { ...env, KOVO_STATE_DIR: stateDir }
  const report = { errors: [] }
  let nodes = []
  try {
    nodes = loadPoolConfig({ env: scoped })
      .filter(n => !n.disabled)
      .map(n => ({ name: n.name, interactive: !!n.interactive }))
  } catch (e) {
    report.errors.push(`pool config: ${e?.name ?? 'Error'}`)
  }
  let leases = []
  try {
    leases = leasesDisabled(scoped) ? [] : readLeaseSnapshot({ env: scoped, now: nowMs }).leases
  } catch (e) {
    report.errors.push(`pool leases: ${e?.name ?? 'Error'}`)
  }
  for (const l of leases)
    if (l.node && !nodes.some(n => n.name === l.node))
      nodes.push({ name: l.node, interactive: false })
  let journal = { events: [], malformed: 0, truncated: false }
  try {
    journal = readPoolEvents({ env: scoped, sinceMs: nowMs - 30 * 60_000 })
  } catch (e) {
    report.errors.push(`pool events: ${e?.code ?? e?.name ?? 'Error'}`)
  }
  const { topology, error: topologyError } = resolveClusterTopology(scoped)
  if (topologyError) report.errors.push(`warm-farm topology: ${topologyError}`)
  const skew = computeClusterSkew({ nodes, leases, events: journal.events, now: nowMs })
  const utilization = utilizationFromPoolStatus(poolStatus)
  const underutilized = computeUnderutilizedAlert(utilization, skew, topology)
  return Object.assign(report, {
    nodes,
    liveLeases: leases.length,
    ...skew,
    events: {
      n: journal.events.length,
      malformed: journal.malformed,
      truncated: journal.truncated,
    },
    topology: { source: topology?.source ?? topologyError, caps: topologyCaps(topology) },
    containersByApp: containersByApp(topology, skew.containersByNode),
    utilizationNodes: utilization?.length ?? null,
    alerts: [
      ...computeClusterAlerts(skew, nodes, topology),
      ...(underutilized ? [underutilized] : []),
    ],
    bar: formatPoolTop(skew, nodes),
    leaseLines: formatPoolLeases(leases, nowMs),
    recentEventLines: formatPoolEvents(journal.events.slice(-RECENT_EVENT_LINES), nowMs),
  })
}

/** Text block printed by parallel-pulse.sh (autonomous lease, then the cluster bar + alerts). */
export function renderPulseText({ lease: l = {}, cluster: c } = {}) {
  const out = []
  if (l.state === 'active' || l.state === 'blocked') {
    const jobs =
      (l.activeWorkers || 0) +
      (l.activeJobMarkers || 0) +
      (l.activeProcJobs || 0) +
      (l.activePoolLeases || 0)
    const tag = l.state === 'active' ? 'ACTIVE' : 'BLOCKED'
    out.push(
      `autonomous_lease=${tag} (until=${l.untilIso}, remaining=${l.remainingMinutes}m, queued=${l.queued}, live_workers=${jobs})`,
    )
    if (l.idleViolation) {
      out.push(
        `ACTION LEASE_IDLE_VIOLATION: active autonomous lease has 0 active workers — ${IDLE_ACTION}`,
      )
      out.push(
        l.nextItem
          ? `  next: ${l.nextItem}`
          : '  nextQueue empty — dispatch the top kovo-why reject',
      )
    }
  } else if (l.state === 'invalid') {
    out.push(`autonomous_lease=invalid (${l.reason || 'unknown'}) — fix autonomous-lease.json`)
  } else {
    out.push(l.reason ? `autonomous_lease=none (${l.reason})` : 'autonomous_lease=none')
  }
  if (!c) return [...out, 'cluster: unavailable (pulse-cluster report failed)']
  out.push(c.bar, `pool leases (${c.liveLeases} live):`, ...c.leaseLines)
  for (const a of c.alerts) out.push(a.line)
  if (c.alerts.some(a => a.code === 'CLUSTER_QUEUE_WAIT'))
    out.push('recent pool events:', ...c.recentEventLines)
  for (const e of c.errors) out.push(`WARN cluster: ${e} — telemetry partial`)
  if (c.events.malformed > 0)
    out.push(`WARN cluster: ${c.events.malformed} malformed pool-events.jsonl line(s) skipped`)
  return out
}

function cliPulse(argv) {
  const arg = k => argv[argv.indexOf(k) + 1]
  const stateDir = resolve(arg('--state-dir'))
  const nowEpoch = Number(arg('--now-epoch'))
  const nowMs =
    (Number.isFinite(nowEpoch) && nowEpoch > 0 ? nowEpoch : Math.floor(Date.now() / 1000)) * 1000
  const ps = () =>
    execFileSync('ps', ['-eo', 'pid=,args='], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 })
  const hermetic = argv.includes('--skip-proc-scan')
  const procJobs = hermetic ? 0 : countLivenessProcs(ps())
  const probe = hermetic ? { status: null, error: 'skipped' } : probePoolStatus()
  const cluster = buildClusterReport({ stateDir, nowMs, poolStatus: probe.status })
  if (probe.error) cluster.utilizationError = probe.error
  const lease = computeLeaseLiveness({ stateDir, nowMs, procJobs, poolLeases: cluster.liveLeases })
  return { lease, cluster }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const [cmd, ...rest] = process.argv.slice(2)
  if (cmd === 'pulse' && rest.includes('--state-dir'))
    process.stdout.write(`${JSON.stringify(cliPulse(rest))}\n`)
  else if (cmd === 'render')
    process.stdout.write(
      `${renderPulseText(JSON.parse(readFileSync(0, 'utf8') || '{}')).join('\n')}\n`,
    )
  else {
    process.stderr.write(
      'usage: pulse-cluster.mjs pulse --state-dir <dir> --now-epoch <s> [--skip-proc-scan] | render < json\n',
    )
    process.exitCode = 2
  }
}
