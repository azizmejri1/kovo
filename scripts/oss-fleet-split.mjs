#!/usr/bin/env node
/**
 * oss-fleet-split: leased OSS warm-farm fleet runner across the remote workers (defensive QA recall funnel, $-capped).
 *
 *   node scripts/oss-fleet-split.mjs [--targets a,b,...] [--workers kovo-worker-1,kovo-worker-2]
 *     [--duration-min 30] [--budget-usd 8] [--with-twins] [--record-cassettes] [--out <json>] [--dry-run]
 *
 * 1. --dry-run prints the round-robin plan (8 targets / 2 workers -> 4 + 4); real runs place every target through
 *    scripts/pool-scheduler.mjs `flash-scan` leases (load + disk + container admission; never a raw unleased fan-out).
 * 2. Syncs `main` to every worker via sync-remote-main.mjs; only synced workers are placement candidates. Idle
 *    workers below the Docker GC disk floor are pruned first (scripts/lib/docker-node-gc.mjs).
 * 3. Each target waits (FIFO) for a `flash-scan` lease, then runs on the leased worker over ssh:
 *    `$KOVO_WARM_FARM_SCRIPT (~/foundry/scripts/warm-oss-farm.sh)
 *    scan --reset --target <t> --duration-min <n> --budget-usd <n> [--twin] [--record-cassettes] --json`, then
 *    `scripts/kovo-why.ts --json` on its kovo.sqlite (scan's last JSON line `db`, else ~/warm-farm/<t>[-twin]/).
 *    --with-twins scans each target's clean twin right after it, on the same worker.
 * 4. Prints ONE secret-free JSON scorecard: only whitelisted counters/codes survive; raw remote output never does.
 *    The lease is released the moment the target (and its twin) finish.
 * --budget-usd is the per-scan Flash cap (default $8, ceiling $10); --duration-min 30 (ceiling 45).
 * Exit: 0 pass, 1 any scan failed / any clean twin confirmed > 0 or unknown, 2 usage.
 */
import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  DEFAULT_REMOTE_REPO_DIR,
  leaseTtlMs,
  loadPoolConfig,
  pickWithLeases,
  probePool,
  remotePathExpr,
} from './pool-scheduler.mjs'
import { shellQuote, sshExec } from './pool-scheduler.mjs'
import { leasesDisabled, readLeaseSnapshot, releasePlacementLease } from './lib/pool-leases.mjs'
import { gcPool } from './lib/docker-node-gc.mjs'
import { syncRemoteMain } from './sync-remote-main.mjs'

export const SCHEMA = 'kovo.oss-fleet-split/v1'
export const DEFAULT_TARGETS = Object.freeze(
  'formbricks,documenso,twenty,grafana,directus,label-studio,chatwoot,xwiki'.split(','),
)
export const DEFAULT_WORKERS = Object.freeze(['kovo-worker-1', 'kovo-worker-2'])
export const DEFAULT_FARM_SCRIPT = '~/foundry/scripts/warm-oss-farm.sh'
export const FLASH_JOB_KIND = 'flash-scan'
/** Standalone Flash per-repo scan: generous default budget/duration, finite ceilings. */
export const FLASH_SCAN_LIMITS = Object.freeze({
  defaultBudgetUsd: 8,
  maxBudgetUsd: 10,
  defaultDurationMin: 30,
  maxDurationMin: 45,
})
/** Re-probe interval while every worker is saturated (admission backpressure). */
export const PLACEMENT_POLL_MS = 15_000
export const USAGE =
  'usage: node scripts/oss-fleet-split.mjs [--targets a,b] [--workers h1,h2] [--duration-min 30]' +
  ' [--budget-usd 8] [--with-twins] [--record-cassettes] [--out <json>] [--dry-run]\n'
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const MAX_STDOUT = 4 << 20
/** Finite ceilings (DoS guards): scan wall clock is bounded by duration + fixed slack. */
const SCAN_SLACK_MS = 10 * 60_000
const WHY_TIMEOUT_MS = 5 * 60_000

export class FleetUsageError extends Error {}

const list = (raw, re, label) => {
  const items = String(raw)
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  if (!items.length) throw new FleetUsageError(`${label} must not be empty`)
  for (const s of items) if (!re.test(s)) throw new FleetUsageError(`invalid ${label} entry`)
  if (new Set(items).size !== items.length) throw new FleetUsageError(`duplicate ${label} entry`)
  return items
}
const positive = (raw, label, max) => {
  const n = Number(raw)
  if (!/^\d+(\.\d+)?$/.test(String(raw)) || !(n > 0) || n > max)
    throw new FleetUsageError(`${label} must be > 0 and <= ${max}`)
  return n
}

export function parseArgs(argv) {
  const L = FLASH_SCAN_LIMITS
  const o = {
    targets: [...DEFAULT_TARGETS],
    workers: [...DEFAULT_WORKERS],
    durationMin: L.defaultDurationMin,
  }
  Object.assign(o, {
    budgetUsd: L.defaultBudgetUsd,
    withTwins: false,
    recordCassettes: false,
    dryRun: false,
  })
  const bools = { '--with-twins': 'withTwins', '--record-cassettes': 'recordCassettes' }
  Object.assign(bools, { '--dry-run': 'dryRun', '-h': 'help', '--help': 'help' })
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (bools[a]) {
      o[bools[a]] = true
      continue
    }
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new FleetUsageError(`${a} requires a value`)
    i++
    if (a === '--targets') o.targets = list(v, NAME_RE, 'target')
    else if (a === '--workers') o.workers = list(v, HOST_RE, 'worker')
    else if (a === '--duration-min') o.durationMin = positive(v, a, L.maxDurationMin)
    else if (a === '--budget-usd') o.budgetUsd = positive(v, a, L.maxBudgetUsd)
    else if (a === '--out') o.out = v
    else throw new FleetUsageError(`unknown argument ${JSON.stringify(a)}`)
  }
  return o
}

/** Round-robin: target i -> workers[i % n]. Returns one lane per worker, in worker order. */
export function partitionTargets(targets, workers) {
  const lanes = workers.map(worker => ({ worker, targets: [] }))
  targets.forEach((t, i) => lanes[i % lanes.length].targets.push(t))
  return lanes
}

export function buildScanScript({ farmScript, target, twin, durationMin, budgetUsd, record }) {
  const args = ['scan', '--reset', '--target', target, '--duration-min', String(durationMin)]
  args.push('--budget-usd', String(budgetUsd), ...(twin ? ['--twin'] : []))
  args.push(...(record ? ['--record-cassettes'] : []), '--json')
  return `set -eu; F=${remotePathExpr(farmScript)}; [ -f "$F" ] || exit 3; bash "$F" ${args.map(shellQuote).join(' ')}`
}

export function buildWhyScript({ repoDir, db }) {
  return `set -eu; cd ${remotePathExpr(repoDir)}; node scripts/kovo-why.ts --db ${remotePathExpr(db)} --json`
}

const lastJson = stdout => {
  const lines = String(stdout ?? '')
    .trim()
    .split('\n')
    .reverse()
  for (const l of lines) {
    if (!l.trim().startsWith('{')) continue
    try {
      const v = JSON.parse(l)
      if (v && typeof v === 'object' && !Array.isArray(v)) return v
    } catch {
      /* not JSON: keep scanning upward; non-JSON lines are progress noise */
    }
  }
  return null
}
const count = v => (Number.isInteger(v) && v >= 0 ? v : null)
const usd = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null)

/** Whitelist the farm scan's final JSON line: db path + counters only. */
export function parseScanOutput(stdout) {
  const j = lastJson(stdout)
  if (!j) return null
  const db = typeof j.db === 'string' && !j.db.split('/').includes('..') ? j.db : null
  return { db, confirmed: count(j.confirmed), leads: count(j.leads), costUsd: usd(j.costUsd) }
}

/** Whitelist kovo-why --json: mode + confirmed/leads/rejected counters only. */
export function parseWhyOutput(stdout) {
  const j = lastJson(stdout)
  if (!j || typeof j.schema !== 'string' || !j.schema.startsWith('kovo.why/')) return null
  const why = { mode: j.mode === 'kis' || j.mode === 'legacy' ? j.mode : null }
  why.rejected = count(j.legacy?.rejected ?? j.kis?.analysis?.totalRejected)
  return {
    ...why,
    confirmed: count(j.legacy?.confirmed),
    leads: count(j.unverifiedLeadsOracleGaps?.leads),
  }
}

/** Conservative merge: the larger known confirmed count wins (a twin FP must never be masked). */
const maxKnown = (a, b) => (a == null ? b : b == null ? a : Math.max(a, b))

export function aggregateScorecard(perTarget, { elapsedSec = 0, dryRun = false, lanes = [] } = {}) {
  const main = perTarget.filter(r => !r.twin)
  const twins = perTarget.filter(r => r.twin)
  const sum = (rows, k) => rows.reduce((s, r) => s + (r[k] ?? 0), 0)
  const card = { schema: SCHEMA, dryRun, totalTargets: main.length }
  card.totalConfirmed = sum(main, 'confirmed')
  Object.assign(card, { totalLeads: sum(main, 'leads'), cleanTwinFp: sum(twins, 'confirmed') })
  card.cleanTwinUnknown = dryRun ? 0 : twins.filter(r => r.confirmed == null).length
  card.totalCostUsd = Math.round(sum(perTarget, 'costUsd') * 1e4) / 1e4
  card.costUnknown = dryRun ? 0 : perTarget.filter(r => r.costUsd == null).length
  const label = r => (r.twin ? `${r.target}:twin` : r.target)
  card.failedTargets = perTarget.filter(r => r.failure).map(label)
  Object.assign(card, { elapsedSec, lanes, perTarget })
  card.passed = dryRun ? null : scorecardExitCode(card) === 0
  return card
}

export function scorecardExitCode(card) {
  if (card.dryRun) return 0
  const bad = card.cleanTwinFp > 0 || card.cleanTwinUnknown > 0 || card.failedTargets.length > 0
  return bad ? 1 : 0
}

/** ssh runner: { code, stdout, error }; never rejects. stderr is discarded (never retained). */
export function sshRun(host, script, { timeoutMs, sshBin = process.env.KOVO_SSH_BIN || 'ssh' }) {
  return new Promise(done => {
    const argv = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '--', host, script]
    let child
    try {
      child = spawn(sshBin, argv, { stdio: ['ignore', 'pipe', 'ignore'] })
    } catch (err) {
      return done({ code: null, stdout: '', error: String(err?.code ?? 'spawn_failed') })
    }
    let stdout = ''
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    child.stdout.on('data', c => {
      if (stdout.length < MAX_STDOUT) stdout += c
    })
    const fail = err => done({ code: null, stdout, error: String(err?.code ?? 'spawn_failed') })
    child.on('error', fail)
    child.on('close', (code, sig) => {
      clearTimeout(timer)
      const error = sig === 'SIGKILL' ? 'timeout' : code === 0 ? null : `exit_${code}`
      done({ code, stdout, error })
    })
  })
}

const blankRow = (worker, target, twin, failure = null) => {
  const row = { target, twin, worker, confirmed: null, leads: null, costUsd: null }
  return Object.assign(row, { whyMode: null, rejected: null, failure })
}

async function scanOne(worker, target, twin, opts, exec) {
  const row = blankRow(worker, target, twin)
  const name = twin ? `${target}-twin` : target
  const timeoutMs = opts.durationMin * 60_000 + SCAN_SLACK_MS
  const s = await exec(worker, buildScanScript({ ...opts, target, twin }), { timeoutMs })
  const scan = parseScanOutput(s.stdout)
  if (s.code !== 0)
    return { ...row, costUsd: scan?.costUsd ?? null, failure: `scan_${s.error ?? 'failed'}` }
  if (!scan) return { ...row, failure: 'scan_unparseable' }
  Object.assign(row, { confirmed: scan.confirmed, leads: scan.leads, costUsd: scan.costUsd })
  let whyScript
  const db = scan.db ?? `~/warm-farm/${name}/kovo.sqlite`
  try {
    whyScript = buildWhyScript({ repoDir: opts.repoDir, db })
  } catch {
    return { ...row, failure: 'bad_db_path' }
  }
  const w = await exec(worker, whyScript, { timeoutMs: WHY_TIMEOUT_MS })
  const why = w.code === 0 ? parseWhyOutput(w.stdout) : null
  if (!why)
    return { ...row, failure: w.code === 0 ? 'why_unparseable' : `why_${w.error ?? 'failed'}` }
  row.confirmed = maxKnown(row.confirmed, why.confirmed)
  return { ...row, leads: row.leads ?? why.leads, whyMode: why.mode, rejected: why.rejected }
}

const sleep = ms => new Promise(r => setTimeout(r, ms))

/**
 * Production placer: every target takes a cross-process `flash-scan` placement lease (pool-scheduler pickWithLeases:
 * live load + in-flight leases + disk/container admission) on one of the given workers, FIFO, polling while the
 * workers are saturated. `gc` prunes idle low-disk workers before the fleet starts.
 */
export function createLeasedPlacer({ env = process.env, pollMs = PLACEMENT_POLL_MS } = {}) {
  let queue = Promise.resolve()
  const nodesFor = workers => {
    const pool = loadPoolConfig({ env })
    return workers.map(
      w => pool.find(n => n.name === w) ?? { name: w, host: w, local: false, interactive: false },
    )
  }
  const pickOnce = async (workers, ttlMs) => {
    const state = await probePool({ nodes: nodesFor(workers) })
    return pickWithLeases(state, { job: FLASH_JOB_KIND, leasePid: process.pid, leaseTtlMs: ttlMs })
  }
  return {
    async gc(workers) {
      const state = await probePool({ nodes: nodesFor(workers) })
      return gcPool(state, leasesDisabled(env) ? [] : readLeaseSnapshot().leases, { exec: sshExec })
    },
    place({ workers, scans, waitMs }) {
      const run = async () => {
        const deadline = Date.now() + waitMs
        for (;;) {
          const { decision: d, lease } = await pickOnce(workers, leaseTtlMs(FLASH_JOB_KIND) * scans)
          if (d.action === 'place')
            return { node: d.node, host: d.host ?? d.node, leaseId: lease?.id ?? null }
          if (Date.now() >= deadline) return { node: null, reason: d.reason ?? 'pool_saturated' }
          await sleep(pollMs)
        }
      }
      const slot = queue.then(run)
      queue = slot.then(
        () => null,
        () => null,
      )
      return slot
    },
    release(slot) {
      if (slot?.leaseId) releasePlacementLease(slot.leaseId)
    },
  }
}

/** Actual worker lanes of a finished fleet (worker -> its targets, in first-seen order). */
const lanesOf = rows => {
  const by = new Map()
  for (const r of rows.filter(x => x.worker && !x.twin))
    by.set(r.worker, [...(by.get(r.worker) ?? []), r.target])
  return [...by].map(([worker, targets]) => ({ worker, targets }))
}

export async function runFleet(opts, deps = {}) {
  const t0 = Date.now()
  const exec = deps.exec ?? sshRun
  const env = deps.env ?? process.env
  const farmScript = env.KOVO_WARM_FARM_SCRIPT || DEFAULT_FARM_SCRIPT
  const repoDir = env.KOVO_REMOTE_REPO_DIR || DEFAULT_REMOTE_REPO_DIR
  const lanes = partitionTargets(opts.targets, opts.workers)
  const scanOpts = { ...opts, farmScript, repoDir, record: opts.recordCassettes }
  const kinds = opts.withTwins ? [false, true] : [false]
  const planned = (worker, t, failure) => kinds.map(twin => blankRow(worker, t, twin, failure))
  if (opts.dryRun) {
    const rows = lanes.flatMap(l => l.targets.flatMap(t => planned(l.worker, t, null)))
    return aggregateScorecard(rows, { dryRun: true, lanes })
  }
  const syncOne = host => syncRemoteMain({ branch: 'main', host, dryRun: false, force: false })
  const sync = deps.sync ?? syncOne
  const synced = await Promise.all(opts.workers.map(w => sync(w).catch(() => ({ ok: false }))))
  const ready = opts.workers.filter((_, i) => synced[i]?.ok === true)
  const placer = deps.placer ?? createLeasedPlacer({ env })
  if (ready.length > 0) await placer.gc?.(ready)
  const preferred = new Map(lanes.flatMap(l => l.targets.map(t => [t, l.worker])))
  const waitMs = opts.durationMin * 60_000 + SCAN_SLACK_MS
  // A target's clean twin runs right after it, on the same leased worker, under the same lease.
  const runTarget = async t => {
    if (ready.length === 0) return planned(preferred.get(t), t, 'sync_failed')
    const slot = await placer.place({
      target: t,
      preferred: preferred.get(t),
      workers: ready,
      scans: kinds.length,
      waitMs,
    })
    if (!slot?.node) return planned(null, t, `placement_${slot?.reason ?? 'failed'}`)
    try {
      const rows = []
      for (const twin of kinds)
        rows.push({ ...(await scanOne(slot.host, t, twin, scanOpts, exec)), worker: slot.node })
      return rows
    } finally {
      placer.release(slot)
    }
  }
  const rows = (await Promise.all(opts.targets.map(runTarget))).flat()
  const elapsedSec = Math.round((Date.now() - t0) / 1000)
  return aggregateScorecard(rows, { elapsedSec, lanes: lanesOf(rows) })
}

async function main(argv = process.argv.slice(2)) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`[oss-fleet-split] ${err?.message ?? err}\n${USAGE}`)
    process.exitCode = 2
    return
  }
  if (opts.help) return void process.stdout.write(USAGE)
  const card = await runFleet(opts)
  const line = `${JSON.stringify(card)}\n`
  process.stdout.write(line)
  if (opts.out) writeFileSync(opts.out, line, { mode: 0o600 })
  process.exitCode = scorecardExitCode(card)
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch(err => {
    process.stderr.write(`[oss-fleet-split] fatal: ${String(err?.message ?? err).slice(0, 200)}\n`)
    process.exitCode = 1
  })
}
