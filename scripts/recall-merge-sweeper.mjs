#!/usr/bin/env node
/**
 * Recall-queue merge sweeper: each sweep lands up to `--max-batch` (1..8) ready `agents/<stream>` branches through ONE
 * `node scripts/merge-batch.mjs <branches...> --remote-gate auto --json` call (bisecting, so a bad branch
 * costs O(log N) gates) instead of N serial merge-stream.sh locks; every merge-batch gate/review still applies.
 * Queue: `--queue` | `KOVO_RECALL_QUEUE_PATH` | `~/.config/kovo/recall-queue.json` (array or `{ items }`;
 * item `{ id?, stream|branch, status, priority?, finishedAt? }`). Atomic same-dir temp+rename writes onto a
 * fresh re-read under the feeder's `<queue>.lock` (`withQueueLock`), so feeder writes during a gate
 * survive. `main-red.lock` -> `YIELD_RED_MAIN`, no mutations.
 * Usage:
 *   node scripts/recall-merge-sweeper.mjs once [--max-batch 8] [--dry-run] [--json]
 *   node scripts/recall-merge-sweeper.mjs run [--interval-sec 20] [--max-batch 8] [--stop-when-idle]
 *   common: [--queue <path>] [--repo <dir>] [--base main] [--state-dir <dir>]
 */
import { spawn, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs as parseCli } from 'node:util'
import { withQueueLock } from './recall-feeder.mjs'

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const KOVO_DIR = join(homedir(), '.config', 'kovo')
export const READY = 'ready_to_merge'
export const MAX_BATCH_CEILING = 8
const MERGED_STATUSES = new Set(['MERGED', 'NOOP'])
/** merge-batch status -> blockReason. Statuses absent here (BLOCKED_RED_MAIN, GATE_UNAVAILABLE,
 *  BASE_MOVED, FF_FAILED, ...) leave the item `ready_to_merge` for a later sweep. */
export const BLOCK_REASONS = {
  BLOCKED_OPUS_REVIEW: 'opus_review',
  BLOCKED_KERNEL_REVIEW: 'kernel_review',
  GATE_FAILED: 'gate_or_conflict',
  CONFLICT: 'gate_or_conflict',
  CONFLICT_DEFERRED: 'gate_or_conflict',
  MISSING: 'missing_branch',
}

export const resolveQueuePath = (opts = {}, env = process.env) =>
  resolve(opts.queue || env.KOVO_RECALL_QUEUE_PATH || join(KOVO_DIR, 'recall-queue.json'))
export const resolveStateDir = (opts = {}, env = process.env) =>
  resolve(opts.stateDir || env.KOVO_GATE_STATE_DIR || KOVO_DIR)

export function branchOf(item) {
  if (typeof item?.branch === 'string' && item.branch) return item.branch
  const s = typeof item?.stream === 'string' ? item.stream : ''
  return !s || s.startsWith('agents/') ? s : `agents/${s}`
}
const keyOf = item => (item?.id != null ? `id:${item.id}` : `br:${branchOf(item)}`)
const safeUnlink = p => fs.rmSync(p, { force: true })

/** Returns `{ doc, items }`; `doc` is what gets written back (array or object with `items`). */
export function readQueue(path) {
  const raw = fs.existsSync(path) ? fs.readFileSync(path, 'utf8') : ''
  const doc = raw.trim() ? JSON.parse(raw) : { items: [] }
  if (Array.isArray(doc)) return { doc, items: doc }
  if (!doc || typeof doc !== 'object')
    throw new Error(`recall queue ${path} is not JSON array/object`)
  if (!Array.isArray(doc.items)) doc.items = []
  return { doc, items: doc.items }
}

/** Atomic write: temp file in the SAME directory as the queue (never the system temp dir) + rename. */
export function writeQueueAtomic(path, doc) {
  fs.mkdirSync(dirname(path), { recursive: true })
  const rand = Math.random().toString(36).slice(2, 8)
  const tmp = join(dirname(path), `.${basename(path)}.${process.pid}.${rand}.tmp`)
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, path)
  } catch (err) {
    safeUnlink(tmp)
    throw err
  }
}

const prio = it => Number(it.priority) || 0
const tsOf = v => {
  const t = typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : NaN
  return Number.isFinite(t) ? t : Number.POSITIVE_INFINITY
}
export const sortReady = items =>
  items
    .filter(it => it && it.status === READY && branchOf(it))
    .map((it, idx) => ({ it, idx }))
    .sort(
      (a, b) =>
        prio(b.it) - prio(a.it) || tsOf(a.it.finishedAt) - tsOf(b.it.finishedAt) || a.idx - b.idx,
    )
    .map(x => x.it)

export function clampBatch(n) {
  const v = Math.trunc(Number(n))
  return Number.isFinite(v) ? Math.min(MAX_BATCH_CEILING, Math.max(1, v)) : MAX_BATCH_CEILING
}

function git(repo, args) {
  const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
  return r.status === 0 ? (r.stdout || '').trim() : null
}
export const defaultGitOps = {
  resolve: (repo, ref) => git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]) || '',
  aheadCount: (repo, base, br) =>
    Number(git(repo, ['rev-list', '--count', `${base}..${br}`]) ?? -1),
}

/**
 * merge-batch argv. `--base` is always forwarded so the sweeper's `already in <base>` check and the
 * actual merge target never split-brain (merge-batch would otherwise fall back to `main`).
 */
export function mergeBatchArgv({ branches, base }) {
  const args = [join(SCRIPT_DIR, 'merge-batch.mjs'), ...branches, '--remote-gate', 'auto', '--json']
  if (base) args.push('--base', base)
  return args
}

/** Runs merge-batch asynchronously (signals stay responsive) and parses its `--json` summary. */
export function defaultExecMergeBatch({ repo, branches, base, spawnFn = spawn }) {
  const args = mergeBatchArgv({ branches, base })
  return new Promise(done => {
    const child = spawnFn(process.execPath, args, { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'] })
    const out = []
    let err = ''
    child.stdout.on('data', d => out.push(d))
    child.stderr.on('data', d => (err = (err + d).slice(-4000)))
    child.on('error', e => done({ error: `spawn failed: ${e.message}` }))
    child.on('close', code => {
      const lines = Buffer.concat(out).toString('utf8').trim().split('\n')
      try {
        const parsed = JSON.parse(lines.reverse().find(l => l.startsWith('{')) || '')
        if (Array.isArray(parsed?.results)) return done(parsed)
      } catch {
        /* fall through to the structured error below */
      }
      const tail = err.trim().split('\n').slice(-2).join(' | ').slice(0, 240)
      done({ error: `merge-batch exited ${code} without a JSON summary${tail ? `: ${tail}` : ''}` })
    })
  })
}

/** Queue patch for one merge-batch result row. */
export function patchFor(r, at, fallbackSha = '') {
  const status = r?.status || 'UNRESOLVED'
  const note = String(r?.note || '').slice(0, 500)
  if (MERGED_STATUSES.has(status))
    return { status: 'merged', mergedAt: at, mergedSha: r?.sha || fallbackSha, note }
  const blockReason = BLOCK_REASONS[status]
  if (blockReason)
    return { status: 'merge_blocked', blockReason, note: note || status, lastSweepAt: at }
  return { lastSweepStatus: status, lastSweepAt: at, ...(note ? { lastSweepNote: note } : {}) }
}

/**
 * Apply `updates` (key -> patch) onto a FRESH read under the feeder's queue lock (`withQueueLock`,
 * the ONE `<queue>.lock`), so concurrent feeder ticks / adds are never clobbered. Only items still
 * `ready_to_merge` move. The lock is held only for this read-modify-write, never across merge-batch.
 */
export function persistUpdates(queuePath, updates, lockDeps) {
  if (!updates.size) return 0
  return withQueueLock(
    queuePath,
    () => {
      const { doc, items } = readQueue(queuePath)
      let changed = 0
      for (const it of items) {
        const patch = it?.status === READY ? updates.get(keyOf(it)) : undefined
        if (!patch) continue
        Object.assign(it, patch)
        if (patch.status === 'merged') delete it.blockReason
        changed += 1
      }
      if (changed) writeQueueAtomic(queuePath, doc)
      return changed
    },
    lockDeps,
  )
}

/**
 * One sweep. opts: { queue, stateDir, repo, base, maxBatch, dryRun, now, execMergeBatch, gitOps, env }.
 * Returns { action: YIELD_RED_MAIN|IDLE|DRY_RUN|FAST_PATH|SWEPT|ERROR, batch, fastMerged, updates, ... }.
 */
export async function sweepOnce(opts = {}) {
  const env = opts.env || process.env
  const now = opts.now || (() => new Date().toISOString())
  const gitOps = opts.gitOps || defaultGitOps
  const execMergeBatch = opts.execMergeBatch || defaultExecMergeBatch
  const queuePath = resolveQueuePath(opts, env)
  const base = opts.base || 'main'
  const repo = opts.repo || git(process.cwd(), ['rev-parse', '--show-toplevel']) || process.cwd()
  const maxBatch = clampBatch(opts.maxBatch ?? MAX_BATCH_CEILING)
  const t0 = Date.now()
  const updates = new Map()
  const rows = []
  const batch = []
  const fastMerged = []
  const done = (action, extra = {}) => ({
    action,
    queue: queuePath,
    dryRun: !!opts.dryRun,
    batch: batch.map(b => b.branch),
    fastMerged,
    updates: rows,
    ...extra,
    elapsedMs: Date.now() - t0,
  })
  if (fs.existsSync(join(resolveStateDir(opts, env), 'main-red.lock')))
    return done('YIELD_RED_MAIN')
  const ready = sortReady(readQueue(queuePath).items)
  if (!ready.length) return done('IDLE')
  for (const it of ready) {
    if (batch.length >= maxBatch) break
    const branch = branchOf(it)
    if (batch.some(b => b.branch === branch) || rows.some(r => r.branch === branch)) continue
    const sha = gitOps.resolve(repo, branch)
    const fast = !sha
      ? { status: 'MISSING', note: `${branch} does not resolve in git` }
      : gitOps.aheadCount(repo, base, branch) === 0
        ? { status: 'NOOP', sha, note: `already in ${base}` }
        : null
    if (!fast) {
      batch.push({ key: keyOf(it), branch })
      continue
    }
    updates.set(keyOf(it), patchFor(fast, now()))
    rows.push({ branch, status: fast.status, ...(sha ? {} : { blockReason: 'missing_branch' }) })
    if (sha) fastMerged.push(branch)
  }
  if (opts.dryRun) return done('DRY_RUN')
  if (!batch.length) return done('FAST_PATH', { changed: persistUpdates(queuePath, updates) })
  const mb = await execMergeBatch({ repo, branches: batch.map(b => b.branch), base })
  if (!mb || mb.error || !Array.isArray(mb.results)) {
    const error = mb?.error || 'merge-batch returned no results'
    return done('ERROR', { changed: persistUpdates(queuePath, updates), error })
  }
  const byBranch = new Map(mb.results.map(r => [r.branch, r]))
  for (const b of batch) {
    const r = byBranch.get(b.branch) || { status: 'UNRESOLVED' }
    updates.set(b.key, patchFor(r, now(), mb.baseSha))
    const blockReason = BLOCK_REASONS[r.status]
    rows.push({ branch: b.branch, status: r.status, ...(blockReason ? { blockReason } : {}) })
  }
  const changed = persistUpdates(queuePath, updates)
  return done('SWEPT', { changed, gateCalls: mb.gateCalls ?? 0 })
}

const pidAlive = pid => {
  try {
    return pid > 0 && process.kill(pid, 0)
  } catch (e) {
    return e.code === 'EPERM'
  }
}
/** Single-sweeper guard: O_EXCL lockfile in the state dir; a dead holder's lock is reclaimed. */
export function acquireSweepLock(stateDir) {
  fs.mkdirSync(stateDir, { recursive: true })
  const lock = join(stateDir, 'recall-merge-sweeper.lock')
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      fs.writeFileSync(lock, `${process.pid}\n`, { flag: 'wx', mode: 0o600 })
      return () => safeUnlink(lock)
    } catch (err) {
      if (err.code !== 'EEXIST') throw err
      if (pidAlive(Number(fs.readFileSync(lock, 'utf8').trim()))) return null
      safeUnlink(lock)
    }
  }
  return null
}

/** `run`: sweep every intervalSec; quiet on IDLE / repeated yields; 1 JSON line per acting sweep. */
export async function runLoop(opts = {}, io = {}) {
  const log = io.log || (s => process.stdout.write(`${s}\n`))
  const intervalMs = Math.max(1, Number(opts.intervalSec ?? 20) * 1000)
  const signals = io.signals ?? ['SIGINT', 'SIGTERM']
  let stopping = false
  let wake = null
  const stop = () => {
    stopping = true
    wake?.()
  }
  for (const s of signals) process.on(s, stop)
  let last = ''
  let sweeps = 0
  try {
    while (!stopping) {
      const s = await sweepOnce(opts)
      sweeps += 1
      const quiet = s.action === 'IDLE' || (s.action === 'YIELD_RED_MAIN' && last === s.action)
      if (!quiet) log(JSON.stringify({ ts: new Date().toISOString(), ...s }))
      last = s.action
      if ((opts.stopWhenIdle && s.action === 'IDLE') || stopping) break
      await new Promise(r => {
        const t = setTimeout(r, intervalMs)
        wake = () => (clearTimeout(t), r())
      })
      wake = null
    }
  } finally {
    for (const s of signals) process.off(s, stop)
  }
  return { sweeps, stopped: stopping }
}

const CLI_OPTIONS = {
  'max-batch': { type: 'string', default: String(MAX_BATCH_CEILING) },
  'interval-sec': { type: 'string', default: '20' },
  queue: { type: 'string' },
  repo: { type: 'string' },
  base: { type: 'string' },
  'state-dir': { type: 'string' },
  'dry-run': { type: 'boolean', default: false },
  json: { type: 'boolean', default: false },
  'stop-when-idle': { type: 'boolean', default: false },
}
const camel = k => k.replace(/-(\w)/g, (_, c) => c.toUpperCase())
export function parseArgs(argv) {
  const cli = { args: argv, options: CLI_OPTIONS, allowPositionals: true }
  const { values: v, positionals } = parseCli(cli)
  const [cmd, ...extra] = positionals
  if (!['once', 'run'].includes(cmd))
    throw new Error(`expected subcommand once|run, got '${cmd ?? ''}'`)
  if (extra.length) throw new Error(`unknown argument: ${extra[0]}`)
  const intervalSec = Number(v['interval-sec'])
  if (!(intervalSec > 0)) throw new Error('--interval-sec must be a positive number')
  const o = Object.fromEntries(Object.entries(v).map(([k, x]) => [camel(k), x]))
  o.repo &&= resolve(o.repo)
  return { ...o, cmd, intervalSec, maxBatch: clampBatch(o.maxBatch) }
}

const fmtRow = u => `  ${u.branch}  ${u.status}${u.blockReason ? ` (${u.blockReason})` : ''}`
function formatHuman(s) {
  const head = `${s.action} batch=${s.batch.length} fast_merged=${s.fastMerged.length}`
  const rows = s.updates.map(fmtRow)
  return `${[head + (s.error ? ` error=${s.error}` : ''), ...rows].join('\n')}\n`
}

async function main(argv) {
  let o
  try {
    o = parseArgs(argv)
  } catch (e) {
    process.stderr.write(
      `recall-merge-sweeper: ${e.message}\nusage: once|run [flags] (see header)\n`,
    )
    return 2
  }
  const release = o.dryRun ? () => {} : acquireSweepLock(resolveStateDir(o))
  if (!release) {
    process.stderr.write('recall-merge-sweeper: another sweeper holds the lock; exiting\n')
    return 0
  }
  try {
    if (o.cmd === 'run') return (await runLoop(o), 0)
    const s = await sweepOnce(o)
    process.stdout.write(o.json ? `${JSON.stringify(s)}\n` : formatHuman(s))
    return s.action === 'ERROR' ? 1 : 0
  } finally {
    release()
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then(
    code => (process.exitCode = code),
    err => {
      process.stderr.write(`recall-merge-sweeper: fatal: ${err?.message ?? err}\n`)
      process.exitCode = 2
    },
  )
}
