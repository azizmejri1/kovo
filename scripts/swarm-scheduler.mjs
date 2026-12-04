#!/usr/bin/env node
/**
 * swarm-scheduler: continuous, lease-aware DAG work-queue scheduler for dispatch-worker tickets.
 *
 * Replaces lockstep `run-batch.mjs` waves: instead of waiting for the slowest sibling of a batch, it
 * keeps up to `--max-parallel` workers busy and refills a freed slot the moment ANY worker exits.
 *
 * Queue file (`--queue`, default `${KOVO_STATE_DIR:-~/.config/kovo}/work-queue.json`): a JSON array of
 *   { id, branch, promptFile, lease: string[], dependsOn?: string[], repo?: string, priority?: number,
 *     status: 'pending'|'running'|'done'|'failed'|'handoff', isKernel?: boolean, host?: 'local'|'remote',
 *     worktree?: string }
 * The scheduler owns `status` (+ bookkeeping `startedAt`/`endedAt`/`exitCode`/`log`) and rewrites the
 * file atomically (fresh read -> patch one ticket by id -> tmp + rename) so operators / coordinators can
 * append tickets or reset a `failed` ticket to `pending` while it runs.
 *
 * Eligibility (a `pending`, valid ticket starts only when ALL hold):
 *  - every `dependsOn` ticket is `done` (a `failed`/`handoff`/unknown dependency or a cycle blocks it);
 *  - its `lease` paths share no file/dir prefix with any running ticket's lease in the same repo
 *    (`src/a` overlaps `src/a/b.ts`, not `src/ab`; globs truncate to their literal prefix), and no
 *    running ticket uses the same branch (one writer per file, one worker per branch);
 *  - a slot is free. Order: priority DESC, then queue order. A lease-blocked ticket does not hold
 *    back a disjoint lower-priority one.
 *
 * Worker: `bash scripts/wt-new.sh --reuse <branch> <worktree>` (worktree default
 * `<worktree-root>/wt-<branch minus agents/>`), then
 * `node scripts/dispatch-worker.mjs --tier standard --worktree <wt> --prompt-file <promptFile>
 *  --auto-fallback <opencode|none>`. Values reach the shell only through env vars (SWARM_TICKET_*),
 * never by string interpolation. `--worker-cmd` / `--remote-worker-cmd` replace it (same env).
 * Exit 0 -> done, 42 -> handoff (dispatch-worker safety-stop), anything else -> failed.
 *
 * On exit 0 of a NON-kernel ticket, `--on-merged-enqueue <cmd>` runs `sh -c "<cmd> '<branch>'"`
 * (or substitutes `{branch}`), non-blocking; kernel tickets print KERNEL_REVIEW_REQUIRED instead
 * (the independent kernel review lane never rides an auto-enqueue).
 *
 * Zero dependencies.
 */

import { spawn } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, watch, writeFileSync } from 'node:fs'
import { constants as osConstants, homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const DEFAULT_MAX_PARALLEL = 6
export const HANDOFF_EXIT_CODE = 42
export const USAGE_EXIT_CODE = 2
export const FAILED_EXIT_CODE = 1
export const BLOCKED_EXIT_CODE = 3
export const DEFAULT_POLL_MS = 2000
export const HOOK_DRAIN_MS = 30_000
export const KILL_GRACE_MS = 3000
export const STATUSES = Object.freeze(['pending', 'running', 'done', 'failed', 'handoff'])
export const AUTO_FALLBACKS = Object.freeze(['opencode', 'none'])
export const HOSTS = Object.freeze(['local', 'remote'])

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/
const PROTECTED_BRANCHES = new Set(['main', 'master', 'HEAD'])

export const USAGE = `Usage: node scripts/swarm-scheduler.mjs (--once | --daemon | --dry-run) [options]

Continuous lease-aware DAG scheduler: keeps <= --max-parallel dispatch-worker tickets running, never two
with overlapping lease prefixes, never one before its dependsOn tickets are done, and refills a slot the
moment any worker exits.

Modes:
  --once                       Drain: run until the queue is empty or every pending ticket is blocked.
  --daemon                     Keep running; watch the queue file for newly added / reset tickets.
  --dry-run                    Print the scheduling plan + lease graph as JSON; spawn nothing.

Options:
  --queue <path>               Queue JSON (default: \${KOVO_STATE_DIR:-~/.config/kovo}/work-queue.json).
  --max-parallel <n>           Steady active workers (default: ${DEFAULT_MAX_PARALLEL}).
  --auto-fallback <opencode|none>  Passed to dispatch-worker (default: opencode).
  --on-merged-enqueue <cmd>    After a NON-kernel ticket exits 0: sh -c "<cmd> '<branch>'" ({branch} is
                               substituted instead when present). Non-blocking; failures only logged.
  --repo <dir>                 Default repo for tickets without "repo" (default: cwd).
  --base <ref>                 Base ref for new worktrees (default: main).
  --worktree-root <dir>        Parent dir of ticket worktrees (default: $TMPDIR or /tmp).
  --worker-cmd <cmd>           Replace the default wt-new + dispatch-worker command (bash -c; env
                               SWARM_TICKET_ID/_BRANCH/_PROMPT_FILE/_WORKTREE/_REPO/_IS_KERNEL, SWARM_AUTO_FALLBACK).
  --remote-worker-cmd <cmd>    Command for host:"remote" tickets (same env). Without it they stay pending.
  --log-dir <dir>              Per-ticket logs (default: \${KOVO_STATE_DIR:-~/.config/kovo}/swarm-logs).
  --poll-ms <n>                Daemon queue-file poll fallback (default: ${DEFAULT_POLL_MS}).
  --json                       Final summary as JSON (default: compact table).
  -h, --help                   Show this help.

Exit (--once): 0 all ran ok; ${FAILED_EXIT_CODE} a ticket failed; ${HANDOFF_EXIT_CODE} only handoffs; ${BLOCKED_EXIT_CODE} pending tickets left blocked;
${USAGE_EXIT_CODE} usage / unreadable queue. First SIGINT/SIGTERM: stop starting, let running workers finish;
second: kill their process groups and reset those tickets to pending.
`

export class SwarmUsageError extends Error {}

function expandHome(p) {
  return p === '~' ? homedir() : p.startsWith('~/') ? join(homedir(), p.slice(2)) : p
}

export function defaultQueuePath(env = process.env) {
  return join(env.KOVO_STATE_DIR ? expandHome(env.KOVO_STATE_DIR) : join(homedir(), '.config', 'kovo'), 'work-queue.json')
}

function positiveInt(v, flag) {
  const n = Number(v)
  if (!Number.isInteger(n) || n < 1) throw new SwarmUsageError(`${flag} must be a positive integer`)
  return n
}

/** Parse CLI argv (without node/script). Pure; throws SwarmUsageError. */
export function parseArgs(argv, env = process.env) {
  const opts = {
    mode: undefined,
    queue: defaultQueuePath(env),
    maxParallel: DEFAULT_MAX_PARALLEL,
    autoFallback: 'opencode',
    repo: process.cwd(),
    base: 'main',
    worktreeRoot: env.TMPDIR || '/tmp',
    pollMs: DEFAULT_POLL_MS,
    json: false,
    help: false,
  }
  const setMode = (m) => {
    if (opts.mode && opts.mode !== m) throw new SwarmUsageError(`--${opts.mode} and --${m} are mutually exclusive`)
    opts.mode = m
  }
  const VALUE_FLAGS = {
    '--queue': (v) => (opts.queue = resolve(expandHome(v))),
    '--max-parallel': (v, f) => (opts.maxParallel = positiveInt(v, f)),
    '--auto-fallback': (v) => {
      if (!AUTO_FALLBACKS.includes(v)) throw new SwarmUsageError(`--auto-fallback must be one of ${AUTO_FALLBACKS.join('|')}`)
      opts.autoFallback = v
    },
    '--on-merged-enqueue': (v) => (opts.onMergedEnqueue = v),
    '--repo': (v) => (opts.repo = resolve(expandHome(v))),
    '--base': (v) => (opts.base = v),
    '--worktree-root': (v) => (opts.worktreeRoot = resolve(expandHome(v))),
    '--worker-cmd': (v) => (opts.workerCmd = v),
    '--remote-worker-cmd': (v) => (opts.remoteWorkerCmd = v),
    '--log-dir': (v) => (opts.logDir = resolve(expandHome(v))),
    '--poll-ms': (v, f) => (opts.pollMs = positiveInt(v, f)),
  }
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    if (flag === '--once') setMode('once')
    else if (flag === '--daemon') setMode('daemon')
    else if (flag === '--dry-run') setMode('dry-run')
    else if (flag === '--json') opts.json = true
    else if (flag === '-h' || flag === '--help') opts.help = true
    else if (VALUE_FLAGS[flag]) {
      let value
      if (eq > 0) value = raw.slice(eq + 1)
      else {
        if (i + 1 >= argv.length) throw new SwarmUsageError(`${flag} requires a value`)
        value = argv[++i]
      }
      if (!value.trim()) throw new SwarmUsageError(`${flag} must be non-empty`)
      VALUE_FLAGS[flag](value, flag)
    } else throw new SwarmUsageError(`unknown argument ${raw}`)
  }
  if (!opts.help && !opts.mode) throw new SwarmUsageError('one of --once, --daemon, --dry-run is required')
  return opts
}

// ---------- leases ----------

/** Normalize a repo-relative lease path to a comparable prefix ('' = whole repo). Globs truncate. */
export function normalizeLeasePath(p) {
  let s = String(p).replace(/\\/g, '/')
  const glob = s.search(/[*?[{]/)
  if (glob >= 0) s = s.slice(0, s.lastIndexOf('/', glob) + 1)
  return s
    .split('/')
    .filter((seg) => seg && seg !== '.')
    .join('/')
}

function prefixOverlap(a, b) {
  return a === '' || b === '' || a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)
}

/** First overlapping lease pair `[a, b]` (original strings) or null. */
export function leasesOverlap(leaseA, leaseB) {
  for (const a of leaseA) {
    for (const b of leaseB) if (prefixOverlap(normalizeLeasePath(a), normalizeLeasePath(b))) return [a, b]
  }
  return null
}

// ---------- tickets ----------

/** Validation error string for a ticket, or null. */
export function validateTicket(t) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return 'ticket must be an object'
  if (typeof t.id !== 'string' || !ID_RE.test(t.id)) return 'id must match [A-Za-z0-9._-] (max 96)'
  if (typeof t.branch !== 'string' || !t.branch.trim() || /\s/.test(t.branch)) return 'branch must be a non-empty name without whitespace'
  if (PROTECTED_BRANCHES.has(t.branch)) return `branch "${t.branch}" is protected (workers never touch main)`
  if (typeof t.promptFile !== 'string' || !t.promptFile.trim()) return 'promptFile must be a non-empty path'
  if (!Array.isArray(t.lease) || t.lease.length === 0) return 'lease must be a non-empty array of repo-relative paths'
  for (const l of t.lease) {
    if (typeof l !== 'string' || !l.trim()) return 'lease entries must be non-empty strings'
    if (isAbsolute(l) || l.split(/[\\/]/).includes('..')) return `lease "${l}" must be repo-relative without ".."`
  }
  if (t.dependsOn !== undefined && (!Array.isArray(t.dependsOn) || t.dependsOn.some((d) => typeof d !== 'string' || !d))) {
    return 'dependsOn must be an array of ticket ids'
  }
  if (t.dependsOn?.includes(t.id)) return 'ticket depends on itself'
  if (t.priority !== undefined && (typeof t.priority !== 'number' || !Number.isFinite(t.priority))) return 'priority must be a finite number'
  if (t.status !== undefined && !STATUSES.includes(t.status)) return `status must be one of ${STATUSES.join('|')}`
  if (t.isKernel !== undefined && typeof t.isKernel !== 'boolean') return 'isKernel must be a boolean'
  if (t.host !== undefined && !HOSTS.includes(t.host)) return `host must be one of ${HOSTS.join('|')}`
  for (const k of ['repo', 'worktree']) {
    if (t[k] !== undefined && (typeof t[k] !== 'string' || !t[k].trim())) return `${k} must be a non-empty path`
  }
  return null
}

/** Read + parse the queue file. Throws SwarmUsageError on a missing/unparseable file. */
export function readQueue(path) {
  let raw
  try {
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    throw new SwarmUsageError(`cannot read queue ${path}: ${err?.code ?? err?.message}`)
  }
  let data
  try {
    data = raw.trim() ? JSON.parse(raw) : []
  } catch (err) {
    throw new SwarmUsageError(`queue ${path} is not valid JSON: ${err?.message}`)
  }
  if (!Array.isArray(data)) throw new SwarmUsageError(`queue ${path} must be a JSON array of tickets`)
  return data
}

function writeQueueAtomic(path, tickets) {
  const tmp = `${path}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify(tickets, null, 2)}\n`)
  renameSync(tmp, path)
}

/**
 * Index a raw queue: valid tickets (status defaulted to pending), invalid ones (+reason), and the ids
 * of tickets on a dependsOn cycle.
 */
export function analyzeQueue(raw) {
  const byId = new Map()
  const invalid = []
  raw.forEach((t, index) => {
    const reason = validateTicket(t)
    if (reason) return invalid.push({ id: t?.id ?? `#${index}`, reason })
    if (byId.has(t.id)) return invalid.push({ id: t.id, reason: 'duplicate id' })
    byId.set(t.id, { ...t, status: t.status ?? 'pending', index })
  })
  const cycles = new Set()
  const color = new Map()
  const stack = []
  const visit = (id) => {
    color.set(id, 1)
    stack.push(id)
    for (const d of byId.get(id).dependsOn ?? []) {
      if (!byId.has(d)) continue
      if (color.get(d) === 1) for (const c of stack.slice(stack.indexOf(d))) cycles.add(c)
      else if (!color.get(d)) visit(d)
    }
    stack.pop()
    color.set(id, 2)
  }
  for (const id of byId.keys()) if (!color.get(id)) visit(id)
  return { byId, invalid, cycles }
}

/** Why a pending ticket can never start right now regardless of slots/leases (null = deps satisfied). */
export function dependencyBlock(ticket, byId, cycles) {
  if (cycles.has(ticket.id)) return { kind: 'blocked', reason: 'dependency_cycle' }
  let waiting = null
  for (const d of ticket.dependsOn ?? []) {
    const dep = byId.get(d)
    if (!dep) return { kind: 'blocked', reason: `dependency_unknown:${d}` }
    if (dep.status === 'failed' || dep.status === 'handoff') return { kind: 'blocked', reason: `dependency_${dep.status}:${d}` }
    if (dep.status !== 'done' && !waiting) waiting = { kind: 'waiting', reason: `dependency_pending:${d}` }
  }
  return waiting
}

function repoKey(ticket, defaultRepo) {
  return resolve(expandHome(ticket.repo ?? defaultRepo))
}

/** Conflict description between two tickets (same repo + overlapping lease, or same branch), or null. */
export function ticketConflict(a, b, defaultRepo) {
  if (a.branch === b.branch) return `branch:${a.branch}`
  if (repoKey(a, defaultRepo) !== repoKey(b, defaultRepo)) return null
  const pair = leasesOverlap(a.lease, b.lease)
  return pair ? `lease:${pair[0]}~${pair[1]}` : null
}

/**
 * Pure scheduling step. Returns `{ start, waiting, blocked }`: tickets to start now (priority DESC, then
 * queue order; a lease-blocked ticket never holds back a disjoint later one), and the reason every other
 * pending ticket is not starting.
 */
export function pickEligible(analysis, { maxParallel, defaultRepo, canRun = () => true }) {
  const { byId, cycles } = analysis
  const active = [...byId.values()].filter((t) => t.status === 'running')
  const pending = [...byId.values()].filter((t) => t.status === 'pending').sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0) || a.index - b.index)
  const start = []
  const waiting = []
  const blocked = []
  for (const t of pending) {
    const dep = dependencyBlock(t, byId, cycles)
    if (dep) {
      ;(dep.kind === 'blocked' ? blocked : waiting).push({ id: t.id, reason: dep.reason })
      continue
    }
    const runnable = canRun(t)
    if (runnable !== true) {
      blocked.push({ id: t.id, reason: runnable })
      continue
    }
    let conflict = null
    for (const other of [...active, ...start]) {
      const c = ticketConflict(t, other, defaultRepo)
      if (c) {
        conflict = `${c} (held by ${other.id})`
        break
      }
    }
    if (conflict) waiting.push({ id: t.id, reason: conflict })
    else if (active.length + start.length >= maxParallel) waiting.push({ id: t.id, reason: 'no_free_slot' })
    else start.push(t)
  }
  return { start, waiting, blocked }
}

export function defaultWorktree(ticket, opts) {
  if (ticket.worktree) return resolve(expandHome(ticket.worktree))
  const slug = ticket.branch.replace(/^agents\//, '').replace(/[^A-Za-z0-9._-]+/g, '-')
  return join(opts.worktreeRoot, `wt-${slug}`)
}

/** The worker spawn (bash -c <script>, env carries every ticket value; nothing is interpolated). */
export function buildWorkerSpawn(ticket, opts, env = process.env) {
  const repo = repoKey(ticket, opts.repo)
  const worktree = defaultWorktree(ticket, opts)
  const promptFile = isAbsolute(expandHome(ticket.promptFile)) ? expandHome(ticket.promptFile) : resolve(dirname(opts.queue), ticket.promptFile)
  const remote = ticket.host === 'remote'
  const script = remote
    ? opts.remoteWorkerCmd
    : opts.workerCmd ??
      'set -e\nbash "$SWARM_WT_NEW" --reuse "$SWARM_TICKET_BRANCH" "$SWARM_TICKET_WORKTREE" "$SWARM_BASE" >&2\n' +
        'exec node "$SWARM_DISPATCH" --tier standard --worktree "$SWARM_TICKET_WORKTREE" --prompt-file "$SWARM_TICKET_PROMPT_FILE" --auto-fallback "$SWARM_AUTO_FALLBACK"'
  return {
    cmd: 'bash',
    args: ['-c', script],
    cwd: repo,
    worktree,
    promptFile,
    env: {
      ...env,
      SWARM_TICKET_ID: ticket.id,
      SWARM_TICKET_BRANCH: ticket.branch,
      SWARM_TICKET_PROMPT_FILE: promptFile,
      SWARM_TICKET_WORKTREE: worktree,
      SWARM_TICKET_REPO: repo,
      SWARM_TICKET_IS_KERNEL: ticket.isKernel ? '1' : '0',
      SWARM_AUTO_FALLBACK: opts.autoFallback,
      SWARM_BASE: opts.base,
      SWARM_WT_NEW: join(SCRIPT_DIR, 'wt-new.sh'),
      SWARM_DISPATCH: join(SCRIPT_DIR, 'dispatch-worker.mjs'),
    },
  }
}

const shQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`

/** Shell command for --on-merged-enqueue: `{branch}` substituted (quoted) or the quoted branch appended. */
export function enqueueCommand(cmd, branch) {
  return cmd.includes('{branch}') ? cmd.split('{branch}').join(shQuote(branch)) : `${cmd} ${shQuote(branch)}`
}

function canRunFor(opts) {
  return (t) => (t.host === 'remote' && !opts.remoteWorkerCmd ? 'no_remote_runner (pass --remote-worker-cmd)' : true)
}

/** --dry-run: the plan (start now, simulated refill order, waiting/blocked reasons) + lease graph. */
export function planQueue(raw, opts, env = process.env) {
  const analysis = analyzeQueue(raw)
  const tickets = [...analysis.byId.values()]
  const step = pickEligible(analysis, { maxParallel: opts.maxParallel, defaultRepo: opts.repo, canRun: canRunFor(opts) })
  // Simulate: every running ticket completes, then the next eligible set starts (an order, not a timeline).
  const sim = { ...analysis, byId: new Map(tickets.map((t) => [t.id, { ...t }])) }
  const simulatedWaves = []
  for (let guard = 0; guard <= 2 * tickets.length + 1; guard++) {
    const { start } = pickEligible(sim, { maxParallel: opts.maxParallel, defaultRepo: opts.repo, canRun: canRunFor(opts) })
    if (start.length) simulatedWaves.push(start.map((t) => t.id))
    else if (![...sim.byId.values()].some((t) => t.status === 'running')) break
    for (const t of sim.byId.values()) if (t.status === 'running') t.status = 'done'
    for (const t of start) sim.byId.get(t.id).status = 'running'
  }
  const conflicts = []
  for (let i = 0; i < tickets.length; i++) {
    for (let j = i + 1; j < tickets.length; j++) {
      const c = ticketConflict(tickets[i], tickets[j], opts.repo)
      if (c) conflicts.push({ a: tickets[i].id, b: tickets[j].id, conflict: c })
    }
  }
  return {
    mode: 'dry-run',
    queue: opts.queue,
    maxParallel: opts.maxParallel,
    autoFallback: opts.autoFallback,
    onMergedEnqueue: opts.onMergedEnqueue ?? null,
    startNow: step.start.map((t) => t.id),
    simulatedWaves,
    waiting: step.waiting,
    blocked: step.blocked,
    invalid: analysis.invalid,
    leaseGraph: {
      nodes: tickets.map((t) => ({
        id: t.id,
        branch: t.branch,
        repo: repoKey(t, opts.repo),
        lease: t.lease,
        dependsOn: t.dependsOn ?? [],
        priority: t.priority ?? 0,
        status: t.status,
        isKernel: Boolean(t.isKernel),
        host: t.host ?? 'local',
      })),
      dependencies: tickets.flatMap((t) => (t.dependsOn ?? []).map((d) => ({ from: d, to: t.id }))),
      conflicts,
    },
    commands: tickets
      .filter((t) => t.status === 'pending')
      .map((t) => {
        const s = buildWorkerSpawn(t, opts, env)
        return { id: t.id, worktree: s.worktree, promptFile: s.promptFile, promptFileExists: existsSync(s.promptFile), cwd: s.cwd, enqueueOnSuccess: Boolean(opts.onMergedEnqueue && !t.isKernel) }
      }),
  }
}

// ---------- runtime ----------

function resolveLogDir(opts, env) {
  if (opts.logDir) return opts.logDir
  const state = env.KOVO_STATE_DIR ? expandHome(env.KOVO_STATE_DIR) : join(homedir(), '.config', 'kovo')
  return join(state, 'swarm-logs')
}

function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

/** Single-scheduler lock `<queue>.lock` (pid). A dead holder is taken over. */
function acquireLock(queuePath) {
  const lockPath = `${queuePath}.lock`
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(lockPath, 'wx')
      writeFileSync(fd, String(process.pid))
      closeSync(fd)
      return () => {
        try {
          if (readFileSync(lockPath, 'utf8').trim() === String(process.pid)) unlinkSync(lockPath)
        } catch {
          // lock already gone: nothing to release
        }
      }
    } catch (err) {
      if (err?.code !== 'EEXIST') throw new SwarmUsageError(`cannot create lock ${lockPath}: ${err?.code ?? err?.message}`)
      const holder = Number(readFileSync(lockPath, 'utf8').trim())
      if (Number.isInteger(holder) && holder > 0 && pidAlive(holder)) throw new SwarmUsageError(`queue ${queuePath} is locked by live scheduler pid ${holder}`)
      unlinkSync(lockPath)
    }
  }
  throw new SwarmUsageError(`cannot acquire lock ${lockPath}`)
}

function fmtDur(ms) {
  const s = Math.round(ms / 1000)
  return s >= 60 ? `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s` : `${s}s`
}

/** Exit code of a drained --once run (see USAGE). */
export function drainExitCode(finished, blockedCount) {
  if (finished.some((f) => f.status === 'failed')) return FAILED_EXIT_CODE
  if (finished.some((f) => f.status === 'handoff')) return HANDOFF_EXIT_CODE
  return blockedCount > 0 ? BLOCKED_EXIT_CODE : 0
}

/**
 * Run the scheduler (`once` or `daemon`). Resolves `{ exitCode, finished, blocked }` when drained /
 * stopped. deps: env, stdout, stderr, signalTarget (EventEmitter for SIGINT/SIGTERM), now.
 */
export function runScheduler(opts, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const signalTarget = deps.signalTarget ?? process
  const now = deps.now ?? Date.now
  const log = (line) => stderr.write(`[swarm] ${line}\n`)

  let raw = readQueue(opts.queue)
  const release = acquireLock(opts.queue)
  const logDir = resolveLogDir(opts, env)
  mkdirSync(logDir, { recursive: true })

  const children = new Map() // id -> { child, ticket, startedAt, log }
  const finished = []
  const hooks = new Set()
  let stopping = false
  let killed = false
  let settled = false
  let resolveRun
  const done = new Promise((r) => (resolveRun = r))

  /** Fresh read -> patch one ticket by id -> atomic write. Survives concurrent appends by operators. */
  const commit = (id, patch) => {
    try {
      raw = readQueue(opts.queue)
    } catch (err) {
      log(`WARN queue reread failed (${err.message}); writing in-memory state`)
    }
    const t = raw.find((x) => x && x.id === id)
    if (!t) return log(`WARN ticket ${id} vanished from the queue; status ${patch.status} not persisted`)
    Object.assign(t, patch)
    writeQueueAtomic(opts.queue, raw)
  }

  // Crash recovery: we hold the lock, so any `running` ticket we do not own is stale.
  for (const t of raw) {
    if (t && t.status === 'running' && typeof t.id === 'string') {
      log(`RECLAIM id=${t.id} (stale running from a dead scheduler -> pending; worktree is reused)`)
      commit(t.id, { status: 'pending' })
    }
  }

  const analysis = () => {
    const a = analyzeQueue(raw)
    for (const id of children.keys()) {
      const t = a.byId.get(id)
      if (t) t.status = 'running' // an operator edit never un-runs a live worker
    }
    return a
  }

  const runHook = (ticket) => {
    const cmd = enqueueCommand(opts.onMergedEnqueue, ticket.branch)
    let hook
    try {
      hook = spawn('sh', ['-c', cmd], { cwd: repoKey(ticket, opts.repo), env: { ...env, SWARM_TICKET_ID: ticket.id, SWARM_TICKET_BRANCH: ticket.branch }, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      return log(`ENQUEUE_FAILED id=${ticket.id} spawn ${err?.code ?? err?.message}`)
    }
    hooks.add(hook)
    hook.stdout.on('data', (d) => stderr.write(d))
    hook.stderr.on('data', (d) => stderr.write(d))
    hook.on('error', (err) => log(`ENQUEUE_FAILED id=${ticket.id} ${err?.code ?? err?.message}`))
    hook.on('close', (code) => {
      hooks.delete(hook)
      log(`${code === 0 ? 'ENQUEUED' : 'ENQUEUE_FAILED'} id=${ticket.id} branch=${ticket.branch} exit=${code}`)
      maybeSettle()
    })
  }

  const finish = (id, exit) => {
    const entry = children.get(id)
    if (!entry) return
    children.delete(id)
    const status = exit === 0 ? 'done' : exit === HANDOFF_EXIT_CODE ? 'handoff' : 'failed'
    const endedAt = now()
    if (killed) {
      commit(id, { status: 'pending', exitCode: exit, endedAt: new Date(endedAt).toISOString() })
      log(`KILLED id=${id} -> pending`)
    } else {
      commit(id, { status, exitCode: exit, endedAt: new Date(endedAt).toISOString() })
      finished.push({ id, branch: entry.ticket.branch, status, exit, durMs: endedAt - entry.startedAt, log: entry.log })
      log(`DONE id=${id} status=${status} exit=${exit} dur=${fmtDur(endedAt - entry.startedAt)} log=${entry.log}`)
      if (exit === 0 && entry.ticket.isKernel) log(`KERNEL_REVIEW_REQUIRED id=${id} branch=${entry.ticket.branch} (no auto-enqueue; independent kernel review lane)`)
      else if (exit === 0 && opts.onMergedEnqueue) runHook(entry.ticket)
    }
    schedule() // instant refill: synchronous, in the same tick as the exit event
  }

  const start = (ticket) => {
    const spec = buildWorkerSpawn(ticket, opts, env)
    const stamp = new Date(now()).toISOString().replace(/[:.]/g, '-')
    const logPath = join(logDir, `${ticket.id}-${stamp}-${process.pid}.log`)
    const startedAt = now()
    commit(ticket.id, { status: 'running', startedAt: new Date(startedAt).toISOString(), log: logPath })
    const entry = { ticket, startedAt, log: logPath, child: null }
    children.set(ticket.id, entry)
    let fd
    try {
      fd = openSync(logPath, 'a')
      entry.child = spawn(spec.cmd, spec.args, { cwd: spec.cwd, env: spec.env, detached: true, stdio: ['ignore', fd, fd] })
    } catch (err) {
      log(`SPAWN_FAILED id=${ticket.id} ${err?.code ?? err?.message}`)
      if (fd !== undefined) closeSync(fd)
      queueMicrotask(() => finish(ticket.id, 127))
      return
    }
    closeSync(fd)
    entry.child.on('error', (err) => {
      log(`SPAWN_FAILED id=${ticket.id} ${err?.code ?? err?.message}`)
      finish(ticket.id, 127)
    })
    entry.child.on('exit', (code, signal) => finish(ticket.id, code ?? 128 + (osConstants.signals[signal] ?? 15)))
    log(`START id=${ticket.id} branch=${ticket.branch} prio=${ticket.priority ?? 0} active=${children.size}/${opts.maxParallel} log=${logPath}`)
  }

  let lastBlocked = []
  function schedule() {
    if (settled) return
    if (!stopping) {
      const step = pickEligible(analysis(), { maxParallel: opts.maxParallel, defaultRepo: opts.repo, canRun: canRunFor(opts) })
      for (const t of step.start) start(t)
      lastBlocked = step.blocked
    }
    maybeSettle()
  }

  let watcher = null
  let poller = null
  let lastMtime = 0
  const reload = () => {
    if (settled || stopping) return
    try {
      const m = statSync(opts.queue).mtimeMs
      if (m === lastMtime) return
      lastMtime = m
      raw = readQueue(opts.queue)
    } catch (err) {
      return log(`WARN queue reload failed: ${err.message}`)
    }
    schedule()
  }

  let hookDrainTimer = null
  function maybeSettle() {
    if (settled || children.size > 0) return
    if (opts.mode === 'daemon' && !stopping) return
    if (hooks.size > 0) {
      // Bounded wait for --on-merged-enqueue hooks still running at drain time.
      hookDrainTimer ??= setTimeout(() => {
        for (const h of hooks) h.kill('SIGTERM')
        hooks.clear()
        maybeSettle()
      }, HOOK_DRAIN_MS)
      return
    }
    settled = true
    if (hookDrainTimer) clearTimeout(hookDrainTimer)
    watcher?.close()
    if (poller) clearInterval(poller)
    signalTarget.off('SIGINT', onSignal)
    signalTarget.off('SIGTERM', onSignal)
    release()
    const final = analyzeQueue(raw)
    const pendingLeft = [...final.byId.values()].filter((t) => t.status === 'pending').length
    const blocked = stopping ? [] : lastBlocked
    const exitCode = drainExitCode(finished, stopping ? 0 : pendingLeft)
    const summary = { exitCode, finished, blocked, pendingLeft, invalid: final.invalid }
    if (opts.json) stdout.write(`${JSON.stringify(summary)}\n`)
    else {
      stdout.write(`swarm-scheduler: ${finished.length} finished, ${pendingLeft} pending left, exit=${exitCode}\n`)
      for (const f of finished) stdout.write(`  ${f.id.padEnd(32)} ${f.status.padEnd(8)} exit=${String(f.exit).padEnd(4)} ${fmtDur(f.durMs).padEnd(7)} ${f.log}\n`)
      for (const b of blocked) stdout.write(`  ${b.id.padEnd(32)} blocked  ${b.reason}\n`)
      for (const i of final.invalid) stdout.write(`  ${String(i.id).padEnd(32)} invalid  ${i.reason}\n`)
    }
    resolveRun(summary)
  }

  function onSignal(sig) {
    if (!stopping) {
      stopping = true
      log(`${sig}: no new starts; waiting for ${children.size} running worker(s) (signal again to kill them)`)
      return maybeSettle()
    }
    if (killed) return
    killed = true
    log(`${sig}: killing ${children.size} worker process group(s); their tickets return to pending`)
    for (const { child } of children.values()) {
      if (!child?.pid) continue
      try {
        process.kill(-child.pid, 'SIGTERM')
      } catch {
        // group already gone
      }
      setTimeout(() => {
        try {
          process.kill(-child.pid, 'SIGKILL')
        } catch {
          // group already gone
        }
      }, deps.killGraceMs ?? KILL_GRACE_MS).unref()
    }
  }
  signalTarget.on('SIGINT', onSignal)
  signalTarget.on('SIGTERM', onSignal)

  if (opts.mode === 'daemon') {
    lastMtime = statSync(opts.queue).mtimeMs
    try {
      let t = null
      watcher = watch(dirname(opts.queue), (_ev, name) => {
        if (name && name !== basename(opts.queue)) return
        clearTimeout(t)
        t = setTimeout(reload, 50)
      })
    } catch (err) {
      log(`WARN fs.watch unavailable (${err?.code ?? err?.message}); polling every ${opts.pollMs}ms`)
    }
    poller = setInterval(reload, opts.pollMs)
    log(`DAEMON queue=${opts.queue} max-parallel=${opts.maxParallel}`)
  }
  schedule()
  return done
}

async function main() {
  let opts
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`swarm-scheduler: ${err.message}\n\n${USAGE}`)
    return USAGE_EXIT_CODE
  }
  if (opts.help) {
    process.stdout.write(USAGE)
    return 0
  }
  try {
    if (opts.mode === 'dry-run') {
      process.stdout.write(`${JSON.stringify(planQueue(readQueue(opts.queue), opts), null, 2)}\n`)
      return 0
    }
    return (await runScheduler(opts)).exitCode
  } catch (err) {
    if (!(err instanceof SwarmUsageError)) throw err
    process.stderr.write(`swarm-scheduler: ${err.message}\n`)
    return USAGE_EXIT_CODE
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = await main()
}
