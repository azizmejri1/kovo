#!/usr/bin/env node
/**
 * race-workers: Speculative Best-of-N worker racer (`--race N`).
 *
 * Runs the SAME task (or N prompt variants) through N isolated implementation workers in parallel,
 * scores every cleanly finished contestant with one objective `--score-cmd`, and keeps only the
 * highest-scoring 0-FP winner:
 *
 *  1. Creates N git worktrees `<worktree-root>/wt-race-<slug>-<i>` on branches `agents/race-<slug>-<i>`
 *     from the current `HEAD` (via `scripts/wt-new.sh` when the repo has it, so node_modules symlinks
 *     and the incremental tsc cache are seeded; plain `git worktree add -b` otherwise). Every target
 *     worktree dir / branch is checked up front — an existing one fails fast and nothing is clobbered.
 *  2. Launches all N workers concurrently. Default worker: `node scripts/dispatch-worker.mjs --tier
 *     standard --auto-fallback opencode --worktree <wt> --prompt-file <p>`; `--worker-cmd '<sh>'`
 *     replaces it (deterministic tests, other agents). Contestant i gets prompt file
 *     `promptFiles[(i-1) % promptFiles.length]`.
 *  3. A contestant qualifies for scoring only if its worker exited 0, it produced >= 1 new commit on
 *     its branch, and its worktree is clean (the branch must hold exactly what gets scored).
 *  4. `--score-cmd '<sh>'` runs inside each qualifying worktree. Its LAST non-empty stdout line must be
 *     `SCORE=<number>` (optionally ` FP=<n>`) or a JSON object `{"score":<number>,"fp":<n>}` (absent fp
 *     = 0; a non-numeric fp is unparseable). Non-zero exit, unparseable output, or fp > 0 disqualifies.
 *  5. Winner = highest score among 0-FP scored contestants (ties: faster worker, then lower index).
 *     Every other worktree is removed (`git worktree remove --force`) and its branch deleted
 *     (`git branch -D`). The winner's branch + worktree are preserved; `--keep-winner-branch` keeps
 *     ONLY the winner's branch (its worktree is released). With no winner, all contestants are removed.
 *  6. Prints a one-line structured scoreboard `RACE_WINNER {...}` (secret-free: no prompts, no raw
 *     worker output — per-contestant log paths live outside the repo).
 *
 * Worker and score commands run via `sh -c` with env: RACE_SLUG, RACE_INDEX, RACE_N, RACE_BRANCH,
 * RACE_WORKTREE, RACE_PROMPT_FILE, RACE_BASE_SHA, RACE_LOG_DIR (git location vars such as GIT_DIR are
 * stripped so children always act on their own worktree).
 *
 * Zero dependencies. Pure helpers and `runRace(opts, deps)` are exported for hermetic tests; the CLI
 * only runs when executed directly.
 *
 * Exit codes: 0 winner selected (or --dry-run / --help), 1 no qualifying contestant or a setup
 * failure, 2 usage error, 130 interrupted.
 */

import { spawn, spawnSync } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, openSync, statSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const USAGE_EXIT_CODE = 2
export const NO_WINNER_EXIT_CODE = 1
export const INTERRUPTED_EXIT_CODE = 130
export const TIMEOUT_EXIT_CODE = 124
export const DEFAULT_RACE = 3
export const MIN_RACE = 2
export const MAX_RACE = 8
export const MAX_TIMEOUT_SEC = 7 * 24 * 3600
export const KILL_GRACE_MS = 3000
export const DEFAULT_WORKTREE_ROOT = '/tmp'
export const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/
const SCORE_LINE_RE = /^SCORE=(-?\d+(?:\.\d+)?)(?:\s+FP=(\d+))?$/
/** Git location vars that would redirect `git` away from each contestant's own worktree. */
const GIT_LOCATION_VARS = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_OBJECT_DIRECTORY', 'GIT_PREFIX']

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
export const DISPATCH_WORKER_SCRIPT = join(SCRIPT_DIR, 'dispatch-worker.mjs')

export const USAGE = `Usage: node scripts/race-workers.mjs --name <slug> --prompt-file <p1> [--prompt-file <p2> ...]
         [--race <N>] --score-cmd "<cmd>" [--keep-winner-branch] [--dry-run]

Speculative Best-of-N racer: N isolated worktrees from HEAD, N parallel workers, one objective score,
keep the highest-scoring 0-FP winner, remove every loser worktree + branch.

Options:
  --name <slug>             Race slug ([a-z0-9-], <= 48 chars). Worktrees <root>/wt-race-<slug>-<i>,
                            branches agents/race-<slug>-<i>.
  --prompt-file <path>      Task prompt file (repeatable). Contestant i uses prompt (i-1) % count.
  --race <N>                Contestants (${MIN_RACE}..${MAX_RACE}; default: number of prompt files when > 1, else ${DEFAULT_RACE}).
  --score-cmd <sh>          Run in each clean finished worktree; last stdout line SCORE=<n> [FP=<n>] or
                            {"score":<n>,"fp":<n>}. Non-zero exit, unparseable output or fp > 0 disqualifies.
  --keep-winner-branch      Keep only the winner's branch; also release its worktree (default keeps both).
  --worker-cmd <sh>         Replace the default worker
                            (node scripts/dispatch-worker.mjs --tier standard --auto-fallback opencode).
  --worker-timeout-sec <n>  Kill a wedged worker's process group after n seconds (-> exit ${TIMEOUT_EXIT_CODE}).
  --score-timeout-sec <n>   Same for --score-cmd.
  --repo <dir>              Repository to race in (default: cwd).
  --worktree-root <dir>     Parent dir of the race worktrees (default: $KOVO_RACE_WORKTREE_ROOT or ${DEFAULT_WORKTREE_ROOT}).
  --log-dir <dir>           Per-contestant worker/score logs (default: $KOVO_RACE_LOG_DIR or
                            $TMPDIR/kovo-race-logs/<slug>-<timestamp>; keep it outside the repo).
  --dry-run                 Print the race plan (RACE_PLAN {...}); create nothing, spawn nothing.
  -h, --help                Show this help.

Output: progress on stderr; the final stdout line is RACE_WINNER {json scoreboard}.
Exit codes: 0 winner, 1 no qualifying contestant / setup failure, 2 usage error, 130 interrupted.
`

export class RaceUsageError extends Error {}

const VALUE_FLAGS = new Map([
  ['--name', 'name'],
  ['--race', 'race'],
  ['--score-cmd', 'scoreCmd'],
  ['--worker-cmd', 'workerCmd'],
  ['--worker-timeout-sec', 'workerTimeoutSec'],
  ['--score-timeout-sec', 'scoreTimeoutSec'],
  ['--repo', 'repo'],
  ['--worktree-root', 'worktreeRoot'],
  ['--log-dir', 'logDir'],
])

function parsePositiveInt(flag, raw, max) {
  if (!/^\d+$/.test(raw)) throw new RaceUsageError(`${flag} must be a positive integer (got ${JSON.stringify(raw)})`)
  const n = Number(raw)
  if (n < 1 || n > max) throw new RaceUsageError(`${flag} must be in 1..${max} (got ${n})`)
  return n
}

/**
 * Parse CLI argv (without node + script). Pure apart from `exists` (prompt-file presence check).
 * @returns {{ name?: string, promptFiles: string[], race: number, scoreCmd?: string, workerCmd?: string,
 *   workerTimeoutSec?: number, scoreTimeoutSec?: number, repo?: string, worktreeRoot?: string,
 *   logDir?: string, keepWinnerBranch: boolean, dryRun: boolean, help: boolean }}
 */
export function parseArgs(argv, { exists = existsSync, cwd = process.cwd() } = {}) {
  const raw = { promptFiles: [], keepWinnerBranch: false, dryRun: false, help: false }
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i]
    let inline
    if (arg.startsWith('--') && arg.includes('=')) {
      inline = arg.slice(arg.indexOf('=') + 1)
      arg = arg.slice(0, arg.indexOf('='))
    }
    if (arg === '-h' || arg === '--help') { raw.help = true; continue }
    if (arg === '--dry-run' || arg === '--keep-winner-branch') {
      if (inline !== undefined) throw new RaceUsageError(`${arg} takes no value`)
      raw[arg === '--dry-run' ? 'dryRun' : 'keepWinnerBranch'] = true
      continue
    }
    if (arg !== '--prompt-file' && !VALUE_FLAGS.has(arg)) throw new RaceUsageError(`unknown argument ${JSON.stringify(arg)}`)
    const value = inline ?? argv[++i]
    if (value === undefined || value === '') throw new RaceUsageError(`${arg} requires a value`)
    if (arg === '--prompt-file') { raw.promptFiles.push(resolve(cwd, value)); continue }
    const key = VALUE_FLAGS.get(arg)
    if (raw[key] !== undefined) throw new RaceUsageError(`${arg} given twice`)
    raw[key] = value
  }
  if (raw.help) return { ...raw, race: DEFAULT_RACE }

  if (!raw.name) throw new RaceUsageError('--name <slug> is required')
  if (!SLUG_RE.test(raw.name)) throw new RaceUsageError(`--name must match ${SLUG_RE} (got ${JSON.stringify(raw.name)})`)
  if (raw.promptFiles.length === 0) throw new RaceUsageError('at least one --prompt-file is required')
  for (const p of raw.promptFiles) if (!exists(p)) throw new RaceUsageError(`--prompt-file not found: ${p}`)
  if (!raw.scoreCmd || !raw.scoreCmd.trim()) throw new RaceUsageError('--score-cmd "<cmd>" is required')
  if (raw.workerCmd !== undefined && !raw.workerCmd.trim()) throw new RaceUsageError('--worker-cmd must not be blank')

  const race = raw.race === undefined
    ? (raw.promptFiles.length > 1 ? raw.promptFiles.length : DEFAULT_RACE)
    : parsePositiveInt('--race', raw.race, MAX_RACE)
  if (race < MIN_RACE || race > MAX_RACE) throw new RaceUsageError(`--race must be in ${MIN_RACE}..${MAX_RACE} (got ${race})`)
  if (race < raw.promptFiles.length) {
    throw new RaceUsageError(`--race ${race} < ${raw.promptFiles.length} prompt files (some prompts would never run)`)
  }
  const out = { ...raw, race }
  for (const k of ['workerTimeoutSec', 'scoreTimeoutSec']) {
    if (raw[k] !== undefined) out[k] = parsePositiveInt(k === 'workerTimeoutSec' ? '--worker-timeout-sec' : '--score-timeout-sec', raw[k], MAX_TIMEOUT_SEC)
  }
  for (const k of ['repo', 'worktreeRoot', 'logDir']) if (raw[k] !== undefined) out[k] = resolve(cwd, raw[k])
  return out
}

/**
 * Parse a score from score-cmd stdout: the LAST non-empty line must be `SCORE=<n>[ FP=<n>]` or a JSON
 * object with a finite numeric `score` (and optional non-negative integer `fp`, default 0).
 * @returns {{ ok: true, score: number, fp: number } | { ok: false, reason: string }}
 */
export function parseScore(stdout) {
  const lines = String(stdout ?? '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
  const last = lines.at(-1)
  if (last === undefined) return { ok: false, reason: 'score-empty-output' }
  const m = SCORE_LINE_RE.exec(last)
  if (m) return { ok: true, score: Number(m[1]), fp: m[2] === undefined ? 0 : Number(m[2]) }
  if (last.startsWith('{')) {
    let obj
    try {
      obj = JSON.parse(last)
    } catch {
      return { ok: false, reason: 'score-unparseable' }
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { ok: false, reason: 'score-unparseable' }
    if (typeof obj.score !== 'number' || !Number.isFinite(obj.score)) return { ok: false, reason: 'score-unparseable' }
    if (obj.fp === undefined) return { ok: true, score: obj.score, fp: 0 }
    if (typeof obj.fp !== 'number' || !Number.isInteger(obj.fp) || obj.fp < 0) return { ok: false, reason: 'fp-unparseable' }
    return { ok: true, score: obj.score, fp: obj.fp }
  }
  return { ok: false, reason: 'score-unparseable' }
}

/**
 * Pick the winner among contestants with `status === 'scored'` and `fp === 0`: highest score, then the
 * faster worker, then the lower index. Returns the winning contestant or null.
 */
export function pickWinner(contestants) {
  const eligible = contestants.filter((c) => c.status === 'scored' && c.fp === 0 && Number.isFinite(c.score))
  eligible.sort((a, b) => b.score - a.score || (a.workerMs ?? Infinity) - (b.workerMs ?? Infinity) || a.index - b.index)
  return eligible[0] ?? null
}

export function contestantPaths(name, index, worktreeRoot) {
  return { branch: `agents/race-${name}-${index}`, worktree: join(worktreeRoot, `wt-race-${name}-${index}`) }
}

/** Child env: inherited env minus git location vars, plus the RACE_* contract. */
export function contestantEnv(baseEnv, vars) {
  const env = { ...baseEnv }
  for (const k of GIT_LOCATION_VARS) delete env[k]
  return { ...env, ...vars }
}

/** Default worker invocation (dispatch-worker standard tier + opencode auto-fallback) or `sh -c <cmd>`. */
export function workerInvocation(opts, c) {
  if (opts.workerCmd) return { command: 'sh', args: ['-c', opts.workerCmd] }
  return {
    command: process.execPath,
    args: [DISPATCH_WORKER_SCRIPT, '--tier', 'standard', '--auto-fallback', 'opencode', '--worktree', c.worktree, '--prompt-file', c.promptFile],
  }
}

export function resolveWorktreeRoot(opts, env = process.env) {
  return opts.worktreeRoot ?? (env.KOVO_RACE_WORKTREE_ROOT ? resolve(env.KOVO_RACE_WORKTREE_ROOT) : DEFAULT_WORKTREE_ROOT)
}

export function resolveLogDir(opts, env = process.env, now = new Date()) {
  if (opts.logDir) return opts.logDir
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')
  const base = env.KOVO_RACE_LOG_DIR ? resolve(env.KOVO_RACE_LOG_DIR) : join(tmpdir(), 'kovo-race-logs')
  return join(base, `${opts.name}-${stamp}-${process.pid}`)
}

function git(repo, args, env) {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
  return { ok: r.status === 0, out: (r.stdout ?? '').trim(), err: (r.stderr ?? '').trim() || (r.error ? String(r.error.message) : '') }
}

function isInside(child, parent) {
  const rel = child.startsWith(parent) ? child.slice(parent.length) : null
  return rel !== null && (rel === '' || rel.startsWith('/'))
}

/**
 * Build the race plan (no side effects beyond read-only git queries).
 * @returns {{ name: string, repo: string, baseSha: string, race: number, worktreeRoot: string, logDir: string,
 *   scoreCmd: string, keepWinnerBranch: boolean, contestants: Array<{ index: number, branch: string,
 *   worktree: string, promptFile: string, worker: { command: string, args: string[] } }> }}
 */
export function buildPlan(opts, { env = process.env, cwd = process.cwd(), now = new Date() } = {}) {
  const gitEnv = contestantEnv(env, {})
  const top = git(opts.repo ?? cwd, ['rev-parse', '--show-toplevel'], gitEnv)
  if (!top.ok) throw new RaceUsageError(`not a git repository: ${opts.repo ?? cwd}`)
  const repo = top.out
  const head = git(repo, ['rev-parse', 'HEAD'], gitEnv)
  if (!head.ok) throw new RaceUsageError(`cannot resolve HEAD in ${repo} (${head.err})`)
  const worktreeRoot = resolveWorktreeRoot(opts, env)
  const logDir = resolveLogDir(opts, env, now)
  if (isInside(resolve(logDir), repo)) throw new RaceUsageError(`--log-dir must live outside the repo (${logDir})`)
  const contestants = []
  for (let index = 1; index <= opts.race; index++) {
    const c = { index, ...contestantPaths(opts.name, index, worktreeRoot), promptFile: opts.promptFiles[(index - 1) % opts.promptFiles.length] }
    contestants.push({ ...c, worker: workerInvocation(opts, c) })
  }
  return {
    name: opts.name, repo, baseSha: head.out, race: opts.race, worktreeRoot, logDir,
    scoreCmd: opts.scoreCmd, keepWinnerBranch: opts.keepWinnerBranch, contestants,
  }
}

/** Every target worktree dir / branch must be free before anything is created (never clobber). */
export function findCollisions(plan, env = process.env) {
  const gitEnv = contestantEnv(env, {})
  const collisions = []
  for (const c of plan.contestants) {
    if (existsSync(c.worktree)) collisions.push(`worktree exists: ${c.worktree}`)
    if (git(plan.repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${c.branch}`], gitEnv).ok) collisions.push(`branch exists: ${c.branch}`)
  }
  return collisions
}

function createWorktree(plan, c, gitEnv) {
  const wtNew = join(plan.repo, 'scripts', 'wt-new.sh')
  if (existsSync(wtNew)) {
    const r = spawnSync('bash', [wtNew, c.branch, c.worktree, plan.baseSha], { cwd: plan.repo, encoding: 'utf8', env: gitEnv })
    return { ok: r.status === 0, err: (r.stderr ?? '').trim().split('\n').slice(-3).join(' | ') }
  }
  const r = git(plan.repo, ['worktree', 'add', '--quiet', '-b', c.branch, c.worktree, plan.baseSha], gitEnv)
  return { ok: r.ok, err: r.err }
}

/** Remove a contestant's worktree (unless keepWorktree) and branch (unless keepBranch). */
function removeContestant(plan, c, gitEnv, { keepBranch = false } = {}) {
  const errors = []
  if (existsSync(c.worktree)) {
    const r = git(plan.repo, ['worktree', 'remove', '--force', '--force', c.worktree], gitEnv)
    if (!r.ok) errors.push(`worktree remove: ${r.err}`)
  }
  git(plan.repo, ['worktree', 'prune'], gitEnv)
  if (!keepBranch && git(plan.repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${c.branch}`], gitEnv).ok) {
    const r = git(plan.repo, ['branch', '-D', c.branch], gitEnv)
    if (!r.ok) errors.push(`branch -D: ${r.err}`)
  }
  return errors
}

/**
 * Spawn `command args` in its own process group with stdout+stderr appended to `logPath`.
 * Resolves { exit, ms, stdout } (stdout captured only when `capture`). Timeout -> exit 124.
 */
function runLogged({ command, args, cwd, env, logPath, timeoutSec, capture = false, children }) {
  const started = Date.now()
  const fd = openSync(logPath, 'a')
  writeSync(fd, `$ ${[command, ...args].map((a) => JSON.stringify(a)).join(' ')}\n`)
  return new Promise((resolveRun) => {
    let stdout = ''
    let timedOut = false
    let settled = false
    const child = spawn(command, args, { cwd, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] })
    children.add(child)
    const write = (chunk) => { try { writeSync(fd, chunk) } catch { /* log write best-effort; never kills the race */ } }
    child.stdout.on('data', (chunk) => { if (capture) stdout += chunk; write(chunk) })
    child.stderr.on('data', write)
    let timer
    if (timeoutSec) {
      timer = setTimeout(() => {
        timedOut = true
        killGroup(child, 'SIGTERM')
        setTimeout(() => killGroup(child, 'SIGKILL'), KILL_GRACE_MS).unref()
      }, timeoutSec * 1000)
    }
    const finish = (exit) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      children.delete(child)
      write(`\n[race-workers] exit=${exit}${timedOut ? ' (timeout)' : ''}\n`)
      closeSync(fd)
      resolveRun({ exit, ms: Date.now() - started, stdout })
    }
    child.on('error', (e) => { write(`\n[race-workers] spawn error: ${e.message}\n`); finish(127) })
    child.on('close', (code, signal) => finish(timedOut ? TIMEOUT_EXIT_CODE : code ?? (signal ? 128 + (signalNumber(signal) ?? 1) : 1)))
  })
}

function signalNumber(signal) {
  return { SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 }[signal]
}

function killGroup(child, signal) {
  try {
    process.kill(-child.pid, signal)
  } catch {
    try { child.kill(signal) } catch { /* already gone */ }
  }
}

/**
 * Run a full race. Side effects: worktrees/branches in `plan.repo`, logs in `plan.logDir`.
 * @param {ReturnType<typeof parseArgs>} opts
 * @param {{ env?: NodeJS.ProcessEnv, cwd?: string, stdout?: { write(s: string): unknown },
 *   stderr?: { write(s: string): unknown }, signalTarget?: NodeJS.EventEmitter, now?: () => number }} deps
 * @returns {Promise<{ exitCode: number, scoreboard?: object, plan?: object }>}
 */
export async function runRace(opts, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const signalTarget = deps.signalTarget ?? process
  const log = (msg) => stderr.write(`[race-workers] ${msg}\n`)
  const disqualify = (c, reason) => {
    c.status = 'disqualified'
    c.reason = reason
    log(`contestant ${c.index}: disqualified (${reason}) log=${c.workerLog}`)
  }

  if (opts.help) { stdout.write(USAGE); return { exitCode: 0 } }
  const plan = buildPlan(opts, { env, cwd: deps.cwd })
  if (opts.dryRun) {
    stdout.write(`RACE_PLAN ${JSON.stringify(plan)}\n`)
    return { exitCode: 0, plan }
  }

  const collisions = findCollisions(plan, env)
  if (collisions.length) {
    log(`refusing to start (nothing created): ${collisions.join('; ')}`)
    return { exitCode: NO_WINNER_EXIT_CODE, plan }
  }
  mkdirSync(plan.logDir, { recursive: true })
  mkdirSync(plan.worktreeRoot, { recursive: true })
  const gitEnv = contestantEnv(env, {})
  const startedAt = Date.now()

  const contestants = plan.contestants.map((c) => ({
    index: c.index, branch: c.branch, worktree: c.worktree, promptFile: c.promptFile, worker: c.worker,
    workerLog: join(plan.logDir, `contestant-${c.index}.worker.log`),
    scoreLog: join(plan.logDir, `contestant-${c.index}.score.log`),
    status: 'pending', reason: null, workerExit: null, workerMs: null, scoreExit: null, score: null, fp: null, headSha: null,
  }))

  // 1. Worktrees (all-or-nothing).
  const created = []
  for (const c of contestants) {
    const r = createWorktree(plan, c, gitEnv)
    if (!r.ok) {
      log(`worktree setup failed for ${c.branch}: ${r.err}; removing ${created.length} created contestant(s)`)
      for (const done of [...created, c]) removeContestant(plan, done, gitEnv)
      return { exitCode: NO_WINNER_EXIT_CODE, plan }
    }
    created.push(c)
  }
  log(`race ${plan.name}: ${contestants.length} contestants from ${plan.baseSha.slice(0, 12)} (logs ${plan.logDir})`)

  // Interrupt: stop every child, keep worktrees for inspection, exit 130.
  const children = new Set()
  let interrupted = false
  const onSignal = (sig) => {
    if (interrupted) return
    interrupted = true
    log(`${sig}: stopping ${children.size} running child(ren); worktrees preserved for inspection`)
    for (const child of children) killGroup(child, 'SIGTERM')
  }
  signalTarget.on('SIGINT', onSignal)
  signalTarget.on('SIGTERM', onSignal)

  try {
    // 2. Workers in parallel; each contestant is scored the moment its own worker finishes.
    await Promise.all(contestants.map(async (c) => {
      const vars = {
        RACE_SLUG: plan.name, RACE_INDEX: String(c.index), RACE_N: String(contestants.length), RACE_BRANCH: c.branch,
        RACE_WORKTREE: c.worktree, RACE_PROMPT_FILE: c.promptFile, RACE_BASE_SHA: plan.baseSha, RACE_LOG_DIR: plan.logDir,
      }
      const childEnv = contestantEnv(env, vars)
      const w = await runLogged({ ...c.worker, cwd: c.worktree, env: childEnv, logPath: c.workerLog, timeoutSec: opts.workerTimeoutSec, children })
      c.workerExit = w.exit
      c.workerMs = w.ms
      if (interrupted) return disqualify(c, 'interrupted')
      if (w.exit !== 0) return disqualify(c, w.exit === TIMEOUT_EXIT_CODE ? 'worker-timeout' : `worker-exit-${w.exit}`)
      const head = git(c.worktree, ['rev-parse', 'HEAD'], gitEnv)
      c.headSha = head.ok ? head.out : null
      if (!head.ok || head.out === plan.baseSha) return disqualify(c, 'no-new-commit')
      const dirty = git(c.worktree, ['status', '--porcelain', '--untracked-files=all'], gitEnv)
      if (!dirty.ok || dirty.out !== '') return disqualify(c, 'dirty-worktree')

      const s = await runLogged({ command: 'sh', args: ['-c', plan.scoreCmd], cwd: c.worktree, env: childEnv, logPath: c.scoreLog, timeoutSec: opts.scoreTimeoutSec, capture: true, children })
      c.scoreExit = s.exit
      if (interrupted) return disqualify(c, 'interrupted')
      if (s.exit !== 0) return disqualify(c, s.exit === TIMEOUT_EXIT_CODE ? 'score-timeout' : `score-exit-${s.exit}`)
      const parsed = parseScore(s.stdout)
      if (!parsed.ok) return disqualify(c, parsed.reason)
      c.score = parsed.score
      c.fp = parsed.fp
      if (parsed.fp > 0) return disqualify(c, `fp-${parsed.fp}`)
      c.status = 'scored'
      log(`contestant ${c.index}: score=${c.score} fp=0 worker=${Math.round(c.workerMs / 1000)}s`)
    }))
  } finally {
    signalTarget.off('SIGINT', onSignal)
    signalTarget.off('SIGTERM', onSignal)
  }

  if (interrupted) {
    const board = scoreboard(plan, contestants, null, startedAt, { interrupted: true })
    stdout.write(`RACE_WINNER ${JSON.stringify(board)}\n`)
    return { exitCode: INTERRUPTED_EXIT_CODE, scoreboard: board, plan }
  }

  // 3. Winner + cleanup.
  const winner = pickWinner(contestants)
  for (const c of contestants) {
    if (c === winner) {
      c.status = 'winner'
      c.cleanupErrors = opts.keepWinnerBranch ? removeContestant(plan, c, gitEnv, { keepBranch: true }) : []
      c.worktreeKept = existsSync(c.worktree)
      c.branchKept = true
      continue
    }
    if (c.status === 'scored') { c.status = 'lost'; c.reason = winner ? `score ${c.score} < ${winner.score}` : null }
    c.cleanupErrors = removeContestant(plan, c, gitEnv)
    c.worktreeKept = existsSync(c.worktree)
    c.branchKept = git(plan.repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${c.branch}`], gitEnv).ok
  }

  const board = scoreboard(plan, contestants, winner, startedAt)
  stdout.write(`RACE_WINNER ${JSON.stringify(board)}\n`)
  const cleanupFailed = contestants.some((c) => c.cleanupErrors?.length)
  if (cleanupFailed) log('cleanup incomplete — see contestants[].cleanupErrors')
  return { exitCode: winner ? 0 : NO_WINNER_EXIT_CODE, scoreboard: board, plan }
}

function scoreboard(plan, contestants, winner, startedAt, extra = {}) {
  return {
    name: plan.name,
    baseSha: plan.baseSha,
    race: contestants.length,
    winner: winner
      ? {
          index: winner.index, branch: winner.branch, worktree: winner.worktreeKept ? winner.worktree : null,
          score: winner.score, fp: winner.fp, headSha: winner.headSha,
        }
      : null,
    contestants: contestants.map((c) => ({
      index: c.index, branch: c.branch, status: c.status, reason: c.reason, score: c.score, fp: c.fp,
      workerExit: c.workerExit, workerSec: c.workerMs === null ? null : Math.round(c.workerMs / 100) / 10,
      scoreExit: c.scoreExit, worktreeKept: c.worktreeKept ?? true, branchKept: c.branchKept ?? true,
      ...(c.cleanupErrors?.length ? { cleanupErrors: c.cleanupErrors } : {}),
      workerLog: c.workerLog, scoreLog: existsSync(c.scoreLog) && statSync(c.scoreLog).size > 0 ? c.scoreLog : null,
    })),
    logDir: plan.logDir,
    durSec: Math.round((Date.now() - startedAt) / 100) / 10,
    ...extra,
  }
}

export async function main(argv = process.argv.slice(2)) {
  let opts
  try {
    opts = parseArgs(argv)
    const { exitCode } = await runRace(opts)
    return exitCode
  } catch (e) {
    if (e instanceof RaceUsageError) {
      process.stderr.write(`race-workers: ${e.message}\n\n${USAGE}`)
      return USAGE_EXIT_CODE
    }
    throw e
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then((code) => { process.exitCode = code }, (e) => {
    process.stderr.write(`race-workers: ${e?.stack ?? e}\n`)
    process.exitCode = NO_WINNER_EXIT_CODE
  })
}
