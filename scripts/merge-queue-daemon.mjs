#!/usr/bin/env node
/**
 * Event-driven merge-train queue daemon + auto-rework classifier (VELOCITY c, stream V4).
 *
 * Drains clean + ahead `agents/*` branches into `main` strictly THROUGH `scripts/merge-stream.sh --train`
 * (never around it: `refs/notes/merge-gate`, `main-red.lock`, the verify.yml CI check, and the independent
 * kernel review lane all stay enforced by merge-stream.sh itself). Every drain pass is serialized by a
 * `flock` lockfile so two passes (daemon tick, manual `--once`, coordinator) can never collide.
 *
 * One pass:
 *   1. Acquire `${KOVO_GATE_STATE_DIR:-$HOME/.config/kovo}/merge-queue.lock` (non-blocking by default).
 *   2. `main-red.lock` present -> `BLOCKED_RED_LOCK`, exit 0, no merge attempted.
 *   3. Discover local `agents/*` branches (or `--branches`) ahead of base; skip `dirty` worktrees,
 *      `in_progress` worktrees (live `claude` / `dispatch-worker` process inside), and branches whose
 *      deterministic rework brief still matches their head SHA (`skipped_rework`; new commits re-arm them).
 *   4. Run `<merge-cmd> --train <eligible...> --remote-gate <mode>` and parse `TRAIN_MERGED=… TRAIN_FAILED=… TRAIN_CONFLICT=…
 *      TRAIN_SKIP_KERNEL=…`.
 *   5. Classify each failed / conflicted branch: `flake` (transient pattern, no deterministic check failed)
 *      -> retried ONCE in isolation via `<merge-cmd> <branch> --remote-gate <mode>`; `deterministic` -> structured rework brief
 *      `<state>/rework-briefs/<branch-slug>.{json,md}` (failing check, error lines, suggested fix commands).
 *   6. `--push` and something merged -> `git -c credential.helper='!gh auth git-credential' push origin <base>`.
 *      `--cleanup-worktrees` -> remove the worktree + local branch ONLY for branches that merged.
 *
 * Usage:
 *   node scripts/merge-queue-daemon.mjs --once [--push] [--cleanup-worktrees] [--json] [--branches b1,b2]
 *   node scripts/merge-queue-daemon.mjs --daemon [--interval 60] [--push] [--cleanup-worktrees] [--json]
 *   node scripts/merge-queue-daemon.mjs --status [--json]
 *   node scripts/merge-queue-daemon.mjs --drain|--watch [--interval 60] [--push] [--json]   (rolling train: every
 *     cycle sweeps ALL ready merge-train-queue.mjs tickets in ONE `merge-batch.mjs --from-queue --remote-gate auto`)
 *
 * Options:
 *   --base <ref>          Base branch (default: main)
 *   --repo <dir>          Repository to operate on (default: cwd)
 *   --merge-cmd <cmd>     Merge command prefix (default: `bash <scripts>/merge-stream.sh`; env
 *                         KOVO_MERGE_QUEUE_MERGE_CMD). Invoked as `<cmd> --train b1 b2 …` and `<cmd> <branch>`.
 *   --lock-wait <s>       Wait up to <s> seconds for the queue lock (default 0 = skip pass if busy)
 *   --retry-failed        Re-queue branches whose deterministic rework brief matches their head SHA
 *   --prefix <p>          Branch namespace to scan (default: agents/)
 *   --remote-gate <mode>  Merged-tree gate placement passed EXPLICITLY to every merge-stream invocation:
 *                         auto (default; leased pool-scheduler pick of the best headless node with a bounded
 *                         wait on transient capacity, local fallback) | local | <host>. Env default:
 *                         KOVO_MERGE_REMOTE_GATE. The rolling --drain/--watch cycle always runs
 *                         `merge-batch.mjs --remote-gate auto`.
 *
 * Exit codes (`--once`): 0 idle / all merged / BLOCKED_RED_LOCK / LOCK_BUSY; 1 a branch failed,
 * conflicted, train aborted, or push/cleanup failed; 2 usage error.
 */
import { spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  watch,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { acquireQueueLock, runRollingTrain } from './lib/merge-train-queue.mjs'
export { acquireQueueLock }

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const BRIEF_SCHEMA = 'kovo.merge-queue.rework-brief/v1'
const STATE_SCHEMA = 'kovo.merge-queue.state/v1'
const MAX_ERROR_LINES = 40
const MAX_LINE_CHARS = 300
const MAX_TRAIN_LOGS = 30

// --------------------------------------------------------------------------------------------
// CLI
// --------------------------------------------------------------------------------------------

const USAGE = `usage:
  merge-queue-daemon.mjs --once [--push] [--cleanup-worktrees] [--json] [--branches b1,b2]
  merge-queue-daemon.mjs --daemon [--interval 60] [--push] [--cleanup-worktrees] [--json]
  merge-queue-daemon.mjs --status [--json]
  merge-queue-daemon.mjs --drain|--watch [--interval 60] [--push] [--json]
options: --base <ref> --repo <dir> --merge-cmd <cmd> --lock-wait <s> --retry-failed --prefix <p>
         --remote-gate auto|local|<host> (default: auto, env KOVO_MERGE_REMOTE_GATE)`

export function parseArgs(argv) {
  const opts = {
    mode: '',
    push: false,
    cleanupWorktrees: false,
    json: false,
    branches: null,
    interval: 60,
    base: 'main',
    repo: process.cwd(),
    mergeCmd: process.env.KOVO_MERGE_QUEUE_MERGE_CMD || `bash ${shellQuote(join(SCRIPT_DIR, 'merge-stream.sh'))}`,
    lockWait: 0,
    retryFailed: false,
    prefix: 'agents/',
    remoteGate: process.env.KOVO_MERGE_REMOTE_GATE || 'auto',
    help: false,
  }
  const need = (i, flag) => {
    if (i + 1 >= argv.length) throw new UsageError(`${flag} requires a value`)
    return argv[i + 1]
  }
  const setMode = (m) => {
    if (opts.mode && opts.mode !== m) throw new UsageError(`--${opts.mode} and --${m} are mutually exclusive`)
    opts.mode = m
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    switch (a) {
      case '--once': setMode('once'); break
      case '--daemon': setMode('daemon'); break
      case '--status': setMode('status'); break
      case '--drain': setMode('drain'); break
      case '--watch': setMode('watch'); break
      case '--push': opts.push = true; break
      case '--cleanup-worktrees': opts.cleanupWorktrees = true; break
      case '--json': opts.json = true; break
      case '--retry-failed': opts.retryFailed = true; break
      case '--branches':
        opts.branches = need(i, a).split(',').map((s) => s.trim()).filter(Boolean)
        i++
        break
      case '--interval': opts.interval = positiveNumber(need(i, a), a); i++; break
      case '--lock-wait': opts.lockWait = nonNegativeNumber(need(i, a), a); i++; break
      case '--base': opts.base = need(i, a); i++; break
      case '--repo': opts.repo = resolve(need(i, a)); i++; break
      case '--merge-cmd': opts.mergeCmd = need(i, a); i++; break
      case '--prefix': opts.prefix = need(i, a); i++; break
      case '--remote-gate': opts.remoteGate = need(i, a); i++; break
      case '-h':
      case '--help': opts.help = true; break
      default: throw new UsageError(`unknown argument: ${a}`)
    }
  }
  if (!opts.mode && !opts.help) throw new UsageError('one of --once, --daemon, --status, --drain, --watch is required')
  if (opts.branches && opts.branches.length === 0) throw new UsageError('--branches requires at least one branch')
  if (!/^(auto|local|[A-Za-z0-9][A-Za-z0-9._-]{0,62})$/.test(opts.remoteGate)) {
    throw new UsageError(`invalid --remote-gate '${opts.remoteGate}' (expected auto|local|<host>)`)
  }
  return opts
}

class UsageError extends Error {}

function positiveNumber(v, flag) {
  const n = Number(v)
  if (!Number.isFinite(n) || n <= 0) throw new UsageError(`${flag} must be a positive number (got '${v}')`)
  return n
}

function nonNegativeNumber(v, flag) {
  const n = Number(v)
  if (!Number.isFinite(n) || n < 0) throw new UsageError(`${flag} must be a non-negative number (got '${v}')`)
  return n
}

function shellQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`
}

// --------------------------------------------------------------------------------------------
// Paths, logging, git helpers
// --------------------------------------------------------------------------------------------

export function stateDir() {
  return process.env.KOVO_GATE_STATE_DIR || join(homedir(), '.config', 'kovo')
}

function paths() {
  const dir = stateDir()
  return {
    dir,
    queueLock: join(dir, 'merge-queue.lock'),
    redLock: join(dir, 'main-red.lock'),
    state: join(dir, 'merge-queue-state.json'),
    briefs: join(dir, 'rework-briefs'),
    logs: join(dir, 'merge-queue-logs'),
  }
}

function log(msg) {
  process.stderr.write(`merge-queue: ${msg}\n`)
}

function git(repo, args, { allowFail = false } = {}) {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  if (r.status !== 0 && !allowFail) {
    throw new Error(`git ${args.join(' ')} failed (rc=${r.status}): ${(r.stderr || '').trim().slice(0, 500)}`)
  }
  return { ok: r.status === 0, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() }
}

export function branchSlug(branch) {
  return branch.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'branch'
}

function writeJsonAtomic(file, value) {
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`)
  renameSync(tmp, file)
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    // Missing or torn state is not fatal: the queue state is advisory and rebuilt every pass.
    return null
  }
}

// --------------------------------------------------------------------------------------------
// Branch discovery & safety filtering
// --------------------------------------------------------------------------------------------

export function listWorktrees(repo) {
  const out = git(repo, ['worktree', 'list', '--porcelain']).out
  const list = []
  let cur = null
  for (const line of out.split('\n')) {
    if (line.startsWith('worktree ')) {
      cur = { path: line.slice('worktree '.length), branch: null, primary: list.length === 0 }
      list.push(cur)
    } else if (cur && line.startsWith('branch refs/heads/')) {
      cur.branch = line.slice('branch refs/heads/'.length)
    }
  }
  return list
}

function isDirty(worktreePath) {
  if (!existsSync(worktreePath)) return false
  const r = git(worktreePath, ['status', '--porcelain', '--untracked-files=normal'], { allowFail: true })
  // A worktree whose status cannot be read is treated as dirty: never merge what we cannot inspect.
  return !r.ok || r.out.length > 0
}

function isWorkerCmdline(argv) {
  const names = argv.slice(0, 3).map((a) => basename(a || ''))
  if (names.slice(0, 2).some((n) => /^claude(-code)?$/.test(n))) return true
  return argv.some((a) => /^dispatch-worker(\.mjs)?$/.test(basename(a || '')))
}

function ancestorPids() {
  const pids = new Set([process.pid])
  let pid = process.ppid
  for (let i = 0; i < 64 && pid > 1; i++) {
    pids.add(pid)
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8')
      pid = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1])
    } catch {
      break
    }
  }
  return pids
}

/**
 * Map worktree path -> active worker process description, scanning /proc for `claude` / `dispatch-worker`
 * processes whose cwd is inside (or whose argv names) a worktree. This process and its ancestors are
 * excluded so a coordinator running the daemon from inside a worktree never blocks itself.
 */
export function findActiveWorkers(worktreePaths) {
  const active = new Map()
  if (!existsSync('/proc') || worktreePaths.length === 0) return active
  const skip = ancestorPids()
  const within = (p, wt) => p === wt || p.startsWith(wt.endsWith(sep) ? wt : wt + sep)
  for (const ent of readdirSync('/proc')) {
    if (!/^\d+$/.test(ent) || skip.has(Number(ent))) continue
    let argv
    let cwd = ''
    try {
      argv = readFileSync(`/proc/${ent}/cmdline`, 'utf8').split('\0').filter(Boolean)
    } catch {
      continue
    }
    if (argv.length === 0 || !isWorkerCmdline(argv)) continue
    try { cwd = readlinkSync(`/proc/${ent}/cwd`) } catch { /* other users' processes: argv match only */ }
    for (const wt of worktreePaths) {
      if ((cwd && within(cwd, wt)) || argv.some((a) => within(a, wt))) {
        if (!active.has(wt)) active.set(wt, { pid: Number(ent), cmd: basename(argv[0]) })
      }
    }
  }
  return active
}

function loadBrief(branch) {
  return readJson(join(paths().briefs, `${branchSlug(branch)}.json`))
}

/**
 * Classify every candidate branch. Returns `{ ready, notAhead, missing, dirty, inProgress, rework, kernel }`
 * (each an array of `{ branch, ... }`). Only `ready` branches are handed to the merge train.
 */
export function discoverBranches(opts) {
  const { repo, base, prefix } = opts
  const explicit = Array.isArray(opts.branches) && opts.branches.length > 0
  const names = explicit
    ? opts.branches
    : git(repo, ['for-each-ref', '--format=%(refname:short)', `refs/heads/${prefix}`]).out.split('\n').filter(Boolean)
  const worktrees = listWorktrees(repo)
  const wtByBranch = new Map(worktrees.filter((w) => w.branch).map((w) => [w.branch, w]))
  const active = findActiveWorkers(worktrees.filter((w) => !w.primary && w.branch && names.includes(w.branch)).map((w) => w.path))
  const kernelHeads = (readJson(paths().state) || {}).kernel_heads || {}
  const res = { ready: [], notAhead: [], missing: [], dirty: [], inProgress: [], rework: [], kernel: [] }
  for (const branch of names) {
    const head = git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`], { allowFail: true })
    if (!head.ok || !head.out) { res.missing.push({ branch }); continue }
    const ahead = Number(git(repo, ['rev-list', '--count', `${base}..refs/heads/${branch}`]).out || '0')
    const wt = wtByBranch.get(branch)
    const entry = { branch, head: head.out, ahead, worktree: wt ? wt.path : null }
    if (ahead <= 0) { res.notAhead.push(entry); continue }
    if (wt && active.has(wt.path)) { res.inProgress.push({ ...entry, process: active.get(wt.path) }); continue }
    if (wt && isDirty(wt.path)) { res.dirty.push(entry); continue }
    const brief = loadBrief(branch)
    if (!explicit && !opts.retryFailed && brief && brief.classification === 'deterministic' && brief.headSha === head.out) {
      res.rework.push({ ...entry, check: brief.primaryCheck, brief: join(paths().briefs, `${branchSlug(branch)}.json`) })
      continue
    }
    if (!explicit && !opts.retryFailed && kernelHeads[branch] === head.out) {
      // Unreviewed kernel branch at an unchanged head: merge-stream.sh would only TRAIN_SKIP_KERNEL it again.
      res.kernel.push(entry)
      continue
    }
    res.ready.push(entry)
  }
  return res
}

// --------------------------------------------------------------------------------------------
// Merge command runner + output parsing
// --------------------------------------------------------------------------------------------

let activeChild = null

/**
 * BH7-14: forward a non-default `--base` to the merge command so a daemon serving another base never
 * lands onto merge-stream.sh's default `main`. Omitted for `main` (merge-stream's own default), which
 * keeps the invocation identical for the common case.
 */
export function baseArgs(opts) {
  return opts.base && opts.base !== 'main' ? ['--base', opts.base] : []
}

/** Explicit merged-tree gate placement for every merge-stream invocation (`auto` unless overridden). */
export function remoteGateArgs(opts) {
  return ['--remote-gate', opts.remoteGate || 'auto']
}

/** Run `<mergeCmd> <args...>` with stderr folded into stdout; resolves `{ code, output }`. */
export function runMergeCmd(opts, args) {
  return new Promise((resolvePromise) => {
    const child = spawn('bash', ['-c', `${opts.mergeCmd} "$@" 2>&1`, 'merge-queue', ...args], {
      cwd: opts.repo,
      // The daemon parses full gate segments (rework briefs), so merge-stream.sh must stream verbosely.
      env: { ...process.env, KOVO_MERGE_STREAM_VERBOSE: '1' },
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    activeChild = child
    const chunks = []
    child.stdout.on('data', (c) => chunks.push(c))
    child.on('error', (err) => chunks.push(Buffer.from(`\nmerge-queue: spawn error: ${err.message}\n`)))
    child.on('close', (code, signal) => {
      activeChild = null
      resolvePromise({ code: code ?? (signal ? 128 : 1), signal, output: Buffer.concat(chunks).toString('utf8') })
    })
  })
}

function stripAnsi(s) {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
}

const csv = (s) => (s ? s.split(',').map((x) => x.trim()).filter(Boolean) : [])

/** Parse the last `TRAIN_MERGED=… TRAIN_FAILED=…` summary line plus the train status. */
export function parseTrainSummary(output) {
  const text = stripAnsi(output)
  const re = /^TRAIN_MERGED=(\S*) TRAIN_FAILED=(\S*) TRAIN_CONFLICT=(\S*) TRAIN_SKIP_KERNEL=(\S*)(?: TRAIN_SKIP_MISSING=(\S*))?\s*$/gm
  let m
  let last = null
  while ((m = re.exec(text))) last = m
  const statusMatch = [...text.matchAll(/^merge-stream: ([A-Z_]+)\b/gm)].pop()
  const jsonStatus = [...text.matchAll(/^\{"ok":(?:true|false),"status":"([A-Z_]+)"/gm)].pop()
  const status = statusMatch ? statusMatch[1] : jsonStatus ? jsonStatus[1] : null
  if (!last) return { found: false, status, merged: [], failed: [], conflict: [], skippedKernel: [], skippedMissing: [] }
  return {
    found: true,
    status,
    merged: csv(last[1]),
    failed: csv(last[2]),
    conflict: csv(last[3]),
    skippedKernel: csv(last[4]),
    skippedMissing: csv(last[5]),
  }
}

/** Parse a single-branch `merge-stream.sh <branch>` result status (PASS / GATE_FAILED / CONFLICT / …). */
export function parseSingleStatus(output) {
  const text = stripAnsi(output)
  const plain = [...text.matchAll(/^merge-stream: ([A-Z_]+)\b/gm)].pop()
  if (plain) return plain[1]
  const json = [...text.matchAll(/"status":"([A-Z_]+)"/g)].pop()
  return json ? json[1] : null
}

/**
 * Extract the gate output that belongs to `branch` from a train log: the LAST gate segment
 * (`== merge-train: gate #N … [label]` … `TRAIN_GATE FAIL [label]`) whose label is exactly this
 * branch (bisection isolated it), else the last failing segment that contains it, else the whole log.
 */
export function extractBranchSegment(output, branch) {
  const lines = stripAnsi(output).split('\n')
  const segments = []
  let cur = null
  for (const line of lines) {
    const start = /^== merge-train: gate #\d+ .*\+ \[([^\]]*)\]/.exec(line)
    if (start) {
      cur = { refs: csv(start[1]), lines: [] }
      continue
    }
    if (!cur) continue
    const end = /^TRAIN_GATE (PASS|FAIL) \[([^\]]*)\](.*)$/.exec(line)
    if (end) {
      cur.lines.push(line)
      if (end[1] === 'FAIL') segments.push(cur)
      cur = null
      continue
    }
    cur.lines.push(line)
  }
  const exact = segments.filter((s) => s.refs.length === 1 && s.refs[0] === branch).pop()
  const containing = segments.filter((s) => s.refs.includes(branch)).pop()
  const chosen = exact || containing
  return chosen ? chosen.lines.join('\n') : lines.join('\n')
}

// --------------------------------------------------------------------------------------------
// Failure classification + rework briefs
// --------------------------------------------------------------------------------------------

/** worker-gate.sh `FAILED: <label>` -> stable check id + suggested fix commands. */
const CHECK_RULES = [
  { re: /^function growth/i, check: 'check-function-growth' },
  { re: /^contract-change/i, check: 'contract-change' },
  { re: /^unwired-export/i, check: 'check-unwired' },
  { re: /^typecheck/i, check: 'typecheck' },
  { re: /^fast behavioral suites/i, check: 'test_failure' },
  { re: /^verdict-flip/i, check: 'verdict-flip' },
  { re: /^fix provenance/i, check: 'fix-provenance' },
  { re: /^test-shape/i, check: 'check-test-shape' },
  { re: /^clone /i, check: 'check-clones' },
  { re: /^production dependency/i, check: 'check-prod-deps' },
]

/** Transient / timing-sensitive signatures that justify ONE isolated retry. */
const FLAKE_PATTERNS = [
  /\bETIMEDOUT\b/, /\bECONNRESET\b/, /\bECONNREFUSED\b/, /\bEADDRINUSE\b/, /\bEPIPE\b/, /\bEAGAIN\b/,
  /socket hang up/i, /\bSQLITE_BUSY\b/, /database is locked/i, /test timed out/i, /timed out after \d+/i,
  /Timeout of \d+ ?ms exceeded/i, /exceeded (the )?timeout/i, /\bTimeoutError\b/, /cancelledByParent/,
  /net::ERR_[A-Z_]+/, /Target (page, context or browser )?(has been )?closed/i, /browser has disconnected/i,
  /\bENOMEM\b/, /signal SIGKILL/i, /\bflaky\b/i,
]

const ERROR_LINE_RE = /\b(error|errors|FAIL|FAILED|not ok|REFUSED|AssertionError|exceed(s|ed)?|growth|TS\d{4}|Expected|actual)\b|✖/i

function staticCheckId(label) {
  const rule = CHECK_RULES.find((r) => r.re.test(label))
  if (rule) return rule.check
  return `static:${label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60)}`
}

function failingTestFiles(text) {
  const files = new Set()
  for (const line of text.split('\n')) {
    if (!/not ok|✖|\bFAIL\b|failed/i.test(line)) continue
    for (const m of line.matchAll(/\b(tests\/[\w./-]+\.test\.(?:ts|mjs|js))\b/g)) files.add(m[1])
  }
  return [...files].slice(0, 10)
}

function suggestedFixes(check, { base, text, worktree, branch }) {
  const inWt = (cmd) => (worktree ? `(cd ${shellQuote(worktree)} && ${cmd})` : cmd)
  switch (check) {
    case 'check-function-growth': {
      const cmds = [inWt('node scripts/check-function-growth.ts --suggest --json')]
      if (/fingerprint|path-moves|ledger/i.test(text)) {
        cmds.unshift(inWt(`node scripts/refresh-ledger-fingerprints.ts --only-changed --base ${base}`))
      }
      return cmds
    }
    case 'contract-change': return [inWt(`node scripts/check-contract-change.ts --base ${base}`)]
    case 'verdict-flip': return [inWt(`node scripts/check-verdict-flip.ts --base ${base}`)]
    case 'fix-provenance': return [inWt(`node scripts/check-fix-provenance.ts --base ${base}`)]
    case 'check-unwired': return [inWt('node scripts/check-unwired.ts --json')]
    case 'typecheck': return [inWt('npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo')]
    case 'test_failure': {
      const files = failingTestFiles(text)
      return [inWt(files.length ? `node --test ${files.join(' ')}` : 'bash scripts/worker-gate.sh')]
    }
    case 'build': return [inWt('npm run build')]
    case 'kernel_review':
      return [`clear the independent kernel review lane (Reviewed-by trailer + bypass corpus case), then bash scripts/merge-stream.sh ${branch}`]
    case 'conflict':
      return [inWt(`git merge ${base}`) + '  # resolve conflicts, commit, then the queue re-arms on the new head']
    default: return [inWt('bash scripts/worker-gate.sh --preflight')]
  }
}

function errorLines(text) {
  const out = []
  for (const raw of stripAnsi(text).split('\n')) {
    const line = raw.trimEnd()
    if (!line.trim() || /^PASS:|^== |TRAIN_GATE PASS|^\s*ok \d+/.test(line)) continue
    if (!ERROR_LINE_RE.test(line)) continue
    out.push(line.length > MAX_LINE_CHARS ? `${line.slice(0, MAX_LINE_CHARS)}…` : line)
    if (out.length >= MAX_ERROR_LINES) break
  }
  return out
}

/**
 * Classify one branch failure from its (isolated) gate output.
 * `kind` is 'failed' (gate) or 'conflict'. Returns `{ classification, primaryCheck, checks[], flakeSignals[] }`.
 */
export function classifyFailure(text, kind = 'failed') {
  const clean = stripAnsi(text)
  if (kind === 'conflict') {
    return { classification: 'deterministic', primaryCheck: 'conflict', checks: [{ check: 'conflict', label: 'merge conflict' }], flakeSignals: [] }
  }
  const checks = []
  const seen = new Set()
  const add = (check, label) => {
    if (seen.has(check)) return
    seen.add(check)
    checks.push({ check, label })
  }
  for (const m of clean.matchAll(/^FAILED: (.+?)\s*$/gm)) add(staticCheckId(m[1]), m[1])
  if (/TRAIN_GATE FAIL \[[^\]]*\] \(pre-gate npm run build|pre-gate npm run build exited/.test(clean)) add('build', 'pre-gate npm run build')
  if (/kernel review lane on merged range|KERNEL_REVIEW_FAILED/.test(clean)) add('kernel_review', 'independent kernel review lane')
  const flakeSignals = FLAKE_PATTERNS.filter((re) => re.test(clean)).map((re) => re.source)
  const onlyTests = checks.every((c) => c.check === 'test_failure')
  const classification = onlyTests && flakeSignals.length > 0 ? 'flake' : 'deterministic'
  if (checks.length === 0) add('unknown', 'unidentified gate failure')
  return { classification, primaryCheck: checks[0].check, checks, flakeSignals }
}

function conflictFiles(repo, base, branch) {
  const r = git(repo, ['merge-tree', '--write-tree', '--name-only', '--no-messages', base, `refs/heads/${branch}`], { allowFail: true })
  if (r.ok) return []
  // Exit 1 = conflicts: first line is the tree OID, the rest are conflicted paths.
  return r.out.split('\n').slice(1).filter(Boolean).slice(0, 50)
}

/** Write `<state>/rework-briefs/<slug>.{json,md}` for one branch; returns the JSON path. */
export function writeReworkBrief({ repo, base, branch, entry, verdict, text, kind, retried, trainLog }) {
  const p = paths()
  const head = git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`], { allowFail: true }).out || entry?.head || null
  const baseSha = git(repo, ['rev-parse', '--verify', '--quiet', base], { allowFail: true }).out || null
  const worktree = entry?.worktree ?? null
  const ctx = { base, text, worktree, branch }
  const brief = {
    schema: BRIEF_SCHEMA,
    branch,
    headSha: head,
    base,
    baseSha,
    worktree,
    createdAt: new Date().toISOString(),
    classification: verdict.classification,
    retried: Boolean(retried),
    primaryCheck: verdict.primaryCheck,
    failingChecks: verdict.checks.map((c) => ({ ...c, suggestedFix: suggestedFixes(c.check, ctx) })),
    errorLines: errorLines(text),
    flakeSignals: verdict.flakeSignals,
    conflictFiles: kind === 'conflict' ? conflictFiles(repo, base, branch) : [],
    suggestedFixCommands: [...new Set(verdict.checks.flatMap((c) => suggestedFixes(c.check, ctx)))],
    requeue: `commit the fix on ${branch}; the merge queue re-arms automatically when the head SHA changes`,
    trainLog: trainLog ?? null,
  }
  const jsonPath = join(p.briefs, `${branchSlug(branch)}.json`)
  writeJsonAtomic(jsonPath, brief)
  writeFileSync(join(p.briefs, `${branchSlug(branch)}.md`), renderBriefMarkdown(brief))
  return jsonPath
}

function renderBriefMarkdown(b) {
  const lines = [
    `# Rework brief: \`${b.branch}\``,
    '',
    `- classification: **${b.classification}**${b.retried ? ' (after one isolated retry)' : ''}`,
    `- primary check: \`${b.primaryCheck}\``,
    [`- head: \`${(b.headSha || '').slice(0, 12)}\``, b.baseSha ? `base \`${b.base}@${b.baseSha.slice(0, 12)}\`` : ''].filter(Boolean).join(' · '),
    b.worktree ? `- worktree: \`${b.worktree}\`` : '',
    '',
    '## Failing checks',
    ...b.failingChecks.map((c) => `- \`${c.check}\` — ${c.label}`),
    '',
    '## Suggested fix',
    ...b.suggestedFixCommands.map((c) => `- \`${c}\``),
  ]
  if (b.conflictFiles.length) lines.push('', '## Conflicting files', ...b.conflictFiles.map((f) => `- \`${f}\``))
  if (b.errorLines.length) lines.push('', '## Error lines', '```', ...b.errorLines, '```')
  lines.push('', `_${b.requeue}_`, '')
  return lines.filter((l, i, a) => !(l === '' && a[i - 1] === '')).join('\n')
}

function clearBrief(branch) {
  const p = paths()
  for (const ext of ['json', 'md']) rmSync(join(p.briefs, `${branchSlug(branch)}.${ext}`), { force: true })
}

// --------------------------------------------------------------------------------------------
// Push + worktree cleanup
// --------------------------------------------------------------------------------------------

function pushBase(opts) {
  const r = spawnSync('git', ['-C', opts.repo, '-c', 'credential.helper=!gh auth git-credential', 'push', 'origin', opts.base], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const ok = r.status === 0
  if (!ok) log(`push origin ${opts.base} FAILED (rc=${r.status}): ${(r.stderr || '').trim().split('\n').slice(-3).join(' | ')}`)
  return { ok, rc: r.status }
}

/** Remove worktree + local branch for a MERGED branch only, with every safety check re-verified. */
function cleanupMerged(opts, branch) {
  const { repo, base } = opts
  const sha = git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}`], { allowFail: true }).out
  if (!sha) return { branch, ok: true, action: 'already-gone' }
  if (!git(repo, ['merge-base', '--is-ancestor', sha, base], { allowFail: true }).ok) {
    return { branch, ok: false, action: 'skipped', reason: `head ${sha.slice(0, 8)} is not contained in ${base} (new commits?)` }
  }
  const wt = listWorktrees(repo).find((w) => w.branch === branch)
  if (wt) {
    const cwd = process.cwd()
    if (wt.primary || cwd === wt.path || cwd.startsWith(wt.path + sep)) {
      return { branch, ok: false, action: 'skipped', reason: 'worktree is the primary checkout or the current directory' }
    }
    if (findActiveWorkers([wt.path]).size > 0) return { branch, ok: false, action: 'skipped', reason: 'worker process still active' }
    if (isDirty(wt.path)) return { branch, ok: false, action: 'skipped', reason: 'worktree became dirty' }
    const rm = git(repo, ['worktree', 'remove', wt.path], { allowFail: true })
    if (!rm.ok) return { branch, ok: false, action: 'skipped', reason: `git worktree remove failed: ${rm.err.split('\n')[0]}` }
  }
  // -D is safe here: containment in <base> was verified above (plain -d would compare against HEAD).
  const del = git(repo, ['branch', '-D', branch], { allowFail: true })
  if (!del.ok) return { branch, ok: false, action: 'worktree-removed', reason: `git branch -D failed: ${del.err.split('\n')[0]}` }
  return { branch, ok: true, action: wt ? 'worktree+branch-removed' : 'branch-removed', worktree: wt ? wt.path : null }
}

// --------------------------------------------------------------------------------------------
// One drain pass
// --------------------------------------------------------------------------------------------

function saveTrainLog(output, label) {
  const dir = paths().logs
  mkdirSync(dir, { recursive: true })
  const file = join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}-${label}.log`)
  writeFileSync(file, output)
  const logs = readdirSync(dir).filter((f) => f.endsWith('.log')).sort()
  for (const old of logs.slice(0, Math.max(0, logs.length - MAX_TRAIN_LOGS))) rmSync(join(dir, old), { force: true })
  return file
}

function slim(list) {
  return list.map(({ branch, head, worktree, check, brief, process: worker }) =>
    Object.fromEntries(Object.entries({ branch, head, worktree, check, brief, process: worker }).filter(([, v]) => v != null)))
}

async function retryFlake(opts, ctx, branch, entry, firstText) {
  log(`${branch}: flake signature (${ctx.verdicts[branch].flakeSignals.join(', ')}) — retrying once in isolation`)
  const r = await runMergeCmd(opts, [branch, ...baseArgs(opts), ...remoteGateArgs(opts)])
  const logFile = saveTrainLog(r.output, `retry-${branchSlug(branch)}`)
  const status = parseSingleStatus(r.output)
  ctx.retried.push({ branch, status, log: logFile })
  if (r.code === 0 && (status === 'PASS' || status === null)) {
    ctx.merged.push(branch)
    clearBrief(branch)
    return
  }
  if (status === 'BLOCKED_RED_MAIN') {
    ctx.blockedDuringRun = true
    return
  }
  const kind = status === 'CONFLICT' ? 'conflict' : 'failed'
  const verdict = classifyFailure(r.output, kind)
  // A failure that survives its one isolated retry is not transient: park it for rework.
  verdict.classification = 'deterministic'
  verdict.flakeSignals = [...new Set([...verdict.flakeSignals, ...ctx.verdicts[branch].flakeSignals])]
  if (firstText && verdict.primaryCheck === 'unknown') verdict.checks = ctx.verdicts[branch].checks
  verdict.primaryCheck = verdict.checks[0].check
  const brief = writeReworkBrief({ ...opts, branch, entry, verdict, text: r.output, kind, retried: true, trainLog: logFile })
  ctx.failedRework.push({ branch, classification: verdict.classification, check: verdict.primaryCheck, retried: true, brief })
}

async function handleFailures(opts, ctx, summary, output, trainLog, entries) {
  const work = [
    ...summary.failed.map((b) => ({ branch: b, kind: 'failed' })),
    ...summary.conflict.map((b) => ({ branch: b, kind: 'conflict' })),
  ]
  for (const { branch, kind } of work) {
    const text = kind === 'conflict' ? output.split('\n').filter((l) => l.includes(branch)).join('\n') : extractBranchSegment(output, branch)
    const verdict = classifyFailure(text, kind)
    ctx.verdicts[branch] = verdict
    if (verdict.classification === 'flake' && !ctx.blockedDuringRun && !existsSync(paths().redLock)) {
      await retryFlake(opts, ctx, branch, entries.get(branch), text)
      continue
    }
    const brief = writeReworkBrief({ ...opts, branch, entry: entries.get(branch), verdict, text, kind, retried: false, trainLog })
    log(`${branch}: ${verdict.classification} failure (${verdict.primaryCheck}) — rework brief ${brief}`)
    ctx.failedRework.push({ branch, classification: verdict.classification, check: verdict.primaryCheck, retried: false, brief })
  }
}

/** Run a single serialized drain pass. Returns the structured pass result (also persisted as state). */
export async function runPass(opts) {
  const p = paths()
  const startedAt = new Date().toISOString()
  const lock = acquireQueueLock(p.queueLock, opts.lockWait)
  if (!lock) {
    log(`LOCK_BUSY — another merge-queue pass holds ${p.queueLock}; skipping`)
    return { status: 'LOCK_BUSY', ok: true, startedAt, lockFile: p.queueLock }
  }
  try {
    return await runLockedPass(opts, startedAt)
  } finally {
    lock.release()
  }
}

async function runLockedPass(opts, startedAt) {
  const p = paths()
  const prev = readJson(p.state) || {}
  if (existsSync(p.redLock)) {
    log(`BLOCKED_RED_LOCK — ${p.redLock} exists; no merges attempted (fix main, then merge-stream.sh --clear-red-lock)`)
    const result = { status: 'BLOCKED_RED_LOCK', ok: true, startedAt, redLockFile: p.redLock }
    persistState(opts, prev, { blocked_red_lock: true, last_pass: result })
    return result
  }
  const found = discoverBranches(opts)
  const queue = {
    ready: slim(found.ready),
    skipped_dirty: slim(found.dirty),
    skipped_in_progress: slim(found.inProgress),
    skipped_rework: slim(found.rework),
    skipped_kernel: slim(found.kernel),
    not_ahead: found.notAhead.map((e) => e.branch),
    missing: found.missing.map((e) => e.branch),
  }
  for (const e of found.dirty) log(`skip ${e.branch}: dirty worktree ${e.worktree}`)
  for (const e of found.inProgress) log(`skip ${e.branch}: in progress (${e.process.cmd} pid ${e.process.pid})`)
  for (const e of found.kernel) log(`skip ${e.branch}: unreviewed confirmation-kernel branch at ${e.head.slice(0, 8)} (kernel review lane)`)
  for (const e of found.rework) log(`skip ${e.branch}: awaiting rework (${e.check}) at ${e.head.slice(0, 8)}`)
  if (found.ready.length === 0) {
    const result = { status: 'IDLE', ok: true, startedAt, finishedAt: new Date().toISOString(), queue }
    persistState(opts, prev, { blocked_red_lock: false, queue, last_pass: result })
    return result
  }
  const names = found.ready.map((e) => e.branch)
  log(`train: ${names.length} branch(es) -> ${opts.base}: ${names.join(', ')}`)
  const r = await runMergeCmd(opts, ['--train', ...names, ...baseArgs(opts), ...remoteGateArgs(opts)])
  const trainLog = saveTrainLog(r.output, 'train')
  const summary = parseTrainSummary(r.output)
  const ctx = { merged: [...summary.merged], retried: [], failedRework: [], verdicts: {}, blockedDuringRun: summary.status === 'BLOCKED_RED_MAIN' }
  for (const b of summary.merged) clearBrief(b)
  if (summary.found) {
    await handleFailures(opts, ctx, summary, r.output, trainLog, new Map(found.ready.map((e) => [e.branch, e])))
  } else {
    log(`train produced no TRAIN_* summary (rc=${r.code}, status=${summary.status ?? 'unknown'}); see ${trainLog}`)
  }
  const result = await finishPass(opts, { startedAt, queue, r, summary, ctx, trainLog })
  const kernelHeads = { ...(prev.kernel_heads || {}) }
  for (const b of names) delete kernelHeads[b]
  for (const b of summary.skippedKernel) {
    const e = found.ready.find((x) => x.branch === b)
    if (e) kernelHeads[b] = e.head
  }
  persistState(opts, prev, {
    blocked_red_lock: ctx.blockedDuringRun,
    queue,
    kernel_heads: kernelHeads,
    skipped_kernel: Object.keys(kernelHeads).sort(),
    last_pass: result,
    last_train: result.train,
  })
  return result
}

async function finishPass(opts, { startedAt, queue, r, summary, ctx, trainLog }) {
  let push = null
  if (opts.push && ctx.merged.length > 0) push = pushBase(opts)
  const cleanup = opts.cleanupWorktrees ? ctx.merged.map((b) => cleanupMerged(opts, b)) : []
  const train = {
    startedAt,
    finishedAt: new Date().toISOString(),
    exitCode: r.code,
    status: summary.status ?? (summary.found ? null : 'NO_SUMMARY'),
    merged: ctx.merged,
    trainMerged: summary.merged,
    failed: summary.failed,
    conflict: summary.conflict,
    skippedKernel: summary.skippedKernel,
    skippedMissing: summary.skippedMissing,
    retried: ctx.retried,
    pushed: push ? push.ok : null,
    cleanup,
    log: trainLog,
  }
  const blocked = ctx.blockedDuringRun && !summary.found
  const unresolved = ctx.failedRework.length > 0 || (!summary.found && !blocked) || summary.status === 'TRAIN_ABORTED'
  const status = ctx.blockedDuringRun ? 'BLOCKED_RED_LOCK' : unresolved ? (ctx.merged.length ? 'PARTIAL' : 'FAILED') : ctx.merged.length ? 'MERGED' : 'NOOP'
  const ok = !unresolved && !(push && !push.ok) && cleanup.every((c) => c.ok)
  return { status, ok, startedAt, finishedAt: train.finishedAt, queue, failed_rework: ctx.failedRework, train }
}

function persistState(opts, prev, patch) {
  const p = paths()
  const next = {
    ...prev,
    schema: STATE_SCHEMA,
    repo: opts.repo,
    base: opts.base,
    updatedAt: new Date().toISOString(),
    ...patch,
  }
  try {
    writeJsonAtomic(p.state, next)
  } catch (err) {
    log(`notice — could not persist queue state ${p.state}: ${err.message}`)
  }
}

// --------------------------------------------------------------------------------------------
// --status
// --------------------------------------------------------------------------------------------

function listBriefs(repo) {
  const dir = paths().briefs
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .map((f) => readJson(join(dir, f)))
    .filter((b) => b && b.schema === BRIEF_SCHEMA)
    .map((b) => {
      const head = git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${b.branch}`], { allowFail: true }).out
      return {
        branch: b.branch,
        classification: b.classification,
        check: b.primaryCheck,
        headSha: b.headSha,
        stale: !head || head !== b.headSha,
        brief: join(dir, `${branchSlug(b.branch)}.json`),
      }
    })
}

export function collectStatus(opts) {
  const p = paths()
  const state = readJson(p.state) || {}
  const found = discoverBranches({ ...opts, retryFailed: false })
  let lockHolder = null
  const probe = acquireQueueLock(p.queueLock, 0)
  if (probe) probe.release()
  else lockHolder = existsSync(`${p.queueLock}.owner`) ? readFileSync(`${p.queueLock}.owner`, 'utf8').trim() : 'unknown'
  return {
    schema: STATE_SCHEMA,
    base: opts.base,
    redLock: existsSync(p.redLock),
    queueLockHeld: lockHolder !== null,
    queueLockOwner: lockHolder,
    ready: slim(found.ready),
    skipped_dirty: slim(found.dirty),
    skipped_in_progress: slim(found.inProgress),
    skipped_rework: slim(found.rework),
    skipped_kernel: [...new Set([...(state.skipped_kernel ?? []), ...found.kernel.map((e) => e.branch)])],
    failed_rework: listBriefs(opts.repo),
    last_train: state.last_train ?? null,
    last_pass: state.last_pass ? { status: state.last_pass.status, startedAt: state.last_pass.startedAt } : null,
  }
}

function printStatus(s) {
  const names = (l) => (l.length ? l.map((e) => (typeof e === 'string' ? e : e.branch)).join(', ') : '-')
  const lines = [
    `merge-queue status (base=${s.base}${s.redLock ? ', MAIN RED LOCK PRESENT' : ''}${s.queueLockHeld ? `, pass running: ${s.queueLockOwner}` : ''})`,
    `  ready:               ${names(s.ready)}`,
    `  skipped_dirty:       ${names(s.skipped_dirty)}`,
    `  skipped_in_progress: ${names(s.skipped_in_progress)}`,
    `  skipped_kernel:      ${names(s.skipped_kernel)}`,
    `  failed_rework:       ${s.failed_rework.length ? s.failed_rework.map((b) => `${b.branch} [${b.classification}:${b.check}${b.stale ? ', stale' : ''}]`).join(', ') : '-'}`,
  ]
  const t = s.last_train
  lines.push(t
    ? `  last_train:          ${t.finishedAt} status=${t.status} merged=${names(t.merged)} failed=${names(t.failed)} conflict=${names(t.conflict)}`
    : '  last_train:          -')
  process.stdout.write(`${lines.join('\n')}\n`)
}

function printPass(result, json) {
  if (json) {
    process.stdout.write(`${JSON.stringify(result)}\n`)
    return
  }
  const t = result.train
  const parts = [`merge-queue: ${result.status}`]
  if (t) parts.push(`merged=${t.merged.join(',') || '-'}`, `failed=${t.failed.join(',') || '-'}`, `conflict=${t.conflict.join(',') || '-'}`, `skipped_kernel=${t.skippedKernel.join(',') || '-'}`)
  if (t && t.pushed !== null) parts.push(`pushed=${t.pushed}`)
  process.stdout.write(`${parts.join(' ')}\n`)
  for (const f of result.failed_rework ?? []) process.stdout.write(`  rework ${f.branch}: ${f.classification}/${f.check} -> ${f.brief}\n`)
}

// --------------------------------------------------------------------------------------------
// --daemon: interval polling + ref-change wakeups, graceful SIGINT/SIGTERM
// --------------------------------------------------------------------------------------------

function watchRefs(repo, onChange) {
  const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir'], { allowFail: true }).out
  const watchers = []
  for (const dir of [join(common, 'logs', 'refs', 'heads'), join(common, 'refs', 'heads')]) {
    try {
      if (existsSync(dir) && statSync(dir).isDirectory()) watchers.push(watch(dir, { recursive: true }, onChange))
    } catch (err) {
      log(`notice — ref watch unavailable for ${dir} (${err.message}); interval polling only`)
    }
  }
  return () => watchers.forEach((w) => w.close())
}

async function runDaemon(opts) {
  let stopping = false
  let wake = null
  let timer = null
  let debounce = null
  const sleep = (ms) => new Promise((r) => {
    wake = r
    timer = setTimeout(r, ms)
  })
  const wakeNow = () => {
    if (timer) clearTimeout(timer)
    if (wake) wake()
  }
  const onSignal = (sig) => {
    if (stopping) {
      log(`${sig} again — terminating in-flight merge command`)
      if (activeChild) activeChild.kill('SIGTERM')
      return
    }
    stopping = true
    log(`${sig} — finishing the current pass, then exiting (send again to abort it)`)
    wakeNow()
  }
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  const unwatch = watchRefs(opts.repo, () => {
    if (debounce) return
    debounce = setTimeout(() => { debounce = null; wakeNow() }, 5000)
  })
  log(`daemon started (base=${opts.base}, interval=${opts.interval}s, push=${opts.push}, cleanup=${opts.cleanupWorktrees})`)
  try {
    while (!stopping) {
      try {
        printPass(await runPass(opts), opts.json)
      } catch (err) {
        log(`pass error: ${err.stack || err.message}`)
      }
      if (!stopping) await sleep(opts.interval * 1000)
    }
  } finally {
    if (debounce) clearTimeout(debounce)
    unwatch()
  }
  log('daemon stopped')
  return 0
}

// --------------------------------------------------------------------------------------------
// main
// --------------------------------------------------------------------------------------------

export async function main(argv) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`merge-queue: ${err.message}\n${USAGE}\n`)
      return 2
    }
    throw err
  }
  if (opts.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  opts.repo = git(opts.repo, ['rev-parse', '--show-toplevel']).out
  if (opts.mode === 'status') {
    const s = collectStatus(opts)
    if (opts.json) process.stdout.write(`${JSON.stringify(s)}\n`)
    else printStatus(s)
    return 0
  }
  if (opts.mode === 'daemon') return runDaemon(opts)
  const p = paths()
  const discover = () => discoverBranches(opts).ready
  if (opts.mode !== 'once') return runRollingTrain(opts, { discover, lockPath: p.queueLock, redLock: p.redLock })
  const result = await runPass(opts)
  printPass(result, opts.json)
  return result.ok ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code },
    (err) => {
      process.stderr.write(`merge-queue: fatal: ${err.stack || err.message}\n`)
      process.exitCode = 1
    },
  )
}
