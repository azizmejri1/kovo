#!/usr/bin/env node
/**
 * kovo-dispatch: ONE declarative cluster dispatcher for Claude Code workers (single job + batch).
 *
 * Callers hand it pure data (a stream name + prompt file, or a JSON manifest) and never write SSH /
 * scp / git-bundle / worktree commands themselves. It composes the existing primitives unchanged:
 *
 *   scripts/run-batch.mjs      runBatch(): one batch, one summary, per-job timeout, HANDOFF_IMMEDIATE.
 *   scripts/pool-scheduler.mjs selectNode()/probePool() placement for EVERY job (a single job too),
 *                              so work lands on the node with the most live + predicted headroom
 *                              (`local` vs `kovo-worker-1`) and never piles onto `local` by default;
 *                              remote placement goes through `remote-exec` (the local HEAD sha is git-bundled
 *                              into an isolated remote worktree with both `node_modules` and
 *                              `worker/node_modules` symlinked; new commits come back through a forced
 *                              `+HEAD:refs/heads/agents/<stream>` bundle fetch).
 *   scripts/dispatch-worker.mjs runDispatch(): pinned-model no-fallback watchdog, 12G MemoryMax scope,
 *                              transient retry, exit-42 `.kovo-handoff.json` ladder, worker registry.
 *
 * Models: `--model opus` -> `--expected-model claude-opus-5-5` (dispatch-worker's own `--model opus`);
 * `--model fable` -> `--expected-model claude-fable-5-2`, and the worker's `claude -p` invocation gets
 * `--model fable` (in-process spawn seam: only the `--model` value changes; the watchdog then fails
 * closed on any non-Fable frame, exactly as it does for Opus).
 *
 * Every job runs `node scripts/kovo-dispatch.mjs worker-exec ...` on its node (cwd = repo root locally,
 * the isolated remote worktree remotely). worker-exec:
 *   - implement + local: reuses the stream's existing worktree, else `scripts/wt-new.sh --reuse
 *     agents/<stream> <worktrees>/<stream> <base-sha>` (seeded, node_modules symlinked);
 *   - implement + remote: the remote-exec worktree; a non-zero exit (42 handoff, oom, error) is
 *     rescued into one WIP commit + a RESCUE marker so the commits are pulled back and the run-level
 *     hook re-creates the preserved worktree + `.kovo-handoff.json` LOCALLY (Tier-2 ladder intact);
 *   - research/review: read-only, on the repo root (local) or the shipped HEAD (remote); on exit 0
 *     the final `result` frame of the worker JSONL log is relayed (base64 RESULT marker) and written
 *     to `--out <path>` locally.
 * The run-level `job-done` hook (run-batch `--on-job-done`) fires the moment each job finishes:
 * writes `--out`, prints `[kovo-dispatch] HANDOFF_IMMEDIATE` for rescued remote handoffs, and with
 * `--auto-merge` runs `bash scripts/merge-stream.sh agents/<stream> --remote-gate auto` under a
 * repo-wide merge lock (`<git-common-dir>/kovo-dispatch-merge.lock`), so parallel completions — and
 * concurrent kovo-dispatch runs — never collide. A `--batch` with >= 2 auto-merge implement jobs
 * defers those per-job merges instead: once every job finished, the green branches land through ONE
 * `node scripts/merge-batch.mjs <b1> <b2> ... --remote-gate auto --json` (one combined gate, parallel
 * O(log N) bisect on failure); exactly one green branch still goes through merge-stream.sh.
 *
 * Zero dependencies. Pure helpers are exported for hermetic tests; the CLI runs only when executed.
 * Exit: 0 all clean; 42 when the only failures are exit-42 handoffs; 2 usage; else first failure.
 */

import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  buildClaudeInvocation,
  HANDOFF_EXIT_CODE,
  HANDOFF_FILENAME,
  registerWorkerExit,
  registerWorkerStart,
  runDispatch,
} from './dispatch-worker.mjs'
import { PoolConfigError, REMOTE_PATH_PREFIX, loadPoolConfig, shellQuote, validateBranchName } from './pool-scheduler.mjs'
import { MAX_JOB_TIMEOUT_SEC, POOL_UNAVAILABLE_EXIT_CODE, TIMEOUT_EXIT_CODE, poolOffByEnv, runBatch } from './run-batch.mjs'

export const SELF = fileURLToPath(import.meta.url)
export const SELF_REL = 'scripts/kovo-dispatch.mjs'
export const USAGE_EXIT_CODE = 2
export const OOM_EXIT_CODE = 137
export const ABORT_EXIT_CODE = 130

export const MODEL_MAP = Object.freeze({
  opus: Object.freeze({ alias: 'opus', expectedModel: 'claude-opus-5-5' }),
  fable: Object.freeze({ alias: 'fable', expectedModel: 'claude-fable-5-2' }),
})
export const DEFAULT_MODEL = 'opus'
export const DISPATCH_MODES = Object.freeze(['implement', 'research', 'review'])
export const READ_ONLY_MODES = Object.freeze(['research', 'review'])
export const DEFAULT_MODE = 'implement'
export const POOL_CHOICES = Object.freeze(['auto', 'local', 'remote'])
export const JOB_KIND = 'coding-worker'
export const BRANCH_PREFIX = 'agents/'
/** Prompts travel inside the job command (one SSH argv string; Linux MAX_ARG_STRLEN = 128 KiB). */
export const MAX_PROMPT_BYTES = 48 * 1024
export const ANTHROPIC_ENV_FILE = '$HOME/.config/kovo/anthropic-env.sh'
export const MERGE_LOCK_NAME = 'kovo-dispatch-merge.lock'
export const MERGE_LOCK_POLL_MS = 2000
export const MERGE_LOCK_TIMEOUT_MS = 6 * 3600 * 1000
/** Stale lock without a readable owner file (crash between mkdir and write) is reclaimed after this. */
export const MERGE_LOCK_ORPHAN_MS = 60_000
/** run-batch waits this long for job-done hooks (serialized merges) before printing the batch summary. */
export const HOOK_DRAIN_MS = MERGE_LOCK_TIMEOUT_MS
export const MERGE_REMOTE_GATE = 'auto'
export const MERGE_BATCH_SCRIPT = 'scripts/merge-batch.mjs'
/** merge-batch.mjs per-branch statuses that count as landed. */
export const MERGE_BATCH_OK = Object.freeze(['MERGED', 'WOULD_MERGE', 'NOOP'])

export const RESULT_MARKER = '[kovo-dispatch] RESULT b64='
export const RESCUE_MARKER = '[kovo-dispatch] RESCUE '
export const DONE_PREFIX = '[kovo-dispatch] DONE'

const STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SHA_RE = /^[0-9a-f]{40}$/
const JOB_KEYS = new Set(['stream', 'promptFile', 'model', 'mode', 'out'])

export class KovoDispatchUsageError extends Error {}

export const USAGE = `Usage:
  node scripts/kovo-dispatch.mjs --stream <name> --prompt-file <path> [--model opus|fable]
      [--mode implement|research|review] [--out <path>] [--pool auto|local|remote] [--auto-merge]
      [--timeout-sec <n>] [--dry-run]
  node scripts/kovo-dispatch.mjs --batch <jobs.json> [--pool auto|local|remote] [--auto-merge]
      [--timeout-sec <n>] [--dry-run]

One declarative Claude Code dispatcher for the compute pool (local + kovo-worker-1). Every job (a
single job too) is placed by scripts/pool-scheduler.mjs on the node with the most headroom and runs
scripts/dispatch-worker.mjs (pinned-model watchdog, 12G MemoryMax, exit-42 handoff) there.

  --stream <name>        Stream name ([A-Za-z0-9._-], max 64). implement writes branch agents/<name>.
  --prompt-file <path>   UTF-8 brief (max ${MAX_PROMPT_BYTES} bytes).
  --model opus|fable     opus -> claude-opus-5-5 (default); fable -> claude-fable-5-2.
  --mode <m>             implement (default): own worktree + branch agents/<stream>;
                         research | review: read-only (Read,Grep,Glob), no commits.
  --out <path>           research/review: write the worker's final result text here (local path).
  --batch <jobs.json>    JSON array of {"stream", "promptFile", "model"?, "mode"?, "out"?}; relative
                         paths resolve against the manifest's directory. Unknown keys are rejected.
  --pool <mode>          auto (default; local under CI / KOVO_POOL_OFF=1) | local | remote.
  --auto-merge           implement jobs that exit 0: bash scripts/merge-stream.sh agents/<stream>
                         --remote-gate ${MERGE_REMOTE_GATE}, serialized by a repo-wide merge lock. A --batch
                         with >= 2 implement jobs lands every green branch through ONE
                         node ${MERGE_BATCH_SCRIPT} <branches...> --remote-gate ${MERGE_REMOTE_GATE} (one gate,
                         O(log N) bisect) after the batch; a single green branch uses merge-stream.sh.
  --timeout-sec <n>      Kill a job still running after n seconds (exit ${TIMEOUT_EXIT_CODE}).
  --dry-run              Print the JSON plan (placement candidates, worker argv, remote bundle
                         transport, pull-back refspec, merge wiring); spawn nothing, probe nothing.
  -h, --help             Show this help.

Remote nodes: HEAD's exact sha is shipped by git bundle into an isolated worktree (never moves a
checked-out remote branch), node_modules + worker/node_modules are symlinked, ${ANTHROPIC_ENV_FILE}
is sourced and mise shims are on PATH (KOVO_DISPATCH_CLAUDE_BIN). An existing local agents/<stream>
branch pins its job to local (resume; never overwritten by a remote pull-back).
Output: one summary table (STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG). Exit-42 handoffs
print HANDOFF_IMMEDIATE on stderr the moment they happen (local: [run-batch], remote: [kovo-dispatch],
with the re-created local worktree + ${HANDOFF_FILENAME}).
Exit: 0 all clean; ${HANDOFF_EXIT_CODE} if the only failures are handoffs; ${USAGE_EXIT_CODE} usage; else the first failure.
`

// ---------------------------------------------------------------------------------------------
// Argument parsing (pure)
// ---------------------------------------------------------------------------------------------

function choice(flag, value, choices) {
  if (!choices.includes(value)) throw new KovoDispatchUsageError(`${flag} must be one of ${choices.join('|')} (got ${JSON.stringify(value)})`)
  return value
}

/** Validate + normalize one pure-data job. `baseDir` resolves relative paths. */
export function normalizeJob(raw, { baseDir = process.cwd(), where = 'job' } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new KovoDispatchUsageError(`${where} must be an object`)
  const unknown = Object.keys(raw).filter((k) => !JOB_KEYS.has(k))
  if (unknown.length) throw new KovoDispatchUsageError(`${where} has unknown key(s): ${unknown.join(', ')} (allowed: ${[...JOB_KEYS].join(', ')})`)
  const { stream, promptFile } = raw
  if (typeof stream !== 'string' || !STREAM_RE.test(stream)) {
    throw new KovoDispatchUsageError(`${where}: invalid stream ${JSON.stringify(stream)} (use [A-Za-z0-9._-], max 64)`)
  }
  try {
    validateBranchName(`${BRANCH_PREFIX}${stream}`)
  } catch (err) {
    throw new KovoDispatchUsageError(`${where}: ${err?.message ?? err}`)
  }
  if (typeof promptFile !== 'string' || !promptFile.trim()) throw new KovoDispatchUsageError(`${where} (${stream}): promptFile is required`)
  const model = choice(`${where} (${stream}) model`, raw.model ?? DEFAULT_MODEL, Object.keys(MODEL_MAP))
  const mode = choice(`${where} (${stream}) mode`, raw.mode ?? DEFAULT_MODE, DISPATCH_MODES)
  if (raw.out !== undefined) {
    if (typeof raw.out !== 'string' || !raw.out.trim()) throw new KovoDispatchUsageError(`${where} (${stream}): out must be a non-empty path`)
    if (!READ_ONLY_MODES.includes(mode)) throw new KovoDispatchUsageError(`${where} (${stream}): out only applies to research/review (implement results land on agents/${stream})`)
  }
  return {
    stream,
    promptFile: resolve(baseDir, promptFile),
    model,
    mode,
    ...(raw.out !== undefined ? { out: resolve(baseDir, raw.out) } : {}),
  }
}

/** Parse dispatcher argv. `readFile` and `env` are injectable (env only picks the default pool). */
export function parseDispatchArgs(argv, { readFile = (p) => readFileSync(p, 'utf8'), env = {}, cwd = process.cwd() } = {}) {
  const opts = { jobs: [], pool: undefined, autoMerge: false, timeoutSec: undefined, dryRun: false, help: false }
  const single = {}
  let batch
  for (let i = 0; i < argv.length; i++) {
    let flag = argv[i]
    let inline
    if (flag.startsWith('--') && flag.includes('=')) {
      inline = flag.slice(flag.indexOf('=') + 1)
      flag = flag.slice(0, flag.indexOf('='))
    }
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= argv.length) throw new KovoDispatchUsageError(`${flag} requires a value`)
      return argv[++i]
    }
    switch (flag) {
      case '-h':
      case '--help':
        opts.help = true
        break
      case '--dry-run':
        opts.dryRun = true
        break
      case '--auto-merge':
        opts.autoMerge = true
        break
      case '--stream':
        single.stream = take()
        break
      case '--prompt-file':
        single.promptFile = take()
        break
      case '--model':
        single.model = take()
        break
      case '--mode':
        single.mode = take()
        break
      case '--out':
        single.out = take()
        break
      case '--batch':
        batch = take()
        break
      case '--pool':
        opts.pool = choice('--pool', take(), POOL_CHOICES)
        break
      case '--timeout-sec': {
        const v = take()
        if (!/^[1-9]\d{0,6}$/.test(v) || Number(v) > MAX_JOB_TIMEOUT_SEC) {
          throw new KovoDispatchUsageError(`--timeout-sec must be an integer 1..${MAX_JOB_TIMEOUT_SEC} (got ${JSON.stringify(v)})`)
        }
        opts.timeoutSec = Number(v)
        break
      }
      default:
        throw new KovoDispatchUsageError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument ${JSON.stringify(flag)}`)
    }
  }
  if (opts.help) return opts
  const singleGiven = Object.keys(single).length > 0
  if (batch !== undefined && singleGiven) {
    throw new KovoDispatchUsageError(`--batch cannot be combined with ${Object.keys(single).map((k) => `--${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`).join(', ')} (put them in the manifest)`)
  }
  if (batch !== undefined) {
    const path = resolve(cwd, batch)
    let list
    try {
      list = JSON.parse(readFile(path))
    } catch (err) {
      throw new KovoDispatchUsageError(`cannot read --batch ${batch}: ${err?.message ?? err}`)
    }
    if (!Array.isArray(list) || list.length === 0) throw new KovoDispatchUsageError(`--batch ${batch} must be a non-empty JSON array of jobs`)
    list.forEach((raw, i) => opts.jobs.push(normalizeJob(raw, { baseDir: dirname(path), where: `--batch[${i}]` })))
  } else {
    if (!single.stream || !single.promptFile) throw new KovoDispatchUsageError('need --stream <name> --prompt-file <path>, or --batch <jobs.json>')
    opts.jobs.push(normalizeJob(single, { baseDir: cwd, where: 'job' }))
  }
  const seen = new Set()
  for (const j of opts.jobs) {
    if (seen.has(j.stream)) throw new KovoDispatchUsageError(`duplicate stream ${JSON.stringify(j.stream)}`)
    seen.add(j.stream)
  }
  opts.pool ??= poolOffByEnv(env) ? 'local' : 'auto'
  return opts
}

export function resolveModel(model) {
  const m = MODEL_MAP[model]
  if (!m) throw new KovoDispatchUsageError(`unknown model ${JSON.stringify(model)} (use ${Object.keys(MODEL_MAP).join('|')})`)
  return m
}

// ---------------------------------------------------------------------------------------------
// Repo context + plan (pure given the injected git runner)
// ---------------------------------------------------------------------------------------------

function defaultGit(cwd, args) {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

/** Map `refs/heads/<branch>` -> worktree dir from `git worktree list --porcelain`. */
export function parseWorktreeList(text) {
  const map = new Map()
  let cur = null
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith('worktree ')) cur = line.slice('worktree '.length)
    else if (line.startsWith('branch ') && cur) map.set(line.slice('branch '.length).replace(/^refs\/heads\//, ''), cur)
  }
  return map
}

export function resolveRepoContext(cwd = process.cwd(), { git = defaultGit, env = process.env } = {}) {
  const top = git(cwd, ['rev-parse', '--show-toplevel'])
  if (top.code !== 0 || !top.stdout) throw new KovoDispatchUsageError(`not inside a git repository: ${cwd}`)
  const repoRoot = top.stdout
  const common = git(repoRoot, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  if (common.code !== 0 || !common.stdout) throw new KovoDispatchUsageError(`cannot resolve git common dir in ${repoRoot}`)
  const commonDir = common.stdout
  const head = git(repoRoot, ['rev-parse', '--verify', 'HEAD^{commit}'])
  if (head.code !== 0 || !SHA_RE.test(head.stdout)) throw new KovoDispatchUsageError(`cannot resolve HEAD in ${repoRoot}`)
  const mainRepo = dirname(commonDir)
  const worktreesDir = env.KOVO_WORKTREES_DIR?.trim() ? resolve(env.KOVO_WORKTREES_DIR.trim()) : join(dirname(mainRepo), 'worktrees')
  const wtList = git(repoRoot, ['worktree', 'list', '--porcelain'])
  const branchExists = (branch) => git(repoRoot, ['show-ref', '--verify', '--quiet', `refs/heads/${branch}`]).code === 0
  const selfInHead = git(repoRoot, ['cat-file', '-e', `${head.stdout}:${SELF_REL}`]).code === 0
  return {
    repoRoot,
    commonDir,
    mainRepo,
    worktreesDir,
    headSha: head.stdout,
    worktreeByBranch: parseWorktreeList(wtList.stdout),
    branchExists,
    selfInHead,
    mergeLockDir: join(commonDir, MERGE_LOCK_NAME),
  }
}

/** The dispatch-worker argv a node runs (the prompt file is materialized on that node). */
export function buildWorkerArgv({ mode, model, worktree, promptFile }) {
  const { expectedModel } = resolveModel(model)
  return [
    '--tier', 'standard',
    '--fallback', 'handoff',
    '--auto-fallback', 'none', // Opus-first ladder: exit 42 escalates to Gemini Neon, never straight to OpenCode
    '--mode', mode,
    '--expected-model', expectedModel,
    '--worktree', worktree,
    '--prompt-file', promptFile,
  ]
}

/**
 * The job's shell command (bash -c; cwd = repo root locally, the isolated worktree remotely).
 * Remote nodes source the Anthropic env + mise shims; KOVO_DISPATCH_CLAUDE_BIN resolves to claude on PATH.
 */
export function buildJobCommand({ stream, mode, model, baseSha, localWorktree, promptB64 }) {
  const args = [
    'worker-exec',
    '--stream', stream,
    '--mode', mode,
    '--model', model,
    '--base', baseSha,
    ...(localWorktree ? ['--local-worktree', localWorktree] : []),
    '--prompt-b64', promptB64,
  ]
  return [
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH; if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi; fi`,
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    `exec node ${SELF_REL} ${args.map(shellQuote).join(' ')}`,
  ].join('\n')
}

export function buildMergeCommand(branch) {
  return ['bash', 'scripts/merge-stream.sh', branch, '--remote-gate', MERGE_REMOTE_GATE]
}

export function buildMergeBatchCommand(branches) {
  return ['node', MERGE_BATCH_SCRIPT, ...branches, '--remote-gate', MERGE_REMOTE_GATE, '--json']
}

/** Why an implement job must stay local (null = remote-eligible). */
export function localPinReason(job, ctx) {
  if (!ctx.selfInHead) return `${SELF_REL} is not committed in HEAD (remote worktrees would lack it)`
  if (job.mode !== 'implement') return null
  const branch = `${BRANCH_PREFIX}${job.stream}`
  if (ctx.worktreeByBranch.has(branch)) return `${branch} is checked out at ${ctx.worktreeByBranch.get(branch)} (resume locally)`
  if (ctx.branchExists(branch)) return `${branch} already exists locally (resume locally; never overwritten by a remote pull-back)`
  return null
}

/** Pure plan for one job. `prompt` is the brief text. */
export function buildJobPlan(job, ctx, { prompt, pool = 'auto', autoMerge = false } = {}) {
  const promptBytes = Buffer.byteLength(prompt, 'utf8')
  if (promptBytes === 0) throw new KovoDispatchUsageError(`${job.stream}: prompt file ${job.promptFile} is empty`)
  if (promptBytes > MAX_PROMPT_BYTES) throw new KovoDispatchUsageError(`${job.stream}: prompt is ${promptBytes} bytes (max ${MAX_PROMPT_BYTES}); trim the brief and point at files instead`)
  const { alias, expectedModel } = resolveModel(job.model)
  const implement = job.mode === 'implement'
  const branch = implement ? `${BRANCH_PREFIX}${job.stream}` : null
  const pin = pool === 'local' ? null : localPinReason(job, ctx)
  if (pool === 'remote' && pin) throw new KovoDispatchUsageError(`${job.stream}: --pool remote impossible: ${pin}`)
  const localWorktree = implement ? ctx.worktreeByBranch.get(branch) ?? join(ctx.worktreesDir, job.stream) : ctx.repoRoot
  const remoteEligible = pool !== 'local' && !pin
  const promptB64 = Buffer.from(prompt, 'utf8').toString('base64')
  const cmd = buildJobCommand({ stream: job.stream, mode: job.mode, model: job.model, baseSha: ctx.headSha, localWorktree: implement ? localWorktree : null, promptB64 })
  return {
    stream: job.stream,
    mode: job.mode,
    model: job.model,
    claudeModel: alias,
    expectedModel,
    kind: JOB_KIND,
    baseSha: ctx.headSha,
    branch,
    promptFile: job.promptFile,
    promptBytes,
    promptSha256: createHash('sha256').update(prompt).digest('hex'),
    ...(job.out ? { out: job.out } : {}),
    placement: {
      scheduler: 'scripts/pool-scheduler.mjs selectNode (via run-batch runBatch)',
      pool,
      candidates: pool === 'remote' ? ['remote'] : remoteEligible ? ['local', 'remote'] : ['local'],
      pinnedLocal: pin,
    },
    local: {
      worktree: localWorktree,
      setup: implement ? ['bash', 'scripts/wt-new.sh', '--reuse', branch, localWorktree, ctx.headSha] : null,
      readOnly: !implement,
    },
    remote: remoteEligible
      ? {
          transport: 'scripts/pool-scheduler.mjs remote-exec (git bundle + scp, BatchMode ssh)',
          ship: { from: 'HEAD', sha: ctx.headSha, into: 'isolated remote worktree at that sha (remote branches untouched)' },
          symlinks: ['node_modules', 'worker/node_modules'],
          env: [ANTHROPIC_ENV_FILE, REMOTE_PATH_PREFIX, 'KOVO_DISPATCH_CLAUDE_BIN'],
          pullBack: implement ? { refspec: `+HEAD:refs/heads/${branch}`, forced: true, rescueOnFailure: true } : null,
          relayResult: !implement,
        }
      : null,
    worker: {
      script: 'scripts/dispatch-worker.mjs',
      argv: buildWorkerArgv({ mode: job.mode, model: job.model, worktree: implement ? localWorktree : '<node repo dir>', promptFile: '<node temp prompt file>' }),
      claudeArgs: ['-p', '--model', alias],
      memoryMax: 'dispatch-worker default (12G scope)',
    },
    autoMerge: implement && autoMerge ? { cmd: buildMergeCommand(branch), lock: ctx.mergeLockDir } : null,
    runBatchJob: {
      name: job.stream,
      cmd,
      cwd: ctx.repoRoot,
      kind: JOB_KIND,
      repoDir: ctx.repoRoot,
      remoteBaseRef: ctx.headSha,
      remoteBundle: remoteEligible,
      ...(implement && remoteEligible ? { remoteBranch: branch } : {}),
    },
  }
}

export function buildDispatchPlan(opts, ctx, { readFile = (p) => readFileSync(p, 'utf8') } = {}) {
  const planned = opts.jobs.map((job) => {
    let prompt
    try {
      prompt = readFile(job.promptFile)
    } catch (err) {
      throw new KovoDispatchUsageError(`${job.stream}: cannot read prompt file ${job.promptFile}: ${err?.code ?? err?.message ?? err}`)
    }
    return buildJobPlan(job, ctx, { prompt, pool: opts.pool, autoMerge: opts.autoMerge })
  })
  // >= 2 auto-merge implement jobs: defer every per-job merge to ONE merge-batch.mjs run after the batch.
  const mergeBranches = planned.filter((j) => j.autoMerge).map((j) => j.branch)
  const batchMerge = mergeBranches.length >= 2 ? { cmd: buildMergeBatchCommand(mergeBranches), minGreen: 2, singleFallback: 'merge-stream.sh', lock: ctx.mergeLockDir } : null
  const jobs = batchMerge ? planned.map((j) => (j.autoMerge ? { ...j, autoMerge: { ...j.autoMerge, deferred: 'batch' } } : j)) : planned
  return {
    dryRun: Boolean(opts.dryRun),
    repoRoot: ctx.repoRoot,
    baseSha: ctx.headSha,
    pool: opts.pool,
    autoMerge: opts.autoMerge,
    batchMerge,
    timeoutSec: opts.timeoutSec ?? null,
    mergeLock: ctx.mergeLockDir,
    jobs,
  }
}

/** run-batch opts for a plan (constructed directly; jobs were validated by normalizeJob/buildJobPlan). */
export function buildRunBatchOptions(plan, { hookCmd, logDir } = {}) {
  return {
    jobs: plan.jobs.map((j) => ({ ...j.runBatchJob })),
    maxParallel: Infinity,
    failFast: false,
    keepRunning: false,
    logDir,
    onJobDone: hookCmd,
    jobTimeoutSec: plan.timeoutSec ?? undefined,
    pool: plan.pool,
    jobKind: JOB_KIND,
  }
}

// ---------------------------------------------------------------------------------------------
// Log markers + results (pure)
// ---------------------------------------------------------------------------------------------

/** Final `result` text of a claude stream-json log (last `type:"result"` frame with a string result). */
export function extractFinalResult(text) {
  let result = null
  for (const line of String(text ?? '').split('\n')) {
    const t = line.trim()
    if (!t.startsWith('{')) continue
    try {
      const frame = JSON.parse(t)
      if (frame && frame.type === 'result' && typeof frame.result === 'string') result = frame.result
    } catch {
      // not a JSON frame (interleaved stderr / progress note)
    }
  }
  return result
}

const decodeB64 = (s) => (s && s !== '-' ? Buffer.from(s, 'base64').toString('utf8') : null)

/** Parse the kovo-dispatch markers a worker-exec job leaves in its run-batch log. */
export function parseJobLog(text) {
  const out = { resultText: null, rescue: null, done: null }
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith(RESULT_MARKER)) out.resultText = decodeB64(line.slice(RESULT_MARKER.length).trim())
    else if (line.startsWith(RESCUE_MARKER)) {
      const kv = Object.fromEntries(line.slice(RESCUE_MARKER.length).trim().split(/\s+/).map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]))
      const exitCode = Number(kv.exit)
      if (Number.isInteger(exitCode)) {
        let handoff = null
        try {
          handoff = kv.handoff_b64 ? JSON.parse(decodeB64(kv.handoff_b64) ?? 'null') : null
        } catch {
          handoff = null
        }
        out.rescue = { exitCode, committed: kv.committed === '1', handoff }
      }
    } else if (line.startsWith(DONE_PREFIX)) out.done = line
  }
  return out
}

export function statusForExit(exit) {
  if (exit === 0) return 'clean'
  if (exit === HANDOFF_EXIT_CODE) return 'handoff'
  if (exit === TIMEOUT_EXIT_CODE) return 'timeout'
  if (exit === OOM_EXIT_CODE) return 'oom'
  if (exit === POOL_UNAVAILABLE_EXIT_CODE) return 'pool-unavailable'
  if (exit === ABORT_EXIT_CODE) return 'aborted'
  return 'failed'
}

/** True exit of a job: a remote RESCUE (transport exit 0) carries the worker's real exit code. */
export function resolveJobExit(transportExit, markers) {
  if (transportExit === 0 && markers?.rescue) return markers.rescue.exitCode
  return transportExit
}

/** Batch exit: 0 all clean; 42 if every failure is a handoff; else the first failure (completion order). */
export function finalExitCode(exits) {
  const bad = exits.filter((e) => e !== 0)
  if (bad.length === 0) return 0
  if (bad.every((e) => e === HANDOFF_EXIT_CODE)) return HANDOFF_EXIT_CODE
  return bad.find((e) => e !== HANDOFF_EXIT_CODE)
}

// ---------------------------------------------------------------------------------------------
// Merge lock (mkdir-atomic, stale-owner reclaim) — serializes merges across jobs AND runs
// ---------------------------------------------------------------------------------------------

function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms))

export async function withMergeLock(lockDir, fn, deps = {}) {
  const { pollMs = MERGE_LOCK_POLL_MS, timeoutMs = MERGE_LOCK_TIMEOUT_MS, isAlive = pidAlive, sleep = sleepMs, now = Date.now, onWait } = deps
  const ownerFile = join(lockDir, 'owner.json')
  const startedAt = now()
  let waited = false
  for (;;) {
    try {
      mkdirSync(lockDir)
      writeFileSync(ownerFile, JSON.stringify({ pid: process.pid, host: hostname(), at: new Date(now()).toISOString() }))
      break
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
    }
    let stale = false
    try {
      const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
      stale = owner.host === hostname() && Number.isInteger(owner.pid) && !isAlive(owner.pid)
    } catch {
      try {
        stale = now() - statSync(lockDir).mtimeMs > MERGE_LOCK_ORPHAN_MS
      } catch {
        stale = false // vanished between mkdir and stat: just retry
      }
    }
    if (stale) {
      rmSync(lockDir, { recursive: true, force: true })
      continue
    }
    if (now() - startedAt > timeoutMs) throw new Error(`merge lock ${lockDir} still held after ${Math.round(timeoutMs / 1000)}s`)
    if (!waited) onWait?.()
    waited = true
    await sleep(pollMs)
  }
  try {
    return await fn()
  } finally {
    rmSync(lockDir, { recursive: true, force: true })
  }
}

/** Last `<prefix>` line (else the last non-empty line) of a merge command's combined output, clipped. */
function mergeStatusLine(r, prefix) {
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`
  const line = text.split('\n').filter((l) => l.startsWith(prefix)).pop() ?? text.trim().split('\n').pop() ?? ''
  return line.slice(0, 400)
}

/** Map one merge-batch.mjs `--json` run to `{ [branch]: { exit, status, line } }` (unparseable -> every branch fails). */
export function parseMergeBatchResult(r, branches) {
  let summary = null
  try {
    summary = JSON.parse(String(r.stdout ?? '').trim().split('\n').pop() || 'null')
  } catch {
    summary = null
  }
  const out = {}
  for (const b of branches) {
    const row = Array.isArray(summary?.results) ? summary.results.find((x) => x?.branch === b) : undefined
    if (!row) {
      out[b] = { exit: r.status || 1, status: 'UNKNOWN', line: `merge-batch: no verdict for ${b} (exit ${r.status ?? 'signal'}) ${mergeStatusLine(r, 'merge-batch:')}`.slice(0, 400) }
      continue
    }
    const ok = MERGE_BATCH_OK.includes(row.status)
    out[b] = { exit: ok ? 0 : 1, status: row.status, line: `merge-batch: ${row.status} ${b}${row.sha ? ` ${String(row.sha).slice(0, 8)}` : ''}${row.note ? ` — ${row.note}` : ''}`.slice(0, 400) }
  }
  return out
}

/**
 * Land the green branches of a deferred --batch --auto-merge run under the repo-wide merge lock:
 * >= 2 -> ONE merge-batch.mjs (one gate + O(log N) bisect); 1 -> merge-stream.sh. When the repo has no
 * merge-batch.mjs yet, falls back to serial merge-stream.sh calls with an explicit MERGE_BATCH_UNAVAILABLE.
 * Returns `{ [branch]: { exit, line, status? } }`.
 */
export async function runDeferredMerges(branches, { repoRoot, lockDir, env = process.env, spawnSync: spawn = spawnSync, exists = existsSync, say = () => {}, lockDeps } = {}) {
  if (branches.length === 0) return {}
  const run = (cmd) => spawn(cmd[0] === 'node' ? process.execPath : cmd[0], cmd.slice(1), { cwd: repoRoot, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  const serial = () => {
    const out = {}
    for (const b of branches) {
      const cmd = buildMergeCommand(b)
      say(`[kovo-dispatch] MERGE_START branch=${b} cmd=${cmd.join(' ')}`)
      const r = run(cmd)
      out[b] = { exit: r.status ?? 1, line: mergeStatusLine(r, 'merge-stream:') }
    }
    return out
  }
  return withMergeLock(lockDir, () => {
    if (branches.length < 2) return serial()
    if (!exists(join(repoRoot, MERGE_BATCH_SCRIPT))) {
      say(`[kovo-dispatch] MERGE_BATCH_UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing in ${repoRoot}; falling back to ${branches.length} serial merge-stream.sh runs`)
      return serial()
    }
    const cmd = buildMergeBatchCommand(branches)
    say(`[kovo-dispatch] MERGE_BATCH_START branches=${branches.length} cmd=${cmd.join(' ')}`)
    const r = run(cmd)
    const out = parseMergeBatchResult(r, branches)
    say(`[kovo-dispatch] MERGE_BATCH_DONE exit=${r.status ?? 'signal'} landed=${Object.values(out).filter((m) => m.exit === 0).length}/${branches.length}`)
    return out
  }, { ...lockDeps, onWait: () => say(`[kovo-dispatch] MERGE_WAIT batch=${branches.length} lock=${lockDir}`) })
}

// ---------------------------------------------------------------------------------------------
// worker-exec (runs on the placed node)
// ---------------------------------------------------------------------------------------------

/** Swap ONLY the claude `--model` value (dispatch-worker pins `opus`); every other arg is untouched. */
export function rewriteClaudeModelArgs(args, alias) {
  if (!Array.isArray(args) || alias === 'opus') return args
  const isClaude = args.includes('-p') && args.includes('--output-format') && args.includes('stream-json')
  if (!isClaude) return args
  const i = args.findIndex((a, k) => a === '--model' && args[k + 1] === 'opus')
  if (i < 0) return args
  const next = [...args]
  next[i + 1] = alias
  return next
}

export function createModelSpawn(alias, spawnImpl = nodeSpawn) {
  if (alias === 'opus') return spawnImpl
  return (command, args, options) => spawnImpl(command, rewriteClaudeModelArgs(args, alias), options)
}

function parseWorkerExecArgs(argv) {
  const o = {}
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]
    const val = () => {
      if (i + 1 >= argv.length) throw new KovoDispatchUsageError(`worker-exec: ${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '--stream') o.stream = val()
    else if (flag === '--mode') o.mode = choice('worker-exec --mode', val(), DISPATCH_MODES)
    else if (flag === '--model') o.model = choice('worker-exec --model', val(), Object.keys(MODEL_MAP))
    else if (flag === '--base') o.base = val()
    else if (flag === '--local-worktree') o.localWorktree = val()
    else if (flag === '--prompt-b64') o.promptB64 = val()
    else throw new KovoDispatchUsageError(`worker-exec: unknown option ${flag}`)
  }
  if (!o.stream || !STREAM_RE.test(o.stream) || !o.mode || !o.model || !SHA_RE.test(o.base ?? '') || !o.promptB64) {
    throw new KovoDispatchUsageError('worker-exec needs --stream --mode --model --base <sha> --prompt-b64')
  }
  if (o.mode === 'implement' && !o.localWorktree) throw new KovoDispatchUsageError('worker-exec: implement needs --local-worktree')
  return o
}

/** Commit whatever a failed remote implement worker left (never the handoff file / module symlinks). */
function rescueRemoteWorktree(wt, { stream, exitCode, git = defaultGit }) {
  git(wt, ['add', '-A', '--', '.', `:(exclude)${HANDOFF_FILENAME}`, ':(exclude)node_modules', ':(exclude)worker/node_modules'])
  let committed = false
  if (git(wt, ['diff', '--cached', '--quiet']).code !== 0) {
    const ident = git(wt, ['config', 'user.email']).stdout ? [] : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
    const msg = `wip(${stream}): preserve remote worktree after worker exit ${exitCode} (kovo-dispatch rescue)`
    committed = git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', msg]).code === 0
  }
  let handoffB64 = '-'
  const hp = join(wt, HANDOFF_FILENAME)
  if (existsSync(hp)) handoffB64 = Buffer.from(readFileSync(hp, 'utf8'), 'utf8').toString('base64')
  return `${RESCUE_MARKER}exit=${exitCode} committed=${committed ? 1 : 0} handoff_b64=${handoffB64}`
}

export async function runWorkerExec(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const cwd = deps.cwd ?? process.cwd()
  const o = parseWorkerExecArgs(argv)
  const remote = env.KOVO_POOL_REMOTE === '1'
  const node = env.KOVO_POOL_NODE || (remote ? env.KOVO_POOL_HOST || 'remote' : 'local')
  const { alias, expectedModel } = resolveModel(o.model)

  // Fail fast if dispatch-worker stops pinning `--model opus` (the fable seam would silently no-op).
  if (alias !== 'opus') {
    const probe = buildClaudeInvocation({ mode: o.mode, worktree: cwd, prompt: '', baseEnv: {} }).args
    if (rewriteClaudeModelArgs(probe, alias) === probe) {
      stderr.write(`[kovo-dispatch] error: dispatch-worker claude args no longer carry --model opus; cannot pin ${alias}\n`)
      return USAGE_EXIT_CODE
    }
  }

  let worktree = cwd
  if (o.mode === 'implement' && !remote) {
    worktree = o.localWorktree
    const setup = spawnSync('bash', ['scripts/wt-new.sh', '--reuse', `${BRANCH_PREFIX}${o.stream}`, worktree, o.base], { cwd, env, encoding: 'utf8' })
    if (setup.status !== 0) {
      stderr.write(`[kovo-dispatch] error: worktree setup failed for ${o.stream}: ${(setup.stderr || setup.stdout || '').trim().split('\n').slice(-3).join(' | ')}\n`)
      stdout.write(`${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=worktree-setup\n`)
      return 1
    }
  }

  const tmp = mkdtempSync(join(tmpdir(), 'kovo-dispatch-prompt-'))
  const promptFile = join(tmp, 'prompt.md')
  writeFileSync(promptFile, Buffer.from(o.promptB64, 'base64').toString('utf8'), { mode: 0o600 })
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  let captured = ''
  const capture = { write: (chunk) => ((captured += String(chunk)), true) }
  let handle = null
  let res = { exitCode: 1 }
  try {
    res = await (deps.runDispatch ?? runDispatch)(buildWorkerArgv({ mode: o.mode, model: o.model, worktree, promptFile }), {
      env,
      stdout: capture,
      stderr,
      signal: controller.signal,
      spawnImpl: createModelSpawn(alias, deps.spawnImpl),
      onWorkerStart: (info) => {
        handle = (deps.registerWorkerStart ?? registerWorkerStart)(info)
      },
    })
  } finally {
    ;(deps.registerWorkerExit ?? registerWorkerExit)(handle, res.exitCode, { oom: Boolean(res.oom) })
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    rmSync(tmp, { recursive: true, force: true })
  }

  const exitCode = res.exitCode
  const lines = []
  if (exitCode === 0 && READ_ONLY_MODES.includes(o.mode) && res.logPath) {
    let text = null
    try {
      text = extractFinalResult(readFileSync(res.logPath, 'utf8'))
    } catch {
      text = null
    }
    if (text) lines.push(`${RESULT_MARKER}${Buffer.from(text, 'utf8').toString('base64')}`)
  }
  let transportExit = exitCode
  if (remote && o.mode === 'implement' && exitCode !== 0 && exitCode !== ABORT_EXIT_CODE) {
    lines.push(rescueRemoteWorktree(worktree, { stream: o.stream, exitCode, git: deps.git }))
    transportExit = 0 // remote-exec pulls commits back only on exit 0; the RESCUE marker carries the real code
  }
  stdout.write(captured)
  for (const l of lines) stdout.write(`${l}\n`)
  stdout.write(`${DONE_PREFIX} status=${statusForExit(exitCode)} exit=${exitCode} stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node}${lines.some((l) => l.startsWith(RESCUE_MARKER)) ? ' rescued=1' : ''}\n`)
  return transportExit
}

// ---------------------------------------------------------------------------------------------
// job-done hook (local; fires as each job finishes)
// ---------------------------------------------------------------------------------------------

export async function runJobDone(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stderr = deps.stderr ?? process.stderr
  const i = argv.indexOf('--ctx')
  if (i < 0 || !argv[i + 1]) throw new KovoDispatchUsageError('job-done needs --ctx <file>')
  const ctx = JSON.parse(readFileSync(argv[i + 1], 'utf8'))
  const job = ctx.jobs?.[env.JOB_NAME]
  if (!job) return 0
  const node = env.JOB_NODE || 'local'
  let logText = ''
  try {
    logText = env.JOB_LOG ? readFileSync(env.JOB_LOG, 'utf8') : ''
  } catch {
    logText = ''
  }
  const markers = parseJobLog(logText)
  const result = { stream: job.stream, node, exit: resolveJobExit(Number(env.JOB_EXIT), markers), detail: null, out: null, merge: null, worktree: null, handoffPath: null }
  const say = (line) => stderr.write(`${line}\n`)

  if (result.exit === 0 && job.out) {
    if (markers.resultText) {
      mkdirSync(dirname(job.out), { recursive: true })
      writeFileSync(job.out, markers.resultText.endsWith('\n') ? markers.resultText : `${markers.resultText}\n`)
      result.out = job.out
    } else {
      result.exit = 1
      result.detail = 'no-result-text'
    }
  }

  if (markers.rescue && Number(env.JOB_EXIT) === 0) {
    // Remote implement failure: commits are already on agents/<stream>; re-create the preserved worktree here.
    const setup = spawnSync('bash', ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha], { cwd: ctx.repoRoot, env, encoding: 'utf8' })
    if (setup.status === 0) {
      result.worktree = job.localWorktree
      if (markers.rescue.handoff) {
        const record = { ...markers.rescue.handoff, worktree: job.localWorktree, remote: { node, worktree: markers.rescue.handoff.worktree ?? null } }
        result.handoffPath = join(job.localWorktree, HANDOFF_FILENAME)
        writeFileSync(result.handoffPath, `${JSON.stringify(record, null, 2)}\n`)
      }
    } else {
      result.detail = `local worktree re-create failed: ${(setup.stderr || '').trim().split('\n').pop()}`
    }
    if (result.exit === HANDOFF_EXIT_CODE) {
      say(`[kovo-dispatch] HANDOFF_IMMEDIATE job=${job.stream} exit=${HANDOFF_EXIT_CODE} node=${node} worktree=${result.worktree ?? '-'} handoff=${result.handoffPath ?? '-'} log=${env.JOB_LOG ?? '-'}`)
    } else {
      say(`[kovo-dispatch] REMOTE_FAILED_PRESERVED job=${job.stream} exit=${result.exit} node=${node} worktree=${result.worktree ?? '-'} log=${env.JOB_LOG ?? '-'}`)
    }
  }

  // Remote implement with zero new commits pulls nothing back: report it instead of merging a missing branch.
  const branchMissing = job.mode === 'implement' && result.exit === 0 && job.branch && (deps.git ?? defaultGit)(ctx.repoRoot, ['show-ref', '--verify', '--quiet', `refs/heads/${job.branch}`]).code !== 0
  if (branchMissing) result.detail = 'no-commits'

  if (result.exit === 0 && job.autoMerge && !branchMissing && job.deferMerge) {
    result.mergePending = true
    say(`[kovo-dispatch] MERGE_DEFERRED job=${job.stream} branch=${job.branch} (lands with the batch via ${MERGE_BATCH_SCRIPT})`)
  } else if (result.exit === 0 && job.autoMerge && !branchMissing) {
    const cmd = buildMergeCommand(job.branch)
    const merged = await withMergeLock(ctx.mergeLockDir, () => {
      say(`[kovo-dispatch] MERGE_START job=${job.stream} cmd=${cmd.join(' ')}`)
      const r = (deps.spawnSync ?? spawnSync)(cmd[0], cmd.slice(1), { cwd: ctx.repoRoot, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
      return { exit: r.status ?? 1, line: mergeStatusLine(r, 'merge-stream:') }
    }, { onWait: () => say(`[kovo-dispatch] MERGE_WAIT job=${job.stream} lock=${ctx.mergeLockDir}`) })
    result.merge = merged
    say(`[kovo-dispatch] MERGE_DONE job=${job.stream} exit=${merged.exit} ${merged.line}`)
    if (merged.exit !== 0) {
      result.exit = merged.exit
      result.detail = 'merge-failed'
    }
  }
  writeFileSync(join(ctx.resultsDir, `${job.stream}.json`), JSON.stringify(result))
  return 0
}

// ---------------------------------------------------------------------------------------------
// Dispatcher main
// ---------------------------------------------------------------------------------------------

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

export function formatSummary(rows, exitCode) {
  const ok = rows.filter((r) => r.exit === 0).length
  const handoff = rows.filter((r) => r.exit === HANDOFF_EXIT_CODE).length
  const merged = rows.filter((r) => r.merge?.exit === 0).length
  const lines = [`[kovo-dispatch] DONE exit=${exitCode} jobs=${rows.length} ok=${ok} handoff=${handoff} failed=${rows.length - ok - handoff} merged=${merged}`]
  lines.push('STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG')
  for (const r of rows) {
    const status = [r.detail ?? statusForExit(r.exit), r.merge ? `merge=${r.merge.exit}` : '', r.out ? `out=${r.out}` : '', r.worktree ? `worktree=${r.worktree}` : '']
      .filter(Boolean)
      .join(' ')
    lines.push(`${r.stream} | ${r.mode} | ${r.model} | ${r.node ?? '-'} | ${r.exit} | ${clip(status, 240)} | ${r.log ?? '-'}`)
    if (r.exit !== 0 && r.tail) {
      const tail = r.tail.split('\n').filter((l) => l.trim() && !l.startsWith(RESULT_MARKER) && !l.startsWith(RESCUE_MARKER)).slice(-8)
      for (const t of tail) lines.push(`    ${clip(t, 300)}`)
    }
  }
  return `${lines.join('\n')}\n`
}

export async function runKovoDispatch(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const cwd = deps.cwd ?? process.cwd()
  let opts
  let plan
  try {
    opts = parseDispatchArgs(argv, { env, cwd })
    if (opts.help) {
      stdout.write(USAGE)
      return 0
    }
    const ctx = resolveRepoContext(cwd, { env, git: deps.git })
    plan = buildDispatchPlan(opts, ctx)
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) {
      stderr.write(`[kovo-dispatch] error: ${err.message}\n\n${USAGE}`)
      return USAGE_EXIT_CODE
    }
    throw err
  }
  if (opts.dryRun) {
    stdout.write(`${JSON.stringify(plan, null, 2)}\n`)
    return 0
  }
  try {
    ;(deps.loadPoolConfig ?? loadPoolConfig)({ env }) // fail fast on a malformed pool registry
  } catch (err) {
    if (!(err instanceof PoolConfigError)) throw err
    stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return USAGE_EXIT_CODE
  }

  const tmp = mkdtempSync(join(tmpdir(), 'kovo-dispatch-run-'))
  const resultsDir = join(tmp, 'results')
  mkdirSync(resultsDir)
  const ctxFile = join(tmp, 'ctx.json')
  const jobCtx = Object.fromEntries(
    plan.jobs.map((j) => [
      j.stream,
      { stream: j.stream, mode: j.mode, branch: j.branch, baseSha: j.baseSha, localWorktree: j.local.worktree, out: j.out ?? null, autoMerge: Boolean(j.autoMerge), deferMerge: Boolean(j.autoMerge?.deferred) },
    ]),
  )
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: plan.repoRoot, mergeLockDir: plan.mergeLock, resultsDir, jobs: jobCtx }), { mode: 0o600 })
  const hookCmd = `${shellQuote(process.execPath)} ${shellQuote(SELF)} job-done --ctx ${shellQuote(ctxFile)}`
  stderr.write(
    `[kovo-dispatch] start jobs=${plan.jobs.length} pool=${plan.pool} base=${plan.baseSha.slice(0, 8)} auto_merge=${plan.autoMerge ? 1 : 0} ${plan.jobs.map((j) => `${j.stream}:${j.mode}/${j.model}${j.placement.pinnedLocal ? '@local' : ''}`).join(' ')}\n`,
  )
  try {
    const sink = { write: () => true } // run-batch's own table is replaced by the summary below
    const { jobs } = await (deps.runBatch ?? runBatch)(buildRunBatchOptions(plan, { hookCmd }), { env, stdout: sink, stderr, hookDrainMs: HOOK_DRAIN_MS })
    const rows = jobs.map((bj) => {
      const p = plan.jobs.find((j) => j.stream === bj.name)
      let hook = null
      try {
        hook = JSON.parse(readFileSync(join(resultsDir, `${bj.name}.json`), 'utf8'))
      } catch {
        hook = null
      }
      let logText = ''
      try {
        logText = readFileSync(bj.logPath, 'utf8')
      } catch {
        logText = ''
      }
      const exit = hook ? hook.exit : resolveJobExit(bj.exit ?? 1, parseJobLog(logText))
      return { stream: bj.name, mode: p.mode, model: p.model, branch: p.branch, mergePending: Boolean(hook?.mergePending), node: bj.node ?? hook?.node, exit, detail: hook?.detail ?? null, merge: hook?.merge ?? null, out: hook?.out ?? null, worktree: hook?.worktree ?? null, log: bj.logPath, tail: bj.tail ?? '' }
    })
    const pending = rows.filter((r) => r.mergePending && r.exit === 0)
    if (pending.length > 0) {
      const merges = await runDeferredMerges(
        pending.map((r) => r.branch),
        { repoRoot: plan.repoRoot, lockDir: plan.mergeLock, env, spawnSync: deps.mergeSpawnSync, exists: deps.mergeScriptExists, say: (l) => stderr.write(`${l}\n`) },
      )
      for (const r of pending) {
        r.merge = merges[r.branch] ?? { exit: 1, line: 'merge: no result' }
        stderr.write(`[kovo-dispatch] MERGE_DONE job=${r.stream} exit=${r.merge.exit} ${r.merge.line}\n`)
        if (r.merge.exit !== 0) {
          r.exit = r.merge.exit
          r.detail = 'merge-failed'
        }
      }
    }
    const order = [...rows].sort((a, b) => (jobs.find((j) => j.name === a.stream)?.endedAt ?? 0) - (jobs.find((j) => j.name === b.stream)?.endedAt ?? 0))
    const exitCode = finalExitCode(order.map((r) => r.exit))
    stdout.write(formatSummary(rows, exitCode))
    return exitCode
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

async function main() {
  const [sub, ...rest] = process.argv.slice(2)
  try {
    if (sub === 'worker-exec') process.exitCode = await runWorkerExec(rest)
    else if (sub === 'job-done') process.exitCode = await runJobDone(rest)
    else process.exitCode = await runKovoDispatch(process.argv.slice(2))
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) {
      process.stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
}

/** Entry check by realpath, so a symlinked scripts/ dir (or worktree link) still runs main(). */
function invokedDirectly() {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(SELF)
  } catch {
    return pathToFileURL(resolve(process.argv[1])).href === import.meta.url
  }
}

if (invokedDirectly()) {
  main().catch((err) => {
    process.stderr.write(`[kovo-dispatch] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}

