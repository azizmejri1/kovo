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
 *                              (`local` vs every headless kovo-worker-*) and never piles onto `local` by default;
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
 * The run-level `job-done` hook (run-batch `--on-job-done`) fires the moment each job finishes: writes
 * `--out`, prints HANDOFF_IMMEDIATE for rescued remote handoffs, and with `--auto-merge` runs
 * `scripts/merge-stream.sh agents/<stream>` under a repo-wide merge lock. A `--batch` with >= 2 auto-merge
 * implement jobs defers those merges to ONE `scripts/merge-batch.mjs` run after the batch. Merge plumbing:
 * scripts/lib/kovo-dispatch-merge.mjs. `--auto-repair <N>` hot-resumes mechanical merge bounces and
 * `--dag <dag.json>` runs an eager dependency DAG (scripts/lib/kovo-dispatch-dag.mjs). `--target-branch <ref>`
 * (+ `--promote-main`) lands jobs on an integration branch instead of main; a transient `<synthetic>` exit-42
 * frame (safetyStops 0) retries once (research too: its out-of-repo handoff is relayed back through the job log)
 * along a placement ladder (headless siblings before `local`); a node whose job ended keeps a short cooldown lease;
 * tight (>= 720L) cited files get a headroom warning (scripts/lib/kovo-dispatch-helpers.mjs).
 * Claude jobs (`--job-kind`) pass the usage-quota lane gate (scripts/lib/pool-disk-quota.mjs) before dispatch;
 * `--target-mirror <dir>` runs a read-only research/review audit inside an external repo mirror (local only).
 *
 * Zero dependencies. Pure helpers are exported for hermetic tests; the CLI runs only when executed.
 * Exit: 0 all clean; 42 when the only failures are exit-42 handoffs; 2 usage; else first failure.
 */

import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { ensureKovoTmpEnv, KOVO_TMPDIR_SHELL_PRELUDE, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildClaudeInvocation, HANDOFF_EXIT_CODE, HANDOFF_FILENAME, RESEARCH_HANDOFF_DIRNAME } from './dispatch-worker.mjs'
import { registerWorkerExit, registerWorkerStart, runDispatch } from './dispatch-worker.mjs'
import { DEFAULT_AUTO_REPAIR, MAX_AUTO_REPAIR, parseDagManifest, repairMergeFailedRow, runDagDispatch } from './lib/kovo-dispatch-dag.mjs'
import { PREFLIGHT_REVIEW_USAGE, PREMERGE_FLAGS, premergeJobCtx, premergePlan } from './lib/kovo-dispatch-preflight-review.mjs'
import { runPreMergeChain, validatePremergeOpts } from './lib/kovo-dispatch-preflight-review.mjs'
import { DEFAULT_RED_LOCK_WAIT_SEC, MAX_RED_LOCK_WAIT_SEC } from './lib/kovo-dispatch-dag.mjs'
import { MERGE_BATCH_SCRIPT, MERGE_LOCK_NAME, MERGE_LOCK_TIMEOUT_MS, MERGE_REMOTE_GATE } from './lib/kovo-dispatch-results.mjs'
import { buildMergeBatchCommand, buildMergeCommand, runDeferredMerges } from './lib/kovo-dispatch-results.mjs'
import { ABORT_EXIT_CODE, DONE_PREFIX, KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER } from './lib/kovo-dispatch-results.mjs'
import { defaultGit, extractFinalResult, finalExitCode, formatSummary, parseJobLog, readOr } from './lib/kovo-dispatch-results.mjs'
import { mergeFailureDetail, resolveJobExit, runJobDone, statusForExit } from './lib/kovo-dispatch-results.mjs'
import { runMergeStream, runPreGateOxfmtAll, withMergeLock } from './lib/kovo-dispatch-results.mjs'
import { branchStartTip, rescueWipSubject, withSeamContractPreamble } from './lib/kovo-dispatch-velocity.mjs'
import {
  checkpointDirtyResumes,
  checkpointWorktree,
  createProgressPassthrough,
  timeoutCheckpointSubject,
} from './lib/kovo-dispatch-timeout-rescue.mjs'
import { applyPathPreflight, indexTrackedFiles, listTrackedFiles } from './lib/dispatch-preflight.mjs'
import { applyFileSizePreflight, buildPromoteCommand, ensureTargetBranch, fastMergeOntoTarget } from './lib/kovo-dispatch-helpers.mjs'
import { classifySyntheticHandoff, formatTargetBranchPlan, readFreshHandoff, repoLineCounter } from './lib/kovo-dispatch-helpers.mjs'
import { recordCooldownLease, retryPlacementLadder, targetBranchProblem, targetLockDir } from './lib/kovo-dispatch-helpers.mjs'
import { ALLOW_RAW_SECURITY_TERMS_FLAG, formatBriefLintFailure, lintDispatchJobs } from './check-worker-brief.mjs'
import { JOB_PROFILES, PoolConfigError, REMOTE_PATH_PREFIX, WAIT_EXIT_CODE, loadPoolConfig, shellQuote, validateBranchName } from './pool-scheduler.mjs'
import { QUOTA_LANES, defaultQuotaLane, quotaAdmission, readUsageQuota } from './lib/pool-disk-quota.mjs'
import { MirrorSpecError, resolveTargetMirror } from './lib/oss-mirror-cache.mjs'
import { MAX_JOB_TIMEOUT_SEC, TIMEOUT_EXIT_CODE, createInflightLedger, poolOffByEnv, runBatch } from './run-batch.mjs'
import { POOL_UNAVAILABLE_EXIT_CODE } from './run-batch.mjs'

export const SELF = fileURLToPath(import.meta.url)
export const SELF_REL = 'scripts/kovo-dispatch.mjs'
export const USAGE_EXIT_CODE = 2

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
/** Claude-backed pool job kinds a dispatch may declare (`--job-kind`); `--target-mirror` audits default to code-audit. */
export const DISPATCH_JOB_KINDS = Object.freeze(Object.keys(JOB_PROFILES).filter((k) => JOB_PROFILES[k].requiresClaude))
/** worker-exec relays a research handoff record (written outside the repo) through the job log on this line. */
export const RESEARCH_HANDOFF_MARKER = '[kovo-dispatch] RESEARCH_HANDOFF b64='
export const BRANCH_PREFIX = 'agents/'
/** Prompts travel inside the job command (one SSH argv string; Linux MAX_ARG_STRLEN = 128 KiB). */
export const MAX_PROMPT_BYTES = 48 * 1024
export const ANTHROPIC_ENV_FILE = '$HOME/.config/kovo/anthropic-env.sh'
/** run-batch waits this long for job-done hooks (serialized merges) before printing the batch summary. */
export const HOOK_DRAIN_MS = MERGE_LOCK_TIMEOUT_MS
export { parseMergeBatchResult, runDeferredMerges, withMergeLock } from './lib/kovo-dispatch-results.mjs'
export { KovoDispatchUsageError, RESCUE_MARKER, RESULT_MARKER, extractFinalResult, finalExitCode } from './lib/kovo-dispatch-results.mjs'
export { parseJobLog, resolveJobExit, runJobDone } from './lib/kovo-dispatch-results.mjs'

const STREAM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SHA_RE = /^[0-9a-f]{40}$/
/** Local-only resume tip handoff (older worker-exec versions ignore unknown env, unlike unknown flags). */
const RESUME_TIP_ENV = 'KOVO_RESUME_TIP'
const JOB_KEYS = new Set(['stream', 'promptFile', 'model', 'mode', 'out', 'kernelReview', 'targetMirror', 'jobKind', 'lane'])
JOB_KEYS.add('allowRawSecurityTerms')

export const USAGE = `Usage:
  node scripts/kovo-dispatch.mjs --stream <name> --prompt-file <path> [--model opus|fable]
      [--mode implement|research|review] [--out <path>] [--pool auto|local|remote] [--auto-merge | --enqueue-merge]
      [--kernel-review] [--preflight-review] [--timeout-sec <n>] [--dry-run] [--target-mirror <dir>] [--job-kind <kind>]
      [--lane <lane>] [--no-seam-preamble] [--allow-raw-security-terms]
  node scripts/kovo-dispatch.mjs --batch <jobs.json> | --dag <dag.json> [--pool auto|local|remote]
      [--auto-merge] [--kernel-review] [--auto-repair <n>] [--timeout-sec <n>] [--red-lock-wait-sec <n>] [--dry-run]
      [--target-branch <ref> [--promote-main]] [--preflight-review] [--enqueue-merge]

One declarative Claude Code dispatcher for the compute pool (local + the headless workers). Every job (a
single job too) is placed by scripts/pool-scheduler.mjs on the node with the most headroom and runs
scripts/dispatch-worker.mjs (pinned-model watchdog, 12G MemoryMax, exit-42 handoff) there.

  --stream <name>        Stream name ([A-Za-z0-9._-], max 64). implement writes branch agents/<name>.
  --prompt-file <path>   UTF-8 brief (max ${MAX_PROMPT_BYTES} bytes).
  --model opus|fable     opus -> claude-opus-5-5 (default); fable -> claude-fable-5-2.
  --mode <m>             implement (default): own worktree + branch agents/<stream>;
                         research | review: read-only (Read,Grep,Glob), no commits.
  --out <path>           research/review: write the worker's final result text here (local path).
  --target-mirror <dir>  research/review: run the read-only worker INSIDE this external repo mirror (e.g. a
                         $HOME/.cache/kovo/oss-mirrors/<slug>/<sha> checkout); pins the job local. Default kind code-audit.
  --job-kind <kind>      Pool job kind for placement + quota (${DISPATCH_JOB_KINDS.join(' | ')}; default ${JOB_KIND}).
  --lane <lane>          Usage-quota lane: ${Object.keys(QUOTA_LANES).join(' | ')} (default: review -> r305-review,
                         else standard). ~/.config/kovo/usage-quota.json tiers: full (weekly > 25% and 5h > 20%) runs
                         every lane; priority_and_r305 (weekly 10-25%) runs r305-review + priority; r305_only (< 10%)
                         runs only r305-review. A gated job is not spawned: STATUS quota-gated:<tier>, exit ${WAIT_EXIT_CODE}.
  --batch <jobs.json>    JSON array of {"stream", "promptFile", "model"?, "mode"?, "out"?, "kernelReview"?,
                         "targetMirror"?, "jobKind"?, "lane"?}; relative
                         paths resolve against the manifest's directory. Unknown keys are rejected.
  --dag <dag.json>       Dependency DAG: --batch fields plus "id"? (default stream), "dependsOn"?: [ids],
                         "autoMerge"? (per-job override) or a local {"id", "cmd", "dependsOn"?} shell job.
                         Validated up front (missing ref / cycle). Each job starts the moment its upstreams
                         succeed (and merge, when auto-merge applies); a failure skips only its transitive
                         dependents (skipped-upstream-failed). --dry-run prints the topological wave plan.
  --pool <mode>          auto (default; local under CI / KOVO_POOL_OFF=1) | local | remote.
  --auto-merge           implement jobs that exit 0: bash scripts/merge-stream.sh agents/<stream>
                         --remote-gate ${MERGE_REMOTE_GATE}, serialized by a repo-wide merge lock. A --batch
                         with >= 2 implement jobs lands every green branch through ONE
                         node ${MERGE_BATCH_SCRIPT} <branches...> --remote-gate ${MERGE_REMOTE_GATE} (one gate,
                         O(log N) bisect) after the batch; a single green branch uses merge-stream.sh.
                         Before any merge, a clean branch failing check-oxfmt-changed on formatting only gets
                         a "style: auto-oxfmt before merge gate" commit (PRE_GATE_OXFMT, zero LLM).
  --auto-repair <n>      Mechanical merge bounces (oxfmt, check-unwired, ratchets, function growth, tsc,
                         fast tests, conflict / moved main) rebase agents/<stream> onto main and re-dispatch a
                         focused repair worker on the same local worktree, then re-merge, up to n times
                         (default ${DEFAULT_AUTO_REPAIR} with --auto-merge; 0 disables). Red main / R3-05 kernel review never repair.
                         BLOCKED_OPUS_REVIEW with structured P0 findings repairs at most once (else it stops).
  --no-seam-preamble     Do not append the 8-Rule seam-contract checklist to implement briefs.
  --allow-raw-security-terms  Do not block on scripts/check-worker-brief.mjs findings (per job:
                         "allowRawSecurityTerms": true). Default: BRIEF_LINT_FAIL exits ${USAGE_EXIT_CODE} before any spawn.
  --kernel-review        implement jobs that exit 0 and touch scripts/kernel-manifest.json files: a fresh
                         independent claude-opus-5-5 session runs the R3-05 review on agents/<stream>, then
                         check-kernel-review.ts (--base main and --fail-on-pending) must pass, else the job
                         fails closed and never merges. Per job: "kernelReview": true|false.
${PREFLIGHT_REVIEW_USAGE.trimEnd()}
  --timeout-sec <n>      Kill a job (or --dag cmd job) still running after n seconds (exit ${TIMEOUT_EXIT_CODE}).
  --red-lock-wait-sec <n> --dag: a job whose merge is blocked by main-red.lock waits up to n seconds
                         (default ${DEFAULT_RED_LOCK_WAIT_SEC}; DAG_WAIT_RED_MAIN) for the lock to clear, then
                         re-merges before its dependents are skipped.
  --target-branch <ref>  Integration branch (e.g. agents/c25-int; created from main when absent). Jobs branch
                         from its current HEAD; with --auto-merge each green implement job fast-merges onto <ref>
                         (no main gate; serialized by a per-target lock), so --dag dependents start from the
                         updated <ref>. A conflicting landing fails the job (no auto-repair onto <ref>).
  --promote-main         With --target-branch + --auto-merge: once every job succeeded, ONE
                         bash scripts/merge-stream.sh <ref> --remote-gate ${MERGE_REMOTE_GATE} lands <ref> on main.
  Path preflight: backticked src/ scripts/ tests/ packages/ paths in a brief that are not tracked at
                         HEAD but uniquely match a tracked file get a "## Path Preflight Notes" section;
                         cited src/ scripts/ files at >= 720 lines get a "## File-Size Headroom Warning".
  Transient retry: an implement/review/research exit 42 whose ${HANDOFF_FILENAME} reason is only
                         model-mismatch:assistant:<synthetic> with safetyStops 0 is re-run ONCE before surfacing 42
                         (safetyStops > 0 never retries) along a placement ladder: the failed worker's headless
                         siblings (any headless worker after a local failure), then local (--pool remote: headless
                         only); each next step runs only when the previous had no eligible node (exit ${POOL_UNAVAILABLE_EXIT_CODE}).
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
  if (raw.kernelReview !== undefined && typeof raw.kernelReview !== 'boolean') {
    throw new KovoDispatchUsageError(`${where} (${stream}): kernelReview must be a boolean`)
  }
  const allowRaw = raw.allowRawSecurityTerms
  if (allowRaw !== undefined && typeof allowRaw !== 'boolean') {
    throw new KovoDispatchUsageError(`${where} (${stream}): allowRawSecurityTerms must be a boolean`)
  }
  if (raw.jobKind !== undefined) choice(`${where} (${stream}) jobKind`, raw.jobKind, DISPATCH_JOB_KINDS)
  if (raw.lane !== undefined) choice(`${where} (${stream}) lane`, raw.lane, Object.keys(QUOTA_LANES))
  const mirrorAt = { baseDir, where, stream }
  const targetMirror = raw.targetMirror === undefined ? undefined : normalizeTargetMirror(raw.targetMirror, mode, mirrorAt)
  return {
    ...(targetMirror ? { targetMirror } : {}),
    ...(raw.jobKind !== undefined ? { jobKind: raw.jobKind } : {}),
    ...(raw.lane !== undefined ? { lane: raw.lane } : {}),
    stream,
    promptFile: resolve(baseDir, promptFile),
    model,
    mode,
    ...(raw.out !== undefined ? { out: resolve(baseDir, raw.out) } : {}),
    ...(raw.kernelReview !== undefined ? { kernelReview: raw.kernelReview } : {}),
    ...(allowRaw !== undefined ? { allowRawSecurityTerms: allowRaw } : {}),
  }
}

/** `--target-mirror`: read-only modes only; an existing local directory (resolved against `baseDir`). */
function normalizeTargetMirror(dir, mode, { baseDir, where, stream }) {
  if (!READ_ONLY_MODES.includes(mode)) throw new KovoDispatchUsageError(`${where} (${stream}): targetMirror only applies to research/review`)
  try {
    return resolveTargetMirror(dir, { cwd: baseDir })
  } catch (err) {
    if (!(err instanceof MirrorSpecError)) throw err
    throw new KovoDispatchUsageError(`${where} (${stream}): ${err.message}`)
  }
}

const SINGLE_FLAGS = { '--stream': 'stream', '--prompt-file': 'promptFile', '--model': 'model', '--mode': 'mode', '--out': 'out' }
Object.assign(SINGLE_FLAGS, { '--target-mirror': 'targetMirror', '--job-kind': 'jobKind', '--lane': 'lane' })
const BOOL_FLAGS = { '--dry-run': 'dryRun', '--auto-merge': 'autoMerge', '--kernel-review': 'kernelReview' }
Object.assign(BOOL_FLAGS, { '--promote-main': 'promoteMain', '--no-seam-preamble': 'noSeamPreamble' }, PREMERGE_FLAGS)
BOOL_FLAGS[ALLOW_RAW_SECURITY_TERMS_FLAG] = 'allowRawSecurityTerms'

function intFlag(flag, v, min, max) {
  if (!/^\d{1,7}$/.test(v) || Number(v) < min || Number(v) > max) {
    throw new KovoDispatchUsageError(`${flag} must be an integer ${min}..${max} (got ${JSON.stringify(v)})`)
  }
  return Number(v)
}

function readManifest(flag, file, { readFile, cwd }) {
  const path = resolve(cwd, file)
  try {
    return { path, list: JSON.parse(readFile(path)) }
  } catch (err) {
    throw new KovoDispatchUsageError(`cannot read ${flag} ${file}: ${err?.message ?? err}`)
  }
}

/** Parse dispatcher argv. `readFile` and `env` are injectable (env only picks the default pool). */
export function parseDispatchArgs(argv, { readFile = (p) => readFileSync(p, 'utf8'), env = {}, cwd = process.cwd() } = {}) {
  const opts = {
    jobs: [], dag: null, pool: undefined, autoMerge: false, kernelReview: false, autoRepair: undefined,
    timeoutSec: undefined, redLockWaitSec: undefined, dryRun: false, help: false, targetBranch: null, promoteMain: false,
  }
  const single = {}
  let batch
  let dag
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
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (BOOL_FLAGS[flag]) opts[BOOL_FLAGS[flag]] = true
    else if (flag === '--target-branch') opts.targetBranch = take()
    else if (SINGLE_FLAGS[flag]) single[SINGLE_FLAGS[flag]] = take()
    else if (flag === '--batch') batch = take()
    else if (flag === '--dag') dag = take()
    else if (flag === '--pool') opts.pool = choice('--pool', take(), POOL_CHOICES)
    else if (flag === '--timeout-sec') opts.timeoutSec = intFlag('--timeout-sec', take(), 1, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--auto-repair') opts.autoRepair = intFlag('--auto-repair', take(), 0, MAX_AUTO_REPAIR)
    else if (flag === '--red-lock-wait-sec') opts.redLockWaitSec = intFlag('--red-lock-wait-sec', take(), 0, MAX_RED_LOCK_WAIT_SEC)
    else throw new KovoDispatchUsageError(flag.startsWith('-') ? `unknown option ${flag}` : `unexpected argument ${JSON.stringify(flag)}`)
  }
  if (opts.help) return opts
  const singleGiven = Object.keys(single).length > 0
  if (batch !== undefined && dag !== undefined) throw new KovoDispatchUsageError('--batch cannot be combined with --dag')
  const manifestFlag = batch !== undefined ? '--batch' : '--dag'
  if ((batch ?? dag) !== undefined && singleGiven) {
    const flags = Object.keys(single).map((k) => `--${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`)
    throw new KovoDispatchUsageError(`${manifestFlag} cannot be combined with ${flags.join(', ')} (put them in the manifest)`)
  }
  if (dag !== undefined) {
    const { path, list } = readManifest('--dag', dag, { readFile, cwd })
    opts.dag = parseDagManifest(list, { baseDir: dirname(path), normalizeJob, UsageError: KovoDispatchUsageError })
    opts.jobs = opts.dag.filter((n) => n.job).map((n) => n.job)
  } else if (batch !== undefined) {
    const { path, list } = readManifest('--batch', batch, { readFile, cwd })
    if (!Array.isArray(list) || list.length === 0) throw new KovoDispatchUsageError(`--batch ${batch} must be a non-empty JSON array of jobs`)
    list.forEach((raw, i) => opts.jobs.push(normalizeJob(raw, { baseDir: dirname(path), where: `--batch[${i}]` })))
  } else {
    if (!single.stream || !single.promptFile) throw new KovoDispatchUsageError('need --stream <name> --prompt-file <path>, or --batch / --dag')
    opts.jobs.push(normalizeJob(single, { baseDir: cwd, where: 'job' }))
  }
  const seen = new Set()
  for (const j of opts.jobs) {
    if (seen.has(j.stream)) throw new KovoDispatchUsageError(`duplicate stream ${JSON.stringify(j.stream)}`)
    seen.add(j.stream)
  }
  opts.pool ??= poolOffByEnv(env) ? 'local' : 'auto'
  validateTargetOpts(opts)
  validatePremergeOpts(opts, KovoDispatchUsageError)
  return opts
}

function validateTargetOpts(opts) {
  if (opts.promoteMain && !opts.targetBranch) throw new KovoDispatchUsageError('--promote-main requires --target-branch <ref>')
  if (opts.promoteMain && !opts.autoMerge) {
    throw new KovoDispatchUsageError('--promote-main requires --auto-merge (nothing would land on the target branch)')
  }
  if (opts.targetBranch === null) return
  const problem = targetBranchProblem(opts.targetBranch)
  if (problem) throw new KovoDispatchUsageError(`--target-branch: ${problem}`)
  const clash = opts.jobs.find((j) => `${BRANCH_PREFIX}${j.stream}` === opts.targetBranch)
  if (clash) throw new KovoDispatchUsageError(`--target-branch ${opts.targetBranch} is also job ${clash.stream}'s own branch`)
}

/** Effective --auto-repair budget for a job: explicit value, else 2 under auto-merge, else 0. */
const repairBudget = (opts, autoMerge) => (autoMerge ? opts.autoRepair ?? DEFAULT_AUTO_REPAIR : 0)

export function resolveModel(model) {
  const m = MODEL_MAP[model]
  if (!m) throw new KovoDispatchUsageError(`unknown model ${JSON.stringify(model)} (use ${Object.keys(MODEL_MAP).join('|')})`)
  return m
}

// ---------------------------------------------------------------------------------------------
// Repo context + plan (pure given the injected git runner)
// ---------------------------------------------------------------------------------------------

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
  const branchTip = (branch) => {
    const r = git(repoRoot, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
    return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
  }
  return {
    repoRoot,
    commonDir,
    mainRepo,
    worktreesDir,
    headSha: head.stdout,
    worktreeByBranch: parseWorktreeList(wtList.stdout),
    branchExists,
    branchTip,
    worktreeDirty: (wt) => worktreeIsDirty(wt, git),
    selfInHead,
    mergeLockDir: join(commonDir, MERGE_LOCK_NAME),
  }
}

/** Fail-closed dirtiness probe: uncommitted (staged, unstaged, or untracked) edits, or an unreadable status. */
export function worktreeIsDirty(wt, git = defaultGit) {
  const st = git(wt, ['status', '--porcelain'])
  return st.code !== 0 || Boolean(st.stdout?.trim())
}

/**
 * Re-attach a resume worktree that was detached for a remote run so it lands on agents/<stream>'s
 * (pulled-back) tip. Never clobbers: a dirty or foreign-branch worktree is refused with a reason.
 */
export function reattachResumeWorktree({ worktree, branch, git = defaultGit, exists = existsSync }) {
  if (!worktree || !exists(worktree)) return { ok: true, action: 'absent' }
  const sym = git(worktree, ['symbolic-ref', '-q', 'HEAD'])
  if (sym.code === 0) {
    if (sym.stdout === `refs/heads/${branch}`) return { ok: true, action: 'attached' }
    return { ok: false, reason: `worktree is on ${sym.stdout || 'another branch'}` }
  }
  if (worktreeIsDirty(worktree, git)) return { ok: false, reason: 'uncommitted edits in the detached worktree' }
  const co = git(worktree, ['checkout', '-q', branch])
  return co.code === 0 ? { ok: true, action: 'reattached' } : { ok: false, reason: `git checkout ${branch} failed` }
}

/** Detach a CLEAN resume worktree so the remote pull-back can update agents/<stream> (git refuses a checked-out ref). */
export function detachResumeWorktree({ worktree, git = defaultGit }) {
  if (worktreeIsDirty(worktree, git)) return { ok: false, reason: 'worktree became dirty before dispatch' }
  return git(worktree, ['checkout', '-q', '--detach']).code === 0 ? { ok: true } : { ok: false, reason: 'git checkout --detach failed' }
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
 * TMPDIR / KOVO_TMPDIR default to `$HOME/.cache/kovo/tmp` on whichever node runs it.
 */
export function buildJobCommand({ stream, mode, model, baseSha, localWorktree, promptB64, resumeTip = null, targetMirror = null }) {
  const args = [
    'worker-exec',
    '--stream', stream,
    '--mode', mode,
    '--model', model,
    '--base', baseSha,
    ...(localWorktree ? ['--local-worktree', localWorktree] : []),
    ...(targetMirror ? ['--target-mirror', targetMirror] : []),
    '--prompt-b64', promptB64,
  ]
  if (resumeTip && !SHA_RE.test(resumeTip)) throw new KovoDispatchUsageError(`resume tip must be a commit sha: ${resumeTip}`)
  return [
    // Scratch on the executing node's $HOME (remote nodes too), never the inode-capped /tmp tmpfs.
    KOVO_TMPDIR_SHELL_PRELUDE,
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH; if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi; fi`,
    // The resume tip rides a local-only env var, never a CLI flag: a remote worktree is a fresh checkout of the
    // branch tip whose (possibly older) worker-exec rejects unknown flags, and it never needs re-attaching.
    ...(resumeTip ? [`if [ "\${KOVO_POOL_REMOTE:-0}" != 1 ]; then ${RESUME_TIP_ENV}=${resumeTip}; export ${RESUME_TIP_ENV}; fi`] : []),
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    `exec node ${SELF_REL} ${args.map(shellQuote).join(' ')}`,
  ].join('\n')
}

/**
 * Why an implement job must stay local (null = remote-eligible). An existing CLEAN agents/<stream>
 * resumes remotely from its branch tip; only uncommitted local edits (or an explicit `--pool local` /
 * KOVO_POOL_OFF=1, which parseDispatchArgs maps to `local`) pin it. Probes a ctx lacks fail closed.
 */
export function localPinReason(job, ctx, { pool } = {}) {
  if (!ctx.selfInHead) return `${SELF_REL} is not committed in HEAD (remote worktrees would lack it)`
  if (job.targetMirror) return `target mirror ${job.targetMirror} is a local read-only directory`
  if (job.mode !== 'implement') return null
  const branch = `${BRANCH_PREFIX}${job.stream}`
  const wt = ctx.worktreeByBranch.get(branch)
  if (wt === undefined && !ctx.branchExists(branch)) return null
  if (pool === 'local') return `${branch} resumes locally (--pool local / KOVO_POOL_OFF=1)`
  if (typeof ctx.branchTip !== 'function' || !ctx.branchTip(branch)) return `${branch} tip cannot be resolved (resume locally)`
  if (wt !== undefined && (typeof ctx.worktreeDirty !== 'function' || ctx.worktreeDirty(wt))) {
    return `${branch} is checked out at ${wt} with uncommitted changes (resume locally; never clobbered by a remote pull-back)`
  }
  return null
}

/** Remote resume of an existing clean agents/<stream>: ship its tip, detach a checked-out worktree meanwhile. */
function resumeFor(branch, ctx, remoteEligible) {
  if (!branch || !remoteEligible) return null
  const wt = ctx.worktreeByBranch.get(branch)
  if (wt === undefined && !ctx.branchExists(branch)) return null
  const branchTipSha = ctx.branchTip(branch)
  return branchTipSha ? { branch, branchTipSha, worktree: wt ?? null, detachDuringRemote: wt !== undefined } : null
}

/** Pure plan for one job. `prompt` is the brief text. */
export function buildJobPlan(job, ctx, opts = {}) {
  const { prompt, pool = 'auto', autoMerge = false, kernelReview = false, pathPreflight = [], fileSizeWarnings = [], seamPreamble } = opts
  const promptBytes = Buffer.byteLength(prompt, 'utf8')
  if (promptBytes === 0) throw new KovoDispatchUsageError(`${job.stream}: prompt file ${job.promptFile} is empty`)
  if (promptBytes > MAX_PROMPT_BYTES) throw new KovoDispatchUsageError(`${job.stream}: prompt is ${promptBytes} bytes (max ${MAX_PROMPT_BYTES}); trim the brief and point at files instead`)
  const { alias, expectedModel } = resolveModel(job.model)
  const implement = job.mode === 'implement'
  const branch = implement ? `${BRANCH_PREFIX}${job.stream}` : null
  const pin = pool === 'local' ? null : localPinReason(job, ctx, { pool })
  if (pool === 'remote' && pin) throw new KovoDispatchUsageError(`${job.stream}: --pool remote impossible: ${pin}`)
  const readOnlyDir = job.targetMirror ?? ctx.repoRoot
  const localWorktree = implement ? ctx.worktreeByBranch.get(branch) ?? join(ctx.worktreesDir, job.stream) : readOnlyDir
  const kind = job.jobKind ?? (job.targetMirror ? 'code-audit' : JOB_KIND)
  const remoteEligible = pool !== 'local' && !pin
  const resume = resumeFor(branch, ctx, remoteEligible)
  const remoteBaseRef = resume?.branchTipSha ?? ctx.headSha
  const promptB64 = Buffer.from(prompt, 'utf8').toString('base64')
  const cmd = buildJobCommand({
    stream: job.stream, mode: job.mode, model: job.model, baseSha: ctx.headSha, localWorktree: implement ? localWorktree : null, promptB64,
    resumeTip: resume?.branchTipSha ?? null, targetMirror: job.targetMirror ?? null,
  })
  return {
    stream: job.stream,
    mode: job.mode,
    model: job.model,
    claudeModel: alias,
    expectedModel,
    kind,
    lane: job.lane ?? defaultQuotaLane(job.mode),
    ...(job.targetMirror ? { targetMirror: job.targetMirror } : {}),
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
      ...(resume ? { remoteEligible: true, branchTipSha: resume.branchTipSha } : {}),
    },
    resume,
    local: {
      worktree: localWorktree,
      setup: implement ? ['bash', 'scripts/wt-new.sh', '--reuse', branch, localWorktree, ctx.headSha] : null,
      readOnly: !implement,
    },
    remote: remoteEligible
      ? {
          transport: 'scripts/pool-scheduler.mjs remote-exec (git bundle + scp, BatchMode ssh)',
          ship: { from: resume ? branch : 'HEAD', sha: remoteBaseRef, into: 'isolated remote worktree at that sha (remote branches untouched)' },
          symlinks: ['node_modules', 'worker/node_modules'],
          env: [ANTHROPIC_ENV_FILE, REMOTE_PATH_PREFIX, 'KOVO_DISPATCH_CLAUDE_BIN'],
          pullBack: implement
            ? {
                refspec: `+HEAD:refs/heads/${branch}`, forced: true, rescueOnFailure: true,
                ...(resume ? { from: resume.branchTipSha, syncLocalWorktree: resume.worktree, refuseIfDirty: true } : {}),
              }
            : null,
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
    kernelReview: implement && Boolean(job.kernelReview ?? kernelReview),
    ...(pathPreflight.length ? { pathPreflight } : {}),
    ...(fileSizeWarnings.length ? { fileSizeWarnings } : {}),
    ...(seamPreamble && implement ? { seamPreamble: seamPreamble.applied ? 'applied' : `skipped:${seamPreamble.reason}` } : {}),
    runBatchJob: {
      name: job.stream,
      cmd,
      cwd: ctx.repoRoot,
      kind,
      repoDir: ctx.repoRoot,
      remoteBaseRef,
      remoteBundle: remoteEligible,
      ...(implement && remoteEligible ? { remoteBranch: branch } : {}),
    },
  }
}

/**
 * Re-base a repo context on integration branch `ref`: jobs branch from its current tip (from main when the
 * branch does not exist yet, e.g. in --dry-run before ensureTargetBranch). `selfInHead` is re-probed at that sha.
 */
export function targetContext(ctx, ref, git = defaultGit) {
  const tip = ctx.branchTip(ref)
  const base = tip ?? ctx.branchTip('main')
  if (!base) throw new KovoDispatchUsageError(`--target-branch ${ref}: neither ${ref} nor main resolves to a commit`)
  const selfInHead = git(ctx.repoRoot, ['cat-file', '-e', `${base}:${SELF_REL}`]).code === 0
  return { ...ctx, headSha: base, selfInHead, targetFrom: tip ? ref : 'main' }
}

/** Brief text after both zero-LLM preflights (path notes, then file-size headroom), within MAX_PROMPT_BYTES. */
function preflightPrompt(prompt, tracked, lineCount) {
  const pre = applyPathPreflight(prompt, tracked)
  const withPaths = Buffer.byteLength(pre.prompt, 'utf8') <= MAX_PROMPT_BYTES ? pre : { prompt, notes: [] }
  const size = applyFileSizePreflight(withPaths.prompt, { tracked, lineCount })
  const sized = Buffer.byteLength(size.prompt, 'utf8') <= MAX_PROMPT_BYTES ? size : { prompt: withPaths.prompt, tight: [] }
  return { prompt: sized.prompt, pathPreflight: withPaths.notes, fileSizeWarnings: sized.tight }
}

export function buildDispatchPlan(opts, ctx, { readFile = (p) => readFileSync(p, 'utf8'), trackedFiles, lineCount } = {}) {
  let tracked = trackedFiles
  const countLines = lineCount ?? repoLineCounter(ctx.repoRoot)
  const target = opts.targetBranch ?? null
  // --target-branch: no per-job main merge; green implement jobs fast-merge onto the target instead.
  const mainMerge = target ? false : opts.autoMerge
  const planned = opts.jobs.map((job) => {
    let prompt
    try {
      prompt = readFile(job.promptFile)
    } catch (err) {
      throw new KovoDispatchUsageError(`${job.stream}: cannot read prompt file ${job.promptFile}: ${err?.code ?? err?.message ?? err}`)
    }
    tracked ??= indexTrackedFiles(listTrackedFiles(ctx.repoRoot))
    const pre = preflightPrompt(prompt, tracked, countLines)
    const seam = withSeamContractPreamble(pre.prompt, { mode: job.mode, disabled: opts.noSeamPreamble, maxBytes: MAX_PROMPT_BYTES })
    const { pool, kernelReview } = opts
    const jp = buildJobPlan(job, ctx, { ...pre, prompt: seam.prompt, pool, autoMerge: mainMerge, kernelReview, seamPreamble: seam })
    const lock = target ? targetLockDir(ctx.commonDir, target) : null
    if (!target || !opts.autoMerge || jp.mode !== 'implement') return jp
    return { ...jp, targetMerge: { into: target, lock, gate: 'none (promotion gates)' } }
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
    autoMerge: mainMerge,
    autoRepair: repairBudget(opts, mainMerge),
    batchMerge,
    premerge: premergePlan(opts),
    targetBranch: target
      ? {
          ref: target, from: ctx.targetFrom ?? target, baseSha: ctx.headSha, intMerge: Boolean(opts.autoMerge),
          lock: targetLockDir(ctx.commonDir, target), promoteMain: opts.promoteMain ? buildPromoteCommand(target) : null,
        }
      : null,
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
    else if (flag === '--resume-tip') o.resumeTip = val()
    else if (flag === '--target-mirror') o.targetMirror = val()
    else throw new KovoDispatchUsageError(`worker-exec: unknown option ${flag}`)
  }
  if (!o.stream || !STREAM_RE.test(o.stream) || !o.mode || !o.model || !SHA_RE.test(o.base ?? '') || !o.promptB64) {
    throw new KovoDispatchUsageError('worker-exec needs --stream --mode --model --base <sha> --prompt-b64')
  }
  if (o.mode === 'implement' && !o.localWorktree) throw new KovoDispatchUsageError('worker-exec: implement needs --local-worktree')
  if (o.resumeTip !== undefined && !SHA_RE.test(o.resumeTip)) throw new KovoDispatchUsageError('worker-exec: --resume-tip needs a commit sha')
  const mirrorAt = { baseDir: '/', where: 'worker-exec', stream: o.stream }
  if (o.targetMirror !== undefined) o.targetMirror = normalizeTargetMirror(o.targetMirror, o.mode, mirrorAt)
  return o
}

/** Local resume tip: legacy `--resume-tip` flag, else the local-only env var buildJobCommand sets (sha-validated). */
function resolveResumeTip(o, env) {
  if (o.resumeTip) return o.resumeTip
  const v = env[RESUME_TIP_ENV]
  if (v === undefined || v === '') return null
  if (!SHA_RE.test(v)) throw new KovoDispatchUsageError(`worker-exec: ${RESUME_TIP_ENV} needs a commit sha`)
  return v
}

const CHECKPOINT_EXCLUDES = Object.freeze([HANDOFF_FILENAME, 'node_modules', 'worker/node_modules'])

/** Commit whatever a failed / timed-out implement worker left (never the handoff file / module symlinks). */
function rescueRemoteWorktree(wt, { stream, exitCode, git = defaultGit }) {
  // A SIGTERM'd (timed-out) worker aborts with ABORT_EXIT_CODE: checkpoint it like any other failure.
  const subject = exitCode === ABORT_EXIT_CODE ? timeoutCheckpointSubject(stream) : rescueWipSubject(stream, exitCode)
  const { committed } = checkpointWorktree(wt, { subject, git, excludes: CHECKPOINT_EXCLUDES })
  let handoffB64 = '-'
  const hp = join(wt, HANDOFF_FILENAME)
  if (existsSync(hp)) handoffB64 = Buffer.from(readFileSync(hp, 'utf8'), 'utf8').toString('base64')
  return `${RESCUE_MARKER}exit=${exitCode} committed=${committed ? 1 : 0} handoff_b64=${handoffB64}`
}

/**
 * Zero-LLM PRE_GATE_OXFMT inside worker-exec, right after a clean implement exit 0 and BEFORE remote-exec
 * bundles the branch back: identical on local and remote nodes, so a remote branch (no local worktree at
 * job-done) never reaches the merge gate with format-only drift. Never throws, never fails the job.
 */
export function runWorkerExecOxfmt(worktree, { stream, base, env, say, git = defaultGit, spawnSync: spawnImpl = spawnSync }) {
  try {
    const branch = git(worktree, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout
    const job = { stream, mode: 'implement', branch: branch && branch !== 'HEAD' ? branch : null, localWorktree: worktree }
    return runPreGateOxfmtAll(job, { env, say, git, base, spawnSync: spawnImpl })
  } catch (err) {
    say(`[kovo-dispatch] PRE_GATE_OXFMT job=${stream} fixed=0 reason=error:${String(err?.message ?? err).split('\n')[0]}`)
    return { fixed: false, reason: 'error' }
  }
}

/**
 * job-done PRE_GATE_OXFMT safety net: with no local worktree (a remote branch pulled back, or a resumed
 * branch from an older worker-exec), check `job.branch` out in a throwaway worktree (node_modules
 * symlinked), run the same pre-gate there, and always remove it in `finally`.
 */
export function preGateOxfmtWithScratch(job, deps = {}) {
  const exists = deps.exists ?? existsSync
  const say = deps.say ?? (() => {})
  if (job.mode !== 'implement' || !job.branch || (job.localWorktree && exists(job.localWorktree)) || !deps.repoRoot) {
    return runPreGateOxfmtAll(job, deps)
  }
  const git = deps.git ?? defaultGit
  const dir = mkdtempSync(join(resolveKovoTmpDir(deps.env ?? process.env), 'kovo-pregate-oxfmt-'))
  const wt = join(dir, 'wt')
  try {
    if (git(deps.repoRoot, ['worktree', 'add', '--quiet', wt, job.branch]).code !== 0) {
      say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=0 reason=scratch-worktree-failed`)
      return { fixed: false, reason: 'scratch-worktree-failed' }
    }
    for (const nm of ['node_modules', join('worker', 'node_modules')]) {
      const src = join(deps.repoRoot, nm)
      if (existsSync(src) && existsSync(dirname(join(wt, nm))) && !existsSync(join(wt, nm))) symlinkSync(src, join(wt, nm))
    }
    return runPreGateOxfmtAll({ ...job, localWorktree: wt }, { ...deps, git })
  } finally {
    git(deps.repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(dir, { recursive: true, force: true })
    git(deps.repoRoot, ['worktree', 'prune'])
  }
}

export async function runWorkerExec(argv, deps = {}) {
  const env = ensureKovoTmpEnv(deps.env ?? process.env) // worker + tsx/test children stay off /tmp tmpfs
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

  let worktree = o.targetMirror ?? cwd // read-only audits run inside the external repo mirror
  if (o.mode === 'implement' && !remote) {
    worktree = o.localWorktree
    if (resolveResumeTip(o, env)) {
      // A remote-eligible resume placed (or fallen back) local: re-attach the worktree detached for the pull-back.
      const re = reattachResumeWorktree({ worktree, branch: `${BRANCH_PREFIX}${o.stream}`, git: deps.git })
      if (!re.ok) {
        stderr.write(`[kovo-dispatch] RESUME_SYNC_REFUSED job=${o.stream} worktree=${worktree} reason=${re.reason}\n`)
        stdout.write(`${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=resume-sync\n`)
        return 1
      }
    }
    const setup = spawnSync('bash', ['scripts/wt-new.sh', '--reuse', `${BRANCH_PREFIX}${o.stream}`, worktree, o.base], { cwd, env, encoding: 'utf8' })
    if (setup.status !== 0) {
      stderr.write(`[kovo-dispatch] error: worktree setup failed for ${o.stream}: ${(setup.stderr || setup.stdout || '').trim().split('\n').slice(-3).join(' | ')}\n`)
      stdout.write(`${DONE_PREFIX} status=failed exit=1 stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node} reason=worktree-setup\n`)
      return 1
    }
  }

  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-prompt-'))
  const promptFile = join(tmp, 'prompt.md')
  writeFileSync(promptFile, Buffer.from(o.promptB64, 'base64').toString('utf8'), { mode: 0o600 })
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  const capture = createProgressPassthrough(stdout) // PROGRESS heartbeats stream live; the rest prints at exit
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
  if (exitCode === 0 && o.mode === 'implement') {
    const say = (l) => stderr.write(`${l}\n`)
    const oxfmtDeps = { stream: o.stream, base: o.base, env, say, git: deps.git ?? defaultGit, spawnSync: deps.spawnSync }
    ;(deps.workerExecOxfmt ?? runWorkerExecOxfmt)(worktree, oxfmtDeps)
  }
  let transportExit = exitCode
  if (o.mode === 'implement' && exitCode !== 0 && (remote || exitCode === ABORT_EXIT_CODE)) {
    lines.push(rescueRemoteWorktree(worktree, { stream: o.stream, exitCode, git: deps.git }))
    if (remote) transportExit = 0 // the RESCUE marker carries the real code
  }
  // Research handoffs live outside the repo (on whichever node ran): relay the record for the <synthetic> retry.
  const researchHandoff = o.mode === 'research' && exitCode === HANDOFF_EXIT_CODE ? readOr(res.handoffPath, null) : null
  if (researchHandoff) stdout.write(`${RESEARCH_HANDOFF_MARKER}${Buffer.from(researchHandoff, 'utf8').toString('base64')}\n`)
  stdout.write(capture.text())
  for (const l of lines) stdout.write(`${l}\n`)
  stdout.write(`${DONE_PREFIX} status=${statusForExit(exitCode)} exit=${exitCode} stream=${o.stream} mode=${o.mode} model=${expectedModel} node=${node}${lines.some((l) => l.startsWith(RESCUE_MARKER)) ? ' rescued=1' : ''}\n`)
  return transportExit
}

// ---------------------------------------------------------------------------------------------
// Dispatcher main
// ---------------------------------------------------------------------------------------------

/** Pool registry for ladder / cooldown lookups (deps.poolNodes overrides the config, as in run-batch). */
const poolRegistry = (deps, env) => [deps.poolNodes ?? (deps.loadPoolConfig ?? loadPoolConfig)({ env })].flat().filter((n) => n?.name)

function poolConfigOk(env, deps, stderr) {
  try {
    ;(deps.loadPoolConfig ?? loadPoolConfig)({ env }) // fail fast on a malformed pool registry
    return true
  } catch (err) {
    if (!(err instanceof PoolConfigError)) throw err
    stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return false
  }
}

/**
 * Before dispatch: a clean checked-out resume worktree is detached so remote-exec's forced pull-back
 * can update agents/<stream>. If it turned dirty since planning, the job is pinned local (fail closed).
 */
export function prepareResume(job, { git = defaultGit, say = () => {} } = {}) {
  if (!job.resume?.detachDuringRemote) return job
  const d = detachResumeWorktree({ worktree: job.resume.worktree, git })
  if (d.ok) return job
  say(`[kovo-dispatch] RESUME_PINNED_LOCAL job=${job.stream} worktree=${job.resume.worktree} reason=${d.reason}`)
  job.resume = null
  job.placement = { ...job.placement, candidates: ['local'], pinnedLocal: d.reason, remoteEligible: false }
  job.remote = null
  const { remoteBranch: _drop, ...rb } = job.runBatchJob
  job.runBatchJob = { ...rb, remoteBundle: false, remoteBaseRef: job.baseSha } // a resume tip on an attached worktree is a no-op
  return job
}

/** Re-attach a detached resume worktree; a refusal leaves edits untouched and prints a diagnostic. */
export function syncResumeWorktree(stream, resume, { git = defaultGit, say = () => {}, exists } = {}) {
  const r = reattachResumeWorktree({ worktree: resume.worktree, branch: resume.branch ?? `${BRANCH_PREFIX}${stream}`, git, exists })
  if (!r.ok) {
    say(
      `[kovo-dispatch] RESUME_SYNC_REFUSED job=${stream} worktree=${resume.worktree} reason=${r.reason} ` +
        `(commits are on ${resume.branch ?? `${BRANCH_PREFIX}${stream}`}; save your edits, then git checkout it there)`,
    )
  }
  return r
}

/** `job-done` hook: re-attach the resume worktree onto the pulled-back tip first, then the shared hook. */
export async function runJobDoneWithResume(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stderr = deps.stderr ?? process.stderr
  const i = argv.indexOf('--ctx')
  if (i >= 0 && argv[i + 1]) {
    let job = null
    try {
      job = JSON.parse(readFileSync(argv[i + 1], 'utf8')).jobs?.[env.JOB_NAME] ?? null
    } catch {
      job = null // runJobDone reports the unreadable ctx itself
    }
    if (job?.resume) syncResumeWorktree(job.stream, job.resume, { git: deps.git, say: (l) => stderr.write(`${l}\n`) })
  }
  return runJobDone(argv, { preGateOxfmt: preGateOxfmtWithScratch, runKernelReview: runPreMergeChain, ...deps })
}

/** run-batch + job-done hooks + post-job cooldown leases + deferred batch merge + auto-repair for one plan -> { exitCode, rows }. */
async function executePlan(plan, opts, deps) {
  const env = ensureKovoTmpEnv(deps.env ?? process.env) // run-batch, hooks, remote-exec stay off /tmp tmpfs
  const stderr = deps.stderr ?? process.stderr
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-run-'))
  const resultsDir = join(tmp, 'results')
  mkdirSync(resultsDir)
  const ctxFile = join(tmp, 'ctx.json')
  const git = deps.git ?? defaultGit
  for (const j of plan.jobs) prepareResume(j, { git, say: (l) => stderr.write(`${l}\n`) })
  const oversize = plan.jobs.filter((j) => j.seamPreamble === 'skipped:max-prompt-bytes')
  for (const j of oversize) stderr.write(`[kovo-dispatch] SEAM_PREAMBLE_SKIPPED job=${j.stream} reason=max-prompt-bytes\n`)
  const jobCtx = Object.fromEntries(
    plan.jobs.map((j) => [
      j.stream,
      { stream: j.stream, mode: j.mode, branch: j.branch, baseSha: j.baseSha, localWorktree: j.local.worktree, out: j.out ?? null,
        autoMerge: Boolean(j.autoMerge), deferMerge: Boolean(j.autoMerge?.deferred), ...premergeJobCtx(j, plan.premerge),
        startTip: j.branch ? branchStartTip(plan.repoRoot, j.branch, git) : null,
        ...(j.resume?.detachDuringRemote ? { resume: { branch: j.branch, worktree: j.resume.worktree } } : {}) },
    ]),
  )
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: plan.repoRoot, mergeLockDir: plan.mergeLock, resultsDir, jobs: jobCtx }), { mode: 0o600 })
  const hookCmd = `${shellQuote(process.execPath)} ${shellQuote(SELF)} job-done --ctx ${shellQuote(ctxFile)}`
  const jobsLine = plan.jobs.map((j) => `${j.stream}:${j.mode}/${j.model}${j.placement.pinnedLocal ? '@local' : ''}`).join(' ')
  const target = plan.targetBranch ? ` target=${plan.targetBranch.ref}` : ''
  const head = `jobs=${plan.jobs.length} pool=${plan.pool} base=${plan.baseSha.slice(0, 8)} auto_merge=${plan.autoMerge ? 1 : 0}${target}`
  stderr.write(`[kovo-dispatch] start ${head} ${jobsLine}\n`)
  try {
    const sink = { write: () => true } // run-batch's own table is replaced by the summary below
    const { inflightLedger, poolNodes } = deps
    const batchDeps = { env, stdout: sink, stderr, hookDrainMs: HOOK_DRAIN_MS, inflightLedger, poolNodes }
    let jobs
    try {
      ;({ jobs } = await (deps.runBatch ?? runBatch)(buildRunBatchOptions(plan, { hookCmd }), batchDeps))
    } finally {
      // Idempotent: the job-done hook normally re-attached already; this covers killed / hook-less jobs.
      const say = (l) => stderr.write(`${l}\n`)
      for (const j of plan.jobs) if (j.resume?.detachDuringRemote) syncResumeWorktree(j.stream, j.resume, { git, say })
    }
    let registry
    const rows = jobs.map((bj) => {
      const p = plan.jobs.find((j) => j.stream === bj.name)
      // Post-job cooldown: the node run-batch placed this job on stays briefly leased while it cleans up.
      registry ??= bj.node ? poolRegistry(deps, env) : undefined
      const cool = bj.node ? recordCooldownLease({ node: bj.node, jobKind: p.kind, registry, env, stderr }) : null
      if (cool) stderr.write(`[kovo-dispatch] POOL_COOLDOWN node=${bj.node} ttl_ms=${cool.ttlMs}\n`)
      let hook = null
      try {
        hook = JSON.parse(readOr(join(resultsDir, `${bj.name}.json`), 'null'))
      } catch {
        hook = null // torn / partial result file == the hook never finished
      }
      let exit = hook ? hook.exit : resolveJobExit(bj.exit ?? 1, parseJobLog(readOr(bj.logPath, '')))
      let detail = hook?.detail ?? null
      // BH7-07: a clean job whose job-done hook crashed (no result file) never merged / wrote --out: fail closed.
      if (!hook && exit === 0 && (p.autoMerge || p.targetMerge || p.out || (plan.premerge && p.branch))) {
        exit = 1
        detail = 'job-done-hook-failed'
        const what = p.autoMerge || p.targetMerge ? 'merge' : p.out ? '--out' : 'preflight review'
        stderr.write(`[kovo-dispatch] JOB_DONE_HOOK_FAILED job=${bj.name} (no result; ${what} did not run)\n`)
      }
      return {
        stream: bj.name, mode: p.mode, model: p.model, branch: p.branch, mergePending: Boolean(hook?.mergePending),
        node: bj.node ?? hook?.node, exit, detail, merge: hook?.merge ?? null, out: hook?.out ?? null,
        worktree: hook?.worktree ?? null, log: bj.logPath, tail: bj.tail ?? '', opusFindings: hook?.merge?.opusFindings ?? null,
      }
    })
    const pending = rows.filter((r) => r.mergePending && r.exit === 0)
    if (pending.length > 0) {
      const merges = await runDeferredMerges(
        pending.map((r) => r.branch),
        { repoRoot: plan.repoRoot, lockDir: plan.mergeLock, env, spawnSync: deps.mergeSpawnSync, exists: deps.mergeScriptExists, say: (l) => stderr.write(`${l}\n`) },
      )
      for (const r of pending) {
        r.merge = merges[r.branch] ?? { exit: 1, line: 'merge: no result' }
        r.opusFindings = r.merge.opusFindings ?? null // structured BLOCKED_OPUS_REVIEW P0s for --auto-repair
        stderr.write(`[kovo-dispatch] MERGE_DONE job=${r.stream} exit=${r.merge.exit} ${r.merge.line}\n`)
        if (r.merge.exit !== 0) {
          r.exit = r.merge.exit
          r.detail = mergeFailureDetail(r.merge)
        }
      }
    }
    const attempts = repairBudget(opts, plan.autoMerge)
    const repair = {
      plan, attempts, env, say: (l) => stderr.write(`${l}\n`), git: deps.git ?? defaultGit, rebaseStream: deps.rebaseStream,
      mergeDeps: { spawnSync: deps.mergeSpawnSync, exists: deps.mergeScriptExists },
      dispatchRepair: (o) => executePlan(buildDispatchPlan(o, resolveRepoContext(plan.repoRoot, { env, git: deps.git })), o, deps),
    }
    const repairs = rows.filter((r) => r.detail === 'merge-failed' && r.mode === 'implement' && attempts > 0)
    await Promise.all(repairs.map(async (r) => Object.assign(r, await repairMergeFailedRow(r, repair))))
    const order = [...rows].sort((a, b) => (jobs.find((j) => j.name === a.stream)?.endedAt ?? 0) - (jobs.find((j) => j.name === b.stream)?.endedAt ?? 0))
    return { exitCode: finalExitCode(order.map((r) => r.exit)), rows }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

/**
 * Where a job's exit 42 leaves its handoff locally. Research writes a unique record OUTSIDE the repo on the node
 * that ran it; worker-exec relays it on RESEARCH_HANDOFF_MARKER and it is materialized here, so research keeps its
 * handoff path (and its one transient `<synthetic>` retry) on local and remote nodes alike.
 */
export function handoffPathFor(job, row, env = process.env) {
  if (job.mode !== 'research') return join(job.local.worktree, HANDOFF_FILENAME)
  const line = readOr(row?.log, '').split('\n').findLast((l) => l.startsWith(RESEARCH_HANDOFF_MARKER))
  if (!line) return null
  const dir = join(resolveKovoTmpDir(env), RESEARCH_HANDOFF_DIRNAME)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const path = join(dir, `${job.stream}-${process.pid}-dispatch${HANDOFF_FILENAME}`)
  writeFileSync(path, Buffer.from(line.slice(RESEARCH_HANDOFF_MARKER.length).trim(), 'base64').toString('utf8'), { mode: 0o600 })
  return path
}

/**
 * Re-run ONCE every exit-42 row whose fresh handoff is a transient gateway `<synthetic>` frame with
 * safetyStops 0 (genuine safety stops keep the Opus -> Gemini Neon -> OpenCode ladder). The one retry walks
 * retryPlacementLadder: a `remote` step runs with run-batch restricted (deps.poolNodes) to exactly that step's
 * nodes; the next step runs only when a step had no eligible node (POOL_UNAVAILABLE_EXIT_CODE) or cannot be planned.
 */
async function retryTransientSynthetic(res, plan, opts, deps, { planFor, startedAt, say, env }) {
  if (opts.noSyntheticRetry || !plan) return res
  let registry
  let changed = false
  for (const [i, row] of res.rows.entries()) {
    const pj = plan.jobs.find((j) => j.stream === row.stream)
    const job = opts.jobs.find((j) => j.stream === row.stream)
    if (row.exit !== HANDOFF_EXIT_CODE || !pj || !job) continue
    const path = handoffPathFor(pj, row, env)
    const record = readFreshHandoff(path, { notBefore: startedAt })
    const { retry, verdict } = classifySyntheticHandoff(record)
    say(`[kovo-dispatch] SYNTHETIC_CHECK job=${row.stream} verdict=${verdict} safety_stops=${record?.safetyStops ?? '-'}`)
    if (!retry) continue
    registry ??= poolRegistry(deps, env)
    const ladder = retryPlacementLadder({ node: row.node, pool: opts.pool, registry })
    if (ladder.length === 0) say(`[kovo-dispatch] SYNTHETIC_RETRY_SKIPPED job=${row.stream} reason=no-eligible-pool-node`)
    let next
    for (const [k, step] of ladder.entries()) {
      const o = { ...opts, jobs: [job], pool: step.pool, noSyntheticRetry: true }
      const nodes = step.pool === 'remote' ? registry.filter((n) => step.nodes.includes(n.name)) : undefined
      try {
        const p = planFor(o)
        if (next === undefined) rmSync(path, { force: true }) // the retry writes a fresh record if it hands off again
        const from = next === undefined ? `from_node=${row.node ?? '-'} pool=${o.pool} (1/1)` : `pool=${o.pool} (after pool-unavailable)`
        say(`[kovo-dispatch] SYNTHETIC_RETRY job=${row.stream} ${from} nodes=${step.nodes.join(',')}`)
        next = (await executePlan(p, o, nodes ? { ...deps, poolNodes: nodes } : deps)).rows[0] ?? null
      } catch (err) {
        if (!(err instanceof KovoDispatchUsageError)) throw err
        if (k < ladder.length - 1) continue // e.g. a dirty resume worktree pins the retry local
        say(`[kovo-dispatch] SYNTHETIC_RETRY_SKIPPED job=${row.stream} reason=${err.message}`)
        break
      }
      if (next?.exit !== POOL_UNAVAILABLE_EXIT_CODE) break
    }
    if (!next) continue
    say(`[kovo-dispatch] SYNTHETIC_RETRY_DONE job=${row.stream} exit=${next.exit}`)
    res.rows[i] = { ...next, retried: 'synthetic' }
    changed = true
  }
  return changed ? { exitCode: finalExitCode(res.rows.map((r) => r.exit)), rows: res.rows } : res
}

/** --target-branch + --auto-merge: fast-merge each green implement row onto the integration branch (per-target lock). */
async function landRowsOnTarget(res, plan, deps, { env, say }) {
  const t = plan.targetBranch
  if (!t?.intMerge) return res
  const git = deps.git ?? defaultGit
  let changed = false
  for (const row of res.rows) {
    if (row.exit !== 0 || row.mode !== 'implement' || !row.branch || row.detail === 'no-commits') continue
    const onWait = () => say(`[kovo-dispatch] INT_MERGE_WAIT job=${row.stream} lock=${t.lock}`)
    const merge = await withMergeLock(
      t.lock,
      () => {
        const targetWorktree = resolveRepoContext(plan.repoRoot, { env, git }).worktreeByBranch.get(t.ref) ?? null
        const isDirty = (wt) => worktreeIsDirty(wt, git)
        return fastMergeOntoTarget({ repoRoot: plan.repoRoot, target: t.ref, branch: row.branch, git, targetWorktree, isDirty })
      },
      { onWait },
    )
    say(`[kovo-dispatch] INT_MERGE_DONE job=${row.stream} into=${t.ref} exit=${merge.exit} ${merge.line}`)
    row.merge = merge
    if (merge.exit !== 0) {
      row.exit = 1
      row.detail = merge.status === 'conflict' ? 'int-merge-conflict' : 'int-merge-failed'
      changed = true
    }
  }
  return changed ? { exitCode: finalExitCode(res.rows.map((r) => r.exit)), rows: res.rows } : res
}

/**
 * Usage-quota lane gate: Claude jobs whose lane the current tier excludes are never spawned and surface as
 * `quota-gated:<tier>` rows (exit WAIT_EXIT_CODE); the admitted jobs are re-planned and run. Non-Claude kinds pass.
 */
export function applyQuotaGate(plan, opts, { env, say, planFor, readQuota = readUsageQuota }) {
  const quota = readQuota({ env })
  const refused = plan.jobs.filter((j) => !quotaAdmission({ jobKind: j.kind, lane: j.lane, quota }).ok)
  if (refused.length === 0) return { plan, opts, rows: [] }
  const pct = (v) => (v == null ? '-' : `${v}%`)
  const rows = refused.map((j) => {
    say(`[kovo-dispatch] QUOTA_GATED job=${j.stream} kind=${j.kind} lane=${j.lane} tier=${quota.tier} weekly=${pct(quota.weeklyPct)}`)
    return { stream: j.stream, mode: j.mode, model: j.model, branch: j.branch, node: null, exit: WAIT_EXIT_CODE,
      detail: `quota-gated:${quota.tier}`, merge: null, out: null, worktree: null, log: null, tail: '' }
  })
  const keep = { ...opts, jobs: opts.jobs.filter((j) => !refused.some((r) => r.stream === j.stream)) }
  return { plan: keep.jobs.length ? planFor(keep) : null, opts: keep, rows }
}

/** Quota gate + executePlan + the single transient `<synthetic>` retry + integration-branch landings. */
async function executeDispatch(plan, opts, deps, planFor) {
  const env = ensureKovoTmpEnv(deps.env ?? process.env)
  const stderr = deps.stderr ?? process.stderr
  const say = (l) => stderr.write(`${l}\n`)
  const startedAt = Date.now()
  const gate = applyQuotaGate(plan, opts, { env, say, planFor, readQuota: deps.readUsageQuota })
  let res = gate.plan ? await executePlan(gate.plan, gate.opts, deps) : { exitCode: 0, rows: [] }
  res = await retryTransientSynthetic(res, gate.plan, gate.opts, deps, { planFor, startedAt, say, env })
  res = gate.plan ? await landRowsOnTarget(res, gate.plan, deps, { env, say }) : res
  const rows = [...res.rows, ...gate.rows]
  return gate.rows.length ? { exitCode: finalExitCode(rows.map((r) => r.exit)), rows } : res
}

/** --promote-main: ONE authoritative merge-stream.sh of the fully wired integration branch, only when all jobs are green. */
function promoteTargetToMain(opts, exitCode, { repoRoot, env, deps, say }) {
  if (!opts.promoteMain) return exitCode
  const ref = opts.targetBranch
  if (exitCode !== 0) {
    say(`[kovo-dispatch] PROMOTE_MAIN_SKIPPED target=${ref} reason=not-all-jobs-green exit=${exitCode}`)
    return exitCode
  }
  const m = runMergeStream(ref, { repoRoot, env, spawnSync: deps.mergeSpawnSync, say, label: `promote-main target=${ref}` })
  say(`[kovo-dispatch] PROMOTE_MAIN_DONE target=${ref} exit=${m.exit} ${m.line ?? ''}`)
  return m.exit
}

/** Create the integration branch from main when absent (never for --dry-run); false + a diagnostic on failure. */
function ensureTarget(opts, repoRoot, deps, say) {
  if (!opts.targetBranch) return true
  const r = ensureTargetBranch({ repoRoot, ref: opts.targetBranch, git: deps.git ?? defaultGit })
  say(`[kovo-dispatch] ${r.ok ? 'TARGET_BRANCH' : 'TARGET_BRANCH_FAILED'} ${r.note}`)
  return r.ok
}

export async function runKovoDispatch(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const cwd = deps.cwd ?? process.cwd()
  let opts
  let plan
  let briefLint
  try {
    opts = parseDispatchArgs(argv, { env, cwd })
    if (opts.help) {
      stdout.write(USAGE)
      return 0
    }
    // SAFE-PROMPT-ENCODING: lint every brief before any Opus/Fable worker spawns (dry-run reports only).
    briefLint = lintDispatchJobs(opts.jobs, { allowAll: opts.allowRawSecurityTerms })
    if (!opts.dag) plan = planForCwd(cwd, env, deps)(opts)
  } catch (err) {
    if (err instanceof KovoDispatchUsageError) {
      stderr.write(`[kovo-dispatch] error: ${err.message}\n\n${USAGE}`)
      return USAGE_EXIT_CODE
    }
    throw err
  }
  const say = (l) => stderr.write(`${l}\n`)
  if (!briefLint.ok && !opts.dryRun) {
    for (const j of briefLint.jobs.filter((r) => r.status === 'fail')) stderr.write(formatBriefLintFailure(j))
    return USAGE_EXIT_CODE
  }
  const planFor = planForCwd(cwd, env, deps)
  if (opts.dag) {
    // BH7-03: every eager DAG node shares ONE inflight ledger (cross-node load + a single POOL_FLOOR token).
    const dagDeps = { ...deps, inflightLedger: deps.inflightLedger ?? createInflightLedger() }
    const executor = (p, o) => executeDispatch(p, o, dagDeps, planFor)
    const poolOk = () => poolConfigOk(env, deps, stderr)
    const remerge = async (branch) => {
      const { repoRoot, mergeLockDir } = resolveRepoContext(cwd, { env, git: deps.git })
      const mergeDeps = { repoRoot, lockDir: mergeLockDir, env, spawnSync: deps.mergeSpawnSync, exists: deps.mergeScriptExists, say }
      return (await runDeferredMerges([branch], mergeDeps))[branch] ?? { exit: 1, line: 'merge: no result' }
    }
    const host = { planFor, executePlan: executor, poolOk, env, stdout, stderr, cmdSpawn: deps.cmdSpawn, remerge }
    for (const k of ['signalTarget', 'redLockFile', 'redLockPollMs', 'sleep', 'now', 'exists']) if (deps[k] !== undefined) host[k] = deps[k]
    if (opts.dryRun) {
      say(`[kovo-dispatch] BRIEF_LINT ${briefLint.jobs.map((j) => `${j.stream}=${j.status}`).join(' ')}`)
      for (const j of briefLint.jobs.filter((r) => r.status === 'fail')) stderr.write(formatBriefLintFailure(j))
      const code = await runDagDispatch(opts, host)
      if (opts.targetBranch) {
        const t = { ref: opts.targetBranch, autoMerge: opts.autoMerge, promoteMain: opts.promoteMain, jobCount: opts.dag.length }
        stdout.write(formatTargetBranchPlan(t))
      }
      return code
    }
    let repoRoot
    try {
      repoRoot = resolveRepoContext(cwd, { env, git: deps.git }).repoRoot
    } catch (err) {
      if (!(err instanceof KovoDispatchUsageError)) throw err
      stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
      return USAGE_EXIT_CODE
    }
    if (!ensureTarget(opts, repoRoot, deps, say)) return USAGE_EXIT_CODE
    const exitCode = await runDagDispatch(opts, host)
    return promoteTargetToMain(opts, exitCode, { repoRoot, env, deps, say })
  }
  if (opts.dryRun) {
    stdout.write(`${JSON.stringify({ ...plan, briefLint }, null, 2)}\n`)
    return 0
  }
  if (!poolConfigOk(env, deps, stderr)) return USAGE_EXIT_CODE
  if (!ensureTarget(opts, plan.repoRoot, deps, say)) return USAGE_EXIT_CODE
  const { exitCode, rows } = await executeDispatch(plan, opts, deps, planFor)
  stdout.write(formatSummary(rows, exitCode))
  return promoteTargetToMain(opts, exitCode, { repoRoot: plan.repoRoot, env, deps, say })
}

/** Plan builder at the CURRENT repo state (re-based on the integration branch tip under --target-branch). */
function planForCwd(cwd, env, deps) {
  return (o) => {
    const ctx = resolveRepoContext(cwd, { env, git: deps.git })
    const say = (l) => (deps.stderr ?? process.stderr).write(`${l}\n`)
    checkpointDirtyResumes(o, ctx, { branchPrefix: BRANCH_PREFIX, git: deps.git ?? defaultGit, excludes: CHECKPOINT_EXCLUDES, say })
    return buildDispatchPlan(o, o.targetBranch ? targetContext(ctx, o.targetBranch, deps.git ?? defaultGit) : ctx)
  }
}

async function main() {
  const [sub, ...rest] = process.argv.slice(2)
  try {
    if (sub === 'worker-exec') process.exitCode = await runWorkerExec(rest)
    else if (sub === 'job-done') process.exitCode = await runJobDoneWithResume(rest)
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

