/**
 * kovo-dispatch helpers (pure or git-injected, hermetic-testable):
 *
 *   1. Integration branch (`--target-branch <ref>` + `--promote-main`): validate the ref, ensure it exists
 *      (branched from `main` when absent), fast-merge a green `agents/<stream>` onto it (fast-forward, else a
 *      conflict-free `git merge-tree --write-tree` merge commit; CAS `update-ref`) under a per-target lock,
 *      and the ONE authoritative `merge-stream.sh <ref>` promotion command.
 *   2. Transient `<synthetic>` frame retry: a `.kovo-handoff.json` whose only reason is
 *      `model-mismatch:assistant:<synthetic>` with `safetyStops === 0` (and no fallback credit) is a gateway
 *      blip worth ONE retry; any `safetyStops > 0` is a genuine stop that keeps the exit-42 escalation ladder.
 *   3. File-size headroom preflight: backticked `src/` / `scripts/` files in a brief that are already
 *      `>= 720` lines get a `## File-Size Headroom Warning` section (the 800-line layer cap).
 *   4. Unconditional PRE_GATE_OXFMT: every oxfmt-drifted changed file is formatted and committed
 *      before the merge gate, even alongside unfixable legacy >140-char line failures.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { extractCitedPaths, indexTrackedFiles, resolveCitedPath } from './dispatch-preflight.mjs'
import { PRE_GATE_OXFMT_MSG, buildMergeCommand, defaultGit } from './kovo-dispatch-results.mjs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'

// ---------------------------------------------------------------------------------------------
// 1. Integration branch
// ---------------------------------------------------------------------------------------------

export const TARGET_BASE_REF = 'main'
const PROTECTED_TARGETS = new Set(['main', 'master', 'HEAD'])
const TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const SHA_RE = /^[0-9a-f]{40}$/
const MAX_CONFLICT_FILES = 20

/** Error message for an unusable `--target-branch` value, or null when it is acceptable. */
export function targetBranchProblem(ref) {
  if (typeof ref !== 'string' || !TARGET_RE.test(ref))
    return `invalid branch name ${JSON.stringify(ref)}`
  if (PROTECTED_TARGETS.has(ref))
    return `${ref} cannot be an integration branch (use --promote-main to land on main)`
  if (/\/\/|\/$|\.\.|\.lock$|@\{/.test(ref) || ref.split('/').some(s => s.startsWith('.'))) {
    return `invalid branch name ${JSON.stringify(ref)}`
  }
  return null
}

/** Per-target-branch lock dir (intermediate landings onto one integration branch are serialized). */
export function targetLockDir(commonDir, ref) {
  return join(commonDir, `kovo-dispatch-int-${ref.replace(/[^A-Za-z0-9._-]/g, '_')}.lock`)
}

/** The ONE authoritative promotion: merge-stream.sh lands the whole wired integration branch onto main. */
export function buildPromoteCommand(ref) {
  return buildMergeCommand(ref)
}

const revParse = (git, cwd, ref) => {
  const r = git(cwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
}

/** Tip sha of `refs/heads/<ref>`, or null. */
export function branchTipSha(git, repoRoot, ref) {
  return revParse(git, repoRoot, `refs/heads/${ref}`)
}

/**
 * Ensure `refs/heads/<ref>` exists, creating it at `main` when absent. Returns
 * `{ ok, created, sha, note }` (never moves an existing branch).
 */
export function ensureTargetBranch({ repoRoot, ref, git }) {
  const tip = branchTipSha(git, repoRoot, ref)
  if (tip)
    return { ok: true, created: false, sha: tip, note: `${ref} exists at ${tip.slice(0, 8)}` }
  const base = branchTipSha(git, repoRoot, TARGET_BASE_REF)
  if (!base)
    return {
      ok: false,
      created: false,
      sha: null,
      note: `cannot resolve ${TARGET_BASE_REF} to branch ${ref} from`,
    }
  if (git(repoRoot, ['branch', '--no-track', ref, base]).code !== 0) {
    const raced = branchTipSha(git, repoRoot, ref) // a concurrent dispatcher created it first
    return raced
      ? { ok: true, created: false, sha: raced, note: `${ref} exists at ${raced.slice(0, 8)}` }
      : { ok: false, created: false, sha: null, note: `git branch ${ref} failed` }
  }
  return {
    ok: true,
    created: true,
    sha: base,
    note: `created ${ref} from ${TARGET_BASE_REF} at ${base.slice(0, 8)}`,
  }
}

const identArgs = (git, cwd) =>
  git(cwd, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
const isAncestor = (git, cwd, a, b) => git(cwd, ['merge-base', '--is-ancestor', a, b]).code === 0

/**
 * Land `branch` onto integration branch `target` WITHOUT main's merge gate (the promotion run gates the
 * whole wired branch once). Fast-forward when possible; else a conflict-free merge commit built with
 * `git merge-tree --write-tree` + `commit-tree` and published by a compare-and-swap `update-ref`. A target
 * checked out in a worktree merges there instead (refused when that worktree is dirty).
 * Returns `{ exit, status, line, sha? }` (status: merged|fast-forward|noop|conflict|failed).
 */
export function fastMergeOntoTarget({
  repoRoot,
  target,
  branch,
  git,
  targetWorktree = null,
  isDirty = () => false,
}) {
  const fail = (status, why) => ({
    exit: 1,
    status,
    line: `int-merge: ${status} ${branch} -> ${target}: ${why}`,
  })
  const tip = branchTipSha(git, repoRoot, target)
  const src = branchTipSha(git, repoRoot, branch)
  if (!tip) return fail('failed', 'target branch missing')
  if (!src) return fail('failed', 'source branch missing')
  if (isAncestor(git, repoRoot, src, tip))
    return { exit: 0, status: 'noop', sha: tip, line: `int-merge: ${branch} already in ${target}` }
  const msg = `Merge branch '${branch}' into ${target} (kovo-dispatch integration)`
  if (targetWorktree) {
    if (isDirty(targetWorktree))
      return fail(
        'failed',
        `${target} is checked out at ${targetWorktree} with uncommitted changes`,
      )
    const r = git(targetWorktree, [
      ...identArgs(git, targetWorktree),
      'merge',
      '--no-edit',
      '-m',
      msg,
      branch,
    ])
    if (r.code === 0)
      return {
        exit: 0,
        status: 'merged',
        sha: branchTipSha(git, repoRoot, target),
        line: `int-merge: merged ${branch} -> ${target} (worktree)`,
      }
    const files = git(targetWorktree, ['diff', '--name-only', '--diff-filter=U'])
      .stdout.split('\n')
      .filter(Boolean)
    git(targetWorktree, ['merge', '--abort'])
    return fail(
      files.length ? 'conflict' : 'failed',
      files.length
        ? `conflicts in ${files.slice(0, MAX_CONFLICT_FILES).join(', ')}`
        : 'git merge failed',
    )
  }
  let next = src
  let status = 'fast-forward'
  if (!isAncestor(git, repoRoot, tip, src)) {
    const mt = git(repoRoot, [
      'merge-tree',
      '--write-tree',
      '--name-only',
      '--no-messages',
      tip,
      src,
    ])
    const [tree, ...rest] = String(mt.stdout ?? '').split('\n')
    if (mt.code === 1)
      return fail(
        'conflict',
        `conflicts in ${rest.filter(Boolean).slice(0, MAX_CONFLICT_FILES).join(', ') || '(unknown)'}`,
      )
    if (mt.code !== 0 || !/^[0-9a-f]{40}$/.test(tree))
      return fail('failed', 'git merge-tree failed')
    const ct = git(repoRoot, [
      ...identArgs(git, repoRoot),
      'commit-tree',
      tree,
      '-p',
      tip,
      '-p',
      src,
      '-m',
      msg,
    ])
    if (ct.code !== 0 || !SHA_RE.test(ct.stdout)) return fail('failed', 'git commit-tree failed')
    next = ct.stdout
    status = 'merged'
  }
  if (git(repoRoot, ['update-ref', '-m', msg, `refs/heads/${target}`, next, tip]).code !== 0) {
    return fail('failed', `${target} moved during the merge (compare-and-swap refused)`)
  }
  return {
    exit: 0,
    status,
    sha: next,
    line: `int-merge: ${status} ${branch} -> ${target} at ${next.slice(0, 8)}`,
  }
}

/** Dry-run text lines describing the integration-branch wiring of a `--dag` / `--batch` run. */
export function formatTargetBranchPlan({ ref, autoMerge, promoteMain, jobCount, lockDir = null }) {
  const lines = [
    `target-branch: ${ref} (ensured: branched from ${TARGET_BASE_REF} when absent; every job branches from its current HEAD)`,
    autoMerge
      ? `  intermediate merges: fast-merge each green implement job onto ${ref}${lockDir ? ` under lock ${lockDir}` : ' under a per-target lock'}` +
        ` (main's check-unwired / R1 hollow-seam gate deferred to promotion; dependents start from the updated ${ref})`
      : `  intermediate merges: none (no --auto-merge; jobs only branch from ${ref})`,
    promoteMain
      ? `  promote-main: ${buildPromoteCommand(ref).join(' ')} (once, after all ${jobCount} jobs succeed)`
      : `  promote-main: off (land ${ref} later with ${buildPromoteCommand(ref).join(' ')})`,
  ]
  return `${lines.join('\n')}\n`
}

// ---------------------------------------------------------------------------------------------
// 2. Transient <synthetic> frame retry classifier
// ---------------------------------------------------------------------------------------------

export const TRANSIENT_SYNTHETIC_REASON = 'model-mismatch:assistant:<synthetic>'
/** Clock skew allowed between the dispatcher and a handoff record's `createdAt`. */
const HANDOFF_SKEW_MS = 5000

/**
 * Classify a `.kovo-handoff.json` record. `{ retry, verdict }` where verdict is one of
 * `transient-synthetic` (retry once), `genuine-safety-stop`, `not-synthetic`, `fallback-credit`, `no-handoff`.
 */
export function classifySyntheticHandoff(record) {
  if (!record || typeof record !== 'object') return { retry: false, verdict: 'no-handoff' }
  const stops =
    typeof record.safetyStops === 'number' && Number.isFinite(record.safetyStops)
      ? record.safetyStops
      : null
  if (stops === null || stops > 0) return { retry: false, verdict: 'genuine-safety-stop' }
  if (record.fallbackCredit != null) return { retry: false, verdict: 'fallback-credit' }
  const parts = typeof record.reason === 'string' ? record.reason.split(', ') : []
  if (parts.length === 0 || !parts.every(p => p === TRANSIENT_SYNTHETIC_REASON))
    return { retry: false, verdict: 'not-synthetic' }
  return { retry: true, verdict: 'transient-synthetic' }
}

/**
 * Read a handoff record written at/after `notBefore` (epoch ms); null when absent, unparsable, or stale
 * (a leftover record from an earlier run must never trigger a retry).
 */
export function readFreshHandoff(
  path,
  {
    notBefore = 0,
    readFile = p => readFileSync(p, 'utf8'),
    mtimeMs = p => statSync(p).mtimeMs,
  } = {},
) {
  if (!path) return null
  let record
  try {
    record = JSON.parse(readFile(path))
  } catch {
    return null
  }
  if (!record || typeof record !== 'object') return null
  let at = Date.parse(record.createdAt ?? '')
  if (!Number.isFinite(at)) {
    try {
      at = mtimeMs(path)
    } catch {
      return null
    }
  }
  return at + HANDOFF_SKEW_MS >= notBefore ? record : null
}

/**
 * Pool for the single transient retry: prefer a different node (a local attempt retries remote, a remote
 * attempt retries local) unless the run pinned the pool. `pool-unavailable` on the remote retry falls back local.
 */
export function syntheticRetryPool({ node, pool }) {
  if (pool === 'local' || pool === 'remote') return pool
  return !node || node === 'local' ? 'remote' : 'local'
}

// ---------------------------------------------------------------------------------------------
// 3. File-size headroom preflight
// ---------------------------------------------------------------------------------------------

export const FILE_SIZE_HEADING = '## File-Size Headroom Warning'
export const TIGHT_FILE_LINES = 720
export const FILE_LINE_CAP = 800
const TIGHT_ROOT_RE = /^(?:src|scripts)\//
const MAX_TIGHT_FILES = 15

/** Line count of a text (wc -l semantics, plus a final unterminated line). */
export function countLines(text) {
  const s = String(text)
  if (s === '') return 0
  return s.split('\n').length - (s.endsWith('\n') ? 1 : 0)
}

/**
 * Backticked `src/` / `scripts/` files (resolved through the path preflight index when cited by a stale
 * path) at `>= TIGHT_FILE_LINES` lines -> [{ path, lines }]. `lineCount(path)` returns null when unreadable.
 */
export function findTightFiles(
  prompt,
  { tracked = null, lineCount, threshold = TIGHT_FILE_LINES } = {},
) {
  const index = tracked
    ? tracked.files instanceof Set
      ? tracked
      : indexTrackedFiles(tracked)
    : null
  const seen = new Set()
  const out = []
  for (const { path } of extractCitedPaths(prompt)) {
    const actual = index && !index.files.has(path) ? (resolveCitedPath(path, index) ?? path) : path
    if (!TIGHT_ROOT_RE.test(actual) || seen.has(actual)) continue
    seen.add(actual)
    const lines = lineCount(actual)
    if (Number.isInteger(lines) && lines >= threshold) out.push({ path: actual, lines })
    if (out.length >= MAX_TIGHT_FILES) break
  }
  return out
}

export function formatFileSizeWarning(tight) {
  if (tight.length === 0) return ''
  return [
    FILE_SIZE_HEADING,
    ...tight.map(
      t =>
        `- \`${t.path}\`: ${t.lines}/${FILE_LINE_CAP} lines — extract a helper module instead of growing past ${FILE_LINE_CAP}L`,
    ),
  ].join('\n')
}

/** `{ prompt, tight }`: prompt with the headroom section appended (unchanged when no file is tight). */
export function applyFileSizePreflight(prompt, opts) {
  if (String(prompt).includes(FILE_SIZE_HEADING)) return { prompt, tight: [] }
  const tight = findTightFiles(prompt, opts)
  if (tight.length === 0) return { prompt, tight }
  const sep = prompt.endsWith('\n') ? '\n' : '\n\n'
  return { prompt: `${prompt}${sep}${formatFileSizeWarning(tight)}\n`, tight }
}

/** Default line counter rooted at `repoRoot` (null for missing / unreadable / directory paths). */
export function repoLineCounter(repoRoot, readFile = p => readFileSync(p, 'utf8')) {
  return rel => {
    try {
      return countLines(readFile(join(repoRoot, rel)))
    } catch {
      return null
    }
  }
}

// ---------------------------------------------------------------------------------------------
// 4. Unconditional PRE_GATE_OXFMT (merge_bounce_rate)
// ---------------------------------------------------------------------------------------------

const OXFMT_CHECK_SCRIPT = 'scripts/check-oxfmt-changed.mjs'
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'

/**
 * Confirmation-kernel file set of a worktree (R3-05: never auto-format these). Fails CLOSED: returns
 * `null` when the manifest is missing, unparseable, or has no `files` array, so callers refuse to format.
 */
export function readKernelFiles(wt, read = p => readFileSync(p, 'utf8')) {
  try {
    const files = JSON.parse(read(join(wt, KERNEL_MANIFEST)))?.files
    return Array.isArray(files) ? new Set(files) : null
  } catch {
    return null
  }
}

/** Diff base for check-oxfmt-changed: explicit `deps.base`, else the job's integration branch, else `main`. */
export function oxfmtBase(job, base) {
  return base || job.targetBranch || job.targetMerge?.into || 'main'
}

/**
 * Drifted (oxfmt-fixable) paths in a check-oxfmt-changed `--json` report: failures without a `line`
 * (canonical-tier format misses), deduped, minus confirmation-kernel files. Legacy line-length
 * failures are counted in `legacy` (oxfmt never reformats legacy files; they need a manual wrap).
 */
export function planOxfmtFix(report, kernelFiles = new Set()) {
  const failures = Array.isArray(report?.failures) ? report.failures : []
  const drifted = new Set()
  let legacy = 0
  let kernel = 0
  for (const f of failures) {
    if (!f || typeof f.path !== 'string') continue
    if (f.line) legacy++
    else if (kernelFiles.has(f.path)) kernel++
    else drifted.add(f.path)
  }
  return { drifted: [...drifted].sort(), legacy, kernel }
}

/**
 * Zero-LLM pre-gate on a CLEAN implement worktree checked out on `job.branch`: if check-oxfmt-changed
 * (diffed against `oxfmtBase(job, deps.base)`) reports ANY oxfmt drift, run `--write` on ONLY the drifted
 * files (never non-drifted, never kernel files), re-check them, and commit `style: auto-oxfmt before merge
 * gate`. An unreadable kernel manifest fails closed before anything runs. Any failure after the write
 * hard-resets to the starting HEAD and verifies the rollback (`<reason>+rollback-failed` if it did not
 * restore a clean tree at that HEAD). Unfixable legacy line failures are reported as `legacy=<n>` for the
 * merge gate. Never throws and never fails the job. Returns `{ fixed, reason, files, legacy }`.
 */
export function runPreGateOxfmtAll(job, deps = {}) {
  const { env = process.env, say = () => {}, spawnSync = nodeSpawnSync, git = defaultGit } = deps
  const exists = deps.exists ?? existsSync
  const wt = job.localWorktree
  let files = []
  let legacy = 0
  const done = (fixed, reason) => {
    const tail = `${fixed ? ` files=${files.length}` : ''}${reason ? ` reason=${reason}` : ''}${legacy ? ` legacy=${legacy}` : ''}`
    say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=${fixed ? 1 : 0}${tail}`)
    return { fixed, reason, files, legacy }
  }
  if (job.mode !== 'implement' || !job.branch || !wt || !exists(wt))
    return done(false, 'no-worktree')
  if (git(wt, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout !== job.branch)
    return done(false, 'not-on-branch')
  const head = git(wt, ['rev-parse', 'HEAD'])
  if (head.code !== 0 || !head.stdout) return done(false, 'no-head')
  if (git(wt, ['diff', '--quiet', 'HEAD']).code !== 0) return done(false, 'dirty')
  const kernelFiles = deps.kernelFiles ?? readKernelFiles(wt)
  if (!kernelFiles) return done(false, 'kernel-manifest-unreadable')
  const base = oxfmtBase(job, deps.base)
  const check = extra => {
    const r = spawnSync(process.execPath, [OXFMT_CHECK_SCRIPT, '--base', base, ...extra], {
      cwd: wt,
      env: ensureKovoTmpEnv(env),
      encoding: 'utf8',
      maxBuffer: 16 << 20,
    })
    let json = null
    try {
      json = JSON.parse(r.stdout ?? '')
    } catch {
      json = null
    }
    return { code: r.status ?? 1, json }
  }
  const first = check(['--json'])
  if (first.code === 0) return done(false, 'clean')
  if (first.code !== 1 || !Array.isArray(first.json?.failures)) return done(false, 'check-error')
  const plan = planOxfmtFix(first.json, kernelFiles)
  legacy = plan.legacy
  if (plan.drifted.length === 0)
    return done(false, plan.kernel ? 'kernel-only' : 'legacy-lines-only')
  const only = ['--files', plan.drifted.join(',')]
  // Single rollback path: hard-reset index + tracked files to the starting HEAD, then verify it held.
  const restore = reason => {
    git(wt, ['reset', '-q', '--hard', head.stdout])
    const back =
      git(wt, ['rev-parse', 'HEAD']).stdout === head.stdout &&
      git(wt, ['diff', '--quiet', 'HEAD']).code === 0
    return done(false, back ? reason : `${reason}+rollback-failed`)
  }
  check([...only, '--write'])
  const diff = git(wt, ['diff', '--name-only'])
  if (diff.code !== 0) return restore('diff-failed')
  const changed = diff.stdout.split('\n').filter(Boolean)
  if (changed.length === 0) return done(false, 'write-noop')
  if (changed.some(p => !plan.drifted.includes(p))) return restore('touched-non-drifted')
  if (check(only).code !== 0) return restore('still-failing')
  const ident = git(wt, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
  if (git(wt, ['add', '--', ...changed]).code !== 0) return restore('add-failed')
  if (git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', PRE_GATE_OXFMT_MSG]).code !== 0)
    return restore('commit-failed')
  files = changed
  return done(true, null)
}
