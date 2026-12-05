/**
 * Auto-chained independent R3-05 kernel review for kovo-dispatch (`--kernel-review` / per-job
 * `"kernelReview": true`). Runs from the `job-done` hook on an `implement` job that exited 0, BEFORE
 * the pre-gate oxfmt and any merge:
 *   1. `git diff --name-only main...agents/<stream>` ∩ `scripts/kernel-manifest.json` (fail closed on a
 *      missing / corrupt / empty manifest). No intersection -> clean skip (`KERNEL_REVIEW_SKIP`).
 *   2. A fresh independent Claude Opus 5.5 session (`scripts/dispatch-worker.mjs`, pinned
 *      `--expected-model claude-opus-5-5`, no fallback) reviews the raw diff + oracle spec on the
 *      branch worktree, authors >= 1 rejecting FP corpus pin and commits the `Reviewed-by:` trailers.
 *   3. `check-kernel-review.ts --base main` (range) AND `--fail-on-pending` (backlog) must both pass.
 * Any failure returns `{ ok: false }`: the caller fails the job closed and never merges it.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { join } from 'node:path'

export const KERNEL_MANIFEST_REL = 'scripts/kernel-manifest.json'
export const KERNEL_REVIEW_MODEL = 'claude-opus-5-5'
export const KERNEL_REVIEW_BASE = 'main'
export const KERNEL_REVIEW_FAILED = 'kernel-review-failed'
const MAX_PROMPT_FILES = 40
const OUT_TAIL_LINES = 12

/** Kernel file set from a manifest JSON text; throws (fail closed) when missing/corrupt/empty. */
export function parseKernelManifest(text) {
  const files = JSON.parse(text)?.files
  if (!Array.isArray(files) || files.length === 0 || files.some(f => typeof f !== 'string')) {
    throw new Error(`${KERNEL_MANIFEST_REL}: "files" must be a non-empty string array`)
  }
  return new Set(files)
}

export function loadKernelManifest(root, readFile = p => readFileSync(p, 'utf8')) {
  return parseKernelManifest(readFile(join(root, KERNEL_MANIFEST_REL)))
}

/** Sorted changed paths that are confirmation-kernel files. */
export function kernelFilesTouched(changed, kernel) {
  return [...new Set(changed.map(p => p.trim()).filter(p => p && kernel.has(p)))].sort()
}

/** Paths changed on `branch` since its merge-base with `base` (null when git fails). */
export function branchChangedFiles(
  repoRoot,
  branch,
  { base = KERNEL_REVIEW_BASE, spawnSync = nodeSpawnSync } = {},
) {
  const r = spawnSync('git', ['-C', repoRoot, 'diff', '--name-only', `${base}...${branch}`], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0) return null
  return String(r.stdout ?? '')
    .split('\n')
    .filter(Boolean)
}

/** The focused R3-05 independent-review brief (no secrets, no raw probe strings). */
export function buildKernelReviewPrompt({
  stream,
  branch,
  kernelFiles,
  base = KERNEL_REVIEW_BASE,
}) {
  if (!kernelFiles?.length) throw new Error('buildKernelReviewPrompt: no kernel files touched')
  const shown = kernelFiles.slice(0, MAX_PROMPT_FILES)
  const more = kernelFiles.length - shown.length
  return [
    `# Independent R3-05 kernel review: \`${branch}\` (stream ${stream})`,
    '',
    `You are an INDEPENDENT fresh-session reviewer (\`${KERNEL_REVIEW_MODEL}\`). You did not author this diff.`,
    'Defensive QA framing: verify the confirmation kernel still fails closed (control vs. variant,',
    'clean-twin 0 FP). Follow AGENTS.md "Independent kernel review lane (R3-05)".',
    '',
    '## Scope',
    `- Raw diff: \`git diff ${base}...HEAD\` (read it in full; you are on \`${branch}\`).`,
    `- Confirmation-kernel files touched (${kernelFiles.length}, per \`${KERNEL_MANIFEST_REL}\`):`,
    ...shown.map(f => `  - \`${f}\``),
    ...(more > 0 ? [`  - …and ${more} more (see the diff)`] : []),
    '- Binding oracle spec: `src/server/oracle-spec.ts` plus the oracle/invariant module(s) above.',
    '',
    '## Required',
    '1. Audit every behavioral kernel change against the oracle spec: weakened predicates, new accept',
    '   paths, dropped controls/readbacks, widened matching, or any clean-twin false-positive bypass.',
    '2. Author >= 1 rejecting bypass-variant case `tests/parity/corpus/<case-id>.json` with',
    '   `"side": "fp"` and `"expected": { "confirmed": false }` that pins the strongest FP bypass you found',
    '   (or the closest near-miss the new code must keep rejecting). Describe probes by class only.',
    '3. If you find a real defect, fix it minimally inside the touched kernel files and pin it with the case.',
    '4. Validate: `npx tsx scripts/check-kernel-review.ts --base main` must pass, plus the parity/kernel',
    '   tests for the touched oracle(s) and `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`.',
    `5. Commit on \`${branch}\` (never push / merge / touch main) with BOTH trailers:`,
    `   \`Reviewed-by: ${KERNEL_REVIEW_MODEL} <case-id>\``,
    `   \`Author-model: ${KERNEL_REVIEW_MODEL}\``,
    '',
    'If the diff is unsafe and cannot be fixed minimally, exit non-zero WITHOUT the Reviewed-by trailer:',
    'the dispatcher then fails the job closed and never merges it.',
    '',
  ].join('\n')
}

/** dispatch-worker argv for the reviewer: pinned Opus, implement mode (it commits the pin), no fallback. */
export function buildReviewerArgv({ worktree, promptFile }) {
  return [
    'scripts/dispatch-worker.mjs',
    '--tier',
    'standard',
    '--fallback',
    'handoff',
    '--auto-fallback',
    'none',
    '--mode',
    'implement',
    '--expected-model',
    KERNEL_REVIEW_MODEL,
    '--worktree',
    worktree,
    '--prompt-file',
    promptFile,
  ]
}

/** The two post-review gates (run in the branch worktree); both must exit 0. */
export function buildKernelCheckCommands(base = KERNEL_REVIEW_BASE) {
  return [
    ['npx', 'tsx', 'scripts/check-kernel-review.ts', '--base', base],
    ['npx', 'tsx', 'scripts/check-kernel-review.ts', '--fail-on-pending'],
  ]
}

const tail = r =>
  `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    .trim()
    .split('\n')
    .slice(-OUT_TAIL_LINES)
    .join(' | ')
    .slice(0, 600)

/** Re-attach the branch worktree when it is absent (remote jobs pull back only the branch). */
function ensureWorktree(job, { repoRoot, env, spawnSync, exists }) {
  if (job.localWorktree && exists(job.localWorktree)) return true
  const args = ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha]
  return (
    spawnSync('bash', args, { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8' })
      .status === 0
  )
}

/**
 * Run the chain for one finished job. Returns `{ ok, skipped?, detail?, kernelFiles? }`.
 * `deps`: { repoRoot, env, say, spawnSync, exists, readFile }.
 */
export function runKernelReviewChain(job, deps) {
  const { repoRoot, env = process.env, say = () => {} } = deps
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const exists = deps.exists ?? existsSync
  const fail = detail => {
    say(`[kovo-dispatch] KERNEL_REVIEW_FAILED job=${job.stream} ${detail}`)
    return { ok: false, detail: KERNEL_REVIEW_FAILED, reason: detail }
  }
  let kernel
  try {
    kernel = loadKernelManifest(repoRoot, deps.readFile)
  } catch (err) {
    return fail(`manifest: ${err?.message ?? err}`)
  }
  const changed = branchChangedFiles(repoRoot, job.branch, { spawnSync })
  if (!changed) return fail(`cannot diff ${KERNEL_REVIEW_BASE}...${job.branch}`)
  const kernelFiles = kernelFilesTouched(changed, kernel)
  if (kernelFiles.length === 0) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (no confirmation-kernel files touched)`,
    )
    return { ok: true, skipped: true, kernelFiles }
  }
  if (!ensureWorktree(job, { repoRoot, env, spawnSync, exists }))
    return fail('worktree re-attach failed')
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-kernel-review-'))
  try {
    const promptFile = join(tmp, 'review.md')
    writeFileSync(
      promptFile,
      buildKernelReviewPrompt({ stream: job.stream, branch: job.branch, kernelFiles }),
      { mode: 0o600 },
    )
    say(
      `[kovo-dispatch] KERNEL_REVIEW_START job=${job.stream} files=${kernelFiles.length} model=${KERNEL_REVIEW_MODEL}`,
    )
    const opts = {
      cwd: repoRoot,
      env: ensureKovoTmpEnv(env),
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    }
    const rev = spawnSync(
      process.execPath,
      buildReviewerArgv({ worktree: job.localWorktree, promptFile }),
      opts,
    )
    if (rev.status !== 0) return fail(`reviewer exit=${rev.status ?? 'signal'}: ${tail(rev)}`)
    for (const cmd of buildKernelCheckCommands()) {
      const r = spawnSync(cmd[0], cmd.slice(1), { ...opts, cwd: job.localWorktree })
      if (r.status !== 0)
        return fail(`${cmd.slice(2).join(' ')} exit=${r.status ?? 'signal'}: ${tail(r)}`)
    }
    say(`[kovo-dispatch] KERNEL_REVIEW_PASS job=${job.stream} files=${kernelFiles.length}`)
    return { ok: true, kernelFiles }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}
