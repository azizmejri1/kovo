/**
 * kovo-dispatch velocity primitives (all fail closed):
 *   1. `withSeamContractPreamble` — appends the 8-Rule Opus seam-gate checklist (rendered from the shared
 *      `SEAM_RULES_CONTRACT`) plus the validate-locally / never-loop-merge-gates rule to `implement` briefs
 *      (idempotent via SEAM_CONTRACT_SENTINEL; omitted cleanly when it would exceed the prompt cap).
 *   2. Structured `BLOCKED_OPUS_REVIEW` findings (`extractOpusFindings` / `parseOpusFindingsText`) and the
 *      one-shot repair brief `buildOpusReviewRepairPrompt` consumed by `--auto-repair`.
 *   3. Summary-time exit-42 salvage: `isCleanWorkerCommit` + `verifySalvagedCommit` (tsc + sim-gate run
 *      CONCURRENTLY in a detached scratch worktree) -> `salvageSummaryHandoff`. Any doubt keeps the normal 42 handoff; a
 *      salvaged branch still runs EVERY normal pre-merge gate (R3-05, oxfmt, merge-batch / merge-stream).
 * No imports from the other kovo-dispatch-* modules (they import this one; helpers reuse `withScratchWorktree`).
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { basename, join } from 'node:path'
import { HANDOFF_FILENAME } from '../dispatch-worker.mjs'
import { parseHandoffRecord } from './dispatch-outcome.mjs'
import {
  citedSeamRuleIds,
  renderSeamReviewerRules,
  renderSeamWorkerRules,
} from './seam-rules-contract.mjs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

// --- 1. seam-contract preamble ------------------------------------------------------------------

export const SEAM_CONTRACT_SENTINEL = '<!-- kovo:seam-contract -->'
/** Full merge-time gates an implement worker must NOT loop inside its own coding session. */
const SEAM_MERGE_ONLY_GATES = Object.freeze([
  'bash scripts/worker-gate.sh',
  'node scripts/opus-diff-review.mjs',
])
/** Rendered from the ONE shared `SEAM_RULES_CONTRACT` (rule text never lives here; see seam-rules-contract.mjs). */
export const SEAM_CONTRACT_PREAMBLE = [
  SEAM_CONTRACT_SENTINEL,
  '## Seam contract (8-Rule Opus seam gate) — satisfy it up front to avoid merge bounces',
  ...renderSeamWorkerRules(),
  '## Validate locally, then hand off (never loop the merge gates)',
  `- Do NOT loop the full \`${SEAM_MERGE_ONLY_GATES[0]}\` or \`${SEAM_MERGE_ONLY_GATES[1]}\` inside your coding`,
  '  session: the merge train runs both exactly once on the merged tree.',
  '- Validate with targeted `node --test <touched test files>` + `npx tsc --noEmit` + `bash scripts/sim-gate.sh`',
  '  (optionally `bash scripts/worker-gate.sh --preflight` once), then commit and hand off.',
].join('\n')

/**
 * -> `{ prompt, applied, reason }`. Applies only to `mode === 'implement'`, unless `disabled`
 * (`--no-seam-preamble`) or the brief already carries the sentinel. When appending would push a brief that
 * fits `maxBytes` over it, the preamble is omitted (`reason: 'max-prompt-bytes'`) instead of failing.
 */
export function withSeamContractPreamble(
  prompt,
  { mode, disabled = false, maxBytes = Infinity } = {},
) {
  const text = String(prompt ?? '')
  if (mode !== 'implement') return { prompt: text, applied: false, reason: 'mode' }
  if (disabled) return { prompt: text, applied: false, reason: 'disabled' }
  if (text.includes(SEAM_CONTRACT_SENTINEL))
    return { prompt: text, applied: false, reason: 'present' }
  const next = `${text.replace(/\n*$/, '')}\n\n${SEAM_CONTRACT_PREAMBLE}\n`
  if (Buffer.byteLength(next, 'utf8') > maxBytes)
    return { prompt: text, applied: false, reason: 'max-prompt-bytes' }
  return { prompt: next, applied: true, reason: null }
}

// --- 2. structured opus-review findings + one-shot repair brief ---------------------------------

export const OPUS_REVIEW_REASON = 'opus-review'
/** `--auto-repair` re-dispatches an opus-review bounce at most this many times per row. */
export const MAX_OPUS_REVIEW_REPAIRS = 1
export const OPUS_FINDINGS_LINE = 'opus-review P0 findings: '
export const OPUS_FINDINGS_DIRNAME = 'kovo-opus-findings'

/** -> `{ severity, ruleId, file, line, proof, edge }`, or null when severity / ruleId are missing. */
export function normalizeOpusFinding(f) {
  if (!f || typeof f !== 'object') return null
  const severity = typeof f.severity === 'string' ? f.severity.trim() : ''
  const ruleId = typeof f.ruleId === 'string' ? f.ruleId.trim() : ''
  if (!severity || !ruleId) return null
  const line = Number.isInteger(f.line) && f.line > 0 ? f.line : null
  const str = v => (typeof v === 'string' ? v : v == null ? '' : JSON.stringify(v))
  return { severity, ruleId, file: str(f.file), line, proof: str(f.proof), edge: str(f.edge) }
}

/** Findings for `branch` from a merge-batch `--json` summary (`opusFindings: [{ branch, sha, findings }]`). */
export function extractOpusFindings(summary, branch) {
  const sets = Array.isArray(summary?.opusFindings) ? summary.opusFindings : []
  return sets
    .filter(s => s?.branch === branch && Array.isArray(s.findings))
    .flatMap(s => s.findings.map(normalizeOpusFinding))
    .filter(Boolean)
}

/** Same, from merge output text (`merge-batch: opus-review P0 findings: <json>`, last occurrence wins). */
export function parseOpusFindingsText(text, branch) {
  const line = String(text ?? '')
    .split('\n')
    .findLast(l => l.includes(OPUS_FINDINGS_LINE))
  if (!line) return []
  try {
    return extractOpusFindings(
      {
        opusFindings: JSON.parse(
          line.slice(line.indexOf(OPUS_FINDINGS_LINE) + OPUS_FINDINGS_LINE.length),
        ),
      },
      branch,
    )
  } catch {
    return [] // unparseable findings line == no structured findings: the repair path fails closed
  }
}

export const p0Findings = list =>
  Array.isArray(list) ? list.filter(f => f?.severity === 'P0') : []

/** Structured findings attached to a row (`row.opusFindings`, else its merge outcome's). */
export function opusFindingsOf(row) {
  const own = Array.isArray(row?.opusFindings) ? row.opusFindings : []
  return own.length ? own : Array.isArray(row?.merge?.opusFindings) ? row.merge.opusFindings : []
}

/** Compact JSON copy under the Kovo tmp dir -> path, or null (with a say() note) when it cannot be written. */
export function saveOpusFindings(
  branch,
  findings,
  { env = process.env, say = () => {}, now = Date.now } = {},
) {
  try {
    const dir = join(resolveKovoTmpDir(env), OPUS_FINDINGS_DIRNAME)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const path = join(dir, `${String(branch).replace(/[^A-Za-z0-9._-]/g, '_')}-${now()}.json`)
    writeFileSync(path, `${JSON.stringify({ branch, findings })}\n`, { mode: 0o600 })
    return path
  } catch (err) {
    say(
      `[kovo-dispatch] OPUS_FINDINGS_SAVE_FAILED branch=${branch} error=${err?.code ?? err?.message ?? err}`,
    )
    return null
  }
}

/** Focused repair brief: every P0 `ruleId`, `file:line`, `proof`, and `edge` verbatim. */
export function buildOpusReviewRepairPrompt(branch, findings, { stream, rebaseNote } = {}) {
  const p0 = p0Findings(findings)
  const lines = [
    `# Auto-repair: Opus seam review blocked \`${branch}\`${stream ? ` (stream ${stream})` : ''}`,
    '',
    `The merge train returned BLOCKED_OPUS_REVIEW with ${p0.length} P0 finding(s). Fix EVERY P0 below`,
    'structurally (real wiring / schema-backed classification / registered budgets / fail-closed paths),',
    "keeping the original stream's intent and file lease. Defensive QA framing; follow AGENTS.md.",
    '',
  ]
  if (rebaseNote) lines.push(`Branch state: ${rebaseNote}`, '')
  p0.forEach((f, i) => {
    lines.push(
      `## P0 ${i + 1}: ${f.ruleId} \`${f.line ? `${f.file}:${f.line}` : f.file || '(unattributed)'}\``,
    )
    lines.push('Proof:', '```', f.proof || '(none)', '```')
    if (f.edge) lines.push('Edge:', '```', f.edge, '```')
    lines.push('')
  })
  const cited = citedSeamRuleIds(p0)
  if (cited.length)
    lines.push('## Cited seam rules (shared contract)', renderSeamReviewerRules({ ids: cited }), '')
  lines.push(
    '## Rules',
    '- NEVER bypass the review: no `--no-opus-review`, no blanket `Review-override` trailers, no reviewer edits.',
    '- NEVER touch the R3-05 kernel review lane (no `Reviewed-by` / `Kernel-cosmetic` / `Post-review` trailers).',
    '',
    '## Then',
    '1. `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`',
    '2. `node --test` on the test files you touched, then `bash scripts/sim-gate.sh`',
    `3. Commit cleanly on \`${branch}\` (never push / merge / touch main). Exit non-zero if you cannot fix it.`,
    '',
  )
  return lines.join('\n')
}

// --- 3. summary-time exit-42 salvage -----------------------------------------------------------

/** The exact subject `kovo-dispatch worker-exec` gives the commit rescuing a failed remote worktree. */
export const rescueWipSubject = (stream, exitCode) =>
  `wip(${stream}): preserve remote worktree after worker exit ${exitCode} (kovo-dispatch rescue)`
export const RESCUE_WIP_SUBJECT_RE =
  /^wip\([^)]*\): preserve remote worktree after worker exit -?\d+ \(kovo-dispatch rescue\)/

/** Partial checkpoint commits (`wip: ...`, `wip(s): ...`, `[WIP] ...`, `WIP: ...`) are never salvage tips. */
export const WIP_CHECKPOINT_SUBJECT_RE = /^(?:wip\b|\[wip\]|\[?wip\]?\s*[:(])/i

export const SALVAGE_TSC_TIMEOUT_MS = 20 * 60 * 1000
export const SALVAGE_SIM_GATE_TIMEOUT_MS = 15 * 60 * 1000

export function defaultSalvageGit(cwd, args) {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

/** Tip of `refs/heads/<branch>` right before the run (null when absent): the salvage base for resumes. */
export function branchStartTip(repoRoot, branch, git = defaultSalvageGit) {
  if (!branch) return null
  const r = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${branch}^{commit}`])
  return r.code === 0 && r.stdout ? r.stdout : null
}

/**
 * -> `{ ok, why, sha? }`: `branch` has >= 1 commit past `baseSha`, its tip is NOT the automated rescue WIP
 * commit nor a partial `wip` checkpoint, no commit in range adds the handoff record, and (when given and present) `worktree` is clean.
 */
export function isCleanWorkerCommit(
  repoRoot,
  baseSha,
  branch,
  { git = defaultSalvageGit, worktree = null, exists = existsSync } = {},
) {
  if (!baseSha || !branch) return { ok: false, why: 'no-base-or-branch' }
  const count = git(repoRoot, ['rev-list', '--count', `${baseSha}..refs/heads/${branch}`])
  if (count.code !== 0 || !/^\d+$/.test(count.stdout)) return { ok: false, why: 'rev-list-failed' }
  if (Number(count.stdout) < 1) return { ok: false, why: 'no-commits-ahead' }
  const tip = git(repoRoot, ['log', '-1', '--format=%H%x00%s', `refs/heads/${branch}`])
  const [sha, subject = ''] = tip.code === 0 ? tip.stdout.split('\0') : []
  if (!sha) return { ok: false, why: 'tip-unreadable' }
  if (RESCUE_WIP_SUBJECT_RE.test(subject)) return { ok: false, why: 'rescue-wip-tip', sha }
  if (WIP_CHECKPOINT_SUBJECT_RE.test(subject.trim()))
    return { ok: false, why: 'wip-checkpoint-tip', sha }
  const names = git(repoRoot, ['diff', '--name-only', baseSha, sha])
  if (names.code !== 0) return { ok: false, why: 'diff-unavailable', sha }
  if (names.stdout.split('\n').some(n => basename(n) === HANDOFF_FILENAME))
    return { ok: false, why: 'handoff-record-committed', sha }
  if (worktree && exists(worktree)) {
    const st = git(worktree, ['status', '--porcelain', '--untracked-files=all'])
    if (st.code !== 0) return { ok: false, why: 'worktree-status-failed', sha }
    const dirty = st.stdout.split('\n').filter(l => l && !l.endsWith(` ${HANDOFF_FILENAME}`))
    if (dirty.length) return { ok: false, why: `dirty-worktree:${dirty.length}`, sha }
  }
  return { ok: true, why: 'clean-commit', sha }
}

/**
 * Fail-closed read of the exit-42 handoff record -> `{ ok, why, stop? }` via the v2 `stopKind` union. Salvage
 * is allowed ONLY for a genuine `safety_stop` with zero model mismatches (`salvageEligible`); a downgrade,
 * transient `<synthetic>` frame, CLI error, legacy v1, or corrupt record always stays a handoff.
 */
export function readSalvageHandoff(path) {
  if (!path) return { ok: false, why: 'handoff-missing' }
  let raw
  try {
    raw = readFileSync(path, 'utf8')
  } catch {
    return { ok: false, why: 'handoff-unreadable' }
  }
  const parsed = parseHandoffRecord(raw)
  if (!parsed.ok) return { ok: false, why: parsed.why }
  if (!parsed.salvageEligible)
    return { ok: false, why: `handoff-not-salvageable:${parsed.stopKind}`, stop: parsed.stopKind }
  return { ok: true, why: 'handoff-ok', stop: parsed.stopKind }
}

/** Salvage checks, run CONCURRENTLY inside the detached scratch worktree; a failure is reported in this order. */
export const SALVAGE_CHECKS = Object.freeze([
  Object.freeze({
    name: 'tsc',
    cmd: './node_modules/.bin/tsc',
    args: ['--noEmit'],
    timeout: SALVAGE_TSC_TIMEOUT_MS,
  }),
  Object.freeze({
    name: 'sim-gate',
    cmd: 'bash',
    args: ['scripts/sim-gate.sh'],
    timeout: SALVAGE_SIM_GATE_TIMEOUT_MS,
  }),
])

/** Backstop past the slowest check's own timeout before the fork-join runner itself is killed. */
export const CONCURRENT_CHECKS_GRACE_MS = 30 * 1000
/**
 * Fork-join runner (one child node process): every check spawns at once, `Promise.all` awaits them, and one
 * JSON line `[{ name, status }]` is printed. Callers stay synchronous (the job-done salvage seam is sync).
 */
const CONCURRENT_CHECKS_RUNNER = `const { spawn } = require('node:child_process')
const checks = JSON.parse(process.argv[1])
const run = c => new Promise(done => {
  const p = spawn(c.cmd, c.args, { stdio: 'ignore', timeout: c.timeout })
  p.on('error', () => done({ name: c.name, status: null }))
  p.on('close', code => done({ name: c.name, status: code }))
})
Promise.all(checks.map(run)).then(r => process.stdout.write(JSON.stringify(r) + '\\n'))`

/**
 * Run `checks` (`{ name, cmd, args, timeout }`) concurrently in `cwd` -> `{ ok }` or `{ ok: false, failed }`
 * (`failed` = first failing check in `checks` order, or `runner` when the fork-join output is unreadable).
 */
export function runConcurrentChecks(checks, { cwd, env = process.env, spawnSync = nodeSpawnSync }) {
  const spec = checks.map(({ name, cmd, args, timeout }) => ({ name, cmd, args, timeout }))
  const r = spawnSync(
    process.execPath,
    ['--input-type=commonjs', '-e', CONCURRENT_CHECKS_RUNNER, JSON.stringify(spec)],
    {
      cwd,
      env,
      encoding: 'utf8',
      timeout: Math.max(...spec.map(c => c.timeout)) + CONCURRENT_CHECKS_GRACE_MS,
      maxBuffer: 1 << 20,
    },
  )
  let results
  try {
    results = JSON.parse(
      String(r.stdout ?? '')
        .trim()
        .split('\n')
        .pop() || 'null',
    )
  } catch {
    return { ok: false, failed: 'runner' } // unreadable fork-join output fails closed
  }
  if (!Array.isArray(results)) return { ok: false, failed: 'runner' }
  const status = new Map(results.map(x => [x?.name, x?.status]))
  const bad = spec.find(c => status.get(c.name) !== 0)
  return bad ? { ok: false, failed: bad.name } : { ok: true }
}

/**
 * Detached scratch worktree at `sha` (node_modules + worker/node_modules symlinked from `repoRoot`) ->
 * `fn(wt, runEnv)`'s result, or `{ ok: false, failed: 'worktree-add' }`. The scratch tree is always removed.
 */
export function withScratchWorktree(
  { repoRoot, sha, env = process.env, git = defaultSalvageGit, prefix = 'kovo-salvage-' },
  fn,
) {
  const runEnv = ensureKovoTmpEnv(env)
  const scratch = mkdtempSync(join(resolveKovoTmpDir(runEnv), prefix))
  const wt = join(scratch, 'wt')
  try {
    if (git(repoRoot, ['worktree', 'add', '--detach', '-f', wt, sha]).code !== 0)
      return { ok: false, failed: 'worktree-add' }
    for (const rel of ['node_modules', 'worker/node_modules']) {
      if (existsSync(join(repoRoot, rel)) && !existsSync(join(wt, rel)))
        symlinkSync(join(repoRoot, rel), join(wt, rel))
    }
    return fn(wt, runEnv)
  } finally {
    git(repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(scratch, { recursive: true, force: true })
    git(repoRoot, ['worktree', 'prune'])
  }
}

/** Scratch worktree at `sha`: `tsc --noEmit` and `bash scripts/sim-gate.sh` concurrently -> `{ ok, failed? }`. */
export function verifySalvagedCommit({
  repoRoot,
  sha,
  env = process.env,
  git = defaultSalvageGit,
  spawnSync = nodeSpawnSync,
}) {
  return withScratchWorktree({ repoRoot, sha, env, git }, (wt, runEnv) => {
    const heap = `${runEnv.NODE_OPTIONS ?? ''} --max-old-space-size=8192`.trim()
    return runConcurrentChecks(SALVAGE_CHECKS, {
      cwd: wt,
      env: { ...runEnv, NODE_OPTIONS: heap },
      spawnSync,
    })
  })
}

/**
 * Summary-time exit-42 salvage for one `implement` job (`job.startTip ?? job.baseSha` is the base). ->
 * `{ salvaged, sha?, why }`. Salvaged ONLY when the handoff record (`handoffPath`, default
 * `<localWorktree>/.kovo-handoff.json`) passes `readSalvageHandoff`, `isCleanWorkerCommit` holds, AND
 * tsc + sim-gate pass.
 */
export function salvageSummaryHandoff(
  job,
  {
    repoRoot,
    env = process.env,
    say = () => {},
    git,
    spawnSync,
    verify = verifySalvagedCommit,
    handoffPath,
  } = {},
) {
  if (job?.mode !== 'implement' || !job.branch) return { salvaged: false, why: 'not-implement' }
  const recordPath =
    handoffPath ?? (job.localWorktree ? join(job.localWorktree, HANDOFF_FILENAME) : null)
  const handoff = readSalvageHandoff(recordPath)
  if (!handoff.ok) {
    say(`[kovo-dispatch] SALVAGE_SKIPPED job=${job.stream} reason=${handoff.why}`)
    return { salvaged: false, why: handoff.why }
  }
  const base = job.startTip ?? job.baseSha
  const clean = isCleanWorkerCommit(repoRoot, base, job.branch, {
    git: git ?? defaultSalvageGit,
    worktree: job.localWorktree,
  })
  if (!clean.ok) {
    say(`[kovo-dispatch] SALVAGE_SKIPPED job=${job.stream} reason=${clean.why}`)
    return { salvaged: false, why: clean.why }
  }
  const short = clean.sha.slice(0, 8)
  say(
    `[kovo-dispatch] SALVAGE_VERIFY job=${job.stream} sha=${short} checks=${SALVAGE_CHECKS.map(c => c.name).join(',')}`,
  )
  const v = verify({
    repoRoot,
    sha: clean.sha,
    env,
    ...(git ? { git } : {}),
    ...(spawnSync ? { spawnSync } : {}),
  })
  if (!v.ok) {
    say(
      `[kovo-dispatch] SALVAGE_FAILED job=${job.stream} sha=${short} failed=${v.failed ?? 'unknown'}`,
    )
    return { salvaged: false, why: `verify-failed:${v.failed ?? 'unknown'}`, sha: clean.sha }
  }
  say(`[kovo-dispatch] SALVAGED_CLEAN_COMMIT job=${job.stream} sha=${short} reason=summary-exit-42`)
  return { salvaged: true, why: 'clean-commit', sha: clean.sha }
}
