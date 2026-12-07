/**
 * kovo-dispatch velocity primitives (all fail closed):
 *   1. `withSeamContractPreamble` — appends the 8-Rule Opus seam-gate checklist to `implement` briefs
 *      (idempotent via SEAM_CONTRACT_SENTINEL; omitted cleanly when it would exceed the prompt cap).
 *   2. Structured `BLOCKED_OPUS_REVIEW` findings (`extractOpusFindings` / `parseOpusFindingsText`) and the
 *      one-shot repair brief `buildOpusReviewRepairPrompt` consumed by `--auto-repair`.
 *   3. Summary-time exit-42 salvage: `isCleanWorkerCommit` + `verifySalvagedCommit` (tsc + sim-gate in a
 *      detached scratch worktree) -> `salvageSummaryHandoff`. Any doubt keeps the normal 42 handoff; a
 *      salvaged branch still runs EVERY normal pre-merge gate (R3-05, oxfmt, merge-batch / merge-stream).
 * No imports from the other kovo-dispatch-* modules (they import this one).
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
import { HANDOFF_FILENAME, classifyGenuineStop } from '../dispatch-worker.mjs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

// --- 1. seam-contract preamble ------------------------------------------------------------------

export const SEAM_CONTRACT_SENTINEL = '<!-- kovo:seam-contract -->'
export const SEAM_CONTRACT_PREAMBLE = [
  SEAM_CONTRACT_SENTINEL,
  '## Seam contract (8-Rule Opus seam gate) — satisfy it up front to avoid merge bounces',
  '- R1 No hollow wiring: every new exported function, option, interface field, or return property needs a',
  '  live production caller/reader in `src/` or `worker/`.',
  '- R2 Zero keyword/wordlist heuristics: never classify authz, tenancy, privilege, roles, or sensitivity with',
  '  hardcoded English wordlists or name-matching regexes; use AST, ORM/SQL schema declarations, or attested runtime values.',
  '- R3 No unregistered magic caps: non-trivial scan/walk ceilings live in `src/server/core/budgets/` (or',
  '  `run-safety-budgets.ts`) and emit truncation telemetry or fail closed cleanly.',
  '- R4 Zero target-app vocabulary in `src/server/**`: no target-specific enum/flag/route names or doc examples.',
  '- R5 Fail closed on errors: no silent `catch {}`, `{}` tool args, or unintended fallbacks.',
  '- R6 No duplicate primitives: extend the shared primitive and retire dual paths.',
  '- R7 Deterministic run-scoped disposal of per-run state (maps, sets, handles, timers).',
  '- R8 Modified files stay <= 800 effective lines; added lines stay <= 140 chars.',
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
 * Fail-closed read of the exit-42 handoff record -> `{ ok, why, stop? }`. Refuses an unreadable / non-object
 * record, a missing `reason`, and a model downgrade (`model-mismatch`, via the shared classifyGenuineStop):
 * a downgraded worker's commits were not authored by the expected model, so they always stay a handoff.
 */
export function readSalvageHandoff(path) {
  if (!path) return { ok: false, why: 'handoff-missing' }
  let record
  try {
    record = JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return { ok: false, why: 'handoff-unreadable' } // fail closed: unknown stop reason is never salvaged
  }
  if (!record || typeof record !== 'object' || Array.isArray(record))
    return { ok: false, why: 'handoff-unreadable' }
  if (typeof record.reason !== 'string' || !record.reason)
    return { ok: false, why: 'handoff-no-reason' }
  const stop = classifyGenuineStop(record.reason, {
    safetyStops: record.safetyStops,
    fallbackCredit: record.fallbackCredit,
  })
  if (stop === 'model-downgrade') return { ok: false, why: 'handoff-model-mismatch', stop }
  return { ok: true, why: 'handoff-ok', stop }
}

/** Salvage checks, in order, inside the detached scratch worktree. */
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

/**
 * Detached scratch worktree at `sha` (node_modules + worker/node_modules symlinked from `repoRoot`):
 * `tsc --noEmit` then `bash scripts/sim-gate.sh`. -> `{ ok, failed? }`; the scratch tree is always removed.
 */
export function verifySalvagedCommit({
  repoRoot,
  sha,
  env = process.env,
  git = defaultSalvageGit,
  spawnSync = nodeSpawnSync,
}) {
  const runEnv = ensureKovoTmpEnv(env)
  const scratch = mkdtempSync(join(resolveKovoTmpDir(runEnv), 'kovo-salvage-'))
  const wt = join(scratch, 'wt')
  try {
    if (git(repoRoot, ['worktree', 'add', '--detach', '-f', wt, sha]).code !== 0)
      return { ok: false, failed: 'worktree-add' }
    for (const rel of ['node_modules', 'worker/node_modules']) {
      if (existsSync(join(repoRoot, rel)) && !existsSync(join(wt, rel)))
        symlinkSync(join(repoRoot, rel), join(wt, rel))
    }
    const heap = `${runEnv.NODE_OPTIONS ?? ''} --max-old-space-size=8192`.trim()
    for (const c of SALVAGE_CHECKS) {
      const r = spawnSync(c.cmd, c.args, {
        cwd: wt,
        env: { ...runEnv, NODE_OPTIONS: heap },
        encoding: 'utf8',
        timeout: c.timeout,
        maxBuffer: 64 << 20,
      })
      if (r.status !== 0) return { ok: false, failed: c.name }
    }
    return { ok: true }
  } finally {
    git(repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(scratch, { recursive: true, force: true })
    git(repoRoot, ['worktree', 'prune'])
  }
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
