/**
 * kovo-dispatch dependency-DAG runner (`--dag <dag.json>`) + hot-resume merge repair (`--auto-repair <N>`).
 *
 * DAG: a JSON array of `--batch` jobs plus `id?` (default: stream), `dependsOn?: string[]`, `autoMerge?`
 * (per-job override of `--auto-merge`) and `cmd?` (a local post-dependency shell command instead of a
 * worker). Validated up front (missing reference / cycle fail fast). `runDag()` launches every ready
 * node the moment its upstreams succeed (no wave barriers); a failure skips only its transitive
 * dependents (`skipped-upstream-failed`) while independent branches finish.
 *
 * Leases: a job may declare `lease: string[]` (repo-relative file globs). Two jobs with no dependency path
 * between them whose lease globs can overlap are rejected at parse time (one writer per file); after a
 * green implement node, `auditNodeLease` fails the node (DAG_LEASE_VIOLATION, dependents skipped) when its
 * commits touched a file outside its lease.
 *
 * Red main: a node whose worker exited 0 but whose merge hit `blocked-red-main` waits (bounded by
 * `--red-lock-wait-sec`, `DAG_WAIT_RED_MAIN`) for `main-red.lock` to clear, then re-merges, instead of
 * failing and skipping every dependent. `cmd` nodes honor `--timeout-sec`; SIGINT/SIGTERM aborts the DAG
 * (running cmds killed, unstarted nodes `skipped-aborted`).
 *
 * Auto-repair: a mechanical merge bounce (see `classifyMergeFailure`) rebases `agents/<stream>` onto
 * `main`, then either re-merges (clean rebase of a conflict / moved base) or re-dispatches a focused
 * repair worker on the same local worktree, up to N attempts. Red main and R3-05 kernel-review blocks
 * are never repaired. A BLOCKED_OPUS_REVIEW bounce is re-dispatched at most ONCE per row, and only with
 * structured P0 `opusFindings` attached (else AUTO_REPAIR_STOP).
 */

import { spawn as nodeSpawn, spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { join } from 'node:path'
import {
  ABORT_EXIT_CODE,
  BLOCKED_RED_MAIN,
  KovoDispatchUsageError,
  classifyMergeFailure,
  extractMergeErrorSummary,
  mergeFailureDetail,
} from './kovo-dispatch-results.mjs'
import { finalExitCode, formatSummary, runDeferredMerges } from './kovo-dispatch-results.mjs'
import { TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import {
  MAX_OPUS_REVIEW_REPAIRS,
  OPUS_REVIEW_REASON,
  buildOpusReviewRepairPrompt,
} from './kovo-dispatch-velocity.mjs'
import { opusFindingsOf, p0Findings } from './kovo-dispatch-velocity.mjs'
import { fileInLease, leaseGlobsOverlap } from './kovo-dispatch-greening.mjs'

export const DAG_SKIPPED = 'skipped-upstream-failed'
export const DAG_ABORTED = 'skipped-aborted'
/** Default bound on how long a DAG node waits for `main-red.lock` to clear before re-merging. */
export const DEFAULT_RED_LOCK_WAIT_SEC = 900
export const MAX_RED_LOCK_WAIT_SEC = 24 * 3600
export const RED_LOCK_POLL_MS = 15_000
const CMD_KILL_GRACE_MS = 3000
export const DEFAULT_AUTO_REPAIR = 2
export const MAX_AUTO_REPAIR = 10
export const REPAIR_BASE_REF = 'main'
const DAG_KEYS = new Set(['id', 'dependsOn', 'autoMerge', 'cmd', 'lease'])
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
/** Reasons a clean rebase alone resolves (re-merge without a worker). */
const REBASE_ONLY = new Set(['conflict', 'base-moved'])

const LEASE_BAD_RE = /[[\]!\\]|^\/|(^|\/)\.\.(\/|$)/

/** Validate a job `lease` (repo-relative globs, see kovo-dispatch-greening.mjs) -> trimmed unique globs. */
export function parseLease(lease, where, UsageError = Error) {
  const bad = g => typeof g !== 'string' || !g.trim() || LEASE_BAD_RE.test(g.trim())
  if (!Array.isArray(lease) || lease.length === 0 || lease.some(bad)) {
    throw new UsageError(
      `${where}: lease must be a non-empty array of repo-relative globs (no [], !, .., /x)`,
    )
  }
  for (const g of lease) {
    try {
      leaseGlobsOverlap(g, g) // compiles every brace alternative
    } catch (err) {
      throw new UsageError(`${where}: ${err.message}`)
    }
  }
  return [...new Set(lease.map(g => g.trim()))]
}

function parseDagEntry(raw, where, { baseDir, normalizeJob, UsageError }) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new UsageError(`${where} must be an object`)
  const jobFields = Object.fromEntries(Object.entries(raw).filter(([k]) => !DAG_KEYS.has(k)))
  const dependsOn = raw.dependsOn ?? []
  if (!Array.isArray(dependsOn) || dependsOn.some(d => typeof d !== 'string' || !d)) {
    throw new UsageError(`${where}: dependsOn must be an array of job ids`)
  }
  if (raw.autoMerge !== undefined && typeof raw.autoMerge !== 'boolean') {
    throw new UsageError(`${where}: autoMerge must be a boolean`)
  }
  if (raw.cmd !== undefined) {
    if (typeof raw.cmd !== 'string' || !raw.cmd.trim())
      throw new UsageError(`${where}: cmd must be a non-empty string`)
    if (typeof raw.id !== 'string' || !ID_RE.test(raw.id)) {
      throw new UsageError(`${where}: a cmd job needs an id ([A-Za-z0-9._-], max 64)`)
    }
    if (Object.keys(jobFields).length || raw.autoMerge !== undefined || raw.lease !== undefined) {
      throw new UsageError(`${where} (${raw.id}): a cmd job takes only id, dependsOn and cmd`)
    }
    return { id: raw.id, kind: 'cmd', cmd: raw.cmd, dependsOn: [...new Set(dependsOn)] }
  }
  const job = normalizeJob(jobFields, { baseDir, where })
  const id = raw.id ?? job.stream
  if (typeof id !== 'string' || !ID_RE.test(id))
    throw new UsageError(`${where}: invalid id ${JSON.stringify(id)}`)
  const lease =
    raw.lease === undefined ? undefined : parseLease(raw.lease, `${where} (${id})`, UsageError)
  const deps = [...new Set(dependsOn)]
  return {
    id,
    kind: 'job',
    job,
    autoMerge: raw.autoMerge,
    dependsOn: deps,
    ...(lease ? { lease } : {}),
  }
}

/** Reject two leased jobs with no dependency path between them whose lease globs can overlap. */
export function assertDisjointConcurrentLeases(nodes, UsageError = Error) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const anc = new Map()
  const ancestors = id => {
    if (anc.has(id)) return anc.get(id)
    const set = new Set()
    for (const d of byId.get(id).dependsOn) for (const x of [d, ...ancestors(d)]) set.add(x)
    anc.set(id, set)
    return set
  }
  const leased = nodes.filter(n => n.lease)
  for (let i = 0; i < leased.length; i++) {
    for (let k = i + 1; k < leased.length; k++) {
      const [a, b] = [leased[i], leased[k]]
      if (ancestors(a.id).has(b.id) || ancestors(b.id).has(a.id)) continue
      for (const x of a.lease) {
        const y = b.lease.find(g => leaseGlobsOverlap(x, g))
        if (y === undefined) continue
        throw new UsageError(
          `--dag: concurrent jobs ${a.id} and ${b.id} have overlapping leases ${JSON.stringify(x)} ~ ` +
            `${JSON.stringify(y)} (serialize them with dependsOn or narrow the globs)`,
        )
      }
    }
  }
  return nodes
}

/** Post-run lease audit: `{ ok, outOfLease }` for the files a completed job touched (no lease -> ok). */
export function auditLeaseFiles(node, touchedFiles) {
  if (!node?.lease) return { ok: true, outOfLease: [] }
  const outOfLease = [...new Set(touchedFiles)].filter(f => f && !fileInLease(f, node.lease)).sort()
  return { ok: outOfLease.length === 0, outOfLease }
}

/** Files committed on `branch` since `baseSha` (non-merge commits) via git, or null when git fails. */
export function branchTouchedFiles({ repoRoot, baseSha, branch, spawnSync = nodeSpawnSync }) {
  const args = [
    '-C',
    repoRoot,
    'log',
    '--no-merges',
    '--format=',
    '--name-only',
    `${baseSha}..refs/heads/${branch}`,
  ]
  const r = spawnSync('git', args, { encoding: 'utf8' })
  if (r.status !== 0) return null
  return [
    ...new Set(
      String(r.stdout)
        .split('\n')
        .map(l => l.trim())
        .filter(Boolean),
    ),
  ]
}

/** Fail fast on a missing `dependsOn` reference or a cycle (reported as `a -> b -> a`). */
export function validateDag(nodes, UsageError = Error) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  for (const n of nodes) {
    for (const d of n.dependsOn) {
      if (!byId.has(d))
        throw new UsageError(`--dag: job ${n.id} dependsOn unknown job ${JSON.stringify(d)}`)
      if (d === n.id) throw new UsageError(`--dag: job ${n.id} depends on itself`)
    }
  }
  const color = new Map()
  const stack = []
  const visit = id => {
    color.set(id, 1)
    stack.push(id)
    for (const d of byId.get(id).dependsOn) {
      if (color.get(d) === 1) {
        const cycle = [...stack.slice(stack.indexOf(d)), d].join(' -> ')
        throw new UsageError(`--dag: dependency cycle ${cycle}`)
      }
      if (!color.has(d)) visit(d)
    }
    stack.pop()
    color.set(id, 2)
  }
  for (const n of nodes) if (!color.has(n.id)) visit(n.id)
  return nodes
}

/** Parse + validate a `--dag` manifest (already JSON-decoded). `normalizeJob` validates job fields. */
export function parseDagManifest(list, { baseDir, normalizeJob, UsageError = Error }) {
  if (!Array.isArray(list) || list.length === 0)
    throw new UsageError('--dag must be a non-empty JSON array of jobs')
  const nodes = list.map((raw, i) =>
    parseDagEntry(raw, `--dag[${i}]`, { baseDir, normalizeJob, UsageError }),
  )
  const ids = new Set()
  const streams = new Set()
  for (const n of nodes) {
    if (ids.has(n.id)) throw new UsageError(`--dag: duplicate id ${JSON.stringify(n.id)}`)
    ids.add(n.id)
    if (n.job && streams.has(n.job.stream)) {
      throw new UsageError(`--dag: duplicate stream ${JSON.stringify(n.job.stream)}`)
    }
    if (n.job) streams.add(n.job.stream)
  }
  return assertDisjointConcurrentLeases(validateDag(nodes, UsageError), UsageError)
}

/** Topological waves (display only; the runner never waits on a wave barrier). */
export function dagWaves(nodes) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const depth = new Map()
  const level = id => {
    if (!depth.has(id)) depth.set(id, 1 + Math.max(0, ...byId.get(id).dependsOn.map(level)))
    return depth.get(id)
  }
  const waves = []
  for (const n of nodes) (waves[level(n.id) - 1] ??= []).push(n.id)
  return waves
}

function describeNode(n, autoMerge) {
  const [first, ...more] = n.kind === 'cmd' ? n.cmd.split('\n') : []
  if (n.kind === 'cmd')
    return `${n.id} [cmd] ${first}${more.length ? ` (+${more.length} lines)` : ''}`
  const merge = (n.autoMerge ?? autoMerge) && n.job.mode === 'implement' ? ' auto-merge' : ''
  const lease = n.lease ? ` lease=${n.lease.join(',')}` : ''
  return `${n.id} [${n.job.mode}/${n.job.model}${merge}]${lease}`
}

/** Human `--dag --dry-run` plan: one line per wave, then each job's dependencies. */
export function formatDagPlan(nodes, { autoMerge = false } = {}) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const waves = dagWaves(nodes)
  const lines = [
    `[kovo-dispatch] DAG dry-run jobs=${nodes.length} waves=${waves.length} (eager launch; no wave barriers)`,
  ]
  waves.forEach((ids, i) => {
    lines.push(`wave ${i + 1}: ${ids.join(', ')}`)
    for (const id of ids) {
      const n = byId.get(id)
      const deps = n.dependsOn.length ? ` <- ${n.dependsOn.join(', ')}` : ''
      lines.push(`  ${describeNode(n, autoMerge)}${deps}`)
    }
  })
  return `${lines.join('\n')}\n`
}

/**
 * Eager DAG execution. `runNode(node)` resolves `{ exit, ... }` (exit 0 = success, i.e. merged when
 * auto-merge applies). Resolves `Map<id, { status: ok|failed|skipped-upstream-failed, exit, ... }>`.
 */
export function runDag(nodes, { runNode, say = () => {}, isAborted = () => false }) {
  const results = new Map()
  const started = new Set()
  let running = 0
  return new Promise(resolveAll => {
    const pump = () => {
      if (isAborted()) {
        for (const n of nodes) {
          if (started.has(n.id) || results.has(n.id)) continue
          results.set(n.id, { status: DAG_ABORTED, exit: null, detail: 'aborted' })
          say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=aborted`)
        }
      }
      for (let changed = true; changed;) {
        changed = false
        for (const n of nodes) {
          if (started.has(n.id) || results.has(n.id)) continue
          const bad = n.dependsOn.find(d => results.has(d) && results.get(d).status !== 'ok')
          if (!bad) continue
          results.set(n.id, { status: DAG_SKIPPED, exit: null, detail: `upstream ${bad}` })
          say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=upstream-failed upstream=${bad}`)
          changed = true
        }
      }
      for (const n of nodes) {
        if (started.has(n.id) || results.has(n.id)) continue
        if (!n.dependsOn.every(d => results.get(d)?.status === 'ok')) continue
        started.add(n.id)
        running++
        say(
          `[kovo-dispatch] DAG_START id=${n.id}${n.dependsOn.length ? ` after=${n.dependsOn.join(',')}` : ''}`,
        )
        Promise.resolve()
          .then(() => runNode(n))
          .catch(err => ({
            exit: 1,
            detail: `error: ${String(err?.message ?? err).slice(0, 200)}`,
          }))
          .then(r => {
            running--
            const exit = Number.isInteger(r?.exit) ? r.exit : 1
            results.set(n.id, { ...r, exit, status: exit === 0 ? 'ok' : 'failed' })
            say(`[kovo-dispatch] DAG_DONE id=${n.id} exit=${exit}`)
            pump()
          })
      }
      if (running > 0) return
      for (const n of nodes) {
        if (!results.has(n.id))
          results.set(n.id, {
            status: isAborted() ? DAG_ABORTED : DAG_SKIPPED,
            exit: null,
            detail: isAborted() ? 'aborted' : 'unreachable',
          })
      }
      resolveAll(results)
    }
    pump()
  })
}

export function formatDagSummary(nodes, results, exitCode) {
  const rows = nodes.map(n => ({ n, r: results.get(n.id) ?? { status: DAG_SKIPPED, exit: null } }))
  const count = s => rows.filter(x => x.r.status === s).length
  const lines = [
    `[kovo-dispatch] DAG_DONE exit=${exitCode} jobs=${nodes.length} ok=${count('ok')} ` +
      `failed=${count('failed')} skipped=${count(DAG_SKIPPED) + count(DAG_ABORTED)}`,
    'ID | KIND | STATUS | EXIT | REPAIRED | DETAIL',
  ]
  for (const { n, r } of rows) {
    const detail = String(r.detail ?? '-').slice(0, 200)
    lines.push(
      `${n.id} | ${n.kind} | ${r.status} | ${r.exit ?? '-'} | ${r.repaired ?? 0} | ${detail}`,
    )
  }
  return `${lines.join('\n')}\n`
}

/** Rebase `branch` (checked out at `worktree`, re-created via wt-new.sh if missing) onto main. */
export function rebaseStreamOntoMain({
  repoRoot,
  branch,
  worktree,
  baseSha,
  env,
  git,
  spawnSync = nodeSpawnSync,
}) {
  if (!existsSync(worktree)) {
    const args = ['scripts/wt-new.sh', '--reuse', branch, worktree, baseSha]
    const r = spawnSync('bash', args, {
      cwd: repoRoot,
      env: ensureKovoTmpEnv(env),
      encoding: 'utf8',
    })
    if (r.status !== 0)
      return { ok: false, conflict: false, note: 'local worktree re-create failed' }
  }
  if (git(worktree, ['rebase', REPAIR_BASE_REF]).code === 0) {
    return { ok: true, conflict: false, note: `rebased onto ${REPAIR_BASE_REF}` }
  }
  const unmerged = git(worktree, ['diff', '--name-only', '--diff-filter=U']).stdout
  git(worktree, ['rebase', '--abort'])
  const files = unmerged.split('\n').filter(Boolean).slice(0, 20)
  return files.length
    ? {
        ok: false,
        conflict: true,
        note: `rebase onto ${REPAIR_BASE_REF} conflicts in: ${files.join(', ')}`,
      }
    : {
        ok: false,
        conflict: false,
        note: `rebase onto ${REPAIR_BASE_REF} failed (dirty worktree?); aborted`,
      }
}

export function buildRepairPrompt({ stream, branch, reason, summary, rebase, attempt, attempts }) {
  const rebaseLine = rebase.conflict
    ? `Rebasing onto ${REPAIR_BASE_REF} hit conflicts and was aborted (${rebase.note}). ` +
      `Run \`git merge ${REPAIR_BASE_REF}\` in this worktree and resolve the conflicts first.`
    : `Branch state: ${rebase.note}.`
  return [
    `# Auto-repair ${attempt}/${attempts}: merge gate bounce on ${branch} (stream ${stream})`,
    '',
    `\`scripts/merge-stream.sh ${branch}\` failed with a mechanical bounce (reason: ${reason}).`,
    rebaseLine,
    '',
    'Structured failure summary (secret-free excerpt of the merge log):',
    '```',
    summary || '(no summary lines captured)',
    '```',
    '',
    'Fix ONLY what this failure needs (formatting, wiring, ratchets, types, the failing test); keep the',
    "original stream's intent and file lease. Re-run the targeted check locally (e.g.",
    '`node scripts/check-oxfmt-changed.mjs --write --base main`, `npx tsc --noEmit`, the failing test),',
    `then commit on ${branch}. Do not push or merge.`,
  ].join('\n')
}

/**
 * Hot-resume loop for one merge-failed implement row. Deps: `rebase(row)` -> rebase verdict,
 * `remerge(row)` / `redispatch(row, prompt, attempt)` -> `{ exit, detail, merge }`.
 */
export async function runAutoRepair(
  row,
  { attempts, rebase, remerge, redispatch, say = () => {} },
) {
  let current = row
  let repaired = 0
  let opusRepairs = 0
  for (let k = 1; k <= attempts; k++) {
    const text = current.merge?.summary || current.merge?.line || ''
    const verdict = classifyMergeFailure(text)
    const p0 = verdict.reason === OPUS_REVIEW_REASON ? p0Findings(opusFindingsOf(current)) : []
    const opus = p0.length > 0 && opusRepairs < Math.min(attempts, MAX_OPUS_REVIEW_REPAIRS)
    if (!verdict.repairable && !opus) {
      const why =
        verdict.reason !== OPUS_REVIEW_REASON
          ? 'not mechanically repairable'
          : p0.length
            ? `opus-review repair budget ${MAX_OPUS_REVIEW_REPAIRS} spent`
            : 'no structured opusFindings'
      say(`[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${verdict.reason} (${why})`)
      break
    }
    say(
      `[kovo-dispatch] AUTO_REPAIR job=${row.stream} attempt=${k}/${attempts} reason=${verdict.reason}${opus ? ` p0=${p0.length}` : ''}`,
    )
    repaired = k
    if (opus) opusRepairs += 1
    const rb = await rebase(row)
    const summary = extractMergeErrorSummary(text)
    const prompt = opus
      ? buildOpusReviewRepairPrompt(row.branch, p0, { stream: row.stream, rebaseNote: rb.note })
      : buildRepairPrompt({ ...row, ...verdict, summary, rebase: rb, attempt: k, attempts })
    const next =
      REBASE_ONLY.has(verdict.reason) && rb.ok
        ? await remerge(row)
        : await redispatch(row, prompt, k, { opus })
    current = { ...current, ...next, opusFindings: opusFindingsOf(next) } // never reuse stale findings
    if (current.exit === 0 || current.detail !== 'merge-failed') break
  }
  return { ...current, repaired }
}

/**
 * Pool for an auto-repair re-dispatch: `auto` (freest headless worker; dispatch resumes a clean
 * agents/<stream> from its tip) unless the run is local-only (`--pool local` / KOVO_POOL_OFF=1) or the
 * local rebase left the worktree in an unknown/dirty state (neither clean nor an aborted conflict).
 */
export function repairPoolFor({ rebase, pool, env = {} }) {
  if (env.KOVO_POOL_OFF === '1' || pool === 'local') return 'local'
  if (!rebase || (!rebase.ok && !rebase.conflict)) return 'local'
  return 'auto' // never 'remote': a resume pinned by a late dirty edit must still fall back local
}

/**
 * `--auto-repair` for one merge-failed implement row of an executed plan. `dispatchRepair(opts)` runs a
 * single-job implement plan (auto-merge on, auto-repair off; pool from repairPoolFor) and resolves `{ rows }`.
 * opus-review repairs dispatch with auto-merge OFF, require the branch tip to advance, then land via
 * merge-batch.mjs (`requireBatch`) so the repaired tip re-runs the full Opus seam gate + worker-gate + R3-05.
 */
export async function repairMergeFailedRow(row, deps) {
  const {
    plan,
    attempts,
    env,
    say,
    git,
    rebaseStream = rebaseStreamOntoMain,
    mergeDeps,
    dispatchRepair,
  } = deps
  const job = plan.jobs.find(j => j.stream === row.stream)
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-repair-'))
  const { repoRoot, baseSha } = plan
  let lastRebase = null
  const rebase = async () => {
    lastRebase = await rebaseStream({
      repoRoot,
      branch: row.branch,
      worktree: job.local.worktree,
      baseSha,
      env,
      git,
    })
    return lastRebase
  }
  const remerge = async ({ requireBatch = false } = {}) => {
    const merged = await runDeferredMerges([row.branch], {
      repoRoot,
      lockDir: plan.mergeLock,
      env,
      say,
      ...mergeDeps,
      requireBatch,
    })
    const m = merged[row.branch] ?? { exit: 1, line: 'merge: no result' }
    return { exit: m.exit, merge: m, detail: m.exit === 0 ? null : 'merge-failed' }
  }
  const tipOf = () => {
    const r = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${row.branch}^{commit}`])
    return r?.code === 0 && r.stdout ? String(r.stdout).trim() : null
  }
  const redispatch = async (_row, prompt, k, { opus = false } = {}) => {
    const promptFile = join(tmp, `repair-${k}.md`)
    writeFileSync(promptFile, prompt, { mode: 0o600 })
    const jobs = [{ stream: row.stream, promptFile, model: row.model, mode: 'implement' }]
    const timeoutSec = plan.timeoutSec ?? undefined
    // opus-review: the worker only commits; landing goes through merge-batch.mjs (8-Rule seam gate), never
    // the single-job merge-stream.sh path, and only when the branch provably advanced past the blocked tip.
    const blockedSha = opus ? tipOf() : null
    if (opus && !blockedSha) return { exit: 1, detail: 'repair-tip-unreadable', merge: null }
    const { rows } = await dispatchRepair({
      jobs,
      pool: repairPoolFor({ rebase: lastRebase, pool: deps.pool ?? plan.pool, env }),
      autoMerge: !opus,
      autoRepair: 0,
      timeoutSec,
    })
    if (!opus) return rows[0]
    const worker = rows[0] ?? { exit: 1, detail: 'no-result' }
    if (worker.exit !== 0) return { ...worker, merge: null }
    const newTip = tipOf()
    if (!newTip || newTip === blockedSha) {
      say(
        `[kovo-dispatch] AUTO_REPAIR_NO_ADVANCE job=${row.stream} tip=${String(blockedSha).slice(0, 8)}`,
      )
      return { exit: 1, detail: 'repair-no-advance', merge: null }
    }
    return remerge({ requireBatch: true })
  }
  try {
    return await runAutoRepair(row, { attempts, rebase, remerge, redispatch, say })
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

function killCmdGroup(child, signal) {
  try {
    if (child.pid) process.kill(-child.pid, signal)
    else child.kill?.(signal)
  } catch {
    try {
      child.kill?.(signal)
    } catch {
      // already gone
    }
  }
}

/**
 * One `cmd` DAG node: `bash -c <cmd>` at the repo root (own process group); output forwarded to stderr.
 * `timeoutSec` kills the group (SIGTERM, SIGKILL after a grace) -> exit 124 `cmd-timeout`; `abort`
 * ({ aborted, children }) refuses to start after an abort and lets the DAG kill a running cmd.
 */
export function runDagCmd(node, deps) {
  const { repoRoot, env, stderr, spawnImpl = nodeSpawn, timeoutSec, abort } = deps
  const killGraceMs = deps.killGraceMs ?? CMD_KILL_GRACE_MS
  if (abort?.aborted) return Promise.resolve({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
  return new Promise(resolveExit => {
    const stdio = ['ignore', 'pipe', 'pipe']
    const child = spawnImpl('bash', ['-c', node.cmd], { cwd: repoRoot, env, stdio, detached: true })
    abort?.children.add(child)
    let timedOut = false
    let timer
    let killTimer
    if (timeoutSec) {
      timer = setTimeout(() => {
        timedOut = true
        stderr.write(`[kovo-dispatch] DAG_CMD_TIMEOUT id=${node.id} after=${timeoutSec}s\n`)
        killCmdGroup(child, 'SIGTERM')
        killTimer = setTimeout(() => killCmdGroup(child, 'SIGKILL'), killGraceMs)
        killTimer.unref?.()
      }, timeoutSec * 1000)
      timer.unref?.()
    }
    const settle = r => {
      clearTimeout(timer)
      clearTimeout(killTimer)
      abort?.children.delete(child)
      resolveExit(r)
    }
    child.stdout?.on('data', c => stderr.write(c))
    child.stderr?.on('data', c => stderr.write(c))
    child.on('error', () => settle({ exit: 1, detail: 'cmd-spawn-failed' }))
    child.on('close', code => {
      if (timedOut) settle({ exit: TIMEOUT_EXIT_CODE, detail: 'cmd-timeout' })
      else if (abort?.aborted && code !== 0) settle({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
      else settle({ exit: code ?? 1, detail: code === 0 ? null : 'cmd-failed' })
    })
  })
}

/** `main-red.lock` path shared with merge-stream.sh / merge-batch.mjs / ci-auto-heal.mjs. */
export function redLockPath(env = process.env, home = process.env.HOME ?? '') {
  return join(env.KOVO_GATE_STATE_DIR || join(home, '.config', 'kovo'), 'main-red.lock')
}

const defaultSleep = ms => new Promise(r => setTimeout(r, ms))

/**
 * BH7-01: an implement node whose worker exited 0 but whose merge hit `blocked-red-main` waits (bounded)
 * for `main-red.lock` to clear and re-merges, instead of failing and DAG_SKIP-ing every dependent.
 * Returns the (possibly updated) row. deps: { lockFile, waitSec, remerge(branch), exists, sleep, now,
 * pollMs, isAborted, say }.
 */
export async function waitRedMainThenRemerge(row, deps) {
  const { lockFile, waitSec = DEFAULT_RED_LOCK_WAIT_SEC, remerge, say = () => {} } = deps
  const { exists = existsSync, sleep = defaultSleep, now = Date.now } = deps
  const { pollMs = RED_LOCK_POLL_MS, isAborted = () => false } = deps
  const deadline = now() + waitSec * 1000
  let current = row
  while (current?.detail === BLOCKED_RED_MAIN && current.branch && !isAborted()) {
    const why = (() => {
      try {
        return readFileSync(lockFile, 'utf8').trim().split('\n')[0].slice(0, 120)
      } catch {
        return '-'
      }
    })()
    say(
      `[kovo-dispatch] DAG_WAIT_RED_MAIN job=${current.stream} lock=${lockFile} max=${waitSec}s ` +
        `reason=${JSON.stringify(why)}`,
    )
    while (exists(lockFile) && now() < deadline && !isAborted()) await sleep(pollMs)
    if (exists(lockFile) || isAborted()) {
      say(`[kovo-dispatch] DAG_WAIT_RED_MAIN_TIMEOUT job=${current.stream} after=${waitSec}s`)
      return current
    }
    say(`[kovo-dispatch] DAG_RED_MAIN_CLEARED job=${current.stream}; re-merging ${current.branch}`)
    const m = await remerge(current.branch)
    say(`[kovo-dispatch] MERGE_DONE job=${current.stream} exit=${m.exit} ${m.line ?? ''}`)
    current = {
      ...current,
      merge: m,
      exit: m.exit,
      detail: m.exit === 0 ? null : mergeFailureDetail(m),
    }
    if (now() >= deadline) break
  }
  return current
}

/**
 * Post-run lease audit of one finished implement node (lease declared): every file its non-merge commits
 * since the plan base touched must match `node.lease`. Fails closed (unreadable branch history is a
 * violation). A rebased auto-repair attributes upstream commits to the range and is reported, never dropped.
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const files = branch
    ? touchedFiles({ repoRoot: plan.repoRoot, baseSha: plan.baseSha, branch })
    : null
  if (!files)
    return { ok: false, outOfLease: [], note: `lease-audit-unreadable branch=${branch ?? '-'}` }
  const r = auditLeaseFiles(node, files)
  const shown = r.outOfLease.slice(0, 20).join(', ')
  return {
    ...r,
    note: r.ok ? null : `lease-violation (${r.outOfLease.length} file(s) outside lease): ${shown}`,
  }
}

/**
 * `--dag` CLI body. Host callbacks: `planFor(opts)` -> dispatch plan at the CURRENT HEAD (so downstream
 * jobs start from the merged upstream), `executePlan(plan, opts)` -> `{ exitCode, rows }`, `poolOk()`.
 */
export async function runDagDispatch(opts, host) {
  const { planFor, executePlan, poolOk, env, stdout, stderr, cmdSpawn, remerge } = host
  const signalTarget = host.signalTarget ?? process
  if (opts.dryRun) {
    stdout.write(formatDagPlan(opts.dag, { autoMerge: opts.autoMerge }))
    return 0
  }
  let repoRoot
  try {
    repoRoot = planFor(opts).repoRoot // fail fast: repo + every prompt readable and within limits
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return 2
  }
  if (opts.jobs.length && !poolOk()) return 2
  const say = l => stderr.write(`${l}\n`)
  const abort = { aborted: false, children: new Set() }
  const onSignal = sig => {
    if (abort.aborted) return
    abort.aborted = true
    say(`[kovo-dispatch] DAG_ABORT signal=${sig}; no new nodes start`)
    for (const c of abort.children) killCmdGroup(c, 'SIGTERM')
  }
  const onSigterm = () => onSignal('SIGTERM')
  const onSigint = () => onSignal('SIGINT')
  signalTarget.on?.('SIGTERM', onSigterm)
  signalTarget.on?.('SIGINT', onSigint)
  const redWait = {
    lockFile: host.redLockFile ?? redLockPath(env),
    waitSec: opts.redLockWaitSec ?? DEFAULT_RED_LOCK_WAIT_SEC,
    remerge,
    exists: host.exists,
    sleep: host.sleep,
    now: host.now,
    pollMs: host.redLockPollMs,
    isAborted: () => abort.aborted,
    say,
  }
  const runNode = async node => {
    if (node.kind === 'cmd') {
      const timeoutSec = opts.timeoutSec
      return runDagCmd(node, { repoRoot, env, stderr, spawnImpl: cmdSpawn, timeoutSec, abort })
    }
    if (abort.aborted) return { exit: ABORT_EXIT_CODE, detail: 'aborted' }
    const nodeOpts = { ...opts, jobs: [node.job], autoMerge: node.autoMerge ?? opts.autoMerge }
    const plan = planFor(nodeOpts)
    let { exitCode, rows } = await executePlan(plan, nodeOpts)
    if (rows[0]?.detail === BLOCKED_RED_MAIN && remerge) {
      const row = await waitRedMainThenRemerge(rows[0], redWait)
      rows = [row, ...rows.slice(1)]
      exitCode = finalExitCode(rows.map(r => r.exit))
    }
    stdout.write(formatSummary(rows, exitCode))
    const detail = rows[0]?.detail ?? null
    const audit = exitCode === 0 ? auditNodeLease(node, plan, host.leaseTouchedFiles) : null
    if (audit && !audit.ok) say(`[kovo-dispatch] DAG_LEASE_VIOLATION id=${node.id} ${audit.note}`)
    if (audit && !audit.ok) return { exit: 1, repaired: rows[0]?.repaired ?? 0, detail: audit.note }
    return { exit: exitCode, repaired: rows[0]?.repaired ?? 0, detail }
  }
  let results
  try {
    results = await runDag(opts.dag, { runNode, say, isAborted: () => abort.aborted })
  } finally {
    signalTarget.off?.('SIGTERM', onSigterm)
    signalTarget.off?.('SIGINT', onSigint)
  }
  const exits = [...results.values()].filter(r => r.exit !== null).map(r => r.exit)
  let exitCode = finalExitCode(exits)
  if (abort.aborted && exitCode === 0) exitCode = ABORT_EXIT_CODE
  stdout.write(formatDagSummary(opts.dag, results, exitCode))
  return exitCode
}
