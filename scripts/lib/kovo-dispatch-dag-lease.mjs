/**
 * kovo-dispatch `--dag` post-run lease audit (extracted from kovo-dispatch-dag.mjs).
 *
 * A green implement node's OWN commits must stay inside its declared `lease` globs (DAG_LEASE_VIOLATION
 * otherwise). "Own commits" is computed against the node's merge target (`--target-branch` ref, else
 * `main`), never only the stale plan `baseSha`: an auto-repair / BASE_MOVED rebase replays the job onto a
 * newer target, so `baseSha..branch` would attribute other streams' concurrently landed commits to it.
 *
 *  - branch NOT yet on the target: non-merge commits in `branch ^target ^baseSha` (rebased-in or
 *    merged-in upstream commits are reachable from the target, hence excluded; squash-merged work stays in).
 *  - branch already on the target: the pre-merge target head is the first parent of the merge commit
 *    whose other parent is the branch tip, else (fast-forward) the newest target reflog entry that does
 *    not yet contain the tip; the range is `tip ^preMergeHead ^baseSha`.
 *  - neither resolvable: falls back to `baseSha..tip` (over-attributes; fails closed, never drops).
 *
 * Auto-maintained ledgers (`DAG_LEASE_LEDGER_FILES`) are allowed outside the lease by default (reported as
 * `ledgers`); pass `allowLedgers: false` for strict mode. Source/test edits outside the lease always fail.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { fileInLease } from './kovo-dispatch-greening.mjs'

export const DAG_LEASE_DEFAULT_TARGET = 'main'
/** Auto-refreshed ledgers a job may rewrite outside its lease (allowed unless `allowLedgers: false`). */
export const DAG_LEASE_LEDGER_FILES = Object.freeze([
  'scripts/path-moves.json',
  'scripts/strict-scope-baseline.json',
  'scripts/clone-baseline.json',
])
const MAX_REFLOG_SCAN = 200

/** Post-run lease audit: `{ ok, outOfLease, ledgers }` for the files a job touched (no lease -> ok). */
export function auditLeaseFiles(node, touchedFiles, { allowLedgers = true } = {}) {
  if (!node?.lease) return { ok: true, outOfLease: [] }
  const outside = [...new Set(touchedFiles)].filter(f => f && !fileInLease(f, node.lease)).sort()
  const isLedger = f => allowLedgers && DAG_LEASE_LEDGER_FILES.includes(f)
  const outOfLease = outside.filter(f => !isLedger(f))
  const ledgers = outside.filter(isLedger)
  return { ok: outOfLease.length === 0, outOfLease, ...(ledgers.length ? { ledgers } : {}) }
}

const headRef = ref => (String(ref).startsWith('refs/') ? String(ref) : `refs/heads/${ref}`)

/** Pre-merge target head when `tip` already landed on `target`, else null (see module doc). */
function preMergeHead(git, tip, target) {
  const merges = git(['rev-list', '--parents', '--merges', '--ancestry-path', `${tip}..${target}`])
  if (merges.status !== 0) return null
  for (const line of String(merges.stdout).split('\n')) {
    const [, first, ...others] = line.trim().split(/\s+/)
    if (first && others.includes(tip)) return first
  }
  const reflog = git(['reflog', 'show', '--format=%H', `-n${MAX_REFLOG_SCAN}`, target])
  if (reflog.status !== 0) return null
  for (const sha of String(reflog.stdout)
    .split('\n')
    .map(s => s.trim())
    .filter(Boolean)) {
    if (git(['merge-base', '--is-ancestor', tip, sha]).status === 1) return sha
  }
  return null
}

/**
 * Files the job's own non-merge commits on `branch` touched (see module doc for the range), or null
 * when git cannot read the branch. `range` names the strategy used (`unmerged` | `merged` | `base`).
 */
export function branchLeaseRange({
  repoRoot,
  baseSha,
  branch,
  targetRef = DAG_LEASE_DEFAULT_TARGET,
  spawnSync = nodeSpawnSync,
}) {
  const git = args => spawnSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  const tipR = git(['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
  if (tipR.status !== 0) return null
  const tip = String(tipR.stdout).trim()
  const target = headRef(targetRef)
  const hasTarget = git(['rev-parse', '--verify', '--quiet', `${target}^{commit}`]).status === 0
  const landed = hasTarget ? git(['merge-base', '--is-ancestor', tip, target]).status : 1
  let exclude = [`^${baseSha}`]
  let range = 'base'
  if (hasTarget && landed === 1) {
    exclude = [`^${target}`, `^${baseSha}`]
    range = 'unmerged'
  } else if (landed === 0) {
    const pre = preMergeHead(git, tip, target)
    if (pre) {
      exclude = [`^${pre}`, `^${baseSha}`]
      range = 'merged'
    }
  }
  const log = git(['log', '--no-merges', '--format=', '--name-only', tip, ...exclude])
  if (log.status !== 0) return null
  const files = String(log.stdout)
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
  return { files: [...new Set(files)], range }
}

/** Files committed by the job on `branch` (see `branchLeaseRange`), or null when git fails. */
export function branchTouchedFiles(args) {
  return branchLeaseRange(args)?.files ?? null
}

/**
 * Post-run lease audit of one finished implement node (lease declared): every file its own non-merge
 * commits touched must match `node.lease` (ledgers aside). Fails closed on unreadable branch history.
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const files = branch
    ? touchedFiles({ repoRoot: plan.repoRoot, baseSha: plan.baseSha, branch, targetRef })
    : null
  if (!files)
    return { ok: false, outOfLease: [], note: `lease-audit-unreadable branch=${branch ?? '-'}` }
  const r = auditLeaseFiles(node, files, { allowLedgers: node.allowLedgers !== false })
  const shown = r.outOfLease.slice(0, 20).join(', ')
  return {
    ...r,
    note: r.ok ? null : `lease-violation (${r.outOfLease.length} file(s) outside lease): ${shown}`,
  }
}
