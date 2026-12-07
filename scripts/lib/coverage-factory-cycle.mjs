/**
 * Coverage-factory cycle: ONE bounded, fail-closed coverage-loop / gap-analysis pass over the OSS corpus.
 *
 *   a. Headroom + quota: probe local disk (`pool-disk-quota.mjs`), run idle Docker GC below the GC floor
 *      (`docker-node-gc.mjs`), then pace every job through `planQuotaPacedWork`: offline Claude jobs
 *      (`code-audit`, `coding-worker` fix authoring) pause on `r305_only`; standalone Flash scans are never
 *      quota gated (only a disk floor that GC could not recover defers a NEW scan).
 *   b. Pair standalone Flash runs (`$8.00/repo` default, `$10.00/repo` ceiling via `resolveFlashBudget`) with
 *      the `kovo.ground-truth/v2` ledger: secret-free funnel counters (`sqlite-funnel-reader.mjs`) build the
 *      cycle scorecard; dev (`train`) repos also yield a read-only funnel snapshot for loss classification.
 *   c. Classify every confirmed ground-truth finding's first lost funnel stage and compile cross-app
 *      `kovo.coverage-cluster/v1` clusters (`coverage-cluster-compiler.mjs`); single-app quirks are quarantined.
 *   d. Deduplicate against the shared fingerprint ledger (`fingerprint-ledger.mjs`): new actionable clusters are
 *      recorded `open`; open tickets keep their dispatch plan until a fix is promoted (`in_flight`).
 *   e. Emit structured fix dispatch plans and run the 4-layer anti-overfit guard (`coverage-overfit-guard.mjs`)
 *      on every supplied fix; any clean-twin FP (cycle scorecard or fix evidence) hard-blocks promotion.
 *
 * Held-out repos are scanned for the scorecard only: they never feed clusters or offline audits (cohort
 * firewall). Output is secret-free (codes, counters, repo slugs, path templates) and leak-scanned.
 */
import { createHash } from 'node:crypto'
import { availableParallelism } from 'node:os'
import { compileCoverageClusters, readCoverageSnapshot } from './coverage-cluster-compiler.mjs'
import { classifyGroundTruthLoss } from './coverage-cluster-compiler.mjs'
import { AUDIT_MODELS } from './coverage-gap-oracle.mjs'
import { findLeaks, sanitizeLabel } from './coverage-gap-types.mjs'
import { COVERAGE_LOOP_LANE, evaluateOverfitGuard } from './coverage-overfit-guard.mjs'
import { planQuotaPacedWork } from './coverage-overfit-guard.mjs'
import { gcPool } from './docker-node-gc.mjs'
import { OPEN_STATUSES, fail, isObj, loadLedger, recordFinding } from './fingerprint-ledger.mjs'
import { assertOfflineAuditAllowed, isHeldOut, normalizeSlug } from './oss-corpus-manifest.mjs'
import { resolveFlashBudget } from './oss-corpus-manifest.mjs'
import { dockerAdmission, probeLocalDiskAndContainers, readUsageQuota } from './pool-disk-quota.mjs'
import { leasesDisabled, readLeaseSnapshot } from './pool-leases.mjs'
import { readFunnel } from './sqlite-funnel-reader.mjs'

export const COVERAGE_FACTORY_CYCLE_SCHEMA = 'kovo.coverage-factory-cycle/v1'
export const SCAN_JOB_KIND = 'flash-scan'
export const AUDIT_JOB_KIND = 'code-audit'
export const FIX_JOB_KIND = 'coding-worker'
/** Pool node name of the daemon host (matches `pool-profiles.mjs` DEFAULT_POOL `local`). */
export const LOCAL_NODE = 'local'

const CONFIRMED_GT = new Set(['kernel_confirmed', 'lab_confirmed_kernel_gap'])
const SPLIT_OF = Object.freeze({
  train: 'dev',
  clean_twin: 'clean_twin',
  graduated_eval: 'graduated',
})
const SEVERITY_FLOORS = Object.freeze([
  ['critical', 9],
  ['high', 7],
  ['medium', 4],
])

class CycleInterrupted extends Error {}

const splitOf = cohort => (isHeldOut(cohort) ? 'held_out' : (SPLIT_OF[cohort] ?? 'unmanaged'))
const severityOf = cvss => SEVERITY_FLOORS.find(([, floor]) => cvss >= floor)?.[0] ?? 'low'
const errCode = err => String(err?.code ?? err?.name ?? 'error').slice(0, 64)
const streamOf = clusterId =>
  `coverage-fix-${createHash('sha256').update(clusterId).digest('hex').slice(0, 10)}`

/** Production dependencies; every one is injectable for hermetic tests. */
export function defaultCycleDeps(env = process.env) {
  return {
    now: () => new Date(),
    nproc: () => availableParallelism(),
    probeDisk: () => probeLocalDiskAndContainers({ env }),
    readLeases: () => (leasesDisabled(env) ? [] : readLeaseSnapshot().leases),
    gcPool,
    readQuota: () => readUsageQuota({ env }),
    readFunnel,
    readSnapshot: readCoverageSnapshot,
    /** `({ repo, cohort, budget }) -> { sqlitePath }`; null = pair recorded runs only (corpus `sqlite`). */
    runFlashScan: null,
    /** `({ repo, cohort, models }) -> { candidates? }`; null = plan offline audits without running them. */
    runOfflineAudit: null,
  }
}

/** Corpus repos -> `[{ repo, cohort, split, sqlite }]` (unmanaged repos kept, never scanned or audited). */
export function resolveCorpusRepos(manifest, repos) {
  if (!Array.isArray(repos) || !repos.length) throw fail('corpus.repos must be a non-empty array')
  const seen = new Set()
  return repos.map((r, i) => {
    if (!isObj(r)) throw fail(`corpus.repos[${i}] must be an object`)
    const repo = normalizeSlug(r.slug)
    if (seen.has(repo)) throw fail(`corpus.repos[${i}] duplicates an earlier repo`)
    seen.add(repo)
    const cohort = manifest.repos[repo]?.cohort ?? null
    const sqlite = typeof r.sqlite === 'string' && r.sqlite ? r.sqlite : null
    return { repo, cohort, split: cohort ? splitOf(cohort) : 'unmanaged', sqlite }
  })
}

/**
 * The cluster compiler emits code-shaped app labels (`sanitizeLabel`: `owner/name` -> `owner-name`), which the
 * manifest cohort join cannot resolve. Map labels back to corpus slugs; a colliding label stays unmapped so
 * the overfit guard fails it closed (`unmanaged_app_in_cluster`).
 */
export function labelResolver(repos) {
  const bySlugLabel = new Map()
  for (const r of repos) {
    const label = sanitizeLabel(r.repo)
    bySlugLabel.set(label, bySlugLabel.has(label) ? null : r.repo)
  }
  return label => bySlugLabel.get(label) ?? label
}

const withSlugs = (c, toSlug) => ({
  ...c,
  apps: c.apps.map(toSlug),
  exemplars: (c.exemplars ?? []).map(e => ({ ...e, repo: toSlug(e.repo) })),
})

/* ---------------- a. disk headroom + quota pacing ---------------- */

async function checkHeadroom(deps, dryRun) {
  const node = {
    name: LOCAL_NODE,
    local: true,
    online: true,
    hasDocker: true,
    nproc: deps.nproc(),
    ...deps.probeDisk(),
  }
  const [row] = await deps.gcPool([node], deps.readLeases(), { dryRun })
  const gc = {
    action: row?.action ?? 'skip',
    reason: row?.reason ?? 'no_plan',
    ...(row?.result ? { ok: row.result.ok === true } : {}),
  }
  const after = row?.result?.diskAfterGb
  const diskAvailGb = Number.isFinite(after) ? after : (node.diskAvailGb ?? null)
  return {
    diskAvailGb,
    activeContainers: node.activeContainers ?? null,
    gc,
    scanAdmission: dockerAdmission({ ...node, diskAvailGb }),
  }
}

function planWork(repos, quota) {
  const jobs = []
  for (const r of repos) {
    if (r.split === 'unmanaged') continue
    jobs.push({ id: `scan:${r.repo}`, jobKind: SCAN_JOB_KIND })
    if (r.split === 'dev') jobs.push({ id: `audit:${r.repo}`, jobKind: AUDIT_JOB_KIND })
  }
  return planQuotaPacedWork(jobs, quota)
}

/* ---------------- b. Flash run pairing + scorecard ---------------- */

async function pairFlashRun(r, ctx) {
  const { deps, plan, headroom, budget, dryRun } = ctx
  const base = { repo: r.repo, split: r.split }
  if (r.split === 'unmanaged') return { ...base, scan: 'skipped', reason: 'unmanaged_repo' }
  const admitted = plan.admitted.some(a => a.id === `scan:${r.repo}`)
  let sqlitePath = null
  let scan = 'recorded'
  if (!admitted) {
    const paused = plan.paused.find(p => p.id === `scan:${r.repo}`)
    return { ...base, scan: 'deferred', reason: paused?.reason ?? 'not_admitted' }
  }
  if (deps.runFlashScan && !dryRun && headroom.scanAdmission === null) {
    try {
      const res = await deps.runFlashScan({ repo: r.repo, cohort: r.cohort, budget })
      sqlitePath = typeof res?.sqlitePath === 'string' ? res.sqlitePath : null
      scan = 'scanned'
      if (!sqlitePath) return { ...base, scan: 'failed', reason: 'scan_without_sqlite' }
    } catch (err) {
      return { ...base, scan: 'failed', reason: `scan_failed_${errCode(err)}` }
    }
  } else if (r.sqlite) sqlitePath = r.sqlite
  else {
    const reason = deps.runFlashScan && !dryRun ? headroom.scanAdmission : 'no_recorded_flash_run'
    return { ...base, scan: 'deferred', reason: reason ?? 'no_recorded_flash_run' }
  }
  try {
    const funnel = await deps.readFunnel(sqlitePath)
    const snapshot = r.split === 'dev' ? await deps.readSnapshot(sqlitePath) : null
    const confirmed = Number.isInteger(funnel?.confirmed) ? funnel.confirmed : null
    return { ...base, scan, confirmed, turns: funnel?.turns ?? null, snapshot }
  } catch (err) {
    return { ...base, scan: 'failed', reason: `funnel_unreadable_${errCode(err)}` }
  }
}

/** Cycle scorecard in the `oss-fleet-split` `perTarget` shape (unknown counts stay `null`). */
function buildScorecard(runs) {
  const perTarget = runs
    .filter(r => r.split !== 'unmanaged' && r.scan !== 'skipped')
    .map(r => ({
      target: r.repo,
      ...(r.split === 'clean_twin' ? { twin: true } : {}),
      confirmed: r.confirmed ?? null,
    }))
  const twins = perTarget.filter(t => t.twin)
  const cleanTwinFp = twins.reduce((s, t) => s + (t.confirmed ?? 0), 0)
  const cleanTwinUnknown = twins.filter(t => t.confirmed === null).length
  return { perTarget, cleanTwinFp, cleanTwinUnknown }
}

/* ---------------- offline Claude audits (quota-paced, firewall-checked) ---------------- */

async function runAudits(repos, ctx) {
  const { deps, plan, manifest, dryRun } = ctx
  const out = []
  for (const r of repos.filter(x => x.split === 'dev')) {
    const id = `audit:${r.repo}`
    const paused = plan.paused.find(p => p.id === id)
    if (paused) {
      out.push({ repo: r.repo, status: 'paused', reason: paused.reason })
      continue
    }
    try {
      assertOfflineAuditAllowed(manifest, r.repo)
    } catch (err) {
      if (err.exitCode === undefined) throw err
      out.push({ repo: r.repo, status: 'refused', reason: 'cohort_firewall' })
      continue
    }
    if (!deps.runOfflineAudit || dryRun) {
      out.push({ repo: r.repo, status: 'planned', models: Object.values(AUDIT_MODELS) })
      continue
    }
    try {
      const res = await deps.runOfflineAudit({
        repo: r.repo,
        cohort: r.cohort,
        models: AUDIT_MODELS,
      })
      const candidates = Array.isArray(res?.candidates) ? res.candidates.length : null
      out.push({ repo: r.repo, status: 'ran', candidates })
    } catch (err) {
      out.push({ repo: r.repo, status: 'failed', reason: `audit_failed_${errCode(err)}` })
    }
  }
  return out
}

/* ---------------- c. loss classification + clusters ---------------- */

function classifyLosses(groundTruth, runs) {
  const snapshots = new Map(runs.filter(r => r.snapshot).map(r => [r.repo, r.snapshot]))
  const losses = []
  let unpaired = 0
  for (const rec of groundTruth) {
    if (!CONFIRMED_GT.has(rec?.status)) continue
    const snap = snapshots.get(normalizeSlug(rec.repo))
    if (snap) losses.push(classifyGroundTruthLoss(rec, snap))
    else unpaired += 1
  }
  return { losses, unpaired }
}

const clusterSummary = c => ({
  clusterId: c.clusterId,
  lossStage: c.lossStage,
  sinkFamily: c.sinkFamily,
  reasonCode: c.reasonCode,
  oracleId: c.oracleId,
  apps: c.apps,
  distinctAppsCount: c.distinctAppsCount,
  missedFindingsCount: c.missedFindingsCount,
  maxCvss: c.maxCvss,
  score: c.score,
  ...(c.ledgerStatus ? { ledgerStatus: c.ledgerStatus } : {}),
})

/* ---------------- d. ledger dedupe + e. dispatch / promotion ---------------- */

function recordClusters(ledgerPath, clusters) {
  return clusters.map(c => {
    const finding = {
      id: c.clusterId,
      status: 'open',
      severity: severityOf(c.maxCvss),
      summary: `coverage-loop ${c.lossStage} ${c.sinkFamily} apps=${c.distinctAppsCount}`,
    }
    return recordFinding({ ledgerPath, finding }).fingerprint
  })
}

function planDispatch(clusters, quota) {
  const jobs = clusters.map(c => ({
    id: c.clusterId,
    jobKind: FIX_JOB_KIND,
    lane: COVERAGE_LOOP_LANE,
  }))
  const paced = planQuotaPacedWork(jobs, quota)
  const pausedBy = new Map(paced.paused.map(p => [p.id, p.reason]))
  return clusters.map(c => ({
    clusterId: c.clusterId,
    stream: streamOf(c.clusterId),
    jobKind: FIX_JOB_KIND,
    lane: COVERAGE_LOOP_LANE,
    rank: c.rank ?? null,
    apps: c.apps,
    exemplars: (c.exemplars ?? []).map(e => ({
      repo: e.repo,
      method: e.method,
      pathTemplate: e.pathTemplate,
      vulnClass: e.vulnClass,
    })),
    status: pausedBy.has(c.clusterId) ? 'paused' : 'planned',
    ...(pausedBy.has(c.clusterId) ? { reason: pausedBy.get(c.clusterId) } : {}),
  }))
}

function evaluatePromotions(fixes, ctx) {
  const { clustersById, manifest, scorecard, ledgerPath, dryRun } = ctx
  const cycleTwinFp = scorecard.cleanTwinFp > 0
  return fixes.map((fix, i) => {
    const clusterId = typeof fix?.clusterId === 'string' ? fix.clusterId : `fixes[${i}]`
    const cluster = clustersById.get(clusterId)
    if (!cluster)
      return { clusterId, verdict: 'REJECT', failedLayers: [], reasons: ['cluster_not_found'] }
    const ledgerStatus = cluster.ledgerStatus ?? null
    if (ledgerStatus && !OPEN_STATUSES.includes(ledgerStatus))
      return { clusterId, verdict: 'REJECT', failedLayers: [], reasons: ['cluster_closed'] }
    const after = fix.scorecards?.after ?? fix.after
    const scorecards = {
      before: fix.scorecards?.before ?? { perTarget: scorecard.perTarget },
      after,
    }
    const guard = evaluateOverfitGuard({ cluster, manifest, diffText: fix.diffText, scorecards })
    const fixFp = guard.layers.cleanTwinFp.reasons.includes('clean_twin_fp')
    const hardBlocked = cycleTwinFp || fixFp
    const reasons = [
      ...(cycleTwinFp ? ['cycle_clean_twin_fp'] : []),
      ...guard.failedLayers.flatMap(k => guard.layers[k].reasons),
    ]
    const verdict = guard.ok && !hardBlocked ? 'PROMOTE' : 'REJECT'
    let ledger = null
    if (verdict === 'PROMOTE' && ledgerPath && !dryRun) {
      const fixBranch = typeof fix.fixBranch === 'string' ? fix.fixBranch : streamOf(clusterId)
      const finding = { id: clusterId, status: 'in_flight', fixBranch }
      ledger = recordFinding({ ledgerPath, finding }).finding.status
    }
    return {
      clusterId,
      verdict,
      hardBlocked,
      failedLayers: guard.failedLayers,
      reasons: [...new Set(reasons)],
      devLift: guard.layers.heldOutLift.devLift ?? null,
      heldOutDelta: guard.layers.heldOutLift.heldOutDelta ?? null,
      cleanTwinFp: guard.layers.cleanTwinFp.cleanTwinFp,
      ...(ledger ? { ledgerStatus: ledger } : {}),
    }
  })
}

/* ---------------- the cycle ---------------- */

/**
 * Run one coverage-factory cycle.
 * opts: { manifest, groundTruth: records[], repos: [{ slug, sqlite? }], fixes?: [{ clusterId, diffText,
 *   scorecards?: { before?, after } | after?, fixBranch? }], ledgerPath?, flashBudgetUsd?, flashMinutes?,
 *   dryRun?, signal? }. Returns a leak-scanned `kovo.coverage-factory-cycle/v1` report; an abort between
 * steps returns `status: 'interrupted'` before any further ledger write.
 */
export async function runCoverageFactoryCycle(opts, deps = {}) {
  if (!isObj(opts?.manifest) || !isObj(opts.manifest.repos))
    throw fail('cycle needs a loaded corpus manifest')
  if (!Array.isArray(opts.groundTruth)) throw fail('cycle needs ground-truth records')
  const d = { ...defaultCycleDeps(), ...deps }
  const dryRun = opts.dryRun === true
  const budget = resolveFlashBudget({ usd: opts.flashBudgetUsd, minutes: opts.flashMinutes })
  const repos = resolveCorpusRepos(opts.manifest, opts.repos)
  const startedAt = d.now().toISOString()
  const report = {
    schema: COVERAGE_FACTORY_CYCLE_SCHEMA,
    cycleId: `cycle-${startedAt.replace(/[^0-9T]/g, '').slice(0, 15)}`,
    startedAt,
    dryRun,
    status: 'running',
    budget,
  }
  const step = name => {
    if (opts.signal?.aborted) throw new CycleInterrupted(name)
    report.step = name
  }
  try {
    step('headroom')
    const headroom = await checkHeadroom(d, dryRun)
    const quotaSnap = d.readQuota()
    const plan = planWork(repos, quotaSnap)
    report.headroom = headroom
    report.quota = { tier: plan.tier, tierSource: plan.tierSource }
    report.work = { admitted: plan.admitted, paused: plan.paused }

    step('flash-pairing')
    const ctx = { deps: d, plan, headroom, budget, dryRun, manifest: opts.manifest }
    const runs = []
    for (const r of repos) runs.push(await pairFlashRun(r, ctx))
    report.repos = runs.map(({ snapshot, ...rest }) => rest)
    const scorecard = buildScorecard(runs)
    report.scorecard = scorecard

    step('offline-audit')
    report.audits = await runAudits(repos, ctx)

    step('clusters')
    const { losses, unpaired } = classifyLosses(opts.groundTruth, runs)
    const ledger = opts.ledgerPath ? loadLedger(opts.ledgerPath) : undefined
    const compiled = compileCoverageClusters(losses, ledger ? { ledger } : {})
    const toSlug = labelResolver(repos)
    const clusters = { ...compiled }
    for (const k of ['actionableClusters', 'singleAppDiagnostics', 'skippedClusters'])
      clusters[k] = compiled[k].map(c => withSlugs(c, toSlug))
    const reopened = clusters.skippedClusters.filter(c => c.ledgerStatus === 'open')
    report.clusters = {
      totals: { ...clusters.totals, groundTruthUnpaired: unpaired },
      stageCounts: clusters.stageCounts,
      actionable: clusters.actionableClusters.map(clusterSummary),
      quarantined: clusters.singleAppDiagnostics.map(clusterSummary),
      skipped: clusters.skippedClusters.map(clusterSummary),
    }

    step('ledger')
    report.ledgerRecorded =
      opts.ledgerPath && !dryRun ? recordClusters(opts.ledgerPath, clusters.actionableClusters) : []

    step('dispatch')
    const dispatchable = [
      ...clusters.actionableClusters,
      ...reopened.filter(c => !c.singleAppDiagnostic),
    ]
    report.dispatchPlans = planDispatch(dispatchable, quotaSnap)

    step('promotion')
    const all = [
      ...clusters.actionableClusters,
      ...clusters.singleAppDiagnostics,
      ...clusters.skippedClusters,
    ]
    const clustersById = new Map(all.map(c => [c.clusterId, c]))
    const fixes = Array.isArray(opts.fixes) ? opts.fixes : []
    const pctx = {
      clustersById,
      manifest: opts.manifest,
      scorecard,
      ledgerPath: opts.ledgerPath,
      dryRun,
    }
    report.promotions = evaluatePromotions(fixes, pctx)
    report.status = 'completed'
    delete report.step
  } catch (err) {
    if (!(err instanceof CycleInterrupted)) throw err
    report.status = 'interrupted'
    report.interruptedAt = err.message
    delete report.step
  }
  report.finishedAt = d.now().toISOString()
  report.summary = summarize(report)
  const leaks = findLeaks(report)
  if (leaks.length) throw fail(`cycle report failed leak scan (${leaks.length} field(s))`, 2)
  return report
}

function summarize(report) {
  const count = (list, pred) => (Array.isArray(list) ? list.filter(pred).length : 0)
  return {
    scansAdmitted: count(report.work?.admitted, a => a.jobKind === SCAN_JOB_KIND),
    reposPaired: count(report.repos, r => r.scan === 'recorded' || r.scan === 'scanned'),
    auditsPaused: count(report.audits, a => a.status === 'paused'),
    actionableClusters: report.clusters?.actionable.length ?? 0,
    quarantinedClusters: report.clusters?.quarantined.length ?? 0,
    dispatchPlanned: count(report.dispatchPlans, p => p.status === 'planned'),
    dispatchPaused: count(report.dispatchPlans, p => p.status === 'paused'),
    promoted: count(report.promotions, p => p.verdict === 'PROMOTE'),
    rejected: count(report.promotions, p => p.verdict === 'REJECT'),
    hardBlocked: count(report.promotions, p => p.hardBlocked === true),
    cleanTwinFp: report.scorecard?.cleanTwinFp ?? null,
  }
}
