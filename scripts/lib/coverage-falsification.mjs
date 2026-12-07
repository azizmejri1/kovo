/**
 * Coverage-loop ground-truth falsification harness: `evaluateCoverageLift({ before, after, groundTruth,
 * manifest })` -> one `kovo.coverage-scorecard/v1` comparing two standalone DeepSeek V4.1 Flash fleet runs
 * (before vs after an engine / compiler / choreography change). The lift claim is falsified (`ok: false`)
 * by any of:
 *
 *   dev split        `devLift = devConfirmedAfter - devConfirmedBefore` must be > 0 (`train` cohort).
 *   held-out split   salted held-out cohorts (`oss-corpus-manifest.mjs`): `heldOutLift` must be >= 0.
 *   clean twins      every twin reports a known `confirmed`; `cleanTwinFp` must be exactly 0.
 *   stage losses     per-stage `kovo.gap-diff/v1` outcomes (`S0_STATIC_MISS..S5_KERNEL_REJECT`, `CONVERTED`)
 *                    for every in-scope confirmed `kovo.ground-truth/v2` finding on BOTH sides; ground-truth
 *                    conversions may not regress on either split, and the ledger must be complete.
 *   Flash autonomy   every scan stays within the documented per-repo Flash budget ceiling, cost is known, and
 *                    runtime provider calls are Flash-family only (zero Claude / other-model calls).
 *   overfit guard    `coverage-overfit-guard.mjs` Layer 3 (held-out lift) + Layer 4 (clean-twin FP).
 *
 * Scorecard side input (`oss-fleet-split` shape, extended): `{ perTarget: [{ target, twin, confirmed,
 * costUsd, providerCalls: [{ model, calls }], gapDiffs?: [<kovo.gap-diff/v1>] }], providerCalls?, gapDiffs?,
 * budgetUsdPerRepo? }`. A side directory holds `scorecard.json` plus optional `<target>/kovo.sqlite`
 * (`<target>-twin/` for twins), classified read-only via `classifyGroundTruthLoss`.
 *
 * Secret-free: only counters, cohort labels, stage codes, and fixed reason codes are emitted.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { isFlashFamilyModelId } from '../../src/domain.ts'
import { classifyGroundTruthLoss, readCoverageSnapshot } from './coverage-cluster-compiler.mjs'
import {
  ALL_OUTCOMES,
  CONVERTED,
  findLeaks,
  sanitizeLabel,
  validateGapDiffRecord,
} from './coverage-gap-types.mjs'
import { checkCleanTwinFp, checkHeldOutLift, classifyScorecard } from './coverage-overfit-guard.mjs'
import { fail, isObj } from './fingerprint-ledger.mjs'
import {
  groundTruthCeilingsByLabel,
  loadGroundTruthLedger,
  validateGroundTruthRecord,
} from './ground-truth-schema.mjs'
import { normalizeSlug, repoLabelKeys, resolveFlashBudget } from './oss-corpus-manifest.mjs'

export const COVERAGE_SCORECARD_SCHEMA = 'kovo.coverage-scorecard/v1'
export const SCORECARD_FILE = 'scorecard.json'
export const SQLITE_FILE = 'kovo.sqlite'
const CONFIRMED_GT = new Set(['kernel_confirmed', 'lab_confirmed_kernel_gap'])
const CLAUDE_FAMILY_RE = /claude|anthropic/i
const SPLITS = Object.freeze(['dev', 'held_out'])

const isCount = v => Number.isInteger(v) && v >= 0
const isUsd = v => typeof v === 'number' && Number.isFinite(v) && v >= 0
const round4 = n => Math.round(n * 1e4) / 1e4
const zeroOutcomes = () => Object.fromEntries(ALL_OUTCOMES.map(o => [o, 0]))

/* ---------------- input loading ---------------- */

function readJson(path, what) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    throw fail(`${what}: unreadable (${err.code ?? 'io_error'})`, 2)
  }
  try {
    return JSON.parse(text)
  } catch (err) {
    throw fail(`${what}: invalid JSON (${err.name})`, 2)
  }
}

const rowsOf = card => (Array.isArray(card) ? card : (card?.perTarget ?? card?.targets))

/** Validated `kovo.ground-truth/v2` records from a `.jsonl` ledger, a `.json` array, or a directory. */
export function loadGroundTruth(path) {
  if (!existsSync(path)) throw fail('ground truth not found', 2)
  const files = statSync(path).isDirectory()
    ? readdirSync(path)
        .filter(n => n.endsWith('.jsonl'))
        .sort()
        .map(n => join(path, n))
    : [path]
  if (!files.length) throw fail('ground truth directory holds no .jsonl ledger', 2)
  const records = []
  for (const file of files) {
    if (file.endsWith('.jsonl')) {
      const ledger = loadGroundTruthLedger(file)
      if (ledger.rejected.length) throw fail('ground truth ledger has invalid lines', 2)
      records.push(...ledger.records)
      continue
    }
    const doc = readJson(file, 'ground truth')
    const list = Array.isArray(doc) ? doc : doc?.records
    if (!Array.isArray(list)) throw fail('ground truth JSON must be an array of records', 2)
    if (list.some(r => !validateGroundTruthRecord(r).ok))
      throw fail('ground truth JSON holds invalid records', 2)
    records.push(...list)
  }
  return records
}

/**
 * One scorecard side from a JSON file or a run directory. In a directory, every non-twin row without
 * `gapDiffs` whose `<target>/kovo.sqlite` exists gets them classified against the ground truth.
 */
export async function loadCoverageSide(path, groundTruth, what = 'scorecard') {
  if (!existsSync(path)) throw fail(`${what}: not found`, 2)
  if (!statSync(path).isDirectory()) return readJson(path, what)
  const card = readJson(join(path, SCORECARD_FILE), what)
  const rows = rowsOf(card)
  if (!Array.isArray(rows)) throw fail(`${what}: ${SCORECARD_FILE} has no perTarget rows`, 2)
  const perTarget = []
  for (const row of rows) {
    const target = String(row?.target ?? '')
    const dir = join(path, sanitizeLabel(row?.twin === true ? `${target}-twin` : target))
    const db = join(dir, SQLITE_FILE)
    if (row?.twin === true || Array.isArray(row?.gapDiffs) || !existsSync(db)) {
      perTarget.push(row)
      continue
    }
    const snapshot = await readCoverageSnapshot(db)
    const mine = groundTruth.filter(
      r => CONFIRMED_GT.has(r.status) && repoLabelKeys(r.repo).includes(target.toLowerCase()),
    )
    perTarget.push({ ...row, gapDiffs: mine.map(r => classifyGroundTruthLoss(r, snapshot)) })
  }
  return { ...card, perTarget }
}

/* ---------------- splits ---------------- */

/** Rows classified by cohort (guard `classifyScorecard`, 1:1 by index) joined back to their raw fields. */
function classifiedRows(card, manifest) {
  const classified = classifyScorecard(card, manifest)
  if (!classified) return null
  const raw = rowsOf(card)
  return classified.map((r, i) => ({ ...r, raw: isObj(raw[i]) ? raw[i] : {} }))
}

const sumConfirmed = (rows, split) =>
  rows.filter(r => r.split === split && isCount(r.confirmed)).reduce((s, r) => s + r.confirmed, 0)

function splitSummary(before, after, reasons) {
  const scored = [...before, ...after].filter(r => SPLITS.includes(r.split))
  if (scored.some(r => !isCount(r.confirmed))) reasons.push('confirmed_unknown')
  if ([...before, ...after].some(r => r.split === 'unmanaged')) reasons.push('unmanaged_target')
  const targets = (rows, split) => new Set(rows.filter(r => r.split === split).map(r => r.target))
  const dev = {
    targets: targets(after, 'dev').size,
    devConfirmedBefore: sumConfirmed(before, 'dev'),
    devConfirmedAfter: sumConfirmed(after, 'dev'),
  }
  dev.devLift = dev.devConfirmedAfter - dev.devConfirmedBefore
  const heldOut = {
    targets: targets(after, 'held_out').size,
    heldOutConfirmedBefore: sumConfirmed(before, 'held_out'),
    heldOutConfirmedAfter: sumConfirmed(after, 'held_out'),
  }
  heldOut.heldOutLift = heldOut.heldOutConfirmedAfter - heldOut.heldOutConfirmedBefore
  if (!dev.targets) reasons.push('dev_split_empty')
  if (!heldOut.targets) reasons.push('heldout_split_empty')
  if (!(dev.devLift > 0)) reasons.push('no_dev_lift')
  if (heldOut.heldOutLift < 0) reasons.push('heldout_regression')
  const twins = after.filter(r => r.split === 'clean_twin')
  const twinUnknown = twins.filter(r => !isCount(r.confirmed)).length
  const cleanTwin = {
    twins: twins.length,
    unknown: twinUnknown,
    cleanTwinFp: twins.filter(r => isCount(r.confirmed)).reduce((s, r) => s + r.confirmed, 0),
  }
  if (!twins.length) reasons.push('clean_twin_missing')
  if (twinUnknown) reasons.push('clean_twin_unknown')
  if (cleanTwin.cleanTwinFp > 0) reasons.push('clean_twin_fp')
  return { dev, heldOut, cleanTwin }
}

/* ---------------- ground-truth stage losses ---------------- */

/**
 * In-scope ground truth: confirmed records whose repo joins (exact slug / name key) to a non-twin dev or
 * held-out target. Returns `{ byGapLabel: Map<gapRepoLabel, { target, split }>, expected: Map<target, n> }`.
 */
function groundTruthScope(groundTruth, afterRows) {
  const targets = new Map()
  for (const r of afterRows)
    if (SPLITS.includes(r.split)) targets.set(r.target.toLowerCase(), r.split)
  const ceilings = groundTruthCeilingsByLabel(groundTruth)
  const byGapLabel = new Map()
  let outOfScope = 0
  for (const rec of groundTruth) {
    if (!CONFIRMED_GT.has(rec.status)) continue
    const slug = normalizeSlug(rec.repo)
    const target = repoLabelKeys(slug).find(k => targets.has(k))
    if (target === undefined || !ceilings.has(target)) {
      outOfScope += 1
      continue
    }
    byGapLabel.set(sanitizeLabel(slug), { target, split: targets.get(target) })
  }
  const expected = new Map()
  for (const { target } of byGapLabel.values()) expected.set(target, ceilings.get(target))
  return { byGapLabel, expected, outOfScope }
}

/** Stage-outcome ledger of one side: outcome counts overall and per split, plus fixed-code defects. */
function stageLedger(card, scope) {
  const rows = rowsOf(card) ?? []
  const lists = [card?.gapDiffs, ...rows.map(r => r?.gapDiffs)]
  const defects = new Set()
  if (lists.every(l => !Array.isArray(l))) defects.add('stage_evidence_missing')
  const outcomes = zeroOutcomes()
  const converted = { dev: 0, held_out: 0 }
  const perTarget = new Map()
  const fingerprints = new Set()
  for (const rec of lists.flatMap(l => (Array.isArray(l) ? l : []))) {
    if (!validateGapDiffRecord(rec).ok) {
      defects.add('invalid_gap_diff')
      continue
    }
    const where = scope.byGapLabel.get(rec.repo)
    if (!where) {
      defects.add('gap_diff_out_of_scope')
      continue
    }
    if (fingerprints.has(rec.fingerprint)) {
      defects.add('duplicate_gap_diff')
      continue
    }
    fingerprints.add(rec.fingerprint)
    outcomes[rec.failedStage] += 1
    if (rec.failedStage === CONVERTED) converted[where.split] += 1
    perTarget.set(where.target, (perTarget.get(where.target) ?? 0) + 1)
  }
  for (const [target, n] of scope.expected)
    if ((perTarget.get(target) ?? 0) !== n) defects.add('stage_ledger_incomplete')
  return { outcomes, converted, fingerprints, defects }
}

function stageLossSummary(beforeCard, afterCard, groundTruth, afterRows, reasons) {
  const scope = groundTruthScope(groundTruth, afterRows)
  const findings = [...scope.expected.values()].reduce((s, n) => s + n, 0)
  if (!findings) reasons.push('ground_truth_empty')
  const b = stageLedger(beforeCard, scope)
  const a = stageLedger(afterCard, scope)
  for (const d of [...b.defects, ...a.defects]) reasons.push(d)
  const sameSet = b.fingerprints.size === a.fingerprints.size
  if (!sameSet || [...a.fingerprints].some(f => !b.fingerprints.has(f)))
    reasons.push('stage_fingerprint_mismatch')
  const delta = Object.fromEntries(ALL_OUTCOMES.map(o => [o, a.outcomes[o] - b.outcomes[o]]))
  const deltaSum = Object.values(delta).reduce((s, n) => s + n, 0)
  if (deltaSum !== 0) reasons.push('stage_delta_not_conserved')
  const gtDevLift = a.converted.dev - b.converted.dev
  const gtHeldOutLift = a.converted.held_out - b.converted.held_out
  if (gtDevLift < 0 || gtHeldOutLift < 0) reasons.push('ground_truth_regression')
  return {
    groundTruthFindings: findings,
    groundTruthOutOfScope: scope.outOfScope,
    before: b.outcomes,
    after: a.outcomes,
    delta,
    deltaSum,
    lossRecovered: -ALL_OUTCOMES.filter(o => o !== CONVERTED).reduce((s, o) => s + delta[o], 0),
    gtConverted: {
      devBefore: b.converted.dev,
      devAfter: a.converted.dev,
      gtDevLift,
      heldOutBefore: b.converted.held_out,
      heldOutAfter: a.converted.held_out,
      gtHeldOutLift,
    },
  }
}

/* ---------------- standalone Flash autonomy & spend ---------------- */

function providerEntries(card, rows) {
  const lists = [card?.providerCalls, ...rows.map(r => r.raw.providerCalls)]
  const missing = !Array.isArray(card?.providerCalls)
    ? rows.filter(r => !Array.isArray(r.raw.providerCalls)).length
    : 0
  return { entries: lists.flatMap(l => (Array.isArray(l) ? l : [])), missing }
}

function sideSpend(card, rows, budget, reasons) {
  const costs = rows.map(r => r.raw.costUsd)
  const known = costs.filter(isUsd)
  if (!rows.length) reasons.push('scorecard_empty')
  if (known.length !== costs.length) reasons.push('flash_cost_unknown')
  const overCeiling = known.filter(c => c > budget.ceiling.usdPerRepo).length
  if (overCeiling) reasons.push('flash_cost_above_ceiling')
  const declared = card?.budgetUsdPerRepo
  let budgetUsdPerRepo = budget.usdPerRepo
  if (declared !== undefined) {
    if (isUsd(declared) && declared > 0 && declared <= budget.ceiling.usdPerRepo)
      budgetUsdPerRepo = declared
    else reasons.push('budget_above_ceiling')
  }
  const { entries, missing } = providerEntries(card, rows)
  if (missing) reasons.push('provider_evidence_missing')
  let flashCalls = 0
  let nonFlashCalls = 0
  let claudeCalls = 0
  for (const e of entries) {
    if (!isObj(e) || typeof e.model !== 'string' || !isCount(e.calls)) {
      reasons.push('provider_evidence_malformed')
      continue
    }
    if (isFlashFamilyModelId(e.model)) flashCalls += e.calls
    else {
      nonFlashCalls += e.calls
      if (CLAUDE_FAMILY_RE.test(e.model)) claudeCalls += e.calls
    }
  }
  if (nonFlashCalls > 0) reasons.push('non_flash_runtime_call')
  if (!missing && flashCalls === 0) reasons.push('flash_runtime_inert')
  const total = known.reduce((s, c) => s + c, 0)
  return {
    repos: rows.length,
    flashCostPerRepoUsd: known.length ? round4(total / known.length) : null,
    maxCostPerRepoUsd: known.length ? round4(Math.max(...known)) : null,
    totalCostUsd: round4(total),
    budgetUsdPerRepo,
    reposAboveBudget: known.filter(c => c > budgetUsdPerRepo).length,
    reposAboveCeiling: overCeiling,
    costUnknown: costs.length - known.length,
    runtimeFlashCalls: flashCalls,
    runtimeNonFlashCalls: nonFlashCalls,
    runtimeClaudeCalls: claudeCalls,
  }
}

function flashSummary(beforeCard, afterCard, before, after, reasons) {
  const budget = resolveFlashBudget()
  const sides = {}
  for (const [name, card, rows] of [
    ['before', beforeCard, before],
    ['after', afterCard, after],
  ]) {
    const local = []
    sides[name] = sideSpend(card, rows, budget, local)
    reasons.push(...local)
  }
  return {
    flashCostPerRepoUsd: sides.after.flashCostPerRepoUsd,
    defaultUsdPerRepo: budget.usdPerRepo,
    ceilingUsdPerRepo: budget.ceiling.usdPerRepo,
    runtimeClaudeCalls: sides.before.runtimeClaudeCalls + sides.after.runtimeClaudeCalls,
    ...sides,
  }
}

/* ---------------- evaluation ---------------- */

/**
 * Falsifiable before/after lift scorecard. Every section always runs so the report names every defect at
 * once; `ok` requires zero reasons AND both overfit-guard layers (L3 held-out lift, L4 clean-twin FP).
 */
export function evaluateCoverageLift({ before, after, groundTruth, manifest }) {
  if (!isObj(manifest) || !isObj(manifest.repos)) throw fail('manifest must be a corpus manifest')
  if (!Array.isArray(groundTruth)) throw fail('groundTruth must be an array of records')
  const b = classifiedRows(before, manifest)
  const a = classifiedRows(after, manifest)
  if (!b || !a) throw fail('before/after scorecards need perTarget rows')
  const reasons = []
  const keys = rows => [...new Set(rows.map(r => r.key))].sort().join(',')
  if (keys(b) !== keys(a)) reasons.push('target_set_mismatch')
  const split = splitSummary(b, a, reasons)
  const stageLoss = stageLossSummary(before, after, groundTruth, a, reasons)
  const flash = flashSummary(before, after, b, a, reasons)
  const scorecards = { before, after }
  const guardLayers = {
    heldOutLift: checkHeldOutLift(scorecards, manifest),
    cleanTwinFp: checkCleanTwinFp(scorecards, manifest),
  }
  const failedGuardLayers = Object.keys(guardLayers).filter(k => !guardLayers[k].ok)
  const uniq = [...new Set(reasons)].sort()
  const ok = uniq.length === 0 && failedGuardLayers.length === 0
  const card = {
    schema: COVERAGE_SCORECARD_SCHEMA,
    ok,
    verdict: ok ? 'LIFT_CERTIFIED' : 'FALSIFIED',
    reasons: uniq,
    heldOutPct: manifest.heldOutPct ?? null,
    ...split,
    stageLoss,
    flash,
    overfitGuard: { failedLayers: failedGuardLayers, layers: guardLayers },
  }
  const leaks = findLeaks(card)
  if (leaks.length) throw fail(`coverage scorecard leak check failed at ${leaks.length} path(s)`, 2)
  return card
}
