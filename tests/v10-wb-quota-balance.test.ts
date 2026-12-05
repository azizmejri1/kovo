/**
 * v10 Stream 2: white-box sharded hypothesis cap + balanced evidence quotas.
 *
 * Wave 7 OSS forensics (Documenso / Formbricks / Twenty): `budgetUsd * 6` clamped every large monorepo to 21 dossiers at
 * `$3.50`, and deterministic-first selection let `data_access_obligation` volume evict 100% of sibling / RBAC policy
 * leads and LLM shard dossiers. These guards lock the budget scale, the balanced quotas (with zero slot loss for
 * single-bucket pools), route-bound-first ranking, and the auditor counting promoted policy leads toward the cap.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { resolveObligationScaledHypothesisCap, WHITEBOX_EVIDENCE_QUOTA_DEFAULTS, WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS } from '../src/server/run-safety-budgets.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { runShardedAppAudit, type CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import { compareDossiersDeterministicFirst, deduplicateAndSelectDossiers, isRouteBoundDossier, resolveShardedHypothesisCap } from '../src/server/engine/whitebox-hypothesis-selection.ts'

type Source = CodeGuidedHypothesis['evidenceSource']

function dossier(id: string, evidenceSource: Source, over: Partial<CodeGuidedHypothesis> = {}): CodeGuidedHypothesis {
  return {
    id, summary: `lead ${id}`, appId: 'acme/web', evidenceSource, priority: 90, file: `src/${id}.ts`, line: 1,
    method: 'POST', pathTemplate: `/api/${id}`, ...over,
  } as CodeGuidedHypothesis
}
const obligation = (i: number, over: Partial<CodeGuidedHypothesis> = {}): CodeGuidedHypothesis =>
  dossier(`dao${i}`, 'data_access_obligation', { priority: 94, ...over })
const rbacLead = (i: number): CodeGuidedHypothesis =>
  dossier(`rbac${i}`, 'sibling_diff', { priority: 90, anomalyKind: 'intra_tenant_rbac_bfla', rolePremise: { kind: 'sibling_handler_premise' } as unknown as CodeGuidedHypothesis['rolePremise'] })
// Untraced model speculation (no `file:line` citation): v11 code-traced dossiers bypass the LLM quota (see uncuffed-hunters).
const llmLead = (i: number, over: Partial<CodeGuidedHypothesis> = {}): CodeGuidedHypothesis => dossier(`llm${i}`, 'llm_audit', { priority: 80 - (i % 20), line: undefined, ...over })
const count = (hs: readonly CodeGuidedHypothesis[], pred: (h: CodeGuidedHypothesis) => boolean): number => hs.filter(pred).length
const isObligation = (h: CodeGuidedHypothesis): boolean => h.evidenceSource === 'data_access_obligation'
const isRbac = (h: CodeGuidedHypothesis): boolean => h.evidenceSource === 'sibling_diff'
const isLlm = (h: CodeGuidedHypothesis): boolean => h.evidenceSource === 'llm_audit'

// ---- 1. budget scale ------------------------------------------------------------------------------------------------

test('v11 obligation cap: no budget-proportional truncation (retired $3.50 -> 56 / default 80); only the 150 OOM ceiling bounds it', () => {
  assert.equal(WHITEBOX_OBLIGATION_HYPOTHESIS_CAP_DEFAULTS.ceiling, 150, 'default ceiling is the finite OOM/DoS ceiling')
  assert.equal(resolveObligationScaledHypothesisCap({ baseCap: 10, obligationCount: 81, budgetUsd: 3.5, env: {} }).cap, 91, '$3.50 no longer truncates 81 obligations to 56')
  assert.equal(resolveObligationScaledHypothesisCap({ baseCap: 10, obligationCount: 81, budgetUsd: 3.5, env: {} }).truncated, false)
  const huge = resolveObligationScaledHypothesisCap({ baseCap: 10, obligationCount: 500, budgetUsd: 100, env: {} })
  assert.equal(huge.cap, 150, 'never exceeds the OOM ceiling')
  assert.equal(huge.truncated, true, 'structured truncation telemetry still fires')
  assert.equal(resolveObligationScaledHypothesisCap({ baseCap: 10, obligationCount: 500, env: { KOVO_WB_MAX_OBLIGATION_HYPOTHESES: '40' } }).cap, 40, 'operator env ceiling wins')
  assert.equal(resolveObligationScaledHypothesisCap({ baseCap: 10, obligationCount: 20, budgetUsd: 3.5, env: {} }).cap, 30, 'small obligation counts stay base + obligations')
  // End to end through the sharded resolver (Twenty: 81 obligations, single app, $3.50).
  assert.equal(resolveShardedHypothesisCap({ appCount: 1, budgetUsd: 3.5, obligationCount: 81, env: {} }), 91)
  assert.equal(resolveShardedHypothesisCap({ appCount: 1, budgetUsd: 3.5, obligationCount: 81, explicit: 12, env: {} }), 12, 'explicit cap still wins over obligation scaling')
})

// ---- 2. route-bound-first ranking ---------------------------------------------------------------------------------

test('comparator: route-bound dossiers strictly lead unbound ones within the same evidence + severity band', () => {
  const unbound = obligation(1, { method: undefined, pathTemplate: undefined, priority: 99 })
  const bound = obligation(2, { priority: 97 }) // same severity band (>= 97), lower priority
  assert.equal(isRouteBoundDossier(bound), true)
  assert.equal(isRouteBoundDossier(unbound), false)
  assert.equal(isRouteBoundDossier(obligation(3, { method: 'GET', pathTemplate: '' })), false, 'empty template is unbound')
  assert.deepEqual([unbound, bound].sort(compareDossiersDeterministicFirst).map(h => h.id), ['dao2', 'dao1'])
  // Severity still dominates route binding; evidence tier still dominates both.
  const boundLow = obligation(4, { severity: 'low' } as Partial<CodeGuidedHypothesis>)
  const unboundHigh = obligation(5, { method: undefined, pathTemplate: undefined, severity: 'high' } as Partial<CodeGuidedHypothesis>)
  assert.deepEqual([boundLow, unboundHigh].sort(compareDossiersDeterministicFirst).map(h => h.id), ['dao5', 'dao4'])
  const unboundObl = obligation(6, { method: undefined, pathTemplate: undefined })
  assert.deepEqual([rbacLead(1), unboundObl].sort(compareDossiersDeterministicFirst).map(h => h.id), ['dao6', 'rbac1'])
})

test('selection: unbound obligations never evict route-bound obligations', () => {
  const unbound = Array.from({ length: 30 }, (_, i) => obligation(i, { method: undefined, pathTemplate: undefined, priority: 98 }))
  const bound = Array.from({ length: 10 }, (_, i) => obligation(100 + i, { priority: 97 }))
  const det = [...unbound, ...bound]
  const { hypotheses } = deduplicateAndSelectDossiers(det, 12, false, det.length)
  assert.equal(hypotheses.length, 12)
  assert.equal(count(hypotheses, isRouteBoundDossier), 10, 'all route-bound obligations survive')
})

// ---- 3. balanced quotas -------------------------------------------------------------------------------------------

test('selection (Twenty shape): 81 obligations no longer evict 100% of RBAC policy leads and LLM shard dossiers', () => {
  const det = [...Array.from({ length: 81 }, (_, i) => obligation(i)), ...Array.from({ length: 6 }, (_, i) => rbacLead(i))]
  const llm = Array.from({ length: 30 }, (_, i) => llmLead(i))
  for (const cap of [21, 56]) {
    const { hypotheses } = deduplicateAndSelectDossiers([...det, ...llm], cap, false, det.length)
    const quota = Math.floor(cap * WHITEBOX_EVIDENCE_QUOTA_DEFAULTS.llmAuditShare)
    assert.equal(hypotheses.length, cap, `cap ${cap}: zero empty slots`)
    assert.equal(count(hypotheses, isRbac), Math.min(6, Math.floor(cap * WHITEBOX_EVIDENCE_QUOTA_DEFAULTS.siblingRbacShare)), `cap ${cap}: RBAC floor`)
    assert.equal(count(hypotheses, isLlm), quota, `cap ${cap}: LLM shard floor`)
    assert.equal(count(hypotheses, isObligation), cap - count(hypotheses, isRbac) - quota, `cap ${cap}: obligations take the rest`)
    assert.ok(hypotheses.every((h, i) => h.id === `wb_plan_${i + 1}`))
    // Deterministic leads still precede LLM speculation in the output order.
    const firstLlm = hypotheses.findIndex(isLlm)
    assert.ok(hypotheses.slice(firstLlm).every(isLlm), `cap ${cap}: deterministic block first`)
  }
})

test('selection: the RBAC floor is bounded at 25% of the cap when sibling leads are plentiful', () => {
  const det = [...Array.from({ length: 80 }, (_, i) => obligation(i)), ...Array.from({ length: 30 }, (_, i) => rbacLead(i))]
  const { hypotheses } = deduplicateAndSelectDossiers(det, 40, false, det.length)
  assert.equal(hypotheses.length, 40)
  assert.equal(count(hypotheses, isRbac), 10)
  assert.equal(count(hypotheses, isObligation), 30)
})

test('selection: single-bucket and small pools lose zero slots (unused reservations flow back)', () => {
  const onlyObligations = Array.from({ length: 50 }, (_, i) => obligation(i))
  const a = deduplicateAndSelectDossiers(onlyObligations, 20, false, onlyObligations.length).hypotheses
  assert.equal(a.length, 20)
  assert.equal(count(a, isObligation), 20, 'no phantom reservation for absent buckets')

  const onlyLlm = Array.from({ length: 50 }, (_, i) => llmLead(i))
  assert.equal(deduplicateAndSelectDossiers(onlyLlm, 20, false, 0).hypotheses.length, 20)

  // Two LLM dossiers + many obligations: LLM keeps both, obligations absorb the rest of the cap.
  const pool = [...onlyObligations, llmLead(0), llmLead(1)]
  const b = deduplicateAndSelectDossiers(pool, 20, false, onlyObligations.length).hypotheses
  assert.equal(b.length, 20)
  assert.equal(count(b, isLlm), 2)
  assert.equal(count(b, isObligation), 18)

  // Pool that fits the cap: everything is selected.
  const fits = [obligation(1), rbacLead(1), llmLead(1)]
  assert.equal(deduplicateAndSelectDossiers(fits, 10, false, 2).hypotheses.length, 3)

  // Few LLM dossiers but plenty of deterministic work: deterministic fills every slot the LLM bucket cannot use.
  const c = deduplicateAndSelectDossiers([...onlyObligations, ...Array.from({ length: 3 }, (_, i) => rbacLead(i)), llmLead(0)], 40, false, 53).hypotheses
  assert.equal(c.length, 40)
  assert.equal(count(c, isRbac), 3)
  assert.equal(count(c, isLlm), 1)
  assert.equal(count(c, isObligation), 36)
})

test('selection: caps below the quota threshold keep strict deterministic-first behavior', () => {
  assert.ok(WHITEBOX_EVIDENCE_QUOTA_DEFAULTS.minCap > 5)
  const det = [...Array.from({ length: 10 }, (_, i) => obligation(i)), rbacLead(0)]
  const { hypotheses } = deduplicateAndSelectDossiers([...det, llmLead(0)], 5, false, det.length)
  assert.equal(hypotheses.length, 5)
  assert.equal(count(hypotheses, isObligation), 5)
})

test('selection: multi-app fairness and balanced quotas compose (no app or bucket starved)', () => {
  const det = [
    ...Array.from({ length: 60 }, (_, i) => obligation(i, { appId: 'twenty/server' })),
    ...Array.from({ length: 4 }, (_, i) => ({ ...rbacLead(i), appId: 'twenty/front' })),
  ]
  const llm = [...Array.from({ length: 10 }, (_, i) => llmLead(i, { appId: 'twenty/server' })), ...Array.from({ length: 10 }, (_, i) => llmLead(100 + i, { appId: 'twenty/front' }))]
  const { hypotheses, perApp } = deduplicateAndSelectDossiers([...det, ...llm], 40, true, det.length)
  assert.equal(hypotheses.length, 40)
  assert.equal(count(hypotheses, isRbac), 4)
  assert.equal(count(hypotheses, isLlm), 10)
  assert.equal((perApp['twenty/server'] ?? 0) + (perApp['twenty/front'] ?? 0), 40)
  assert.ok((perApp['twenty/front'] ?? 0) >= 4)
})

test('selection is deterministic: identical pools yield identical selections regardless of LLM/obligation interleaving', () => {
  const det = [...Array.from({ length: 40 }, (_, i) => obligation(i)), ...Array.from({ length: 5 }, (_, i) => rbacLead(i))]
  const llm = Array.from({ length: 20 }, (_, i) => llmLead(i))
  const a = deduplicateAndSelectDossiers([...det, ...llm], 30, false, det.length).hypotheses.map(h => h.summary)
  const b = deduplicateAndSelectDossiers([...[...det].reverse(), ...[...llm].reverse()], 30, false, det.length).hypotheses.map(h => h.summary)
  assert.deepEqual(a, b)
})

// ---- 4. sharded auditor counts promoted policy leads toward the cap ------------------------------------------------

const KIT = join(import.meta.dirname, 'fixtures', 'mechanism-kit-twins')
const PLANNER_TOOL = 'submit_whitebox_hypotheses'
const emptyDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
  req.toolNames.includes(PLANNER_TOOL)
    ? [{ tool: PLANNER_TOOL, hypotheses: [] } as unknown as InvestigatorAction]
    : [{ tool: 'complete', summary: 'done' } as InvestigatorAction]

test('sharded auditor: promoted role-premise policy leads scale the hypothesis cap like obligations', { skip: !existsSync(join(KIT, 'edgekit')) }, async () => {
  const on = await runShardedAppAudit({
    repoDir: join(KIT, 'edgekit', 'vulnerable'), allowedOrigins: ['http://127.0.0.1:4310'], allowedPersonas: ['anon', 'org_a_owner', 'org_a_member'],
    turnDriver: emptyDriver, maxFollowUpTurns: 0, env: {},
  })
  const policyDossiers = on.hypotheses.filter(h => h.rolePremise !== undefined).length
  const obligationDossiers = on.hypotheses.filter(h => h.evidenceSource === 'data_access_obligation').length
  assert.ok(policyDossiers >= 1, 'edgekit vulnerable promotes a role-premise RBAC lead')
  const capFor = (obligationCount: number) => resolveShardedHypothesisCap({ appCount: on.appShardsTotal, env: {}, obligationCount })
  assert.equal(on.hypothesisCap, capFor(obligationDossiers + policyDossiers), 'promoted policy leads scale the cap like obligations')
  assert.equal(on.hypothesisCap - capFor(obligationDossiers), policyDossiers, 'each promoted policy lead raises the cap by one')
})
