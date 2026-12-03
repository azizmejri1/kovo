/**
 * Polyglot Advisory Replay Set — pure dual-metric scorer + structured CLI summary.
 *
 * Compares Kovo run output (`findings[]`, `telemetry`) for each (case, mode) against the manifest. The answer
 * key (selector, class, oracle) is consumed here only; scanners receive `scannerInputFor(case)` (manifest.ts).
 *
 * Matching (confirmed findings only):
 *   - positive case HIT: selector matches `expectedOperationSelector` AND the finding's vuln class or CWE resolves
 *     to the same family as the case's `vulnClass`;
 *   - positive case FP: operator-adjudicated `false_positive` (other unmatched findings are `unattributed`, since
 *     real OSS apps may contain further genuine issues);
 *   - clean twin FP: selector matches the patched operation and the family matches (or is unresolvable), or the
 *     finding is adjudicated `false_positive`.
 * `agenticRecall` is scored from the agentic runs alone (the product run includes its deterministic floor);
 * `agenticIncrementPp` = (agentic − noLlm) × 100. Telemetry rates are computed over agentic runs.
 *
 * Unified Tier 3 (Benchmarks v2): `classifyFinding` is the single per-finding verdict primitive; the front-door
 * runner's grader (`scripts/lib/kovo-bench-grader.ts`, driven by `scripts/kovo-bench.ts`) reuses it so the
 * advisory-replay match semantics never fork. `recordHeldoutLooks` implements the look-count burn policy.
 */
import {
  REPLAY_MODES,
  SPLIT_TIERS,
  SUPPORTED_STACKS,
  VULN_CLASS_FAMILY,
  evaluateReplayGate,
  familiesOfFinding,
  stackFamily,
  type AdvisoryCase,
  type ManifestIssue,
  looksRemaining,
  type ReplayFinding,
  type ReplayMode,
  type ReplayRunResult,
  type ReplayScorecard,
  type ReplaySliceMetrics,
  type SplitTier,
  type StackFamily,
  type SupportedStack,
} from './schema.ts'

// ---------------------------------------------------------------------------------------------------------------
// Selector normalization & matching
// ---------------------------------------------------------------------------------------------------------------

interface ParsedSelector {
  method: string
  segments: string[]
  fragment?: string
}

const PARAM_SEGMENT_RE = /^(:[\w-]+|\{[\w-]+\}|<[\w:-]+>)$/
const CONCRETE_ID_RE = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$/

export function parseSelector(selector: string): ParsedSelector | undefined {
  const m = /^\s*([A-Za-z]+)\s+(\S+)\s*$/.exec(selector)
  if (!m) return undefined
  const [rawPath, rawFragment] = m[2].split('#', 2)
  const path = rawPath.split('?', 1)[0].toLowerCase()
  if (!path.startsWith('/')) return undefined
  const segments = path
    .split('/')
    .filter(Boolean)
    .map((seg) => (PARAM_SEGMENT_RE.test(seg) ? ':param' : CONCRETE_ID_RE.test(seg) ? ':id' : seg))
  const out: ParsedSelector = { method: m[1].toUpperCase(), segments }
  if (rawFragment) out.fragment = rawFragment.toLowerCase()
  return out
}

function findingSelector(f: ReplayFinding): string | undefined {
  if (f.operationSelector) return f.operationSelector
  if (f.normalizedPath) return `${f.method ?? 'ANY'} ${f.normalizedPath}`
  return undefined
}

/**
 * Expected `:param` segments match any single observed segment; a trailing `*` matches the remainder (including
 * nothing). An observed templated `:param` only matches an expected `:param` (never a literal). Fragments are
 * compared only when both sides carry one.
 */
export function selectorMatches(expected: string, observed: string): boolean {
  const e = parseSelector(expected)
  const o = parseSelector(observed)
  if (!e || !o) return false
  if (e.method !== 'ANY' && o.method !== 'ANY' && e.method !== o.method) return false
  if (e.fragment && o.fragment && e.fragment !== o.fragment) return false
  for (let i = 0; i < e.segments.length; i++) {
    const seg = e.segments[i]
    if (seg === '*' && i === e.segments.length - 1) return true
    const got = o.segments[i]
    if (got === undefined) return false
    if (seg === ':param' || seg === ':id') continue
    if (seg !== got) return false
  }
  return e.segments.length === o.segments.length
}

// ---------------------------------------------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------------------------------------------

interface CaseOutcome {
  c: AdvisoryCase
  hit: Record<ReplayMode, boolean>
  fp: number
  twinFp: number
}

export interface ScoreReplayOptions {
  /** Restrict scoring to these splits (e.g. dev-only iteration). Defaults to every split. */
  splits?: readonly SplitTier[]
  /** Issues from `validateAdvisoryManifest` / `loadAdvisoryManifest`; any issue fails the gate. */
  manifestIssues?: readonly ManifestIssue[]
}

const round1 = (n: number): number => Math.round(n * 10) / 10
const round2 = (n: number): number => Math.round(n * 100) / 100
const ratio = (num: number, den: number): number => (den > 0 ? num / den : 0)

function sliceMetrics(outcomes: readonly CaseOutcome[]): ReplaySliceMetrics {
  const positives = outcomes.filter((o) => !o.c.isCleanTwin)
  const noLlmHits = positives.filter((o) => o.hit.no_llm).length
  const agenticHits = positives.filter((o) => o.hit.agentic).length
  const noLlmRecall = round2(ratio(noLlmHits, positives.length))
  const agenticRecall = round2(ratio(agenticHits, positives.length))
  return {
    cases: outcomes.length,
    positives: positives.length,
    cleanTwins: outcomes.length - positives.length,
    noLlmHits,
    agenticHits,
    noLlmRecall,
    agenticRecall,
    agenticIncrementPp: round1((ratio(agenticHits, positives.length) - ratio(noLlmHits, positives.length)) * 100),
    fpCount: outcomes.reduce((n, o) => n + o.fp, 0),
    cleanTwinFpCount: outcomes.reduce((n, o) => n + o.twinFp, 0),
  }
}

export type FindingVerdict = 'hit' | 'fp' | 'twin_fp' | 'unattributed'

/** Single per-finding verdict primitive (shared with the unified `kovo-bench` grader). */
export function classifyFinding(c: AdvisoryCase, f: ReplayFinding): FindingVerdict {
  if (f.adjudication === 'false_positive') return c.isCleanTwin ? 'twin_fp' : 'fp'
  const sel = findingSelector(f)
  const onSurface = sel !== undefined && selectorMatches(c.expectedOperationSelector, sel)
  if (!onSurface) return 'unattributed'
  const families = familiesOfFinding(f)
  const expectedFamily = VULN_CLASS_FAMILY[c.vulnClass]
  if (c.isCleanTwin) return families.size === 0 || families.has(expectedFamily) ? 'twin_fp' : 'unattributed'
  return families.has(expectedFamily) ? 'hit' : 'unattributed'
}

/** Pure: same inputs always yield the same scorecard. Throws on duplicate (caseId, mode) results. */
export function scoreReplay(cases: readonly AdvisoryCase[], results: readonly ReplayRunResult[], opts: ScoreReplayOptions = {}): ReplayScorecard {
  const splits = new Set(opts.splits ?? SPLIT_TIERS)
  const scoped = cases.filter((c) => splits.has(c.split))
  const byId = new Map(scoped.map((c) => [c.id, c] as const))

  const runIndex = new Map<string, ReplayRunResult>()
  let unknownResultCount = 0
  for (const r of results) {
    if (!byId.has(r.caseId)) {
      unknownResultCount++
      continue
    }
    const key = `${r.caseId}|${r.mode}`
    if (runIndex.has(key)) throw new Error(`duplicate replay result for case ${r.caseId} mode ${r.mode}`)
    runIndex.set(key, r)
  }

  let unattributedFindingCount = 0
  let missingRunCount = 0
  let unmeasuredCleanTwinRuns = 0
  let failedRunCount = 0
  const outcomes: CaseOutcome[] = []
  for (const c of scoped) {
    const outcome: CaseOutcome = { c, hit: { no_llm: false, agentic: false }, fp: 0, twinFp: 0 }
    for (const mode of REPLAY_MODES) {
      const run = runIndex.get(`${c.id}|${mode}`)
      if (!run) {
        missingRunCount++
        if (c.isCleanTwin) unmeasuredCleanTwinRuns++
        continue
      }
      if (run.status !== 'completed') failedRunCount++
      for (const f of run.findings) {
        if (!f.confirmed) continue
        const verdict = classifyFinding(c, f)
        if (verdict === 'hit') outcome.hit[mode] = true
        else if (verdict === 'fp') outcome.fp++
        else if (verdict === 'twin_fp') outcome.twinFp++
        else unattributedFindingCount++
      }
    }
    outcomes.push(outcome)
  }

  const agenticRuns = [...runIndex.values()].filter((r) => r.mode === 'agentic')
  const sum = (pick: (r: ReplayRunResult) => number): number => agenticRuns.reduce((n, r) => n + (Number.isFinite(pick(r)) ? pick(r) : 0), 0)

  const byStack: Partial<Record<SupportedStack, ReplaySliceMetrics>> = {}
  for (const stack of SUPPORTED_STACKS) {
    const subset = outcomes.filter((o) => o.c.stack === stack)
    if (subset.length > 0) byStack[stack] = sliceMetrics(subset)
  }
  const byStackFamily = {} as Record<StackFamily, ReplaySliceMetrics>
  for (const fam of ['typescript', 'non_typescript'] as const) byStackFamily[fam] = sliceMetrics(outcomes.filter((o) => stackFamily(o.c.stack) === fam))
  const bySplit = {} as Record<SplitTier, ReplaySliceMetrics>
  for (const split of SPLIT_TIERS) bySplit[split] = sliceMetrics(outcomes.filter((o) => o.c.split === split))

  const overall = sliceMetrics(outcomes)
  const manifestIssues = [...(opts.manifestIssues ?? [])]
  const gate = evaluateReplayGate({
    fpCount: overall.fpCount,
    cleanTwinFpCount: overall.cleanTwinFpCount,
    unmeasuredCleanTwinRuns,
    manifestIssues,
  })

  return {
    ...overall,
    unattributedFindingCount,
    missingRunCount,
    unmeasuredCleanTwinRuns,
    failedRunCount,
    unknownResultCount,
    budgetUtilizationPct: round1(ratio(sum((r) => r.telemetry.budgetSpent), sum((r) => r.telemetry.budgetLimit)) * 100),
    verifiesPerRun: round2(ratio(sum((r) => r.telemetry.verifyCalls), agenticRuns.length)),
    obligationCoveragePct: round1(ratio(sum((r) => r.telemetry.obligationsCovered), sum((r) => r.telemetry.obligationsTotal)) * 100),
    byStack,
    byStackFamily,
    bySplit,
    manifestIssues,
    gatePass: gate.gatePass,
    gateReasons: gate.gateReasons,
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Look-count burn policy
// ---------------------------------------------------------------------------------------------------------------

export interface HeldoutLookUpdate {
  caseId: string
  lookCount: number
  looksRemaining: number
  /** True once the case reached its burn threshold: the operator must demote it to `dev`. */
  mustDemote: boolean
}

/**
 * Pure: every `frozen_heldout` case with at least one run in `results` counts as one more look. Returns the
 * updated counters for the operator to persist (private manifests) or commit (public registry).
 */
export function recordHeldoutLooks(cases: readonly AdvisoryCase[], results: readonly Pick<ReplayRunResult, 'caseId'>[]): HeldoutLookUpdate[] {
  const looked = new Set(results.map((r) => r.caseId))
  return cases
    .filter((c) => c.split === 'frozen_heldout' && looked.has(c.id))
    .map((c) => {
      const lookCount = (c.lookCount ?? 0) + 1
      const remaining = looksRemaining({ ...c, lookCount })
      return { caseId: c.id, lookCount, looksRemaining: Math.max(0, remaining), mustDemote: remaining <= 0 }
    })
}

// ---------------------------------------------------------------------------------------------------------------
// CLI summary (structured metrics only: no case ids, advisory ids, selectors, or finding bodies)
// ---------------------------------------------------------------------------------------------------------------

const pct = (fraction: number): string => `${(fraction * 100).toFixed(1)}%`
const signedPp = (pp: number): string => `${pp >= 0 ? '+' : ''}${pp.toFixed(1)}pp`

function sliceLine(label: string, m: ReplaySliceMetrics): string {
  return `${label} n=${m.positives}+${m.cleanTwins}twin noLlm=${pct(m.noLlmRecall)} agentic=${pct(m.agenticRecall)} (${signedPp(m.agenticIncrementPp)}) fp=${m.fpCount} twinFp=${m.cleanTwinFpCount}`
}

export function formatReplaySummary(s: ReplayScorecard): string {
  const lines = [
    `advisory-replay gatePass=${s.gatePass ? 'PASS' : 'FAIL'}${s.gateReasons.length ? ` reasons=${s.gateReasons.join(',')}` : ''}`,
    `${sliceLine('overall', s)} spendPct=${s.budgetUtilizationPct.toFixed(1)} verifies=${s.verifiesPerRun.toFixed(2)} obligations=${s.obligationCoveragePct.toFixed(1)}%`,
    `runs missing=${s.missingRunCount} failed=${s.failedRunCount} unknown=${s.unknownResultCount} unattributed=${s.unattributedFindingCount}`,
  ]
  for (const split of SPLIT_TIERS) if (s.bySplit[split].cases > 0) lines.push(sliceLine(`split=${split}`, s.bySplit[split]))
  for (const fam of ['typescript', 'non_typescript'] as const) if (s.byStackFamily[fam].cases > 0) lines.push(sliceLine(`stackFamily=${fam}`, s.byStackFamily[fam]))
  for (const stack of SUPPORTED_STACKS) {
    const m = s.byStack[stack]
    if (m) lines.push(sliceLine(`stack=${stack}`, m))
  }
  return lines.join('\n')
}
