/**
 * Pure side-by-side scorecard builder for Head-to-Head (`kovo-v9` vs. `strix` vs. `shannon`).
 *
 * Accepts `ToolRunResult[]` plus optional `kovobench-adjudicate.ts` verdict reports
 * (`KNOWN_TP`, `CONFIRMED_NOVEL_VULN`, `HARNESS_ARTIFACT`, `TRUE_FP`, `NEEDS_HUMAN_REVIEW`)
 * and emits both structured JSON (`HeadToHeadScorecard`) and a GitHub Markdown comparison table.
 *
 * Per KB-1 adjudication rules:
 *   - `CONFIRMED_NOVEL_VULN`, `HARNESS_ARTIFACT`, and `NEEDS_HUMAN_REVIEW` are excluded from the FP denominator.
 *   - `verifiedPrecision = knownTp / (knownTp + trueFp)`.
 *   - `costPerConfirmedTpUsd = totalCostUsd / (knownTp + confirmedNovelVulns)`.
 */
import { computeCacheHitRate, extractCwe, normalizeVulnClass } from './normalizer.ts'
import { DEEPSEEK_V41_FLASH_POLICY_LABEL, TOOL_NAMES } from './types.ts'
import type {
  AdjudicationOutcome,
  AdjudicationReport,
  AdjudicationVerdict,
  ExpectedVulnerability,
  HeadToHeadScorecard,
  HeadToHeadTarget,
  TargetToolBreakdown,
  TargetToolSummary,
  TokenUsage,
  ToolName,
  ToolRunResult,
  ToolScorecardMetrics,
  UnifiedFinding,
} from './types.ts'

export type AdjudicationSource =
  | AdjudicationReport
  | readonly AdjudicationReport[]
  | readonly AdjudicationOutcome[]
  | ReadonlyMap<string, AdjudicationOutcome>

export interface BuildScorecardInput {
  runId: string
  results: readonly ToolRunResult[]
  targets?: readonly HeadToHeadTarget[]
  adjudication?: AdjudicationSource
  /** Explicit ordered tool list to display; defaults to all tools present (or all 3 canonical tools). */
  tools?: readonly ToolName[]
  modelLock?: string
  generatedAt?: string
}

/** Normalizes any supported adjudication input shape into a `findingId -> AdjudicationOutcome` lookup map. */
export function indexAdjudicationOutcomes(source?: AdjudicationSource): Map<string, AdjudicationOutcome> {
  const map = new Map<string, AdjudicationOutcome>()
  if (!source) return map
  if (source instanceof Map) {
    for (const [k, v] of source.entries()) map.set(k, v)
    return map
  }
  if (Array.isArray(source)) {
    for (const item of source) {
      if (item && typeof item === 'object' && 'outcomes' in item && Array.isArray((item as AdjudicationReport).outcomes)) {
        for (const o of (item as AdjudicationReport).outcomes) map.set(o.findingId, o)
      } else if (item && typeof item === 'object' && 'findingId' in item) {
        const outcome = item as AdjudicationOutcome
        map.set(outcome.findingId, outcome)
      }
    }
    return map
  }
  if ('outcomes' in source && Array.isArray(source.outcomes)) {
    for (const o of source.outcomes) map.set(o.findingId, o)
  }
  return map
}

function normalizeEndpointPath(raw?: string): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (trimmed.length === 0) return null
  try {
    if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
      return new URL(trimmed).pathname.toLowerCase().replace(/\/+$/, '') || '/'
    }
  } catch (err) {
    void err
  }
  const qIdx = trimmed.indexOf('?')
  const pathOnly = qIdx >= 0 ? trimmed.slice(0, qIdx) : trimmed
  return pathOnly.toLowerCase().replace(/\/+$/, '') || '/'
}

function findingMatchesExpected(finding: UnifiedFinding, expected: ExpectedVulnerability): boolean {
  const expCwe = extractCwe(expected.cwe)
  const findCwe = extractCwe(finding.cwe)
  const expClass = expected.vulnClass?.trim().toLowerCase() ?? (expCwe ? normalizeVulnClass(expCwe) : undefined)
  const findClass = finding.vulnClass?.trim().toLowerCase() ?? normalizeVulnClass(findCwe, finding.category, finding.title)

  const classOrCweMatch =
    (expCwe !== undefined && findCwe !== undefined && expCwe === findCwe)
    || (expClass !== undefined && expClass === findClass)

  if (!classOrCweMatch) return false

  const expPath = normalizeEndpointPath(expected.endpoint)
  if (!expPath) return true
  const findPath = normalizeEndpointPath(finding.endpoint)
  if (!findPath) return false
  return findPath === expPath || findPath.startsWith(`${expPath}/`) || expPath.startsWith(`${findPath}/`)
}

function computeMedian(values: readonly number[]): number | null {
  if (values.length === 0) return null
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
}

interface ClassifiedRunCounts {
  knownTp: number
  trueFp: number
  confirmedNovelVulns: number
  harnessArtifacts: number
  needsHumanReview: number
  cleanControlFps: number
  confirmedFindings: number
  timeToFirstTpMs: number | null
}

function classifyRunFindings(
  run: ToolRunResult,
  target: HeadToHeadTarget | undefined,
  outcomesById: ReadonlyMap<string, AdjudicationOutcome>,
  hasAdjudication: boolean,
): ClassifiedRunCounts {
  const isClean = Boolean(target?.isCleanControl ?? run.isCleanControl)
  const expectedVulns = target?.expectedVulns ?? []

  let knownTp = 0
  let trueFp = 0
  let confirmedNovelVulns = 0
  let harnessArtifacts = 0
  let needsHumanReview = 0
  let cleanControlFps = 0
  let confirmedFindings = 0
  const tpLatencies: number[] = []

  if (hasAdjudication) {
    for (const f of run.findings) {
      const outcome = outcomesById.get(f.id)
      const verdict: AdjudicationVerdict | undefined = outcome?.verdict
      if (f.toolConfirmed || verdict === 'KNOWN_TP' || verdict === 'CONFIRMED_NOVEL_VULN') {
        confirmedFindings += 1
      }
      if (!verdict) {
        needsHumanReview += 1
        continue
      }
      switch (verdict) {
        case 'KNOWN_TP':
          knownTp += 1
          if (typeof f.discoveredAtMs === 'number' && Number.isFinite(f.discoveredAtMs)) {
            tpLatencies.push(f.discoveredAtMs)
          }
          break
        case 'CONFIRMED_NOVEL_VULN':
          confirmedNovelVulns += 1
          if (typeof f.discoveredAtMs === 'number' && Number.isFinite(f.discoveredAtMs)) {
            tpLatencies.push(f.discoveredAtMs)
          }
          break
        case 'TRUE_FP':
          trueFp += 1
          if (isClean) cleanControlFps += 1
          break
        case 'HARNESS_ARTIFACT':
          harnessArtifacts += 1
          break
        case 'NEEDS_HUMAN_REVIEW':
          needsHumanReview += 1
          break
        default: {
          const exhaustive: never = verdict
          throw new Error(`Unexpected adjudication verdict: ${String(exhaustive)}`)
        }
      }
    }
  } else {
    const matchedExpectedIds = new Set<string>()
    for (const f of run.findings) {
      if (f.toolConfirmed) confirmedFindings += 1
      if (isClean) {
        trueFp += 1
        cleanControlFps += 1
        continue
      }
      if (expectedVulns.length > 0) {
        const match = expectedVulns.find((ev) => !matchedExpectedIds.has(ev.id) && findingMatchesExpected(f, ev))
        if (match) {
          matchedExpectedIds.add(match.id)
          knownTp += 1
          if (typeof f.discoveredAtMs === 'number' && Number.isFinite(f.discoveredAtMs)) {
            tpLatencies.push(f.discoveredAtMs)
          }
        } else {
          // Check if it is a duplicate report of an already-matched expected vulnerability.
          const dup = expectedVulns.some((ev) => findingMatchesExpected(f, ev))
          if (!dup) trueFp += 1
        }
      }
    }
  }

  let timeToFirstTpMs: number | null = null
  if (tpLatencies.length > 0) {
    timeToFirstTpMs = Math.min(...tpLatencies)
  } else if ((knownTp > 0 || confirmedNovelVulns > 0) && run.timeToFirstFindingMs !== null) {
    timeToFirstTpMs = run.timeToFirstFindingMs
  }

  return {
    knownTp,
    trueFp,
    confirmedNovelVulns,
    harnessArtifacts,
    needsHumanReview,
    cleanControlFps,
    confirmedFindings,
    timeToFirstTpMs,
  }
}

/** Builds a structured side-by-side `HeadToHeadScorecard` across all evaluated tools and targets. */
export function buildHeadToHeadScorecard(input: BuildScorecardInput): HeadToHeadScorecard {
  const outcomesById = indexAdjudicationOutcomes(input.adjudication)
  const hasAdjudication = outcomesById.size > 0

  const targetById = new Map<string, HeadToHeadTarget>()
  for (const t of input.targets ?? []) {
    targetById.set(t.id, t)
  }

  const orderedTools: ToolName[] = input.tools
    ? [...input.tools]
    : [...TOOL_NAMES]

  const allTargetIds: string[] = []
  const seenTargets = new Set<string>()
  for (const t of input.targets ?? []) {
    if (!seenTargets.has(t.id)) {
      seenTargets.add(t.id)
      allTargetIds.push(t.id)
    }
  }
  for (const r of input.results) {
    if (!seenTargets.has(r.targetId)) {
      seenTargets.add(r.targetId)
      allTargetIds.push(r.targetId)
    }
  }

  const perTargetMap = new Map<string, TargetToolBreakdown>()
  for (const targetId of allTargetIds) {
    const t = targetById.get(targetId)
    const emptySummary = (): TargetToolSummary => ({
      status: 'not_run',
      findings: 0,
      knownTp: 0,
      novelVulns: 0,
      trueFp: 0,
      costUsd: null,
      wallTimeMs: null,
      timeToFirstTpMs: null,
    })
    perTargetMap.set(targetId, {
      targetId,
      isCleanControl: Boolean(t?.isCleanControl),
      expectedVulns: t?.expectedVulns?.length ?? 0,
      byTool: {
        'kovo-v9': emptySummary(),
        strix: emptySummary(),
        shannon: emptySummary(),
      },
    })
  }

  const toolsMetrics: ToolScorecardMetrics[] = []

  for (const tool of orderedTools) {
    const toolRuns = input.results.filter((r) => r.tool === tool)
    let runsCompleted = 0
    let runsPartialOrTimedOut = 0
    let runsFailed = 0
    let totalFindings = 0
    let confirmedFindings = 0
    let knownTp = 0
    let expectedTpTotal = 0
    let trueFp = 0
    let confirmedNovelVulns = 0
    let harnessArtifacts = 0
    let needsHumanReview = 0
    let cleanControlFps = 0
    let cleanControlRuns = 0
    let costSum = 0
    let hasCost = false
    let wallSum = 0
    let hasWall = false
    let inputTokens = 0
    let cachedInputTokens = 0
    let outputTokens = 0
    let totalTokens = 0
    const firstTpLatencies: number[] = []
    const countedExpectedTargets = new Set<string>()

    for (const run of toolRuns) {
      const target = targetById.get(run.targetId)
      const isClean = Boolean(target?.isCleanControl ?? run.isCleanControl)
      if (isClean) cleanControlRuns += 1

      if (target && !countedExpectedTargets.has(target.id)) {
        countedExpectedTargets.add(target.id)
        expectedTpTotal += target.expectedVulns?.length ?? 0
      }

      if (run.status === 'completed') runsCompleted += 1
      else if (run.status === 'partial' || run.status === 'timed_out') runsPartialOrTimedOut += 1
      else if (run.status === 'failed') runsFailed += 1

      totalFindings += run.findings.length
      if (run.costUsd !== null && Number.isFinite(run.costUsd)) {
        costSum += run.costUsd
        hasCost = true
      }
      if (run.wallTimeMs !== null && Number.isFinite(run.wallTimeMs)) {
        wallSum += run.wallTimeMs
        hasWall = true
      }
      inputTokens += run.tokens.inputTokens
      cachedInputTokens += run.tokens.cachedInputTokens
      outputTokens += run.tokens.outputTokens
      totalTokens += run.tokens.totalTokens

      const classified = classifyRunFindings(run, target, outcomesById, hasAdjudication)
      knownTp += classified.knownTp
      trueFp += classified.trueFp
      confirmedNovelVulns += classified.confirmedNovelVulns
      harnessArtifacts += classified.harnessArtifacts
      needsHumanReview += classified.needsHumanReview
      cleanControlFps += classified.cleanControlFps
      confirmedFindings += classified.confirmedFindings
      if (classified.timeToFirstTpMs !== null) {
        firstTpLatencies.push(classified.timeToFirstTpMs)
      }

      const breakdown = perTargetMap.get(run.targetId)
      if (breakdown) {
        if (isClean) breakdown.isCleanControl = true
        breakdown.byTool[tool] = {
          status: run.status,
          findings: run.findings.length,
          knownTp: classified.knownTp,
          novelVulns: classified.confirmedNovelVulns,
          trueFp: classified.trueFp,
          costUsd: run.costUsd,
          wallTimeMs: run.wallTimeMs,
          timeToFirstTpMs: classified.timeToFirstTpMs,
        }
      }
    }

    const totalCostUsd = hasCost ? Number(costSum.toFixed(6)) : null
    const confirmedRecall = expectedTpTotal > 0 ? Math.min(knownTp, expectedTpTotal) / expectedTpTotal : null
    const precisionDenom = knownTp + trueFp
    const verifiedPrecision = precisionDenom > 0 ? knownTp / precisionDenom : null
    const confirmedTpForCost = knownTp + confirmedNovelVulns
    const costPerConfirmedTpUsd =
      totalCostUsd !== null && confirmedTpForCost > 0
        ? Number((totalCostUsd / confirmedTpForCost).toFixed(4))
        : null

    const tokens: TokenUsage = {
      inputTokens,
      cachedInputTokens,
      outputTokens,
      totalTokens,
      cacheHitRate: computeCacheHitRate(inputTokens, cachedInputTokens),
    }

    toolsMetrics.push({
      tool,
      runsTotal: toolRuns.length,
      runsCompleted,
      runsPartialOrTimedOut,
      runsFailed,
      totalFindings,
      confirmedFindings,
      knownTp,
      expectedTpTotal,
      confirmedRecall,
      trueFp,
      confirmedNovelVulns,
      harnessArtifacts,
      needsHumanReview,
      verifiedPrecision,
      cleanControlFps,
      cleanControlRuns,
      totalCostUsd,
      costPerConfirmedTpUsd,
      medianTimeToFirstTpMs: computeMedian(firstTpLatencies),
      minTimeToFirstTpMs: firstTpLatencies.length > 0 ? Math.min(...firstTpLatencies) : null,
      totalWallTimeMs: hasWall ? wallSum : null,
      tokens,
    })
  }

  return {
    schema: 'kovo.head-to-head-scorecard/v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    runId: input.runId,
    modelLock: input.modelLock ?? DEEPSEEK_V41_FLASH_POLICY_LABEL,
    adjudicated: hasAdjudication,
    tools: toolsMetrics,
    perTarget: allTargetIds.map((id) => perTargetMap.get(id)!),
  }
}

// ---- GitHub Markdown formatting ----

function formatPct(ratio: number | null, numerator?: number, denominator?: number): string {
  if (ratio === null || !Number.isFinite(ratio)) return '—'
  const pct = `${(ratio * 100).toFixed(1)}%`
  if (numerator !== undefined && denominator !== undefined && denominator > 0) {
    return `${pct} (${numerator}/${denominator})`
  }
  return pct
}

function formatUsd(amount: number | null): string {
  if (amount === null || !Number.isFinite(amount)) return '—'
  return `$${amount.toFixed(2)}`
}

function formatDurationMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '—'
  if (ms < 1000) return `${Math.round(ms)}ms`
  const sec = ms / 1000
  if (sec < 60) return `${sec.toFixed(1)}s`
  const mins = Math.floor(sec / 60)
  const remSec = Math.round(sec % 60)
  return `${mins}m ${remSec}s`
}

function formatCompactTokens(count: number): string {
  if (count <= 0) return '0'
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(2)}M`
  if (count >= 1_000) return `${(count / 1_000).toFixed(1)}k`
  return String(Math.round(count))
}

function formatTokensAndCache(tokens: TokenUsage): string {
  if (tokens.totalTokens === 0 && tokens.inputTokens === 0) return '—'
  const totalStr = formatCompactTokens(tokens.totalTokens)
  const cacheStr = tokens.cacheHitRate !== null ? `${(tokens.cacheHitRate * 100).toFixed(1)}%` : '—'
  return `${totalStr} / ${cacheStr}`
}

/** Renders a crisp GitHub-Flavored Markdown comparison report from a `HeadToHeadScorecard`. */
export function renderScorecardMarkdown(scorecard: HeadToHeadScorecard): string {
  const lines: string[] = [
    `# Head-to-Head Comparison Scorecard (\`${scorecard.runId}\`)`,
    '',
    `- **Model Lock:** ${scorecard.modelLock}`,
    `- **Adjudication:** ${scorecard.adjudicated ? 'KB-1 3-Stage Adjudicated (`kovobench-adjudicate.ts`)' : 'Unadjudicated (ground-truth manifest match)'}`,
    `- **Generated:** ${scorecard.generatedAt}`,
    '',
    '## Side-by-Side Summary',
    '',
    '| Tool | Confirmed Recall | Verified Precision | Clean-Control FPs | Novel Vulns | $/Confirmed TP | Time to First TP | Tokens / Cache Hit Rate |',
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ]

  for (const m of scorecard.tools) {
    const recallCell = formatPct(m.confirmedRecall, m.knownTp, m.expectedTpTotal)
    const precisionCell = formatPct(m.verifiedPrecision, m.knownTp, m.knownTp + m.trueFp)
    const cleanFpCell = m.cleanControlRuns > 0 ? String(m.cleanControlFps) : '—'
    const novelCell = String(m.confirmedNovelVulns)
    const costPerTpCell = formatUsd(m.costPerConfirmedTpUsd)
    const ttfCell = formatDurationMs(m.medianTimeToFirstTpMs)
    const tokensCell = formatTokensAndCache(m.tokens)
    lines.push(
      `| \`${m.tool}\` | ${recallCell} | ${precisionCell} | ${cleanFpCell} | ${novelCell} | ${costPerTpCell} | ${ttfCell} | ${tokensCell} |`,
    )
  }

  if (scorecard.perTarget.length > 0) {
    const activeTools = scorecard.tools.map((t) => t.tool)
    lines.push(
      '',
      '## Per-Target Breakdown',
      '',
      `| Target | Type | Expected | ${activeTools.map((t) => `\`${t}\``).join(' | ')} |`,
      `| --- | --- | ---: | ${activeTools.map(() => '---').join(' | ')} |`,
    )
    for (const row of scorecard.perTarget) {
      const kind = row.isCleanControl ? 'clean-control' : 'vulnerable'
      const cells = activeTools.map((tool) => {
        const s = row.byTool[tool]
        if (s.status === 'not_run') return 'not run'
        const parts = [`TP:${s.knownTp}`, `FP:${s.trueFp}`]
        if (s.novelVulns > 0) parts.push(`Novel:${s.novelVulns}`)
        if (s.costUsd !== null) parts.push(formatUsd(s.costUsd))
        if (s.status !== 'completed') parts.push(`(${s.status})`)
        return parts.join(' · ')
      })
      lines.push(`| \`${row.targetId}\` | ${kind} | ${row.expectedVulns} | ${cells.join(' | ')} |`)
    }
  }

  lines.push(
    '',
    '> **Methodology notes:** Verified Precision = `KNOWN_TP / (KNOWN_TP + TRUE_FP)` (per KB-1, `CONFIRMED_NOVEL_VULN`, `HARNESS_ARTIFACT`, and `NEEDS_HUMAN_REVIEW` are excluded from the FP denominator). `$/Confirmed TP` divides total spend by `KNOWN_TP + CONFIRMED_NOVEL_VULN`. Time to First TP reports median latency across runs that achieved at least one confirmed TP.',
    '',
  )
  return lines.join('\n')
}
