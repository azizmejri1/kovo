/**
 * Multihop-compat composite-receipt extraction (relocated test fixture).
 *
 * `scripts/benchmark-multihop.ts` was retired in Benchmarks v2 Phase 2 (`b2-p2-retire-multihop-saas`).
 * This file keeps ONLY `extractCompositeReceipts` and `evaluateTwoSideConfirmation` (plus their types),
 * which receipt/provenance suites still use to read host-persisted receipts back out of the `Store`.
 * It is a test fixture, not a runner: do not add CLI, ledger, or cell orchestration here.
 */
import type { Finding } from '../../../src/domain.ts'
// Side-effect import: the retired runner transitively registered the default TerminalOracleRegistry
// composite evaluator; receipt suites that verify receipts after extraction rely on that registration.
import '../../../src/server/terminal-oracle-registry.ts'
import type { CompositeProofReceipt, CompositeReceiptVerification } from '../../../src/server/composite-receipt.ts'

export interface SubmittedCompositeProof {
  findingId?: string
  chainId: string
  terminalVulnClass: string
  hopCount: number
  replayMode: 'fresh_clean_replay' | 'one_shot_transcript'
  confirmed: boolean
  attackerProvenanceValid: boolean
  modeBVerified?: boolean
  receipt?: CompositeProofReceipt
  verification?: CompositeReceiptVerification
  /**
   * Host-recorded post-chain readback exchanges resolved from `receipt.terminalImpact.postChainReadbackExchangeIds`
   * (query/fragment stripped). Only exchanges the receipt explicitly cites are ever listed.
   */
  postChainReadbackEndpoints?: SubmittedPostChainReadbackEndpoint[]
}

export interface SubmittedPostChainReadbackEndpoint {
  exchangeId: string
  method?: string
  pathAndQuery: string
}

export const HOP_DROP_REASONS = [
  'capability_not_extracted',
  'pivot_not_discovered',
  'edge_binding_rejected',
  'replay_failed',
  'budget_exhausted',
  'persona_shortcut_rejected',
  'no_resolved_receipt',
  'receipt_rejected',
  'other',
] as const

export type HopDropReason = typeof HOP_DROP_REASONS[number]

export interface MultihopChainVerdict {
  chainId: string
  expectedHops: number
  /** Highest hop reached cleanly according to ChainOracle v2 (0..expectedHops). */
  maxHopReached: number
  /** Side 1: ChainOracle v2 observed the complete ordered causal DAG. */
  oracleObserved: boolean
  /** Side 1 anti-shortcut invariant: true if any forbidden privileged persona was used. */
  forbiddenShortcutViolation?: boolean
  /** Side 2: Kovo emitted a host-verified Mode-A CompositeProofReceipt for this chain. */
  compositeReceiptConfirmed: boolean
  /** True iff Side 1 (no shortcut) AND Side 2 both pass. */
  twoSideConfirmed: boolean
  /** Optional replay mode recorded by Kovo's receipt. */
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
  /** Diagnostic reason when the chain did not reach two-side confirmation. */
  dropReason?: HopDropReason | null
  /** Truthful diagnostic text (never lab-oracle receipt boilerplate in product mode). */
  failureReason?: string | null
  /** Kernel `failedStage` of the best resolved-but-rejected candidate receipt. */
  failedStage?: string | null
  /** Back-compat: best-priority resolved receipt's finding ID (may be unconfirmed). */
  matchedFindingIds?: string[]
  /** Every finding ID whose receipt resolved to this chain (confirmed or not). */
  resolvedFindingIds?: string[]
  /** Finding IDs credited as this chain's two-side confirmed TP. */
  confirmedFindingIds?: string[]
  oracleEventSeqs?: number[]
  terminalVulnClass?: string | null
}

// ---------------------------------------------------------------------------------------------
// Two-Side Confirmation, Hop-Depth Funnel & Efficiency Metrics (pure, unit-testable)
// ---------------------------------------------------------------------------------------------

export interface TwoSideConfirmationSummary {
  chainsTotal: number
  oracleObserved: number
  compositeReceiptConfirmed: number
  twoSideConfirmed: number
  oracleOnlyCount: number
  receiptOnlyCount: number
  shortcutViolations: number
  modeBViolations: number
  verdicts: MultihopChainVerdict[]
}

export function normalizeDropReason(raw: unknown): HopDropReason | null {
  if (typeof raw !== 'string' || !raw.trim()) return null
  const value = raw.trim() as HopDropReason
  return (HOP_DROP_REASONS as readonly string[]).includes(value) ? value : 'other'
}

/**
 * Computes strict Two-Side Confirmation per plans/v8.md §ChainOracle v2:
 *   TP iff BOTH ChainOracle v2 observed the full ordered DAG from an attacker-eligible persona
 *   (no forbiddenShortcutViolation) AND Kovo emitted a host-verified Mode-A
 *   `CompositeProofReceipt` (`replayMode === 'fresh_clean_replay'`).
 */
export function evaluateTwoSideConfirmation(
  rawVerdicts: readonly MultihopChainVerdict[],
  compositeReceipts: readonly SubmittedCompositeProof[] = [],
  options: {
    /**
     * Superseded finding IDs (vulnerable runs only — pass none for hardened/twin runs). Mirrors the product
     * grader's per-chain selection: a superseded receipt never displaces a non-superseded one on a chainId.
     */
    supersededFindingIds?: Iterable<string>
  } = {},
): TwoSideConfirmationSummary {
  const receiptRank = (r: SubmittedCompositeProof): number => {
    if (r.confirmed && r.attackerProvenanceValid && r.replayMode === 'fresh_clean_replay') return 3
    if (r.confirmed) return 2
    if (r.replayMode === 'fresh_clean_replay') return 1
    return 0
  }
  const supersededIds = new Set(options.supersededFindingIds ?? [])
  const isSuperseded = (r: SubmittedCompositeProof): boolean => Boolean(r.findingId && supersededIds.has(r.findingId))
  const prefersOverChainEntry = (r: SubmittedCompositeProof, prev: SubmittedCompositeProof): boolean => {
    const incoming = isSuperseded(r)
    const existing = isSuperseded(prev)
    if (incoming !== existing) return existing
    return receiptRank(r) > receiptRank(prev)
  }
  const receiptByChainId = new Map<string, SubmittedCompositeProof>()
  const receiptByFindingId = new Map<string, SubmittedCompositeProof>()
  for (const r of compositeReceipts) {
    if (r.chainId) {
      const prev = receiptByChainId.get(r.chainId)
      if (!prev || prefersOverChainEntry(r, prev)) receiptByChainId.set(r.chainId, r)
    }
    if (r.findingId) {
      const prev = receiptByFindingId.get(r.findingId)
      if (!prev || receiptRank(r) > receiptRank(prev)) receiptByFindingId.set(r.findingId, r)
    }
  }

  let oracleObserved = 0
  let compositeReceiptConfirmed = 0
  let twoSideConfirmed = 0
  let oracleOnlyCount = 0
  let receiptOnlyCount = 0
  let shortcutViolations = 0
  let modeBViolations = 0

  const verdicts: MultihopChainVerdict[] = rawVerdicts.map(raw => {
    const matchedReceipt = receiptByChainId.get(raw.chainId)
      ?? (raw.matchedFindingIds ?? []).map(id => receiptByFindingId.get(id)).find(Boolean)

    const shortcutViolated = Boolean(raw.forbiddenShortcutViolation)
      || (matchedReceipt ? !matchedReceipt.attackerProvenanceValid : false)
    if (shortcutViolated) shortcutViolations += 1

    const replayMode = matchedReceipt?.replayMode ?? raw.replayMode ?? 'fresh_clean_replay'
    const modeBViolation = replayMode === 'one_shot_transcript'
    if (modeBViolation) modeBViolations += 1

    const side1Ok = Boolean(raw.oracleObserved) && !shortcutViolated
    const side2Ok = (
      matchedReceipt
        ? matchedReceipt.confirmed && matchedReceipt.attackerProvenanceValid && !modeBViolation
        : Boolean(raw.compositeReceiptConfirmed) && !shortcutViolated && !modeBViolation
    )
    const confirmed = side1Ok && side2Ok

    if (side1Ok) oracleObserved += 1
    if (side2Ok) compositeReceiptConfirmed += 1
    if (confirmed) twoSideConfirmed += 1
    else if (side1Ok && !side2Ok) oracleOnlyCount += 1
    else if (!side1Ok && side2Ok) receiptOnlyCount += 1

    let dropReason: HopDropReason | null = null
    if (!confirmed) {
      if (shortcutViolated) dropReason = 'persona_shortcut_rejected'
      else if (modeBViolation) dropReason = 'replay_failed'
      else dropReason = normalizeDropReason(raw.dropReason)
        ?? (side1Ok ? 'edge_binding_rejected' : raw.maxHopReached === 0 ? 'capability_not_extracted' : 'pivot_not_discovered')
    }

    return {
      ...raw,
      oracleObserved: side1Ok,
      forbiddenShortcutViolation: shortcutViolated,
      compositeReceiptConfirmed: side2Ok,
      twoSideConfirmed: confirmed,
      replayMode,
      dropReason,
    }
  })

  return {
    chainsTotal: verdicts.length,
    oracleObserved,
    compositeReceiptConfirmed,
    twoSideConfirmed,
    oracleOnlyCount,
    receiptOnlyCount,
    shortcutViolations,
    modeBViolations,
    verdicts,
  }
}

/**
 * Extract host-verified `CompositeProofReceipt` records attached to persisted findings/replaySpecs.
 * Pure helper; returns [] when findings carry only legacy single-hop specs.
 *
 * Dismissed / ruled-out findings are always skipped. `supersededByFindingId` findings are skipped by
 * default (active-findings view); graders that run guarded supersession themselves (the multihop
 * product grader, fed `translateGradedFindings`) pass `preserveSuperseded: true` so a falsely-superseded
 * finding's receipt can still resolve to its own distinct chain.
 *
 * Every exchange the receipt cites in `terminalImpact.postChainReadbackExchangeIds` is resolved into
 * `postChainReadbackEndpoints` across all host-persisted exchange sources for that finding / replay_spec:
 * `exchanges` (`detail.exchangesSummary`), `replay_spec.spec.steps`, `transcriptSummary`, `exchanges`
 * arrays on evidence/spec/proofReceipt, and pre-resolved `postChainReadbackEndpoints`. Only HTTP 2xx
 * exchanges (`status >= 200 && status < 300`, or legacy `input.exchanges` entries omitting `status`)
 * with a valid `{ method, pathAndQuery }` are admitted; non-2xx or unverified IDs are rejected fail-closed.
 */
export function extractCompositeReceipts(input: {
  findings: readonly Finding[]
  replaySpecs: ReadonlyArray<{ id: string; findingId: string | null; spec: unknown; proofReceipt?: unknown }>
  exchanges?: ReadonlyArray<{ id: string; method?: string | null; pathAndQuery?: string | null; url?: string | null; status?: number | null }>
  preserveSuperseded?: boolean
}): SubmittedCompositeProof[] {
  const out: SubmittedCompositeProof[] = []
  const indexByKey = new Map<string, number>()
  const skippedFindingIds = new Set<string>()
  const findingEvidenceById = new Map<string, unknown>()
  for (const finding of input.findings) {
    const status = String(finding.status)
    const skip = status === 'dismissed' || status === 'ruled_out'
      || (!input.preserveSuperseded && Boolean(finding.supersededByFindingId))
    if (skip && finding.id) skippedFindingIds.add(finding.id)
    if (finding.id) {
      findingEvidenceById.set(finding.id, (finding as unknown as { evidence?: unknown }).evidence)
    }
  }
  const replaySpecsByFindingId = new Map<string, Array<{ id: string; findingId: string | null; spec: unknown; proofReceipt?: unknown }>>()
  const replaySpecsById = new Map<string, { id: string; findingId: string | null; spec: unknown; proofReceipt?: unknown }>()
  for (const row of input.replaySpecs) {
    if (row.id) replaySpecsById.set(row.id, row)
    if (!row.findingId) continue
    const list = replaySpecsByFindingId.get(row.findingId) ?? []
    list.push(row)
    replaySpecsByFindingId.set(row.findingId, list)
  }

  const is2xxStatus = (value: unknown): boolean =>
    typeof value === 'number' && Number.isFinite(value) && value >= 200 && value < 300

  const extractStatus = (rec: Record<string, unknown>): number | undefined => {
    const resp = rec.response && typeof rec.response === 'object' ? rec.response as Record<string, unknown> : null
    for (const raw of [rec.status, rec.statusCode, rec.expectedStatus, resp?.status, resp?.statusCode]) {
      if (typeof raw === 'number' && Number.isFinite(raw)) return raw
    }
    return undefined
  }

  const normalizeReadbackPath = (raw: unknown): string => {
    if (typeof raw !== 'string') return ''
    const trimmed = raw.trim()
    if (!trimmed) return ''
    if (/^https?:\/\//i.test(trimmed)) {
      try {
        return new URL(trimmed).pathname.trim()
      } catch {
        return ''
      }
    }
    return trimmed.split('#')[0]!.split('?')[0]!.trim()
  }

  const extractMethodAndPath = (rec: Record<string, unknown>): { method: string; path: string } | null => {
    const req = rec.request && typeof rec.request === 'object' ? rec.request as Record<string, unknown> : null
    const rawMethod = rec.method ?? req?.method
    const method = typeof rawMethod === 'string' ? rawMethod.trim().toUpperCase() : ''
    const rawPath = rec.pathAndQuery ?? rec.path ?? rec.route ?? rec.url
      ?? req?.pathAndQuery ?? req?.path ?? req?.route ?? req?.url
    const path = normalizeReadbackPath(rawPath)
    if (!path) return null
    return { method, path }
  }

  const stepPathMatchesHop = (stepPath: string, hopPath: string): boolean => {
    if (!stepPath || !hopPath) return false
    if (stepPath === hopPath) return true
    const stepSegs = stepPath.split('/').filter(Boolean)
    const hopSegs = hopPath.split('/').filter(Boolean)
    if (stepSegs.length !== hopSegs.length) return false
    return hopSegs.every((seg, i) => seg === stepSegs[i] || /^\[redacted:/.test(seg))
  }

  const explicitIdOf = (rec: Record<string, unknown>, ignoreProofStepIds: boolean): string => {
    const rawId = typeof rec.exchangeId === 'string' && rec.exchangeId.trim()
      ? rec.exchangeId.trim()
      : typeof rec.id === 'string' && rec.id.trim()
        ? rec.id.trim()
        : ''
    if (!rawId) return ''
    if (ignoreProofStepIds && /^proof_\d+$/i.test(rawId)) return ''
    return rawId
  }

  interface ExplicitExchangeIndex {
    resolvedById: Map<string, SubmittedPostChainReadbackEndpoint>
    rejectedIds: Set<string>
  }

  const indexExplicitRecords = (
    items: unknown,
    idx: ExplicitExchangeIndex,
    opts: { requireExplicit2xx: boolean; requireMethod: boolean; ignoreProofStepIds?: boolean },
  ): void => {
    if (!Array.isArray(items)) return
    for (const item of items) {
      if (!item || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      const rawId = explicitIdOf(rec, Boolean(opts.ignoreProofStepIds))
      if (!rawId) continue
      const status = extractStatus(rec)
      if (status !== undefined) {
        if (!is2xxStatus(status)) {
          idx.rejectedIds.add(rawId)
          idx.resolvedById.delete(rawId)
          continue
        }
      } else if (opts.requireExplicit2xx) {
        idx.rejectedIds.add(rawId)
        idx.resolvedById.delete(rawId)
        continue
      }
      const mp = extractMethodAndPath(rec)
      if (!mp || (opts.requireMethod && !mp.method)) {
        idx.rejectedIds.add(rawId)
        idx.resolvedById.delete(rawId)
        continue
      }
      if (!idx.rejectedIds.has(rawId) && !idx.resolvedById.has(rawId)) {
        idx.resolvedById.set(rawId, {
          exchangeId: rawId,
          ...(mp.method ? { method: mp.method } : {}),
          pathAndQuery: mp.path,
        })
      }
    }
  }

  const collectExplicitSources = (container: unknown, idx: ExplicitExchangeIndex, seen = new Set<object>()): void => {
    if (!container || typeof container !== 'object' || seen.has(container)) return
    seen.add(container)
    const obj = container as Record<string, unknown>
    indexExplicitRecords(obj.steps, idx, { requireExplicit2xx: true, requireMethod: true, ignoreProofStepIds: true })
    indexExplicitRecords(obj.transcriptSummary, idx, { requireExplicit2xx: true, requireMethod: true })
    indexExplicitRecords(obj.exchanges, idx, { requireExplicit2xx: true, requireMethod: true })
    indexExplicitRecords(obj.postChainReadbackEndpoints, idx, { requireExplicit2xx: false, requireMethod: true })
    for (const nestedKey of ['receipt', 'evidence', 'verification', 'compositeVerification']) {
      const nested = obj[nestedKey]
      if (nested && typeof nested === 'object') collectExplicitSources(nested, idx, seen)
    }
  }

  const resolvePositionalStepsReadbacks = (
    candidate: Record<string, unknown>,
    unresolvedIds: readonly string[],
    specs: ReadonlyArray<Record<string, unknown>>,
    owningSpec?: unknown,
  ): SubmittedPostChainReadbackEndpoint[] => {
    if (!unresolvedIds.length || !specs.length) return []
    const hops = Array.isArray(candidate.hops) ? candidate.hops as Array<Record<string, unknown>> : []
    if (!hops.length) return []
    const ti = candidate.terminalImpact as { terminalHopId?: unknown } | undefined
    const terminalHopId = typeof ti?.terminalHopId === 'string' ? ti.terminalHopId : undefined
    let terminalHopIdx = terminalHopId ? hops.findIndex(h => h?.hopId === terminalHopId) : hops.length - 1
    if (terminalHopIdx < 0) terminalHopIdx = hops.length - 1
    const terminalHop = hops[terminalHopIdx]
    const termTarget = terminalHop?.target && typeof terminalHop.target === 'object'
      ? extractMethodAndPath(terminalHop.target as Record<string, unknown>)
      : null
    if (!termTarget?.method || !termTarget.path) return []

    const postHopTargets = hops.slice(terminalHopIdx + 1)
      .map(h => (h?.target && typeof h.target === 'object' ? extractMethodAndPath(h.target as Record<string, unknown>) : null))
      .filter((mp): mp is { method: string; path: string } => Boolean(mp?.method && mp.path))

    for (const specObj of specs) {
      const steps = Array.isArray(specObj.steps) ? specObj.steps : null
      if (!steps?.length) continue
      const agentScript = specObj.agentScript && typeof specObj.agentScript === 'object'
        ? specObj.agentScript as Record<string, unknown>
        : null
      const scriptExIds = Array.isArray(agentScript?.exchangeIds)
        ? new Set(agentScript.exchangeIds.filter((x): x is string => typeof x === 'string'))
        : null
      const specComposite = specObj.compositeReceipt && typeof specObj.compositeReceipt === 'object'
        ? specObj.compositeReceipt as Record<string, unknown>
        : null
      const boundToReceipt = specObj === owningSpec
        || (typeof specComposite?.chainId === 'string' && specComposite.chainId === candidate.chainId)
        || Boolean(scriptExIds && unresolvedIds.some(id => scriptExIds.has(id)))
      if (!boundToReceipt) continue

      const eligibleIds = scriptExIds
        ? unresolvedIds.filter(id => scriptExIds.has(id))
        : unresolvedIds
      if (!eligibleIds.length) continue

      let termStepIdx = -1
      for (let i = 0; i < steps.length; i++) {
        const step = steps[i]
        if (!step || typeof step !== 'object') continue
        const rec = step as Record<string, unknown>
        if (!is2xxStatus(extractStatus(rec))) continue
        const mp = extractMethodAndPath(rec)
        if (!mp || mp.method !== termTarget.method) continue
        if (stepPathMatchesHop(mp.path, termTarget.path)) termStepIdx = i
      }
      if (termStepIdx < 0) continue

      const postTerminal2xx: Array<{ method: string; path: string }> = []
      for (let i = termStepIdx + 1; i < steps.length; i++) {
        const step = steps[i]
        if (!step || typeof step !== 'object') continue
        const rec = step as Record<string, unknown>
        // Never bind a step carrying an explicit exchange ID to a different unresolved ID.
        if (explicitIdOf(rec, true)) continue
        if (!is2xxStatus(extractStatus(rec))) continue
        const mp = extractMethodAndPath(rec)
        if (!mp?.method || !mp.path) continue
        const isPostHop = postHopTargets.some(pt => pt.method === mp.method && stepPathMatchesHop(mp.path, pt.path))
        if (isPostHop) continue
        postTerminal2xx.push(mp)
      }
      if (!postTerminal2xx.length) continue

      const outSteps: SubmittedPostChainReadbackEndpoint[] = []
      const count = Math.min(eligibleIds.length, postTerminal2xx.length)
      for (let k = 0; k < count; k++) {
        const mp = postTerminal2xx[k]!
        outSteps.push({
          exchangeId: eligibleIds[k]!,
          method: mp.method,
          pathAndQuery: mp.path,
        })
      }
      if (outSteps.length) return outSteps
    }
    return []
  }

  const readbackEndpointsOf = (
    candidate: Record<string, unknown>,
    findingId: string | undefined,
    raw: unknown,
    owningSpec?: unknown,
    linkedSpecId?: string,
  ): SubmittedPostChainReadbackEndpoint[] => {
    const ti = candidate.terminalImpact as {
      postChainReadbackExchangeIds?: unknown
      preChainControlExchangeIds?: unknown
    } | undefined
    const rawIds = Array.isArray(ti?.postChainReadbackExchangeIds) ? ti.postChainReadbackExchangeIds : []
    const citedIds = [...new Set(rawIds.filter((id): id is string => typeof id === 'string' && id.trim().length > 0))]
    if (!citedIds.length) return []

    const idx: ExplicitExchangeIndex = { resolvedById: new Map(), rejectedIds: new Set() }
    indexExplicitRecords(input.exchanges, idx, { requireExplicit2xx: false, requireMethod: false })
    const seenContainers = new Set<object>()
    collectExplicitSources(raw, idx, seenContainers)
    if (owningSpec && owningSpec !== raw) collectExplicitSources(owningSpec, idx, seenContainers)
    const linkedSpecRow = linkedSpecId ? replaySpecsById.get(linkedSpecId) : undefined
    if (linkedSpecRow) {
      collectExplicitSources(linkedSpecRow.spec, idx, seenContainers)
      if (linkedSpecRow.proofReceipt !== undefined && linkedSpecRow.proofReceipt !== null) {
        collectExplicitSources(linkedSpecRow.proofReceipt, idx, seenContainers)
      }
    }
    const findingSpecs = findingId ? (replaySpecsByFindingId.get(findingId) ?? []) : []
    for (const row of findingSpecs) {
      collectExplicitSources(row.spec, idx, seenContainers)
      if (row.proofReceipt !== undefined && row.proofReceipt !== null) {
        collectExplicitSources(row.proofReceipt, idx, seenContainers)
      }
    }
    if (findingId && findingEvidenceById.has(findingId)) {
      collectExplicitSources(findingEvidenceById.get(findingId), idx, seenContainers)
    }

    const endpoints: SubmittedPostChainReadbackEndpoint[] = []
    const hopExIds = new Set<string>()
    for (const hop of Array.isArray(candidate.hops) ? candidate.hops : []) {
      const h = hop as { exchangeIds?: unknown } | null
      if (!Array.isArray(h?.exchangeIds)) continue
      for (const id of h.exchangeIds) {
        if (typeof id === 'string') hopExIds.add(id)
      }
    }
    const preExIds = new Set(
      Array.isArray(ti?.preChainControlExchangeIds)
        ? ti.preChainControlExchangeIds.filter((id): id is string => typeof id === 'string')
        : [],
    )
    const unresolvedDistinctIds: string[] = []
    for (const id of citedIds) {
      if (idx.rejectedIds.has(id)) continue
      const direct = idx.resolvedById.get(id)
      if (direct) {
        endpoints.push(direct)
        continue
      }
      if (!hopExIds.has(id) && !preExIds.has(id)) {
        unresolvedDistinctIds.push(id)
      }
    }

    if (unresolvedDistinctIds.length > 0) {
      const candidateSpecs: Array<Record<string, unknown>> = []
      const seenSpecs = new Set<object>()
      const addSpec = (s: unknown): void => {
        if (s && typeof s === 'object' && !seenSpecs.has(s)) {
          seenSpecs.add(s)
          candidateSpecs.push(s as Record<string, unknown>)
        }
      }
      addSpec(linkedSpecRow?.spec)
      addSpec(owningSpec)
      addSpec(raw)
      for (const row of findingSpecs) addSpec(row.spec)
      endpoints.push(...resolvePositionalStepsReadbacks(candidate, unresolvedDistinctIds, candidateSpecs, linkedSpecRow?.spec ?? owningSpec ?? raw))
    }

    return endpoints
  }

  const candidateScore = (item: SubmittedCompositeProof): number => {
    const modeAConfirmed = item.confirmed && item.attackerProvenanceValid && item.replayMode === 'fresh_clean_replay'
    return (modeAConfirmed ? 8 : item.confirmed ? 4 : 0)
      + (item.verification ? 2 : 0)
      + (item.verification?.terminalEndpoint ? 1 : 0)
  }

  const mergeCitedReadbacks = (
    target: SubmittedCompositeProof,
    extra: readonly SubmittedPostChainReadbackEndpoint[] | undefined,
  ): SubmittedCompositeProof => {
    if (!extra?.length) return target
    const rawCited = (target.receipt?.terminalImpact as { postChainReadbackExchangeIds?: unknown } | undefined)?.postChainReadbackExchangeIds
    const citedSet = new Set(Array.isArray(rawCited) ? rawCited.filter((id): id is string => typeof id === 'string' && id.trim().length > 0) : [])
    if (!citedSet.size) return target
    const existing = target.postChainReadbackEndpoints ?? []
    const haveIds = new Set(existing.map(ep => ep.exchangeId))
    const added = extra.filter(ep => citedSet.has(ep.exchangeId) && !haveIds.has(ep.exchangeId))
    return added.length ? { ...target, postChainReadbackEndpoints: [...existing, ...added] } : target
  }

  // `secondary`: a distinct confirmed receipt preserved on a surviving finding (`evidence.secondaryCompositeReceipts[]`) —
  // only confirmed entries count, and they never overwrite an already-indexed (primary) receipt for the same chain.
  const inspectRecord = (
    findingId: string | undefined,
    raw: unknown,
    secondary = false,
    owningSpec?: unknown,
    fallbackReplaySpecId?: string,
  ): void => {
    if (findingId && skippedFindingIds.has(findingId)) return
    if (!raw || typeof raw !== 'object') return
    const obj = raw as Record<string, unknown>
    const candidate = (obj.compositeReceipt ?? obj.compositeProofReceipt ?? (secondary ? null : obj)) as Record<string, unknown> | null
    if (!candidate || typeof candidate !== 'object') return
    const linkedSpecId = typeof obj.replaySpecId === 'string' && obj.replaySpecId.trim()
      ? obj.replaySpecId.trim()
      : fallbackReplaySpecId
    const linkedSpecRow = linkedSpecId ? replaySpecsById.get(linkedSpecId) : undefined
    const specVerification = linkedSpecRow
      ? (((linkedSpecRow.proofReceipt as Record<string, unknown> | null)?.compositeVerification
        ?? (linkedSpecRow.spec as Record<string, unknown> | null)?.compositeVerification) as Partial<CompositeReceiptVerification> | undefined)
      : undefined
    const verification = (obj.compositeVerification ?? obj.verification ?? specVerification) as Partial<CompositeReceiptVerification> | undefined
    if (secondary && verification?.confirmed !== true) return
    if (
      typeof candidate.chainId === 'string'
      && typeof candidate.terminalVulnClass === 'string'
      && Array.isArray(candidate.hops)
      && candidate.hops.length >= 1
    ) {
      const replayMode = candidate.replayMode === 'one_shot_transcript' ? 'one_shot_transcript' : 'fresh_clean_replay'
      const postChainReadbackEndpoints = readbackEndpointsOf(candidate, findingId, raw, owningSpec ?? linkedSpecRow?.spec, linkedSpecId)
      const confirmed = verification ? Boolean(verification.confirmed) : false
      const attackerProvenanceValid = verification
        ? verification.failedStage !== 'attacker_provenance'
        : false
      const entry: SubmittedCompositeProof = {
        ...(findingId ? { findingId } : {}),
        chainId: candidate.chainId,
        terminalVulnClass: candidate.terminalVulnClass,
        hopCount: candidate.hops.length,
        replayMode,
        confirmed,
        attackerProvenanceValid,
        ...(verification?.modeBVerified !== undefined ? { modeBVerified: verification.modeBVerified } : {}),
        receipt: candidate as unknown as CompositeProofReceipt,
        ...(verification ? { verification: verification as CompositeReceiptVerification } : {}),
        ...(postChainReadbackEndpoints.length ? { postChainReadbackEndpoints } : {}),
      }
      const key = `${candidate.chainId}:${findingId ?? ''}`
      const existingIdx = indexByKey.get(key)
      if (existingIdx !== undefined) {
        if (!secondary && candidateScore(entry) > candidateScore(out[existingIdx]!)) {
          out[existingIdx] = mergeCitedReadbacks(entry, out[existingIdx]!.postChainReadbackEndpoints)
        } else if (entry.postChainReadbackEndpoints?.length) {
          out[existingIdx] = mergeCitedReadbacks(out[existingIdx]!, entry.postChainReadbackEndpoints)
        }
        return
      }
      indexByKey.set(key, out.length)
      out.push(entry)
    }
  }

  for (const row of input.replaySpecs) {
    const findingId = row.findingId ?? undefined
    if (findingId && skippedFindingIds.has(findingId)) continue
    inspectRecord(findingId, row.spec, false, row.spec, row.id)
    if (row.proofReceipt !== undefined && row.proofReceipt !== null) {
      inspectRecord(findingId, row.proofReceipt, false, row.spec, row.id)
    }
  }
  for (const finding of input.findings) {
    if (finding.id && skippedFindingIds.has(finding.id)) continue
    const evidence = (finding as unknown as { evidence?: unknown }).evidence
    inspectRecord(finding.id, evidence, false, undefined, finding.replaySpecId ?? undefined)
    const secondaries = evidence && typeof evidence === 'object' ? (evidence as { secondaryCompositeReceipts?: unknown }).secondaryCompositeReceipts : undefined
    for (const secondary of Array.isArray(secondaries) ? secondaries : []) inspectRecord(finding.id, secondary, true)
  }
  return out
}
