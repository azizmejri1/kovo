/**
 * Composite patch-retest hop stage and verdict: per-hop replay accounting, outcome classification and
 * chain-break detection, replayed-receipt id remapping, and the mapping from the composite verification
 * of the replayed receipt to a retest verdict.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  CompositeReceiptVerification,
  CompositeVerifyOptions,
  HopReceipt,
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostOobEvent,
  HostTranscriptEntry,
} from '../composite-receipt.ts'
import {
  TRANSPORT_ERR_RE,
  checkProducerEdge,
  collectEmitted,
  emptyHopSummary,
  errCodeOf,
  inspectRecordsForError,
  isSecurity4xx,
  isTransportOr5xx,
  type buildCompositeDag,
} from './patch-workflow-git.ts'
import { UNBUILDABLE_TERMINAL_REASON_RE, remapOracleInputIds } from './patch-workflow-persist.ts'
import {
  patchWorkflowHost,
  type CompositeBrokeCausalEdge,
  type CompositeHopReplayOutcome,
  type CompositeHopReplayResult,
  type CompositeHopReplaySummary,
  type CompositePatchReplayRunner,
  type CompositePatchRetestProof,
  type CompositePatchRetestVerdict,
  type HopArt,
} from './patch-workflow-types.ts'

export type CompositeDag = Extract<ReturnType<typeof buildCompositeDag>, { ok: true }>['dag']

/** Optional proof fields of a retest verdict (copied defensively by the finalizer). */
export interface RetestFinalizeOpts {
  topoOrder?: string[]
  hopResults?: CompositeHopReplaySummary[]
  exchangeIds?: string[]
  patchBrokeHopId?: string | null
  brokeCausalEdge?: CompositeBrokeCausalEdge | null
  brokeReason?: string | null
  benignPrefixHops?: string[]
  compositeVerification?: CompositeReceiptVerification
}

export interface RetestEmitters {
  emit: (
    verdict: CompositePatchRetestVerdict,
    summary: string,
    extra?: RetestFinalizeOpts,
  ) => CompositePatchRetestProof
  /** The single gate guarding EVERY transition to 'fixed' (pre-patch control + retest health). */
  emitFixedOrFailClosed: (summary: string, extra?: RetestFinalizeOpts) => CompositePatchRetestProof
}

/** Host transcript and per-hop accounting accumulated over one composite retest. */
export interface RetestTranscript {
  allEntries: HostTranscriptEntry[]
  allOob: HostOobEvent[]
  allTraces: HostBrowserTrace[]
  allPolls: HostAsyncPollRecord[]
  extraPreCtrl: string[]
  extraPostRb: string[]
  hopResults: CompositeHopReplaySummary[]
  priorHops: Record<string, CompositeHopReplaySummary>
  hopArtifacts: Map<string, HopArt>
  availCaps: Set<string>
  reboundValueDigests: Map<string, string>
}

export function createRetestTranscript(): RetestTranscript {
  return {
    allEntries: [],
    allOob: [],
    allTraces: [],
    allPolls: [],
    extraPreCtrl: [],
    extraPostRb: [],
    hopResults: [],
    priorHops: {},
    hopArtifacts: new Map<string, HopArt>(),
    availCaps: new Set<string>(),
    reboundValueDigests: new Map<string, string>(),
  }
}

/** Copy of the transcript so far, handed to runner stages (they never alias the accumulators). */
export function snapshotRetestTranscript(st: RetestTranscript) {
  return {
    entries: [...st.allEntries],
    oobEvents: [...st.allOob],
    browserTraces: [...st.allTraces],
    asyncPollRecords: [...st.allPolls],
  }
}

export interface RetestHopStageInput {
  runner: CompositePatchReplayRunner
  receipt: CompositeProofReceipt
  dag: CompositeDag
  hopIndex: number
  signal: AbortSignal | undefined
  signingKey: string | undefined
  st: RetestTranscript
  emitters: RetestEmitters
}

interface HopReplayRecords {
  entries: HostTranscriptEntry[]
  oob: HostOobEvent[]
  traces: HostBrowserTrace[]
  polls: HostAsyncPollRecord[]
  hopExIds: string[]
  hopOobIds: string[]
  hopTraceIds: string[]
}

interface HopOutcomeClass {
  outcome: CompositeHopReplayOutcome
  reason: string | undefined
  errorCode: string | undefined
  blockedWith4xx: boolean
}

/** Replays hop `hopIndex`; returns the final proof when the hop ends the retest, else null (continue). */
export async function runRetestHopStage(
  input: RetestHopStageInput,
): Promise<CompositePatchRetestProof | null> {
  const { runner, receipt, dag, hopIndex, signal, signingKey, st } = input
  const { emit } = input.emitters
  const hopId = dag.topoOrder[hopIndex]!,
    hop = dag.hopsById.get(hopId)!
  if (signal?.aborted)
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive: aborted during hop "${hopId}".`,
    )
  let rawResult: CompositeHopReplayResult
  try {
    rawResult = await runner.replayHop({
      receipt,
      hop,
      hopIndex,
      topoOrder: dag.topoOrder,
      incomingEdges: (dag.incomingByHop.get(hopId) ?? []).map(x => x.edge),
      outgoingEdges: (dag.outgoingByHop.get(hopId) ?? []).map(x => x.edge),
      availableCapabilities: [...st.availCaps],
      priorHopResults: { ...st.priorHops },
      transcriptSoFar: snapshotRetestTranscript(st),
      signal,
    })
  } catch (err) {
    const code = errCodeOf(err),
      msg = err instanceof Error ? err.message : String(err)
    st.hopResults.push(emptyHopSummary(hopId, hop.surface, 'transport_error', msg, code))
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive at hop "${hopId}"${code ? ` (${code})` : ''}: ${msg}`,
    )
  }

  const rec = absorbHopReplayRecords(st, hop, rawResult)
  const emittedCaps = [...collectEmitted(rec.entries, rec.oob, rec.traces, rec.polls).caps]
  const consumedCaps = [
    ...new Set(
      rec.entries.flatMap(e => [
        ...(e.consumedCapabilities ?? []),
        ...(e.cryptoAttestations ?? []).map(a => a.derivedFromCapabilityId),
      ]),
    ),
  ]
  const recErr = inspectRecordsForError(
    {
      entries: rec.entries,
      oobEvents: rec.oob,
      browserTraces: rec.traces,
      asyncPollRecords: rec.polls,
    },
    signingKey,
  )
  const cls = classifyHopReplayOutcome(hopId, rawResult, rec, emittedCaps, recErr)
  const { summaryRec, art } = recordHopSummary(
    st,
    hop,
    rawResult,
    rec,
    cls,
    emittedCaps,
    consumedCaps,
  )

  if (
    cls.outcome === 'transport_error' ||
    cls.outcome === 'auth_setup_failed' ||
    cls.outcome === 'inconclusive'
  )
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive at hop "${hopId}": ${cls.reason ?? cls.outcome}`,
    )
  if (cls.outcome === 'precondition_changed')
    return emit(
      'precondition_changed',
      `Composite patch retest precondition changed at hop "${hopId}": ${cls.reason ?? 'target route/schema drifted'}`,
    )
  const broke = resolveHopChainBreak(input, hop, cls, summaryRec, art)
  if (broke) return broke
  for (const cap of emittedCaps) st.availCaps.add(cap)
  return null
}

/** Appends the hop's records to the run transcript and resolves the hop's own artifact ids. */
function absorbHopReplayRecords(
  st: RetestTranscript,
  hop: HopReceipt,
  rawResult: CompositeHopReplayResult,
): HopReplayRecords {
  const entries = [...(rawResult.entries ?? [])],
    oob = [...(rawResult.oobEvents ?? [])],
    traces = [...(rawResult.browserTraces ?? [])],
    polls = [...(rawResult.asyncPollRecords ?? [])]
  st.allEntries.push(...entries)
  st.allOob.push(...oob)
  st.allTraces.push(...traces)
  st.allPolls.push(...polls)
  if (rawResult.preChainControlExchangeIds)
    st.extraPreCtrl.push(...rawResult.preChainControlExchangeIds)
  if (rawResult.postChainReadbackExchangeIds)
    st.extraPostRb.push(...rawResult.postChainReadbackExchangeIds)
  if (rawResult.reboundValueDigests) {
    for (const [ek, d] of Object.entries(rawResult.reboundValueDigests))
      st.reboundValueDigests.set(ek, d.toLowerCase())
  }

  const eSet = new Set(entries.map(e => e.exchangeId)),
    oSet = new Set(oob.map(o => o.id)),
    tSet = new Set(traces.map(t => t.id))
  const hopExIds = rawResult.replayedExchangeIds
    ? [...rawResult.replayedExchangeIds]
    : hop.exchangeIds.length && hop.exchangeIds.every(id => eSet.has(id))
      ? [...hop.exchangeIds]
      : entries.filter(e => e.replayAttempt !== 'ablation_control').map(e => e.exchangeId)
  const hopOobIds = rawResult.replayedOobEventIds
    ? [...rawResult.replayedOobEventIds]
    : hop.oobEventIds.length && hop.oobEventIds.every(id => oSet.has(id))
      ? [...hop.oobEventIds]
      : oob.map(o => o.id)
  const hopTraceIds = rawResult.replayedBrowserTraceIds
    ? [...rawResult.replayedBrowserTraceIds]
    : hop.browserTraceIds.length && hop.browserTraceIds.every(id => tSet.has(id))
      ? [...hop.browserTraceIds]
      : traces.map(t => t.id)
  return { entries, oob, traces, polls, hopExIds, hopOobIds, hopTraceIds }
}

/** Fail-closed classification of one replayed hop (transport/auth/drift before any "blocked"). */
function classifyHopReplayOutcome(
  hopId: string,
  rawResult: CompositeHopReplayResult,
  rec: HopReplayRecords,
  emittedCaps: readonly string[],
  recErr: ReturnType<typeof inspectRecordsForError>,
): HopOutcomeClass {
  const { entries, oob, traces, polls } = rec
  let outcome: CompositeHopReplayOutcome = 'succeeded',
    reason = rawResult.reason,
    errorCode = rawResult.errorCode,
    blockedWith4xx = false
  if (
    rawResult.outcome === 'transport_error' ||
    rawResult.outcome === 'auth_setup_failed' ||
    rawResult.outcome === 'inconclusive'
  ) {
    outcome = rawResult.outcome
    reason ??= `Hop "${hopId}" encountered ${outcome}.`
    errorCode ??= outcome.toUpperCase()
  } else if (rawResult.httpStatus !== undefined && isTransportOr5xx(rawResult.httpStatus)) {
    outcome = 'transport_error'
    reason ??= `Hop "${hopId}" returned HTTP ${rawResult.httpStatus ?? 'error'}.`
    errorCode ??= rawResult.httpStatus ? `HTTP_${rawResult.httpStatus}` : 'TRANSPORT_ERROR'
  } else if (rawResult.errorCode && TRANSPORT_ERR_RE.test(rawResult.errorCode)) {
    outcome = rawResult.errorCode === 'AUTH_SETUP_FAILED' ? 'auth_setup_failed' : 'transport_error'
    reason ??= `Hop "${hopId}" failed with ${rawResult.errorCode}.`
  } else if (recErr.failed) {
    outcome = 'transport_error'
    reason = recErr.reason
    errorCode = recErr.errorCode
  } else if (rawResult.outcome === 'precondition_changed') {
    outcome = 'precondition_changed'
    reason ??= `Target route or schema changed before/during hop "${hopId}".`
    errorCode ??= 'PRECONDITION_CHANGED'
  } else {
    const probes = entries.filter(
      e => e.step.arm === 'probe' && e.replayAttempt !== 'ablation_control',
    )
    const authSessionDrifted = probes.some(
      e => e.step.status === 401 && Boolean(e.actorPersona && e.actorPersona.trim()),
    )
    if (authSessionDrifted) {
      outcome = 'auth_setup_failed'
      errorCode = 'SESSION_DRIFTED'
      reason ??= `Authenticated probe hop "${hopId}" returned HTTP 401 (session drifted; failing closed).`
    } else {
      const probe4xx = probes.length > 0 && probes.every(e => isSecurity4xx(e.step.status))
      const hasEffect =
        emittedCaps.length > 0 ||
        oob.some(o => o.delivered) ||
        traces.some(t => (t.sinks?.length ?? 0) > 0 || (t.emittedCapabilities?.length ?? 0) > 0) ||
        polls.some(p => p.converged)
      if (rawResult.outcome === 'blocked' || (probe4xx && !hasEffect)) {
        outcome = 'blocked'
        blockedWith4xx = probe4xx || isSecurity4xx(rawResult.httpStatus)
        const stList = probes
          .map(e => e.step.status)
          .filter((s): s is number => typeof s === 'number')
          .join(', ')
        reason ??= `Hop "${hopId}" blocked by patched target${stList ? ` (HTTP ${stList})` : ''}.`
      }
    }
  }
  return { outcome, reason, errorCode, blockedWith4xx }
}

/** Records the hop's summary (results + prior-hop index) and its replay artifact. */
function recordHopSummary(
  st: RetestTranscript,
  hop: HopReceipt,
  rawResult: CompositeHopReplayResult,
  rec: HopReplayRecords,
  cls: HopOutcomeClass,
  emittedCaps: string[],
  consumedCaps: string[],
): { summaryRec: CompositeHopReplaySummary; art: HopArt } {
  const { entries, hopExIds, hopOobIds, hopTraceIds } = rec
  const httpStatuses = entries
    .map(e => e.step.status)
    .filter((s): s is number => typeof s === 'number' && Number.isFinite(s))
  if (
    !httpStatuses.length &&
    typeof rawResult.httpStatus === 'number' &&
    Number.isFinite(rawResult.httpStatus)
  )
    httpStatuses.push(rawResult.httpStatus)
  const summaryRec: CompositeHopReplaySummary = {
    hopId: hop.hopId,
    surface: hop.surface,
    outcome: cls.outcome,
    httpStatuses,
    exchangeIds: hopExIds,
    oobEventIds: hopOobIds,
    browserTraceIds: hopTraceIds,
    emittedCapabilities: emittedCaps,
    consumedCapabilities: consumedCaps,
    ...(cls.reason ? { reason: cls.reason } : {}),
    ...(cls.errorCode ? { errorCode: cls.errorCode } : {}),
  }
  st.hopResults.push(summaryRec)
  st.priorHops[hop.hopId] = summaryRec
  const art: HopArt = {
    exchangeIds: hopExIds,
    oobEventIds: hopOobIds,
    browserTraceIds: hopTraceIds,
    entries,
    oobEvents: rec.oob,
    browserTraces: rec.traces,
    asyncPollRecords: rec.polls,
    ablationByEdge: rawResult.replayedAblationExchangeIds
      ? { ...rawResult.replayedAblationExchangeIds }
      : {},
    pollByEdge: rawResult.replayedPollRecordIds ? { ...rawResult.replayedPollRecordIds } : {},
  }
  st.hopArtifacts.set(hop.hopId, art)
  return { summaryRec, art }
}

/** A blocked hop or a producer edge the hop no longer satisfies breaks the chain ('fixed' gate). */
function resolveHopChainBreak(
  input: RetestHopStageInput,
  hop: HopReceipt,
  cls: HopOutcomeClass,
  summaryRec: CompositeHopReplaySummary,
  art: HopArt,
): CompositePatchRetestProof | null {
  const { dag, hopIndex, st } = input
  const { emitFixedOrFailClosed } = input.emitters
  const hopId = dag.topoOrder[hopIndex]!
  const skipRest = () => {
    for (let j = hopIndex + 1; j < dag.topoOrder.length; j += 1) {
      const rid = dag.topoOrder[j]!
      st.hopResults.push(
        emptyHopSummary(
          rid,
          dag.hopsById.get(rid)!.surface,
          'skipped_after_break',
          `Skipped because predecessor hop "${hopId}" broke the chain.`,
        ),
      )
    }
  }
  const benignPrefix = dag.topoOrder
    .slice(0, hopIndex)
    .filter(id => st.priorHops[id]?.outcome === 'succeeded')
  const pNote = benignPrefix.length
    ? ` (benign prefix succeeded: ${benignPrefix.join(' -> ')})`
    : ''

  if (cls.outcome === 'blocked') {
    skipRest()
    const inc = dag.incomingByHop.get(hopId) ?? [],
      outg = dag.outgoingByHop.get(hopId) ?? []
    const ch = cls.blockedWith4xx ? (inc[0] ?? outg[0]) : (outg[0] ?? inc[0])
    const brokeReason = cls.reason ?? `Hop "${hopId}" was blocked by the patched target.`
    return emitFixedOrFailClosed(
      `Fixed: multi-hop chain broke cleanly at "${hopId}"${pNote}: ${brokeReason}`,
      {
        patchBrokeHopId: hopId,
        brokeCausalEdge: ch
          ? {
              edgeIndex: ch.edgeIndex,
              kind: ch.edge.kind,
              fromHopId: ch.edge.fromHopId,
              toHopId: ch.edge.toHopId,
            }
          : null,
        brokeReason,
        benignPrefixHops: benignPrefix,
      },
    )
  }
  for (const oe of dag.outgoingByHop.get(hopId) ?? []) {
    const check = checkProducerEdge(oe.edge, hop, art, st.reboundValueDigests)
    if (!check.ok) {
      summaryRec.outcome = 'blocked'
      summaryRec.reason = check.reason
      skipRest()
      return emitFixedOrFailClosed(
        `Fixed: multi-hop chain broke cleanly at "${hopId}"${pNote}: ${check.reason}`,
        {
          patchBrokeHopId: hopId,
          brokeCausalEdge: {
            edgeIndex: oe.edgeIndex,
            kind: oe.edge.kind,
            fromHopId: oe.edge.fromHopId,
            toHopId: oe.edge.toHopId,
          },
          brokeReason: check.reason,
          benignPrefixHops: benignPrefix,
        },
      )
    }
  }
  return null
}

interface ReplayIdRemaps {
  exById: Map<string, HostTranscriptEntry>
  pollById: Map<string, HostAsyncPollRecord>
  exMap: Map<string, string>
  remapEx: (id: string) => string
  remapOob: (id: string) => string
  remapTr: (id: string) => string
}

/** Rewrites the receipt's hops/edges/terminal impact onto the freshly replayed artifact ids. */
export function buildReplayedCompositeReceipt(
  receipt: CompositeProofReceipt,
  st: RetestTranscript,
): CompositeProofReceipt {
  const exById = new Map(st.allEntries.map(e => [e.exchangeId, e])),
    oobById = new Map(st.allOob.map(o => [o.id, o])),
    trById = new Map(st.allTraces.map(t => [t.id, t])),
    pollById = new Map(st.allPolls.map(p => [p.id, p]))
  const exMap = new Map<string, string>(),
    oobMap = new Map<string, string>(),
    trMap = new Map<string, string>()
  const replayedHops = receipt.hops.map(h => {
    const a = st.hopArtifacts.get(h.hopId)
    if (!a) return h
    if (h.exchangeIds.length === a.exchangeIds.length)
      h.exchangeIds.forEach((id, i) => exMap.set(id, a.exchangeIds[i]!))
    if (h.oobEventIds.length === a.oobEventIds.length)
      h.oobEventIds.forEach((id, i) => oobMap.set(id, a.oobEventIds[i]!))
    if (h.browserTraceIds.length === a.browserTraceIds.length)
      h.browserTraceIds.forEach((id, i) => trMap.set(id, a.browserTraceIds[i]!))
    return {
      ...h,
      exchangeIds: a.exchangeIds,
      oobEventIds: a.oobEventIds,
      browserTraceIds: a.browserTraceIds,
    }
  })
  const ti = receipt.terminalImpact
  if (st.extraPreCtrl.length === ti.preChainControlExchangeIds.length) {
    ti.preChainControlExchangeIds.forEach((id, i) => {
      if (!exMap.has(id)) exMap.set(id, st.extraPreCtrl[i]!)
    })
  }
  if (st.extraPostRb.length === ti.postChainReadbackExchangeIds.length) {
    ti.postChainReadbackExchangeIds.forEach((id, i) => {
      if (!exMap.has(id)) exMap.set(id, st.extraPostRb[i]!)
    })
  }
  const maps: ReplayIdRemaps = {
    exById,
    pollById,
    exMap,
    remapEx: id => (exById.has(id) ? id : (exMap.get(id) ?? id)),
    remapOob: id => (oobById.has(id) ? id : (oobMap.get(id) ?? id)),
    remapTr: id => (trById.has(id) ? id : (trMap.get(id) ?? id)),
  }
  const { remapEx, remapOob, remapTr } = maps
  return {
    ...receipt,
    hops: replayedHops,
    causalEdges: remapReplayedCausalEdges(receipt, st, maps),
    replayMode: 'fresh_clean_replay',
    terminalImpact: {
      ...ti,
      modeAFailureExchangeId: undefined,
      ...(ti.terminalExchangeId ? { terminalExchangeId: remapEx(ti.terminalExchangeId) } : {}),
      ...(ti.oracleInput
        ? { oracleInput: remapOracleInputIds(ti.oracleInput, remapEx) as Record<string, unknown> }
        : {}),
      preChainControlExchangeIds: st.extraPreCtrl.length
        ? [...new Set(st.extraPreCtrl)]
        : ti.preChainControlExchangeIds.map(remapEx).filter(id => exById.has(id)),
      postChainReadbackExchangeIds: st.extraPostRb.length
        ? [...new Set(st.extraPostRb)]
        : ti.postChainReadbackExchangeIds.map(remapEx).filter(id => exById.has(id)),
      ...(ti.proofReceipt
        ? {
            proofReceipt: {
              ...ti.proofReceipt,
              exchangeIds: ti.proofReceipt.exchangeIds.map(remapEx),
              oobEventIds: ti.proofReceipt.oobEventIds.map(remapOob),
              browserTraceIds: ti.proofReceipt.browserTraceIds.map(remapTr),
            },
          }
        : {}),
    },
  }
}

function remapReplayedCausalEdges(
  receipt: CompositeProofReceipt,
  st: RetestTranscript,
  maps: ReplayIdRemaps,
): CausalEdgeBinding[] {
  const { exById, pollById, exMap, remapEx, remapOob, remapTr } = maps
  return receipt.causalEdges.map(edge => {
    const k = `${edge.fromHopId}->${edge.toHopId}`,
      tk = `${k}:${edge.kind}`,
      toArt = st.hopArtifacts.get(edge.toHopId)
    if (edge.kind === 'value_binding') {
      const src = edge.sourceExchangeId
        ? exById.has(edge.sourceExchangeId)
          ? edge.sourceExchangeId
          : exMap.get(edge.sourceExchangeId)
        : undefined
      const tgt = edge.targetExchangeId
        ? exById.has(edge.targetExchangeId)
          ? edge.targetExchangeId
          : exMap.get(edge.targetExchangeId)
        : undefined
      const freshDigest = st.reboundValueDigests.get(tk)
      return {
        ...edge,
        ...(edge.valueDigest && freshDigest ? { valueDigest: freshDigest } : {}),
        sourceExchangeId: src,
        targetExchangeId: tgt,
      }
    }
    if (edge.kind === 'state_transition_binding') {
      const exp = toArt?.ablationByEdge[tk] ?? toArt?.ablationByEdge[k],
        inf = (toArt?.entries ?? [])
          .filter(e => e.replayAttempt === 'ablation_control')
          .map(e => e.exchangeId)
      return {
        ...edge,
        ablationExchangeIds: exp?.length
          ? [...exp]
          : edge.ablationExchangeIds.every(id => exById.has(id))
            ? [...edge.ablationExchangeIds]
            : inf.length
              ? inf
              : edge.ablationExchangeIds.map(remapEx),
      }
    }
    if (edge.kind === 'async_pivot_binding') {
      const pollRecordId =
        toArt?.pollByEdge[tk] ??
        toArt?.pollByEdge[k] ??
        (edge.pollRecordId
          ? pollById.has(edge.pollRecordId)
            ? edge.pollRecordId
            : (toArt?.asyncPollRecords[0]?.id ?? edge.pollRecordId)
          : undefined)
      return {
        ...edge,
        ...(edge.oobEventId ? { oobEventId: remapOob(edge.oobEventId) } : {}),
        ...(edge.browserTraceId ? { browserTraceId: remapTr(edge.browserTraceId) } : {}),
        ...(pollRecordId ? { pollRecordId } : {}),
      }
    }
    return edge
  })
}

/** Verifies the replayed receipt against the fresh transcript (verified edges capped to the receipt's). */
export function runReplayedCompositeReceiptCheck(
  replayedReceipt: CompositeProofReceipt,
  st: RetestTranscript,
  verifyOptions: CompositeVerifyOptions | undefined,
): CompositeReceiptVerification {
  const rawVerification = patchWorkflowHost().verifyCompositeReceipt(
    replayedReceipt,
    {
      entries: st.allEntries,
      oobEvents: st.allOob,
      browserTraces: st.allTraces,
      asyncPollRecords: st.allPolls,
    },
    verifyOptions,
  )
  return rawVerification.confirmed &&
    replayedReceipt.causalEdges.length > 0 &&
    rawVerification.verifiedEdges.length > replayedReceipt.causalEdges.length
    ? {
        ...rawVerification,
        verifiedEdges: rawVerification.verifiedEdges.slice(0, replayedReceipt.causalEdges.length),
      }
    : rawVerification
}

/** Maps the replayed receipt's composite verification to the retest verdict. */
export function verdictFromReplayVerification(params: {
  receipt: CompositeProofReceipt
  replayedReceipt: CompositeProofReceipt
  verification: CompositeReceiptVerification
  dag: CompositeDag
  st: RetestTranscript
  usesBrokerRunner: boolean
  emitters: RetestEmitters
}): CompositePatchRetestProof {
  const { receipt, verification, dag, st } = params
  const { emit, emitFixedOrFailClosed } = params.emitters
  if (verification.confirmed)
    return emit(
      'still_vulnerable',
      `Still vulnerable: full ${receipt.hops.length}-hop DAG confirmed against patched target (${verification.reason}).`,
      { compositeVerification: verification },
    )
  if (
    verification.failedStage === 'schema' ||
    verification.failedStage === 'dag_topology' ||
    verification.failedStage === 'transcript_integrity' ||
    verification.failedStage === 'attacker_provenance' ||
    verification.failedStage === 'replay_mode'
  ) {
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive (${verification.failedStage}): ${verification.reason}`,
      { compositeVerification: verification },
    )
  }
  if (verification.failedStage === 'edge_binding') return verdictFromEdgeBindingFailure(params)
  if (UNBUILDABLE_TERMINAL_REASON_RE.test(verification.reason)) {
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive (terminal_impact evidence unavailable): ${verification.reason}`,
      { compositeVerification: verification },
    )
  }
  const termId = receipt.terminalImpact.terminalHopId,
    termIdx = dag.topoOrder.indexOf(termId)
  const bp =
    termIdx > 0
      ? dag.topoOrder.slice(0, termIdx).filter(id => st.priorHops[id]?.outcome === 'succeeded')
      : []
  return emitFixedOrFailClosed(
    `Fixed: terminal impact neutralized at "${termId}"${bp.length ? ` (benign prefix succeeded: ${bp.join(' -> ')})` : ''}: ${verification.reason}`,
    {
      patchBrokeHopId: termId,
      brokeCausalEdge: null,
      brokeReason: verification.reason,
      benignPrefixHops: bp,
      compositeVerification: verification,
    },
  )
}

function verdictFromEdgeBindingFailure(
  params: Parameters<typeof verdictFromReplayVerification>[0],
): CompositePatchRetestProof {
  const { replayedReceipt, verification, dag, st, usesBrokerRunner } = params
  const { emit, emitFixedOrFailClosed } = params.emitters
  const fe = verification.verifiedEdges.find(e => !e.verified)
  if (!fe)
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive (edge_binding): ${verification.reason}`,
      { compositeVerification: verification },
    )
  // R4-H-9: Do NOT blindly map edge_binding failures caused by replay/harness re-binding gaps or
  // unhealthy ablation controls to 'fixed'. Fail closed as inconclusive.
  const ablationUnhealthy = fe.kind === 'state_transition_binding' && /ablation/i.test(fe.reason)
  const rebindGap =
    fe.kind === 'value_binding' &&
    usesBrokerRunner &&
    st.priorHops[fe.fromHopId]?.outcome === 'succeeded' &&
    st.priorHops[fe.toHopId]?.outcome === 'succeeded'
  if (ablationUnhealthy || rebindGap) {
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive (edge_binding ${fe.fromHopId} -> ${fe.toHopId}): ${fe.reason}`,
      { compositeVerification: verification },
    )
  }
  const eObj = replayedReceipt.causalEdges[fe.edgeIndex],
    fArt = st.hopArtifacts.get(fe.fromHopId),
    fHop = dag.hopsById.get(fe.fromHopId)
  const brokeHopId = (
    eObj && fArt && fHop ? checkProducerEdge(eObj, fHop, fArt, st.reboundValueDigests).ok : true
  )
    ? fe.toHopId
    : fe.fromHopId
  const idx = dag.topoOrder.indexOf(brokeHopId),
    bp =
      idx > 0
        ? dag.topoOrder.slice(0, idx).filter(id => st.priorHops[id]?.outcome === 'succeeded')
        : []
  return emitFixedOrFailClosed(
    `Fixed: causal edge ${fe.fromHopId} -> ${fe.toHopId} (${fe.kind}) broke at "${brokeHopId}"${bp.length ? ` (benign prefix succeeded: ${bp.join(' -> ')})` : ''}: ${fe.reason}`,
    {
      patchBrokeHopId: brokeHopId,
      brokeCausalEdge: {
        edgeIndex: fe.edgeIndex,
        kind: fe.kind,
        fromHopId: fe.fromHopId,
        toHopId: fe.toHopId,
      },
      brokeReason: fe.reason,
      benignPrefixHops: bp,
      compositeVerification: verification,
    },
  )
}
