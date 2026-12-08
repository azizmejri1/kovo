/**
 * Dynamic multi-hop composite chain patch-retest: broker replay runner assembly, terminal readback, and
 * the retest orchestration (pre-chain setup -> hop replay in DAG order -> readback -> verdict).
 *
 * Split from `patch-workflow.ts` (Council 15); public symbols are re-exported unchanged by the facade.
 */
import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult } from '../boundary/transport/broker.ts'
import type {
  CompositeProofReceipt,
  CompositeVerifyOptions,
  HostTranscriptEntry,
} from '../composite-receipt.ts'
import { redact } from '../redact.ts'
import { withConfinedPolicyJudgeRepoLoader } from '../verify/policy-loader.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../verify/replay/composite-grant-helpers.ts'
import {
  buildReplayedCompositeReceipt,
  createRetestTranscript,
  runReplayedCompositeReceiptCheck,
  runRetestHopStage,
  snapshotRetestTranscript,
  verdictFromReplayVerification,
  type CompositeDag,
  type RetestEmitters,
  type RetestFinalizeOpts,
  type RetestTranscript,
} from './patch-workflow-composite-hops.ts'
import {
  findReplaySpecStepBody,
  normalizeReplayHttpMethod,
  rebuildStoredReplayHeaders,
} from './patch-workflow-context.ts'
import { replayBrokerCompositeHop } from './patch-workflow-generate.ts'
import {
  buildCompositeDag,
  computeCompositeRetestProofDigest,
  errCodeOf,
  hasValidCompositeProofDigest,
  inspectRecordsForError,
  is2xx,
  isTransportOr5xx,
} from './patch-workflow-git.ts'
import {
  checkCompositeRetestHealth,
  persistCompositeRetestMetadata,
} from './patch-workflow-persist.ts'
import {
  createBrokerReplayRunnerState,
  prepareBrokerCompositePreconditions,
  type BrokerReplayRunnerState,
} from './patch-workflow-replay-state.ts'
import {
  compositeProofReceiptSchema,
  detectHttpPreconditionDrift,
  hasVaultScrubbedToken,
  type BrokerCompositeReplayContext,
  type CompositePatchReplayRunner,
  type CompositePatchRetestProof,
  type CompositePatchRetestVerdict,
  type CompositePreconditionSetupResult,
  type RetestCompositeChainParams,
} from './patch-workflow-types.ts'

async function readbackBrokerCompositeTerminalState(
  s: BrokerReplayRunnerState,
  {
    receipt,
    signal,
  }: Parameters<NonNullable<CompositePatchReplayRunner['readbackTerminalState']>>[0],
): Promise<Awaited<ReturnType<NonNullable<CompositePatchReplayRunner['readbackTerminalState']>>>> {
  const {
    ctx,
    defaultAttackerPersona,
    lookupOriginalExchange,
    lookupFact,
    recordReplayedExchange,
    buildSignedEntry,
  } = s
  const entries: HostTranscriptEntry[] = []
  const postRbIds: string[] = []
  for (const rbId of receipt.terminalImpact.postChainReadbackExchangeIds) {
    const rbFact = lookupFact(rbId)
    const orig = lookupOriginalExchange(rbId)
    if (!rbFact && !orig) continue
    const persona = rbFact?.actor ?? orig?.personaHandle ?? defaultAttackerPersona
    const rbMethod = normalizeReplayHttpMethod(rbFact?.method ?? orig!.method)
    const rbPath = rbFact?.pathAndQuery ?? orig!.pathAndQuery
    const { headers: rbHeaders, redactedHeaders } = rebuildStoredReplayHeaders({
      rawHeaders: rbFact?.requestHeaders ?? orig?.reqHeaders,
      personaHandle: persona,
      grant: ctx.grant,
    })
    if (redactedHeaders.length > 0 || hasVaultScrubbedToken(rbPath)) {
      return {
        status: 'inconclusive',
        errorCode: 'REDACTED_READBACK_UNAVAILABLE',
        reason: `Terminal readback exchange "${rbId}" contains redacted request material unavailable in host factLog.`,
      }
    }
    const rbBody =
      rbFact?.rawRequestBody ?? findReplaySpecStepBody(ctx.replaySpec, rbMethod, rbPath)
    let res: BrokerExchangeResult
    try {
      res = await ctx.broker.executeHttp(
        {
          origin: rbFact?.origin ?? orig!.origin,
          method: rbMethod,
          pathAndQuery: rbPath,
          ...(persona ? { persona } : {}),
          ...(rbHeaders ? { headers: rbHeaders } : {}),
          ...(rbBody !== undefined && rbBody !== null ? { body: rbBody } : {}),
          followRedirects: false,
          sessionGroupRole: 'control',
          ...(ctx.runId ? { runId: ctx.runId } : {}),
          ...(ctx.assignmentId ? { assignmentId: ctx.assignmentId } : {}),
        },
        ctx.grant,
        signal ?? AbortSignal.timeout(30_000),
      )
    } catch (err) {
      return {
        status: 'transport_error',
        errorCode: errCodeOf(err) ?? 'TRANSPORT_ERROR',
        reason: `Terminal readback failed: ${err instanceof Error ? err.message : String(err)}`,
      }
    }
    if (isTransportOr5xx(res.status)) {
      return {
        status: 'transport_error',
        httpStatus: res.status,
        errorCode: `HTTP_${res.status}`,
        reason: `Terminal readback returned HTTP ${res.status}`,
      }
    }
    if (res.status === 401 && persona) {
      return {
        status: 'inconclusive',
        httpStatus: res.status,
        errorCode: 'SESSION_DRIFTED',
        reason: `Authenticated terminal readback returned HTTP 401 (session drifted).`,
      }
    }
    const origStatus = rbFact?.status ?? orig?.status ?? null
    if (is2xx(origStatus)) {
      const drift = detectHttpPreconditionDrift({
        status: res.status,
        body: res.body,
        isTerminalHop: false,
        hopIndex: 0,
        originalStatus: origStatus,
      })
      if (drift)
        return {
          status: 'precondition_changed',
          httpStatus: res.status,
          errorCode: 'PRECONDITION_CHANGED',
          reason: `Terminal readback: ${drift}`,
        }
    }
    const newId = recordReplayedExchange(res, 'readback')
    postRbIds.push(newId)
    entries.push(
      buildSignedEntry({
        exchangeId: newId,
        res,
        arm: 'control',
        evidenceRole: 'post_chain_readback',
        personaHandle: persona,
        ...(rbBody ? { requestBody: rbBody } : {}),
      }),
    )
  }
  return {
    status: 'ok',
    ...(entries.length ? { entries } : {}),
    ...(postRbIds.length ? { postChainReadbackExchangeIds: postRbIds } : {}),
  }
}

function createBrokerCompositePatchReplayRunner(
  ctx: BrokerCompositeReplayContext,
  signingKey: string,
  nowFn: () => number,
): CompositePatchReplayRunner {
  const state = createBrokerReplayRunnerState(ctx, signingKey, nowFn)
  return {
    preparePreconditions: setup => prepareBrokerCompositePreconditions(state, setup),
    replayHop: hopCtx => replayBrokerCompositeHop(state, hopCtx),
    readbackTerminalState: readback => readbackBrokerCompositeTerminalState(state, readback),
  }
}

type RetestEmit = RetestEmitters['emit']

/** Builds the content-addressed retest proof (redacted reasons/summary) and persists its metadata. */
function createRetestFinalizer(
  params: RetestCompositeChainParams,
  retestId: string,
  nowFn: () => number,
) {
  const testedAt = () => new Date(nowFn()).toISOString()
  return (
    chainId: string,
    terminalVulnClass: string,
    terminalHopId: string,
    verdict: CompositePatchRetestVerdict,
    summary: string,
    opts: RetestFinalizeOpts = {},
  ): CompositePatchRetestProof => {
    const isFixed = verdict === 'fixed'
    const base: Omit<CompositePatchRetestProof, 'proofSha256'> = {
      schemaVersion: 1,
      retestId,
      chainId,
      terminalVulnClass,
      terminalHopId,
      verdict,
      patchClosed: isFixed,
      patchBrokeHopId: isFixed ? (opts.patchBrokeHopId ?? null) : null,
      brokeCausalEdge: isFixed ? (opts.brokeCausalEdge ?? null) : null,
      brokeReason: isFixed && opts.brokeReason ? redact(opts.brokeReason, params.secrets) : null,
      benignPrefixHops: isFixed ? [...(opts.benignPrefixHops ?? [])] : [],
      topoOrder: [...(opts.topoOrder ?? [])],
      hopResults: (opts.hopResults ?? []).map(hr => ({
        ...hr,
        ...(hr.reason !== undefined ? { reason: redact(hr.reason, params.secrets) } : {}),
      })),
      exchangeIds: [...new Set(opts.exchangeIds ?? [])],
      summary: redact(summary, params.secrets),
      ...(opts.compositeVerification ? { compositeVerification: opts.compositeVerification } : {}),
      ...(params.targetRevision ? { targetRevision: params.targetRevision } : {}),
      ...(params.patchId ? { patchId: params.patchId } : {}),
      testedAt: testedAt(),
    }
    const proof: CompositePatchRetestProof = {
      ...base,
      proofSha256: computeCompositeRetestProofDigest(base),
    }
    persistCompositeRetestMetadata(params.brokerContext, proof, params.secrets)
    return proof
  }
}

function createRetestEmitters(args: {
  finalize: ReturnType<typeof createRetestFinalizer>
  receipt: CompositeProofReceipt
  dag: CompositeDag
  st: RetestTranscript
  prePatchControlRun: boolean | undefined
  requireUnpatchedControl: boolean
  hasVerifiedPrePatchControl: boolean
}): RetestEmitters {
  const { finalize, receipt, dag, st } = args
  const emit: RetestEmit = (verdict, summary, extra = {}) =>
    finalize(
      receipt.chainId,
      receipt.terminalVulnClass,
      receipt.terminalImpact.terminalHopId,
      verdict,
      summary,
      {
        topoOrder: dag.topoOrder,
        hopResults: st.hopResults,
        exchangeIds: st.allEntries.map(e => e.exchangeId),
        ...extra,
      },
    )

  // R4-H-9 + R2-04: Centralized gate guarding EVERY transition to 'fixed'.
  // Enforces (1) unpatched pre-patch reproduction control when required, and
  // (2) canonical `assessRetestHealth` alignment so unhealthy/drifted retests NEVER emit 'fixed'.
  const emitFixedOrFailClosed = (
    summary: string,
    extra: RetestFinalizeOpts = {},
  ): CompositePatchRetestProof => {
    if (args.prePatchControlRun) {
      return emit(
        'inconclusive',
        `Pre-patch reproduction control did not reproduce chain: ${summary}`,
        {
          compositeVerification: extra.compositeVerification,
        },
      )
    }
    if (args.requireUnpatchedControl && !args.hasVerifiedPrePatchControl) {
      return emit(
        'inconclusive',
        `Composite patch retest inconclusive: cannot certify "fixed" without an authoritative pre-patch reproduction control from the same runner (${summary})`,
        {
          compositeVerification: extra.compositeVerification,
        },
      )
    }
    const health = checkCompositeRetestHealth(st.allEntries)
    if (!health.healthy) {
      return emit(
        'inconclusive',
        `Composite patch retest inconclusive (retest-health): ${health.reason ?? summary}`,
        {
          compositeVerification: extra.compositeVerification,
        },
      )
    }
    return emit('fixed', summary, extra)
  }
  return { emit, emitFixedOrFailClosed }
}

/** Caller runner, else a broker runner with an ephemeral signing key; null when neither is available. */
function resolveRetestRunner(
  params: RetestCompositeChainParams,
  nowFn: () => number,
): {
  runner: CompositePatchReplayRunner
  verifyOptions: CompositeVerifyOptions | undefined
} | null {
  let effectiveRunner = params.runner
  let effectiveVerifyOptions = params.verifyOptions?.policyJudge
    ? {
        ...params.verifyOptions,
        policyJudge: withConfinedPolicyJudgeRepoLoader(params.verifyOptions.policyJudge),
      }
    : params.verifyOptions
  if (!effectiveRunner) {
    if (!params.brokerContext) return null
    const ephemeralSigningKey = params.verifyOptions?.signingKey ?? randomUUID()
    effectiveRunner = createBrokerCompositePatchReplayRunner(
      params.brokerContext,
      ephemeralSigningKey,
      nowFn,
    )
    const grantVerifyOpts = buildCompositeVerifyOptionsFromGrant(params.brokerContext.grant)
    effectiveVerifyOptions = {
      ...(grantVerifyOpts ?? {}),
      ...(effectiveVerifyOptions ?? {}),
      signingKey: ephemeralSigningKey,
    }
  } else if (params.brokerContext && !effectiveVerifyOptions) {
    effectiveVerifyOptions = buildCompositeVerifyOptionsFromGrant(params.brokerContext.grant)
  }
  return { runner: effectiveRunner, verifyOptions: effectiveVerifyOptions }
}

interface RetestStageInput {
  runner: CompositePatchReplayRunner
  receipt: CompositeProofReceipt
  dag: CompositeDag
  signal: AbortSignal | undefined
  signingKey: string | undefined
  st: RetestTranscript
  emit: RetestEmit
}

/** Pre-chain precondition setup; returns the final proof when setup ends the retest, else null. */
async function runRetestPreconditionStage(
  input: RetestStageInput,
): Promise<CompositePatchRetestProof | null> {
  const { runner, receipt, dag, signal, signingKey, st, emit } = input
  if (!runner.preparePreconditions) return null
  let setup: CompositePreconditionSetupResult
  try {
    setup = await runner.preparePreconditions({
      receipt,
      topoOrder: dag.topoOrder,
      signal,
    })
  } catch (err) {
    const c = errCodeOf(err)
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive: pre-chain setup failed${c ? ` (${c})` : ''}: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  if (setup.entries) st.allEntries.push(...setup.entries)
  if (setup.oobEvents) st.allOob.push(...setup.oobEvents)
  if (setup.browserTraces) st.allTraces.push(...setup.browserTraces)
  if (setup.asyncPollRecords) st.allPolls.push(...setup.asyncPollRecords)
  if (setup.preChainControlExchangeIds) st.extraPreCtrl.push(...setup.preChainControlExchangeIds)
  const recErr = inspectRecordsForError(setup, signingKey)
  if (
    setup.status === 'transport_error' ||
    setup.status === 'auth_setup_failed' ||
    setup.status === 'inconclusive' ||
    (setup.httpStatus !== undefined && isTransportOr5xx(setup.httpStatus)) ||
    recErr.failed
  ) {
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive: ${setup.reason ?? (recErr.failed ? recErr.reason : `Pre-chain setup returned "${setup.status}".`)}`,
    )
  }
  if (setup.status === 'precondition_changed')
    return emit(
      'precondition_changed',
      `Composite patch retest precondition changed: ${setup.reason ?? 'Target route or schema changed.'}`,
    )
  return null
}

/** Post-chain terminal readback; returns the final proof when readback ends the retest, else null. */
async function runRetestReadbackStage(
  input: RetestStageInput,
): Promise<CompositePatchRetestProof | null> {
  const { runner, receipt, signal, signingKey, st, emit } = input
  if (!runner.readbackTerminalState) return null
  if (signal?.aborted)
    return emit(
      'inconclusive',
      'Composite patch retest inconclusive: aborted during terminal readback.',
    )
  try {
    const rb = await runner.readbackTerminalState({
      receipt,
      transcriptSoFar: snapshotRetestTranscript(st),
      signal,
    })
    if (rb.entries) st.allEntries.push(...rb.entries)
    if (rb.postChainReadbackExchangeIds) st.extraPostRb.push(...rb.postChainReadbackExchangeIds)
    const rbErr = inspectRecordsForError({ entries: rb.entries }, signingKey)
    if (
      rb.status === 'transport_error' ||
      rb.status === 'inconclusive' ||
      (rb.httpStatus !== undefined && isTransportOr5xx(rb.httpStatus)) ||
      rbErr.failed
    )
      return emit(
        'inconclusive',
        `Composite patch retest inconclusive during terminal readback: ${rb.reason ?? (rbErr.failed ? rbErr.reason : 'Terminal readback failed.')}`,
      )
    if (rb.status === 'precondition_changed')
      return emit(
        'precondition_changed',
        `Composite patch retest precondition changed during terminal readback: ${rb.reason ?? 'schema/route changed'}`,
      )
  } catch (err) {
    const c = errCodeOf(err)
    return emit(
      'inconclusive',
      `Composite patch retest inconclusive during terminal readback${c ? ` (${c})` : ''}: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  return null
}

export async function retestCompositeChainPatch(
  params: RetestCompositeChainParams,
): Promise<CompositePatchRetestProof> {
  const retestId = params.retestId ?? randomUUID(),
    nowFn = params.now ?? Date.now
  const finalize = createRetestFinalizer(params, retestId, nowFn)

  const parsed = compositeProofReceiptSchema.safeParse(params.receipt)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    return finalize(
      'invalid',
      'invalid',
      'invalid',
      'inconclusive',
      `Composite patch retest inconclusive: Invalid CompositeProofReceipt schema: ${issue?.path.join('.') || 'receipt'} ${issue?.message ?? ''}`.trim(),
    )
  }
  const receipt = parsed.data,
    dagRes = buildCompositeDag(receipt)
  if (!dagRes.ok)
    return finalize(
      receipt.chainId,
      receipt.terminalVulnClass,
      receipt.terminalImpact.terminalHopId,
      'inconclusive',
      `Composite patch retest inconclusive: invalid DAG topology (${dagRes.reason})`,
    )

  const usesBrokerRunner = !params.runner && Boolean(params.brokerContext)
  const requireUnpatchedControl =
    params.prePatchControlRun === true
      ? false
      : (params.requireUnpatchedControl ?? usesBrokerRunner)
  const hasVerifiedPrePatchControl = Boolean(
    params.prePatchProof &&
    params.prePatchProof.verdict === 'still_vulnerable' &&
    params.prePatchProof.chainId === receipt.chainId &&
    hasValidCompositeProofDigest(params.prePatchProof),
  )

  const resolved = resolveRetestRunner(params, nowFn)
  if (!resolved)
    return finalize(
      receipt.chainId,
      receipt.terminalVulnClass,
      receipt.terminalImpact.terminalHopId,
      'inconclusive',
      'Composite patch retest inconclusive: missing replay runner or brokerContext.',
    )
  const { runner, verifyOptions } = resolved
  const { dag } = dagRes,
    signingKey = verifyOptions?.signingKey
  const st = createRetestTranscript()
  const emitters = createRetestEmitters({
    finalize,
    receipt,
    dag,
    st,
    prePatchControlRun: params.prePatchControlRun,
    requireUnpatchedControl,
    hasVerifiedPrePatchControl,
  })
  const { emit } = emitters

  if (params.signal?.aborted)
    return emit(
      'inconclusive',
      'Composite patch retest inconclusive: aborted during initialization.',
    )
  const stage: RetestStageInput = {
    runner,
    receipt,
    dag,
    signal: params.signal,
    signingKey,
    st,
    emit,
  }
  const setupProof = await runRetestPreconditionStage(stage)
  if (setupProof) return setupProof

  for (let hopIndex = 0; hopIndex < dag.topoOrder.length; hopIndex += 1) {
    const hopProof = await runRetestHopStage({ ...stage, hopIndex, emitters })
    if (hopProof) return hopProof
  }

  const readbackProof = await runRetestReadbackStage(stage)
  if (readbackProof) return readbackProof

  const replayedReceipt = buildReplayedCompositeReceipt(receipt, st)
  const verification = runReplayedCompositeReceiptCheck(replayedReceipt, st, verifyOptions)
  return verdictFromReplayVerification({
    receipt,
    replayedReceipt,
    verification,
    dag,
    st,
    usesBrokerRunner,
    emitters,
  })
}
