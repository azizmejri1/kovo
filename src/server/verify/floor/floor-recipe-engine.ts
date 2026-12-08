/**
 * Floor recipe planner (Cut 3a) — the production bridge between the deterministic floor's legacy
 * hypothesis/spec vocabulary and the typed recipe library in `floor-recipes.ts`.
 *
 * The floor forms a hypothesis, runs its benign differential probe, and gets a signal. For a
 * **wired** spec kind/class pair this module:
 *   1. derives the recipe arguments from the hypothesis, probe evidence and approved personas,
 *   2. runs the recipe through `runFloorRecipe` with the broker-backed deps
 *      (`brokerFloorRecipeDeps`), so every exchange is a real brokered request with the run's
 *      grant, staging headers, probe class and persisted exchange id,
 *   3. records a `SynthesizedEngineSpec` whose steps are the recipe's own host-recorded exchanges and
 *      whose assertion re-checks the receipt's claim on a later retest replay.
 *
 * Confirmation itself is the recipe's `ProofReceipt` verified by `verifyReceipt` — never a
 * declarative-spec assertion. A wired pair must not fall back to `verifyReplaySpec`; the verifier
 * throws if it is called for one (`assertRecipeWiredKind`).
 *
 * Module layout: this file is the public facade and owns the recipe dispatch, Tier-1 gate, retest,
 * and the rce runner; the cache/auth runners take their path-pinned helpers by injection from here.
 * Siblings: `-tier1`, `-results`, `-runner-support`, `-replay-steps`, `-cache`, `-auth`, `-auth-runner`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { diffResponse } from '../../core/text/response-diff.ts'
import type { StateChangeApprovalContext } from '../../boundary/transport/approval-judge.ts'
import { rolePrivilegeRank } from '../../floor-heuristics.ts'
import { CUT3_FLOOR_RECIPE_IDS, RETIRED_FLOOR_RECIPE_ID_SET, brokerFloorRecipeDeps, cut3FloorRecipe, floorRecipe, runCut3Recipe, runFloorRecipe } from './floor-recipes.ts'
import type { Cut3FloorRecipeArgsMap, Cut3FloorRecipeId, FloorRecipeArgsMap, FloorRecipeDeps, FloorRecipeExecution } from './floor-recipes.ts'
import type { RoleName } from '../../oracle-invariants.ts'
import { classifyRetestHealth, isUnconfirmedOobRetest } from '../../retest-health.ts'
import type { RetestHealthAssessment } from '../../retest-health.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { proofReceiptMode } from '../../proof-receipt.ts'
import type { ProofReceipt, ReceiptTranscript, ReceiptTranscriptEntry, ReceiptVerification } from '../../proof-receipt.ts'
import { defaultTerminalOracleRegistry } from '../../terminal-oracle-registry.ts'
import type { UniversalPrimitiveDecision } from '../../v8-oracle-families.ts'
import type { ReplayVerificationResult, RetestReplayResult, RetestVerdict } from '../replay/replay-verifier.ts'
import { CWE_NUMBER_RE, impactStepsFromStepsOut, receiptVulnClassFor, typedRunnerDecision, vulnClassForImpactClass } from '../../kernel/floor/engine-verdicts.ts'
import type { BuiltReplayReceipt } from '../../kernel/floor/engine-verdicts.ts'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import type { AuthMutation, DeclarativeReplaySpec, FloorRecipeEnvelope, ReplayStep } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, RequestBroker, Grant } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { redactJsonValue } from '../../redact.ts'
import type { Store } from '../../store.ts'
import { openCanarySession } from '../script/verify-support.ts'
import type { EphemeralCanarySession } from '../script/verify-support.ts'
import { rceWitnessDecision, tier1Decision, tier1PrimitiveForRecipe } from './floor-recipe-engine-tier1.ts'
import type { PersistedFloorRecipeArgs, PersistedFloorRecipeId } from './floor-recipe-engine-tier1.ts'
import { recipeRetestResult } from './floor-recipe-engine-results.ts'
import type { FloorRecipePlan } from './floor-recipe-engine-results.ts'
import { evaluateRunnerOobReceipt, makeRunnerRecorder, runnerAlphaToken, runnerFiveDigitPrime, runnerHandleError, runnerResult, runnerSecrets, summarizeExchange } from './floor-recipe-engine-runner-support.ts'
import type { LegacySpecRunnerContext } from './floor-recipe-engine-runner-support.ts'
import { runCacheDifferentialRecipeWith } from './floor-recipe-engine-cache.ts'
import { authProtocolTier1DecisionWith } from './floor-recipe-engine-auth.ts'
import { runAuthProtocolProofRecipeWith } from './floor-recipe-engine-auth-runner.ts'
import { inconclusiveResult, isUnexpectedErrorStatus, retiredFloorRecipeResult, stepToBrokerRequest } from './floor-recipe-engine-replay-steps.ts'

// Stable engine surface re-exported from the confirmation kernel (definitions live in `kernel/floor/*`).
export { CWE_TO_RECEIPT_CLASS, RECEIPT_EXEMPT_HOST_SPEC_KINDS, impactStepsFromStepsOut, isReceiptExemptHostSpec, receiptVulnClassFor } from '../../kernel/floor/engine-verdicts.ts'
export type { BflaImpactAssessment, BuiltReplayReceipt, ReceiptCheckInput, ReceiptGateCheck, ReceiptGateResult } from '../../kernel/floor/engine-verdicts.ts'
export { classifyHttpChainAssertion, isSuccessStatus } from '../../kernel/floor/recipe-verdicts.ts'
export type { HttpChainAssertionEvidence, HttpChainDifferential, HttpChainProofStrength } from '../../kernel/floor/recipe-verdicts.ts'

export { proofReceiptMode }

// Public surface of the split sibling modules (same symbols the pre-split engine exported).
export { cacheDifferentialDecision, mutationBindingError, rceWitnessDecision, tier1HostSigner, tier1PrimitiveForRecipe, tier1TranscriptRecords } from './floor-recipe-engine-tier1.ts'
export type { PersistedFloorRecipeArgs, PersistedFloorRecipeId } from './floor-recipe-engine-tier1.ts'
export { SEVERITY_BY_CLASS, browserSessionSeam, recipeRetestResult } from './floor-recipe-engine-results.ts'
export type { FloorRecipePlan } from './floor-recipe-engine-results.ts'
export { runStaticAstProofRecipe, summarizeExchange } from './floor-recipe-engine-runner-support.ts'
export type { LegacySpecRunnerContext } from './floor-recipe-engine-runner-support.ts'
export {
  RETIRED_LEGACY_SPEC_KINDS, RETIRED_LEGACY_SPEC_REASON, defaultRequireControlNonError, inconclusiveResult,
  isUnexpectedErrorStatus, retiredFloorRecipeResult, retiredLegacyResult, stepToBrokerRequest,
} from './floor-recipe-engine-replay-steps.ts'

const CUT3_RECIPE_ID_SET: ReadonlySet<string> = new Set(CUT3_FLOOR_RECIPE_IDS)

function isCut3RecipeId(id: PersistedFloorRecipeId): id is Cut3FloorRecipeId {
  return CUT3_RECIPE_ID_SET.has(id)
}

/** Dispatch any persisted floor recipe id (core 5 + Cut 3 recipes) through its typed runner and TerminalOracleRegistry. */
export async function executeFloorRecipeById(
  recipeId: PersistedFloorRecipeId,
  args: PersistedFloorRecipeArgs,
  deps: FloorRecipeDeps,
): Promise<FloorRecipeExecution> {
  const exec = isCut3RecipeId(recipeId)
    ? await runCut3Recipe(
        cut3FloorRecipe(recipeId, args as Cut3FloorRecipeArgsMap[typeof recipeId]),
        deps,
      )
    : await runFloorRecipe(
        floorRecipe(recipeId, args as FloorRecipeArgsMap[typeof recipeId]),
        deps,
      )
  if (!exec.result.confirmed) return exec
  const factLog = HostFactLog.fromTranscript(exec.result.transcript, { runId: deps.runId })
  const oracle = defaultTerminalOracleRegistry.evaluate(
    factLog,
    { kind: 'single_hop', receipt: exec.receipt },
    { strictHostDerivation: false, runId: deps.runId },
  )
  if (oracle.confirmed) return applyTier1Gate(recipeId, args, exec)
  const verification: ReceiptVerification = oracle.singleHop ?? {
    confirmed: false,
    vulnClass: exec.receipt.vulnClass,
    rule: exec.result.verification.rule,
    reason: oracle.reason,
    observed: exec.receipt.claimedDelta,
    expected: 'host-custody verified floor receipt',
  }
  return {
    ...exec,
    result: { ...exec.result, confirmed: false, verification },
    failure: {
      code: 'receipt_rejected',
      message: verification.reason,
      missingRoles: ['impact_evidence'],
    },
  }
}

/** Gate a receipt-confirmed execution through its Tier-1 primitive; a primitive denial is a fail-closed rejection. */
export function applyTier1Gate(recipeId: PersistedFloorRecipeId, args: PersistedFloorRecipeArgs, exec: FloorRecipeExecution): FloorRecipeExecution {
  const primitive = tier1PrimitiveForRecipe(recipeId, args.vulnClass)
  if (!primitive || !exec.result.confirmed) return exec
  const decision = tier1Decision(primitive, args, exec.result.transcript)
  if (decision.satisfied) return { ...exec, primitive: decision }
  const reason = `tier1_primitive_rejected: ${primitive} ${decision.reason}`
  return { ...exec, primitive: decision, result: { ...exec.result, confirmed: false, verification: { ...exec.result.verification, confirmed: false, reason } }, failure: { code: 'receipt_rejected', message: reason, missingRoles: ['tier1_primitive'] } }
}

export { classifyRetestHealth } from '../../retest-health.ts'
export type { RetestFailureReason, RetestHealthAssessment, RetestHealthCode } from '../../retest-health.ts'

/**
 * Receipt-based retest of a persisted recipe (Cut 3 retest migration).
 *
 * Re-runs the exact `recipeId` + args the confirmation recorded, through the same broker seam, and
 * lets `runFloorRecipe` → `verifyReceipt()` decide. The legacy declarative verifier is never called
 * for a recipe-owned proof, so the persisted spec's shape is not the retest contract.
 *
 * Verdict mapping keeps the patch gate's semantics:
 *   - the receipt confirms again → `reproduced`
 *   - `classifyRetestHealth` confirms positive baseline + probe health → `fixed`
 *   - any unhealthy control/probe, missing control, budget overflow, or oracle disagreement → `inconclusive`
 */
export async function retestPersistedRecipe(input: {
  envelope: FloorRecipeEnvelope
  specKind: string
  vulnClass: string
  endpoint: string
  /** Target origin for every exchange; callers rebase it when a rebuilt lab moves ports. */
  origin: string
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  runId?: string
  assignmentId?: string
  probeClass?: string
  recordExchange?: (exchange: BrokerExchangeResult) => string | void
  browserTrace?: FloorRecipeDeps['browserTrace']
  browserSession?: FloorRecipeDeps['browserSession']
}): Promise<RetestReplayResult & { execution: FloorRecipeExecution | null }> {
  if (RETIRED_FLOOR_RECIPE_ID_SET.has(input.envelope.recipeId)) {
    return { verdict: 'inconclusive', execution: null, replay: retiredFloorRecipeResult(input.specKind, input.envelope.recipeId, true) }
  }
  const activeRecipeId = input.envelope.recipeId as PersistedFloorRecipeId
  const args = input.envelope.args as unknown as PersistedFloorRecipeArgs
  const plan: FloorRecipePlan = {
    recipeId: activeRecipeId,
    specKind: input.specKind,
    vulnClass: input.vulnClass,
    endpoint: input.endpoint,
    args,
  }
  let execution: FloorRecipeExecution
  try {
    const baseDeps = brokerFloorRecipeDeps({
      broker: input.broker,
      grant: input.grant,
      signal: input.signal,
      origin: input.origin,
      ...(input.probeClass ? { probeClass: input.probeClass } : {}),
      runId: (input.runId ?? '').trim() || `floor_retest_${randomUUID()}`,
      ...(input.assignmentId ? { assignmentId: input.assignmentId } : {}),
      ...(input.recordExchange ? { recordExchange: input.recordExchange } : {}),
    })
    const deps: FloorRecipeDeps = {
      ...baseDeps,
      ...(input.browserTrace ? { browserTrace: input.browserTrace } : {}),
      ...(input.browserSession ? { browserSession: input.browserSession } : {}),
    }
    execution = await executeFloorRecipeById(activeRecipeId, args, deps)
  } catch (error) {
    // A recipe that cannot execute at all is not evidence the vulnerability is gone.
    const reason = `recipe retest could not run: ${error instanceof Error ? error.message.slice(0, 300) : String(error).slice(0, 300)}`
    const health: RetestHealthAssessment = { healthy: false, code: 'recipe_error', failureReason: 'baseline_unhealthy', reason }
    return {
      verdict: 'inconclusive',
      execution: null,
      replay: {
        verdict: 'inconclusive',
        outcome: { confirmed: false, controlPassed: false, observed: reason, expected: 'the persisted recipe re-executes', reason },
        exchangeIds: [],
        exchanges: [],
        evidencePayload: { kind: plan.specKind, recipe: plan.recipeId, confirmation: 'proof_receipt', retestHealth: health },
        evidenceSha256: createHash('sha256').update(reason).digest('hex'),
      },
    }
  }
  const exchangeIds = [...execution.result.exchangeIds]
  const baseReplay = recipeRetestResult(plan, execution, exchangeIds)
  const health = classifyRetestHealth(execution)
  const replay: ReplayVerificationResult = {
    ...baseReplay,
    evidencePayload: { ...baseReplay.evidencePayload, retestHealth: health },
  }
  // LENS-C-02: retests carry no live OOB channel, so an unconfirmed OOB retest is never `fixed`.
  const oobUnproven = isUnconfirmedOobRetest(activeRecipeId, execution.failure?.missingRoles ?? [])
  const verdict: RetestVerdict = execution.result.confirmed
    ? 'reproduced'
    : !oobUnproven && health.healthy && health.failureReason === 'claim_not_reproduced'
      ? 'fixed'
      : 'inconclusive'
  if (verdict === 'inconclusive') {
    const reason = health.reason ?? execution.failure?.message ?? replay.outcome.reason ?? 'The persisted recipe could not establish retest health.'
    return {
      verdict,
      execution,
      replay: {
        ...replay,
        verdict: 'inconclusive',
        outcome: { ...replay.outcome, confirmed: false, controlPassed: false, reason },
      },
    }
  }
  return { verdict, execution, replay }
}

async function runnerSleepAbortable(ms: number, signal: AbortSignal) {
  if (signal.aborted) throw signal.reason
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

async function runRunnerSpaCatchall(input: {
  origin: string
  ctx: LegacySpecRunnerContext
  recordExchange: (ex: BrokerExchangeResult) => string
  targets: readonly { id: string; exchange: BrokerExchangeResult }[]
}): Promise<{ summary: Record<string, unknown>; allProbesMatchedCatchall: boolean }> {
  const catchallPath = `/.kovo-nonexistent-${randomUUID()}`
  const catchallEx = await input.ctx.broker.executeHttp({
    origin: input.origin,
    method: 'GET',
    pathAndQuery: catchallPath,
    followRedirects: true,
  }, input.ctx.grant, input.ctx.signal)
  input.recordExchange(catchallEx)
  const comparisons: Record<string, Record<string, unknown>> = {}
  let allProbesMatchedCatchall = input.targets.length > 0
  let tokenDiffTruncated = false
  for (const target of input.targets) {
    const diff = diffResponse(
      { status: catchallEx.status, body: catchallEx.body, mediaType: catchallEx.mediaType },
      { status: target.exchange.status, body: target.exchange.body, mediaType: target.exchange.mediaType },
    )
    comparisons[target.id] = diff
    if (diff.truncated) tokenDiffTruncated = true
    if (!diff.likelySpaCatchall) allProbesMatchedCatchall = false
  }
  return {
    // `tokenDiffTruncated`: some comparison hit `RESPONSE_DIFF_MAX_TOKENS` (prefix-only similarity), surfaced in the payload.
    summary: { path: catchallPath, ...summarizeExchange(catchallEx), comparisons, allProbesMatchedCatchall, tokenDiffTruncated },
    allProbesMatchedCatchall,
  }
}

/**
 * Cut 3e typed runner for `rce_proof` (zero-jq; Tier-3 + HITL gate, non-reflectable math/split_echo,
 * and ProofReceipt-verified OOB callbacks), gated by the Tier-1 execution witness.
 */
export async function runRceProofRecipe(
  spec: Extract<DeclarativeReplaySpec, { kind: 'rce_proof' }>,
  ctx: LegacySpecRunnerContext,
): Promise<ReplayVerificationResult> {
  const { exchanges, exchangeIds, recordExchange } = makeRunnerRecorder(ctx, 'rce')

  // Hard Tier 3 + HITL approval gate
  const tier = ctx.grant.tier ?? 1
  const gateRequest = spec.probeStep.request
  if (tier < 3) {
    ctx.grant.audit('denied', gateRequest.origin)
    return inconclusiveResult(`${spec.kind} replay specs are blocked below Tier 3.`, exchanges, exchangeIds, { kind: spec.kind })
  }
  const localLab = Boolean(ctx.grant.allowLocalLab && process.env.KOVO_ALLOW_LOCAL_LAB === '1')
  const approvalContext: StateChangeApprovalContext = {
    personaHandle: gateRequest.persona ?? null,
    body: gateRequest.textBody ?? (gateRequest.jsonBody !== undefined ? JSON.stringify(gateRequest.jsonBody) : null),
    hasMultipart: false,
    isRaceBurst: false,
    isRceProof: true,
  }
  const approved = ctx.grant.isStateChangeApproved
    ? ctx.grant.isStateChangeApproved(gateRequest.origin, gateRequest.method, gateRequest.pathAndQuery, approvalContext)
    : localLab
  if (!approved) {
    ctx.grant.audit('denied', gateRequest.origin)
    return inconclusiveResult(`${spec.kind} requires explicit Tier 3 HITL operator approval.`, exchanges, exchangeIds, { kind: spec.kind })
  }

  const basePayload: Record<string, unknown> = {
    kind: spec.kind,
    origin: spec.origin,
    replayedAt: new Date().toISOString(),
  }
  const controlVars: Record<string, string> = {}
  const probeVars: Record<string, string> = {}
  const proofMeta: Record<string, unknown> = { mode: spec.proofMode }

  let canarySession: EphemeralCanarySession | undefined
  let controlCanaryToken: string | undefined
  let probeCanaryToken: string | undefined
  let expectedNonceProduct: string | undefined
  let expectedSplitAssembled: string | undefined
  let hostCanary = '', oobWitness: { triggered: boolean; controlTriggered: boolean; token: string } | undefined

  try {
    if (spec.proofMode === 'dynamic_math') {
      const a = runnerFiveDigitPrime()
      const b = runnerFiveDigitPrime(a)
      expectedNonceProduct = String(a * b)
      probeVars.nonce_a = String(a)
      probeVars.nonce_b = String(b)
      proofMeta.nonceA = a
      proofMeta.nonceB = b
      proofMeta.expectedProduct = expectedNonceProduct
      hostCanary = `kovo-rce-math-${a}-${b}`
    } else if (spec.proofMode === 'split_echo') {
      const part1 = runnerAlphaToken(7)
      const part2 = runnerAlphaToken(7)
      expectedSplitAssembled = part1 + part2
      probeVars.nonce_part1 = part1
      probeVars.nonce_part2 = part2
      proofMeta.expectedAssembled = expectedSplitAssembled
      hostCanary = `kovo-rce-split-${part1}-${part2}`
    } else {
      canarySession = await openCanarySession(ctx.canaryBroker, ctx.storage, ctx.runId, ctx.assignmentId, spec.origin)
      const controlCanary = canarySession.mint(`rce_proof:control:${spec.title}`)
      const probeCanary = canarySession.mint(`rce_proof:probe:${spec.title}`)
      controlCanaryToken = controlCanary.token
      probeCanaryToken = probeCanary.token
      controlVars.canary_token = controlCanary.token
      controlVars.canary_url = controlCanary.url
      controlVars.canary_dns_host = controlCanary.dnsHost
      probeVars.canary_token = probeCanary.token
      probeVars.canary_url = probeCanary.url
      probeVars.canary_dns_host = probeCanary.dnsHost
      proofMeta.controlCanaryToken = controlCanary.token
      proofMeta.probeCanaryToken = probeCanary.token
    }

    const controlReq = stepToBrokerRequest(spec.controlStep, controlVars, { runId: ctx.runId, assignmentId: ctx.assignmentId })
    const probeReq = stepToBrokerRequest(spec.probeStep, probeVars, { runId: ctx.runId, assignmentId: ctx.assignmentId })
    const serializedProbeReq = JSON.stringify(probeReq)

    if (hasDestructiveContent(JSON.stringify(controlReq)) || hasDestructiveContent(serializedProbeReq)) {
      return inconclusiveResult('Interpolated rce_proof request matched destructive-payload denylist.', exchanges, exchangeIds, { kind: spec.kind })
    }
    if (spec.proofMode === 'split_echo' && expectedSplitAssembled && serializedProbeReq.includes(expectedSplitAssembled)) {
      return inconclusiveResult('Invalid split_echo template: nonce_part1 and nonce_part2 must be separated by execution concatenation syntax.', exchanges, exchangeIds, { kind: spec.kind })
    }

    const controlEx = await ctx.broker.executeHttp(controlReq, ctx.grant, ctx.signal)
    const controlExchangeId = recordExchange(controlEx)
    const injectedAtMs = Date.now()
    const probeEx = await ctx.broker.executeHttp(probeReq, ctx.grant, ctx.signal)
    const probeExchangeId = recordExchange(probeEx)

    let deterministicProofPassed = false
    let receiptCheck: ReplayVerificationResult['receipt']
    let observed = probeEx.bodyPreview.slice(0, 400) || `status=${probeEx.status}`

    if (spec.proofMode === 'dynamic_math' && expectedNonceProduct) {
      const inProbe = probeEx.body.includes(expectedNonceProduct)
      const inControl = controlEx.body.includes(expectedNonceProduct)
      deterministicProofPassed = inProbe && !inControl && !serializedProbeReq.includes(expectedNonceProduct)
      proofMeta.mathVerified = deterministicProofPassed
      proofMeta.productInProbe = inProbe
      proofMeta.productInControl = inControl
      observed = deterministicProofPassed
        ? `Evaluated dynamic_math product ${expectedNonceProduct} observed exclusively in probe.`
        : `dynamic_math product not evaluated (inProbe=${inProbe}, inControl=${inControl}).`
    } else if (spec.proofMode === 'split_echo' && expectedSplitAssembled) {
      const inProbe = probeEx.body.includes(expectedSplitAssembled)
      const inControl = controlEx.body.includes(expectedSplitAssembled)
      deterministicProofPassed = inProbe && !inControl && !serializedProbeReq.includes(expectedSplitAssembled)
      proofMeta.splitEchoVerified = deterministicProofPassed
      proofMeta.assembledInProbe = inProbe
      proofMeta.assembledInControl = inControl
      observed = deterministicProofPassed
        ? `Concatenated split_echo token observed exclusively in probe.`
        : `split_echo concatenation not observed (inProbe=${inProbe}, inControl=${inControl}).`
    } else if (spec.proofMode === 'oob_canary' && canarySession && controlCanaryToken && probeCanaryToken) {
      const probeWait = await canarySession.waitForCallback(probeCanaryToken, ctx.signal)
      const controlCheck = canarySession.check(controlCanaryToken)
      proofMeta.canaryProbeTriggered = probeWait.triggered
      proofMeta.canaryProbeStage = probeWait.stage
      proofMeta.canaryProbePromoted = probeWait.promoted
      proofMeta.canaryProbeDetail = probeWait.detail
      proofMeta.canaryControlTriggered = controlCheck.triggered
      proofMeta.canaryControlDetail = controlCheck.detail
      receiptCheck = evaluateRunnerOobReceipt({
        origin: spec.origin,
        stepId: spec.probeStep.id,
        exchange: probeEx,
        exchangeId: probeExchangeId,
        request: probeReq,
        oobEventId: 'rce-oob-canary',
        callbackPrefix: 'rce',
        token: probeCanaryToken,
        probeWait,
        controlTriggered: controlCheck.triggered,
        claimedDelta: 'Probe triggered an out-of-band execution callback that control did not.',
        injectedAtMs,
      })
      deterministicProofPassed = probeWait.triggered && !controlCheck.triggered && receiptCheck.verification.confirmed
      oobWitness = { triggered: probeWait.triggered, controlTriggered: controlCheck.triggered, token: probeCanaryToken }
      observed = `probeCanary=${probeWait.triggered}, controlCanary=${controlCheck.triggered}`
    }

    const primitive = rceWitnessDecision({ controlEx, probeEx, controlId: controlExchangeId, probeId: probeExchangeId, hostCanary, expected: expectedNonceProduct ?? expectedSplitAssembled, oob: oobWitness })
    deterministicProofPassed &&= primitive.satisfied
    proofMeta.tier1Primitive = { primitive: primitive.primitive, subRule: primitive.subRule, satisfied: primitive.satisfied, reason: primitive.reason }
    proofMeta.cryptographicProofPassed = deterministicProofPassed
    const evidencePayload = redactJsonValue({
      ...basePayload,
      proofMode: spec.proofMode,
      control: summarizeExchange(controlEx),
      probe: summarizeExchange(probeEx),
      proof: proofMeta,
    }, runnerSecrets(ctx.grant, ctx.broker))
    const evidenceSha256 = createHash('sha256').update(JSON.stringify(evidencePayload)).digest('hex')

    const controlPassed = !isUnexpectedErrorStatus(controlEx.status, spec.controlStep.expectedStatus, spec.expectedStatus) &&
      controlEx.status >= 200 && controlEx.status < 500
    const expected = 'Untrusted input is never evaluated as template or command code.'
    const receiptExtra = receiptCheck ? { receipt: receiptCheck } : {}
    const reason = deterministicProofPassed
      ? `Control step returned unexpected HTTP ${controlEx.status}.`
      : 'Cryptographic non-destructive proof-of-execution check did not pass (possible reflection or unexecuted payload).'
    const decision = typedRunnerDecision({ proofPassed: deterministicProofPassed, controlPassed, expected, confirmedObserved: observed.slice(0, 1200), rejectedObserved: observed.slice(0, 1200), rejectedReason: reason, primitive, ...(receiptCheck ? { oobVerification: receiptCheck.verification } : {}) })
    return runnerResult(decision.verdict, decision.outcome, exchanges, exchangeIds, evidencePayload, evidenceSha256, receiptExtra)
  } catch (err) {
    return runnerHandleError(err, ctx, exchanges, exchangeIds, basePayload)
  } finally {
    await canarySession?.close()
  }
}

/**
 * Cut 3e typed runner for `cache_differential` (zero-jq), gated by Tier-1 wire_framing_and_cache_differential.
 */
export async function runCacheDifferentialRecipe(
  spec: Extract<DeclarativeReplaySpec, { kind: 'cache_differential' }>,
  ctx: LegacySpecRunnerContext,
): Promise<ReplayVerificationResult> {
  return runCacheDifferentialRecipeWith(spec, ctx, { sleep: runnerSleepAbortable, spaCatchall: runRunnerSpaCatchall })
}

const PRIV_BOOL_KEYS = ['isAdmin', 'is_admin', 'admin', 'bypassed', 'elevated', 'superuser', 'isSuperuser', 'is_superuser', 'staff', 'is_staff'] as const
const ROLE_STR_KEYS = ['role', 'privilege', 'accountRole', 'userRole'] as const
const IDENTITY_CLAIM_KEYS = ['sub', 'userId', 'user_id', 'tenant', 'tenantId', 'tenant_id', 'orgId', 'org_id'] as const
const ELEVATED_SCOPE_RE = /^(?:admin|owner|superadmin|root|\*|write:admin|manage(?::.*)?)$/i

function hasAuthPrivilegeEscalation(cJson: unknown, pJson: unknown): boolean {
  if (!cJson || typeof cJson !== 'object' || Array.isArray(cJson) || !pJson || typeof pJson !== 'object' || Array.isArray(pJson)) return false
  const c = cJson as Record<string, unknown>, p = pJson as Record<string, unknown>
  if (p.ok === false || p.authenticated === false || p.success === false || p.valid === false || Boolean(p.error || p.err || p.errorCode || p.error_description)) return false
  if (PRIV_BOOL_KEYS.some(k => p[k] === true && c[k] !== true)) return true
  if (ROLE_STR_KEYS.some(k => typeof c[k] === 'string' && typeof p[k] === 'string' && c[k] !== p[k] && ((rolePrivilegeRank(p[k] as RoleName) ?? -1) > (rolePrivilegeRank(c[k] as RoleName) ?? 99) || (ELEVATED_SCOPE_RE.test(p[k]) && !ELEVATED_SCOPE_RE.test(c[k]))))) return true
  if ((['roles', 'scopes', 'permissions'] as const).some(k => Array.isArray(p[k]) && (p[k] as unknown[]).some(v => ELEVATED_SCOPE_RE.test(String(v)) && !new Set((Array.isArray(c[k]) ? c[k] : []).map(x => String(x).toLowerCase())).has(String(v).toLowerCase())))) return true
  return IDENTITY_CLAIM_KEYS.some(k => typeof c[k] === 'string' && typeof p[k] === 'string' && c[k].trim().length > 0 && p[k].trim().length > 0 && c[k] !== p[k])
}

/** auth_protocol_proof Tier-1 verdict (zero-jq): OOB witness, signature_validity wire diff, access_differential, or request-injected redirect canary. */
export function authProtocolTier1Decision(input: {
  control?: { exchange: BrokerExchangeResult; exchangeId: string; requestText?: string; requestBody?: string }
  probe?: { exchange: BrokerExchangeResult; exchangeId: string; authMutation?: AuthMutation; requestText?: string; requestBody?: string }
  origin?: string; hasTokenMints?: boolean; mintedTokenValues?: readonly string[]; oob?: { triggered: boolean; controlTriggered: boolean; token: string }
}): UniversalPrimitiveDecision {
  return authProtocolTier1DecisionWith(input, hasAuthPrivilegeEscalation)
}

/**
 * Cut 3e typed runner for `auth_protocol_proof` (zero-jq, Tier-1 universal primitive gated).
 */
export async function runAuthProtocolProofRecipe(
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>,
  ctx: LegacySpecRunnerContext,
): Promise<ReplayVerificationResult> {
  return runAuthProtocolProofRecipeWith(spec, ctx, {
    tier1Decision: authProtocolTier1Decision, spaCatchall: runRunnerSpaCatchall, extractVariables,
  })
}

function readJsonPath(obj: unknown, path: string): string | null {
  const clean = path.replace(/^\$\.?/, '')
  const segments = clean.split('.').filter(Boolean)
  let cur: unknown = obj
  for (const seg of segments) {
    if (cur === null || cur === undefined) return null
    const arrayMatch = seg.match(/^([a-zA-Z0-9_-]*)\[(\d+)\]$/)
    if (arrayMatch) {
      const [, key, idxStr] = arrayMatch
      if (key) cur = (cur as Record<string, unknown>)[key]
      if (!Array.isArray(cur)) return null
      cur = cur[Number(idxStr)]
    } else if (typeof cur === 'object') {
      cur = (cur as Record<string, unknown>)[seg]
    } else {
      return null
    }
  }
  if (cur === null || cur === undefined) return null
  return typeof cur === 'string' ? cur : JSON.stringify(cur)
}

export function extractVariables(step: ReplayStep, exchange: BrokerExchangeResult, vars: Record<string, string>) {
  for (const rule of step.extract ?? []) {
    let extracted: string | null = null
    if (rule.from === 'status') {
      extracted = String(exchange.status)
    } else if (rule.from === 'header') {
      extracted = exchange.respHeaders[rule.selector.toLowerCase()] ?? null
    } else if (rule.from === 'json') {
      try {
        const parsed = JSON.parse(exchange.body) as unknown
        extracted = readJsonPath(parsed, rule.selector)
      } catch {
        extracted = null
      }
    } else if (rule.from === 'regex') {
      try {
        const re = new RegExp(rule.selector)
        const m = exchange.body.match(re)
        extracted = m ? (m[1] ?? m[0] ?? null) : null
      } catch {
        extracted = null
      }
    }
    if (extracted !== null) vars[rule.varName] = extracted.slice(0, 512)
  }
}

export function hasDestructiveContent(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}

const replayCanaryTokenRe = /kovo-canary-[a-f0-9]{24}/i

/**
 * Build a ProofReceipt + transcript from a completed replay. The transcript is the host-recorded
 * evidence the verifier already produced (`stepsOut` + exchange ids); nothing is re-executed.
 * Returns null when the spec has no receipt representation.
 */
export function buildReplayReceipt(input: {
  spec: DeclarativeReplaySpec
  evidencePayload: Record<string, unknown>
  exchangeIds: readonly string[]
  exchanges: readonly BrokerExchangeResult[]
  canaryBroker?: Pick<CanaryBroker, 'checkCanary'>
  canaryRunId?: string
  canaryStorage?: Store
}): BuiltReplayReceipt | null {
  const impactGate = input.evidencePayload.impactGate as { required?: boolean } | undefined
  const bflaImpact = input.evidencePayload.bflaImpact as { required?: boolean } | undefined
  const boundaryGate = input.evidencePayload.boundaryGate as { required?: boolean; satisfied?: boolean; boundaryClass?: string } | undefined
  const evidenceClass = typeof input.evidencePayload.evidenceClass === 'string'
    ? input.evidencePayload.evidenceClass
    : null
  const specClass = receiptVulnClassFor(input.spec)
  // R2-H-14: When the spec carries an explicit CWE that failed closed (unmodelled or keyword conflict),
  // never let evidenceClass override the CWE-first rejection.
  if (CWE_NUMBER_RE.test(input.spec.cwe ?? '') && specClass === null) return null
  const baseVulnClass = vulnClassForImpactClass(evidenceClass) ?? specClass
  const isBoundaryAuth = (baseVulnClass === null || baseVulnClass === 'auth_bypass') &&
    boundaryGate?.required === true && boundaryGate.boundaryClass === 'auth'
  const vulnClass = baseVulnClass ?? (isBoundaryAuth ? 'auth_bypass' : null)
  if (!vulnClass) return null
  const canary = input.evidencePayload.canary as {
    triggered?: boolean
    probeTriggered?: boolean
    controlTriggered?: boolean
    token?: string
    callbackId?: string
    stage?: 'immediate' | 'late'
    receivedAtMs?: number
  } | undefined
  const isOob = vulnClass === 'ssrf' || vulnClass === 'xxe' ||
    (vulnClass === 'webhook_forgery' && canary?.triggered === true)
  const isRedirect = vulnClass === 'open_redirect'
  const isWebhook = vulnClass === 'webhook_forgery' && !isOob
  // Require a gated class (impactGate, bflaImpact, OOB, redirect, webhook differential, or boundaryGate auth
  // bypass) to emit a receipt. Dedicated rules re-derive their evidence from the host transcript.
  if (!isOob && !isRedirect && !isWebhook && !isBoundaryAuth && impactGate?.required !== true && bflaImpact?.required !== true) return null
  const stepsOut = (input.evidencePayload.steps ?? {}) as Record<string, unknown>
  const steps = impactStepsFromStepsOut(input.spec, stepsOut)
  if (steps.length === 0 && vulnClass !== 'ssrf' && vulnClass !== 'xxe') return null
  const exchangeById = new Map<string, BrokerExchangeResult>()
  input.exchangeIds.forEach((id, index) => {
    const exchange = input.exchanges[index]
    if (exchange) exchangeById.set(id, exchange)
  })
  const entries: ReceiptTranscriptEntry[] = []
  const orderedIds: string[] = []
  for (const [index, step] of steps.entries()) {
    const recorded = stepsOut[step.id] as { exchangeId?: unknown; durationMs?: unknown; requestBody?: unknown } | undefined
    const id = typeof recorded?.exchangeId === 'string'
      ? recorded.exchangeId
      : input.exchangeIds[index] ?? `exchange-${index}`
    if (!id) continue
    const exchange = exchangeById.get(id) ?? (input.exchangeIds.length === 0 ? input.exchanges[index] : undefined)
    const durationMs = typeof recorded?.durationMs === 'number' ? recorded.durationMs : exchange?.durationMs
    const requestBody = typeof recorded?.requestBody === 'string' ? recorded.requestBody : ''
    entries.push({
      exchangeId: id,
      step,
      seq: index + 1,
      origin: exchange?.origin || input.spec.origin,
      ...(typeof durationMs === 'number' ? { durationMs } : {}),
      ...(exchange || requestBody
        ? { carrierText: `${exchange?.pathAndQuery ?? step.pathAndQuery ?? ''}\n${JSON.stringify(step.requestHeaders ?? {})}\n${requestBody}` }
        : {}),
    })
    orderedIds.push(id)
  }

  if (isOob) {
    // C-3 & R2-H-14: Require canary.triggered === true AND an independently checked host CanaryBroker hit.
    const token = canary?.token
    if (canary?.triggered !== true || !token || !replayCanaryTokenRe.test(token) || !canary.callbackId || canary.controlTriggered === true) return null
    const hostCheck = input.canaryBroker?.checkCanary(token, {
      ...(input.canaryStorage ? { storage: input.canaryStorage } : {}),
      ...(input.canaryRunId ? { runId: input.canaryRunId } : {}),
    })
    if (!hostCheck?.hit || !hostCheck.hits.some(hit => hit.token === token)) return null
    const detail = hostCheck.detail ?? {}
    const receivedAtMs = typeof detail.timestamp === 'number' && Number.isFinite(detail.timestamp)
      ? detail.timestamp
      : typeof detail.receivedAt === 'string' ? Date.parse(detail.receivedAt) : Number.NaN
    if (!Number.isFinite(receivedAtMs)) return null
    const carrying = entries.find(entry => (entry.carrierText ?? '').includes(token))
    if (!carrying) return null
    const receipt = {
      vulnClass,
      target: {
        origin: input.spec.origin,
        method: carrying.step.method.toUpperCase(),
        ...(carrying.step.pathAndQuery ? { pathAndQuery: carrying.step.pathAndQuery } : {}),
      },
      exchangeIds: [carrying.exchangeId],
      oobEventIds: ['replay-canary'],
      browserTraceIds: [],
      claimedDelta: `The target fetched the injected out-of-band canary after the ${vulnClass.toUpperCase()} probe.`,
    }
    const transcript: ReceiptTranscript = {
      entries: [carrying],
      oobEvents: [{
        id: 'replay-canary',
        callbackId: canary.callbackId,
        token,
        targetOrigin: input.spec.origin,
        delivered: true,
        stage: canary.stage === 'late' ? 'late' : 'immediate',
        receivedAtMs,
      }],
      browserTraces: [],
    }
    return { receipt: receipt as ProofReceipt, transcript, factLog: HostFactLog.fromTranscript(transcript), trustedOracleEvents: [] }
  }

  if (orderedIds.length === 0) return null
  const targetExchangeStep = steps.find(step => step.arm === 'probe') ?? steps[0]
  const targetEntry = entries.find(entry => entry.step === targetExchangeStep) ?? entries[0]
  if (!targetEntry) return null
  // H-1: Only derive trustedOracleEvents from host-observed controls (csrfBind verified against
  // host cookie-authenticated probe headers), NEVER from raw model-authored spec.expectedImpactEvents.
  const csrfModelled = vulnClass === 'csrf' && 'steps' in input.spec && Array.isArray(input.spec.steps) &&
    input.spec.steps.some(s => Boolean((s as { request?: { csrfBind?: unknown } }).request?.csrfBind))
  const hasHostCookieProbe = entries.some(entry =>
    entry.step.arm === 'probe' && (
      entry.step.actor.auth === 'cookie' ||
      Object.entries(entry.step.requestHeaders ?? {}).some(([k, v]) => k.toLowerCase() === 'cookie' && Boolean(v?.trim()))
    ),
  )
  const trustedOracleEvents = csrfModelled && hasHostCookieProbe ? ['csrf_state_change'] : []
  const receipt = {
    vulnClass,
    target: {
      origin: input.spec.origin,
      method: targetEntry.step.method.toUpperCase(),
      ...(targetEntry.step.pathAndQuery ? { pathAndQuery: targetEntry.step.pathAndQuery } : {}),
    },
    exchangeIds: orderedIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: (input.spec.expectedImpactEvents ?? []).length
      ? `Replay observed the declared impact: ${(input.spec.expectedImpactEvents ?? []).join(', ')}.`
      : `Replay moved state across the ${vulnClass} boundary described by "${input.spec.title.slice(0, 120)}".`,
    ...(trustedOracleEvents.length ? { oracleEvents: trustedOracleEvents } : {}),
    ...('proofPatterns' in input.spec && Array.isArray(input.spec.proofPatterns) && input.spec.proofPatterns.length
      ? { proofPatterns: input.spec.proofPatterns as string[] }
      : {}),
    ...('requiredRole' in input.spec && input.spec.requiredRole ? { requiredRole: input.spec.requiredRole } : {}),
    ...('resourceTenant' in input.spec && input.spec.resourceTenant ? { resourceTenant: input.spec.resourceTenant } : {}),
    ...('expectControlDenied' in input.spec && input.spec.expectControlDenied ? { expectControlDenied: true } : {}),
  }
  const transcript: ReceiptTranscript = { entries }
  return { receipt: receipt as ProofReceipt, transcript, factLog: HostFactLog.fromTranscript(transcript), trustedOracleEvents }
}
