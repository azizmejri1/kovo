/**
 * Floor recipe engine — the Cut 3e `auth_protocol_proof` typed runner, split out of
 * `floor-recipe-engine.ts` (which re-exports it as `runAuthProtocolProofRecipe`). Its Tier-1 decision,
 * SPA catch-all control and variable extractor are injected; this module never imports the facade.
 */
import { createHash, randomUUID } from 'node:crypto'
import { assessBoundary, assessMfaBypass, classifyBoundaryClaim } from '../../oracle-invariants.ts'
import type { UniversalPrimitiveDecision } from '../../v8-oracle-families.ts'
import type { ReplayVerificationResult } from '../replay/replay-verifier.ts'
import { impactStepsFromStepsOut, typedRunnerDecision } from '../../kernel/floor/engine-verdicts.ts'
import type { AuthMutation, DeclarativeReplaySpec, ReplayStep } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../../boundary/transport/broker.ts'
import { redactJsonValue } from '../../redact.ts'
import { openCanarySession } from '../script/verify-support.ts'
import type { EphemeralCanarySession } from '../script/verify-support.ts'
import type { AuthProtocolTier1Input } from './floor-recipe-engine-auth.ts'
import {
  evaluateRunnerOobReceipt,
  makeRunnerRecorder,
  runnerBase64urlJson,
  runnerHandleError,
  runnerResult,
  runnerSecrets,
  summarizeExchange,
} from './floor-recipe-engine-runner-support.ts'
import type {
  LegacySpecRunnerContext,
  RunnerSpaCatchall,
} from './floor-recipe-engine-runner-support.ts'
import {
  defaultRequireControlNonError,
  interpolateValue,
  isUnexpectedErrorStatus,
  stepToBrokerRequest,
} from './floor-recipe-engine-replay-steps.ts'

/** Facade-owned helpers injected into the runner. */
export interface AuthProtocolRunnerDeps {
  tier1Decision: (input: AuthProtocolTier1Input) => UniversalPrimitiveDecision
  spaCatchall: RunnerSpaCatchall
  extractVariables: (
    step: ReplayStep,
    exchange: BrokerExchangeResult,
    vars: Record<string, string>,
  ) => void
}

interface AuthProbeStepExchange {
  id: string
  exchange: BrokerExchangeResult
  exchangeId: string
  request: BrokerHttpRequest
  authMutation?: AuthMutation
}

/**
 * Cut 3e typed runner for `auth_protocol_proof` (zero-jq, Tier-1 universal primitive gated). The facade's
 * `runAuthProtocolProofRecipe` injects the Tier-1 decision, SPA catch-all control and variable extractor.
 */
export async function runAuthProtocolProofRecipeWith(
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>,
  ctx: LegacySpecRunnerContext,
  deps: AuthProtocolRunnerDeps,
): Promise<ReplayVerificationResult> {
  const authProtocolTier1Decision = deps.tier1Decision,
    runRunnerSpaCatchall = deps.spaCatchall,
    extractVariables = deps.extractVariables
  const { exchanges, exchangeIds, recordExchange } = makeRunnerRecorder(ctx, 'auth')
  const basePayload: Record<string, unknown> = {
    kind: spec.kind,
    origin: spec.origin,
    replayedAt: new Date().toISOString(),
  }
  const vars: Record<string, string> = {},
    stepsOut: Record<string, unknown> = {}
  const probeStepExchanges: Array<AuthProbeStepExchange> = []
  const replayJarPrefix = randomUUID().slice(0, 8)

  const mintedTokens = mintAuthProtocolTokens(spec, vars)

  const serializedSteps = JSON.stringify(spec.steps)
  const needsCanary =
    spec.steps.some(s => s.request.authMutation?.kind === 'jku_x5u_canary') ||
    /\{\{canary_(?:url|token|dns_host)\}\}/.test(serializedSteps)
  let canarySession: EphemeralCanarySession | undefined
  let ctrlCanary: { url: string; token: string; dnsHost: string } | undefined
  let prbCanary: { url: string; token: string; dnsHost: string } | undefined
  let forcedInconclusiveReason: string | null = null,
    deterministicProofPassed = true,
    proofFailureReason = ''

  try {
    if (needsCanary) {
      canarySession = await openCanarySession(
        ctx.canaryBroker,
        ctx.storage,
        ctx.runId,
        ctx.assignmentId,
        spec.origin,
      )
      ctrlCanary = canarySession.mint(`auth_protocol_proof:control:${spec.title}`)
      prbCanary = canarySession.mint(`auth_protocol_proof:probe:${spec.title}`)
    }

    const injectedAtMs = Date.now()
    const { firstControlStep, firstProbeStep, firstControlExchange } = await runAuthProtocolSteps({
      spec,
      ctx,
      vars,
      stepsOut,
      probeStepExchanges,
      replayJarPrefix,
      ctrlCanary,
      prbCanary,
      recordExchange,
      extractVariables,
    })

    const guardControlErrors = spec.requireControlNonError ?? defaultRequireControlNonError(spec)
    if (guardControlErrors)
      forcedInconclusiveReason = authUnexpectedStepStatusReason(spec, stepsOut)

    const oob =
      canarySession && prbCanary && ctrlCanary
        ? await checkAuthOobCanary(
            spec,
            ctx,
            canarySession,
            prbCanary,
            ctrlCanary,
            probeStepExchanges,
            injectedAtMs,
          )
        : undefined
    const canaryProof = oob?.canaryProof,
      oobReceiptCheck = oob?.oobReceiptCheck,
      oobWitness = oob?.oobWitness
    if (oob) {
      deterministicProofPassed = oob.deterministicProofPassed
      proofFailureReason = oob.proofFailureReason
    }

    let spaCatchall: Record<string, unknown> | undefined
    if (spec.spaCatchallControl) {
      const catchall = await runRunnerSpaCatchall({
        origin: spec.origin,
        ctx,
        recordExchange,
        targets: probeStepExchanges,
      })
      spaCatchall = catchall.summary
      if (catchall.allProbesMatchedCatchall)
        forcedInconclusiveReason =
          'Probe response is structurally indistinguishable from an HTTP 200 SPA catch-all route.'
    }

    const authBoundaryGate = authProtocolBoundaryGate(spec, stepsOut, canaryProof)
    if (authBoundaryGate?.required && !authBoundaryGate.satisfied) {
      deterministicProofPassed = false
      proofFailureReason = authBoundaryGate.reason
    }

    const primaryProbe = probeStepExchanges[probeStepExchanges.length - 1]
    const primitive = authProtocolTier1Decision({
      origin: spec.origin,
      ...(firstControlExchange ? { control: firstControlExchange } : {}),
      ...(primaryProbe
        ? {
            probe: {
              exchange: primaryProbe.exchange,
              exchangeId: primaryProbe.exchangeId,
              ...(primaryProbe.authMutation ? { authMutation: primaryProbe.authMutation } : {}),
              requestText: `${primaryProbe.request.pathAndQuery}\n${primaryProbe.request.body ?? ''}`,
              ...(primaryProbe.request.body !== undefined
                ? { requestBody: primaryProbe.request.body }
                : {}),
            },
          }
        : {}),
      hasTokenMints: Boolean(spec.tokenMints?.length),
      ...(mintedTokens.length > 0
        ? {
            mintedTokenValues: mintedTokens
              .map(m => vars[m.name])
              .filter((v): v is string => typeof v === 'string' && v.length > 0),
          }
        : {}),
      ...(oobWitness ? { oob: oobWitness } : {}),
    })
    if (!primitive.satisfied) {
      deterministicProofPassed = false
      proofFailureReason =
        proofFailureReason || `tier1_primitive_rejected: ${primitive.primitive} ${primitive.reason}`
    }

    const evidencePayload = redactJsonValue(
      {
        ...basePayload,
        protocol: spec.protocol,
        steps: stepsOut,
        ...(firstControlStep ? { control: firstControlStep } : {}),
        ...(firstProbeStep ? { probe: firstProbeStep } : {}),
        extractedVars: vars,
        ...(mintedTokens.length > 0 ? { mintedTokens } : {}),
        ...(canaryProof ? { canaryProof } : {}),
        ...(spaCatchall ? { spaCatchall } : {}),
        ...(authBoundaryGate ? { boundaryGate: authBoundaryGate } : {}),
        tier1Primitive: {
          primitive: primitive.primitive,
          subRule: primitive.subRule,
          satisfied: primitive.satisfied,
          reason: primitive.reason,
        },
      },
      runnerSecrets(ctx.grant, ctx.broker),
    )
    const evidenceSha256 = createHash('sha256')
      .update(JSON.stringify(evidencePayload, null, 2))
      .digest('hex')
    const receiptExtra = oobReceiptCheck ? { receipt: oobReceiptCheck } : {}
    const controlStatus = (firstControlStep as { status?: number } | undefined)?.status ?? null
    const controlPassed =
      forcedInconclusiveReason === null &&
      controlStatus !== null &&
      controlStatus >= 200 &&
      controlStatus < 500
    const expected = canaryProof
      ? 'Token header URL is never fetched.'
      : 'Invalid, forged, or unauthorized protocol token is rejected.'
    if (forcedInconclusiveReason) {
      return runnerResult(
        'inconclusive',
        {
          confirmed: false,
          controlPassed: false,
          observed: canaryProof
            ? 'oob_canary'
            : `status=${primaryProbe?.exchange.status ?? 'none'}`,
          expected,
          reason: forcedInconclusiveReason,
        },
        exchanges,
        exchangeIds,
        evidencePayload,
        evidenceSha256,
        receiptExtra,
      )
    }
    const decision = typedRunnerDecision({
      proofPassed: deterministicProofPassed,
      controlPassed,
      expected,
      confirmedObserved: canaryProof
        ? 'jku_x5u_oob_confirmed'
        : `auth_protocol_tier1_confirmed (${primitive.primitive}:${primitive.subRule ?? 'ok'}, probeStatus=${primaryProbe?.exchange.status ?? 'none'})`,
      rejectedObserved: canaryProof
        ? 'jku_x5u_oob_not_triggered'
        : `auth_protocol_rejected (${primitive.reason}, probeStatus=${primaryProbe?.exchange.status ?? 'none'})`,
      rejectedReason: proofFailureReason || 'Auth protocol Tier-1 proof did not pass.',
      primitive,
      ...(oobReceiptCheck ? { oobVerification: oobReceiptCheck.verification } : {}),
      boundaryGate: authBoundaryGate,
      forcedInconclusiveReason,
    })
    return runnerResult(
      decision.verdict,
      decision.outcome,
      exchanges,
      exchangeIds,
      evidencePayload,
      evidenceSha256,
      receiptExtra,
    )
  } catch (err) {
    return runnerHandleError(err, ctx, exchanges, exchangeIds, basePayload)
  } finally {
    await canarySession?.close()
  }
}

/** Mint the spec's unsigned/HS256 JWT token templates into `vars`; returns the minted names + algs. */
function mintAuthProtocolTokens(
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>,
  vars: Record<string, string>,
): Array<{ name: string; alg: string }> {
  const mintedTokens: Array<{ name: string; alg: string }> = []
  if (spec.tokenMints?.length) {
    const nowSeconds = Math.floor(Date.now() / 1000)
    vars.now = String(nowSeconds)
    vars.now_plus_1h = String(nowSeconds + 3600)
    for (const mint of spec.tokenMints) {
      const header = {
        alg: mint.signature === 'none' ? 'none' : 'HS256',
        typ: 'JWT',
        ...(mint.header ?? {}),
      }
      const resolveClaims = (value: unknown): unknown => {
        if (value === '{{now}}') return nowSeconds
        if (value === '{{now_plus_1h}}') return nowSeconds + 3600
        if (Array.isArray(value)) return value.map(resolveClaims)
        if (value && typeof value === 'object')
          return Object.fromEntries(
            Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, resolveClaims(v)]),
          )
        return value
      }
      const headerJson = interpolateValue(resolveClaims(header), vars) as Record<string, unknown>
      const payloadJson = interpolateValue(resolveClaims(mint.payload), vars) as Record<
        string,
        unknown
      >
      vars[mint.name] = `${runnerBase64urlJson(headerJson)}.${runnerBase64urlJson(payloadJson)}.`
      mintedTokens.push({ name: mint.name, alg: String(headerJson.alg ?? 'none') })
    }
  }
  return mintedTokens
}

/** First control/probe step whose recorded status is an undeclared HTTP error, as an inconclusive reason. */
function authUnexpectedStepStatusReason(
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>,
  stepsOut: Record<string, unknown>,
): string | null {
  for (const step of spec.steps) {
    if (step.role !== 'control' && step.role !== 'probe') continue
    const status = (stepsOut[step.id] as { status?: number } | undefined)?.status
    if (
      typeof status === 'number' &&
      isUnexpectedErrorStatus(status, step.expectedStatus, spec.expectedStatus)
    ) {
      return `Unexpected HTTP ${status} on ${step.role} step "${step.id}" (requireControlNonError); declare expectedStatus ${status} to test error behavior.`
    }
  }
  return null
}

/** Probe-only OOB canary witness + host receipt check for the jku/x5u (or templated canary) steps. */
async function checkAuthOobCanary(
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>,
  ctx: LegacySpecRunnerContext,
  canarySession: EphemeralCanarySession,
  prbCanary: { url: string; token: string; dnsHost: string },
  ctrlCanary: { url: string; token: string; dnsHost: string },
  probeStepExchanges: readonly AuthProbeStepExchange[],
  injectedAtMs: number,
) {
  let canaryProof: Record<string, unknown> | undefined
  let oobReceiptCheck: ReplayVerificationResult['receipt']
  let oobWitness: { triggered: boolean; controlTriggered: boolean; token: string } | undefined
  let deterministicProofPassed = true,
    proofFailureReason = ''
  const probeWait = await canarySession.waitForCallback(prbCanary.token, ctx.signal)
  const controlCheck = canarySession.check(ctrlCanary.token)
  oobWitness = {
    triggered: probeWait.triggered,
    controlTriggered: controlCheck.triggered,
    token: prbCanary.token,
  }
  deterministicProofPassed = probeWait.triggered && !controlCheck.triggered
  if (!deterministicProofPassed)
    proofFailureReason =
      'auth_protocol_proof OOB canary callback did not trigger exclusively on probe step.'
  canaryProof = {
    probeTriggered: probeWait.triggered,
    probeStage: probeWait.stage,
    probePromoted: probeWait.promoted,
    controlTriggered: controlCheck.triggered,
    probeDetail: probeWait.detail,
    controlDetail: controlCheck.detail,
  }
  const primaryProbe = probeStepExchanges[0]
  if (primaryProbe) {
    const carrierExtra =
      primaryProbe.request.authMutation?.kind === 'jku_x5u_canary'
        ? (primaryProbe.request.authMutation.url ?? primaryProbe.request.authMutation.value ?? '')
        : ''
    oobReceiptCheck = evaluateRunnerOobReceipt({
      origin: spec.origin,
      stepId: primaryProbe.id,
      exchange: primaryProbe.exchange,
      exchangeId: primaryProbe.exchangeId,
      request: primaryProbe.request,
      oobEventId: 'auth-oob-canary',
      callbackPrefix: 'auth',
      token: prbCanary.token,
      probeWait,
      controlTriggered: controlCheck.triggered,
      claimedDelta:
        'Auth protocol token header triggered an out-of-band canary fetch on probe only.',
      injectedAtMs,
      carrierExtra,
    })
    if (!oobReceiptCheck.verification.confirmed) {
      deterministicProofPassed = false
      proofFailureReason = oobReceiptCheck.verification.reason
    }
  }
  return { canaryProof, oobReceiptCheck, oobWitness, deterministicProofPassed, proofFailureReason }
}

/** MFA / auth / access boundary gate over the recorded steps (skipped for OOB canary proofs). */
function authProtocolBoundaryGate(
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>,
  stepsOut: Record<string, unknown>,
  canaryProof: Record<string, unknown> | undefined,
) {
  const authSteps = impactStepsFromStepsOut(spec, stepsOut)
  const authBoundaryClass = canaryProof
    ? ('other' as const)
    : classifyBoundaryClaim({
        cwe: spec.cwe,
        category: spec.category,
        title: spec.title,
        impact: spec.impact,
      })
  const authBoundaryGate =
    authBoundaryClass === 'mfa'
      ? assessMfaBypass({ impactClass: 'other', steps: authSteps, targetOrigin: spec.origin })
      : authBoundaryClass === 'auth' || authBoundaryClass === 'access'
        ? assessBoundary({
            impactClass: 'other',
            steps: authSteps,
            boundaryClass: authBoundaryClass,
            ...(spec.expectControlDenied !== undefined
              ? { expectControlDenied: spec.expectControlDenied }
              : {}),
            targetOrigin: spec.origin,
          })
        : null
  return authBoundaryGate
}

/** Execute every step in order, extracting vars and recording the first control/probe evidence. */
async function runAuthProtocolSteps(input: {
  spec: Extract<DeclarativeReplaySpec, { kind: 'auth_protocol_proof' }>
  ctx: LegacySpecRunnerContext
  vars: Record<string, string>
  stepsOut: Record<string, unknown>
  probeStepExchanges: AuthProbeStepExchange[]
  replayJarPrefix: string
  ctrlCanary: { url: string; token: string; dnsHost: string } | undefined
  prbCanary: { url: string; token: string; dnsHost: string } | undefined
  recordExchange: (ex: BrokerExchangeResult) => string
  extractVariables: AuthProtocolRunnerDeps['extractVariables']
}) {
  const { spec, ctx, vars, stepsOut, probeStepExchanges, replayJarPrefix, ctrlCanary, prbCanary } =
    input
  const { recordExchange, extractVariables } = input
  let firstControlStep: Record<string, unknown> | undefined,
    firstProbeStep: Record<string, unknown> | undefined
  let firstControlExchange:
    | {
        exchange: BrokerExchangeResult
        exchangeId: string
        requestText?: string
        requestBody?: string
      }
    | undefined
  for (const step of spec.steps) {
    ctx.signal.throwIfAborted()
    const stepVars: Record<string, string> = { ...vars }
    if (ctrlCanary && prbCanary) {
      const activeCanary = step.role === 'control' ? ctrlCanary : prbCanary
      stepVars.canary_url = activeCanary.url
      stepVars.canary_token = activeCanary.token
      stepVars.canary_dns_host = activeCanary.dnsHost
    }
    const brokerReq = stepToBrokerRequest(step, stepVars, {
      replayJarPrefix,
      runId: ctx.runId,
      assignmentId: ctx.assignmentId,
    })
    if (
      brokerReq.authMutation?.kind === 'jku_x5u_canary' &&
      !brokerReq.authMutation.url &&
      !brokerReq.authMutation.value &&
      ctrlCanary &&
      prbCanary
    ) {
      brokerReq.authMutation = {
        ...brokerReq.authMutation,
        url: step.role === 'control' ? ctrlCanary.url : prbCanary.url,
      }
    }
    const ex = await ctx.broker.executeHttp(brokerReq, ctx.grant, ctx.signal)
    const exId = recordExchange(ex)
    extractVariables(step, ex, vars)
    const stepEntry: Record<string, unknown> = {
      id: step.id,
      role: step.role,
      ...summarizeExchange(ex),
    }
    stepsOut[step.id] = stepEntry
    if (step.role === 'control' && !firstControlStep) {
      firstControlStep = stepEntry
      firstControlExchange = {
        exchange: ex,
        exchangeId: exId,
        requestText: `${brokerReq.pathAndQuery}\n${brokerReq.body ?? ''}`,
        ...(brokerReq.body !== undefined ? { requestBody: brokerReq.body } : {}),
      }
    }
    if (step.role === 'probe') {
      if (!firstProbeStep) firstProbeStep = stepEntry
      probeStepExchanges.push({
        id: step.id,
        exchange: ex,
        exchangeId: exId,
        request: brokerReq,
        ...(step.request.authMutation ? { authMutation: step.request.authMutation } : {}),
      })
    }
  }
  return { firstControlStep, firstProbeStep, firstControlExchange }
}
