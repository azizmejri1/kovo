/**
 * Floor recipe engine — the Cut 3e `cache_differential` typed runner, split out of
 * `floor-recipe-engine.ts` (which re-exports it as `runCacheDifferentialRecipe`). Never imports the facade.
 */
import { createHash, randomUUID } from 'node:crypto'
import type { ReplayVerificationResult } from '../replay/replay-verifier.ts'
import { typedRunnerDecision } from '../../kernel/floor/engine-verdicts.ts'
import { cacheBusterValueRegex, extractCacheBusterParam } from '../../../replay-spec.ts'
import type { DeclarativeReplaySpec } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from '../../boundary/transport/broker.ts'
import { redactJsonValue } from '../../redact.ts'
import { normalizeStructuralTokens, structuralDiffNormalized } from '../script/verify-support.ts'
import { cacheDifferentialDecision, digestText } from './floor-recipe-engine-tier1.ts'
import {
  makeRunnerRecorder,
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
  inconclusiveResult,
  isUnexpectedErrorStatus,
} from './floor-recipe-engine-replay-steps.ts'

/** Facade-owned helpers injected into the runner (clone-pinned sleep, worker-backed SPA catch-all control). */
export interface CacheDifferentialRunnerDeps {
  sleep: (ms: number, signal: AbortSignal) => Promise<void>
  spaCatchall: RunnerSpaCatchall
}

/**
 * Cut 3e typed runner for `cache_differential` (zero-jq), gated by Tier-1 wire_framing_and_cache_differential.
 * The facade's `runCacheDifferentialRecipe` injects the clone-pinned sleep and the SPA catch-all control.
 */
export async function runCacheDifferentialRecipeWith(
  spec: Extract<DeclarativeReplaySpec, { kind: 'cache_differential' }>,
  ctx: LegacySpecRunnerContext,
  deps: CacheDifferentialRunnerDeps,
): Promise<ReplayVerificationResult> {
  const runnerSleepAbortable = deps.sleep,
    runRunnerSpaCatchall = deps.spaCatchall
  const { exchanges, exchangeIds, recordExchange } = makeRunnerRecorder(ctx, 'cache')
  const basePayload: Record<string, unknown> = {
    kind: spec.kind,
    origin: spec.origin,
    replayedAt: new Date().toISOString(),
  }

  try {
    const paths = resolveCacheDifferentialPaths(spec)
    if (paths.error !== undefined) {
      return inconclusiveResult(paths.error, exchanges, exchangeIds, { kind: spec.kind })
    }
    const { controlPath, probePath, verifyPath, repeatPath, actualCtrlGcb, actualProbeGcb } = paths

    const executeCacheReq = (pathAndQuery: string, extra: Partial<BrokerHttpRequest>) =>
      ctx.broker.executeHttp(
        {
          origin: spec.targetOrigin,
          method: spec.method,
          pathAndQuery,
          followRedirects: false,
          ...(ctx.runId !== undefined ? { runId: ctx.runId } : {}),
          assignmentId: ctx.assignmentId,
          ...extra,
        },
        ctx.grant,
        ctx.signal,
      )

    const controlEx = await executeCacheReq(controlPath, {
      ...(spec.controlPersona ? { persona: spec.controlPersona } : {}),
      probeClass: 'cache_differential',
    })
    const controlId = recordExchange(controlEx)
    const probeEx = await executeCacheReq(probePath, {
      ...(spec.poisonHeaders !== undefined ? { headers: spec.poisonHeaders } : {}),
      ...(spec.poisonPersona !== undefined ? { persona: spec.poisonPersona } : {}),
      probeClass: 'cache_poison_deception',
    })
    const probeId = recordExchange(probeEx)
    const verifyEx = await executeCacheReq(verifyPath, {
      ...(spec.verifyPersona ? { persona: spec.verifyPersona } : {}),
      probeClass: 'cache_differential',
      cacheVerify: true,
    })
    const verifyId = recordExchange(verifyEx)

    let repeatEx: BrokerExchangeResult | null = null
    if (spec.proofMode === 'body_repeat' && repeatPath) {
      await runnerSleepAbortable(150, ctx.signal)
      repeatEx = await executeCacheReq(repeatPath, {
        ...(spec.verifyPersona ? { persona: spec.verifyPersona } : {}),
        probeClass: 'cache_differential',
        cacheVerify: true,
      })
      recordExchange(repeatEx)
    }

    const guardControlErrors = spec.requireControlNonError ?? defaultRequireControlNonError(spec)
    let forcedInconclusiveReason: string | null = null
    if (guardControlErrors) {
      if (isUnexpectedErrorStatus(controlEx.status, spec.expectedStatus))
        forcedInconclusiveReason = `Unexpected HTTP ${controlEx.status} on cache_differential control step (requireControlNonError).`
      else if (isUnexpectedErrorStatus(verifyEx.status, spec.expectedStatus))
        forcedInconclusiveReason = `Unexpected HTTP ${verifyEx.status} on cache_differential verify step (requireControlNonError).`
    }

    const {
      age,
      simControlVsVerify,
      simProbeVsVerify,
      cacheHitObserved,
      poisonPersistedToVictim,
      markerInControl,
      markerInProbe,
      markerInVerify,
      markerInRepeat,
      repeatBodyMatches,
      timingSignal,
      victimDigest,
      controlDigest,
      verifyDigest,
      controlContainsVictimData,
    } = cacheProofSignals(spec, controlEx, probeEx, verifyEx, repeatEx)

    const primitive = cacheDifferentialDecision({
      controlEx,
      probeEx,
      verifyEx,
      controlId,
      probeId,
      verifyId,
      victimDigest,
      controlDigest,
      verifyDigest,
      controlContainsVictimData,
      ...(spec.proofMode === 'body_repeat' ||
      (Boolean(spec.poisonPersona) && Object.keys(spec.poisonHeaders ?? {}).length === 0)
        ? { requireDistinctPrincipals: true }
        : {}),
    })
    const deterministicProofPassed =
      cacheHitObserved && poisonPersistedToVictim && primitive.satisfied
    const proofFailureReason = deterministicProofPassed
      ? ''
      : !primitive.satisfied
        ? `tier1_primitive_rejected: ${primitive.primitive} ${primitive.reason}`
        : spec.proofMode === 'body_repeat'
          ? !cacheHitObserved
            ? 'Header-free cache proof: the clean verify did not receive the warm marker/body.'
            : 'Header-free cache proof: repeat fetch did not reproduce the poisoned body, or the control did not differ.'
          : !cacheHitObserved
            ? 'Verify request did not observe a cache hit (missing HIT header or Age > 0).'
            : 'Clean unauthenticated verify response matched clean control rather than poisoned probe.'

    let spaCatchall: Record<string, unknown> | undefined
    if (spec.spaCatchallControl) {
      const catchall = await runRunnerSpaCatchall({
        origin: spec.targetOrigin,
        ctx,
        recordExchange,
        targets: [{ id: 'verify', exchange: verifyEx }],
      })
      spaCatchall = catchall.summary
      if (catchall.allProbesMatchedCatchall)
        forcedInconclusiveReason =
          'cache_differential verify response is structurally indistinguishable from an HTTP 200 SPA catch-all route.'
    }

    const controlSummary = { id: 'control', role: 'control', ...summarizeExchange(controlEx) }
    const probeSummary = { id: 'probe', role: 'probe', ...summarizeExchange(probeEx) }
    const verifySummary = { id: 'verify', role: 'probe', ...summarizeExchange(verifyEx) }
    const repeatSummary = repeatEx
      ? { id: 'repeat', role: 'probe', ...summarizeExchange(repeatEx) }
      : undefined

    const evidencePayload = redactJsonValue(
      {
        ...basePayload,
        targetOrigin: spec.targetOrigin,
        mode: spec.mode,
        control: controlSummary,
        probe: probeSummary,
        verify: verifySummary,
        ...(repeatSummary ? { repeat: repeatSummary } : {}),
        steps: {
          control: controlSummary,
          probe: probeSummary,
          verify: verifySummary,
          ...(repeatSummary ? { repeat: repeatSummary } : {}),
        },
        ...(spaCatchall ? { spaCatchall } : {}),
        cacheProof: {
          mode: spec.mode,
          proofMode: spec.proofMode,
          controlGcb: actualCtrlGcb,
          probeGcb: actualProbeGcb,
          cacheHitObserved,
          poisonPersistedToVictim,
          simControlVsVerify,
          simProbeVsVerify,
          age: Number.isFinite(age) ? age : null,
          markerPresent: Boolean(spec.marker),
          markerInControl,
          markerInProbe,
          markerInVerify,
          markerInRepeat,
          repeatBodyMatches,
          timingSignal,
          tier1Primitive: {
            primitive: primitive.primitive,
            subRule: primitive.subRule,
            satisfied: primitive.satisfied,
            reason: primitive.reason,
          },
        },
      },
      runnerSecrets(ctx.grant, ctx.broker),
    )
    const evidenceSha256 = createHash('sha256')
      .update(JSON.stringify(evidencePayload))
      .digest('hex')

    const expected = 'Unkeyed input or victim response is not cached and served across clients.'
    if (forcedInconclusiveReason) {
      return runnerResult(
        'inconclusive',
        {
          confirmed: false,
          controlPassed: false,
          // kovo-cap: render:observed evidence preview window (full exchange recorded via recordExchange)
          observed: verifyEx.bodyPreview.slice(0, 400),
          expected: 'Clean uncached or isolated response.',
          reason: forcedInconclusiveReason,
        },
        exchanges,
        exchangeIds,
        evidencePayload,
        evidenceSha256,
      )
    }
    const controlPassed = controlEx.status >= 200 && controlEx.status < 500
    const decision = typedRunnerDecision({
      proofPassed: deterministicProofPassed,
      controlPassed,
      expected,
      confirmedObserved: `Cache ${spec.mode} persisted poisoned response to clean verify (simControl=${simControlVsVerify.toFixed(2)}, simProbe=${simProbeVsVerify.toFixed(2)}).`,
      // kovo-cap: render:observed evidence preview window (full exchange recorded via recordExchange)
      rejectedObserved: verifyEx.bodyPreview.slice(0, 400) || `verifyStatus=${verifyEx.status}`,
      rejectedReason: proofFailureReason || `Control step returned HTTP ${controlEx.status}.`,
      primitive,
      forcedInconclusiveReason,
    })
    return runnerResult(
      decision.verdict,
      decision.outcome,
      exchanges,
      exchangeIds,
      evidencePayload,
      evidenceSha256,
    )
  } catch (err) {
    return runnerHandleError(err, ctx, exchanges, exchangeIds, basePayload)
  }
}

/** Pure cache-hit / poison-persistence signals over the control, probe, verify (and repeat) exchanges. */
function cacheProofSignals(
  spec: Extract<DeclarativeReplaySpec, { kind: 'cache_differential' }>,
  controlEx: BrokerExchangeResult,
  probeEx: BrokerExchangeResult,
  verifyEx: BrokerExchangeResult,
  repeatEx: BrokerExchangeResult | null,
) {
  const ageRaw = verifyEx.respHeaders.age,
    age = ageRaw !== undefined ? Number(ageRaw) : NaN
  const cacheHeaderSignal = [
    verifyEx.respHeaders['x-cache'],
    verifyEx.respHeaders['cf-cache-status'],
    verifyEx.respHeaders['x-cache-status'],
    verifyEx.respHeaders['x-proxy-cache'],
    verifyEx.respHeaders['cache-status'],
  ].some(v => typeof v === 'string' && /\bhit\b/i.test(v))
  const normControlBody = normalizeStructuralTokens(controlEx.body),
    normProbeBody = normalizeStructuralTokens(probeEx.body),
    normVerifyBody = normalizeStructuralTokens(verifyEx.body)
  const simControlVsVerify = structuralDiffNormalized(normControlBody, normVerifyBody).similarity
  const simProbeVsVerify = structuralDiffNormalized(normProbeBody, normVerifyBody).similarity

  let cacheHitObserved: boolean, poisonPersistedToVictim: boolean
  let markerInControl = false,
    markerInProbe = false,
    markerInVerify = false,
    markerInRepeat = false,
    repeatBodyMatches = false,
    timingSignal = false
  let victimDigest: string,
    controlDigest: string,
    verifyDigest: string,
    controlContainsVictimData: boolean
  if (spec.proofMode === 'body_repeat') {
    const marker = spec.marker
    markerInControl = Boolean(marker && controlEx.body.includes(marker))
    markerInProbe = Boolean(marker && probeEx.body.includes(marker))
    markerInVerify = Boolean(marker && verifyEx.body.includes(marker))
    markerInRepeat = Boolean(marker && repeatEx?.body.includes(marker))
    const actorDifferential =
      Boolean(spec.poisonPersona) && (spec.verifyPersona ?? null) !== spec.poisonPersona
    const bodyPersisted = verifyEx.body === probeEx.body && verifyEx.body !== controlEx.body
    repeatBodyMatches = Boolean(
      repeatEx && repeatEx.body === verifyEx.body && repeatEx.body !== controlEx.body,
    )
    const markerPersisted = Boolean(marker) && markerInProbe && markerInVerify && !markerInControl
    cacheHitObserved = Boolean(marker) ? markerPersisted : bodyPersisted
    poisonPersistedToVictim =
      actorDifferential && cacheHitObserved && repeatBodyMatches && (!marker || markerInRepeat)
    timingSignal = Boolean(repeatEx) && repeatBodyMatches
    victimDigest = marker ? digestText(`marker:${marker}`) : digestText(probeEx.body)
    controlDigest = marker && markerInControl ? victimDigest : digestText(controlEx.body)
    verifyDigest = (marker ? markerInVerify && repeatBodyMatches : verifyEx.body === probeEx.body)
      ? victimDigest
      : digestText(verifyEx.body)
    controlContainsVictimData = marker ? markerInControl : controlEx.body === probeEx.body
  } else {
    cacheHitObserved = (Number.isFinite(age) && age > 0) || cacheHeaderSignal
    const poisonValues = Object.values(spec.poisonHeaders ?? {})
      .map(v => String(v ?? '').trim())
      .filter(v => v.length >= 4)
    const poisonReflected =
      poisonValues.length === 0 ||
      poisonValues.some(
        v =>
          (probeEx.body.includes(v) || String(probeEx.respHeaders.location ?? '').includes(v)) &&
          (verifyEx.body.includes(v) || String(verifyEx.respHeaders.location ?? '').includes(v)) &&
          !controlEx.body.includes(v) &&
          !String(controlEx.respHeaders.location ?? '').includes(v),
      )
    poisonPersistedToVictim =
      (simControlVsVerify < 0.95 || verifyEx.status !== controlEx.status) &&
      simProbeVsVerify >= 0.85 &&
      verifyEx.status === probeEx.status &&
      poisonReflected
    controlDigest = digestText(`${controlEx.status}|${normControlBody}`)
    victimDigest = digestText(`${probeEx.status}|${normProbeBody}`)
    verifyDigest = digestText(`${verifyEx.status}|${normVerifyBody}`)
    controlContainsVictimData = controlDigest === victimDigest
  }
  return {
    age,
    simControlVsVerify,
    simProbeVsVerify,
    cacheHitObserved,
    poisonPersistedToVictim,
    markerInControl,
    markerInProbe,
    markerInVerify,
    markerInRepeat,
    repeatBodyMatches,
    timingSignal,
    victimDigest,
    controlDigest,
    verifyDigest,
    controlContainsVictimData,
  }
}

/** Mint the per-arm `_gcb` cache busters, resolve every arm path, and validate the busters. */
function resolveCacheDifferentialPaths(
  spec: Extract<DeclarativeReplaySpec, { kind: 'cache_differential' }>,
) {
  const controlGcb = randomUUID(),
    probeGcb = randomUUID(),
    repeatGcb = randomUUID()
  const resolveCachePath = (raw: string, token: string): string =>
    raw
      .replaceAll('{{control_gcb}}', controlGcb)
      .replaceAll('{{probe_gcb}}', probeGcb)
      .replaceAll('{{repeat_gcb}}', repeatGcb)
      .replaceAll('{{cache_buster}}', token)

  const controlPath = resolveCachePath(spec.controlPath, controlGcb),
    probePath = resolveCachePath(spec.probePath, probeGcb)
  const verifyPath = spec.verifyPath ? resolveCachePath(spec.verifyPath, probeGcb) : probePath
  const repeatPath = spec.repeatPath ? resolveCachePath(spec.repeatPath, repeatGcb) : null

  const actualCtrlGcb = extractCacheBusterParam(controlPath),
    actualProbeGcb = extractCacheBusterParam(probePath)
  if (
    !actualCtrlGcb ||
    !cacheBusterValueRegex.test(actualCtrlGcb) ||
    !actualProbeGcb ||
    !cacheBusterValueRegex.test(actualProbeGcb)
  ) {
    return { error: 'cache_differential requires valid ?_gcb=<16-36 hex/uuid> tokens.' }
  }
  if (actualCtrlGcb.toLowerCase() === actualProbeGcb.toLowerCase()) {
    return { error: 'cache_differential cannot reuse _gcb between control and probe.' }
  }
  if (spec.proofMode === 'body_repeat' && !repeatPath) {
    return { error: 'cache_differential body_repeat proof requires a repeatPath.' }
  }
  return { controlPath, probePath, verifyPath, repeatPath, actualCtrlGcb, actualProbeGcb }
}
