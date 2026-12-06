/**
 * `prove.boolean_or_timing_diff` (`ctx.prove.booleanDiff` / `ctx.prove.timingDiff`) host executor
 * (split from `verify-prove-handlers.ts` so every prove-handler module stays <= 750 lines).
 */
import { randomBytes } from 'node:crypto'
import { HostFactLog } from '../../host-fact-log.ts'
import {
  verifyBooleanArmBaseParity,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import {
  evaluateWorkerStructuralDiff,
  normalizeStructuralTokens,
  structuralDiffNormalized,
} from '../../kernel/support/structural-diff.ts'
import {
  defaultHostMintedOracle,
  derivedTimingVulnClassForFamily,
  type HostMintedBooleanPairChallenge,
  type HostMintedTimingChallenge,
  type TimingConstructFamily,
} from '../../proof-receipt.ts'
import {
  asRecord,
  describeMissingEvidence,
  evaluateClaim,
  type VerifyClaim,
} from '../../verify-claims.ts'
import {
  checkDifferentialArmParity,
  preflightPrivilegedPersona,
  prepareBooleanCandidate,
  probeBooleanStyleLadder,
  rejectDifferential,
  type PreparedDifferentialPlan,
} from './boolean-diff-style-ladder.ts'
import {
  armPersonaOf,
  BOOLEAN_PLACEHOLDERS,
  differentialRoundStopDiagnostic,
  parseExplicitBooleanStyle,
  privilegedPersonaAdvisory,
  type BooleanPairResolution,
  type DifferentialRoundStop,
} from './differential-arg-shaping.ts'
import {
  custodyExchangeOf,
  custodyMissingEvidence,
  dispatchNonAuthzCustody,
  queryDiffCustodyRequest,
  queryDiffVulnClassOf,
  timingDoseCustodyRequest,
} from './non-authz-dispatch.ts'
import {
  hasAnyPlaceholder,
  normalizeArmTarget,
  paramMapFromArmArgs,
  proofEntry,
  proveMintBinding,
  renderTemplateStrings,
  targetBindingFromArgs,
  type ProveHandlerHost,
  type ProveHttpExchangeResult,
} from './verify-prove-handlers-shared.ts'

export interface DifferentialArms {
  readonly host: ProveHandlerHost
  readonly args: Record<string, unknown>
  readonly rounds: number
  readonly message: string | undefined
  readonly differingParam: string
  readonly controlExchanges: readonly ProveHttpExchangeResult[]
  readonly variantExchanges: readonly ProveHttpExchangeResult[]
  readonly baselineExchanges: readonly ProveHttpExchangeResult[]
  readonly controlIds: string[]
  readonly variantIds: string[]
  readonly booleanPairResolution?: BooleanPairResolution
}

export function prepareTimingPlan(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  session: string,
  rounds: number,
  message: string | undefined,
  nonAuthz: boolean,
): { ok: true; plan: PreparedDifferentialPlan } | { ok: false; response: Record<string, unknown> } {
  const rawFamily = String(
    args.timingFamily ?? args.timing_family ?? args.constructFamily ?? args.construct_family ?? '',
  )
    .trim()
    .toLowerCase()
  const family: TimingConstructFamily =
    rawFamily === 'nosqli'
      ? 'nosqli'
      : rawFamily === 'cmdi' || rawFamily === 'command_injection'
        ? 'cmdi'
        : rawFamily === 'timing'
          ? 'timing'
          : 'sqli'
  const delayPlaceholders = ['{{delayToken}}', '{{delaySeconds}}', '{{delayMs}}', '{{delay}}']
  const usesHostDelayTemplate = Boolean(
    rawFamily ||
    hasAnyPlaceholder(args.variant, delayPlaceholders) ||
    hasAnyPlaceholder(args.control, delayPlaceholders),
  )
  if (!usesHostDelayTemplate) {
    const claim: Extract<VerifyClaim, { kind: 'timing' }> = {
      kind: 'timing',
      controlIds: [],
      variantIds: [],
      minPairs: rounds,
      maxPValue: Number(args.maxPValue ?? args.max_p_value ?? 0.05),
      ...(message ? { message } : {}),
    }
    return {
      ok: false,
      response: host.scrubRecord({
        ok: false,
        confirmed: false,
        mode: 'timing',
        endpoint: null,
        controlIds: [],
        variantIds: [],
        claim,
        claims: [],
        stats: {
          reason:
            'Timing differential requires a host-minted delay vs zero-delay control template ({{delayToken}}/{{delaySeconds}}/{{delayMs}} or timingFamily).',
        },
        exchanges: { control: [], variant: [] },
        rejectedBy: 'timing',
        missingEvidence: ['host_minted_timing_challenge'],
        transcriptSummary: [],
      }),
    }
  }
  const requestedDelayMs = Number(args.delayMs ?? args.delay_ms ?? 2_000)
  const timingChallenge = defaultHostMintedOracle.mintTimingChallenge(
    family,
    Number.isFinite(requestedDelayMs) ? requestedDelayMs : 2_000,
    undefined,
    proveMintBinding(host),
  )
  const delaySec = String(Math.max(1, Math.round(timingChallenge.delayMs / 1000)))
  const baseControlArgs = normalizeArmTarget(
    host.defaultOrigin,
    renderTemplateStrings(args.control, {
      '{{delayToken}}': timingChallenge.controlToken,
      '{{delaySeconds}}': '0',
      '{{delayMs}}': '0',
      '{{delay}}': timingChallenge.controlToken,
    }),
    { sessionGroupRole: 'control', session },
  )
  const baseVariantArgs = normalizeArmTarget(
    host.defaultOrigin,
    renderTemplateStrings(args.variant, {
      '{{delayToken}}': timingChallenge.delayToken,
      '{{delaySeconds}}': delaySec,
      '{{delayMs}}': String(timingChallenge.delayMs),
      '{{delay}}': timingChallenge.delayToken,
    }),
    { sessionGroupRole: 'probe', session },
  )
  const baseBaselineArgs =
    args.baseline !== undefined && args.baseline !== null
      ? normalizeArmTarget(host.defaultOrigin, args.baseline, {
          sessionGroupRole: 'setup',
          session,
        })
      : null
  const parity = checkDifferentialArmParity(
    host,
    'timing',
    baseControlArgs,
    baseVariantArgs,
    baseBaselineArgs,
  )
  if (!parity.ok) return parity
  const privPre = preflightPrivilegedPersona(host, 'timing', nonAuthz, baseVariantArgs)
  if (privPre) return { ok: false, response: privPre }
  return {
    ok: true,
    plan: {
      mode: 'timing',
      booleanPair: null,
      timingChallenge,
      boolParity: null,
      baseControlArgs,
      baseVariantArgs,
      baseBaselineArgs,
      differingParam: parity.differingParam,
      controlBoolArm: 'true',
      variantBoolArm: 'false',
      targetBind: targetBindingFromArgs(host, baseVariantArgs, parity.differingParam),
      startRound: 0,
    },
  }
}

export async function prepareBooleanPlan(
  host: ProveHandlerHost,
  args: Record<string, unknown>,
  nonce: string,
  session: string,
  rounds: number,
  nonAuthz: boolean,
): Promise<
  { ok: true; plan: PreparedDifferentialPlan } | { ok: false; response: Record<string, unknown> }
> {
  const styleParse = parseExplicitBooleanStyle(args.booleanStyle ?? args.boolean_style)
  if (!styleParse.ok) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        'boolean_style_invalid',
        'valid_boolean_style',
        styleParse.reason,
      ),
    }
  }
  const rawBoolBase = args.booleanBase ?? args.boolean_base ?? args.baseValue ?? args.base_value
  const hasPlaceholders = Boolean(
    hasAnyPlaceholder(args.control, BOOLEAN_PLACEHOLDERS) ||
    hasAnyPlaceholder(args.variant, BOOLEAN_PLACEHOLDERS) ||
    (args.baseline !== undefined && hasAnyPlaceholder(args.baseline, BOOLEAN_PLACEHOLDERS)),
  )
  if (typeof rawBoolBase === 'string' || hasPlaceholders) {
    const baseVal = typeof rawBoolBase === 'string' ? rawBoolBase : '1'
    if (baseVal.trim().length === 0) {
      return {
        ok: false,
        response: rejectDifferential(
          host,
          'boolean',
          'boolean_base_mismatch',
          'boolean_base_value_parity',
          'Boolean base value must be non-empty (empty-base standalone predicates are forbidden).',
        ),
      }
    }
    const explicitStyle = styleParse.style
    if (explicitStyle === null && hasPlaceholders) {
      return probeBooleanStyleLadder(host, args, nonce, session, baseVal, rounds, nonAuthz)
    }
    const chosenStyle: BooleanPairStyle = explicitStyle ?? 'numeric'
    const prep = prepareBooleanCandidate(host, args, session, baseVal, chosenStyle)
    if (!prep.ok) return prep
    const privPre = preflightPrivilegedPersona(host, 'boolean', nonAuthz, prep.plan.baseVariantArgs)
    if (privPre) return { ok: false, response: privPre }
    return {
      ok: true,
      plan: {
        ...prep.plan,
        booleanPairResolution: {
          style: chosenStyle,
          persona: armPersonaOf(prep.plan.baseVariantArgs),
          candidateMatrix: [],
        },
      },
    }
  }
  const baseControlArgs = normalizeArmTarget(host.defaultOrigin, args.control, {
    sessionGroupRole: 'control',
    session,
  })
  const baseVariantArgs = normalizeArmTarget(host.defaultOrigin, args.variant, {
    sessionGroupRole: 'probe',
    session,
  })
  const baseBaselineArgs =
    args.baseline !== undefined && args.baseline !== null
      ? normalizeArmTarget(host.defaultOrigin, args.baseline, {
          sessionGroupRole: 'setup',
          session,
        })
      : null
  const parity = checkDifferentialArmParity(
    host,
    'boolean',
    baseControlArgs,
    baseVariantArgs,
    baseBaselineArgs,
  )
  if (!parity.ok) return parity
  const privPre = preflightPrivilegedPersona(host, 'boolean', nonAuthz, baseVariantArgs)
  if (privPre) return { ok: false, response: privPre }
  const ctlP = paramMapFromArmArgs(baseControlArgs)
  const varP = paramMapFromArmArgs(baseVariantArgs)
  const baseP = baseBaselineArgs ? paramMapFromArmArgs(baseBaselineArgs) : null
  const boolParity = verifyBooleanArmBaseParity({
    controlValue: ctlP[parity.differingParam] ?? '',
    variantValue: varP[parity.differingParam] ?? '',
    ...(baseP ? { baselineValue: baseP[parity.differingParam] ?? '' } : {}),
  })
  if (!boolParity.ok) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        'boolean_base_mismatch',
        'boolean_base_value_parity',
        `Boolean base-value parity rejected: ${boolParity.reason}`,
        String(baseVariantArgs.path ?? ''),
        { differingParam: parity.differingParam },
      ),
    }
  }
  const controlBoolArm: 'true' | 'false' = boolParity.controlTruth === false ? 'false' : 'true'
  return {
    ok: true,
    plan: {
      mode: 'boolean',
      booleanPair: null,
      timingChallenge: null,
      boolParity,
      baseControlArgs,
      baseVariantArgs,
      baseBaselineArgs,
      differingParam: parity.differingParam,
      controlBoolArm,
      variantBoolArm: controlBoolArm === 'true' ? 'false' : 'true',
      targetBind: targetBindingFromArgs(host, baseVariantArgs, parity.differingParam),
      startRound: 0,
    },
  }
}

export function withDifferentialDiagnostics(
  host: ProveHandlerHost,
  verdict: Record<string, unknown>,
  stop: DifferentialRoundStop | null,
  rounds: number,
  persona: string | null,
): unknown {
  const advisory = privilegedPersonaAdvisory(persona)
  if (!stop && !advisory) return verdict
  const diag = stop ? differentialRoundStopDiagnostic(stop, rounds) : null
  const prior = Array.isArray(verdict.missingEvidence) ? (verdict.missingEvidence as string[]) : []
  const stats = asRecord(verdict.stats) ?? {}
  const { claim: _droppedClaim, ...rest } = verdict
  return host.scrubRecord({
    ...(diag ? rest : verdict),
    ...(diag
      ? {
          ok: false,
          confirmed: false,
          claims: [],
          rejectedBy: diag.token,
          missingEvidence: [...new Set([diag.token, ...prior])],
          stats: { ...stats, roundsRequested: rounds, roundsCompleted: stop!.round - 1 },
        }
      : {}),
    hint: [diag?.hint, advisory].filter(Boolean).join(' '),
    ...(advisory ? { personaAdvisory: advisory } : {}),
  })
}

export function finishTimingDifferential(
  a: DifferentialArms,
  timingChallenge: HostMintedTimingChallenge | null,
): unknown {
  const {
    host,
    args,
    rounds,
    message,
    controlExchanges,
    variantExchanges,
    controlIds,
    variantIds,
  } = a
  const maxPValue = Number(args.maxPValue ?? args.max_p_value ?? 0.05)
  const statusParity =
    new Set([...controlExchanges, ...variantExchanges].map(ex => ex.status)).size === 1
  const claim: Extract<VerifyClaim, { kind: 'timing' }> & {
    hostMintedTimingChallengeId?: string
    vulnClass?: string
  } = {
    kind: 'timing',
    controlIds,
    variantIds,
    minPairs: rounds,
    maxPValue,
    ...(timingChallenge
      ? {
          hostMintedTimingChallengeId: timingChallenge.challengeId,
          vulnClass: derivedTimingVulnClassForFamily(timingChallenge.family),
        }
      : {}),
    ...(message ? { message } : {}),
  }
  const check = evaluateClaim(host.transcript, claim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
  })
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!statusParity) missing.add('timing_status_parity')
  if (!timingChallenge) missing.add('host_minted_timing_challenge')
  const missingEvidence = [...missing]
  const ok =
    check.passed && statusParity && Boolean(timingChallenge) && missingEvidence.length === 0
  const doseOf = (s: number) => (ex: ProveHttpExchangeResult) => ({
    doseSeconds: s,
    exchangeId: ex.exchangeId,
    durationMs: ex.durationMs,
  })
  const kernelCustody = timingChallenge
    ? dispatchNonAuthzCustody(
        timingDoseCustodyRequest(host.transcript, timingChallenge.family, [
          ...controlExchanges.map(doseOf(0)),
          ...variantExchanges.map(doseOf(timingChallenge.delayMs / 1000)),
        ]),
      )
    : null
  const complete = controlIds.length >= rounds && variantIds.length >= rounds
  return host.scrubRecord({
    ok,
    confirmed: ok,
    ...(kernelCustody ? { kernelCustody } : {}),
    mode: 'timing',
    endpoint: variantExchanges[0]?.pathAndQuery ?? null,
    controlIds,
    variantIds,
    claim,
    claims: complete ? [claim] : [],
    ...(timingChallenge
      ? {
          hostTimingChallenge: timingChallenge,
          derivedVulnClass: derivedTimingVulnClassForFamily(timingChallenge.family),
        }
      : {}),
    stats: { ...(check.observed ?? {}), statusParity, differingParam: a.differingParam },
    exchanges: { control: controlExchanges, variant: variantExchanges },
    rejectedBy: ok ? null : 'timing',
    missingEvidence,
    transcriptSummary: [
      ...controlExchanges.map(ex => proofEntry('control', ex, `timing ${ex.durationMs}ms`)),
      ...variantExchanges.map(ex => proofEntry('probe', ex, `timing ${ex.durationMs}ms`)),
    ],
  })
}

export function finishBooleanDifferential(
  a: DifferentialArms,
  boolParity: ReturnType<typeof verifyBooleanArmBaseParity> | null,
  booleanPair: HostMintedBooleanPairChallenge | null,
): unknown {
  const {
    host,
    args,
    rounds,
    message,
    controlExchanges,
    variantExchanges,
    baselineExchanges,
    controlIds,
    variantIds,
  } = a
  const minDeltaTokens = Number(
    args.minDeltaTokens ??
      args.min_delta_tokens ??
      args.minSimilarityDelta ??
      args.min_similarity_delta ??
      1,
  )
  const maxSimilarity = Number(args.maxSimilarity ?? args.max_similarity ?? 1)
  const claim: Extract<VerifyClaim, { kind: 'structural_diff' }> = {
    kind: 'structural_diff',
    controlIds,
    variantIds,
    minRounds: rounds,
    minDeltaTokens,
    maxSimilarity,
    ...(message ? { message } : {}),
  }
  const workerDiff = evaluateWorkerStructuralDiff(
    controlExchanges.map(ex => ex.body),
    variantExchanges.map(ex => ex.body),
    {
      minDeltaTokens,
      maxSimilarity,
      digestKey: host.diffDigestKey ?? randomBytes(32).toString('hex'),
    },
  )
  let baselineOk = true
  if (
    baselineExchanges.length > 0 &&
    boolParity?.ok &&
    (boolParity.controlTruth === true || boolParity.variantTruth === true)
  ) {
    const normBase = baselineExchanges.map(ex => normalizeStructuralTokens(ex.body))
    const trueBodies = (boolParity.controlTruth === true ? controlExchanges : variantExchanges).map(
      ex => normalizeStructuralTokens(ex.body),
    )
    const stableBase = !normBase.some(
      b => !structuralDiffNormalized(normBase[0]!, b).normalizedEqual,
    )
    baselineOk =
      stableBase &&
      trueBodies.length > 0 &&
      structuralDiffNormalized(normBase[0]!, trueBodies[0]!).normalizedEqual
  }
  const cx = (ex: ProveHttpExchangeResult) => custodyExchangeOf(host.transcript, ex)
  const controlIsTrue = boolParity?.ok === true && boolParity.controlTruth === true
  const queryCustody =
    booleanPair && baselineExchanges[0]
      ? queryDiffCustodyRequest({
          vulnClass: queryDiffVulnClassOf(
            typeof args.vulnClass === 'string' ? args.vulnClass : undefined,
          ),
          baseline: cx(baselineExchanges[0]),
          trueArms: (controlIsTrue ? controlExchanges : variantExchanges).map(cx),
          falseArms: (controlIsTrue ? variantExchanges : controlExchanges).map(cx),
        })
      : null
  const kernelCustody = queryCustody ? dispatchNonAuthzCustody(queryCustody) : null
  const complete = controlIds.length >= rounds && variantIds.length >= rounds
  const check = evaluateClaim(host.transcript, claim, {
    factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }),
  })
  const obs = check.observed ?? {}
  const ok =
    complete &&
    workerDiff.passed &&
    check.passed &&
    baselineOk &&
    kernelCustody?.confirmed !== false
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!workerDiff.passed) {
    missing.add(workerDiff.stableDeltaCount === 0 ? 'stable_variant_delta' : 'arm_differential')
  }
  if (!baselineOk) missing.add('boolean_true_matches_baseline')
  if (kernelCustody && !kernelCustody.confirmed) missing.add(custodyMissingEvidence(kernelCustody))
  return host.scrubRecord({
    ok,
    confirmed: ok,
    mode: 'boolean',
    endpoint: variantExchanges[0]?.pathAndQuery ?? null,
    controlIds,
    variantIds,
    ...(baselineExchanges.length > 0
      ? { baselineIds: baselineExchanges.map(ex => ex.exchangeId) }
      : {}),
    ...(booleanPair ? { hostBooleanPair: booleanPair } : {}),
    ...(a.booleanPairResolution ? { booleanPairResolution: a.booleanPairResolution } : {}),
    ...(kernelCustody ? { kernelCustody } : {}),
    ...(complete ? { claim, claims: [claim] } : { claims: [] }),
    stats: {
      stableDeltaCount: workerDiff.stableDeltaCount,
      stableDeltaDigests: workerDiff.stableDeltaDigests,
      similarity: workerDiff.similarity,
      rounds,
      stableControl: workerDiff.stableControl,
      stableVariant: workerDiff.stableVariant,
      differingParam: a.differingParam,
      ...(boolParity?.ok && boolParity.sharedBase !== null
        ? { sharedBase: boolParity.sharedBase }
        : {}),
      ...(baselineExchanges.length > 0 ? { baselineMatchesTrue: baselineOk } : {}),
    },
    exchanges: {
      ...(baselineExchanges.length > 0 ? { baseline: baselineExchanges } : {}),
      control: controlExchanges,
      variant: variantExchanges,
    },
    rejectedBy: ok
      ? null
      : typeof obs.rejectedBy === 'string'
        ? obs.rejectedBy
        : !baselineOk
          ? 'boolean_baseline_mismatch'
          : 'structural_diff',
    missingEvidence: ok ? [] : [...missing],
    transcriptSummary: [
      ...baselineExchanges.map(ex => proofEntry('setup', ex, 'boolean_baseline')),
      ...controlExchanges.map(ex => proofEntry('control', ex)),
      ...variantExchanges.map(ex => proofEntry('probe', ex)),
    ],
  })
}
