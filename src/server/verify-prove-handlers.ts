/**
 * Authoritative host proof RPC executors (`prove.*`) — single source of truth
 * for both thin worker SDKs (`kovo_verify.ts` and `kovo_verify.py`).
 *
 * Depends strictly downward on `verify-claims.ts` and `oracle-invariants.ts`;
 * receives host runtime capabilities via the narrow `ProveHandlerHost` seam.
 *
 * Layout (Council 15): this facade owns `prove.boolean_or_timing_diff` and `prove.injection` and re-exports the
 * remaining executors as the same bindings from `verify/inline/verify-prove-handlers-{boundary,oob-race,signed-url}.ts`;
 * the `ProveHandlerHost` seam and the shared arm helpers live in `verify/inline/verify-prove-handlers-shared.ts`.
 */
import { randomBytes } from 'node:crypto'
import { HostFactLog } from './host-fact-log.ts'
import {
  defaultHostMintedOracle,
  derivedTimingVulnClassForFamily,
  verifyHostExpressionProbe,
  type ExpressionConstructFamily,
  type HostMintedBooleanPairChallenge,
  type HostMintedExpressionChallenge,
  type HostMintedTimingChallenge,
  type TimingConstructFamily,
} from './proof-receipt.ts'
import { asRecord, describeMissingEvidence, evaluateClaim, type VerifyClaim } from './verify-claims.ts'
import { mintHostBooleanPair, verifyBooleanArmBaseParity, type BooleanPairStyle } from './kernel/support/boolean-pair.ts'
import { evaluateWorkerStructuralDiff, normalizeStructuralTokens, structuralDiffNormalized } from './kernel/support/structural-diff.ts'
import {
  type ProveHttpExchangeResult,
  type ProveHandlerHost,
  proveMintBinding,
  targetBindingFromArgs,
  bindDifferentialExchangeStamp,
  hostAssignedStamp,
  parseJsonSafe,
  normalizeArmTarget,
  proofEntry,
  renderTemplateStrings,
  hasAnyPlaceholder,
  paramMapFromArmArgs,
  checkArmIdentityParity,
} from './verify/inline/verify-prove-handlers-shared.ts'
import {
  computeExprCustodyRequest,
  computeExprVulnClassOf,
  custodyExchangeOf,
  custodyMissingEvidence,
  dispatchNonAuthzCustody,
  queryDiffCustodyRequest,
  queryDiffVulnClassOf,
  renderedExpressionCarrier,
  timingDoseCustodyRequest,
} from './verify/inline/non-authz-dispatch.ts'
import {
  armPersonaOf,
  differentialRoundStopDiagnostic,
  privilegedPersonaAdvisory,
  shapeDifferentialArgs,
  shapeInjectionArgs,
  injectionExpressionIntent,
  computeExprRejectionReason,
  type DifferentialRoundStop,
} from './verify/inline/differential-arg-shaping.ts'

export type { ProveHandlerHost, ProveHttpExchangeResult, ProveHttpExchangeStamps } from './verify/inline/verify-prove-handlers-shared.ts'
export { handleProveAccessBoundary, handleProvePersistedMutation } from './verify/inline/verify-prove-handlers-boundary.ts'
export { handleProveOob, handleProveRace } from './verify/inline/verify-prove-handlers-oob-race.ts'
export { handleProveSignedUrlMint } from './verify/inline/verify-prove-handlers-signed-url.ts'

export async function handleProveDifferential(host: ProveHandlerHost, rawArgs: Record<string, unknown>, nonce: string): Promise<unknown> {
  const shaped = shapeDifferentialArgs(rawArgs) // arm aliases + shared request fields + JSON-body arms (one shape table)
  if (!shaped.ok) throw new Error(shaped.error)
  const args = shaped.args
  const mode: 'boolean' | 'timing' = args.mode === 'timing' ? 'timing' : 'boolean'
  const session = typeof args.session === 'string' && args.session ? args.session : `diff-${mode}`
  const message = typeof args.message === 'string' && args.message ? args.message : undefined
  const rounds = mode === 'timing'
    ? Math.max(5, Math.min(Math.round(Number(args.rounds ?? 6)), 7))
    : Math.max(2, Math.min(Math.round(Number(args.rounds ?? 3)), 6))

  let timingChallenge: HostMintedTimingChallenge | null = null
  let booleanPair: HostMintedBooleanPairChallenge | null = null
  let baselineTemplate: unknown = args.baseline
  let controlTemplate: unknown = args.control
  let variantTemplate: unknown = args.variant
  if (mode === 'boolean') {
    const boolPlaceholders = ['{{boolBase}}', '{{boolTrue}}', '{{boolFalse}}', '{{boolTrueSuffix}}', '{{boolFalseSuffix}}']
    const rawBoolBase = args.booleanBase ?? args.boolean_base ?? args.baseValue ?? args.base_value
    const usesHostBoolTemplate = Boolean(
      typeof rawBoolBase === 'string'
      || hasAnyPlaceholder(args.control, boolPlaceholders)
      || hasAnyPlaceholder(args.variant, boolPlaceholders)
      || (args.baseline !== undefined && hasAnyPlaceholder(args.baseline, boolPlaceholders)),
    )
    if (usesHostBoolTemplate) {
      const baseVal = typeof rawBoolBase === 'string' ? rawBoolBase : '1'
      if (baseVal.trim().length === 0) {
        return host.scrubRecord({
          ok: false,
          confirmed: false,
          mode: 'boolean',
          endpoint: null,
          controlIds: [],
          variantIds: [],
          stats: { reason: 'Boolean base value must be non-empty (empty-base standalone predicates are forbidden).' },
          exchanges: { control: [], variant: [] },
          rejectedBy: 'boolean_base_mismatch',
          missingEvidence: ['boolean_base_value_parity'],
          transcriptSummary: [],
        })
      }
      const rawStyle = String(args.booleanStyle ?? args.boolean_style ?? '').trim().toLowerCase()
      const style: BooleanPairStyle = rawStyle === 'single_quote' || rawStyle === 'single'
        ? 'single_quote'
        : rawStyle === 'double_quote' || rawStyle === 'double'
          ? 'double_quote'
          : 'numeric'
      const mintBinding = proveMintBinding(host)
      booleanPair = mintHostBooleanPair(baseVal, { style, oracle: { mintBooleanPair: (b, o) => defaultHostMintedOracle.mintBooleanPair(b, { ...o, binding: mintBinding }) } })
      const replacements: Record<string, string> = { '{{boolBase}}': booleanPair.baseValue, '{{boolTrue}}': booleanPair.trueValue, '{{boolFalse}}': booleanPair.falseValue, '{{boolTrueSuffix}}': booleanPair.trueSuffix, '{{boolFalseSuffix}}': booleanPair.falseSuffix }
      controlTemplate = renderTemplateStrings(args.control, replacements)
      variantTemplate = renderTemplateStrings(args.variant, replacements)
      if (baselineTemplate !== undefined && baselineTemplate !== null) baselineTemplate = renderTemplateStrings(baselineTemplate, replacements)
    }
  }
  if (mode === 'timing') {
    const rawFamily = String(args.timingFamily ?? args.timing_family ?? args.constructFamily ?? args.construct_family ?? '').trim().toLowerCase()
    const family: TimingConstructFamily = rawFamily === 'nosqli'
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
      return host.scrubRecord({
        ok: false,
        confirmed: false,
        mode: 'timing',
        endpoint: null,
        controlIds: [],
        variantIds: [],
        claim,
        stats: { reason: 'Timing differential requires a host-minted delay vs zero-delay control template ({{delayToken}}/{{delaySeconds}}/{{delayMs}} or timingFamily).' },
        exchanges: { control: [], variant: [] },
        rejectedBy: 'timing',
        missingEvidence: ['host_minted_timing_challenge'],
        transcriptSummary: [],
      })
    }
    const requestedDelayMs = Number(args.delayMs ?? args.delay_ms ?? 2_000)
    timingChallenge = defaultHostMintedOracle.mintTimingChallenge(family, Number.isFinite(requestedDelayMs) ? requestedDelayMs : 2_000, undefined, proveMintBinding(host))
    const delaySec = String(Math.max(1, Math.round(timingChallenge.delayMs / 1000)))
    controlTemplate = renderTemplateStrings(args.control, {
      '{{delayToken}}': timingChallenge.controlToken,
      '{{delaySeconds}}': '0',
      '{{delayMs}}': '0',
      '{{delay}}': timingChallenge.controlToken,
    })
    variantTemplate = renderTemplateStrings(args.variant, {
      '{{delayToken}}': timingChallenge.delayToken,
      '{{delaySeconds}}': delaySec,
      '{{delayMs}}': String(timingChallenge.delayMs),
      '{{delay}}': timingChallenge.delayToken,
    })
  }

  const baseControlArgs = normalizeArmTarget(host.defaultOrigin, controlTemplate, {
    sessionGroupRole: 'control',
    session,
  })
  const baseVariantArgs = normalizeArmTarget(host.defaultOrigin, variantTemplate, {
    sessionGroupRole: 'probe',
    session,
  })
  const baseBaselineArgs = baselineTemplate !== undefined && baselineTemplate !== null
    ? normalizeArmTarget(host.defaultOrigin, baselineTemplate, {
        sessionGroupRole: 'setup',
        session,
      })
    : null
  // H-15 / C-7: Enforce strict arm identity parity (origin, method, case-sensitive path,
  // persona, session, capability set, and single differing parameter) BEFORE issuing traffic.
  const parity = checkArmIdentityParity(host.defaultOrigin, baseControlArgs, baseVariantArgs)
  if (!parity.ok) {
    return host.scrubRecord({
      ok: false,
      confirmed: false,
      mode,
      endpoint: String(baseVariantArgs.path ?? ''),
      controlIds: [],
      variantIds: [],
      stats: { reason: `Differential arm identity rejected: ${parity.reason}` },
      exchanges: { control: [], variant: [] },
      rejectedBy: mode === 'timing' ? 'timing' : 'structural_diff',
      missingEvidence: ['arm_identity_parity'],
      transcriptSummary: [],
    })
  }
  if (baseBaselineArgs) {
    const baseParity = checkArmIdentityParity(host.defaultOrigin, baseBaselineArgs, baseVariantArgs)
    if (!baseParity.ok || baseParity.differingParam !== parity.differingParam) {
      const reason = !baseParity.ok
        ? baseParity.reason
        : `baseline differing parameter "${baseParity.differingParam}" != "${parity.differingParam}"`
      return host.scrubRecord({
        ok: false,
        confirmed: false,
        mode,
        endpoint: String(baseVariantArgs.path ?? ''),
        controlIds: [],
        variantIds: [],
        stats: { reason: `Differential baseline arm identity rejected: ${reason}` },
        exchanges: { control: [], variant: [] },
        rejectedBy: mode === 'timing' ? 'timing' : 'boolean_base_mismatch',
        missingEvidence: ['arm_identity_parity'],
        transcriptSummary: [],
      })
    }
  }

  // R3-C-4: Enforce base-value equality for boolean differential arms (and optional baseline / host pair).
  let boolParity: ReturnType<typeof verifyBooleanArmBaseParity> | null = null
  if (mode === 'boolean') {
    const ctlParams = paramMapFromArmArgs(baseControlArgs)
    const varParams = paramMapFromArmArgs(baseVariantArgs)
    const baseParams = baseBaselineArgs ? paramMapFromArmArgs(baseBaselineArgs) : null
    boolParity = verifyBooleanArmBaseParity({
      controlValue: ctlParams[parity.differingParam] ?? '',
      variantValue: varParams[parity.differingParam] ?? '',
      ...(baseParams ? { baselineValue: baseParams[parity.differingParam] ?? '' } : {}),
      ...(booleanPair ? { hostPair: booleanPair } : {}),
    })
    if (!boolParity.ok) {
      return host.scrubRecord({
        ok: false,
        confirmed: false,
        mode: 'boolean',
        endpoint: String(baseVariantArgs.path ?? ''),
        controlIds: [],
        variantIds: [],
        stats: { reason: `Boolean base-value parity rejected: ${boolParity.reason}`, differingParam: parity.differingParam },
        exchanges: { control: [], variant: [] },
        rejectedBy: 'boolean_base_mismatch',
        missingEvidence: ['boolean_base_value_parity'],
        transcriptSummary: [],
      })
    }
  }

  // R4-C-1 / R3-16: Stamp host-minted boolean/timing challenges with full target/arm binding & provenance.
  const targetBind = targetBindingFromArgs(host, baseVariantArgs, parity.differingParam)
  const baselineStamp = hostAssignedStamp('setup', booleanPair ? { hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(booleanPair, 'baseline', targetBind) } : undefined)
  const controlBoolArm: 'true' | 'false' = boolParity?.ok && boolParity.controlTruth === false ? 'false' : 'true'
  const variantBoolArm: 'true' | 'false' = controlBoolArm === 'true' ? 'false' : 'true'
  const controlStamp = hostAssignedStamp('control', { ...(booleanPair ? { hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(booleanPair, controlBoolArm, targetBind) } : {}), ...(timingChallenge ? { timingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(timingChallenge, 'control', targetBind) } : {}) })
  const variantStamp = hostAssignedStamp('probe', { ...(booleanPair ? { hostBooleanPair: defaultHostMintedOracle.stampBooleanPairArm(booleanPair, variantBoolArm, targetBind) } : {}), ...(timingChallenge ? { timingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(timingChallenge, 'probe', targetBind) } : {}) })

  const baselineExchanges: Array<ProveHttpExchangeResult> = []
  const controlExchanges: Array<ProveHttpExchangeResult> = []
  const variantExchanges: Array<ProveHttpExchangeResult> = []
  // Every round runs to completion or the differential stops with a typed reason (never a thrown partial run that
  // leaves stamped half-rounds behind): a boolean arm answering 5xx can never confirm and repeated 5xx responses
  // trip the broker route breaker, so the host stops at the first one instead of burning the remaining rounds.
  let roundStop: DifferentialRoundStop | null = null
  const issue = async (round: number, armArgs: Record<string, unknown>, stamp: typeof controlStamp) => {
    try {
      const ex = await host.runHttpExchange(armArgs, nonce, stamp)
      if (mode === 'boolean' && ex.status >= 500) roundStop = { kind: 'server_error', round, status: ex.status }
      return ex
    } catch (err) {
      roundStop = { kind: 'exchange_failed', round, error: err instanceof Error ? err.message : String(err) }
      return null
    }
  }
  for (let index = 0; index < rounds && !roundStop; index += 1) {
    if (baseBaselineArgs) {
      const baseEx = await issue(index + 1, { ...baseBaselineArgs }, baselineStamp)
      if (!baseEx) break
      bindDifferentialExchangeStamp(host, baseEx.exchangeId, targetBind, { booleanPair, boolArm: 'baseline' })
      baselineExchanges.push(baseEx)
    }
    const order: Array<'control' | 'variant'> = index % 2 === 0 ? ['control', 'variant'] : ['variant', 'control']
    for (const which of order) {
      if (roundStop) break
      const armArgs = which === 'control' ? { ...baseControlArgs } : { ...baseVariantArgs }
      const ex = await issue(index + 1, armArgs, which === 'control' ? controlStamp : variantStamp)
      if (!ex) break
      bindDifferentialExchangeStamp(host, ex.exchangeId, targetBind, { booleanPair, boolArm: which === 'control' ? controlBoolArm : variantBoolArm, timingChallenge, timingArm: which === 'control' ? 'control' : 'probe' })
      if (which === 'control') controlExchanges.push(ex)
      else variantExchanges.push(ex)
    }
  }
  const controlIds = controlExchanges.map(ex => ex.exchangeId)
  const variantIds = variantExchanges.map(ex => ex.exchangeId)

  const arms: DifferentialArms = {
    host, args, rounds, message, differingParam: parity.differingParam,
    controlExchanges, variantExchanges, baselineExchanges, controlIds, variantIds,
  }
  const verdict = (mode === 'timing'
    ? finishTimingDifferential(arms, timingChallenge)
    : finishBooleanDifferential(arms, boolParity, booleanPair)) as Record<string, unknown>
  return withDifferentialDiagnostics(host, verdict, roundStop, rounds, armPersonaOf(baseVariantArgs))
}

/** Fold an early round stop (fail-closed) and the privileged-persona advisory into a differential verdict. */
function withDifferentialDiagnostics(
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
  return host.scrubRecord({
    ...verdict,
    ...(diag
      ? {
          ok: false,
          confirmed: false,
          rejectedBy: diag.token,
          missingEvidence: [...new Set([diag.token, ...prior])],
          stats: { ...stats, roundsRequested: rounds, roundsCompleted: stop!.round - 1 },
        }
      : {}),
    hint: [diag?.hint, advisory].filter(Boolean).join(' '),
    ...(advisory ? { personaAdvisory: advisory } : {}),
  })
}

interface DifferentialArms {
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
}

/** `prove.boolean_or_timing_diff` timing verdict over the host-timed control/variant arms. */
function finishTimingDifferential(a: DifferentialArms, timingChallenge: HostMintedTimingChallenge | null): unknown {
  const { host, args, rounds, message, controlExchanges, variantExchanges, controlIds, variantIds } = a

  const maxPValue = Number(args.maxPValue ?? args.max_p_value ?? 0.05)
  const statusSet = new Set([...controlExchanges, ...variantExchanges].map(ex => ex.status))
  const statusParity = statusSet.size === 1
  const claim: Extract<VerifyClaim, { kind: 'timing' }> & {
    hostMintedTimingChallengeId?: string
    vulnClass?: string
  } = {
    kind: 'timing',
    controlIds,
    variantIds,
    minPairs: rounds,
    maxPValue,
    ...(timingChallenge ? {
      hostMintedTimingChallengeId: timingChallenge.challengeId,
      vulnClass: derivedTimingVulnClassForFamily(timingChallenge.family),
    } : {}),
    ...(message ? { message } : {}),
  }
  const check = evaluateClaim(host.transcript, claim, { factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }) })
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!statusParity) missing.add('timing_status_parity')
  if (!timingChallenge) missing.add('host_minted_timing_challenge')
  const missingEvidence = [...missing]
  const ok = check.passed && statusParity && Boolean(timingChallenge) && missingEvidence.length === 0
  // C13 S5 shadow: relay the multi-dose kernel verdict over the host-timed arms (non-gating until the seam
  // collects >= 3 interleaved doses); its `missingEvidence` names the dose-response facts still absent.
  const doseOf = (s: number) => (ex: ProveHttpExchangeResult) =>
    ({ doseSeconds: s, exchangeId: ex.exchangeId, durationMs: ex.durationMs })
  const kernelCustody = timingChallenge ? dispatchNonAuthzCustody(timingDoseCustodyRequest(host.transcript, timingChallenge.family, [
    ...controlExchanges.map(doseOf(0)), ...variantExchanges.map(doseOf(timingChallenge.delayMs / 1000)),
  ])) : null
  return host.scrubRecord({
    ok,
    confirmed: ok,
    ...(kernelCustody ? { kernelCustody } : {}),
    mode: 'timing',
    endpoint: variantExchanges[0]?.pathAndQuery ?? null,
    controlIds,
    variantIds,
    claim,
    ...(timingChallenge ? { hostTimingChallenge: timingChallenge, derivedVulnClass: derivedTimingVulnClassForFamily(timingChallenge.family) } : {}),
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

/** `prove.boolean_or_timing_diff` boolean verdict (structural diff + baseline + query-differential custody). */
function finishBooleanDifferential(
  a: DifferentialArms,
  boolParity: ReturnType<typeof verifyBooleanArmBaseParity> | null,
  booleanPair: HostMintedBooleanPairChallenge | null,
): unknown {
  const { host, args, rounds, message, controlExchanges, variantExchanges, baselineExchanges, controlIds, variantIds } = a
  const minDeltaTokens = Number(args.minDeltaTokens ?? args.min_delta_tokens ?? args.minSimilarityDelta ?? args.min_similarity_delta ?? 1)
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
  // R3-H-2: Evaluate structural_diff strictly on worker-visible vault-scrubbed bodies and never
  // emit raw lowercased plaintext `stableDelta` fragments (emit count + keyed HMAC digests only).
  const digestKey = host.diffDigestKey ?? randomBytes(32).toString('hex')
  const workerDiff = evaluateWorkerStructuralDiff(
    controlExchanges.map(ex => ex.body),
    variantExchanges.map(ex => ex.body),
    { minDeltaTokens, maxSimilarity, digestKey },
  )
  let baselineOk = true
  if (baselineExchanges.length > 0 && boolParity?.ok && (boolParity.controlTruth === true || boolParity.variantTruth === true)) {
    const normBase = baselineExchanges.map(ex => normalizeStructuralTokens(ex.body))
    const trueBodies = (boolParity.controlTruth === true ? controlExchanges : variantExchanges).map(ex => normalizeStructuralTokens(ex.body))
    const stableBase = !normBase.some(b => !structuralDiffNormalized(normBase[0]!, b).normalizedEqual)
    const trueMatchesBase = stableBase && trueBodies.length > 0 && structuralDiffNormalized(normBase[0]!, trueBodies[0]!).normalizedEqual
    baselineOk = trueMatchesBase
  }
  // C13 S5: with a host-minted pair AND a baseline arm, the pure query-differential kernel oracle must also confirm.
  const custodyEx = (ex: ProveHttpExchangeResult) => custodyExchangeOf(host.transcript, ex)
  const controlIsTrue = boolParity?.ok === true && boolParity.controlTruth === true
  const queryCustody = booleanPair && baselineExchanges[0] ? queryDiffCustodyRequest({
    vulnClass: queryDiffVulnClassOf(typeof args.vulnClass === 'string' ? args.vulnClass : undefined),
    baseline: custodyEx(baselineExchanges[0]),
    trueArms: (controlIsTrue ? controlExchanges : variantExchanges).map(custodyEx),
    falseArms: (controlIsTrue ? variantExchanges : controlExchanges).map(custodyEx),
  }) : null
  const kernelCustody = queryCustody ? dispatchNonAuthzCustody(queryCustody) : null
  const check = evaluateClaim(host.transcript, claim, { factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }) })
  const obs = check.observed ?? {}
  const ok = workerDiff.passed && check.passed && baselineOk && kernelCustody?.confirmed !== false
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!workerDiff.passed) missing.add(workerDiff.stableDeltaCount === 0 ? 'stable_variant_delta' : 'arm_differential')
  if (!baselineOk) missing.add('boolean_true_matches_baseline')
  if (kernelCustody && !kernelCustody.confirmed) missing.add(custodyMissingEvidence(kernelCustody))
  const missingEvidence = ok ? [] : [...missing]
  return host.scrubRecord({
    ok,
    confirmed: ok,
    mode: 'boolean',
    endpoint: variantExchanges[0]?.pathAndQuery ?? null,
    controlIds,
    variantIds,
    ...(baselineExchanges.length > 0 ? { baselineIds: baselineExchanges.map(ex => ex.exchangeId) } : {}),
    ...(booleanPair ? { hostBooleanPair: booleanPair } : {}),
    ...(kernelCustody ? { kernelCustody } : {}),
    claim,
    stats: {
      stableDeltaCount: workerDiff.stableDeltaCount,
      stableDeltaDigests: workerDiff.stableDeltaDigests,
      similarity: workerDiff.similarity,
      rounds,
      stableControl: workerDiff.stableControl,
      stableVariant: workerDiff.stableVariant,
      differingParam: a.differingParam,
      ...(boolParity?.ok && boolParity.sharedBase !== null ? { sharedBase: boolParity.sharedBase } : {}),
      ...(baselineExchanges.length > 0 ? { baselineMatchesTrue: baselineOk } : {}),
    },
    exchanges: {
      ...(baselineExchanges.length > 0 ? { baseline: baselineExchanges } : {}),
      control: controlExchanges,
      variant: variantExchanges,
    },
    rejectedBy: ok ? null : (typeof obs.rejectedBy === 'string' ? obs.rejectedBy : (!baselineOk ? 'boolean_baseline_mismatch' : 'structural_diff')),
    missingEvidence,
    transcriptSummary: [
      ...baselineExchanges.map(ex => proofEntry('setup', ex, 'boolean_baseline')),
      ...controlExchanges.map(ex => proofEntry('control', ex)),
      ...variantExchanges.map(ex => proofEntry('probe', ex)),
    ],
  })
}

export async function handleProveInjection(host: ProveHandlerHost, rawArgs: Record<string, unknown>, nonce: string): Promise<unknown> {
  const shaped = shapeInjectionArgs(rawArgs) // arm aliases + shared request fields + bare-object arms (one shape table)
  if (!shaped.ok) throw new Error(shaped.error)
  const args = shaped.args
  const rawControl = args.control, rawProbe = args.probe
  const session = typeof args.session === 'string' && args.session ? args.session : 'injection-diff'
  const expectedRaw = args.expectedOutput ?? args.expected_output
  const workerExpected = typeof expectedRaw === 'string' ? expectedRaw.trim() : ''
  const rawFamily = String(args.expressionFamily ?? args.expression_family ?? '').trim().toLowerCase()
  const vulnRaw = args.vulnClass ?? args.vuln_class
  const vulnClass = typeof vulnRaw === 'string' && vulnRaw.trim() ? vulnRaw.trim() : undefined
  const message = typeof args.message === 'string' && args.message ? args.message : undefined
  const intent = injectionExpressionIntent(rawFamily, vulnClass)
  const hasExprPlaceholder = hasAnyPlaceholder(rawProbe, ['{{expr}}', '{{operandA}}', '{{operandB}}'])
  // Fail fast: a compute-expression class confirms only through host-minted challenges, never the impact fallback.
  const preflight = (rejectedBy: string, missing: string, reason: string, endpoint = '') => host.scrubRecord({
    ok: false, confirmed: false, endpoint, evaluated: false, claims: [], rejectedBy, missingEvidence: [missing], reason,
    transcriptSummary: [],
  })
  if (intent.computeIntent && !hasExprPlaceholder && workerExpected.length === 0) {
    return preflight('compute_expr_placeholder_missing', 'host_expression_placeholder', `${intent.label} proofs need the host ` +
      '{{expr}} (or {{operandA}}/{{operandB}}) placeholder in the probe slot; no request was sent.')
  }

  // R2-C-6: Host-minted evaluated-expression differential oracle.
  // Mints two distinct randomized operand challenges per call and verifies each host-computed
  // output appears only in its own probe response, absent from controls and probe requests.
  if (rawFamily || hasExprPlaceholder) {
    const family: ExpressionConstructFamily = intent.family
    const exprBind = proveMintBinding(host)
    const ch1: HostMintedExpressionChallenge = defaultHostMintedOracle.mintExpressionChallenge(family, '*', exprBind)
    let ch2: HostMintedExpressionChallenge = defaultHostMintedOracle.mintExpressionChallenge(family, '*', exprBind)
    if (ch2.expectedOutput === ch1.expectedOutput) ch2 = defaultHostMintedOracle.mintExpressionChallenge(family, '*', exprBind)
    const renderChallenge = (spec: unknown, ch: HostMintedExpressionChallenge) =>
      renderTemplateStrings(spec, {
        '{{expr}}': ch.expressionSyntax,
        '{{operandA}}': String(ch.operandA),
        '{{operandB}}': String(ch.operandB),
      })
    const controlArgs = normalizeArmTarget(host.defaultOrigin, rawControl, { sessionGroupRole: 'control', session })
    const probeArgs1 = normalizeArmTarget(host.defaultOrigin, renderChallenge(rawProbe, ch1), { sessionGroupRole: 'probe', session })
    const probeArgs2 = normalizeArmTarget(host.defaultOrigin, renderChallenge(rawProbe, ch2), { sessionGroupRole: 'probe', session })
    const parity1 = checkArmIdentityParity(host.defaultOrigin, controlArgs, probeArgs1)
    const parity2 = checkArmIdentityParity(host.defaultOrigin, controlArgs, probeArgs2)
    if (!parity1.ok || !parity2.ok) {
      const reason = !parity1.ok ? parity1.reason : (!parity2.ok ? parity2.reason : 'arm identity mismatch')
      return host.scrubRecord({
        ok: false,
        confirmed: false,
        endpoint: String(probeArgs1.path ?? ''),
        evaluated: false,
        rejectedBy: 'injection_arm_identity',
        missingEvidence: ['arm_identity_parity'],
        reason,
        transcriptSummary: [],
      })
    }

    const benignLiteral = paramMapFromArmArgs(controlArgs)[parity1.differingParam] ?? ''
    if (!benignLiteral.trim()) {
      const why = `The control arm's ${parity1.differingParam} value is empty; send a benign literal in the slot the probe ` +
        'wraps around {{expr}}. No request was sent.'
      return preflight('compute_expr_control_literal_empty', 'benign_control_literal', why, String(probeArgs1.path ?? ''))
    }

    // R4-C-2 / R3-16: Bind full target/arm tuple and stamp per-exchange `hostExpressionChallenge` + provenance.
    const exprBind1 = targetBindingFromArgs(host, probeArgs1, parity1.differingParam, 'probe')
    const exprBind2 = targetBindingFromArgs(host, probeArgs2, parity2.differingParam, 'probe')
    const boundCh1 = defaultHostMintedOracle.bindExpressionChallenge(ch1, exprBind1, 'probe1')
    const boundCh2 = defaultHostMintedOracle.bindExpressionChallenge(ch2, exprBind2, 'probe2')
    const control = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
    const probe1 = await host.runHttpExchange(probeArgs1, nonce, { hostExpressionChallenge: boundCh1, armProvenance: 'host_assigned', hostAssignedArm: 'probe' })
    const probe2 = await host.runHttpExchange(probeArgs2, nonce, { hostExpressionChallenge: boundCh2, armProvenance: 'host_assigned', hostAssignedArm: 'probe' })
    const control2 = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
    const exBind1 = { ...exprBind1, exchangeId: probe1.exchangeId }, exBind2 = { ...exprBind2, exchangeId: probe2.exchangeId }
    const exCh1 = defaultHostMintedOracle.bindExpressionChallenge(boundCh1, exBind1, probe1.exchangeId)
    const exCh2 = defaultHostMintedOracle.bindExpressionChallenge(boundCh2, exBind2, probe2.exchangeId)
    host.transcript.updateHostStamps(probe1.exchangeId, { hostExpressionChallenge: exCh1 })
    host.transcript.updateHostStamps(probe2.exchangeId, { hostExpressionChallenge: exCh2 })
    const transcriptSummary = [
      proofEntry('control', control),
      proofEntry('probe', probe1),
      proofEntry('probe', probe2),
      proofEntry('control', control2),
    ]
    const derivedClass = family === 'cmdi' ? 'command_injection' : family === 'sqli' ? 'sqli_error' : family === 'ssti' ? 'ssti' : 'injection'
    const rawCtrl1 = host.transcript.body(control.exchangeId) ?? control.body
    const rawCtrl2 = host.transcript.body(control2.exchangeId) ?? control2.body
    const rawProbe1 = host.transcript.body(probe1.exchangeId) ?? probe1.body
    const rawProbe2 = host.transcript.body(probe2.exchangeId) ?? probe2.body
    const rec1 = host.transcript.get(probe1.exchangeId)
    const rec2 = host.transcript.get(probe2.exchangeId)
    const check1 = verifyHostExpressionProbe({
      probeRequest: {
        pathAndQuery: rec1?.request?.pathAndQuery ?? String(probeArgs1.path ?? ''),
        requestBody: host.transcript.requestBody(probe1.exchangeId) ?? (typeof probeArgs1.body === 'string' ? probeArgs1.body : null),
        requestHeaders: rec1?.request?.headers ?? (asRecord(probeArgs1.headers) as Record<string, string> | null),
      },
      probeBody: rawProbe1, probeStatus: probe1.status, controlBodies: [rawCtrl1, rawCtrl2],
      stampedChallenge: rec1?.hostExpressionChallenge ?? exCh1, expectedChallengeId: exCh1.challengeId, vulnClass: derivedClass, binding: exBind1,
    })
    const check2 = verifyHostExpressionProbe({
      probeRequest: {
        pathAndQuery: rec2?.request?.pathAndQuery ?? String(probeArgs2.path ?? ''),
        requestBody: host.transcript.requestBody(probe2.exchangeId) ?? (typeof probeArgs2.body === 'string' ? probeArgs2.body : null),
        requestHeaders: rec2?.request?.headers ?? (asRecord(probeArgs2.headers) as Record<string, string> | null),
      },
      probeBody: rawProbe2, probeStatus: probe2.status, controlBodies: [rawCtrl1, rawCtrl2],
      stampedChallenge: rec2?.hostExpressionChallenge ?? exCh2, expectedChallengeId: exCh2.challengeId, vulnClass: derivedClass, binding: exBind2,
    })
    const crossIsolated = !rawProbe1.includes(ch2.expectedOutput) && !rawProbe2.includes(ch1.expectedOutput)
    const varying = ch1.expectedOutput !== ch2.expectedOutput
    const all2xx = [control, control2, probe1, probe2].every(ex => ex.status >= 200 && ex.status < 300)
    // C13 S5: the pure compute-expr kernel oracle is the confirming authority (benign literal = control's slot value).
    const custodyEx = (ex: ProveHttpExchangeResult) => custodyExchangeOf(host.transcript, ex)
    const kernelCustody = dispatchNonAuthzCustody(computeExprCustodyRequest({
      vulnClass: computeExprVulnClassOf(family),
      benignLiteral,
      control: custodyEx(control),
      challenges: [
        { ...ch1, expressionCarrier: renderedExpressionCarrier(rawProbe, ch1), exchange: custodyEx(probe1) },
        { ...ch2, expressionCarrier: renderedExpressionCarrier(rawProbe, ch2), exchange: custodyEx(probe2) },
      ],
    }))
    const missing = new Set<string>()
    if (!all2xx) missing.add('control_and_probe_2xx')
    if (!varying) missing.add('varying_host_operands')
    if (!kernelCustody.confirmed) missing.add(custodyMissingEvidence(kernelCustody))
    if (!check1.ok || !check2.ok || !crossIsolated) {
      const reasons = `${check1.reason} ${check2.reason}`
      if (/malformed escape/i.test(reasons)) missing.add('clean_request_carrier')
      else if (/anti-reflection/i.test(reasons)) missing.add('non_reflected_expression')
      else if (/control leakage/i.test(reasons)) missing.add('output_absent_from_controls')
      else missing.add('host_computed_output_in_probes')
    }
    const missingEvidence = [...missing]
    const ok = missingEvidence.length === 0
    const hostClaim = {
      kind: 'host_evaluated_expression',
      vulnClass: derivedClass,
      controlIds: [control.exchangeId, control2.exchangeId],
      probeIds: [probe1.exchangeId, probe2.exchangeId],
      hostMintedChallengeIds: [ch1.challengeId, ch2.challengeId],
      message: message ?? `Host-minted ${family} evaluated-expression differential verified across 2 randomized challenges`,
    }
    // R4-C-2: NEVER return `expectedOutput` (or plaintext operands/expressionSyntax) to the worker.
    const publicChallenges = [
      { challengeId: ch1.challengeId, family: ch1.family, mintedAtMs: ch1.mintedAtMs },
      { challengeId: ch2.challengeId, family: ch2.family, mintedAtMs: ch2.mintedAtMs },
    ]
    return host.scrubRecord({
      ok,
      confirmed: ok,
      endpoint: probe1.pathAndQuery,
      control,
      probe: probe1,
      probe2,
      control2,
      hostMintedChallenges: publicChallenges,
      kernelCustody,
      claim: hostClaim,
      claims: [hostClaim],
      evaluated: ok,
      rejectedBy: ok ? null : 'injection_differential',
      missingEvidence,
      ...(ok ? {} : { reason: computeExprRejectionReason(family, kernelCustody.reasonCode, missingEvidence) }),
      transcriptSummary,
    })
  }

  // R2-C-6: Reject worker-chosen `expectedOutput` markers; downgrade plain `body_contains` pairs
  // to an unconfirmed lead rather than confirming injection on arbitrary page differences.
  if (workerExpected.length > 0) {
    const controlArgs = normalizeArmTarget(host.defaultOrigin, rawControl, { sessionGroupRole: 'control', session })
    const probeArgs = normalizeArmTarget(host.defaultOrigin, rawProbe, { sessionGroupRole: 'probe', session })
    const control = await host.runHttpExchange(controlArgs, nonce)
    const probe = await host.runHttpExchange(probeArgs, nonce)
    return host.scrubRecord({
      ok: false,
      confirmed: false,
      lead: true,
      endpoint: probe.pathAndQuery,
      control,
      probe,
      claims: [],
      evaluated: false,
      rejectedBy: 'worker_chosen_marker_rejected',
      missingEvidence: ['host_minted_expression_oracle'],
      transcriptSummary: [
        proofEntry('control', control),
        proofEntry('probe', probe),
      ],
    })
  }

  const controlArgs = normalizeArmTarget(host.defaultOrigin, rawControl, { sessionGroupRole: 'control', session })
  const probeArgs = normalizeArmTarget(host.defaultOrigin, rawProbe, { sessionGroupRole: 'probe', session })
  const probeReqBody = typeof probeArgs.body === 'string' ? (parseJsonSafe(probeArgs.body) ?? probeArgs.body) : undefined
  const control = await host.runHttpExchange(controlArgs, nonce, hostAssignedStamp('control'))
  const probe = await host.runHttpExchange(probeArgs, nonce, hostAssignedStamp('probe'))
  const transcriptSummary = [
    proofEntry('control', control),
    proofEntry('probe', probe),
  ]

  const impactClaim: Extract<VerifyClaim, { kind: 'impact' }> = {
    kind: 'impact',
    impactClass: 'injection',
    ...(vulnClass ? { vulnClass } : {}),
    controlExchangeIds: [control.exchangeId],
    probeExchangeId: probe.exchangeId,
    ...(probeReqBody !== undefined ? { requestBody: probeReqBody } : {}),
    ...(message ? { message } : {}),
  }
  const check = evaluateClaim(host.transcript, impactClaim, { factLog: HostFactLog.fromTranscriptStore(host.transcript, { runId: host.runId }) })
  const missingEvidence = check.passed ? [] : describeMissingEvidence(check)
  return host.scrubRecord({
    ok: check.passed,
    confirmed: check.passed,
    endpoint: probe.pathAndQuery,
    control,
    probe,
    claim: impactClaim,
    claims: [impactClaim],
    evaluated: false,
    rejectedBy: check.passed ? null : 'impact',
    missingEvidence,
    transcriptSummary,
  })
}
