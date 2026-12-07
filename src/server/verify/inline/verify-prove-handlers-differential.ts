/**
 * `prove.boolean_or_timing_diff` (`ctx.prove.booleanDiff` / `ctx.prove.timingDiff`) host executor
 * (split from `verify-prove-handlers.ts` so every prove-handler module stays <= 750 lines).
 */
import { randomBytes } from 'node:crypto'
import { HostFactLog } from '../../host-fact-log.ts'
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
  booleanParityDefectHint,
  checkBooleanArmBaseParity,
  normalizeBooleanDiffArgs,
  type BooleanArmParityResult,
} from './boolean-diff-arm-normalizer.ts'
import {
  checkDifferentialArmParity,
  normalizeBooleanStyleArg,
  preflightPrivilegedPersona,
  prepareBooleanCandidate,
  probeBooleanStyleLadder,
  rejectDifferential,
  type PreparedDifferentialPlan,
} from './boolean-diff-style-ladder.ts'
import {
  armPersonaOf,
  differentialRoundStopDiagnostic,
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

export const CAPTURED_SLOT_HOST_PAIR_COUNTER = 'differential.captured_slot_host_pair_proved'

export interface CapturedSlotOrigin {
  readonly captureId: string
  readonly slot: string
  readonly baseValue: string
}

type CapturedProveHost = ProveHandlerHost & {
  readonly capturedTemplate?: (id: string) =>
    | {
        readonly origin: string
        readonly method: string
        readonly pathAndQuery: string
        readonly headers: Readonly<Record<string, string>>
        readonly body?: string
        readonly status?: number
        readonly personaHandle?: string | null
      }
    | undefined
  readonly bump?: (counter: string) => void
  readonly emitTelemetryCounter?: (ev: {
    readonly type: 'swarm.verify_finding.telemetry_counter'
    readonly counter: string
    readonly oracleId: string
  }) => void
}

const SKIP_CAPTURED_HEADERS: ReadonlySet<string> = new Set(['host', 'content-length'])
const cleanSlotArg = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

export interface CapturedExchangeSeed {
  readonly captureId: string
  readonly rawSlot: string
  readonly arm: Record<string, unknown>
}

export type CapturedExchangeLookup =
  | { readonly ok: true; readonly seed: CapturedExchangeSeed }
  | {
      readonly ok: false
      readonly rejectedBy: string
      readonly missing: string
      readonly reason: string
    }

/** Look up a 2xx `{ captureId, slot }` seed from `host.capturedTemplate` OR `host.transcript`. */
export function lookupCapturedExchange(
  host: ProveHandlerHost,
  rawArgs: Record<string, unknown>,
): CapturedExchangeLookup | null {
  const captureId = cleanSlotArg(
    rawArgs.captureId ?? rawArgs.capture_id ?? rawArgs.templateId ?? rawArgs.template_id,
  )
  const rawSlot = cleanSlotArg(
    rawArgs.slot ?? rawArgs.slotPath ?? rawArgs.slot_path ?? rawArgs.param,
  )
  if (!captureId) return null
  const miss = (rejectedBy: string, missing: string, reason: string): CapturedExchangeLookup => ({
    ok: false,
    rejectedBy,
    missing,
    reason,
  })
  if (!rawSlot) {
    return miss('captured_slot_missing', 'captured_slot', 'captureId requires a slot name.')
  }
  const tpl = (host as CapturedProveHost).capturedTemplate?.(captureId)
  const txRec = host.transcript.get(captureId)
  const id = captureId.slice(0, 64)
  if (!tpl && !txRec?.request) {
    return miss(
      'captured_exchange_not_found',
      'captured_2xx_exchange',
      `Captured "${id}" not found.`,
    )
  }
  const status = tpl?.status ?? txRec?.response?.status ?? (tpl ? 200 : null)
  if (typeof status !== 'number' || status < 200 || status >= 300) {
    return miss(
      'captured_exchange_not_2xx',
      'captured_2xx_exchange',
      `Captured "${id}" returned HTTP ${status ?? 0}; { captureId, slot } requires a 2xx capture.`,
    )
  }
  const rawHeaders = tpl
    ? { ...(txRec?.request?.headers ?? {}), ...tpl.headers }
    : (txRec?.request?.headers ?? {})
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lc = k.trim().toLowerCase()
    if (!lc || lc.startsWith(':') || SKIP_CAPTURED_HEADERS.has(lc) || v.includes('[redacted'))
      continue
    headers[k] = v
  }
  for (const [k, v] of Object.entries(asRecord(rawArgs.headers) ?? {})) {
    if (typeof v === 'string') headers[k] = v
  }
  const rawBody = tpl?.body !== undefined ? tpl.body : host.transcript.requestBody(captureId)
  const origin = tpl?.origin ?? txRec?.request?.origin ?? host.defaultOrigin
  const persona =
    rawArgs.persona ??
    rawArgs.as ??
    rawArgs.as_persona ??
    tpl?.personaHandle ??
    txRec?.request?.personaHandle
  const arm = normalizeArmTarget(host.defaultOrigin, {
    ...(origin ? { origin } : {}),
    method: (tpl?.method ?? txRec?.request?.method ?? 'GET').toUpperCase(),
    path: tpl?.pathAndQuery ?? txRec?.request?.pathAndQuery ?? '/',
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
    ...(persona ? { persona } : {}),
  })
  return { ok: true, seed: { captureId, rawSlot, arm } }
}

export function emitCapturedSlotProved(host: ProveHandlerHost, oracleId: string): void {
  const cHost = host as CapturedProveHost
  cHost.bump?.(CAPTURED_SLOT_HOST_PAIR_COUNTER)
  cHost.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: CAPTURED_SLOT_HOST_PAIR_COUNTER,
    oracleId,
  })
}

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
  readonly capturedSlot?: CapturedSlotOrigin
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
  const styleParse = normalizeBooleanStyleArg(args.booleanStyle ?? args.boolean_style)
  if (!styleParse.ok) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        'boolean_style_invalid',
        'valid_boolean_style',
        styleParse.reason,
        null,
        undefined,
        { hint: styleParse.reason },
      ),
    }
  }
  const normalized = normalizeBooleanDiffArgs(host.defaultOrigin, args, session)
  if (!normalized.ok) {
    return {
      ok: false,
      response: rejectDifferential(
        host,
        'boolean',
        normalized.rejectedBy,
        normalized.missingEvidence,
        normalized.reason,
        normalized.endpoint,
        normalized.differingParam ? { differingParam: normalized.differingParam } : undefined,
        { parityDefect: normalized.parityDefect, hint: normalized.hint },
      ),
    }
  }
  if (normalized.kind === 'host_pair') {
    const explicitStyle = styleParse.style
    if (explicitStyle === null) {
      return probeBooleanStyleLadder(
        host,
        normalized.args,
        nonce,
        session,
        normalized.baseValue,
        rounds,
        nonAuthz,
        normalized.preferredStyle,
      )
    }
    const prep = prepareBooleanCandidate(
      host,
      normalized.args,
      session,
      normalized.baseValue,
      explicitStyle,
    )
    if (!prep.ok) return prep
    const privPre = preflightPrivilegedPersona(host, 'boolean', nonAuthz, prep.plan.baseVariantArgs)
    if (privPre) return { ok: false, response: privPre }
    return {
      ok: true,
      plan: {
        ...prep.plan,
        booleanPairResolution: {
          style: explicitStyle,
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
  const boolParity = checkBooleanArmBaseParity({
    controlValue: ctlP[parity.differingParam] ?? '',
    variantValue: varP[parity.differingParam] ?? '',
    ...(baseP ? { baselineValue: baseP[parity.differingParam] ?? '' } : {}),
  })
  if (!boolParity.ok) {
    const defect = boolParity.parityDefect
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
        {
          parityDefect: defect,
          hint: booleanParityDefectHint(defect, parity.differingParam),
        },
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
  boolParity: BooleanArmParityResult | null,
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
  const hostPairAbsent = !booleanPair || baselineExchanges.length === 0
  const hasHostPairCustody = Boolean(!hostPairAbsent && kernelCustody?.confirmed === true)
  const vulnNorm =
    typeof args.vulnClass === 'string'
      ? args.vulnClass
          .trim()
          .toLowerCase()
          .replace(/[\s-]+/g, '_')
      : ''
  const requiresHostPair = Boolean(
    booleanPair ||
    vulnNorm === 'sqli_boolean' ||
    vulnNorm === 'sqli_error' ||
    vulnNorm === 'nosqli',
  )
  // Unstamped fail-closed guard is scoped to host-pair claims (SQLi family / minted pair); a generic
  // structural_diff settles on the structural oracle alone, so `confirmed` always mirrors `ok`.
  const missingHostPair = requiresHostPair && hostPairAbsent
  const structuralOk = complete && workerDiff.passed && check.passed && baselineOk
  const ok = requiresHostPair ? structuralOk && hasHostPairCustody : structuralOk
  const confirmed = ok
  const missing = new Set<string>(check.passed ? [] : describeMissingEvidence(check))
  if (!workerDiff.passed) {
    missing.add(workerDiff.stableDeltaCount === 0 ? 'stable_variant_delta' : 'arm_differential')
  }
  if (!baselineOk) missing.add('boolean_true_matches_baseline')
  if (missingHostPair) missing.add('host_boolean_pair_custody_missing')
  if (kernelCustody && !kernelCustody.confirmed) missing.add(custodyMissingEvidence(kernelCustody))
  if (confirmed && booleanPair && a.capturedSlot) {
    emitCapturedSlotProved(host, vulnNorm || 'sqli_boolean')
  }
  return host.scrubRecord({
    ok,
    confirmed,
    mode: 'boolean',
    endpoint: variantExchanges[0]?.pathAndQuery ?? null,
    controlIds,
    variantIds,
    ...(baselineExchanges.length > 0
      ? { baselineIds: baselineExchanges.map(ex => ex.exchangeId) }
      : {}),
    ...(booleanPair ? { hostBooleanPair: booleanPair } : {}),
    ...(a.booleanPairResolution ? { booleanPairResolution: a.booleanPairResolution } : {}),
    ...(confirmed && booleanPair && a.capturedSlot
      ? {
          capturedSlotCustody: {
            captureId: a.capturedSlot.captureId,
            slot: a.capturedSlot.slot,
            baseValue: a.capturedSlot.baseValue,
            counter: CAPTURED_SLOT_HOST_PAIR_COUNTER,
          },
        }
      : {}),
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
    rejectedBy: confirmed
      ? null
      : typeof obs.rejectedBy === 'string'
        ? obs.rejectedBy
        : !baselineOk
          ? 'boolean_baseline_mismatch'
          : missingHostPair
            ? 'host_boolean_pair_custody_missing'
            : kernelCustody && !kernelCustody.confirmed
              ? custodyMissingEvidence(kernelCustody)
              : 'structural_diff',
    missingEvidence: confirmed ? [] : [...missing],
    ...(missingHostPair
      ? { hint: booleanParityDefectHint('missing_host_boolean_pair', a.differingParam) }
      : {}),
    transcriptSummary: [
      ...baselineExchanges.map(ex => proofEntry('setup', ex, 'boolean_baseline')),
      ...controlExchanges.map(ex => proofEntry('control', ex)),
      ...variantExchanges.map(ex => proofEntry('probe', ex)),
    ],
  })
}
