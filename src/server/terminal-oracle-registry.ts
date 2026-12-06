/**
 * TerminalOracleRegistry — Unified host-custody verification boundary over `HostFactLog`.
 * Dispatches single-hop ProofReceipts, 6 v8 multi-hop families, CompositeProofReceipt DAGs, and modern-SaaS oracles.
 */
import {
  compositeProofReceiptSchema, registerDefaultCompositeOracleEvaluator, singleReceiptToComposite, verifyCompositeReceipt, verifyHostRecordSignature,
  type CompositeOracleEvaluator, type CompositeProofReceipt, type CompositeReceiptVerification,
  type CompositeVerifyOptions, type HostSignableRecord, type HostSignedTranscript, type ReplayMode,
} from './composite-receipt.ts'
import type { PolicyJudgeDecision, PolicyJudgeInput, PolicyJudgeVerdict } from './policy-judge.ts'
import type { CompiledVerifyFixPredicate, VerifyFixCompileDecision } from './verify-fix-predicate.ts'
import type { HostFactLog } from './host-fact-log.ts'
import type { ImpactStep } from './oracle-invariants.ts'
import { constructHostEvidence, sanitizeReceiptByAllowlist } from './evidence-provenance.ts'
import { proofReceiptSchema, receiptRuleFor, verifyHostEvidence, type ProofReceipt, type ReceiptVerification } from './proof-receipt.ts'
import { normalizeTerminalVulnClass as normCls,
  evaluateV8OracleFamily, type HostSignedRecord as V8OracleRecord, type SignatureVerifier, type V8OracleDecision, type V8OracleFamily, type V8OracleInputMap,
} from './v8-oracle-families.ts'
import {
  hydrateV8OracleInput, isHydratedStub, matchesHydratedRecord, type EconomicAutoHydrateContext, type HydratableTranscriptIndex,
} from './v8-oracle-hydrate.ts'
import {
  assertLegitimateControl, extractV8KernelStageContext, specDeclaresDeniedControl, transcriptEntryToControlExchange, type ControlLegitimacyExchange,
} from './proof-kernel/control-legitimacy.ts'
import {
  PublicnessReplayBudgetLedger, evaluateMustBeNonPublicStage, isAnonymousActor, specRequiresNonPublic,
  type PublicnessReplayEnvironmentMode,
} from './proof-kernel/publicness.ts'
import {
  DEFAULT_ORACLE_SPEC_REGISTRY, REGISTERED_SINGLE_HOP_RULES, REGISTERED_V8_FAMILIES, canonicalCweForOracle, getRegisteredClaimEvaluatorSpecs, labelToOracle,
  listRegisteredClaimEvaluatorKinds, resolveReceiptRule, type LabelToOracleQuery, type OracleClaimKind, type OracleSpec,
} from './oracle-spec.ts'
import { assertSynchronousVerdict } from './kernel/spi.ts'
import { isHttp2xx } from './kernel/fact-graph/predicates.ts'
import {
  computeHostExchangeContentDigest, evaluateScaCorroboratedCve, isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness, type ModernSaasOracleVerdict, type ScaCorroboratedCveInput,
} from './kernel/oracles/sca-corroborated-cve.ts'
import { evaluateSignedUrlUploadPolicy, type SignedUrlUploadPolicyInput } from './kernel/oracles/signed-url-upload-policy.ts'
import { evaluateXffRateLimitBypass, type XffRateLimitBypassInput } from './kernel/oracles/xff-ratelimit-bypass.ts'

export type SingleHopOracleRule = Exclude<ReceiptVerification['rule'], 'none'>
export const SINGLE_HOP_ORACLE_RULES: readonly SingleHopOracleRule[] = REGISTERED_SINGLE_HOP_RULES
export const REGISTERED_V8_ORACLE_FAMILIES: readonly V8OracleFamily[] = REGISTERED_V8_FAMILIES

export type TerminalOraclePointerRef = | { kind: 'single_hop'; receipt: ProofReceipt | unknown
      armOverrides?: ReadonlyMap<string, ImpactStep['arm']>; evidenceRoleOverrides?: ReadonlyMap<string, string>
      enforceCompositeEnvelope?: boolean }
  | { kind: 'v8_family'; family: V8OracleFamily; rawInput?: Record<string, unknown>
      econCtx?: EconomicAutoHydrateContext; fallbackSig?: string; verifySignature?: SignatureVerifier }
  | { kind: 'composite'; receipt: CompositeProofReceipt | unknown }
  | { kind: 'modern_saas'; oracle: 'sca_corroborated_cve'; input: ScaCorroboratedCveInput }
  | { kind: 'modern_saas'; oracle: 'signed_url_upload_policy'; input: SignedUrlUploadPolicyInput }
  | { kind: 'modern_saas'; oracle: 'xff_ratelimit_bypass'; input: XffRateLimitBypassInput }

export interface TerminalOraclePolicyContext { signingKey?: string; attackerPersonas?: readonly string[]; forbiddenShortcutPersonas?: readonly string[]
  benchmarkMode?: boolean; requireCleanSessionFlag?: boolean; allowedExchangeIds?: ReadonlySet<string>
  replayMode?: ReplayMode; strictHostDerivation?: boolean; trustedOracleEvents?: readonly string[]
  runId?: string; compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  /** Never invoked: the reject-side Tier-2 re-judge is retired. */
  policyJudgeEvaluator?: (input: PolicyJudgeInput) => PolicyJudgeDecision
  compileFixPredicate?: (receipt: CompositeProofReceipt, transcript: HostSignedTranscript, decision: VerifyFixCompileDecision,
  ) => CompiledVerifyFixPredicate | null
  /** Set ONLY by `verifyCompositeReceipt` for terminal proofs inside a >=2-hop DAG with validated mint provenance. */
  derivedCredentialProvenance?: 'composite_dag'
  environmentMode?: PublicnessReplayEnvironmentMode; publicnessReplayBudget?: PublicnessReplayBudgetLedger
  publicnessReplayProbe?: (target: { method: string; route: string }) => ImpactStep | null
  failClosedOnPublicnessReplayDenied?: boolean
  onKernelStageExecuted?: (event: { stage: 'control_legitimacy' | 'must_be_non_public'; specId: string; ok: boolean; reason: string }) => void
}

export interface TerminalOracleResult {
  readonly confirmed: boolean; readonly kind: TerminalOraclePointerRef['kind']; readonly familyOrRule: string; readonly reason: string
  readonly singleHop?: ReceiptVerification; readonly v8Decision?: V8OracleDecision
  readonly composite?: CompositeReceiptVerification; readonly modernSaasVerdict?: ModernSaasOracleVerdict
  readonly evidence?: Record<string, unknown>; readonly verdict?: PolicyJudgeVerdict
  readonly policyJudgeDecision?: PolicyJudgeDecision; readonly compiledPredicate?: CompiledVerifyFixPredicate
}

export type SingleHopRuleHandler = (factLog: HostFactLog, receipt: ProofReceipt, transcript: HostSignedTranscript, policy: TerminalOraclePolicyContext,
) => ReceiptVerification

export type V8FamilyHandler = (factLog: HostFactLog, family: V8OracleFamily, rawInput: Record<string, unknown>, policy: TerminalOraclePolicyContext,
  opts?: { econCtx?: EconomicAutoHydrateContext; fallbackSig?: string; verifySignature?: SignatureVerifier },
) => V8OracleDecision

export interface TerminalOracleExtensions {
  readonly singleHopRules?: Readonly<Partial<Record<SingleHopOracleRule, SingleHopRuleHandler>>>
  readonly v8Families?: Readonly<Partial<Record<V8OracleFamily, V8FamilyHandler>>>
}

export interface TerminalOracleRegistryOptions { registerDefaults?: boolean; extraOracles?: TerminalOracleExtensions; sealed?: boolean
}

export interface SingleHopProductionPolicy { signingKey?: string; compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
}

const SINGLE_HOP_RULE_SET: ReadonlySet<string> = new Set(SINGLE_HOP_ORACLE_RULES)
const V8_FAMILY_SET: ReadonlySet<string> = new Set(REGISTERED_V8_ORACLE_FAMILIES)
const ALLOWED_EXTRA_ORACLE_KEYS: ReadonlySet<string> = new Set(['singleHopRules', 'v8Families'])
const DERIVED_CREDENTIAL_BOUNDARY_IMPACTS: ReadonlySet<string> = new Set(['authorization', 'bfla', 'disclosure', 'business_logic', 'mass_assignment',
])

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const stringsOf = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])
const indexBy = <T>(items: readonly T[] | undefined, key: (item: T) => string): Map<string, T> => new Map((items ?? []).map(item => [key(item), item]))
const normCase = (s: string, upper = false): string => (upper ? s.trim().toUpperCase() : s.trim().toLowerCase())

/** Include only truthy entries (mirrors `v ? { k: v } : {}`). */
function opt<T extends Record<string, unknown>>(obj: T): Partial<T> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) if (v) out[k] = v
  return out as Partial<T>
}

/** Include every entry whose value is not `undefined` (preserves `false` and `''`). */
function def<T extends Record<string, unknown>>(obj: T): Partial<T> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) if (v !== undefined) out[k] = v
  return out as Partial<T>
}

const rejectSingleHop = (vulnClass: string, rule: ReceiptVerification['rule'], reason: string, observed: string, expected: string,
  extra?: Partial<Pick<ReceiptVerification, 'failureCode' | 'evidence'>>,
): ReceiptVerification => ({ confirmed: false, vulnClass, rule, reason, observed, expected, ...extra })

const singleHopResult = (familyOrRule: ReceiptVerification['rule'], singleHop: ReceiptVerification, composite?: CompositeReceiptVerification,
): TerminalOracleResult => ({ confirmed: composite ? composite.confirmed && singleHop.confirmed : singleHop.confirmed, kind: 'single_hop', familyOrRule,
  reason: composite && !composite.confirmed ? composite.reason : singleHop.reason, singleHop,...opt({ composite, evidence: singleHop.evidence }),
})

const rejectV8 = (family: V8OracleFamily, reason: string, evidence?: Record<string, unknown>): V8OracleDecision => ({
  family, required: true, satisfied: false, reason, ...opt({ evidence }),
})

export function sanitizeSingleHopReceiptForHostCustody(receipt: ProofReceipt, factLog: HostFactLog, policy: TerminalOraclePolicyContext,
): ProofReceipt {
  const orderedIds = factLog.orderedExchanges(receipt.exchangeIds).map(f => f.exchangeId)
  // Keep absent IDs so verifyReceipt explicitly rejects missing citations rather than silently dropping them.
  const missingIds = receipt.exchangeIds.filter(id => !factLog.getExchange(id))
  return sanitizeReceiptByAllowlist(receipt, missingIds.length > 0 ? [...orderedIds, ...missingIds] : orderedIds, policy.trustedOracleEvents)
}

function sanitizeEmbeddedReceiptField(rawEmbedded: unknown, factLog: HostFactLog, policy: TerminalOraclePolicyContext,
): { sanitized: unknown; parsed?: ProofReceipt } {
  if (!isRecord(rawEmbedded)) return { sanitized: rawEmbedded }
  const parsed = proofReceiptSchema.safeParse(rawEmbedded)
  if (!parsed.success) return { sanitized: rawEmbedded }
  const clean = sanitizeSingleHopReceiptForHostCustody(parsed.data, factLog, { ...policy, strictHostDerivation: true, trustedOracleEvents: undefined })
  return { sanitized: clean, parsed: clean }
}

function sanitizeAndBindCompositeReceipt(rawReceipt: unknown, factLog: HostFactLog, policy: TerminalOraclePolicyContext,
): { receipt: unknown; bindingError?: string } {
  if (!isRecord(rawReceipt)) return { receipt: rawReceipt }
  const sanitizedHops = Array.isArray(rawReceipt.hops) ? rawReceipt.hops.map(h =>
        isRecord(h) && h.proofReceipt ? { ...h, proofReceipt: sanitizeEmbeddedReceiptField(h.proofReceipt, factLog, policy).sanitized } : h) : undefined

  let sanitizedTerminalImpact = rawReceipt.terminalImpact, bindingError: string | undefined
  if (isRecord(rawReceipt.terminalImpact) && rawReceipt.terminalImpact.proofReceipt) {
    const ti = rawReceipt.terminalImpact
    const { sanitized, parsed } = sanitizeEmbeddedReceiptField(ti.proofReceipt, factLog, policy)
    sanitizedTerminalImpact = { ...ti, proofReceipt: sanitized }
    if (parsed) {
      const termCls = typeof rawReceipt.terminalVulnClass === 'string' ? normCase(rawReceipt.terminalVulnClass) : ''
      const embCls = normCase(parsed.vulnClass)
      if (termCls && embCls && termCls !== embCls) {
        const termRule = receiptRuleFor(termCls, parsed), embRule = receiptRuleFor(embCls, parsed)
        const sameImpact = Boolean(termRule.impactClass && termRule.impactClass === embRule.impactClass)
        const sameRule = termRule.rule !== 'none' && termRule.rule !== 'impact' && termRule.rule === embRule.rule
        if (!sameImpact && !sameRule) {
          bindingError = `Embedded terminal proofReceipt vulnClass "${parsed.vulnClass}" does not match `
            + `composite terminalVulnClass "${String(rawReceipt.terminalVulnClass)}".`
        } }
      if (!bindingError && sanitizedHops && typeof ti.terminalHopId === 'string') {
        const termHop = sanitizedHops.find(h => isRecord(h) && h.hopId === ti.terminalHopId) as Record<string, unknown> | undefined
        if (termHop) {
          const bindings: ReadonlyArray<readonly [string, readonly string[], ReadonlySet<string>]> = [['exchange', parsed.exchangeIds, new Set([
              ...stringsOf(termHop.exchangeIds), ...stringsOf(ti.preChainControlExchangeIds), ...stringsOf(ti.postChainReadbackExchangeIds),])],
            ['OOB event', parsed.oobEventIds, new Set(stringsOf(termHop.oobEventIds))],
            ['browser trace', parsed.browserTraceIds, new Set(stringsOf(termHop.browserTraceIds))],]
          for (const [label, ids, allowed] of bindings) {
            const unbound = ids.find(id => !allowed.has(id))
            if (unbound) {
              bindingError = `Embedded terminal proofReceipt cites ${label} "${unbound}" outside terminal hop "${ti.terminalHopId}".`
              break } } } } } }
  return { receipt: { ...rawReceipt, ...opt({ hops: sanitizedHops }), ...def({ terminalImpact: sanitizedTerminalImpact }) },...opt({ bindingError }), }
}

function checkHostCustodySignatures(receipt: ProofReceipt, transcript: HostSignedTranscript, policy: TerminalOraclePolicyContext): string | null {
  if (policy.allowedExchangeIds) {
    const disallowed = receipt.exchangeIds.find(id => !policy.allowedExchangeIds!.has(id))
    if (disallowed) return `Receipt cites exchange "${disallowed}" outside the allowed host session transcript.`
  }
  if (!policy.signingKey) return null
  const checks: ReadonlyArray<readonly [readonly string[], Map<string, HostSignableRecord>, string]> = [
    [receipt.exchangeIds, indexBy(transcript.entries, e => e.exchangeId), 'exchange'],
    [receipt.oobEventIds, indexBy(transcript.oobEvents, o => o.id), 'OOB event'],
    [receipt.browserTraceIds, indexBy(transcript.browserTraces, t => t.id), 'browser trace'],]
  for (const [ids, map, label] of checks) {
    for (const id of ids) {
      const rec = map.get(id)
      if (!rec) return `Receipt cites ${label} "${id}" absent from HostFactLog.`
      if (!verifyHostRecordSignature(rec, policy.signingKey)) return `Host signature verification failed for ${label} "${id}".`
    } }
  return null
}

function runSpecPreOracleStages(args: { spec: OracleSpec; controls: readonly ControlLegitimacyExchange[]; probe: ControlLegitimacyExchange | null
  allExchanges: readonly ControlLegitimacyExchange[]; allSteps: readonly ImpactStep[]; probeStep: ImpactStep | null
  requireAnonymousAblation: boolean; missingControlDetail: string; policy: TerminalOraclePolicyContext; dagControlBound?: boolean
}): { readonly reason: string; readonly expected: string; readonly evidence: Record<string, unknown> } | null {
  const { spec, controls, probe, allExchanges, allSteps, probeStep, requireAnonymousAblation, missingControlDetail, policy } = args
  if (!args.dagControlBound && specDeclaresDeniedControl(spec)) {
    const expected = 'a legitimate negative control satisfying the spec control contract'
    if (controls.length === 0) {
      const reason = `Control legitimacy rejected (${spec.id}): ${missingControlDetail} (fail-closed).`
      policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: spec.id, ok: false, reason })
      return { reason, expected, evidence: { rejectedBy: 'missing_negative_control', specId: spec.id } } }
    for (const control of controls) {
      const res = assertLegitimateControl({ spec, control, probe, allEntries: allExchanges, requireAnonymousAblation })
      policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: spec.id, ok: res.ok, reason: res.reason })
      if (!res.ok) return { reason: res.reason, expected, evidence: { rejectedBy: res.rejectedBy ?? 'control_legitimacy', specId: spec.id } } } }
  if (specRequiresNonPublic(spec)) {
    const pub = evaluateMustBeNonPublicStage({
      spec, steps: allSteps, probe: probeStep, replayBudget: policy.publicnessReplayBudget, runId: policy.runId,
      environmentMode: policy.environmentMode, replayProbe: policy.publicnessReplayProbe, failClosedOnReplayDenied: policy.failClosedOnPublicnessReplayDenied,
    })
    policy.onKernelStageExecuted?.({ stage: 'must_be_non_public', specId: spec.id, ok: pub.passed, reason: pub.reason })
    if (!pub.passed) {
      return { reason: pub.reason, expected: 'a non-public protected resource', evidence: {
          rejectedBy: 'publicness', specId: spec.id,...opt({ publicnessReferenceId: pub.referenceId, publicnessReplayTelemetry: pub.replayTelemetry }), }, } } }
  return null
}

/** Derived-capability probes on authorization boundaries require a multi-hop CompositeProofReceipt with verified mint provenance. */
function derivedCredentialSingleHopError(
  receipt: ProofReceipt, transcript: HostSignedTranscript, rule: ReceiptVerification['rule'], impactClass: string | undefined,
): string | null {
  const isBoundary = rule === 'auth_bypass' || (rule === 'impact' && impactClass !== undefined && DERIVED_CREDENTIAL_BOUNDARY_IMPACTS.has(impactClass))
  if (!isBoundary) return null
  const cited = new Set(receipt.exchangeIds)
  const capProbe = (transcript.entries ?? []).find(e =>
    cited.has(e.exchangeId) && e.step.arm === 'probe' && isHttp2xx(e.step.status) && (e.actorPersona ?? e.step.actor.handle ?? '').startsWith('cap:'))
  return capProbe
    ? `derived_credential_requires_composite: probe "${capProbe.exchangeId}" authenticated with a derived capability credential; `
      + 'the boundary crossing belongs to the minting hop and must be proven by a multi-hop CompositeProofReceipt with verified minting provenance.' : null
}

function defaultSingleHopHandler(factLog: HostFactLog, receipt: ProofReceipt, transcript: HostSignedTranscript, policy: TerminalOraclePolicyContext,
): ReceiptVerification {
  const { rule, spec, impactClass } = resolveReceiptRule(receipt.vulnClass, receipt)
  // Verify custody against the original un-overridden host-signed projection.
  const custodyErr = checkHostCustodySignatures(receipt, factLog.toHostSignedTranscript(), policy)
  if (custodyErr) return rejectSingleHop(receipt.vulnClass, rule, custodyErr, receipt.claimedDelta, 'host-custody verified transcript records')
  const canonical = sanitizeSingleHopReceiptForHostCustody(receipt, factLog, { ...policy, strictHostDerivation: true })
  const derivedErr = policy.derivedCredentialProvenance === 'composite_dag' ? null : derivedCredentialSingleHopError(canonical, transcript, rule, impactClass)
  if (derivedErr) {
    return rejectSingleHop(receipt.vulnClass, rule, derivedErr, receipt.claimedDelta,
      'a multi-hop CompositeProofReceipt whose DAG validates the derived credential minting hop',
      { failureCode: 'oracle_disagreement', evidence: { rejectedBy: 'derived_credential_requires_composite' } },) }
  if (rule !== 'none' && spec) {
    const allEntries = transcript.entries ?? [], entriesById = indexBy(allEntries, e => e.exchangeId)
    const cited = canonical.exchangeIds.map(id => entriesById.get(id)).filter((e): e is NonNullable<typeof e> => Boolean(e))
    const probeEntry = cited.find(e => e.step.arm === 'probe' && isHttp2xx(e.step.status)) ?? cited.find(e => e.step.arm === 'probe') ?? null
    const rej = runSpecPreOracleStages({
      spec, controls: cited.filter(e => e.step.arm === 'control').map(transcriptEntryToControlExchange),
      probe: probeEntry ? transcriptEntryToControlExchange(probeEntry) : null,
      allExchanges: allEntries.map(transcriptEntryToControlExchange), allSteps: allEntries.map(e => e.step),
      probeStep: probeEntry?.step ?? null, requireAnonymousAblation: spec.id === 'auth_bypass',
      missingControlDetail: 'receipt cites zero negative-control exchanges', policy, })
    if (rej) return rejectSingleHop(canonical.vulnClass, rule, rej.reason, canonical.claimedDelta, rej.expected, { evidence: rej.evidence }) }
  const hostEvidence = constructHostEvidence({ receipt: canonical, transcript, hostOrderedExchangeIds: canonical.exchangeIds,
    trustedOracleEvents: policy.trustedOracleEvents, ...opt({ runId: policy.runId }), })
  return verifyHostEvidence(hostEvidence, opt({ signingKey: policy.signingKey, runId: policy.runId }))
}

function defaultV8FamilyHandler(factLog: HostFactLog, family: V8OracleFamily, rawInput: Record<string, unknown>, policy: TerminalOraclePolicyContext,
  opts?: { econCtx?: EconomicAutoHydrateContext; fallbackSig?: string; verifySignature?: SignatureVerifier },
): V8OracleDecision {
  const transcript = factLog.toHostSignedTranscript()
  const signedEntriesById = indexBy(transcript.entries, e => e.exchangeId)
  const entriesById = new Map([...signedEntriesById].map(([id, e]) => {
    const rawReq = factLog.getExchange(id)?.rawRequestBody
    const entry = e.step.requestJson === undefined && rawReq !== null && rawReq !== undefined ? { ...e, step: { ...e.step, requestJson: rawReq } } : e
    return [id, entry] as const }))
  const oobById = indexBy(transcript.oobEvents, o => o.id)
  const tracesById = indexBy(transcript.browserTraces, t => t.id)
  const pollsById = indexBy(transcript.asyncPollRecords, p => p.id)
  const idx: HydratableTranscriptIndex = { entriesById, oobById, tracesById }
  const fallbackSig = opts?.fallbackSig ?? (policy.signingKey ? '' : 'host-verified-sig')
  const verifySignature: SignatureVerifier = opts?.verifySignature ?? ((rec: V8OracleRecord): boolean => {
    if (policy.allowedExchangeIds && entriesById.has(rec.id) && !policy.allowedExchangeIds.has(rec.id)) return false
    const e = entriesById.get(rec.id) ?? oobById.get(rec.id) ?? tracesById.get(rec.id) ?? pollsById.get(rec.id)
    if (!e) return false
    const signed = signedEntriesById.get(rec.id) ?? e
    if (policy.signingKey && (signed.hostSignature !== rec.hostSignature || !verifyHostRecordSignature(signed, policy.signingKey))) return false
    return pollsById.has(rec.id) || matchesHydratedRecord(rec, idx, fallbackSig) })
  const hydrated = hydrateV8OracleInput(family, rawInput, idx, fallbackSig, opts?.econCtx)
  if (family === 'economic_conservation' && isHydratedStub(hydrated.finalReadback)) {
    return rejectV8(family, 'terminal_impact_unproven_intermediate_stub') }
  const specId = `v8:${family}`, v8Spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(specId)
  if (!v8Spec) {
    const reason = `Unregistered v8 oracle spec "${specId}" in DEFAULT_ORACLE_SPEC_REGISTRY (fail-closed).`
    policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId, ok: false, reason })
    return rejectV8(family, reason, { rejectedBy: 'unregistered_v8_spec', specId })
  }
  const stageCtx = extractV8KernelStageContext(family, hydrated, idx)
  const rej = runSpecPreOracleStages({ spec: v8Spec, controls: stageCtx.controls, probe: stageCtx.probe, allExchanges: stageCtx.allExchanges,
    allSteps: stageCtx.allSteps, probeStep: stageCtx.probeStep, requireAnonymousAblation: false,
    missingControlDetail: 'zero resolvable negative-control exchanges for denied-control spec', policy,
  })
  if (rej) return rejectV8(family, rej.reason, rej.evidence)
  return evaluateV8OracleFamily(family, { ...hydrated, verifySignature } as V8OracleInputMap[typeof family])
}

/** Confirmed composites must pass the terminal spec's pre-oracle stages, then gain a fix predicate. */
function gateConfirmedComposite(
  policy: TerminalOraclePolicyContext, transcript: HostSignedTranscript, rawReceipt: unknown, composite: CompositeReceiptVerification,
): CompositeReceiptVerification {
  const parsed = composite.confirmed ? compositeProofReceiptSchema.safeParse(rawReceipt) : null
  if (!parsed?.success) return composite
  const receipt = parsed.data, ti = receipt.terminalImpact, term = receipt.hops.find(h => h.hopId === ti.terminalHopId)
  const { spec } = resolveReceiptRule(normCls(receipt.terminalVulnClass)), raw = transcript.entries ?? [], rawById = indexBy(raw, e => e.exchangeId)
  // A terminal exchange value-bound (verified edge) to an authenticated mint bears that capability; it is not anonymous.
  const capOf = new Map(receipt.causalEdges.flatMap(ed => {
    if (ed.kind !== 'value_binding' || ed.toHopId !== term?.hopId || !ed.capabilityHandle || !ed.targetExchangeId) return []
    const src = rawById.get(ed.sourceExchangeId ?? '')
    return src && !isAnonymousActor(src.step.actor) ? [[ed.targetExchangeId, ed.capabilityHandle] as const] : []
  }))
  const all = raw.map(e => {
    const handle = isAnonymousActor(e.step.actor) && capOf.get(e.exchangeId)
    return handle ? { ...e, step: { ...e.step, actor: { ...e.step.actor, handle } } } : e
  }), byId = indexBy(all, e => e.exchangeId)
  const pick = (ids: readonly string[]) => ids.flatMap(id => byId.get(id) ?? [])
  const probes = pick(term?.exchangeIds ?? []).filter(e => e.step.arm === 'probe'), probe = probes.find(e => isHttp2xx(e.step.status)) ?? probes[0]
  // Embedded terminal proofReceipts already ran these stages; >=2-hop DAGs bind the terminal control to the verified mint.
  const rej = spec && term && !ti.proofReceipt && runSpecPreOracleStages({ dagControlBound: receipt.hops.length >= 2,
    spec, controls: pick([...new Set([...ti.preChainControlExchangeIds, ...term.exchangeIds])])
      .filter(e => e.step.arm === 'control').map(transcriptEntryToControlExchange),
    probe: probe ? transcriptEntryToControlExchange(probe) : null, probeStep: probe?.step ?? null,
    allExchanges: all.map(transcriptEntryToControlExchange), allSteps: all.map(e => e.step), requireAnonymousAblation: spec.id === 'auth_bypass',
    missingControlDetail: 'composite terminal cites zero controls', policy,
  })
  if (rej) {
    const rejectedBy = String(rej.evidence.rejectedBy)
    return { ...composite, confirmed: false, failedStage: 'terminal_impact', rejectedBy, reason: rej.reason, evidence: rej.evidence }
  }
  const compiledPredicate = policy.signingKey && policy.compileFixPredicate?.(receipt, transcript, {
    confirmed: true, signingKey: policy.signingKey, vulnClass: composite.terminalVulnClass,
    evidence: composite.terminalVerification?.evidence ?? composite.evidence,
  })
  return compiledPredicate ? { ...composite, compiledPredicate } : composite
}

/** 1-node envelope leaf projection: a composite-gate rejection never surfaces a stale `confirmed: true` leaf. */
function envelopeSingleHopVerification(compRes: CompositeReceiptVerification, canonical: ProofReceipt, rule: ReceiptVerification['rule'],
): ReceiptVerification {
  const leaf: ReceiptVerification = compRes.terminalVerification ?? {
    confirmed: compRes.confirmed, vulnClass: canonical.vulnClass, rule, reason: compRes.reason,
    observed: canonical.claimedDelta, expected: 'host-custody verified single-hop composite envelope', ...opt({ evidence: compRes.evidence }),
  }
  if (compRes.confirmed || !leaf.confirmed) return leaf
  return {...leaf, confirmed: false, reason: compRes.reason, failureCode: 'oracle_disagreement',
    evidence: { ...(leaf.evidence ?? {}), rejectedBy: compRes.rejectedBy ?? `composite_${compRes.failedStage ?? 'receipt'}` },
  }
}

export class UnregisteredTerminalOracleError extends Error {
  constructor(message: string) { super(message); this.name = 'UnregisteredTerminalOracleError' }
}

function guardHandler<A extends unknown[], R>(handler: (...args: A) => R, label: string, isValid: (res: Record<string, unknown>) => boolean,
): (...args: A) => R {
  return (...args) => {
    const result = assertSynchronousVerdict(handler(...args), label)
    if (!isRecord(result) || !isValid(result)) throw new TypeError(`${label} returned a malformed verdict (fail-closed).`)
    return result
  }
}

const guardSingleHopHandler = (handler: SingleHopRuleHandler): SingleHopRuleHandler =>
  guardHandler(handler, 'TerminalOracleRegistry single-hop handler', r => typeof r.confirmed === 'boolean')

const guardV8FamilyHandler = (handler: V8FamilyHandler): V8FamilyHandler =>
  guardHandler(handler, 'TerminalOracleRegistry v8 family handler', r => typeof r.required === 'boolean' && typeof r.satisfied === 'boolean')

/** Monotonic conjunction guard: extra handlers may tighten or refine rejections, never weaken a built-in rejection. */
function guardLayered<A extends unknown[], R extends { reason: string; evidence?: Record<string, unknown> }>(
  builtIn: (...args: A) => R, extra: (...args: A) => R, kind: string,
  isOverride: (b: R, e: R) => boolean, buildReject: (b: R, reason: string, evidence: Record<string, unknown>) => R,
): (...args: A) => R {
  return (...args) => {
    const b = builtIn(...args), e = extra(...args)
    if (!isOverride(b, e)) return e
    return buildReject(b,
      `Monotonic kernel guard blocked extra ${kind} handler override of built-in rejection: ${b.reason}`,
      { ...(b.evidence ?? {}), rejectedBy: 'builtin_oracle_monotonic_guard' },)
  }
}

const guardLayeredSingleHopHandler = (builtIn: SingleHopRuleHandler, extra: SingleHopRuleHandler): SingleHopRuleHandler =>
  guardLayered(builtIn, guardSingleHopHandler(extra), 'single-hop', (b, e) => !b.confirmed && e.confirmed,
    (b, reason, evidence) => ({ ...b, confirmed: false, failureCode: 'oracle_disagreement', reason, evidence }),)

const guardLayeredV8FamilyHandler = (builtIn: V8FamilyHandler, extra: V8FamilyHandler): V8FamilyHandler =>
  guardLayered(builtIn, guardV8FamilyHandler(extra), 'v8',
    (b, e) => !(b.required && b.satisfied) && ((e.required && e.satisfied) || (b.required && !e.required)),
    (b, reason, evidence) => ({ ...b, family: b.family, required: true, satisfied: false, reason, evidence }),)

function assertRegisteredHandler(kind: 'single-hop' | 'v8', id: string, handler: unknown, prefix = ''): void {
  const allowed = kind === 'single-hop' ? SINGLE_HOP_RULE_SET : V8_FAMILY_SET
  if (!allowed.has(id) || typeof handler !== 'function') {
    const noun = kind === 'single-hop' ? 'single-hop oracle' : 'v8 oracle family'
    const target = kind === 'single-hop' ? 'single-hop rule' : 'v8 family'
    throw new TypeError(`TerminalOracleRegistry: ${prefix}${noun} "${id}" is not a registered ${target} with a handler (fail-closed).`)
  }
}

function validateExtraOracles(extra: TerminalOracleExtensions | undefined): void {
  if (extra === undefined) return
  if (!isRecord(extra)) throw new TypeError('TerminalOracleRegistry: extraOracles must be a plain object (fail-closed).')
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_ORACLE_KEYS.has(key)) throw new TypeError(`TerminalOracleRegistry: unknown extraOracles key "${key}" (fail-closed).`)
    const sub = extra[key]
    if (sub !== undefined && !isRecord(sub)) throw new TypeError(`TerminalOracleRegistry: extraOracles.${key} must be a plain object (fail-closed).`)
  }
}

function applyExtraOracles<K extends string, H>(kind: 'single-hop' | 'v8', target: Map<K, H>, rawMap: Readonly<Partial<Record<K, H>>> | undefined,
  guardSingle: (h: H) => H, guardLayer: (builtIn: H, extra: H) => H,
): void {
  for (const [id, handler] of Object.entries(rawMap ?? {})) {
    assertRegisteredHandler(kind, id, handler, 'extra ')
    const key = id as K, fn = handler as H, existing = target.get(key)
    target.set(key, existing ? guardLayer(existing, fn) : guardSingle(fn))
  }
}

function buildTerminalOracleHandlerTables(options: TerminalOracleRegistryOptions): {
  singleHop: Map<SingleHopOracleRule, SingleHopRuleHandler>; v8: Map<V8OracleFamily, V8FamilyHandler>
} {
  validateExtraOracles(options.extraOracles)
  const withDefaults = options.registerDefaults !== false
  const singleHop = new Map<SingleHopOracleRule, SingleHopRuleHandler>(withDefaults ? SINGLE_HOP_ORACLE_RULES.map(rule => [rule, defaultSingleHopHandler]) : [])
  const v8 = new Map<V8OracleFamily, V8FamilyHandler>(withDefaults ? REGISTERED_V8_ORACLE_FAMILIES.map(family => [family, defaultV8FamilyHandler]) : [])
  const extra = options.extraOracles
  applyExtraOracles('single-hop', singleHop, extra && Object.hasOwn(extra, 'singleHopRules') ? extra.singleHopRules : undefined,
    guardSingleHopHandler, guardLayeredSingleHopHandler,)
  applyExtraOracles('v8', v8, extra && Object.hasOwn(extra, 'v8Families') ? extra.v8Families : undefined, guardV8FamilyHandler, guardLayeredV8FamilyHandler,)
  return { singleHop, v8 }
}

function buildCompositeVerifyOptions(
  policy: TerminalOraclePolicyContext, factLog: HostFactLog, oracleEvaluator: CompositeOracleEvaluator, includeSigningKey: boolean,
): CompositeVerifyOptions {
  return {...(policy.compositeOptions ?? {}),
    oracleEvaluator,...opt({ signingKey: includeSigningKey ? policy.signingKey : undefined, attackerPersonas: policy.attackerPersonas,
      forbiddenShortcutPersonas: policy.forbiddenShortcutPersonas,
    }),...def({ benchmarkMode: policy.benchmarkMode, requireCleanSessionFlag: policy.requireCleanSessionFlag }), strictHostDerivation: true, factLog,
  }
}

export class TerminalOracleRegistry {
  readonly #singleHopRules: Map<SingleHopOracleRule, SingleHopRuleHandler>
  readonly #v8Families: Map<V8OracleFamily, V8FamilyHandler>
  readonly #defaultPublicnessReplayBudget = new PublicnessReplayBudgetLedger()
  readonly #sealed: boolean
  readonly sealed: boolean

  constructor(options: TerminalOracleRegistryOptions = {}) {
    if (!isRecord(options)) throw new TypeError('TerminalOracleRegistry: options must be an object (fail-closed).')
    const tables = buildTerminalOracleHandlerTables(options)
    this.#singleHopRules = tables.singleHop
    this.#v8Families = tables.v8
    this.#sealed = options.sealed === true
    this.sealed = this.#sealed
    if (this.#sealed) Object.freeze(this)
  }

  private assertUnsealed(what: string): void {
    if (this.#sealed) {
      throw new TypeError(
        `TerminalOracleRegistry is sealed: cannot register ${what} (build an isolated registry via createKernel({ extraTerminalOracles }) instead).`,
      ) }
  }

  registerSingleHopRule(rule: SingleHopOracleRule, handler: SingleHopRuleHandler): void {
    this.assertUnsealed(`single-hop rule "${rule}"`)
    assertRegisteredHandler('single-hop', String(rule), handler)
    this.#singleHopRules.set(rule, guardSingleHopHandler(handler))
  }

  registerV8Family(family: V8OracleFamily, handler: V8FamilyHandler): void {
    this.assertUnsealed(`v8 family "${family}"`)
    assertRegisteredHandler('v8', String(family), handler)
    this.#v8Families.set(family, guardV8FamilyHandler(handler))
  }

  listRegisteredRules(): readonly SingleHopOracleRule[] { return Object.freeze([...this.#singleHopRules.keys()]) }
  listRegisteredV8Families(): readonly V8OracleFamily[] { return Object.freeze([...this.#v8Families.keys()]) }
  listOracleSpecs(): readonly OracleSpec[] { return DEFAULT_ORACLE_SPEC_REGISTRY.list() }
  resolveOracleSpec(input: string | LabelToOracleQuery): OracleSpec | null { return labelToOracle(input, DEFAULT_ORACLE_SPEC_REGISTRY) }
  canonicalCweFor(input: string | LabelToOracleQuery): string | null { return canonicalCweForOracle(input, DEFAULT_ORACLE_SPEC_REGISTRY) }
  listRegisteredClaimKinds(): readonly OracleClaimKind[] { return listRegisteredClaimEvaluatorKinds() }
  claimEvaluatorSpecsFor(kind: OracleClaimKind): readonly string[] { return getRegisteredClaimEvaluatorSpecs(kind) }

  private envelopeEmbeddedEvaluator(pointerRef: Extract<TerminalOraclePointerRef, { kind: 'single_hop' }>,
    policyContext: TerminalOraclePolicyContext, effectivePolicy: TerminalOraclePolicyContext,): CompositeOracleEvaluator {
    const embeddedPolicy: TerminalOraclePolicyContext = { ...effectivePolicy, strictHostDerivation: true, derivedCredentialProvenance: undefined }
    const overrides = opt({ armOverrides: pointerRef.armOverrides, evidenceRoleOverrides: pointerRef.evidenceRoleOverrides })
    return {
      evaluate: (fl, ref, ctx) => ref.kind === 'single_hop' ? this.evaluate(fl, { kind: 'single_hop', receipt: ref.receipt, ...overrides }, embeddedPolicy)
        : this.evaluate(fl, ref, { ...(ctx ?? {}), ...opt({ signingKey: policyContext.signingKey }), strictHostDerivation: true }), }
  }

  private assertBoundCompositeEvaluator(policyContext: TerminalOraclePolicyContext): void {
    if (policyContext.compositeOptions?.oracleEvaluator !== undefined && policyContext.compositeOptions.oracleEvaluator !== this) {
      throw new TypeError('TerminalOracleRegistry.evaluate: compositeOptions.oracleEvaluator cannot override the bound TerminalOracleRegistry (fail-closed).') }
  }

  evaluate(factLog: HostFactLog, pointerRef: TerminalOraclePointerRef, policyContext: TerminalOraclePolicyContext = {}): TerminalOracleResult {
    const effectivePolicy: TerminalOraclePolicyContext =
      policyContext.publicnessReplayBudget || (!policyContext.runId && !policyContext.publicnessReplayProbe) ? policyContext
        : { ...policyContext, publicnessReplayBudget: this.#defaultPublicnessReplayBudget }

    if (pointerRef.kind === 'v8_family') {
      const handler = this.#v8Families.get(pointerRef.family)
      if (!handler) {
        throw new UnregisteredTerminalOracleError(
          `Unregistered v8 oracle family "${pointerRef.family}" in TerminalOracleRegistry (fail-closed; no fallback evaluator).`,
        ) }
      const decision = handler(factLog, pointerRef.family, pointerRef.rawInput ?? {}, effectivePolicy, {
        ...opt({ econCtx: pointerRef.econCtx, verifySignature: pointerRef.verifySignature }),...def({ fallbackSig: pointerRef.fallbackSig }), })
      return { confirmed: decision.required && decision.satisfied, kind: 'v8_family', familyOrRule: pointerRef.family,
        reason: decision.reason, v8Decision: decision, ...opt({ evidence: decision.evidence }), } }

    if (pointerRef.kind === 'modern_saas') return evaluateModernSaasPointerRef(factLog, pointerRef)

    if (pointerRef.kind === 'composite') {
      this.assertBoundCompositeEvaluator(policyContext)
      const hostTranscript = factLog.toHostSignedTranscript()
      const sanitized = sanitizeAndBindCompositeReceipt(pointerRef.receipt, factLog, { ...policyContext, strictHostDerivation: true })
      if (sanitized.bindingError) {
        return { confirmed: false, kind: 'composite', reason: sanitized.bindingError,
          familyOrRule: String((isRecord(pointerRef.receipt) ? pointerRef.receipt.terminalVulnClass : undefined) ?? 'composite'), } }
      const composite = gateConfirmedComposite(effectivePolicy, hostTranscript, sanitized.receipt,
        verifyCompositeReceipt(sanitized.receipt, hostTranscript, buildCompositeVerifyOptions(policyContext, factLog, this, true)),)
      return { confirmed: composite.confirmed,
        ...opt({ compiledPredicate: composite.compiledPredicate, singleHop: composite.terminalVerification, evidence: composite.evidence }),
        kind: 'composite', familyOrRule: String(composite.terminalOracleFamily ?? composite.terminalVulnClass), reason: composite.reason, composite, } }

    const parsed = proofReceiptSchema.safeParse(pointerRef.receipt)
    if (!parsed.success) {
      const issue = parsed.error.issues[0]
      const reason = `Receipt failed schema validation: ${issue?.path.join('.') || 'receipt'} ${issue?.message ?? ''}`.slice(0, 400)
      return singleHopResult('none', rejectSingleHop('invalid', 'none', reason, 'invalid receipt', 'a well-formed ProofReceipt')) }
    const receipt = parsed.data, { rule } = receiptRuleFor(receipt.vulnClass, receipt)
    if (rule === 'none') {
      return singleHopResult('none', rejectSingleHop(
        receipt.vulnClass, 'none', `No confirmation rule for vulnerability class "${receipt.vulnClass}".`,
        receipt.claimedDelta, 'a registered single-hop confirmation rule',)) }

    const hostTranscript = factLog.toHostSignedTranscript(
      opt({ armOverrides: pointerRef.armOverrides, evidenceRoleOverrides: pointerRef.evidenceRoleOverrides }),)
    const handler = this.#singleHopRules.get(rule)
    if (!handler) {
      throw new UnregisteredTerminalOracleError(
        `Single-hop rule "${rule}" is not registered in TerminalOracleRegistry (fail-closed; no unsanitized fallback).`,
      ) }

    if (pointerRef.enforceCompositeEnvelope) {
      this.assertBoundCompositeEvaluator(policyContext)
      const envCustodyErr = checkHostCustodySignatures(receipt, factLog.toHostSignedTranscript(), policyContext)
      if (envCustodyErr) {
        return singleHopResult(rule, rejectSingleHop(receipt.vulnClass, rule, envCustodyErr, receipt.claimedDelta, 'host-custody verified transcript records'))
      }
      const canonical = sanitizeSingleHopReceiptForHostCustody(receipt, factLog, policyContext)
      const wrapped = singleReceiptToComposite(canonical, {
        ...opt({ replayMode: policyContext.replayMode }), ...def({ benchmarkMode: policyContext.benchmarkMode }), })
      const compRes = verifyCompositeReceipt(wrapped, hostTranscript,
        buildCompositeVerifyOptions(policyContext, factLog, this.envelopeEmbeddedEvaluator(pointerRef, policyContext, effectivePolicy), false),)
      return singleHopResult(rule, envelopeSingleHopVerification(compRes, canonical, rule), compRes) }

    return singleHopResult(rule, handler(factLog, receipt, hostTranscript, effectivePolicy))
  }
}

interface ModernSaasExchangeBinding {
  readonly role: string; readonly witness: HostVerifiedExchangeWitness | unknown
  readonly origin?: string; readonly method?: string; readonly path?: string; readonly status?: number | null; readonly actor?: string
}

function collectModernSaasExchangeBindings(pointerRef: Extract<TerminalOraclePointerRef, { kind: 'modern_saas' }>,
): ModernSaasExchangeBinding[] {
  const out: ModernSaasExchangeBinding[] = []
  const push = (role: string, ex: { hostWitness?: unknown; origin?: string; method?: string; status?: number | null; actor?: string } | null | undefined,
    path?: string,): void => {
    if (ex) out.push({ role, witness: ex.hostWitness, origin: ex.origin, method: ex.method, path, status: ex.status, actor: ex.actor })
  }
  if (pointerRef.oracle === 'sca_corroborated_cve') {
    push('exchange', pointerRef.input?.exchange, pointerRef.input?.exchange?.livePath)
    push('negativeControl', pointerRef.input?.negativeControl, pointerRef.input?.negativeControl?.livePath)
    return out
  }
  if (pointerRef.oracle === 'signed_url_upload_policy') {
    push('exchange', pointerRef.input?.exchange, pointerRef.input?.exchange?.pathAndQuery ?? undefined)
    return out
  }
  if (Array.isArray(pointerRef.input?.baseline)) pointerRef.input.baseline.forEach((ex, i) => push(`baseline[${i}]`, ex, ex?.path))
  for (const [role, ex] of [
    ['spoofed', pointerRef.input?.spoofed], ['spoofedFollowUp', pointerRef.input?.spoofedFollowUp], ['postSpoofControl', pointerRef.input?.postSpoofControl],
  ] as const) push(role, ex, ex?.path)
  return out
}

function evaluateModernSaasPointerRef(factLog: HostFactLog, pointerRef: Extract<TerminalOraclePointerRef, { kind: 'modern_saas' }>,
): TerminalOracleResult {
  const toResult = (verdict: ModernSaasOracleVerdict): TerminalOracleResult => ({
    confirmed: verdict.confirmed, kind: 'modern_saas', familyOrRule: verdict.oracleId,
    reason: verdict.reason, modernSaasVerdict: verdict, evidence: { ...verdict.evidence },
  })
  const rejectCustody = (rejectedBy: string, reason: string, evidence: Record<string, unknown>): TerminalOracleResult =>
    toResult(Object.freeze({ confirmed: false, oracleId: pointerRef.oracle, reason, rejectedBy,
      missingEvidence: Object.freeze(['host_fact_log_exchange_custody']), evidence: Object.freeze({ ...evidence }), }))

  for (const b of collectModernSaasExchangeBindings(pointerRef)) {
    if (!isHostVerifiedExchangeWitness(b.witness)) continue
    const id = b.witness.signedExchangeId, fact = factLog.getExchange(id)
    if (!fact) {
      return rejectCustody('host_fact_log_missing_exchange',
        `HostFactLog custody check failed: cited exchange "${id}" (${b.role}) not present in HostFactLog.`,
        { role: b.role, missingExchangeId: id },) }
    if (!b.witness.contentDigest || b.witness.contentDigest.toLowerCase() !== computeHostExchangeContentDigest(fact)) {
      return rejectCustody('host_fact_log_digest_mismatch',
        `HostFactLog contentDigest mismatch for exchange "${id}" (${b.role}); witness does not match recorded host exchange.`,
        { role: b.role, exchangeId: id },) }
    const mismatch = (typeof b.origin === 'string' && normCase(fact.origin) !== normCase(b.origin))
      || (typeof b.method === 'string' && normCase(fact.method, true) !== normCase(b.method, true)) || (b.status !== undefined && fact.status !== b.status)
      || (typeof b.path === 'string' && fact.pathAndQuery.split('?')[0] !== b.path.split('?')[0])
      || (typeof b.actor === 'string' && normCase(fact.actor ?? 'anon') !== normCase(b.actor))
    if (mismatch) {
      return rejectCustody(
        'host_fact_log_field_mismatch', `HostFactLog field binding mismatch for exchange "${id}" (${b.role}).`, { role: b.role, exchangeId: id },
      ) }
  }

  switch (pointerRef.oracle) {
    case 'sca_corroborated_cve': return toResult(evaluateScaCorroboratedCve(pointerRef.input))
    case 'signed_url_upload_policy': return toResult(evaluateSignedUrlUploadPolicy(pointerRef.input))
    case 'xff_ratelimit_bypass': return toResult(evaluateXffRateLimitBypass(pointerRef.input))
    default: {
      const badOracle = String((pointerRef as { oracle?: unknown }).oracle)
      throw new UnregisteredTerminalOracleError(`Unregistered modern_saas oracle "${badOracle}" (fail-closed).`)
    }
  }
}

/** Shared process default: built-in handlers only, sealed against global verdict handler mutation. */
export const defaultTerminalOracleRegistry = new TerminalOracleRegistry({ sealed: true })

class DefaultTerminalOracleBinding {
  #active: TerminalOracleRegistry | null = null

  bind(registry: TerminalOracleRegistry | null): void {
    if (registry !== null && !(registry instanceof TerminalOracleRegistry)) {
      throw new TypeError('registerDefaultTerminalOracleRegistry: expected a TerminalOracleRegistry instance or null (fail-closed).') }
    this.#active = registry
    registerDefaultCompositeOracleEvaluator(registry)
  }

  resolve(): TerminalOracleRegistry {
    if (!this.#active) throw new UnregisteredTerminalOracleError('TerminalOracleRegistry is not registered (fail-closed; zero unsanitized fallback).')
    return this.#active
  }
}

const defaultTerminalOracleBinding: Readonly<DefaultTerminalOracleBinding> = Object.freeze(new DefaultTerminalOracleBinding())

export function registerDefaultTerminalOracleRegistry(registry: TerminalOracleRegistry | null): TerminalOracleRegistry | null {
  defaultTerminalOracleBinding.bind(registry)
  return registry
}

const importBoundDefaultTerminalOracleRegistry = registerDefaultTerminalOracleRegistry(defaultTerminalOracleRegistry)

export function evaluateTerminalOracle(factLog: HostFactLog, pointerRef: TerminalOraclePointerRef, policyContext: TerminalOraclePolicyContext = {},
): TerminalOracleResult {
  return assertSynchronousVerdict(defaultTerminalOracleBinding.resolve().evaluate(factLog, pointerRef, policyContext), 'evaluateTerminalOracle')
}

/** Authoritative production path for single-hop agent-script receipts: enforces the 1-node composite envelope. */
export function evaluateSingleHopProductionEnvelope(factLog: HostFactLog,
  built: {
    readonly receipt: ProofReceipt
    readonly armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    readonly evidenceRoleOverrides?: ReadonlyMap<string, string>
  },
  policy: SingleHopProductionPolicy,
  registry: TerminalOracleRegistry = defaultTerminalOracleRegistry,
): TerminalOracleResult {
  const { attackerPersonas: _attackerAllowlist, ...compositeOptions } = policy.compositeOptions ?? {}
  return registry.evaluate(factLog, { kind: 'single_hop', receipt: built.receipt, enforceCompositeEnvelope: true,
      ...opt({ armOverrides: built.armOverrides, evidenceRoleOverrides: built.evidenceRoleOverrides }), }, { strictHostDerivation: true,
      compositeOptions,...opt({ signingKey: policy.signingKey, forbiddenShortcutPersonas: compositeOptions.forbiddenShortcutPersonas,
        runId: factLog.runId || undefined, trustedOracleEvents: built.receipt.oracleEvents?.length ? built.receipt.oracleEvents : undefined, }), },)
}
