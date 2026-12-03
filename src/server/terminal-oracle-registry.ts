/**
 * TerminalOracleRegistry — Unified Typed Oracle Registry (Option 2, Move 1).
 *
 * Single host-side verification boundary taking `(factLog: HostFactLog, pointerRef, policyContext)`
 * that registers and dispatches BOTH:
 *   1. All 6 v8 multi-hop extended oracle families (delegating cleanly to `v8-oracle-families.ts`
 *      after host-only hydration via `v8-oracle-hydrate.ts`), AND
 *   2. All single-hop `ProofReceipt` / floor-recipe verification classes (`impact`, `oob`, `timing`,
 *      `boolean`, `status_differential`, `browser`, `redirect`, `conserved_balance`, `auth_bypass`),
 *      routing single-hop proofs through the exact same host-custody boundary as 1-hop
 *      `CompositeProofReceipt` and deriving request bodies, actor/tenant, ambient auth, SameSite,
 *      and exchange ordering strictly from `HostFactLog` — never from untrusted worker claim scalars.
 */
import {
  compositeProofReceiptSchema,
  registerDefaultCompositeOracleEvaluator,
  singleReceiptToComposite,
  verifyCompositeReceipt,
  verifyHostRecordSignature,
  type CompositeOracleEvaluator,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostSignableRecord,
  type HostSignedTranscript,
  type ReplayMode,
} from './composite-receipt.ts'
import type { PolicyJudgeDecision, PolicyJudgeInput, PolicyJudgeOptions, PolicyJudgeVerdict } from './policy-judge.ts'
import type { CompiledVerifyFixPredicate, VerifyFixCompileDecision } from './verify-fix-predicate.ts'
import type { HostFactLog } from './host-fact-log.ts'
import type { ImpactStep } from './oracle-invariants.ts'
import {
  constructHostEvidence,
  sanitizeReceiptByAllowlist,
} from './evidence-provenance.ts'
import {
  proofReceiptSchema,
  receiptRuleFor,
  verifyHostEvidence,
  type ProofReceipt,
  type ReceiptVerification,
} from './proof-receipt.ts'
import {
  evaluateV8OracleFamily,
  type HostSignedRecord as V8OracleRecord,
  type SignatureVerifier,
  type V8OracleDecision,
  type V8OracleFamily,
  type V8OracleInputMap,
} from './v8-oracle-families.ts'
import {
  hydrateV8OracleInput,
  isHydratedStub,
  matchesHydratedRecord,
  type EconomicAutoHydrateContext,
  type HydratableTranscriptIndex,
} from './v8-oracle-hydrate.ts'
import {
  assertLegitimateControl,
  extractV8KernelStageContext,
  specDeclaresDeniedControl,
  transcriptEntryToControlExchange,
} from './proof-kernel/control-legitimacy.ts'
import {
  PublicnessReplayBudgetLedger,
  evaluateMustBeNonPublicStage,
  specRequiresNonPublic,
  type PublicnessReplayEnvironmentMode,
} from './proof-kernel/publicness.ts'

import {
  DEFAULT_ORACLE_SPEC_REGISTRY,
  REGISTERED_SINGLE_HOP_RULES,
  REGISTERED_V8_FAMILIES,
  canonicalCweForOracle,
  getRegisteredClaimEvaluatorSpecs,
  labelToOracle,
  listRegisteredClaimEvaluatorKinds,
  resolveReceiptRule,
  type LabelToOracleQuery,
  type OracleClaimKind,
  type OracleSpec,
} from './oracle-spec.ts'
import { assertSynchronousVerdict } from './kernel/spi.ts'
import {
  computeHostExchangeContentDigest,
  evaluateScaCorroboratedCve,
  isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
  type ModernSaasOracleVerdict,
  type ScaCorroboratedCveInput,
} from './kernel/oracles/sca-corroborated-cve.ts'
import { evaluateSignedUrlUploadPolicy, type SignedUrlUploadPolicyInput } from './kernel/oracles/signed-url-upload-policy.ts'
import { evaluateXffRateLimitBypass, type XffRateLimitBypassInput } from './kernel/oracles/xff-ratelimit-bypass.ts'

export type SingleHopOracleRule = Exclude<ReceiptVerification['rule'], 'none'>

export const SINGLE_HOP_ORACLE_RULES: readonly SingleHopOracleRule[] = REGISTERED_SINGLE_HOP_RULES

export const REGISTERED_V8_ORACLE_FAMILIES: readonly V8OracleFamily[] = REGISTERED_V8_FAMILIES

export type TerminalOraclePointerRef =
  | {
      kind: 'single_hop'
      receipt: ProofReceipt | unknown
      armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
      evidenceRoleOverrides?: ReadonlyMap<string, string>
      /** Optional composite wrapper check (routes 1-hop receipt through 1-node CompositeProofReceipt custody checks). */
      enforceCompositeEnvelope?: boolean
    }
  | {
      kind: 'v8_family'
      family: V8OracleFamily
      rawInput?: Record<string, unknown>
      econCtx?: EconomicAutoHydrateContext
      fallbackSig?: string
      verifySignature?: SignatureVerifier
    }
  | {
      kind: 'composite'
      receipt: CompositeProofReceipt | unknown
    }
  | {
      kind: 'modern_saas'
      oracle: 'sca_corroborated_cve'
      input: ScaCorroboratedCveInput
    }
  | {
      kind: 'modern_saas'
      oracle: 'signed_url_upload_policy'
      input: SignedUrlUploadPolicyInput
    }
  | {
      kind: 'modern_saas'
      oracle: 'xff_ratelimit_bypass'
      input: XffRateLimitBypassInput
    }

export interface TerminalOraclePolicyContext {
  signingKey?: string
  attackerPersonas?: readonly string[]
  forbiddenShortcutPersonas?: readonly string[]
  benchmarkMode?: boolean
  requireCleanSessionFlag?: boolean
  allowedExchangeIds?: ReadonlySet<string>
  replayMode?: ReplayMode
  /**
   * When `true` (default), untrusted worker-supplied claim scalars (`requiredRole`,
   * `resourceTenant`, `conservedBalance.unitDebit`, `oracleEvents`) are neutralized or
   * strictly bounded by host facts so mutating worker scalars can never flip a verdict.
   */
  strictHostDerivation?: boolean
  /** Explicitly host-trusted oracle events (e.g. from floor spec or host CSRF observation). */
  trustedOracleEvents?: readonly string[]
  /** Optional host run identifier for per-run HMAC nonce-ledger binding (`R3-16`). */
  runId?: string
  /** Explicitly host-trusted composite verification options. */
  compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  /** Host-configured Tier-2 advisory policy judge options (clamped needs_review-only; never confirms). */
  policyJudge?: PolicyJudgeOptions
  /** Optional non-kernel Tier-2 advisor hook injected by host callers outside the confirmation TCB. */
  policyJudgeEvaluator?: (input: PolicyJudgeInput) => PolicyJudgeDecision
  /** Optional non-kernel 0-LLM Verify Fix predicate compiler injected by host callers outside the TCB. */
  compileFixPredicate?: (
    receipt: CompositeProofReceipt,
    transcript: HostSignedTranscript,
    decision: VerifyFixCompileDecision,
  ) => CompiledVerifyFixPredicate | null
  /**
   * B2: set ONLY by `verifyCompositeReceipt` when it evaluates a terminal proof embedded in a >= 2-hop DAG whose
   * attacker-provenance stage already validated every derived capability's minting hop. A bare single-hop
   * receipt never carries it, so a capability-authenticated single-hop authorization probe fails closed.
   */
  derivedCredentialProvenance?: 'composite_dag'
  /** R3-17: Environment mode enforced by budgeted publicness replay stage (defaults to `'prod_readonly'`). */
  environmentMode?: PublicnessReplayEnvironmentMode
  /** R3-17: Optional per-run finite budget ledger for active publicness replay checks. */
  publicnessReplayBudget?: PublicnessReplayBudgetLedger
  /** R3-17: Optional active unauthenticated replay probe executor gated by `publicnessReplayBudget`. */
  publicnessReplayProbe?: (target: { method: string; route: string }) => ImpactStep | null
  /** R3-17: Fail closed when active publicness replay is denied by budget or `prod_readonly` policy. */
  failClosedOnPublicnessReplayDenied?: boolean
  /** R3-17: Optional observer invoked whenever a spec-driven kernel stage executes. */
  onKernelStageExecuted?: (event: {
    stage: 'control_legitimacy' | 'must_be_non_public'
    specId: string
    ok: boolean
    reason: string
  }) => void
}

export interface TerminalOracleResult {
  readonly confirmed: boolean
  readonly kind: TerminalOraclePointerRef['kind']
  readonly familyOrRule: string
  readonly reason: string
  readonly singleHop?: ReceiptVerification
  readonly v8Decision?: V8OracleDecision
  readonly composite?: CompositeReceiptVerification
  readonly modernSaasVerdict?: ModernSaasOracleVerdict
  readonly evidence?: Record<string, unknown>
  /** Three-way verdict when Tier-2 ran (`needs_review` is never confirmed). */
  readonly verdict?: PolicyJudgeVerdict
  readonly policyJudgeDecision?: PolicyJudgeDecision
  /** 0-LLM Verify Fix predicate compiled from the confirming host-signed transcript. */
  readonly compiledPredicate?: CompiledVerifyFixPredicate
}

export type SingleHopRuleHandler = (
  factLog: HostFactLog,
  receipt: ProofReceipt,
  transcript: HostSignedTranscript,
  policy: TerminalOraclePolicyContext,
) => ReceiptVerification

export type V8FamilyHandler = (
  factLog: HostFactLog,
  family: V8OracleFamily,
  rawInput: Record<string, unknown>,
  policy: TerminalOraclePolicyContext,
  opts?: { econCtx?: EconomicAutoHydrateContext; fallbackSig?: string; verifySignature?: SignatureVerifier },
) => V8OracleDecision

export function sanitizeSingleHopReceiptForHostCustody(
  receipt: ProofReceipt,
  factLog: HostFactLog,
  policy: TerminalOraclePolicyContext,
): ProofReceipt {
  const orderedIds = factLog
    .orderedExchanges(receipt.exchangeIds)
    .map(f => f.exchangeId)
  // Preserve missing IDs so verifyReceipt explicitly rejects absent citations rather than dropping them.
  const missingIds = receipt.exchangeIds.filter(id => !factLog.getExchange(id))
  const hostOrderedExchangeIds = missingIds.length > 0
    ? [...orderedIds, ...missingIds]
    : orderedIds

  // R3-16 strict allowlist host custody (ZERO spread of untrusted keys): preserves ONLY
  // allowlisted routing/citation fields + host-ordered exchangeIds + explicitly host-trusted
  // oracleEvents. Unconditionally strips requiredRole, resourceTenant, expectControlDenied,
  // proofPatterns, injectedAtMs, conservedBalance (balanceField/capField/unitDebit), worker
  // oracleEvents, and any unknown/future worker scalars.
  return sanitizeReceiptByAllowlist(receipt, hostOrderedExchangeIds, policy.trustedOracleEvents)
}

function sanitizeEmbeddedReceiptField(
  rawEmbedded: unknown,
  factLog: HostFactLog,
  policy: TerminalOraclePolicyContext,
): { sanitized: unknown; parsed?: ProofReceipt } {
  if (!rawEmbedded || typeof rawEmbedded !== 'object') return { sanitized: rawEmbedded }
  const parsed = proofReceiptSchema.safeParse(rawEmbedded)
  if (!parsed.success) return { sanitized: rawEmbedded }
  const clean = sanitizeSingleHopReceiptForHostCustody(parsed.data, factLog, {
    ...policy,
    strictHostDerivation: true,
    // Never pass untrusted worker oracleEvents into embedded composite receipts.
    trustedOracleEvents: undefined,
  })
  return { sanitized: clean, parsed: clean }
}

function sanitizeAndBindCompositeReceipt(
  rawReceipt: unknown,
  factLog: HostFactLog,
  policy: TerminalOraclePolicyContext,
): { receipt: unknown; bindingError?: string } {
  if (!rawReceipt || typeof rawReceipt !== 'object' || Array.isArray(rawReceipt)) {
    return { receipt: rawReceipt }
  }
  const rec = rawReceipt as Record<string, unknown>
  const rawHops = Array.isArray(rec.hops) ? rec.hops : null
  const sanitizedHops = rawHops
    ? rawHops.map(rawHop => {
        if (!rawHop || typeof rawHop !== 'object' || Array.isArray(rawHop)) return rawHop
        const hopObj = rawHop as Record<string, unknown>
        if (!hopObj.proofReceipt) return rawHop
        const { sanitized } = sanitizeEmbeddedReceiptField(hopObj.proofReceipt, factLog, policy)
        return { ...hopObj, proofReceipt: sanitized }
      })
    : undefined

  let sanitizedTerminalImpact = rec.terminalImpact
  let bindingError: string | undefined
  if (rec.terminalImpact && typeof rec.terminalImpact === 'object' && !Array.isArray(rec.terminalImpact)) {
    const ti = rec.terminalImpact as Record<string, unknown>
    if (ti.proofReceipt) {
      const { sanitized, parsed } = sanitizeEmbeddedReceiptField(ti.proofReceipt, factLog, policy)
      sanitizedTerminalImpact = { ...ti, proofReceipt: sanitized }
      if (parsed) {
        // R2-H-6: Bind embedded terminal proofReceipt class to terminalVulnClass and bind its
        // exchange/OOB/trace citations to the terminal hop (+ pre/post terminal controls).
        const terminalClass = typeof rec.terminalVulnClass === 'string' ? rec.terminalVulnClass.trim().toLowerCase() : ''
        const embeddedClass = parsed.vulnClass.trim().toLowerCase()
        if (terminalClass && embeddedClass && terminalClass !== embeddedClass) {
          const termRule = receiptRuleFor(terminalClass, parsed)
          const embRule = receiptRuleFor(embeddedClass, parsed)
          const sameImpactClass = Boolean(termRule.impactClass && embRule.impactClass && termRule.impactClass === embRule.impactClass)
          const sameRule = termRule.rule !== 'none' && termRule.rule === embRule.rule && termRule.rule !== 'impact'
          if (!sameImpactClass && !sameRule) {
            bindingError = `Embedded terminal proofReceipt vulnClass "${parsed.vulnClass}" does not match composite terminalVulnClass "${String(rec.terminalVulnClass)}".`
          }
        }
        if (!bindingError && sanitizedHops && typeof ti.terminalHopId === 'string') {
          const termHop = sanitizedHops.find(
            h => h && typeof h === 'object' && (h as Record<string, unknown>).hopId === ti.terminalHopId,
          ) as Record<string, unknown> | undefined
          if (termHop) {
            const allowedEx = new Set<string>([
              ...(Array.isArray(termHop.exchangeIds) ? termHop.exchangeIds.filter((x): x is string => typeof x === 'string') : []),
              ...(Array.isArray(ti.preChainControlExchangeIds) ? ti.preChainControlExchangeIds.filter((x): x is string => typeof x === 'string') : []),
              ...(Array.isArray(ti.postChainReadbackExchangeIds) ? ti.postChainReadbackExchangeIds.filter((x): x is string => typeof x === 'string') : []),
            ])
            const allowedOob = new Set<string>(
              Array.isArray(termHop.oobEventIds) ? termHop.oobEventIds.filter((x): x is string => typeof x === 'string') : [],
            )
            const allowedTrace = new Set<string>(
              Array.isArray(termHop.browserTraceIds) ? termHop.browserTraceIds.filter((x): x is string => typeof x === 'string') : [],
            )
            const unboundEx = parsed.exchangeIds.find(id => !allowedEx.has(id))
            const unboundOob = parsed.oobEventIds.find(id => !allowedOob.has(id))
            const unboundTrace = parsed.browserTraceIds.find(id => !allowedTrace.has(id))
            if (unboundEx) {
              bindingError = `Embedded terminal proofReceipt cites exchange "${unboundEx}" outside terminal hop "${ti.terminalHopId}".`
            } else if (unboundOob) {
              bindingError = `Embedded terminal proofReceipt cites OOB event "${unboundOob}" outside terminal hop "${ti.terminalHopId}".`
            } else if (unboundTrace) {
              bindingError = `Embedded terminal proofReceipt cites browser trace "${unboundTrace}" outside terminal hop "${ti.terminalHopId}".`
            }
          }
        }
      }
    }
  }

  return {
    receipt: {
      ...rec,
      ...(sanitizedHops ? { hops: sanitizedHops } : {}),
      ...(sanitizedTerminalImpact !== undefined ? { terminalImpact: sanitizedTerminalImpact } : {}),
    },
    ...(bindingError ? { bindingError } : {}),
  }
}

function checkHostCustodySignatures(
  receipt: ProofReceipt,
  transcript: HostSignedTranscript,
  policy: TerminalOraclePolicyContext,
): string | null {
  if (policy.allowedExchangeIds) {
    const disallowed = receipt.exchangeIds.find(id => !policy.allowedExchangeIds!.has(id))
    if (disallowed) {
      return `Receipt cites exchange "${disallowed}" outside the allowed host session transcript.`
    }
  }
  if (!policy.signingKey) return null
  const entriesById = new Map((transcript.entries ?? []).map(e => [e.exchangeId, e]))
  const oobById = new Map((transcript.oobEvents ?? []).map(o => [o.id, o]))
  const tracesById = new Map((transcript.browserTraces ?? []).map(t => [t.id, t]))
  const check = (ids: readonly string[], map: Map<string, HostSignableRecord>, label: string): string | null => {
    for (const id of ids) {
      const rec = map.get(id)
      if (!rec) return `Receipt cites ${label} "${id}" absent from HostFactLog.`
      if (!verifyHostRecordSignature(rec, policy.signingKey!)) {
        return `Host signature verification failed for ${label} "${id}".`
      }
    }
    return null
  }
  return check(receipt.exchangeIds, entriesById, 'exchange')
    ?? check(receipt.oobEventIds, oobById, 'OOB event')
    ?? check(receipt.browserTraceIds, tracesById, 'browser trace')
}

function runSingleHopPreOracleStages(
  spec: OracleSpec | undefined,
  receipt: ProofReceipt,
  transcript: HostSignedTranscript,
  policy: TerminalOraclePolicyContext,
  rule: SingleHopOracleRule,
): ReceiptVerification | null {
  if (!spec) return null
  const allEntries = transcript.entries ?? []
  const entriesById = new Map(allEntries.map(e => [e.exchangeId, e]))
  const cited = receipt.exchangeIds
    .map(id => entriesById.get(id))
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
  const probeEntry = cited.find(e => e.step.arm === 'probe' && typeof e.step.status === 'number' && e.step.status >= 200 && e.step.status < 300)
    ?? cited.find(e => e.step.arm === 'probe')
    ?? null
  const citedControls = cited.filter(e => e.step.arm === 'control')

  if (specDeclaresDeniedControl(spec)) {
    const allExchanges = allEntries.map(transcriptEntryToControlExchange)
    const probeEx = probeEntry ? transcriptEntryToControlExchange(probeEntry) : null
    if (citedControls.length === 0) {
      const reason = `Control legitimacy rejected (${spec.id}): receipt cites zero negative-control exchanges (fail-closed).`
      policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: spec.id, ok: false, reason })
      return {
        confirmed: false,
        vulnClass: receipt.vulnClass,
        rule,
        reason,
        observed: receipt.claimedDelta,
        expected: 'a legitimate negative control satisfying the spec control contract',
        evidence: { rejectedBy: 'missing_negative_control', specId: spec.id },
      }
    }
    for (const ctl of citedControls) {
      const res = assertLegitimateControl({
        spec,
        control: transcriptEntryToControlExchange(ctl),
        probe: probeEx,
        allEntries: allExchanges,
        requireAnonymousAblation: spec.id === 'auth_bypass',
      })
      policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: spec.id, ok: res.ok, reason: res.reason })
      if (!res.ok) {
        return {
          confirmed: false,
          vulnClass: receipt.vulnClass,
          rule,
          reason: res.reason,
          observed: receipt.claimedDelta,
          expected: 'a legitimate negative control satisfying the spec control contract',
          evidence: { rejectedBy: res.rejectedBy ?? 'control_legitimacy', specId: spec.id },
        }
      }
    }
  }

  if (specRequiresNonPublic(spec)) {
    const pub = evaluateMustBeNonPublicStage({
      spec,
      steps: allEntries.map(e => e.step),
      probe: probeEntry?.step ?? null,
      replayBudget: policy.publicnessReplayBudget,
      runId: policy.runId,
      environmentMode: policy.environmentMode,
      replayProbe: policy.publicnessReplayProbe,
      failClosedOnReplayDenied: policy.failClosedOnPublicnessReplayDenied,
    })
    policy.onKernelStageExecuted?.({ stage: 'must_be_non_public', specId: spec.id, ok: pub.passed, reason: pub.reason })
    if (!pub.passed) {
      return {
        confirmed: false,
        vulnClass: receipt.vulnClass,
        rule,
        reason: pub.reason,
        observed: receipt.claimedDelta,
        expected: 'a non-public protected resource',
        evidence: {
          rejectedBy: 'publicness',
          specId: spec.id,
          ...(pub.referenceId ? { publicnessReferenceId: pub.referenceId } : {}),
          ...(pub.replayTelemetry ? { publicnessReplayTelemetry: pub.replayTelemetry } : {}),
        },
      }
    }
  }
  return null
}

const DERIVED_CREDENTIAL_BOUNDARY_IMPACTS: ReadonlySet<string> = new Set(['authorization', 'bfla', 'disclosure', 'business_logic', 'mass_assignment'])

/**
 * B2: an authorization-boundary single-hop receipt whose succeeding probe authenticated with a derived
 * (capability-sealed) credential cannot confirm on its own: the boundary crossing, if any, belongs to the
 * hop that MINTED the credential, which only a composite DAG with verified minting provenance can attribute.
 */
function derivedCredentialSingleHopError(
  receipt: ProofReceipt,
  transcript: HostSignedTranscript,
  rule: ReceiptVerification['rule'],
  impactClass: string | undefined,
): string | null {
  const boundaryRule = rule === 'auth_bypass' || (rule === 'impact' && impactClass !== undefined && DERIVED_CREDENTIAL_BOUNDARY_IMPACTS.has(impactClass))
  if (!boundaryRule) return null
  const cited = new Set(receipt.exchangeIds)
  const capProbe = (transcript.entries ?? []).find(e => {
    if (!cited.has(e.exchangeId) || e.step.arm !== 'probe') return false
    const status = e.step.status
    if (typeof status !== 'number' || status < 200 || status >= 300) return false
    const actor = e.actorPersona ?? e.step.actor.handle ?? ''
    return actor.startsWith('cap:')
  })
  return capProbe
    ? `derived_credential_requires_composite: probe "${capProbe.exchangeId}" authenticated with a derived capability credential; the boundary crossing belongs to the minting hop and must be proven by a multi-hop CompositeProofReceipt with verified minting provenance.`
    : null
}

function defaultSingleHopHandler(
  factLog: HostFactLog,
  receipt: ProofReceipt,
  transcript: HostSignedTranscript,
  policy: TerminalOraclePolicyContext,
): ReceiptVerification {
  const { rule, spec, impactClass } = resolveReceiptRule(receipt.vulnClass, receipt)
  const effectiveRule: ReceiptVerification['rule'] = rule
  // Host signatures cover the ORIGINAL host-recorded entries; arm/evidence-role overrides are later host
  // projections, so custody is always verified against the un-overridden signed projection.
  const custodyErr = checkHostCustodySignatures(receipt, factLog.toHostSignedTranscript(), policy)
  if (custodyErr) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule: effectiveRule,
      reason: custodyErr,
      observed: receipt.claimedDelta,
      expected: 'host-custody verified transcript records',
    }
  }
  const canonicalReceipt = sanitizeSingleHopReceiptForHostCustody(receipt, factLog, {
    ...policy,
    strictHostDerivation: true,
  })
  const derivedErr = policy.derivedCredentialProvenance === 'composite_dag'
    ? null
    : derivedCredentialSingleHopError(canonicalReceipt, transcript, effectiveRule, impactClass)
  if (derivedErr) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule: effectiveRule,
      failureCode: 'oracle_disagreement',
      reason: derivedErr,
      observed: receipt.claimedDelta,
      expected: 'a multi-hop CompositeProofReceipt whose DAG validates the derived credential minting hop',
      evidence: { rejectedBy: 'derived_credential_requires_composite' },
    }
  }
  if (effectiveRule !== 'none') {
    const stageRejection = runSingleHopPreOracleStages(spec, canonicalReceipt, transcript, policy, effectiveRule)
    if (stageRejection) return stageRejection
  }
  const hostEvidence = constructHostEvidence({
    receipt: canonicalReceipt,
    transcript,
    hostOrderedExchangeIds: canonicalReceipt.exchangeIds,
    trustedOracleEvents: policy.trustedOracleEvents,
    ...(policy.runId ? { runId: policy.runId } : {}),
  })
  return verifyHostEvidence(hostEvidence, {
    ...(policy.signingKey ? { signingKey: policy.signingKey } : {}),
    ...(policy.runId ? { runId: policy.runId } : {}),
  })
}

function defaultV8FamilyHandler(
  factLog: HostFactLog,
  family: V8OracleFamily,
  rawInput: Record<string, unknown>,
  policy: TerminalOraclePolicyContext,
  opts?: { econCtx?: EconomicAutoHydrateContext; fallbackSig?: string; verifySignature?: SignatureVerifier },
): V8OracleDecision {
  const transcript = factLog.toHostSignedTranscript()
  const signedEntriesById = new Map((transcript.entries ?? []).map(e => [e.exchangeId, e]))
  const entriesById = new Map([...signedEntriesById].map(([id, e]) => {
    const rawRequest = factLog.getExchange(id)?.rawRequestBody
    const entry = e.step.requestJson === undefined && rawRequest !== null && rawRequest !== undefined
      ? { ...e, step: { ...e.step, requestJson: rawRequest } }
      : e
    return [id, entry] as const
  }))
  const oobById = new Map((transcript.oobEvents ?? []).map(o => [o.id, o]))
  const tracesById = new Map((transcript.browserTraces ?? []).map(t => [t.id, t]))
  const pollsById = new Map((transcript.asyncPollRecords ?? []).map(p => [p.id, p]))
  const idx: HydratableTranscriptIndex = { entriesById, oobById, tracesById }
  const fallbackSig = opts?.fallbackSig ?? (policy.signingKey ? '' : 'host-verified-sig')
  const verifySignature: SignatureVerifier = opts?.verifySignature ?? ((rec: V8OracleRecord): boolean => {
    if (policy.allowedExchangeIds && entriesById.has(rec.id) && !policy.allowedExchangeIds.has(rec.id)) return false
    const e = entriesById.get(rec.id) ?? oobById.get(rec.id) ?? tracesById.get(rec.id) ?? pollsById.get(rec.id)
    if (!e) return false
    const signed = signedEntriesById.get(rec.id) ?? e
    if (policy.signingKey && (signed.hostSignature !== rec.hostSignature || !verifyHostRecordSignature(signed, policy.signingKey))) {
      return false
    }
    return pollsById.has(rec.id) || matchesHydratedRecord(rec, idx, fallbackSig)
  })
  const hydrated = hydrateV8OracleInput(family, rawInput, idx, fallbackSig, opts?.econCtx)
  if (family === 'economic_conservation' && isHydratedStub(hydrated.finalReadback)) {
    return {
      family,
      required: true,
      satisfied: false,
      reason: 'terminal_impact_unproven_intermediate_stub',
    }
  }
  const v8Spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(`v8:${family}`)
  if (!v8Spec) {
    const reason = `Unregistered v8 oracle spec "v8:${family}" in DEFAULT_ORACLE_SPEC_REGISTRY (fail-closed).`
    policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: `v8:${family}`, ok: false, reason })
    return {
      family,
      required: true,
      satisfied: false,
      reason,
      evidence: { rejectedBy: 'unregistered_v8_spec', specId: `v8:${family}` },
    }
  }
  const stageCtx = extractV8KernelStageContext(family, hydrated, idx)
  if (specDeclaresDeniedControl(v8Spec)) {
    if (stageCtx.controls.length === 0) {
      const reason = `Control legitimacy rejected (${v8Spec.id}): zero resolvable negative-control exchanges for denied-control spec (fail-closed).`
      policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: v8Spec.id, ok: false, reason })
      return {
        family,
        required: true,
        satisfied: false,
        reason,
        evidence: { rejectedBy: 'missing_negative_control', specId: v8Spec.id },
      }
    }
    for (const ctl of stageCtx.controls) {
      const ctlRes = assertLegitimateControl({
        spec: v8Spec,
        control: ctl,
        probe: stageCtx.probe,
        allEntries: stageCtx.allExchanges,
        requireAnonymousAblation: false,
      })
      policy.onKernelStageExecuted?.({ stage: 'control_legitimacy', specId: v8Spec.id, ok: ctlRes.ok, reason: ctlRes.reason })
      if (!ctlRes.ok) {
        return {
          family,
          required: true,
          satisfied: false,
          reason: ctlRes.reason,
          evidence: { rejectedBy: ctlRes.rejectedBy ?? 'control_legitimacy', specId: v8Spec.id },
        }
      }
    }
  }
  if (specRequiresNonPublic(v8Spec)) {
    const pubRes = evaluateMustBeNonPublicStage({
      spec: v8Spec,
      steps: stageCtx.allSteps,
      probe: stageCtx.probeStep,
      replayBudget: policy.publicnessReplayBudget,
      runId: policy.runId,
      environmentMode: policy.environmentMode,
      replayProbe: policy.publicnessReplayProbe,
      failClosedOnReplayDenied: policy.failClosedOnPublicnessReplayDenied,
    })
    policy.onKernelStageExecuted?.({ stage: 'must_be_non_public', specId: v8Spec.id, ok: pubRes.passed, reason: pubRes.reason })
    if (!pubRes.passed) {
      return {
        family,
        required: true,
        satisfied: false,
        reason: pubRes.reason,
        evidence: {
          rejectedBy: 'publicness',
          specId: v8Spec.id,
          ...(pubRes.referenceId ? { publicnessReferenceId: pubRes.referenceId } : {}),
          ...(pubRes.replayTelemetry ? { publicnessReplayTelemetry: pubRes.replayTelemetry } : {}),
        },
      }
    }
  }
  return evaluateV8OracleFamily(family, { ...hydrated, verifySignature } as V8OracleInputMap[typeof family])
}

const tier2ResultFields = (c: CompositeReceiptVerification): Pick<TerminalOracleResult, 'verdict' | 'policyJudgeDecision' | 'compiledPredicate'> => ({
  ...(c.verdict ? { verdict: c.verdict } : {}), ...(c.policyJudgeDecision ? { policyJudgeDecision: c.policyJudgeDecision } : {}), ...(c.compiledPredicate ? { compiledPredicate: c.compiledPredicate } : {}),
})

/**
 * Tier-1 → Tier-2 hand-off for composite verdicts. A Tier-1 confirmation is never overridden: it
 * only gains a compiled 0-LLM Verify Fix predicate. The host-configured policy judge is consulted
 * ONLY when every integrity/edge/provenance/replay stage passed and terminal impact alone was
 * undecided; its fail-closed clamping (`needs_review`, never `confirmed` without repo or refusal
 * proof) is authoritative.
 */
function isDecidedTerminalUnprovenRejection(composite: Pick<CompositeReceiptVerification, 'rejectedBy' | 'missingEvidence'>): boolean {
  return composite.rejectedBy === 'terminal_impact_unproven'
    || (composite.missingEvidence ?? []).some(item => item.startsWith('terminal_impact_unproven'))
}

function withTier2PolicyJudge(policy: TerminalOraclePolicyContext, transcript: HostSignedTranscript, rawReceipt: unknown, composite: CompositeReceiptVerification): CompositeReceiptVerification {
  const parsed = compositeProofReceiptSchema.safeParse(rawReceipt)
  if (!parsed.success) return composite
  const receipt = parsed.data, signingKey = policy.signingKey
  if (composite.confirmed) {
    const compiledPredicate = signingKey && policy.compileFixPredicate
      ? policy.compileFixPredicate(receipt, transcript, { confirmed: true, signingKey, vulnClass: composite.terminalVulnClass, evidence: composite.terminalVerification?.evidence ?? composite.evidence })
      : null
    return compiledPredicate ? { ...composite, compiledPredicate } : composite
  }
  const judge = policy.policyJudge ?? policy.compositeOptions?.policyJudge
  if (!judge || !policy.policyJudgeEvaluator || composite.failedStage !== 'terminal_impact') return composite
  // A5 + Cut C2: Tier-2 advisor adjudicates ONLY undecided terminal impact and is structurally clamped
  // to `needs_review` / `rejected` (`confirmed: false` ALWAYS). It can never upgrade a Tier-1 rejection.
  if (isDecidedTerminalUnprovenRejection(composite)) return composite
  const citedExchangeIds = [...receipt.hops.flatMap(h => h.exchangeIds), ...receipt.terminalImpact.preChainControlExchangeIds, ...receipt.terminalImpact.postChainReadbackExchangeIds]
  const rawDecision = policy.policyJudgeEvaluator({ ...judge, vulnClass: composite.terminalVulnClass, exchanges: transcript.entries ?? [], citedExchangeIds, ...(signingKey ? { signingKey } : {}) })
  const clampedVerdict = rawDecision.verdict === 'rejected' ? 'rejected' as const : 'needs_review' as const
  const decision: PolicyJudgeDecision = { ...rawDecision, verdict: clampedVerdict, confirmed: false }
  return {
    ...composite,
    confirmed: false,
    verdict: decision.verdict,
    policyJudgeDecision: decision,
    reason: `Tier-2 policy judge ${decision.verdict}: ${decision.reason} (Tier-1: ${composite.reason})`.slice(0, 600),
  }
}

/** Leaf verification surfaced by a 1-node envelope: a composite-gate rejection never surfaces a stale `confirmed: true` leaf. */
function envelopeSingleHopVerification(compRes: CompositeReceiptVerification, canonical: ProofReceipt, rule: ReceiptVerification['rule']): ReceiptVerification {
  const leaf: ReceiptVerification = compRes.terminalVerification ?? {
    confirmed: compRes.confirmed,
    vulnClass: canonical.vulnClass,
    rule,
    reason: compRes.reason,
    observed: canonical.claimedDelta,
    expected: 'host-custody verified single-hop composite envelope',
    ...(compRes.evidence ? { evidence: compRes.evidence } : {}),
  }
  if (compRes.confirmed || !leaf.confirmed) return leaf
  return {
    ...leaf,
    confirmed: false,
    reason: compRes.reason,
    failureCode: 'oracle_disagreement',
    evidence: { ...(leaf.evidence ?? {}), rejectedBy: compRes.rejectedBy ?? `composite_${compRes.failedStage ?? 'receipt'}` },
  }
}

export class UnregisteredTerminalOracleError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'UnregisteredTerminalOracleError'
  }
}

/**
 * W4-B1: instance-scoped terminal oracle extensions, applied once at construction to a NEW registry
 * (e.g. `createKernel({ extraTerminalOracles })`) and never to the shared default registry.
 */
export interface TerminalOracleExtensions {
  readonly singleHopRules?: Readonly<Partial<Record<SingleHopOracleRule, SingleHopRuleHandler>>>
  readonly v8Families?: Readonly<Partial<Record<V8OracleFamily, V8FamilyHandler>>>
}

export interface TerminalOracleRegistryOptions {
  registerDefaults?: boolean
  /** Instance-scoped handlers layered over the defaults; unknown rule/family ids fail closed. */
  extraOracles?: TerminalOracleExtensions
  /** Seal the handler tables after construction: `register*` throws instead of mutating (W4-B1). */
  sealed?: boolean
}

/** D6=B: injected (non-built-in) handlers are wrapped so thenable or malformed results fail closed loudly. */
const guardSingleHopHandler = (handler: SingleHopRuleHandler): SingleHopRuleHandler =>
  (...args) => {
    const result = assertSynchronousVerdict(handler(...args), 'TerminalOracleRegistry single-hop handler')
    if (!result || typeof result !== 'object' || typeof result.confirmed !== 'boolean') {
      throw new TypeError('TerminalOracleRegistry single-hop handler returned a malformed verdict (fail-closed).')
    }
    return result
  }

const guardV8FamilyHandler = (handler: V8FamilyHandler): V8FamilyHandler =>
  (...args) => {
    const result = assertSynchronousVerdict(handler(...args), 'TerminalOracleRegistry v8 family handler')
    if (!result || typeof result !== 'object' || typeof result.required !== 'boolean' || typeof result.satisfied !== 'boolean') {
      throw new TypeError('TerminalOracleRegistry v8 family handler returned a malformed verdict (fail-closed).')
    }
    return result
  }

/**
 * R3-05 monotonic conjunction guard: an instance-scoped extra handler layered over a built-in
 * confirmation oracle may tighten a verdict (reject where built-in confirms) or refine a rejection
 * reason, but can NEVER weaken a built-in rejection into a confirmation or downgrade `required`.
 */
const guardLayeredSingleHopHandler = (
  builtIn: SingleHopRuleHandler,
  extra: SingleHopRuleHandler,
): SingleHopRuleHandler => {
  const guardedExtra = guardSingleHopHandler(extra)
  return (factLog, receipt, transcript, policy) => {
    const builtInRes = builtIn(factLog, receipt, transcript, policy)
    const extraRes = guardedExtra(factLog, receipt, transcript, policy)
    if (!builtInRes.confirmed && extraRes.confirmed) {
      return {
        ...builtInRes,
        confirmed: false,
        failureCode: 'oracle_disagreement',
        reason: `Monotonic kernel guard blocked extra single-hop handler override of built-in rejection: ${builtInRes.reason}`,
        evidence: { ...(builtInRes.evidence ?? {}), rejectedBy: 'builtin_oracle_monotonic_guard' },
      }
    }
    return extraRes
  }
}

const guardLayeredV8FamilyHandler = (
  builtIn: V8FamilyHandler,
  extra: V8FamilyHandler,
): V8FamilyHandler => {
  const guardedExtra = guardV8FamilyHandler(extra)
  return (factLog, family, rawInput, policy, opts) => {
    const builtInRes = builtIn(factLog, family, rawInput, policy, opts)
    const extraRes = guardedExtra(factLog, family, rawInput, policy, opts)
    const builtInConfirmed = builtInRes.required && builtInRes.satisfied
    const extraConfirmed = extraRes.required && extraRes.satisfied
    if (!builtInConfirmed && (extraConfirmed || (builtInRes.required && !extraRes.required))) {
      return {
        ...builtInRes,
        family: builtInRes.family,
        required: true,
        satisfied: false,
        reason: `Monotonic kernel guard blocked extra v8 handler override of built-in rejection: ${builtInRes.reason}`,
        evidence: { ...(builtInRes.evidence ?? {}), rejectedBy: 'builtin_oracle_monotonic_guard' },
      }
    }
    return extraRes
  }
}

const ALLOWED_EXTRA_ORACLE_KEYS: ReadonlySet<string> = new Set(['singleHopRules', 'v8Families'])

function validateExtraOracles(extra: TerminalOracleExtensions | undefined): void {
  if (extra === undefined) return
  if (extra === null || typeof extra !== 'object' || Array.isArray(extra)) {
    throw new TypeError('TerminalOracleRegistry: extraOracles must be a plain object (fail-closed).')
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_ORACLE_KEYS.has(key)) {
      throw new TypeError(`TerminalOracleRegistry: unknown extraOracles key "${key}" (fail-closed).`)
    }
  }
  if (extra.singleHopRules !== undefined && (extra.singleHopRules === null || typeof extra.singleHopRules !== 'object' || Array.isArray(extra.singleHopRules))) {
    throw new TypeError('TerminalOracleRegistry: extraOracles.singleHopRules must be a plain object (fail-closed).')
  }
  if (extra.v8Families !== undefined && (extra.v8Families === null || typeof extra.v8Families !== 'object' || Array.isArray(extra.v8Families))) {
    throw new TypeError('TerminalOracleRegistry: extraOracles.v8Families must be a plain object (fail-closed).')
  }
}

/** Pure builder of the built-in handler tables (frozen defaults; no module-level mutable state). */
function buildTerminalOracleHandlerTables(options: TerminalOracleRegistryOptions): {
  singleHop: Map<SingleHopOracleRule, SingleHopRuleHandler>
  v8: Map<V8OracleFamily, V8FamilyHandler>
} {
  validateExtraOracles(options.extraOracles)
  const withDefaults = options.registerDefaults !== false
  const singleHop = new Map<SingleHopOracleRule, SingleHopRuleHandler>(withDefaults ? SINGLE_HOP_ORACLE_RULES.map(rule => [rule, defaultSingleHopHandler]) : [])
  const v8 = new Map<V8OracleFamily, V8FamilyHandler>(withDefaults ? REGISTERED_V8_ORACLE_FAMILIES.map(family => [family, defaultV8FamilyHandler]) : [])
  for (const [rule, handler] of Object.entries(options.extraOracles?.singleHopRules ?? {})) {
    if (!(SINGLE_HOP_ORACLE_RULES as readonly string[]).includes(rule) || typeof handler !== 'function') {
      throw new TypeError(`TerminalOracleRegistry: extra single-hop oracle "${rule}" is not a registered single-hop rule with a handler (fail-closed).`)
    }
    const existing = singleHop.get(rule as SingleHopOracleRule)
    singleHop.set(rule as SingleHopOracleRule, existing ? guardLayeredSingleHopHandler(existing, handler) : guardSingleHopHandler(handler))
  }
  for (const [family, handler] of Object.entries(options.extraOracles?.v8Families ?? {})) {
    if (!(REGISTERED_V8_ORACLE_FAMILIES as readonly string[]).includes(family) || typeof handler !== 'function') {
      throw new TypeError(`TerminalOracleRegistry: extra v8 oracle family "${family}" is not a registered v8 family with a handler (fail-closed).`)
    }
    const existing = v8.get(family as V8OracleFamily)
    v8.set(family as V8OracleFamily, existing ? guardLayeredV8FamilyHandler(existing, handler) : guardV8FamilyHandler(handler))
  }
  return { singleHop, v8 }
}

export class TerminalOracleRegistry {
  readonly #singleHopRules: Map<SingleHopOracleRule, SingleHopRuleHandler>
  readonly #v8Families: Map<V8OracleFamily, V8FamilyHandler>
  readonly #defaultPublicnessReplayBudget = new PublicnessReplayBudgetLedger()
  readonly #sealed: boolean
  /** `true` when the handler tables are immutable (`register*` fails closed). */
  readonly sealed: boolean

  constructor(options: TerminalOracleRegistryOptions = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('TerminalOracleRegistry: options must be an object (fail-closed).')
    }
    const tables = buildTerminalOracleHandlerTables(options)
    this.#singleHopRules = tables.singleHop
    this.#v8Families = tables.v8
    this.#sealed = options.sealed === true
    this.sealed = this.#sealed
    if (this.#sealed) Object.freeze(this)
  }

  private assertUnsealed(what: string): void {
    if (this.#sealed) throw new TypeError(`TerminalOracleRegistry is sealed: cannot register ${what} (build an isolated registry via createKernel({ extraTerminalOracles }) instead).`)
  }

  registerSingleHopRule(rule: SingleHopOracleRule, handler: SingleHopRuleHandler): void {
    this.assertUnsealed(`single-hop rule "${rule}"`)
    if (!(SINGLE_HOP_ORACLE_RULES as readonly string[]).includes(rule) || typeof handler !== 'function') {
      throw new TypeError(`TerminalOracleRegistry: single-hop oracle "${String(rule)}" is not a registered single-hop rule with a handler (fail-closed).`)
    }
    this.#singleHopRules.set(rule, guardSingleHopHandler(handler))
  }

  registerV8Family(family: V8OracleFamily, handler: V8FamilyHandler): void {
    this.assertUnsealed(`v8 family "${family}"`)
    if (!(REGISTERED_V8_ORACLE_FAMILIES as readonly string[]).includes(family) || typeof handler !== 'function') {
      throw new TypeError(`TerminalOracleRegistry: v8 oracle family "${String(family)}" is not a registered v8 family with a handler (fail-closed).`)
    }
    this.#v8Families.set(family, guardV8FamilyHandler(handler))
  }

  listRegisteredRules(): readonly SingleHopOracleRule[] {
    return Object.freeze([...this.#singleHopRules.keys()])
  }

  listRegisteredV8Families(): readonly V8OracleFamily[] {
    return Object.freeze([...this.#v8Families.keys()])
  }

  listOracleSpecs(): readonly OracleSpec[] {
    return DEFAULT_ORACLE_SPEC_REGISTRY.list()
  }

  resolveOracleSpec(input: string | LabelToOracleQuery): OracleSpec | null {
    return labelToOracle(input, DEFAULT_ORACLE_SPEC_REGISTRY)
  }

  canonicalCweFor(input: string | LabelToOracleQuery): string | null {
    return canonicalCweForOracle(input, DEFAULT_ORACLE_SPEC_REGISTRY)
  }

  listRegisteredClaimKinds(): readonly OracleClaimKind[] {
    return listRegisteredClaimEvaluatorKinds()
  }

  claimEvaluatorSpecsFor(kind: OracleClaimKind): readonly string[] {
    return getRegisteredClaimEvaluatorSpecs(kind)
  }

  /**
   * A2: the embedded terminal proof of a 1-node envelope is evaluated with the SAME host arm/evidence-role
   * projection and host-trusted policy as the envelope (never raw worker arms), and never with composite-DAG
   * credential provenance (a 1-node envelope validated no minting hop).
   */
  private envelopeEmbeddedEvaluator(
    pointerRef: Extract<TerminalOraclePointerRef, { kind: 'single_hop' }>,
    policyContext: TerminalOraclePolicyContext,
    effectivePolicy: TerminalOraclePolicyContext,
  ): CompositeOracleEvaluator {
    const embeddedPolicy: TerminalOraclePolicyContext = { ...effectivePolicy, strictHostDerivation: true, derivedCredentialProvenance: undefined }
    return {
      evaluate: (fl, ref, ctx) => ref.kind === 'single_hop'
        ? this.evaluate(fl, {
            kind: 'single_hop',
            receipt: ref.receipt,
            ...(pointerRef.armOverrides ? { armOverrides: pointerRef.armOverrides } : {}),
            ...(pointerRef.evidenceRoleOverrides ? { evidenceRoleOverrides: pointerRef.evidenceRoleOverrides } : {}),
          }, embeddedPolicy)
        : this.evaluate(fl, ref, { ...(ctx ?? {}), ...(policyContext.signingKey ? { signingKey: policyContext.signingKey } : {}), strictHostDerivation: true }),
    }
  }

  private assertBoundCompositeEvaluator(policyContext: TerminalOraclePolicyContext): void {
    if (policyContext.compositeOptions?.oracleEvaluator !== undefined && policyContext.compositeOptions.oracleEvaluator !== this) {
      throw new TypeError('TerminalOracleRegistry.evaluate: compositeOptions.oracleEvaluator cannot override the bound TerminalOracleRegistry (fail-closed).')
    }
  }

  /**
   * Unified typed dispatch over immutable `HostFactLog`.
   * Evaluates single-hop `ProofReceipt` (via the same host-custody boundary as 1-hop
   * `CompositeProofReceipt`), all 6 v8 extended oracle families, or full `CompositeProofReceipt` DAGs.
   */
  evaluate(
    factLog: HostFactLog,
    pointerRef: TerminalOraclePointerRef,
    policyContext: TerminalOraclePolicyContext = {},
  ): TerminalOracleResult {
    const effectivePolicy: TerminalOraclePolicyContext = policyContext.publicnessReplayBudget || (!policyContext.runId && !policyContext.publicnessReplayProbe) ? policyContext : { ...policyContext, publicnessReplayBudget: this.#defaultPublicnessReplayBudget }
    if (pointerRef.kind === 'v8_family') {
      const handler = this.#v8Families.get(pointerRef.family)
      if (!handler) throw new UnregisteredTerminalOracleError(`Unregistered v8 oracle family "${pointerRef.family}" in TerminalOracleRegistry (fail-closed; no fallback evaluator).`)
      const decision = handler(factLog, pointerRef.family, pointerRef.rawInput ?? {}, effectivePolicy, {
        ...(pointerRef.econCtx ? { econCtx: pointerRef.econCtx } : {}),
        ...(pointerRef.fallbackSig !== undefined ? { fallbackSig: pointerRef.fallbackSig } : {}),
        ...(pointerRef.verifySignature ? { verifySignature: pointerRef.verifySignature } : {}),
      })
      return {
        confirmed: decision.required && decision.satisfied,
        kind: 'v8_family',
        familyOrRule: pointerRef.family,
        reason: decision.reason,
        v8Decision: decision,
        ...(decision.evidence ? { evidence: decision.evidence } : {}),
      }
    }

    if (pointerRef.kind === 'modern_saas') {
      return evaluateModernSaasPointerRef(factLog, pointerRef)
    }

    if (pointerRef.kind === 'composite') {
      this.assertBoundCompositeEvaluator(policyContext)
      const hostTranscript = factLog.toHostSignedTranscript()
      const sanitized = sanitizeAndBindCompositeReceipt(pointerRef.receipt, factLog, {
        ...policyContext,
        strictHostDerivation: true,
      })
      if (sanitized.bindingError) {
        return {
          confirmed: false,
          kind: 'composite',
          familyOrRule: String((pointerRef.receipt as { terminalVulnClass?: unknown } | null)?.terminalVulnClass ?? 'composite'),
          reason: sanitized.bindingError,
        }
      }
      const composite = withTier2PolicyJudge(policyContext, hostTranscript, sanitized.receipt, verifyCompositeReceipt(sanitized.receipt, hostTranscript, {
        ...(policyContext.compositeOptions ?? {}),
        oracleEvaluator: this,
        ...(policyContext.signingKey ? { signingKey: policyContext.signingKey } : {}),
        ...(policyContext.attackerPersonas ? { attackerPersonas: policyContext.attackerPersonas } : {}),
        ...(policyContext.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: policyContext.forbiddenShortcutPersonas } : {}),
        ...(policyContext.benchmarkMode !== undefined ? { benchmarkMode: policyContext.benchmarkMode } : {}),
        ...(policyContext.requireCleanSessionFlag !== undefined ? { requireCleanSessionFlag: policyContext.requireCleanSessionFlag } : {}),
        strictHostDerivation: true,
        factLog,
      }))
      return {
        confirmed: composite.confirmed, ...tier2ResultFields(composite),
        kind: 'composite',
        familyOrRule: String(composite.terminalOracleFamily ?? composite.terminalVulnClass),
        reason: composite.reason,
        composite,
        ...(composite.terminalVerification ? { singleHop: composite.terminalVerification } : {}),
        ...(composite.evidence ? { evidence: composite.evidence } : {}),
      }
    }

    // Single-hop ProofReceipt path: parse, enforce host custody, optionally validate 1-hop
    // CompositeProofReceipt envelope, and dispatch to the registered single-hop rule handler.
    const parsed = proofReceiptSchema.safeParse(pointerRef.receipt)
    if (!parsed.success) {
      const issue = parsed.error.issues[0]
      const singleHop: ReceiptVerification = {
        confirmed: false,
        vulnClass: 'invalid',
        rule: 'none',
        reason: `Receipt failed schema validation: ${issue?.path.join('.') || 'receipt'} ${issue?.message ?? ''}`.slice(0, 400),
        observed: 'invalid receipt',
        expected: 'a well-formed ProofReceipt',
      }
      return {
        confirmed: false,
        kind: 'single_hop',
        familyOrRule: 'none',
        reason: singleHop.reason,
        singleHop,
      }
    }
    const receipt = parsed.data
    const { rule } = receiptRuleFor(receipt.vulnClass, receipt)
    if (rule === 'none') {
      const singleHop: ReceiptVerification = {
        confirmed: false,
        vulnClass: receipt.vulnClass,
        rule: 'none',
        reason: `No confirmation rule for vulnerability class "${receipt.vulnClass}".`,
        observed: receipt.claimedDelta,
        expected: 'a registered single-hop confirmation rule',
      }
      return {
        confirmed: false,
        kind: 'single_hop',
        familyOrRule: 'none',
        reason: singleHop.reason,
        singleHop,
      }
    }

    const hostTranscript = factLog.toHostSignedTranscript({
      ...(pointerRef.armOverrides ? { armOverrides: pointerRef.armOverrides } : {}),
      ...(pointerRef.evidenceRoleOverrides ? { evidenceRoleOverrides: pointerRef.evidenceRoleOverrides } : {}),
    })
    const handler = this.#singleHopRules.get(rule)
    if (!handler) {
      throw new UnregisteredTerminalOracleError(`Single-hop rule "${rule}" is not registered in TerminalOracleRegistry (fail-closed; no unsanitized fallback).`)
    }

    if (pointerRef.enforceCompositeEnvelope) {
      this.assertBoundCompositeEvaluator(policyContext)
      const envCustodyErr = checkHostCustodySignatures(receipt, factLog.toHostSignedTranscript(), policyContext)
      if (envCustodyErr) {
        return {
          confirmed: false, kind: 'single_hop', familyOrRule: rule, reason: envCustodyErr,
          singleHop: { confirmed: false, vulnClass: receipt.vulnClass, rule, reason: envCustodyErr, observed: receipt.claimedDelta, expected: 'host-custody verified transcript records' },
        }
      }
      const canonical = sanitizeSingleHopReceiptForHostCustody(receipt, factLog, policyContext)
      const wrapped = singleReceiptToComposite(canonical, {
        ...(policyContext.replayMode ? { replayMode: policyContext.replayMode } : {}),
        ...(policyContext.benchmarkMode !== undefined ? { benchmarkMode: policyContext.benchmarkMode } : {}),
      })
      const compRes = verifyCompositeReceipt(wrapped, hostTranscript, {
        ...(policyContext.compositeOptions ?? {}),
        oracleEvaluator: this.envelopeEmbeddedEvaluator(pointerRef, policyContext, effectivePolicy),
        ...(policyContext.attackerPersonas ? { attackerPersonas: policyContext.attackerPersonas } : {}),
        ...(policyContext.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: policyContext.forbiddenShortcutPersonas } : {}),
        ...(policyContext.benchmarkMode !== undefined ? { benchmarkMode: policyContext.benchmarkMode } : {}),
        ...(policyContext.requireCleanSessionFlag !== undefined ? { requireCleanSessionFlag: policyContext.requireCleanSessionFlag } : {}),
        strictHostDerivation: true,
        factLog,
      })
      const singleHop = envelopeSingleHopVerification(compRes, canonical, rule)
      return {
        confirmed: compRes.confirmed && singleHop.confirmed,
        kind: 'single_hop',
        familyOrRule: rule,
        reason: compRes.confirmed ? singleHop.reason : compRes.reason,
        singleHop,
        composite: compRes,
        ...(singleHop.evidence ? { evidence: singleHop.evidence } : {}),
      }
    }

    const singleHop = handler(factLog, receipt, hostTranscript, effectivePolicy)
    return {
      confirmed: singleHop.confirmed,
      kind: 'single_hop',
      familyOrRule: rule,
      reason: singleHop.reason,
      singleHop,
      ...(singleHop.evidence ? { evidence: singleHop.evidence } : {}),
    }
  }
}

interface ModernSaasExchangeBinding {
  readonly role: string
  readonly witness: HostVerifiedExchangeWitness | unknown
  readonly origin?: string
  readonly method?: string
  readonly path?: string
  readonly status?: number | null
  readonly actor?: string
}

function collectModernSaasExchangeBindings(
  pointerRef: Extract<TerminalOraclePointerRef, { kind: 'modern_saas' }>,
): ModernSaasExchangeBinding[] {
  if (pointerRef.oracle === 'sca_corroborated_cve') {
    const out: ModernSaasExchangeBinding[] = []
    const ex = pointerRef.input?.exchange
    if (ex) out.push({ role: 'exchange', witness: ex.hostWitness, origin: ex.origin, method: ex.method, path: ex.livePath, status: ex.status })
    const ctrl = pointerRef.input?.negativeControl
    if (ctrl) out.push({ role: 'negativeControl', witness: ctrl.hostWitness, origin: ctrl.origin, method: ctrl.method, path: ctrl.livePath, status: ctrl.status })
    return out
  }
  if (pointerRef.oracle === 'signed_url_upload_policy') {
    const ex = pointerRef.input?.exchange
    return ex ? [{ role: 'exchange', witness: ex.hostWitness, path: ex.pathAndQuery ?? undefined, status: ex.status }] : []
  }
  const out: ModernSaasExchangeBinding[] = []
  if (Array.isArray(pointerRef.input?.baseline)) {
    pointerRef.input.baseline.forEach((ex, i) => {
      if (ex) out.push({ role: `baseline[${i}]`, witness: ex.hostWitness, origin: ex.origin, method: ex.method, path: ex.path, status: ex.status, actor: ex.actor })
    })
  }
  for (const [role, ex] of [
    ['spoofed', pointerRef.input?.spoofed],
    ['spoofedFollowUp', pointerRef.input?.spoofedFollowUp],
    ['postSpoofControl', pointerRef.input?.postSpoofControl],
  ] as const) {
    if (ex) out.push({ role, witness: ex.hostWitness, origin: ex.origin, method: ex.method, path: ex.path, status: ex.status, actor: ex.actor })
  }
  return out
}

function evaluateModernSaasPointerRef(
  factLog: HostFactLog,
  pointerRef: Extract<TerminalOraclePointerRef, { kind: 'modern_saas' }>,
): TerminalOracleResult {
  const bindings = collectModernSaasExchangeBindings(pointerRef)
  const rejectCustody = (rejectedBy: string, reason: string, evidence: Record<string, unknown>): TerminalOracleResult => {
    const verdict: ModernSaasOracleVerdict = Object.freeze({
      confirmed: false,
      oracleId: pointerRef.oracle,
      reason,
      rejectedBy,
      missingEvidence: Object.freeze(['host_fact_log_exchange_custody']),
      evidence: Object.freeze({ ...evidence }),
    })
    return { confirmed: false, kind: 'modern_saas', familyOrRule: pointerRef.oracle, reason: verdict.reason, modernSaasVerdict: verdict, evidence: { ...verdict.evidence } }
  }

  for (const b of bindings) {
    if (!isHostVerifiedExchangeWitness(b.witness)) continue
    const id = b.witness.signedExchangeId
    const fact = factLog.getExchange(id)
    if (!fact) {
      return rejectCustody('host_fact_log_missing_exchange', `HostFactLog custody check failed: cited exchange "${id}" (${b.role}) not present in HostFactLog.`, { role: b.role, missingExchangeId: id })
    }
    const expectedDigest = computeHostExchangeContentDigest(fact)
    if (!b.witness.contentDigest || b.witness.contentDigest.toLowerCase() !== expectedDigest) {
      return rejectCustody('host_fact_log_digest_mismatch', `HostFactLog contentDigest mismatch for exchange "${id}" (${b.role}); witness does not match recorded host exchange.`, { role: b.role, exchangeId: id })
    }
    if (
      (typeof b.origin === 'string' && fact.origin.trim().toLowerCase() !== b.origin.trim().toLowerCase()) ||
      (typeof b.method === 'string' && fact.method.trim().toUpperCase() !== b.method.trim().toUpperCase()) ||
      (b.status !== undefined && fact.status !== b.status) ||
      (typeof b.path === 'string' && fact.pathAndQuery.split('?')[0] !== b.path.split('?')[0]) ||
      (typeof b.actor === 'string' && (fact.actor ?? 'anon').trim().toLowerCase() !== b.actor.trim().toLowerCase())
    ) {
      return rejectCustody('host_fact_log_field_mismatch', `HostFactLog field binding mismatch for exchange "${id}" (${b.role}).`, { role: b.role, exchangeId: id })
    }
  }

  let verdict: ModernSaasOracleVerdict
  switch (pointerRef.oracle) {
    case 'sca_corroborated_cve': verdict = evaluateScaCorroboratedCve(pointerRef.input); break
    case 'signed_url_upload_policy': verdict = evaluateSignedUrlUploadPolicy(pointerRef.input); break
    case 'xff_ratelimit_bypass': verdict = evaluateXffRateLimitBypass(pointerRef.input); break
  }
  return { confirmed: verdict.confirmed, kind: 'modern_saas', familyOrRule: verdict.oracleId, reason: verdict.reason, modernSaasVerdict: verdict, evidence: { ...verdict.evidence } }
}

/** Shared process default: built-in handlers only, sealed so no caller can swap a verdict handler globally. */
export const defaultTerminalOracleRegistry = new TerminalOracleRegistry({ sealed: true })

/**
 * W4-B1: the process-default binding replaces the former module-level `let`. Its only state is an
 * instance-private slot kept in lock-step with composite-receipt's default composite evaluator slot (owned by
 * `composite-receipt.ts`, which cannot import this module without a cycle). The binding object is frozen so
 * `bind` / `resolve` cannot be replaced.
 */
class DefaultTerminalOracleBinding {
  #active: TerminalOracleRegistry | null = null

  bind(registry: TerminalOracleRegistry | null): void {
    if (registry !== null && !(registry instanceof TerminalOracleRegistry)) {
      throw new TypeError('registerDefaultTerminalOracleRegistry: expected a TerminalOracleRegistry instance or null (fail-closed).')
    }
    this.#active = registry
    registerDefaultCompositeOracleEvaluator(registry)
  }

  resolve(): TerminalOracleRegistry {
    if (!this.#active) throw new UnregisteredTerminalOracleError('TerminalOracleRegistry is not registered (fail-closed; zero unsanitized fallback).')
    return this.#active
  }
}

const defaultTerminalOracleBinding: Readonly<DefaultTerminalOracleBinding> = Object.freeze(new DefaultTerminalOracleBinding())

/** Rebind (or, with `null`, unbind fail-closed) the process default terminal oracle registry; returns it. */
export function registerDefaultTerminalOracleRegistry(registry: TerminalOracleRegistry | null): TerminalOracleRegistry | null {
  defaultTerminalOracleBinding.bind(registry)
  return registry
}

/**
 * Import-time wiring of the sealed default (unchanged R3-16 semantics): it is also installed as
 * composite-receipt's default composite oracle evaluator. This is the one remaining import-time effect and it
 * targets composite-receipt's evaluator slot; retiring it needs a composite-receipt.ts change.
 */
const importBoundDefaultTerminalOracleRegistry = registerDefaultTerminalOracleRegistry(defaultTerminalOracleRegistry)

export function evaluateTerminalOracle(
  factLog: HostFactLog,
  pointerRef: TerminalOraclePointerRef,
  policyContext: TerminalOraclePolicyContext = {},
): TerminalOracleResult {
  return assertSynchronousVerdict(defaultTerminalOracleBinding.resolve().evaluate(factLog, pointerRef, policyContext), 'evaluateTerminalOracle')
}

/** Host-held production policy for single-hop receipts built from agent-script claims. */
export interface SingleHopProductionPolicy {
  /** The session's private host HMAC key that signed the HostFactLog entries. */
  signingKey?: string
  /** Grant-derived persona policy (`buildCompositeVerifyOptionsFromGrant`) plus host persona role labels. */
  compositeOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
}

/**
 * A2: the ONE production path for single-hop agent-script receipts. Always runs the 1-node composite
 * envelope (host signatures, attacker provenance under the grant's forbidden-shortcut / dual-tenant / role-label
 * policy, replay mode, and the unified terminal-impact gate) so a single-hop script can never bypass
 * `verifyTerminalImpactGate`. The grant's positive `attackerPersonas` allowlist is intentionally not applied:
 * every grant persona is partitioned into attacker vs forbidden, so the forbidden deny-list plus privileged-role
 * detection decides every grant persona identically, while anonymous single-hop probes (unauthenticated
 * injection/SSRF/redirect proofs) are not rejected as "not an allowed attacker persona".
 */
export function evaluateSingleHopProductionEnvelope(
  factLog: HostFactLog,
  built: {
    readonly receipt: ProofReceipt
    readonly armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    readonly evidenceRoleOverrides?: ReadonlyMap<string, string>
  },
  policy: SingleHopProductionPolicy,
  registry: TerminalOracleRegistry = defaultTerminalOracleRegistry,
): TerminalOracleResult {
  const { attackerPersonas: _attackerAllowlist, ...compositeOptions } = policy.compositeOptions ?? {}
  return registry.evaluate(
    factLog,
    {
      kind: 'single_hop',
      receipt: built.receipt,
      ...(built.armOverrides ? { armOverrides: built.armOverrides } : {}),
      ...(built.evidenceRoleOverrides ? { evidenceRoleOverrides: built.evidenceRoleOverrides } : {}),
      enforceCompositeEnvelope: true,
    },
    {
      strictHostDerivation: true,
      ...(policy.signingKey ? { signingKey: policy.signingKey } : {}),
      compositeOptions,
      ...(compositeOptions.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: compositeOptions.forbiddenShortcutPersonas } : {}),
      ...(built.receipt.oracleEvents?.length ? { trustedOracleEvents: built.receipt.oracleEvents } : {}),
    },
  )
}
