/** CompositeProofReceipt — v8 1..8-hop DAG verifier over host-signed transcripts. */
import { z } from 'zod'
import { isHttp2xx as is2xx, isHttpAuthDenied, isHttpDeniedOrNotFound } from './kernel/fact-graph/predicates.ts'
import { routeFamily, stepReadsState, type RoleName } from './oracle-invariants.ts'
import { SKIP_HDR_NAMES, canonicalPathSegments, canonicalTenantOf, collectCitedReceiptExchanges, deriveHostDualTenantRawInput, deriveHostTenantAliases,
  evaluateExchangeTenantPrivilege, evaluateMixedDualMutationReadbackGuard, evaluateRoleMutationProtectedEffectGuard, extractEntryTenantMarkers,
  inferV8OracleFamilyFromInput, isCleanDeniedExactTextTerminalControl, isDynamicResourceIdSegment, isHighEntropyBindingToken,
  matchesBoundTerminalControl, matchesNormalizedCtrlPath, normalizeCompositeTerminalEndpoint as normRouteFam,
  parsePersonaPrivilegeProfile as parsePrivProf, resolveCompositeTerminalExchange, summarizeCtrlRejectReasons,
} from './composite-terminal.ts'
import { enforceAutoDagEdgesOnly, evaluateCompositeChainCompletenessGuard, isCredentialIssuanceSegments } from './kernel/support/conversion-guards.ts'
import { foldStatus, outcomeIsAblationDenial } from './kernel/support/typed-outcome.ts'
import { isMissingAuthenticationLabel } from './kernel/support/missing-authentication.ts'
import { HostFactLog } from './host-fact-log.ts'
import { type ReplayGate, resolveDeferredDiffArms, verifyFreshCleanReplay } from './kernel/receipts/composite-clean-replay.ts'
import { extractNextActionFlightData, nextActionHeadersAgree } from './core/http/next-flight.ts'
import { CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON, ZERO_DELTA_READBACK_REASON, canAllowCredentiallessRootWithoutAuthHop, collectMintedCapabilities,
  evaluateBaselineDisclosureInvariant, evaluateKernelInvariants, evaluateStateWitnessInvariant, hasBracketingBaselineDelta, isCredentiallessEntry,
  isDagMintedCredential, isSinglePrincipalChain, isReadOnlyDirectoryOrMetadataImpact, isReadbackBoundToTarget, isRefusedMutationReadbackUnattributed,
  isSyntheticSentinelCredentiallessEntry, isZeroDeltaPostMutationReadback, mintsNewId, sha256Hex, signHostRecord, verifyDerivedCryptoBindingWitness,
  verifyHostRecordSignature, verifyStateTransitionWitness, isAnonEquivalentEntry, isHtmlDocumentEntry as ht, SAME_PERSONA_SELF_FLOW_REASON as SPSF,
} from './kernel/invariants/index.ts'
import { decodeEntryRequest, decodeEntryResponse, effectiveProtocolControlStatus as effProtoStatus, evaluateVictimSetupIdorQualification,
  findVictimSetupCandidate, isBoundProtocolSemanticDenial, isEntryReadOperation, isProtocolSucceedingEntry as isSuccProbe,
  isStructuredEnvelopeTransport, protocolControlArgsMatch, protocolOperationsAgree, type VictimSetupActorHelpers, type VictimSetupCandidate,
} from './kernel/invariants/victim-setup-idor.ts'
import { kernelOriginSchema, proofReceiptSchema, receiptIdSchema } from './proof-receipt.ts'
import type { ProofReceipt, ReceiptBrowserTrace, ReceiptOobEvent, ReceiptTranscript, ReceiptTranscriptEntry, ReceiptVerification } from './proof-receipt.ts'
import { distinctSurfaceCount, evaluateOriginParity, evaluateOwnScopeTerminalGuard, extractTenantMarkers, isCapabilityMintReadback, isJobOrHandleStub,
  isMaskedReadPayload, normalizeExchangeOrigin, normalizeTerminalVulnClass, originsAgree, readbackStateFingerprint, resolveCompositeTerminalContract,
  type V8OracleFamily,
} from './v8-oracle-families.ts'
export { UNIVERSAL_EVIDENCE_PRIMITIVES, resolveUniversalPrimitive, type UniversalEvidencePrimitive } from './v8-oracle-families.ts'
import { TERMINAL_CLASS_CONTRACT, buildCapOriginIndex, canonicalNonAuthQuery, cleanExactPath, collectElevatedTenants, collectHostKnownTenants,
  collectServerMintedEntityIds, collectUrlParamTokens, diagnoseRejectedTerminalControls, entryCarriesRequestToken, entryMatchesCorrelation,
  entryMatchesEntity, extractHostTargetMarkers, hasAuthorityInTenant, inferSupplementalHostCausalEdges, isPreCreationNonexistenceControl,
  matchesNormalizedDotSegmentPath, mergePersonaRoleLabel, normalizeV8OracleInputKeys, partitionNonCausalControlHops, resolveEntryIdentity,
  resolveHostTargetTenant, resolveTerminalContract, resolveV8OracleFamilyOrDiagnostic, sanitizeEmbeddedProofReceipt,
  type CapOriginIndex, type EconomicAutoHydrateContext, type HydratableEntry, type TerminalContractKind,
} from './v8-oracle-hydrate.ts'
export { TERMINAL_CLASS_CONTRACT, type TerminalContractKind }
import type { CompiledVerifyFixPredicate, PolicyJudgeDecision, PolicyJudgeOptions, PolicyJudgeVerdict } from './policy-judge.ts'

type StrOpt = string | null
type StrMaybe = string | null | undefined
type StrSet = ReadonlySet<string>
type StrArr = readonly string[]
type StrMap = Readonly<Record<string, string>>
type AnyRec = Record<string, unknown>

export const HOP_SURFACES = ['http', 'graphql', 'ws', 'sse', 'browser', 'webhook', 'async_job', 'idp', 'cdn', 'storage'] as const
export type HopSurface = (typeof HOP_SURFACES)[number]
const V8_ORACLE_FAMILIES = [
  'dual_tenant_abac', 'temporal_revocation', 'economic_conservation', 'cryptographic_scope_replay', 'parser_cache_differential', 'cross_surface_pivot',
] as const
const V8_ORACLE_FAMILY_SET: ReadonlySet<string> = new Set(V8_ORACLE_FAMILIES)
export const CAUSAL_EDGE_KINDS = ['value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding'] as const
export type CausalEdgeKind = (typeof CAUSAL_EDGE_KINDS)[number]
export const REPLAY_MODES = ['fresh_clean_replay', 'one_shot_transcript'] as const
export type ReplayMode = (typeof REPLAY_MODES)[number]
const INPUT_REPLAY_MODES = ['fresh_clean_replay', 'clean_host_replay', 'one_shot_transcript'] as const
export const capabilityHandleSchema = z.string().trim().regex(/^cap:[A-Za-z0-9._:-]{1,180}$/)
export const sha256HexSchema = z.string().trim().regex(/^[0-9a-fA-F]{64}$/)
const idList = (max: number) => z.array(receiptIdSchema).max(max).default([]), capList = () => z.array(capabilityHandleSchema).max(16).default([])
const edgeEnds = { fromHopId: receiptIdSchema, toHopId: receiptIdSchema }, nonEmpty = (max: number) => z.string().trim().min(1).max(max)
const optId = receiptIdSchema.optional(), optStr = (max: number) => nonEmpty(max).optional(), trimMax = (max: number) => z.string().trim().max(max).optional()
export const hopReceiptSchema = z.object({ hopId: receiptIdSchema, surface: z.enum(HOP_SURFACES).default('http'),
  target: z.object({ origin: kernelOriginSchema, method: z.string().trim().regex(/^[A-Z]{1,10}$/).optional(), pathAndQuery: optStr(4096), param: optStr(128) }),
  exchangeIds: idList(32), oobEventIds: idList(16), browserTraceIds: idList(16), claimedDelta: nonEmpty(1200),
  producedCapabilities: capList(), consumedCapabilities: capList(),
  entityId: optStr(256), canaryToken: optStr(256), proofReceipt: proofReceiptSchema.optional(),
})
export type HopReceipt = z.output<typeof hopReceiptSchema>
export const valueBindingEdgeSchema = z.object({ kind: z.literal('value_binding'), ...edgeEnds, capabilityHandle: capabilityHandleSchema.optional(),
  valueDigest: sha256HexSchema.optional(), sourceExchangeId: optId, targetExchangeId: optId,
}).refine(e => e.capabilityHandle !== undefined || e.valueDigest !== undefined, { message: 'value_binding requires capabilityHandle and/or valueDigest' })
export const derivedCryptoBindingEdgeSchema = z.object({ kind: z.literal('derived_crypto_binding'), ...edgeEnds, sourceCapabilityId: capabilityHandleSchema,
  derivedCapabilityId: capabilityHandleSchema.optional(), alg: optStr(32),
})
export const stateTransitionBindingEdgeSchema = z.object({ kind: z.literal('state_transition_binding'), ...edgeEnds, entityId: nonEmpty(256),
  ablationExchangeIds: z.array(receiptIdSchema).min(1).max(16), mutationKind: optStr(64),
})
export const asyncPivotBindingEdgeSchema = z.object({ kind: z.literal('async_pivot_binding'), ...edgeEnds, correlationId: nonEmpty(256),
  channel: z.enum(['poll_convergence', 'oob_relay', 'browser_trace', 'async_job']), oobEventId: optId, browserTraceId: optId, pollRecordId: optId,
})
export const causalEdgeBindingSchema = z.discriminatedUnion('kind', [
  valueBindingEdgeSchema, derivedCryptoBindingEdgeSchema, stateTransitionBindingEdgeSchema, asyncPivotBindingEdgeSchema,
])
export type CausalEdgeBinding = z.output<typeof causalEdgeBindingSchema>
export const terminalImpactSchema = z.object({
  terminalHopId: receiptIdSchema, claimedImpact: trimMax(1200), summary: trimMax(1200), terminalExchangeId: optId, proofReceipt: proofReceiptSchema.optional(),
  oracleFamily: z.enum(V8_ORACLE_FAMILIES).optional(), oracleInput: z.record(z.string(), z.unknown()).optional(),
  preChainControlExchangeIds: idList(16), postChainReadbackExchangeIds: idList(16), modeAFailureExchangeId: optId,
}).transform(ti => { const ci = ti.claimedImpact && ti.claimedImpact.length > 0 ? ti.claimedImpact : (ti.summary ?? '')
  return { ...ti, claimedImpact: ci, ...(ti.summary === undefined && ci.length > 0 ? { summary: ci } : {}) }
})
export type TerminalImpact = z.output<typeof terminalImpactSchema>
export const compositeProofReceiptSchema = z.object({ chainId: receiptIdSchema, terminalVulnClass: nonEmpty(64), hops: z.array(hopReceiptSchema).min(1).max(8),
  causalEdges: z.array(causalEdgeBindingSchema).max(28).default([]), terminalImpact: terminalImpactSchema,
  replayMode: z.enum(INPUT_REPLAY_MODES).default('fresh_clean_replay').transform((m): ReplayMode => (m === 'clean_host_replay' ? 'fresh_clean_replay' : m)),
  benchmarkMode: z.boolean().optional(),
})
export type CompositeProofReceipt = z.output<typeof compositeProofReceiptSchema>

interface HostSignedBase { emittedCapabilities?: StrArr; correlationIds?: StrArr; hostSignature?: string }
interface HostDigestRecord extends HostSignedBase { observedValueDigests?: StrArr }
export interface HostCryptoAttestation { derivedFromCapabilityId: string; derivedCapabilityId?: string; alg: string; artifactDigest: string; timestampMs: number
}
export interface HostTranscriptEntry extends ReceiptTranscriptEntry, HostSignedBase {
  timestampMs?: number; actorPersona?: StrOpt; actorRoleLabel?: StrOpt; actorTenant?: StrOpt; actorPrivilege?: RoleName | null
  observedResponseDigests?: StrArr; consumedCapabilities?: StrArr; injectedRequestDigests?: StrArr
  cryptoAttestations?: readonly HostCryptoAttestation[]; entityId?: string; cleanSession?: boolean
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'; raceTransport?: 'h2-single-packet' | 'http1-fallback'
}
type Ex = HostTranscriptEntry
export interface HostOobEvent extends ReceiptOobEvent, HostDigestRecord {}
export interface HostBrowserTrace extends ReceiptBrowserTrace, HostDigestRecord { timestampMs?: number; actorPersona?: StrOpt }
export interface HostAsyncPollRecord extends HostDigestRecord {
  id: string; triggerExchangeId?: string; tTriggerMs: number; tObservedMs: number; converged: boolean; entityId?: string
}
export interface HostSignedTranscript extends ReceiptTranscript {
  entries?: readonly Ex[]; oobEvents?: readonly HostOobEvent[]; browserTraces?: readonly HostBrowserTrace[]; asyncPollRecords?: readonly HostAsyncPollRecord[]
}
export type HostSignableRecord = Ex | HostOobEvent | HostBrowserTrace | HostAsyncPollRecord
type OracleRef = | { kind: 'v8_family'; family: V8OracleFamily; rawInput?: AnyRec; econCtx?: EconomicAutoHydrateContext }
  | { kind: 'single_hop'; receipt: ProofReceipt | unknown }
export interface CompositeOracleEvaluator { evaluate: (factLog: HostFactLog, pointerRef: OracleRef,
    policyContext?: { signingKey?: string; strictHostDerivation?: boolean; derivedCredentialProvenance?: 'composite_dag' },
  ) => { confirmed: boolean; reason: string; singleHop?: ReceiptVerification }
}
export interface CompositeVerifyOptions { attackerPersonas?: StrArr; forbiddenShortcutPersonas?: StrArr; dualTenantAbacPersonas?: StrArr
  benchmarkMode?: boolean; requireCleanSessionFlag?: boolean; signingKey?: string
  personaOriginAllowlists?: Readonly<Record<string, StrArr>>; grantSecretPrefixes?: StrArr
  v8OracleInput?: AnyRec; strictHostDerivation?: boolean; factLog?: HostFactLog; oracleEvaluator?: CompositeOracleEvaluator
  personaRoleLabels?: StrMap; accountAliases?: StrMap; tenantAliases?: StrMap; policyJudge?: PolicyJudgeOptions
  autoDagAugmenter?: (r: CompositeProofReceipt, fl: HostFactLog,
  ) => { receipt: CompositeProofReceipt; inferredEdges: readonly unknown[]; rewiredEdges: readonly unknown[] }
  verifyTerminalImpact?: (r: CompositeProofReceipt, tx: HostSignedTranscript) => { confirmed: boolean; reason: string; family?: string; evidence?: AnyRec }
}
export interface VerifiedEdgeResult {
  edgeIndex: number; kind: CausalEdgeKind; fromHopId: string; toHopId: string; verified: boolean; reason: string; evidence?: AnyRec
}
export type CompositeFailureStage =
  | 'schema' | 'dag_topology' | 'transcript_integrity' | 'edge_binding' | 'attacker_provenance' | 'replay_mode' | 'terminal_impact'
export interface CompositeReceiptVerification {
  confirmed: boolean; chainId: string; terminalVulnClass: string; replayMode: ReplayMode; modeBVerified: boolean; hopCount: number
  verifiedEdges: VerifiedEdgeResult[]; reason: string; failedStage?: CompositeFailureStage; rejectedBy?: StrOpt; missingEvidence?: string[]
  terminalOracleFamily?: V8OracleFamily | string | null; terminalEndpoint?: StrOpt; terminalOrigin?: StrOpt
  terminalVerification?: ReceiptVerification; evidence?: AnyRec
  verdict?: PolicyJudgeVerdict; policyJudgeDecision?: PolicyJudgeDecision; compiledPredicate?: CompiledVerifyFixPredicate
}
export const resolveTranscriptReplayMode = (v: Pick<CompositeReceiptVerification, 'replayMode' | 'failedStage'> | null | undefined): ReplayMode | undefined =>
  (v && v.failedStage !== 'schema' && (REPLAY_MODES as StrArr).includes(v.replayMode) ? v.replayMode : undefined)

const CONSUMED_STATE_RES: readonly RegExp[] = Object.freeze([
  /\b(?:already[_\s-]?(?:consumed|redeemed|used|claimed|applied|settled)|token[_\s-]?(?:consumed|used|redeemed|spent)|one[_\s-]?time)\b/i,
  /\b(?:nonce[_\s-]?(?:used|replayed|consumed)|invite[_\s-]?(?:redeemed|consumed|used)|state[_\s-]?(?:consumed|exhausted|finalized))\b/i,
])
const CROSS_TENANT_CLASS_RES: readonly RegExp[] = Object.freeze([
  /(?:dual|cross)_?tenant|tenant_?(?:isolation|bleed|leak|export)|abac/i,
  /cache_?(?:bleed|poison|deception|diff|bypass)|export_?(?:bypass|leak|disclosure)|presign|cwe_?(?:444|639)|(?:^|_)(?:idor|bola)(?:_|$)/i,
])
const AUTH_LOGIC_CLS_RES: readonly RegExp[] = Object.freeze([ /(?:^|_)(?:auth|authentication|jwt|oauth|sso|token|session|stale|privilege)(?:_|$)/i,
  /(?:^|_)(?:unauthori[sz]ed|unapproved|maker_checker|mfa|login|password|credential)(?:_|$)/i,
])
const matchesAny = (res: readonly RegExp[], s: string): boolean => res.some(r => r.test(s))
const SHA256_RE = /^[0-9a-f]{64}$/
const PRIV_ESC_RE = /^(?:privilege_escalation|bfla|authz_escalation)$/i, ANON_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const CROSS_OWNER_CLS_RE = /^(?:bola|idor|cross_tenant)(?:_[a-z0-9_]+)?$|^broken_access_control$/
const CROSS_OWNER_DENY_RE = /abac|cache|presign|export|stale|temporal/i
const GLOBAL_PRIV_RE =
  /(?:^|[^a-z])(?:super[\s_-]?admin|root|superuser|sys[\s_-]?admin|sysadmin|system|staff|operator|(?:platform|global|site)[\s_-]?admin)(?:$|[^a-z])/i
const NON_TENANT_RE = /^(?:anon(?:ymous)?|public|unauth(?:enticated)?|unknown|unresolved|none|null|global|system|all)$/i
const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/i
const TOK_KEY_RE = /^(?:token|access_?token|share_?token|invite_?token|auth_?token|ticket|grant|invite|code|key|api_?key|secret|sig|signature)$/i
const SETTLE_TAIL = ", or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"
const UNPROVEN_HINT =
  'terminal_impact_unproven: obtaining a job/export handle, signed URL, or cache ack is an intermediate capability (seal with ctx.seal_capability), ' +
  'NOT terminal impact — fetch the target resource with the derived URL/handle to prove unauthorized foreign-tenant data exposure or privileged ' +
  'state mutation' + SETTLE_TAIL
const MA_PROOF_REQUIRED = 'missing_authentication_kernel_proof_required: settle CWE-306 via ctx.prove_access_boundary (1-hop kernel proofReceipt).'
const MUT_CTRL_HINT =
  "terminal_control_missing: for a state-mutation / approval / auth-logic terminal, record a clean pre-mutation denied control (401/403/404, " +
  "role: 'control') on the SAME terminal route with the SAME credential against an untouched entity BEFORE the enabling upstream mutation" + SETTLE_TAIL
export { sha256Hex, signHostRecord, verifyHostRecordSignature }

const OK = { ok: true as const }, lc = (s: StrMaybe): string => (s ?? '').trim().toLowerCase()
const ui = (e?: Ex) => ht(e) || (/"content-type":\W*text\/x-component/i.test(JSON.stringify(e?.step.responseHeaders))
  || /^\s*[\da-f]{1,8}:[[{"a-z]/i.test(String(e?.step.body))) && decodeEntryRequest(e!).transport !== 'next-action'
const no = (reason: string, rejectedBy?: string, missingEvidence?: string[]) =>
  ({ ok: false as const, reason, ...(rejectedBy ? { rejectedBy } : {}), ...(missingEvidence ? { missingEvidence } : {}) })
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const isExecArm = (e: Ex, isTerm = false): boolean => e.step.arm === 'probe' || (!isTerm && e.step.arm === 'setup')
const isCtrlArm = (e: Ex): boolean => e.step.arm === 'control' || e.replayAttempt === 'ablation_control'
const isCapRef = (a: StrMaybe): a is string => Boolean(a?.startsWith('cap:'))
const isNamedActor = (a: StrMaybe): a is string => Boolean(a && !isCapRef(a) && !ANON_RE.test(a))
const normOrigin = (o: StrMaybe): string => normalizeExchangeOrigin({ origin: o }) ?? ''
const normHopPath = (p: StrMaybe): string => { const s = (p ?? '').trim(); return !s ? '' : (cleanExactPath(s) || '/') }
const matchesHopPath = (a: string, b: string): boolean => {
  const da = normHopPath(a), db = normHopPath(b); return Boolean(da && db && (da === db || matchesNormalizedCtrlPath(a, b)))
}
const exPath = (e: Ex): string => e.step.pathAndQuery ?? e.step.route ?? ''
const exRoute = (e: Ex): string => e.step.route ?? e.step.pathAndQuery ?? ''
const hasEntryBody = (e: Ex): boolean => e.step.json !== undefined || (typeof e.step.body === 'string' && e.step.body.trim().length > 0)
const isStubResp = (e: Ex, json: unknown = e.step.json, strict?: boolean): boolean =>
  isJobOrHandleStub(json, e.step.body, e.step.status, e.step.method, exRoute(e), undefined, strict)
const normAct = (a: StrMaybe): StrOpt => { const s = lc(a); return !s || ANON_RE.test(s) ? null : s }
const actorOf = (e: Ex): StrOpt => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))
const roleOf = (e: Ex): StrOpt => resolveEntryIdentity(e).role
const isLoginCap = (cap: string, capIdx: CapOriginIndex): boolean => Boolean(capIdx.emitterActorOf(cap)?.isLogin)
const resolveActorCap = (e: Ex, capIdx: CapOriginIndex, loginOnly: boolean): StrOpt => { const a = actorOf(e); if (!a || ANON_RE.test(a)) return null
  return isCapRef(a) ? (!loginOnly || isLoginCap(a, capIdx) ? normAct(capIdx.actorOf(a)) : null) : normAct(a)
}
const sessionActorOf = (e: Ex, capIdx: CapOriginIndex): StrOpt => resolveActorCap(e, capIdx, true)
const probeActorOf = (e: Ex, capIdx: CapOriginIndex): StrOpt => resolveActorCap(e, capIdx, false)
const consumedCapsOf = (e: Ex): string[] => [...(e.consumedCapabilities ?? []), ...(e.cryptoAttestations ?? []).map(a => a.derivedFromCapabilityId)]
const emittedCapsOf = (e: Ex): string[] => [
  ...(e.emittedCapabilities ?? []), ...(e.cryptoAttestations ?? []).flatMap(a => a.derivedCapabilityId ? [a.derivedCapabilityId] : []),
]
const oobMatchesCorr = (o: HostOobEvent, cid: string): boolean =>
  o.token === cid || o.canaryId === cid || o.callbackId === cid || Boolean(o.correlationIds?.includes(cid))
const validPivotOob = (o: HostOobEvent | undefined, cid: string): o is HostOobEvent & { receivedAtMs: number } =>
  Boolean(o?.delivered && isFiniteTs(o.receivedAtMs) && oobMatchesCorr(o, cid))
const validPivotTrace = (tr: HostBrowserTrace | undefined, cid: string): tr is HostBrowserTrace & { timestampMs: number } =>
  Boolean(tr && isFiniteTs(tr.timestampMs) && ((tr.sinks?.length ?? 0) > 0 || (tr.emittedCapabilities?.length ?? 0) > 0) && tr.correlationIds?.includes(cid))
const oobBoundToProbes = (oob: HostOobEvent | undefined, probes: readonly Ex[]): boolean => { if (!oob?.delivered || !isFiniteTs(oob.receivedAtMs)) return false
  const toks = [oob.token, oob.canaryId, ...(oob.correlationIds ?? [])].filter((t): t is string => Boolean(t && t.trim().length >= 6))
  return toks.length > 0 && probes.some(p => isFiniteTs(p.timestampMs) && p.timestampMs <= oob.receivedAtMs! && toks.some(t => entryCarriesRequestToken(p, t)))
}
const effectiveCtrlEntryView = (c: Ex | undefined, semanticDenial: boolean): Ex | undefined => { if (!c || !semanticDenial) return c
  const st = effProtoStatus(c); return st !== null && st !== c.step.status ? { ...c, step: { ...c.step, status: st } } : c
}
const probeTenantsOf = (e: Ex, capIdx?: CapOriginIndex, al?: StrMap): string[] => { const out: string[] = [], a = actorOf(e)
  const push = (t: StrOpt) => { const c = t ? canonicalTenantOf(lc(t), al) : ''; if (c && !out.includes(c)) out.push(c) }
  push(isNamedActor(a) ? resolveEntryIdentity(e).tenant : null)
  if (capIdx) for (const c of [...(isCapRef(a) ? [a] : []), ...(e.consumedCapabilities ?? [])]) push(capIdx.loginTenantOf(c))
  return out
}
const probeTenantOf = (e: Ex, capIdx?: CapOriginIndex, al?: StrMap): StrOpt => probeTenantsOf(e, capIdx, al)[0] ?? null
const sameCredIdentity = (a: Ex, b: Ex, capIdx: CapOriginIndex, al?: StrMap): boolean => {
  const ta = new Set(probeTenantsOf(a, capIdx, al).map(lc)), tb = new Set(probeTenantsOf(b, capIdx, al).map(lc))
  const ar = actorOf(a), br = actorOf(b)
  if (ta.size > 0 && tb.size > 0 ? (ta.size !== tb.size || [...ta].some(t => !tb.has(t)))
    : (isNamedActor(ar) && isNamedActor(br) && ta.size !== tb.size)) return false
  if (ar && br && ar === br) return true
  const sa = sessionActorOf(a, capIdx), sb = sessionActorOf(b, capIdx) ?? probeActorOf(b, capIdx)
  return Boolean(sa && sb && sa === sb)
}
const hasAsyncTermEdge = (r: CompositeProofReceipt, ves: readonly VerifiedEdgeResult[], hopId: string, ch: string): boolean =>
  ves.some(e => e.toHopId === hopId && e.kind === 'async_pivot_binding' && e.verified
    && r.causalEdges[e.edgeIndex]?.kind === 'async_pivot_binding' && (r.causalEdges[e.edgeIndex] as { channel: string }).channel === ch)
const serializeBodyText = (e: Ex): string => {
  try { return typeof e.step.body === 'string' && e.step.body.length > 0 ? e.step.body : e.step.json !== undefined ? JSON.stringify(e.step.json) : ''
  } catch { return '' }
}

function buildCanonicalAliasResolver(options: CompositeVerifyOptions, entries?: Iterable<Ex>) {
  const raw = new Map<string, string>(), flat = new Map<string, string>(), grpH = new Map<string, Set<string>>()
  const lblSets = new Map<string, Set<string>>(), ownLbls = new Map<string, string>()
  const pushSet = (m: Map<string, Set<string>>, k: string, v: string, seed?: string[]) => { const s = m.get(k) ?? new Set(seed); s.add(v); m.set(k, s) }
  const clean = (h: StrMaybe): StrOpt => { const n = normAct(h); return !n || isCapRef(n) || PROTO_KEY_RE.test(n) ? null : n }
  for (const [rk, rv] of Object.entries(options.accountAliases ?? {})) {
    const k = clean(rk), v = typeof rv === 'string' ? clean(rv) : null; if (k && v) raw.set(k, v) }
  for (const k of raw.keys()) { let cur = k; const seen = new Set<string>([cur])
    while (raw.has(cur)) { const nxt = raw.get(cur)!; if (nxt === cur) break
      if (seen.has(nxt)) { cur = [...seen].sort()[0]!; break }
      seen.add(nxt); cur = nxt }
    flat.set(k, cur) }
  const canonKey = (h: StrMaybe): StrOpt => { const n = normAct(h); return !n || PROTO_KEY_RE.test(n) ? null : (flat.get(n) ?? n) }
  const addGrp = (h: StrMaybe) => { const n = clean(h), k = n ? (flat.get(n) ?? n) : null; if (n && k) pushSet(grpH, k, n, [k]) }
  for (const [k, v] of flat.entries()) { addGrp(k); addGrp(v) }
  for (const h of [...Object.keys(options.personaRoleLabels ?? {}), ...(options.forbiddenShortcutPersonas ?? []),
    ...(options.dualTenantAbacPersonas ?? []), ...(options.attackerPersonas ?? []) ]) addGrp(h)
  for (const [h, l] of Object.entries(options.personaRoleLabels ?? {})) {
    const n = clean(h), k = canonKey(h), t = l.trim(); if (n && t) ownLbls.set(n, t); if (k && t) pushSet(lblSets, k, t) }
  const grpLabels: Record<string, string> | undefined = lblSets.size ? Object.create(null) as Record<string, string> : options.personaRoleLabels
  if (grpLabels && lblSets.size) {
    for (const [k, s] of lblSets.entries()) { const j = [...s].join('; '); grpLabels[k] = j; for (const gh of grpH.get(k) ?? []) grpLabels[gh] = j }
    for (const h of [...Object.keys(options.personaRoleLabels ?? {}), ...Object.keys(options.accountAliases ?? {})]) {
      const k = canonKey(h); if (k && Object.hasOwn(grpLabels, k) && !PROTO_KEY_RE.test(h)) grpLabels[h] = grpLabels[k]! } }
  const txKnown = entries ? collectHostKnownTenants(undefined, entries, e => probeTenantsOf(e)) : undefined
  return { canonKey, grpLabels,
    handlesOf: (h: StrMaybe) => { const k = canonKey(h), n = normAct(h); return !k ? [] : [...new Set([k, ...(n ? [n] : []), ...(grpH.get(k) ?? [])])] },
    hasNonTrivialAlias: (root: string) => [...flat.entries()].some(([k, v]) => k !== v && v === root), sameAccount: (a: Ex, b: Ex, capIdx: CapOriginIndex) => {
      const ka = canonKey(probeActorOf(a, capIdx)), kb = canonKey(probeActorOf(b, capIdx)); return Boolean(ka && kb && ka === kb) },
    labelOf: (a: StrMaybe, rl?: StrOpt) => mergePersonaRoleLabel(grpLabels, canonKey(a), rl),
    ownLabelOf: (a: StrMaybe) => { const n = clean(a); return n ? (ownLbls.get(n) ?? null) : null },
    tenantAliases: deriveHostTenantAliases(options.personaRoleLabels, options.tenantAliases, txKnown) }
}
type AliasResolver = ReturnType<typeof buildCanonicalAliasResolver>

const isBindingLeafToken = (raw: string): boolean => {
  const t = raw.trim(); return isHighEntropyBindingToken(t) || (t.length >= 5 && !/^\d+$/.test(t) && isDynamicResourceIdSegment(t))
}
function collectLeaves(v: unknown, out: Set<string>, d = 0): void { if (d > 5 || out.size > 256 || v == null) return
  if (typeof v === 'string') { const t = v.trim(); if (t.length > 0 && t.length <= 2048) out.add(t) }
  else if (typeof v === 'object') for (const x of Array.isArray(v) ? v : Object.values(v as AnyRec)) collectLeaves(x, out, d + 1)
}
const tryCollectJsonLeaves = (raw: string, out: Set<string>): void => {
  const t = raw.trim(); if (/^[\[{]/.test(t)) { try { collectLeaves(JSON.parse(t) as unknown, out) } catch {} }
}
type HdrMode = 'bind' | 'exclude'
function collectHeaderTokens(headers: Readonly<Record<string, unknown>> | null | undefined, out: Set<string>, mode: HdrMode = 'bind'): void {
  const ents = Object.entries(headers ?? {}), counts = new Map<string, number>()
  if (mode === 'bind') for (const [k] of ents) { const nk = lc(k); counts.set(nk, (counts.get(nk) ?? 0) + 1) }
  for (const [k, raw] of ents) { const nk = lc(k)
    if (SKIP_HDR_NAMES.has(nk) || (mode === 'bind' && ((counts.get(nk) ?? 0) > 1 || typeof raw !== 'string'))) continue
    const vals = typeof raw === 'string' ? [raw] : (mode === 'exclude' && Array.isArray(raw) ? raw.filter((x): x is string => typeof x === 'string') : [])
    for (const v of vals) { const t = v.trim(); if (!t) continue; out.add(t)
      const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t); if (m?.[1]) out.add(m[1].trim())
      if (t.includes('=')) for (const p of t.split(';')) { const eq = p.indexOf('='), sv = eq > 0 ? p.slice(eq + 1).trim() : ''; if (sv) out.add(sv) }
      if ((t.startsWith('/') || /^https?:\/\//i.test(t)) && (t.includes('?') || t.includes('#'))) collectUrlParamTokens(t, out) } }
}
function collectRequestLeaves(entry: Ex, leaves: Set<string>, mode: HdrMode = 'bind'): void {
  collectLeaves(entry.step.requestJson, leaves); collectHeaderTokens(entry.step.requestHeaders, leaves, mode)
  if (entry.step.requestJson === undefined && typeof entry.step.requestBody === 'string') tryCollectJsonLeaves(entry.step.requestBody, leaves)
  const pq = entry.step.pathAndQuery ?? '', q = pq.indexOf('?')
  if (pq) { leaves.add(pq); if (entry.origin) leaves.add(`${entry.origin.trim().replace(/\/+$/, '')}${pq}`) }
  for (const seg of (q >= 0 ? pq.slice(0, q) : pq).split('/')) if (seg) {
    leaves.add(seg); try { const d = decodeURIComponent(seg); if (d !== seg) leaves.add(d) } catch {} }
  if (q >= 0) for (const v of new URLSearchParams(pq.slice(q + 1)).values()) if (v) { leaves.add(v); tryCollectJsonLeaves(v, leaves) }
}
function collectEntryDigests(entry: Ex, side: 'response' | 'request', allowedEchoDigests?: StrSet, mode: HdrMode = 'bind'): Set<string> {
  const digests = new Set<string>(), leaves = new Set<string>()
  if (side === 'response') { for (const d of [...(entry.observedResponseDigests ?? []), ...(entry.step.secretMatches ?? [])]) digests.add(d.toLowerCase())
    const ownReq = new Set<string>(); collectRequestLeaves(entry, ownReq, 'exclude')
    collectLeaves(entry.step.json, leaves); collectHeaderTokens(entry.step.responseHeaders, leaves, mode)
    for (const leaf of leaves) if (isBindingLeafToken(leaf)) {
      const dig = sha256Hex(leaf); if (mode === 'exclude' || !ownReq.has(leaf) || allowedEchoDigests?.has(dig)) digests.add(dig) }
  } else { for (const d of entry.injectedRequestDigests ?? []) digests.add(d.toLowerCase())
    collectRequestLeaves(entry, leaves, mode); for (const leaf of leaves) if (isBindingLeafToken(leaf)) digests.add(sha256Hex(leaf)) }
  return digests
}

interface DagTopology { hopsById: Map<string, HopReceipt>; topoOrder: string[]; roots: string[]
  incomingByHop: Map<string, Array<{ edgeIndex: number; edge: CausalEdgeBinding }>>
}
function indexTranscript(tx: HostSignedTranscript) { const allPolls = tx.asyncPollRecords ?? []
  return { entriesById: new Map((tx.entries ?? []).map(e => [e.exchangeId, e])), oobById: new Map((tx.oobEvents ?? []).map(o => [o.id, o])),
    tracesById: new Map((tx.browserTraces ?? []).map(t => [t.id, t])), pollsById: new Map(allPolls.map(p => [p.id, p])), allPolls }
}
type IndexedTranscript = ReturnType<typeof indexTranscript>
function validateDagTopology(receipt: CompositeProofReceipt) {
  const hops = new Map<string, HopReceipt>(), inDeg = new Map<string, number>(), out = new Map<string, string[]>()
  const rev = new Map<string, string[]>(), inc = new Map<string, Array<{ edgeIndex: number; edge: CausalEdgeBinding }>>()
  for (const h of receipt.hops) { if (hops.has(h.hopId)) return no(`Duplicate hopId "${h.hopId}".`)
    hops.set(h.hopId, h); inDeg.set(h.hopId, 0); out.set(h.hopId, []); rev.set(h.hopId, []); inc.set(h.hopId, []) }
  if (!hops.has(receipt.terminalImpact.terminalHopId)) return no(`terminalHopId "${receipt.terminalImpact.terminalHopId}" not in hops.`)
  if (receipt.hops.length === 1 && receipt.causalEdges.length > 0) return no('A 1-hop receipt cannot declare causalEdges.')
  const seen = new Set<string>()
  for (let i = 0; i < receipt.causalEdges.length; i++) { const e = receipt.causalEdges[i]!, key = `${e.fromHopId}->${e.toHopId}:${e.kind}`
    if (!hops.has(e.fromHopId) || !hops.has(e.toHopId)) return no(`Edge #${i} references unknown hop.`)
    if (e.fromHopId === e.toHopId) return no(`Edge #${i} forms a self-loop on "${e.fromHopId}".`)
    if (seen.has(key)) return no(`Duplicate causal edge "${key}".`)
    seen.add(key); out.get(e.fromHopId)!.push(e.toHopId); rev.get(e.toHopId)!.push(e.fromHopId)
    inDeg.set(e.toHopId, (inDeg.get(e.toHopId) ?? 0) + 1); inc.get(e.toHopId)!.push({ edgeIndex: i, edge: e }) }
  const roots = receipt.hops.filter(h => inDeg.get(h.hopId) === 0).map(h => h.hopId), q = [...roots], rem = new Map(inDeg), topoOrder: string[] = []
  while (q.length > 0) { const id = q.shift()!; topoOrder.push(id)
    for (const next of out.get(id) ?? []) { const d = (rem.get(next) ?? 0) - 1; rem.set(next, d); if (d === 0) q.push(next) } }
  if (topoOrder.length !== receipt.hops.length) return no('Causal DAG contains a cycle.')
  const reaches = new Set([receipt.terminalImpact.terminalHopId]), rq = [receipt.terminalImpact.terminalHopId]
  while (rq.length > 0) for (const prev of rev.get(rq.shift()!) ?? []) if (!reaches.has(prev)) { reaches.add(prev); rq.push(prev) }
  const orphan = receipt.hops.find(h => !reaches.has(h.hopId))
  if (orphan) return no(`Hop "${orphan.hopId}" does not reach terminalHopId.`)
  const cites: Array<['exchangeIds' | 'oobEventIds' | 'browserTraceIds', string, Set<string>]> = [
    ['exchangeIds', 'Exchange', new Set()], ['oobEventIds', 'OOB event', new Set()], ['browserTraceIds', 'Browser trace', new Set()] ]
  for (const hop of receipt.hops) for (const [field, label, used] of cites) {
    for (const id of new Set(hop[field])) { if (used.has(id)) return no(`${label} "${id}" is cited by multiple hops.`); used.add(id) }
  }
  return { ...OK, dag: { hopsById: hops, topoOrder, roots, incomingByHop: inc } as DagTopology }
}
function verifyCitations(receipt: CompositeProofReceipt, extraEdges: readonly { kind: string; ablationExchangeIds?: StrArr; pollRecordId?: string }[],
  idx: IndexedTranscript, signingKey?: string,
): StrOpt { const { entriesById, oobById, tracesById, pollsById } = idx
  const chk = <T extends HostSignableRecord>(ids: StrArr, map: Map<string, T>, label: string): StrOpt => {
    for (const id of ids) { const rec = map.get(id); if (!rec) return `Receipt cites ${label} "${id}" absent from host transcript.`
      if (signingKey && !verifyHostRecordSignature(rec, signingKey)) return `Host signature verification failed for ${label} "${id}".` }
    return null }
  const chkProof = (pr: ProofReceipt | undefined, l: string): StrOpt => !pr ? null : chk(pr.exchangeIds, entriesById, `${l} exchange`)
      ?? chk(pr.oobEventIds, oobById, `${l} OOB event`) ?? chk(pr.browserTraceIds, tracesById, `${l} browser trace`)
  for (const h of receipt.hops) { const l = `hop "${h.hopId}"`
    const err = chk(h.exchangeIds, entriesById, `${l} exchange`) ?? chk(h.oobEventIds, oobById, `${l} OOB event`)
      ?? chk(h.browserTraceIds, tracesById, `${l} browser trace`) ?? chkProof(h.proofReceipt, `${l} proofReceipt`)
    if (err) return err }
  for (const e of [...receipt.causalEdges, ...extraEdges]) {
    const err = e.kind === 'state_transition_binding' && e.ablationExchangeIds ? chk(e.ablationExchangeIds, entriesById, 'ablation exchange')
      : e.kind === 'async_pivot_binding' && e.pollRecordId ? chk([e.pollRecordId], pollsById, 'asyncPollRecord') : null
    if (err) return err }
  const ti = receipt.terminalImpact
  return chk(ti.preChainControlExchangeIds, entriesById, 'pre-chain control') ?? chk(ti.postChainReadbackExchangeIds, entriesById, 'post-chain readback')
    ?? (ti.terminalExchangeId ? chk([ti.terminalExchangeId], entriesById, 'terminal exchange') : null)
    ?? (ti.modeAFailureExchangeId ? chk([ti.modeAFailureExchangeId], entriesById, 'Mode-A failure') : null)
    ?? chkProof(ti.proofReceipt, 'terminal proofReceipt')
}
export function deriveSignedTerminalOrigin(receipt: CompositeProofReceipt,
  entries: readonly Pick<Ex, 'exchangeId' | 'origin' | 'step'>[] | ReadonlyMap<string, Pick<Ex, 'exchangeId' | 'origin' | 'step'>>,
): StrOpt { return resolveCompositeTerminalExchange(receipt, entries)?.origin?.trim() || null }
export function verifyHopTargetsAgainstExchanges(receipt: CompositeProofReceipt, entriesById: ReadonlyMap<string, Ex>,
  tracesById?: ReadonlyMap<string, HostBrowserTrace>, oobById?: ReadonlyMap<string, HostOobEvent>,
): { ok: true } | { ok: false; reason: string } { const matchesEntry = (h: HopReceipt, e: Ex): StrOpt => {
    const diff = (what: string, a: unknown, field: string, b: unknown) => `${what} "${a}" disagrees with signed exchange "${e.exchangeId}" ${field} "${b}"`
    if (e.origin && (!normOrigin(e.origin) || normOrigin(e.origin) !== normOrigin(h.target.origin))) return diff('origin', h.target.origin, 'origin', e.origin)
    if (h.target.method && e.step.method.toUpperCase() !== h.target.method.toUpperCase()) return diff('method', h.target.method, 'method', e.step.method)
    const exPaths = [e.step.pathAndQuery, e.step.route].filter((p): p is string => Boolean(p && p.trim()))
    return (h.target.pathAndQuery && exPaths.length > 0 && !exPaths.some(p => matchesHopPath(h.target.pathAndQuery!, p)))
      ? diff('route', h.target.pathAndQuery, 'path', exPaths[0]) : null }
  const origDiff = (h: HopReceipt, kind: string, orig: unknown) =>
    no(`Hop "${h.hopId}" target origin "${h.target.origin}" disagrees with ${kind} origin "${orig}".`)
  const checkAux = <T>(h: HopReceipt, ids: StrArr, map: ReadonlyMap<string, T> | undefined, origOf: (x: T) => StrMaybe, kind: string, hopOrig: string) => {
    if (!ids.length || !map) return null
    const recs = ids.map(id => map.get(id)).filter((x): x is T => Boolean(x && origOf(x)))
    return (recs.length > 0 && !recs.some(x => normOrigin(origOf(x)) === hopOrig)) ? origDiff(h, `cited ${kind}`, origOf(recs[0]!)) : null
  }
  for (const h of receipt.hops) {
    const isTerm = h.hopId === receipt.terminalImpact.terminalHopId, hopOrigin = normOrigin(h.target.origin), ti = receipt.terminalImpact
    if (h.target.origin?.trim() && !hopOrigin) return no(`Hop "${h.hopId}" target origin "${h.target.origin}" is unparseable.`)
    if (h.exchangeIds.length > 0) { const allEx = h.exchangeIds.map(id => entriesById.get(id)).filter((e): e is Ex => Boolean(e))
      const expTerm = isTerm && ti.terminalExchangeId && h.exchangeIds.includes(ti.terminalExchangeId) ? entriesById.get(ti.terminalExchangeId) : undefined
      const execEx = allEx.filter(e => isExecArm(e, isTerm)), cands = expTerm ? [expTerm] : (execEx.length > 0 ? execEx : allEx)
      for (const e of cands) if (e.origin?.trim() && normOrigin(e.origin) !== hopOrigin) return origDiff(h, `signed exchange "${e.exchangeId}"`, e.origin)
      for (const c of allEx) { const isCtrl = isCtrlArm(c)
        const par = c.origin?.trim() && normOrigin(c.origin) !== hopOrigin ? evaluateOriginParity(c, h.target)
          : cands.filter(e => isCtrl || (e !== c && Boolean(e.origin?.trim() || c.origin?.trim()))).map(e => evaluateOriginParity(c, e)).find(r => !r.ok)
        if (par && !par.ok) { const role = isCtrl ? 'control ' : ''
          return no(`Hop "${h.hopId}" ${role}exchange "${c.exchangeId}" breaks control-vs-probe origin parity (${par.rejectedBy}): ${par.reason}`) } }
      if (cands.length > 0 && !cands.some(e => matchesEntry(h, e) === null)) return no(`Hop "${h.hopId}" target ${matchesEntry(h, cands[0]!)}.`)
      if (isTerm && !expTerm) {
        const termEx = [...allEx].reverse().find(e => e.step.arm === 'probe' && isSuccProbe(e)), err = termEx ? matchesEntry(h, termEx) : null
        if (err) return no(`Terminal hop "${h.hopId}" target ${err}.`) }
    } else { const auxErr = (h.browserTraceIds.length > 0 ? checkAux(h, h.browserTraceIds, tracesById, t => t.origin, 'browser trace', hopOrigin) : null)
        ?? (h.browserTraceIds.length === 0 ? checkAux(h, h.oobEventIds, oobById, o => o.targetOrigin, 'OOB event', hopOrigin) : null)
      if (auxErr) return auxErr } }
  return OK
}
function recordHopCapabilities(hop: HopReceipt, idx: IndexedTranscript, target: Set<string>, isTerm = false): void {
  for (const id of hop.exchangeIds) { const e = idx.entriesById.get(id)!; if (isExecArm(e, isTerm)) for (const c of emittedCapsOf(e)) target.add(c) }
}

interface HopOutputEvent { sourceId: string; timestampMs: number; capabilities: Set<string>; digests: Set<string> }
type EdgeBase = { edgeIndex: number; kind: CausalEdgeKind; fromHopId: string; toHopId: string; fromEx?: StrArr; toEx?: StrArr }
const CAP_TAIL = ' or pass capability: { handle } so the host attests consumedCapabilities / cryptoAttestations.'
const EDGE_FIX_HINTS: Record<CausalEdgeKind, string> = { value_binding: 'Interpolate the sealed cap:... handle into the downstream request' + CAP_TAIL,
  derived_crypto_binding: `Derive via crypto.hmacSign/crypto.jwtSign and interpolate the signature or derived cap:... handle (${CAP_TAIL.slice(1, -1)}).`,
  state_transition_binding: 'Pass entityId on both hops and cite a clean-session denied control (replayAttempt: "ablation_control") in ablationExchangeIds.',
  async_pivot_binding: 'Pass matching correlationId on the trigger and downstream OOB/browser/async.awaitResult exchange in monotonic timestamp order.',
}
const edgeFail = ({ fromEx = [], toEx = [], ...pub }: EdgeBase, reason: string): VerifiedEdgeResult => ({...pub, verified: false,
  reason: `Edge #${pub.edgeIndex} (${pub.kind} ${pub.fromHopId}->${pub.toHopId}, ` +
    `from=[${fromEx.join(',') || 'none'}] to=[${toEx.join(',') || 'none'}]): ${reason} Fix: ${EDGE_FIX_HINTS[pub.kind]}`,
})
const edgeOk = ({ fromEx: _f, toEx: _t, ...pub }: EdgeBase, reason: string, evidence?: AnyRec): VerifiedEdgeResult =>
  ({ ...pub, verified: true, reason, ...(evidence ? { evidence } : {}) })
function collectHopOutputs(hop: HopReceipt, idx: IndexedTranscript, allowedEchoDigests?: StrSet): HopOutputEvent[] { const out: HopOutputEvent[] = []
  const push = (sourceId: string, timestampMs: number, caps?: StrArr, digests = new Set<string>()) =>
    out.push({ sourceId, timestampMs, capabilities: new Set(caps ?? []), digests })
  for (const id of hop.exchangeIds) { const e = idx.entriesById.get(id)!
    if (isExecArm(e) && isFiniteTs(e.timestampMs)) push(id, e.timestampMs, emittedCapsOf(e), collectEntryDigests(e, 'response', allowedEchoDigests)) }
  for (const id of hop.oobEventIds) { const oob = idx.oobById.get(id)!; if (!oob.delivered || !isFiniteTs(oob.receivedAtMs)) continue
    const digests = new Set((oob.observedValueDigests ?? []).map(d => d.toLowerCase())); if (oob.token) digests.add(sha256Hex(oob.token))
    push(id, oob.receivedAtMs, oob.emittedCapabilities, digests) }
  for (const id of hop.browserTraceIds) { const tr = idx.tracesById.get(id)!
    if (isFiniteTs(tr.timestampMs)) push(id, tr.timestampMs, tr.emittedCapabilities, new Set((tr.observedValueDigests ?? []).map(d => d.toLowerCase()))) }
  return out
}
function matchOrderedPair(outputs: readonly HopOutputEvent[], reqs: readonly Ex[],
  matchOut: (o: HopOutputEvent) => boolean, matchReq: (r: Ex, o: HopOutputEvent) => boolean | 'out_of_order',
) { let outOfOrder = false
  for (const o of outputs) if (matchOut(o)) for (const r of reqs) { if (o.sourceId === r.exchangeId) continue
    const hit = matchReq(r, o); if (!hit) continue; if (!isFiniteTs(r.timestampMs)) return { ok: false as const, outOfOrder: false, missingTs: r.exchangeId }
    if (hit === true && o.timestampMs <= r.timestampMs) return { ...OK, pair: { from: o.sourceId, to: r.exchangeId, tFrom: o.timestampMs, tTo: r.timestampMs } }
    outOfOrder = true }
  return { ok: false as const, outOfOrder }
}
/** Digest-only edge is causal iff first-emitted by its source AND host-injected/cap-consumed, or refused for the same credential,
 *  origin and method on the same request minus the value (other leaves and every target path segment kept: no swapped id). */
function liveDigest(d: string, p: { from: string; to: string; tFrom: number }, outs: readonly HopOutputEvent[], idx: IndexedTranscript, ci: CapOriginIndex) {
  const t = idx.entriesById.get(p.to)!, all = [...idx.entriesById.values()], rq = (e: Ex) => collectEntryDigests(e, 'request').has(d)
  const caps = outs.find(o => o.sourceId === p.from)?.capabilities
  const lv = (e: Ex) => { const s = new Set<string>(); collectRequestLeaves(e, s, 'exclude'); return s }
  const tl = [...lv(t)], vs = tl.filter(l => sha256Hex(l) === d), sg = new Set((t.step.pathAndQuery ?? '').split('?')[0]!.split('/'))
  const keep = tl.filter(l => !vs.some(v => l.includes(v) || (v.includes(l) && !sg.has(l))))
  return !all.some(e => e.exchangeId !== p.from && !(e.timestampMs! >= p.tFrom) && (rq(e) || collectEntryDigests(e, 'response', undefined, 'exclude').has(d)))
    && (Boolean(t.injectedRequestDigests?.some(x => lc(x) === d) || t.consumedCapabilities?.some(c => caps?.has(c)))
    || all.some(e => isCtrlArm(e) && !rq(e) && sameCredIdentity(e, t, ci) && e.step.method === t.step.method && e.origin === t.origin
      && outcomeIsAblationDenial(foldStatus(e.step.status)) && (s => keep.every(l => s.has(l)))(lv(e))))
}
function verifyValueBinding(base: EdgeBase, edge: Extract<CausalEdgeBinding, { kind: 'value_binding' }>,
  fromHop: HopReceipt, toHop: HopReceipt, idx: IndexedTranscript, ci: CapOriginIndex, dagMintedDigests?: StrSet,
): VerifiedEdgeResult { const allOut = collectHopOutputs(fromHop, idx, dagMintedDigests)
  const sealRec = edge.sourceExchangeId && edge.capabilityHandle ? idx.entriesById.get(edge.sourceExchangeId) : undefined
  const directOut = edge.sourceExchangeId ? allOut.filter(o => o.sourceId === edge.sourceExchangeId) : allOut
  const outputs = directOut.length > 0 ? directOut
    : (sealRec?.evidenceRole === 'host_capability_op' && sealRec.emittedCapabilities?.includes(edge.capabilityHandle!))
      ? allOut.filter(o => o.capabilities.has(edge.capabilityHandle!)) : directOut
  const reqs = toHop.exchangeIds.filter(id => !edge.targetExchangeId || id === edge.targetExchangeId).map(id => idx.entriesById.get(id)!)
  if (outputs.length === 0) return edgeFail(base, `fromHop "${fromHop.hopId}" has no timestamped host outputs.`)
  if (reqs.length === 0) return edgeFail(base, `toHop "${toHop.hopId}" has no host exchange records.`)
  const bindErr = (m: { outOfOrder: boolean; missingTs?: string }, what: string, miss: string) =>
    edgeFail(base, m.missingTs ? `toHop "${m.missingTs}" missing timestampMs.`
      : m.outOfOrder ? `value_binding ${what} violated monotonic ordering (t_i > t_j).` : miss)
  const ev: AnyRec = {}
  if (edge.capabilityHandle) { const cap = edge.capabilityHandle
    const matchCap = (r: Ex, o: HopOutputEvent): boolean | 'out_of_order' => {
      if ((r.consumedCapabilities?.includes(cap) ?? false) || r.actorPersona === cap) return true
      const atts = (r.cryptoAttestations ?? []).filter(a =>
        (a.derivedFromCapabilityId === cap || a.derivedCapabilityId === cap) && SHA256_RE.test(a.artifactDigest.toLowerCase()) && isFiniteTs(a.timestampMs))
      return atts.length === 0 ? false
        : atts.some(a => o.timestampMs <= a.timestampMs && (!isFiniteTs(r.timestampMs) || a.timestampMs <= r.timestampMs)) ? true : 'out_of_order' }
    const m = matchOrderedPair(outputs, reqs, o => o.capabilities.has(cap), matchCap)
    if (!m.ok) return bindErr(m, `handle "${cap}"`, `value_binding handle "${cap}" not matched.`)
    ev.capabilityHandle = cap; ev.handlePair = m.pair }
  if (edge.valueDigest) {
    const dig = edge.valueDigest.toLowerCase(), m = matchOrderedPair(outputs, reqs, o => o.digests.has(dig), r => collectEntryDigests(r, 'request').has(dig))
    if (!m.ok) return bindErr(m, 'digest', 'value_binding sha256 digest not matched.')
    ev.valueDigest = dig; ev.digestPair = m.pair
    if (!edge.capabilityHandle && !liveDigest(dig, m.pair, outputs, idx, ci)) ev.bindingMode = 'decorative' }
  return edgeOk(base, 'Host-signed value_binding verified with monotonic timestamps.', ev)
}
function hasBoundToHopPollRecord(poll: HostAsyncPollRecord, toHop: HopReceipt, cid: string, idx: IndexedTranscript, isTermTo: boolean, notBeforeMs: number,
): boolean { const pollDigests = new Set((poll.observedValueDigests ?? []).map(d => d.toLowerCase()))
  for (const id of toHop.exchangeIds) { const e = idx.entriesById.get(id)
    if (!e || !isExecArm(e, isTermTo) || !is2xx(e.step.status) || !isFiniteTs(e.timestampMs) || e.timestampMs < notBeforeMs) continue
    if (entryMatchesCorrelation(e, cid) || (pollDigests.size > 0 && [...collectEntryDigests(e, 'response')].some(d => pollDigests.has(d)))) return true }
  return toHop.oobEventIds.some(id => { const o = idx.oobById.get(id); return validPivotOob(o, cid) && o.receivedAtMs >= notBeforeMs })
    || toHop.browserTraceIds.some(id => { const t = idx.tracesById.get(id); return validPivotTrace(t, cid) && t.timestampMs >= notBeforeMs })
}
function verifyAsyncPivotBinding(base: EdgeBase, edge: Extract<CausalEdgeBinding, { kind: 'async_pivot_binding' }>, fromHop: HopReceipt, toHop: HopReceipt,
  idx: IndexedTranscript, signingKey?: string, isTermTo = false,
): VerifiedEdgeResult { const cid = edge.correlationId, triggers: number[] = []
  for (const id of fromHop.exchangeIds) {
    const e = idx.entriesById.get(id)!; if (is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryMatchesCorrelation(e, cid)) triggers.push(e.timestampMs) }
  for (const id of fromHop.browserTraceIds) {
    const tr = idx.tracesById.get(id)!; if (isFiniteTs(tr.timestampMs) && tr.correlationIds?.includes(cid)) triggers.push(tr.timestampMs) }
  if (triggers.length === 0) return edgeFail(base, `fromHop "${fromHop.hopId}" has no trigger matching "${cid}".`)
  const minTrigger = Math.min(...triggers)
  const checkPivotIds = (optId: string | undefined, hopIds: StrArr, label: string, miss: string, idKey: string, tsOf: (id: string) => number | null) => {
    for (const id of optId ? [optId] : hopIds) if (hopIds.includes(id)) { const ts = tsOf(id); if (ts === null) continue
      return ts < minTrigger ? edgeFail(base, `${label} "${id}" preceded trigger (t_trigger > t_observed).`)
        : edgeOk(base, `async_pivot_binding (${edge.channel}) verified.`, { correlationId: cid, [idKey]: id, tTrigger: minTrigger, tObserved: ts }) }
    return edgeFail(base, `No ${miss} in "${toHop.hopId}" matches "${cid}".`)
  }
  if (edge.channel === 'oob_relay') { return checkPivotIds(edge.oobEventId, toHop.oobEventIds, 'OOB event', 'delivered OOB event', 'oobEventId', id => {
      const o = idx.oobById.get(id); return validPivotOob(o, cid) ? o.receivedAtMs : null }) }
  if (edge.channel === 'browser_trace') {
    return checkPivotIds(edge.browserTraceId, toHop.browserTraceIds, 'Browser trace', 'browser trace', 'browserTraceId', id => {
      const tr = idx.tracesById.get(id); return validPivotTrace(tr, cid) ? tr.timestampMs : null }) }
  if (edge.channel === 'poll_convergence' && !edge.pollRecordId) return edgeFail(base, 'poll_convergence requires explicit pollRecordId.')
  const poll = edge.pollRecordId ? idx.pollsById.get(edge.pollRecordId) : undefined
  if (poll && poll.converged && (!signingKey || verifyHostRecordSignature(poll, signingKey))
    && (poll.entityId === cid || Boolean(poll.correlationIds?.includes(cid))) && isFiniteTs(poll.tTriggerMs) && isFiniteTs(poll.tObservedMs)) {
    if (poll.triggerExchangeId && !fromHop.exchangeIds.includes(poll.triggerExchangeId)) {
      return edgeFail(base, `Async poll "${poll.id}" triggerExchangeId "${poll.triggerExchangeId}" is not in fromHop "${fromHop.hopId}".`) }
    if (poll.tObservedMs < poll.tTriggerMs || poll.tObservedMs < minTrigger) return edgeFail(base, `Async poll "${poll.id}" violated monotonic ordering.`)
    if (!hasBoundToHopPollRecord(poll, toHop, cid, idx, isTermTo, Math.max(poll.tTriggerMs, minTrigger))) {
      return edgeFail(base, `Async poll "${poll.id}" has no correlated host record in "${toHop.hopId}".`) }
    return edgeOk(base, `async_pivot_binding (${edge.channel}) verified via poll convergence.`,
      { correlationId: cid, pollRecordId: poll.id, tTrigger: minTrigger, tObserved: poll.tObservedMs }) }
  if (edge.channel === 'async_job') for (const id of toHop.exchangeIds) { const e = idx.entriesById.get(id)!, body = serializeBodyText(e)
    if (!isExecArm(e, isTermTo) || !is2xx(e.step.status) || !isFiniteTs(e.timestampMs) || !entryMatchesCorrelation(e, cid)) continue
    if (!(/^(?:POST|PUT|PATCH)$/i.test(e.step.method) && (e.step.status === 202 || isStubResp(e))) && !(stepReadsState(e.step) && body.trim())) continue
    return e.timestampMs <= minTrigger ? edgeFail(base, `Async job readback "${id}" did not follow trigger.`)
      : edgeOk(base, 'async_pivot_binding (async_job) verified.', { correlationId: cid, targetExchangeId: id, tTrigger: minTrigger, tObserved: e.timestampMs })
  }
  return edgeFail(base, `No converged async record in "${toHop.hopId}" matches "${cid}".`)
}
function verifyCausalEdge(base: EdgeBase, edge: CausalEdgeBinding, fromHop: HopReceipt, toHop: HopReceipt, idx: IndexedTranscript,
  knownCaps: StrSet, dagMintedDigests: StrSet, capIdx: CapOriginIndex, termHopId: string, alias: AliasResolver, signingKey?: string,
): VerifiedEdgeResult { if (edge.kind === 'value_binding') return verifyValueBinding(base, edge, fromHop, toHop, idx, capIdx, dagMintedDigests)
  if (edge.kind === 'derived_crypto_binding') { const w = verifyDerivedCryptoBindingWitness(edge, fromHop.hopId, toHop.hopId,
      collectHopOutputs(fromHop, idx).filter(o => o.capabilities.has(edge.sourceCapabilityId)), toHop.exchangeIds.map(id => idx.entriesById.get(id)!))
    return w.ok ? edgeOk(base, w.reason, w.evidence) : edgeFail(base, w.reason) }
  if (edge.kind === 'state_transition_binding') {
    const w = verifyStateTransitionWitness({ edge, fromHop, toHop, termHopId, entriesById: idx.entriesById, dagDerivedCaps: knownCaps, actorOf,
      probeTenantOf: e => probeTenantOf(e, capIdx), resolveCapActor: c => capIdx.actorOf(c), isLoginCap: c => isLoginCap(c, capIdx),
      sameCredIdentity: (a, b) => sameCredIdentity(a, b, capIdx), sameAccount: (a, b) => alias.sameAccount(a, b, capIdx), normRouteFam })
    return w.ok ? edgeOk(base, w.reason, w.evidence) : edgeFail(base, w.reason) }
  return verifyAsyncPivotBinding(base, edge, fromHop, toHop, idx, signingKey, toHop.hopId === termHopId)
}

function buildReceiptCtx(r: CompositeProofReceipt, dag: DagTopology, idx: IndexedTranscript, fl: HostFactLog, tx: HostSignedTranscript,
  opt: CompositeVerifyOptions, capIdx: CapOriginIndex, alias: AliasResolver, ves: VerifiedEdgeResult[],
) { const ti = r.terminalImpact, cls = normalizeTerminalVulnClass(r.terminalVulnClass), exMap = idx.entriesById
  const termHop = dag.hopsById.get(ti.terminalHopId)!, exOf = (id: string) => exMap.get(id)
  const termEx = ti.terminalExchangeId ? exOf(ti.terminalExchangeId)
    : [...termHop.exchangeIds].reverse().map(id => exOf(id)!).find(e => e.step.arm === 'probe' && isSuccProbe(e))
  const chainIds = r.hops.flatMap(h => h.exchangeIds), chainExs = chainIds.map(id => exOf(id)!).filter(Boolean)
  const termHopSet = new Set(termHop.exchangeIds)
  const nonTermExs = r.hops.filter(h => h.hopId !== termHop.hopId).flatMap(h => h.exchangeIds).map(id => exOf(id)!).filter(Boolean)
  const execItems = r.hops.flatMap(h => h.exchangeIds.map(id => ({ id, e: exOf(id)!, isTerm: h.hopId === ti.terminalHopId })))
    .filter(x => Boolean(x.e && isExecArm(x.e, x.isTerm)))
  const rawIn = ti.oracleInput ?? opt.v8OracleInput, mintedIds = collectServerMintedEntityIds(chainExs)
  const knownTenants = (labels?: StrMap) => collectHostKnownTenants(labels, exMap.values(), e => probeTenantsOf(e, capIdx, alias.tenantAliases))
  const markersOf = (e: Ex, kt: StrSet, mi?: StrSet) => extractHostTargetMarkers(e, kt, x => extractEntryTenantMarkers(x, kt), mi, alias.tenantAliases)
  const asyncEdges = ves.filter(e => e.verified && e.kind === 'async_pivot_binding')
  return { r, ti, preIds: ti.preChainControlExchangeIds, rbIds: ti.postChainReadbackExchangeIds, dag, idx, exMap, fl, tx, opt, capIdx, alias, ves,
    asyncEdges, asyncHopIds: new Set(asyncEdges.map(e => e.toHopId)), cls, termHop, termHopSet, termEx, chainIds, chainExs, execItems, nonTermExs,
    nonTermSet: new Set(nonTermExs.map(e => e.exchangeId).filter(id => !termHopSet.has(id))),
    upExs: nonTermExs.filter(e => isExecArm(e) && is2xx(e.step.status)), rawIn, mintedIds, exOf,
    famRes: resolveV8OracleFamilyOrDiagnostic(ti.oracleFamily, cls, rawIn, inferV8OracleFamilyFromInput),
    isCross: matchesAny(CROSS_TENANT_CLASS_RES, cls), isPrivEsc: PRIV_ESC_RE.test(cls),
    contract: resolveCompositeTerminalContract(cls, termHop.oobEventIds.length > 0 || hasAsyncTermEdge(r, ves, termHop.hopId, 'oob_relay')),
    sameCred: (a: HydratableEntry, b: HydratableEntry) => sameCredIdentity(a as Ex, b as Ex, capIdx),
    sameCredAl: (a: Ex, b: Ex) => sameCredIdentity(a, b, capIdx, alias.tenantAliases),
    sameAcct: (a: HydratableEntry, b: HydratableEntry) => alias.sameAccount(a as Ex, b as Ex, capIdx),
    actorOfCap: (e: Ex) => probeActorOf(e, capIdx), tenantOf: (e: Ex) => probeTenantOf(e, capIdx, alias.tenantAliases),
    isLogin: (k: string) => isLoginCap(k, capIdx),
    authIn: (a: StrOpt, role: StrOpt, eff: StrMaybe, t: StrOpt) => hasAuthorityInTenant({ actor: a, role, roleLabel: eff }, t).authorized
      || Boolean(a && alias.handlesOf(a).some(h => h !== a && hasAuthorityInTenant({ actor: h, role, roleLabel: eff }, t).authorized)), markersOf,
    targetFor: (labels?: StrMap) => { const kt = knownTenants(labels)
      return { kt, target: resolveHostTargetTenant([[termEx], ti.postChainReadbackExchangeIds.map(exOf)], e => markersOf(e, kt, mintedIds)) } } }
}
type ReceiptCtx = ReturnType<typeof buildReceiptCtx>

function collectCausalAdminPrimes(c: ReceiptCtx, targetK: string, adminTenants: StrSet, markersOf: (e: Ex) => StrSet): Set<string> {
  const anc = new Set([c.ti.terminalHopId]), srcIds = new Set<string>()
  for (let grew = true; grew;) { grew = false
    for (const ve of c.ves) if (ve.verified && anc.has(ve.toHopId)) {
      const ev = ve.evidence, hp = ev?.handlePair as { from?: string } | undefined, isSt = ve.kind === 'state_transition_binding'
      const srcs = ve.kind === 'value_binding' ? (hp?.from ? [hp.from] : [])
        : ve.kind === 'derived_crypto_binding' ? (typeof ev?.sourceId === 'string' ? [ev.sourceId] : [])
        : isSt ? (ev?.bindingMode !== 'state_precondition' && typeof ev?.fromExchangeId === 'string' ? [ev.fromExchangeId] : [])
        : ve.kind === 'async_pivot_binding' && typeof ev?.correlationId === 'string'
          ? (c.dag.hopsById.get(ve.fromHopId)?.exchangeIds ?? []).filter(id => { const ex = c.exOf(id)
            return Boolean(ex && is2xx(ex.step.status) && isFiniteTs(ex.timestampMs)
              && (!isFiniteTs(ev.tObserved) || ex.timestampMs <= ev.tObserved) && entryMatchesCorrelation(ex, ev.correlationId as string)) }) : []
      if (!srcs.length) continue
      for (const s of srcs) srcIds.add(s); if (!anc.has(ve.fromHopId)) { anc.add(ve.fromHopId); grew = true } } }
  return new Set([...srcIds].filter(id => { const ex = c.exOf(id)
    if (!ex || c.termHopSet.has(id) || !isExecArm(ex) || !is2xx(ex.step.status) || c.alias.canonKey(c.actorOfCap(ex)) !== targetK
      || !isFiniteTs(ex.timestampMs) || (isFiniteTs(c.termEx?.timestampMs) && ex.timestampMs > c.termEx!.timestampMs!)) return false
    const t = resolveHostTargetTenant([[ex]], markersOf); return t !== null && adminTenants.has(t) }))
}
const isBadTenant = (t: string): boolean => !t || NON_TENANT_RE.test(t) || /^(?:all|any|every(?:one|tenant)?|global)$/i.test(t)
function isGlobalRoleOrLabel(raw: string | null | undefined, tg: StrOpt = null, scoped = false): boolean {
  if (!raw || raw.includes('*') || GLOBAL_PRIV_RE.test(raw) || collectElevatedTenants(raw).some(isBadTenant)) return Boolean(raw)
  const parts = raw.replace(/\[[^\]]*\]/g, ' ').replace(/\bmemberships\s*=\s*[^\];)]+/gi, ' ').split(/[,;]+/).map(p => p.trim()).filter(Boolean)
  const isAuth = (s: string) => Boolean(s && (hasAuthorityInTenant({ role: s }, tg).authorized || hasAuthorityInTenant({ roleLabel: s }, tg).authorized))
  if (parts.some(p => isAuth(p) && collectElevatedTenants(p).length === 0 && !(parts.length === 1 && scoped && /^(?:owner|admin)$/i.test(p)))) return true
  if ([...raw.matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)].some(m => (m[1] ?? '').split(',').some(tok => {
    const t = tok.trim(), r = t.split(/[:@]/, 1)[0]?.trim() ?? '', ts = collectElevatedTenants(`memberships=${t}`)
    return ts.some(isBadTenant) || (Boolean(t) && ts.length === 0 && isAuth(r)) }))) return true
  const la = hasAuthorityInTenant({ roleLabel: raw }, tg); return la.authorized && la.scope === 'global' && la.role !== 'owner' && la.role !== 'admin'
}
function collectHostActorFacts(c: ReceiptCtx) { const { canonKey, tenantAliases } = c.alias, sm = new Map<string, Array<{ role: string; tenant: string }>>()
  const hostActorTenants = new Map<string, Set<string>>(), hostActorRoles = new Map<string, Set<string>>(), hostGlobalActors = new Set<string>()
  const addS = (m: Map<string, Set<string>>, k: string, v: string) => { const s = m.get(k) ?? new Set<string>(); s.add(v); m.set(k, s) }
  for (const e of c.exMap.values()) if (isNamedActor(actorOf(e))) {
    const er = lc(e.actorPrivilege ?? e.step.actor.role), k = canonKey(actorOf(e)); if (!k) continue
    const et = canonicalTenantOf(lc(e.actorTenant ?? e.step.actor.tenant), tenantAliases); if (et) addS(hostActorTenants, k, et)
    if (er) { addS(hostActorRoles, k, er); if (!et && hasAuthorityInTenant({ role: er }, null).authorized) hostGlobalActors.add(k) }
    if (e.actorRoleLabel && isGlobalRoleOrLabel(e.actorRoleLabel, null, Boolean(et))) hostGlobalActors.add(k)
    if (er && et) { const l = sm.get(k) ?? []; if (!l.some(x => x.role === er && x.tenant === et)) l.push({ role: er, tenant: et }); sm.set(k, l) } }
  return { structMemb: sm, hostActorTenants, hostActorRoles, hostGlobalActors }
}
interface ProvenanceOk {
  ok: true; derivedCapabilities: string[]; attackerTenants: StrSet; victimSetup: VictimSetupCandidate | null; victimSetupHelpers: VictimSetupActorHelpers
}
function verifyAttackerProvenance(c: ReceiptCtx): ProvenanceOk | { ok: false; reason: string; rejectedBy?: string } {
  const { canonKey, handlesOf, labelOf, tenantAliases } = c.alias
  const grpSet = (l?: StrArr) => new Set((l ?? []).flatMap(h => { const k = canonKey(h); return k ? [k] : [] }))
  const inSet = (s: StrSet, a: StrMaybe): boolean => { const k = canonKey(a); return Boolean(k && s.has(k)) }
  const allowedSet = c.opt.attackerPersonas?.length ? grpSet(c.opt.attackerPersonas) : null
  const forbiddenSet = grpSet(c.opt.forbiddenShortcutPersonas), dualAbacSet = grpSet(c.opt.dualTenantAbacPersonas)
  const inferredFam = c.famRes.ok && c.famRes.inferred ? c.famRes.family : null
  const allowDualCrossTenant = c.ti.oracleFamily === 'dual_tenant_abac' || c.cls === 'dual_tenant_abac' || inferredFam === 'dual_tenant_abac'
    || (c.isCross && !/(?:^|_)(?:bola|idor)(?:_|$)/i.test(c.cls))
  const isCrossAuthzCls = CROSS_OWNER_CLS_RE.test(c.cls) && !CROSS_OWNER_DENY_RE.test(c.cls) && !c.ti.oracleFamily && !inferredFam
  const { structMemb, hostActorTenants, hostActorRoles, hostGlobalActors } = collectHostActorFacts(c)
  const labelFor = (a: StrOpt, rl?: StrOpt): StrOpt => {
    const k = canonKey(a), base = labelOf(a, rl), pairs = k ? structMemb.get(k) : undefined; if (!pairs?.length) return base
    const existing = base ? parsePrivProf(a, null, base).allTenants : new Set<string>()
    const extra = pairs.filter(p => !existing.has(p.tenant)).map(p => `${p.role}@${p.tenant}`)
    return extra.length === 0 ? base : (base ? `${base}; ${extra.join(', ')}` : extra.join(', '))
  }
  const profOf = (a: StrOpt, r: StrOpt = null, rl?: StrOpt) => { const eff = labelFor(a, rl), p = parsePrivProf(a, r, eff)
    return (p.alwaysForbidden || !a || !handlesOf(a).some(h => h !== a && parsePrivProf(h, r, eff).alwaysForbidden))
      ? p : { ...p, alwaysForbidden: true, isMixedDual: false } }
  const authIn = (a: StrOpt, r: StrOpt, rl: StrMaybe, t: StrOpt): boolean => c.authIn(a, r, labelFor(a, rl), t)
  const { kt: knownTenants, target: tgtTenant } = c.targetFor(c.alias.grpLabels)
  const markersOf = (e: Ex) => c.markersOf(e, knownTenants, c.mintedIds), primeCache = new Map<string, Set<string>>()
  const causalAdminPrimeIds = (a: StrOpt): Set<string> => {
    const targetK = canonKey(a); if (!a || !targetK || c.r.hops.length < 2 || tgtTenant === null) return new Set()
    const cached = primeCache.get(targetK); if (cached) return cached
    const prof = profOf(a); if (!prof.isMixedDual || prof.adminTenants.size === 0 || prof.adminTenants.has(tgtTenant)) return new Set()
    const res = collectCausalAdminPrimes(c, targetK, prof.adminTenants, markersOf)
    primeCache.set(targetK, res); return res }
  const acctHopsPinned = (a: StrOpt): boolean => { const k = canonKey(a), prof = profOf(a), primes = causalAdminPrimeIds(a)
    return Boolean(k) && primes.size > 0 && c.r.hops.every(h => h.exchangeIds.every(id => {
      const ex = c.exOf(id); if (!ex || isCtrlArm(ex) || canonKey(c.actorOfCap(ex)) !== k) return true; if (!is2xx(ex.step.status)) return false
      const t = resolveHostTargetTenant([[ex]], markersOf)
      return t !== null && (t === tgtTenant || (!c.termHopSet.has(id) && prof.adminTenants.has(t) && primes.has(id))) })) }
  const escSubjectLowPriv = (a: StrOpt): boolean => { const rawA = c.termEx ? actorOf(c.termEx) : null, effA = c.termEx ? c.actorOfCap(c.termEx) : null
    if (!c.termEx || !effA || canonKey(effA) !== canonKey(a)) return false
    const id = resolveEntryIdentity(c.termEx), t = lc(id.tenant), em = isCapRef(rawA) ? c.capIdx.emitterActorOf(rawA) : null
    if (!id.role || !t || canonicalTenantOf(t, tenantAliases) !== tgtTenant
      || hasAuthorityInTenant({ actor: null, role: id.role, roleLabel: null }, tgtTenant).authorized
      || (em && (em.role === 'admin' || em.role === 'owner'))) return false
    const ownLbl = c.alias.ownLabelOf(effA)
    if (ownLbl) { const head = ownLbl.replace(/\[[^\]]*\]/g, ' ').trim(), parenT = lc(/\(\s*([^()\s]+)\s*\)/.exec(head)?.[1])
      if (/^(?:owner|admin|superadmin|root)\b/i.test(head) || (parenT && canonicalTenantOf(parenT, tenantAliases) !== tgtTenant)) return false }
    return true }
  const hostDualBleed = (a: StrOpt): boolean => Boolean(a && inSet(dualAbacSet, a) && tgtTenant !== null && !authIn(a, null, null, tgtTenant)
    && !/(?:^|_)(?:bola|idor|bfla|stale|temporal_revocation)(?:_|$)/i.test(c.cls)
    && (!(c.isPrivEsc || c.alias.hasNonTrivialAlias(canonKey(a) ?? '')) || escSubjectLowPriv(a)) && acctHopsPinned(a), )
  const dualThirdTenantGap = (a: StrOpt): boolean => { if (!a || !inSet(dualAbacSet, a) || tgtTenant === null) return false
    const eff = labelFor(a, null), prof = profOf(a), res = hasAuthorityInTenant({ actor: a, role: null, roleLabel: eff }, tgtTenant)
    return prof.isMixedDual && !prof.allTenants.has(tgtTenant) && !authIn(a, null, null, tgtTenant)
      && res.scope === 'non_admin_in_target_tenant' && res.role === 'none' }
  const allowDualFor = (a: StrOpt): boolean => allowDualCrossTenant || dualThirdTenantGap(a) || hostDualBleed(a)
  const dualAbacExempt = (a: StrOpt): boolean => Boolean(a && inSet(dualAbacSet, a) && allowDualFor(a))
  const crossOwnerOk = (a: StrOpt, r: StrOpt = null, rl?: StrOpt, t: StrOpt = tgtTenant): boolean => {
    const k = isCrossAuthzCls && a && t ? canonKey(a) : null, tg = t ? canonicalTenantOf(lc(t), tenantAliases) : ''
    if (!k || isBadTenant(tg) || inSet(dualAbacSet, a)) return false
    const pr = profOf(a, r, rl), ef = labelFor(a, rl), hs = handlesOf(a), obsR = [...(hostActorRoles.get(k) ?? [])]
    if (pr.isMixedDual || hostGlobalActors.has(k) || isGlobalRoleOrLabel(rl, tg, true) || isGlobalRoleOrLabel(labelOf(a, rl), tg, true)
      || [a, r, ...hs, ...obsR].some(s => Boolean(s && (GLOBAL_PRIV_RE.test(s) || s.includes('*')))) || hs.some(h => inSet(dualAbacSet, h))) return false
    const ht = hostActorTenants.get(k), at = ht?.size === 1 ? [...ht][0]! : ''; if (isBadTenant(at) || at === tg) return false
    const rs = new Set([...(structMemb.get(k) ?? []).map(x => x.role), ...obsR, ...(r ? [lc(r)] : [])])
    if ([...rs].some(ro => ro !== 'owner' && ro !== 'admin' && hasAuthorityInTenant({ role: ro }, tg).scope === 'global')) return false
    if (!rs.has('owner') && !rs.has('admin') && !pr.adminTenants.has(at)) return false
    const ak = new Set([at, ...[...pr.allTenants, ...collectElevatedTenants(ef)].map(x => canonicalTenantOf(lc(x), tenantAliases))])
    return ak.size === 1 && ak.has(at) && !ak.has(tg) }
  const isBlockedByList = (a: StrOpt): boolean =>
    Boolean(a !== null && ((inSet(forbiddenSet, a) && !dualAbacExempt(a)) || (allowedSet && !inSet(allowedSet, a) && !dualAbacExempt(a))))
  const isForbiddenStatic = (a: StrOpt, r: StrOpt = null, rl?: StrOpt) => isBlockedByList(a) || (!crossOwnerOk(a, r, rl) && authIn(a, r, rl, tgtTenant))
  const privForb = (ex: Ex, prof: ReturnType<typeof profOf>, isTermHop: boolean, isDual: boolean, allowPrime: boolean) =>
    evaluateExchangeTenantPrivilege(ex, prof, c.capIdx,
      { isTermHop, isDualTenantAbac: isDual, allowDualAbacPrimeHop: allowPrime, mintedEntityIds: c.mintedIds, tenantAliases }).forbidden
  const isForbiddenOnEntry = (a: StrOpt, r: StrOpt, rl: StrMaybe, e: Ex, isTermHop: boolean): boolean => {
    const tg = isTermHop ? (e === c.termEx ? tgtTenant : resolveHostTargetTenant([[e]], markersOf)) : tgtTenant
    if (isBlockedByList(a)) return true
    if (crossOwnerOk(a, r, rl, tg)) return false
    const prof = profOf(a, r, rl); if (prof.alwaysForbidden || (isTermHop && authIn(a, r, rl, tg))) return true
    if (!prof.isMixedDual) return false
    const allowPrime = Boolean(allowDualFor(a) && c.termEx && !authIn(a, r, rl, tgtTenant) && !privForb(c.termEx, prof, true, true, false))
    return privForb(e, prof, isTermHop, allowDualFor(a), allowPrime) }
  const isAllowed = (a: StrOpt, r: StrOpt = null, rl?: StrOpt): boolean => allowedSet ? (a !== null && !isBlockedByList(a)) : !isForbiddenStatic(a, r, rl)
  const victimSetupHelpers: VictimSetupActorHelpers = {
    canonKey, sameAccount: c.sameAcct, sameCredIdentity: c.sameCredAl, tenantOf: c.tenantOf, isLoginCap: c.isLogin,
    isAllowedAttacker: a => !allowedSet || inSet(allowedSet, a), isForbiddenShortcut: a => inSet(forbiddenSet, a),
    isElevatedActor: (a, r, rl) => { const p = profOf(a, r, rl); return p.alwaysForbidden || p.isMixedDual || p.adminTenants.size > 0 || authIn(a, r, rl, null)
    }, roleOf, isSucceedingEntry: isSuccProbe, isCredentialless: isCredentiallessEntry,
    collectEntryDigests: (e, side) => collectEntryDigests(e, side, undefined, 'exclude'), sha256Hex }
  const victimSetup = findVictimSetupCandidate({ receipt: c.r, entriesById: c.exMap, verifiedEdges: c.ves, termEx: c.termEx, contract: c.contract,
    isPrivEscCls: c.isPrivEsc, explicitOracleFamily: c.ti.oracleFamily, helpers: victimSetupHelpers })
  const rootSet = new Set(c.dag.roots), dagCaps = new Set<string>(), probeTenants = new Set<string>(), probeAccts = new Set<string>()
  const boundTraces = new Set<string>(), boundOobs = new Set<string>(), badTraceCaps = new Set<string>(), privMutTenants = new Set<string>()
  const addPrivTenants = (a: StrOpt, r: StrOpt = null, rl?: StrOpt) => {
    for (const t of [...profOf(a, r, rl).adminTenants, ...collectElevatedTenants(labelFor(a, rl))]) privMutTenants.add(t) }
  for (const ve of c.asyncEdges) { const ev = ve.evidence as { browserTraceId?: string; oobEventId?: string } | undefined
    if (ev?.browserTraceId) boundTraces.add(`${ve.toHopId}:${ev.browserTraceId}`)
    if (ev?.oobEventId) boundOobs.add(`${ve.toHopId}:${ev.oobEventId}`)
  }
  for (const tr of c.idx.tracesById.values()) {
    if (tr.actorPersona && isForbiddenStatic(tr.actorPersona)) for (const cap of tr.emittedCapabilities ?? []) badTraceCaps.add(cap) }
  const tokenDigestExIds = new Set(c.ves.flatMap(ve => {
    const ev = ve.verified && ve.kind === 'value_binding' ? (ve.evidence as { valueDigest?: string; digestPair?: { to?: string } } | undefined) : undefined
    const toId = ev?.digestPair?.to, dig = ev?.valueDigest?.toLowerCase(), pq = toId ? (c.exOf(toId)?.step.pathAndQuery ?? '') : '', q = pq.indexOf('?')
    if (!toId || !dig || q < 0) return []
    return [...new URLSearchParams(pq.slice(q + 1).split('#', 1)[0] ?? '').entries()]
      .some(([k, v]) => TOK_KEY_RE.test(k) && v.trim().length >= 8 && (sha256Hex(v.trim()) === dig || sha256Hex(pq) === dig)) ? [toId] : [] }))
  const provFail = (label: string, exId: string, detail: string) => `Attacker-origin violation on ${label} ("${exId}"): ${detail}`
  const badTraceMsg = (cap: string) => `capability "${cap}" originated from forbidden browser trace.`
  const badPersonaMsg = (cap: string, p: StrOpt) => `capability "${cap}" originated from forbidden persona "${p}".`
  const checkCaps = (caps: StrArr, e: Ex, label: string, isTermHop: boolean, allowVictimCap: boolean): StrOpt => {
    for (const cap of caps) { if (badTraceCaps.has(cap) && !dagCaps.has(cap)) return provFail(label, e.exchangeId, badTraceMsg(cap))
      const em = c.capIdx.emitterActorOf(cap)
      const skipVictim = allowVictimCap && victimSetup && victimSetup.boundCap === cap && em?.exchangeId === victimSetup.setupEx.exchangeId
        && !c.isLogin(cap) && !/(?:token|secret|key|auth|session|jwt|bearer|cookie|cred|pass|login|sign)/i.test(cap)
      if (em && !skipVictim) {
        if (isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, isTermHop)) return provFail(label, e.exchangeId, badPersonaMsg(cap, em.actor ?? em.role))
        if (allowVictimCap) addPrivTenants(em.actor, em.role, em.roleLabel) }
      if (allowVictimCap && !dagCaps.has(cap) && em && !em.isLogin && !em.actor && !em.role && !em.roleLabel && em.arm !== 'probe') {
        return provFail(label, e.exchangeId, `capability "${cap}" has unattributed non-probe origin.`) } }
    return null }
  const checkEntry = (e: Ex, label: string, isTermHop: boolean) => {
    const a = actorOf(e), r = roleOf(e), rl = e.actorRoleLabel ?? null, isCap = isCapRef(a), fromDag = Boolean(isCap && dagCaps.has(a))
    const em = isCap ? c.capIdx.emitterActorOf(a) : null
    for (const bp of [e.wireCredentialProvenance?.personaHandle, ...(isCap ? [e.step.actor.handle] : [])]) {
      if (isNamedActor(bp) && isForbiddenOnEntry(bp, r, rl, e, isTermHop)) return { err: provFail(label, e.exchangeId, `base persona "${bp}" is forbidden.`) } }
    if (!isCap) { if (isForbiddenOnEntry(a, r, rl, e, isTermHop)) return { err: provFail(label, e.exchangeId, `pre-seeded persona "${a ?? r}" is forbidden.`) }
    } else { if (badTraceCaps.has(a)) return { err: provFail(label, e.exchangeId, badTraceMsg(a)) }
      const effCapLabel = rl ?? (em?.role === r ? labelFor(em?.actor ?? null, em?.roleLabel) : null)
      if (hasAuthorityInTenant({ actor: null, role: r, roleLabel: effCapLabel }, tgtTenant).authorized
        && (!allowedSet || !(em?.actor && inSet(allowedSet, em.actor) && em.role === r && em.roleLabel === rl))
        && !(em?.actor && em.role === r && crossOwnerOk(em.actor, em.role, em.roleLabel,
          isTermHop ? (e === c.termEx ? tgtTenant : resolveHostTargetTenant([[e]], markersOf)) : tgtTenant))) {
        return { err: provFail(label, e.exchangeId, `privileged role "${rl ?? r}" on capability "${a}" is forbidden.`) } }
      if (!em && !fromDag) return { err: provFail(label, e.exchangeId, `capability "${a}" has unknown origin.`) }
      if (em && isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, isTermHop)) {
        return { err: provFail(label, e.exchangeId, badPersonaMsg(a, em.actor ?? em.role)) } } }
    const capErr = checkCaps([...(isCap ? [a] : []), ...consumedCapsOf(e)], e, label, isTermHop, true)
    return capErr ? { err: capErr } : { err: null, effActor: isCap ? (em?.actor ?? null) : a, effRole: em?.role ?? r, effRl: em?.roleLabel ?? rl, fromDag } }
  let publicRootHop: StrOpt = null, sawAuthAttacker = false, sawSynthRoot = false, rootActor: StrOpt = null
  let actorContErr: { ok: false; rejectedBy?: string; reason: string } | null = null
  for (const hopId of c.dag.topoOrder) { const hop = c.dag.hopsById.get(hopId)!, isRoot = rootSet.has(hopId), isTermHop = hopId === c.ti.terminalHopId
    const isVictimHop = Boolean(victimSetup && hopId === victimSetup.setupHopId)
    const nonControls = hop.exchangeIds.map(id => c.exOf(id)!).filter(e => e.step.arm !== 'control'), probes = nonControls.filter(e => isExecArm(e, isTermHop))
    if (isRoot && probes.length === 0) return no(`Root hop "${hopId}" requires an attacker-origin HTTP probe exchange.`)
    for (const e of nonControls) {
      if (isVictimHop) { const err = checkCaps(consumedCapsOf(e), e, `"${hopId}"`, false, false); if (err) return no(err); continue }
      const res = checkEntry(e, `"${hopId}"`, isTermHop); if (res.err !== null) return no(res.err)
      const usesDag = res.fromDag || consumedCapsOf(e).some(cap => dagCaps.has(cap)); if (!isExecArm(e, isTermHop)) continue
      const isSynthRoot = isRoot && !normAct(res.effActor) && isSyntheticSentinelCredentiallessEntry(e)
      if (isRoot && allowedSet && !isAllowed(res.effActor, res.effRole, res.effRl)) {
        if (!isCredentiallessEntry(e) && !(c.r.hops.length === 1 && isSynthRoot)) {
          return no(`Root hop "${hopId}" ("${e.exchangeId}") must start from an allowed attackerPersona.`) }
        publicRootHop ??= hopId }
      if (isSynthRoot) { if (c.r.hops.length !== 1) {
          return no(`Root hop "${hopId}" ("${e.exchangeId}") synthetic sentinel probe is only permitted on a 1-hop bound differential proof.`) }
        publicRootHop ??= hopId; sawSynthRoot = true }
      if (!isRoot && !(res.effActor !== null && isAllowed(res.effActor, res.effRole, res.effRl)) && !usesDag) {
        return no(`Hop "${hopId}" ("${e.exchangeId}") lacks attacker persona or DAG-derived capability.`) }
      if (res.effActor !== null && isAllowed(res.effActor, res.effRole, res.effRl)) sawAuthAttacker = true
      const effA = canonKey(res.effActor); if (effA && rootActor && effA !== rootActor && !usesDag && !tokenDigestExIds.has(e.exchangeId)) {
        actorContErr ??= no(`Hop "${hopId}" ("${e.exchangeId}") switches to pre-seeded persona "${res.effActor}" outside starting actor "${rootActor}" ` +
          'without a per-exchange DAG-derived capability or crypto attestation [actor_continuity].', 'actor_continuity') }
      if (effA && !rootActor) rootActor = effA
      if (!isTermHop) addPrivTenants(res.effActor, res.effRole, res.effRl)
      const ea = actorOf(e), pts = probeTenantsOf(e, c.capIdx, tenantAliases); for (const pt of pts) probeTenants.add(pt)
      if (pts.length && isNamedActor(ea) && resolveEntryIdentity(e).tenant) probeAccts.add(canonKey(ea) ?? '')
      for (const cap of [...(isCapRef(ea) ? [ea] : []), ...(e.consumedCapabilities ?? [])]) {
        if (c.capIdx.loginTenantOf(cap)) probeAccts.add(canonKey(c.capIdx.actorOf(cap)) ?? '') } }
    const verifiedAuxCaps: string[] = []
    for (const trId of hop.browserTraceIds) { const tr = c.idx.tracesById.get(trId)!, isBound = !isRoot && boundTraces.has(`${hopId}:${trId}`)
      if (!isBound && tr.actorPersona) { if (isForbiddenStatic(tr.actorPersona)) {
          return no(`Attacker-origin violation in "${hopId}" (browser trace "${trId}"): persona "${tr.actorPersona}" is forbidden.`) }
        addPrivTenants(tr.actorPersona) }
      if (isRoot && (tr.emittedCapabilities?.length ?? 0) > 0 && (!tr.actorPersona || !isAllowed(tr.actorPersona))) {
        return no(`Attacker-origin violation in root hop "${hopId}" (browser trace "${trId}"): unverified browser trace cannot emit capabilities.`) }
      const trOk = isBound || (!isRoot && (!tr.actorPersona || !isForbiddenStatic(tr.actorPersona)))
        || (isRoot && Boolean(tr.actorPersona && isAllowed(tr.actorPersona)))
      if (trOk) for (const cap of tr.emittedCapabilities ?? []) verifiedAuxCaps.push(cap) }
    for (const oobId of hop.oobEventIds) { const oob = c.idx.oobById.get(oobId)!
      if ((!isRoot && boundOobs.has(`${hopId}:${oobId}`)) || oobBoundToProbes(oob, probes)) {
        for (const cap of oob.emittedCapabilities ?? []) verifiedAuxCaps.push(cap) } }
    recordHopCapabilities(hop, c.idx, dagCaps, isTermHop); for (const cap of verifiedAuxCaps) dagCaps.add(cap) }
  const normIn = (x?: AnyRec) => x ? normalizeV8OracleInputKeys(x) : undefined
  const normRec = c.ti.oracleInput ? { ...c.r, terminalImpact: { ...c.ti, oracleInput: normIn(c.ti.oracleInput) } } : c.r
  for (const t of collectCitedReceiptExchanges(normRec, normIn(c.opt.v8OracleInput), c.exMap).extraProvenanceTargets) {
    const e = c.exOf(t.exchangeId); if (!e || (!t.forceCheck && e.step.arm === 'control')) continue
    const res = checkEntry(e, t.label, false); if (res.err !== null) return no(res.err)
    if (e.exchangeId !== c.termEx?.exchangeId) addPrivTenants(res.effActor, res.effRole, res.effRl) }
  if (publicRootHop && (!sawAuthAttacker || sawSynthRoot) && !canAllowCredentiallessRootWithoutAuthHop({
    receipt: c.r, execEntries: c.execItems.map(x => x.e), termHopExchangeIds: c.termHop.exchangeIds, termEx: c.termEx,
    termContract: c.contract, isCrossTenantCls: c.isCross, entriesById: c.exMap, options: c.opt,
  })) { return no(`Root hop "${publicRootHop}" must start from an allowed attackerPersona ` +
      '(a credential-less public root requires a downstream authenticated attacker-arm hop).') }
  const victimHit = [c.termEx, ...c.rbIds.map(c.exOf)].flatMap(e => e ? [...c.markersOf(e, privMutTenants)] : []).find(t => privMutTenants.has(t))
  if (victimHit) {
    return no(`privileged_victim_tenant_actor: terminal evidence belongs to tenant "${victimHit}", where an upstream attacker-arm actor holds owner/admin ` +
      "standing; a tenant's own privileged actor authorizing the enabling hop is not cross-tenant impact.", 'privileged_victim_tenant_actor') }
  const rootProf = rootActor ? profOf(rootActor) : null
  const admPT = rootProf ? new Set([...probeTenants].filter(t => rootProf.adminTenants.has(t))) : new Set<string>()
  const acctSpan = probeTenants.size > 1 && probeAccts.size === 1 && rootActor !== null && probeAccts.has(rootActor)
    && c.alias.hasNonTrivialAlias(rootActor) && dualAbacExempt(rootActor) && admPT.size >= 1
    && causalAdminPrimeIds(rootActor).size > 0 && [...probeTenants].every(t => rootProf!.allTenants.has(t))
  if (probeTenants.size > 1 && !acctSpan) {
    return no(`Cross-tenant probe-arm persona mismatch: pre-seeded probe hops mixed distinct tenants (${[...probeTenants].sort().join(', ')}). ` +
      'All pre-seeded probe-arm hops must belong to a single starting tenant (or anonymous/DAG-minted credentials); ' +
      'use target-tenant personas only on control or readback arms.') }
  return actorContErr ?? { ...OK, derivedCapabilities: [...dagCaps], attackerTenants: acctSpan ? admPT : probeTenants, victimSetup, victimSetupHelpers }
}

function verifyReplayMode(c: ReceiptCtx): ReplayGate {
  if (c.r.replayMode === 'fresh_clean_replay' || (c.r.replayMode as string) === 'clean_host_replay') {
    const res = verifyFreshCleanReplay(c); return res.ok ? res : no(res.reason) }
  if (c.r.benchmarkMode === true || c.opt.benchmarkMode === true) return no('Mode B (one_shot_transcript) is forbidden in benchmarkMode.')
  if (!c.ti.modeAFailureExchangeId) return no('Mode B requires terminalImpact.modeAFailureExchangeId.')
  const failEx = c.exOf(c.ti.modeAFailureExchangeId)!, st = failEx.step.status
  if (failEx.replayAttempt !== 'mode_a' && failEx.cleanSession !== true) return no('modeAFailureExchangeId was not a clean-session Mode-A replay.')
  if (!(st === 409 || st === 410 || ((st === 400 || st === 422) && matchesAny(CONSUMED_STATE_RES, serializeBodyText(failEx))))) {
    return no(`Mode B rejected: Mode-A returned HTTP ${st ?? 'null'} (requires 409/410/consumed-token).`)
  }
  if (!c.preIds.length) return no('Mode B requires a pre-chain denied control on the terminal target.')
  if (!c.rbIds.length) return no('Mode B requires a post-chain readback proving persisted impact.')
  const termProbes = c.termHop.exchangeIds.map(id => c.exOf(id)!).filter(e => e.step.arm === 'probe')
  const probeTs = termProbes.flatMap(e => isFiniteTs(e.timestampMs) ? [e.timestampMs] : [])
  const refTs = probeTs.length ? Math.min(...probeTs) : null, termFam = routeFamily(c.termHop.target.pathAndQuery ?? ''), preSet = new Set(c.preIds)
  const hasPre = c.preIds.some(id => { const e = c.exOf(id)!, eReq = decodeEntryRequest(e), eRes = decodeEntryResponse(e, eReq), effSt = effProtoStatus(e, eReq)
    if (e.step.arm !== 'control' || !isHttpAuthDenied(effSt) || !isFiniteTs(e.timestampMs) || (refTs !== null && e.timestampMs > refTs)) return false
    if (Boolean(e.origin?.trim() && (!normOrigin(e.origin) || normOrigin(e.origin) !== normOrigin(c.termHop.target.origin)))
      || (termProbes.length > 0 && !termProbes.every(p => originsAgree(e, p) && protocolOperationsAgree(eReq, decodeEntryRequest(p), e, p)))) return false
    const cf = termFam && exRoute(e) ? routeFamily(exRoute(e)) : ''
    return !cf || cf === termFam || Boolean(c.termHop.entityId && entryMatchesEntity(e, c.termHop.entityId)) })
  if (!hasPre) return no('Mode B requires a pre-chain 401/403 control on the terminal target.')
  const modeBAnchor = termProbes[0] ?? c.exOf(c.ti.terminalExchangeId ?? c.termHop.exchangeIds[0] ?? '')
  const hasRead = c.rbIds.some(id => { const e = preSet.has(id) ? undefined : c.exOf(id)
    if (!e || !isSuccProbe(e) || !isFiniteTs(e.timestampMs) || (refTs !== null && e.timestampMs < refTs)) return false
    if (!(isEntryReadOperation(e) || stepReadsState(e.step) || e.step.arm === 'control' || e.step.evidenceRole === 'post_chain_readback')) return false
    return hasEntryBody(e) && !isStubResp(e) && Boolean(modeBAnchor && isReadbackBoundToTarget(e, modeBAnchor)) })
  return hasRead ? OK : no('Mode B requires a post-chain 2xx readback proving persisted impact.')
}

class DefaultCompositeOracleBinding { #active: CompositeOracleEvaluator | null = null
  bind(ev: CompositeOracleEvaluator | null) { this.#active = ev }
  get() { return this.#active }
}
const defaultOracleBinding: Readonly<DefaultCompositeOracleBinding> = Object.freeze(new DefaultCompositeOracleBinding())
export function registerDefaultCompositeOracleEvaluator(ev: CompositeOracleEvaluator | null): void { defaultOracleBinding.bind(ev) }
export class UnregisteredOracleEvaluatorError extends Error {
  constructor(msg = 'CompositeProofReceipt verification failed closed: no TerminalOracleRegistry evaluator is registered ' +
    '(unsanitized fallback evaluator removed in R3-16).') { super(msg); this.name = 'UnregisteredOracleEvaluatorError' }
}
const resolveOracleEvaluator = (options: CompositeVerifyOptions): CompositeOracleEvaluator => {
  const evaluator = options.oracleEvaluator ?? defaultOracleBinding.get(); if (!evaluator) throw new UnregisteredOracleEvaluatorError(); return evaluator
}
function dispatchDefaultV8Oracle(c: ReceiptCtx, terminalCtrl: Ex | undefined, postMutRb: Ex | undefined,
  ctx: { terminalEndpoint: string; termFam: string; isStub: boolean; ownTenantOnly: boolean
    foreignData: boolean; hasTermEdge: boolean; ctrlRejectReasons: StrArr; vsiOk: boolean },
) { if (!c.famRes.ok) return c.famRes
  const family = c.famRes.family, inferredFam = c.famRes.inferred ? c.famRes.family : null; if (!family) return null
  const policy = { signingKey: c.opt.signingKey, strictHostDerivation: true }, evalOracle = resolveOracleEvaluator(c.opt)
  const rejectFam = (reason: string, missingEvidence: string[], rejectedBy = `v8_oracle_${family}`) =>
    ({ ok: false as const, reason, rejectedBy, missingEvidence })
  const failF = (detail: string, miss: string[] = [detail]) => rejectFam(`v8_oracle_failed (${family}): ${detail}`, miss)
  const unprovenFam = () => rejectFam(UNPROVEN_HINT, [UNPROVEN_HINT], 'terminal_impact_unproven')
  if (c.ti.oracleFamily && !c.ti.oracleInput && family !== 'dual_tenant_abac' && family !== 'cross_surface_pivot') {
    return failF('missing_v8_oracle_input — terminalImpact.oracleFamily requires terminalImpact.oracleInput.', ['terminalImpact.oracleInput']) }
  if (family === 'cross_surface_pivot') {
    if (c.r.hops.length < 2) return failF('invalid_hop_count — requires >= 2 hops across distinct surfaces.', ['cross_surface_pivot_requires_2_plus_hops'])
    if (!terminalCtrl || !c.termEx) return failF('missing_pivot_control_or_terminal_record', ['pre_chain_control_denied', UNPROVEN_HINT])
    if (distinctSurfaceCount(c.r.hops.map(h => h.surface)) < 2) return failF('single_surface_not_cross_surface_pivot')
    const hostSurfaceOf = (h: HopReceipt): string => { const exs = h.exchangeIds.map(c.exOf).filter((e): e is Ex => Boolean(e))
      return h.browserTraceIds.some(id => c.idx.tracesById.has(id)) ? 'browser' : h.oobEventIds.some(id => c.idx.oobById.has(id)) ? 'webhook'
        : c.asyncHopIds.has(h.hopId) ? 'async_job' : exs.some(e => /\/graphql(?:[/?#]|$)/i.test(exPath(e))) ? 'graphql'
        : `http@${normOrigin(exs.map(e => e.origin).find((o): o is string => typeof o === 'string' && o.length > 0) ?? h.target.origin ?? '')}` }
    if (distinctSurfaceCount(c.r.hops.map(hostSurfaceOf)) < 2) {
      const msg = 'single_host_surface_not_cross_surface_pivot — hop.surface labels lack host-evidenced distinct surfaces.'
      return failF(msg, ['host_evidenced_distinct_surfaces']) }
    if (!postMutRb && (ctx.isStub || ctx.ownTenantOnly)) return unprovenFam()
    return ctx.hasTermEdge ? { ...OK, family: 'cross_surface_pivot' as const, explicit: false }
      : failF('missing_verified_causal_edge', ['verified_causal_edge']) }
  if (family === 'dual_tenant_abac' && c.r.hops.length < 2) return failF('multi_hop_causal_chain_required', ['upstream_causal_hop_or_oracle_input'])
  if (family === 'dual_tenant_abac' && !terminalCtrl) { const received = c.preIds.slice(0, 3).map(id => {
      const ex = c.exOf(id); return ex ? `${ex.step.method} ${normRouteFam(exRoute(ex), ex.entityId) || '/'} (${ex.step.status ?? 'null'})` : `${id}(missing)`
    }).join(', ') || 'none'
    const rej = ctx.ctrlRejectReasons.length > 0 ? `, ${summarizeCtrlRejectReasons(ctx.ctrlRejectReasons)}` : ''
    const exp = `${c.termEx?.step.method ?? 'ANY'} ${ctx.termFam || ctx.terminalEndpoint || 'unknown'}`
    return failF(`missing_denied_control_on_terminal_route (expected=${exp}, received=[${received}]${rej})`, ['clean_denied_control_401_403_404'])
  }
  const mapFail = (reason: string) =>
    (reason === 'terminal_impact_unproven_intermediate_stub' || reason === 'bled_access_own_tenant_only') ? unprovenFam() : failF(reason)
  const econCtx = { preChainControlExchangeIds: c.preIds, termHopExchangeIds: c.termHop.exchangeIds, postChainReadbackExchangeIds: c.rbIds,
    verifiedPostMutationReadbackId: postMutRb?.exchangeId ?? null, citedExchangeIds: c.chainIds,
    ...(c.alias.grpLabels ? { personaRoleLabels: c.alias.grpLabels } : {}) }
  const freeFormDualFallback = family === 'dual_tenant_abac' && !c.ti.oracleFamily && !c.opt.v8OracleInput && !inferredFam
    && Boolean(c.rawIn && typeof c.rawIn.mode !== 'string')
  if (family === 'dual_tenant_abac' && !postMutRb) {
    if (ctx.isStub || isReadOnlyDirectoryOrMetadataImpact(c.termEx)) return mapFail('terminal_impact_unproven_intermediate_stub')
    if (ctx.ownTenantOnly && !ctx.vsiOk) return mapFail('bled_access_own_tenant_only') }
  const effInput = (c.rawIn && !freeFormDualFallback) ? c.rawIn
    : (family === 'dual_tenant_abac' && !c.rawIn ? deriveHostDualTenantRawInput({ entriesById: c.exMap, personaRoleLabels: c.alias.grpLabels }, econCtx) : null)
  if (effInput) { const res = evalOracle.evaluate(c.fl, { kind: 'v8_family', family, rawInput: effInput, econCtx }, policy)
    return res.confirmed ? { ...OK, family, explicit: true } : mapFail(res.reason) }
  if (ctx.isStub && !postMutRb) return mapFail('terminal_impact_unproven_intermediate_stub')
  if (ctx.ownTenantOnly && !postMutRb && family !== 'temporal_revocation' && !ctx.vsiOk) return mapFail('bled_access_own_tenant_only')
  const ctrlAct = terminalCtrl ? actorOf(terminalCtrl) : null, ctrlLbl = c.alias.labelOf(ctrlAct, terminalCtrl?.actorRoleLabel)
  const ctrlMatchesTerm = Boolean(terminalCtrl && c.termEx && (c.sameCred(terminalCtrl, c.termEx)
    || (!actorOf(c.termEx) && consumedCapsOf(c.termEx).some(cap => {
      const ca = normAct(c.capIdx.actorOf(cap)), sa = sessionActorOf(terminalCtrl, c.capIdx); return Boolean(ca && sa && ca === sa) }))))
  const ctrlValid401 = Boolean(terminalCtrl && ctrlAct && c.upExs.some(e => c.sameCred(terminalCtrl, e)))
  const ctrlDualOk = !c.ti.oracleFamily || parsePrivProf(ctrlAct, terminalCtrl ? roleOf(terminalCtrl) : null, ctrlLbl).isMixedDual
  const effCtrlSt = terminalCtrl ? effProtoStatus(terminalCtrl) : null
  const multiHopDualDag = family === 'dual_tenant_abac' && ctrlDualOk && ctrlMatchesTerm && c.r.hops.length >= 2 && ctx.hasTermEdge
    && Boolean(terminalCtrl && ctrlAct && !ANON_RE.test(ctrlAct) && (effCtrlSt === 403 || effCtrlSt === 404 || (effCtrlSt === 401 && ctrlValid401)))
    && (ctx.foreignData || Boolean(postMutRb))
  if (multiHopDualDag || (family === 'dual_tenant_abac' && ctx.vsiOk)) return { ...OK, family, explicit: false }
  const miss = family === 'economic_conservation' ? 'missing_economic_oracle_input' : 'missing_v8_oracle_input'
  return failF(`${miss} — provide terminalImpact.oracleInput.`, [miss, 'terminalImpact.oracleInput'])
}

function selectTerminalControl(c: ReceiptCtx, postMutRb: Ex | undefined, termFam: string, tgtTenant: StrOpt,
  ctrlCtx: { hasExplicitVerifiedTermEdge: boolean; entriesById: Map<string, Ex>; attackerTenants: StrSet; tenantAliases: StrMap | undefined },
  isBoundSemDenial: (ctrl: Ex | undefined, t: Ex | undefined) => boolean,
  st: { termRawActor: StrOpt; termAuthd: boolean; termMintedCred: boolean; termAblationIds: StrSet; hasExpEdge: boolean; foreignData: boolean },
) { const ctrlCandidates = [...c.preIds, ...st.termAblationIds, ...c.termHop.exchangeIds,
    ...c.r.causalEdges.flatMap(ed => ed.kind === 'state_transition_binding' && ed.toHopId === c.termHop.hopId ? ed.ablationExchangeIds : []) ]
  const termReq = c.termEx ? decodeEntryRequest(c.termEx) : undefined, semCtrlIds = new Set<string>()
  const terminalCtrl = ctrlCandidates.map(c.exOf).find((ctrl): ctrl is Ex => {
    const semDenial = isBoundSemDenial(ctrl, c.termEx), cReq = ctrl ? decodeEntryRequest(ctrl) : undefined
    const cRes = ctrl && cReq ? decodeEntryResponse(ctrl, cReq) : undefined
    const effSt = ctrl ? (semDenial ? effProtoStatus(ctrl, cReq) : ctrl.step.status) : null
    const allowedStatus = ctrl && (semDenial || isHttpDeniedOrNotFound(ctrl.step.status)
      || (st.termAblationIds.has(ctrl.exchangeId) && outcomeIsAblationDenial(foldStatus(ctrl.step.status))))
    const cFor404 = ctrl && effSt === 404 && ctrl.step.status !== 404 ? { ...ctrl, step: { ...ctrl.step, status: 404 } } : ctrl
    const structArgsOk = !ctrl || !c.termEx || !cReq || !termReq
      || !isStructuredEnvelopeTransport(termReq.transport) || protocolControlArgsMatch(ctrl, c.termEx, cReq, termReq).matched
    if (!ctrl || !allowedStatus || !structArgsOk || isPreCreationNonexistenceControl(cFor404!, c.termEx?.entityId ?? ctrl.entityId, c.exMap.values())
      || (c.termEx && ctrl.exchangeId === c.termEx.exchangeId) || c.nonTermSet.has(ctrl.exchangeId)
      || (!isCtrlArm(ctrl) && !(st.termAblationIds.has(ctrl.exchangeId) && ctrl.cleanSession === true))
      || Boolean(ctrl.origin?.trim() && (!normOrigin(ctrl.origin) || normOrigin(ctrl.origin) !== normOrigin(c.termHop.target.origin)))
      || (c.termEx && !originsAgree(ctrl, c.termEx)) || (c.termEx && cReq && termReq && !protocolOperationsAgree(cReq, termReq, ctrl, c.termEx))) return false
    const cRaw = actorOf(ctrl), isCapCtrl = isCapRef(cRaw); if (isCapCtrl && cRaw !== st.termRawActor && !c.isLogin(cRaw)) return false
    const anonFor401 = !cRaw || ANON_RE.test(cRaw) || (isCapCtrl && cRaw !== st.termRawActor)
    const cAuthInTarget = c.authIn(cRaw, roleOf(ctrl), c.alias.labelOf(cRaw, ctrl.actorRoleLabel), tgtTenant)
    const termTargetsOwn = Boolean(c.termEx && tgtTenant && (
      parsePrivProf(st.termRawActor, roleOf(c.termEx), c.alias.labelOf(st.termRawActor, c.termEx.actorRoleLabel)).allTenants.has(tgtTenant)
      || c.tenantOf(c.termEx) === tgtTenant))
    const peerSt = cReq?.transport === 'next-action' ? ctrl.step.status : effSt
    const sameTenantPeer = Boolean(c.r.hops.length >= 2 && st.hasExpEdge && peerSt === 403 && c.termEx && st.foreignData && !cAuthInTarget
      && !termTargetsOwn && c.tenantOf(ctrl) && c.tenantOf(ctrl) === c.tenantOf(c.termEx) && cleanExactPath(exPath(ctrl)) === cleanExactPath(exPath(c.termEx)))
    const mintedCredCtrl = st.termMintedCred && !isCapCtrl && Boolean(normAct(cRaw)) && c.upExs.some(u => c.sameCredAl(ctrl, u))
    if ((effSt === 401 && st.termAuthd && anonFor401)
      || (st.termAuthd && !mintedCredCtrl && (!c.termEx || (!c.sameCredAl(ctrl, c.termEx) && !sameTenantPeer)))) return false
    const dotNorm = Boolean(c.termEx && originsAgree(ctrl, c.termEx) && protocolOperationsAgree(cReq!, termReq!, ctrl, c.termEx)
      && ctrl.step.method.toUpperCase() === c.termEx.step.method.toUpperCase()
      && canonicalNonAuthQuery(exPath(ctrl)) === canonicalNonAuthQuery(exPath(c.termEx)) && matchesNormalizedDotSegmentPath(exPath(ctrl), exPath(c.termEx)))
    const bound = Boolean((c.termEx && (matchesBoundTerminalControl(cFor404!, c.termEx, ctrlCtx) || dotNorm))
      || (!semDenial && postMutRb && matchesBoundTerminalControl(cFor404!, postMutRb, ctrlCtx)))
    if (bound && semDenial) semCtrlIds.add(ctrl.exchangeId); return bound })
  const matchesBound = (ctrl: Ex, ref: Ex) => matchesBoundTerminalControl(ctrl, ref, ctrlCtx)
  const ctrlRejectReasons = terminalCtrl ? [] : diagnoseRejectedTerminalControls(
    ctrlCandidates, c.exMap, c.termEx, postMutRb, termFam, st.termRawActor, st.termAuthd, c.nonTermSet, st.termAblationIds,
    st.hasExpEdge, st.foreignData, c.r.hops.length, c.capIdx,
    { normRouteFam, matchesNormalizedCtrlPath, matchesBoundTerminalControl: matchesBound, sameCredIdentity, probeTenantOf, isLoginCap }, )
  return { terminalCtrl, semCtrlIds, ctrlRejectReasons }
}

function verifyEmbeddedProofs(c: ReceiptCtx) { const inHop = (ids: StrArr, allow: StrArr) => { const s = new Set(allow); return ids.every(id => s.has(id)) }
  const evalOne = (pr: ProofReceipt, hop: HopReceipt, label: string) => {
    if (!inHop(pr.exchangeIds, hop.exchangeIds) || !inHop(pr.oobEventIds, hop.oobEventIds) || !inHop(pr.browserTraceIds, hop.browserTraceIds)) {
      return { ok: false as const, reason: `${label} cites exchange/OOB/trace ID outside hop "${hop.hopId}".`, rejectedBy: 'embedded_receipt_unbound' } }
    const clean = sanitizeEmbeddedProofReceipt(pr); const shRes = resolveOracleEvaluator(c.opt).evaluate(c.fl, { kind: 'single_hop', receipt: clean }, {
      signingKey: c.opt.signingKey, strictHostDerivation: true,...(c.r.hops.length >= 2 ? { derivedCredentialProvenance: 'composite_dag' as const } : {}) })
    const ver = shRes.singleHop ?? { confirmed: shRes.confirmed, vulnClass: clean.vulnClass, rule: 'none' as const,
      reason: shRes.reason, observed: clean.claimedDelta, expected: 'host-custody verified terminal receipt' }
    return ver.confirmed ? { ...OK, ver } : { ok: false as const, reason: ver.reason, rejectedBy: 'embedded_receipt_rejected', ver } }
  let termVer: ReceiptVerification | undefined
  for (const h of c.r.hops) { if (!h.proofReceipt || (h.hopId === c.termHop.hopId && c.ti.proofReceipt && h.proofReceipt === c.ti.proofReceipt)) continue
    const hr = evalOne(h.proofReceipt, h, `hop "${h.hopId}" proofReceipt`)
    if (!hr.ok) return { ...no(hr.reason, hr.rejectedBy), ...(hr.ver ? { terminalVerification: hr.ver } : {}) } }
  if (c.ti.proofReceipt) { const prContract = resolveTerminalContract(c.ti.proofReceipt.vulnClass)
    const maSkew = isMissingAuthenticationLabel(c.ti.proofReceipt.vulnClass) !== isMissingAuthenticationLabel(c.cls)
    if (!c.contract || !prContract || prContract !== c.contract || maSkew) {
      return no(`terminal_proof_class_mismatch: proofReceipt.vulnClass "${c.ti.proofReceipt.vulnClass}" ` +
        `is incompatible with terminalVulnClass "${c.r.terminalVulnClass}".`, 'terminal_proof_class_mismatch') }
    const tr = evalOne(c.ti.proofReceipt, c.termHop, 'terminalImpact.proofReceipt'); termVer = tr.ver
    if (!tr.ok) return { ...no(tr.reason, tr.rejectedBy), ...(termVer ? { terminalVerification: termVer } : {}) } }
  return { ...OK, terminalVerification: termVer }
}

function verifyTerminalImpactGate(c: ReceiptCtx, prov: ProvenanceOk, explicitEdgeCount: number, suppStart: number,
): { ok: true; terminalVerification?: ReceiptVerification; terminalOracleFamily?: V8OracleFamily | string; terminalEndpoint?: string }
  | { ok: false; reason: string; rejectedBy?: string; missingEvidence?: string[]; terminalVerification?: ReceiptVerification } {
  const { attackerTenants, victimSetup, victimSetupHelpers } = prov, { termEx, termHop, contract, cls } = c
  const effSummary = c.ti.summary !== undefined ? c.ti.summary : c.ti.claimedImpact
  if (effSummary.replace(/\s+/g, '').length < 12) {
    return no('terminal_impact_summary_missing: terminalImpact.summary must be a meaningful non-empty description (>= 12 non-whitespace chars).',
      'terminal_impact_summary_missing', ['terminal_impact_summary_missing']) }
  if (c.ti.terminalExchangeId && !termHop.exchangeIds.includes(c.ti.terminalExchangeId)) {
    return no(`terminalExchangeId "${c.ti.terminalExchangeId}" does not belong to terminal hop "${termHop.hopId}".`,
      'terminal_exchange_invalid', ['terminal_exchange_in_final_hop']) }
  const terminalEndpoint = (termEx ? exRoute(termEx) : (termHop.target.pathAndQuery ?? '')).trim(), termFam = normRouteFam(terminalEndpoint, termEx?.entityId)
  const embRes = verifyEmbeddedProofs(c); if (!embRes.ok) return embRes
  const termVer = embRes.terminalVerification, withVer = termVer ? { terminalVerification: termVer } : {}
  const customV = c.opt.verifyTerminalImpact?.(c.r, c.tx); if (customV && !customV.confirmed) return { ...no(customV.reason), ...withVer }
  const customOk = Boolean(customV)
  const customFam = customV ? (customV.family ?? c.ti.oracleFamily ?? (V8_ORACLE_FAMILY_SET.has(cls) ? cls as V8OracleFamily : undefined)) : undefined
  if (!contract && !customOk) { const r = `terminal_class_unmapped: "${c.r.terminalVulnClass}" is not in TERMINAL_CLASS_CONTRACT.`
    return { ...no(r, 'terminal_class_unmapped', ['mapped_terminal_vuln_class']), ...withVer } }
  const failUnproven = (reason = UNPROVEN_HINT, extra?: string[], hint = UNPROVEN_HINT) =>
    ({ ...no(reason, 'terminal_impact_unproven', extra ? [...extra, hint] : [hint]), ...withVer })
  // CWE-306 settles ONLY via a confirmed 1-hop missing-auth kernel proof (fresh distinct minted id), which then owns persisted-mutation evidence.
  const isMa = isMissingAuthenticationLabel(cls); if (isMa && !(c.r.hops.length === 1 && termVer?.confirmed
    && isMissingAuthenticationLabel(termVer.vulnClass) && typeof termVer.evidence?.mintedIdKey === 'string')) return failUnproven(MA_PROOF_REQUIRED)
  const citedSteps = c.chainExs.map(e => e.step), isMintReadback = (e: Ex): boolean => isCapabilityMintReadback(e.step, citedSteps)
  const isStubEntry = (e: Ex): boolean =>
    hasEntryBody(e) && (isStubResp(e, e.step.json ?? extractNextActionFlightData(e.step.responseHeaders, e.step.body, e.origin)) || isMintReadback(e))
  const { kt: termKnownTenants, target: tgtTenant } = c.targetFor(c.opt.personaRoleLabels)
  const isOwnTenantOnly = (e: Ex): boolean => { const ts = extractTenantMarkers(e.step.json, e.step.body, false, termKnownTenants)
    return ts.size > 0 && attackerTenants.size > 0 && [...ts].every(t => attackerTenants.has(canonicalTenantOf(t, c.alias.tenantAliases))) }
  const rbCandIds = c.rbIds.length === 0 && c.ti.proofReceipt && c.r.hops.length === 1
    ? c.ti.proofReceipt.exchangeIds.filter(id => { const e = c.exOf(id), f = e ? normRouteFam(exRoute(e)) : ''
      return Boolean(f && termFam) && (f === termFam || f.startsWith(`${termFam}/`) || termFam.startsWith(`${f}/`)) }) : c.rbIds
  const { postMutRb, rejectedZeroDelta } = evaluateStateWitnessInvariant({
    postChainReadbackIds: rbCandIds, termEx, entriesById: c.exMap, isCrossTenantCls: c.isCross, isOwnTenantOnly, hasEntryBody, isStubEntry,
    terminalIsStateRead: Boolean(termEx && (isEntryReadOperation(termEx) || stepReadsState(termEx.step))
      && !isCredentialIssuanceSegments(canonicalPathSegments(exPath(termEx)))) })
  const roleMutErr = evaluateRoleMutationProtectedEffectGuard({
    termEx, normCls: cls, contract, postRbIds: c.rbIds, preChainControlIds: c.preIds, chainExchangeIds: c.chainIds,
    entriesById: c.exMap, hasEntryBody, isStubEntry, sameActor: (a, b) => c.sameCred(a, b) || c.sameAcct(a, b),
    isAuthenticated: e => !isCredentiallessEntry(e) && Boolean(c.actorOfCap(e))
      && ((e.step.actor.auth as string | undefined) !== 'none' || isCapRef(actorOf(e))) })
  const termEdgeOf = (ch: string) => hasAsyncTermEdge(c.r, c.ves, termHop.hopId, ch), hasPollEdge = termEdgeOf('poll_convergence')
  const termProbes = termHop.exchangeIds.map(id => c.exOf(id)!).filter(e => e.step.arm === 'probe')
  const hasBoundOob = contract === 'oob' && (termEdgeOf('oob_relay') || termHop.oobEventIds.some(id => oobBoundToProbes(c.idx.oobById.get(id), termProbes)))
  const hasBoundBrowser = (contract === 'browser' && termHop.browserTraceIds.some(id => (c.idx.tracesById.get(id)?.sinks?.length ?? 0) > 0))
    || (contract === 'oob' && termEdgeOf('browser_trace'))
  const hasBody = Boolean(termEx && hasEntryBody(termEx)); const prHasStub = Boolean(c.ti.proofReceipt?.exchangeIds.some(id => {
    const e = c.exOf(id); return Boolean(e && e.step.arm !== 'control' && is2xx(e.step.status) && isStubEntry(e)) }))
  let isStub = Boolean(termEx && isStubEntry(termEx)) || prHasStub
  if (c.ti.terminalExchangeId && (!termEx || termEx.step.arm !== 'probe' || !isSuccProbe(termEx))) {
    return failUnproven(`terminalExchangeId "${c.ti.terminalExchangeId}" is not a succeeding probe exchange.`)
  }
  if (termEx && (termEx.evidenceRole === 'host_capability_op' || termEx.evidenceRole === 'host_crypto_op')) return failUnproven()
  const hasPostMutation = Boolean(postMutRb), termRawActor = termEx ? actorOf(termEx) : null
  const termAuthd = Boolean(termRawActor && !ANON_RE.test(termRawActor)); const isEconomicTerminal = contract === 'v8_economic'
    || (!customOk && contract === 'auth_or_logic' && c.famRes.ok && c.famRes.family === 'economic_conservation' && !matchesAny(AUTH_LOGIC_CLS_RES, cls))
  const isPrecondEdge = (ve: VerifiedEdgeResult): boolean => ve.evidence?.bindingMode === 'decorative'
    || (!isEconomicTerminal && ve.evidence?.bindingMode === 'state_precondition')
  const hasTermEdge = c.ves.some(e => { if (isPrecondEdge(e)) return false
    const ce = c.r.causalEdges[e.edgeIndex], ev = e.evidence
    return e.toHopId === termHop.hopId && e.verified && (e.edgeIndex < explicitEdgeCount || e.kind === 'derived_crypto_binding'
      || (e.kind === 'value_binding' && Boolean((ce as { capabilityHandle?: string } | undefined)?.capabilityHandle || e.edgeIndex < suppStart))
      || (e.edgeIndex < suppStart && ((e.kind === 'state_transition_binding' && !ev?.bindingMode)
        || (e.kind === 'async_pivot_binding' && ce?.kind === 'async_pivot_binding'
          && ((ce.channel === 'poll_convergence' && Boolean(ev?.pollRecordId)) || (ce.channel === 'async_job' && Boolean(ev?.correlationId))))))) })
  const hasExpEdge = c.ves.some(e => !isPrecondEdge(e) && e.toHopId === termHop.hopId && e.verified && e.edgeIndex < explicitEdgeCount)
  const hasTermCrypto = c.ves.some(e => e.toHopId === termHop.hopId && e.kind === 'derived_crypto_binding' && e.verified)
  const disclose = (stub: boolean, cleanDeniedCtrl = false, up = c.upExs) => evaluateBaselineDisclosureInvariant({
    termEx, attackerTenants, isStub: stub, hasBody, upstreamEntries: up, hasPostMutation,
    hasVerifiedMultiHopTermEdge: c.r.hops.length >= 2 && hasExpEdge, tenantAliases: c.alias.tenantAliases, hasCleanDeniedTerminalControl: cleanDeniedCtrl })
  let { ownTenantOnly, hasForeignTenantData: foreignData, reflectedTenantOnly, crossTenantSatisfied, readOnlyMetadataImpact } = disclose(isStub)
  const termStEdges = c.ves.filter(ve => ve.verified && ve.kind === 'state_transition_binding' && ve.toHopId === termHop.hopId)
  const ablIdsOf = (es: VerifiedEdgeResult[]) =>
    new Set(es.map(ve => ve.evidence?.ablationExchangeId).filter((id): id is string => typeof id === 'string' && id.length > 0))
  const termAblationIds = ablIdsOf(termStEdges.filter(ve => !isPrecondEdge(ve))), precondAblIds = ablIdsOf(termStEdges.filter(isPrecondEdge))
  const upMintedCaps = collectMintedCapabilities(c.nonTermExs.filter(e => isExecArm(e)))
  const termMintedCred = isDagMintedCredential(termEx, termRawActor, upMintedCaps, k => c.isLogin(k) && Boolean(c.capIdx.loginActorOf(k)?.actor))
  const ctrlCtx = { hasExplicitVerifiedTermEdge: hasExpEdge, entriesById: c.exMap, attackerTenants, tenantAliases: c.alias.tenantAliases }
  const isBoundSemDenial = (ctrl: Ex | undefined, t: Ex | undefined) => isBoundProtocolSemanticDenial(ctrl, t, {
    termAuthd, termMintedCred, hasVerifiedTermEdge: hasTermEdge, samePrincipal: Boolean(ctrl && t && c.sameCredAl(ctrl, t)) })
  const { terminalCtrl, semCtrlIds, ctrlRejectReasons } = selectTerminalControl(c, postMutRb, termFam, tgtTenant, ctrlCtx, isBoundSemDenial, {
    termRawActor, termAuthd, termMintedCred, termAblationIds, hasExpEdge, foreignData })
  const withExMap = <T>(fn: (rb: Ex, t: T, m: ReadonlyMap<string, Ex>) => boolean) => (rb: Ex, t: T) => fn(rb, t, c.exMap)
  const vsi = victimSetup ? evaluateVictimSetupIdorQualification({
    receipt: c.r, entriesById: c.exMap, verifiedEdges: c.ves, termEx, contract, isPrivEscCls: c.isPrivEsc, explicitOracleFamily: c.ti.oracleFamily,
    helpers: victimSetupHelpers, preChainControlExchangeIds: c.preIds, postChainReadbackExchangeIds: c.rbIds,
    nonTermExSet: c.nonTermSet, hasEntryBody, isStubEntry, isReadOnlyDirectory: e => isReadOnlyDirectoryOrMetadataImpact(e, false),
    isMaskedRead: isMaskedReadPayload, originsAgree, nextActionHeadersAgree, isBoundNextActionDenial: isBoundSemDenial,
    cleanExactPath, canonicalNonAuthQuery, matchesNormalizedCtrlPath,
    isPreCreation404: (ctrl, eid, reqSight) => isPreCreationNonexistenceControl(ctrl, eid, c.exMap.values(), reqSight),
    isZeroDeltaReadback: withExMap(isZeroDeltaPostMutationReadback), hasBracketingBaselineDelta: withExMap(hasBracketingBaselineDelta),
    isRefusedMutationUnattributed: withExMap(isRefusedMutationReadbackUnattributed), readbackStateFingerprint, isDynamicResourceIdSegment }) : null
  if (vsi && !vsi.qualified) return failUnproven(vsi.reason)
  const vsiOk = Boolean(vsi?.qualified), effTCtl = terminalCtrl ?? (vsiOk ? vsi?.deniedControl : undefined)
  const effPostMutRb = postMutRb ?? (vsiOk ? vsi?.postMutationReadback : undefined)
  const effPostMut = Boolean(effPostMutRb), effCleanCtrl = Boolean(effTCtl)
  const effCtrlSemantic = Boolean(effTCtl && decodeEntryRequest(effTCtl).transport !== 'next-action'
    && (semCtrlIds.has(effTCtl.exchangeId) || !isHttpDeniedOrNotFound(effTCtl.step.status)))
  const effCtrlView = effectiveCtrlEntryView(effTCtl, effCtrlSemantic), effCtrlStatus = effCtrlView?.step.status ?? null
  if (isStub && effTCtl && isHttpAuthDenied(effCtrlStatus) && termEx && !c.ti.proofReceipt
    && !isStubResp(termEx, termEx.step.json, true) && !isMintReadback(termEx)) {
    isStub = false; ({ ownTenantOnly, hasForeignTenantData: foreignData, reflectedTenantOnly, crossTenantSatisfied } = disclose(false)) }
  if (termEx && !foreignData && isCleanDeniedExactTextTerminalControl(effCtrlView, termEx)) {
    ({ ownTenantOnly, hasForeignTenantData: foreignData, reflectedTenantOnly, crossTenantSatisfied } = disclose(isStub, true)) }
  const v8Default = customOk ? null : dispatchDefaultV8Oracle(c, effTCtl, effPostMutRb, {
    terminalEndpoint, termFam, isStub, ownTenantOnly, foreignData, hasTermEdge, ctrlRejectReasons, vsiOk })
  if (v8Default && !v8Default.ok) return { ...v8Default, ...withVer }
  const okTerm = (rawFam?: V8OracleFamily | string) => { const fam = rawFam ?? customFam
    return { ...OK, ...withVer, ...(fam ? { terminalOracleFamily: fam } : {}), ...(terminalEndpoint ? { terminalEndpoint } : {}) } }
  const customEvOk = customOk && Boolean(termEx || effPostMut) && (!isStub || effPostMut), prOk = Boolean(c.ti.proofReceipt && termVer?.confirmed)
  const reqMsg = (m: string) => failUnproven(`Class "${c.r.terminalVulnClass}" requires a ${m}.`)
  if (contract === 'oob') { return (hasBoundOob || hasBoundBrowser || (hasPollEdge && Boolean(termEx && hasBody && !isStub)) || customEvOk || prOk)
      ? okTerm() : reqMsg('hop-bound OOB callback, converged poll with bound terminal evidence, or verified proofReceipt') }
  if (contract === 'browser') return (hasBoundBrowser || customEvOk || prOk) ? okTerm() : reqMsg('hop-bound browser sink trace or verified proofReceipt')
  if (contract === 'injection_or_redirect') return ((customEvOk || prOk) && !isStub) ? okTerm() : reqMsg('verified class-matched proofReceipt')
  if (!termEx) return failUnproven(`Terminal hop "${termHop.hopId}" has no succeeding terminal evidence.`)
  const stubUnproven = isStub && !isMa
  if (rejectedZeroDelta) return failUnproven(ZERO_DELTA_READBACK_REASON); if (stubUnproven && !effPostMut) return failUnproven(roleMutErr ?? undefined)
  const crossOrReplay = c.isCross || contract === 'v8_pivot' || contract === 'v8_crypto'; const shProofOk = Boolean(prOk && c.r.hops.length === 1 && !v8Default)
  const dagMintedCaps = new Set<string>(), unprovenAttCaps = new Set<string>(); for (const att of termEx.cryptoAttestations ?? []) {
    const minted = isFiniteTs(att.timestampMs) && isFiniteTs(termEx.timestampMs) && att.timestampMs <= termEx.timestampMs
      && c.r.hops.some(h => h.exchangeIds.some(id => { const e = c.exOf(id)
        return Boolean(e && e.exchangeId !== termEx.exchangeId && isExecArm(e, h.hopId === termHop.hopId) && is2xx(e.step.status)
          && isFiniteTs(e.timestampMs) && e.timestampMs <= att.timestampMs && emittedCapsOf(e).includes(att.derivedFromCapabilityId)) }))
    ;(minted ? dagMintedCaps : unprovenAttCaps).add(att.derivedFromCapabilityId) }
  for (const cap of unprovenAttCaps) dagMintedCaps.delete(cap); const forgedWhErr = evaluateKernelInvariants({ cryptoForgery: {
      normCls: cls, hopCount: c.r.hops.length, verifiedEdgeCount: c.ves.length, singleHopProofOk: shProofOk, termEx, terminalCtrl: effTCtl,
      preChainControlIds: c.preIds, entriesById: c.exMap, hasTermDerivedCrypto: hasTermCrypto,
      hostVerifiedCryptoOracle: contract === 'v8_crypto' && Boolean(v8Default?.explicit), dagMintedCaps } }).firstViolation?.reason
  if (forgedWhErr) return failUnproven(forgedWhErr); if (ownTenantOnly && !effPostMut && !vsiOk && (crossOrReplay || !effCleanCtrl)) return failUnproven()
  if (isEconomicTerminal && !customOk) { return (v8Default?.explicit && v8Default.family === 'economic_conservation')
      ? okTerm('economic_conservation') : failUnproven('economic_conservation requires verified host-derived conservation oracle input.') }
  const hasDerivedProof = contract === 'auth_or_logic' && hasTermCrypto && (effPostMut || foreignData)
  const ctrlHint = contract === 'auth_or_logic' || (!isEntryReadOperation(termEx) && !stepReadsState(termEx.step)) ? MUT_CTRL_HINT : UNPROVEN_HINT
  if (!shProofOk && !customOk && !effCleanCtrl && !hasDerivedProof) {
    const rejTxt = ctrlRejectReasons.length > 0 ? ` (${summarizeCtrlRejectReasons(ctrlRejectReasons)})` : ''
    return failUnproven(`Missing clean denied control (401/403/404) bound to terminal target for ${c.r.terminalVulnClass}${rejTxt}. ${ctrlHint}`,
      ['clean_denied_control_401_403_404'], ctrlHint) }
  if (!terminalEndpoint || !termFam) {
    return failUnproven(`Missing concrete terminal exchange or endpoint for ${c.r.terminalVulnClass}. ${UNPROVEN_HINT}`, ['terminal_exchange_with_endpoint'])
  }
  const key = (e: Ex) => JSON.stringify([normOrigin(e.origin), lc(e.step.method), cleanExactPath(exPath(e)),
    canonicalNonAuthQuery(exPath(e)).split('&').filter(q => !q.startsWith('_rsc=')).join(), readbackStateFingerprint(e.step.json, e.step.body)])
  const bac = contract === 'access_control'
  if (bac && termAuthd && [...c.exMap.values()].some(e => e !== termEx && is2xx(e.step.status) && isAnonEquivalentEntry(e) && key(e) === key(termEx))) {
    return failUnproven('public_or_anon_equivalent_2xx: a credentialless request got the same 2xx representation of the terminal target.') }
  if (bac && ui(termEx) && (effCtrlView ? !ui(effCtrlView) || !effPostMut && !disclose(isStub, !1, []).hasForeignTenantData : !effPostMut)) {
    return failUnproven('spa_html_catchall_not_authz_proof: an HTML/RSC UI-shell terminal needs a same-media denied control and foreign-tenant data.') }
  const termCapActor = c.actorOfCap(termEx)
  const guardBase = { entriesById: c.exMap, preChainControlIds: c.preIds, terminalCtrl: effCtrlView, sameCred: c.sameCred }
  const ownOrgErr = roleMutErr ?? evaluateMixedDualMutationReadbackGuard({ termEx, isCrossTenantCls: c.isCross, contract, hasPostMutation: effPostMut,
      isMixedDualActor: parsePrivProf(termCapActor, roleOf(termEx), c.alias.labelOf(termCapActor, termEx.actorRoleLabel)).isMixedDual,
      readbackCheck: {...guardBase, postRbCandidateIds: rbCandIds, attackerTenants, knownTenants: termKnownTenants, tenantAliases: c.alias.tenantAliases,
        mintedIds: c.mintedIds, ctrlCtx, hasEntryBody, isStubEntry, probeActorOf: c.actorOfCap, roleOf,
        alias: { canonKey: c.alias.canonKey, handlesOf: c.alias.handlesOf, sameAccount: c.sameAcct, labelOf: c.alias.labelOf } } })
    ?? evaluateOwnScopeTerminalGuard({...guardBase, normCls: cls, contract, isPrivEscCls: c.isPrivEsc, isCrossTenantCls: c.isCross, termEx, attackerTenants,
      personaRoleLabels: c.alias.grpLabels, ownTenantOnly, hasForeignTenantData: foreignData, reflectedTenantOnly, hasPostMutation: effPostMut,
      hasV8Oracle: Boolean(v8Default) || vsiOk, isReadOnlyDir: readOnlyMetadataImpact, hasTermDerivedCrypto: hasTermCrypto,
      hasVerifiedTermStateTransition: termStEdges.some(e => !isPrecondEdge(e)),
      hasVerifiedTermValueBinding: c.ves.some(e => e.toHopId === termHop.hopId && e.verified && e.kind === 'value_binding'),
      hopCount: c.r.hops.length, upstreamEntries: c.upExs, sameAccount: c.sameAcct, termMintedCred, statePreconditionCtrlIds: precondAblIds,
      verifiedAnonSentinelDiff: Boolean(c.r.hops.length === 1 && isSyntheticSentinelCredentiallessEntry(termEx)
        && effTCtl && isCredentiallessEntry(effTCtl) && isHttpAuthDenied(effCtrlStatus)) }) ?? evaluateKernelInvariants({
      credentialProvenance: {...guardBase, normCls: cls, oracleFamily: v8Default?.ok ? v8Default.family : c.ti.oracleFamily, oracleInput: c.rawIn,
        temporalOracleConfirmed: Boolean(v8Default?.ok && v8Default.explicit && v8Default.family === 'temporal_revocation'),
        termEx, postChainReadbackIds: c.rbIds, chainExchangeIds: c.chainIds, hasForeignTenantData: foreignData,
        foreignPersistedMutation: Boolean(effPostMutRb && tgtTenant && attackerTenants.size > 0
          && !attackerTenants.has(canonicalTenantOf(tgtTenant, c.alias.tenantAliases))),
        postMutationReadbackId: effPostMutRb?.exchangeId, termMintedCred, isStub } }).firstViolation?.reason
  if (ownOrgErr) return failUnproven(ownOrgErr)
  const soloRd = termAuthd && !termMintedCred && isEntryReadOperation(termEx), soloOwn = bac && (soloRd || !c.isPrivEsc && mintsNewId(termEx))
    && isSinglePrincipalChain([...c.chainExs.filter(e => isExecArm(e) && is2xx(e.step.status)), effCtrlView], termEx, c.sameAcct, [c.tenantOf, roleOf])
  if (!v8Default && (c.isCross || soloOwn) && !crossTenantSatisfied && !vsiOk) return failUnproven(c.isCross || !soloRd
    ? CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON : SPSF)
  if (!effPostMut && (!hasBody || stubUnproven || (ownTenantOnly && crossOrReplay && !vsiOk))) return failUnproven(); return okTerm(v8Default?.family)
}

export function verifyCompositeReceipt(rawReceipt: unknown, hostTranscript: HostSignedTranscript, options: CompositeVerifyOptions = {},
): CompositeReceiptVerification { const failFor = (r: { chainId: string; terminalVulnClass: string; replayMode: ReplayMode; hops: readonly unknown[] },
    failedStage: CompositeFailureStage, reason: string, verifiedEdges: VerifiedEdgeResult[] = [],
    terminalVerification?: ReceiptVerification, rejectedBy?: string, missingEvidence?: string[],
  ): CompositeReceiptVerification => ({ confirmed: false, chainId: r.chainId, terminalVulnClass: r.terminalVulnClass, replayMode: r.replayMode,
    modeBVerified: false, hopCount: r.hops.length, verifiedEdges, failedStage, reason,
    ...(rejectedBy ? { rejectedBy } : {}), ...(missingEvidence?.length ? { missingEvidence } : {}),...(terminalVerification ? { terminalVerification } : {}) })
  const parsed = compositeProofReceiptSchema.safeParse(rawReceipt); if (!parsed.success) {
    const issues = parsed.error.issues.slice(0, 2).map(i => `${i.path.join('.') || 'receipt'} ${i.message}`).join('; ')
    const rawHops = rawReceipt && typeof rawReceipt === 'object' && !Array.isArray(rawReceipt) && Object.hasOwn(rawReceipt, 'hops')
      && Array.isArray((rawReceipt as AnyRec).hops) ? (rawReceipt as { hops: unknown[] }).hops : []
    const lastT = (rawHops[rawHops.length - 1] as { target?: { pathAndQuery?: unknown } } | undefined)?.target?.pathAndQuery
    const rawTerm = typeof lastT === 'string' ? normRouteFam(lastT) : ''
    return failFor({ chainId: 'invalid', terminalVulnClass: 'invalid', replayMode: 'fresh_clean_replay', hops: [] },
      'schema', `Schema validation failed: ${issues}${rawTerm ? ` (terminalRoute=${rawTerm})` : ''}`.slice(0, 400))
  }
  const factLog = options.factLog ?? HostFactLog.fromTranscript(hostTranscript)
  const rawAuto = options.autoDagAugmenter ? options.autoDagAugmenter(parsed.data, factLog) : { receipt: parsed.data, inferredEdges: [], rewiredEdges: [] }
  const safeAuto = options.autoDagAugmenter ? enforceAutoDagEdgesOnly(parsed.data, rawAuto.receipt) : { ...OK, receipt: parsed.data }
  if (!safeAuto.ok) return failFor(parsed.data, 'dag_topology', safeAuto.reason)
  const autoReceipt = safeAuto.receipt, inferredEdges = rawAuto.inferredEdges, rewiredEdges = rawAuto.rewiredEdges
  const { causalReceipt, excludedControlHopIds, explicitEdgeCount } = partitionNonCausalControlHops(autoReceipt, hostTranscript, parsed.data.causalEdges.length)
  const { receipt, extraInferredEdges } = inferSupplementalHostCausalEdges(causalReceipt, hostTranscript,
    { collectDigests: (e, side) => collectEntryDigests(e, side, undefined, 'exclude'), normRouteFam, sameCredIdentity, probeActorOf, isLoginCap }, )
  const totalInferredCount = inferredEdges.length + extraInferredEdges.length
  const fail = (st: CompositeFailureStage, reason: string, ves: VerifiedEdgeResult[] = [], tv?: ReceiptVerification, rb?: string, me?: string[]) =>
    failFor(receipt, st, reason, ves, tv, rb, me)
  const dagRes = validateDagTopology(receipt); if (!dagRes.ok) return fail('dag_topology', dagRes.reason)
  const idx = indexTranscript(hostTranscript), citeErr = verifyCitations(autoReceipt, extraInferredEdges, idx, options.signingKey)
  if (citeErr) return fail('transcript_integrity', citeErr)
  const { dag } = dagRes, verifiedEdges: VerifiedEdgeResult[] = [], knownCaps = new Set<string>(), dagMintedDigests = new Set<string>()
  const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_RE), alias = buildCanonicalAliasResolver(options, idx.entriesById.values())
  const hopIds = (h: HopReceipt) => [...h.exchangeIds, ...h.oobEventIds, ...h.browserTraceIds]
  for (const hopId of dag.topoOrder) { for (const { edgeIndex, edge } of dag.incomingByHop.get(hopId) ?? []) {
      const fromHop = dag.hopsById.get(edge.fromHopId)!, toHop = dag.hopsById.get(edge.toHopId)!
      const base: EdgeBase = { edgeIndex, kind: edge.kind, fromHopId: edge.fromHopId, toHopId: edge.toHopId, fromEx: hopIds(fromHop), toEx: hopIds(toHop) }
      const res = verifyCausalEdge(
        base, edge, fromHop, toHop, idx, knownCaps, dagMintedDigests, capIdx, receipt.terminalImpact.terminalHopId, alias, options.signingKey)
      verifiedEdges.push(res); if (!res.verified) return fail('edge_binding', res.reason, verifiedEdges) }
    const hopObj = dag.hopsById.get(hopId)!
    recordHopCapabilities(hopObj, idx, knownCaps, hopId === receipt.terminalImpact.terminalHopId)
    for (const out of collectHopOutputs(hopObj, idx, dagMintedDigests)) for (const d of out.digests) dagMintedDigests.add(d) }
  const targetRes = verifyHopTargetsAgainstExchanges(receipt, idx.entriesById, idx.tracesById, idx.oobById)
  if (!targetRes.ok) return fail('transcript_integrity', targetRes.reason, verifiedEdges)
  const rc = buildReceiptCtx(receipt, dag, idx, factLog, hostTranscript, options, capIdx, alias, verifiedEdges); const provRes = verifyAttackerProvenance(rc)
  if (!provRes.ok) return fail('attacker_provenance', provRes.reason, verifiedEdges, undefined, provRes.rejectedBy)
  const replayRes = verifyReplayMode(rc); if (!replayRes.ok) return fail('replay_mode', replayRes.reason, verifiedEdges)
  const termRes = verifyTerminalImpactGate(rc, provRes, explicitEdgeCount, causalReceipt.causalEdges.length)
  if (!termRes.ok) return fail('terminal_impact', termRes.reason, verifiedEdges, termRes.terminalVerification, termRes.rejectedBy, termRes.missingEvidence)
  const diffErr = resolveDeferredDiffArms(replayRes, rc, termRes.terminalVerification); if (diffErr) return fail('replay_mode', diffErr, verifiedEdges)
  const chainErr = evaluateCompositeChainCompletenessGuard({
    hopCount: receipt.hops.length, causalEdgeCount: receipt.causalEdges.length, terminalVulnClass: receipt.terminalVulnClass,
    termEx: resolveCompositeTerminalExchange(receipt, idx.entriesById),
    postChainReadbacks: [...new Set([...rc.rbIds, ...receipt.hops[0]!.exchangeIds])].map(id => idx.entriesById.get(id)).filter(e => e?.step.arm !== 'control'),
  }); if (chainErr) { return fail('dag_topology', chainErr, verifiedEdges, termRes.terminalVerification,
      'multi_hop_chain_incomplete', ['upstream_causal_hop_or_downstream_export_hop']) }
  const terminalOrigin = deriveSignedTerminalOrigin(receipt, idx.entriesById)
  const { ok: _ok, terminalVerification, ...termFields } = termRes; const termMeta = { ...termFields, ...(terminalOrigin ? { terminalOrigin } : {}) }
  return { confirmed: true, chainId: receipt.chainId, terminalVulnClass: receipt.terminalVulnClass, replayMode: receipt.replayMode,
    modeBVerified: receipt.replayMode === 'one_shot_transcript', hopCount: receipt.hops.length, verifiedEdges,
    reason: `CompositeProofReceipt confirmed (${receipt.hops.length} hop(s), ${verifiedEdges.length} verified causal edge(s), mode=${receipt.replayMode}).`,
    ...termMeta, ...(terminalVerification ? { terminalVerification } : {}),
    evidence: { topoOrder: dag.topoOrder, roots: dag.roots, derivedCapabilities: provRes.derivedCapabilities,
      ...(totalInferredCount ? { autoInferredEdgeCount: totalInferredCount } : {}),...(rewiredEdges.length ? { rewiredEdgeCount: rewiredEdges.length } : {}),
      ...(excludedControlHopIds.length ? { excludedControlHopIds } : {}), ...termMeta } }
}

export function singleReceiptToComposite(
  rawReceipt: ProofReceipt, options?: { chainId?: string; surface?: HopSurface; replayMode?: ReplayMode; benchmarkMode?: boolean },
): CompositeProofReceipt { const receipt = proofReceiptSchema.parse(rawReceipt)
  const surface: HopSurface = options?.surface ?? (receipt.browserTraceIds.length > 0 ? 'browser'
    : receipt.oobEventIds.length > 0 ? 'webhook' : receipt.target.pathAndQuery?.includes('/graphql') ? 'graphql' : 'http')
  const digest = sha256Hex(JSON.stringify({ v: receipt.vulnClass, o: receipt.target.origin, p: receipt.target.pathAndQuery ?? '',
    ex: receipt.exchangeIds, oob: receipt.oobEventIds, tr: receipt.browserTraceIds })).slice(0, 16)
  return compositeProofReceiptSchema.parse({
    chainId: options?.chainId ?? `single:${digest}`, terminalVulnClass: receipt.vulnClass,
    hops: [{ hopId: 'hop_1', surface, target: receipt.target, exchangeIds: receipt.exchangeIds, oobEventIds: receipt.oobEventIds,
      browserTraceIds: receipt.browserTraceIds, claimedDelta: receipt.claimedDelta, proofReceipt: receipt, }], causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', claimedImpact: receipt.claimedDelta, proofReceipt: receipt,
      preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
    replayMode: options?.replayMode ?? 'fresh_clean_replay',...(options?.benchmarkMode !== undefined ? { benchmarkMode: options.benchmarkMode } : {}) })
}
