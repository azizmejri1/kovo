/** CompositeProofReceipt — unified multi-hop DAG confirmation verifier (v8): 1..8 hop causal chains over host-signed transcripts, provenance, Mode-A/B replay, and terminal-impact oracles. */
import { z } from 'zod'
import { routeFamily, stepReadsState, type RoleName } from './oracle-invariants.ts'
import { SKIP_HDR_NAMES, canonicalPathSegments, canonicalTenantOf, collectCitedReceiptExchanges, deriveHostDualTenantRawInput, deriveHostTenantAliases, evaluateExchangeTenantPrivilege, evaluateMixedDualMutationReadbackGuard, evaluateRoleMutationProtectedEffectGuard, extractEntryTenantMarkers, inferV8OracleFamilyFromInput, isCleanDeniedExactTextTerminalControl, isDynamicResourceIdSegment, isHighEntropyBindingToken, matchesBoundTerminalControl, matchesNormalizedCtrlPath, normalizeCompositeTerminalEndpoint, parsePersonaPrivilegeProfile, resolveCompositeTerminalExchange, summarizeCtrlRejectReasons } from './composite-terminal.ts'
import { enforceAutoDagEdgesOnly, evaluateCompositeChainCompletenessGuard, isCredentialIssuanceSegments } from './kernel/support/conversion-guards.ts'
import { HostFactLog } from './host-fact-log.ts'
import { extractNextActionFlightData, nextActionHeadersAgree } from './core/http/next-flight.ts'
import { CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON, canAllowCredentiallessRootWithoutAuthHop, collectMintedCapabilities, evaluateBaselineDisclosureInvariant, evaluateKernelInvariants, evaluateStateWitnessInvariant, hasBracketingBaselineDelta, isCredentiallessEntry, isDagMintedCredential, isReadOnlyDirectoryOrMetadataImpact, isRefusedMutationReadbackUnattributed, isSyntheticSentinelCredentiallessEntry, isZeroDeltaPostMutationReadback, sha256Hex, signHostRecord, verifyDerivedCryptoBindingWitness, verifyHostRecordSignature, verifyStateTransitionWitness } from './kernel/invariants/index.ts'; import { decodeEntryRequest, decodeEntryResponse, effectiveProtocolControlStatus, evaluateVictimSetupIdorQualification, findVictimSetupCandidate, isBoundProtocolSemanticDenial, isEntryReadOperation, isProtocolSucceedingEntry, isStructuredEnvelopeTransport, protocolControlArgsMatch, protocolOperationsAgree, type VictimSetupActorHelpers, type VictimSetupCandidate } from './kernel/invariants/victim-setup-idor.ts'
import { kernelOriginSchema, proofReceiptSchema, receiptIdSchema } from './proof-receipt.ts'
import { isReadbackBoundToTarget } from './kernel/invariants/crypto-forgery.ts'
import { distinctSurfaceCount, evaluateOriginParity, evaluateOwnScopeTerminalGuard, extractTenantMarkers, isCapabilityMintReadback, isJobOrHandleStub, isMaskedReadPayload, normalizeExchangeOrigin, normalizeTerminalVulnClass, originsAgree, readbackStateFingerprint, resolveCompositeTerminalContract, type V8OracleFamily } from './v8-oracle-families.ts'
export { UNIVERSAL_EVIDENCE_PRIMITIVES, resolveUniversalPrimitive, type UniversalEvidencePrimitive } from './v8-oracle-families.ts'
import { TERMINAL_CLASS_CONTRACT, buildCapOriginIndex, canonicalNonAuthQuery, cleanExactPath, collectElevatedTenants, collectHostKnownTenants, collectServerMintedEntityIds, collectUrlParamTokens, diagnoseRejectedTerminalControls, entryCarriesRequestToken, entryMatchesCorrelation, entryMatchesEntity, extractHostTargetMarkers, hasAuthorityInTenant, inferSupplementalHostCausalEdges, isHydratedStub, isPreCreationNonexistenceControl, matchesNormalizedDotSegmentPath, mergePersonaRoleLabel, normalizeV8OracleInputKeys, partitionNonCausalControlHops, resolveEntryIdentity, resolveHostTargetTenant, resolveTerminalContract, resolveV8OracleFamilyOrDiagnostic, sanitizeEmbeddedProofReceipt, type CapOriginIndex, type EconomicAutoHydrateContext, type TerminalContractKind } from './v8-oracle-hydrate.ts'
export { TERMINAL_CLASS_CONTRACT, type TerminalContractKind }
import type { ProofReceipt, ReceiptBrowserTrace, ReceiptOobEvent, ReceiptTranscript, ReceiptTranscriptEntry, ReceiptVerification } from './proof-receipt.ts'
export const HOP_SURFACES = ['http', 'graphql', 'ws', 'sse', 'browser', 'webhook', 'async_job', 'idp', 'cdn', 'storage'] as const
export type HopSurface = (typeof HOP_SURFACES)[number]
const V8_ORACLE_FAMILIES = ['dual_tenant_abac', 'temporal_revocation', 'economic_conservation', 'cryptographic_scope_replay', 'parser_cache_differential', 'cross_surface_pivot'] as const, V8_ORACLE_FAMILY_SET: ReadonlySet<string> = new Set(V8_ORACLE_FAMILIES)
export const CAUSAL_EDGE_KINDS = ['value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding'] as const
export type CausalEdgeKind = (typeof CAUSAL_EDGE_KINDS)[number]
export const REPLAY_MODES = ['fresh_clean_replay', 'one_shot_transcript'] as const
export type ReplayMode = (typeof REPLAY_MODES)[number]
const INPUT_REPLAY_MODES = ['fresh_clean_replay', 'clean_host_replay', 'one_shot_transcript'] as const
export const capabilityHandleSchema = z.string().trim().regex(/^cap:[A-Za-z0-9._:-]{1,180}$/)
export const sha256HexSchema = z.string().trim().regex(/^[0-9a-fA-F]{64}$/)
const idList = (max: number) => z.array(receiptIdSchema).max(max).default([]), edgeEnds = { fromHopId: receiptIdSchema, toHopId: receiptIdSchema }, nonEmpty = (max: number) => z.string().trim().min(1).max(max)
export const hopReceiptSchema = z.object({
  hopId: receiptIdSchema, surface: z.enum(HOP_SURFACES).default('http'),
  target: z.object({ origin: kernelOriginSchema, method: z.string().trim().regex(/^[A-Z]{1,10}$/).optional(), pathAndQuery: nonEmpty(4096).optional(), param: nonEmpty(128).optional() }),
  exchangeIds: idList(32), oobEventIds: idList(16), browserTraceIds: idList(16), claimedDelta: nonEmpty(1200),
  producedCapabilities: z.array(capabilityHandleSchema).max(16).default([]), consumedCapabilities: z.array(capabilityHandleSchema).max(16).default([]),
  entityId: nonEmpty(256).optional(), canaryToken: nonEmpty(256).optional(), proofReceipt: proofReceiptSchema.optional(),
})
export type HopReceipt = z.output<typeof hopReceiptSchema>
export const valueBindingEdgeSchema = z.object({
  kind: z.literal('value_binding'), ...edgeEnds, capabilityHandle: capabilityHandleSchema.optional(), valueDigest: sha256HexSchema.optional(),
  sourceExchangeId: receiptIdSchema.optional(), targetExchangeId: receiptIdSchema.optional(),
}).refine(e => e.capabilityHandle !== undefined || e.valueDigest !== undefined, { message: 'value_binding requires capabilityHandle and/or valueDigest' })
export const derivedCryptoBindingEdgeSchema = z.object({
  kind: z.literal('derived_crypto_binding'), ...edgeEnds, sourceCapabilityId: capabilityHandleSchema,
  derivedCapabilityId: capabilityHandleSchema.optional(), alg: nonEmpty(32).optional(),
})
export const stateTransitionBindingEdgeSchema = z.object({
  kind: z.literal('state_transition_binding'), ...edgeEnds, entityId: nonEmpty(256),
  ablationExchangeIds: z.array(receiptIdSchema).min(1).max(16), mutationKind: nonEmpty(64).optional(),
})
export const asyncPivotBindingEdgeSchema = z.object({
  kind: z.literal('async_pivot_binding'), ...edgeEnds, correlationId: nonEmpty(256),
  channel: z.enum(['poll_convergence', 'oob_relay', 'browser_trace', 'async_job']),
  oobEventId: receiptIdSchema.optional(), browserTraceId: receiptIdSchema.optional(), pollRecordId: receiptIdSchema.optional(),
})
export const causalEdgeBindingSchema = z.discriminatedUnion('kind', [valueBindingEdgeSchema, derivedCryptoBindingEdgeSchema, stateTransitionBindingEdgeSchema, asyncPivotBindingEdgeSchema])
export type CausalEdgeBinding = z.output<typeof causalEdgeBindingSchema>
export const terminalImpactSchema = z.object({
  terminalHopId: receiptIdSchema, claimedImpact: z.string().trim().max(1200).optional(), summary: z.string().trim().max(1200).optional(),
  terminalExchangeId: receiptIdSchema.optional(), proofReceipt: proofReceiptSchema.optional(),
  oracleFamily: z.enum(V8_ORACLE_FAMILIES).optional(), oracleInput: z.record(z.string(), z.unknown()).optional(),
  preChainControlExchangeIds: idList(16), postChainReadbackExchangeIds: idList(16), modeAFailureExchangeId: receiptIdSchema.optional(),
}).transform(ti => { const ci = ti.claimedImpact && ti.claimedImpact.length > 0 ? ti.claimedImpact : (ti.summary ?? ''); return { ...ti, claimedImpact: ci, ...(ti.summary === undefined && ci.length > 0 ? { summary: ci } : {}) } })
export type TerminalImpact = z.output<typeof terminalImpactSchema>
export const compositeProofReceiptSchema = z.object({
  chainId: receiptIdSchema, terminalVulnClass: nonEmpty(64), hops: z.array(hopReceiptSchema).min(1).max(8),
  causalEdges: z.array(causalEdgeBindingSchema).max(28).default([]), terminalImpact: terminalImpactSchema,
  replayMode: z.enum(INPUT_REPLAY_MODES).default('fresh_clean_replay').transform((m): ReplayMode => (m === 'clean_host_replay' ? 'fresh_clean_replay' : m)), benchmarkMode: z.boolean().optional(),
})
export type CompositeProofReceipt = z.output<typeof compositeProofReceiptSchema>
// --- Host-Signed Transcript Types (Superset of ReceiptTranscript) -----------
export interface HostCryptoAttestation { derivedFromCapabilityId: string; derivedCapabilityId?: string; alg: string; artifactDigest: string; timestampMs: number }
export interface HostTranscriptEntry extends ReceiptTranscriptEntry {
  timestampMs?: number; actorPersona?: string | null; actorRoleLabel?: string | null; actorTenant?: string | null; actorPrivilege?: RoleName | null; emittedCapabilities?: readonly string[]
  observedResponseDigests?: readonly string[]; consumedCapabilities?: readonly string[]; injectedRequestDigests?: readonly string[]
  cryptoAttestations?: readonly HostCryptoAttestation[]; entityId?: string; correlationIds?: readonly string[]
  cleanSession?: boolean; replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'; raceTransport?: 'h2-single-packet' | 'http1-fallback'; hostSignature?: string
}
export interface HostOobEvent extends ReceiptOobEvent { emittedCapabilities?: readonly string[]; observedValueDigests?: readonly string[]; correlationIds?: readonly string[]; hostSignature?: string }
export interface HostBrowserTrace extends ReceiptBrowserTrace { timestampMs?: number; actorPersona?: string | null; emittedCapabilities?: readonly string[]; observedValueDigests?: readonly string[]; correlationIds?: readonly string[]; hostSignature?: string }
export interface HostAsyncPollRecord { id: string; triggerExchangeId?: string; tTriggerMs: number; tObservedMs: number; converged: boolean; correlationIds?: readonly string[]; emittedCapabilities?: readonly string[]; observedValueDigests?: readonly string[]; entityId?: string; hostSignature?: string }
export interface HostSignedTranscript extends ReceiptTranscript { entries?: readonly HostTranscriptEntry[]; oobEvents?: readonly HostOobEvent[]; browserTraces?: readonly HostBrowserTrace[]; asyncPollRecords?: readonly HostAsyncPollRecord[] }
export type HostSignableRecord = HostTranscriptEntry | HostOobEvent | HostBrowserTrace | HostAsyncPollRecord
export interface CompositeOracleEvaluator { evaluate: (factLog: HostFactLog, pointerRef: { kind: 'v8_family'; family: V8OracleFamily; rawInput?: Record<string, unknown>; econCtx?: EconomicAutoHydrateContext } | { kind: 'single_hop'; receipt: ProofReceipt | unknown }, policyContext?: { signingKey?: string; strictHostDerivation?: boolean; derivedCredentialProvenance?: 'composite_dag' }) => { confirmed: boolean; reason: string; singleHop?: ReceiptVerification } }
export interface CompositeVerifyOptions {
  attackerPersonas?: readonly string[]; forbiddenShortcutPersonas?: readonly string[]; dualTenantAbacPersonas?: readonly string[]; benchmarkMode?: boolean; requireCleanSessionFlag?: boolean; signingKey?: string
  personaOriginAllowlists?: Readonly<Record<string, readonly string[]>> /* host-attested persona handle -> broker originAllowlist; absent handle is unrestricted */; grantSecretPrefixes?: readonly string[] /* 12-char SHA-256 prefixes of grant/persona secrets */
  v8OracleInput?: Record<string, unknown>; strictHostDerivation?: boolean; factLog?: HostFactLog; oracleEvaluator?: CompositeOracleEvaluator; personaRoleLabels?: Readonly<Record<string, string>>; accountAliases?: Readonly<Record<string, string>>; tenantAliases?: Readonly<Record<string, string>>; policyJudge?: import('./policy-judge.ts').PolicyJudgeOptions; autoDagAugmenter?: (receipt: CompositeProofReceipt, factLog: HostFactLog) => { receipt: CompositeProofReceipt; inferredEdges: readonly unknown[]; rewiredEdges: readonly unknown[] }
  verifyTerminalImpact?: (receipt: CompositeProofReceipt, transcript: HostSignedTranscript) => { confirmed: boolean; reason: string; family?: string; evidence?: Record<string, unknown> }
}
export interface VerifiedEdgeResult { edgeIndex: number; kind: CausalEdgeKind; fromHopId: string; toHopId: string; verified: boolean; reason: string; evidence?: Record<string, unknown> }
export type CompositeFailureStage = 'schema' | 'dag_topology' | 'transcript_integrity' | 'edge_binding' | 'attacker_provenance' | 'replay_mode' | 'terminal_impact'
export interface CompositeReceiptVerification {
  confirmed: boolean; chainId: string; terminalVulnClass: string; replayMode: ReplayMode; modeBVerified: boolean; hopCount: number
  verifiedEdges: VerifiedEdgeResult[]; reason: string; failedStage?: CompositeFailureStage; rejectedBy?: string | null; missingEvidence?: string[]
  terminalOracleFamily?: V8OracleFamily | string | null; terminalEndpoint?: string | null; terminalOrigin?: string | null
  terminalVerification?: ReceiptVerification; evidence?: Record<string, unknown>; verdict?: import('./policy-judge.ts').PolicyJudgeVerdict; policyJudgeDecision?: import('./policy-judge.ts').PolicyJudgeDecision; compiledPredicate?: import('./policy-judge.ts').CompiledVerifyFixPredicate
}
/** Host-stamped replay mode: schema-failed verdicts never parsed a receipt, so they are never stamped Mode A `fresh_clean_replay`. */
export const resolveTranscriptReplayMode = (v: Pick<CompositeReceiptVerification, 'replayMode' | 'failedStage'> | null | undefined): ReplayMode | undefined => (v && v.failedStage !== 'schema' && (REPLAY_MODES as readonly string[]).includes(v.replayMode) ? v.replayMode : undefined)
const CONSUMED_STATE_RE = /\b(?:already[_\s-]?(?:consumed|redeemed|used|claimed|applied|settled)|token[_\s-]?(?:consumed|used|redeemed|spent)|one[_\s-]?time|nonce[_\s-]?(?:used|replayed|consumed)|invite[_\s-]?(?:redeemed|consumed|used)|state[_\s-]?(?:consumed|exhausted|finalized))\b/i
const ABLATION_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 409, 412, 422])
const DENIED_CONTROL_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])
const SHA256_RE = /^[0-9a-f]{64}$/
const CROSS_TENANT_CLASS_RE = /^(?:dual_tenant_abac|parser_cache_differential)$|dual[_-]?tenant|cross[_-]?tenant|tenant[_-]?(?:isolation|bleed|leak|export)|abac|cache[_-]?(?:bleed|poison|deception|diff|bypass)|export[_-]?(?:bypass|leak|disclosure)|presign|cwe[-_]?(?:444|639)|(?:^|[_-])(?:idor|bola)(?:[_-]|$)/i, PRIV_ESC_CLASS_RE = /^(?:privilege_escalation|bfla|authz_escalation)$/i
const TERMINAL_IMPACT_UNPROVEN_HINT = "terminal_impact_unproven: obtaining a job/export handle, signed URL, or cache ack is an intermediate capability (seal with ctx.seal_capability), NOT terminal impact — fetch the target resource with the derived URL/handle to prove unauthorized foreign-tenant data exposure or privileged state mutation, or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"
const STATE_MUTATION_CONTROL_HINT = "terminal_control_missing: for a state-mutation / approval / auth-logic terminal, record a clean pre-mutation denied control (401/403/404, role: 'control') on the SAME terminal route with the SAME credential against an untouched entity BEFORE the enabling upstream mutation, or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
export { sha256Hex, signHostRecord, verifyHostRecordSignature } // V9-C1: host-record HMAC integrity lives in kernel/invariants/crypto-forgery.ts
const oobBoundToProbes = (oob: HostOobEvent | undefined, probes: readonly HostTranscriptEntry[]): boolean => { if (!oob?.delivered || !isFiniteTs(oob.receivedAtMs)) return false; const toks = [oob.token, oob.canaryId, ...(oob.correlationIds ?? [])].filter((t): t is string => Boolean(t && t.trim().length >= 6)); return toks.length > 0 && probes.some(p => isFiniteTs(p.timestampMs) && p.timestampMs <= oob.receivedAtMs! && toks.some(t => entryCarriesRequestToken(p, t))) }
const is2xx = (st: number | null | undefined): boolean => typeof st === 'number' && st >= 200 && st < 300
const isSucceedingProbeEntry = (e: HostTranscriptEntry): boolean => isProtocolSucceedingEntry(e)
const effectiveCtrlEntryView = (c: HostTranscriptEntry | undefined, semanticDenial: boolean): HostTranscriptEntry | undefined => { if (!c || !semanticDenial) return c; const st = effectiveProtocolControlStatus(c); return st !== null && st !== c.step.status ? { ...c, step: { ...c.step, status: st } } : c }
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
const isExecArm = (e: HostTranscriptEntry, isTerm = false): boolean => e.step.arm === 'probe' || (!isTerm && e.step.arm === 'setup')
const normOrigin = (o: string | null | undefined): string => normalizeExchangeOrigin({ origin: o }) ?? ''
const normHopPath = (p: string | null | undefined): string => { const s = (p ?? '').trim(); return !s ? '' : (cleanExactPath(s) || '/') }
const matchesHopPath = (a: string, b: string): boolean => { const da = normHopPath(a), db = normHopPath(b); return Boolean(da && db && (da === db || matchesNormalizedCtrlPath(a, b))) }
const normRouteFam = (p: string | null | undefined, eid?: string): string => normalizeCompositeTerminalEndpoint(p, eid)
const normAct = (a: string | null | undefined): string | null => (!a || ANON_ACTOR_RE.test(a.trim())) ? null : a.trim().toLowerCase()
const actorOf = (e: HostTranscriptEntry): string | null => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))
const isLoginCap = (cap: string, capIdx: CapOriginIndex): boolean => Boolean(capIdx.emitterActorOf(cap)?.isLogin)
const sessionActorOf = (e: HostTranscriptEntry, capIdx: CapOriginIndex): string | null => { const a = actorOf(e); return !a || ANON_ACTOR_RE.test(a) ? null : a.startsWith('cap:') ? (isLoginCap(a, capIdx) ? normAct(capIdx.actorOf(a)) : null) : normAct(a) }
const probeActorOf = (e: HostTranscriptEntry, capIdx: CapOriginIndex): string | null => { const a = actorOf(e); return !a || ANON_ACTOR_RE.test(a) ? null : a.startsWith('cap:') ? normAct(capIdx.actorOf(a)) : normAct(a) }
const sameCredIdentity = (a: HostTranscriptEntry, b: HostTranscriptEntry, capIdx: CapOriginIndex, al?: Readonly<Record<string, string>>): boolean => { const ta = new Set(probeTenantsOf(a, capIdx, al).map(t => t.trim().toLowerCase())), tb = new Set(probeTenantsOf(b, capIdx, al).map(t => t.trim().toLowerCase())), ar = actorOf(a), br = actorOf(b), isNamed = (r: string | null) => Boolean(r && !r.startsWith('cap:') && !ANON_ACTOR_RE.test(r)); if (ta.size > 0 && tb.size > 0 ? (ta.size !== tb.size || [...ta].some(t => !tb.has(t))) : (isNamed(ar) && isNamed(br) && ta.size !== tb.size)) return false; if (ar && br && ar === br) return true; const sa = sessionActorOf(a, capIdx), sb = sessionActorOf(b, capIdx) ?? probeActorOf(b, capIdx); return Boolean(sa && sb && sa === sb) }
const roleOf = (e: HostTranscriptEntry): string | null => resolveEntryIdentity(e).role
const probeTenantsOf = (e: HostTranscriptEntry, capIdx?: CapOriginIndex, al?: Readonly<Record<string, string>>): string[] => { const out: string[] = [], a = actorOf(e), dt = (!a || ANON_ACTOR_RE.test(a) || a.startsWith('cap:')) ? null : resolveEntryIdentity(e).tenant, push = (t: string | null) => { const c = t ? canonicalTenantOf(t.trim().toLowerCase(), al) : ''; if (c && !out.includes(c)) out.push(c) }; push(dt); if (capIdx) for (const c of [...(a?.startsWith('cap:') ? [a] : []), ...(e.consumedCapabilities ?? [])]) push(capIdx.loginTenantOf(c)); return out }
const probeTenantOf = (e: HostTranscriptEntry, capIdx?: CapOriginIndex, al?: Readonly<Record<string, string>>): string | null => probeTenantsOf(e, capIdx, al)[0] ?? null
const FORBIDDEN_ALIAS_KEY_RE = /^(?:__proto__|constructor|prototype)$/i; type CanonicalAliasResolver = { canonKey: (h: string | null | undefined) => string | null; handlesOf: (h: string | null | undefined) => string[]; hasNonTrivialAlias: (root: string) => boolean; sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry, capIdx: CapOriginIndex) => boolean; grpLabels: Record<string, string> | undefined; labelOf: (a: string | null | undefined, rl?: string | null) => string | null; ownLabelOf: (a: string | null | undefined) => string | null; tenantAliases: Readonly<Record<string, string>> | undefined }
function buildCanonicalAliasResolver(options: CompositeVerifyOptions, entries?: Iterable<HostTranscriptEntry>): CanonicalAliasResolver {
  const raw = new Map<string, string>(), flat = new Map<string, string>(), groupHandles = new Map<string, Set<string>>(), labelSets = new Map<string, Set<string>>(), ownLabels = new Map<string, string>(), clean = (h: string | null | undefined): string | null => { const n = normAct(h); return !n || n.startsWith('cap:') || FORBIDDEN_ALIAS_KEY_RE.test(n) ? null : n }; for (const [rk, rv] of Object.entries(options.accountAliases ?? {})) { const k = clean(rk), v = typeof rv === 'string' ? clean(rv) : null; if (k && v) raw.set(k, v) }; for (const k of raw.keys()) { let cur = k; const seen = new Set<string>([cur]); while (raw.has(cur)) { const nxt = raw.get(cur)!; if (nxt === cur) break; if (seen.has(nxt)) { cur = [...seen].sort()[0]!; break } seen.add(nxt); cur = nxt } flat.set(k, cur) }
  const canonKey = (h: string | null | undefined): string | null => { const n = normAct(h); return !n || FORBIDDEN_ALIAS_KEY_RE.test(n) ? null : (flat.get(n) ?? n) }, addGrp = (h: string | null | undefined) => { const n = clean(h), k = n ? (flat.get(n) ?? n) : null; if (!n || !k) return; const s = groupHandles.get(k) ?? new Set<string>([k]); s.add(n); groupHandles.set(k, s) }; for (const [k, v] of flat.entries()) { addGrp(k); addGrp(v) }; for (const h of [...Object.keys(options.personaRoleLabels ?? {}), ...(options.forbiddenShortcutPersonas ?? []), ...(options.dualTenantAbacPersonas ?? []), ...(options.attackerPersonas ?? [])]) addGrp(h); for (const [h, l] of Object.entries(options.personaRoleLabels ?? {})) { const n = clean(h), k = canonKey(h), t = l.trim(); if (n && t) ownLabels.set(n, t); if (!k || !t) continue; const s = labelSets.get(k) ?? new Set<string>(); s.add(t); labelSets.set(k, s) }
  const grpLabels: Record<string, string> | undefined = labelSets.size ? Object.create(null) as Record<string, string> : options.personaRoleLabels; if (grpLabels && labelSets.size) { for (const [k, s] of labelSets.entries()) { const joined = [...s].join('; '); grpLabels[k] = joined; for (const gh of groupHandles.get(k) ?? []) grpLabels[gh] = joined }; for (const h of [...Object.keys(options.personaRoleLabels ?? {}), ...Object.keys(options.accountAliases ?? {})]) { const k = canonKey(h); if (k && grpLabels[k] && !FORBIDDEN_ALIAS_KEY_RE.test(h)) grpLabels[h] = grpLabels[k]! } }
  const txKnown = entries ? collectHostKnownTenants(undefined, entries, e => probeTenantsOf(e)) : undefined
  return { canonKey, handlesOf: h => { const k = canonKey(h), n = normAct(h); return !k ? [] : [...new Set([k, ...(n ? [n] : []), ...(groupHandles.get(k) ?? [])])] }, hasNonTrivialAlias: root => [...flat.entries()].some(([k, v]) => k !== v && v === root), sameAccount: (a, b, capIdx) => { const ka = canonKey(probeActorOf(a, capIdx)), kb = canonKey(probeActorOf(b, capIdx)); return Boolean(ka && kb && ka === kb) }, grpLabels, labelOf: (a, rl) => mergePersonaRoleLabel(grpLabels, canonKey(a), rl), ownLabelOf: a => { const n = clean(a); return n ? (ownLabels.get(n) ?? null) : null }, tenantAliases: deriveHostTenantAliases(options.personaRoleLabels, options.tenantAliases, txKnown) }
}
const isBindingLeafToken = (raw: string): boolean => { const t = raw.trim(); return isHighEntropyBindingToken(t) || (t.length >= 5 && !/^\d+$/.test(t) && isDynamicResourceIdSegment(t)) }
function collectLeaves(v: unknown, out: Set<string>, d = 0): void {
  if (d > 5 || out.size > 256 || v == null) return
  if (typeof v === 'string') { const t = v.trim(); if (t.length > 0 && t.length <= 2048) out.add(t) }
  else if (typeof v === 'object') for (const x of Array.isArray(v) ? v : Object.values(v as Record<string, unknown>)) collectLeaves(x, out, d + 1)
}
function collectHeaderTokens(headers: Record<string, string> | null | undefined, out: Set<string>): void {
  for (const [k, raw] of Object.entries(headers ?? {})) {
    if (SKIP_HDR_NAMES.has(k.trim().toLowerCase())) continue
    const t = raw.trim(); if (!t) continue; out.add(t)
    const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t); if (m?.[1]) out.add(m[1].trim())
    if (t.includes('=')) for (const p of t.split(';')) { const eq = p.indexOf('='); if (eq > 0 && p.slice(eq + 1).trim()) out.add(p.slice(eq + 1).trim()) }
    if ((t.startsWith('/') || /^https?:\/\//i.test(t)) && (t.includes('?') || t.includes('#'))) collectUrlParamTokens(t, out)
  }
}
function collectRequestLeaves(entry: HostTranscriptEntry, leaves: Set<string>): void {
  collectLeaves(entry.step.requestJson, leaves); collectHeaderTokens(entry.step.requestHeaders, leaves)
  if (entry.step.requestJson === undefined && typeof entry.step.requestBody === 'string') { const rb = entry.step.requestBody.trim(); if (rb && /^[\[{]/.test(rb)) { try { collectLeaves(JSON.parse(rb) as unknown, leaves) } catch { /* ignore non-json */ } } }
  const pq = entry.step.pathAndQuery ?? '', q = pq.indexOf('?')
  if (pq) { leaves.add(pq); if (entry.origin) leaves.add(`${entry.origin.trim().replace(/\/+$/, '')}${pq}`) }
  for (const seg of (q >= 0 ? pq.slice(0, q) : pq).split('/')) if (seg) { leaves.add(seg); try { const d = decodeURIComponent(seg); if (d !== seg) leaves.add(d) } catch {} }
  if (q >= 0) for (const v of new URLSearchParams(pq.slice(q + 1)).values()) if (v) { leaves.add(v); const vt = v.trim(); if (/^[\[{]/.test(vt)) { try { collectLeaves(JSON.parse(vt) as unknown, leaves) } catch { /* ignore non-json query */ } } }
}
function collectEntryDigests(entry: HostTranscriptEntry, side: 'response' | 'request', allowedEchoDigests?: ReadonlySet<string>): Set<string> {
  const digests = new Set<string>(), leaves = new Set<string>()
  if (side === 'response') {
    for (const d of [...(entry.observedResponseDigests ?? []), ...(entry.step.secretMatches ?? [])]) digests.add(d.toLowerCase())
    const ownReq = new Set<string>(); collectRequestLeaves(entry, ownReq)
    collectLeaves(entry.step.json, leaves); collectHeaderTokens(entry.step.responseHeaders, leaves)
    for (const leaf of leaves) {
      if (!isBindingLeafToken(leaf)) continue
      const dig = sha256Hex(leaf)
      if (!ownReq.has(leaf) || allowedEchoDigests?.has(dig)) digests.add(dig)
    }
  } else {
    for (const d of entry.injectedRequestDigests ?? []) digests.add(d.toLowerCase())
    collectRequestLeaves(entry, leaves)
    for (const leaf of leaves) if (isBindingLeafToken(leaf)) digests.add(sha256Hex(leaf))
  }
  return digests
}
const serializeBodyText = (e: HostTranscriptEntry): string => { try { return typeof e.step.body === 'string' && e.step.body.length > 0 ? e.step.body : e.step.json !== undefined ? JSON.stringify(e.step.json) : '' } catch { return '' } }
// --- DAG Topology & Transcript Integrity ------------------------------------
interface DagTopology { hopsById: Map<string, HopReceipt>; topoOrder: string[]; roots: string[]; incomingByHop: Map<string, Array<{ edgeIndex: number; edge: CausalEdgeBinding }>> }
interface IndexedTranscript { entriesById: Map<string, HostTranscriptEntry>; oobById: Map<string, HostOobEvent>; tracesById: Map<string, HostBrowserTrace>; pollsById: Map<string, HostAsyncPollRecord>; allPolls: readonly HostAsyncPollRecord[] }
function validateDagTopology(receipt: CompositeProofReceipt): { ok: true; dag: DagTopology } | { ok: false; reason: string } {
  const hopsById = new Map<string, HopReceipt>()
  for (const hop of receipt.hops) { if (hopsById.has(hop.hopId)) return { ok: false, reason: `Duplicate hopId "${hop.hopId}".` }; hopsById.set(hop.hopId, hop) }
  if (!hopsById.has(receipt.terminalImpact.terminalHopId)) return { ok: false, reason: `terminalHopId "${receipt.terminalImpact.terminalHopId}" not in hops.` }
  if (receipt.hops.length === 1 && receipt.causalEdges.length > 0) return { ok: false, reason: 'A 1-hop receipt cannot declare causalEdges.' }
  const inDeg = new Map(receipt.hops.map(h => [h.hopId, 0])), outAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []])), revAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []]))
  const incomingByHop = new Map<string, Array<{ edgeIndex: number; edge: CausalEdgeBinding }>>(receipt.hops.map(h => [h.hopId, []])), seen = new Set<string>()
  for (let i = 0; i < receipt.causalEdges.length; i++) {
    const e = receipt.causalEdges[i]!, key = `${e.fromHopId}->${e.toHopId}:${e.kind}`
    if (!hopsById.has(e.fromHopId) || !hopsById.has(e.toHopId)) return { ok: false, reason: `Edge #${i} references unknown hop.` }
    if (e.fromHopId === e.toHopId) return { ok: false, reason: `Edge #${i} forms a self-loop on "${e.fromHopId}".` }
    if (seen.has(key)) return { ok: false, reason: `Duplicate causal edge "${key}".` }
    seen.add(key); outAdj.get(e.fromHopId)!.push(e.toHopId); revAdj.get(e.toHopId)!.push(e.fromHopId)
    inDeg.set(e.toHopId, (inDeg.get(e.toHopId) ?? 0) + 1); incomingByHop.get(e.toHopId)!.push({ edgeIndex: i, edge: e })
  }
  const roots = receipt.hops.filter(h => inDeg.get(h.hopId) === 0).map(h => h.hopId), queue = [...roots], rem = new Map(inDeg), topoOrder: string[] = []
  while (queue.length > 0) { const id = queue.shift()!; topoOrder.push(id); for (const next of outAdj.get(id) ?? []) { const d = (rem.get(next) ?? 0) - 1; rem.set(next, d); if (d === 0) queue.push(next) } }
  if (topoOrder.length !== receipt.hops.length) return { ok: false, reason: 'Causal DAG contains a cycle.' }
  const reachesTerminal = new Set([receipt.terminalImpact.terminalHopId]), rq = [receipt.terminalImpact.terminalHopId]
  while (rq.length > 0) for (const prev of revAdj.get(rq.shift()!) ?? []) if (!reachesTerminal.has(prev)) { reachesTerminal.add(prev); rq.push(prev) }
  const orphan = receipt.hops.find(h => !reachesTerminal.has(h.hopId))
  if (orphan) return { ok: false, reason: `Hop "${orphan.hopId}" does not reach terminalHopId.` }
  const seenEx = new Set<string>(), seenOob = new Set<string>(), seenTr = new Set<string>()
  for (const hop of receipt.hops) {
    for (const id of new Set(hop.exchangeIds)) { if (seenEx.has(id)) return { ok: false, reason: `Exchange "${id}" is cited by multiple hops.` }; seenEx.add(id) }
    for (const id of new Set(hop.oobEventIds)) { if (seenOob.has(id)) return { ok: false, reason: `OOB event "${id}" is cited by multiple hops.` }; seenOob.add(id) }
    for (const id of new Set(hop.browserTraceIds)) { if (seenTr.has(id)) return { ok: false, reason: `Browser trace "${id}" is cited by multiple hops.` }; seenTr.add(id) }
  }
  return { ok: true, dag: { hopsById, topoOrder, roots, incomingByHop } }
}
function indexAndVerifyCitations(receipt: CompositeProofReceipt, transcript: HostSignedTranscript, signingKey?: string): { ok: true; idx: IndexedTranscript } | { ok: false; reason: string } {
  const entriesById = new Map((transcript.entries ?? []).map(e => [e.exchangeId, e])), oobById = new Map((transcript.oobEvents ?? []).map(o => [o.id, o])), tracesById = new Map((transcript.browserTraces ?? []).map(t => [t.id, t]))
  const allPolls = transcript.asyncPollRecords ?? [], pollsById = new Map(allPolls.map(p => [p.id, p]))
  const checkAll = <T extends HostSignableRecord>(ids: readonly string[], map: Map<string, T>, label: string): string | null => {
    for (const id of ids) { const rec = map.get(id); if (!rec) return `Receipt cites ${label} "${id}" absent from host transcript.`; if (signingKey && !verifyHostRecordSignature(rec, signingKey)) return `Host signature verification failed for ${label} "${id}".` }
    return null
  }
  const checkProof = (pr: ProofReceipt | undefined, label: string): string | null => !pr ? null : checkAll(pr.exchangeIds, entriesById, `${label} exchange`) ?? checkAll(pr.oobEventIds, oobById, `${label} OOB event`) ?? checkAll(pr.browserTraceIds, tracesById, `${label} browser trace`)
  for (const h of receipt.hops) {
    const err = checkAll(h.exchangeIds, entriesById, `hop "${h.hopId}" exchange`) ?? checkAll(h.oobEventIds, oobById, `hop "${h.hopId}" OOB event`) ?? checkAll(h.browserTraceIds, tracesById, `hop "${h.hopId}" browser trace`) ?? checkProof(h.proofReceipt, `hop "${h.hopId}" proofReceipt`)
    if (err) return { ok: false, reason: err }
  }
  for (const e of receipt.causalEdges) {
    const err = e.kind === 'state_transition_binding' ? checkAll(e.ablationExchangeIds, entriesById, 'ablation exchange')
      : e.kind === 'async_pivot_binding' && e.pollRecordId ? checkAll([e.pollRecordId], pollsById, 'asyncPollRecord') : null
    if (err) return { ok: false, reason: err }
  }
  const ti = receipt.terminalImpact
  const tErr = checkAll(ti.preChainControlExchangeIds, entriesById, 'pre-chain control') ?? checkAll(ti.postChainReadbackExchangeIds, entriesById, 'post-chain readback') ?? (ti.terminalExchangeId ? checkAll([ti.terminalExchangeId], entriesById, 'terminal exchange') : null)
    ?? (ti.modeAFailureExchangeId ? checkAll([ti.modeAFailureExchangeId], entriesById, 'Mode-A failure') : null) ?? checkProof(ti.proofReceipt, 'terminal proofReceipt')
  return tErr ? { ok: false, reason: tErr } : { ok: true, idx: { entriesById, oobById, tracesById, pollsById, allPolls } }
}
export function deriveSignedTerminalOrigin(receipt: CompositeProofReceipt, entries: readonly Pick<HostTranscriptEntry, 'exchangeId' | 'origin' | 'step'>[] | ReadonlyMap<string, Pick<HostTranscriptEntry, 'exchangeId' | 'origin' | 'step'>>): string | null {
  return resolveCompositeTerminalExchange(receipt, entries)?.origin?.trim() || null
}
export function verifyHopTargetsAgainstExchanges(receipt: CompositeProofReceipt, entriesById: ReadonlyMap<string, HostTranscriptEntry>, tracesById?: ReadonlyMap<string, HostBrowserTrace>, oobById?: ReadonlyMap<string, HostOobEvent>): { ok: true } | { ok: false; reason: string } {
  const matchesEntry = (h: HopReceipt, e: HostTranscriptEntry): string | null => {
    if (e.origin && (!normOrigin(e.origin) || normOrigin(e.origin) !== normOrigin(h.target.origin))) return `origin "${h.target.origin}" disagrees with signed exchange "${e.exchangeId}" origin "${e.origin}"`
    if (h.target.method && e.step.method.toUpperCase() !== h.target.method.toUpperCase()) return `method "${h.target.method}" disagrees with signed exchange "${e.exchangeId}" method "${e.step.method}"`
    const exPaths = [e.step.pathAndQuery, e.step.route].filter((p): p is string => Boolean(p && p.trim()))
    return (h.target.pathAndQuery && exPaths.length > 0 && !exPaths.some(p => matchesHopPath(h.target.pathAndQuery!, p))) ? `route "${h.target.pathAndQuery}" disagrees with signed exchange "${e.exchangeId}" path "${exPaths[0]}"` : null
  }
  for (const h of receipt.hops) {
    const isTerm = h.hopId === receipt.terminalImpact.terminalHopId, hopOrigin = normOrigin(h.target.origin), ti = receipt.terminalImpact
    if (h.target.origin?.trim() && !hopOrigin) return { ok: false, reason: `Hop "${h.hopId}" target origin "${h.target.origin}" is unparseable.` }
    if (h.exchangeIds.length > 0) {
      const allEx = h.exchangeIds.map(id => entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e))
      const tiTermEx = isTerm && ti.terminalExchangeId && h.exchangeIds.includes(ti.terminalExchangeId) ? entriesById.get(ti.terminalExchangeId) : undefined
      const execEx = allEx.filter(e => isExecArm(e, isTerm)), cands = tiTermEx ? [tiTermEx] : (execEx.length > 0 ? execEx : allEx)
      for (const e of cands) if (e.origin?.trim() && normOrigin(e.origin) !== hopOrigin) return { ok: false, reason: `Hop "${h.hopId}" target origin "${h.target.origin}" disagrees with signed exchange "${e.exchangeId}" origin "${e.origin}".` }
      for (const c of allEx) { const isCtrl = c.step.arm === 'control' || c.replayAttempt === 'ablation_control'; const par = isCtrl ? (c.origin?.trim() && normOrigin(c.origin) !== hopOrigin ? evaluateOriginParity(c, h.target) : cands.map(e => evaluateOriginParity(c, e)).find(r => !r.ok)) : (c.origin?.trim() && normOrigin(c.origin) !== hopOrigin ? evaluateOriginParity(c, h.target) : cands.filter(e => e !== c && (e.origin?.trim() || c.origin?.trim())).map(e => evaluateOriginParity(c, e)).find(r => !r.ok)); if (par && !par.ok) return { ok: false, reason: `Hop "${h.hopId}" ${isCtrl ? 'control ' : ''}exchange "${c.exchangeId}" breaks control-vs-probe origin parity (${par.rejectedBy}): ${par.reason}` } } // D2=B: every hop-bound exchange (controls and extra terminal-hop exchanges) must share the hop target / probe origin
      if (cands.length > 0 && !cands.some(e => matchesEntry(h, e) === null)) return { ok: false, reason: `Hop "${h.hopId}" target ${matchesEntry(h, cands[0]!)}.` }
      if (isTerm && !tiTermEx) { const termEx = [...allEx].reverse().find(e => e.step.arm === 'probe' && isSucceedingProbeEntry(e)); const err = termEx ? matchesEntry(h, termEx) : null; if (err) return { ok: false, reason: `Terminal hop "${h.hopId}" target ${err}.` } }
    } else if (h.browserTraceIds.length > 0 && tracesById) {
      const trs = h.browserTraceIds.map(id => tracesById.get(id)).filter((t): t is HostBrowserTrace => Boolean(t?.origin))
      if (trs.length > 0 && !trs.some(t => normOrigin(t.origin) === hopOrigin)) return { ok: false, reason: `Hop "${h.hopId}" target origin "${h.target.origin}" disagrees with cited browser trace origin "${trs[0]!.origin}".` }
    } else if (h.oobEventIds.length > 0 && oobById) {
      const oobs = h.oobEventIds.map(id => oobById.get(id)).filter((o): o is HostOobEvent => Boolean(o?.targetOrigin))
      if (oobs.length > 0 && !oobs.some(o => normOrigin(o.targetOrigin) === hopOrigin)) return { ok: false, reason: `Hop "${h.hopId}" target origin "${h.target.origin}" disagrees with cited OOB event origin "${oobs[0]!.targetOrigin}".` }
    }
  }
  return { ok: true }
}
function recordHopCapabilities(hop: HopReceipt, idx: IndexedTranscript, target: Set<string>, isTerm = false): void {
  for (const id of hop.exchangeIds) {
    const e = idx.entriesById.get(id)!; if (!isExecArm(e, isTerm)) continue
    for (const c of e.emittedCapabilities ?? []) target.add(c)
    for (const a of e.cryptoAttestations ?? []) if (a.derivedCapabilityId) target.add(a.derivedCapabilityId)
  }
}
// --- Four Causal Edge Verifiers ---------------------------------------------
interface HopOutputEvent { sourceId: string; timestampMs: number; capabilities: Set<string>; digests: Set<string> }
type EdgeBase = { edgeIndex: number; kind: CausalEdgeKind; fromHopId: string; toHopId: string; fromEx?: readonly string[]; toEx?: readonly string[] }
const EDGE_FIX_HINTS: Record<CausalEdgeKind, string> = {
  value_binding: 'Interpolate the sealed cap:... handle into the downstream request or pass capability: { handle } so the host attests consumedCapabilities / cryptoAttestations.',
  derived_crypto_binding: 'Derive via crypto.hmacSign/crypto.jwtSign and interpolate the signature or derived cap:... handle (or pass capability: { handle }) so the host attests consumedCapabilities / cryptoAttestations.',
  state_transition_binding: 'Pass entityId on both hops and cite a clean-session denied control (replayAttempt: "ablation_control") in ablationExchangeIds.',
  async_pivot_binding: 'Pass matching correlationId on the trigger and downstream OOB/browser/async.awaitResult exchange in monotonic timestamp order.',
}
const edgeFail = ({ fromEx = [], toEx = [], ...pub }: EdgeBase, reason: string): VerifiedEdgeResult => ({ ...pub, verified: false, reason: `Edge #${pub.edgeIndex} (${pub.kind} ${pub.fromHopId}->${pub.toHopId}, from=[${fromEx.join(',') || 'none'}] to=[${toEx.join(',') || 'none'}]): ${reason} Fix: ${EDGE_FIX_HINTS[pub.kind]}` })
const edgeOk = ({ fromEx: _f, toEx: _t, ...pub }: EdgeBase, reason: string, evidence?: Record<string, unknown>): VerifiedEdgeResult => ({ ...pub, verified: true, reason, ...(evidence ? { evidence } : {}) })
function collectHopOutputs(hop: HopReceipt, idx: IndexedTranscript, allowedEchoDigests?: ReadonlySet<string>): HopOutputEvent[] {
  const out: HopOutputEvent[] = []
  for (const id of hop.exchangeIds) {
    const e = idx.entriesById.get(id)!; if (!isExecArm(e) || !isFiniteTs(e.timestampMs)) continue
    const caps = new Set<string>(e.emittedCapabilities ?? []); for (const a of e.cryptoAttestations ?? []) if (a.derivedCapabilityId) caps.add(a.derivedCapabilityId)
    out.push({ sourceId: id, timestampMs: e.timestampMs, capabilities: caps, digests: collectEntryDigests(e, 'response', allowedEchoDigests) })
  }
  for (const id of hop.oobEventIds) {
    const oob = idx.oobById.get(id)!; if (!oob.delivered || !isFiniteTs(oob.receivedAtMs)) continue
    const digests = new Set<string>((oob.observedValueDigests ?? []).map(d => d.toLowerCase())); if (oob.token) digests.add(sha256Hex(oob.token))
    out.push({ sourceId: id, timestampMs: oob.receivedAtMs, capabilities: new Set(oob.emittedCapabilities ?? []), digests })
  }
  for (const id of hop.browserTraceIds) {
    const tr = idx.tracesById.get(id)!; if (!isFiniteTs(tr.timestampMs)) continue
    out.push({ sourceId: id, timestampMs: tr.timestampMs, capabilities: new Set(tr.emittedCapabilities ?? []), digests: new Set((tr.observedValueDigests ?? []).map(d => d.toLowerCase())) })
  }
  return out
}
function matchOrderedPair(outputs: readonly HopOutputEvent[], reqs: readonly HostTranscriptEntry[], matchOut: (o: HopOutputEvent) => boolean, matchReq: (r: HostTranscriptEntry, o: HopOutputEvent) => boolean | 'out_of_order'): { ok: true; pair: { from: string; to: string; tFrom: number; tTo: number } } | { ok: false; outOfOrder: boolean; missingTs?: string } {
  let outOfOrder = false
  for (const o of outputs) if (matchOut(o)) for (const r of reqs) {
    if (o.sourceId === r.exchangeId) continue
    const hit = matchReq(r, o); if (!hit) continue
    if (!isFiniteTs(r.timestampMs)) return { ok: false, outOfOrder: false, missingTs: r.exchangeId }
    if (hit === true && o.timestampMs <= r.timestampMs) return { ok: true, pair: { from: o.sourceId, to: r.exchangeId, tFrom: o.timestampMs, tTo: r.timestampMs } }
    outOfOrder = true
  }
  return { ok: false, outOfOrder }
}
function verifyValueBinding(base: EdgeBase, edge: Extract<CausalEdgeBinding, { kind: 'value_binding' }>, fromHop: HopReceipt, toHop: HopReceipt, idx: IndexedTranscript, dagMintedDigests?: ReadonlySet<string>): VerifiedEdgeResult {
  const allOut = collectHopOutputs(fromHop, idx, dagMintedDigests), sealRec = edge.sourceExchangeId && edge.capabilityHandle ? idx.entriesById.get(edge.sourceExchangeId) : undefined
  const directOut = edge.sourceExchangeId ? allOut.filter(o => o.sourceId === edge.sourceExchangeId) : allOut
  const outputs = directOut.length > 0 ? directOut : (sealRec?.evidenceRole === 'host_capability_op' && sealRec.emittedCapabilities?.includes(edge.capabilityHandle!)) ? allOut.filter(o => o.capabilities.has(edge.capabilityHandle!)) : directOut
  const reqs = toHop.exchangeIds.filter(id => !edge.targetExchangeId || id === edge.targetExchangeId).map(id => idx.entriesById.get(id)!)
  if (outputs.length === 0) return edgeFail(base, `fromHop "${fromHop.hopId}" has no timestamped host outputs.`)
  if (reqs.length === 0) return edgeFail(base, `toHop "${toHop.hopId}" has no host exchange records.`)
  const ev: Record<string, unknown> = {}
  if (edge.capabilityHandle) {
    const cap = edge.capabilityHandle, matchCap = (r: HostTranscriptEntry, o: HopOutputEvent): boolean | 'out_of_order' => {
      if ((r.consumedCapabilities?.includes(cap) ?? false) || r.actorPersona === cap) return true
      const atts = (r.cryptoAttestations ?? []).filter(a => (a.derivedFromCapabilityId === cap || a.derivedCapabilityId === cap) && SHA256_RE.test(a.artifactDigest.toLowerCase()) && isFiniteTs(a.timestampMs))
      return atts.length === 0 ? false : atts.some(a => o.timestampMs <= a.timestampMs && (!isFiniteTs(r.timestampMs) || a.timestampMs <= r.timestampMs)) ? true : 'out_of_order'
    }, m = matchOrderedPair(outputs, reqs, o => o.capabilities.has(cap), matchCap)
    if (!m.ok) return edgeFail(base, m.missingTs ? `toHop "${m.missingTs}" missing timestampMs.` : m.outOfOrder ? `value_binding handle "${cap}" violated monotonic ordering (t_i > t_j).` : `value_binding handle "${cap}" not matched.`)
    ev.capabilityHandle = cap; ev.handlePair = m.pair
  }
  if (edge.valueDigest) {
    const dig = edge.valueDigest.toLowerCase(), m = matchOrderedPair(outputs, reqs, o => o.digests.has(dig), r => collectEntryDigests(r, 'request').has(dig))
    if (!m.ok) return edgeFail(base, m.missingTs ? `toHop "${m.missingTs}" missing timestampMs.` : m.outOfOrder ? 'value_binding digest violated monotonic ordering (t_i > t_j).' : 'value_binding sha256 digest not matched.')
    ev.valueDigest = dig; ev.digestPair = m.pair
  }
  return edgeOk(base, 'Host-signed value_binding verified with monotonic timestamps.', ev)
}
function verifyDerivedCryptoBinding(base: EdgeBase, edge: Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }>, fromHop: HopReceipt, toHop: HopReceipt, idx: IndexedTranscript): VerifiedEdgeResult {
  const w = verifyDerivedCryptoBindingWitness(edge, fromHop.hopId, toHop.hopId, collectHopOutputs(fromHop, idx).filter(o => o.capabilities.has(edge.sourceCapabilityId)), toHop.exchangeIds.map(id => idx.entriesById.get(id)!))
  return w.ok ? edgeOk(base, w.reason, w.evidence) : edgeFail(base, w.reason)
}
function verifyStateTransitionBinding(base: EdgeBase, edge: Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }>, fromHop: HopReceipt, toHop: HopReceipt, idx: IndexedTranscript, dagDerivedCaps: ReadonlySet<string>, capIdx: CapOriginIndex, termHopId: string, alias: CanonicalAliasResolver): VerifiedEdgeResult {
  const w = verifyStateTransitionWitness({ edge, fromHop, toHop, termHopId, entriesById: idx.entriesById, dagDerivedCaps, actorOf, probeTenantOf: e => probeTenantOf(e, capIdx), resolveCapActor: c => capIdx.actorOf(c), isLoginCap: c => isLoginCap(c, capIdx), sameCredIdentity: (a, b) => sameCredIdentity(a, b, capIdx), sameAccount: (a, b) => alias.sameAccount(a, b, capIdx), normRouteFam })
  return w.ok ? edgeOk(base, w.reason, w.evidence) : edgeFail(base, w.reason)
}
/** `notBeforeMs` is max(poll.tTriggerMs, verified fromHop trigger): a worker-supplied (triggerExchangeId-less) poll tTriggerMs never admits a toHop record that precedes the edge's verified trigger (R3-05 #34). */
function hasBoundToHopPollRecord(poll: HostAsyncPollRecord, toHop: HopReceipt, correlationId: string, idx: IndexedTranscript, isTermTo: boolean, notBeforeMs: number): boolean {
  const pollDigests = new Set((poll.observedValueDigests ?? []).map(d => d.toLowerCase()))
  for (const id of toHop.exchangeIds) {
    const e = idx.entriesById.get(id)
    if (!e || !isExecArm(e, isTermTo) || !is2xx(e.step.status) || !isFiniteTs(e.timestampMs) || e.timestampMs < notBeforeMs) continue
    if (entryMatchesCorrelation(e, correlationId)) return true
    if (pollDigests.size > 0 && [...collectEntryDigests(e, 'response')].some(d => pollDigests.has(d))) return true
  }
  for (const id of toHop.oobEventIds) {
    const oob = idx.oobById.get(id)
    if (oob?.delivered && isFiniteTs(oob.receivedAtMs) && oob.receivedAtMs >= notBeforeMs && (oob.token === correlationId || oob.canaryId === correlationId || oob.callbackId === correlationId || (oob.correlationIds?.includes(correlationId) ?? false))) return true
  }
  for (const id of toHop.browserTraceIds) {
    const tr = idx.tracesById.get(id)
    if (tr && isFiniteTs(tr.timestampMs) && tr.timestampMs >= notBeforeMs && ((tr.sinks?.length ?? 0) > 0 || (tr.emittedCapabilities?.length ?? 0) > 0) && (tr.correlationIds?.includes(correlationId) ?? false)) return true
  }
  return false
}
function verifyAsyncPivotBinding(base: EdgeBase, edge: Extract<CausalEdgeBinding, { kind: 'async_pivot_binding' }>, fromHop: HopReceipt, toHop: HopReceipt, idx: IndexedTranscript, signingKey?: string, isTermTo = false): VerifiedEdgeResult {
  const triggers: number[] = []
  for (const id of fromHop.exchangeIds) { const e = idx.entriesById.get(id)!; if (is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryMatchesCorrelation(e, edge.correlationId)) triggers.push(e.timestampMs) }
  for (const id of fromHop.browserTraceIds) { const tr = idx.tracesById.get(id)!; if (isFiniteTs(tr.timestampMs) && tr.correlationIds?.includes(edge.correlationId)) triggers.push(tr.timestampMs) }
  if (triggers.length === 0) return edgeFail(base, `fromHop "${fromHop.hopId}" has no trigger matching "${edge.correlationId}".`)
  const minTrigger = Math.min(...triggers)
  if (edge.channel === 'oob_relay') {
    for (const id of edge.oobEventId ? [edge.oobEventId] : toHop.oobEventIds) {
      if (!toHop.oobEventIds.includes(id)) continue
      const oob = idx.oobById.get(id), ok = oob?.delivered && isFiniteTs(oob.receivedAtMs) && (oob.token === edge.correlationId || oob.canaryId === edge.correlationId || oob.callbackId === edge.correlationId || (oob.correlationIds?.includes(edge.correlationId) ?? false))
      if (!ok || !oob) continue
      return oob.receivedAtMs < minTrigger ? edgeFail(base, `OOB event "${id}" preceded trigger (t_trigger > t_observed).`) : edgeOk(base, 'async_pivot_binding (oob_relay) verified.', { correlationId: edge.correlationId, oobEventId: id, tTrigger: minTrigger, tObserved: oob.receivedAtMs })
    }
    return edgeFail(base, `No delivered OOB event in "${toHop.hopId}" matches "${edge.correlationId}".`)
  }
  if (edge.channel === 'browser_trace') {
    for (const id of edge.browserTraceId ? [edge.browserTraceId] : toHop.browserTraceIds) {
      if (!toHop.browserTraceIds.includes(id)) continue
      const tr = idx.tracesById.get(id), hasEffect = (tr?.sinks?.length ?? 0) > 0 || (tr?.emittedCapabilities?.length ?? 0) > 0
      if (!tr || !isFiniteTs(tr.timestampMs) || !hasEffect || !tr.correlationIds?.includes(edge.correlationId)) continue
      return tr.timestampMs < minTrigger ? edgeFail(base, `Browser trace "${id}" preceded trigger (t_trigger > t_observed).`) : edgeOk(base, 'async_pivot_binding (browser_trace) verified.', { correlationId: edge.correlationId, browserTraceId: id, tTrigger: minTrigger, tObserved: tr.timestampMs })
    }
    return edgeFail(base, `No browser trace in "${toHop.hopId}" matches "${edge.correlationId}".`)
  }
  if (edge.channel === 'poll_convergence' && !edge.pollRecordId) return edgeFail(base, 'poll_convergence requires explicit pollRecordId.')
  const polls = edge.pollRecordId ? [idx.pollsById.get(edge.pollRecordId)].filter((p): p is HostAsyncPollRecord => !!p) : []
  for (const poll of polls) {
    if (!poll.converged || (signingKey && !verifyHostRecordSignature(poll, signingKey)) || (poll.entityId !== edge.correlationId && !poll.correlationIds?.includes(edge.correlationId)) || !isFiniteTs(poll.tTriggerMs) || !isFiniteTs(poll.tObservedMs)) continue
    if (poll.triggerExchangeId && !fromHop.exchangeIds.includes(poll.triggerExchangeId)) return edgeFail(base, `Async poll "${poll.id}" triggerExchangeId "${poll.triggerExchangeId}" is not in fromHop "${fromHop.hopId}".`)
    if (poll.tObservedMs < poll.tTriggerMs || poll.tObservedMs < minTrigger) return edgeFail(base, `Async poll "${poll.id}" violated monotonic ordering.`)
    if (!hasBoundToHopPollRecord(poll, toHop, edge.correlationId, idx, isTermTo, Math.max(poll.tTriggerMs, minTrigger))) return edgeFail(base, `Async poll "${poll.id}" has no correlated host record in "${toHop.hopId}".`)
    return edgeOk(base, `async_pivot_binding (${edge.channel}) verified via poll convergence.`, { correlationId: edge.correlationId, pollRecordId: poll.id, tTrigger: minTrigger, tObserved: poll.tObservedMs })
  }
  if (edge.channel === 'async_job') for (const id of toHop.exchangeIds) {
    const e = idx.entriesById.get(id)!, body = serializeBodyText(e)
    if (!isExecArm(e, isTermTo) || !is2xx(e.step.status) || !isFiniteTs(e.timestampMs) || !entryMatchesCorrelation(e, edge.correlationId)) continue
    const stub = isJobOrHandleStub(e.step.json, e.step.body, e.step.status, e.step.method, e.step.route ?? e.step.pathAndQuery)
    if (!(/^(?:POST|PUT|PATCH)$/i.test(e.step.method) && (e.step.status === 202 || stub)) && !(stepReadsState(e.step) && body.trim())) continue
    return e.timestampMs <= minTrigger ? edgeFail(base, `Async job readback "${id}" did not follow trigger.`) : edgeOk(base, 'async_pivot_binding (async_job) verified.', { correlationId: edge.correlationId, targetExchangeId: id, tTrigger: minTrigger, tObserved: e.timestampMs })
  }
  return edgeFail(base, `No converged async record in "${toHop.hopId}" matches "${edge.correlationId}".`)
}
// --- Attacker-Origin Provenance & Replay Mode Policy ------------------------
function verifyAttackerProvenance(receipt: CompositeProofReceipt, dag: DagTopology, idx: IndexedTranscript, options: CompositeVerifyOptions, capIdx: CapOriginIndex, verifiedEdges: readonly VerifiedEdgeResult[], alias: CanonicalAliasResolver): { ok: true; derivedCapabilities: string[]; attackerTenants: ReadonlySet<string>; victimSetup: VictimSetupCandidate | null; victimSetupHelpers: VictimSetupActorHelpers } | { ok: false; reason: string; rejectedBy?: string } {
  const grpSet = (l?: readonly string[]) => new Set((l ?? []).map(h => alias.canonKey(h)).filter((x): x is string => Boolean(x))), inSet = (s: ReadonlySet<string>, a: string | null | undefined): boolean => { const k = alias.canonKey(a); return Boolean(k && s.has(k)) }, allowedSet = options.attackerPersonas?.length ? grpSet(options.attackerPersonas) : null, forbiddenSet = grpSet(options.forbiddenShortcutPersonas), dualAbacSet = grpSet(options.dualTenantAbacPersonas) // R4-H-6: sibling session handles of ONE host-attested account share every restriction list, label, handle-privilege and membership; acctSpan requires a verified causal admin-tenant prime
  const ti = receipt.terminalImpact, normCls = normalizeTerminalVulnClass(receipt.terminalVulnClass), rawOracleIn = ti.oracleInput ?? options.v8OracleInput, famRes = resolveV8OracleFamilyOrDiagnostic(ti.oracleFamily, normCls, rawOracleIn, inferV8OracleFamilyFromInput), inferredFam = famRes.ok && famRes.inferred ? famRes.family : null, isDualAbac = ti.oracleFamily === 'dual_tenant_abac' || normCls === 'dual_tenant_abac' || inferredFam === 'dual_tenant_abac', allowDualCrossTenant = isDualAbac || (CROSS_TENANT_CLASS_RE.test(normCls) && !/(?:^|_)(?:bola|idor)(?:_|$)/i.test(normCls))
  const structuredMembershipsByActor = new Map<string, Array<{ role: string; tenant: string }>>(); for (const e of idx.entriesById.values()) { const ea = actorOf(e); if (!ea || ea.startsWith('cap:') || ANON_ACTOR_RE.test(ea)) continue; const er = (e.actorPrivilege ?? e.step.actor.role ?? '').trim().toLowerCase(), et = canonicalTenantOf((e.actorTenant ?? e.step.actor.tenant ?? '').trim().toLowerCase(), alias.tenantAliases), k = alias.canonKey(ea); if (k && er && et) { const list = structuredMembershipsByActor.get(k) ?? []; if (!list.some(x => x.role === er && x.tenant === et)) list.push({ role: er, tenant: et }); structuredMembershipsByActor.set(k, list) } }
  const labelFor = (a: string | null, rl?: string | null): string | null => { const k = alias.canonKey(a), base = alias.labelOf(a, rl), pairs = k ? structuredMembershipsByActor.get(k) : undefined; if (!pairs?.length) return base; const existing = base ? parsePersonaPrivilegeProfile(a, null, base).allTenants : new Set<string>(), extra = pairs.filter(p => !existing.has(p.tenant)).map(p => `${p.role}@${p.tenant}`); return extra.length === 0 ? base : (base ? `${base}; ${extra.join(', ')}` : extra.join(', ')) }, profOf = (a: string | null, r: string | null, rl?: string | null) => { const eff = labelFor(a, rl), p = parsePersonaPrivilegeProfile(a, r, eff); return (p.alwaysForbidden || !a || !alias.handlesOf(a).some(h => h !== a && parsePersonaPrivilegeProfile(h, r, eff).alwaysForbidden)) ? p : { ...p, alwaysForbidden: true, isMixedDual: false } }
  const dualThirdTenantGap = (a: string | null): boolean => { if (!a || !inSet(dualAbacSet, a) || termTargetTenant === null) return false; const eff = labelFor(a, null), prof = profOf(a, null, null), res = hasAuthorityInTenant({ actor: a, role: null, roleLabel: eff }, termTargetTenant); return prof.isMixedDual && !prof.allTenants.has(termTargetTenant) && !authIn(a, null, null, termTargetTenant) && res.scope === 'non_admin_in_target_tenant' && res.role === 'none' }, allowDualFor = (a: string | null): boolean => allowDualCrossTenant || dualThirdTenantGap(a) || hostDualBleed(a), dualAbacExempt = (a: string | null): boolean => Boolean(a && inSet(dualAbacSet, a) && allowDualFor(a)) // W4-P3: a multi-tenant persona with NO membership/authority at all in the concretely host-resolved (third) target tenant is not a shortcut persona under any access-control class label; member/viewer tenants keep class gating and an unresolvable target stays fail-closed
  const causalAdminPrimeIds = (a: string | null): Set<string> => { // R4-H-5/R4-H-6: mixed dual account whose OWN verified upstream 2xx exec-arm exchange outside terminalHopId explicitly resolved to one of its admin tenants precedes and causally reaches terminalHopId over strong non-precondition edges
    if (!a || receipt.hops.length < 2 || termTargetTenant === null) return new Set(); const prof = profOf(a, null, null), targetK = alias.canonKey(a); if (!targetK || !prof.isMixedDual || prof.adminTenants.size === 0 || prof.adminTenants.has(termTargetTenant)) return new Set(); const anc = new Set([ti.terminalHopId]), srcIds = new Set<string>(); for (let grew = true; grew;) { grew = false; for (const ve of verifiedEdges) { if (!ve.verified || !anc.has(ve.toHopId)) continue; const ev = ve.evidence as { bindingMode?: string; handlePair?: { from?: string }; sourceId?: string; fromExchangeId?: string; correlationId?: string; tObserved?: number } | undefined, srcs = ve.kind === 'value_binding' ? (ev?.handlePair?.from ? [ev.handlePair.from] : []) : ve.kind === 'derived_crypto_binding' ? (ev?.sourceId ? [ev.sourceId] : []) : ve.kind === 'state_transition_binding' ? (ev?.bindingMode !== 'state_precondition' && ev?.fromExchangeId ? [ev.fromExchangeId] : []) : ve.kind === 'async_pivot_binding' && ev?.correlationId ? (dag.hopsById.get(ve.fromHopId)?.exchangeIds ?? []).filter(id => { const ex = idx.entriesById.get(id); return Boolean(ex && is2xx(ex.step.status) && isFiniteTs(ex.timestampMs) && (!isFiniteTs(ev.tObserved) || ex.timestampMs <= ev.tObserved) && entryMatchesCorrelation(ex, ev.correlationId!)) }) : []; if (srcs.length === 0) continue; for (const s of srcs) srcIds.add(s); if (!anc.has(ve.fromHopId)) { anc.add(ve.fromHopId); grew = true } } }; return new Set([...srcIds].filter(id => { const ex = idx.entriesById.get(id); if (!ex || termHopExSet.has(id) || ex.step.arm === 'control' || !isExecArm(ex) || !is2xx(ex.step.status) || alias.canonKey(probeActorOf(ex, capIdx)) !== targetK || !isFiniteTs(ex.timestampMs) || (isFiniteTs(termExForDual?.timestampMs) && ex.timestampMs > termExForDual!.timestampMs!)) return false; const t = resolveHostTargetTenant([[ex]], markersOf); return t !== null && prof.adminTenants.has(t) })) }, hasCausalAdminPrime = (a: string | null): boolean => causalAdminPrimeIds(a).size > 0, acctHopsPinned = (a: string | null): boolean => { const k = alias.canonKey(a), prof = profOf(a, null, null), primes = causalAdminPrimeIds(a); return Boolean(k) && primes.size > 0 && receipt.hops.every(h => h.exchangeIds.every(id => { const ex = idx.entriesById.get(id); if (!ex || ex.step.arm === 'control' || ex.replayAttempt === 'ablation_control' || alias.canonKey(probeActorOf(ex, capIdx)) !== k) return true; if (!is2xx(ex.step.status)) return false; const t = resolveHostTargetTenant([[ex]], markersOf); return t !== null && (t === termTargetTenant || (!termHopExSet.has(id) && prof.adminTenants.has(t) && primes.has(id))) })) } /* R4-H-6 #3: every 2xx exec-arm chain exchange of the account resolves to termTargetTenant or is a non-terminal verified causal admin prime (no 0-marker, non-2xx, or third-tenant detours) */, escSubjectLowPriv = (a: string | null): boolean => { const rawA = termExForDual ? actorOf(termExForDual) : null, effA = termExForDual ? probeActorOf(termExForDual, capIdx) : null; if (!termExForDual || !effA || alias.canonKey(effA) !== alias.canonKey(a)) return false; const id = resolveEntryIdentity(termExForDual), t = id.tenant?.trim().toLowerCase(), em = rawA?.startsWith('cap:') ? capIdx.emitterActorOf(rawA) : null; if (!id.role || !t || canonicalTenantOf(t, alias.tenantAliases) !== termTargetTenant || hasAuthorityInTenant({ actor: null, role: id.role, roleLabel: null }, termTargetTenant).authorized || (em && (em.role === 'admin' || em.role === 'owner'))) return false; const ownLbl = alias.ownLabelOf(effA); if (ownLbl) { const head = ownLbl.replace(/\[[^\]]*\]/g, ' ').trim(), parenT = /\(\s*([^()\s]+)\s*\)/.exec(head)?.[1]?.trim().toLowerCase(); if (/^(?:owner|admin|superadmin|root)\b/i.test(head) || (parenT && canonicalTenantOf(parenT, alias.tenantAliases) !== termTargetTenant)) return false } return true } /* escalation / aliased-session classes: terminal subject must be the account's own host-attested non-admin session bound to termTargetTenant */, hostDualBleed = (a: string | null): boolean => Boolean(a && inSet(dualAbacSet, a) && termTargetTenant !== null && !authIn(a, null, null, termTargetTenant) && !/(?:^|_)(?:bola|idor|bfla|stale|temporal_revocation)(?:_|$)/i.test(normCls) && (!(PRIV_ESC_CLASS_RE.test(normCls) || alias.hasNonTrivialAlias(alias.canonKey(a) ?? '')) || escSubjectLowPriv(a)) && acctHopsPinned(a))
  const rootSet = new Set(dag.roots), dagCaps = new Set<string>(), probeTenants = new Set<string>(), probeAccts = new Set<string>(), boundTraces = new Set<string>(), boundOobs = new Set<string>(), forbiddenTraceCaps = new Set<string>(), privMutatorTenants = new Set<string>(), addPrivTenants = (a: string | null, r: string | null, rl?: string | null) => { const eff = labelFor(a, rl); for (const t of [...profOf(a, r, rl).adminTenants, ...collectElevatedTenants(eff)]) privMutatorTenants.add(t) }
  let publicRootHop: string | null = null, sawAuthAttacker = false, sawSyntheticSentinelRoot = false, rootActor: string | null = null, actorContErr: { ok: false; rejectedBy: string; reason: string } | null = null; const tokenDigestExIds = new Set(verifiedEdges.flatMap(ve => { const ev = ve.verified && ve.kind === 'value_binding' ? (ve.evidence as { valueDigest?: string; digestPair?: { to?: string } } | undefined) : undefined, toId = ev?.digestPair?.to, dig = ev?.valueDigest?.toLowerCase(), pq = toId ? (idx.entriesById.get(toId)?.step.pathAndQuery ?? '') : '', q = pq.indexOf('?'); if (!toId || !dig || q < 0) return []; return [...new URLSearchParams(pq.slice(q + 1).split('#', 1)[0] ?? '').entries()].some(([k, v]) => /^(?:token|access_?token|share_?token|invite_?token|auth_?token|ticket|grant|invite|code|key|api_?key|secret|sig|signature)$/i.test(k) && v.trim().length >= 8 && (sha256Hex(v.trim()) === dig || sha256Hex(pq) === dig)) ? [toId] : [] })) // F9 actor continuity: single starting pre-seeded attacker persona; switches require per-exchange DAG-derived capability, crypto attestation, or auth-token digest carrier
  const termHop = dag.hopsById.get(ti.terminalHopId)!, termHopExSet = new Set(termHop.exchangeIds), termExForDual = ti.terminalExchangeId ? idx.entriesById.get(ti.terminalExchangeId) : [...termHop.exchangeIds].reverse().map(id => idx.entriesById.get(id)!).find(e => e.step.arm === 'probe' && isSucceedingProbeEntry(e)), knownTenants = collectHostKnownTenants(alias.grpLabels, idx.entriesById.values(), e => probeTenantsOf(e, capIdx, alias.tenantAliases)), mintedIds = collectServerMintedEntityIds(receipt.hops.flatMap(h => h.exchangeIds).map(id => idx.entriesById.get(id)!).filter(Boolean)), markersOf = (e: HostTranscriptEntry) => extractHostTargetMarkers(e, knownTenants, x => extractEntryTenantMarkers(x, knownTenants), mintedIds, alias.tenantAliases), rbTier = ti.postChainReadbackExchangeIds.map(id => idx.entriesById.get(id)), termTargetTenant = resolveHostTargetTenant([[termExForDual], rbTier], markersOf), authIn = (a: string | null, r: string | null, rl: string | null | undefined, t: string | null): boolean => { const eff = labelFor(a, rl); return hasAuthorityInTenant({ actor: a, role: r, roleLabel: eff }, t).authorized || Boolean(a && alias.handlesOf(a).some(h => h !== a && hasAuthorityInTenant({ actor: h, role: r, roleLabel: eff }, t).authorized)) }
  const isBlockedByList = (a: string | null): boolean => Boolean(a !== null && ((inSet(forbiddenSet, a) && !dualAbacExempt(a)) || (allowedSet && !inSet(allowedSet, a) && !dualAbacExempt(a)))), isForbiddenStatic = (a: string | null, r: string | null, rl?: string | null) => isBlockedByList(a) || authIn(a, r, rl, termTargetTenant)
  const isForbiddenOnEntry = (a: string | null, r: string | null, rl: string | null | undefined, e: HostTranscriptEntry, isTermHop: boolean): boolean => {
    if (isBlockedByList(a)) return true
    const prof = profOf(a, r, rl); if (prof.alwaysForbidden || (isTermHop && authIn(a, r, rl, e === termExForDual ? termTargetTenant : resolveHostTargetTenant([[e]], markersOf)))) return true; if (!prof.isMixedDual) return false // W4-P3: terminal-hop authority in the host-resolved (or unresolvable) target tenant is never cross-tenant impact; R4-H-5: each secondary terminal-hop exchange strictly resolves its OWN markers (marker-less/multi-tenant -> null fail-closed)
    const allowPrime = Boolean(allowDualFor(a) && termExForDual && !evaluateExchangeTenantPrivilege(termExForDual, prof, capIdx, { isTermHop: true, isDualTenantAbac: true, allowDualAbacPrimeHop: false, mintedEntityIds: mintedIds, tenantAliases: alias.tenantAliases }).forbidden && !authIn(a, r, rl, termTargetTenant))
    return evaluateExchangeTenantPrivilege(e, prof, capIdx, { isTermHop, isDualTenantAbac: allowDualFor(a), allowDualAbacPrimeHop: allowPrime, mintedEntityIds: mintedIds, tenantAliases: alias.tenantAliases }).forbidden
  }
  const isAllowed = (a: string | null, r: string | null, rl?: string | null, targetTenant: string | null = termTargetTenant) => !(a !== null && inSet(forbiddenSet, a) && !dualAbacExempt(a)) && (allowedSet ? a !== null && (inSet(allowedSet, a) || dualAbacExempt(a)) : !authIn(a, r, rl, targetTenant))
  const victimSetupHelpers: VictimSetupActorHelpers = { canonKey: alias.canonKey, sameAccount: (a, b) => alias.sameAccount(a, b, capIdx), sameCredIdentity: (a, b) => sameCredIdentity(a, b, capIdx, alias.tenantAliases), tenantOf: e => probeTenantOf(e, capIdx, alias.tenantAliases), isLoginCap: c => isLoginCap(c, capIdx), isAllowedAttacker: a => !allowedSet || inSet(allowedSet, a), isForbiddenShortcut: a => inSet(forbiddenSet, a), isElevatedActor: (a, r, rl) => { const eff = labelFor(a, rl), p = profOf(a, r, rl); return p.alwaysForbidden || p.isMixedDual || p.adminTenants.size > 0 || hasAuthorityInTenant({ actor: a, role: r, roleLabel: eff }, null).authorized || alias.handlesOf(a).some(h => h !== a && hasAuthorityInTenant({ actor: h, role: r, roleLabel: eff }, null).authorized) }, roleOf, isSucceedingEntry: isSucceedingProbeEntry, isCredentialless: isCredentiallessEntry, collectEntryDigests, sha256Hex }
  const victimSetup = findVictimSetupCandidate({ receipt, entriesById: idx.entriesById, verifiedEdges, termEx: termExForDual, contract: resolveCompositeTerminalContract(normCls, termHop.oobEventIds.length > 0 || verifiedEdges.some(e => e.toHopId === termHop.hopId && e.kind === 'async_pivot_binding' && e.verified && (receipt.causalEdges[e.edgeIndex] as { channel?: string } | undefined)?.channel === 'oob_relay')), isPrivEscCls: PRIV_ESC_CLASS_RE.test(normCls), explicitOracleFamily: ti.oracleFamily, helpers: victimSetupHelpers })
  for (const ve of verifiedEdges) if (ve.verified && ve.kind === 'async_pivot_binding') { const ev = ve.evidence as { browserTraceId?: string; oobEventId?: string } | undefined; if (ev?.browserTraceId) boundTraces.add(`${ve.toHopId}:${ev.browserTraceId}`); if (ev?.oobEventId) boundOobs.add(`${ve.toHopId}:${ev.oobEventId}`) }
  for (const tr of idx.tracesById.values()) if (tr.actorPersona && isForbiddenStatic(tr.actorPersona, null, null)) for (const c of tr.emittedCapabilities ?? []) forbiddenTraceCaps.add(c)
  const checkEntry = (e: HostTranscriptEntry, label: string, isTermHop: boolean): { err: string } | { err: null; effActor: string | null; effRole: string | null; effRl: string | null; fromDag: boolean } => {
    const a = actorOf(e), r = roleOf(e), rl = e.actorRoleLabel ?? null, isCap = Boolean(a?.startsWith('cap:')), fromDag = Boolean(isCap && dagCaps.has(a!))
    for (const bp of [e.wireCredentialProvenance?.personaHandle, ...(isCap ? [e.step.actor.handle] : [])]) if (bp && !bp.startsWith('cap:') && !ANON_ACTOR_RE.test(bp) && isForbiddenOnEntry(bp, r, rl, e, isTermHop)) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): base persona "${bp}" is forbidden.` }
    if (!isCap) { if (isForbiddenOnEntry(a, r, rl, e, isTermHop)) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): pre-seeded persona "${a ?? r}" is forbidden.` } }
    else {
      if (forbiddenTraceCaps.has(a!)) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): capability "${a}" originated from forbidden browser trace.` }
      const em = capIdx.emitterActorOf(a!), effCapLabel = rl ?? (em?.role === r ? labelFor(em?.actor ?? null, em?.roleLabel) : null)
      if (hasAuthorityInTenant({ actor: null, role: r, roleLabel: effCapLabel }, termTargetTenant).authorized && (!allowedSet || !(em?.actor && inSet(allowedSet, em.actor) && em.role === r && em.roleLabel === rl))) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): privileged role "${rl ?? r}" on capability "${a}" is forbidden.` }
      if (!em && !fromDag) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): capability "${a}" has unknown origin.` }
      if (em && isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, isTermHop)) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): capability "${a}" originated from forbidden persona "${em.actor ?? em.role}".` }
    }
    for (const c of [...(isCap ? [a!] : []), ...(e.consumedCapabilities ?? []), ...(e.cryptoAttestations ?? []).map(x => x.derivedFromCapabilityId)]) {
      if (forbiddenTraceCaps.has(c) && !dagCaps.has(c)) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): capability "${c}" originated from forbidden browser trace.` }
      const em = capIdx.emitterActorOf(c)
      if (em && !(victimSetup && victimSetup.boundCap === c && em.exchangeId === victimSetup.setupEx.exchangeId && !isLoginCap(c, capIdx) && !/(?:token|secret|key|auth|session|jwt|bearer|cookie|cred|pass|login|sign)/i.test(c))) { if (isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, isTermHop)) return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): capability "${c}" originated from forbidden persona "${em.actor ?? em.role}".` }; addPrivTenants(em.actor, em.role, em.roleLabel) }
      if (!dagCaps.has(c) && em && !em.isLogin && !em.actor && !em.role && !em.roleLabel && em.arm !== 'probe') return { err: `Attacker-origin violation on ${label} ("${e.exchangeId}"): capability "${c}" has unattributed non-probe origin.` }
    }
    const em = isCap ? capIdx.emitterActorOf(a!) : null
    return { err: null, effActor: isCap ? (em?.actor ?? null) : a, effRole: em?.role ?? r, effRl: em?.roleLabel ?? rl, fromDag }
  }
  for (const hopId of dag.topoOrder) {
    const hop = dag.hopsById.get(hopId)!, isRoot = rootSet.has(hopId), isTermHop = hopId === ti.terminalHopId, isVictimSetupHop = Boolean(victimSetup && hopId === victimSetup.setupHopId)
    const nonControls = hop.exchangeIds.map(id => idx.entriesById.get(id)!).filter(e => e.step.arm !== 'control'), probes = nonControls.filter(e => isExecArm(e, isTermHop))
    if (isRoot && probes.length === 0) return { ok: false, reason: `Root hop "${hopId}" requires an attacker-origin HTTP probe exchange.` }
    for (const e of nonControls) {
      if (isVictimSetupHop) { for (const c of [...(e.consumedCapabilities ?? []), ...(e.cryptoAttestations ?? []).map(x => x.derivedFromCapabilityId)]) { if (forbiddenTraceCaps.has(c) && !dagCaps.has(c)) return { ok: false, reason: `Attacker-origin violation on "${hopId}" ("${e.exchangeId}"): capability "${c}" originated from forbidden browser trace.` }; const em = capIdx.emitterActorOf(c); if (em && isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, false)) return { ok: false, reason: `Attacker-origin violation on "${hopId}" ("${e.exchangeId}"): capability "${c}" originated from forbidden persona "${em.actor ?? em.role}".` } } continue }
      const res = checkEntry(e, `"${hopId}"`, isTermHop); if (res.err !== null) return { ok: false, reason: res.err }
      const usesDag = res.fromDag || (e.consumedCapabilities ?? []).some(c => dagCaps.has(c)) || (e.cryptoAttestations ?? []).some(x => dagCaps.has(x.derivedFromCapabilityId))
      if (!isExecArm(e, isTermHop)) continue
      const isSynthSentinelRoot = isRoot && !normAct(res.effActor) && isSyntheticSentinelCredentiallessEntry(e)
      if (isRoot && allowedSet && !isAllowed(res.effActor, res.effRole, res.effRl)) { if (!isCredentiallessEntry(e) && !(receipt.hops.length === 1 && isSynthSentinelRoot)) return { ok: false, reason: `Root hop "${hopId}" ("${e.exchangeId}") must start from an allowed attackerPersona.` }; publicRootHop ??= hopId }
      if (isSynthSentinelRoot) { if (receipt.hops.length !== 1) return { ok: false, reason: `Root hop "${hopId}" ("${e.exchangeId}") synthetic sentinel probe is only permitted on a 1-hop bound differential proof.` }; publicRootHop ??= hopId; sawSyntheticSentinelRoot = true }
      if (!isRoot && !(res.effActor !== null && isAllowed(res.effActor, res.effRole, res.effRl)) && !usesDag) return { ok: false, reason: `Hop "${hopId}" ("${e.exchangeId}") lacks attacker persona or DAG-derived capability.` }
      if (res.effActor !== null && isAllowed(res.effActor, res.effRole, res.effRl)) sawAuthAttacker = true
      const effA = alias.canonKey(res.effActor); if (effA && rootActor && effA !== rootActor && !usesDag && !tokenDigestExIds.has(e.exchangeId)) actorContErr ??= { ok: false, rejectedBy: 'actor_continuity', reason: `Hop "${hopId}" ("${e.exchangeId}") switches to pre-seeded persona "${res.effActor}" outside starting actor "${rootActor}" without a per-exchange DAG-derived capability or crypto attestation [actor_continuity].` }; if (effA && !rootActor) rootActor = effA
      if (!isTermHop) addPrivTenants(res.effActor, res.effRole, res.effRl) // structural (tenant, owner/admin) standings of upstream attacker-arm actors
      const ea = actorOf(e), pts = probeTenantsOf(e, capIdx, alias.tenantAliases); for (const pt of pts) probeTenants.add(pt); if (pts.length && ea && !ea.startsWith('cap:') && !ANON_ACTOR_RE.test(ea) && resolveEntryIdentity(e).tenant) probeAccts.add(alias.canonKey(ea) ?? ''); for (const c of [...(ea?.startsWith('cap:') ? [ea] : []), ...(e.consumedCapabilities ?? [])]) if (capIdx.loginTenantOf(c)) probeAccts.add(alias.canonKey(capIdx.actorOf(c)) ?? '') // each probe tenant is attributed to the canonical account that holds it
    }
    const verifiedAuxCaps: string[] = []
    for (const trId of hop.browserTraceIds) {
      const tr = idx.tracesById.get(trId)!, isBound = !isRoot && boundTraces.has(`${hopId}:${trId}`)
      if (!isBound && tr.actorPersona) { if (isForbiddenStatic(tr.actorPersona, null, null)) return { ok: false, reason: `Attacker-origin violation in "${hopId}" (browser trace "${trId}"): persona "${tr.actorPersona}" is forbidden.` }; addPrivTenants(tr.actorPersona, null, null) }
      if (isRoot && (tr.emittedCapabilities?.length ?? 0) > 0 && (!tr.actorPersona || !isAllowed(tr.actorPersona, null, null))) return { ok: false, reason: `Attacker-origin violation in root hop "${hopId}" (browser trace "${trId}"): unverified browser trace cannot emit capabilities.` }
      if (isBound || (!isRoot && (!tr.actorPersona || !isForbiddenStatic(tr.actorPersona, null, null))) || (isRoot && Boolean(tr.actorPersona && isAllowed(tr.actorPersona, null, null)))) for (const c of tr.emittedCapabilities ?? []) verifiedAuxCaps.push(c)
    }
    for (const oobId of hop.oobEventIds) { const oob = idx.oobById.get(oobId)!; if ((!isRoot && boundOobs.has(`${hopId}:${oobId}`)) || oobBoundToProbes(oob, probes)) for (const c of oob.emittedCapabilities ?? []) verifiedAuxCaps.push(c) }
    recordHopCapabilities(hop, idx, dagCaps, isTermHop)
    for (const c of verifiedAuxCaps) dagCaps.add(c)
  }
  const { extraProvenanceTargets } = collectCitedReceiptExchanges(ti.oracleInput ? { ...receipt, terminalImpact: { ...ti, oracleInput: normalizeV8OracleInputKeys(ti.oracleInput) } } : receipt, options.v8OracleInput ? normalizeV8OracleInputKeys(options.v8OracleInput) : undefined, idx.entriesById)
  for (const t of extraProvenanceTargets) { const e = idx.entriesById.get(t.exchangeId); if (!e || (!t.forceCheck && e.step.arm === 'control')) continue; const res = checkEntry(e, t.label, false); if (res.err !== null) return { ok: false, reason: res.err }; if (e.exchangeId !== termExForDual?.exchangeId) addPrivTenants(res.effActor, res.effRole, res.effRl) }
  if (publicRootHop && (!sawAuthAttacker || sawSyntheticSentinelRoot) && !canAllowCredentiallessRootWithoutAuthHop({
    receipt, execEntries: receipt.hops.flatMap(h => h.exchangeIds.map(id => idx.entriesById.get(id)!).filter(e => Boolean(e && isExecArm(e, h.hopId === ti.terminalHopId)))),
    termHopExchangeIds: termHop.exchangeIds, termEx: termExForDual,
    termContract: resolveCompositeTerminalContract(normCls, termHop.oobEventIds.length > 0 || verifiedEdges.some(e => e.toHopId === termHop.hopId && e.kind === 'async_pivot_binding' && e.verified && (receipt.causalEdges[e.edgeIndex] as { channel?: string } | undefined)?.channel === 'oob_relay')),
    isCrossTenantCls: CROSS_TENANT_CLASS_RE.test(normCls), entriesById: idx.entriesById, options,
  })) return { ok: false, reason: `Root hop "${publicRootHop}" must start from an allowed attackerPersona (a credential-less public root requires a downstream authenticated attacker-arm hop).` }
  // A tenant whose own owner/admin drove an upstream attacker-arm hop authorized that hop: its data surfacing downstream is never cross-tenant impact.
  const victimHit = [termExForDual, ...ti.postChainReadbackExchangeIds.map(id => idx.entriesById.get(id))].flatMap(e => e ? [...extractHostTargetMarkers(e, privMutatorTenants, x => extractEntryTenantMarkers(x, privMutatorTenants), undefined, alias.tenantAliases)] : []).find(t => privMutatorTenants.has(t))
  if (victimHit) return { ok: false, rejectedBy: 'privileged_victim_tenant_actor', reason: `privileged_victim_tenant_actor: terminal evidence belongs to tenant "${victimHit}", where an upstream attacker-arm actor holds owner/admin standing; a tenant's own privileged actor authorizing the enabling hop is not cross-tenant impact.` }
  const rootProf = rootActor ? profOf(rootActor, null, null) : null, admPT = rootProf ? new Set([...probeTenants].filter(t => rootProf.adminTenants.has(t))) : new Set<string>(), acctSpan = probeTenants.size > 1 && probeAccts.size === 1 && rootActor !== null && probeAccts.has(rootActor) && alias.hasNonTrivialAlias(rootActor) && dualAbacExempt(rootActor) && admPT.size >= 1 && hasCausalAdminPrime(rootActor) && [...probeTenants].every(t => rootProf!.allTenants.has(t)); if (probeTenants.size > 1 && !acctSpan) return { ok: false, reason: `Cross-tenant probe-arm persona mismatch: pre-seeded probe hops mixed distinct tenants (${[...probeTenants].sort().join(', ')}). All pre-seeded probe-arm hops must belong to a single starting tenant (or anonymous/DAG-minted credentials); use target-tenant personas only on control or readback arms.` }
  if (actorContErr) return actorContErr; return { ok: true, derivedCapabilities: [...dagCaps], attackerTenants: acctSpan ? admPT : probeTenants, victimSetup, victimSetupHelpers } // acctSpan: verified causal admin-tenant prime scopes attackerTenants to admPT (never stripping non-admin tenants without one)
}
function verifyReplayMode(receipt: CompositeProofReceipt, dag: DagTopology, idx: IndexedTranscript, options: CompositeVerifyOptions): { ok: true } | { ok: false; reason: string } {
  if (receipt.replayMode === 'fresh_clean_replay' || (receipt.replayMode as string) === 'clean_host_replay') {
    let earliestDagMutTs = Infinity
    for (const hop of receipt.hops) for (const id of hop.exchangeIds) { const e = idx.entriesById.get(id)!; if (isExecArm(e, hop.hopId === receipt.terminalImpact.terminalHopId) && !isEntryReadOperation(e) && !stepReadsState(e.step) && isFiniteTs(e.timestampMs) && e.timestampMs < earliestDagMutTs) earliestDagMutTs = e.timestampMs }
    for (const hop of receipt.hops) for (const id of hop.exchangeIds) {
      const e = idx.entriesById.get(id)!; if (!isExecArm(e, hop.hopId === receipt.terminalImpact.terminalHopId)) continue
      const afterMut = isFiniteTs(e.timestampMs) && e.timestampMs > earliestDagMutTs
      if (e.cleanSession === false && !afterMut) return { ok: false, reason: `Clean host replay rejected exchange "${id}" marked cleanSession=false.` }
      if (options.requireCleanSessionFlag && e.cleanSession !== true && !afterMut) return { ok: false, reason: `Clean host replay requires cleanSession=true on "${id}".` }
    }
    return { ok: true }
  }
  if (receipt.benchmarkMode === true || options.benchmarkMode === true) return { ok: false, reason: 'Mode B (one_shot_transcript) is forbidden in benchmarkMode.' }
  const ti = receipt.terminalImpact; if (!ti.modeAFailureExchangeId) return { ok: false, reason: 'Mode B requires terminalImpact.modeAFailureExchangeId.' }
  const failEx = idx.entriesById.get(ti.modeAFailureExchangeId)!, st = failEx.step.status
  if (failEx.replayAttempt !== 'mode_a' && failEx.cleanSession !== true) return { ok: false, reason: 'modeAFailureExchangeId was not a clean-session Mode-A replay.' }
  if (!(st === 409 || st === 410 || ((st === 400 || st === 422) && CONSUMED_STATE_RE.test(serializeBodyText(failEx))))) return { ok: false, reason: `Mode B rejected: Mode-A returned HTTP ${st ?? 'null'} (requires 409/410/consumed-token).` }
  if (ti.preChainControlExchangeIds.length === 0) return { ok: false, reason: 'Mode B requires a pre-chain denied control on the terminal target.' }
  if (ti.postChainReadbackExchangeIds.length === 0) return { ok: false, reason: 'Mode B requires a post-chain readback proving persisted impact.' }
  const termHop = dag.hopsById.get(ti.terminalHopId)!, termProbes = termHop.exchangeIds.map(id => idx.entriesById.get(id)!).filter(e => e.step.arm === 'probe'), probeTs = termProbes.filter(e => isFiniteTs(e.timestampMs)).map(e => e.timestampMs!)
  const refTs = probeTs.length > 0 ? Math.min(...probeTs) : null, termFam = routeFamily(termHop.target.pathAndQuery ?? ''), preSet = new Set(ti.preChainControlExchangeIds)
  const hasPre = ti.preChainControlExchangeIds.some(id => {
    const e = idx.entriesById.get(id)!
    const eReq = decodeEntryRequest(e), eRes = decodeEntryResponse(e, eReq), effSt = effectiveProtocolControlStatus(e, eRes)
    if (e.step.arm !== 'control' || (effSt !== 401 && effSt !== 403) || !isFiniteTs(e.timestampMs) || (refTs !== null && e.timestampMs > refTs)) return false
    if (Boolean(e.origin?.trim() && (!normOrigin(e.origin) || normOrigin(e.origin) !== normOrigin(termHop.target.origin))) || (termProbes.length > 0 && !termProbes.every(p => originsAgree(e, p) && protocolOperationsAgree(eReq, decodeEntryRequest(p), e, p)))) return false
    const cf = termFam && (e.step.route || e.step.pathAndQuery) ? routeFamily(e.step.route ?? e.step.pathAndQuery ?? '') : ''
    return !cf || cf === termFam || Boolean(termHop.entityId && entryMatchesEntity(e, termHop.entityId))
  })
  if (!hasPre) return { ok: false, reason: 'Mode B requires a pre-chain 401/403 control on the terminal target.' }
  const modeBAnchor = termProbes[0] ?? idx.entriesById.get(ti.terminalExchangeId ?? termHop.exchangeIds[0] ?? '')
  const hasRead = ti.postChainReadbackExchangeIds.some(id => {
    const e = preSet.has(id) ? undefined : idx.entriesById.get(id)
    if (!e || !isSucceedingProbeEntry(e) || !isFiniteTs(e.timestampMs) || (refTs !== null && e.timestampMs < refTs)) return false
    if (!(isEntryReadOperation(e) || stepReadsState(e.step) || e.step.arm === 'control' || e.step.evidenceRole === 'post_chain_readback')) return false
    if (e.step.json === undefined && !(typeof e.step.body === 'string' && e.step.body.trim().length > 0)) return false
    if (isJobOrHandleStub(e.step.json, e.step.body, e.step.status, e.step.method, e.step.route ?? e.step.pathAndQuery)) return false
    return Boolean(modeBAnchor && isReadbackBoundToTarget(e, modeBAnchor))
  })
  return hasRead ? { ok: true } : { ok: false, reason: 'Mode B requires a post-chain 2xx readback proving persisted impact.' }
}
// --- Public Verifier & Single-Hop Bridge ------------------------------------
type DefaultV8Ctx = { termEndpoint: string; termFam: string; hasOob: boolean; hasBrowser: boolean; hasBody: boolean; isStub: boolean; ownTenantOnly: boolean; hasForeignTenantData: boolean; hasVerifiedTermEdge: boolean; asyncHopIds: ReadonlySet<string>; upstreamEntries: readonly HostTranscriptEntry[]; capIdx: CapOriginIndex; ctrlRejectReasons: readonly string[]; victimSetupIdorOk?: boolean }
class DefaultCompositeOracleBinding { #active: CompositeOracleEvaluator | null = null; bind(ev: CompositeOracleEvaluator | null): void { this.#active = ev }; get(): CompositeOracleEvaluator | null { return this.#active } }
const defaultOracleBinding: Readonly<DefaultCompositeOracleBinding> = Object.freeze(new DefaultCompositeOracleBinding())
export function registerDefaultCompositeOracleEvaluator(evaluator: CompositeOracleEvaluator | null): void { defaultOracleBinding.bind(evaluator) }
export class UnregisteredOracleEvaluatorError extends Error { constructor(message = 'CompositeProofReceipt verification failed closed: no TerminalOracleRegistry evaluator is registered (unsanitized fallback evaluator removed in R3-16).') { super(message); this.name = 'UnregisteredOracleEvaluatorError' } }
const resolveOracleEvaluator = (options: CompositeVerifyOptions): CompositeOracleEvaluator => { const evaluator = options.oracleEvaluator ?? defaultOracleBinding.get(); if (!evaluator) throw new UnregisteredOracleEvaluatorError(); return evaluator }
function dispatchDefaultV8Oracle(
  receipt: CompositeProofReceipt, dag: DagTopology, idx: IndexedTranscript, factLog: HostFactLog, termEx: HostTranscriptEntry | undefined, options: CompositeVerifyOptions,
  terminalCtrl: HostTranscriptEntry | undefined, postMutRb: HostTranscriptEntry | undefined, ctx: DefaultV8Ctx, alias: CanonicalAliasResolver,
): { ok: true; family: V8OracleFamily; explicit: boolean } | { ok: false; reason: string; rejectedBy: string; missingEvidence: string[] } | null {
  const ti = receipt.terminalImpact, normCls = normalizeTerminalVulnClass(receipt.terminalVulnClass), explicitInput = ti.oracleInput ?? options.v8OracleInput
  const famRes = resolveV8OracleFamilyOrDiagnostic(ti.oracleFamily, normCls, explicitInput, inferV8OracleFamilyFromInput); if (!famRes.ok) return famRes
  const family = famRes.family, inferredFam = famRes.inferred ? famRes.family : null; if (!family) return null
  const policy = { signingKey: options.signingKey, strictHostDerivation: true }, evalOracle = resolveOracleEvaluator(options)
  const rejectFam = (reason: string, missingEvidence: string[], rejectedBy = `v8_oracle_${family}`) => ({ ok: false as const, reason, rejectedBy, missingEvidence })
  if (ti.oracleFamily && !ti.oracleInput && family !== 'dual_tenant_abac' && family !== 'cross_surface_pivot') return rejectFam(`v8_oracle_failed (${family}): missing_v8_oracle_input — terminalImpact.oracleFamily requires terminalImpact.oracleInput.`, ['terminalImpact.oracleInput'])
  if (family === 'cross_surface_pivot') {
    if (receipt.hops.length < 2) return rejectFam('v8_oracle_failed (cross_surface_pivot): invalid_hop_count — requires >= 2 hops across distinct surfaces.', ['cross_surface_pivot_requires_2_plus_hops'])
    if (!terminalCtrl || !termEx) return rejectFam(`v8_oracle_failed (${family}): missing_pivot_control_or_terminal_record`, ['pre_chain_control_denied', TERMINAL_IMPACT_UNPROVEN_HINT])
    // causal_dag: cross-surface is `surfaces.size >= 2`; worker-declared labels must ALSO be host-evidenced (bound trace/OOB, verified async pivot, GraphQL endpoint, or distinct signed origin).
    if (distinctSurfaceCount(receipt.hops.map(h => h.surface)) < 2) return rejectFam('v8_oracle_failed (cross_surface_pivot): single_surface_not_cross_surface_pivot', ['single_surface_not_cross_surface_pivot'])
    const hostSurfaceOf = (h: HopReceipt): string => { const exs = h.exchangeIds.map(id => idx.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)); return h.browserTraceIds.some(id => idx.tracesById.has(id)) ? 'browser' : h.oobEventIds.some(id => idx.oobById.has(id)) ? 'webhook' : ctx.asyncHopIds.has(h.hopId) ? 'async_job' : exs.some(e => /\/graphql(?:[/?#]|$)/i.test(e.step.pathAndQuery ?? e.step.route ?? '')) ? 'graphql' : `http@${normOrigin(exs.map(e => e.origin).find((o): o is string => typeof o === 'string' && o.length > 0) ?? h.target.origin ?? '')}` }
    if (distinctSurfaceCount(receipt.hops.map(hostSurfaceOf)) < 2) return rejectFam('v8_oracle_failed (cross_surface_pivot): single_host_surface_not_cross_surface_pivot — hop.surface labels lack host-evidenced distinct surfaces.', ['host_evidenced_distinct_surfaces'])
    if (!postMutRb && (ctx.isStub || ctx.ownTenantOnly)) return rejectFam(TERMINAL_IMPACT_UNPROVEN_HINT, [TERMINAL_IMPACT_UNPROVEN_HINT], 'terminal_impact_unproven')
    return ctx.hasVerifiedTermEdge ? { ok: true, family: 'cross_surface_pivot', explicit: false } : rejectFam('v8_oracle_failed (cross_surface_pivot): missing_verified_causal_edge', ['verified_causal_edge'])
  }
  if (family === 'dual_tenant_abac' && receipt.hops.length < 2) return rejectFam('v8_oracle_failed (dual_tenant_abac): multi_hop_causal_chain_required', ['upstream_causal_hop_or_oracle_input'])
  if (family === 'dual_tenant_abac' && !terminalCtrl) {
    const received = ti.preChainControlExchangeIds.slice(0, 3).map(id => { const c = idx.entriesById.get(id); return c ? `${c.step.method} ${normRouteFam(c.step.route ?? c.step.pathAndQuery, c.entityId) || '/'} (${c.step.status ?? 'null'})` : `${id}(missing)` }).join(', ') || 'none'
    const rej = ctx.ctrlRejectReasons.length > 0 ? `, ${summarizeCtrlRejectReasons(ctx.ctrlRejectReasons)}` : ''
    return rejectFam(`v8_oracle_failed (dual_tenant_abac): missing_denied_control_on_terminal_route (expected=${termEx?.step.method ?? 'ANY'} ${ctx.termFam || ctx.termEndpoint || 'unknown'}, received=[${received}]${rej})`, ['clean_denied_control_401_403_404'])
  }
  const mapFail = (reason: string) => (reason === 'terminal_impact_unproven_intermediate_stub' || reason === 'bled_access_own_tenant_only') ? rejectFam(TERMINAL_IMPACT_UNPROVEN_HINT, [TERMINAL_IMPACT_UNPROVEN_HINT], 'terminal_impact_unproven') : rejectFam(`v8_oracle_failed (${family}): ${reason}`, [reason])
  const econCtx = { preChainControlExchangeIds: ti.preChainControlExchangeIds, termHopExchangeIds: dag.hopsById.get(ti.terminalHopId)!.exchangeIds, postChainReadbackExchangeIds: ti.postChainReadbackExchangeIds, verifiedPostMutationReadbackId: postMutRb?.exchangeId ?? null, citedExchangeIds: receipt.hops.flatMap(h => h.exchangeIds), ...(alias.grpLabels ? { personaRoleLabels: alias.grpLabels } : {}) }
  const freeFormDualFallback = family === 'dual_tenant_abac' && !ti.oracleFamily && !options.v8OracleInput && !inferredFam && Boolean(explicitInput && typeof explicitInput.mode !== 'string')
  if (family === 'dual_tenant_abac' && !postMutRb) {
    if (ctx.isStub || isReadOnlyDirectoryOrMetadataImpact(termEx)) return mapFail('terminal_impact_unproven_intermediate_stub')
    if (ctx.ownTenantOnly && !ctx.victimSetupIdorOk) return mapFail('bled_access_own_tenant_only')
  }
  const effInput = (explicitInput && !freeFormDualFallback) ? explicitInput : (family === 'dual_tenant_abac' && !explicitInput ? deriveHostDualTenantRawInput({ entriesById: idx.entriesById, personaRoleLabels: alias.grpLabels }, econCtx) : null)
  if (effInput) { const res = evalOracle.evaluate(factLog, { kind: 'v8_family', family, rawInput: effInput, econCtx }, policy); return res.confirmed ? { ok: true, family, explicit: true } : mapFail(res.reason) }
  if (ctx.isStub && !postMutRb) return mapFail('terminal_impact_unproven_intermediate_stub')
  if (ctx.ownTenantOnly && !postMutRb && family !== 'temporal_revocation' && !ctx.victimSetupIdorOk) return mapFail('bled_access_own_tenant_only')
  const ctrlAct = terminalCtrl ? actorOf(terminalCtrl) : null, ctrlLbl = alias.labelOf(ctrlAct, terminalCtrl?.actorRoleLabel)
  const ctrlMatchesTerm = Boolean(terminalCtrl && termEx && (sameCredIdentity(terminalCtrl, termEx, ctx.capIdx) || (!actorOf(termEx) && [...(termEx.consumedCapabilities ?? []), ...(termEx.cryptoAttestations ?? []).map(a => a.derivedFromCapabilityId)].some(c => { const ca = normAct(ctx.capIdx.actorOf(c)), sa = sessionActorOf(terminalCtrl, ctx.capIdx); return Boolean(ca && sa && ca === sa) })))), ctrlValid401 = Boolean(terminalCtrl && ctrlAct && ctx.upstreamEntries.some(e => sameCredIdentity(terminalCtrl, e, ctx.capIdx)))
  const ctrlDualOk = !ti.oracleFamily || parsePersonaPrivilegeProfile(ctrlAct, terminalCtrl ? roleOf(terminalCtrl) : null, ctrlLbl).isMixedDual
  const effCtrlSt = terminalCtrl ? effectiveProtocolControlStatus(terminalCtrl) : null
  const multiHopDualDag = family === 'dual_tenant_abac' && ctrlDualOk && ctrlMatchesTerm && receipt.hops.length >= 2 && ctx.hasVerifiedTermEdge && Boolean(terminalCtrl && ctrlAct && !ANON_ACTOR_RE.test(ctrlAct) && (effCtrlSt === 403 || effCtrlSt === 404 || (effCtrlSt === 401 && ctrlValid401))) && (ctx.hasForeignTenantData || Boolean(postMutRb))
  if (multiHopDualDag || (family === 'dual_tenant_abac' && ctx.victimSetupIdorOk)) return { ok: true, family, explicit: false }
  const miss = family === 'economic_conservation' ? 'missing_economic_oracle_input' : 'missing_v8_oracle_input'
  return rejectFam(`v8_oracle_failed (${family}): ${miss} — provide terminalImpact.oracleInput.`, [miss, 'terminalImpact.oracleInput'])
}
function verifyTerminalImpactGate(
  receipt: CompositeProofReceipt, dag: DagTopology, idx: IndexedTranscript, factLog: HostFactLog, verifiedEdges: VerifiedEdgeResult[],
  hostTranscript: HostSignedTranscript, attackerTenants: ReadonlySet<string>, explicitEdgeCount: number, suppStart: number, capIdx: CapOriginIndex, options: CompositeVerifyOptions, alias: CanonicalAliasResolver, victimSetup: VictimSetupCandidate | null, victimSetupHelpers: VictimSetupActorHelpers,
): { ok: true; terminalVerification?: ReceiptVerification; terminalOracleFamily?: V8OracleFamily | string; terminalEndpoint?: string } | { ok: false; reason: string; rejectedBy?: string; missingEvidence?: string[]; terminalVerification?: ReceiptVerification } {
  const ti = receipt.terminalImpact, effSummary = ti.summary !== undefined ? ti.summary : ti.claimedImpact
  if (effSummary.replace(/\s+/g, '').length < 12) return { ok: false, reason: 'terminal_impact_summary_missing: terminalImpact.summary must be a meaningful non-empty description (>= 12 non-whitespace chars).', rejectedBy: 'terminal_impact_summary_missing', missingEvidence: ['terminal_impact_summary_missing'] }
  const termHop = dag.hopsById.get(ti.terminalHopId)!
  if (ti.terminalExchangeId && !termHop.exchangeIds.includes(ti.terminalExchangeId)) return { ok: false, reason: `terminalExchangeId "${ti.terminalExchangeId}" does not belong to terminal hop "${termHop.hopId}".`, rejectedBy: 'terminal_exchange_invalid', missingEvidence: ['terminal_exchange_in_final_hop'] }
  const termEx = ti.terminalExchangeId ? idx.entriesById.get(ti.terminalExchangeId)! : [...termHop.exchangeIds].reverse().map(id => idx.entriesById.get(id)!).find(e => e.step.arm === 'probe' && isSucceedingProbeEntry(e))
  const termEndpoint = (termEx?.step.route ?? termEx?.step.pathAndQuery ?? termHop.target.pathAndQuery ?? '').trim(), termFam = normRouteFam(termEndpoint, termEx?.entityId), normCls = normalizeTerminalVulnClass(receipt.terminalVulnClass), contract = resolveCompositeTerminalContract(normCls, termHop.oobEventIds.length > 0 || verifiedEdges.some(e => e.toHopId === termHop.hopId && e.kind === 'async_pivot_binding' && e.verified && (receipt.causalEdges[e.edgeIndex] as { channel?: string } | undefined)?.channel === 'oob_relay'))
  const evalEmbeddedProof = (pr: ProofReceipt, hop: HopReceipt, label: string) => {
    const hopEx = new Set(hop.exchangeIds), hopOob = new Set(hop.oobEventIds), hopTr = new Set(hop.browserTraceIds)
    if (pr.exchangeIds.some(id => !hopEx.has(id)) || pr.oobEventIds.some(id => !hopOob.has(id)) || pr.browserTraceIds.some(id => !hopTr.has(id))) return { ok: false as const, reason: `${label} cites exchange/OOB/trace ID outside hop "${hop.hopId}".`, rejectedBy: 'embedded_receipt_unbound' }
    const clean = sanitizeEmbeddedProofReceipt(pr), shRes = resolveOracleEvaluator(options).evaluate(factLog, { kind: 'single_hop', receipt: clean }, { signingKey: options.signingKey, strictHostDerivation: true, ...(receipt.hops.length >= 2 ? { derivedCredentialProvenance: 'composite_dag' as const } : {}) })
    const ver = shRes.singleHop ?? { confirmed: shRes.confirmed, vulnClass: clean.vulnClass, rule: 'none' as const, reason: shRes.reason, observed: clean.claimedDelta, expected: 'host-custody verified terminal receipt' }
    return ver.confirmed ? { ok: true as const, ver } : { ok: false as const, reason: ver.reason, rejectedBy: 'embedded_receipt_rejected', ver }
  }
  let terminalVerification: ReceiptVerification | undefined
  for (const h of receipt.hops) {
    if (!h.proofReceipt || (h.hopId === termHop.hopId && ti.proofReceipt && h.proofReceipt === ti.proofReceipt)) continue
    const hr = evalEmbeddedProof(h.proofReceipt, h, `hop "${h.hopId}" proofReceipt`)
    if (!hr.ok) return { ok: false, reason: hr.reason, rejectedBy: hr.rejectedBy, ...(hr.ver ? { terminalVerification: hr.ver } : {}) }
  }
  if (ti.proofReceipt) {
    const prContract = resolveTerminalContract(ti.proofReceipt.vulnClass)
    if (!contract || !prContract || prContract !== contract) return { ok: false, reason: `terminal_proof_class_mismatch: proofReceipt.vulnClass "${ti.proofReceipt.vulnClass}" is incompatible with terminalVulnClass "${receipt.terminalVulnClass}".`, rejectedBy: 'terminal_proof_class_mismatch' }
    const tr = evalEmbeddedProof(ti.proofReceipt, termHop, 'terminalImpact.proofReceipt'); terminalVerification = tr.ver
    if (!tr.ok) return { ok: false, reason: tr.reason, rejectedBy: tr.rejectedBy, ...(terminalVerification ? { terminalVerification } : {}) }
  }
  // A5: a custom terminal oracle is ADDITIVE (veto, or stands in for contract/v8/denied-control) and never bypasses the built-in evidence/stub/own-scope/cross-tenant guards.
  const customV = options.verifyTerminalImpact?.(receipt, hostTranscript); if (customV && !customV.confirmed) return { ok: false, reason: customV.reason, terminalVerification }
  const customOracleOk = Boolean(customV), customOracleFamily = customV ? (customV.family ?? ti.oracleFamily ?? (V8_ORACLE_FAMILY_SET.has(normCls) ? normCls as V8OracleFamily : undefined)) : undefined
  if (!contract && !customOracleOk) return { ok: false, reason: `terminal_class_unmapped: "${receipt.terminalVulnClass}" is not in TERMINAL_CLASS_CONTRACT.`, rejectedBy: 'terminal_class_unmapped', missingEvidence: ['mapped_terminal_vuln_class'], ...(terminalVerification ? { terminalVerification } : {}) }
  const failUnproven = (reason = TERMINAL_IMPACT_UNPROVEN_HINT, extra?: string[], hint = TERMINAL_IMPACT_UNPROVEN_HINT) => ({ ok: false as const, reason, rejectedBy: 'terminal_impact_unproven', missingEvidence: extra ? [...extra, hint] : [hint], ...(terminalVerification ? { terminalVerification } : {}) })
  const hasEntryBody = (e: HostTranscriptEntry): boolean => e.step.json !== undefined || (typeof e.step.body === 'string' && e.step.body.trim().length > 0)
  const citedSteps = receipt.hops.flatMap(h => h.exchangeIds).map(id => idx.entriesById.get(id)?.step), isMintReadback = (e: HostTranscriptEntry): boolean => isCapabilityMintReadback(e.step, citedSteps) // a read re-exposing only a cited capability/grant mint's own record is never terminal impact
  const isStubEntry = (e: HostTranscriptEntry): boolean => hasEntryBody(e) && (isJobOrHandleStub(e.step.json ?? extractNextActionFlightData(e.step.responseHeaders, e.step.body, e.origin), e.step.body, e.step.status, e.step.method, e.step.route ?? e.step.pathAndQuery) || isMintReadback(e))
  const isCrossTenantCls = CROSS_TENANT_CLASS_RE.test(normCls), termKnownTenants = collectHostKnownTenants(options.personaRoleLabels, idx.entriesById.values(), e => probeTenantsOf(e, capIdx, alias.tenantAliases)), isOwnTenantOnly = (e: HostTranscriptEntry): boolean => { const ts = extractTenantMarkers(e.step.json, e.step.body, false, termKnownTenants); return ts.size > 0 && attackerTenants.size > 0 && [...ts].every(t => attackerTenants.has(canonicalTenantOf(t, alias.tenantAliases))) }
  const postRbCandidateIds = ti.postChainReadbackExchangeIds.length === 0 && ti.proofReceipt && receipt.hops.length === 1 ? ti.proofReceipt.exchangeIds.filter(id => { const f = normRouteFam(idx.entriesById.get(id)?.step.route ?? idx.entriesById.get(id)?.step.pathAndQuery); return Boolean(f && termFam) && (f === termFam || f.startsWith(`${termFam}/`) || termFam.startsWith(`${f}/`)) }) : ti.postChainReadbackExchangeIds // C1: 1-hop readbacks = embedded receipt's own reads on the terminal resource tree
  const { postMutRb, rejectedZeroDelta } = evaluateStateWitnessInvariant({ postChainReadbackIds: postRbCandidateIds, termEx, entriesById: idx.entriesById, isCrossTenantCls, isOwnTenantOnly, hasEntryBody, isStubEntry, terminalIsStateRead: Boolean(termEx && (isEntryReadOperation(termEx) || stepReadsState(termEx.step)) && !isCredentialIssuanceSegments(canonicalPathSegments(termEx.step.pathAndQuery ?? termEx.step.route))) }), roleMutErr = evaluateRoleMutationProtectedEffectGuard({ termEx, normCls, contract, postRbIds: ti.postChainReadbackExchangeIds, preChainControlIds: ti.preChainControlExchangeIds, chainExchangeIds: receipt.hops.flatMap(h => h.exchangeIds), entriesById: idx.entriesById, hasEntryBody, isStubEntry, sameActor: (a, b) => sameCredIdentity(a, b, capIdx) || alias.sameAccount(a, b, capIdx), isAuthenticated: e => !isCredentiallessEntry(e) && Boolean(probeActorOf(e, capIdx)) && ((e.step.actor.auth as string | undefined) !== 'none' || Boolean(actorOf(e)?.startsWith('cap:'))) })
  const termEdgeOf = (ch: string) => verifiedEdges.some(e => e.toHopId === termHop.hopId && e.kind === 'async_pivot_binding' && e.verified && receipt.causalEdges[e.edgeIndex]?.kind === 'async_pivot_binding' && (receipt.causalEdges[e.edgeIndex] as { channel: string }).channel === ch)
  const hasOobEdge = termEdgeOf('oob_relay'), hasPollEdge = termEdgeOf('poll_convergence'), hasBrowserEdge = termEdgeOf('browser_trace')
  const termProbes = termHop.exchangeIds.map(id => idx.entriesById.get(id)!).filter(e => e.step.arm === 'probe')
  const hasBoundOob = contract === 'oob' && (hasOobEdge || termHop.oobEventIds.some(id => oobBoundToProbes(idx.oobById.get(id), termProbes)))
  const hasBoundBrowser = (contract === 'browser' && termHop.browserTraceIds.some(id => (idx.tracesById.get(id)?.sinks?.length ?? 0) > 0)) || (contract === 'oob' && hasBrowserEdge)
  const hasBody = Boolean(termEx && hasEntryBody(termEx)); let isStub = Boolean(termEx && isStubEntry(termEx)) || Boolean(ti.proofReceipt?.exchangeIds.some(id => { const e = idx.entriesById.get(id); return Boolean(e && e.step.arm !== 'control' && is2xx(e.step.status) && isStubEntry(e)) }))
  if (ti.terminalExchangeId && (!termEx || termEx.step.arm !== 'probe' || !isSucceedingProbeEntry(termEx))) return failUnproven(`terminalExchangeId "${ti.terminalExchangeId}" is not a succeeding probe exchange.`)
  if (termEx && (termEx.evidenceRole === 'host_capability_op' || termEx.evidenceRole === 'host_crypto_op')) return failUnproven()
  const hasPostMutation = Boolean(postMutRb), termHopSet = new Set(termHop.exchangeIds), nonTermExSet = new Set(receipt.hops.filter(h => h.hopId !== termHop.hopId).flatMap(h => h.exchangeIds).filter(id => !termHopSet.has(id)))
  const termRawActor = termEx ? actorOf(termEx) : null, termAuthd = Boolean(termRawActor && !ANON_ACTOR_RE.test(termRawActor)), termTargetTenant = resolveHostTargetTenant([[termEx], ti.postChainReadbackExchangeIds.map(id => idx.entriesById.get(id))], e => extractHostTargetMarkers(e, termKnownTenants, x => extractEntryTenantMarkers(x, termKnownTenants), collectServerMintedEntityIds(receipt.hops.flatMap(h => h.exchangeIds).map(id => idx.entriesById.get(id)!).filter(Boolean)), alias.tenantAliases)), econFamRes = resolveV8OracleFamilyOrDiagnostic(ti.oracleFamily, normCls, ti.oracleInput ?? options.v8OracleInput, inferV8OracleFamilyFromInput), isEconomicTerminal = contract === 'v8_economic' || (!customOracleOk && contract === 'auth_or_logic' && econFamRes.ok && econFamRes.family === 'economic_conservation' && !/(?:^|_)(?:auth|authentication|jwt|oauth|sso|token|session|stale|privilege|unauthori[sz]ed|unapproved|maker_checker|mfa|login|password|credential)(?:_|$)/i.test(normCls)) // R4-H-6: only v8_economic or non-auth auth_or_logic economic labels resolving to economic_conservation keep 409 precondition edges and are decided solely by the strict default conservation oracle
  const isPrecondEdge = (ve: VerifiedEdgeResult): boolean => /* R4-H-6: own-workflow 409/412/422 preconditions are never access-control flips (economic only) */ !isEconomicTerminal && (ve.evidence as { bindingMode?: string } | undefined)?.bindingMode === 'state_precondition', hasVerifiedTermEdge = verifiedEdges.some(e => { if (isPrecondEdge(e)) return false; const ce = receipt.causalEdges[e.edgeIndex], ev = e.evidence as Record<string, unknown> | undefined; return e.toHopId === termHop.hopId && e.verified && (e.edgeIndex < explicitEdgeCount || e.kind === 'derived_crypto_binding' || (e.kind === 'value_binding' && Boolean((ce as { capabilityHandle?: string } | undefined)?.capabilityHandle || e.edgeIndex < suppStart)) || (e.edgeIndex < suppStart && ((e.kind === 'state_transition_binding' && !ev?.bindingMode) || (e.kind === 'async_pivot_binding' && ce?.kind === 'async_pivot_binding' && ((ce.channel === 'poll_convergence' && Boolean(ev?.pollRecordId)) || (ce.channel === 'async_job' && Boolean(ev?.correlationId))))))) }), hasExplicitVerifiedTermEdge = verifiedEdges.some(e => !isPrecondEdge(e) && e.toHopId === termHop.hopId && e.verified && e.edgeIndex < explicitEdgeCount), hasTermDerivedCrypto = verifiedEdges.some(e => e.toHopId === termHop.hopId && e.kind === 'derived_crypto_binding' && e.verified)
  const upstreamEntries = receipt.hops.filter(h => h.hopId !== termHop.hopId).flatMap(h => h.exchangeIds).map(id => idx.entriesById.get(id)!).filter(e => Boolean(e && isExecArm(e) && is2xx(e.step.status)))
  const disclose = (stub: boolean, cleanDeniedCtrl = false) => evaluateBaselineDisclosureInvariant({ termEx, attackerTenants, isStub: stub, hasBody, upstreamEntries, hasPostMutation, hasVerifiedMultiHopTermEdge: receipt.hops.length >= 2 && hasExplicitVerifiedTermEdge, tenantAliases: alias.tenantAliases, hasCleanDeniedTerminalControl: cleanDeniedCtrl })
  let { ownTenantOnly, hasForeignTenantData, reflectedTenantOnly, crossTenantSatisfied, readOnlyMetadataImpact } = disclose(isStub) // readOnlyMetadataImpact depends only on termEx + hasPostMutation
  const termStEdges = verifiedEdges.filter(ve => ve.verified && ve.kind === 'state_transition_binding' && ve.toHopId === termHop.hopId), ablIdsOf = (es: VerifiedEdgeResult[]) => new Set(es.map(ve => (ve.evidence as { ablationExchangeId?: string } | undefined)?.ablationExchangeId).filter((id): id is string => Boolean(id))), termAblationIds = ablIdsOf(termStEdges.filter(ve => !isPrecondEdge(ve))), precondAblIds = ablIdsOf(termStEdges.filter(isPrecondEdge))
  const ctrlCandidates = [...ti.preChainControlExchangeIds, ...termAblationIds, ...termHop.exchangeIds, ...receipt.causalEdges.flatMap(ed => ed.kind === 'state_transition_binding' && ed.toHopId === termHop.hopId ? ed.ablationExchangeIds : [])]
  const ctrlCtx = { hasExplicitVerifiedTermEdge, entriesById: idx.entriesById, attackerTenants, tenantAliases: alias.tenantAliases }, upMintedCaps = collectMintedCapabilities(receipt.hops.filter(h => h.hopId !== termHop.hopId).flatMap(h => h.exchangeIds).map(id => idx.entriesById.get(id)!).filter(e => isExecArm(e)))
  const termMintedCred = isDagMintedCredential(termEx, termRawActor, upMintedCaps, c => isLoginCap(c, capIdx) && Boolean(capIdx.loginActorOf(c)?.actor)) // terminal itself authenticates with a DAG-minted credential (never a pre-seeded persona borrowing another persona's control)
  const termReq = termEx ? decodeEntryRequest(termEx) : undefined
  const semanticDenialCtrlIds = new Set<string>()
  const terminalCtrl = ctrlCandidates.map(id => idx.entriesById.get(id)).find((c): c is HostTranscriptEntry => {
    const semanticProtocolDenial = isBoundProtocolSemanticDenial(c, termEx, { termAuthd, termMintedCred, hasVerifiedTermEdge, samePrincipal: Boolean(c && termEx && sameCredIdentity(c, termEx, capIdx, alias.tenantAliases)) })
    const cReq = c ? decodeEntryRequest(c) : undefined, cRes = c && cReq ? decodeEntryResponse(c, cReq) : undefined
    const effSt = c ? (semanticProtocolDenial ? effectiveProtocolControlStatus(c, cRes) : c.step.status) : null
    const allowedStatus = c && (semanticProtocolDenial || (typeof c.step.status === 'number' && (DENIED_CONTROL_STATUSES.has(c.step.status) || (termAblationIds.has(c.exchangeId) && ABLATION_DENIED_STATUSES.has(c.step.status)))))
    const cFor404 = c && effSt === 404 && c.step.status !== 404 ? { ...c, step: { ...c.step, status: 404 } } : c
    const structArgsOk = !c || !termEx || !cReq || !termReq || !isStructuredEnvelopeTransport(termReq.transport) || protocolControlArgsMatch(c, termEx, cReq, termReq).matched
    if (!c || !allowedStatus || !structArgsOk || isPreCreationNonexistenceControl(cFor404!, termEx?.entityId ?? c.entityId, idx.entriesById.values()) || (termEx && c.exchangeId === termEx.exchangeId) || nonTermExSet.has(c.exchangeId) || (c.step.arm !== 'control' && c.replayAttempt !== 'ablation_control' && !(termAblationIds.has(c.exchangeId) && c.cleanSession === true)) || Boolean(c.origin?.trim() && (!normOrigin(c.origin) || normOrigin(c.origin) !== normOrigin(termHop.target.origin))) || (termEx && !originsAgree(c, termEx)) || (termEx && cReq && termReq && !protocolOperationsAgree(cReq, termReq, c, termEx))) return false // D2=B + V10-P1: terminal control must share origin, operationKey, and structured-envelope args
    const cRaw = actorOf(c), isCapCtrl = Boolean(cRaw?.startsWith('cap:'))
    if (isCapCtrl && cRaw !== termRawActor && !isLoginCap(cRaw!, capIdx)) return false
    const anonFor401 = !cRaw || ANON_ACTOR_RE.test(cRaw) || (isCapCtrl && cRaw !== termRawActor)
    const cLbl = alias.labelOf(cRaw, c.actorRoleLabel), cAuthInTarget = hasAuthorityInTenant({ actor: cRaw, role: roleOf(c), roleLabel: cLbl }, termTargetTenant).authorized || Boolean(cRaw && alias.handlesOf(cRaw).some(h => h !== cRaw && hasAuthorityInTenant({ actor: h, role: roleOf(c), roleLabel: cLbl }, termTargetTenant).authorized)), termTargetsOwnMemberTenant = Boolean(termEx && termTargetTenant && (parsePersonaPrivilegeProfile(termRawActor, roleOf(termEx), alias.labelOf(termRawActor, termEx.actorRoleLabel)).allTenants.has(termTargetTenant) || probeTenantOf(termEx, capIdx, alias.tenantAliases) === termTargetTenant)), peerCtrlSt = cReq?.transport === 'next-action' ? c.step.status : effSt, sameTenantForeignPeer = Boolean(receipt.hops.length >= 2 && hasExplicitVerifiedTermEdge && peerCtrlSt === 403 && termEx && hasForeignTenantData && !cAuthInTarget && !termTargetsOwnMemberTenant && probeTenantOf(c, capIdx, alias.tenantAliases) && probeTenantOf(c, capIdx, alias.tenantAliases) === probeTenantOf(termEx, capIdx, alias.tenantAliases) && cleanExactPath(c.step.pathAndQuery ?? c.step.route ?? '') === cleanExactPath(termEx.step.pathAndQuery ?? termEx.step.route ?? ''))
    const mintedCredCtrl = termMintedCred && !isCapCtrl && Boolean(normAct(cRaw)) && upstreamEntries.some(u => sameCredIdentity(c, u, capIdx, alias.tenantAliases)) // base attacker persona denied; terminal authenticated with a credential minted inside the verified upstream DAG
    if ((effSt === 401 && termAuthd && anonFor401) || (termAuthd && !mintedCredCtrl && (!termEx || (!sameCredIdentity(c, termEx, capIdx, alias.tenantAliases) && !sameTenantForeignPeer)))) return false
    const dotNorm = Boolean(termEx && originsAgree(c, termEx) && protocolOperationsAgree(cReq!, termReq!, c, termEx) && c.step.method.toUpperCase() === termEx.step.method.toUpperCase() && canonicalNonAuthQuery(c.step.pathAndQuery ?? c.step.route ?? '') === canonicalNonAuthQuery(termEx.step.pathAndQuery ?? termEx.step.route ?? '') && matchesNormalizedDotSegmentPath(c.step.pathAndQuery ?? c.step.route, termEx.step.pathAndQuery ?? termEx.step.route))
    const bound = Boolean((termEx && (matchesBoundTerminalControl(cFor404!, termEx, ctrlCtx) || dotNorm)) || (!semanticProtocolDenial && postMutRb && matchesBoundTerminalControl(cFor404!, postMutRb, ctrlCtx)))
    if (bound && semanticProtocolDenial) semanticDenialCtrlIds.add(c.exchangeId)
    return bound
  })
  const hasCleanDeniedCtrl = Boolean(terminalCtrl), ctrlRejectReasons = hasCleanDeniedCtrl ? [] : diagnoseRejectedTerminalControls(ctrlCandidates, idx.entriesById, termEx, postMutRb, termFam, termRawActor, termAuthd, nonTermExSet, termAblationIds, hasExplicitVerifiedTermEdge, hasForeignTenantData, receipt.hops.length, capIdx, { normRouteFam, matchesNormalizedCtrlPath, matchesBoundTerminalControl: (c, ref) => matchesBoundTerminalControl(c, ref, ctrlCtx), sameCredIdentity, probeTenantOf, isLoginCap })
  const vsi = victimSetup ? evaluateVictimSetupIdorQualification({ receipt, entriesById: idx.entriesById, verifiedEdges, termEx, contract, isPrivEscCls: PRIV_ESC_CLASS_RE.test(normCls), explicitOracleFamily: ti.oracleFamily, helpers: victimSetupHelpers, preChainControlExchangeIds: ti.preChainControlExchangeIds, postChainReadbackExchangeIds: ti.postChainReadbackExchangeIds, nonTermExSet, hasEntryBody, isStubEntry, isReadOnlyDirectory: e => isReadOnlyDirectoryOrMetadataImpact(e, false), isMaskedRead: isMaskedReadPayload, originsAgree, nextActionHeadersAgree, isBoundNextActionDenial: (c, t) => isBoundProtocolSemanticDenial(c, t, { termAuthd, termMintedCred, hasVerifiedTermEdge, samePrincipal: sameCredIdentity(c, t, capIdx, alias.tenantAliases) }), cleanExactPath, canonicalNonAuthQuery, matchesNormalizedCtrlPath, isPreCreation404: (c, eid, reqSight) => isPreCreationNonexistenceControl(c, eid, idx.entriesById.values(), reqSight), isZeroDeltaReadback: (rb, t) => isZeroDeltaPostMutationReadback(rb, t, idx.entriesById), hasBracketingBaselineDelta: (rb, t) => hasBracketingBaselineDelta(rb, t, idx.entriesById), isRefusedMutationUnattributed: (rb, t) => isRefusedMutationReadbackUnattributed(rb, t, idx.entriesById), readbackStateFingerprint, isDynamicResourceIdSegment }) : null; if (vsi && !vsi.qualified) return failUnproven(vsi.reason)
  const victimSetupIdorOk = Boolean(vsi?.qualified), effTerminalCtrl = terminalCtrl ?? (victimSetupIdorOk ? vsi?.deniedControl : undefined), effPostMutRb = postMutRb ?? (victimSetupIdorOk ? vsi?.postMutationReadback : undefined), effHasPostMutation = Boolean(effPostMutRb), effHasCleanDeniedCtrl = Boolean(effTerminalCtrl)
  const effCtrlIsNextAction = Boolean(effTerminalCtrl && decodeEntryRequest(effTerminalCtrl).transport === 'next-action'), effCtrlSemantic = Boolean(effTerminalCtrl && !effCtrlIsNextAction && (semanticDenialCtrlIds.has(effTerminalCtrl.exchangeId) || (effTerminalCtrl.step.status !== 401 && effTerminalCtrl.step.status !== 403 && effTerminalCtrl.step.status !== 404))), effCtrlView = effectiveCtrlEntryView(effTerminalCtrl, effCtrlSemantic), effCtrlStatus = effCtrlView?.step.status ?? null
  if (isStub && effTerminalCtrl && (effCtrlStatus === 401 || effCtrlStatus === 403) && termEx && !ti.proofReceipt && !isJobOrHandleStub(termEx.step.json, termEx.step.body, termEx.step.status, termEx.step.method, termEx.step.route ?? termEx.step.pathAndQuery, undefined, true) && !isMintReadback(termEx)) { isStub = false; ({ ownTenantOnly, hasForeignTenantData, reflectedTenantOnly, crossTenantSatisfied } = disclose(false)) }; if (termEx && !hasForeignTenantData && isCleanDeniedExactTextTerminalControl(effCtrlView, termEx)) ({ ownTenantOnly, hasForeignTenantData, reflectedTenantOnly, crossTenantSatisfied } = disclose(isStub, true)) // clean 401/403 on the exact terminal route admits non-reflected structured-text foreign-path exports
  const v8Default = customOracleOk ? null : dispatchDefaultV8Oracle(receipt, dag, idx, factLog, termEx, options, effTerminalCtrl, effPostMutRb, { termEndpoint, termFam, hasOob: hasBoundOob, hasBrowser: hasBoundBrowser, hasBody, isStub, ownTenantOnly, hasForeignTenantData, hasVerifiedTermEdge, asyncHopIds: new Set(verifiedEdges.filter(e => e.verified && e.kind === 'async_pivot_binding').map(e => e.toHopId)), upstreamEntries, capIdx, ctrlRejectReasons, victimSetupIdorOk }, alias)
  if (v8Default && !v8Default.ok) return { ...v8Default, ...(terminalVerification ? { terminalVerification } : {}) }
  const okTerm = (rawFam?: V8OracleFamily | string) => { const fam = rawFam ?? customOracleFamily; return { ok: true as const, ...(terminalVerification ? { terminalVerification } : {}), ...(fam ? { terminalOracleFamily: fam } : {}), ...(termEndpoint ? { terminalEndpoint: termEndpoint } : {}) } }, customEvOk = customOracleOk && Boolean(termEx || effHasPostMutation) && (!isStub || effHasPostMutation)
  if (contract === 'oob') return (hasBoundOob || hasBoundBrowser || (hasPollEdge && Boolean(termEx && hasBody && !isStub)) || customEvOk || Boolean(ti.proofReceipt && terminalVerification?.confirmed)) ? okTerm() : failUnproven(`Class "${receipt.terminalVulnClass}" requires a hop-bound OOB callback, converged poll with bound terminal evidence, or verified proofReceipt.`)
  if (contract === 'browser') return (hasBoundBrowser || customEvOk || Boolean(ti.proofReceipt && terminalVerification?.confirmed)) ? okTerm() : failUnproven(`Class "${receipt.terminalVulnClass}" requires a hop-bound browser sink trace or verified proofReceipt.`)
  if (contract === 'injection_or_redirect') return ((customEvOk || (ti.proofReceipt && terminalVerification?.confirmed)) && !isStub) ? okTerm() : failUnproven(`Class "${receipt.terminalVulnClass}" requires a verified class-matched proofReceipt.`)
  if (!termEx) return failUnproven(`Terminal hop "${termHop.hopId}" has no succeeding terminal evidence.`)
  if (rejectedZeroDelta) return failUnproven('terminal_impact_unproven: zero_delta_post_mutation_readback — post-chain readback state is identical to pre-chain baseline readback on the same route and actor.')
  if (isStub && !effHasPostMutation) return failUnproven(roleMutErr ?? undefined)
  const crossOrReplay = isCrossTenantCls || contract === 'v8_pivot' || contract === 'v8_crypto', singleHopProofOk = Boolean(ti.proofReceipt && terminalVerification?.confirmed && receipt.hops.length === 1 && !v8Default)
  // Per-attestation provenance (R3-05 #34): a capability counts as DAG-minted only when EVERY terminal attestation deriving from it is
  // timestamped, no later than the terminal request, and preceded by a cited in-DAG mint — one late attestation never launders an earlier
  // (pre-mint, i.e. out-of-DAG secret knowledge) attestation of the same capability.
  const dagMintedCaps = new Set<string>(), unprovenAttCaps = new Set<string>()
  for (const att of termEx.cryptoAttestations ?? []) {
    const minted = isFiniteTs(att.timestampMs) && isFiniteTs(termEx.timestampMs) && att.timestampMs <= termEx.timestampMs && receipt.hops.some(h => h.exchangeIds.some(id => { const e = idx.entriesById.get(id); return Boolean(e && e.exchangeId !== termEx.exchangeId && isExecArm(e, h.hopId === termHop.hopId) && is2xx(e.step.status) && isFiniteTs(e.timestampMs) && e.timestampMs <= att.timestampMs && ((e.emittedCapabilities?.includes(att.derivedFromCapabilityId) ?? false) || (e.cryptoAttestations?.some(a => a.derivedCapabilityId === att.derivedFromCapabilityId) ?? false))) }))
    ;(minted ? dagMintedCaps : unprovenAttCaps).add(att.derivedFromCapabilityId)
  }
  for (const cap of unprovenAttCaps) dagMintedCaps.delete(cap)
  const forgedWhErr = evaluateKernelInvariants({ cryptoForgery: { normCls, hopCount: receipt.hops.length, verifiedEdgeCount: verifiedEdges.length, singleHopProofOk, termEx, terminalCtrl: effTerminalCtrl, preChainControlIds: ti.preChainControlExchangeIds, entriesById: idx.entriesById, hasTermDerivedCrypto, hostVerifiedCryptoOracle: contract === 'v8_crypto' && Boolean(v8Default?.explicit), dagMintedCaps } }).firstViolation?.reason
  if (forgedWhErr) return failUnproven(forgedWhErr)
  if (termEx && ownTenantOnly && !effHasPostMutation && !victimSetupIdorOk && (crossOrReplay || !effHasCleanDeniedCtrl)) return failUnproven()
  if (isEconomicTerminal && !customOracleOk) return (v8Default?.explicit && v8Default.family === 'economic_conservation') ? okTerm('economic_conservation') : failUnproven('economic_conservation requires verified host-derived conservation oracle input.')
  const hasDerivedTerminalProof = contract === 'auth_or_logic' && hasTermDerivedCrypto && (effHasPostMutation || hasForeignTenantData)
  // A3: `singleHopProofOk` / a confirming custom oracle relax ONLY the denied-control requirement; endpoint, own-scope, cross-tenant and stub guards run for every tier.
  const ctrlHint = contract === 'auth_or_logic' || Boolean(termEx && !isEntryReadOperation(termEx) && !stepReadsState(termEx.step)) ? STATE_MUTATION_CONTROL_HINT : TERMINAL_IMPACT_UNPROVEN_HINT // contract-accurate remediation: mutation/approval terminals need a pre-mutation control, not a handle fetch
  if (!singleHopProofOk && !customOracleOk && !effHasCleanDeniedCtrl && !hasDerivedTerminalProof) return failUnproven(`Missing clean denied control (401/403/404) bound to terminal target for ${receipt.terminalVulnClass}${ctrlRejectReasons.length > 0 ? ` (${summarizeCtrlRejectReasons(ctrlRejectReasons)})` : ''}. ${ctrlHint}`, ['clean_denied_control_401_403_404'], ctrlHint) // surface why candidate controls failed to bind (query_mismatch, status, origin, ...) ahead of the generic remediation hint
  if ((!termEx && !effHasPostMutation) || !termEndpoint || !termFam) return failUnproven(`Missing concrete terminal exchange or endpoint for ${receipt.terminalVulnClass}. ${TERMINAL_IMPACT_UNPROVEN_HINT}`, ['terminal_exchange_with_endpoint'])
  const ownOrgErr = roleMutErr ?? evaluateMixedDualMutationReadbackGuard({ termEx, isMixedDualActor: Boolean(termEx && parsePersonaPrivilegeProfile(probeActorOf(termEx, capIdx), roleOf(termEx), alias.labelOf(probeActorOf(termEx, capIdx), termEx.actorRoleLabel)).isMixedDual), isCrossTenantCls, contract, hasPostMutation: effHasPostMutation, readbackCheck: { postRbCandidateIds, entriesById: idx.entriesById, preChainControlIds: ti.preChainControlExchangeIds, attackerTenants, knownTenants: termKnownTenants, tenantAliases: alias.tenantAliases, mintedIds: collectServerMintedEntityIds(receipt.hops.flatMap(h => h.exchangeIds).map(id => idx.entriesById.get(id)!).filter(Boolean)), ctrlCtx, terminalCtrl: effCtrlView, hasEntryBody, isStubEntry, probeActorOf: e => probeActorOf(e, capIdx), roleOf, sameCred: (a, b) => sameCredIdentity(a, b, capIdx), alias: { canonKey: alias.canonKey, handlesOf: alias.handlesOf, sameAccount: (a, b) => alias.sameAccount(a, b, capIdx), labelOf: alias.labelOf } } }) ?? evaluateOwnScopeTerminalGuard({ normCls, contract, isPrivEscCls: PRIV_ESC_CLASS_RE.test(normCls), isCrossTenantCls, termEx, terminalCtrl: effCtrlView, attackerTenants, personaRoleLabels: alias.grpLabels, ownTenantOnly, hasForeignTenantData, reflectedTenantOnly, hasPostMutation: effHasPostMutation, hasV8Oracle: Boolean(v8Default) || victimSetupIdorOk, isReadOnlyDir: readOnlyMetadataImpact, hasTermDerivedCrypto, hasVerifiedTermStateTransition: termStEdges.some(e => !isPrecondEdge(e)), hasVerifiedTermValueBinding: verifiedEdges.some(e => e.toHopId === termHop.hopId && e.verified && e.kind === 'value_binding'), hopCount: receipt.hops.length, upstreamEntries, preChainControlIds: ti.preChainControlExchangeIds, entriesById: idx.entriesById, sameCred: (a, b) => sameCredIdentity(a as HostTranscriptEntry, b as HostTranscriptEntry, capIdx), sameAccount: (a, b) => alias.sameAccount(a as HostTranscriptEntry, b as HostTranscriptEntry, capIdx), termMintedCred, statePreconditionCtrlIds: precondAblIds, verifiedAnonSentinelDiff: Boolean(receipt.hops.length === 1 && termEx && isSyntheticSentinelCredentiallessEntry(termEx) && effTerminalCtrl && isCredentiallessEntry(effTerminalCtrl) && (effCtrlStatus === 401 || effCtrlStatus === 403)) }) ?? evaluateKernelInvariants({ credentialProvenance: { normCls, oracleFamily: v8Default?.ok ? v8Default.family : ti.oracleFamily, oracleInput: ti.oracleInput ?? options.v8OracleInput, temporalOracleConfirmed: Boolean(v8Default?.ok && v8Default.explicit && v8Default.family === 'temporal_revocation'), termEx, terminalCtrl: effCtrlView, preChainControlIds: ti.preChainControlExchangeIds, postChainReadbackIds: ti.postChainReadbackExchangeIds, chainExchangeIds: receipt.hops.flatMap(h => h.exchangeIds), entriesById: idx.entriesById, hasForeignTenantData, foreignPersistedMutation: Boolean(effPostMutRb && termTargetTenant && attackerTenants.size > 0 && !attackerTenants.has(canonicalTenantOf(termTargetTenant, alias.tenantAliases))), postMutationReadbackId: effPostMutRb?.exchangeId, termMintedCred, isStub, sameCred: (a, b) => sameCredIdentity(a, b, capIdx) } }).firstViolation?.reason // R3-05 #30: stale-privilege / temporal-revocation control legitimacy, credential continuity, own-scope impact
  if (ownOrgErr) return failUnproven(ownOrgErr)
  if (!v8Default && isCrossTenantCls && !crossTenantSatisfied && !victimSetupIdorOk) return failUnproven(CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON)
  if (termEx && !effHasPostMutation && (!hasBody || isStub || (ownTenantOnly && crossOrReplay && !victimSetupIdorOk))) return failUnproven()
  return okTerm(v8Default?.family)
}

export function verifyCompositeReceipt(rawReceipt: unknown, hostTranscript: HostSignedTranscript, options: CompositeVerifyOptions = {}): CompositeReceiptVerification {
  const parsed = compositeProofReceiptSchema.safeParse(rawReceipt)
  if (!parsed.success) {
    const issues = parsed.error.issues.slice(0, 2).map(i => `${i.path.join('.') || 'receipt'} ${i.message}`).join('; ')
    const rawHops = rawReceipt && typeof rawReceipt === 'object' && !Array.isArray(rawReceipt) && Array.isArray((rawReceipt as Record<string, unknown>).hops) ? (rawReceipt as { hops: unknown[] }).hops : []
    const lastT = (rawHops[rawHops.length - 1] as { target?: { pathAndQuery?: unknown } } | undefined)?.target?.pathAndQuery, rawTerm = typeof lastT === 'string' ? normRouteFam(lastT) : ''
    return { confirmed: false, chainId: 'invalid', terminalVulnClass: 'invalid', replayMode: 'fresh_clean_replay', modeBVerified: false, hopCount: 0, verifiedEdges: [], failedStage: 'schema', reason: `Schema validation failed: ${issues}${rawTerm ? ` (terminalRoute=${rawTerm})` : ''}`.slice(0, 400) }
  }
  const factLog = options.factLog ?? HostFactLog.fromTranscript(hostTranscript), rawAuto = options.autoDagAugmenter ? options.autoDagAugmenter(parsed.data, factLog) : { receipt: parsed.data, inferredEdges: [], rewiredEdges: [] }
  const safeAuto = options.autoDagAugmenter ? enforceAutoDagEdgesOnly(parsed.data, rawAuto.receipt) : { ok: true as const, receipt: parsed.data }; if (!safeAuto.ok) return { confirmed: false, chainId: parsed.data.chainId, terminalVulnClass: parsed.data.terminalVulnClass, replayMode: parsed.data.replayMode, modeBVerified: false, hopCount: parsed.data.hops.length, verifiedEdges: [], failedStage: 'dag_topology', reason: safeAuto.reason }
  const autoReceipt = safeAuto.receipt, inferredEdges = rawAuto.inferredEdges, rewiredEdges = rawAuto.rewiredEdges
  const { causalReceipt, excludedControlHopIds, explicitEdgeCount } = partitionNonCausalControlHops(autoReceipt, hostTranscript, parsed.data.causalEdges.length), { receipt, extraInferredEdges } = inferSupplementalHostCausalEdges(causalReceipt, hostTranscript, { collectDigests: collectEntryDigests, normRouteFam, sameCredIdentity, probeActorOf, isLoginCap }), totalInferredCount = inferredEdges.length + extraInferredEdges.length
  const fail = (failedStage: CompositeFailureStage, reason: string, verifiedEdges: VerifiedEdgeResult[] = [], terminalVerification?: ReceiptVerification, rejectedBy?: string, missingEvidence?: string[]): CompositeReceiptVerification => ({ confirmed: false, chainId: receipt.chainId, terminalVulnClass: receipt.terminalVulnClass, replayMode: receipt.replayMode, modeBVerified: false, hopCount: receipt.hops.length, verifiedEdges, failedStage, reason,
    ...(rejectedBy ? { rejectedBy } : {}), ...(missingEvidence?.length ? { missingEvidence } : {}), ...(terminalVerification ? { terminalVerification } : {}) })
  const dagRes = validateDagTopology(receipt); if (!dagRes.ok) return fail('dag_topology', dagRes.reason)
  const fullIdxRes = indexAndVerifyCitations(autoReceipt, hostTranscript, options.signingKey); if (!fullIdxRes.ok) return fail('transcript_integrity', fullIdxRes.reason)
  const idxRes = indexAndVerifyCitations(receipt, hostTranscript, options.signingKey); if (!idxRes.ok) return fail('transcript_integrity', idxRes.reason)
  const { dag } = dagRes, { idx } = idxRes, verifiedEdges: VerifiedEdgeResult[] = [], knownCaps = new Set<string>(), dagMintedDigests = new Set<string>(), capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_ACTOR_RE), alias = buildCanonicalAliasResolver(options, idx.entriesById.values())
  for (const hopId of dag.topoOrder) {
    for (const { edgeIndex, edge } of dag.incomingByHop.get(hopId) ?? []) {
      const fromHop = dag.hopsById.get(edge.fromHopId)!, toHop = dag.hopsById.get(edge.toHopId)!
      const base: EdgeBase = { edgeIndex, kind: edge.kind, fromHopId: edge.fromHopId, toHopId: edge.toHopId, fromEx: [...fromHop.exchangeIds, ...fromHop.oobEventIds, ...fromHop.browserTraceIds], toEx: [...toHop.exchangeIds, ...toHop.oobEventIds, ...toHop.browserTraceIds] }
      const res = edge.kind === 'value_binding' ? verifyValueBinding(base, edge, fromHop, toHop, idx, dagMintedDigests) : edge.kind === 'derived_crypto_binding' ? verifyDerivedCryptoBinding(base, edge, fromHop, toHop, idx) : edge.kind === 'state_transition_binding' ? verifyStateTransitionBinding(base, edge, fromHop, toHop, idx, knownCaps, capIdx, receipt.terminalImpact.terminalHopId, alias) : verifyAsyncPivotBinding(base, edge, fromHop, toHop, idx, options.signingKey, toHop.hopId === receipt.terminalImpact.terminalHopId)
      verifiedEdges.push(res); if (!res.verified) return fail('edge_binding', res.reason, verifiedEdges)
    }
    const hopObj = dag.hopsById.get(hopId)!
    recordHopCapabilities(hopObj, idx, knownCaps, hopId === receipt.terminalImpact.terminalHopId)
    for (const out of collectHopOutputs(hopObj, idx, dagMintedDigests)) for (const d of out.digests) dagMintedDigests.add(d)
  }
  const targetRes = verifyHopTargetsAgainstExchanges(receipt, idx.entriesById, idx.tracesById, idx.oobById); if (!targetRes.ok) return fail('transcript_integrity', targetRes.reason, verifiedEdges)
  const provRes = verifyAttackerProvenance(receipt, dag, idx, options, capIdx, verifiedEdges, alias); if (!provRes.ok) return fail('attacker_provenance', provRes.reason, verifiedEdges, undefined, provRes.rejectedBy)
  const replayRes = verifyReplayMode(receipt, dag, idx, options); if (!replayRes.ok) return fail('replay_mode', replayRes.reason, verifiedEdges)
  const termRes = verifyTerminalImpactGate(receipt, dag, idx, factLog, verifiedEdges, hostTranscript, provRes.attackerTenants, explicitEdgeCount, causalReceipt.causalEdges.length, capIdx, options, alias, provRes.victimSetup, provRes.victimSetupHelpers); if (!termRes.ok) return fail('terminal_impact', termRes.reason, verifiedEdges, termRes.terminalVerification, termRes.rejectedBy, termRes.missingEvidence); const chainErr = evaluateCompositeChainCompletenessGuard({ hopCount: receipt.hops.length, causalEdgeCount: receipt.causalEdges.length, terminalVulnClass: receipt.terminalVulnClass, termEx: resolveCompositeTerminalExchange(receipt, idx.entriesById), postChainReadbacks: [...new Set([...receipt.terminalImpact.postChainReadbackExchangeIds, ...receipt.hops[0]!.exchangeIds])].map(id => idx.entriesById.get(id)).filter(e => e?.step.arm !== 'control') }); if (chainErr) return fail('dag_topology', chainErr, verifiedEdges, termRes.terminalVerification, 'multi_hop_chain_incomplete', ['upstream_causal_hop_or_downstream_export_hop']) // R3-05 #31: a 1-hop edgeless receipt cannot stand in for a multi-hop chain
  const terminalOrigin = deriveSignedTerminalOrigin(receipt, idx.entriesById), termMeta = { ...(termRes.terminalOracleFamily ? { terminalOracleFamily: termRes.terminalOracleFamily } : {}), ...(termRes.terminalEndpoint ? { terminalEndpoint: termRes.terminalEndpoint } : {}), ...(terminalOrigin ? { terminalOrigin } : {}) }
  return { confirmed: true, chainId: receipt.chainId, terminalVulnClass: receipt.terminalVulnClass, replayMode: receipt.replayMode, modeBVerified: receipt.replayMode === 'one_shot_transcript', hopCount: receipt.hops.length, verifiedEdges, reason: `CompositeProofReceipt confirmed (${receipt.hops.length} hop(s), ${verifiedEdges.length} verified causal edge(s), mode=${receipt.replayMode}).`, ...termMeta, ...(termRes.terminalVerification ? { terminalVerification: termRes.terminalVerification } : {}), evidence: { topoOrder: dag.topoOrder, roots: dag.roots, derivedCapabilities: provRes.derivedCapabilities, ...(totalInferredCount ? { autoInferredEdgeCount: totalInferredCount } : {}), ...(rewiredEdges.length ? { rewiredEdgeCount: rewiredEdges.length } : {}), ...(excludedControlHopIds.length ? { excludedControlHopIds } : {}), ...termMeta } }
}

/** Wrap a single-hop v7 ProofReceipt as a valid 1-node CompositeProofReceipt DAG. */
export function singleReceiptToComposite(rawReceipt: ProofReceipt, options?: { chainId?: string; surface?: HopSurface; replayMode?: ReplayMode; benchmarkMode?: boolean }): CompositeProofReceipt {
  const receipt = proofReceiptSchema.parse(rawReceipt)
  const surface: HopSurface = options?.surface ?? (receipt.browserTraceIds.length > 0 ? 'browser' : receipt.oobEventIds.length > 0 ? 'webhook' : receipt.target.pathAndQuery?.includes('/graphql') ? 'graphql' : 'http')
  const digest = sha256Hex(JSON.stringify({ v: receipt.vulnClass, o: receipt.target.origin, p: receipt.target.pathAndQuery ?? '', ex: receipt.exchangeIds, oob: receipt.oobEventIds, tr: receipt.browserTraceIds })).slice(0, 16)
  return compositeProofReceiptSchema.parse({
    chainId: options?.chainId ?? `single:${digest}`, terminalVulnClass: receipt.vulnClass,
    hops: [{ hopId: 'hop_1', surface, target: receipt.target, exchangeIds: receipt.exchangeIds, oobEventIds: receipt.oobEventIds, browserTraceIds: receipt.browserTraceIds, claimedDelta: receipt.claimedDelta, proofReceipt: receipt }],
    causalEdges: [], terminalImpact: { terminalHopId: 'hop_1', claimedImpact: receipt.claimedDelta, proofReceipt: receipt, preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
    replayMode: options?.replayMode ?? 'fresh_clean_replay', ...(options?.benchmarkMode !== undefined ? { benchmarkMode: options.benchmarkMode } : {}),
  })
}
