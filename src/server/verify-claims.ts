/**
 * Layer-3 verification transcript store, claim/evidence oracle, statistical
 * differential helpers, and causal fingerprinting (leaf module).
 */
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { isSelfMintedAuthBypassProbe } from './kernel/support/conversion-guards.ts'
import { AUTH_STATE_ARM, assessMissingAuthenticationClaim } from './kernel/support/missing-authentication.ts'
import { isHttp2xx, isHttpAuthDenied } from './kernel/fact-graph/predicates.ts'
import {
  intersectStructuralDeltas, normalizeStructuralTokens, structuralDiffNormalized,
} from './kernel/support/structural-diff.ts'
import {
  ACTIVE_MARKUP_RE, assessBoundary, assessImpactEvidence, assessMarkupImpact, assessMfaBypass,
  assessReadDisclosure, assessStatusOnlyDivergence, classifyImpactDescriptor, flattenJson,
  hasForeignTenantOrOwnerDisclosure, injectionFamilyFromTyped, isMutatingMethod, isReadMethod,
  matchStrippedInjectionFingerprint, resolvePersonaIdentity, routeFamily,
} from './oracle-invariants.ts'
import type {
  ActorIdentity, AmbientAuth, BoundaryClass, ImpactClass, ImpactStep,
  InjectionFamily, InjectionFamilyScope, RoleName,
} from './oracle-invariants.ts'
import {
  intermediateLifecycleState, isJobOrHandleStub, readbackStateFingerprint,
} from './v8-oracle-families.ts'
import {
  deriveRecordAuthMeta, HostFactLog, resolveCanonicalArm, stepHasRedactedRequestPlane,
} from './host-fact-log.ts'
import {
  buildAgentScriptReceipt, diffRequestParams, exactPathnameOf, verifyHostExpressionProbe,
  verifyReceipt, verifySignedUrlMintPair,
  type HostMintedExpressionChallenge, type HostMintedRedirectCanary,
  type HostMintedTimingChallenge, type HostStampedBooleanPair,
} from './proof-receipt.ts'
import {
  assertLegitimateControl, impactStepToControlExchange, normalizeRequestCarrier,
} from './proof-kernel/index.ts'
import { compileSafeClaimRegex, MAX_CLAIM_REGEX_HAYSTACK } from './safe-regex.ts'
export { compileSafeClaimRegex } from './safe-regex.ts'
import {
  DEFAULT_ORACLE_SPEC_REGISTRY, evaluateRegisteredOracleClaim, isRegisteredImpactClass,
  isSignedUrlMintLabel, registerOracleClaimEvaluator, sealOracleClaimEvaluators,
} from './oracle-spec.ts'

export const VERIFY_RPC_CONTAINER_DIR = '/kovo-rpc'
export const VERIFY_RPC_SOCKET_NAME = 'verify.sock'
export const VERIFY_RPC_TOKEN_NAME = 'token'
export const VERIFY_RPC_CONTEXT_NAME = 'context.json'
export const VERIFY_RPC_SOCKET_ENV = 'KOVO_RPC_SOCKET'
export const VERIFY_RPC_TOKEN_ENV = 'KOVO_RPC_TOKEN_FILE'
export const VERIFY_RPC_CONTEXT_ENV = 'KOVO_RPC_CONTEXT_FILE'
export const VERIFY_NONCE_ENV = 'KOVO_VERIFY_NONCE'
export const VERIFY_RESULT_ENV = 'KOVO_PROOF_RESULT_FILE'
export const VERIFY_RPC_HEADER = 'x-kovo-rpc-token'
export const VERIFY_NONCE_HEADER = 'x-kovo-verify-nonce'
export const VERIFY_RESULT_MARKER = 'KOVO_PROOF_RESULT:'

const MAX_RECORDED_BODY_BYTES = 512 * 1024
const MAX_TRANSCRIPT_EXCHANGES = 512
const MAX_CLAIMS = 64

type StrMap = Record<string, string>
type ActorMaps = { actorRoles?: StrMap; actorTenants?: StrMap }

export type VerifyExchangeOp =
  | 'http' | 'http2' | 'browser' | 'oob' | 'transcript' | 'race' | 'capability' | 'crypto' | 'async_poll'

export interface VerifyTranscriptRequest {
  origin: string; method: string; pathAndQuery: string
  headers: StrMap; bodyBytes: number; bodySha256: string
  personaHandle?: string | null; sessionRole?: string | null
  actorRoleLabel?: string | null; actorTenant?: string | null; actorPrivilege?: RoleName | null
  consumedCapabilityId?: string | null; derivedFromCapabilityId?: string | null
  nonce: string
}

export interface VerifyTranscriptResponse {
  status: number; headers: StrMap; bodyBytes: number; bodySha256: string
  mediaType: string; redirectOrigins?: string[]; finalPathAndQuery?: string
}

export interface VerifyTranscriptArtifact {
  kind: 'oob-mint' | 'browser' | 'timing' | 'capability' | 'crypto' | 'async_poll'
  token?: string; url?: string; dnsHost?: string; hit?: boolean
  executedSentinels?: string[]; domHtmlSha256?: string
  capabilityHandle?: string; derivedFromCapabilityId?: string; derivedCapabilityId?: string
  alg?: string; artifactDigest?: string; pollRecordId?: string; converged?: boolean
  tTriggerMs?: number; tObservedMs?: number
}

const HOST_STAMP_KEYS = [
  'hostExpressionChallenge', 'hostTimingStamp', 'hostBooleanPair', 'hostRedirectHost', 'hostRedirectCanary',
] as const

export interface VerifyTranscriptRecord {
  exchangeId: string; seq: number; op: VerifyExchangeOp
  raceTransport?: 'h2-single-packet' | 'http1-fallback'
  startedAt: number; durationMs: number
  request?: VerifyTranscriptRequest; response?: VerifyTranscriptResponse
  artifact?: VerifyTranscriptArtifact
  hostExpressionChallenge?: HostMintedExpressionChallenge
  hostTimingStamp?: HostMintedTimingChallenge
  hostBooleanPair?: HostStampedBooleanPair
  hostRedirectHost?: string | null
  hostRedirectCanary?: HostMintedRedirectCanary
  error?: string; errorCode?: 'denied' | 'failed' | 'approval_required'; signature: string
}

type HostStampFields = Pick<VerifyTranscriptRecord, (typeof HOST_STAMP_KEYS)[number]>

function pickHostStamps(src: Partial<HostStampFields>, allowFalsy = false): Partial<HostStampFields> {
  const out: Record<string, unknown> = {}
  for (const k of HOST_STAMP_KEYS) {
    if (!Object.hasOwn(src, k)) continue
    const v = src[k]
    if (allowFalsy || k === 'hostRedirectHost' ? v !== undefined : Boolean(v)) out[k] = v
  }
  return out as Partial<HostStampFields>
}

export interface TranscriptSummary {
  exchangeId: string; seq: number; op: VerifyExchangeOp
  method: string | null; pathAndQuery: string | null; origin: string | null
  status: number | null; durationMs: number; error: string | null; signature: string
  role?: string; personaHandle?: string | null; hit?: boolean
}

export interface TranscriptCompositeVerification {
  verificationId: string; seq: number; chainId: string; terminalVulnClass: string
  replayMode: 'fresh_clean_replay' | 'one_shot_transcript'; hopCount: number
  confirmed: boolean; verifiedEdgeCount: number; reason: string; failedStage?: string
  rejectedBy: string | null; missingEvidence: string[]; exchangeIds: string[]
  terminalExchangeId?: string | null; route?: string | null; signature: string
}

const OOB_ROLES: Readonly<StrMap> = { MINT: 'oob_mint', SUBSCRIBE: 'pending_oob', WAIT: 'oob_wait' }

export class TranscriptStore {
  private readonly secret: Buffer
  readonly runId?: string
  private readonly records = new Map<string, VerifyTranscriptRecord>(); private readonly bodies = new Map<string, string>()
  private readonly requestBodies = new Map<string, string>(); private readonly compositeVerifications = new Map<string, TranscriptCompositeVerification>()
  private readonly inFlight = new Map<string, { id: string; method: string; pathAndQuery: string; origin?: string; startedAt: number }>()
  private seq = 0; private inFlightSeq = 0

  constructor(secret?: Buffer, opts?: { runId?: string }) { this.secret = secret ?? randomBytes(32); if (opts?.runId?.trim()) this.runId = opts.runId.trim() }

  get size(): number { return this.records.size }
  private hmac(payload: string): string { return createHmac('sha256', this.secret).update(payload).digest('hex') }
  private sign(r: Omit<VerifyTranscriptRecord, 'signature'>): string { return this.hmac(JSON.stringify(r)) }
  private signComp(r: Omit<TranscriptCompositeVerification, 'signature'>): string { return this.hmac(`composite:${JSON.stringify(r)}`) }

  recordCompositeVerification(input: Omit<TranscriptCompositeVerification, 'verificationId' | 'seq' | 'signature'>): TranscriptCompositeVerification {
    const verificationId = `gc-${randomUUID()}`, unsigned = { verificationId, seq: ++this.seq, ...input }
    const rec: TranscriptCompositeVerification = { ...unsigned, signature: this.signComp(unsigned) }
    this.compositeVerifications.set(verificationId, rec); return rec
  }

  getCompositeVerification(id: string): TranscriptCompositeVerification | undefined { return this.compositeVerifications.get(id) }
  listCompositeVerifications(): readonly TranscriptCompositeVerification[] { return [...this.compositeVerifications.values()] }
  latestCompositeVerification(): TranscriptCompositeVerification | undefined { return this.listCompositeVerifications().at(-1) }
  private storeBody(map: Map<string, string>, id: string, raw: string | undefined): void { if (isStr(raw) && raw.length > 0) map.set(id, raw.slice(0, MAX_RECORDED_BODY_BYTES)) }

  record(
    input: Omit<VerifyTranscriptRecord, 'exchangeId' | 'seq' | 'signature'> & { body?: string; rawRequestBody?: string },
  ): VerifyTranscriptRecord {
    this.seq += 1
    const exchangeId = `gx-${randomUUID()}`
    const unsigned: Omit<VerifyTranscriptRecord, 'signature'> = {
      exchangeId, seq: this.seq, op: input.op,
      ...(input.raceTransport ? { raceTransport: input.raceTransport } : {}),
      startedAt: input.startedAt, durationMs: Math.max(0, Math.round(input.durationMs)),
      ...(input.request ? { request: input.request } : {}),
      ...(input.response ? { response: input.response } : {}),
      ...(input.artifact ? { artifact: input.artifact } : {}),
      ...pickHostStamps(input),
      ...(input.error ? { error: input.error.slice(0, 1024) } : {}),
      ...(input.errorCode ? { errorCode: input.errorCode } : {}),
    }
    const rec: VerifyTranscriptRecord = { ...unsigned, signature: this.sign(unsigned) }
    this.records.set(exchangeId, rec)
    this.storeBody(this.bodies, exchangeId, input.body)
    this.storeBody(this.requestBodies, exchangeId, input.rawRequestBody)
    if (this.records.size > MAX_TRANSCRIPT_EXCHANGES) {
      const oldest = this.records.keys().next().value
      if (oldest !== undefined) { this.records.delete(oldest); this.bodies.delete(oldest); this.requestBodies.delete(oldest) }
    }
    return rec
  }

  /** R3-16 / R3-05 S5: Persist post-send exchange-bound host stamps (strict 5-key allowlist). */
  updateHostStamps(exchangeId: string, stamps: Partial<HostStampFields>): VerifyTranscriptRecord | null {
    const existing = this.records.get(exchangeId)
    if (!existing) return null
    const { signature: _sig, ...rest } = existing
    const unsigned: Omit<VerifyTranscriptRecord, 'signature'> = { ...rest, ...pickHostStamps(stamps, true) }
    const updated: VerifyTranscriptRecord = { ...unsigned, signature: this.sign(unsigned) }
    this.records.set(exchangeId, updated)
    return updated
  }

  get(id: string): VerifyTranscriptRecord | undefined { return this.records.get(id) }
  body(id: string): string | undefined { return this.bodies.get(id) }
  requestBody(id: string): string | undefined { return this.requestBodies.get(id) }
  list(): VerifyTranscriptRecord[] { return [...this.records.values()] }
  beginInFlight(input: { method: string; pathAndQuery?: string; origin?: string; startedAt: number }): string {
    const id = `inflight-${++this.inFlightSeq}`, entry = { id, method: input.method.toUpperCase(), pathAndQuery: input.pathAndQuery || '/', startedAt: Number.isFinite(input.startedAt) ? input.startedAt : 0 }
    this.inFlight.set(id, input.origin ? { ...entry, origin: input.origin } : entry); return id
  }
  endInFlight(id: string): void { this.inFlight.delete(id) }
  listInFlight(): ReadonlyArray<{ id: string; method: string; pathAndQuery: string; origin?: string; startedAt: number }> { return [...this.inFlight.values()] }

  summaries(): TranscriptSummary[] {
    return this.list().map(r => {
      const method = r.request?.method ?? null
      const role = r.request?.sessionRole ?? (r.op === 'oob'
        ? ((method && Object.hasOwn(OOB_ROLES, method) ? OOB_ROLES[method] : undefined) ?? 'oob_check')
        : r.op === 'browser' || r.op === 'race' ? r.op : 'setup')
      return {
        exchangeId: r.exchangeId, seq: r.seq, op: r.op, method,
        pathAndQuery: r.request?.pathAndQuery ?? null, origin: r.request?.origin ?? null,
        status: recordStatus(r), durationMs: r.durationMs, error: r.error ?? null, signature: r.signature, role,
        personaHandle: r.request?.personaHandle ?? null,
        ...(r.artifact?.hit !== undefined ? { hit: r.artifact.hit } : {}),
      }
    })
  }

  digest(): string {
    const h = createHmac('sha256', this.secret)
    for (const r of this.list()) h.update(r.signature).update('\0')
    for (const c of this.compositeVerifications.values()) h.update(c.signature).update('\0')
    return h.digest('hex')
  }

  verifySignatures(): boolean {
    const ok = (s: string, e: string) => s.length === e.length && timingSafeEqual(Buffer.from(s), Buffer.from(e))
    for (const { signature, ...u } of this.records.values()) if (!ok(signature, this.sign(u))) return false
    for (const { signature, ...u } of this.compositeVerifications.values()) if (!ok(signature, this.signComp(u))) return false
    return true
  }
}

type ExClaim = { exchangeId: string; message?: string }
type ArmPair = { controlIds: string[]; variantIds: string[]; message?: string }

export type VerifyClaim =
  | (ExClaim & { kind: 'status'; expected: number | number[] })
  | (ExClaim & { kind: 'header'; name: string; equals?: string; matches?: string; absent?: boolean })
  | (ExClaim & { kind: 'body_contains'; text: string; absent?: boolean; vulnClass?: string; controlRequestBody?: unknown; probeRequestBody?: unknown })
  | (ExClaim & { kind: 'jsonpath'; path: string; equals?: unknown; matches?: string; exists?: boolean })
  | (ExClaim & { kind: 'css'; selector: string; exists?: boolean; count?: number; textEquals?: string; textContains?: string })
  | (ExClaim & { kind: 'dom_sentinel'; sentinel: string; mode?: 'source' | 'executed' })
  | (ExClaim & { kind: 'oob'; expectHit?: boolean })
  | (ArmPair & { kind: 'timing'; minPairs?: number; maxPValue?: number })
  | (ArmPair & { kind: 'structural_diff'; minRounds?: number; minDeltaTokens?: number; maxSimilarity?: number })
  | {
      kind: 'race'; exchangeIds: string[]; burstExchangeIds?: string[]
      baselineExchangeId?: string; postExchangeId?: string; serialExchangeIds?: string[]
      serialPreExchangeId?: string; serialPostExchangeId?: string
      balanceField?: string; capField?: string; unitDebit?: number; vulnClass?: string; requestBody?: unknown
      mode?: 'h2-single-packet' | 'http1-fallback'; minDistinctOutcomes?: number; expectAllSuccess?: boolean; message?: string
    }
  | (ActorMaps & {
      kind: 'impact'; impactClass: ImpactClass; vulnClass?: string; probeExchangeId: string
      controlExchangeIds?: string[]; beforeExchangeId?: string; afterExchangeId?: string
      requiredRole?: string; resourceTenant?: string; expectControlDenied?: boolean; oracleEvents?: string[]
      requestBody?: unknown; ambient?: { kind: AmbientAuth; sameSite?: string }; message?: string
    })
  | (ActorMaps & {
      kind: 'boundary'; boundaryClass: BoundaryClass; vulnClass?: string
      controlExchangeId: string; probeExchangeId: string; expectControlDenied?: boolean
      controlRequestBody?: unknown; probeRequestBody?: unknown; message?: string
    })
  | (ActorMaps & {
      kind: 'mfa'; enrolledExchangeId: string; preChallengeExchangeId: string
      postChallengeExchangeId: string; challengeExchangeId?: string; message?: string
    })
  | {
      kind: 'composite_receipt'; verificationId?: string; chainId: string; terminalVulnClass: string
      cwe?: string; route?: string; exchangeIds: string[]; terminalExchangeId?: string
      replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'; hopCount?: number
      compositeReceipt?: Record<string, unknown>; rejectedBy?: string | null
      missingEvidence?: string[]; reason?: string; message?: string
    }
  | {
      kind: 'host_evaluated_expression'; vulnClass?: string
      controlIds: string[]; probeIds: string[]; hostMintedChallengeIds: string[]; message?: string
    }

export interface VerifyScriptResult {
  sdk?: string; nonce?: string; title?: string; severity?: string; description?: string; claims: VerifyClaim[]
}
export interface VerifyClaimCheck {
  claim: VerifyClaim; passed: boolean; detail: string; observed?: Record<string, unknown>
}
export interface VerifyOracleResult {
  passed: boolean; checks: VerifyClaimCheck[]; failures: string[]; transcriptDigest: string
  rejectedBy?: string | null; missingEvidence?: string[]
  transcriptSummary?: TranscriptSummary[]; endpoint?: string | null
}
export interface VerifyClaimContext {
  canary?: VerifyCanaryBroker; allowedExchangeIds?: ReadonlySet<string>
  claimedImpact?: ImpactClass; claimedBoundary?: BoundaryClass
  factLog?: HostFactLog; runId?: string
  cwe?: string | null; category?: string | null; title?: string | null
  description?: string | null; injectionFamily?: InjectionFamily | null
}
export interface VerifyCanaryCheck {
  found: boolean; hit: boolean; triggered: boolean
  hits: Array<{ protocol: string; token: string; remoteIp?: string; timestamp?: number }>
  detail?: Record<string, unknown> | null
}
export interface VerifyOobSubscriptionView {
  id: string; token?: string; status?: string
  createdAt?: number; expiresAt?: number; windowMs?: number; immediateMs?: number
}
type OobCallbackView = { receivedAt?: number; token?: string; detail?: Record<string, unknown> | null }
export interface VerifyOobAwaitView { matched: boolean; callback: OobCallbackView | null }
export interface VerifyOobPromotionView { subscription: { id: string; token?: string }; callback: OobCallbackView }
export interface VerifyCanaryBroker {
  mintCanary(runId: string, label: string, origin?: string, options?: { assignmentId?: string }): {
    token: string; httpUrl: string; url: string; dnsHost: string; label?: string
  }
  checkCanary(token: string, options?: { runId?: string }): VerifyCanaryCheck
  subscribe?(input: {
    runId: string; assignmentId: string; canaryId: string; token: string
    artifact?: string; immediateMs?: number; windowMs?: number
  }): VerifyOobSubscriptionView
  awaitAny?(
    query: { token?: string; canaryId?: string; runId?: string; assignmentId?: string },
    options?: { timeoutMs?: number; pollMs?: number },
  ): Promise<VerifyOobAwaitView>
  promoteLate?(options?: { runId?: string; now?: number }): VerifyOobPromotionView[]
}

// Assertion primitives
const GX_ID_RE = /\bgx-[0-9a-f-]{8,64}\b/gi
const REDACTED_TOKEN_RE = /\[redacted(?::[^\]]{1,128})?\]/gi
const CAP_HANDLE_RE = /\bcap:[A-Za-z0-9_.:-]{1,128}\b/g
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi
const LONG_HEX_RE = /\b[0-9a-f]{16,256}\b/gi
const ISO_TS_RE = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z?/g
const STANDARD_ID_PREFIXES: ReadonlySet<string> = new Set([
  'cwe', 'cve', 'rfc', 'iso', 'sha', 'aes', 'rsa', 'hmac', 'http', 'https', 'utf', 'tls', 'jwt',
])
const IDENTIFIER_RUN_RE = /[A-Za-z0-9_-]+/g
export const MAX_DYNAMIC_NORMALIZE_LENGTH = 4_096
const MAX_OBSERVED_STRING_LENGTH = 2_048

const hasDigit = (s: string) => /\d/.test(s)
const isAlphaPrefix = (s: string) =>
  s.length >= 2 && s.length <= 12 && /^[A-Za-z]+$/.test(s) && !STANDARD_ID_PREFIXES.has(s.toLowerCase())

function normalizeDynamicIds(input: string): string {
  return input.replace(IDENTIFIER_RUN_RE, token => {
    if (token.length < 6 || !hasDigit(token) || (!token.includes('_') && !token.includes('-'))) return token
    const parts = token.split(/([_-])/)
    if (parts.length < 3) return token
    let out = '', changed = false
    for (let i = 0; i < parts.length; i += 2) {
      const seg = parts[i]!
      if (isAlphaPrefix(seg) && i + 2 < parts.length) {
        const next = parts[i + 2]!, third = i + 4 < parts.length ? parts[i + 4]! : ''
        if (i + 4 < parts.length && third.length >= 2 && (/^\d/.test(next) || (hasDigit(next) && hasDigit(third)))) {
          out += '<id>' + (parts[i + 5] ?? ''); changed = true; i += 4; continue
        }
        if (next.length >= 3 && hasDigit(next)) { out += '<id>' + (parts[i + 3] ?? ''); changed = true; i += 2; continue }
      }
      out += seg + (parts[i + 1] ?? '')
    }
    return changed ? out : token
  })
}

const normalizeDynamicBounded = (s: string): string => normalizeDynamicIds(
  s.replace(GX_ID_RE, '<gx>').replace(REDACTED_TOKEN_RE, '<redacted>').replace(CAP_HANDLE_RE, '<cap>')
    .replace(UUID_RE, '<uuid>').replace(ISO_TS_RE, '<ts>').replace(LONG_HEX_RE, '<hex>'),
)

export function normalizeDynamic(input: string, nonce?: string): string {
  if (!input) return input
  const out = nonce ? input.split(nonce).join('<nonce>') : input
  if (out.length <= MAX_DYNAMIC_NORMALIZE_LENGTH) return normalizeDynamicBounded(out)
  const digest = createHash('sha256').update(out).digest('hex').slice(0, 16)
  return `${normalizeDynamicBounded(out.slice(0, MAX_DYNAMIC_NORMALIZE_LENGTH))}...<sha256:${digest}:${out.length}>`
}

export function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null
}

const isStr = (v: unknown): v is string => typeof v === 'string'
const isStrArr = (v: unknown, min = 0): v is string[] => Array.isArray(v) && v.length >= min && v.every(isStr)
const isOptStrArr = (v: unknown): boolean => v === undefined || isStrArr(v)
const SINGLE_EX_STR: Readonly<StrMap> = {
  header: 'name', body_contains: 'text', jsonpath: 'path', css: 'selector', dom_sentinel: 'sentinel',
}

function isClaim(value: unknown): value is VerifyClaim {
  const r = asRecord(value)
  if (!r || !isStr(r.kind)) return false
  if (Object.hasOwn(SINGLE_EX_STR, r.kind)) return isStr(r.exchangeId) && isStr(r[SINGLE_EX_STR[r.kind]!])
  switch (r.kind) {
    case 'status':
      return isStr(r.exchangeId) &&
        (typeof r.expected === 'number' || (Array.isArray(r.expected) && r.expected.every(n => typeof n === 'number')))
    case 'oob': return isStr(r.exchangeId)
    case 'timing': case 'structural_diff': return isStrArr(r.controlIds) && isStrArr(r.variantIds)
    case 'race': return isStrArr(r.exchangeIds, 2)
    case 'impact':
      return isStr(r.probeExchangeId) && isStr(r.impactClass) && isRegisteredImpactClass(r.impactClass) &&
        isOptStrArr(r.controlExchangeIds) && isOptStrArr(r.oracleEvents)
    case 'boundary':
      return isStr(r.controlExchangeId) && isStr(r.probeExchangeId) && (r.boundaryClass === 'auth' || r.boundaryClass === 'access')
    case 'mfa':
      return isStr(r.enrolledExchangeId) && isStr(r.preChallengeExchangeId) && isStr(r.postChallengeExchangeId)
    case 'composite_receipt': return isStr(r.chainId) && isStr(r.terminalVulnClass) && isStrArr(r.exchangeIds)
    case 'host_evaluated_expression':
      return isStrArr(r.controlIds, 1) && isStrArr(r.probeIds, 1) && isStrArr(r.hostMintedChallengeIds, 1)
    default: return false
  }
}

export function parseVerifyScriptResult(value: unknown): VerifyScriptResult {
  const r = asRecord(value)
  if (!r) throw new Error('Verification script result must be a JSON object.')
  if (!Array.isArray(r.claims)) throw new Error('Verification script result is missing a claims array.')
  if (r.claims.length === 0) throw new Error('Verification script returned no claims; stdout alone can never confirm a finding.')
  if (r.claims.length > MAX_CLAIMS) throw new Error(`Verification script returned more than ${MAX_CLAIMS} claims.`)
  const claims = r.claims.filter(isClaim)
  if (claims.length !== r.claims.length) throw new Error('Verification script returned an unsupported claim shape.')
  return {
    ...(isStr(r.sdk) ? { sdk: r.sdk } : {}), ...(isStr(r.nonce) ? { nonce: r.nonce } : {}),
    ...(isStr(r.title) ? { title: r.title.slice(0, 300) } : {}),
    ...(isStr(r.severity) ? { severity: r.severity.slice(0, 32) } : {}),
    ...(isStr(r.description) ? { description: r.description.slice(0, 4000) } : {}),
    claims,
  }
}

function parseJsonPath(path: string): Array<string | number> {
  const trimmed = path.trim().replace(/^\$\.?/, '')
  if (!trimmed) return []
  const parts: Array<string | number> = []
  for (const raw of trimmed.split('.')) {
    if (!raw) continue
    const br = raw.indexOf('[')
    const head = br === -1 ? raw : raw.slice(0, br)
    if (head) parts.push(head)
    if (br !== -1) {
      const re = /\[(\d+|\*)\]/g
      for (let m: RegExpExecArray | null; (m = re.exec(raw.slice(br)));) parts.push(m[1] === '*' ? '*' : Number(m[1]))
    }
  }
  return parts
}

export function evaluateJsonPath(value: unknown, path: string): { found: boolean; value?: unknown; count?: number } {
  let cur: unknown = value
  for (const part of parseJsonPath(path)) {
    if (part === '*') {
      if (Array.isArray(cur)) return { found: cur.length > 0, value: cur, count: cur.length }
      if (cur && typeof cur === 'object') {
        const vals = Object.values(cur as Record<string, unknown>)
        return { found: vals.length > 0, value: vals, count: vals.length }
      }
      return { found: false }
    }
    if (typeof part === 'number') {
      if (!Array.isArray(cur) || cur.length <= part) return { found: false }
      cur = cur[part]; continue
    }
    if (!cur || typeof cur !== 'object' || !Object.hasOwn(cur, part)) return { found: false }
    cur = (cur as Record<string, unknown>)[part]
    if (cur === undefined) return { found: false }
  }
  return { found: true, value: cur }
}

interface ParsedElement { tag: string; attrs: StrMap; id?: string; classes: string[]; text: string }
type SimpleSelector = { tag?: string; id?: string; classes: string[]; attrs: Array<{ name: string; value?: string }> }

const HTML_ENTITIES: Readonly<StrMap> = { '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&amp;': '&' }
const decodeEntities = (t: string) => t.replace(/&(?:lt|gt|quot|#39|amp);/g, m => HTML_ENTITIES[m] ?? m)

function scanElements(html: string): ParsedElement[] {
  const out: ParsedElement[] = []
  const tagRe = /<([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g
  for (let m: RegExpExecArray | null; (m = tagRe.exec(html));) {
    const tag = m[1].toLowerCase(), attrs: StrMap = Object.create(null)
    const attrRe = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/g
    for (let a: RegExpExecArray | null; (a = attrRe.exec(m[2]));) attrs[a[1].toLowerCase()] = a[3] ?? a[4] ?? a[5] ?? ''
    const close = html.indexOf(`</${tag}>`, tagRe.lastIndex)
    const inner = close === -1 ? '' : html.slice(tagRe.lastIndex, close).replace(/<[^>]*>/g, '')
    out.push({
      tag, attrs, ...(attrs.id ? { id: attrs.id } : {}),
      classes: (attrs.class ?? '').split(/\s+/).filter(Boolean),
      text: decodeEntities(inner).replace(/\s+/g, ' ').trim(),
    })
  }
  return out
}

function parseSelector(selector: string): SimpleSelector | null {
  const s = selector.trim()
  if (!s || /\s[>+~]\s/.test(s)) return null
  const simple = /^([a-zA-Z][a-zA-Z0-9-]*)?((?:[#.][A-Za-z0-9_-]+)*)((?:\[[^\]]+\])*)$/.exec(s)
  if (!simple) return null
  const classes: string[] = [], attrs: Array<{ name: string; value?: string }> = []
  let id: string | undefined
  const tokRe = /([#.])([A-Za-z0-9_-]+)/g
  for (let t: RegExpExecArray | null; (t = tokRe.exec(simple[2] ?? ''));) {
    if (t[1] === '#') id = t[2]; else classes.push(t[2])
  }
  const attrRe = /\[([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]+)))?\]/g
  for (let a: RegExpExecArray | null; (a = attrRe.exec(simple[3] ?? ''));) {
    const val = a[2] ?? a[3] ?? a[4]
    attrs.push({ name: a[1].toLowerCase(), ...(val ? { value: val } : {}) })
  }
  return { ...(simple[1] ? { tag: simple[1].toLowerCase() } : {}), ...(id ? { id } : {}), classes, attrs }
}

function matchesSelector(el: ParsedElement, sel: SimpleSelector): boolean {
  if ((sel.tag && el.tag !== sel.tag) || (sel.id && el.id !== sel.id)) return false
  if (sel.classes.some(c => !el.classes.includes(c))) return false
  for (const a of sel.attrs) {
    if (!Object.hasOwn(el.attrs, a.name)) return false
    const v = el.attrs[a.name]
    if (v === undefined || (a.value !== undefined && v !== a.value)) return false
  }
  return true
}

function median(values: number[]): number {
  if (values.length === 0) return 0
  const s = [...values].sort((a, b) => a - b), mid = Math.floor(s.length / 2)
  return s.length % 2 === 0 ? (s[mid - 1] + s[mid]) / 2 : s[mid]
}
const mad = (v: number[]): number => (v.length === 0 ? 0 : (() => { const m = median(v); return median(v.map(x => Math.abs(x - m))) })())

function erf(x: number): number {
  const s = x < 0 ? -1 : 1, ax = Math.abs(x), t = 1 / (1 + 0.3275911 * ax)
  return s * (1 - (((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t) * Math.exp(-ax * ax))
}
const normalCdf = (z: number): number => 0.5 * (1 + erf(z / Math.SQRT2))

export interface MannWhitneyResult {
  u: number; pValue: number; n1: number; n2: number
  medianControl: number; medianVariant: number; madControl: number; madVariant: number; separation: number
}

export function mannWhitneyU(control: number[], variant: number[]): MannWhitneyResult {
  const n1 = control.length, n2 = variant.length
  const tagged = [...control.map(v => ({ v, g: 0 })), ...variant.map(v => ({ v, g: 1 }))].sort((a, b) => a.v - b.v)
  const ranks = new Array<number>(tagged.length), tieSizes: number[] = []
  for (let i = 0; i < tagged.length;) {
    let j = i
    while (j + 1 < tagged.length && tagged[j + 1].v === tagged[i].v) j += 1
    const rank = (i + j + 2) / 2
    for (let k = i; k <= j; k += 1) ranks[k] = rank
    if (j > i) tieSizes.push(j - i + 1)
    i = j + 1
  }
  let r1 = 0
  for (let k = 0; k < tagged.length; k += 1) if (tagged[k].g === 0) r1 += ranks[k]
  const u1 = r1 - (n1 * (n1 + 1)) / 2, u = Math.min(u1, n1 * n2 - u1), total = n1 + n2
  const tieTerm = tieSizes.reduce((sum, sz) => sum + (sz ** 3 - sz), 0)
  const sigmaSq = (n1 * n2 / 12) * ((total + 1) - (total > 1 ? tieTerm / (total * (total - 1)) : 0))
  const z = (u - (n1 * n2) / 2 + 0.5) / Math.sqrt(Math.max(sigmaSq, 1e-9))
  const pValue = Math.max(0, Math.min(1, 2 * (1 - normalCdf(Math.abs(z)))))
  const medianControl = median(control), medianVariant = median(variant)
  const madControl = mad(control), madVariant = mad(variant)
  const denom = Math.max(((madControl + madVariant) / 2) * 1.4826, 1)
  return { u, pValue, n1, n2, medianControl, medianVariant, madControl, madVariant, separation: (medianVariant - medianControl) / denom }
}

type ObservedHeader = { kind: 'missing' } | { kind: 'value'; value: string } | { kind: 'ambiguous'; reason: string }

function observedHeader(record: VerifyTranscriptRecord, name: string): ObservedHeader {
  const wanted = name.toLowerCase(), headers = record.response?.headers
  if (!headers || typeof headers !== 'object') return { kind: 'missing' }
  let matched: string | undefined
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() !== wanted) continue
    const raw: unknown = Object.hasOwn(headers, key) ? headers[key] : undefined
    if (typeof raw !== 'string') return { kind: 'ambiguous', reason: `header ${name} has non-string value` }
    if (matched !== undefined) return { kind: 'ambiguous', reason: `header ${name} has duplicate case-variant entries` }
    matched = raw
  }
  return matched === undefined ? { kind: 'missing' } : { kind: 'value', value: matched }
}

export const sameSiteFromRecord = (record: VerifyTranscriptRecord | undefined): string | null =>
  deriveRecordAuthMeta(record).sameSite

const parseJsonBody = (body: string | undefined): unknown => {
  if (!body?.trim()) return undefined
  try { return JSON.parse(body) } catch { return undefined }
}
const recordStatus = (r: VerifyTranscriptRecord | null | undefined): number | null =>
  r?.response?.status != null && Number.isFinite(Number(r.response.status)) ? Number(r.response.status) : null
const hasOkStatus = (r: VerifyTranscriptRecord | null | undefined): boolean => isHttp2xx(recordStatus(r))
const isHttpOp = (op: VerifyExchangeOp): boolean => op === 'http' || op === 'http2' || op === 'race'
const mkCheck = (
  claim: VerifyClaim, passed: boolean, detail: string, observed?: Record<string, unknown>,
): VerifyClaimCheck => (observed ? { claim, passed, detail, observed } : { claim, passed, detail })
const failCheck = (claim: VerifyClaim, detail: string, observed?: Record<string, unknown>): VerifyClaimCheck =>
  mkCheck(claim, false, detail, observed)

function requireAllowedRecord(
  store: TranscriptStore, ctx: VerifyClaimContext, id: string,
): VerifyTranscriptRecord | null {
  return (!ctx.allowedExchangeIds || ctx.allowedExchangeIds.has(id)) ? (store.get(id) ?? null) : null
}

function collectResponseRecords(
  store: TranscriptStore, ctx: VerifyClaimContext, ids: readonly string[],
): { records: VerifyTranscriptRecord[]; missingId: string | null } {
  const records: VerifyTranscriptRecord[] = []
  for (const id of ids) {
    const r = requireAllowedRecord(store, ctx, id)
    if (!r?.response) return { records, missingId: id }
    records.push(r)
  }
  return { records, missingId: null }
}

function toTranscriptStep(
  store: TranscriptStore, id: string, arm: ImpactStep['arm'],
  opts?: { factLog?: HostFactLog; defaultSameSite?: string | null },
): ImpactStep | null {
  const hostFact = opts?.factLog?.getExchange(id)
  if (hostFact) {
    const step = opts?.factLog?.toImpactStep(id, { arm })
    return step ? ({ ...step, seq: hostFact.seq } as ImpactStep & { seq: number }) : null
  }
  const rec = store.get(id)
  if (!rec) return null
  const body = store.body(id), json = parseJsonBody(body), req = rec.request, handle = req?.personaHandle ?? null
  // H-13 / R3-19: Strictly host-derived role, tenant, auth, SameSite, and request body.
  const idn = resolvePersonaIdentity({
    roleLabel: req?.actorRoleLabel ?? null, tenantRef: req?.actorTenant ?? null,
    privilege: req?.actorPrivilege ?? null, handle,
  })
  const hFallback = Boolean(handle) &&
    ((idn.role === null && req?.actorPrivilege === undefined) || (idn.tenant === null && req?.actorTenant === undefined))
  const hIdn = hFallback ? resolvePersonaIdentity({ roleLabel: handle, handle }) : null
  const role = idn.role ?? (req?.actorPrivilege === undefined ? hIdn?.role ?? null : null)
  const tenant = idn.tenant ?? (req?.actorTenant === undefined ? hIdn?.tenant ?? null : null)
  const authMeta = deriveRecordAuthMeta(rec), hostAuth = authMeta.ambientAuth
  const hostSameSite = authMeta.sameSite ??
    (hostAuth === 'cookie' && !authMeta.placement.mixed ? (opts?.defaultSameSite ?? null) : null)
  const rawReq = store.requestBody(id)
  const requestJson = rawReq !== undefined ? (parseJsonBody(rawReq) ?? rawReq) : undefined
  const actor: ActorIdentity = { handle, role, tenant, auth: hostAuth, sameSite: hostSameSite }
  return {
    id, ...(req?.origin ? { origin: req.origin } : {}), arm,
    method: (req?.method ?? 'GET').toUpperCase(),
    route: (req?.pathAndQuery ?? '/').split('?')[0].replace(/\/+$/, '').toLowerCase() || '/',
    pathAndQuery: req?.pathAndQuery ?? '/', status: recordStatus(rec), actor,
    ...(json !== undefined ? { json } : {}), body: body ?? '',
    ...(requestJson !== undefined ? { requestJson } : {}),
    requestHeaders: req?.headers ?? null, responseHeaders: rec.response?.headers ?? null,
    durationMs: rec.durationMs, startedAt: rec.startedAt, endedAt: rec.startedAt + Math.max(0, rec.durationMs),
    ...(rec.seq !== undefined ? { seq: rec.seq } : {}),
  } as ImpactStep & { seq: number }
}

function buildSortedSteps(
  store: TranscriptStore, entries: ReadonlyArray<readonly [string | undefined, ImpactStep['arm']]>,
  opts: { factLog?: HostFactLog; defaultSameSite?: string | null },
): ImpactStep[] {
  const steps: ImpactStep[] = []
  for (const [id, arm] of entries) {
    const s = id ? toTranscriptStep(store, id, arm, opts) : null
    if (s) steps.push(s)
  }
  return steps.sort((a, b) => ((a as unknown as { seq?: number }).seq ?? 0) - ((b as unknown as { seq?: number }).seq ?? 0))
}

export const STANDALONE_TERMINAL_IMPACT_HINT =
  'terminal_impact_unproven: creating or fetching an intermediate draft/queued/pending object or handle stub ' +
  'is NOT terminal security impact — prove unauthorized cross-tenant data exposure, privileged state ' +
  'settlement/approval, economic conservation violation, or chain the intermediate capability via ' +
  'ctx.seal_capability + ctx.prove_composite.'

type StubDetection = { isStub: boolean; pureJobStub: boolean; state: string | null }
const NO_STUB: StubDetection = { isStub: false, pureJobStub: false, state: null }
const stubRejection = (claim: VerifyClaim, state: string | null, base: Record<string, unknown> = {}): VerifyClaimCheck =>
  failCheck(claim, STANDALONE_TERMINAL_IMPACT_HINT, {
    ...base, intermediateStub: true, stubState: state, rejectedBy: 'terminal_impact_unproven',
  })

function inspectStub(
  rec: VerifyTranscriptRecord | undefined, body: string | undefined, readbackMode: boolean, beforeBody?: string,
): StubDetection {
  const status = recordStatus(rec)
  if (!rec || !isHttp2xx(status)) return NO_STUB
  const json = parseJsonBody(body), method = (rec.request?.method ?? 'GET').toUpperCase()
  const reqMethod = readbackMode ? rec.request?.method : method
  const reqPath = readbackMode ? rec.request?.pathAndQuery : (rec.request?.pathAndQuery ?? '')
  if (isJobOrHandleStub(json, body, status!, reqMethod, reqPath)) {
    return { isStub: true, pureJobStub: true, state: intermediateLifecycleState(json, status!).state ?? 'handle_stub' }
  }
  if (readbackMode) {
    const beforeJson = parseJsonBody(beforeBody)
    const beforeFlat = beforeJson && typeof beforeJson === 'object' ? flattenJson(beforeJson) : new Map<string, string>()
    const { state, existingMutated } = intermediateLifecycleState(json, status!, beforeFlat)
    return state && !existingMutated ? { isStub: true, pureJobStub: false, state } : NO_STUB
  }
  if (method === 'POST' || method === 'PUT') {
    const { state } = intermediateLifecycleState(json, status!)
    if (state) return { isStub: true, pureJobStub: false, state }
  }
  return NO_STUB
}

export function detectIntermediateStub(rec: VerifyTranscriptRecord | undefined, body: string | undefined): StubDetection {
  return inspectStub(rec, body, false)
}

const afterReadbackIsIntermediateOnly = (
  beforeBody: string | undefined, afterRec: VerifyTranscriptRecord | undefined, afterBody: string | undefined,
): StubDetection => inspectStub(afterRec, afterBody, true, beforeBody)

function probeHasForeignScopeField(probe: ImpactStep): boolean {
  if (!probe.json || typeof probe.json !== 'object') return false
  const pt = probe.actor.tenant?.toLowerCase() ?? null, ph = probe.actor.handle?.toLowerCase() ?? null
  for (const [path, raw] of flattenJson(probe.json)) {
    const leaf = (path.replace(/\[\d+\]/g, '').split('.').pop() ?? '').toLowerCase(), val = raw.trim().toLowerCase()
    if (!val || val === 'null') continue
    if ((/^(?:tenant|org|organization|workspace)(?:_?id|slug)?$/.test(leaf) && pt && val !== pt) ||
        (/^(?:owner|user)(?:_?id)?$/.test(leaf) && ph && val !== ph)) return true
  }
  return false
}

function evaluateBoundaryClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'boundary' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  if (!requireAllowedRecord(store, ctx, claim.controlExchangeId)) {
    return failCheck(claim, `Unknown control exchange ${claim.controlExchangeId} for a boundary claim.`)
  }
  if (!requireAllowedRecord(store, ctx, claim.probeExchangeId)) {
    return failCheck(claim, `Unknown probe exchange ${claim.probeExchangeId} for a boundary claim.`)
  }
  const opts = { factLog: ctx.factLog }
  const control = toTranscriptStep(store, claim.controlExchangeId, 'control', opts)
  const probe = toTranscriptStep(store, claim.probeExchangeId, 'probe', opts)
  if (!control || !probe) return failCheck(claim, 'Boundary claim references an unreadable exchange.')
  const derivedErr = derivedCredentialClaimError(store, probe)
  if (derivedErr) return failCheck(claim, derivedErr, { rejectedBy: 'derived_credential_requires_composite' })
  const ma = assessMissingAuthenticationClaim(claim,
    () => buildAllTranscriptSteps(store, opts).filter(s => requireAllowedRecord(store, ctx, s.id)), ctx.factLog)
  if (ma) return mkCheck(claim, ma.confirmed, ma.reason, ma.evidence)
  const res = assessBoundary({
    boundaryClass: claim.boundaryClass, impactClass: claim.boundaryClass === 'access' ? 'authorization' : 'other',
    steps: [control, probe], expectControlDenied: claim.expectControlDenied,
  })
  if (res.required && res.satisfied) {
    const stub = detectIntermediateStub(store.get(claim.probeExchangeId), store.body(claim.probeExchangeId))
    if (stub.isStub) return stubRejection(claim, stub.state, res.evidence)
    const ctlProv = ctx.factLog?.getExchange(claim.controlExchangeId)?.wireCredentialProvenance
    const prbProv = ctx.factLog?.getExchange(claim.probeExchangeId)?.wireCredentialProvenance
    const ctlCheck = assertLegitimateControl({
      spec: DEFAULT_ORACLE_SPEC_REGISTRY.get(claim.boundaryClass === 'access' ? 'impact:authorization' : 'auth_bypass')!,
      control: impactStepToControlExchange(control, ctlProv), probe: impactStepToControlExchange(probe, prbProv),
      boundaryClass: claim.boundaryClass, requireAnonymousAblation: false,
    })
    if (!ctlCheck.ok) {
      return failCheck(claim, ctlCheck.reason, { ...res.evidence, rejectedBy: ctlCheck.rejectedBy ?? 'self_sabotaged_control' })
    }
    const selfMinted = isSelfMintedAuthBypassProbe(claim.boundaryClass, probe.actor.handle, prbProv)
    const anonCtrl = !control.actor.handle && control.actor.auth === 'unknown'
    const authProbe = !selfMinted && (Boolean(probe.actor.handle) || probe.actor.auth !== 'unknown')
    if (anonCtrl && authProbe && (claim.boundaryClass === 'auth' || isMutatingMethod(probe.method) ||
        (!hasForeignTenantOrOwnerDisclosure([control, probe], probe, null) && !probeHasForeignScopeField(probe)))) {
      return failCheck(
        claim,
        'Anon-control boundary claim rejected: an unauthenticated 401/403 control only proves login ' +
          'enforcement, not an auth/authz crossing without foreign-tenant or foreign-owner disclosure.',
        { ...res.evidence, anonControlAuthz: true, rejectedBy: 'anon_control_authz' },
      )
    }
  }
  return mkCheck(claim, res.required && res.satisfied, res.reason, res.evidence)
}

function evaluateMfaClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'mfa' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const entries: Array<readonly [string | undefined, ImpactStep['arm']]> = [
    [claim.enrolledExchangeId, 'control'], [claim.preChallengeExchangeId, 'control'],
    [claim.challengeExchangeId, 'probe'], [claim.postChallengeExchangeId, 'probe'],
  ]
  for (const [id] of entries) {
    if (id && !requireAllowedRecord(store, ctx, id)) return failCheck(claim, `Unknown MFA exchange ${id}.`)
  }
  const res = assessMfaBypass({ impactClass: 'other', steps: buildSortedSteps(store, entries, { factLog: ctx.factLog }) })
  return mkCheck(claim, res.required && res.satisfied, res.reason, res.evidence)
}

function buildAllTranscriptSteps(store: TranscriptStore, opts: { factLog?: HostFactLog; defaultSameSite?: string | null }): ImpactStep[] {
  const out: ImpactStep[] = [], seen = new Set<string>(), seqOf = (s: ImpactStep) => (s as unknown as { seq?: number }).seq
  let maxSeq = 0
  for (const fact of opts.factLog?.orderedExchanges() ?? []) {
    if (fact.op && !isHttpOp(fact.op as VerifyExchangeOp) && fact.op !== 'browser') continue
    const step = opts.factLog!.toImpactStep(fact.exchangeId), m = fact.op === 'browser' ? { method: 'BROWSER' } : {}
    if (step) { maxSeq = Math.max(maxSeq, fact.seq); out.push({ ...step, ...m, seq: fact.seq } as ImpactStep & { seq: number }); seen.add(fact.exchangeId) }
  }
  for (const r of store.list()) {
    if (seen.has(r.exchangeId) || !r.request || (!isHttpOp(r.op) && r.op !== 'browser')) continue
    const s = toTranscriptStep(store, r.exchangeId, resolveCanonicalArm(r.request.sessionRole), opts), m = r.op === 'browser' ? { method: 'BROWSER' } : {}
    if (!s) continue
    const raw = seqOf(s), seq = typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? raw : ++maxSeq
    maxSeq = Math.max(maxSeq, seq); out.push({ ...s, ...m, seq } as ImpactStep & { seq: number }); seen.add(r.exchangeId)
  }
  for (const f of store.listInFlight()) {
    const route = f.pathAndQuery.split('?')[0].replace(/\/+$/, '').toLowerCase() || '/'
    const actor: ActorIdentity = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }
    out.push({ id: f.id, ...(f.origin ? { origin: f.origin } : {}), arm: 'probe', method: f.method, route, pathAndQuery: f.pathAndQuery, status: null, actor, startedAt: f.startedAt, endedAt: Number.MAX_SAFE_INTEGER, seq: ++maxSeq } as ImpactStep & { seq: number })
  }
  return out.sort((a, b) => (seqOf(a) ?? Number.MAX_SAFE_INTEGER) - (seqOf(b) ?? Number.MAX_SAFE_INTEGER))
}

function evaluateImpactClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'impact' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  if (!requireAllowedRecord(store, ctx, claim.probeExchangeId)) {
    return failCheck(claim, `Unknown probe exchange ${claim.probeExchangeId} for an impact claim.`)
  }
  const entries: Array<readonly [string | undefined, ImpactStep['arm']]> = [
    [claim.beforeExchangeId, 'control'], [claim.probeExchangeId, 'probe'],
    ...(claim.controlExchangeIds ?? []).map(id => [id, 'control'] as const), [claim.afterExchangeId, 'control'],
  ]
  const ids = entries.map(([id]) => id).filter((id): id is string => Boolean(id))
  for (const id of ids) if (!requireAllowedRecord(store, ctx, id)) return failCheck(claim, `Unknown exchange ${id} for an impact claim.`)
  const defaultSameSite = deriveRecordAuthMeta(store.get(claim.probeExchangeId), ids.map(id => store.get(id))).sameSite
  const stepOpts = { factLog: ctx.factLog, defaultSameSite }
  const steps = buildSortedSteps(store, entries, stepOpts)
  if ((claim.impactClass === 'injection' || claim.impactClass === 'markup') && steps.some(stepHasRedactedRequestPlane)) {
    return failCheck(claim,
      `Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); anti-reflection for ${claim.impactClass} fails closed.`,
      { rejectedBy: 'redacted_request_plane' })
  }
  const probeRec = store.get(claim.probeExchangeId), derivedProbe = steps.find(s => s.arm === 'probe')
  const derivedErr = DERIVED_BOUNDARY_IMPACTS.has(claim.impactClass) && derivedProbe ? derivedCredentialClaimError(store, derivedProbe) : null
  if (derivedErr) return failCheck(claim, derivedErr, { rejectedBy: 'derived_credential_requires_composite' })
  const res = assessImpactEvidence({
    impactClass: claim.impactClass, steps, allTranscriptSteps: buildAllTranscriptSteps(store, stepOpts),
    requiredRole: null, resourceTenant: null, expectControlDenied: claim.expectControlDenied, oracleEvents: [],
    targetOrigin: probeRec?.request?.origin ?? null,
  })
  if (res.required && res.satisfied &&
      claim.impactClass !== 'injection' && claim.impactClass !== 'markup' && claim.impactClass !== 'csrf') {
    const pStub = detectIntermediateStub(probeRec, store.body(claim.probeExchangeId))
    if (pStub.isStub) {
      const obs = asRecord(res.evidence), crossed = obs?.crossTenant === true || obs?.roleDifferential === true
      const aStub = claim.afterExchangeId
        ? afterReadbackIsIntermediateOnly(
            claim.beforeExchangeId ? store.body(claim.beforeExchangeId) : undefined,
            store.get(claim.afterExchangeId), store.body(claim.afterExchangeId),
          ) : null
      const blocked = aStub
        ? aStub.isStub && ((pStub.pureJobStub && aStub.pureJobStub) || !crossed) : (pStub.pureJobStub || !crossed)
      if (blocked) return stubRejection(claim, aStub?.state ?? pStub.state, res.evidence ?? {})
    }
  }
  return mkCheck(claim, res.required && res.satisfied, res.reason, res.evidence)
}

function claimedExchangeIds(claims: readonly VerifyClaim[], includeImpact = false): string[] {
  const ids = new Set<string>(), add = (xs: readonly string[]) => { for (const x of xs) ids.add(x) }
  for (const c of claims) {
    if (c.kind === 'timing') continue
    if (c.kind === 'impact') {
      if (includeImpact) {
        ids.add(c.probeExchangeId)
        if (c.beforeExchangeId) ids.add(c.beforeExchangeId)
        if (c.afterExchangeId) ids.add(c.afterExchangeId)
        if (c.controlExchangeIds) add(c.controlExchangeIds)
      }
      continue
    }
    if (c.kind === 'structural_diff') { add(c.controlIds); add(c.variantIds); continue }
    if (c.kind === 'host_evaluated_expression') { add(c.controlIds); add(c.probeIds); continue }
    if (c.kind === 'race') {
      add(c.exchangeIds)
      if (c.burstExchangeIds) add(c.burstExchangeIds)
      if (c.baselineExchangeId) ids.add(c.baselineExchangeId)
      if (c.postExchangeId) ids.add(c.postExchangeId)
      if (c.serialPreExchangeId) ids.add(c.serialPreExchangeId)
      if (c.serialPostExchangeId) ids.add(c.serialPostExchangeId)
      if (c.serialExchangeIds) add(c.serialExchangeIds)
      continue
    }
    if (c.kind === 'composite_receipt') { add(c.exchangeIds); continue }
    if (c.kind === 'boundary') { ids.add(c.controlExchangeId); ids.add(c.probeExchangeId); continue }
    if (c.kind === 'mfa') {
      ids.add(c.enrolledExchangeId); ids.add(c.preChallengeExchangeId); ids.add(c.postChallengeExchangeId)
      if (c.challengeExchangeId) ids.add(c.challengeExchangeId)
      continue
    }
    ids.add(c.exchangeId)
  }
  return [...ids]
}

function citedHttpRecords(
  store: TranscriptStore, claims: readonly VerifyClaim[], allowed?: ReadonlySet<string>, includeImpact = false,
): VerifyTranscriptRecord[] {
  return claimedExchangeIds(claims, includeImpact)
    .filter(id => !allowed || allowed.has(id)).map(id => store.get(id))
    .filter((r): r is VerifyTranscriptRecord => Boolean(r?.request && r.response && isHttpOp(r.op)))
}

function claimedSteps(store: TranscriptStore, claims: readonly VerifyClaim[], ctx: VerifyClaimContext): ImpactStep[] {
  const steps: ImpactStep[] = []
  for (const id of claimedExchangeIds(claims)) {
    if (ctx.allowedExchangeIds && !ctx.allowedExchangeIds.has(id)) continue
    const s = toTranscriptStep(store, id, resolveCanonicalArm(store.get(id)?.request?.sessionRole), { factLog: ctx.factLog })
    if (s) steps.push(s)
  }
  return steps
}

function implicitMarkupEvidence(
  store: TranscriptStore, claims: readonly VerifyClaim[], ctx: VerifyClaimContext,
): { satisfied: boolean; reason: string } {
  const browserExecutionAttested = claims.some(c => c.kind === 'dom_sentinel' && c.mode === 'executed' &&
    Boolean(store.get(c.exchangeId)?.artifact?.executedSentinels?.includes(c.sentinel)))
  const steps = claimedSteps(store, claims, ctx)
  if (steps.some(stepHasRedactedRequestPlane)) {
    return { satisfied: false, reason: 'kernel request plane contains a redacted placeholder ([redacted...]); markup anti-reflection fails closed' }
  }
  const res = assessMarkupImpact({ impactClass: 'markup', steps, oracleEvents: [], browserExecutionAttested })
  return { satisfied: res.satisfied, reason: res.reason }
}

function implicitReadDisclosure(
  store: TranscriptStore, claims: readonly VerifyClaim[], ctx: VerifyClaimContext,
): { satisfied: boolean; reason: string } {
  const steps = claimedSteps(store, claims, ctx)
  const probe = steps.find(s => s.arm === 'probe') ?? [...steps].reverse().find(s => s.json !== undefined && s.json !== null)
  if (!probe) return { satisfied: false, reason: 'no probe exchange carries a JSON body to inspect for an owner-scoped disclosure' }
  if (!isReadMethod(probe.method)) {
    return { satisfied: false, reason: 'the probe exchange is a state-changing request; a write needs a persisted-impact claim, not a read disclosure' }
  }
  const ctrls = steps.filter(s => s.arm === 'control')
  if (ctrls.length > 0 && ctrls.every(c => !c.actor.handle && c.actor.auth === 'unknown' && isHttpAuthDenied(c.status)) &&
      (Boolean(probe.actor.handle) || probe.actor.auth !== 'unknown') &&
      !hasForeignTenantOrOwnerDisclosure(steps, probe, null) && !probeHasForeignScopeField(probe)) {
    return { satisfied: false, reason: 'an unauthenticated 401/403 control only proves login enforcement, not foreign-tenant or foreign-owner disclosure' }
  }
  const res = assessReadDisclosure({ steps, probe })
  return { satisfied: res.satisfied, reason: res.reason }
}

function evaluateDomSentinelClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'dom_sentinel' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const rec = requireAllowedRecord(store, ctx, claim.exchangeId)
  if (!rec) return failCheck(claim, `Unknown exchange id ${claim.exchangeId}.`)
  if ((claim.mode ?? 'executed') === 'executed') {
    const executed = rec.artifact?.executedSentinels ?? [], ok = executed.includes(claim.sentinel)
    return mkCheck(claim, ok, `execution sentinel ${ok ? 'observed' : 'not observed'}`, { executed: executed.slice(0, 8) })
  }
  const ok = (store.body(claim.exchangeId) ?? '').includes(claim.sentinel)
  return mkCheck(claim, ok, `DOM sentinel ${ok ? 'present' : 'absent'}`, { present: ok })
}

function evaluateOobClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'oob' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const rec = requireAllowedRecord(store, ctx, claim.exchangeId)
  if (!rec) return failCheck(claim, `Unknown exchange id ${claim.exchangeId}.`)
  if (rec.op !== 'oob' || !rec.artifact?.token) return failCheck(claim, `Exchange ${claim.exchangeId} is not an OOB mint.`)
  const tok = rec.artifact.token, expectHit = claim.expectHit ?? true
  let liveHit: boolean | null = null
  if (ctx.canary) { try { liveHit = ctx.canary.checkCanary(tok).hit } catch { liveHit = null } }
  const recHit = Boolean(rec.artifact.hit) || store.list().some(c => c.op === 'oob' && c.artifact?.token === tok && c.artifact?.hit === true)
  const hit = liveHit === null ? recHit : recHit && liveHit
  return mkCheck(claim, expectHit ? hit : !hit,
    `OOB canary ${hit ? 'triggered' : 'did not trigger'}${liveHit === null ? ' (recorded)' : ' (re-checked)'}`,
    { token: tok, hit, liveHit })
}

function evaluateTimingClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'timing' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const minPairs = Math.max(3, Math.min(claim.minPairs ?? 5, 7))
  if (claim.controlIds.length < minPairs || claim.variantIds.length < minPairs) {
    return failCheck(claim, `timing needs ${minPairs} interleaved pairs; got ${claim.controlIds.length}/${claim.variantIds.length}.`)
  }
  const ctl = collectResponseRecords(store, ctx, claim.controlIds)
  if (ctl.missingId) return failCheck(claim, `Unknown or failed timing control exchange ${ctl.missingId}.`)
  const varR = collectResponseRecords(store, ctx, claim.variantIds)
  if (varR.missingId) return failCheck(claim, `Unknown or failed timing variant exchange ${varR.missingId}.`)
  const ordered = [
    ...ctl.records.map(r => ({ seq: r.seq, g: 0 })), ...varR.records.map(r => ({ seq: r.seq, g: 1 })),
  ].sort((a, b) => a.seq - b.seq)
  let run = 0, prev = -1
  for (const item of ordered) {
    run = item.g === prev ? run + 1 : 1; prev = item.g
    if (run > 2) return failCheck(claim, 'timing exchanges are not interleaved control/variant pairs.')
  }
  const st = mannWhitneyU(ctl.records.map(r => r.durationMs), varR.records.map(r => r.durationMs))
  const maxP = Math.min(Math.max(claim.maxPValue ?? 0.05, 0.001), 0.05)
  return mkCheck(claim, st.pValue <= maxP && st.separation >= 3,
    `Mann-Whitney p=${st.pValue.toFixed(4)} separation=${st.separation.toFixed(2)} ` +
      `(medians ${st.medianControl.toFixed(1)}ms -> ${st.medianVariant.toFixed(1)}ms)`,
    {
      pValue: Number(st.pValue.toFixed(6)), separation: Number(st.separation.toFixed(3)),
      medianControl: st.medianControl, medianVariant: st.medianVariant,
      madControl: st.madControl, madVariant: st.madVariant, pairs: ctl.records.length,
    })
}

function evaluateStructuralDiffClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'structural_diff' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const minRounds = Math.max(2, Math.min(claim.minRounds ?? 3, 10))
  if (claim.controlIds.length < minRounds || claim.variantIds.length < minRounds) {
    return failCheck(claim, `structural_diff needs ${minRounds} control and ${minRounds} variant exchanges; ` +
      `got ${claim.controlIds.length}/${claim.variantIds.length}.`)
  }
  const ctl = collectResponseRecords(store, ctx, claim.controlIds)
  if (ctl.missingId) return failCheck(claim, 'structural_diff references an unknown or failed control exchange.')
  const varR = collectResponseRecords(store, ctx, claim.variantIds)
  if (varR.missingId) return failCheck(claim, 'structural_diff references an unknown or failed variant exchange.')
  const controls = claim.controlIds.map(id => store.body(id) ?? ''), variants = claim.variantIds.map(id => store.body(id) ?? '')
  const normC = controls.map(normalizeStructuralTokens), normV = variants.map(normalizeStructuralTokens)
  const badC = normC.some(b => !structuralDiffNormalized(normC[0]!, b).normalizedEqual)
  const badV = normV.some(b => !structuralDiffNormalized(normV[0]!, b).normalizedEqual)
  if (badC || badV) {
    return failCheck(claim,
      `structural_diff needs a stable response within each arm after token stripping; ${badC ? 'control' : 'variant'} arm drifted between rounds.`,
      { stableControl: !badC, stableVariant: !badV })
  }
  const stableDelta = intersectStructuralDeltas(normC.map((b, i) => structuralDiffNormalized(b, normV[i] ?? normV[0]!).changedTokens))
  const cross = structuralDiffNormalized(normC[0]!, normV[0]!)
  const minDelta = Math.max(1, Math.min(claim.minDeltaTokens ?? 1, 32))
  const distinct = !cross.normalizedEqual && stableDelta.length >= minDelta && cross.similarity < (claim.maxSimilarity ?? 1)
  const obs = {
    stableDelta: stableDelta.slice(0, 16), similarity: Number(cross.similarity.toFixed(4)),
    rounds: controls.length, stableControl: !badC, stableVariant: !badV,
  }
  if (distinct) {
    const vStubs = claim.variantIds.map((id, i) => detectIntermediateStub(store.get(id), variants[i]))
    const fam = inferInjectionFamily(ctx, [claim])
    const noFp = claim.variantIds.every(id => {
      const s = toTranscriptStep(store, id, 'probe', { factLog: ctx.factLog })
      return !s || matchStrippedInjectionFingerprint(s, fam) === null
    })
    if (vStubs.every(s => s.isStub) && noFp &&
        (vStubs.every(s => s.pureJobStub) || claim.controlIds.every(id => (recordStatus(store.get(id)) ?? 0) >= 400))) {
      return stubRejection(claim, vStubs[0]?.state ?? 'draft', obs)
    }
  }
  const detail = distinct
    ? `Structural differential: ${stableDelta.length} stable token(s) changed between arms (similarity ${cross.similarity.toFixed(3)}).`
    : `No stable structural differential: ${stableDelta.length} stable changed token(s), similarity ${cross.similarity.toFixed(3)}; ` +
      `${cross.normalizedEqual ? 'the arms are identical after token stripping' : 'the delta is not stable across rounds'}.`
  return mkCheck(claim, distinct, detail, obs)
}

function verifyRaceConservation(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'race' }>, ctx: VerifyClaimContext,
  records: readonly VerifyTranscriptRecord[], baseObs: Record<string, unknown>,
): VerifyClaimCheck {
  const rej = { ...baseObs, conservedBalanceConfirmed: false, rejectedBy: 'conserved_balance' }
  const refIds = [
    claim.baselineExchangeId, claim.postExchangeId, claim.serialPreExchangeId, claim.serialPostExchangeId,
    ...(claim.serialExchangeIds ?? []),
  ].filter((id): id is string => typeof id === 'string' && id.length > 0)
  const missingRef = refIds.find(id => !requireAllowedRecord(store, ctx, id))
  if (missingRef) return failCheck(claim, `Unknown or disallowed race conservation exchange ${missingRef}.`, rej)
  const factLog = ctx.factLog ?? HostFactLog.fromTranscriptStore(store, ctx.runId ? { runId: ctx.runId } : undefined)
  const built = buildAgentScriptReceipt({
    claims: [claim as unknown as Record<string, unknown>], exchanges: [], factLog,
    origin: records[0]?.request?.origin ?? '', title: ctx.title ?? 'race conserved_balance claim',
    ...(ctx.runId ? { runId: ctx.runId } : {}),
  })
  if (!built) {
    return failCheck(claim,
      'race claim supplied incomplete or aliased conservation exchange references; baseline readback, ' +
        '>=2 burst mutations, post-burst readback, and serial control are required.', rej)
  }
  const verdict = verifyReceipt(built.receipt, built.transcript)
  if (!verdict.confirmed) {
    return failCheck(claim, `race conservation check rejected: ${verdict.reason}`, { ...rej, failureCode: verdict.failureCode ?? null })
  }
  return mkCheck(claim, true, verdict.reason, {
    ...baseObs, conservedBalanceConfirmed: true,
    violationKind: verdict.evidence?.violationKind ?? null, serialControlKind: verdict.evidence?.serialControlKind ?? null,
  })
}

function evaluateRaceClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'race' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const minDistinct = Math.max(2, Math.min(claim.minDistinctOutcomes ?? 2, claim.exchangeIds.length))
  if (claim.exchangeIds.length < 2 || claim.exchangeIds.length > 10) {
    return failCheck(claim, `race needs between 2 and 10 exchanges; got ${claim.exchangeIds.length}.`)
  }
  if (claim.burstExchangeIds !== undefined) {
    const rej = { conservedBalanceConfirmed: false, rejectedBy: 'conserved_balance' }
    if (!Array.isArray(claim.burstExchangeIds)) return failCheck(claim, 'race burstExchangeIds must be an array of exchange IDs matching exchangeIds.', rej)
    const idSet = new Set(claim.exchangeIds), burstSet = new Set(claim.burstExchangeIds)
    const extraBurst = claim.burstExchangeIds.find(id => !idSet.has(id))
    if (extraBurst) return failCheck(claim, `race burstExchangeIds contains ${extraBurst} absent from exchangeIds.`, rej)
    const extraEx = claim.exchangeIds.find(id => !burstSet.has(id))
    if (extraEx) {
      return failCheck(claim, `race exchangeIds contains ${extraEx} absent from burstExchangeIds; burstExchangeIds must match exchangeIds exactly.`, rej)
    }
  }
  const { records, missingId } = collectResponseRecords(store, ctx, claim.exchangeIds)
  if (missingId) return failCheck(claim, `Unknown or failed race exchange ${missingId}.`)
  if (claim.mode === 'h2-single-packet' &&
      records.some(r => r.op !== 'http2' && !(r.op === 'race' && r.raceTransport === 'h2-single-packet'))) {
    return failCheck(claim, 'race claims an HTTP/2 single-packet barrier but the transcript recorded an HTTP/1.1 fallback exchange.')
  }
  const statuses = records.map(r => r.response?.status ?? null)
  if (claim.expectAllSuccess !== false && records.some(r => !hasOkStatus(r))) {
    return failCheck(claim,
      'race burst expected every participant to succeed; at least one exchange was denied or errored, ' +
        'so no duplicate effect is attributable to the burst.', { statuses })
  }
  const okCount = records.filter(hasOkStatus).length
  if (okCount < 2) {
    return failCheck(claim,
      `race burst had only ${okCount} successful exchange(s); at least 2 acknowledged concurrent mutations are required.`,
      { statuses, okCount })
  }
  const distinctBodies = new Set(records.map(r => r.response?.bodySha256 ?? '')).size
  const distinctStatuses = new Set(records.map(r => r.response?.status ?? 0)).size
  const distinctOutcomes = Math.max(distinctBodies, distinctStatuses)
  const baseObs = {
    distinctBodies, distinctStatuses, distinctOutcomes, statuses,
    mode: claim.mode ?? null, ops: [...new Set(records.map(r => r.op))],
  }
  const hasConservationRefs = Boolean(
    claim.baselineExchangeId || claim.postExchangeId || claim.serialPreExchangeId ||
    claim.serialPostExchangeId || (claim.serialExchangeIds && claim.serialExchangeIds.length > 0),
  )
  if (hasConservationRefs) return verifyRaceConservation(store, claim, ctx, records, baseObs)
  const ok = distinctOutcomes >= minDistinct
  const detail = ok
    ? `Race burst produced ${distinctOutcomes} distinct outcome(s) across ${records.length} synchronized exchanges ` +
      `(${claim.mode ?? 'mode-unspecified'}); requires host-verified conservation or business-logic invariant evidence.`
    : `Race burst produced one idempotent outcome across ${records.length} synchronized exchanges; duplicate-effect evidence is missing.`
  return mkCheck(claim, ok, detail, { ...baseObs, conservedBalanceConfirmed: false })
}

function toSignedUrlExchange(store: TranscriptStore, ctx: VerifyClaimContext, id: string | undefined) {
  if (!id) return null
  const r = store.get(id), f = ctx.factLog?.getExchange(id)
  return {
    exchangeId: id, origin: f?.origin || r?.request?.origin || '',
    method: (f?.method || r?.request?.method || 'GET').toUpperCase(),
    pathAndQuery: f?.pathAndQuery || r?.request?.pathAndQuery || '/',
    status: f?.status ?? recordStatus(r), actorHandle: f?.actor ?? r?.request?.personaHandle ?? null,
    requestHeaders: f?.requestHeaders ?? r?.request?.headers ?? null,
    requestBody: f?.rawRequestBody ?? store.requestBody(id) ?? null,
    responseHeaders: f?.responseHeaders ?? r?.response?.headers ?? null,
    responseBody: f?.rawResponseBody ?? store.body(id) ?? null,
    wireCredentialProvenance: f?.wireCredentialProvenance ?? null,
  }
}

function evaluateCompositeReceiptClaim(
  store: TranscriptStore, claim: Extract<VerifyClaim, { kind: 'composite_receipt' }>, ctx: VerifyClaimContext,
): VerifyClaimCheck {
  const host = claim.verificationId ? store.getCompositeVerification(claim.verificationId) : undefined
  if (!host) {
    return failCheck(claim,
      'composite_receipt claim must reference a host-verified composite.verify verificationId recorded in this session transcript.',
      { confirmed: false, rejectedBy: 'composite_receipt', missingEvidence: ['host_composite_verification'] })
  }
  if (host.chainId !== claim.chainId || host.terminalVulnClass !== claim.terminalVulnClass) {
    return failCheck(claim, 'composite_receipt claim identity does not match the host-signed composite verification record.',
      { confirmed: false, rejectedBy: 'composite_receipt', missingEvidence: ['composite_identity_match'] })
  }
  if (!host.confirmed) {
    return failCheck(claim, `CompositeProofReceipt rejected at stage '${host.failedStage ?? 'unknown'}': ${host.reason}`, {
      confirmed: false, chainId: host.chainId, terminalVulnClass: host.terminalVulnClass,
      hopCount: host.hopCount, failedStage: host.failedStage ?? null,
      rejectedBy: host.rejectedBy ?? 'composite_receipt', missingEvidence: host.missingEvidence, reason: host.reason,
    })
  }
  for (const id of host.exchangeIds) {
    if (!requireAllowedRecord(store, ctx, id)) {
      return failCheck(claim, `composite_receipt cites exchange ${id} outside this attempt transcript.`, {
        confirmed: false, rejectedBy: 'composite_transcript_integrity', missingEvidence: ['attempt_transcript_exchange'],
      })
    }
  }
  if (isSignedUrlMintLabel(host.terminalVulnClass)) {
    const prbId = host.terminalExchangeId ?? host.exchangeIds[host.exchangeIds.length - 1]
    const ctlId = host.exchangeIds.find(id => id !== prbId)
    const ctlEx = toSignedUrlExchange(store, ctx, ctlId), prbEx = toSignedUrlExchange(store, ctx, prbId)
    const su = ctlEx && prbEx ? verifySignedUrlMintPair({
      control: ctlEx, probe: prbEx,
      controlSessionId: ctx.factLog?.getExchange(ctlId!)?.sessionId ?? null,
      probeSessionId: ctx.factLog?.getExchange(prbId!)?.sessionId ?? null,
    }) : null
    if (!su || !su.confirmed) {
      return failCheck(claim, su?.reason ?? 'signed_url_mint composite_receipt missing distinct control and probe exchanges.', {
        confirmed: false, rejectedBy: su?.rejectedBy ?? 'signed_url_mint',
        missingEvidence: su?.missingEvidence ?? ['valid_signed_url_pair'],
      })
    }
  }
  return mkCheck(claim, true, host.reason, {
    confirmed: true, chainId: host.chainId, terminalVulnClass: host.terminalVulnClass,
    replayMode: host.replayMode, hopCount: host.hopCount, verifiedEdgeCount: host.verifiedEdgeCount,
  })
}

const CLAIM_EVALUATOR_BINDINGS = [
  ['impact', evaluateImpactClaim], ['boundary', evaluateBoundaryClaim], ['mfa', evaluateMfaClaim],
  ['dom_sentinel', evaluateDomSentinelClaim], ['oob', evaluateOobClaim], ['timing', evaluateTimingClaim],
  ['structural_diff', evaluateStructuralDiffClaim], ['race', evaluateRaceClaim],
  ['composite_receipt', evaluateCompositeReceiptClaim], ['host_evaluated_expression', evaluateClaim],
] as const

const _CLAIM_EVALUATOR_INIT_SEALED: boolean = (() => {
  const specs = DEFAULT_ORACLE_SPEC_REGISTRY.list()
  for (const [kind, fn] of CLAIM_EVALUATOR_BINDINGS) {
    registerOracleClaimEvaluator(
      specs.filter(s => s.claimKinds.includes(kind)).map(s => s.id), kind,
      (s, c, ctx) => fn(s as TranscriptStore, c as never, ctx as VerifyClaimContext),
    )
  }
  sealOracleClaimEvaluators()
  return true
})()

function evalRegexClaim(
  claim: VerifyClaim, regexKind: string, subject: string, pattern: string,
  haystack: string, obs: Record<string, unknown>,
): VerifyClaimCheck {
  const compiled = compileSafeClaimRegex(pattern)
  if (!compiled.ok) return failCheck(claim, `Unsafe or invalid ${regexKind} regex: ${compiled.reason}`)
  const ok = compiled.regex.test(haystack.slice(0, MAX_CLAIM_REGEX_HAYSTACK))
  return mkCheck(claim, ok, `${subject} ${ok ? 'matches' : 'does not match'} /${pattern}/`, obs)
}

export function evaluateClaim(store: TranscriptStore, claim: VerifyClaim, ctx: VerifyClaimContext): VerifyClaimCheck {
  if (claim.kind !== 'host_evaluated_expression') {
    const registered = evaluateRegisteredOracleClaim<
      TranscriptStore, VerifyClaim, VerifyClaimContext, VerifyClaimCheck
    >(store, claim, ctx)
    if (registered) return registered
  }
  const singleRec = (id: string, suffix = '.') => requireAllowedRecord(store, ctx, id)
    ?? failCheck(claim, `Unknown exchange id ${id}${suffix}`)
  switch (claim.kind) {
    case 'host_evaluated_expression': {
      const runId = ctx.runId ?? ctx.factLog?.runId ?? null
      const missingDetail = 'host_evaluated_expression references an unknown or unverified host-minted challenge (or no host runId).'
      const rej = { rejectedBy: 'host_evaluated_expression' }
      if (!runId || claim.hostMintedChallengeIds.length === 0) return failCheck(claim, missingDetail, rej)
      const ctl = collectResponseRecords(store, ctx, claim.controlIds), prb = collectResponseRecords(store, ctx, claim.probeIds)
      if (ctl.missingId || prb.missingId) {
        return failCheck(claim, 'host_evaluated_expression references an unknown or failed control/probe exchange.', rej)
      }
      if ([...claim.controlIds, ...claim.probeIds].some(id => {
        const s = toTranscriptStep(store, id, 'probe', { factLog: ctx.factLog }); return Boolean(s && stepHasRedactedRequestPlane(s))
      })) {
        return failCheck(claim, 'host_evaluated_expression rejected: redacted placeholder in the kernel request plane.',
          { rejectedBy: 'redacted_request_plane' })
      }
      const ctlBodies = claim.controlIds.map(id => store.body(id) ?? ''), prbBodies = claim.probeIds.map(id => store.body(id) ?? '')
      const carrierOf = (id: string) => ctx.factLog?.getExchange(id)?.rawRequestBody ?? store.requestBody(id) ?? undefined
      const ctlId0 = claim.controlIds[0]
      const ctlStep = ctlId0 ? toTranscriptStep(store, ctlId0, 'control', { factLog: ctx.factLog }) : null
      const ctlEntry = ctlStep ? { exchangeId: ctlId0!, step: ctlStep, carrierText: carrierOf(ctlId0!) } : null
      const checks = claim.hostMintedChallengeIds.length === prbBodies.length
        ? claim.hostMintedChallengeIds.map((chId, i) => {
            const pid = claim.probeIds[i]!, f = ctx.factLog?.getExchange(pid), r = prb.records[i]!
            const pStep = toTranscriptStep(store, pid, 'probe', { factLog: ctx.factLog })
            const diff = ctlEntry && pStep ? diffRequestParams(ctlEntry, { exchangeId: pid, step: pStep, carrierText: carrierOf(pid) }) : null
            const param = diff && diff.differingKeys.length === 1 ? diff.differingKeys[0] : undefined
            const origin = f?.origin || r.request?.origin, method = f?.method || r.request?.method
            const pq = f?.pathAndQuery ?? r.request?.pathAndQuery
            return verifyHostExpressionProbe({
              probeRequest: {
                pathAndQuery: pq, requestBody: carrierOf(pid) ?? null,
                requestHeaders: f?.requestHeaders ?? r.request?.headers ?? null,
              },
              probeBody: prbBodies[i]!, probeStatus: recordStatus(r), controlBodies: ctlBodies,
              stampedChallenge: f?.hostExpressionChallenge ?? r.hostExpressionChallenge,
              expectedChallengeId: chId, vulnClass: claim.vulnClass,
              binding: {
                runId, ...(origin ? { origin } : {}), ...(method ? { method } : {}),
                route: exactPathnameOf(pq ?? '/'), ...(param ? { param } : {}), armRole: 'probe', exchangeId: pid,
              },
            })
          }) : []
      const chs = checks.flatMap(c => (c.challenge ? [c.challenge] : [])), why = checks.find(c => !c.ok)?.reason
      if (chs.length === 0 || chs.length !== claim.hostMintedChallengeIds.length) return failCheck(claim, why ?? missingDetail, rej)
      const outputs = chs.map(c => c.expectedOutput), n = chs.length // BH2-01 compute_expr parity
      const varying = n >= 2 && new Set(outputs).size === n && new Set(chs.map(c => c.challengeId)).size === n
        && (ctl.records[0]?.seq ?? NaN) < Math.min(...prb.records.map(r => r.seq))
      const matched = checks.every((c, i) => c.ok && outputs.every((o, j) => j === i || !prbBodies[i]!.includes(o)))
      const ok = ctl.records.every(hasOkStatus) && prb.records.every(hasOkStatus) && varying && matched
      const detail = ok
        ? `Host-minted ${chs[0]!.family} expression evaluation verified across ${chs.length} challenge(s).`
        : 'Host-minted evaluated-expression check failed (<2 distinct challenges, late control, missing stamp, bad escape, ' +
          'leakage, reflection, or no output).'
      return mkCheck(claim, ok, detail, { passed: ok, family: chs[0]!.family, challengeCount: chs.length, vulnClass: claim.vulnClass ?? null })
    }
    case 'status': {
      const rec = singleRec(claim.exchangeId, '; claims must reference recorded RPC exchanges.')
      if ('passed' in rec) return rec
      if (!rec.response) return failCheck(claim, `Exchange ${claim.exchangeId} has no recorded response (${rec.error ?? 'failed'}).`)
      const exp = Array.isArray(claim.expected) ? claim.expected : [claim.expected]
      const ok = exp.includes(rec.response.status)
      return mkCheck(claim, ok, `status ${rec.response.status} ${ok ? 'in' : 'not in'} [${exp.join(', ')}]`,
        { status: rec.response.status, exchangeId: claim.exchangeId })
    }
    case 'header': {
      const rec = singleRec(claim.exchangeId)
      if ('passed' in rec) return rec
      const hdr = observedHeader(rec, claim.name)
      if (claim.absent) {
        const ok = hdr.kind === 'missing'
        return mkCheck(claim, ok, ok ? `header ${claim.name} absent` : `header ${claim.name} unexpectedly present`,
          { value: hdr.kind === 'value' ? hdr.value : null })
      }
      if (hdr.kind === 'missing') return failCheck(claim, `header ${claim.name} missing`, { value: null })
      if (hdr.kind === 'ambiguous') return failCheck(claim, hdr.reason, { value: null, rejectedBy: 'ambiguous_header' })
      const { value } = hdr
      if (claim.equals !== undefined) {
        const ok = value === claim.equals
        return mkCheck(claim, ok, `header ${claim.name} ${ok ? 'equals' : 'differs from'} expected value`, { value })
      }
      if (claim.matches !== undefined) return evalRegexClaim(claim, 'header', `header ${claim.name}`, claim.matches, value, { value })
      return mkCheck(claim, value.length > 0, `header ${claim.name} present`, { value })
    }
    case 'body_contains': {
      const rec = singleRec(claim.exchangeId)
      if ('passed' in rec) return rec
      const present = (store.body(claim.exchangeId) ?? '').includes(claim.text)
      const ok = claim.absent ? !present : present
      const detail = claim.absent ? (ok ? 'text absent' : 'text unexpectedly present') : (ok ? 'text present' : 'text absent')
      return mkCheck(claim, ok, detail)
    }
    case 'jsonpath': {
      const rec = singleRec(claim.exchangeId)
      if ('passed' in rec) return rec
      const body = store.body(claim.exchangeId)
      if (body === undefined) return failCheck(claim, `Exchange ${claim.exchangeId} has no recorded body.`)
      let parsed: unknown
      try { parsed = JSON.parse(body) } catch { return failCheck(claim, 'Recorded response body is not JSON.') }
      const res = evaluateJsonPath(parsed, claim.path), obs = { value: res.value ?? null }
      if (claim.exists !== undefined) {
        return mkCheck(claim, claim.exists ? res.found : !res.found, `${claim.path} ${res.found ? 'exists' : 'missing'}`, obs)
      }
      if (claim.equals !== undefined) {
        const ok = JSON.stringify(res.value) === JSON.stringify(claim.equals)
        return mkCheck(claim, ok, `${claim.path} ${ok ? 'matches' : 'differs from'} expected value`, obs)
      }
      if (claim.matches !== undefined) return evalRegexClaim(claim, 'jsonpath', claim.path, claim.matches, String(res.value), obs)
      return mkCheck(claim, res.found, `${claim.path} ${res.found ? 'present' : 'missing'}`, obs)
    }
    case 'css': {
      const rec = singleRec(claim.exchangeId)
      if ('passed' in rec) return rec
      const html = store.body(claim.exchangeId)
      if (html === undefined) return failCheck(claim, `Exchange ${claim.exchangeId} has no recorded DOM.`)
      const sel = parseSelector(claim.selector)
      if (!sel) return failCheck(claim, `Unsupported selector-lite syntax: ${claim.selector}`)
      const matches = scanElements(html).filter(e => matchesSelector(e, sel))
      if (claim.exists === undefined && claim.count !== undefined) {
        return mkCheck(claim, matches.length === claim.count,
          `selector ${claim.selector} matched ${matches.length}, expected ${claim.count}`, { count: matches.length })
      }
      if (claim.exists === undefined && (claim.textContains !== undefined || claim.textEquals !== undefined)) {
        const text = matches.map(m => m.text).join(' ')
        const ok = claim.textEquals !== undefined ? text === claim.textEquals : text.includes(claim.textContains ?? '')
        return mkCheck(claim, ok, `selector ${claim.selector} text ${ok ? 'matched' : 'did not match'}`, { text: text.slice(0, 200) })
      }
      const ok = claim.exists === false ? matches.length === 0 : matches.length > 0
      return mkCheck(claim, ok, `selector ${claim.selector} matched ${matches.length} element(s)`, { count: matches.length })
    }
    default: return failCheck(claim, 'Unsupported claim.')
  }
}

const INJ_MISS_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/fingerprint/i, 'engine_error_fingerprint'], [/boolean/i, 'boolean_round_differential'],
  [/timing|jitter/i, 'timing_separation'], [/out-of-band|callback/i, 'oob_callback_hit'],
  [/status-only|status divergence|semantic oracle/i, 'injection_semantic_oracle'],
]
const MASS_MISS_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/pre-mutation readback/, 'before_get'], [/separate post-mutation GET/, 'after_get'],
  [/request body/, 'mutation_request_body'], [/catalog/, 'catalog_baseline'],
]
const RACE_MISS_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/HTTP\/1\.1 fallback/, 'h2_single_packet_barrier'],
  [/expected every participant to succeed/, 'all_participants_success'],
  [/at least 2 acknowledged/, 'acked_burst_mutations'],
  [/needs between 2 and 10/, 'race_requests'],
  [/conservation/i, 'conservation_violation'],
]
const SDIFF_MISS_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/identical after token stripping/, 'arm_differential'], [/needs \d+ control/, 'control_variant_rounds'],
]
const MFA_FALSE_RULES: ReadonlyArray<readonly [string, string]> = [
  ['enrolled', 'enrolled_control'], ['preDenied', 'pre_challenge_denied'],
  ['postGranted', 'post_challenge_granted'], ['sameActor', 'same_actor'], ['sameRoute', 'same_route'],
]
const CSRF_FALSE_RULES: ReadonlyArray<readonly [string, string]> = [
  ['persisted', 'persisted_state_change'], ['crossSite', 'cross_site_origin'], ['oracleDeclared', 'impact_oracle_event'],
]

const addMatches = (m: Set<string>, detail: string, rules: ReadonlyArray<readonly [RegExp, string]>) => {
  for (const [re, tok] of rules) if (re.test(detail)) m.add(tok)
}
const addFalseFlags = (
  m: Set<string>, obs: Record<string, unknown>, rules: ReadonlyArray<readonly [string, string]>,
) => {
  for (const [k, tok] of rules) if (Object.hasOwn(obs, k) && obs[k] === false) m.add(tok)
}

export function describeMissingEvidence(check: VerifyClaimCheck): string[] {
  if (check.passed) return []
  const m = new Set<string>(), obs = check.observed ?? {}
  if (obs.rejectedBy === 'terminal_impact_unproven') return ['terminal_impact_unproven']
  const detail = check.detail ?? '', c = check.claim
  const bool = (k: string): boolean | null => (Object.hasOwn(obs, k) && typeof obs[k] === 'boolean' ? obs[k] as boolean : null)
  const emptyArr = (k: string): boolean => Object.hasOwn(obs, k) && Array.isArray(obs[k]) && (obs[k] as unknown[]).length === 0
  switch (c.kind) {
    case 'boundary':
      addFalseFlags(m, obs, [['controlDenied', 'control_denied'], ['crossed', 'variant_crossed']])
      if (bool('actorDifferential') === false && bool('controlDenied') !== true) m.add('actor_differential')
      break
    case 'impact':
      if (c.impactClass === 'injection') {
        addMatches(m, detail, INJ_MISS_RULES)
      } else if (c.impactClass === 'mass_assignment') {
        if (emptyArr('persisted')) m.add('persisted_field_delta')
        if (emptyArr('protectedFields')) m.add('protected_field_delta')
        if (!Array.isArray(obs.persisted)) {
          addMatches(m, detail, MASS_MISS_RULES)
          if (/echo|persistence/.test(detail) && !/request body/.test(detail)) m.add('persisted_field_delta')
        }
      } else if (c.impactClass === 'csrf') {
        addFalseFlags(m, obs, CSRF_FALSE_RULES)
        if (isStr(obs.ambient) && obs.ambient !== 'cookie') m.add('ambient_cookie_auth')
        if (isStr(obs.sameSite) && obs.sameSite.toLowerCase() !== 'none') m.add('samesite_none_cookie')
      } else {
        if (bool('persisted') === false) {
          m.add(/pre-mutation readback/.test(detail) ? 'before_get'
            : /separate post-mutation GET/.test(detail) ? 'after_get' : 'persisted_field_delta')
        }
        if (bool('roleDifferential') === false && bool('crossTenant') === false) m.add('role_or_tenant_differential')
        if (bool('boundaryControlDenied') === false && bool('roleDifferential') !== true && bool('crossTenant') !== true) m.add('control_denied')
        if (emptyArr('disclosureFields') && /disclosure/.test(detail)) m.add('owner_scoped_disclosure')
        if (emptyArr('changedFields') && /persisted impact/.test(detail)) m.add('field_delta')
        addMatches(m, detail, [[/oracle event/, 'impact_oracle_event'], [/control arm/, 'control_arm']])
      }
      if (/no probe step/.test(detail)) m.add('probe_arm')
      break
    case 'mfa':
      addFalseFlags(m, obs, MFA_FALSE_RULES)
      if (bool('decorative') === true) m.add('gated_control')
      break
    case 'timing':
      m.add(/interleav/.test(detail) ? 'interleaved_pairs' : /got \d+\/\d+/.test(detail) ? 'control_variant_pairs' : 'timing_separation')
      break
    case 'structural_diff':
      addFalseFlags(m, obs, [['stableControl', 'stable_control_arm'], ['stableVariant', 'stable_variant_arm']])
      if (emptyArr('stableDelta')) m.add('stable_variant_delta')
      addMatches(m, detail, SDIFF_MISS_RULES)
      break
    case 'race':
      if (typeof obs.distinctOutcomes === 'number' && obs.distinctOutcomes < (c.minDistinctOutcomes ?? 2)) m.add('duplicate_effect')
      addMatches(m, detail, RACE_MISS_RULES)
      break
    case 'oob': m.add('oob_callback_hit'); break
    case 'composite_receipt':
      if (Array.isArray(obs.missingEvidence)) for (const x of obs.missingEvidence) if (isStr(x) && x.trim()) m.add(x.trim())
      if (m.size === 0 && isStr(obs.rejectedBy) && obs.rejectedBy.trim()) m.add(obs.rejectedBy.trim())
      break
    case 'host_evaluated_expression': m.add('host_minted_expression_oracle'); break
    case 'status': case 'header': case 'body_contains': case 'jsonpath': case 'css': case 'dom_sentinel':
      m.add(`${c.kind}_claim`); break
    default: break
  }
  if (m.size === 0) m.add('claim_evidence')
  return [...m]
}

function transcriptStatusSteps(store: TranscriptStore, factLog?: HostFactLog): ImpactStep[] {
  const out: ImpactStep[] = []
  for (const r of store.list()) {
    if (!r.request || !isHttpOp(r.op)) continue
    const s = toTranscriptStep(store, r.exchangeId, resolveCanonicalArm(r.request.sessionRole), { factLog })
    if (s) out.push(s)
  }
  return out
}

const PROSE_FAMILY_RE: ReadonlyArray<readonly [InjectionFamily, RegExp]> = [
  ['sqli', /\bsqli?\b|sql[-_ ]?injection/i], ['nosqli', /\bnosql/i],
  ['cmdi', /\b(?:cmdi|command[-_ ]?injection|os[-_ ]?command)\b/i],
  ['ssti', /\b(?:ssti|template[-_ ]?injection)\b/i], ['xxe', /\bxxe\b/i],
  ['traversal', /\b(?:traversal|path[-_ ]?traversal|lfi)\b/i],
]

export function inferInjectionFamily(ctx: VerifyClaimContext, claims: readonly VerifyClaim[]): InjectionFamilyScope | null {
  if (ctx.injectionFamily) return ctx.injectionFamily
  const vc = claims.find((c): c is Extract<VerifyClaim, { vulnClass?: string }> => 'vulnClass' in c && isStr(c.vulnClass))?.vulnClass ?? ''
  const typed = injectionFamilyFromTyped({ cwe: ctx.cwe, vulnClass: vc || null, category: ctx.category })
  if (typed) return typed
  if (/^CWE-[1-9]\d*$/i.test((ctx.cwe ?? '').trim())) return null
  const prose = `${ctx.title ?? ''} ${ctx.description ?? ''}`
  if (!prose.trim()) return null
  const matched = PROSE_FAMILY_RE.filter(([, re]) => re.test(prose)).map(([f]) => f)
  return matched.length === 0 ? null : matched.length === 1 ? matched[0]! : 'ambiguous'
}

function claimHasStrippedFingerprint(
  store: TranscriptStore, check: VerifyClaimCheck, factLog: HostFactLog | undefined,
  family: InjectionFamilyScope | null, steps: readonly ImpactStep[],
): boolean {
  const c = check.claim
  const ids = c.kind === 'structural_diff' ? c.variantIds
    : c.kind === 'host_evaluated_expression' ? c.probeIds
      : c.kind === 'impact' || c.kind === 'boundary' ? [c.probeExchangeId]
        : c.kind === 'race' || c.kind === 'composite_receipt' ? c.exchangeIds
          : c.kind === 'timing' || c.kind === 'mfa' ? [] : [c.exchangeId]
  const ctrls = steps.filter(s => s.arm === 'control')
  return ids.some(id => {
    if (store.get(id)?.request?.sessionRole === 'control') return false
    const step = toTranscriptStep(store, id, 'probe', { factLog })
    const fp = step && !stepHasRedactedRequestPlane(step) ? matchStrippedInjectionFingerprint(step, family) : null
    return Boolean(fp && !ctrls.some(k => k.route === step!.route && matchStrippedInjectionFingerprint(k, fp.family) !== null))
  })
}

const DERIVED_BOUNDARY_IMPACTS: ReadonlySet<string> = new Set([
  'authorization', 'bfla', 'disclosure', 'business_logic', 'mass_assignment',
])

function derivedCredentialClaimError(store: TranscriptStore, probe: ImpactStep): string | null {
  if (!probe.actor.handle?.startsWith('cap:') || store.listCompositeVerifications().some(r => r.confirmed)) return null
  return `derived_credential_requires_composite: probe authenticated with derived capability credential ` +
    `"${probe.actor.handle}"; the boundary crossing belongs to the minting hop, which only a ` +
    `host-verified multi-hop CompositeProofReceipt can attribute.`
}

function readsStubResourceTree(r: VerifyTranscriptRecord, stubs: readonly VerifyTranscriptRecord[]): boolean {
  const rf = routeFamily(r.request?.pathAndQuery ?? '')
  return rf !== '' && stubs.some(st => {
    const sf = routeFamily(st.request?.pathAndQuery ?? '')
    return sf !== '' && (sf === rf || rf.startsWith(`${sf}/`) || sf.startsWith(`${rf}/`))
  })
}

function claimProbeIsUnverifiedStub(store: TranscriptStore, c: VerifyClaimCheck): boolean {
  if (c.claim.kind !== 'impact' && c.claim.kind !== 'boundary') return false
  const probeRec = store.get(c.claim.probeExchangeId)
  if (!probeRec || !detectIntermediateStub(probeRec, store.body(probeRec.exchangeId)).isStub) return false
  const afterRec = c.claim.kind === 'impact' && c.claim.afterExchangeId ? store.get(c.claim.afterExchangeId) : undefined
  const beforeRec = c.claim.kind === 'impact' && c.claim.beforeExchangeId ? store.get(c.claim.beforeExchangeId) : undefined
  const beforeBody = beforeRec ? store.body(beforeRec.exchangeId) : undefined
  const afterBody = afterRec ? store.body(afterRec.exchangeId) : undefined
  const beforeFp = beforeRec ? readbackStateFingerprint(undefined, beforeBody) : null
  const afterFp = afterRec ? readbackStateFingerprint(undefined, afterBody) : null
  const onTreeOrBracketed = Boolean(afterRec && (
    readsStubResourceTree(afterRec, [probeRec]) ||
    (beforeRec && beforeRec.seq < probeRec.seq && isReadMethod(beforeRec.request?.method) && isReadMethod(afterRec.request?.method) &&
      (beforeRec.request?.pathAndQuery ?? '') === (afterRec.request?.pathAndQuery ?? '') &&
      (beforeRec.request?.personaHandle ?? null) === (afterRec.request?.personaHandle ?? null) &&
      beforeFp !== null && afterFp !== null && beforeFp !== afterFp)
  ))
  return !(afterRec && afterRec.seq > probeRec.seq && hasOkStatus(afterRec) && onTreeOrBracketed &&
    !detectIntermediateStub(afterRec, afterBody).isStub &&
    !afterReadbackIsIntermediateOnly(beforeBody, afterRec, afterBody).isStub)
}

const STATUS_INDEPENDENT_KINDS: ReadonlySet<VerifyClaim['kind']> = new Set(['structural_diff', 'timing', 'oob', 'race', 'impact', 'boundary',
  'mfa', 'dom_sentinel', 'composite_receipt', 'host_evaluated_expression'])
const isConservedRaceCheck = (c: VerifyClaimCheck): boolean => c.claim.kind === 'race' &&
  (c.observed as { conservedBalanceConfirmed?: unknown } | undefined)?.conservedBalanceConfirmed === true
const isStatusIndependentCheck = (c: VerifyClaimCheck): boolean => c.claim.kind === 'race' ? isConservedRaceCheck(c)
  : c.claim.kind === 'oob' ? c.observed?.hit === true : STATUS_INDEPENDENT_KINDS.has(c.claim.kind)
const isTerminalCheck = (c: VerifyClaimCheck): boolean => isStatusIndependentCheck(c) && c.claim.kind !== 'structural_diff'

function findUnbackedRaceFailure(okChecks: readonly VerifyClaimCheck[], compFailed: boolean): string | null {
  if (compFailed) return null
  const unbacked = okChecks.find(c => {
    if (c.claim.kind !== 'race' || isConservedRaceCheck(c)) return false
    const raceIds = new Set(c.claim.exchangeIds)
    const backedByImpact = okChecks.some(imp =>
      imp.claim.kind === 'impact' && imp.claim.impactClass === 'business_logic' && raceIds.has(imp.claim.probeExchangeId))
    const backedByComposite = okChecks.some(comp =>
      comp.claim.kind === 'composite_receipt' && comp.claim.exchangeIds.some(id => raceIds.has(id)))
    return !backedByImpact && !backedByComposite
  })
  if (!unbacked) return null
  return 'race: a bare race burst (>=2 successes / distinct outcomes) cannot confirm a vulnerability under any label; ' +
    'provide host-verified conservation evidence on the race claim (baselineExchangeId, postExchangeId, serialExchangeIds) ' +
    'or pair it with a passing business_logic impact / composite_receipt claim proving a conservation or single-use violation.'
}

const FAILURE_MISSING_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/^terminal_impact_unproven:/, 'terminal_impact_unproven'],
  [/impact: (?:authorization|disclosure) claim dismissed/, 'owner_scoped_disclosure'],
  [/markup claim dismissed/, 'executable_markup'],
  [/impact: .* requires a passing impact-evidence claim/, 'impact_claim'],
  [/^boundary: authentication/, 'boundary_claim'], [/^boundary: MFA/, 'mfa_claim'],
  [/^boundary: access-control/, 'boundary_or_disclosure'],
  [/^race: /, 'conservation_violation'],
]
const FAILURE_REJECTED_BY_RULES: ReadonlyArray<readonly [string, string]> = [
  ['composite_receipt:', 'composite_receipt'], ['terminal_impact_unproven:', 'terminal_impact_unproven'],
  ['race:', 'conserved_balance'], ['boundary:', 'boundary_gate'], ['impact:', 'impact_gate'],
]

export function evaluateClaims(
  store: TranscriptStore, claims: readonly VerifyClaim[], ctx: VerifyClaimContext = {},
): VerifyOracleResult {
  const checks = claims.map(c => evaluateClaim(store, c, ctx)), okChecks = checks.filter(c => c.passed)
  const failures = checks.filter(c => !c.passed).map(c => `${c.claim.kind}: ${c.detail}`)
  const family = inferInjectionFamily(ctx, claims), statusSteps = transcriptStatusSteps(store, ctx.factLog)
  const statusOnly = assessStatusOnlyDivergence(statusSteps)
  if (statusOnly.statusOnly) {
    const pStep = statusOnly.probeId ? statusSteps.find(s => s.id === statusOnly.probeId) : undefined
    const fpBacked = Boolean(pStep && matchStrippedInjectionFingerprint(pStep, family) !== null)
    if (!fpBacked && !okChecks.some(isStatusIndependentCheck)) {
      failures.push(
        `confirmation: ${statusOnly.reason} A status-only divergence cannot confirm injection, XSS, SSRF, ` +
          `traversal or any other class; cite an engine/parser fingerprint, a stable structural differential, ` +
          `a timing separation, a persisted state delta or an OOB callback.`,
      )
    }
  }
  const hasFp = (c: VerifyClaimCheck) => claimHasStrippedFingerprint(store, c, ctx.factLog, family, statusSteps)
  const injPassed = okChecks.some(c => (c.claim.kind === 'impact' && c.claim.impactClass === 'injection') ||
    ['host_evaluated_expression', 'structural_diff', 'timing', 'oob'].includes(c.claim.kind) && isStatusIndependentCheck(c) || hasFp(c))
  const hasTerminal = okChecks.some(isTerminalCheck)
  let effClaimed: Exclude<ImpactClass, 'other'> | undefined =
    ctx.claimedImpact && ctx.claimedImpact !== 'other' ? ctx.claimedImpact : undefined
  if (!effClaimed && (ctx.cwe || ctx.category || ctx.title || ctx.description)) {
    const d = classifyImpactDescriptor({ cwe: ctx.cwe, category: ctx.category, title: ctx.title, description: ctx.description })
    if (d !== 'other') effClaimed = d
  }
  if (!effClaimed && !hasTerminal && !injPassed) {
    const hasMarkup = okChecks.some(c => c.claim.kind === 'body_contains' && !c.claim.absent && ACTIVE_MARKUP_RE.test(c.claim.text))
    const hasSelfEcho = okChecks.some(c => {
      if (c.claim.kind !== 'body_contains' || c.claim.absent || c.claim.text.length < 4) return false
      const norm = normalizeRequestCarrier({
        pathAndQuery: store.get(c.claim.exchangeId)?.request?.pathAndQuery,
        requestBody: store.requestBody(c.claim.exchangeId) ?? null,
      })
      return (norm.malformedEscape || norm.combinedDecoded.includes(c.claim.text)) && statusSteps.some(s => s.arm === 'control')
    })
    const ctrls = statusSteps.filter(s => s.arm === 'control'), prbs = statusSteps.filter(s => s.arm === 'probe')
    const hasAuthz = ctrls.length > 0 && prbs.length > 0 && (
      ctrls.some(c => prbs.some(p =>
        (c.actor.handle ?? null) !== (p.actor.handle ?? null) || (c.actor.tenant ?? null) !== (p.actor.tenant ?? null))) ||
      ctrls.some(c => isHttpAuthDenied(c.status)))
    const hasFpNoise = ctrls.length > 0 && prbs.some(p => {
      const fp = matchStrippedInjectionFingerprint(p, null)
      return Boolean(fp && ctrls.some(c => c.route === p.route && matchStrippedInjectionFingerprint(c, fp.family) !== null))
    })
    effClaimed = (family || hasSelfEcho || hasFpNoise) ? 'injection' : hasMarkup ? 'markup' : hasAuthz ? 'authorization' : undefined
  }
  const authState = okChecks.some(c => c.claim.kind === 'boundary' && c.observed?.arm === AUTH_STATE_ARM)
  const boundaryPassed = authState || okChecks.some(c =>
    c.claim.kind === 'boundary' && (c.observed as { arm?: unknown } | undefined)?.arm === 'control_denied')
  const compPassed = okChecks.some(c => c.claim.kind === 'composite_receipt')
  const hostComps = store.listCompositeVerifications()
  const compClaimFailed = checks.some(c => !c.passed && c.claim.kind === 'composite_receipt')
  const compFailed = compClaimFailed || (hostComps.some(r => !r.confirmed) && !hostComps.some(r => r.confirmed))
  if (compFailed && !compClaimFailed) {
    failures.push(
      'composite_receipt: a host-recorded CompositeProofReceipt rejection is final for this attempt; ' +
        'other claims cannot fall back to a single-hop confirmation after the host rejected the chain.',
    )
  }
  const isRaceCwe = /^CWE-362$/i.test((ctx.cwe ?? '').trim())
  const impactBacked = compPassed ||
    ((effClaimed === 'business_logic' || isRaceCwe) && okChecks.some(isConservedRaceCheck)) ||
    okChecks.some(c => c.claim.kind === 'impact' &&
      (c.claim.impactClass === effClaimed ||
        ((effClaimed === 'bfla' || effClaimed === 'disclosure') && c.claim.impactClass === 'authorization')))
  if (effClaimed && !impactBacked && !compFailed) {
    if (effClaimed === 'authorization' || effClaimed === 'disclosure') {
      const d = implicitReadDisclosure(store, claims, ctx)
      if (!d.satisfied && !boundaryPassed) {
        failures.push(`impact: ${effClaimed} claim dismissed — ${d.reason}. A status/self-echo claim is not object-level disclosure.`)
      }
    } else if (effClaimed === 'markup') {
      const mk = implicitMarkupEvidence(store, claims, ctx)
      if (!mk.satisfied) failures.push(`impact: markup claim dismissed — ${mk.reason}`)
    } else if (effClaimed === 'injection') {
      if (!injPassed) {
        failures.push(
          'impact: injection claim requires a positive semantic oracle — an engine/dialect error fingerprint, ' +
            'a paired boolean differential with a stable structural delta, a >3x timing arm, a verified OOB ' +
            'callback, or the paired status-boolean contrast. A status-only 2xx -> 4xx/5xx divergence is not proof.',
        )
      }
    } else {
      failures.push(
        `impact: ${effClaimed} claim requires a passing impact-evidence claim for its class ` +
          `(boundary differential, repeated transition, protected-field readback or invariant event); ` +
          `status and echo claims are insufficient.`,
      )
    }
  }
  const unbackedRaceErr = findUnbackedRaceFailure(okChecks, compFailed)
  if (unbackedRaceErr) failures.push(unbackedRaceErr)
  if (!compPassed && !compFailed) {
    if (ctx.claimedBoundary === 'mfa' && !okChecks.some(c => c.claim.kind === 'mfa')) {
      failures.push(
        'boundary: MFA/2FA claim requires an `mfa` claim showing an enrolled account, a protected read ' +
          'denied/challenged before the code check, and the same actor granted the same resource after it; ' +
          'an OTP endpoint that returns {ok:true} without gating anything is advisory only.',
      )
    }
    if (ctx.claimedBoundary === 'auth' && !boundaryPassed) {
      failures.push(
        'boundary: authentication/bypass claim requires a `boundary` claim over a denied/challenged control ' +
          '(401/403, login redirect or MFA challenge) and a variant that crosses it; a 2xx from an ungated request is not a bypass.',
      )
    }
    if (ctx.claimedBoundary === 'access' && !boundaryPassed && !impactBacked && !implicitReadDisclosure(store, claims, ctx).satisfied) {
      failures.push(
        'boundary: access-control claim requires a denied/challenged control plus a crossing variant, ' +
          'or an actor/precondition differential backed by data/state evidence.',
      )
    }
  }
  const hasEvalOrFp = okChecks.some(p => {
    if (hasFp(p)) return true
    const pc = p.claim
    return pc.kind === 'body_contains' && pc.absent !== true && pc.text.length >= 4 &&
      okChecks.some(a => a.claim.kind === 'body_contains' && a.claim.absent === true &&
        a.claim.text === pc.text && a.claim.exchangeId !== pc.exchangeId && hasOkStatus(store.get(a.claim.exchangeId)))
  })
  const citedRecords = citedHttpRecords(store, claims, ctx.allowedExchangeIds, false)
  if (!authState && !okChecks.some(c => isTerminalCheck(c) && !claimProbeIsUnverifiedStub(store, c)) && !hasEvalOrFp) {
    const ok2xx = citedHttpRecords(store, claims, ctx.allowedExchangeIds, true).filter(hasOkStatus)
    const p2xx = ok2xx.filter(r => r.request?.sessionRole === 'probe'), m2xx = ok2xx.filter(r => isMutatingMethod(r.request?.method))
    const primary = p2xx.length > 0 ? p2xx : (m2xx.length > 0 ? m2xx : ok2xx)
    if (primary.length > 0 && primary.every(r => detectIntermediateStub(r, store.body(r.exchangeId)).isStub)) {
      const minSeq = Math.min(...primary.map(r => r.seq))
      const before = [...ok2xx].reverse().find(r => r.seq < minSeq && !isMutatingMethod(r.request?.method))
      const beforeBody = before ? store.body(before.exchangeId) : undefined
      const hasAfter = ok2xx.some(r => {
        const b = store.body(r.exchangeId)
        return r.seq > minSeq && !primary.includes(r) && !detectIntermediateStub(r, b).isStub &&
          readsStubResourceTree(r, primary) && !afterReadbackIsIntermediateOnly(beforeBody, r, b).isStub
      })
      if (!hasAfter) failures.push(STANDALONE_TERMINAL_IMPACT_HINT)
    }
  }
  const failed = checks.find(c => !c.passed) ?? null, missing = new Set<string>()
  for (const c of checks) for (const item of describeMissingEvidence(c)) missing.add(item)
  for (const [re, tok] of FAILURE_MISSING_RULES) if (failures.some(f => re.test(f))) missing.add(tok)
  const rejectedBy = failed
    ? (isStr(failed.observed?.rejectedBy) ? failed.observed.rejectedBy : failed.claim.kind)
    : failures.length > 0
      ? (FAILURE_REJECTED_BY_RULES.find(([pfx]) => failures.some(f => f.startsWith(pfx)))?.[1] ?? 'oracle')
      : null
  const impactProbeId = claims.find((c): c is Extract<VerifyClaim, { kind: 'impact' }> => c.kind === 'impact')?.probeExchangeId
  const endpoint = citedRecords.find(r => r.request?.sessionRole === 'probe')?.request?.pathAndQuery
    ?? (impactProbeId ? store.get(impactProbeId)?.request?.pathAndQuery : undefined)
    ?? citedRecords[citedRecords.length - 1]?.request?.pathAndQuery ?? null
  return {
    passed: checks.length > 0 && failures.length === 0, checks, failures, transcriptDigest: store.digest(),
    rejectedBy, missingEvidence: failures.length > 0 ? [...missing] : [], transcriptSummary: store.summaries(), endpoint,
  }
}

// Cross-attempt causal fingerprints
function normalizedValue(value: unknown, nonce: string): unknown {
  if (isStr(value)) {
    if (value.length <= MAX_OBSERVED_STRING_LENGTH) return normalizeDynamic(value, nonce)
    const stripped = nonce ? value.split(nonce).join('<nonce>') : value
    return `<hash:${createHash('sha256').update(stripped).digest('hex').slice(0, 16)}:${stripped.length}>`
  }
  if (Array.isArray(value)) return value.map(v => normalizedValue(v, nonce))
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, normalizedValue(v, nonce)]))
  }
  return value
}

const STANDARD_PATH_PREFIX_RE = /^(?:cwe|cve|rfc|iso|sha|aes|rsa|hmac|http|https|utf|tls|jwt|oauth|v\d+)$/i
const STANDARD_ALGO_TOKEN_RE = /^(?:sha\d+|aes\d+|hs\d+|rs\d+|es\d+|utf\d+|base\d+|http\d+)$/i

function isDynamicPathSegment(decoded: string): boolean {
  if (decoded.length > 256 || /^\d+$/.test(decoded) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(decoded) ||
      /^[0-9a-f]{16,}$/i.test(decoded) || /^gx-[0-9a-f-]{4,}$/i.test(decoded) ||
      /^cap:[A-Za-z0-9_.:-]+$/.test(decoded) || /\[redacted(?::[^\]]+)?\]/i.test(decoded) ||
      /^[a-z]{2,10}_[A-Za-z0-9]{8,}$/.test(decoded)) return true
  const pref = /^([a-z]{2,12})[-_][A-Za-z0-9]{3,}$/i.exec(decoded)
  if (pref && hasDigit(decoded) && !STANDARD_ID_PREFIXES.has(pref[1]!.toLowerCase())) return true
  const parts = decoded.split(/[-_]/)
  if (parts.length >= 2 && /^[a-z][a-z0-9]*$/i.test(parts[0]!) && !STANDARD_PATH_PREFIX_RE.test(parts[0]!)) {
    const tail = parts.slice(1)
    if (tail.some(p => /^(?=[a-z0-9]*\d)[a-z0-9]{4,}$/i.test(p) && !STANDARD_ALGO_TOKEN_RE.test(p)) ||
        (parts.length >= 3 && tail.some(p => /^\d+$/.test(p)) && tail.filter(hasDigit).length >= 2)) return true
  }
  return false
}

function pathFingerprint(path: string | undefined): string {
  if (!path) return ''
  const [pathname, search] = path.split('?')
  const templated = pathname.split('/').map((seg, i) => {
    if (i === 0 || seg === '') return seg
    let dec = seg
    if (seg.includes('%')) { try { dec = decodeURIComponent(seg) } catch { dec = seg } }
    const ext = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(dec)
    if (ext && isDynamicPathSegment(ext[1]!)) return `*${ext[2]!.toLowerCase()}`
    return isDynamicPathSegment(dec) ? '*' : seg.toLowerCase()
  }).join('/')
  const params = (search ?? '').split('&').filter(Boolean).map(p => p.split('=')[0]).sort()
  return `${templated}${params.length ? '?' + params.join('&') : ''}`
}

const sortedUniqueStrings = (v: unknown, nonce: string): string[] =>
  Array.isArray(v) ? [...new Set(v.filter((x): x is string => isStr(x) && x.length > 0).map(x => normalizeDynamic(x, nonce)))].sort() : []

function impactDeltaKind(obs: Record<string, unknown> | null, hasPersisted: boolean, hasProtected: boolean): string | null {
  if (isStr(obs?.deltaKind) && obs.deltaKind.length > 0) return obs.deltaKind
  if (obs?.crossTenant === true) return 'cross_tenant'
  if (obs?.roleDifferential === true) return 'role_differential'
  if (obs?.repeatedTransition === true) return 'repeated_transition'
  if (hasProtected) return 'protected_field'
  if (Array.isArray(obs?.disclosureFields) && obs.disclosureFields.length > 0) return 'disclosure'
  if (obs?.activeMarkup === true) return 'active_markup'
  if (obs?.oobDelivered === true) return 'oob'
  if (obs?.fingerprint != null) return 'error_fingerprint'
  if (obs?.boolean != null || obs?.statusBoolean === true) return 'boolean_differential'
  if (obs?.timing != null) return 'timing'
  if (hasPersisted) return 'persisted_delta'
  return (obs?.boundaryControlDenied === true || obs?.boundary === true) ? 'boundary' : null
}

function edgeKindsFrom(list: unknown, requireVerified: boolean): string[] {
  if (!Array.isArray(list)) return []
  return list.map(asRecord)
    .filter((e): e is Record<string, unknown> => e !== null && (!requireVerified || e.verified !== false) && isStr(e.kind) && e.kind.length > 0)
    .map(e => e.kind as string).sort()
}

function compositeVerifiedEdgeKinds(
  obs: Record<string, unknown> | null, receipt: Record<string, unknown> | null, passed: boolean,
): string[] {
  if (Array.isArray(obs?.verifiedEdgeKinds)) return obs.verifiedEdgeKinds.filter((k): k is string => isStr(k) && k.length > 0).sort()
  if (Array.isArray(obs?.verifiedEdges)) return edgeKindsFrom(obs.verifiedEdges, true)
  return passed ? edgeKindsFrom(receipt?.causalEdges, false) : []
}

export interface CausalFingerprint {
  kind: VerifyClaim['kind']; method: string; path: string
  status: number | null; expectation: unknown; observed: unknown
}

const obsBool = (o: Record<string, unknown> | null, k: string): boolean | undefined =>
  o && Object.hasOwn(o, k) && typeof o[k] === 'boolean' ? o[k] as boolean : undefined
const obsNum = (o: Record<string, unknown> | null, k: string): number | undefined =>
  o && Object.hasOwn(o, k) && typeof o[k] === 'number' ? o[k] as number : undefined
const obsStr = (o: Record<string, unknown> | null, k: string): string | undefined =>
  o && Object.hasOwn(o, k) && isStr(o[k]) ? o[k] as string : undefined

function buildFp(
  kind: VerifyClaim['kind'], rec: VerifyTranscriptRecord | undefined, expectation: unknown, observed: unknown,
  opts?: { path?: string | undefined; status?: number | null },
): CausalFingerprint {
  return {
    kind, method: rec?.request?.method ?? '',
    path: pathFingerprint(opts && Object.hasOwn(opts, 'path') ? opts.path : rec?.request?.pathAndQuery),
    status: opts && Object.hasOwn(opts, 'status') ? (opts.status ?? null) : recordStatus(rec),
    expectation, observed,
  }
}

export function causalFingerprints(
  store: TranscriptStore, checks: readonly VerifyClaimCheck[], nonce: string,
): CausalFingerprint[] {
  return checks.map(check => {
    const c = check.claim, obs = asRecord(check.observed)
    switch (c.kind) {
      case 'timing':
        return buildFp(c.kind, store.get(c.variantIds[0]),
          { maxPValue: c.maxPValue ?? 0.05, minPairs: c.minPairs ?? 5 },
          normalizedValue({ separated: check.passed, separationBucket: Number(Number(check.observed?.separation ?? 0) >= 3) }, nonce))
      case 'impact': {
        const probe = store.get(c.probeExchangeId), statusCode = recordStatus(probe) ?? obsNum(obs, 'statusCode') ?? null
        const changedFields = Array.isArray(obs?.changedFields)
          ? sortedUniqueStrings(obs.changedFields, nonce)
          : (Array.isArray(obs?.persisted) ? sortedUniqueStrings(obs.persisted, nonce) : [])
        const hasPersistedDelta = obsBool(obs, 'hasPersistedDelta') ?? obsBool(obs, 'persisted') ??
          (Array.isArray(obs?.persisted) ? obs.persisted.length > 0 : changedFields.length > 0)
        const hasProtectedDelta = obsBool(obs, 'hasProtectedDelta') ??
          (Array.isArray(obs?.protectedFields) ? obs.protectedFields.length > 0 : false)
        return buildFp(c.kind, probe, { impactClass: c.impactClass, oracleEvents: [...(c.oracleEvents ?? [])].sort() }, {
          passed: Boolean(check.passed), impactClass: c.impactClass, changedFields,
          deltaKind: impactDeltaKind(obs, hasPersistedDelta, hasProtectedDelta),
          hasPersistedDelta, hasProtectedDelta, statusCode,
        }, { status: statusCode })
      }
      case 'boundary': {
        const ctl = store.get(c.controlExchangeId), probe = store.get(c.probeExchangeId)
        const controlStatus = recordStatus(ctl) ?? obsNum(obs, 'controlStatus') ?? null
        const probeStatus = recordStatus(probe) ?? obsNum(obs, 'probeStatus') ?? null
        const actorRoleDiff = obsBool(obs, 'actorRoleDiff') ?? obsBool(obs, 'actorDifferential') ??
          ((ctl?.request?.personaHandle ?? null) !== (probe?.request?.personaHandle ?? null))
        return buildFp(c.kind, probe, { boundaryClass: c.boundaryClass },
          { passed: Boolean(check.passed), boundaryClass: c.boundaryClass, controlStatus, probeStatus, actorRoleDiff },
          { status: probeStatus })
      }
      case 'structural_diff':
        return buildFp(c.kind, store.get(c.variantIds[0]),
          { minRounds: c.minRounds ?? 3, minDeltaTokens: c.minDeltaTokens ?? 1 },
          { passed: Boolean(check.passed), separated: Boolean(check.passed), minRounds: c.minRounds ?? 3 })
      case 'race': {
        const recs = c.exchangeIds.map(id => store.get(id)).filter((r): r is VerifyTranscriptRecord => r !== undefined)
        const winning = recs.find(hasOkStatus) ?? recs[0]
        const okCount = obsNum(obs, 'succeededCount') ??
          (Array.isArray(obs?.statuses) ? obs.statuses.filter(s => isHttp2xx(typeof s === 'number' ? s : null)).length
            : recs.length > 0 ? recs.filter(hasOkStatus).length : (obsNum(obs, 'distinctOutcomes') ?? 0))
        return buildFp(c.kind, winning, { mode: c.mode ?? null, minDistinctOutcomes: c.minDistinctOutcomes ?? 2 }, {
          passed: Boolean(check.passed), mode: c.mode ?? obsStr(obs, 'mode') ?? null,
          succeededCountBucket: okCount >= 2 ? '>=2' : okCount,
        })
      }
      case 'mfa':
        return buildFp(c.kind, store.get(c.postChallengeExchangeId), { mfa: true },
          normalizedValue(check.observed ?? { passed: check.passed }, nonce))
      case 'composite_receipt': {
        const host = c.verificationId ? store.getCompositeVerification(c.verificationId) : undefined
        const receipt = asRecord(c.compositeReceipt), ti = asRecord(receipt?.terminalImpact)
        const termHopId = obsStr(ti, 'terminalHopId') ?? null
        const hops = Array.isArray(receipt?.hops) ? receipt.hops.map(asRecord).filter((h): h is Record<string, unknown> => h !== null) : []
        const termHop = (termHopId ? hops.find(h => h.hopId === termHopId) : null) ?? hops[hops.length - 1] ?? null
        const termExIds = Array.isArray(termHop?.exchangeIds)
          ? termHop.exchangeIds.filter((id): id is string => isStr(id) && id.length > 0) : []
        const termId = c.terminalExchangeId ?? termExIds[termExIds.length - 1] ?? c.exchangeIds[c.exchangeIds.length - 1]
        const rawTerm = termId ? store.get(termId) : undefined
        const term = rawTerm && hasOkStatus(rawTerm) ? rawTerm : (termExIds.map(id => store.get(id)).find(hasOkStatus) ?? rawTerm)
        const hopCount = obsNum(obs, 'hopCount') ?? (typeof host?.hopCount === 'number' ? host.hopCount
          : typeof c.hopCount === 'number' ? c.hopCount : (Array.isArray(receipt?.hops) ? receipt.hops.length : null))
        const modeBVerified = obsBool(obs, 'modeBVerified') ??
          Boolean(check.passed && (host?.replayMode ?? c.replayMode ?? receipt?.replayMode) === 'one_shot_transcript')
        return buildFp(c.kind, term, {
          chainId: normalizeDynamic(c.chainId, nonce), terminalVulnClass: c.terminalVulnClass,
          hopCount: c.hopCount ?? null, replayMode: c.replayMode ?? 'fresh_clean_replay',
        }, {
          confirmed: Boolean(check.passed),
          terminalOracleFamily: obsStr(obs, 'terminalOracleFamily') ?? obsStr(ti, 'oracleFamily') ?? null,
          hopCount, verifiedEdgeKinds: compositeVerifiedEdgeKinds(obs, receipt, Boolean(check.passed)), modeBVerified,
        }, { path: c.route ?? term?.request?.pathAndQuery })
      }
      case 'host_evaluated_expression':
        return buildFp(c.kind, store.get(c.probeIds[0]!),
          { vulnClass: c.vulnClass ?? null, challenges: c.hostMintedChallengeIds.length },
          { passed: Boolean(check.passed), family: obsStr(obs, 'family') ?? null })
      default: {
        const rec = store.get(c.exchangeId)
        const exp = c.kind === 'status' ? c.expected
          : c.kind === 'header' ? { name: c.name.toLowerCase(), equals: c.equals, matches: c.matches, absent: c.absent }
          : c.kind === 'body_contains' ? { absent: c.absent, text: normalizeDynamic(c.text, nonce) }
          : c.kind === 'jsonpath' ? { path: c.path, equals: c.equals, matches: c.matches, exists: c.exists }
          : c.kind === 'css'
            ? { selector: c.selector, exists: c.exists, count: c.count, textEquals: c.textEquals, textContains: c.textContains }
          : c.kind === 'dom_sentinel' ? { sentinel: normalizeDynamic(c.sentinel, nonce), mode: c.mode ?? 'executed' }
          : c.kind === 'oob' ? { expectHit: c.expectHit ?? true } : null
        const observed = c.kind === 'body_contains'
          ? { passed: Boolean(check.passed), absent: Boolean(c.absent) }
          : c.kind === 'jsonpath' && c.equals === undefined
            ? (() => {
                const v = obs && Object.hasOwn(obs, 'value') ? obs.value : check.observed
                return {
                  passed: Boolean(check.passed), exists: v !== undefined && v !== null,
                  valueType: v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v,
                }
              })()
            : normalizedValue(check.observed ?? null, nonce)
        return buildFp(c.kind, rec, normalizedValue(exp, nonce), observed)
      }
    }
  })
}
