/**
 * Pure helpers for the v9 corroborated modern-SaaS verification bridge (layer `v9`).
 *
 * - `captureV9ExchangeCustody`: the single authoritative v9 broker-exchange custody capture. It records two planes:
 *   strict broker-observed custody metadata (`meta.brokerReqHeaders`, never overlaid) and the host-only causal TRACE
 *   plane fed to `trace-proof-compiler.ts`. CA-W2 D2a: the trace plane keeps non-secret query params and caller headers
 *   verbatim. It does not take the heuristic broker `redact()` view, which turns token/sessionId/CSRF-style keys into
 *   literal `[redacted]` placeholders that the compiler would replay as-is. It scrubs only EXACT named secrets.
 * - `corroboratedVerifyEventParams`: structured non-secret call parameters for the `v9.option7.corroborated_verify`
 *   event, so trajectory replay (`scripts/v9-replay-dogfood-trajectories.ts`) can re-drive every live call.
 * - `parseVerifyCorroboratedAction`: worker tool-arg -> typed `CorroboratedVerifyRequest` (fail fast on missing args).
 * - `decodeRecordedResponseJson`: record-time Next.js Server Action RSC Flight decode, so every downstream consumer
 *   (tenancy verifier, baseline-id registry, transcript adjudicator) reads the same structured `responseJson`.
 */
import { normalizeCapabilityHandleKey, type CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { WireCredentialProvenance } from '../boundary/transport/broker.ts'
import { REDACTION_SENTINEL_RE } from '../boundary/custody/derived.ts'
import type { SignedUrlPersonaPrivilege } from '../kernel/index.ts'
import type { NamedSecret } from '../redact.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import type { CorroboratedVerifyRequest } from '../verify/inline/modern-saas-corroborator.ts'
import type { InvestigatorAction } from './option7-coordinator.ts'

export interface HostExchangeCustodyMeta {
  readonly bodySha256?: string
  readonly actor: string
  readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly credentialFingerprint?: string | null
  readonly wireCredentialProvenance?: WireCredentialProvenance | null
  readonly egressIp?: string | null
  /** Strictly broker-observed request headers (`res.reqHeaders`), never overlaid with model `req.headers`. */
  readonly brokerReqHeaders: Readonly<Record<string, string>>
}

/** Persona-owned credential headers: the broker injects them, so they are never overlaid from caller headers on a persona hop. */
const PERSONA_OWNED_TRACE_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization', 'cookie'])

/** Replace EXACT named-secret values (>= 6 chars) with their placeholders; no heuristic key/shape erasure. */
export function stripNamedSecrets(text: string, secrets: readonly NamedSecret[]): string {
  let out = text
  for (const s of secrets) if (s.value.length >= 6 && out.includes(s.value)) out = out.split(s.value).join(s.placeholder)
  return out
}

/**
 * Record-time response JSON: plain `JSON.parse` result when available, else the clean data row of a Next.js Server
 * Action `text/x-component` Flight body (`undefined` on error/auth-denial/redirect frames or non-Flight bodies).
 */
export function decodeRecordedResponseJson(
  parsed: unknown, headers: Readonly<Record<string, string>> | null | undefined, body: string | null | undefined, origin: string,
): unknown {
  return parsed !== undefined ? parsed : extractNextActionFlightData(headers, body, origin)
}

/** Recorded v9 exchange plus derived-credential custody read by `transcript-adjudicator` provenance enrichment. */
export type V9RecordedExchange = RecordedRequestExchange & {
  readonly consumedCapabilities?: readonly string[]
  readonly derivedCredentialId?: string
  readonly injectedRequestDigests?: readonly string[]
}

/**
 * Capability-authenticated send (`capabilityId`, never persona-injected): the consumed `cap:` handle plus, when the
 * run's `CredentialProvenanceStore` tracks it, the derived credential context id and its injected value digest.
 */
function capabilityCustody(
  capabilityId: string | null | undefined, provenance: CredentialProvenanceStore | null | undefined,
): Pick<V9RecordedExchange, 'consumedCapabilities' | 'derivedCredentialId' | 'injectedRequestDigests'> {
  const handle = typeof capabilityId === 'string' ? normalizeCapabilityHandleKey(capabilityId) : ''
  if (!handle) return {}
  const ctx = provenance?.resolveByCapabilityHandle(handle) ?? null
  return { consumedCapabilities: [handle], ...(ctx ? { derivedCredentialId: ctx.contextId, injectedRequestDigests: [ctx.valueDigest] } : {}) }
}

const lowerKeys = (headers: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))

/** Single authoritative v9 broker-exchange custody capture (strictly broker-observed reqHeaders, actor, credentialFingerprint, egressIp). */
export function captureV9ExchangeCustody(input: {
  readonly exchangeId: string
  readonly usePersona: boolean
  readonly principalId?: string | null
  readonly principalTier?: string | null
  /** Engine `capabilityId` (vault id or `cap:` handle) whose value the send carried; stamped as `consumedCapabilities`. */
  readonly capabilityId?: string | null
  /** Run-scoped derived-credential store (the SAME instance World Builder registers into) for `derivedCredentialId`. */
  readonly credentialProvenance?: CredentialProvenanceStore | null
  /** Filtered headers actually passed to broker (`brokerReq.headers`, already stripped of persona-owned headers when `usePersona`). */
  readonly sentRequestHeaders?: Readonly<Record<string, string>>
  /** Pre-redaction `brokerReq.pathAndQuery` (D2a). When set, it is recorded on the trace plane with exact named secrets scrubbed. */
  readonly sentPathAndQuery?: string
  /** Exact named secrets to scrub from the trace-plane path and caller-header overlay (never heuristic redaction). */
  readonly secrets?: readonly NamedSecret[]
  readonly requestBody?: string
  readonly requestJson?: unknown
  readonly responseBody: string
  readonly responseJson?: unknown
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly timestampMs: number
  readonly brokerResult: {
    readonly origin: string
    readonly method: string
    readonly pathAndQuery: string
    readonly personaHandle: string | null
    readonly status: number
    readonly mediaType: string
    readonly reqHeaders: Readonly<Record<string, string>>
    readonly bodySha256: string
    readonly credentialFingerprint?: string
    readonly wireCredentialProvenance?: WireCredentialProvenance
    readonly egressIp?: string | null
  }
}): { readonly recorded: V9RecordedExchange; readonly meta: HostExchangeCustodyMeta } {
  const { brokerResult: res, usePersona, principalId, principalTier } = input
  const secrets = input.secrets ?? []
  // C1: Modern-SaaS custody keeps STRICTLY broker-observed res.reqHeaders (never overlays model req.headers).
  const brokerReqHeaders = lowerKeys(res.reqHeaders)
  // D2a trace plane: overlay the caller-sent headers (persona hops included; persona-owned credential headers are never
  // taken from the caller under a persona) so non-secret custom headers are not replayed as heuristic `[redacted]`
  // placeholders. A broker-observed placeholder the caller did NOT send (e.g. a broker-injected CSRF header) is dropped,
  // so a replay lets the broker inject it again instead of sending the literal placeholder (and suppressing injection).
  let traceReqHeaders: Record<string, string> = brokerReqHeaders
  if (input.sentRequestHeaders) {
    const sent = Object.fromEntries(Object.entries(lowerKeys(input.sentRequestHeaders))
      .filter(([k]) => !usePersona || !PERSONA_OWNED_TRACE_HEADERS.has(k))
      .map(([k, v]) => [k, stripNamedSecrets(v, secrets)]))
    const observed = Object.fromEntries(Object.entries(brokerReqHeaders)
      .filter(([k, v]) => k in sent || PERSONA_OWNED_TRACE_HEADERS.has(k) || !REDACTION_SENTINEL_RE.test(v)))
    traceReqHeaders = { ...observed, ...sent }
  }
  const tracePathAndQuery = typeof input.sentPathAndQuery === 'string' && input.sentPathAndQuery.startsWith('/')
    ? stripNamedSecrets(input.sentPathAndQuery, secrets)
    : res.pathAndQuery
  const actor = (res.personaHandle ?? (usePersona ? principalId : null) ?? 'anon').trim() || 'anon'
  const personaPrivilege: SignedUrlPersonaPrivilege = !usePersona ? 'anon' : principalTier === 'high' ? 'privileged' : 'unprivileged'
  const meta: HostExchangeCustodyMeta = {
    bodySha256: res.bodySha256,
    actor,
    personaPrivilege,
    credentialFingerprint: res.credentialFingerprint ?? null,
    wireCredentialProvenance: res.wireCredentialProvenance ?? null,
    egressIp: res.egressIp ?? null,
    brokerReqHeaders,
  }
  const recorded: V9RecordedExchange = {
    exchangeId: input.exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: tracePathAndQuery,
    ...(usePersona && actor !== 'anon' ? { persona: actor } : {}),
    requestHeaders: traceReqHeaders,
    ...(input.requestBody !== undefined ? { requestBody: input.requestBody } : {}),
    ...(input.requestJson !== undefined ? { requestJson: input.requestJson } : {}),
    status: res.status,
    mediaType: res.mediaType,
    responseHeaders: { ...input.responseHeaders },
    responseBody: input.responseBody,
    ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}),
    timestampMs: input.timestampMs,
    ...capabilityCustody(input.capabilityId, input.credentialProvenance),
  }
  return { recorded, meta }
}

/** Max length of any echoed call parameter in the event payload. */
const EVENT_PARAM_MAX = 256
const clip = (v: string): string => v.slice(0, EVENT_PARAM_MAX)

/** Structured non-secret call parameters for the `v9.option7.corroborated_verify` event (trajectory replay input). */
export function corroboratedVerifyEventParams(
  req: CorroboratedVerifyRequest,
  live: { readonly method?: string; readonly path?: string },
): Record<string, string> {
  const liveShape = {
    ...(live.method ? { method: clip(live.method.toUpperCase()) } : {}),
    ...(live.path ? { path: clip(live.path.split('?')[0] ?? live.path) } : {}),
  }
  switch (req.kind) {
    case 'sca_corroborated_cve':
      return {
        kind: req.kind, advisoryId: clip(req.advisoryId), packageName: clip(req.packageName),
        ...(req.expectedRoutePattern ? { expectedRoutePattern: clip(req.expectedRoutePattern) } : {}), ...liveShape,
      }
    case 'signed_url_upload_policy':
      return { kind: req.kind, handlerFile: clip(req.handlerFile), handlerSymbol: clip(req.handlerSymbol), ...liveShape }
    case 'xff_ratelimit_bypass':
      return { kind: req.kind, ...liveShape }
  }
}

export interface VerifyCorroboratedAction {
  readonly tool: 'verify_corroborated'
  readonly kind: 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'
  readonly advisoryId?: string
  readonly packageName?: string
  readonly expectedRoutePattern?: string
  readonly handlerFile?: string
  readonly handlerSymbol?: string
  readonly liveExchangeId?: string
  readonly negativeControlExchangeId?: string
  readonly baselineExchangeIds?: readonly string[]
  readonly spoofedExchangeId?: string
  readonly spoofedFollowUpExchangeId?: string
  readonly postSpoofControlExchangeId?: string
}

function parseVerifyCorroboratedAction(
  action: VerifyCorroboratedAction,
  resolveId: (raw: unknown) => string,
): { readonly req: CorroboratedVerifyRequest } | { readonly error: string } {
  const str = (raw: unknown): string => (typeof raw === 'string' ? raw.trim() : '')
  const kind = action.kind
  if (kind === 'sca_corroborated_cve') {
    const advisoryId = str(action.advisoryId), packageName = str(action.packageName)
    const liveExchangeId = resolveId(action.liveExchangeId), negativeControlExchangeId = resolveId(action.negativeControlExchangeId)
    if (!advisoryId || !packageName || !liveExchangeId || !negativeControlExchangeId) {
      return { error: 'sca_corroborated_cve requires advisoryId, packageName, liveExchangeId, and negativeControlExchangeId.' }
    }
    return { req: { kind, advisoryId, packageName, liveExchangeId, negativeControlExchangeId, ...(typeof action.expectedRoutePattern === 'string' ? { expectedRoutePattern: action.expectedRoutePattern.trim() } : {}) } }
  }
  if (kind === 'signed_url_upload_policy') {
    const handlerFile = str(action.handlerFile), handlerSymbol = str(action.handlerSymbol), liveExchangeId = resolveId(action.liveExchangeId)
    if (!handlerFile || !handlerSymbol || !liveExchangeId) return { error: 'signed_url_upload_policy requires handlerFile, handlerSymbol, and liveExchangeId.' }
    return { req: { kind, handlerFile, handlerSymbol, liveExchangeId } }
  }
  if (kind === 'xff_ratelimit_bypass') {
    const baselineExchangeIds = Array.isArray(action.baselineExchangeIds) ? action.baselineExchangeIds.map(resolveId).filter(Boolean) : []
    const spoofedExchangeId = resolveId(action.spoofedExchangeId)
    const spoofedFollowUpExchangeId = resolveId(action.spoofedFollowUpExchangeId)
    const postSpoofControlExchangeId = resolveId(action.postSpoofControlExchangeId)
    if (baselineExchangeIds.length < 3 || !spoofedExchangeId || !spoofedFollowUpExchangeId || !postSpoofControlExchangeId) {
      return { error: 'xff_ratelimit_bypass requires baselineExchangeIds (>=3), spoofedExchangeId, spoofedFollowUpExchangeId, and postSpoofControlExchangeId.' }
    }
    return { req: { kind, baselineExchangeIds, spoofedExchangeId, spoofedFollowUpExchangeId, postSpoofControlExchangeId } }
  }
  return { error: 'kind must be sca_corroborated_cve, signed_url_upload_policy, or xff_ratelimit_bypass.' }
}
