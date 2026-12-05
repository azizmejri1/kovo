/**
 * Layer-3 verification RPC bridge (v6 Phase 3 MVP).
 *
 * Workers run untrusted verification scripts inside a `--network none` sandbox. Those scripts
 * never speak to the target directly and never hold persona credentials. Instead every
 * `http` / `http2` / `browser` / `oob` call crosses a Unix-domain socket into this server, which
 * owns the Layer-1 grant:
 *
 *   - scope is the exact `Grant.canRead` predicate used by the broker,
 *   - credentials are injected host-side (`buildPersonaHeader`) and redacted before a response
 *     leaves this process,
 *   - every exchange is appended to a tamper-evident, HMAC-signed transcript.
 *
 * The script may only return *claims* that reference transcript exchange ids. The transcript
 * oracle re-evaluates those claims against the recorded exchanges, so a fabricated stdout line
 * or a hand-written "passed: true" can never confirm a finding. `verifyScript()` additionally
 * re-runs the candidate once in a fresh session with a fresh nonce and requires both oracles to
 * pass and both transcripts to agree on the causal artifact.
 *
 * This module intentionally does not import replay-verifier, execution, store or broker internals
 * beyond the public `RequestBroker` / `Grant` seam. Impact semantics are shared with the replay
 * path through the pure `oracle-invariants` module, so both paths dismiss the same over-claims.
 *
 * Layout: `VerifyRpcServer` is the most-derived class of a base-first chain, one layer per module:
 * `verify-rpc-session.ts` (state, socket lifecycle, framing, scrubbing) -> `verify-rpc-exchange.ts`
 * (broker-routed http/http2/race) -> `verify-rpc-browser-oob.ts` (browser, OOB / tenancy canaries) ->
 * `verify-rpc-crypto.ts` (hmac/hash/jwt derivations) -> `verify-rpc-transcript.ts` (host-signed
 * transcript, verdict relays, prove host) -> this facade (op dispatch, request parsing, capability
 * injection & seal, async polling, composite verify). Shared types live in `verify-rpc-types.ts`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { BrokerApprovalRequired, BrokerDenied } from '../../boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import { buildPersonaSecretNeedles } from '../../boundary/custody/vault.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  checkSealRateLimit, normalizeDerivedSecretKind, resolveSealJsonPath, toPublicCapabilityMeta,
  validateCapabilitySealValue,
} from '../../boundary/egress/sanitizer.ts'
import {
  SEAL_FIELD_NOT_FOUND_ERROR, SEAL_REGEX_RETIRED_ERROR, awaitAsyncConvergence, consumeRunCompositeVerifyBudget,
  consumeRunSealBudget, formatDerivedHandle, isDerivedCapabilityHandle,
} from '../../boundary/custody/derived.ts'
import type {
  AsyncPollProfile, CapabilityConsumptionAttestation, CapabilitySourceProvenance, InjectCapabilityTarget,
} from '../../boundary/custody/derived.ts'
import { resolveTranscriptReplayMode } from '../../composite-receipt.ts'
import type { HostAsyncPollRecord, HostCryptoAttestation } from '../../composite-receipt.ts'
import { isReadMethod, resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { extractSealMetadataHeaders } from '../../own-org-terminal-guard.ts'
import { serverBoundGrantTenant } from '../../v8-oracle-families.ts'
import {
  compileAsyncMatchPredicate, consumeRunAsyncPollAttemptBudget, consumeRunAsyncPollCallBudget,
  evaluateAsyncMatchPredicate, parseCapabilityArg, parseVerifyAuthMutation, resolvePersonaAuthKind,
} from '../script/verify-support.ts'
import type { ParsedCapabilityArg } from '../script/verify-support.ts'
import { asRecord, evaluateJsonPath } from '../../verify-claims.ts'
import type {
  TranscriptStore, VerifyTranscriptRequest, VerifyTranscriptRecord, VerifyClaim,
} from '../../verify-claims.ts'
import {
  handleProveAccessBoundary, handleProvePersistedMutation, handleProveDifferential, handleProveOob, handleProveRace,
  handleProveInjection, handleProveSignedUrlMint,
} from '../../verify-prove-handlers.ts'
import type { ProveHttpExchangeResult } from '../../verify-prove-handlers.ts'
import { buildLocalAttemptFactory } from '../script/verify-runner.ts'
import type { LocalAttemptFactoryBaseOptions } from '../script/verify-runner.ts'
import { normalizeSessionGroupRole, SESSION_GROUP_ROLE_HINT } from './session-group-role.ts'
import type { VerifyRpcSessionOptions, RpcPayload, AuthCapabilityActor } from './verify-rpc-types.ts'
import { VERIFY_RPC_SDK_VERSION } from './verify-rpc-session.ts'
import { CAP_BODY_KEY_RE, CAP_BODY_FORBIDDEN_KEYS, isJsonObject } from './verify-rpc-exchange.ts'
import { VerifyRpcTranscriptBase } from './verify-rpc-transcript.ts'

export { VERIFY_RPC_SDK_VERSION, VERIFY_SDK_HEADER } from './verify-rpc-session.ts'
export {
  VERIFY_RPC_CONTAINER_DIR,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_NONCE_ENV,
  VERIFY_RESULT_ENV,
  VERIFY_RPC_HEADER,
  VERIFY_NONCE_HEADER,
  VERIFY_RESULT_MARKER,
  TranscriptStore,
  normalizeDynamic,
  parseVerifyScriptResult,
  mannWhitneyU,
  describeMissingEvidence,
  causalFingerprints,
} from '../../verify-claims.ts'
export type {
  VerifyExchangeOp,
  VerifyTranscriptRequest,
  VerifyTranscriptResponse,
  VerifyTranscriptArtifact,
  VerifyTranscriptRecord,
  TranscriptSummary,
  TranscriptCompositeVerification,
  VerifyClaim,
  VerifyScriptResult,
  VerifyClaimCheck,
  VerifyOracleResult,
  VerifyClaimContext,
  VerifyCanaryCheck,
  VerifyOobSubscriptionView,
  VerifyOobAwaitView,
  VerifyOobPromotionView,
  VerifyCanaryBroker,
  MannWhitneyResult,
  CausalFingerprint,
} from '../../verify-claims.ts'
export {
  KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS,
  KOVO_VERIFY_USAGE_HINT,
  redactStderrPreview,
  prepareVerifyScript,
  verifyScript,
  runCandidateLocally,
} from '../script/verify-runner.ts'
export type {
  VerificationCandidate,
  AttemptExecution,
  VerifyAttemptSession,
  VerifyReason,
  VerifyAttemptReport,
  VerifyVerdict,
  VerifyScriptOptions,
  RunCandidateLocallyOptions,
} from '../script/verify-runner.ts'

const MAX_PATH_LENGTH = 8192
const MAX_HEADERS = 64
const MAX_HEADER_VALUE = 4096

export type { VerifyBrowserRequest, VerifyBrowserResult, VerifyBrowserDriver, VerifyRpcSessionOptions } from './verify-rpc-types.ts'

const BROKER_FORBIDDEN_CALLER_HEADER_RE = /^(?:authorization|proxy-authorization|cookie)$/i
const AUTH_CAP_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|x-session-token|api-key|x-token|x-scim-token)$/i
const INLINE_CAP_RE = /(?<!\[redacted:)(?<![A-Za-z0-9_])cap(?::|%3[aA])hop_[A-Za-z0-9._-]+(?::|%3[aA])[A-Za-z0-9._-]+/g
const EXACT_BEARER_CAP_RE = /^\s*(?:Bearer\s+)*(cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+)\s*$/i
const EXACT_INLINE_CAP_RE = /^cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+$/
const SAFE_RPC_OP_RE = /^[a-z0-9._-]{1,40}$/i

function setHeaderCI(map: Record<string, string>, name: string, value: string): void {
  const lower = name.toLowerCase()
  for (const key of Object.keys(map)) {
    if (key.toLowerCase() === lower) delete map[key]
  }
  map[name] = value
}
const hasInlineCapCandidate = (text: string): boolean => text.includes('cap:') || /cap%3a/i.test(text)
/** `target: 'json' | 'body'` field path: `token`, `$.token`, `a.b`, `$.a.b` → validated object-key segments (no brackets/wildcards/empty segments/prototype keys). */
function parseCapBodyPath(raw: unknown): string[] {
  const s = typeof raw === 'string' ? raw.trim() : '', segs = (s.startsWith('$.') ? s.slice(2) : s).split('.')
  if (!s || segs.length > 16 || segs.some(seg => !CAP_BODY_KEY_RE.test(seg) || CAP_BODY_FORBIDDEN_KEYS.has(seg))) throw new Error(`capability target "json"/"body" requires bodyField/jsonPath naming a JSON object field (e.g. "token", "$.a.b": dot-separated [A-Za-z0-9_-] keys; no brackets, wildcards, empty segments, or __proto__/constructor/prototype); got ${s ? `"${s.slice(0, 64)}"` : 'none'}.`)
  return segs
}
/** `query: { k: v | v[] }` → URL-encoded query appended to the path (exact `cap:` paths untouched; non-scalar values fail closed). */ function appendQueryArg(path: unknown, query: unknown): unknown {
  if (query === undefined || query === null || typeof path !== 'string' || isDerivedCapabilityHandle(path.trim())) return path; if (!isJsonObject(query)) throw new Error('query must be a plain object of string/number/boolean values (or arrays of them).')
  const qs = new URLSearchParams(); for (const [k, v] of Object.entries(query)) for (const item of Array.isArray(v) ? v : [v]) { if (!['string', 'number', 'boolean'].includes(typeof item)) throw new Error('query values must be strings, numbers, booleans, or arrays of them.'); qs.append(k, String(item)) }; const enc = qs.toString(); return enc ? `${path}${path.includes('?') ? '&' : '?'}${enc}` : path
}
/** Whole-body JSON → `[doc]`; otherwise SSE (`text/event-stream`, or empty mediaType with `data:` lines) → bounded JSON `data:` frames in order (non-SSE content-types rejected; comments/event/id/retry/`[DONE]` ignored). */
function parseJsonOrSseFrames(body: string, mediaType: string): unknown[] {
  const c = body.replace(/^\uFEFF/, ''), mt = mediaType.split(';', 1)[0]?.trim() ?? '', out: unknown[] = []
  try { return [JSON.parse(c)] } catch { if (!/^text\/event-stream$/i.test(mt) && (mt || !/^data:/m.test(c))) return [] }
  for (const block of c.slice(0, 524_288).split(/(?:\r?\n){2,}/).slice(0, 2048)) { if (out.length >= 512) break; const data = block.split(/\r?\n/).filter(l => l.startsWith('data:')).map(l => l.slice(5).replace(/^ /, '')).join('\n').trim(); if (data && data !== '[DONE]' && data.length <= 65_536) try { out.push(JSON.parse(data)) } catch { /* non-JSON frame */ } }
  return out
}

// ---------------------------------------------------------------------------
// RPC server
// ---------------------------------------------------------------------------

export class VerifyRpcServer extends VerifyRpcTranscriptBase {
  constructor(options: VerifyRpcSessionOptions) {
    const getKernelSecrets = (): NamedSecret[] => {
      const out: NamedSecret[] = []
      if (options.grant.personas) {
        out.push(...buildPersonaSecretNeedles(options.grant.personas, {
          placeholderFor: persona => `[redacted:${persona.handle}]`,
        }))
      }
      if (options.grant.secrets) out.push(...options.grant.secrets)
      if (typeof options.broker.getRegisteredSecrets === 'function') out.push(...options.broker.getRegisteredSecrets())
      return out
    }
    super(options, getKernelSecrets)
  }

  protected async dispatch(payload: RpcPayload, nonce: string): Promise<unknown> {
    const op = payload.op
    const args = asRecord(payload.args) ?? {}
    if (op === 'hello') {
      const clientSdk = typeof args.sdkVersion === 'string' ? args.sdkVersion.trim() : ''
      if (clientSdk !== VERIFY_RPC_SDK_VERSION) throw new Error(`Verification SDK version mismatch: expected ${VERIFY_RPC_SDK_VERSION}, got ${clientSdk || '<missing>'}.`)
      return { sdkVersion: VERIFY_RPC_SDK_VERSION, nonce, runId: this.options.runId }
    }
    if (op === 'transcript') return this.handleTranscript(args)
    if (op === 'http' || op === 'http.send') return this.handleHttp(args, nonce, 'http')
    if (op === 'http2') return this.handleHttp2(args, nonce)
    if (op === 'browser') return this.handleBrowser(args, nonce)
    if (op === 'oob') return this.handleOob(args); if (op === 'mint_tenancy_canary') return this.handleMintTenancyCanary(args)
    if (op === 'race' || op === 'race.burst') return this.handleRace(args, nonce)
    if (op === 'capability.seal') return this.handleCapabilitySeal(args, nonce)
    if (op === 'crypto.hmacSign') return this.handleCryptoHmacSign(args, nonce); if (op === 'crypto.hash' || op === 'crypto.digest') return this.handleCryptoHash(args, nonce)
    if (op === 'crypto.jwtSign') return this.handleCryptoJwtSign(args, nonce)
    if (op === 'async.awaitResult') return this.handleAsyncAwaitResult(args, nonce)
    if (op === 'composite.verify') return this.handleCompositeVerify(args)
    if (op === 'prove.accessBoundary') return handleProveAccessBoundary(this.proveHost(), args, nonce)
    if (op === 'prove.persistedMutation') return handleProvePersistedMutation(this.proveHost(), args, nonce)
    if (op === 'prove.differential') return handleProveDifferential(this.proveHost(), args, nonce)
    if (op === 'prove.oob') return handleProveOob(this.proveHost(), args, nonce)
    if (op === 'prove.race') return handleProveRace(this.proveHost(), args, nonce)
    if (op === 'prove.injection') return handleProveInjection(this.proveHost(), args, nonce)
    if (op === 'prove.signedUrlMint') return handleProveSignedUrlMint(this.proveHost(), args, nonce)
    const safeOp = typeof op === 'string' && SAFE_RPC_OP_RE.test(op) ? op : '<invalid>'
    throw new Error(`Unsupported verification RPC operation: ${safeOp}`)
  }

  protected parseHttpArgs(args: Record<string, unknown>): {
    brokerRequest: BrokerHttpRequest; requestMeta: VerifyTranscriptRequest; liftedCap: ParsedCapabilityArg | null
  } {
    let originArg = args.origin
    let rawPathInput = args.path ?? args.pathAndQuery ?? args.endpoint
    if (rawPathInput === undefined && typeof args.url === 'string' && args.url.trim()) {
      const trimmedUrl = args.url.trim()
      if (/^https?:\/\//i.test(trimmedUrl)) {
        let parsedUrl: URL
        try { parsedUrl = new URL(trimmedUrl) } catch { throw new Error('Request URL is malformed.') }
        originArg = originArg ?? parsedUrl.origin
        rawPathInput = parsedUrl.pathname + parsedUrl.search
      } else {
        rawPathInput = trimmedUrl
      }
    }
    const { origin } = this.scopeOrigin(originArg)
    if (originArg !== undefined && typeof originArg !== 'string') throw new Error('origin must be a string.')
    const rawPath = appendQueryArg(rawPathInput ?? '/', args.query)
    const isExactCapPath = typeof rawPath === 'string' && isDerivedCapabilityHandle(rawPath.trim())
    if (typeof rawPath !== 'string' || (!isExactCapPath && (!rawPath.startsWith('/') || rawPath.startsWith('//'))) || rawPath.length > MAX_PATH_LENGTH || /[\r\n\0]/.test(rawPath)) {
      throw new Error('Request path is invalid or exceeds the 8 KiB limit.')
    }
    const method = String(args.method ?? 'GET').toUpperCase()
    const allowedMethods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
    if (!allowedMethods.has(method)) throw new Error('Unsupported HTTP method.')
    const headers: Record<string, string> = {}
    const rawHeaders = asRecord(args.headers) ?? {}
    if (Object.keys(rawHeaders).length > MAX_HEADERS) throw new Error('Too many request headers.')
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (typeof v !== 'string' || v.length > MAX_HEADER_VALUE || /[\r\n\0]/.test(k) || /[\r\n\0]/.test(v)) throw new Error('Invalid request header.')
      if (k.trimStart().startsWith(':')) continue
      headers[k] = v
    }
    if (typeof args.body === 'string' && args.json !== undefined) throw new Error('Pass either body or json, not both.'); const body = typeof args.body === 'string' ? args.body : args.json !== undefined ? JSON.stringify(args.json) : undefined; if (typeof args.body !== 'string' && body !== undefined && !Object.keys(headers).some(k => /^content-type$/i.test(k))) headers['content-type'] = 'application/json'
    if (body !== undefined && Buffer.byteLength(body) > 2 * 1024 * 1024) throw new Error('Request body exceeds 2 MiB.')
    const rawPersona = (typeof args.persona === 'string' && args.persona.trim()) || (typeof args.as === 'string' && args.as.trim()) || undefined
    let liftedCap: ParsedCapabilityArg | null = null
    let effectiveRawPersona = rawPersona
    if (rawPersona && /^cap:/i.test(rawPersona)) {
      if (!this.capabilityVault.getMeta(rawPersona)) throw new Error(`Unknown capability handle "${rawPersona}"; seal it first and pass { capability: handle }.`)
      const explicitCap = this.parseCapArg(args)
      if (explicitCap && explicitCap.handle !== rawPersona) throw new Error(`Persona "${rawPersona}" is a capability handle; pass { capability: handle } without a conflicting capability argument.`)
      liftedCap = explicitCap ?? { handle: rawPersona }
      effectiveRawPersona = undefined
    }
    const isAnonSentinel = Boolean(effectiveRawPersona && ['anonymous', 'anon', 'unauthenticated', 'none'].includes(effectiveRawPersona.toLowerCase()) && !this.options.grant.personas?.has(effectiveRawPersona))
    const persona = effectiveRawPersona && !isAnonSentinel ? effectiveRawPersona : undefined
    const session = typeof args.session === 'string' ? args.session : undefined
    const rawRole = typeof args.sessionGroupRole === 'string' ? args.sessionGroupRole : (typeof args.arm === 'string' ? args.arm : undefined)
    const role = rawRole === undefined ? undefined : normalizeSessionGroupRole(rawRole) // descriptive arm labels → canonical group
    if (rawRole !== undefined && !role) throw new Error(`Invalid session group role "${rawRole.slice(0, 64)}"; expected one of: ${SESSION_GROUP_ROLE_HINT}.`)
    const authMutation = parseVerifyAuthMutation(args.authMutation, persona)
    const brokerRequest: BrokerHttpRequest = {
      origin, method: method as BrokerHttpRequest['method'], pathAndQuery: rawPath,
      ...(Object.keys(headers).length ? { headers } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(persona ? { persona } : {}), ...(session ? { session } : {}),
      ...(persona && !isReadMethod(method) && args.csrfMode !== 'omit' && resolvePersonaAuthKind(this.options.grant.personas?.get(persona)) === 'cookie' ? { csrfBind: true } : {}), // live-seam symmetry
      ...(role ? { sessionGroupRole: role as BrokerHttpRequest['sessionGroupRole'] } : {}),
      ...(authMutation ? { authMutation: authMutation as BrokerHttpRequest['authMutation'] } : {}),
      ...(typeof args.followRedirects === 'boolean' ? { followRedirects: args.followRedirects } : {}),
      ...(typeof args.probeClass === 'string' ? { probeClass: args.probeClass } : {}),
      runId: this.options.runId,
      assignmentId: this.options.assignmentId,
    }
    const initialReqDig = this.workerBodyDigest(body), personaObj = persona ? this.options.grant.personas?.get(persona) : undefined
    return {
      brokerRequest, liftedCap,
      requestMeta: {
        origin, method, pathAndQuery: rawPath, headers, bodyBytes: initialReqDig.bodyBytes, bodySha256: initialReqDig.bodySha256,
        personaHandle: persona ?? null, sessionRole: role ?? null, actorRoleLabel: personaObj?.roleLabel ?? null,
        ...(personaObj?.tenantRef !== undefined ? { actorTenant: personaObj.tenantRef } : {}),
        ...(personaObj?.privilege !== undefined ? { actorPrivilege: personaObj.privilege } : {}), nonce: this.nonce,
      },
    }
  }

  private inferCapabilityTarget(cap: ParsedCapabilityArg): InjectCapabilityTarget {
    if (cap.target) return cap.target
    if (cap.headerName) return 'header'
    if (cap.cookieName) return 'cookie'
    if (cap.queryParam) return 'url'
    const meta = this.capabilityVault.getMeta(cap.handle)
    if (meta?.kind === 'cookie' || meta?.defaultCookieName) return 'cookie'
    if (meta?.kind === 'signed_url') return 'url'
    if (meta?.defaultHeaderName) return 'header'
    return 'bearer'
  }

  /** Capability arg → `ParsedCapabilityArg`; `target: 'json' | 'body'` validated here; raw control chars and blank/missing `header` names fail closed. */
  protected parseCapArg(args: Record<string, unknown>): (ParsedCapabilityArg & { bodyPath?: string[] }) | null {
    const obj = asRecord(args.capability), t = obj?.target ?? args.capabilityTarget ?? args.capability_target, isBody = t === 'json' || t === 'body', hnRaw = obj?.headerName ?? obj?.header_name ?? args.capabilityHeaderName ?? args.capability_header_name; if ([obj?.headerName, obj?.header_name, args.capabilityHeaderName, args.capability_header_name].some(v => typeof v === 'string' && /[\x00-\x1f\x7f]/.test(v))) throw new Error('Invalid capability headerName: control characters are forbidden.')
    const bodyPath = isBody && args.capability != null ? parseCapBodyPath(obj?.bodyField ?? obj?.jsonPath ?? args.capabilityBodyField ?? args.capabilityJsonPath) : undefined, { target: _t, ...rest } = obj ?? {}, cap = parseCapabilityArg(isBody ? { ...args, capability: obj ? rest : args.capability, capabilityTarget: undefined, capability_target: undefined } : args)
    if (cap && !bodyPath && this.inferCapabilityTarget(cap) === 'header' && ((typeof hnRaw === 'string' && !hnRaw.trim()) || (!cap.headerName && !this.capabilityVault.getMeta(cap.handle)?.defaultHeaderName))) throw new Error('capability target "header" requires headerName (an HTTP header token, e.g. "X-Api-Key"): pass { handle, target: "header", headerName } or capabilityHeaderName, or seal with defaultHeaderName.')
    return cap && bodyPath ? { ...cap, bodyPath } : cap
  }
  /** `target: 'json' | 'body'`: resolve the sealed value through host custody (origin/run/expiry checks + attestation) and set it at the validated path of an empty-or-JSON-object request body. */
  private injectBodyCapability(handle: string, path: readonly string[], body: string | undefined, targetUrl: string, method: string, headerMaps: Array<Record<string, string>>): { body: string; attestation: CapabilityConsumptionAttestation } {
    let root: unknown = {}
    if (body !== undefined && body.trim()) try { root = JSON.parse(body) } catch { root = undefined }
    if (!isJsonObject(root)) throw new Error('capability target "json"/"body" requires an empty request body or a JSON object body; refusing to inject into a non-JSON, array, or scalar body.')
    let cur: Record<string, unknown> = root
    for (const seg of path.slice(0, -1)) { const next = Object.hasOwn(cur, seg) ? cur[seg] : (cur[seg] = {}); if (!isJsonObject(next)) throw new Error(`capability body path segment "${seg}" holds a non-object value; cannot inject the capability beneath it.`); cur = next }
    const { rawValue, attestation } = this.resolveInlineHandle(handle, targetUrl, method, 'url')
    if (!rawValue) throw new Error(`Capability "${handle}" resolved to an empty value; refusing body injection.`)
    cur[path[path.length - 1]!] = rawValue
    if (!Object.keys(headerMaps[0] ?? {}).some(k => /^content-type$/i.test(k))) for (const m of headerMaps) setHeaderCI(m, 'Content-Type', 'application/json')
    return { body: JSON.stringify(root), attestation }
  }

  private resolveInlineHandle(
    handle: string, targetUrl: string, method: string, mode: 'url' | 'header' | 'bearer', headerName?: string,
  ): { rawValue: string; attestation: CapabilityConsumptionAttestation } {
    const hName = headerName ?? 'X-Kovo-Inline-Resolve', request = { url: targetUrl, method, headers: {} }, runId = this.capabilityVault.runId
    const injected = this.capabilityVault.injectCapabilityIntoRequest(mode === 'bearer' ? { handle, target: 'bearer', runId, request } : mode === 'header' ? { handle, target: 'header', headerName: hName, runId, request } : { handle, target: 'url', queryParam: '__kovo_resolve__', runId, request })
    const rawValue = mode === 'bearer' ? (injected.request.headers?.Authorization ?? '').replace(/^Bearer\s+/i, '') : mode === 'header' ? injected.request.headers?.[hName] ?? '' : new URL(injected.request.url).searchParams.get('__kovo_resolve__') ?? ''
    return { rawValue, attestation: injected.attestation }
  }

  protected applyCapabilityInjection(
    brokerRequest: BrokerHttpRequest, requestMeta: VerifyTranscriptRequest, cap: (ParsedCapabilityArg & { bodyPath?: string[] }) | null,
  ): {
    brokerRequest: BrokerHttpRequest; grant: Grant; requestMeta: VerifyTranscriptRequest
    attestation: CapabilityConsumptionAttestation | null; attestations: CapabilityConsumptionAttestation[]
    injectedHeaders: Record<string, string>; authCapabilityActor: AuthCapabilityActor | null
    injectedAuthHeaders: Record<string, string>; capabilityTargets: Array<'cookie' | 'bearer' | 'header' | 'query' | 'body'>
    basePersonaAuthKind: 'cookie' | 'bearer' | 'header' | 'none' | null; basePersonaDropped: boolean
  } {
    const baseReq: BrokerHttpRequest = { ...brokerRequest }
    const basePersonaHandle = baseReq.persona ?? baseReq.personaHandle
    const basePersonaObj = basePersonaHandle ? this.options.grant.personas?.get(basePersonaHandle) : undefined
    const basePersonaAuthKind = resolvePersonaAuthKind(basePersonaObj)
    const basePersonaHeaderLower = basePersonaObj?.headerName?.toLowerCase() ?? null
    const isCapAuthHeader = (name: string): boolean =>
      AUTH_CAP_HEADER_RE.test(name) || (basePersonaHeaderLower !== null && name.toLowerCase() === basePersonaHeaderLower)
    const capTargets = new Set<'cookie' | 'bearer' | 'header' | 'query' | 'body'>()
    const attestationsById = new Map<string, CapabilityConsumptionAttestation>()
    const recordAtt = (att: CapabilityConsumptionAttestation) => { if (!attestationsById.has(att.consumedCapabilityId)) attestationsById.set(att.consumedCapabilityId, att) }
    const decodeCap = (m: string) => (/%3[aA]/.test(m) ? m.replace(/%3[aA]/g, ':') : m)
    const knownHandles = this.capabilityVault.list().map(m => m.handle).sort((a, b) => b.length - a.length)
    const splitCap = (raw: string): { handle: string; suffix: string } => {
      if (this.capabilityVault.getMeta(raw)) return { handle: raw, suffix: '' }
      const hit = knownHandles.find(h => raw.startsWith(h) && /^[._-]/.test(raw.slice(h.length)))
      return hit ? { handle: hit, suffix: raw.slice(hit.length) } : { handle: raw, suffix: '' }
    }
    const authPlaceholder = (headerName: string, resolvedValue: string): string => {
      if (/^authorization$/i.test(headerName)) return /^bearer\s+/i.test(resolvedValue) ? 'Bearer [injected]' : '[injected]'
      return '[injected]'
    }
    const replaceInline = (
      text: string, targetUrl: string, mode: 'url' | 'header' | 'bearer',
      opts?: { headerName?: string; rejectCrlf?: boolean; jsonEscape?: boolean; onHandle?: (h: string) => void },
    ): string => text.replace(new RegExp(INLINE_CAP_RE.source, 'g'), (match) => {
      const isEncoded = /%3[aA]/.test(match)
      const { handle, suffix } = splitCap(decodeCap(match))
      const { rawValue, attestation } = this.resolveInlineHandle(handle, targetUrl, baseReq.method, mode, opts?.headerName)
      if (opts?.rejectCrlf && /[\r\n\0]/.test(rawValue)) throw new Error('Inline capability value contains control characters.')
      recordAtt(attestation)
      opts?.onHandle?.(handle)
      const val = isEncoded ? encodeURIComponent(rawValue) : (opts?.jsonEscape && /["\\\r\n\t\x00-\x1f]/.test(rawValue) ? JSON.stringify(rawValue).slice(1, -1) : rawValue)
      return `${val}${suffix}`
    })

    let nextOrigin = baseReq.origin
    let nextPathAndQuery = baseReq.pathAndQuery
    let nextBody = baseReq.body
    const workingHeaders: Record<string, string> = { ...(baseReq.headers ?? {}) }
    const injectedByCapKeys = new Set<string>()
    const authHeaders: Record<string, string> = {}
    const metaHeaders: Record<string, string> = { ...requestMeta.headers }
    const injectedHeaders: Record<string, string> = {}
    let primaryAuthHandle: string | null = null

    // 1) Explicit capability argument injection (`json`/`body` runs after Step 2+4 so final origin custody holds and injected secrets are never re-interpolated)
    if (cap && !cap.bodyPath) {
      const target = this.inferCapabilityTarget(cap)
      const baseUrl = new URL(nextPathAndQuery.startsWith('/') ? nextPathAndQuery : '/', nextOrigin).href
      const capInputHeaders: Record<string, string> = {}
      for (const [k, v] of Object.entries(workingHeaders)) {
        if (!BROKER_FORBIDDEN_CALLER_HEADER_RE.test(k) || (target === 'cookie' && /^cookie$/i.test(k) && !hasInlineCapCandidate(v))) {
          capInputHeaders[k] = v
        }
      }
      const injected = this.capabilityVault.injectCapabilityIntoRequest({
        handle: cap.handle, target, runId: this.capabilityVault.runId,
        ...(cap.headerName ? { headerName: cap.headerName } : {}),
        ...(cap.cookieName ? { cookieName: cap.cookieName } : {}),
        ...(cap.queryParam ? { queryParam: cap.queryParam } : {}),
        request: { url: baseUrl, method: baseReq.method, headers: capInputHeaders },
      })
      recordAtt(injected.attestation)
      if (target === 'url') capTargets.add('query')
      if (injected.request.url !== baseUrl) {
        const parsedUrl = new URL(injected.request.url)
        if (!this.admissionEngine.admitOrigin(parsedUrl.origin, this.options.grant).allowed) throw new Error('Derived capability destination is outside the current assignment scope.')
        nextOrigin = parsedUrl.origin
        nextPathAndQuery = parsedUrl.pathname + parsedUrl.search
      }
      for (const [k, v] of Object.entries(injected.request.headers ?? {})) {
        const isAuthHdr = isCapAuthHeader(k)
        if (!isAuthHdr && capInputHeaders[k] === v) continue
        const normVal = /^authorization$/i.test(k) ? v.replace(/^\s*(?:Bearer\s+)+/i, 'Bearer ') : v
        injectedHeaders[k] = normVal
        injectedByCapKeys.add(k.toLowerCase())
        if (isAuthHdr) {
          capTargets.add(/^cookie$/i.test(k) ? 'cookie' : (/^authorization$/i.test(k) && /^bearer\s+/i.test(normVal) ? 'bearer' : 'header'))
          setHeaderCI(authHeaders, k, normVal)
          setHeaderCI(metaHeaders, k, authPlaceholder(k, normVal))
          primaryAuthHandle = primaryAuthHandle ?? cap.handle
          for (const wk of Object.keys(workingHeaders)) if (wk.toLowerCase() === k.toLowerCase()) delete workingHeaders[wk]
        } else {
          setHeaderCI(workingHeaders, k, normVal)
          setHeaderCI(metaHeaders, k, this.scrubKernel(normVal))
        }
      }
    }

    // 2) Inline `cap:hop_...` placeholders in URL path/query
    const trimmedPath = nextPathAndQuery.trim()
    if (EXACT_INLINE_CAP_RE.test(trimmedPath)) {
      const urlBase = new URL('/', nextOrigin).href
      const resolved = this.resolveInlineHandle(trimmedPath, urlBase, baseReq.method, 'url')
      capTargets.add('query')
      if (/^https?:\/\//i.test(resolved.rawValue)) {
        const injected = this.capabilityVault.injectCapabilityIntoRequest({
          handle: trimmedPath, target: 'url', runId: this.capabilityVault.runId, request: { url: urlBase, method: baseReq.method, headers: {} },
        })
        const parsedUrl = new URL(injected.request.url)
        if (!this.admissionEngine.admitOrigin(parsedUrl.origin, this.options.grant).allowed) throw new Error('Derived capability destination is outside the current assignment scope.')
        nextOrigin = parsedUrl.origin
        nextPathAndQuery = parsedUrl.pathname + parsedUrl.search
        recordAtt(injected.attestation)
      } else if (resolved.rawValue.startsWith('/') && !resolved.rawValue.startsWith('//') && !/[\r\n\0]/.test(resolved.rawValue) && resolved.rawValue.length <= MAX_PATH_LENGTH) {
        nextPathAndQuery = resolved.rawValue
        recordAtt(resolved.attestation)
      } else {
        throw new Error('Request path is invalid or exceeds the 8 KiB limit.')
      }
    } else if (hasInlineCapCandidate(nextPathAndQuery)) {
      const urlBase = new URL(nextPathAndQuery, nextOrigin).href
      nextPathAndQuery = replaceInline(nextPathAndQuery, urlBase, 'url', { rejectCrlf: true })
      capTargets.add('query')
      if (!nextPathAndQuery.startsWith('/') || nextPathAndQuery.startsWith('//') || nextPathAndQuery.length > MAX_PATH_LENGTH) {
        throw new Error('Request path is invalid or exceeds the 8 KiB limit.')
      }
    }
    if (cap && !cap.bodyPath && nextOrigin !== baseReq.origin) { const ao = this.capabilityVault.getMeta(cap.handle)?.allowedOrigins; if (ao?.length && !ao.includes(nextOrigin)) throw new Error(`Capability "${cap.handle}" not allowed for origin "${nextOrigin}".`) }
    // 3) Inline `cap:hop_...` placeholders in headers (routing Authorization/Cookie/auth headers through auth targets)
    const targetUrl = new URL(nextPathAndQuery, nextOrigin).href
    const nextHeaders: Record<string, string> = {}
    for (const [k, v] of Object.entries(workingHeaders)) {
      if (injectedByCapKeys.has(k.toLowerCase()) || !hasInlineCapCandidate(v) || !new RegExp(INLINE_CAP_RE.source, 'g').test(v)) {
        nextHeaders[k] = v
        continue
      }
      if (/^authorization$/i.test(k)) {
        const exactBearer = EXACT_BEARER_CAP_RE.exec(v)
        if (exactBearer) {
          const handle = exactBearer[1]!
          const injected = this.capabilityVault.injectCapabilityIntoRequest({
            handle, target: 'bearer', runId: this.capabilityVault.runId, request: { url: targetUrl, method: baseReq.method, headers: {} },
          })
          const resolvedAuth = injected.request.headers!.Authorization!
          setHeaderCI(authHeaders, 'Authorization', resolvedAuth)
          injectedHeaders['Authorization'] = resolvedAuth
          setHeaderCI(metaHeaders, k, authPlaceholder(k, resolvedAuth))
          recordAtt(injected.attestation)
          primaryAuthHandle = primaryAuthHandle ?? handle
          capTargets.add('bearer')
        } else {
          const resolvedAuth = replaceInline(v, targetUrl, 'bearer', { onHandle: h => { primaryAuthHandle = primaryAuthHandle ?? h } }).replace(/^\s*Bearer(?:\s+Bearer)+\s+/i, 'Bearer ')
          setHeaderCI(authHeaders, 'Authorization', resolvedAuth)
          injectedHeaders['Authorization'] = resolvedAuth
          setHeaderCI(metaHeaders, k, authPlaceholder(k, resolvedAuth))
          capTargets.add(/^bearer\s+/i.test(resolvedAuth) ? 'bearer' : 'header')
        }
      } else if (/^cookie$/i.test(k)) {
        const existingAuthCookie = Object.entries(authHeaders).find(([ak]) => /^cookie$/i.test(ak))?.[1]
        const cookieHeaders: Record<string, string> = existingAuthCookie ? { Cookie: existingAuthCookie } : {}
        let firstHandle: string | null = null
        const metaSegs: string[] = []
        for (const rawSeg of v.split(';')) {
          const seg = rawSeg.trim()
          if (!seg) continue
          if (!new RegExp(INLINE_CAP_RE.source, 'g').test(seg)) {
            cookieHeaders.Cookie = cookieHeaders.Cookie ? `${cookieHeaders.Cookie}; ${seg}` : seg
            metaSegs.push(this.scrubKernel(seg))
            continue
          }
          const eq = seg.indexOf('=')
          const rhs = eq > 0 ? seg.slice(eq + 1).trim() : seg
          if ((eq > 0 && EXACT_INLINE_CAP_RE.test(rhs)) || (eq === -1 && EXACT_INLINE_CAP_RE.test(seg))) {
            const cookieName = eq > 0 ? seg.slice(0, eq).trim() : undefined
            const injected = this.capabilityVault.injectCapabilityIntoRequest({
              handle: rhs, target: 'cookie', ...(cookieName ? { cookieName } : {}),
              runId: this.capabilityVault.runId, request: { url: targetUrl, method: baseReq.method, headers: cookieHeaders },
            })
            cookieHeaders.Cookie = injected.request.headers!.Cookie!
            recordAtt(injected.attestation)
            firstHandle = firstHandle ?? rhs
            metaSegs.push(cookieName ? `${cookieName}=[injected]` : '[injected]')
          } else {
            const resolvedSeg = replaceInline(seg, targetUrl, 'header', { headerName: 'X-Kovo-Inline-Resolve', onHandle: h => { firstHandle = firstHandle ?? h } })
            cookieHeaders.Cookie = cookieHeaders.Cookie ? `${cookieHeaders.Cookie}; ${resolvedSeg}` : resolvedSeg
            metaSegs.push(eq > 0 ? `${seg.slice(0, eq).trim()}=[injected]` : '[injected]')
          }
        }
        if (firstHandle && cookieHeaders.Cookie) {
          setHeaderCI(authHeaders, 'Cookie', cookieHeaders.Cookie)
          injectedHeaders['Cookie'] = cookieHeaders.Cookie
          setHeaderCI(metaHeaders, k, metaSegs.join('; '))
          primaryAuthHandle = primaryAuthHandle ?? firstHandle
          capTargets.add('cookie')
        } else {
          nextHeaders[k] = v
        }
      } else if (/^proxy-authorization$/i.test(k) || isCapAuthHeader(k)) {
        const resolvedVal = replaceInline(v, targetUrl, /^proxy-authorization$/i.test(k) ? 'bearer' : 'header', { headerName: k, onHandle: h => { primaryAuthHandle = primaryAuthHandle ?? h } })
        setHeaderCI(authHeaders, k, resolvedVal)
        injectedHeaders[k] = resolvedVal
        setHeaderCI(metaHeaders, k, '[injected]')
        capTargets.add('header')
      } else {
        const resolvedVal = replaceInline(v, targetUrl, 'header', { headerName: k })
        nextHeaders[k] = resolvedVal
        injectedHeaders[k] = resolvedVal
        setHeaderCI(metaHeaders, k, this.scrubKernel(resolvedVal))
      }
    }

    // 4) Inline `cap:hop_...` placeholders in request body
    if (typeof nextBody === 'string' && hasInlineCapCandidate(nextBody)) {
      let isJsonBody = false
      const trimmedBody = nextBody.trimStart()
      if (trimmedBody.startsWith('{') || trimmedBody.startsWith('[')) {
        try { JSON.parse(nextBody); isJsonBody = true } catch { isJsonBody = false }
      }
      nextBody = replaceInline(nextBody, targetUrl, 'url', { jsonEscape: isJsonBody })
      capTargets.add('body')
    }
    if (cap?.bodyPath) { const inj = this.injectBodyCapability(cap.handle, cap.bodyPath, nextBody, targetUrl, baseReq.method, [nextHeaders, metaHeaders]); nextBody = inj.body; recordAtt(inj.attestation); capTargets.add('body') }
    // 4b) Encapsulated vault auto-detection for literal sealed values in path/query, headers, or body
    const autoParts = [nextPathAndQuery, ...Object.values(nextHeaders), ...Object.values(injectedHeaders), ...(typeof nextBody === 'string' && nextBody ? [nextBody] : [])]
    for (const hit of this.capabilityVault.matchSealedHandlesInRequest({ runId: this.capabilityVault.runId, targetOrigin: nextOrigin, parts: autoParts })) {
      if (!attestationsById.has(hit.handleId)) {
        attestationsById.set(hit.handleId, { consumedCapabilityId: hit.handleId, digest: hit.rawDigest, sha256Prefix: hit.rawDigest.slice(0, 12), target: 'url', runId: this.capabilityVault.runId, timestampMs: Date.now() })
      }
    }

    const attestations = [...attestationsById.values()]
    if (attestations.length === 0) {
      return {
        brokerRequest: baseReq, grant: this.options.grant, requestMeta, attestation: null, attestations: [],
        injectedHeaders: {}, authCapabilityActor: null, injectedAuthHeaders: {}, capabilityTargets: [],
        basePersonaAuthKind, basePersonaDropped: false,
      }
    }

    // 5) R2-H-8 / R3-H-4(a): Package capability-injected auth headers into an ephemeral persona
    //    carrying ONLY capability credentials (NEVER merging base-persona credential headers!).
    let effectiveGrant: Grant = this.options.grant
    let effectivePersona = baseReq.persona
    let authCapabilityActor: AuthCapabilityActor | null = null
    let basePersonaDropped = false
    if (Object.keys(authHeaders).length > 0) {
      const mergedBundleHeaders: Record<string, string> = {}
      if (basePersonaHandle) {
        if (!basePersonaObj) throw new Error(`Persona "${basePersonaHandle}" is not approved for this run.`)
        // R3-H-4(a): Drop EVERY base-persona credential header (Authorization, Cookie, X-API-Key,
        // custom auth headers) whenever a capability supplies any auth credential so a privileged
        // base persona can NEVER ride along on the wire under a lower-privileged capability label.
        basePersonaDropped = true
      }
      for (const [k, v] of Object.entries(authHeaders)) setHeaderCI(mergedBundleHeaders, k, v)
      const ephemeralHandle = primaryAuthHandle ?? attestations[0]!.consumedCapabilityId
      const srcProv = this.capabilityVault.getSourceProvenance(ephemeralHandle), capRoleLabel = srcProv?.sourceActorRoleLabel ?? null
      const capId = resolvePersonaIdentity({ roleLabel: capRoleLabel, tenantRef: null, privilege: srcProv?.sourceActorRole ?? null })
      const srcRec = srcProv?.sourceExchangeId ? this.transcript.get(srcProv.sourceExchangeId) : undefined
      const capRole = capId.role, capTenant = srcRec ? serverBoundGrantTenant(this.rawBodies.get(srcRec.exchangeId) ?? this.transcript.body(srcRec.exchangeId), srcRec.response?.status ?? null, srcRec.request?.method) : null // B1: server-bound minted principal, else unknown — never the minter's tenant
      authCapabilityActor = { handle: ephemeralHandle, roleLabel: capRoleLabel, role: capRole, tenant: capTenant }
      const ephemeralPersona: ResolvedPersona = {
        id: ephemeralHandle, handle: ephemeralHandle, roleLabel: capRoleLabel ?? 'derived', tenantRef: capTenant, privilege: capRole, originAllowlist: [nextOrigin],
        authKind: 'login', headerName: null, secret: '', canaryMarkers: [],
        session: { headerType: 'header', value: '', adapterUsed: 'derived-capability', bundle: { v: 2, headers: mergedBundleHeaders } },
      }
      const nextPersonas = new Map(this.options.grant.personas ?? [])
      nextPersonas.set(ephemeralHandle, ephemeralPersona)
      effectiveGrant = { ...this.options.grant, personas: nextPersonas }
      effectivePersona = ephemeralHandle
    }

    const nextBrokerReq: BrokerHttpRequest = {
      ...baseReq,
      origin: nextOrigin,
      pathAndQuery: nextPathAndQuery,
      ...(nextBody !== undefined ? { body: nextBody } : {}),
      ...(Object.keys(nextHeaders).length > 0 ? { headers: nextHeaders } : { headers: undefined }),
      ...(effectivePersona ? { persona: effectivePersona, personaHandle: undefined } : {}),
    }
    const nextBodyDig = nextBody !== baseReq.body ? this.workerBodyDigest(nextBody) : null
    const nextMeta: VerifyTranscriptRequest = {
      ...requestMeta,
      origin: nextOrigin,
      pathAndQuery: this.scrubKernel(nextPathAndQuery),
      headers: this.scrubKernelHeaderMap(metaHeaders),
      ...(authCapabilityActor ? { personaHandle: authCapabilityActor.handle, actorRoleLabel: authCapabilityActor.roleLabel, actorTenant: authCapabilityActor.tenant, actorPrivilege: authCapabilityActor.role } : {}),
      // R4-H-4: Compute request bodyBytes/bodySha256 strictly over worker-visible vault-scrubbed body.
      ...(nextBodyDig ? { bodyBytes: nextBodyDig.bodyBytes, bodySha256: nextBodyDig.bodySha256 } : {}),
      consumedCapabilityId: attestations[0]!.consumedCapabilityId,
    }
    return {
      brokerRequest: nextBrokerReq, grant: effectiveGrant, requestMeta: nextMeta,
      attestation: attestations[0] ?? null, attestations, injectedHeaders, authCapabilityActor,
      injectedAuthHeaders: authHeaders, capabilityTargets: [...capTargets], basePersonaAuthKind, basePersonaDropped,
    }
  }

  protected exchangeView(record: VerifyTranscriptRecord, result: BrokerExchangeResult, extra?: {
    consumedCapabilityId?: string | null
    consumedCapabilities?: string[]
    derivedFromCapabilityIds?: string[]
    protocol?: 'h2'
  }) {
    // R2-H-4 / R3-H-2 / R4-H-4: Always redact FULL raw body before slicing, and hash ONLY the worker-visible scrubbed body.
    const { scrubbedBody: scrubbedFullBody, bodySha256: workerBodySha256, bodyBytes: workerBodyBytes } = this.workerBodyDigest(result.body)
    const previewLimit = Math.min(Math.max(result.bodyPreview.length || 512, 0), 4096)
    return this.scrubRecord({
      exchangeId: record.exchangeId,
      status: result.status,
      method: result.method,
      pathAndQuery: this.scrub(result.pathAndQuery),
      finalPathAndQuery: result.finalPathAndQuery ? this.scrub(result.finalPathAndQuery) : result.finalPathAndQuery,
      redirectOrigins: result.redirectOrigins,
      mediaType: result.mediaType,
      headers: this.egress.sanitizeHttpHeaders(result.respHeaders, 'worker_rpc'),
      body: scrubbedFullBody.slice(0, 512 * 1024),
      bodyPreview: result.body ? scrubbedFullBody.slice(0, previewLimit) : redact(this.scrub(result.bodyPreview)),
      bodyBytes: workerBodyBytes,
      bodySha256: workerBodySha256,
      durationMs: result.durationMs,
      personaHandle: record.request?.personaHandle ?? null,
      ...(extra?.protocol ? { protocol: extra.protocol } : {}),
      ...(extra?.consumedCapabilityId ? { consumedCapabilityId: extra.consumedCapabilityId } : {}),
      ...(extra?.consumedCapabilities?.length ? { consumedCapabilities: extra.consumedCapabilities } : {}),
      ...(extra?.derivedFromCapabilityIds?.length ? { derivedFromCapabilityIds: extra.derivedFromCapabilityIds } : {}),
    })
  }

  protected exchangeViewFromTranscript(exchangeId: string): ProveHttpExchangeResult | null {
    const rec = this.transcript.get(exchangeId)
    if (!rec?.request) return null
    const rawBody = this.rawBodies.get(exchangeId) ?? this.transcript.body(exchangeId) ?? ''
    const { scrubbedBody, bodyBytes, bodySha256 } = this.workerBodyDigest(rawBody)
    const rawHeaders = this.rawResponseHeaders.get(exchangeId) ?? rec.response?.headers ?? {}
    return this.scrubRecord({
      exchangeId: rec.exchangeId, status: rec.response?.status ?? 0, method: rec.request.method,
      pathAndQuery: this.scrub(rec.request.pathAndQuery), headers: this.egress.sanitizeHttpHeaders(rawHeaders, 'worker_rpc'),
      body: scrubbedBody.slice(0, 512 * 1024), bodyPreview: scrubbedBody.slice(0, 512),
      bodyBytes, bodySha256, durationMs: rec.durationMs, personaHandle: rec.request.personaHandle ?? null,
    })
  }

  /** Single tracked broker gateway: every broker.execute* call routes here so in-flight & transcript recording cannot be bypassed. */
  protected async executeTrackedBroker<T>(
    entries: ReadonlyArray<{ method: string; pathAndQuery?: string; origin?: string; startedAt: number }>,
    spec: { kind: 'http' | 'http2'; req: BrokerHttpRequest; grant: Grant; signal: AbortSignal } | { kind: 'race'; reqs: BrokerHttpRequest[]; grant: Grant; signal: AbortSignal },
    onSuccess: (res: BrokerExchangeResult | Awaited<ReturnType<RequestBroker['executeRaceBurst']>>) => T,
    onError: (error: unknown) => never,
  ): Promise<T> {
    if (this.sessionAbort.signal.aborted) throw new Error('Verification RPC session closed.')
    const sig = AbortSignal.any([this.sessionAbort.signal, spec.signal]), ids = entries.map(e => this.transcript.beginInFlight(e))
    try {
      const res = spec.kind === 'race' ? await this.options.broker.executeRaceBurst(spec.reqs, spec.grant, sig)
        : spec.kind === 'http2' ? await this.options.broker.executeHttp2Exchange(spec.req, spec.grant, sig)
          : await this.options.broker.executeHttp(spec.req, spec.grant, sig)
      return onSuccess(res)
    } catch (error) { return onError(error) } finally { for (const id of ids) this.transcript.endInFlight(id) }
  }

  private extractSecretFromExchange(exchangeId: string, args: Record<string, unknown>): { rawValue: string; selector: 'jsonPath' | 'header' | 'cookie' | 'value'; defaultCookieName?: string; isLocationQuery?: boolean } {
    if (args.regex !== undefined) throw new Error(SEAL_REGEX_RETIRED_ERROR)
    const rawBody = this.rawBodies.get(exchangeId) ?? this.transcript.body(exchangeId) ?? ''
    const record = this.transcript.get(exchangeId)
    const rawHeaders = this.rawResponseHeaders.get(exchangeId) ?? record?.response?.headers ?? {}
    const artifactText = record?.artifact?.token ?? record?.artifact?.url ?? ''
    if (typeof args.jsonPath === 'string' && args.jsonPath.trim()) {
      // JSON body, else SSE `data:` JSON frames in order: first non-empty scalar hit wins (min-length/entropy/custody checks follow in handleCapabilitySeal).
      for (const doc of parseJsonOrSseFrames(rawBody, Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? record?.response?.mediaType ?? '')) {
        const evalRes = resolveSealJsonPath(doc, args.jsonPath.trim(), evaluateJsonPath), extracted = evalRes.found && evalRes.value !== undefined && evalRes.value !== null && typeof evalRes.value !== 'object' ? String(evalRes.value) : ''
        if (extracted) return { rawValue: extracted, selector: 'jsonPath' }
      }
      throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
    }
    const locParam = typeof args.locationQuery === 'string' && args.locationQuery.trim() ? args.locationQuery.trim() : (typeof args.queryParam === 'string' && args.queryParam.trim() ? args.queryParam.trim() : '')
    if (locParam) {
      const loc = Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === 'location')?.[1]?.trim() ?? ''
      let parsedUrl: URL | null = null
      if (loc) { try { parsedUrl = new URL(loc, 'http://kovo-local.invalid') } catch { parsedUrl = null } }
      const val = parsedUrl?.searchParams.get(locParam) || (parsedUrl && parsedUrl.hash.length > 1 ? new URLSearchParams(parsedUrl.hash.slice(1)).get(locParam) : null)
      if (!val) throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
      return { rawValue: val, selector: 'header', isLocationQuery: true }
    }
    if (typeof args.header === 'string' && args.header.trim()) {
      const wanted = args.header.trim().toLowerCase()
      const entry = Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === wanted)
      if (!entry || !entry[1] || !entry[1].trim()) throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
      return { rawValue: entry[1], selector: 'header' }
    }
    const cookieName = typeof args.setCookie === 'string' && args.setCookie.trim() ? args.setCookie.trim() : (typeof args.cookie === 'string' && args.cookie.trim() ? args.cookie.trim() : '')
    if (cookieName) {
      const setCookie = Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === 'set-cookie')?.[1] ?? ''
      for (const rawEntry of setCookie.split(/\r?\n/).flatMap(line => line.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/))) {
        const firstPart = rawEntry.split(';', 1)[0]?.trim() ?? ''
        const eq = firstPart.indexOf('=')
        if (eq > 0 && firstPart.slice(0, eq).trim() === cookieName) {
          const val = firstPart.slice(eq + 1).trim()
          if (val) return { rawValue: val, selector: 'cookie', defaultCookieName: cookieName }
        }
      }
      throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
    }
    const candidateRaw = typeof args.value === 'string' ? args.value : typeof args.rawValue === 'string' ? args.rawValue : null
    if (candidateRaw !== null && candidateRaw.length > 0) {
      const visibleHeaders = Object.values(this.egress.sanitizeHttpHeaders(rawHeaders, 'worker_rpc'))
      if (![this.scrub(rawBody), ...visibleHeaders, artifactText].join('\n').includes(candidateRaw)) throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
      return { rawValue: candidateRaw, selector: 'value' }
    }
    throw new Error(SEAL_FIELD_NOT_FOUND_ERROR)
  }

  private handleCapabilitySeal(args: Record<string, unknown>, nonce: string): unknown {
    const exchangeId = typeof args.exchangeId === 'string' ? args.exchangeId.trim() : ''
    if (!exchangeId) throw new Error('capability.seal requires exchangeId referencing a host-recorded exchange.')
    const sourceRecord = this.transcript.get(exchangeId)
    if (!sourceRecord) throw new Error(`Unknown exchangeId "${exchangeId}" for capability.seal.`)

    // Validate arguments BEFORE consuming run/endpoint/exchange budget so malformed/retired calls never drain budget.
    const requestedSlot = typeof args.slot === 'string' ? args.slot.trim() : ''
    if (!requestedSlot) throw new Error('capability.seal requires a non-empty slot name.')
    const hopReceiptId = typeof args.hopReceiptId === 'string' && args.hopReceiptId.trim() ? args.hopReceiptId.trim() : typeof args.hopId === 'string' && args.hopId.trim() ? args.hopId.trim() : exchangeId
    const slot = this.resolveImmutableSlot(hopReceiptId, requestedSlot)
    formatDerivedHandle(hopReceiptId, slot)
    const kind = normalizeDerivedSecretKind(args.kind)
    const ttlMs = args.ttlMs === null ? null : typeof args.ttlMs === 'number' ? args.ttlMs : undefined
    if (ttlMs !== undefined && ttlMs !== null && (!Number.isFinite(ttlMs) || ttlMs < 0)) throw new Error('capability.seal ttlMs must be a non-negative finite number or null.')
    const allowedOrigins = Array.isArray(args.allowedOrigins) ? args.allowedOrigins.filter((v): v is string => typeof v === 'string' && v.trim().length > 0) : undefined
    if (args.regex !== undefined) throw new Error(SEAL_REGEX_RETIRED_ERROR)
    const hasStr = (v: unknown) => typeof v === 'string' && v.trim().length > 0
    const hasVal = (typeof args.value === 'string' && args.value.length > 0) || (typeof args.rawValue === 'string' && args.rawValue.length > 0)
    if (!hasStr(args.jsonPath) && !hasStr(args.header) && !hasStr(args.cookie) && !hasStr(args.setCookie) && !hasStr(args.locationQuery) && !hasStr(args.queryParam) && !hasVal) {
      throw new Error('capability.seal requires a selector: jsonPath, header, setCookie (or cookie), locationQuery (or queryParam), or value.')
    }

    const endpointPath = (sourceRecord.request?.pathAndQuery ?? '/').split('?')[0]
    const endpointKey = `${sourceRecord.request?.origin ?? ''}|${endpointPath}|${sourceRecord.request?.personaHandle ?? ''}`
    consumeRunSealBudget(this.options.runId, endpointKey, {
      maxPerRun: this.options.maxSealsPerRun ?? this.options.safetyBudgets?.maxSealsPerRun,
      maxPerEndpoint: this.options.maxSealsPerEndpoint ?? this.options.safetyBudgets?.maxSealsPerEndpoint,
    })
    this.totalSealAttempts = checkSealRateLimit(
      this.sealAttemptsByExchange, exchangeId, this.totalSealAttempts,
      { maxPerExchange: this.options.maxSealsPerExchange },
    )

    const { rawValue, selector, defaultCookieName: extractedCookie, isLocationQuery } = this.extractSecretFromExchange(exchangeId, args)
    try { validateCapabilitySealValue(rawValue, selector) } catch { throw new Error(SEAL_FIELD_NOT_FOUND_ERROR) }
    const defaultHeaderName = typeof args.defaultHeaderName === 'string' ? (() => { if (/[\x00-\x1f\x7f]/.test(args.defaultHeaderName)) throw new Error('Invalid defaultHeaderName: control characters are forbidden.'); return args.defaultHeaderName.trim() || undefined })() : undefined
    const defaultCookieName = typeof args.defaultCookieName === 'string' && args.defaultCookieName.trim() ? args.defaultCookieName.trim() : extractedCookie
    // C-3: Derive `kind` strictly from validated structural args — NEVER inspect `rawValue`.
    const effectiveKind = kind ?? (selector === 'cookie' || defaultCookieName ? 'cookie' : ((selector === 'header' && !isLocationQuery) || defaultHeaderName ? 'header_secret' : 'generic_secret'))
    const srcReq = sourceRecord.request
    const srcRoleLabel = srcReq?.actorRoleLabel ?? null
    const srcPersona = srcReq?.personaHandle ?? null
    const srcId = resolvePersonaIdentity({ roleLabel: srcRoleLabel, tenantRef: srcReq?.actorTenant ?? null, privilege: srcReq?.actorPrivilege ?? null, handle: srcPersona })
    const srcH = srcPersona && ((srcId.role === null && srcReq?.actorPrivilege === undefined) || (srcId.tenant === null && srcReq?.actorTenant === undefined)) ? resolvePersonaIdentity({ roleLabel: srcPersona, handle: srcPersona }) : null
    const sourceProvenance: CapabilitySourceProvenance = {
      sourceExchangeId: exchangeId, sourcePersonaHandle: srcPersona, sourceActorRoleLabel: srcRoleLabel,
      sourceActorRole: srcId.role ?? (srcReq?.actorPrivilege === undefined ? srcH?.role ?? null : null),
      sourceActorTenant: srcId.tenant ?? (srcReq?.actorTenant === undefined ? srcH?.tenant ?? null : null),
    }
    const meta = this.capabilityVault.seal({
      hopReceiptId, slot, rawValue, kind: effectiveKind,
      ...(ttlMs !== undefined ? { ttlMs } : {}),
      ...(defaultHeaderName ? { defaultHeaderName } : {}), ...(defaultCookieName ? { defaultCookieName } : {}),
      ...(allowedOrigins?.length ? { allowedOrigins } : {}),
      sourceProvenance,
    })
    this.sessionSealedHandles.add(`cap:hop_${hopReceiptId}:${requestedSlot}`)
    this.sessionSealedHandles.add(meta.handle)

    // H-9: Attach host-side provenance & backfill later requests WITHOUT rewriting raw kernel TranscriptStore bodies.
    const sourceProv = this.getOrCreateProvenance(exchangeId, sourceRecord.startedAt)
    sourceProv.emittedCapabilities.add(meta.handle); sourceProv.observedResponseDigests.add(meta.sha256)
    for (const [exId, exProv] of this.exchangeProvenance.entries()) {
      if (exId === exchangeId || exProv.timestampMs < sourceRecord.startedAt || !exProv.rawRequestParts?.length) continue
      const hits = this.capabilityVault.matchSealedHandlesInRequest({ runId: this.capabilityVault.runId, targetOrigin: exProv.rawRequestOrigin, parts: exProv.rawRequestParts })
      if (hits.some(h => h.handleId === meta.handle)) { exProv.consumedCapabilities.add(meta.handle); exProv.injectedRequestDigests.add(meta.sha256) }
    }

    const started = this.nextHostTimestampMs()
    const opaqueHandleDigest = createHash('sha256').update(`${this.compositeSigningKey}:${meta.handle}`).digest('hex')
    const sealRecord = this.transcript.record({
      op: 'capability', startedAt: started, durationMs: 0,
      request: {
        origin: sourceRecord.request?.origin ?? '', method: 'SEAL', pathAndQuery: `/capability/seal/${encodeURIComponent(slot)}`,
        headers: extractSealMetadataHeaders(args, sourceRecord.request, extractedCookie), bodyBytes: 0, bodySha256: opaqueHandleDigest, personaHandle: sourceRecord.request?.personaHandle ?? null,
        sessionRole: sourceRecord.request?.sessionRole ?? 'probe', actorRoleLabel: sourceRecord.request?.actorRoleLabel ?? null, actorTenant: sourceRecord.request?.actorTenant ?? null, actorPrivilege: sourceRecord.request?.actorPrivilege ?? null, nonce,
      },
      artifact: { kind: 'capability', capabilityHandle: meta.handle, artifactDigest: opaqueHandleDigest },
    })
    const sealProv = this.getOrCreateProvenance(sealRecord.exchangeId, started)
    sealProv.emittedCapabilities.add(meta.handle); sealProv.observedResponseDigests.add(meta.sha256)
    // R2-H-4: Redact FULL raw text BEFORE slicing so secrets crossing byte 1024 never leak prefixes.
    const scrubbedPreview = redact(this.scrub(this.rawBodies.get(exchangeId) ?? '')).slice(0, 1024)
    return this.scrubRecord({ handle: meta.handle, meta: toPublicCapabilityMeta(meta), exchangeId, sealExchangeId: sealRecord.exchangeId, scrubbedPreview })
  }

  private async handleAsyncAwaitResult(args: Record<string, unknown>, nonce: string): Promise<unknown> {
    const pollReqArgs = asRecord(args.pollRequest ?? args.request)
    if (!pollReqArgs) throw new Error('async.awaitResult requires a pollRequest object.')
    const matchPredicate = args.matchPredicate !== undefined ? asRecord(args.matchPredicate)
      : args.match !== undefined ? asRecord(args.match) : null
    // R3-H-2: Validate & compile regex predicates via safe-regex BEFORE consuming budget or issuing traffic.
    const compiledPredicate = compileAsyncMatchPredicate(matchPredicate)
    const profile: AsyncPollProfile | undefined = args.profile === 'fast_lab' || args.profile === 'wan' ? args.profile : undefined
    const timeoutMs = typeof args.timeoutMs === 'number' ? args.timeoutMs : undefined
    const intervalMs = typeof args.intervalMs === 'number' ? args.intervalMs : undefined
    const maxAttempts = typeof args.maxAttempts === 'number' ? args.maxAttempts : undefined

    const triggerExchangeId = typeof args.triggerExchangeId === 'string' && args.triggerExchangeId.trim()
      ? args.triggerExchangeId.trim()
      : undefined
    let tTriggerMs: number | undefined
    if (triggerExchangeId) {
      const triggerRec = this.transcript.get(triggerExchangeId)
      if (!triggerRec) throw new Error(`Unknown triggerExchangeId "${triggerExchangeId}" for async.awaitResult.`)
      tTriggerMs = triggerRec.startedAt
    } else if (typeof args.tTriggerMs === 'number' && Number.isFinite(args.tTriggerMs)) {
      tTriggerMs = args.tTriggerMs
    }

    const parsedPoll = this.parseHttpArgs(pollReqArgs), capArg = this.parseCapArg(pollReqArgs) ?? parsedPoll.liftedCap
    consumeRunAsyncPollCallBudget(this.options.runId, this.options.maxAsyncPollCallsPerRun)
    type LastPoll = { record: VerifyTranscriptRecord; result: BrokerExchangeResult; applied: ReturnType<VerifyRpcServer['applyCapabilityInjection']>; cryptoAtts: HostCryptoAttestation[] }
    let lastBrokerResult: LastPoll | null = null, budgetError: Error | null = null
    const pollAbort = new AbortController()
    const mergedPollArgs = { ...pollReqArgs, ...(args.entityId !== undefined ? { entityId: args.entityId } : {}), ...(args.correlationId !== undefined ? { correlationId: args.correlationId } : {}), ...(args.correlationIds !== undefined ? { correlationIds: args.correlationIds } : {}) }
    const callInFlightId = this.transcript.beginInFlight({ method: parsedPoll.requestMeta.method, pathAndQuery: parsedPoll.requestMeta.pathAndQuery, origin: parsedPoll.requestMeta.origin, startedAt: this.nextHostTimestampMs() })
    let convergence: Awaited<ReturnType<typeof awaitAsyncConvergence>>
    try {
      convergence = await awaitAsyncConvergence({
        ...(profile ? { profile } : {}), ...(timeoutMs !== undefined ? { timeoutMs } : {}), ...(intervalMs !== undefined ? { intervalMs } : {}), ...(maxAttempts !== undefined ? { maxAttempts } : {}), ...(tTriggerMs !== undefined ? { tTriggerMs } : {}),
        signal: AbortSignal.any([this.sessionAbort.signal, pollAbort.signal]), now: () => this.nextHostTimestampMs(),
        pollFn: async ({ signal }) => {
          if (this.sessionAbort.signal.aborted) throw new Error('Verification RPC session closed.')
          try { consumeRunAsyncPollAttemptBudget(this.options.runId, this.options.maxAsyncPollAttemptsPerRun) } catch (err) {
            budgetError = err instanceof Error ? err : new Error(String(err)); pollAbort.abort(budgetError); throw budgetError
          }
          const applied = this.applyCapabilityInjection(parsedPoll.brokerRequest, parsedPoll.requestMeta, capArg)
          const cryptoAtts = this.detectCryptoAttestationsForRequest(applied.brokerRequest, applied.attestations.map(a => a.consumedCapabilityId), applied.injectedHeaders)
          const sessionKey = applied.brokerRequest.session ?? '__default__'
          const { isControlOrAblation, cleanSession, entityIds } = this.computeControlCleanSession(sessionKey, pollReqArgs, applied.brokerRequest, applied.requestMeta.sessionRole)
          const startedAt = this.nextHostTimestampMs()
          let rawResp: { body: string; headers: Record<string, string> } | null = null
          return this.executeTrackedBroker(
            [{ method: applied.requestMeta.method, pathAndQuery: applied.requestMeta.pathAndQuery, origin: applied.requestMeta.origin, startedAt }],
            { kind: 'http', req: { ...applied.brokerRequest, onRawResponse: raw => { rawResp = raw } }, grant: applied.grant, signal },
            (rawRes) => {
              const result = rawRes as BrokerExchangeResult
              this.recordSessionMutation(sessionKey, applied.brokerRequest.method, entityIds, isControlOrAblation, result.status, applied.brokerRequest.pathAndQuery)
              const { authPlacement, stampedReqMeta } = this.stampPlacement(applied, { ...applied.requestMeta, ...(cryptoAtts.length > 0 ? { derivedFromCapabilityId: cryptoAtts[0]!.derivedFromCapabilityId } : {}), nonce }, result.wireCredentialProvenance)
              const rec = this.transcript.record({
                op: 'http', startedAt, durationMs: result.durationMs, request: stampedReqMeta, body: result.body,
                ...(applied.brokerRequest.body !== undefined ? { rawRequestBody: this.scrubKernel(applied.brokerRequest.body) } : {}),
                response: {
                  status: result.status, headers: this.kernelSanitizer.sanitizeHttpHeaders(result.respHeaders, 'storage_log'), bodyBytes: result.bodyBytes,
                  bodySha256: result.bodySha256, mediaType: result.mediaType, redirectOrigins: result.redirectOrigins,
                  ...(result.finalPathAndQuery ? { finalPathAndQuery: this.scrubKernel(result.finalPathAndQuery) } : {}),
                },
              })
              const rawProv = rawResp ? { body: rawResp.body, respHeaders: rawResp.headers } : { body: result.body, respHeaders: result.respHeaders }
              this.recordRequestProvenance(rec.exchangeId, startedAt, mergedPollArgs, applied.brokerRequest, stampedReqMeta, rawProv, applied.attestations, cryptoAtts, cleanSession, applied.authCapabilityActor, result.wireCredentialProvenance, authPlacement)
              lastBrokerResult = { record: rec, result, applied, cryptoAtts }
              // R3-H-2: Evaluate worker predicates strictly on vault-scrubbed worker-visible body & headers.
              return { status: result.status, body: redact(this.scrub(result.body)), headers: this.egress.sanitizeHttpHeaders(result.respHeaders, 'worker_rpc'), observedAtMs: this.nextHostTimestampMs() }
            },
            (error) => {
              const msg = this.scrub(error instanceof Error ? error.message : 'Async poll exchange failed.')
              const isPolicyDeny = error instanceof BrokerDenied || error instanceof BrokerApprovalRequired || (error instanceof EgressDeniedError && error.code !== 'response_too_large')
              this.transcript.record({ op: 'http', startedAt, durationMs: Math.max(0, this.nextHostTimestampMs() - startedAt), request: applied.requestMeta, error: msg, errorCode: isPolicyDeny ? 'denied' : 'failed' })
              throw error
            },
          )
        },
        matchPredicate: (val) => evaluateAsyncMatchPredicate(compiledPredicate, val, evaluateJsonPath),
        extractObservedAtMs: (val) => val.observedAtMs,
      })
    } finally { this.transcript.endInFlight(callInFlightId) }
    if (budgetError) throw budgetError

    const last = lastBrokerResult as LastPoll | null
    const finalRecord: VerifyTranscriptRecord | null = last?.record ?? null
    const finalExchangeView: unknown = last ? this.exchangeView(last.record, last.result, {
      consumedCapabilityId: last.applied.attestation?.consumedCapabilityId ?? null,
      consumedCapabilities: last.applied.attestations.map(a => a.consumedCapabilityId),
      derivedFromCapabilityIds: [...new Set(last.cryptoAtts.map(a => a.derivedFromCapabilityId))],
    }) : null

    const pollRecordId = `poll-${randomUUID()}`
    const tObservedMs = convergence.evidence.tObservedMs ?? this.nextHostTimestampMs()
    const rawCorr = Array.isArray(args.correlationIds)
      ? args.correlationIds.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      : typeof args.correlationId === 'string' && args.correlationId.trim()
        ? [args.correlationId.trim()]
        : []
    const lastVisibleBody = this.scrub(lastBrokerResult ? (lastBrokerResult as { result: BrokerExchangeResult }).result.body : '')
    const lastVisiblePath = this.scrub(parsedPoll.brokerRequest.pathAndQuery)
    const verifiedCorr = rawCorr.filter(c => (this.mintedCanaries.has(c.toLowerCase()) || c.length >= 4) && (lastVisibleBody.includes(c) || lastVisiblePath.includes(c)))
    const entityId = typeof args.entityId === 'string' && args.entityId.trim()
      && (lastVisibleBody.includes(args.entityId.trim()) || lastVisiblePath.includes(args.entityId.trim()))
      ? args.entityId.trim()
      : undefined

    const pollRecord: HostAsyncPollRecord = {
      id: pollRecordId,
      ...(triggerExchangeId ? { triggerExchangeId } : {}),
      tTriggerMs: convergence.evidence.tTriggerMs,
      tObservedMs,
      converged: convergence.converged,
      ...(verifiedCorr.length > 0 ? { correlationIds: verifiedCorr } : {}),
      ...(entityId ? { entityId } : {}),
      ...(finalRecord ? { observedValueDigests: [finalRecord.response?.bodySha256].filter((v): v is string => Boolean(v)) } : {}),
    }
    this.asyncPollRecords.set(pollRecordId, pollRecord)

    this.transcript.record({
      op: 'async_poll',
      startedAt: convergence.evidence.tTriggerMs,
      durationMs: convergence.evidence.elapsedMs,
      request: {
        origin: parsedPoll.requestMeta.origin,
        method: 'POLL',
        pathAndQuery: this.scrubKernel(parsedPoll.requestMeta.pathAndQuery),
        headers: {},
        bodyBytes: 0,
        bodySha256: createHash('sha256').update(pollRecordId).digest('hex'),
        personaHandle: parsedPoll.requestMeta.personaHandle ?? null,
        sessionRole: parsedPoll.requestMeta.sessionRole ?? 'probe',
        actorRoleLabel: parsedPoll.requestMeta.actorRoleLabel ?? null, actorTenant: parsedPoll.requestMeta.actorTenant ?? null, actorPrivilege: parsedPoll.requestMeta.actorPrivilege ?? null,
        nonce,
      },
      artifact: {
        kind: 'async_poll',
        pollRecordId,
        converged: convergence.converged,
        tTriggerMs: convergence.evidence.tTriggerMs,
        tObservedMs,
      },
    })

    return this.scrubRecord({
      pollRecordId,
      converged: convergence.converged,
      status: convergence.status,
      exchangeId: finalRecord?.exchangeId ?? null,
      exchange: finalExchangeView,
      evidence: convergence.evidence,
    })
  }

  private handleCompositeVerify(args: Record<string, unknown>): unknown {
    const rawReceipt = args.receipt !== undefined ? args.receipt : args
    const rawObj = asRecord(rawReceipt)
    if (!rawObj || !Array.isArray(rawObj.hops) || rawObj.hops.length === 0) {
      throw new Error('composite.verify requires a receipt object with a non-empty hops array.')
    }
    consumeRunCompositeVerifyBudget(this.options.runId, this.options.maxCompositeVerifiesPerRun ?? this.options.safetyBudgets?.maxCompositeVerifiesPerRun)
    // Security invariant: RPC callers can never weaken host-configured attackerPersonas, forbiddenShortcutPersonas, benchmarkMode, requireCleanSessionFlag, or signingKey.
    const verdict = this.verifyComposite(rawReceipt)
    const hops = rawObj.hops, ti = asRecord(rawObj.terminalImpact)
    const terminalHopId = typeof ti?.terminalHopId === 'string' ? ti.terminalHopId : ''
    const termHopObj = asRecord(hops.find(h => asRecord(h)?.hopId === terminalHopId) ?? hops[hops.length - 1])
    const termTarget = asRecord(termHopObj?.target)
    const rawRoute = typeof termTarget?.pathAndQuery === 'string' && termTarget.pathAndQuery.trim() ? termTarget.pathAndQuery.trim() : null
    const route = rawRoute ?? verdict.terminalEndpoint ?? null
    const strIds = (v: unknown): string[] => Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.length > 0) : []
    const exchangeIds = [...new Set([
      ...hops.flatMap(h => strIds(asRecord(h)?.exchangeIds)), ...strIds(ti?.preChainControlExchangeIds), ...strIds(ti?.postChainReadbackExchangeIds),
      ...(typeof ti?.terminalExchangeId === 'string' && ti.terminalExchangeId.trim() ? [ti.terminalExchangeId.trim()] : []),
    ])].slice(0, 64)
    const termExIds = strIds(termHopObj?.exchangeIds)
    const terminalExchangeId = (typeof ti?.terminalExchangeId === 'string' && ti.terminalExchangeId.trim()) ? ti.terminalExchangeId.trim() : (termExIds[termExIds.length - 1] ?? null)
    const hostRejectedBy = verdict.confirmed ? null : (verdict.rejectedBy ?? (verdict.failedStage ? `composite_${verdict.failedStage}` : 'composite_receipt'))
    const hostMissingEvidence = verdict.confirmed ? [] : (verdict.missingEvidence?.length ? [...verdict.missingEvidence] : [hostRejectedBy ?? 'composite_receipt'])
    const chainId = this.scrub(verdict.chainId || (typeof rawObj?.chainId === 'string' ? rawObj.chainId : 'invalid'))
    const terminalVulnClass = this.scrub(verdict.terminalVulnClass || (typeof rawObj?.terminalVulnClass === 'string' ? rawObj.terminalVulnClass : 'unknown'))
    const scrubbedRoute = route ? this.scrub(route) : null
    const transcriptReplayMode = resolveTranscriptReplayMode(verdict) // A2(b): propagate the verdict's own mode; never default missing/schema-failed to Mode A.
    const recorded = this.transcript.recordCompositeVerification({
      chainId, terminalVulnClass, ...(transcriptReplayMode ? { replayMode: transcriptReplayMode } : {}), hopCount: verdict.hopCount, confirmed: verdict.confirmed,
      verifiedEdgeCount: verdict.verifiedEdges.filter(e => e.verified).length, reason: this.scrub(verdict.reason),
      ...(verdict.failedStage ? { failedStage: verdict.failedStage } : {}),
      rejectedBy: hostRejectedBy, missingEvidence: this.scrubRecord(hostMissingEvidence), exchangeIds, terminalExchangeId, route: scrubbedRoute,
    } as Parameters<TranscriptStore['recordCompositeVerification']>[0])
    const cwe = /\bCWE-\d{1,4}\b/i.exec(`${String(rawObj?.cwe ?? '')} ${String(ti?.cwe ?? '')} ${String(rawObj?.terminalVulnClass ?? '')} ${String(ti?.summary ?? ti?.claimedImpact ?? '')}`)?.[0]?.toUpperCase()
    const hopCount = typeof verdict.hopCount === 'number' ? verdict.hopCount : hops.length
    // R2-C-3: Return coarse confirmed/rejected diagnostics to the worker (NEVER raw leaf/stage/edge oracle feedback).
    const workerReason = verdict.confirmed ? 'composite_verification_confirmed' : verdict.verdict === 'needs_review' ? 'composite_verification_needs_review' : 'composite_verification_rejected'
    const workerRejectedBy = verdict.confirmed ? null : 'composite_receipt'
    const workerMissing = verdict.confirmed ? [] : ['composite_receipt']
    const claim: Extract<VerifyClaim, { kind: 'composite_receipt' }> = {
      kind: 'composite_receipt', verificationId: recorded.verificationId, chainId, terminalVulnClass,
      ...(cwe ? { cwe } : {}), ...(scrubbedRoute ? { route: scrubbedRoute } : {}), exchangeIds,
      ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(transcriptReplayMode ? { replayMode: transcriptReplayMode } : {}),
      hopCount, ...(rawObj ? { compositeReceipt: rawObj } : {}),
      ...(!verdict.confirmed ? { rejectedBy: workerRejectedBy, missingEvidence: workerMissing, reason: workerReason } : {}),
    }
    return this.scrubRecord({
      confirmed: verdict.confirmed, ok: verdict.confirmed, verified: verdict.confirmed, status: verdict.confirmed ? 'confirmed' : verdict.verdict === 'needs_review' ? 'needs_review' : 'rejected',
      chainId, terminalVulnClass, ...(transcriptReplayMode ? { replayMode: transcriptReplayMode } : {}), hopCount,
      ...(verdict.confirmed ? { modeBVerified: verdict.modeBVerified, verifiedEdgeCount: verdict.verifiedEdges.filter(e => e.verified).length } : {}),
      ...(scrubbedRoute ? { terminalEndpoint: scrubbedRoute } : {}),
      verificationId: recorded.verificationId, reason: workerReason, rejectedBy: workerRejectedBy, missingEvidence: workerMissing, claim,
    })
  }
}

export interface LocalAttemptFactoryOptions extends LocalAttemptFactoryBaseOptions {
  createRpcOptions: (nonce: string, attempt: 1 | 2) => Omit<VerifyRpcSessionOptions, 'nonce'>
}

export function createLocalAttemptFactory(options: LocalAttemptFactoryOptions) {
  return buildLocalAttemptFactory(
    options,
    (nonce, attempt) => new VerifyRpcServer({ ...options.createRpcOptions(nonce, attempt), nonce }),
  )
}
