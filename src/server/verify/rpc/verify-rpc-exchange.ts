/**
 * Broker-routed HTTP / HTTP/2 / race exchange handlers of the `VerifyRpcServer` class chain, plus
 * host provenance and clean-session bookkeeping.
 */
import { createHash, randomUUID } from 'node:crypto'
import { BrokerApprovalRequired, BrokerDenied } from '../../boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
  WireCredentialProvenance,
} from '../../boundary/transport/broker.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import { extractRequestEntityIds } from '../../boundary/egress/sanitizer.ts'
import { REDACTION_SENTINEL_RE } from '../../boundary/custody/derived.ts'
import type { CapabilityConsumptionAttestation } from '../../boundary/custody/derived.ts'
import type { HostCryptoAttestation } from '../../composite-receipt.ts'
import { isReadMethod, routeFamily } from '../../oracle-invariants.ts'
import { buildHostAuthPlacement } from '../script/verify-support.ts'
import type { HostAuthPlacement } from '../script/verify-support.ts'
import { walkJsonLeaves } from '../../kernel/wire-leaves.ts'
import { asRecord } from '../../verify-claims.ts'
import type { VerifyTranscriptRequest } from '../../verify-claims.ts'
import type { ProveHttpExchangeStamps } from '../../verify-prove-handlers.ts'
import { buildPersonaHeader } from '../../boundary/custody/vault.ts'
import type { AuthCapabilityActor, HostWireRecord } from './verify-rpc-types.ts'
import { createCanaryVault, expandCanaryRefsForWire, scrubPlane2Body } from './canary-vault.ts'
import { VerifyRpcSessionBase } from './verify-rpc-session.ts'
import type { VerifyRpcServer } from './verify-rpc.ts'

// kovo-cap: physical:SENTINEL_WALK_DEPTH — legacy redaction-sentinel walk depth (nodes deeper than 16 were skipped).
const SENTINEL_WALK_DEPTH = 17
const WIRE_PATH_SEG_RE = /\.([A-Za-z_$][A-Za-z0-9_$]*)|\[(\d+)\]|\[("(?:[^"\\]|\\.)*")\]/g

/** Object-key / index segments of a canonical `json:$...` wire-leaf path (`json:$.a[0]["b c"]` -> `a`, `0`, `b c`). */
function wireLeafPathSegments(path: string): string[] {
  const out: string[] = []
  for (const m of path.replace(/^json:\$/, '').matchAll(WIRE_PATH_SEG_RE)) {
    out.push(m[1] ?? m[2] ?? (JSON.parse(m[3]!) as string))
  }
  return out
}

export const CAP_BODY_KEY_RE = /^[A-Za-z0-9_-]{1,64}$/,
  CAP_BODY_FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']),
  isJsonObject = (v: unknown): v is Record<string, unknown> =>
    Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Locate a literal host redaction sentinel the worker copied into its own request (json field / body / header / query / path); null when absent. */
export function findRedactedSentinel(
  args: Record<string, unknown>,
): { location: string; target: 'json' | 'header' | 'url' | null; field: string | null } | null {
  // Canonical bounded leaf walk (kernel `walkJsonLeaves`); the first redaction-sentinel string leaf wins.
  const walk = (n: unknown): string[] | null => {
    if (typeof n === 'string') return REDACTION_SENTINEL_RE.test(n) ? [] : null
    if (!n || typeof n !== 'object') return null
    const hit = walkJsonLeaves(n, { maxDepth: SENTINEL_WALK_DEPTH }).leaves.find(
      l => l.kind === 'string' && REDACTION_SENTINEL_RE.test(l.value),
    )
    return hit ? wireLeafPathSegments(hit.path) : null
  }
  let doc: unknown = args.json
  if (doc === undefined && typeof args.body === 'string' && /^\s*[[{]/.test(args.body))
    try {
      doc = JSON.parse(args.body)
    } catch {
      doc = undefined
    }
  const jsonHit = doc !== null && typeof doc === 'object' ? walk(doc) : null,
    objPath = (segs: string[]) =>
      segs.length > 0 && segs.every(g => CAP_BODY_KEY_RE.test(g) && !CAP_BODY_FORBIDDEN_KEYS.has(g))
        ? segs.join('.')
        : null
  if (jsonHit)
    return {
      location: ['json', ...jsonHit].join('.'),
      target: 'json',
      field: Array.isArray(doc) ? null : objPath(jsonHit),
    }
  if (typeof args.body === 'string' && REDACTION_SENTINEL_RE.test(args.body))
    return { location: 'body', target: null, field: null }
  for (const [loc, target, v] of [
    ['headers', 'header', args.headers],
    ['query', 'url', args.query],
  ] as const) {
    const hit = walk(v)
    if (hit) return { location: [loc, ...hit].join('.'), target, field: hit[0] ?? null }
  }
  const path =
    [args.path, args.pathAndQuery, args.url].find((v): v is string => typeof v === 'string') ?? ''
  return REDACTION_SENTINEL_RE.test(
    path.replace(/%5B/gi, '[').replace(/%5D/gi, ']').replace(/%3A/gi, ':'),
  )
    ? { location: 'path', target: null, field: null }
    : null
}

/** Actionable, non-breaking `redactedSentinelWarning` for an http.send whose request carried a redaction placeholder instead of the real value. */
export function formatRedactedSentinelWarning(hit: {
  location: string
  target: 'json' | 'header' | 'url' | null
  field: string | null
}): string {
  const safe = (v: string) => v.replace(/[^\w.$-]/g, '_').slice(0, 96),
    f = safe(hit.field ?? '<field>'),
    carrier =
      hit.target === 'header'
        ? `{ capability: { handle, target: 'header', headerName: '${f}' } }`
        : hit.target === 'url'
          ? `{ capability: { handle, target: 'url', queryParam: '${f}' } }`
          : `{ capability: { handle, target: 'json', bodyField: '${f}' } }`
  return (
    `Request contained a redacted response placeholder ([redacted:...]) at ${safe(hit.location)}; ` +
    `the target received the placeholder text, not the real value. Seal the field from the prior hop with ` +
    `ctx.seal_capability({ exchangeId: <prior exchange>, jsonPath: '$.<field>', slot: '<name>' }) ` +
    `and pass ${carrier} (or interpolate the cap:... handle).`
  )
}

const credDigest = (v: string): string =>
  `h${createHash('sha256').update(v.trim(), 'utf8').digest('hex').slice(0, 32)}`
/** Digest-masked credential header value (the auth scheme survives so ambient HTTP-auth stays classifiable). */
function maskCredential(name: string, value: string): string {
  const v = value.trim()
  if (name === 'cookie') {
    return v
      .split(';')
      .map(p => p.trim())
      .filter(Boolean)
      .map(p =>
        p.includes('=')
          ? `${p.slice(0, p.indexOf('='))}=${credDigest(p.slice(p.indexOf('=') + 1))}`
          : credDigest(p),
      )
      .join('; ')
  }
  const sp = v.indexOf(' ')
  return name === 'authorization' && sp > 0
    ? `${v.slice(0, sp)} ${credDigest(v.slice(sp + 1))}`
    : credDigest(v)
}
type AppliedCapRequest = ReturnType<VerifyRpcServer['applyCapabilityInjection']>

export abstract class VerifyRpcExchangeBase extends VerifyRpcSessionBase {
  /** Blind host canaries: Plane-2 only sees `{{kovo_canary:<id>}}`; expansion happens on the outbound wire only. */
  protected readonly canaryVault = createCanaryVault({
    hmacKey: this.compositeSigningKey,
    freshStateId: this.nonce,
  })
  /** Plane-1 host wire records (exact sent request, monotonic host seq, masked credential binding). */
  protected readonly hostWireRecords = new Map<string, HostWireRecord>()
  protected hostWireSeq = 0
  protected readonly seamCounters = new Map<string, number>()

  bumpSeamCounter(name: string, by = 1): void {
    this.seamCounters.set(name, (this.seamCounters.get(name) ?? 0) + by)
  }

  /** Structured seam counters (universal prove, promoted capabilities, canary vault substitutions/redactions). */
  getSeamCounters(): Record<string, number> {
    return { ...Object.fromEntries(this.seamCounters), ...this.canaryVault.counters }
  }

  /** Deep Plane-2 scrub: every string leaving for the sandbox has plaintext canaries mapped back to handles. */
  protected scrubPlane2View<T>(value: T, depth = 0): T {
    if (typeof value === 'string') return scrubPlane2Body(this.canaryVault, value) as T
    if (!value || typeof value !== 'object' || depth > SENTINEL_WALK_DEPTH) return value
    if (Array.isArray(value)) return value.map(v => this.scrubPlane2View(v, depth + 1)) as T
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) out[k] = this.scrubPlane2View(v, depth + 1)
    return out as T
  }

  /** Acting principal of a prepared request: persona handle, consumed capability, or `anonymous`. */
  protected wirePrincipal(applied: AppliedCapRequest): string {
    return (
      applied.brokerRequest.persona ?? applied.attestations[0]?.consumedCapabilityId ?? 'anonymous'
    )
  }

  /** Expand blind canary handles on the outbound wire for this request's `(principal, arm, round)` binding. */
  private expandCanaryWire(applied: AppliedCapRequest): AppliedCapRequest {
    const req = applied.brokerRequest
    const binding = {
      persona: this.wirePrincipal(applied),
      arm: req.sessionGroupRole ?? 'probe',
      round: this.canaryVault.round,
    }
    const x = (t: string): string => expandCanaryRefsForWire(this.canaryVault, t, binding)
    const headers = req.headers
      ? Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, x(v)]))
      : undefined
    return {
      ...applied,
      brokerRequest: {
        ...req,
        pathAndQuery: x(req.pathAndQuery),
        ...(headers ? { headers } : {}),
        ...(req.body !== undefined ? { body: x(req.body) } : {}),
      },
    }
  }

  /** Record the Plane-1 wire view of a sent exchange (raw credentials replaced by digests). */
  protected recordHostWire(
    exchangeId: string,
    prep: { applied: AppliedCapRequest },
    status: number,
  ): void {
    const req = prep.applied.brokerRequest
    const personaObj = req.persona ? this.options.grant.personas?.get(req.persona) : undefined
    // Structural credential set: exactly the headers the HOST injected (persona frame + capability custody).
    const cred: Record<string, string> = {}
    const frame = personaObj ? buildPersonaHeader(personaObj, req.origin) : null
    for (const [k, v] of [
      ...Object.entries(frame ?? {}),
      ...Object.entries(prep.applied.injectedAuthHeaders),
    ]) {
      cred[k.toLowerCase()] = maskCredential(k.toLowerCase(), v)
    }
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries(req.headers ?? {}))
      if (!Object.hasOwn(cred, k.toLowerCase())) headers[k.toLowerCase()] = v
    const credKeys = Object.keys(cred).sort()
    this.hostWireRecords.set(exchangeId, {
      seq: ++this.hostWireSeq,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      status,
      principal: this.wirePrincipal(prep.applied),
      credentialFingerprint: credKeys.length
        ? credDigest(JSON.stringify(credKeys.map(k => [k, cred[k]])))
        : '',
      requestHeaders: { ...headers, ...cred },
      requestBody: req.body ?? null,
    })
  }

  protected abstract parseHttpArgs(
    ...args: Parameters<VerifyRpcServer['parseHttpArgs']>
  ): ReturnType<VerifyRpcServer['parseHttpArgs']>
  protected abstract parseCapArg(
    ...args: Parameters<VerifyRpcServer['parseCapArg']>
  ): ReturnType<VerifyRpcServer['parseCapArg']>
  protected abstract applyCapabilityInjection(
    ...args: Parameters<VerifyRpcServer['applyCapabilityInjection']>
  ): ReturnType<VerifyRpcServer['applyCapabilityInjection']>
  protected abstract exchangeView(
    ...args: Parameters<VerifyRpcServer['exchangeView']>
  ): ReturnType<VerifyRpcServer['exchangeView']>
  protected abstract executeTrackedBroker<T>(
    entries: ReadonlyArray<{
      method: string
      pathAndQuery?: string
      origin?: string
      startedAt: number
    }>,
    spec:
      | { kind: 'http' | 'http2'; req: BrokerHttpRequest; grant: Grant; signal: AbortSignal }
      | { kind: 'race'; reqs: BrokerHttpRequest[]; grant: Grant; signal: AbortSignal },
    onSuccess: (
      res: BrokerExchangeResult | Awaited<ReturnType<RequestBroker['executeRaceBurst']>>,
    ) => T,
    onError: (error: unknown) => never,
  ): Promise<T>

  protected detectCryptoAttestationsForRequest(
    brokerRequest: BrokerHttpRequest,
    consumedCapabilityIds: readonly string[],
    injectedHeaders: Record<string, string>,
  ): HostCryptoAttestation[] {
    const matched: HostCryptoAttestation[] = []
    const seen = new Set<string>()
    const add = (att: HostCryptoAttestation) => {
      const key = `${att.derivedFromCapabilityId}:${att.derivedCapabilityId ?? ''}:${att.artifactDigest}`
      if (seen.has(key)) return
      seen.add(key)
      matched.push({ ...att })
    }
    for (const capId of consumedCapabilityIds) {
      const jwtAtt = this.jwtDerivations.get(capId)
      if (jwtAtt) add(jwtAtt)
    }
    if (this.hmacDerivations.size > 0) {
      const searchParts: string[] = [
        brokerRequest.pathAndQuery,
        brokerRequest.body ?? '',
        ...Object.values(brokerRequest.headers ?? {}),
        ...Object.values(injectedHeaders),
      ]
      const hay = searchParts.join('\n')
      for (const [signature, att] of this.hmacDerivations.entries()) {
        if (
          signature.length >= 8 &&
          (hay.includes(signature) || hay.includes(encodeURIComponent(signature)))
        )
          add(att)
      }
    }
    return matched
  }

  protected recordRequestProvenance(
    exchangeId: string,
    startedAt: number,
    args: Record<string, unknown>,
    brokerRequest: BrokerHttpRequest,
    requestMeta: VerifyTranscriptRequest,
    result: { body: string; respHeaders: Record<string, string> },
    attestations: readonly CapabilityConsumptionAttestation[],
    cryptoAttestations: HostCryptoAttestation[],
    cleanSession: boolean,
    authCapabilityActor: AuthCapabilityActor | null = null,
    wireCredentialProvenance?: WireCredentialProvenance,
    authPlacement?: HostAuthPlacement,
  ): void {
    this.rawBodies.set(exchangeId, result.body)
    this.rawResponseHeaders.set(exchangeId, { ...result.respHeaders })
    const prov = this.getOrCreateProvenance(exchangeId, startedAt)
    prov.timestampMs = startedAt
    prov.cleanSession = cleanSession
    if (brokerRequest.body !== undefined) prov.rawRequestBody = brokerRequest.body
    else delete prov.rawRequestBody
    prov.rawRequestOrigin = brokerRequest.origin
    prov.rawRequestParts = [
      brokerRequest.pathAndQuery,
      ...Object.values(brokerRequest.headers ?? {}),
      ...(brokerRequest.body ? [brokerRequest.body] : []),
    ]
    // R2-C-9 / R3-C-3: Kernel request plane uses exact host-secret redaction only (zero heuristics, zero vault placeholders).
    const kernelPath = this.scrubKernel(brokerRequest.pathAndQuery)
    const kernelReqHeaders = this.scrubKernelHeaderMap(requestMeta.headers)
    const kernelReqBody =
      brokerRequest.body !== undefined ? this.scrubKernel(brokerRequest.body) : undefined
    prov.kernelPathAndQuery = kernelPath
    prov.kernelRequestHeaders = kernelReqHeaders
    if (kernelReqBody !== undefined) prov.kernelRequestBody = kernelReqBody
    else delete prov.kernelRequestBody
    if (authCapabilityActor) prov.authCapabilityActor = authCapabilityActor
    if (wireCredentialProvenance) prov.wireCredentialProvenance = wireCredentialProvenance
    if (authPlacement) prov.authPlacement = authPlacement
    prov.carrierText = this.scrubKernel(
      [
        kernelPath,
        ...Object.entries(kernelReqHeaders).map(([k, v]) => `${k}: ${v}`),
        kernelReqBody ?? '',
      ].join('\n'),
    )
    for (const attestation of attestations) {
      prov.consumedCapabilities.add(attestation.consumedCapabilityId)
      prov.injectedRequestDigests.add(attestation.digest)
    }
    for (const att of cryptoAttestations) {
      prov.cryptoAttestations.push(att)
      prov.injectedRequestDigests.add(att.artifactDigest)
    }
    if (typeof args.evidenceRole === 'string' && args.evidenceRole.trim())
      prov.evidenceRole = args.evidenceRole.trim().slice(0, 64)
    // Host-only replayAttempt stamping (workers can never spoof mode_a or ablation_control).
    prov.replayAttempt =
      requestMeta.sessionRole === 'control' && cleanSession ? 'ablation_control' : 'primary'
    // R2-C-3: Bind worker-supplied entityId / correlationIds ONLY against worker-visible scrubbed text (never raw hidden bytes).
    const visibleCombined = `${this.scrub(brokerRequest.pathAndQuery)}\n${this.scrub(brokerRequest.body ?? '')}\n${this.scrub(result.body)}`
    if (typeof args.entityId === 'string' && args.entityId.trim()) {
      const entity = args.entityId.trim().slice(0, 256)
      if (visibleCombined.toLowerCase().includes(entity.toLowerCase())) prov.entityId = entity
    }
    const rawCorr = Array.isArray(args.correlationIds)
      ? args.correlationIds
      : typeof args.correlationId === 'string'
        ? [args.correlationId]
        : []
    for (const item of rawCorr) {
      if (typeof item === 'string' && item.trim()) {
        const token = item.trim().slice(0, 256)
        const isMintedCanary = this.mintedCanaries.has(token.toLowerCase())
        if ((isMintedCanary || token.length >= 4) && visibleCombined.includes(token))
          prov.correlationIds.add(token)
      }
    }
  }

  protected computeControlCleanSession(
    sessionKey: string,
    args: Record<string, unknown>,
    req: BrokerHttpRequest,
    role?: string | null,
  ): { isControlOrAblation: boolean; cleanSession: boolean; entityIds: string[] } {
    const isControlOrAblation = role === 'control'
    const entityIds = extractRequestEntityIds(args, req.pathAndQuery, req.body)
    const routeKey = `${sessionKey}::${routeFamily(req.pathAndQuery)}`
    const cleanSession =
      entityIds.length > 0
        ? entityIds.every(eid => !this.mutatedSessionEntities.has(`${sessionKey}::${eid}`))
        : isControlOrAblation
          ? !this.mutatedSessions.has(sessionKey)
          : !this.mutatedSessionRoutes.has(routeKey)
    return { isControlOrAblation, cleanSession, entityIds }
  }

  protected recordSessionMutation(
    sessionKey: string,
    method: string,
    entityIds: readonly string[],
    isControlOrAblation: boolean,
    status: number,
    pathAndQuery?: string,
  ): void {
    if (isReadMethod(method) || (isControlOrAblation && status >= 400)) return
    this.mutatedSessions.add(sessionKey)
    if (pathAndQuery) this.mutatedSessionRoutes.add(`${sessionKey}::${routeFamily(pathAndQuery)}`)
    for (const eid of entityIds) this.mutatedSessionEntities.add(`${sessionKey}::${eid}`)
  }

  protected stampPlacement(
    applied: ReturnType<VerifyRpcServer['applyCapabilityInjection']>,
    requestMeta: VerifyTranscriptRequest,
    wireProvenance?: WireCredentialProvenance,
  ): { authPlacement: HostAuthPlacement; stampedReqMeta: VerifyTranscriptRequest } {
    const authPlacement = buildHostAuthPlacement({
      ...(wireProvenance !== undefined ? { wireProvenance } : {}),
      injectedAuthHeaders: applied.injectedAuthHeaders,
      capabilityTargets: applied.capabilityTargets,
      basePersonaAuthKind: applied.basePersonaAuthKind,
      basePersonaDropped: applied.basePersonaDropped,
      requestHeaders: requestMeta.headers,
    })
    return {
      authPlacement,
      stampedReqMeta: {
        ...requestMeta,
        credentialPlacement: authPlacement,
        ...(wireProvenance ? { wireCredentialProvenance: wireProvenance } : {}),
      },
    }
  }

  protected prepareCapRequest(args: Record<string, unknown>, nonce: string) {
    const parsed = this.parseHttpArgs(args)
    const applied = this.expandCanaryWire(
      this.applyCapabilityInjection(
        parsed.brokerRequest,
        parsed.requestMeta,
        this.parseCapArg(args) ?? parsed.liftedCap,
      ),
    )
    const consumedIds = applied.attestations.map(a => a.consumedCapabilityId)
    const cryptoAttestations = this.detectCryptoAttestationsForRequest(
      applied.brokerRequest,
      consumedIds,
      applied.injectedHeaders,
    )
    const derivedFromCapabilityIds = [
      ...new Set(cryptoAttestations.map(a => a.derivedFromCapabilityId)),
    ]
    const requestMeta: VerifyTranscriptRequest = {
      ...applied.requestMeta,
      pathAndQuery: this.scrubKernel(applied.requestMeta.pathAndQuery),
      headers: this.scrubKernelHeaderMap(applied.requestMeta.headers),
      ...(cryptoAttestations.length > 0
        ? { derivedFromCapabilityId: cryptoAttestations[0]!.derivedFromCapabilityId }
        : {}),
      nonce,
    }
    const sessionKey = applied.brokerRequest.session ?? '__default__'
    const control = this.computeControlCleanSession(
      sessionKey,
      args,
      applied.brokerRequest,
      requestMeta.sessionRole,
    )
    return {
      applied,
      consumedIds,
      cryptoAttestations,
      derivedFromCapabilityIds,
      requestMeta,
      sessionKey,
      ...control,
    }
  }

  protected async handleHttp(
    args: Record<string, unknown>,
    nonce: string,
    proto: 'http' | 'http2',
    hostStamps?: ProveHttpExchangeStamps,
  ): Promise<unknown> {
    const prep = this.prepareCapRequest(args, nonce),
      started = this.nextHostTimestampMs()
    const signal = AbortSignal.timeout(this.options.callTimeoutMs ?? 30_000)
    const rawBox: { value: { body: string; headers: Record<string, string> } | null } = {
      value: null,
    }
    const reqWithRaw: BrokerHttpRequest = {
      ...prep.applied.brokerRequest,
      onRawResponse: raw => {
        rawBox.value = raw
      },
    }
    // C-1: Route both HTTP/1.1 and HTTP/2 strictly through RequestBroker via executeTrackedBroker.
    return this.executeTrackedBroker(
      [
        {
          method: prep.requestMeta.method,
          pathAndQuery: prep.requestMeta.pathAndQuery,
          origin: prep.requestMeta.origin,
          startedAt: started,
        },
      ],
      { kind: proto, req: reqWithRaw, grant: prep.applied.grant, signal },
      rawRes => {
        const result = rawRes as BrokerExchangeResult
        this.recordSessionMutation(
          prep.sessionKey,
          prep.applied.brokerRequest.method,
          prep.entityIds,
          prep.isControlOrAblation,
          result.status,
          prep.applied.brokerRequest.pathAndQuery,
        )
        // H-9 / R2-C-9 / R3-H-5: Stamp authoritative host auth placement from injection + wire provenance.
        const { authPlacement, stampedReqMeta } = this.stampPlacement(
          prep.applied,
          prep.requestMeta,
          result.wireCredentialProvenance,
        )
        const kernelHeaders = this.kernelSanitizer.sanitizeHttpHeaders(
          result.respHeaders,
          'storage_log',
        )
        const record = this.transcript.record({
          op: proto,
          startedAt: started,
          durationMs: result.durationMs,
          request: stampedReqMeta,
          body: result.body,
          ...(prep.applied.brokerRequest.body !== undefined
            ? { rawRequestBody: this.scrubKernel(prep.applied.brokerRequest.body) }
            : {}),
          ...(hostStamps?.hostExpressionChallenge
            ? { hostExpressionChallenge: hostStamps.hostExpressionChallenge }
            : {}),
          ...(hostStamps?.timingChallenge ? { hostTimingStamp: hostStamps.timingChallenge } : {}),
          ...(hostStamps?.hostBooleanPair ? { hostBooleanPair: hostStamps.hostBooleanPair } : {}),
          ...(hostStamps?.redirectCanaryHost !== undefined
            ? { hostRedirectHost: hostStamps.redirectCanaryHost }
            : {}),
          ...(hostStamps?.redirectCanary ? { hostRedirectCanary: hostStamps.redirectCanary } : {}),
          response: {
            status: result.status,
            headers: kernelHeaders,
            bodyBytes: result.bodyBytes,
            bodySha256: result.bodySha256,
            mediaType: result.mediaType,
            redirectOrigins: result.redirectOrigins,
            ...(result.finalPathAndQuery
              ? { finalPathAndQuery: this.scrubKernel(result.finalPathAndQuery) }
              : {}),
          },
        })
        const rawProv = rawBox.value
          ? { body: rawBox.value.body, respHeaders: rawBox.value.headers }
          : { body: result.body, respHeaders: result.respHeaders }
        this.recordRequestProvenance(
          record.exchangeId,
          started,
          args,
          prep.applied.brokerRequest,
          stampedReqMeta,
          rawProv,
          prep.applied.attestations,
          prep.cryptoAttestations,
          prep.cleanSession,
          prep.applied.authCapabilityActor,
          result.wireCredentialProvenance,
          authPlacement,
        )
        this.recordHostWire(record.exchangeId, prep, result.status)
        const view = this.exchangeView(record, result, {
            consumedCapabilityId: prep.applied.attestation?.consumedCapabilityId ?? null,
            consumedCapabilities: prep.consumedIds,
            derivedFromCapabilityIds: prep.derivedFromCapabilityIds,
            ...(proto === 'http2' ? { protocol: 'h2' as const } : {}),
          }),
          sentinel = findRedactedSentinel(args)
        return this.scrubPlane2View(
          sentinel
            ? { ...view, redactedSentinelWarning: formatRedactedSentinelWarning(sentinel) }
            : view,
        )
      },
      error => {
        const msg = this.scrubPlane2View(
          this.scrub(
            error instanceof Error
              ? error.message
              : proto === 'http2'
                ? 'HTTP/2 exchange failed.'
                : 'HTTP exchange failed.',
          ),
        )
        const isPolicyDeny =
          error instanceof BrokerDenied ||
          error instanceof BrokerApprovalRequired ||
          (error instanceof EgressDeniedError && error.code !== 'response_too_large') ||
          /scope|denied|approval|forbidden|outside|header|kill.?switch/i.test(msg)
        const record = this.transcript.record({
          op: proto,
          startedAt: started,
          durationMs: Math.max(0, this.nextHostTimestampMs() - started),
          request: prep.requestMeta,
          error: msg,
          errorCode: isPolicyDeny ? 'denied' : 'failed',
        })
        throw new Error(`${record.exchangeId}: ${msg}`)
      },
    )
  }

  /** C-1: HTTP/2 RPC routes exclusively through RequestBroker.executeHttp2Exchange. */
  protected handleHttp2(args: Record<string, unknown>, nonce: string): Promise<unknown> {
    return this.handleHttp(args, nonce, 'http2')
  }

  protected async handleRace(args: Record<string, unknown>, nonce: string): Promise<unknown> {
    const rawRequests = args.requests
    if (!Array.isArray(rawRequests) || rawRequests.length < 2 || rawRequests.length > 10) {
      throw new Error('race requires between 2 and 10 request objects.')
    }
    const items = rawRequests.map((item, index) => {
      const record = asRecord(item)
      if (!record) throw new Error(`race request ${index + 1} must be an object.`)
      const itemArgs = {
        sessionGroupRole: 'probe',
        ...(typeof record.as === 'string' && !record.persona ? { persona: record.as } : {}),
        ...record,
      }
      return { itemArgs, prep: this.prepareCapRequest(itemArgs, nonce) }
    })
    let burstGrant: Grant = this.options.grant
    if (items.some(i => i.prep.applied.grant !== this.options.grant)) {
      const mergedPersonas = new Map(this.options.grant.personas ?? [])
      for (const i of items)
        for (const [k, v] of i.prep.applied.grant.personas ?? []) mergedPersonas.set(k, v)
      burstGrant = { ...this.options.grant, personas: mergedPersonas }
    }
    const summary = this.options.broker.getTransportSummary()
    const mode =
      summary.http2 && !summary.proxy
        ? { mode: 'h2-single-packet' as const, fallbackReason: null as string | null }
        : {
            mode: 'http1-fallback' as const,
            fallbackReason: summary.proxy
              ? 'proxy transport disables the HTTP/2 single-packet barrier'
              : 'HTTP/2 transport is unavailable; the burst runs on the HTTP/1.1 fallback',
          }
    const started = this.nextHostTimestampMs(),
      raceBatchId = `race_${randomUUID()}`
    const rawCaptures: Array<{ body: string; headers: Record<string, string> } | null> = items.map(
      () => null,
    )
    return this.executeTrackedBroker(
      items.map(i => ({
        method: i.prep.requestMeta.method,
        pathAndQuery: i.prep.requestMeta.pathAndQuery,
        origin: i.prep.requestMeta.origin,
        startedAt: started,
      })),
      {
        kind: 'race',
        reqs: items.map((i, idx) => ({
          ...i.prep.applied.brokerRequest,
          onRawResponse: raw => {
            rawCaptures[idx] = raw
          },
        })),
        grant: burstGrant,
        signal: AbortSignal.timeout(this.options.callTimeoutMs ?? 30_000),
      },
      rawBurst => {
        const burst = rawBurst as Awaited<ReturnType<RequestBroker['executeRaceBurst']>>
        const results = burst.results.map((result, index) => {
          const { itemArgs, prep } = items[index]!
          this.recordSessionMutation(
            prep.sessionKey,
            prep.applied.brokerRequest.method,
            prep.entityIds,
            prep.isControlOrAblation,
            result.status,
            prep.applied.brokerRequest.pathAndQuery,
          )
          const { authPlacement, stampedReqMeta } = this.stampPlacement(
            prep.applied,
            prep.requestMeta,
            result.wireCredentialProvenance,
          )
          const batchedReqMeta = { ...stampedReqMeta, raceBatchId } as typeof stampedReqMeta
          const record = this.transcript.record({
            op: 'race',
            raceTransport: mode.mode,
            startedAt: started,
            durationMs: result.durationMs,
            request: batchedReqMeta,
            body: result.body,
            ...(prep.applied.brokerRequest.body !== undefined
              ? { rawRequestBody: this.scrubKernel(prep.applied.brokerRequest.body) }
              : {}),
            response: {
              status: result.status,
              headers: this.kernelSanitizer.sanitizeHttpHeaders(result.respHeaders, 'storage_log'),
              bodyBytes: result.bodyBytes,
              bodySha256: result.bodySha256,
              mediaType: result.mediaType,
            },
          })
          const capRaw = rawCaptures[index]
          this.recordRequestProvenance(
            record.exchangeId,
            started,
            itemArgs,
            prep.applied.brokerRequest,
            batchedReqMeta,
            capRaw
              ? { body: capRaw.body, respHeaders: capRaw.headers }
              : { body: result.body, respHeaders: result.respHeaders },
            prep.applied.attestations,
            prep.cryptoAttestations,
            prep.cleanSession,
            prep.applied.authCapabilityActor,
            result.wireCredentialProvenance,
            authPlacement,
          )
          this.getOrCreateProvenance(record.exchangeId, started).raceBatchId = raceBatchId
          this.recordHostWire(record.exchangeId, prep, result.status)
          return {
            ...this.exchangeView(record, result, {
              consumedCapabilityId: prep.applied.attestation?.consumedCapabilityId ?? null,
              consumedCapabilities: prep.consumedIds,
              derivedFromCapabilityIds: prep.derivedFromCapabilityIds,
            }),
            raceBatchId,
          }
        })
        return this.scrubPlane2View(
          this.scrubRecord({
            mode: mode.mode,
            fallbackReason: mode.fallbackReason,
            raceBatchId,
            summary: burst.summary,
            results,
          }),
        )
      },
      error => {
        const msg = this.scrubPlane2View(
            this.scrub(error instanceof Error ? error.message : 'Race burst failed.'),
          ),
          dur = Math.max(0, this.nextHostTimestampMs() - started)
        const errorCode = /scope|denied|approval|forbidden|outside|header|tier/i.test(msg)
          ? ('denied' as const)
          : ('failed' as const)
        const records = items.map(i =>
          this.transcript.record({
            op: 'race',
            startedAt: started,
            durationMs: dur,
            request: i.prep.requestMeta,
            error: msg,
            errorCode,
          }),
        )
        throw new Error(`${records[0]!.exchangeId}: ${msg}`)
      },
    )
  }
}
