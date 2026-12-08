/**
 * C17 Live Broker Egress — HTTP, synchronized race burst, WebSocket transport adapters,
 * verbatim `hostExchangeId` + `arm` recording, and `HostFactLog` mirroring (split from `live-adapters.ts`).
 */
import {
  assertNoCrossTenantSelfGrant,
  CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT,
  CrossTenantSelfGrantBlocked,
  selfGrantGuardIndexFor,
} from '../boundary/cross-tenant-self-grant-guard.ts'
import {
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type BrokerWebsocketRequest,
  type BrokerWebsocketResult,
  type Grant,
} from '../boundary/transport/broker.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import { evaluateRequestBudget, unwrapOrThrow } from '../core/fx/index.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import {
  applySyntheticWireTarget,
  stripSyntheticOperationFragment,
  SyntheticWireTargetError,
} from '../protocol/wire-target.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { NamedSecret } from '../redact.ts'
import { BudgetExceededError } from '../runtime/llm/provider.ts'
import type { Run } from '../store.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { liveExchangeWallClock } from '../verify/compiler/oob-custody-trace-assembly.ts'
import {
  ownScopeOfRecorded,
  registerBaselineIdsFromExchange,
  type HostCanaryMintRecord,
} from '../verify/inline/live-tenancy-verifier.ts'
import {
  captureV9ExchangeCustody,
  decodeRecordedResponseJson,
  stripNamedSecrets,
  type HostExchangeCustodyMeta,
} from './exchange-custody-helpers.ts'
import { sendThroughHostBreaker, type HostTimeoutBreaker } from './host-timeout-breaker.ts'
import {
  normalizeHttpMethod,
  tryJson,
  type LiveRunGraph,
  type V9LiveMetrics,
  type V9TerminationReason,
} from './live-bootstrap.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import { assertV9BrokerAdmissible } from './live-seam-helpers.ts'
import { harvestSeedRedirectIds } from './matrix-sweep-protocol-slots.ts'
import {
  attachRawCapture,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type NonProbeArm,
  type Option7RaceTransport,
  type RawResponseCapture,
} from './option7-coordinator.ts'
import { hasDuplicateJsonKey } from './option7-helpers.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'

export type V9CsrfMode = 'auto' | 'omit'
export type V9EngineHttpRequest = EngineHttpRequest & {
  readonly csrfMode?: V9CsrfMode
  readonly followRedirects?: boolean
}
export interface V9WebSocketRequest {
  readonly origin: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly originHeader?: string
  readonly principalId?: string
  readonly subprotocols?: readonly string[]
  readonly sendMessages?: readonly string[]
  readonly maxFrames?: number
  readonly maxBytes?: number
  readonly timeoutMs?: number
}
export type V9WebSocketTransport = (req: V9WebSocketRequest) => Promise<BrokerWebsocketResult>
export interface V9WebSocketCapableBroker {
  executeWebSocket?(
    req: BrokerWebsocketRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerWebsocketResult>
  probeWebsocket?(
    req: BrokerWebsocketRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerWebsocketResult>
}
export interface V9EgressCtx {
  readonly host: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly grant: Grant
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9LiveMetrics
  readonly recordedExchanges: RecordedRequestExchange[]
  readonly exchangeMeta: Map<string, HostExchangeCustodyMeta>
  readonly principalTiers: ReadonlyMap<string, GridPrincipal['privilegeTier']>
  readonly deadlineMs: number
  readonly breaker: HostTimeoutBreaker
  readonly factLog?: HostFactLog
  readonly personaLedger?: PersonaObjectLedger
  readonly wireCatalog?: WireTemplateCatalog
  readonly hostMintLedger?: HostCanaryMintRecord[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly nonProbeArms?: Map<string, NonProbeArm>
  /** Same-tenant live role-denial evidence store: fed every exchange (anonymous ones never pair). */
  readonly liveRoleDenialLedger?: LiveRoleDenialLedger
}

const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PERSONA_OWNED_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
])

function buildPathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  const raw = typeof path === 'string' ? path.trim() : ''
  const base = raw.length === 0 ? '/' : raw.startsWith('/') ? raw : `/${raw}`
  if (base.startsWith('//'))
    throw new TypeError(`Invalid protocol-relative path: ${base.slice(0, 80)}`)
  if (!query || Object.keys(query).length === 0) return base
  const u = new URL(base, 'http://kovo.local')
  for (const [k, v] of Object.entries(query)) u.searchParams.set(k, String(v))
  return `${u.pathname}${u.search}`
}
/**
 * GraphQL opId -> transport mount observed on this origin's captured wire exemplars (`POST /metadata#gql:query:x` was
 * served at `/metadata`). An opId seen on two mounts is ambiguous and never re-routes (the caller's base path wins).
 */
function graphqlMountIndexOf(
  catalog: WireTemplateCatalog | undefined,
  origin: string,
): ReadonlyMap<string, string> | undefined {
  if (!catalog || !URL.canParse(origin)) return undefined
  const index = new Map<string, string>()
  const ambiguous = new Set<string>()
  for (const ex of catalog.list({ origin: new URL(origin).origin })) {
    const key = ex.operationKey ?? ''
    const split = stripSyntheticOperationFragment(key.slice(key.indexOf(' ') + 1))
    if (!split.ok || split.suffix?.protocol !== 'gql') continue
    const mount = ex.path.split('?', 1)[0] ?? ''
    const opId = split.suffix.opId
    for (const k of new Set([opId, opId.slice(opId.indexOf(':') + 1)])) {
      if (ambiguous.has(k)) continue
      const prior = index.get(k)
      if (prior === undefined) index.set(k, mount)
      else if (prior !== mount) {
        index.delete(k)
        ambiguous.add(k)
      }
    }
  }
  return index.size > 0 ? index : undefined
}

const hasHeaderCI = (h: Readonly<Record<string, string>>, targetLower: string): boolean =>
  Object.keys(h).some(k => k.toLowerCase() === targetLower)

type RunLimitHost = Pick<LiveRunGraph, 'signal' | 'storage'>
export function checkRunLimit(
  host: RunLimitHost,
  runId: string,
  metrics: V9LiveMetrics,
  deadlineMs: number,
): V9TerminationReason | null {
  if (metrics.terminationReason !== 'completed') return metrics.terminationReason
  if (host.signal.aborted) return (metrics.terminationReason = 'aborted')
  if (Date.now() >= deadlineMs) return (metrics.terminationReason = 'timed_out')
  return host.storage.checkBudgetExceeded(runId)
    ? (metrics.terminationReason = 'budget_exhausted')
    : null
}
export function assertRunLimit(
  host: RunLimitHost,
  runId: string,
  metrics: V9LiveMetrics,
  deadlineMs: number,
): void {
  const reason = checkRunLimit(host, runId, metrics, deadlineMs)
  if (reason === 'budget_exhausted')
    throw new BudgetExceededError('Run spend or request budget exceeded.')
  if (reason === 'timed_out') throw new Error('Run duration limit reached.')
  if (reason === 'aborted') throw new Error('Run aborted.')
}

export function toBrokerRequest(
  e: Pick<V9EgressCtx, 'run' | 'assignmentId' | 'grant' | 'secrets' | 'wireCatalog'>,
  req: V9EngineHttpRequest,
  onRaw: (raw: RawResponseCapture) => void,
  timeoutMs?: number,
): { brokerReq: BrokerHttpRequest; usePersona: boolean } {
  const persona = req.principalId ? e.grant.personas?.get(req.principalId) : undefined
  const usePersona = Boolean(req.principalId && !req.capabilityId && persona)
  const method = normalizeHttpMethod(req.method)
  // Synthetic opKey suffixes (`#gql:` / `#next-action:` / ...) never reach the wire, with or without a query record.
  const rawPath = typeof req.path === 'string' ? req.path : ''
  const mounts = rawPath.includes('#gql:')
    ? graphqlMountIndexOf(e.wireCatalog, req.origin)
    : undefined
  const wire = applySyntheticWireTarget({
    method,
    path: rawPath,
    headers: req.headers,
    body: req.body ?? null,
    ...(mounts ? { graphqlMountIndex: mounts } : {}),
  })
  if (!wire.ok) throw new SyntheticWireTargetError(wire)
  const headers: Record<string, string> = Object.fromEntries(
    Object.entries(wire.headers).filter(
      ([k]) => !usePersona || !PERSONA_OWNED_HEADERS.has(k.toLowerCase()),
    ),
  )
  assertV9BrokerAdmissible(
    e.grant.personas,
    req.origin,
    usePersona ? req.principalId : undefined,
    headers,
  )
  const pathAndQuery = buildPathAndQuery(wire.path, req.query)
  // Zero-FP: a persona naming another tenant's scan persona in a create/replace write is refused (0 egress).
  assertNoCrossTenantSelfGrant(selfGrantGuardIndexFor(e.grant.personas), {
    personaHandle: usePersona ? req.principalId : null,
    method,
    url: pathAndQuery,
    bodyText: req.body ?? null,
  })
  const omitCsrf = req.csrfMode === 'omit'
  const isAuthMutation = usePersona && MUTATION_METHODS.has(method)
  if (isAuthMutation && !omitCsrf) {
    const sameOrigin = URL.canParse(req.origin)
      ? new URL(req.origin).origin
      : req.origin.trim().replace(/\/+$/, '')
    if (!hasHeaderCI(headers, 'origin')) headers.Origin = sameOrigin
    if (!hasHeaderCI(headers, 'referer')) headers.Referer = `${sameOrigin}/`
  }
  return {
    usePersona,
    brokerReq: {
      origin: req.origin,
      method,
      pathAndQuery,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
      // Every authenticated mutation binds CSRF: a header-credential persona's jar can still hold a passive server
      // session (`sessionid` + `csrftoken` Set-Cookie) that the framework CSRF-checks once it rides the request.
      ...(isAuthMutation && !omitCsrf ? { csrfBind: true } : {}),
      ...(timeoutMs !== undefined && timeoutMs > 0 ? { timeoutMs } : {}),
      ...(typeof req.followRedirects === 'boolean' ? { followRedirects: req.followRedirects } : {}),
      runId: e.run.id,
      assignmentId: e.assignmentId,
      scopeRevision: e.run.scopeRevision,
      secrets: e.secrets,
      onRawResponse: onRaw,
    },
  }
}

export async function executeV9BrokerWebSocket(
  broker: V9WebSocketCapableBroker,
  grant: Grant,
  signal: AbortSignal,
  secrets: readonly NamedSecret[],
  req: V9WebSocketRequest,
): Promise<BrokerWebsocketResult> {
  const wsFn =
    typeof broker.executeWebSocket === 'function'
      ? broker.executeWebSocket.bind(broker)
      : typeof broker.probeWebsocket === 'function'
        ? broker.probeWebsocket.bind(broker)
        : null
  if (!wsFn) throw new Error('RequestBroker does not expose executeWebSocket or probeWebsocket.')
  const usePersona = Boolean(req.principalId && grant.personas?.has(req.principalId))
  const headers = Object.fromEntries(
    Object.entries(req.headers ?? {}).filter(
      ([k]) => !usePersona || !PERSONA_OWNED_HEADERS.has(k.toLowerCase()),
    ),
  )
  assertV9BrokerAdmissible(
    grant.personas,
    req.origin,
    usePersona ? req.principalId : undefined,
    headers,
  )
  const wsPath = stripSyntheticOperationFragment(req.path)
  if (!wsPath.ok) throw new SyntheticWireTargetError(wsPath)
  return wsFn(
    {
      origin: req.origin,
      pathAndQuery: buildPathAndQuery(wsPath.path, req.query),
      originHeader: req.originHeader ?? req.origin,
      headers,
      ...(usePersona && req.principalId ? { persona: req.principalId } : {}),
      ...(req.subprotocols ? { subprotocols: [...req.subprotocols] } : {}),
      ...(req.sendMessages ? { sendMessages: [...req.sendMessages] } : {}),
      ...(req.maxFrames !== undefined ? { maxFrames: req.maxFrames } : {}),
      ...(req.maxBytes !== undefined ? { maxBytes: req.maxBytes } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
      secrets,
    },
    grant,
    signal,
  )
}

const hostBreakerHooks = (e: V9EgressCtx): Parameters<typeof sendThroughHostBreaker>[2] => ({
  aborted: () => e.host.signal.aborted,
  emitQuarantined: (msg, detail) => {
    try {
      e.host.storage.event(e.run.id, 'host.quarantined', msg, {
        assignmentId: e.assignmentId,
        ...detail,
      })
    } catch {
      /* ignore */
    }
  },
})
const viaHostBreaker = <T>(e: V9EgressCtx, origin: string, send: () => Promise<T>): Promise<T> =>
  sendThroughHostBreaker(e.breaker, origin, hostBreakerHooks(e), send)

export function createV9BrokerWebSocketTransport(e: V9EgressCtx): V9WebSocketTransport | null {
  const broker = e.host.broker as unknown as V9WebSocketCapableBroker
  if (typeof broker.executeWebSocket !== 'function' && typeof broker.probeWebsocket !== 'function')
    return null
  return async req => {
    assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
    return viaHostBreaker(e, req.origin, () =>
      executeV9BrokerWebSocket(broker, e.grant, e.host.signal, e.secrets, {
        ...req,
        timeoutMs: req.timeoutMs ?? e.breaker.requestTimeoutMs,
      }),
    )
  }
}

function ingestV9RedirectIds(
  e: V9EgressCtx,
  res: BrokerExchangeResult,
  ownerPersona: string,
  exchangeId: string,
): void {
  const followed =
    res.status < 300 &&
    (res.redirectPaths?.length ?? 0) > 0 &&
    (!res.finalOrigin || res.finalOrigin.toLowerCase() === res.origin.toLowerCase())
  if (!e.personaLedger || (res.status < 300 && !followed)) return
  const clean = (v: string): string => stripNamedSecrets(v, e.secrets)
  const headers = Object.fromEntries(Object.entries(res.respHeaders).map(([k, v]) => [k, clean(v)]))
  harvestSeedRedirectIds(e.personaLedger, res.origin, ownerPersona, {
    status: res.status,
    exchangeId,
    headers,
    ...(followed
      ? {
          redirectPaths: res.redirectPaths!.map(clean),
          ...(res.finalPathAndQuery ? { finalUrl: clean(res.finalPathAndQuery) } : {}),
        }
      : {}),
  })
}

function recordV9Exchange(
  e: V9EgressCtx,
  req: EngineHttpRequest,
  usePersona: boolean,
  sent: Pick<BrokerHttpRequest, 'headers' | 'pathAndQuery'>,
  res: BrokerExchangeResult,
  raw: RawResponseCapture | null,
  sentAtMs: number,
): EngineHttpResponse {
  const { host, run, assignmentId, secrets } = e
  // Read the host clock once, as the response lands: the fact log's startedAt/endedAt is the clock OOB custody binds to.
  const clock = liveExchangeWallClock({ sentAtMs, durationMs: res.durationMs })
  e.metrics.probesSent += 1
  const saved = host.exchangeRecorder.record({
    assignmentId,
    exchange: res,
    secrets,
    requestedPersona: req.principalId,
  })
  host.trace.count('swarm.exchange.host_id_passthrough')
  host.storage.noteEndpointProbe({
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origin: res.origin,
    method: res.method,
    pathAndQuery: res.pathAndQuery,
    testedClass: 'v9_option7',
    source: 'surface_probe',
    status: res.status,
  })
  const traceBody = raw?.body ?? res.body,
    traceHeaders = { ...(raw?.headers ?? res.respHeaders) }
  const reqJson = hasDuplicateJsonKey(req.body) ? undefined : tryJson(req.body)
  const respJson = decodeRecordedResponseJson(
    tryJson(traceBody),
    traceHeaders,
    traceBody,
    res.origin,
  )
  const principalTier =
    e.principalTiers.get((req.principalId ?? 'anon').trim().toLowerCase()) ?? null
  const { recorded, meta } = captureV9ExchangeCustody({
    exchangeId: saved.id,
    usePersona,
    principalId: req.principalId ?? null,
    principalTier,
    sentRequestHeaders: sent.headers ?? {},
    capabilityId: req.capabilityId ?? null,
    credentialProvenance: e.credentialProvenance ?? null,
    sentPathAndQuery: sent.pathAndQuery,
    secrets,
    requestBody: req.body,
    requestJson: reqJson,
    responseBody: traceBody,
    responseJson: respJson,
    responseHeaders: traceHeaders,
    timestampMs: clock.endedAt,
    brokerResult: res,
  })
  e.exchangeMeta.set(saved.id, meta)
  if (req.arm) e.nonProbeArms?.set(saved.id, req.arm)
  e.recordedExchanges.push(recorded)
  const actorPersona = usePersona ? (res.personaHandle ?? req.principalId ?? null) : null
  const pRec = actorPersona ? e.grant.personas?.get(actorPersona) : undefined
  e.factLog?.recordExchange({
    exchangeId: saved.id,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    status: res.status,
    requestHeaders: { ...(sent.headers ?? {}) },
    rawRequestBody: req.body ?? null,
    responseHeaders: traceHeaders,
    rawResponseBody: traceBody,
    actor: actorPersona,
    actorTenant: pRec?.tenantRef ?? null,
    actorPrivilege: pRec?.privilege ?? null,
    sessionRole: req.arm ?? 'probe',
    durationMs: res.durationMs,
    startedAt: clock.startedAt,
    endedAt: clock.endedAt,
  })
  e.liveRoleDenialLedger?.recordExchange({
    exchangeId: saved.id,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    status: res.status,
    credKey: actorPersona,
    tenant: pRec?.tenantRef ?? null,
    requestHeaders: sent.headers ?? {},
    requestBody: req.body ?? null,
    responseHeaders: traceHeaders,
    responseBody: traceBody,
  })
  if (res.status >= 200 && res.status < 400) {
    const ownerPersona = res.personaHandle ?? req.principalId ?? 'anon',
      ownerRec = e.grant.personas?.get(ownerPersona)
    ingestV9RedirectIds(e, res, ownerPersona, saved.id)
    e.personaLedger?.ingestLiveResponse({
      origin: res.origin,
      method: res.method,
      path: res.pathAndQuery,
      status: res.status,
      ownerPersona,
      ...(respJson !== undefined ? { responseJson: respJson } : { bodyText: res.body }),
      secrets,
    })
    e.wireCatalog?.record({
      origin: res.origin,
      method: res.method,
      path: res.pathAndQuery,
      requestHeaders: sent.headers ?? {},
      ...(req.body !== undefined ? { requestBody: req.body } : {}),
      responseStatus: res.status,
      responseHeaders: res.respHeaders,
      responseBody: res.body,
      personaLabel: ownerPersona,
      hostExchangeId: saved.id,
      secrets,
    })
    registerBaselineIdsFromExchange(e.hostMintLedger, {
      exchangeId: saved.id,
      seq: e.recordedExchanges.length,
      method: res.method,
      status: res.status,
      pathAndQuery: res.pathAndQuery,
      requestHeaders: sent.headers,
      requestBody: req.body,
      responseJson: respJson,
      actorPersona: ownerPersona,
      actorTenant:
        ownerRec?.tenantRef ?? (ownerRec ? classifyPersonaMetadata(ownerRec).tenants[0] : null),
      ownScope: () =>
        e.grant.personas
          ? ownScopeOfRecorded(e.grant.personas, e.recordedExchanges)(ownerPersona)
          : undefined,
    })
  }
  return attachRawCapture(
    {
      status: res.status,
      exchangeId: saved.id,
      headers: res.respHeaders,
      bodyText: stripNamedSecrets(res.body, secrets),
      durationMs: res.durationMs,
      stateMutated:
        MUTATION_METHODS.has(res.method.toUpperCase()) && res.status >= 200 && res.status < 300,
    },
    raw,
  )
}

/** Emit `broker.cross_tenant_self_grant_blocked` (secret-free) for a host-refused self-grant, then rethrow. */
function buildGuarded<T>(e: V9EgressCtx, build: () => T): T {
  try {
    return build()
  } catch (err) {
    if (err instanceof CrossTenantSelfGrantBlocked) {
      try {
        e.host.storage.event(e.run.id, CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT, err.code, {
          assignmentId: e.assignmentId,
          ...err.telemetry(),
        })
      } catch {
        /* storage closed: the refusal itself still propagates */
      }
    }
    throw err
  }
}

export const createV9BrokerTransport =
  (e: V9EgressCtx): ((req: V9EngineHttpRequest) => Promise<EngineHttpResponse>) =>
  async (req: V9EngineHttpRequest): Promise<EngineHttpResponse> => {
    assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
    let raw: RawResponseCapture | null = null
    const { brokerReq, usePersona } = buildGuarded(e, () =>
      toBrokerRequest(
        e,
        req,
        r => {
          raw = r
        },
        e.breaker.requestTimeoutMs,
      ),
    )
    const sentAtMs = Date.now()
    const res = await viaHostBreaker(e, req.origin, () =>
      e.host.broker.executeHttp(brokerReq, e.grant, e.host.signal),
    )
    return recordV9Exchange(e, req, usePersona, brokerReq, res, raw, sentAtMs)
  }

export const createV9BrokerRaceTransport =
  (e: V9EgressCtx): Option7RaceTransport =>
  async req => {
    assertRunLimit(e.host, e.run.id, e.metrics, e.deadlineMs)
    const fresh = e.host.storage.run(e.run.id)
    unwrapOrThrow(
      evaluateRequestBudget({
        label: 'race_burst',
        count: req.count,
        spentRequests: fresh.spentRequests,
        budgetRequests: fresh.budgetRequests,
      }),
      rejection => new BrokerDenied(rejection.message),
    )
    const raws: Array<RawResponseCapture | null> = Array.from({ length: req.count }, () => null)
    const built = buildGuarded(e, () =>
      raws.map((_, i) =>
        toBrokerRequest(
          e,
          req,
          r => {
            raws[i] = r
          },
          req.timeoutMs ?? e.breaker.requestTimeoutMs,
        ),
      ),
    )
    const sentAtMs = Date.now()
    const { results } = await viaHostBreaker(e, req.origin, () =>
      e.host.broker.executeRaceBurst(
        built.map(b => b.brokerReq),
        e.grant,
        e.host.signal,
      ),
    )
    return results.map((res, i) =>
      recordV9Exchange(
        e,
        req,
        built[i]?.usePersona ?? false,
        built[i]?.brokerReq ?? { headers: {}, pathAndQuery: res.pathAndQuery },
        res,
        raws[i] ?? null,
        sentAtMs,
      ),
    )
  }
