import { createHash } from 'node:crypto'
import { rankPersonasLowestPrivFirst } from '../../persona-privilege.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../../boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import { isLogoutPath } from '../../boundary/transport/session-destructive-path.ts'
import type { EndpointRow, Store } from '../../store.ts'
import { ALLOWED_RECORDED_METHODS, stripPathExtras } from './phase0-sibling-verbs-routes.ts'
import type {
  DiscoveredSiblingVerbEndpoint,
  ProbeSiblingVerbParams,
  ProbeSiblingVerbResult,
  SiblingVerbCandidate,
  SiblingVerbOriginState,
} from './phase0-sibling-verbs-types.ts'

const DISCOVERY_STATUSES = new Set([200, 204, 400, 401, 403, 405, 422])

export interface ProbeRuntimeContext {
  params: ProbeSiblingVerbParams
  result: ProbeSiblingVerbResult
  defaultBudget: number
  maxTotalRequests: number
  timeoutMs: number
  remainingByOrigin: Map<string, number>
  haltedOrigins: Set<string>
  producersByOrigin: Map<string, Map<string, EndpointRow>>
}

export function selectLowPrivilegePersona(
  personas: readonly string[] | undefined,
  grant: Grant,
  origin: string,
  preferredPersona?: string,
): string | undefined {
  if ((grant.tier ?? 0) < 2) return undefined
  const grantOrder = new Map<string, number>()
  for (const key of grant.personas?.keys() ?? []) grantOrder.set(key, grantOrder.size)
  const candidates = [
    ...new Set([...(preferredPersona ? [preferredPersona] : []), ...(personas ?? [])]),
  ].filter(handle => Boolean(grant.personas?.get(handle)?.originAllowlist.includes(origin)))
  // Structured persona fields feed the authoritative classifier; configured (grant) order breaks rank ties.
  const eligible = rankPersonasLowestPrivFirst(candidates, handle => {
    const entry = grant.personas?.get(handle)
    return {
      handle,
      roleLabel: entry?.roleLabel,
      privilege: entry?.privilege,
      tenantRef: entry?.tenantRef,
      configIndex: grantOrder.get(handle) ?? grantOrder.size + candidates.indexOf(handle),
    }
  }).filter(entry => !entry.cls.elevated && !entry.cls.revokedStale)
  const preferred = eligible.find(entry => entry.item === preferredPersona)
  // The preferred persona wins unless an eligible persona has a strictly lower privilege rank.
  if (preferred && !eligible.some(entry => entry.cls.rank < preferred.cls.rank))
    return preferred.item
  return eligible[0]?.item
}

function parseAllowHeaderMethods(respHeaders: Record<string, string> | undefined | null): string[] {
  if (!respHeaders) return []
  let raw = ''
  for (const [k, v] of Object.entries(respHeaders)) {
    if (k.toLowerCase() === 'allow') {
      raw = v
      break
    }
  }
  if (!raw) return []
  const out: string[] = []
  for (const token of raw.split(',')) {
    const m = token.trim().toUpperCase()
    if (ALLOWED_RECORDED_METHODS.has(m) && !out.includes(m)) {
      out.push(m)
      if (out.length >= 6) break
    }
  }
  return out
}

function scoreSiblingVerbRisk(method: string, pathTemplate: string): number {
  let score = 58
  if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE')
    score += 14
  if (/\/:(?:[a-zA-Z0-9_]+)/.test(pathTemplate)) score += 8
  return Math.min(100, score)
}

export function lookupOriginState(
  originStates: ProbeSiblingVerbParams['originStates'],
  origin: string,
): SiblingVerbOriginState | undefined {
  if (!originStates) return undefined
  if (originStates instanceof Map) return originStates.get(origin)
  return (originStates as Readonly<Record<string, SiblingVerbOriginState>>)[origin]
}

export function listAllEndpointsForOrigin(
  storage: Store,
  runId: string,
  origin: string,
): EndpointRow[] {
  const rows: EndpointRow[] = []
  const pageSize = 500
  for (let offset = 0; offset < 50_000; offset += pageSize) {
    const page = storage.listEndpoints(runId, { origin, limit: pageSize, offset })
    for (const row of page) rows.push(row)
    if (page.length < pageSize) break
  }
  return rows
}

export function extractPathFromProbedKey(key: string): string | null {
  const firstSpace = key.indexOf(' ')
  if (firstSpace < 0) return null
  const secondSpace = key.indexOf(' ', firstSpace + 1)
  if (secondSpace < 0) return null
  const raw = key.slice(secondSpace + 1).trim()
  return raw.startsWith('/') ? raw : null
}

export function getOriginRemaining(ctx: ProbeRuntimeContext, origin: string): number {
  const cached = ctx.remainingByOrigin.get(origin)
  if (cached !== undefined) return cached
  const state = lookupOriginState(ctx.params.originStates, origin)
  if (state?.halted) ctx.haltedOrigins.add(origin)
  const remaining = state ? Math.max(0, state.perOriginCap - state.requestsUsed) : ctx.defaultBudget
  ctx.remainingByOrigin.set(origin, remaining)
  return remaining
}

function getProducerForCollection(
  ctx: ProbeRuntimeContext,
  origin: string,
  familyPath: string,
): EndpointRow | undefined {
  let map = ctx.producersByOrigin.get(origin)
  if (!map) {
    map = new Map<string, EndpointRow>()
    for (const ep of listAllEndpointsForOrigin(ctx.params.storage, ctx.params.runId, origin)) {
      const clean = stripPathExtras(ep.pathTemplate)
      if (/[:{}[\]]/.test(clean)) continue
      const existing = map.get(clean)
      if (!existing || (existing.method !== 'POST' && ep.method === 'POST')) {
        map.set(clean, ep)
      }
    }
    ctx.producersByOrigin.set(origin, map)
  }
  return map.get(familyPath)
}

async function sendReadOnlyProbe(
  ctx: ProbeRuntimeContext,
  origin: string,
  method: 'OPTIONS' | 'GET',
  pathAndQuery: string,
  persona: string | undefined,
): Promise<{
  exchange: BrokerExchangeResult | null
  fatal: 'none' | 'circuit' | 'denied' | 'aborted'
}> {
  // Persona session guard: an authenticated logout probe would revoke the discovery persona for the whole scan.
  if (persona && isLogoutPath(pathAndQuery)) return { exchange: null, fatal: 'none' }
  const remaining = getOriginRemaining(ctx, origin)
  if (remaining <= 0 || ctx.result.requestsSent >= ctx.maxTotalRequests) {
    return { exchange: null, fatal: 'none' }
  }
  ctx.remainingByOrigin.set(origin, remaining - 1)
  ctx.result.requestsSent += 1
  try {
    const ex = await ctx.params.broker.executeHttp(
      {
        origin,
        method,
        pathAndQuery,
        ...(persona ? { persona } : {}),
        followRedirects: false,
        timeoutMs: ctx.timeoutMs,
        runId: ctx.params.runId,
        assignmentId: ctx.params.assignmentId,
      },
      ctx.params.grant,
      ctx.params.signal,
    )
    ctx.params.onExchange?.(ex)
    return { exchange: ex, fatal: 'none' }
  } catch (err) {
    if (err instanceof BrokerCircuitOpen) {
      ctx.haltedOrigins.add(origin)
      return { exchange: null, fatal: 'circuit' }
    }
    if (err instanceof BrokerDenied) return { exchange: null, fatal: 'denied' }
    if (ctx.params.signal.aborted) return { exchange: null, fatal: 'aborted' }
    return { exchange: null, fatal: 'none' }
  }
}

function registerSiblingVerbMethods(
  ctx: ProbeRuntimeContext,
  candidate: SiblingVerbCandidate,
  methods: readonly string[],
  status: number,
  discoveredVia: DiscoveredSiblingVerbEndpoint['discoveredVia'],
  persona: string | undefined,
): void {
  const { storage, runId, scopeRevision } = ctx.params
  const familyPath = `${candidate.prefix}/${candidate.resource}`
  const producer = getProducerForCollection(ctx, candidate.origin, familyPath)

  for (const method of methods) {
    const upper = method.toUpperCase()
    if (!ALLOWED_RECORDED_METHODS.has(upper)) continue
    const ep = storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin: candidate.origin,
      method: upper,
      pathTemplate: candidate.templatePath,
      source: 'surface_probe',
      authRequirement: persona ? `persona:${persona}` : null,
      riskScore: scoreSiblingVerbRisk(upper, candidate.templatePath),
    })
    storage.upsertEndpointParam({
      runId,
      endpointId: ep.id,
      name: 'id',
      location: 'path',
      isObjectId: true,
      isCsrf: false,
      source: 'phase0_sibling_verb',
    })
    ctx.result.endpointsDiscovered += 1
    ctx.result.paramsDiscovered += 1
    ctx.result.discovered.push({
      origin: candidate.origin,
      method: upper,
      pathTemplate: candidate.templatePath,
      concretePath: candidate.concretePath,
      status,
      discoveredVia,
      endpointId: ep.id,
    })
    if (producer && producer.id !== ep.id) {
      const sampleHash = `sha256:${createHash('sha256').update(`${candidate.origin}:${familyPath}:id:${candidate.verb}`).digest('hex').slice(0, 16)}`
      storage.recordApiDependency({
        runId,
        producerEndpointId: producer.id,
        consumerEndpointId: ep.id,
        resourceKey: 'id',
        sampleResourceIdHash: sampleHash,
        personaHandle: persona ?? null,
      })
    }
  }
}

export async function probeSingleCandidate(
  ctx: ProbeRuntimeContext,
  candidate: SiblingVerbCandidate,
  normOrigin: string,
  originState: SiblingVerbOriginState | undefined,
  persona: string | undefined,
): Promise<'continue' | 'break'> {
  const optRes = await sendReadOnlyProbe(
    ctx,
    normOrigin,
    'OPTIONS',
    candidate.concretePath,
    persona,
  )
  if (optRes.fatal === 'aborted') return 'break'
  if (optRes.fatal === 'denied') {
    ctx.result.skippedOutOfScope += 1
    return 'continue'
  }
  if (optRes.fatal === 'circuit' || !optRes.exchange) return 'continue'

  ctx.result.candidatesProbed += 1
  const optEx = optRes.exchange
  const optAllow = parseAllowHeaderMethods(optEx.respHeaders)
  const optSoft404 =
    optEx.status >= 200 &&
    optEx.status < 300 &&
    optEx.body.length > 0 &&
    Boolean(originState?.isSoftNotFound?.(optEx))

  if (
    optAllow.length > 0 &&
    optEx.status !== 404 &&
    optEx.status !== 410 &&
    optEx.status < 500 &&
    !optSoft404
  ) {
    registerSiblingVerbMethods(ctx, candidate, optAllow, optEx.status, 'options_allow', persona)
    return 'continue'
  }
  if (
    optEx.status === 400 ||
    optEx.status === 401 ||
    optEx.status === 403 ||
    optEx.status === 422
  ) {
    registerSiblingVerbMethods(ctx, candidate, ['GET'], optEx.status, 'options_status', persona)
    return 'continue'
  }
  const shouldFallbackGet =
    optEx.status === 404 ||
    optEx.status === 405 ||
    optEx.status === 501 ||
    optEx.status === 200 ||
    optEx.status === 204
  if (!shouldFallbackGet) return 'continue'
  if (
    getOriginRemaining(ctx, normOrigin) <= 0 ||
    ctx.result.requestsSent >= ctx.maxTotalRequests ||
    ctx.params.signal.aborted
  ) {
    return 'continue'
  }

  const getRes = await sendReadOnlyProbe(ctx, normOrigin, 'GET', candidate.concretePath, persona)
  if (getRes.fatal === 'aborted') return 'break'
  if (getRes.fatal === 'denied') {
    ctx.result.skippedOutOfScope += 1
    return 'continue'
  }
  if (getRes.fatal === 'circuit' || !getRes.exchange) return 'continue'

  const getEx = getRes.exchange
  if (originState?.isSoftNotFound?.(getEx)) {
    ctx.result.soft404Rejected += 1
    return 'continue'
  }
  if (!DISCOVERY_STATUSES.has(getEx.status)) return 'continue'

  const getAllow = parseAllowHeaderMethods(getEx.respHeaders)
  if (getEx.status === 405) {
    if (getAllow.length > 0) {
      registerSiblingVerbMethods(ctx, candidate, getAllow, getEx.status, 'get_allow', persona)
    } else {
      const writeMethods = candidate.observedMethods.filter(
        m => m !== 'GET' && ALLOWED_RECORDED_METHODS.has(m),
      )
      registerSiblingVerbMethods(
        ctx,
        candidate,
        writeMethods.length > 0 ? writeMethods : ['POST'],
        getEx.status,
        'get_405_inferred',
        persona,
      )
    }
    return 'continue'
  }
  if (getAllow.length > 0) {
    registerSiblingVerbMethods(
      ctx,
      candidate,
      [...new Set(['GET', ...getAllow])],
      getEx.status,
      'get_allow',
      persona,
    )
  } else {
    registerSiblingVerbMethods(ctx, candidate, ['GET'], getEx.status, 'get_status', persona)
  }
  return 'continue'
}
