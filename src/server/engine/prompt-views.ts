/**
 * Prompt Views — strictly ONE-WAY pure rendering functions (TypedIR -> string / prompt lanes).
 *
 * Zero regexes, zero reverse-parsing: these views render typed records into deterministic investigator prompt
 * text and never interpret prose back into structure. All copy is framed in defensive QA / verification
 * terminology. Bounded views route through the shared priority-ranked `allocatePromptBudget` (whole lines only,
 * every trimmed or omitted lane counted in the text), never a private "render until the counter runs out" loop.
 */
import { liveWireContractLanes, type LiveWireAnomaly } from './app-knowledge-briefing.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { personaAllowsOrigin } from './broker-policy.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { PersonaObjectEntry, PersonaObjectLedger } from './persona-object-ledger.ts'
import { allocatePromptBudget, promptLineChars, type PromptLane } from './prompt-budget.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { ExploreProtocolFrame } from '../verify/rpc/explore-rpc-protocol.ts'
import type { WireExemplar, WireTemplateCatalog } from './wire-template-catalog.ts'

export interface PersonaWorldStateInput {
  readonly personaLedger?:
    | (Pick<PersonaObjectLedger, 'list' | 'size'> & Partial<Pick<PersonaObjectLedger, 'listTenantHeaders'>>)
    | null
  readonly wireCatalog?: Pick<WireTemplateCatalog, 'topTemplates' | 'size'> | null
  /** High-signal captured anomalies (captured-wire store rows) rendered with their `captureId` + host exchange ids. */
  readonly capturedAnomalies?: readonly LiveWireAnomaly[]
  /** Plane-1 captured tRPC frames (`RunGraph.capturedWireVault`): Live Wire Contract transformer fallback. */
  readonly capturedTrpcFrames?: readonly ExploreProtocolFrame[]
  readonly allowedOrigins?: readonly string[]
  readonly maxChars?: number
}

export interface WritePersonaRetryHintInput {
  readonly method: string
  readonly pathTemplate: string
  readonly status: number
  readonly principalId: string
  readonly principals: readonly GridPrincipal[]
  readonly allowedPrincipalIds: readonly string[]
  readonly origin?: string
}

export interface ServiceOriginCorrelationInput {
  readonly allowedOrigins: readonly string[]
  readonly liveRoutes: readonly GridRoute[]
  readonly authXRay?: AuthXRayReport | null
}

/** Persona World State page (chars) when the caller passes none. */
const DEFAULT_WORLD_STATE_BUDGET = 2400 // kovo-cap: render:lane=persona_world_state
const GENERIC_PATH_SEGMENTS: ReadonlySet<string> = new Set(['api', 'v1', 'v2', 'v3', 'v4', 'v5', 'rest', 'svc', 'service', 'services', ':id'])
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READONLY_ROLE_TOKENS: ReadonlySet<string> = new Set([
  'viewer', 'readonly', 'guest', 'observer', 'outsider', 'unauthenticated', 'public', 'anonymous', 'anon', 'limited',
])

function isAnonId(id: string): boolean {
  const lower = id.trim().toLowerCase()
  return lower === 'anon' || lower === 'anonymous'
}

function isReadOnlyPrincipal(principal: GridPrincipal | undefined, principalId?: string): boolean {
  if (principal?.multiTenant) return false
  const id = principal?.id ?? principalId ?? ''
  if (isAnonId(id) || principal?.privilegeTier === 'anon') return true
  const roleTokens = splitIdentifierTokens(principal?.role ?? '')
  const idTokens = splitIdentifierTokens(id)
  return roleTokens.some(t => READONLY_ROLE_TOKENS.has(t)) || idTokens.some(t => READONLY_ROLE_TOKENS.has(t))
}

function isWriteCapablePrincipal(principal: GridPrincipal): boolean {
  if (principal.authState === 'revoked' || principal.privilegeTier === 'anon' || isAnonId(principal.id)) return false
  return principal.multiTenant || !isReadOnlyPrincipal(principal)
}

/** Crisp escalation hint when anon gets 401 or a read-only/viewer persona gets 403 on a mutating HTTP method. */
export function renderWritePersonaRetryHint(input: WritePersonaRetryHintInput): string | undefined {
  const method = input.method.trim().toUpperCase()
  if (!MUTATING_METHODS.has(method)) return undefined
  const acting = input.principals.find(p => p.id === input.principalId)
  const anonDenied = input.status === 401 && (isAnonId(input.principalId) || acting?.privilegeTier === 'anon')
  const viewerDenied = input.status === 403 && isReadOnlyPrincipal(acting, input.principalId)
  if (!anonDenied && !viewerDenied) return undefined
  const allowSet = input.allowedPrincipalIds.length > 0 ? new Set(input.allowedPrincipalIds) : null
  const writeCandidates = input.principals
    .filter(p => p.id !== input.principalId && (!allowSet || allowSet.has(p.id)) && isWriteCapablePrincipal(p) && (!input.origin || personaAllowsOrigin(p.originAllowlist, input.origin)))
    .map(p => p.id)
  if (writeCandidates.length === 0) return undefined
  return `HTTP ${input.status} on ${method} ${input.pathTemplate} as '${input.principalId}'. Retry this mutation with a write-capable allowed persona: ${writeCandidates.join(', ')}.`
}

function isHttpOrigin(origin: string): boolean {
  const lower = origin.trim().toLowerCase()
  return lower.startsWith('http://') || lower.startsWith('https://')
}

function splitIdentifierTokens(raw: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of raw.toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) cur += ch
    else if (cur.length > 0) { out.push(cur); cur = '' }
  }
  if (cur.length > 0) out.push(cur)
  return out.filter(t => t.length >= 2 && t !== 'service' && t !== 'svc' && t !== 'src' && t !== 'app' && t !== 'local' && t !== 'localhost')
}

function significantPathSegments(pathTemplate: string): string[] {
  const segs = normalizePathTemplate(pathTemplate).split('/').filter(Boolean)
  return segs.filter(s => !GENERIC_PATH_SEGMENTS.has(s.toLowerCase()) && !s.startsWith(':')).slice(0, 2)
}

/**
 * Correlate Auth X-Ray source service folders (`service:<name>`) with approved live origins using
 * discovered endpoint path overlap and hostname tokens; falls back to all approved live origins
 * when no discovered routes match yet so every live origin (including IDP) remains discoverable.
 */
export function correlateServiceOrigins(input: ServiceOriginCorrelationInput): Record<string, readonly string[]> {
  const liveOrigins = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(isHttpOrigin))]
  const report = input.authXRay
  if (!report || liveOrigins.length === 0) return {}

  const liveByOrigin = new Map<string, { methodPaths: Set<string>; paths: Set<string>; segs: Set<string>; hostTokens: Set<string> }>()
  for (const origin of liveOrigins) {
    let host = ''
    try { host = new URL(origin).hostname } catch { host = origin }
    liveByOrigin.set(origin, { methodPaths: new Set(), paths: new Set(), segs: new Set(), hostTokens: new Set(splitIdentifierTokens(host)) })
  }
  for (const route of input.liveRoutes) {
    const origin = route.origin.trim().toLowerCase()
    const bucket = liveByOrigin.get(origin)
    if (!bucket) continue
    const normPath = normalizePathTemplate(route.pathTemplate)
    if (normPath === '/') continue
    bucket.methodPaths.add(`${route.method.toUpperCase()} ${normPath}`)
    bucket.paths.add(normPath)
    for (const seg of significantPathSegments(normPath)) bucket.segs.add(seg.toLowerCase())
  }

  const routesBySvc = new Map<string, typeof report.routes>()
  for (const route of report.routes) {
    const key = `service:${route.service.toLowerCase()}`
    const arr = routesBySvc.get(key)
    if (arr) arr.push(route)
    else routesBySvc.set(key, [route])
  }

  const out: Record<string, readonly string[]> = {}
  for (const [svcKey, svcRoutes] of [...routesBySvc.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const svcTokens = splitIdentifierTokens(svcKey.slice('service:'.length))
    const scores: Array<{ origin: string; score: number }> = []
    for (const origin of liveOrigins) {
      const bucket = liveByOrigin.get(origin)!
      let score = 0
      for (const tok of svcTokens) if (bucket.hostTokens.has(tok)) score += 3
      for (const route of svcRoutes) {
        const normPath = normalizePathTemplate(route.path)
        const method = route.method === 'ALL' ? 'GET' : route.method.toUpperCase()
        if (bucket.methodPaths.has(`${method} ${normPath}`)) score += 10
        else if (bucket.paths.has(normPath)) score += 4
        else {
          for (const seg of significantPathSegments(normPath)) {
            if (bucket.segs.has(seg.toLowerCase())) { score += 2; break }
          }
        }
      }
      scores.push({ origin, score })
    }
    scores.sort((a, b) => b.score - a.score || a.origin.localeCompare(b.origin))
    const best = scores[0]?.score ?? 0
    if (best >= 4) {
      out[svcKey] = scores.filter(s => s.score === best).map(s => s.origin)
    } else if (best > 0) {
      out[svcKey] = scores.map(s => s.origin)
    } else {
      out[svcKey] = [...liveOrigins]
    }
  }
  return out
}

function clampBudget(requested: number | undefined, fallback: number): number {
  return typeof requested === 'number' && Number.isFinite(requested) ? Math.max(120, Math.floor(requested)) : fallback
}

/**
 * C5-P1 single definition of live arm-only personas: every ACTIVE principal the scope policy withholds from
 * `allowedPrincipalIds` (the live seam's home-victim high-privilege personas). They are admitted ONLY on non-probe
 * arms (`http_send` `arm: "setup" | "control"`, `run_experiment` victim_setup / privileged_control / readback arms).
 */
export function armOnlyPrincipalIdsOf(principals: readonly GridPrincipal[], allowedPrincipalIds: readonly string[] | undefined): string[] {
  if (!allowedPrincipalIds || allowedPrincipalIds.length === 0) return []
  const allowSet = new Set(allowedPrincipalIds)
  return principals.filter(p => p.authState === 'active' && p.privilegeTier !== 'anon' && !allowSet.has(p.id)).map(p => p.id)
}

function formatWireExemplarSummary(ex: WireExemplar): string {
  const hdrs: string[] = []
  if (ex.protocolHeaders.nextAction) hdrs.push(`Next-Action:${ex.protocolHeaders.nextAction}`)
  if (ex.protocolHeaders.xTrpcSource) hdrs.push(`x-trpc-source:${ex.protocolHeaders.xTrpcSource}`)
  if (ex.protocolHeaders.apolloRequirePreflight) hdrs.push(`apollo-require-preflight:${ex.protocolHeaders.apolloRequirePreflight}`)
  if (ex.protocolHeaders.contentType) hdrs.push(`ct:${ex.protocolHeaders.contentType}`)
  if (ex.protocolHeaders.hasCsrfToken) hdrs.push(`csrf:${ex.protocolHeaders.csrfHeaderName ?? 'present'}`)
  const body = ex.redactedBodySkeleton
  let bodyPart = ''
  if (body) {
    if (body.kind === 'graphql') {
      const vars = body.variablesShape ? ` vars=${JSON.stringify(body.variablesShape).slice(0, 100)}` : ''
      bodyPart = ` body=graphql(${body.graphqlOperationName ?? 'op'}${vars})`
    } else if (body.kind === 'form') {
      // kovo-cap: render:lane=wire_templates (one-line exemplar excerpt)
      bodyPart = ` body=form[${(body.formFields ?? []).slice(0, 8).join(',')}]`
    } else if (body.jsonShape !== undefined) {
      bodyPart = ` body=${body.kind}:${JSON.stringify(body.jsonShape).slice(0, 120)}`
    } else if (body.preview) {
      // kovo-cap: render:lane=wire_templates (one-line exemplar excerpt)
      bodyPart = ` body=${body.kind}:${body.preview.slice(0, 80)}`
    }
  }
  // kovo-cap: render:lane=wire_templates (one-line exemplar excerpt)
  const idsPart = ex.extractedEntityIds.length > 0
    ? ` ids=[${ex.extractedEntityIds.slice(0, 4).map(id => `${id.fieldName}=${id.resourceId}`).join(', ')}]`
    : ''
  return `- ${ex.method} ${ex.origin}${ex.path} [status=${ex.responseStatus}; persona=${ex.personaLabel}${hdrs.length > 0 ? `; headers=${hdrs.join(',')}` : ''}]${bodyPart}${idsPart}`
}

const objectRef = (e: PersonaObjectEntry): string => `${e.fieldName}=${e.resourceId} (${e.entityKind})`

/**
 * One-way Persona World State block (non-secret entity IDs grouped by persona/tenant/role + the Live Wire Contract &
 * Captured Anomalies lanes + every working wire template, richest first), fitted to its page by
 * `allocatePromptBudget`: every persona group lists all of its IDs, and lanes or items past the page are counted in an
 * explicit notice.
 */
export function renderPersonaWorldState(input: PersonaWorldStateInput): string {
  const entries: readonly PersonaObjectEntry[] = input.personaLedger && input.personaLedger.size > 0 ? input.personaLedger.list() : []
  const templates: readonly WireExemplar[] = input.wireCatalog && input.wireCatalog.size > 0
    ? input.wireCatalog.topTemplates(input.wireCatalog.size, input.allowedOrigins)
    : []
  const tenantHeaders = input.personaLedger?.listTenantHeaders?.() ?? []
  const anomalies = input.capturedAnomalies ?? []
  const capturedTrpcFrames = input.capturedTrpcFrames ?? []
  const noWire = templates.length === 0 && tenantHeaders.length === 0 && anomalies.length === 0 && capturedTrpcFrames.length === 0
  if (entries.length === 0 && noWire) return ''
  const grouped = new Map<string, { ownerPersona: string; tenant: string; role: string; items: PersonaObjectEntry[] }>()
  for (const entry of entries) {
    const key = `${entry.ownerPersona.toLowerCase()}|${entry.tenant}|${entry.role}`
    const bucket = grouped.get(key)
    if (bucket) bucket.items.push(entry)
    else grouped.set(key, { ownerPersona: entry.ownerPersona, tenant: entry.tenant, role: entry.role, items: [entry] })
  }
  const groups = [...grouped.values()]
    .sort((a, b) => a.tenant.localeCompare(b.tenant) || a.role.localeCompare(b.role) || a.ownerPersona.localeCompare(b.ownerPersona))
  const lanes: PromptLane[] = [
    { id: 'system', items: ['## Persona World State (non-secret IDs & working wire templates)'] },
    {
      id: 'persona_objects', priority: 1,
      header: 'Known non-secret object IDs by persona (use for cross-org and intra-tenant role/secondary-FK differential checks):',
      items: groups.map(g => `- ${g.ownerPersona} [tenant=${g.tenant} role=${g.role}]: ${g.items.map(objectRef).join(', ')}`),
    },
    ...liveWireContractLanes({
      wireTemplates: templates, tenantHeaders, anomalies, capturedTrpcFrames, formatTemplate: formatWireExemplarSummary,
    }),
  ]
  const budget = clampBudget(input.maxChars, DEFAULT_WORLD_STATE_BUDGET)
  return allocatePromptBudget(budget, lanes, { surface: 'persona_world_state', cost: promptLineChars }).text
}
