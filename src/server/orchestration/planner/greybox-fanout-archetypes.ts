/**
 * Grey-box capability fan-out + generic route-archetype verification hypotheses.
 *
 * 1. Dual-terminal capability fan-out: when a session / scoped-token capability is recorded in the
 *    CapabilityLedger, plan verification of its authorization boundary on BOTH privileged
 *    state-mutation terminals and read/export terminals (preferring domain API origins over IdP/auth
 *    origins, OpenAPI-backed or live routes only, one step per route run-wide), interleaved so a
 *    bounded slot budget never collapses onto a single terminal family.
 * 2. Route-shape archetype hypotheses: SSE/event-stream, OAuth/OIDC/SSO redirect, numeric/ledger
 *    state-transition, and search/facet routes are recognized purely from generic HTTP methods,
 *    media types, parameter names, and standard path vocabulary (zero app-specific hardcoding) and
 *    turned into bounded defensive verification hypotheses.
 *
 * Every rendered route carries its full origin and discovered auth scheme. Strictly LLM-gated
 * grey-box; idempotent via hypothesis tags.
 */
import { canonicalOrigin, formatBoundRoute } from '../../boundary/transport/route-binding.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { extractDeclaredOperations, type WorldGraphDeclaredOperation } from '../../discovery/graph/world-graph.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { STATE_MUTATION_TERMINAL_ELEVATION_GUIDANCE } from '../../runtime/agent/agent-prompts.ts'
import type { ChainStep, Run, Store } from '../../store.ts'

export type GreyBoxTerminalFamily = 'mutation' | 'read_export'
export type GreyBoxRouteArchetype = 'event_stream' | 'auth_redirect' | 'state_transition' | 'search_facet'

export interface GreyBoxFanoutProposal {
  tag: string
  title: string
  hypothesis: string
  category: string
  priority: number
  origins: string[]
  skills: string[]
  terminalFamily?: GreyBoxTerminalFamily | 'dual'
  archetype?: GreyBoxRouteArchetype
}

/**
 * Declared operation enriched with optional route provenance. Bare `WorldGraphDeclaredOperation`
 * inputs (no provenance supplied) stay eligible; enriched inputs must be OpenAPI-backed or have a
 * recorded live (non-404) response before they seed fan-out / archetype verification steps.
 */
export interface FanoutDeclaredOperation extends WorldGraphDeclaredOperation {
  specBacked?: boolean
  /** Endpoint discovery source (`openapi` / `graphql` / `spa_crawl` / `js_ast` / `repo_ast` / `surface_probe`). */
  discoverySource?: string
  /** HTTP statuses recorded for this (origin, method, pathTemplate). */
  observedStatuses?: readonly number[]
}

export interface FanoutCapabilityInput {
  capId: string
  kind: string
  serviceOrigin: string
  provenance?: string
  actorPersona?: string
  temporalState?: string
}

export interface FanoutPersonaInput {
  handle: string
  roleLabel?: string | null
  tenantRef?: string | null
  privilege?: string | null
  configIndex?: number
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READS = new Set(['GET', 'HEAD'])
/** Auth / session / discovery / health infrastructure: never a capability fan-out terminal. */
const AUTH_INFRA_PATH_RE = /\/(?:auth|token|tokens|oauth2?|oidc|login|logout|sign[-_]?(?:in|out|up)|register|sessions?|refresh|authorize|authorization|callback|sso|mfa|2fa|password|healthz?|readyz?|livez?|\.well-known|jwks)(?:\/|$)/i
const PRIVILEGED_MUTATION_RE = /\/(?:billing|payouts?|payments?|users?|members?|roles?|permissions?|deploy(?:ments?)?|releases?|settings?|config(?:uration)?|keys?|credentials?|webhooks?|approv(?:e|als?)|admin|plans?|subscriptions?|policies?|secrets?|orders?|transfers?|automations?|workflows?|runners?)(?:\/|$)/i
const READ_EXPORT_RE = /\/(?:data|exports?|reports?|secrets?|invoices?|profiles?|audits?|audit[-_]?logs?|downloads?|archives?|records?|statements?|backups?|snapshots?|vaults?|documents?|docs?|files?|contents?|artifacts?)(?:\/|$)/i
const EVENT_STREAM_PATH_RE = /\/(?:events?|streams?|sse|subscribe|subscriptions?\/stream|notifications\/stream)(?:\/|$)/i
const AUTH_REDIRECT_PATH_RE = /\/(?:authorize|authorization|oauth2?|oidc|openid|sso|login|signin|sign[-_]in|callback)(?:\/|$)/i
const REDIRECT_PARAM_RE = /^(?:next|redirect(?:_?uri|_?url|_?to)?|return(?:_?to|_?url)?|continue|callback(?:_?url)?|dest(?:ination)?|target(?:_?url)?)$/i
const STATE_TRANSITION_RE = /(?:balances?|transfers?|credits?|quotas?|orders?|refunds?|redeem|redemptions?|payouts?|vouchers?|coupons?|limits?|wallets?|ledgers?|points|amount|quantity|qty)/i
const STATE_TRANSITION_PATH_RE = /\/(?:billing|invoices?|subscriptions?|automations?|deploy(?:ments?)?|approv(?:e|als?)|workflows?|releases?|transitions?|state|status|withdraw(?:als?)?)(?:\/|$)/i
const STATE_TRANSITION_KEY_RE = /^(?:status|state|stage|phase)$/i
const AUTH_FLOW_PATH_RE = /\/(?:login|logout|sign[-_]?(?:in|out|up)|register|oauth2?|oidc|token|sessions?|authorize|authorization|callback|sso|password|mfa|2fa|invites?)(?:\/|$)/i
const SEARCH_PATH_RE = /\/(?:search|query|facets?|autocomplete|suggest(?:ions)?|filters?)(?:\/|$)/i
const SEARCH_PARAM_RE = /^(?:q|query|search|term|keyword|facets?|filters?)$/i
const MAX_ARCHETYPE_TARGETS = 3

const opAuth = (op: WorldGraphDeclaredOperation) => op.authScheme ?? op.authRequirement
const boundOp = (op: WorldGraphDeclaredOperation) =>
  formatBoundRoute({ origin: op.origin, method: op.method, pathTemplate: op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate, authScheme: opAuth(op) })

/** Terminal family of a declared operation (`null` for auth infrastructure or neither privileged mutation nor read/export). */
export function classifyTerminalFamily(op: Pick<WorldGraphDeclaredOperation, 'method' | 'pathTemplate'>): GreyBoxTerminalFamily | null {
  const method = op.method.toUpperCase(), path = normalizeRouteTemplate(op.pathTemplate)
  if (AUTH_INFRA_PATH_RE.test(path)) return null
  if (MUTATING.has(method) && PRIVILEGED_MUTATION_RE.test(path)) return 'mutation'
  if (READS.has(method) && READ_EXPORT_RE.test(path)) return 'read_export'
  return null
}

/** Generic route-shape archetypes for one declared operation (methods, media types, params, path vocabulary). */
export function classifyRouteArchetypes(op: WorldGraphDeclaredOperation): GreyBoxRouteArchetype[] {
  const method = op.method.toUpperCase(), path = normalizeRouteTemplate(op.pathTemplate)
  const params = op.params ?? [], bodyKeys = op.bodyKeys ?? []
  const out: GreyBoxRouteArchetype[] = []
  if (op.eventStream || (READS.has(method) && EVENT_STREAM_PATH_RE.test(path))) out.push('event_stream')
  if (READS.has(method) && AUTH_REDIRECT_PATH_RE.test(path) && (params.some(p => REDIRECT_PARAM_RE.test(p)) || /\/(?:authorize|authorization|callback)(?:\/|$)/i.test(path))) out.push('auth_redirect')
  if (MUTATING.has(method) && method !== 'DELETE' && !AUTH_FLOW_PATH_RE.test(path)
    && (STATE_TRANSITION_RE.test(path) || STATE_TRANSITION_PATH_RE.test(path) || bodyKeys.some(k => STATE_TRANSITION_RE.test(k) || STATE_TRANSITION_KEY_RE.test(k)))) out.push('state_transition')
  if ((method === 'GET' || method === 'POST') && (SEARCH_PATH_RE.test(path) || params.some(p => SEARCH_PARAM_RE.test(p)))) out.push('search_facet')
  return out
}

const ARCHETYPE_ORDER: readonly GreyBoxRouteArchetype[] = ['event_stream', 'auth_redirect', 'state_transition', 'search_facet']

function classifyFanoutPersona(p: FanoutPersonaInput) {
  const splitTenants = typeof p.tenantRef === 'string' && /[,;+/]/.test(p.tenantRef)
    ? p.tenantRef.split(/[,;+/]/).map(s => s.trim()).filter(Boolean)
    : undefined
  return classifyPersonaMetadata({
    handle: p.handle, roleLabel: p.roleLabel ?? '', tenantRef: splitTenants ? undefined : p.tenantRef,
    ...(splitTenants ? { tenants: splitTenants } : {}), privilege: p.privilege,
  })
}

type FanoutPersonaClass = ReturnType<typeof classifyFanoutPersona>
const personaText = (p: FanoutPersonaInput) => `${p.handle} ${p.roleLabel ?? ''}`
const MULTI_TENANT_PERSONA_RE = /(?:^|[^a-z0-9])(?:dual|multi[_-]?(?:tenant|org|workspace|account)|cross[_-]?(?:tenant|org|workspace|account)|shared[_-]?(?:tenant|org)|both[_-]?(?:tenants?|orgs?))(?:[^a-z0-9]|$)/i
const PRIVILEGED_OR_REVOKED_PERSONA_RE = /(?:^|[^a-z0-9])(?:owner|admin|superadmin|root|bot|service|svc|system|revoked|stale|expired|demoted|disabled|suspended)(?:[^a-z0-9]|$)/i
const SECONDARY_HANDLE_SUFFIX_RE = /(?:^|[_-])(?:b|2|secondary|peer|victim|other)$/i
const SECONDARY_TENANT_PERSONA_RE = /(?:^|[^a-z0-9])(?:tenant[_-]?b|org[_-]?b|secondary[_-]?tenant|peer[_-]?tenant|victim)(?:[^a-z0-9]|$)/i

/** Multi-tenant / dual-membership persona (structured metadata OR handle/role vocabulary when metadata is sparse). */
function isMultiTenantOrDualPersona(p: FanoutPersonaInput, cls: FanoutPersonaClass): boolean {
  return cls.multiTenant || cls.tenants.length > 1 || MULTI_TENANT_PERSONA_RE.test(personaText(p))
}

/** Elevated, automation/service, or revoked/stale persona — never a search-discovery attacker. */
function isPrivilegedOrRevokedSearchPersona(p: FanoutPersonaInput, cls: FanoutPersonaClass): boolean {
  return cls.elevated || cls.revokedStale || cls.privilege !== 'low' || PRIVILEGED_OR_REVOKED_PERSONA_RE.test(`${personaText(p)} ${p.privilege ?? ''}`)
}

/** Secondary / peer / victim-tenant persona (foreign structured tenant, or secondary handle/role vocabulary). */
function isSecondaryTenantPersona(p: FanoutPersonaInput, cls: FanoutPersonaClass, primaryTenants: readonly string[]): boolean {
  return (primaryTenants.length > 0 && cls.tenants.some(t => !primaryTenants.includes(t)))
    || SECONDARY_HANDLE_SUFFIX_RE.test(p.handle) || SECONDARY_TENANT_PERSONA_RE.test(personaText(p))
}

/** Primary single-tenant low-privilege persona (config order; explicit single tenant preferred; secondary-tenant handles only as a last resort). */
function pickSingleTenantLowPrivPersona(personas: readonly FanoutPersonaInput[]): string | undefined {
  const eligible = personas.map(p => ({ p, cls: classifyFanoutPersona(p) }))
    .filter(x => !isPrivilegedOrRevokedSearchPersona(x.p, x.cls) && !isMultiTenantOrDualPersona(x.p, x.cls))
  const primaries = eligible.filter(x => !isSecondaryTenantPersona(x.p, x.cls, []))
  const pool = primaries.length ? primaries : eligible
  return (pool.find(x => x.cls.tenants.length === 1) ?? pool[0])?.p.handle
}

/** Compact Round-0 threat-model directive listing discovered generic route archetypes bound to origin + auth scheme. */
export function summarizeGreyBoxArchetypes(ops: readonly WorldGraphDeclaredOperation[]): string {
  const buckets: string[] = []
  for (const archetype of ARCHETYPE_ORDER) {
    const matched = ops.filter(op => classifyRouteArchetypes(op).includes(archetype)).slice(0, MAX_ARCHETYPE_TARGETS)
    if (!matched.length) continue
    buckets.push(`${archetype}=[${matched.map(boundOp).join(', ')}]`)
  }
  return buckets.length
    ? `Route-archetype coverage (${buckets.join('; ')}): test event_stream with revoked/stale credentials, auth_redirect with cross-origin/subpath redirect params, state_transition with concurrent/duplicate-key JSON, and search_facet with single-tenant low-priv personas only.`
    : ''
}

const SEARCH_HOP1_PATH_RE = /\/(?:search|facets?)(?:\/|[?#]|$)/i
const ROUTE_REF_RE = /\b(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(?:https?:\/\/[^\s/]+)?(\/[^\s,;)\]'"`]*)/i
const VERSION_SEGMENT_RE = /^v\d+(?:\.\d+)*$/i
const OBJECT_ID_SEGMENT_RE = /^(?::[\w-]+|\{[^}]+\}|<[^>]+>|\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[a-z][a-z0-9]*[-_][a-z0-9_-]*\d[a-z0-9_-]*)$/i
const HANDLE_TOKEN_RE = /[A-Za-z0-9_-]+/g

export interface SearchHop1PlannedStep {
  title: string
  hypothesis: string
  chainHops?: readonly { hop?: number; origin?: string; method?: string; endpoint: string; role?: string }[]
}

/** Hop-1 route of a planned step: first structured chain hop, else the first `METHOD /path` reference in title/hypothesis. */
function plannedHop1Route(step: SearchHop1PlannedStep): { method: string; path: string } | null {
  const hop = [...(step.chainHops ?? [])].sort((a, b) => (a.hop ?? 0) - (b.hop ?? 0))[0]
  if (hop?.endpoint) {
    const ref = ROUTE_REF_RE.exec(`${hop.method ?? 'GET'} ${hop.endpoint.startsWith('/') || /^https?:/i.test(hop.endpoint) ? hop.endpoint : `/${hop.endpoint}`}`)
    if (ref) return { method: ref[1]!.toUpperCase(), path: ref[2]! }
  }
  const ref = ROUTE_REF_RE.exec(step.title) ?? ROUTE_REF_RE.exec(step.hypothesis)
  return ref ? { method: ref[1]!.toUpperCase(), path: ref[2]! } : null
}

/** True for a GET/HEAD search/facet discovery Hop 1 that does NOT target a specific (foreign) object ID segment. */
export function isSearchDiscoveryHop1Route(method: string, path: string): boolean {
  if (!READS.has(method.toUpperCase())) return false
  const pathOnly = path.split(/[?#]/)[0] ?? ''
  if (!SEARCH_HOP1_PATH_RE.test(`${pathOnly}/`)) return false
  return !pathOnly.split('/').filter(Boolean).some(seg => !VERSION_SEGMENT_RE.test(seg) && OBJECT_ID_SEGMENT_RE.test(seg))
}

/**
 * Search Hop-1 persona discipline for LLM-planned steps: a search/facet discovery Hop 1 (GET, no
 * foreign object-ID segment) that names a secondary/peer-tenant or multi-tenant persona is rewritten
 * to the primary single-tenant low-privilege persona. Object-level differential steps (explicit object
 * ID in the path) are returned untouched. Returns the same object when nothing changes.
 */
export function normalizeSearchHop1StepPersona<T extends SearchHop1PlannedStep>(step: T, personas: readonly FanoutPersonaInput[]): T {
  const route = plannedHop1Route(step)
  if (!route || !isSearchDiscoveryHop1Route(route.method, route.path)) return step
  const primary = pickSingleTenantLowPrivPersona(personas)
  if (!primary) return step
  const primaryTenants = classifyFanoutPersona(personas.find(p => p.handle === primary)!).tenants
  const offenderSet = new Set(personas.filter(p => {
    if (p.handle === primary) return false
    const cls = classifyFanoutPersona(p)
    return isMultiTenantOrDualPersona(p, cls) || isSecondaryTenantPersona(p, cls, primaryTenants) || isPrivilegedOrRevokedSearchPersona(p, cls)
  }).map(p => p.handle))
  const swap = (text: string) => (offenderSet.size ? text.replace(HANDLE_TOKEN_RE, token => (offenderSet.has(token) ? primary : token)) : text)
  const title = swap(step.title), hypothesis = swap(step.hypothesis)
  const chainHops = step.chainHops?.map(h => (h.role && swap(h.role) !== h.role ? { ...h, role: swap(h.role) } : h))
  const changed = title !== step.title || hypothesis !== step.hypothesis || chainHops?.some((h, i) => h !== step.chainHops![i])
  if (!changed) return step
  const note = `[search_hop1_persona=${primary}] Run this search-discovery Hop 1 as single-tenant low-privilege persona "${primary}" only (never a secondary/peer-tenant or multi-tenant persona).`
  return { ...step, title, hypothesis: hypothesis.includes('[search_hop1_persona=') ? hypothesis : `${hypothesis} ${note}`, ...(chainHops ? { chainHops } : {}) }
}

/** Store-backed wrapper: normalizes LLM-planned steps against the run's approved project personas (config order). */
export function normalizeSearchHop1PlannedSteps<T extends SearchHop1PlannedStep>(storage: Store, run: Run, steps: readonly T[]): T[] {
  const approved = new Set(run.approvedPersonaIds ?? [])
  const personas: FanoutPersonaInput[] = (storage.projectDetail(run.projectId)?.personas ?? [])
    .filter(p => !approved.size || approved.has(p.id))
    .map((p, idx) => ({ handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege, configIndex: idx }))
  return personas.length ? steps.map(step => normalizeSearchHop1StepPersona(step, personas)) : [...steps]
}
