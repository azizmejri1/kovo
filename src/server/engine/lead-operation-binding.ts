/**
 * Lead operation binding (split from `multi-lens-hunters.ts` for the 800-line cap): the single authoritative path that
 * maps a lead / route / ORM obligation onto a real live operation across REST, tRPC, GraphQL, and Next.js Server Actions.
 *
 *   - `normalizeHunterOperation`: canonical `operationKey` + real wire route for a hunter lead (never a fake route).
 *   - `resolveLeadWireRoute`: wire route a focused verifier drives for any lead key (`trpc:` / `graphql:` / `next_action:`
 *     / `METHOD /path#gql:...`) — never `method: "trpc:..."` or a bogus `/` path when the operation is known.
 *   - `matchObligationRoute` / `routeLeadBinding`: ORM obligations bind to GraphQL SDL ops, tRPC procedures, and Server
 *     Actions by operation / model symbol, not only REST paths that spell the model name.
 *   - `parseWireDossier` / `focusedWireHints`: the sanitized hunter `wireDossier` hand-off (credential headers redacted).
 */
import type { DataAccessObligation } from '../discovery/audit/data-access-obligations.ts'
import type { LeadOracleKind, LeadWireDossier } from './lead-market.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridRoute } from './proxy-grid.ts'
import type { VerificationHint } from './whitebox-app-auditor.ts'

export const VALID_LEAD_ORACLES: ReadonlySet<string> = new Set(['authz', 'oob', 'browser', 'redirect', 'state_conservation', 'crypto', 'injection', 'script_proof'])
export const trimmedStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)
/** Route path parameter segment (`{id}` / `:id` / `[slug]`). */
export const PARAM_SEGMENT_RE = /^(?:\{[^}]+\}|:[A-Za-z_]\w*|\[[^\]]+\])$/
/** Logical (non-HTTP-path) operation keys. */
export const NON_HTTP_OPERATION_RE = /^(?:trpc|graphql|next_action|ws|grpc):/i
/** Route identity independent of parameter spelling (`:id`, `{projectId}`, `[slug]` all match one live route). */
export const paramAgnosticPath = (path: string): string => normalizePathTemplate(path).split('/').map(s => (PARAM_SEGMENT_RE.test(s) ? ':p' : s)).join('/')

// ---- Lead operation normalization (REST / tRPC / GraphQL / Server Actions) ----------------------------------------

/** Canonical lead operation: logical `operationKey` plus the real wire route the focused verifier should drive. */
export interface HunterLeadOperation {
  readonly operationKey: string
  readonly method: string
  readonly pathTemplate: string
  readonly origin?: string
  readonly transport: 'rest' | 'trpc' | 'graphql' | 'next_action'
}

const HTTP_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i
const LOGICAL_OP_RE = /^(trpc|graphql|gql|next[_-]?actions?|server[_-]?actions?)\s*(?::+|\.|\s)\s*(\S.*)$/i
const GRAPHQL_DOC_RE = /^(query|mutation|subscription)\s*[\s.:]\s*([A-Za-z_][\w.]*)/i
const TRPC_WIRE_RE = /^(.*?\/trpc)\/([^/?#\s]+)/i
const GRAPHQL_WIRE_RE = /\/graphql(?:\/|$)/i
const TRPC_READ_PROC_RE = /(?:^|\.)(?:get|list|find|fetch|read|search|count|all|by|me|whoami|view|show|query)[A-Za-z0-9_]*$/i
const GQL_ROOT: Readonly<Record<string, string>> = { query: 'Query', mutation: 'Mutation', subscription: 'Subscription' }

const stripQuotes = (raw: string): string => raw.trim().replace(/^[`'"]+|[`'"]+$/g, '').trim()
const leafOf = (dotted: string): string => (dotted.split('.').pop() ?? dotted).toLowerCase()
/** First identifier-ish token (`team.delete (mutation)` -> `team.delete`): models often append prose to a key. */
const headToken = (raw: string): string => raw.trim().split(/[\s(,;]/)[0]!.replace(/[`'".:]+$/, '')

/** Split `https://host/p?q` / `/p?q#f` into origin + bare path (null when it is not a URL or absolute path). */
function wireTarget(raw: string): { readonly origin?: string; readonly path: string } | null {
  if (/^https?:\/\//i.test(raw)) {
    try { const u = new URL(raw); return { origin: u.origin.toLowerCase(), path: u.pathname || '/' } } catch { return null }
  }
  if (!raw.startsWith('/')) return null
  return { path: raw.split('?')[0]!.split('#')[0]! || '/' }
}

function trpcOperation(proc: string, method: string | undefined, wireBase: string | undefined, origin: string | undefined, routes: readonly GridRoute[]): HunterLeadOperation {
  const live = routes.find(r => r.pathTemplate === `trpc:${proc}` || TRPC_WIRE_RE.exec(r.pathTemplate)?.[2] === proc)
  const liveWire = live && TRPC_WIRE_RE.test(live.pathTemplate) ? live.pathTemplate : undefined
  const base = wireBase ?? routes.map(r => TRPC_WIRE_RE.exec(r.pathTemplate)?.[1]).find(Boolean) ?? '/api/trpc'
  const m = (method ?? live?.method ?? (TRPC_READ_PROC_RE.test(proc) ? 'GET' : 'POST')).toUpperCase()
  const o = origin ?? live?.origin
  return { operationKey: `trpc:${proc}`, method: m, pathTemplate: liveWire ?? `${base}/${proc}`, ...(o ? { origin: o } : {}), transport: 'trpc' }
}

function graphqlOperation(rawOp: string, endpoint: string | undefined, origin: string | undefined, routes: readonly GridRoute[]): HunterLeadOperation | null {
  const doc = GRAPHQL_DOC_RE.exec(rawOp)
  const root = doc ? GQL_ROOT[doc[1]!.toLowerCase()] : undefined
  const field = doc ? doc[2]! : headToken(rawOp)
  if (!/^[A-Za-z_][\w.]*$/.test(field)) return null
  const typed = root ? `${root}.${field}` : field
  const logical = routes.find(r => r.pathTemplate.startsWith('graphql:') && leafOf(r.pathTemplate.slice(8)) === leafOf(typed) && (!root || r.pathTemplate.slice(8).startsWith(`${root}.`)))
  const wire = endpoint ?? routes.find(r => GRAPHQL_WIRE_RE.test(r.pathTemplate))?.pathTemplate ?? '/graphql'
  const o = origin ?? logical?.origin ?? routes.find(r => GRAPHQL_WIRE_RE.test(r.pathTemplate))?.origin
  return { operationKey: logical?.pathTemplate ?? `graphql:${typed}`, method: 'POST', pathTemplate: normalizePathTemplate(wire), ...(o ? { origin: o } : {}), transport: 'graphql' }
}

function nextActionOperation(actionId: string, page: string | undefined, origin: string | undefined, routes: readonly GridRoute[]): HunterLeadOperation {
  const suffix = `#next-action:${actionId.toLowerCase()}`
  const live = routes.find(r => (r.operationKey ?? '').toLowerCase().endsWith(suffix) || r.pathTemplate.toLowerCase() === `next_action:${actionId.toLowerCase()}`)
  const livePage = live?.pathTemplate.startsWith('/') ? live.pathTemplate : undefined
  const hostPage = (page ?? livePage) ? undefined : actionPageRoute(actionId, origin ?? live?.origin, routes)
  const o = origin ?? live?.origin ?? hostPage?.origin
  return { operationKey: `next_action:${actionId}`, method: 'POST', pathTemplate: normalizePathTemplate(page ?? livePage ?? hostPage?.pathTemplate ?? '/'), ...(o ? { origin: o } : {}), transport: 'next_action' }
}

// ---- Identifier tokens (non-REST operation <-> page / ORM-obligation binding) -------------------------------------

/** Verbs / transport words that never identify a resource (`deleteResponse` -> `response`). */
const NON_RESOURCE_TOKENS: ReadonlySet<string> = new Set(['get', 'list', 'find', 'fetch', 'read', 'search', 'count', 'create', 'update', 'delete', 'remove', 'add', 'set', 'upsert', 'patch', 'put', 'post', 'edit', 'save', 'submit', 'handle', 'by', 'all', 'many', 'one', 'first', 'unique', 'api', 'trpc', 'graphql', 'gql', 'query', 'mutation', 'subscription', 'action', 'actions', 'next', 'server', 'router', 'route', 'routes', 'procedure', 'resolver', 'resolvers', 'handler', 'controller', 'service', 'index', 'page', 'v1', 'v2', 'id'])
const singularToken = (t: string): string => (t.length > 4 && t.endsWith('ies') ? `${t.slice(0, -3)}y` : t.length > 3 && t.endsWith('s') && !t.endsWith('ss') ? t.slice(0, -1) : t)
/** Lower-case singular word tokens of an identifier / path (`OrganisationMemberInvites` -> organisation, member, invite). */
const identifierTokens = (raw: string): string[] =>
  raw.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(t => t.length >= 2).map(singularToken)
const resourceTokens = (raw: string): string[] => identifierTokens(raw).filter(t => !NON_RESOURCE_TOKENS.has(t))
const squashIdent = (raw: string): string => raw.toLowerCase().replace(/[^a-z0-9]/g, '')
const LOGICAL_ROUTE_SYMBOL_RE = /(?:^|[#\s])(?:trpc|graphql|gql(?::[a-z]+)?|next[_-]action):([\w.,-]+)/gi

/** Logical operation symbols a route carries (tRPC procedure, GraphQL field(s), Server-Action id); empty for plain REST. */
function routeOperationSymbols(r: GridRoute): string[] {
  const out: string[] = []
  for (const text of [r.pathTemplate, r.operationKey ?? '']) {
    const wireProc = TRPC_WIRE_RE.exec(text.replace(/^[A-Z]+\s+/, ''))?.[2]
    if (wireProc) out.push(wireProc)
    for (const m of text.matchAll(LOGICAL_ROUTE_SYMBOL_RE)) out.push(...m[1]!.split(',').filter(Boolean))
  }
  return [...new Set(out)]
}

/** Page route that hosts a Server Action: name-matched page (preferring known action hosts), else any action-hosting page. */
function actionPageRoute(actionId: string, origin: string | undefined, routes: readonly GridRoute[]): GridRoute | undefined {
  const pages = routes.filter(r => r.pathTemplate.startsWith('/') && (!origin || r.origin.toLowerCase() === origin.toLowerCase()))
  const hosts = pages.filter(r => /#next-action:/i.test(r.operationKey ?? ''))
  const want = resourceTokens(actionId)
  const named = (list: readonly GridRoute[]): GridRoute | undefined => (want.length === 0 ? undefined
    : list.find(r => { const have = new Set(resourceTokens(r.pathTemplate)); return want.some(t => have.has(t)) }))
  const htmlPages = pages.filter(r => r.method.toUpperCase() === 'GET' && !/^\/api(?:\/|$)/i.test(r.pathTemplate) && !TRPC_WIRE_RE.test(r.pathTemplate) && !GRAPHQL_WIRE_RE.test(r.pathTemplate))
  return named(hosts) ?? named(htmlPages) ?? hosts[0]
}

/**
 * Single authoritative ORM-obligation -> live operation matcher (Lead Market seeds, deterministic specialists, frontier).
 * Matches GraphQL SDL operations, tRPC procedures, and Server Actions by operation / model symbol, not only REST paths
 * that spell the model name: exact enclosing-symbol == operation leaf > every model token in the operation > every
 * resource token of the handler file stem > legacy REST path substring. Ties break on verb overlap and write kinds
 * preferring mutations; returns undefined when nothing names the model or symbol.
 */
export function matchObligationRoute(ob: Pick<DataAccessObligation, 'model' | 'enclosingSymbol' | 'file' | 'kind'>, routes: readonly GridRoute[]): GridRoute | undefined {
  const model = ob.model.trim(), sym = ob.enclosingSymbol.trim(), symKey = squashIdent(sym.split('.').pop() ?? sym)
  const modelToks = resourceTokens(model), symToks = identifierTokens(sym)
  const fileToks = resourceTokens((ob.file.split('/').pop() ?? '').replace(/\.[a-z0-9]+$/i, ''))
  const write = ob.kind !== 'unscoped_entity_lookup'
  let best: GridRoute | undefined, bestScore = 0
  for (const r of routes) {
    const symbols = routeOperationSymbols(r), lowerPath = r.pathTemplate.toLowerCase()
    const tokens = new Set([...symbols.flatMap(identifierTokens), ...identifierTokens(r.pathTemplate.split('#')[0]!)])
    let score = 0
    if (symKey.length >= 4 && symbols.some(s => squashIdent(s) === symKey || squashIdent(s.split('.').pop() ?? s) === symKey)) score = 100
    else if (modelToks.join('').length >= 3 && modelToks.every(t => tokens.has(t))) score = 60
    else if (fileToks.length >= 2 && fileToks.every(t => tokens.has(t))) score = 50
    else if ((model.length >= 3 && lowerPath.includes(model.toLowerCase())) || (sym.length >= 4 && lowerPath.includes(sym.toLowerCase()))) score = 40
    if (score === 0) continue
    score += symToks.filter(t => tokens.has(t)).length * 2 + (write && r.isMutation ? 3 : 0)
    if (score > bestScore) { best = r; bestScore = score }
  }
  return best
}

/** Lead binding of one live route: per-operation keys for multiplexed wire paths, real wire route for logical routes. */
export interface RouteLeadBinding { readonly operationKey: string; readonly origin: string; readonly method: string; readonly pathTemplate: string }

export function routeLeadBinding(r: GridRoute, routes: readonly GridRoute[] = [r]): RouteLeadBinding {
  const method = r.method.toUpperCase()
  if (r.pathTemplate.startsWith('/')) {
    const path = normalizePathTemplate(r.pathTemplate)
    // One GraphQL endpoint / Server-Action page multiplexes many operations: keep the per-operation key (`...#gql:...`).
    return { operationKey: r.operationKey?.includes('#') ? r.operationKey : `${method} ${path}`, origin: r.origin, method, pathTemplate: path }
  }
  const op = normalizeHunterOperation({ operationKey: r.pathTemplate, ...(HTTP_METHOD_RE.test(method) ? { method } : {}), origin: r.origin }, routes)
  return op ? { operationKey: op.operationKey, origin: r.origin, method: op.method, pathTemplate: op.pathTemplate }
    : { operationKey: `${method} ${normalizePathTemplate(r.pathTemplate)}`, origin: r.origin, method, pathTemplate: normalizePathTemplate(r.pathTemplate) }
}

/** Real wire route a focused verifier drives for a lead (`LeadMarket.toFocusedAsset`); never `method: "trpc:..."`. */
export interface LeadWireRoute { readonly method: string; readonly pathTemplate: string; readonly origin?: string; readonly transport: HunterLeadOperation['transport']; readonly isMutation: boolean }

const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function wireIsMutation(transport: HunterLeadOperation['transport'], method: string, operationKey: string): boolean {
  if (transport === 'next_action') return true
  if (transport === 'graphql') return /mutation/i.test(operationKey) || (!/query|subscription/i.test(operationKey) && !TRPC_READ_PROC_RE.test(operationKey.split(/[:#]/).pop() ?? ''))
  return MUTATION_METHODS.has(method)
}

/**
 * Resolve the wire route of a lead operation key (REST, `trpc:<proc>`, `graphql:<op>`, `next_action:<id>`, or
 * `METHOD /path#gql:...|#next-action:...`). A lead that already carries a valid method + non-root wire path keeps it.
 */
export function resolveLeadWireRoute(lead: { readonly operationKey: string; readonly method?: string; readonly pathTemplate?: string; readonly origin?: string }, routes: readonly GridRoute[]): LeadWireRoute {
  const key = lead.operationKey.trim()
  const method = lead.method && HTTP_METHOD_RE.test(lead.method.trim()) ? lead.method.trim().toUpperCase() : undefined
  const path = lead.pathTemplate?.trim().startsWith('/') ? normalizePathTemplate(lead.pathTemplate.trim()) : undefined
  const logical = NON_HTTP_OPERATION_RE.test(key) || LOGICAL_OP_RE.test(key) || /#(?:next-action|gql|graphql):/i.test(key)
  const transportOf = (p: string): HunterLeadOperation['transport'] =>
    /next[_-]action:/i.test(key) ? 'next_action' : TRPC_WIRE_RE.test(p) || /^trpc:/i.test(key) ? 'trpc' : GRAPHQL_WIRE_RE.test(p) || /(?:^|#)(?:graphql|gql):/i.test(key) ? 'graphql' : 'rest'
  if (method && path && (!logical || path !== '/')) {
    const t = transportOf(path)
    return { method, pathTemplate: path, ...(lead.origin ? { origin: lead.origin } : {}), transport: t, isMutation: wireIsMutation(t, method, key) }
  }
  const op = normalizeHunterOperation({ operationKey: key, ...(method ? { method } : {}), ...(lead.origin ? { origin: lead.origin } : {}) }, routes)
  if (op) return { method: op.method, pathTemplate: op.pathTemplate, ...(op.origin ? { origin: op.origin } : {}), transport: op.transport, isMutation: wireIsMutation(op.transport, op.method, key) }
  const m = method ?? 'GET'
  return { method: m, pathTemplate: path ?? '/', ...(lead.origin ? { origin: lead.origin } : {}), transport: 'rest', isMutation: MUTATION_METHODS.has(m) }
}

// ---- Wire dossier (hunter -> investigator hand-off) ---------------------------------------------------------------

const MAX_WIRE_DOSSIER_EXEMPLAR_CHARS = 2_000
const MAX_WIRE_DOSSIER_SETUP_STEPS = 12
const MAX_WIRE_DOSSIER_STEP_CHARS = 300
/** Credential header values never survive into a dossier (the broker injects persona credentials itself). */
const DOSSIER_HEADER_LINE_RE = /^(\s*["']?(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token)["']?\s*[:=]\s*).+$/gim
const DOSSIER_HEADER_JSON_RE = /("(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token)"\s*:\s*)"(?:[^"\\]|\\.)*"/gi
const redactDossier = (text: string): string => text.replace(DOSSIER_HEADER_JSON_RE, '$1"[redacted]"').replace(DOSSIER_HEADER_LINE_RE, '$1[redacted]')

/** Parse + sanitize a hunter-submitted `wireDossier` (bounded, credential headers redacted); undefined when empty. */
export function parseWireDossier(raw: unknown, fallbackHandlerFileLine?: string): LeadWireDossier | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const r = raw as Readonly<Record<string, unknown>>
  const handlerFileLine = trimmedStr(r.handlerFileLine) ?? fallbackHandlerFileLine
  const exemplarRaw = typeof r.wireExemplar === 'string' ? r.wireExemplar : r.wireExemplar && typeof r.wireExemplar === 'object' ? JSON.stringify(r.wireExemplar) : undefined
  const wireExemplar = exemplarRaw?.trim() ? redactDossier(exemplarRaw.trim()).slice(0, MAX_WIRE_DOSSIER_EXEMPLAR_CHARS) : undefined
  const stepsRaw: readonly unknown[] = Array.isArray(r.setupSteps) ? r.setupSteps : typeof r.setupSteps === 'string' ? [r.setupSteps] : []
  const setupSteps = stepsRaw.map(s => trimmedStr(s)).filter((s): s is string => Boolean(s)).slice(0, MAX_WIRE_DOSSIER_SETUP_STEPS).map(s => redactDossier(s).slice(0, MAX_WIRE_DOSSIER_STEP_CHARS))
  const oracle = trimmedStr(r.suspectedOracle)?.toLowerCase()
  const suspectedOracle = oracle && VALID_LEAD_ORACLES.has(oracle) ? oracle as LeadOracleKind : undefined
  if (!wireExemplar && setupSteps.length === 0 && !suspectedOracle && !trimmedStr(r.handlerFileLine)) return undefined
  return { ...(handlerFileLine ? { handlerFileLine } : {}), ...(wireExemplar ? { wireExemplar } : {}), ...(setupSteps.length > 0 ? { setupSteps } : {}), ...(suspectedOracle ? { suspectedOracle } : {}) }
}

/** One-paragraph rendering of a wire dossier (focused-asset hypothesis detail + Tier-2 handler slice). */
export function renderWireDossier(d: LeadWireDossier): string {
  return ['Hunter wire dossier:', d.handlerFileLine ? `handler ${d.handlerFileLine};` : '', d.wireExemplar ? `wire exemplar: ${d.wireExemplar};` : '',
    d.setupSteps?.length ? `setup: ${d.setupSteps.map((s, i) => `${i + 1}) ${s}`).join(' ')};` : '', d.suspectedOracle ? `suspected oracle: ${d.suspectedOracle}.` : ''].filter(Boolean).join(' ')
}

/** Focused-asset hypothesis fields carrying the lead's wire format (dossier detail + verify hint; Server-Action header). */
export function focusedWireHints(lead: { readonly operationKey: string; readonly summary?: string; readonly wireDossier?: LeadWireDossier }, wire: LeadWireRoute): { readonly detail?: string; readonly verificationHint?: VerificationHint } {
  const d = lead.wireDossier
  const actionId = wire.transport === 'next_action' ? /next[_-]action:([^\s#?]+)/i.exec(lead.operationKey)?.[1] : undefined
  const hint: VerificationHint = {
    ...(actionId ? { actionId, requiredHeaders: [`Next-Action: ${actionId}`] } : {}),
    ...(d?.setupSteps?.length ? { controlVsVariant: d.setupSteps.join(' -> ') } : {}),
    ...(d?.suspectedOracle ? { inspectSignal: `suspected oracle ${d.suspectedOracle}` } : {}),
  }
  return { ...(d ? { detail: [lead.summary, renderWireDossier(d)].filter(Boolean).join('\n') } : {}), ...(Object.keys(hint).length > 0 ? { verificationHint: hint } : {}) }
}

/**
 * Normalize one hunter lead's operation (single authoritative path for hunters + sibling re-hunts). Accepts the
 * canonical `operationKey` or, when the model omits / garbles it, `route` / `routeOrAction` / `endpoint` / `method` +
 * `pathTemplate|path|url`, `procedure`, `graphqlOperation`, or `actionId`. Real tRPC / GraphQL / Server-Action paths
 * are preserved and bound to their live (or canonical wire) route; returns null only when no operation is named.
 */
export function normalizeHunterOperation(item: Readonly<Record<string, unknown>>, routes: readonly GridRoute[] = []): HunterLeadOperation | null {
  const givenMethod = trimmedStr(item.method) && HTTP_METHOD_RE.test(trimmedStr(item.method)!) ? trimmedStr(item.method)!.toUpperCase() : undefined
  const givenPath = trimmedStr(item.pathTemplate) ?? trimmedStr(item.path) ?? trimmedStr(item.url)
  const pathTarget = givenPath ? wireTarget(stripQuotes(givenPath)) : null
  const origin = trimmedStr(item.origin)?.toLowerCase() ?? pathTarget?.origin
  const proc = trimmedStr(item.procedure) ?? trimmedStr(item.trpcProcedure)
  if (proc) return trpcOperation(proc.replace(/^trpc[:.]/i, ''), givenMethod, pathTarget ? TRPC_WIRE_RE.exec(pathTarget.path)?.[1] : undefined, origin, routes)
  const gqlOp = trimmedStr(item.graphqlOperation) ?? trimmedStr(item.operationName)
  if (gqlOp) { const g = graphqlOperation(gqlOp.replace(/^(?:graphql|gql)[:.]/i, ''), pathTarget?.path, origin, routes); if (g) return g }
  const actionId = trimmedStr(item.actionId) ?? trimmedStr(item.serverAction)
  if (actionId) return nextActionOperation(actionId.replace(/^(?:next[_-]?action|server[_-]?action)[:.]/i, ''), pathTarget?.path, origin, routes)
  const candidates = [trimmedStr(item.operationKey), trimmedStr(item.route), trimmedStr(item.routeOrAction), trimmedStr(item.endpoint)].filter((c): c is string => Boolean(c)).map(stripQuotes)
  if (givenPath) candidates.push(`${givenMethod ?? ''} ${stripQuotes(givenPath)}`.trim())
  for (const raw of candidates) {
    const op = normalizeOperationString(raw, givenMethod, origin, routes)
    if (op) return op
  }
  return null
}

function normalizeOperationString(raw: string, givenMethod: string | undefined, givenOrigin: string | undefined, routes: readonly GridRoute[]): HunterLeadOperation | null {
  const logical = LOGICAL_OP_RE.exec(raw)
  if (logical) {
    const kind = logical[1]!.toLowerCase(), rest = logical[2]!.trim()
    if (kind === 'graphql' || kind === 'gql') return graphqlOperation(rest, undefined, givenOrigin, routes)
    const head = headToken(rest)
    if (!head) return null
    return kind === 'trpc' ? trpcOperation(head, givenMethod, undefined, givenOrigin, routes) : nextActionOperation(head, undefined, givenOrigin, routes)
  }
  if (GRAPHQL_DOC_RE.test(raw) && !raw.includes('/')) return graphqlOperation(raw, undefined, givenOrigin, routes)
  const parts = raw.split(/\s+/).filter(Boolean)
  const method = parts.length >= 2 && HTTP_METHOD_RE.test(parts[0]!) ? parts[0]!.toUpperCase() : givenMethod
  const methodFirst = parts.length >= 2 && HTTP_METHOD_RE.test(parts[0]!)
  // `POST api/users` (method-qualified, missing leading slash) is still a route; a bare word never is.
  const targetRaw = methodFirst ? (/^(?:\/|https?:\/\/)/i.test(parts[1]!) ? parts[1]! : `/${parts[1]!}`) : parts[0] ?? ''
  const hashIdx = targetRaw.indexOf('#')
  const target = wireTarget(hashIdx >= 0 ? targetRaw.slice(0, hashIdx) : targetRaw)
  if (!target) return null
  const origin = givenOrigin ?? target.origin
  const trpc = TRPC_WIRE_RE.exec(target.path)
  if (trpc) return trpcOperation(trpc[2]!, method, trpc[1]!, origin, routes)
  const trailing = (hashIdx >= 0 ? targetRaw.slice(hashIdx + 1) : parts.slice(methodFirst ? 2 : 1).join(' ')).replace(/^\(|\)$/g, '').trim()
  if (GRAPHQL_WIRE_RE.test(target.path) && trailing) { const g = graphqlOperation(trailing.replace(/^(?:graphql|gql)[:.]/i, ''), target.path, origin, routes); if (g) return g }
  if (/^next[_-]?action[:.]/i.test(trailing)) return nextActionOperation(trailing.replace(/^next[_-]?action[:.]/i, ''), target.path, origin, routes)
  // Bind to the live route regardless of parameter spelling (`{projectId}` / `:id` / `[slug]` / a concrete id).
  const shape = paramAgnosticPath(target.path)
  const live = routes.find(r => paramAgnosticPath(r.pathTemplate) === shape && (!method || r.method.toUpperCase() === method))
  const path = live ? normalizePathTemplate(live.pathTemplate) : normalizePathTemplate(target.path)
  const m = method ?? live?.method.toUpperCase() ?? 'GET'
  const o = origin ?? live?.origin
  return { operationKey: `${m} ${path}`, method: m, pathTemplate: path, ...(o ? { origin: o } : {}), transport: 'rest' }
}
