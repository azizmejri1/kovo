/**
 * Host-side protocol shaping + catalog views for `ExploreRpcServer` (`run_sandbox_script` helper SDK).
 *
 * - `shapeNextAction` / `shapeTrpc` / `shapeGql`: protocol-correct request framing done on the host (never in the
 *   `--network none` container); `shapeTrpc` defaults to the target's resolved tRPC mount + SuperJSON convention.
 * - `ExploreProtocolSurface`: secret-free static + live catalog (Server Actions, tRPC procedures, GraphQL operations,
 *   resolved tRPC mount) that hydrates `ctx.actions()` on Turn 1 and resolves `ctx.nextAction(exportNameOrId, ...)`
 *   to its bound page + `Next-Action` id.
 * - `ExplorePersonaLedgerPort`: structural, secret-free view of the run `PersonaObjectLedger` behind `ctx.ids()`;
 *   its observed per-persona tenant headers (`tenantHeaderDefaults`) ride every shaped request unless the caller
 *   sets that header explicitly (explicit caller headers always win, so cross-tenant header swaps stay exact).
 * - `detectTrpcSuperjson`: SuperJSON framing detected from captured tRPC request/response frames through the shared
 *   slot codec (`decodeWireEnvelope`), never guessed.
 * Pure structural logic: zero app-specific vocabulary.
 */
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { decodeProtocolRequest, type ProtocolTransport } from '../../protocol/operation-ir.ts'
import { decodeWireEnvelope } from '../../protocol/slot-codec.ts'
import { asRecord } from '../../verify-claims.ts'

/** Opaque Server Action id shape (URL-safe token); structural only. */
const ACTION_ID_SHAPE = /^[0-9a-z_-]{1,128}$/i
const TRPC_PROCEDURE_SHAPE = /^[A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*$/
const DEFAULT_TRPC_BASE = '/api/trpc'
const DEFAULT_GRAPHQL_ENDPOINT = '/graphql'
const PASSTHROUGH_OPT_KEYS = [
  'origin',
  'arm',
  'sessionGroupRole',
  'session',
  'followRedirects',
] as const
// kovo-cap: render:known Server Action names echoed in an unresolved ctx.nextAction error
const MAX_HINT_ACTIONS = 20
// kovo-cap: physical:per-frame response parse guard for tRPC SuperJSON detection
const MAX_DETECT_RESPONSE_BYTES = 256 * 1024
const AUTH_CHANNELS = ['cookie', 'apiKey', 'bearer'] as const
type AuthChannel = (typeof AUTH_CHANNELS)[number]

export interface ExploreSurfaceServerAction {
  readonly actionId: string
  readonly exportName?: string
  readonly page?: string
  readonly origin?: string
  /** Secret-free static parameter shape (positional params / object fields), echoed verbatim. */
  readonly paramShape?: unknown
}

export interface ExploreSurfaceTrpcProcedure {
  readonly procedure: string
  readonly kind?: 'query' | 'mutation'
  readonly path?: string
}

export interface ExploreSurfaceGraphqlOperation {
  readonly type: string
  readonly field: string
  readonly mount: string
}

/** Static + live protocol catalog the host already knows before the script's first request. */
export interface ExploreProtocolSurface {
  readonly serverActions?: readonly ExploreSurfaceServerAction[]
  readonly trpcProcedures?: readonly ExploreSurfaceTrpcProcedure[]
  readonly graphqlOperations?: readonly ExploreSurfaceGraphqlOperation[]
  /** Resolved live tRPC mount prefix (e.g. `/api/trpc`). */
  readonly trpcMount?: string | null
  /** Target speaks the SuperJSON `{ json, meta }` tRPC convention. */
  readonly trpcSuperjson?: boolean
}

/** Secret-free `PersonaObjectLedger` entry (structural subset). */
export interface ExploreLedgerEntry {
  readonly resourceId: string
  readonly entityKind: string
  readonly ownerPersona: string
  readonly tenant: string
  readonly fieldName: string
  readonly origin?: string
}

/** Structural port satisfied by `PersonaObjectLedger` (never credentials, tokens, or cookies). */
export interface ExplorePersonaLedgerPort {
  query(filter?: { readonly ownerPersona?: string }): readonly ExploreLedgerEntry[]
  listTenantHeaders(personaId?: string): readonly {
    readonly headerName: string
    readonly value: string
    readonly personaId: string
    readonly tenant: string
  }[]
}

/** `ctx.actions()` entry: decoded from a recorded exchange (`observed`) or the host catalog (`catalog`). */
export interface ExploreActionSummary {
  readonly transport: ProtocolTransport
  readonly operationKey: string
  readonly opId: string
  readonly method: string
  readonly path: string
  readonly source: 'observed' | 'catalog'
  readonly actionId?: string
  readonly exportName?: string
  readonly page?: string
  readonly paramShape?: unknown
  readonly operationType?: string
}

/** Observed Server Action invocation (`next-action:<id>` on a page path) from the run's recorded exchanges. */
export interface ObservedServerAction {
  readonly actionId: string
  readonly path: string
}

const nonEmpty = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

/** Auth channels a persona holds (primary credential + operator extra headers); secret-free. */
function authChannelsOf(persona: ResolvedPersona): Set<AuthChannel> {
  const out = new Set<AuthChannel>()
  const add = (headerName: string) => {
    const lc = headerName.toLowerCase()
    out.add(lc === 'authorization' ? 'bearer' : lc === 'cookie' ? 'cookie' : 'apiKey')
  }
  if (persona.authKind === 'cookie' || persona.authKind === 'login') out.add('cookie')
  else if (persona.authKind === 'bearer') out.add('bearer')
  else if (persona.authKind === 'header') add(persona.headerName ?? 'x-api-key')
  for (const name of Object.keys(persona.extraHeaders ?? {})) add(name)
  return out
}

/**
 * Validate `opts.authChannel` against the channels the persona holds. A channel the persona lacks fails fast
 * (never silently downgraded to another credential); the broker still injects every credential host-side.
 */
export function assertAuthChannel(args: Record<string, unknown>, persona?: ResolvedPersona): void {
  const raw = asRecord(args.opts)?.authChannel ?? args.authChannel
  if (raw === undefined) return
  if (!AUTH_CHANNELS.includes(raw as AuthChannel))
    throw new Error(`opts.authChannel must be one of ${AUTH_CHANNELS.join(', ')}.`)
  if (!persona) throw new Error('opts.authChannel requires a persona.')
  const held = authChannelsOf(persona)
  if (!held.has(raw as AuthChannel))
    throw new Error(
      `auth_channel_unavailable: persona "${persona.handle}" lacks channel '${raw}' ` +
        `(holds: ${[...held].join(', ') || 'none'}).`,
    )
}

/** Host-known request context for protocol shaping (secret-free). */
export interface ExploreShapeContext {
  /** Acting persona's observed non-secret tenant headers (lower-cased name -> value). */
  readonly tenantHeaders?: Readonly<Record<string, string>>
}

/**
 * The acting persona's observed tenant-context headers from the run ledger (first observed value per header name).
 * Credential-shaped header names never qualify; anonymous calls carry none.
 */
export function tenantHeaderDefaults(
  ledger: Pick<ExplorePersonaLedgerPort, 'listTenantHeaders'> | undefined,
  persona: string,
): Record<string, string> {
  const out: Record<string, string> = {}
  if (!ledger || !persona) return out
  for (const h of ledger.listTenantHeaders(persona)) {
    const name = h.headerName.trim().toLowerCase()
    if (h.personaId !== persona || !name || isSensitiveHttpHeaderName(name) || name in out) continue
    out[name] = h.value
  }
  return out
}

/**
 * Merge protocol defaults < observed persona tenant headers < caller `opts.headers` (lower-cased) < protocol-mandatory
 * headers. `opts.tenantHeaders: false` opts out of the observed tenant headers.
 */
function shapedRequest(
  args: Record<string, unknown>,
  req: { method: string; path: string; body?: string },
  defaults: Record<string, string>,
  mandatory: Record<string, string> = {},
  shape: ExploreShapeContext = {},
): Record<string, unknown> {
  const opts = asRecord(args.opts) ?? {}
  const callerHeaders = Object.fromEntries(
    Object.entries(asRecord(opts.headers) ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
  )
  const tenant = opts.tenantHeaders === false ? {} : (shape.tenantHeaders ?? {})
  const out: Record<string, unknown> = {
    ...req,
    headers: { ...defaults, ...tenant, ...callerHeaders, ...mandatory },
  }
  const persona = nonEmpty(args.persona)
  if (persona) out.persona = persona
  for (const k of PASSTHROUGH_OPT_KEYS) if (opts[k] !== undefined) out[k] = opts[k]
  return out
}

/**
 * `ctx.nextAction(exportNameOrId, args, opts?)`: resolve an export name OR action id against the host catalog
 * (static/live Server Actions, then observed invocations) to `{ actionId, path }`; `opts.path` overrides the page.
 * The legacy `(persona, path, actionId, args, opts)` form arrives already resolved and passes through.
 */
export function resolveNextActionArgs(
  args: Record<string, unknown>,
  surface: readonly ExploreSurfaceServerAction[],
  observed: readonly ObservedServerAction[],
): Record<string, unknown> {
  const ref = nonEmpty(args.action)
  if (!ref) return args
  const opts = asRecord(args.opts) ?? {}
  const entry = surface.find(a => a.actionId === ref) ?? surface.find(a => a.exportName === ref)
  const actionId = entry?.actionId ?? (ACTION_ID_SHAPE.test(ref) ? ref : '')
  const seen = observed.find(o => o.actionId === actionId)
  if (!actionId || (!entry && !seen && !nonEmpty(opts.path))) {
    const known = surface.map(a => a.exportName ?? a.actionId).slice(0, MAX_HINT_ACTIONS)
    throw new Error(
      `ctx.nextAction could not resolve "${ref}" to a Server Action (known: ${known.join(', ') || 'none'}; ` +
        'pass opts.path with a raw action id).',
    )
  }
  const path = nonEmpty(opts.path) || entry?.page || seen?.path || '/'
  const persona = opts.persona === undefined ? args.persona : opts.persona
  return { persona, path, actionId, actionArgs: args.actionArgs, opts }
}

/** Next.js Server Action: POST to the page path with the `next-action` id and a JSON-array argument body. */
export function shapeNextAction(
  args: Record<string, unknown>,
  shape: ExploreShapeContext = {},
): Record<string, unknown> {
  const actionId = nonEmpty(args.actionId)
  if (!ACTION_ID_SHAPE.test(actionId))
    throw new Error(
      'ctx.nextAction requires an opaque actionId (1-128 URL-safe chars; see ctx.actions()).',
    )
  const list =
    args.actionArgs === undefined
      ? []
      : Array.isArray(args.actionArgs)
        ? args.actionArgs
        : [args.actionArgs]
  return shapedRequest(
    args,
    { method: 'POST', path: nonEmpty(args.path) || '/', body: JSON.stringify(list) },
    { accept: 'text/x-component', 'content-type': 'text/plain;charset=UTF-8' },
    { 'next-action': actionId },
    shape,
  )
}

/**
 * tRPC: queries are GET `<base>/<proc>?input=<json>`; mutations (`opts.mutation` or `opts.method: 'POST'`) POST
 * JSON. `opts.base` / `opts.superjson` default to the target's resolved mount and SuperJSON convention.
 */
export function shapeTrpc(
  args: Record<string, unknown>,
  surface: ExploreProtocolSurface | undefined,
  shape: ExploreShapeContext = {},
): Record<string, unknown> {
  const opts = asRecord(args.opts) ?? {}
  const procedure = nonEmpty(args.procedure)
  const fullPath = procedure.startsWith('/')
  if (!fullPath && !TRPC_PROCEDURE_SHAPE.test(procedure))
    throw new Error(
      'ctx.trpc requires a procedure name (e.g. "router.proc") or a full /.../trpc/<proc> path.',
    )
  const mount = nonEmpty(opts.base) || nonEmpty(surface?.trpcMount) || DEFAULT_TRPC_BASE
  const path = fullPath ? procedure : `${mount.replace(/\/+$/, '')}/${procedure}`
  const superjson =
    typeof opts.superjson === 'boolean' ? opts.superjson : surface?.trpcSuperjson === true
  const input = args.input === undefined ? undefined : superjson ? { json: args.input } : args.input
  const mutation = opts.mutation === true || nonEmpty(opts.method).toUpperCase() === 'POST'
  if (mutation) {
    const body = input === undefined ? undefined : JSON.stringify(input)
    return shapedRequest(
      args,
      { method: 'POST', path, ...(body !== undefined ? { body } : {}) },
      { 'content-type': 'application/json' },
      {},
      shape,
    )
  }
  const sep = path.includes('?') ? '&' : '?'
  const query =
    input === undefined ? '' : `${sep}input=${encodeURIComponent(JSON.stringify(input))}`
  const get = { method: 'GET', path: path + query }
  return shapedRequest(args, get, { accept: 'application/json' }, {}, shape)
}

/** GraphQL: POST JSON `{ query, variables, operationName }` (or GET query params with `opts.method: 'GET'`). */
export function shapeGql(
  args: Record<string, unknown>,
  shape: ExploreShapeContext = {},
): Record<string, unknown> {
  const opts = asRecord(args.opts) ?? {}
  const query = typeof args.query === 'string' ? args.query : ''
  if (!query.trim()) throw new Error('ctx.gql requires a GraphQL document string.')
  const path = nonEmpty(args.endpoint) || DEFAULT_GRAPHQL_ENDPOINT
  const variables =
    args.variables === undefined || args.variables === null ? undefined : args.variables
  const operationName = nonEmpty(opts.operationName) || undefined
  const accept = { accept: 'application/graphql-response+json, application/json' }
  if (nonEmpty(opts.method).toUpperCase() === 'GET') {
    const params = new URLSearchParams({ query })
    if (variables !== undefined) params.set('variables', JSON.stringify(variables))
    if (operationName) params.set('operationName', operationName)
    const sep = path.includes('?') ? '&' : '?'
    return shapedRequest(args, { method: 'GET', path: `${path}${sep}${params}` }, accept, {}, shape)
  }
  const body = JSON.stringify({
    query,
    ...(variables !== undefined ? { variables } : {}),
    ...(operationName ? { operationName } : {}),
  })
  return shapedRequest(
    args,
    { method: 'POST', path, body },
    { ...accept, 'content-type': 'application/json' },
    {},
    shape,
  )
}

/** One captured request (and optional response) frame used for protocol-convention detection. */
export interface ExploreProtocolFrame {
  readonly method: string
  readonly pathAndQuery: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | null
  readonly responseBody?: string | null
  readonly transport?: string
}

const isSuperjsonEnvelope = (v: unknown): boolean =>
  v !== null &&
  typeof v === 'object' &&
  !Array.isArray(v) &&
  'json' in v &&
  Object.keys(v).every(k => k === 'json' || k === 'meta')

/** tRPC response `{ result: { data: { json, meta? } } }` (single or batched array). */
function responseIsSuperjson(body: string | null | undefined): boolean {
  if (!body || body.length > MAX_DETECT_RESPONSE_BYTES) return false
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return false
  }
  const first = Array.isArray(parsed) ? parsed[0] : parsed
  return isSuperjsonEnvelope(asRecord(asRecord(asRecord(first)?.result)?.data))
}

/** Slot-codec verdict for one frame: `true` SuperJSON, `false` plain tRPC, `null` not tRPC / no payload signal. */
function frameSuperjson(frame: ExploreProtocolFrame): boolean | null {
  let tree: ReturnType<typeof decodeWireEnvelope>
  try {
    tree = decodeWireEnvelope({
      method: frame.method,
      path: frame.pathAndQuery,
      ...(frame.headers ? { headers: frame.headers } : {}),
      ...(typeof frame.body === 'string' ? { body: frame.body } : {}),
      ...(frame.transport ? { transport: frame.transport } : {}),
    })
  } catch {
    return null
  }
  const trpc = tree.framing.trpc
  // A payload-free tRPC call (no `input`) has no request framing; its transport still comes from the shared decoder.
  const isTrpc =
    Boolean(trpc) ||
    frame.transport === 'trpc' ||
    decodeProtocolRequest({
      origin: 'http://frame.invalid',
      method: frame.method,
      path: frame.pathAndQuery,
    }).transport === 'trpc'
  if (!isTrpc) return null
  if (trpc?.superjson || responseIsSuperjson(frame.responseBody)) return true
  const hasPayload = tree.leaves.some(l => l.location !== 'path') || Boolean(frame.responseBody)
  return hasPayload ? false : null
}

/**
 * SuperJSON detection over captured tRPC frames: `true` when any frame carries the `{ json, meta? }` envelope (request
 * `input` / body, single or batched, or the response `result.data`), `false` when tRPC frames with payloads exist and
 * none do, `undefined` when no tRPC frame carries a signal.
 */
export function detectTrpcSuperjson(frames: Iterable<ExploreProtocolFrame>): boolean | undefined {
  let sawPlain = false
  for (const frame of frames) {
    const verdict = frameSuperjson(frame)
    if (verdict === true) return true
    if (verdict === false) sawPlain = true
  }
  return sawPlain ? false : undefined
}

/** Catalog rows for `ctx.actions()` (Server Actions with export/page/param shape, tRPC procedures, GraphQL ops). */
export function catalogActionSummaries(surface: ExploreProtocolSurface): ExploreActionSummary[] {
  const mount = (nonEmpty(surface.trpcMount) || DEFAULT_TRPC_BASE).replace(/\/+$/, '')
  const actions = (surface.serverActions ?? []).map(a => {
    const page = nonEmpty(a.page) || '/'
    const opId = `next-action:${a.actionId}`
    return {
      transport: 'next-action' as const,
      operationKey: `POST ${page}#${opId}`,
      opId,
      method: 'POST',
      path: page,
      source: 'catalog' as const,
      actionId: a.actionId,
      ...(a.exportName ? { exportName: a.exportName } : {}),
      ...(a.page ? { page: a.page } : {}),
      ...(a.paramShape !== undefined ? { paramShape: a.paramShape } : {}),
    }
  })
  const trpc = (surface.trpcProcedures ?? []).map(p => {
    const method = p.kind === 'mutation' ? 'POST' : 'GET'
    const path = nonEmpty(p.path) || `${mount}/${p.procedure}`
    return {
      transport: 'trpc' as const,
      operationKey: `${method} ${path}`,
      opId: p.procedure,
      method,
      path,
      source: 'catalog' as const,
      ...(p.kind ? { operationType: p.kind } : {}),
    }
  })
  const gql = (surface.graphqlOperations ?? []).map(o => ({
    transport: 'graphql' as const,
    operationKey: `POST ${o.mount}#${o.type}:${o.field}`,
    opId: `${o.type}:${o.field}`,
    method: 'POST',
    path: o.mount,
    source: 'catalog' as const,
    operationType: o.type,
  }))
  return [...actions, ...trpc, ...gql]
}

/**
 * `ctx.ids(persona?)`: host-known resource ids + observed tenant headers per persona (ledger entries only; the
 * ledger never stores credentials). `perPersonaCap` bounds the rows listed per persona (truncation surfaced).
 */
export function personaIdsView(
  ledger: ExplorePersonaLedgerPort | undefined,
  handles: readonly string[],
  persona: string,
  perPersonaCap: number,
): unknown {
  const targets = persona ? [persona] : handles
  let truncated = false
  const personas = targets.map(handle => {
    const entries = ledger?.query({ ownerPersona: handle }) ?? []
    if (entries.length > perPersonaCap) truncated = true
    const ids = entries.slice(0, perPersonaCap).map(e => ({
      resourceId: e.resourceId,
      entityKind: e.entityKind,
      fieldName: e.fieldName,
      tenant: e.tenant,
      ...(e.origin ? { origin: e.origin } : {}),
    }))
    const tenantHeaders = (ledger?.listTenantHeaders(handle) ?? [])
      .filter(h => h.personaId === handle)
      .map(h => ({ headerName: h.headerName, value: h.value, tenant: h.tenant }))
    return { persona: handle, ids, tenantHeaders }
  })
  return { personas, truncated, ledgerAvailable: ledger !== undefined }
}
