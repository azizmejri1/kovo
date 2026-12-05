/**
 * Council 17 Phase 2A — non-verdict exploration mode of `VerifyRpcServer` (`ExploreRpcServer`).
 *
 * Serves the `run_sandbox_script` REPL contract (`ctx.http`, `ctx.browser`, `ctx.race`, `ctx.oast`,
 * `ctx.canary`, `ctx.deriveCredential`, `ctx.repos.read`, `ctx.repos.list`) over the same Unix-socket
 * JSON-RPC transport, token/nonce gate, `RequestBroker` + grant scope, and host-side persona credential
 * injection as the verification bridge. Zero credentials ever enter the `--network none` container.
 *
 * Zero-ceremony helper SDK (all host-side, all routed through the same broker path as `ctx.http`):
 * `ctx.personas()` (secret-free persona list), `ctx.world()` (origins / observed routes / recent exchange
 * ids from this server's transcript or the run `HostFactLog`), `ctx.actions()` (Server Actions, tRPC
 * procedures, GraphQL operations decoded from recorded exchanges by the shared protocol decoder),
 * `ctx.nextAction` / `ctx.trpc` / `ctx.gql` (protocol-correct request shaping done HERE, never in the
 * container, then dispatched via `handleHttp`), and `ctx.seal(exchangeId, jsonPath)` (mints a sealed
 * `cap:` handle via `handleCapabilitySeal`; the raw value never crosses back to the script).
 *
 * Exploration never adjudicates: every verdict-bearing operation (`prove.*`, `composite.verify`,
 * `capability.seal`, `async.awaitResult`, raw `transcript` reads) is refused, so a script can never burn a
 * `VerdictGate` strike or a verify-script cap. Every broker exchange is captured verbatim under its real
 * host transcript id (`hostExchangeId`), mirrored into the run's `HostFactLog`, and counted on the
 * `swarm.repl.broker_exchanges_recorded` seam edge (C17-E5).
 *
 * Owner calls from the home tenant are auto-tagged `arm: 'setup'` (seeding the caller's own data is setup,
 * not a probe) unless the script set an explicit arm.
 *
 * Cross-tenant persona-grant guard: a privileged (owner/admin) persona of tenant X may not send a create/replace write
 * naming another tenant's scan persona (`cross_tenant_persona_invite_blocked`): that legitimately grants tenant Y a
 * relation inside X and poisons multi-tenant isolation for the rest of the run. Any such 2xx grant that still reaches
 * the target (e.g. via `ctx.browser`) taints the `(X -> Y)` pair on the run `HostFactLog`.
 */
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { relative, resolve, sep } from 'node:path'
import type { HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { redact } from '../../redact.ts'
import { asRecord } from '../../verify-claims.ts'
import {
  crossTenantPersonaGrant,
  isGrantorPrivilege,
  markTenantPairTainted,
  scanPersonaIdentityIndex,
  type ScanPersonaIdentityIndex,
} from '../compiler/trace-witness-replayer.ts'
import type { VerifyTranscriptRecord } from '../../verify-claims.ts'
import { VerifyRpcServer } from './verify-rpc.ts'
import type { VerifyRpcSessionOptions, RpcPayload } from './verify-rpc-types.ts'

export const SWARM_REPL_BROKER_EXCHANGES_RECORDED = 'swarm.repl.broker_exchanges_recorded'
export const CROSS_TENANT_PERSONA_INVITE_BLOCKED = 'cross_tenant_persona_invite_blocked'
const EXPLORE_RPC_MODE = 'explore'

/** Exploration RPC surface (the container-side `ctx` prelude calls exactly these ops). */
const EXPLORE_RPC_OPS = [
  'ctx.hello',
  'ctx.http',
  'ctx.browser',
  'ctx.race',
  'ctx.oast',
  'ctx.canary',
  'ctx.deriveCredential',
  'ctx.repos.read',
  'ctx.repos.list',
  'ctx.personas',
  'ctx.world',
  'ctx.actions',
  'ctx.nextAction',
  'ctx.trpc',
  'ctx.gql',
  'ctx.seal',
] as const
export type ExploreRpcOp = (typeof EXPLORE_RPC_OPS)[number]

const EXPLORE_OP_SET: ReadonlySet<string> = new Set(EXPLORE_RPC_OPS)
const RECORDED_OPS: ReadonlySet<string> = new Set(['http', 'http2', 'race', 'browser'])
const EXPLICIT_ARM_KEYS = ['arm', 'sessionGroupRole'] as const
const MAX_REPO_READ_BYTES = 256 * 1024
// kovo-cap: render:per-exchange body preview in the model-facing exchange list (scripts get full bodies)
const BODY_PREVIEW_CHARS = 2048
// kovo-cap: physical:REPO_DIR_LIST_OOM_GUARD
const MAX_REPO_LIST_ENTRIES = 500
// kovo-cap: render:echoed unsupported-op label in the RPC error
const MAX_SAFE_OP_CHARS = 40
// kovo-cap: physical:per-call decode window over the newest recorded exchanges (ctx.world / ctx.actions)
const MAX_OBSERVED_SCAN = 2000
// kovo-cap: render:distinct routes / actions listed to the script
const MAX_WORLD_ROUTES = 200
// kovo-cap: render:newest exchange ids listed by ctx.world()
const MAX_RECENT_EXCHANGES = 25
const ACTION_TRANSPORTS: ReadonlySet<ProtocolTransport> = new Set([
  'next-action',
  'trpc',
  'graphql',
])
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

export interface ExploreSeamEvent {
  readonly name: typeof SWARM_REPL_BROKER_EXCHANGES_RECORDED
  readonly count: number
  readonly op: ExploreRpcOp
}

export interface ExploreRpcServerOptions extends VerifyRpcSessionOptions {
  /** Run fact log every broker exchange is mirrored into (keyed by its real host exchange id). */
  readonly factLog?: HostFactLog
  /** Home tenant of the exploring principal: its personas' calls auto-tag as `arm: 'setup'`. */
  readonly homeTenant?: string | null
  /** Persona handles that own the home tenant's objects (auto-tagged `arm: 'setup'`). */
  readonly ownerPersonas?: readonly string[]
  /** Host directory served read-only via `ctx.repos.*` (path-contained; never writable). */
  readonly reposDir?: string
  readonly onSeamEvent?: (event: ExploreSeamEvent) => void
}

/** One broker exchange as returned to the exploring script / model (worker-scrubbed). */
export interface ExploreExchangeSummary {
  readonly hostExchangeId: string
  readonly op: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number | null
  readonly persona: string | null
  readonly arm: string | null
  readonly headers: Record<string, string>
  readonly bodyPreview: string
  readonly error?: string
}

/** `ctx.personas()` entry: identity labels only (never secrets, headers, or cookies). */
interface ExplorePersonaSummary {
  readonly handle: string
  readonly roleLabel: string | null
  readonly tenantRef: string | null
  readonly privilege: string | null
}

/** `ctx.actions()` entry: one protocol operation decoded from a recorded exchange. */
interface ExploreActionSummary {
  readonly transport: ProtocolTransport
  readonly operationKey: string
  readonly opId: string
  readonly method: string
  readonly path: string
}

/** Host-recorded request plane needed to describe the observed world (fact log or own transcript). */
interface ObservedRequest {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly persona: string | null
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
}

/** Newest-last decode window plus explicit truncation facts (a `MAX_OBSERVED_SCAN` hit is never silent). */
interface ObservedScan {
  readonly items: readonly ObservedRequest[]
  readonly totalObserved: number
  readonly truncated: boolean
}

/** Structured scan-cap telemetry echoed by `ctx.world()` / `ctx.actions()`. */
const observedScanTelemetry = (scan: ObservedScan) => ({
  totalObservedExchanges: scan.totalObserved,
  scannedObservedExchanges: scan.items.length,
  truncatedObservedExchanges: scan.truncated ? scan.totalObserved - scan.items.length : 0,
})

const nonEmpty = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

/** Merge protocol defaults < caller `opts.headers` (lower-cased) < protocol-mandatory headers. */
function shapedRequest(
  args: Record<string, unknown>,
  req: { method: string; path: string; body?: string },
  defaults: Record<string, string>,
  mandatory: Record<string, string> = {},
): Record<string, unknown> {
  const opts = asRecord(args.opts) ?? {}
  const callerHeaders = Object.fromEntries(
    Object.entries(asRecord(opts.headers) ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
  )
  const out: Record<string, unknown> = {
    ...req,
    headers: { ...defaults, ...callerHeaders, ...mandatory },
  }
  const persona = nonEmpty(args.persona)
  if (persona) out.persona = persona
  for (const k of PASSTHROUGH_OPT_KEYS) if (opts[k] !== undefined) out[k] = opts[k]
  return out
}

/** Next.js Server Action: POST to the page path with the `next-action` id and a JSON-array argument body. */
function shapeNextAction(args: Record<string, unknown>): Record<string, unknown> {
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
  )
}

/** tRPC: queries are GET `<base>/<proc>?input=<json>`; mutations (`opts.mutation` or `opts.method: 'POST'`) POST JSON. */
function shapeTrpc(args: Record<string, unknown>): Record<string, unknown> {
  const opts = asRecord(args.opts) ?? {}
  const procedure = nonEmpty(args.procedure)
  const fullPath = procedure.startsWith('/')
  if (!fullPath && !TRPC_PROCEDURE_SHAPE.test(procedure))
    throw new Error(
      'ctx.trpc requires a procedure name (e.g. "router.proc") or a full /.../trpc/<proc> path.',
    )
  const base = (nonEmpty(opts.base) || DEFAULT_TRPC_BASE).replace(/\/+$/, '')
  const path = fullPath ? procedure : `${base}/${procedure}`
  const input =
    args.input === undefined
      ? undefined
      : opts.superjson === true
        ? { json: args.input }
        : args.input
  const mutation = opts.mutation === true || nonEmpty(opts.method).toUpperCase() === 'POST'
  if (mutation) {
    const body = input === undefined ? undefined : JSON.stringify(input)
    return shapedRequest(
      args,
      { method: 'POST', path, ...(body !== undefined ? { body } : {}) },
      { 'content-type': 'application/json' },
    )
  }
  const sep = path.includes('?') ? '&' : '?'
  const query =
    input === undefined ? '' : `${sep}input=${encodeURIComponent(JSON.stringify(input))}`
  return shapedRequest(args, { method: 'GET', path: path + query }, { accept: 'application/json' })
}

/** GraphQL: POST JSON `{ query, variables, operationName }` (or GET query params with `opts.method: 'GET'`). */
function shapeGql(args: Record<string, unknown>): Record<string, unknown> {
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
    return shapedRequest(args, { method: 'GET', path: `${path}${sep}${params}` }, accept)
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
  )
}

/** Deterministic capability slot name from a selector path (handle-safe charset). */
function sealSlotOf(jsonPath: string): string {
  const slot = jsonPath
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 48)
  return slot || 'value'
}

export class ExploreRpcServer extends VerifyRpcServer {
  private readonly explore: ExploreRpcServerOptions
  private readonly exchangeLog: ExploreExchangeSummary[] = []
  private readonly recordedIds = new Set<string>()
  /** `exchangeId + jsonPath` → minted handle, so re-sealing the same value is idempotent (bounded by seal budgets). */
  private readonly sealedSelectors = new Map<string, string>()
  private readonly ownerSet: ReadonlySet<string>
  private readonly identities: ScanPersonaIdentityIndex

  constructor(options: ExploreRpcServerOptions) {
    super(options)
    this.explore = options
    this.ownerSet = new Set(options.ownerPersonas ?? [])
    this.identities = scanPersonaIdentityIndex(options.grant.personas?.values())
  }

  /** Monotonic position in the exchange log (pass to `exchangesSince` to slice one script run). */
  get exchangeCursor(): number {
    return this.exchangeLog.length
  }

  /** Re-scrubbed on read so values sealed after an exchange was recorded never leak in its preview. */
  exchangesSince(cursor: number): ExploreExchangeSummary[] {
    return this.exchangeLog.slice(Math.max(0, cursor)).map(e => this.scrubRecord(e))
  }

  /** Worker-plane redaction (persona secrets, sealed capabilities, generic secret shapes) for caller output. */
  redactForCaller(text: string): string {
    return redact(this.scrub(text))
  }

  protected override async dispatch(payload: RpcPayload, nonce: string): Promise<unknown> {
    const op = typeof payload.op === 'string' ? payload.op : ''
    if (!EXPLORE_OP_SET.has(op)) {
      const safeOp = op && op.length <= MAX_SAFE_OP_CHARS ? op : '<invalid>'
      throw new Error(
        `Exploration RPC does not serve "${this.scrub(safeOp)}" (exploration never adjudicates; ` +
          `use ${EXPLORE_RPC_OPS.join(', ')}).`,
      )
    }
    const exploreOp = op as ExploreRpcOp
    const args = asRecord(payload.args) ?? {}
    try {
      return await this.dispatchExplore(exploreOp, args, nonce)
    } finally {
      this.collectExchanges(exploreOp)
    }
  }

  private async dispatchExplore(
    op: ExploreRpcOp,
    args: Record<string, unknown>,
    nonce: string,
  ): Promise<unknown> {
    switch (op) {
      case 'ctx.hello':
        return {
          mode: EXPLORE_RPC_MODE,
          runId: this.options.runId,
          targetOrigins: this.options.targetOrigins ?? [],
          ops: EXPLORE_RPC_OPS,
        }
      case 'ctx.http':
        this.guardPersonaGrant(args)
        return args.http2 === true
          ? this.handleHttp2(this.withAutoArm(args), nonce)
          : this.handleHttp(this.withAutoArm(args), nonce, 'http')
      case 'ctx.browser':
        return this.handleBrowser(args, nonce)
      case 'ctx.race': {
        const reqs = Array.isArray(args.requests) ? args.requests : []
        for (const r of reqs) if (asRecord(r)) this.guardPersonaGrant(asRecord(r)!)
        const tagged = reqs.map(r => (asRecord(r) ? this.withAutoArm(asRecord(r)!) : r))
        return this.handleRace({ ...args, requests: tagged }, nonce)
      }
      case 'ctx.oast':
        return this.handleOob(args)
      case 'ctx.canary':
        return this.handleMintTenancyCanary(args)
      case 'ctx.deriveCredential':
        return this.deriveCredential(args, nonce)
      case 'ctx.repos.read':
        return this.readRepoFile(args)
      case 'ctx.repos.list':
        return this.listRepoDir(args)
      case 'ctx.personas':
        return this.listPersonas()
      case 'ctx.world':
        return this.describeWorld()
      case 'ctx.actions':
        return this.listActions()
      case 'ctx.nextAction':
        return this.handleHttp(this.guarded(shapeNextAction(args)), nonce, 'http')
      case 'ctx.trpc':
        return this.handleHttp(this.guarded(shapeTrpc(args)), nonce, 'http')
      case 'ctx.gql':
        return this.handleHttp(this.guarded(shapeGql(args)), nonce, 'http')
      case 'ctx.seal':
        return this.sealSelector(args, nonce)
    }
  }

  private listPersonas(): ExplorePersonaSummary[] {
    return [...(this.options.grant.personas?.values() ?? [])].map(p => ({
      handle: p.handle,
      roleLabel: p.roleLabel ?? null,
      tenantRef: p.tenantRef ?? null,
      privilege: p.privilege ?? null,
    }))
  }

  /** Newest-last request plane: the run `HostFactLog` (superset of this server's exchanges) else own transcript. */
  private observedRequests(): ObservedScan {
    const log = this.explore.factLog
    const all: ObservedRequest[] = log
      ? log.orderedExchanges().map(f => ({
          id: f.exchangeId,
          origin: f.origin,
          method: f.method,
          pathAndQuery: f.pathAndQuery,
          status: f.status,
          persona: f.actor,
          headers: f.requestHeaders,
          body: f.rawRequestBody,
        }))
      : this.transcript.list().flatMap(rec =>
          RECORDED_OPS.has(rec.op) && rec.request
            ? [
                {
                  id: rec.exchangeId,
                  origin: rec.request.origin,
                  method: rec.request.method,
                  pathAndQuery: rec.request.pathAndQuery,
                  status: rec.response?.status ?? null,
                  persona: rec.request.personaHandle ?? null,
                  headers: rec.request.headers,
                  body: this.exchangeProvenance.get(rec.exchangeId)?.rawRequestBody ?? null,
                },
              ]
            : [],
        )
    const totalObserved = all.length
    const truncated = totalObserved > MAX_OBSERVED_SCAN
    // Scan-cap hits are surfaced (never silent): callers echo totalObserved / truncatedObservedExchanges.
    return { items: truncated ? all.slice(-MAX_OBSERVED_SCAN) : all, totalObserved, truncated }
  }

  private decodeObserved(req: ObservedRequest) {
    return decodeProtocolRequest({
      origin: req.origin,
      method: req.method,
      path: req.pathAndQuery,
      headers: req.headers,
      ...(req.body !== null ? { body: req.body } : {}),
    })
  }

  /** Compact, caller-redacted map of what the run has observed so far (no bodies, no credentials). */
  private describeWorld(): unknown {
    const scan = this.observedRequests()
    const observed = scan.items
    const origins = new Set<string>(this.options.targetOrigins ?? [])
    const routes = new Set<string>()
    let routesTruncated = false
    for (const req of observed) {
      origins.add(req.origin)
      const { key } = this.decodeObserved(req)
      const route = `${key.method} ${key.pathTemplate}`
      if (routes.has(route)) continue
      if (routes.size >= MAX_WORLD_ROUTES) routesTruncated = true
      else routes.add(route)
    }
    const recentExchanges = observed.slice(-MAX_RECENT_EXCHANGES).map(req => ({
      hostExchangeId: req.id,
      method: req.method,
      path: this.redactForCaller(req.pathAndQuery),
      status: req.status,
      persona: req.persona,
    }))
    return this.scrubRecord({
      targetOrigins: this.options.targetOrigins ?? [],
      origins: [...origins],
      personas: this.listPersonas().map(p => p.handle),
      exchangeCount: scan.totalObserved,
      ...observedScanTelemetry(scan),
      routes: [...routes].map(r => this.redactForCaller(r)),
      routesTruncated,
      recentExchanges,
    })
  }

  /** Server Actions / tRPC procedures / GraphQL operations decoded from recorded exchanges (deduped by key). */
  private listActions(): unknown {
    const seen = new Map<string, ExploreActionSummary>()
    let truncated = false
    const scan = this.observedRequests()
    for (const req of scan.items) {
      const decoded = this.decodeObserved(req)
      if (!ACTION_TRANSPORTS.has(decoded.transport) || seen.has(decoded.operationKey)) continue
      if (seen.size >= MAX_WORLD_ROUTES) {
        truncated = true
        continue
      }
      seen.set(decoded.operationKey, {
        transport: decoded.transport,
        operationKey: this.redactForCaller(decoded.operationKey),
        opId: this.redactForCaller(decoded.opId),
        method: decoded.key.method,
        path: this.redactForCaller(req.pathAndQuery.split('?')[0] ?? '/'),
      })
    }
    return this.scrubRecord({
      actions: [...seen.values()],
      truncated,
      ...observedScanTelemetry(scan),
    })
  }

  /** `ctx.seal(exchangeId, jsonPath)` → host-sealed `cap:` handle via `handleCapabilitySeal`; never the raw value. */
  private sealSelector(args: Record<string, unknown>, nonce: string): unknown {
    const exchangeId = nonEmpty(args.exchangeId)
    const jsonPath = nonEmpty(args.jsonPath)
    if (!exchangeId || !jsonPath)
      throw new Error(
        'ctx.seal(exchangeId, jsonPath) requires a hostExchangeId and a JSON path selector.',
      )
    const memoKey = `${exchangeId}\u0000${jsonPath}`
    const known = this.sealedSelectors.get(memoKey)
    if (known) return { handle: known, exchangeId, jsonPath }
    const sealed = asRecord(
      this.handleCapabilitySeal({ exchangeId, jsonPath, slot: sealSlotOf(jsonPath) }, nonce),
    )
    const handle = typeof sealed?.handle === 'string' ? sealed.handle : ''
    if (!handle) throw new Error('ctx.seal could not mint a capability handle.')
    this.sealedSelectors.set(memoKey, handle)
    return { handle, exchangeId, jsonPath }
  }

  private deriveCredential(args: Record<string, unknown>, nonce: string): unknown {
    const kind = typeof args.kind === 'string' ? args.kind : 'hmac'
    if (kind === 'hmac') return this.handleCryptoHmacSign(args, nonce)
    if (kind === 'hash') return this.handleCryptoHash(args, nonce)
    if (kind === 'jwt') return this.handleCryptoJwtSign(args, nonce)
    throw new Error('ctx.deriveCredential kind must be "hmac", "hash", or "jwt".')
  }

  private guarded(args: Record<string, unknown>): Record<string, unknown> {
    this.guardPersonaGrant(args)
    return this.withAutoArm(args)
  }

  /** Caller persona's tenant + grantor privilege (typed privilege, explicit owner set, or home-tenant owner). */
  private grantorOf(handle: string): { tenant: string | null; privileged: boolean } | null {
    const persona = handle ? this.options.grant.personas?.get(handle) : undefined
    if (!persona) return null
    const owner = this.ownerSet.has(handle)
    const tenant = persona.tenantRef ?? (owner ? (this.explore.homeTenant ?? null) : null)
    return { tenant, privileged: owner || isGrantorPrivilege(persona.privilege) }
  }

  /** Refuse (0 egress) a privileged create/replace write that names another tenant's scan persona. */
  private guardPersonaGrant(args: Record<string, unknown>): void {
    const handle = nonEmpty(args.persona) || nonEmpty(args.as)
    const grantor = this.grantorOf(handle)
    if (!grantor) return
    const body =
      typeof args.body === 'string'
        ? args.body
        : args.json !== undefined
          ? JSON.stringify(args.json)
          : null
    const grant = crossTenantPersonaGrant(
      {
        method: nonEmpty(args.method) || 'GET',
        pathAndQuery: nonEmpty(args.path) || nonEmpty(args.url) || '/',
        body,
        actorTenant: grantor.tenant,
        actorPrivileged: grantor.privileged,
      },
      this.identities,
    )
    if (!grant) return
    throw new Error(
      `${CROSS_TENANT_PERSONA_INVITE_BLOCKED}: privileged persona "${handle}" of tenant ${grant.grantorTenant} may not ` +
        `invite/add scan persona "${grant.granteeHandle}" of tenant ${grant.granteeTenant} (it legitimately grants ` +
        `cross-tenant access and poisons multi-tenant isolation for the rest of the run). Test unauthorized ` +
        `cross-tenant membership from the attacker persona of tenant ${grant.granteeTenant} instead.`,
    )
  }

  /** Taint `(grantor -> grantee)` on the run fact log when a cross-tenant persona grant reached the target (2xx). */
  private taintPersonaGrant(rec: VerifyTranscriptRecord, body: string | null): void {
    const log = this.explore.factLog
    const status = rec.response?.status ?? 0
    if (!log || !rec.request || status < 200 || status >= 300) return
    const grantor = this.grantorOf(rec.request.personaHandle ?? '')
    if (!grantor) return
    const grant = crossTenantPersonaGrant(
      {
        method: rec.request.method,
        pathAndQuery: rec.request.pathAndQuery,
        body,
        actorTenant: grantor.tenant,
        actorPrivileged: grantor.privileged,
      },
      this.identities,
    )
    if (grant) markTenantPairTainted(log, grant.grantorTenant, grant.granteeTenant, rec.exchangeId)
  }

  /** Home-tenant owner calls default to `arm: 'setup'`; an explicit arm/sessionGroupRole always wins. */
  private withAutoArm(args: Record<string, unknown>): Record<string, unknown> {
    if (EXPLICIT_ARM_KEYS.some(k => args[k] !== undefined)) return args
    const handle =
      (typeof args.persona === 'string' && args.persona.trim()) ||
      (typeof args.as === 'string' && args.as.trim()) ||
      ''
    if (!handle) return args
    const persona = this.options.grant.personas?.get(handle)
    if (!persona) return args
    const home = this.explore.homeTenant ?? null
    const isHomeOwner =
      this.ownerSet.has(handle) || (home !== null && (persona.tenantRef ?? null) === home)
    return isHomeOwner ? { ...args, arm: 'setup' } : args
  }

  /** Sweep new transcript records into the exchange log + `HostFactLog`, then emit the C17-E5 seam edge. */
  private collectExchanges(op: ExploreRpcOp): void {
    let count = 0
    for (const rec of this.transcript.list()) {
      if (this.recordedIds.has(rec.exchangeId) || !RECORDED_OPS.has(rec.op) || !rec.request)
        continue
      this.recordedIds.add(rec.exchangeId)
      this.exchangeLog.push(this.summarize(rec))
      this.mirrorToFactLog(rec)
      count += 1
    }
    if (count > 0)
      this.explore.onSeamEvent?.({ name: SWARM_REPL_BROKER_EXCHANGES_RECORDED, count, op })
  }

  private summarize(rec: VerifyTranscriptRecord): ExploreExchangeSummary {
    const req = rec.request!
    const raw = this.rawBodies.get(rec.exchangeId) ?? this.transcript.body(rec.exchangeId) ?? ''
    const rawHeaders = this.rawResponseHeaders.get(rec.exchangeId) ?? rec.response?.headers ?? {}
    return this.scrubRecord({
      hostExchangeId: rec.exchangeId,
      op: rec.op,
      origin: req.origin,
      method: req.method,
      path: this.scrub(req.pathAndQuery),
      status: rec.response?.status ?? null,
      persona: req.personaHandle ?? null,
      arm: req.sessionRole ?? null,
      headers: this.egress.sanitizeHttpHeaders(rawHeaders, 'worker_rpc'),
      bodyPreview: redact(this.workerBodyDigest(raw).scrubbedBody.slice(0, BODY_PREVIEW_CHARS)),
      ...(rec.error ? { error: this.scrub(rec.error).slice(0, 300) } : {}),
    })
  }

  private mirrorToFactLog(rec: VerifyTranscriptRecord): void {
    const log = this.explore.factLog
    const req = rec.request
    if (!log || !req || !rec.response) return
    const raw = this.rawBodies.get(rec.exchangeId) ?? this.transcript.body(rec.exchangeId) ?? null
    const prov = this.exchangeProvenance.get(rec.exchangeId)
    this.taintPersonaGrant(rec, prov?.rawRequestBody ?? null)
    log.recordExchange({
      exchangeId: rec.exchangeId,
      op: rec.op,
      origin: req.origin,
      method: req.method,
      pathAndQuery: this.scrubKernel(req.pathAndQuery),
      status: rec.response.status,
      requestHeaders: this.scrubKernelHeaderMap(req.headers),
      ...(prov?.rawRequestBody !== undefined
        ? { rawRequestBody: this.scrubKernel(prov.rawRequestBody) }
        : {}),
      responseHeaders: rec.response.headers,
      rawResponseBody: raw === null ? null : this.scrubKernel(raw),
      actor: req.personaHandle ?? null,
      actorRoleLabel: req.actorRoleLabel ?? null,
      ...(req.actorTenant !== undefined ? { actorTenant: req.actorTenant } : {}),
      ...(req.actorPrivilege ? { actorPrivilege: req.actorPrivilege } : {}),
      sessionRole: req.sessionRole ?? null,
      startedAt: rec.startedAt,
      timestampMs: rec.startedAt,
      durationMs: rec.durationMs,
    })
  }

  private repoRoot(): string {
    const dir = this.explore.reposDir
    if (!dir)
      throw new Error('ctx.repos is unavailable: no repository snapshot is mounted for this run.')
    return realpathSync(dir)
  }

  /** Resolve a caller path strictly inside the repo snapshot (symlink escapes and `..` fail closed). */
  private resolveRepoPath(raw: unknown): { root: string; abs: string; rel: string } {
    const root = this.repoRoot()
    const input = typeof raw === 'string' ? raw.trim() : ''
    if (input.length > 4096 || input.includes('\0')) throw new Error('ctx.repos path is invalid.')
    const stripped = input.startsWith('/repos/')
      ? input.slice('/repos/'.length)
      : input === '/repos'
        ? ''
        : input
    const inside = (p: string): boolean => p === root || p.startsWith(root + sep)
    const lexical = resolve(root, stripped.startsWith('/') ? stripped.slice(1) : stripped)
    if (!inside(lexical)) throw new Error('ctx.repos path escapes the repository snapshot.')
    let abs: string
    try {
      abs = realpathSync(lexical)
    } catch {
      throw new Error(`ctx.repos path not found: ${relative(root, lexical) || '.'}`)
    }
    if (!inside(abs)) throw new Error('ctx.repos path escapes the repository snapshot.')
    return { root, abs, rel: relative(root, abs) }
  }

  private readRepoFile(args: Record<string, unknown>): unknown {
    const { abs, rel } = this.resolveRepoPath(args.path)
    const st = statSync(abs)
    if (!st.isFile()) throw new Error('ctx.repos.read requires a file path.')
    const truncated = st.size > MAX_REPO_READ_BYTES
    const buf = readFileSync(abs).subarray(0, MAX_REPO_READ_BYTES)
    return {
      path: rel,
      bytes: st.size,
      truncated,
      content: this.redactForCaller(buf.toString('utf8')),
    }
  }

  private listRepoDir(args: Record<string, unknown>): unknown {
    const { abs, rel } = this.resolveRepoPath(args.path ?? '')
    if (!statSync(abs).isDirectory()) throw new Error('ctx.repos.list requires a directory path.')
    const all = readdirSync(abs, { withFileTypes: true })
    const entries = all.slice(0, MAX_REPO_LIST_ENTRIES).map(d => ({
      name: d.name,
      kind: d.isDirectory() ? 'dir' : d.isFile() ? 'file' : 'other',
    }))
    return { path: rel, entries, truncated: all.length > entries.length }
  }
}
