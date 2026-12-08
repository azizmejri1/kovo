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
 * Catalog-seeded Turn 1: optional `surface` (static + live Server Actions, tRPC procedures, GraphQL operations,
 * resolved tRPC mount + SuperJSON flag) hydrates `ctx.actions()` / `ctx.nextAction(exportNameOrId, ...)` /
 * `ctx.trpc` framing, and an optional secret-free `personaLedger` backs `ctx.ids(persona?)` and auto-attaches each
 * persona's observed tenant headers to `ctx.nextAction` / `ctx.trpc` / `ctx.gql` / `ctx.replay` (caller headers win).
 * Captured wire (`explore-rpc-captured.ts`): `ctx.captured(filter?)` lists secret-scrubbed concrete templates from the
 * optional `capturedWireStore` (else the host-recorded exchange plane); `ctx.replay(captureId, opts?)` re-sends one
 * host-side through the broker as any persona (fresh credentials + CSRF binding), counted on
 * `autorize.repl.template_replays`. SuperJSON framing unset by the catalog is detected from captured tRPC frames.
 *
 * Owner calls are auto-tagged `arm: 'setup'` (seeding the caller's own data is setup, not a probe) unless the
 * script set an explicit arm: explicit `ownerPersonas` only; with no owner set, home-tenant personas that are not
 * a declared lower role (never a home-tenant member probing intra-tenant RBAC).
 *
 * Cross-tenant persona-grant guard (shared `boundary/cross-tenant-self-grant-guard.ts`, also enforced on broker
 * `http_send` / `matrix_sweep` egress): a possible grantor (owner/admin or undeclared privilege) of tenant X may not
 * send a create/replace write naming another tenant's scan persona (`broker_cross_persona_membership_grant_blocked`,
 * alias `cross_tenant_persona_invite_blocked`): that legitimately grants tenant Y a relation inside X and poisons
 * multi-tenant isolation for the rest of the run. Any such 2xx grant that still reaches
 * the target (e.g. via `ctx.browser`) taints the `(X -> Y)` pair on the run `HostFactLog`.
 */
import {
  assertNoCrossTenantSelfGrant,
  buildSelfGrantGuardIndex,
  CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT,
  CrossTenantSelfGrantBlocked,
  detectCrossTenantSelfGrant,
  selfGrantPersonasOf,
  type SelfGrantGuardIndex,
} from '../../boundary/cross-tenant-self-grant-guard.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { redact } from '../../redact.ts'
import {
  observedScanTelemetry,
  type ObservedRequest,
  type ObservedScan,
} from './explore-rpc-observed.ts'
import { asRecord } from '../../verify-claims.ts'
import {
  LIVE_ACTION_PREMISE_REBOUND_EVENT,
  rebindLiveServerAction,
} from '../inline/role-premise-projection.ts'
import { isGrantorPrivilege, markTenantPairTainted } from '../compiler/trace-witness-replayer.ts'
import type { VerifyTranscriptRecord } from '../../verify-claims.ts'
import {
  assertAuthChannel,
  catalogActionSummaries,
  detectTrpcSuperjson,
  personaIdsView,
  resolveNextActionArgs,
  shapeGql,
  shapeNextAction,
  shapeTrpc,
  tenantHeaderDefaults,
  type ExploreActionSummary,
  type ExplorePersonaLedgerPort,
  type ExploreProtocolSurface,
} from './explore-rpc-protocol.ts'
import {
  AUTORIZE_REPL_TEMPLATE_REPLAYS,
  capturedListView,
  capturedProtocolFrames,
  capturedStoreFromExchanges,
  personaCredentialHeaders,
  prepareCapturedReplay,
  type ExploreCapturedWireStore,
} from './explore-rpc-captured.ts'
import { setupVictimViaFactory, type ExploreEntityFactoryPort } from './explore-rpc-setup-victim.ts'
import { listRepoDir, readRepoFile } from './explore-rpc-repos.ts'
import { VerifyRpcServer } from './verify-rpc.ts'
import type { VerifyRpcSessionOptions, RpcPayload } from './verify-rpc-types.ts'

export const SWARM_REPL_BROKER_EXCHANGES_RECORDED = 'swarm.repl.broker_exchanges_recorded'
export const CROSS_TENANT_PERSONA_INVITE_BLOCKED = 'cross_tenant_persona_invite_blocked'
const EXPLORE_RPC_MODE = 'explore'

/** Exploration RPC surface (the container-side `ctx` prelude calls exactly these ops). */
export const EXPLORE_RPC_OPS = [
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
  'ctx.ids',
  'ctx.captured',
  'ctx.replay',
  'ctx.setupVictim',
] as const
export type ExploreRpcOp = (typeof EXPLORE_RPC_OPS)[number]

const EXPLORE_OP_SET: ReadonlySet<string> = new Set(EXPLORE_RPC_OPS)
const RECORDED_OPS: ReadonlySet<string> = new Set(['http', 'http2', 'race', 'browser'])
const EXPLICIT_ARM_KEYS = ['arm', 'sessionGroupRole'] as const
// kovo-cap: render:per-exchange body preview in the model-facing exchange list (scripts get full bodies)
const BODY_PREVIEW_CHARS = 2048
// kovo-cap: render:echoed unsupported-op label in the RPC error
const MAX_SAFE_OP_CHARS = 40
// kovo-cap: physical:per-call decode window over the newest recorded exchanges (ctx.world / ctx.actions)
const MAX_OBSERVED_SCAN = 8000
// kovo-cap: render:distinct routes / actions listed to the script
const MAX_WORLD_ROUTES = 1000
// kovo-cap: render:newest exchange ids listed by ctx.world()
const MAX_RECENT_EXCHANGES = 25
// kovo-cap: render:host-known resource ids listed per persona by ctx.ids()
const MAX_IDS_PER_PERSONA = 200
const ACTION_TRANSPORTS: ReadonlySet<ProtocolTransport> = new Set([
  'next-action',
  'trpc',
  'graphql',
])
const NEXT_ACTION_OP_PREFIX = 'next-action:'

export type ExploreSeamEvent =
  | {
      readonly name: typeof SWARM_REPL_BROKER_EXCHANGES_RECORDED
      readonly count: number
      readonly op: ExploreRpcOp
    }
  | {
      /** Host-refused cross-tenant persona self-grant (secret-free labels only; `count` = 0 exchanges sent). */
      readonly name: typeof CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT
      readonly count: 0
      readonly op: ExploreRpcOp
      readonly code: string
      readonly grantorHandle: string
      readonly grantorTenant: string
      readonly granteeHandle: string
      readonly granteeTenant: string
    }
  | {
      /** C32: a catalog Server Action export re-bound `count` static role premises onto its live key. */
      readonly name: typeof LIVE_ACTION_PREMISE_REBOUND_EVENT
      readonly count: number
      readonly op: ExploreRpcOp
    }
  | {
      /** One captured template replayed host-side (`count` = 1 replay request). */
      readonly name: typeof AUTORIZE_REPL_TEMPLATE_REPLAYS
      readonly count: 1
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
  /** Static + live protocol catalog (Server Actions, tRPC procedures, GraphQL ops, tRPC mount + SuperJSON). */
  readonly surface?: ExploreProtocolSurface
  /** Secret-free run `PersonaObjectLedger` view (resource ids + observed tenant headers) behind `ctx.ids()`. */
  readonly personaLedger?: ExplorePersonaLedgerPort
  /** Run `RunEntityFactory` behind `ctx.setupVictim` (absent => `entity_factory_unavailable`, never a silent no-op). */
  readonly entityFactory?: ExploreEntityFactoryPort | null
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

const nonEmpty = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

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
  private exchangeLog: ExploreExchangeSummary[] = []
  /** Cursor of `exchangeLog[0]`: the log keeps only the current lease window (see `exchangeCursor`). */
  private logBase = 0
  private readonly recordedIds = new Set<string>()
  /** `exchangeId + jsonPath` → minted handle, so re-sealing the same value is idempotent (bounded by seal budgets). */
  private readonly sealedSelectors = new Map<string, string>()
  private readonly ownerSet: ReadonlySet<string>
  private readonly selfGrantIndex: SelfGrantGuardIndex
  private readonly observedStore = capturedStoreFromExchanges(() => this.observedRequests().items)

  constructor(options: ExploreRpcServerOptions) {
    super(options)
    this.explore = options
    this.ownerSet = new Set(options.ownerPersonas ?? [])
    // Explicit owner personas belong to the home tenant even without a typed tenant.
    this.selfGrantIndex = buildSelfGrantGuardIndex(
      selfGrantPersonasOf(options.grant.personas?.values()).map(p =>
        this.ownerSet.has(p.handle)
          ? { ...p, tenantId: p.tenantId ?? options.homeTenant ?? null }
          : p,
      ),
    )
  }

  /**
   * Monotonic position in the exchange log (pass to `exchangesSince` to slice one script run). Read once per pooled lease
   * at script start: entries before it were already returned to the previous lease, so the log is reset to bound memory.
   */
  get exchangeCursor(): number {
    this.logBase += this.exchangeLog.length
    this.exchangeLog = []
    return this.logBase
  }

  /** Re-scrubbed on read so values sealed after an exchange was recorded never leak in its preview. */
  exchangesSince(cursor: number): ExploreExchangeSummary[] {
    const from = Math.max(0, cursor - this.logBase)
    return this.exchangeLog.slice(from).map(e => this.scrubRecord(e))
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
        assertAuthChannel(args, this.options.grant.personas?.get(nonEmpty(args.persona)))
        this.guardPersonaGrant(args, op)
        return args.http2 === true
          ? this.handleHttp2(this.withAutoArm(args), nonce)
          : this.handleHttp(this.withAutoArm(args), nonce, 'http')
      case 'ctx.browser':
        return this.handleBrowser(args, nonce)
      case 'ctx.race': {
        const reqs = Array.isArray(args.requests) ? args.requests : []
        for (const r of reqs) if (asRecord(r)) this.guardPersonaGrant(asRecord(r)!, op)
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
        return readRepoFile(this.explore.reposDir, args, t => this.redactForCaller(t))
      case 'ctx.repos.list':
        return listRepoDir(this.explore.reposDir, args)
      case 'ctx.personas':
        return this.listPersonas()
      case 'ctx.world':
        return this.describeWorld()
      case 'ctx.actions':
        return this.listActions()
      case 'ctx.nextAction': {
        const actions = this.explore.surface?.serverActions ?? []
        const resolved = resolveNextActionArgs(args, actions, this.observedServerActions())
        // C32 live write-back: the export's static role premises bind its paired `#next-action:` key from now on.
        const paired = actions.find(a => a.exportName && a.actionId === resolved.actionId)
        const count = paired?.exportName
          ? rebindLiveServerAction(this.explore.reposDir, {
              actionId: paired.actionId,
              exportName: paired.exportName,
              pageRoute: paired.page || nonEmpty(resolved.path) || '/',
            })
          : 0
        if (count > 0)
          this.explore.onSeamEvent?.({ name: LIVE_ACTION_PREMISE_REBOUND_EVENT, count, op })
        const shaped = shapeNextAction(resolved, this.shapeContext(resolved))
        return this.handleHttp(this.guarded(shaped, args, op), nonce, 'http')
      }
      case 'ctx.trpc': {
        const shaped = shapeTrpc(args, this.protocolSurface(), this.shapeContext(args))
        return this.handleHttp(this.guarded(shaped, args, op), nonce, 'http')
      }
      case 'ctx.gql':
        return this.handleHttp(
          this.guarded(shapeGql(args, this.shapeContext(args)), args, op),
          nonce,
          'http',
        )
      case 'ctx.captured': {
        const scrub = (t: string) => this.redactForCaller(t)
        const store = this.capturedStore()
        return this.scrubRecord(
          capturedListView(store, asRecord(args.filter) ?? {}, this.credentialHeaders(), scrub),
        )
      }
      case 'ctx.replay':
        return this.replayCaptured(args, nonce, op)
      case 'ctx.setupVictim':
        return this.setupVictim(args, nonce)
      case 'ctx.seal':
        return this.sealSelector(args, nonce)
      case 'ctx.ids': {
        const handles = this.listPersonas().map(p => p.handle)
        const view = personaIdsView(
          this.explore.personaLedger,
          handles,
          nonEmpty(args.persona),
          MAX_IDS_PER_PERSONA,
        )
        return this.scrubRecord(JSON.parse(this.redactForCaller(JSON.stringify(view))))
      }
    }
  }

  /** Acting persona's observed tenant headers (`opts.persona` overrides the positional persona). */
  private shapeContext(args: Record<string, unknown>): { tenantHeaders: Record<string, string> } {
    const opts = asRecord(args.opts) ?? {}
    const persona = nonEmpty(opts.persona === undefined ? args.persona : opts.persona)
    return { tenantHeaders: tenantHeaderDefaults(this.explore.personaLedger, persona) }
  }

  /** `surface` with `trpcSuperjson` detected from captured tRPC frames when the catalog left it unset. */
  private protocolSurface(): ExploreProtocolSurface | undefined {
    const surface = this.explore.surface
    if (typeof surface?.trpcSuperjson === 'boolean') return surface
    const frames = [
      ...(this.explore.capturedWireStore?.list({ transport: 'trpc' }) ?? []),
      ...this.observedStore.list({ transport: 'trpc' }),
    ]
    const detected = detectTrpcSuperjson(capturedProtocolFrames(frames))
    return detected === undefined ? surface : { ...surface, trpcSuperjson: detected }
  }

  private capturedStore(): ExploreCapturedWireStore {
    return this.explore.capturedWireStore ?? this.observedStore
  }

  private credentialHeaders(): Set<string> {
    return personaCredentialHeaders(this.options.grant.personas?.values() ?? [])
  }

  /** `ctx.setupVictim(spec)`: factory victim seed / baseline; setup sends ride this broker as `arm: 'setup'`. */
  private async setupVictim(args: Record<string, unknown>, nonce: string) {
    const out = await setupVictimViaFactory(
      {
        factory: this.explore.entityFactory,
        personas: this.listPersonas().map(p => ({ handle: p.handle, tenantRef: p.tenantRef })),
        ownerPersonas: [...this.ownerSet],
        targetOrigins: this.options.targetOrigins ?? [],
        store: this.capturedStore(),
        send: async req => {
          const sent = asRecord(
            await this.handleHttp(
              { ...req, persona: req.principalId, arm: 'setup' },
              nonce,
              'http',
            ),
          )
          const exchangeId = nonEmpty(sent?.exchangeId)
          if (!exchangeId) throw new Error(nonEmpty(sent?.error) || 'setup exchange failed')
          return {
            exchangeId,
            status: typeof sent?.status === 'number' ? sent.status : 0,
            headers: this.rawResponseHeaders.get(exchangeId) ?? {},
            bodyText:
              this.rawBodies.get(exchangeId) ?? (typeof sent?.body === 'string' ? sent.body : ''),
          }
        },
        mintCanary: persona =>
          String(
            (this.handleMintTenancyCanary({ purpose: 'victim_seed', persona }) as { token: string })
              .token,
          ),
      },
      args,
    )
    return this.scrubRecord(out)
  }

  /** `ctx.replay(captureId, opts?)`: re-send a captured template host-side as `opts.persona` (broker credentials). */
  private async replayCaptured(args: Record<string, unknown>, nonce: string, op: ExploreRpcOp) {
    const { frame, persona, request, patched, authArgs } = prepareCapturedReplay(
      this.capturedStore(),
      args,
      {
        tenantHeadersOf: p => tenantHeaderDefaults(this.explore.personaLedger, p),
        credentialHeaders: this.credentialHeaders(),
      },
    )
    const sent = await this.handleHttp(this.guarded(request, authArgs, op), nonce, 'http')
    this.bumpSeamCounter(AUTORIZE_REPL_TEMPLATE_REPLAYS)
    this.explore.onSeamEvent?.({ name: AUTORIZE_REPL_TEMPLATE_REPLAYS, count: 1, op })
    return { ...(asRecord(sent) ?? {}), captureId: frame.captureId, persona, patched }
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
          responseBody: f.rawResponseBody,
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
                  responseBody: this.rawBodies.get(rec.exchangeId) ?? null,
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

  /** Server Action ids invoked by recorded exchanges, with the page path each was POSTed to (newest last). */
  private observedServerActions(): { actionId: string; path: string }[] {
    return this.observedRequests().items.flatMap(req => {
      const { transport, opId } = this.decodeObserved(req)
      if (transport !== 'next-action' || !opId.startsWith(NEXT_ACTION_OP_PREFIX)) return []
      const path = req.pathAndQuery.split('?')[0] ?? '/'
      return [{ actionId: opId.slice(NEXT_ACTION_OP_PREFIX.length), path }]
    })
  }

  /** Host catalog (`surface`) merged with operations decoded from recorded exchanges (deduped by key). */
  private listActions(): unknown {
    const seen = new Map<string, ExploreActionSummary>()
    let truncated = false
    for (const row of this.explore.surface ? catalogActionSummaries(this.explore.surface) : []) {
      if (seen.has(row.operationKey)) continue
      if (seen.size >= MAX_WORLD_ROUTES) truncated = true
      else seen.set(row.operationKey, row)
    }
    const catalogIds = new Set([...seen.values()].map(a => a.opId))
    const scan = this.observedRequests()
    for (const req of scan.items) {
      const decoded = this.decodeObserved(req)
      const known = seen.has(decoded.operationKey) || catalogIds.has(decoded.opId)
      if (!ACTION_TRANSPORTS.has(decoded.transport) || known) continue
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
        source: 'observed',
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

  /** Persona-grant guard + auth-channel check + auto-arm for a host-shaped protocol request. */
  private guarded(
    shaped: Record<string, unknown>,
    raw: Record<string, unknown>,
    op: ExploreRpcOp,
  ): Record<string, unknown> {
    const handle = nonEmpty(shaped.persona)
    assertAuthChannel(raw, handle ? this.options.grant.personas?.get(handle) : undefined)
    this.guardPersonaGrant(shaped, op)
    return this.withAutoArm(shaped)
  }

  /** Refuse (0 egress) a create/replace write by a tenant persona naming another tenant's scan persona. */
  private guardPersonaGrant(args: Record<string, unknown>, op: ExploreRpcOp): void {
    const body =
      typeof args.body === 'string'
        ? args.body
        : args.json !== undefined
          ? JSON.stringify(args.json)
          : null
    try {
      assertNoCrossTenantSelfGrant(
        this.selfGrantIndex,
        {
          personaHandle: nonEmpty(args.persona) || nonEmpty(args.as),
          method: nonEmpty(args.method) || 'GET',
          url: nonEmpty(args.path) || nonEmpty(args.url) || '/',
          bodyText: body,
        },
        CROSS_TENANT_PERSONA_INVITE_BLOCKED,
      )
    } catch (err) {
      if (err instanceof CrossTenantSelfGrantBlocked)
        this.explore.onSeamEvent?.({
          name: CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT,
          count: 0,
          op,
          code: err.code,
          ...err.grant,
        })
      throw err
    }
  }

  /**
   * Taint `(grantor -> grantee)` on the run fact log when a cross-tenant persona grant reached the target (2xx), using
   * the same `detectCrossTenantSelfGrant` detector as the pre-egress guard. A persona caller whose tenant cannot be
   * resolved fails closed: the grantee is tainted against EVERY other seeded tenant, so a later leak report by the
   * grantee can never be authorized by an unattributed grant. Anonymous exchanges never grant.
   */
  private taintPersonaGrant(rec: VerifyTranscriptRecord, body: string | null): void {
    const log = this.explore.factLog
    const status = rec.response?.status ?? 0
    if (!log || !rec.request || status < 200 || status >= 300) return
    const grant = detectCrossTenantSelfGrant(this.selfGrantIndex, {
      personaHandle: rec.request.personaHandle,
      method: rec.request.method,
      url: rec.request.pathAndQuery,
      bodyText: body,
    })
    if (!grant) return
    const grantors =
      grant.grantorTenant !== null
        ? [grant.grantorTenant]
        : new Set([...this.selfGrantIndex.identities.values()].map(o => o.tenant))
    for (const tenant of grantors)
      if (tenant !== grant.granteeTenant)
        markTenantPairTainted(log, tenant, grant.granteeTenant, rec.exchangeId)
  }

  /**
   * Owner calls default to `arm: 'setup'`; an explicit arm/sessionGroupRole always wins. A non-empty `ownerPersonas`
   * set is authoritative; without one, only home-tenant personas with no declared lower privilege qualify.
   */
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
    const ownerByTenant =
      this.ownerSet.size === 0 &&
      home !== null &&
      (persona.tenantRef ?? null) === home &&
      (!persona.privilege || isGrantorPrivilege(persona.privilege))
    return this.ownerSet.has(handle) || ownerByTenant ? { ...args, arm: 'setup' } : args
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
}
