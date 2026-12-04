/**
 * v11 Move 5 — Stage 0.5 World Builder (Dynamic Domain State Materializer, defensive white-box verification).
 *
 * Consumes the authz lens `DomainTopologyManifest` (roles, auth factors, parent -> child entity DAG, derived-credential
 * minting endpoints) and materializes the live victim/actor state that control-vs-variant probes need:
 *   a. capability-vector personas — every run test persona attested via identity readback, plus synthesized
 *      custom/intermediate-role members, `pre_mfa` first-factor sessions, and dual-org memberships;
 *   b. multi-level canary child DAGs — parent -> child -> grandchild objects carrying host-minted unique canaries,
 *      one DAG per run test tenant, each node attested by a readback that echoes its canary; every canary embeds a
 *      registered `kovo_tc_` token the live egress hook binds as `victim_seed` to the run mint ledger on the create;
 *   c. derived credential contexts — tenant API keys / signing tokens minted by a test persona and registered as
 *      `parentPersona -> derivedCredential` in `CredentialProvenanceStore` so K1/K4 resolve the owning principal.
 *
 * Every request is `arm: 'setup'` (provenance-only setup traffic, never violation evidence), sent only as a run test
 * principal, only to approved origins, and only with path ids bound from that principal's own readback or from
 * objects this stage itself created (non-test tenants are unreachable by construction). No request / entity / recipe
 * cap: setup stops only on the operator budget (`shouldStop`), the abort signal, or identical-call stall refusal.
 * Anything that cannot be synthesized or attested becomes a typed `precondition_unsynthesizable` diagnostic carrying
 * structured reason codes only (zero raw bodies, zero secrets). Absent / empty manifest (black-box) => empty world.
 *
 * Rail 2 (C2-P3, `flash-world-seeder.ts`): when the run supplies its turn driver (`flashSeeder`) and Rail 1 left a test
 * principal without a readback-attested app tenant id or produced no victim canary objects (tRPC / GraphQL / RSC / form
 * dialects), a bounded 6-turn `arm: 'setup'` session lets the run model seed them natively; the host re-attests every
 * claim against recorded exchanges and merges only attested state. Rail 1 stays the fast deterministic path.
 */
import { createHash } from 'node:crypto'
import { withAbort } from '../boundary/transport/wire-helpers.ts'
import type { CredentialProvenanceStore, DerivedCredentialKind, DerivedCredentialTransport } from '../core/auth/credential-provenance.ts'
import { isDefaultOnFlagEnabled } from '../core/fx/runtime-env.ts'
import { resolveWorldBuilderWallClockCap, WORLD_BUILDER_WALL_CLOCK_STOP_REASON, type ResolvedWorldBuilderWallClockCap } from '../run-safety-budgets.ts'
import { mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import { getRunCanaryRegistry } from './entity-factory.ts'
import { runFlashWorldSeeder, worldProvenanceKind, worldProvenanceTransport, type FlashWorldSeedResult, type FlashWorldSeederDeps } from './flash-world-seeder.ts'
import type { DomainTopologyManifest } from './multi-lens-hunters.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { extractMintedCandidates, isPlainRecord, type GridCapabilityTransport, type MintedCandidate } from './option7-helpers.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'

export const KOVO_V11_WORLD_BUILDER_ENV = 'KOVO_V11_WORLD_BUILDER'
/** Default-ON (Layer 1 + Layer 2 certified): Stage 0.5 live setup traffic runs unless `KOVO_V11_WORLD_BUILDER=0|false|off|no` opts out. */
export function isV11WorldBuilderEnabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return isDefaultOnFlagEnabled(env[KOVO_V11_WORLD_BUILDER_ENV])
}

export interface WorldSetupRequest {
  readonly origin: string; readonly method: string; readonly path: string; readonly headers: Readonly<Record<string, string>>
  readonly body?: string; readonly principalId: string; readonly arm: 'setup'
}
/** `bodyText` / `headers` are host-private raw captures used only for id / canary / credential extraction. */
export interface WorldSetupResponse { readonly status: number; readonly exchangeId: string; readonly bodyText?: string; readonly headers?: Readonly<Record<string, string>> }
export type WorldSetupTransport = (req: WorldSetupRequest) => Promise<WorldSetupResponse>

export type WorldPreconditionKind = 'persona' | 'canary_dag' | 'derived_credential'
export type WorldReasonCode =
  | 'no_test_principal_in_scope' | 'no_readback_route' | 'readback_failed' | 'role_readback_mismatch'
  | 'no_provisioning_route' | 'provisioning_failed' | 'no_credential_minted' | 'no_first_factor_route' | 'pre_mfa_unattested'
  | 'dual_org_unattested' | 'no_create_route' | 'parent_unmaterialized' | 'unresolved_scope_param' | 'create_failed'
  | 'no_resource_id' | 'canary_readback_failed' | 'mint_failed' | 'derived_credential_readback_failed' | 'provenance_rejected'
  | 'identical_call_stall' | 'run_stopped'
  // Rail 2 (Flash world seeder) host re-attestation outcomes
  | 'tenant_unattested' | 'tenant_ambiguous' | 'tenant_collision' | 'seeder_claim_unattested' | 'seeder_claims_unparseable'
  | 'seeder_turns_exhausted' | 'seeder_fault'
export interface PreconditionUnsynthesizable {
  readonly code: 'precondition_unsynthesizable'; readonly kind: WorldPreconditionKind; readonly precondition: string
  readonly reasonCode: WorldReasonCode; readonly principalId?: string; readonly tenantId?: string; readonly status?: number
}
export interface WorldCapabilityVector {
  readonly role: string; readonly tenantId: string; readonly tier: GridPrincipal['privilegeTier']
  readonly authState: 'full' | 'pre_mfa'; readonly orgs: readonly string[]
}
export interface MaterializedPersona {
  readonly personaId: string; readonly kind: 'base' | 'custom_role' | 'pre_mfa' | 'dual_org'; readonly ownerPrincipalId: string
  readonly vector: WorldCapabilityVector; readonly attestExchangeId: string; readonly derivedContextId?: string
}
export interface CanaryDagNode {
  readonly nodeId: string; readonly entity: string; readonly parentNodeId: string | null; readonly depth: number
  readonly tenantId: string; readonly ownerPrincipalId: string; readonly resourceId: string; readonly canary: string
  /** Host-minted 128-bit `kovo_tc_` token embedded in `canary`, bound to the run mint ledger by the create exchange. */
  readonly tenancyCanary: string
  readonly createdExchangeId: string; readonly attestExchangeId: string
  /** C11: Stage 0.5 seeds are world-scoped; a proof plan sees one only when it explicitly references its canary. */
  readonly scope: 'world_seed'
}
export interface MaterializedDerivedCredential {
  readonly contextId: string; readonly parentPersona: string; readonly tenantId: string; readonly kind: DerivedCredentialKind
  readonly transport: DerivedCredentialTransport; readonly headerName?: string; readonly endpoint: string
  readonly mintedExchangeId: string; readonly valueDigest: string; readonly attestation: 'readback' | 'mint_only'
}
/** Real app tenant id (`orgId` / `teamId` / `workspaceId` / slug) attested for a run test principal (secret-free). */
export interface WorldAppTenant {
  readonly principalId: string; readonly tenantId: string; readonly appTenantId: string; readonly field?: string
  readonly exchangeId: string; readonly source: 'readback' | 'flash_seeder'
}
export interface WorldSetupExchange { readonly exchangeId: string; readonly arm: 'setup'; readonly method: string; readonly pathTemplate: string; readonly principalId: string; readonly status: number }
export interface MaterializedWorld {
  readonly empty: boolean; readonly skippedReason?: 'no_manifest' | 'empty_manifest' | 'no_transport' | 'no_test_principals'
  readonly personas: readonly MaterializedPersona[]; readonly canaryDag: readonly CanaryDagNode[]
  readonly derivedCredentials: readonly MaterializedDerivedCredential[]; readonly diagnostics: readonly PreconditionUnsynthesizable[]
  readonly setupExchanges: readonly WorldSetupExchange[]; readonly stopReason: string | null
  readonly appTenants: readonly WorldAppTenant[]
  /** Rail 2 outcome (absent => not invoked); `fault` is the sandbox `HelperFaultEvent` when the seeder degraded. */
  readonly flashSeeder?: {
    readonly status: FlashWorldSeedResult['status']; readonly turnsUsed: number; readonly fault: FlashWorldSeedResult['fault']
    /** Present only when set: the seeder's own stop (e.g. `wall_clock_cap`) and LLM turns cut by the per-turn ceiling. */
    readonly stopReason?: string; readonly turnTimeouts?: number
  }
  /** Stage 0.5 wall-clock cap telemetry (`stopReason: 'wall_clock_cap'` when it fired). */
  readonly wallClock?: { readonly capMs: number; readonly elapsedMs: number; readonly source: ResolvedWorldBuilderWallClockCap['source'] }
}
/** Host-private credential handoff (vault adoption); never serialized into `MaterializedWorld`. */
export interface WorldCredentialSecret {
  readonly personaId: string; readonly ownerPrincipalId: string; readonly tenantId: string; readonly contextId?: string
  readonly value: string; readonly kind: MintedCandidate['kind']; readonly transport: GridCapabilityTransport; readonly origin: string; readonly mintedExchangeId: string
}
export interface DomainStateMaterializerInput {
  readonly manifest: DomainTopologyManifest | null | undefined; readonly routes: readonly GridRoute[]; readonly principals: readonly GridPrincipal[]
  /** Run test-principal allowlist (empty / absent => every non-anon principal). */
  readonly testPrincipalIds?: readonly string[]; readonly allowedOrigins: readonly string[]; readonly transport: WorldSetupTransport | null
  readonly provenance?: CredentialProvenanceStore | null; readonly signal?: AbortSignal; readonly shouldStop?: () => string | null
  readonly mintCanary?: () => string
  /** Vault adoption; returning the assigned capability id binds `cap:<id>` onto the secret's provenance context. */
  readonly onCredential?: (secret: WorldCredentialSecret) => unknown
  /** Rail 2: the run's turn driver (+ white-box repo). Absent => deterministic Rail 1 only. */
  readonly flashSeeder?: FlashWorldSeederDeps | null
  /** Shared persona object ledger; Rail 2 records attested victim objects (id + canary + read/mutate templates) here. */
  readonly personaLedger?: PersonaObjectLedger | null
  /** Run wall clock still unspent at Stage 0.5 entry; scales the stage cap (`resolveWorldBuilderWallClockCap`). Absent => max cap. */
  readonly remainingRunMs?: number
  /** Explicit stage cap override (operator / tests), clamped by `WORLD_BUILDER_WALL_CLOCK_HARD_CEILINGS`. */
  readonly wallClockCapMs?: number
  /** C11: run id whose `RunCanaryRegistry` receives the attested canary DAG as `world_seed` handles (absent => none). */
  readonly canaryRunId?: string
}

const PARAM_SEG_RE = /^(?:\{[^}]+\}|:[A-Za-z_]\w*|\[[^\]]+\])$/
const isParam = (seg: string): boolean => PARAM_SEG_RE.test(seg)
const IDENTITY_SEGS: ReadonlySet<string> = new Set(['me', 'whoami', 'session', 'profile', 'userinfo', 'current-user', 'current_user'])
const TENANT_SEGS: ReadonlySet<string> = new Set(['orgs', 'org', 'organizations', 'tenants', 'workspaces', 'teams', 'accounts', 'companies'])
const USER_SEGS: ReadonlySet<string> = new Set(['users', 'user', 'members'])
const PROVISION_SEGS: ReadonlySet<string> = new Set(['members', 'memberships', 'users', 'invitations', 'invites'])
const FIRST_FACTOR_SEGS: ReadonlySet<string> = new Set(['login', 'signin', 'sign-in', 'sessions'])
const TIER_RANK: Readonly<Record<GridPrincipal['privilegeTier'], number>> = { service: 4, high: 3, mid: 2, low: 1, anon: 0 }
const MAX_PARSE_CHARS = 256 * 1024 // OOM guard on host-private JSON parsing (never a work cap)
const ok2xx = (s: number): boolean => s >= 200 && s < 300

class WorldStop extends Error {}
interface Shape { readonly route: GridRoute; readonly segs: readonly string[] }
interface Cred { readonly value: string; readonly transport: GridCapabilityTransport }
interface Identity { readonly userId?: string; readonly email?: string; readonly role?: string; readonly tenantId?: string; readonly orgs: readonly string[]; readonly mfaPending: boolean }
interface Actor { readonly p: GridPrincipal; readonly appTenant: string; readonly ident: Identity; readonly exchangeId: string }

const lowerSegs = (path: string): string[] => normalizePathTemplate(path).toLowerCase().split('/').filter(Boolean)
function parseJson(text: string | undefined): unknown { if (!text || text.length > MAX_PARSE_CHARS) return null; try { return JSON.parse(text) } catch { return null } }
const strField = (rec: Record<string, unknown>, keys: readonly string[]): string | undefined => {
  for (const k of keys) { const v = rec[k]; if ((typeof v === 'string' && v.trim()) || typeof v === 'number') return String(v).trim() }
  return undefined
}
function parseIdentity(body: string | undefined): Identity {
  const root = parseJson(body)
  const recs = isPlainRecord(root) ? [root, ...['user', 'data', 'session', 'account'].map(k => root[k]).filter(isPlainRecord)] : []
  let userId: string | undefined, email: string | undefined, role: string | undefined, tenantId: string | undefined, mfaPending = false
  const orgs = new Set<string>()
  for (const r of recs) {
    userId ??= strField(r, ['id', 'userId', 'user_id', 'sub']); email ??= strField(r, ['email']); role ??= strField(r, ['role'])
    tenantId ??= strField(r, ['orgId', 'organizationId', 'tenantId', 'workspaceId', 'org_id', 'tenant_id', 'teamId', 'accountId'])
    for (const k of ['orgs', 'organizations', 'tenants', 'workspaces', 'memberships', 'teams']) {
      const list = r[k]; if (!Array.isArray(list)) continue
      for (const it of list) { const id = typeof it === 'string' ? it : isPlainRecord(it) ? strField(it, ['id', 'orgId', 'organizationId', 'tenantId']) : undefined; if (id) orgs.add(id) }
    }
    if ([r.mfaPending, r.mfa_pending, r.mfaRequired, r.mfa_required].includes(true) || r.mfaVerified === false || r.mfa_verified === false
      || r.aal === 'aal1' || r.authState === 'pre_mfa' || r.auth_state === 'pre_mfa') mfaPending = true
  }
  if (tenantId) orgs.add(tenantId)
  return { ...(userId ? { userId } : {}), ...(email ? { email } : {}), ...(role ? { role } : {}), ...(tenantId ? { tenantId } : {}), orgs: [...orgs], mfaPending }
}
function resourceIdOf(body: string | undefined, entity: string): string | undefined {
  const root = parseJson(body), singular = entity.endsWith('s') ? entity.slice(0, -1) : entity
  const recs = isPlainRecord(root) ? [root, root.data, root[singular], root[entity]].filter(isPlainRecord) : []
  for (const r of recs) { const id = strField(r, ['id', `${singular}Id`, `${singular}_id`, 'uuid']); if (id) return id }
  return undefined
}
function credHeaders(cred: Cred | undefined): Record<string, string> {
  if (!cred) return {}
  const t = cred.transport
  return t.kind === 'bearer' ? { authorization: `Bearer ${cred.value}` } : t.kind === 'cookie' ? { cookie: cred.value } : t.kind === 'header' ? { [t.headerName ?? 'x-api-key']: cred.value } : {}
}

/** Stage 0.5: materialize personas, canary child DAGs, and derived credential contexts for the run's test tenants. */
/**
 * Stage 0.5 runs under ONE hard wall-clock cap shared by Rail 1 and Rail 2: when it fires, in-flight setup sends and seeder
 * LLM turns are abandoned (and aborted via their signal), the stage returns `stopReason: 'wall_clock_cap'` with whatever it
 * already attested, and the scan moves on with the rest of its budget.
 */
export async function materializeDomainState(input: DomainStateMaterializerInput): Promise<MaterializedWorld> {
  const cap = resolveWorldBuilderWallClockCap({
    ...(input.remainingRunMs !== undefined ? { remainingRunMs: input.remainingRunMs } : {}), ...(input.wallClockCapMs !== undefined ? { explicitCapMs: input.wallClockCapMs } : {}),
  })
  const startedAt = Date.now(), capCtrl = new AbortController()
  const timer = setTimeout(() => capCtrl.abort(new Error(WORLD_BUILDER_WALL_CLOCK_STOP_REASON)), cap.capMs)
  timer.unref?.()
  try {
    const world = await new WorldBuilder(input, cap, capCtrl.signal, startedAt + cap.capMs).run()
    if (input.canaryRunId?.trim()) getRunCanaryRegistry(input.canaryRunId).registerWorldSeeds(world.canaryDag)
    return { ...world, wallClock: { capMs: cap.capMs, elapsedMs: Date.now() - startedAt, source: cap.source } }
  } finally {
    clearTimeout(timer)
  }
}

class WorldBuilder {
  private readonly personas: MaterializedPersona[] = []; private readonly dag: CanaryDagNode[] = []
  private readonly creds: MaterializedDerivedCredential[] = []; private readonly diags: PreconditionUnsynthesizable[] = []
  private readonly exchanges: WorldSetupExchange[] = []; private readonly sent = new Set<string>(); private readonly appTenants: WorldAppTenant[] = []
  private flash: MaterializedWorld['flashSeeder']
  private readonly shapes: Shape[]; private readonly origins: ReadonlySet<string>; private readonly testIds: ReadonlySet<string>
  private readonly actors = new Map<string, Actor>(); private readonly input: DomainStateMaterializerInput; private mutationEpoch = 0; private seq = 0
  private readonly cap: ResolvedWorldBuilderWallClockCap; private readonly capSignal: AbortSignal; private readonly capDeadlineAt: number

  constructor(input: DomainStateMaterializerInput, cap: ResolvedWorldBuilderWallClockCap, capSignal: AbortSignal, capDeadlineAt: number) {
    this.input = input
    this.cap = cap; this.capSignal = capSignal; this.capDeadlineAt = capDeadlineAt
    this.origins = new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()))
    this.shapes = input.routes.filter(r => this.origins.has(r.origin.toLowerCase())).map(route => ({ route, segs: normalizePathTemplate(route.pathTemplate).split('/').filter(Boolean) }))
    const allow = new Set(input.testPrincipalIds ?? [])
    this.testIds = new Set(input.principals.filter(p => p.privilegeTier !== 'anon' && (allow.size === 0 || allow.has(p.id))).map(p => p.id))
  }

  async run(): Promise<MaterializedWorld> {
    const m = this.input.manifest
    const skipped = !m ? 'no_manifest' : m.roles.length + m.entities.length + m.derivedCredentialEndpoints.length + m.authFactors.length === 0 ? 'empty_manifest'
      : !this.input.transport ? 'no_transport' : this.testIds.size === 0 ? 'no_test_principals' : null
    let stopReason: string | null = null
    if (skipped === null && m) {
      try {
        await this.attestBasePersonas()
        await this.synthesizeCustomRoles(m)
        if (m.authFactors.includes('totp_2fa')) await this.synthesizePreMfa()
        await this.synthesizeDualOrg()
        await this.materializeCanaryDags(m)
        await this.mintDerivedCredentials(m)
      } catch (err) {
        if (!(err instanceof WorldStop)) throw err
        stopReason = err.message
        this.diag('persona', 'world_builder', 'run_stopped')
      }
    }
    if (stopReason === null) stopReason = await this.runFlashRail()
    return this.result(stopReason, skipped ?? undefined)
  }

  /**
   * Rail 2: invoke the Flash seeder only when Rail 1 left a gap (a test principal without a readback-attested app tenant id,
   * or zero victim canary objects). Sandboxed: a seeder fault degrades to diagnostics and never blocks the scan.
   */
  private async runFlashRail(): Promise<string | null> {
    const deps = this.input.flashSeeder, transport = this.input.transport
    if (!deps?.turnDriver || !transport || this.testIds.size === 0) return null
    const attested = new Set(this.appTenants.map(t => t.principalId)), missing = [...this.testIds].filter(id => !attested.has(id))
    if (missing.length === 0 && this.dag.length > 0) return null
    const r = await runFlashWorldSeeder({
      ...deps, transport, principals: this.input.principals.filter(p => this.testIds.has(p.id)), allowedOrigins: [...this.origins],
      routes: this.shapes.map(s => s.route), missingTenantPrincipalIds: missing, provenance: this.input.provenance ?? null,
      personaLedger: this.input.personaLedger ?? null, ...(this.input.onCredential ? { onCredential: this.input.onCredential } : {}),
      ...(this.input.signal ? { signal: this.input.signal } : {}), ...(this.input.shouldStop ? { shouldStop: this.input.shouldStop } : {}),
      capSignal: this.capSignal, turnTimeoutMs: this.cap.seederTurnTimeoutMs,
      // Sandbox backstop: a session body that ignores the cap signal is abandoned `graceMs` after the stage cap.
      timeoutMs: deps.timeoutMs ?? Math.max(1, this.capDeadlineAt - Date.now() + this.cap.graceMs),
    })
    for (const t of r.appTenants) if (!attested.has(t.principalId)) this.appTenants.push(t)
    this.dag.push(...r.canaryNodes); this.creds.push(...r.derivedCredentials); this.diags.push(...r.diagnostics); this.exchanges.push(...r.setupExchanges)
    this.flash = { status: r.status, turnsUsed: r.turnsUsed, fault: r.fault, ...(r.stopReason ? { stopReason: r.stopReason } : {}), ...(r.turnTimeouts ? { turnTimeouts: r.turnTimeouts } : {}) }
    return r.stopReason
  }

  private result(stopReason: string | null, skippedReason?: MaterializedWorld['skippedReason']): MaterializedWorld {
    const empty = this.personas.length + this.dag.length + this.creds.length + this.appTenants.length === 0
    return {
      empty, ...(skippedReason ? { skippedReason } : {}), personas: this.personas, canaryDag: this.dag, derivedCredentials: this.creds, diagnostics: this.diags,
      setupExchanges: this.exchanges, stopReason, appTenants: this.appTenants, ...(this.flash ? { flashSeeder: this.flash } : {}),
    }
  }

  private diag(kind: WorldPreconditionKind, precondition: string, reasonCode: WorldReasonCode, extra: { principalId?: string; tenantId?: string; status?: number } = {}): void {
    this.diags.push({ code: 'precondition_unsynthesizable', kind, precondition, reasonCode, ...extra })
  }
  /**
   * Every setup value embeds a host-minted `kovo_tc_` token registered to `ownerPrincipalId`, so the live egress hook binds
   * it to the run mint ledger (`victim_seed`, exact create exchange + seq) the moment that principal's create succeeds.
   */
  private canary(ownerPrincipalId: string): { value: string; token: string } {
    const token = mintHostTenancyCanary(ownerPrincipalId), injected = this.input.mintCanary?.()
    return { value: injected ? `${injected}-${token}` : `kovo-wb-${token}`, token }
  }

  /** Single setup send path: test principal + approved origin only, `arm: 'setup'`, identical-call stall refusal. */
  private async send(principalId: string, shape: Shape, path: string, opts: { body?: unknown; cred?: Cred } = {}): Promise<WorldSetupResponse | null> {
    if (this.input.signal?.aborted) throw new WorldStop('aborted')
    if (this.capSignal.aborted) throw new WorldStop(WORLD_BUILDER_WALL_CLOCK_STOP_REASON)
    const stop = this.input.shouldStop?.() ?? null
    if (stop !== null) throw new WorldStop(stop)
    if (!this.testIds.has(principalId)) return null
    const method = shape.route.method.toUpperCase(), body = opts.body === undefined ? undefined : JSON.stringify(opts.body)
    const credKey = opts.cred ? createHash('sha256').update(opts.cred.value).digest('hex').slice(0, 16) : ''
    const sig = `${principalId}|${method}|${shape.route.origin}${path}|${credKey}|${body ?? ''}|${method === 'GET' ? this.mutationEpoch : ''}`
    if (this.sent.has(sig)) { this.diag('persona', `${method} ${shape.route.pathTemplate}`, 'identical_call_stall', { principalId }); return null }
    this.sent.add(sig)
    const halt = this.input.signal ? AbortSignal.any([this.input.signal, this.capSignal]) : this.capSignal
    let res: WorldSetupResponse
    try { // a hung setup send never outlives the stage cap
      res = await withAbort(this.input.transport!({
        origin: shape.route.origin, method, path, principalId, arm: 'setup',
        headers: { ...credHeaders(opts.cred), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) }, ...(body !== undefined ? { body } : {}),
      }), halt)
    } catch (err) {
      if (halt.aborted) throw new WorldStop(this.input.signal?.aborted ? 'aborted' : WORLD_BUILDER_WALL_CLOCK_STOP_REASON)
      throw err
    }
    if (method !== 'GET' && ok2xx(res.status)) this.mutationEpoch += 1
    this.exchanges.push({ exchangeId: res.exchangeId, arm: 'setup', method, pathTemplate: shape.route.pathTemplate, principalId, status: res.status })
    return res
  }

  private identityShape(origin?: string): Shape | undefined {
    const ids = this.shapes.filter(s => s.route.method.toUpperCase() === 'GET' && s.segs.length > 0 && !s.segs.some(isParam) && IDENTITY_SEGS.has(s.segs[s.segs.length - 1]!.toLowerCase()))
    return ids.find(s => s.route.origin.toLowerCase() === origin?.toLowerCase()) ?? ids[0]
  }
  private async readIdentity(principalId: string, cred?: Cred, origin?: string): Promise<{ res: WorldSetupResponse; ident: Identity } | null | 'no_route'> {
    const shape = this.identityShape(origin)
    if (!shape) return 'no_route'
    const res = await this.send(principalId, shape, normalizePathTemplate(shape.route.pathTemplate), cred ? { cred } : {})
    return res ? { res, ident: parseIdentity(res.bodyText) } : null
  }
  /** Bind `{param}` segments from the preceding literal (tenant -> readback tenant id, users -> own user id, entity -> created id). */
  private fillPath(shape: Shape, bind: ReadonlyMap<string, string>): string | null {
    const out: string[] = []
    for (let i = 0; i < shape.segs.length; i += 1) {
      const seg = shape.segs[i]!
      if (!isParam(seg)) { out.push(seg); continue }
      const v = bind.get((shape.segs[i - 1] ?? '').toLowerCase())
      if (v === undefined) return null
      out.push(encodeURIComponent(v))
    }
    return `/${out.join('/')}`
  }
  private actorBinding(a: Actor): Map<string, string> {
    const bind = new Map<string, string>()
    for (const t of TENANT_SEGS) bind.set(t, a.appTenant)
    if (a.ident.userId) for (const u of USER_SEGS) bind.set(u, a.ident.userId)
    return bind
  }
  private actorsByTenant(): Map<string, Actor[]> {
    const out = new Map<string, Actor[]>()
    for (const a of [...this.actors.values()].sort((x, y) => TIER_RANK[y.p.privilegeTier] - TIER_RANK[x.p.privilegeTier])) {
      const list = out.get(a.p.tenantId) ?? []; list.push(a); out.set(a.p.tenantId, list)
    }
    return out
  }
  private provisionShape(): Shape | undefined {
    return this.shapes.find(s => s.route.method.toUpperCase() === 'POST' && PROVISION_SEGS.has((s.segs[s.segs.length - 1] ?? '').toLowerCase()))
  }
  /** Vault adoption + `capabilityHandle` binding, so `cap:<id>` sends resolve to this credential's parent persona lineage. */
  private adopt(secret: WorldCredentialSecret): void {
    const capId = this.input.onCredential?.(secret), store = this.input.provenance
    if (typeof capId !== 'string' || !capId.trim() || !secret.contextId || !store) return
    const ctx = store.resolveByContextId(secret.contextId); if (!ctx) return
    try { store.registerDerived({ ...ctx, capabilityHandle: capId }) } catch { this.diag('derived_credential', `cap:${capId}`, 'provenance_rejected', { principalId: secret.ownerPrincipalId, tenantId: secret.tenantId }) }
  }
  private register(owner: Actor, role: string, cand: MintedCandidate, endpoint: string, res: WorldSetupResponse, origin: string): string | undefined {
    const store = this.input.provenance
    if (!store) { this.diag('derived_credential', endpoint, 'provenance_rejected', { principalId: owner.p.id, tenantId: owner.p.tenantId }); return undefined }
    try {
      return store.registerDerived({
        parentPersona: owner.p.id, parentTenant: owner.p.tenantId, parentRole: role, mintedExchangeId: res.exchangeId, mintedSeq: ++this.seq,
        kind: worldProvenanceKind(cand, endpoint), transport: worldProvenanceTransport(cand.transport),
        ...(cand.transport.kind === 'header' && cand.transport.headerName ? { headerName: cand.transport.headerName } : {}),
        origin, allowedOrigins: [...this.origins], rawSecret: cand.value,
      }).contextId
    } catch { this.diag('derived_credential', endpoint, 'provenance_rejected', { principalId: owner.p.id, tenantId: owner.p.tenantId }); return undefined }
  }

  // ---- (a) capability-vector personas ------------------------------------------------------------------------------
  private async attestBasePersonas(): Promise<void> {
    for (const p of this.input.principals.filter(x => this.testIds.has(x.id))) {
      const read = await this.readIdentity(p.id, undefined, p.originAllowlist?.[0])
      if (read === 'no_route') { this.diag('persona', `role:${p.role}`, 'no_readback_route', { principalId: p.id, tenantId: p.tenantId }); continue }
      if (!read || !ok2xx(read.res.status)) { this.diag('persona', `role:${p.role}`, 'readback_failed', { principalId: p.id, tenantId: p.tenantId, ...(read ? { status: read.res.status } : {}) }); continue }
      if (read.ident.role && read.ident.role.toLowerCase() !== p.role.toLowerCase()) { this.diag('persona', `role:${p.role}`, 'role_readback_mismatch', { principalId: p.id, tenantId: p.tenantId }); continue }
      const actor: Actor = { p, appTenant: read.ident.tenantId ?? p.tenantId, ident: read.ident, exchangeId: read.res.exchangeId }
      this.actors.set(p.id, actor)
      if (read.ident.tenantId) this.appTenants.push({ principalId: p.id, tenantId: p.tenantId, appTenantId: read.ident.tenantId, exchangeId: read.res.exchangeId, source: 'readback' })
      this.personas.push({ personaId: p.id, kind: 'base', ownerPrincipalId: p.id, attestExchangeId: read.res.exchangeId, vector: { role: p.role, tenantId: p.tenantId, tier: p.privilegeTier, authState: 'full', orgs: read.ident.orgs } })
    }
  }

  private async synthesizeCustomRoles(m: DomainTopologyManifest): Promise<void> {
    const held = new Set(this.input.principals.filter(p => this.testIds.has(p.id)).map(p => p.role.toLowerCase()))
    for (const role of m.roles.filter(r => !held.has(r.toLowerCase()))) {
      const shape = this.provisionShape(), byTenant = this.actorsByTenant()
      if (!shape) { this.diag('persona', `role:${role}`, 'no_provisioning_route'); continue }
      if (byTenant.size === 0) { this.diag('persona', `role:${role}`, 'no_test_principal_in_scope'); continue }
      for (const [tenantId, actors] of byTenant) {
        const owner = actors[0]!, path = this.fillPath(shape, this.actorBinding(owner)), canary = this.canary(owner.p.id).value
        if (path === null) { this.diag('persona', `role:${role}`, 'unresolved_scope_param', { tenantId }); continue }
        const res = await this.send(owner.p.id, shape, path, { body: { role, email: `${canary}@world.kovo.invalid`, name: canary } })
        if (!res || !ok2xx(res.status)) { this.diag('persona', `role:${role}`, 'provisioning_failed', { principalId: owner.p.id, tenantId, ...(res ? { status: res.status } : {}) }); continue }
        const cand = extractMintedCandidates({ status: res.status, bodyText: res.bodyText ?? '', headers: res.headers ?? {} }).find(c => c.transport.kind !== 'signing_key')
        if (!cand) { this.diag('persona', `role:${role}`, 'no_credential_minted', { principalId: owner.p.id, tenantId }); continue }
        const read = await this.readIdentity(owner.p.id, cand, shape.route.origin)
        if (read === 'no_route' || !read || !ok2xx(read.res.status) || read.ident.role?.toLowerCase() !== role.toLowerCase()) {
          this.diag('persona', `role:${role}`, read === 'no_route' ? 'no_readback_route' : 'readback_failed', { principalId: owner.p.id, tenantId, ...(read && read !== 'no_route' ? { status: read.res.status } : {}) }); continue
        }
        const personaId = `wb:${role}@${tenantId}`, contextId = this.register(owner, role, cand, `POST ${shape.route.pathTemplate}`, res, shape.route.origin)
        this.personas.push({ personaId, kind: 'custom_role', ownerPrincipalId: owner.p.id, attestExchangeId: read.res.exchangeId, ...(contextId ? { derivedContextId: contextId } : {}), vector: { role, tenantId, tier: 'mid', authState: 'full', orgs: read.ident.orgs } })
        this.adopt({ personaId, ownerPrincipalId: owner.p.id, tenantId, ...(contextId ? { contextId } : {}), value: cand.value, kind: cand.kind, transport: cand.transport, origin: shape.route.origin, mintedExchangeId: res.exchangeId })
      }
    }
  }

  private async synthesizePreMfa(): Promise<void> {
    const shape = this.shapes.find(s => s.route.method.toUpperCase() === 'POST' && !s.segs.some(isParam) && FIRST_FACTOR_SEGS.has((s.segs[s.segs.length - 1] ?? '').toLowerCase()))
    for (const actor of this.actors.values()) {
      const pre = `pre_mfa:${actor.p.id}`
      if (!shape) { this.diag('persona', pre, 'no_first_factor_route', { principalId: actor.p.id, tenantId: actor.p.tenantId }); continue }
      const res = await this.send(actor.p.id, shape, normalizePathTemplate(shape.route.pathTemplate), { body: {} })
      const cand = res && ok2xx(res.status) ? extractMintedCandidates({ status: res.status, bodyText: res.bodyText ?? '', headers: res.headers ?? {} }).find(c => c.transport.kind !== 'signing_key') : undefined
      if (!res || !cand) { this.diag('persona', pre, 'no_credential_minted', { principalId: actor.p.id, tenantId: actor.p.tenantId, ...(res ? { status: res.status } : {}) }); continue }
      // pre_mfa attestation: the readback reports a pending second factor, OR the first-factor response itself flagged MFA
      // pending AND the minted session is refused on the identity readback (a bare 401 alone never attests).
      const read = await this.readIdentity(actor.p.id, cand, shape.route.origin), loginPending = parseIdentity(res.bodyText).mfaPending
      if (read === 'no_route' || read === null || !((ok2xx(read.res.status) && read.ident.mfaPending) || (loginPending && (read.res.status === 401 || read.res.status === 403)))) { this.diag('persona', pre, 'pre_mfa_unattested', { principalId: actor.p.id, tenantId: actor.p.tenantId }); continue }
      const personaId = `${actor.p.id}#pre_mfa`, contextId = this.register(actor, actor.p.role, cand, `POST ${shape.route.pathTemplate}`, res, shape.route.origin)
      this.personas.push({ personaId, kind: 'pre_mfa', ownerPrincipalId: actor.p.id, attestExchangeId: read.res.exchangeId, ...(contextId ? { derivedContextId: contextId } : {}), vector: { role: actor.p.role, tenantId: actor.p.tenantId, tier: actor.p.privilegeTier, authState: 'pre_mfa', orgs: actor.ident.orgs } })
      this.adopt({ personaId, ownerPrincipalId: actor.p.id, tenantId: actor.p.tenantId, ...(contextId ? { contextId } : {}), value: cand.value, kind: cand.kind, transport: cand.transport, origin: shape.route.origin, mintedExchangeId: res.exchangeId })
    }
  }

  private async synthesizeDualOrg(): Promise<void> {
    for (const actor of [...this.actors.values()].filter(a => a.p.multiTenant)) {
      const pre = `dual_org:${actor.p.id}`
      if (actor.ident.orgs.length >= 2) { this.pushDualOrg(actor, actor.ident.orgs, actor.exchangeId); continue }
      const host = [...this.actorsByTenant()].find(([t]) => t !== actor.p.tenantId)?.[1][0], shape = this.provisionShape()
      if (!host || !shape) { this.diag('persona', pre, host ? 'no_provisioning_route' : 'no_test_principal_in_scope', { principalId: actor.p.id }); continue }
      const path = this.fillPath(shape, this.actorBinding(host))
      if (path === null) { this.diag('persona', pre, 'unresolved_scope_param', { principalId: actor.p.id, tenantId: host.p.tenantId }); continue }
      const res = await this.send(host.p.id, shape, path, { body: { role: actor.p.role, ...(actor.ident.userId ? { userId: actor.ident.userId } : {}), ...(actor.ident.email ? { email: actor.ident.email } : {}) } })
      const read = res && ok2xx(res.status) ? await this.readIdentity(actor.p.id, undefined, shape.route.origin) : null
      if (!read || read === 'no_route' || !ok2xx(read.res.status) || !read.ident.orgs.includes(host.appTenant)) { this.diag('persona', pre, 'dual_org_unattested', { principalId: actor.p.id, tenantId: host.p.tenantId, ...(res ? { status: res.status } : {}) }); continue }
      this.pushDualOrg(actor, read.ident.orgs, read.res.exchangeId)
    }
  }
  private pushDualOrg(actor: Actor, orgs: readonly string[], exchangeId: string): void {
    this.personas.push({ personaId: `${actor.p.id}#dual_org`, kind: 'dual_org', ownerPrincipalId: actor.p.id, attestExchangeId: exchangeId, vector: { role: actor.p.role, tenantId: actor.p.tenantId, tier: actor.p.privilegeTier, authState: 'full', orgs } })
  }

  // ---- (b) multi-level canary child DAGs ---------------------------------------------------------------------------
  private async materializeCanaryDags(m: DomainTopologyManifest): Promise<void> {
    const names = new Set(m.entities.map(e => e.name.toLowerCase())), children = new Map<string, string[]>()
    for (const e of m.entities) { const parent = e.parent && names.has(e.parent.toLowerCase()) ? e.parent.toLowerCase() : ''; children.set(parent, [...(children.get(parent) ?? []), e.name.toLowerCase()]) }
    const creatable = [...names].filter(n => !TENANT_SEGS.has(n))
    if (creatable.length === 0) return
    const byTenant = this.actorsByTenant()
    if (byTenant.size === 0) { for (const n of creatable) this.diag('canary_dag', `entity:${n}`, 'no_test_principal_in_scope'); return }
    for (const [tenantId, actors] of byTenant) {
      const owner = actors[0]!, bind = this.actorBinding(owner), visit = new Set<string>()
      const walk = async (entity: string, parent: string | null, parentNodeId: string | null, depth: number, b: Map<string, string>): Promise<void> => {
        if (visit.has(entity)) return
        visit.add(entity)
        if (TENANT_SEGS.has(entity)) { for (const c of children.get(entity) ?? []) await walk(c, entity, null, depth, b); return }
        const ok = await this.createNode(owner, tenantId, entity, parent, parentNodeId, depth, b)
        for (const c of children.get(entity) ?? []) {
          if (ok) await walk(c, entity, ok.nodeId, depth + 1, ok.bind)
          else { visit.add(c); this.diag('canary_dag', `entity:${c}`, 'parent_unmaterialized', { tenantId }) }
        }
      }
      for (const root of children.get('') ?? []) await walk(root, null, null, 0, bind)
    }
  }
  private async createNode(owner: Actor, tenantId: string, entity: string, parent: string | null, parentNodeId: string | null, depth: number, bind: Map<string, string>): Promise<{ nodeId: string; bind: Map<string, string> } | null> {
    const pre = `entity:${entity}`, extra = { principalId: owner.p.id, tenantId }
    const create = this.shapes.find(s => {
      const n = s.segs.length, low = s.segs.map(x => x.toLowerCase())
      return s.route.method.toUpperCase() === 'POST' && low[n - 1] === entity && (parent ? n >= 3 && low[n - 3] === parent && isParam(s.segs[n - 2]!) : !s.segs.some(isParam))
    })
    if (!create) { this.diag('canary_dag', pre, 'no_create_route', extra); return null }
    const path = this.fillPath(create, bind)
    if (path === null) { this.diag('canary_dag', pre, 'unresolved_scope_param', extra); return null }
    const minted = this.canary(owner.p.id), canary = minted.value
    const res = await this.send(owner.p.id, create, path, { body: { name: canary, title: canary, description: canary } })
    if (!res || !ok2xx(res.status)) { this.diag('canary_dag', pre, 'create_failed', { ...extra, ...(res ? { status: res.status } : {}) }); return null }
    const id = resourceIdOf(res.bodyText, entity)
    if (!id) { this.diag('canary_dag', pre, 'no_resource_id', extra); return null }
    const next = new Map(bind).set(entity, id), createLow = create.segs.map(x => x.toLowerCase())
    const readShape = this.shapes.find(s => s.route.method.toUpperCase() === 'GET' && s.segs.length === create.segs.length + 1 && isParam(s.segs[s.segs.length - 1]!)
      && createLow.every((seg, i) => (isParam(seg) ? isParam(s.segs[i]!) : s.segs[i]!.toLowerCase() === seg)))
    const readPath = readShape ? this.fillPath(readShape, next) : null
    const read = readShape && readPath !== null ? await this.send(owner.p.id, readShape, readPath) : null
    if (!read || !ok2xx(read.status) || !(read.bodyText ?? '').includes(canary)) { this.diag('canary_dag', pre, 'canary_readback_failed', { ...extra, ...(read ? { status: read.status } : {}) }); return null }
    const nodeId = `wbn_${tenantId}_${entity}_${this.dag.length + 1}`
    this.dag.push({ nodeId, entity, parentNodeId, depth, tenantId, ownerPrincipalId: owner.p.id, resourceId: id, canary, tenancyCanary: minted.token, createdExchangeId: res.exchangeId, attestExchangeId: read.exchangeId, scope: 'world_seed' })
    return { nodeId, bind: next }
  }

  // ---- (c) derived credential contexts -----------------------------------------------------------------------------
  private async mintDerivedCredentials(m: DomainTopologyManifest): Promise<void> {
    for (const endpoint of m.derivedCredentialEndpoints) {
      const [method = '', rawPath = ''] = endpoint.split(' '), want = lowerSegs(rawPath).join('/')
      const shape = this.shapes.find(s => s.route.method.toUpperCase() === method.toUpperCase() && s.segs.map(x => x.toLowerCase()).join('/') === want)
      const byTenant = this.actorsByTenant()
      if (!shape || byTenant.size === 0) { this.diag('derived_credential', endpoint, shape ? 'no_test_principal_in_scope' : 'no_create_route'); continue }
      for (const [tenantId, actors] of byTenant) await this.mintForTenant(endpoint, shape, tenantId, actors)
    }
  }
  private async mintForTenant(endpoint: string, shape: Shape, tenantId: string, actors: readonly Actor[]): Promise<void> {
    let last: { reason: WorldReasonCode; status?: number } = { reason: 'mint_failed' }
    for (const owner of actors) {
      const path = this.fillPath(shape, this.actorBinding(owner))
      if (path === null) { last = { reason: 'unresolved_scope_param' }; continue }
      const canary = this.canary(owner.p.id).value, res = await this.send(owner.p.id, shape, path, { body: { name: canary, label: canary } })
      if (!res || !ok2xx(res.status)) { last = { reason: 'mint_failed', ...(res ? { status: res.status } : {}) }; continue }
      const cand = extractMintedCandidates({ status: res.status, bodyText: res.bodyText ?? '', headers: res.headers ?? {} })[0]
      if (!cand) { last = { reason: 'no_credential_minted' }; continue }
      const contextId = this.register(owner, owner.p.role, cand, endpoint, res, shape.route.origin)
      if (!contextId) return
      let attestation: MaterializedDerivedCredential['attestation'] = 'mint_only'
      if (cand.transport.kind !== 'signing_key') {
        const read = await this.readIdentity(owner.p.id, cand, shape.route.origin)
        if (read === 'no_route' || !read || !ok2xx(read.res.status)) { this.diag('derived_credential', endpoint, 'derived_credential_readback_failed', { principalId: owner.p.id, tenantId, ...(read && read !== 'no_route' ? { status: read.res.status } : {}) }); return }
        attestation = 'readback'
      }
      const ctx = this.input.provenance?.resolveByContextId(contextId)
      this.creds.push({
        contextId, parentPersona: owner.p.id, tenantId, kind: worldProvenanceKind(cand, endpoint), transport: worldProvenanceTransport(cand.transport),
        ...(cand.transport.kind === 'header' && cand.transport.headerName ? { headerName: cand.transport.headerName } : {}),
        endpoint, mintedExchangeId: res.exchangeId, valueDigest: ctx?.valueDigest ?? '', attestation,
      })
      this.adopt({ personaId: owner.p.id, ownerPrincipalId: owner.p.id, tenantId, contextId, value: cand.value, kind: cand.kind, transport: cand.transport, origin: shape.route.origin, mintedExchangeId: res.exchangeId })
      return
    }
    this.diag('derived_credential', endpoint, last.reason, { tenantId, ...(last.status !== undefined ? { status: last.status } : {}) })
  }
}

/** Secret-free compact digest of the materialized world for the live Persona World State (model-visible). */
export function renderMaterializedWorldDigest(world: MaterializedWorld): string {
  if (world.empty && world.diagnostics.length === 0) return ''
  const lines = ['## Materialized World (Stage 0.5, setup-only — never violation evidence)']
  for (const t of world.appTenants ?? []) lines.push(`- app-tenant ${t.principalId} ${t.field ?? 'tenant'}=${t.appTenantId} runTenant=${t.tenantId} via ${t.source}`)
  for (const p of world.personas) lines.push(`- persona ${p.personaId} [${p.kind}] role=${p.vector.role} tenant=${p.vector.tenantId} auth=${p.vector.authState}${p.vector.orgs.length > 1 ? ` orgs=${p.vector.orgs.join(',')}` : ''}`)
  for (const n of world.canaryDag) lines.push(`- canary ${n.entity}#${n.resourceId} tenant=${n.tenantId} owner=${n.ownerPrincipalId} depth=${n.depth}${n.parentNodeId ? ` parent=${n.parentNodeId}` : ''} node=${n.nodeId}`)
  for (const c of world.derivedCredentials) lines.push(`- derived ${c.kind} ${c.contextId} parent=${c.parentPersona} tenant=${c.tenantId} via ${c.endpoint}`)
  for (const d of world.diagnostics) lines.push(`- unsynthesizable ${d.kind} ${d.precondition}: ${d.reasonCode}`)
  return lines.join('\n')
}
