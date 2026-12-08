/**
 * C25 W1-B: Coverage-gap static-obligation sweep & shared route enrichment (`layer: engine`).
 *
 * Absorbs `enrichMatrixSweepRoutes` (formerly `matrix-sweep-route-enrichment.ts`) and computes the
 * uncovered operation set against Plane-1 `CapturedWireVault.listTemplates()` (`coveredOps`),
 * seeding ONLY uncovered operations — static REST collection/detail routes, GraphQL SDL queries,
 * tRPC GET procedures, and paired Next.js Server Actions — directly into `CapturedWireVault` +
 * `PersonaObjectLedger` so `executeAutorizeReplay` + `confirmAutorizeAnomalies` run over ONE store.
 *
 * C32 W1: the static surface is the session's (held route projection + already-built route IR; no synchronous repo
 * re-walk), seed probes run under the caller's bounded child `AbortSignal` over ONE workload-scaled request ceiling
 * and `concurrency` lanes, and decoded 2xx frames commit in INPUT order (deterministic vault / ledger order). The
 * dependent seed phases (collections -> paired Server Actions -> detail routes) each read the ids the previous one
 * harvested; target planning is pure (`static-obligation-seed-plan.ts`).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import type {
  DataAccessObligation,
  GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import type { NamedSecret } from '../redact.ts'
import {
  resolveStaticObligationFallbackBudget,
  type ResolvedStaticObligationFallbackBudget,
} from '../core/budgets/run-safety-budgets-workload.ts'
import { classifyTargetClass } from '../target-load-policy.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import {
  mapAutorizePool,
  type AutorizeReplayResponse,
  type AutorizeReplayTransport,
} from './autorize-replay.ts'
import { buildGraphqlBaselineSeedSpecs, isTrpcPath } from './matrix-sweep-protocol-slots.ts'
import { attachServerActionShapes } from './next-action-hydrate.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import { resolveMatrixSweepActors } from './principal-topology.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import {
  collectPairedNextActionTargets,
  normOrigin,
  normTenant,
  PARAM_SEG_RE,
  planDetailTargets,
  type SeedTarget,
} from './static-obligation-seed-plan.ts'
import { staticRouteProjectionFor } from './static-route-projection.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'

export interface EnrichMatrixSweepRoutesInput {
  readonly baseRoutes: readonly GridRoute[]
  readonly primaryOrigin: string | undefined
  readonly repoDir?: string | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly precomputedAuthXRay?: AuthXRayReport | null
  /** The session's already-built route IR (`SessionStaticSurface.routeIr`): HTTP records enrich without a repo walk. */
  readonly staticRouteIr?: readonly RouteGuardIRRecord[]
}

export interface StaticObligationSweepDeps {
  readonly vault: CapturedWireVaultPort
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly allowedOrigins: readonly string[]
  readonly transport: AutorizeReplayTransport
  readonly personaLedger?: PersonaObjectLedger | null
  readonly obligations?: readonly DataAccessObligation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly repoDir?: string | null
  readonly precomputedAuthXRay?: AuthXRayReport | null
  readonly staticRouteIr?: readonly RouteGuardIRRecord[]
  readonly secrets?: readonly NamedSecret[]
  /** The seeder's bounded child signal (the pre-swarm stage mints it with the seed-sweep deadline). */
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly now?: () => number
  /** Run-event sink: reports `autorize.static_sweep.budget_truncated` when the request ceiling leaves targets unsent. */
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
}

export interface StaticObligationSweepResult {
  readonly activated: boolean
  readonly requestsSent: number
  readonly framesCaptured: number
  readonly enrichedRoutesCount: number
  readonly elapsedMs: number
}

const ROUTE_HINT_PREFIX_RE = /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)/i
const ROUTE_HINT_RE = /\b(GET|POST|PUT|PATCH|DELETE)\s+(\/[A-Za-z0-9_/:.{}-]+)/g
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const STATIC_ASSET_EXTS = new Set([
  'js',
  'mjs',
  'cjs',
  'css',
  'map',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'webp',
  'ico',
  'woff',
  'woff2',
  'ttf',
  'eot',
  'pdf',
])
// kovo-cap: physical:OBLIGATION_ROUTE_HINT_READ_CAP
const MAX_OBLIGATION_FILE_READ_BYTES = 8_192

const is2xx = (status: number): boolean => status >= 200 && status < 300

function isStaticAssetPath(pathname: string): boolean {
  const clean = pathname.split('?')[0] ?? pathname
  const dot = clean.lastIndexOf('.')
  if (dot < 0 || dot < clean.lastIndexOf('/')) return false
  return STATIC_ASSET_EXTS.has(clean.slice(dot + 1).toLowerCase())
}

/** Extract concrete `METHOD /path` route hints from a white-box obligation source file (bounded read). */
export function extractRouteHintsFromObligationFile(
  repoDir: string | null | undefined,
  relFile: string,
): Array<{ method: string; path: string }> {
  if (!repoDir || !relFile || relFile.includes('..') || relFile.startsWith('/')) return []
  const abs = join(repoDir, relFile)
  if (!existsSync(abs)) return []
  try {
    const text = readFileSync(abs, 'utf8').slice(0, MAX_OBLIGATION_FILE_READ_BYTES)
    const out: Array<{ method: string; path: string }> = []
    const seen = new Set<string>()
    ROUTE_HINT_RE.lastIndex = 0
    for (let m = ROUTE_HINT_RE.exec(text); m; m = ROUTE_HINT_RE.exec(text)) {
      const method = m[1]!.toUpperCase()
      const path = m[2]!.replace(/[.,;:)`'"]+$/, '')
      const key = `${method} ${path}`
      if (!seen.has(key)) {
        seen.add(key)
        out.push({ method, path })
      }
    }
    return out
  } catch {
    return []
  }
}

/**
 * Shared route enrichment: base routes + precomputed AuthXRay routes / the session's HTTP route IR (never a synchronous
 * repo re-walk) + policy-lead route hints + static route projection
 * (HTTP routes, tRPC procedures on resolved live mounts, obligation hints, Server Action shapes) + GraphQL mount.
 */
export function enrichMatrixSweepRoutes(input: EnrichMatrixSweepRoutesInput): GridRoute[] {
  const primaryOrigin = input.primaryOrigin?.trim().toLowerCase()
  if (!primaryOrigin) return [...input.baseRoutes]
  const seen = new Set(
    input.baseRoutes.map(
      r => `${r.origin.trim().toLowerCase()} ${r.method.toUpperCase()} ${r.pathTemplate}`,
    ),
  )
  const out: GridRoute[] = [...input.baseRoutes]
  const add = (method: string, pathTemplate: string): void => {
    const m = method.toUpperCase()
    const key = `${primaryOrigin} ${m} ${pathTemplate}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({
      routeKey: key,
      origin: primaryOrigin,
      method: m,
      pathTemplate,
      authSchemes: [],
      isMutation: MUTATION_METHODS.has(m),
      isAuthInfra: false,
      authoritative: true,
    })
  }
  for (const r of input.precomputedAuthXRay?.routes ?? [])
    if (r.path.startsWith('/')) add(r.method, r.path)
  for (const r of input.staticRouteIr ?? []) {
    if (r.protocol !== 'http' || !r.pathTemplate.startsWith('/')) continue
    add(r.method === 'ALL' ? 'GET' : r.method, r.pathTemplate)
  }
  for (const lead of input.policyLeads ?? []) {
    const m = lead.routeHint ? ROUTE_HINT_PREFIX_RE.exec(lead.routeHint.trim()) : null
    if (m) add(m[1]!, m[2]!.split('#')[0]!)
  }
  if (input.repoDir) {
    const projection = staticRouteProjectionFor(input.repoDir)
    for (const r of projection.httpRoutes) add(r.method, r.path)
    if (projection.trpcProcedures.length > 0) {
      const { mounts } = resolveTrpcMountPrefix(out, input.repoDir, projection.audit)
      for (const t of projection.trpcProcedures) {
        for (const mount of mounts) add(t.method, `${mount}/${t.proc}`)
      }
    }
    for (const obl of input.obligations ?? []) {
      for (const h of extractRouteHintsFromObligationFile(input.repoDir, obl.file)) {
        add(h.method, h.path)
      }
    }
    if (projection.serverActionShapes.length > 0) {
      attachServerActionShapes(out, projection.serverActionShapes)
    }
  }
  if ((input.sdlOperations?.length ?? 0) > 0) {
    add('POST', '/graphql')
    // Metadata-schema SDL operations are served on a sibling `/metadata` GraphQL mount, not `/graphql`.
    if (input.sdlOperations!.some(isMetadataSdlOperation)) add('POST', '/metadata')
  }
  return out
}

const isMetadataSdlOperation = (op: GraphqlSdlOperation): boolean =>
  op.file.toLowerCase().includes('metadata')

/** GraphQL mounts already observed live in the vault (`POST <mount>#gql:…`), as routes that outrank static guesses. */
function observedGraphqlMountRoutes(frames: readonly CapturedWireFrame[]): GridRoute[] {
  const out: GridRoute[] = []
  const seen = new Set<string>()
  for (const f of frames) {
    if (f.method.toUpperCase() !== 'POST' || !f.operationKey.includes('#gql:')) continue
    const origin = normOrigin(f.origin)
    const pathTemplate = (f.pathTemplate.split('?')[0] ?? '').trim()
    const key = `${origin} POST ${pathTemplate}`
    if (!pathTemplate.startsWith('/') || seen.has(key)) continue
    seen.add(key)
    out.push({
      routeKey: key,
      origin,
      method: 'POST',
      pathTemplate,
      authSchemes: [],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    })
  }
  return out
}

function isCovered(
  coveredOps: ReadonlySet<string>,
  coveredGetPaths: ReadonlySet<string>,
  origin: string,
  method: string,
  path: string,
  operationKey: string,
): boolean {
  if (coveredOps.has(operationKey)) return true
  if (method === 'GET') {
    const clean = path.split('?')[0] ?? path
    if (coveredGetPaths.has(`${origin}|${clean}`)) return true
    if (coveredGetPaths.has(`${origin}|${normalizeRouteTemplate(clean)}`)) return true
  }
  return false
}

function collectRestAndTrpcTargets(
  routes: readonly GridRoute[],
  policyLeads: readonly MissingRoleGuardLead[],
  allowed: ReadonlySet<string>,
  defaultOrigin: string,
  coveredOps: ReadonlySet<string>,
  coveredGetPaths: ReadonlySet<string>,
): SeedTarget[] {
  const out: SeedTarget[] = []
  const seen = new Set<string>()
  const add = (origin: string, path: string, prio: number): void => {
    const o = normOrigin(origin)
    const p = (path.split('#')[0] ?? '').trim()
    if (!allowed.has(o) || !p.startsWith('/') || p === '/' || isStaticAssetPath(p)) return
    const opKey = decodeProtocolRequest({ origin: o, method: 'GET', path: p }).operationKey
    if (isCovered(coveredOps, coveredGetPaths, o, 'GET', p, opKey)) return
    const key = `${o}|GET|${p}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({
      origin: o,
      method: 'GET',
      path: p,
      headers: { accept: 'application/json' },
      operationKey: opKey,
      prio,
    })
  }
  for (const lead of policyLeads) {
    const m = /^GET\s+(\/\S+)/i.exec(lead.routeHint?.trim() ?? '')
    if (m && !PARAM_SEG_RE.test(m[1]!)) add(defaultOrigin, m[1]!, 0)
  }
  for (const r of routes) {
    if (r.isAuthInfra || r.isMutation || r.method.toUpperCase() !== 'GET') continue
    const clean = (r.pathTemplate.split('?')[0] ?? '').trim()
    if (PARAM_SEG_RE.test(clean)) continue
    const prio = isTrpcPath(clean) ? 1 : clean.startsWith('/api/') ? 1 : 2
    add(r.origin, clean, prio)
  }
  return out.sort(
    (a, b) => a.prio - b.prio || a.path.localeCompare(b.path) || a.origin.localeCompare(b.origin),
  )
}

function collectGraphqlTargets(
  sdlOperations: readonly GraphqlSdlOperation[],
  routes: readonly GridRoute[],
  allowed: ReadonlySet<string>,
  coveredOps: ReadonlySet<string>,
): SeedTarget[] {
  if (sdlOperations.length === 0) return []
  const out: SeedTarget[] = []
  const headers: Readonly<Record<string, string>> = {
    accept: 'application/json',
    'content-type': 'application/json',
  }
  for (const spec of buildGraphqlBaselineSeedSpecs(sdlOperations, routes, allowed)) {
    if (coveredOps.has(spec.operationKey)) continue
    out.push({
      origin: spec.origin,
      method: 'POST',
      path: spec.path,
      headers,
      body: spec.body,
      operationKey: spec.operationKey,
      ...(spec.connectionRetryBody ? { retryBody: spec.connectionRetryBody } : {}),
      prio: spec.prio,
    })
  }
  return out
}

/** One owner send: `sent: false` = refused before the wire (stop / budget); `commit` records a decoded 2xx frame. */
interface OwnerSend {
  readonly sent: boolean
  readonly ok: boolean
  readonly responseBody?: string
  readonly commit?: () => void
}

interface OwnerSeederInput {
  readonly vault: CapturedWireVaultPort
  readonly transport: AutorizeReplayTransport
  readonly personaLedger?: PersonaObjectLedger | null
  readonly secrets?: readonly NamedSecret[]
  readonly ownerId: string
  readonly budget: ResolvedStaticObligationFallbackBudget
  readonly stopped: () => boolean
  /** Covered-op sets the later seed phases read; committed frames extend them. */
  readonly coveredOps: Set<string>
  readonly coveredGetPaths: Set<string>
}

/** A GraphQL connection / unknown-field reply the target's alternate body (`retryBody`) may satisfy. */
const graphqlShapeMiss = (reply: string): boolean =>
  reply.includes('Cannot query field') || reply.includes('edges') || reply.includes('Connection')

/**
 * Bounded-concurrency owner-persona seeder: ONE request ceiling reserved synchronously before each await (concurrent
 * lanes never overshoot it); decoded 2xx frames commit to `CapturedWireVault` + `PersonaObjectLedger` in INPUT order.
 */
class OwnerSeeder {
  requestsSent = 0
  framesCaptured = 0
  /** Targets never sent because the run stopped or the request ceiling was reached. */
  unsentTargets = 0
  private readonly input: OwnerSeederInput

  constructor(input: OwnerSeederInput) {
    this.input = input
  }

  get exhausted(): boolean {
    return this.requestsSent >= this.input.budget.maxRequests
  }

  /** Seed `targets` over `budget.concurrency` lanes (one alternate-body retry each); commit frames in input order. */
  async runPhase(targets: readonly SeedTarget[]): Promise<void> {
    const results = await mapAutorizePool(
      targets,
      this.input.budget.concurrency,
      t => this.probe(t),
      () => this.input.stopped() || this.exhausted,
    )
    for (const sends of results) {
      if (!sends?.[0]?.sent) this.unsentTargets += 1
      for (const s of sends ?? []) s.commit?.()
    }
  }

  private async probe(target: SeedTarget): Promise<readonly OwnerSend[]> {
    const first = await this.send(target, target.body)
    const { retryBody } = target
    if (first.ok || !retryBody) return [first]
    if (!target.retryOnAnyFailure && !graphqlShapeMiss(first.responseBody ?? '')) return [first]
    return [first, await this.send(target, retryBody)]
  }

  private async send(t: SeedTarget, body: string | undefined): Promise<OwnerSend> {
    if (this.input.stopped() || this.exhausted) return { sent: false, ok: false }
    this.requestsSent += 1
    const { origin, method, path, headers } = t
    const withBody = body !== undefined ? { body } : {}
    const res = await this.input.transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      ...withBody,
      persona: this.input.ownerId,
      ...(method !== 'GET' && method !== 'HEAD' ? { csrfBind: true } : {}),
    })
    if (!res || res.status < 200 || res.status >= 300)
      return { sent: true, ok: false, ...(res ? { responseBody: res.responseBody } : {}) }
    const decReq = decodeProtocolRequest({ origin, method, path, headers, ...withBody })
    const decRes = decodeProtocolResponse(decReq, {
      status: res.status,
      headers: res.responseHeaders,
      body: res.responseBody,
    })
    if (decRes.outcome !== 'ok') return { sent: true, ok: false, responseBody: res.responseBody }
    return {
      sent: true,
      ok: true,
      responseBody: res.responseBody,
      commit: () => this.record(t, body, res),
    }
  }

  private record(t: SeedTarget, body: string | undefined, res: AutorizeReplayResponse): void {
    const { vault, personaLedger, secrets, coveredOps, coveredGetPaths } = this.input
    const frame = vault.record({
      origin: t.origin,
      method: t.method,
      path: t.path,
      requestHeaders: t.headers,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: this.input.ownerId,
      hostExchangeId: res.hostExchangeId,
      ...(secrets ? { secrets } : {}),
    })
    if (!frame) return
    this.framesCaptured += 1
    coveredOps.add(frame.operationKey)
    if (t.method === 'GET') {
      coveredGetPaths.add(`${t.origin}|${t.path.split('?')[0] ?? t.path}`)
      coveredGetPaths.add(`${t.origin}|${frame.pathTemplate}`)
    }
    personaLedger?.ingestCapturedFrame(frame, secrets)
  }
}

/**
 * Coverage-gap static-obligation sweep: computes `coveredOps` from `CapturedWireVault.listTemplates()` and seeds
 * ONLY uncovered static REST collection/detail routes, GraphQL SDL queries, tRPC GET procedures, and paired
 * Next.js Server Actions directly into Plane-1 `CapturedWireVault` + `PersonaObjectLedger`. Bounded by `deps.signal`
 * (the caller's seed-sweep child deadline), `deps.shouldStop` and one workload-scaled request ceiling (truncation:
 * `autorize.static_sweep.budget_truncated`).
 */
export async function runStaticObligationSweep(
  deps: StaticObligationSweepDeps,
): Promise<StaticObligationSweepResult> {
  const now = deps.now ?? (() => Date.now())
  const startedAt = now()
  const victimOwner = resolveMatrixSweepActors(deps.principals).victimOwner
  const allowed = new Set(deps.allowedOrigins.map(normOrigin).filter(Boolean))
  const defaultOrigin = [...allowed][0] ?? ''
  const enrich =
    deps.repoDir ||
    (deps.staticRouteIr?.length ?? 0) > 0 ||
    (deps.obligations?.length ?? 0) > 0 ||
    (deps.policyLeads?.length ?? 0) > 0 ||
    (deps.sdlOperations?.length ?? 0) > 0
  const enrichedRoutes = enrich
    ? enrichMatrixSweepRoutes({
        baseRoutes: deps.routes,
        primaryOrigin: defaultOrigin || deps.routes[0]?.origin,
        ...(deps.repoDir !== undefined ? { repoDir: deps.repoDir } : {}),
        ...(deps.obligations ? { obligations: deps.obligations } : {}),
        ...(deps.policyLeads ? { policyLeads: deps.policyLeads } : {}),
        ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}),
        ...(deps.precomputedAuthXRay ? { precomputedAuthXRay: deps.precomputedAuthXRay } : {}),
        ...(deps.staticRouteIr ? { staticRouteIr: deps.staticRouteIr } : {}),
      })
    : [...deps.routes]
  const elapsed = () => Math.max(0, now() - startedAt)
  if (!victimOwner || !defaultOrigin) {
    return {
      activated: false,
      requestsSent: 0,
      framesCaptured: 0,
      enrichedRoutesCount: enrichedRoutes.length,
      elapsedMs: elapsed(),
    }
  }

  const coveredOps = new Set<string>()
  const coveredGetPaths = new Set<string>()
  const vaultFrames = deps.vault.listTemplates()
  for (const f of vaultFrames) {
    coveredOps.add(f.operationKey)
    if (f.method.toUpperCase() === 'GET') {
      coveredGetPaths.add(`${f.origin}|${f.pathAndQuery.split('?')[0] ?? f.pathAndQuery}`)
      coveredGetPaths.add(`${f.origin}|${f.pathTemplate}`)
    }
  }
  const budget = resolveStaticObligationFallbackBudget({
    discoveredOps:
      enrichedRoutes.length +
      (deps.sdlOperations?.length ?? 0) +
      (deps.runtimeServerActions?.length ?? 0),
    anyExternalOrigin: [...allowed].some(
      o => classifyTargetClass(o, { allowLocalLab: true }) === 'external',
    ),
  })
  const stopped = (): boolean =>
    Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)
  const seeder = new OwnerSeeder({
    vault: deps.vault,
    transport: deps.transport,
    ...(deps.personaLedger !== undefined ? { personaLedger: deps.personaLedger } : {}),
    ...(deps.secrets ? { secrets: deps.secrets } : {}),
    ownerId: victimOwner.id,
    budget,
    stopped,
    coveredOps,
    coveredGetPaths,
  })
  const owner = { id: victimOwner.id, tenant: victimOwner.tenant, role: victimOwner.role }
  const victimEntries = () =>
    (deps.personaLedger?.list() ?? []).filter(
      e => normTenant(e.tenant) === normTenant(owner.tenant),
    )
  // Each phase plans over the ids the previous one harvested: collections (REST, tRPC GET, GraphQL SDL queries) ->
  // paired Server Actions -> parameterized GET detail routes.
  const phases: readonly (() => SeedTarget[])[] = [
    () => [
      ...collectRestAndTrpcTargets(
        enrichedRoutes,
        deps.policyLeads ?? [],
        allowed,
        defaultOrigin,
        coveredOps,
        coveredGetPaths,
      ),
      ...collectGraphqlTargets(
        deps.sdlOperations ?? [],
        [...observedGraphqlMountRoutes(vaultFrames), ...enrichedRoutes],
        allowed,
        coveredOps,
      ),
    ],
    () =>
      collectPairedNextActionTargets({
        actions: deps.runtimeServerActions ?? [],
        routes: enrichedRoutes,
        allowed,
        defaultOrigin,
        coveredOps,
        ledger: deps.personaLedger,
        owner,
        concreteUrls: deps.vault
          .listTemplates({ persona: owner.id })
          .filter(f => f.method.toUpperCase() === 'GET' && is2xx(f.status))
          .map(f => f.pathAndQuery),
      }),
    () =>
      planDetailTargets({
        routes: enrichedRoutes,
        allowed,
        coveredOps,
        coveredGetPaths,
        victimEntries: victimEntries(),
      }),
  ]
  for (const plan of phases) {
    if (stopped()) break
    await seeder.runPhase(plan())
  }

  if (seeder.unsentTargets > 0 && seeder.exhausted) {
    deps.onEvent?.(
      'autorize.static_sweep.budget_truncated',
      `Static-obligation sweep reached its ${budget.maxRequests}-request ceiling with ${seeder.unsentTargets} ` +
        'target(s) unsent.',
      {
        maxRequests: budget.maxRequests,
        requestsSent: seeder.requestsSent,
        unsentTargets: seeder.unsentTargets,
        discoveredOps: budget.discoveredOps,
        scaled: budget.scaled,
        concurrency: budget.concurrency,
        targetClass: budget.targetClass,
      },
    )
  }
  return {
    activated: seeder.requestsSent > 0,
    requestsSent: seeder.requestsSent,
    framesCaptured: seeder.framesCaptured,
    enrichedRoutesCount: enrichedRoutes.length,
    elapsedMs: elapsed(),
  }
}
