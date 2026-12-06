/**
 * C25 W1-B: Coverage-gap static-obligation sweep & shared route enrichment (`layer: engine`).
 *
 * Absorbs `enrichMatrixSweepRoutes` (formerly `matrix-sweep-route-enrichment.ts`) and computes the
 * uncovered operation set against Plane-1 `CapturedWireVault.listTemplates()` (`coveredOps`),
 * seeding ONLY uncovered operations — static REST collection/detail routes, GraphQL SDL queries,
 * tRPC GET procedures, and paired Next.js Server Actions — directly into `CapturedWireVault` +
 * `PersonaObjectLedger` so `executeAutorizeReplay` + `confirmAutorizeAnomalies` run over ONE store.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  harvestDestructiveReason,
  isSessionDestructiveText,
} from '../boundary/browser/scoped-browser-request-policy.ts'
import { decodeURIComponentSafe } from '../core/dedup/dedupe.ts'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import type {
  DataAccessObligation,
  GraphqlSdlOperation,
} from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { materializeAppRouterRoute } from '../discovery/nextjs-server-actions.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import type { NamedSecret } from '../redact.ts'
import { resolveMatrixSweepUnboundFallbackCap } from '../run-safety-budgets.ts'
import { analyzeRepoAuthXRay, type AuthXRayReport } from './auth-xray.ts'
import type { AutorizeReplayTransport } from './autorize-replay.ts'
import {
  buildGraphqlBaselineSeedSpecs,
  buildNextActionHeaders,
  isTrpcPath,
  materializeMultiParamPath,
} from './matrix-sweep-protocol-slots.ts'
import {
  attachServerActionShapes,
  entityForFkName,
  getServerActionShapes,
  hydrateServerActionBody,
  isMutatingActionName,
  isSecondaryFkName,
  resolveNextActionPagePath,
  type ServerActionParamShape,
} from './next-action-hydrate.ts'
import type { PersonaObjectEntry, PersonaObjectLedger } from './persona-object-ledger.ts'
import { resolveMatrixSweepActors } from './principal-topology.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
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
  readonly secrets?: readonly NamedSecret[]
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly now?: () => number
}

export interface StaticObligationSweepResult {
  readonly activated: boolean
  readonly requestsSent: number
  readonly framesCaptured: number
  readonly enrichedRoutesCount: number
  readonly elapsedMs: number
}

const PARAM_SEG_RE =
  /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const ROUTE_PARAM_NAME_RE =
  /^(?::([A-Za-z_][A-Za-z0-9_]*)|\[([A-Za-z_][A-Za-z0-9_]*)\]|\{([A-Za-z_][A-Za-z0-9_]*)\})$/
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
// kovo-cap: physical:HEADLESS_FALLBACK_REQUEST_CEILING
const MAX_FALLBACK_REQUESTS = 48
// kovo-cap: physical:OBLIGATION_ROUTE_HINT_READ_CAP
const MAX_OBLIGATION_FILE_READ_BYTES = 8_192

const is2xx = (status: number): boolean => status >= 200 && status < 300
const normOrigin = (v: string): string => v.trim().toLowerCase()
const normTenant = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase().replace(/_/g, '-')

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
 * Shared route enrichment: base routes + AuthXRay routes + policy-lead route hints + static route projection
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
  const authXRay =
    input.precomputedAuthXRay ??
    (input.repoDir
      ? (() => {
          try {
            return analyzeRepoAuthXRay(input.repoDir!)
          } catch {
            return null
          }
        })()
      : null)
  for (const r of authXRay?.routes ?? []) if (r.path.startsWith('/')) add(r.method, r.path)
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

interface SeedTarget {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly operationKey: string
  readonly retryBody?: string
  readonly prio: number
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

interface NextActionOwner {
  readonly id: string
  readonly tenant: string
  readonly role: string
}

interface PairedNextActionInput {
  readonly actions: readonly RuntimeServerAction[]
  readonly routes: readonly GridRoute[]
  readonly allowed: ReadonlySet<string>
  readonly defaultOrigin: string
  readonly coveredOps: ReadonlySet<string>
  readonly ledger: PersonaObjectLedger | null | undefined
  readonly owner: NextActionOwner
  /** Concrete victim-owner URLs already captured (harvested page ids for `:param` page templates). */
  readonly concreteUrls: readonly string[]
}

const routeSegs = (raw: string): string[] =>
  (raw.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)

/**
 * Page-route param bindings: aligns a `:param` / `[param]` page template with the concrete page the action is
 * POSTed to (`/:environmentId/x` vs `/clx1/x`) and returns each bound segment as a victim-owned id entry, so a
 * Server Action arg naming that param (`{ environmentId }`) hydrates with the id the victim's own page carries.
 */
function bindPageRouteParams(
  template: string,
  concretePath: string,
  owner: NextActionOwner,
  origin: string,
): PersonaObjectEntry[] {
  const t = routeSegs(template)
  const c = routeSegs(concretePath)
  if (t.length !== c.length) return []
  const out: PersonaObjectEntry[] = []
  for (let i = 0; i < t.length; i += 1) {
    const m = ROUTE_PARAM_NAME_RE.exec(t[i]!)
    if (!m) {
      if (t[i] !== c[i]) return []
      continue
    }
    if (PARAM_SEG_RE.test(c[i]!)) return []
    const name = m[1] ?? m[2] ?? m[3]!
    const value = decodeURIComponentSafe(c[i]!).trim()
    if (!value) return []
    const prev = i > 0 && !ROUTE_PARAM_NAME_RE.test(t[i - 1]!) ? t[i - 1]! : name
    out.push({
      resourceId: value,
      entityKind: isSecondaryFkName(name) ? entityForFkName(name) : prev,
      fieldName: name,
      ownerPersona: owner.id,
      tenant: owner.tenant,
      role: owner.role,
      mintSource: 'browser',
      origin,
    })
  }
  return out
}

/** Page templates an action is reachable under: runtime page route/path templates, then the repo-colocated template. */
function pageTemplatesFor(
  action: RuntimeServerAction,
  shape: ServerActionParamShape | undefined,
): string[] {
  const raw = [action.pageRoute, action.pagePath, shape?.inferredPageTemplate]
  return raw
    .map(v => (v ?? '').trim())
    .filter(v => v && PARAM_SEG_RE.test(v))
    .map(v => (v.startsWith('/') ? v : `/${v}`))
}

/**
 * Seed bodies for one paired action. A parsed signature hydrates through `hydrateServerActionBody` over page-bound
 * ids first, then ledger ids. Without a parsed signature, page-bound params seed an object arg
 * `[{ <param>: <id> }]`, with a scalar positional `["<id>"]` retry for single-id signatures.
 */
function nextActionSeedBodies(
  shape: ServerActionParamShape | undefined,
  pageBound: readonly PersonaObjectEntry[],
  victimEntries: readonly PersonaObjectEntry[],
): { readonly body: string; readonly retryBody?: string; readonly boundFk: boolean } {
  if (shape) {
    const hydrated = hydrateServerActionBody(shape, [...pageBound, ...victimEntries])
    return { body: hydrated.body, boundFk: Boolean(hydrated.victimFkId) }
  }
  const last = pageBound[pageBound.length - 1]
  if (!last) return { body: '[]', boundFk: false }
  const obj = Object.fromEntries(pageBound.map(e => [e.fieldName, e.resourceId]))
  return {
    body: JSON.stringify([obj]),
    retryBody: JSON.stringify([last.resourceId]),
    boundFk: true,
  }
}

function collectPairedNextActionTargets(input: PairedNextActionInput): SeedTarget[] {
  const { actions, routes, allowed, defaultOrigin, coveredOps, ledger, owner } = input
  if (actions.length === 0) return []
  const shapes = getServerActionShapes(routes)
  const victimEntries = (ledger?.list() ?? []).filter(
    e => normTenant(e.tenant) === normTenant(owner.tenant),
  )
  const out: SeedTarget[] = []
  const seen = new Set<string>()
  for (const action of actions) {
    const actionId = action.actionId?.trim()
    if (!actionId) continue
    const origin = normOrigin(action.origin ?? defaultOrigin)
    if (!allowed.has(origin)) continue
    const shape = action.exportName
      ? shapes.find(s => s.actionName.toLowerCase() === action.exportName!.toLowerCase())
      : undefined
    // Pair read or non-destructive hydrated actions; destructive actions are blocked below by `harvestDestructiveReason`.
    if (shape?.isMutating && !action.exportName) continue
    const templates = pageTemplatesFor(action, shape)
    const rawPage = (action.pagePath ?? action.pageRoute ?? '').trim()
    // An unbound page template binds to a victim page URL already captured before falling back to ledger ids.
    const unboundTemplate = PARAM_SEG_RE.test(rawPage)
      ? templates[0]
      : !rawPage || rawPage === '/'
        ? shape?.inferredPagePath
          ? undefined
          : templates[0]
        : undefined
    const harvested = unboundTemplate
      ? materializeAppRouterRoute(unboundTemplate, {
          concreteUrls: input.concreteUrls,
          ids: victimEntries,
        })
      : undefined
    const pagePath = resolveNextActionPagePath(
      harvested ? { pagePath: harvested } : action,
      shape,
      routes,
      victimEntries,
    )
    const operationKey = `POST ${pagePath}#next-action:${actionId}`
    if (coveredOps.has(operationKey) || seen.has(`${origin}|${operationKey}`)) continue
    let parsedUrl: URL
    try {
      parsedUrl = new URL(pagePath, origin)
    } catch {
      continue
    }
    let pageBound: PersonaObjectEntry[] = []
    for (const tpl of templates) {
      pageBound = bindPageRouteParams(tpl, parsedUrl.pathname, owner, origin)
      if (pageBound.length > 0) break
    }
    // Page-bound ids only feed actions whose export name is known AND classified read-safe (non-mutating): an
    // unnamed or mutating action keeps the ledger-only hydration, so Pass 1 never arms a valid write with page ids.
    const exportName = action.exportName?.trim() ?? ''
    const readSafe = Boolean(exportName) && !shape?.isMutating && !isMutatingActionName(exportName)
    const seed = nextActionSeedBodies(shape, readSafe ? pageBound : [], victimEntries)
    if (shape?.isMutating && !seed.boundFk && victimEntries.length === 0) continue
    if (isSessionDestructiveText(exportName)) continue
    const blocked = [seed.body, seed.retryBody].some(
      b =>
        b !== undefined &&
        harvestDestructiveReason({ method: 'POST', url: parsedUrl, body: b }) !== null,
    )
    if (blocked) continue
    seen.add(`${origin}|${operationKey}`)
    out.push({
      origin,
      method: 'POST',
      path: pagePath,
      headers: buildNextActionHeaders(actionId),
      body: seed.body,
      ...(seed.retryBody ? { retryBody: seed.retryBody } : {}),
      operationKey,
      prio: 2,
    })
  }
  return out
}

/**
 * Coverage-gap static-obligation sweep: computes `coveredOps` from `CapturedWireVault.listTemplates()` and seeds
 * ONLY uncovered static REST collection/detail routes, GraphQL SDL queries, tRPC GET procedures, and paired
 * Next.js Server Actions directly into Plane-1 `CapturedWireVault` + `PersonaObjectLedger`.
 */
export async function runStaticObligationSweep(
  deps: StaticObligationSweepDeps,
): Promise<StaticObligationSweepResult> {
  const now = deps.now ?? (() => Date.now())
  const startedAt = now()
  const actors = resolveMatrixSweepActors(deps.principals)
  const victimOwner = actors.victimOwner
  const allowed = new Set(deps.allowedOrigins.map(normOrigin).filter(Boolean))
  const defaultOrigin = [...allowed][0] ?? ''
  const enrichedRoutes =
    deps.repoDir ||
    (deps.obligations?.length ?? 0) > 0 ||
    (deps.policyLeads?.length ?? 0) > 0 ||
    (deps.sdlOperations?.length ?? 0) > 0
      ? enrichMatrixSweepRoutes({
          baseRoutes: deps.routes,
          primaryOrigin: defaultOrigin || deps.routes[0]?.origin,
          ...(deps.repoDir !== undefined ? { repoDir: deps.repoDir } : {}),
          ...(deps.obligations ? { obligations: deps.obligations } : {}),
          ...(deps.policyLeads ? { policyLeads: deps.policyLeads } : {}),
          ...(deps.sdlOperations ? { sdlOperations: deps.sdlOperations } : {}),
          ...(deps.precomputedAuthXRay !== undefined
            ? { precomputedAuthXRay: deps.precomputedAuthXRay }
            : {}),
        })
      : [...deps.routes]
  if (!victimOwner || !defaultOrigin) {
    return {
      activated: false,
      requestsSent: 0,
      framesCaptured: 0,
      enrichedRoutesCount: enrichedRoutes.length,
      elapsedMs: Math.max(0, now() - startedAt),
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

  const stopped = (): boolean =>
    Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)
  let requestsSent = 0
  let framesCaptured = 0

  const probeOwner = async (
    origin: string,
    method: string,
    path: string,
    headers: Readonly<Record<string, string>>,
    body?: string,
  ): Promise<{ readonly ok: boolean; readonly responseBody?: string }> => {
    if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) return { ok: false }
    requestsSent += 1
    const res = await deps.transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      ...(body !== undefined ? { body } : {}),
      persona: victimOwner.id,
      ...(method !== 'GET' && method !== 'HEAD' ? { csrfBind: true } : {}),
    })
    if (!res || !is2xx(res.status))
      return { ok: false, ...(res ? { responseBody: res.responseBody } : {}) }
    const decReq = decodeProtocolRequest({
      origin,
      method,
      path,
      headers,
      ...(body !== undefined ? { body } : {}),
    })
    const decRes = decodeProtocolResponse(decReq, {
      status: res.status,
      headers: res.responseHeaders,
      body: res.responseBody,
    })
    if (decRes.outcome !== 'ok') return { ok: false, responseBody: res.responseBody }
    const frame = deps.vault.record({
      origin,
      method,
      path,
      requestHeaders: headers,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: victimOwner.id,
      hostExchangeId: res.hostExchangeId,
      ...(deps.secrets ? { secrets: deps.secrets } : {}),
    })
    if (frame) {
      framesCaptured += 1
      coveredOps.add(frame.operationKey)
      if (method === 'GET') {
        coveredGetPaths.add(`${origin}|${path.split('?')[0] ?? path}`)
        coveredGetPaths.add(`${origin}|${frame.pathTemplate}`)
      }
      deps.personaLedger?.ingestCapturedFrame(frame, deps.secrets)
    }
    return { ok: true, responseBody: res.responseBody }
  }

  // Pass 1: uncovered static REST collections, tRPC GET procedures, GraphQL SDL queries.
  const pass1: SeedTarget[] = [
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
  ]
  for (const target of pass1) {
    if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) break
    const first = await probeOwner(
      target.origin,
      target.method,
      target.path,
      target.headers,
      target.body,
    )
    if (
      !first.ok &&
      target.retryBody &&
      first.responseBody &&
      (first.responseBody.includes('Cannot query field') ||
        first.responseBody.includes('edges') ||
        first.responseBody.includes('Connection'))
    ) {
      await probeOwner(target.origin, target.method, target.path, target.headers, target.retryBody)
    }
  }

  // Pass 1.5: paired Next.js Server Actions hydrated with victim entity IDs harvested in Pass 1.
  const nextActions = collectPairedNextActionTargets({
    actions: deps.runtimeServerActions ?? [],
    routes: enrichedRoutes,
    allowed,
    defaultOrigin,
    coveredOps,
    ledger: deps.personaLedger,
    owner: { id: victimOwner.id, tenant: victimOwner.tenant, role: victimOwner.role },
    concreteUrls: deps.vault
      .listTemplates({ persona: victimOwner.id })
      .filter(f => f.method.toUpperCase() === 'GET' && is2xx(f.status))
      .map(f => f.pathAndQuery),
  })
  for (const target of nextActions) {
    if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) break
    const first = await probeOwner(
      target.origin,
      target.method,
      target.path,
      target.headers,
      target.body,
    )
    if (!first.ok && target.retryBody) {
      await probeOwner(target.origin, target.method, target.path, target.headers, target.retryBody)
    }
  }

  // Pass 2: materialize uncovered parameterized GET detail routes using harvested victim entity IDs.
  // Entity-matched routes run first; speculative (unbound) routes are capped via `resolveMatrixSweepUnboundFallbackCap`.
  const victimEntries = (deps.personaLedger?.list() ?? []).filter(
    e => normTenant(e.tenant) === normTenant(victimOwner.tenant),
  )
  if (victimEntries.length > 0 && !stopped()) {
    const detailSeen = new Set<string>()
    const jsonHdrs: Readonly<Record<string, string>> = { accept: 'application/json' }
    const boundDetails: Array<{ readonly origin: string; readonly path: string }> = []
    const unboundDetails: Array<{ readonly origin: string; readonly path: string }> = []
    for (const r of enrichedRoutes) {
      if (r.isAuthInfra || r.isMutation || r.method.toUpperCase() !== 'GET') continue
      const o = normOrigin(r.origin)
      if (!allowed.has(o) || !PARAM_SEG_RE.test(r.pathTemplate)) continue
      const tpl = normalizeRouteTemplate((r.pathTemplate.split('?')[0] ?? '').trim())
      if (coveredOps.has(`GET ${tpl}`) || coveredGetPaths.has(`${o}|${tpl}`)) continue
      const segs = (r.pathTemplate.split('?')[0] ?? '').split('/').filter(Boolean)
      const noun = (
        segs
          .slice(0, -1)
          .reverse()
          .find(s => !PARAM_SEG_RE.test(s) && s !== 'api' && !/^v\d+$/i.test(s)) ?? ''
      )
        .toLowerCase()
        .replace(/s$/, '')
      const boundEntry = victimEntries.find(
        e => e.entityKind.toLowerCase().replace(/s$/, '') === noun,
      )
      const matched = boundEntry ?? victimEntries[0]
      const concrete = materializeMultiParamPath(
        r.pathTemplate,
        matched?.resourceId ?? null,
        victimEntries,
      )
      if (!concrete) continue
      const key = `${o}|GET|${concrete}`
      if (detailSeen.has(key) || coveredGetPaths.has(`${o}|${concrete}`)) continue
      detailSeen.add(key)
      ;(boundEntry ? boundDetails : unboundDetails).push({ origin: o, path: concrete })
    }
    const unboundCap = resolveMatrixSweepUnboundFallbackCap(boundDetails.length)
    for (const item of [...boundDetails, ...unboundDetails.slice(0, unboundCap)]) {
      if (stopped() || requestsSent >= MAX_FALLBACK_REQUESTS) break
      await probeOwner(item.origin, 'GET', item.path, jsonHdrs)
    }
  }

  return {
    activated: requestsSent > 0,
    requestsSent,
    framesCaptured,
    enrichedRoutesCount: enrichedRoutes.length,
    elapsedMs: Math.max(0, now() - startedAt),
  }
}
