/**
 * C32 W1: pure seed-target planning for the coverage-gap static-obligation sweep (`static-obligation-sweep.ts`,
 * `layer: engine`). No I/O: every planner reads the enriched routes, the Plane-1 covered-op sets and the victim
 * owner's harvested `PersonaObjectLedger` entries, and returns the ordered owner-persona seed targets the sweep sends.
 *
 *   - `collectPairedNextActionTargets`: paired Next.js Server Actions hydrated with page-bound / ledger victim ids;
 *   - `planDetailTargets`: uncovered parameterized GET detail routes materialized with harvested victim ids
 *     (entity-matched first; speculative unbound routes capped by `resolveMatrixSweepUnboundFallbackCap`).
 */
import {
  harvestDestructiveReason,
  isSessionDestructiveText,
} from '../boundary/browser/scoped-browser-request-policy.ts'
import { decodeURIComponentSafe } from '../core/dedup/dedupe.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { materializeAppRouterRoute } from '../discovery/nextjs-server-actions.ts'
import { resolveMatrixSweepUnboundFallbackCap } from '../run-safety-budgets.ts'
import { buildNextActionHeaders, materializeMultiParamPath } from './matrix-sweep-protocol-slots.ts'
import {
  entityForFkName,
  getServerActionShapes,
  hydrateServerActionBody,
  isMutatingActionName,
  isSecondaryFkName,
  resolveNextActionPagePath,
  type ServerActionParamShape,
} from './next-action-hydrate.ts'
import type { PersonaObjectEntry, PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'

export const PARAM_SEG_RE =
  /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const ROUTE_PARAM_NAME_RE =
  /^(?::([A-Za-z_][A-Za-z0-9_]*)|\[([A-Za-z_][A-Za-z0-9_]*)\]|\{([A-Za-z_][A-Za-z0-9_]*)\})$/

export const normOrigin = (v: string): string => v.trim().toLowerCase()
export const normTenant = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase().replace(/_/g, '-')

/** One owner-persona seed request (`retryBody`: the alternate body a shape-miss / failed first send retries with). */
export interface SeedTarget {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly operationKey: string
  readonly retryBody?: string
  /** Retry `retryBody` on any failed first send (paired Server Actions); otherwise only on a GraphQL shape miss. */
  readonly retryOnAnyFailure?: boolean
  readonly prio: number
}

export interface NextActionOwner {
  readonly id: string
  readonly tenant: string
  readonly role: string
}

export interface PairedNextActionInput {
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

export function collectPairedNextActionTargets(input: PairedNextActionInput): SeedTarget[] {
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
      ...(seed.retryBody ? { retryBody: seed.retryBody, retryOnAnyFailure: true } : {}),
      operationKey,
      prio: 2,
    })
  }
  return out
}

export interface DetailPlanInput {
  readonly routes: readonly GridRoute[]
  readonly allowed: ReadonlySet<string>
  readonly coveredOps: ReadonlySet<string>
  readonly coveredGetPaths: ReadonlySet<string>
  /** The victim owner's harvested ledger entries (same tenant). */
  readonly victimEntries: readonly PersonaObjectEntry[]
}

/**
 * Uncovered parameterized GET detail routes materialized with harvested victim entity ids: entity-matched routes
 * first, then speculative (unbound) routes capped via `resolveMatrixSweepUnboundFallbackCap`.
 */
export function planDetailTargets(input: DetailPlanInput): SeedTarget[] {
  const { routes, allowed, coveredOps, coveredGetPaths, victimEntries } = input
  if (victimEntries.length === 0) return []
  const detailSeen = new Set<string>()
  const bound: SeedTarget[] = []
  const unbound: SeedTarget[] = []
  for (const r of routes) {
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
    ;(boundEntry ? bound : unbound).push({
      origin: o,
      method: 'GET',
      path: concrete,
      headers: { accept: 'application/json' },
      operationKey: `GET ${tpl}`,
      prio: boundEntry ? 0 : 1,
    })
  }
  return [...bound, ...unbound.slice(0, resolveMatrixSweepUnboundFallbackCap(bound.length))]
}
