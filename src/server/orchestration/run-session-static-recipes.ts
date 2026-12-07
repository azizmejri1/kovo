/**
 * Host-derived static create recipes for `RunSession.entityFactory` (white-box `SessionStaticSurface` -> unattested
 * `StaticCreateRecipe`s; a live create must still echo a canary before any recipe is attested).
 *
 *   - REST `POST` routes with body slots, parameterized paths included (`/projects/:projectId/tasks`: the factory binds
 *     each template param to an entity of its kind at mint time).
 *   - Next.js Server Actions paired with their route-IR body slots (`next-action` header, positional array body).
 *   - tRPC `MUTATION` procedures, posted to the tRPC mount the run actually observed (SuperJSON `{ json }` framing when
 *     the observed tRPC traffic uses it); never a guessed mount.
 *   - GraphQL `Mutation` fields (route-IR resolvers + SDL operations) with route-IR argument slots, posted to the GraphQL
 *     endpoint the run actually observed, arguments as inline string literals (codec canary slots).
 *
 * Also projects the static Server Action surface into the factory's `actionExports` (action id -> export name).
 */
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import type { StaticCreateRecipe } from '../engine/entity-factory.ts'
import type { SessionStaticSurface } from './session-static-surface.ts'

const PLACEHOLDER = 'kovo'
const GQL_NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*$/

type SurfaceView = Pick<SessionStaticSurface, 'routeIr' | 'serverActions'>
type ObservedFrame = Pick<
  CapturedWireFrame,
  'transport' | 'pathTemplate' | 'pathAndQuery' | 'rawRequestBody'
>

const bodySlotNames = (
  slots: readonly { readonly name: string; readonly location: string }[],
): string[] =>
  [
    ...new Set(slots.filter(s => s.location === 'body' || s.location === 'input').map(s => s.name)),
  ].filter(Boolean)

/** Observed tRPC mount (`/api/trpc`) + SuperJSON framing, from the run's captured tRPC frames. */
function observedTrpcMount(
  frames: readonly ObservedFrame[],
): { mount: string; superJson: boolean } | null {
  const trpc = frames.filter(f => f.transport === 'trpc')
  const first = trpc[0]
  if (!first) return null
  const mount = first.pathTemplate.slice(0, first.pathTemplate.lastIndexOf('/'))
  const superJson = trpc.some(f =>
    /^\s*(?:\{\s*"0"\s*:\s*)?\{\s*"json"\s*:/.test(f.rawRequestBody ?? ''),
  )
  return mount.startsWith('/') ? { mount, superJson } : null
}

/** Observed GraphQL endpoint path (`/graphql`, `/api/graphql`), from the run's captured GraphQL frames. */
function observedGraphqlPath(frames: readonly ObservedFrame[]): string | null {
  const gql = frames.find(f => f.transport === 'graphql')
  return gql ? (gql.pathAndQuery.split('?')[0] ?? null) : null
}

/** Structural static create recipes from `SessionStaticSurface` (REST POST, Server Actions, tRPC + GraphQL mutations). */
export function staticCreateRecipesFromSurface(
  surface: SurfaceView,
  primaryOrigin: string,
  observedFrames: readonly ObservedFrame[] = [],
  sdlMutationFields: readonly string[] = [],
): StaticCreateRecipe[] {
  const origin = primaryOrigin.trim().toLowerCase()
  if (!origin.startsWith('http://') && !origin.startsWith('https://')) return []
  const out: StaticCreateRecipe[] = []
  const seen = new Set<string>()
  const push = (key: string, recipe: StaticCreateRecipe): void => {
    if (seen.has(key)) return
    seen.add(key)
    out.push(recipe)
  }
  const trpc = observedTrpcMount(observedFrames)
  const gqlPath = observedGraphqlPath(observedFrames)
  const sdlMutations = new Set(sdlMutationFields)
  for (const rec of surface.routeIr) {
    const names = bodySlotNames(rec.paramSlots)
    if (names.length === 0) continue
    const payload = Object.fromEntries(names.map(n => [n, PLACEHOLDER]))
    const method = rec.method.toUpperCase()
    if (rec.protocol === 'http' && method === 'POST') {
      const path = rec.pathTemplate.split('?')[0]?.trim() ?? ''
      if (!path.startsWith('/')) continue
      push(`POST ${path}`, {
        origin,
        method: 'POST',
        path,
        body: JSON.stringify(payload),
        contentType: 'application/json',
      })
    } else if (rec.protocol === 'trpc' && method === 'MUTATION' && trpc) {
      const proc = rec.pathTemplate.replace(/^#trpc:/, '')
      if (!proc || proc.includes('/')) continue
      push(`trpc ${proc}`, {
        origin,
        method: 'POST',
        path: `${trpc.mount}/${proc}`,
        body: JSON.stringify(trpc.superJson ? { json: payload } : payload),
        contentType: 'application/json',
      })
    } else if (rec.protocol === 'graphql' && gqlPath) {
      const field = rec.pathTemplate.replace(/^#gql:/, '')
      const isMutation = method === 'MUTATION' || sdlMutations.has(field)
      if (!isMutation || !GQL_NAME_RE.test(field) || !names.every(n => GQL_NAME_RE.test(n)))
        continue
      const args = names.map(n => `${n}: ${JSON.stringify(PLACEHOLDER)}`).join(', ')
      push(`gql ${field}`, {
        origin,
        method: 'POST',
        path: gqlPath,
        body: JSON.stringify({ query: `mutation { ${field}(${args}) { id } }` }),
        contentType: 'application/json',
      })
    }
  }
  for (const live of surface.serverActions.live) {
    const actionId = live.action.actionId?.trim()
    if (!actionId || !live.source) continue
    const irRec = surface.routeIr.find(
      r =>
        r.protocol === 'server_action' &&
        r.sourceFile === live.source!.file &&
        r.line === live.source!.line,
    )
    const names = bodySlotNames(irRec?.paramSlots ?? [])
    if (names.length === 0) continue
    const page = (live.action.pageRoute ?? live.action.pagePath ?? '/').trim() || '/'
    push(`POST ${page}#next-action:${actionId}`, {
      origin: live.action.origin?.trim().toLowerCase() || origin,
      method: 'POST',
      path: page,
      body: JSON.stringify([Object.fromEntries(names.map(n => [n, PLACEHOLDER]))]),
      contentType: 'text/plain;charset=UTF-8',
      protocolHeaders: { 'next-action': actionId },
    })
  }
  return out
}

/** Lower-case Server Action id -> export name (`createSurveyAction`), for the factory's action entity kinds. */
export function serverActionExportNames(surface: SurfaceView): Map<string, string> {
  const out = new Map<string, string>()
  for (const live of surface.serverActions.live) {
    const id = live.action.actionId?.trim().toLowerCase()
    const name = live.action.exportName?.trim()
    if (id && name && !out.has(id)) out.set(id, name)
  }
  return out
}
