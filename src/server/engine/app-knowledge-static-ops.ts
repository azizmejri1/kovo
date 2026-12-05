/**
 * Static route-IR projections for the read-only `AppKnowledgeIndex`: App Router / HTTP handlers the AuthXRay pass did
 * not list, and page-bound `'use server'` exports grouped by export name so a harvested live `Next-Action` id can be
 * paired with its source `file:line`. Pure and structural (no vocabulary lists); inputs are pre-bounded by the route IR.
 */
import type { RouteGuardIRRecord } from '../discovery/route-ir/index.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'

const ACTION_OP_MARKER = '#action:'

/** One static `'use server'` export (`file:line`) and every App Router page route the route IR bound it to. */
interface StaticActionSource {
  readonly name: string
  readonly file: string
  readonly line: number
  readonly pages: string[]
}

/** Group route-IR server-action records by export name (one source per `file:line`, pages unioned). */
function staticActionSources(
  records: readonly RouteGuardIRRecord[] | undefined,
): Map<string, StaticActionSource[]> {
  const byName = new Map<string, StaticActionSource[]>()
  for (const r of records ?? []) {
    if (r.protocol !== 'server_action') continue
    const cut = r.opKey.lastIndexOf(ACTION_OP_MARKER)
    const name = cut >= 0 ? r.opKey.slice(cut + ACTION_OP_MARKER.length) : ''
    if (!name) continue
    const list = byName.get(name) ?? []
    let src = list.find(s => s.file === r.sourceFile && s.line === r.line)
    if (!src) {
      src = { name, file: r.sourceFile, line: r.line, pages: [] }
      list.push(src)
      byName.set(name, list)
    }
    if (!src.pages.includes(r.pathTemplate)) src.pages.push(r.pathTemplate)
  }
  return byName
}

/** Static source of a live action by export name; with several same-named exports, the one bound to the live page wins. */
function pickStaticActionSource(
  sources: ReadonlyMap<string, readonly StaticActionSource[]>,
  exportName: string | undefined,
  page: string | undefined,
): StaticActionSource | undefined {
  const list = exportName ? sources.get(exportName) : undefined
  if (!list || list.length === 0) return undefined
  return (page ? list.find(s => s.pages.some(p => pageMatches(p, page))) : undefined) ?? list[0]
}

const pageSegs = (p: string): string[] => p.split(/[?#]/, 1)[0]!.split('/').filter(Boolean)
const isParamSeg = (seg: string): boolean =>
  seg.startsWith(':') || (seg.startsWith('[') && seg.endsWith(']'))

/** A static page template (`/:scopeId/settings`, `/[scopeId]/settings`) matches a live page (concrete or template). */
function pageMatches(template: string, live: string): boolean {
  const t = pageSegs(template),
    l = pageSegs(live)
  return (
    t.length === l.length &&
    t.every((seg, i) => isParamSeg(seg) || isParamSeg(l[i]!) || seg === l[i])
  )
}

/** Source-only `server_action` index entry fields (a static export no harvested live `Next-Action` id paired with). */
export interface SourceOnlyActionDraft {
  readonly id: string
  readonly pathTemplate: string | undefined
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly summary: string
}

/**
 * Pair every live action with the static `'use server'` export of the same name (`file:line`), and return the static
 * exports no live id paired with as source-only entries (first bound page + the count of further pages).
 */
export function pairStaticServerActions(
  actions: readonly RuntimeServerAction[],
  records: readonly RouteGuardIRRecord[] | undefined,
): {
  readonly live: ReadonlyArray<{
    readonly action: RuntimeServerAction
    readonly source?: StaticActionSource
  }>
  readonly sourceOnly: readonly SourceOnlyActionDraft[]
} {
  const sources = staticActionSources(records)
  const paired = new Set<StaticActionSource>()
  const live = actions.map(action => {
    const source = pickStaticActionSource(
      sources,
      action.exportName,
      action.pageRoute ?? action.pagePath,
    )
    if (source) paired.add(source)
    return source ? { action, source } : { action }
  })
  const sourceOnly = [...sources.values()]
    .flat()
    .filter(src => !paired.has(src))
    .map(src => {
      const page = src.pages[0]
      const more = src.pages.length > 1 ? ` (+${src.pages.length - 1} page(s))` : ''
      return {
        id: `action-src:${src.file}:${src.line}:${src.name}`,
        pathTemplate: page,
        file: src.file,
        line: src.line,
        symbol: src.name,
        summary: `server action ${src.name} on ${page}${more} (source only; live Next-Action id not harvested)`,
      }
    })
  return { live, sourceOnly }
}

/** Route-IR HTTP records with a concrete `/` path whose `METHOD path` the AuthXRay routes do not already carry. */
export function staticHttpRoutes(
  records: readonly RouteGuardIRRecord[] | undefined,
  xrayRoutes: readonly { readonly method: string; readonly path: string }[],
): RouteGuardIRRecord[] {
  const xrayKeys = new Set(xrayRoutes.map(r => `${r.method} ${r.path}`))
  return (records ?? []).filter(
    r =>
      r.protocol === 'http' &&
      r.pathTemplate.startsWith('/') &&
      !xrayKeys.has(`${r.method} ${r.pathTemplate}`),
  )
}
