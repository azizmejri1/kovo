/**
 * Investigator "Exact Known Routes by Origin" directory (extracted from `lead-market.ts` for the 800-LOC cap).
 *
 * Entries dedup on the canonical OPERATION key (`canonicalOperationTemplate`): `POST /graphql#gql:mutation:a` and
 * `POST /graphql#gql:mutation:b` are two operations, never one `/graphql` line. Plain routes and multiplexed operations get
 * separate budgets so a 700-operation GraphQL schema can neither crowd out REST routes nor be hidden behind them; whatever
 * does not fit is counted, and the model is told it may still target operations it finds in source.
 */
import type { CrownJewelAsset } from './asset-triage.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridRoute } from './proxy-grid.ts'
import { canonicalOperationTemplate, operationSuffixOfTemplate } from '../core/url/operation-suffix.ts'

const ROUTE_DIR_MUTATION_VERBS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
/** Default plain-route entries (compact Turn-1 kickoff). */
export const DEFAULT_ROUTE_DIRECTORY_ENTRIES = 24
/** Additional entries reserved for multiplexed operations (`#gql:` / `#trpc:` / `#next-action:`): 24 + 96 = 120 total. */
export const DEFAULT_ROUTE_DIRECTORY_OPERATION_ENTRIES = 96

/** Compact deduped exact-route directory by approved origin. */
export function renderOriginRouteDirectory(input: {
  readonly asset: CrownJewelAsset
  readonly allowedOrigins: readonly string[]
  readonly liveRoutes: readonly GridRoute[]
  readonly authXRay: { readonly routes: ReadonlyArray<{ readonly service: string; readonly method: string; readonly path: string }>; readonly asymmetries: ReadonlyArray<{ readonly method: string; readonly path: string }> } | null
  readonly serviceOriginMap: Readonly<Record<string, readonly string[]>>
  readonly maxEntries?: number
  readonly maxOperationEntries?: number
  readonly perOriginFloor?: number
}): string {
  const maxEntries = input.maxEntries ?? DEFAULT_ROUTE_DIRECTORY_ENTRIES
  const maxOperationEntries = input.maxOperationEntries ?? DEFAULT_ROUTE_DIRECTORY_OPERATION_ENTRIES
  const perOriginFloor = input.perOriginFloor ?? 4
  const primary = input.allowedOrigins[0] ?? ''
  const split = (raw: string): string => { try { return new URL(raw.trim()).origin.toLowerCase() } catch { return '' } }
  const methodPath = (method: string, path: string): string => `${method} ${canonicalOperationTemplate(path)}`
  const assetKeys = new Set(input.asset.routes.map(r => methodPath(r.method.toUpperCase(), r.pathTemplate)))
  const asymKeys = new Set((input.authXRay?.asymmetries ?? []).map(f => methodPath(f.method.toUpperCase(), f.path)))
  type Entry = { origin: string; method: string; path: string; score: number; tags: string[]; isOperation: boolean }
  const entries = new Map<string, Entry>()
  const add = (originRaw: string, methodRaw: string, path: string, isMutation: boolean, source: 'live' | 'xray'): void => {
    const origin = split(originRaw), method = methodRaw.toUpperCase() === 'ALL' ? 'GET' : methodRaw.toUpperCase()
    if (!origin || !input.allowedOrigins.includes(origin) || !path.startsWith('/')) return
    const isOperation = operationSuffixOfTemplate(path) !== ''
    if (!isOperation && normalizePathTemplate(path) === '/') return
    const mp = methodPath(method, path), key = `${origin} ${mp}`, existing = entries.get(key)
    if (existing) { if (!existing.tags.includes(source)) { existing.tags.push(source); existing.score += 2 } return }
    const tags: string[] = [source]; let score = (source === 'live' ? 2 : 0) + (origin !== primary ? 6 : 0)
    if (assetKeys.has(mp)) { score += 5; tags.push('asset') }
    if (isMutation) { score += 3; tags.push('mutation') }
    if (asymKeys.has(mp)) { score += 3; tags.push('auth_asymmetry') }
    entries.set(key, { origin, method, path: isOperation ? canonicalOperationTemplate(path) : path, score, tags, isOperation })
  }
  for (const r of input.liveRoutes) if (!r.origin.startsWith('service:')) add(r.origin, r.method, r.pathTemplate, r.isMutation, 'live')
  for (const r of input.authXRay?.routes ?? []) {
    const mapped = input.serviceOriginMap[`service:${r.service.toLowerCase()}`] ?? []
    if (mapped.length === 1) add(mapped[0]!, r.method, r.path, ROUTE_DIR_MUTATION_VERBS.has(r.method.toUpperCase()), 'xray')
  }
  if (entries.size === 0) return ''
  const byOrigin = new Map<string, Entry[]>(input.allowedOrigins.map(o => [o, []]))
  for (const e of entries.values()) byOrigin.get(e.origin)!.push(e)
  const rank = (a: Entry, b: Entry): number => b.score - a.score || a.path.localeCompare(b.path) || a.method.localeCompare(b.method)
  for (const list of byOrigin.values()) list.sort(rank)
  const chosen = new Set<Entry>()
  let plainChosen = 0, opsChosen = 0
  const take = (e: Entry): void => {
    if (chosen.has(e)) return
    if (e.isOperation ? opsChosen >= maxOperationEntries : plainChosen >= maxEntries) return
    chosen.add(e); if (e.isOperation) opsChosen += 1; else plainChosen += 1
  }
  for (const list of byOrigin.values()) for (const e of list.slice(0, perOriginFloor)) take(e)
  for (const e of [...entries.values()].sort(rank)) take(e)
  const omitted = entries.size - chosen.size, totalOps = [...entries.values()].filter(e => e.isOperation).length
  const lines = [`## Exact Known Routes by Origin (${chosen.size} of ${entries.size} known; X-Ray + live discovery${totalOps > 0 ? `; ${totalOps} multiplexed operation(s) keyed by #gql: / #trpc: / #next-action:` : ''})`]
  if (omitted > 0) lines.push(`(+${omitted} more known route(s)/operation(s) not listed: reach them via code_graph / grep_source. Routes and operations you find in source — GraphQL fields, tRPC procedures, Server Actions — are valid targets even when unlisted here.)`)
  for (const [origin, list] of byOrigin) {
    const picked = list.filter(e => chosen.has(e))
    const role = origin === primary ? 'primary origin' : 'SECONDARY origin — under-probed, exercise its real routes and cross-service hops'
    lines.push(`### ${origin} (${role}; ${list.length} known route(s))`)
    if (picked.length === 0) lines.push('- (no exact routes known yet — start from GET / and follow returned links)')
    for (const e of picked) lines.push(`- ${e.method} ${e.path} [${e.tags.join(',')}]`)
  }
  return lines.join('\n')
}
