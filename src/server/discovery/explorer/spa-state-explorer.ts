/**
 * C14 Wave 2B: novelty-driven SPA state explorer (the only crawl path).
 *
 * The single crawl frontier of `crawlStateGraph`. It explores UI STATES:
 *   - identity `(origin, normalizedRouteWithHash, affordanceFingerprint, persona)`;
 *   - at most {@link MAX_AFFORDANCES_PER_ROUTE} distinct affordance fingerprints per route template (a
 *     `/items/:id` or `#/page/:id` tarpit saturates its template after 3 UI variants);
 *   - novelty: a visit is productive only when it yields a new opKey / argSlot (read from the run's
 *     OperationLedger rows attributed to the state via the WireTap `stateId`) or a new affordance
 *     fingerprint. Zero-novelty states close their template and never expand; a streak of starved visits
 *     terminates the persona (novelty starvation) long before the page budget on a tarpit;
 *   - interactive traversal: `traverseInteractive.visitedUrls` re-enter the frontier as candidate states;
 *   - every navigation and exchange is classified by broker redirect truth into the shared
 *     {@link PairedAccessLedger}, the only source of `role_restricted` on this path.
 */
import { affordanceFingerprint } from '../../boundary/browser/wire-tap.ts'
import type { OperationLedgerRow } from '../../core/discovery/operation-ledger-types.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { accessKey, classifyAccess, PairedAccessLedger } from './access-verdict.ts'
import type { AccessCalibration, AccessExchange } from './access-verdict.ts'
import { foldOperationLedger } from './ledger-fold.ts'
import type { OriginOperationFold } from './ledger-fold.ts'

// kovo-cap: physical:SPA_STATE_EXPLOSION_GUARD — distinct UI variants admitted per route template.
const MAX_AFFORDANCES_PER_ROUTE = 3
// kovo-cap: physical:SPA_STATE_EXPLOSION_GUARD — consecutive zero-novelty visits that end one persona's exploration.
const MAX_STARVED_STREAK = 8

const ANONYMOUS = 'anonymous'

export interface ExplorerItem {
  readonly pathAndQuery: string
  readonly depth: number
}

/** The visit fields the explorer reads (structural subset of `BrowserVisitResult`). */
export interface ExplorerVisit {
  readonly finalUrl?: string
  readonly status?: number | null
  readonly links: readonly string[]
  readonly forms: readonly { readonly action: string; readonly method: string; readonly inputNames: readonly string[] }[]
  readonly exchanges: readonly AccessExchange[]
  readonly interactiveTraversal?: { readonly visitedUrls: readonly string[] }
}

export interface SpaStateExplorerOptions {
  readonly origin: string
  readonly maxDepth: number
  /** Same-origin sanitizer for candidate paths (returns null to drop). */
  readonly clean: (raw: string) => string | null
  /** Run OperationLedger rows (WireTap-recorded); omitted -> affordance-only novelty. */
  readonly ledgerRows?: () => readonly OperationLedgerRow[]
  readonly calibration?: AccessCalibration
}

interface PersonaFrontier {
  readonly persona: string | undefined
  readonly who: string
  readonly queue: ExplorerItem[]
  head: number
  readonly visited: Set<string>
  readonly routeAffordances: Map<string, Set<string>>
  readonly closedRoutes: Set<string>
  readonly seen: Set<string>
  starvedStreak: number
  starved: boolean
}

function urlOf(raw: string, origin: string): URL | null {
  try { return new URL(raw, origin) } catch { return null }
}

/** `normalizedRouteWithHash`: route template of the path plus the template of a hash-router route. */
export function normalizedRouteWithHash(pathAndQuery: string, origin: string): string {
  const url = urlOf(pathAndQuery, origin)
  if (!url) return normalizeRouteTemplate(pathAndQuery)
  const hashPath = url.hash.replace(/^#!?/, '').split('?')[0] ?? ''
  const route = normalizeRouteTemplate(url.pathname)
  return hashPath ? `${route}#${normalizeRouteTemplate(hashPath.startsWith('/') ? hashPath : `/${hashPath}`)}` : route
}

/** Value-free fingerprint of what a state lets the user DO (link targets + form shapes, as templates). */
export function affordanceFingerprintOf(visit: Pick<ExplorerVisit, 'links' | 'forms'>, origin: string): string {
  const parts = new Set<string>()
  for (const link of visit.links) {
    const url = urlOf(link, origin)
    if (url && url.origin === origin) parts.add(`l:${normalizedRouteWithHash(`${url.pathname}${url.hash}`, origin)}`)
  }
  for (const form of visit.forms) {
    parts.add(`f:${form.method.toUpperCase()} ${normalizeRouteTemplate(form.action || '/')} ${[...form.inputNames].sort().join(',')}`)
  }
  return affordanceFingerprint([...parts].sort())
}

/** Ledger `stateId`s the WireTap mints for requests issued while `raw` was the active page route. */
function ledgerStateIds(raw: string, origin: string, persona: string | undefined): string[] {
  const url = urlOf(raw, origin)
  if (!url) return []
  const hashRoute = url.hash.split('?')[0] ?? ''
  const base = [persona ?? '', url.origin, url.pathname]
  return [...new Set([affordanceFingerprint([...base, hashRoute]), affordanceFingerprint([...base, ''])])]
}

export class SpaStateExplorer {
  readonly access = new PairedAccessLedger()
  private readonly opts: SpaStateExplorerOptions
  private readonly stateIds = new Set<string>()
  private readonly states = new Set<string>()
  private frontier: PersonaFrontier | null = null
  private starvedPersonas = 0

  constructor(opts: SpaStateExplorerOptions) {
    this.opts = opts
  }

  /**
   * Reset the frontier for the next persona pass: the origin root first, then any `seedPaths` (static App Router
   * pages / JS router paths) at depth 0, each through the same-origin sanitizer and de-duplicated.
   */
  beginPersona(persona: string | undefined, seedPaths: readonly string[] = []): void {
    const queue: ExplorerItem[] = [{ pathAndQuery: '/', depth: 0 }]
    const queued = new Set<string>(['/'])
    for (const raw of seedPaths) {
      const clean = this.opts.clean(raw)
      if (!clean || queued.has(clean)) continue
      queued.add(clean)
      queue.push({ pathAndQuery: clean, depth: 0 })
    }
    this.frontier = {
      persona,
      who: persona ?? ANONYMOUS,
      queue,
      head: 0,
      visited: new Set(),
      routeAffordances: new Map(),
      closedRoutes: new Set(),
      seen: new Set(),
      starvedStreak: 0,
      starved: false,
    }
  }

  /** Next frontier item for the active persona, or null when exhausted / starved. */
  next(): ExplorerItem | null {
    const f = this.frontier
    if (!f) return null
    while (f.head < f.queue.length && !f.starved) {
      const item = f.queue[f.head]!
      f.head += 1
      if (f.visited.has(item.pathAndQuery)) continue
      f.visited.add(item.pathAndQuery)
      if (f.closedRoutes.has(normalizedRouteWithHash(item.pathAndQuery, this.opts.origin))) continue
      return item
    }
    return null
  }

  enqueue(raw: string, depth: number): void {
    const f = this.frontier
    const clean = f ? this.opts.clean(raw) : null
    if (!f || !clean || f.visited.has(clean)) return
    if (f.closedRoutes.has(normalizedRouteWithHash(clean, this.opts.origin))) return
    f.queue.push({ pathAndQuery: clean, depth })
  }

  /**
   * Observe one visited state. Returns whether the caller should expand the state's links (only for novel
   * states; true when no persona pass is active).
   */
  observe(item: ExplorerItem, visit: ExplorerVisit): boolean {
    const f = this.frontier
    if (!f) return true
    this.noteAccess(f, item, visit)
    const novelty = this.novelty(f, item, visit)
    if (novelty === 0) {
      f.starvedStreak += 1
      if (f.starvedStreak >= MAX_STARVED_STREAK && !f.starved) { f.starved = true; this.starvedPersonas += 1 }
      return false
    }
    f.starvedStreak = 0
    if (item.depth < this.opts.maxDepth) {
      for (const url of visit.interactiveTraversal?.visitedUrls ?? []) this.enqueue(url, item.depth + 1)
    }
    return true
  }

  private noteAccess(f: PersonaFrontier, item: ExplorerItem, visit: ExplorerVisit): void {
    const { origin, calibration } = this.opts
    const nav = visit.exchanges.find(ex => ex.origin === origin && ex.method.toUpperCase() === 'GET' && ex.pathAndQuery === item.pathAndQuery)
    if (nav || (visit.status ?? 0) > 0) {
      const access = classifyAccess({ origin, requestedPathAndQuery: item.pathAndQuery, exchange: nav ?? null, status: visit.status ?? null, finalUrl: visit.finalUrl ?? null })
      this.access.note(origin, accessKey('GET', normalizeRouteTemplate(item.pathAndQuery)), f.who, access)
    }
    for (const ex of visit.exchanges) {
      if (ex === nav) continue
      const access = classifyAccess({ origin: ex.origin, requestedPathAndQuery: ex.pathAndQuery, exchange: ex }, ex.origin === origin ? calibration : {})
      this.access.note(ex.origin, accessKey(ex.method, normalizeRouteTemplate(ex.pathAndQuery)), f.who, access)
    }
  }

  /** New opKeys / argSlots / affordances this state contributed (0 = starved or over the template cap). */
  private novelty(f: PersonaFrontier, item: ExplorerItem, visit: ExplorerVisit): number {
    const { origin } = this.opts
    const route = normalizedRouteWithHash(item.pathAndQuery, origin)
    const fingerprint = affordanceFingerprintOf(visit, origin)
    const variants = f.routeAffordances.get(route) ?? new Set<string>()
    f.routeAffordances.set(route, variants)
    if (!variants.has(fingerprint) && variants.size >= MAX_AFFORDANCES_PER_ROUTE) {
      f.closedRoutes.add(route)
      return 0
    }
    variants.add(fingerprint)
    if (variants.size >= MAX_AFFORDANCES_PER_ROUTE) f.closedRoutes.add(route)
    this.states.add(JSON.stringify([origin, route, fingerprint, f.who]))
    const ids = new Set([...ledgerStateIds(item.pathAndQuery, origin, f.persona), ...(visit.finalUrl ? ledgerStateIds(visit.finalUrl, origin, f.persona) : [])])
    for (const id of ids) this.stateIds.add(id)
    let novel = 0
    const mark = (token: string): void => { if (!f.seen.has(token)) { f.seen.add(token); novel += 1 } }
    mark(`a:${fingerprint}`)
    const rows = this.opts.ledgerRows?.() ?? []
    for (const bucket of foldOperationLedger(rows, row => ids.has(row.stateId)).values()) {
      for (const op of bucket.operations.values()) {
        mark(`o:${bucket.origin} ${op.opKey}`)
        for (const slotKey of op.argSlots.keys()) mark(`s:${bucket.origin} ${op.opKey} ${slotKey}`)
      }
    }
    if (novel === 0) f.closedRoutes.add(route)
    return novel
  }

  /** Per-origin fold of every ledger row issued from a state this explorer visited. */
  ledgerFold(): ReadonlyMap<string, OriginOperationFold> {
    return foldOperationLedger(this.opts.ledgerRows?.() ?? [], row => this.stateIds.has(row.stateId))
  }

  /** Paired-proof `role_restricted` keys for `origin`. */
  roleRestrictedKeys(origin: string = this.opts.origin): Set<string> {
    return this.access.roleRestrictedKeys(origin)
  }

  /** Structured termination telemetry. */
  summary(): { statesExplored: number; starvedPersonas: number } {
    return { statesExplored: this.states.size, starvedPersonas: this.starvedPersonas }
  }
}
