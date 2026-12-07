/**
 * Template-site compile + entry binding for the `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM).
 *
 * Consumes the per-document scans of `sink-template-family.ts` and binds each taint-proven site to its entry document:
 *   - binding: a bounded reverse include + same-file macro-call graph moves a macro-library sink to the document that
 *     actually invokes it, carrying `#if ($request.k == 'v')` dispatch guards along the call chain;
 *   - routing: the entry document binds to a Phase-0 live path by structural suffix / sibling-prefix projection (never a
 *     hardcoded route), falling back to `template:<file>` offline (an unrouted lead);
 *   - telemetry: walk, binding and oversize-skip ceilings are reported per cause (never one conflated flag).
 */
import * as rsb from '../../run-safety-budgets.ts'
import * as dao from './data-access-obligations.ts'
import * as cg from './sink-callgraph-binder.ts'
import {
  extOf,
  REQUEST_ROOTS,
  scanTemplateDoc,
  TEMPLATE_LANGUAGE_EXTS,
  TEMPLATE_SKIP_FILENAMES,
  type TemplateDoc,
  type TemplateMacroCall,
  type TemplateSite,
} from './sink-template-family.ts'

// ---- reverse include + macro-call binding ----------------------------------------------------------------------

interface DocIndex {
  readonly docs: readonly TemplateDoc[]
  readonly byRef: ReadonlyMap<string, TemplateDoc>
  readonly includedBy: ReadonlyMap<
    string,
    readonly { readonly caller: TemplateDoc; readonly line: number }[]
  >
}
const docRefOf = (d: TemplateDoc): string | undefined =>
  d.space && d.page ? `${d.space}.${d.page}` : undefined

function resolveRef(
  raw: string,
  from: TemplateDoc,
  idx: Omit<DocIndex, 'includedBy'>,
): TemplateDoc | undefined {
  const ref = raw.slice(raw.indexOf(':') + 1).trim()
  const hit = idx.byRef.get(ref) ?? (from.space ? idx.byRef.get(`${from.space}.${ref}`) : undefined)
  if (hit) return hit
  const rel = ref.replace(/^\.?\/+/, '')
  return idx.docs.find(d => d.rel === rel || d.rel.endsWith(`/${rel}`))
}

/**
 * Include edges: static refs, plus `{{include reference="$v" /}}` resolved through a `#set ($v = 'Space.Page')` constant
 * of the including document or of a document it statically includes (1-hop config include; never deeper).
 */
function indexDocs(docs: readonly TemplateDoc[]): DocIndex {
  const byRef = new Map<string, TemplateDoc>()
  for (const d of docs) {
    const ref = docRefOf(d)
    if (ref && !byRef.has(ref)) byRef.set(ref, d)
  }
  const includedBy = new Map<string, { caller: TemplateDoc; line: number }[]>()
  const edge = (d: TemplateDoc, target: TemplateDoc | undefined, line: number): void => {
    if (!target || target === d) return
    const prev = includedBy.get(target.rel) ?? []
    if (!prev.some(e => e.caller === d)) includedBy.set(target.rel, [...prev, { caller: d, line }])
  }
  for (const d of docs) {
    const statics = d.includes.map(inc => ({
      inc,
      target: resolveRef(inc.ref, d, { docs, byRef }),
    }))
    for (const { inc, target } of statics) edge(d, target, inc.line)
    for (const v of d.dynamicIncludeVars) {
      const configs = statics.flatMap(x => (x.target && x.target !== d ? [x.target] : []))
      const ref = [d, ...configs].map(c => c.constDocRefs.get(v.name)).find(r => r !== undefined)
      if (ref) edge(d, resolveRef(ref, d, { docs, byRef }), v.line)
    }
  }
  return { docs, byRef, includedBy }
}

type Closure = ReadonlyMap<string, readonly string[]>
/** Same-file reverse macro-call closure: macro -> dispatch guards on the call chain down to the sink macro. */
function macroClosure(doc: TemplateDoc, seeds: Closure): { closure: Closure; truncated: boolean } {
  const closure = new Map(seeds)
  let frontier = [...seeds.keys()]
  for (let hop = 0; frontier.length > 0; hop += 1) {
    if (hop >= rsb.TEMPLATE_SINK_SCAN_BUDGETS.maxIncludeHops) return { closure, truncated: true }
    const next: string[] = []
    for (const c of doc.calls) {
      if (!c.inMacro || !frontier.includes(c.name) || closure.has(c.inMacro)) continue
      closure.set(c.inMacro, [...closure.get(c.name)!, ...c.guards])
      next.push(c.inMacro)
    }
    frontier = next
  }
  return { closure, truncated: false }
}
const entryCall = (doc: TemplateDoc, closure: Closure): TemplateMacroCall | undefined =>
  doc.calls.find(c => c.emits && closure.has(c.name))

type Binding = {
  readonly doc: TemplateDoc
  readonly line: number
  readonly hops: number
  readonly guards: readonly string[]
}

/** Callers that include `home` (reverse BFS, bounded hops / fan-out) and actually reach the sink. */
function includeCallers(
  site: TemplateSite,
  home: TemplateDoc,
  own: Closure,
  idx: DocIndex,
): {
  candidates: Binding[]
  truncated: boolean
} {
  const budgets = rsb.TEMPLATE_SINK_SCAN_BUDGETS
  const candidates: Binding[] = []
  const seen = new Set([home.rel])
  let truncated = false
  let frontier = [{ doc: home, closure: own }]
  for (let hops = 1; frontier.length > 0; hops += 1) {
    if (hops > budgets.maxIncludeHops) return { candidates, truncated: true }
    const next: { doc: TemplateDoc; closure: Closure }[] = []
    for (const f of frontier) {
      const edges = idx.includedBy.get(f.doc.rel) ?? []
      if (edges.length > budgets.maxIncludeCallersPerTemplate) truncated = true
      for (const e of edges.slice(0, budgets.maxIncludeCallersPerTemplate)) {
        if (seen.has(e.caller.rel)) continue
        seen.add(e.caller.rel)
        const ext = macroClosure(e.caller, f.closure)
        truncated ||= ext.truncated
        const call = site.enclosingMacro ? entryCall(e.caller, ext.closure) : undefined
        if (call) {
          const guards = [...ext.closure.get(call.name)!, ...call.guards]
          candidates.push({ doc: e.caller, line: call.line, hops, guards })
        } else if (!site.enclosingMacro)
          candidates.push({ doc: e.caller, line: e.line, hops, guards: [] })
        next.push({ doc: e.caller, closure: ext.closure })
      }
    }
    frontier = next
  }
  return { candidates, truncated }
}

/** Entry document of a site: the nearest including caller that invokes it, else the document itself. */
function bindEntrypoint(
  site: TemplateSite,
  home: TemplateDoc,
  idx: DocIndex,
  tierOf: (doc: TemplateDoc) => RouteMatchTier,
): Binding & { truncated: boolean } {
  const seed: Closure = new Map(site.enclosingMacro ? [[site.enclosingMacro, []]] : [])
  const own = macroClosure(home, seed)
  const callers = includeCallers(site, home, own.closure, idx)
  const selfCall = site.enclosingMacro ? entryCall(home, own.closure) : undefined
  const self: Binding = {
    doc: home,
    line: selfCall?.line ?? site.entryLine,
    hops: 0,
    guards: selfCall ? [...own.closure.get(selfCall.name)!, ...selfCall.guards] : [],
  }
  const useSelf = !home.suppressesOwnOutput && (!site.enclosingMacro || selfCall !== undefined)
  // A caller served by a better-matched live route wins (a crawled entry beats an uncrawled intermediate), then nearest.
  const byNearest = (a: Binding, b: Binding): number =>
    tierOf(b.doc) - tierOf(a.doc) ||
    a.hops - b.hops ||
    (a.doc.rel < b.doc.rel ? -1 : a.doc.rel > b.doc.rel ? 1 : a.line - b.line)
  const pick = useSelf ? self : ([...callers.candidates].sort(byNearest)[0] ?? self)
  const guards = [...new Set([...(site.dispatchGuards ?? []), ...pick.guards])]
  return { ...pick, guards, truncated: own.truncated || callers.truncated }
}

// ---- live-route projection -------------------------------------------------------------------------------------

type LivePath = { readonly path: string; readonly slash: boolean }
function normLive(p: string): LivePath {
  const bare = p.replace(/^[a-z][\w+.-]*:\/\/[^/]+/i, '').split(/[?#]/)[0]!
  const lead = bare.startsWith('/') ? bare : `/${bare}`
  return { path: lead.replace(/\/+$/, ''), slash: lead.length > 1 && lead.endsWith('/') }
}
const coordSuffix = (d: TemplateDoc): string | undefined =>
  d.space && d.page ? `/${[...d.space.split('.'), d.page].join('/')}` : undefined

/** A live path whose last segment carries a file extension (a static asset, never a template-served page). */
const ASSET_LEAF_RE = /\.[a-z0-9]{1,5}$/i
const isAssetPath = (path: string): boolean =>
  ASSET_LEAF_RE.test(path.slice(path.lastIndexOf('/') + 1))

/**
 * Prefixes `P` where a sibling page `P/<space>/<page>` (or a space root `P/<space>/`) is live (pass 1), plus same-mount
 * sibling actions (pass 2): a live `<parent>/<action>/<known space>/<leaf>` at the same mount parent and segment depth as
 * a pass-1 prefix admits `<parent>/<action>` even when `<leaf>` is not an indexed document (runtime / virtual page).
 * Purely structural: static assets, unknown spaces and foreign mounts are never admitted by pass 2.
 */
function siblingPrefixes(idx: DocIndex, live: readonly LivePath[]): string[] {
  const pages = new Set(idx.docs.flatMap(d => coordSuffix(d) ?? []))
  const spaces = new Set(
    idx.docs.flatMap(d => (d.space ? [`/${d.space.split('.').join('/')}`] : [])),
  )
  const out = new Set<string>()
  for (const p of live) {
    const segs = p.path.split('/').filter(Boolean)
    for (let i = 0; i < segs.length; i += 1) {
      const tail = `/${segs.slice(i).join('/')}`
      const prefix = segs.slice(0, i).join('/')
      if (pages.has(tail) || (p.slash && prefix && spaces.has(tail)))
        out.add(prefix ? `/${prefix}` : '')
    }
  }
  const mounts = new Map<string, { readonly parent: string; readonly depth: number }>()
  for (const prefix of out) {
    const segs = prefix.split('/').filter(Boolean)
    const parent = `/${segs.slice(0, -1).join('/')}`
    if (segs.length >= 2) mounts.set(`${parent}|${segs.length}`, { parent, depth: segs.length })
  }
  for (const p of live) {
    if (isAssetPath(p.path)) continue
    const segs = p.path.split('/').filter(Boolean)
    for (const { parent, depth } of mounts.values()) {
      if (segs.length < depth + 2 || `/${segs.slice(0, depth - 1).join('/')}` !== parent) continue
      if (spaces.has(`/${segs.slice(depth, -1).join('/')}`))
        out.add(`/${segs.slice(0, depth).join('/')}`)
    }
  }
  return [...out]
}

/**
 * How a template entry binds to Phase-0 live paths (higher = stronger evidence the crawler reached it):
 * `exact` suffix / direct template-file match, `same_space` sibling projection into a crawled space,
 * `projected` sibling projection into a space Phase-0 never reached, `unrouted` (`template:<file>`).
 */
export const ROUTE_MATCH_TIER = { unrouted: 0, projected: 1, same_space: 2, exact: 3 } as const
export type RouteMatchTier = (typeof ROUTE_MATCH_TIER)[keyof typeof ROUTE_MATCH_TIER]
type LiveRoutes = { readonly routes: readonly string[]; readonly tier: RouteMatchTier }
const UNROUTED: LiveRoutes = { routes: [], tier: ROUTE_MATCH_TIER.unrouted }

/**
 * Live routes serving `entry` (best tier first): exact suffix (support-ranked, plus same-mount sibling-action
 * projections as trailing alternates), else sibling-prefix projection, else file match.
 */
function liveRoutesOf(entry: TemplateDoc, idx: DocIndex, live: readonly LivePath[]): LiveRoutes {
  if (live.length === 0) return UNROUTED
  const suffix = coordSuffix(entry)
  const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort()
  const exactly = (routes: string[]): LiveRoutes =>
    routes.length > 0 ? { routes, tier: ROUTE_MATCH_TIER.exact } : UNROUTED
  if (suffix) {
    const space = suffix.slice(0, suffix.lastIndexOf('/'))
    const crawled = (prefix: string): boolean =>
      live.some(p => p.path === `${prefix}${space}` || p.path.startsWith(`${prefix}${space}/`))
    // Structural support: distinct non-asset live paths under the prefix (the most-exercised sibling actions survive
    // the alternate-route budget instead of being evicted by lex-earlier one-off prefixes).
    const pagePaths = [...new Set(live.filter(p => !isAssetPath(p.path)).map(p => p.path))]
    const support = (prefix: string): number =>
      pagePaths.filter(p => p.startsWith(`${prefix}/`)).length
    const ranked = sorted(siblingPrefixes(idx, live))
      .map(prefix => ({
        route: `${prefix}${suffix}`,
        same: crawled(prefix),
        support: support(prefix),
      }))
      .sort((a, b) => Number(b.same) - Number(a.same) || b.support - a.support)
    const exact = sorted(
      live.filter(p => p.path === suffix || p.path.endsWith(suffix)).map(p => p.path),
    )
    if (exact.length > 0) {
      // Exact hits rank by the live support of their own prefix; same-mount sibling actions trail as alternates.
      const supportOf = (path: string): number =>
        support(path.slice(0, path.length - suffix.length))
      const hits = [...exact].sort((a, b) => supportOf(b) - supportOf(a))
      const seen = new Set(hits)
      return exactly([...hits, ...ranked.map(r => r.route).filter(r => !seen.has(r))])
    }
    if (ranked.length === 0) return UNROUTED
    const tier = ranked[0]!.same ? ROUTE_MATCH_TIER.same_space : ROUTE_MATCH_TIER.projected
    return { routes: ranked.map(r => r.route), tier }
  }
  const segs = entry.rel.split('/')
  const file = segs.at(-1)!
  const stem = file.slice(0, file.length - extOf(file).length)
  const tails = [`/${file}`, ...(segs.length > 1 ? [`/${segs.at(-2)}/${stem}`] : [])]
  return exactly(sorted(live.filter(p => tails.some(t => p.path.endsWith(t))).map(p => p.path)))
}

/** Structural delimiter of the extra live routes inside a compiled request-shape hint (`shapeHintOf`). */
export const ALTERNATE_ROUTES_HINT_MARKER = 'alternate routes:'

/** `GET query params: k=v, p=<expr>; alternate routes: /a` (dispatch guards, root parameters, extra live routes). */
function shapeHintOf(
  guards: readonly string[],
  unbound: readonly string[],
  alternates: readonly string[],
): string | undefined {
  const keys = new Set(guards.map(g => g.split('=')[0]!))
  const extra = unbound.filter(u => !keys.has(u) && !REQUEST_ROOTS.has(u)).map(u => `${u}=<expr>`)
  const params = [...guards, ...extra]
  const parts = [
    params.length > 0 ? `GET query params: ${params.join(', ')}` : '',
    alternates.length > 0 ? `${ALTERNATE_ROUTES_HINT_MARKER} ${alternates.join(', ')}` : '',
  ].filter(Boolean)
  return parts.length > 0 ? parts.join('; ') : undefined
}

export interface CompiledTemplateSite extends TemplateSite {
  readonly entrypointFile: string
  readonly entrypointLine: number
  /** Include hops from the entry document to the sink document (0 = the sink document itself). */
  readonly hops: number
  /** `http:GET <live path>` when a Phase-0 live route serves the entry document, else `template:<entry file>`. */
  readonly operationKey: string
  /** Live-route evidence tier of `operationKey` (`ROUTE_MATCH_TIER`); ranks hypotheses and code slices. */
  readonly routeMatchTier: RouteMatchTier
  readonly requestShapeHint?: string
}
/** Operation-key prefix of a template entry no Phase-0 live route serves (an offline, unrouted lead). */
export const UNROUTED_TEMPLATE_OPERATION_PREFIX = 'template:'
export interface TemplateCompileResult {
  readonly sites: readonly CompiledTemplateSite[]
  /** Text of the sink-bearing and entry template documents only (code-slice source). */
  readonly files: ReadonlyMap<string, string>
  /** Any ceiling below was hit (`walkTruncated || bindTruncated`). */
  readonly truncated: boolean
  /** Template walk hit its file / byte ceiling (later documents were never read). */
  readonly walkTruncated: boolean
  /** Include-hop, include fan-out, macro-closure, live-route or merged-alternate fan-out ceiling hit while binding. */
  readonly bindTruncated: boolean
  /** Template documents skipped for exceeding the per-file byte ceiling (never scanned). */
  readonly oversizeSkipped: number
}

type TemplateSiteDraft = Pick<
  CompiledTemplateSite,
  'entrypointFile' | 'entrypointLine' | 'hops' | 'operationKey' | 'routeMatchTier'
> & {
  readonly site: TemplateSite
  readonly guards: readonly string[]
  readonly alternates: readonly string[]
}

/**
 * One site per `(operationKey, kind)`: a document printing the same caller data N times is ONE lead, never N lane slots.
 * Representative: best route tier, then dispatch-guarded, then earliest `file:line`; unbound names and guards merge.
 */
function dedupeByOperation(
  drafts: readonly TemplateSiteDraft[],
  maxRoutes: number,
): { readonly sites: CompiledTemplateSite[]; readonly truncated: boolean } {
  const rank = (a: TemplateSiteDraft, b: TemplateSiteDraft): number =>
    b.routeMatchTier - a.routeMatchTier ||
    Number(b.guards.length > 0) - Number(a.guards.length > 0) ||
    (a.site.file < b.site.file ? -1 : a.site.file > b.site.file ? 1 : 0) ||
    a.site.line - b.site.line
  const groups = new Map<string, TemplateSiteDraft[]>()
  for (const d of drafts) {
    const key = `${d.operationKey}|${d.site.kind}`
    groups.set(key, [...(groups.get(key) ?? []), d])
  }
  let truncated = false
  const sites = [...groups.values()].map(group => {
    const [rep, ...rest] = [...group].sort(rank)
    const { site } = rep!
    const { entrypointFile, entrypointLine, hops, operationKey, routeMatchTier } = rep!
    const binding = { entrypointFile, entrypointLine, hops, operationKey, routeMatchTier }
    const guards = [...new Set(group.flatMap(d => d.guards))]
    const unbound = [...new Set([site, ...rest.map(d => d.site)].flatMap(x => x.unbound))]
    // Alternates merge across the group (never only the representative's); the primary route is never an alternate.
    const primary = operationKey.slice(operationKey.indexOf(' ') + 1)
    const merged = [...new Set(group.flatMap(d => d.alternates))].filter(r => r !== primary)
    const alternates = merged.slice(0, Math.max(0, maxRoutes - 1))
    // A merged-alternate cut is live-route fan-out truncation too (never silent: ORs into `bindTruncated`).
    truncated ||= merged.length > alternates.length
    const hint = shapeHintOf(guards, unbound, alternates)
    return {
      ...site,
      unbound,
      ...(guards.length > 0 ? { dispatchGuards: guards } : {}),
      ...binding,
      ...(hint ? { requestShapeHint: hint } : {}),
    }
  })
  return { sites, truncated }
}

/** Template documents under the deployed roots, walked with the obligation scan budgets (bounded, total). */
export function compileTemplateSites(input: {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[] | undefined
  readonly livePaths?: readonly string[] | undefined
}): TemplateCompileResult {
  const budgets = rsb.resolveDataAccessObligationScanBudgets({})
  let oversizeSkipped = 0
  const walked = cg.walkRelRoots(input, budgets, (dir, b) => {
    const sub = dao.buildRepoSourceIndex(dir, b, {
      exts: TEMPLATE_LANGUAGE_EXTS,
      skipFileNames: TEMPLATE_SKIP_FILENAMES,
      preserveLexOrder: true,
    })
    oversizeSkipped += sub.oversizeSkipped
    return sub
  })
  const files = [...walked.files].sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
  const scans = files.map(f => ({ text: f.text, ...scanTemplateDoc(f.rel, f.text) }))
  const idx = indexDocs(scans.map(s => s.doc))
  const textOf = new Map<TemplateDoc, string>(scans.map(s => [s.doc, s.text]))
  const live = (input.livePaths ?? []).map(normLive)
  const maxRoutes = rsb.TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
  const routesOf = new Map<TemplateDoc, LiveRoutes>()
  const routed = (doc: TemplateDoc): LiveRoutes => {
    const hit = routesOf.get(doc) ?? liveRoutesOf(doc, idx, live)
    routesOf.set(doc, hit)
    return hit
  }
  let bindTruncated = false
  const raw: TemplateSiteDraft[] = []
  const texts = new Map<string, string>()
  for (const scan of scans) {
    for (const site of scan.sites) {
      const b = bindEntrypoint(site, scan.doc, idx, doc => routed(doc).tier)
      const { routes, tier } = routed(b.doc)
      // Live-route fan-out past the budget is structured truncation telemetry, like include callers/hops.
      bindTruncated ||= b.truncated || routes.length > maxRoutes
      texts.set(site.file, scan.text)
      // The entry document's header (multi-hop code slices); already read by the walk, zero extra I/O.
      const entryText = textOf.get(b.doc)
      if (entryText !== undefined) texts.set(b.doc.rel, entryText)
      const offline = `${UNROUTED_TEMPLATE_OPERATION_PREFIX}${b.doc.rel}`
      raw.push({
        site,
        guards: b.guards,
        alternates: routes.slice(1, maxRoutes),
        entrypointFile: b.doc.rel,
        entrypointLine: b.line,
        hops: b.hops,
        operationKey: routes[0] ? `http:GET ${routes[0]}` : offline,
        routeMatchTier: tier,
      })
    }
  }
  const deduped = dedupeByOperation(raw, maxRoutes)
  const sites = deduped.sites
  bindTruncated ||= deduped.truncated
  const walkTruncated = walked.truncated
  const truncated = walkTruncated || bindTruncated
  return { sites, files: texts, truncated, walkTruncated, bindTruncated, oversizeSkipped }
}
