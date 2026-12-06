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

function indexDocs(docs: readonly TemplateDoc[]): DocIndex {
  const byRef = new Map<string, TemplateDoc>()
  for (const d of docs) {
    const ref = docRefOf(d)
    if (ref && !byRef.has(ref)) byRef.set(ref, d)
  }
  const includedBy = new Map<string, { caller: TemplateDoc; line: number }[]>()
  for (const d of docs) {
    for (const inc of d.includes) {
      const target = resolveRef(inc.ref, d, { docs, byRef })
      if (target && target !== d)
        includedBy.set(target.rel, [
          ...(includedBy.get(target.rel) ?? []),
          { caller: d, line: inc.line },
        ])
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
  const byNearest = (a: Binding, b: Binding): number =>
    a.hops - b.hops || (a.doc.rel < b.doc.rel ? -1 : a.doc.rel > b.doc.rel ? 1 : a.line - b.line)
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

/** Prefixes `P` where a sibling page `P/<space>/<page>` (or a space root `P/<space>/`) is live. */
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
  return [...out]
}

/** Live routes serving `entry`: exact suffix, else sibling-prefix projection, else direct template-file match. */
function liveRoutesOf(entry: TemplateDoc, idx: DocIndex, live: readonly LivePath[]): string[] {
  if (live.length === 0) return []
  const suffix = coordSuffix(entry)
  const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort()
  if (suffix) {
    const exact = live.filter(p => p.path === suffix || p.path.endsWith(suffix)).map(p => p.path)
    if (exact.length > 0) return sorted(exact)
    return sorted(siblingPrefixes(idx, live).map(prefix => `${prefix}${suffix}`))
  }
  const segs = entry.rel.split('/')
  const file = segs.at(-1)!
  const stem = file.slice(0, file.length - extOf(file).length)
  const tails = [`/${file}`, ...(segs.length > 1 ? [`/${segs.at(-2)}/${stem}`] : [])]
  return sorted(live.filter(p => tails.some(t => p.path.endsWith(t))).map(p => p.path))
}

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
    alternates.length > 0 ? `alternate routes: ${alternates.join(', ')}` : '',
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
  readonly requestShapeHint?: string
}
/** Operation-key prefix of a template entry no Phase-0 live route serves (an offline, unrouted lead). */
export const UNROUTED_TEMPLATE_OPERATION_PREFIX = 'template:'
export interface TemplateCompileResult {
  readonly sites: readonly CompiledTemplateSite[]
  /** Text of the sink-bearing template documents only (code-slice source). */
  readonly files: ReadonlyMap<string, string>
  /** Any ceiling below was hit (`walkTruncated || bindTruncated`). */
  readonly truncated: boolean
  /** Template walk hit its file / byte ceiling (later documents were never read). */
  readonly walkTruncated: boolean
  /** Include-hop, include fan-out, macro-closure or live-route fan-out ceiling was hit while binding a site. */
  readonly bindTruncated: boolean
  /** Template documents skipped for exceeding the per-file byte ceiling (never scanned). */
  readonly oversizeSkipped: number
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
  const live = (input.livePaths ?? []).map(normLive)
  const maxRoutes = rsb.TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
  let bindTruncated = false
  const sites: CompiledTemplateSite[] = []
  const texts = new Map<string, string>()
  for (const scan of scans) {
    for (const site of scan.sites) {
      const b = bindEntrypoint(site, scan.doc, idx)
      const routes = liveRoutesOf(b.doc, idx, live)
      // Live-route fan-out past the budget is structured truncation telemetry, like include callers/hops.
      bindTruncated ||= b.truncated || routes.length > maxRoutes
      texts.set(site.file, scan.text)
      const hint = shapeHintOf(b.guards, site.unbound, routes.slice(1, maxRoutes))
      const offline = `${UNROUTED_TEMPLATE_OPERATION_PREFIX}${b.doc.rel}`
      sites.push({
        ...site,
        ...(b.guards.length > 0 ? { dispatchGuards: b.guards } : {}),
        entrypointFile: b.doc.rel,
        entrypointLine: b.line,
        hops: b.hops,
        operationKey: routes[0] ? `http:GET ${routes[0]}` : offline,
        ...(hint ? { requestShapeHint: hint } : {}),
      })
    }
  }
  const walkTruncated = walked.truncated
  const truncated = walkTruncated || bindTruncated
  return { sites, files: texts, truncated, walkTruncated, bindTruncated, oversizeSkipped }
}
