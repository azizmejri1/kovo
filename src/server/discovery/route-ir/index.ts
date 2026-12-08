/**
 * `extractRouteGuardIR` — the unified, zero-OOM route + guard IR entry point (Council 9, Wave 2A).
 *
 * Pipeline (syntax-only, one `ts.createSourceFile` per file, never `ts.createProgram`):
 *   1. bounded input: gitignore-aware walk of `root`, or the same eligibility/budget filter over in-memory
 *      sources (a `StaticWorkspaceSnapshot`), with structured truncation telemetry;
 *   2. lexical `ImportGraph` (relative, `tsconfig` `paths`, barrels, CommonJS);
 *   3. per-file facts (`extractFileFacts`), then cross-file linking: HTTP mount chains, tRPC router trees
 *      (`#trpc:<path>`), and `'use server'` actions bound to the page routes that import them;
 *   4. polyglot sources (Python / Go / Java / Ruby / PHP / Rust) from the SAME walk: `polyglot/backend.ts` tokens ->
 *      per-file unit / route / mount / handler facts -> `linkPolyglot` (cross-file mount chains, controller guards);
 *   5. Socket.IO event handlers (`socketio-extractor.ts`) over the same parsed TS/JS sources + import graph;
 *   6. deterministic, deduplicated `RouteGuardIRRecord[]` with `proven` / `inferred` provenance; every guarded record
 *      not already annotated gets `guardOrigins` bound through the import graph (`guard-origins.ts`).
 */
import ts from 'typescript'
import { MAX_SERVER_ACTION_BIND_DEPTH } from '../../run-safety-budgets.ts'
import { stripNextAppRouterUrlLessSegments } from '../../core/url/next-app-route.ts'
import { MAX_MOUNT_DEPTH, buildImportGraph, joinRoutePath, linkHttpMounts } from './import-graph.ts'
import type { ImportGraph, ParsedSource } from './import-graph.ts'
import { createPolyglotBackend, normalizePolyPath, polyglotLanguageOf } from './polyglot/backend.ts'
import type { PolyExtractor, PolyFileFacts, PolyHandler, PolyMount, PolyRef, PolyRoute, PolyUnit, PolyglotBackendOptions, PolyglotLanguage } from './polyglot/backend.ts'
import { PY_GO_JAVA_EXTRACTORS } from './polyglot/py-go-java.ts'
import { RB_PHP_RUST_EXTRACTORS } from './polyglot/rb-php-rust.ts'
import { resolveAllGuardOrigins } from './guard-origins.ts'
import { extractSocketIoRoutes } from './socketio-extractor.ts'
import { extractFileFacts } from './ts-extractors.ts'
import type { FileFacts, TrpcChain, TrpcEntry, TrpcRouterFact } from './ts-extractors.ts'
import type {
  RouteGuardIRRecord,
  RouteIRBudget,
  RouteIRFramework,
  RouteIRGuardOrigin,
  RouteIRParamSlot,
  RouteIRProtocol,
  RouteIRResult,
  RouteIRSourceFile,
  RouteIRTruncation,
} from './types.ts'
import { DEFAULT_ROUTE_IR_BUDGET, selectRouteIRFiles, walkRouteIRFiles } from './walker.ts'

export type { RouteGuardIRRecord, RouteIRBudget, RouteIRResult, RouteIRSourceFile, RouteIRTruncation } from './types.ts'

const PROVEN_CONFIDENCE = 0.9
const INFERRED_CONFIDENCE = 0.6
const MAX_TRPC_NEST_DEPTH = 32
const ABORT_CHECK_EVERY = 256
/** Controller / view inheritance hops followed when collecting handler guards. */
const MAX_HANDLER_PARENT_DEPTH = 16
const POLYGLOT_EXTRACTORS: Readonly<Record<PolyglotLanguage, PolyExtractor>> = { ...PY_GO_JAVA_EXTRACTORS, ...RB_PHP_RUST_EXTRACTORS }

export interface ExtractRouteGuardIROptions {
  /** Repository root to walk (ignored when `files` is given). */
  readonly root?: string
  /** In-memory sources (`StaticWorkspaceSnapshot.sourceByPath` or `{ path, content }[]`). */
  readonly files?: Iterable<RouteIRSourceFile> | ReadonlyMap<string, string>
  readonly budget?: Partial<RouteIRBudget>
  readonly signal?: AbortSignal
  /** Root-relative deployed workspace roots (`resolveWorkspaceRootScope`); `null` / absent walks every unit. */
  readonly allowedRelRoots?: readonly string[] | null
  /** Polyglot parser backend (optional SHA-256-pinned WASM grammars); default: built-in lexical scanner. */
  readonly polyglot?: PolyglotBackendOptions
}

interface Draft {
  readonly protocol: RouteIRProtocol; readonly framework: RouteIRFramework; readonly method: string; readonly path: string
  readonly file: string; readonly line: number; readonly mountChain?: readonly string[]; readonly guardChain: readonly string[]
  readonly guardOrigins?: readonly RouteIRGuardOrigin[]
  readonly slots: readonly RouteIRParamSlot[]; readonly proven: boolean; readonly action?: string
  readonly handler?: { readonly file: string; readonly line: number }
}

class RecordSink {
  readonly byKey = new Map<string, RouteGuardIRRecord>()
  dropped = 0
  readonly maxRecords: number
  constructor(maxRecords: number) { this.maxRecords = maxRecords }

  add(d: Draft): void {
    const opKey = `${d.protocol}:${d.method} ${d.path}${d.action ? `#action:${d.action}` : ''}`
    const key = `${opKey}@${d.file}:${d.line}`
    if (this.byKey.has(key)) return
    if (this.byKey.size >= this.maxRecords) { this.dropped++; return }
    const slots = new Map<string, RouteIRParamSlot>()
    if (d.path.startsWith('/')) {
      for (const seg of d.path.split('/')) if (seg.startsWith(':') && seg.length > 1) slots.set(`path:${seg.slice(1).replace(/\*$/, '')}`, { name: seg.slice(1).replace(/\*$/, ''), location: 'path' })
    }
    for (const s of d.slots) slots.set(`${s.location}:${s.name}`, s)
    this.byKey.set(key, {
      opKey, protocol: d.protocol, framework: d.framework, method: d.method, pathTemplate: d.path, sourceFile: d.file, line: d.line,
      mountChain: d.mountChain ?? [], guardChain: d.guardChain, paramSlots: [...slots.values()],
      ...(d.guardOrigins && d.guardOrigins.length > 0 ? { guardOrigins: d.guardOrigins } : {}),
      ...(d.handler ? { handler: d.handler } : {}),
      provenance: d.proven ? 'proven' : 'inferred', confidence: d.proven ? PROVEN_CONFIDENCE : INFERRED_CONFIDENCE,
    })
  }
}

function scriptKind(path: string): ts.ScriptKind {
  if (path.endsWith('.tsx')) return ts.ScriptKind.TSX
  if (path.endsWith('.ts') || path.endsWith('.mts') || path.endsWith('.cts')) return ts.ScriptKind.TS
  return ts.ScriptKind.JS
}

/** Link tRPC routers into dotted procedure paths; unresolved child routers are counted, never guessed. */
function linkTrpc(facts: readonly FileFacts[], graph: ImportGraph, sink: RecordSink): { unresolved: number; depthDropped: number } {
  const routers = new Map<string, { fact: TrpcRouterFact; file: string }>()
  const procs = new Map<string, { chain: TrpcChain; file: string }>()
  for (const f of facts) {
    for (const r of f.trpcRouters) routers.set(`${f.file}::${r.name}`, { fact: r, file: f.file })
    for (const [name, chain] of f.trpcProcedures) procs.set(`${f.file}::${name}`, { chain, file: f.file })
  }
  const resolve = (file: string, ident: string): string | null => {
    const b = graph.resolveBinding(file, ident)
    return b && routers.has(`${b.file}::${b.name}`) ? `${b.file}::${b.name}` : null
  }
  const expand = (file: string, chain: TrpcChain, depth: number): string[] => {
    const base = chain.base
    const bound = base !== null && !base.includes('.') && depth < MAX_TRPC_NEST_DEPTH ? graph.resolveBinding(file, base) : null
    const def = bound ? procs.get(`${bound.file}::${bound.name}`) : undefined
    return [...(def ? expand(def.file, def.chain, depth + 1) : []), ...chain.uses]
  }
  const referenced = new Set<string>()
  const markRefs = (file: string, entries: readonly TrpcEntry[]): void => {
    for (const e of entries) {
      if (e.kind === 'ref') { const id = resolve(file, e.ident); if (id) referenced.add(id) } else if (e.kind === 'nested') markRefs(file, e.entries)
    }
  }
  for (const { fact, file } of routers.values()) {
    markRefs(file, fact.entries)
    for (const m of fact.merges) { const id = resolve(file, m); if (id) referenced.add(id) }
  }
  let unresolved = 0
  let depthDropped = 0
  const emit = (id: string, prefix: readonly string[], proven: boolean, stack: ReadonlySet<string>): void => {
    if (stack.has(id)) return
    if (stack.size >= MAX_TRPC_NEST_DEPTH) { depthDropped++; return }
    const { fact, file } = routers.get(id)!
    const next = new Set(stack).add(id)
    for (const m of fact.merges) { const child = resolve(file, m); if (child) emit(child, prefix, proven, next); else unresolved++ }
    const walk = (entries: readonly TrpcEntry[], at: readonly string[]): void => {
      for (const e of entries) {
        const path = [...at, e.key]
        if (e.kind === 'nested') walk(e.entries, path)
        else if (e.kind === 'ref') { const child = resolve(file, e.ident); if (child) emit(child, path, proven, next); else unresolved++ }
        else {
          sink.add({
            protocol: 'trpc', framework: 'trpc', method: e.op, path: `#trpc:${path.join('.')}`, file, line: e.line,
            guardChain: [e.chain.base ?? 'procedure', ...expand(file, e.chain, 0)], slots: e.slots, proven,
          })
        }
      }
    }
    walk(fact.entries, prefix)
  }
  for (const id of [...routers.keys()].sort()) if (!referenced.has(id)) emit(id, [], true, new Set())
  return { unresolved, depthDropped }
}

interface ServerActionBinding {
  /** Unimported actions that fell back to the root route (no colocated `app/` route). */
  readonly unbound: number
  /** Unimported actions bound `inferred` to their colocated (non-root) `app/` route. */
  readonly colocated: number
  /** Import edges left unfollowed because a page's BFS hit {@link MAX_SERVER_ACTION_BIND_DEPTH} (lower bound). */
  readonly depthDropped: number
}

/** Bind `'use server'` actions to the page routes that import them (direct import = `proven`, transitive = `inferred`). */
function bindServerActions(facts: readonly FileFacts[], graph: ImportGraph, sink: RecordSink): ServerActionBinding {
  const byFile = new Map(facts.map(f => [f.file, f] as const))
  const bound = new Set<string>()
  let depthDropped = 0
  const actionsOf = (f: FileFacts) => (f.pageRoute !== null ? f.exportedActions : [...f.exportedActions, ...f.inlineActions])
  for (const page of facts) {
    if (page.pageRoute === null) continue
    const route = page.pageRoute
    for (const a of page.inlineActions) sink.add({ protocol: 'server_action', framework: 'next-server-action', method: 'POST', path: route, file: page.file, line: a.line, guardChain: [], slots: a.slots, proven: true, action: a.name })
    const seen = new Set<string>([page.file])
    let frontier = [page.file]
    for (let depth = 1; depth <= MAX_SERVER_ACTION_BIND_DEPTH && frontier.length > 0; depth++) {
      const nextFrontier: string[] = []
      for (const from of frontier) {
        for (const target of graph.importsOf(from)) {
          if (seen.has(target)) continue
          seen.add(target)
          nextFrontier.push(target)
          const f = byFile.get(target)
          if (!f) continue
          for (const a of actionsOf(f)) {
            bound.add(`${f.file}#${a.name}`)
            sink.add({
              protocol: 'server_action', framework: 'next-server-action', method: 'POST', path: route, file: f.file, line: a.line,
              guardChain: a.guardChain ?? [], slots: a.slots, proven: depth === 1, action: a.name,
            })
          }
        }
      }
      frontier = nextFrontier
    }
    // Depth ceiling hit with frontier left: count the unseen import edges the BFS did not follow.
    for (const from of frontier) for (const target of graph.importsOf(from)) if (!seen.has(target)) depthDropped++
  }
  // Actions no page imports (client-component / aliased imports) are still reachable operations: emit them `inferred` on
  // their colocated `app/` route (nearest page directory at or above the action module, else the module's own
  // directory template), else on the root route; root-route bindings stay counted as binding telemetry.
  const pageRouteByDir = new Map<string, string>()
  for (const f of facts) if (f.pageRoute !== null) pageRouteByDir.set(f.file.slice(0, f.file.lastIndexOf('/')), f.pageRoute)
  let unbound = 0
  let colocatedCount = 0
  for (const f of facts) {
    const colocated = colocatedAppRoute(f.file, pageRouteByDir)
    for (const a of f.exportedActions) {
      if (bound.has(`${f.file}#${a.name}`)) continue
      if (colocated === null || colocated === '/') unbound++
      else colocatedCount++
      sink.add({
        protocol: 'server_action', framework: 'next-server-action', method: 'POST', path: colocated ?? '/', file: f.file, line: a.line,
        guardChain: a.guardChain ?? [], slots: a.slots, proven: false, action: a.name,
      })
    }
  }
  return { unbound, colocated: colocatedCount, depthDropped }
}

/** Next.js App Router folder segment -> route segment (`[id]` -> `:id`, `[...p]` -> `:p*`); `null` for an unroutable folder. */
function appFolderSegment(seg: string): string | null {
  if (seg.startsWith('_') || seg.startsWith('(.') || seg.startsWith('[[')) return null
  if (seg.startsWith('[...') && seg.endsWith(']')) return `:${seg.slice(4, -1)}*`
  if (seg.startsWith('[') && seg.endsWith(']')) return `:${seg.slice(1, -1)}`
  return seg
}

/**
 * Route of an unbound `'use server'` module under `app/`: the nearest directory at or above it that hosts a page (its
 * page route), else the module's own directory template (route groups / parallel slots stripped); `null` outside `app/`
 * or when a folder on the way is private / intercepting / optional catch-all.
 */
function colocatedAppRoute(file: string, pageRouteByDir: ReadonlyMap<string, string>): string | null {
  const segs = file.split('/')
  const appAt = segs.lastIndexOf('app', segs.length - 2)
  if (appAt < 0 || segs.includes('pages')) return null
  for (let end = segs.length - 1; end > appAt; end--) {
    const page = pageRouteByDir.get(segs.slice(0, end).join('/'))
    if (page !== undefined) return page
  }
  const route: string[] = []
  for (const seg of stripNextAppRouterUrlLessSegments(segs.slice(appAt + 1, -1))) {
    const mapped = appFolderSegment(seg)
    if (mapped === null) return null
    route.push(mapped)
  }
  return joinRoutePath('', route.join('/'))
}

interface PolyFile { readonly file: string; readonly language: PolyglotLanguage; readonly facts: PolyFileFacts }
/** Routes / mounts merged in through an alias unit keep their declaring `file`. */
interface PolyUnitNode { readonly id: string; readonly file: string; readonly unit: PolyUnit; readonly routes: Array<PolyRoute & { file?: string }>; readonly mounts: Array<PolyMount & { file?: string }> }
interface PolyHandlerNode extends PolyHandler { readonly file: string }

/** Module hint (`app.routers.users`, `api::v1`, `api/v1`) matches a file stem or its directory, suffix-wise. */
function moduleMatches(file: string, module: string | undefined): boolean {
  if (!module) return true
  const want = module.split(/::|[./\\]/).filter(seg => seg && seg !== 'crate' && seg !== 'super' && seg !== 'self').map(seg => seg.toLowerCase())
  const stem = file.slice(0, file.lastIndexOf('.')).toLowerCase().split('/')
  if (stem[stem.length - 1] === '__init__' || stem[stem.length - 1] === 'mod') stem.pop()
  const suffixOf = (have: readonly string[]): boolean => want.length <= have.length && want.every((w, k) => have[have.length - want.length + k] === w)
  return suffixOf(stem) || suffixOf(stem.slice(0, -1))
}

/** Unique same-language candidate for `ref` (same-file wins ties); null when unresolved or ambiguous. */
function resolvePolyRef<T extends { readonly file: string }>(index: ReadonlyMap<string, readonly T[]>, from: PolyFile, ref: PolyRef): T | null {
  const hits = (index.get(`${from.language}:${ref.name}`) ?? []).filter(c => moduleMatches(c.file, ref.module))
  return hits.length === 1 ? hits[0]! : (hits.find(c => c.file === from.file) ?? null)
}

/**
 * Superclass of a handler: a qualified constant (`Api::V1::BaseController`) resolves module-suffix-wise; a bare name
 * that stays ambiguous prefers the candidate in the subclass's own directory (lexically nested modules).
 */
function resolveParent(index: ReadonlyMap<string, readonly PolyHandlerNode[]>, from: PolyFile, parent: string): PolyHandlerNode | null {
  const segs = parent.split('::').filter(seg => seg.length > 0)
  const name = segs.pop() ?? parent
  const hit = resolvePolyRef(index, from, segs.length > 0 ? { name, module: segs.join('::') } : { name })
  if (hit) return hit
  const dir = from.file.slice(0, from.file.lastIndexOf('/') + 1)
  const near = (index.get(`${from.language}:${name}`) ?? []).filter(c => c.file.slice(0, c.file.lastIndexOf('/') + 1) === dir)
  return near.length === 1 ? near[0]! : null
}

/** Link polyglot facts: mount chains (prefix + guards) across files, controller / view guards, two-tier provenance. */
function linkPolyglot(files: readonly PolyFile[], sink: RecordSink): { unresolved: number; depthDropped: number } {
  const langOf = new Map(files.map(f => [f.file, f] as const))
  const units = new Map<string, PolyUnitNode>()
  const unitIndex = new Map<string, PolyUnitNode[]>()
  const handlerIndex = new Map<string, PolyHandlerNode[]>()
  for (const f of files) {
    for (const u of f.facts.units) {
      const node: PolyUnitNode = { id: `${f.file}::${u.name}`, file: f.file, unit: u, routes: [], mounts: [] }
      units.set(node.id, node)
      unitIndex.set(`${f.language}:${u.name}`, [...(unitIndex.get(`${f.language}:${u.name}`) ?? []), node])
    }
    for (const h of f.facts.handlers) handlerIndex.set(`${f.language}:${h.name}`, [...(handlerIndex.get(`${f.language}:${h.name}`) ?? []), { file: f.file, ...h }])
  }
  for (const f of files) {
    for (const r of f.facts.routes) if (r.unit !== null) units.get(`${f.file}::${r.unit}`)?.routes.push(r)
    for (const m of f.facts.mounts) units.get(`${f.file}::${m.parent}`)?.mounts.push(m)
  }
  const handlerGuards = (from: PolyFile, ref: PolyRef | undefined): string[] => {
    if (!ref) return []
    const lineage: PolyHandlerNode[] = []
    for (let h = resolvePolyRef(handlerIndex, from, ref); h && lineage.length < MAX_HANDLER_PARENT_DEPTH && !lineage.includes(h);) {
      lineage.unshift(h)
      const parent = h.parents[0]
      h = parent ? resolveParent(handlerIndex, langOf.get(h.file)!, parent) : null
    }
    const out: string[] = []
    for (const g of lineage.flatMap(h => h.guards)) {
      const applies = (!g.only || (ref.member !== undefined && g.only.includes(ref.member))) && (!g.except || ref.member === undefined || !g.except.includes(ref.member))
      if (!applies) continue
      const at = out.indexOf(g.guard)
      if (g.skip) { if (at >= 0) out.splice(at, 1) } else if (at < 0) out.push(g.guard)
    }
    return out
  }
  const draft = (f: PolyFile, r: PolyRoute, chain: readonly string[], guards: readonly string[], proven: boolean): void => {
    const mountChain = chain.filter(p => p.length > 0).map(p => normalizePolyPath(p))
    const path = [...mountChain, normalizePolyPath(r.path)].reduce((acc, p) => joinRoutePath(acc, p), '')
    const guardChain = [...new Set([...guards, ...r.guards, ...handlerGuards(f, r.handler)])]
    const owner = r.handler ? resolvePolyRef(handlerIndex, f, r.handler) : null
    const at = owner && r.handler?.member ? owner.members?.[r.handler.member] : undefined
    const handler = owner && at !== undefined ? { handler: { file: owner.file, line: at } } : {}
    sink.add({
      protocol: 'http', framework: r.framework, method: r.method.toUpperCase(), path, file: f.file, line: r.line, mountChain, guardChain,
      slots: r.slots, proven: proven && r.proven, ...handler,
    })
  }
  const children = new Set<string>()
  const roots = new Set<string>()
  let unresolved = 0
  for (const n of units.values()) {
    const target = n.unit.alias ? resolvePolyRef(unitIndex, langOf.get(n.file)!, n.unit.alias) : null
    if (!target || target === n) continue
    target.routes.push(...n.routes.map(r => ({ ...r, file: n.file })))
    target.mounts.push(...n.mounts.map(m => ({ ...m, file: n.file })))
    n.routes.length = 0
    n.mounts.length = 0
    children.add(n.id)
  }
  const resolveMount = (n: PolyUnitNode, m: PolyMount & { file?: string }): PolyUnitNode | null => resolvePolyRef(unitIndex, langOf.get(m.file ?? n.file)!, m.child)
  for (const n of units.values()) for (const m of n.mounts) { const c = resolveMount(n, m); if (c) children.add(c.id); else if (!m.optional) unresolved++ }
  for (const f of files) for (const ref of f.facts.rootRefs) { const u = resolvePolyRef(unitIndex, f, ref); if (u) roots.add(u.id) }
  let depthDropped = 0
  const emit = (n: PolyUnitNode, outer: readonly string[], guards: readonly string[], proven: boolean, stack: ReadonlySet<string>, ownPrefix = true): void => {
    if (stack.has(n.id)) return
    if (stack.size >= MAX_MOUNT_DEPTH) { depthDropped++; return }
    const f = langOf.get(n.file)!
    const next = new Set(stack).add(n.id)
    const chain = ownPrefix ? [...outer, n.unit.prefix] : outer
    const inner = [...guards, ...n.unit.guards]
    for (const r of n.routes) draft(r.file ? langOf.get(r.file)! : f, r, chain, inner, proven)
    for (const m of n.mounts) {
      const c = resolveMount(n, m)
      if (c) emit(c, [...chain, m.prefix], [...inner, ...m.guards], proven && m.proven, next, !(m.overridePrefix && m.prefix))
    }
  }
  for (const id of [...units.keys()].sort()) if (!children.has(id)) emit(units.get(id)!, [], [], units.get(id)!.unit.root || roots.has(id), new Set())
  for (const f of files) for (const r of f.facts.routes) if (r.unit === null) draft(f, r, r.mountChain ?? [], [], true)
  return { unresolved, depthDropped }
}

/**
 * `'use server'` Server Action declarations of ONE JS/TS source (syntax-only AST): the exports of a file-level
 * `'use server'` module plus inline `'use server'` functions, with their 1-based lines. A parse failure yields none.
 */
export function extractServerActionDeclarations(
  path: string,
  content: string,
): ReadonlyArray<{ readonly name: string; readonly line: number }> {
  try {
    const facts = extractFileFacts(path, ts.createSourceFile(path, content, ts.ScriptTarget.Latest, true, scriptKind(path)))
    return [...facts.exportedActions, ...facts.inlineActions].map(a => ({ name: a.name, line: a.line }))
  } catch {
    return []
  }
}

/** Extract the unified route + guard IR for a repository root or an in-memory source set. */
export function extractRouteGuardIR(options: ExtractRouteGuardIROptions): RouteIRResult {
  const budget: RouteIRBudget = { ...DEFAULT_ROUTE_IR_BUDGET, ...options.budget }
  const signal = options.signal
  const input = options.files ? selectRouteIRFiles(options.files, budget)
    : options.root ? walkRouteIRFiles(options.root, budget, signal, options.allowedRelRoots)
      : { files: [], configs: [], truncated: [] }
  const parsed: ParsedSource[] = []
  const polyFiles: PolyFile[] = []
  const backend = createPolyglotBackend(options.polyglot)
  let parseFailures = 0
  input.files.forEach((file, i) => {
    if (i % ABORT_CHECK_EVERY === 0 && signal?.aborted) throw signal.reason ?? new DOMException('route-ir extraction aborted', 'AbortError')
    const language = polyglotLanguageOf(file.path)
    try {
      if (language) { polyFiles.push({ file: file.path, language, facts: POLYGLOT_EXTRACTORS[language](file.path, backend.tokenize(language, file.content)) }); return }
      parsed.push({ path: file.path, sf: ts.createSourceFile(file.path, file.content, ts.ScriptTarget.Latest, true, scriptKind(file.path)) })
    } catch {
      parseFailures++
    }
  })
  const graph = buildImportGraph(parsed, input.configs)
  const facts: FileFacts[] = []
  for (const p of parsed) {
    try { facts.push(extractFileFacts(p.path, p.sf)) } catch { parseFailures++ }
  }
  const sink = new RecordSink(budget.maxRecords)
  const nestPrefixes = new Set(facts.map(f => f.nestGlobalPrefix).filter((p): p is string => p !== null))
  const nestPrefix = nestPrefixes.size === 1 ? [...nestPrefixes][0]! : null
  for (const f of facts) {
    for (const r of f.local) {
      const prefixed = nestPrefix !== null && r.framework === 'nestjs' && r.protocol === 'http'
      sink.add({ ...r, file: f.file, path: prefixed ? joinRoutePath(nestPrefix, r.path) : r.path, ...(prefixed ? { mountChain: [joinRoutePath('', nestPrefix)] } : {}) })
    }
  }
  const http = linkHttpMounts(facts.map(f => f.http), graph)
  for (const r of http.routes) {
    const { file, line, mountChain, guardChain, guardOrigins, slots, proven } = r
    const { framework, method, path } = r
    sink.add({ protocol: 'http', framework, method, path, file, line, mountChain, guardChain, guardOrigins, slots, proven })
  }
  const trpc = linkTrpc(facts, graph, sink)
  const actions = bindServerActions(facts, graph, sink)
  const poly = linkPolyglot(polyFiles, sink)
  const socketio = extractSocketIoRoutes(parsed, graph)
  for (const r of socketio.routes) sink.add({ protocol: 'socketio', framework: 'socketio', method: 'EVENT', ...r })
  const truncated: RouteIRTruncation[] = [...input.truncated]
  if (sink.dropped > 0) truncated.push({ budget: 'maxRecords', limit: budget.maxRecords, dropped: sink.dropped })
  if (http.depthDropped > 0) truncated.push({ budget: 'mountDepth', limit: MAX_MOUNT_DEPTH, dropped: http.depthDropped, reason: 'http mount chain' })
  if (poly.depthDropped > 0) truncated.push({ budget: 'mountDepth', limit: MAX_MOUNT_DEPTH, dropped: poly.depthDropped, reason: 'polyglot mount chain' })
  if (socketio.depthDropped > 0) {
    truncated.push({ budget: 'mountDepth', limit: MAX_MOUNT_DEPTH, dropped: socketio.depthDropped, reason: 'socketio handler delegation' })
  }
  if (trpc.depthDropped > 0) truncated.push({ budget: 'mountDepth', limit: MAX_TRPC_NEST_DEPTH, dropped: trpc.depthDropped, reason: 'trpc router nesting' })
  if (actions.depthDropped > 0) {
    const dropped = actions.depthDropped
    truncated.push({ budget: 'importDepth', limit: MAX_SERVER_ACTION_BIND_DEPTH, dropped, reason: 'server action binding' })
  }
  const sorted = [...sink.byKey.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([, r]) => r)
  const records = resolveAllGuardOrigins(sorted, graph, parsed)
  return {
    records,
    filesScanned: parsed.length + polyFiles.length,
    truncated,
    diagnostics: {
      unresolvedMounts: http.unresolvedMounts + poly.unresolved,
      unboundServerActions: actions.unbound,
      colocatedServerActions: actions.colocated,
      unresolvedTrpcRefs: trpc.unresolved,
      parseFailures,
      guardLabelClips: facts.reduce((n, f) => n + f.guardLabelClips, 0),
    },
  }
}
