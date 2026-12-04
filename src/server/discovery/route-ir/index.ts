/**
 * `extractRouteGuardIR` — the unified, zero-OOM route + guard IR entry point (Council 9, Wave 2A).
 *
 * Pipeline (syntax-only, one `ts.createSourceFile` per file, never `ts.createProgram`):
 *   1. bounded input: gitignore-aware walk of `root`, or the same eligibility/budget filter over in-memory
 *      sources (a `StaticWorkspaceSnapshot`), with structured truncation telemetry;
 *   2. lexical `ImportGraph` (relative, `tsconfig` `paths`, barrels, CommonJS);
 *   3. per-file facts (`extractFileFacts`), then cross-file linking: HTTP mount chains, tRPC router trees
 *      (`#trpc:<path>`), and `'use server'` actions bound to the page routes that import them;
 *   4. deterministic, deduplicated `RouteGuardIRRecord[]` with `proven` / `inferred` provenance.
 */
import ts from 'typescript'
import { MAX_MOUNT_DEPTH, buildImportGraph, joinRoutePath, linkHttpMounts } from './import-graph.ts'
import type { ImportGraph, ParsedSource } from './import-graph.ts'
import { extractFileFacts } from './ts-extractors.ts'
import type { FileFacts, TrpcChain, TrpcEntry, TrpcRouterFact } from './ts-extractors.ts'
import type {
  RouteGuardIRRecord,
  RouteIRBudget,
  RouteIRFramework,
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
/** Page -> client component -> action module hops followed when binding server actions. */
const MAX_ACTION_BIND_DEPTH = 3
const MAX_TRPC_NEST_DEPTH = 32
const ABORT_CHECK_EVERY = 256

export interface ExtractRouteGuardIROptions {
  /** Repository root to walk (ignored when `files` is given). */
  readonly root?: string
  /** In-memory sources (`StaticWorkspaceSnapshot.sourceByPath` or `{ path, content }[]`). */
  readonly files?: Iterable<RouteIRSourceFile> | ReadonlyMap<string, string>
  readonly budget?: Partial<RouteIRBudget>
  readonly signal?: AbortSignal
}

interface Draft {
  readonly protocol: RouteIRProtocol; readonly framework: RouteIRFramework; readonly method: string; readonly path: string
  readonly file: string; readonly line: number; readonly mountChain?: readonly string[]; readonly guardChain: readonly string[]
  readonly slots: readonly RouteIRParamSlot[]; readonly proven: boolean; readonly action?: string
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

/** Bind `'use server'` actions to the page routes that import them (direct import = `proven`, transitive = `inferred`). */
function bindServerActions(facts: readonly FileFacts[], graph: ImportGraph, sink: RecordSink): number {
  const byFile = new Map(facts.map(f => [f.file, f] as const))
  const bound = new Set<string>()
  const actionsOf = (f: FileFacts) => (f.pageRoute !== null ? f.exportedActions : [...f.exportedActions, ...f.inlineActions])
  for (const page of facts) {
    if (page.pageRoute === null) continue
    const route = page.pageRoute
    for (const a of page.inlineActions) sink.add({ protocol: 'server_action', framework: 'next-server-action', method: 'POST', path: route, file: page.file, line: a.line, guardChain: [], slots: a.slots, proven: true, action: a.name })
    const seen = new Set<string>([page.file])
    let frontier = [page.file]
    for (let depth = 1; depth <= MAX_ACTION_BIND_DEPTH && frontier.length > 0; depth++) {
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
            sink.add({ protocol: 'server_action', framework: 'next-server-action', method: 'POST', path: route, file: f.file, line: a.line, guardChain: [], slots: a.slots, proven: depth === 1, action: a.name })
          }
        }
      }
      frontier = nextFrontier
    }
  }
  let unbound = 0
  for (const f of facts) for (const a of actionsOf(f)) if (!bound.has(`${f.file}#${a.name}`)) unbound++
  return unbound
}

/** Extract the unified route + guard IR for a repository root or an in-memory source set. */
export function extractRouteGuardIR(options: ExtractRouteGuardIROptions): RouteIRResult {
  const budget: RouteIRBudget = { ...DEFAULT_ROUTE_IR_BUDGET, ...options.budget }
  const signal = options.signal
  const input = options.files ? selectRouteIRFiles(options.files, budget)
    : options.root ? walkRouteIRFiles(options.root, budget, signal)
      : { files: [], configs: [], truncated: [] }
  const parsed: ParsedSource[] = []
  let parseFailures = 0
  input.files.forEach((file, i) => {
    if (i % ABORT_CHECK_EVERY === 0 && signal?.aborted) throw signal.reason ?? new DOMException('route-ir extraction aborted', 'AbortError')
    try {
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
  for (const r of http.routes) sink.add({ protocol: 'http', framework: r.framework, method: r.method, path: r.path, file: r.file, line: r.line, mountChain: r.mountChain, guardChain: r.guardChain, slots: r.slots, proven: r.proven })
  const trpc = linkTrpc(facts, graph, sink)
  const unboundServerActions = bindServerActions(facts, graph, sink)
  const truncated: RouteIRTruncation[] = [...input.truncated]
  if (sink.dropped > 0) truncated.push({ budget: 'maxRecords', limit: budget.maxRecords, dropped: sink.dropped })
  if (http.depthDropped > 0) truncated.push({ budget: 'mountDepth', limit: MAX_MOUNT_DEPTH, dropped: http.depthDropped, reason: 'http mount chain' })
  if (trpc.depthDropped > 0) truncated.push({ budget: 'mountDepth', limit: MAX_TRPC_NEST_DEPTH, dropped: trpc.depthDropped, reason: 'trpc router nesting' })
  const records = [...sink.byKey.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([, r]) => r)
  return {
    records,
    filesScanned: parsed.length,
    truncated,
    diagnostics: { unresolvedMounts: http.unresolvedMounts, unboundServerActions, unresolvedTrpcRefs: trpc.unresolved, parseFailures },
  }
}
