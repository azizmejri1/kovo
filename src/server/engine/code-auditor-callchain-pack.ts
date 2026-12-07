/**
 * C30 `read_call_chain` — one bounded multi-file context pack for a white-box code auditor: the target handler slice,
 * the bodies of its active guards (RouteGuardIR `guardOrigins` + CodeGraph middleware / decorator chains), 1–4 hop
 * callees and/or callers with `file:line` spans and positional taint annotations, and a compact sibling-handler table.
 *
 * Graph sources, strongest first: the run's TS/JS `SinkCallGraph` (AST reach + positional caller taint), the run's
 * polyglot `CodeGraphPort`, else an import-closure graph built from the bounded `policy-source-walk` index (Go, Python,
 * Ruby, Java, PHP without a full call graph). Every included file is re-read through the `repoDir` jail
 * (`loadJailedSourceLines` / `readJailedSourceWindow`: no traversal, absolute paths or symlink escapes) and secret
 * paths are never included. `filesRead` lists every returned file so the caller records them as read anchors.
 */
import type { Tool } from '@earendil-works/pi-ai'
import { int, obj, oneOf, opt, str } from '@earendil-works/pi-schema'
import ts from 'typescript'
import { blockEnd } from '../discovery/audit/policy-callee-guards.ts'
import { buildPolicySourceIndex } from '../discovery/audit/policy-source-walk.ts'
import { isTsLike, type SinkCallGraph } from '../discovery/audit/sink-callgraph-binder.ts'
import { createPolyglotCodeGraph, type CodeGraphPort } from '../discovery/graph/code-graph-port.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { isSecretWorkspacePath } from '../static-workspace-snapshot.ts'
import * as src from './source-tools.ts'

export const READ_CALL_CHAIN_TOOL = {
  name: 'read_call_chain' as const,
  description:
    'One bounded multi-file pack for a white-box handler (file + line or symbol): handler slice, active guard bodies, ' +
    '1-4 hop callees/callers with file:line spans + positional argument taint, sibling-handler guard table. Returns ' +
    '{ filesRead, handler, guards, callees, callers, siblingSignatures }.',
  parameters: obj({
    file: str(),
    line: opt(int({ minimum: 1 })),
    symbol: opt(str()),
    direction: opt(oneOf(['callees', 'callers', 'both'])),
    depth: opt(int({ minimum: 1, maximum: 4 })),
  }),
} satisfies Tool

export type ReadCallChainArgs = {
  readonly [K in 'file' | 'line' | 'symbol' | 'direction' | 'depth']?: unknown
}

/** Run-scoped graphs the auditor already built; every field is optional (the import-closure walk is the floor). */
export interface ReadCallChainContext {
  readonly repoDir: string
  readonly sinkGraph?: SinkCallGraph
  readonly codeGraph?: CodeGraphPort
  readonly routeGuards?: readonly RouteGuardIRRecord[]
  readonly toolResultBytes?: number
}

type Span = { readonly file: string; readonly startLine: number; readonly endLine: number }
type Param = { readonly name: string; readonly tainted: boolean }
type Arg = { readonly pos: number; readonly text: string; readonly fromCallerParam: boolean }
type HopNode = Span & { name: string; hop: number; via?: string; params?: Param[]; args?: Arg[] }
type Section = 'guards' | 'callees' | 'callers' | 'siblingSignatures'
type PackItem = { readonly section: Section; readonly entry: object; readonly file?: string }
type Read = (rel: string) => readonly string[] | undefined
type Step = (n: HopNode) => HopNode[]

// kovo-cap: physical:CALLCHAIN_SLICE_LINES — lines per returned slice (handler / guard / hop body); read_source pages the rest
const MAX_SLICE_LINES = 160
// kovo-cap: physical:CALLCHAIN_FANOUT — resolved callees / callers per frontier function (one hop)
const MAX_HOP_FANOUT = 8
// kovo-cap: physical:CALLCHAIN_NODES — hop nodes per direction (OOM + context guard; the byte fit trims further)
const MAX_PACK_NODES = 32
// kovo-cap: physical:CALLCHAIN_CLOSURE_FILES — files parsed into the import-closure fallback graph
const MAX_CLOSURE_FILES = 96
const CLOSURE_WALK = {
  maxFiles: 4000,
  maxFileBytes: 256 * 1024,
  maxTotalBytes: 24 << 20,
  maxDepth: 16,
}
const CLOSURE_BUDGETS = { ...CLOSURE_WALK, maxObligations: 0, maxSitesPerFile: 0 }
const CALL_PACK_DEFAULT_BYTES = 32 * 1024
const TRIMMED_HINT = 'Pack trimmed to the tool-result budget; read the rest with read_source.'
const NOT_CALL_WORDS =
  'if for while switch catch return function func def fn new typeof await elif lambda super'
const NOT_CALLS: ReadonlySet<string> = new Set(NOT_CALL_WORDS.split(' '))
const CALL_RE = /([A-Za-z_$][\w$]*)\s*\(/g
const IDENT_RE = /[A-Za-z_$][\w$]*/g
const IMPORT_HEADS: ReadonlySet<string> = new Set(
  'import from use require require_relative include require_once'.split(' '),
)

const fail = (errorCode: string, message: string, hint: string): string =>
  JSON.stringify({ ok: false, tool: 'read_call_chain', errorCode, message, hint })
const lastIdent = (label: string): string => label.match(IDENT_RE)?.at(-1) ?? label
const intIn = (v: unknown, lo: number, hi: number): number | undefined =>
  Number.isFinite(v) ? Math.max(lo, Math.min(hi, Math.floor(v as number))) : undefined
const dirOf = (f: string): string => f.slice(0, Math.max(0, f.lastIndexOf('/')))
const stemOf = (f: string): string => f.replace(/\.[^./]+$/, '')
const segEndsWith = (a: string, b: string): boolean => !!b && (a === b || a.endsWith(`/${b}`))
const spanKey = (s: Span): string => `${s.file}:${s.startLine}`
const names = (n: ts.BindingName): string[] =>
  ts.isIdentifier(n) ? [n.text] : n.elements.flatMap(e => ('name' in e ? names(e.name) : []))

/** Per-call jailed line cache: one read per file; secret paths and jail failures resolve to `undefined`. */
function jailedLines(repoDir: string): Read {
  const cache = new Map<string, readonly string[] | undefined>()
  return rel => {
    if (!cache.has(rel)) {
      const r = isSecretWorkspacePath(rel) ? undefined : src.loadJailedSourceLines(repoDir, rel)
      cache.set(rel, r?.ok ? r.lines : undefined)
    }
    return cache.get(rel)
  }
}

/** Body span opening at `line`: brace balance, or indentation for Python / Ruby (`blockEnd`). */
function bodySpan(file: string, lines: readonly string[], line: number): Span {
  const start = Math.max(1, Math.min(lines.length, line))
  let end = blockEnd(lines, start - 1, !/\.(?:py|rb)$/.test(file)) + 1
  while (end > start && !(lines[end - 1] ?? '').trim()) end -= 1 // indentation blocks stop before blank lines
  return { file, startLine: start, endLine: Math.max(start, end) }
}

function tsSpan(file: string, node: ts.Node): Span {
  const sf = node.getSourceFile()
  const at = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line + 1
  return { file, startLine: at(node.getStart(sf)), endLine: at(node.getEnd()) }
}

/** First non-class definition of `name` readable through the jail, preferring `preferFile`. */
function defSpan(graph: CodeGraphPort, read: Read, name: string, preferFile: string) {
  const found = graph.findDefinitions(name, { limit: 8 })
  const defs = found.filter(d => d.kind !== 'class' && read(d.file))
  const def = defs.find(d => d.file === preferFile) ?? defs[0]
  return def ? { def, span: bodySpan(def.file, read(def.file)!, def.line) } : undefined
}

/** Repo-relative import specifiers of one file (quoted module paths + dotted / namespaced imports). */
function importSpecs(file: string, text: string): string[] {
  const specs: string[] = []
  let goBlock = false
  for (const t of text.split('\n').map(l => l.trim())) {
    if (t.startsWith('import (')) goBlock = true
    else if (goBlock && t.startsWith(')')) goBlock = false
    if (!goBlock && !IMPORT_HEADS.has(t.match(IDENT_RE)?.[0] ?? '')) continue
    for (const m of t.matchAll(/['"]([^'"]+)['"]/g)) specs.push(m[1]!)
    const bare = /^(?:from|import|use)\s+([\w.\\]+)/.exec(t)?.[1]
    if (bare && !/['"]/.test(t)) specs.push(bare.replace(/[.\\]/g, '/'))
  }
  const abs = specs.map(s => (s.startsWith('.') ? `${dirOf(file)}/${s}` : s))
  return abs.map(s => s.replace(/(?:^|\/)\.\/?/g, '/').replace(/^\/+|\/+$/g, ''))
}

/**
 * Import-closure fallback graph: forward imports (plus same-directory package siblings) of the anchor file and the
 * files importing it, `depth` levels each way, over the bounded server-first `policy-source-walk` index.
 */
function closureGraph(repoDir: string, rel: string, depth: number): CodeGraphPort {
  const index = buildPolicySourceIndex(repoDir, CLOSURE_BUDGETS)
  const text = new Map(index.files.map(f => [f.rel, f.text] as const))
  const all = [...text.keys()]
  const forward = new Map<string, string[]>()
  const edges = (f: string): string[] => {
    if (forward.has(f)) return forward.get(f)!
    const specs = importSpecs(f, text.get(f) ?? '')
    const hit = (c: string, s: string): boolean =>
      segEndsWith(stemOf(c), s) || segEndsWith(s, stemOf(c)) || segEndsWith(s, dirOf(c))
    const out = all.filter(c => c !== f && specs.some(s => hit(c, s)))
    forward.set(f, out)
    return out
  }
  const picked = new Set([rel, ...all.filter(f => dirOf(f) === dirOf(rel))])
  let frontier = [rel]
  for (let d = 0; d < depth && frontier.length > 0 && picked.size < MAX_CLOSURE_FILES; d += 1) {
    const importers = all.filter(g => frontier.some(f => edges(g).includes(f)))
    frontier = [...frontier.flatMap(edges), ...importers].filter(f => !picked.has(f))
    for (const f of frontier) if (picked.size < MAX_CLOSURE_FILES) picked.add(f)
  }
  const files = [...picked].flatMap(p => (text.has(p) ? [{ path: p, content: text.get(p)! }] : []))
  return createPolyglotCodeGraph('', { files })
}

/** Positional arguments of the call whose name starts at `col` (top-level commas on one line). */
function callArgs(line: string, col: number, callerParams: ReadonlySet<string>): Arg[] {
  const out: Arg[] = []
  let [depth, cur] = [0, '']
  for (const ch of line.slice(line.indexOf('(', col) + 1)) {
    if (depth === 0 && (ch === ',' || ch === ')')) {
      const text = cur.trim().slice(0, 80)
      const fromCallerParam = (text.match(IDENT_RE) ?? []).some(i => callerParams.has(i))
      if (text) out.push({ pos: out.length, text, fromCallerParam })
      cur = ''
      if (ch === ')') break
      continue
    }
    depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0
    cur += ch
  }
  return out
}

/** One hop of callees resolved through the polyglot graph (same-file definitions first). */
function polyCallees(graph: CodeGraphPort, read: Read, from: HopNode): HopNode[] {
  const lines = read(from.file) ?? []
  const sig = /\(([^)]*)\)/.exec(lines[from.startLine - 1] ?? '')?.[1] ?? ''
  const params = new Set(sig.match(IDENT_RE) ?? [])
  const [out, seen] = [[] as HopNode[], new Set<string>([from.name])]
  for (let ln = from.startLine + 1; ln <= from.endLine; ln += 1) {
    for (const m of (lines[ln - 1] ?? '').matchAll(CALL_RE)) {
      const name = m[1]!
      if (NOT_CALLS.has(name) || seen.has(name) || out.length >= MAX_HOP_FANOUT) continue
      seen.add(name)
      const hit = defSpan(graph, read, name, from.file)
      const args = callArgs(lines[ln - 1]!, m.index, params)
      if (hit) out.push({ ...hit.span, name, hop: from.hop + 1, via: `${from.file}:${ln}`, args })
    }
  }
  return out
}

/** One hop of callers: each call site of `to.name`, widened to its enclosing definition when the graph names one. */
function polyCallers(graph: CodeGraphPort, read: Read, to: HopNode): HopNode[] {
  const out: HopNode[] = []
  for (const site of graph.findCallers(to.name, { limit: MAX_HOP_FANOUT * 2 })) {
    const lines = read(site.file)
    const inside = site.file === to.file && site.line >= to.startLine && site.line <= to.endLine
    if (!lines || inside || out.length >= MAX_HOP_FANOUT) continue
    const defs = site.caller ? graph.findDefinitions(site.caller) : []
    const def = defs.filter(d => d.file === site.file && d.line <= site.line).at(-1)
    const span = def ? bodySpan(site.file, lines, def.line) : bodySpan(site.file, lines, site.line)
    const name = def?.symbol ?? site.caller ?? `${site.file}:${site.line}`
    out.push({ ...span, name, hop: to.hop + 1, via: `${site.file}:${site.line}` })
  }
  return out
}

/** RouteGuardIR records bound to the handler span (inline handlers: the route call line precedes the body). */
const boundRecords = (ctx: ReadCallChainContext, h: Span): RouteGuardIRRecord[] =>
  (ctx.routeGuards ?? []).filter(r => {
    const at = r.handler ?? { file: r.sourceFile, line: r.line }
    return at.file === h.file && at.line >= h.startLine - 3 && at.line <= h.endLine
  })

/** Guard bodies: RouteGuardIR `guardOrigins` of the bound records + the CodeGraph middleware / decorator chain. */
function guardSpans(graph: CodeGraphPort, read: Read, h: HopNode, bound: RouteGuardIRRecord[]) {
  const chain = graph.traceMiddlewareChain(h.file, h.name).map(s => ({ ...s, label: s.name }))
  const out: Array<{ label: string; span: Span }> = [] // label + resolved body span
  for (const g of [...bound.flatMap(r => r.guardOrigins ?? []), ...chain]) {
    const at = read(g.file),
      hit = defSpan(graph, read, lastIdent(g.label), g.file)
    const span = hit?.span ?? (at && bodySpan(g.file, at, g.line))
    if (span && !out.some(o => spanKey(o.span) === spanKey(span))) out.push({ ...g, span })
  }
  return out
}

/** Sibling handlers: RouteGuardIR records declared in the same declaration file(s) as the target. */
function siblingRows(ctx: ReadCallChainContext, h: Span, bound: readonly RouteGuardIRRecord[]) {
  const decls = new Set([h.file, ...bound.map(r => r.sourceFile)])
  return (ctx.routeGuards ?? [])
    .filter(r => decls.has(r.sourceFile) || r.handler?.file === h.file)
    .map(r => ({ at: r.handler ?? { file: r.sourceFile, line: r.line }, r }))
    .map(({ at, r }) => ({
      name: `${at.file}:${at.line}`,
      route: `${r.method} ${r.pathTemplate}`,
      guards: r.guardChain,
    }))
}

/** TS AST reach (`SinkCallGraph.reach`: positional caller taint) for the hops it covers. */
function tsCallees(g: SinkCallGraph, h: HopNode, fn: ts.FunctionLikeDeclaration, depth: number) {
  const reached = g.reach(h.file, fn, h.name).filter(r => r.depth > 0 && r.depth <= depth)
  return reached.map((r): HopNode => {
    const params = r.node.parameters.map(p => {
      const tainted = names(p.name).some(n => r.tainted.has(n))
      return { name: p.name.getText(p.getSourceFile()), tainted }
    })
    return { ...tsSpan(r.file, r.node), name: r.name, hop: r.depth, params }
  })
}

/** Breadth-first hop expansion up to `depth`, continuing from the deepest `already` nodes (AST reach) when given. */
function walkHops(seed: HopNode, depth: number, step: Step, from: HopNode[] = []) {
  const [out, seen] = [[...from], new Set([seed, ...from].map(spanKey))]
  let hop = Math.max(0, ...from.map(a => a.hop))
  let frontier = from.length > 0 ? from.filter(n => n.hop === hop) : [seed]
  for (; hop < depth && frontier.length > 0 && out.length < MAX_PACK_NODES; hop += 1) {
    frontier = frontier.flatMap(step).filter(n => !seen.has(spanKey(n)) && !!seen.add(spanKey(n)))
    out.push(...frontier)
  }
  return out.slice(0, MAX_PACK_NODES)
}

type Target = { rel: string; lines: readonly string[]; symbol: string | undefined; anchor: number }
/** Validate args, jail the target file, and resolve the anchor line; a string is the serialized tool error. */
function resolveTarget(ctx: ReadCallChainContext, args: ReadCallChainArgs): Target | string {
  const rawSymbol = typeof args.symbol === 'string' ? args.symbol.trim() : ''
  const symbol = /^[\w$.#:@\\]{1,120}$/.test(rawSymbol) ? rawSymbol : undefined
  const line = intIn(args.line, 1, Number.MAX_SAFE_INTEGER)
  if (typeof args.file !== 'string' || !args.file.trim() || (line === undefined && !symbol)) {
    return fail('INVALID_TOOL_ARGS', 'file plus line or symbol is required.', 'Pass file + line.')
  }
  const head = src.loadJailedSourceLines(ctx.repoDir, args.file)
  if (!head.ok) return fail(head.errorCode, head.message, head.hint)
  const rel = head.relPath
  if (isSecretWorkspacePath(rel))
    return fail('SECRET_PATH', `'${rel}' is a secret-bearing path.`, 'Read source only.')
  const content = head.lines.join('\n')
  const local = createPolyglotCodeGraph('', { files: [{ path: rel, content }] })
  const def = symbol ? local.findDefinitions(symbol).find(d => d.kind !== 'class') : undefined
  const byGraph = ctx.codeGraph?.findDefinitions(symbol ?? '').find(d => d.file === rel)
  const anchor = line ?? (def ?? byGraph)?.line
  if (anchor === undefined)
    return fail('SYMBOL_NOT_FOUND', `No '${symbol}' in '${rel}'.`, 'Pass line.')
  return { rel, lines: head.lines, symbol, anchor }
}

/** Execute `read_call_chain`: one jailed, byte-budgeted JSON context pack (see {@link READ_CALL_CHAIN_TOOL}). */
export function executeReadCallChain(ctx: ReadCallChainContext, args: ReadCallChainArgs): string {
  const target = resolveTarget(ctx, args)
  if (typeof target === 'string') return target
  const { rel, lines, symbol, anchor } = target
  const d = args.direction
  const direction = d === 'callers' || d === 'both' ? d : 'callees'
  const depth = intIn(args.depth, 1, 4) ?? 2
  const read = jailedLines(ctx.repoDir)
  let built: CodeGraphPort | undefined = ctx.codeGraph
  const graph = (): CodeGraphPort => (built ??= closureGraph(ctx.repoDir, rel, depth))
  const tsFn = isTsLike(rel) ? ctx.sinkGraph?.entryFunctionAt(rel, anchor) : undefined
  const callName = lastIdent(/[\w$]+\s*\(/.exec(lines[anchor - 1] ?? '')?.[0] ?? 'handler')
  const handler: HopNode = tsFn
    ? { ...tsSpan(rel, tsFn.node), name: symbol ?? tsFn.name, hop: 0 }
    : { ...bodySpan(rel, lines, anchor), name: symbol ?? callName, hop: 0 }
  const bound = boundRecords(ctx, handler)
  const viaAst = tsFn && ctx.sinkGraph ? tsCallees(ctx.sinkGraph, handler, tsFn.node, depth) : []
  const down = (n: HopNode) => polyCallees(graph(), read, n)
  const up = (n: HopNode) => polyCallers(graph(), read, n)
  const callees = direction === 'callers' ? [] : walkHops(handler, depth, down, viaAst)
  const callers = direction === 'callees' ? [] : walkHops(handler, depth, up)

  const maxBytes = src.resolveToolResultBytes(ctx.toolResultBytes, CALL_PACK_DEFAULT_BYTES)
  const sliceOf = (s: Span, bytes: number) => {
    const endLine = Math.min(s.endLine, s.startLine + MAX_SLICE_LINES - 1)
    const window = { startLine: s.startLine, endLine, maxContentBytes: bytes }
    const r = src.readJailedSourceWindow(ctx.repoDir, s.file, window)
    if (!r.ok) return undefined
    const cut = r.endLine < s.endLine ? { truncated: true } : {}
    return { file: r.relPath, startLine: r.startLine, endLine: r.endLine, text: r.content, ...cut }
  }
  const itemBytes = Math.max(1024, Math.floor(maxBytes / 4))
  const items: PackItem[] = []
  for (const g of guardSpans(graph(), read, handler, bound)) {
    const slice = sliceOf(g.span, itemBytes)
    const entry = slice && { label: g.label, ...slice }
    if (entry) items.push({ section: 'guards', entry, file: entry.file })
  }
  const hops = [
    ...callees.map(node => ({ section: 'callees' as const, node })),
    ...callers.map(node => ({ section: 'callers' as const, node })),
  ].sort((a, b) => a.node.hop - b.node.hop)
  for (const { section, node } of hops) {
    const slice = sliceOf(node, itemBytes)
    if (slice) items.push({ section, entry: { ...node, ...slice }, file: slice.file })
  }
  for (const entry of siblingRows(ctx, handler, bound))
    items.push({ section: 'siblingSignatures', entry })
  const handlerSlice = sliceOf(handler, Math.max(1024, Math.floor(maxBytes / 2)))
  if (!handlerSlice) return fail('READ_ERROR', `Unable to slice '${rel}'.`, 'Use read_source.')

  const { result } = src.fitPagedToolResult(items, maxBytes, (shown, meta) => {
    const pick = (s: Section) => shown.filter(i => i.section === s).map(i => i.entry)
    const files = new Set([handlerSlice.file, ...shown.flatMap(i => (i.file ? [i.file] : []))])
    const trimmed = meta ? { hint: TRIMMED_HINT } : {}
    return {
      ...{ ok: true, tool: 'read_call_chain', direction, depth, filesRead: [...files].sort() },
      ...{ handler: { ...handlerSlice, name: handler.name }, guards: pick('guards') },
      ...(direction !== 'callers' ? { callees: pick('callees') } : {}),
      ...(direction !== 'callees' ? { callers: pick('callers') } : {}),
      siblingSignatures: pick('siblingSignatures'),
      graph: tsFn ? 'sink-call-graph' : ctx.codeGraph ? 'code-graph' : 'import-closure',
      ...meta,
      ...trimmed,
    }
  })
  return JSON.stringify(result)
}
