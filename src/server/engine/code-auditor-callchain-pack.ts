/**
 * C30 `read_call_chain` — one bounded multi-file context pack for a white-box code auditor: the target handler slice,
 * the bodies of its active guards (RouteGuardIR `guardOrigins` + CodeGraph middleware / decorator chains), 1–4 hop
 * callees and/or callers with `file:line` spans and positional caller-argument annotations, and a compact
 * sibling-handler table.
 *
 * Graph source: a per-call polyglot `CodeGraphPort` over the anchor file's bounded import closure (forward imports,
 * importers, same-directory siblings) from the `policy-source-walk` index, cached per `repoDir` (`repoClosureIndex`),
 * with `tsconfig` `paths` + workspace-package specifiers resolved through the RouteIR `ImportGraph`. Every
 * `CODE_AUDITOR_CALLCHAIN_PACK_BOUNDS` / closure-walk cut is counted on the pack as `packTruncated` (never a silently partial graph or pack). Every included file is re-read through the `repoDir` jail
 * (`loadJailedSourceLines` / `readJailedSourceWindow`: no traversal, absolute paths or symlink escapes) and secret
 * paths are never included. `filesRead` lists every returned file so the caller records them as read anchors.
 */
import type { Tool } from '@earendil-works/pi-ai'
import { int, obj, oneOf, opt, str } from '@earendil-works/pi-schema'
import { statSync } from 'node:fs'
import { posix } from 'node:path'
import { blockEnd } from '../discovery/audit/policy-callee-guards.ts'
import {
  CODE_AUDITOR_CALLCHAIN_CLOSURE_WALK,
  CODE_AUDITOR_CALLCHAIN_PACK_BOUNDS as B,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { buildPolicySourceIndex } from '../discovery/audit/policy-source-walk.ts'
import {
  createPolyglotCodeGraph,
  signatureAt,
  type CodeGraphPort,
  type CodeSymbolDef,
} from '../discovery/graph/code-graph-port.ts'
import { buildImportGraph, type ImportGraph } from '../discovery/route-ir/import-graph.ts'
import type { RouteGuardIRRecord, RouteIRSourceFile } from '../discovery/route-ir/types.ts'
import {
  ancestorDirs,
  readWorkspaceManifests,
} from '../discovery/route-ir/workspace-package-resolver.ts'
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

export interface ReadCallChainContext {
  readonly repoDir: string
  readonly routeGuards?: readonly RouteGuardIRRecord[]
  readonly toolResultBytes?: number
}

type Span = { readonly file: string; readonly startLine: number; readonly endLine: number }
type Arg = {
  readonly pos: number
  readonly text: string
  readonly fromCallerParam: boolean
  readonly textTruncated?: true
}
type HopNode = Span & { name: string; hop: number; via?: string; args?: Arg[] }
type Section = 'guards' | 'callees' | 'callers' | 'siblingSignatures'
type PackItem = { readonly section: Section; readonly entry: object; readonly file?: string }
type Read = (rel: string) => readonly string[] | undefined
type Step = (n: HopNode) => HopNode[]

/**
 * Items each pack bound dropped in one call (`packTruncated`; `closureWalk` = 1 when the repo walk was cut,
 * `workspaceManifests` = package manifests a byte budget skipped, so their packages never resolve).
 */
type CutKey =
  | 'closureWalk'
  | 'workspaceManifests'
  | 'closureFiles'
  | 'calleeFanout'
  | 'callerFanout'
  | 'callSites'
  | 'hopNodes'
  | 'definitions'
type Cuts = Record<CutKey, number>
const noCuts = (): Cuts => ({
  closureWalk: 0,
  workspaceManifests: 0,
  closureFiles: 0,
  calleeFanout: 0,
  callerFanout: 0,
  callSites: 0,
  hopNodes: 0,
  definitions: 0,
})
const CLOSURE_BUDGETS = {
  ...CODE_AUDITOR_CALLCHAIN_CLOSURE_WALK,
  maxObligations: 0,
  maxSitesPerFile: 0,
}
const CALL_PACK_DEFAULT_BYTES = 32 * 1024
const TRIMMED_HINT = 'Pack trimmed to the tool-result budget; read the rest with read_source.'
const NOT_CALL_WORDS =
  'if for while switch catch return function func def fn new typeof await elif lambda super'
const NOT_CALLS: ReadonlySet<string> = new Set(NOT_CALL_WORDS.split(' '))
const CALL_RE = /([A-Za-z_$][\w$]*)\s*\(/g
const IDENT_RE = /[A-Za-z_$][\w$]*/g
const IMPORT_HEADS: ReadonlySet<string> = new Set(
  'import export from use require require_relative include require_once'.split(' '),
)
/** Language constructors: never a guard class's entry method. */
const CONSTRUCTORS: ReadonlySet<string> = new Set(['constructor', '__init__', '__construct'])
/** TS parameter properties / class fields (`private readonly svc: Svc`): field name -> declared type. */
const TYPED_FIELD_RE =
  /(?:^|[\s,(])(?:(?:private|protected|public|readonly)\s+)+([\w$]+)\s*[?!]?\s*:\s*([A-Za-z_$][\w$]*)/g
const TS_LIKE_RE = /\.[cm]?[jt]sx?$/
const ALIAS_CONFIG_NAMES = ['tsconfig.json', 'jsconfig.json'] as const

const fail = (errorCode: string, message: string, hint: string): string =>
  JSON.stringify({ ok: false, tool: 'read_call_chain', errorCode, message, hint })
const lastIdent = (label: string): string => label.match(IDENT_RE)?.at(-1) ?? label
const intIn = (v: unknown, lo: number, hi: number): number | undefined =>
  Number.isFinite(v) ? Math.max(lo, Math.min(hi, Math.floor(v as number))) : undefined
const dirOf = (f: string): string => f.slice(0, Math.max(0, f.lastIndexOf('/')))
const stemOf = (f: string): string => f.replace(/\.[^./]+$/, '')
const segEndsWith = (a: string, b: string): boolean => !!b && (a === b || a.endsWith(`/${b}`))
const spanKey = (s: Span): string => `${s.file}:${s.startLine}`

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

/**
 * Body span opening at `line`: brace balance, or indentation for Python / Ruby (`blockEnd`), measured from the end of a
 * multi-line header (`def f(\n    a,\n):`) so its parameter lines never close the block.
 */
function bodySpan(file: string, lines: readonly string[], line: number): Span {
  const start = Math.max(1, Math.min(lines.length, line))
  const brace = !/\.(?:py|rb)$/.test(file)
  const head = brace ? start - 1 : (signatureAt(file, lines, start - 1)?.end ?? start - 1)
  let end = blockEnd(lines, head, brace) + 1
  while (end > start && !(lines[end - 1] ?? '').trim()) end -= 1 // indentation blocks stop before blank lines
  return { file, startLine: start, endLine: Math.max(start, end) }
}

/** Definitions of `name`, `preferFile` first, bounded by `maxDefinitionsPerSymbol` (cut definitions are counted). */
function definitionsOf(graph: CodeGraphPort, cuts: Cuts, name: string, preferFile: string) {
  const all = graph.findDefinitions(name, { limit: B.maxDefinitionsPerSymbol + 1 })
  const ordered = [
    ...all.filter(d => d.file === preferFile),
    ...all.filter(d => d.file !== preferFile),
  ]
  const found = ordered.slice(0, B.maxDefinitionsPerSymbol)
  cuts.definitions += all.length - found.length
  return found
}

/** First class (`cls`) or non-class definition readable through the jail, preferring `preferFile`. */
function pickDef(found: readonly CodeSymbolDef[], read: Read, preferFile: string, cls: boolean) {
  const defs = found.filter(d => (d.kind === 'class') === cls && read(d.file))
  return defs.find(d => d.file === preferFile) ?? defs[0]
}

/** First non-class definition of `name` readable through the jail, preferring `preferFile`. */
function defSpan(graph: CodeGraphPort, read: Read, cuts: Cuts, name: string, preferFile: string) {
  const def = pickDef(definitionsOf(graph, cuts, name, preferFile), read, preferFile, false)
  return def ? { def, span: bodySpan(def.file, read(def.file)!, def.line) } : undefined
}

/** Field name -> declared type of one file's TS parameter properties / typed fields (names typed twice never bind). */
function typedFields(lines: readonly string[]): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  const ambiguous = new Set<string>()
  for (const l of lines)
    for (const [, name, type] of l.matchAll(TYPED_FIELD_RE))
      if (out.has(name!) && out.get(name!) !== type) ambiguous.add(name!)
      else out.set(name!, type!)
  for (const name of ambiguous) out.delete(name)
  return out
}

/** Repo-relative import specifiers of one file (quoted module paths + dotted / namespaced imports). */
function importSpecs(file: string, text: string): string[] {
  const specs: string[] = []
  let goBlock = false
  for (const t of text.split('\n').map(l => l.trim())) {
    if (t.startsWith('import (')) goBlock = true
    else if (goBlock && t.startsWith(')')) goBlock = false
    const head = t.match(IDENT_RE)?.[0] ?? ''
    if (!goBlock && !IMPORT_HEADS.has(head)) continue
    if (head === 'export' && !/\bfrom\s*['"]/.test(t)) continue // only re-exports (`export * from './x'`) are edges
    for (const m of t.matchAll(/['"]([^'"]+)['"]/g)) specs.push(m[1]!)
    const bare = /^(?:from|import|use)\s+([\w.\\]+)/.exec(t)?.[1]
    if (bare && !/['"]/.test(t)) specs.push(bare.replace(/[.\\]/g, '/'))
  }
  // Relative specs resolve against the importing file's directory (`..` segments included); specs that climb out of
  // the repo root resolve to nothing.
  const abs = specs.map(s => (s.startsWith('.') ? posix.normalize(`${dirOf(file)}/${s}`) : s))
  return abs
    .map(s => s.replace(/^\/+|\/+$/g, ''))
    .filter(s => s && s !== '..' && !s.startsWith('../'))
}

/** One repo's walked source index + memoized forward import edges, shared by every `read_call_chain` call. */
interface RepoClosureIndex {
  readonly stamp: string
  readonly weight: number
  readonly truncated: boolean
  readonly manifestsSkipped: number
  readonly text: ReadonlyMap<string, string>
  readonly all: readonly string[]
  readonly modules: ImportGraph
  readonly forward: Map<string, string[]>
}

/**
 * Repo closure indexes keyed by `repoDir` (LRU): an entry is rebuilt when the repo root's inode / mtime stamp changes,
 * and the least recently used entries are evicted once the cached text exceeds one closure walk's byte budget (each
 * entry weighs at least `maxFileBytes`, so the entry count stays bounded too).
 */
const repoIndexCache = new Map<string, RepoClosureIndex>()

/** Alias configs (`tsconfig.json` / `jsconfig.json`, read through the jail) in the walked TS / JS files' ancestor dirs. */
function aliasConfigs(repoDir: string, tsFiles: readonly string[]): RouteIRSourceFile[] {
  return [...ancestorDirs(tsFiles)].sort().flatMap(d =>
    ALIAS_CONFIG_NAMES.flatMap(name => {
      const path = d ? `${d}/${name}` : name
      const r = src.loadJailedSourceLines(repoDir, path)
      return r.ok ? [{ path, content: r.lines.join('\n') }] : []
    }),
  )
}

/** The cached (or freshly walked) closure index of `repoDir`. */
function repoClosureIndex(repoDir: string): RepoClosureIndex {
  const st = statSync(repoDir, { throwIfNoEntry: false })
  const stamp = st ? `${st.ino}:${st.mtimeMs}` : 'missing'
  const cached = repoIndexCache.get(repoDir)
  repoIndexCache.delete(repoDir)
  if (cached?.stamp === stamp) return repoIndexCache.set(repoDir, cached).get(repoDir)!
  const index = buildPolicySourceIndex(repoDir, CLOSURE_BUDGETS)
  const text = new Map(index.files.map(f => [f.rel, f.text] as const))
  const all = [...text.keys()]
  const tsFiles = all.filter(f => TS_LIKE_RE.test(f))
  const ws = readWorkspaceManifests(repoDir, ancestorDirs(tsFiles))
  const modules = buildImportGraph([], aliasConfigs(repoDir, tsFiles), {
    packageManifests: ws.manifests,
    moduleFiles: tsFiles,
  })
  const weight = Math.max(index.bytesRead, CLOSURE_BUDGETS.maxFileBytes)
  const entry: RepoClosureIndex = {
    ...{ stamp, weight, truncated: index.truncated, manifestsSkipped: ws.truncated },
    ...{ text, all, modules, forward: new Map() },
  }
  let total = weight
  for (const [key, e] of [...repoIndexCache].reverse())
    if ((total += e.weight) > CLOSURE_BUDGETS.maxTotalBytes) repoIndexCache.delete(key)
  return repoIndexCache.set(repoDir, entry).get(repoDir)!
}

/**
 * Import-closure fallback graph: forward imports (plus same-directory package siblings) of the anchor file and the
 * files importing it, `depth` levels each way, over the cached bounded server-first `policy-source-walk` index. TS / JS
 * specifiers resolve exactly through the RouteIR `ImportGraph` (`tsconfig` `paths`, workspace packages); every spec
 * also binds by path-suffix (polyglot dotted / namespaced imports).
 */
function closureGraph(repoDir: string, rel: string, depth: number, cuts: Cuts): CodeGraphPort {
  const { text, all, forward, modules, ...index } = repoClosureIndex(repoDir)
  const edges = (f: string): string[] => {
    if (forward.has(f)) return forward.get(f)!
    const specs = importSpecs(f, text.get(f) ?? '')
    const hit = (c: string, s: string): boolean =>
      segEndsWith(stemOf(c), s) || segEndsWith(s, stemOf(c)) || segEndsWith(s, dirOf(c))
    const exact = TS_LIKE_RE.test(f) ? specs.flatMap(s => modules.resolveModule(f, s) ?? []) : []
    const out = [...new Set([...exact, ...all.filter(c => specs.some(s => hit(c, s)))])]
    forward.set(
      f,
      out.filter(c => c !== f),
    )
    return forward.get(f)!
  }
  const picked = new Set([rel])
  const pick = (fs: readonly string[]): void => {
    for (const f of fs)
      if (picked.has(f)) continue
      else if (picked.size < B.maxClosureFiles) picked.add(f)
      else cuts.closureFiles += 1
  }
  pick(all.filter(f => dirOf(f) === dirOf(rel)))
  let frontier = [rel]
  for (let d = 0; d < depth && frontier.length > 0; d += 1) {
    const importers = all.filter(g => frontier.some(f => edges(g).includes(f)))
    frontier = [...new Set([...frontier.flatMap(edges), ...importers])].filter(f => !picked.has(f))
    pick(frontier)
    frontier = frontier.filter(f => picked.has(f))
  }
  if (index.truncated) cuts.closureWalk = 1
  cuts.workspaceManifests = index.manifestsSkipped
  const files = [...picked].flatMap(p => (text.has(p) ? [{ path: p, content: text.get(p)! }] : []))
  return createPolyglotCodeGraph('', { files })
}

/** Positional arguments of the call whose name starts at `col` (top-level commas on one line). */
function callArgs(line: string, col: number, callerParams: ReadonlySet<string>): Arg[] {
  const out: Arg[] = []
  let [depth, cur] = [0, '']
  for (const ch of line.slice(line.indexOf('(', col) + 1)) {
    if (depth === 0 && (ch === ',' || ch === ')')) {
      const full = cur.trim()
      const fromCallerParam = (full.match(IDENT_RE) ?? []).some(i => callerParams.has(i))
      const text = full.slice(0, B.maxArgTextChars)
      const cut = text.length < full.length ? { textTruncated: true as const } : {}
      if (full) out.push({ pos: out.length, text, fromCallerParam, ...cut })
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
/**
 * One hop of callees resolved through the polyglot graph (same-file definitions first). A `this.<field>.m()` call on a
 * typed field / constructor parameter property resolves to `<FieldType>#m` first; the bare name is the fallback.
 * Caller-parameter taint reads the full (multi-line) parameter list of the hop's header.
 */
function polyCallees(graph: CodeGraphPort, read: Read, cuts: Cuts, from: HopNode): HopNode[] {
  const lines = read(from.file) ?? []
  const sig = signatureAt(from.file, lines, from.startLine - 1)?.params ?? ''
  const params = new Set(sig.match(IDENT_RE) ?? [])
  const fields = typedFields(lines)
  const [out, seen] = [[] as HopNode[], new Set<string>([from.name])]
  for (let ln = from.startLine + 1; ln <= from.endLine; ln += 1) {
    for (const m of (lines[ln - 1] ?? '').matchAll(CALL_RE)) {
      const field = /\bthis\.([\w$]+)\s*\.\s*$/.exec((lines[ln - 1] ?? '').slice(0, m.index))?.[1]
      const owner = field === undefined ? undefined : fields.get(field)
      const name = owner ? `${owner}#${m[1]!}` : m[1]!
      if (NOT_CALLS.has(m[1]!) || seen.has(name)) continue
      seen.add(name)
      const typed = owner ? defSpan(graph, read, cuts, name, from.file) : undefined
      const hit = typed ?? defSpan(graph, read, cuts, m[1]!, from.file)
      if (!hit) continue
      if (out.length >= B.maxHopFanout) {
        cuts.calleeFanout += 1
        continue
      }
      const args = callArgs(lines[ln - 1]!, m.index, params)
      const hopName = typed ? name : m[1]!
      out.push({ ...hit.span, name: hopName, hop: from.hop + 1, via: `${from.file}:${ln}`, args })
    }
  }
  return out
}

/** One hop of callers: each call site of `to.name`, widened to its enclosing definition when the graph names one. */
function polyCallers(graph: CodeGraphPort, read: Read, cuts: Cuts, to: HopNode): HopNode[] {
  const out: HopNode[] = []
  const sites = graph.findCallers(to.name, { limit: B.maxCallSitesPerSymbol + 1 })
  cuts.callSites += Math.max(0, sites.length - B.maxCallSitesPerSymbol)
  for (const site of sites.slice(0, B.maxCallSitesPerSymbol)) {
    const lines = read(site.file)
    const inside = site.file === to.file && site.line >= to.startLine && site.line <= to.endLine
    if (!lines || inside) continue
    if (out.length >= B.maxHopFanout) {
      cuts.callerFanout += 1
      continue
    }
    const defs = site.caller ? definitionsOf(graph, cuts, site.caller, site.file) : []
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
function guardSpans(
  graph: CodeGraphPort,
  read: Read,
  cuts: Cuts,
  h: HopNode,
  bound: RouteGuardIRRecord[],
) {
  const chain = graph.traceMiddlewareChain(h.file, h.name).map(s => ({ ...s, label: s.name }))
  const out: Array<{ label: string; span: Span }> = [] // label + resolved body span
  for (const g of [...bound.flatMap(r => r.guardOrigins ?? []), ...chain]) {
    const found = definitionsOf(graph, cuts, lastIdent(g.label), g.file)
    const fn = pickDef(found, read, g.file, false)
    const cls = fn ? undefined : pickDef(found, read, g.file, true)
    const entry = cls && classEntry(graph, cls)
    const def = fn ?? entry ?? cls
    const at = def ? read(def.file) : read(g.file)
    const span = at && (def ? bodySpan(def.file, at, def.line) : bodySpan(g.file, at, g.line))
    const label = cls && entry ? `${cls.symbol}#${entry.symbol}` : g.label
    if (span && !out.some(o => spanKey(o.span) === spanKey(span))) out.push({ ...g, label, span })
  }
  return out
}

/** A guard class's entry: its only non-constructor method (`canActivate`, `has_permission`, ...); else its body. */
function classEntry(graph: CodeGraphPort, cls: CodeSymbolDef): CodeSymbolDef | undefined {
  const methods = (graph.membersOf?.(cls.symbol, cls.file) ?? []).filter(
    m => !CONSTRUCTORS.has(m.symbol),
  )
  return methods.length === 1 ? methods[0] : undefined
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

/** Breadth-first hop expansion from `seed` up to `depth`; nodes past `maxHopNodes` are counted, never expanded. */
function walkHops(seed: HopNode, depth: number, step: Step, cuts: Cuts) {
  const out: HopNode[] = []
  const seen = new Set([spanKey(seed)])
  let frontier = [seed]
  for (let hop = 0; hop < depth && frontier.length > 0; hop += 1) {
    const next = frontier.flatMap(step).filter(n => !seen.has(spanKey(n)) && !!seen.add(spanKey(n)))
    frontier = next.slice(0, Math.max(0, B.maxHopNodes - out.length))
    cuts.hopNodes += next.length - frontier.length
    out.push(...frontier)
  }
  return out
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
  const anchor = line ?? def?.line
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
  const cuts = noCuts()
  let built: CodeGraphPort | undefined
  const graph = (): CodeGraphPort => (built ??= closureGraph(ctx.repoDir, rel, depth, cuts))
  const callName = lastIdent(/[\w$]+\s*\(/.exec(lines[anchor - 1] ?? '')?.[0] ?? 'handler')
  const handler: HopNode = { ...bodySpan(rel, lines, anchor), name: symbol ?? callName, hop: 0 }
  const bound = boundRecords(ctx, handler)
  const down = (n: HopNode) => polyCallees(graph(), read, cuts, n)
  const up = (n: HopNode) => polyCallers(graph(), read, cuts, n)
  const callees = direction === 'callers' ? [] : walkHops(handler, depth, down, cuts)
  const callers = direction === 'callees' ? [] : walkHops(handler, depth, up, cuts)

  const maxBytes = src.resolveToolResultBytes(ctx.toolResultBytes, CALL_PACK_DEFAULT_BYTES)
  const sliceOf = (s: Span, bytes: number) => {
    const endLine = Math.min(s.endLine, s.startLine + B.maxSliceLines - 1)
    const window = { startLine: s.startLine, endLine, maxContentBytes: bytes }
    const r = src.readJailedSourceWindow(ctx.repoDir, s.file, window)
    if (!r.ok) return undefined
    const cut = r.endLine < s.endLine ? { truncated: true } : {}
    return { file: r.relPath, startLine: r.startLine, endLine: r.endLine, text: r.content, ...cut }
  }
  const itemBytes = Math.max(1024, Math.floor(maxBytes / 4))
  const items: PackItem[] = []
  for (const g of guardSpans(graph(), read, cuts, handler, bound)) {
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

  const cutEntries = Object.entries(cuts).filter(([, n]) => n > 0)
  const packTruncated =
    cutEntries.length > 0 ? { packTruncated: Object.fromEntries(cutEntries) } : {}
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
      ...packTruncated,
      ...meta,
      ...trimmed,
    }
  })
  return JSON.stringify(result)
}
