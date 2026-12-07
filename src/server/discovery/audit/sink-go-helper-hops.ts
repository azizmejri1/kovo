/**
 * Go signatures, multi-return taint and bounded helper hops for the polyglot `high_impact` family (defensive
 * white-box QA, `$0` LLM).
 *
 * Idiomatic Go handlers are thin: `func (s *Server) Get(c *gin.Context)` reads `rel, err := parse(c.Param(..))` and
 * delegates to a same-package function, a method on its own receiver (`s.load(rel)`), or an injected struct-field
 * service (`s.Store.Open(rel)`), and THAT body reaches the filesystem / process / SQL sink. This module parses Go
 * declarations structurally (receiver skipped, grouped `a, b string` params, unnamed params kept positional), taints
 * multi-return / range / `&dst` bind targets transitively, and maps tainted call-site arguments onto callee parameter
 * names, classifying each reached body with `scopeHighImpact` at `depth` 1..`GO_HELPER_HOP_BUDGETS.maxDepth`. Every
 * `file#line` is entered once (finite declaration table), so fan-out is bounded by the index itself; a tainted call
 * past the depth ceiling is counted per entrypoint ({@link goHelperHopTruncatedEntries}), never dropped silently.
 * Tables are framework grammar (injected context types, request accessor members), never application nouns.
 */
import { GO_HELPER_HOP_BUDGETS } from '../../core/budgets/run-safety-budgets-sink-scan.ts'
import * as dao from './data-access-obligations.ts'
import { maskGoSource, matchClose } from './policy-go-routes.ts'
import { goRequestRead } from './sink-go-request-reads.ts'
import * as hi from './sink-high-impact-families.ts'

export interface GoParam {
  readonly name: string
  readonly type: string
}
export interface GoFn {
  readonly file: string
  /** 0-based declaration / closing-brace lines. */
  readonly line: number
  readonly end: number
  readonly name: string
  readonly recvVar: string
  readonly recvType: string
  readonly params: readonly GoParam[]
  /** Middleware / handler factory shape: the declaration returns a func or `*Handler*` type. */
  readonly returnsHandler: boolean
}
type GoField = Readonly<Record<'dir' | 'struct' | 'pkg' | 'type', string>>
type GoIndex = Readonly<{
  fns: readonly GoFn[]
  fields: Map<string, GoField[]>
  masked: Map<string, string[]>
}>
type Emit = Parameters<typeof hi.scopeHighImpact>[4]
type Files = ReadonlyMap<string, string>

/** Framework-injected request / response / context parameter types: carriers, never caller values themselves. */
const INJECTED_TYPES = new Set('Context Ctx ResponseWriter Request ReqContext'.split(' '))
/** Request accessor members read off an injected carrier (net/http, Gin, Echo, Macaron, Chi, mux, Fiber). */
const READ_MEMBERS = new Set(
  `Param Params ParamsInt ParamsInt64 Query QueryParam QueryParams QueryInt QueryInt64 DefaultQuery GetQuery PostForm
  DefaultPostForm FormValue PostFormValue FormFile MultipartForm PathValue URL Body Form Req Request Bind BindJSON
  ShouldBind ShouldBindJSON ShouldBindQuery`.split(/\s+/),
)

const dirOf = (f: string): string => f.slice(0, f.lastIndexOf('/') + 1)
const leafType = (t: string): string => /([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$/.exec(t)?.[1] ?? ''
const pkgOfType = (t: string): string => /([A-Za-z_]\w*)\.[A-Za-z_]\w*\s*$/.exec(t)?.[1] ?? ''
const dirName = (f: string): string => f.split('/').slice(-2, -1)[0] ?? ''

/** Top-level comma split of a masked parameter / argument list (nested brackets kept whole). */
function splitTop(list: string): string[] {
  const parts: string[] = []
  let depth = 0,
    from = 0
  for (let i = 0; i <= list.length; i += 1) {
    const ch = list[i]
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    else if ((ch === ',' && depth === 0) || ch === undefined) {
      if (list.slice(from, i).trim()) parts.push(list.slice(from, i).trim())
      from = i + 1
    }
  }
  return parts
}

/** Ordered params of one masked parameter list: grouped names share the next type; unnamed params keep slots. */
export function goParams(list: string): GoParam[] {
  const parts = splitTop(list)
  const typed = parts.map(p => /^([A-Za-z_]\w*)\s+(\S[\s\S]*)$/.exec(p))
  if (!typed.some(Boolean)) return parts.map(type => ({ name: '', type }))
  return parts.map((p, i) => {
    const t = typed[i] ?? typed.slice(i).find(Boolean)
    return { name: typed[i]?.[1] ?? p, type: t?.[2] ?? '' }
  })
}

const injected = (p: GoParam): boolean => INJECTED_TYPES.has(leafType(p.type))
/** Params of the declaration opening masked `text` (receiver and type parameters skipped). */
function declParams(text: string): GoParam[] {
  const m = /^\s*func\s*(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*(?:\[[^\]]*\])?\s*\(/.exec(text)
  return m ? goParams(text.slice(m[0].length, matchClose(text, m[0].length - 1))) : []
}
const named = (ps: readonly GoParam[]): Set<string> =>
  new Set(ps.filter(p => p.name && p.name !== '_' && !injected(p)).map(p => p.name))
/** Caller-bound parameter names of a Go declaration (receiver skipped, injected carriers and `_` excluded). */
export const goSignatureParams = (body: readonly string[]): Set<string> =>
  named(declParams(maskGoSource(body.join('\n'))))

/**
 * Go handler taint: `caller` = caller-bound `params` plus every local transitively derived from them or from a request
 * read; `requested` = the locals derived from request reads alone (the outbound-URL binding set).
 */
export function goEntryTaint(
  body: readonly string[],
  params: ReadonlySet<string>,
  poly: (t: string) => boolean,
): { readonly caller: Set<string>; readonly requested: Set<string> } {
  const masked = maskGoSource(body.join('\n'))
  const decl = declParams(masked)
  const reads = readsOf(new Set(decl.filter(injected).map(p => p.name)), poly)
  const lines = masked.split('\n')
  return {
    caller: goTaintedLocals(lines, params, reads),
    requested: goTaintedLocals(lines, new Set(), reads),
  }
}

/** A Go request read: the polyglot table, the shared Go reader grammar, or a read member of an injected carrier. */
function readsOf(
  carriers: ReadonlySet<string>,
  poly: (t: string) => boolean,
): (t: string) => boolean {
  return t =>
    poly(t) ||
    goRequestRead(t) ||
    [...t.matchAll(/(?<![\w.])([A-Za-z_]\w*)\.([A-Za-z_]\w*)/g)].some(
      m => carriers.has(m[1]!) && READ_MEMBERS.has(m[2]!),
    )
}

const ASSIGN =
  /^\s*(?:var\s+|if\s+)?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)(?:\s+[\w.*[\]]+)?\s*:?=(?!=)([\s\S]*)$/
const RANGE = /^\s*for\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*:?=\s*range\s+([\s\S]*)$/
/**
 * Transitive caller taint over masked scope lines: `v, err := f(tainted)`, `for _, v := range tainted`, and `&dst`
 * bind targets of a request-reading call (`c.ShouldBindJSON(&req)`). One forward pass in source order.
 */
function goTaintedLocals(
  lines: readonly string[],
  seed: ReadonlySet<string>,
  reads: (t: string) => boolean,
): Set<string> {
  const out = new Set(seed)
  for (const l of lines) {
    const flows = (t: string): boolean => reads(t) || dao.identifiersIn(t).some(id => out.has(id))
    const bind = RANGE.exec(l) ?? ASSIGN.exec(l)
    if (bind && flows(bind[2]!))
      for (const n of bind[1]!.split(',')) if (n.trim() !== '_') out.add(n.trim())
    if (reads(l)) for (const m of l.matchAll(/&\s*([A-Za-z_]\w*)\b(?!\s*[{.])/g)) out.add(m[1]!)
  }
  return out
}

const indexCache = new WeakMap<Files, GoIndex>()
/** Entrypoints (`file#line`) whose hop walk hit `GO_HELPER_HOP_BUDGETS.maxDepth` with a tainted call left over. */
const depthTruncated = new WeakMap<Files, Set<string>>()
/** Structured truncation telemetry: entrypoints over `files` whose Go helper-hop walk was clipped by the depth ceiling. */
export const goHelperHopTruncatedEntries = (files: Files): number =>
  depthTruncated.get(files)?.size ?? 0
/** Go declarations (receiver, params, body range, factory shape) and struct fields of every indexed `.go` file. */
export function goIndexOf(files: Files): GoIndex {
  const hit = indexCache.get(files)
  if (hit) return hit
  const out: GoIndex = { fns: [], fields: new Map(), masked: new Map() }
  const fns = out.fns as GoFn[]
  for (const [file, text] of files) {
    if (!file.endsWith('.go')) continue
    const m = maskGoSource(text)
    out.masked.set(file, m.split('\n'))
    const lineOf = dao.lineIndexer(m)
    for (const d of m.matchAll(
      /^func\s*(?:\(([^)]*)\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(/gm,
    )) {
      const close = matchClose(m, d.index + d[0].length - 1)
      let open = close + 1
      for (let depth = 0; open < m.length; open += 1) {
        if (m[open] === '(' || m[open] === '[') depth += 1
        else if (m[open] === ')' || m[open] === ']') depth -= 1
        else if (m[open] === '{' && depth === 0 && !/^\{\s*\}/.test(m.slice(open, open + 8))) break
      }
      const recv = (d[1] ?? '').trim().split(/\s+/)
      fns.push({
        file,
        line: lineOf(d.index) - 1,
        end: lineOf(matchClose(m, open)) - 1,
        name: d[2]!,
        recvVar: recv.length > 1 ? recv[0]! : '',
        recvType: leafType(recv[recv.length - 1]!.replace(/^\*/, '')),
        params: goParams(m.slice(d.index + d[0].length, close)),
        returnsHandler: /\bfunc\b|Handler/.test(m.slice(close + 1, open)),
      })
    }
    for (const s of m.matchAll(/\btype\s+([A-Za-z_]\w*)\s+struct\s*\{/g)) {
      const open = s.index + s[0].length - 1
      for (const l of m.slice(open + 1, matchClose(m, open)).split('\n')) {
        const f =
          /^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+(\*?[\w.]+)\s*(?:`[^`]*`)?\s*$/.exec(l)
        const t = f?.[2] ?? ''
        const type = { dir: dirOf(file), struct: s[1]!, pkg: pkgOfType(t), type: leafType(t) }
        for (const n of f ? f[1]!.split(',') : [])
          out.fields.set(n.trim(), [...(out.fields.get(n.trim()) ?? []), type])
      }
    }
  }
  indexCache.set(files, out)
  return out
}

/** Methods `method` on the declared type of struct field `field` (of `struct` in `dir` when given); unique or none. */
export function goFieldMethod(
  files: Files,
  field: string,
  method: string,
  owner?: { readonly dir: string; readonly struct: string },
): GoFn | undefined {
  const ix = goIndexOf(files)
  const types = (ix.fields.get(field) ?? []).filter(
    f => !owner || (f.dir === owner.dir && f.struct === owner.struct),
  )
  const declares = (fn: GoFn, t: GoField): boolean =>
    fn.recvType === t.type && (t.pkg ? dirName(fn.file) === t.pkg : dirOf(fn.file) === t.dir)
  const hits = ix.fns.filter(fn => fn.name === method && types.some(t => declares(fn, t)))
  return hits.length === 1 ? hits[0] : undefined
}

/** Callee of a call chain from `scope`: same-file / same-package func, own-receiver method, struct-field method. */
function resolveCall(files: Files, scope: GoFn, chain: string): GoFn | undefined {
  const ix = goIndexOf(files)
  const parts = chain.split('.')
  const pkg = ix.fns.filter(f => dirOf(f.file) === dirOf(scope.file))
  const one = (xs: readonly GoFn[]): GoFn | undefined => (xs.length === 1 ? xs[0] : undefined)
  if (parts.length === 1) {
    const free = pkg.filter(f => f.name === parts[0] && !f.recvType)
    return one(free.filter(f => f.file === scope.file)) ?? one(free)
  }
  if (!scope.recvVar || parts[0] !== scope.recvVar) return undefined
  if (parts.length === 2)
    return one(pkg.filter(f => f.name === parts[1] && f.recvType === scope.recvType))
  const owner = { dir: dirOf(scope.file), struct: scope.recvType }
  return goFieldMethod(files, parts[1]!, parts[2]!, owner)
}

/** A path-containment check over `id` on an earlier scope line (`strings.HasPrefix` / `filepath.Rel` / `IsLocal`). */
const CONTAINED =
  /\b(?:strings\.HasPrefix|filepath\.(?:Rel|IsLocal))\s*\(|\bstrings\.Contains\s*\([^)]*"\.\."/
const containedBefore = (lines: readonly string[], k: number, id: string): boolean =>
  lines.slice(0, k).some(l => CONTAINED.test(l) && dao.identifiersIn(l).includes(id))

/**
 * Route-bound Go helper hops: from the handler declared at 0-based `entry.line` (body through `entry.end` when the
 * index has no declaration there), follow calls whose arguments carry `caller` taint or a request read into callees
 * and classify each reached body with `scopeHighImpact` at its hop depth.
 */
export function goHelperHops(
  entry: Pick<GoFn, 'file' | 'line' | 'end' | 'name'>,
  files: Files,
  caller: ReadonlySet<string>,
  poly: (t: string) => boolean,
  emit: Emit,
): void {
  const ix = goIndexOf(files)
  const bare = { ...entry, recvVar: '', recvType: '', params: [], returnsHandler: false }
  const root = ix.fns.find(f => f.file === entry.file && f.line === entry.line) ?? bare
  const visited = new Set([`${root.file}#${root.line}`])
  const bodyOf = (f: GoFn): readonly string[] =>
    (ix.masked.get(f.file) ?? []).slice(f.line, f.end + 1)
  const rawOf = (f: GoFn): readonly string[] =>
    (files.get(f.file) ?? '').split('\n').slice(f.line, f.end + 1)
  const walk = (scope: GoFn, tainted: ReadonlySet<string>, depth: number, guards: string): void => {
    const [body, raw] = [bodyOf(scope), rawOf(scope)]
    const reads = readsOf(new Set(scope.params.filter(injected).map(p => p.name)), poly)
    const taint = goTaintedLocals(body, tainted, reads)
    if (depth > 0) {
      const range = { from: scope.line + 1, to: scope.end + 1 }
      const lines = (files.get(scope.file) ?? '').split('\n')
      const at = { file: scope.file, depth, name: `${entry.name} -> ${scope.name}` }
      hi.scopeHighImpact(at, lines, range, { caller: taint, guardText: guards }, emit)
    }
    const text = body.join('\n')
    for (const m of text.matchAll(/(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*){0,2})\s*\(/g)) {
      const callee = m[1] === 'func' ? undefined : resolveCall(files, scope, m[1]!)
      if (!callee || visited.has(`${callee.file}#${callee.line}`)) continue
      const k = dao.lineAt(text, m.index) - 1
      const args = splitTop(dao.balancedSlice(text, m.index + m[0].length - 1))
      const flows = (a: string): boolean =>
        reads(a) || dao.identifiersIn(a).some(id => taint.has(id) && !containedBefore(raw, k, id))
      const next = new Set(
        callee.params
          .filter((p, i) => p.name && p.name !== '_' && flows(args[i] ?? ''))
          .map(p => p.name),
      )
      if (!next.size) continue
      if (depth >= GO_HELPER_HOP_BUDGETS.maxDepth) {
        const clipped = depthTruncated.get(files) ?? new Set<string>()
        depthTruncated.set(files, clipped.add(`${root.file}#${root.line}`))
        return
      }
      visited.add(`${callee.file}#${callee.line}`)
      walk(callee, next, depth + 1, `${guards}\n${rawOf(callee).join('\n')}`)
    }
  }
  walk(root, caller, 0, rawOf(root).join('\n'))
}
