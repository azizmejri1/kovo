/**
 * Entry-record synthesis for the `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM): IR records the compiler
 * walks beyond the route IR as extracted.
 *   - GraphQL SDL root fields with no IR record bind to a same-named resolver member (`sdlRecords`).
 *   - Python / Go route-table records whose handler lives apart from the declaration (Django `path(.., views.fn)`,
 *     `Api.as_view()`, DRF `router.register(.., ViewSet)`, Go `r.Get(path, mw.., hs.Handler)`) resolve LEXICALLY to the
 *     handler body: the view function, each HTTP-verb / viewset-action method of a class-based view (one record per
 *     verb, so a CBV `get` is no mutation and its `post` is), or the Go function / method the registration names
 *     (leading / trailing middleware skipped, `s.Field.Method` struct-field method expressions resolved by type).
 * Resolution is total and conservative: an ambiguous or missing symbol leaves the record unchanged (unresolved).
 * Every table below is framework grammar (HTTP verbs, DRF action / generic-view names), never an application noun.
 */
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as dao from './data-access-obligations.ts'
import * as cg from './sink-callgraph-binder.ts'
import { dottedModuleSegment } from './dotted-module-path.ts'
import { goFieldMethod, goIndexOf } from './sink-go-helper-hops.ts'
import { handlerBody } from './sink-polyglot-families.ts'

/** SDL root fields with no IR record bind to a same-named resolver member (AST, see {@link cg.resolverMemberLine}). */
export function sdlRecords(
  ops: readonly dao.GraphqlSdlOperation[],
  records: readonly RouteGuardIRRecord[],
  g: cg.SinkCallGraph,
): RouteGuardIRRecord[] {
  const out: RouteGuardIRRecord[] = []
  const seen = new Set(records.filter(r => r.protocol === 'graphql').map(r => r.pathTemplate))
  for (const op of ops) {
    const pathTemplate = `#gql:${op.field}`
    const method = op.type.toUpperCase()
    for (const rel of seen.has(pathTemplate) ? [] : g.files.keys()) {
      const sf = cg.isTsLike(rel) ? g.sourceFile(rel) : undefined
      const line = sf && cg.resolverMemberLine(sf, op.field, op.type)
      if (!line) continue
      const opKey = `graphql:${method} ${pathTemplate}`
      const extra = {
        mountChain: [],
        guardChain: [],
        paramSlots: [],
        provenance: 'inferred' as const,
      }
      out.push({
        opKey,
        protocol: 'graphql',
        framework: 'graphql',
        method,
        pathTemplate,
        sourceFile: rel,
        line,
        ...extra,
        confidence: 0.4,
      })
      seen.add(pathTemplate)
      break
    }
  }
  return out
}

/** Django class-based-view verb methods, DRF viewset actions and save hooks -> [HTTP verb, detail-route only?]. */
const CBV_METHODS: ReadonlyMap<string, readonly [string, boolean | undefined]> = new Map([
  ['get', ['GET', undefined]],
  ['post', ['POST', undefined]],
  ['put', ['PUT', undefined]],
  ['patch', ['PATCH', undefined]],
  ['delete', ['DELETE', undefined]],
  ['list', ['GET', false]],
  ['create', ['POST', false]],
  ['retrieve', ['GET', true]],
  ['update', ['PUT', true]],
  ['partial_update', ['PATCH', true]],
  ['destroy', ['DELETE', true]],
  ['perform_create', ['POST', false]],
  ['perform_update', ['PUT', true]],
  ['perform_destroy', ['DELETE', true]],
])
/** DRF generic-view / viewset base-name fragments -> [verbs implemented without an own method, detail route only?]. */
const GENERIC_VERBS: ReadonlyArray<readonly [string, readonly string[], boolean | undefined]> = [
  ['ModelViewSet', ['GET', 'POST'], false],
  ['ModelViewSet', ['GET', 'PUT', 'PATCH', 'DELETE'], true],
  ['Create', ['POST'], undefined],
  ['Update', ['PUT', 'PATCH'], undefined],
  ['Destroy', ['DELETE'], undefined],
  ['List', ['GET'], undefined],
  ['Retrieve', ['GET'], undefined],
]
const VERBS = 'GET POST PUT PATCH DELETE'.split(' ')

interface Sym {
  readonly file: string
  readonly line: number
  readonly kind: 'def' | 'class' | 'func'
}
type SymIndex = ReadonlyMap<string, readonly Sym[]>
const symCache = new WeakMap<ReadonlyMap<string, string>, SymIndex>()

/** Top-level Python `def` / `class` and Go `func` / method declarations by name (one pass, cached per index). */
function symbolsOf(files: ReadonlyMap<string, string>): SymIndex {
  const hit = symCache.get(files)
  if (hit) return hit
  const out = new Map<string, Sym[]>()
  const add = (name: string, s: Sym): void => void out.set(name, [...(out.get(name) ?? []), s])
  for (const [file, text] of files) {
    const py = file.endsWith('.py')
    if (!py && !file.endsWith('.go')) continue
    text.split('\n').forEach((l, k) => {
      const m = py
        ? /^(?:async\s+)?(def|class)\s+([A-Za-z_]\w*)/.exec(l)
        : /^func\s+(?:\([^)]*\)\s*)?()([A-Za-z_]\w*)\s*\(/.exec(l)
      if (m) add(m[2]!, { file, line: k + 1, kind: py ? (m[1] as 'def' | 'class') : 'func' })
    })
  }
  symCache.set(files, out)
  return out
}

/** Top-level comma-separated arguments of a call's inner text (brackets and quotes respected). */
function topArgs(inner: string): string[] {
  const out: string[] = []
  let depth = 0,
    quote = '',
    start = 0
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i]!
    if (quote) {
      if (ch === '\\') i += 1
      else if (ch === quote) quote = ''
    } else if (ch === '"' || ch === "'" || ch === '`') quote = ch
    else if ('([{'.includes(ch)) depth += 1
    else if (')]}'.includes(ch)) depth -= 1
    else if (ch === ',' && depth === 0) {
      out.push(inner.slice(start, i).trim())
      start = i + 1
    }
  }
  const last = inner.slice(start).trim()
  return last ? [...out, last] : out
}

/** Argument texts of the call `open` locates on the declaration line (multi-line calls included). */
function declArgs(text: string, line: number, open: (l: string) => number): string[] {
  const lines = text.split('\n')
  const at = open(lines[line - 1] ?? '')
  if (at < 0) return []
  const offset = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0)
  return topArgs(dao.balancedSlice(text, offset + at))
}
/** Strip wrapper calls down to the handler reference (`login_required(v.f)` -> `v.f`, `Wrap(hs.F)` -> `hs.F`). */
function handlerRef(expr: string, go: boolean): string | undefined {
  let e = expr.trim()
  // Each unwrap peels one call strictly shorter (an argument is a proper substring), so the walk terminates naturally.
  while (e.length > 0) {
    if (/^[A-Za-z_][\w.]*$/.test(e)) return e
    const call = /^([A-Za-z_][\w.]*)\s*\(/.exec(e)
    if (!call || !e.endsWith(')')) return undefined
    if (call[1]!.endsWith('.as_view')) return call[1]!.slice(0, -'.as_view'.length)
    const args = topArgs(e.slice(call[0].length, -1))
    // net/http wrappers take the handler last (`auth(admin(h))`), Python decorators-as-calls take it first.
    const next = (go ? args[args.length - 1] : args[0])?.trim()
    if (!next || next.length >= e.length) return undefined
    e = next
  }
  return undefined
}

/**
 * The handler among a Go registration's non-path arguments: middleware may lead (Gin / Macaron) or trail (Echo), so
 * the LAST reference that resolves to a non-factory declaration wins (`mw.Auth(next) echo.HandlerFunc` is skipped);
 * bare references outrank ones unwrapped from a call (`middleware.KeyAuth(validator)`). A dotted struct-field
 * method expression (`s.Field.Method`) binds through the field's declared type first.
 */
function goHandlerOf(
  args: readonly string[],
  from: string,
  files: ReadonlyMap<string, string>,
): { readonly file: string; readonly line: number } | undefined {
  const ix = goIndexOf(files)
  const resolve = (ref: string): { readonly file: string; readonly line: number } | undefined => {
    const parts = ref.split('.')
    const viaField =
      parts.length >= 3 ? goFieldMethod(files, parts.at(-2)!, parts.at(-1)!) : undefined
    if (viaField) return { file: viaField.file, line: viaField.line + 1 }
    return resolveSym(symbolsOf(files), ref, from, ['func'])
  }
  const factory = (s: { readonly file: string; readonly line: number }): boolean =>
    ix.fns.some(f => f.file === s.file && f.line === s.line - 1 && f.returnsHandler)
  const picks = args.map(a => {
    const ref = handlerRef(a, true)
    const sym = ref ? resolve(ref) : undefined
    return sym && !factory(sym) ? { sym, bare: /^[A-Za-z_][\w.]*$/.test(a.trim()) } : undefined
  })
  const live = picks.filter(p => p !== undefined)
  return (live.filter(p => p.bare).at(-1) ?? live.at(-1))?.sym
}

/** Unique symbol for `ref`: same directory first, then a module hint matching the file / directory stem. */
function resolveSym(
  syms: SymIndex,
  ref: string,
  from: string,
  want: Sym['kind'][],
): Sym | undefined {
  const parts = ref.split('.')
  const name = parts[parts.length - 1]!
  const cands = (syms.get(name) ?? []).filter(s => want.includes(s.kind))
  const dirOf = (f: string): string => f.slice(0, f.lastIndexOf('/') + 1)
  const hint = parts.length > 1 ? parts[parts.length - 2]! : ''
  const stem = (f: string): string[] => f.replace(/\.\w+$/, '').split('/')
  const tiers = [
    (s: Sym) => dirOf(s.file) === dirOf(from) && (!hint || stem(s.file).includes(hint)),
    (s: Sym) => Boolean(hint) && stem(s.file).includes(hint),
    (s: Sym) => dirOf(s.file) === dirOf(from),
    () => true,
  ]
  for (const tier of tiers) {
    const hits = cands.filter(tier)
    if (hits.length === 1) return hits[0]
    if (hits.length > 1) return undefined
  }
  return undefined
}

const derive = (
  rec: RouteGuardIRRecord,
  method: string,
  file: string,
  line: number,
): RouteGuardIRRecord => ({
  ...rec,
  method,
  opKey: method === rec.method ? rec.opKey : `${rec.protocol}:${method} ${rec.pathTemplate}`,
  handler: { file, line },
})

/**
 * True when the method at `methodIdx` only delegates upward: its body (comments, docstrings and blank lines aside) is a
 * single `[return] super(..).<name>(..)` call or `pass`. Structural, framework-neutral.
 */
export function isSuperDelegation(lines: readonly string[], methodIdx: number): boolean {
  const body = handlerBody(lines, methodIdx)
  let k = 0
  // Signature (possibly multi-line) ends at the first line closing with `:` (trailing comment aside).
  while (k < body.length && !/:\s*(?:#.*)?$/.test(body[k]!)) k += 1
  const stmts: string[] = []
  let doc = ''
  for (const raw of body.slice(k + 1)) {
    const l = raw.trim()
    if (doc) {
      if (l.includes(doc)) doc = ''
      continue
    }
    const open = /^[rubRUB]*("""|\'\'\')/.exec(l)
    if (open && stmts.length === 0) {
      if (l.indexOf(open[1]!, open[0].length) < 0) doc = open[1]!
      continue
    }
    if (l && !l.startsWith('#')) stmts.push(l)
  }
  const code = stmts.join(' ')
  return code === 'pass' || /^(?:return\s+)?super\s*\([^()]*\)\s*\.\s*\w+\s*\(.*\)$/s.test(code)
}

/**
 * Class-based view -> one record per verb method / viewset action, plus generic-base verbs at the class line. A class
 * implementing no verb itself inherits its nearest ancestor's (the whole lexical chain, cycle-safe: each class is
 * visited once); a view with no verb evidence anywhere on the chain is a read (`GET`), never a guessed mutation.
 */
function classRecords(
  rec: RouteGuardIRRecord,
  cls: Sym,
  files: ReadonlyMap<string, string>,
  visited = new Set<string>(),
): RouteGuardIRRecord[] {
  visited.add(`${cls.file}:${cls.line}`)
  const lines = (files.get(cls.file) ?? '').split('\n')
  const body = handlerBody(lines, cls.line - 1)
  const detail = /\/:pk$/.test(rec.pathTemplate)
  // First concrete method per verb; a `return super().post(..)` wrapper (decorator / schema shim) yields to the
  // concrete `create` / `perform_create` it delegates to and is kept only when the verb has no concrete method.
  const own = new Map<string, number>()
  const wrappers = new Map<string, number>()
  body.forEach((l, k) => {
    const m = /^\s+(?:async\s+)?def\s+(\w+)\s*\(/.exec(l)
    const meta = m ? CBV_METHODS.get(m[1]!) : undefined
    if (!meta || (meta[1] !== undefined && meta[1] !== detail) || own.has(meta[0])) return
    const slot = isSuperDelegation(lines, cls.line - 1 + k) ? wrappers : own
    if (!slot.has(meta[0])) slot.set(meta[0], cls.line + k)
  })
  for (const [verb, line] of wrappers) if (!own.has(verb)) own.set(verb, line)
  const bases = /\(([^)]*)\)/.exec(body[0] ?? '')?.[1] ?? ''
  const inherited = GENERIC_VERBS.filter(
    ([frag, , d]) => bases.includes(frag) && (d === undefined || d === detail),
  ).flatMap(([, v]) => v)
  // Own-method records first: hypotheses dedupe per (sink, declaration), so a method's sink binds to its own verb.
  const out = [...own].map(([verb, line]) => derive(rec, verb, cls.file, line))
  for (const verb of new Set(inherited))
    if (!own.has(verb)) out.push(derive(rec, verb, cls.file, cls.line))
  if (out.length) return out
  const parent = bases.split(',').pop()?.trim()
  const up = parent ? resolveSym(symbolsOf(files), parent, cls.file, ['class']) : undefined
  return up && !visited.has(`${up.file}:${up.line}`)
    ? classRecords(rec, up, files, visited)
    : [derive(rec, 'GET', cls.file, cls.line)]
}

/** Function view -> one record per verb its method decorator allows (`@api_view([..])`, `@require_POST`), else ALL. */
function functionRecords(
  rec: RouteGuardIRRecord,
  fn: Sym,
  files: ReadonlyMap<string, string>,
): RouteGuardIRRecord[] {
  const lines = (files.get(fn.file) ?? '').split('\n')
  let k = fn.line - 2
  const decos: string[] = []
  while (k >= 0 && /^\s*@/.test(lines[k]!)) decos.push(lines[k--]!)
  const verbs = new Set<string>()
  for (const d of decos.filter(x => /api_view|require_/.test(x)))
    for (const v of VERBS) if (d.toUpperCase().includes(v)) verbs.add(v)
  // Undecorated: the verbs the body dispatches on (`request.method == 'POST'`, `request.POST` reads), else a read.
  const body = verbs.size ? [] : handlerBody(lines, fn.line - 1)
  for (const l of body.filter(x => x.includes('request.method')))
    for (const v of VERBS) if (l.includes(`'${v}'`) || l.includes(`"${v}"`)) verbs.add(v)
  if (body.some(l => /request\.(?:POST|FILES)\b/.test(l))) verbs.add('POST')
  const at = (v: string): RouteGuardIRRecord => derive(rec, v, fn.file, fn.line)
  return verbs.size ? [...verbs].map(at) : [at('GET')]
}

/** First call opener of a Django URL entry / DRF `register` / Go registration line (the call holding the path). */
const pyOpen = (l: string): number => {
  const m = /\b(?:re_path|path|url|\w+\.register)\s*\(/.exec(l)
  return m ? m.index + m[0].length - 1 : -1
}
const goOpen = (l: string): number => {
  const q = l.search(/["`]/)
  return q < 0 ? -1 : l.lastIndexOf('(', q)
}

/**
 * Python / Go route-table record -> the record(s) bound to its handler body. Records that already carry a handler,
 * other languages, inline Go closures (the declaration line opens the body) and unresolvable references pass through;
 * a dotted module pseudo-path (`/pkg.mod.fn`) yields no record.
 */
export function expandPolyglotRecord(
  rec: RouteGuardIRRecord,
  files: ReadonlyMap<string, string>,
): RouteGuardIRRecord[] {
  const go = rec.sourceFile.endsWith('.go')
  if (rec.handler || (!go && !rec.sourceFile.endsWith('.py'))) return [rec]
  // `@mock.patch('pkg.mod.fn')` lexed as a route verb: import grammar, never a mounted path (no entrypoint).
  if (dottedModuleSegment(rec.pathTemplate)) return []
  const text = files.get(rec.sourceFile) ?? ''
  const args = declArgs(text, rec.line, go ? goOpen : pyOpen)
  if (go) {
    const fn = goHandlerOf(args.slice(1), rec.sourceFile, files)
    return fn ? [derive(rec, rec.method, fn.file, fn.line)] : [rec]
  }
  if (rec.framework !== 'django') return [rec]
  const ref = handlerRef(args[1] ?? '', false)
  const sym = ref ? resolveSym(symbolsOf(files), ref, rec.sourceFile, ['def', 'class']) : undefined
  if (!sym) return [rec]
  return sym.kind === 'class' ? classRecords(rec, sym, files) : functionRecords(rec, sym, files)
}
