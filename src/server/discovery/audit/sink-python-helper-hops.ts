/**
 * Cross-file Python helper hops for the polyglot outbound-SSRF family (defensive white-box QA, `$0` LLM).
 *
 * A Django / DRF view often never calls the HTTP client itself: `post()` hands caller data to an imported helper
 * (`from .uploader import fetch(..)`, `from . import uploader` + `uploader.fetch(..)`, `import pkg.mod as m`), a
 * same-module function, or a `self.` method, and THAT helper (or the helper's helper) reaches `requests.get(url)` /
 * `urlopen(url)`. This pass follows only call arguments carrying caller data (request reads, request-bound locals,
 * or the `request` object itself) into the callee's matching parameters, so the hypothesis binds on the real
 * `urls.py` route of the view, while every body on the call chain is checked for a host allowlist / private-address
 * guard (a guarded chain stays silent). Resolution is import grammar only (module path -> file); never an app noun.
 * Chains of any depth resolve: each `file#function` is entered at most once (a `visited` set over the finite indexed
 * helper table), so the walk terminates on cycles without an arbitrary hop cap.
 */
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as dao from './data-access-obligations.ts'
import * as pf from './sink-polyglot-families.ts'

interface Fn {
  readonly file: string
  /** 0-based line of the `def`. */
  readonly line: number
  readonly name: string
}
type Binding =
  | { readonly kind: 'fn'; readonly fn: Fn }
  | { readonly kind: 'mod'; readonly file: string }

const lines = (files: ReadonlyMap<string, string>, f: string): string[] =>
  (files.get(f) ?? '').split('\n')
const dirOf = (f: string): string => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '')

/** The `def name(` of `file` (top level only unless `nested`, i.e. a `self.` method). */
function findDef(
  files: ReadonlyMap<string, string>,
  file: string,
  name: string,
  nested: boolean,
): Fn | undefined {
  const ls = lines(files, file)
  const at = ls.findIndex(l => {
    const m = /^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/.exec(l)
    return !!m && m[2] === name && (nested || m[1] === '')
  })
  return at < 0 ? undefined : { file, line: at, name }
}

/** Module path -> indexed file(s): relative imports resolve from the importer's package, absolute ones by suffix. */
function moduleFiles(files: ReadonlyMap<string, string>, importer: string, mod: string): string[] {
  const dots = /^\.*/.exec(mod)![0].length
  const rest = mod.slice(dots).split('.').filter(Boolean).join('/')
  if (dots > 0) {
    let base = dirOf(importer)
    for (let i = 1; i < dots; i += 1) base = dirOf(base)
    const stem = [base, rest].filter(Boolean).join('/')
    return (rest ? [`${stem}.py`, `${stem}/__init__.py`] : [`${stem}/__init__.py`]).filter(f =>
      files.has(f),
    )
  }
  if (!rest) return []
  const wants = [`${rest}.py`, `${rest}/__init__.py`]
  return [...files.keys()].filter(f => wants.some(w => f === w || f.endsWith(`/${w}`)))
}

/** Local names an importer binds to helper functions / modules (`from m import a as b`, `import a.b as c`). */
function importBindings(files: ReadonlyMap<string, string>, file: string): Map<string, Binding> {
  const out = new Map<string, Binding>()
  // A parenthesized multi-line `from m import (\n a,\n b,\n)` is one import statement.
  const text = (files.get(file) ?? '').replace(
    /^(\s*from\s+\S+\s+import\s*)\(([^)]*)\)/gm,
    (_m, head: string, inner: string) => `${head}${inner.replace(/\s*\n\s*/g, ' ')}`,
  )
  for (const l of text.split('\n')) {
    const from = /^\s*from\s+(\S+)\s+import\s+(.+)$/.exec(l)
    if (from) {
      const mods = moduleFiles(files, file, from[1]!)
      for (const part of from[2]!.split(',')) {
        const [name, alias] = part.trim().split(/\s+as\s+/)
        if (!name || !/^[A-Za-z_]\w*$/.test(name)) continue
        const local = (alias ?? name).trim()
        const fn = mods.map(m => findDef(files, m, name, false)).find(Boolean)
        const sub = fn ? [] : moduleFiles(files, file, `${from[1]!.replace(/\.?$/, '.')}${name}`)
        if (fn) out.set(local, { kind: 'fn', fn })
        else if (sub[0]) out.set(local, { kind: 'mod', file: sub[0] })
      }
      continue
    }
    const imp = /^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?\s*$/.exec(l)
    const mod = imp ? moduleFiles(files, file, imp[1]!)[0] : undefined
    if (imp && mod) out.set(imp[2] ?? imp[1]!, { kind: 'mod', file: mod })
  }
  return out
}

/** Top-level comma split of a call's argument text (nested brackets / strings kept whole). */
function splitArgs(inner: string): string[] {
  const out: string[] = []
  let depth = 0
  let quote = ''
  let cur = ''
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i]!
    if (quote) {
      if (ch === '\\') cur += inner[(i += 1)] ?? ''
      else if (ch === quote) quote = ''
    } else if (ch === '"' || ch === "'") quote = ch
    else if ('([{'.includes(ch)) depth += 1
    else if (')]}'.includes(ch)) depth -= 1
    else if (ch === ',' && depth === 0) {
      out.push(cur.trim())
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}

/** Parameter names of a `def` (annotations, defaults, `*` / `**` and `self` / `cls` dropped), in order. */
function defParams(body: readonly string[]): string[] {
  const text = body.join('\n')
  const sig = dao.balancedSlice(text, text.indexOf('('))
  return splitArgs(sig)
    .map(p =>
      p
        .replace(/^\*{1,2}/, '')
        .split(/[:=]/)[0]!
        .trim(),
    )
    .filter(p => /^[A-Za-z_]\w*$/.test(p) && p !== 'self' && p !== 'cls')
}

interface Scope {
  readonly fn: Fn
  readonly tainted: ReadonlySet<string>
  /** Cross-function hops from the view (a `self.` method is the view's own class: no hop). */
  readonly depth: number
  /** The view body itself: its direct fetches are the single-hop pass's (`polyglotEntry`). */
  readonly root: boolean
}

const CALL = /(?<![\w.])([A-Za-z_]\w*)(?:\.([A-Za-z_]\w*))?\s*\(/g
const fnKey = (f: Fn): string => `${f.file}#${f.name}`

/**
 * Caller-bound outbound fetches reached from a Python view through imported / same-module / `self.` helpers.
 * Sinks in the view body itself are the single-hop pass's job (`polyglotEntry`); this emits only helper hits.
 */
export function pythonHelperSsrf(
  rec: RouteGuardIRRecord,
  name: string,
  files: ReadonlyMap<string, string>,
  emit: pf.PolyEmit,
): void {
  const file = rec.handler?.file ?? rec.sourceFile
  if (!file.endsWith('.py') || !files.has(file)) return
  const root: Fn = { file, line: (rec.handler?.line ?? rec.line) - 1, name }
  const imports = new Map<string, Map<string, Binding>>()
  const bodyOf = (f: Fn): readonly string[] => pf.handlerBody(lines(files, f.file), f.line)
  const calleeOf = (from: Fn, m: RegExpMatchArray): Fn | undefined => {
    const b = imports.get(from.file) ?? importBindings(files, from.file)
    imports.set(from.file, b)
    return resolveCallee(files, from.file, b, m[1]!, m[2])
  }
  const isGuard = (text: string): boolean => pf.has(pf.norm(text), pf.URL_GUARD)
  const visited = new Set<string>([fnKey(root)])
  const walk = (scope: Scope): void => {
    const body = bodyOf(scope.fn)
    const text = body.join('\n')
    // A host allowlist / private-address check in this body (every caller on the chain passed the same check) or in a
    // validator it calls stops the trace: a guarded chain binds nothing.
    const validators = [...text.matchAll(CALL)].map(m => calleeOf(scope.fn, m)).filter(f => !!f)
    if (isGuard(text) || validators.some(f => isGuard(bodyOf(f).join('\n')))) return
    const tainted = new Set(scope.tainted)
    // The bare request object carries caller data; `request.user` / `request.session` are server-side state.
    const carries = (t: string): string[] =>
      dao.identifiersIn(t).filter(id => id !== 'request' && tainted.has(id))
    const reads = (t: string): boolean =>
      carries(t).length > 0 || pf.has(t, pf.POLY_REQUEST) || t.trim() === 'request'
    body.forEach((l, k) => {
      if (k === 0) return
      const v = /^\s*([A-Za-z_]\w*)\s*(?::[^=]+)?=(?!=)/.exec(l)?.[1]
      if (v && reads(l.slice(l.indexOf('=') + 1))) tainted.add(v)
      const sink = scope.root ? undefined : pf.POLY_OUTBOUND.find(s => pf.outboundAt(l, s) >= 0)
      const arg = sink ? (l.slice(pf.outboundAt(l, sink) + sink.length).split(')')[0] ?? '') : ''
      if (sink && reads(arg)) {
        const bound = carries(arg)
        const why =
          `${sink.slice(0, -1)} in helper ${scope.fn.name} (reached from ${name}) fetches a ` +
          'caller-supplied URL without a host allowlist'
        const at = { file: scope.fn.file, depth: scope.depth }
        emit(
          'outbound_ssrf_sink',
          at,
          scope.fn.line + k + 1,
          bound.length ? bound : ['request'],
          why,
        )
      }
      for (const m of l.matchAll(CALL)) {
        const callee = calleeOf(scope.fn, m)
        const own = m[1] === 'self' || m[1] === 'cls'
        const depth = scope.depth + (own ? 0 : 1)
        if (!callee || visited.has(fnKey(callee))) continue
        const params = defParams(bodyOf(callee))
        const next = new Set<string>()
        splitArgs(dao.balancedSlice(l, m.index! + m[0].length - 1)).forEach((a, i) => {
          const kw = /^([A-Za-z_]\w*)\s*=(?!=)\s*(.*)$/s.exec(a)
          const param = kw ? kw[1]! : params[i]
          if (param && params.includes(param) && reads(kw ? kw[2]! : a)) next.add(param)
        })
        if (!next.size) continue
        visited.add(fnKey(callee))
        walk({ fn: callee, tainted: next, depth, root: false })
      }
    })
  }
  // Only the request object (and locals read from it) seeds the trace: a path slot (`pk`) is an id, never a URL.
  walk({ fn: root, tainted: new Set(['request']), depth: 0, root: true })
}

/** `helper(..)` / `module.helper(..)` / `self.method(..)` -> its `def` (imported, same-module, or same-class file). */
function resolveCallee(
  files: ReadonlyMap<string, string>,
  file: string,
  bindings: ReadonlyMap<string, Binding>,
  head: string,
  member: string | undefined,
): Fn | undefined {
  if (member) {
    if (head === 'self' || head === 'cls') return findDef(files, file, member, true)
    const b = bindings.get(head)
    return b?.kind === 'mod' ? findDef(files, b.file, member, false) : undefined
  }
  const b = bindings.get(head)
  if (b?.kind === 'fn') return b.fn
  return b ? undefined : findDef(files, file, head, false)
}
