/**
 * Polyglot `RouteGuardIR` extractors — Python (FastAPI / Flask / Django), Go (Gin / Chi / Echo / net/http) and
 * Java (Spring Boot) — over the structured token stream of `./backend.ts` (Council 9, Wave 2B).
 *
 * Each extractor emits per-file facts only: router units (`APIRouter(prefix=, dependencies=)`, `Blueprint`,
 * Django `urlpatterns`, Gin / Echo groups, Chi `Route` / `Group` subrouters, router-taking Go functions), mount
 * edges (`include_router`, `register_blueprint`, Django `include`, `Group`, `Route`, `Mount`, router hand-off
 * calls), routes with their structural guard chains (FastAPI `Depends` / `Security`, Flask / Django decorators,
 * Gin / Echo middleware arguments, Chi `Use` / `With`, net/http wrapper calls, Spring method-security
 * annotations) and handler symbols (Django views / CBV mixins + `permission_classes`). Cross-file resolution
 * and provenance happen once, in `linkPolyglot` (`../index.ts`). Guards are recorded as written, never
 * classified by vocabulary.
 */
import { afterClose, argSpans, emptyFacts, keyedArg, literalsIn, matchOf, normalizePolyPath, strOf, textOf } from './backend.ts'
import type { PolyExtractor, PolyFileFacts, PolyFramework, PolyRef, PolyToken, PolyUnit, Span, TokenStream } from './backend.ts'
import type { RouteIRParamSlot } from '../types.ts'
import { dottedModuleSegment } from '../../../core/url/dotted-module-path.ts'

const isP = (t: PolyToken | undefined, text: string): boolean => t?.kind === 'punct' && t.text === text

/** Identifier path at `i` (`users.router`, `gin.Default`, `web::get`); `end` = first index after it. */
function pathAt(s: TokenStream, i: number): { text: string; last: string; head: string; end: number } | null {
  const t = s.toks
  if (t[i]?.kind !== 'id') return null
  let j = i + 1, text = t[i]!.text
  while ((isP(t[j], '.') || isP(t[j], '::')) && t[j + 1]?.kind === 'id') { text += t[j]!.text + t[j + 1]!.text; j += 2 }
  return { text, last: t[j - 1]!.text, head: t[i]!.text, end: j }
}

/** End (exclusive) of the logical line starting at `i`: brackets are jumped, so multi-line calls stay one statement. */
function lineEnd(s: TokenStream, i: number): number {
  let j = i
  while (j < s.toks.length && (j === i || !s.toks[j]!.first)) j = afterClose(s, j)
  return j
}

/** Guard expression as written; a call whose arguments hold a block / closure collapses to its callee path. */
function exprText(s: TokenStream, a: Span): string {
  const p = pathAt(s, a.s)
  if (!p || !isP(s.toks[p.end], '(') || matchOf(s, p.end) !== a.e - 1) return textOf(s, a)
  const closure = s.toks.slice(p.end + 1, a.e - 1).some(x => isP(x, '{') || x.text === 'lambda' || x.text === 'func')
  return closure ? p.text : textOf(s, a)
}

const pathParams = (raw: string): Set<string> => new Set(normalizePolyPath(raw).split('/').filter(seg => seg.startsWith(':')).map(seg => seg.slice(1).replace('*', '')))
const declare = (facts: PolyFileFacts, unit: PolyUnit): void => { if (!facts.units.some(u => u.name === unit.name)) facts.units.push(unit) }

// ---------------------------------------------------------------------------------------------- Python

/** Test-double modules: `from unittest import mock` + `@mock.patch('pkg.mod.fn')` patches a symbol, never routes. */
const PY_MOCK_MODULES: ReadonlySet<string> = new Set(['unittest', 'unittest.mock', 'mock'])
const PY_VERBS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options'])
/** Router constructor -> [framework, app root?, prefix keyword]. */
const PY_UNIT_CTORS: ReadonlyMap<string, readonly [PolyFramework, boolean, string]> = new Map([
  ['FastAPI', ['fastapi', true, '']], ['APIRouter', ['fastapi', false, 'prefix']], ['Flask', ['flask', true, '']], ['Blueprint', ['flask', false, 'url_prefix']],
  ['DefaultRouter', ['django', false, '']], ['SimpleRouter', ['django', false, '']],
])
/** Django route constructors inside a URL list. */
const DJ_ROUTE_CALLS: ReadonlySet<string> = new Set(['path', 're_path', 'url'])
/** Annotation identifiers that keep a FastAPI parameter a scalar (query) slot. */
const PY_SCALARS: ReadonlySet<string> = new Set(['str', 'int', 'float', 'bool', 'bytes', 'UUID', 'datetime', 'date', 'Decimal', 'Optional', 'List', 'list', 'Union', 'Annotated', 'Literal', 'None', 'Set', 'set'])
/** Framework-injected FastAPI parameters (never client slots; `Path` is covered by the path template). */
const PY_INJECTED: ReadonlySet<string> = new Set(['Request', 'Response', 'WebSocket', 'BackgroundTasks', 'HTTPConnection', 'Header', 'Cookie', 'Path'])

interface PyUnitState { framework: PolyFramework; root: boolean; prefix: string; guards: string[]; alias?: PolyRef }
interface PyCtx { readonly s: TokenStream; readonly facts: PolyFileFacts; readonly binds: Map<string, PolyRef>; readonly units: Map<string, PyUnitState>; readonly framework: PolyFramework }

/** Resolve a dotted Python expression through the file's imports into a cross-file reference. */
function pyRef(ctx: PyCtx, text: string): PolyRef {
  const parts = text.split('.')
  const head = ctx.binds.get(parts[0]!)
  if (parts.length === 1) return head ?? { name: parts[0]! }
  const base = head ? [head.module, head.name].filter(Boolean).join('.') : parts[0]!
  return { name: parts[parts.length - 1]!, module: [base, ...parts.filter((_, k) => k > 0 && k < parts.length - 1)].join('.') }
}

/** A router handle: declared in this file, or imported (an alias unit merged into its declaring unit). */
function pyUnit(ctx: PyCtx, name: string): string | null {
  if (ctx.units.has(name)) return name
  const alias = ctx.binds.get(name)
  if (!alias || name.includes('.') || PY_MOCK_MODULES.has(alias.module ?? '') || PY_MOCK_MODULES.has(alias.name)) return null
  ctx.units.set(name, { framework: ctx.framework, root: false, prefix: '', guards: [], alias })
  return name
}

/** `Depends(x)` / `Security(x, scopes=..)` dependencies in a span, as written. */
function pyDepends(s: TokenStream, a: Span): string[] {
  const out: string[] = []
  for (let i = a.s; i < a.e; i++) {
    const t = s.toks[i]!
    if (t.kind !== 'id' || (t.text !== 'Depends' && t.text !== 'Security') || !isP(s.toks[i + 1], '(')) continue
    const first = argSpans(s, i + 1)[0]
    if (first) out.push(exprText(s, keyedArg(s, first).value))
    i = Math.max(i, matchOf(s, i + 1))
  }
  return out
}

function pyImport(ctx: PyCtx, i: number, end: number): void {
  const t = ctx.s.toks
  if (t[i]!.text === 'import') {
    for (let j = i + 1; j < end; j++) {
      const p = pathAt(ctx.s, j)
      if (!p) continue
      const alias = t[p.end]?.text === 'as' && t[p.end + 1]?.kind === 'id' ? t[p.end + 1]!.text : null
      const dot = p.text.lastIndexOf('.')
      if (alias) ctx.binds.set(alias, { name: p.last, ...(dot > 0 ? { module: p.text.slice(0, dot) } : {}) })
      j = alias ? p.end + 1 : p.end
    }
    return
  }
  let j = i + 1, module = ''
  for (; j < end && t[j]!.text !== 'import'; j++) module += t[j]!.text
  for (j++; j < end; j++) {
    const tok = t[j]!
    if (tok.kind !== 'id') continue
    const alias = t[j + 1]?.text === 'as' && t[j + 2]?.kind === 'id' ? t[j + 2]!.text : tok.text
    ctx.binds.set(alias, { name: tok.text, module })
    if (alias !== tok.text) j += 2
  }
}

/** FastAPI handler parameters: dependency guards plus query / body slots (path params come from the template). */
function pyParams(ctx: PyCtx, open: number, inPath: ReadonlySet<string>): { guards: string[]; slots: RouteIRParamSlot[] } {
  const s = ctx.s, t = s.toks, guards: string[] = [], slots: RouteIRParamSlot[] = []
  for (const a of argSpans(s, open)) {
    let k = a.s
    while (isP(t[k], '*') || isP(t[k], '**')) k++
    const name = t[k]
    if (name?.kind !== 'id' || name.text === 'self' || name.text === 'cls') continue
    const deps = pyDepends(s, a)
    if (deps.length > 0) { guards.push(...deps); continue }
    if (inPath.has(name.text) || ctx.framework !== 'fastapi') continue
    const ids = t.slice(k + 1, a.e).filter(x => x.kind === 'id').map(x => x.text)
    if (ids.includes('Query')) slots.push({ name: name.text, location: 'query' })
    else if (ids.some(x => x === 'Body' || x === 'Form' || x === 'File' || x === 'UploadFile')) slots.push({ name: name.text, location: 'body' })
    else if (!ids.some(x => PY_INJECTED.has(x))) slots.push({ name: name.text, location: ids.every(x => PY_SCALARS.has(x)) ? 'query' : 'body' })
  }
  return { guards, slots }
}

/** `@<router>.<verb|route|api_route>(path, methods=, dependencies=)` -> route spec; null for any other decorator. */
function pyRouteDecorator(ctx: PyCtx, d: Span): { unit: string; methods: string[]; path: string; guards: string[]; proven: boolean } | null {
  const s = ctx.s, p = pathAt(s, d.s)
  if (!p || !isP(s.toks[p.end], '(') || p.text === p.last) return null
  if (!PY_VERBS.has(p.last) && p.last !== 'route' && p.last !== 'api_route') return null
  const unit = pyUnit(ctx, p.text.slice(0, p.text.length - p.last.length - 1))
  if (!unit) return null
  const spec = { unit, methods: PY_VERBS.has(p.last) ? [p.last] : ['GET'], path: '', guards: [] as string[], proven: true }
  argSpans(s, p.end).forEach((a, k) => {
    const { key, value } = keyedArg(s, a)
    if ((key === null && k === 0) || key === 'path' || key === 'rule') { const lit = strOf(s, value); spec.path = lit ?? ''; spec.proven = lit !== null }
    else if (key === 'methods') spec.methods = literalsIn(s, value)
    else if (key === 'dependencies') spec.guards.push(...pyDepends(s, value))
  })
  // A dotted module target (`patch('pkg.mod.fn')`) is import grammar, never a mounted path.
  return dottedModuleSegment(spec.path) === undefined ? spec : null
}

function pyDef(ctx: PyCtx, defAt: number, decorators: readonly Span[]): void {
  const s = ctx.s, t = s.toks, name = t[defAt + 1]?.text ?? '', open = defAt + 2
  const routes: NonNullable<ReturnType<typeof pyRouteDecorator>>[] = []
  const guards: string[] = []
  for (const d of decorators) {
    const route = pyRouteDecorator(ctx, d)
    const p = pathAt(s, d.s)
    if (route) routes.push(route)
    else if (p && (p.last === 'before_request' || p.last === 'before_app_request') && p.text !== p.last) { const u = pyUnit(ctx, p.text.slice(0, p.text.lastIndexOf('.'))); if (u) ctx.units.get(u)!.guards.push(name) }
    else guards.push(exprText(s, d))
  }
  if (routes.length === 0) { if (guards.length > 0) ctx.facts.handlers.push({ name, parents: [], guards: guards.map(guard => ({ guard })) }); return }
  for (const r of routes) {
    const params = isP(t[open], '(') ? pyParams(ctx, open, pathParams(r.path)) : { guards: [], slots: [] }
    for (const m of r.methods) {
      ctx.facts.routes.push({ unit: r.unit, framework: ctx.units.get(r.unit)?.framework ?? ctx.framework, method: m.toUpperCase(), path: r.path, line: t[defAt]!.line, guards: [...r.guards, ...guards, ...params.guards], slots: params.slots, proven: r.proven })
    }
  }
}

/** Django class-based view / DRF view: mixin bases, `permission_classes`, `method_decorator(..)` as handler guards. */
function pyClass(ctx: PyCtx, at: number, decorators: readonly Span[]): void {
  const s = ctx.s, t = s.toks, name = t[at + 1]?.text ?? ''
  const bases = isP(t[at + 2], '(') ? argSpans(s, at + 2).filter(a => keyedArg(s, a).key === null).map(a => textOf(s, a)) : []
  const guards = bases.filter((_, k) => k < bases.length - 1)
  for (const d of decorators) {
    const p = pathAt(s, d.s), first = p && isP(t[p.end], '(') ? argSpans(s, p.end)[0] : undefined
    guards.push(p?.last === 'method_decorator' && first ? exprText(s, first) : exprText(s, d))
  }
  let j = lineEnd(s, at)
  for (; j < t.length && !(t[j]!.first && t[j]!.indent <= t[at]!.indent); j = lineEnd(s, j)) {
    if (t[j]!.text === 'permission_classes' && isP(t[j + 1], '=')) guards.push(...t.slice(j + 2, lineEnd(s, j)).filter(x => x.kind === 'id').map(x => x.text))
    // Django `PermissionRequiredMixin.permission_required` (literal codename or a permission object), as written.
    else if (t[j]!.text === 'permission_required' && isP(t[j + 1], '=')) {
      guards.push(`permission_required=${pathAt(s, j + 2)?.text ?? strOf(s, { s: j + 2, e: j + 3 }) ?? ''}`)
    }
  }
  if (bases.length > 0 || guards.length > 0) ctx.facts.handlers.push({ name, parents: bases.length > 0 ? [bases[bases.length - 1]!.split('.').pop()!] : [], guards: guards.map(guard => ({ guard })) })
}

/**
 * Same-file URL unit an `include(..)` argument names: a URL list (`_api_urlpatterns`), the `(list, app_name)` tuple
 * form, or a DRF router's `.urls`. Null for imported modules / dotted strings (resolved cross-file instead).
 */
function pyLocalUrls(ctx: PyCtx, a: Span): string | null {
  const t = ctx.s.toks
  if (isP(t[a.s], '(') && matchOf(ctx.s, a.s) === a.e - 1) {
    const first = argSpans(ctx.s, a.s)[0]
    return first ? pyLocalUrls(ctx, first) : null
  }
  const p = pathAt(ctx.s, a.s)
  if (!p || p.end !== a.e) return null
  const name = p.text.endsWith('.urls') ? p.text.slice(0, -5) : p.text
  const u = ctx.units.get(name)
  return u && !u.alias && !name.includes('.') && u.framework === 'django' ? name : null
}

/** DRF `router.register(prefix, ViewSet)`: the collection and detail (`<pk>`) routes bound to the viewset. */
function pyRegister(ctx: PyCtx, unit: string, args: ReadonlyArray<{ key: string | null; value: Span }>, line: number): void {
  const s = ctx.s, positional = args.filter(a => a.key === null).map(a => a.value)
  const prefix = positional[0] ? strOf(s, positional[0]) : null
  if (prefix === null || !positional[1]) return
  const handler = pyRef(ctx, textOf(s, positional[1]))
  const base = prefix.replace(/^\^/, '').replace(/\$$/, '').replace(/\/$/, '')
  for (const path of [`${base}/`, `${base}/<pk>/`]) {
    ctx.facts.routes.push({ unit, framework: 'django', method: 'ALL', path, line, guards: [], slots: [], proven: true, handler })
  }
}

/** A list literal whose first entry is a Django route constructor call (`path(..)` / `re_path(..)`). */
function pyUrlList(s: TokenStream, open: number): boolean {
  const first = argSpans(s, open)[0], p = first ? pathAt(s, first.s) : null
  return Boolean(p && DJ_ROUTE_CALLS.has(p.last) && isP(s.toks[p.end], '('))
}
const pyUnitOf = (ctx: PyCtx, name: string): void => {
  if (!ctx.units.has(name)) ctx.units.set(name, { framework: 'django', root: false, prefix: '', guards: [] })
}

/** Django `urlpatterns`: `path` / `re_path` / `url` entries; `include(..)` mounts; view wrappers become guards. */
function pyUrlpatterns(ctx: PyCtx, listOpen: number, unit = 'urlpatterns'): void {
  const s = ctx.s, t = s.toks
  if (!ctx.units.has(unit)) ctx.units.set(unit, { framework: 'django', root: false, prefix: '', guards: [] })
  for (const entry of argSpans(s, listOpen)) {
    const p = pathAt(s, entry.s)
    if (!p || !isP(t[p.end], '(') || !DJ_ROUTE_CALLS.has(p.last)) continue
    const [routeArg, viewArg] = argSpans(s, p.end)
    const route = routeArg ? strOf(s, routeArg) : null
    if (route === null || !viewArg) continue
    let view: Span = viewArg
    const guards: string[] = []
    for (let callee = pathAt(s, view.s); callee && isP(t[callee.end], '(') && matchOf(s, callee.end) === view.e - 1; callee = pathAt(s, view.s)) {
      const inner = argSpans(s, callee.end)[0]
      if (callee.last === 'include') {
        const target = inner ? strOf(s, inner) : null
        const local = inner ? pyLocalUrls(ctx, inner) : null
        const ref = target ? { name: 'urlpatterns', module: target } : inner ? pyRef(ctx, textOf(s, inner)) : null
        if (local) ctx.facts.mounts.push({ parent: unit, child: { name: local }, prefix: route, guards, proven: true })
        else if (ref) {
          const child = target ? ref : { name: 'urlpatterns', module: [ref.module, ref.name].filter(Boolean).join('.') }
          ctx.facts.mounts.push({ parent: unit, child, prefix: route, guards, proven: true, optional: !target })
        }
        view = { s: view.e, e: view.e }
        break
      }
      if (callee.last === 'as_view') { view = { s: view.s, e: callee.end - 2 }; break }
      if (!inner) break
      guards.push(callee.text)
      view = inner
    }
    if (view.e <= view.s) continue
    const viewText = textOf(s, view)
    const local = pyLocalUrls(ctx, view)
    if (local) { ctx.facts.mounts.push({ parent: unit, child: { name: local }, prefix: route, guards, proven: true }); continue }
    if (viewText.endsWith('.urls')) {
      const child = { name: 'urlpatterns', module: pyRef(ctx, viewText).module ?? '' }
      ctx.facts.mounts.push({ parent: unit, child, prefix: route, guards, proven: true, optional: true })
      continue
    }
    const line = t[entry.s]!.line, handler = pyRef(ctx, viewText)
    ctx.facts.routes.push({ unit, framework: 'django', method: 'ALL', path: route, line, guards, slots: [], proven: true, handler })
  }
}

function pyStatement(ctx: PyCtx, i: number): void {
  const s = ctx.s, t = s.toks
  if (t[i]!.kind === 'id' && (isP(t[i + 1], '=') || (isP(t[i + 1], '+') && isP(t[i + 2], '=')))) {
    const rhs = isP(t[i + 1], '=') ? i + 2 : i + 3, name = t[i]!.text
    if (isP(t[rhs], '[') && (name === 'urlpatterns' || pyUrlList(s, rhs))) return pyUrlpatterns(ctx, rhs, name)
    const urls = name.endsWith('urlpatterns') ? pyLocalUrls(ctx, { s: rhs, e: lineEnd(s, rhs) }) : null
    if (urls) {
      pyUnitOf(ctx, name)
      ctx.facts.mounts.push({ parent: name, child: { name: urls }, prefix: '', guards: [], proven: true })
      return
    }
    const value = strOf(s, { s: rhs, e: rhs + 1 })
    if (name === 'ROOT_URLCONF' && value) { ctx.facts.rootRefs.push({ name: 'urlpatterns', module: value }); return }
    const p = pathAt(s, rhs), ctor = p ? PY_UNIT_CTORS.get(p.last) : undefined
    if (!p || !ctor || !isP(t[p.end], '(')) return
    const unit: PyUnitState = { framework: ctor[0], root: ctor[1], prefix: '', guards: [] }
    for (const a of argSpans(s, p.end)) {
      const { key, value: v } = keyedArg(s, a)
      if (key !== null && key === ctor[2]) unit.prefix = strOf(s, v) ?? ''
      else if (key === 'dependencies') unit.guards.push(...pyDepends(s, v))
    }
    ctx.units.set(name, unit)
    return
  }
  const p = pathAt(s, i)
  if (!p || p.text === p.last || !isP(t[p.end], '(')) return
  const unit = pyUnit(ctx, p.text.slice(0, p.text.length - p.last.length - 1))
  if (!unit) return
  const args = argSpans(s, p.end).map(a => keyedArg(s, a))
  const positional = args.filter(a => a.key === null).map(a => a.value)
  const kw = (k: string): Span | undefined => args.find(a => a.key === k)?.value
  const lit = (a: Span | undefined): string => (a ? strOf(s, a) ?? '' : '')
  if (p.last === 'include_router' && positional[0]) {
    ctx.facts.mounts.push({ parent: unit, child: pyRef(ctx, textOf(s, positional[0])), prefix: lit(kw('prefix')), guards: kw('dependencies') ? pyDepends(s, kw('dependencies')!) : [], proven: true })
  } else if (p.last === 'register_blueprint' && positional[0]) {
    ctx.facts.mounts.push({ parent: unit, child: pyRef(ctx, textOf(s, positional[0])), prefix: lit(kw('url_prefix')), guards: [], proven: true, overridePrefix: true })
  } else if (p.last === 'mount' && positional[1]) {
    ctx.facts.mounts.push({ parent: unit, child: pyRef(ctx, textOf(s, positional[1])), prefix: lit(positional[0]), guards: [], proven: true })
  } else if (p.last === 'register' && ctx.units.get(unit)!.framework === 'django') {
    pyRegister(ctx, unit, args, t[i]!.line)
  } else if ((p.last === 'add_url_rule' || p.last === 'add_api_route') && positional[0]) {
    const view = kw('view_func') ?? kw('endpoint') ?? positional[p.last === 'add_url_rule' ? 2 : 1]
    const methods = kw('methods') ? literalsIn(s, kw('methods')!) : ['GET']
    for (const m of methods) ctx.facts.routes.push({ unit, framework: ctx.units.get(unit)!.framework, method: m.toUpperCase(), path: lit(positional[0]), line: t[i]!.line, guards: kw('dependencies') ? pyDepends(s, kw('dependencies')!) : [], slots: [], proven: strOf(s, positional[0]) !== null, ...(view ? { handler: pyRef(ctx, textOf(s, view)) } : {}) })
  } else if ((p.last === 'before_request' || p.last === 'before_app_request') && positional[0]) ctx.units.get(unit)!.guards.push(textOf(s, positional[0]))
}

const extractPython: PolyExtractor = (_file, s) => {
  const t = s.toks
  const usesFlask = t.some((x, k) => x.text === 'flask' && (t[k - 1]?.text === 'from' || t[k - 1]?.text === 'import'))
  const ctx: PyCtx = { s, facts: emptyFacts(), binds: new Map(), units: new Map(), framework: usesFlask ? 'flask' : 'fastapi' }
  // Top-level URL lists are declared up front so `include((_api_urlpatterns, ..))` resolves locally in any order.
  for (let i = 0; i < t.length; i++) {
    const tok = t[i]!
    if (!tok.first || tok.indent !== 0 || tok.kind !== 'id' || !isP(t[i + 1], '=') || !isP(t[i + 2], '[')) continue
    if (tok.text === 'urlpatterns' || pyUrlList(s, i + 2)) pyUnitOf(ctx, tok.text)
  }
  let decorators: Span[] = []
  for (let i = 0; i < t.length; i++) {
    if (!t[i]!.first) continue
    const end = lineEnd(s, i), tok = t[i]!
    const defAt = tok.text === 'async' ? i + 1 : i
    const isDef = t[defAt]?.text === 'def'
    if (isP(tok, '@')) decorators.push({ s: i + 1, e: end })
    else if (isDef) pyDef(ctx, defAt, decorators)
    else if (tok.text === 'class') pyClass(ctx, i, decorators)
    else if (tok.text === 'from' || tok.text === 'import') pyImport(ctx, i, end)
    else pyStatement(ctx, i)
    if (!isP(tok, '@')) decorators = []
    i = isDef || tok.text === 'class' ? Math.max(i, matchOf(s, defAt + 2)) : end - 1
  }
  for (const [name, u] of ctx.units) ctx.facts.units.push({ name, framework: u.framework, prefix: u.prefix, guards: u.guards, root: u.root, ...(u.alias ? { alias: u.alias } : {}) })
  return ctx.facts
}

// ---------------------------------------------------------------------------------------------- Go

const GO_CTORS: ReadonlySet<string> = new Set(['gin.Default', 'gin.New', 'chi.NewRouter', 'chi.NewMux', 'echo.New', 'http.NewServeMux'])
/** Parameter type names that make a Go function a router-taking unit. */
const GO_ROUTER_TYPES: ReadonlySet<string> = new Set(['Engine', 'RouterGroup', 'IRouter', 'IRoutes', 'Router', 'Mux', 'ServeMux', 'Echo', 'Group', 'RouteRegister'])
/** Registration method -> HTTP method (`ARG` = taken from the first argument). */
const GO_VERBS: ReadonlyMap<string, string> = new Map([
  ...['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE'].flatMap(m => [[m, m], [m[0] + m.slice(1).toLowerCase(), m]] as Array<[string, string]>),
  ['Any', 'ALL'], ['Handle', 'ALL'], ['HandleFunc', 'ALL'], ['Method', 'ARG'], ['MethodFunc', 'ARG'], ['Match', 'ARG'],
])
const GO_FRAMEWORK_IMPORTS: ReadonlyArray<readonly [string, PolyFramework]> = [['gin-gonic/gin', 'gin'], ['go-chi/chi', 'chi'], ['labstack/echo', 'echo']]

interface GoRouter { readonly unit: string; readonly uses: string[] }
interface GoCtx { readonly s: TokenStream; readonly facts: PolyFileFacts; readonly framework: PolyFramework; fn: string; returned: ReadonlySet<string> }

/** `auth(admin(h))` -> `['auth', 'admin']` (net/http wrapper middleware, outermost first). */
function goWrappers(s: TokenStream, a: Span | undefined): string[] {
  const out: string[] = []
  for (let p = a ? pathAt(s, a.s) : null; a && p && isP(s.toks[p.end], '(') && matchOf(s, p.end) === a.e - 1;) {
    const inner = argSpans(s, p.end)
    if (p.text !== 'http.HandlerFunc') out.push(p.text)
    a = inner[inner.length - 1]
    p = a ? pathAt(s, a.s) : null
  }
  return out
}

function goRoute(ctx: GoCtx, r: GoRouter, inline: readonly string[], verb: string, open: number): void {
  const s = ctx.s, args = argSpans(s, open)
  const spec = ctx.framework === 'gin' && verb === 'Handle' ? 'ARG' : GO_VERBS.get(verb)!
  const k = spec === 'ARG' ? 1 : 0
  const methods = spec === 'ARG' ? (args[0] ? literalsIn(s, args[0]) : []) : [spec]
  const raw = args[k] ? strOf(s, args[k]!) : null
  if (raw === null) return
  const space = raw.indexOf(' ')
  const path = space > 0 ? raw.slice(space + 1).trim() : raw
  const rest = args.filter((_, j) => j > k)
  const guards = ctx.framework === 'gin' ? rest.filter((_, j) => j < rest.length - 1).map(a => exprText(s, a))
    : ctx.framework === 'echo' ? rest.filter((_, j) => j > 0).map(a => exprText(s, a))
      // Variadic handler chains (`RouteRegister.Get(path, mw.., h)`): every argument before the handler is middleware.
      : [...rest.filter((_, j) => j < rest.length - 1).map(a => exprText(s, a)), ...goWrappers(s, rest[rest.length - 1])]
  for (const m of space > 0 ? [raw.slice(0, space)] : methods) {
    ctx.facts.routes.push({ unit: r.unit, framework: ctx.framework, method: m.toUpperCase(), path, line: s.toks[open]!.line, guards: [...r.uses, ...inline, ...guards], slots: [], proven: true })
  }
}

/** Sub-router unit mounted on `parent`; a `func(r chi.Router) { .. }` argument is walked with `r` bound to it. */
function goSubrouter(ctx: GoCtx, env: Map<string, GoRouter>, parent: GoRouter, prefix: string, guards: string[], at: number, fnLit: Span | undefined): GoRouter {
  const unit = `${ctx.fn}@${at}`
  declare(ctx.facts, { name: unit, framework: ctx.framework, prefix: '', guards: [], root: false })
  ctx.facts.mounts.push({ parent: parent.unit, child: { name: unit }, prefix, guards, proven: true })
  const child: GoRouter = { unit, uses: [] }
  const t = ctx.s.toks
  if (fnLit && t[fnLit.s]?.text === 'func' && isP(t[fnLit.s + 1], '(')) {
    const param = t[fnLit.s + 2]?.kind === 'id' ? t[fnLit.s + 2]!.text : ''
    let body = afterClose(ctx.s, fnLit.s + 1)
    while (body < fnLit.e && !isP(t[body], '{')) body++
    if (body < fnLit.e && matchOf(ctx.s, body) > body) goBlock(ctx, new Map([...env, [param, child]]), body + 1, matchOf(ctx.s, body))
  }
  return child
}

/** `func(` at token `i`: a Go function literal (callback-scoped router body). */
function goFuncLit(t: readonly PolyToken[], i: number): boolean {
  return t[i]?.text === 'func' && isP(t[i + 1], '(')
}

/** `x.Group(.., func(p R) {..})` / `x.Route(..)` on an unbound `x`: the callback form proves `x` is a router. */
function goScopedReceiver(ctx: GoCtx, env: Map<string, GoRouter>, i: number): boolean {
  const s = ctx.s, t = s.toks, name = t[i + 2]?.text
  if (!isP(t[i + 1], '.') || (name !== 'Group' && name !== 'Route') || !isP(t[i + 3], '(')) return false
  if (!argSpans(s, i + 3).some(a => goFuncLit(t, a.s))) return false
  const unit = `${ctx.fn}.${t[i]!.text}`
  declare(ctx.facts, { name: unit, framework: ctx.framework, prefix: '', guards: [], root: false })
  env.set(t[i]!.text, { unit, uses: [] })
  return true
}

/** `x.With(..).Use(..).Group(..).GET(..)` call chain on a router variable; returns the router it evaluates to. */
function goChain(ctx: GoCtx, env: Map<string, GoRouter>, i: number): { router: GoRouter | null; end: number } {
  const s = ctx.s, t = s.toks
  const base = env.get(t[i]!.text)!
  let router: GoRouter | null = base, j = i + 1
  const inline: string[] = []
  while (router && isP(t[j], '.') && t[j + 1]?.kind === 'id' && isP(t[j + 2], '(')) {
    const name = t[j + 1]!.text, open = j + 2, args = argSpans(s, open), lit = args[0] ? strOf(s, args[0]) : null
    const guardTexts = args.map(a => exprText(s, a))
    if (name === 'Use') router.uses.push(...guardTexts)
    else if (name === 'With') inline.push(...guardTexts)
    else if (name === 'Group' || name === 'Route') {
      // Middleware may sit before or after the callback: `Group("/api", mw, func(r R) {..}, mw2)`.
      const fnLit = args.find(a => goFuncLit(t, a.s))
      const extra = guardTexts.filter((_, k) => args[k] !== fnLit && !(k === 0 && lit !== null))
      router = goSubrouter(ctx, env, router, lit ?? '', [...router.uses, ...inline, ...extra], open, fnLit)
    }
    else if (name === 'Mount' && args[1]) {
      const target = pathAt(s, args[1].s), bound = target ? env.get(target.text) : undefined
      const child: PolyRef = bound ? { name: bound.unit } : { name: target?.last ?? '', ...(target && target.text !== target.last ? { module: target.head } : {}) }
      ctx.facts.mounts.push({ parent: router.unit, child, prefix: lit ?? '', guards: [...router.uses, ...inline], proven: lit !== null })
    } else if (GO_VERBS.has(name)) goRoute(ctx, router, inline, name, open)
    else router = null
    j = afterClose(s, open)
  }
  return { router, end: j }
}

function goBlock(ctx: GoCtx, env: Map<string, GoRouter>, from: number, to: number): void {
  const s = ctx.s, t = s.toks
  // Pre-bind block-level scoped receivers so registrations preceding their first `Group(.., func ..)` resolve too.
  for (let i = from; i < to; i++) {
    if (isP(t[i], '{') || isP(t[i], '(')) i = Math.max(i, matchOf(s, i))
    else if (t[i]!.kind === 'id' && !isP(t[i - 1], '.') && !env.has(t[i]!.text)) goScopedReceiver(ctx, env, i)
  }
  for (let i = from; i < to; i++) {
    const tok = t[i]!
    if (tok.kind !== 'id' || isP(t[i - 1], '.')) continue
    const assign = isP(t[i + 1], ':=') || isP(t[i + 1], '=')
    const rhs = assign ? i + 2 : i
    const p = pathAt(s, rhs)
    if (!p) continue
    if (GO_CTORS.has(p.text) && isP(t[p.end], '(')) {
      const name = assign ? tok.text : ''
      const unit = !assign || ctx.returned.has(name) ? ctx.fn : `${ctx.fn}.${name}`
      declare(ctx.facts, { name: unit, framework: p.head === 'http' ? 'net-http' : ctx.framework, prefix: '', guards: [], root: true })
      if (assign) env.set(name, { unit, uses: [] })
      i = Math.max(i, matchOf(s, p.end))
    } else if ((env.has(t[rhs]!.text) || goScopedReceiver(ctx, env, rhs)) && isP(t[rhs + 1], '.')) {
      const res = goChain(ctx, env, rhs)
      if (assign && res.router) env.set(tok.text, res.router)
      i = res.end - 1
    } else if (isP(t[p.end], '(') && !env.has(p.head)) {
      for (const a of argSpans(s, p.end)) {
        const r = a.e - a.s === 1 ? env.get(t[a.s]!.text) : undefined
        if (r) ctx.facts.mounts.push({ parent: r.unit, child: { name: p.last, ...(p.text !== p.last ? { module: p.head } : {}) }, prefix: '', guards: [...r.uses], proven: true, optional: true })
      }
    }
  }
}

const extractGo: PolyExtractor = (_file, s) => {
  const t = s.toks
  const framework = GO_FRAMEWORK_IMPORTS.find(([needle]) => t.some(x => x.kind === 'str' && x.text.includes(needle)))?.[1] ?? 'net-http'
  const ctx: GoCtx = { s, facts: emptyFacts(), framework, fn: '', returned: new Set() }
  if (framework === 'net-http') declare(ctx.facts, { name: '#default', framework, prefix: '', guards: [], root: true })
  const fileEnv = new Map<string, GoRouter>(framework === 'net-http' ? [['http', { unit: '#default', uses: [] }]] : [])
  for (let i = 0; i < t.length; i++) {
    if (t[i]!.text !== 'func' || !t[i]!.first) continue
    let j = i + 1
    if (isP(t[j], '(')) j = afterClose(s, j)
    if (t[j]?.kind !== 'id' || !isP(t[j + 1], '(')) continue
    ctx.fn = t[j]!.text
    const params = j + 1
    let body = afterClose(s, params)
    while (body < t.length && !isP(t[body], '{')) body++
    if (body >= t.length) break
    const end = matchOf(s, body) < 0 ? t.length : matchOf(s, body)
    const env = new Map(fileEnv)
    for (const a of argSpans(s, params)) {
      if (t.slice(a.s + 1, a.e).some(x => x.kind === 'id' && GO_ROUTER_TYPES.has(x.text)) && t[a.s]!.kind === 'id') {
        declare(ctx.facts, { name: ctx.fn, framework, prefix: '', guards: [], root: false })
        env.set(t[a.s]!.text, { unit: ctx.fn, uses: [] })
      }
    }
    ctx.returned = new Set(t.slice(body, end).flatMap((x, k) => (x.text === 'return' && t[body + k + 1]?.kind === 'id' ? [t[body + k + 1]!.text] : [])))
    goBlock(ctx, env, body + 1, end)
    i = Math.max(i, end)
  }
  return ctx.facts
}

// ---------------------------------------------------------------------------------------------- Java (Spring Boot)

const SPRING_MAPPINGS: ReadonlyMap<string, string> = new Map([['GetMapping', 'GET'], ['PostMapping', 'POST'], ['PutMapping', 'PUT'], ['DeleteMapping', 'DELETE'], ['PatchMapping', 'PATCH'], ['RequestMapping', '']])
/** Spring / Jakarta method-security annotations (framework API names; recorded with their expression as written). */
const JAVA_SECURITY: ReadonlySet<string> = new Set(['PreAuthorize', 'PostAuthorize', 'Secured', 'RolesAllowed', 'PermitAll', 'DenyAll'])

interface JavaAnnotation { readonly name: string; readonly open: number; readonly span: Span }

/** Jakarta / JAX-RS resource grammar: bare verb annotations plus `@Path` templates on the class and the method. */
const JAXRS_VERBS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])
const JAXRS_SLOTS: ReadonlyMap<string, RouteIRParamSlot['location']> = new Map([['QueryParam', 'query'], ['FormParam', 'body']])

/** `@Path("/a/{id}")` value (empty when absent or dynamic). */
function jaxrsPath(s: TokenStream, a: JavaAnnotation | undefined): string {
  if (!a || a.open < 0) return ''
  const arg = argSpans(s, a.open).map(x => keyedArg(s, x)).find(x => x.key === null || x.key === 'value')
  return arg ? (literalsIn(s, arg.value)[0] ?? '') : ''
}

/** `@QueryParam("q")` -> query, `@FormParam("f")` -> body (named by the annotation value, else the parameter). */
function jaxrsSlots(s: TokenStream, open: number): RouteIRParamSlot[] {
  const t = s.toks
  return argSpans(s, open).flatMap(a => {
    let at = a.s
    while (at < a.e && !(isP(t[at - 1], '@') && JAXRS_SLOTS.has(t[at]!.text))) at++
    if (at >= a.e) return []
    const named = isP(t[at + 1], '(') ? strOf(s, argSpans(s, at + 1)[0] ?? { s: 0, e: 0 }) : null
    const name = named ?? [...t.slice(a.s, a.e)].reverse().find(x => x.kind === 'id')?.text ?? ''
    return [{ name, location: JAXRS_SLOTS.get(t[at]!.text)! }]
  })
}

/** Jakarta Servlet spec: `@WebServlet` class URL patterns, dispatched to the `doX` / `service` handler methods. */
const SERVLET_VERBS: ReadonlyMap<string, string> = new Map([
  ['doGet', 'GET'], ['doPost', 'POST'], ['doPut', 'PUT'], ['doDelete', 'DELETE'],
  ['doPatch', 'PATCH'], ['doHead', 'HEAD'], ['service', 'ALL'],
])
/** `@WebServlet("/a")` / `@WebServlet(urlPatterns | value = {"/a", "/b"}, name = "x")` -> URL patterns. */
function servletPatterns(s: TokenStream, a: JavaAnnotation | undefined): string[] {
  if (!a || a.open < 0) return []
  const args = argSpans(s, a.open).map(x => keyedArg(s, x))
  return args.filter(x => x.key === null || x.key === 'value' || x.key === 'urlPatterns').flatMap(x => literalsIn(s, x.value))
}

/** `@XMapping(value|path = "/a" | {"/a","/b"}, method = RequestMethod.X)` -> paths + methods (`ALL` when unspecified). */
function springMapping(s: TokenStream, a: JavaAnnotation): { paths: string[]; methods: string[] } {
  const verb = SPRING_MAPPINGS.get(a.name)!
  const out = { paths: [] as string[], methods: verb ? [verb] : [] as string[] }
  for (const arg of a.open >= 0 ? argSpans(s, a.open) : []) {
    const { key, value } = keyedArg(s, arg)
    if (key === null || key === 'value' || key === 'path') out.paths.push(...literalsIn(s, value))
    else if (key === 'method') out.methods.push(...s.toks.slice(value.s, value.e).filter((x, k) => x.kind === 'id' && isP(s.toks[value.s + k - 1], '.')).map(x => x.text))
  }
  return { paths: out.paths.length > 0 ? out.paths : [''], methods: out.methods.length > 0 ? out.methods : ['ALL'] }
}

/** `@RequestParam` -> query, `@RequestBody` -> body (named by annotation value / name, else the parameter). */
function springSlots(s: TokenStream, open: number): RouteIRParamSlot[] {
  const slots: RouteIRParamSlot[] = []
  for (const a of argSpans(s, open)) {
    const t = s.toks
    let at = a.s
    while (at < a.e && !(isP(t[at - 1], '@') && (t[at]!.text === 'RequestParam' || t[at]!.text === 'RequestBody'))) at++
    if (at >= a.e) continue
    const named = isP(t[at + 1], '(') ? argSpans(s, at + 1).map(x => keyedArg(s, x)).find(x => x.key === null || x.key === 'value' || x.key === 'name') : undefined
    const name = (named ? strOf(s, named.value) : null) ?? [...t.slice(a.s, a.e)].reverse().find(x => x.kind === 'id')?.text ?? ''
    slots.push({ name, location: t[at]!.text === 'RequestParam' ? 'query' : 'body' })
  }
  return slots
}

const extractJava: PolyExtractor = (_file, s) => {
  const t = s.toks, facts = emptyFacts()
  const classes: Array<{ end: number; prefixes: string[]; guards: string[]; servlet: string[] }> = []
  let pending: JavaAnnotation[] = []
  const guardsOf = (list: readonly JavaAnnotation[]): string[] => list.filter(a => JAVA_SECURITY.has(a.name)).map(a => exprText(s, a.span))
  for (let i = 0; i < t.length; i++) {
    while (classes.length > 0 && classes[classes.length - 1]!.end <= i) classes.pop()
    const tok = t[i]!
    if (isP(tok, '@') && t[i + 1]?.kind === 'id' && t[i + 1]!.text !== 'interface') {
      const p = pathAt(s, i + 1)!
      const open = isP(t[p.end], '(') ? p.end : -1
      const end = open >= 0 ? afterClose(s, open) : p.end
      pending.push({ name: p.last, open, span: { s: i + 1, e: end } })
      i = end - 1
    } else if (tok.kind === 'id' && (tok.text === 'class' || tok.text === 'interface') && !isP(t[i - 1], '.') && t[i + 1]?.kind === 'id') {
      let body = i + 1
      while (body < t.length && !isP(t[body], '{')) body++
      const mapping = pending.find(a => a.name === 'RequestMapping')
      const jaxrs = pending.find(a => a.name === 'Path')
      const outer = classes[classes.length - 1]
      const prefixes = mapping ? springMapping(s, mapping).paths : jaxrs ? [jaxrsPath(s, jaxrs)] : outer?.prefixes ?? ['']
      const guards = [...(outer?.guards ?? []), ...guardsOf(pending)]
      const servlet = servletPatterns(s, pending.find(a => a.name === 'WebServlet'))
      classes.push({ end: matchOf(s, body) < 0 ? t.length : matchOf(s, body), prefixes, guards, servlet })
      pending = []
      i = body
    } else if (isP(tok, '(') && t[i - 1]?.kind === 'id' && classes.length > 0) {
      const mapping = pending.find(a => SPRING_MAPPINGS.has(a.name))
      const cls = classes[classes.length - 1]!
      if (mapping) {
        const { paths, methods } = springMapping(s, mapping), slots = springSlots(s, i)
        for (const prefix of cls.prefixes) for (const path of paths) for (const method of methods) {
          facts.routes.push({ unit: null, framework: 'spring', method, path, line: t[mapping.span.s]!.line, guards: [...cls.guards, ...guardsOf(pending)], slots, proven: true, mountChain: prefix ? [prefix] : [] })
        }
      }
      const verb = mapping ? undefined : pending.find(a => JAXRS_VERBS.has(a.name))
      if (verb) {
        const path = jaxrsPath(s, pending.find(a => a.name === 'Path')), slots = jaxrsSlots(s, i)
        const guards = [...cls.guards, ...guardsOf(pending)]
        for (const prefix of cls.prefixes) {
          const line = t[verb.span.s]!.line, mountChain = prefix ? [prefix] : []
          facts.routes.push({ unit: null, framework: 'jaxrs', method: verb.name, path, line, guards, slots, proven: true, mountChain })
        }
      }
      const servletVerb = mapping || verb ? undefined : SERVLET_VERBS.get(t[i - 1]!.text)
      if (servletVerb) {
        const guards = [...cls.guards, ...guardsOf(pending)], line = t[i - 1]!.line
        const base = { unit: null, framework: 'jaxrs' as const, method: servletVerb, line, guards, slots: [], proven: true, mountChain: [] }
        for (const path of cls.servlet) facts.routes.push({ ...base, path })
      }
      pending = []
      i = Math.max(i, matchOf(s, i))
    } else if (isP(tok, '{') || isP(tok, ';')) {
      pending = []
      if (isP(tok, '{')) i = Math.max(i, matchOf(s, i))
    }
  }
  return facts
}

export const PY_GO_JAVA_EXTRACTORS: Readonly<Record<'python' | 'go' | 'java', PolyExtractor>> = { python: extractPython, go: extractGo, java: extractJava }
