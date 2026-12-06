/**
 * Ruby (Rails), PHP (Laravel) and Rust (Axum / Actix) route + guard extractors for the polyglot `RouteGuardIR`.
 *
 * Token / bracket-scope walkers over the `backend.ts` lexer (no keyword regexes):
 *   - Rails `routes.draw` DSL: `namespace` / `scope` / `resources` / `resource` / `member` / `collection` / verb
 *     routes / `root`, every other block-introducing DSL call (`authenticate :user do`) becomes a nested guard;
 *     controllers contribute `before_action` / `skip_before_action` guards (`only:` / `except:`), inherited.
 *   - Laravel `Route::` chains: verbs, `match` / `any`, `resource` / `apiResource`, `prefix` / `middleware` /
 *     `controller` / `group(...)` composed lexically; controllers contribute `$this->middleware(...)`.
 *   - Axum `Router::new()` chains (`route` / `nest` / `merge`; `layer` wraps only what precedes it) and Actix
 *     `App::new()` / `web::scope` / `web::resource` / `#[get(..)]` / `.configure(f)` service trees.
 * Paths are emitted raw; the linker in `../index.ts` normalizes them and joins mount chains. */
import { afterClose, argSpans, emptyFacts, keyedArg, literalsIn, matchOf, strOf, textOf } from './backend.ts'
import type { PolyExtractor, PolyFileFacts, PolyFramework, PolyRef, PolyScopedGuard, Span, TokenStream } from './backend.ts'

const isP = (s: TokenStream, i: number, text: string): boolean => { const t = s.toks[i]; return t !== undefined && t.kind === 'punct' && t.text === text }
const isId = (s: TokenStream, i: number, text?: string): boolean => { const t = s.toks[i]; return t !== undefined && t.kind === 'id' && (text === undefined || t.text === text) }
const lastSeg = (name: string, sep: string): string => { const k = name.lastIndexOf(sep); return k < 0 ? name : name.slice(k + sep.length) }
const camel = (w: string): string => w.split('_').map(p => p.charAt(0).toUpperCase() + p.slice(1)).join('')
const joinPieces = (pieces: readonly string[]): string => pieces.flatMap(p => p.split('/')).filter(p => p.length > 0).join('/')
const singular = (w: string): string => (w.endsWith('ies') ? `${w.slice(0, w.length - 3)}y`
  : ['ses', 'xes', 'ches', 'shes'].some(x => w.endsWith(x)) ? w.slice(0, w.length - 2) : w.endsWith('s') ? w.slice(0, w.length - 1) : w)
const HTTP_VERBS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'])

interface Chained { readonly name: string; readonly open: number; readonly line: number }
/** `<sep> name(args)` call chain starting at `i` (`.` for Rust, `::` / `->` for PHP). */
function chainCalls(s: TokenStream, i: number, seps: readonly string[]): { calls: Chained[]; end: number } {
  const calls: Chained[] = []
  let j = i
  while (seps.some(sep => isP(s, j, sep)) && isId(s, j + 1) && isP(s, j + 2, '(') && matchOf(s, j + 2) > 0) {
    calls.push({ name: s.toks[j + 1]!.text, open: j + 2, line: s.toks[j + 1]!.line })
    j = afterClose(s, j + 2)
  }
  return { calls, end: j }
}

/** Resource expansion table: `[action, methods, suffix]`; `@` in the suffix is the member id segment. */
type ResourceAction = readonly [string, readonly string[], string]
const RAILS_ACTIONS: readonly ResourceAction[] = [['index', ['GET'], ''], ['create', ['POST'], ''], ['new', ['GET'], 'new'], ['show', ['GET'], '@'], ['edit', ['GET'], '@/edit'], ['update', ['PATCH', 'PUT'], '@'], ['destroy', ['DELETE'], '@']]
const LARAVEL_ACTIONS: readonly ResourceAction[] = [['index', ['GET'], ''], ['create', ['GET'], 'create'], ['store', ['POST'], ''], ['show', ['GET'], '@'], ['edit', ['GET'], '@/edit'], ['update', ['PUT', 'PATCH'], '@'], ['destroy', ['DELETE'], '@']]
function expandResource(table: readonly ResourceAction[], base: string, idSeg: string | null, keep: (action: string) => boolean): Array<{ method: string; path: string; action: string }> {
  const out: Array<{ method: string; path: string; action: string }> = []
  for (const [action, methods, suffix] of table) {
    if (!keep(action) || (idSeg === null && action === 'index')) continue
    for (const method of methods) out.push({ method, path: joinPieces([base, suffix.replace('@', idSeg ?? '')]), action })
  }
  return out
}
const keepFilter = (only: readonly string[] | null, except: readonly string[] | null) => (a: string): boolean => (only === null || only.includes(a)) && (except === null || !except.includes(a))

// ---------------------------------------------------------------- Ruby / Rails

const RUBY_OPENERS: ReadonlySet<string> = new Set(['def', 'class', 'module', 'if', 'unless', 'case', 'begin', 'while', 'until'])
const RUBY_BEFORE_HOOKS: ReadonlySet<string> = new Set(['before_action', 'before_filter', 'prepend_before_action', 'append_before_action', 'skip_before_action', 'skip_before_filter'])
const RAILS_VERBS: ReadonlySet<string> = new Set([...HTTP_VERBS, 'match', 'root'])

/** `do` / keyword opener index -> matching `end` index. */
function rubyBlocks(s: TokenStream): Map<number, number> {
  const ends = new Map<number, number>()
  const stack: number[] = []
  s.toks.forEach((t, i) => {
    if (t.kind !== 'id' || isP(s, i - 1, '.') || isP(s, i + 1, ':')) return
    if (t.text === 'do' || (RUBY_OPENERS.has(t.text) && (t.first || isP(s, i - 1, ';') || isP(s, i - 1, '=')))) stack.push(i)
    else if (t.text === 'end') { const o = stack.pop(); if (o !== undefined) ends.set(o, i) }
  })
  return ends
}

interface RubyStmt { readonly head: number; readonly args: Span[]; readonly body: Span | null; readonly next: number }
/** One DSL statement `head args... [do ... end]` starting at `head` (paren or bare argument list). */
function rubyStmt(s: TokenStream, blocks: ReadonlyMap<number, number>, head: number, to: number): RubyStmt {
  let j = head + 1
  let args: Span[] = []
  if (isP(s, j, '(') && s.toks[j]!.line === s.toks[head]!.line && matchOf(s, j) > 0) { args = argSpans(s, j); j = afterClose(s, j) } else {
    let start = j
    for (; j < to; j++) {
      const t = s.toks[j]!
      if ((t.first && !isP(s, j - 1, ',') && !isP(s, j - 1, '=>') && !isP(s, j - 1, '\\')) || isId(s, j, 'do')) break
      if (t.kind === 'punct' && matchOf(s, j) > j) { j = matchOf(s, j); continue }
      if (isP(s, j, ',')) { if (j > start) args.push({ s: start, e: j }); start = j + 1 }
    }
    if (j > start) args.push({ s: start, e: j })
  }
  const end = isId(s, j, 'do') ? blocks.get(j) : undefined
  return end === undefined ? { head, args, body: null, next: j } : { head, args, body: { s: j + 1, e: end }, next: end + 1 }
}

/** Positional args + keyed options (`only: [...]`, `to: 'c#a'`) of a statement. */
function splitOpts(s: TokenStream, args: readonly Span[]): { pos: Span[]; opts: Map<string, Span> } {
  const pos: Span[] = []
  const opts = new Map<string, Span>()
  for (const a of args) {
    const kv = keyedArg(s, a)
    if (kv.key !== null && s.toks[a.s]!.kind === 'id') opts.set(kv.key, kv.value)
    else if (isP(s, a.s, '{') || isP(s, a.s, '(')) for (const inner of argSpans(s, a.s)) { const k2 = keyedArg(s, inner); if (k2.key !== null) opts.set(k2.key, k2.value) }
    else pos.push(a)
  }
  return { pos, opts }
}

interface RailsRes { readonly base: readonly string[]; readonly idSeg: string | null; readonly controller: string }
interface RailsCtx { readonly mount: readonly string[]; readonly module: readonly string[]; readonly guards: readonly string[]; readonly inner: readonly string[]; readonly res?: RailsRes }

function railsHandler(ctx: RailsCtx, controllerPath: string, member: string): PolyRef {
  const segs = controllerPath.split('/').filter(p => p.length > 0)
  const module = [...ctx.module, ...segs.slice(0, Math.max(0, segs.length - 1))].join('/')
  return { name: `${camel(segs[segs.length - 1] ?? '')}Controller`, ...(module ? { module } : {}), member }
}

function railsVerb(s: TokenStream, st: RubyStmt, ctx: RailsCtx, facts: PolyFileFacts): void {
  const head = s.toks[st.head]!.text
  const { pos, opts } = splitOpts(s, st.args)
  const first = pos[0]
  let path: string | null = head === 'root' ? '' : first ? strOf(s, first) : null
  let to = opts.get('to') ? strOf(s, opts.get('to')!) : null
  if (first && s.toks[first.s]!.kind === 'str' && isP(s, first.s + 1, '=>')) { path = s.toks[first.s]!.text; to = strOf(s, { s: first.s + 2, e: first.e }) }
  if (head === 'root' && first && to === null) to = strOf(s, first)
  if (path === null) return
  const optStr = (k: string): string | null => (opts.get(k) ? strOf(s, opts.get(k)!) : null)
  let controller: string | null = null, action: string | null = null
  if (to !== null && to.includes('#')) [controller, action] = [to.slice(0, to.indexOf('#')), to.slice(to.indexOf('#') + 1)]
  else if (optStr('controller') !== null) [controller, action] = [optStr('controller'), optStr('action') ?? path]
  else if (ctx.res && first && s.toks[first.s]!.kind === 'sym') [controller, action] = [ctx.res.controller, path]
  else if (to === null) { const segs = path.split('/').filter(p => p.length > 0 && !p.startsWith(':')); if (segs.length > 0) [controller, action] = [segs[0]!, segs.slice(1).join('_') || 'index'] }
  const via = opts.get('via') ? literalsIn(s, opts.get('via')!).map(m => (m === 'all' ? 'ALL' : m.toUpperCase())) : []
  const methods = head === 'match' ? (via.length > 0 ? via : ['ALL']) : head === 'root' ? ['GET'] : [head.toUpperCase()]
  const handler = controller !== null && action !== null ? railsHandler(ctx, controller, action) : undefined
  for (const method of methods) {
    facts.routes.push({ unit: null, framework: 'rails', method, path: joinPieces([...ctx.inner, path]), line: s.toks[st.head]!.line, guards: ctx.guards, slots: [], proven: true, mountChain: ctx.mount, ...(handler ? { handler } : {}) })
  }
}

function railsResources(s: TokenStream, st: RubyStmt, ctx: RailsCtx, facts: PolyFileFacts, walk: (body: Span, c: RailsCtx) => void): void {
  const plural = s.toks[st.head]!.text === 'resources'
  const { pos, opts } = splitOpts(s, st.args)
  const list = (k: string): string[] | null => (opts.get(k) ? literalsIn(s, opts.get(k)!) : null)
  const one = (k: string): string | null => (opts.get(k) ? strOf(s, opts.get(k)!) : null)
  for (const name of pos.map(a => strOf(s, a)).filter((n): n is string => n !== null)) {
    const base = [...ctx.inner, one('path') ?? name]
    const controller = one('controller') ?? (plural ? name : `${name}s`)
    const idSeg = plural ? `:${one('param') ?? 'id'}` : null
    for (const r of expandResource(RAILS_ACTIONS, joinPieces(base), idSeg, keepFilter(list('only'), list('except')))) {
      facts.routes.push({ unit: null, framework: 'rails', method: r.method, path: r.path, line: s.toks[st.head]!.line, guards: ctx.guards, slots: [], proven: true, mountChain: ctx.mount, handler: railsHandler(ctx, controller, r.action) })
    }
    if (st.body) walk(st.body, { ...ctx, inner: plural ? [...base, `:${singular(name)}_id`] : base, res: { base, idSeg, controller } })
  }
}

function railsRoutes(s: TokenStream, blocks: ReadonlyMap<number, number>, facts: PolyFileFacts): void {
  const walk = (range: Span, ctx: RailsCtx): void => {
    for (let i = range.s; i < range.e;) {
      const t = s.toks[i]!
      if (t.kind !== 'id' || !(t.first || isP(s, i - 1, ';')) || t.text === 'end') { i++; continue }
      const st = rubyStmt(s, blocks, i, range.e)
      i = Math.max(st.next, i + 1)
      const head = t.text
      const { pos, opts } = splitOpts(s, st.args)
      const named = (k: string): string | null => (opts.get(k) ? strOf(s, opts.get(k)!) : null)
      if (RAILS_VERBS.has(head)) railsVerb(s, st, ctx, facts)
      else if (head === 'resources' || head === 'resource') railsResources(s, st, ctx, facts, walk)
      else if (!st.body) continue
      else if (s.toks.slice(st.head, st.body.s).some(x => x.kind === 'id' && x.text === 'draw')) walk(st.body, ctx)
      else if (head === 'namespace') { const n = pos[0] ? strOf(s, pos[0]) ?? '' : ''; walk(st.body, { ...ctx, mount: [...ctx.mount, named('path') ?? n], module: [...ctx.module, named('module') ?? n] }) }
      else if (head === 'scope') {
        const p = pos[0] ? strOf(s, pos[0]) : named('path')
        const m = named('module')
        walk(st.body, { ...ctx, mount: p !== null ? [...ctx.mount, p] : ctx.mount, module: m !== null ? [...ctx.module, m] : ctx.module })
      } else if ((head === 'member' || head === 'collection') && ctx.res) walk(st.body, { ...ctx, inner: head === 'member' && ctx.res.idSeg ? [...ctx.res.base, ctx.res.idSeg] : ctx.res.base })
      else walk(st.body, { ...ctx, guards: [...ctx.guards, st.args.length > 0 ? `${head}(${st.args.map(a => textOf(s, a)).join(', ')})` : head] })
    }
  }
  walk({ s: 0, e: s.toks.length }, { mount: [], module: [], guards: [], inner: [] })
}

function rubyControllers(s: TokenStream, blocks: ReadonlyMap<number, number>, facts: PolyFileFacts): void {
  s.toks.forEach((t, i) => {
    const end = blocks.get(i)
    if (t.kind !== 'id' || t.text !== 'class' || end === undefined) return
    let j = i + 1, name = '', parent = ''
    for (; j < end && !s.toks[j]!.first && !isP(s, j, '<'); j++) if (isId(s, j)) name = s.toks[j]!.text
    // The superclass keeps its constant path (`Api::V1::BaseController`) so the linker can disambiguate same-named bases.
    if (isP(s, j, '<')) {
      for (j++; j < end && !s.toks[j]!.first; j++) {
        if (isId(s, j)) parent = parent && isP(s, j - 1, '::') ? `${parent}::${s.toks[j]!.text}` : s.toks[j]!.text
      }
    }
    const guards: PolyScopedGuard[] = []
    for (let k = j; k < end; k++) {
      if (!isId(s, k) || !s.toks[k]!.first || !RUBY_BEFORE_HOOKS.has(s.toks[k]!.text)) continue
      const { pos, opts } = splitOpts(s, rubyStmt(s, blocks, k, end).args)
      const list = (key: string): string[] | undefined => (opts.get(key) ? literalsIn(s, opts.get(key)!) : undefined)
      for (const g of pos.map(a => strOf(s, a)).filter((n): n is string => n !== null)) {
        guards.push({ guard: g, ...(list('only') ? { only: list('only') } : {}), ...(list('except') ? { except: list('except') } : {}), ...(s.toks[k]!.text.startsWith('skip_') ? { skip: true } : {}) })
      }
    }
    const members: Record<string, number> = {}
    for (let k = j; k < end; k++) {
      if (isId(s, k, 'def') && s.toks[k]!.first && isId(s, k + 1) && !isP(s, k + 2, '.')) members[s.toks[k + 1]!.text] ??= s.toks[k]!.line
    }
    if (name) facts.handlers.push({ name, parents: parent ? [parent] : [], guards, members })
  })
}

function extractRuby(_file: string, s: TokenStream): PolyFileFacts {
  const facts = emptyFacts()
  const blocks = rubyBlocks(s)
  if (s.toks.some((t, i) => t.kind === 'id' && t.text === 'draw' && isP(s, i - 1, '.') && isId(s, i - 2, 'routes'))) railsRoutes(s, blocks, facts)
  rubyControllers(s, blocks, facts)
  return facts
}

// ---------------------------------------------------------------- PHP / Laravel

const PHP_SEPS: readonly string[] = ['::', '->']
const LARAVEL_VERBS: ReadonlySet<string> = new Set([...HTTP_VERBS, 'any', 'match'])
interface LaravelCtx { readonly mount: readonly string[]; readonly guards: readonly string[]; readonly controller: string | null; readonly proven: boolean }

/** `Foo::class` / `'App\Foo'` / `'Foo@bar'` controller reference in a span. */
function phpClassRef(s: TokenStream, a: Span): string | null {
  for (let k = a.s; k + 1 < a.e; k++) if (isP(s, k, '::') && isId(s, k + 1, 'class') && isId(s, k - 1)) return s.toks[k - 1]!.text
  const str = strOf(s, a)
  return str === null ? null : lastSeg(str.includes('@') ? str.slice(0, str.indexOf('@')) : str, '\\')
}

function laravelHandler(s: TokenStream, a: Span | undefined, ctx: LaravelCtx): PolyRef | undefined {
  if (!a) return undefined
  if (isP(s, a.s, '[')) {
    const [cls, method] = argSpans(s, a.s)
    const name = cls ? phpClassRef(s, cls) : null
    const member = method ? strOf(s, method) : null
    return name ? { name, ...(member ? { member } : {}) } : undefined
  }
  const str = strOf(s, a)
  if (str !== null && str.includes('@')) return { name: lastSeg(str.slice(0, str.indexOf('@')), '\\'), member: str.slice(str.indexOf('@') + 1) }
  if (str !== null && ctx.controller !== null) return { name: ctx.controller, member: str }
  const invokable = phpClassRef(s, a)
  return invokable !== null && str === null ? { name: invokable, member: '__invoke' } : undefined
}

function laravelChain(s: TokenStream, calls: readonly Chained[], ctx: LaravelCtx, facts: PolyFileFacts, walk: (body: Span, c: LaravelCtx) => void): void {
  const mount = [...ctx.mount], guards = [...ctx.guards]
  let controller = ctx.controller, primary: Chained | null = null, group: Chained | null = null, only: string[] | null = null, except: string[] | null = null
  for (const c of calls) {
    const args = argSpans(s, c.open)
    if (c.name === 'prefix' && args[0]) mount.push(strOf(s, args[0]) ?? '')
    else if (c.name === 'middleware') guards.push(...args.flatMap(a => literalsIn(s, a)))
    else if (c.name === 'controller' && args[0]) controller = phpClassRef(s, args[0])
    else if (c.name === 'only' || c.name === 'except') { const l = args.flatMap(a => literalsIn(s, a)); if (c.name === 'only') only = l; else except = l }
    else if (c.name === 'group') group = c
    else if (LARAVEL_VERBS.has(c.name) || c.name === 'resource' || c.name === 'apiResource') primary ??= c
  }
  if (group) {
    const args = argSpans(s, group.open)
    if (args.length > 1 && isP(s, args[0]!.s, '[')) {
      for (const kv of argSpans(s, args[0]!.s).map(a => keyedArg(s, a))) {
        if (kv.key === 'prefix') mount.push(strOf(s, kv.value) ?? '')
        else if (kv.key === 'middleware') guards.push(...literalsIn(s, kv.value))
      }
    }
    const last = args[args.length - 1]
    const brace = last ? s.toks.findIndex((t, k) => k >= last.s && k < last.e && t.kind === 'punct' && t.text === '{') : -1
    if (brace >= 0 && matchOf(s, brace) > brace) walk({ s: brace + 1, e: matchOf(s, brace) }, { mount, guards, controller, proven: ctx.proven })
    return
  }
  if (!primary) return
  const args = argSpans(s, primary.open)
  const at = { mountChain: mount, guards, slots: [], line: primary.line, unit: null, framework: 'laravel' as const }
  if (primary.name === 'resource' || primary.name === 'apiResource') {
    const name = args[0] ? strOf(s, args[0]) : null
    const cls = args[1] ? phpClassRef(s, args[1]) : null
    if (name === null) return
    const segs = name.split('.')
    const leaf = segs[segs.length - 1]!
    const base = joinPieces([...segs.slice(0, segs.length - 1).map(p => `${p}/{${singular(p)}}`), leaf])
    const api = primary.name === 'apiResource'
    for (const r of expandResource(LARAVEL_ACTIONS, base, `{${singular(leaf)}}`, a => keepFilter(only, except)(a) && !(api && (a === 'create' || a === 'edit')))) {
      facts.routes.push({ ...at, method: r.method, path: r.path, proven: ctx.proven, ...(cls ? { handler: { name: cls, member: r.action } } : {}) })
    }
    return
  }
  const isMatch = primary.name === 'match'
  const pathArg = args[isMatch ? 1 : 0]
  const path = pathArg ? strOf(s, pathArg) : null
  const methods = isMatch && args[0] ? literalsIn(s, args[0]).map(m => m.toUpperCase()) : [primary.name === 'any' ? 'ALL' : primary.name.toUpperCase()]
  const handler = laravelHandler(s, args[isMatch ? 2 : 1], { ...ctx, controller })
  for (const method of methods) facts.routes.push({ ...at, method, path: path ?? '', proven: ctx.proven && path !== null, ...(handler ? { handler } : {}) })
}

function phpControllers(s: TokenStream, facts: PolyFileFacts): void {
  s.toks.forEach((t, i) => {
    if (t.kind !== 'id' || t.text !== 'class' || !isId(s, i + 1) || isId(s, i + 1, 'extends') || isP(s, i - 1, '::')) return
    let j = i + 2, parent = '', inExtends = false
    for (; j < s.toks.length && !isP(s, j, '{'); j++) {
      if (isId(s, j, 'extends') || isId(s, j, 'implements')) inExtends = s.toks[j]!.text === 'extends'
      else if (inExtends && isId(s, j)) parent = s.toks[j]!.text
    }
    const end = matchOf(s, j)
    const guards: PolyScopedGuard[] = []
    for (let k = j; k < end; k++) {
      if (!(isId(s, k, '$this') && isP(s, k + 1, '->') && isId(s, k + 2, 'middleware') && isP(s, k + 3, '('))) continue
      const { calls } = chainCalls(s, afterClose(s, k + 3), ['->'])
      const scope = (n: string): string[] | undefined => { const c = calls.find(x => x.name === n); return c ? argSpans(s, c.open).flatMap(a => literalsIn(s, a)) : undefined }
      for (const g of argSpans(s, k + 3).flatMap(a => literalsIn(s, a))) guards.push({ guard: g, ...(scope('only') ? { only: scope('only') } : {}), ...(scope('except') ? { except: scope('except') } : {}) })
    }
    facts.handlers.push({ name: s.toks[i + 1]!.text, parents: parent ? [parent] : [], guards })
  })
}

function extractPhp(file: string, s: TokenStream): PolyFileFacts {
  const facts = emptyFacts()
  const walk = (range: Span, ctx: LaravelCtx): void => {
    for (let i = range.s; i < range.e;) {
      if (!(isId(s, i, 'Route') && isP(s, i + 1, '::'))) { i++; continue }
      const { calls, end } = chainCalls(s, i + 1, PHP_SEPS)
      laravelChain(s, calls, ctx, facts, walk)
      i = Math.max(end, i + 1)
    }
  }
  const api = file === 'routes/api.php' || file.endsWith('/routes/api.php')
  walk({ s: 0, e: s.toks.length }, api ? { mount: ['api'], guards: ['api'], controller: null, proven: false } : { mount: [], guards: [], controller: null, proven: true })
  phpControllers(s, facts)
  return facts
}

// ---------------------------------------------------------------- Rust / Axum + Actix

interface RustFn { readonly name: string; readonly attrs: ReadonlyArray<{ readonly name: string; readonly open: number }>; readonly params: Span; readonly body: Span }

function rustFns(s: TokenStream): RustFn[] {
  const fns: RustFn[] = []
  let pending: Array<{ name: string; open: number }> = []
  for (let i = 0; i < s.toks.length; i++) {
    if (isP(s, i, '#') && isP(s, i + 1, '[') && matchOf(s, i + 1) > 0) {
      const end = matchOf(s, i + 1)
      let name = '', open = -1
      for (let k = i + 2; k < end && open < 0; k++) if (isId(s, k)) name = s.toks[k]!.text; else if (isP(s, k, '(')) open = k
      pending.push({ name, open })
      i = end
    } else if (isId(s, i, 'fn') && isId(s, i + 1)) {
      let j = i + 2, params: Span | null = null
      for (; j < s.toks.length && !isP(s, j, '{') && !isP(s, j, ';'); j++) if (isP(s, j, '(') && matchOf(s, j) > j) { params ??= { s: j + 1, e: matchOf(s, j) }; j = matchOf(s, j) }
      if (isP(s, j, '{') && matchOf(s, j) > j) fns.push({ name: s.toks[i + 1]!.text, attrs: pending, params: params ?? { s: j, e: j }, body: { s: j + 1, e: matchOf(s, j) } })
      pending = []
    } else if (isP(s, i, ';') || isP(s, i, '}')) pending = []
  }
  return fns
}

/** `f()` / `module::f()` / `f` -> `{ name: 'f', module }`. */
function rustRef(s: TokenStream, a: Span): PolyRef | null {
  const ids: string[] = []
  for (let k = a.s; k < a.e && !isP(s, k, '('); k++) if (isId(s, k)) ids.push(s.toks[k]!.text); else if (!isP(s, k, '::') && !isP(s, k, '&')) return null
  const name = ids.pop()
  return name ? { name, ...(ids.length > 0 ? { module: ids.join('::') } : {}) } : null
}

const LAYER_FNS: ReadonlySet<string> = new Set(['from_fn', 'from_fn_with_state', 'from_fn_with_state_arc', 'from_extractor', 'from_extractor_with_state'])
/** Middleware text: `from_fn(auth)` -> `auth`, `from_extractor::<T>()` -> `T`, else the callee path (`TraceLayer::new_for_http`). */
function layerGuard(s: TokenStream, a: Span): string {
  for (let k = a.s; k < a.e; k++) {
    if (!isId(s, k) || !LAYER_FNS.has(s.toks[k]!.text)) continue
    if (isP(s, k + 1, '::') && isP(s, k + 2, '<')) { let e = k + 3; while (e < a.e && !isP(s, e, '>')) e++; return textOf(s, { s: k + 3, e }) }
    const last = isP(s, k + 1, '(') ? argSpans(s, k + 1).pop() : undefined
    const ids = last ? s.toks.slice(last.s, last.e).filter(t => t.kind === 'id') : []
    if (ids.length > 0) return ids[ids.length - 1]!.text
  }
  let e = a.s
  while (e < a.e && !isP(s, e, '(')) e++
  return textOf(s, { s: a.s, e })
}

/** Methods of an Axum method router (`get(h).post(h2)`, `on(MethodFilter::PUT, h)`, `any(h)`) or Actix `web::get().to(h)`. */
function routeMethods(s: TokenStream, a: Span): string[] {
  const out: string[] = []
  for (let k = a.s; k < a.e; k++) {
    if (!isId(s, k) || !isP(s, k + 1, '(')) continue
    const name = s.toks[k]!.text
    if (HTTP_VERBS.has(name)) out.push(name.toUpperCase())
    else if (name === 'any') out.push('ALL')
    else if (name === 'on') { const f = argSpans(s, k + 1)[0]; const ids = f ? s.toks.slice(f.s, f.e).filter(t => t.kind === 'id') : []; if (ids.length > 0) out.push(ids[ids.length - 1]!.text.toUpperCase()) }
    if (matchOf(s, k + 1) > k) k = matchOf(s, k + 1)
  }
  return out
}

interface RustCtx { readonly s: TokenStream; readonly facts: PolyFileFacts; readonly fw: PolyFramework; readonly fn: string; readonly consumed: Set<number>; seq: number }

/** Index of `Base::new(` / `web::scope(` style constructor call starting a span, or -1. */
function ctorAt(s: TokenStream, a: Span, ty: string, ctor: string): number {
  for (let k = a.s; k + 3 < a.e && k <= a.s + 4; k++) if (isId(s, k, ty) && isP(s, k + 1, '::') && isId(s, k + 2, ctor) && isP(s, k + 3, '(')) return k + 3
  return isId(s, a.s, ctor) && isP(s, a.s + 1, '(') ? a.s + 1 : -1
}

function axumChain(c: RustCtx, unit: string, calls: readonly Chained[]): void {
  const { s, facts } = c
  const items: Array<{ guards: string[]; emit: (guards: string[]) => void }> = []
  for (const call of calls) {
    const args = argSpans(s, call.open)
    if (call.name === 'route' && args[0] && args[1]) {
      const path = strOf(s, args[0])
      for (const method of routeMethods(s, args[1])) items.push({ guards: [], emit: guards => facts.routes.push({ unit, framework: c.fw, method, path: path ?? textOf(s, args[0]!), line: call.line, guards, slots: [], proven: path !== null }) })
    } else if ((call.name === 'nest' && args[0] && args[1]) || (call.name === 'merge' && args[0])) {
      const prefix = call.name === 'nest' ? strOf(s, args[0]!) : ''
      const target = call.name === 'nest' ? args[1]! : args[0]!
      const inline = ctorAt(s, target, 'Router', 'new')
      let child = rustRef(s, target)
      if (inline >= 0) { child = { name: `${c.fn}#nest${c.seq++}` }; c.consumed.add(inline); axumUnit(c, child.name, false, chainCalls(s, afterClose(s, inline), ['.']).calls) }
      if (child) { const ref = child; items.push({ guards: [], emit: guards => facts.mounts.push({ parent: unit, child: ref, prefix: prefix ?? '', guards, proven: prefix !== null }) }) }
    } else if ((call.name === 'layer' || call.name === 'route_layer') && args[0]) {
      const g = layerGuard(s, args[0])
      for (const it of items) it.guards.unshift(g)
    }
  }
  for (const it of items) it.emit(it.guards)
}

function axumUnit(c: RustCtx, name: string, root: boolean, calls: readonly Chained[]): void {
  if (!c.facts.units.some(u => u.name === name)) c.facts.units.push({ name, framework: c.fw, prefix: '', guards: [], root })
  axumChain(c, name, calls)
}

/** Actix service tree: `wrap` applies to the whole unit; `service` / `route` / `configure` attach children. */
function actixChain(c: RustCtx, unit: string, calls: readonly Chained[]): string[] {
  const { s, facts } = c
  const wraps: string[] = []
  for (const call of calls) {
    const args = argSpans(s, call.open)
    const a0 = args[0]
    if ((call.name === 'wrap' || call.name === 'wrap_fn') && a0) wraps.push(layerGuard(s, a0))
    else if (call.name === 'route' && a0 && args[1]) { const path = strOf(s, a0); const ms = routeMethods(s, args[1]); for (const method of ms.length > 0 ? ms : ['ALL']) facts.routes.push({ unit, framework: c.fw, method, path: path ?? '', line: call.line, guards: [], slots: [], proven: path !== null }) }
    else if (call.name === 'configure' && a0) { const ref = rustRef(s, a0); if (ref) facts.mounts.push({ parent: unit, child: ref, prefix: '', guards: [], proven: true }) }
    else if (call.name === 'service' && a0) actixService(c, unit, a0)
  }
  return wraps
}

function actixService(c: RustCtx, unit: string, a: Span): void {
  const { s, facts } = c
  const scope = ctorAt(s, a, 'web', 'scope'), resource = ctorAt(s, a, 'web', 'resource')
  if (scope >= 0) {
    const prefix = argSpans(s, scope)[0], name = `${c.fn}#scope${c.seq++}`
    facts.units.push({ name, framework: c.fw, prefix: '', guards: actixChain(c, name, chainCalls(s, afterClose(s, scope), ['.']).calls), root: false })
    const p = prefix ? strOf(s, prefix) : null
    facts.mounts.push({ parent: unit, child: { name }, prefix: p ?? '', guards: [], proven: p !== null })
  } else if (resource >= 0) {
    const pathArg = argSpans(s, resource)[0], path = pathArg ? strOf(s, pathArg) : null
    const { calls } = chainCalls(s, afterClose(s, resource), ['.'])
    const guards = calls.filter(x => x.name === 'wrap').flatMap(x => argSpans(s, x.open).map(g => layerGuard(s, g)))
    for (const x of calls) {
      const ms = x.name === 'route' ? routeMethods(s, { s: x.open + 1, e: matchOf(s, x.open) }) : []
      for (const method of x.name === 'to' || (x.name === 'route' && ms.length === 0) ? ['ALL'] : ms) facts.routes.push({ unit, framework: c.fw, method, path: path ?? '', line: x.line, guards, slots: [], proven: path !== null })
    }
  } else { const ref = rustRef(s, a); if (ref) facts.mounts.push({ parent: unit, child: ref, prefix: '', guards: [], proven: true }) }
}

function actixAttrRoutes(c: RustCtx, fn: RustFn): void {
  const { s, facts } = c
  for (const attr of fn.attrs) {
    if (attr.open < 0 || !(HTTP_VERBS.has(attr.name) || attr.name === 'route')) continue
    const args = argSpans(s, attr.open)
    const path = args[0] ? strOf(s, args[0]) : null
    const keyed = args.slice(1).map(a => keyedArg(s, a))
    const pick = (k: string): string[] => keyed.filter(kv => kv.key === k).map(kv => strOf(s, kv.value)).filter((v): v is string => v !== null)
    const methods = attr.name === 'route' ? pick('method').map(m => m.toUpperCase()) : [attr.name.toUpperCase()]
    if (!facts.units.some(u => u.name === fn.name)) facts.units.push({ name: fn.name, framework: c.fw, prefix: '', guards: [], root: false })
    for (const method of methods) facts.routes.push({ unit: fn.name, framework: c.fw, method, path: path ?? '', line: s.toks[attr.open]!.line, guards: pick('wrap'), slots: [], proven: path !== null })
  }
}

function extractRust(_file: string, s: TokenStream): PolyFileFacts {
  const facts = emptyFacts()
  const mentions = (id: string): boolean => s.toks.some(t => t.kind === 'id' && t.text === id)
  const fw: PolyFramework | null = mentions('actix_web') ? 'actix' : mentions('axum') ? 'axum' : null
  if (fw === null) return facts
  const consumed = new Set<number>()
  for (const fn of rustFns(s)) {
    const c: RustCtx = { s, facts, fw, fn: fn.name, consumed, seq: 0 }
    const body = s.toks.slice(fn.body.s, fn.body.e)
    if (fw === 'actix') {
      actixAttrRoutes(c, fn)
      const cfg = s.toks.slice(fn.params.s, fn.params.e).some(t => t.kind === 'id' && t.text === 'ServiceConfig') ? s.toks[fn.params.s] : undefined
      for (let k = fn.body.s; k < fn.body.e; k++) {
        const app = isId(s, k, 'App') && isP(s, k + 1, '::') && isId(s, k + 2, 'new') && isP(s, k + 3, '(')
        const viaCfg = cfg !== undefined && cfg.kind === 'id' && isId(s, k, cfg.text) && isP(s, k + 1, '.') && !isP(s, k - 1, '.')
        if (!app && !viaCfg) continue
        const { calls, end } = chainCalls(s, app ? afterClose(s, k + 3) : k + 1, ['.'])
        const wraps = actixChain(c, fn.name, calls)
        const existing = facts.units.findIndex(u => u.name === fn.name)
        const prior = existing >= 0 ? facts.units.splice(existing, 1)[0]!.guards : []
        facts.units.push({ name: fn.name, framework: fw, prefix: '', guards: [...prior, ...wraps], root: app })
        k = Math.max(k, end - 1)
      }
      continue
    }
    if (body.some(t => t.kind === 'id' && (t.text === 'serve' || t.text === 'into_make_service'))) {
      for (let k = fn.body.s; k < fn.body.e; k++) if (isId(s, k) && isP(s, k + 1, '(') && !isP(s, k - 1, '.')) { const ref = rustRef(s, { s: k, e: k + 1 }); if (ref) facts.rootRefs.push(ref) }
    }
    for (let k = fn.body.s; k < fn.body.e; k++) {
      if (!(isId(s, k, 'Router') && isP(s, k + 1, '::') && isId(s, k + 2, 'new') && isP(s, k + 3, '(')) || consumed.has(k + 3)) continue
      consumed.add(k + 3)
      axumUnit(c, fn.name, fn.name === 'main', chainCalls(s, afterClose(s, k + 3), ['.']).calls)
    }
  }
  return facts
}

export const RB_PHP_RUST_EXTRACTORS: Readonly<Record<'ruby' | 'php' | 'rust', PolyExtractor>> = { ruby: extractRuby, php: extractPhp, rust: extractRust }
