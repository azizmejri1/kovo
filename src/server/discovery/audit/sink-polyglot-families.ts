/**
 * Lexical polyglot sink families for the `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM).
 *
 * Non-JS entrypoints (Python / Go / Java / Ruby / PHP / Rust controllers, Rails `controller#action` handlers the route
 * IR resolved, JAX-RS / Spring resources) have no TS AST, so their families run over the handler body plus ONE lexical
 * hop into a class the body instantiates or calls (Rails/Zeitwerk constant -> file, Java type -> `Type.java`):
 *   - `dynamic_sql_query`: string-interpolated / concatenated SQL or HQL reaching a query API;
 *   - `template_expression_eval`: caller data reaching an expression / template evaluator;
 *   - outbound SSRF, tenant-context header and step-up omission (the original single-hop pass).
 * Template documents (Velocity `.vm`, FreeMarker `.ftl`, JSP, wiki `.xml` pages with script macros) are their own
 * entrypoints: a request read flowing into an evaluator, a query string, or raw wiki-syntax macro output.
 * Every table is framework / language grammar (API names), never an application noun. Hypotheses are leads.
 */
import * as rsb from '../../run-safety-budgets.ts'
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as dao from './data-access-obligations.ts'
import * as cg from './sink-callgraph-binder.ts'

export type PolyglotSinkKind =
  | 'outbound_ssrf_sink'
  | 'unchecked_tenant_header'
  | 'step_up_factor_omission'
  | 'dynamic_sql_query'
  | 'template_expression_eval'
export interface PolyAt {
  readonly file: string
  readonly depth: number
}
export type PolyEmit = (
  k: PolyglotSinkKind,
  at: PolyAt,
  line: number,
  unbound: readonly string[],
  why: string,
) => void

export const norm = (s: string): string => s.toLowerCase().replace(/[_.-]/g, '')
export const has = (text: string, toks: readonly string[]): boolean =>
  toks.some(t => text.includes(t))
export const URL_GUARD =
  'allowlist allowedhost allowedorigin isallowed validateurl safeurl isprivate ssrf'
    .split(' ')
    .concat('assertpublic hostallow whitelist pinned'.split(' '))
/** Matched against CALLEE names only (a `totpSecret: null` data key is the sink, never the check). */
export const STEP_UP_CALL =
  'totp otp authenticator verifytwofactor verify2fa verifycode reauthenticat'
    .split(' ')
    .concat(
      'verifypassword comparepassword checkpassword bcryptcompare argon2verify stepup webauthn'.split(
        ' ',
      ),
    )
export const FACTOR_KEYS =
  'twofactorenabled mfaenabled totpenabled otpenabled twofactorsecret totpsecret'
    .split(' ')
    .concat('mfasecret otpsecret'.split(' '))
export const isTenantHeader = (name: string, extra: ReadonlySet<string>): boolean => {
  const n = name.toLowerCase()
  const stems = n
    .slice(2)
    .split('-')
    .filter(s => s !== 'id' && s !== 'key')
  const tenant = stems.some(s => dao.TENANT_STEMS.has(s) && s !== 'user')
  return extra.has(n) || (n.startsWith('x-') && stems.length > 0 && stems.length <= 2 && tenant)
}

/** Line-based polyglot membership grammar; every JS/TS path uses the structural deny-gate shapes instead. */
const POLY_MEMBER = 'member access belong assert ensure verify check authoriz can'.split(' ')
export const POLY_OUTBOUND =
  'requests.get( requests.post( requests.put( requests.head( requests.request('
    .split(' ')
    .concat(
      'httpx.get( httpx.post( httpx.request( session.get( client.get( urlopen( http.Get('.split(
        ' ',
      ),
    )
    .concat(
      'http.Post( http.NewRequest( Net::HTTP.get( HTTParty.get( Faraday.get( getForObject( URI.open('.split(
        ' ',
      ),
    )
export const POLY_REQUEST =
  'request.args request.GET request.json request.data request.form request.body params['
    .split(' ')
    .concat('request.POST request.FILES request.query_params'.split(' '))
    .concat(
      'r.URL.Query c.Query( c.PostForm( FormValue( @RequestParam req.query req.body'.split(' '),
    )
/** Query APIs whose string argument is SQL / HQL text (ActiveRecord + Arel, JDBC / JPA / Hibernate, DB-API). */
const RB_QUERY = '.where .order .reorder .having .group .joins .select .pluck .from .find_by_sql'
  .split(' ')
  .concat(
    '.count_by_sql .execute .exec_query .select_all .select_rows .update_all .delete_all'.split(
      ' ',
    ),
  )
  .concat(['Arel.sql'])
const JAVA_QUERY = 'createQuery( createNativeQuery( createSQLQuery( executeQuery( executeUpdate('
  .split(' ')
  .concat(
    'prepareStatement( queryForList( queryForObject( queryForMap( addBatch( .query('.split(' '),
  )
  .concat('.execute( .hql( .xwql('.split(' '))
const PY_QUERY = '.execute( .executemany( .executescript( .raw( text( .extra('.split(' ')
/** Expression / template evaluators (EL / SpEL / OGNL / MVEL / Velocity / FreeMarker / ERB / Jinja / eval). */
const JAVA_EVAL =
  '.evaluate( .eval( parseExpression( createValueExpression( createMethodExpression('
    .split(' ')
    .concat('.interpret( Ognl.getValue( MVEL.eval( MVEL.compileExpression('.split(' '))
    .concat(['new Template('])
    .concat('.parseContent( .parseGroovyFromString( .renderText('.split(' '))
const RB_EVAL = 'eval( instance_eval( class_eval( ERB.new( Template.parse( .constantize'
  .split(' ')
  .concat(['render inline:'])
const PY_EVAL = 'eval( exec( render_template_string( Template( .from_string('.split(' ')
/** Sanitizing conversions inside an interpolation (`#{id.to_i}`, `quote(x)`): the value is no longer SQL text. */
const SQL_SANITIZE = '.to_i .to_f .to_d .to_r Integer( Float( quote sanitize'.split(' ')
const TEMPLATE_EXTS: ReadonlySet<string> = new Set(['.vm', '.ftl', '.jsp', '.xml'])
/** Script-capable template markers (a plain `.xml` config / build file carries none of them). */
const TEMPLATE_SCRIPT = '{{velocity {{groovy {{python #set #if( #foreach <#assign <#if <% ${'.split(
  ' ',
)
const TEMPLATE_REQUEST = '$request. $!request. ${request. $!{request. request.getParameter('
  .split(' ')
  .concat(['RequestParameters'])
const TEMPLATE_EVAL = '#evaluate( .evaluate( .parseContent( .renderText( ?eval ?interpret'
  .split(' ')
  .concat('.getRenderedContent( .parseGroovyFromString( {{groovy {{python'.split(' '))
const TEMPLATE_QUERY = '.hql( .xwql( .sql( .createQuery( .search( .searchDocuments('.split(' ')
const TEMPLATE_ESCAPE =
  'escapetool .escape( $services.rendering.escape .xml( .url( urlencode'.split(' ')

const ALL_CAPS = /^[A-Z][A-Z0-9_]*$/
const callAt = (line: string, call: string): number => {
  const i = line.indexOf(call)
  if (i < 0) return -1
  const next = line[i + call.length] ?? ''
  // `.select` must not match `.select_all`; a paren-less Ruby call takes a space before its argument.
  return call.endsWith('(') || call.endsWith(':') || next === '(' || next === ' ' ? i : -1
}
const firstSink = (line: string, calls: readonly string[]): string | undefined =>
  calls.find(c => callAt(line, c) >= 0)
/** The call's own argument text: the balanced `(...)` slice (a chained `.bindValue(x)` is not the argument). */
const argOf = (line: string, call: string): string => {
  const end = callAt(line, call) + call.length
  const open = call.endsWith('(') ? end - 1 : line[end] === '(' ? end : -1
  return open >= 0 ? dao.balancedSlice(line, open) || line.slice(open + 1) : line.slice(end)
}
const lineIdents = (text: string): string[] =>
  dao.identifiersIn(text).filter(id => !ALL_CAPS.test(id))

/**
 * Handler body from its declaration line: leading annotations / decorators are part of the declaration, and the body
 * ends at the next declaration opener at or above the declaration's indentation (else EOF).
 */
export function handlerBody(lines: readonly string[], start: number): readonly string[] {
  const indent = (l: string): number => l.length - l.trimStart().length
  const opener = /^\s*(?:def |func |public |private |@|class |end\b|})/
  let sig = start
  while (sig < lines.length - 1 && /^\s*@/.test(lines[sig]!)) sig += 1
  for (let i = sig + 1; i < lines.length; i += 1) {
    if (
      lines[i]!.trim() &&
      indent(lines[i]!) <= indent(lines[start] ?? '') &&
      opener.test(lines[i]!)
    )
      return lines.slice(start, i)
  }
  return lines.slice(start)
}

/** Statement text from line `k` through continuation lines (an open bracket, a Go `.Where(..)` chain). */
export function statementAt(body: readonly string[], k: number): string {
  let text = body[k]!
  let depth = (text.match(/[([{]/g)?.length ?? 0) - (text.match(/[)\]}]/g)?.length ?? 0)
  for (let j = k + 1; j < body.length && (depth > 0 || /^\s*\./.test(body[j]!)); j += 1) {
    text += ` ${body[j]!.trim()}`
    depth += (body[j]!.match(/[([{]/g)?.length ?? 0) - (body[j]!.match(/[)\]}]/g)?.length ?? 0)
  }
  return text
}

/** Argument text of the outbound call whose `sink` token (ending in `(`) sits at `at` of `stmt` (multi-line calls whole). */
export function outboundArgs(stmt: string, at: number, sink: string): string {
  const open = at + sink.length - 1
  return dao.balancedSlice(stmt, open) || (stmt.slice(open + 1).split(')')[0] ?? '')
}

/** Sink token at an identifier boundary (`redis_client.get(` is no `client.get(`); a Django `request.session` is no HTTP session. */
export const outboundAt = (line: string, sink: string): number => {
  for (let at = line.indexOf(sink); at >= 0; at = line.indexOf(sink, at + 1)) {
    const prev = at > 0 ? line[at - 1]! : ' '
    const head = line.slice(0, at)
    // `urllib.request.urlopen(` is the stdlib fetcher, not a Django request attribute.
    if (!/\w/.test(prev) && (!head.endsWith('request.') || head.endsWith('urllib.request.')))
      return at
  }
  return -1
}

type Lang = 'ruby' | 'java' | 'python' | 'other'
const langOf = (rel: string): Lang =>
  rel.endsWith('.rb')
    ? 'ruby'
    : rel.endsWith('.java') || rel.endsWith('.kt')
      ? 'java'
      : rel.endsWith('.py')
        ? 'python'
        : 'other'

/** Unsafe identifiers interpolated into a Ruby string (`#{x}`); sanitized / constant interpolations excluded. */
function rubyInterpolated(text: string): string[] {
  const out: string[] = []
  for (const m of text.matchAll(/#\{([^}]*)\}/g)) {
    const inner = m[1]!.trim()
    // `:value_#{i}` names a bind placeholder; the value itself is bound, never spliced into the SQL text.
    if (!inner || has(inner, SQL_SANITIZE) || /:\w*$/.test(text.slice(0, m.index))) continue
    out.push(...lineIdents(inner))
  }
  return out
}
/** Identifiers concatenated onto a string literal (`"..." + x`, `x + "..."`) or formatted into one. */
function concatenated(text: string, lang: Lang): string[] {
  if (lang === 'python') {
    const f = /\bf["']/.test(text) ? [...text.matchAll(/\{([^}]*)\}/g)].map(m => m[1]!) : []
    const fmt = /["']\s*%|\.format\(/.test(text)
      ? [text.slice(text.search(/["']\s*%|\.format\(/))]
      : []
    return [...f, ...fmt].flatMap(lineIdents)
  }
  const out: string[] = []
  for (const m of text.matchAll(/["']\s*\+\s*([A-Za-z_][\w.]*)/g)) out.push(m[1]!.split('.')[0]!)
  for (const m of text.matchAll(/([A-Za-z_][\w.]*)(?:\([^)]*\))?\s*\+\s*["']/g))
    out.push(m[1]!.split('.')[0]!)
  if (text.includes('String.format(')) out.push(...lineIdents(argOf(text, 'String.format(')))
  return out.filter(id => !ALL_CAPS.test(id))
}

interface ScopeSite {
  readonly kind: 'dynamic_sql_query' | 'template_expression_eval'
  readonly line: number
  readonly unbound: readonly string[]
  readonly sink: string
}

/**
 * SQL / eval sites of one lexical scope (handler body or a 1-hop class file): string-built query text (direct
 * interpolation, or a variable assembled by interpolation / concatenation / `StringBuilder.append`) reaching a query
 * API, and caller data (`callerNames`, request reads, `params`) reaching an evaluator.
 */
interface ScopeScan {
  readonly sites: readonly ScopeSite[]
  /** SQL-shaped interpolations (`"... '#{v}'"`, `"SELECT ... #{v}"`) wherever they flow (method returns, ivars). */
  readonly fragments: readonly ScopeSite[]
  /** A query API in this scope takes non-literal SQL text (`.where(@query_string)`, `.order(sort)`). */
  readonly dynamicSink: boolean
}
const SQL_FRAGMENT = [/'#\{[^}]+\}'/, /\b(?:SELECT|WHERE|LIKE|ILIKE)\b[^"]*#\{/]

function scopeSites(
  lines: readonly string[],
  base: number,
  lang: Lang,
  callerNames: ReadonlySet<string>,
): ScopeScan {
  if (lang === 'other') return { sites: [], fragments: [], dynamicSink: false }
  const query = lang === 'ruby' ? RB_QUERY : lang === 'java' ? JAVA_QUERY : PY_QUERY
  const evals = lang === 'ruby' ? RB_EVAL : lang === 'java' ? JAVA_EVAL : PY_EVAL
  const built = new Map<string, string[]>()
  const caller = new Set(callerNames)
  const assigned = /^\s*(?:[\w<>[\],]+\s+)?(@?[A-Za-z_]\w*)\s*(?:\+=|<<|=)(?!=)/
  const builds = (text: string): string[] =>
    lang === 'ruby' ? rubyInterpolated(text) : concatenated(text, lang)
  const out: ScopeSite[] = []
  const fragments: ScopeSite[] = []
  let dynamicSink = false
  let heredoc: { readonly v: string; readonly end: string } | undefined
  lines.forEach((l, k) => {
    if (heredoc) {
      if (l.trim() === heredoc.end) heredoc = undefined
      else if (rubyInterpolated(l).length)
        built.set(heredoc.v, [...(built.get(heredoc.v) ?? []), ...rubyInterpolated(l)])
      return
    }
    const v = assigned.exec(l)?.[1]
    const doc = lang === 'ruby' ? /=\s*<<[~-]?['"]?([A-Z_]+)/.exec(l) : null
    if (v && doc) heredoc = { v, end: doc[1]! }
    const appended = lang === 'java' ? /([A-Za-z_]\w*)\.append\(([^)]*)\)/.exec(l) : null
    if (appended) {
      const ids = lineIdents(appended[2]!).filter(id => !appended[2]!.trim().startsWith('"'))
      if (ids.length) built.set(appended[1]!, [...(built.get(appended[1]!) ?? []), ...ids])
    }
    const pieces = builds(l)
    const fromBuilt = dao.identifiersIn(l).flatMap(id => built.get(id) ?? [])
    if (v && !doc && (pieces.length || fromBuilt.length)) built.set(v, [...pieces, ...fromBuilt])
    if (v && (has(l, POLY_REQUEST) || dao.identifiersIn(l).some(id => caller.has(id))))
      caller.add(v)
    const fragment =
      lang === 'ruby' && SQL_FRAGMENT.some(re => re.test(l)) ? rubyInterpolated(l) : []
    if (fragment.length)
      fragments.push({
        kind: 'dynamic_sql_query',
        line: base + k,
        unbound: fragment,
        sink: 'SQL text',
      })
    const q = firstSink(l, query)
    if (q) {
      const arg = argOf(l, q)
      dynamicSink ||= /^\s*@?[A-Za-z_][\w.]*\s*(?:[,)]|$)/.test(arg)
      const direct = builds(arg)
      const viaVar = dao.identifiersIn(arg).flatMap(id => built.get(id) ?? [])
      const unbound = [...new Set([...direct, ...viaVar])]
      if (unbound.length) out.push({ kind: 'dynamic_sql_query', line: base + k, unbound, sink: q })
    }
    const e = firstSink(l, evals)
    if (e) {
      const arg = argOf(l, e)
      const names = dao.identifiersIn(arg).filter(id => caller.has(id))
      const req = has(arg, POLY_REQUEST) || (lang === 'ruby' && arg.includes('params'))
      if (names.length || req)
        out.push({
          kind: 'template_expression_eval',
          line: base + k,
          unbound: names.length ? names : ['request'],
          sink: e,
        })
    }
  })
  return { sites: out, fragments, dynamicSink }
}

/** Caller-bound parameter names of a Java / Python / Ruby signature (`String expr` -> `expr`; `self` excluded). */
function signatureParams(body: readonly string[]): Set<string> {
  // The declaration's own parameter list opens on its first non-annotation line (`def show` has none).
  const at = body.findIndex(l => !/^\s*@/.test(l))
  const head = at < 0 ? -1 : (body[at] ?? '').indexOf('(')
  if (head < 0) return new Set()
  const text = body.slice(at).join('\n')
  const sig = dao.balancedSlice(text, head)
  const names = sig.split(',').map(p => {
    const ids = dao.identifiersIn(p.replace(/@\w+(?:\([^)]*\))?/g, '').split('=')[0] ?? '')
    return ids[ids.length - 1] ?? ''
  })
  return new Set(names.filter(n => n && n !== 'self' && n !== 'cls'))
}

/**
 * The 1-hop class files a handler body reaches lexically: Ruby constants instantiated / called (`A::BService.new`
 * -> `a/b_service.rb`, Zeitwerk naming) and Java types constructed / statically called / declared (`Type.java`).
 */
function hopFiles(
  body: readonly string[],
  lang: Lang,
  files: ReadonlyMap<string, string>,
  self: string,
): string[] {
  const text = body.join('\n')
  const want = new Set<string>()
  if (lang === 'ruby') {
    const consts = [...text.matchAll(/\b([A-Z]\w*(?:::[A-Z]\w*)*)\.(?:new|call|perform)\b/g)]
    return rubyConstFiles(
      consts.map(m => m[1]!),
      files,
      self,
    )
  } else if (lang === 'java') {
    for (const m of text.matchAll(/\b(?:new\s+)?([A-Z]\w+)\s*(?:\(|\.\w+\(|\s+[a-z]\w*\s*[=;])/g))
      want.add(`/${m[1]}.java`)
  }
  if (!want.size) return []
  return [...files.keys()].filter(
    f => f !== self && [...want].some(w => f.endsWith(w) || f === w.slice(1)),
  )
}

/** Zeitwerk constant -> file (`A::BService` -> `a/b_service.rb`; the bare leaf as a fallback suffix). */
function rubyConstFiles(
  consts: readonly string[],
  files: ReadonlyMap<string, string>,
  self: string,
): string[] {
  const want = new Set<string>()
  for (const c of consts) {
    const snake = c
      .split('::')
      .filter(Boolean)
      .map(seg => seg.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase())
    want.add(`/${snake.join('/')}.rb`)
    want.add(`/${snake[snake.length - 1]}.rb`)
  }
  return [...files.keys()].filter(f => f !== self && [...want].some(w => f.endsWith(w)))
}

/** A Ruby hop class plus its superclass and included modules (one object: the same instance state). */
function rubyLineage(rel: string, files: ReadonlyMap<string, string>): string[] {
  const text = files.get(rel) ?? ''
  const parent = /^\s*class\s+[\w:]+\s*<\s*:{0,2}([A-Z][\w:]*)/m.exec(text)?.[1]
  const mixins = [...text.matchAll(/^\s*include\s+:{0,2}([A-Z][\w:]*)/gm)].map(m => m[1]!)
  return [rel, ...rubyConstFiles([...(parent ? [parent] : []), ...mixins], files, rel)]
}

/**
 * Lexical pass over a polyglot entrypoint (handler body + one class hop): outbound SSRF, tenant header, step-up,
 * dynamic SQL and expression evaluation. Returns false when the handler body is not in the index (unresolved).
 */
export function polyglotEntry(
  rec: RouteGuardIRRecord,
  name: string,
  files: ReadonlyMap<string, string>,
  extra: ReadonlySet<string>,
  emit: PolyEmit,
): boolean {
  const file = rec.handler?.file ?? rec.sourceFile
  const text = files.get(file)
  if (text === undefined) return false
  const start = (rec.handler?.line ?? rec.line) - 1
  const body = handlerBody(text.split('\n'), start)
  const at = { file, depth: 0 }
  const lang = langOf(file)
  const lower = norm(body.join('\n'))
  const assigned = /^\s*(?:var\s+|let\s+|final\s+)?([A-Za-z_]\w*)\s*:?=/
  const reqVars = new Set(
    body.filter(l => has(l, POLY_REQUEST)).map(l => assigned.exec(l)?.[1] ?? ''),
  )
  body.forEach((l, k) => {
    const sink = POLY_OUTBOUND.find(s => outboundAt(l, s) >= 0)
    const arg = sink ? outboundArgs(statementAt(body, k), outboundAt(l, sink), sink) : ''
    const bound = dao.identifiersIn(arg).filter(id => reqVars.has(id))
    if (sink && !has(lower, URL_GUARD) && (bound.length || has(arg, POLY_REQUEST))) {
      const why = `${sink.slice(0, -1)} in ${name} fetches a caller-supplied URL without a host allowlist`
      emit('outbound_ssrf_sink', at, start + k + 1, bound.length ? bound : ['request'], why)
    }
    for (const m of l.matchAll(/["']([Xx]-[A-Za-z-]+)["']/g)) {
      const v = assigned.exec(l)?.[1]
      const h = m[1]!.toLowerCase()
      if (!isTenantHeader(h, extra) || !/header/i.test(l)) continue
      if (v && body.slice(k + 1).some(x => x.includes(v) && has(norm(x), POLY_MEMBER))) continue
      const why = `${name} reads tenant-context header ${h} without a membership predicate`
      emit('unchecked_tenant_header', at, start + k + 1, [h], why)
    }
  })
  const caller = new Set([...signatureParams(body), ...[...reqVars].filter(Boolean)])
  const own = scopeSites(body, start + 1, lang, caller)
  const sites = own.sites.map(s => ({ ...s, at }))
  for (const hop of hopFiles(body, lang, files, file)) {
    const chain = lang === 'ruby' ? rubyLineage(hop, files) : [hop]
    // A hop class only carries caller data when it is handed request state (`Service.new(params)`).
    if (lang === 'ruby' && !chain.some(f => files.get(f)!.includes('params'))) continue
    const scans = chain.map(f => ({
      f,
      scan: scopeSites(files.get(f)!.split('\n'), 1, langOf(f), caller),
    }))
    const dynamic = scans.some(x => x.scan.dynamicSink)
    for (const { f, scan } of scans) {
      const hopAt = { file: f, depth: 1 }
      sites.push(
        ...[...scan.sites, ...(dynamic ? scan.fragments : [])].map(s => ({ ...s, at: hopAt })),
      )
    }
  }
  for (const s of sites) {
    const what =
      s.kind === 'dynamic_sql_query'
        ? `builds ${s.sink === 'SQL text' ? 'SQL text' : `${s.sink.replace(/[(.]/g, '')} query text`} from ${s.unbound.join(', ')} (interpolation / concatenation)`
        : `passes caller-supplied ${s.unbound.join(', ')} to ${s.sink.replace(/[(.]/g, '')}`
    emit(s.kind, s.at, s.line, s.unbound, `${name} ${what}`)
  }
  const checks = body.filter(l => l.includes('(') && !has(norm(l), FACTOR_KEYS)).map(norm)
  if (!has(lower, FACTOR_KEYS) || !/false|nil|none|null/i.test(lower)) return true
  if (checks.some(l => has(l, STEP_UP_CALL))) return true
  const why = `${name} disables a second factor without a step-up (TOTP / re-auth) check`
  emit('step_up_factor_omission', at, rec.line, [], why)
  return true
}

export interface TemplateSite {
  readonly kind: 'dynamic_sql_query' | 'template_expression_eval'
  readonly file: string
  readonly line: number
  /** First request read of the document: the template entrypoint. */
  readonly entryLine: number
  readonly unbound: readonly string[]
  readonly why: string
}

const parenDelta = (text: string): number => {
  let d = 0
  for (const ch of text) d += ch === '(' || ch === '[' ? 1 : ch === ')' || ch === ']' ? -1 : 0
  return d
}
/**
 * Direct `$request.x` / `$!{request.x}` reads printed at paren depth 0 (`open` = depth carried from earlier lines of a
 * multi-line call / directive): output, never a call argument or a condition operand.
 */
function printedRequestReads(line: string, open: number): string[] {
  const out: string[] = []
  for (const m of line.matchAll(/\$!?\{?request\.(\w+)/g)) {
    if (open + parenDelta(line.slice(0, m.index)) <= 0) out.push(m[1]!)
  }
  return out
}

/** `$name` / `$!name` / `${name}` / `$!{name}` Velocity references in `text`. */
const velocityRefs = (text: string): string[] =>
  [...text.matchAll(/\$!?\{?([A-Za-z_]\w*)/g)].map(m => m[1]!)

/**
 * Sites of ONE template document: request reads (`$request.x`, `request.getParameter`) and the variables assigned from
 * them (`#set ($q = $request.q)`, `String q = request.getParameter(..)`) reaching an evaluator, a query string
 * (Velocity interpolates `$var` inside double-quoted strings), or raw wiki-syntax macro output (no escaping, outside an
 * `{{html}}` block) where the caller can close the script macro and open another.
 */
export function templateSites(rel: string, text: string): TemplateSite[] {
  if (!has(text, TEMPLATE_SCRIPT) || !has(text, TEMPLATE_REQUEST)) return []
  const lines = text.split('\n')
  const tainted = new Set<string>(['request'])
  const wikiMacro = text.includes('{{velocity') && !text.includes('{{velocity wiki="false"')
  const out: TemplateSite[] = []
  let entryLine = 0
  let inHtml = false
  let inScript = false
  let depth = 0
  lines.forEach((l, k) => {
    const open = depth
    depth = l.includes('{{/velocity}}') ? 0 : Math.max(0, depth + parenDelta(l))
    const refs = velocityRefs(l).filter(r => tainted.has(r))
    const reads = has(l, TEMPLATE_REQUEST) || refs.length > 0
    if (l.includes('{{velocity')) inScript = true
    if (l.includes('{{/velocity}}')) inScript = false
    if (l.includes('{{html') && !l.includes('wiki="true"')) inHtml = true
    if (l.includes('{{/html}}')) inHtml = false
    // Velocity comments (`## x`, `#* x *#`, ` * @param $request`) are never code.
    if (!reads || /^\s*(?:##|#\*|\*)/.test(l)) return
    if (!entryLine) entryLine = k + 1
    const set = /#set\s*\(\s*\$(\w+)\s*=/.exec(l) ?? /String\s+(\w+)\s*=/.exec(l)
    if (set) tainted.add(set[1]!)
    const unbound = [...new Set(refs.length ? refs : ['request'])]
    const site = (kind: TemplateSite['kind'], why: string): number =>
      out.push({ kind, file: rel, line: k + 1, entryLine, unbound, why })
    const ev = firstSink(l, TEMPLATE_EVAL)
    const q = firstSink(l, TEMPLATE_QUERY)
    const arg = (call: string): string => argOf(l, call)
    const argReads = (call: string): boolean =>
      has(arg(call), TEMPLATE_REQUEST) || velocityRefs(arg(call)).some(r => tainted.has(r))
    if (ev && argReads(ev))
      site('template_expression_eval', `template evaluates caller-supplied ${unbound.join(', ')}`)
    else if (q && argReads(q))
      site(
        'dynamic_sql_query',
        `template builds query text from caller-supplied ${unbound.join(', ')}`,
      )
    else if (wikiMacro && inScript && !inHtml && !/^\s*#/.test(l) && !has(l, TEMPLATE_ESCAPE)) {
      const printed = printedRequestReads(l, open)
      if (printed.length)
        out.push({
          kind: 'template_expression_eval',
          file: rel,
          line: k + 1,
          entryLine,
          unbound: printed,
          why: `template renders caller-supplied request ${printed.join(', ')} into wiki-syntax macro output unescaped`,
        })
    }
  })
  return out
}

/** Template documents under the deployed roots, walked with the obligation scan budgets (bounded, total). */
export function compileTemplateSites(input: {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[] | undefined
}): { readonly sites: readonly TemplateSite[]; readonly truncated: boolean } {
  const budgets = rsb.resolveDataAccessObligationScanBudgets({})
  const walked = cg.walkRelRoots(input, budgets, (dir, b) =>
    dao.buildRepoSourceIndex(dir, b, { exts: TEMPLATE_EXTS }),
  )
  return {
    sites: walked.files.flatMap(f => templateSites(f.rel, f.text)),
    truncated: walked.truncated,
  }
}
