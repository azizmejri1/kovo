/**
 * Template-document sink family for the `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM).
 *
 * Template documents (Velocity `.vm`, FreeMarker `.ftl`, JSP, Twig / ERB views, wiki `.xml` pages with script macros)
 * are their own entrypoints: a request read flowing into an evaluator, a query string, or raw wiki-syntax macro output.
 *   - taint: request reads seed a 2-pass flow-insensitive fixpoint over `#set` / `<#assign` / typed JSP locals plus
 *     receiver mutators (`#set ($d = $obj.setX($tainted))` taints `$obj`); escape helpers, numeric coercions and boolean
 *     comparisons sanitize;
 *   - structure: XML pages scan only their `<content>` slice; `{{include}}` / `#parse` / `<#include` edges, `#macro`
 *     definitions, macro call sites and `#if ($request.k == 'v')` dispatch guards build a bounded reverse include +
 *     macro-call graph that moves a macro-library sink to the document that actually invokes it;
 *   - routing: entry binding + live-route projection live in `sink-template-compile.ts`.
 * Every table is template-language grammar (directive / API names), never an application noun. Hypotheses are leads.
 */
import * as rsb from '../../run-safety-budgets.ts'
import * as dao from './data-access-obligations.ts'

/** Template-language document extensions (code walks never read them). */
export const TEMPLATE_LANGUAGE_EXTS: ReadonlySet<string> = new Set(
  '.vm .ftl .jsp .jspx .twig .erb .xml'.split(' '),
)
/** Build descriptors that share a template extension but are never templates (skipped before read / budget). */
export const TEMPLATE_SKIP_FILENAMES: ReadonlySet<string> = new Set(['pom.xml'])

const has = (text: string, toks: readonly string[]): boolean => toks.some(t => text.includes(t))
/** Script-capable template markers (a plain `.xml` config / build file carries none of them). */
const TEMPLATE_SCRIPT =
  '{{velocity {{groovy {{python {{async #set #if( #if ( #foreach #macro( #macro ('
    .split(' ')
    .concat('#evaluate( <#assign <#if <% ${'.split(' '))
const TEMPLATE_REQUEST = '$request. $!request. ${request. $!{request. request.getParameter('
  .split(' ')
  .concat(['RequestParameters'])
/** Prefix / call evaluators (the evaluated text is the call argument). */
const TEMPLATE_EVAL = '#evaluate( .evaluate( .parseContent( .renderText( .getRenderedContent('
  .split(' ')
  .concat('.parseGroovyFromString( .parseExpression( template_from_string( .parseClass('.split(' '))
  .concat('Eval.me( Eval.x( Eval.xy( Eval.xyz( GroovyShell('.split(' '))
const TEMPLATE_QUERY = '.hql( .xwql( .sql( .createQuery( .search( .searchDocuments('.split(' ')
/** Sanitizers and numeric / boolean coercions: the value is no longer caller-shaped template / markup text. */
const TEMPLATE_ESCAPE =
  'escapetool .escape( $services.rendering.escape .xml( .url( urlencode encodeURI'
    .split(' ')
    .concat('numbertool.toNumber mathtool. .intValue( .longValue( Integer.parseInt('.split(' '))
    .concat(['Boolean.parseBoolean('])
/** Velocity directives (never macro calls). */
const VELOCITY_DIRECTIVE_KEYWORDS: ReadonlySet<string> = new Set(
  'if elseif else end set foreach macro parse include evaluate define stop break'.split(' '),
)
/** Servlet response / context receivers whose printed calls are side effects, never wiki output. */
const SERVLET_VOID_RECEIVERS: ReadonlySet<string> = new Set(['response', 'xcontext'])
export const REQUEST_ROOTS: ReadonlySet<string> = new Set(
  'request RequestParameters param paramValues'.split(' '),
)
const BARE_EXTS: ReadonlySet<string> = new Set(['.jsp', '.jspx', '.ftl', '.twig', '.erb'])

// ---- shared lexical call helpers (also used by the polyglot controller families) -----------------------------

export const callAt = (line: string, call: string): number => {
  const i = line.indexOf(call)
  if (i < 0) return -1
  const next = line[i + call.length] ?? ''
  // `.select` must not match `.select_all`; a paren-less Ruby call takes a space before its argument.
  return call.endsWith('(') || call.endsWith(':') || next === '(' || next === ' ' ? i : -1
}
export const firstSink = (line: string, calls: readonly string[]): string | undefined =>
  calls.find(c => callAt(line, c) >= 0)
/** The call's own argument text: the balanced `(...)` slice (a chained `.bindValue(x)` is not the argument). */
export const argOf = (line: string, call: string): string => {
  const end = callAt(line, call) + call.length
  const open = call.endsWith('(') ? end - 1 : line[end] === '(' ? end : -1
  return open >= 0 ? dao.balancedSlice(line, open) || line.slice(open + 1) : line.slice(end)
}

// ---- lexical taint ---------------------------------------------------------------------------------------------

/** `$name` / `$!name` / `${name}` / `$!{name}` references. */
const velocityRefs = (text: string): string[] =>
  [...text.matchAll(/\$!?\{?([A-Za-z_]\w*)/g)].map(m => m[1]!)
const refsOf = (text: string, bare: boolean): string[] =>
  bare
    ? [...velocityRefs(text), ...dao.identifiersIn(text).map(id => id.replace(/^\$+/, ''))]
    : velocityRefs(text)
/** Request parameter names read in `text` (`$request.q`, `request.getParameter('q')`, `RequestParameters['q']`). */
function requestParamsIn(text: string): string[] {
  const re =
    /\b(?:request|RequestParameters|param|paramValues)(?:\.get(?:Parameter)?\s*\(\s*["']([\w.-]+)["']|\.([A-Za-z_]\w*)\b(?!\s*\()|\[\s*["']([\w.-]+)["']\s*\])/g
  return [...text.matchAll(re)].map(m => (m[1] ?? m[2] ?? m[3])!)
}
/** Whole-map / raw request reads that carry caller data without naming one parameter. */
const REQUEST_MAP_READ =
  /\b(?:request\.getParameter\w*|request\.getQueryString|RequestParameters)\b/
const readsRequest = (text: string): boolean =>
  requestParamsIn(text).length > 0 || REQUEST_MAP_READ.test(text)
const isSanitized = (text: string): boolean =>
  has(text, TEMPLATE_ESCAPE) || /[!=]=|\.equals\s*\(/.test(text)

interface Taint {
  /** Tainted local -> root request parameter names (empty set = caller data of unknown name). */
  readonly origins: Map<string, Set<string>>
  readonly locals: Set<string>
}
const taintedRefs = (text: string, bare: boolean, st: Taint): string[] =>
  refsOf(text, bare).filter(r => !REQUEST_ROOTS.has(r) && st.origins.has(r))
const isTainted = (text: string, bare: boolean, st: Taint): boolean =>
  readsRequest(text) || taintedRefs(text, bare, st).length > 0
function originsOf(text: string, bare: boolean, st: Taint): Set<string> {
  const out = new Set(requestParamsIn(text))
  for (const r of taintedRefs(text, bare, st)) for (const o of st.origins.get(r)!) out.add(o)
  return out
}
function taint(st: Taint, name: string, from: ReadonlySet<string>): void {
  const cur = st.origins.get(name) ?? new Set<string>()
  for (const o of from) cur.add(o)
  st.origins.set(name, cur)
}
/** Caller-facing names for a tainted text: root parameters, else the tainted locals, else `request`. */
function unboundOf(text: string, bare: boolean, st: Taint): string[] {
  const roots = originsOf(text, bare, st)
  if (roots.size > 0) return [...roots]
  const refs = taintedRefs(text, bare, st)
  return refs.length > 0 ? [...new Set(refs)] : ['request']
}

type Assign = { readonly lhs: string; readonly rhs: string }
function assignOf(l: string, bare: boolean): Assign | undefined {
  const set = /#\{?set\}?\s*\(/.exec(l)
  if (set) {
    const open = set.index + set[0].length - 1
    const inner = dao.balancedSlice(l, open) || l.slice(open + 1)
    const m = /^\s*\$!?\{?([A-Za-z_]\w*)\}?\s*=(?!=)([\s\S]*)$/.exec(inner)
    return m ? { lhs: m[1]!, rhs: m[2]! } : undefined
  }
  const fm = /<#assign\s+([A-Za-z_]\w*)\s*=\s*([^>]*)/.exec(l)
  if (fm) return { lhs: fm[1]!, rhs: fm[2]! }
  const typed = bare ? /\b(?:String|def|var|Object)\s+([A-Za-z_]\w*)\s*=(?!=)(.*)$/.exec(l) : null
  return typed ? { lhs: typed[1]!, rhs: typed[2]! } : undefined
}
/** `$recv.method(tainted)` on a local receiver taints the receiver (Velocity void-method mutation). */
function mutate(l: string, bare: boolean, st: Taint): void {
  for (const m of l.matchAll(/\$!?\{?([A-Za-z_]\w*)\.\w+\s*\(/g)) {
    const recv = m[1]!
    if (!st.locals.has(recv) || REQUEST_ROOTS.has(recv)) continue
    const args = dao.balancedSlice(l, m.index + m[0].length - 1)
    if (args && isTainted(args, bare, st) && !isSanitized(args))
      taint(st, recv, originsOf(args, bare, st))
  }
}
function propagate(lines: readonly string[], bare: readonly boolean[], params: Set<string>): Taint {
  const st: Taint = { origins: new Map(), locals: new Set(params) }
  for (let pass = 0; pass < rsb.TEMPLATE_SINK_SCAN_BUDGETS.maxTaintPasses; pass += 1) {
    lines.forEach((l, k) => {
      const a = assignOf(l, bare[k]!)
      if (a) {
        st.locals.add(a.lhs)
        if (isTainted(a.rhs, bare[k]!, st) && !isSanitized(a.rhs))
          taint(st, a.lhs, originsOf(a.rhs, bare[k]!, st))
      }
      mutate(l, bare[k]!, st)
    })
  }
  return st
}

// ---- document structure ----------------------------------------------------------------------------------------

interface LineCtx {
  readonly velocity: boolean
  readonly wiki: boolean
  readonly outputOff: boolean
  readonly html: boolean
  readonly raw: boolean
  readonly script: boolean
}
/** Wiki macro block state per line (an opening marker applies to its own line, a closing one after it). */
function lineContexts(lines: readonly string[]): LineCtx[] {
  const st = {
    velocity: false,
    wiki: true,
    outputOff: false,
    html: false,
    raw: false,
    script: false,
  }
  return lines.map(l => {
    const v = /\{\{velocity\b([^}]*)\}\}/.exec(l)
    if (v) {
      st.velocity = true
      st.wiki = !/\bwiki=["']false["']/.test(v[1]!)
      st.outputOff = /\boutput=["']false["']/.test(v[1]!)
    }
    const h = /\{\{html\b([^}]*)\}\}/.exec(l)
    if (h && !/\bwiki=["']true["']/.test(h[1]!)) st.html = true
    if (l.includes('{{raw')) st.raw = true
    if (/\{\{(?:groovy|python)\b/.test(l)) st.script = true
    const ctx = { ...st }
    if (l.includes('{{/velocity}}')) st.velocity = false
    if (l.includes('{{/html}}')) st.html = false
    if (l.includes('{{/raw}}')) st.raw = false
    if (/\{\{\/(?:groovy|python)\}\}/.test(l)) st.script = false
    return ctx
  })
}

export interface TemplateMacroCall {
  readonly name: string
  readonly line: number
  readonly inMacro: string | undefined
  readonly guards: readonly string[]
  /** Top-level call in an output-producing block (an entrypoint invocation, not a library definition). */
  readonly emits: boolean
}
export interface TemplateDoc {
  readonly rel: string
  readonly space: string | undefined
  readonly page: string | undefined
  readonly includes: readonly { readonly ref: string; readonly line: number }[]
  readonly calls: readonly TemplateMacroCall[]
  /** `#set ($v = 'Space.Page')` static document-reference constants (first assignment wins). */
  readonly constDocRefs: ReadonlyMap<string, string>
  /** `{{include reference="$v" /}}` includes whose target is a variable (resolved through `constDocRefs`). */
  readonly dynamicIncludeVars: readonly { readonly name: string; readonly line: number }[]
  /** `{{velocity output='false'}}`: a macro library whose own render prints nothing. */
  readonly suppressesOwnOutput: boolean
}
type LineFrame = { readonly macro: string | undefined; readonly guards: readonly string[] }
interface Structure {
  readonly frames: readonly LineFrame[]
  readonly calls: TemplateMacroCall[]
  readonly params: Set<string>
}

/** `#if ($request.k == 'v')` literal dispatch guard -> `k=v`. */
function dispatchGuard(line: string, at: number): string | undefined {
  const open = line.indexOf('(', at)
  if (open < 0) return undefined
  const cond = dao.balancedSlice(line, open)
  const m =
    /^\s*"?\$!?\{?request\.(?:get(?:Parameter)?\(\s*["'](\w+)["']\s*\)|(\w+))\}?"?\s*==\s*["']([^"']*)["']\s*$/.exec(
      cond,
    )
  return m ? `${m[1] ?? m[2]}=${m[3]}` : undefined
}

interface Frame {
  readonly kind: 'if' | 'macro' | 'other'
  guard: string | undefined
  readonly name?: string
}
/** Block stack walk: macro definitions, macro call sites, and the dispatch guards active on each line. */
function structureOf(
  lines: readonly string[],
  ctx: readonly LineCtx[],
  base: number,
  xml: boolean,
): Structure {
  const stack: Frame[] = []
  const frames: LineFrame[] = []
  const calls: TemplateMacroCall[] = []
  const params = new Set<string>()
  const guardsOf = (): string[] => stack.flatMap(f => (f.guard ? [f.guard] : []))
  const macroOf = (): string | undefined => [...stack].reverse().find(f => f.kind === 'macro')?.name
  lines.forEach((l, k) => {
    const lineGuards = new Set(guardsOf())
    const lineMacro = macroOf()
    const live = ctx[k]!.velocity || !xml
    for (const m of l.matchAll(/(^|[^\w&#\\$])#\{?(@?[A-Za-z_][\w-]*)\}?/g)) {
      const at = m.index + m[1]!.length
      const word = m[2]!
      if (word === 'if' || word === 'elseif') {
        const guard = dispatchGuard(l, at)
        if (guard) lineGuards.add(guard)
        if (word === 'if') stack.push({ kind: 'if', guard })
        else if (stack.at(-1)?.kind === 'if') stack.at(-1)!.guard = guard
      } else if (word === 'else' && stack.at(-1)?.kind === 'if') stack.at(-1)!.guard = undefined
      else if (word === 'end') stack.pop()
      else if (word === 'foreach' || word === 'define')
        stack.push({ kind: 'other', guard: undefined })
      else if (word === 'macro') {
        const def = /^#\{?macro\}?\s*\(\s*([A-Za-z_][\w-]*)([^)]*)/.exec(l.slice(at))
        for (const p of velocityRefs(def?.[2] ?? '')) params.add(p)
        stack.push({ kind: 'macro', guard: undefined, name: def?.[1] ?? '' })
      } else if (!VELOCITY_DIRECTIVE_KEYWORDS.has(word) && live) {
        const name = word.replace(/^@/, '')
        if (word.startsWith('@')) stack.push({ kind: 'other', guard: undefined })
        const inMacro = macroOf()
        const emits = !inMacro && (!ctx[k]!.velocity || !ctx[k]!.outputOff)
        calls.push({ name, line: base + k + 1, inMacro, guards: [...lineGuards], emits })
      }
    }
    frames.push({ macro: lineMacro, guards: [...lineGuards] })
  })
  return { frames, calls, params }
}

const INCLUDE_RES: readonly RegExp[] = [
  /\{\{(?:include|display)\b[^}]*\b(?:reference|document)=["']([^"']+)["']/g,
  /#(?:parse|include)\s*\(\s*["']([^"']+)["']\s*\)/g,
  /<#(?:include|import)\s+["']([^"']+)["']/g,
  /<(?:%@\s*include\s+file|jsp:include\s+page)=["']([^"']+)["']/g,
]
type IncludeEdges = Pick<TemplateDoc, 'includes' | 'dynamicIncludeVars'>
/** Static include refs, plus `$v` / `${v}` variable refs split out for constant resolution. */
function includesOf(lines: readonly string[], base: number): IncludeEdges {
  const all = lines.flatMap((l, k) =>
    INCLUDE_RES.flatMap(re => [...l.matchAll(re)].map(m => ({ ref: m[1]!, line: base + k + 1 }))),
  )
  const varOf = (ref: string): string | undefined =>
    /^\$!?\{?([A-Za-z_]\w*)\}?$/.exec(ref.trim())?.[1]
  return {
    includes: all.filter(i => varOf(i.ref) === undefined),
    dynamicIncludeVars: all.flatMap(i => {
      const name = varOf(i.ref)
      return name ? [{ name, line: i.line }] : []
    }),
  }
}
/** `#set ($v = 'Space.Page')` / `<#assign v = "Space.Page">`: a quoted dotted document reference constant. */
function constDocRefsOf(lines: readonly string[]): Map<string, string> {
  const out = new Map<string, string>()
  for (const l of lines) {
    const a = assignOf(l, false)
    const ref = a && /^\s*["']([A-Za-z_][\w.]*\.[A-Za-z_][\w.]*)["']\s*\/?\s*$/.exec(a.rhs)?.[1]
    if (a && ref && !out.has(a.lhs)) out.set(a.lhs, ref)
  }
  return out
}

const XML_ENTITIES: Readonly<Record<string, string>> = {
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  amp: '&',
}
const decodeXml = (t: string): string =>
  t
    .replace(/&(lt|gt|quot|apos|amp);/g, (_, e: string) => XML_ENTITIES[e]!)
    .replace(/<!\[CDATA\[|\]\]>/g, '')
/** Blank template comments (`##`, `#* *#`, `<#-- -->`, `<%-- --%>`) while keeping line numbers. */
const blankComments = (text: string): string =>
  text.replace(/<#--[\s\S]*?-->|<%--[\s\S]*?--%>|#\*[\s\S]*?\*#|##[^\n]*/g, m =>
    m.replace(/[^\n]/g, ' '),
  )
export const extOf = (rel: string): string => {
  const base = rel.slice(rel.lastIndexOf('/') + 1)
  const dot = base.lastIndexOf('.')
  return dot > 0 ? base.slice(dot).toLowerCase() : ''
}

type DocSlice = {
  readonly text: string
  readonly lineOffset: number
  readonly space: string | undefined
  readonly page: string | undefined
}
/** XML wiki pages: only the `<content>` slice is template code; `<web|space>` / `<name>` are its coordinates. */
function sliceDoc(rel: string, text: string): DocSlice {
  const open = extOf(rel) === '.xml' ? text.indexOf('<content>') : -1
  if (open < 0) {
    const body = extOf(rel) === '.xml' ? decodeXml(text) : text
    return { text: body, lineOffset: 0, space: undefined, page: undefined }
  }
  const start = open + '<content>'.length
  const close = text.indexOf('</content>', start)
  const header = text.slice(0, open)
  const segs = rel.split('/')
  const file = segs.at(-1)!
  return {
    text: decodeXml(text.slice(start, close < 0 ? text.length : close)),
    lineOffset: text.slice(0, start).split('\n').length - 1,
    space: /<(?:web|space)>([^<\s]+)<\/(?:web|space)>/.exec(header)?.[1] ?? segs.at(-2),
    page: /<name>([^<\s]+)<\/name>/.exec(header)?.[1] ?? file.slice(0, file.length - 4),
  }
}

// ---- sink emission ---------------------------------------------------------------------------------------------

export interface TemplateSite {
  readonly kind: 'dynamic_sql_query' | 'template_expression_eval'
  readonly file: string
  readonly line: number
  /** First request read of the document: the template entrypoint. */
  readonly entryLine: number
  readonly unbound: readonly string[]
  readonly why: string
  /** `#macro` whose body holds the sink (undefined = top-level document code). */
  readonly enclosingMacro?: string
  /** `k=v` request dispatch guards (`#if ($request.k == 'v')`) active at the sink. */
  readonly dispatchGuards?: readonly string[]
}

const parenDelta = (text: string): number => {
  let d = 0
  for (const ch of text) d += ch === '(' || ch === '[' ? 1 : ch === ')' || ch === ']' ? -1 : 0
  return d
}
/** Blank inline directive / macro-call spans (`#if(..)`, `#set(..)`, `#name(..)`): arguments, never output. */
function maskDirectives(l: string): string {
  let out = l
  for (const m of l.matchAll(/#\{?@?[A-Za-z_][\w-]*\}?\s*\(/g)) {
    const open = m.index + m[0].length - 1
    const inner = dao.balancedSlice(l, open)
    const end = inner || l[open + 1] === ')' ? open + inner.length + 2 : l.length
    out = out.slice(0, m.index) + ' '.repeat(end - m.index) + out.slice(end)
  }
  return out
}
/** Velocity expressions printed at paren depth 0 (`$a.b($c)[0]`), each with its root reference. */
function printedExprs(line: string, open: number): { root: string; text: string }[] {
  const out: { root: string; text: string }[] = []
  for (let i = line.indexOf('$'); i >= 0; i = line.indexOf('$', i + 1)) {
    if (open + parenDelta(line.slice(0, i)) > 0) continue
    let j = i + 1 + (line[i + 1] === '!' ? 1 : 0)
    const brace = line[j] === '{'
    const id = /^[A-Za-z_]\w*/.exec(line.slice(brace ? j + 1 : j))
    if (!id) continue
    j += (brace ? 1 : 0) + id[0].length
    for (;;) {
      const sub = /^\.[A-Za-z_]\w*/.exec(line.slice(j))
      if (sub) j += sub[0].length
      else if (line[j] === '(' || line[j] === '[') {
        const inner = dao.balancedSlice(line, j)
        j = inner || ')]'.includes(line[j + 1] ?? '') ? j + inner.length + 2 : line.length
      } else break
    }
    if (brace && line[j] === '}') j += 1
    out.push({ root: id[0], text: line.slice(i, j) })
    i = j - 1
  }
  return out
}

type EmitCtx = {
  readonly st: Taint
  readonly bare: boolean
  readonly ctx: LineCtx
  readonly frame: LineFrame
  readonly open: number
}
type SiteBody = Pick<TemplateSite, 'kind' | 'unbound' | 'why'>

/**
 * A printed expression carries caller data when its head (before the first call / index) reads the request, its root is
 * a tainted local, or a call passes a tainted local. A bare request read only inside an untainted receiver's call
 * arguments (`$obj.lookup($request.k)`) prints the receiver's return value, not the caller's text.
 */
function printsTaint(x: { readonly root: string; readonly text: string }, st: Taint): boolean {
  const cut = x.text.search(/[([]/)
  const head = cut < 0 ? x.text : x.text.slice(0, cut)
  return readsRequest(head) || st.origins.has(x.root) || taintedRefs(x.text, false, st).length > 0
}

/** Unescaped wiki-syntax macro output: a tainted value printed where the caller can close the script macro. */
function printedSite(l: string, e: EmitCtx): SiteBody | undefined {
  const { ctx } = e
  if (!ctx.velocity || !ctx.wiki || ctx.html || ctx.raw || ctx.script || e.open > 0)
    return undefined
  if (/^\s*#/.test(l) || (ctx.outputOff && !e.frame.macro)) return undefined
  const names = new Set<string>()
  for (const x of printedExprs(maskDirectives(l), 0)) {
    if (
      SERVLET_VOID_RECEIVERS.has(x.root) ||
      isSanitized(x.text) ||
      /\.replace(?:All)?\s*\(/.test(x.text)
    )
      continue
    if (printsTaint(x, e.st)) for (const n of unboundOf(x.text, false, e.st)) names.add(n)
  }
  if (names.size === 0) return undefined
  const unbound = [...names]
  const why = `template renders caller-supplied request ${unbound.join(', ')} into wiki-syntax macro output unescaped`
  return { kind: 'template_expression_eval', unbound, why }
}

/** FreeMarker postfix built-ins (`x?eval`, `x?interpret`, `cls?new(`): the operand precedes the `?`. */
function postfixSite(l: string, e: EmitCtx): SiteBody | undefined {
  for (const m of l.matchAll(/([A-Za-z_][\w.]*)\?(?:eval|interpret|new\s*\()/g)) {
    const operand = m[1]!
    const base = operand.split('.')[0]!
    if (!readsRequest(operand) && !e.st.origins.has(base)) continue
    const unbound = unboundOf(operand, true, e.st)
    return {
      kind: 'template_expression_eval',
      unbound,
      why: `template evaluates caller-supplied ${unbound.join(', ')}`,
    }
  }
  return undefined
}

function lineSite(l: string, e: EmitCtx): SiteBody | undefined {
  const argTainted = (call: string): boolean => {
    const arg = argOf(l, call)
    return isTainted(arg, e.bare, e.st) && !isSanitized(arg)
  }
  const ev = firstSink(l, TEMPLATE_EVAL)
  if (ev && argTainted(ev)) {
    const unbound = unboundOf(argOf(l, ev), e.bare, e.st)
    return {
      kind: 'template_expression_eval',
      unbound,
      why: `template evaluates caller-supplied ${unbound.join(', ')}`,
    }
  }
  const postfix = postfixSite(l, e)
  if (postfix) return postfix
  const q = firstSink(l, TEMPLATE_QUERY)
  if (q && argTainted(q)) {
    const unbound = unboundOf(argOf(l, q), e.bare, e.st)
    const why = `template builds query text from caller-supplied ${unbound.join(', ')}`
    return { kind: 'dynamic_sql_query', unbound, why }
  }
  return printedSite(l, e)
}

export interface TemplateDocScan {
  readonly doc: TemplateDoc
  readonly sites: readonly TemplateSite[]
}

/** One document: its include / macro structure (always) and its taint-proven sink sites. */
export function scanTemplateDoc(rel: string, text: string): TemplateDocScan {
  const slice = sliceDoc(rel, text)
  const lines = blankComments(slice.text).split('\n')
  const xml = extOf(rel) === '.xml'
  const ctx = lineContexts(lines)
  const s = structureOf(lines, ctx, slice.lineOffset, xml)
  const doc: TemplateDoc = {
    rel,
    space: slice.space,
    page: slice.page,
    ...includesOf(lines, slice.lineOffset),
    calls: s.calls,
    constDocRefs: constDocRefsOf(lines),
    suppressesOwnOutput: /\{\{velocity\b[^}]*\boutput=["']false["']/.test(slice.text),
  }
  const skip = TEMPLATE_SKIP_FILENAMES.has(rel.slice(rel.lastIndexOf('/') + 1))
  const reads = has(slice.text, TEMPLATE_REQUEST) || readsRequest(slice.text)
  if (skip || !has(slice.text, TEMPLATE_SCRIPT) || !reads) return { doc, sites: [] }
  const bare = ctx.map(c => BARE_EXTS.has(extOf(rel)) || c.script)
  const st = propagate(lines, bare, s.params)
  const sites: TemplateSite[] = []
  const firstRead = lines.findIndex(l => readsRequest(l))
  let depth = 0
  lines.forEach((l, k) => {
    const open = depth
    depth = l.includes('{{/velocity}}') ? 0 : Math.max(0, depth + parenDelta(l))
    if (!l.trim() || /^\s*\*/.test(l)) return
    if (!readsRequest(l) && taintedRefs(l, bare[k]!, st).length === 0) return
    const frame = s.frames[k]!
    const body = lineSite(l, { st, bare: bare[k]!, ctx: ctx[k]!, frame, open })
    if (!body) return
    const line = slice.lineOffset + k + 1
    const entryLine = slice.lineOffset + (firstRead < 0 ? k : firstRead) + 1
    const meta = {
      ...(frame.macro ? { enclosingMacro: frame.macro } : {}),
      ...(frame.guards.length ? { dispatchGuards: frame.guards } : {}),
    }
    sites.push({ ...body, file: rel, line, entryLine, ...meta })
  })
  return { doc, sites }
}

/**
 * Sites of ONE template document: request reads and the locals assigned / mutated from them reaching an evaluator, a
 * query string, or raw wiki-syntax macro output (no escaping, outside `{{html}}` / `{{raw}}` / `wiki='false'`).
 */
export function templateSites(rel: string, text: string): TemplateSite[] {
  return [...scanTemplateDoc(rel, text).sites]
}
