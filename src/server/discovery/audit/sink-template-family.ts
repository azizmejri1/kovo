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
 *   - routing: the entry document binds to a Phase-0 live path by structural suffix / sibling-prefix projection (never a
 *     hardcoded route), falling back to `template:<file>` offline.
 * Every table is template-language grammar (directive / API names), never an application noun. Hypotheses are leads.
 */
import * as rsb from '../../run-safety-budgets.ts'
import * as dao from './data-access-obligations.ts'
import * as cg from './sink-callgraph-binder.ts'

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
const REQUEST_ROOTS: ReadonlySet<string> = new Set(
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
function includesOf(lines: readonly string[], base: number): TemplateDoc['includes'] {
  return lines.flatMap((l, k) =>
    INCLUDE_RES.flatMap(re => [...l.matchAll(re)].map(m => ({ ref: m[1]!, line: base + k + 1 }))),
  )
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
const extOf = (rel: string): string => {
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
    if (isTainted(x.text, false, e.st)) for (const n of unboundOf(x.text, false, e.st)) names.add(n)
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
    includes: includesOf(lines, slice.lineOffset),
    calls: s.calls,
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

// ---- reverse include + macro-call binding ----------------------------------------------------------------------

interface DocIndex {
  readonly docs: readonly TemplateDoc[]
  readonly byRef: ReadonlyMap<string, TemplateDoc>
  readonly includedBy: ReadonlyMap<
    string,
    readonly { readonly caller: TemplateDoc; readonly line: number }[]
  >
}
const docRefOf = (d: TemplateDoc): string | undefined =>
  d.space && d.page ? `${d.space}.${d.page}` : undefined

function resolveRef(
  raw: string,
  from: TemplateDoc,
  idx: Omit<DocIndex, 'includedBy'>,
): TemplateDoc | undefined {
  const ref = raw.slice(raw.indexOf(':') + 1).trim()
  const hit = idx.byRef.get(ref) ?? (from.space ? idx.byRef.get(`${from.space}.${ref}`) : undefined)
  if (hit) return hit
  const rel = ref.replace(/^\.?\/+/, '')
  return idx.docs.find(d => d.rel === rel || d.rel.endsWith(`/${rel}`))
}

function indexDocs(docs: readonly TemplateDoc[]): DocIndex {
  const byRef = new Map<string, TemplateDoc>()
  for (const d of docs) {
    const ref = docRefOf(d)
    if (ref && !byRef.has(ref)) byRef.set(ref, d)
  }
  const includedBy = new Map<string, { caller: TemplateDoc; line: number }[]>()
  for (const d of docs) {
    for (const inc of d.includes) {
      const target = resolveRef(inc.ref, d, { docs, byRef })
      if (target && target !== d)
        includedBy.set(target.rel, [
          ...(includedBy.get(target.rel) ?? []),
          { caller: d, line: inc.line },
        ])
    }
  }
  return { docs, byRef, includedBy }
}

type Closure = ReadonlyMap<string, readonly string[]>
/** Same-file reverse macro-call closure: macro -> dispatch guards on the call chain down to the sink macro. */
function macroClosure(doc: TemplateDoc, seeds: Closure): { closure: Closure; truncated: boolean } {
  const closure = new Map(seeds)
  let frontier = [...seeds.keys()]
  for (let hop = 0; frontier.length > 0; hop += 1) {
    if (hop >= rsb.TEMPLATE_SINK_SCAN_BUDGETS.maxIncludeHops) return { closure, truncated: true }
    const next: string[] = []
    for (const c of doc.calls) {
      if (!c.inMacro || !frontier.includes(c.name) || closure.has(c.inMacro)) continue
      closure.set(c.inMacro, [...closure.get(c.name)!, ...c.guards])
      next.push(c.inMacro)
    }
    frontier = next
  }
  return { closure, truncated: false }
}
const entryCall = (doc: TemplateDoc, closure: Closure): TemplateMacroCall | undefined =>
  doc.calls.find(c => c.emits && closure.has(c.name))

type Binding = {
  readonly doc: TemplateDoc
  readonly line: number
  readonly hops: number
  readonly guards: readonly string[]
}

/** Callers that include `home` (reverse BFS, bounded hops / fan-out) and actually reach the sink. */
function includeCallers(
  site: TemplateSite,
  home: TemplateDoc,
  own: Closure,
  idx: DocIndex,
): {
  candidates: Binding[]
  truncated: boolean
} {
  const budgets = rsb.TEMPLATE_SINK_SCAN_BUDGETS
  const candidates: Binding[] = []
  const seen = new Set([home.rel])
  let truncated = false
  let frontier = [{ doc: home, closure: own }]
  for (let hops = 1; frontier.length > 0; hops += 1) {
    if (hops > budgets.maxIncludeHops) return { candidates, truncated: true }
    const next: { doc: TemplateDoc; closure: Closure }[] = []
    for (const f of frontier) {
      const edges = idx.includedBy.get(f.doc.rel) ?? []
      if (edges.length > budgets.maxIncludeCallersPerTemplate) truncated = true
      for (const e of edges.slice(0, budgets.maxIncludeCallersPerTemplate)) {
        if (seen.has(e.caller.rel)) continue
        seen.add(e.caller.rel)
        const ext = macroClosure(e.caller, f.closure)
        truncated ||= ext.truncated
        const call = site.enclosingMacro ? entryCall(e.caller, ext.closure) : undefined
        if (call) {
          const guards = [...ext.closure.get(call.name)!, ...call.guards]
          candidates.push({ doc: e.caller, line: call.line, hops, guards })
        } else if (!site.enclosingMacro)
          candidates.push({ doc: e.caller, line: e.line, hops, guards: [] })
        next.push({ doc: e.caller, closure: ext.closure })
      }
    }
    frontier = next
  }
  return { candidates, truncated }
}

/** Entry document of a site: the nearest including caller that invokes it, else the document itself. */
function bindEntrypoint(
  site: TemplateSite,
  home: TemplateDoc,
  idx: DocIndex,
): Binding & { truncated: boolean } {
  const seed: Closure = new Map(site.enclosingMacro ? [[site.enclosingMacro, []]] : [])
  const own = macroClosure(home, seed)
  const callers = includeCallers(site, home, own.closure, idx)
  const selfCall = site.enclosingMacro ? entryCall(home, own.closure) : undefined
  const self: Binding = {
    doc: home,
    line: selfCall?.line ?? site.entryLine,
    hops: 0,
    guards: selfCall ? [...own.closure.get(selfCall.name)!, ...selfCall.guards] : [],
  }
  const useSelf = !home.suppressesOwnOutput && (!site.enclosingMacro || selfCall !== undefined)
  const byNearest = (a: Binding, b: Binding): number =>
    a.hops - b.hops || (a.doc.rel < b.doc.rel ? -1 : a.doc.rel > b.doc.rel ? 1 : a.line - b.line)
  const pick = useSelf ? self : ([...callers.candidates].sort(byNearest)[0] ?? self)
  const guards = [...new Set([...(site.dispatchGuards ?? []), ...pick.guards])]
  return { ...pick, guards, truncated: own.truncated || callers.truncated }
}

// ---- live-route projection -------------------------------------------------------------------------------------

type LivePath = { readonly path: string; readonly slash: boolean }
function normLive(p: string): LivePath {
  const bare = p.replace(/^[a-z][\w+.-]*:\/\/[^/]+/i, '').split(/[?#]/)[0]!
  const lead = bare.startsWith('/') ? bare : `/${bare}`
  return { path: lead.replace(/\/+$/, ''), slash: lead.length > 1 && lead.endsWith('/') }
}
const coordSuffix = (d: TemplateDoc): string | undefined =>
  d.space && d.page ? `/${[...d.space.split('.'), d.page].join('/')}` : undefined

/** Prefixes `P` where a sibling page `P/<space>/<page>` (or a space root `P/<space>/`) is live. */
function siblingPrefixes(idx: DocIndex, live: readonly LivePath[]): string[] {
  const pages = new Set(idx.docs.flatMap(d => coordSuffix(d) ?? []))
  const spaces = new Set(
    idx.docs.flatMap(d => (d.space ? [`/${d.space.split('.').join('/')}`] : [])),
  )
  const out = new Set<string>()
  for (const p of live) {
    const segs = p.path.split('/').filter(Boolean)
    for (let i = 0; i < segs.length; i += 1) {
      const tail = `/${segs.slice(i).join('/')}`
      const prefix = segs.slice(0, i).join('/')
      if (pages.has(tail) || (p.slash && prefix && spaces.has(tail)))
        out.add(prefix ? `/${prefix}` : '')
    }
  }
  return [...out]
}

/** Live routes serving `entry`: exact suffix, else sibling-prefix projection, else direct template-file match. */
function liveRoutesOf(entry: TemplateDoc, idx: DocIndex, live: readonly LivePath[]): string[] {
  if (live.length === 0) return []
  const suffix = coordSuffix(entry)
  const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort()
  if (suffix) {
    const exact = live.filter(p => p.path === suffix || p.path.endsWith(suffix)).map(p => p.path)
    if (exact.length > 0) return sorted(exact)
    return sorted(siblingPrefixes(idx, live).map(prefix => `${prefix}${suffix}`))
  }
  const segs = entry.rel.split('/')
  const file = segs.at(-1)!
  const stem = file.slice(0, file.length - extOf(file).length)
  const tails = [`/${file}`, ...(segs.length > 1 ? [`/${segs.at(-2)}/${stem}`] : [])]
  return sorted(live.filter(p => tails.some(t => p.path.endsWith(t))).map(p => p.path))
}

/** `GET query params: k=v, p=<expr>; alternate routes: /a` (dispatch guards, root parameters, extra live routes). */
function shapeHintOf(
  guards: readonly string[],
  unbound: readonly string[],
  alternates: readonly string[],
): string | undefined {
  const keys = new Set(guards.map(g => g.split('=')[0]!))
  const extra = unbound.filter(u => !keys.has(u) && !REQUEST_ROOTS.has(u)).map(u => `${u}=<expr>`)
  const params = [...guards, ...extra]
  const parts = [
    params.length > 0 ? `GET query params: ${params.join(', ')}` : '',
    alternates.length > 0 ? `alternate routes: ${alternates.join(', ')}` : '',
  ].filter(Boolean)
  return parts.length > 0 ? parts.join('; ') : undefined
}

export interface CompiledTemplateSite extends TemplateSite {
  readonly entrypointFile: string
  readonly entrypointLine: number
  /** Include hops from the entry document to the sink document (0 = the sink document itself). */
  readonly hops: number
  /** `http:GET <live path>` when a Phase-0 live route serves the entry document, else `template:<entry file>`. */
  readonly operationKey: string
  readonly requestShapeHint?: string
}
export interface TemplateCompileResult {
  readonly sites: readonly CompiledTemplateSite[]
  /** Text of the sink-bearing template documents only (code-slice source). */
  readonly files: ReadonlyMap<string, string>
  /** Walk, include-hop or include fan-out ceiling was hit (structured truncation telemetry). */
  readonly truncated: boolean
}

/** Template documents under the deployed roots, walked with the obligation scan budgets (bounded, total). */
export function compileTemplateSites(input: {
  readonly repoDir: string
  readonly allowedRelRoots?: readonly string[] | undefined
  readonly livePaths?: readonly string[] | undefined
}): TemplateCompileResult {
  const budgets = rsb.resolveDataAccessObligationScanBudgets({})
  const walked = cg.walkRelRoots(input, budgets, (dir, b) =>
    dao.buildRepoSourceIndex(dir, b, {
      exts: TEMPLATE_LANGUAGE_EXTS,
      skipFileNames: TEMPLATE_SKIP_FILENAMES,
      preserveLexOrder: true,
    }),
  )
  const files = [...walked.files].sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
  const scans = files.map(f => ({ text: f.text, ...scanTemplateDoc(f.rel, f.text) }))
  const idx = indexDocs(scans.map(s => s.doc))
  const live = (input.livePaths ?? []).map(normLive)
  const maxRoutes = rsb.TEMPLATE_SINK_SCAN_BUDGETS.maxLiveRoutesPerTemplate
  let truncated = walked.truncated
  const sites: CompiledTemplateSite[] = []
  const texts = new Map<string, string>()
  for (const scan of scans) {
    for (const site of scan.sites) {
      const b = bindEntrypoint(site, scan.doc, idx)
      const routes = liveRoutesOf(b.doc, idx, live)
      // Live-route fan-out past the budget is structured truncation telemetry, like include callers/hops.
      truncated ||= b.truncated || routes.length > maxRoutes
      texts.set(site.file, scan.text)
      const hint = shapeHintOf(b.guards, site.unbound, routes.slice(1, maxRoutes))
      sites.push({
        ...site,
        ...(b.guards.length > 0 ? { dispatchGuards: b.guards } : {}),
        entrypointFile: b.doc.rel,
        entrypointLine: b.line,
        hops: b.hops,
        operationKey: routes[0] ? `http:GET ${routes[0]}` : `template:${b.doc.rel}`,
        ...(hint ? { requestShapeHint: hint } : {}),
      })
    }
  }
  return { sites, files: texts, truncated }
}
