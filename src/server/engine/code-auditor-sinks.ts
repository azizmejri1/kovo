/**
 * `$0` deterministic sink pre-index for the streaming Code Auditor (white-box runs).
 *
 * One bounded, symlink-free, secret-free repo walk (the shared `buildRepoSourceIndex`, under the resolved
 * data-access obligation scan budgets) yields a compact structured starting map the auditor reads on turn one:
 *   - dangerous non-AuthZ sink call-sites (raw / interpolated SQL, template / expression evaluation, outbound fetchers
 *     taking a non-literal request-derived URL) as `file:line sinkClass` only — no source text is ever copied;
 *   - sibling auth-guard asymmetry (structural): a file where >= 2 route handlers share a wrapper (middleware,
 *     decorator, `Depends(..)`, `.use(..)`-derived builder) and >= 1 sibling handler omits it (auth-infra / public
 *     handlers like login or health are never counted as unguarded).
 * The index is a lead map, never a finding: every trace still closes through emit_blueprint -> live verification.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import {
  buildRepoSourceIndex,
  orderRepoWalkEntries,
  type RepoSourceFile,
  type RepoSourceIndex,
} from '../discovery/audit/data-access-obligations.ts'
import {
  resolveCodeAuditorSinkScanBudgets,
  SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX,
} from '../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../static-workspace-snapshot.ts'

export type CodeAuditorSinkClass = 'sql_interpolation' | 'template_eval' | 'outbound_fetch'

export interface CodeAuditorSinkSite {
  readonly file: string
  readonly line: number
  readonly sinkClass: CodeAuditorSinkClass
}

export interface CodeAuditorGuardAsymmetry {
  readonly file: string
  /** The sibling wrapper (middleware / decorator / derived builder identifier) the unguarded handlers omit. */
  readonly wrapper: string
  readonly guardedHandlers: number
  /** 1-based lines of the handlers that omit the guard their siblings enforce. */
  readonly unguardedLines: readonly number[]
}

export interface CodeAuditorSinkIndex {
  readonly sinks: readonly CodeAuditorSinkSite[]
  readonly guardAsymmetries: readonly CodeAuditorGuardAsymmetry[]
  readonly filesScanned: number
  /** The repo walk hit a file / byte ceiling (structured truncation telemetry, never silent). */
  readonly truncated: boolean
  /** Which walk ceiling truncated the index (set by `buildCodeAuditorSinkIndex`; `reason: null` = complete walk). */
  readonly truncation?: CodeAuditorSinkScanTruncation
}

export type CodeAuditorSinkScanTruncationReason = 'max_files' | 'max_total_bytes'

export interface CodeAuditorSinkScanTruncation {
  readonly reason: CodeAuditorSinkScanTruncationReason | null
  /** Walk that truncated first (`source` = shared code walk, `template` = supplemental template walk). */
  readonly walk: 'source' | 'template' | null
  readonly maxFiles: number
  readonly maxTotalBytes: number
  readonly bytesRead: number
}

// ---- sink detection --------------------------------------------------------------------------------------------

const isCommentLine = (line: string): boolean => /^\s*(\/\/|#(?!\{)|\*|\/\*|--)/.test(line)

/**
 * Template-language files the shared source walk never reads (Velocity / FreeMarker / Twig / ERB views, and XML
 * documents that embed template macros). Their directives start with `#` / `<#`, so they use their own comment syntax.
 */
const TEMPLATE_LANGUAGE_EXTS: ReadonlySet<string> = new Set([
  '.vm',
  '.ftl',
  '.twig',
  '.erb',
  '.xml',
])
/** Extensions the supplemental template walk reads: template languages plus Groovy scripts (code-shaped). */
const TEMPLATE_WALK_EXTS: ReadonlySet<string> = new Set([...TEMPLATE_LANGUAGE_EXTS, '.groovy'])
const isTemplateCommentLine = (line: string): boolean => /^\s*(##|#\*|<#--|\{#|<%#|<!--)/.test(line)
/** JVM-style `import a.b.C;` / `package a.b;` declarations name a type, never call it. */
const isJvmDeclarationLine = (line: string): boolean =>
  /^\s*(import(\s+static)?|package)\s+[\w.]+(\.\*)?\s*;?\s*$/.test(line)

/** The call's argument text carries string interpolation / concatenation (not a constant literal). */
function hasInterpolation(args: string): boolean {
  return (
    /`[^`]*\$\{/.test(args) ||
    /#\{/.test(args) ||
    /\bf["']/.test(args) ||
    /["']\s*%\s*[\w(]/.test(args) ||
    /\.format\s*\(/.test(args) ||
    /["']\s*\+\s*\w/.test(args) ||
    /\w\s*\+\s*["']/.test(args) ||
    /\bString\.format\s*\(|\bsprintf\s*\(|\bfmt\.Sprintf\s*\(/.test(args)
  )
}

const SQL_KEYWORD = /\b(select|insert|update|delete|where|order\s+by|group\s+by)\b/i

/** Always-unsafe raw SQL entrypoints (dynamic string by contract). */
const SQL_UNSAFE_ALWAYS: readonly RegExp[] = [
  /\$(queryRawUnsafe|executeRawUnsafe)\s*\(/,
  /\bfind_by_sql\s*\(\s*["'][^"']*#\{/,
]
/** ORM fragments / raw helpers: unsafe only when the argument is interpolated. */
const ORM_FRAGMENT_METHODS: ReadonlySet<string> = new Set([
  'where',
  'order',
  'group',
  'having',
  'joins',
  'reorder',
  'pluck',
  'select',
])
const SQL_EXECUTOR_METHODS: ReadonlySet<string> = new Set([
  'execute',
  'executeQuery',
  'executeUpdate',
  'query',
  'exec',
  'rawQuery',
  'createNativeQuery',
  'createQuery',
])
/** `.name(` / bare `name(` calls on the line, with the index of the call. */
function methodCalls(
  line: string,
): Array<{ readonly name: string; readonly index: number; readonly argStart: number }> {
  const out: Array<{ readonly name: string; readonly index: number; readonly argStart: number }> =
    []
  for (const m of line.matchAll(/(?:^|[\s.(=!,])([A-Za-z_]\w*)\s*\(/g)) {
    out.push({ name: m[1]!, index: m.index, argStart: m.index + m[0].length })
  }
  return out
}
const SQL_UNSAFE_WHEN_INTERPOLATED: readonly RegExp[] = [
  /\bArel\.sql\s*\(/,
  /(^|[^\w])raw\s*\(/,
  /\b(extra|RawSQL)\s*\(/,
]
/** Generic executors: unsafe only with an interpolated argument that is visibly SQL. */
const SQL_EXECUTORS: readonly RegExp[] = [/\bexecute_sql\s*\(/]

function isSqlSink(line: string): boolean {
  if (SQL_UNSAFE_ALWAYS.some(re => re.test(line))) return true
  for (const re of SQL_UNSAFE_WHEN_INTERPOLATED) {
    const m = re.exec(line)
    if (m && hasInterpolation(line.slice(m.index))) return true
  }
  for (const call of methodCalls(line)) {
    const args = line.slice(call.argStart)
    if (ORM_FRAGMENT_METHODS.has(call.name) && /^\s*["'`]/.test(args) && hasInterpolation(args))
      return true
    if (SQL_EXECUTOR_METHODS.has(call.name) && hasInterpolation(args) && SQL_KEYWORD.test(line))
      return true
  }
  for (const re of SQL_EXECUTORS) {
    const m = re.exec(line)
    if (m && hasInterpolation(line.slice(m.index)) && SQL_KEYWORD.test(line)) return true
  }
  return false
}

/** JVM / server template + expression engines evaluating a runtime string (Java, Groovy, Kotlin, or embedded macros). */
const ENGINE_TEMPLATE_EVAL: readonly RegExp[] = [
  /\bVelocity\.evaluate\s*\(|\bVelocityEngine\b/,
  /[Vv]elocity\w*(\(\s*\))?\.evaluate\s*\(/,
  /\bGroovyShell\b|\bGroovyClassLoader\b/,
  /\bEval\.(me|x|xy|xyz)\s*\(/,
  /\bnew\s+ScriptEngineManager\s*\(|\.getEngineBy(Name|Extension|MimeType)\s*\(/,
  /\bnew\s+Template\s*\([^)]*\bnew\s+StringReader\s*\(|\bnew\s+StringTemplateLoader\s*\(/,
  /\bnew\s+JexlBuilder\s*\(|\b\w*[Jj]exl\w*\.create(Expression|Script)\s*\(/,
  /\bSpelExpressionParser\b/,
  /\.parseExpression\s*\(\s*[A-Za-z_$]/,
  /\b(Ognl|MVEL)\.(getValue|setValue|parseExpression|eval|executeExpression|compileExpression)\s*\(/,
]
/** Template-language directives that evaluate a runtime value as a template (never a static include / render). */
const TEMPLATE_DIRECTIVE_EVAL: readonly RegExp[] = [
  /#evaluate\s*\(\s*["']?\$/,
  /\$!?[\w.{}]*\.evaluate\s*\(\s*["']?\$/,
  /[\w)\]]\?(eval|interpret)(?![\w=])/,
  /[\w")\]]\?new\s*\(/,
  /\btemplate_from_string\s*\(/,
]

const TEMPLATE_EVAL: readonly RegExp[] = [
  ...ENGINE_TEMPLATE_EVAL,
  /->createTemplate\s*\(/,
  /\bLiquid::Template\.parse\s*\(/,
  /\brender_template_string\s*\(/,
  /\bjinja2\.Template\s*\(/,
  /\.from_string\s*\(/,
  /\bnew\s+Function\s*\(/,
  /(^|[^\w.$])eval\s*\(/,
  /\bvm\.runIn(New|This)?Context\s*\(/,
  /\bERB\.new\s*\(/,
  /\binstance_eval\s*\(|\bclass_eval\s*\(/,
]

const OUTBOUND_FETCH: readonly RegExp[] = [
  /\brequests\.(get|post|put|patch|delete|head|request)\s*\(/,
  /\burllib\.request\.urlopen\s*\(|(^|[^\w.])urlopen\s*\(/,
  /\bhttpx\.(get|post|put|request|stream)\s*\(/,
  /(^|[^\w.])fetch\s*\(/,
  /\baxios(\.(get|post|put|patch|delete|head|request))?\s*\(/,
  /\bgot(\.(get|post))?\s*\(/,
  /\bNet::HTTP\.(get|get_response|start|post_form)\b|\bURI\.open\s*\(|\bHTTParty\.(get|post)\s*\(/,
  /\.(getForObject|getForEntity|postForObject|exchange)\s*\(/,
  /\bnew\s+URL\s*\([^)]*\)\s*\.openConnection\s*\(/,
  /\bhttp\.(Get|Post|Head)\s*\(/,
]
/** Request-derived identifiers an outbound URL argument must mention (literal-only URLs are never sinks). */
const REQUEST_TOKENS: ReadonlySet<string> = new Set([
  'req',
  'request',
  'params',
  'query',
  'body',
  'args',
  'form',
  'input',
  'url',
  'uri',
  'target',
  'link',
  'callback',
  'webhook',
  'endpoint',
  'host',
  'src',
  'href',
  'redirect',
  'dest',
  'destination',
  'feed',
  'image',
  'avatar',
])
/** Client-rendered component files: an outbound fetch there runs in the browser, never a server-side fetcher. */
const CLIENT_COMPONENT_EXTS: ReadonlySet<string> = new Set(['.tsx', '.jsx', '.vue', '.svelte'])

function isOutboundFetchSink(line: string): boolean {
  for (const re of OUTBOUND_FETCH) {
    const m = re.exec(line)
    if (!m) continue
    const args = line.slice(m.index + m[0].length).trimStart()
    // A pure constant URL literal (no interpolation) is not request-derived.
    if (/^(["'])[^"'`]*\1\s*[,)]/.test(args) || /^`[^`$]*`\s*[,)]/.test(args)) continue
    const words = args.split(/[^A-Za-z_]+/).map(w => w.toLowerCase())
    if (
      words.some(w => REQUEST_TOKENS.has(w) || [...REQUEST_TOKENS].some(t => w.endsWith(`_${t}`)))
    )
      return true
    if (/[a-z](Url|Uri|Host|Endpoint|Target|Link)\b/.test(args)) return true
  }
  return false
}

function sinkClassOf(line: string, ext: string): CodeAuditorSinkClass | null {
  if (TEMPLATE_LANGUAGE_EXTS.has(ext)) {
    // View / XML documents: only template-evaluation directives and embedded engine calls (no SQL / fetch shapes).
    const hit =
      TEMPLATE_DIRECTIVE_EVAL.some(re => re.test(line)) ||
      ENGINE_TEMPLATE_EVAL.some(re => re.test(line)) ||
      (ext === '.erb' && TEMPLATE_EVAL.some(re => re.test(line)))
    return hit ? 'template_eval' : null
  }
  if (isJvmDeclarationLine(line)) return null
  if (isSqlSink(line)) return 'sql_interpolation'
  if (TEMPLATE_EVAL.some(re => re.test(line))) return 'template_eval'
  if (!CLIENT_COMPONENT_EXTS.has(ext) && isOutboundFetchSink(line)) return 'outbound_fetch'
  return null
}

// ---- sibling auth-guard asymmetry (structural) -----------------------------------------------------------------
//
// Guards are recognized by STRUCTURE, never by name: each route handler's wrappers are the middleware arguments
// between its path and its handler (Express-style), its non-route decorators and `Depends(..)` parameters
// (Flask / Django / FastAPI / Spring / Nest), or a `.use(..)`-derived procedure builder (tRPC). A wrapper applied to
// >= 2 sibling handlers in the same file but missing on >= 1 sibling is the asymmetry lead.

/** Handlers that are legitimately public (auth bootstrap, health, inbound webhooks) never count as unguarded. */
const PUBLIC_HANDLER_TOKENS: ReadonlySet<string> = new Set([
  'login',
  'logout',
  'signin',
  'signup',
  'register',
  'health',
  'healthz',
  'ping',
  'status',
  'forgot',
  'reset',
  'callback',
  'webhook',
  'webhooks',
  'oauth',
  'csrf',
  'metrics',
  'version',
])
/** Whole-word (camelCase / path segment aware) match, so language keywords like `public` never count. */
const isPublicHandler = (text: string): boolean =>
  text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .some(t => PUBLIC_HANDLER_TOKENS.has(t))

const JS_ROUTE_CALL =
  /\b(app|router|api|routes?|server|[a-z]\w*Router)\.(get|post|put|patch|delete|all)\s*\(/
const PROCEDURE_ENTRY = /^\s*['"]?\w+['"]?\s*:\s*([A-Za-z_]\w*)\s*\./
/** `name = base.use(..)` — a middleware-derived builder (tRPC `protectedProcedure = t.procedure.use(..)`). */
const DERIVED_BUILDER = /\b([A-Za-z_]\w*)\s*=\s*[\w.]+\.use\s*\(/g
/** Route decorator names, matched case-insensitively (`@app.get`, `@GetMapping`, `@Post()`, `@api_view`, `@Query`). */
const ROUTE_DECORATOR_NAMES: ReadonlySet<string> = new Set([
  'route',
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'api_view',
  'action',
  'getmapping',
  'postmapping',
  'putmapping',
  'patchmapping',
  'deletemapping',
  'requestmapping',
  'query',
  'mutation',
])
const decoratorName = (line: string): string | null =>
  /^\s*@((?:\w+\.)*\w+)/.exec(line)?.[1] ?? null
const isRouteDecorator = (line: string): boolean => {
  const name = decoratorName(line)
  return name !== null && ROUTE_DECORATOR_NAMES.has((name.split('.').pop() ?? name).toLowerCase())
}
/** Signature-only annotations that never gate access. */
const NON_GATING_DECORATORS: ReadonlySet<string> = new Set([
  'Override',
  'staticmethod',
  'classmethod',
  'property',
])
const DEF_LINE =
  /^\s*(export\s+)?(public\s+|private\s+|protected\s+)?(async\s+)?(def|function|fun|\w[\w<>,\s]*\s+\w+\s*\(|\w+\s*\()/

const CLASS_DECL = /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+\w/

interface HandlerSite {
  readonly line: number
  readonly wrappers: ReadonlySet<string>
  readonly publicHandler: boolean
}

const parenDepth = (text: string): number =>
  (text.match(/\(/g) ?? []).length - (text.match(/\)/g) ?? []).length

/** Split a call's argument text at top-level commas (string literals and nested brackets are respected). */
function topLevelArgs(text: string): string[] {
  const args: string[] = []
  let depth = 0,
    quote: string | null = null,
    cur = ''
  for (const ch of text) {
    if (quote) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch
    else if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break
      depth -= 1
    } else if (ch === ',' && depth === 0) {
      args.push(cur.trim())
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur.trim()) args.push(cur.trim())
  return args
}

/** Leading identifier chain of a middleware argument (`passport.authenticate('jwt')` -> `passport.authenticate`). */
const calleeOf = (arg: string): string | null =>
  /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)/.exec(arg)?.[1] ?? null

function jsRouteSite(lines: readonly string[], i: number, m: RegExpExecArray): HandlerSite {
  // Middleware may wrap onto the next lines: read until the call's argument list closes (bounded lookahead).
  let span = lines[i]!.slice(m.index + m[0].length)
  for (let k = i + 1; k < lines.length && k - i <= 2 && parenDepth(`(${span}`) > 0; k += 1)
    span += ` ${lines[k]!}`
  const args = topLevelArgs(span)
  const wrappers = new Set<string>()
  for (const arg of args.slice(1, -1)) {
    const callee = calleeOf(arg)
    if (callee && callee !== 'async' && callee !== 'function') wrappers.add(callee)
  }
  return { line: i + 1, wrappers, publicHandler: isPublicHandler(args[0] ?? '') }
}

/** Guard-list decorators whose ARGUMENTS are the protective wrappers (`@UseGuards(AuthGuard, PolicyGuard(..))`). */
const GUARD_LIST_DECORATORS: ReadonlySet<string> = new Set(['UseGuards', 'Guards'])

/**
 * Every guard callee of the guard-list decorators, recorded verbatim (`UseGuards(PolicyGuard)`,
 * `UseGuards(NoPermissionGuard)`): a guard's NAME is never interpreted, so a sibling missing a guard its peers wear is
 * a purely structural asymmetry. A guard list with no identifiable callee (spread / computed) keeps the bare decorator
 * name. `null` when no guard-list decorator is present.
 */
function guardListOf(decorators: readonly string[]): readonly string[] | null {
  let found = false
  const wrappers: string[] = []
  for (const d of decorators) {
    const base = decoratorName(d)?.split('.').pop() ?? ''
    if (!GUARD_LIST_DECORATORS.has(base) || !d.includes('(')) continue
    found = true
    const callees = topLevelArgs(d.slice(d.indexOf('(') + 1))
      .map(arg => calleeOf(arg.startsWith('new ') ? arg.slice(4).trimStart() : arg))
      .filter((c): c is string => c !== null)
    wrappers.push(...(callees.length > 0 ? callees.map(c => `${base}(${c})`) : [base]))
  }
  return found ? wrappers : null
}

function decoratedSite(
  decorators: readonly string[],
  start: number,
  defLine: string,
  classGuards: readonly string[],
): HandlerSite {
  const wrappers = new Set<string>()
  const guardList = guardListOf(decorators)
  for (const d of decorators) {
    const name = decoratorName(d)
    if (guardList && GUARD_LIST_DECORATORS.has(name?.split('.').pop() ?? '')) continue
    if (name && !isRouteDecorator(d) && !NON_GATING_DECORATORS.has(name)) wrappers.add(name)
  }
  for (const w of guardList ?? []) wrappers.add(w)
  // Class-level guards run before (and in addition to) any method-level guard list, so every method inherits them.
  for (const w of classGuards) wrappers.add(w)
  for (const dep of defLine.matchAll(/\bDepends\(\s*([A-Za-z_][\w.]*)/g))
    wrappers.add(`Depends(${dep[1]!})`)
  return {
    line: start,
    wrappers,
    publicHandler: isPublicHandler(`${decorators.join(' ')} ${defLine}`),
  }
}

function handlerSites(file: RepoSourceFile, derivedBuilders: ReadonlySet<string>): HandlerSite[] {
  const lines = file.text.split('\n')
  const out: HandlerSite[] = []
  let decorators: string[] = []
  let decoratorStart = 0
  let classGuards: readonly string[] = []
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    if (isCommentLine(line) && !/^\s*@/.test(line)) continue
    const js = /^\s*@/.test(line) ? null : JS_ROUTE_CALL.exec(line)
    if (js && /^\s*["'`]/.test(line.slice(js.index + js[0].length))) {
      out.push(jsRouteSite(lines, i, js))
      continue
    }
    const proc = PROCEDURE_ENTRY.exec(line)
    if (proc && /\.(query|mutation|subscription|use|input)\s*\(/.test(line)) {
      const wrappers = new Set<string>()
      if (derivedBuilders.has(proc[1]!)) wrappers.add(proc[1]!)
      for (const use of line.matchAll(/\.use\s*\(\s*([A-Za-z_]\w*)/g)) wrappers.add(use[1]!)
      out.push({ line: i + 1, wrappers, publicHandler: isPublicHandler(line.split(':')[0] ?? '') })
      continue
    }
    if (decorators.length > 0 && parenDepth(decorators[decorators.length - 1]!) > 0) {
      // Decorator arguments wrapped onto the next line(s): fold them into the open decorator.
      decorators[decorators.length - 1] += ` ${line.trim()}`
      continue
    }
    if (/^\s*@/.test(line)) {
      if (decorators.length === 0) decoratorStart = i + 1
      decorators.push(line)
      continue
    }
    if (CLASS_DECL.test(line)) {
      classGuards = guardListOf(decorators) ?? []
      decorators = []
      continue
    }
    if (decorators.length > 0 && line.trim() !== '') {
      if (decorators.some(isRouteDecorator) && DEF_LINE.test(line) && !/\bclass\b/.test(line)) {
        out.push(decoratedSite(decorators, decoratorStart, line, classGuards))
      }
      decorators = []
    }
  }
  return out
}

function guardAsymmetryOf(
  file: RepoSourceFile,
  derivedBuilders: ReadonlySet<string>,
): CodeAuditorGuardAsymmetry | null {
  const sites = handlerSites(file, derivedBuilders)
  const counts = new Map<string, number>()
  for (const s of sites) for (const w of s.wrappers) counts.set(w, (counts.get(w) ?? 0) + 1)
  let best: CodeAuditorGuardAsymmetry | null = null
  for (const [wrapper, guarded] of counts) {
    if (guarded < 2 || guarded >= sites.length) continue
    const unguardedLines = sites
      .filter(s => !s.wrappers.has(wrapper) && !s.publicHandler)
      .map(s => s.line)
    if (unguardedLines.length === 0) continue
    if (!best || guarded > best.guardedHandlers)
      best = { file: file.rel, wrapper, guardedHandlers: guarded, unguardedLines }
  }
  return best
}

function derivedBuildersOf(index: RepoSourceIndex): Set<string> {
  const out = new Set<string>()
  for (const f of index.files) for (const m of f.text.matchAll(DERIVED_BUILDER)) out.add(m[1]!)
  return out
}

// ---- index + render --------------------------------------------------------------------------------------------

function sinksOfFile(file: RepoSourceFile): CodeAuditorSinkSite[] {
  const out: CodeAuditorSinkSite[] = []
  const comment = TEMPLATE_LANGUAGE_EXTS.has(file.ext) ? isTemplateCommentLine : isCommentLine
  const lines = file.text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    if (comment(line)) continue
    const sinkClass = sinkClassOf(line, file.ext)
    if (sinkClass !== null) out.push({ file: file.rel, line: i + 1, sinkClass })
  }
  return out
}

/** Scan an already-walked repo source index (pure; no I/O). */
export function scanCodeAuditorSinks(index: RepoSourceIndex): CodeAuditorSinkIndex {
  const sinks: CodeAuditorSinkSite[] = []
  const guardAsymmetries: CodeAuditorGuardAsymmetry[] = []
  const derivedBuilders = derivedBuildersOf(index)
  for (const file of index.files) {
    sinks.push(...sinksOfFile(file))
    const asym = guardAsymmetryOf(file, derivedBuilders)
    if (asym) guardAsymmetries.push(asym)
  }
  return { sinks, guardAsymmetries, filesScanned: index.files.length, truncated: index.truncated }
}

type ScanBudgets = ReturnType<typeof resolveCodeAuditorSinkScanBudgets>

/**
 * Generated / story trees skipped by the sink-index source walk BEFORE they count against `maxFiles` (codegen GraphQL
 * clients, OpenAPI SDKs, Storybook stories: never request handlers or server sinks). Shared DAO / policy walks keep
 * their own skip set; only the sink index opts in.
 */
export const CODE_AUDITOR_SINK_WALK_EXTRA_SKIP_DIRS: ReadonlySet<string> = new Set([
  'generated',
  '__generated__',
  'generated-metadata',
  '__stories__',
  'stories',
])

/** Build / test / vendored trees the template walk never descends into (views live under `src/main/resources` etc.). */
const TEMPLATE_WALK_SKIP_DIRS: ReadonlySet<string> = new Set([
  ...CODE_AUDITOR_SINK_WALK_EXTRA_SKIP_DIRS,
  'node_modules',
  'dist',
  'build',
  'out',
  'target',
  'vendor',
  'coverage',
  'tmp',
  'log',
  'logs',
  'bin',
  'obj',
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  'e2e',
  'fixtures',
  '__fixtures__',
  '__mocks__',
  'docs',
  'examples',
  '__pycache__',
  'venv',
  'cypress',
  'storybook',
  'locales',
  'translations',
])

/**
 * Supplemental bounded, symlink-free, secret-free walk over template-language / Groovy files (the shared source walk
 * reads code extensions only). Each file is scanned and dropped immediately; files above `maxFileBytes` (large XML
 * exports) are skipped, and the file / byte ceilings surface as `truncated`.
 */
function scanTemplateFiles(repoDir: string, budgets: ScanBudgets): TemplateWalk {
  const sinks: CodeAuditorSinkSite[] = []
  let filesScanned = 0,
    bytesRead = 0,
    truncated = false
  let root: string
  try {
    root = realpathSync(repoDir)
  } catch {
    return { sinks, filesScanned, truncated, bytesRead }
  }
  const visit = (abs: string, rel: string, depth: number): void => {
    let names: string[]
    try {
      names = orderRepoWalkEntries(readdirSync(abs))
    } catch {
      return
    }
    for (const name of names) {
      if (truncated) return
      if (filesScanned >= budgets.maxFiles || bytesRead >= budgets.maxTotalBytes) {
        truncated = true
        return
      }
      if (name.startsWith('.')) continue
      const childAbs = join(abs, name)
      const childRel = rel ? `${rel}/${name}` : name
      const st = lstatSync(childAbs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (depth < budgets.maxDepth && !TEMPLATE_WALK_SKIP_DIRS.has(name))
          visit(childAbs, childRel, depth + 1)
        continue
      }
      const dot = name.lastIndexOf('.')
      const ext = dot > 0 ? name.slice(dot).toLowerCase() : ''
      if (!st.isFile() || !TEMPLATE_WALK_EXTS.has(ext) || /[._-](test|spec)\./i.test(name)) continue
      if (st.size > budgets.maxFileBytes || isSecretWorkspacePath(childRel)) continue
      let text: string
      try {
        text = readFileSync(childAbs, 'utf8')
      } catch {
        continue
      }
      if (text.includes('\u0000')) continue
      filesScanned += 1
      bytesRead += text.length
      sinks.push(...sinksOfFile({ rel: childRel, ext, text }))
    }
  }
  visit(root, '', 0)
  return { sinks, filesScanned, truncated, bytesRead }
}

interface TemplateWalk {
  sinks: CodeAuditorSinkSite[]
  filesScanned: number
  truncated: boolean
  bytesRead: number
}

const truncationReasonOf = (
  files: number,
  budgets: ScanBudgets,
): CodeAuditorSinkScanTruncationReason =>
  files >= budgets.maxFiles ? 'max_files' : 'max_total_bytes'

/**
 * Walk `repoDir` under the resolved DAO scan budgets (shared source walk + supplemental template walk) and build the
 * sink index (missing repo => empty index).
 */
export function buildCodeAuditorSinkIndex(
  repoDir: string,
  budgets: ScanBudgets = resolveCodeAuditorSinkScanBudgets(),
): CodeAuditorSinkIndex {
  const source = buildRepoSourceIndex(repoDir, budgets, {
    extraSkipDirs: CODE_AUDITOR_SINK_WALK_EXTRA_SKIP_DIRS,
  })
  const code = scanCodeAuditorSinks(source)
  const templates = scanTemplateFiles(repoDir, budgets)
  const walk = code.truncated ? 'source' : templates.truncated ? 'template' : null
  const reason =
    walk === 'source'
      ? truncationReasonOf(source.files.length, budgets)
      : walk === 'template'
        ? truncationReasonOf(templates.filesScanned, budgets)
        : null
  return {
    sinks: [...code.sinks, ...templates.sinks],
    guardAsymmetries: code.guardAsymmetries,
    filesScanned: code.filesScanned + templates.filesScanned,
    truncated: walk !== null,
    truncation: {
      reason,
      walk,
      maxFiles: budgets.maxFiles,
      maxTotalBytes: budgets.maxTotalBytes,
      bytesRead: source.bytesRead + templates.bytesRead,
    },
  }
}

const SINK_CLASS_ORDER: readonly CodeAuditorSinkClass[] = [
  'sql_interpolation',
  'template_eval',
  'outbound_fetch',
]

/** Round-robin across sink classes so one noisy class never crowds the others out of the rendered lane. */
function interleaveByClass(sinks: readonly CodeAuditorSinkSite[]): CodeAuditorSinkSite[] {
  const byClass = SINK_CLASS_ORDER.map(c => sinks.filter(s => s.sinkClass === c))
  const out: CodeAuditorSinkSite[] = []
  for (let k = 0; out.length < sinks.length; k += 1) {
    for (const lane of byClass) if (k < lane.length) out.push(lane[k]!)
  }
  return out
}

/** Compact `file:line class` render for the auditor's system prefix; empty string when nothing was found. */
export function renderCodeAuditorSinkIndex(index: CodeAuditorSinkIndex): string {
  if (index.sinks.length === 0 && index.guardAsymmetries.length === 0) return ''
  const max = SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX
  const out: string[] = [
    `## Pre-indexed sink map ($0 static scan of ${index.filesScanned} files${index.truncated ? ', walk truncated' : ''}; ` +
      'leads only: trace input -> sink before emitting)',
  ]
  if (index.sinks.length > 0) {
    out.push(`### Dangerous sink call-sites (${index.sinks.length})`)
    const ordered = interleaveByClass(index.sinks)
    out.push(...ordered.slice(0, max).map(s => `- ${s.file}:${s.line} ${s.sinkClass}`))
    if (ordered.length > max) out.push(`- …+${ordered.length - max} more (grep_source)`)
  }
  if (index.guardAsymmetries.length > 0) {
    out.push(`### Sibling auth-guard asymmetry (${index.guardAsymmetries.length} file(s))`)
    const ranked = [...index.guardAsymmetries].sort((a, b) => b.guardedHandlers - a.guardedHandlers)
    out.push(
      ...ranked
        .slice(0, max)
        .map(
          a =>
            `- ${a.file}: ${a.guardedHandlers} sibling(s) wrapped by ${a.wrapper}; missing at line ${a.unguardedLines.join(', ')}`,
        ),
    )
    if (ranked.length > max) out.push(`- …+${ranked.length - max} more (read_source)`)
  }
  return out.join('\n')
}
