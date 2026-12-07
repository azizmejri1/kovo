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
  type RepoSourceFile,
  type RepoSourceIndex,
} from '../discovery/audit/data-access-obligations.ts'
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import {
  TEMPLATE_LANGUAGE_EXTS,
  TEMPLATE_SKIP_FILENAMES,
  templateSites,
} from '../discovery/audit/sink-template-family.ts'
import {
  resolveCodeAuditorSinkScanBudgets,
  SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX,
} from '../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../static-workspace-snapshot.ts'
import {
  calleeOf,
  chainsRouteCalls,
  jsRouteCallsAt,
  parenDepth,
  topLevelArgs,
} from './code-auditor-route-calls.ts'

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
 * Template-language files (`TEMPLATE_LANGUAGE_EXTS`, shared with the sink compiler) use their own comment syntax; the
 * supplemental template walk reads them plus Groovy scripts (code-shaped).
 */
const TEMPLATE_WALK_EXTS: ReadonlySet<string> = new Set([...TEMPLATE_LANGUAGE_EXTS, '.groovy'])
const isTemplateCommentLine = (line: string): boolean =>
  /^\s*(##|#\*|<#--|\{#|<%#|<%--|<!--)/.test(line)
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

/**
 * JVM / server template + expression engines evaluating a runtime string (Java, Groovy, Kotlin, or embedded macros).
 * Evaluation CALL shapes only: a bare engine type name (field / parameter / return type) is never a sink.
 */
const ENGINE_TEMPLATE_EVAL: readonly RegExp[] = [
  /\bVelocity\.evaluate\s*\(/,
  /[Vv]elocity\w*(\(\s*\))?\.evaluate\s*\(/,
  /\bnew\s+GroovyShell\s*\([^)]*\)\s*\.(evaluate|parse|run)\s*\(/,
  /\bnew\s+GroovyClassLoader\s*\([^)]*\)\s*\.parseClass\s*\(|\.parseClass\s*\(\s*[A-Za-z_$]/,
  /\b\w*([Ss]hell|[Ee]ngine)\.(evaluate|eval|parse)\s*\(\s*[A-Za-z_$]/,
  /\bEval\.(me|x|xy|xyz)\s*\(/,
  /\bnew\s+ScriptEngineManager\s*\(|\.getEngineBy(Name|Extension|MimeType)\s*\(/,
  /\bnew\s+Template\s*\([^)]*\bnew\s+StringReader\s*\(|\bnew\s+StringTemplateLoader\s*\(/,
  /\bnew\s+JexlBuilder\s*\(|\b\w*[Jj]exl\w*\.create(Expression|Script)\s*\(/,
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
  /\.(parseContent|renderText|getRenderedContent|parseGroovyFromString)\s*\(\s*["']?\$/,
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
  const chained = chainsRouteCalls(file.text)
  const out: HandlerSite[] = []
  let decorators: string[] = []
  let decoratorStart = 0
  let classGuards: readonly string[] = []
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    if (isCommentLine(line) && !/^\s*@/.test(line)) continue
    const calls = /^\s*@/.test(line) ? [] : jsRouteCallsAt(lines, i, chained)
    if (calls.length > 0) {
      for (const c of calls)
        out.push({ line: c.line, wrappers: c.wrappers, publicHandler: isPublicHandler(c.pathArg) })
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

/** Template documents: taint-proven sink-compiler sites first, then directive-level matches (deduped by line). */
function sinksOfFile(file: RepoSourceFile): CodeAuditorSinkSite[] {
  const template = TEMPLATE_LANGUAGE_EXTS.has(file.ext)
  const out: CodeAuditorSinkSite[] = template
    ? templateSites(file.rel, file.text).map(t => ({
        file: file.rel,
        line: t.line,
        sinkClass: t.kind === 'dynamic_sql_query' ? 'sql_interpolation' : 'template_eval',
      }))
    : []
  const proven = new Set(out.map(s => s.line))
  const comment = template ? isTemplateCommentLine : isCommentLine
  const lines = file.text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    if (proven.has(i + 1) || comment(line)) continue
    const sinkClass = sinkClassOf(line, file.ext)
    if (sinkClass !== null) out.push({ file: file.rel, line: i + 1, sinkClass })
  }
  return out.sort((a, b) => a.line - b.line)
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
      // Lexical order: template / view modules (`*-ui`, `*-web`, `webapp`) are never demoted behind code modules.
      names = [...readdirSync(abs)].sort()
    } catch {
      return
    }
    for (const name of names) {
      if (truncated) return
      if (filesScanned >= budgets.maxFiles || bytesRead >= budgets.maxTotalBytes) {
        truncated = true
        return
      }
      if (name.startsWith('.') || TEMPLATE_SKIP_FILENAMES.has(name)) continue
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

const isTemplateSink = (s: CodeAuditorSinkSite): boolean =>
  TEMPLATE_LANGUAGE_EXTS.has(s.file.slice(s.file.lastIndexOf('.')).toLowerCase())

function roundRobin<T>(lanes: readonly (readonly T[])[]): T[] {
  const total = lanes.reduce((n, lane) => n + lane.length, 0)
  const out: T[] = []
  for (let k = 0; out.length < total; k += 1) {
    for (const lane of lanes) if (k < lane.length) out.push(lane[k]!)
  }
  return out
}

/**
 * Round-robin across sink classes so one noisy class never crowds the others out of the rendered lane; inside a class,
 * template-document sinks alternate with code sinks (template first) so code type noise never starves templates.
 */
function interleaveByClass(sinks: readonly CodeAuditorSinkSite[]): CodeAuditorSinkSite[] {
  return roundRobin(
    SINK_CLASS_ORDER.map(c => {
      const lane = sinks.filter(s => s.sinkClass === c)
      return roundRobin([lane.filter(isTemplateSink), lane.filter(s => !isTemplateSink(s))])
    }),
  )
}

/** Compiled non-AuthZ sink hypothesis kind -> lexical sink class (keyed by compiler kind ids). */
const HYPOTHESIS_SINK_CLASS: Readonly<Record<string, CodeAuditorSinkClass>> = {
  template_expression_eval: 'template_eval',
  dynamic_sql_query: 'sql_interpolation',
  outbound_ssrf_sink: 'outbound_fetch',
}

type PrioritizedSinkHypothesis = Pick<CompiledSinkHypothesis, 'kind' | 'file' | 'line'>

/**
 * Route-bound compiled hypotheses (already risk-ranked) lead the lexical walk: one site per (file, sink class), then the
 * class-interleaved walk minus any `file:line` already shown, so a routed template is never buried by unrouted ones.
 */
function rankedSites(
  sinks: readonly CodeAuditorSinkSite[],
  prioritized: readonly PrioritizedSinkHypothesis[],
): CodeAuditorSinkSite[] {
  const seenFileClass = new Set<string>()
  const seen = new Set<string>()
  const lead: CodeAuditorSinkSite[] = []
  for (const h of prioritized) {
    const sinkClass = HYPOTHESIS_SINK_CLASS[h.kind]
    if (!sinkClass || seenFileClass.has(`${h.file}|${sinkClass}`)) continue
    seenFileClass.add(`${h.file}|${sinkClass}`)
    seen.add(`${h.file}:${h.line}`)
    lead.push({ file: h.file, line: h.line, sinkClass })
  }
  return [...lead, ...interleaveByClass(sinks).filter(s => !seen.has(`${s.file}:${s.line}`))]
}

/** Compact `file:line class` render for the auditor's system prefix; empty string when nothing was found. */
export function renderCodeAuditorSinkIndex(
  index: CodeAuditorSinkIndex,
  prioritizedHypotheses: readonly PrioritizedSinkHypothesis[] = [],
): string {
  if (index.sinks.length === 0 && index.guardAsymmetries.length === 0) return ''
  const max = SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX
  const out: string[] = [
    `## Pre-indexed sink map ($0 static scan of ${index.filesScanned} files${index.truncated ? ', walk truncated' : ''}; ` +
      'leads only: trace input -> sink before emitting)',
  ]
  const ordered = rankedSites(index.sinks, prioritizedHypotheses)
  if (ordered.length > 0) {
    out.push(`### Dangerous sink call-sites (${ordered.length})`)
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
