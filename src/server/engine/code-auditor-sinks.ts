/**
 * `$0` deterministic sink pre-index for the streaming Code Auditor (white-box runs).
 *
 * A thin projection over the `SinkHypothesisCompiler`'s repo-wide sink-site pass (`compileSinkSites`: one bounded,
 * symlink-free, secret-free source walk plus one template / Groovy walk under the resolved Code Auditor scan budgets),
 * so ONE authoritative sink grammar (`sink-high-impact-families.ts` + `sink-family-sql-polyglot.ts`, 6 stacks) serves
 * both `SessionStaticSurface` and the Code Auditor. It yields a compact structured starting map read on turn one:
 *   - high-impact sink call-sites (interpolated SQL, template / expression evaluation, command execution, path /
 *     archive extraction, request-derived outbound fetchers, auth / token state transitions) as `file:line sinkClass`
 *     only — no source text is ever copied;
 *   - sibling auth-guard asymmetry (structural, over the SAME walked source files): a file where >= 2 route handlers
 *     share a wrapper (middleware, decorator, `Depends(..)`, `.use(..)`-derived builder) and >= 1 sibling handler omits
 *     it (auth-infra / public handlers like login or health are never counted as unguarded).
 * The index is a lead map, never a finding: every trace still closes through emit_blueprint -> live verification.
 */
import type { RepoSourceFile, RepoSourceIndex } from '../discovery/audit/data-access-obligations.ts'
import {
  compileSinkSites,
  type CompiledSinkHypothesis,
} from '../discovery/audit/sink-hypothesis-compiler.ts'
import {
  isCommentLine,
  sinkClassOfKind,
  type SinkSiteClass,
} from '../discovery/audit/sink-high-impact-families.ts'
import { TEMPLATE_LANGUAGE_EXTS } from '../discovery/audit/sink-template-family.ts'
import {
  resolveCodeAuditorSinkScanBudgets,
  SWARM_HUNTER_FOCUS_LEADS_RENDER_MAX,
} from '../run-safety-budgets.ts'
import {
  calleeOf,
  chainsRouteCalls,
  jsRouteCallsAt,
  parenDepth,
  topLevelArgs,
} from './code-auditor-route-calls.ts'

/** The compiler's sink-site classes (one authoritative grammar). */
export type CodeAuditorSinkClass = SinkSiteClass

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

// ---- index (projection over the sink compiler) + render --------------------------------------------------------

/** Sibling guard asymmetries over an already-walked source index (pure; no I/O). */
function guardAsymmetriesOf(index: RepoSourceIndex): CodeAuditorGuardAsymmetry[] {
  const derivedBuilders = derivedBuildersOf(index)
  return index.files.flatMap(file => guardAsymmetryOf(file, derivedBuilders) ?? [])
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

const truncationReasonOf = (
  files: number,
  budgets: ScanBudgets,
): CodeAuditorSinkScanTruncationReason =>
  files >= budgets.maxFiles ? 'max_files' : 'max_total_bytes'

/**
 * Project the sink compiler's repo-wide site pass (`compileSinkSites`, under the resolved Code Auditor scan budgets)
 * into the auditor's sink index; guard asymmetry reuses the same walked source files (missing repo => empty index).
 */
export function buildCodeAuditorSinkIndex(
  repoDir: string,
  budgets: ScanBudgets = resolveCodeAuditorSinkScanBudgets(),
): CodeAuditorSinkIndex {
  const extraSkipDirs = CODE_AUDITOR_SINK_WALK_EXTRA_SKIP_DIRS
  const { sites, source, templates } = compileSinkSites({ repoDir, budgets, extraSkipDirs })
  const walk = source.truncated ? 'source' : templates.truncated ? 'template' : null
  const walked = walk === 'source' ? source : templates
  return {
    sinks: sites.map(s => ({ file: s.sinkFile, line: s.sinkLine, sinkClass: s.sinkClass })),
    guardAsymmetries: guardAsymmetriesOf(source),
    filesScanned: source.files.length + templates.files.length,
    truncated: walk !== null,
    truncation: {
      reason: walk === null ? null : truncationReasonOf(walked.files.length, budgets),
      walk,
      maxFiles: budgets.maxFiles,
      maxTotalBytes: budgets.maxTotalBytes,
      bytesRead: source.bytesRead + templates.bytesRead,
    },
  }
}

/** Critical classes (query / code / command execution) lead the round-robin, then the high-tier classes. */
const SINK_CLASS_ORDER: readonly CodeAuditorSinkClass[] = [
  'sql_interpolation',
  'template_eval',
  'command_exec',
  'outbound_fetch',
  'path_archive',
  'auth_state',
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

/** Compiled non-AuthZ sink hypothesis kind -> lexical sink class (keyed by compiler kind ids; `high_impact` kinds map
 * through the compiler's own {@link sinkClassOfKind}). */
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
    const sinkClass = HYPOTHESIS_SINK_CLASS[h.kind] ?? sinkClassOfKind(h.kind)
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
