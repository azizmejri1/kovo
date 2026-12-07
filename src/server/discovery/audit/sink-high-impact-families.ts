/**
 * High-impact sink grammar for the `SinkHypothesisCompiler` (defensive white-box QA, `$0` LLM).
 *
 * One authoritative line-level classifier for the high-impact sink classes across the six stacks (TS/JS, Python, Go,
 * Ruby, Java/Kotlin, PHP), plus dynamic SQL from `sink-family-sql-polyglot.ts`:
 *   1. `template_eval`: template / expression / sandbox evaluation of runtime text (`vm` / `vm2` / `isolated-vm`,
 *      Handlebars / EJS / Nunjucks / Liquid, Jinja2, Go `text/template`, ERB, SpEL / Velocity / Groovy, Twig);
 *   2. `path_archive`: archive extraction (zip-slip shapes) and filesystem / upload paths built from request reads;
 *   3. `command_exec`: shell / process execution of non-constant command text;
 *   4. `outbound_fetch`: outbound fetchers (HTTP clients, headless browsers, PDF renderers) taking a request-derived URL;
 *   5. `auth_state`: token / session state transitions bound to caller input or with signature checks disabled.
 * Every table is framework / stdlib API grammar, never an application noun. Sites are `file:line class` leads only
 * (no source text is copied); the compiler binds the ones a route reaches into `high_impact` hypotheses.
 */
import type ts from 'typescript'
import * as dao from './data-access-obligations.ts'
import type { ReachedFn } from './sink-callgraph-binder.ts'
import { GO_REQUEST_READS } from './sink-go-request-reads.ts'
import * as sql from './sink-family-sql-polyglot.ts'
import {
  TEMPLATE_LANGUAGE_EXTS,
  TEMPLATE_SKIP_FILENAMES,
  templateSites,
} from './sink-template-family.ts'

export type SinkSiteClass =
  | 'sql_interpolation'
  | 'template_eval'
  | 'command_exec'
  | 'path_archive'
  | 'outbound_fetch'
  | 'auth_state'
/** Potential CVSS band of a confirmed sink: code / command / query execution is critical, the rest high. */
export type CvssPotentialTier = 'critical' | 'high'
export interface SinkSite {
  readonly sinkFile: string
  readonly sinkLine: number
  readonly sinkClass: SinkSiteClass
}

/** sink class -> [`high_impact` hypothesis kind, suggested kernel oracle, CVSS potential tier, summary label]. */
const CLASS_META = {
  sql_interpolation: ['raw_sql_text', 'sqli_boolean', 'critical', 'an interpolated SQL'],
  template_eval: [
    'sandbox_expression_eval',
    'compute_expr',
    'critical',
    'a template / expression eval',
  ],
  command_exec: ['os_command_exec', 'compute_expr', 'critical', 'an OS command execution'],
  path_archive: ['path_archive_write', 'path_traversal', 'high', 'a filesystem path / archive'],
  outbound_fetch: ['outbound_fetch_url', 'ssrf', 'high', 'an outbound fetch'],
  auth_state: ['auth_state_transition', 'auth_state_machine', 'high', 'an auth / token state'],
} as const satisfies Readonly<
  Record<SinkSiteClass, readonly [string, string, CvssPotentialTier, string]>
>
export type HighImpactSinkKind = (typeof CLASS_META)[SinkSiteClass][0]
const CLASS_OF_KIND = new Map<string, SinkSiteClass>(
  Object.entries(CLASS_META).map(([c, m]) => [m[0], c as SinkSiteClass]),
)
/** `high_impact` kind -> [family, suggested oracle] rows of the compiler's `KIND_META`. */
export const HIGH_IMPACT_KIND_META = Object.fromEntries(
  Object.values(CLASS_META).map(m => [m[0], ['high_impact', m[1]] as const]),
) as Readonly<Record<HighImpactSinkKind, readonly ['high_impact', string]>>
/** The lexical sink class of a `high_impact` hypothesis kind (undefined for every other family). */
export const sinkClassOfKind = (kind: string): SinkSiteClass | undefined => CLASS_OF_KIND.get(kind)
/**
 * Per-compile `file:line` claims: every hypothesis claims its sink line, and a `high_impact` kind is refused on a line
 * already claimed (a more specific family, or an earlier entrypoint reaching the same shared sink, already bound it).
 */
export function sinkSiteClaims(): (kind: string, file: string, line: number) => boolean {
  const taken = new Set<string>()
  return (kind, file, line) => {
    const site = `${file}|${line}`
    if (CLASS_OF_KIND.has(kind) && taken.has(site)) return false
    taken.add(site)
    return true
  }
}
/** `{ cvssPotentialTier }` for a `high_impact` kind, `{}` otherwise (spread into the compiled hypothesis). */
export const tierOfKind = (kind: string): { readonly cvssPotentialTier?: CvssPotentialTier } => {
  const c = CLASS_OF_KIND.get(kind)
  return c ? { cvssPotentialTier: CLASS_META[c][2] } : {}
}

// ---- shared argument predicates ---------------------------------------------------------------------------------

export const norm = (s: string): string => s.toLowerCase().replace(/[_.-]/g, '')
export const has = (text: string, toks: readonly string[]): boolean =>
  toks.some(t => text.includes(t))
/**
 * Outbound host-guard grammar (stdlib / framework API shapes only, never identifier vocabulary): IP-address
 * classification, URL validation filters, and a parsed URL's host component compared / looked up in a set.
 */
const HOST_GUARD_CALLS: readonly RegExp[] = [
  /\bipaddress\.ip_(?:address|network|interface)\s*\(|\.is_(?:private|loopback|link_local|reserved|global)\b/,
  /\bnet\.(?:isIP|isIPv4|isIPv6)\s*\(|\bnew\s+(?:net\.)?BlockList\s*\(|\bipaddr\.(?:parse|process)\s*\(/,
  /\bnet\.(?:ParseIP|ParseCIDR|LookupIP)\s*\(|\bnetip\.Parse(?:Addr|Prefix)\s*\(/,
  /\.(?:IsPrivate|IsLoopback|IsLinkLocalUnicast|IsUnspecified)\s*\(\s*\)/,
  /\bIPAddr\.new\s*\(|\.(?:private|loopback|link_local)\?/,
  /\bInetAddress\.(?:getByName|getAllByName)\s*\(|\.is(?:SiteLocal|Loopback|LinkLocal|AnyLocal)Address\s*\(/,
  /\bfilter_var\s*\([^)]*\bFILTER_(?:VALIDATE_URL|VALIDATE_IP|FLAG_NO_PRIV_RANGE|FLAG_NO_RES_RANGE)\b/,
]
/** A parsed URL's host component (`new URL(u).hostname`, `urlparse(u).netloc`, `u.Hostname()`, `getHost()`, ...). */
const HOST_READ =
  /\.(?:hostname|host|netloc)\b(?!\s*=[^=])|\.(?:Hostname|getHost)\s*\(\s*\)|\.Host\b(?!\s*=[^=])|\bPHP_URL_HOST\b|\[\s*['"]host['"]\s*\]/
/** Equality / membership / suffix operators and conditional heads a host read may sit in. */
const HOST_CHECK =
  /[!=]==?|\bnot\s+in\b|\s\bin\s|\.(?:has|includes|contains|endsWith|endswith|ends_with)\s*\(|\binclude\?\s*\(|\bend_with\?\s*\(|\bin_array\s*\(|\bstrings\.HasSuffix\s*\(|^\s*(?:if|elif|unless|assert|when)\b|\bif\s*\(/
/** A negated predicate call gating its first argument (`if !f(u) {`, `if (!f(u))`, `if not f(u):`, `unless f(u)`). */
const NEGATED_GATE =
  /^\s*(?:if\s*\(?\s*(?:!|not\s+)|unless\s+)[\w.$]+\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]/

/**
 * Host-guard evidence in `text`: an IP-classification / URL-filter stdlib call, a parsed host component (directly or
 * via a local bound from it) checked by equality / membership / suffix / a conditional, or, for each `urlVars` name, a
 * negated predicate gate over that exact value (`if !f(u) {`, `if not f(u):`).
 */
export function hostGuardIn(text: string, urlVars: readonly string[] = []): boolean {
  const lines = text.split('\n')
  if (lines.some(l => HOST_GUARD_CALLS.some(re => re.test(l)))) return true
  const hostLocals = new Set<string>()
  for (const l of lines) {
    const m = HOST_READ.exec(l)
    if (!m) continue
    if (HOST_CHECK.test(l)) return true
    const bind = /([A-Za-z_$][\w$]*)\s*:?=(?!=)/.exec(l.slice(0, m.index))
    if (bind) hostLocals.add(bind[1]!)
  }
  const isLocalCheck = (l: string): boolean =>
    HOST_CHECK.test(l) && dao.identifiersIn(l).some(id => hostLocals.has(id))
  if (hostLocals.size && lines.some(l => !HOST_READ.test(l) && isLocalCheck(l))) return true
  const gated = new Set(lines.map(l => NEGATED_GATE.exec(l)?.[1]).filter(v => v !== undefined))
  return urlVars.some(v => gated.has(v))
}

/**
 * Constant-origin outbound arguments: a URL template / concatenation / format string whose literal head already names
 * the scheme + host, or an environment / SCREAMING_CASE constant root. Anything else non-literal is caller-shaped.
 */
const CONSTANT_ORIGIN: readonly RegExp[] = [
  /^(?:[fr]|f?r)?[`"']\w+:\/\/[^/`"'$#{%]+\//,
  /^(?:fmt\.Sprintf|String\.format|sprintf)\s*\(\s*["']\w+:\/\/[^/"'%]+\//,
  /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|os\.Getenv|ENV\s*[[.]|System\.getenv|getenv\s*\()/,
  /^[A-Z][A-Z0-9_]*\b(?![.(])/,
  /^(?:`\$\{|[fr]?["']\{|["']#\{)[A-Z][A-Z0-9_]*\}/,
]

/** Direct request reads across the six stacks (Express / Flask / Django / Rails / Laravel / net/http / Gin / Servlet). */
const REQUEST_READS: readonly RegExp[] = [
  /\b(?:req|request|ctx)\.(?:body|query|params|args|form|files)\b/,
  /\brequest\.(?:GET|POST|FILES|json|data|values)\b/,
  /\bparams\[|\bparams\.(?:require|permit|fetch)\b|\$_(?:GET|POST|REQUEST|FILES)\b|\$request->/,
  /\bgetParameter\s*\(/,
  ...GO_REQUEST_READS,
]
const requestRead = (text: string): boolean => REQUEST_READS.some(re => re.test(text))
/** Call argument text after `at` (the index just past the call's `(`): balanced when the call closes on the line. */
const argsFrom = (line: string, at: number): string =>
  dao.balancedSlice(line, at - 1) || line.slice(at)
/** Top-level comma-separated arguments (strings / brackets kept whole). */
function topArgs(args: string): string[] {
  const out: string[] = []
  let depth = 0,
    quote = '',
    cur = ''
  for (const ch of args) {
    if (quote) quote = ch === quote ? '' : quote
    else if (ch === '"' || ch === "'" || ch === '`') quote = ch
    else if ('([{'.includes(ch)) depth += 1
    else if (')]}'.includes(ch)) depth -= 1
    if (!quote && depth === 0 && ch === ',') {
      out.push(cur.trim())
      cur = ''
    } else cur += ch
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}
/** A single string literal with no interpolation (`'ls'`, `"status"`, a template literal without `${`). */
function isConstant(arg: string, lang: sql.SinkLang): boolean {
  const lit = /^(["'`])([\s\S]*)\1$/.exec(arg.trim())
  if (!lit) return false
  const body = lit[2]!
  if (lit[1] === '`') return !body.includes('${')
  if (body.includes('#{')) return false
  return !(lang === 'php' && lit[1] === '"' && /\$[A-Za-z_{]/.test(body))
}

// ---- 1. template / expression / sandbox evaluation ------------------------------------------------------------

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
  // Node sandboxes (`vm.Script`, vm2 `VM` / `NodeVM`, isolated-vm) and JS template engines compiling runtime text.
  /\bnew\s+vm\.Script\s*\(|\bvm\.compileFunction\s*\(/,
  /\b\w*(?:vm|VM)\.run\s*\(\s*[A-Za-z_$`]/,
  /\.(?:compileScript|compileScriptSync|evalSync|evalClosure|evalClosureSync)\s*\(\s*[A-Za-z_$`]/,
  /\b(?:Handlebars|handlebars|hbs)\.compile\s*\(\s*[A-Za-z_$`]/,
  /\b(?:ejs|pug)\.(?:render|compile)\s*\(\s*[A-Za-z_$`]/,
  /\.(?:renderString|parseAndRender|parseAndRenderSync)\s*\(\s*[A-Za-z_$`]/,
  /\b_\.template\s*\(\s*[A-Za-z_$`]/,
  // Python Jinja2 / Mako `Template(request...)`, Go `text/template` parsing runtime text, Rails inline render, PHP.
  /(^|[^\w.])Template\s*\([^)]*\brequest\./,
  /\btemplate\.(?:New\s*\([^)]*\)\s*\.)?Parse\s*\(\s*[A-Za-z_]/,
  /\brender\s*\(?\s*inline:/,
  /\bcreate_function\s*\(/,
]
/** Python's `exec(code)` builtin is code evaluation, not a process call. */
const PY_EXEC = /(^|[^\w.])exec\s*\(\s*[A-Za-z_]/

// ---- 2. filesystem / path / archive extraction & upload -------------------------------------------------------

/** Archive extraction / entry-name path joins (zip-slip shapes): sinks whatever the destination. */
const ARCHIVE_EXTRACT: readonly RegExp[] = [
  /\.(?:extractAllTo|extractAllToAsync|extractEntryTo)\s*\(/,
  /\btar\.(?:x|extract)\s*\(|\bunzipper\.Extract\s*\(|(^|[^\w.])decompress\s*\(/,
  /\.extractall\s*\((?![^)]*\bfilter\s*=)|\bshutil\.unpack_archive\s*\(/,
  /->extractTo\s*\(/,
  /\bfilepath\.Join\s*\([^)]*\.Name\b/,
  /\bFile\.join\s*\([^)]*\.name\b/,
  /\b(?:new\s+File|Paths\.get|Path\.of|\.resolve)\s*\([^;]*\.(?:getName|getOriginalFilename)\(\)/,
  /\bmove_uploaded_file\s*\([^)]*\[\s*['"]name['"]\s*\]/,
]
/**
 * Filesystem reads / writes / downloads: sinks when the PATH operand carries a direct request read or a caller / path
 * local. `path` = the path argument indices (default `[0]`), `'receiver'` (path-object methods), or `'line'` (paren-less
 * Ruby / PHP forms, whose operand is the rest of the line unless a parenthesised argument list follows).
 */
interface FsApi {
  readonly re: RegExp
  readonly path?: readonly number[] | 'receiver' | 'line'
}
const FS_CALLS: readonly FsApi[] = [
  { re: /\bfs(?:\.promises)?\.(?:read|write|append)File(?:Sync)?\s*\(/ },
  { re: /\bfs\.create(?:Read|Write)Stream\s*\(|\bfs\.(?:unlink|rm)(?:Sync)?\s*\(/ },
  { re: /\bres\.(?:sendFile|download)\s*\(|\bsend_file\s*\(/ },
  { re: /\bsend_from_directory\s*\(/, path: [0, 1] },
  { re: /(^|[^\w.])open\s*\(/ },
  { re: /\b(?:os\.(?:Open|OpenFile|Create|ReadFile|WriteFile|Remove)|ioutil\.ReadFile)\s*\(/ },
  { re: /\bhttp\.ServeFile\s*\(/, path: [2] },
  { re: /\bFile\.(?:read|open|write|delete)\b|\bsend_file\b/, path: 'line' },
  { re: /\bnew\s+(?:File|FileInputStream|FileOutputStream)\s*\(/, path: [0, 1] },
  { re: /\bFiles\.(?:readAllBytes|write|newInputStream)\s*\(/ },
  { re: /(^|[^\w>:])(?:file_get_contents|readfile|fopen|unlink|file_put_contents)\s*\(/ },
  { re: /^\s*(?:include|require)(?:_once)?\b/, path: 'line' },
  { re: /(^|[^\w.])(?:readFile|writeFile|createReadStream)(?:Sync)?\s*\(|\bFileResponse\s*\(/ },
  { re: /\b[A-Za-z_]\w*\.(?:read|write)_(?:bytes|text)\s*\(/, path: 'receiver' },
]
/** Path-join / path-object constructors: a local built by one over caller data is a caller-shaped path. */
const PATH_JOIN_CALLS: readonly RegExp[] = [
  /\bfilepath\.Join\s*\(|\bos\.path\.join\s*\(|\bpath\.(?:join|resolve)\s*\(/,
  /(^|[^\w.])(?:pathlib\.)?Path\s*\(/,
]
/**
 * Canonical root-containment checks over a path operand: the receiver (`.startsWith`) or the first argument
 * (`strings.HasPrefix`, `filepath.IsLocal`). `lexical` checks compare raw text, so they only guard an operand
 * normalized on the line or in its lineage.
 */
interface ContainmentApi {
  readonly re: RegExp
  readonly operand: 'receiver' | 'first'
  readonly lexical: boolean
}
const PATH_CONTAINMENT: readonly ContainmentApi[] = [
  { re: /\bstrings\.HasPrefix\s*\(|\bos\.path\.commonpath\s*\(/g, operand: 'first', lexical: true },
  { re: /\bfilepath\.IsLocal\s*\(/g, operand: 'first', lexical: false },
  {
    re: /\.(?:startswith|startsWith|is_relative_to|relative_to)\s*\(/g,
    operand: 'receiver',
    lexical: true,
  },
]
/**
 * `filepath.Rel` / `path.relative` only COMPUTE a relative path: they guard nothing until their result is checked for
 * upward escape (an `ESCAPE_CHECKS` call over it with a `..` literal, or `filepath.IsLocal`) before the sink.
 */
const PATH_RELATIVE = /\bfilepath\.Rel\s*\(|\bpath\.relative\s*\(/
const RELATIVE_RESULT =
  /([A-Za-z_$][\w$]*)(?:\s*,\s*[A-Za-z_]\w*)?\s*:?=\s*(?:filepath\.Rel|path\.relative)\s*\(/
const ESCAPE_CHECKS: readonly ContainmentApi[] = [
  { re: /\bstrings\.(?:HasPrefix|Contains)\s*\(/g, operand: 'first', lexical: false },
  { re: /\.(?:startsWith|startswith|includes)\s*\(/g, operand: 'receiver', lexical: false },
]
/** A parent-directory literal (`".."`, `'../'`). */
const DOT_DOT = /(["'`])\.\.[\\/]?\1/
/** Path canonicalizers (`..` / symlink resolution) that make a lexical prefix check a real containment check. */
const PATH_NORMALIZER =
  /\b(?:realpath|abspath|normpath|toRealPath|getCanonicalPath)\b|\.(?:resolve|normalize)\s*\(|\bfilepath\.(?:Clean|Abs|EvalSymlinks)\s*\(/
/** Quoted literals reduced to their interpolations (`${x}`, `#{x}`, PHP `$x`, f-string `{x}`); prose words dropped. */
const QUOTED = /(?:(?<![\w$])([fF]))?(['"`])((?:\\.|(?!\2)[^\\])*)\2/g
const operandIds = (text: string): string[] =>
  dao.identifiersIn(
    text
      .replace(
        QUOTED,
        (_m, f: string | undefined, _q: string, body: string) =>
          ` ${(body.match(f ? /\{[^}]*\}/g : /[$#]\{[^}]*\}|\$\w+/g) ?? []).join(' ')} `,
      )
      .replace(/\.\s*[A-Za-z_$][\w$]*/g, ''),
  )
/** The receiver expression ending at `end` (identifier / member chain with balanced call / index groups). */
function receiverBefore(line: string, end: number): string {
  let i = end
  while (i > 0) {
    const ch = line[i - 1]!
    if (ch === ')' || ch === ']') {
      const open = ch === ')' ? '(' : '['
      let depth = 0
      while (i > 0) {
        i -= 1
        if (line[i] === ch) depth += 1
        else if (line[i] === open && (depth -= 1) === 0) break
      }
    } else if (/[\w$.]/.test(ch)) i -= 1
    else break
  }
  return line.slice(i, end)
}
/** Checked operands of every `apis` call on one line: normalizer verdict, `..` in the other arguments, inline `Rel`. */
function containmentOperands(line: string, apis: readonly ContainmentApi[] = PATH_CONTAINMENT) {
  return apis.flatMap(api =>
    [...line.matchAll(api.re)].map(m => {
      const args = topArgs(argsFrom(line, m.index + m[0].length))
      const receiver = api.operand === 'receiver'
      const text = receiver ? receiverBefore(line, m.index) : (args[0] ?? '')
      const dots = DOT_DOT.test((receiver ? args : args.slice(1)).join(','))
      const normalized = PATH_NORMALIZER.test(text)
      return {
        ids: operandIds(text),
        lexical: api.lexical,
        normalized,
        dots,
        relative: PATH_RELATIVE.test(text),
      }
    }),
  )
}
/** Local assignment (`const x =`, `x :=`, `x, err :=`, `x: T =`): the assigned name and the right-hand side. */
const LOCAL_ASSIGN =
  /^\s*(?:(?:const|let|var|final)\s+)?([A-Za-z_$][\w$]*)(?:\s*,\s*[A-Za-z_]\w*)*\s*(?::\s*[\w.<>[\]|]+\s*)?:?=(?!=)(.*)$/

// ---- 3. command / process execution ---------------------------------------------------------------------------

/** Shell-string APIs: a sink when the command text (first argument) is not a constant literal. */
const SHELL_CALLS: readonly RegExp[] = [
  /\b(?:child_process|childProcess|cp)\.(?:exec|execSync)\s*\(/,
  /(?:^|[^\w.$>:])(?:exec|execSync|system)\s*\(/,
  /\bos\.(?:system|popen)\s*\(|\bcommands\.getoutput\s*\(/,
  /\bOpen3\.\w+\s*\(|\bIO\.popen\s*\(|\bKernel\.(?:system|exec|spawn)\s*\(/,
  /\bRuntime\.getRuntime\(\)\s*\.exec\s*\(/,
  /(?:^|[^\w>:$])(?:shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(/,
]
/** Argv APIs: a sink with a shell flag, a `-c` script, or a non-constant program. */
const ARGV_CALLS: readonly RegExp[] = [
  /\b(?:child_process\.|childProcess\.|cp\.)?(?:spawn|spawnSync|execFile|execFileSync)\s*\(/,
  /\bsubprocess\.\w+\s*\(/,
  /\bexec\.Command\s*\(/,
  /\bnew\s+ProcessBuilder\s*\(/,
]
const GO_COMMAND_CONTEXT = /\bexec\.CommandContext\s*\(/
/** Ruby / PHP backtick and `%x()` command literals splicing runtime values. */
const SHELL_LITERAL: Partial<Record<sql.SinkLang, RegExp>> = {
  ruby: /`[^`]*#\{|%x[({][^)}]*#\{/,
  php: /`[^`]*\$\w/,
}

function argvSink(args: readonly string[], text: string, lang: sql.SinkLang): boolean {
  const first = args[0] ?? ''
  if (/\bshell\s*[:=]\s*[Tt]rue\b/.test(text)) return first !== '' && !isConstant(first, lang)
  const dashC = args.findIndex(a => /^["']-c["']$/.test(a))
  if (dashC >= 0) return args.slice(dashC + 1).some(a => !isConstant(a, lang))
  return first !== '' && !first.startsWith('[') && !isConstant(first, lang)
}

function isCommandSink(line: string, lang: sql.SinkLang): boolean {
  if (SHELL_LITERAL[lang]?.test(line)) return true
  for (const re of SHELL_CALLS) {
    const m = re.exec(line)
    const first = m ? topArgs(argsFrom(line, m.index + m[0].length))[0] : undefined
    if (first && !isConstant(first, lang)) return true
  }
  const ctx = GO_COMMAND_CONTEXT.exec(line)
  if (ctx) return argvSink(topArgs(argsFrom(line, ctx.index + ctx[0].length)).slice(1), line, lang)
  for (const re of ARGV_CALLS) {
    const m = re.exec(line)
    if (m && argvSink(topArgs(argsFrom(line, m.index + m[0].length)), line, lang)) return true
  }
  return false
}

// ---- 4. outbound fetchers (SSRF) -------------------------------------------------------------------------------

/** Outbound fetch call shapes; `urlArg` = the URL argument index (default 0). */
const OUTBOUND_FETCH: readonly (RegExp | { readonly re: RegExp; readonly urlArg: number })[] = [
  /\brequests\.(get|post|put|patch|delete|head|request)\s*\(/,
  /\burllib\.request\.urlopen\s*\(|(^|[^\w.])urlopen\s*\(/,
  /\bhttpx\.(get|post|put|request|stream)\s*\(/,
  /(^|[^\w.])fetch\s*\(/,
  /\baxios(\.(get|post|put|patch|delete|head|request))?\s*\(/,
  /\bgot(\.(get|post))?\s*\(/,
  /\bNet::HTTP\.(get|get_response|start|post_form)\b|\bURI\.open\s*\(|\bHTTParty\.(get|post)\s*\(/,
  /\.(getForObject|getForEntity|postForObject|exchange)\s*\(/,
  /\bnew\s+URL\s*\([^)]*\)\s*\.openConnection\s*\(/,
  /\bhttp\.(Get|Post|Head|PostForm)\s*\(|\bhttputil\.NewSingleHostReverseProxy\s*\(/,
  { re: /\bhttp\.NewRequest\s*\(/, urlArg: 1 },
  { re: /\bhttp\.NewRequestWithContext\s*\(/, urlArg: 2 },
  // Headless browsers / PDF + image renderers, Node core clients, JVM URI builders, PHP cURL / Guzzle / Laravel.
  /\.goto\s*\(|\bwkhtmltopdf\s*\(/,
  /\bhttps?\.(?:get|request)\s*\(|\b(?:needle|superagent|undici)\.(?:get|post|request)\s*\(/,
  /\bURI\.create\s*\(|\bJsoup\.connect\s*\(/,
  /\bcurl_init\s*\(|\bCURLOPT_URL\s*,|\bHttp::(?:get|post|put|send)\s*\(|->request\s*\(\s*['"]\w+['"]\s*,/,
  /\b(?:Faraday|RestClient|Typhoeus|Excon)\.(?:get|post|new)\s*\(/,
]
/** Client-rendered component files: an outbound fetch there runs in the browser, never a server-side fetcher. */
const CLIENT_COMPONENT_EXTS: ReadonlySet<string> = new Set(['.tsx', '.jsx', '.vue', '.svelte'])

/**
 * The fetched URL argument (`urlArg`) is caller-shaped: a direct request read in the call (in the URL argument when the
 * call has a fixed URL slot), or an argument that is neither a constant literal nor a constant-origin URL / environment /
 * SCREAMING_CASE constant (structural, no names).
 */
function callerShapedUrl(
  line: string,
  m: RegExpExecArray,
  lang: sql.SinkLang,
  urlArg?: number,
): boolean {
  const end = m.index + m[0].length
  const rest = line.slice(end)
  const inner = m[0].endsWith('(') ? argsFrom(line, end) : rest
  const at = (topArgs(inner)[urlArg ?? 0] ?? '').replace(/[\s);]+$/, '')
  if (requestRead(urlArg === undefined ? rest : at)) return true
  const arg = at || (/\bnew\s+URL\s*\(([^)]*)\)/.exec(m[0])?.[1] ?? '').trim()
  return arg !== '' && !isConstant(arg, lang) && !CONSTANT_ORIGIN.some(re => re.test(arg))
}

function isOutboundFetchSink(line: string, lang: sql.SinkLang): boolean {
  return OUTBOUND_FETCH.some(api => {
    const { re, urlArg } = api instanceof RegExp ? { re: api, urlArg: undefined } : api
    const m = re.exec(line)
    return m !== null && callerShapedUrl(line, m, lang, urlArg)
  })
}

// ---- 5. auth / session / token state transitions --------------------------------------------------------------

/** Token verification switched off / unsigned-accepting parsers / tokens minted from raw request input. */
const TOKEN_STATE: readonly RegExp[] = [
  /\bignoreExpiration\s*:\s*true\b/,
  /\balgorithms\s*[:=]\s*\[\s*['"]none['"]/i,
  /\bverify_signature['"]?\s*:\s*False\b|\bjwt\.decode\s*\([^)]*\bverify\s*=\s*False/,
  /\bJWT\.decode\s*\([^,]+,\s*nil\s*,\s*false\b/,
  /\bJwts\.parser\w*\(\)[^;]*\.parse\s*\(|\.ParseUnverified\s*\(/,
  /\bjwt\.(?:sign|encode)\s*\(\s*(?:\{\s*\.\.\.\s*)?(?:req|request)\.(?:body|json|query)/,
]
/** Server-side identity state written straight from a request read (session / `$_SESSION` / `setAttribute`). */
const STATE_WRITE = /(?:\bsession|\$_SESSION)(?:\.\w+)?(?:\[[^\]]+\])?\s*=(?!=)|\.setAttribute\s*\(/

function isAuthStateSink(line: string): boolean {
  if (TOKEN_STATE.some(re => re.test(line))) return true
  const w = STATE_WRITE.exec(line)
  return w !== null && requestRead(line.slice(w.index + w[0].length))
}

// ---- line / file classification -------------------------------------------------------------------------------

/** Line comment / block-comment continuation across the six stacks (shared with the Code Auditor guard pass). */
export const isCommentLine = (line: string): boolean => /^\s*(\/\/|#(?!\{)|\*|\/\*|--)/.test(line)
const isTemplateCommentLine = (line: string): boolean =>
  /^\s*(##|#\*|<#--|\{#|<%#|<%--|<!--)/.test(line)
/** JVM-style `import a.b.C;` / `package a.b;` declarations name a type, never call it. */
const isJvmDeclarationLine = (line: string): boolean =>
  /^\s*(import(\s+static)?|package)\s+[\w.]+(\.\*)?\s*;?\s*$/.test(line)
/** A Go `func` / method declaration names its parameters (`func fetch(url string)`), never calls a sink. */
const GO_FUNC_DECL = /^\s*func\s+(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*[([]/

/** Scope data flow of one line: caller-controlled locals and path locals joined from caller data (both unguarded). */
export interface SinkLineFlow {
  readonly caller: ReadonlySet<string>
  readonly pathLocals: ReadonlySet<string>
}
/** The path operand text of one filesystem call match (see `FsApi.path`). */
function fsPathOperand(line: string, api: FsApi, m: RegExpExecArray): string {
  const end = m.index + m[0].length
  if (api.path === 'receiver') return receiverBefore(line, m[0].lastIndexOf('.') + m.index)
  const lead = m[0].endsWith('(') ? '' : /^\s*\(/.exec(line.slice(end))?.[0]
  if (lead === undefined) return line.slice(m.index)
  const args = topArgs(argsFrom(line, end + lead.length))
  const at = api.path === undefined || api.path === 'line' ? [0] : api.path
  return at.map(i => args[i] ?? '').join(',')
}
/** The call's path operand carries a direct request read or a caller / path local (literal words / members ignored). */
function fsPathTainted(line: string, api: FsApi, flow: SinkLineFlow | undefined): boolean {
  const m = api.re.exec(line)
  if (m === null) return false
  const text = fsPathOperand(line, api, m)
  if (requestRead(text)) return true
  return (
    flow !== undefined &&
    operandIds(text).some(id => flow.caller.has(id) || flow.pathLocals.has(id))
  )
}

/**
 * The high-impact sink class of one source line (`ext` = the file's lowercased extension), or null; `flow` (a route
 * scope's caller / path locals) lets a filesystem call consuming a multi-line path-join local bind as `path_archive`.
 */
export function classifySinkLine(
  line: string,
  ext: string,
  flow?: SinkLineFlow,
): SinkSiteClass | null {
  if (TEMPLATE_LANGUAGE_EXTS.has(ext)) {
    // View / XML documents: only template-evaluation directives and embedded engine calls (no SQL / fetch shapes).
    const hit =
      TEMPLATE_DIRECTIVE_EVAL.some(re => re.test(line)) ||
      ENGINE_TEMPLATE_EVAL.some(re => re.test(line)) ||
      (ext === '.erb' && TEMPLATE_EVAL.some(re => re.test(line)))
    return hit ? 'template_eval' : null
  }
  if (isJvmDeclarationLine(line) || (ext === '.go' && GO_FUNC_DECL.test(line))) return null
  const lang = sql.sinkLangOf(ext)
  if (sql.isSqlSinkLine(line, lang)) return 'sql_interpolation'
  if (TEMPLATE_EVAL.some(re => re.test(line)) || (lang === 'python' && PY_EXEC.test(line)))
    return 'template_eval'
  if (isCommandSink(line, lang)) return 'command_exec'
  const path =
    ARCHIVE_EXTRACT.some(re => re.test(line)) ||
    FS_CALLS.some(api => fsPathTainted(line, api, flow))
  if (path) return 'path_archive'
  if (!CLIENT_COMPONENT_EXTS.has(ext) && isOutboundFetchSink(line, lang)) return 'outbound_fetch'
  return isAuthStateSink(line) ? 'auth_state' : null
}

const siteOf = (sinkFile: string, sinkLine: number, sinkClass: SinkSiteClass): SinkSite => ({
  sinkFile,
  sinkLine,
  sinkClass,
})

/** Sink sites of one walked file; template documents: taint-proven template sites first, then directive matches. */
export function fileSinkSites(file: dao.RepoSourceFile): SinkSite[] {
  const template = TEMPLATE_LANGUAGE_EXTS.has(file.ext)
  const out: SinkSite[] = template
    ? templateSites(file.rel, file.text).map(t =>
        siteOf(
          file.rel,
          t.line,
          t.kind === 'dynamic_sql_query' ? 'sql_interpolation' : 'template_eval',
        ),
      )
    : []
  const proven = new Set(out.map(s => s.sinkLine))
  const comment = template ? isTemplateCommentLine : isCommentLine
  file.text.split('\n').forEach((line, i) => {
    if (proven.has(i + 1) || comment(line)) return
    const c = classifySinkLine(line, file.ext)
    if (c !== null) out.push(siteOf(file.rel, i + 1, c))
  })
  return out.sort((a, b) => a.sinkLine - b.sinkLine)
}

/** Template-language documents plus Groovy scripts (code-shaped, outside the shared source extensions). */
const SITE_TEMPLATE_EXTS: ReadonlySet<string> = new Set([...TEMPLATE_LANGUAGE_EXTS, '.groovy'])

export interface SinkSiteWalk {
  readonly sites: readonly SinkSite[]
  /** The shared bounded source walk (read once; callers reuse it for structural passes). */
  readonly source: dao.RepoSourceIndex
  /** The supplemental template / Groovy walk over the same walker, budgets and skip sets. */
  readonly templates: dao.RepoSourceIndex
}

/**
 * Repo-wide high-impact sink sites over the compiler's bounded, symlink-free, secret-free walker (`buildRepoSourceIndex`):
 * one source walk plus one template / Groovy walk under the same budgets and extra skip directories.
 */
export function compileSinkSites(input: {
  readonly repoDir: string
  readonly budgets: Parameters<typeof dao.buildRepoSourceIndex>[1]
  readonly extraSkipDirs: ReadonlySet<string>
}): SinkSiteWalk {
  const { repoDir, budgets, extraSkipDirs } = input
  const source = dao.buildRepoSourceIndex(repoDir, budgets, { extraSkipDirs })
  const templates = dao.buildRepoSourceIndex(repoDir, budgets, {
    extraSkipDirs,
    exts: SITE_TEMPLATE_EXTS,
    skipFileNames: TEMPLATE_SKIP_FILENAMES,
    preserveLexOrder: true,
  })
  const sites = [...source.files, ...templates.files].flatMap(fileSinkSites)
  return { sites, source, templates }
}

// ---- route binding ---------------------------------------------------------------------------------------------

type HighImpactEmit = (
  kind: HighImpactSinkKind,
  at: { readonly file: string; readonly depth: number },
  line: number,
  unbound: readonly string[],
  why: string,
) => void

const whyOf = (name: string, c: SinkSiteClass, unbound: readonly string[]): string =>
  `${name} reaches ${CLASS_META[c][3]} sink` +
  (unbound.length ? ` with caller-supplied ${unbound.join(', ')}` : ' (non-constant argument)')

/**
 * Path locals of one scope's lines `[from, to]`, in source order: a local assigned from a `PATH_JOIN_CALLS` expression
 * over a request read / caller id / earlier path local (or derived from an earlier path local) is a path local from
 * its assignment line (`since`). A canonical containment check whose checked operand (receiver / path argument) names
 * a local guards that local's lineage from the check's line on (`guardedAt`: only later sinks are suppressed); a
 * lexical prefix check counts only over an operand normalized on the check or by the local's own assignment, and a
 * `filepath.Rel` / `path.relative` result guards its arguments only once it is escape-checked (`ESCAPE_CHECKS`).
 * `readers`: locals assigned from a direct request read (or derived from one), caller-controlled like `caller`.
 */
function scopePathLocals(
  lines: readonly string[],
  from: number,
  to: number,
  caller: ReadonlySet<string>,
): {
  readonly since: ReadonlyMap<string, number>
  readonly guardedAt: ReadonlyMap<string, number>
  readonly readers: ReadonlySet<string>
} {
  const since = new Map<string, number>()
  const lineage = new Map<string, ReadonlySet<string>>()
  const normalized = new Set<string>()
  const readers = new Set<string>()
  const relativeOf = new Map<string, readonly string[]>()
  const guards: { readonly at: number; readonly hit: ReadonlySet<string> }[] = []
  const lineageOf = (id: string): readonly string[] => [...(lineage.get(id) ?? [id])]
  const guard = (at: number, ids: readonly string[]): void => {
    const all = ids.flatMap(id => [id, ...(relativeOf.get(id) ?? [])])
    if (all.length) guards.push({ at, hit: new Set(all.flatMap(lineageOf)) })
  }
  for (let n = from; n <= to; n += 1) {
    const line = lines[n - 1]!
    if (isCommentLine(line)) continue
    const rel = RELATIVE_RESULT.exec(line)
    if (rel) relativeOf.set(rel[1]!, operandIds(argsFrom(line, rel.index + rel[0].length)))
    for (const op of containmentOperands(line))
      guard(n, op.lexical && !op.normalized ? op.ids.filter(id => normalized.has(id)) : op.ids)
    for (const op of containmentOperands(line, ESCAPE_CHECKS)) {
      if (op.dots) guard(n, op.relative ? op.ids : op.ids.filter(id => relativeOf.has(id)))
    }
    const m = LOCAL_ASSIGN.exec(line)
    if (!m) continue
    const v = m[1]!,
      rhs = m[2]!
    const ids = dao.identifiersIn(rhs).filter(id => id !== v)
    if (requestRead(rhs) || ids.some(id => readers.has(id))) readers.add(v)
    // A path local re-bound over itself (`p = filepath.Clean(p)`) keeps its lineage and takes the new normalization.
    const fromPath = dao.identifiersIn(rhs).filter(id => since.has(id))
    const join = PATH_JOIN_CALLS.some(re => re.test(rhs))
    const joined = join && (requestRead(rhs) || ids.some(id => caller.has(id) || readers.has(id)))
    if (!joined && !fromPath.length) {
      // A plain normalized local (`clean := filepath.Clean(name)`) makes a later lexical prefix check over it real.
      if (PATH_NORMALIZER.test(rhs)) normalized.add(v)
      else normalized.delete(v)
      continue
    }
    since.set(v, since.get(v) ?? n)
    lineage.set(v, new Set([v, ...fromPath.flatMap(lineageOf)]))
    const aliasOfNormalized = !join && fromPath.some(id => normalized.has(id))
    if (PATH_NORMALIZER.test(rhs) || aliasOfNormalized) normalized.add(v)
    else normalized.delete(v)
  }
  const guardedAt = new Map<string, number>()
  for (const id of new Set([...lineage.keys(), ...caller, ...readers])) {
    const at = guards.filter(g => lineageOf(id).some(x => g.hit.has(x))).map(g => g.at)
    if (at.length) guardedAt.set(id, Math.min(...at))
  }
  return { since, guardedAt, readers }
}

/**
 * The authoritative containment-guard classifier, shared by depth-0 scopes and multi-hop Go helper traversal: the
 * 1-based line from which each caller-tainted / path local of scope lines `[from, to]` is soundly contained.
 */
export const pathGuardedAt = (
  lines: readonly string[],
  range: { readonly from: number; readonly to: number },
  caller: ReadonlySet<string>,
): ReadonlyMap<string, number> =>
  scopePathLocals(lines, range.from, Math.min(range.to, lines.length), caller).guardedAt

/**
 * Classify the lines `[from, to]` (1-based, inclusive) of one scope and emit route-bound `high_impact` hypotheses;
 * `caller` names the scope's caller-controlled locals (the unbound parameters of each hit), and host-guard grammar
 * in `guardText` (the entry's reach, or a deny gate over the fetched caller value) suppresses outbound leads.
 */
export function scopeHighImpact(
  scope: { readonly file: string; readonly depth: number; readonly name: string },
  lines: readonly string[],
  range: { readonly from: number; readonly to: number },
  ctx: { readonly caller: ReadonlySet<string>; readonly guardText: string },
  emit: HighImpactEmit,
): void {
  const ext = scope.file.slice(scope.file.lastIndexOf('.')).toLowerCase()
  const to = Math.min(range.to, lines.length)
  const paths = scopePathLocals(lines, range.from, to, ctx.caller)
  const tainted = new Set([...ctx.caller, ...paths.readers])
  for (let n = range.from; n <= to; n += 1) {
    const line = lines[n - 1]!
    const open = (id: string): boolean => !((paths.guardedAt.get(id) ?? n) < n)
    const caller = new Set([...tainted].filter(open))
    const pathLocals = new Set(
      [...paths.since].filter(([id, at]) => at < n && open(id)).map(([id]) => id),
    )
    const c = isCommentLine(line) ? null : classifySinkLine(line, ext, { caller, pathLocals })
    if (c === null) continue
    const unbound = [
      ...new Set(dao.identifiersIn(line).filter(id => tainted.has(id) || pathLocals.has(id))),
    ]
    if (c === 'outbound_fetch' && hostGuardIn(ctx.guardText, unbound)) continue
    emit(CLASS_META[c][0], scope, n, unbound, whyOf(scope.name, c, unbound))
  }
}

/** TS / JS reach set (entry + 0-2 call hops): every reached function body is one classified scope. */
export function reachHighImpact(
  reached: readonly ReachedFn[],
  g: {
    readonly files: ReadonlyMap<string, string>
    sourceFile(rel: string): ts.SourceFile | undefined
  },
  emit: HighImpactEmit,
): void {
  const split = new Map<string, readonly string[]>()
  const guardText = reached
    .map(r => (g.sourceFile(r.file) ? r.node.getText(g.sourceFile(r.file)) : ''))
    .join('\n')
  for (const r of reached) {
    const sf = g.sourceFile(r.file)
    const text = g.files.get(r.file)
    if (!sf || text === undefined) continue
    const lines = split.get(r.file) ?? text.split('\n')
    split.set(r.file, lines)
    const from = sf.getLineAndCharacterOfPosition(r.node.getStart(sf)).line + 1
    const to = sf.getLineAndCharacterOfPosition(r.node.getEnd()).line + 1
    scopeHighImpact(r, lines, { from, to }, { caller: r.tainted, guardText }, emit)
  }
}
