/**
 * V9-A2 white-box auth-guard X-ray: typed IR, shared guard/secret classifiers, and the polyglot
 * indentation-block parser engine for Python, Go and Ruby (headers, blocks, same-file helper
 * resolution, preamble guards) driven only by static regex literals. The TypeScript/JavaScript
 * compiler-AST front-end lives in `auth-xray.ts` and reuses the primitives exported here.
 * Output is structural only: route/guard records and secret/header *references*, never values.
 */
import { dottedModuleSegment } from '../core/url/dotted-module-path.ts'

export type SupportedLanguage = 'typescript' | 'javascript' | 'python' | 'go' | 'ruby'
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'HEAD' | 'ALL'
export type MethodFamily = 'read' | 'write'
export type GuardKind =
  | 'session' | 'verified_session' | 'admin' | 'role' | 'tenant' | 'hmac_signature' | 'csrf' | 'scope' | 'custom_auth'
export type GuardSource = 'middleware' | 'decorator' | 'before_action' | 'handler_call' | 'skip_before_action'
export type SecretEdgeDirection = 'producer' | 'consumer'
export type SecretEdgeKind = 'custom_header' | 'hmac_secret' | 'service_token'

export interface ExtractedGuard {
  name: string; normalizedName: string; kind: GuardKind; strength: number; line: number; source: GuardSource
}

export interface ExtractedRoute {
  id: string; service: string; file: string; line: number; language: SupportedLanguage
  method: HttpMethod; methodFamily: MethodFamily; path: string; handlerName?: string
  guards: ExtractedGuard[]; skippedGuards: string[]; hasPublicHint: boolean
}

export interface SecretHeaderOccurrence {
  kind: SecretEdgeKind; identifier: string; displayName: string; direction: SecretEdgeDirection
  file: string; service: string; line: number; contextSnippet: string
}

export interface FileParseResult {
  file: string; service: string; language: SupportedLanguage; routes: ExtractedRoute[]; secretOccurrences: SecretHeaderOccurrence[]
}

/** Path/method condition extracted from a dispatcher branch or a route-variable initializer. */
export interface RouteCond { paths: string[]; methods: HttpMethod[] }

// ---- Shared classification -------------------------------------------------------------------

const METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']
const READ_METHODS: ReadonlySet<HttpMethod> = new Set<HttpMethod>(['GET', 'HEAD', 'OPTIONS'])
const GUARD_STRENGTH: Readonly<Record<GuardKind, number>> = {
  session: 1, verified_session: 2, role: 2, admin: 3, tenant: 1, hmac_signature: 1, csrf: 1, scope: 1, custom_auth: 1,
}
const ALL_KINDS = Object.keys(GUARD_STRENGTH) as GuardKind[]
/** Kinds that satisfy an expected kind (equal or stronger in the same lineage); any guard implies authn. */
const SATISFIED_BY: Readonly<Record<GuardKind, readonly GuardKind[]>> = {
  session: ALL_KINDS, verified_session: ['verified_session'], role: ['role', 'admin'], admin: ['admin'],
  tenant: ['tenant'], hmac_signature: ['hmac_signature'], csrf: ['csrf'], scope: ['scope'], custom_auth: ['custom_auth'],
}
/** Strictly weaker siblings within the authn -> verified and authn -> role -> admin lineages. */
const WEAKER_SIBLINGS: Readonly<Record<GuardKind, readonly GuardKind[]>> = {
  session: [], verified_session: ['session'], role: ['session', 'verified_session'],
  admin: ['session', 'verified_session', 'role'], tenant: [], hmac_signature: [], csrf: [], scope: [], custom_auth: [],
}
export const guardSatisfies = (have: GuardKind, want: GuardKind): boolean => SATISFIED_BY[want].includes(have)
export const isWeakerSibling = (have: GuardKind, want: GuardKind): boolean => WEAKER_SIBLINGS[want].includes(have)
export const isAuthnLineage = (kind: GuardKind): boolean => WEAKER_SIBLINGS.admin.includes(kind) || kind === 'admin'
/** Evaluation rank: strongest lineage member first (plain authn last) so one finding per lineage stays most specific. */
export const guardEvalRank = (kind: GuardKind): number => (kind === 'session' ? 0 : GUARD_STRENGTH[kind])

const AUTH_HEAD = /^(?:auth$|authenticat|authori[sz]|loginrequired|signinrequired|jwtrequired|permissionrequired|rolesrequired|rolerequired|adminrequired|adminonly|authrequired|authenticated)/
const STRONG_VERB = /^(?:require|assert|check|verify|ensure|enforce|validate|guard|must|needs?|protect|restrict)/
const WEAK_VERBS: ReadonlySet<string> = new Set(['get', 'current', 'with', 'is', 'has', 'can'])
const AUTH_TAIL = /(?:authorized|authenticated|required)$/
const AUTH_WORD = /auth|session|verified|admin|role|tenant|org|hmac|signature|csrf|xsrf|token|scope|permission|perm|acl|jwt|key|bearer|principal|actor|user|owner|member|login|access|credential|identity|delegat|privilege|mfa|otp|superuser|staff/
const WEAK_WORD = /auth|session|admin|role|scope|permission|principal|tenant|member|owner|privilege|superuser|staff/
const KIND_RULES: ReadonlyArray<readonly [RegExp, GuardKind]> = [
  [/csrf|xsrf/, 'csrf'],
  [/hmac|signature|signed|webhook|^(?:verify|check|validate)sig/, 'hmac_signature'],
  [/admin|superuser|staff/, 'admin'],
  [/tenant|org|membership|member|workspace|owner/, 'tenant'],
  [/scope/, 'scope'],
  [/service|internal|apikey|delegat|federation|machine|mtls|clientcert/, 'custom_auth'],
  [/verified|mfa|2fa|twofactor|stepup|otp/, 'verified_session'],
  [/role|permission|perm|acl|privilege|authori[sz]|access|policy|^can/, 'role'],
]

/** Name-shape guard classifier: verb word + auth noun, or a canonical auth helper/decorator name. */
function classifyGuard(raw: string): { kind: GuardKind; normalizedName: string } | undefined {
  const words = raw.replace(/^[_$]+/, '').replace(/[!?]+$/, '').replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[_-]+/).filter(Boolean)
  const n = words.join('')
  if (n.length < 4 || n.length > 60) return undefined
  const strong = STRONG_VERB.exec(n)
  const first = words[0] ?? ''
  const rest = words.slice(1).join('')
  const isGuard = AUTH_HEAD.test(n)
    || (strong !== null && AUTH_WORD.test(n.slice(strong[0].length)))
    || (WEAK_VERBS.has(first) && (WEAK_WORD.test(rest) || (first === 'current' && rest.startsWith('user'))))
    || (n !== 'required' && AUTH_TAIL.test(n) && AUTH_WORD.test(n.replace(AUTH_TAIL, '')))
  if (!isGuard) return undefined
  const rule = KIND_RULES.find(([re]) => re.test(n))
  return { kind: rule ? rule[1] : 'session', normalizedName: n }
}

export function makeGuard(name: string, line: number, source: GuardSource): ExtractedGuard | undefined {
  const c = classifyGuard(name)
  return c ? { name, normalizedName: c.normalizedName, kind: c.kind, strength: GUARD_STRENGTH[c.kind], line, source } : undefined
}

export function toMethod(raw: string): HttpMethod | undefined {
  const up = raw.toUpperCase()
  if (up === 'ALL' || up === 'ANY') return 'ALL'
  if (up === 'DEL') return 'DELETE'
  return METHODS.find(m => m === up)
}

const PUBLIC_SEGMENTS: ReadonlySet<string> = new Set([
  'health', 'healthz', 'healthcheck', 'ready', 'readyz', 'readiness', 'livez', 'liveness', 'ping', 'metrics', 'status',
  'login', 'logout', 'signin', 'signout', 'signup', 'register', 'openapi', 'openapi.json', 'openapi.yaml', 'swagger',
  'swagger.json', 'api-docs', '.well-known', 'oauth', 'oauth2', 'jwks', 'jwks.json', 'public', 'assets', 'static',
  'favicon.ico', 'robots.txt', 'callback', 'version',
])
const OAUTH_LEAF: ReadonlySet<string> = new Set(['token', 'authorize', 'introspect', 'userinfo'])

function isPublicPath(path: string): boolean {
  const segs = path.toLowerCase().split('/').filter(Boolean)
  if (segs.length === 0 || (segs.length === 1 && segs[0] === 'docs')) return true
  if (segs.length <= 2 && OAUTH_LEAF.has(segs[segs.length - 1]!)) return true
  return segs.some(s => PUBLIC_SEGMENTS.has(s)) || /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|woff2?|ttf|txt|html?)$/i.test(path)
}

export function normalizePath(raw: string): string {
  let p = (raw.split('?')[0] ?? '').trim()
  p = p.replace(/\{\{?([A-Za-z_]\w*)(?:[:.][^}]*)?\}?\}/g, ':$1').replace(/<(?:[A-Za-z_]+:)?([A-Za-z_]\w*)>/g, ':$1')
  p = p.replace(/\/{2,}/g, '/')
  if (p.length > 1) p = p.replace(/\/$/, '')
  return p.startsWith('/') || p.startsWith('*') ? p : `/${p}`
}

export function regexToPath(src: string): string | undefined {
  let s = src.replace(/^\^/, '').replace(/\$$/, '')
  s = s.replace(/\(\?P?<(\w+)>[^()]*\)/g, ':$1').replace(/\([^()]*\)/g, ':param')
  s = s.replace(/\[[^\]]*\][*+?]?/g, ':param').replace(/\{\d+(?:,\d*)?\}/g, '').replace(/\\[dw][+*]?/g, ':param')
  s = s.replace(/\\(.)/g, '$1').replace(/[?*+]$/, '')
  return s.startsWith('/') && !/[()[\]|^$\\]/.test(s) ? normalizePath(s) : undefined
}

const SERVICE_GENERIC_STEMS: ReadonlySet<string> = new Set([
  'index', 'main', 'server', 'app', 'application', 'routes', 'router', 'routing', 'handlers', 'handler', 'http', 'mod',
  '__init__', 'views', 'urls', 'controller', 'controllers', 'web', 'init',
])
const SERVICE_GENERIC_DIRS: ReadonlySet<string> = new Set([
  'src', 'app', 'apps', 'lib', 'internal', 'cmd', 'pkg', 'services', 'service', 'server', 'servers', 'controllers',
  'routes', 'handlers', 'api', 'http', 'web', 'source', 'code',
])

/** Repo root a file belongs to inside a multi-repo `<owner>/<repo>` workspace (`relRoot` posix, `key` distinct). */
export interface RepoServiceScope { readonly relRoot: string; readonly key: string }

/**
 * Service name for a file. Inside a multi-repo workspace the name is scoped to its repo (`<repo>` or
 * `<repo>/<module>`) so identically named modules in sibling repos never merge and no repo collapses
 * into its `<owner>` directory.
 */
function inferService(relPath: string, language: SupportedLanguage, scope?: RepoServiceScope): string {
  if (scope && (relPath === scope.relRoot || relPath.startsWith(`${scope.relRoot}/`))) {
    const inner = relPath.slice(scope.relRoot.length + 1)
    const innerSvc = inner.length > 0 ? inferService(inner, language) : 'root'
    const generic = innerSvc === 'root' || innerSvc.toLowerCase() === scope.key || SERVICE_GENERIC_DIRS.has(innerSvc.toLowerCase())
      || SERVICE_GENERIC_STEMS.has(innerSvc.toLowerCase())
    return generic ? scope.key : `${scope.key}/${innerSvc}`
  }
  const parts = relPath.split('/')
  const file = parts.pop() ?? ''
  if (language === 'go') return parts[parts.length - 1] ?? 'root'
  const stem = file.replace(/\.[^.]+$/, '').replace(/_controller$/, '')
  if (!SERVICE_GENERIC_STEMS.has(stem.toLowerCase())) return stem
  for (let i = parts.length - 1; i >= 0; i--) if (!SERVICE_GENERIC_DIRS.has(parts[i]!.toLowerCase())) return parts[i]!
  return parts[parts.length - 1] ?? 'root'
}

export function addRoute(
  res: FileParseResult, line: number, method: HttpMethod, rawPath: string, guards: readonly ExtractedGuard[],
  extra: { handlerName?: string; skipped?: readonly string[]; publicHint?: boolean } = {},
): ExtractedRoute | undefined {
  const path = normalizePath(rawPath)
  const id = `${res.service}:${res.file}:${line}:${method}:${path}`
  if (res.routes.some(r => r.id === id)) return undefined
  const seen = new Set<string>()
  const skipped = new Set((extra.skipped ?? []).map(s => classifyGuard(s)?.normalizedName ?? s))
  const unique = guards.filter(g => !skipped.has(g.normalizedName) && !seen.has(g.normalizedName) && seen.add(g.normalizedName))
  const route: ExtractedRoute = {
    id, service: res.service, file: res.file, line, language: res.language, method,
    methodFamily: READ_METHODS.has(method) ? 'read' : 'write', path,
    ...(extra.handlerName ? { handlerName: extra.handlerName } : {}),
    guards: unique, skippedGuards: [...(extra.skipped ?? [])], hasPublicHint: extra.publicHint ?? isPublicPath(path),
  }
  res.routes.push(route)
  return route
}

// Cross-service header / secret references (structural identifiers only, never values).
const HEADER_RE = /^x-[a-z0-9][a-z0-9-]{2,}$/i
const STANDARD_HEADERS: ReadonlySet<string> = new Set([
  'x-powered-by', 'x-request-id', 'x-real-ip', 'x-content-type-options', 'x-frame-options', 'x-xss-protection',
  'x-total-count', 'x-cache', 'x-correlation-id', 'x-requested-with', 'x-dns-prefetch-control', 'x-download-options',
  'x-permitted-cross-domain-policies', 'x-response-time', 'x-trace-id', 'x-service-id',
])
const SECRET_CORE = /(hmac|sign(?:ing)?|webhook|delegat(?:ion|e)|service|internal|inter_?service|shared|master|jwt|bearer|scim|api)[_-]?(secret|key|token)/i

export function headerId(text: string): string | undefined {
  if (!HEADER_RE.test(text)) return undefined
  const h = text.toLowerCase()
  if (STANDARD_HEADERS.has(h) || /^x-(?:rate-?limit|forwarded|amz-|b3-|cloud-trace)/.test(h)) return undefined
  return /(?:^|-)(?:trace|span|request|correlation|run|transaction)-id$/.test(h) ? undefined : h
}

export function secretCore(word: string): { core: string; kind: SecretEdgeKind } | undefined {
  if (word.length > 48) return undefined
  const m = SECRET_CORE.exec(word)
  if (!m) return undefined
  const core = m[0].toLowerCase().replace(/[_-]/g, '')
  return { core, kind: /secret|hmac|sign|webhook/.test(core) ? 'hmac_secret' : 'service_token' }
}

function snippet(text: string): string {
  return text.trim()
    .replace(/(['"`])([^'"`\n]{12,})\1/g, (all: string, q: string, body: string) => (HEADER_RE.test(body) ? all : `${q}***${q}`))
    .slice(0, 100)
}

export function pushSecret(
  res: FileParseResult, kind: SecretEdgeKind, identifier: string, displayName: string,
  direction: SecretEdgeDirection, line: number, text: string,
): void {
  const dup = res.secretOccurrences.some(o => o.kind === kind && o.identifier === identifier && o.direction === direction)
  if (dup) return
  res.secretOccurrences.push({
    kind, identifier, displayName, direction, file: res.file, service: res.service, line, contextSnippet: snippet(text),
  })
}


export function memoGuards(memo: Map<string, ExtractedGuard[]>, key: string, compute: () => ExtractedGuard[]): ExtractedGuard[] {
  const hit = memo.get(key)
  if (hit) return hit
  memo.set(key, [])
  const found = compute()
  memo.set(key, found)
  return found
}


// ---- Python / Go / Ruby: shared indentation-block engine --------------------------------------

interface LineDoc {
  lines: string[]
  ind: number[]
  res: FileParseResult
  defs: Map<string, { header: number; end: number }>
  routeLines: Set<number>
  memo: Map<string, ExtractedGuard[]>
  vars: Map<string, Array<{ line: number; cond: RouteCond }>>
  routeReceivers?: Map<string, string>
}

const DEF_RE: Readonly<Record<'python' | 'go' | 'ruby', RegExp>> = {
  python: /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/,
  go: /^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[([]/,
  ruby: /^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?]?)/,
}
const CALL_RE = /([A-Za-z_]\w*[!?]?)\s*\(/g
const MW_ARGS_RE = /(?:\bUse|\bWith|\buse|Depends|Security|before_action|before_filter)\s*\(?([^)]*)\)?/g
const QUOTED_RE = /(['"`])((?:\\.|(?!\1)[^\\])*)\1/g
const COND_HEAD = /^\s*(?:\}\s*)?(if|elif|elsif|else\s+if|unless|case|when)\b(.*)$/
const PATH_TOKEN = /(?:^|[\s(!&|=,])(?:[A-Za-z_]\w*\.)*(?:path|pathname|path_info|url|uri|route|Path|PATH_INFO|request_path|fullpath)\b(?!\s*\()/
const QUOTED_HEADER_RE = /(['"])([Xx]-[A-Za-z0-9][A-Za-z0-9-]{2,})\1/g
const WORD_RE = /[A-Za-z_][A-Za-z0-9_]*/g

function makeDoc(res: FileParseResult, content: string, lang: 'python' | 'go' | 'ruby'): LineDoc {
  const comment = lang === 'go' ? /^\s*\/\// : /^\s*#/
  const lines = content.split('\n').map(l => (comment.test(l) ? '' : l.replace(/\r$/, '')))
  const ind = lines.map(l => (l.trim() ? (/^[ \t]*/.exec(l)?.[0] ?? '').replace(/\t/g, '    ').length : -1))
  const doc: LineDoc = { lines, ind, res, defs: new Map(), routeLines: new Set(), memo: new Map(), vars: new Map() }
  lines.forEach((l, i) => {
    const m = DEF_RE[lang].exec(l)
    if (m) doc.defs.set(m[1]!, { header: i, end: blockEnd(doc, i) })
  })
  return doc
}

function blockEnd(doc: LineDoc, i: number): number {
  let j = i + 1
  while (j < doc.lines.length && (doc.ind[j]! < 0 || doc.ind[j]! > doc.ind[i]!)) j++
  return j
}

function callNames(text: string, ruby: boolean): string[] {
  const names = [...text.matchAll(CALL_RE)].map(m => m[1]!)
  for (const m of text.matchAll(MW_ARGS_RE)) names.push(...(m[1] ?? '').split(',').map(a => (a.trim().split('.').pop() ?? '').replace(/^:/, '').replace(/\W+$/, '').replace(/[^\w!?]/g, '')))
  if (ruby) {
    const lead = /^\s*(?:(?:return|raise)\s+)?([a-z_]\w*[!?]?)(?=\s|$)/.exec(text)
    if (lead) names.push(lead[1]!)
    for (const m of text.matchAll(/\b(?:unless|if)\s+!?\s*([a-z_]\w*[!?]?)/g)) names.push(m[1]!)
  }
  return names.filter(Boolean)
}

function lineGuards(doc: LineDoc, i: number, source: GuardSource, depth: number): ExtractedGuard[] {
  const out: ExtractedGuard[] = []
  for (const name of callNames(doc.lines[i] ?? '', doc.res.language === 'ruby')) {
    const g = makeGuard(name, i + 1, source)
    if (g) out.push(g)
    else if (depth < 2 && doc.defs.has(name)) out.push(...defGuards(doc, name, depth + 1))
  }
  return out
}

function blockGuards(doc: LineDoc, start: number, end: number, source: GuardSource, depth: number): ExtractedGuard[] {
  const out: ExtractedGuard[] = []
  for (let j = start; j < end; j++) out.push(...lineGuards(doc, j, source, depth))
  return out
}

function defGuards(doc: LineDoc, name: string, depth: number): ExtractedGuard[] {
  const def = doc.defs.get(name)
  return memoGuards(doc.memo, `${name}@${depth}`, () => (def ? blockGuards(doc, def.header + 1, def.end, 'handler_call', depth) : []))
}

function literalMethods(text: string): HttpMethod[] {
  const out: HttpMethod[] = []
  if (!/method|command|verb/i.test(text)) return out
  for (const q of text.matchAll(QUOTED_RE)) {
    const m = q[2] === q[2]!.toUpperCase() ? toMethod(q[2]!) : undefined
    if (m) out.push(m)
  }
  for (const q of text.matchAll(/http\.Method([A-Z][a-z]+)/g)) {
    const m = toMethod(q[1]!)
    if (m) out.push(m)
  }
  return out
}

function condRoute(doc: LineDoc, i: number): RouteCond | undefined {
  const m = COND_HEAD.exec(doc.lines[i]!)
  if (!m) return undefined
  const body = m[2] ?? ''
  let pathish = PATH_TOKEN.test(body)
  if (!pathish && (m[1] === 'case' || m[1] === 'when')) {
    const header = m[1] === 'when' ? /^\s*case\b/ : /^\s*(?:switch|match)\b/
    for (let j = i - 1; j >= 0 && j > i - 400; j--) {
      if (doc.ind[j]! >= 0 && doc.ind[j]! <= doc.ind[i]! && header.test(doc.lines[j]!)) { pathish = PATH_TOKEN.test(doc.lines[j]!); break }
    }
  }
  const paths: string[] = []
  if (/^\s*(?:not\b|!)/.test(body)) return undefined
  const prefix = /startswith|HasPrefix|start_with\?/i.test(body)
  for (const q of body.matchAll(QUOTED_RE)) {
    const s = q[2]!
    if (/!==?\s*$/.test(body.slice(0, q.index))) continue
    const p = s.startsWith('^') || /[()\\]/.test(s) ? regexToPath(s) : s.startsWith('/') && !s.includes(' ') ? normalizePath(prefix && s.length > 1 ? `${s}*` : s) : undefined
    if (p && pathish) paths.push(p)
  }
  if (!paths.length) {
    for (const w of body.match(WORD_RE) ?? []) {
      const hit = (doc.vars.get(w) ?? []).filter(v => v.line < i).pop()
      if (hit) paths.push(...hit.cond.paths)
    }
  }
  return paths.length ? { paths, methods: literalMethods(body) } : undefined
}

function enclosingDef(doc: LineDoc, i: number): { header: number; name: string } | undefined {
  let best: { header: number; name: string } | undefined
  for (const [name, d] of doc.defs) if (d.header < i && i < d.end && (!best || d.header > best.header)) best = { header: d.header, name }
  return best
}

/** Walk back over sibling statements at each ancestor level, collecting preamble guards and ancestor method checks. */
function preamble(doc: LineDoc, at: number, stop: number): { guards: ExtractedGuard[]; method?: HttpMethod } {
  let cur = doc.ind[at]!
  let method: HttpMethod | undefined
  const guards: ExtractedGuard[] = []
  for (let j = at - 1; j > stop; j--) {
    const k = doc.ind[j]!
    if (k < 0 || k > cur) continue
    if (k < cur) {
      cur = k
      if (COND_HEAD.test(doc.lines[j]!)) method ??= literalMethods(doc.lines[j]!)[0]
    }
    if (!doc.routeLines.has(j)) guards.push(...lineGuards(doc, j, 'handler_call', 0))
  }
  return method ? { guards, method } : { guards }
}

function lineDispatch(doc: LineDoc): void {
  const cands: Array<{ i: number; cond: RouteCond }> = []
  doc.lines.forEach((_, i) => {
    const cond = condRoute(doc, i)
    if (cond) cands.push({ i, cond }), doc.routeLines.add(i)
  })
  for (const { i, cond } of cands) {
    const end = blockEnd(doc, i)
    if (cands.some(o => o.i > i && o.i < end)) continue
    const owner = enclosingDef(doc, i)
    const pre = preamble(doc, i, owner?.header ?? -1)
    const ownerMethod = owner ? /^do_([A-Z]+)$/.exec(owner.name)?.[1] : undefined
    const method = pre.method ?? toMethod(ownerMethod ?? '') ?? 'ALL'
    const guards = [...pre.guards, ...lineGuards(doc, i, 'handler_call', 0), ...blockGuards(doc, i + 1, end, 'handler_call', 0)]
    for (const p of cond.paths) for (const m of cond.methods.length ? cond.methods : [method]) addRoute(doc.res, i + 1, m, p, guards)
  }
}

function lineSecrets(doc: LineDoc, i: number): void {
  const text = doc.lines[i]!
  for (const m of text.matchAll(QUOTED_HEADER_RE)) {
    const h = headerId(m[2]!)
    if (!h) continue
    const before = text.slice(0, m.index)
    const after = text.slice((m.index ?? 0) + m[0].length)
    const produced = /^\s*(?:=>|:(?!:)|\]\s*=(?!=))/.test(after)
      || /(?:send_header|set_header|setHeader|add_header|\.Set|\.Add|\.set|\.append|\.add)\s*\(\s*$/.test(before)
    pushSecret(doc.res, 'custom_header', h, m[2]!, produced ? 'producer' : 'consumer', i + 1, text)
  }
  for (const m of text.matchAll(/\bHTTP_(X_[A-Z0-9_]{3,})\b/g)) {
    const h = headerId(m[1]!.toLowerCase().replace(/_/g, '-'))
    if (h) pushSecret(doc.res, 'custom_header', h, m[0], 'consumer', i + 1, text)
  }
  for (const w of text.match(WORD_RE) ?? []) {
    const s = secretCore(w)
    if (!s) continue
    // Line evidence (comparison / verification call) wins, then the enclosing function's intent, then line shape.
    const owner = enclosingDef(doc, i)?.name ?? ''
    const consumer = /compare_digest|timingSafeEqual|ConstantTimeCompare|secure_compare|hmac\.Equal|[!=]==?|\bverify|\bvalidate|\bcheck|authori[sz]|authenticat/i.test(text)
      || /verify|check|validate|authenticat|authori[sz]|compare/i.test(owner)
    const producer = /sign|mint|issue|create|generate|encode|send|emit/i.test(owner) || /hmac|sign|mint|issue|encode|generate|create|environ|getenv|\bENV\b|\bnew\b|=/i.test(text)
    pushSecret(doc.res, s.kind, s.core, w, consumer || !producer ? 'consumer' : 'producer', i + 1, text)
  }
}

function joinCall(doc: LineDoc, i: number): string {
  let text = doc.lines[i]!
  for (let j = i + 1; j < doc.lines.length && j <= i + 6; j++) {
    if ((text.match(/\(/g) ?? []).length <= (text.match(/\)/g) ?? []).length) break
    text += ` ${doc.lines[j]!.trim()}`
  }
  return text
}

function pyPath(raw: string, consts: ReadonlyMap<string, string>): string {
  return raw.replace(/\{\{/g, '\u0000').replace(/\}\}/g, '\u0001')
    .replace(/\{(\w+)\}/g, (all: string, n: string) => consts.get(n) ?? all)
    .replace(/\u0000/g, '{').replace(/\u0001/g, '}')
}

function pyRouteDef(doc: LineDoc, i: number, name: string, consts: ReadonlyMap<string, string>): void {
  const defIndent = doc.ind[i]!
  const decos: string[] = []
  for (let j = i - 1, buf = ''; j >= 0; j--) {
    const t = doc.lines[j]!.trim()
    if (doc.ind[j] === defIndent && t.startsWith('@')) { decos.unshift(`${t} ${buf}`); buf = '' }
    else if (t && (doc.ind[j]! > defIndent || /^[)\]]/.test(t))) buf = `${t} ${buf}`
    else break
  }
  const routes: Array<{ method: HttpMethod; path: string; recv?: string }> = []
  const names: string[] = []
  for (const d of decos) {
    const r = /^@([\w.]+)\.(route|get|post|put|patch|delete|options|head|api_route)\s*\(\s*f?(['"])(.*?)\3/.exec(d)
    if (!r) { names.push(/^@([\w.]+)/.exec(d)?.[1]?.split('.').pop() ?? ''); continue }
    // `@mock.patch('pkg.mod.fn')` patches a test symbol; a dotted module target is never a mounted path.
    if (/(?:^|\.)mock$/i.test(r[1]!) || dottedModuleSegment(r[4]!) !== undefined) continue
    const recv = r[1]!.split('.').pop()
    const listed = /methods\s*=\s*[[(]([^\])]*)/.exec(d)?.[1]
    const ms = listed ? [...listed.matchAll(QUOTED_RE)].map(q => toMethod(q[2]!)) : [toMethod(/route$/.test(r[2]!) ? 'GET' : r[2]!)]
    for (const m of ms) if (m) routes.push({ method: m, path: pyPath(r[4]!, consts), ...(recv ? { recv } : {}) })
  }
  if (!routes.length) return
  for (const m of [joinCall(doc, i), ...decos].join(' ').matchAll(/(?:Depends|Security)\s*\(\s*([\w.]+)/g)) names.push(m[1]!.split('.').pop()!)
  const guards = [...names.flatMap(n => makeGuard(n, i + 1, 'decorator') ?? []), ...defGuards(doc, name, 0)]
  for (const r of routes) {
    const added = addRoute(doc.res, i + 1, r.method, r.path, guards, { handlerName: name })
    if (added && r.recv && doc.routeReceivers) doc.routeReceivers.set(added.id, r.recv)
  }
}

function pyRegistration(doc: LineDoc, i: number, consts: ReadonlyMap<string, string>): void {
  if (/^\s*(?:@|def\b|async\s+def\b)/.test(doc.lines[i]!)) return
  const text = joinCall(doc, i)
  const a = /[\w.]+\s*\(\s*f?(['"])([A-Za-z]+)\1\s*,\s*f?(['"])(.*?)\3\s*,\s*([\w.]+)/.exec(text)
  const b = a ? undefined : /[\w.]+\s*\(\s*f?(['"])(\/.*?)\1\s*,\s*(?:(['"])[^'"]*\3\s*,\s*)?(?:view_func\s*=\s*)?([\w.]+)/.exec(text)
  const method = a && a[2] === a[2]!.toUpperCase() ? toMethod(a[2]!) : undefined
  const handler = (a ? a[5] : b?.[4])?.split('.').pop() ?? ''
  const rawPath = a ? a[4]! : b?.[2]
  if (!rawPath || (a && !method) || (!a && !doc.defs.has(handler))) return
  const listed = b ? /methods\s*=\s*[[(]([^\])]*)/.exec(text)?.[1] : undefined
  const methods = method ? [method] : listed ? [...listed.matchAll(QUOTED_RE)].flatMap(q => toMethod(q[2]!) ?? []) : ['GET' as const]
  const kws = [...text.matchAll(/\b(\w*(?:auth|login)\w*)\s*=\s*(True|False|true|false)\b/g)]
  const publicHint = kws.some(k => /^f/i.test(k[2]!))
  const guards = kws.filter(k => !/^f/i.test(k[2]!)).flatMap(k => makeGuard(k[1]!, i + 1, 'middleware') ?? [])
  const body = doc.defs.has(handler) ? defGuards(doc, handler, 0) : []
  for (const m of methods) addRoute(doc.res, i + 1, m, pyPath(rawPath, consts), [...guards, ...body], { handlerName: handler, ...(publicHint ? { publicHint } : {}) })
}

function parsePythonSource(doc: LineDoc): void {
  const consts = new Map<string, string>()
  doc.lines.forEach((text, i) => {
    const a = /^\s*([\w, ]+?)\s*=\s*([^=].*)$/.exec(text)
    if (a) {
      const vals = a[2]!.split(',')
      a[1]!.split(',').forEach((n, k) => {
        const q = /^f?(['"])(\/[^'"]*)\1$/.exec(vals[k]?.trim() ?? '')
        if (q) consts.set(n.trim(), q[2]!)
      })
      const rv = /^(?:re\.(?:match|fullmatch|search)|[\w.]*match\w*)\s*\(\s*r?(['"])(.*?)\1/.exec(a[2]!.trim())
      const p = rv ? (rv[2]!.startsWith('^') || /[()\\]/.test(rv[2]!) ? regexToPath(rv[2]!) : rv[2]!.startsWith('/') ? normalizePath(rv[2]!) : undefined) : undefined
      if (p) doc.vars.set(a[1]!.trim(), [...(doc.vars.get(a[1]!.trim()) ?? []), { line: i, cond: { paths: [p], methods: [] } }])
    }
  })
  doc.lines.forEach((text, i) => {
    const def = DEF_RE.python.exec(text)
    if (def) pyRouteDef(doc, i, def[1]!, consts)
    else pyRegistration(doc, i, consts)
  })
}

const GO_ROUTE = /([A-Za-z_]\w*)?\.(HandleFunc|Handle|Get|Post|Put|Patch|Delete|Head|Options|Any|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(\s*"([^"]*)"\s*,\s*(.*)$/

function parseGoSource(doc: LineDoc): void {
  const hits = doc.lines.map(t => GO_ROUTE.exec(t))
  hits.forEach((m, i) => { if (m) doc.routeLines.add(i) })
  hits.forEach((m, i) => {
    if (!m) return
    const [, recv = '', fn = '', pattern = '', rest = ''] = m
    const split = /^([A-Z]+)\s+(\/\S*)$/.exec(pattern)
    const path = split ? split[2]! : pattern
    if (!path.startsWith('/')) return
    const listed = /\.Methods\(([^)]*)\)/.exec(doc.lines[i]!)?.[1]
    const methods = split ? [toMethod(split[1]!)] : !fn.startsWith('Handle') ? [toMethod(fn)]
      : listed ? [...listed.matchAll(QUOTED_RE)].map(q => toMethod(q[2]!)) : ['ALL' as const]
    const owner = enclosingDef(doc, i)
    const guards = [...preamble(doc, i, owner?.header ?? -1).guards]
    const withArgs = /\.With\s*\(([^)]*)\)/.exec(doc.lines[i]!.slice(0, m.index))?.[1] ?? ''
    let handlerName: string | undefined
    for (const id of `${withArgs},${rest}`.match(/[A-Za-z_][\w.]*/g) ?? []) {
      const name = id.split('.').pop()!
      const g = makeGuard(name, i + 1, 'middleware')
      if (g) guards.push(g)
      else if (doc.defs.has(name)) handlerName = name, guards.push(...defGuards(doc, name, 0))
    }
    for (const method of methods) {
      if (!method) continue
      const added = addRoute(doc.res, i + 1, method, path, guards, handlerName ? { handlerName } : {})
      if (added && recv && doc.routeReceivers) doc.routeReceivers.set(added.id, recv)
    }
  })
}

const RAILS_ACTIONS: Readonly<Record<string, readonly [HttpMethod, string]>> = {
  index: ['GET', ''], show: ['GET', '/:id'], new: ['GET', '/new'], edit: ['GET', '/:id/edit'],
  create: ['POST', ''], update: ['PATCH', '/:id'], destroy: ['DELETE', '/:id'],
}
const RB_ROUTE = /^\s*(get|post|put|patch|delete|options|head)\s*\(?\s*(['"])(\/[^'"]*)\2/
const RB_BEFORE = /^\s*before\s*\(?\s*(?:(['"])(\/[^'"]*)\1)?\s*\)?\s*do\b/

function symbolSet(text: string, key: string): Set<string> | undefined {
  const m = (key === 'only' ? /only:\s*(\[[^\]]*\]|%[iw]\[[^\]]*\]|:\w+[!?]?)/ : /except:\s*(\[[^\]]*\]|%[iw]\[[^\]]*\]|:\w+[!?]?)/).exec(text)
  return m ? new Set((m[1]!.replace(/^%[iw]/, '').match(/[A-Za-z_]\w*[!?]?/g) ?? [])) : undefined
}

function railsController(doc: LineDoc, i: number, name: string): void {
  const end = blockEnd(doc, i)
  const resource = `/${name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()}`
  const filters: Array<{ name: string; line: number; skip: boolean; only?: Set<string>; except?: Set<string> }> = []
  const actions: Array<{ name: string; line: number }> = []
  let bodyIndent = -1
  for (let j = i + 1; j < end; j++) {
    if (doc.ind[j]! < 0 || (bodyIndent >= 0 && doc.ind[j] !== bodyIndent)) continue
    bodyIndent = doc.ind[j]!
    const t = doc.lines[j]!.trim()
    if (/^(?:private|protected)\s*$/.test(t)) break
    const f = /^(skip_)?before_(?:action|filter)\s+(.*)$/.exec(t)
    const d = /^def\s+([a-z_]\w*[!?]?)/.exec(t)
    if (d) actions.push({ name: d[1]!, line: j })
    if (!f) continue
    const head = f[2]!.split(/\b(?:only|except|if|unless):/)[0] ?? ''
    const only = symbolSet(f[2]!, 'only')
    const except = symbolSet(f[2]!, 'except')
    for (const s of head.matchAll(/:([A-Za-z_]\w*[!?]?)/g)) filters.push({ name: s[1]!, line: j, skip: !!f[1], ...(only ? { only } : {}), ...(except ? { except } : {}) })
  }
  for (const a of actions) {
    const applies = (f: (typeof filters)[number]): boolean => (!f.only || f.only.has(a.name)) && !f.except?.has(a.name)
    const guards = filters.flatMap((f) => {
      if (f.skip === applies(f)) return []
      const g = makeGuard(f.name, f.line + 1, 'before_action')
      return g ? [g] : doc.defs.has(f.name) ? defGuards(doc, f.name, 1) : []
    })
    const skipped = filters.filter(f => f.skip && applies(f)).map(f => f.name)
    const known = RAILS_ACTIONS[a.name]
    const [method, suffix] = known ?? [/^(?:list|search|get|view|preview|download|status)/.test(a.name) ? 'GET' : 'POST', `/:id/${a.name}`]
    addRoute(doc.res, a.line + 1, method, resource + suffix, [...guards, ...defGuards(doc, a.name, 0)], { handlerName: a.name, skipped })
  }
}

function parseRubySource(doc: LineDoc): void {
  const filters: Array<{ prefix: string; guards: ExtractedGuard[] }> = []
  doc.lines.forEach((text, i) => {
    const ctl = /^\s*class\s+(?:\w+::)*(\w+?)Controller\b/.exec(text)
    if (ctl) return railsController(doc, i, ctl[1]!)
    const b = RB_BEFORE.exec(text)
    if (b) return void filters.push({ prefix: normalizePath((b[2] ?? '/').replace(/\*.*$/, '')), guards: blockGuards(doc, i + 1, blockEnd(doc, i), 'before_action', 0) })
    const r = RB_ROUTE.exec(text)
    const method = r ? toMethod(r[1]!) : undefined
    if (r && method) {
      doc.routeLines.add(i)
      const path = normalizePath(r[3]!)
      const pre = filters.filter(f => f.prefix === '/' || path.startsWith(f.prefix)).flatMap(f => f.guards)
      return addRoute(doc.res, i + 1, method, path, [...pre, ...blockGuards(doc, i + 1, blockEnd(doc, i), 'handler_call', 0)])
    }
    const res = /^\s*resources?\s+:(\w+)/.exec(text)
    if (res) for (const [m, s] of Object.values(RAILS_ACTIONS)) if (!s.endsWith('edit') && s !== '/new') addRoute(doc.res, i + 1, m, `/${res[1]}${s}`, [])
  })
}

export function inferLanguageFromPath(filePath: string): SupportedLanguage | undefined {
  if (/\.d\.[cm]?ts$|\.min\.js$/i.test(filePath)) return undefined
  const ext = /\.([a-z]+)$/i.exec(filePath)?.[1]?.toLowerCase() ?? ''
  if (/^(?:ts|tsx|mts|cts)$/.test(ext)) return 'typescript'
  if (/^(?:js|jsx|mjs|cjs)$/.test(ext)) return 'javascript'
  return ext === 'py' ? 'python' : ext === 'go' ? 'go' : ext === 'rb' ? 'ruby' : undefined
}

/** Allocate an empty parse result for a repo-relative path (undefined for unsupported files). */
export function newParseResult(relPath: string, scope?: RepoServiceScope): FileParseResult | undefined {
  const file = relPath.split('\\').join('/')
  const language = inferLanguageFromPath(file)
  return language ? { file, service: inferService(file, language, scope), language, routes: [], secretOccurrences: [] } : undefined
}

/** Python / Go / Ruby front-end: framework routes, dispatcher branches, guards and secret references. */
export function parseLineSource(res: FileParseResult, content: string, routeReceivers?: Map<string, string>): void {
  const lang = res.language
  if (lang === 'typescript' || lang === 'javascript') return
  const doc = makeDoc(res, content, lang)
  if (routeReceivers) doc.routeReceivers = routeReceivers
  if (lang === 'python') parsePythonSource(doc)
  else if (lang === 'go') parseGoSource(doc)
  else parseRubySource(doc)
  doc.lines.forEach((_, i) => lineSecrets(doc, i))
  lineDispatch(doc)
}
