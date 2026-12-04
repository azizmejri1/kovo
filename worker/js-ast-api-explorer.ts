/**
 * Minified-safe JS/TS API-surface explorer (Council 14 S4). Parses untrusted bundle text with the
 * syntax-only `ts.createSourceFile` (no Program, no type checker, no module resolution, no I/O) inside
 * the isolated worker and walks it once, iteratively, with an explicit node budget. Lexical scopes are
 * tracked so minified locals (`const c=o.create({baseURL})`, `const a=r()`) resolve to what they really
 * are instead of guessing from identifier names.
 *
 * Emits candidate-only surface (never sent anywhere from here):
 *   - tRPC procedures bound to the AST-observed `httpBatchLink`/`httpLink({ url })` base prefix — when no
 *     base is observed the procedures stay in `trpcProcedures` with NO synthesized URL;
 *   - axios instance (`baseURL`) and `fetch` wrapper calls, Apollo `HttpLink({ uri })` endpoints;
 *   - Next.js `createServerReference` / `registerServerReference` action ids bound to the candidate page
 *     route as `<page>#next-action:<id>` (never a synthesized action path);
 *   - client router tables incl. `#/` and `#!/` hash routes and nested `children` composition;
 *   - dynamic `import()` chunk edges;
 *   - GraphQL operations with per-field argument names, plus SHA-256 hashes of verified read-only
 *     (`query`-only, substitution-free) documents for Tier-1 APQ allow-listing.
 *
 * `typescript` is loaded lazily: the air-gapped worker image does not ship it, so the explorer reports
 * `parser: 'unavailable'` there and the regex/SWC harvest keeps working.
 */
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import type * as TS from 'typescript'

type JsAstParserState = 'typescript' | 'unavailable' | 'skipped' | 'parse_error' | 'recovery_budget'
interface JsAstHttpCall { client: 'trpc' | 'axios' | 'fetch'; url: string; method: string; bodyKeys: string[]; line?: number }
interface JsAstGraphqlOp {
  kind: 'query' | 'mutation' | 'subscription'; name: string; variables: string[]
  fields: Array<{ name: string; args: string[] }>; readOnly: boolean; sha256?: string
}

export interface JsAstApiSurface {
  parser: JsAstParserState
  nodesVisited: number
  truncated: boolean
  trpcBases: string[]
  trpcProcedures: Array<{ path: string; method: string; bodyKeys: string[] }>
  httpCalls: JsAstHttpCall[]
  graphqlEndpoints: string[]
  nextActions: Array<{ id: string; name?: string; pageRoute: string; opKey: string }>
  routes: Array<{ path: string; kind: 'router' | 'hash' }>
  chunkEdges: string[]
  graphqlOps: JsAstGraphqlOp[]
  readOnlyApqHashes: string[]
}

// kovo-cap: physical:JS_AST_WALK_OOM_GUARD — bounds AST nodes visited per untrusted bundle (CPU/heap).
const MAX_JS_AST_WALK_NODES = 400_000
const MAX_JS_AST_SOURCE_BYTES = 2 * 1024 * 1024
// kovo-cap: physical:JS_AST_PARSE_RECOVERY_GUARD — same-line identifier→identifier/literal adjacencies tolerated
// before the parse is skipped: each one costs `createSourceFile` a missing-`;` recovery + keyword spelling
// suggestion (~5µs), so a 1 MB `a b a b …` blob would burn >1s while valid JS/TS has ~0 of them.
const MAX_JS_AST_RECOVERY_PAIRS = 4_096
const MAX_GRAPHQL_DOC_BYTES = 16 * 1024
const MAX_STRING_RESOLVE_DEPTH = 8
// kovo-cap: physical:JS_AST_WALK_OOM_GUARD — bounds each emitted list (worker → host IPC bytes).
const MAX_SURFACE_ITEMS = 400

const TRPC_LINKS = new Set(['httpBatchLink', 'httpLink', 'httpBatchStreamLink', 'unstable_httpBatchStreamLink',
  'httpSubscriptionLink', 'unstable_httpSubscriptionLink'])
const TRPC_FACTORIES = new Set(['createTRPCReact', 'createTRPCProxyClient', 'createTRPCClient', 'createTRPCNext',
  'createTRPCOptionsProxy', 'createTRPCQueryUtils'])
const TRPC_HOOK_TERMINALS = new Set(['useQuery', 'useMutation', 'useInfiniteQuery', 'useSuspenseQuery',
  'useSuspenseInfiniteQuery', 'usePrefetchQuery'])
const TRPC_TERMINALS = new Set([...TRPC_HOOK_TERMINALS, 'query', 'mutate', 'mutateAsync', 'subscribe',
  'queryOptions', 'mutationOptions', 'infiniteQueryOptions'])
const TRPC_MUTATION_TERMINALS = new Set(['useMutation', 'mutate', 'mutateAsync', 'mutationOptions'])
const APOLLO_LINKS = new Set(['HttpLink', 'createHttpLink', 'BatchHttpLink', 'createUploadLink', 'ApolloClient'])
const HTTP_VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options'])
const BODY_VERBS = new Set(['POST', 'PUT', 'PATCH'])
const NAV_TERMINALS = new Set(['push', 'replace', 'navigate', 'redirect'])
const ROUTE_KEYS = new Set(['path', 'route', 'to', 'href'])
const GQL_DOC_START_RE = /^\s*(?:query|mutation|subscription|fragment)\b[\s\S]*\{/
const HASH_ROUTE_RE = /^#!?\/[A-Za-z0-9_\-./:~%]{0,200}$/
const ACTION_ID_RE = /^[A-Za-z0-9_-]{6,128}$/
const TRPC_BASE_TAIL_RE = /(?:^|\/)trpc\/?$/

type Binding =
  | { kind: 'string'; value: string }
  | { kind: 'axios'; baseURL: string }
  | { kind: 'trpcProxy' }
  | { kind: 'trpcHook' }
  | { kind: 'import'; imported: string }
  | { kind: 'fetchWrapper'; base: string; pathArg: number; initArg: number; method?: string }
  | { kind: 'opaque' }

interface Scope { parent: Scope | null; bindings: Map<string, Binding> }
interface Deferred { scope: Scope; node: TS.CallExpression; root: string; segments: string[] }

const require = createRequire(import.meta.url)
let cachedTs: typeof TS | null | undefined

function loadTypescript(): typeof TS | null {
  if (cachedTs !== undefined) return cachedTs
  try { cachedTs = (require('typescript') as typeof TS | undefined)?.createSourceFile ? require('typescript') as typeof TS : null } catch { cachedTs = null }
  return cachedTs
}

function emptySurface(parser: JsAstParserState): JsAstApiSurface {
  return { parser, nodesVisited: 0, truncated: false, trpcBases: [], trpcProcedures: [], httpCalls: [], graphqlEndpoints: [],
    nextActions: [], routes: [], chunkEdges: [], graphqlOps: [], readOnlyApqHashes: [] }
}

function lookup(scope: Scope | null, name: string): Binding | undefined {
  for (let s = scope; s; s = s.parent) {
    const b = s.bindings.get(name)
    if (b) return b
  }
  return undefined
}

/** Join an observed base (`/api/v2`, `https://api.x/v2`) with a call path; absolute call URLs win. */
function joinUrl(base: string, path: string): string {
  if (/^(?:https?:)?\/\//i.test(path) || !base) return path
  const left = base.replace(/\/+$/, '')
  return path ? `${left}${path.startsWith('/') ? '' : '/'}${path}` : left || '/'
}

/** Next app-router chunk (`/_next/static/chunks/app/(grp)/admin/[id]/page-ab12.js`) → page route. */
function pageRouteFromSource(sourceName: string): string {
  const m = /\/chunks\/app\/((?:[^?#]*\/)?)page(?:-[A-Za-z0-9]+)?\.m?js(?:[?#]|$)/.exec(sourceName)
  if (!m) return '/'
  const segs = m[1].split('/').filter(s => s && !/^\(.*\)$/.test(s) && !s.startsWith('@'))
  return `/${segs.join('/')}`
}

/** Tolerant GraphQL document reader: operation kind/name, variables, top-level fields + argument names. */
function parseGraphqlOps(text: string): Array<Omit<JsAstGraphqlOp, 'readOnly' | 'sha256'>> | null {
  const toks = text.match(/\.\.\.|"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|#[^\n]*|[_A-Za-z][_0-9A-Za-z]*|-?\d[\d.eE+-]*|[{}()[\]:$!=@|&]/g)
  if (!toks) return null
  const t = toks.filter(x => !x.startsWith('#'))
  const ops: Array<Omit<JsAstGraphqlOp, 'readOnly' | 'sha256'>> = []
  let i = 0
  const skipBalanced = (open: string, close: string): void => {
    let depth = 0
    do {
      if (t[i] === open) depth += 1
      else if (t[i] === close) depth -= 1
      i += 1
    } while (depth > 0 && i < t.length)
  }
  while (i < t.length) {
    const head = t[i]
    if (head === 'fragment') {
      while (i < t.length && t[i] !== '{') i += 1
      if (i >= t.length) return null
      skipBalanced('{', '}')
      continue
    }
    let kind: JsAstGraphqlOp['kind'] = 'query'
    let name = ''
    const variables: string[] = []
    if (head === 'query' || head === 'mutation' || head === 'subscription') {
      kind = head
      i += 1
      if (/^[_A-Za-z]/.test(t[i] ?? '')) name = t[i++]
      if (t[i] === '(') {
        const end = i
        skipBalanced('(', ')')
        for (let k = end; k < i - 1; k += 1) if (t[k] === '$' && t[k + 1]) variables.push(t[k + 1])
      }
      while (t[i] === '@') { i += 2; if (t[i] === '(') skipBalanced('(', ')') }
    }
    if (t[i] !== '{') return null
    i += 1
    const fields: Array<{ name: string; args: string[] }> = []
    while (i < t.length && t[i] !== '}') {
      if (t[i] === '...') {
        i += 1
        if (t[i] === 'on') i += 2
        else if (/^[_A-Za-z]/.test(t[i] ?? '')) i += 1
        while (t[i] === '@') { i += 2; if (t[i] === '(') skipBalanced('(', ')') }
        if (t[i] === '{') skipBalanced('{', '}')
        continue
      }
      if (!/^[_A-Za-z]/.test(t[i] ?? '')) return null
      let fieldName = t[i++]
      if (t[i] === ':') { i += 1; fieldName = t[i++] ?? fieldName }
      const args: string[] = []
      if (t[i] === '(') {
        let depth = 0
        do {
          if (t[i] === '(' || t[i] === '[' || t[i] === '{') depth += 1
          else if (t[i] === ')' || t[i] === ']' || t[i] === '}') depth -= 1
          else if (depth === 1 && t[i + 1] === ':' && t[i - 1] !== '$' && /^[_A-Za-z]/.test(t[i])) args.push(t[i])
          i += 1
        } while (depth > 0 && i < t.length)
      }
      while (t[i] === '@') { i += 2; if (t[i] === '(') skipBalanced('(', ')') }
      if (t[i] === '{') skipBalanced('{', '}')
      fields.push({ name: fieldName, args })
    }
    if (t[i] !== '}') return null
    i += 1
    ops.push({ kind, name, variables, fields })
  }
  return ops.length > 0 ? ops : null
}

/**
 * Strictly O(n) scanner-only pre-pass (no AST, no diagnostics) that early-exits once `content` holds more than
 * {@link MAX_JS_AST_RECOVERY_PAIRS} same-line `Identifier` → `Identifier`/literal adjacencies. That shape never
 * occurs in valid JS/TS (contextual keywords such as `of`/`as`/`async` scan as keyword kinds), but every instance
 * drives `ts.createSourceFile` through per-statement error recovery with a Levenshtein keyword suggestion. Regex
 * literals and template continuations are rescanned the way the parser does, so their text never counts.
 */
function exceedsParseRecoveryBudget(ts: typeof TS, content: string): boolean {
  const K = ts.SyntaxKind
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, content)
  const templateBraceDepths: number[] = []
  let braceDepth = 0
  let prev: TS.SyntaxKind = K.Unknown
  let pairs = 0
  for (let tok = scanner.scan(); tok !== K.EndOfFileToken; tok = scanner.scan()) {
    if (tok === K.SlashToken || tok === K.SlashEqualsToken) {
      const divides = prev === K.Identifier || prev === K.CloseParenToken || prev === K.CloseBracketToken
        || prev === K.CloseBraceToken || prev === K.ThisKeyword || prev === K.SuperKeyword
        || prev === K.PlusPlusToken || prev === K.MinusMinusToken
        || (prev >= K.FirstLiteralToken && prev <= K.LastTemplateToken)
        || (prev > K.LastFutureReservedWord && prev <= K.LastKeyword)
      if (!divides) tok = scanner.reScanSlashToken()
    } else if (tok === K.OpenBraceToken) {
      braceDepth += 1
    } else if (tok === K.CloseBraceToken) {
      if (templateBraceDepths.at(-1) === braceDepth) {
        tok = scanner.reScanTemplateToken(false)
        if (tok === K.TemplateTail) templateBraceDepths.pop()
      } else if (braceDepth > 0) {
        braceDepth -= 1
      }
    }
    if (tok === K.TemplateHead) templateBraceDepths.push(braceDepth)
    if (prev === K.Identifier && !scanner.hasPrecedingLineBreak()
      && (tok === K.Identifier || tok === K.StringLiteral || tok === K.NumericLiteral || tok === K.BigIntLiteral)
      && ++pairs > MAX_JS_AST_RECOVERY_PAIRS) return true
    prev = tok
  }
  return false
}

/** Explore one untrusted JS/TS bundle. Never throws; malformed or oversized input yields an empty surface. */
export function extractJsAstApiSurface(content: string, sourceName = ''): JsAstApiSurface {
  if (content.length > MAX_JS_AST_SOURCE_BYTES || /^\s*<(?:!doctype\s+html|html)/i.test(content.slice(0, 256))) {
    return emptySurface('skipped')
  }
  const ts = loadTypescript()
  if (!ts) return emptySurface('unavailable')
  if (exceedsParseRecoveryBudget(ts, content)) return emptySurface('recovery_budget')
  const isTs = /\.(?:m|c)?tsx?(?:[?#]|$)/i.test(sourceName)
  let sf: TS.SourceFile
  try {
    sf = ts.createSourceFile('bundle.tsx', content, ts.ScriptTarget.Latest, false, isTs ? ts.ScriptKind.TSX : ts.ScriptKind.JS)
  } catch {
    return emptySurface('parse_error')
  }
  const K = ts.SyntaxKind
  const out = emptySurface('typescript')
  const seen = new Set<string>()
  const add = <T>(list: T[], key: string, item: T): void => {
    if (list.length >= MAX_SURFACE_ITEMS || seen.has(key)) return
    seen.add(key)
    list.push(item)
  }
  const lineOf = (n: TS.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const pageRoute = pageRouteFromSource(sourceName)
  const deferred: Deferred[] = []
  const pendingTrpc: Array<{ path: string; method: string; bodyKeys: string[]; line: number }> = []

  const unwrap = (e: TS.Node): TS.Node => {
    let cur = e
    for (let s = 0; s < 32; s += 1) {
      if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur)
        || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur)) cur = cur.expression
      else if (ts.isBinaryExpression(cur) && cur.operatorToken.kind === K.CommaToken) cur = cur.right
      else break
    }
    return cur
  }
  const propName = (n: TS.PropertyName | TS.MemberName): string | null =>
    ts.isIdentifier(n) || ts.isPrivateIdentifier(n) || ts.isStringLiteralLike(n) || ts.isNumericLiteral(n) ? n.text : null
  /** Flatten `(0,n.a).b["c"].d` → root `n`, segments `[a,b,c,d]`. */
  const chainOf = (e: TS.Node): { root: string | null; segments: string[] } => {
    const rev: string[] = []
    let cur = unwrap(e)
    for (let s = 0; s < 64; s += 1) {
      if (ts.isPropertyAccessExpression(cur)) { rev.push(cur.name.text); cur = unwrap(cur.expression); continue }
      if (ts.isElementAccessExpression(cur) && ts.isStringLiteralLike(cur.argumentExpression)) {
        rev.push(cur.argumentExpression.text); cur = unwrap(cur.expression); continue
      }
      break
    }
    return { root: ts.isIdentifier(cur) ? cur.text : null, segments: rev.reverse() }
  }
  const resolveString = (raw: TS.Node | undefined, scope: Scope, depth = 0): string | null => {
    if (!raw || depth > MAX_STRING_RESOLVE_DEPTH) return null
    const e = unwrap(raw)
    if (ts.isStringLiteralLike(e)) return e.text
    if (ts.isIdentifier(e)) {
      const b = lookup(scope, e.text)
      return b?.kind === 'string' ? b.value : null
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.PlusToken) {
      const l = resolveString(e.left, scope, depth + 1)
      const r = resolveString(e.right, scope, depth + 1)
      return l !== null && r !== null ? l + r : null
    }
    if (ts.isTemplateExpression(e)) {
      let acc = e.head.text
      for (const span of e.templateSpans) {
        const v = resolveString(span.expression, scope, depth + 1)
        if (v === null) return null
        acc += v + span.literal.text
      }
      return acc
    }
    return null
  }
  /** URL-ish resolution tolerating an unresolvable origin head: `${getBaseUrl()}/api/trpc` → `/api/trpc`. */
  const resolveUrlish = (raw: TS.Node | undefined, scope: Scope): string | null => {
    const full = resolveString(raw, scope)
    if (full !== null || !raw) return full
    const e = unwrap(raw)
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.PlusToken) {
      const tail = resolveString(e.right, scope)
      return tail?.startsWith('/') ? tail : null
    }
    if (ts.isTemplateExpression(e) && e.head.text === '' && e.templateSpans.length === 1) {
      const tail = e.templateSpans[0].literal.text
      return tail.startsWith('/') ? tail : null
    }
    return null
  }
  const objectProps = (raw: TS.Node | undefined): Map<string, TS.Node> => {
    const m = new Map<string, TS.Node>()
    if (!raw) return m
    let e = unwrap(raw)
    if (ts.isCallExpression(e) && chainOf(e.expression).segments.join('.') === 'stringify' && e.arguments[0]) e = unwrap(e.arguments[0])
    if (!ts.isObjectLiteralExpression(e)) return m
    for (const p of e.properties) {
      if (ts.isPropertyAssignment(p)) { const k = propName(p.name); if (k) m.set(k, p.initializer) }
      else if (ts.isShorthandPropertyAssignment(p)) m.set(p.name.text, p.name)
      else if (ts.isMethodDeclaration(p)) { const k = propName(p.name); if (k) m.set(k, p) }
    }
    return m
  }
  const bodyKeys = (raw: TS.Node | undefined): string[] => [...objectProps(raw).keys()].slice(0, 48) // kovo-cap: physical:JS_AST_WALK_OOM_GUARD
  /** Callee identity through import aliases: `(0,o.httpBatchLink)` / `import {httpBatchLink as h}` → `httpBatchLink`. */
  const calleeName = (callee: TS.Node, scope: Scope): string | null => {
    const { root, segments } = chainOf(callee)
    if (segments.length > 0) return segments[segments.length - 1]
    if (!root) return null
    const b = lookup(scope, root)
    return b?.kind === 'import' ? b.imported : root
  }
  const pushCall = (call: JsAstHttpCall): void => add(out.httpCalls, `c|${call.client}|${call.method}|${call.url}`, call)
  const pushRoute = (path: string, kind: 'router' | 'hash'): void => add(out.routes, `r|${path}`, { path, kind })
  const hashRoute = (v: string | null): string | null => (v && HASH_ROUTE_RE.test(v) ? `/${v}` : null)

  const recordGraphql = (text: string, exact: boolean): void => {
    if (text.length > MAX_GRAPHQL_DOC_BYTES || !GQL_DOC_START_RE.test(text)) return
    const ops = parseGraphqlOps(text)
    if (!ops) return
    const readOnly = ops.every(o => o.kind === 'query')
    const sha256 = readOnly && exact ? createHash('sha256').update(text).digest('hex') : undefined
    if (sha256) add(out.readOnlyApqHashes, `h|${sha256}`, sha256)
    for (const op of ops) add(out.graphqlOps, `g|${op.kind}|${op.name}|${sha256 ?? text.length}`, { ...op, readOnly, ...(sha256 ? { sha256 } : {}) })
  }

  /** `(p, o) => fetch("/api/v1" + p, o)` / `` function f(p){return fetch(`${B}${p}`,{method:"POST"})} ``. */
  const fetchWrapperOf = (fn: TS.SignatureDeclaration & { body?: TS.Node }, scope: Scope): Binding | null => {
    if (!fn.body) return null
    const params = fn.parameters.map(p => (ts.isIdentifier(p.name) ? p.name.text : ''))
    let found: Binding | null = null
    let budget = 2_000 // kovo-cap: physical:JS_AST_WALK_OOM_GUARD — wrapper body scan bound
    const visit = (n: TS.Node): void => {
      if (found || budget-- <= 0) return
      if (ts.isCallExpression(n) && calleeName(n.expression, scope) === 'fetch' && n.arguments[0]) {
        const a0 = unwrap(n.arguments[0])
        let base: string | null = null
        let pathParam = ''
        if (ts.isBinaryExpression(a0) && a0.operatorToken.kind === K.PlusToken && ts.isIdentifier(unwrap(a0.right))) {
          base = resolveString(a0.left, scope)
          pathParam = (unwrap(a0.right) as TS.Identifier).text
        } else if (ts.isTemplateExpression(a0)) {
          const last = a0.templateSpans[a0.templateSpans.length - 1]
          const lastExpr = unwrap(last.expression)
          if (last.literal.text === '' && ts.isIdentifier(lastExpr)) {
            pathParam = lastExpr.text
            let acc: string | null = a0.head.text
            for (const span of a0.templateSpans.slice(0, -1)) {
              const v = resolveString(span.expression, scope)
              acc = v === null || acc === null ? null : acc + v + span.literal.text
            }
            base = acc
          }
        }
        const pathArg = params.indexOf(pathParam)
        if (base !== null && pathArg >= 0) {
          const init = n.arguments[1] ? unwrap(n.arguments[1]) : undefined
          const method = resolveString(objectProps(init).get('method'), scope)?.toUpperCase()
          const initArg = init && ts.isIdentifier(init) ? params.indexOf(init.text) : -1
          found = { kind: 'fetchWrapper', base, pathArg, initArg, ...(method ? { method } : {}) }
        }
        return
      }
      ts.forEachChild(n, visit)
    }
    visit(fn.body)
    return found
  }

  const bindingForInit = (init: TS.Expression, scope: Scope): Binding => {
    const e = unwrap(init)
    const str = resolveString(e, scope)
    if (str !== null) return { kind: 'string', value: str }
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return fetchWrapperOf(e, scope) ?? { kind: 'opaque' }
    if (ts.isCallExpression(e) || ts.isNewExpression(e)) {
      const name = calleeName(e.expression, scope)
      const props = objectProps(e.arguments?.[0])
      if (name === 'create' && props.has('baseURL')) return { kind: 'axios', baseURL: resolveUrlish(props.get('baseURL'), scope) ?? '' }
      if (name && TRPC_FACTORIES.has(name)) return { kind: 'trpcProxy' }
      if (ts.isCallExpression(e) && ts.isIdentifier(unwrap(e.expression))) {
        if (lookup(scope, (unwrap(e.expression) as TS.Identifier).text)?.kind === 'trpcHook') return { kind: 'trpcProxy' }
      }
    }
    return { kind: 'opaque' }
  }

  const onCall = (node: TS.CallExpression, scope: Scope): void => {
    if (node.expression.kind === K.ImportKeyword) {
      const spec = resolveString(node.arguments[0], scope)
      if (spec) add(out.chunkEdges, `i|${spec}`, spec)
      return
    }
    const name = calleeName(node.expression, scope)
    const a0 = node.arguments[0]
    const props = objectProps(a0)
    if (props.has('url') && (name && TRPC_LINKS.has(name) || TRPC_BASE_TAIL_RE.test(resolveUrlish(props.get('url'), scope) ?? ''))) {
      const base = resolveUrlish(props.get('url'), scope)
      if (base && (name && TRPC_LINKS.has(name) || TRPC_BASE_TAIL_RE.test(base))) add(out.trpcBases, `b|${base.replace(/\/+$/, '')}`, base.replace(/\/+$/, ''))
    }
    if (name && APOLLO_LINKS.has(name)) {
      const uri = resolveUrlish(props.get('uri'), scope)
      if (uri) add(out.graphqlEndpoints, `e|${uri}`, uri)
    }
    if (name === 'createServerReference' || name === 'registerServerReference') {
      const idNode = name === 'createServerReference' ? a0 : node.arguments[1]
      const id = resolveString(idNode, scope)
      const fnName = resolveString(node.arguments[name === 'createServerReference' ? 4 : 2], scope) ?? undefined
      if (id && ACTION_ID_RE.test(id)) {
        add(out.nextActions, `a|${id}`, { id, ...(fnName ? { name: fnName } : {}), pageRoute, opKey: `${pageRoute}#next-action:${id}` })
      }
    }
    if ((name === 'gql' || name === 'graphql') && a0) {
      const doc = unwrap(a0)
      if (ts.isStringLiteralLike(doc)) recordGraphql(doc.text, true)
    }
    if (name && NAV_TERMINALS.has(name)) {
      const h = hashRoute(resolveString(a0, scope))
      if (h) pushRoute(h, 'hash')
    }
    const { root, segments } = chainOf(node.expression)
    if (root) deferred.push({ scope, node, root, segments })
  }

  const resolveDeferred = (d: Deferred): void => {
    const { node, root, segments, scope } = d
    const b = lookup(scope, root)
    const args = node.arguments
    const terminal = segments[segments.length - 1] ?? ''
    if (b?.kind === 'axios') {
      if (segments.length === 1 && HTTP_VERBS.has(terminal)) {
        const path = resolveUrlish(args[0], scope)
        const method = terminal.toUpperCase()
        if (path !== null) pushCall({ client: 'axios', url: joinUrl(b.baseURL, path), method, bodyKeys: BODY_VERBS.has(method) ? bodyKeys(args[1]) : [], line: lineOf(node) })
      } else if (segments.length === 0 || (segments.length === 1 && terminal === 'request')) {
        const p = objectProps(args[0])
        const path = resolveUrlish(p.get('url'), scope)
        const method = (resolveString(p.get('method'), scope) ?? 'GET').toUpperCase()
        if (path !== null) pushCall({ client: 'axios', url: joinUrl(b.baseURL, path), method, bodyKeys: bodyKeys(p.get('data') ?? p.get('params')), line: lineOf(node) })
      }
      return
    }
    if (b?.kind === 'fetchWrapper' && segments.length === 0) {
      const path = resolveUrlish(args[b.pathArg], scope)
      if (path === null) return
      const init = b.initArg >= 0 ? objectProps(args[b.initArg]) : new Map<string, TS.Node>()
      const method = (resolveString(init.get('method'), scope) ?? b.method ?? 'GET').toUpperCase()
      pushCall({ client: 'fetch', url: joinUrl(b.base, path), method, bodyKeys: bodyKeys(init.get('body')), line: lineOf(node) })
      return
    }
    if (!TRPC_TERMINALS.has(terminal) || segments.length < 2) return
    let procSegs = segments.slice(0, -1)
    if (b?.kind !== 'trpcProxy') {
      // Untracked roots (cross-chunk imports): accept only unmistakable tRPC hook chains or conventional client names.
      const conventional = /^(?:trpc|api)$/.test(root) || /^(?:trpc|api)$/.test(procSegs[0] ?? '')
      if (b && b.kind !== 'import') return
      if (!conventional && !(TRPC_HOOK_TERMINALS.has(terminal) && procSegs.length >= 2)) return
      if (!/^(?:trpc|api)$/.test(root) && /^(?:trpc|api)$/.test(procSegs[0] ?? '')) procSegs = procSegs.slice(1)
    }
    if (procSegs.length === 0 || procSegs.some(s => !/^[A-Za-z_$][\w$-]*$/.test(s))) return
    const method = TRPC_MUTATION_TERMINALS.has(terminal) ? 'POST' : 'GET'
    pendingTrpc.push({ path: procSegs.join('.'), method, bodyKeys: bodyKeys(args[0]), line: lineOf(node) })
  }

  // ---- Single iterative pass with lexical scopes -------------------------------------------------
  const rootScope: Scope = { parent: null, bindings: new Map() }
  type Frame = { node: TS.Node; scope: Scope; prefix: string }
  const stack: Frame[] = [{ node: sf, scope: rootScope, prefix: '' }]
  let visited = 0
  while (stack.length > 0) {
    const frame = stack.pop()!
    if (visited >= MAX_JS_AST_WALK_NODES) { out.truncated = true; break }
    visited += 1
    const { node } = frame
    let scope = frame.scope
    let prefix = frame.prefix
    try {
      if (ts.isFunctionDeclaration(node) && node.name) {
        scope.bindings.set(node.name.text, fetchWrapperOf(node, scope) ?? { kind: 'opaque' })
      }
      if (ts.isFunctionLike(node) || ts.isBlock(node) || ts.isSourceFile(node) || ts.isCatchClause(node) || ts.isForStatement(node)) {
        scope = { parent: scope, bindings: new Map() }
        if (ts.isFunctionLike(node)) {
          for (const p of node.parameters) if (ts.isIdentifier(p.name)) scope.bindings.set(p.name.text, { kind: 'opaque' })
        }
      }
      if (ts.isImportSpecifier(node)) {
        scope.bindings.set(node.name.text, { kind: 'import', imported: (node.propertyName && propName(node.propertyName)) ?? node.name.text })
      } else if (ts.isVariableDeclaration(node) && node.initializer) {
        if (ts.isIdentifier(node.name)) scope.bindings.set(node.name.text, bindingForInit(node.initializer, scope))
        else if (ts.isObjectBindingPattern(node.name) && ts.isCallExpression(unwrap(node.initializer))
          && calleeName((unwrap(node.initializer) as TS.CallExpression).expression, scope) === 'createTRPCContext') {
          for (const el of node.name.elements) {
            const key = el.propertyName ? propName(el.propertyName) : ts.isIdentifier(el.name) ? el.name.text : null
            if (ts.isIdentifier(el.name)) scope.bindings.set(el.name.text, key === 'useTRPC' || key === 'useTRPCClient' ? { kind: 'trpcHook' } : { kind: 'opaque' })
          }
        }
      } else if (ts.isCallExpression(node)) {
        onCall(node, scope)
      } else if (ts.isNewExpression(node)) {
        const name = calleeName(node.expression, scope)
        const uri = name && APOLLO_LINKS.has(name) ? resolveUrlish(objectProps(node.arguments?.[0]).get('uri'), scope) : null
        if (uri) add(out.graphqlEndpoints, `e|${uri}`, uri)
      } else if (ts.isObjectLiteralExpression(node)) {
        const props = objectProps(node)
        const raw = resolveString(props.get('path') ?? props.get('route'), scope)
        if (raw !== null && !raw.startsWith('#')) {
          const full = raw.startsWith('/') ? raw : raw && prefix ? `${prefix.replace(/\/+$/, '')}/${raw}` : ''
          if (full && full.length <= 200) pushRoute(full, 'router')
          if (props.has('children') && (full || raw === '')) prefix = full || prefix
        }
      } else if (ts.isPropertyAssignment(node) || ts.isJsxAttribute(node)) {
        const key = node.name && propName(node.name as TS.PropertyName)
        const init = ts.isPropertyAssignment(node) ? node.initializer
          : node.initializer && ts.isJsxExpression(node.initializer) ? node.initializer.expression : node.initializer
        const h = key && ROUTE_KEYS.has(key) ? hashRoute(resolveString(init, scope)) : null
        if (h) pushRoute(h, 'hash')
      } else if (ts.isTaggedTemplateExpression(node)) {
        const tag = calleeName(node.tag, scope)
        const tpl = node.template
        const text = ts.isNoSubstitutionTemplateLiteral(tpl) ? tpl.text : tpl.head.text + tpl.templateSpans.map(s => ` ${s.literal.text}`).join('')
        if (tag === 'gql' || tag === 'graphql' || GQL_DOC_START_RE.test(text)) recordGraphql(text, ts.isNoSubstitutionTemplateLiteral(tpl))
        continue // the template child is the same document; do not re-read it as a bare literal
      } else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        recordGraphql(node.text, true)
      } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === K.EqualsToken) {
        const { segments } = chainOf(node.left)
        const h = segments[segments.length - 1] === 'hash' ? hashRoute(resolveString(node.right, scope)) : null
        if (h) pushRoute(h, 'hash')
      }
    } catch {
      // A single malformed construct never aborts the walk.
    }
    const children: TS.Node[] = []
    ts.forEachChild(node, c => { children.push(c) })
    for (let i = children.length - 1; i >= 0; i -= 1) stack.push({ node: children[i], scope, prefix })
  }
  out.nodesVisited = visited

  for (const d of deferred) {
    try { resolveDeferred(d) } catch { /* malformed call site */ }
  }
  for (const p of pendingTrpc) {
    add(out.trpcProcedures, `p|${p.method}|${p.path}`, { path: p.path, method: p.method, bodyKeys: p.bodyKeys })
    for (const base of out.trpcBases) pushCall({ client: 'trpc', url: `${base}/${p.path}`, method: p.method, bodyKeys: p.bodyKeys, line: p.line })
  }
  return out
}
