/**
 * AST-based `jsHarvest` (routes, HTTP calls, DOM sinks, Next actions, GraphQL docs) plus bounded
 * source-map recovery of hidden routes.
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import { extractJsAstApiSurface } from '../js-ast-api-explorer.ts'
import type { JsAstApiSurface } from '../js-ast-api-explorer.ts'
import {
  MAX_JS_HARVEST_REGEX_BYTES,
  buildLineOffsets,
  extractBodyKeysFromExpr,
  extractJsxStringAttr,
  getCallArgs,
  getCalleeParts,
  getObjectProps,
  getPropName,
  isAstNode,
  maskSecretsInText,
  nodeLine,
  parseGraphqlDocText,
  parseJsTsAst,
  resolveStringValue,
  subtreeHasOriginCheck,
  uniq,
  walkAst,
} from './ast-utils.ts'
import type { AstNode, AstParserKind } from './ast-utils.ts'
import { secretScan } from './inspectors.ts'

// ============================================================================
// AST-Based jsHarvest + Source-Map Recovery
// ============================================================================

const ADMIN_PATH_RE =
  /^\/.*(?:admin|internal|debug|ops|backoffice|impersonat|billing|export|graphql|trpc|audit)/i
const PATH_LIKE_RE = /^\/[a-zA-Z0-9_.:/${}?=&%-]{1,200}$/
const API_PATH_PREFIX_RE =
  /^\/(?:api|v[1-9]\d*|graphql|trpc|auth|oauth|sso|admin|internal|debug|upload|webhook|billing|account|user|session|_next\/data|health|metrics)/i
const NEXT_ACTION_HEX_RE = /^[a-f0-9]{40,64}$/i
const FEATURE_FLAG_IDENT_RE = /^(?:FEATURE_|NEXT_PUBLIC_ENABLE_|ENABLE_)[A-Z0-9_]{2,}$/

export interface JsHarvestOptions {
  sourceMapContent?: string
  maxMapBytes?: number
  maxMapSources?: number
  maxSourceBytes?: number
}

interface JsHarvestRoute {
  path: string
  kind: 'router' | 'jsx' | 'nav'
  line?: number
}

interface JsHarvestHttpCall {
  client: 'fetch' | 'axios' | 'trpc' | 'xhr'
  url: string
  method: string
  bodyKeys: string[]
  line?: number
}

interface JsHarvestDomSinkDetail {
  kind: string
  line?: number
  missingOriginCheck?: boolean
  snippet?: string
}

interface JsHarvestNextAction {
  id: string
  source: 'header' | 'reference' | 'literal'
  preview: string
  name?: string
  pageRoute?: string
  opKey?: string
}

/**
 * Fold the TS-AST explorer surface into the legacy harvest shape. tRPC procedures bind to the observed link
 * base; the legacy `/trpc/<proc>` guess survives only when no base was observed anywhere in the bundle.
 */
function mergeJsAstApiSurface(
  surface: JsAstApiSurface,
  legacyTrpcCalls: readonly JsHarvestHttpCall[],
  into: {
    routes: JsHarvestRoute[]
    httpCalls: JsHarvestHttpCall[]
    nextActions: JsHarvestNextAction[]
    astPaths: string[]
  },
): void {
  const callKeys = new Set(into.httpCalls.map(c => `${c.client}|${c.method}|${c.url}`))
  const legacy = surface.trpcBases.length > 0 ? [] : legacyTrpcCalls
  for (const call of [...surface.httpCalls, ...legacy]) {
    const key = `${call.client}|${call.method}|${call.url}`
    if (callKeys.has(key)) continue
    callKeys.add(key)
    into.httpCalls.push({ ...call, url: maskSecretsInText(call.url) })
    if (call.url.startsWith('/')) into.astPaths.push(call.url)
  }
  const routeKeys = new Set(into.routes.map(r => r.path))
  for (const r of surface.routes) {
    if (routeKeys.has(r.path)) continue
    routeKeys.add(r.path)
    into.routes.push({ path: maskSecretsInText(r.path), kind: 'router' })
    if (r.kind === 'router') into.astPaths.push(r.path)
  }
  for (const a of surface.nextActions) {
    const binding = { ...(a.name ? { name: a.name } : {}), pageRoute: a.pageRoute, opKey: a.opKey }
    const existing = into.nextActions.find(n => n.id === a.id)
    if (existing) Object.assign(existing, binding)
    else
      into.nextActions.push({
        id: a.id,
        source: 'reference',
        preview: `createServerReference(${a.id.slice(0, 48)})`,
        ...binding,
      })
  }
}

/** Linear-time `<script id="__NEXT_DATA__">...</script>` body extraction (zero regex backtracking). */
function extractNextDataScriptBody(content: string): string | null {
  let searchFrom = 0
  while (searchFrom < content.length) {
    const markerIdx = content.indexOf('__NEXT_DATA__', searchFrom)
    if (markerIdx < 0) return null
    searchFrom = markerIdx + 13
    const lookbackStart = Math.max(0, markerIdx - 256)
    const before = content.slice(lookbackStart, markerIdx)
    const lowerBefore = before.toLowerCase()
    const scriptRel = lowerBefore.lastIndexOf('<script')
    if (scriptRel < 0) continue
    // Ensure there is no closing '>' between '<script' and '__NEXT_DATA__'.
    if (before.indexOf('>', scriptRel) >= 0) continue
    const attrStart = lookbackStart + scriptRel
    const openEnd = content.indexOf('>', markerIdx)
    if (openEnd < 0 || openEnd - attrStart > 512) continue
    const openTag = content.slice(attrStart, openEnd + 1)
    if (!/\bid[ \t]{0,8}=[ \t]{0,8}["']__NEXT_DATA__["']/i.test(openTag)) continue
    const bodyStart = openEnd + 1
    const bodyLimit = Math.min(content.length, bodyStart + MAX_JS_HARVEST_REGEX_BYTES)
    const bodyWindow = content.slice(bodyStart, bodyLimit)
    const closeRel = bodyWindow.toLowerCase().indexOf('</script>')
    if (closeRel < 0) return null
    return bodyWindow.slice(0, closeRel)
  }
  return null
}

export function jsHarvest(
  content: string,
  sourceName = '',
  options?: JsHarvestOptions,
): Record<string, unknown> {
  const routes: JsHarvestRoute[] = []
  const httpCalls: JsHarvestHttpCall[] = []
  const graphqlDocs: Array<{
    kind: 'query' | 'mutation' | 'subscription' | 'fragment'
    name: string
    fields: string[]
    preview: string
  }> = []
  const nextActions: JsHarvestNextAction[] = []
  const featureFlags: string[] = []
  const domSinkDetails: JsHarvestDomSinkDetail[] = []
  const astPaths: string[] = []
  const astDomSinks: string[] = []
  const legacyTrpcCalls: JsHarvestHttpCall[] = []

  const parsedAst = parseJsTsAst(content)
  let parserUsed: AstParserKind = parsedAst.kind

  if (parsedAst.ast) {
    try {
      const ast = parsedAst.ast
      const lineOffsets = buildLineOffsets(content)
      // Pass 0: collect simple top-level/local string variable assignments for `fetch(e, ...)` resolution
      const stringConsts = new Map<string, string>()
      walkAst(ast, node => {
        if (node.type === 'VariableDeclarator') {
          const name = getPropName(node.id)
          if (name && node.init) {
            const val = resolveStringValue(node.init, stringConsts)
            if (val !== null && val.length <= 240) stringConsts.set(name, val)
          }
        }
      })

      // Pass 1: single AST walk for routes, HTTP/RPC calls, GraphQL, Next-Action, feature flags, DOM sinks
      walkAst(ast, node => {
        let cachedLine: number | undefined
        let lineResolved = false
        const getLine = (): number | undefined => {
          if (!lineResolved) {
            cachedLine = nodeLine(node, content, lineOffsets)
            lineResolved = true
          }
          return cachedLine
        }

        // 1. Router config objects: { path: '...' }
        if (node.type === 'KeyValueProperty' || node.type === 'Property') {
          const key = getPropName(node.key)
          if (key === 'path' || key === 'route' || key === 'endpoint') {
            const val = resolveStringValue(node.value, stringConsts)
            if (val && val.startsWith('/') && val.length <= 200) {
              routes.push({ path: maskSecretsInText(val), kind: 'router', line: getLine() })
              astPaths.push(val)
            }
          }
          if (key && key.toLowerCase() === 'next-action') {
            const val = resolveStringValue(node.value, stringConsts)
            if (val && val.length >= 8) {
              nextActions.push({
                id: maskSecretsInText(val.slice(0, 80)),
                source: 'header',
                preview: `Next-Action: ${val.slice(0, 48)}`,
              })
            }
          }
          if (key && FEATURE_FLAG_IDENT_RE.test(key)) {
            featureFlags.push(key)
          }
        }

        // 2. JSX Route/Link & dangerouslySetInnerHTML
        if (node.type === 'JSXAttribute') {
          const attrName = getPropName(node.name)
          if (attrName === 'dangerouslySetInnerHTML') {
            astDomSinks.push('dangerouslySetInnerHTML')
            domSinkDetails.push({ kind: 'dangerouslySetInnerHTML', line: getLine() })
          } else if (attrName === 'path' || attrName === 'to' || attrName === 'href') {
            const val = extractJsxStringAttr(node.value)
            if (val && val.startsWith('/') && val.length <= 200) {
              routes.push({ path: maskSecretsInText(val), kind: 'jsx', line: getLine() })
              astPaths.push(val)
            }
          }
        }

        // 3. Call expressions: fetch, axios, router nav, trpc, addEventListener('message'), feature flags, createServerReference
        if (node.type === 'CallExpression') {
          const parts = getCalleeParts(node.callee)
          const joined = parts.join('.')
          const last = parts[parts.length - 1] ?? ''
          const args = getCallArgs(node)

          // Navigation calls: router.push, history.push, navigate, redirect
          if (
            ['push', 'replace', 'navigate', 'redirect'].includes(last) &&
            (parts.length === 1 ||
              /^(?:router|history|navigation|Router|NextResponse)$/i.test(parts[0] ?? ''))
          ) {
            const dest = resolveStringValue(args[0], stringConsts)
            if (dest && dest.startsWith('/')) {
              routes.push({ path: maskSecretsInText(dest), kind: 'nav', line: getLine() })
              astPaths.push(dest)
            }
          }

          // fetch(url, init)
          if (last === 'fetch' && parts.length <= 2 && args.length >= 1) {
            const url = resolveStringValue(args[0], stringConsts)
            let method = 'GET'
            let bodyKeys: string[] = []
            if (args[1]) {
              for (const p of getObjectProps(args[1])) {
                if (p.key === 'method') {
                  const m = resolveStringValue(p.value, stringConsts)
                  if (m) method = m.toUpperCase()
                } else if (p.key === 'body') {
                  bodyKeys = extractBodyKeysFromExpr(p.value)
                }
              }
            }
            if (url) {
              httpCalls.push({
                client: 'fetch',
                url: maskSecretsInText(url),
                method,
                bodyKeys,
                line: getLine(),
              })
              if (url.startsWith('/')) astPaths.push(url)
            }
          }

          // axios.get/post/... or axios({ url, method, data })
          if (parts[0] === 'axios') {
            if (
              parts.length === 2 &&
              ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'].includes(last)
            ) {
              const url = resolveStringValue(args[0], stringConsts)
              const method = last.toUpperCase()
              const bodyKeys = ['POST', 'PUT', 'PATCH'].includes(method)
                ? extractBodyKeysFromExpr(args[1])
                : []
              if (url) {
                httpCalls.push({
                  client: 'axios',
                  url: maskSecretsInText(url),
                  method,
                  bodyKeys,
                  line: getLine(),
                })
                if (url.startsWith('/')) astPaths.push(url)
              }
            } else if (parts.length === 1 && args[0]) {
              let url = ''
              let method = 'GET'
              let bodyKeys: string[] = []
              for (const p of getObjectProps(args[0])) {
                if (p.key === 'url') url = resolveStringValue(p.value, stringConsts) ?? ''
                if (p.key === 'method')
                  method = (resolveStringValue(p.value, stringConsts) ?? 'GET').toUpperCase()
                if (p.key === 'data' || p.key === 'params')
                  bodyKeys = extractBodyKeysFromExpr(p.value)
              }
              if (url) {
                httpCalls.push({
                  client: 'axios',
                  url: maskSecretsInText(url),
                  method,
                  bodyKeys,
                  line: getLine(),
                })
                if (url.startsWith('/')) astPaths.push(url)
              }
            }
          }

          // trpc.<router>.<proc>.query|mutate|useQuery|useMutation(input)
          if (
            (parts[0] === 'trpc' || parts.includes('trpc')) &&
            parts.length >= 3 &&
            ['query', 'mutate', 'useQuery', 'useMutation'].includes(last)
          ) {
            const procPath = parts.slice(parts.indexOf('trpc') + 1, -1).join('.')
            if (procPath) {
              // Legacy name-keyed fallback; superseded whenever the TS explorer observes a real link base.
              const url = `/trpc/${procPath}`
              const method = last.toLowerCase().includes('mutat') ? 'POST' : 'GET'
              legacyTrpcCalls.push({
                client: 'trpc',
                url,
                method,
                bodyKeys: extractBodyKeysFromExpr(args[0]),
                line: getLine(),
              })
            }
          }

          // Feature flag calls
          if (
            [
              'useFeatureFlag',
              'isFeatureEnabled',
              'getFeatureFlag',
              'variation',
              'hasFlag',
            ].includes(last)
          ) {
            const flagName = resolveStringValue(args[0], stringConsts)
            if (flagName && flagName.length <= 100) featureFlags.push(flagName)
          }

          // Next.js createServerReference(actionId, ...)
          if (last === 'createServerReference') {
            const actionId = resolveStringValue(args[0], stringConsts)
            if (actionId) {
              nextActions.push({
                id: maskSecretsInText(actionId),
                source: 'reference',
                preview: `createServerReference(${actionId.slice(0, 48)})`,
              })
            }
          }

          // DOM sinks: addEventListener('message', fn), postMessage, eval, document.write, window.open
          if (
            last === 'addEventListener' &&
            resolveStringValue(args[0], stringConsts) === 'message'
          ) {
            astDomSinks.push('message-listener')
            const missingOrigin = args[1] ? !subtreeHasOriginCheck(args[1]) : false
            if (missingOrigin) astDomSinks.push('message-listener-missing-origin')
            domSinkDetails.push({
              kind: 'message-listener',
              line: getLine(),
              missingOriginCheck: missingOrigin,
            })
          }
          if (last === 'postMessage') {
            astDomSinks.push('postMessage')
            domSinkDetails.push({ kind: 'postMessage', line: getLine() })
          }
          if (
            joined === 'eval' ||
            joined === 'document.write' ||
            joined === 'document.writeln' ||
            joined === 'window.open'
          ) {
            astDomSinks.push(joined)
            domSinkDetails.push({ kind: joined, line: getLine() })
          }
        }

        // 4. Tagged templates: gql`...` / graphql`...`
        if (node.type === 'TaggedTemplateExpression') {
          const tagParts = getCalleeParts(node.tag)
          const tagName = tagParts[tagParts.length - 1] ?? ''
          if (
            /^(?:gql|graphql)$/i.test(tagName) &&
            isAstNode(node.quasi) &&
            Array.isArray(node.quasi.quasis)
          ) {
            const text = (node.quasi.quasis as AstNode[])
              .map(q =>
                typeof q.raw === 'string'
                  ? q.raw
                  : isAstNode(q.value) && typeof q.value.raw === 'string'
                    ? q.value.raw
                    : '',
              )
              .join(' ')
            const doc = parseGraphqlDocText(text)
            if (doc) graphqlDocs.push(doc)
          }
        }

        // 5. Assignments: *.innerHTML = ..., *.outerHTML = ..., *.onmessage = fn, document.domain = ...
        if (node.type === 'AssignmentExpression' && isAstNode(node.left)) {
          const leftParts = getCalleeParts(node.left)
          const prop = leftParts[leftParts.length - 1] ?? ''
          if (prop === 'innerHTML' || prop === 'outerHTML') {
            astDomSinks.push(prop)
            domSinkDetails.push({ kind: prop, line: getLine() })
          } else if (prop === 'onmessage') {
            astDomSinks.push('message-listener')
            const missingOrigin = node.right ? !subtreeHasOriginCheck(node.right) : false
            if (missingOrigin) astDomSinks.push('message-listener-missing-origin')
            domSinkDetails.push({
              kind: 'message-listener',
              line: getLine(),
              missingOriginCheck: missingOrigin,
            })
          } else if (leftParts.join('.') === 'document.domain') {
            astDomSinks.push('document.domain')
            domSinkDetails.push({ kind: 'document.domain', line: getLine() })
          }
        }

        // 6. String/Template literals & feature flag identifiers
        if (node.type === 'StringLiteral' || node.type === 'Literal') {
          const val = typeof node.value === 'string' ? node.value : null
          if (val) {
            if (API_PATH_PREFIX_RE.test(val) && PATH_LIKE_RE.test(val)) {
              astPaths.push(val)
            }
            if (
              val.length <= 8192 &&
              /\b(?:query|mutation|subscription|fragment)[ \t]+[A-Za-z0-9_]{1,64}[ \t]{0,16}[({]/.test(
                val,
              )
            ) {
              const doc = parseGraphqlDocText(val)
              if (doc) graphqlDocs.push(doc)
            }
            if (NEXT_ACTION_HEX_RE.test(val) && content.includes('Next-Action')) {
              nextActions.push({ id: val, source: 'literal', preview: val.slice(0, 48) })
            }
          }
        }

        if (node.type === 'Identifier') {
          const name = getPropName(node)
          if (name && FEATURE_FLAG_IDENT_RE.test(name)) featureFlags.push(name)
        }
      })
    } catch {
      parserUsed = 'regex'
    }
  }

  const apiSurface = extractJsAstApiSurface(content, sourceName)
  mergeJsAstApiSurface(apiSurface, legacyTrpcCalls, { routes, httpCalls, nextActions, astPaths })

  // Enforce 512 KB per-blob cap before regex scanning (`R2-H-23`).
  const regexContent =
    content.length > MAX_JS_HARVEST_REGEX_BYTES
      ? content.slice(0, MAX_JS_HARVEST_REGEX_BYTES)
      : content

  // Hardened linear regex supplement (ensures resilience on malformed JS / HTML / inline scripts)
  const regexApiPaths = [
    ...[
      ...regexContent.matchAll(
        /["'`](\/(?:api|v[1-9]\d*|graphql|trpc|auth|oauth|sso|admin|internal|debug|upload|webhook|billing|account|user|session|_next\/data)[a-zA-Z0-9_./:${}-]{0,140})["'`]/g,
      ),
    ].map(m => m[1]),
    ...[
      ...regexContent.matchAll(
        /(?:fetch|axios\.(?:get|post|put|patch|delete)|url[ \t]{0,8}:[ \t]{0,8})\([ \t]{0,8}["'`](\/[a-zA-Z0-9_./:${}?=&-]{1,160})["'`]/g,
      ),
    ].map(m => m[1]),
  ]
  const apiPaths = uniq([...astPaths, ...regexApiPaths], 200).map(maskSecretsInText)
  const adminPaths = uniq(
    [...apiPaths, ...routes.map(r => r.path)].filter(p => ADMIN_PATH_RE.test(p)),
    80,
  )

  const scriptChunks = uniq(
    [
      ...[
        ...regexContent.matchAll(
          /["'`](\/_next\/static\/[a-zA-Z0-9_./-]{1,200}\.(?:js|mjs|json))["'`]/g,
        ),
      ].map(m => maskSecretsInText(m[1])),
      ...[
        ...regexContent.matchAll(
          /src=["'](\/[^"'\r\n]{1,200}\.(?:js|mjs)(?:\?[^"'\r\n]{0,120})?)["']/gi,
        ),
      ].map(m => maskSecretsInText(m[1])),
    ],
    120,
  )

  const sourceMaps = uniq(
    [
      ...[
        ...regexContent.matchAll(/\/\/[#@][ \t]{0,16}sourceMappingURL=([^\s'"\r\n]{1,256})/g),
      ].map(m => m[1]),
    ],
    40,
  )

  const externalUrls = uniq(
    [
      ...[
        ...regexContent.matchAll(
          /(?:https?|wss?):\/\/[a-zA-Z0-9.-]{1,253}(?::\d{1,5})?(?:\/[a-zA-Z0-9_./?=&%+-]{0,120})?/g,
        ),
      ].map(m => maskSecretsInText(m[0])),
    ].filter(u => !/w3\.org|schema\.org|googleapis\.com\/css|fonts\.gstatic|mozilla\.org/.test(u)),
    120,
  )

  const regexDomSinks = [
    ...(regexContent.includes('postMessage') ? ['postMessage'] : []),
    ...(regexContent.includes("addEventListener('message'") ||
    regexContent.includes('addEventListener("message"')
      ? ['message-listener']
      : []),
    ...(regexContent.includes('dangerouslySetInnerHTML') ? ['dangerouslySetInnerHTML'] : []),
    ...(/\binnerHTML\b/.test(regexContent) ? ['innerHTML'] : []),
    ...(/\beval[ \t]{0,8}\(/.test(regexContent) ? ['eval'] : []),
    ...(/\bdocument\.domain\b/.test(regexContent) ? ['document.domain'] : []),
    ...(/window\.open[ \t]{0,8}\(/.test(regexContent) ? ['window.open'] : []),
  ]
  const domSinks = uniq([...astDomSinks, ...regexDomSinks], 30)

  if (nextActions.length === 0) {
    for (const m of regexContent.matchAll(
      /["']Next-Action["'][ \t]{0,16}:[ \t]{0,16}["']([a-f0-9]{16,64})["']/gi,
    )) {
      if (nextActions.length >= 40) break
      nextActions.push({ id: m[1], source: 'header', preview: `Next-Action: ${m[1].slice(0, 48)}` })
    }
  }
  if (graphqlDocs.length === 0) {
    for (const m of regexContent.matchAll(
      /\b(?:query|mutation|subscription|fragment)[ \t]+([A-Za-z0-9_]{2,64})\b[^`"'{}]{0,120}\{[^}]{1,300}\}/g,
    )) {
      if (graphqlDocs.length >= 40) break
      const doc = parseGraphqlDocText(m[0])
      if (doc) graphqlDocs.push(doc)
    }
  }

  const nextDataBody = extractNextDataScriptBody(regexContent)
  let nextMeta: Record<string, unknown> | undefined
  if (nextDataBody !== null) {
    try {
      const parsed = JSON.parse(nextDataBody) as Record<string, unknown>
      nextMeta = {
        page: parsed.page,
        buildId: parsed.buildId,
        runtimeConfigKeys:
          parsed.runtimeConfig && typeof parsed.runtimeConfig === 'object'
            ? Object.keys(parsed.runtimeConfig)
            : [],
        propKeys: parsed.props && typeof parsed.props === 'object' ? Object.keys(parsed.props) : [],
      }
    } catch {
      nextMeta = { parseError: true }
    }
  }

  const secretFindings = secretScan(regexContent, sourceName)
  const baseResult: Record<string, unknown> = {
    sourceName,
    bytes: content.length,
    parserUsed,
    apiPaths,
    adminPaths,
    routes: routes.slice(0, 120),
    httpCalls: httpCalls.slice(0, 120),
    graphqlDocs: graphqlDocs.slice(0, 40),
    nextActions: nextActions.slice(0, 40),
    featureFlags: uniq(featureFlags, 60),
    scriptChunks,
    sourceMaps,
    externalUrls,
    domSinks,
    domSinkDetails: domSinkDetails.slice(0, 40),
    ...(nextMeta ? { nextMeta } : {}),
    secretMatches: secretFindings.matches,
    apiSurface: {
      parser: apiSurface.parser,
      truncated: apiSurface.truncated,
      trpcBases: apiSurface.trpcBases,
      trpcProcedures: apiSurface.trpcProcedures,
      graphqlEndpoints: apiSurface.graphqlEndpoints,
      graphqlOps: apiSurface.graphqlOps,
      readOnlyApqHashes: apiSurface.readOnlyApqHashes,
      chunkEdges: apiSurface.chunkEdges,
    },
  }

  if (options?.sourceMapContent) {
    const mapSummary = analyzeSourceMapContent(options.sourceMapContent, sourceName, options)
    mergeHarvestResults(baseResult, mapSummary.aggregated)
    baseResult.sourceMapAnalysis = mapSummary.meta
  }

  return baseResult
}

const DEFAULT_MAX_MAP_BYTES = 4 * 1024 * 1024
const DEFAULT_MAX_MAP_SOURCES = 60
const DEFAULT_MAX_SOURCE_BYTES = 512 * 1024

function analyzeSourceMapContent(
  rawMap: string,
  sourceName: string,
  options?: JsHarvestOptions,
): {
  meta: Record<string, unknown>
  aggregated: {
    apiPaths: string[]
    adminPaths: string[]
    routes: JsHarvestRoute[]
    httpCalls: JsHarvestHttpCall[]
    graphqlDocs: Array<{ kind: string; name: string; fields: string[]; preview: string }>
    nextActions: Array<{ id: string; source: string; preview: string }>
    featureFlags: string[]
    domSinks: string[]
    domSinkDetails: JsHarvestDomSinkDetail[]
    secretMatches: Array<{ kind: string; preview: string; index: number }>
  }
} {
  const maxMapBytes = options?.maxMapBytes ?? DEFAULT_MAX_MAP_BYTES
  const maxMapSources = options?.maxMapSources ?? DEFAULT_MAX_MAP_SOURCES
  const maxSourceBytes = options?.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES

  const aggregated = {
    apiPaths: [] as string[],
    adminPaths: [] as string[],
    routes: [] as JsHarvestRoute[],
    httpCalls: [] as JsHarvestHttpCall[],
    graphqlDocs: [] as Array<{ kind: string; name: string; fields: string[]; preview: string }>,
    nextActions: [] as Array<{ id: string; source: string; preview: string }>,
    featureFlags: [] as string[],
    domSinks: [] as string[],
    domSinkDetails: [] as JsHarvestDomSinkDetail[],
    secretMatches: [] as Array<{ kind: string; preview: string; index: number }>,
  }

  if (Buffer.byteLength(rawMap, 'utf8') > maxMapBytes) {
    return {
      meta: {
        parsed: false,
        truncated: true,
        reason: `Source map exceeded ${maxMapBytes} byte cap`,
        sourcesTotal: 0,
        sourcesAnalyzed: 0,
        recoveredFiles: [],
      },
      aggregated,
    }
  }

  try {
    const mapObj = JSON.parse(rawMap) as {
      version?: number
      sources?: unknown[]
      sourcesContent?: unknown[]
    }
    const sources = Array.isArray(mapObj.sources) ? mapObj.sources.map(s => String(s ?? '')) : []
    const contents = Array.isArray(mapObj.sourcesContent) ? mapObj.sourcesContent : []
    const recoveredFiles: string[] = []
    let analyzed = 0
    let truncated = sources.length > maxMapSources

    for (let i = 0; i < Math.min(sources.length, maxMapSources); i += 1) {
      const srcPath = sources[i] || `source-${i}.js`
      const rawEntry = contents[i]
      if (typeof rawEntry !== 'string' || !rawEntry) continue
      const srcCode: string = rawEntry
      if (srcPath.includes('node_modules/')) continue
      recoveredFiles.push(srcPath)
      const bounded = srcCode.length > maxSourceBytes ? srcCode.slice(0, maxSourceBytes) : srcCode
      if (srcCode.length > maxSourceBytes) truncated = true
      analyzed += 1
      const sub = jsHarvest(bounded, `${sourceName}#${srcPath}`)
      aggregated.apiPaths.push(...((sub.apiPaths as string[]) ?? []))
      aggregated.adminPaths.push(...((sub.adminPaths as string[]) ?? []))
      aggregated.routes.push(...((sub.routes as JsHarvestRoute[]) ?? []))
      aggregated.httpCalls.push(...((sub.httpCalls as JsHarvestHttpCall[]) ?? []))
      aggregated.graphqlDocs.push(
        ...((sub.graphqlDocs as Array<{
          kind: string
          name: string
          fields: string[]
          preview: string
        }>) ?? []),
      )
      aggregated.nextActions.push(
        ...((sub.nextActions as Array<{ id: string; source: string; preview: string }>) ?? []),
      )
      aggregated.featureFlags.push(...((sub.featureFlags as string[]) ?? []))
      aggregated.domSinks.push(...((sub.domSinks as string[]) ?? []))
      aggregated.domSinkDetails.push(...((sub.domSinkDetails as JsHarvestDomSinkDetail[]) ?? []))
      aggregated.secretMatches.push(
        ...((sub.secretMatches as Array<{ kind: string; preview: string; index: number }>) ?? []),
      )
    }

    return {
      meta: {
        parsed: true,
        version: mapObj.version ?? 3,
        sourcesTotal: sources.length,
        sourcesAnalyzed: analyzed,
        truncated,
        recoveredFiles: recoveredFiles.slice(0, maxMapSources),
      },
      aggregated,
    }
  } catch {
    return {
      meta: {
        parsed: false,
        truncated: false,
        reason: 'Invalid JSON source map',
        sourcesTotal: 0,
        sourcesAnalyzed: 0,
        recoveredFiles: [],
      },
      aggregated,
    }
  }
}

function mergeHarvestResults(
  target: Record<string, unknown>,
  extra: ReturnType<typeof analyzeSourceMapContent>['aggregated'],
): void {
  target.apiPaths = uniq([...((target.apiPaths as string[]) ?? []), ...extra.apiPaths], 250)
  target.adminPaths = uniq([...((target.adminPaths as string[]) ?? []), ...extra.adminPaths], 100)
  target.routes = [...((target.routes as unknown[]) ?? []), ...extra.routes].slice(0, 150)
  target.httpCalls = [...((target.httpCalls as unknown[]) ?? []), ...extra.httpCalls].slice(0, 150)
  target.graphqlDocs = [...((target.graphqlDocs as unknown[]) ?? []), ...extra.graphqlDocs].slice(
    0,
    50,
  )
  target.nextActions = [...((target.nextActions as unknown[]) ?? []), ...extra.nextActions].slice(
    0,
    50,
  )
  target.featureFlags = uniq(
    [...((target.featureFlags as string[]) ?? []), ...extra.featureFlags],
    80,
  )
  target.domSinks = uniq([...((target.domSinks as string[]) ?? []), ...extra.domSinks], 40)
  target.domSinkDetails = [
    ...((target.domSinkDetails as unknown[]) ?? []),
    ...extra.domSinkDetails,
  ].slice(0, 50)
  target.secretMatches = [
    ...((target.secretMatches as unknown[]) ?? []),
    ...extra.secretMatches,
  ].slice(0, 60)
}
