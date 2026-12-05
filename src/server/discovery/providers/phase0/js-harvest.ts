import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import type { ParamLocation } from '../../../../domain.ts'

export const CSRF_PARAM_RE =
  /^(?:_csrf|csrf[_-]?token|xsrf[_-]?token|csrfmiddlewaretoken|__requestverificationtoken|authenticity_token|_token)$/i

export const OBJECT_ID_PARAM_RE = /^(?:id|uuid|[a-z0-9_]*_?id)$/i

export const PHASE0_SEED_PATHS: readonly string[] = [
  '/',
  '/robots.txt',
  '/sitemap.xml',
  '/.well-known/openid-configuration',
  '/.well-known/jwks.json',
  '/.well-known/security.txt',
  '/openapi.json',
  '/graphql',
  '/swagger.json',
  // Common servable route-map/config artifacts (SPA route tables, endpoint manifests).
  '/config.json',
  '/routes.json',
  '/manifest.json',
  '/api/routes',
  // Framework API-description conventions.
  '/api-docs',
  '/v3/api-docs',
  '/api/openapi.json',
  '/api/swagger.json',
  '/api/graphql',
  '/trpc',
]

const UNEXPANDED_JS_TEMPLATE_RE = /(?:(?:\$|%24)(?:\{|%7b)|`|%60)/i

/** Return true when a candidate route contains unexpanded JS template literal artifacts (`${...}`, `$%7B...%7D`, `%24%7B...%7D`, backticks). */
export const hasUnexpandedJsTemplateArtifact = (rawPath: string): boolean =>
  UNEXPANDED_JS_TEMPLATE_RE.test(rawPath)

/**
 * Discovery-facing route normalizer: preserves named parameter identifiers (`:orgId`, `:invoiceId`)
 * and literal segment casing (`/trpc/user.getById`, `/api/getInvoice`), normalizing only framework
 * token forms (`[id]`, `{id}`, `<int:id>`) to `:id`. Aggressive folding stays in `dedupe.ts`.
 */
export function normalizeDiscoveryTemplate(rawPath: string): string {
  return normalizeRouteTemplate(rawPath, { preserveColonParams: true, collapseConcreteIds: false })
}

export function extractDynamicPathParams(
  pathTemplate: string,
): Array<{ name: string; location: ParamLocation; isObjectId: boolean }> {
  const out: Array<{ name: string; location: ParamLocation; isObjectId: boolean }> = []
  const seen = new Set<string>()
  for (const m of pathTemplate.matchAll(/(?::|\{)([a-zA-Z_][a-zA-Z0-9_-]{0,63})\}?/g)) {
    const name = m[1]
    if (!name || seen.has(name)) continue
    seen.add(name)
    out.push({ name, location: 'path', isObjectId: OBJECT_ID_PARAM_RE.test(name) })
  }
  return out
}

/** Return the balanced `( ... )` slice starting at openParenIndex (quote-aware, bounded). */
export function sliceBalancedCall(code: string, openParenIndex: number, max = 1400): string {
  let depth = 0
  let quote: string | null = null
  let escaped = false
  for (let i = openParenIndex; i < code.length && i - openParenIndex < max; i += 1) {
    const ch = code[i]
    if (quote) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      continue
    }
    if (ch === '(') depth += 1
    else if (ch === ')') {
      depth -= 1
      if (depth === 0) return code.slice(openParenIndex, i + 1)
    }
  }
  return code.slice(openParenIndex, openParenIndex + max)
}

export interface JsRequestParam {
  name: string
  location: 'query' | 'json' | 'form' | 'xml'
}

export interface JsRequestSpec {
  method: string
  path: string
  params: JsRequestParam[]
}

/**
 * Bounded regex scan of client bundles for request literals: fetch()/axios()/XHR URLs, HTTP methods,
 * JSON/urlencoded body keys, and XML element names adjacent to a concatenation. Deterministic and
 * dependency-free (works when the AST parser is unavailable).
 */
export const MAX_PHASE0_JS_SCAN_BYTES = 512 * 1024

const PROTO_POLLUTION_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype'])

/** Reject prototype-accessor segments in dotted/bracketed parameter paths (`R2-C-2`). */
export function hasPrototypePollutionSegment(name: string): boolean {
  if (!name) return false
  for (const rawSeg of name.split(/[.[\]]+/)) {
    const seg = rawSeg.trim()
    if (seg && PROTO_POLLUTION_SEGMENTS.has(seg)) return true
  }
  return false
}

const PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.[-]{0,63}$/

export function isSafeParamName(name: string): boolean {
  return PARAM_NAME_RE.test(name) && !hasPrototypePollutionSegment(name)
}

/** Record every query-string parameter of a discovered URL onto its endpoint. */
// ---------------------------------------------------------------------------------------------
// v5 M2 discovery helpers: config bindings, JSON navigation, XHR shapes, JS manifests, YAML.
// ---------------------------------------------------------------------------------------------

export interface RouteMapParamBinding {
  routeKey: string
  name: string
  location: 'json' | 'form' | 'query'
}

/**
 * Same-origin ES module specifiers referenced by a bundle (static import/export-from and dynamic
 * import). SPA bootstrap bundles usually keep their API client in an imported chunk, so following
 * these is required before request-literal scanning can see config fetches.
 */
export function extractJsModuleImports(rawCode: string): string[] {
  const code =
    rawCode.length > MAX_PHASE0_JS_SCAN_BYTES ? rawCode.slice(0, MAX_PHASE0_JS_SCAN_BYTES) : rawCode
  const out: string[] = []
  const seen = new Set<string>()
  const push = (specifier: string | undefined) => {
    if (!specifier || out.length >= 24) return
    const clean = specifier.trim()
    if (!clean || /[\r\n\0\\]/.test(clean)) return
    if (!clean.startsWith('/') && !clean.startsWith('./') && !clean.startsWith('../')) return
    if (seen.has(clean)) return
    seen.add(clean)
    out.push(clean)
  }
  for (const match of code.matchAll(
    /\bimport[ \t\r\n]{1,16}(?:[^'";]{0,200}?[ \t\r\n]{1,16}from[ \t\r\n]{1,16})?(['"])([^'"\r\n]{1,200})\1/g,
  ))
    push(match[2])
  for (const match of code.matchAll(
    /\bexport[ \t\r\n]{1,16}[^'";]{0,200}?[ \t\r\n]{1,16}from[ \t\r\n]{1,16}(['"])([^'"\r\n]{1,200})\1/g,
  ))
    push(match[2])
  for (const match of code.matchAll(
    /\bimport[ \t]{0,16}\([ \t]{0,16}(['"`])([^'"`\r\n]{1,200})\1[ \t]{0,16}\)/g,
  ))
    push(match[2])
  return out
}

/**
 * Same-origin build-asset references (JS chunks, source maps, manifest JSON) found in HTML,
 * bundles or webpack chunk maps. Used to drain the JS queue breadth-first beyond entry scripts.
 */
export function extractAssetReferences(rawCode: string, max = 32): string[] {
  const code =
    rawCode.length > MAX_PHASE0_JS_SCAN_BYTES ? rawCode.slice(0, MAX_PHASE0_JS_SCAN_BYTES) : rawCode
  const out: string[] = []
  const seen = new Set<string>()
  const push = (raw: string) => {
    if (out.length >= max) return
    const clean = raw.trim()
    if (!clean || clean.length > 200 || /[\r\n\0\\]/.test(clean)) return
    if (!/\.(?:m?js|json)(?:$|[?#])/i.test(clean)) return
    if (!clean.startsWith('/') && !clean.startsWith('./') && !clean.startsWith('../')) return
    if (seen.has(clean)) return
    seen.add(clean)
    out.push(clean)
  }
  for (const match of code.matchAll(
    /["'`]((?:\/|\.{1,2}\/)[^"'`\s]{1,180}?\.(?:m?js|json))(?:\?[^"'`\s]{0,120})?["'`]/g,
  ))
    push(match[1])
  for (const match of code.matchAll(
    /\b(?:chunk|asset|file|src|url)[ \t]{0,16}[:=][ \t]{0,16}["'`]([^"'`\s]{1,180})["'`]/g,
  ))
    push(match[1])
  return out
}

export interface TrpcProcedure {
  router: string
  procedure: string
}

/** Bounded scan for client router tables / navigation literals in JS bundles. */
export function harvestJsRouteTable(code: string): string[] {
  const out = new Set<string>()
  const push = (p: string): void => {
    if (
      p.startsWith('/') &&
      !p.startsWith('//') &&
      p.length <= 160 &&
      !/[\r\n\0\\]/.test(p) &&
      out.size < 80
    )
      out.add(p.split('?')[0] || '/')
  }
  for (const m of code.matchAll(/["'`](\/[A-Za-z0-9_\-./:{}[\]]{1,140})["'`]\s*:\s*\{/g)) push(m[1])
  for (const m of code.matchAll(
    /\b(?:path|route|to|href)\s*:\s*["'`](\/[A-Za-z0-9_\-./:{}[\]]{1,140})["'`]/g,
  ))
    push(m[1])
  for (const m of code.matchAll(
    /\b(?:navigate|router\.(?:push|replace)|redirect)\s*\(\s*["'`](\/[A-Za-z0-9_\-./:{}[\]]{1,140})["'`]/g,
  ))
    push(m[1])
  // Express/Fastify/Koa-style router tables: `router.get('/api/x', handler)`.
  for (const m of code.matchAll(
    /\.(?:get|post|put|patch|delete|all|use)\s*\(\s*["'`](\/[A-Za-z0-9_\-./:{}[\]]{1,140})["'`]/g,
  ))
    push(m[1])
  return [...out]
}
