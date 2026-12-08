/**
 * Preserved v3 analyzers: secret-scan, jwt-inspect, graphql-parse, openapi-parse, diff-response,
 * dns-takeover, and tech-fingerprint.
 *
 * Sub-module of `worker/analyzers.ts` (public facade); keep every import a relative `.ts` path so the
 * worker image boots under Node type stripping.
 */
import { MAX_JS_HARVEST_REGEX_BYTES, uniq } from './ast-utils.ts'

// ============================================================================
// Preserved v3 Analyzers (secret-scan, jwt-inspect, graphql-parse, etc.)
// ============================================================================

export function secretScan(
  content: string,
  sourceName = '',
): { sourceName: string; matches: Array<{ kind: string; preview: string; index: number }> } {
  const scanContent =
    content.length > MAX_JS_HARVEST_REGEX_BYTES
      ? content.slice(0, MAX_JS_HARVEST_REGEX_BYTES)
      : content
  const rules: Array<{ kind: string; regex: RegExp }> = [
    { kind: 'aws-access-key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { kind: 'stripe-live-key', regex: /\bsk_live_[0-9a-zA-Z]{16,256}\b/g },
    { kind: 'stripe-pub-key', regex: /\bpk_(?:live|test)_[0-9a-zA-Z]{16,256}\b/g },
    {
      kind: 'clerk-pub-key',
      regex: /(?<![A-Za-z0-9+/=_])pk_(?:live|test)_[A-Za-z0-9+/=]{20,256}(?![A-Za-z0-9+/=])/g,
    },
    { kind: 'supabase-url', regex: /https:\/\/[a-z0-9]{12,32}\.supabase\.co\b/g },
    {
      kind: 'jwt-literal',
      regex:
        /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,1024}\.[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{8,1024}(?![A-Za-z0-9_-])/g,
    },
    { kind: 'private-key', regex: /-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----/g },
    { kind: 'google-api-key', regex: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g },
    { kind: 'slack-webhook', regex: /https:\/\/hooks\.slack\.com\/services\/[A-Z0-9/]{10,128}/g },
    {
      kind: 'generic-secret-var',
      regex:
        /\b(?:SERVICE_ROLE_KEY|SUPABASE_SERVICE_ROLE|OPENAI_API_KEY|ANTHROPIC_API_KEY|DATABASE_URL|POSTGRES_URL|JWT_SECRET|NEXTAUTH_SECRET)[ \t]{0,16}[:=][ \t]{0,16}["'`][^"'`\r\n]{6,120}["'`]/gi,
    },
  ]
  const matches: Array<{ kind: string; preview: string; index: number }> = []
  for (const rule of rules) {
    for (const match of scanContent.matchAll(rule.regex)) {
      if (matches.length >= 60) break
      const raw = match[0]
      const preview =
        raw.length > 16 && !rule.kind.endsWith('-url')
          ? raw.slice(0, 8) + '…[masked:' + raw.length + ']…' + raw.slice(-4)
          : raw.slice(0, 120)
      matches.push({ kind: rule.kind, preview, index: match.index ?? 0 })
    }
  }
  return { sourceName, matches }
}

export function jwtInspect(token: string): Record<string, unknown> {
  const parts = token.trim().split('.')
  if (parts.length < 2 || parts.length > 3) return { valid: false, error: 'Not a JWT structure.' }
  const decode = (part: string) =>
    JSON.parse(
      Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'),
    ) as Record<string, unknown>
  try {
    const header = decode(parts[0])
    const payload = decode(parts[1])
    const warnings: string[] = []
    if (String(header.alg ?? '').toLowerCase() === 'none')
      warnings.push('alg=none accepted/present')
    if (header.jku || header.x5u) warnings.push('External key URL header (jku/x5u) present')
    if (header.kid)
      warnings.push('kid header present (check for path traversal/SQLi in key lookup)')
    if (payload.exp === undefined) warnings.push('Missing exp claim')
    if (payload.aud === undefined) warnings.push('Missing aud claim')
    if (String(payload.role ?? '').includes('service_role') || payload.role === 'admin') {
      warnings.push(`Privileged role claim detected: ${String(payload.role)}`)
    }
    return {
      valid: true,
      header,
      claimKeys: Object.keys(payload),
      safeClaims: {
        iss: payload.iss,
        sub: payload.sub ? '[present]' : undefined,
        aud: payload.aud,
        role: payload.role,
        exp: payload.exp,
        iat: payload.iat,
      },
      hasSignature: Boolean(parts[2] && parts[2].length > 0),
      warnings,
    }
  } catch {
    return { valid: false, error: 'Could not base64url-decode JWT JSON segments.' }
  }
}

export function graphqlParse(content: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(content) as {
      data?: {
        __schema?: {
          queryType?: { name?: string }
          mutationType?: { name?: string }
          types?: Array<{ name: string; kind: string; fields?: Array<{ name: string }> }>
        }
      }
    }
    const schema = parsed.data?.__schema
    if (schema?.types) {
      const queries =
        schema.types.find(t => t.name === schema.queryType?.name)?.fields?.map(f => f.name) ?? []
      const mutations =
        schema.types.find(t => t.name === schema.mutationType?.name)?.fields?.map(f => f.name) ?? []
      const userTypes = schema.types
        .filter(t => !t.name.startsWith('__') && t.kind === 'OBJECT')
        .map(t => ({
          name: t.name,
          fields: (t.fields ?? []).map(f => f.name).slice(0, 30),
        }))
        .slice(0, 60)
      return {
        introspectionEnabled: true,
        queries: queries.slice(0, 100),
        mutations: mutations.slice(0, 100),
        userTypes,
      }
    }
  } catch {
    // Fall back to regex extraction from JS bundles.
  }
  const operations = uniq(
    [
      ...[...content.matchAll(/\b(?:query|mutation|subscription)\s+([A-Za-z0-9_]{2,64})\b/g)].map(
        m => `${m[0]}`,
      ),
    ],
    100,
  )
  return { introspectionEnabled: false, operations }
}

export function openapiParse(content: string): Record<string, unknown> {
  try {
    const doc = JSON.parse(content) as {
      openapi?: string
      swagger?: string
      info?: { title?: string; version?: string }
      paths?: Record<
        string,
        Record<
          string,
          {
            summary?: string
            security?: unknown[]
            parameters?: Array<{ name: string; in: string }>
          }
        >
      >
    }
    const endpoints: Array<{
      method: string
      path: string
      summary?: string
      unauthenticated?: boolean
      params: string[]
    }> = []
    for (const [path, methods] of Object.entries(doc.paths ?? {})) {
      for (const [method, op] of Object.entries(methods ?? {})) {
        if (
          !['get', 'post', 'put', 'patch', 'delete', 'head', 'options'].includes(
            method.toLowerCase(),
          )
        )
          continue
        endpoints.push({
          method: method.toUpperCase(),
          path,
          summary: op?.summary?.slice(0, 100),
          unauthenticated: Array.isArray(op?.security) && op.security.length === 0,
          params: (op?.parameters ?? []).map(p => `${p.in}:${p.name}`).slice(0, 20),
        })
      }
    }
    return {
      specVersion: doc.openapi ?? doc.swagger ?? 'unknown',
      title: doc.info?.title,
      endpointCount: endpoints.length,
      endpoints: endpoints.slice(0, 200),
    }
  } catch {
    return { error: 'OpenAPI input must be valid JSON.' }
  }
}

/**
 * DoS ceiling on body tokens per side of a control-vs-variant diff. Mirror of the host-registered
 * `RESPONSE_DIFF_MAX_TOKENS` (`src/server/run-safety-budgets.ts`): `worker/**` may not import `src/**`,
 * so the value is mirrored here; the effective ceiling is pinned equal by `tests/check-strict-scope.test.ts`.
 * Never silent: a side over the ceiling sets `truncated: true` on the diff summary.
 */
const RESPONSE_DIFF_MAX_TOKENS = 1_500

/** One side of a differential comparison (status, body text, response media type). */
type ResponseDiffSide = { status?: number; body?: string; mediaType?: string }

/**
 * Structured control-vs-variant comparison summary. Same contract as the host
 * `src/server/core/text/response-diff.ts` (full output parity, including `truncated`, is pinned by
 * `tests/check-strict-scope.test.ts`).
 */
type ResponseDiffSummary = {
  statusChanged: boolean
  controlStatus: number | undefined
  probeStatus: number | undefined
  mediaTypeChanged: boolean
  lengthDelta: number
  tokenSimilarity: number
  likelySpaCatchall: boolean
  /** Either side exceeded `RESPONSE_DIFF_MAX_TOKENS`; `tokenSimilarity` then covers only each side's leading tokens. */
  truncated: boolean
}

/** Jaccard similarity at/above which two 200 HTML responses are treated as the same SPA shell. */
const SPA_CATCHALL_SIMILARITY = 0.85

function bodyTokenSet(body: string): { tokens: Set<string>; truncated: boolean } {
  const words = body
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(word => word.length > 2)
  return {
    tokens: new Set(words.slice(0, RESPONSE_DIFF_MAX_TOKENS)),
    truncated: words.length > RESPONSE_DIFF_MAX_TOKENS,
  }
}

function jaccardSimilarity(left: ReadonlySet<string>, right: ReadonlySet<string>): number {
  let shared = 0
  for (const token of left) if (right.has(token)) shared += 1
  const union = left.size + right.size - shared
  return union === 0 ? 1 : Number((shared / union).toFixed(4))
}

function isHtml200(side: ResponseDiffSide): boolean {
  return side.status === 200 && (side.mediaType ?? '').includes('html')
}

/** Compare a control response against a variant; flags a likely SPA catch-all shell. */
export function diffResponse(
  control: ResponseDiffSide,
  probe: ResponseDiffSide,
): ResponseDiffSummary {
  const controlBody = control.body ?? ''
  const probeBody = probe.body ?? ''
  const controlTokens = bodyTokenSet(controlBody)
  const probeTokens = bodyTokenSet(probeBody)
  const tokenSimilarity = jaccardSimilarity(controlTokens.tokens, probeTokens.tokens)
  return {
    statusChanged: control.status !== probe.status,
    controlStatus: control.status,
    probeStatus: probe.status,
    mediaTypeChanged: control.mediaType !== probe.mediaType,
    lengthDelta: probeBody.length - controlBody.length,
    tokenSimilarity,
    likelySpaCatchall:
      isHtml200(control) && isHtml200(probe) && tokenSimilarity >= SPA_CATCHALL_SIMILARITY,
    truncated: controlTokens.truncated || probeTokens.truncated,
  }
}

const takeoverSignatures: Array<{ provider: string; cname: RegExp; body: RegExp }> = [
  {
    provider: 'GitHub Pages',
    cname: /\.github\.io\.?$/i,
    body: /There isn't a GitHub Pages site here/i,
  },
  {
    provider: 'Vercel',
    cname: /\.(?:vercel-dns\.com|now\.sh)\.?$/i,
    body: /DEPLOYMENT_NOT_FOUND|The deployment could not be found on Vercel/i,
  },
  { provider: 'Netlify', cname: /\.netlify\.(?:app|com)\.?$/i, body: /Not Found - Request ID:/i },
  {
    provider: 'AWS S3',
    cname: /\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\.?$/i,
    body: /NoSuchBucket|The specified bucket does not exist/i,
  },
  {
    provider: 'AWS CloudFront',
    cname: /\.cloudfront\.net\.?$/i,
    body: /Bad request|ERROR: The request could not be satisfied/i,
  },
  {
    provider: 'Heroku',
    cname: /\.herokudns\.com\.?$|\.herokuapp\.com\.?$/i,
    body: /No such app|herokucdn\.com\/error-pages\/no-such-app/i,
  },
  { provider: 'Fastly', cname: /\.fastly\.net\.?$/i, body: /Fastly error: unknown domain/i },
  { provider: 'Fly.io', cname: /\.fly\.dev\.?$/i, body: /404 Not Found|Could not find App/i },
  {
    provider: 'Cloudflare Pages',
    cname: /\.pages\.dev\.?$/i,
    body: /Project not found|Nothing here yet/i,
  },
  {
    provider: 'Azure',
    cname: /\.(?:azurewebsites\.net|cloudapp\.net|blob\.core\.windows\.net)\.?$/i,
    body: /404 Web Site not found|InvalidUri/i,
  },
  {
    provider: 'Shopify',
    cname: /\.myshopify\.com\.?$/i,
    body: /Sorry, this shop is currently unavailable/i,
  },
  {
    provider: 'Ghost',
    cname: /\.ghost\.io\.?$/i,
    body: /The thing you were looking for is no longer here/i,
  },
  { provider: 'Surge', cname: /\.surge\.sh\.?$/i, body: /project not found/i },
  {
    provider: 'Render',
    cname: /\.onrender\.com\.?$/i,
    body: /Not Found|This service has been suspended/i,
  },
  { provider: 'Railway', cname: /\.up\.railway\.app\.?$/i, body: /Application not found/i },
  {
    provider: 'Webflow',
    cname: /\.webflow\.io\.?$|proxy-ssl\.webflow\.com\.?$/i,
    body: /The page you are looking for doesn't exist or has been moved/i,
  },
]

export function dnsTakeoverAnalyze(input: {
  hostname?: string
  cnames?: string[]
  a?: string[]
  aaaa?: string[]
  status?: number
  body?: string
  nxdomain?: boolean
}): Record<string, unknown> {
  const cnames = input.cnames ?? []
  const body = input.body ?? ''
  const matchedProviders: Array<{
    provider: string
    cname: string
    bodyMatched: boolean
    nxdomain: boolean
  }> = []
  for (const cname of cnames) {
    for (const sig of takeoverSignatures) {
      if (sig.cname.test(cname)) {
        matchedProviders.push({
          provider: sig.provider,
          cname,
          bodyMatched: sig.body.test(body),
          nxdomain: Boolean(input.nxdomain),
        })
      }
    }
  }
  const danglingNoIp =
    cnames.length > 0 && (input.a?.length ?? 0) === 0 && (input.aaaa?.length ?? 0) === 0
  return {
    hostname: input.hostname,
    cnames,
    danglingNoIp,
    nxdomain: Boolean(input.nxdomain),
    matchedProviders,
    likelyTakeover: matchedProviders.some(m => m.bodyMatched || m.nxdomain),
  }
}

const TECH_TAG_PACKAGE_RULES: Array<{ re: RegExp; tags: string[] }> = [
  { re: /^(?:next|@next\/)/i, tags: ['nextjs', 'react', 'node'] },
  { re: /^react/i, tags: ['react'] },
  { re: /^@nestjs\//i, tags: ['nestjs', 'node'] },
  { re: /^(?:express|fastify|koa)$/i, tags: ['express', 'node'] },
  { re: /^vite$/i, tags: ['vite'] },
  { re: /^(?:vue|nuxt|@nuxt\/)/i, tags: ['vue', 'nuxt'] },
  { re: /^@angular\//i, tags: ['angular'] },
  { re: /^(?:graphql|@apollo\/|apollo-server)/i, tags: ['graphql'] },
  { re: /^@clerk\//i, tags: ['clerk'] },
  { re: /^@supabase\//i, tags: ['supabase'] },
  { re: /^(?:django|djangorestframework)$/i, tags: ['django', 'python'] },
  { re: /^(?:fastapi|starlette)$/i, tags: ['fastapi', 'python'] },
  { re: /^(?:flask|flask-)/i, tags: ['flask', 'python'] },
  { re: /^spring-|^org\.springframework/i, tags: ['springboot', 'java'] },
  { re: /^(?:rails|railties|actionpack)$/i, tags: ['rails'] },
  { re: /^(?:laravel\/|symfony\/)/i, tags: ['laravel', 'php'] },
  { re: /^(?:gin-gonic|go-chi|gorm\.io)/i, tags: ['go'] },
]

function techTagsForPackage(packageName: string): string[] {
  const tags: string[] = []
  for (const rule of TECH_TAG_PACKAGE_RULES) {
    if (rule.re.test(packageName)) tags.push(...rule.tags)
  }
  return [...new Set(tags)]
}

function manifestDeps(
  fileName: string,
  content: string,
): Array<{ ecosystem: string; package: string; version?: string }> {
  const base = fileName.split('/').pop()?.toLowerCase() ?? ''
  const deps: Array<{ ecosystem: string; package: string; version?: string }> = []
  if (base === 'package.json') {
    try {
      const pkg = JSON.parse(content) as {
        dependencies?: Record<string, string>
        devDependencies?: Record<string, string>
      }
      for (const [name, ver] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
        deps.push({
          ecosystem: 'npm',
          package: name,
          version: ver.replace(/^[^\d]*/, '') || undefined,
        })
      }
    } catch {
      /* ignore */
    }
  } else if (base === 'requirements.txt') {
    for (const line of content.split('\n')) {
      const clean = line.split('#')[0].trim()
      const m = clean.match(/^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=|<=)?\s*([0-9][\w.+-]*)?/)
      if (m) deps.push({ ecosystem: 'pypi', package: m[1], ...(m[2] ? { version: m[2] } : {}) })
    }
  } else if (base === 'pyproject.toml' || base === 'pipfile') {
    for (const m of content.matchAll(
      /([A-Za-z0-9_.-]+)\s*(?:==|>=|~=|\^|<=)\s*["']?([0-9][\w.+-]*)/g,
    )) {
      deps.push({ ecosystem: 'pypi', package: m[1], version: m[2] })
    }
  } else if (base === 'go.mod') {
    for (const m of content.matchAll(
      /^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}\/[^\s]+)\s+v([\d.]+)/gim,
    )) {
      deps.push({ ecosystem: 'go', package: m[1], version: m[2] })
    }
  } else if (base === 'pom.xml') {
    const artifacts = [
      ...content.matchAll(/<artifactId>\s*([A-Za-z0-9_.-]+)\s*<\/artifactId>/g),
    ].map(m => m[1])
    const versions = [...content.matchAll(/<version>\s*([0-9][\w.-]*)\s*<\/version>/g)].map(
      m => m[1],
    )
    artifacts.forEach((name, i) =>
      deps.push({
        ecosystem: 'java',
        package: name,
        ...(versions[i] ? { version: versions[i] } : {}),
      }),
    )
  } else if (base === 'build.gradle' || base === 'build.gradle.kts') {
    for (const m of content.matchAll(
      /["']([a-zA-Z0-9_.-]+):([a-zA-Z0-9_.-]+):([0-9][\w.+-]*)["']/g,
    )) {
      deps.push({ ecosystem: 'java', package: m[2], version: m[3] })
    }
  } else if (base === 'gemfile' || base === 'gemfile.lock') {
    for (const m of content.matchAll(
      /^\s*gem\s+["']([A-Za-z0-9_.-]+)["']\s*,?\s*["']?([0-9][\w.+-]*)?/gm,
    )) {
      deps.push({ ecosystem: 'rubygems', package: m[1], ...(m[2] ? { version: m[2] } : {}) })
    }
  }
  return deps
}

export function techFingerprint(input: {
  headers?: Record<string, string>
  body?: string
  url?: string
  packageJson?: string
  manifests?: ReadonlyArray<{ name: string; content: string }>
}): Record<string, unknown> {
  const headers = Object.fromEntries(
    Object.entries(input.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
  )
  const body = input.body ?? ''
  const detected: Array<{
    ecosystem: string
    package: string
    version?: string
    confidence: 'high' | 'medium' | 'low'
    signal: string
  }> = []
  const add = (
    ecosystem: string,
    pkg: string,
    version: string | undefined,
    confidence: 'high' | 'medium' | 'low',
    signal: string,
  ) => {
    if (
      !detected.some(
        item => item.ecosystem === ecosystem && item.package === pkg && item.version === version,
      )
    ) {
      detected.push({
        ecosystem,
        package: pkg,
        ...(version ? { version } : {}),
        confidence,
        signal,
      })
    }
  }

  const powered = headers['x-powered-by'] ?? ''
  const server = headers['server'] ?? ''
  if (
    /next\.js/i.test(powered) ||
    headers['x-nextjs-cache'] ||
    headers['x-nextjs-prerender'] ||
    body.includes('/_next/static/') ||
    body.includes('__NEXT_DATA__')
  ) {
    const ver =
      powered.match(/next\.js\s+([\d.]+)/i)?.[1] ??
      body.match(/next(?:\/dist)?@?([\d]+\.[\d]+\.[\d]+)/i)?.[1]
    add(
      'npm',
      'next',
      ver,
      ver ? 'high' : 'medium',
      ver ? `Next.js version signal (${ver})` : 'Next.js runtime headers/chunks',
    )
  }
  if (/express/i.test(powered))
    add(
      'npm',
      'express',
      powered.match(/express\/?([\d.]+)/i)?.[1],
      'medium',
      `X-Powered-By: ${powered}`,
    )
  if (/nginx\/([\d.]+)/i.test(server))
    add('Debian', 'nginx', server.match(/nginx\/([\d.]+)/i)?.[1], 'high', `Server: ${server}`)
  if (/apache\/([\d.]+)/i.test(server))
    add('Debian', 'apache2', server.match(/apache\/([\d.]+)/i)?.[1], 'high', `Server: ${server}`)
  if (/cloudflare/i.test(server) || headers['cf-ray'])
    add('infra', 'cloudflare', undefined, 'high', 'Cloudflare edge headers')
  if (/vercel/i.test(server) || headers['x-vercel-id'])
    add('infra', 'vercel', undefined, 'high', 'Vercel edge headers')
  if (
    headers['x-clerk-auth-status'] ||
    body.includes('clerk.accounts') ||
    /pk_(?:live|test)_[A-Za-z0-9]{15,}/.test(body)
  ) {
    add('npm', '@clerk/nextjs', undefined, 'medium', 'Clerk auth headers/SDK markers')
  }
  if (body.includes('.supabase.co') || headers['x-supabase-api-version']) {
    add('npm', '@supabase/supabase-js', undefined, 'medium', 'Supabase client/API markers')
  }
  if (
    body.includes('react-dom') ||
    body.includes('__REACT_DEVTOOLS') ||
    /react@([\d.]+)/i.test(body)
  ) {
    add(
      'npm',
      'react',
      body.match(/react(?:-dom)?@([\d]+\.[\d]+\.[\d]+)/i)?.[1],
      'medium',
      'React runtime markers',
    )
  }
  if (body.includes('/@vite/client') || body.includes('__vite_plugin')) {
    add(
      'npm',
      'vite',
      body.match(/vite@([\d]+\.[\d]+\.[\d]+)/i)?.[1],
      'high',
      'Vite dev/client markers',
    )
  }
  if (body.includes('graphql') || body.includes('__typename')) {
    add('npm', 'graphql', undefined, 'low', 'GraphQL client/schema markers')
  }
  if (input.packageJson) {
    try {
      const pkg = JSON.parse(input.packageJson) as {
        dependencies?: Record<string, string>
        devDependencies?: Record<string, string>
      }
      for (const [name, rawVer] of Object.entries({
        ...pkg.dependencies,
        ...pkg.devDependencies,
      })) {
        const clean = rawVer.replace(/^[^\d]*/, '')
        if (/^\d+\.\d+/.test(clean))
          add('npm', name, clean, 'high', `package.json dependency ${name}@${rawVer}`)
      }
    } catch {
      // ignore invalid packageJson
    }
  }
  if (input.manifests) {
    for (const manifest of input.manifests) {
      for (const dep of manifestDeps(manifest.name, manifest.content)) {
        add(
          dep.ecosystem,
          dep.package,
          dep.version,
          'high',
          `${manifest.name} dependency ${dep.package}${dep.version ? `@${dep.version}` : ''}`,
        )
      }
    }
  }
  const techTags = [
    ...new Set(
      detected.flatMap(item => [
        ...techTagsForPackage(item.package),
        ...(item.ecosystem === 'npm' && item.package === 'express' ? ['express', 'node'] : []),
      ]),
    ),
  ]
  return { url: input.url, count: detected.length, technologies: detected.slice(0, 100), techTags }
}
