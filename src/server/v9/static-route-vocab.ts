/**
 * Identifier / module vocabulary and pure classifiers for the WB-1 static route matrix: guard-role naming,
 * in-handler auth / validator call roles, and structured sink tags from callee identifiers + import bindings.
 * Tables only - classification never parses prose. No I/O.
 */
import type { FnSummary, GuardRole, StaticSinkTag } from './static-route-types.ts'

export const JS_EXT: readonly string[] = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']

// ---- vocabulary (identifier / module tables; classification never parses prose) -------------------------------

export const HTTP_METHODS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'all', 'options', 'head'])
export const ROUTER_FACTORIES: ReadonlySet<string> = new Set(['express', 'Router', 'Hono', 'OpenAPIHono', 'fastify', 'Fastify', 'Koa', 'createRouter', 'Elysia', 'polka', 'createApp', 'KoaRouter'])
export const ROUTER_NAME_HINTS: ReadonlySet<string> = new Set(['app', 'router', 'api', 'server', 'fastify', 'instance', 'r', 'routes', 'route', 'v1', 'v2', 'admin'])
/** Per-route sink citation cap (keeps matrix records bounded on sink-dense handlers). */
export const MAX_SINKS_PER_ROUTE = 16

const MODULE_SHELL = ['child_process', 'node:child_process', 'execa', 'shelljs', 'zx', 'node-pty', 'dockerode', '@e2b/', 'e2b', '@daytonaio/', 'vm2', 'isolated-vm']
const MODULE_EVAL = ['vm', 'node:vm']
const MODULE_BILLING = ['stripe', '@stripe/', '@lemonsqueezy/', '@paddle/', 'braintree', 'razorpay', '@polar-sh/', 'chargebee', '@paypal/']
const MODULE_EMAIL = [
  'nodemailer', 'resend', '@sendgrid/mail', 'postmark', 'mailgun.js', 'mailgun-js', '@aws-sdk/client-ses', '@aws-sdk/client-sesv2', 'twilio',
  '@mailchimp/', 'mailersend', '@getbrevo/', '@plunk/', '@novu/', '@knocklabs/', 'loops',
]
const MODULE_DB = [
  '@prisma/', 'prisma', 'drizzle-orm', 'pg', 'postgres', 'mysql', 'mysql2', 'mongoose', 'mongodb', 'knex', 'kysely', 'sequelize', 'typeorm',
  'better-sqlite3', 'sqlite3', '@supabase/', '@vercel/postgres', '@vercel/kv', '@neondatabase/', '@planetscale/', '@libsql/', 'redis', 'ioredis',
  '@upstash/redis', 'firebase-admin', '@google-cloud/firestore', '@aws-sdk/client-dynamodb', '@aws-sdk/lib-dynamodb', 'payload',
]
export const MODULE_HTTP = ['axios', 'got', 'ky', 'node-fetch', 'undici', 'superagent', 'cross-fetch', 'ofetch', 'needle', 'request', 'isomorphic-fetch', '@octokit/']
const MODULE_NODE_HTTP = ['http', 'https', 'node:http', 'node:https']
const MODULE_PAID_API = [
  'openai', '@anthropic-ai/', '@mendable/', 'firecrawl', 'replicate', '@google/generative-ai', '@google/genai', '@google-cloud/vertexai', 'cohere-ai',
  'groq-sdk', '@mistralai/', 'together-ai', 'ai', '@ai-sdk/', 'langchain', '@langchain/', 'elevenlabs', '@fal-ai/', '@browserbasehq/', 'exa-js',
  '@tavily/', 'serpapi', '@pinecone-database/', '@deepgram/', 'assemblyai', '@huggingface/', '@openrouter/', '@aws-sdk/client-bedrock-runtime',
]
const MODULE_FS = ['fs', 'node:fs', 'fs/promises', 'node:fs/promises', 'fs-extra', 'graceful-fs']
const MODULE_OBJECT_STORE = ['@aws-sdk/client-s3', '@aws-sdk/lib-storage', '@vercel/blob', '@google-cloud/storage', '@azure/storage-blob', 'minio']
const MODULE_JWT = ['jsonwebtoken', 'jose', 'jwt', '@tsndr/cloudflare-worker-jwt', 'hono/jwt', 'fast-jwt']
export const MODULE_RATE_LIMIT = ['express-rate-limit', 'rate-limiter-flexible', '@upstash/ratelimit', 'hono-rate-limiter', '@fastify/rate-limit', 'koa-ratelimit', 'express-slow-down']
const MODULE_WEBHOOK = ['svix', 'standardwebhooks', '@octokit/webhooks']
const MODULE_UPLOAD = ['multer', 'busboy', 'formidable', 'express-fileupload', '@fastify/multipart', 'multiparty']

export const DB_ROOTS: ReadonlySet<string> = new Set(['db', 'prisma', 'knex', 'pool', 'sql', 'supabase', 'drizzle', 'kysely', 'mongoose', 'payload', 'sequelize', 'database', 'tx', 'trx', 'conn', 'connection', 'redis', 'kv', 'firestore'])
const FETCH_FNS: ReadonlySet<string> = new Set(['fetch', '$fetch', 'ofetch', 'got', 'ky', 'axios', 'request', 'undiciRequest'])
const SHELL_FNS: ReadonlySet<string> = new Set(['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork', 'execa', 'execaSync', 'execaCommand', 'execCommand'])
const SIGNED_URL_FNS: ReadonlySet<string> = new Set([
  'getSignedUrl', 'getSignedUrlPromise', 'createPresignedPost', 'presignedPostPolicy', 'generateSignedPostPolicyV4', 'generateSignedPostPolicyV2',
  'createSignedUrl', 'createSignedUploadUrl', 'createSignedUrls', 'presignedPutObject', 'presignedGetObject', 'presignedUrl', 'getSignedCookies',
  'generatePresignedUrl', 'getPresignedUrl', 'createPresignedUrl', 'generateClientTokenFromReadWriteToken', 'generateUploadUrl',
])
const FILE_WRITE_FNS: ReadonlySet<string> = new Set([
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'copyFile', 'copyFileSync', 'rename', 'renameSync',
  'outputFile', 'outputFileSync', 'writeJson', 'writeJSON',
])
const WEBHOOK_VERIFY_FNS: ReadonlySet<string> = new Set([
  'constructEvent', 'constructEventAsync', 'verifyWebhook', 'verifyWebhookSignature', 'verifySignature', 'validateWebhook', 'verifyKey',
  'verifyHeader', 'validateRequest', 'verifyRequestSignature', 'isValidSignature', 'validateSignature',
])
const AUTH_CALL_EXACT: ReadonlySet<string> = new Set([
  'auth', 'getauth', 'currentuser', 'getcurrentuser', 'getuser', 'getsession', 'getserversession', 'getserverauthsession', 'gettoken', 'getclaims',
  'getkindeserversession', 'withauth', 'authenticate', 'authorize', 'protect', 'getviewer', 'getprincipal', 'getuserfromrequest', 'getuserorthrow',
  'jwtverify', 'isauthenticated', 'isadmin', 'can',
])
const AUTH_VERB_PREFIXES: readonly string[] = ['require', 'ensure', 'assert', 'check', 'verify', 'validate', 'must', 'enforce', 'with', 'is', 'has']
const AUTH_NOUN_TOKENS: readonly string[] = [
  'auth', 'user', 'session', 'token', 'jwt', 'admin', 'role', 'permission', 'apikey', 'gateway', 'owner', 'member', 'access', 'login', 'loggedin',
  'scope', 'tenant', 'signedin', 'principal', 'identity', 'staff', 'superuser', 'bearer', 'internal', 'service',
]
/**
 * Validator calls. Primary-key fetchers (`findUnique`, `findFirst`, `findOne`, `findById`, `findByPk`, ...) are NOT
 * validators: an unscoped PK lookup is the #1 tenant-isolation risk (v10 `unscoped_entity_lookup`), not an auth check.
 * They validate only against a credential store ({@link CREDENTIAL_STORE_MODELS}: `db.session.findUnique(...)`).
 */
const VALIDATOR_EXACT: ReadonlySet<string> = new Set([
  'verify', 'jwtverify', 'timingsafeequal', 'createhmac', 'compare', 'comparesync', 'introspect', 'getsession', 'getserversession', 'getuser',
  'currentuser', 'auth', 'getclaims', 'constructevent', 'constructeventasync',
])
const PK_FETCHERS: ReadonlySet<string> = new Set([
  'findunique', 'finduniqueorthrow', 'findfirst', 'findfirstorthrow', 'findone', 'findoneby', 'findbyid', 'findbypk',
])
const CREDENTIAL_STORE_MODELS: ReadonlySet<string> = new Set([
  'session', 'sessions', 'apikey', 'apikeys', 'token', 'tokens', 'accesstoken', 'accesstokens', 'personalaccesstoken', 'refreshtoken',
  'verificationtoken', 'authtoken', 'credential', 'credentials',
])
export const PUBLIC_MARKERS: ReadonlySet<string> = new Set(['public', 'allowanonymous', 'skipauth', 'ispublic', 'noauth', 'publicroute', 'anonymous'])
export const SERVER_FRAMEWORK_MODULES = ['express', 'hono', 'fastify', 'koa', '@koa/router', 'koa-router', '@nestjs/', 'elysia', 'polka', 'restify', 'itty-router', '@hono/']

export const moduleMatches = (spec: string | undefined, list: readonly string[]): boolean =>
  spec !== undefined && list.some(m => (m.endsWith('/') ? spec.startsWith(m) : spec === m || spec.startsWith(`${m}/`)))

export const hasAny = (s: string, toks: readonly string[]): boolean => toks.some(t => s.includes(t))

/** Role of a middleware / guard identifier (e.g. `requireAuth`, `verifyGatewayToken`, `rateLimit`, `upload.single`). */
export function guardRoleOfName(raw: string): GuardRole | undefined {
  const n = raw.toLowerCase().split('_').join('').split('-').join('')
  if (hasAny(n, ['ratelimit', 'limiter', 'throttle', 'slowdown'])) return 'rate_limit'
  if ((n.includes('webhook') && hasAny(n, ['verify', 'sig', 'valid'])) || hasAny(n, ['signature', 'hmac'])) return 'webhook_signature'
  if (hasAny(n, ['csrf', 'xsrf'])) return 'csrf'
  if (hasAny(n, ['multer', 'upload', 'busboy', 'formidable', 'fileupload', 'multipart'])) return 'upload'
  if (hasAny(n, ['admin', 'superuser', 'staff', 'role', 'permission', 'rbac', 'acl', 'authoriz', 'isowner', 'requireowner', 'policy']) || n === 'can' || n.endsWith('.can')) return 'admin'
  if (hasAny(n, ['gateway', 'apikey', 'internal', 'servicetoken', 'mtls', 'clientcert', 'serviceauth'])) return 'gateway'
  if (hasAny(n, ['auth', 'session', 'jwt', 'token', 'currentuser', 'requireuser', 'getuser', 'login', 'loggedin', 'signedin', 'passport', 'clerk', 'protect', 'guard', 'bearer', 'principal', 'identity'])) return 'auth'
  return undefined
}

export const isAuthFamily = (r: GuardRole | undefined): boolean => r === 'auth' || r === 'admin' || r === 'gateway'

// ---- shared per-function summaries --------------------------------------------------------------------------



export const newSummary = (name: string, line: number, endLine: number): FnSummary => ({
  name, line, endLine, refs: [], sinks: [], authCalls: [], signals: [], readsHeaders: false, validates: false, methods: new Set(),
})

/** Auth / guard role of a call made inside a handler or guard body (`getSession()`, `checkPermission()`, `ratelimit.limit()`). */
/** camelCase / snake_case boundary right after a verb prefix (`isAdmin`, `require_user`; never `issueSession`). */
function isWordBoundary(name: string, at: number): boolean {
  const ch = name[at]
  return ch !== undefined && ((ch >= 'A' && ch <= 'Z') || ch === '_')
}

export function callRole(chain: readonly string[], moduleOfRoot: string | undefined): GuardRole | undefined {
  const last = chain[chain.length - 1] ?? '', lower = last.toLowerCase()
  if (WEBHOOK_VERIFY_FNS.has(last) || (moduleMatches(moduleOfRoot, MODULE_WEBHOOK) && lower === 'verify')) return 'webhook_signature'
  if (moduleMatches(moduleOfRoot, MODULE_RATE_LIMIT) || hasAny(chain.join('.').toLowerCase(), ['ratelimit', 'limiter'])) {
    if (['limit', 'consume', 'check', 'hit', 'ratelimit'].includes(lower) || lower.includes('ratelimit')) return 'rate_limit'
  }
  if (moduleMatches(moduleOfRoot, MODULE_JWT) && (lower === 'verify' || lower === 'jwtverify')) return 'auth'
  if (AUTH_CALL_EXACT.has(lower)) return guardRoleOfName(last) ?? 'auth'
  if (AUTH_VERB_PREFIXES.some(p => lower.startsWith(p) && isWordBoundary(last, p.length)) && hasAny(lower, AUTH_NOUN_TOKENS)) {
    const r = guardRoleOfName(last)
    if (r && r !== 'upload') return r
  }
  if (lower.startsWith('get') && (lower.endsWith('session') || lower.endsWith('currentuser') || lower.endsWith('authuser'))) return 'auth'
  if (chain.length > 1 && chain.slice(0, -1).some(s => s.toLowerCase() === 'auth') && lower.startsWith('get')) return 'auth'
  return undefined
}

export function isValidatorCall(chain: readonly string[], moduleOfRoot: string | undefined): boolean {
  const lower = (chain[chain.length - 1] ?? '').toLowerCase()
  if (lower.includes('decode')) return false
  if (PK_FETCHERS.has(lower)) return chain.slice(0, -1).some(seg => CREDENTIAL_STORE_MODELS.has(seg.toLowerCase().split('_').join('')))
  return VALIDATOR_EXACT.has(lower) || lower.startsWith('verify') || lower.startsWith('validate') || lower.endsWith('verify')
    || (moduleMatches(moduleOfRoot, MODULE_JWT) && lower !== 'sign')
}

interface SinkCallInfo {
  readonly chain: readonly string[]; readonly moduleOfRoot: string | undefined; readonly isNew: boolean
  readonly firstArgLiteral?: string; readonly firstNonNumericArgDynamic: boolean; readonly firstArgKeys?: readonly string[]
}

/** Structured sink tag for one call / `new` expression, from callee identifiers + import bindings only. */
export function sinkTagOf(c: SinkCallInfo): StaticSinkTag | undefined {
  const chain = c.chain, root = chain[0] ?? '', last = chain[chain.length - 1] ?? '', lowerLast = last.toLowerCase(), mod = c.moduleOfRoot
  if (chain.length === 1 && last === 'eval') return 'html_or_eval'
  if (c.isNew && last === 'Function') return 'html_or_eval'
  if (moduleMatches(mod, MODULE_EVAL) && lowerLast.startsWith('runin')) return 'html_or_eval'
  if (moduleMatches(mod, MODULE_SHELL) && (SHELL_FNS.has(last) || chain.length === 1 || !mod?.includes('child_process'))) return 'shell_or_sandbox_exec'
  if (moduleMatches(mod, MODULE_BILLING) || root.toLowerCase() === 'stripe') return 'stripe_or_billing'
  if (SIGNED_URL_FNS.has(last)) return 'signed_url_mint'
  if (moduleMatches(mod, MODULE_EMAIL) || lowerLast.includes('sendmail') || lowerLast.includes('sendemail') || (lowerLast.startsWith('send') && lowerLast.includes('email'))) return 'email_send'
  if (moduleMatches(mod, MODULE_OBJECT_STORE) && (c.isNew ? last.includes('Put') || last === 'Upload' : ['put', 'upload', 'save', 'createWriteStream', 'uploadData', 'putObject', 'fPutObject'].includes(last))) return 'file_write'
  if (FILE_WRITE_FNS.has(last) && (moduleMatches(mod, MODULE_FS) || chain.length === 1 || ['fs', 'fsp', 'fse'].includes(root))) return 'file_write'
  if (moduleMatches(mod, MODULE_PAID_API)) return 'external_fetch_or_paid_api'
  if ((chain.length === 1 && FETCH_FNS.has(last)) || moduleMatches(mod, MODULE_HTTP) || (moduleMatches(mod, MODULE_NODE_HTTP) && (last === 'request' || last === 'get'))) return 'external_fetch_or_paid_api'
  if (moduleMatches(mod, MODULE_DB) || DB_ROOTS.has(root.toLowerCase()) || chain.slice(0, -1).some(s => s === 'DB' || s.toLowerCase() === 'db')) {
    if (chain.length > 1 || mod !== undefined || root === 'sql') return 'db_query_or_orm'
  }
  if (lowerLast === 'cookie' && chain.length > 1) return 'cookie_set'
  if (lowerLast === 'setcookie' || (chain.some(s => s === 'cookies' || s === 'cookies()') && (last === 'set' || last === 'delete'))) return 'cookie_set'
  if (['setheader', 'header', 'set', 'append'].includes(lowerLast) && c.firstArgLiteral?.toLowerCase() === 'set-cookie') return 'cookie_set'
  if ((lowerLast === 'redirect' || lowerLast === 'permanentredirect' || lowerLast === 'temporaryredirect') && c.firstNonNumericArgDynamic) return 'oauth_redirect'
  return undefined
}

export function roleFromModule(spec: string | undefined): GuardRole | undefined {
  if (moduleMatches(spec, MODULE_RATE_LIMIT)) return 'rate_limit'
  if (moduleMatches(spec, MODULE_UPLOAD)) return 'upload'
  if (moduleMatches(spec, MODULE_JWT) || moduleMatches(spec, ['passport', '@clerk/', 'next-auth', '@auth/', 'better-auth', '@supabase/auth-helpers-nextjs', 'express-jwt', 'express-openid-connect', '@kinde-oss/', 'lucia'])) return 'auth'
  if (moduleMatches(spec, MODULE_WEBHOOK)) return 'webhook_signature'
  if (moduleMatches(spec, ['csurf', 'csrf-csrf', 'lusca'])) return 'csrf'
  return undefined
}

export function joinPath(prefix: string, path: string): string {
  if (!prefix || prefix === '/') return path || '/'
  const p = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix
  if (!path || path === '/') return p
  return `${p}${path.startsWith('/') ? '' : '/'}${path}`
}

export function dedupeBy<T>(items: readonly T[], key: (t: T) => string): T[] {
  const seen = new Set<string>()
  return items.filter(i => { const k = key(i); if (seen.has(k)) return false; seen.add(k); return true })
}

export const rootName = (chain: readonly string[]): string => (chain[0] ?? '').replace('()', '')
