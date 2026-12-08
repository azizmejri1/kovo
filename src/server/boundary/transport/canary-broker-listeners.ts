/**
 * `CanaryBroker` listener layer: bound HTTP/HTTPS/DNS listener state, the shared DNS and HTTP
 * callback handlers, the internal metadata listener, and listener teardown. Env-driven listener
 * start-up stays in the `canary-broker.ts` facade.
 */
import type { Socket as DgramSocket } from 'node:dgram'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { Server as HttpsServer } from 'node:https'
import { isIP, type Server as NetServer } from 'node:net'
import { createHash, randomBytes } from 'node:crypto'
import { redact } from '../../redact.ts'
import { canaryListenerHosts, canaryUrlHost } from '../../core/config/canary-host.ts'
import {
  extractArtifact,
  extractTokenFromRequest,
  formatHostForUrl,
  normalizeIncomingHeaders,
  secondOrderPattern,
  tokenPattern,
} from './canary-broker-callback.ts'
import {
  buildDnsResponse,
  buildDnsResponseWithAnswer,
  dnsTypeNames,
  parseDnsQuery,
} from './canary-broker-dns.ts'
import type {
  CanaryDnsProvider,
  CanaryHit,
  CanaryImdsListenerOptions,
  CanaryImdsTarget,
  CanaryListenerInfo,
  CanaryRelay,
  CanaryRelayProfile,
  MintedCanary,
} from './canary-broker-types.ts'

/** Per-token response plan: the secret body served only on a real fetch of that token. */
interface CanaryResponsePlan {
  mode: 'secret_readback' | 'imds_json'
  runId: string
  secret: string
  imds?: { accessKeyId: string; secretAccessKey: string; issuedAt: number }
}

interface CanaryReply {
  status: number
  contentType: string
  body: string
  token: string | null
  receipt?: Pick<
    CanaryHit,
    'receiptKind' | 'responseBodyMode' | 'responseSecretSha256' | 'imdsCanaryTokenSha256'
  >
  /** Same-run carrier token observed under `/i/<imdsToken>/<carrierToken>/latest/...` (plain HTTP hit). */
  carrierToken?: string
  /** Gated metadata path on a listener that must not serve it: 404 and record no hit at all. */
  suppressHit?: boolean
}

/** Which listener a callback handler serves: the external callback listener or the internal metadata one. */
type CallbackListenerRole = 'external' | 'imds'

const IMDS_ROLE_NAME = 'kovo-lab-role'
const IMDS_CREDENTIALS_PATH = '/latest/meta-data/iam/security-credentials'
const TEXT = 'text/plain; charset=utf-8'
const JSON_CONTENT_TYPE = 'application/json'
const IMDS_TOKEN_PATH_RE =
  /^\/i\/(kovo-canary-[a-f0-9]{24})(?:\/(kovo-canary-[a-f0-9]{24}))?(?=\/|$)/i
const METADATA_PATH_RE = /^\/(?:i|latest)(?:\/|$)/i
const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex')
const notFound = (token: string | null): CanaryReply => ({
  status: 404,
  contentType: TEXT,
  body: 'not found',
  token,
})

function isPrivateIpv4(host: string): boolean {
  const octets = host.split('.').map(Number)
  const [a = -1, b = -1] = octets
  return (
    a === 127 ||
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  )
}

/** IPv4-mapped IPv6 (`::ffff:a.b.c.d` or WHATWG-normalized `::ffff:hhhh:hhhh`) as dotted IPv4, else null. */
function mappedIpv4(host: string): string | null {
  const rest = host.startsWith('::ffff:') ? host.slice('::ffff:'.length) : null
  if (rest === null) return null
  if (isIP(rest) === 4) return rest
  const hex = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest)
  if (!hex) return null
  const hi = Number.parseInt(hex[1] ?? '0', 16)
  const lo = Number.parseInt(hex[2] ?? '0', 16)
  return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join('.')
}

/**
 * True ONLY for loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local, IPv6 ULA / link-local,
 * or `.internal` hosts. Public hosts and RFC 2544 benchmark space (`198.18/15`) are rejected.
 */
export function isPrivateOrInternalHost(hostname: string): boolean {
  const host = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[(.*)\]$/, '$1')
    .replace(/\.$/, '')
  if (!host) return false
  if (host === 'localhost' || host.endsWith('.internal')) return true
  const family = isIP(host)
  if (family === 4) return isPrivateIpv4(host)
  if (family !== 6) return false
  const mapped = mappedIpv4(host)
  if (mapped) return isPrivateIpv4(mapped)
  if (host === '::1') return true
  const first = Number.parseInt(host.split(':')[0] || '0', 16)
  return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80
}

/** Normalized `http(s)` base URL when its host is private/internal, else null. */
function privateBaseUrl(candidate: string | null): string | null {
  if (!candidate) return null
  if (!URL.canParse(candidate)) return null
  const url = new URL(candidate)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (!isPrivateOrInternalHost(url.hostname)) return null
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`
}

function toReadbackUrl(httpUrl: string, token: string): string {
  return httpUrl.includes(`/c/${token}`) ? httpUrl.replace(`/c/${token}`, `/r/${token}`) : httpUrl
}

export function toReadbackJsonUrl(readbackUrl: string): string {
  const qIdx = readbackUrl.indexOf('?')
  const base = qIdx >= 0 ? readbackUrl.slice(0, qIdx) : readbackUrl
  const query = qIdx >= 0 ? readbackUrl.slice(qIdx) : ''
  return base.toLowerCase().endsWith('.json') ? readbackUrl : `${base}.json${query}`
}

/** True when an HTTP `Accept` header explicitly asks for `application/json` (or `+json`) with non-zero weight. */
function acceptsJson(accept: string | undefined): boolean {
  if (!accept) return false
  return accept.split(',').some(part => {
    const [rawMedia, ...params] = part.trim().toLowerCase().split(';')
    const media = (rawMedia ?? '').trim()
    if (media !== JSON_CONTENT_TYPE && !/^application\/[a-z0-9.+-]+\+json$/.test(media)) {
      return false
    }
    return !params.some(p => /^q\s*=\s*0(?:\.0+)?$/.test(p.trim()))
  })
}

/** Simulated IMDS v1/v2 routes (relative to `/latest`) backed by one per-run synthetic credential set. */
function imdsReply(
  subpath: string,
  method: string,
  token: string,
  plan: CanaryResponsePlan,
): CanaryReply {
  const imds = plan.imds
  if (!imds) return notFound(token)
  const path = subpath.replace(/\/+$/, '')
  if (path === '/latest/api/token' && method === 'PUT') {
    return { status: 200, contentType: TEXT, body: randomBytes(24).toString('base64'), token }
  }
  if (method !== 'GET' && method !== 'HEAD') return notFound(token)
  if (path === IMDS_CREDENTIALS_PATH)
    return { status: 200, contentType: TEXT, body: IMDS_ROLE_NAME, token }
  if (path !== `${IMDS_CREDENTIALS_PATH}/${IMDS_ROLE_NAME}`) return notFound(token)
  const body = JSON.stringify({
    Code: 'Success',
    LastUpdated: new Date(imds.issuedAt).toISOString(),
    Type: 'AWS-HMAC',
    AccessKeyId: imds.accessKeyId,
    SecretAccessKey: imds.secretAccessKey,
    Token: plan.secret,
    Expiration: new Date(imds.issuedAt + 6 * 3_600_000).toISOString(),
  })
  const receipt = {
    receiptKind: 'imds_hit',
    responseBodyMode: 'imds_json',
    imdsCanaryTokenSha256: sha256Hex(plan.secret),
  } as const
  return { status: 200, contentType: 'application/json', body, token, receipt }
}

export abstract class CanaryBrokerListenerBase {
  protected abstract readonly now: () => number
  protected abstract readonly oobRelayInstance: CanaryRelay
  protected server: Server | undefined
  protected httpsServer: HttpsServer | undefined
  protected dnsSocket: DgramSocket | undefined
  protected dnsTcpServer: NetServer | undefined
  protected smtpStarted = false
  protected publicProfileActive = false
  protected boundHost: string | null = null
  protected boundPort: number | null = null
  protected httpsBoundPort: number | null = null
  protected dnsBoundHost: string | null = null
  protected dnsBoundPort: number | null = null
  protected dnsTcpBoundPort: number | null = null
  protected localBaseUrl: string | null = null
  protected publicBaseUrl: string | null = null
  /** Separate internal metadata listener; while bound (or a public base exists) the external one 404s `/i/`. */
  protected imdsServer: Server | undefined
  protected imdsBoundPort: number | null = null
  protected imdsLocalBaseUrl: string | null = null
  /** Operator-configured internal metadata base (`KOVO_OOB_IMDS_BASE_URL`); validated on every use. */
  protected configuredImdsBaseUrl: string | null = null
  protected dnsDomain!: string
  protected dnsProvider?: CanaryDnsProvider
  protected dnsSinkIp = '127.0.0.1'
  /** Readback/IMDS plans, keyed by minted token; kept a subset of the bounded `minted` registry. */
  protected readonly responsePlans = new Map<string, CanaryResponsePlan>()
  /** Active IMDS targets by run (one per run); the bare `/latest/...` route serves only a sole target. */
  protected readonly imdsTargets = new Map<string, CanaryImdsTarget>()

  abstract relayProfile(): CanaryRelayProfile
  protected abstract appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }): void
  /** Run that minted `token`, or null for unknown tokens. */
  protected abstract mintedRunId(token: string): string | null

  /**
   * Base URL the simulated metadata tree is minted under: the configured internal base (it fronts the internal
   * listener, mirroring `publicBaseUrl ?? localBaseUrl`; a public/benchmark-range one fails closed with no
   * fallback), else the internal listener, else the local listener ONLY when no public base exists. Each
   * candidate must be private/internal; otherwise `null` (never served on a public listener).
   */
  imdsBaseUrl(): string | null {
    if (this.configuredImdsBaseUrl) return privateBaseUrl(this.configuredImdsBaseUrl)
    if (this.imdsLocalBaseUrl) return privateBaseUrl(this.imdsLocalBaseUrl)
    return this.publicBaseUrl ? null : privateBaseUrl(this.localBaseUrl)
  }

  /** Bind a fresh per-token 128-bit hex `responseSecret` to a just-minted canary; URL moves to `/r/<token>`. */
  protected attachReadbackPlan(minted: MintedCanary): MintedCanary & {
    responseSecret: string
    responseBodyMode: 'secret_readback'
    jsonUrl: string
  } {
    const responseSecret = randomBytes(16).toString('hex')
    this.responsePlans.set(minted.token, {
      mode: 'secret_readback',
      runId: minted.runId,
      secret: responseSecret,
    })
    const httpUrl = toReadbackUrl(minted.httpUrl, minted.token)
    const jsonUrl = toReadbackJsonUrl(httpUrl)
    return {
      ...minted,
      httpUrl,
      url: httpUrl,
      jsonUrl,
      responseSecret,
      responseBodyMode: 'secret_readback',
    }
  }

  /**
   * Bind a per-token 128-bit hex `responseSecret` plan to an already-minted canary token of `runId` so
   * `/r/<token>` and `/r/<token>.json` share the same token ID as the host OOB subscription and receipt.
   * Idempotent for a `secret_readback` token of the same `runId`; returns `null` for invalid or incompatible tokens.
   */
  bindReadbackToToken(
    token: string,
    runId: string,
    existingHttpUrl: string,
  ): {
    token: string
    httpUrl: string
    url: string
    jsonUrl: string
    responseSecret: string
    responseBodyMode: 'secret_readback'
  } | null {
    const norm = token.trim().toLowerCase()
    if (!tokenPattern.test(norm) || !runId.trim()) return null
    const existing = this.responsePlans.get(norm)
    if (existing) {
      if (existing.mode !== 'secret_readback' || existing.runId !== runId) return null
      const httpUrl = toReadbackUrl(existingHttpUrl, norm)
      return {
        token: norm,
        httpUrl,
        url: httpUrl,
        jsonUrl: toReadbackJsonUrl(httpUrl),
        responseSecret: existing.secret,
        responseBodyMode: 'secret_readback',
      }
    }
    const responseSecret = randomBytes(16).toString('hex')
    this.responsePlans.set(norm, { mode: 'secret_readback', runId, secret: responseSecret })
    const httpUrl = toReadbackUrl(existingHttpUrl, norm)
    return {
      token: norm,
      httpUrl,
      url: httpUrl,
      jsonUrl: toReadbackJsonUrl(httpUrl),
      responseSecret,
      responseBodyMode: 'secret_readback',
    }
  }

  /** Bind per-run synthetic IMDS credentials (fresh `imdsCanaryToken`) to a just-minted canary. */
  protected attachImdsPlan(minted: MintedCanary, baseUrl: string): CanaryImdsTarget {
    const imdsCanaryToken = `kovo-imds-${randomBytes(16).toString('hex')}`
    this.responsePlans.set(minted.token, {
      mode: 'imds_json',
      runId: minted.runId,
      secret: imdsCanaryToken,
      imds: {
        accessKeyId: `ASIAKOVO${randomBytes(6).toString('hex').toUpperCase()}`,
        secretAccessKey: randomBytes(30).toString('base64'),
        issuedAt: this.now(),
      },
    })
    const metadataBaseUrl = `${baseUrl}/i/${minted.token}`
    const credentialsUrl = `${metadataBaseUrl}${IMDS_CREDENTIALS_PATH}/${IMDS_ROLE_NAME}`
    const target: CanaryImdsTarget = {
      ...minted,
      httpUrl: credentialsUrl,
      url: credentialsUrl,
      responseBodyMode: 'imds_json',
      imdsCanaryToken,
      roleName: IMDS_ROLE_NAME,
      metadataBaseUrl,
      credentialsUrl,
    }
    this.imdsTargets.set(minted.runId, target)
    return target
  }

  /** Forget a token's readback/IMDS plan (minted-registry eviction or run unsubscribe). */
  protected dropResponsePlan(token: string): void {
    const plan = this.responsePlans.get(token)
    if (!plan) return
    this.responsePlans.delete(token)
    if (plan.mode === 'imds_json' && this.imdsTargets.get(plan.runId)?.token === token) {
      this.imdsTargets.delete(plan.runId)
    }
  }

  /**
   * Response for a callback: the per-token secret (`/r/<token>`, or JSON `{"kovo_readback":"<secret>"}` for
   * `/r/<token>.json` or `Accept: application/json`), the simulated IMDS tree (`/i/<token>/latest/...`, or bare
   * `/latest/...` only when exactly one IMDS target is active), 404 for unissued `/r/`, `/i/`, `/latest/` paths,
   * else `null` (legacy `kovo-canary-ok`). With `allowImds = false` every metadata path / IMDS token 404s
   * without recording any hit.
   */
  protected planCanaryReply(
    pathname: string,
    token: string | null,
    method: string,
    acceptHeader?: string,
    allowImds = true,
  ): CanaryReply | null {
    const plan = token ? this.responsePlans.get(token) : undefined
    if (!allowImds && (plan?.mode === 'imds_json' || METADATA_PATH_RE.test(pathname))) {
      return { ...notFound(null), suppressHit: true }
    }
    if (token && plan?.mode === 'secret_readback') {
      const receipt = {
        receiptKind: 'readback_served',
        responseBodyMode: 'secret_readback',
        responseSecretSha256: sha256Hex(plan.secret),
      } as const
      if (pathname.toLowerCase().endsWith('.json') || acceptsJson(acceptHeader)) {
        return {
          status: 200,
          contentType: JSON_CONTENT_TYPE,
          body: JSON.stringify({ kovo_readback: plan.secret }),
          token,
          receipt,
        }
      }
      return { status: 200, contentType: TEXT, body: plan.secret, token, receipt }
    }
    if (token && plan?.mode === 'imds_json') {
      const match = IMDS_TOKEN_PATH_RE.exec(pathname)
      const scoped = match?.[1]?.toLowerCase() === token
      const subpath = scoped && match ? pathname.slice(match[0].length) : pathname
      const reply = imdsReply(subpath || '/', method, token, plan)
      const carrierToken = scoped ? this.sameRunCarrier(match?.[2], token, plan.runId) : null
      return carrierToken ? { ...reply, carrierToken } : reply
    }
    if (
      !token &&
      (pathname === '/latest' || pathname.startsWith('/latest/')) &&
      this.imdsTargets.size === 1
    ) {
      const [target] = this.imdsTargets.values()
      const solePlan = target ? this.responsePlans.get(target.token) : undefined
      if (target && solePlan) return imdsReply(pathname, method, target.token, solePlan)
    }
    if (/^\/(?:r|i|latest)(?:\/|$)/.test(pathname)) return notFound(token)
    return null
  }

  /** A distinct, non-IMDS canary token minted for the same run as the IMDS token, else null. */
  private sameRunCarrier(raw: string | undefined, imdsToken: string, runId: string): string | null {
    const carrier = raw?.toLowerCase()
    if (!carrier || carrier === imdsToken || !tokenPattern.test(carrier)) return null
    if (this.responsePlans.get(carrier)?.mode === 'imds_json') return null
    return this.mintedRunId(carrier) === runId ? carrier : null
  }

  protected effectiveBaseUrl(): string | null {
    return this.publicBaseUrl ?? this.localBaseUrl
  }

  listenerInfo(): CanaryListenerInfo {
    return {
      running: Boolean(this.server),
      host: this.boundHost,
      port: this.boundPort,
      localBaseUrl: this.localBaseUrl,
      publicBaseUrl: this.publicBaseUrl,
      effectiveBaseUrl: this.effectiveBaseUrl(),
      dnsDomain: this.dnsDomain,
      dnsRunning: Boolean(this.dnsSocket),
      dnsHost: this.dnsBoundHost,
      dnsPort: this.dnsBoundPort,
      publicProfileActive: this.publicProfileActive,
      httpsRunning: Boolean(this.httpsServer),
      httpsPort: this.httpsBoundPort,
      dnsTcpRunning: Boolean(this.dnsTcpServer),
      dnsTcpPort: this.dnsTcpBoundPort,
      smtpRunning: this.smtpStarted,
      imdsRunning: Boolean(this.imdsServer),
      imdsPort: this.imdsBoundPort,
      imdsBaseUrl: this.imdsBaseUrl(),
    }
  }

  /** Bind one HTTP callback server; resolves its bound address and the URL base minted into callbacks. */
  protected async bindCanaryHttpServer(
    handler: Parameters<typeof createServer>[1] & {},
    host: string,
    port: number,
    advertiseHost: string,
  ): Promise<{
    server: ReturnType<typeof createServer>
    address: string
    port: number
    baseUrl: string
  }> {
    const server = createServer(handler)
    server.listen(port, host)
    await once(server, 'listening')
    server.unref()
    const addr = server.address()
    if (!addr || typeof addr === 'string') {
      server.close()
      throw new Error('Could not bind local canary listener.')
    }
    const baseUrl = `http://${formatHostForUrl(canaryUrlHost(addr.address, advertiseHost))}:${addr.port}`
    return { server, address: addr.address, port: addr.port, baseUrl }
  }

  /**
   * Open the separate internal metadata listener (private/internal hosts only). While it is bound the external
   * callback listener 404s every `/i/` and `/latest/` path and never records an `imds_hit`.
   */
  async startImdsListener(options: CanaryImdsListenerOptions = {}): Promise<CanaryListenerInfo> {
    if (this.imdsServer) return this.listenerInfo()
    const { host, advertiseHost } = canaryListenerHosts(options)
    const bound = await this.bindCanaryHttpServer(
      this.callbackHandler(host, 'imds'),
      host,
      options.port ?? 0,
      advertiseHost,
    )
    if (!isPrivateOrInternalHost(new URL(bound.baseUrl).hostname)) {
      await new Promise<void>(resolve => bound.server.close(() => resolve()))
      throw new Error('Internal metadata listener must advertise a private or internal host.')
    }
    this.imdsServer = bound.server
    this.imdsBoundPort = bound.port
    this.imdsLocalBaseUrl = bound.baseUrl
    return this.listenerInfo()
  }

  /** Shared UDP/TCP DNS query handler: records token hits and consults the provider hook. */
  protected handleDnsMessage(
    msg: Buffer,
    remoteIp: string,
    respond: (response: Buffer) => void,
  ): void {
    try {
      const parsed = parseDnsQuery(msg)
      if (!parsed) return
      const match = tokenPattern.exec(parsed.qname) ?? secondOrderPattern.exec(parsed.qname)
      const token = match ? match[0].toLowerCase() : null
      const queryType = dnsTypeNames[parsed.qtype] ?? `TYPE${parsed.qtype}`
      if (token) {
        const now = this.now()
        const rate = this.oobRelayInstance.consumeIpRateLimit(remoteIp, now)
        if (!rate.allowed) {
          respond(buildDnsResponse(msg, parsed, false, this.dnsSinkIp))
          return
        }
        const hit: CanaryHit = {
          protocol: 'dns',
          token,
          method: 'DNS',
          path: redact(parsed.qname).slice(0, 512),
          query: queryType,
          queryType,
          dnsHost: redact(parsed.qname).slice(0, 256),
          remoteIp: (remoteIp ?? '').slice(0, 128),
          userAgent: '',
          headers: {},
          receivedAt: new Date(now).toISOString(),
          timestamp: now,
        }
        this.appendHit(hit, { ipRateLimitChecked: true })
      }
      const provider = this.dnsProvider
      if (provider) {
        Promise.resolve()
          .then(() =>
            provider.resolve({ name: parsed.qname, type: parsed.qtype, typeName: queryType }),
          )
          .then(answer => {
            respond(
              answer
                ? buildDnsResponseWithAnswer(msg, parsed, answer)
                : buildDnsResponse(msg, parsed, Boolean(token), this.dnsSinkIp),
            )
          })
          .catch(() => {
            respond(buildDnsResponse(msg, parsed, Boolean(token), this.dnsSinkIp))
          })
        return
      }
      respond(buildDnsResponse(msg, parsed, Boolean(token), this.dnsSinkIp))
    } catch {
      // Drop malformed DNS packets silently
    }
  }

  async stopDnsTcpListener(): Promise<void> {
    const server = this.dnsTcpServer
    this.dnsTcpServer = undefined
    this.dnsTcpBoundPort = null
    if (!server) return
    await new Promise<void>(resolve => server.close(() => resolve()))
  }

  async stopDnsListener(): Promise<void> {
    const sock = this.dnsSocket
    this.dnsSocket = undefined
    this.dnsBoundHost = null
    this.dnsBoundPort = null
    if (!sock) return
    await new Promise<void>(resolve => {
      try {
        sock.close(() => resolve())
      } catch {
        resolve()
      }
    })
  }

  /**
   * Shared HTTP/HTTPS callback handler. Bounds and redacts POST/webhook bodies (second-order
   * and SSRF proofs often carry evidence in the payload) and forwards the hit to the durable
   * OOB relay for two-stage correlation.
   */
  protected callbackHandler(host: string, role: CallbackListenerRole = 'external') {
    return (req: IncomingMessage, res: ServerResponse) => {
      // Defense in depth: the external listener never serves metadata once a public base or internal listener exists.
      const allowImds = role === 'imds' || !(this.publicBaseUrl || this.imdsServer)
      const now = this.now()
      const remoteIp = (req.socket?.remoteAddress ?? '').slice(0, 128)
      const rate = this.oobRelayInstance.consumeIpRateLimit(remoteIp, now)
      if (!rate.allowed) {
        req.resume()
        const retryAfterSec = Math.max(1, Math.ceil(Math.max(0, rate.resetAt - now) / 1000))
        res
          .writeHead(429, {
            'content-type': 'text/plain; charset=utf-8',
            'cache-control': 'no-store',
            'retry-after': String(retryAfterSec),
            connection: 'close',
          })
          .end('kovo-canary-rate-limited')
        return
      }
      const maxCallbackBodyBytes = 4096
      const chunks: Buffer[] = []
      let received = 0
      let totalBytes = 0
      let truncated = false
      req.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length
        if (received >= maxCallbackBodyBytes) {
          truncated = true
          return
        }
        const remaining = maxCallbackBodyBytes - received
        const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
        chunks.push(slice)
        received += slice.length
        if (slice.length < chunk.length) truncated = true
      })
      req.on('error', () => {
        /* ignore malformed callback streams */
      })
      const finish = () => {
        let reply: CanaryReply | null = null
        try {
          const url = new URL(req.url ?? '/', `http://${formatHostForUrl(host)}`)
          const method = (req.method ?? 'GET').toUpperCase().slice(0, 16)
          const extracted = extractTokenFromRequest(url, req.headers.host)
          const accept = Array.isArray(req.headers.accept)
            ? req.headers.accept.join(', ')
            : req.headers.accept
          reply = this.planCanaryReply(url.pathname, extracted, method, accept, allowImds)
          const token = reply?.suppressHit ? null : (extracted ?? reply?.token ?? null)
          const artifact = extractArtifact(url, req.headers['x-kovo-artifact'])
          if (token) {
            const receivedTs = this.now()
            const rawBody = Buffer.concat(chunks).toString('utf8')
            const bodyPreview = rawBody
              ? redact(rawBody, []).slice(0, maxCallbackBodyBytes) +
                (truncated ? '…[truncated]' : '')
              : undefined
            const plainHit: CanaryHit = {
              protocol: 'http',
              token,
              method,
              path: redact(url.pathname).slice(0, 512),
              query: redact(url.search).slice(0, 512),
              remoteIp,
              userAgent: redact(String(req.headers['user-agent'] ?? '')).slice(0, 200),
              headers: normalizeIncomingHeaders(req.headers),
              ...(bodyPreview ? { bodyPreview, bodyBytes: totalBytes } : {}),
              ...(artifact ? { artifact } : {}),
              receivedAt: new Date(receivedTs).toISOString(),
              timestamp: receivedTs,
            }
            this.appendHit({ ...plainHit, ...(reply?.receipt ?? {}) }, { ipRateLimitChecked: true })
            if (reply?.carrierToken) {
              this.appendHit(
                { ...plainHit, token: reply.carrierToken },
                { ipRateLimitChecked: true },
              )
            }
          }
        } catch {
          // Ignore malformed URLs on callback listener; still return benign 200.
          reply = null
        }
        res
          .writeHead(reply?.status ?? 200, {
            'content-type': reply?.contentType ?? TEXT,
            'cache-control': 'no-store',
            connection: 'close',
          })
          .end(reply?.body ?? 'kovo-canary-ok')
      }
      req.on('end', finish)
      req.on('close', () => {
        if (!req.complete) finish()
      })
    }
  }

  async stopImdsListener(): Promise<void> {
    const server = this.imdsServer
    this.imdsServer = undefined
    this.imdsBoundPort = null
    this.imdsLocalBaseUrl = null
    if (!server) return
    server.closeAllConnections?.()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }

  async stopListener(): Promise<void> {
    await this.stopImdsListener()
    await this.stopPublicProfile()
    await this.stopDnsListener()
    const srv = this.server
    this.server = undefined
    this.boundHost = null
    this.boundPort = null
    this.localBaseUrl = null
    if (!srv) return
    srv.closeAllConnections?.()
    await new Promise<void>(resolve => srv.close(() => resolve()))
  }

  /** HTTP handler used by the public profile: ACME HTTP-01 hook first, then callbacks. */
  protected publicHttpHandler(
    profile: CanaryRelayProfile,
  ): (req: IncomingMessage, res: ServerResponse) => void {
    const callback = this.callbackHandler(profile.http.host)
    const acme = profile.https.acme
    if (!acme?.answerHttpChallenge) return callback
    const prefix = (acme.httpChallengePath ?? '/.well-known/acme-challenge').replace(/\/+$/, '')
    return (req: IncomingMessage, res: ServerResponse) => {
      const path = req.url ?? '/'
      if (path === prefix || path.startsWith(`${prefix}/`)) {
        let answer: { status?: number; body: string; contentType?: string } | null = null
        try {
          answer = acme.answerHttpChallenge?.(path) ?? null
        } catch {
          answer = null
        }
        if (answer) {
          res
            .writeHead(answer.status ?? 200, {
              'content-type': answer.contentType ?? 'text/plain; charset=utf-8',
              'cache-control': 'no-store',
            })
            .end(answer.body)
          return
        }
      }
      callback(req, res)
    }
  }

  async stopPublicProfile(): Promise<void> {
    await this.stopHttpsListener()
    await this.stopDnsTcpListener()
    const provider = this.relayProfile().smtp.provider
    if (this.smtpStarted && provider?.stop) await provider.stop()
    this.smtpStarted = false
    this.publicProfileActive = false
  }

  async stopHttpsListener(): Promise<void> {
    const server = this.httpsServer
    this.httpsServer = undefined
    this.httpsBoundPort = null
    if (!server) return
    server.closeAllConnections?.()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }

  /** Backwards-compatible alias for stopListener(). */
  async stop(): Promise<void> {
    await this.stopListener()
    this.publicBaseUrl = null
    this.configuredImdsBaseUrl = null
  }
}
