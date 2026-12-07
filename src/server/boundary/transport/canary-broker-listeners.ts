/**
 * `CanaryBroker` listener layer: bound HTTP/HTTPS/DNS listener state, the shared DNS and HTTP
 * callback handlers, and listener teardown. Listener start-up (env-driven binding) stays in the
 * `canary-broker.ts` facade.
 */
import type { Socket as DgramSocket } from 'node:dgram'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import type { Server as HttpsServer } from 'node:https'
import type { Server as NetServer } from 'node:net'
import { createHash, randomBytes } from 'node:crypto'
import { redact } from '../../redact.ts'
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
  /** Owned `prove.oob` handle token carried inside an IMDS URL (gets its own plain callback hit). */
  carriedToken?: string
  receipt?: Pick<
    CanaryHit,
    'receiptKind' | 'responseBodyMode' | 'responseSecretSha256' | 'imdsCanaryTokenSha256'
  >
}

const IMDS_ROLE_NAME = 'kovo-lab-role'
const IMDS_CREDENTIALS_PATH = '/latest/meta-data/iam/security-credentials'
const TEXT = 'text/plain; charset=utf-8'
const JSON_CONTENT_TYPE = 'application/json'
const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex')
const notFound = (token: string | null): CanaryReply => ({
  status: 404,
  contentType: TEXT,
  body: 'not found',
  token,
})

/** Single-URL carrier: `/i/<imdsToken>/<handleToken>/latest/...` also attributes the owned `prove.oob` handle. */
const IMDS_CARRIED_HANDLE_RE = /^\/(kovo-canary-[a-f0-9]{24})(?=\/latest(?:\/|$))/i

function splitImdsCarrier(subpath: string): { subpath: string; carriedToken: string | null } {
  const m = IMDS_CARRIED_HANDLE_RE.exec(subpath)
  if (!m?.[1]) return { subpath, carriedToken: null }
  return { subpath: subpath.slice(m[0].length), carriedToken: m[1].toLowerCase() }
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
  protected server?: Server
  protected httpsServer?: HttpsServer
  protected dnsSocket?: DgramSocket
  protected dnsTcpServer?: NetServer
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
  protected dnsDomain!: string
  protected dnsProvider?: CanaryDnsProvider
  protected dnsSinkIp = '127.0.0.1'
  /** Readback/IMDS plans, keyed by minted token; kept a subset of the bounded `minted` registry. */
  protected readonly responsePlans = new Map<string, CanaryResponsePlan>()
  /** Active IMDS targets by run (one per run); the bare `/latest/...` route serves only a sole target. */
  protected readonly imdsTargets = new Map<string, CanaryImdsTarget>()

  abstract relayProfile(): CanaryRelayProfile
  protected abstract appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }): void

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
  protected attachImdsPlan(minted: MintedCanary): CanaryImdsTarget {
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
    const metadataBaseUrl = minted.httpUrl.replace(`/c/${minted.token}`, `/i/${minted.token}`)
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
   * else `null` (legacy `kovo-canary-ok`).
   */
  protected planCanaryReply(
    pathname: string,
    token: string | null,
    method: string,
    acceptHeader?: string,
  ): CanaryReply | null {
    const plan = token ? this.responsePlans.get(token) : undefined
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
      const prefix = `/i/${token}`
      const subpath = pathname.toLowerCase().startsWith(prefix)
        ? pathname.slice(prefix.length)
        : pathname
      const carrier = splitImdsCarrier(subpath)
      const reply = imdsReply(carrier.subpath || '/', method, token, plan)
      return carrier.carriedToken && carrier.carriedToken !== token
        ? { ...reply, carriedToken: carrier.carriedToken }
        : reply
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
    }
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
  protected callbackHandler(host: string) {
    return (req: IncomingMessage, res: ServerResponse) => {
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
          reply = this.planCanaryReply(url.pathname, extracted, method, accept)
          const token = extracted ?? reply?.token ?? null
          const artifact = extractArtifact(url, req.headers['x-kovo-artifact'])
          if (token) {
            const receivedTs = this.now()
            const rawBody = Buffer.concat(chunks).toString('utf8')
            const bodyPreview = rawBody
              ? redact(rawBody, []).slice(0, maxCallbackBodyBytes) +
                (truncated ? '…[truncated]' : '')
              : undefined
            const hit: CanaryHit = {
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
              ...(reply?.receipt ?? {}),
              receivedAt: new Date(receivedTs).toISOString(),
              timestamp: receivedTs,
            }
            this.appendHit(hit, { ipRateLimitChecked: true })
            if (reply?.carriedToken) {
              const {
                receiptKind: _k,
                responseBodyMode: _m,
                responseSecretSha256: _r,
                imdsCanaryTokenSha256: _i,
                ...plain
              } = hit
              this.appendHit({ ...plain, token: reply.carriedToken }, { ipRateLimitChecked: true })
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

  async stopListener(): Promise<void> {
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
  }
}
