/**
 * `CanaryBroker` listener layer: bound HTTP/HTTPS/DNS listener state, the shared DNS and HTTP
 * callback handlers, and listener teardown. Listener start-up (env-driven binding) stays in the
 * `canary-broker.ts` facade.
 */
import type { Socket as DgramSocket } from 'node:dgram'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import type { Server as HttpsServer } from 'node:https'
import type { Server as NetServer } from 'node:net'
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
  CanaryListenerInfo,
  CanaryRelay,
  CanaryRelayProfile,
} from './canary-broker-types.ts'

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

  abstract relayProfile(): CanaryRelayProfile
  protected abstract appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }): void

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
        try {
          const url = new URL(req.url ?? '/', `http://${formatHostForUrl(host)}`)
          const token = extractTokenFromRequest(url, req.headers.host)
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
              method: (req.method ?? 'GET').toUpperCase().slice(0, 16),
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
            this.appendHit(hit, { ipRateLimitChecked: true })
          }
        } catch {
          // Ignore malformed URLs on callback listener; still return benign 200.
        }
        res
          .writeHead(200, {
            'content-type': 'text/plain; charset=utf-8',
            'cache-control': 'no-store',
            connection: 'close',
          })
          .end('kovo-canary-ok')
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
