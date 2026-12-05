/**
 * Request-broker batch / race-burst execution and recon inspection (public root, DNS, TLS) layer.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { randomBytes } from 'node:crypto'
import { resolve4, resolve6, resolveCname, resolveNs, resolveTxt } from 'node:dns/promises'
import type { IncomingHttpHeaders } from 'node:http'
import { connect as tlsConnect } from 'node:tls'
import { defaultMaxRpsPerOrigin, referrerPolicies } from '../../../domain.ts'
import ipaddr from 'ipaddr.js'
import { EgressGateway, isMetadataOrLinkLocalAddress } from '../egress/gateway.ts'
import type { NamedSecret } from '../../redact.ts'
import { classifyTargetClass } from '../../target-load-policy.ts'
import { extractTlsMetadata, RaceBarrier } from './transport.ts'
import { withAbort } from './wire-helpers.ts'
import { isBehavioralIdentityCookie } from '../identity/cookie-ablation.ts'
import { resolveGrantMaxRps } from './broker-admission.ts'
import { BrokerHttpBase } from './broker-http.ts'
import {
  BrokerCircuitOpen, BrokerDenied, type BrokerExchangeResult, type BrokerHttpRequest, type PublicAddress,
  type PublicObservation, type RawHttpResponse, routeTemplateForPath, type SetCookieSummary, type TlsMetadata,
} from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'

export interface RaceBurstSummary {
  total: number
  statuses: number[]
  statusCounts: Record<string, number>
  distinctBodies: number
  minDurationMs: number
  maxDurationMs: number
  spreadMs: number
}

export interface BrokerRaceBurstResult {
  results: BrokerExchangeResult[]
  summary: RaceBurstSummary
}

export interface DnsDanglingHint {
  provider: string
  cname: string
}

export interface DnsInspectionResult {
  origin: string
  hostname: string
  a: string[]
  aaaa: string[]
  cname: string[]
  txt: string[]
  ns: string[]
  nxdomain: boolean
  danglingNoIp: boolean
  danglingHints: DnsDanglingHint[]
  durationMs: number
}

export interface TlsInspectionResult {
  origin: string
  hostname: string
  resolvedIp: string
  port: number
  tls: TlsMetadata
  durationMs: number
}

export type DnsRecordResolver = (hostname: string, signal: AbortSignal) => Promise<{
  a: string[]
  aaaa: string[]
  cname: string[]
  txt: string[]
  ns: string[]
  nxdomain: boolean
}>

export type TlsInspector = (
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
) => Promise<TlsMetadata>

function header(headers: IncomingHttpHeaders, key: string): string | undefined {
  const value = headers[key]
  return Array.isArray(value) ? value.join(', ') : value
}

function referrerPolicy(value: string | undefined): PublicObservation['referrerPolicy'] {
  if (value === undefined) return 'absent'
  if (value.includes('"')) return 'unrecognized'
  const tokens = value.split(',').map(token => token.trim())
  return tokens.findLast((token): token is typeof referrerPolicies[number] =>
    referrerPolicies.some(policy => policy === token)) ?? 'unrecognized'
}

function contentSecurityPolicy(headers: IncomingHttpHeaders): PublicObservation['contentSecurityPolicy'] {
  const enforced = header(headers, 'content-security-policy')
  const reportOnly = header(headers, 'content-security-policy-report-only')
  if (enforced !== undefined) return enforced.trim() ? 'enforced' : 'unrecognized'
  if (reportOnly !== undefined) return reportOnly.trim() ? 'report-only' : 'unrecognized'
  return 'absent'
}

function frameProtection(headers: IncomingHttpHeaders): PublicObservation['frameProtection'] {
  const csp = header(headers, 'content-security-policy')
  const xfo = header(headers, 'x-frame-options')
  const frameAncestors = Boolean(csp && /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(csp))
  const validXfo = Boolean(xfo && /^(?:deny|sameorigin)\s*$/i.test(xfo.split(',', 1)[0]))
  if (frameAncestors && validXfo) return 'both'
  if (frameAncestors) return 'csp-frame-ancestors'
  if (validXfo) return 'x-frame-options'
  if (xfo !== undefined) return 'unrecognized'
  return 'absent'
}

function serverDisclosure(headers: IncomingHttpHeaders): PublicObservation['serverDisclosure'] {
  if (header(headers, 'x-powered-by')) return 'technology'
  const server = header(headers, 'server')?.trim()
  if (!server) return 'absent'
  return /(?:\d|\/|next|express|php|asp\.net|nginx|apache)/i.test(server) ? 'technology' : 'generic'
}

function corsPolicy(headers: IncomingHttpHeaders, requestOrigin?: string): PublicObservation['corsPolicy'] | undefined {
  const acao = header(headers, 'access-control-allow-origin')?.trim()
  const acac = header(headers, 'access-control-allow-credentials')?.trim().toLowerCase() === 'true'
  if (!acao) return undefined
  if (acao === '*') return 'wildcard'
  if (requestOrigin && acao === requestOrigin) {
    return acac ? 'reflected-origin-with-credentials' : 'reflected-origin'
  }
  return 'restricted'
}

export function parseSetCookies(headers: IncomingHttpHeaders): SetCookieSummary[] {
  const raw = headers['set-cookie']
  if (!raw) return []
  const items = Array.isArray(raw) ? raw : [raw]
  // kovo-cap: render:Set-Cookie summary window of the PublicObservation report (not a frontier)
  return items.slice(0, 32).map(cookie => {
    const parts = cookie.split(';')
    const name = parts[0]?.split('=', 1)[0]?.trim() || 'cookie'
    const attrs = parts.slice(1).map(p => p.trim())
    const secure = attrs.some(a => /^secure$/i.test(a))
    const httpOnly = attrs.some(a => /^httponly$/i.test(a))
    const sameSiteAttr = attrs.find(a => /^samesite=/i.test(a))
    const sameSite = sameSiteAttr ? sameSiteAttr.split('=', 2)[1]?.trim() ?? null : null
    return { name: name.slice(0, 128), secure, httpOnly, sameSite }
  })
}

function sessionCookiePolicy(headers: IncomingHttpHeaders): PublicObservation['sessionCookiePolicy'] | undefined {
  const cookies = parseSetCookies(headers)
  if (!cookies.length) return undefined
  // Behavioral, name-agnostic: a Set-Cookie is identity-bearing when its value is high-entropy or JWT-shaped.
  const raw = ([] as string[]).concat(headers['set-cookie'] ?? [])
  const sessionCookies = cookies.filter((_c, i) => isBehavioralIdentityCookie(raw[i]?.split(';', 1)[0]?.split('=').slice(1).join('=') ?? ''))
  if (!sessionCookies.length) return 'none'
  const allSecure = sessionCookies.every(c => c.secure)
  const allHttpOnly = sessionCookies.every(c => c.httpOnly)
  if (allSecure && allHttpOnly) return 'secure-httponly'
  if (allSecure) return 'secure-only'
  return 'insecure'
}

async function defaultDnsRecordResolver(hostname: string, signal: AbortSignal) {
  const safe = async <T>(fn: () => Promise<T>, fallback: T): Promise<{ value: T; nxdomain: boolean }> => {
    try {
      const value = await withAbort(fn(), signal)
      return { value, nxdomain: false }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code
      return { value: fallback, nxdomain: code === 'ENOTFOUND' || code === 'NXDOMAIN' }
    }
  }
  const [aRes, aaaaRes, cnameRes, txtRes, nsRes] = await Promise.all([
    safe(() => resolve4(hostname), [] as string[]),
    safe(() => resolve6(hostname), [] as string[]),
    safe(() => resolveCname(hostname), [] as string[]),
    safe(() => resolveTxt(hostname), [] as string[][]),
    safe(() => resolveNs(hostname), [] as string[]),
  ])
  // kovo-cap: render:TXT record window of the DnsInspectionResult report (not a frontier)
  const txt = txtRes.value.map(chunks => chunks.join('')).slice(0, 64)
  const hasAny = aRes.value.length > 0 || aaaaRes.value.length > 0 || cnameRes.value.length > 0 || txt.length > 0 || nsRes.value.length > 0
  const nxdomain = !hasAny && (aRes.nxdomain || cnameRes.nxdomain)
  return {
    a: aRes.value.slice(0, 32),
    aaaa: aaaaRes.value.slice(0, 32),
    cname: cnameRes.value.slice(0, 32),
    txt,
    ns: nsRes.value.slice(0, 32),
    nxdomain,
  }
}

function defaultTlsInspector(url: URL, address: PublicAddress, signal: AbortSignal): Promise<TlsMetadata> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason)
      return
    }
    const port = url.port ? Number(url.port) : 443
    // rejectUnauthorized: false ONLY for read-only TLS certificate inspection (zero HTTP bytes sent)
    // so expired, self-signed, or SAN-mismatched certificates can be inspected and reported honestly.
    const socket = tlsConnect({
      host: address.address,
      port,
      servername: url.hostname,
      rejectUnauthorized: false,
    })
    let settled = false
    const finish = (err?: unknown, metadata?: TlsMetadata) => {
      if (settled) return
      settled = true
      signal.removeEventListener('abort', onAbort)
      socket.destroy()
      if (err) reject(err)
      else resolve(metadata!)
    }
    const onAbort = () => finish(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('secureConnect', () => {
      try {
        const meta = extractTlsMetadata(socket, url.hostname)
        finish(undefined, meta)
      } catch (err) {
        finish(err)
      }
    })
    socket.once('error', err => finish(err))
  })
}

export function observed(
  origin: string,
  url: URL,
  response: RawHttpResponse,
  source: PublicObservation['source'],
  requestOriginHeader?: string,
): PublicObservation {
  const transport = header(response.headers, 'strict-transport-security') ?? ''
  const ages = transport.split(';').filter(directive => /^\s*max-age\s*(?:=|$)/i.test(directive))
  const parsed = ages.length === 1 ? ages[0].match(/^\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*$/i) : null
  const maxAge = parsed ? Number(parsed[1] ?? parsed[2]) : NaN
  const rawType = header(response.headers, 'content-type')?.split(';', 1)[0].trim().toLowerCase() ?? ''
  const typeOptions = header(response.headers, 'x-content-type-options')
  const nosniff = typeOptions?.split(',', 1)[0].trim().toLowerCase() === 'nosniff'
  const cors = corsPolicy(response.headers, requestOriginHeader)
  const cookies = sessionCookiePolicy(response.headers)
  return {
    origin,
    finalOrigin: url.origin,
    status: response.status,
    mediaType: /^[a-z0-9.+-]{1,40}\/[a-z0-9.+-]{1,60}$/.test(rawType) ? rawType : 'unknown',
    transportMaxAge: Number.isSafeInteger(maxAge) && maxAge >= 0 ? maxAge : null,
    includeSubDomains: /(?:^|;)\s*includeSubDomains\s*(?:;|$)/i.test(transport),
    source,
    contentTypeOptions: typeOptions === undefined ? 'absent' : nosniff ? 'nosniff' : 'unrecognized',
    referrerPolicy: referrerPolicy(header(response.headers, 'referrer-policy')),
    contentSecurityPolicy: contentSecurityPolicy(response.headers),
    frameProtection: frameProtection(response.headers),
    serverDisclosure: serverDisclosure(response.headers),
    ...(cors ? { corsPolicy: cors } : {}),
    ...(cookies ? { sessionCookiePolicy: cookies } : {}),
  }
}

/** Batch, race-burst, and recon-inspection layer of `RequestBroker`. */
export abstract class BrokerRaceBase extends BrokerHttpBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  protected abstract acquireSlot(
    ...args: Parameters<RequestBroker['acquireSlot']>
  ): ReturnType<RequestBroker['acquireSlot']>
  protected abstract executePreparedHttp(
    ...args: Parameters<RequestBroker['executePreparedHttp']>
  ): ReturnType<RequestBroker['executePreparedHttp']>
  protected abstract isOfflineMode(
    ...args: Parameters<RequestBroker['isOfflineMode']>
  ): ReturnType<RequestBroker['isOfflineMode']>
  protected abstract danglingCnameSignatures(
    ...args: Parameters<RequestBroker['danglingCnameSignatures']>
  ): ReturnType<RequestBroker['danglingCnameSignatures']>

  async readPublicRoot(grant: Grant, signal: AbortSignal): Promise<PublicObservation> {
    if (!grant.origin) throw new BrokerDenied('Grant origin is required for readPublicRoot.')
    if (this.isOfflineMode() && !EgressGateway.isLoopbackLiteral(new URL(grant.origin).hostname)) {
      throw new BrokerDenied('Public root discovery is disabled in offline mode for non-loopback origins.')
    }
    const initial = this.admissionEngine.admit({ kind: 'public_root', origin: grant.origin, method: 'GET', pathAndQuery: '/', allowQuery: false }, grant)
    this.enforceAdmission(initial, { pathAndQuery: '/' }, grant)

    const localLab = Boolean(initial.localLab)
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    const scopeRunKey = this.resolveScopeRunKey(undefined, grant)
    const telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
    let deadline = AbortSignal.any([signal, AbortSignal.timeout(15_000)])
    const transport = this.httpTransport
    let url = new URL('/', grant.origin)
    const deny: (message: string) => never = (message: string): never => {
      this.auditDenied(grant, url.origin, {
        reason: message,
        method: 'GET',
        path: `${url.pathname}${url.search}`,
      })
      throw new BrokerDenied(message)
    }
    let redirect = 0
    const check = () => {
      deadline.throwIfAborted()
      const hop = this.admissionEngine.admitScopeHop(url, grant, {
        allowQuery: false,
        requireTargetRole: true,
      })
      if (!hop.allowed) deny(hop.reason)
    }
    for (redirect = 0; redirect <= 3; redirect += 1) {
      check()
      const addresses = await this.resolveAndCheckAddresses(
        url.hostname,
        grant,
        deadline,
        url.origin,
        {
          method: 'GET',
          path: `${url.pathname}${url.search}`,
        },
        localLab,
      )
      check()
      const chosenAddress = addresses.find(a => a.family === 4) ?? addresses[0]
      const hopTargetClass = classifyTargetClass(url.origin, {
        allowLocalLab: localLab,
        targetClassOverride,
      })
      const release = await this.admitWithinBudget(url.origin, signal, deadline, () => this.acquireSlot(url.origin, () => resolveGrantMaxRps(grant, defaultMaxRpsPerOrigin),
        deadline, false, routeTemplateForPath(url.pathname), localLab, scopeRunKey, { resolvedIp: chosenAddress?.address, targetClassOverride, storage: grant.storage, admissionBudgetMs: 15_000 }))
      deadline = AbortSignal.any([signal, AbortSignal.timeout(15_000)]) // wire clock starts after admission
      let response: RawHttpResponse
      try {
        const ks = this.getKillSwitch()
        ks.assertAllowed(grant.tenantId ?? null)
        deadline.throwIfAborted()
        grant.audit('allowed', url.origin)
        response = await withAbort(
          transport(url, chosenAddress, deadline, {
            readBody: false,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: ks,
          }),
          deadline,
        )
      } finally {
        release()
      }
      check()
      grant.audit('observed', url.origin, response.status)
      this.recordStatus(url.origin, response.status, grant.audit, {
        routeTemplate: routeTemplateForPath(url.pathname),
        headers: response.headers,
        configuredRps: resolveGrantMaxRps(grant, defaultMaxRpsPerOrigin),
        runId: telemetryRunId,
        targetClass: hopTargetClass,
        storage: grant.storage,
      })
      if (![301, 302, 303, 307, 308].includes(response.status)) {
        return observed(grant.origin, url, response, this.options.source ?? 'public response')
      }
      const location = response.headers.location
      if (!location || redirect === 3) return deny('The public response could not be followed within the redirect limit.')
      try {
        url = new URL(location, url)
      } catch {
        deny('The redirect destination is invalid.')
      }
    }
    return deny('The public response exceeded the redirect limit.')
  }

  async executeBatch(reqs: readonly BrokerHttpRequest[], grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult[]> {
    this.getKillSwitch().assertAllowed(grant.tenantId ?? null)
    signal.throwIfAborted()

    // Check circuit breakers & concurrent batch locks before consuming per-target approvals.
    const uniqueOrigins = new Set<string>()
    for (const req of reqs) {
      let origin: string
      try { origin = new URL(req.origin).origin } catch { continue }
      const state = this.health(origin, resolveGrantMaxRps(grant, 5))
      if (this.isCircuitOpen(origin)) {
        throw new BrokerCircuitOpen(origin, state.openReason ?? 'Origin circuit is open.')
      }
      if (this.isBatchLockActive(state)) throw new BrokerDenied(`Another synchronized batch is already running for ${origin}.`)
      uniqueOrigins.add(origin)
    }

    // H-4: Admit EVERY target individually through RequestAdmissionEngine up-front before releasing
    // any bytes onto the wire, so an unapproved or denied sibling never lets an earlier item send.
    const batchDecision = this.admissionEngine.admitBatch(
      reqs.map(req => this.toAdmissionRequest(req, {}, grant)),
      grant,
      { isRaceBurst: false },
    )
    if (!batchDecision.allowed) {
      const idx = batchDecision.failedIndex
      const failedReq = idx !== null ? reqs[idx] : undefined
      const failedDec = idx !== null ? batchDecision.decisions[batchDecision.decisions.length - 1] : undefined
      if (failedReq && failedDec) {
        this.enforceAdmission(
          failedDec,
          { pathAndQuery: failedReq.pathAndQuery, persona: failedReq.persona ?? failedReq.personaHandle, secrets: failedReq.secrets, runId: failedReq.runId },
          grant,
        )
      }
      throw new BrokerDenied(batchDecision.reason)
    }

    const preparedList = reqs.map((req, idx) => ({
      req,
      prepared: this.prepareHttpRequest(req, grant, { preAdmitted: batchDecision.decisions[idx] }),
    }))

    const lockOwner = `batch:${randomBytes(8).toString('hex')}`
    const maxTimeout = Math.max(0, ...preparedList.map(p => p.prepared.timeoutMs))
    const lockTtlMs = this.options.batchLockTtlMs ?? Math.max(60_000, maxTimeout + 15_000)
    const lockedOrigins: string[] = []
    try {
      for (const origin of uniqueOrigins) {
        const defaultRps = resolveGrantMaxRps(grant, defaultMaxRpsPerOrigin)
        this.acquireBatchLock(origin, defaultRps, lockOwner, lockTtlMs)
        lockedOrigins.push(origin)
        const state = this.health(origin, defaultRps)
        // Ensure the bucket has enough tokens for a synchronized burst of up to reqs.length
        state.tokens = Math.max(state.tokens, reqs.length)
      }
      const settled = await Promise.allSettled(preparedList.map(({ req, prepared }) => this.executePreparedHttp(prepared, req, grant, signal, { bypassConcurrency: true })))
      const failed = settled.find((r): r is PromiseRejectedResult => r.status === 'rejected')
      if (failed) throw failed.reason
      return settled.map(r => (r as PromiseFulfilledResult<BrokerExchangeResult>).value)
    } finally {
      for (const origin of lockedOrigins) {
        this.releaseBatchLock(origin, lockOwner)
      }
    }
  }

  async executeRaceBurst(
    requests: readonly BrokerHttpRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerRaceBurstResult> {
    this.getKillSwitch().assertAllowed(grant.tenantId ?? null)
    const tier = grant.tier ?? 1
    signal.throwIfAborted()

    // 1. Validate every request up-front through RequestAdmissionEngine (H-4 per-target validation)
    //    before sending any bytes.
    const batchDecision = this.admissionEngine.admitBatch(
      requests.map(req => this.toAdmissionRequest(req, { raceBurst: true }, grant)),
      grant,
      { isRaceBurst: true },
    )
    if (!batchDecision.allowed) {
      const idx = batchDecision.failedIndex
      const failedReq = idx !== null ? requests[idx] : undefined
      const failedDec = idx !== null ? batchDecision.decisions[batchDecision.decisions.length - 1] : undefined
      if (failedReq && failedDec) {
        this.enforceAdmission(
          failedDec,
          { pathAndQuery: failedReq.pathAndQuery, persona: failedReq.persona ?? failedReq.personaHandle, secrets: failedReq.secrets, runId: failedReq.runId },
          grant,
        )
      }
      throw new BrokerDenied(batchDecision.reason)
    }
    const preparedList = requests.map((req, idx) => ({
      req,
      prepared: this.prepareHttpRequest(req, grant, { raceBurst: true, preAdmitted: batchDecision.decisions[idx] }),
    }))

    const countsByOrigin = new Map<string, number>()
    const hostsToResolve = new Map<string, { origin: string; method: string; path: string; persona?: string; secrets?: readonly NamedSecret[] }>()
    for (const { req, prepared } of preparedList) {
      const origin = prepared.initialOrigin
      const state = this.health(origin, resolveGrantMaxRps(grant, tier === 3 ? 3 : defaultMaxRpsPerOrigin))
      if (state.openReason) throw new BrokerCircuitOpen(origin, state.openReason)
      if (this.isBatchLockActive(state)) throw new BrokerDenied(`Another synchronized burst is already running for ${origin}.`)
      countsByOrigin.set(origin, (countsByOrigin.get(origin) ?? 0) + 1)
      if (!hostsToResolve.has(prepared.url.hostname)) {
        hostsToResolve.set(prepared.url.hostname, {
          origin,
          method: req.method,
          path: req.pathAndQuery,
          persona: prepared.personaHandle,
          secrets: req.secrets,
        })
      }
    }

    // 2. Synchronize DNS resolution & public-IP checks before releasing the concurrent burst barrier.
    const dnsDeadline = AbortSignal.any([signal, AbortSignal.timeout(15_000)])
    const resolvedByHost = new Map<string, PublicAddress[]>()
    await Promise.all(
      [...hostsToResolve.entries()].map(async ([hostname, ctx]) => {
        const addrs = await this.resolveAndCheckAddresses(hostname, grant, dnsDeadline, ctx.origin, {
          method: ctx.method,
          path: ctx.path,
          ...(ctx.persona ? { persona: ctx.persona } : {}),
          secrets: ctx.secrets,
        })
        resolvedByHost.set(hostname, addrs)
      }),
    )
    signal.throwIfAborted()

    // 3. Re-check all origins atomically before mutating state, then reserve burst tokens and owner-TTL lock.
    const defaultRps = resolveGrantMaxRps(grant, tier === 3 ? 3 : defaultMaxRpsPerOrigin)
    for (const origin of countsByOrigin.keys()) {
      const state = this.health(origin, defaultRps)
      if (state.openReason) throw new BrokerCircuitOpen(origin, state.openReason)
      if (this.isBatchLockActive(state)) throw new BrokerDenied(`Another synchronized burst is already running for ${origin}.`)
    }

    const lockOwner = `race:${randomBytes(8).toString('hex')}`
    const maxTimeout = Math.max(0, ...preparedList.map(p => p.prepared.timeoutMs))
    const lockTtlMs = this.options.batchLockTtlMs ?? Math.max(60_000, maxTimeout + 15_000)
    const markedOrigins: string[] = []
    let results: BrokerExchangeResult[]
    try {
      for (const [origin, count] of countsByOrigin) {
        this.acquireBatchLock(origin, defaultRps, lockOwner, lockTtlMs)
        markedOrigins.push(origin)
        const state = this.health(origin, defaultRps)
        state.tokens = Math.max(state.tokens, count)
      }
      // HTTP/2 bursts share one pooled connection and release every stream header at the same
      // barrier turn (single-packet / last-byte style). The HTTP/1.1 path ignores the barrier.
      const usesNativeHttp2 = this.transportConfig.http2 && this.options.transport === undefined
      const raceBarrier = usesNativeHttp2 ? new RaceBarrier(preparedList.length) : undefined
      const settled = await Promise.allSettled(
        preparedList.map(({ req, prepared }) =>
          this.executePreparedHttp(prepared, req, grant, signal, {
            bypassConcurrency: true, preResolvedAddresses: resolvedByHost.get(prepared.url.hostname), raceBurst: true,
            ...(raceBarrier ? { raceBarrier } : {}),
          }),
        ),
      )
      const failed = settled.find((r): r is PromiseRejectedResult => r.status === 'rejected')
      if (failed) throw failed.reason
      results = settled.map(r => (r as PromiseFulfilledResult<BrokerExchangeResult>).value)
    } finally {
      for (const origin of markedOrigins) {
        this.releaseBatchLock(origin, lockOwner)
      }
    }

    const statuses = results.map(r => r.status)
    const statusCounts: Record<string, number> = {}
    for (const status of statuses) {
      const key = String(status)
      statusCounts[key] = (statusCounts[key] ?? 0) + 1
    }
    const distinctBodies = new Set(results.map(r => r.bodySha256)).size
    const durations = results.map(r => r.durationMs)
    const minDurationMs = durations.length > 0 ? Math.min(...durations) : 0
    const maxDurationMs = durations.length > 0 ? Math.max(...durations) : 0
    const spreadMs = Math.max(0, maxDurationMs - minDurationMs)

    return {
      results,
      summary: {
        total: results.length,
        statuses,
        statusCounts,
        distinctBodies,
        minDurationMs,
        maxDurationMs,
        spreadMs,
      },
    }
  }

  async inspectDns(origin: string, grant: Grant, signal: AbortSignal): Promise<DnsInspectionResult> {
    const decision = this.admissionEngine.admit({ kind: 'dns', origin, method: 'DNS', pathAndQuery: '/' }, grant)
    this.enforceAdmission(decision, { pathAndQuery: '/' }, grant)
    const parsed = decision.parsedUrl
    const offline = this.isOfflineMode()
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '')
    const literal = ipaddr.isValid(hostname) ? ipaddr.process(hostname) : null
    if (offline && literal && isMetadataOrLinkLocalAddress(literal.toString())) {
      throw new BrokerDenied('Metadata and link-local DNS inspection are disabled in offline mode.')
    }
    if (offline && !literal) {
      this.auditDenied(grant, parsed.origin, {
        reason: 'External DNS inspection is disabled in offline mode.',
        method: 'DNS',
        path: '/',
      })
      throw new BrokerDenied('External DNS inspection is disabled in offline mode.')
    }

    const started = Date.now()
    const records = await this.withKillSwitch(signal, grant, async (ksSignal, ks) => {
      const deadline = AbortSignal.any([ksSignal, AbortSignal.timeout(15_000)])
      ks.assertAllowed(grant.tenantId ?? null)
      grant.audit('allowed', parsed.origin)
      const dnsResolver = this.options.dnsResolver ?? defaultDnsRecordResolver
      const resolved = await dnsResolver(parsed.hostname, deadline)
      ks.assertAllowed(grant.tenantId ?? null)
      deadline.throwIfAborted()
      return resolved
    })

    const danglingHints: DnsDanglingHint[] = []
    for (const cname of records.cname) {
      for (const sig of this.danglingCnameSignatures()) {
        if (sig.cname.test(cname)) {
          danglingHints.push({ provider: sig.provider, cname })
        }
      }
    }
    const danglingNoIp = records.cname.length > 0 && records.a.length === 0 && records.aaaa.length === 0
    grant.audit('observed', parsed.origin)

    return {
      origin: parsed.origin,
      hostname: parsed.hostname,
      a: records.a,
      aaaa: records.aaaa,
      cname: records.cname,
      txt: records.txt,
      ns: records.ns,
      nxdomain: records.nxdomain,
      danglingNoIp,
      danglingHints,
      durationMs: Date.now() - started,
    }
  }

  async inspectTls(origin: string, grant: Grant, signal: AbortSignal): Promise<TlsInspectionResult> {
    const decision = this.admissionEngine.admit({ kind: 'tls', origin, method: 'TLS', pathAndQuery: '/' }, grant)
    this.enforceAdmission(decision, { pathAndQuery: '/' }, grant)
    const parsed = decision.parsedUrl

    const started = Date.now()
    const { chosen, tls } = await this.withKillSwitch(signal, grant, async (ksSignal, ks) => {
      const deadline = AbortSignal.any([ksSignal, AbortSignal.timeout(15_000)])
      const addresses = await this.resolveAndCheckAddresses(parsed.hostname, grant, deadline, parsed.origin, {
        method: 'TLS',
        path: '/',
      })
      const picked = addresses.find(a => a.family === 4) ?? addresses[0]
      const inspector = this.options.tlsInspector ?? defaultTlsInspector

      ks.assertAllowed(grant.tenantId ?? null)
      grant.audit('allowed', parsed.origin)
      const inspected = await inspector(parsed, picked, deadline)
      ks.assertAllowed(grant.tenantId ?? null)
      return { chosen: picked, tls: inspected }
    })
    grant.audit('observed', parsed.origin)

    return {
      origin: parsed.origin,
      hostname: parsed.hostname,
      resolvedIp: chosen.address,
      port: parsed.port ? Number(parsed.port) : 443,
      tls,
      durationMs: Date.now() - started,
    }
  }
}
