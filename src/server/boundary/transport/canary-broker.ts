/**
 * Canary broker facade: OOB canary minting/checks, listener start-up, and the durable OOB relay
 * surface. Layers live in `canary-broker-*.ts` (`CanaryBrokerListenerBase` -> `CanaryBrokerLedgerBase`
 * -> `CanaryBroker`, plus the DNS codec, callback parsing, and second-order promotion); everything
 * that touches storage, `process.env`, or the run-scoped surface maps stays here.
 */
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { createSocket } from 'node:dgram'
import type { RemoteInfo } from 'node:dgram'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { createServer as createTcpServer, isIP } from 'node:net'
import { and, eq } from 'drizzle-orm'
import {
  OobProfileError,
  OobRelay,
  assertPublicProfileStartable,
  resolveOobRelayProfile,
} from '../../storage/oob-relay.ts'
import type {
  OobAwaitOptions,
  OobCallback,
  OobCallbackInput,
  OobCorrelationResult,
  OobCorrelateOptions,
  OobDnsProvider,
  OobPromotion,
  OobPublicRelayConfig,
  OobQuotaTelemetry,
  OobRecordResult,
  OobRelayProfile,
  OobRelayStatus,
  OobSubscription,
  OobSubscriptionInput,
  OobUnsubscribeRunResult,
} from '../../storage/oob-relay.ts'
import { attempt, stageFault, stageOk } from '../../core/result/stage-result.ts'
import type { StageFailure, StageResult } from '../../core/result/stage-result.ts'
import { cancelOobDrainForRun } from '../../core/ports/oob-drain.ts'
import { assertValidRunId } from '../../run-context.ts'
import { canaries } from '../../storage/schema.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import {
  detailToCanaryHit,
  formatHostForUrl,
  secondOrderGlobalPattern,
} from './canary-broker-callback.ts'
import { CanaryBrokerLedgerBase, maxTrackedTokens } from './canary-broker-ledger.ts'
import {
  CANARY_BUSY_RETRY,
  canaryDegradation,
  normalizeSurfaceEndpoint,
  promoteSecondOrderScan,
  reportCanaryStageFailure,
  secondOrderOutboxes,
  secondOrderScanFromPayload,
  surfaceKey,
  toCorruptPayloadError,
} from './canary-broker-second-order.ts'
import type { SecondOrderSurfaceTracker } from './canary-broker-second-order.ts'
import type {
  CanaryCheckResult,
  CanaryHit,
  CanaryListenerInfo,
  CanaryOutboxPort,
  CanaryPublicListenerOptions,
  MintedCanary,
  OutboxDrainReport,
  ScanSecondOrderInput,
  SecondOrderCanaryRecord,
  SecondOrderStore,
  SecondOrderSurface,
} from './canary-broker-types.ts'

export type {
  CanaryCheckResult,
  CanaryHit,
  CanaryListenerInfo,
  CanaryOutboxEntryLike,
  CanaryOutboxPort,
  CanaryPublicListenerOptions,
  MintedCanary,
  MintedSecondOrderCanary,
  ScanSecondOrderInput,
  SecondOrderCanaryRecord,
  SecondOrderStore,
  SecondOrderSurface,
} from './canary-broker-types.ts'

export interface CanaryListenerOptions {
  host?: string
  port?: number
  publicBaseUrl?: string
  dnsDomain?: string
  enableDns?: boolean
  dnsHost?: string
  dnsPort?: number
  dnsSinkIp?: string
  /** Optional authoritative DNS hook; consulted before the built-in token answers. */
  dnsProvider?: OobDnsProvider
  /** Override the HTTP callback handler (used by the public profile for ACME HTTP-01). */
  httpHandler?: (req: IncomingMessage, res: ServerResponse) => void
}

export interface CanaryDnsListenerOptions {
  dnsHost?: string
  dnsPort?: number
  dnsDomain?: string
  dnsSinkIp?: string
  dnsProvider?: OobDnsProvider
}

/** Full storage facade: boundary slice plus the second-order canary ledger (`Store` satisfies both). */
type Store = BoundaryStore & SecondOrderStore

const defaultDnsDomain = 'canary.kovo.invalid'

function isFullStore(s: Store | SecondOrderStore | undefined): s is Store {
  return Boolean(s && 'db' in s && (s as Store).db)
}

function normalizePublicBaseUrl(raw: string | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim().replace(/\/+$/, '')
  if (!trimmed) return null
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '')
  } catch {
    return null
  }
}

function inferDnsDomain(explicit: string | undefined, publicBaseUrl: string | null): string {
  const fromExplicit = explicit?.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  if (fromExplicit) return fromExplicit
  const fromEnv = process.env.KOVO_CANARY_DNS_DOMAIN?.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  if (fromEnv) return fromEnv
  if (publicBaseUrl) {
    try {
      const host = new URL(publicBaseUrl).hostname.toLowerCase()
      if (host && host !== 'localhost' && isIP(host) === 0) return host
    } catch { /* fall through */ }
  }
  return defaultDnsDomain
}

function parsePort(explicit: number | undefined, envKey = 'KOVO_CANARY_PORT'): number {
  if (typeof explicit === 'number' && Number.isInteger(explicit) && explicit >= 0 && explicit <= 65_535) {
    return explicit
  }
  const envRaw = process.env[envKey]?.trim()
  if (envRaw !== undefined && envRaw !== '') {
    const parsed = Number(envRaw)
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65_535) return parsed
  }
  return 0
}

const maxTrackedSecondOrderSurfaces = 5_000
const maxSurfacesPerCanary = 20
/** Distinct surfaces already observed per canary id, keyed `(origin, endpoint, persona, mediaType)`. */
const observedSecondOrderSurfaces = new Map<string, Map<string, SecondOrderSurface>>()
/** Secondary runId -> canaryIds index so `unsubscribeRun(runId)` evicts observed surfaces cleanly. */
const observedSecondOrderByRun = new Map<string, Set<string>>()

function recordObservedSurface(
  canaryId: string,
  input: ScanSecondOrderInput,
): { isNew: boolean; surfaces: SecondOrderSurface[] } {
  let byKey = observedSecondOrderSurfaces.get(canaryId)
  if (!byKey) {
    if (observedSecondOrderSurfaces.size >= maxTrackedSecondOrderSurfaces) {
      const oldest = observedSecondOrderSurfaces.keys().next().value
      if (oldest !== undefined) observedSecondOrderSurfaces.delete(oldest)
    }
    byKey = new Map<string, SecondOrderSurface>()
    observedSecondOrderSurfaces.set(canaryId, byKey)
  }
  if (input.runId) {
    let runCanaries = observedSecondOrderByRun.get(input.runId)
    if (!runCanaries) {
      runCanaries = new Set<string>()
      observedSecondOrderByRun.set(input.runId, runCanaries)
    }
    runCanaries.add(canaryId)
  }
  const endpoint = normalizeSurfaceEndpoint(input.endpoint)
  const mediaType = input.mediaType?.trim().toLowerCase() || null
  const persona = input.persona?.trim() || null
  const key = surfaceKey(input)
  const isNew = !byKey.has(key)
  if (isNew) {
    if (byKey.size >= maxSurfacesPerCanary) {
      const oldest = byKey.keys().next().value
      if (oldest !== undefined) byKey.delete(oldest)
    }
    byKey.set(key, {
      origin: input.origin,
      endpoint,
      persona,
      mediaType,
      exchangeId: input.exchangeId ?? null,
      observedAt: Date.now(),
    })
  }
  return { isNew, surfaces: [...byKey.values()] }
}

/** Undo `recordObservedSurface` for a sighting whose promotion failed, so a retry is not deduped away. */
function forgetObservedSurface(canaryId: string, input: ScanSecondOrderInput): void {
  observedSecondOrderSurfaces.get(canaryId)?.delete(surfaceKey(input))
}

const observedSurfaceTracker: SecondOrderSurfaceTracker = {
  record: recordObservedSurface,
  forget: forgetObservedSurface,
}

/** Test/diagnostic helper: drop in-memory surface tracking. */
export function resetSecondOrderSurfaceTracking(): void {
  observedSecondOrderSurfaces.clear()
  observedSecondOrderByRun.clear()
}

/** Evict all in-memory second-order surface entries owned by `runId`. */
export function evictSecondOrderSurfacesForRun(runId: string): number {
  const ids = observedSecondOrderByRun.get(runId)
  if (!ids) return 0
  let removed = 0
  for (const canaryId of ids) {
    if (observedSecondOrderSurfaces.delete(canaryId)) removed += 1
  }
  observedSecondOrderByRun.delete(runId)
  return removed
}

/** Diagnostic count of tracked second-order canary surface sets (tests/telemetry). */
export function trackedSecondOrderSurfaceCount(runId?: string): number {
  if (runId !== undefined) return observedSecondOrderByRun.get(runId)?.size ?? 0
  return observedSecondOrderSurfaces.size
}

export function scanSecondOrderMarkers(input: ScanSecondOrderInput): SecondOrderCanaryRecord[] {
  if (!input.runId || !input.storage || !input.text || !input.text.includes('gn2o_')) {
    return []
  }
  const matches = input.text.match(secondOrderGlobalPattern)
  if (!matches || matches.length === 0) return []
  const found = [...new Set(matches.map(m => m.toLowerCase()))].sort()
  const outbox = secondOrderOutboxes.get(input.storage) ?? null
  return promoteSecondOrderScan(input, found, outbox, observedSurfaceTracker).records
}

export class CanaryBroker extends CanaryBrokerLedgerBase {
  protected readonly defaultStorage?: Store | SecondOrderStore
  protected readonly now: () => number
  protected readonly oobRelayInstance: OobRelay
  private readonly publicProfileConfig?: OobPublicRelayConfig
  private activeRelayProfile?: OobRelayProfile
  protected readonly outbox: CanaryOutboxPort | null
  private lastRecovery: StageResult<OutboxDrainReport> | null = null

  constructor(options: {
    storage?: Store | SecondOrderStore
    /**
     * C8-S5 durable canary outbox (e.g. `new SqliteCanaryOutbox(store.client)`). When set, every inbound
     * OOB callback / second-order sighting is persisted as `observed` before promotion, and observed
     * entries left by a crash are re-promoted on construction (`recoverOnStart`, default true).
     */
    outbox?: CanaryOutboxPort
    recoverOutboxOnStart?: boolean
    dnsDomain?: string
    oobRelay?: OobRelay
    publicProfile?: OobPublicRelayConfig
    oobDirectory?: string
    oobWindowMs?: number
    oobImmediateMs?: number
    now?: () => number
    maxCallbacksPerToken?: number
    maxCallbacksPerRun?: number
    maxProtectedCallbacks?: number
    maxCallbacksPerIpWindow?: number
    ipRateLimitWindowMs?: number
    maxTrackedSourceIps?: number
    maxAssignments?: number
  } = {}) {
    super()
    this.defaultStorage = options.storage
    this.outbox = options.outbox ?? null
    this.now = options.now ?? (() => Date.now())
    this.publicProfileConfig = options.publicProfile
    this.publicBaseUrl = normalizePublicBaseUrl(
      process.env.KOVO_CANARY_PUBLIC_URL ?? process.env.KOVO_CANARY_BASE_URL,
    )
    this.dnsDomain = inferDnsDomain(options.dnsDomain, this.publicBaseUrl)
    const directory = options.oobDirectory ?? (isFullStore(options.storage) ? options.storage.directory : undefined)
    this.oobRelayInstance = options.oobRelay ?? new OobRelay({
      ...(directory ? { directory } : {}),
      ...(options.publicProfile ? { profile: options.publicProfile } : {}),
      ...(options.now ? { now: options.now } : {}),
      ...(options.oobWindowMs !== undefined ? { windowMs: options.oobWindowMs } : {}),
      ...(options.oobImmediateMs !== undefined ? { immediateMs: options.oobImmediateMs } : {}),
      ...(options.maxCallbacksPerToken !== undefined ? { maxCallbacksPerToken: options.maxCallbacksPerToken } : {}),
      ...(options.maxCallbacksPerRun !== undefined ? { maxCallbacksPerRun: options.maxCallbacksPerRun } : {}),
      ...(options.maxProtectedCallbacks !== undefined ? { maxProtectedCallbacks: options.maxProtectedCallbacks } : {}),
      ...(options.maxCallbacksPerIpWindow !== undefined ? { maxCallbacksPerIpWindow: options.maxCallbacksPerIpWindow } : {}),
      ...(options.ipRateLimitWindowMs !== undefined ? { ipRateLimitWindowMs: options.ipRateLimitWindowMs } : {}),
      ...(options.maxTrackedSourceIps !== undefined ? { maxTrackedSourceIps: options.maxTrackedSourceIps } : {}),
      ...(options.maxAssignments !== undefined ? { maxAssignments: options.maxAssignments } : {}),
      logger: rejection => {
        // Structured, token-free rejection log line; full detail stays in the relay store.
        try {
          console.warn(JSON.stringify({
            event: rejection.event,
            reason: rejection.reason,
            callbackId: rejection.callbackId,
            at: rejection.at,
          }))
        } catch { /* logging is best-effort */ }
      },
    })
    if (this.outbox && this.defaultStorage) secondOrderOutboxes.set(this.defaultStorage, this.outbox)
    if (this.outbox && options.recoverOutboxOnStart !== false) this.recoverOutbox()
  }

  /**
   * Re-promote every `observed` outbox entry (crash/restart recovery, or a manual retry after a
   * transient fault). Returns a `fault` only when the outbox itself cannot be read.
   */
  recoverOutbox(options: { runId?: string; limit?: number } = {}): StageResult<OutboxDrainReport> {
    if (!this.outbox) return stageOk('canary.outbox_recover', { scanned: 0, promoted: 0, failed: 0, deadLettered: 0 })
    const storage = this.defaultStorage
    const result = this.outbox.drain(entry => {
      if (entry.kind === 'oob_callback') return this.promoteOobPayload(entry.payload, storage)
      if (!storage) return stageFault('canary.outbox_recover', new Error('no storage bound for second-order replay'))
      const replay = secondOrderScanFromPayload(entry.payload, storage)
      if (!replay) return stageFault('canary.outbox_recover', toCorruptPayloadError())
      return promoteSecondOrderScan(replay.input, replay.markers, null, observedSurfaceTracker).result
    }, options)
    if (result.status === 'fault') reportCanaryStageFailure(storage, options.runId ?? null, result)
    this.lastRecovery = result
    return result
  }

  /** Secret-free canary persistence telemetry: outbox recovery + process-wide degradation counters. */
  canaryPersistenceTelemetry(): { outboxEnabled: boolean; lastRecovery: (OutboxDrainReport & { status: string }) | null; faults: number; outboxUnavailable: number; byCode: Record<string, number> } {
    const rec = this.lastRecovery
    const recovery = rec ? { status: rec.status, ...(rec.status === 'fault' ? { scanned: 0, promoted: 0, failed: 0, deadLettered: 0 } : rec.value) } : null
    return { outboxEnabled: this.outbox !== null, lastRecovery: recovery, faults: canaryDegradation.faults, outboxUnavailable: canaryDegradation.outboxUnavailable, byCode: Object.fromEntries(canaryDegradation.byCode) }
  }

  /**
   * Promote one OOB sighting: mark the `canaries` row triggered, scan second-order markers, and ingest
   * into the durable OOB relay (idempotent on callback id). Any persistence fault is returned, never
   * swallowed, so the outbox keeps the sighting for retry.
   */
  protected promoteOobPayload(
    payload: Record<string, unknown>,
    fallbackStorage: Store | SecondOrderStore | undefined,
  ): StageResult<'promoted'> {
    const hit = payload.hit as CanaryHit | undefined
    if (!hit || typeof hit.token !== 'string') return stageFault('canary.promote_oob', toCorruptPayloadError())
    const canaryId = typeof payload.canaryId === 'string' ? payload.canaryId : null
    const canaryRunId = typeof payload.canaryRunId === 'string' ? payload.canaryRunId : null
    const secondOrder = payload.secondOrder && typeof payload.secondOrder === 'object'
      ? payload.secondOrder as { runId?: string; assignmentId?: string; id?: string }
      : null
    const storage = (canaryId ? this.minted.get(hit.token)?.storage : undefined)
      ?? (secondOrder ? this.mintedSecondOrder.get(hit.token)?.storage : undefined)
      ?? fallbackStorage

    // Run every promotion step (each is idempotent) and report the first fault, so one failing
    // sink never starves the others.
    let firstFault: StageFailure | null = null
    if (canaryId && isFullStore(storage)) {
      const hits = Array.isArray(payload.hits) ? (payload.hits as CanaryHit[]).slice(-10) : [hit]
      const updated = attempt('canary.promote_oob.canary_row', () => storage.db.update(canaries).set({
        triggered: true,
        triggerDetail: {
          ...hit,
          hitCount: typeof payload.hitCount === 'number' ? payload.hitCount : hits.length,
          hits,
        },
        triggeredAt: hit.timestamp,
      }).where(eq(canaries.id, canaryId)).run(), CANARY_BUSY_RETRY)
      if (updated.status === 'fault') firstFault ??= updated.failure
    }

    if (secondOrder?.runId && storage) {
      const surfacedOrigin = this.effectiveBaseUrl() ?? `https://${this.dnsDomain}`
      const surfacedEndpoint = hit.protocol === 'dns'
        ? `canary-dns:${hit.dnsHost ?? hit.path}`
        : `canary-http:${hit.path}`
      // Second-order promotion owns its own outbox entry and fault reporting.
      scanSecondOrderMarkers({
        text: hit.token,
        runId: secondOrder.runId,
        ...(secondOrder.assignmentId ? { assignmentId: secondOrder.assignmentId } : {}),
        origin: surfacedOrigin,
        endpoint: surfacedEndpoint,
        persona: 'oob-callback',
        storage,
      })
    }

    // Durable async correlation: every delivered callback is persisted idempotently so a
    // late delivery can promote a pending_oob subscription (and survive a restart).
    const relayed = attempt('canary.promote_oob.relay', () => this.oobRelayInstance.recordCallback({
      token: hit.token,
      protocol: hit.protocol,
      sourceIp: hit.remoteIp,
      method: hit.method,
      path: hit.path,
      query: hit.query,
      ...(hit.artifact ? { artifact: hit.artifact } : {}),
      ...(canaryId && canaryRunId ? { runId: canaryRunId, canaryId } : {}),
      ...(secondOrder?.runId ? {
        runId: secondOrder.runId,
        ...(secondOrder.assignmentId ? { assignmentId: secondOrder.assignmentId } : {}),
        ...(secondOrder.id ? { canaryId: secondOrder.id } : {}),
      } : {}),
      receivedAt: hit.timestamp,
      detail: {
        userAgent: hit.userAgent,
        ...(hit.bodyBytes !== undefined ? { bodyBytes: hit.bodyBytes } : {}),
      },
    }, { ipRateLimitAlreadyConsumed: true }), CANARY_BUSY_RETRY)
    if (relayed.status === 'fault') firstFault ??= relayed.failure
    return firstFault ? stageFault('canary.promote_oob', firstFault) : stageOk('canary.promote_oob', 'promoted')
  }

  /** Durable async OOB correlation surface for the verifier/executor. */
  get oob(): OobRelay {
    return this.oobRelayInstance
  }

  /** Structured OOB quota, rate-limit, and amortized pruning telemetry. */
  oobQuotaTelemetry(): OobQuotaTelemetry {
    return this.oobRelayInstance.quotaTelemetry()
  }

  relayProfile(): OobRelayProfile {
    return this.activeRelayProfile ?? this.oobRelayInstance.relayProfile()
  }

  subscribe(input: OobSubscriptionInput): OobSubscription {
    return this.oobRelayInstance.subscribe(input)
  }

  awaitAny(
    query: { token?: string; canaryId?: string; runId?: string; assignmentId?: string },
    options?: OobAwaitOptions,
  ): Promise<{ matched: boolean; callback: OobCallback | null }> {
    return this.oobRelayInstance.awaitAny(query, options)
  }

  promoteLate(options?: { runId?: string; now?: number }): OobPromotion[] {
    return this.oobRelayInstance.promoteLate(options)
  }

  pending(runId?: string): OobSubscription[] {
    return this.oobRelayInstance.pending(runId)
  }

  checkOob(query: {
    token?: string
    callbackId?: string
    runId?: string
    canaryId?: string
    assignmentId?: string
  }): ReturnType<OobRelay['check']> {
    return this.oobRelayInstance.check(query)
  }

  /** Two-stage correlation: 3 s immediate window, then durable `pending_oob`. */
  correlate(input: OobSubscriptionInput, options?: OobCorrelateOptions): Promise<OobCorrelationResult> {
    return this.oobRelayInstance.correlate(input, options)
  }

  recordCallback(token: string, detail: Record<string, unknown>): void
  recordCallback(input: OobCallbackInput): OobRecordResult
  recordCallback(tokenOrInput: string | OobCallbackInput, detail?: Record<string, unknown>): OobRecordResult | void {
    if (typeof tokenOrInput === 'string') {
      const normalized = tokenOrInput.trim().toLowerCase()
      const hit = detailToCanaryHit(normalized, detail ?? {})
      this.appendHit(hit)
      return
    }
    return this.oobRelayInstance.recordCallback(tokenOrInput)
  }

  /** Compact relay status for the board (public mode, pending/delivered/promoted counts). */
  relayStatus(): OobRelayStatus & {
    listener: {
      http: string | null
      dns: number | null
      https: boolean
      dnsTcp: number | null
      publicProfileActive: boolean
    }
  } {
    const info = this.listenerInfo()
    const status = this.oobRelayInstance.status()
    const profile = this.relayProfile()
    return {
      ...status,
      mode: profile.mode,
      publicEnabled: profile.publicEnabled,
      problems: [...profile.problems],
      listener: {
        http: info.effectiveBaseUrl,
        dns: info.dnsPort,
        https: info.httpsRunning,
        dnsTcp: info.dnsTcpPort,
        publicProfileActive: info.publicProfileActive,
      },
    }
  }

  /** Authoritative DNS over TCP (length-prefixed), for a started public profile. */
  async startDnsTcpListener(options: CanaryDnsListenerOptions = {}): Promise<CanaryListenerInfo> {
    if (this.dnsTcpServer) return this.listenerInfo()
    const host = (options.dnsHost ?? process.env.KOVO_CANARY_DNS_HOST ?? '127.0.0.1').trim() || '127.0.0.1'
    const envTcpPort = Number(process.env.KOVO_OOB_DNS_TCP_PORT ?? '')
    const port = options.dnsPort
      ?? (Number.isInteger(envTcpPort) && envTcpPort >= 0 && envTcpPort <= 65_535 ? envTcpPort : 0)
    if (options.dnsProvider) this.dnsProvider = options.dnsProvider
    const server = createTcpServer(socket => {
      let buffered = Buffer.alloc(0)
      socket.on('data', (chunk: Buffer) => {
        buffered = Buffer.concat([buffered, chunk])
        while (buffered.length >= 2) {
          const length = buffered.readUInt16BE(0)
          if (buffered.length < 2 + length) break
          const query = buffered.subarray(2, 2 + length)
          buffered = buffered.subarray(2 + length)
          this.handleDnsMessage(query, socket.remoteAddress ?? '', response => {
            const prefix = Buffer.alloc(2)
            prefix.writeUInt16BE(response.length, 0)
            socket.write(Buffer.concat([prefix, response]))
          })
        }
      })
      socket.on('error', () => { /* ignore broken DNS TCP clients */ })
    })
    server.listen(port, host)
    await once(server, 'listening')
    server.unref()
    const addr = server.address()
    if (!addr || typeof addr === 'string') {
      server.close()
      throw new Error('Could not bind authoritative DNS TCP listener.')
    }
    this.dnsTcpServer = server
    this.dnsTcpBoundPort = addr.port
    return this.listenerInfo()
  }

  async startDnsListener(options: CanaryDnsListenerOptions = {}): Promise<CanaryListenerInfo> {
    if (options.dnsDomain) {
      this.dnsDomain = inferDnsDomain(options.dnsDomain, this.publicBaseUrl)
    }
    if (this.dnsSocket) {
      return this.listenerInfo()
    }

    const host = (options.dnsHost ?? process.env.KOVO_CANARY_DNS_HOST ?? '127.0.0.1').trim() || '127.0.0.1'
    const port = parsePort(options.dnsPort, 'KOVO_CANARY_DNS_PORT')
    const sinkIp = (options.dnsSinkIp ?? process.env.KOVO_CANARY_DNS_SINK_IP ?? '127.0.0.1').trim() || '127.0.0.1'
    if (options.dnsProvider) this.dnsProvider = options.dnsProvider
    this.dnsSinkIp = sinkIp

    const socket = createSocket('udp4')
    socket.on('message', (msg: Buffer, rinfo: RemoteInfo) => {
      this.handleDnsMessage(msg, rinfo.address, response => {
        socket.send(response, rinfo.port, rinfo.address, () => {
          // Best-effort UDP reply
        })
      })
    })

    socket.bind(port, host)
    await once(socket, 'listening')
    socket.unref()

    const addr = socket.address()
    this.dnsSocket = socket
    this.dnsBoundHost = addr.address
    this.dnsBoundPort = addr.port
    return this.listenerInfo()
  }

  async startListener(options: CanaryListenerOptions = {}): Promise<CanaryListenerInfo> {
    const resolvedPublic = normalizePublicBaseUrl(
      options.publicBaseUrl ?? process.env.KOVO_CANARY_PUBLIC_URL ?? process.env.KOVO_CANARY_BASE_URL,
    )
    if (resolvedPublic) this.publicBaseUrl = resolvedPublic
    this.dnsDomain = inferDnsDomain(options.dnsDomain, this.publicBaseUrl)

    const shouldStartDns = Boolean(
      options.enableDns ||
      options.dnsHost !== undefined ||
      options.dnsPort !== undefined ||
      process.env.KOVO_CANARY_DNS_HOST ||
      process.env.KOVO_CANARY_DNS_PORT,
    )

    if (!this.server) {
      const host = (options.host ?? process.env.KOVO_CANARY_HOST ?? '127.0.0.1').trim() || '127.0.0.1'
      const port = parsePort(options.port, 'KOVO_CANARY_PORT')

      const server = createServer(options.httpHandler ?? this.callbackHandler(host))

      server.listen(port, host)
      await once(server, 'listening')
      server.unref()

      const addr = server.address()
      if (!addr || typeof addr === 'string') {
        server.close()
        throw new Error('Could not bind local canary listener.')
      }
      this.server = server
      this.boundHost = addr.address
      this.boundPort = addr.port
      this.localBaseUrl = `http://${formatHostForUrl(addr.address)}:${addr.port}`
    }

    if (shouldStartDns && !this.dnsSocket) {
      await this.startDnsListener({
        dnsHost: options.dnsHost,
        dnsPort: options.dnsPort,
        dnsDomain: options.dnsDomain,
        dnsSinkIp: options.dnsSinkIp,
        ...(options.dnsProvider ? { dnsProvider: options.dnsProvider } : {}),
      })
    }

    return this.listenerInfo()
  }

  /**
   * Open the deployable public relay profile (HTTP + ACME HTTPS + authoritative DNS, optional
   * SMTP). Never implicit: fails closed unless the operator configured every required piece.
   */
  async startPublicProfile(
    options: CanaryPublicListenerOptions = {},
    config?: OobPublicRelayConfig,
  ): Promise<CanaryListenerInfo> {
    const effectiveConfig = config ?? this.publicProfileConfig
    const profile = assertPublicProfileStartable(
      resolveOobRelayProfile(effectiveConfig, process.env),
    )
    this.activeRelayProfile = profile
    if (profile.dns.provider) this.dnsProvider = profile.dns.provider
    if (profile.publicBaseUrl) this.publicBaseUrl = profile.publicBaseUrl
    this.dnsDomain = inferDnsDomain(profile.dns.domain, this.publicBaseUrl)

    if (!this.server) {
      await this.startListener({
        host: profile.http.host,
        port: profile.http.port,
        dnsHost: profile.dns.authoritative ? profile.dns.host : '127.0.0.1',
        dnsPort: profile.dns.authoritative ? profile.dns.udpPort : 0,
        dnsDomain: profile.dns.domain,
        ...(profile.dns.provider ? { dnsProvider: profile.dns.provider } : {}),
        httpHandler: this.publicHttpHandler(profile),
      })
    }

    if (options.https !== false) {
      await this.startHttpsListener(profile)
    }
    if (options.dnsTcp !== false && profile.dns.authoritative) {
      await this.startDnsTcpListener({
        dnsHost: profile.dns.host,
        dnsPort: profile.dns.tcpPort,
        dnsDomain: profile.dns.domain,
        ...(profile.dns.provider ? { dnsProvider: profile.dns.provider } : {}),
      })
    }
    if (options.smtp && profile.smtp.provider) {
      await this.startSmtpProvider(profile)
    }
    this.publicProfileActive = true
    return this.listenerInfo()
  }

  /** HTTPS callback listener backed by operator ACME hooks (no embedded CA). */
  async startHttpsListener(profile: OobRelayProfile = this.relayProfile()): Promise<CanaryListenerInfo> {
    if (this.httpsServer) return this.listenerInfo()
    assertPublicProfileStartable(profile)
    const tls = await this.loadTlsMaterial(profile)
    const server = createHttpsServer({ cert: tls.cert, key: tls.key }, this.callbackHandler(profile.https.host))
    server.listen(profile.https.port, profile.https.host)
    await once(server, 'listening')
    server.unref()
    const addr = server.address()
    if (!addr || typeof addr === 'string') {
      server.close()
      throw new OobProfileError('Could not bind the public HTTPS OOB listener.')
    }
    this.httpsServer = server
    this.httpsBoundPort = addr.port
    return this.listenerInfo()
  }

  private async loadTlsMaterial(profile: OobRelayProfile): Promise<{ cert: string; key: string }> {
    if (profile.https.acme) return await profile.https.acme.loadCertificate()
    if (profile.https.certPath && profile.https.keyPath) {
      return {
        cert: readFileSync(profile.https.certPath, 'utf8'),
        key: readFileSync(profile.https.keyPath, 'utf8'),
      }
    }
    throw new OobProfileError(
      'Public HTTPS profile has no certificate source; configure ACME hooks or cert/key files.',
      profile.problems,
    )
  }

  private async startSmtpProvider(profile: OobRelayProfile): Promise<void> {
    const provider = profile.smtp.provider
    if (!provider) throw new OobProfileError('SMTP profile requires an operator-provided provider.')
    await provider.start({
      onCallback: input => {
        this.recordCallback({
          token: input.token,
          protocol: 'smtp',
          ...(input.sourceIp ? { sourceIp: input.sourceIp } : {}),
          ...(input.artifact ? { artifact: input.artifact } : {}),
          ...(input.callbackId ? { callbackId: input.callbackId } : {}),
          ...(input.detail ? { detail: input.detail } : {}),
        })
      },
    })
    this.smtpStarted = true
  }

  /** Backwards-compatible alias returning the effective callback base URL. */
  async startLocalListener(options: CanaryListenerOptions = {}): Promise<string> {
    const info = await this.startListener(options)
    if (!info.effectiveBaseUrl) throw new Error('Canary listener did not produce a base URL.')
    return info.effectiveBaseUrl
  }

  /** Close the durable OOB relay store (does not stop listeners). */
  closeOob(): void {
    this.oobRelayInstance.close()
  }

  /**
   * Unsubscribe and evict all OOB subscriptions, bindings, in-flight drains, and in-memory
   * canary state owned by `runId` without affecting any other concurrent run.
   */
  unsubscribeRun(runId: string): OobUnsubscribeRunResult & { evictedCanaries: number } {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.unsubscribeRun')
    cancelOobDrainForRun(validRunId)
    const relayResult = this.oobRelayInstance.unsubscribeRun(validRunId)
    let evictedCanaries = 0
    for (const [token, meta] of [...this.minted.entries()]) {
      if (meta.runId === validRunId) {
        this.minted.delete(token)
        this.hitsByToken.delete(token)
        evictedCanaries += 1
      }
    }
    for (const [marker, meta] of [...this.mintedSecondOrder.entries()]) {
      if (meta.runId === validRunId) {
        this.mintedSecondOrder.delete(marker)
        this.hitsByToken.delete(marker)
        evictedCanaries += 1
      }
    }
    evictSecondOrderSurfacesForRun(validRunId)
    return { ...relayResult, evictedCanaries }
  }

  mintCanary(
    runId: string,
    label: string,
    origin?: string,
    options?: { storage?: Store | SecondOrderStore; assignmentId?: string },
  ): MintedCanary {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.mintCanary')
    const id = randomUUID()
    const digest = createHmac('sha256', this.secret)
      .update(validRunId)
      .update(id)
      .update(randomBytes(8))
      .digest('hex')
      .slice(0, 24)
    const token = `kovo-canary-${digest}`
    const createdAt = Date.now()
    const storage = options?.storage ?? this.defaultStorage

    if (this.minted.size >= maxTrackedTokens) {
      const oldestKey = this.minted.keys().next().value
      if (oldestKey) this.minted.delete(oldestKey)
    }
    this.minted.set(token, {
      id,
      runId: validRunId,
      label,
      origin: origin ?? null,
      storage,
      createdAt,
    })
    this.oobRelayInstance.registerCanary({
      token,
      canaryId: id,
      runId: validRunId,
      assignmentId: options?.assignmentId ?? 'canary-broker',
    })

    if (isFullStore(storage)) {
      const purpose = (origin ? `${label} (${origin})` : label).slice(0, 200)
      storage.db.insert(canaries).values({
        id,
        runId: validRunId,
        assignmentId: options?.assignmentId ?? 'canary-broker',
        token,
        purpose,
        triggered: false,
        createdAt,
      }).run()
    }

    const effective = this.effectiveBaseUrl()
    const dnsHost = `${token}.${this.dnsDomain}`
    const httpUrl = effective ? `${effective}/c/${token}` : `https://${this.dnsDomain}/c/${token}`

    return {
      id,
      token,
      runId: validRunId,
      label,
      origin: origin ?? null,
      httpUrl,
      url: httpUrl,
      dnsHost,
      listenerActive: Boolean(this.server),
      dnsListenerActive: Boolean(this.dnsSocket),
      synthetic: !effective,
    }
  }

  checkCanary(token: string, options?: { storage?: Store | SecondOrderStore; runId?: string }): CanaryCheckResult {
    const normalized = token.trim().toLowerCase()
    const meta = this.minted.get(normalized)
    const secondOrderMeta = this.mintedSecondOrder.get(normalized)
    if (options?.runId) {
      if (meta && meta.runId !== options.runId) {
        return { found: false, hit: false, triggered: false, hits: [], detail: null }
      }
      if (!meta && secondOrderMeta && secondOrderMeta.runId !== options.runId) {
        return { found: false, hit: false, triggered: false, hits: [], detail: null }
      }
    }
    const storage = options?.storage ?? meta?.storage ?? this.defaultStorage
    const runId = options?.runId ?? meta?.runId

    let row: typeof canaries.$inferSelect | undefined
    if (isFullStore(storage)) {
      const lookup = attempt('canary.check_row', () => runId
        ? storage.db.select().from(canaries).where(and(eq(canaries.runId, runId), eq(canaries.token, normalized))).get()
        : storage.db.select().from(canaries).where(eq(canaries.token, normalized)).get(), CANARY_BUSY_RETRY)
      // Degrade to in-memory hits only, visibly (never an unreported "not found").
      if (lookup.status === 'fault') reportCanaryStageFailure(storage, runId ?? null, lookup)
      else row = lookup.value
    }

    const ownedByRequestedRun = !options?.runId
      || meta?.runId === options.runId
      || secondOrderMeta?.runId === options.runId
      || Boolean(row)
    const memHits = ownedByRequestedRun ? [...(this.hitsByToken.get(normalized) ?? [])] : []

    if (row && memHits.length > 0 && !row.triggered && isFullStore(storage)) {
      const latest = memHits[memHits.length - 1]
      const rowId = row.id
      const backfill = attempt('canary.check_backfill', () => storage.db.update(canaries).set({
        triggered: true,
        triggerDetail: {
          ...latest,
          hitCount: memHits.length,
          hits: memHits.slice(-10),
        },
        triggeredAt: latest.timestamp,
      }).where(eq(canaries.id, rowId)).run(), CANARY_BUSY_RETRY)
      if (backfill.status === 'fault') reportCanaryStageFailure(storage, runId ?? null, backfill)
    }

    let hits = memHits
    if (hits.length === 0 && row?.triggered && row.triggerDetail) {
      const storedHits = Array.isArray((row.triggerDetail as { hits?: unknown[] }).hits)
        ? ((row.triggerDetail as { hits: Record<string, unknown>[] }).hits).map(item => detailToCanaryHit(normalized, item))
        : [detailToCanaryHit(normalized, row.triggerDetail)]
      hits = storedHits
    }

    const found = Boolean(meta || row || hits.length > 0)
    const hit = hits.length > 0 || Boolean(row?.triggered)
    const latestHit = hits.length > 0 ? hits[hits.length - 1] : null
    const detail: Record<string, unknown> | null = latestHit
      ? { ...latestHit, hitCount: hits.length }
      : (row?.triggerDetail ?? null)

    return { found, hit, triggered: hit, hits, detail }
  }

  /** Backwards-compatible DB-backed mint method. */
  mint(
    storage: Store,
    runId: string,
    assignmentId: string,
    purpose: string,
  ): { id: string; token: string; url: string | null; httpUrl: string; dnsHost: string } {
    const minted = this.mintCanary(runId, purpose, undefined, { storage, assignmentId })
    return {
      id: minted.id,
      token: minted.token,
      url: this.effectiveBaseUrl() ? minted.httpUrl : null,
      httpUrl: minted.httpUrl,
      dnsHost: minted.dnsHost,
    }
  }

  /** Backwards-compatible DB-backed check method. */
  check(storage: Store, runId: string, token: string): CanaryCheckResult {
    const row = storage.db.select().from(canaries).where(and(eq(canaries.runId, runId), eq(canaries.token, token))).get()
    if (!row) return { found: false, hit: false, triggered: false, hits: [], detail: null }
    return this.checkCanary(token, { storage, runId })
  }
}
