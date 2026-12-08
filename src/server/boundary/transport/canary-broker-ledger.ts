/**
 * `CanaryBroker` hit-ledger layer: minted canary / second-order marker registries, bounded in-memory
 * hits, and durable-outbox-first hit promotion. DB-backed minting, checks, and the OOB promotion
 * itself stay in the `canary-broker.ts` facade.
 */
import { createHmac, randomBytes } from 'node:crypto'
import type { StageResult } from '../../core/result/stage-result.ts'
import { assertValidRunId } from '../../run-context.ts'
import { CanaryBrokerListenerBase } from './canary-broker-listeners.ts'
import { canaryDegradation, reportCanaryStageFailure } from './canary-broker-second-order.ts'
import type {
  CanaryHit,
  CanaryImdsTarget,
  CanaryOutboxPort,
  CanaryStore,
  MintedCanary,
  MintedSecondOrderCanary,
  SecondOrderStore,
} from './canary-broker-types.ts'

interface MintedMeta {
  id: string
  runId: string
  label: string
  origin: string | null
  storage?: CanaryStore | SecondOrderStore | undefined
  createdAt: number
}

interface MintedSecondOrderMeta {
  id?: string | undefined
  runId: string
  assignmentId: string
  injectedOrigin: string
  injectedEndpoint: string
  injectedParam: string
  injectedPersona: string | null
  storage?: CanaryStore | SecondOrderStore | undefined
}

const maxHitsPerToken = 50
export const maxTrackedTokens = 5_000

export abstract class CanaryBrokerLedgerBase extends CanaryBrokerListenerBase {
  protected readonly secret = randomBytes(32)
  protected abstract readonly defaultStorage: CanaryStore | SecondOrderStore | undefined
  protected readonly minted = new Map<string, MintedMeta>()
  protected readonly mintedSecondOrder = new Map<string, MintedSecondOrderMeta>()
  protected readonly hitsByToken = new Map<string, CanaryHit[]>()
  protected abstract readonly outbox: CanaryOutboxPort | null

  /**
   * Promote one OOB sighting (canary row, second-order markers, durable relay). Implemented by the
   * facade, which owns the storage writes; faults are returned so the outbox keeps the sighting.
   */
  protected abstract promoteOobPayload(
    payload: Record<string, unknown>,
    fallbackStorage: CanaryStore | SecondOrderStore | undefined,
  ): StageResult<'promoted'>

  /** DB-backed minting stays in the `canary-broker.ts` facade. */
  abstract mintCanary(
    runId: string,
    label: string,
    origin?: string,
    options?: { storage?: CanaryStore | SecondOrderStore; assignmentId?: string },
  ): MintedCanary

  /** FIFO-evict the oldest minted canary (and its listener response plan) once the in-memory cap is reached. */
  protected evictOldestMintedAtCapacity(): void {
    if (this.minted.size < maxTrackedTokens) return
    const oldestKey = this.minted.keys().next().value
    if (!oldestKey) return
    this.minted.delete(oldestKey)
    this.dropResponsePlan(oldestKey)
  }

  /**
   * SSRF readback canary: a normal OOB token whose listener body (`/r/<token>`) is a fresh per-token 128-bit
   * hex `responseSecret`, so a target echoing it back proves it fetched this exact URL. Hits carry a
   * `readback_served` receipt attesting sha256(responseSecret).
   */
  issueReadbackToken(
    runId: string,
    label: string,
    origin?: string,
    options?: { storage?: CanaryStore | SecondOrderStore; assignmentId?: string },
  ): MintedCanary & { responseSecret: string; responseBodyMode: 'secret_readback' } {
    return this.attachReadbackPlan(this.mintCanary(runId, label, origin, options))
  }

  /**
   * Per-run air-gapped simulated IMDS (v1 GET + v2 `PUT /latest/api/token`) served by the local listener with
   * synthetic credentials whose `Token` is the run's `imdsCanaryToken` (zero real credentials or cloud calls).
   * Fetching `credentialsUrl` records an `imds_hit` receipt attesting sha256(imdsCanaryToken). Returns `null`
   * when no isolated private/internal metadata base exists (`imdsBaseUrl() === null`).
   */
  getImdsMetadataTarget(
    runId: string,
    options?: { storage?: CanaryStore | SecondOrderStore; assignmentId?: string },
  ): CanaryImdsTarget | null {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.getImdsMetadataTarget')
    const baseUrl = this.imdsBaseUrl()
    if (!baseUrl) return null
    const existing = this.imdsTargets.get(validRunId)
    if (existing && this.responsePlans.has(existing.token)) {
      if (existing.metadataBaseUrl.startsWith(`${baseUrl}/i/`)) return existing
      this.dropResponsePlan(existing.token)
    }
    const minted = this.mintCanary(validRunId, 'imds-metadata', undefined, options)
    return this.attachImdsPlan(minted, baseUrl)
  }

  protected mintedRunId(token: string): string | null {
    return this.minted.get(token)?.runId ?? null
  }

  protected appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }) {
    if (!options?.ipRateLimitChecked) {
      const rate = this.oobRelayInstance.consumeIpRateLimit(hit.remoteIp, hit.timestamp)
      if (!rate.allowed) return
    }
    let list = this.hitsByToken.get(hit.token)
    if (!list) {
      if (this.hitsByToken.size >= maxTrackedTokens) {
        const oldestKey = this.hitsByToken.keys().next().value
        if (oldestKey) this.hitsByToken.delete(oldestKey)
      }
      list = []
      this.hitsByToken.set(hit.token, list)
    }
    if (list.length < maxHitsPerToken) {
      list.push(hit)
    }

    const meta = this.minted.get(hit.token)
    const secondOrderMeta = this.mintedSecondOrder.get(hit.token)
    const storage = meta?.storage ?? secondOrderMeta?.storage ?? this.defaultStorage
    const runId = meta?.runId ?? secondOrderMeta?.runId ?? null
    const payload: Record<string, unknown> = {
      hit,
      hitCount: list.length,
      hits: list.slice(-10),
      ...(meta ? { canaryId: meta.id, canaryRunId: meta.runId } : {}),
      ...(secondOrderMeta
        ? {
            secondOrder: {
              runId: secondOrderMeta.runId,
              assignmentId: secondOrderMeta.assignmentId,
              ...(secondOrderMeta.id ? { id: secondOrderMeta.id } : {}),
            },
          }
        : {}),
    }

    // Durable outbox first (observed), then promotion; a fault keeps the sighting for retry.
    let entryId: string | null = null
    if (this.outbox) {
      const observed = this.outbox.observe({
        kind: 'oob_callback',
        runId,
        dedupeKey: `oob:${hit.token}:${hit.protocol}:${hit.timestamp}:${hit.remoteIp}:${hit.method}:${hit.path}`,
        payload,
      })
      if (observed.status === 'fault') {
        canaryDegradation.outboxUnavailable += 1
        reportCanaryStageFailure(storage, runId, observed)
      } else if (observed.value.status !== 'observed') {
        return
      } else {
        entryId = observed.value.id
      }
    }

    const promoted = this.promoteOobPayload(payload, storage)
    if (promoted.status === 'fault') {
      if (entryId && this.outbox) this.outbox.recordFailure(entryId, promoted.failure)
      reportCanaryStageFailure(storage, runId, promoted)
      return
    }
    if (entryId && this.outbox) {
      const marked = this.outbox.markPromoted(entryId)
      if (marked.status === 'fault') reportCanaryStageFailure(storage, runId, marked)
    }
  }

  mintSecondOrderCanary(input: {
    runId: string
    assignmentId?: string
    injectedOrigin?: string
    injectedEndpoint?: string
    sourceEndpoint?: string
    injectedParam?: string
    injectedPersona?: string | null
    sourcePersona?: string | null
    storage?: CanaryStore | SecondOrderStore
  }): MintedSecondOrderCanary {
    const validRunId = assertValidRunId(input.runId, 'CanaryBroker.mintSecondOrderCanary')
    let marker = ''
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const digest = createHmac('sha256', this.secret)
        .update(validRunId)
        .update(randomBytes(8))
        .digest('hex')
        .slice(0, 8)
      const candidate = `gn2o_${digest}`
      if (!this.mintedSecondOrder.has(candidate)) {
        marker = candidate
        break
      }
    }
    if (!marker) {
      marker = `gn2o_${randomBytes(4).toString('hex')}`
    }

    const assignmentId = input.assignmentId ?? 'canary-broker'
    const injectedOrigin = input.injectedOrigin ?? 'https://second-order.invalid'
    const injectedEndpoint = input.injectedEndpoint ?? input.sourceEndpoint ?? '/'
    const injectedParam = input.injectedParam ?? 'input'
    const injectedPersona = input.injectedPersona ?? input.sourcePersona ?? null
    const storage = input.storage ?? this.defaultStorage

    let id: string | undefined
    if (storage) {
      const row = storage.insertSecondOrderCanary({
        runId: validRunId,
        assignmentId,
        marker,
        injectedOrigin,
        injectedEndpoint,
        injectedParam,
        injectedPersona,
      })
      id = row.id
    }

    if (this.mintedSecondOrder.size >= maxTrackedTokens) {
      const oldestKey = this.mintedSecondOrder.keys().next().value
      if (oldestKey) this.mintedSecondOrder.delete(oldestKey)
    }
    this.mintedSecondOrder.set(marker, {
      id,
      runId: validRunId,
      assignmentId,
      injectedOrigin,
      injectedEndpoint,
      injectedParam,
      injectedPersona,
      storage,
    })
    this.oobRelayInstance.registerCanary({
      token: marker,
      canaryId: id ?? marker,
      runId: validRunId,
      assignmentId,
    })

    const effective = this.effectiveBaseUrl()
    const dnsHost = `${marker}.${this.dnsDomain}`
    const httpUrl = effective ? `${effective}/c/${marker}` : `https://${this.dnsDomain}/c/${marker}`

    return {
      ...(id ? { id } : {}),
      marker,
      runId: validRunId,
      assignmentId,
      injectedOrigin,
      injectedEndpoint,
      injectedParam,
      injectedPersona,
      httpUrl,
      dnsHost,
    }
  }
}
