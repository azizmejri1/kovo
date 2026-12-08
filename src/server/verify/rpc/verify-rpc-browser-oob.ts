/**
 * Non-HTTP side channels of the `VerifyRpcServer` class chain: the host-controlled browser op, OOB
 * canary mint / subscribe / wait / check, and tenancy-canary mint.
 */
import { createHash } from 'node:crypto'
import type { Grant } from '../../boundary/transport/broker.ts'
import { buildPersonaHeader } from '../../boundary/custody/vault.ts'
import { redact } from '../../redact.ts'
import { resolveScopedBrowserDriverForVerify } from '../script/verify-support.ts'
import type { VerifyCanaryBroker, VerifyOobPromotionView } from '../../verify-claims.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import type { VerifyBrowserDriver } from './verify-rpc-types.ts'
import { VerifyRpcExchangeBase } from './verify-rpc-exchange.ts'

export abstract class VerifyRpcBrowserOobBase extends VerifyRpcExchangeBase {
  protected resolvePersonaHeaders(
    grant: Grant,
    personaHandle: string,
    origin: string,
  ): Record<string, string> {
    const persona = grant.personas?.get(personaHandle)
    if (!persona) throw new Error(`Persona "${personaHandle}" is not approved for this run.`)
    const injected = buildPersonaHeader(persona, origin)
    if (!injected)
      throw new Error(`Persona "${personaHandle}" does not have an active authenticated session.`)
    return injected
  }

  get browserDriver(): VerifyBrowserDriver | undefined {
    return resolveScopedBrowserDriverForVerify({
      ...(this.options.browser !== undefined ? { explicitDriver: this.options.browser } : {}),
      grant: this.options.grant,
      runId: this.options.runId,
      assignmentId: this.options.assignmentId,
    })
  }

  protected async handleBrowser(args: Record<string, unknown>, nonce: string): Promise<unknown> {
    const requestedOrigin =
      typeof args.origin === 'string' && args.origin.length > 0
        ? args.origin
        : this.options.targetOrigins?.[0]
    if (!requestedOrigin)
      throw new Error('No target origin is configured for this verification session.')
    const rawPath = typeof args.path === 'string' ? args.path : '/'
    const personaHandle =
      typeof args.persona === 'string' ? args.persona : typeof args.as === 'string' ? args.as : null
    const decision = this.admissionEngine.admit(
      {
        kind: 'browser',
        origin: requestedOrigin,
        method: 'GET',
        pathAndQuery: rawPath,
        personaHandle,
        surface: 'browser',
        checkCallerHeaders: false,
        runId: this.options.runId,
        assignmentId: this.options.assignmentId,
      },
      this.options.grant,
    )
    if (!decision.allowed || !decision.normalizedOrigin || !decision.parsedUrl)
      throw new Error(decision.reason)
    const origin = decision.normalizedOrigin
    const url = decision.parsedUrl
    const driver = this.browserDriver
    if (!driver) throw new Error('Browser verification is not available for this run.')
    const headers: Record<string, string> = personaHandle
      ? { ...this.resolvePersonaHeaders(this.options.grant, personaHandle, url.origin) }
      : {}
    if (this.sessionAbort.signal.aborted) throw new Error('Verification RPC session closed.')
    const started = this.nextHostTimestampMs()
    const inFlightId = this.transcript.beginInFlight({
      method: 'BROWSER',
      pathAndQuery: rawPath,
      origin,
      startedAt: started,
    })
    const recordedHeaders = Object.fromEntries(
        Object.keys(headers).map(key => [key, '[injected]']),
      ),
      emptySha = createHash('sha256').update('').digest('hex')
    try {
      const timeoutMs = this.options.callTimeoutMs ?? 30_000
      const result = await driver.open(
        {
          url: url.href,
          origin,
          personaHandle,
          headers,
          timeoutMs,
          ...(typeof args.waitForSelector === 'string'
            ? { waitForSelector: args.waitForSelector }
            : {}),
        },
        AbortSignal.any([this.sessionAbort.signal, AbortSignal.timeout(timeoutMs)]),
      )
      const kernelHtml = this.scrubKernel(result.html)
      const htmlSha = createHash('sha256').update(kernelHtml).digest('hex')
      const record = this.transcript.record({
        op: 'browser',
        startedAt: started,
        durationMs: Math.max(0, this.nextHostTimestampMs() - started),
        request: {
          origin,
          method: 'GET',
          pathAndQuery: this.scrubKernel(rawPath),
          headers: recordedHeaders,
          bodyBytes: 0,
          bodySha256: emptySha,
          personaHandle,
          nonce: this.nonce,
        },
        response: {
          status: result.status,
          headers: {},
          bodyBytes: Buffer.byteLength(kernelHtml),
          bodySha256: htmlSha,
          mediaType: 'text/html',
        },
        artifact: {
          kind: 'browser',
          ...(result.executedSentinels?.length
            ? {
                executedSentinels: this.kernelSanitizer.sanitizeValue(
                  result.executedSentinels,
                  'storage_log',
                ),
              }
            : {}),
          domHtmlSha256: htmlSha,
        },
        body: kernelHtml,
      })
      this.rawBodies.set(record.exchangeId, result.html)
      this.getOrCreateProvenance(record.exchangeId, started).timestampMs = started
      return this.egress.sanitizeBrowserResult({
        exchangeId: record.exchangeId,
        status: result.status,
        url: result.url,
        html: redact(this.scrub(result.html)).slice(0, 512 * 1024),
        title: result.title,
        executedSentinels: result.executedSentinels ?? [],
        durationMs: record.durationMs,
      })
    } catch (error) {
      const msg = this.scrub(
        error instanceof Error ? error.message : 'Browser verification failed.',
      )
      const record = this.transcript.record({
        op: 'browser',
        startedAt: started,
        durationMs: Math.max(0, this.nextHostTimestampMs() - started),
        request: {
          origin,
          method: 'GET',
          pathAndQuery: this.scrubKernel(rawPath),
          headers: recordedHeaders,
          bodyBytes: 0,
          bodySha256: emptySha,
          personaHandle,
          nonce,
        },
        error: msg,
      })
      throw new Error(`${record.exchangeId}: ${msg}`)
    } finally {
      this.transcript.endInFlight(inFlightId)
    }
  }

  /** Fail-closed lookup ensuring OOB tokens/ids belong to this session, run, and attempt. */
  protected requireSessionCanary(args: Record<string, unknown>, action: string) {
    const raw = typeof args.token === 'string' ? args.token.trim().toLowerCase() : ''
    if (!raw) throw new Error(`oob ${action} requires a canary token.`)
    const entry = this.mintedCanaries.get(raw)
    if (!entry)
      throw new Error(
        `oob ${action} rejected: canary token was not minted in this verification session.`,
      )
    if (entry.runId !== this.options.runId || entry.attemptId !== this.nonce) {
      throw new Error(`oob ${action} rejected: canary token does not belong to this run/attempt.`)
    }
    for (const [field, expected] of [
      ['runId', entry.runId],
      ['attemptId', entry.attemptId],
      ['canaryId', entry.canaryId],
    ] as const) {
      const provided = typeof args[field] === 'string' ? args[field].trim() : ''
      if (provided && provided !== expected)
        throw new Error(`oob ${action} rejected: ${field} mismatch.`)
    }
    return entry
  }

  /** Consume only the requested canary's promotion; buffer sibling session promotions instead of discarding them. */
  protected takeOobPromotion(
    canary: VerifyCanaryBroker,
    normalizedToken: string,
    subscriptionId: string | null,
    canPromote: boolean,
  ): VerifyOobPromotionView | undefined {
    const matches = (item: VerifyOobPromotionView): boolean => {
      const itemToken =
        typeof item.subscription.token === 'string'
          ? item.subscription.token.trim().toLowerCase()
          : ''
      if (itemToken)
        return (
          itemToken === normalizedToken &&
          (!subscriptionId || !item.subscription.id || item.subscription.id === subscriptionId)
        )
      return Boolean(subscriptionId && item.subscription.id === subscriptionId)
    }
    const bufferedIdx = this.bufferedOobPromotions.findIndex(matches)
    if (bufferedIdx >= 0) return this.bufferedOobPromotions.splice(bufferedIdx, 1)[0]
    if (!canPromote || !canary.promoteLate) return undefined
    let promotions: VerifyOobPromotionView[] = []
    try {
      promotions = canary.promoteLate({ runId: this.options.runId }) ?? []
    } catch {
      return undefined
    }
    let matched: VerifyOobPromotionView | undefined
    for (const item of promotions) {
      if (!matched && matches(item)) {
        matched = item
        continue
      }
      const itemToken =
        typeof item.subscription.token === 'string'
          ? item.subscription.token.trim().toLowerCase()
          : ''
      const owned = itemToken
        ? this.mintedCanaries.has(itemToken)
        : Boolean(item.subscription.id && this.sessionOobSubscriptions.has(item.subscription.id))
      if (
        owned &&
        !this.bufferedOobPromotions.some(p => p.subscription.id === item.subscription.id)
      )
        this.bufferedOobPromotions.push(item)
    }
    return matched
  }

  /** C2-P1: mint a real `kovo_tc_` tenancy canary (`victim_seed` / `attacker_mutation`, owner = `principalId`) into the host mint ledger; OOB SSRF stays on `oob`. */
  protected handleMintTenancyCanary(args: Record<string, unknown>): unknown {
    const str = (v: unknown): string | undefined =>
        typeof v === 'string' && v.trim() ? v.trim().slice(0, 128) : undefined,
      purpose = str(args.purpose),
      principalId = str(args.principalId) ?? str(args.persona)
    const minted = mintTenancyCanaryIntoLedger(
      { ...(purpose ? { purpose } : {}), ...(principalId ? { principalId } : {}) },
      this.options.grant.personas,
      this.options.hostMintLedger ?? this.sessionMintLedger,
    )
    if (!minted)
      throw new Error(
        "mint_tenancy_canary requires purpose 'victim_seed' or 'attacker_mutation' (use ctx.oob.mint / ctx.oast.mint for OOB SSRF).",
      )
    return {
      token: minted.token,
      kind: 'tenancy_canary',
      purpose,
      ...(principalId ? { principalId } : {}),
      hostLedgerBound: this.options.hostMintLedger !== undefined,
    }
  }
  protected async handleOob(args: Record<string, unknown>): Promise<unknown> {
    const canary =
      this.options.canary ??
      (this.options.grant as Grant & { canaryBroker?: VerifyCanaryBroker }).canaryBroker
    if (!canary) throw new Error('OOB canaries are not available for this run.')
    const action = typeof args.action === 'string' ? args.action : 'mint'
    if (action === 'mint') {
      // kovo-cap: render:oob-canary-label (display label forwarded to the canary relay)
      const label = typeof args.label === 'string' ? args.label.slice(0, 80) : 'verify',
        origin =
          typeof args.origin === 'string' && args.origin
            ? args.origin
            : this.options.targetOrigins?.[0],
        started = Date.now()
      const minted = canary.mintCanary(this.options.runId, label, origin, {
        assignmentId: this.options.assignmentId,
      }) as ReturnType<VerifyCanaryBroker['mintCanary']> & { id?: string }
      const normalizedToken = minted.token.trim().toLowerCase()
      if (!normalizedToken) throw new Error('OOB canary broker returned an empty token.')
      const canaryId = typeof minted.id === 'string' && minted.id ? minted.id : normalizedToken
      this.mintedCanaries.set(normalizedToken, {
        token: minted.token,
        canaryId,
        runId: this.options.runId,
        attemptId: this.nonce,
        mintedAtMs: started,
      })
      const record = this.transcript.record({
        op: 'oob',
        startedAt: started,
        durationMs: Date.now() - started,
        request: {
          origin: origin ?? '',
          method: 'MINT',
          pathAndQuery: '/',
          headers: {},
          bodyBytes: 0,
          bodySha256: createHash('sha256').update('').digest('hex'),
          nonce: this.nonce,
        },
        artifact: {
          kind: 'oob-mint',
          token: minted.token,
          url: minted.httpUrl,
          dnsHost: minted.dnsHost,
          hit: false,
        },
      })
      return this.scrubRecord({
        exchangeId: record.exchangeId,
        token: minted.token,
        url: minted.httpUrl,
        dnsHost: minted.dnsHost,
        ...(minted.id ? { canaryId: minted.id } : {}),
      })
    }
    if (action === 'subscribe') {
      const entry = this.requireSessionCanary(args, 'subscribe')
      const token = entry.token.trim().toLowerCase()
      if (!canary.subscribe)
        throw new Error(
          'OOB relay does not expose durable pending_oob subscriptions; a late callback cannot be promoted.',
        )
      const artifact = typeof args.artifact === 'string' ? args.artifact : ''
      const immediateMs =
        typeof args.immediateMs === 'number'
          ? Math.max(0, Math.min(args.immediateMs, 30_000))
          : undefined
      const windowMs =
        typeof args.windowMs === 'number'
          ? Math.max(1_000, Math.min(args.windowMs, 30 * 60_000))
          : undefined
      const started = Date.now()
      const subscription = canary.subscribe({
        runId: this.options.runId,
        assignmentId: this.options.assignmentId,
        canaryId: entry.canaryId,
        token: entry.token,
        artifact,
        ...(immediateMs !== undefined ? { immediateMs } : {}),
        ...(windowMs !== undefined ? { windowMs } : {}),
      })
      this.sessionOobSubscriptions.set(subscription.id, { token, canaryId: entry.canaryId })
      this.transcript.record({
        op: 'oob',
        startedAt: started,
        durationMs: Date.now() - started,
        request: {
          origin: '',
          method: 'SUBSCRIBE',
          pathAndQuery: `/oob/pending/${subscription.id}`,
          headers: {},
          bodyBytes: 0,
          bodySha256: createHash('sha256').update(subscription.id).digest('hex'),
          nonce: this.nonce,
        },
        artifact: { kind: 'oob-mint', token: entry.token, hit: false },
      })
      return this.scrubRecord({
        subscriptionId: subscription.id,
        token: entry.token,
        status: subscription.status ?? 'pending',
        createdAt: subscription.createdAt ?? started,
        expiresAt: subscription.expiresAt ?? null,
        immediateMs: subscription.immediateMs ?? immediateMs ?? null,
        windowMs: subscription.windowMs ?? windowMs ?? null,
      })
    }
    if (action === 'wait') {
      const entry = this.requireSessionCanary(args, 'wait')
      const token = entry.token.trim().toLowerCase()
      const subscriptionId =
        typeof args.subscriptionId === 'string' && args.subscriptionId.trim()
          ? args.subscriptionId.trim()
          : null
      if (subscriptionId && this.sessionOobSubscriptions.get(subscriptionId)?.token !== token) {
        throw new Error('oob wait rejected: subscriptionId does not belong to this session canary.')
      }
      const subscriptionCreatedAt =
        typeof args.subscriptionCreatedAt === 'number' ? args.subscriptionCreatedAt : null
      const immediateMs =
        typeof args.immediateMs === 'number'
          ? Math.max(0, Math.min(args.immediateMs, 30_000))
          : 3_000
      const timeoutMs =
        typeof args.timeoutMs === 'number'
          ? Math.max(0, Math.min(args.timeoutMs, 60_000))
          : immediateMs
      const immediateDeadline = (subscriptionCreatedAt ?? Date.now()) + immediateMs
      const t0 = Date.now()
      let check = canary.checkCanary(entry.token, { runId: this.options.runId })
      let callbackReceivedAt: number | null = null
      let promoted = false
      let matched = check.hit
      if (!matched && canary.awaitAny) {
        try {
          const awaited = await canary.awaitAny(
            { token: entry.token, runId: this.options.runId },
            { timeoutMs, pollMs: 100 },
          )
          matched = awaited.matched
          callbackReceivedAt = awaited.callback?.receivedAt ?? null
        } catch {
          /* fall through to the recorded in-memory check */
        }
      }
      const promotion = this.takeOobPromotion(
        canary,
        token,
        subscriptionId,
        matched || !canary.awaitAny,
      )
      if (promotion) {
        promoted = true
        matched = true
        callbackReceivedAt = callbackReceivedAt ?? promotion.callback.receivedAt ?? null
      }
      check = canary.checkCanary(entry.token, { runId: this.options.runId })
      const hit = Boolean(matched || check.hit)
      const receivedAt =
        callbackReceivedAt ??
        (typeof check.detail?.timestamp === 'number' ? check.detail.timestamp : null)
      const stage: 'immediate' | 'late' | 'pending' | 'none' = hit
        ? receivedAt !== null && receivedAt > immediateDeadline
          ? 'late'
          : 'immediate'
        : subscriptionId
          ? 'pending'
          : 'none'
      const record = this.transcript.record({
        op: 'oob',
        startedAt: t0,
        durationMs: Date.now() - t0,
        request: {
          origin: '',
          method: 'WAIT',
          pathAndQuery: subscriptionId ? `/oob/pending/${subscriptionId}` : '/oob/wait',
          headers: {},
          bodyBytes: 0,
          bodySha256: createHash('sha256').update(token).digest('hex'),
          nonce: this.nonce,
        },
        artifact: { kind: 'oob-mint', token: entry.token, hit },
      })
      return this.scrubRecord({
        exchangeId: record.exchangeId,
        checkExchangeId: record.exchangeId,
        subscriptionId: promotion?.subscription.id ?? subscriptionId,
        token: entry.token,
        hit,
        stage,
        promoted,
        receivedAt,
        hits: check.hits.slice(-5),
      })
    }
    if (action === 'check') {
      const entry = this.requireSessionCanary(args, 'check')
      const token = entry.token
      const id = typeof args.exchangeId === 'string' ? args.exchangeId : ''
      const record = id ? this.transcript.get(id) : undefined
      const result = canary.checkCanary(token, { runId: this.options.runId })
      if (record && record.op === 'oob' && record.artifact?.token === token) {
        // The mint record is signed before the hit is known; a check appends a correlated
        // record so the transcript remains append-only and tamper-evident.
        const started = Date.now()
        const check = this.transcript.record({
          op: 'oob',
          startedAt: started,
          durationMs: 0,
          request: {
            origin: '',
            method: 'CHECK',
            pathAndQuery: '/',
            headers: {},
            bodyBytes: 0,
            bodySha256: createHash('sha256').update('').digest('hex'),
            nonce: this.nonce,
          },
          artifact: { kind: 'oob-mint', token, hit: result.hit },
        })
        return this.scrubRecord({
          exchangeId: record.exchangeId,
          checkExchangeId: check.exchangeId,
          token,
          hit: result.hit,
          hits: result.hits.slice(-5),
        })
      }
      return this.scrubRecord({ token, hit: result.hit, hits: result.hits.slice(-5) })
    }
    throw new Error('Unsupported oob action.')
  }
}
