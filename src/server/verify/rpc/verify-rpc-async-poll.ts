/**
 * `async.awaitResult` host-brokered polling of the `VerifyRpcServer` class chain: bounded convergence
 * polling through the tracked broker gateway, then the host-signed poll record. The facade validates
 * the poll arguments; this layer runs the loop. Sits between `verify-rpc-transcript.ts` and
 * `verify-rpc-capability.ts`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { BrokerApprovalRequired, BrokerDenied } from '../../boundary/transport/broker.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway.ts'
import { redact } from '../../redact.ts'
import { awaitAsyncConvergence } from '../../boundary/custody/derived.ts'
import type { AsyncPollProfile } from '../../boundary/custody/derived.ts'
import type { HostAsyncPollRecord, HostCryptoAttestation } from '../../composite-receipt.ts'
import {
  consumeRunAsyncPollAttemptBudget,
  evaluateAsyncMatchPredicate,
} from '../script/verify-support.ts'
import type { compileAsyncMatchPredicate } from '../script/verify-support.ts'
import { evaluateJsonPath } from '../../verify-claims.ts'
import type { VerifyTranscriptRecord } from '../../verify-claims.ts'
import { VerifyRpcTranscriptBase } from './verify-rpc-transcript.ts'
import type { VerifyRpcServer } from './verify-rpc.ts'

type LastPoll = {
  record: VerifyTranscriptRecord
  result: BrokerExchangeResult
  applied: ReturnType<VerifyRpcServer['applyCapabilityInjection']>
  cryptoAtts: HostCryptoAttestation[]
}

/** `async.awaitResult` arguments the facade validated before the per-run poll-call budget was consumed. */
interface ValidatedAsyncPoll {
  args: Record<string, unknown>
  nonce: string
  pollReqArgs: Record<string, unknown>
  compiledPredicate: ReturnType<typeof compileAsyncMatchPredicate>
  profile: AsyncPollProfile | undefined
  timeoutMs: number | undefined
  intervalMs: number | undefined
  maxAttempts: number | undefined
  triggerExchangeId: string | undefined
  tTriggerMs: number | undefined
  parsedPoll: ReturnType<VerifyRpcServer['parseHttpArgs']>
  capArg: Parameters<VerifyRpcServer['applyCapabilityInjection']>[2]
  mergedPollArgs: Record<string, unknown>
}

export abstract class VerifyRpcAsyncPollBase extends VerifyRpcTranscriptBase {
  /** Convergence loop of `async.awaitResult`: every poll attempt routes through the tracked broker gateway. */
  protected async runAsyncAwaitPoll(poll: ValidatedAsyncPoll): Promise<unknown> {
    const {
      args,
      nonce,
      pollReqArgs,
      compiledPredicate,
      profile,
      timeoutMs,
      intervalMs,
      maxAttempts,
      triggerExchangeId,
      tTriggerMs,
      parsedPoll,
      capArg,
      mergedPollArgs,
    } = poll
    let lastBrokerResult: LastPoll | null = null,
      budgetError: Error | null = null
    const pollAbort = new AbortController()
    const callInFlightId = this.transcript.beginInFlight({
      method: parsedPoll.requestMeta.method,
      pathAndQuery: parsedPoll.requestMeta.pathAndQuery,
      origin: parsedPoll.requestMeta.origin,
      startedAt: this.nextHostTimestampMs(),
    })
    let convergence: Awaited<ReturnType<typeof awaitAsyncConvergence>>
    try {
      convergence = await awaitAsyncConvergence({
        ...(profile ? { profile } : {}),
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        ...(intervalMs !== undefined ? { intervalMs } : {}),
        ...(maxAttempts !== undefined ? { maxAttempts } : {}),
        ...(tTriggerMs !== undefined ? { tTriggerMs } : {}),
        signal: AbortSignal.any([this.sessionAbort.signal, pollAbort.signal]),
        now: () => this.nextHostTimestampMs(),
        pollFn: async ({ signal }) => {
          if (this.sessionAbort.signal.aborted) throw new Error('Verification RPC session closed.')
          try {
            consumeRunAsyncPollAttemptBudget(
              this.options.runId,
              this.options.maxAsyncPollAttemptsPerRun,
            )
          } catch (err) {
            budgetError = err instanceof Error ? err : new Error(String(err))
            pollAbort.abort(budgetError)
            throw budgetError
          }
          const applied = this.applyCapabilityInjection(
            parsedPoll.brokerRequest,
            parsedPoll.requestMeta,
            capArg,
          )
          const cryptoAtts = this.detectCryptoAttestationsForRequest(
            applied.brokerRequest,
            applied.attestations.map(a => a.consumedCapabilityId),
            applied.injectedHeaders,
          )
          const sessionKey = applied.brokerRequest.session ?? '__default__'
          const { isControlOrAblation, cleanSession, entityIds } = this.computeControlCleanSession(
            sessionKey,
            pollReqArgs,
            applied.brokerRequest,
            applied.requestMeta.sessionRole,
          )
          const startedAt = this.nextHostTimestampMs()
          let rawResp: { body: string; headers: Record<string, string> } | null = null
          return this.executeTrackedBroker(
            [
              {
                method: applied.requestMeta.method,
                pathAndQuery: applied.requestMeta.pathAndQuery,
                origin: applied.requestMeta.origin,
                startedAt,
              },
            ],
            {
              kind: 'http',
              req: {
                ...applied.brokerRequest,
                onRawResponse: raw => {
                  rawResp = raw
                },
              },
              grant: applied.grant,
              signal,
            },
            rawRes => {
              const result = rawRes as BrokerExchangeResult
              this.recordSessionMutation(
                sessionKey,
                applied.brokerRequest.method,
                entityIds,
                isControlOrAblation,
                result.status,
                applied.brokerRequest.pathAndQuery,
              )
              const { authPlacement, stampedReqMeta } = this.stampPlacement(
                applied,
                {
                  ...applied.requestMeta,
                  ...(cryptoAtts.length > 0
                    ? { derivedFromCapabilityId: cryptoAtts[0]!.derivedFromCapabilityId }
                    : {}),
                  nonce,
                },
                result.wireCredentialProvenance,
              )
              const rec = this.transcript.record({
                op: 'http',
                startedAt,
                durationMs: result.durationMs,
                request: stampedReqMeta,
                body: result.body,
                ...(applied.brokerRequest.body !== undefined
                  ? { rawRequestBody: this.scrubKernel(applied.brokerRequest.body) }
                  : {}),
                response: {
                  status: result.status,
                  headers: this.kernelSanitizer.sanitizeHttpHeaders(
                    result.respHeaders,
                    'storage_log',
                  ),
                  bodyBytes: result.bodyBytes,
                  bodySha256: result.bodySha256,
                  mediaType: result.mediaType,
                  redirectOrigins: result.redirectOrigins,
                  ...(result.finalPathAndQuery
                    ? { finalPathAndQuery: this.scrubKernel(result.finalPathAndQuery) }
                    : {}),
                },
              })
              const rawProv = rawResp
                ? { body: rawResp.body, respHeaders: rawResp.headers }
                : { body: result.body, respHeaders: result.respHeaders }
              this.recordRequestProvenance(
                rec.exchangeId,
                startedAt,
                mergedPollArgs,
                applied.brokerRequest,
                stampedReqMeta,
                rawProv,
                applied.attestations,
                cryptoAtts,
                cleanSession,
                applied.authCapabilityActor,
                result.wireCredentialProvenance,
                authPlacement,
              )
              lastBrokerResult = { record: rec, result, applied, cryptoAtts }
              // R3-H-2: Evaluate worker predicates strictly on vault-scrubbed worker-visible body & headers.
              return {
                status: result.status,
                body: redact(this.scrub(result.body)),
                headers: this.egress.sanitizeHttpHeaders(result.respHeaders, 'worker_rpc'),
                observedAtMs: this.nextHostTimestampMs(),
              }
            },
            error => {
              const msg = this.scrub(
                error instanceof Error ? error.message : 'Async poll exchange failed.',
              )
              const isPolicyDeny =
                error instanceof BrokerDenied ||
                error instanceof BrokerApprovalRequired ||
                (error instanceof EgressDeniedError && error.code !== 'response_too_large')
              this.transcript.record({
                op: 'http',
                startedAt,
                durationMs: Math.max(0, this.nextHostTimestampMs() - startedAt),
                request: applied.requestMeta,
                error: msg,
                errorCode: isPolicyDeny ? 'denied' : 'failed',
              })
              throw error
            },
          )
        },
        matchPredicate: val =>
          evaluateAsyncMatchPredicate(compiledPredicate, val, evaluateJsonPath),
        extractObservedAtMs: val => val.observedAtMs,
      })
    } finally {
      this.transcript.endInFlight(callInFlightId)
    }
    if (budgetError) throw budgetError

    return this.recordAsyncPollOutcome({
      args,
      nonce,
      triggerExchangeId,
      parsedPoll,
      convergence,
      lastBrokerResult,
    })
  }

  /** Post-convergence half of `async.awaitResult`: host poll record, `async_poll` transcript entry, worker view. */
  private recordAsyncPollOutcome(input: {
    args: Record<string, unknown>
    nonce: string
    triggerExchangeId: string | undefined
    parsedPoll: ReturnType<VerifyRpcServer['parseHttpArgs']>
    convergence: Awaited<ReturnType<typeof awaitAsyncConvergence>>
    lastBrokerResult: LastPoll | null
  }): unknown {
    const { args, nonce, triggerExchangeId, parsedPoll, convergence, lastBrokerResult } = input
    const last = lastBrokerResult as LastPoll | null
    const finalRecord: VerifyTranscriptRecord | null = last?.record ?? null
    const finalExchangeView: unknown = last
      ? this.exchangeView(last.record, last.result, {
          consumedCapabilityId: last.applied.attestation?.consumedCapabilityId ?? null,
          consumedCapabilities: last.applied.attestations.map(a => a.consumedCapabilityId),
          derivedFromCapabilityIds: [
            ...new Set(last.cryptoAtts.map(a => a.derivedFromCapabilityId)),
          ],
        })
      : null

    const pollRecordId = `poll-${randomUUID()}`
    const tObservedMs = convergence.evidence.tObservedMs ?? this.nextHostTimestampMs()
    const rawCorr = Array.isArray(args.correlationIds)
      ? args.correlationIds.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      : typeof args.correlationId === 'string' && args.correlationId.trim()
        ? [args.correlationId.trim()]
        : []
    const lastVisibleBody = this.scrub(
      lastBrokerResult ? (lastBrokerResult as { result: BrokerExchangeResult }).result.body : '',
    )
    const lastVisiblePath = this.scrub(parsedPoll.brokerRequest.pathAndQuery)
    const verifiedCorr = rawCorr.filter(
      c =>
        (this.mintedCanaries.has(c.toLowerCase()) || c.length >= 4) &&
        (lastVisibleBody.includes(c) || lastVisiblePath.includes(c)),
    )
    const entityId =
      typeof args.entityId === 'string' &&
      args.entityId.trim() &&
      (lastVisibleBody.includes(args.entityId.trim()) ||
        lastVisiblePath.includes(args.entityId.trim()))
        ? args.entityId.trim()
        : undefined

    const pollRecord: HostAsyncPollRecord = {
      id: pollRecordId,
      ...(triggerExchangeId ? { triggerExchangeId } : {}),
      tTriggerMs: convergence.evidence.tTriggerMs,
      tObservedMs,
      converged: convergence.converged,
      ...(verifiedCorr.length > 0 ? { correlationIds: verifiedCorr } : {}),
      ...(entityId ? { entityId } : {}),
      ...(finalRecord
        ? {
            observedValueDigests: [finalRecord.response?.bodySha256].filter((v): v is string =>
              Boolean(v),
            ),
          }
        : {}),
    }
    this.asyncPollRecords.set(pollRecordId, pollRecord)

    this.transcript.record({
      op: 'async_poll',
      startedAt: convergence.evidence.tTriggerMs,
      durationMs: convergence.evidence.elapsedMs,
      request: {
        origin: parsedPoll.requestMeta.origin,
        method: 'POLL',
        pathAndQuery: this.scrubKernel(parsedPoll.requestMeta.pathAndQuery),
        headers: {},
        bodyBytes: 0,
        bodySha256: createHash('sha256').update(pollRecordId).digest('hex'),
        personaHandle: parsedPoll.requestMeta.personaHandle ?? null,
        sessionRole: parsedPoll.requestMeta.sessionRole ?? 'probe',
        actorRoleLabel: parsedPoll.requestMeta.actorRoleLabel ?? null,
        actorTenant: parsedPoll.requestMeta.actorTenant ?? null,
        actorPrivilege: parsedPoll.requestMeta.actorPrivilege ?? null,
        nonce,
      },
      artifact: {
        kind: 'async_poll',
        pollRecordId,
        converged: convergence.converged,
        tTriggerMs: convergence.evidence.tTriggerMs,
        tObservedMs,
      },
    })

    return this.scrubRecord({
      pollRecordId,
      converged: convergence.converged,
      status: convergence.status,
      exchangeId: finalRecord?.exchangeId ?? null,
      exchange: finalExchangeView,
      evidence: convergence.evidence,
    })
  }
}
