/**
 * Host-signed transcript, HostFactLog, single-hop / composite verdict relays and the prove-handler
 * host of the `VerifyRpcServer` class chain.
 */
import type { Grant } from '../../boundary/transport/broker.ts'
import {
  resolveTranscriptReplayMode,
  signHostRecord,
  verifyHostRecordSignature,
} from '../../composite-receipt.ts'
import type {
  CompositeReceiptVerification,
  CompositeVerifyOptions,
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostOobEvent,
  HostSignableRecord,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../../composite-receipt.ts'
import { augmentCompositeReceiptWithAutoDag } from '../../composite-autodag.ts'
import { evaluatePolicyJudge } from '../../policy-judge.ts'
import { compileVerifyFixPredicate } from '../../verify-fix-predicate.ts'
import { HostFactLog, deriveAmbientAuthFromHeaders } from '../../host-fact-log.ts'
import {
  defaultTerminalOracleRegistry,
  evaluateSingleHopProductionEnvelope,
} from '../../terminal-oracle-registry.ts'
import type { TerminalOracleResult } from '../../terminal-oracle-registry.ts'
import { resolvePersonaIdentity } from '../../oracle-invariants.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { buildHostAuthPlacement } from '../script/verify-support.ts'
import { sameSiteFromRecord } from '../../verify-claims.ts'
import type { TranscriptStore, VerifyCanaryBroker, VerifyClaim } from '../../verify-claims.ts'
import type { ProveHandlerHost, ProveHttpExchangeResult } from '../../verify-prove-handlers.ts'
import { VerifyRpcCryptoBase } from './verify-rpc-crypto.ts'
import { eligibleOobPersonaHandles } from '../inline/oob-persona-eligibility.ts'
import type { OobReceiptCustodyBoundary } from '../../kernel/oracles/oob-custody.ts'

export function hostPersonaRoleLabels(
  grant: Pick<Grant, 'personas'> | undefined,
): Record<string, string> | undefined {
  return grant?.personas?.size
    ? Object.fromEntries(
        [...grant.personas.entries()]
          .filter(([, p]) => Boolean(p.roleLabel))
          .map(([h, p]) => [h, p.roleLabel]),
      )
    : undefined
}

export abstract class VerifyRpcTranscriptBase extends VerifyRpcCryptoBase {
  protected abstract exchangeViewFromTranscript(exchangeId: string): ProveHttpExchangeResult | null
  /** R3-05: K4-confirmed boundary tiers keyed by broker OOB token (host memory only; never worker-writable). */
  private readonly oobCustodyBoundaries = new Map<string, OobReceiptCustodyBoundary>()

  /** Construct a host-signed HostSignedTranscript over all recorded exchanges, OOB events, browser traces, and async polls. */
  buildHostSignedTranscript(): HostSignedTranscript {
    const entries: HostTranscriptEntry[] = []
    const oobEvents: HostOobEvent[] = []
    const browserTraces: HostBrowserTrace[] = []
    const asyncPollRecords: HostAsyncPollRecord[] = []

    const sign = <
      T extends HostTranscriptEntry | HostOobEvent | HostBrowserTrace | HostAsyncPollRecord,
    >(
      rec: T,
    ): T => ({
      ...rec,
      hostSignature: signHostRecord(rec, this.compositeSigningKey),
    })

    for (const record of this.transcript.list()) {
      const prov = this.exchangeProvenance.get(record.exchangeId)
      const ts = prov?.timestampMs ?? record.startedAt

      if (record.op === 'oob') {
        const token = record.artifact?.token
        const boundary = token
          ? this.oobCustodyBoundaries.get(token.trim().toLowerCase())
          : undefined
        const oobRec: HostOobEvent = {
          id: record.exchangeId,
          ...(record.artifact?.token ? { token: record.artifact.token } : {}),
          ...(record.request?.origin ? { targetOrigin: record.request.origin } : {}),
          delivered: Boolean(record.artifact?.hit),
          receivedAtMs: ts,
          ...(prov && prov.emittedCapabilities.size > 0
            ? { emittedCapabilities: [...prov.emittedCapabilities] }
            : {}),
          ...(prov && prov.observedResponseDigests.size > 0
            ? { observedValueDigests: [...prov.observedResponseDigests] }
            : {}),
          ...(prov && prov.correlationIds.size > 0
            ? { correlationIds: [...prov.correlationIds] }
            : {}),
          ...(boundary ? { custodyBoundary: { ...boundary } } : {}),
        }
        oobEvents.push(sign(oobRec))
        continue
      }

      if (record.op === 'browser') {
        const traceRec: HostBrowserTrace = {
          id: record.exchangeId,
          origin: record.request?.origin ?? '',
          sinks: record.artifact?.executedSentinels ?? [],
          timestampMs: ts,
          actorPersona: record.request?.personaHandle ?? null,
          ...(prov && prov.emittedCapabilities.size > 0
            ? { emittedCapabilities: [...prov.emittedCapabilities] }
            : {}),
          ...(prov && prov.observedResponseDigests.size > 0
            ? { observedValueDigests: [...prov.observedResponseDigests] }
            : {}),
          ...(prov && prov.correlationIds.size > 0
            ? { correlationIds: [...prov.correlationIds] }
            : {}),
        }
        browserTraces.push(sign(traceRec))
        continue
      }

      if (record.op === 'async_poll') continue

      // H-9 / R2-C-9: Kernel plane uses unmodified response bytes and kernel-only sanitized request fields (never vault-scrubbed).
      const kernelBody =
        this.rawBodies.get(record.exchangeId) ?? this.transcript.body(record.exchangeId) ?? ''
      let parsedJson: unknown
      if (kernelBody.trim()) {
        try {
          parsedJson = JSON.parse(kernelBody)
        } catch {
          parsedJson = undefined
        }
      }
      const kernelReqBody = prov?.kernelRequestBody ?? prov?.rawRequestBody
      let parsedReqJson: unknown
      if (kernelReqBody?.trim()) {
        try {
          parsedReqJson = JSON.parse(kernelReqBody)
        } catch {
          parsedReqJson = undefined
        }
      }
      // R2-H-8: Prefer capability-injected actor provenance when Authorization/Cookie was supplied by a capability.
      const capActor = prov?.authCapabilityActor ?? null,
        req = record.request
      const handle = capActor ? capActor.handle : (req?.personaHandle ?? null)
      const signedLabel = capActor ? capActor.roleLabel : (req?.actorRoleLabel ?? null)
      const typedTenant = capActor ? capActor.tenant : req?.actorTenant
      const typedPriv = capActor ? capActor.role : req?.actorPrivilege
      const idn = resolvePersonaIdentity({
        roleLabel: signedLabel,
        tenantRef: typedTenant ?? null,
        privilege: typedPriv ?? null,
        handle,
      })
      const hIdn =
        !capActor &&
        handle &&
        ((idn.role === null && typedPriv === undefined) ||
          (idn.tenant === null && typedTenant === undefined))
          ? resolvePersonaIdentity({ roleLabel: handle, handle })
          : null
      const role = idn.role ?? (!capActor && typedPriv === undefined ? (hIdn?.role ?? null) : null)
      const tenant = capActor
        ? (capActor.tenant ?? null)
        : (idn.tenant ?? (typedTenant === undefined ? (hIdn?.tenant ?? null) : null)) // B1: capability tenant is server-bound only
      const rawRole = record.request?.sessionRole
      const arm: ImpactStep['arm'] =
        rawRole === 'control' || rawRole === 'setup' || rawRole === 'cleanup' || rawRole === 'probe'
          ? rawRole
          : 'probe'
      const pathAndQuery =
        prov?.kernelPathAndQuery ?? this.scrubKernel(record.request?.pathAndQuery ?? '/')
      const kernelReqHeaders =
        prov?.kernelRequestHeaders ??
        (record.request?.headers ? this.scrubKernelHeaderMap(record.request.headers) : null)
      const route = pathAndQuery.split('?')[0].replace(/\/+$/, '').toLowerCase() || '/'
      const status =
        record.response?.status != null && Number.isFinite(Number(record.response.status))
          ? Number(record.response.status)
          : record.op === 'crypto' || record.op === 'capability'
            ? 200
            : null

      const wireProv = prov?.wireCredentialProvenance ?? record.request?.wireCredentialProvenance
      const explicitPlacement =
        prov?.authPlacement ??
        record.request?.credentialPlacement ??
        (wireProv
          ? buildHostAuthPlacement({ wireProvenance: wireProv, requestHeaders: kernelReqHeaders })
          : undefined)
      const entry: HostTranscriptEntry = {
        exchangeId: record.exchangeId,
        seq: record.seq,
        op: record.op,
        ...(record.raceTransport ? { raceTransport: record.raceTransport } : {}),
        startedAt: record.startedAt,
        endedAt: record.startedAt + Math.max(0, record.durationMs),
        durationMs: record.durationMs,
        ...(prov?.carrierText ? { carrierText: prov.carrierText } : {}),
        ...(prov?.evidenceRole
          ? { evidenceRole: prov.evidenceRole }
          : record.op === 'crypto' || record.op === 'capability'
            ? { evidenceRole: `host_${record.op}_op` }
            : {}),
        ...(explicitPlacement ? { credentialPlacement: explicitPlacement } : {}),
        ...(wireProv ? { wireCredentialProvenance: wireProv } : {}),
        step: {
          id: record.exchangeId,
          arm,
          method: (record.request?.method ?? 'GET').toUpperCase(),
          route,
          pathAndQuery,
          status,
          actor: {
            handle,
            role,
            tenant,
            auth: deriveAmbientAuthFromHeaders(kernelReqHeaders, undefined, explicitPlacement),
            sameSite: sameSiteFromRecord(record),
          },
          ...(parsedJson !== undefined ? { json: parsedJson } : {}),
          body: kernelBody,
          ...(parsedReqJson !== undefined ? { requestJson: parsedReqJson } : {}),
          requestHeaders: kernelReqHeaders,
          responseHeaders: record.response?.headers ?? null,
          durationMs: record.durationMs,
          ...(prov?.evidenceRole ? { evidenceRole: prov.evidenceRole } : {}),
        },
        timestampMs: ts,
        actorPersona: handle,
        actorRoleLabel: signedLabel,
        ...(typedTenant !== undefined ? { actorTenant: typedTenant } : {}),
        ...(typedPriv !== undefined ? { actorPrivilege: typedPriv } : {}),
        ...(prov && prov.emittedCapabilities.size > 0
          ? { emittedCapabilities: [...prov.emittedCapabilities] }
          : {}),
        ...(prov && prov.observedResponseDigests.size > 0
          ? { observedResponseDigests: [...prov.observedResponseDigests] }
          : {}),
        ...(prov && prov.consumedCapabilities.size > 0
          ? { consumedCapabilities: [...prov.consumedCapabilities] }
          : {}),
        ...(prov && prov.injectedRequestDigests.size > 0
          ? { injectedRequestDigests: [...prov.injectedRequestDigests] }
          : {}),
        ...(prov && prov.cryptoAttestations.length > 0
          ? { cryptoAttestations: prov.cryptoAttestations.map(a => ({ ...a })) }
          : {}),
        ...(prov?.entityId ? { entityId: prov.entityId } : {}),
        ...(prov && prov.correlationIds.size > 0
          ? { correlationIds: [...prov.correlationIds] }
          : {}),
        ...(prov?.cleanSession !== undefined ? { cleanSession: prov.cleanSession } : {}),
        ...(prov?.replayAttempt ? { replayAttempt: prov.replayAttempt } : {}),
        ...(prov?.raceBatchId ? { raceBatchId: prov.raceBatchId } : {}),
        ...(record.hostExpressionChallenge
          ? { hostExpressionChallenge: record.hostExpressionChallenge }
          : {}),
        ...(record.hostTimingStamp ? { hostTimingChallenge: record.hostTimingStamp } : {}),
        ...(record.hostBooleanPair ? { hostBooleanPair: record.hostBooleanPair } : {}),
        ...((record.hostRedirectHost ?? record.hostRedirectCanary?.host) !== undefined
          ? { hostRedirectCanaryHost: record.hostRedirectHost ?? record.hostRedirectCanary?.host }
          : {}),
        ...(record.hostRedirectCanary ? { hostRedirectCanary: record.hostRedirectCanary } : {}),
      }
      entries.push(sign(entry))
    }

    for (const poll of this.asyncPollRecords.values()) {
      asyncPollRecords.push(sign(poll))
    }

    return { entries, oobEvents, browserTraces, asyncPollRecords, runId: this.options.runId }
  }

  /** Verify a host-signed transcript record against this session's private HMAC key without exposing the key. */
  verifyHostSignature(record: HostSignableRecord): boolean {
    return verifyHostRecordSignature(record, this.compositeSigningKey)
  }

  /** Build a read-only kernel-plane HostFactLog from this session's host-signed transcript. */
  buildHostFactLog(): HostFactLog {
    return HostFactLog.fromTranscript(this.buildHostSignedTranscript())
  }

  /** A2: evaluate a host-built single-hop agent-script receipt through the production 1-node composite envelope (this session's private signing key + host persona policy); `factLog` must carry entries signed by this session. */
  evaluateSingleHopReceipt(
    factLog: HostFactLog,
    built: Parameters<typeof evaluateSingleHopProductionEnvelope>[1],
  ): TerminalOracleResult {
    const personaRoleLabels = hostPersonaRoleLabels(this.options.grant)
    return evaluateSingleHopProductionEnvelope(factLog, built, {
      signingKey: this.compositeSigningKey,
      compositeOptions: {
        ...(personaRoleLabels ? { personaRoleLabels } : {}),
        ...this.options.compositeVerifyOptions,
      },
    })
  }

  /** Host-side verification of a CompositeProofReceipt against this session's signed transcript & capability vault. */
  verifyComposite(
    rawReceipt: unknown,
    options?: Omit<CompositeVerifyOptions, 'signingKey'>,
  ): CompositeReceiptVerification {
    const factLog = HostFactLog.fromTranscript(this.buildHostSignedTranscript()),
      personaRoleLabels = hostPersonaRoleLabels(this.options.grant)
    const res = defaultTerminalOracleRegistry.evaluate(
      factLog,
      { kind: 'composite', receipt: rawReceipt },
      {
        compositeOptions: {
          autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
          ...(personaRoleLabels ? { personaRoleLabels } : {}),
          ...this.options.compositeVerifyOptions,
          ...options,
        },
        signingKey: this.compositeSigningKey,
        strictHostDerivation: true,
        policyJudgeEvaluator: evaluatePolicyJudge,
        compileFixPredicate: compileVerifyFixPredicate,
      },
    )
    return res.composite!
  }

  /** Host record + coarse worker view of a `composite.verify` verdict (the facade validates the receipt and budget). */
  protected relayCompositeVerification(input: {
    verdict: CompositeReceiptVerification
    rawObj: Record<string, unknown>
    ti: Record<string, unknown> | null
    hops: unknown[]
    route: string | null
    exchangeIds: string[]
    termExIds: string[]
  }): unknown {
    const { verdict, rawObj, ti, hops, route, exchangeIds, termExIds } = input
    const terminalExchangeId =
      typeof ti?.terminalExchangeId === 'string' && ti.terminalExchangeId.trim()
        ? ti.terminalExchangeId.trim()
        : (termExIds[termExIds.length - 1] ?? null)
    const hostRejectedBy = verdict.confirmed
      ? null
      : (verdict.rejectedBy ??
        (verdict.failedStage ? `composite_${verdict.failedStage}` : 'composite_receipt'))
    const hostMissingEvidence = verdict.confirmed
      ? []
      : verdict.missingEvidence?.length
        ? [...verdict.missingEvidence]
        : [hostRejectedBy ?? 'composite_receipt']
    const chainId = this.scrub(
      verdict.chainId || (typeof rawObj?.chainId === 'string' ? rawObj.chainId : 'invalid'),
    )
    const terminalVulnClass = this.scrub(
      verdict.terminalVulnClass ||
        (typeof rawObj?.terminalVulnClass === 'string' ? rawObj.terminalVulnClass : 'unknown'),
    )
    const scrubbedRoute = route ? this.scrub(route) : null
    const transcriptReplayMode = resolveTranscriptReplayMode(verdict) // A2(b): propagate the verdict's own mode; never default missing/schema-failed to Mode A.
    const recorded = this.transcript.recordCompositeVerification({
      chainId,
      terminalVulnClass,
      ...(transcriptReplayMode ? { replayMode: transcriptReplayMode } : {}),
      hopCount: verdict.hopCount,
      confirmed: verdict.confirmed,
      verifiedEdgeCount: verdict.verifiedEdges.filter(e => e.verified).length,
      reason: this.scrub(verdict.reason),
      ...(verdict.failedStage ? { failedStage: verdict.failedStage } : {}),
      rejectedBy: hostRejectedBy,
      missingEvidence: this.scrubRecord(hostMissingEvidence),
      exchangeIds,
      terminalExchangeId,
      route: scrubbedRoute,
    } as Parameters<TranscriptStore['recordCompositeVerification']>[0])
    const cwe = /\bCWE-\d{1,4}\b/i
      .exec(
        `${String(rawObj?.cwe ?? '')} ${String(ti?.cwe ?? '')} ${String(rawObj?.terminalVulnClass ?? '')} ${String(ti?.summary ?? ti?.claimedImpact ?? '')}`,
      )?.[0]
      ?.toUpperCase()
    const hopCount = typeof verdict.hopCount === 'number' ? verdict.hopCount : hops.length
    // R2-C-3: Return coarse confirmed/rejected diagnostics to the worker (NEVER raw leaf/stage/edge oracle feedback).
    // C19: the worker never sees an intermediate settling status; anything not confirmed is rejected.
    const workerReason = verdict.confirmed
      ? 'composite_verification_confirmed'
      : 'composite_verification_rejected'
    const workerRejectedBy = verdict.confirmed ? null : 'composite_receipt'
    const workerMissing = verdict.confirmed ? [] : ['composite_receipt']
    const claim: Extract<VerifyClaim, { kind: 'composite_receipt' }> = {
      kind: 'composite_receipt',
      verificationId: recorded.verificationId,
      chainId,
      terminalVulnClass,
      ...(cwe ? { cwe } : {}),
      ...(scrubbedRoute ? { route: scrubbedRoute } : {}),
      exchangeIds,
      ...(terminalExchangeId ? { terminalExchangeId } : {}),
      ...(transcriptReplayMode ? { replayMode: transcriptReplayMode } : {}),
      hopCount,
      ...(rawObj ? { compositeReceipt: rawObj } : {}),
      ...(!verdict.confirmed
        ? { rejectedBy: workerRejectedBy, missingEvidence: workerMissing, reason: workerReason }
        : {}),
    }
    return this.scrubRecord({
      confirmed: verdict.confirmed,
      ok: verdict.confirmed,
      verified: verdict.confirmed,
      status: verdict.confirmed ? 'confirmed' : 'rejected',
      chainId,
      terminalVulnClass,
      ...(transcriptReplayMode ? { replayMode: transcriptReplayMode } : {}),
      hopCount,
      ...(verdict.confirmed
        ? {
            modeBVerified: verdict.modeBVerified,
            verifiedEdgeCount: verdict.verifiedEdges.filter(e => e.verified).length,
          }
        : {}),
      ...(scrubbedRoute ? { terminalEndpoint: scrubbedRoute } : {}),
      verificationId: recorded.verificationId,
      reason: workerReason,
      rejectedBy: workerRejectedBy,
      missingEvidence: workerMissing,
      claim,
    })
  }

  protected proveHost(): ProveHandlerHost {
    return {
      runId: this.options.runId,
      transcript: this.transcript,
      defaultOrigin: this.options.targetOrigins?.[0],
      canaryBroker:
        this.options.canary ??
        (this.options.grant as Grant & { canaryBroker?: VerifyCanaryBroker }).canaryBroker,
      diffDigestKey: this.compositeSigningKey,
      ...(this.options.defaultVulnClass ? { defaultVulnClass: this.options.defaultVulnClass } : {}),
      runHttpExchange: async (args, nonce, stamps) =>
        (await this.handleHttp(args, nonce, 'http', stamps)) as ProveHttpExchangeResult,
      exchangeViewFromTranscript: id => this.exchangeViewFromTranscript(id),
      exchangeCleanSession: id => this.exchangeProvenance.get(id)?.cleanSession,
      runOob: args => this.handleOob(args),
      attestOobCustodyBoundary: (token, boundary) => {
        if (token.trim())
          this.oobCustodyBoundaries.set(token.trim().toLowerCase(), Object.freeze({ ...boundary }))
      },
      oobEligiblePersonas: () => eligibleOobPersonaHandles(this.options.grant?.personas),
      runRace: (args, nonce) => this.handleRace(args, nonce),
      scrubRecord: value => this.scrubRecord(value),
    }
  }
}
