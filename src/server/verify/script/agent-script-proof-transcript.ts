/**
 * Host transcript projections for agent-script proofs: per-hop actor attribution, request-body
 * correlation, host fact-log -> `ScriptProofExchange` conversion, and confirmed-composite normalization.
 */
import type {
  CompositeProofReceipt,
  CompositeReceiptVerification,
  HostSignedTranscript,
} from '../../composite-receipt.ts'
import type { EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import {
  isCredentiallessExchange,
  UNAUTHENTICATED_HOP_ACTOR,
} from '../../core/dedup/root-violation-edge.ts'
import type { ScriptProofExchange } from '../../proof-receipt.ts'
import type { TranscriptStore } from '../rpc/verify-rpc.ts'

type HostEntry = NonNullable<HostSignedTranscript['entries']>[number]
const NETWORK_OPS: ReadonlySet<string> = new Set(['http', 'http2', 'race'])

/** A host network exchange observed with no persona, capability, host-bound identity, session, or credential header. */
function isCredentiallessHostEntry(e: HostEntry): boolean {
  const wire = e.wireCredentialProvenance
  if (
    (e.op && !NETWORK_OPS.has(e.op)) ||
    wire?.authenticated ||
    (e.step.actor.auth && e.step.actor.auth !== 'unknown')
  )
    return false
  const headerNames = e.step.requestHeaders
    ? [
        ...Object.keys(e.step.requestHeaders),
        ...(wire?.headerNames ?? []),
        ...(wire?.cookieNames?.length ? ['cookie'] : []),
      ]
    : null
  return isCredentiallessExchange(
    [
      e.actorPersona,
      e.step.actor.handle,
      e.step.actor.role,
      e.step.actor.tenant,
      e.actorRoleLabel,
      e.actorTenant,
      e.actorPrivilege,
      e.sessionId,
      e.consumedCapabilityId,
      e.consumedCapabilities ?? [],
      e.cryptoAttestations ?? [],
      wire?.personaHandle,
      wire?.session,
    ],
    headerNames,
  )
}

/**
 * Host persona per composite hop: the first resolved exchange's host persona / actor handle; `'unauthenticated'` when
 * the hop resolved >=1 exchange and every one was observed credentialless; `null` (unknown) otherwise.
 */
export function extractHopActors(
  receipt: CompositeProofReceipt,
  transcript: HostSignedTranscript,
): Record<string, string | null> {
  const byId = new Map((transcript.entries ?? []).map(entry => [entry.exchangeId, entry]))
  const actors: Record<string, string | null> = {}
  for (const hop of receipt.hops) {
    const entries = hop.exchangeIds
      .map(exId => byId.get(exId))
      .filter((e): e is HostEntry => Boolean(e))
    const persona = entries.map(e => e.actorPersona || e.step.actor.handle).find(Boolean) ?? null
    actors[hop.hopId] =
      persona ??
      (entries.length > 0 && entries.every(isCredentiallessHostEntry)
        ? UNAUTHENTICATED_HOP_ACTOR
        : null)
  }
  return actors
}

export interface CapturedRequestBody {
  method: string
  origin: string
  pathAndQuery: string
  body: string
}

export function correlateCapturedRequestBodies(
  transcript: TranscriptStore,
  captured: readonly CapturedRequestBody[],
): Map<string, string> {
  const byId = new Map<string, string>()
  if (captured.length === 0) return byId
  const remaining = [...captured]
  for (const rec of transcript.list()) {
    if (!rec.request || (rec.op !== 'http' && rec.op !== 'http2' && rec.op !== 'race')) continue
    const method = rec.request.method.toUpperCase()
    const origin = rec.request.origin
    const pq = rec.request.pathAndQuery
    const idx = remaining.findIndex(
      item => item.method === method && item.origin === origin && item.pathAndQuery === pq,
    )
    if (idx >= 0) {
      byId.set(rec.exchangeId, remaining[idx]!.body)
      remaining.splice(idx, 1)
    }
  }
  return byId
}

export function factLogToScriptExchanges(
  factLog: HostFactLog,
  sanitizer: EgressSanitizer,
): ScriptProofExchange[] {
  return factLog.orderedExchanges().flatMap(fact => {
    if (fact.op === 'browser') return []
    const workerView = factLog.buildWorkerView(fact.exchangeId, sanitizer, 'worker_rpc')
    const body = workerView?.responseBody ?? undefined
    const requestBody = fact.rawRequestBody
    return [
      {
        exchangeId: fact.exchangeId,
        ...(fact.op ? { op: fact.op } : {}),
        seq: fact.seq,
        ...(fact.startedAt !== undefined ? { startedAt: fact.startedAt } : {}),
        ...(fact.endedAt !== undefined ? { endedAt: fact.endedAt } : {}),
        method: fact.method,
        pathAndQuery: fact.pathAndQuery,
        origin: fact.origin,
        status: fact.status,
        durationMs: fact.durationMs,
        personaHandle: fact.actor,
        sessionRole: fact.sessionRole ?? null,
        actorRoleLabel: fact.actorRoleLabel ?? null,
        ambientAuth: fact.ambientAuth,
        sessionSameSite: fact.sameSite,
        ...(fact.consumedCapabilityId !== undefined
          ? { consumedCapabilityId: fact.consumedCapabilityId }
          : {}),
        ...(fact.consumedCapabilities
          ? { consumedCapabilities: [...fact.consumedCapabilities] }
          : {}),
        ...(fact.sessionId !== undefined ? { sessionId: fact.sessionId } : {}),
        ...(fact.artifact !== undefined ? { artifact: fact.artifact } : {}),
        ...(body !== undefined ? { body } : {}),
        ...(requestBody !== null ? { requestBody } : {}),
        requestHeaders: { ...fact.requestHeaders },
        responseHeaders: { ...fact.responseHeaders },
      },
    ]
  })
}

export function normalizeCompositeForBundle(
  receipt: CompositeProofReceipt,
  verification: CompositeReceiptVerification,
): CompositeProofReceipt {
  const effSummary =
    receipt.terminalImpact.summary && receipt.terminalImpact.summary.length > 0
      ? receipt.terminalImpact.summary
      : receipt.terminalImpact.claimedImpact
  const terminalImpact = effSummary
    ? {
        ...receipt.terminalImpact,
        summary: effSummary,
        claimedImpact: receipt.terminalImpact.claimedImpact || effSummary,
      }
    : receipt.terminalImpact
  const termEndpoint = verification.terminalEndpoint?.trim() || ''
  const hops = termEndpoint
    ? receipt.hops.map(h =>
        h.hopId === terminalImpact.terminalHopId && !h.target.pathAndQuery
          ? { ...h, target: { ...h.target, pathAndQuery: termEndpoint } }
          : h,
      )
    : receipt.hops
  return { ...receipt, hops, terminalImpact }
}
