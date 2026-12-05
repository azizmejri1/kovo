/**
 * ExchangeRecorder — the ONE canonical `broker_exchanges` row shape (layer `verify`).
 *
 * Every live broker hop (v9 agentic transport, `run_experiment` / `verify_claim` arms, the `--no-llm` matrix sweep,
 * orchestration broker callbacks) and every kernel replay-transcript exchange cited by a confirmed receipt persists
 * through `recordWireExchange`, so the row always carries the same normalized fields: requested-persona fallback,
 * the C10 alias-invariant `credentialFingerprint` (broker `principalCredentialFingerprint`), copied headers,
 * finite status / latency, pre-scrub `secretMatches`, and write-time body + header redaction (`Store.recordExchange`).
 */
import type { BrokerExchangeResult } from '../boundary/transport/broker-types.ts'
import type { NamedSecret } from '../redact.ts'
import type { Run, Store } from '../store.ts'

/** A wire exchange as the broker returned it, or a host replay-transcript row projected onto the same fields. */
export type WireExchange = Pick<
  BrokerExchangeResult,
  'origin' | 'method' | 'pathAndQuery' | 'status' | 'body'
> &
  Partial<
    Pick<
      BrokerExchangeResult,
      | 'finalOrigin'
      | 'redirectOrigins'
      | 'personaHandle'
      | 'mediaType'
      | 'reqHeaders'
      | 'respHeaders'
      | 'durationMs'
      | 'secretMatches'
      | 'principalCredentialFingerprint'
    >
  >

interface RecordWireExchangeInput {
  readonly run: Pick<Run, 'id' | 'scopeRevision'>
  readonly assignmentId: string
  readonly exchange: WireExchange
  readonly secrets: readonly NamedSecret[]
  /** Principal the caller asked the broker to act as; attributed only when the broker reported no persona. */
  readonly requestedPersona?: string | null
}

/** Persist one wire exchange under the canonical row shape and return its host exchange id. */
export function recordWireExchange(
  storage: Pick<Store, 'recordExchange'>,
  input: RecordWireExchangeInput,
): { readonly id: string } {
  const ex = input.exchange
  const status = Number.isFinite(ex.status) ? ex.status : 0
  const durationMs = Number.isFinite(ex.durationMs)
    ? Math.max(0, Math.round(ex.durationMs ?? 0))
    : 0
  const saved = storage.recordExchange({
    runId: input.run.id,
    assignmentId: input.assignmentId,
    scopeRevision: input.run.scopeRevision,
    origin: ex.origin,
    finalOrigin: ex.finalOrigin ?? ex.origin,
    redirectOrigins: [...(ex.redirectOrigins ?? [])],
    method: ex.method.toUpperCase(),
    pathAndQuery: ex.pathAndQuery,
    personaHandle: ex.personaHandle ?? input.requestedPersona ?? null,
    status,
    mediaType: ex.mediaType ?? '',
    reqHeaders: { ...ex.reqHeaders },
    respHeaders: { ...ex.respHeaders },
    body: ex.body ?? '',
    durationMs,
    // C10 principal-disjointness: alias-invariant (the persona-salted `credentialFingerprint` stays on custody meta).
    credentialFingerprint: ex.principalCredentialFingerprint ?? null,
    ...(ex.secretMatches ? { secretMatches: ex.secretMatches } : {}),
    secrets: input.secrets,
  })
  return { id: saved.id }
}
