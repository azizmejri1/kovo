/**
 * The pre-swarm stage's ONE brokered egress (`layer: orchestration`): every seed / replay / Plane-1 adjudication send
 * rides the host breaker, is recorded + coverage-noted, and races the stage's child deadline signal, so no consumer can
 * hold the stage past its hard deadline (split from `run-session-pre-swarm.ts`).
 */
import type { AutorizeReplayTransport } from '../engine/autorize-replay.ts'
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { sendThroughHostBreaker } from '../engine/host-timeout-breaker.ts'
import { normalizeHttpMethod } from '../engine/live-bootstrap.ts'
import { applySyntheticWireTarget } from '../protocol/wire-target.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import { raceStageSignal } from './run-session-plane1-verify.ts'
import type { RunSession } from './run-session.ts'

export type SessionStageEvent = (
  kind: string,
  message: string,
  detail: Record<string, unknown>,
) => void

/** The session's secret-free run-event sink (stamped with the assignment; a closed store is ignored). */
export function sessionEventSink(session: RunSession): SessionStageEvent {
  const { graph, run, assignment } = session
  return (kind, message, detail) => {
    try {
      graph.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail })
    } catch {
      /* ignore if closed */
    }
  }
}

export interface SessionTransportOptions {
  /** The stage's (or seed sweep's) child deadline signal: every broker call aborts with it. */
  readonly signal: AbortSignal
  /** Seed probes never trigger a persona re-login on an auth-shaped reply. */
  readonly disableAutoReauth?: boolean
  readonly onRequest?: () => void
}

export function autorizeSessionTransport(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: SessionTransportOptions,
): AutorizeReplayTransport {
  const { graph, run, assignment, grant, secrets, metrics } = session
  const { signal, onRequest } = opts
  const breaker = graph.originBudgetBreaker
  const emit = sessionEventSink(session)
  const hooks = {
    aborted: () => signal.aborted,
    emitQuarantined: (msg: string, detail: Record<string, string | number>) =>
      emit('host.quarantined', msg, detail),
  }
  return async req => {
    // ONE wire-target seam for every stage send: a synthetic `#gql:` / `#next-action:` operation key never reaches the
    // broker as a URL fragment (`url_fragment_forbidden`); an untranslatable key fails closed with typed telemetry.
    const wire = applySyntheticWireTarget({
      method: req.method,
      path: req.pathAndQuery,
      headers: req.headers,
      body: req.body ?? null,
    })
    if (!wire.ok) {
      emit(
        'pre_swarm.wire_target_rejected',
        'Pre-swarm send refused: untranslatable synthetic operation key.',
        {
          errorCode: wire.errorCode,
          method: normalizeHttpMethod(req.method),
        },
      )
      return null
    }
    onRequest?.()
    try {
      // Every stage send races its deadline signal: no broker call can hold the stage past its hard deadline.
      const res = await raceStageSignal(
        sendThroughHostBreaker(breaker, req.origin, hooks, () =>
          graph.broker.executeHttp(
            {
              origin: req.origin,
              method: normalizeHttpMethod(req.method),
              pathAndQuery: wire.path,
              headers: wire.headers,
              ...(req.body !== undefined ? { body: req.body } : {}),
              ...(req.persona ? { persona: req.persona } : {}),
              ...(req.csrfBind ? { csrfBind: true } : {}),
              ...(opts.disableAutoReauth ? { disableAutoReauth: true } : {}),
              assignmentId: assignment.id,
              timeoutMs: breaker.requestTimeoutMs,
              secrets,
            },
            grant,
            signal,
          ),
        ),
        signal,
      )
      if (res === null) return null
      metrics.probesSent += 1
      const saved = graph.exchangeRecorder.record({
        assignmentId: assignment.id,
        exchange: res,
        secrets,
        requestedPersona: req.persona,
      })
      graph.storage.noteEndpointProbe({
        runId: run.id,
        scopeRevision: run.scopeRevision,
        origin: res.origin,
        method: res.method,
        pathAndQuery: res.pathAndQuery,
        testedClass: 'autorize_pre_swarm',
        source: 'surface_probe',
        status: res.status,
      })
      executed.push({
        exchangeId: saved.id,
        origin: res.origin,
        method: res.method,
        pathAndQuery: res.pathAndQuery,
        status: res.status,
        timestampMs: Date.now(),
        ...(req.persona ? { persona: req.persona } : {}),
      })
      return {
        status: res.status,
        responseHeaders: res.respHeaders ?? {},
        responseBody: stripNamedSecrets(res.body ?? '', secrets),
        hostExchangeId: saved.id,
      }
    } catch {
      return null
    }
  }
}
