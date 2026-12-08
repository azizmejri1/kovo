/**
 * C32 W1 Slice 2A: Plane-1 anomaly verification through the ONE authoritative host verification path.
 *
 * Every `AutorizeAnomaly` the `$0` replay surfaces is adjudicated by the SAME `adjudicateTranscriptWithChoreography`
 * (`verify/adjudicator` -> `verify/inline/verify-auto-choreograph.ts` -> untouched kernel) the agentic `verify_claim`
 * tool uses: the recorded replay arms (owner baseline, attacker variant, anonymous control) are the transcript, missing
 * controls (victim seed, baselines, readbacks, privileged controls) are host-choreographed through the stage's own
 * brokered transport, and a confirmed receipt persists through `persistConfirmedScriptProofFinding`. There is no second
 * Plane-1 confirmer. Both `--no-llm` and `agentic` sessions run it identically.
 *
 * Deadline: every brokered send races the stage `AbortSignal` (`raceStageSignal`), so neither replay nor adjudication
 * can outlive the hard pre-swarm stage deadline; every anomaly that does not confirm settles as a dossier (lead).
 */
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { AutorizeAnomaly, AutorizeAnomalyKind } from '../engine/autorize-diff.ts'
import { makeAutorizeDossier, type AutorizeAnomalyDossier } from '../engine/autorize-dossier.ts'
import {
  mapAutorizePool,
  resolveAutorizePoolConcurrency,
  type AutorizeReplayTransport,
} from '../engine/autorize-replay.ts'
import type { ReplayTranscriptExchange } from '../engine/finding-narrative.ts'
import type { PreSwarmConfirmedOutcome } from '../engine/option7-types.ts'
import type { IntraTenantRolePremise } from '../kernel/index.ts'
import {
  adjudicateTranscriptWithChoreography,
  type AdjudicateWithChoreographyInput,
  type TranscriptAdjudicationOutcome,
} from '../verify/adjudicator/transcript-adjudicator.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import {
  ChoreographStepUnsent,
  mergePathAndQuery,
  type ChoreographSendAsPersona,
} from '../verify/inline/choreograph-primitives.ts'
import {
  seedHostMintLedgerFromGrant,
  type LiveTenancyOracleId,
  type LiveTenancyVerifyMode,
} from '../verify/inline/live-tenancy-verifier.ts'
import type { TenantCustodyLease } from '../verify/inline/tenant-custody-lease.ts'

/** Race `work` against `signal`: resolves `null` the moment the stage deadline fires (the work is abandoned). */
export function raceStageSignal<T>(work: Promise<T>, signal: AbortSignal): Promise<T | null> {
  if (signal.aborted) return Promise.resolve(null)
  return new Promise<T | null>((resolve, reject) => {
    const onAbort = () => resolve(null)
    signal.addEventListener('abort', onAbort, { once: true })
    work.then(
      v => {
        signal.removeEventListener('abort', onAbort)
        resolve(v)
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

/**
 * Stage-scoped full-exchange capture over the stage transport: every recorded host exchange (secret-stripped bodies)
 * keyed by host exchange id, so the adjudicator sees the real replay transcript. `dispose` clears it (run-scoped).
 */
export class Plane1ExchangeCapture {
  private readonly byId = new Map<string, RecordedRequestExchange>()
  private readonly steps = new Map<string, ReplayTranscriptExchange>()

  wrap(transport: AutorizeReplayTransport): AutorizeReplayTransport {
    return async req => {
      const res = await transport(req)
      if (!res) return null
      const persona = req.persona && req.persona !== 'anon' ? req.persona : undefined
      this.byId.set(res.hostExchangeId, {
        exchangeId: res.hostExchangeId,
        origin: req.origin,
        method: req.method.toUpperCase(),
        pathAndQuery: req.pathAndQuery,
        ...(persona ? { persona } : {}),
        requestHeaders: { ...req.headers },
        ...(req.body !== undefined ? { requestBody: req.body } : {}),
        status: res.status,
        responseHeaders: { ...res.responseHeaders },
        responseBody: res.responseBody,
        timestampMs: Date.now(),
      })
      this.steps.set(res.hostExchangeId, {
        exchangeId: res.hostExchangeId,
        origin: req.origin,
        method: req.method.toUpperCase(),
        pathAndQuery: req.pathAndQuery,
        status: res.status,
        requestHeaders: { ...req.headers },
        responseHeaders: { ...res.responseHeaders },
        body: res.responseBody,
        personaHandle: persona ?? null,
      })
      return res
    }
  }

  get(id: string | null | undefined): RecordedRequestExchange | undefined {
    return id ? this.byId.get(id) : undefined
  }

  stepsFor(ids: readonly string[]): ReplayTranscriptExchange[] {
    return ids
      .map(id => this.steps.get(id))
      .filter((s): s is ReplayTranscriptExchange => s !== undefined)
  }

  get size(): number {
    return this.byId.size
  }

  dispose(): void {
    this.byId.clear()
    this.steps.clear()
  }
}

/** Oracle routing per anomaly kind (typed enum mapping; the kernel decides, never this table). */
const ORACLE_ROUTE: Readonly<
  Record<
    AutorizeAnomalyKind,
    { oracleHint: LiveTenancyOracleId; mode?: LiveTenancyVerifyMode; vulnClassHint: string }
  >
> = Object.freeze({
  ANOMALY_CROSS_TENANT_READ: {
    oracleHint: 'tenancy_canary',
    mode: 'read',
    vulnClassHint: 'cross_tenant_data_access',
  },
  ANOMALY_TENANT_HEADER_SWAP: {
    oracleHint: 'tenancy_canary',
    mode: 'read',
    vulnClassHint: 'cross_tenant_data_access',
  },
  ANOMALY_CROSS_TENANT_WRITE: {
    oracleHint: 'tenancy_canary',
    mode: 'write',
    vulnClassHint: 'cross_tenant_write',
  },
  ANOMALY_INTRA_TENANT_RBAC: { oracleHint: 'intra_tenant_rbac_bfla', vulnClassHint: 'bfla' },
  ANOMALY_UNAUTHENTICATED_EXPOSURE: {
    oracleHint: 'tenancy_canary',
    mode: 'read',
    vulnClassHint: 'cross_tenant_data_access',
  },
})

export interface Plane1PersistedFinding {
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly vulnClass: string
}

export interface VerifyPlane1AnomaliesDeps {
  readonly anomalies: readonly AutorizeAnomaly[]
  readonly capture: Plane1ExchangeCapture
  /** The stage's capturing transport (`capture.wrap(...)`): choreographed controls are brokered + recorded through it. */
  readonly transport: AutorizeReplayTransport
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly custodyLease?: TenantCustodyLease
  readonly signal: AbortSignal
  readonly shouldStop: () => string | null
  /** Persist a kernel-confirmed receipt; `null` = not persisted (the anomaly rides as a lead). */
  readonly persist: (
    out: TranscriptAdjudicationOutcome,
    steps: readonly ReplayTranscriptExchange[],
    vulnClassHint: string,
  ) => Promise<Plane1PersistedFinding | null>
  readonly onConfirmed?: (outcome: PreSwarmConfirmedOutcome, findingId: string) => void
  /** Streams every unconfirmed dossier as it settles (agentic: Tier-0 swarm units). */
  readonly onDossier?: (dossier: AutorizeAnomalyDossier) => void
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  /** Test seam: the shared adjudication entry point (default `adjudicateTranscriptWithChoreography`). */
  readonly adjudicate?: (
    input: AdjudicateWithChoreographyInput,
  ) => Promise<TranscriptAdjudicationOutcome>
  readonly now?: () => number
}

export interface VerifyPlane1AnomaliesResult {
  readonly confirmed: readonly PreSwarmConfirmedOutcome[]
  readonly findingIds: readonly string[]
  readonly dossiers: readonly AutorizeAnomalyDossier[]
  readonly attempted: number
  readonly rejected: number
  readonly rejectedReasons: readonly string[]
  readonly choreographedExchanges: number
  readonly elapsedMs: number
}

type AttemptStep =
  | {
      readonly confirmed: PreSwarmConfirmedOutcome
      readonly findingId: string
      readonly dossier: AutorizeAnomalyDossier
    }
  | { readonly dossier: AutorizeAnomalyDossier; readonly rejectedReason: string | null }

/** Brokered persona sender for missing-control choreography (through the stage's recording transport). */
function choreographSender(transport: AutorizeReplayTransport): ChoreographSendAsPersona {
  return async (persona, req) => {
    const anon = !persona || persona === 'anon' || persona === 'anonymous'
    const res = await transport({
      origin: req.origin,
      method: req.method,
      pathAndQuery: mergePathAndQuery(req.path, req.query),
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(anon ? {} : { persona, csrfBind: true }),
    })
    if (!res) throw new ChoreographStepUnsent('stage_transport_unsent')
    return {
      exchangeId: res.hostExchangeId,
      status: res.status,
      headers: res.responseHeaders,
      body: res.responseBody,
    }
  }
}

/**
 * Adjudicate every Plane-1 anomaly through `adjudicateTranscriptWithChoreography` in bounded-parallel lanes; settled in
 * anomaly order (deterministic). Anomalies a stop/deadline never reached are NOT dossiered here (the caller's
 * `unreachedAnomalyDossiers` covers them), so 100% of unconfirmed anomalies still reach the swarm as leads.
 */
export async function verifyPlane1Anomalies(
  deps: VerifyPlane1AnomaliesDeps,
): Promise<VerifyPlane1AnomaliesResult> {
  const now = deps.now ?? Date.now
  const startedAt = now()
  const adjudicate = deps.adjudicate ?? adjudicateTranscriptWithChoreography
  const sendAsPersona = choreographSender(deps.transport)
  const hostMintLedger = seedHostMintLedgerFromGrant(deps.personas)
  const stopped = (): boolean => deps.signal.aborted || deps.shouldStop() !== null
  const sizeBefore = deps.capture.size

  const attempt = async (anomaly: AutorizeAnomaly): Promise<AttemptStep | null> => {
    const route = ORACLE_ROUTE[anomaly.kind]
    const ids = anomaly.hostExchangeIds
    const armIds = [ids.owner, ids.ownCtx, ids.variant, ids.anon].filter((id): id is string =>
      Boolean(id),
    )
    const recorded = armIds.map(id => deps.capture.get(id)).filter(ex => ex !== undefined)
    const replayExIds = [ids.variant, ids.anon]
    if (!deps.capture.get(ids.variant)) {
      return {
        rejectedReason: 'plane1:missing_probe_exchange',
        dossier: makeAutorizeDossier(anomaly, {
          status: 'rejected',
          hostExchangeIds: replayExIds,
          rejectedBy: 'missing_probe_exchange',
          reason: 'The recorded attacker replay arm is unavailable for host adjudication.',
        }),
      }
    }
    const out = await adjudicate({
      oracleHint: route.oracleHint,
      ...(route.mode ? { mode: route.mode } : {}),
      vulnClassHint: route.vulnClassHint,
      recordedExchanges: recorded,
      personas: deps.personas,
      terminalExchangeId: ids.variant,
      ...(ids.owner ? { ownerExchangeId: ids.owner } : {}),
      controlExchangeId: ids.anon,
      hostMintLedger,
      ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
      credentialProvenance: deps.credentialProvenance ?? null,
      sendAsPersona,
      ...(deps.custodyLease ? { custodyLease: deps.custodyLease } : {}),
      signal: deps.signal,
    })
    if (out.confirmed && out.receiptRow) {
      const persisted = await deps.persist(
        out,
        deps.capture.stepsFor(out.exchangeIds),
        route.vulnClassHint,
      )
      if (persisted) {
        const confirmed: PreSwarmConfirmedOutcome = {
          oracleId: out.oracleId,
          vulnClass: persisted.vulnClass,
          origin: persisted.origin,
          method: persisted.method,
          path: persisted.path,
          title: `${out.oracleId} · ${persisted.method.toUpperCase()} ${anomaly.pathTemplate}`,
          reason: out.reason,
          operationKey: out.operationKey,
          exchangeIds: [...out.exchangeIds],
        }
        return {
          confirmed,
          findingId: persisted.findingId,
          dossier: makeAutorizeDossier(anomaly, {
            status: 'confirmed',
            hostExchangeIds: [...out.exchangeIds],
            reason: out.reason,
            findingId: persisted.findingId,
          }),
        }
      }
    }
    const rejectedBy = out.rejectedBy ?? (out.confirmed ? 'not_persisted' : 'host_adjudicator')
    const premiseMissing = out.missingFact === 'role_restriction_premise'
    return {
      rejectedReason: `${out.oracleId}:${rejectedBy}`,
      dossier: makeAutorizeDossier(anomaly, {
        status: premiseMissing ? 'unpremised_dossier' : 'rejected',
        hostExchangeIds: out.exchangeIds.length > 0 ? [...out.exchangeIds] : replayExIds,
        rejectedBy,
        reason: out.reason,
        nextStepHint: out.missingFact
          ? `Host adjudicator needs ${out.missingFact}; replay ${anomaly.captureId} with that control via verify_claim.`
          : `Kernel rejected (${rejectedBy}); replay ${anomaly.captureId} via ctx.replay.`,
      }),
    }
  }

  const confirmed: PreSwarmConfirmedOutcome[] = []
  const findingIds: string[] = []
  const dossiers: AutorizeAnomalyDossier[] = []
  const rejectedReasons: string[] = []
  let attempted = 0
  let rejected = 0
  const lanes = resolveAutorizePoolConcurrency(deps.anomalies.map(a => a.origin))
  const settle = (anomaly: AutorizeAnomaly, step: AttemptStep): void => {
    attempted += 1
    dossiers.push(step.dossier)
    if ('confirmed' in step) {
      confirmed.push(step.confirmed)
      findingIds.push(step.findingId)
      deps.onConfirmed?.(step.confirmed, step.findingId)
      deps.onEvent?.(
        'autorize.confirm.confirmed',
        `Plane-1 confirmed ${step.confirmed.oracleId} on ${step.confirmed.method} ${anomaly.pathTemplate}`,
        {
          oracleId: step.confirmed.oracleId,
          vulnClass: step.confirmed.vulnClass,
          origin: step.confirmed.origin,
          method: step.confirmed.method,
          captureId: anomaly.captureId,
          findingId: step.findingId,
        },
      )
      return
    }
    rejected += 1
    if (step.rejectedReason) rejectedReasons.push(step.rejectedReason)
    deps.onDossier?.(step.dossier)
  }
  // A faulting attempt settles as a typed rejected dossier (counted + evented), never a stage-wide failure.
  const guarded = async (anomaly: AutorizeAnomaly): Promise<AttemptStep | null> => {
    try {
      return await attempt(anomaly)
    } catch (err) {
      if (deps.signal.aborted) return null
      const code = err instanceof Error ? err.name : 'unknown_error'
      deps.onEvent?.(
        'autorize.confirm.adjudicator_fault',
        `Plane-1 adjudication faulted (${code}).`,
        {
          captureId: anomaly.captureId,
          kind: anomaly.kind,
          errorName: code,
        },
      )
      return {
        rejectedReason: `plane1:adjudicator_fault:${code}`,
        dossier: makeAutorizeDossier(anomaly, {
          status: 'rejected',
          hostExchangeIds: [anomaly.hostExchangeIds.variant, anomaly.hostExchangeIds.anon],
          rejectedBy: 'adjudicator_fault',
          reason: `Host adjudication faulted (${code}); the anomaly rides as a differential lead.`,
        }),
      }
    }
  }
  // Each attempt is abandoned (never awaited) past the stage deadline: its anomaly stays unreached -> lead.
  const steps = await mapAutorizePool(
    deps.anomalies,
    lanes,
    a => raceStageSignal(guarded(a), deps.signal),
    stopped,
  )
  steps.forEach((step, i) => {
    if (step) settle(deps.anomalies[i]!, step)
  })
  return Object.freeze({
    confirmed: Object.freeze(confirmed),
    findingIds: Object.freeze(findingIds),
    dossiers: Object.freeze(dossiers),
    attempted,
    rejected,
    rejectedReasons: Object.freeze(rejectedReasons),
    choreographedExchanges: Math.max(0, deps.capture.size - sizeBefore),
    elapsedMs: Math.max(0, now() - startedAt),
  })
}
