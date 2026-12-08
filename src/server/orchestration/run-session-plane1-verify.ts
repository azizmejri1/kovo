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
import type { RunEntityFactory } from '../engine/entity-factory.ts'
import { inferEntityKindFromPath } from '../engine/persona-object-ledger.ts'
import type { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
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
  mergeDynamicWitnessExchanges,
  type LiveDynamicDenialWitness,
} from '../verify/inline/live-dynamic-role-premises.ts'
import {
  mintTenancyCanaryIntoLedger,
  seedHostMintLedgerFromGrant,
  type HostCanaryMintRecord,
  type LiveTenancyOracleId,
  type LiveTenancyVerifyMode,
} from '../verify/inline/live-tenancy-verifier.ts'
import type { TenantCustodyLease } from '../verify/inline/tenant-custody-lease.ts'
import { attributePlane1Personas } from './plane1-persona-attribution.ts'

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

  /** Seed a Phase-0 / vault-captured exchange so `ids.owner` resolves into the adjudicated transcript. */
  seed(ex: RecordedRequestExchange): void {
    if (!ex.exchangeId || this.byId.has(ex.exchangeId)) return
    this.byId.set(ex.exchangeId, ex)
    this.steps.set(ex.exchangeId, {
      exchangeId: ex.exchangeId,
      origin: ex.origin,
      method: ex.method.toUpperCase(),
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: { ...(ex.requestHeaders ?? {}) },
      responseHeaders: { ...(ex.responseHeaders ?? {}) },
      body: ex.responseBody ?? '',
      personaHandle: ex.persona ?? null,
    })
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
  readonly entityFactory?: RunEntityFactory
  readonly liveRoleDenialLedger?: LiveRoleDenialLedger
  readonly onCounter?: (counter: string) => void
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
  readonly dynamicPremisesEvaluated: number
  readonly setupWriteExchanges: number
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
    const headers: Record<string, string> = { ...(req.headers ?? {}) }
    if (req.method.toUpperCase() === 'GET') {
      for (const k of Object.keys(headers)) {
        if (k.toLowerCase() === 'next-action') delete headers[k]
      }
    }
    const res = await transport({
      origin: req.origin,
      method: req.method,
      pathAndQuery: mergePathAndQuery(req.path, req.query),
      headers,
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

async function ensureDynamicWitnessesForAnomaly(
  anomaly: AutorizeAnomaly,
  deps: Pick<VerifyPlane1AnomaliesDeps, 'liveRoleDenialLedger' | 'transport'>,
  stopped: () => boolean,
) {
  const ledger = deps.liveRoleDenialLedger
  if (!ledger || anomaly.kind !== 'ANOMALY_INTRA_TENANT_RBAC') return undefined
  const filter = {
    origin: anomaly.origin,
    tenant: anomaly.attackerTenant,
    memberCredKey: anomaly.attackerPersona,
  }
  let witnesses = ledger.witnesses(filter)
  if (witnesses.length > 0 && witnesses.every(w => w.memberAliveExchange === null) && !stopped()) {
    const alivePath = ledger.aliveProbeTarget(anomaly.attackerPersona, anomaly.origin)
    if (alivePath) {
      const res = await deps.transport({
        origin: anomaly.origin,
        method: 'GET',
        pathAndQuery: alivePath,
        headers: { accept: 'application/json' },
        persona: anomaly.attackerPersona,
      })
      if (res) {
        ledger.recordExchange({
          exchangeId: res.hostExchangeId,
          origin: anomaly.origin,
          method: 'GET',
          pathAndQuery: alivePath,
          status: res.status,
          credKey: anomaly.attackerPersona,
          tenant: anomaly.attackerTenant,
          requestHeaders: { accept: 'application/json' },
          responseHeaders: res.responseHeaders,
          responseBody: res.responseBody,
        })
        witnesses = ledger.witnesses(filter)
      }
    }
  }
  return witnesses.length > 0 ? witnesses : undefined
}

async function tryNonRestRbacMarkerBracket(
  anomaly: AutorizeAnomaly,
  witnesses: readonly LiveDynamicDenialWitness[],
  ctx: {
    readonly deps: VerifyPlane1AnomaliesDeps
    readonly adjudicate: NonNullable<VerifyPlane1AnomaliesDeps['adjudicate']>
    readonly hostMintLedger: readonly HostCanaryMintRecord[]
    readonly stopped: () => boolean
    readonly onDynamicPremiseEvaluated: NonNullable<
      AdjudicateWithChoreographyInput['onDynamicPremiseEvaluated']
    >
  },
): Promise<TranscriptAdjudicationOutcome | null> {
  const { deps } = ctx
  if (ctx.stopped() || !anomaly.ownerPersona) return null
  const origOwner = anomaly.hostExchangeIds.owner
    ? deps.capture.get(anomaly.hostExchangeIds.owner)
    : undefined
  const origVariant = deps.capture.get(anomaly.hostExchangeIds.variant)
  const baseBody = origOwner?.requestBody ?? origVariant?.requestBody
  if (!baseBody || !origVariant) return null
  const witness = witnesses.find(w => w.memberAliveExchange !== null)
  if (!witness?.memberAliveExchange) return null
  const mintBucket: HostCanaryMintRecord[] = []
  const minted = mintTenancyCanaryIntoLedger(
    { purpose: 'attacker_mutation', principalId: anomaly.attackerPersona },
    deps.personas,
    mintBucket,
  )
  if (!minted?.token) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(baseBody) as unknown
  } catch {
    return null
  }
  const replaceLeaf = (node: unknown, done: { v: boolean }): unknown => {
    if (done.v || node === null || node === undefined) return node
    if (Array.isArray(node)) return node.map(x => replaceLeaf(x, done))
    if (typeof node === 'object') {
      const out: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (
          !done.v &&
          typeof v === 'string' &&
          !/^(?:id|_id|uuid)$/i.test(k) &&
          !k.toLowerCase().endsWith('id')
        ) {
          done.v = true
          out[k] = minted.token
        } else {
          out[k] = replaceLeaf(v, done)
        }
      }
      return out
    }
    return node
  }
  const done = { v: false }
  const probeBody = JSON.stringify(replaceLeaf(parsed, done))
  if (!done.v) return null
  const baseHeaders = { ...(origOwner?.requestHeaders ?? origVariant.requestHeaders ?? {}) }
  const readHeaders = { ...(witness.ownerExchange.requestHeaders ?? {}) }
  const privRes = await deps.transport({
    origin: anomaly.origin,
    method: anomaly.method,
    pathAndQuery: anomaly.pathAndQuery,
    headers: baseHeaders,
    body: baseBody,
    persona: anomaly.ownerPersona,
    csrfBind: true,
  })
  const beforeRes = await deps.transport({
    origin: witness.ownerExchange.origin,
    method: 'GET',
    pathAndQuery: witness.ownerExchange.pathAndQuery,
    headers: readHeaders,
    persona: anomaly.ownerPersona,
  })
  const probeRes = await deps.transport({
    origin: anomaly.origin,
    method: anomaly.method,
    pathAndQuery: anomaly.pathAndQuery,
    headers: baseHeaders,
    body: probeBody,
    persona: anomaly.attackerPersona,
    csrfBind: true,
  })
  const afterRes = await deps.transport({
    origin: witness.ownerExchange.origin,
    method: 'GET',
    pathAndQuery: witness.ownerExchange.pathAndQuery,
    headers: readHeaders,
    persona: anomaly.ownerPersona,
  })
  const anonRes = await deps.transport({
    origin: anomaly.origin,
    method: anomaly.method,
    pathAndQuery: anomaly.pathAndQuery,
    headers: baseHeaders,
    body: baseBody,
  })
  const seq = [privRes, beforeRes, probeRes, afterRes, anonRes]
    .map(r => (r ? deps.capture.get(r.hostExchangeId) : undefined))
    .filter((ex): ex is RecordedRequestExchange => ex !== undefined)
  if (seq.length < 5) return null
  const [privEx, , probeEx, , anonEx] = seq
  const prefix = [witness.ownerExchange, witness.memberExchange, witness.memberAliveExchange]
  return ctx.adjudicate({
    oracleHint: 'intra_tenant_rbac_bfla',
    vulnClassHint: 'bfla',
    recordedExchanges: mergeDynamicWitnessExchanges(seq, prefix),
    personas: deps.personas,
    terminalExchangeId: probeEx!.exchangeId,
    ownerExchangeId: privEx!.exchangeId,
    controlExchangeId: anonEx!.exchangeId,
    hostMintLedger: [...mintBucket, ...ctx.hostMintLedger],
    ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
    liveDenialWitnesses: witnesses,
    onDynamicPremiseEvaluated: ctx.onDynamicPremiseEvaluated,
    credentialProvenance: deps.credentialProvenance ?? null,
    ...(deps.custodyLease ? { custodyLease: deps.custodyLease } : {}),
    signal: deps.signal,
  })
}

async function tryFactoryMode1CrossRead(
  anomaly: AutorizeAnomaly,
  ctx: {
    readonly deps: VerifyPlane1AnomaliesDeps
    readonly adjudicate: NonNullable<VerifyPlane1AnomaliesDeps['adjudicate']>
    readonly sendAsPersona: ChoreographSendAsPersona
    readonly hostMintLedger: ReturnType<typeof seedHostMintLedgerFromGrant>
    readonly stopped: () => boolean
    readonly onSetupWrite: () => void
  },
): Promise<TranscriptAdjudicationOutcome | null> {
  const { deps } = ctx
  const factory = deps.entityFactory
  if (!factory || !anomaly.ownerPersona || ctx.stopped()) return null
  const kind = inferEntityKindFromPath(anomaly.pathTemplate)
  if (!kind || !factory.recipeFor(kind)) return null
  const mintRes = await factory.mintAndBind(
    anomaly.ownerPersona,
    kind,
    'victim_seed',
    `plane1:${anomaly.captureId}`,
    {
      transport: async req => {
        const r = await deps.transport({
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.path,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.principalId ? { persona: req.principalId, csrfBind: true } : {}),
        })
        if (!r) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
        ctx.onSetupWrite()
        return {
          status: r.status,
          exchangeId: r.hostExchangeId,
          headers: r.responseHeaders,
          bodyText: r.responseBody,
        }
      },
    },
  )
  if (!mintRes.ok) return null
  const mintEx = deps.capture.get(mintRes.handle.createExchangeId)
  if (!mintEx) return null
  const segs = anomaly.pathTemplate.split('?')[0]!.split('/')
  const concrete = anomaly.pathAndQuery.split('?')[0]!.split('/')
  const hasParam = segs.some(s => s.startsWith(':') || (s.startsWith('{') && s.endsWith('}')))
  const retargeted =
    hasParam && segs.length === concrete.length
      ? segs
          .map((s, i) =>
            s.startsWith(':') || (s.startsWith('{') && s.endsWith('}'))
              ? encodeURIComponent(mintRes.handle.entityId)
              : concrete[i]!,
          )
          .join('/')
      : `${anomaly.pathAndQuery.split('?')[0]!.replace(/\/[^/]+$/, '')}/${encodeURIComponent(mintRes.handle.entityId)}`
  const probeRes = await deps.transport({
    origin: anomaly.origin,
    method: anomaly.method,
    pathAndQuery: retargeted,
    headers: { accept: 'application/json' },
    persona: anomaly.attackerPersona,
  })
  const anonRes = await deps.transport({
    origin: anomaly.origin,
    method: anomaly.method,
    pathAndQuery: retargeted,
    headers: { accept: 'application/json' },
  })
  const probeEx = probeRes ? deps.capture.get(probeRes.hostExchangeId) : undefined
  const anonEx = anonRes ? deps.capture.get(anonRes.hostExchangeId) : undefined
  if (!probeEx || !anonEx) return null
  const mintedRecord = {
    canary: mintRes.handle.canary,
    ownerPersona: anomaly.ownerPersona,
    ownerTenant: anomaly.victimTenant,
    purpose: 'victim_seed' as const,
    mintedInExchangeId: mintEx.exchangeId,
  }
  return ctx.adjudicate({
    oracleHint: 'tenancy_canary',
    mode: 'read',
    vulnClassHint: 'cross_tenant_data_access',
    recordedExchanges: [mintEx, probeEx, anonEx],
    personas: deps.personas,
    terminalExchangeId: probeEx.exchangeId,
    ownerExchangeId: mintEx.exchangeId,
    controlExchangeId: anonEx.exchangeId,
    hostMintLedger: [mintedRecord, ...ctx.hostMintLedger],
    scopedMintLedger: [mintedRecord],
    credentialProvenance: deps.credentialProvenance ?? null,
    sendAsPersona: ctx.sendAsPersona,
    ...(deps.custodyLease ? { custodyLease: deps.custodyLease } : {}),
    signal: deps.signal,
  })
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
  let setupWriteExchanges = 0

  const attempt = async (anomaly: AutorizeAnomaly): Promise<AttemptStep | null> => {
    const route = ORACLE_ROUTE[anomaly.kind]
    const ids = anomaly.hostExchangeIds
    // Replay-attested actor attribution reaches the kernel (fill-only over operator-declared persona fields).
    const aDeps = { ...deps, personas: attributePlane1Personas(deps.personas, anomaly) }
    const includeOwnerArm = !(
      anomaly.kind === 'ANOMALY_INTRA_TENANT_RBAC' &&
      anomaly.isMutation &&
      anomaly.transport !== 'rest'
    )
    const armIds = [
      includeOwnerArm ? ids.owner : undefined,
      ids.ownCtx,
      ids.variant,
      ids.anon,
    ].filter((id): id is string => Boolean(id))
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
    const liveDenialWitnesses = await ensureDynamicWitnessesForAnomaly(anomaly, deps, stopped)
    const witnessPrefix = (liveDenialWitnesses ?? []).flatMap((w: LiveDynamicDenialWitness) =>
      w.memberAliveExchange ? [w.ownerExchange, w.memberExchange, w.memberAliveExchange] : [],
    )
    const recordedWithWitnesses =
      witnessPrefix.length > 0 ? mergeDynamicWitnessExchanges(recorded, witnessPrefix) : recorded
    const onDynamicPremiseEvaluated: NonNullable<
      AdjudicateWithChoreographyInput['onDynamicPremiseEvaluated']
    > = (counter, detail) => {
      dynamicPremisesEvaluated += 1
      deps.onCounter?.(counter)
      deps.onEvent?.(
        counter,
        `Kernel evaluated dynamic intra-tenant RBAC premise (${detail.kind}).`,
        { captureId: anomaly.captureId, ...detail },
      )
    }
    let out = await adjudicate({
      oracleHint: route.oracleHint,
      ...(route.mode ? { mode: route.mode } : {}),
      vulnClassHint: route.vulnClassHint,
      recordedExchanges: recordedWithWitnesses,
      personas: aDeps.personas,
      terminalExchangeId: ids.variant,
      ...(ids.owner ? { ownerExchangeId: ids.owner } : {}),
      controlExchangeId: ids.anon,
      hostMintLedger,
      ...(deps.hostRolePremises ? { hostRolePremises: deps.hostRolePremises } : {}),
      ...(liveDenialWitnesses ? { liveDenialWitnesses } : {}),
      onDynamicPremiseEvaluated,
      credentialProvenance: deps.credentialProvenance ?? null,
      sendAsPersona,
      ...(deps.custodyLease ? { custodyLease: deps.custodyLease } : {}),
      signal: deps.signal,
    })
    if (
      !out.confirmed &&
      anomaly.kind === 'ANOMALY_INTRA_TENANT_RBAC' &&
      anomaly.transport !== 'rest' &&
      liveDenialWitnesses?.length &&
      out.missingFact === 'before_after_readback'
    ) {
      const bracketed = await tryNonRestRbacMarkerBracket(anomaly, liveDenialWitnesses, {
        deps: aDeps,
        adjudicate,
        hostMintLedger,
        stopped,
        onDynamicPremiseEvaluated,
      })
      if (bracketed) out = bracketed
    }
    if (
      !out.confirmed &&
      anomaly.kind === 'ANOMALY_CROSS_TENANT_READ' &&
      (out.missingFact === 'attacker_baseline' || out.missingFact === 'victim_seed')
    ) {
      const minted = await tryFactoryMode1CrossRead(anomaly, {
        deps: aDeps,
        adjudicate,
        sendAsPersona,
        hostMintLedger,
        stopped,
        onSetupWrite: () => void (setupWriteExchanges += 1),
      })
      if (minted) out = minted
    }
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
  let dynamicPremisesEvaluated = 0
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
    dynamicPremisesEvaluated,
    setupWriteExchanges,
    choreographedExchanges: Math.max(0, deps.capture.size - sizeBefore),
    elapsedMs: Math.max(0, now() - startedAt),
  })
}
