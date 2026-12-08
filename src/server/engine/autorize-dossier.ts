/**
 * C32 W1 Slice 2A: the structured Plane-1 Autorize anomaly dossier (`layer: engine`).
 *
 * Every Plane-1 anomaly settles as exactly one dossier: `confirmed` (kernel-adjudicated through the shared
 * `adjudicateTranscriptWithChoreography` path), `rejected` (typed kernel reject) or `unpremised_dossier`. Unconfirmed
 * dossiers ride to the swarm as Tier-0 `autorize/*` units and as `DifferentialLead`s (`autorize-handoff.ts`).
 */
import { createHash } from 'node:crypto'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import type { AutorizeAnomaly, AutorizeAnomalyKind } from './autorize-diff.ts'

export interface AutorizeAnomalyDossier {
  readonly dossierId: string
  readonly status: 'confirmed' | 'unpremised_dossier' | 'rejected'
  readonly kind: AutorizeAnomalyKind
  readonly captureId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
  readonly transport: CapturedWireFrame['transport']
  readonly operationKey: string
  readonly ownerPersona: string
  readonly attackerPersona: string
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly hostExchangeIds: readonly string[]
  /** Structured replay arms (owner baseline, attacker probe, anonymous control, attacker own-context baseline). */
  readonly armExchangeIds: {
    readonly owner: string | null
    readonly probe: string
    readonly anon: string
    readonly attackerBaseline: string | null
  }
  readonly findingId?: string
  readonly rejectedBy?: string | null
  readonly reason: string
  readonly nextStepHint?: string
}

export function makeAutorizeDossier(
  a: AutorizeAnomaly,
  extra: Pick<AutorizeAnomalyDossier, 'status' | 'hostExchangeIds' | 'reason'> &
    Partial<Pick<AutorizeAnomalyDossier, 'findingId' | 'rejectedBy' | 'nextStepHint'>>,
): AutorizeAnomalyDossier {
  const hash = createHash('sha256')
    .update(`${a.kind}|${a.captureId}|${a.attackerPersona}|${a.operationKey}`)
    .digest('hex')
    .slice(0, 16)
  return {
    dossierId: `azd-${hash}`,
    kind: a.kind,
    captureId: a.captureId,
    origin: a.origin,
    method: a.method,
    pathAndQuery: a.pathAndQuery,
    pathTemplate: a.pathTemplate,
    transport: a.transport,
    operationKey: a.operationKey,
    ownerPersona: a.ownerPersona,
    attackerPersona: a.attackerPersona,
    victimTenant: a.victimTenant,
    attackerTenant: a.attackerTenant,
    armExchangeIds: {
      owner: a.hostExchangeIds.owner,
      probe: a.hostExchangeIds.variant,
      anon: a.hostExchangeIds.anon,
      attackerBaseline: a.hostExchangeIds.ownCtx ?? null,
    },
    ...extra,
  }
}
