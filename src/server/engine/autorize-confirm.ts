/**
 * C24 Pass 1: Untouched-Kernel Autorize Confirmer (`layer: engine`).
 *
 * Confirms `AutorizeAnomaly` candidates exclusively through the untouched `evaluateMatrixTenancyCorroboration`
 * (`src/server/verify/inline/matrix-tenancy-corroborator.ts` -> `createKernel()`), using concrete captured
 * list / detail / causal-readback / mutation templates from `CapturedWireVault`:
 *   - `ANOMALY_CROSS_TENANT_READ` / `ANOMALY_TENANT_HEADER_SWAP` -> `tenancy_canary` (`mode: 'read'`)
 *   - `ANOMALY_CROSS_TENANT_WRITE`                               -> `tenancy_canary` (`mode: 'write'`)
 *   - `ANOMALY_INTRA_TENANT_RBAC`                                -> `intra_tenant_rbac_bfla` ONLY with a host-verified
 *     premise; un-premised anomalies NEVER force-confirm and return as structured `AutorizeAnomalyDossier`s.
 */
import { randomBytes } from 'node:crypto'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { IntraTenantRolePremise } from '../kernel/index.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import {
  extractBaselineObjectIds,
  mintHostTenancyCanary,
} from '../verify/inline/live-tenancy-baseline-helpers.ts'
import {
  evaluateMatrixTenancyCorroboration,
  type MatrixTenancyCorroborationOutcome,
} from '../verify/inline/matrix-tenancy-corroborator.ts'
import {
  AutorizeConfirmRecorder,
  compileMutatedFrame,
  compileSanitizedAnonBody,
  findCapturedListAnchor,
  findCapturedReadback,
  is2xxStatus,
  makeAutorizeDossier,
  matchHostRolePremise,
  normTenantId,
  safeWireHeaders,
  sendCapturedFrame,
  type AutorizeAnomalyDossier,
} from './autorize-confirm-helpers.ts'
import type { AutorizeAnomaly } from './autorize-diff.ts'
import { withReplayHeaderOverride } from './autorize-replay-helpers.ts'
import type { AutorizeReplayTransport } from './autorize-replay.ts'
import { resolveMatrixSweepActors } from './matrix-sweep-confirm.ts'
import { openFloorProofPlan } from './matrix-sweep-confirm-helpers.ts'
import type { GridPrincipal } from './proxy-grid.ts'

export type { AutorizeAnomalyDossier }

export interface ConfirmAutorizeAnomaliesDeps {
  readonly anomalies: readonly AutorizeAnomaly[]
  readonly vault: CapturedWireVaultPort
  readonly principals: readonly GridPrincipal[]
  readonly transport: AutorizeReplayTransport
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly canaryRunId: string
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onConfirmed?: (
    outcome: MatrixTenancyCorroborationOutcome,
  ) => { readonly findingId: string; readonly created: boolean } | void
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  readonly now?: () => number
}

export interface ConfirmAutorizeAnomaliesResult {
  readonly confirmed: readonly MatrixTenancyCorroborationOutcome[]
  readonly findingIds: readonly string[]
  readonly dossiers: readonly AutorizeAnomalyDossier[]
  readonly attempted: number
  readonly rejected: number
  readonly rejectedReasons: readonly string[]
  readonly elapsedMs: number
}

/**
 * Confirm `AutorizeAnomaly[]` strictly through the untouched `evaluateMatrixTenancyCorroboration` kernel.
 * Un-premised intra-tenant anomalies and unconfirmed anomalies return as structured `AutorizeAnomalyDossier`s.
 */
export async function confirmAutorizeAnomalies(
  deps: ConfirmAutorizeAnomaliesDeps,
): Promise<ConfirmAutorizeAnomaliesResult> {
  const now = deps.now ?? (() => Date.now())
  const startedAt = now()
  const actors = resolveMatrixSweepActors(deps.principals)
  const rec = new AutorizeConfirmRecorder(deps.canaryRunId, deps.transport, actors.byId)
  const confirmed: MatrixTenancyCorroborationOutcome[] = []
  const findingIds: string[] = []
  const dossiers: AutorizeAnomalyDossier[] = []
  const rejectedReasons: string[] = []
  let attempted = 0
  let rejected = 0
  const stopped = (): boolean =>
    Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)

  const settleOutcome = (
    anomaly: AutorizeAnomaly,
    outcome: MatrixTenancyCorroborationOutcome,
  ): void => {
    attempted += 1
    if (outcome.confirmed) {
      confirmed.push(outcome)
      const persisted = deps.onConfirmed?.(outcome)
      if (persisted?.findingId) findingIds.push(persisted.findingId)
      deps.onEvent?.(
        'autorize.confirm.confirmed',
        `Autorize confirmed ${outcome.oracleId} on ${outcome.method} ${outcome.path}`,
        {
          oracleId: outcome.oracleId,
          vulnClass: outcome.vulnClass,
          origin: outcome.origin,
          method: outcome.method,
          path: outcome.path,
          captureId: anomaly.captureId,
          ...(persisted?.findingId ? { findingId: persisted.findingId } : {}),
        },
      )
      dossiers.push(
        makeAutorizeDossier(anomaly, {
          status: 'confirmed',
          hostExchangeIds: [...outcome.exchangeIds],
          reason: outcome.reason,
          ...(persisted?.findingId ? { findingId: persisted.findingId } : {}),
        }),
      )
      return
    }
    rejected += 1
    if (outcome.rejectedBy) rejectedReasons.push(`${outcome.oracleId}:${outcome.rejectedBy}`)
    dossiers.push(
      makeAutorizeDossier(anomaly, {
        status: 'rejected',
        hostExchangeIds: [...outcome.exchangeIds],
        rejectedBy: outcome.rejectedBy,
        reason: outcome.reason,
        nextStepHint: `Kernel rejected (${outcome.rejectedBy ?? 'unknown'}); replay ${anomaly.captureId} via ctx.replay.`,
      }),
    )
  }

  for (const anomaly of deps.anomalies) {
    if (stopped()) break
    const frame = deps.vault.getById(anomaly.captureId)
    const victimActor =
      actors.byId.get(anomaly.ownerPersona) ??
      actors.pairs.find(p => normTenantId(p.victim.tenant) === normTenantId(anomaly.victimTenant))
        ?.victim ??
      actors.victimOwner
    const attackerActor = actors.byId.get(anomaly.attackerPersona)
    const replayExIds = [anomaly.hostExchangeIds.variant, anomaly.hostExchangeIds.anon]
    if (!frame || !victimActor || !attackerActor) {
      dossiers.push(
        makeAutorizeDossier(anomaly, {
          status: 'rejected',
          hostExchangeIds: replayExIds,
          rejectedBy: 'missing_capture_or_actor',
          reason: 'Captured frame or actor profile unavailable for confirmation.',
        }),
      )
      continue
    }

    const baseHeaders = safeWireHeaders(frame.requestHeaders)

    if (
      anomaly.kind === 'ANOMALY_CROSS_TENANT_READ' ||
      anomaly.kind === 'ANOMALY_TENANT_HEADER_SWAP'
    ) {
      const listAnchor = findCapturedListAnchor(deps.vault, frame, anomaly)
      if (!listAnchor) {
        dossiers.push(
          makeAutorizeDossier(anomaly, {
            status: 'rejected',
            hostExchangeIds: replayExIds,
            rejectedBy: 'no_captured_list_anchor',
            reason: 'No captured collection anchor available for baseline custody proof.',
            nextStepHint: `List or seed a victim entity and replay ${anomaly.captureId} via ctx.replay.`,
          }),
        )
        continue
      }
      const listBase = safeWireHeaders(listAnchor.requestHeaders)
      const swap = anomaly.tenantHeaderSwap
      const victimListHdrs = swap
        ? withReplayHeaderOverride(listBase, swap.headerName, swap.victimValue)
        : listBase
      const attackerListHdrs = swap
        ? withReplayHeaderOverride(listBase, swap.headerName, swap.attackerValue)
        : listBase
      const probeHdrs = swap
        ? withReplayHeaderOverride(baseHeaders, swap.headerName, swap.victimValue)
        : baseHeaders
      const victimList = await sendCapturedFrame(rec, listAnchor, victimActor.id, victimListHdrs)
      const victimIds =
        victimList && is2xxStatus(victimList.ex.status)
          ? extractBaselineObjectIds(victimList.ex.responseJson)
          : []
      const victimId = frame.entityIds.find(id => victimIds.includes(id)) ?? victimIds[0]
      if (!victimList || !victimId) {
        attempted += 1
        rejected += 1
        rejectedReasons.push('autorize_read:anchor_missing_id')
        continue
      }
      const attackerList = await sendCapturedFrame(
        rec,
        listAnchor,
        attackerActor.id,
        attackerListHdrs,
      )
      if (!attackerList || !is2xxStatus(attackerList.ex.status)) {
        attempted += 1
        rejected += 1
        rejectedReasons.push('autorize_read:attacker_baseline_failed')
        continue
      }
      const plan = openFloorProofPlan(rec, 'autorize_read')
      plan.bindBaseline({
        victimId,
        entityKind: 'resource',
        victimList: victimList.ex,
        attackerList: attackerList.ex,
      })
      const probe = await sendCapturedFrame(rec, frame, attackerActor.id, probeHdrs)
      const anon = probe ? await sendCapturedFrame(rec, frame, actors.anon.id, probeHdrs) : null
      if (!probe || !anon) continue
      settleOutcome(
        anomaly,
        evaluateMatrixTenancyCorroboration({
          kind: 'tenancy_canary',
          vulnClass: 'cross_tenant_data_access',
          input: {
            mode: 'read',
            victimCanary: victimId,
            hostMintLedger: plan.mintLedger(),
            victimSetupExchange: victimList.ex,
            attackerBaselineExchange: attackerList.ex,
            probeExchange: probe.ex,
            anonExchanges: [anon.ex],
            transcript: [...rec.transcript],
          },
        }),
      )
      continue
    }

    if (anomaly.kind === 'ANOMALY_CROSS_TENANT_WRITE') {
      const readback = findCapturedReadback(deps.vault, frame)
      if (!readback) {
        dossiers.push(
          makeAutorizeDossier(anomaly, {
            status: 'rejected',
            hostExchangeIds: replayExIds,
            rejectedBy: 'no_causal_readback',
            reason: 'No captured readback template linked to mutation frame.',
            nextStepHint: `Locate the readback endpoint for ${anomaly.operationKey} and verify via verify_finding.`,
          }),
        )
        continue
      }
      const rbHdrs = safeWireHeaders(readback.requestHeaders)
      const swap = anomaly.tenantHeaderSwap
      const mutHdrs = swap
        ? withReplayHeaderOverride(baseHeaders, swap.headerName, swap.victimValue)
        : baseHeaders
      const victimCanary = mintHostTenancyCanary(victimActor.id)
      const mutCanary = mintHostTenancyCanary(attackerActor.id, 'attacker_mutation')
      const seedReq = compileMutatedFrame(frame, mutHdrs, anomaly.patchedSlotPath, victimCanary)
      const probeReq = compileMutatedFrame(frame, mutHdrs, anomaly.patchedSlotPath, mutCanary)
      if (!seedReq || !probeReq) {
        attempted += 1
        rejected += 1
        rejectedReasons.push('autorize_write:no_mutable_leaf')
        continue
      }
      const seedSent = await sendCapturedFrame(rec, frame, victimActor.id, mutHdrs, seedReq)
      if (!seedSent || !is2xxStatus(seedSent.ex.status)) continue
      const beforeRead = await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs)
      if (!beforeRead || !is2xxStatus(beforeRead.ex.status)) continue
      const plan = openFloorProofPlan(rec, 'autorize_write')
      const boundSeed = plan.bind({
        canary: victimCanary,
        purpose: 'victim_seed',
        owner: victimActor,
        exchange: seedSent.ex,
        entityKind: 'resource',
      })
      if (!boundSeed) continue
      const probeSent = await sendCapturedFrame(rec, frame, attackerActor.id, mutHdrs, probeReq)
      const boundMut =
        probeSent &&
        plan.bind({
          canary: mutCanary,
          purpose: 'attacker_mutation',
          owner: attackerActor,
          exchange: probeSent.ex,
          entityKind: 'resource',
        })
      if (!probeSent || !boundMut) continue
      const afterRead = await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs)
      const anonReq = compileSanitizedAnonBody(frame, mutHdrs, probeReq.body, [
        victimCanary,
        mutCanary,
      ])
      const anonSent = afterRead
        ? await sendCapturedFrame(rec, frame, actors.anon.id, mutHdrs, anonReq)
        : null
      if (!afterRead || !anonSent) continue
      settleOutcome(
        anomaly,
        evaluateMatrixTenancyCorroboration({
          kind: 'tenancy_canary',
          vulnClass: 'cross_tenant_write',
          input: {
            mode: 'write',
            victimCanary,
            mutationCanary: mutCanary,
            hostMintLedger: plan.mintLedger(),
            victimSetupExchange: seedSent.ex,
            beforeReadExchange: beforeRead.ex,
            probeExchange: probeSent.ex,
            afterReadExchange: afterRead.ex,
            anonExchanges: [anonSent.ex],
            transcript: [...rec.transcript],
          },
        }),
      )
      continue
    }

    const decReq = decodeProtocolRequest({
      origin: frame.origin,
      method: frame.method,
      path: frame.pathAndQuery,
      headers: baseHeaders,
      ...(frame.rawRequestBody !== null ? { body: frame.rawRequestBody } : {}),
    })
    const premise = matchHostRolePremise(
      deps.hostRolePremises ?? [],
      decReq,
      attackerActor.rank,
      frame.isMutation,
    )
    if (!premise) {
      dossiers.push(
        makeAutorizeDossier(anomaly, {
          status: 'unpremised_dossier',
          hostExchangeIds: replayExIds,
          rejectedBy: 'missing_role_restriction_premise',
          reason:
            'Intra-tenant anomaly has no host-verified role premise; returned as dossier without force-confirming.',
          nextStepHint: `Inspect authorization guards for ${anomaly.operationKey} in source or UI before verifying.`,
        }),
      )
      continue
    }
    const priv = await sendCapturedFrame(rec, frame, victimActor.id, baseHeaders)
    if (!priv || !is2xxStatus(priv.ex.status)) continue
    const privDec = decodeProtocolResponse(decReq, {
      status: priv.ex.status,
      headers: priv.res.headers ?? {},
      body: priv.res.bodyText ?? '',
    })
    if (privDec.outcome !== 'ok') continue

    if (!frame.isMutation) {
      const probe = await sendCapturedFrame(rec, frame, attackerActor.id, baseHeaders)
      const anon = probe ? await sendCapturedFrame(rec, frame, actors.anon.id, baseHeaders) : null
      if (!probe || !anon) continue
      settleOutcome(
        anomaly,
        evaluateMatrixTenancyCorroboration({
          kind: 'intra_tenant_rbac_bfla',
          vulnClass: 'bfla',
          input: {
            probeExchange: probe.ex,
            premise,
            privilegedControlExchange: priv.ex,
            anonExchanges: [anon.ex],
            transcript: [...rec.transcript],
            targetTenant: attackerActor.tenant,
          },
        }),
      )
    } else {
      const readback = findCapturedReadback(deps.vault, frame)
      const rbHdrs = readback ? safeWireHeaders(readback.requestHeaders) : {}
      const before = readback
        ? await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs)
        : null
      const marker = `kovo_rb_${randomBytes(12).toString('hex')}`
      const mutReq = compileMutatedFrame(frame, baseHeaders, anomaly.patchedSlotPath, marker)
      const probe = await sendCapturedFrame(
        rec,
        frame,
        attackerActor.id,
        baseHeaders,
        mutReq ?? undefined,
      )
      const after =
        readback && probe ? await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs) : null
      const anonReq = compileSanitizedAnonBody(
        frame,
        baseHeaders,
        mutReq?.body ?? frame.rawRequestBody ?? undefined,
        [marker],
      )
      const anon = probe
        ? await sendCapturedFrame(rec, frame, actors.anon.id, baseHeaders, anonReq)
        : null
      if (!probe || !anon) continue
      settleOutcome(
        anomaly,
        evaluateMatrixTenancyCorroboration({
          kind: 'intra_tenant_rbac_bfla',
          vulnClass: 'bfla',
          input: {
            probeExchange: probe.ex,
            premise,
            privilegedControlExchange: priv.ex,
            ...(before ? { beforeReadExchange: before.ex } : {}),
            ...(after ? { afterReadExchange: after.ex } : {}),
            ...(mutReq ? { readbackMarker: marker } : {}),
            anonExchanges: [anon.ex],
            transcript: [...rec.transcript],
            targetTenant: attackerActor.tenant,
          },
        }),
      )
    }
  }

  return Object.freeze({
    confirmed: Object.freeze(confirmed),
    findingIds: Object.freeze(findingIds),
    dossiers: Object.freeze(dossiers),
    attempted,
    rejected,
    rejectedReasons: Object.freeze(rejectedReasons),
    elapsedMs: Math.max(0, now() - startedAt),
  })
}
