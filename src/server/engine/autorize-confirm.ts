/**
 * C25 W1-B: Untouched-Kernel Autorize Confirmer (`layer: engine`).
 *
 * Confirms `AutorizeAnomaly` candidates exclusively through the untouched `evaluateMatrixTenancyCorroboration`
 * (`src/server/verify/inline/matrix-tenancy-corroborator.ts` -> `createKernel()`), backed by `RunEntityFactory`
 * + `CapturedWireVault` and isolated inside `ProposerSandbox`:
 *   - `ANOMALY_CROSS_TENANT_READ` / `ANOMALY_TENANT_HEADER_SWAP` -> Mode 1 FIRST via `entityFactory.mintAndBind`
 *     (fresh 128-bit `kovo_tc_` victim object bound into the proof plan), falling back cleanly to Mode 2
 *     baseline list-anchor read ONLY when no create recipe exists for that resource in the vault/factory;
 *   - `ANOMALY_CROSS_TENANT_WRITE` -> `tenancy_canary` (`mode: 'write'`) with captured causal readback;
 *   - `ANOMALY_INTRA_TENANT_RBAC` -> `intra_tenant_rbac_bfla` ONLY with a host-verified premise resolved via
 *     `resolveVerifiedRolePremise` (`sibling-role-attestation.ts`), preserving `readbackField` on mutations;
 *     equal-rank same-tenant peer reads go first to seeded `tenancy_canary` with `peerIsolation: true`;
 *   - `ANOMALY_UNAUTHENTICATED_EXPOSURE` (reads) -> seeded `tenancy_canary` with an anonymous probe (CWE-306).
 */
import { randomBytes } from 'node:crypto'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { IntraTenantRolePremise } from '../kernel/index.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import { mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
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
  isReadLikeRpcWithoutWriteLeaf,
  makeAutorizeDossier,
  normTenantId,
  openFloorProofPlan,
  readFallbackEvent,
  rebindFrameEntityId,
  restParentPath,
  resolveAutorizeAnomalyActors,
  resolveHostRolePremiseForAutorize,
  safeWireHeaders,
  sendCapturedFrame,
  type AutorizeAnomalyDossier,
  type SweepRecordedExchange,
} from './autorize-confirm-helpers.ts'
import type { AutorizeAnomaly } from './autorize-diff.ts'
import { withReplayHeaderOverride } from './autorize-replay-helpers.ts'
import { bindBaselineProbe, seedKindHints, victimReadbackReject } from './autorize-seed-binding.ts'
import {
  mapAutorizePool,
  resolveAutorizePoolConcurrency,
  type AutorizeReplayTransport,
} from './autorize-replay.ts'
import type { WorldSetupTransport } from './engine-types.ts'
import type { RunEntityFactory } from './entity-factory.ts'
import { resolveMatrixSweepActors, type SweepActorProfile } from './principal-topology.ts'
import {
  createProposerSandbox,
  type HelperFaultEvent,
  type LlmTakeoverTicket,
} from './proposer-sandbox.ts'
import type { GridPrincipal } from './proxy-grid.ts'

export type { AutorizeAnomalyDossier }

const MUTATION_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export interface ConfirmAutorizeAnomaliesDeps {
  readonly anomalies: readonly AutorizeAnomaly[]
  readonly vault: CapturedWireVaultPort
  readonly principals: readonly GridPrincipal[]
  readonly transport: AutorizeReplayTransport
  readonly entityFactory: RunEntityFactory
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly canaryRunId: string
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onConfirmed?: (
    outcome: MatrixTenancyCorroborationOutcome,
  ) => { readonly findingId: string; readonly created: boolean } | void
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  readonly onHelperFault?: (event: HelperFaultEvent) => void
  readonly onTakeoverLead?: (ticket: LlmTakeoverTicket) => void
  /** Streams every unconfirmed dossier as it settles (pre-swarm -> `SwarmBlackboard` Tier-0 units). */
  readonly onDossier?: (dossier: AutorizeAnomalyDossier) => void
  readonly now?: () => number
  /** Attempt lanes per stage; default `resolveAutorizePoolConcurrency(anomaly origins)`. */
  readonly concurrency?: number
}

export interface ConfirmAutorizeAnomaliesResult {
  readonly confirmed: readonly MatrixTenancyCorroborationOutcome[]
  readonly findingIds: readonly string[]
  readonly dossiers: readonly AutorizeAnomalyDossier[]
  readonly attempted: number
  readonly rejected: number
  readonly rejectedReasons: readonly string[]
  readonly setupWriteExchanges: number
  readonly helperFaults?: readonly HelperFaultEvent[]
  readonly elapsedMs: number
}

interface AutorizeAttemptCtx {
  readonly anomaly: AutorizeAnomaly
  readonly frame: CapturedWireFrame
  readonly rec: AutorizeConfirmRecorder
  readonly vault: CapturedWireVaultPort
  readonly entityFactory: RunEntityFactory
  readonly victimActor: SweepActorProfile
  readonly attackerActor: SweepActorProfile
  readonly anonId: string
  readonly baseHeaders: Record<string, string>
  readonly replayExIds: readonly string[]
  readonly noteSetupWrite: () => void
  readonly noteReadFallback: () => void
}

/** Per-anomaly step result: kernel outcome, structured dossier, counted rejection, dialect mismatch, or `null` (silent skip). */
type AutorizeAttemptStep =
  | { readonly outcome: MatrixTenancyCorroborationOutcome }
  | { readonly dossier: AutorizeAnomalyDossier }
  | { readonly rejectedReason: string }
  | { readonly dialectMismatch: string }
  | null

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
  const confirmed: MatrixTenancyCorroborationOutcome[] = []
  const findingIds: string[] = []
  const dossiers: AutorizeAnomalyDossier[] = []
  const rejectedReasons: string[] = []
  const helperFaults: HelperFaultEvent[] = []
  let attempted = 0
  let rejected = 0
  let setupWriteExchanges = 0
  const pushDossier = (d: AutorizeAnomalyDossier): void => {
    dossiers.push(d)
    if (d.status !== 'confirmed') deps.onDossier?.(d)
  }
  const lanes =
    deps.concurrency ?? resolveAutorizePoolConcurrency(deps.anomalies.map(a => a.origin))
  const stopped = (): boolean =>
    Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)
  const sandbox = createProposerSandbox({
    proposer: 'matrix-sweep-confirm',
    isEmpty: () => false,
    ...(deps.onTakeoverLead ? { onTakeoverLead: deps.onTakeoverLead } : {}),
    onHelperFault: (f: HelperFaultEvent) => {
      helperFaults.push(f)
      deps.onHelperFault?.(f)
      deps.onEvent?.(
        'c2.matrix_sweep.helper_fault',
        `Proposer fault in ${f.stage}: ${f.reasonCode}`,
        {
          proposer: f.proposer,
          stage: f.stage,
          opKey: f.opKey,
          reasonCode: f.reasonCode,
          detail: f.detail,
        },
      )
    },
  })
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
      pushDossier(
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
    pushDossier(
      makeAutorizeDossier(anomaly, {
        status: 'rejected',
        hostExchangeIds: [...outcome.exchangeIds],
        rejectedBy: outcome.rejectedBy,
        reason: outcome.reason,
        nextStepHint: `Kernel rejected (${outcome.rejectedBy ?? 'unknown'}); replay ${anomaly.captureId} via ctx.replay.`,
      }),
    )
  }
  let learnedRecipes = false
  const learnRecipes = (): void => {
    if (learnedRecipes) return
    learnedRecipes = true
    deps.entityFactory.learnFromVault({
      listTemplates: () => deps.vault.listTemplates(),
    })
  }
  const runStage = async (
    stage: string,
    attemptStage: string,
    eligible: boolean,
    items: readonly AutorizeAnomaly[],
    runner: (ctx: AutorizeAttemptCtx) => Promise<AutorizeAttemptStep>,
  ): Promise<void> => {
    if (!eligible || stopped()) return
    // One attempt per anomaly (own recorder: the kernel transcript never mixes a concurrent attempt's exchanges).
    const attempt = async (anomaly: AutorizeAnomaly): Promise<AutorizeAttemptStep> => {
      const frame = deps.vault.getById(anomaly.captureId)
      const { victimActor, attackerActor } = resolveAutorizeAnomalyActors(anomaly, actors)
      const replayExIds = [anomaly.hostExchangeIds.variant, anomaly.hostExchangeIds.anon]
      if (!frame || !victimActor || !attackerActor) {
        return {
          dossier: makeAutorizeDossier(anomaly, {
            status: 'rejected',
            hostExchangeIds: replayExIds,
            rejectedBy: 'missing_capture_or_actor',
            reason: 'Captured frame or actor profile unavailable for confirmation.',
          }),
        }
      }
      const ctx: AutorizeAttemptCtx = {
        anomaly,
        frame,
        rec: new AutorizeConfirmRecorder(deps.canaryRunId, deps.transport, actors.byId),
        vault: deps.vault,
        entityFactory: deps.entityFactory,
        victimActor,
        attackerActor,
        anonId: actors.anon.id,
        baseHeaders: safeWireHeaders(frame.requestHeaders),
        replayExIds,
        noteSetupWrite: () => {
          setupWriteExchanges += 1
        },
        noteReadFallback: () => {
          learnRecipes()
          deps.onEvent?.(...readFallbackEvent(anomaly))
        },
      }
      return sandbox(
        anomaly.operationKey,
        attemptStage,
        () => runner(ctx),
        res => (res && 'dialectMismatch' in res ? res.dialectMismatch : null),
      )
    }
    await sandbox('*', stage, async () => {
      if (items.length > 0 && stage !== 'cross_tenant_writes') learnRecipes()
      // Bounded-parallel attempts; settled in anomaly order so findings / dossiers stay deterministic.
      const steps = await mapAutorizePool(items, lanes, attempt, stopped)
      steps.forEach((step, i) => {
        if (!step || 'dialectMismatch' in step) return
        if ('outcome' in step) settleOutcome(items[i]!, step.outcome)
        else if ('dossier' in step) pushDossier(step.dossier)
        else {
          attempted += 1
          rejected += 1
          rejectedReasons.push(step.rejectedReason)
        }
      })
      return true
    })
  }
  const readAnomalies = deps.anomalies.filter(
    a => a.kind === 'ANOMALY_CROSS_TENANT_READ' || a.kind === 'ANOMALY_TENANT_HEADER_SWAP',
  )
  const writeAnomalies = deps.anomalies.filter(a => a.kind === 'ANOMALY_CROSS_TENANT_WRITE')
  const rbacAnomalies = deps.anomalies.filter(a => a.kind === 'ANOMALY_INTRA_TENANT_RBAC')
  const unauthAnomalies = deps.anomalies.filter(a => a.kind === 'ANOMALY_UNAUTHENTICATED_EXPOSURE')
  await runStage(
    'cross_tenant_reads',
    'cross_tenant_read',
    actors.pairs.length > 0 || readAnomalies.length > 0,
    readAnomalies,
    attemptCrossTenantRead,
  )
  await runStage(
    'cross_tenant_writes',
    'cross_tenant_write',
    actors.pairs.length > 0 || writeAnomalies.length > 0,
    writeAnomalies,
    attemptCrossTenantWrite,
  )
  await runStage(
    'intra_tenant_rbac',
    'intra_tenant_rbac',
    actors.intraActor !== null || rbacAnomalies.length > 0,
    rbacAnomalies,
    ctx => attemptIntraTenantRbac(ctx, deps.hostRolePremises ?? []),
  )
  await runStage(
    'unauthenticated_exposure',
    'unauthenticated_exposure',
    unauthAnomalies.length > 0,
    unauthAnomalies,
    attemptUnauthenticatedExposure,
  )
  return Object.freeze({
    confirmed: Object.freeze(confirmed),
    findingIds: Object.freeze(findingIds),
    dossiers: Object.freeze(dossiers),
    attempted,
    rejected,
    rejectedReasons: Object.freeze(rejectedReasons),
    setupWriteExchanges,
    ...(helperFaults.length > 0 ? { helperFaults: Object.freeze(helperFaults) } : {}),
    elapsedMs: Math.max(0, now() - startedAt),
  })
}

/**
 * `ANOMALY_UNAUTHENTICATED_EXPOSURE` (CWE-306 candidate, read only) -> `tenancy_canary` `unauthenticated_private_canary`:
 * a fresh `victim_seed` object read anonymously, behind auth-guard witnesses (setup write + parent list / tenant denial).
 * Mutations and resources without a create recipe return a dossier; nothing is ever force-confirmed here.
 */
async function attemptUnauthenticatedExposure(
  ctx: AutorizeAttemptCtx,
): Promise<AutorizeAttemptStep> {
  const { anomaly, frame } = ctx
  if (anomaly.unauthenticatedExposure !== 'unauthenticated_mutation_or_private_leak') {
    return { rejectedReason: 'autorize_unauth:unclassified_exposure' }
  }
  const seeded = frame.isMutation
    ? undefined
    : await attemptSeededRead(ctx, ctx.baseHeaders, 'unauth')
  return (
    seeded ?? {
      dossier: makeAutorizeDossier(anomaly, {
        status: 'unpremised_dossier',
        hostExchangeIds: ctx.replayExIds,
        rejectedBy: 'unauthenticated_exposure_needs_seed_proof',
        reason: `Anonymous ${frame.isMutation ? 'mutation' : 'read'} succeeded where an authenticated non-owner was denied; no seed proof.`,
        nextStepHint: `Seed a fresh victim canary object, then replay ${anomaly.captureId} anonymously via verify_finding.`,
      }),
    }
  )
}

/**
 * `ANOMALY_CROSS_TENANT_READ` / `ANOMALY_TENANT_HEADER_SWAP` -> `tenancy_canary` (`mode: 'read'`).
 * Mode 1 FIRST via `entityFactory.mintAndBind` (fresh 128-bit `kovo_tc_` victim object);
 * falls back cleanly to Mode 2 baseline list-anchor read ONLY when no create recipe exists for the resource.
 */
async function attemptCrossTenantRead(ctx: AutorizeAttemptCtx): Promise<AutorizeAttemptStep> {
  const swap = ctx.anomaly.tenantHeaderSwap
  const baseHeaders = ctx.baseHeaders
  const probeHdrs = swap
    ? withReplayHeaderOverride(baseHeaders, swap.headerName, swap.victimValue)
    : baseHeaders

  // Mode 1 FIRST: mint a fresh victim canary entity whenever a create recipe exists in the factory.
  const seeded = await attemptSeededRead(ctx, probeHdrs, 'cross_tenant')
  if (seeded !== undefined) return seeded
  // Mode 2 FALLBACK (no create recipe exists for this resource): baseline list-anchor read path.
  return attemptBaselineCrossTenantRead(ctx, probeHdrs)
}

type SeededReadArm = 'cross_tenant' | 'peer' | 'unauth'

/**
 * Mode 1 seeded read through `tenancy_canary` (`mode: 'read'`): mint a fresh 128-bit `victim_seed` object, victim
 * readback, then the arm's probe principal reads it. `cross_tenant`: attacker probe. `peer` (same tenant, equal rank):
 * attacker parent-list baseline then probe, `peerIsolation: true`. `unauth` (CWE-306): anonymous setup replay with a
 * decoy canary, anonymous parent-list read, non-victim tenant read, then the anonymous probe.
 * `undefined` = no create recipe for this resource (callers pick their own fallback).
 */
async function attemptSeededRead(
  ctx: AutorizeAttemptCtx,
  probeHdrs: Record<string, string>,
  arm: SeededReadArm,
): Promise<AutorizeAttemptStep | undefined> {
  const { anomaly, frame, rec, victimActor, attackerActor } = ctx
  const swap = anomaly.tenantHeaderSwap
  // Witness parity: mint ONLY the kind of the target slot the probe rebinds.
  const matchedKind = seedKindHints(frame).find(k => ctx.entityFactory.recipeFor(k) !== undefined)
  if (!matchedKind) return undefined
  const plan = openFloorProofPlan(rec, `autorize_${arm}_mint`)
  const setupReqs = new Map<string, Parameters<WorldSetupTransport>[0]>()
  const factoryTransport: WorldSetupTransport = async req => {
    const headers = swap
      ? withReplayHeaderOverride(req.headers, swap.headerName, swap.victimValue)
      : req.headers
    const sent = await rec.send({
      origin: req.origin,
      method: req.method,
      path: req.path,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      principalId: req.principalId,
    })
    if (!sent) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
    setupReqs.set(sent.res.exchangeId, { ...req, headers })
    if (MUTATION_METHODS.has(req.method.toUpperCase())) ctx.noteSetupWrite()
    return {
      status: sent.res.status,
      exchangeId: sent.res.exchangeId,
      ...(sent.res.headers ? { headers: sent.res.headers } : {}),
      ...(sent.res.bodyText !== undefined ? { bodyText: sent.res.bodyText } : {}),
    }
  }
  const minted = await ctx.entityFactory.mintAndBind(
    victimActor.id,
    matchedKind,
    'victim_seed',
    plan.planId,
    { transport: factoryTransport },
  )
  if (!minted.ok) {
    if (arm === 'cross_tenant' && findCapturedListAnchor(ctx.vault, frame, anomaly)) {
      return attemptBaselineCrossTenantRead(ctx, probeHdrs)
    }
    return { rejectedReason: `autorize_${arm}:mint_${minted.reasonCode}` }
  }
  const { canary, createExchangeId } = minted.handle
  const setupEx = rec.transcript.find(e => e.exchangeId === createExchangeId)
  if (!setupEx) return { rejectedReason: `autorize_${arm}:mint_exchange_missing` }
  if (!plan.mintLedger().some(m => m.canary === canary)) {
    plan.bind({
      canary,
      purpose: 'victim_seed',
      owner: victimActor,
      exchange: setupEx,
      entityKind: minted.handle.entityKind,
      entityId: minted.handle.entityId,
    })
  }
  const boundReq = rebindFrameEntityId(frame, probeHdrs, minted.handle.entityId)
  if (!boundReq && !swap && frame.transport !== 'rest') {
    return {
      dialectMismatch: `cannot encode minted ${matchedKind} id into ${frame.transport} request (${frame.pathAndQuery})`,
    }
  }
  const victimRead = await sendCapturedFrame(rec, frame, victimActor.id, probeHdrs, boundReq)
  const readbackReject = victimReadbackReject(victimRead, canary) // victim's own read must surface the canary
  if (readbackReject || !victimRead) return { rejectedReason: `autorize_${arm}:${readbackReject}` }
  const parentPath = restParentPath(frame, boundReq?.pathAndQuery ?? frame.pathAndQuery)
  const readParent = (principalId: string) =>
    parentPath
      ? rec.send({
          origin: frame.origin,
          method: 'GET',
          path: parentPath,
          headers: probeHdrs,
          principalId,
        })
      : Promise.resolve(null)
  const controls: SweepRecordedExchange[] = []
  const anons: SweepRecordedExchange[] = []
  let attackerBaseline: SweepRecordedExchange | undefined
  if (arm === 'peer') {
    attackerBaseline = (await readParent(attackerActor.id))?.ex
    if (!attackerBaseline) return { rejectedReason: 'autorize_peer:no_parent_collection' }
  } else if (arm === 'unauth') {
    const setupReq = setupReqs.get(createExchangeId)
    const decoy = `kovo_tc_${randomBytes(16).toString('hex')}`
    const guard = setupReq
      ? await rec.send({
          origin: setupReq.origin,
          method: setupReq.method,
          path: setupReq.path.split(canary).join(decoy),
          headers: setupReq.headers,
          ...(setupReq.body !== undefined ? { body: setupReq.body.split(canary).join(decoy) } : {}),
          principalId: ctx.anonId,
        })
      : null
    const parent = await readParent(ctx.anonId)
    anons.push(...[guard?.ex, parent?.ex].filter(e => e !== undefined))
    // Named other-tenant control only: an anonymous "tenant" read would trip the public-leak veto.
    if (
      !attackerActor.anonymous &&
      normTenantId(attackerActor.tenant) !== normTenantId(victimActor.tenant)
    ) {
      const tenantRead = await sendCapturedFrame(rec, frame, attackerActor.id, probeHdrs, boundReq)
      if (tenantRead) controls.push(tenantRead.ex)
    }
  }
  const probeId = arm === 'unauth' ? ctx.anonId : attackerActor.id
  const probe = await sendCapturedFrame(rec, frame, probeId, probeHdrs, boundReq)
  const anon =
    probe && arm !== 'unauth'
      ? await sendCapturedFrame(rec, frame, ctx.anonId, probeHdrs, boundReq)
      : null
  if (!probe || (arm !== 'unauth' && !anon)) return null
  if (anon) anons.push(anon.ex)
  const setupSeq = setupEx.seq ?? 0
  const scopedTranscript = rec.transcript.filter(
    e => (e.seq ?? 0) >= setupSeq || MUTATION_METHODS.has(e.method.toUpperCase()),
  )
  const path = `${frame.method.toUpperCase()} ${frame.pathTemplate}`
  return {
    outcome: evaluateMatrixTenancyCorroboration({
      kind: 'tenancy_canary',
      vulnClass: 'cross_tenant_data_access',
      ...(arm === 'peer'
        ? { titleHint: `Same-tenant peer object isolation bypass on ${path}` }
        : {}),
      ...(arm === 'unauth'
        ? { titleHint: `Unauthenticated private object read (CWE-306) on ${path}` }
        : {}),
      input: {
        mode: 'read',
        victimCanary: canary,
        hostMintLedger: plan.mintLedger(),
        victimSetupExchange: setupEx,
        ...(attackerBaseline ? { attackerBaselineExchange: attackerBaseline } : {}),
        probeExchange: probe.ex,
        ...(controls.length > 0 ? { controlExchanges: controls } : {}),
        anonExchanges: anons,
        transcript: scopedTranscript,
        ...(arm === 'peer' ? { peerIsolation: true } : {}),
      },
    }),
  }
}

/** Mode-2 baseline list-anchor cross-tenant read confirmation (used ONLY when no create recipe exists). */
async function attemptBaselineCrossTenantRead(
  ctx: AutorizeAttemptCtx,
  probeHdrs: Record<string, string>,
): Promise<AutorizeAttemptStep> {
  const { anomaly, frame, rec, victimActor, attackerActor } = ctx
  const listAnchor = findCapturedListAnchor(ctx.vault, frame, anomaly)
  if (!listAnchor) {
    return {
      dossier: makeAutorizeDossier(anomaly, {
        status: 'rejected',
        hostExchangeIds: ctx.replayExIds,
        rejectedBy: 'no_captured_list_anchor',
        reason: 'No create recipe or captured collection anchor available for custody proof.',
        nextStepHint: `List or seed a victim entity and replay ${anomaly.captureId} via ctx.replay.`,
      }),
    }
  }
  const listBase = safeWireHeaders(listAnchor.requestHeaders)
  const swap = anomaly.tenantHeaderSwap
  const victimListHdrs = swap
    ? withReplayHeaderOverride(listBase, swap.headerName, swap.victimValue)
    : listBase
  const attackerListHdrs = swap
    ? withReplayHeaderOverride(listBase, swap.headerName, swap.attackerValue)
    : listBase
  const victimList = await sendCapturedFrame(rec, listAnchor, victimActor.id, victimListHdrs)
  // The probe targets the anchored victim object (never an unrelated list's first id).
  const bound = bindBaselineProbe(frame, listAnchor, victimList?.ex ?? null, probeHdrs)
  if (!bound.ok || !victimList)
    return { rejectedReason: `autorize_read:${bound.ok ? 'anchor_missing_id' : bound.reason}` }
  const { victimId, probeReq: boundProbe } = bound
  const attackerList = await sendCapturedFrame(rec, listAnchor, attackerActor.id, attackerListHdrs)
  if (!attackerList || !is2xxStatus(attackerList.ex.status)) {
    return { rejectedReason: 'autorize_read:attacker_baseline_failed' }
  }
  const plan = openFloorProofPlan(rec, 'autorize_read')
  plan.bindBaseline({
    victimId,
    entityKind: 'resource',
    victimList: victimList.ex,
    attackerList: attackerList.ex,
  })
  const probe = await sendCapturedFrame(rec, frame, attackerActor.id, probeHdrs, boundProbe)
  const anon = probe ? await sendCapturedFrame(rec, frame, ctx.anonId, probeHdrs, boundProbe) : null
  if (!probe || !anon) return null
  // Scope custody evidence to this anomaly's baseline window (plus mutations): an earlier anomaly's probe
  // echoing this victim id must not veto it.
  const anchorSeq = victimList.ex.seq ?? 0
  const scopedTranscript = rec.transcript.filter(
    e => (e.seq ?? 0) >= anchorSeq || MUTATION_METHODS.has(e.method.toUpperCase()),
  )
  return {
    outcome: evaluateMatrixTenancyCorroboration({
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
        transcript: scopedTranscript,
      },
    }),
  }
}

/** `ANOMALY_CROSS_TENANT_WRITE` -> `tenancy_canary` (`mode: 'write'`) with a captured causal readback. */
async function attemptCrossTenantWrite(ctx: AutorizeAttemptCtx): Promise<AutorizeAttemptStep> {
  const { anomaly, frame, rec, victimActor, attackerActor, baseHeaders } = ctx
  const swap = anomaly.tenantHeaderSwap
  const mutHdrs = swap
    ? withReplayHeaderOverride(baseHeaders, swap.headerName, swap.victimValue)
    : baseHeaders
  // Read-like POST RPC (`[]` / ID-only body) leaking substantive data: READ confirmer (same untouched kernel).
  if (isReadLikeRpcWithoutWriteLeaf(anomaly, frame, mutHdrs)) {
    ctx.noteReadFallback()
    return attemptCrossTenantRead(ctx)
  }
  const readback = findCapturedReadback(ctx.vault, frame)
  if (!readback) {
    return {
      dossier: makeAutorizeDossier(anomaly, {
        status: 'rejected',
        hostExchangeIds: ctx.replayExIds,
        rejectedBy: 'no_causal_readback',
        reason: 'No captured readback template linked to mutation frame.',
        nextStepHint: `Locate the readback endpoint for ${anomaly.operationKey} and verify via verify_finding.`,
      }),
    }
  }
  const rbHdrs = safeWireHeaders(readback.requestHeaders)
  const victimCanary = mintHostTenancyCanary(victimActor.id)
  const mutCanary = mintHostTenancyCanary(attackerActor.id, 'attacker_mutation')
  const seedReq = compileMutatedFrame(frame, mutHdrs, anomaly.patchedSlotPath, victimCanary)
  const probeReq = compileMutatedFrame(frame, mutHdrs, anomaly.patchedSlotPath, mutCanary)
  if (!seedReq || !probeReq) return { rejectedReason: 'autorize_write:no_mutable_leaf' }
  const seedSent = await sendCapturedFrame(rec, frame, victimActor.id, mutHdrs, seedReq)
  if (!seedSent || !is2xxStatus(seedSent.ex.status)) return null
  ctx.noteSetupWrite()
  const beforeRead = await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs)
  if (!beforeRead || !is2xxStatus(beforeRead.ex.status)) return null
  const plan = openFloorProofPlan(rec, 'autorize_write')
  const boundSeed = plan.bind({
    canary: victimCanary,
    purpose: 'victim_seed',
    owner: victimActor,
    exchange: seedSent.ex,
    entityKind: 'resource',
  })
  if (!boundSeed) return null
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
  if (!probeSent || !boundMut) return null
  const afterRead = await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs)
  const anonReq = compileSanitizedAnonBody(frame, mutHdrs, probeReq.body, [victimCanary, mutCanary])
  const anonSent = afterRead
    ? await sendCapturedFrame(rec, frame, ctx.anonId, mutHdrs, anonReq)
    : null
  if (!afterRead || !anonSent) return null
  return {
    outcome: evaluateMatrixTenancyCorroboration({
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
  }
}

/** `ANOMALY_INTRA_TENANT_RBAC` -> `intra_tenant_rbac_bfla` ONLY with a host-verified role premise. */
async function attemptIntraTenantRbac(
  ctx: AutorizeAttemptCtx,
  hostRolePremises: readonly IntraTenantRolePremise[],
): Promise<AutorizeAttemptStep> {
  const { anomaly, frame, rec, victimActor, attackerActor, baseHeaders } = ctx
  // Same-tenant equal-rank peers: horizontal object isolation (`peerIsolation`), never a vertical role premise.
  const isPeer =
    !frame.isMutation &&
    victimActor.rank >= 0 &&
    victimActor.rank === attackerActor.rank &&
    normTenantId(victimActor.tenant) === normTenantId(attackerActor.tenant)
  const peerStep = isPeer ? await attemptSeededRead(ctx, baseHeaders, 'peer') : undefined
  if (peerStep !== undefined) return peerStep
  const decReq = decodeProtocolRequest({
    origin: frame.origin,
    method: frame.method,
    path: frame.pathAndQuery,
    headers: baseHeaders,
    ...(frame.rawRequestBody !== null ? { body: frame.rawRequestBody } : {}),
  })
  const premise = resolveHostRolePremiseForAutorize(
    hostRolePremises,
    decReq,
    attackerActor.rank,
    frame.isMutation,
  )
  if (!premise) {
    return {
      dossier: makeAutorizeDossier(anomaly, {
        status: 'unpremised_dossier',
        hostExchangeIds: ctx.replayExIds,
        rejectedBy: 'missing_role_restriction_premise',
        reason:
          'Intra-tenant anomaly has no host-verified role premise; returned as dossier without force-confirming.',
        nextStepHint: `Inspect authorization guards for ${anomaly.operationKey} in source or UI before verifying.`,
      }),
    }
  }
  const priv = await sendCapturedFrame(rec, frame, victimActor.id, baseHeaders)
  if (!priv || !is2xxStatus(priv.ex.status)) return null
  const privDec = decodeProtocolResponse(decReq, {
    status: priv.ex.status,
    headers: priv.res.headers ?? {},
    body: priv.res.bodyText ?? '',
  })
  if (privDec.outcome !== 'ok') return null

  if (!frame.isMutation) {
    const probe = await sendCapturedFrame(rec, frame, attackerActor.id, baseHeaders)
    const anon = probe ? await sendCapturedFrame(rec, frame, ctx.anonId, baseHeaders) : null
    if (!probe || !anon) return null
    return {
      outcome: evaluateMatrixTenancyCorroboration({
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
    }
  }
  const readback = findCapturedReadback(ctx.vault, frame)
  const rbHdrs = readback ? safeWireHeaders(readback.requestHeaders) : {}
  const before = readback ? await sendCapturedFrame(rec, readback, victimActor.id, rbHdrs) : null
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
  const anon = probe ? await sendCapturedFrame(rec, frame, ctx.anonId, baseHeaders, anonReq) : null
  if (!probe || !anon) return null
  return {
    outcome: evaluateMatrixTenancyCorroboration({
      kind: 'intra_tenant_rbac_bfla',
      vulnClass: 'bfla',
      input: {
        probeExchange: probe.ex,
        premise,
        privilegedControlExchange: priv.ex,
        ...(before ? { beforeReadExchange: before.ex } : {}),
        ...(after ? { afterReadExchange: after.ex } : {}),
        ...(mutReq ? { readbackMarker: marker, readbackField: mutReq.field } : {}),
        anonExchanges: [anon.ex],
        transcript: [...rec.transcript],
        targetTenant: attackerActor.tenant,
      },
    }),
  }
}
