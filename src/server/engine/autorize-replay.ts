/**
 * C24 Pass 1: `$0` Deterministic 4-Arm Autorize Replay Engine (`layer: engine`).
 *
 * Replays real captured working wire frames (`CapturedWireVault.listReplayable()`) across 4 arms
 * (`cross_victim_ctx`, `cross_own_ctx`, `intra_member`, `anon_ctrl`) strictly through `RequestBroker`
 * (`csrfBind: true`, stripping raw auth/CSRF headers), enforcing `harvestDestructiveReason` and
 * `assertNoCrossTenantSelfGrant`, patching one non-structural string leaf via `RequestCompiler` for
 * safe mutating replays, and classifying differentials with `classifyAutorizeReplay`.
 */
import { randomBytes } from 'node:crypto'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { harvestDestructiveReason } from '../boundary/browser/scoped-browser-request-policy.ts'
import {
  assertNoCrossTenantSelfGrant,
  CrossTenantSelfGrantBlocked,
  selfGrantGuardIndexFor,
} from '../boundary/cross-tenant-self-grant-guard.ts'
import { isStaticAssetFrame } from '../core/discovery/harvest-route-class.ts'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { runBoundedPool } from '../discovery/providers/phase0-concurrency.ts'
import { classifyTargetClass } from '../target-load-policy.ts'
import { resolveMatrixSweepActors } from './principal-topology.ts'
import { parsePersonaIdentity, type PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import {
  classifyAutorizeReplay,
  type AutorizeAnomaly,
  type AutorizeArmKind,
  type AutorizeArmObservation,
  type AutorizeDiffVeto,
} from './autorize-diff.ts'
import {
  detectTenantHeaderSwap,
  frameTargetsConcreteEntity,
  normReplayPersona,
  normReplayTenant,
  patchMutationReplayLeaf,
  stripHopByHopAndCreds,
  withReplayHeaderOverride,
} from './autorize-replay-helpers.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'

export { patchMutationReplayLeaf }

export const AUTORIZE_REPLAY_COUNTERS = {
  framesConsidered: 'autorize.replay.frames_considered',
  framesSkippedNonApplication: 'autorize.replay.frames_skipped_non_application',
  framesSkippedDestructive: 'autorize.replay.frames_skipped_destructive',
  framesSkippedSelfGrant: 'autorize.replay.frames_skipped_self_grant',
  armsSent: 'autorize.replay.arms_sent',
  anomaliesFound: 'autorize.replay.anomalies_found',
  vetoed: 'autorize.replay.vetoed',
} as const

/**
 * Bounded Autorize replay / confirm lanes: polite on any external origin, wider on loopback / authorized local-lab
 * targets. The broker's per-origin in-flight + RPS caps still bound the wire independently of these lanes.
 */
export const AUTORIZE_POOL_CONCURRENCY = Object.freeze({ external: 2, local: 8 })

/** Lane count for an Autorize pool over `origins`: any external origin narrows the whole pool to the polite width. */
export function resolveAutorizePoolConcurrency(origins: readonly string[]): number {
  const external = origins.some(o => classifyTargetClass(o, { allowLocalLab: true }) === 'external')
  return external ? AUTORIZE_POOL_CONCURRENCY.external : AUTORIZE_POOL_CONCURRENCY.local
}

/**
 * Run `worker` over `items` in a bounded pool (shared `runBoundedPool` lane runner). Results come back in INPUT order
 * (never completion order), so callers emit anomalies / dossiers deterministically; unclaimed items (stop) are `undefined`.
 */
export async function mapAutorizePool<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
  stopped?: () => boolean,
): Promise<Array<R | undefined>> {
  const out = new Array<R | undefined>(items.length).fill(undefined)
  await runBoundedPool(
    items,
    concurrency,
    async (item, i) => {
      out[i] = await worker(item, i)
    },
    stopped,
  )
  return out
}

export type AutorizeReplayCounter =
  (typeof AUTORIZE_REPLAY_COUNTERS)[keyof typeof AUTORIZE_REPLAY_COUNTERS]

export interface AutorizeReplayRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly persona?: string
  readonly csrfBind?: boolean
}

export interface AutorizeReplayResponse {
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly hostExchangeId: string
}

export type AutorizeReplayTransport = (
  req: AutorizeReplayRequest,
) => Promise<AutorizeReplayResponse | null>

export interface ExecuteAutorizeReplayDeps {
  readonly vault: CapturedWireVaultPort
  readonly principals: readonly GridPrincipal[]
  readonly transport: AutorizeReplayTransport
  readonly personaLedger: PersonaObjectLedger
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly allowedOrigins: readonly string[]
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onCounter?: (name: AutorizeReplayCounter, delta: number) => void
  readonly now?: () => number
  /** Same-tenant live role-denial evidence store: every principal-bearing replay exchange is fed (anon arms never). */
  readonly liveRoleDenialLedger?: LiveRoleDenialLedger
}

export interface AutorizeReplayResult {
  readonly framesConsidered: number
  /** Static assets (path extension, build-output dir, or media type): persona-invariant, never replayed. */
  readonly framesSkippedNonApplication: number
  readonly framesSkippedDestructive: number
  readonly framesSkippedSelfGrant: number
  readonly armsSent: number
  readonly anomalies: readonly AutorizeAnomaly[]
  readonly vetoCounts: Readonly<Record<AutorizeDiffVeto, number>>
  readonly elapsedMs: number
  readonly aborted: boolean
}

/** Execute deterministic `$0`-LLM 4-arm replay over `CapturedWireVault.listTemplates()` and classify differentials. */
export async function executeAutorizeReplay(
  deps: ExecuteAutorizeReplayDeps,
): Promise<AutorizeReplayResult> {
  const now = deps.now ?? (() => Date.now())
  const startedAt = now()
  const bump = (name: AutorizeReplayCounter, delta = 1): void => {
    if (delta > 0) deps.onCounter?.(name, delta)
  }
  const actors = resolveMatrixSweepActors(deps.principals)
  const selfGrantIndex = selfGrantGuardIndexFor(deps.personas)
  const allowed = new Set(deps.allowedOrigins.map(o => o.trim().toLowerCase()).filter(Boolean))
  const vetoCounts: Record<AutorizeDiffVeto, number> = {
    PUBLIC_OR_ANON: 0,
    DENIED_CLEAN: 0,
    SELF_SCOPED_CLEAN: 0,
    SHARED_STATIC_CLEAN: 0,
    FIELD_REDACTED_CLEAN: 0,
  }
  const anomalies: AutorizeAnomaly[] = []
  let framesConsidered = 0
  let framesSkippedNonApplication = 0
  let framesSkippedDestructive = 0
  let framesSkippedSelfGrant = 0
  let armsSent = 0
  let aborted = false
  const stopped = (): boolean =>
    Boolean(deps.signal?.aborted || (deps.shouldStop?.() ?? null) !== null)

  const ledgerEntries = deps.personaLedger?.list() ?? []
  const idsForTenant = (tenant: string): Set<string> =>
    new Set(
      ledgerEntries
        .filter(e => normReplayTenant(e.tenant) === normReplayTenant(tenant))
        .map(e => e.resourceId),
    )

  const isSelfGrantBlocked = (
    frame: CapturedWireFrame,
    actor: { readonly id: string; readonly anonymous: boolean },
    reqPath: string,
    reqBody: string | undefined,
  ): boolean => {
    if (actor.anonymous || !selfGrantIndex) return false
    try {
      assertNoCrossTenantSelfGrant(selfGrantIndex, {
        personaHandle: actor.id,
        method: frame.method,
        url: `${frame.origin}${reqPath}`,
        ...(reqBody !== undefined ? { bodyText: reqBody } : {}),
      })
      return false
    } catch (err) {
      if (err instanceof CrossTenantSelfGrantBlocked) {
        framesSkippedSelfGrant += 1
        bump(AUTORIZE_REPLAY_COUNTERS.framesSkippedSelfGrant)
        return true
      }
      throw err
    }
  }

  const sendArm = async (
    arm: AutorizeArmKind,
    frame: CapturedWireFrame,
    actor: {
      readonly id: string
      readonly tenant: string
      readonly role: string
      readonly anonymous: boolean
    },
    req: {
      readonly pathAndQuery: string
      readonly headers: Readonly<Record<string, string>>
      readonly body?: string
    },
    patchMeta?: { readonly slotPath?: string; readonly marker?: string },
  ): Promise<AutorizeArmObservation | null> => {
    if (stopped()) {
      aborted = true
      return null
    }
    if (isSelfGrantBlocked(frame, actor, req.pathAndQuery, req.body)) return null
    const res = await deps.transport({
      origin: frame.origin,
      method: frame.method,
      pathAndQuery: req.pathAndQuery,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(!actor.anonymous ? { persona: actor.id } : {}),
      csrfBind: frame.isMutation || frame.csrfHeaderName !== null,
    })
    if (!res) return null
    armsSent += 1
    bump(AUTORIZE_REPLAY_COUNTERS.armsSent)
    feedLedgerArm(deps.liveRoleDenialLedger, frame, actor, req, res)
    return {
      arm,
      persona: actor.id,
      tenant: actor.tenant,
      role: actor.role,
      method: frame.method,
      pathAndQuery: req.pathAndQuery,
      requestHeaders: req.headers,
      ...(req.body !== undefined ? { requestBody: req.body } : {}),
      status: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      hostExchangeId: res.hostExchangeId,
      ...(patchMeta?.slotPath ? { patchedSlotPath: patchMeta.slotPath } : {}),
      ...(patchMeta?.marker ? { patchedMarker: patchMeta.marker } : {}),
    }
  }

  type Verdict = ReturnType<typeof classifyAutorizeReplay>
  const recordVerdict = (verdict: Verdict): void => {
    if (verdict.outcome === 'anomaly') {
      anomalies.push(verdict.anomaly)
      bump(AUTORIZE_REPLAY_COUNTERS.anomaliesFound)
    } else {
      vetoCounts[verdict.veto] += 1
      bump(AUTORIZE_REPLAY_COUNTERS.vetoed)
    }
  }

  const templates = [...deps.vault.listTemplates()].sort(
    (a, b) => a.origin.localeCompare(b.origin) || a.operationKey.localeCompare(b.operationKey),
  )
  /** One frame's arms -> its verdicts (cross arm first, then intra), recorded later in template order. */
  const replayFrame = async (frame: CapturedWireFrame): Promise<Verdict[]> => {
    const verdicts: Verdict[] = []
    if (!allowed.has(frame.origin.toLowerCase())) return verdicts
    const ownerActor = actors.byId.get(frame.persona)
    const fallbackId = ownerActor
      ? null
      : (deps.personaLedger?.personaIdentity(frame.persona) ?? parsePersonaIdentity(frame.persona))
    const ownerTenant = ownerActor ? ownerActor.tenant : normReplayTenant(fallbackId!.tenant)
    const ownerAnon = ownerActor
      ? ownerActor.anonymous
      : fallbackId!.role === 'anon' || fallbackId!.tenant === 'public'
    if (ownerAnon) return verdicts
    if (isStaticAssetFrame(frame)) {
      framesSkippedNonApplication += 1
      bump(AUTORIZE_REPLAY_COUNTERS.framesSkippedNonApplication)
      return verdicts
    }

    framesConsidered += 1
    bump(AUTORIZE_REPLAY_COUNTERS.framesConsidered)
    let parsedUrl: URL
    try {
      parsedUrl = new URL(frame.pathAndQuery, frame.origin)
    } catch {
      return verdicts
    }
    if (
      harvestDestructiveReason({
        method: frame.method,
        url: parsedUrl,
        body: frame.rawRequestBody,
      }) !== null
    ) {
      framesSkippedDestructive += 1
      bump(AUTORIZE_REPLAY_COUNTERS.framesSkippedDestructive)
      return verdicts
    }

    const baseHeaders = stripHopByHopAndCreds(frame.requestHeaders)
    const isSameOwner = (p: string) => normReplayPersona(p) === normReplayPersona(frame.persona)
    const crossPair = actors.pairs.find(p => normReplayTenant(p.victim.tenant) === ownerTenant)
    const sameTenantIntra =
      actors.intraActor &&
      normReplayTenant(actors.intraActor.tenant) === ownerTenant &&
      !isSameOwner(actors.intraActor.id)
        ? actors.intraActor
        : null
    if (!crossPair && !sameTenantIntra) return verdicts

    const marker = frame.isMutation ? `kovo_az_${randomBytes(6).toString('hex')}` : undefined
    const rawBodyOpt = frame.rawRequestBody !== null ? { body: frame.rawRequestBody } : {}
    const patched = marker
      ? patchMutationReplayLeaf(frame, baseHeaders, marker)
      : { pathAndQuery: frame.pathAndQuery, ...rawBodyOpt }
    const patchMeta =
      marker && patched.slotPath ? { slotPath: patched.slotPath, marker } : undefined
    const swap = crossPair
      ? detectTenantHeaderSwap(
          frame,
          frame.persona,
          ownerTenant,
          crossPair.attacker.id,
          crossPair.attacker.tenant,
          deps.personaLedger,
        )
      : undefined
    const victimCtxHeaders = swap
      ? withReplayHeaderOverride(baseHeaders, swap.headerName, swap.victimValue)
      : baseHeaders
    const ownCtxHeaders = swap
      ? withReplayHeaderOverride(baseHeaders, swap.headerName, swap.attackerValue)
      : baseHeaders
    const patchedReq = (headers: Readonly<Record<string, string>>) => ({
      pathAndQuery: patched.pathAndQuery,
      headers,
      ...(patched.body !== undefined ? { body: patched.body } : {}),
    })
    const crossAllowed =
      crossPair !== undefined &&
      !isSelfGrantBlocked(frame, crossPair.attacker, patched.pathAndQuery, patched.body)
    const intraAllowed =
      sameTenantIntra !== null &&
      !isSelfGrantBlocked(frame, sameTenantIntra, patched.pathAndQuery, patched.body)
    if (!crossAllowed && !intraAllowed) return verdicts

    recordLedgerOwner(deps.liveRoleDenialLedger, frame, ownerTenant, baseHeaders)
    const anonObs = await sendArm('anon_ctrl', frame, actors.anon, {
      pathAndQuery: frame.pathAndQuery,
      headers: victimCtxHeaders,
      ...rawBodyOpt,
    })
    if (!anonObs) return verdicts

    const victimIds = idsForTenant(ownerTenant)
    if (crossPair && crossAllowed) {
      const variantObs = await sendArm(
        'cross_victim_ctx',
        frame,
        crossPair.attacker,
        patchedReq(victimCtxHeaders),
        patchMeta,
      )
      if (variantObs) {
        const sendOwn = swap || (!frame.isMutation && !frameTargetsConcreteEntity(frame))
        const ownCtxObs = sendOwn
          ? ((await sendArm('cross_own_ctx', frame, crossPair.attacker, {
              pathAndQuery: frame.pathAndQuery,
              headers: ownCtxHeaders,
              ...rawBodyOpt,
            })) ?? undefined)
          : undefined
        verdicts.push(
          classifyAutorizeReplay({
            frame,
            victimTenant: ownerTenant,
            variant: variantObs,
            anon: anonObs,
            ...(ownCtxObs ? { ownCtx: ownCtxObs } : {}),
            ...(swap ? { tenantHeaderSwap: swap } : {}),
            victimLedgerIds: victimIds,
            attackerLedgerIds: idsForTenant(crossPair.attacker.tenant),
          }),
        )
      }
    }
    if (sameTenantIntra && intraAllowed) {
      const intraObs = await sendArm(
        'intra_member',
        frame,
        sameTenantIntra,
        patchedReq(baseHeaders),
        patchMeta,
      )
      if (intraObs) {
        verdicts.push(
          classifyAutorizeReplay({
            frame,
            victimTenant: ownerTenant,
            variant: intraObs,
            anon: anonObs,
            victimLedgerIds: victimIds,
          }),
        )
      }
    }
    return verdicts
  }
  const perFrame = await mapAutorizePool(
    templates,
    resolveAutorizePoolConcurrency(deps.allowedOrigins),
    replayFrame,
    () => {
      if (!stopped()) return false
      aborted = true
      return true
    },
  )
  for (const verdicts of perFrame) for (const v of verdicts ?? []) recordVerdict(v)

  return Object.freeze({
    framesConsidered,
    framesSkippedNonApplication,
    framesSkippedDestructive,
    framesSkippedSelfGrant,
    armsSent,
    anomalies: Object.freeze(anomalies),
    vetoCounts: Object.freeze(vetoCounts),
    elapsedMs: Math.max(0, now() - startedAt),
    aborted,
  })
}

/** Feed one principal-bearing replay arm to the ledger (anonymous arms never; the transport already stripped secrets). */
function feedLedgerArm(
  ledger: LiveRoleDenialLedger | undefined,
  frame: CapturedWireFrame,
  actor: { readonly id: string; readonly tenant: string; readonly anonymous: boolean },
  req: {
    readonly pathAndQuery: string
    readonly headers: Readonly<Record<string, string>>
    readonly body?: string
  },
  res: AutorizeReplayResponse,
): void {
  if (!ledger || actor.anonymous) return
  ledger.recordExchange({
    exchangeId: res.hostExchangeId,
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: req.pathAndQuery,
    status: res.status,
    credKey: actor.id,
    tenant: normReplayTenant(actor.tenant),
    requestHeaders: req.headers,
    requestBody: req.body ?? null,
    responseHeaders: res.responseHeaders,
    responseBody: res.responseBody,
  })
}

/** Feed the captured owner frame as the ledger's owner control (persona creds stripped like the arms). */
function recordLedgerOwner(
  ledger: LiveRoleDenialLedger | undefined,
  frame: CapturedWireFrame,
  ownerTenant: string,
  headers: Readonly<Record<string, string>>,
): void {
  if (!ledger || !frame.hostExchangeId || frame.responseBodyTruncated) return
  ledger.recordExchange({
    exchangeId: frame.hostExchangeId,
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: frame.pathAndQuery,
    status: frame.status,
    credKey: frame.persona,
    tenant: ownerTenant,
    requestHeaders: headers,
    requestBody: frame.rawRequestBody,
    responseHeaders: frame.responseHeaders,
    responseBody: frame.rawResponseBody,
  })
}
