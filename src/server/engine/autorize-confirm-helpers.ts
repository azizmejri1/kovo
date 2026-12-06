/**
 * C25 W1-B: Helpers for untouched-kernel Autorize confirmation (`autorize-confirm.ts`).
 *
 * Isolates dossier creation, authoritative role-premise resolution (`resolveVerifiedRolePremise`),
 * FloorProofPlan / RunCanaryRegistry binding, entity-kind + slot rebinding for `RunEntityFactory`,
 * Mode-2 baseline anchor fallback lookup, `RequestCompiler` canary variant compilation, and the
 * `AutorizeConfirmRecorder` adapter so every module stays compact.
 */
import { createHash } from 'node:crypto'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { ExtractedRolePremise } from '../discovery/audit/policy-model-extractor.ts'
import { canonicalRoleOperationKey } from '../discovery/audit/policy-schema-premises.ts'
import { resolveVerifiedRolePremise } from '../discovery/audit/sibling-role-attestation.ts'
import type {
  HostCanaryMintRecord,
  IntraTenantRolePremise,
  TenancyCanaryExchange,
} from '../kernel/index.ts'
import type { DecodedRequest } from '../protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  compileVariant,
  decodeTemplate,
} from '../protocol/request-compiler.ts'
import { BidirectionalSlotCodec } from '../protocol/slot-codec.ts'
import {
  restoreQuerySuperJsonMeta,
  restoreSuperJsonMeta,
} from '../verify/compiler/protocol-input-scope.ts'
import { extractBaselineObjectIds } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import type { AutorizeAnomaly, AutorizeAnomalyKind } from './autorize-diff.ts'
import type { AutorizeReplayTransport } from './autorize-replay.ts'
import {
  captureRequestHeaders,
  decodeWireResponsePayload,
  routeFamilyOf,
} from './captured-wire-vault.ts'
import type { ScopedProofLedger } from './engine-types.ts'
import { getRunCanaryRegistry, type RunCanaryRegistry } from './entity-factory.ts'
import { inferEntityKindFromPath } from './persona-object-ledger.ts'
import {
  rankOfRole,
  type resolveMatrixSweepActors,
  type SweepActorProfile,
} from './principal-topology.ts'

export type { SweepActorProfile }

export interface SweepRecordedExchange extends TenancyCanaryExchange {
  readonly actorRole: string | null
}

export interface AutorizeSendRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId?: string
}

export interface AutorizeSendResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}

export interface SweepRecorderLike {
  readonly transcript: SweepRecordedExchange[]
  readonly canaryRegistry?: RunCanaryRegistry
  send(
    req: AutorizeSendRequest,
  ): Promise<{ res: AutorizeSendResponse; ex: SweepRecordedExchange } | null>
}

export interface FloorProofPlan {
  readonly planId: string
  bind(input: {
    readonly canary: string
    readonly purpose: 'victim_seed' | 'attacker_mutation'
    readonly owner: SweepActorProfile
    readonly exchange: SweepRecordedExchange
    readonly entityKind: string
    readonly entityId?: string
  }): boolean
  bindBaseline(input: {
    readonly victimId: string
    readonly entityKind: string
    readonly victimList: SweepRecordedExchange
    readonly attackerList: SweepRecordedExchange
  }): void
  mintLedger(): HostCanaryMintRecord[]
}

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

const slotCodec = new BidirectionalSlotCodec()
const detachedRegistries = new WeakMap<SweepRecorderLike, RunCanaryRegistry>()
let floorPlanSeq = 0

export const is2xxStatus = (status: number): boolean => status >= 200 && status < 300
export const normTenantId = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase().replace(/_/g, '-')
/**
 * Victim + attacker actors for one anomaly. `ANOMALY_UNAUTHENTICATED_EXPOSURE` carries the anonymous persona as its
 * attacker (the probe runs with zero credentials via `anonId`), so its attacker slot instead names a real authenticated
 * other-tenant actor for the cross-tenant negative control read, falling back to the anon actor (control skipped).
 */
export function resolveAutorizeAnomalyActors(
  anomaly: AutorizeAnomaly,
  actors: ReturnType<typeof resolveMatrixSweepActors>,
): { victimActor: SweepActorProfile | null; attackerActor: SweepActorProfile | null } {
  const victimTenant = normTenantId(anomaly.victimTenant)
  const victimActor =
    actors.byId.get(anomaly.ownerPersona) ??
    actors.pairs.find(p => normTenantId(p.victim.tenant) === victimTenant)?.victim ??
    actors.victimOwner
  if (anomaly.kind !== 'ANOMALY_UNAUTHENTICATED_EXPOSURE') {
    return { victimActor, attackerActor: actors.byId.get(anomaly.attackerPersona) ?? null }
  }
  const tenant = normTenantId(victimActor?.tenant ?? anomaly.victimTenant)
  const isOtherTenant = (a: SweepActorProfile): boolean =>
    !a.anonymous && normTenantId(a.tenant) !== tenant
  const otherTenantActor =
    actors.pairs.find(p => normTenantId(p.victim.tenant) === tenant && isOtherTenant(p.attacker))
      ?.attacker ??
    [...actors.byId.values()].find(isOtherTenant) ??
    null
  return { victimActor, attackerActor: otherTenantActor ?? actors.anon }
}

export const safeWireHeaders = (h: Readonly<Record<string, string>>): Record<string, string> => ({
  ...captureRequestHeaders(h).headers,
})

/** C11 seam: a plan's `ScopedProofLedger` -> kernel mints; baseline custody = EXACT host exchange ids (fail closed). */
export function scopedMintLedgerFromProofLedger(
  ledger: ScopedProofLedger,
  exchanges: readonly TenancyCanaryExchange[],
): HostCanaryMintRecord[] {
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex] as const))
  const out: HostCanaryMintRecord[] = []
  const seqOf = (id: string): { mintedSeq?: number } => {
    const seq = byId.get(id)?.seq
    return seq !== undefined ? { mintedSeq: seq } : {}
  }
  for (const h of [...ledger.handles, ...ledger.referencedWorldSeeds]) {
    const owner = { canary: h.canary, ownerPersona: h.persona, ownerTenant: h.tenant }
    if (h.purpose === 'attacker_mutation') out.push({ ...owner, purpose: 'attacker_mutation' })
    else if (h.purpose === 'victim_seed') {
      out.push({
        ...owner,
        purpose: 'victim_seed',
        mintedInExchangeId: h.anchorExchangeId,
        ...seqOf(h.anchorExchangeId),
      })
    }
  }
  for (const b of ledger.baselines) {
    const list = byId.get(b.victimListExchangeId)
    if (list?.actorPersona && list.actorTenant && byId.has(b.attackerListExchangeId)) {
      out.push({
        canary: b.victimBaselineId,
        ownerPersona: list.actorPersona,
        ownerTenant: list.actorTenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: list.exchangeId,
        ...seqOf(list.exchangeId),
      })
    }
  }
  return out
}

/** One confirmation attempt = one `proof_plan` scope in the run's `RunCanaryRegistry`; `mintLedger()` is the ONLY kernel ledger. */
export function openFloorProofPlan(rec: SweepRecorderLike, label: string): FloorProofPlan {
  const registry = rec.canaryRegistry ?? detachedRegistries.get(rec) ?? getRunCanaryRegistry('')
  const planId = `floor:${label}:${++floorPlanSeq}`
  if (!rec.canaryRegistry) detachedRegistries.set(rec, registry)
  return {
    planId,
    bind: ({ canary, purpose, owner, exchange, entityKind, entityId }) =>
      registry.register({
        entityId: entityId ?? '',
        entityKind,
        canary,
        createExchangeId: exchange.exchangeId,
        anchorExchangeId: exchange.exchangeId,
        createHasEchoJson: exchange.responseJson !== undefined,
        tenant: owner.tenant,
        persona: owner.id,
        purpose,
        scope: 'proof_plan',
        planId,
      }),
    bindBaseline: ({ victimId, entityKind, victimList, attackerList }) =>
      registry.registerBaseline(planId, {
        victimListExchangeId: victimList.exchangeId,
        attackerListExchangeId: attackerList.exchangeId,
        victimBaselineId: victimId,
        entityKind,
      }),
    mintLedger: () =>
      scopedMintLedgerFromProofLedger(registry.scopedLedger(planId), rec.transcript),
  }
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

const keyShapeOf = (key: string): string =>
  key.replace(/\/(?::\w+|\{[^}/]+\}|<[^>/]+>|\[[^\]/]+\])(?=\/|#|$)/g, '/:id')

/**
 * Resolve a host-verified `IntraTenantRolePremise` via the ONE authoritative `resolveVerifiedRolePremise`
 * (`sibling-role-attestation.ts`), failing closed if no premise requires a role strictly above `actorRank`.
 */
export function resolveHostRolePremiseForAutorize(
  premises: readonly IntraTenantRolePremise[],
  dec: DecodedRequest,
  actorRank: number,
  isMutation: boolean,
): IntraTenantRolePremise | null {
  const eligible: Array<{
    readonly raw: IntraTenantRolePremise
    readonly extracted: ExtractedRolePremise
  }> = []
  for (const p of premises) {
    if (p.hostVerified !== true) continue
    if (!isMutation && p.kind === 'whitebox_guard' && p.effectKind !== undefined) continue
    if (!isMutation && p.kind === 'whitebox_guard' && p.scope === 'sibling') continue
    const kind: ExtractedRolePremise['kind'] =
      p.kind === 'schema_role_annotation' ? 'schema_role_annotation' : 'whitebox_guard_premise'
    eligible.push({
      raw: p,
      extracted: {
        kind,
        resource: 'symbol' in p ? p.symbol : 'resource',
        operationHint: p.operationKey,
        requiredRoles: [p.requiredRole],
        file: 'file' in p ? p.file : 'schemaRef' in p ? p.schemaRef : '',
        line: 'line' in p ? p.line : 0,
        evidenceSummary:
          'guardPattern' in p ? p.guardPattern : 'annotation' in p ? p.annotation : p.kind,
      },
    })
  }
  if (eligible.length === 0) return null
  const model = { rolePremises: eligible.map(e => e.extracted) }
  const lookupKeys = [
    dec.operationKey,
    ...(dec.transport === 'graphql' ? [`POST /graphql#${dec.opId}`] : []),
  ]
  let resolved = undefined
  for (const k of lookupKeys) {
    resolved = resolveVerifiedRolePremise(model, k)
    if (resolved) break
  }
  if (!resolved || rankOfRole(resolved.requiredRole) <= actorRank) return null
  const targetShape = keyShapeOf(resolved.operationKey)
  const matched = eligible.find(
    e =>
      e.raw.requiredRole.trim().toLowerCase() === resolved.requiredRole.trim().toLowerCase() &&
      (keyShapeOf(canonicalRoleOperationKey(e.raw.operationKey)) === targetShape ||
        (dec.transport === 'trpc' && e.raw.operationKey.includes(dec.opId))),
  )?.raw
  if (!matched) return null
  if (matched.kind === 'schema_role_annotation') {
    const { opId: _opId, ...rest } = matched
    return { ...rest, operationKey: dec.operationKey, operationRef: dec.operationKey }
  }
  if (matched.kind === 'whitebox_guard') {
    const { opId: _opId, ...rest } = matched
    return {
      ...rest,
      operationKey: dec.operationKey,
      ...(matched.routeTemplate !== undefined ? { routeTemplate: dec.key.pathTemplate } : {}),
    }
  }
  const { opId: _opId, ...rest } = matched
  return { ...rest, operationKey: dec.operationKey }
}

/** Ordered entity-kind hints for `RunEntityFactory.recipeFor(...)` lookup from a captured frame. */
export function resolveEntityKindHints(frame: CapturedWireFrame): string[] {
  const hash = frame.operationKey.indexOf('#')
  const opId = hash >= 0 ? frame.operationKey.slice(hash + 1) : undefined
  const primary = inferEntityKindFromPath(frame.pathTemplate, opId)
  const segs = (frame.pathTemplate.split('?')[0] ?? '')
    .split('/')
    .filter(s => s && !s.startsWith(':') && !s.startsWith('{') && !s.startsWith('['))
    .reverse()
  const out: string[] = []
  const push = (raw: string): void => {
    const k = inferEntityKindFromPath(`/${raw}`)
    if (k && k !== 'resource' && !out.includes(k)) out.push(k)
  }
  if (primary && primary !== 'resource') out.push(primary)
  for (const s of segs) {
    for (const part of s.split('.')) push(part)
  }
  if (out.length === 0) out.push('resource')
  return out
}

/** tRPC batch transport flag (`?batch=1`): framing control, never an entity slot (even when an ID is `1`). */
const isTrpcBatchFlag = (format: string, l: { location: string; name: string }): boolean =>
  format.startsWith('trpc') && l.location === 'query' && l.name === 'batch'

/**
 * Rebind a captured read frame's target entity ID slot(s) (REST path segment, query param, GraphQL arg,
 * tRPC input, Next-Action Flight arg) to a freshly minted `newEntityId`. Returns `undefined` when the
 * captured frame carries no concrete entity ID in its request (e.g. a collection / header-swap read).
 * tRPC single / batched SuperJSON frames (query `input=` or body) keep their `batch` flag and, for
 * type-preserving rebinds, their original SuperJSON `meta` (`bigint` / `Date` annotations).
 */
export function rebindFrameEntityId(
  frame: CapturedWireFrame,
  headers: Readonly<Record<string, string>>,
  newEntityId: string,
): { readonly pathAndQuery: string; readonly body?: string } | undefined {
  if (frame.entityIds.length === 0) return undefined
  const tree = slotCodec.decode({
    method: frame.method,
    path: frame.pathAndQuery,
    headers,
    ...(frame.rawRequestBody !== null ? { body: frame.rawRequestBody } : {}),
  })
  const entitySet = new Set(frame.entityIds)
  const candidateLeaves = tree.leaves.filter(
    l =>
      l.mutable &&
      l.location !== 'header' &&
      l.meta?.protocolControl !== true &&
      l.meta?.flightSentinel !== true &&
      !isTrpcBatchFlag(tree.format, l) &&
      (typeof l.value === 'string' || typeof l.value === 'number') &&
      entitySet.has(String(l.value)),
  )
  const target = candidateLeaves.filter(l => l.location === 'path').at(-1) ?? candidateLeaves[0]
  if (!target) return undefined
  const oldVal = String(target.value)
  let nextTree = tree
  for (const l of candidateLeaves) {
    if (String(l.value) !== oldVal) continue
    const replacement =
      typeof l.value === 'number' && /^\d+$/.test(newEntityId) ? Number(newEntityId) : newEntityId
    nextTree = slotCodec.patchSlot(nextTree, l.path, replacement)
  }
  const encoded = slotCodec.encode(nextTree)
  const superjson = tree.format === 'trpc-superjson' || tree.format === 'trpc-batch'
  const body =
    superjson && encoded.body !== undefined && frame.rawRequestBody !== null
      ? restoreSuperJsonMeta(frame.rawRequestBody, encoded.body)
      : encoded.body
  return {
    pathAndQuery: superjson
      ? restoreQuerySuperJsonMeta(frame.pathAndQuery, encoded.path)
      : encoded.path,
    ...(body !== undefined ? { body } : {}),
  }
}

/** Mode-2 baseline fallback: find a captured 2xx collection/list anchor when no create recipe exists. */
export function findCapturedListAnchor(
  vault: CapturedWireVaultPort,
  frame: CapturedWireFrame,
  anomaly: AutorizeAnomaly,
): CapturedWireFrame | null {
  const family = routeFamilyOf(frame.pathTemplate)
  const isDetailTemplate = /\/(?::\w+|\{[^}/]+\}|<[^>/]+>|\[[^\]/]+\])(?=\/|$)/.test(
    frame.pathTemplate,
  )
  const candidates = vault
    .listReplayable({ origin: frame.origin })
    .filter(
      f =>
        !f.isMutation &&
        is2xxStatus(f.status) &&
        extractBaselineObjectIds(
          decodeWireResponsePayload(f.rawResponseBody, f.responseHeaders, f.origin),
        ).length > 0,
    )
  if (anomaly.tenantHeaderSwap && !frame.isMutation && !isDetailTemplate) {
    const ids = extractBaselineObjectIds(
      decodeWireResponsePayload(frame.rawResponseBody, frame.responseHeaders, frame.origin),
    )
    if (ids.length > 0) return frame
  }
  return (
    candidates.find(
      f =>
        f.captureId !== frame.captureId &&
        family !== '/' &&
        routeFamilyOf(f.pathTemplate) === family &&
        f.entityIds.some(id => frame.entityIds.includes(id)),
    ) ??
    candidates.find(
      f => f.captureId !== frame.captureId && f.entityIds.some(id => frame.entityIds.includes(id)),
    ) ??
    candidates.find(
      f =>
        f.captureId !== frame.captureId &&
        family !== '/' &&
        routeFamilyOf(f.pathTemplate) === family,
    ) ??
    candidates.find(f => f.captureId !== frame.captureId) ??
    candidates[0] ??
    null
  )
}

export function findCapturedReadback(
  vault: CapturedWireVaultPort,
  frame: CapturedWireFrame,
): CapturedWireFrame | null {
  for (const link of vault.causalReadbacks(frame.captureId)) {
    const rb = vault.getById(link.readbackId)
    if (rb && !rb.isMutation && is2xxStatus(rb.status)) return rb
  }
  const family = routeFamilyOf(frame.pathTemplate)
  const reads = vault
    .listReplayable({ origin: frame.origin })
    .filter(f => !f.isMutation && is2xxStatus(f.status))
  return (
    reads.find(f => f.entityIds.some(id => frame.entityIds.includes(id))) ??
    reads.find(f => family !== '/' && routeFamilyOf(f.pathTemplate) === family) ??
    null
  )
}

export function compileMutatedFrame(
  frame: CapturedWireFrame,
  headers: Readonly<Record<string, string>>,
  slotPath: string | undefined,
  value: string,
): { readonly pathAndQuery: string; readonly body?: string; readonly field: string } | null {
  if (!frame.rawRequestBody) return null
  const tpl = decodeTemplate({
    origin: frame.origin,
    method: frame.method,
    path: frame.pathAndQuery,
    pathTemplate: frame.pathTemplate,
    headers,
    body: frame.rawRequestBody,
    transport: frame.transport,
  })
  const targetPath =
    slotPath ??
    tpl.tree.leaves.find(
      l =>
        l.mutable &&
        l.kind === 'scalar' &&
        l.location === 'body' &&
        typeof l.value === 'string' &&
        !l.meta?.protocolControl &&
        !l.meta?.flightControlPart &&
        !l.meta?.flightSentinel &&
        !frame.entityIds.includes(l.value.trim()),
    )?.path
  if (!targetPath) return null
  const field =
    tpl.tree.leaves.find(l => l.path === targetPath)?.name ??
    targetPath.split('.').filter(Boolean).pop() ??
    ''
  const res = compileVariant(tpl, { slotPath: targetPath, value })
  return res.ok && field.trim()
    ? {
        pathAndQuery: res.request.path,
        ...(res.request.body !== undefined ? { body: res.request.body } : {}),
        field,
      }
    : null
}

const READ_FALLBACK_ERROR_KEYS: ReadonlySet<string> = new Set(['error', 'errors'])
const MAX_READ_FALLBACK_DEPTH = 8 // kovo-cap: physical:READ_FALLBACK_WALK_GUARD

/** True when a decoded payload carries >=1 non-empty string / finite number leaf outside error envelopes. */
function hasSubstantiveLeaf(value: unknown, depth: number): boolean {
  if (depth > MAX_READ_FALLBACK_DEPTH || value === null || value === undefined) return false
  if (typeof value === 'string') return value.trim().length > 0 && !value.startsWith('$')
  if (typeof value === 'number') return Number.isFinite(value)
  if (Array.isArray(value)) return value.some(v => hasSubstantiveLeaf(v, depth + 1))
  if (typeof value !== 'object') return false
  return Object.entries(value as Record<string, unknown>).some(
    ([k, v]) => !READ_FALLBACK_ERROR_KEYS.has(k.toLowerCase()) && hasSubstantiveLeaf(v, depth + 1),
  )
}

/**
 * Read-like POST RPC (Next-Action / GraphQL / tRPC / JSON POST) whose attacker variant returned a substantive
 * 2xx structured payload: eligible to re-route a `no_mutable_leaf` write anomaly to the cross-tenant READ
 * confirmer (which still needs a Mode-1 victim mint or Mode-2 baseline anchor + the untouched kernel).
 */
export function isReadLikeRpcWithoutWriteLeaf(
  anomaly: AutorizeAnomaly,
  frame: CapturedWireFrame,
  headers: Readonly<Record<string, string>>,
): boolean {
  if (frame.method.toUpperCase() !== 'POST') return false
  const v = anomaly.variantObservation
  if (!is2xxStatus(v.status)) return false
  if (compileMutatedFrame(frame, headers, anomaly.patchedSlotPath, 'kovo_leaf_probe')) return false
  return hasSubstantiveLeaf(
    decodeWireResponsePayload(v.responseBody, v.responseHeaders, frame.origin),
    0,
  )
}

/** Structured (secret-free) `onEvent` tuple for the write -> read fallback so the re-route is never silent. */
export function readFallbackEvent(
  anomaly: AutorizeAnomaly,
): [kind: string, message: string, detail: Record<string, unknown>] {
  const { captureId, operationKey, transport } = anomaly
  return [
    'autorize.confirm.read_fallback',
    `Read-like POST RPC ${operationKey} has no mutable write leaf; routing to cross-tenant read confirmation`,
    { captureId, operationKey, transport, reasonCode: 'autorize_write:no_mutable_leaf' },
  ]
}

/** REST parent collection of a bound object path (query dropped, last segment removed); `null` off REST / at root. */
export const restParentPath = (frame: CapturedWireFrame, pathAndQuery: string): string | null => {
  const path = pathAndQuery.split(/[?#]/, 1)[0] ?? ''
  const cut = path.replace(/\/+$/, '').lastIndexOf('/')
  return frame.transport === 'rest' && cut > 0 ? path.slice(0, cut) : null
}

export function compileSanitizedAnonBody(
  frame: CapturedWireFrame,
  headers: Readonly<Record<string, string>>,
  body: string | undefined,
  canaries: readonly string[],
): { readonly pathAndQuery: string; readonly body?: string } {
  if (!body) return { pathAndQuery: frame.pathAndQuery }
  const tpl = decodeTemplate({
    origin: frame.origin,
    method: frame.method,
    path: frame.pathAndQuery,
    pathTemplate: frame.pathTemplate,
    headers,
    body,
    transport: frame.transport,
  })
  const ctrl = compileControlEnvelope(tpl, {
    stripCanaries: canaries,
    canaryPlaceholder: 'kovo_anon_ctrl',
  })
  return ctrl.ok
    ? {
        pathAndQuery: ctrl.request.path,
        ...(ctrl.request.body !== undefined ? { body: ctrl.request.body } : {}),
      }
    : { pathAndQuery: frame.pathAndQuery, body }
}

export class AutorizeConfirmRecorder implements SweepRecorderLike {
  readonly transcript: SweepRecordedExchange[] = []
  readonly canaryRegistry: RunCanaryRegistry
  private seq = 0
  private readonly transport: AutorizeReplayTransport
  private readonly actors: ReadonlyMap<string, SweepActorProfile>

  constructor(
    canaryRunId: string,
    transport: AutorizeReplayTransport,
    actors: ReadonlyMap<string, SweepActorProfile>,
  ) {
    this.canaryRegistry = getRunCanaryRegistry(canaryRunId)
    this.transport = transport
    this.actors = actors
  }

  async send(req: AutorizeSendRequest) {
    const actor = req.principalId ? this.actors.get(req.principalId) : undefined
    const isAnon = !actor || actor.anonymous
    const res = await this.transport({
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.path,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(!isAnon ? { persona: actor.id } : {}),
      csrfBind: req.method.toUpperCase() !== 'GET' && req.method.toUpperCase() !== 'HEAD',
    })
    if (!res) return null
    const seq = ++this.seq
    const respJson = decodeWireResponsePayload(res.responseBody, res.responseHeaders, req.origin)
    let reqBody: unknown = req.body
    if (
      typeof req.body === 'string' &&
      (req.body.trim().startsWith('{') || req.body.trim().startsWith('['))
    ) {
      try {
        reqBody = JSON.parse(req.body)
      } catch {
        reqBody = req.body
      }
    }
    const ex: SweepRecordedExchange = {
      exchangeId: res.hostExchangeId,
      seq,
      origin: req.origin,
      method: req.method.toUpperCase(),
      path: req.path,
      requestHeaders: req.headers,
      ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
      status: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      ...(respJson !== undefined ? { responseJson: respJson } : {}),
      actorPersona: isAnon ? 'anon' : actor.id,
      actorTenant: isAnon ? 'public' : actor.tenant,
      actorRole: isAnon ? 'anon' : actor.role,
    }
    this.transcript.push(ex)
    return {
      res: {
        status: res.status,
        exchangeId: res.hostExchangeId,
        headers: res.responseHeaders,
        bodyText: res.responseBody,
      },
      ex,
    }
  }
}

export const sendCapturedFrame = (
  rec: AutorizeConfirmRecorder,
  frame: CapturedWireFrame,
  principalId: string,
  headers: Readonly<Record<string, string>>,
  override?: { readonly pathAndQuery?: string; readonly body?: string },
) => {
  const body = override?.body !== undefined ? override.body : (frame.rawRequestBody ?? undefined)
  return rec.send({
    origin: frame.origin,
    method: frame.method,
    path: override?.pathAndQuery ?? frame.pathAndQuery,
    headers,
    ...(body !== undefined ? { body } : {}),
    principalId,
  })
}
