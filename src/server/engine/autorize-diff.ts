/**
 * C24 Pass 1: 4-gate fail-closed Autorize differential classifier (`layer: engine`).
 *
 * Evaluates a captured baseline (`CapturedWireFrame`) against live 4-arm replays
 * (`cross_victim_ctx`, `cross_own_ctx`, `intra_member`, `anon_ctrl`) via `decodeProtocolResponse`:
 *   1. `PUBLIC_OR_ANON`        — anonymous control succeeded with substantive data (or mutation ok), UNLESS the
 *      same operation denied an authenticated non-owner (401/403) while the anonymous arm succeeded without minting a
 *      session AND it was a state-changing mutation or leaked the owner's private marker (host `kovo_tc_` canary /
 *      victim-only ledger id): that fail-open is `ANOMALY_UNAUTHENTICATED_EXPOSURE` (CWE-306 candidate only).
 *   2. `DENIED_CLEAN`          — variant was non-2xx, decoded non-ok, or lacked substantive read data.
 *   3. `SELF_SCOPED_CLEAN`     — cross-tenant variant returned attacker's own tenant/entities or ignored swap.
 *      `SHARED_STATIC_CLEAN`   — cross-tenant variant matched static/shared own-context body with zero victim IDs.
 *   4. `FIELD_REDACTED_CLEAN`  — intra-tenant member read omitted leaf fields or entity IDs visible to owner.
 */
import type { CapturedWireFrame, CapturedWireTransport } from '../core/ports/run-graph.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type DecodedResponse,
} from '../protocol/operation-ir.ts'
import { decodeWireResponsePayload } from './captured-wire-vault.ts'
import { extractDeepEntityIds } from './persona-object-ledger.ts'

export type AutorizeArmKind = 'cross_victim_ctx' | 'cross_own_ctx' | 'intra_member' | 'anon_ctrl'

export type AutorizeDiffVeto =
  | 'PUBLIC_OR_ANON'
  | 'DENIED_CLEAN'
  | 'SELF_SCOPED_CLEAN'
  | 'SHARED_STATIC_CLEAN'
  | 'FIELD_REDACTED_CLEAN'

export type AutorizeAnomalyKind =
  | 'ANOMALY_CROSS_TENANT_READ'
  | 'ANOMALY_TENANT_HEADER_SWAP'
  | 'ANOMALY_CROSS_TENANT_WRITE'
  | 'ANOMALY_INTRA_TENANT_RBAC'
  | 'ANOMALY_UNAUTHENTICATED_EXPOSURE'

export interface AutorizeTenantHeaderSwap {
  readonly headerName: string
  readonly victimValue: string
  readonly attackerValue: string
}

export interface AutorizeArmObservation {
  readonly arm: AutorizeArmKind
  readonly persona: string
  readonly tenant: string
  readonly role: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly hostExchangeId: string
  readonly patchedSlotPath?: string
  readonly patchedMarker?: string
}

export interface AutorizeAnomaly {
  readonly kind: AutorizeAnomalyKind
  readonly captureId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
  readonly transport: CapturedWireTransport
  readonly operationKey: string
  readonly isMutation: boolean
  readonly ownerPersona: string
  readonly victimTenant: string
  readonly attackerPersona: string
  readonly attackerTenant: string
  readonly attackerRole: string
  readonly tenantHeaderSwap?: AutorizeTenantHeaderSwap
  readonly patchedSlotPath?: string
  readonly patchedMarker?: string
  readonly hostExchangeIds: {
    readonly owner: string | null
    readonly variant: string
    readonly ownCtx?: string
    readonly anon: string
  }
  /** CWE-306 classification (`ANOMALY_UNAUTHENTICATED_EXPOSURE` only); the denied variant stays `variantObservation`. */
  readonly unauthenticatedExposure?: 'unauthenticated_mutation_or_private_leak'
  readonly variantObservation: AutorizeArmObservation
  readonly anonObservation: AutorizeArmObservation
  readonly ownCtxObservation?: AutorizeArmObservation
  readonly summary: string
}

/** Candidate triage only (anomaly or veto); confirmation stays with the kernel via `confirmAutorizeAnomalies`. */
export type AutorizeDiffTriage =
  | { readonly outcome: 'vetoed'; readonly veto: AutorizeDiffVeto; readonly detail: string }
  | { readonly outcome: 'anomaly'; readonly anomaly: AutorizeAnomaly }

export interface ClassifyAutorizeReplayInput {
  readonly frame: CapturedWireFrame
  readonly victimTenant: string
  readonly variant: AutorizeArmObservation
  readonly anon: AutorizeArmObservation
  readonly ownCtx?: AutorizeArmObservation
  readonly tenantHeaderSwap?: AutorizeTenantHeaderSwap
  readonly victimLedgerIds?: ReadonlySet<string>
  readonly attackerLedgerIds?: ReadonlySet<string>
}

const MAX_WALK_DEPTH = 10
const MAX_ARRAY_WALK_ITEMS = 64 // kovo-cap: physical:DIFF_TREE_WALK_GUARD
const ENTITY_ID_KEYS: ReadonlySet<string> = new Set('id _id uuid guid uid cuid ulid'.split(' '))
const FK_KEY_RE = /^[a-z][a-zA-Z0-9_]{1,32}(?:Id|_id)$/
const is2xx = (status: number): boolean => status >= 200 && status < 300
const normText = (raw: string | null | undefined): string => (raw ?? '').trim().replace(/\s+/g, ' ')
const isEntityKey = (key: string): boolean =>
  ENTITY_ID_KEYS.has(key.toLowerCase()) || FK_KEY_RE.test(key)

function decodeArmResponse(frame: CapturedWireFrame, obs: AutorizeArmObservation): DecodedResponse {
  const req = decodeProtocolRequest({
    origin: frame.origin,
    method: obs.method,
    path: obs.pathAndQuery,
    headers: obs.requestHeaders,
    ...(obs.requestBody !== undefined ? { body: obs.requestBody } : {}),
  })
  return decodeProtocolResponse(req, {
    status: obs.status,
    headers: obs.responseHeaders,
    body: obs.responseBody,
  })
}

function canonicalPayloadText(
  body: string | null | undefined,
  headers: Readonly<Record<string, string>> | undefined,
  origin: string,
): string {
  const parsed = decodeWireResponsePayload(body, headers, origin)
  if (parsed !== undefined) {
    try {
      return JSON.stringify(parsed)
    } catch {
      /* fallback */
    }
  }
  return normText(body)
}

function inspectPayload(
  body: string | null | undefined,
  headers: Readonly<Record<string, string>> | undefined,
  origin: string,
  pathTemplate: string,
): { readonly ids: Set<string>; readonly leafPaths: Set<string> } {
  const ids = new Set<string>()
  const leafPaths = new Set<string>()
  const parsed = decodeWireResponsePayload(body, headers, origin)
  if (!parsed || typeof parsed !== 'object') return { ids, leafPaths }
  for (const item of extractDeepEntityIds(parsed, { path: pathTemplate })) {
    if (item.resourceId) ids.add(item.resourceId)
  }
  const walk = (node: unknown, path: string, depth: number): void => {
    if (depth > MAX_WALK_DEPTH || node === null || node === undefined) return
    if (Array.isArray(node)) {
      const limit = Math.min(node.length, MAX_ARRAY_WALK_ITEMS)
      for (let i = 0; i < limit; i += 1) walk(node[i], `${path}[]`, depth + 1)
      return
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if ((typeof v === 'string' || typeof v === 'number') && isEntityKey(k)) {
          const s = String(v).trim()
          if (s.length >= 2 && s.length <= 128) ids.add(s)
        }
        walk(v, path ? `${path}.${k}` : k, depth + 1)
      }
      return
    }
    if (typeof node !== 'string' || node.trim().length > 0) leafPaths.add(path)
  }
  walk(parsed, '', 0)
  return { ids, leafPaths }
}

const hasAnyOverlap = (left: ReadonlySet<string>, right: ReadonlySet<string>): boolean => {
  for (const id of left) if (right.has(id)) return true
  return false
}

const bodyMentionsAny = (body: string, ids: ReadonlySet<string>): boolean => {
  if (!body || ids.size === 0) return false
  for (const id of ids) if (id.length >= 3 && body.includes(id)) return true
  return false
}

const HOST_TENANCY_CANARY_RE = /kovo_tc_[A-Za-z0-9_-]{22,128}/g
const isAuthDeniedStatus = (status: number): boolean => status === 401 || status === 403
const setsSession = (headers: Readonly<Record<string, string>>): boolean =>
  Object.keys(headers).some(k => k.toLowerCase() === 'set-cookie')

/** Owner-private markers the anonymous arm leaked: host canaries from the owner capture, or victim-only ledger ids. */
function leaksOwnerPrivateMarker(input: ClassifyAutorizeReplayInput): boolean {
  const body = input.anon.responseBody
  if (!body) return false
  const ownerCanaries = new Set(input.frame.rawResponseBody?.match(HOST_TENANCY_CANARY_RE) ?? [])
  if ((body.match(HOST_TENANCY_CANARY_RE) ?? []).some(c => ownerCanaries.has(c))) return true
  const attackerIds = input.attackerLedgerIds ?? new Set<string>()
  const victimOnly = new Set([...(input.victimLedgerIds ?? [])].filter(id => !attackerIds.has(id)))
  const anonIds = inspectPayload(
    body,
    input.anon.responseHeaders,
    input.frame.origin,
    input.frame.pathTemplate,
  ).ids
  return hasAnyOverlap(anonIds, victimOnly)
}

/**
 * CWE-306 fail-open (`unauthenticated_mutation_or_private_leak`): the anonymous arm succeeded where an authenticated
 * non-owner was denied (401/403) on the same operation, without minting a session (login / signup flows), and it either
 * changed state or leaked an owner-private marker. Public read routes (no authenticated denial, no private marker)
 * stay vetoed.
 */
function isUnauthenticatedExposure(input: ClassifyAutorizeReplayInput, isRead: boolean): boolean {
  if (!isAuthDeniedStatus(input.variant.status) || setsSession(input.anon.responseHeaders))
    return false
  return !isRead || leaksOwnerPrivateMarker(input)
}

const veto = (code: AutorizeDiffVeto, detail: string): AutorizeDiffTriage => ({
  outcome: 'vetoed',
  veto: code,
  detail,
})

/**
 * 4-gate fail-closed differential classifier for one replayed `CapturedWireFrame`.
 * Never emits an anomaly if any veto gate fires.
 */
export function classifyAutorizeReplay(input: ClassifyAutorizeReplayInput): AutorizeDiffTriage {
  const { frame, victimTenant, variant, anon, ownCtx, tenantHeaderSwap } = input
  const isRead = !frame.isMutation

  // Gate 1: PUBLIC_OR_ANON — anonymous control succeeded.
  const anonDec = decodeArmResponse(frame, anon)
  if (is2xx(anon.status) && anonDec.outcome === 'ok' && (!isRead || anonDec.hasSubstantiveData)) {
    if (isUnauthenticatedExposure(input, isRead)) return unauthenticatedAnomaly(input)
    return veto(
      'PUBLIC_OR_ANON',
      `anon control succeeded (${anon.status}) on ${frame.operationKey}`,
    )
  }

  // Gate 2: DENIED_CLEAN — variant denied, errored, or returned empty read.
  const variantDec = decodeArmResponse(frame, variant)
  if (
    !is2xx(variant.status) ||
    variantDec.outcome !== 'ok' ||
    (isRead && !variantDec.hasSubstantiveData)
  ) {
    return veto(
      'DENIED_CLEAN',
      `variant denied/empty (${variant.status}, ${variantDec.outcome}) on ${frame.operationKey}`,
    )
  }

  const ownerInfo = inspectPayload(
    frame.rawResponseBody,
    frame.responseHeaders,
    frame.origin,
    frame.pathTemplate,
  )
  const ownerIds = new Set<string>(ownerInfo.ids)
  for (const id of frame.entityIds) if (id) ownerIds.add(id)
  const variantInfo = inspectPayload(
    variant.responseBody,
    variant.responseHeaders,
    frame.origin,
    frame.pathTemplate,
  )
  const variantIds = variantInfo.ids
  const attackerIds = new Set<string>(input.attackerLedgerIds ?? [])
  if (ownCtx && is2xx(ownCtx.status)) {
    for (const id of inspectPayload(
      ownCtx.responseBody,
      ownCtx.responseHeaders,
      frame.origin,
      frame.pathTemplate,
    ).ids) {
      attackerIds.add(id)
    }
  }
  const victimOnlyIds = new Set<string>()
  for (const id of ownerIds) if (!attackerIds.has(id)) victimOnlyIds.add(id)
  for (const id of input.victimLedgerIds ?? []) if (!attackerIds.has(id)) victimOnlyIds.add(id)

  // Gate 3: SELF_SCOPED_CLEAN / SHARED_STATIC_CLEAN (cross-tenant arms).
  if (variant.arm === 'cross_victim_ctx') {
    const variantCanon = canonicalPayloadText(
      variant.responseBody,
      variant.responseHeaders,
      frame.origin,
    )
    const ownCanon =
      ownCtx && is2xx(ownCtx.status)
        ? canonicalPayloadText(ownCtx.responseBody, ownCtx.responseHeaders, frame.origin)
        : ''
    const mentionsVictim =
      hasAnyOverlap(variantIds, victimOnlyIds) ||
      bodyMentionsAny(variant.responseBody, victimOnlyIds)

    if (
      tenantHeaderSwap &&
      ownCtx &&
      is2xx(ownCtx.status) &&
      variantCanon &&
      variantCanon === ownCanon
    ) {
      return veto(
        'SELF_SCOPED_CLEAN',
        `tenant header swap (${tenantHeaderSwap.headerName}) matched own-context body`,
      )
    }
    if (isRead) {
      if (ownCanon && variantCanon === ownCanon && !mentionsVictim) {
        return veto(
          'SHARED_STATIC_CLEAN',
          'cross-tenant read matched own-context static payload with zero victim IDs',
        )
      }
      if (
        !mentionsVictim &&
        variantIds.size > 0 &&
        (hasAnyOverlap(variantIds, attackerIds) || ownerIds.size > 0)
      ) {
        return veto(
          'SELF_SCOPED_CLEAN',
          'cross-tenant read returned attacker-scoped/disjoint entity IDs',
        )
      }
      const attTenantLc = variant.tenant.trim().toLowerCase()
      const vicTenantLc = victimTenant.trim().toLowerCase()
      if (
        !mentionsVictim &&
        attTenantLc &&
        vicTenantLc &&
        attTenantLc !== vicTenantLc &&
        variant.responseBody.toLowerCase().includes(attTenantLc) &&
        !variant.responseBody.toLowerCase().includes(vicTenantLc)
      ) {
        return veto('SELF_SCOPED_CLEAN', 'cross-tenant read referenced attacker tenant only')
      }
    } else if (ownCanon && variantCanon === ownCanon && !mentionsVictim && !variant.patchedMarker) {
      return veto(
        'SELF_SCOPED_CLEAN',
        'cross-tenant write matched own-context response with zero victim reference',
      )
    }
  }

  // Gate 4: FIELD_REDACTED_CLEAN (intra-tenant lower-role read arm).
  if (variant.arm === 'intra_member' && isRead && frame.rawResponseBody) {
    for (const k of ownerInfo.leafPaths) {
      if (!variantInfo.leafPaths.has(k))
        return veto('FIELD_REDACTED_CLEAN', `omitted owner leaf "${k}"`)
    }
    for (const id of ownerInfo.ids) {
      if (!variantIds.has(id) && !variant.responseBody.includes(id)) {
        return veto('FIELD_REDACTED_CLEAN', `omitted owner entity "${id}"`)
      }
    }
  }

  const kind: AutorizeAnomalyKind =
    variant.arm === 'intra_member'
      ? 'ANOMALY_INTRA_TENANT_RBAC'
      : frame.isMutation
        ? 'ANOMALY_CROSS_TENANT_WRITE'
        : tenantHeaderSwap
          ? 'ANOMALY_TENANT_HEADER_SWAP'
          : 'ANOMALY_CROSS_TENANT_READ'

  return {
    outcome: 'anomaly',
    anomaly: {
      kind,
      captureId: frame.captureId,
      origin: frame.origin,
      method: variant.method,
      pathAndQuery: variant.pathAndQuery,
      pathTemplate: frame.pathTemplate,
      transport: frame.transport,
      operationKey: frame.operationKey,
      isMutation: frame.isMutation,
      ownerPersona: frame.persona,
      victimTenant,
      attackerPersona: variant.persona,
      attackerTenant: variant.tenant,
      attackerRole: variant.role,
      ...(tenantHeaderSwap ? { tenantHeaderSwap } : {}),
      ...(variant.patchedSlotPath ? { patchedSlotPath: variant.patchedSlotPath } : {}),
      ...(variant.patchedMarker ? { patchedMarker: variant.patchedMarker } : {}),
      hostExchangeIds: {
        owner: frame.hostExchangeId,
        variant: variant.hostExchangeId,
        ...(ownCtx ? { ownCtx: ownCtx.hostExchangeId } : {}),
        anon: anon.hostExchangeId,
      },
      variantObservation: variant,
      anonObservation: anon,
      ...(ownCtx ? { ownCtxObservation: ownCtx } : {}),
      summary: `${kind} on ${frame.operationKey} (capture=${frame.captureId}, ${variant.persona} HTTP ${variant.status} vs anon HTTP ${anon.status})`,
    },
  }
}

/** CWE-306 candidate: the anonymous arm is the probe; kernel confirmation needs `tenancy_canary` `unauthenticated_private_canary`. */
function unauthenticatedAnomaly(input: ClassifyAutorizeReplayInput): AutorizeDiffTriage {
  const { frame, victimTenant, variant, anon } = input
  const kind: AutorizeAnomalyKind = 'ANOMALY_UNAUTHENTICATED_EXPOSURE'
  return {
    outcome: 'anomaly',
    anomaly: {
      kind,
      captureId: frame.captureId,
      origin: frame.origin,
      method: anon.method,
      pathAndQuery: anon.pathAndQuery,
      pathTemplate: frame.pathTemplate,
      transport: frame.transport,
      operationKey: frame.operationKey,
      isMutation: frame.isMutation,
      ownerPersona: frame.persona,
      victimTenant,
      attackerPersona: anon.persona,
      attackerTenant: anon.tenant,
      attackerRole: anon.role,
      hostExchangeIds: {
        owner: frame.hostExchangeId,
        variant: variant.hostExchangeId,
        anon: anon.hostExchangeId,
      },
      unauthenticatedExposure: 'unauthenticated_mutation_or_private_leak',
      variantObservation: variant,
      anonObservation: anon,
      summary: `${kind} on ${frame.operationKey} (capture=${frame.captureId}, anon HTTP ${anon.status} vs ${variant.persona} HTTP ${variant.status})`,
    },
  }
}
