/**
 * C24 Pass 1: Helpers for untouched-kernel Autorize confirmation (`autorize-confirm.ts`).
 *
 * Isolates dossier creation, premise matching, captured anchor/readback lookup, `RequestCompiler`
 * canary variant compilation, and the `SweepRecorderLike` adapter so every module stays < 460L.
 */
import { createHash } from 'node:crypto'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { IntraTenantRolePremise } from '../kernel/index.ts'
import type { DecodedRequest } from '../protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  compileVariant,
  decodeTemplate,
} from '../protocol/request-compiler.ts'
import { extractBaselineObjectIds } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import type { AutorizeAnomaly, AutorizeAnomalyKind } from './autorize-diff.ts'
import type { AutorizeReplayTransport } from './autorize-replay.ts'
import {
  captureRequestHeaders,
  decodeWireResponsePayload,
  routeFamilyOf,
} from './captured-wire-vault.ts'
import { getRunCanaryRegistry, type RunCanaryRegistry } from './entity-factory.ts'
import { premiseIdentity } from './matrix-sweep-confirm-ledger.ts'
import { rankOfRole } from './matrix-sweep.ts'
import type {
  SweepActorProfile,
  SweepRecordedExchange,
  SweepRecorderLike,
} from './matrix-sweep-confirm-helpers.ts'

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

export const is2xxStatus = (status: number): boolean => status >= 200 && status < 300
export const normTenantId = (v: string | null | undefined): string =>
  (v ?? '').trim().toLowerCase().replace(/_/g, '-')
export const safeWireHeaders = (h: Readonly<Record<string, string>>): Record<string, string> => ({
  ...captureRequestHeaders(h).headers,
})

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

export function matchHostRolePremise(
  premises: readonly IntraTenantRolePremise[],
  dec: DecodedRequest,
  actorRank: number,
  isMutation: boolean,
): IntraTenantRolePremise | null {
  const id = dec.transport === 'trpc' || dec.transport === 'graphql' ? dec.opId : dec.operationKey
  for (const p of premises) {
    if (p.hostVerified !== true || rankOfRole(p.requiredRole) <= actorRank) continue
    if (!isMutation && p.kind === 'whitebox_guard' && p.effectKind !== undefined) continue
    if (premiseIdentity(p.operationKey) !== id) continue
    if (p.kind === 'schema_role_annotation') {
      const { opId: _opId, ...rest } = p
      return { ...rest, operationKey: dec.operationKey, operationRef: dec.operationKey }
    }
    if (p.kind === 'whitebox_guard') {
      const { opId: _opId, ...rest } = p
      return {
        ...rest,
        operationKey: dec.operationKey,
        ...(p.routeTemplate !== undefined ? { routeTemplate: dec.key.pathTemplate } : {}),
      }
    }
    const { opId: _opId, ...rest } = p
    return { ...rest, operationKey: dec.operationKey }
  }
  return null
}

export function findCapturedListAnchor(
  vault: CapturedWireVaultPort,
  frame: CapturedWireFrame,
  anomaly: AutorizeAnomaly,
): CapturedWireFrame | null {
  if (anomaly.tenantHeaderSwap && !frame.isMutation) {
    const ids = extractBaselineObjectIds(
      decodeWireResponsePayload(frame.rawResponseBody, frame.responseHeaders, frame.origin),
    )
    if (ids.length > 0) return frame
  }
  const family = routeFamilyOf(frame.pathTemplate)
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
  return (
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
  // Mutated leaf key name: the kernel's `readbackField` for marker readback (`findFieldValue`).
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

  async send(req: Parameters<SweepRecorderLike['send']>[0]) {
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
