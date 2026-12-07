/**
 * C25 `ctx.setupVictim` for `ExploreRpcServer`: one REPL call seeds a benign victim entity (or harvests a victim-only
 * list baseline id) through the run `RunEntityFactory`. Setup sends ride the REPL broker as `arm: 'setup'` (recorded in
 * the script's exchange log, citable by `scriptRunId`), canaries are minted into the run's authoritative mint ledger.
 * A mutating `captureId` forks THAT captured create frame (`forkCapturedRequest`: body, protocol / tenant headers and
 * Flight framing intact; credentials / CSRF re-bound by the broker) into a factory wire recipe: the factory ranks the
 * free-text canary leaves (`rankCanaryLeaves`), sends as the victim, extracts the minted id and binds it in the run's
 * `RunCanaryRegistry`.
 * Pure structural logic: zero app-specific vocabulary; the factory owns recipe learning, slot reflection and FK rebinding.
 */
import { asRecord } from '../../verify-claims.ts'
import {
  buildCapturedReplay,
  type ExploreCapturedFrame,
  type ExploreCapturedWireStore,
} from './explore-rpc-captured.ts'

const nonEmpty = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

/** Setup-arm request / response exchanged with the factory (structural `WorldSetupRequest` / `WorldSetupResponse`). */
export interface ExploreSetupRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId: string
}
export interface ExploreSetupResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}
type SetupFailure = { readonly ok: false; readonly reasonCode: string; readonly status?: number }

/** Forked captured create (structural factory `WireRecipe`): verbatim wire body + replayed protocol headers. */
export interface ExploreCapturedCreateRecipe {
  readonly entityKind: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly source: 'observed_create'
  readonly recipeKey: string
  readonly wireBody?: string
  readonly contentType?: string
  readonly wireHeaders?: Readonly<Record<string, string>>
}

/** Structural port of the run `RunEntityFactory` behind `ctx.setupVictim` (the explore layer names no engine type). */
export interface ExploreEntityFactoryPort {
  mintAndBind(
    persona: string,
    kind: string | ExploreCapturedCreateRecipe,
    purpose: 'victim_seed',
    planId: string,
    opts: {
      readonly transport: (req: ExploreSetupRequest) => Promise<ExploreSetupResponse>
      readonly mintCanary: (persona: string, purpose: string) => string
      readonly mintSpec?: {
        readonly entityKind: string
        readonly origin: string
        readonly method: string
        readonly path: string
        readonly body: string
        readonly contentType?: string
        readonly readbackPath?: string
      }
    },
  ): Promise<
    | {
        readonly ok: true
        readonly handle: {
          readonly entityId: string
          readonly entityKind: string
          readonly canary: string
          readonly createExchangeId: string
          readonly readbackExchangeId?: string
        }
      }
    | SetupFailure
  >
  harvestBaselinePair(
    victim: string,
    attacker: string,
    listOp: {
      readonly origin: string
      readonly method: string
      readonly path: string
      readonly body?: unknown
      readonly headers?: Readonly<Record<string, string>>
    },
    planId?: string,
  ): Promise<
    | {
        readonly ok: true
        readonly baseline: {
          readonly victimListExchangeId: string
          readonly attackerListExchangeId: string
          readonly victimBaselineId: string
          readonly entityKind: string
        }
      }
    | SetupFailure
  >
}

export interface ExploreSetupVictimHost {
  readonly factory: ExploreEntityFactoryPort | null | undefined
  /** Approved personas (handle + typed tenant) in grant order. */
  readonly personas: readonly { readonly handle: string; readonly tenantRef: string | null }[]
  /** Owner personas of the home tenant (default victim). */
  readonly ownerPersonas: readonly string[]
  readonly targetOrigins: readonly string[]
  readonly store: ExploreCapturedWireStore
  /** Brokered setup-arm send recorded in the REPL exchange log (credentials injected host-side). */
  send(req: ExploreSetupRequest): Promise<ExploreSetupResponse>
  /** Host `victim_seed` canary minted into the run's authoritative mint ledger. */
  mintCanary(persona: string): string
}

export type ExploreSetupVictimResult =
  | {
      readonly ok: true
      readonly persona: string
      readonly entityKind: string
      readonly entityId: string
      readonly canary: string
      readonly createExchangeId: string
      readonly readbackExchangeId?: string
    }
  | {
      readonly ok: true
      readonly persona: string
      readonly attacker: string
      readonly entityKind: string
      readonly victimBaselineId: string
      readonly victimListExchangeId: string
      readonly attackerListExchangeId: string
    }
  | (SetupFailure & { readonly persona?: string })

let setupPlanSeq = 0
const CANARY_PLACEHOLDER = '{{canary}}'
const normTenant = (t: string | null | undefined): string => (t ?? '').trim().toLowerCase()

/**
 * `ctx.setupVictim({ kind, captureId?, listOp?, createOp?, persona? })`: one call seeds a benign victim entity as the
 * victim persona (default: the home-tenant owner) through the run entity factory (learned Plane-1 / static recipe, or an
 * untrusted `createOp` hint whose body carries the `{{canary}}` placeholder), or harvests a victim-only list baseline id
 * (`listOp`, or a captured GET `captureId`) against an attacker of another tenant. Factory reason codes surface verbatim.
 */
export async function setupVictimViaFactory(
  host: ExploreSetupVictimHost,
  args: Record<string, unknown>,
): Promise<ExploreSetupVictimResult> {
  if (!host.factory) return { ok: false, reasonCode: 'entity_factory_unavailable' }
  const handles = host.personas.map(p => p.handle)
  const persona =
    nonEmpty(args.persona) || host.ownerPersonas.find(h => handles.includes(h)) || handles[0] || ''
  if (!persona || !handles.includes(persona)) return { ok: false, reasonCode: 'unknown_persona' }
  const captureId = nonEmpty(args.captureId)
  const frame = captureId ? host.store.get(captureId) : undefined
  if (captureId && !frame) return { ok: false, reasonCode: 'unknown_capture', persona }
  const origin = (o: unknown): string =>
    (nonEmpty(o) || frame?.origin || host.targetOrigins[0] || '').toLowerCase()
  const kind = nonEmpty(args.kind)
  const planId = `repl_setup:${(setupPlanSeq += 1)}`
  const listOp =
    asRecord(args.listOp) ?? (frame && frame.method.toUpperCase() === 'GET' ? {} : null)
  if (listOp) {
    const victimTenant = normTenant(host.personas.find(p => p.handle === persona)?.tenantRef)
    const attacker =
      nonEmpty(listOp.attacker) ||
      host.personas.find(p => p.handle !== persona && normTenant(p.tenantRef) !== victimTenant)
        ?.handle ||
      ''
    if (!attacker) return { ok: false, reasonCode: 'no_attacker_tenant', persona }
    const out = await host.factory.harvestBaselinePair(
      persona,
      attacker,
      {
        origin: origin(listOp.origin),
        method: nonEmpty(listOp.method).toUpperCase() || frame?.method.toUpperCase() || 'GET',
        path: nonEmpty(listOp.path) || frame?.pathAndQuery || '/',
        ...(listOp.body !== undefined
          ? { body: listOp.body }
          : frame?.concreteBody !== undefined
            ? { body: frame.concreteBody }
            : {}),
        ...(asRecord(listOp.headers) ? { headers: stringRecord(asRecord(listOp.headers)!) } : {}),
      },
      planId,
    )
    return out.ok ? { ok: true, persona, attacker, ...out.baseline } : { ...out, persona }
  }
  const io = {
    transport: (req: ExploreSetupRequest) => host.send({ ...req, principalId: persona }),
    mintCanary: (p: string) => host.mintCanary(p),
  }
  if (frame) {
    const recipe = capturedCreateRecipe(frame, persona, kind, asRecord(args.patch) ?? undefined)
    return handleOf(
      await host.factory.mintAndBind(persona, recipe, 'victim_seed', planId, io),
      persona,
    )
  }
  if (!kind) return { ok: false, reasonCode: 'kind_required', persona }
  const createOp = asRecord(args.createOp)
  const createBody = createOp
    ? typeof createOp.body === 'string'
      ? createOp.body
      : createOp.body !== undefined
        ? JSON.stringify(createOp.body)
        : ''
    : ''
  if (createOp && !createBody.includes(CANARY_PLACEHOLDER))
    return { ok: false, reasonCode: 'create_op_needs_canary_placeholder', persona }
  const out = await host.factory.mintAndBind(persona, kind, 'victim_seed', planId, {
    ...io,
    ...(createOp
      ? {
          mintSpec: {
            entityKind: kind,
            origin: origin(createOp.origin),
            method: nonEmpty(createOp.method).toUpperCase() || 'POST',
            path: nonEmpty(createOp.path) || '/',
            body: createBody,
            ...(nonEmpty(createOp.contentType)
              ? { contentType: nonEmpty(createOp.contentType) }
              : {}),
            ...(nonEmpty(createOp.readbackPath)
              ? { readbackPath: nonEmpty(createOp.readbackPath) }
              : {}),
          },
        }
      : {}),
  })
  return handleOf(out, persona)
}

type MintOutcome = Awaited<ReturnType<ExploreEntityFactoryPort['mintAndBind']>>

function handleOf(out: MintOutcome, persona: string): ExploreSetupVictimResult {
  if (!out.ok) return { ...out, persona }
  const h = out.handle
  return {
    ok: true,
    persona,
    entityKind: h.entityKind,
    entityId: h.entityId,
    canary: h.canary,
    createExchangeId: h.createExchangeId,
    ...(h.readbackExchangeId ? { readbackExchangeId: h.readbackExchangeId } : {}),
  }
}

/**
 * Fork a captured create frame under the victim persona (`forkCapturedRequest` via `buildCapturedReplay`: caller
 * `patch` applied, credential / CSRF headers dropped) into a factory wire recipe. The entity kind is the caller's
 * `kind`, else the frame's operation identity (the factory normalizes it structurally).
 */
function capturedCreateRecipe(
  frame: ExploreCapturedFrame,
  persona: string,
  kind: string,
  patch: Record<string, unknown> | undefined,
): ExploreCapturedCreateRecipe {
  const { request } = buildCapturedReplay(frame, patch ? { patch } : {}, {
    persona,
    tenantHeaders: {},
    credentialHeaders: new Set(),
  })
  const { 'content-type': contentType, ...wireHeaders } = stringRecord(
    asRecord(request.headers) ?? {},
  )
  const path = String(request.path)
  return {
    entityKind:
      kind ||
      (frame.operationKey.includes('#') ? frame.operationKey.split('#').at(-1)! : '') ||
      (path.split('?', 1)[0] ?? path),
    origin: frame.origin.toLowerCase(),
    method: String(request.method),
    path,
    source: 'observed_create',
    recipeKey: `repl_setup ${frame.captureId}`,
    ...(typeof request.body === 'string' ? { wireBody: request.body } : {}),
    ...(contentType ? { contentType } : {}),
    ...(Object.keys(wireHeaders).length > 0 ? { wireHeaders } : {}),
  }
}

function stringRecord(r: Record<string, unknown>): Record<string, string> {
  return Object.fromEntries(Object.entries(r).filter(([, v]) => typeof v === 'string')) as Record<
    string,
    string
  >
}
