/**
 * Shared confirmation helpers + attempt ledger (moved out of deleted `matrix-sweep-intra-read-confirm.ts`
 * and re-exported through `matrix-sweep-confirm-helpers.ts`).
 */
import type { IntraTenantRolePremise } from '../kernel/index.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../protocol/operation-ir.ts'
import {
  evaluateMatrixTenancyCorroboration,
  type MatrixTenancyCorroborationOutcome,
} from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { SweepActorProfile, SweepRecorderLike } from './matrix-sweep-confirm-helpers.ts'
import { rankOfRole, type MatrixSweepAnomaly, type MatrixSweepHttpRequest } from './matrix-sweep.ts'

const BODYLESS_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])

export const isBodylessMethod = (method: string): boolean =>
  BODYLESS_METHODS.has(method.trim().toUpperCase())

/** Drop any request body on GET/HEAD (one transport-level invariant for every confirm path). */
export function withoutBodyOnBodyless(req: MatrixSweepHttpRequest): MatrixSweepHttpRequest {
  if (req.body === undefined || !isBodylessMethod(req.method)) return req
  const { body: _dropped, ...rest } = req
  return rest
}

/** Depth-bounded case-insensitive JSON key lookup (first hit wins). */
export function hasFieldKey(
  node: unknown,
  field: string,
  depth = 0,
): { found: boolean; value?: unknown } {
  if (depth > 6 || !node || typeof node !== 'object') return { found: false }
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = hasFieldKey(item, field, depth + 1)
      if (hit.found) return hit
    }
    return { found: false }
  }
  const target = field.toLowerCase()
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (k.toLowerCase() === target) return { found: true, value: v }
    const hit = hasFieldKey(v, field, depth + 1)
    if (hit.found) return hit
  }
  return { found: false }
}

/** Secret-free confirm ledger: `skip` counts an attempt + rejection with a reason code (never a raw body). */
export interface ConfirmAttemptLedger {
  readonly attempts: () => number
  readonly skip: (reason: string, opKey?: string) => void
}

export const NOOP_CONFIRM_LEDGER: ConfirmAttemptLedger = {
  attempts: () => 0,
  skip: () => undefined,
}

const anomalyRequest = (a: MatrixSweepAnomaly): MatrixSweepHttpRequest =>
  withoutBodyOnBodyless({
    origin: a.origin,
    method: a.method.toUpperCase(),
    path: a.path,
    headers: { ...a.headers },
    ...(a.body !== undefined ? { body: a.body } : {}),
  })

/** `intra_tenant_role_premise` anomaly whose operation is a read (GET/HEAD, tRPC query, GraphQL query). */
export function isIntraReadAnomaly(a: MatrixSweepAnomaly): boolean {
  if (a.slot.kind !== 'intra_tenant_role_premise') return false
  return isBodylessMethod(a.method) || decodeProtocolRequest(anomalyRequest(a)).isReadOperation
}

/** Record every anomaly that no confirm pass attempted (stopped, unrouted pair, missing actor) — never silent. */
export function recordUnattemptedAnomalies(
  anomalies: readonly MatrixSweepAnomaly[],
  touchedKeys: ReadonlySet<string>,
  ledger: ConfirmAttemptLedger,
  stopped: boolean,
): void {
  const done = new Set<string>()
  for (const a of anomalies) {
    const opKey = a.slot.request.operationKey
    if (
      touchedKeys.has(opKey) ||
      touchedKeys.has(`${a.method.toUpperCase()} ${a.path}`) ||
      done.has(opKey)
    ) {
      continue
    }
    done.add(opKey)
    ledger.skip(
      stopped ? `${a.slot.kind}:confirm_stopped` : `${a.slot.kind}:no_kernel_attempt`,
      opKey,
    )
  }
}

/** Premise operation identity (`gql:<op>` / `trpc:<proc>` / the raw operation key), shared with Autorize. */
export function premiseIdentity(operationKey: string): string {
  const raw = operationKey.trim()
  const gql = raw.indexOf('#gql:')
  if (gql >= 0) return raw.slice(gql + 1)
  const trpc = /^(?:(?:GET|POST|ANY)\s+)?(?:\/(?:[^?\s#]*\/)?)?trpc[/:]([^\s?#]+)$/i.exec(raw)
  return trpc ? `trpc:${trpc[1]}` : raw
}

function matchReadPremise(
  premises: readonly IntraTenantRolePremise[],
  dec: DecodedRequest,
  actorRank: number,
): IntraTenantRolePremise | null {
  const id = dec.transport === 'trpc' || dec.transport === 'graphql' ? dec.opId : dec.operationKey
  for (const p of premises) {
    if (p.hostVerified !== true || rankOfRole(p.requiredRole) <= actorRank) continue
    const readable =
      p.kind === 'schema_role_annotation' ||
      (p.kind === 'whitebox_guard' && p.scope === 'target' && p.effectKind === undefined)
    if (!readable || premiseIdentity(p.operationKey) !== id) continue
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
  }
  return null
}

/** Owner control -> lower-role probe -> anon control through `intra_tenant_rbac_bfla` for privileged reads. */
export async function confirmIntraReadAnomalies(input: {
  readonly rec: SweepRecorderLike & { readonly ledger: ConfirmAttemptLedger }
  readonly anomalies: readonly MatrixSweepAnomaly[]
  readonly premises: readonly IntraTenantRolePremise[]
  readonly owner: SweepActorProfile
  readonly intraActor: SweepActorProfile
  readonly anon: SweepActorProfile
  readonly stopped: () => boolean
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<void> {
  const { rec, owner, intraActor, anon } = input
  const seen = new Set<string>()
  for (const a of input.anomalies) {
    if (input.stopped() || !isIntraReadAnomaly(a)) continue
    const req = anomalyRequest(a)
    const opKey = a.slot.request.operationKey
    const dedupe = `${req.origin}|${req.method}|${req.path}|${req.body ?? ''}`
    if (seen.has(dedupe)) continue
    seen.add(dedupe)
    if (owner.tenant !== intraActor.tenant) {
      rec.ledger.skip('intra_read:no_same_tenant_owner', opKey)
      continue
    }
    const dec = decodeProtocolRequest(req)
    const premise = matchReadPremise(input.premises, dec, intraActor.rank)
    if (!premise) {
      rec.ledger.skip('intra_read:no_role_premise', opKey)
      continue
    }
    const priv = await rec.send({ ...req, principalId: owner.id })
    if (!priv || priv.ex.status < 200 || priv.ex.status >= 300) {
      rec.ledger.skip('intra:priv_control_non2xx', opKey)
      continue
    }
    const probe = await rec.send({ ...req, principalId: intraActor.id })
    if (!probe) {
      rec.ledger.skip('intra_read:probe_failed', opKey)
      continue
    }
    const anonSent = await rec.send({ ...req, principalId: anon.id })
    if (!anonSent) {
      rec.ledger.skip('intra_read:anon_control_failed', opKey)
      continue
    }
    const outcome = evaluateMatrixTenancyCorroboration({
      kind: 'intra_tenant_rbac_bfla',
      vulnClass: 'bfla',
      input: {
        probeExchange: probe.ex,
        premise,
        privilegedControlExchange: priv.ex,
        anonExchanges: [anonSent.ex],
        transcript: [...rec.transcript],
        targetTenant: intraActor.tenant,
      },
    })
    input.recordOutcome(outcome, opKey)
  }
}
