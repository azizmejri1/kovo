/**
 * Matrix-sweep privileged-READ confirmation + the confirm attempt ledger (split from `matrix-sweep-confirm.ts`).
 *
 * `matrix-sweep.ts` flags `intra_tenant_role_premise` READ anomalies (GET / tRPC query / GraphQL query where a
 * lower-role same-tenant actor gets substantive data and anonymous is denied). Those are not role-changing writes:
 * they have no readback field to mutate and must never carry a request body on GET/HEAD. This module submits them
 * to the unchanged `intra_tenant_rbac_bfla` kernel oracle as differential read probes:
 *
 *   privileged control (same-tenant owner, 2xx)  ->  lower-role probe  ->  anonymous control (denied)
 *
 * with the host-verified white-box / schema role premise bound to the decoded operation. No premise => an explicit
 * `intra_read:no_role_premise` rejection (the kernel would fail closed on `missing_role_restriction_premise`).
 *
 * The ledger guarantees no anomaly vanishes silently: every early skip increments `attempted` and records a
 * secret-free reason code, and any anomaly still unattempted after all confirm passes is recorded explicitly.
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

const decodeAnomaly = (a: MatrixSweepAnomaly): DecodedRequest =>
  decodeProtocolRequest(anomalyRequest(a))

/** `intra_tenant_role_premise` anomaly whose operation is a read (GET/HEAD, tRPC query, GraphQL query). */
export function isIntraReadAnomaly(a: MatrixSweepAnomaly): boolean {
  if (a.slot.kind !== 'intra_tenant_role_premise') return false
  return isBodylessMethod(a.method) || decodeAnomaly(a).isReadOperation
}

/** Protocol-neutral identity: tRPC / GraphQL by procedure / field opId, REST by canonical `METHOD /template`. */
function premiseIdentity(operationKey: string): string {
  const raw = operationKey.trim(),
    gql = raw.indexOf('#gql:')
  if (gql >= 0) return raw.slice(gql + 1)
  const scheme = /^(?:(?:GET|POST|ANY)\s+)?(?:\/(?:[^?\s#]*\/)?)?trpc[/:]([^\s?#]+)$/i.exec(raw)
  return scheme ? `trpc:${scheme[1]}` : raw
}
const probeIdentity = (dec: DecodedRequest): string =>
  dec.transport === 'trpc' || dec.transport === 'graphql' ? dec.opId : dec.operationKey

/** A read-capable premise (target white-box guard without a write effect, or a schema role annotation) for `dec`. */
export function matchReadRolePremise(
  premises: readonly IntraTenantRolePremise[],
  dec: DecodedRequest,
  actorRank: number,
): IntraTenantRolePremise | null {
  const id = probeIdentity(dec)
  for (const p of premises) {
    if (p.hostVerified !== true || rankOfRole(p.requiredRole) <= actorRank) continue
    const readable =
      p.kind === 'schema_role_annotation' ||
      (p.kind === 'whitebox_guard' && p.scope === 'target' && p.effectKind === undefined)
    if (!readable || premiseIdentity(p.operationKey) !== id) continue
    // Bind the matched premise to the decoded probe op (the kernel re-checks operationKey / route / role).
    if (p.kind === 'schema_role_annotation') {
      const { opId: _opId, ...rest } = p
      return { ...rest, operationKey: dec.operationKey, operationRef: dec.operationKey }
    }
    if (p.kind !== 'whitebox_guard') continue
    const { opId: _opId, ...rest } = p
    return {
      ...rest,
      operationKey: dec.operationKey,
      ...(p.routeTemplate !== undefined ? { routeTemplate: dec.key.pathTemplate } : {}),
    }
  }
  return null
}

export interface ConfirmIntraReadsInput {
  readonly rec: SweepRecorderLike & { readonly ledger: ConfirmAttemptLedger }
  readonly anomalies: readonly MatrixSweepAnomaly[]
  readonly premises: readonly IntraTenantRolePremise[]
  readonly owner: SweepActorProfile
  readonly intraActor: SweepActorProfile
  readonly anon: SweepActorProfile
  readonly stopped: () => boolean
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}

const is2xx = (status: number): boolean => status >= 200 && status < 300

/** Owner control -> lower-role probe -> anon control through `intra_tenant_rbac_bfla` for every privileged read. */
export async function confirmIntraTenantPrivilegedReads(
  input: ConfirmIntraReadsInput,
): Promise<void> {
  const { rec, owner, intraActor, anon } = input,
    seen = new Set<string>()
  for (const a of input.anomalies) {
    if (input.stopped()) break
    if (!isIntraReadAnomaly(a)) continue
    const req = anomalyRequest(a),
      opKey = a.slot.request.operationKey,
      dedupe = `${req.origin}|${req.method}|${req.path}|${req.body ?? ''}`
    if (seen.has(dedupe)) continue
    seen.add(dedupe)
    if (owner.tenant !== intraActor.tenant) {
      rec.ledger.skip('intra_read:no_same_tenant_owner', opKey)
      continue
    }
    const dec = decodeProtocolRequest(req),
      premise = matchReadRolePremise(input.premises, dec, intraActor.rank)
    if (!premise) {
      rec.ledger.skip('intra_read:no_role_premise', opKey)
      continue
    }
    const priv = await rec.send({ ...req, principalId: owner.id })
    if (!priv || !is2xx(priv.ex.status)) {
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

/** Record every anomaly that no confirm pass attempted (stopped, unrouted pair, missing actor) — never silent. */
export function recordUnattemptedAnomalies(
  anomalies: readonly MatrixSweepAnomaly[],
  touchedKeys: ReadonlySet<string>,
  ledger: ConfirmAttemptLedger,
  stopped: boolean,
): void {
  const done = new Set<string>()
  for (const a of anomalies) {
    const opKey = a.slot.request.operationKey,
      keys = [opKey, `${a.method.toUpperCase()} ${a.path}`]
    if (keys.some(k => touchedKeys.has(k)) || done.has(opKey)) continue
    done.add(opKey)
    ledger.skip(
      stopped ? `${a.slot.kind}:confirm_stopped` : `${a.slot.kind}:no_kernel_attempt`,
      opKey,
    )
  }
}
