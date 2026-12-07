/**
 * Read-mode privileged-control recovery (witness replay, RBAC): a same-tenant privileged READ control answered `404` /
 * `400` replayed a stale / session-private `:id`. One bounded recovery refreshes it from the privileged persona's OWN
 * `2xx` responses (else a same-tenant Plane-1 ledger entity), rebinds it on control AND probe, rides the privileged
 * tenant headers, and resends once. Failures are sub-coded (`priv_control_inverted_persona`, `_403_role_mismatch`,
 * `_stale_read_id`); a tolerated GraphQL partial emits `priv_control_gql_partial_error`.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { CompileVariantResult, VariantBinding } from '../../protocol/request-compiler.ts'
import { isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'
import { singularizeSegment } from './trace-witness-factory-seed.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import type { HopCredentialBinding, TracePlan, TraceStep } from './trace-witness-plan.ts'
import { fail, isFailure, jsonLeaves, type WitnessReplayFailure } from './trace-witness-plan.ts'
import {
  emitPrivCounter,
  isPrivControlGqlPartial,
  isPrivControlOk,
  pathStemOf,
} from './trace-witness-priv-twin.ts'
import { resolvePersonaTenant } from './trace-witness-priv-tenant-guard.ts'
import { compileWith, send, type RoundCtx } from './trace-witness-round-io.ts'
import { isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { discoverTenantHeaders, templateOf } from './trace-witness-tenant-headers.ts'

type Code = 'inverted_persona' | '403_role_mismatch' | 'stale_read_id'
export type PrivReadFailureCode = `priv_control_${Code}`
export const PRIV_CONTROL_GQL_PARTIAL = 'priv_control_gql_partial_error'

type Fact = Readonly<HostExchangeFact>
const norm = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]/g, '')
const outcomeOf = (step: TraceStep, f: Fact) =>
  decodeProtocolResponse(step.tpl.decoded, {
    status: f.status ?? 0,
    headers: f.responseHeaders,
    ...(f.rawResponseBody !== null ? { body: f.rawResponseBody } : {}),
  }).outcome

/** Sub-code of a rejected privileged read control (denied -> rank verdict; otherwise a stale / invalid read id). */
export function privReadFailureCode(
  ctx: RoundCtx,
  plan: TracePlan,
  persona: string,
  f: Fact,
): PrivReadFailureCode {
  const denied = f.status === 401 || f.status === 403 || outcomeOf(plan.terminal, f) === 'denied'
  if (!denied) return 'priv_control_stale_read_id'
  const rank = (p: string) => intraTenantRoleRank(ctx.input.personas.get(p)?.privilege ?? null)
  const [mine, term] = [rank(persona), rank(plan.terminal.persona)]
  return mine >= 0 && term >= 0 && mine <= term
    ? 'priv_control_inverted_persona'
    : 'priv_control_403_role_mismatch'
}

// Stale read id: HTTP `404` / `400` or a decoded `not_found` / `invalid` envelope.
const isStaleRead = (step: TraceStep, f: Fact): boolean =>
  f.status === 404 || f.status === 400 || ['not_found', 'invalid'].includes(outcomeOf(step, f))

type ReadTarget = { readonly slotPath: string; readonly value: string; readonly stem: string }

function readTargetOf(step: TraceStep, idBindings: readonly VariantBinding[]): ReadTarget | null {
  const bound = idBindings.find(b => b.slotPath && ['string', 'number'].includes(typeof b.value))
  const leaf = bound
    ? step.tpl.tree.leaves.find(l => l.path === bound.slotPath)
    : step.tpl.tree.leaves.find(
        l => isPatchableLeaf(l) && l.location !== 'header' && isEntityRefSlotValue(l),
      )
  if (!leaf) return null
  const value = String(bound ? bound.value : leaf.value)
  const stem = norm(singularizeSegment(pathStemOf(step, leaf, value)))
  return { slotPath: leaf.path, value, stem }
}

/** Last non-index segment of a JSON-pointer leaf path (`/items/0/teamId` -> `teamid`). */
const leafKey = (p: string): string =>
  norm(
    p
      .replace(/\/\d+(?=\/|$)/g, '')
      .split('/')
      .at(-1) ?? '',
  )
const is2xx = (s: number | null): boolean => s !== null && s >= 200 && s < 300
const sameShape = (stale: string, v: string): boolean =>
  v !== stale && (/^\d+$/.test(stale) ? /^\d+$/.test(v) : isValidBaselineId(v))

/**
 * Fresh same-tenant id for the read target: the privileged persona's own `2xx` responses (newest first; a `<stem>Id`
 * key, or `id` on an exchange whose path names the stem), else a same-tenant ledger entity of the stem's kind.
 */
export function freshPrivReadId(ctx: RoundCtx, persona: string, t: ReadTarget): string | null {
  const own = ctx.input.sourceLog
    .orderedExchanges()
    .filter(f => f.actor === persona && is2xx(f.status))
  for (const f of own.reverse()) {
    const pathNamesStem = t.stem !== '' && norm(f.pathAndQuery).includes(t.stem)
    for (const [p, v] of jsonLeaves(f.rawResponseBody, f.responseHeaders).leaves) {
      const key = leafKey(p)
      const keyHit = (t.stem !== '' && key === `${t.stem}id`) || (key === 'id' && pathNamesStem)
      if (keyHit && sameShape(t.value, v)) return v
    }
  }
  const tenant = resolvePersonaTenant(ctx.input, persona)
  if (tenant === '' || t.stem === '') return null
  const ledger = ctx.input.personaLedger?.list?.() ?? []
  const hit = ledger.find(
    e =>
      e.tenant.trim().toLowerCase() === tenant && norm(singularizeSegment(e.entityKind)) === t.stem,
  )
  return hit && sameShape(t.value, hit.resourceId.trim()) ? hit.resourceId.trim() : null
}

/** The step template with the privileged persona's tenant headers overriding headers the request already carries. */
function privTenantTemplate(ctx: RoundCtx, step: TraceStep, persona: string) {
  const { allow, tenantHeadersByTenant } = discoverTenantHeaders(ctx.input)
  const own = tenantHeadersByTenant.get(resolvePersonaTenant(ctx.input, persona))
  if (!own || own.size === 0) return step.tpl
  const headers = Object.fromEntries(
    Object.entries(step.fact.requestHeaders).map(([k, v]) => [k, own.get(k.toLowerCase()) ?? v]),
  )
  return templateOf({ ...step.fact, requestHeaders: headers }, allow)
}

export interface PrivReadRecoveryInput {
  readonly ctx: RoundCtx
  readonly plan: TracePlan
  readonly persona: string
  readonly step: TraceStep
  readonly first: Fact
  readonly creds: readonly HopCredentialBinding[]
  readonly idBindings: readonly VariantBinding[]
  readonly mutationBindings: readonly VariantBinding[]
  readonly upfrontControlBindings: readonly VariantBinding[]
  readonly rejected: string // base rejection detail the sub-code is appended to
}

type Frame = CompileVariantResult
export type PrivReadRecovered = { fact: Fact; control: Frame; probe: Frame }

/** Recover a rejected privileged READ control once (stale id rebind); fail closed with a sub-coded detail. */
export async function recoverPrivReadControl(
  input: PrivReadRecoveryInput,
): Promise<PrivReadRecovered | WitnessReplayFailure> {
  const { ctx, plan, persona, step, first } = input
  const opKey = step.tpl.operationKey
  const reject = (code: PrivReadFailureCode, note = '') => {
    emitPrivCounter(ctx, code)
    return fail('privileged_control_rejected', `${input.rejected}; ${code}${note}`, opKey)
  }
  if (!isStaleRead(step, first)) return reject(privReadFailureCode(ctx, plan, persona, first))
  const target = readTargetOf(step, input.idBindings)
  const fresh = target ? freshPrivReadId(ctx, persona, target) : null
  if (!target || !fresh) return reject('priv_control_stale_read_id', ' (no fresh same-tenant id)')
  const ids = [
    ...input.idBindings.filter(b => b.slotPath !== target.slotPath),
    { slotPath: target.slotPath, value: fresh },
  ]
  const ctrlBindings = [...ids, ...input.upfrontControlBindings]
  const control = compileWith(privTenantTemplate(ctx, step, persona), ctrlBindings)
  const probe = compileWith(step.tpl, [...ids, ...input.mutationBindings])
  if (!probe.ok) return fail('frame_compile_failed', `${probe.reasonCode}: ${probe.detail}`, opKey)
  const sent = await send(ctx, control, persona, undefined, input.creds)
  if (isFailure(sent)) return sent
  if (!isPrivControlOk(step, sent)) {
    const code = privReadFailureCode(ctx, plan, persona, sent)
    return reject(code, ` (after rebinding the read id: HTTP ${sent.status ?? 0})`)
  }
  emitPrivCounter(ctx, 'priv_control_stale_read_id_recovered')
  if (isPrivControlGqlPartial(step, sent)) emitPrivCounter(ctx, PRIV_CONTROL_GQL_PARTIAL)
  return { fact: sent, control, probe }
}
