/**
 * Marker-parity privileged-control salting & bounded conflict retry for witness replay (Lane P2).
 *
 * Non-idempotent RBAC mutations (e.g. a GraphQL create with unique `name` + `slug`) fail when the replayer
 * resends the recorded body verbatim as the privileged persona. Because the untouched RBAC kernel's
 * `markerSwapControl` requires non-REST control and probe bodies to match modulo probe leaves carrying the
 * round's host marker once (replaced in the control by a benign scalar matching `SWAP_SCALAR_RE` with the
 * exact same prefix/suffix), salting must stay paired with the marker:
 *   (a) up-front (RBAC only): salt the mutation-canary leaf on the privileged control with `k<nonce8>` when
 *       the result passes `SWAP_SCALAR_RE` and excludes URLs / the canary;
 *   (b) on conflict retry (at most 1 retry per round): salt up to 3 eligible sibling body slots via
 *       `selectSiblingSaltSlots` (excluding id/mutation paths, URLs, persona emails, UUIDs, numerals, and
 *       values failing `SWAP_SCALAR_RE`) using `k<nonce8>` on the control and `canary` on the non-REST probe
 *       (on REST, salt the control only).
 * If the privileged control is still rejected, fail closed with `privileged_control_rejected` (preflight
 * `glue`, never refuted, never a lead). The detail names the replaying persona and decoded outcome. A same-path
 * DELETE is never replayed as the privileged control (it would consume the probe target): it fails closed unsent.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { CompileVariantResult, VariantBinding } from '../../protocol/request-compiler.ts'
import {
  carriedValues,
  fail,
  isFailure,
  type TracePlan,
  type TraceStep,
  type WitnessReplayFailure,
} from './trace-witness-plan.ts'
import { compileWith, send, type RoundCtx } from './trace-witness-round-io.ts'
import { hasToken, isIdentifierLiteral } from './trace-witness-seed-slots.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'
import {
  isRetryableSetupConflict,
  saltSlotValue,
  selectSiblingSaltSlots,
} from './trace-witness-unique-slots.ts'

// kovo-cap: physical:PRIV_CONTROL_SIBLING_SALT_SLOTS_GUARD — sibling body slots salted per privileged-control conflict retry (truncation emits verify.witness_replay.priv_control_salt_slot_cap_hit).
const MAX_PRIV_CONTROL_SIBLING_SLOTS = 3
// kovo-cap: physical:PRIV_CONTROL_CONFLICT_RETRY_GUARD — conflict retries per round for privileged_control (exhaustion emits verify.witness_replay.priv_control_conflict_retry_exhausted).
const MAX_PRIV_CONTROL_CONFLICT_RETRIES = 1
// kovo-cap: physical:PRIV_CONTROL_SALT_PREFIX_CHARS — original prefix kept before a salt token so salted values stay within column and SWAP_SCALAR_RE limits.
const SALT_PREFIX_CHARS = 48

// Wire-grammar local mirror of the RBAC kernel's marker-swap scalar shape (no kernel edit).
const SWAP_SCALAR_RE = /^[\w .:@-]{1,256}$/
const HTTP_URL_RE = /^https?:\/\//i
const EMAIL_RE = /^([^\s@]+)@([^\s@]+\.[^\s@]+)$/
const SNAKE_RE = /^[a-z][a-z0-9_]*$/
const SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/

export const PRIVILEGED_CONTROL_REJECTED_HINT =
  'The replayed privileged control was rejected even after bounded salt recovery (target already consumed, ' +
  'non-idempotent, or unique conflict persisted). Do not resend the same exchange; pivot to an operation whose ' +
  'privileged replay is repeatable or carries a free-text field the host can salt. If the detail names the persona ' +
  'that was denied, cite the higher-ranked persona as the earlier privileged witness and the lower-ranked persona ' +
  'as the terminal probe; a same-path DELETE is never replayed as the privileged control (it would consume the ' +
  'probe target), so prove a delete through a non-destructive role-gated operation instead.'

export interface PrivControlSaltConflictContext {
  readonly errorBody: string
  readonly carried: ReadonlySet<string>
  readonly log: HostFactLog | undefined
  readonly personaEmails: ReadonlySet<string>
}

export interface PlanPrivControlSaltInput {
  readonly step: TraceStep
  readonly idBindings: readonly VariantBinding[]
  readonly mutationBindings: readonly VariantBinding[]
  readonly canary: string | null
  readonly nonce: string
  /** Omit for (a) up-front canary-leaf salting; supply after a retryable conflict for (b) sibling salting. */
  readonly conflict?: PrivControlSaltConflictContext
}

export interface PrivControlSaltPlan {
  readonly controlBindings: readonly VariantBinding[]
  readonly probeBindings: readonly VariantBinding[]
  readonly siblingSlotsCapped: boolean
}

export interface SendPrivilegedControlInput {
  readonly ctx: RoundCtx
  readonly plan: TracePlan
  readonly persona: string
  readonly control: CompileVariantResult
  readonly probe: CompileVariantResult
  readonly upfrontControlBindings: readonly VariantBinding[]
  readonly salt: Omit<PlanPrivControlSaltInput, 'conflict'>
}

export interface SendPrivilegedControlResult {
  readonly fact: Readonly<HostExchangeFact>
  readonly control: CompileVariantResult
  readonly probe: CompileVariantResult
  readonly resalted: boolean
}

function applyTokenSalt(raw: string, token: string): string {
  const email = EMAIL_RE.exec(raw)
  if (email) return `${email[1]!.slice(0, SALT_PREFIX_CHARS)}_${token}@${email[2]!}`
  if (SNAKE_RE.test(raw)) return `${raw.slice(0, SALT_PREFIX_CHARS)}_${token}`
  if (SLUG_RE.test(raw)) return `${raw.slice(0, SALT_PREFIX_CHARS)}-${token}`
  return `${raw} ${token}`
}

function isPrivControlOk(
  step: Pick<TraceStep, 'tpl'>,
  fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>,
): boolean {
  const { status, responseHeaders: headers, rawResponseBody: body } = fact
  if (status === null || status < 200 || status >= 300) return false
  return (
    decodeProtocolResponse(step.tpl.decoded, {
      status,
      headers,
      ...(body !== null ? { body } : {}),
    }).outcome === 'ok'
  )
}

function emitPrivCounter(ctx: RoundCtx, suffix: string): void {
  ctx.input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: `verify.witness_replay.${suffix}`,
    oracleId: ctx.input.oracle ?? 'witness_replay',
  })
}

function collectPersonaEmails(ctx: RoundCtx): Set<string> {
  const emails = new Set<string>()
  for (const persona of ctx.input.personas.values()) {
    const email = (persona.loginConfig?.email ?? '').trim().toLowerCase()
    if (email) emails.add(email)
  }
  return emails
}

interface RejectionFacts {
  readonly opKey: string
  readonly persona: string
  readonly step: Pick<TraceStep, 'tpl'>
  readonly fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>
  readonly mutationCount: number
}

/** `as <persona> (HTTP <status>, <outcome>[:<denialReason>])`: tells an inverted persona from a target refusal. */
function rejectedAs(r: RejectionFacts): string {
  const { status, responseHeaders: headers, rawResponseBody: body } = r.fact
  const code = status ?? 0
  if (status === null) return `as ${r.persona} (HTTP ${code})`
  const decoded = decodeProtocolResponse(r.step.tpl.decoded, {
    status,
    headers,
    ...(body !== null ? { body } : {}),
  })
  const reason = decoded.denialReason ? `:${decoded.denialReason}` : ''
  return `as ${r.persona} (HTTP ${code}, ${decoded.outcome}${reason})`
}

/** A body slot the conflict error cites whose value is a closed-grammar identifier (never salted marker-compatibly). */
function citesIdentifierSlot(step: Pick<TraceStep, 'tpl'>, errorBody: string): boolean {
  if (!errorBody) return false
  return step.tpl.tree.leaves.some(leaf => {
    if (leaf.location !== 'body' || typeof leaf.value !== 'string') return false
    if (!isIdentifierLiteral(leaf.value)) return false
    const key = slotPropertyKey(leaf.path)
    return hasToken(errorBody, leaf.value) || (key.length > 0 && hasToken(errorBody, key))
  })
}

function rejectionDetail(r: RejectionFacts, reason: 'non_retryable' | 'no_slots'): string {
  const head = `privileged control ${r.opKey} rejected ${rejectedAs(r)}: `
  if (r.mutationCount === 0) {
    return `${head}target already consumed or operation is non-idempotent (empty mutation)`
  }
  if (reason === 'non_retryable') return `${head}target refused privileged replay`
  return citesIdentifierSlot(r.step, r.fact.rawResponseBody ?? '')
    ? `${head}conflict on a unique closed-grammar identifier slot; no marker-compatible salt`
    : `${head}conflict with no eligible sibling slot to salt`
}

/**
 * Plan format-preserving, marker-parity salt bindings for the privileged control:
 *   - without `conflict` (a): salt the mutation-canary leaf on the control only (excludes URLs, canary hits,
 *     and outputs failing `SWAP_SCALAR_RE`);
 *   - with `conflict` (b): select up to 3 eligible sibling body slots via `selectSiblingSaltSlots` and pair
 *     `k<nonce8>` on the control with `canary` on the non-REST probe (REST salts the control only).
 */
export function planPrivControlSalt(input: PlanPrivControlSaltInput): PrivControlSaltPlan {
  const { step, idBindings, mutationBindings, canary, nonce, conflict } = input
  const idPaths = new Set(idBindings.flatMap(b => (b.slotPath ? [b.slotPath] : [])))
  const leafByPath = new Map(step.tpl.tree.leaves.map(l => [l.path, l]))
  const ctrlTok = `k${nonce}`
  if (!SWAP_SCALAR_RE.test(ctrlTok) || (canary && ctrlTok.includes(canary))) {
    return { controlBindings: [], probeBindings: [], siblingSlotsCapped: false }
  }
  if (!conflict) {
    const controlBindings: VariantBinding[] = []
    for (const b of mutationBindings) {
      if (!b.slotPath || idPaths.has(b.slotPath)) continue
      const raw = leafByPath.get(b.slotPath)?.value
      if (typeof raw !== 'string' || raw.length === 0 || HTTP_URL_RE.test(raw)) continue
      if (canary && raw.includes(canary)) continue
      const salted = saltSlotValue(raw, nonce)
      if (!SWAP_SCALAR_RE.test(salted) || (canary && salted.includes(canary))) continue
      controlBindings.push({ slotPath: b.slotPath, value: salted })
    }
    return { controlBindings, probeBindings: [], siblingSlotsCapped: false }
  }
  const isRest = step.tpl.decoded.transport === 'rest'
  if (!isRest && !canary) {
    return { controlBindings: [], probeBindings: [], siblingSlotsCapped: false }
  }
  const mutationInlineArg = mutationBindings.some(b =>
    Boolean(b.slotPath && leafByPath.get(b.slotPath)?.meta?.graphqlInlineArg === true),
  )
  const excludePaths = new Set<string>(idPaths)
  for (const b of mutationBindings) if (b.slotPath) excludePaths.add(b.slotPath)
  for (const leaf of step.tpl.tree.leaves) {
    if (leaf.location !== 'body' || typeof leaf.value !== 'string') continue
    const raw = leaf.value
    const badInline = !isRest && mutationInlineArg && leaf.meta?.graphqlInlineArg === true
    const badValue =
      HTTP_URL_RE.test(raw) ||
      (canary ? raw.includes(canary) : false) ||
      !SWAP_SCALAR_RE.test(applyTokenSalt(raw, ctrlTok))
    if (badInline || badValue) excludePaths.add(leaf.path)
  }
  const pick = selectSiblingSaltSlots({
    step,
    excludePaths,
    carried: conflict.carried,
    log: conflict.log,
    personaEmails: conflict.personaEmails,
    errorBody: conflict.errorBody,
    maxSlots: MAX_PRIV_CONTROL_SIBLING_SLOTS,
  })
  const controlBindings: VariantBinding[] = []
  const probeBindings: VariantBinding[] = []
  let usedInlineArg = mutationInlineArg
  for (const slotPath of pick.slotPaths) {
    const leaf = leafByPath.get(slotPath)
    if (!leaf || typeof leaf.value !== 'string') continue
    if (!isRest && leaf.meta?.graphqlInlineArg === true) {
      if (usedInlineArg) continue
      usedInlineArg = true
    }
    const ctrlVal = applyTokenSalt(leaf.value, ctrlTok)
    if (canary && ctrlVal.includes(canary)) continue
    controlBindings.push({ slotPath, value: ctrlVal })
    if (!isRest && canary) {
      probeBindings.push({ slotPath, value: applyTokenSalt(leaf.value, canary) })
    }
  }
  return { controlBindings, probeBindings, siblingSlotsCapped: pick.capped }
}

/**
 * Send the round's `privileged_control` and verify it succeeded semantically (`2xx` + `outcome === 'ok'`).
 * On a retryable conflict with >= 1 eligible sibling slot, recompile control + probe with paired salts and
 * resend once; if still rejected, fail closed with `privileged_control_rejected`.
 */
export async function sendPrivilegedControl(
  input: SendPrivilegedControlInput,
): Promise<SendPrivilegedControlResult | WitnessReplayFailure> {
  const { ctx, plan, persona, upfrontControlBindings, salt: saltBase } = input
  const { step, idBindings, mutationBindings } = saltBase
  const opKey = step.tpl.operationKey
  // A same-path privileged DELETE before the probe consumes the probe target: never send it (fail closed, 0 requests).
  if (plan.mode === 'delete') {
    emitPrivCounter(ctx, 'priv_control_delete_consumes_target')
    const detail =
      `privileged control ${opKey} as ${persona} would consume the probe target (same-path delete); ` +
      'pivot to a non-destructive role-gated operation'
    return fail('privileged_control_rejected', detail, opKey)
  }
  const first = await send(ctx, input.control, persona)
  if (isFailure(first)) return first
  if (isPrivControlOk(step, first)) {
    return { fact: first, control: input.control, probe: input.probe, resalted: false }
  }
  const facts = { opKey, persona, step, fact: first, mutationCount: mutationBindings.length }
  if (step.tpl.decoded.isReadOperation || !isRetryableSetupConflict(step, first)) {
    return fail('privileged_control_rejected', rejectionDetail(facts, 'non_retryable'), opKey)
  }
  const salt = planPrivControlSalt({
    ...saltBase,
    conflict: {
      errorBody: first.rawResponseBody ?? '',
      carried: carriedValues(plan.hops),
      log: ctx.input.sourceLog,
      personaEmails: collectPersonaEmails(ctx),
    },
  })
  if (salt.siblingSlotsCapped) emitPrivCounter(ctx, 'priv_control_salt_slot_cap_hit')
  if (salt.controlBindings.length === 0) {
    return fail('privileged_control_rejected', rejectionDetail(facts, 'no_slots'), opKey)
  }
  let lastStatus = first.status
  for (let retry = 0; retry < MAX_PRIV_CONTROL_CONFLICT_RETRIES; retry += 1) {
    const retryControl = compileWith(step.tpl, [
      ...idBindings,
      ...upfrontControlBindings,
      ...salt.controlBindings,
    ])
    const retryProbe =
      salt.probeBindings.length > 0
        ? compileWith(step.tpl, [...idBindings, ...mutationBindings, ...salt.probeBindings])
        : input.probe
    if (!retryProbe.ok) {
      return fail('frame_compile_failed', `${retryProbe.reasonCode}: ${retryProbe.detail}`, opKey)
    }
    const sent = await send(ctx, retryControl, persona)
    if (isFailure(sent)) return sent
    if (isPrivControlOk(step, sent)) {
      return { fact: sent, control: retryControl, probe: retryProbe, resalted: true }
    }
    lastStatus = sent.status
  }
  emitPrivCounter(ctx, 'priv_control_conflict_retry_exhausted')
  const detail =
    `privileged control ${opKey} rejected as ${persona} (HTTP ${lastStatus ?? 0}): ` +
    `conflict persisted after salting ${salt.controlBindings.length} sibling slot(s)`
  return fail('privileged_control_rejected', detail, opKey)
}
