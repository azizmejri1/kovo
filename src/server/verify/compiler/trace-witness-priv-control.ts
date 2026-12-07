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
 * DELETE is never replayed as the privileged control (it would consume the probe target): REST DELETE uses a
 * host-minted disposable twin sibling instead, else fails closed unsent.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { CompileVariantResult, VariantBinding } from '../../protocol/request-compiler.ts'
import type { SlotNode, SlotValue } from '../../protocol/slot-codec.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import { AUX_CRED_MINT_LIMIT_COUNTER, planAuxCredMints } from './trace-witness-cred-mints.ts'
import {
  singularizeSegment,
  type FactorySetupRequest,
  type FactorySetupResponse,
} from './trace-witness-factory-seed.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import {
  carriedValues,
  CREDENTIAL_HEADERS,
  fail,
  isFailure,
  jsonLeaves,
  leafLimitFailure,
  type HopCredentialBinding,
  type TracePlan,
  type TraceStep,
  type WitnessReplayFailure,
} from './trace-witness-plan.ts'
import {
  compileWith,
  extractFreshHopCred,
  record,
  send,
  stepCreds,
  transmit,
  type RoundCtx,
} from './trace-witness-round-io.ts'
import { recordRoundExchange } from './trace-witness-round-recorder.ts'
import { hasToken, isIdentifierLiteral, isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { entityKindStem, idStem, slotPropertyKey } from './trace-witness-slot-key.ts'
import { templateOf } from './trace-witness-tenant-headers.ts'
import {
  isRetryableSetupConflict,
  saltSlotValue,
  selectSiblingSaltSlots,
} from './trace-witness-unique-slots.ts'

export const PRIV_CONTROL_SIBLING_MINTED_COUNTER = 'priv_control.sibling_entity_minted'
/** `verify.witness_replay.priv_control_sibling_mint_failed.<reasonCode>`: factory mint failed (not `no_recipe`). */
export const PRIV_CONTROL_SIBLING_MINT_FAILED_COUNTER = 'priv_control_sibling_mint_failed'
const REASON_CODE_RE = /^[a-z][a-z0-9_]{0,47}$/
const COLLISION_STATUSES: ReadonlySet<number> = new Set([400, 404, 409, 410, 422])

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
  'probe target): the host deletes a minted disposable twin when it can, else prove the delete through a ' +
  'non-destructive role-gated operation.'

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

/** Sealed aux credentials of `persona` across planned steps and `plan.auxCredMints` (deduped by header). */
export function personaCreds(
  plan: TracePlan,
  persona: string | null | undefined,
): readonly HopCredentialBinding[] {
  if (!persona) return []
  const out: HopCredentialBinding[] = []
  const seenHeaders = new Set<string>()
  const push = (bindings: readonly HopCredentialBinding[]) => {
    for (const b of bindings) {
      if (seenHeaders.has(b.headerName)) continue
      seenHeaders.add(b.headerName)
      out.push(b)
    }
  }
  push(stepCreds(plan, plan.terminal, persona))
  push(stepCreds(plan, plan.readback, persona))
  for (const s of plan.prelude) push(stepCreds(plan, s, persona))
  push(stepCreds(plan, plan.baselineRead?.victimBaseline, persona))
  push(stepCreds(plan, plan.baselineRead?.attackerBaseline, persona))
  push(stepCreds(plan, plan.secondaryFk?.victimBaseline, persona))
  push(stepCreds(plan, plan.secondaryFk?.attackerBaseline, persona))
  for (const mint of plan.auxCredMints) {
    if (mint.step.persona === persona) push(mint.bindings)
  }
  return out
}

function hasUnownedAuxCredHeader(
  ctx: RoundCtx,
  fact: Readonly<HostExchangeFact>,
  persona: string,
): boolean {
  const p = ctx.input.personas.get(persona)
  const owned = new Set(
    [p?.headerName, ...Object.keys(p?.extraHeaders ?? {})].map(s => (s ?? '').trim().toLowerCase()),
  )
  return Object.entries(fact.requestHeaders).some(([k, v]) => {
    const lc = k.trim().toLowerCase()
    return Boolean(v.trim()) && CREDENTIAL_HEADERS.has(lc) && lc.startsWith('x-') && !owned.has(lc)
  })
}

async function resolvePrivControlCreds(
  ctx: RoundCtx,
  plan: TracePlan,
  step: TraceStep,
  persona: string,
): Promise<readonly HopCredentialBinding[] | WitnessReplayFailure> {
  const planned = personaCreds(plan, persona)
  if (planned.length > 0) return planned
  const prior = [...ctx.input.sourceLog.orderedExchanges()]
    .reverse()
    .filter(
      f =>
        f.actor === persona &&
        f.origin === step.fact.origin &&
        f.status !== null &&
        f.status >= 200 &&
        f.status < 300 &&
        hasUnownedAuxCredHeader(ctx, f, persona),
    )
  if (prior.length === 0) return []
  const consumers: TraceStep[] = prior.map(f => ({ fact: f, persona, tpl: templateOf(f) }))
  const targetConsumer =
    consumers.find(c => c.tpl.operationKey === step.tpl.operationKey) ?? consumers[0]!
  const aux = planAuxCredMints({
    sourceLog: ctx.input.sourceLog,
    personas: ctx.input.personas,
    consumers: [targetConsumer],
    excluded: new Set(),
    templateOf: f => templateOf(f),
  })
  if (aux === 'over_limit') {
    ctx.input.emitTelemetryCounter?.({
      type: 'swarm.verify_finding.telemetry_counter',
      counter: AUX_CRED_MINT_LIMIT_COUNTER,
      oracleId: ctx.input.oracle ?? 'witness_replay',
    })
    const msg = `privileged control as ${persona} needs more session-minted x-* credential mint steps than the round cap`
    return fail('capability_unbound', msg, step.tpl.operationKey)
  }
  if (aux.auxCredMints.length === 0) return []
  for (const [i, { step: mintStep, bindings }] of aux.auxCredMints.entries()) {
    const sent = await transmit(ctx, compileWith(mintStep.tpl, []), mintStep.persona)
    if (isFailure(sent)) return sent
    const walk = jsonLeaves(sent.res.bodyText ?? null, sent.res.headers)
    const overLimit = leafLimitFailure(
      walk,
      `replayed privileged credential mint ${i + 1}`,
      mintStep.tpl.operationKey,
    )
    if (overLimit) return overLimit
    for (const b of bindings) {
      const fresh = extractFreshHopCred(b, sent.res.headers, sent.res.bodyText)
      if (!fresh) {
        return fail(
          'capability_unbound',
          `privileged credential mint ${i + 1} did not re-issue ${b.handle} (status ${sent.res.status})`,
          mintStep.tpl.operationKey,
        )
      }
      ctx.sealedHopCreds.set(b.handle, fresh)
    }
    record(ctx, sent, mintStep.persona, { emitted: bindings.map(b => b.handle) })
  }
  return aux.stepCredBindings.get(targetConsumer.fact.exchangeId) ?? []
}

function isPrivControlCollision(
  step: Pick<TraceStep, 'tpl'>,
  fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>,
): boolean {
  if (fact.status !== null && COLLISION_STATUSES.has(fact.status)) return true
  return isRetryableSetupConflict(step, fact)
}

interface SiblingTargetPlan {
  readonly targetValue: string
  readonly slotPaths: readonly string[]
  readonly isPathOrQuery: boolean
  readonly kindHints: readonly string[]
}

const scalarVal = (l: SlotNode): string | null =>
  typeof l.value === 'string' || typeof l.value === 'number' ? String(l.value) : null

function pathStemOf(step: TraceStep, target: SlotNode, targetValue: string): string {
  const param = typeof target.meta?.paramName === 'string' ? idStem(target.meta.paramName) : ''
  if (param) return param
  const sibling = step.tpl.tree.leaves
    .filter(l => l !== target && l.location !== 'path' && scalarVal(l) === targetValue)
    .map(l => idStem(slotPropertyKey(l.path)))
    .find(Boolean)
  if (sibling) return sibling
  const idx = target.meta?.pathSegmentIndex
  const segs = step.tpl.tree.leaves.filter(l => l.location === 'path')
  const prev = typeof idx === 'number' ? segs.find(l => l.meta?.pathSegmentIndex === idx - 1) : null
  const prevSeg = prev ? scalarVal(prev) : null
  return prevSeg && !isEntityRefSlotValue(prev!) ? singularizeSegment(prevSeg) : ''
}

function findSiblingTarget(
  step: TraceStep,
  plan: TracePlan,
  idBindings: readonly VariantBinding[],
  mutationBindings: readonly VariantBinding[],
): SiblingTargetPlan | null {
  const mutPaths = new Set(mutationBindings.flatMap(b => (b.slotPath ? [b.slotPath] : [])))
  const leafByPath = new Map(step.tpl.tree.leaves.map(l => [l.path, l]))
  const isRest = step.tpl.decoded.transport === 'rest'
  const boundLeaves = idBindings
    .map(b => (b.slotPath ? leafByPath.get(b.slotPath) : undefined))
    .filter((l): l is SlotNode => Boolean(l && !mutPaths.has(l.path) && l.location !== 'header'))
  const eligible =
    boundLeaves.length > 0
      ? boundLeaves
      : step.tpl.tree.leaves.filter(
          l =>
            isPatchableLeaf(l) &&
            !mutPaths.has(l.path) &&
            l.location !== 'header' &&
            l.kind === 'scalar' &&
            l.meta?.protocolControl !== true &&
            l.meta?.flightSentinel !== true &&
            isEntityRefSlotValue(l),
        )
  if (eligible.length === 0) return null
  const seeded = plan.factorySeed
    ? eligible.find(l => l.path === plan.factorySeed!.targetSlot)
    : undefined
  const target =
    seeded ??
    (isRest
      ? (eligible.filter(l => l.location === 'path').at(-1) ?? eligible.at(-1))
      : (eligible.find(l => l.location === 'body') ?? eligible.at(-1)))
  const targetValue = target ? scalarVal(target) : null
  if (!target || targetValue === null) return null
  const slotPaths = [
    ...new Set([
      target.path,
      ...step.tpl.tree.leaves
        .filter(
          l =>
            isPatchableLeaf(l) &&
            !mutPaths.has(l.path) &&
            l.location !== 'header' &&
            scalarVal(l) === targetValue,
        )
        .map(l => l.path),
    ]),
  ]
  const isPathOrQuery = slotPaths.some(p => {
    const loc = leafByPath.get(p)?.location
    return loc === 'path' || loc === 'query'
  })
  const segs = (step.fact.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const stem =
    target.location === 'path'
      ? pathStemOf(step, target, targetValue)
      : entityKindStem(slotPropertyKey(target.path))
  const opName = step.tpl.decoded.opId.split(':').at(-1) ?? ''
  const rawHints = [
    ...(plan.factorySeed?.kindHints ?? []),
    stem,
    ...opName.split(/[.,/:]/),
    ...segs.filter(s => s !== targetValue).reverse(),
  ]
  const kindHints = [...new Set(rawHints.map(h => h.trim()).filter(h => h.length >= 2))]
  if (kindHints.length === 0) return null
  return { targetValue, slotPaths, isPathOrQuery, kindHints }
}

type SiblingDispatchOutcome =
  | {
      readonly status: 'sent'
      readonly fact: Readonly<HostExchangeFact>
      readonly control: CompileVariantResult
    }
  | { readonly status: 'no_recipe' }
  | { readonly status: 'mint_failed'; readonly reasonCode: string }

async function mintAndSendSiblingControl(
  ctx: RoundCtx,
  step: TraceStep,
  persona: string,
  target: SiblingTargetPlan,
  idBindings: readonly VariantBinding[],
  upfrontControlBindings: readonly VariantBinding[],
  creds: readonly HopCredentialBinding[],
  nonce: string,
): Promise<SiblingDispatchOutcome | WitnessReplayFailure> {
  const factory = ctx.input.entityFactory
  if (!factory) return { status: 'no_recipe' }
  const transport = async (req: FactorySetupRequest): Promise<FactorySetupResponse> => {
    const wireHeaders: Record<string, string> = { ...req.headers }
    const loggedHeaders: Record<string, string> = { ...req.headers }
    const consumedCreds: string[] = []
    for (const b of creds) {
      const fresh = ctx.sealedHopCreds.get(b.handle)
      if (!fresh) continue
      wireHeaders[b.rawHeaderName] = `${b.prefix}${fresh}${b.suffix}`
      loggedHeaders[b.rawHeaderName] = b.handle
      consumedCreds.push(b.handle)
    }
    const res = await ctx.input.transport({ ...req, headers: wireHeaders, principalId: persona })
    recordRoundExchange(
      ctx.log,
      ctx.input.personas,
      { req: { ...req, headers: loggedHeaders }, res, consumedCreds },
      persona,
    )
    return res
  }
  const mintCanary = (p: string): string =>
    mintTenancyCanaryIntoLedger({ purpose: 'victim_seed', principalId: p }, ctx.input.personas, [])!
      .token
  const planId = `priv_control:${step.fact.exchangeId}:${nonce}`
  let siblingId: string | null = null
  for (const kind of target.kindHints) {
    const out = await factory.mintAndBind(persona, kind, 'victim_seed', planId, {
      transport,
      mintCanary,
    })
    if (out.ok) {
      siblingId = out.handle.entityId
      break
    }
    if (out.reasonCode !== 'no_recipe') {
      const reasonCode = REASON_CODE_RE.test(out.reasonCode) ? out.reasonCode : 'other'
      emitPrivCounter(ctx, `${PRIV_CONTROL_SIBLING_MINT_FAILED_COUNTER}.${reasonCode}`)
      return { status: 'mint_failed', reasonCode }
    }
  }
  if (!siblingId) return { status: 'no_recipe' }
  ctx.input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: PRIV_CONTROL_SIBLING_MINTED_COUNTER,
    oracleId: ctx.input.oracle ?? 'witness_replay',
  })
  const leafByPath = new Map(step.tpl.tree.leaves.map(l => [l.path, l]))
  const targetSet = new Set(target.slotPaths)
  const siblingBindings: VariantBinding[] = [
    ...idBindings.filter(b => !b.slotPath || !targetSet.has(b.slotPath)),
    ...target.slotPaths.map(slotPath => {
      const leaf = leafByPath.get(slotPath)
      const value: SlotValue =
        typeof leaf?.value === 'number' && Number.isFinite(Number(siblingId))
          ? Number(siblingId)
          : siblingId!
      return { slotPath, value }
    }),
    ...upfrontControlBindings.filter(b => !b.slotPath || !targetSet.has(b.slotPath)),
  ]
  const siblingControl = compileWith(step.tpl, siblingBindings)
  const fact = await send(ctx, siblingControl, persona, undefined, creds)
  if (isFailure(fact)) return fact
  return { status: 'sent', fact, control: siblingControl }
}

function isSameTenantPair(ctx: RoundCtx, a: string, b: string): boolean {
  const ta = ctx.input.personas.get(a)?.tenantRef?.trim().toLowerCase() ?? ''
  const tb = ctx.input.personas.get(b)?.tenantRef?.trim().toLowerCase() ?? ''
  return ta !== '' && ta === tb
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
 * C26-W2 disposable twin for a destructive RBAC REST `DELETE`: the privileged persona deletes a fresh
 * `RunEntityFactory`-minted same-tenant sibling (`fixture_priv`) on the exact probe template, never the probe target
 * (`fixture_target`). The host-recorded mint exchange is the kernel's twin attestation (its earliest transcript mention).
 * Without a mintable path/query sibling the control fails closed unsent (`privileged_control_rejected`).
 */
async function sendDisposableTwinDelete(
  input: SendPrivilegedControlInput,
  isRbac: boolean,
): Promise<SendPrivilegedControlResult | WitnessReplayFailure> {
  const { ctx, plan, persona, upfrontControlBindings, salt } = input
  const { step, idBindings, mutationBindings } = salt
  const opKey = step.tpl.operationKey
  const restDelete =
    step.tpl.decoded.transport === 'rest' && step.fact.method.toUpperCase() === 'DELETE'
  const target =
    isRbac && restDelete && ctx.input.entityFactory
      ? findSiblingTarget(step, plan, idBindings, mutationBindings)
      : null
  const reject = (why: string) => {
    emitPrivCounter(ctx, 'priv_control_delete_consumes_target')
    const detail = `privileged control ${opKey} as ${persona} would consume the probe target (same-path delete): ${why}`
    return fail('privileged_control_rejected', detail, opKey)
  }
  if (!target?.isPathOrQuery) return reject('no disposable twin fixture slot')
  const creds = await resolvePrivControlCreds(ctx, plan, step, persona)
  if (isFailure(creds)) return creds
  const args = [idBindings, upfrontControlBindings, creds, salt.nonce] as const
  const sib = await mintAndSendSiblingControl(ctx, step, persona, target, ...args)
  if (isFailure(sib)) return sib
  if (sib.status !== 'sent') return reject(`disposable twin fixture ${sib.status}`)
  if (!isPrivControlOk(step, sib.fact)) return reject(`twin delete HTTP ${sib.fact.status ?? 0}`)
  emitPrivCounter(ctx, 'priv_control_delete_disposable_twin')
  return { fact: sib.fact, control: sib.control, probe: input.probe, resalted: false }
}

/**
 * Send the round's `privileged_control` and verify it succeeded semantically (`2xx` + `outcome === 'ok'`).
 * Attaches the privileged persona's sealed `stepCreds` on every dispatch, isolates non-delete controls onto a
 * `RunEntityFactory`-minted sibling fixture when available or on target collision (409/422/already-consumed), and
 * on a retryable conflict with >= 1 eligible sibling slot recompiles control + probe with paired salts once.
 * `plan.mode === 'delete'` routes to the disposable-twin sibling delete (fail-closed unsent without one).
 */
export async function sendPrivilegedControl(
  input: SendPrivilegedControlInput,
): Promise<SendPrivilegedControlResult | WitnessReplayFailure> {
  const { ctx, plan, persona, upfrontControlBindings, salt: saltBase } = input
  const { step, idBindings, mutationBindings } = saltBase
  const opKey = step.tpl.operationKey
  const isRbac =
    plan.witnessMode === 'rbac_setup_free' ||
    ctx.input.oracle === 'intra_tenant_rbac_bfla' ||
    isSameTenantPair(ctx, plan.victimPersona, plan.terminal.persona)
  if (plan.mode === 'delete') return sendDisposableTwinDelete(input, isRbac)
  const creds = await resolvePrivControlCreds(ctx, plan, step, persona)
  if (isFailure(creds)) return creds
  const siblingTarget =
    !step.tpl.decoded.isReadOperation && ctx.input.entityFactory
      ? findSiblingTarget(step, plan, idBindings, mutationBindings)
      : null
  const upfrontSiblingSafe =
    siblingTarget !== null &&
    (!isRbac || (step.tpl.decoded.transport === 'rest' && !siblingTarget.isPathOrQuery))
  let triedSibling = false
  if (upfrontSiblingSafe) {
    triedSibling = true
    const sib = await mintAndSendSiblingControl(
      ctx,
      step,
      persona,
      siblingTarget,
      idBindings,
      upfrontControlBindings,
      creds,
      saltBase.nonce,
    )
    if (isFailure(sib)) return sib
    if (sib.status === 'sent') {
      if (isPrivControlOk(step, sib.fact)) {
        return {
          fact: sib.fact,
          control: sib.control,
          probe: input.probe,
          resalted: false,
        }
      }
      const sibFacts = {
        opKey,
        persona,
        step,
        fact: sib.fact,
        mutationCount: mutationBindings.length,
      }
      return fail('privileged_control_rejected', rejectionDetail(sibFacts, 'non_retryable'), opKey)
    }
  }
  const first = await send(ctx, input.control, persona, undefined, creds)
  if (isFailure(first)) return first
  if (isPrivControlOk(step, first)) {
    return { fact: first, control: input.control, probe: input.probe, resalted: false }
  }
  if (
    !triedSibling &&
    siblingTarget !== null &&
    !step.tpl.decoded.isReadOperation &&
    isPrivControlCollision(step, first)
  ) {
    const sib = await mintAndSendSiblingControl(
      ctx,
      step,
      persona,
      siblingTarget,
      idBindings,
      upfrontControlBindings,
      creds,
      saltBase.nonce,
    )
    if (isFailure(sib)) return sib
    if (sib.status === 'sent') {
      if (isPrivControlOk(step, sib.fact)) {
        return {
          fact: sib.fact,
          control: sib.control,
          probe: input.probe,
          resalted: false,
        }
      }
      if (!isRetryableSetupConflict(step, sib.fact)) {
        const sibFacts = {
          opKey,
          persona,
          step,
          fact: sib.fact,
          mutationCount: mutationBindings.length,
        }
        return fail(
          'privileged_control_rejected',
          rejectionDetail(sibFacts, 'non_retryable'),
          opKey,
        )
      }
    }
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
    const sent = await send(ctx, retryControl, persona, undefined, creds)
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
