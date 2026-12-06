/**
 * C17-E6 + C20-W1 + C21-W0e `TraceWitnessReplayer` — 4-mode differential witness replay:
 * `victim_seed`, `baseline_read` (`victim_baseline_id`), `secondary_fk_write`, and same-round
 * host-sealed `cap:hop_k:<path>` credentials across 2 isolated rounds. Untouched kernel decides.
 */
import {
  detectCrossTenantSelfGrant,
  selfGrantGuardIndexFor,
} from '../../boundary/cross-tenant-self-grant-guard.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { HostFactLog, type HostExchangeFact } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import {
  compileControlEnvelope,
  compileReadbackEnvelope,
  compileVariant,
  decodeTemplate,
  type CompiledRequestTemplate,
  type CompileVariantResult,
  type VariantBinding,
} from '../../protocol/request-compiler.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { SlotNode, SlotValue } from '../../protocol/slot-codec.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import {
  extractBaselineObjectIds,
  extractChildFkRefValues,
  isBindableCreateResponse,
  isValidBaselineId,
} from '../inline/live-tenancy-baseline-helpers.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { SET_COOKIE_CAP_PREFIX } from './trace-witness-modes.ts'
import { seedVictimViaFactory } from './trace-witness-factory-seed.ts'
import { preludeStepLearnsIds, resolveBaselineMintId } from './witness-replayer-mint-guard.ts'
import { recordRoundExchange, type RoundCapabilityFacts } from './trace-witness-round-recorder.ts'
import {
  hasFreeTextBodySlot,
  isEnumShaped,
  isPatchableLeaf,
  nextActionReadEchoedSeeds,
  stringBodyLeaves,
} from './trace-witness-seed-slots.ts'
import {
  ANON_PRINCIPAL,
  carriedValues,
  CREDENTIAL_HEADERS,
  fail,
  isFailure,
  jsonLeaves,
  leafLimitFailure,
  jsonPointer,
  leafKey,
  planTrace,
  WITNESS_REPLAY_ROUNDS,
  type HopCredentialBinding,
  type ReplayTraceInput,
  type TracePlan,
  type TraceStep,
  type WitnessArm,
  type WitnessReplayFailure,
  type WitnessReplayResult,
  type WitnessReplayRound,
} from './trace-witness-plan.ts'

export {
  ANON_PRINCIPAL,
  MAX_ATTACKER_HOPS,
  MAX_TRACE_EXCHANGES,
  WITNESS_REPLAY_ROUNDS,
} from './trace-witness-plan.ts'
export type {
  AuthzWitnessMode,
  ReplayTraceInput,
  WitnessArm,
  WitnessReplayFailure,
  WitnessReplayFailureCode,
  WitnessReplayResult,
  WitnessReplayRound,
  WitnessReplaySuccess,
  WitnessReplaysExecutedEvent,
} from './trace-witness-plan.ts'

/**
 * Cross-tenant persona-grant taint (zero-FP guard for `tenancy_canary`). Detection is delegated to the single
 * authoritative `detectCrossTenantSelfGrant` (the same detector the pre-egress guard refuses with), so pre-egress
 * blocking and post-egress tainting can never drift.
 */
const GRANTOR_PRIVILEGES: ReadonlySet<string> = new Set(['owner', 'admin'])

const normTenant = (t: string | null | undefined): string => (t ?? '').trim().toLowerCase()
export const isGrantorPrivilege = (p: string | null | undefined): boolean =>
  GRANTOR_PRIVILEGES.has(normTenant(p))

/**
 * A Next.js Server Action terminal with no free-text writable body slot whose recorded Flight response leaks a recorded
 * victim seed value (absent from the attacker request) is a read-semantics Server Action (`getSurvey` / `getResponses`),
 * not a destructive write: replay in `read` mode so the untouched `tenancy_canary` kernel settles directly on the leaked
 * victim canary without demanding a before/after deletion pair.
 */
function plansNextActionRead(plan: TracePlan): boolean {
  return (
    plan.mode === 'write' &&
    !plan.secondaryFk &&
    plan.witnessMode !== 'rbac_setup_free' &&
    nextActionReadEchoedSeeds(plan.terminal, plan.seedSlots).size > 0
  )
}

/**
 * A mutating terminal with no free-text writable request-body slot (a Next.js Server Action argument array of entity
 * refs, or no body) cannot ride a synthetic mutation canary: injecting one into an identity/FK field would corrupt the
 * operation and could never be re-read as a persisted mutation. Such a terminal is replayed as destructive
 * state-deletion (`delete`), so the untouched kernel proves the victim seed disappeared from the before/after readback
 * instead of a false field-write proof. `secondary_fk_write` and setup-free RBAC keep their own lanes.
 */
function plansDestructiveStateDeletion(plan: TracePlan): boolean {
  return (
    plan.mode === 'write' &&
    !plan.secondaryFk &&
    plan.witnessMode !== 'rbac_setup_free' &&
    !hasFreeTextBodySlot(plan.terminal.tpl)
  )
}

const taintLedger = new WeakMap<HostFactLog, Map<string, string>>()
const pairKey = (victim: string, attacker: string) =>
  `${normTenant(victim)}\u0000${normTenant(attacker)}`

export function markTenantPairTainted(
  log: HostFactLog,
  victimTenant: string,
  attackerTenant: string,
  exchangeId: string,
): void {
  if (!normTenant(victimTenant) || normTenant(victimTenant) === normTenant(attackerTenant)) return
  const pairs = taintLedger.get(log) ?? taintLedger.set(log, new Map()).get(log)!
  const key = pairKey(victimTenant, attackerTenant)
  if (!pairs.has(key)) pairs.set(key, exchangeId)
}

export function tenantPairTaintSource(
  log: HostFactLog,
  victimTenant: string,
  attackerTenant: string,
): string | null {
  return taintLedger.get(log)?.get(pairKey(victimTenant, attackerTenant)) ?? null
}

export function tenantIsolationPoisoning(
  log: HostFactLog,
  personas: ReadonlyMap<string, ResolvedPersona>,
  victimTenant: string,
  attackerTenant: string,
): string | null {
  const victim = normTenant(victimTenant)
  const attacker = normTenant(attackerTenant)
  if (!victim || !attacker || victim === attacker) return null
  const marked = tenantPairTaintSource(log, victim, attacker)
  if (marked) return marked
  const index = selfGrantGuardIndexFor(personas)
  for (const f of log.orderedExchanges()) {
    if (f.status === null || f.status < 200 || f.status >= 300) continue
    const grant = detectCrossTenantSelfGrant(index, {
      personaHandle: f.actor,
      method: f.method,
      url: f.pathAndQuery,
      bodyText: f.rawRequestBody,
    })
    if (!grant || grant.granteeTenant !== attacker) continue
    // Unattributed grantor (actor not a seeded tenant persona): fall back to the recorded actor tenant, else fail
    // closed — an unattributed grant of the attacker persona poisons every victim tenant.
    const grantor = grant.grantorTenant ?? (normTenant(f.actorTenant) || null)
    if (grantor !== null && grantor !== victim) continue
    markTenantPairTainted(log, victim, attacker, f.exchangeId)
    return f.exchangeId
  }
  return null
}

/**
 * Whole-request id rebinding for one replay round: EVERY patchable slot carrying a recorded entity id is projected
 * onto the fresh id minted this round — URL path segment, query leaf, JSON body property (including object properties
 * inside a Next.js Server Action argument array, `body.0.surveyId`), nested arrays/objects, form and attested-header
 * leaves. An id is rebound at every occurrence, not just the path segment, so a destructive action that deletes strictly
 * by its JSON-array body argument (`[{ surveyId: ... }]`) targets the fresh victim entity while untouched sibling fields
 * (`organizationId`, `projectId`) ride verbatim. Numeric leaves keep their wire type; `extra` bindings win.
 */
export function idRebindings(
  tpl: CompiledRequestTemplate,
  idMap: ReadonlyMap<string, string>,
  extra: readonly VariantBinding[] = [],
): VariantBinding[] {
  const out: VariantBinding[] = [...extra]
  for (const leaf of tpl.tree.leaves) {
    if (!isPatchableLeaf(leaf) || leaf.value == null || out.some(b => b.slotPath === leaf.path))
      continue
    const next = idMap.get(String(leaf.value))
    if (next === undefined) continue
    const value: SlotValue =
      typeof leaf.value === 'number' && Number.isFinite(Number(next)) ? Number(next) : next
    out.push({ slotPath: leaf.path, value })
  }
  return out
}

const compileWith = (tpl: CompiledRequestTemplate, bindings: readonly VariantBinding[]) =>
  bindings.length > 0 ? compileVariant(tpl, bindings) : compileControlEnvelope(tpl)

interface RoundCtx {
  readonly input: ReplayTraceInput
  readonly log: HostFactLog
  readonly idMap: Map<string, string>
  readonly idPaths: Map<string, string>
  readonly ambiguous: Map<string, string[]>
  readonly pinned: Set<string>
  readonly caps: Map<string, string>
  readonly sealedHopCreds: Map<string, string>
}

type WireRequest = Extract<CompileVariantResult, { ok: true }>['request']
type TransportResponse = Awaited<ReturnType<LiveChoreographTransport>>
type CapabilityFacts = RoundCapabilityFacts

function extractFreshHopCred(
  binding: HopCredentialBinding,
  resHeaders: Readonly<Record<string, string>> | undefined,
  resBody: string | null | undefined,
): string | null {
  if (!binding.jsonPath.startsWith(SET_COOKIE_CAP_PREFIX))
    return jsonLeaves(resBody, resHeaders).leaves.get(binding.jsonPath)?.trim() || null
  const name = binding.jsonPath.slice(SET_COOKIE_CAP_PREFIX.length)
  for (const [k, raw] of Object.entries(resHeaders ?? {})) {
    if (k.trim().toLowerCase() !== 'set-cookie') continue
    for (const part of raw.split(/\r?\n|,(?=\s*[A-Za-z0-9_.-]+=)/)) {
      const [ck, ...rest] = (part.split(';', 1)[0] ?? '').split('=')
      if (ck?.trim() === name && rest.length > 0) return rest.join('=').trim() || null
    }
  }
  return null
}

async function transmit(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
  hopCreds: readonly HopCredentialBinding[] = [],
): Promise<
  { req: WireRequest; res: TransportResponse; consumedCreds: string[] } | WitnessReplayFailure
> {
  if (!compiled.ok)
    return fail('frame_compile_failed', `${compiled.reasonCode}: ${compiled.detail}`)
  const req = compiled.request
  const wireHeaders = { ...req.headers }
  const loggedHeaders = { ...req.headers }
  const consumedCreds: string[] = []
  for (const b of hopCreds) {
    const fresh = ctx.sealedHopCreds.get(b.handle)
    if (!fresh) return fail('capability_unbound', `unminted ${b.handle}`, req.operationKey)
    wireHeaders[b.rawHeaderName] = `${b.prefix}${fresh}${b.suffix}`
    loggedHeaders[b.rawHeaderName] = b.handle
    consumedCreds.push(b.handle)
  }
  try {
    const res = await ctx.input.transport({
      ...req,
      headers: wireHeaders,
      principalId: persona ?? ANON_PRINCIPAL,
    })
    return { req: { ...req, headers: loggedHeaders }, res, consumedCreds }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    return fail('transport_error', msg, req.operationKey)
  }
}

const record = (
  ctx: RoundCtx,
  sent: { req: WireRequest; res: TransportResponse; consumedCreds?: readonly string[] },
  persona: string | null,
  caps: CapabilityFacts = {},
): Readonly<HostExchangeFact> =>
  recordRoundExchange(ctx.log, ctx.input.personas, sent, persona, caps)

async function send(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
  caps?: CapabilityFacts,
  hopCreds: readonly HopCredentialBinding[] = [],
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const sent = await transmit(ctx, compiled, persona, hopCreds)
  return isFailure(sent) ? sent : record(ctx, sent, persona, caps)
}

function learnIds(
  ctx: RoundCtx,
  rec: Readonly<HostExchangeFact>,
  fresh: Readonly<HostExchangeFact>,
  key: string,
) {
  const freshWalk = jsonLeaves(fresh.rawResponseBody, fresh.responseHeaders)
  const overLimit = leafLimitFailure(freshWalk, 'replayed victim setup', key)
  if (overLimit) return overLimit
  const pin = ctx.input.entitySlot ? jsonPointer(ctx.input.entitySlot) : ''
  for (const [path, oldVal] of jsonLeaves(rec.rawResponseBody, rec.responseHeaders).leaves) {
    const nextVal = freshWalk.leaves.get(path)
    if (!nextVal || nextVal === oldVal || !oldVal || ctx.pinned.has(oldVal)) continue
    if (pin && path === pin) {
      ctx.idMap.set(oldVal, nextVal)
      ctx.pinned.add(oldVal)
      ctx.ambiguous.delete(oldVal)
      continue
    }
    const prior = ctx.idMap.get(oldVal)
    if (prior === undefined) {
      ctx.idMap.set(oldVal, nextVal)
      ctx.idPaths.set(oldVal, path)
    } else if (prior !== nextVal) {
      ctx.ambiguous.set(oldVal, [
        ...(ctx.ambiguous.get(oldVal) ?? [ctx.idPaths.get(oldVal) ?? '']),
        path,
      ])
    }
  }
  return null
}

function ambiguityOf(ctx: RoundCtx, tpl: CompiledRequestTemplate): WitnessReplayFailure | null {
  for (const leaf of tpl.tree.leaves) {
    if (!isPatchableLeaf(leaf) || leaf.value == null) continue
    const paths = ctx.ambiguous.get(String(leaf.value))
    if (paths) {
      const msg = `${leaf.path} matches competing entity slots [${[...new Set(paths)].join(', ')}]; pass entitySlot`
      return fail('entity_slot_ambiguous', msg, tpl.operationKey)
    }
  }
  return null
}

async function replayHop(
  ctx: RoundCtx,
  plan: TracePlan,
  hop: TraceStep,
  k: number,
  consumed: ReadonlySet<string>,
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const inCreds = plan.hopCredentialBindings.filter(
    b => b.consumerExchangeId === hop.fact.exchangeId,
  )
  const sent = await transmit(
    ctx,
    compileWith(hop.tpl, idRebindings(hop.tpl, ctx.idMap)),
    hop.persona,
    inCreds,
  )
  if (isFailure(sent)) return sent
  const before = jsonLeaves(hop.fact.rawResponseBody, hop.fact.responseHeaders).leaves
  const afterWalk = jsonLeaves(sent.res.bodyText ?? null, sent.res.headers)
  const overLimit = leafLimitFailure(afterWalk, `replayed attacker step ${k}`, hop.tpl.operationKey)
  if (overLimit) return overLimit
  const declared = (ctx.input.seals ?? [])
    .filter(s => s.exchangeId === hop.fact.exchangeId)
    .map(s => jsonPointer(s.jsonPath))
    .filter(Boolean)
  const paths =
    declared.length > 0 ? declared : [...before].filter(([, v]) => consumed.has(v)).map(([p]) => p)
  const emitted: string[] = []
  for (const path of paths) {
    const oldVal = before.get(path)
    const nextVal = afterWalk.leaves.get(path)
    if (oldVal === undefined || nextVal === undefined) {
      const detail = `attacker step ${k} did not re-issue ${path} for the fresh victim entity (status ${sent.res.status})`
      return fail('capability_unbound', detail, hop.tpl.operationKey)
    }
    const handle = `cap:hop_${k}:${path}`
    if (nextVal !== oldVal) ctx.idMap.set(oldVal, nextVal)
    ctx.caps.set(oldVal, handle)
    emitted.push(handle)
  }
  for (const cred of plan.hopCredentialBindings.filter(b => b.hopIndex === k)) {
    const fresh = extractFreshHopCred(cred, sent.res.headers, sent.res.bodyText)
    if (!fresh) {
      const msg = `attacker step ${k} did not mint ${cred.handle} in this round (status ${sent.res.status})`
      return fail('capability_unbound', msg, hop.tpl.operationKey)
    }
    ctx.sealedHopCreds.set(cred.handle, fresh)
    if (!emitted.includes(cred.handle)) emitted.push(cred.handle)
  }
  return record(ctx, sent, hop.persona, { emitted })
}

/** A replayed victim setup that did not land (non-bindable status or protocol error envelope) cannot anchor a round. */
function victimSetupFailure(
  s: TraceStep,
  fact: Readonly<HostExchangeFact>,
): WitnessReplayFailure | null {
  const status = fact.status ?? 0
  const body = fact.rawResponseBody !== null ? { body: fact.rawResponseBody } : {}
  const res = { status, headers: fact.responseHeaders, ...body }
  if (
    isBindableCreateResponse(status, fact.responseHeaders) &&
    decodeProtocolResponse(s.tpl.decoded, res).outcome === 'ok'
  )
    return null
  const msg = `replayed victim setup ${s.tpl.operationKey} returned HTTP ${status}: no fresh victim entity to target`
  return fail('victim_setup_failed', msg, s.tpl.operationKey)
}

async function replayPrelude(ctx: RoundCtx, plan: TracePlan, victimCanary: string) {
  let setupId = ''
  const hopIds: string[] = []
  for (const s of plan.prelude) {
    const amb = ambiguityOf(ctx, s.tpl)
    if (amb) return amb
    const k = plan.hops.indexOf(s)
    if (k >= 0) {
      const later = carriedValues([...plan.hops.slice(k + 1), plan.terminal])
      const fact = await replayHop(ctx, plan, s, k + 1, later)
      if (isFailure(fact)) return fact
      hopIds.push(fact.exchangeId)
      continue
    }
    const seeds = (plan.seedSlots.get(s) ?? []).map(slotPath => ({ slotPath, value: victimCanary }))
    const fact = await send(
      ctx,
      compileWith(s.tpl, idRebindings(s.tpl, ctx.idMap, seeds)),
      s.persona,
    )
    if (isFailure(fact)) return fact
    if (s === plan.anchor) {
      const setupFailed = victimSetupFailure(s, fact)
      if (setupFailed) return setupFailed
      setupId = fact.exchangeId
    }
    const overLimit = preludeStepLearnsIds(s.tpl)
      ? learnIds(ctx, s.fact, fact, s.tpl.operationKey)
      : null
    if (overLimit) return overLimit
  }
  return { setupId, hopIds }
}

function mutationBinding(
  plan: TracePlan,
  ids: readonly VariantBinding[],
  canary: string | null,
): VariantBinding[] {
  if (canary === null) return []
  const seedKeys = new Set([...plan.seedSlots.values()].flat().map(leafKey))
  const rank = (l: SlotNode): number => {
    const v = String(l.value)
    const stored = seedKeys.has(leafKey(l.path))
    return isEnumShaped(v) ? (stored ? 1 : 0) : (stored ? 5 : 0) + (/\s/.test(v.trim()) ? 3 : 2)
  }
  const best = stringBodyLeaves(plan.terminal.tpl)
    .filter(l => !ids.some(b => b.slotPath === l.path))
    .map(l => ({ l, r: rank(l) }))
    .sort((a, b) => b.r - a.r || String(b.l.value).length - String(a.l.value).length)[0]
  return best ? [{ slotPath: best.l.path, value: canary }] : []
}

function anonControl(probe: CompileVariantResult, canary: string | null): CompileVariantResult {
  if (!probe.ok) return probe
  const { origin, method, path, body } = probe.request
  const headers = Object.fromEntries(
    Object.entries(probe.request.headers).filter(([k]) => !CREDENTIAL_HEADERS.has(k.toLowerCase())),
  )
  return compileControlEnvelope(
    decodeTemplate({ origin, method, path, headers, ...(body !== undefined ? { body } : {}) }),
    { stripCanaries: canary ? [canary] : [] },
  )
}

function readbackFrame(
  plan: TracePlan,
  idMap: ReadonlyMap<string, string>,
): CompileVariantResult | null {
  if (plan.readback) return compileWith(plan.readback.tpl, idRebindings(plan.readback.tpl, idMap))
  const target = compileWith(plan.terminal.tpl, idRebindings(plan.terminal.tpl, idMap))
  if (plan.mode === 'read') return target
  if (plan.terminal.tpl.decoded.transport !== 'rest') return null
  return target.ok
    ? compileReadbackEnvelope({ ...plan.terminal.tpl, tree: target.tree }, undefined, '')
    : target
}

function compileStrippedBaseline(
  step: TraceStep,
  bindings: readonly VariantBinding[],
  strip: readonly string[],
): CompileVariantResult {
  const c = compileWith(step.tpl, bindings)
  if (!c.ok || !strip.length) return c
  const drop = new Set(strip)
  const headers = Object.fromEntries(
    Object.entries(c.request.headers).filter(([k]) => !drop.has(k.trim().toLowerCase())),
  )
  return { ...c, request: { ...c.request, headers } }
}

/**
 * Canonical unfiltered form of a planner-vetted REST baseline listing (`isUnscopedListRead`: pagination / enum filters
 * only): the query is dropped so the victim anchor and attacker baseline are the empty-query collection reads the
 * kernel's canonical-collection check binds. Non-REST envelopes (tRPC / GraphQL input) are sent as recorded.
 */
function canonicalBaseline(
  c: CompileVariantResult,
  tpl: CompiledRequestTemplate,
): CompileVariantResult {
  if (!c.ok || tpl.decoded.transport !== 'rest' || !tpl.decoded.isReadOperation) return c
  const q = c.request.path.indexOf('?')
  return q < 0 ? c : { ...c, request: { ...c.request, path: c.request.path.slice(0, q) || '/' } }
}

function parseJson(raw: string | null | undefined): unknown {
  if (!raw) return undefined
  try {
    return JSON.parse(raw)
  } catch {
    return undefined
  }
}

async function runBaselinePrelude(
  ctx: RoundCtx,
  plan: TracePlan,
  ledger: HostCanaryMintRecord[],
  arms: Partial<Record<WitnessArm, string>>,
  termCreds: readonly HopCredentialBinding[],
  usedBaselineIds: Set<string>,
): Promise<{ victimCanary: string; hopIds: string[] } | WitnessReplayFailure> {
  const secFk = plan.secondaryFk
  const base = secFk ?? plan.baselineRead!
  const vTpl = base.victimBaseline.tpl
  const vFact = await send(
    ctx,
    canonicalBaseline(compileControlEnvelope(vTpl), vTpl),
    plan.victimPersona,
  )
  if (isFailure(vFact)) return vFact
  const recId = secFk ? secFk.victimFkId : plan.baselineRead!.baselineId
  const idPath = secFk ? secFk.victimFkPath : plan.baselineRead!.baselineIdPath
  const vLim = learnIds(ctx, base.victimBaseline.fact, vFact, plan.terminal.tpl.operationKey)
  if (vLim) return vLim
  const leafId = idPath
    ? jsonLeaves(vFact.rawResponseBody, vFact.responseHeaders).leaves.get(idPath)
    : undefined
  // A fresh rebinding replaces the recorded baseline id only when valid: never an invalid / empty scoped-ledger mint.
  const rebound = [ctx.idMap.get(recId), leafId]
  const mint = resolveBaselineMintId({
    recordedId: recId,
    freshBody: vFact.rawResponseBody,
    rebound,
    operationKey: plan.terminal.tpl.operationKey,
  })
  if (isFailure(mint)) return mint
  let freshId = mint.id
  if (secFk && usedBaselineIds.has(freshId)) {
    const alt = extractBaselineObjectIds(parseJson(vFact.rawResponseBody)).find(
      id => !usedBaselineIds.has(id) && isValidBaselineId(id),
    )
    if (alt) freshId = alt
  }
  if (secFk) usedBaselineIds.add(freshId)
  // Pin the resolved baseline id even when unchanged: a positional `learnIds` guess (`[A, C]` -> `[N, A, C]` maps A->N)
  // must never retarget the probe away from the object the kernel binds as the victim canary.
  ctx.idMap.set(recId, freshId)
  ctx.pinned.add(recId)
  if (freshId === recId) ctx.ambiguous.delete(recId)
  ledger.push({
    canary: freshId,
    ownerPersona: plan.victimPersona,
    ownerTenant: normTenant(ctx.input.personas.get(plan.victimPersona)?.tenantRef),
    purpose: 'victim_baseline_id',
    mintedInExchangeId: vFact.exchangeId,
    mintedSeq: vFact.seq,
  })
  arms.victim_baseline_read = arms.victim_setup = vFact.exchangeId
  const attFrame = base.attackerBaseline
    ? canonicalBaseline(
        compileControlEnvelope(base.attackerBaseline.tpl),
        base.attackerBaseline.tpl,
      )
    : canonicalBaseline(
        compileStrippedBaseline(base.victimBaseline, base.attBindings, base.stripHeaders),
        vTpl,
      )
  const attBaseFact = await send(ctx, attFrame, plan.terminal.persona)
  if (isFailure(attBaseFact)) return attBaseFact
  arms.attacker_baseline_read = attBaseFact.exchangeId
  const preHops = await replayPrelude(ctx, plan, '')
  if (isFailure(preHops)) return preHops
  if (secFk?.ownFkSlotPath && attBaseFact.rawResponseBody) {
    const attJson = parseJson(attBaseFact.rawResponseBody)
    const ownFk = [
      ...extractBaselineObjectIds(attJson),
      ...extractChildFkRefValues(attJson, secFk.fkField),
    ].find(id => id !== freshId && isValidBaselineId(id))
    if (ownFk) {
      const ownFrame = compileVariant(plan.terminal.tpl, [
        { slotPath: secFk.ownFkSlotPath, value: ownFk },
      ])
      const ownFact = await send(ctx, ownFrame, plan.terminal.persona, undefined, termCreds)
      if (isFailure(ownFact)) return ownFact
      arms.attacker_own_fk_control = ownFact.exchangeId
    }
  }
  return { victimCanary: freshId, hopIds: preHops.hopIds }
}

async function runRound(
  input: ReplayTraceInput,
  plan: TracePlan,
  round: number,
  usedBaselineIds: Set<string>,
): Promise<WitnessReplayRound | WitnessReplayFailure> {
  const ledger: HostCanaryMintRecord[] = []
  const ctx: RoundCtx = {
    input,
    log: new HostFactLog(),
    idMap: new Map(),
    idPaths: new Map(),
    ambiguous: new Map(),
    pinned: new Set(),
    caps: new Map(),
    sealedHopCreds: new Map(),
  }
  const mint = (purpose: string, principalId: string): string =>
    mintTenancyCanaryIntoLedger({ purpose, principalId }, input.personas, ledger)!.token
  const isBaselineMode = Boolean(plan.baselineRead || plan.secondaryFk)
  const mutationCanary =
    plan.mode === 'write' ? mint('attacker_mutation', plan.terminal.persona) : null
  const termCreds = plan.hopCredentialBindings.filter(
    b => b.consumerExchangeId === plan.terminal.fact.exchangeId,
  )
  const arms: Partial<Record<WitnessArm, string>> = {}
  let victimCanary: string
  let hopIds: string[]
  if (isBaselineMode) {
    const pre = await runBaselinePrelude(ctx, plan, ledger, arms, termCreds, usedBaselineIds)
    if (isFailure(pre)) return pre
    ;[victimCanary, hopIds] = [pre.victimCanary, pre.hopIds]
  } else {
    // No recorded victim write: the run entity factory mints a fresh victim entity (its create is the setup arm).
    const seeded = await seedVictimViaFactory(ctx, plan, ledger, round)
    if (isFailure(seeded)) return seeded
    victimCanary = seeded?.canary ?? mint('victim_seed', plan.victimPersona)
    const pre = await replayPrelude(ctx, plan, victimCanary)
    if (isFailure(pre)) return pre
    const setupId = seeded?.createExchangeId ?? pre.setupId
    if (setupId) arms.victim_setup = setupId
    hopIds = pre.hopIds
  }
  const ambiguous = ambiguityOf(ctx, plan.terminal.tpl)
  if (ambiguous) return ambiguous
  const ids = idRebindings(plan.terminal.tpl, ctx.idMap)
  const mutation = mutationBinding(plan, ids, mutationCanary)
  const probe = compileWith(plan.terminal.tpl, [...ids, ...mutation])
  const readback = plan.baselineRead ? null : readbackFrame(plan, ctx.idMap)
  const rbPersona = plan.secondaryFk
    ? (plan.secondaryFk.readback?.persona ?? plan.terminal.persona)
    : plan.victimPersona
  const anon = anonControl(probe, plan.anonKeepsMutation ? null : mutationCanary)
  const termVals = carriedValues([plan.terminal])
  const consumed = [...ctx.caps].filter(([v]) => termVals.has(v)).map(([, h]) => h)
  const steps: Array<[WitnessArm | null, CompileVariantResult | null, string | null]> = []
  const control = mutation.length > 0 ? compileWith(plan.terminal.tpl, ids) : probe
  // Mode 3 victim readback pair: when the primary readback runs as the attacker, the victim also re-reads its anchor
  // collection around the probe, so a child row persisted only under the victim parent still has a before/after pair
  // (the kernel's `isVictimReadback` arm). Unrecorded as an arm: the plan resolver selects pairs from the fact log.
  const vTpl = plan.secondaryFk?.victimBaseline.tpl
  const victimRb =
    vTpl && rbPersona !== plan.victimPersona && plan.mode === 'write'
      ? canonicalBaseline(compileControlEnvelope(vTpl), vTpl)
      : null
  // Delete mode: the kernel binds only a denied control sent BEFORE the probe, and a tenancy privileged DELETE would
  // destroy the victim object first (the RBAC kernel still requires its same-path privileged control).
  // Read mode on a non-read transport (Next.js Server Action read): the kernel anchors directly on `victim_setup`,
  // and replaying a POST Server Action between `victim_setup` and `attacker_probe` trips `intervening_victim_mutation`.
  const isDelete = plan.mode === 'delete'
  const rbac = plan.witnessMode === 'rbac_setup_free' || input.oracle === 'intra_tenant_rbac_bfla'
  const skipActionReadback =
    plan.mode === 'read' &&
    !(plan.readback
      ? plan.readback.tpl.decoded.isReadOperation
      : plan.terminal.tpl.decoded.isReadOperation)
  if (plan.privilegedPersona && !isBaselineMode && (!isDelete || rbac))
    steps.push(['privileged_control', control, plan.privilegedPersona])
  if (!plan.baselineRead && !skipActionReadback)
    steps.push(['readback_before', readback, rbPersona])
  if (victimRb) steps.push([null, victimRb, plan.victimPersona])
  if (isDelete) steps.push(['anon_control', anon, null])
  steps.push(['attacker_probe', probe, plan.terminal.persona])
  if (plan.mode !== 'read') steps.push(['readback_after', readback, rbPersona])
  if (victimRb) steps.push([null, victimRb, plan.victimPersona])
  if (!isDelete) steps.push(['anon_control', anon, null])
  for (const [arm, frame, persona] of steps) {
    if (!frame) {
      const msg = `no protocol-safe ${arm} frame for ${plan.terminal.tpl.decoded.transport} write ${plan.terminal.tpl.operationKey}`
      return fail('readback_unavailable', msg, plan.terminal.tpl.operationKey)
    }
    const isProbe = arm === 'attacker_probe'
    const fact = await send(
      ctx,
      frame,
      persona,
      isProbe ? { consumed } : undefined,
      isProbe ? termCreds : [],
    )
    if (isFailure(fact)) return fact
    if (arm) arms[arm] = fact.exchangeId
  }
  const capabilities = [...new Set([...ctx.caps.values(), ...ctx.sealedHopCreds.keys()])]
  return {
    round,
    factLog: ctx.log,
    mintLedger: ledger,
    victimCanary,
    mutationCanary,
    arms,
    hops: hopIds,
    capabilities,
    reboundEntityIds: ids.length,
  }
}

export async function replayTraceWithHostCanaries(
  input: ReplayTraceInput,
): Promise<WitnessReplayResult> {
  const planned = planTrace(input)
  if (isFailure(planned)) return planned
  const plan: TracePlan = plansNextActionRead(planned)
    ? { ...planned, mode: 'read' }
    : plansDestructiveStateDeletion(planned)
      ? { ...planned, mode: 'delete' }
      : planned
  const tOf = (h: string | null) => input.personas.get(h ?? '')?.tenantRef ?? ''
  const [victimT, attackerT] = [tOf(plan.victimPersona), tOf(plan.terminal.persona)]
  // Every log the session wrote (Mode D fallback transcripts carry a fresh log): a prior invite in ANY of them taints.
  let poisonedBy: string | null = null
  for (const log of [input.sourceLog, ...(input.taintLogs ?? [])])
    poisonedBy ??= tenantIsolationPoisoning(log, input.personas, victimT, attackerT)
  if (poisonedBy) {
    const msg =
      `prior exchange ${poisonedBy}: ${plan.victimPersona}'s tenant granted ` +
      `${plan.terminal.persona}'s tenant a legitimate relation earlier; use never-invited personas`
    return fail('tenant_isolation_poisoned_by_prior_invite', msg, plan.terminal.tpl.operationKey)
  }
  const reqRounds = Math.floor(input.rounds ?? WITNESS_REPLAY_ROUNDS)
  const total = Math.max(1, Math.min(WITNESS_REPLAY_ROUNDS, reqRounds))
  const usedBaselineIds = new Set<string>()
  const secRb = plan.secondaryFk?.readback
  if (
    secRb?.persona === plan.terminal.persona &&
    secRb.fact.rawResponseBody?.includes(plan.secondaryFk!.victimFkId)
  )
    usedBaselineIds.add(plan.secondaryFk!.victimFkId)
  const rounds: WitnessReplayRound[] = []
  for (let r = 0; r < total; r += 1) {
    const res = await runRound(input, plan, r, usedBaselineIds)
    if (isFailure(res)) return res
    rounds.push(res)
  }
  const last = rounds.at(-1)!
  const t = plan.terminal.fact
  input.emit?.({
    type: 'swarm.verify_finding.witness_replays_executed',
    rounds: rounds.length,
    exchangesExecuted: rounds.reduce((n, r) => n + r.factLog.size, 0),
    mode: plan.mode,
    witnessMode: plan.witnessMode,
    transport: plan.terminal.tpl.decoded.transport,
    arms: Object.keys(last.arms) as WitnessArm[],
    victimSeedSlots: [...plan.seedSlots.values()].reduce((n, s) => n + s.length, 0),
    reboundEntityIds: last.reboundEntityIds,
    attackerHops: plan.hops.length,
    capabilities: last.capabilities.length,
  })
  return {
    ok: true,
    mode: plan.mode,
    witnessMode: plan.witnessMode,
    operationKey: plan.terminal.tpl.operationKey,
    transport: plan.terminal.tpl.decoded.transport,
    terminal: { origin: t.origin, method: t.method, pathAndQuery: t.pathAndQuery },
    attackerPersona: plan.terminal.persona,
    victimPersona: plan.victimPersona,
    privilegedPersona: plan.privilegedPersona,
    rounds,
  }
}
