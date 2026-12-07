/**
 * Mode 3 (`secondary_fk_write`) round isolation & FK lifecycle (strictly non-kernel, zero word lists):
 *   1. `collectPollutedSecondaryFkIds`: harvests exploration-polluted FK ids (RSC HTML readbacks, 2xx terminal,
 *      prior same-op attacker writes, and attacker reads in `sourceLog`);
 *   2. `findVictimFkCreateStep` + `mintFreshVictimFkPreAnchor`: pre-anchor (`seq < anchor.seq`) fresh victim FK
 *      minting when static baseline ids are exhausted (recorded victim create via `replaySetupWithRecovery`, else
 *      `entityFactory` fallback into a discard mint ledger, bounded by `maxSecondaryFkVictimMintsPerRound`);
 *   3. `findAttackerCleanupDeleteTemplate` + `cleanupAttackerCreatedRecords`: provenance-bound housekeeping of ONLY
 *      attacker-owned records minted by our own `terminal` / `attacker_probe`, executed strictly outside every round's
 *      `HostFactLog` and bounded by `maxSecondaryFkCleanupDeletesPerReplay`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { BROKER_OWNED_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  decodeTemplate,
  type CompiledRequestTemplate,
  type VariantBinding,
} from '../../protocol/request-compiler.ts'
import type { SlotValue } from '../../protocol/slot-codec.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_REPLAY_RECOVERY_BUDGETS,
} from '../../run-safety-budgets.ts'
import { isHostMarkerToken } from '../inline/choreograph-primitives.ts'
import {
  baselineIdKeyKind,
  extractBaselineObjectIds,
  isValidBaselineId,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { extractChildFkRefValues } from '../inline/live-tenancy-secondary-fk-plan.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import { projectRscFlightProps } from '../inline/rsc-flight-projection.ts'
import {
  singularizeSegment,
  type FactorySetupRequest,
  type FactorySetupResponse,
} from './trace-witness-factory-seed.ts'
import {
  endsWithDynamicSegment,
  extractFlightAwareJsonLeaves,
  findVictimFkCreateInSteps,
  parseJsonOrFlight,
  type SecondaryFkWriteModePlan,
} from './trace-witness-modes.ts'
import {
  isFailure,
  type ReplayTraceInput,
  type TracePlan,
  type TraceStep,
  type WitnessReplayFailure,
  type WitnessReplayRound,
} from './trace-witness-plan.ts'
import { compileWith, stepCreds, type RoundCtx } from './trace-witness-round-io.ts'
import { recordRoundExchange } from './trace-witness-round-recorder.ts'
import {
  carriedRequestText,
  hasFreeTextBodySlot,
  hasToken,
  isClosedSetLeaf,
  isOkSetupWrite,
  isPatchableLeaf,
  mintedEntityIdsOf,
  seedSlotCandidatesOf,
} from './trace-witness-seed-slots.ts'
import { replaySetupWithRecovery, victimSetupFailure } from './trace-witness-setup-retry.ts'
import { witnessSecondaryFkScanSink } from './trace-witness-slot-helpers.ts'
import {
  entityKindStem,
  idStem,
  isArrayElementSlot,
  slotPropertyKey,
} from './trace-witness-slot-key.ts'
import { discoverTenantHeaders, templateOf } from './trace-witness-tenant-headers.ts'
import { saltNonce, saltSlotValue } from './trace-witness-unique-slots.ts'

const BODY_FRAMING_HEADERS: ReadonlySet<string> = new Set([
  'content-type',
  'content-length',
  'transfer-encoding',
  'content-encoding',
])
// @syntactic-regex: wire-grammar — API version path segment (`v1`, `v2.0`), never an entity kind hint.
const VERSION_SEG_RE = /^v\d+(?:\.\d+)?$/i

const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase()
const tOf = (ps: ReadonlyMap<string, ResolvedPersona>, p: string) => norm(ps.get(p)?.tenantRef)
const isOkStatus = (f: Readonly<HostExchangeFact>) =>
  f.status !== null && f.status >= 200 && f.status < 300
const barePath = (raw: string) => (raw.split(/[?#]/, 1)[0] ?? '/').replace(/\/+$/, '') || '/'
const reqBlob = (f: Readonly<HostExchangeFact>) => `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`

const emitCounter = (
  input: Pick<ReplayTraceInput, 'oracle' | 'emitTelemetryCounter'>,
  name: string,
) =>
  input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: `verify.witness_replay.${name}`,
    oracleId: input.oracle ?? 'witness_replay',
  })

export interface SecondaryFkCreatedRecord {
  readonly createdId: string
  readonly fkId: string
}

export type AttackerCleanupDeleteTemplate =
  | { readonly kind: 'recorded'; readonly step: TraceStep; readonly recordedEntityId: string }
  | {
      readonly kind: 'rest_delete'
      readonly origin: string
      readonly barePath: string
      readonly headers: Readonly<Record<string, string>>
      readonly persona: string
    }

export interface SecondaryFkLifecycleState {
  canAttemptMint: boolean
  explorationQueued: boolean
  cleanupExecuted: number
  cleanupCapHitEmitted: boolean
  readonly attemptedIds: Set<string>
  readonly pendingCleanup: SecondaryFkCreatedRecord[]
  lastSealedHopCreds: ReadonlyMap<string, string>
}

function baselineIdsOf(
  input: Pick<ReplayTraceInput, 'oracle' | 'emitTelemetryCounter'>,
  secFk: SecondaryFkWriteModePlan,
): string[] {
  const json = parseJsonOrFlight(
    secFk.victimBaseline.fact.rawResponseBody,
    secFk.victimBaseline.fact.responseHeaders,
  )
  const raw =
    secFk.anchorKind === 'fk_ref'
      ? extractChildFkRefValues(json, secFk.fkField, {
          onScanTruncated: witnessSecondaryFkScanSink(input),
        })
      : extractBaselineObjectIds(json)
  return [...new Set(raw.filter(isValidBaselineId))]
}

/** True when `secFk.victimBaseline` still has at least one static valid baseline id not in `usedBaselineIds`. */
export function hasUnpollutedStaticSecondaryFk(
  input: Pick<ReplayTraceInput, 'oracle' | 'emitTelemetryCounter'>,
  secFk: SecondaryFkWriteModePlan,
  usedBaselineIds: ReadonlySet<string>,
): boolean {
  return baselineIdsOf(input, secFk).some(id => !usedBaselineIds.has(id))
}

/** Harvest exploration-polluted secondary FK ids before Round 0 begins (fail-closed across HTML/pre-terminal/retries). */
export function collectPollutedSecondaryFkIds(
  sourceLog: HostFactLog,
  plan: TracePlan,
  personas: ReadonlyMap<string, ResolvedPersona>,
): Set<string> {
  const used = new Set<string>()
  const secFk = plan.secondaryFk
  if (!secFk) return used
  const secRb = secFk.readback
  if (
    secRb?.persona === plan.terminal.persona &&
    secRb.fact.rawResponseBody?.includes(secFk.victimFkId)
  )
    used.add(secFk.victimFkId)
  if (isOkSetupWrite(plan.terminal)) used.add(secFk.victimFkId)
  const attT = tOf(personas, plan.terminal.persona)
  const isAttT = (p: string) =>
    p === plan.terminal.persona || (attT !== '' && tOf(personas, p) === attT)
  const baseIds = baselineIdsOf({}, secFk)
  const slotPath = secFk.ownFkSlotPath
  const arrKey = slotPath && isArrayElementSlot(slotPath) ? slotPropertyKey(slotPath) : null
  for (const f of sourceLog.orderedExchanges()) {
    if (!f.actor || !personas.has(f.actor) || !isAttT(f.actor) || !isOkStatus(f)) continue
    const step: TraceStep = { fact: f, persona: f.actor, tpl: templateOf(f) }
    if (step.tpl.decoded.isReadOperation) {
      const body = f.rawResponseBody ?? ''
      for (const id of baseIds) if (body.includes(id)) used.add(id)
      continue
    }
    if (
      !slotPath ||
      step.tpl.operationKey !== plan.terminal.tpl.operationKey ||
      !isOkSetupWrite(step)
    )
      continue
    for (const l of step.tpl.tree.leaves) {
      if (l.path !== slotPath && (arrKey === null || slotPropertyKey(l.path) !== arrKey)) continue
      const v = typeof l.value === 'string' ? l.value.trim() : ''
      if (isValidBaselineId(v)) used.add(v)
    }
  }
  return used
}

/** Latest 2xx semantically-ok victim create in `sourceLog` minting `victimFkId` / a `victimBaseline` own_id (or REST POST). */
export function findVictimFkCreateStep(
  sourceLog: HostFactLog,
  personas: ReadonlyMap<string, ResolvedPersona>,
  victimPersona: string,
  victimBaseline: TraceStep,
  victimFkId: string,
  templateOfFn: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate,
): TraceStep | null {
  const vicT = tOf(personas, victimPersona)
  const steps: TraceStep[] = []
  for (const f of sourceLog.orderedExchanges()) {
    if (!f.actor || !personas.has(f.actor)) continue
    if (f.actor !== victimPersona && (!vicT || tOf(personas, f.actor) !== vicT)) continue
    if (!isOkStatus(f) || f.method.toUpperCase() === 'DELETE') continue
    steps.push({ fact: f, persona: f.actor, tpl: templateOfFn(f) })
  }
  return findVictimFkCreateInSteps(steps, personas, victimPersona, victimBaseline, victimFkId)
}

function mintedOwnEntityId(
  fact: Readonly<HostExchangeFact>,
  opts: { readonly preferredPath?: string | null; readonly exclude?: ReadonlySet<string> } = {},
): string | null {
  const walk = extractFlightAwareJsonLeaves(fact.rawResponseBody, fact.responseHeaders)
  const sent = reqBlob(fact)
  if (!walk.truncated) {
    if (opts.preferredPath) {
      const pv = walk.leaves.get(opts.preferredPath)?.trim() ?? ''
      if (pv && !opts.exclude?.has(pv) && !hasToken(sent, pv)) return pv
    }
    let bestSelf: { id: string; depth: number } | null = null
    let firstRef: string | null = null
    for (const [p, raw] of walk.leaves) {
      const v = raw.trim()
      const kind = baselineIdKeyKind(slotPropertyKey(p))
      if (!v || kind === null || opts.exclude?.has(v) || hasToken(sent, v)) continue
      if (kind === 'self') {
        const depth = p.split('/').filter(Boolean).length
        if (!bestSelf || depth < bestSelf.depth) bestSelf = { id: v, depth }
      } else firstRef ??= v
    }
    if (bestSelf) return bestSelf.id
    if (firstRef) return firstRef
  }
  const loc = Object.entries(fact.responseHeaders)
    .find(([k]) => norm(k) === 'location')?.[1]
    ?.trim()
  const lastSeg = loc ? (barePath(loc).split('/').filter(Boolean).at(-1) ?? '') : ''
  return isValidBaselineId(lastSeg) && !opts.exclude?.has(lastSeg) ? lastSeg : null
}

function deriveFactoryKindHints(secFk: SecondaryFkWriteModePlan): string[] {
  const stem = idStem(secFk.fkField) || entityKindStem(secFk.fkField)
  const segs =
    secFk.anchorKind === 'own_id'
      ? barePath(secFk.victimBaseline.fact.pathAndQuery)
          .split('/')
          .filter(s => s.length >= 2 && !/\d/.test(s) && !VERSION_SEG_RE.test(s))
          .reverse()
          .flatMap(s => [singularizeSegment(s), s])
      : []
  const raw = [stem, singularizeSegment(stem), ...segs]
  return [...new Set(raw.map(h => h.trim()).filter(h => h.length >= 2))]
}

/**
 * Mint one fresh victim FK entity pre-anchor (`seq < anchor.seq`) when static baseline ids are exhausted.
 * Path 1 replays a recorded victim create (`replaySetupWithRecovery`, benign label, never `round.mintLedger`);
 * Path 2 falls back to `entityFactory.mintAndBind` with a local discard ledger.
 */
export async function mintFreshVictimFkPreAnchor(
  ctx: RoundCtx,
  plan: TracePlan,
  usedBaselineIds: ReadonlySet<string>,
  round: number,
): Promise<{ readonly ok: true; readonly mintedFkId: string } | WitnessReplayFailure | null> {
  const secFk = plan.secondaryFk
  if (!secFk || WITNESS_REPLAY_RECOVERY_BUDGETS.maxSecondaryFkVictimMintsPerRound <= 0) return null
  if (hasUnpollutedStaticSecondaryFk(ctx.input, secFk, usedBaselineIds)) return null
  const { allow } = discoverTenantHeaders(ctx.input)
  const createStep = findVictimFkCreateStep(
    ctx.input.sourceLog,
    ctx.input.personas,
    plan.victimPersona,
    secFk.victimBaseline,
    secFk.victimFkId,
    f => templateOf(f, allow),
  )
  if (createStep) {
    const carried = carriedRequestText([plan.terminal, ...plan.hops])
    const cand = seedSlotCandidatesOf(createStep, carried, '', ctx.input.sourceLog).find(c => {
      const leaf = createStep.tpl.tree.leaves.find(l => l.path === c.slotPath)
      return leaf ? !isClosedSetLeaf(leaf) : false
    })
    const leaf = cand ? createStep.tpl.tree.leaves.find(l => l.path === cand.slotPath) : undefined
    const rawVal = leaf ? String(leaf.value) : ''
    const benignLabel = leaf
      ? isHostMarkerToken(rawVal)
        ? `kovo-fk-${saltNonce()}`
        : saltSlotValue(rawVal, saltNonce())
      : ''
    const createPlan = cand
      ? { ...plan, seedSlots: new Map([[createStep, [cand.slotPath]]]) }
      : plan
    const fact = await replaySetupWithRecovery(ctx, createPlan, createStep, benignLabel, e => [
      ...e,
    ])
    if (isFailure(fact)) return fact
    if (!victimSetupFailure(createStep, fact)) {
      const recWalk = extractFlightAwareJsonLeaves(
        createStep.fact.rawResponseBody,
        createStep.fact.responseHeaders,
      )
      const baseSet = new Set([secFk.victimFkId, ...baselineIdsOf(ctx.input, secFk)])
      const prefPath = [...recWalk.leaves].find(([, v]) => baseSet.has(v.trim()))?.[0] ?? null
      const mintedId = mintedOwnEntityId(fact, {
        preferredPath: prefPath,
        exclude: usedBaselineIds,
      })
      if (mintedId && isValidBaselineId(mintedId)) {
        emitCounter(ctx.input, 'secondary_fk_victim_minted')
        return { ok: true, mintedFkId: mintedId }
      }
    }
  }
  const factory = ctx.input.entityFactory
  if (!factory) return null
  const personas = ctx.input.personas
  const transport = async (req: FactorySetupRequest): Promise<FactorySetupResponse> => {
    const res = await ctx.input.transport({ ...req, principalId: plan.victimPersona })
    recordRoundExchange(ctx.log, personas, { req, res }, plan.victimPersona)
    return res
  }
  const scratchLedger: HostCanaryMintRecord[] = []
  const scratchMint = (persona: string, purpose: string): string =>
    mintTenancyCanaryIntoLedger(
      { purpose: purpose === 'attacker_mutation' ? purpose : 'victim_seed', principalId: persona },
      personas,
      scratchLedger,
    )!.token
  const planId = `witness:secfk:${plan.terminal.fact.exchangeId}:${round}`
  for (const kind of deriveFactoryKindHints(secFk)) {
    const out = await factory.mintAndBind(plan.victimPersona, kind, 'victim_seed', planId, {
      transport,
      mintCanary: scratchMint,
    })
    if (out.ok) {
      if (isValidBaselineId(out.handle.entityId) && !usedBaselineIds.has(out.handle.entityId)) {
        emitCounter(ctx.input, 'secondary_fk_victim_minted')
        return { ok: true, mintedFkId: out.handle.entityId }
      }
      break
    }
    if (out.reasonCode !== 'no_recipe') break
  }
  return null
}

function uniqueCanaryObjectSelfId(
  node: unknown,
  canary: string,
  exclude: ReadonlySet<string>,
): string | null {
  const hits = new Set<string>()
  const seen = new WeakSet<object>()
  const hasCanary = (cur: unknown, d: number): boolean => {
    if (d > VERIFY_PAYLOAD_MAX_LEAF_DEPTH || cur == null) return false
    if (typeof cur === 'string') return cur.includes(canary)
    if (typeof cur !== 'object') return false
    return Array.isArray(cur)
      ? cur.some(x => hasCanary(x, d + 1))
      : Object.values(cur as Record<string, unknown>).some(v => hasCanary(v, d + 1))
  }
  const walk = (cur: unknown, d: number): boolean => {
    if (d > VERIFY_PAYLOAD_MAX_LEAF_DEPTH || !cur || typeof cur !== 'object' || seen.has(cur))
      return false
    seen.add(cur)
    if (Array.isArray(cur)) return cur.reduce((m, x) => walk(x, d + 1) || m, false)
    const rec = cur as Record<string, unknown>
    let childHit = false
    for (const v of Object.values(rec))
      if (v && typeof v === 'object' && walk(v, d + 1)) childHit = true
    if (childHit) return true
    if (!hasCanary(rec, d)) return false
    const selfId = Object.entries(rec).find(
      ([k, v]) =>
        baselineIdKeyKind(k) === 'self' &&
        (typeof v === 'string' || typeof v === 'number') &&
        String(v).trim() !== '' &&
        !exclude.has(String(v).trim()),
    )?.[1]
    if (selfId === undefined) return false
    hits.add(String(selfId).trim())
    return true
  }
  walk(node, 0)
  return hits.size === 1 ? [...hits][0]! : null
}

/** Structural discovery of an attacker cleanup delete template (recorded same-tenant delete, else REST collection DELETE). */
export function findAttackerCleanupDeleteTemplate(
  sourceLog: HostFactLog,
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: TraceStep,
  templateOfFn: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate,
): AttackerCleanupDeleteTemplate | null {
  const attT = tOf(personas, terminal.persona)
  const isAttT = (p: string) => p === terminal.persona || (attT !== '' && tOf(personas, p) === attT)
  const attSteps: TraceStep[] = []
  const victimSeeds = new Set<string>()
  for (const f of sourceLog.orderedExchanges()) {
    if (!f.actor || !personas.has(f.actor) || !isOkStatus(f)) continue
    const step: TraceStep = { fact: f, persona: f.actor, tpl: templateOfFn(f) }
    if (isAttT(f.actor)) {
      attSteps.push(step)
      continue
    }
    if (!step.tpl.decoded.isReadOperation && isOkSetupWrite(step)) {
      for (const l of step.tpl.tree.leaves) {
        if (isPatchableLeaf(l) && l.location === 'body' && typeof l.value === 'string') {
          const v = l.value.trim()
          if (v.length >= 6 && (isHostMarkerToken(v) || !isValidBaselineId(v))) victimSeeds.add(v)
        }
      }
    }
  }
  const creates = attSteps
    .filter(s => s.tpl.operationKey === terminal.tpl.operationKey && isOkSetupWrite(s))
    .map(s => ({ seq: s.fact.seq, ids: mintedEntityIdsOf(s) }))
    .filter(c => c.ids.length > 0)
  let httpDeleteHit: AttackerCleanupDeleteTemplate | null = null
  let idOnlyHit: AttackerCleanupDeleteTemplate | null = null
  for (let i = attSteps.length - 1; i >= 0; i -= 1) {
    const d = attSteps[i]!
    if (d.tpl.decoded.isReadOperation || d.tpl.operationKey === terminal.tpl.operationKey) continue
    if (!isOkSetupWrite(d)) continue
    const isDelete = d.fact.method.toUpperCase() === 'DELETE'
    const resBody = d.fact.rawResponseBody ?? ''
    const reqText = reqBlob(d.fact)
    const echoesSeed = [...victimSeeds].some(v => resBody.includes(v) && !reqText.includes(v))
    if (!isDelete && (hasFreeTextBodySlot(d.tpl) || echoesSeed)) continue
    const carried = new Set(
      d.tpl.tree.leaves
        .filter(l => isPatchableLeaf(l) && l.value != null)
        .map(l => String(l.value).trim()),
    )
    const cid = creates
      .filter(c => c.seq < d.fact.seq)
      .flatMap(c => c.ids)
      .find(id => carried.has(id))
    if (!cid) continue
    const hit: AttackerCleanupDeleteTemplate = { kind: 'recorded', step: d, recordedEntityId: cid }
    if (isDelete) httpDeleteHit ??= hit
    else idOnlyHit ??= hit
  }
  if (httpDeleteHit ?? idOnlyHit) return httpDeleteHit ?? idOnlyHit
  if (
    terminal.tpl.decoded.transport === 'rest' &&
    terminal.fact.method.toUpperCase() === 'POST' &&
    !endsWithDynamicSegment(terminal.tpl.decoded.key.pathTemplate)
  ) {
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries(terminal.fact.requestHeaders)) {
      const lc = norm(k)
      if (!BROKER_OWNED_HEADERS.has(lc) && !BODY_FRAMING_HEADERS.has(lc)) headers[k] = v
    }
    return {
      kind: 'rest_delete',
      origin: terminal.fact.origin,
      barePath: barePath(terminal.fact.pathAndQuery),
      headers,
      persona: terminal.persona,
    }
  }
  return null
}

/** Initialize per-replay Mode 3 FK lifecycle state (creatable hint + cleanup budget). */
export function createSecondaryFkLifecycleState(
  input: ReplayTraceInput,
  plan: TracePlan,
): SecondaryFkLifecycleState {
  const secFk = plan.secondaryFk
  const { allow } = discoverTenantHeaders(input)
  const hasCreate = Boolean(
    secFk &&
    findVictimFkCreateStep(
      input.sourceLog,
      input.personas,
      plan.victimPersona,
      secFk.victimBaseline,
      secFk.victimFkId,
      f => templateOf(f, allow),
    ),
  )
  return {
    canAttemptMint: Boolean(secFk && (hasCreate || input.entityFactory)),
    explorationQueued: false,
    cleanupExecuted: 0,
    cleanupCapHitEmitted: false,
    attemptedIds: new Set(),
    pendingCleanup: [],
    lastSealedHopCreds: new Map(),
  }
}

/** Record Round `r`'s own attacker-created entity for potential inter-round cleanup (fail-closed provenance). */
export function recordRoundSecondaryFkCleanupCandidate(
  plan: TracePlan,
  round: WitnessReplayRound,
  state: SecondaryFkLifecycleState,
): void {
  const probeId = round.arms.attacker_probe
  const probeFact = probeId ? round.factLog.getExchange(probeId) : undefined
  if (
    !probeFact ||
    !isOkSetupWrite({ fact: probeFact, persona: plan.terminal.persona, tpl: plan.terminal.tpl })
  )
    return
  const exclude = new Set([round.victimCanary])
  let createdId = mintedOwnEntityId(probeFact, { exclude })
  if (!createdId && round.mutationCanary && round.arms.readback_after) {
    const after = round.factLog.getExchange(round.arms.readback_after)
    if (after) {
      const parsed =
        projectRscFlightProps(after.responseHeaders, after.rawResponseBody) ??
        parseJsonOrFlight(after.rawResponseBody, after.responseHeaders)
      createdId = uniqueCanaryObjectSelfId(parsed, round.mutationCanary, exclude)
    }
  }
  if (createdId) state.pendingCleanup.push({ createdId, fkId: round.victimCanary })
}

function queueExplorationCreatedRecords(
  input: ReplayTraceInput,
  plan: TracePlan,
  state: SecondaryFkLifecycleState,
  usedBaselineIds: ReadonlySet<string>,
): void {
  if (state.explorationQueued || !plan.secondaryFk) return
  state.explorationQueued = true
  const { allow } = discoverTenantHeaders(input)
  const fkIds = new Set<string>([
    plan.secondaryFk.victimFkId,
    ...baselineIdsOf(input, plan.secondaryFk).filter(id => usedBaselineIds.has(id)),
  ])
  for (const f of input.sourceLog.orderedExchanges()) {
    if (f.actor !== plan.terminal.persona || !isOkStatus(f)) continue
    const step: TraceStep = { fact: f, persona: f.actor, tpl: templateOf(f, allow) }
    if (step.tpl.operationKey !== plan.terminal.tpl.operationKey || !isOkSetupWrite(step)) continue
    const sent = reqBlob(f)
    const fkId = [...fkIds].find(id => hasToken(sent, id))
    if (!fkId) continue
    const createdId = mintedOwnEntityId(f, { exclude: fkIds })
    if (createdId) state.pendingCleanup.push({ createdId, fkId })
  }
}

function rebindSingleId(
  tpl: CompiledRequestTemplate,
  fromId: string,
  toId: string,
): VariantBinding[] {
  const out: VariantBinding[] = []
  for (const l of tpl.tree.leaves) {
    if (!isPatchableLeaf(l) || l.value == null || String(l.value).trim() !== fromId) continue
    const value: SlotValue =
      typeof l.value === 'number' && Number.isFinite(Number(toId)) ? Number(toId) : toId
    out.push({ slotPath: l.path, value })
  }
  return out
}

/**
 * Clean up attacker-owned records proven minted by our own `plan.terminal` / prior round `attacker_probe`, strictly
 * outside every round's `HostFactLog`. Bounded by `WITNESS_REPLAY_RECOVERY_BUDGETS.maxSecondaryFkCleanupDeletesPerReplay`.
 */
export async function cleanupAttackerCreatedRecords(
  input: ReplayTraceInput,
  plan: TracePlan,
  state: SecondaryFkLifecycleState,
  usedBaselineIds: Set<string>,
  sealedHopCreds?: ReadonlyMap<string, string>,
): Promise<readonly string[]> {
  if (!plan.secondaryFk) return []
  queueExplorationCreatedRecords(input, plan, state, usedBaselineIds)
  const uniqueTodo: SecondaryFkCreatedRecord[] = []
  const seenQueued = new Set<string>()
  for (const r of state.pendingCleanup) {
    if (state.attemptedIds.has(r.createdId) || seenQueued.has(r.createdId)) continue
    seenQueued.add(r.createdId)
    uniqueTodo.push(r)
  }
  if (uniqueTodo.length === 0) return []
  const { allow } = discoverTenantHeaders(input)
  const delTpl = findAttackerCleanupDeleteTemplate(
    input.sourceLog,
    input.personas,
    plan.terminal,
    f => templateOf(f, allow),
  )
  if (!delTpl) return []
  const cap = WITNESS_REPLAY_RECOVERY_BUDGETS.maxSecondaryFkCleanupDeletesPerReplay
  const stats = new Map<string, { total: number; ok: number }>()
  for (const r of uniqueTodo) {
    const s = stats.get(r.fkId) ?? { total: 0, ok: 0 }
    s.total += 1
    stats.set(r.fkId, s)
  }
  for (const { createdId, fkId } of uniqueTodo) {
    if (state.cleanupExecuted >= cap) {
      if (!state.cleanupCapHitEmitted) {
        state.cleanupCapHitEmitted = true
        emitCounter(input, 'secondary_fk_cleanup_cap_hit')
      }
      break
    }
    const compiled =
      delTpl.kind === 'recorded'
        ? compileWith(
            delTpl.step.tpl,
            rebindSingleId(delTpl.step.tpl, delTpl.recordedEntityId, createdId),
          )
        : compileControlEnvelope(
            decodeTemplate({
              origin: delTpl.origin,
              method: 'DELETE',
              path: `${delTpl.barePath}/${encodeURIComponent(createdId)}`,
              headers: delTpl.headers,
            }),
          )
    if (!compiled.ok) continue
    const persona = delTpl.kind === 'recorded' ? delTpl.step.persona : delTpl.persona
    const creds = stepCreds(plan, delTpl.kind === 'recorded' ? delTpl.step : plan.terminal, persona)
    const wireHeaders = { ...compiled.request.headers }
    let credMissing = false
    for (const b of creds) {
      const fresh = sealedHopCreds?.get(b.handle)
      if (!fresh) {
        credMissing = true
        break
      }
      wireHeaders[b.rawHeaderName] = `${b.prefix}${fresh}${b.suffix}`
    }
    if (credMissing) continue
    state.attemptedIds.add(createdId)
    state.cleanupExecuted += 1
    emitCounter(input, 'secondary_fk_cleanup_executed')
    let deleteOk = false
    try {
      const res = await input.transport({
        ...compiled.request,
        headers: wireHeaders,
        principalId: persona,
      })
      const okHttp = res.status >= 200 && res.status < 300
      deleteOk =
        okHttp &&
        (delTpl.kind === 'rest_delete' ||
          decodeProtocolResponse(delTpl.step.tpl.decoded, {
            status: res.status,
            headers: res.headers ?? {},
            ...(res.bodyText !== undefined ? { body: res.bodyText } : {}),
          }).outcome === 'ok')
    } catch {
      // Best-effort cleanup: a transport error is recorded via telemetry (distinct from an app-rejected
      // delete) and the fkId stays polluted fail-closed because `ok` is not incremented.
      emitCounter(input, 'secondary_fk_cleanup_transport_error')
    }
    if (deleteOk) stats.get(fkId)!.ok += 1
  }
  const cleanedFkIds: string[] = []
  for (const [fkId, { total, ok }] of stats) {
    if (ok > 0 && ok === total) {
      usedBaselineIds.delete(fkId)
      cleanedFkIds.push(fkId)
    }
  }
  return cleanedFkIds
}

/** Initialize Mode 3 polluted-id set + lifecycle state and scrub exploration records pre-Round-0 when non-creatable. */
export async function prepareSecondaryFkReplay(
  input: ReplayTraceInput,
  plan: TracePlan,
): Promise<{
  readonly usedBaselineIds: Set<string>
  readonly secFkState: SecondaryFkLifecycleState
}> {
  const usedBaselineIds = collectPollutedSecondaryFkIds(input.sourceLog, plan, input.personas)
  const secFkState = createSecondaryFkLifecycleState(input, plan)
  if (
    plan.secondaryFk &&
    plan.auxCredMints.length === 0 &&
    !secFkState.canAttemptMint &&
    !hasUnpollutedStaticSecondaryFk(input, plan.secondaryFk, usedBaselineIds)
  ) {
    await cleanupAttackerCreatedRecords(input, plan, secFkState, usedBaselineIds)
  }
  return { usedBaselineIds, secFkState }
}

/** Pre-anchor Mode 3 round hook: mint a fresh victim FK when static ids are exhausted, else scrub pending records. */
export async function prepareSecondaryFkRound(
  ctx: RoundCtx,
  plan: TracePlan,
  usedBaselineIds: Set<string>,
  round: number,
  secFkState: SecondaryFkLifecycleState,
): Promise<{ readonly ok: true; readonly mintedFkId: string | null } | WitnessReplayFailure> {
  const secFk = plan.secondaryFk
  if (!secFk || hasUnpollutedStaticSecondaryFk(ctx.input, secFk, usedBaselineIds))
    return { ok: true, mintedFkId: null }
  const minted = secFkState.canAttemptMint
    ? await mintFreshVictimFkPreAnchor(ctx, plan, usedBaselineIds, round)
    : null
  if (isFailure(minted)) return minted
  if (minted) return { ok: true, mintedFkId: minted.mintedFkId }
  secFkState.canAttemptMint = false
  await cleanupAttackerCreatedRecords(
    ctx.input,
    plan,
    secFkState,
    usedBaselineIds,
    ctx.sealedHopCreds,
  )
  return { ok: true, mintedFkId: null }
}

/** Inter-round Mode 3 hook: record Round `r`'s created entity and scrub before Round `r + 1` when exhausted. */
export async function finishSecondaryFkRound(
  input: ReplayTraceInput,
  plan: TracePlan,
  round: WitnessReplayRound,
  hasNextRound: boolean,
  usedBaselineIds: Set<string>,
  secFkState: SecondaryFkLifecycleState,
): Promise<void> {
  if (!plan.secondaryFk) return
  recordRoundSecondaryFkCleanupCandidate(plan, round, secFkState)
  if (
    hasNextRound &&
    !secFkState.canAttemptMint &&
    !hasUnpollutedStaticSecondaryFk(input, plan.secondaryFk, usedBaselineIds)
  ) {
    await cleanupAttackerCreatedRecords(
      input,
      plan,
      secFkState,
      usedBaselineIds,
      secFkState.lastSealedHopCreds,
    )
  }
}
