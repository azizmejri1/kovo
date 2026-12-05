/**
 * C17-E6 `TraceWitnessReplayer` — differential witness replay for the defensive verification harness.
 *
 * Clones the exact wire frames of an investigator's broker-recorded trace (plain requests: no manual `kovo_tc_`
 * canaries or controls) through the `RequestCompiler` / `BidirectionalSlotCodec` slot trees and re-executes them in
 * isolated rounds, each into a fresh `HostFactLog`: fresh 128-bit `victim_seed` / `attacker_mutation` canaries swap
 * the victim data slots that flowed to the terminal (else were echoed by setup) and the attacker's non-binding body
 * slots; ids minted by the replayed setup (response-path diff) are rebound so every round hits a FRESH victim entity;
 * missing `readback_before/after`, `privileged_control` and `anon_control` arms are synthesized. No verdict here
 * (`trace-to-kernel.ts` settles rounds with the untouched kernel). Slot choice is value-flow only, no wordlists.
 */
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
import type { SlotNode, SlotValue } from '../../protocol/slot-codec.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'

export const WITNESS_REPLAY_ROUNDS = 2
// kovo-cap: physical:WITNESS_REPLAY_EGRESS_GUARD — cited exchanges re-executed per round (bounds target egress).
const MAX_TRACE_EXCHANGES = 32
// kovo-cap: physical:WITNESS_JSON_WALK_OOM_GUARD — response leaves diffed per setup frame.
const MAX_JSON_LEAVES = 512
// kovo-cap: render:diagnostic detail shown to the investigator
const DETAIL_CHARS = 240
const MAX_JSON_DEPTH = 8
/** Wire credential headers are owned by the broker (persona injection), never cloned from the recorded frame. */
const BROKER_OWNED_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie content-length host'.split(' '),
)
export const ANON_PRINCIPAL = 'anon'

export type WitnessArm =
  | 'victim_setup'
  | 'privileged_control'
  | 'readback_before'
  | 'attacker_probe'
  | 'readback_after'
  | 'anon_control'
export type WitnessReplayFailureCode =
  | 'trace_not_found'
  | 'no_attacker_terminal'
  | 'no_victim_setup'
  | 'victim_seed_slot_missing'
  | 'frame_compile_failed'
  | 'readback_unavailable'
  | 'transport_error'

export interface WitnessReplaysExecutedEvent {
  readonly type: 'swarm.verify_finding.witness_replays_executed'
  readonly rounds: number
  readonly exchangesExecuted: number
  readonly mode: 'read' | 'write'
  readonly transport: string
  readonly arms: readonly WitnessArm[]
  readonly victimSeedSlots: number
  readonly reboundEntityIds: number
}

export interface WitnessReplayRound {
  readonly round: number
  readonly factLog: HostFactLog
  readonly mintLedger: readonly HostCanaryMintRecord[]
  readonly victimCanary: string
  readonly mutationCanary: string | null
  /** Exchange id per synthesized arm (`victim_setup` = first setup exchange). */
  readonly arms: Readonly<Partial<Record<WitnessArm, string>>>
  /** Terminal-frame slots rebound to the fresh victim entity minted by this round's setup. */
  readonly reboundEntityIds: number
}

export interface WitnessReplaySuccess {
  readonly ok: true
  readonly mode: 'read' | 'write'
  readonly operationKey: string
  readonly transport: string
  readonly terminal: {
    readonly origin: string
    readonly method: string
    readonly pathAndQuery: string
  }
  readonly attackerPersona: string
  readonly victimPersona: string
  readonly privilegedPersona: string | null
  readonly rounds: readonly WitnessReplayRound[]
}
export interface WitnessReplayFailure {
  readonly ok: false
  readonly failureCode: WitnessReplayFailureCode
  readonly detail: string
  readonly offendingKey: string | null
}
export type WitnessReplayResult = WitnessReplaySuccess | WitnessReplayFailure

export interface ReplayTraceInput {
  /** Log holding the investigator's broker-recorded working exchanges. */
  readonly sourceLog: HostFactLog
  readonly exchangeIds: readonly string[]
  readonly terminalExchangeId?: string
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly transport: LiveChoreographTransport
  /** Same-tenant persona at least as privileged as the required role (RBAC `privileged_control` arm). */
  readonly privilegedPersona?: string
  readonly rounds?: number
  readonly emit?: (event: WitnessReplaysExecutedEvent) => void
}

interface TraceStep {
  readonly fact: Readonly<HostExchangeFact>
  readonly persona: string
  readonly tpl: CompiledRequestTemplate
}
interface TracePlan {
  readonly terminal: TraceStep
  readonly setup: readonly TraceStep[]
  readonly readback: TraceStep | null
  readonly victimPersona: string
  readonly mode: 'read' | 'write'
  /** Per setup step: body slot paths carrying victim data that flowed onward. */
  readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
}

const fail = (
  failureCode: WitnessReplayFailureCode,
  detail: string,
  offendingKey: string | null = null,
): WitnessReplayFailure => ({ ok: false, failureCode, detail, offendingKey })

const isPatchableLeaf = (leaf: SlotNode): boolean =>
  leaf.mutable &&
  leaf.kind === 'scalar' &&
  leaf.meta?.protocolControl !== true &&
  leaf.meta?.flightSentinel !== true &&
  leaf.meta?.flightControlPart !== true

const stringBodyLeaves = (tpl: CompiledRequestTemplate): SlotNode[] =>
  tpl.tree.leaves.filter(
    l =>
      isPatchableLeaf(l) &&
      l.location === 'body' &&
      typeof l.value === 'string' &&
      l.value.length > 0,
  )

function templateOf(fact: Readonly<HostExchangeFact>): CompiledRequestTemplate {
  const headers: Record<string, string> = {}
  for (const [k, v] of Object.entries(fact.requestHeaders))
    if (!BROKER_OWNED_HEADERS.has(k.toLowerCase())) headers[k] = v
  return decodeTemplate({
    origin: fact.origin,
    method: fact.method,
    path: fact.pathAndQuery,
    headers,
    ...(fact.rawRequestBody !== null && fact.rawRequestBody.length > 0
      ? { body: fact.rawRequestBody }
      : {}),
  })
}

/** Path-keyed scalar leaves of a JSON document (bounded walk). */
function jsonLeaves(raw: string | null | undefined): Map<string, string> {
  const out = new Map<string, string>()
  if (!raw) return out
  let root: unknown
  try {
    root = JSON.parse(raw)
  } catch {
    return out
  }
  const walk = (node: unknown, path: string, depth: number): void => {
    if (out.size >= MAX_JSON_LEAVES || depth > MAX_JSON_DEPTH) return
    if (node !== null && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>))
        walk(v, `${path}/${k}`, depth + 1)
    } else if (typeof node === 'string' || typeof node === 'number') out.set(path, String(node))
  }
  walk(root, '', 0)
  return out
}

function planTrace(input: ReplayTraceInput): TracePlan | WitnessReplayFailure {
  const facts = input.sourceLog.orderedExchanges(input.exchangeIds.slice(0, MAX_TRACE_EXCHANGES))
  if (facts.length === 0)
    return fail('trace_not_found', 'none of the cited exchange ids exist in the host fact log')
  const steps: TraceStep[] = facts
    .filter(f => typeof f.actor === 'string' && input.personas.has(f.actor))
    .map(f => ({ fact: f, persona: f.actor as string, tpl: templateOf(f) }))
  const terminal = input.terminalExchangeId
    ? steps.find(s => s.fact.exchangeId === input.terminalExchangeId)
    : steps.at(-1)
  if (!terminal) return fail('no_attacker_terminal', 'terminal not sent by an approved persona')
  const key = terminal.tpl.operationKey
  const before = steps.filter(s => s.fact.seq < terminal.fact.seq && s.persona !== terminal.persona)
  const victimPersona = before.find(s => !s.tpl.decoded.isReadOperation)?.persona
  if (!victimPersona) return fail('no_victim_setup', 'no victim setup before the terminal', key)
  const setup = before.filter(s => s.persona === victimPersona && !s.tpl.decoded.isReadOperation)
  const readback =
    steps.find(
      s =>
        s.persona === victimPersona &&
        s !== terminal &&
        s.tpl.decoded.isReadOperation &&
        s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate,
    ) ?? null
  const terminalReq = `${terminal.fact.pathAndQuery}\n${terminal.fact.rawRequestBody ?? ''}`
  const terminalResp = terminal.fact.rawResponseBody ?? ''
  const seedSlots = new Map<TraceStep, string[]>()
  for (const s of setup) {
    // Data (not bindings): never a value the terminal request itself carries.
    const leaves = stringBodyLeaves(s.tpl).filter(l => !terminalReq.includes(String(l.value)))
    const leaked = leaves.filter(l => terminalResp.includes(String(l.value)))
    const echoed = leaves.filter(l => (s.fact.rawResponseBody ?? '').includes(String(l.value)))
    const chosen = leaked.length > 0 ? leaked : echoed
    if (chosen.length > 0) {
      seedSlots.set(
        s,
        chosen.map(l => l.path),
      )
    }
  }
  if (seedSlots.size === 0)
    return fail('victim_seed_slot_missing', 'no setup data slot flows onward', key)
  const mode = terminal.tpl.decoded.isReadOperation ? 'read' : 'write'
  return { terminal, setup, readback, victimPersona, mode, seedSlots }
}

function rebindings(
  tpl: CompiledRequestTemplate,
  idMap: ReadonlyMap<string, string>,
  extra: readonly VariantBinding[] = [],
): VariantBinding[] {
  const out: VariantBinding[] = [...extra]
  for (const leaf of tpl.tree.leaves) {
    if (!isPatchableLeaf(leaf) || leaf.value === null || leaf.value === undefined) continue
    if (out.some(b => b.slotPath === leaf.path)) continue
    const next = idMap.get(String(leaf.value))
    if (next === undefined) continue
    const value: SlotValue =
      typeof leaf.value === 'number' && Number.isFinite(Number(next)) ? Number(next) : next
    out.push({ slotPath: leaf.path, value })
  }
  return out
}

const compileWith = (
  tpl: CompiledRequestTemplate,
  bindings: readonly VariantBinding[],
): CompileVariantResult =>
  bindings.length > 0 ? compileVariant(tpl, bindings) : compileControlEnvelope(tpl)

interface RoundCtx {
  readonly input: ReplayTraceInput
  readonly log: HostFactLog
  readonly idMap: Map<string, string>
}

async function send(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  if (!compiled.ok)
    return fail(
      'frame_compile_failed',
      `${compiled.reasonCode}: ${compiled.detail}`.slice(0, DETAIL_CHARS),
    )
  const req = compiled.request
  const p = persona ? ctx.input.personas.get(persona) : undefined
  let res: Awaited<ReturnType<LiveChoreographTransport>>
  try {
    res = await ctx.input.transport({ ...req, principalId: persona ?? ANON_PRINCIPAL })
  } catch (err) {
    const detail = (err instanceof Error ? err.message : String(err)).slice(0, DETAIL_CHARS)
    return fail('transport_error', detail, req.operationKey)
  }
  return ctx.log.recordExchange({
    exchangeId: res.exchangeId,
    method: req.method,
    origin: req.origin,
    pathAndQuery: req.path,
    status: res.status,
    requestHeaders: req.headers,
    rawRequestBody: req.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: persona,
    actorTenant: p?.tenantRef ?? null,
    actorPrivilege: p?.privilege ?? null,
    replayAttempt: 'primary',
  })
}

const isFailure = (v: unknown): v is WitnessReplayFailure =>
  typeof v === 'object' && v !== null && (v as { ok?: unknown }).ok === false

async function replaySetup(
  ctx: RoundCtx,
  plan: TracePlan,
  victimCanary: string,
): Promise<string | WitnessReplayFailure> {
  let firstId = ''
  for (const s of plan.setup) {
    const seeds = (plan.seedSlots.get(s) ?? []).map(slotPath => ({ slotPath, value: victimCanary }))
    const fact = await send(ctx, compileWith(s.tpl, rebindings(s.tpl, ctx.idMap, seeds)), s.persona)
    if (isFailure(fact)) return fact
    firstId ||= fact.exchangeId
    const before = jsonLeaves(s.fact.rawResponseBody),
      after = jsonLeaves(fact.rawResponseBody)
    for (const [path, oldVal] of before) {
      const nextVal = after.get(path)
      if (
        nextVal !== undefined &&
        nextVal !== oldVal &&
        oldVal.length > 0 &&
        !ctx.idMap.has(oldVal)
      )
        ctx.idMap.set(oldVal, nextVal)
    }
  }
  return firstId
}

function readbackFrame(
  plan: TracePlan,
  idMap: ReadonlyMap<string, string>,
): CompileVariantResult | null {
  if (plan.readback) return compileWith(plan.readback.tpl, rebindings(plan.readback.tpl, idMap))
  if (plan.mode === 'read')
    return compileWith(plan.terminal.tpl, rebindings(plan.terminal.tpl, idMap))
  if (plan.terminal.tpl.decoded.transport !== 'rest') return null
  const target = compileWith(plan.terminal.tpl, rebindings(plan.terminal.tpl, idMap))
  if (!target.ok) return target
  return compileReadbackEnvelope({ ...plan.terminal.tpl, tree: target.tree }, undefined, '')
}

async function runRound(
  input: ReplayTraceInput,
  plan: TracePlan,
  round: number,
): Promise<WitnessReplayRound | WitnessReplayFailure> {
  const ledger: HostCanaryMintRecord[] = []
  const mint = (purpose: string, principalId: string): string =>
    mintTenancyCanaryIntoLedger({ purpose, principalId }, input.personas, ledger)!.token
  const victimCanary = mint('victim_seed', plan.victimPersona)
  const mutationCanary =
    plan.mode === 'write' ? mint('attacker_mutation', plan.terminal.persona) : null
  const ctx: RoundCtx = { input, log: new HostFactLog(), idMap: new Map() }
  const setupId = await replaySetup(ctx, plan, victimCanary)
  if (isFailure(setupId)) return setupId
  const arms: Partial<Record<WitnessArm, string>> = { victim_setup: setupId }
  const ids = rebindings(plan.terminal.tpl, ctx.idMap)
  const mutation = stringBodyLeaves(plan.terminal.tpl)
    .filter(l => mutationCanary !== null && !ids.some(b => b.slotPath === l.path))
    .map(l => ({ slotPath: l.path, value: mutationCanary! }))
  const probe = compileWith(plan.terminal.tpl, [...ids, ...mutation])
  const readback = readbackFrame(plan, ctx.idMap)
  const strip = { stripCanaries: mutationCanary ? [mutationCanary] : [] }
  // The anon control is the probe minus its canaries. Decode it from the probe's own (rebound) wire request: the
  // trace-time template still keys the exploration entity id, so a canary strip on it fails as operation drift.
  const anon = probe.ok
    ? compileControlEnvelope(
        decodeTemplate({
          origin: probe.request.origin,
          method: probe.request.method,
          path: probe.request.path,
          headers: probe.request.headers,
          ...(probe.request.body !== undefined ? { body: probe.request.body } : {}),
        }),
        strip,
      )
    : probe
  const steps: Array<[WitnessArm, CompileVariantResult | null, string | null]> = []
  // The privileged control never carries the attacker's mutation canary: a canary-carrying control would plant the
  // marker into the victim's before-readback and erase the before/after attribution of the probe's own effect.
  const control = mutation.length > 0 ? compileWith(plan.terminal.tpl, ids) : probe
  if (input.privilegedPersona) steps.push(['privileged_control', control, input.privilegedPersona])
  steps.push(['readback_before', readback, plan.victimPersona])
  steps.push(['attacker_probe', probe, plan.terminal.persona])
  if (plan.mode === 'write') steps.push(['readback_after', readback, plan.victimPersona])
  steps.push(['anon_control', anon, null])
  for (const [arm, frame, persona] of steps) {
    if (!frame)
      return fail(
        'readback_unavailable',
        `no protocol-safe ${arm} frame`,
        plan.terminal.tpl.operationKey,
      )
    const fact = await send(ctx, frame, persona)
    if (isFailure(fact)) return fact
    arms[arm] = fact.exchangeId
  }
  return {
    round,
    factLog: ctx.log,
    mintLedger: ledger,
    victimCanary,
    mutationCanary,
    arms,
    reboundEntityIds: ids.length,
  }
}

/**
 * Replay an investigator trace `rounds` times (default 2) with fresh host canaries and fresh victim entities, each
 * round into its own fresh `HostFactLog`. Emits `swarm.verify_finding.witness_replays_executed` (C17-E6).
 */
export async function replayTraceWithHostCanaries(
  input: ReplayTraceInput,
): Promise<WitnessReplayResult> {
  const plan = planTrace(input)
  if (isFailure(plan)) return plan
  const total = Math.max(
    1,
    Math.min(WITNESS_REPLAY_ROUNDS, Math.floor(input.rounds ?? WITNESS_REPLAY_ROUNDS)),
  )
  const rounds: WitnessReplayRound[] = []
  for (let r = 0; r < total; r += 1) {
    const res = await runRound(input, plan, r)
    if (isFailure(res)) return res
    rounds.push(res)
  }
  const last = rounds.at(-1)!
  input.emit?.({
    type: 'swarm.verify_finding.witness_replays_executed',
    rounds: rounds.length,
    exchangesExecuted: rounds.reduce((n, r) => n + r.factLog.size, 0),
    mode: plan.mode,
    transport: plan.terminal.tpl.decoded.transport,
    arms: Object.keys(last.arms) as WitnessArm[],
    victimSeedSlots: [...plan.seedSlots.values()].reduce((n, s) => n + s.length, 0),
    reboundEntityIds: last.reboundEntityIds,
  })
  const t = plan.terminal.fact
  return {
    ok: true,
    mode: plan.mode,
    operationKey: plan.terminal.tpl.operationKey,
    transport: plan.terminal.tpl.decoded.transport,
    terminal: { origin: t.origin, method: t.method, pathAndQuery: t.pathAndQuery },
    attackerPersona: plan.terminal.persona,
    victimPersona: plan.victimPersona,
    privilegedPersona: input.privilegedPersona ?? null,
    rounds,
  }
}
