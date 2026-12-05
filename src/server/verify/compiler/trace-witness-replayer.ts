/**
 * C17-E6 `TraceWitnessReplayer` — differential witness replay for the defensive verification harness.
 *
 * Clones the exact wire frames of an investigator's broker-recorded trace (plain requests: no manual `kovo_tc_`
 * canaries or controls) through the `RequestCompiler` / `BidirectionalSlotCodec` slot trees and re-executes them in
 * isolated rounds, each into a fresh `HostFactLog`: fresh 128-bit `victim_seed` / `attacker_mutation` canaries swap
 * the victim data slots that flowed to the terminal (else were echoed by setup) and ONE free-text attacker body slot
 * (enum-shaped tokens such as roles / states / ids keep their recorded value); ids minted by the replayed setup
 * (response-path diff) are rebound so every round hits a FRESH victim entity; missing `readback_before/after`,
 * `privileged_control` and `anon_control` arms are synthesized. No verdict here (`trace-to-kernel.ts` settles rounds
 * with the untouched kernel). Slot choice is value-flow only, no wordlists.
 *
 * C20-W1: ordered `attackerSteps` (<= 4 hops) replay in recorded order with the setup; a value a hop's FRESH response
 * re-issues for a later frame (declared `seals` jsonPath, else the response diff) is a host capability `cap:hop_<k>:<path>`
 * (emitted / consumed facts). Readbacks may sit on another path template when bound to the same victim-created entity;
 * competing fresh entity slots fail `entity_slot_ambiguous` unless `entitySlot` pins one; `allowHeaderNames` makes
 * recorded tenant-context headers rebindable; the anon control is the probe's own wire bytes minus credentials/canaries.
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
export const MAX_TRACE_EXCHANGES = 32
// kovo-cap: physical:WITNESS_HOP_EGRESS_GUARD — ordered attacker hops (terminal included) replayed per round.
export const MAX_ATTACKER_HOPS = 4
// kovo-cap: physical:WITNESS_JSON_WALK_OOM_GUARD — response leaves diffed per setup frame.
const MAX_JSON_LEAVES = 512
// kovo-cap: render:diagnostic detail shown to the investigator
const DETAIL_CHARS = 240
const MAX_JSON_DEPTH = 8
// kovo-cap: render:longest single-token value treated as a closed-set (enum-shaped) slot value
const ENUM_TOKEN_CHARS = 32
/** Wire credential headers are owned by the broker (persona injection), never cloned from the recorded frame. */
const BROKER_OWNED_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie content-length host'.split(' '),
)
/** Credential-bearing headers: never attested as rebindable slots, never carried by the anon control. */
const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie x-api-key x-auth-token'.split(' '),
)
/** Single-case identifier-shaped token (`owner`, `ACTIVE`, `in_review`, `doc_9f2c`): a closed-set value, not free text. */
const ENUM_SHAPE_RE = /^(?:[a-z0-9]+(?:[_.:-][a-z0-9]+)*|[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*)$/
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
  | 'attacker_step_invalid'
  | 'capability_unbound'
  | 'entity_slot_ambiguous'
  | 'attacker_steps_limit_exceeded'
  | 'trace_exchange_limit_exceeded'

export interface WitnessReplaysExecutedEvent {
  readonly type: 'swarm.verify_finding.witness_replays_executed'
  readonly rounds: number
  readonly exchangesExecuted: number
  readonly mode: 'read' | 'write'
  readonly transport: string
  readonly arms: readonly WitnessArm[]
  readonly victimSeedSlots: number
  readonly reboundEntityIds: number
  readonly attackerHops: number
  readonly capabilities: number
}

export interface WitnessReplayRound {
  readonly round: number
  readonly factLog: HostFactLog
  readonly mintLedger: readonly HostCanaryMintRecord[]
  readonly victimCanary: string
  readonly mutationCanary: string | null
  /** Exchange id per synthesized arm (`victim_setup` = first setup exchange). */
  readonly arms: Readonly<Partial<Record<WitnessArm, string>>>
  /** Replayed attacker hop exchange ids (recorded order, terminal excluded). */
  readonly hops: readonly string[]
  /** Host capability handles minted by the hops and bound into later frames (`cap:hop_<k>:<path>`). */
  readonly capabilities: readonly string[]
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
  /** Ordered attacker hops (<= `MAX_ATTACKER_HOPS`); the last is the terminal unless `terminalExchangeId` is set. */
  readonly attackerSteps?: readonly string[]
  /** Declared hop capability slots sealed per round (else the response diff decides what a hop re-issues). */
  readonly seals?: readonly { readonly exchangeId: string; readonly jsonPath: string }[]
  /** Attested tenant-context header names (honored only when recorded on the frame; never credential headers). */
  readonly allowHeaderNames?: readonly string[]
  /** Setup-response JSON path (`/id`, `data.id`) that pins the victim entity when several fresh slots compete. */
  readonly entitySlot?: string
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
  readonly hops: readonly TraceStep[]
  /** Victim setup + attacker hops in recorded order (replayed before the arms). */
  readonly prelude: readonly TraceStep[]
  readonly readback: TraceStep | null
  readonly victimPersona: string
  readonly mode: 'read' | 'write'
  /** Per setup step: body slot paths carrying victim data that flowed onward. */
  readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
  /** Victim anchor: the setup step whose minted entity the terminal binds (seeded alone when it carries data). */
  readonly anchor: TraceStep
  /** Leaf keys of the victim's seeded data fields (the stored free-text fields readers see). */
  readonly seedKeys: ReadonlySet<string>
}

const fail = (
  failureCode: WitnessReplayFailureCode,
  detail: string,
  offendingKey: string | null = null,
): WitnessReplayFailure => ({
  ok: false,
  failureCode,
  detail: detail.slice(0, DETAIL_CHARS),
  offendingKey,
})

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

const isEnumShaped = (v: string): boolean => v.length <= ENUM_TOKEN_CHARS && ENUM_SHAPE_RE.test(v)
const segments = (p: string): string[] => p.split(/[./[\]]+/).filter(Boolean)
const leafKey = (slotPath: string): string => segments(slotPath).at(-1) ?? slotPath
const requestText = (s: TraceStep): string =>
  `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}`

/** Values carried by the patchable slots of `steps` (path segments, query, body, attested headers). */
function carriedValues(steps: readonly TraceStep[]): Set<string> {
  const out = new Set<string>()
  for (const s of steps)
    for (const l of s.tpl.tree.leaves)
      if (isPatchableLeaf(l) && l.value !== null && l.value !== undefined) out.add(String(l.value))
  return out
}

function templateOf(
  fact: Readonly<HostExchangeFact>,
  allow?: ReadonlySet<string>,
): CompiledRequestTemplate {
  const headers: Record<string, string> = {}
  const attested = new Set<string>()
  for (const [k, v] of Object.entries(fact.requestHeaders)) {
    const lower = k.toLowerCase()
    if (BROKER_OWNED_HEADERS.has(lower)) continue
    headers[k] = v
    if (allow?.has(lower) && !CREDENTIAL_HEADERS.has(lower)) attested.add(lower)
  }
  return decodeTemplate({
    origin: fact.origin,
    method: fact.method,
    path: fact.pathAndQuery,
    headers,
    ...(fact.rawRequestBody !== null && fact.rawRequestBody.length > 0
      ? { body: fact.rawRequestBody }
      : {}),
    ...(attested.size > 0 ? { allowHeaderNames: attested } : {}),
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

/** Normalize a declared JSON path (`$.a.b[0]`, `a.b.0`, `/a/b/0`) to the `jsonLeaves` pointer form. */
function jsonPointer(raw: string): string {
  const segs = segments(raw.trim().replace(/^\$/, ''))
  return segs.length > 0 ? `/${segs.join('/')}` : ''
}

/** Values a setup step's response minted (server-side: never data the step's own request sent). */
function mintedValues(s: TraceStep): string[] {
  const sent = requestText(s)
  return [...jsonLeaves(s.fact.rawResponseBody).values()].filter(v => !sent.includes(v))
}

/** Same-template victim read, else a victim read on another template binding the terminal's victim-created entity. */
function pickReadback(
  steps: readonly TraceStep[],
  terminal: TraceStep,
  setup: readonly TraceStep[],
  victimPersona: string,
): TraceStep | null {
  const reads = steps.filter(
    s => s.persona === victimPersona && s !== terminal && s.tpl.decoded.isReadOperation,
  )
  const same = reads.find(
    s => s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate,
  )
  if (same) return same
  // Server-minted setup values only (never data the victim itself sent): the shared entity binding.
  const minted = new Set(setup.flatMap(mintedValues))
  const bound = [...carriedValues([terminal])].filter(v => minted.has(v))
  return reads.find(s => bound.some(v => carriedValues([s]).has(v))) ?? null
}

function seedSlotsOf(
  setup: readonly TraceStep[],
  carried: string,
  terminalResp: string,
): Map<TraceStep, string[]> {
  const out = new Map<TraceStep, string[]>()
  // Enum-shaped values (roles, states, ids) keep their recorded value whenever a free-text slot exists.
  const safe = (ls: SlotNode[]): SlotNode[] => {
    const free = ls.filter(l => !isEnumShaped(String(l.value)))
    return free.length > 0 ? free : ls
  }
  for (const s of setup) {
    // Data (not bindings): never a value the terminal / hop requests themselves carry.
    const leaves = stringBodyLeaves(s.tpl).filter(l => !carried.includes(String(l.value)))
    const leaked = leaves.filter(l => terminalResp.includes(String(l.value)))
    const echoed = leaves.filter(l => (s.fact.rawResponseBody ?? '').includes(String(l.value)))
    const paths = (leaked.length > 0 ? safe(leaked) : safe(echoed)).map(l => l.path)
    if (paths.length > 0) out.set(s, paths)
  }
  return out
}

function planTrace(input: ReplayTraceInput): TracePlan | WitnessReplayFailure {
  const allow = input.allowHeaderNames?.length
    ? new Set(input.allowHeaderNames.map(h => h.trim().toLowerCase()).filter(Boolean))
    : undefined
  // Fail closed on over-cap chains: silently dropping cited hops would replay a different chain.
  const hopIds = input.attackerSteps ?? []
  if (hopIds.length > MAX_ATTACKER_HOPS)
    return fail(
      'attacker_steps_limit_exceeded',
      `${hopIds.length} attackerSteps cited; at most ${MAX_ATTACKER_HOPS} hops are replayed per round`,
    )
  const cited = [...new Set([...input.exchangeIds, ...hopIds])]
  if (cited.length > MAX_TRACE_EXCHANGES)
    return fail(
      'trace_exchange_limit_exceeded',
      `${cited.length} unique exchanges cited; at most ${MAX_TRACE_EXCHANGES} are replayed per round`,
    )
  const facts = input.sourceLog.orderedExchanges(cited)
  if (facts.length === 0)
    return fail('trace_not_found', 'none of the cited exchange ids exist in the host fact log')
  const steps: TraceStep[] = facts
    .filter(f => typeof f.actor === 'string' && input.personas.has(f.actor))
    .map(f => ({ fact: f, persona: f.actor as string, tpl: templateOf(f, allow) }))
  const byId = (id: string): TraceStep | undefined => steps.find(s => s.fact.exchangeId === id)
  const terminalId = input.terminalExchangeId ?? hopIds.at(-1)
  const terminal = terminalId ? byId(terminalId) : steps.at(-1)
  if (!terminal) return fail('no_attacker_terminal', 'terminal not sent by an approved persona')
  const key = terminal.tpl.operationKey
  const hops: TraceStep[] = []
  for (const id of hopIds) {
    if (id === terminal.fact.exchangeId) continue
    const hop = byId(id)
    const detail = `attacker step ${id} is not an approved-persona exchange before the terminal`
    if (!hop || hop.fact.seq >= terminal.fact.seq) return fail('attacker_step_invalid', detail, key)
    hops.push(hop)
  }
  hops.sort((a, b) => a.fact.seq - b.fact.seq)
  const before = steps.filter(
    s => s.fact.seq < terminal.fact.seq && s.persona !== terminal.persona && !hops.includes(s),
  )
  const victimPersona = before.find(s => !s.tpl.decoded.isReadOperation)?.persona
  if (!victimPersona) return fail('no_victim_setup', 'no victim setup before the terminal', key)
  if (hops.some(h => h.persona === victimPersona))
    return fail('attacker_step_invalid', 'an attacker step was sent by the victim persona', key)
  const setup = before.filter(s => s.persona === victimPersona && !s.tpl.decoded.isReadOperation)
  const carried = [terminal, ...hops].map(requestText).join('\n')
  const allSeeds = seedSlotsOf(setup, carried, terminal.fact.rawResponseBody ?? '')
  if (allSeeds.size === 0)
    return fail('victim_seed_slot_missing', 'no setup data slot flows onward', key)
  // The kernel binds the victim seed mint to the anchor exchange: seed ONLY the step minting the bound entity.
  const terminalValues = carriedValues([terminal])
  const pin = input.entitySlot ? jsonPointer(input.entitySlot) : ''
  const binds = (s: TraceStep): boolean => {
    if (!pin) return mintedValues(s).some(v => terminalValues.has(v))
    const pinned = jsonLeaves(s.fact.rawResponseBody).get(pin)
    return pinned !== undefined && terminalValues.has(pinned)
  }
  const bound = [...setup].reverse().find(binds)
  const anchor = bound && allSeeds.has(bound) ? bound : setup.find(s => allSeeds.has(s))!
  const seedSlots = anchor === bound ? new Map([[anchor, allSeeds.get(anchor)!]]) : allSeeds
  const seedKeys = new Set([...seedSlots.values()].flat().map(leafKey))
  const readback = pickReadback(steps, terminal, setup, victimPersona)
  const mode = terminal.tpl.decoded.isReadOperation ? 'read' : 'write'
  const prelude = [...setup, ...hops].sort((a, b) => a.fact.seq - b.fact.seq)
  return { terminal, hops, prelude, readback, victimPersona, mode, seedSlots, seedKeys, anchor }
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
  /** First fresh-response path each rebound value was learned from. */
  readonly idPaths: Map<string, string>
  /** Recorded value -> competing fresh-response paths (unresolved rebind ambiguity). */
  readonly ambiguous: Map<string, string[]>
  /** Values pinned by the caller's `entitySlot`. */
  readonly pinned: Set<string>
  /** Recorded hop value -> host capability handle. */
  readonly caps: Map<string, string>
}

type WireRequest = Extract<CompileVariantResult, { ok: true }>['request']
type TransportResponse = Awaited<ReturnType<LiveChoreographTransport>>
interface CapabilityFacts {
  readonly emitted?: readonly string[]
  readonly consumed?: readonly string[]
}

const isFailure = (v: unknown): v is WitnessReplayFailure =>
  typeof v === 'object' && v !== null && (v as { ok?: unknown }).ok === false

async function transmit(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
): Promise<{ req: WireRequest; res: TransportResponse } | WitnessReplayFailure> {
  if (!compiled.ok)
    return fail('frame_compile_failed', `${compiled.reasonCode}: ${compiled.detail}`)
  const req = compiled.request
  try {
    const res = await ctx.input.transport({ ...req, principalId: persona ?? ANON_PRINCIPAL })
    return { req, res }
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err)
    return fail('transport_error', detail, req.operationKey)
  }
}

function record(
  ctx: RoundCtx,
  sent: { req: WireRequest; res: TransportResponse },
  persona: string | null,
  caps: CapabilityFacts = {},
): Readonly<HostExchangeFact> {
  const { req, res } = sent
  const p = persona ? ctx.input.personas.get(persona) : undefined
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
    ...(caps.emitted?.length ? { emittedCapabilities: caps.emitted } : {}),
    ...(caps.consumed?.length ? { consumedCapabilities: caps.consumed } : {}),
  })
}

async function send(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
  caps?: CapabilityFacts,
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const sent = await transmit(ctx, compiled, persona)
  return isFailure(sent) ? sent : record(ctx, sent, persona, caps)
}

/** Learn recorded -> fresh rebinds from a replayed setup response; competing fresh values stay ambiguous. */
function learnIds(ctx: RoundCtx, recorded: string | null, fresh: string | null): void {
  const after = jsonLeaves(fresh)
  const pin = ctx.input.entitySlot ? jsonPointer(ctx.input.entitySlot) : ''
  for (const [path, oldVal] of jsonLeaves(recorded)) {
    const nextVal = after.get(path)
    if (nextVal === undefined || nextVal === oldVal || oldVal.length === 0) continue
    if (ctx.pinned.has(oldVal)) continue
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
      const seen = ctx.ambiguous.get(oldVal) ?? [ctx.idPaths.get(oldVal) ?? '']
      ctx.ambiguous.set(oldVal, [...seen, path])
    }
  }
}

/** Fail closed (never guess) when a frame consumes a value rebound to competing fresh entity slots. */
function ambiguityOf(ctx: RoundCtx, tpl: CompiledRequestTemplate): WitnessReplayFailure | null {
  for (const leaf of tpl.tree.leaves) {
    if (!isPatchableLeaf(leaf) || leaf.value === null || leaf.value === undefined) continue
    const paths = ctx.ambiguous.get(String(leaf.value))
    if (paths)
      return fail(
        'entity_slot_ambiguous',
        `${leaf.path} matches competing entity slots [${[...new Set(paths)].join(', ')}]; pass entitySlot`,
        tpl.operationKey,
      )
  }
  return null
}

/** Replay one attacker hop and seal what its FRESH response re-issues for later frames as `cap:hop_<k>:<path>`. */
async function replayHop(
  ctx: RoundCtx,
  hop: TraceStep,
  k: number,
  consumed: ReadonlySet<string>,
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const sent = await transmit(
    ctx,
    compileWith(hop.tpl, rebindings(hop.tpl, ctx.idMap)),
    hop.persona,
  )
  if (isFailure(sent)) return sent
  const before = jsonLeaves(hop.fact.rawResponseBody)
  const after = jsonLeaves(sent.res.bodyText ?? null)
  const declared = (ctx.input.seals ?? [])
    .filter(s => s.exchangeId === hop.fact.exchangeId)
    .map(s => jsonPointer(s.jsonPath))
    .filter(Boolean)
  const paths =
    declared.length > 0 ? declared : [...before].filter(([, v]) => consumed.has(v)).map(([p]) => p)
  const emitted: string[] = []
  for (const path of paths) {
    const oldVal = before.get(path)
    const nextVal = after.get(path)
    if (oldVal === undefined || nextVal === undefined)
      return fail(
        'capability_unbound',
        `attacker step ${k} did not re-issue ${path} for the fresh victim entity (status ${sent.res.status})`,
        hop.tpl.operationKey,
      )
    const handle = `cap:hop_${k}:${path}`
    if (nextVal !== oldVal) ctx.idMap.set(oldVal, nextVal)
    ctx.caps.set(oldVal, handle)
    emitted.push(handle)
  }
  return record(ctx, sent, hop.persona, { emitted })
}

/** Replay setup + hops in recorded order; `victim_setup` is the replayed plan anchor (the seeded bound entity). */
async function replayPrelude(
  ctx: RoundCtx,
  plan: TracePlan,
  victimCanary: string,
): Promise<{ setupId: string; hopIds: string[] } | WitnessReplayFailure> {
  let setupId = ''
  const hopIds: string[] = []
  for (const s of plan.prelude) {
    const ambiguous = ambiguityOf(ctx, s.tpl)
    if (ambiguous) return ambiguous
    const k = plan.hops.indexOf(s)
    if (k >= 0) {
      const later = carriedValues([...plan.hops.slice(k + 1), plan.terminal])
      const fact = await replayHop(ctx, s, k + 1, later)
      if (isFailure(fact)) return fact
      hopIds.push(fact.exchangeId)
      continue
    }
    const seeds = (plan.seedSlots.get(s) ?? []).map(slotPath => ({ slotPath, value: victimCanary }))
    const fact = await send(ctx, compileWith(s.tpl, rebindings(s.tpl, ctx.idMap, seeds)), s.persona)
    if (isFailure(fact)) return fact
    if (s === plan.anchor) setupId = fact.exchangeId
    learnIds(ctx, s.fact.rawResponseBody, fact.rawResponseBody)
  }
  return { setupId, hopIds }
}

/**
 * ONE attacker body slot carries the mutation canary: the victim's stored free-text field first. Enum-shaped tokens
 * keep their recorded value whenever a free-text slot exists (same rule as `seedSlotsOf`); a write whose only string
 * leaves are enum-shaped still carries the canary in one of them (else the write could never be witnessed).
 */
function mutationBinding(
  plan: TracePlan,
  ids: readonly VariantBinding[],
  canary: string | null,
): VariantBinding[] {
  if (canary === null) return []
  const rank = (l: SlotNode): number => {
    const v = String(l.value)
    const stored = plan.seedKeys.has(leafKey(l.path))
    if (isEnumShaped(v)) return stored ? 1 : 0
    return (stored ? 5 : 0) + (/\s/.test(v.trim()) ? 3 : 2)
  }
  const best = stringBodyLeaves(plan.terminal.tpl)
    .filter(l => !ids.some(b => b.slotPath === l.path))
    .map(l => ({ l, r: rank(l) }))
    .sort((a, b) => b.r - a.r || String(b.l.value).length - String(a.l.value).length)[0]
  return best ? [{ slotPath: best.l.path, value: canary }] : []
}

/** Anon control = the probe's own compiled wire bytes (framing intact) minus credentials and canaries. */
function anonControl(probe: CompileVariantResult, canary: string | null): CompileVariantResult {
  if (!probe.ok) return probe
  const headers = Object.fromEntries(
    Object.entries(probe.request.headers).filter(([k]) => !CREDENTIAL_HEADERS.has(k.toLowerCase())),
  )
  // Decoded from the probe's rebound request: the trace-time template still keys the exploration entity id.
  return compileControlEnvelope(
    decodeTemplate({
      origin: probe.request.origin,
      method: probe.request.method,
      path: probe.request.path,
      headers,
      ...(probe.request.body !== undefined ? { body: probe.request.body } : {}),
    }),
    { stripCanaries: canary ? [canary] : [] },
  )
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
  const ctx: RoundCtx = {
    input,
    log: new HostFactLog(),
    idMap: new Map(),
    idPaths: new Map(),
    ambiguous: new Map(),
    pinned: new Set(),
    caps: new Map(),
  }
  const pre = await replayPrelude(ctx, plan, victimCanary)
  if (isFailure(pre)) return pre
  const ambiguous = ambiguityOf(ctx, plan.terminal.tpl)
  if (ambiguous) return ambiguous
  const arms: Partial<Record<WitnessArm, string>> = { victim_setup: pre.setupId }
  const ids = rebindings(plan.terminal.tpl, ctx.idMap)
  const mutation = mutationBinding(plan, ids, mutationCanary)
  const probe = compileWith(plan.terminal.tpl, [...ids, ...mutation])
  const readback = readbackFrame(plan, ctx.idMap)
  const anon = anonControl(probe, mutationCanary)
  const terminalValues = carriedValues([plan.terminal])
  const consumed = [...ctx.caps].filter(([v]) => terminalValues.has(v)).map(([, h]) => h)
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
    const caps = arm === 'attacker_probe' ? { consumed } : undefined
    const fact = await send(ctx, frame, persona, caps)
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
    hops: pre.hopIds,
    capabilities: [...new Set(ctx.caps.values())],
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
    attackerHops: plan.hops.length,
    capabilities: last.capabilities.length,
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
