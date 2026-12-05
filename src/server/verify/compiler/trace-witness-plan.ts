/**
 * C17-E6 witness replay PLAN — pure (no transport) half of `TraceWitnessReplayer` (`trace-witness-replayer.ts`).
 *
 * Resolves the cited trace into an ordered replay plan: terminal + ordered attacker hops, the victim setup (cited, else
 * back-resolved from the session log: the latest earlier write by another approved persona whose response minted an id
 * the terminal carries), victim seed slots (value-flow only; enum-shaped tokens keep their recorded value), and a victim
 * readback (same template / operation, else bound to the victim entity, else a later query returning an id the terminal
 * minted). A same-tenant persona running the SAME operation is a privileged witness (RBAC control), never a victim
 * setup; with no victim setup at all, an `intra_tenant_rbac_bfla` trace with a same-tenant privileged persona plans
 * setup-free (privileged control + readbacks by that persona). No verdict here: the untouched kernel decides.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { decodeTemplate, type CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'

export const WITNESS_REPLAY_ROUNDS = 2
// kovo-cap: physical:WITNESS_REPLAY_EGRESS_GUARD — cited exchanges re-executed per round (bounds target egress).
export const MAX_TRACE_EXCHANGES = 32
// kovo-cap: physical:WITNESS_HOP_EGRESS_GUARD — ordered attacker hops (terminal included) replayed per round.
export const MAX_ATTACKER_HOPS = 4
// kovo-cap: physical:WITNESS_JSON_WALK_OOM_GUARD — response leaves diffed per frame; a larger body fails closed
// (`response_leaf_limit_exceeded`) instead of silently dropping victim ids / canaries past the ceiling.
export const MAX_JSON_LEAVES = 4096
// kovo-cap: render:diagnostic detail shown to the investigator
const DETAIL_CHARS = 240
// kovo-cap: render:longest single-token value treated as a closed-set (enum-shaped) slot value
const ENUM_TOKEN_CHARS = 32
/** Wire credential headers are owned by the broker (persona injection), never cloned from the recorded frame. */
const BROKER_OWNED_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie content-length host'.split(' '),
)
/** Credential-bearing headers: never attested as rebindable slots, never carried by the anon control. */
export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(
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
  | 'terminal_not_cited'
  | 'terminal_actor_unapproved'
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
  | 'response_leaf_limit_exceeded'
  | 'tenant_isolation_poisoned_by_prior_invite'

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
  /** Requested kernel oracle: setup-free same-tenant plans are only built for `intra_tenant_rbac_bfla` (or omitted). */
  readonly oracle?: string
  readonly rounds?: number
  readonly emit?: (event: WitnessReplaysExecutedEvent) => void
}

export interface TraceStep {
  readonly fact: Readonly<HostExchangeFact>
  readonly persona: string
  readonly tpl: CompiledRequestTemplate
}
export interface TracePlan {
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  /** Victim setup + attacker hops in recorded order (replayed before the arms). */
  readonly prelude: readonly TraceStep[]
  readonly readback: TraceStep | null
  /** Victim persona; for a setup-free RBAC plan, the same-tenant privileged persona owning the readbacks. */
  readonly victimPersona: string
  readonly privilegedPersona: string | null
  /**
   * The anon control replays the probe's exact multiplexed body (mutation canary included): the kernel's non-REST
   * same-object anon control is byte-equal on the body. RBAC keeps stripping it (its marker-provenance rule).
   */
  readonly anonKeepsMutation: boolean
  readonly mode: 'read' | 'write'
  /** Per setup step: body slot paths carrying victim data that flowed onward. */
  readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
  /** Victim anchor: the setup step whose minted entity the terminal binds (null for a setup-free RBAC plan). */
  readonly anchor: TraceStep | null
}

export const fail = (
  failureCode: WitnessReplayFailureCode,
  detail: string,
  offendingKey: string | null = null,
): WitnessReplayFailure => ({
  ok: false,
  failureCode,
  detail: detail.slice(0, DETAIL_CHARS),
  offendingKey,
})

export const isFailure = (v: unknown): v is WitnessReplayFailure =>
  typeof v === 'object' && v !== null && (v as { ok?: unknown }).ok === false

export const isPatchableLeaf = (leaf: SlotNode): boolean =>
  leaf.mutable &&
  leaf.kind === 'scalar' &&
  leaf.meta?.protocolControl !== true &&
  leaf.meta?.flightSentinel !== true &&
  leaf.meta?.flightControlPart !== true

export const stringBodyLeaves = (tpl: CompiledRequestTemplate): SlotNode[] =>
  tpl.tree.leaves.filter(
    l =>
      isPatchableLeaf(l) &&
      l.location === 'body' &&
      typeof l.value === 'string' &&
      l.value.length > 0,
  )

export const isEnumShaped = (v: string): boolean =>
  v.length <= ENUM_TOKEN_CHARS && ENUM_SHAPE_RE.test(v)
const segments = (p: string): string[] => p.split(/[./[\]]+/).filter(Boolean)
export const leafKey = (slotPath: string): string => segments(slotPath).at(-1) ?? slotPath
const requestText = (s: TraceStep): string =>
  `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}`

/** Values carried by the patchable slots of `steps` (path segments, query, body, attested headers). */
export function carriedValues(steps: readonly TraceStep[]): Set<string> {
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

/** Bounded JSON leaf walk; `truncated` marks a body past `MAX_JSON_LEAVES` / `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`. */
export interface JsonLeafWalk {
  readonly leaves: Map<string, string>
  readonly truncated: boolean
}

/** Path-keyed scalar leaves of a JSON document (bounded walk; never silently truncated — see `truncated`). */
export function jsonLeaves(raw: string | null | undefined): JsonLeafWalk {
  const leaves = new Map<string, string>()
  let truncated = false
  if (!raw) return { leaves, truncated }
  let root: unknown
  try {
    root = JSON.parse(raw)
  } catch {
    return { leaves, truncated }
  }
  const walk = (node: unknown, path: string, depth: number): void => {
    if (truncated) return
    if (node !== null && typeof node === 'object') {
      const entries = Object.entries(node as Record<string, unknown>)
      if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) {
        truncated = entries.length > 0
        return
      }
      for (const [k, v] of entries) walk(v, `${path}/${k}`, depth + 1)
    } else if (typeof node === 'string' || typeof node === 'number') {
      if (leaves.size >= MAX_JSON_LEAVES) truncated = true
      else leaves.set(path, String(node))
    }
  }
  walk(root, '', 0)
  return { leaves, truncated }
}

/** Fail closed when a frame's JSON response exceeds the leaf walk ceiling (ids past it would be silently dropped). */
export function leafLimitFailure(
  walk: JsonLeafWalk,
  what: string,
  key: string | null,
): WitnessReplayFailure | null {
  return walk.truncated
    ? fail(
        'response_leaf_limit_exceeded',
        `${what} response exceeds ${MAX_JSON_LEAVES} JSON leaves or depth ${VERIFY_PAYLOAD_MAX_LEAF_DEPTH}`,
        key,
      )
    : null
}

/** Normalize a declared JSON path (`$.a.b[0]`, `a.b.0`, `/a/b/0`) to the `jsonLeaves` pointer form. */
export function jsonPointer(raw: string): string {
  const segs = segments(raw.trim().replace(/^\$/, ''))
  return segs.length > 0 ? `/${segs.join('/')}` : ''
}

/** Values a setup step's response minted (server-side: never data the step's own request sent). */
function mintedValues(s: TraceStep): string[] {
  const sent = requestText(s)
  return [...jsonLeaves(s.fact.rawResponseBody).leaves.values()].filter(v => !sent.includes(v))
}

const tenantOf = (input: ReplayTraceInput, persona: string): string =>
  input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''
const sameTenant = (input: ReplayTraceInput, a: string, b: string): boolean =>
  tenantOf(input, a) !== '' && tenantOf(input, a) === tenantOf(input, b)
const responseValues = (s: TraceStep): Set<string> =>
  new Set(jsonLeaves(s.fact.rawResponseBody).leaves.values())

/** Approved-persona source-log exchanges (not cited) other than the terminal persona, in recorded order. */
function uncitedSteps(
  input: ReplayTraceInput,
  terminal: TraceStep,
  cited: ReadonlySet<string>,
  allow: ReadonlySet<string> | undefined,
  keep: (f: Readonly<HostExchangeFact>) => boolean,
): TraceStep[] {
  return input.sourceLog
    .orderedExchanges()
    .filter(
      f =>
        !cited.has(f.exchangeId) &&
        typeof f.actor === 'string' &&
        f.actor !== terminal.persona &&
        input.personas.has(f.actor) &&
        keep(f),
    )
    .map(f => ({ fact: f, persona: f.actor as string, tpl: templateOf(f, allow) }))
}

/**
 * Victim-setup back-resolution: the latest uncited earlier write by another approved persona whose RESPONSE minted
 * a value the terminal request carries (the investigator observed the id in a script and cited only the probe).
 */
function backResolveSetup(
  input: ReplayTraceInput,
  terminal: TraceStep,
  cited: ReadonlySet<string>,
  allow: ReadonlySet<string> | undefined,
): TraceStep | null {
  const carried = carriedValues([terminal])
  const earlier = uncitedSteps(input, terminal, cited, allow, f => f.seq < terminal.fact.seq)
  for (const s of earlier.reverse()) {
    if (s.tpl.decoded.isReadOperation) continue
    if (mintedValues(s).some(v => carried.has(v))) return s
  }
  return null
}

/** Lower-cased camelCase words of an identifier (`createApiKey` -> create, api, key); structural, no lexicon. */
function identWords(ident: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of ident) {
    const upper = ch !== ch.toLowerCase()
    const sep = !/[A-Za-z0-9]/.test(ch)
    if ((upper || sep) && cur) out.push(cur)
    if (upper || sep) cur = sep ? '' : ch.toLowerCase()
    else cur += ch
  }
  if (cur) out.push(cur)
  return out
}

/** GraphQL entity stem: a root field minus its leading verb word (`createApiKey` -> `apikey`; one word stays whole). */
const gqlStem = (field: string): string => {
  const w = identWords(field)
  return (w.length > 1 ? w.slice(1) : w).join('')
}
const opParts = (tpl: CompiledRequestTemplate): { kind: string; names: string[] } => {
  const [, kind = '', names = ''] = tpl.decoded.opId.split(':')
  return { kind, names: names.split(',').filter(Boolean) }
}
const mountOf = (pathTemplate: string): string =>
  pathTemplate.slice(0, pathTemplate.lastIndexOf('/'))

/**
 * Same-resource read family of a multiplexed write (the replayer re-issues it before AND after the probe):
 *   - tRPC `<mount>/<router>.<proc>` -> a single-procedure read query on the same mount and router prefix;
 *   - GraphQL mutation -> a query on the same endpoint whose root field shares the mutation's entity stem;
 *   - Next.js Server Action `POST /<page>#next-action:<id>` -> a REST read of the same page.
 */
function sameFamilyRead(terminal: TraceStep, s: TraceStep): boolean {
  const t = terminal.tpl.decoded
  const r = s.tpl.decoded
  if (t.key.origin !== r.key.origin) return false
  if (t.transport === 'trpc') {
    if (r.transport !== 'trpc' || r.isBatch || t.isBatch) return false
    if (mountOf(r.key.pathTemplate) !== mountOf(t.key.pathTemplate)) return false
    const router = (opParts(terminal.tpl).kind || '').split('.')[0]
    return Boolean(router) && (opParts(s.tpl).kind || '').split('.')[0] === router
  }
  if (t.transport === 'graphql') {
    if (r.transport !== 'graphql' || r.key.pathTemplate !== t.key.pathTemplate) return false
    const stems = opParts(terminal.tpl).names.map(gqlStem).filter(Boolean)
    const read = opParts(s.tpl)
    if (read.kind !== 'query') return false
    return read.names.some(n => stems.some(st => n.toLowerCase().includes(st)))
  }
  if (t.transport === 'next-action')
    return r.transport === 'rest' && r.key.pathTemplate === t.key.pathTemplate
  return false
}

/** Mutated-field overlap: request body leaf keys of the write that the read's response also returns. */
function fieldOverlap(terminal: TraceStep, s: TraceStep): number {
  const sent = new Set(stringBodyLeaves(terminal.tpl).map(l => leafKey(l.path)))
  const seen = new Set([...jsonLeaves(s.fact.rawResponseBody).leaves.keys()].map(leafKey))
  return [...sent].filter(k => seen.has(k)).length
}

const isOkRead = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300

/** Best same-family read: highest mutated-field overlap, then the latest recorded. */
function bestFamilyRead(terminal: TraceStep, pool: readonly TraceStep[]): TraceStep | null {
  let best: TraceStep | null = null
  let bestScore = -1
  for (const s of pool) {
    if (!isOkRead(s) || !sameFamilyRead(terminal, s)) continue
    const score = fieldOverlap(terminal, s)
    if (score >= bestScore) {
      best = s
      bestScore = score
    }
  }
  return best
}

/**
 * Victim readback: same-template REST read (or same GraphQL / RPC operation), else a victim read binding the terminal's
 * victim-created entity (request carries a setup-minted value), else a read recorded after the terminal whose response
 * returns a value the terminal minted (cross-operation GraphQL query of a created object), else a same-family read of a
 * multiplexed write (`sameFamilyRead`). Cited reads first, then the run-observed source log (bound shapes, same-family
 * reads, and a same-template REST collection read); a GraphQL endpoint falls back to any cited same-endpoint query.
 */
function pickReadback(
  input: ReplayTraceInput,
  steps: readonly TraceStep[],
  terminal: TraceStep,
  setup: readonly TraceStep[],
  victimPersona: string,
  allow: ReadonlySet<string> | undefined,
): TraceStep | null {
  const isVictimRead = (s: TraceStep): boolean =>
    s.persona === victimPersona && s !== terminal && s.tpl.decoded.isReadOperation
  const reads = steps.filter(isVictimRead)
  const rest = terminal.tpl.decoded.transport === 'rest'
  const same = reads.find(s =>
    rest
      ? s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate
      : s.tpl.operationKey === terminal.tpl.operationKey,
  )
  if (same) return same
  // Server-minted setup values only (never data the victim itself sent): the shared entity binding.
  const minted = new Set(setup.flatMap(mintedValues))
  const bound = [...carriedValues([terminal])].filter(v => minted.has(v))
  const created = mintedValues(terminal)
  const binds = (s: TraceStep): boolean => {
    if (bound.some(v => carriedValues([s]).has(v))) return true
    if (s.fact.seq <= terminal.fact.seq) return false
    const seen = responseValues(s)
    return created.some(v => seen.has(v))
  }
  const cited = reads.find(binds)
  if (cited) return cited
  const sameEndpoint = (s: TraceStep): boolean =>
    s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate
  const citedFamily = bestFamilyRead(terminal, reads)
  if (citedFamily) return citedFamily
  if (!rest) {
    const endpoint = reads.find(sameEndpoint)
    if (endpoint) return endpoint
  }
  // A Server Action carries no read operation of its own: any cited victim read of the trace is its readback.
  if (terminal.tpl.decoded.transport === 'next-action' && reads.length > 0) return reads.at(-1)!
  const citedIds = new Set(steps.map(s => s.fact.exchangeId))
  const logged = uncitedSteps(
    input,
    terminal,
    citedIds,
    allow,
    f => f.actor === victimPersona,
  ).filter(isVictimRead)
  const loggedBound = logged.find(s => binds(s) && (rest || sameEndpoint(s)))
  if (loggedBound) return loggedBound
  if (!rest) return bestFamilyRead(terminal, logged)
  // REST write without a cited read: the victim's run-observed 2xx read of the same collection template.
  return [...logged].reverse().find(s => isOkRead(s) && sameEndpoint(s)) ?? null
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
  if (out.size > 0) return out
  // No echoed data (e.g. a GraphQL create returning only its id): seed the free-text leaves (never enum-shaped
  // tokens) of the latest setup write so the kernel, not the planner, decides whether victim data flows.
  for (const s of [...setup].reverse()) {
    const free = stringBodyLeaves(s.tpl).filter(
      l => !carried.includes(String(l.value)) && !isEnumShaped(String(l.value)),
    )
    if (free.length > 0) return new Map([[s, free.map(l => l.path)]])
  }
  return out
}

interface PlanSteps {
  readonly allow: ReadonlySet<string> | undefined
  readonly cited: ReadonlySet<string>
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
}

/** Why no terminal resolved: an id absent from the fact log vs. a recorded exchange sent by an unapproved actor. */
function terminalFailure(
  terminalId: string | undefined,
  facts: readonly Readonly<HostExchangeFact>[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): WitnessReplayFailure {
  const fact = terminalId ? facts.find(f => f.exchangeId === terminalId) : facts.at(-1)
  if (!fact)
    return fail(
      'terminal_not_cited',
      `terminal ${terminalId} is not a recorded exchange in the host fact log`,
    )
  const approved = [...personas.keys()].join(', ') || '(none)'
  return fail(
    'terminal_actor_unapproved',
    `terminal ${fact.exchangeId} was sent by actor "${fact.actor ?? ANON_PRINCIPAL}", not an approved attacker persona (approved: ${approved})`,
  )
}

function resolveSteps(input: ReplayTraceInput): PlanSteps | WitnessReplayFailure {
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
  // The terminal is always replayed: citing it only via `terminalExchangeId` (not repeated in exchangeIds) is valid.
  const terminalCite = input.terminalExchangeId ? [input.terminalExchangeId] : []
  const cited = [...new Set([...input.exchangeIds, ...hopIds, ...terminalCite])]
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
  if (!terminal) return terminalFailure(terminalId, facts, input.personas)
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
  return { allow, cited: new Set(cited), steps, terminal, hops }
}

/** Setup-free RBAC is only built when the caller asked for (or left open) the intra-tenant RBAC oracle. */
const allowsSetupFree = (oracle: string | undefined): boolean =>
  oracle === undefined || oracle === 'intra_tenant_rbac_bfla'

/** Non-REST, non-RBAC writes keep the probe body byte-identical in the anon control (see `anonKeepsMutation`). */
function anonKeepsMutation(input: ReplayTraceInput, terminal: TraceStep, victim: string): boolean {
  if (terminal.tpl.decoded.transport === 'rest') return false
  const rbac = input.oracle
    ? input.oracle === 'intra_tenant_rbac_bfla'
    : sameTenant(input, victim, terminal.persona)
  return !rbac
}

/**
 * A lower-role member's write that SUCCEEDED (2xx, semantic `ok`: no GraphQL / tRPC error envelope) is a setup-free
 * admin-mutation BFLA witness under an explicit `intra_tenant_rbac_bfla` request: the operation acts on the tenant
 * itself (settings, SSO, team), so it needs no victim-created seed object. The kernel still decides (premise, controls).
 */
function isSetupFreeAdminMutation(
  input: ReplayTraceInput,
  terminal: TraceStep,
  privilegedPersona: string,
): boolean {
  if (input.oracle !== 'intra_tenant_rbac_bfla' || terminal.tpl.decoded.isReadOperation)
    return false
  if (!sameTenant(input, privilegedPersona, terminal.persona)) return false
  const { status, responseHeaders, rawResponseBody } = terminal.fact
  if (status === null || status < 200 || status >= 300) return false
  const res = decodeProtocolResponse(terminal.tpl.decoded, {
    status,
    headers: responseHeaders,
    ...(rawResponseBody !== null ? { body: rawResponseBody } : {}),
  })
  return res.outcome === 'ok'
}

/** Setup-free intra-tenant RBAC: privileged control + readbacks by the same-tenant privileged persona. */
function setupFreePlan(
  input: ReplayTraceInput,
  steps: readonly TraceStep[],
  resolved: PlanSteps,
  privilegedPersona: string,
  mode: 'read' | 'write',
): TracePlan {
  const { allow, terminal, hops } = resolved
  const readback = pickReadback(input, steps, terminal, [], privilegedPersona, allow)
  return {
    terminal,
    hops,
    prelude: hops,
    readback,
    victimPersona: privilegedPersona,
    privilegedPersona,
    anonKeepsMutation: false,
    mode,
    seedSlots: new Map(),
    anchor: null,
  }
}

export function planTrace(input: ReplayTraceInput): TracePlan | WitnessReplayFailure {
  const resolved = resolveSteps(input)
  if (isFailure(resolved)) return resolved
  const { allow, cited, steps, terminal, hops } = resolved
  const key = terminal.tpl.operationKey
  const overLimit = (frames: readonly TraceStep[]): WitnessReplayFailure | null =>
    frames
      .map(s =>
        leafLimitFailure(
          jsonLeaves(s.fact.rawResponseBody),
          `recorded exchange ${s.fact.exchangeId}`,
          key,
        ),
      )
      .find(f => f !== null) ?? null
  const chainOverLimit = overLimit([terminal, ...hops])
  if (chainOverLimit) return chainOverLimit
  const before = steps.filter(
    s => s.fact.seq < terminal.fact.seq && s.persona !== terminal.persona && !hops.includes(s),
  )
  // A same-tenant persona running the SAME operation is a privileged witness (RBAC control), never a victim setup.
  const witnesses = before.filter(
    s => s.tpl.operationKey === key && sameTenant(input, s.persona, terminal.persona),
  )
  const configured =
    input.privilegedPersona && input.privilegedPersona !== terminal.persona
      ? input.privilegedPersona
      : null
  const privilegedPersona = witnesses.at(-1)?.persona ?? configured
  const candidates = before.filter(s => !witnesses.includes(s))
  let victimPersona = candidates.find(s => !s.tpl.decoded.isReadOperation)?.persona
  let setup = candidates.filter(s => s.persona === victimPersona && !s.tpl.decoded.isReadOperation)
  if (!victimPersona) {
    const found = backResolveSetup(input, terminal, cited, allow)
    if (found) {
      victimPersona = found.persona
      setup = [found]
    }
  }
  const setupOverLimit = overLimit(setup)
  if (setupOverLimit) return setupOverLimit
  const mode = terminal.tpl.decoded.isReadOperation ? 'read' : 'write'
  if (!victimPersona) {
    const free =
      allowsSetupFree(input.oracle) &&
      privilegedPersona &&
      sameTenant(input, privilegedPersona, terminal.persona)
    if (!free)
      return fail(
        'no_victim_setup',
        `no victim-persona write before the terminal (cited or in the session log) emits an id the terminal carries, and no same-tenant privileged persona is available for an RBAC control`,
        key,
      )
    return setupFreePlan(input, steps, resolved, privilegedPersona, mode)
  }
  if (hops.some(h => h.persona === victimPersona))
    return fail('attacker_step_invalid', 'an attacker step was sent by the victim persona', key)
  const carried = [terminal, ...hops].map(requestText).join('\n')
  const allSeeds = seedSlotsOf(setup, carried, terminal.fact.rawResponseBody ?? '')
  if (
    allSeeds.size === 0 &&
    privilegedPersona &&
    isSetupFreeAdminMutation(input, terminal, privilegedPersona)
  )
    return setupFreePlan(input, steps, resolved, privilegedPersona, mode)
  if (allSeeds.size === 0)
    return fail(
      'victim_seed_slot_missing',
      `victim setup ${setup.map(s => s.tpl.operationKey).join(', ')} has no free-text body field (string data not reused by the attacker request) to seed`,
      key,
    )
  // The kernel binds the victim seed mint to the anchor exchange: seed ONLY the step minting the bound entity.
  const terminalValues = carriedValues([terminal])
  const pin = input.entitySlot ? jsonPointer(input.entitySlot) : ''
  const binds = (s: TraceStep): boolean => {
    if (!pin) return mintedValues(s).some(v => terminalValues.has(v))
    const pinned = jsonLeaves(s.fact.rawResponseBody).leaves.get(pin)
    return pinned !== undefined && terminalValues.has(pinned)
  }
  const bound = [...setup].reverse().find(binds)
  const anchor = bound && allSeeds.has(bound) ? bound : setup.find(s => allSeeds.has(s))!
  const seedSlots = anchor === bound ? new Map([[anchor, allSeeds.get(anchor)!]]) : allSeeds
  const readback = pickReadback(input, steps, terminal, setup, victimPersona, allow)
  const prelude = [...setup, ...hops].sort((a, b) => a.fact.seq - b.fact.seq)
  return {
    terminal,
    hops,
    prelude,
    readback,
    victimPersona,
    privilegedPersona,
    anonKeepsMutation: anonKeepsMutation(input, terminal, victimPersona),
    mode,
    seedSlots,
    anchor,
  }
}
