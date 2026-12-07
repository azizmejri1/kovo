/**
 * C17-E6 + C21-W0e witness replay PLAN — pure (no transport) half of `TraceWitnessReplayer`: victim setup (or
 * back-resolution), the `AuthzWitnessMode` arms plus setup-free RBAC, auto tenant headers, and readbacks.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../../run-safety-budgets.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import {
  detectHopMintedCredentialRef,
  extractFlightAwareJsonLeaves,
  findUncitedMintHop,
  planAuthzWitnessMode,
  type AuthzWitnessMode,
  type BaselineReadPlan,
  type HopCredentialBinding,
  type SecondaryFkWriteModePlan,
  type TenantEntityRef,
  witnessLeafTruncationSink,
} from './trace-witness-modes.ts'
import type { VerifyTelemetryCounterEvent } from './trace-to-kernel.ts'
import type { FlightLeafTruncationCause } from './trace-witness-flight-leaves.ts'
import {
  attackerOwnedValuesOf,
  noVictimSetupDetail,
  resolveFactorySeed,
  victimObservedValuesOf,
  type FactorySeedPlan,
  type WitnessEntityFactoryPort,
} from './trace-witness-factory-seed.ts'
import {
  carriedRequestText,
  carriedValues,
  isOkReadbackStep,
  isOkSetupWrite,
  pruneIdOnlyActionSetup,
  seedSlotsOf,
} from './trace-witness-seed-slots.ts'
import {
  failsUnplannedSecondaryFk,
  mutationSlotValueOf,
  witnessSecondaryFkScanSink,
} from './trace-witness-slot-helpers.ts'
import {
  AUX_CRED_MINT_LIMIT_COUNTER,
  findStaticCredHeader,
  planAuxCredMints,
  type AuxCredMintStep,
} from './trace-witness-cred-mints.ts'
import { discoverTenantHeaders, templateOf } from './trace-witness-tenant-headers.ts'
import {
  attributeCredentialActor,
  attributedActorOf,
  withHopCredReuse,
} from './trace-witness-cred-actor.ts'
import { sameTenant, selectPrivilegedPersona, tenantOf } from './trace-witness-priv-persona.ts'
import { pickCapturedReadback, type CapturedReadTemplate } from './trace-witness-readback-family.ts'
import { settleSeedMiss } from './trace-witness-terminal-retarget.ts'
import {
  factorySeedFallbackApplies,
  rbacSetupFreeTargetIds,
  withResolvedReplayMode,
} from './trace-witness-plan-mode.ts'
import {
  gatherVictimReadbackEcho,
  finalizeSeededPlan,
  requestCarriesId,
  resolveVictimBackSetup,
  type SeededPlanCtx,
  selectWitnessReadback,
  sharedCascadeParentIds,
} from './trace-witness-victim-resolve.ts'
import {
  attackerStepInvalidDetail,
  victimPersonaStepDetail,
} from './trace-witness-step-diagnostics.ts'

export { carriedValues, CREDENTIAL_HEADERS, type AuthzWitnessMode, type HopCredentialBinding }

/** Tenancy-kernel replay mode: a delete-shaped terminal settles on the kernel's `delete` branch (no mutation canary). */
export type TraceReplayMode = 'read' | 'write' | 'delete'

// Closed CRUD delete-effect grammar for the verb position of an RPC op name (no authz vocabulary).
const DELETE_EFFECT_VERBS: ReadonlySet<string> = new Set(['delete', 'remove', 'destroy'])
const opWords = (s: string): string[] =>
  s
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[_-]+/)
    .filter(Boolean)

/**
 * Verb position + entity words (nearest first) of a single RPC op name, transport prefix (`trpc:`, `gql:mutation:`)
 * dropped: `deleteProject` / `delete_project` (leading word), `project.delete` (trailing dotted segment).
 * `null` for REST (`METHOD /path`) and batch op ids.
 */
export function rpcOpNameParts(
  opId: string,
): { readonly verb: string; readonly entity: string[] } | null {
  const leaf = opId.split(':').at(-1) ?? ''
  if (!leaf || /[\s,#]/.test(leaf)) return null
  const segs = leaf.split(/[./]/).filter(Boolean).map(opWords)
  const last = segs.pop() ?? []
  if (last.length === 0) return null
  const head = last.length > 1 ? [last.slice(1)] : []
  const entity = [...head, ...segs.reverse()].flatMap(w => [
    w.join('_'),
    ...(w.length > 1 ? [w.at(-1)!] : []),
  ])
  return { verb: last[0]!, entity }
}

/** Structural delete effect: REST `DELETE`, or a non-read, non-batch RPC op whose verb position is a delete verb. */
export function isDeleteOperation(tpl: CompiledRequestTemplate, method: string): boolean {
  if (tpl.decoded.isReadOperation || tpl.decoded.isBatch) return false
  if (tpl.decoded.transport === 'rest') return method.toUpperCase() === 'DELETE'
  return DELETE_EFFECT_VERBS.has(rpcOpNameParts(tpl.decoded.opId)?.verb ?? '')
}
export const WITNESS_REPLAY_ROUNDS = 2
// kovo-cap: physical:WITNESS_REPLAY_EGRESS_GUARD — cited exchanges re-executed per round (bounds target egress).
export const MAX_TRACE_EXCHANGES = 32
// kovo-cap: physical:WITNESS_HOP_EGRESS_GUARD — ordered attacker hops (terminal included) replayed per round.
export const MAX_ATTACKER_HOPS = 4
// Response leaves diffed per frame; a larger body fails closed (`response_leaf_limit_exceeded`) instead of silently
// dropping victim ids / canaries past the ceiling (candidate-selection clips emit `response_leaf_truncated.<stage>`).
export const MAX_JSON_LEAVES = WITNESS_RESPONSE_MAX_JSON_LEAVES
// kovo-cap: render:diagnostic detail shown to the investigator
const DETAIL_CHARS = 240
export const ANON_PRINCIPAL = 'anon'

export type WitnessArm =
  | 'victim_setup'
  | 'victim_baseline_read'
  | 'attacker_baseline_read'
  | 'attacker_own_fk_control'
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
  | 'victim_setup_failed'
  | 'victim_seed_slot_missing'
  | 'frame_compile_failed'
  | 'readback_unavailable'
  | 'transport_error'
  | 'admission_denied'
  | 'attacker_step_invalid'
  | 'capability_unbound'
  | 'entity_slot_ambiguous'
  | 'attacker_steps_limit_exceeded'
  | 'trace_exchange_limit_exceeded'
  | 'response_leaf_limit_exceeded'
  | 'tenant_isolation_poisoned_by_prior_invite'
  | 'secondary_fk_unplannable'
  | 'privileged_control_rejected'

export interface WitnessReplaysExecutedEvent {
  readonly type: 'swarm.verify_finding.witness_replays_executed'
  readonly rounds: number
  readonly exchangesExecuted: number
  readonly mode: TraceReplayMode
  readonly witnessMode: AuthzWitnessMode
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
  readonly arms: Readonly<Partial<Record<WitnessArm, string>>>
  readonly hops: readonly string[]
  readonly capabilities: readonly string[]
  readonly reboundEntityIds: number
}

export interface WitnessReplaySuccess {
  readonly ok: true
  readonly mode: TraceReplayMode
  readonly witnessMode: AuthzWitnessMode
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
  readonly sourceLog: HostFactLog
  /** Extra session logs scanned only for prior cross-tenant invites (Mode D fallback: the run's `deps.factLog`). */
  readonly taintLogs?: readonly HostFactLog[]
  readonly exchangeIds: readonly string[]
  readonly terminalExchangeId?: string
  readonly attackerSteps?: readonly string[]
  readonly seals?: readonly { readonly exchangeId: string; readonly jsonPath: string }[]
  readonly allowHeaderNames?: readonly string[]
  readonly observedTenantHeaders?: readonly string[]
  readonly personaLedger?: {
    listTenantHeaders(): readonly { headerName: string; value: string; tenant: string }[]
    list?(): readonly TenantEntityRef[]
  } | null
  /** Run entity factory: auto-seeds a fresh victim entity per round when no victim write is recorded. */
  readonly entityFactory?: WitnessEntityFactoryPort | null
  readonly entitySlot?: string
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly transport: LiveChoreographTransport
  readonly privilegedPersona?: string
  readonly oracle?: string
  readonly rounds?: number
  readonly emit?: (event: WitnessReplaysExecutedEvent) => void
  /** Secret-free planner counters (`verify.witness_replay.response_leaf_truncated.<stage>`). */
  readonly emitTelemetryCounter?: (event: VerifyTelemetryCounterEvent) => void
  /** Plane-1 captured working reads: readback templates when no cited / logged read qualifies (replayed live). */
  readonly capturedReadTemplates?: () => readonly CapturedReadTemplate[]
}

export interface TraceStep {
  readonly fact: Readonly<HostExchangeFact>
  readonly persona: string
  readonly tpl: CompiledRequestTemplate
}
export interface TracePlan {
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  readonly prelude: readonly TraceStep[]
  readonly readback: TraceStep | null
  readonly victimPersona: string
  readonly privilegedPersona: string | null
  readonly anonKeepsMutation: boolean
  readonly mode: TraceReplayMode
  readonly witnessMode: AuthzWitnessMode
  readonly baselineRead: BaselineReadPlan | null
  readonly secondaryFk: SecondaryFkWriteModePlan | null
  readonly hopCredentialBindings: readonly HopCredentialBinding[]
  readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
  readonly anchor: TraceStep | null
  readonly factorySeed: FactorySeedPlan | null
  /** Same-persona `x-*` credential mints replayed first each round, bound per consumer step (`cap:aux_<k>:<path>`). */
  readonly auxCredMints: readonly AuxCredMintStep[]
  readonly stepCredBindings: ReadonlyMap<string, readonly HopCredentialBinding[]>
}

const SECONDARY_FK_UNPLANNABLE =
  'tenancy_secondary_fk requested but no FK slot of the write binds to a recorded victim baseline listing (Mode 3)'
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

const segments = (p: string): string[] => p.split(/[./[\]]+/).filter(Boolean)
export interface JsonLeafWalk {
  readonly leaves: Map<string, string>
  readonly truncated: boolean
  /** Structured fail-closed cause, surfaced in the `response_leaf_limit_exceeded` detail; null when not truncated. */
  readonly truncationCause: FlightLeafTruncationCause | null
}

export function jsonLeaves(
  raw: string | null | undefined,
  responseHeaders?: Readonly<Record<string, string>> | null,
): JsonLeafWalk {
  return extractFlightAwareJsonLeaves(raw, responseHeaders, MAX_JSON_LEAVES)
}

export function leafLimitFailure(
  walk: JsonLeafWalk,
  what: string,
  key: string | null,
): WitnessReplayFailure | null {
  if (!walk.truncated) return null
  const cause = walk.truncationCause ?? 'unknown'
  const msg = `${what} response exceeds ${MAX_JSON_LEAVES} JSON leaves or depth ${VERIFY_PAYLOAD_MAX_LEAF_DEPTH} (cause: ${cause})`
  return fail('response_leaf_limit_exceeded', msg, key)
}
const leafSinkOf = (input: ReplayTraceInput) =>
  witnessLeafTruncationSink(input, input.emitTelemetryCounter, input.oracle ?? 'witness_replay')

export function jsonPointer(raw: string): string {
  const segs = segments(raw.trim().replace(/^\$/, ''))
  return segs.length > 0 ? `/${segs.join('/')}` : ''
}

function mintedValues(s: TraceStep): string[] {
  const leaves = jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves
  return [...leaves.values()].filter(v => !requestCarriesId(s, v))
}

function uncitedSteps(
  input: ReplayTraceInput,
  terminal: TraceStep,
  cited: ReadonlySet<string>,
  allow: ReadonlySet<string> | undefined,
  keep: (f: Readonly<HostExchangeFact>) => boolean,
  actorOk: (actor: string) => boolean = a => a !== terminal.persona,
): TraceStep[] {
  const out: TraceStep[] = []
  for (const f of input.sourceLog.orderedExchanges()) {
    const ok = typeof f.actor === 'string' && actorOk(f.actor) && input.personas.has(f.actor)
    if (ok && !cited.has(f.exchangeId) && keep(f))
      out.push({ fact: f, persona: f.actor as string, tpl: templateOf(f, allow) })
  }
  return out
}

const isOkFact = (f: Readonly<HostExchangeFact>): boolean =>
  f.status !== null && f.status >= 200 && f.status < 300

function pickReadback(
  input: ReplayTraceInput,
  steps: readonly TraceStep[],
  terminal: TraceStep,
  setup: readonly TraceStep[],
  victimPersona: string,
  allow: ReadonlySet<string> | undefined,
  seedValues: readonly string[] = [],
  boundValues: readonly string[] = [],
  sharedParentIds: readonly string[] = [],
): TraceStep | null {
  const citedIds = new Set(steps.map(s => s.fact.exchangeId))
  const sameTenantAsTerminal = sameTenant(input, victimPersona, terminal.persona)
  const peers = sameTenantAsTerminal
    ? new Set([...input.personas.keys()].filter(p => sameTenant(input, p, victimPersona)))
    : new Set([victimPersona])
  let loggedCache: TraceStep[] | null = null
  const loggedAll = (): TraceStep[] =>
    (loggedCache ??= uncitedSteps(
      input,
      terminal,
      citedIds,
      allow,
      () => true,
      a => peers.has(a),
    ))
  return selectWitnessReadback({
    steps,
    terminal,
    setup,
    victimPersona,
    sameTenantAsTerminal,
    sameTenantPersonas: peers,
    seedValues,
    boundValues,
    sharedParentIds,
    loggedAll,
    onTruncated: leafSinkOf(input),
    capturedReadback: pick => pickCapturedReadback(input, { terminal, allow, ...pick }),
  })
}

interface PlanSteps {
  readonly allow: ReadonlySet<string> | undefined
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
  readonly cited: ReadonlySet<string>
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
}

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
  const actor = fact.actor ?? ANON_PRINCIPAL
  return fail(
    'terminal_actor_unapproved',
    `terminal ${fact.exchangeId} was sent by actor "${actor}", not an approved attacker persona (approved: ${approved})`,
  )
}

function resolveSteps(input: ReplayTraceInput): PlanSteps | WitnessReplayFailure {
  const { allow, tenantHeadersByTenant } = discoverTenantHeaders(input)
  const hopIds = input.attackerSteps ?? []
  if (hopIds.length > MAX_ATTACKER_HOPS) {
    const msg = `${hopIds.length} attackerSteps cited; at most ${MAX_ATTACKER_HOPS} hops are replayed per round`
    return fail('attacker_steps_limit_exceeded', msg)
  }
  const termCite = input.terminalExchangeId ? [input.terminalExchangeId] : []
  const cited = [...new Set([...input.exchangeIds, ...hopIds, ...termCite])]
  if (cited.length > MAX_TRACE_EXCHANGES) {
    const msg = `${cited.length} unique exchanges cited; at most ${MAX_TRACE_EXCHANGES} are replayed per round`
    return fail('trace_exchange_limit_exceeded', msg)
  }
  const facts = attributeCredentialActor(input, input.sourceLog.orderedExchanges(cited))
  if (facts.length === 0)
    return fail('trace_not_found', 'none of the cited exchange ids exist in the host fact log')
  const steps: TraceStep[] = facts
    .filter(f => typeof f.actor === 'string' && input.personas.has(f.actor))
    .map(f => ({ fact: f, persona: f.actor as string, tpl: templateOf(f, allow) }))
  const byId = (id: string) => steps.find(s => s.fact.exchangeId === id)
  const terminalId = input.terminalExchangeId ?? hopIds.at(-1)
  const terminal = terminalId ? byId(terminalId) : steps.at(-1)
  if (!terminal) return terminalFailure(terminalId, facts, input.personas)
  const key = terminal.tpl.operationKey
  const hops: TraceStep[] = []
  for (const id of hopIds) {
    if (id === terminal.fact.exchangeId) continue
    const hop = byId(id)
    if (!hop || hop.fact.seq >= terminal.fact.seq) {
      const msg = attackerStepInvalidDetail(id, facts, input.personas, terminal)
      return fail('attacker_step_invalid', msg, key)
    }
    hops.push(hop)
  }
  hops.sort((a, b) => a.fact.seq - b.fact.seq)
  return { allow, tenantHeadersByTenant, cited: new Set(cited), steps, terminal, hops }
}

const allowsSetupFree = (oracle: string | undefined): boolean =>
  oracle === undefined || oracle === 'intra_tenant_rbac_bfla'

function anonKeepsMutation(input: ReplayTraceInput, terminal: TraceStep, victim: string): boolean {
  if (terminal.tpl.decoded.transport === 'rest') return false
  const rbac = input.oracle
    ? input.oracle === 'intra_tenant_rbac_bfla'
    : sameTenant(input, victim, terminal.persona)
  return !rbac
}

function isSetupFreeAdminMutation(
  input: ReplayTraceInput,
  terminal: TraceStep,
  privilegedPersona: string,
): boolean {
  if (input.oracle !== 'intra_tenant_rbac_bfla' || terminal.tpl.decoded.isReadOperation)
    return false
  if (!sameTenant(input, privilegedPersona, terminal.persona)) return false
  const { status, responseHeaders: headers, rawResponseBody: body } = terminal.fact
  if (status === null || status < 200 || status >= 300) return false
  return (
    decodeProtocolResponse(terminal.tpl.decoded, {
      status,
      headers,
      ...(body !== null ? { body } : {}),
    }).outcome === 'ok'
  )
}

/**
 * Finalize a plan (no anchor / factory seed unless set) and attach auxiliary `x-*` credential mints for its non-hop
 * replay steps; fails closed over the round cap.
 */
function withAuxCredMints(
  input: ReplayTraceInput,
  cited: ReadonlySet<string>,
  allow: ReadonlySet<string> | undefined,
  partial: Omit<TracePlan, 'auxCredMints' | 'stepCredBindings' | 'anchor' | 'factorySeed'> &
    Partial<TracePlan>,
): TracePlan | WitnessReplayFailure {
  // Delete / read-semantics mode is resolved at plan time (one authoritative decision; the replayer never flips it).
  const plan = withResolvedReplayMode({ anchor: null, factorySeed: null, ...partial }, input)
  const base = plan.secondaryFk ?? plan.baselineRead
  const consumers = [
    ...plan.prelude.filter(s => !plan.hops.includes(s)),
    ...[plan.readback, base?.victimBaseline, base?.attackerBaseline].filter(s => s != null),
  ]
  const aux = planAuxCredMints({
    sourceLog: input.sourceLog,
    personas: input.personas,
    consumers,
    excluded: new Set([...cited, ...plan.hops.map(h => h.fact.exchangeId)]),
    templateOf: f => templateOf(f, allow),
  })
  if (aux !== 'over_limit') return { ...plan, ...withHopCredReuse(plan, consumers, aux) }
  const oracleId = input.oracle ?? 'witness_replay'
  input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: AUX_CRED_MINT_LIMIT_COUNTER,
    oracleId,
  })
  const msg =
    'session-minted x-* credentials of replayed victim/baseline steps need more mint steps than the round cap'
  return fail('capability_unbound', msg, plan.terminal.tpl.operationKey)
}

export function planTrace(input: ReplayTraceInput): TracePlan | WitnessReplayFailure {
  const resolved = resolveSteps(input)
  if (isFailure(resolved)) return resolved
  const { allow, tenantHeadersByTenant, cited, steps, terminal } = resolved
  const hops = [...resolved.hops]
  const [key, onTruncated] = [terminal.tpl.operationKey, leafSinkOf(input)]
  const overLimit = (frames: readonly TraceStep[]): WitnessReplayFailure | null => {
    for (const s of frames) {
      const f = leafLimitFailure(
        jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders),
        `recorded exchange ${s.fact.exchangeId}`,
        key,
      )
      if (f) return f
    }
    return null
  }
  const chainErr = overLimit([terminal, ...hops])
  if (chainErr) return chainErr
  const credsOf = (): HopCredentialBinding[] => [
    ...hops.flatMap((h, i) => detectHopMintedCredentialRef(hops.slice(0, i), h)),
    ...detectHopMintedCredentialRef(hops, terminal),
  ]
  let hopCreds = credsOf()
  // An unbound credential minted by an UNCITED earlier exchange of the same persona is promoted to a hop (bounded by
  // MAX_ATTACKER_HOPS, terminal included) before failing closed; promoted hops re-mint every round like cited ones.
  for (;;) {
    const s = [...hops, terminal].find(x => findStaticCredHeader(x, hopCreds, input.personas))
    if (!s) break
    const bad = findStaticCredHeader(s, hopCreds, input.personas)!
    const excluded = new Set([...cited, ...hops.map(h => h.fact.exchangeId)])
    const mint =
      hops.length + 2 <= MAX_ATTACKER_HOPS
        ? findUncitedMintHop(input.sourceLog, f => templateOf(f, allow), s, bad, excluded)
        : null
    if (!mint)
      return fail(
        'capability_unbound',
        `static or unminted credential in header ${bad} is not bound to an earlier hop in this round`,
        key,
      )
    const mintErr = overLimit([mint])
    if (mintErr) return mintErr
    hops.push(mint)
    hops.sort((a, b) => a.fact.seq - b.fact.seq)
    hopCreds = credsOf()
  }
  const before = steps.filter(
    s => s.fact.seq < terminal.fact.seq && s.persona !== terminal.persona && !hops.includes(s),
  )
  const sameOp = (s: TraceStep) =>
    s.tpl.operationKey === key ||
    (terminal.tpl.decoded.transport === 'next-action' &&
      s.tpl.decoded.transport === 'next-action' &&
      Boolean(terminal.tpl.decoded.opId) &&
      s.tpl.decoded.opId === terminal.tpl.decoded.opId)
  const witnesses = before.filter(s => sameOp(s) && sameTenant(input, s.persona, terminal.persona))
  const uncitedSameOp = () =>
    uncitedSteps(input, terminal, cited, allow, f => f.seq < terminal.fact.seq).filter(sameOp)
  const privPick = selectPrivilegedPersona(input, terminal, witnesses, uncitedSameOp)
  if (privPick.inverted) return fail('privileged_control_rejected', privPick.inverted, key)
  const candidates = before.filter(s => !witnesses.includes(s))
  const okWrite = (s: TraceStep) => !s.tpl.decoded.isReadOperation && isOkSetupWrite(s)
  let attackerOwnedCache: Set<string> | null = null
  const ownArgs = {
    ...{ sourceLog: input.sourceLog, personas: input.personas, terminal, tenantHeadersByTenant },
    tenantEntities: input.personaLedger?.list?.() ?? [],
    templateOf: (f: Readonly<HostExchangeFact>) => templateOf(f, allow),
  }
  const attackerOwned = (): Set<string> => (attackerOwnedCache ??= attackerOwnedValuesOf(ownArgs))
  const factorySeedOf = () =>
    resolveFactorySeed(
      input.personas,
      terminal,
      hops,
      attackerOwned(),
      victimObservedValuesOf(ownArgs, attackerOwned()),
    )
  let victim = candidates.find(okWrite)?.persona
  let setup = candidates.filter(s => s.persona === victim && okWrite(s))
  // A cited victim step that is only a read-shaped Flight action (`[victim_flight_read, attacker_probe]`) seeds no slot:
  // still back-resolve the victim's earlier uncited create (the cited read stays a readback candidate).
  const readOnlySetup = setup.length > 0 && setup.every(isOkReadbackStep)
  if (!victim || readOnlySetup) {
    const found = resolveVictimBackSetup({
      personas: input.personas,
      steps,
      terminal,
      earlierWrites: uncitedSteps(input, terminal, cited, allow, f => f.seq < terminal.fact.seq),
      uncitedOk: () => uncitedSteps(input, terminal, cited, allow, isOkFact),
      attackerOwned,
      tenantHeadersByTenant,
      onTruncated,
    })
    if (found && (!victim || found.persona === victim)) [victim, setup] = [found.persona, [found]]
  }
  const setupErr = overLimit(setup)
  if (setupErr) return setupErr
  const carried = carriedRequestText([terminal, ...hops])
  const setupIds = new Set(setup.map(s => s.fact.exchangeId))
  const isVictimOk = (f: Readonly<HostExchangeFact>) =>
    f.actor === victim && isOkFact(f) && !setupIds.has(f.exchangeId)
  const uncitedVictimOk = victim ? uncitedSteps(input, terminal, cited, allow, isVictimOk) : []
  const readbackEcho = victim
    ? gatherVictimReadbackEcho({ victim, terminal, steps, setup, uncitedVictimOk, onTruncated })
    : undefined
  setup = pruneIdOnlyActionSetup(
    setup,
    carried,
    terminal.fact.rawResponseBody ?? '',
    input.sourceLog,
    readbackEcho,
  )
  const termVals = carriedValues([terminal])
  const allSeeds = victim
    ? seedSlotsOf(
        setup,
        carried,
        terminal.fact.rawResponseBody ?? '',
        input.sourceLog,
        readbackEcho,
        termVals,
      )
    : new Map<TraceStep, string[]>()
  const pin = input.entitySlot ? jsonPointer(input.entitySlot) : ''
  const binds = (s: TraceStep) =>
    pin
      ? termVals.has(
          jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves.get(pin) ?? '\u0000',
        )
      : mintedValues(s).some(v => termVals.has(v))
  // An unbound victim write (no setup response emits a value the terminal carries) never blocks Mode 2/3 planning.
  const seedBound = setup.some(binds)
  const priv = allSeeds.size > 0 ? privPick.persona : privPick.setupFree()
  const samePriv = Boolean(priv && sameTenant(input, priv, terminal.persona))
  const hasSetupFreeRbac =
    samePriv &&
    ((!victim && allowsSetupFree(input.oracle)) ||
      (Boolean(victim) && allSeeds.size === 0 && isSetupFreeAdminMutation(input, terminal, priv!)))
  const hasVictimSeedSetup = Boolean(victim && allSeeds.size > 0 && seedBound)
  const decision = planAuthzWitnessMode(
    {
      sourceLog: input.sourceLog,
      personas: input.personas,
      steps,
      terminal,
      hops,
      ...(input.oracle ? { oracle: input.oracle } : {}),
      hasVictimSeedSetup,
      hasSetupFreeRbac,
      allowedTenantHeaders: allow ?? new Set(),
      tenantHeadersByTenant,
      tenantEntities: input.personaLedger?.list?.() ?? [],
      templateOf: f => templateOf(f, allow),
      onSecondaryFkScanTruncated: witnessSecondaryFkScanSink(input),
      mutationSlotValue: mutationSlotValueOf(terminal),
      attributeActor: f => attributedActorOf(input, f),
    },
    hopCreds,
  )
  const fkGate = { planned: decision.secondaryFk, terminal, hasVictimSeedSetup, attackerOwned }
  // Factory-seed fallback whenever no recorded victim setup binds the terminal (not only when no victim exists).
  const factoryFallback = () =>
    factorySeedFallbackApplies(input, seedBound) ? factorySeedOf() : null
  const fkUnplannable = failsUnplannedSecondaryFk(input, fkGate)
  const fkSeed = fkUnplannable ? factoryFallback() : null
  if (fkUnplannable && !fkSeed)
    return fail('secondary_fk_unplannable', SECONDARY_FK_UNPLANNABLE, key)
  // A Mode 3 secondary-FK plan keeps `write` (its mutation canary rides the FK write; the kernel mode is overridden).
  const mode: TraceReplayMode = terminal.tpl.decoded.isReadOperation
    ? 'read'
    : isDeleteOperation(terminal.tpl, terminal.fact.method) && !decision.secondaryFk
      ? 'delete'
      : 'write'
  const mkPlan = (v: string, extra: Partial<TracePlan>) =>
    withAuxCredMints(input, cited, allow, {
      terminal,
      hops,
      prelude: hops,
      readback: null,
      victimPersona: v,
      privilegedPersona: priv,
      anonKeepsMutation: false,
      mode,
      witnessMode: decision.witnessMode,
      baselineRead: null,
      secondaryFk: null,
      hopCredentialBindings: hopCreds,
      seedSlots: new Map(),
      ...extra,
    })
  const anchorBase = decision.secondaryFk?.victimBaseline ?? decision.baselineRead?.victimBaseline
  if (anchorBase) {
    const baseErr = overLimit([anchorBase])
    if (baseErr) return baseErr
    const victimHop = victimPersonaStepDetail(hops, anchorBase.persona, terminal)
    if (victimHop) return fail('attacker_step_invalid', victimHop, key)
    return mkPlan(anchorBase.persona, {
      baselineRead: decision.baselineRead,
      secondaryFk: decision.secondaryFk,
      readback: decision.secondaryFk?.readback ?? null,
    })
  }
  if (decision.witnessMode === 'rbac_setup_free' && priv)
    return mkPlan(priv, {
      readback: pickReadback(
        input,
        steps,
        terminal,
        [],
        priv,
        allow,
        [],
        rbacSetupFreeTargetIds(terminal),
      ),
    })
  const makeFactoryPlan = (factorySeed: FactorySeedPlan) => {
    const victimPersona = factorySeed.victimPersona
    const bound = [factorySeed.targetValue]
    const readback = pickReadback(input, steps, terminal, [], victimPersona, allow, [], bound)
    const anonKeeps = anonKeepsMutation(input, terminal, victimPersona)
    return mkPlan(victimPersona, { factorySeed, readback, anonKeepsMutation: anonKeeps })
  }
  const seed = fkSeed ?? (!victim ? factoryFallback() : null)
  if (seed) return makeFactoryPlan(seed)
  if (!victim) {
    const before = (f: Readonly<HostExchangeFact>) => f.seq < terminal.fact.seq
    const uncitedWrites = uncitedSteps(input, terminal, cited, allow, before).filter(
      s => !s.tpl.decoded.isReadOperation,
    )
    const factoryWired = Boolean(input.entityFactory)
    const detail = noVictimSetupDetail({
      factoryWired,
      personas: input.personas,
      terminal,
      hops,
      uncitedWrites,
    })
    return fail('no_victim_setup', detail, key)
  }
  const victimHop = victimPersonaStepDetail(hops, victim, terminal)
  if (victimHop) return fail('attacker_step_invalid', victimHop, key)
  if (allSeeds.size === 0) {
    const settled = settleSeedMiss(
      { input, steps, terminal, hops, setup, carried },
      {
        planTrace,
        fail,
        jsonLeaves,
        templateOf: f => templateOf(f, allow),
      },
    )
    const missed = isFailure(settled) && settled.failureCode === 'victim_seed_slot_missing'
    const fallback =
      isFailure(settled) && input.entityFactory && (missed || !seedBound) ? factorySeedOf() : null
    return fallback ? makeFactoryPlan(fallback) : settled
  }
  const seeded = { steps, terminal, setup, victim, allSeeds, binds, seedBound, hops }
  const ctx = { uncitedVictimOk, overLimit, onTruncated, tenantHeadersByTenant, attackerOwned }
  const finished = finishSeededPlan(input, allow, mkPlan, { ...seeded, ...ctx })
  const unboundSeed = isFailure(finished) ? factoryFallback() : null
  return unboundSeed ? makeFactoryPlan(unboundSeed) : finished
}

type SeededPorts = 'pickReadback' | 'cascadeParents' | 'mkPlan'
/** Bind the planner-owned ports (readback pick, cascade parents, plan factory) of `finalizeSeededPlan`. */
function finishSeededPlan(
  input: ReplayTraceInput,
  allow: ReadonlySet<string> | undefined,
  mkPlan: (v: string, extra: Partial<TracePlan>) => TracePlan | WitnessReplayFailure,
  c: Omit<SeededPlanCtx, SeededPorts> & {
    readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
    readonly attackerOwned: () => Set<string>
  },
): TracePlan | WitnessReplayFailure {
  const { steps, terminal, setup, victim } = c
  const anonKeeps = anonKeepsMutation(input, terminal, victim)
  return finalizeSeededPlan({
    ...c,
    pickReadback: (seedValues, cascade) =>
      pickReadback(input, steps, terminal, setup, victim, allow, seedValues, [], cascade),
    cascadeParents: () =>
      sharedCascadeParentIds({
        setup,
        terminal,
        victimTenant: tenantOf(input, victim),
        attackerOwnedValues: c.attackerOwned(),
        tenantHeadersByTenant: c.tenantHeadersByTenant,
      }),
    mkPlan: extra => mkPlan(victim, { anonKeepsMutation: anonKeeps, ...extra }),
  })
}
