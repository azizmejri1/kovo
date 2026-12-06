/**
 * C17-E6 + C21-W0e witness replay PLAN — pure (no transport) half of `TraceWitnessReplayer`: victim setup (or
 * back-resolution), the `AuthzWitnessMode` arms plus setup-free RBAC, auto tenant headers, and readbacks.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { decodeTemplate, type CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import {
  detectHopMintedCredentialRef,
  extractFlightAwareJsonLeaves,
  findUncitedMintHop,
  NON_TENANT_HEADERS,
  planAuthzWitnessMode,
  type AuthzWitnessMode,
  type BaselineReadPlan,
  type HopCredentialBinding,
  type SecondaryFkWriteModePlan,
  type TenantEntityRef,
} from './trace-witness-modes.ts'
import {
  carriesSecondaryFkSlot,
  noVictimSetupDetail,
  resolveFactorySeed,
  type FactorySeedPlan,
  type WitnessEntityFactoryPort,
} from './trace-witness-factory-seed.ts'
import {
  carriedRequestText,
  isPatchableLeaf,
  seedSlotsOf,
  stringBodyLeaves,
} from './trace-witness-seed-slots.ts'
import { settleSeedMiss } from './trace-witness-terminal-retarget.ts'
import { samePathVictimWrite } from './trace-witness-victim-resolve.ts'
import {
  attackerStepInvalidDetail,
  victimPersonaStepDetail,
} from './trace-witness-step-diagnostics.ts'

export { CREDENTIAL_HEADERS, type AuthzWitnessMode, type HopCredentialBinding }

/** Tenancy-kernel replay mode: a bodyless `DELETE` terminal settles on the kernel's `delete` branch (no mutation canary). */
export type TraceReplayMode = 'read' | 'write' | 'delete'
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
const isNonBrokerCredHeader = (name: string): boolean =>
  CREDENTIAL_HEADERS.has(name) && name.startsWith('x-')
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
  | 'secondary_fk_unplannable'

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
  const body =
    fact.rawRequestBody !== null && fact.rawRequestBody.length > 0 ? fact.rawRequestBody : undefined
  return decodeTemplate({
    origin: fact.origin,
    method: fact.method,
    path: fact.pathAndQuery,
    headers,
    ...(body !== undefined ? { body } : {}),
    ...(attested.size > 0 ? { allowHeaderNames: attested } : {}),
  })
}

export interface JsonLeafWalk {
  readonly leaves: Map<string, string>
  readonly truncated: boolean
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
  const msg = `${what} response exceeds ${MAX_JSON_LEAVES} JSON leaves or depth ${VERIFY_PAYLOAD_MAX_LEAF_DEPTH}`
  return walk.truncated ? fail('response_leaf_limit_exceeded', msg, key) : null
}

export function jsonPointer(raw: string): string {
  const segs = segments(raw.trim().replace(/^\$/, ''))
  return segs.length > 0 ? `/${segs.join('/')}` : ''
}

function mintedValues(s: TraceStep): string[] {
  const sent = requestText(s)
  const leaves = jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves
  return [...leaves.values()].filter(v => !sent.includes(v))
}

const tenantOf = (input: ReplayTraceInput, persona: string): string =>
  input.personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''
const sameTenant = (input: ReplayTraceInput, a: string, b: string): boolean =>
  tenantOf(input, a) !== '' && tenantOf(input, a) === tenantOf(input, b)
const responseValues = (s: TraceStep): Set<string> =>
  new Set(jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves.values())

function uncitedSteps(
  input: ReplayTraceInput,
  terminal: TraceStep,
  cited: ReadonlySet<string>,
  allow: ReadonlySet<string> | undefined,
  keep: (f: Readonly<HostExchangeFact>) => boolean,
): TraceStep[] {
  const out: TraceStep[] = []
  for (const f of input.sourceLog.orderedExchanges()) {
    const ok =
      typeof f.actor === 'string' && f.actor !== terminal.persona && input.personas.has(f.actor)
    if (ok && !cited.has(f.exchangeId) && keep(f))
      out.push({ fact: f, persona: f.actor as string, tpl: templateOf(f, allow) })
  }
  return out
}

function backResolveSetup(
  input: ReplayTraceInput,
  terminal: TraceStep,
  cited: ReadonlySet<string>,
  allow: ReadonlySet<string> | undefined,
): TraceStep | null {
  const carried = carriedValues([terminal])
  const earlier = uncitedSteps(input, terminal, cited, allow, f => f.seq < terminal.fact.seq)
  for (const s of earlier.reverse()) {
    if (!s.tpl.decoded.isReadOperation && mintedValues(s).some(v => carried.has(v))) return s
  }
  return samePathVictimWrite(input.personas, terminal, earlier)
}

const identWords = (ident: string): string[] =>
  ident
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)

const gqlStem = (field: string): string => {
  const w = identWords(field)
  return (w.length > 1 ? w.slice(1) : w).join('')
}
const opParts = (tpl: CompiledRequestTemplate) => {
  const [, kind = '', names = ''] = tpl.decoded.opId.split(':')
  return { kind, names: names.split(',').filter(Boolean) }
}
const mountOf = (p: string): string => p.slice(0, p.lastIndexOf('/'))

/** Same-resource read family of a multiplexed write (tRPC router, GraphQL stem, Next-Action page/API/Flight). */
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
    return (
      read.kind === 'query' && read.names.some(n => stems.some(st => n.toLowerCase().includes(st)))
    )
  }
  if (t.transport === 'next-action') {
    if (r.transport !== 'rest' || !r.isReadOperation) return false
    if (r.key.pathTemplate === t.key.pathTemplate || r.key.pathTemplate.startsWith('/api/'))
      return true
    return Object.entries(s.fact.responseHeaders).some(
      ([k, v]) =>
        k.toLowerCase() === 'content-type' && v.toLowerCase().includes('text/x-component'),
    )
  }
  return false
}

function fieldOverlap(terminal: TraceStep, s: TraceStep): number {
  const sent = new Set(stringBodyLeaves(terminal.tpl).map(l => leafKey(l.path)))
  const seen = new Set(
    [...jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves.keys()].map(leafKey),
  )
  return [...sent].filter(k => seen.has(k)).length
}

const isOkRead = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300

function bestFamilyRead(terminal: TraceStep, pool: readonly TraceStep[]): TraceStep | null {
  let best: TraceStep | null = null
  let bestScore = -1
  for (const s of pool) {
    if (!isOkRead(s) || !sameFamilyRead(terminal, s)) continue
    const score = fieldOverlap(terminal, s)
    if (score >= bestScore) [best, bestScore] = [s, score]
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
  seedValues: readonly string[] = [],
): TraceStep | null {
  const isVR = (s: TraceStep) =>
    s.persona === victimPersona && s !== terminal && s.tpl.decoded.isReadOperation
  const reads = steps.filter(isVR)
  const rest = terminal.tpl.decoded.transport === 'rest'
  const samePath = (s: TraceStep) =>
    s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate
  const same = reads.find(s =>
    rest ? samePath(s) : s.tpl.operationKey === terminal.tpl.operationKey,
  )
  const minted = new Set(setup.flatMap(mintedValues))
  const bound = [...carriedValues([terminal])].filter(v => minted.has(v))
  const created = mintedValues(terminal)
  const binds = (s: TraceStep) =>
    bound.some(v => carriedValues([s]).has(v)) ||
    (s.fact.seq > terminal.fact.seq && created.some(v => responseValues(s).has(v)))
  const citedIds = new Set(steps.map(s => s.fact.exchangeId))
  const loggedReads = () =>
    uncitedSteps(input, terminal, citedIds, allow, f => f.actor === victimPersona).filter(isVR)
  // Cross-tenant write: the tenancy kernel's before readback must echo the victim seed, so a same-path read that never
  // echoes the setup's seeded value (a child listing) yields to a bound victim read that does (the parent record).
  const echoes = (s: TraceStep) => seedValues.some(v => (s.fact.rawResponseBody ?? '').includes(v))
  const needsEcho =
    seedValues.length > 0 &&
    !terminal.tpl.decoded.isReadOperation &&
    !sameTenant(input, victimPersona, terminal.persona)
  if (same && (!needsEcho || echoes(same))) return same
  const echoing = needsEcho
    ? [...reads, ...loggedReads()].find(s => isOkRead(s) && binds(s) && echoes(s))
    : undefined
  const kept = echoing ?? same
  if (kept) return kept
  const hit =
    reads.find(binds) ??
    bestFamilyRead(terminal, reads) ??
    (!rest ? reads.find(samePath) : undefined) ??
    (terminal.tpl.decoded.transport === 'next-action' ? reads.at(-1) : undefined)
  if (hit) return hit
  const logged = loggedReads()
  const loggedBound = logged.find(s => binds(s) && (rest || samePath(s)))
  if (loggedBound) return loggedBound
  return rest
    ? ([...logged].reverse().find(s => isOkRead(s) && samePath(s)) ?? null)
    : bestFamilyRead(terminal, logged)
}

interface PlanSteps {
  readonly allow: ReadonlySet<string> | undefined
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
  readonly cited: ReadonlySet<string>
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
}

function discoverTenantHeaders(input: ReplayTraceInput) {
  const allow = new Set<string>()
  const byTenant = new Map<string, Map<string, string>>()
  const put = (t: string, h: string, v: string) => {
    if (!t || !v || CREDENTIAL_HEADERS.has(h)) return
    const m = byTenant.get(t) ?? byTenant.set(t, new Map()).get(t)!
    if (!m.has(h)) m.set(h, v)
  }
  for (const h of [...(input.allowHeaderNames ?? []), ...(input.observedTenantHeaders ?? [])]) {
    const lc = h.trim().toLowerCase()
    if (lc && !CREDENTIAL_HEADERS.has(lc)) allow.add(lc)
  }
  for (const r of input.personaLedger?.listTenantHeaders() ?? []) {
    const lc = r.headerName.trim().toLowerCase()
    if (lc && !CREDENTIAL_HEADERS.has(lc) && allow.add(lc))
      put(r.tenant.trim().toLowerCase(), lc, r.value.trim())
  }
  const perHdr = new Map<string, Map<string, Set<string>>>()
  for (const f of input.sourceLog.orderedExchanges()) {
    const t = f.actor ? tenantOf(input, f.actor) : ''
    if (!t) continue
    for (const [k, rawV] of Object.entries(f.requestHeaders)) {
      const lc = k.trim().toLowerCase()
      if (!rawV.trim() || NON_TENANT_HEADERS.has(lc)) continue
      const tm = perHdr.get(lc) ?? perHdr.set(lc, new Map()).get(lc)!
      ;(tm.get(t) ?? tm.set(t, new Set()).get(t)!).add(rawV.trim())
    }
  }
  for (const [lc, tm] of perHdr) {
    const uniq = [...tm.values()].filter(s => s.size === 1).map(s => [...s][0]!)
    if (tm.size >= 2 && new Set(uniq).size >= 2) allow.add(lc)
    const claimed = new Set(uniq)
    for (const [t, vs] of tm) {
      const own = vs.size === 1 ? [...vs] : [...vs].filter(v => !claimed.has(v))
      if (own.length === 1) put(t, lc, own[0]!)
    }
  }
  return { allow: allow.size > 0 ? allow : undefined, tenantHeadersByTenant: byTenant }
}

function findStaticCredHeader(
  step: TraceStep,
  bindings: readonly HopCredentialBinding[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): string | null {
  const p = personas.get(step.persona)
  const owned = new Set(
    [p?.headerName, ...Object.keys(p?.extraHeaders ?? {})].map(s => (s ?? '').trim().toLowerCase()),
  )
  const bound = new Set(
    bindings.filter(b => b.consumerExchangeId === step.fact.exchangeId).map(b => b.headerName),
  )
  for (const [k, v] of Object.entries(step.fact.requestHeaders)) {
    const lc = k.trim().toLowerCase()
    if (v.trim() && isNonBrokerCredHeader(lc) && !owned.has(lc) && !bound.has(lc)) return lc
  }
  return null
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
  const facts = input.sourceLog.orderedExchanges(cited)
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

export function planTrace(input: ReplayTraceInput): TracePlan | WitnessReplayFailure {
  const resolved = resolveSteps(input)
  if (isFailure(resolved)) return resolved
  const { allow, tenantHeadersByTenant, cited, steps, terminal } = resolved
  const hops = [...resolved.hops]
  const key = terminal.tpl.operationKey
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
  const witnesses = before.filter(
    s => s.tpl.operationKey === key && sameTenant(input, s.persona, terminal.persona),
  )
  const priv =
    witnesses.at(-1)?.persona ??
    (input.privilegedPersona && input.privilegedPersona !== terminal.persona
      ? input.privilegedPersona
      : null)
  const candidates = before.filter(s => !witnesses.includes(s))
  let victim = candidates.find(s => !s.tpl.decoded.isReadOperation)?.persona
  let setup = candidates.filter(s => s.persona === victim && !s.tpl.decoded.isReadOperation)
  if (!victim) {
    const found = backResolveSetup(input, terminal, cited, allow)
    if (found) [victim, setup] = [found.persona, [found]]
  }
  const setupErr = overLimit(setup)
  if (setupErr) return setupErr
  const carried = carriedRequestText([terminal, ...hops])
  const allSeeds = victim
    ? seedSlotsOf(setup, carried, terminal.fact.rawResponseBody ?? '', input.sourceLog)
    : new Map<TraceStep, string[]>()
  const termVals = carriedValues([terminal])
  const pin = input.entitySlot ? jsonPointer(input.entitySlot) : ''
  const binds = (s: TraceStep) =>
    pin
      ? termVals.has(
          jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves.get(pin) ?? '\u0000',
        )
      : mintedValues(s).some(v => termVals.has(v))
  // An unbound victim write (no setup response emits a value the terminal carries) never blocks Mode 2/3 planning.
  const seedBound = setup.some(binds)
  const samePriv = Boolean(priv && sameTenant(input, priv, terminal.persona))
  const hasSetupFreeRbac =
    samePriv &&
    ((!victim && allowsSetupFree(input.oracle)) ||
      (Boolean(victim) && allSeeds.size === 0 && isSetupFreeAdminMutation(input, terminal, priv!)))
  const decision = planAuthzWitnessMode(
    {
      sourceLog: input.sourceLog,
      personas: input.personas,
      steps,
      terminal,
      hops,
      ...(input.oracle ? { oracle: input.oracle } : {}),
      hasVictimSeedSetup: Boolean(victim && allSeeds.size > 0 && seedBound),
      hasSetupFreeRbac,
      allowedTenantHeaders: allow ?? new Set(),
      tenantHeadersByTenant,
      tenantEntities: input.personaLedger?.list?.() ?? [],
      templateOf: f => templateOf(f, allow),
    },
    hopCreds,
  )
  // An explicit `tenancy_secondary_fk` on an FK-carrying write Mode 3 cannot bind fails closed (never tenancy_canary).
  const fkWrite = !terminal.tpl.decoded.isReadOperation && carriesSecondaryFkSlot(terminal)
  if (input.oracle === 'tenancy_secondary_fk' && fkWrite && !decision.secondaryFk)
    return fail('secondary_fk_unplannable', SECONDARY_FK_UNPLANNABLE, key)
  // A Mode 3 secondary-FK plan keeps `write` (its mutation canary rides the FK write; the kernel mode is overridden).
  const mode: TraceReplayMode = terminal.tpl.decoded.isReadOperation
    ? 'read'
    : terminal.fact.method.toUpperCase() === 'DELETE' && !decision.secondaryFk
      ? 'delete'
      : 'write'
  const mkPlan = (victimPersona: string, extra: Partial<TracePlan>): TracePlan => ({
    terminal,
    hops,
    prelude: hops,
    readback: null,
    victimPersona,
    privilegedPersona: priv,
    anonKeepsMutation: false,
    mode,
    witnessMode: decision.witnessMode,
    baselineRead: null,
    secondaryFk: null,
    hopCredentialBindings: hopCreds,
    seedSlots: new Map(),
    anchor: null,
    factorySeed: null,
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
    return mkPlan(priv, { readback: pickReadback(input, steps, terminal, [], priv, allow) })
  const seed =
    !victim && input.entityFactory ? resolveFactorySeed(input.personas, terminal, hops) : null
  if (seed) {
    const victimPersona = seed.victimPersona
    const readback = pickReadback(input, steps, terminal, [], victimPersona, allow)
    const anonKeeps = anonKeepsMutation(input, terminal, victimPersona)
    return mkPlan(victimPersona, { factorySeed: seed, readback, anonKeepsMutation: anonKeeps })
  }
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
  if (allSeeds.size === 0)
    return settleSeedMiss(
      { input, steps, terminal, hops, setup, carried },
      { planTrace, fail, jsonLeaves },
    )
  const bound = [...setup].reverse().find(binds)
  const anchor = bound && allSeeds.has(bound) ? bound : setup.find(s => allSeeds.has(s))!
  const recordedSeedValues = [...allSeeds].flatMap(([s, paths]) =>
    s.tpl.tree.leaves.filter(l => paths.includes(l.path)).map(l => String(l.value)),
  )
  const readback = pickReadback(input, steps, terminal, setup, victim, allow, recordedSeedValues)
  // Seed the setup step(s) whose recorded value the before-readback echoes (the kernel binds the victim anchor from that
  // readback), else keep the bound-anchor narrowing: a canary in a field no readback returns can never confirm.
  const echo = (s: TraceStep, path: string): boolean => {
    const v = s.tpl.tree.leaves.find(l => l.path === path)?.value
    return (
      typeof v === 'string' && v.length > 0 && (readback?.fact.rawResponseBody ?? '').includes(v)
    )
  }
  const echoedSeeds = new Map([...allSeeds].filter(([s, paths]) => paths.some(p => echo(s, p))))
  const seedSlots =
    echoedSeeds.size > 0
      ? echoedSeeds
      : anchor === bound
        ? new Map([[anchor, allSeeds.get(anchor)!]])
        : allSeeds
  return mkPlan(victim, {
    prelude: [...setup, ...hops].sort((a, b) => a.fact.seq - b.fact.seq),
    readback,
    anonKeepsMutation: anonKeepsMutation(input, terminal, victim),
    seedSlots,
    anchor,
  })
}
