/**
 * C25 W0-C witness victim auto-seeding: when a trace cites no victim-persona write (the planner would fail closed with
 * `no_victim_setup`, e.g. an integer-PK / short-slug / query-param target that Mode 2 baseline ids disqualify), the run's
 * `RunEntityFactory` mints a fresh benign `kovo_tc_` victim entity per round from a learned Plane-1 / static create recipe.
 * The setup create is sent as the victim persona through the round's own transport + fact log, its canary is minted into
 * the round's scoped mint ledger, and the terminal's target id slot (plus every secondary slot carrying the same value,
 * e.g. Next-Action positional `[{ surveyId }]` args) is rebound to the minted entity. The untouched kernel decides.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { classifyPersonaPrivilege } from '../../persona-privilege.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import { projectRscFlightProps } from '../inline/rsc-flight-projection.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import {
  extractFlightAwareJsonLeaves,
  isEntityRefSlotValue,
  type TenantEntityRef,
} from './trace-witness-modes.ts'
import type { TraceStep, WitnessReplayFailure } from './trace-witness-plan.ts'
import { recordRoundExchange } from './trace-witness-round-recorder.ts'
import { isOkSetupWrite } from './trace-witness-seed-slots.ts'
import { entityKindStem, idStem, slotPropertyKey } from './trace-witness-slot-key.ts'

/** Setup-arm request/response as the factory sends it (structural `WorldSetupRequest` / `WorldSetupResponse`). */
export interface FactorySetupRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId: string
}
export interface FactorySetupResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}
type FactoryMintOutcome =
  | {
      readonly ok: true
      readonly handle: {
        readonly entityId: string
        readonly canary: string
        readonly createExchangeId: string
      }
    }
  | { readonly ok: false; readonly reasonCode: string; readonly status?: number }

/** Structural port of `RunEntityFactory` (verify names no engine type). */
export interface WitnessEntityFactoryPort {
  /** Learn create recipes from host-recorded facts (REPL / witness traffic the run vault never captured). */
  learnFromExchanges?(
    exchanges: readonly Readonly<HostExchangeFact>[],
    personaHints?: readonly string[],
  ): number
  mintAndBind(
    persona: string,
    kind: string,
    purpose: 'victim_seed',
    planId: string,
    opts: {
      readonly transport: (req: FactorySetupRequest) => Promise<FactorySetupResponse>
      readonly mintCanary: (persona: string, purpose: string) => string
    },
  ): Promise<FactoryMintOutcome>
}

export interface FactorySeedPlan {
  readonly victimPersona: string
  /** Ordered entity-kind hints (target id-key stem, operation-id parts, path segments); the first learned recipe wins. */
  readonly kindHints: readonly string[]
  /** Recorded terminal value of the target id slot (rebound to the minted entity id every round). */
  readonly targetValue: string
  readonly targetSlot: string
  /** The victim shares the terminal persona's tenant (intra-tenant peer BOLA / RBAC) or the terminal is tenant-less (anon). */
  readonly intraTenant?: boolean
}

// kovo-cap: render:diagnostic detail shown to the investigator (mirrors the planner's failure detail ceiling)
const DETAIL_CHARS = 240
const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase()
const scalar = (l: SlotNode): string | null =>
  typeof l.value === 'string' || typeof l.value === 'number' ? String(l.value) : null

// @syntactic-regex: English plural grammar (`-ies` -> `-y`, sibilant `-es`, plain `-s`; never `-ss` / Latin `-us`).
const PLURAL_RULES: readonly (readonly [RegExp, string])[] = [
  [/([^aeiou])ies$/i, '$1y'],
  [/(ss|x|z|ch|sh)es$/i, '$1'],
  [/([^su])s$/i, '$1'],
]
/** Syntactic singular of a collection path segment (`surveys` -> `survey`, `addresses` -> `address`). */
export function singularizeSegment(seg: string): string {
  for (const [re, to] of PLURAL_RULES) if (re.test(seg)) return seg.replace(re, to)
  return seg
}
/**
 * Entity-kind stem of a path-parameter id target: the template param name (`{surveyId}`), else any other slot in the
 * same frame carrying the same value (`0.surveyId` -> `survey`), else the singularized preceding path segment.
 */
function pathTargetStem(terminal: TraceStep, target: SlotNode, targetValue: string): string {
  const param = typeof target.meta?.paramName === 'string' ? idStem(target.meta.paramName) : ''
  if (param) return param
  const sibling = terminal.tpl.tree.leaves
    .filter(l => l !== target && l.location !== 'path' && scalar(l) === targetValue)
    .map(l => idStem(slotPropertyKey(l.path)))
    .find(Boolean)
  if (sibling) return sibling
  const idx = target.meta?.pathSegmentIndex
  const segs = terminal.tpl.tree.leaves.filter(l => l.location === 'path')
  const prev = typeof idx === 'number' ? segs.find(l => l.meta?.pathSegmentIndex === idx - 1) : null
  const prevSeg = prev ? scalar(prev) : null
  return prevSeg && !isEntityRefSlotValue(prev!) ? singularizeSegment(prevSeg) : ''
}

/**
 * Rank non-REST body entity-ref leaves (`[{ organizationId, projectId, surveyId }]`) purely structurally, never by key
 * name:
 *   1. non-attacker-owned values ahead of values in `attackerOwnedValues` (the attacker's own scope ids),
 *   2. values a victim-tenant response returned (`victimObservedValues`) ahead of unobserved ones, so a static-path
 *      action (`/<scope>/<attScope>/<collection>/<static>`) targets the victim entity arg, never the scope arg,
 *   3. values echoed in a URL path segment of `terminal` (deeper segment first),
 *   4. original argument order.
 */
function pickBodyTarget(
  bodyTargets: readonly SlotNode[],
  pathSegs: readonly string[],
  attackerOwnedValues?: ReadonlySet<string>,
  victimObservedValues?: ReadonlySet<string>,
  containerValues?: ReadonlySet<string>,
): SlotNode | undefined {
  if (bodyTargets.length <= 1) return bodyTargets[0]
  return bodyTargets
    .map((leaf, idx) => {
      const val = scalar(leaf) ?? ''
      const attackerOwned = attackerOwnedValues?.has(val) ? 1 : 0
      const observed = victimObservedValues?.has(val) ? 1 : 0
      // Inner entity ids ahead of container scope refs (`/<scope>/<scopeId>/<collection>` path ids echoed as args).
      const container = containerValues?.has(val) ? 1 : 0
      const pathIdx = val ? pathSegs.lastIndexOf(val) : -1
      return { leaf, idx, attackerOwned, observed, container, pathIdx }
    })
    .sort(
      (a, b) =>
        a.attackerOwned - b.attackerOwned ||
        b.observed - a.observed ||
        a.container - b.container ||
        (b.pathIdx >= 0 ? 1 : 0) - (a.pathIdx >= 0 ? 1 : 0) ||
        b.pathIdx - a.pathIdx ||
        a.idx - b.idx,
    )[0]?.leaf
}

type SeedMiss = 'no_victim_persona' | 'no_target_slot'
function resolveSeed(
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: TraceStep,
  hops: readonly TraceStep[],
  attackerOwnedValues?: ReadonlySet<string>,
  victimObservedValues?: ReadonlySet<string>,
): FactorySeedPlan | SeedMiss {
  const attT = norm(personas.get(terminal.persona)?.tenantRef)
  const victim = pickVictimPersona(
    personas,
    attT,
    new Set([terminal.persona, ...hops.map(h => h.persona)]),
  )
  if (!victim) return 'no_victim_persona'
  const victimPersona = victim.handle
  const transport = terminal.tpl.decoded.transport
  const targets = terminal.tpl.tree.leaves.filter(
    l =>
      l.mutable &&
      l.kind === 'scalar' &&
      l.meta?.protocolControl !== true &&
      l.meta?.flightSentinel !== true &&
      l.location !== 'header' &&
      (isEntityRefSlotValue(l) || isPositionalIntegerArg(l, transport)),
  )
  const segs = (terminal.fact.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  // REST addresses the entity by its last path id; non-REST envelopes (Next-Action positional args, JSON-RPC, GraphQL,
  // tRPC GET `?input=`) POST / GET a page / endpoint route whose path ids are scope, so the body or query-input
  // entity-ref arg is the target (entity-slot rank).
  const bodyFirst = transport !== 'rest'
  const containers = outermostScopeRef(terminal.tpl.tree.leaves)
  const bodyTarget = bodyFirst
    ? pickBodyTarget(
        targets.filter(l => l.location === 'body' || l.location === 'query'),
        segs,
        attackerOwnedValues,
        victimObservedValues,
        containers,
      )
    : undefined
  const target = bodyTarget ?? targets.filter(l => l.location === 'path').at(-1) ?? targets[0]
  const targetValue = target ? scalar(target) : null
  if (!target || targetValue === null) return 'no_target_slot'
  const stem =
    target.location === 'path'
      ? pathTargetStem(terminal, target, targetValue)
      : entityKindStem(slotPropertyKey(target.path))
  const opName = terminal.tpl.decoded.opId.split(':').at(-1) ?? ''
  // Multiplexed endpoints (tRPC / GraphQL) are mounted on path segments that name no entity: only REST / page paths
  // contribute segment hints.
  const segHints = transport === 'trpc' || transport === 'graphql' ? [] : segs
  const hints = [
    stem,
    ...opName.split(/[.,/:]/),
    ...segHints.filter(s => s !== targetValue).reverse(),
  ]
  const kindHints = [...new Set(hints.map(h => h.trim()).filter(h => isKindHint(h, transport)))]
  return {
    victimPersona,
    kindHints,
    targetValue,
    targetSlot: target.path,
    intraTenant: victim.intraTenant,
  }
}

/** A usable recipe kind hint: not a numeral / content hash / the transport's own name (`0`, a 40-hex digest, `trpc`). */
const isKindHint = (h: string, transport: string): boolean =>
  h.length >= 2 &&
  !/^\d+$/.test(h) &&
  !/^[0-9a-f]{16,}$/i.test(h) &&
  h.toLowerCase() !== transport.toLowerCase()

/**
 * Outermost path entity ref (`idx === 0` among the path's entity refs) when the path nests at least two: the container
 * scope id (`/<scope>/<scopeId>/<collection>/<entityId>`), which an arg echoing it never targets ahead of inner ids.
 */
function outermostScopeRef(leaves: readonly SlotNode[]): Set<string> {
  const refs = leaves
    .filter(l => l.location === 'path' && isEntityRefSlotValue(l))
    .sort((a, b) => Number(a.meta?.pathSegmentIndex ?? 0) - Number(b.meta?.pathSegmentIndex ?? 0))
  return new Set(refs.length >= 2 ? [scalar(refs[0]!)!] : [])
}

/** Positional integer Server Action argument (`[42]`, `[{..}, 7]`): an integer PK passed by position, never keyed. */
function isPositionalIntegerArg(l: SlotNode, transport: string): boolean {
  if (transport !== 'next-action' || l.location !== 'body' || typeof l.value !== 'number')
    return false
  return Number.isSafeInteger(l.value) && l.value >= 0 && /^\d+$/.test(slotPropertyKey(l.path))
}

/**
 * Victim persona for factory seeding (never arbitrary map order): a cross-tenant persona first, else an intra-tenant peer
 * (same tenant as the terminal persona, or any tenant'd persona when the terminal is tenant-less / anon); within a tier
 * the highest privilege rank wins (revoked / stale personas never qualify), then configuration order.
 */
function pickVictimPersona(
  personas: ReadonlyMap<string, ResolvedPersona>,
  attT: string,
  busy: ReadonlySet<string>,
): { readonly handle: string; readonly intraTenant: boolean } | null {
  const ranked = [...personas.entries()]
    .filter(([k, p]) => !busy.has(k) && norm(p.tenantRef) !== '')
    .map(([handle, p], idx) => {
      const cls = classifyPersonaPrivilege(handle, p.roleLabel, {
        privilege: p.privilege ?? null,
        tenantRef: p.tenantRef ?? null,
      })
      const cross = attT !== '' && norm(p.tenantRef) !== attT
      return { handle, cross, rank: cls.rank, revoked: cls.revokedStale, idx }
    })
    .filter(c => !c.revoked)
    .sort((a, b) => Number(b.cross) - Number(a.cross) || b.rank - a.rank || a.idx - b.idx)
  const top = ranked[0]
  return top ? { handle: top.handle, intraTenant: !top.cross } : null
}

/**
 * Values structurally owned by the attacker tenant: tenantRef, ledger, tenant headers, and every value an ok attacker
 * response returned unprompted (self reads, own creates), minus values any victim-tenant response also returned.
 */
export function attackerOwnedValuesOf(args: {
  readonly sourceLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminal: TraceStep
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
  readonly tenantEntities?: readonly TenantEntityRef[]
  readonly templateOf: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate
}): Set<string> {
  const owned = new Set<string>()
  const attT = norm(args.personas.get(args.terminal.persona)?.tenantRef)
  if (!attT) return owned
  const pinned = new Set<string>()
  const rawTenant = args.personas.get(args.terminal.persona)?.tenantRef?.trim()
  if (rawTenant) {
    owned.add(rawTenant)
    pinned.add(rawTenant)
  }
  for (const e of args.tenantEntities ?? []) {
    if (norm(e.tenant) === attT && e.resourceId.trim()) {
      owned.add(e.resourceId.trim())
      pinned.add(e.resourceId.trim())
    }
  }
  for (const v of args.tenantHeadersByTenant.get(attT)?.values() ?? []) {
    owned.add(v)
    pinned.add(v)
  }
  const { victimVals, victimSent, attackerPathRefs } = scanTenantValues(args, attT, owned)
  // Attacker-exclusive path entity refs: scope segments of the attacker's own pre-terminal requests that no victim
  // request or response ever carried (App Router pages expose them only as RSC props / URL segments).
  for (const v of attackerPathRefs) if (!victimVals.has(v) && !victimSent.has(v)) owned.add(v)
  for (const v of victimVals) if (!pinned.has(v)) owned.delete(v)
  return owned
}

/** Path entity refs followed by a non-ref segment (`/<scope>/<scopeId>/<collection>`): container scope shape only. */
function containerPathRefs(leaves: readonly SlotNode[]): SlotNode[] {
  const segs = leaves.filter(l => l.location === 'path')
  const at = (i: number) => segs.find(l => l.meta?.pathSegmentIndex === i)
  return segs.filter(l => {
    const i = l.meta?.pathSegmentIndex
    const next = typeof i === 'number' ? at(i + 1) : undefined
    return isEntityRefSlotValue(l) && next !== undefined && !isEntityRefSlotValue(next)
  })
}

/** JSON / Flight leaves plus RSC page props (`projectRscFlightProps`) of a recorded response. */
function responseValuesOf(f: Readonly<HostExchangeFact>): Set<string> {
  const out = new Set(
    extractFlightAwareJsonLeaves(f.rawResponseBody, f.responseHeaders).leaves.values(),
  )
  const rsc = projectRscFlightProps(f.responseHeaders, f.rawResponseBody)
  if (rsc)
    for (const v of extractFlightAwareJsonLeaves(JSON.stringify(rsc.rscProps)).leaves.values())
      out.add(v)
  return out
}

type ValueScanArgs = Parameters<typeof attackerOwnedValuesOf>[0]
/** One pass over pre-terminal 2xx persona exchanges: victim-tenant values / request values and attacker refs. */
function scanTenantValues(args: ValueScanArgs, attT: string, owned: Set<string>) {
  const victimVals = new Set<string>()
  const victimSent = new Set<string>()
  const attackerPathRefs = new Set<string>()
  for (const f of args.sourceLog.orderedExchanges()) {
    if (f.seq >= args.terminal.fact.seq || !f.actor || !args.personas.has(f.actor)) continue
    if (f.status === null || f.status < 200 || f.status >= 300) continue
    const t = norm(args.personas.get(f.actor)?.tenantRef)
    if (!t) continue
    const step: TraceStep = { fact: f, persona: f.actor, tpl: args.templateOf(f) }
    const refs = containerPathRefs(step.tpl.tree.leaves)
    const values = responseValuesOf(f)
    if (t !== attT) {
      for (const v of values) victimVals.add(v)
      for (const l of step.tpl.tree.leaves) if (scalar(l) !== null) victimSent.add(scalar(l)!)
      continue
    }
    for (const l of refs) attackerPathRefs.add(scalar(l)!)
    // Unprompted values: a semantically ok attacker response (self read or own create) returning a value the attacker's
    // request never carried (an IDOR read addressing a victim id carries it, so that id is never attacker-owned).
    if (!isOkSetupWrite(step)) continue
    const sent = `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`
    for (const v of values) if (!sent.includes(v)) owned.add(v)
  }
  return { victimVals, victimSent, attackerPathRefs }
}

/**
 * Values a victim-tenant 2xx JSON / Flight / RSC response returned before the terminal, minus attacker-owned values:
 * the victim entity ids the factory target ranking prefers over the attacker's own scope args.
 */
export function victimObservedValuesOf(
  args: ValueScanArgs,
  attackerOwned: ReadonlySet<string>,
): Set<string> {
  const attT = norm(args.personas.get(args.terminal.persona)?.tenantRef)
  if (!attT) return new Set()
  const { victimVals } = scanTenantValues(args, attT, new Set())
  return new Set([...victimVals].filter(v => !attackerOwned.has(v)))
}

/** Resolve the victim persona, target id slot, and recipe kind hints for factory auto-seeding (pure). */
export function resolveFactorySeed(
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: TraceStep,
  hops: readonly TraceStep[],
  attackerOwnedValues?: ReadonlySet<string>,
  victimObservedValues?: ReadonlySet<string>,
): FactorySeedPlan | null {
  const out = resolveSeed(personas, terminal, hops, attackerOwnedValues, victimObservedValues)
  return typeof out === 'string' ? null : out
}

const SEED_MISS_TEXT: Readonly<Record<SeedMiss, string>> = {
  no_victim_persona: 'entity factory found no tenant-scoped victim persona',
  no_target_slot: 'entity factory found no entity-id target slot in the terminal',
}

/**
 * Actionable `no_victim_setup` detail: whether an uncited victim write was recorded but returned non-2xx, and why the
 * entity factory could not auto-seed (not wired / no victim persona / no target id slot).
 */
export function noVictimSetupDetail(args: {
  readonly factoryWired: boolean
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  /** Uncited non-read exchanges of other personas recorded before the terminal. */
  readonly uncitedWrites: readonly TraceStep[]
}): string {
  const failed = args.uncitedWrites.filter(
    s => s.fact.status === null || s.fact.status < 200 || s.fact.status >= 300,
  )
  const bad = failed.at(-1)
  const write = bad
    ? `uncited victim write ${bad.tpl.operationKey} returned ${bad.fact.status ?? 'no response'} (non-2xx; ${failed.length} such)`
    : `no uncited victim write recorded (${args.uncitedWrites.length} 2xx writes, none bound)`
  const miss = resolveSeed(args.personas, args.terminal, args.hops)
  const factory = !args.factoryWired
    ? 'no entity factory wired'
    : typeof miss === 'string'
      ? SEED_MISS_TEXT[miss]
      : `entity factory target ${miss.targetSlot} unresolved`
  return `no victim setup binds the terminal and no same-tenant privileged persona: ${write}; ${factory}`
}

/** Per-round victim mint: setup sends recorded into the round log, canary minted into the round's scoped ledger. */
export async function seedVictimViaFactory(
  args: {
    readonly input: {
      readonly entityFactory?: WitnessEntityFactoryPort | null
      readonly personas: ReadonlyMap<string, ResolvedPersona>
      readonly transport: LiveChoreographTransport
      readonly sourceLog?: HostFactLog
      readonly oracle?: string
      readonly emitTelemetryCounter?: (event: {
        readonly type: 'swarm.verify_finding.telemetry_counter'
        readonly counter: string
        readonly oracleId: string
      }) => void
    }
    readonly log: HostFactLog
    readonly idMap: Map<string, string>
    readonly pinned: Set<string>
  },
  plan: { readonly factorySeed: FactorySeedPlan | null; readonly terminal: TraceStep },
  ledger: HostCanaryMintRecord[],
  round: number,
): Promise<
  { readonly canary: string; readonly createExchangeId: string } | WitnessReplayFailure | null
> {
  const factory = args.input.entityFactory
  const seed = plan.factorySeed
  if (!factory || !seed) return null
  const personas = args.input.personas
  const transport = async (req: FactorySetupRequest): Promise<FactorySetupResponse> => {
    const res = await args.input.transport({ ...req, principalId: seed.victimPersona })
    recordRoundExchange(args.log, personas, { req, res }, seed.victimPersona)
    return res
  }
  const mintCanary = (persona: string, purpose: string): string =>
    mintTenancyCanaryIntoLedger(
      { purpose: purpose === 'attacker_mutation' ? purpose : 'victim_seed', principalId: persona },
      personas,
      ledger,
    )!.token
  const planId = `witness:${plan.terminal.fact.exchangeId}:${round}`
  const counter = (suffix: string): void =>
    args.input.emitTelemetryCounter?.({
      type: 'swarm.verify_finding.telemetry_counter',
      counter: `witness.${suffix}`,
      oracleId: args.input.oracle ?? 'witness_replay',
    })
  let last = 'no_recipe'
  // Second pass only when every hint lacked a recipe: learn creates from the run's recorded facts, then retry.
  for (const pass of [0, 1]) {
    if (pass === 1) {
      const learned =
        args.input.sourceLog && factory.learnFromExchanges
          ? factory.learnFromExchanges(args.input.sourceLog.orderedExchanges())
          : 0
      if (learned === 0) break
      counter('factory_recipes_learned_from_facts')
    }
    for (const kind of seed.kindHints) {
      const out = await factory.mintAndBind(seed.victimPersona, kind, 'victim_seed', planId, {
        transport,
        mintCanary,
      })
      if (out.ok) {
        args.idMap.set(seed.targetValue, out.handle.entityId)
        args.pinned.add(seed.targetValue)
        if (seed.intraTenant) counter('intra_tenant_factory_seeded')
        return { canary: out.handle.canary, createExchangeId: out.handle.createExchangeId }
      }
      last = `${out.reasonCode}${out.status !== undefined ? ` (status ${out.status})` : ''}`
      if (out.reasonCode !== 'no_recipe') break
    }
    if (last !== 'no_recipe') break
  }
  const detail = `entity factory could not mint a ${seed.kindHints.join('/')} victim for ${seed.targetSlot}: ${last}`
  return {
    ok: false,
    failureCode: 'no_victim_setup',
    detail: detail.slice(0, DETAIL_CHARS),
    offendingKey: plan.terminal.tpl.operationKey,
  }
}
