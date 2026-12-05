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
import {
  ANON_PRINCIPAL,
  carriedValues,
  CREDENTIAL_HEADERS,
  fail,
  isEnumShaped,
  isFailure,
  isPatchableLeaf,
  jsonLeaves,
  leafLimitFailure,
  jsonPointer,
  leafKey,
  planTrace,
  stringBodyLeaves,
  WITNESS_REPLAY_ROUNDS,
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
 * Cross-tenant persona-grant taint (zero-FP guard for `tenancy_canary`). A privileged persona (owner/admin) of tenant
 * X whose create/replace write (`POST`/`PUT`) carries — as a whole JSON leaf, quoted token, form value, or path/query
 * segment — the identity (handle or login email) of a scan persona of tenant Y != X has legitimately granted Y a
 * relation inside X (membership, invite, share, ACL...). Cross-tenant reads of X by Y are then authorized for the rest
 * of the run and can never witness broken isolation. Structural only: run personas + method + value equality; no
 * route or app vocabulary. `PATCH` (partial update of an existing object, e.g. profile overwrite) never grants.
 */
const GRANTOR_PRIVILEGES: ReadonlySet<string> = new Set(['owner', 'admin'])
const GRANT_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT'])
const MIN_IDENTITY_CHARS = 3
// @syntactic-regex: wire-grammar — double-quoted string tokens inside a text leaf (inline GraphQL literals).
const QUOTED_TOKEN_RE = /"([^"\\\s]{3,320})"/g

export interface ScanPersonaIdentity {
  readonly handle: string
  readonly tenant: string
}
/** Lower-cased identity value -> owning scan persona (values claimed by two tenants are dropped as ambiguous). */
export type ScanPersonaIdentityIndex = ReadonlyMap<string, ScanPersonaIdentity>

const normTenant = (t: string | null | undefined): string => (t ?? '').trim().toLowerCase()

export function isGrantorPrivilege(privilege: string | null | undefined): boolean {
  return GRANTOR_PRIVILEGES.has((privilege ?? '').trim().toLowerCase())
}

export function scanPersonaIdentityIndex(
  personas: Iterable<ResolvedPersona> | undefined,
): ScanPersonaIdentityIndex {
  const out = new Map<string, ScanPersonaIdentity>()
  const ambiguous = new Set<string>()
  for (const p of personas ?? []) {
    const tenant = normTenant(p.tenantRef)
    if (!tenant) continue
    for (const raw of [p.handle, p.loginConfig?.email]) {
      const v = (raw ?? '').trim().toLowerCase()
      if (v.length < MIN_IDENTITY_CHARS || ambiguous.has(v)) continue
      const prior = out.get(v)
      if (prior && prior.tenant !== tenant) {
        out.delete(v)
        ambiguous.add(v)
      } else if (!prior) out.set(v, { handle: p.handle, tenant })
    }
  }
  return out
}

/** Every candidate identity value a request frame carries (path/query segments, JSON leaves, form values, quoted tokens). */
function frameValues(pathAndQuery: string, body: string | null): Set<string> {
  const out = new Set<string>()
  const add = (v: string): void => {
    const t = v.trim().toLowerCase()
    if (t.length >= MIN_IDENTITY_CHARS) out.add(t)
  }
  const addText = (v: string): void => {
    add(v)
    for (const m of v.matchAll(QUOTED_TOKEN_RE)) add(m[1]!)
  }
  const [path = '', query = ''] = pathAndQuery.split('?', 2)
  for (const seg of path.split('/')) {
    try {
      add(decodeURIComponent(seg))
    } catch {
      add(seg)
    }
  }
  for (const v of new URLSearchParams(query).values()) addText(v)
  if (!body) return out
  const walk = jsonLeaves(body)
  if (walk.leaves.size > 0) for (const v of walk.leaves.values()) addText(v)
  else if (/^[^\s{[]+=/.test(body)) for (const v of new URLSearchParams(body).values()) addText(v)
  else addText(body)
  return out
}

export interface CrossTenantPersonaGrant {
  /** Tenant whose privileged persona granted the relation (the would-be victim tenant). */
  readonly grantorTenant: string
  /** Tenant of the scan persona the write referenced (the would-be attacker tenant). */
  readonly granteeTenant: string
  readonly granteeHandle: string
}

/** Classify one request frame; `null` unless it is a privileged create/replace write naming a foreign-tenant persona. */
export function crossTenantPersonaGrant(
  frame: {
    readonly method: string
    readonly pathAndQuery: string
    readonly body: string | null
    readonly actorTenant: string | null | undefined
    readonly actorPrivileged: boolean
  },
  index: ScanPersonaIdentityIndex,
): CrossTenantPersonaGrant | null {
  const grantor = normTenant(frame.actorTenant)
  if (!frame.actorPrivileged || !grantor || index.size === 0) return null
  if (!GRANT_METHODS.has(frame.method.toUpperCase())) return null
  for (const v of frameValues(frame.pathAndQuery, frame.body)) {
    const hit = index.get(v)
    if (hit && hit.tenant !== grantor)
      return { grantorTenant: grantor, granteeTenant: hit.tenant, granteeHandle: hit.handle }
  }
  return null
}

/** Run-scoped tainted `(victimTenant -> attackerTenant)` pairs, keyed by the run `HostFactLog` (kernel file untouched). */
const taintLedger = new WeakMap<HostFactLog, Map<string, string>>()
const pairKey = (victim: string, attacker: string): string =>
  `${normTenant(victim)}\u0000${normTenant(attacker)}`

export function markTenantPairTainted(
  log: HostFactLog,
  victimTenant: string,
  attackerTenant: string,
  exchangeId: string,
): void {
  if (!normTenant(victimTenant) || normTenant(victimTenant) === normTenant(attackerTenant)) return
  let pairs = taintLedger.get(log)
  if (!pairs) taintLedger.set(log, (pairs = new Map()))
  const key = pairKey(victimTenant, attackerTenant)
  if (!pairs.has(key)) pairs.set(key, exchangeId)
}

/** Exchange id that tainted `(victimTenant -> attackerTenant)` in the run ledger, else `null`. */
export function tenantPairTaintSource(
  log: HostFactLog,
  victimTenant: string,
  attackerTenant: string,
): string | null {
  return taintLedger.get(log)?.get(pairKey(victimTenant, attackerTenant)) ?? null
}

/** Exchange that poisoned `victim -> attacker` isolation: the ledger first, else a scan of recorded `2xx` grants. */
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
  const index = scanPersonaIdentityIndex(personas.values())
  for (const f of log.orderedExchanges()) {
    if (f.status === null || f.status < 200 || f.status >= 300) continue
    const p = f.actor ? personas.get(f.actor) : undefined
    const grant = crossTenantPersonaGrant(
      {
        method: f.method,
        pathAndQuery: f.pathAndQuery,
        body: f.rawRequestBody,
        actorTenant: p?.tenantRef ?? f.actorTenant,
        actorPrivileged: isGrantorPrivilege(p?.privilege ?? f.actorPrivilege ?? f.actorRole),
      },
      index,
    )
    if (grant && grant.grantorTenant === victim && grant.granteeTenant === attacker) {
      markTenantPairTainted(log, victim, attacker, f.exchangeId)
      return f.exchangeId
    }
  }
  return null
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
function learnIds(
  ctx: RoundCtx,
  recorded: string | null,
  fresh: string | null,
  key: string,
): WitnessReplayFailure | null {
  const freshWalk = jsonLeaves(fresh)
  const overLimit = leafLimitFailure(freshWalk, 'replayed victim setup', key)
  if (overLimit) return overLimit
  const after = freshWalk.leaves
  const pin = ctx.input.entitySlot ? jsonPointer(ctx.input.entitySlot) : ''
  for (const [path, oldVal] of jsonLeaves(recorded).leaves) {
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
  return null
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
  const before = jsonLeaves(hop.fact.rawResponseBody).leaves
  const afterWalk = jsonLeaves(sent.res.bodyText ?? null)
  const overLimit = leafLimitFailure(afterWalk, `replayed attacker step ${k}`, hop.tpl.operationKey)
  if (overLimit) return overLimit
  const after = afterWalk.leaves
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
    const overLimit = learnIds(
      ctx,
      s.fact.rawResponseBody,
      fact.rawResponseBody,
      s.tpl.operationKey,
    )
    if (overLimit) return overLimit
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
  // Leaf keys of the victim's seeded data fields (the stored free-text fields readers see).
  const seedKeys = new Set([...plan.seedSlots.values()].flat().map(leafKey))
  const rank = (l: SlotNode): number => {
    const v = String(l.value)
    const stored = seedKeys.has(leafKey(l.path))
    if (isEnumShaped(v)) return stored ? 1 : 0
    return (stored ? 5 : 0) + (/\s/.test(v.trim()) ? 3 : 2)
  }
  const best = stringBodyLeaves(plan.terminal.tpl)
    .filter(l => !ids.some(b => b.slotPath === l.path))
    .map(l => ({ l, r: rank(l) }))
    .sort((a, b) => b.r - a.r || String(b.l.value).length - String(a.l.value).length)[0]
  return best ? [{ slotPath: best.l.path, value: canary }] : []
}

/** Anon control = the probe's own compiled wire bytes (framing intact) minus credentials and `canary` (when given). */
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
  const arms: Partial<Record<WitnessArm, string>> = pre.setupId ? { victim_setup: pre.setupId } : {}
  const ids = rebindings(plan.terminal.tpl, ctx.idMap)
  const mutation = mutationBinding(plan, ids, mutationCanary)
  const probe = compileWith(plan.terminal.tpl, [...ids, ...mutation])
  const readback = readbackFrame(plan, ctx.idMap)
  const anon = anonControl(probe, plan.anonKeepsMutation ? null : mutationCanary)
  const terminalValues = carriedValues([plan.terminal])
  const consumed = [...ctx.caps].filter(([v]) => terminalValues.has(v)).map(([, h]) => h)
  const steps: Array<[WitnessArm, CompileVariantResult | null, string | null]> = []
  // The privileged control never carries the attacker's mutation canary: a canary-carrying control would plant the
  // marker into the victim's before-readback and erase the before/after attribution of the probe's own effect.
  const control = mutation.length > 0 ? compileWith(plan.terminal.tpl, ids) : probe
  if (plan.privilegedPersona) steps.push(['privileged_control', control, plan.privilegedPersona])
  steps.push(['readback_before', readback, plan.victimPersona])
  steps.push(['attacker_probe', probe, plan.terminal.persona])
  if (plan.mode === 'write') steps.push(['readback_after', readback, plan.victimPersona])
  steps.push(['anon_control', anon, null])
  for (const [arm, frame, persona] of steps) {
    if (!frame)
      return fail(
        'readback_unavailable',
        `no protocol-safe ${arm} frame: ${plan.terminal.tpl.decoded.transport} write ${plan.terminal.tpl.operationKey} needs a cited ${plan.victimPersona} read returning the mutated object`,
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
  const tenantOf = (h: string | null): string => input.personas.get(h ?? '')?.tenantRef ?? ''
  const poisonedBy = tenantIsolationPoisoning(
    input.sourceLog,
    input.personas,
    tenantOf(plan.victimPersona),
    tenantOf(plan.terminal.persona),
  )
  if (poisonedBy)
    return fail(
      'tenant_isolation_poisoned_by_prior_invite',
      `prior exchange ${poisonedBy}: a privileged persona of ${plan.victimPersona}'s tenant granted ` +
        `${plan.terminal.persona}'s tenant a legitimate relation (invite/membership/share) earlier in this run, so ` +
        'this cross-tenant access is authorized and cannot witness broken isolation; test with never-invited personas',
      plan.terminal.tpl.operationKey,
    )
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
    privilegedPersona: plan.privilegedPersona,
    rounds,
  }
}
