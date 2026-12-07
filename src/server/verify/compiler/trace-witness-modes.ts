/**
 * C21-W0e 4-mode witness replay helpers (pure, zero transport): Flight-aware leaf walk,
 * Mode 2 `victim_baseline_read`, Mode 3 `secondary_fk_write`, and Mode 4 same-round `cap:hop_k`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { CompiledRequestTemplate, VariantBinding } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../../run-safety-budgets.ts'
import {
  baselineIdKeyKind,
  extractBaselineObjectIds,
  isCleanEmptyQueryGet,
  isValidBaselineId,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { isHostMarkerToken } from '../inline/choreograph-primitives.ts'
import {
  extractChildFkRefValues,
  type ScanTruncatedSink,
} from '../inline/live-tenancy-secondary-fk-plan.ts'
import type { VerifyTelemetryCounterEvent } from './trace-to-kernel.ts'
import type { JsonLeafWalk, TraceStep } from './trace-witness-plan.ts'
import { fkBodySlotField, fkRelationFields, slotPropertyKey } from './trace-witness-slot-key.ts'

export type AuthzWitnessMode =
  | 'victim_seed'
  | 'baseline_read'
  | 'secondary_fk_write'
  | 'hop_cap_auth'
  | 'rbac_setup_free'
export interface HopCredentialBinding {
  readonly hopIndex: number
  readonly consumerExchangeId: string
  readonly headerName: string
  readonly rawHeaderName: string
  readonly prefix: string
  readonly suffix: string
  readonly jsonPath: string
  readonly handle: string
}
interface AnchorPlan {
  readonly victimBaseline: TraceStep
  readonly attackerBaseline: TraceStep | null
  readonly attBindings: readonly VariantBinding[]
  readonly stripHeaders: readonly string[]
}
export interface BaselineReadPlan extends AnchorPlan {
  readonly baselineId: string
  readonly baselineIdPath: string | null
}
export interface SecondaryFkWriteModePlan extends AnchorPlan {
  readonly victimFkId: string
  readonly victimFkPath: string | null
  readonly fkField: string
  readonly ownFkSlotPath: string | null
  readonly readback: TraceStep | null
  /** `own_id`: the victim FK is a baseline row's own id; `fk_ref`: a child-listing FK-ref value (rotation keeps kind). */
  readonly anchorKind: 'own_id' | 'fk_ref'
  /** Readback is a same-path `text/html` page GET of a Server Action terminal: replay re-reads it as `RSC: 1` Flight. */
  readonly requiresRscUpgrade: boolean
}
export interface ModePlanContext {
  readonly sourceLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  readonly oracle?: string
  readonly hasVictimSeedSetup: boolean
  readonly hasSetupFreeRbac: boolean
  readonly allowedTenantHeaders: ReadonlySet<string>
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
  /** Persona-ledger entities (`resourceId` -> owning tenant + kind): per-tenant container ids for baseline rebinding. */
  readonly tenantEntities?: readonly TenantEntityRef[]
  readonly templateOf: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate
  /** R3: a child-listing FK-ref walk clipped at `SECONDARY_FK_SCAN_BUDGETS.maxListingDepth`. */
  readonly onSecondaryFkScanTruncated?: ScanTruncatedSink | undefined
  /** Recorded value of the terminal slot the replay overwrites with the mutation canary (readback echo ranking). */
  readonly mutationSlotValue?: string | null
}

export interface TenantEntityRef {
  readonly resourceId: string
  readonly entityKind: string
  readonly tenant: string
}

const FLIGHT_ROW_RE = /^[0-9a-f]{1,8}:/i
const FLIGHT_MEDIA = Object.freeze({ 'content-type': 'text/x-component' })
export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie x-api-key x-auth-token'.split(' '),
)
export const NON_TENANT_HEADERS: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS,
  ...'host accept accept-encoding accept-language content-type content-length user-agent'.split(
    ' ',
  ),
  ...'origin referer connection cache-control pragma next-action next-router-state-tree rsc'.split(
    ' ',
  ),
  ...'x-requested-with x-forwarded-for x-forwarded-host x-forwarded-proto x-request-id'.split(' '),
  ...'x-correlation-id x-trace-id traceparent tracestate idempotency-key x-csrf-token x-xsrf-token'.split(
    ' ',
  ),
])
const AUTH_SCHEME_RE = /^([A-Za-z][A-Za-z0-9_-]{1,23}\s+)(.+)$/
export const SET_COOKIE_CAP_PREFIX = '/__set_cookie/'
const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase()
const tOf = (ps: ReadonlyMap<string, ResolvedPersona>, p: string) => norm(ps.get(p)?.tenantRef)
const isOk = (f: Readonly<HostExchangeFact>) =>
  f.status !== null && f.status >= 200 && f.status < 300
const reqBlob = (f: Readonly<HostExchangeFact>) => `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`
const alnum = (s: string) => norm(s).replace(/[^a-z0-9]/g, '')
const pathSegsOf = (f: Readonly<HostExchangeFact>) =>
  (f.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)

// @syntactic-regex: wire-grammar — API version path segment (`v1`, `v2`, `v1.0`), never a resource identifier.
const PATH_VERSION_SEG_RE = /^v\d+(?:\.\d+)?$/i

/**
 * Target-entity / FK slot value (the ONE predicate the planner, Mode 2 list vetting, and factory seeding share): a
 * digit-bearing path segment, or a query / body baseline-shaped id or id-keyed scalar (`id`, `surveyId`; integer PKs).
 * Low-cardinality format / enum / pagination args (`media=json`, `type:"DOCUMENT"`, `perPage=20`) never qualify.
 */
export function isEntityRefSlotValue(slot: Pick<SlotNode, 'location' | 'path' | 'value'>): boolean {
  if (typeof slot.value !== 'string' && typeof slot.value !== 'number') return false
  const v = String(slot.value)
  if (!v || v.trim() !== v || v.length > 128 || !/^[A-Za-z0-9_.:~-]+$/.test(v)) return false
  // A host-written marker (`kovo_rb_*` / `kovo_tc_*`) is free text the agent seeded, never an entity ref.
  if (isHostMarkerToken(v)) return false
  // Path segments need a digit: procedure / route words (`doc.byId`, `conversations`) and API versions (`v1`) are never entity refs.
  if (slot.location === 'path') return /\d/.test(v) && !PATH_VERSION_SEG_RE.test(v)
  return isValidBaselineId(v) || baselineIdKeyKind(slotPropertyKey(slot.path)) !== null
}

function isFlight(raw: string, hdrs?: Readonly<Record<string, string>> | null): boolean {
  for (const [k, v] of Object.entries(hdrs ?? {})) {
    if (norm(k) === 'content-type' && v.toLowerCase().startsWith('text/x-component')) return true
  }
  const rows = raw.split(/\r?\n/).filter(Boolean)
  return rows.length > 0 && rows.every(l => FLIGHT_ROW_RE.test(l))
}

export function parseJsonOrFlight(
  raw: string | null | undefined,
  hdrs?: Readonly<Record<string, string>> | null,
): unknown {
  const t = raw?.trim()
  if (!t) return undefined
  try {
    return JSON.parse(t) as unknown
  } catch {
    return isFlight(t, hdrs) ? extractNextActionFlightData(FLIGHT_MEDIA, t) : undefined
  }
}

/** Flight-aware bounded JSON leaf walker (`text/x-component` + plain JSON), failing closed past caps. */
export function extractFlightAwareJsonLeaves(
  raw: string | null | undefined,
  hdrs?: Readonly<Record<string, string>> | null,
  maxLeaves = WITNESS_RESPONSE_MAX_JSON_LEAVES,
): JsonLeafWalk {
  const leaves = new Map<string, string>()
  let truncated = false
  const primary = parseJsonOrFlight(raw, hdrs)
  if (primary === undefined) return { leaves, truncated }
  const walk = (node: unknown, path: string, depth: number, ow: boolean): void => {
    if (truncated) return
    if (node && typeof node === 'object') {
      const entries = Object.entries(node as Record<string, unknown>)
      if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) return void (truncated = entries.length > 0)
      for (const [k, v] of entries) walk(v, `${path}/${k}`, depth + 1, ow)
    } else if (
      (typeof node === 'string' || typeof node === 'number') &&
      (ow || !leaves.has(path))
    ) {
      if (leaves.size >= maxLeaves) truncated = true
      else leaves.set(path, String(node))
    }
  }
  walk(primary, '', 0, true)
  if (raw && isFlight(raw.trim(), hdrs)) {
    for (const line of raw.split(/\r?\n/)) {
      const m = FLIGHT_ROW_RE.exec(line)
      const body = m ? line.slice(m[0].length).trim() : ''
      if (body[0] !== '{' && body[0] !== '[') continue
      try {
        const v = JSON.parse(body) as Record<string, unknown>
        if (m![0] !== '0:' || Array.isArray(v) || !String(v?.a ?? '').startsWith('$@'))
          walk(v, '', 0, false)
      } catch {
        continue
      }
    }
  }
  return { leaves, truncated }
}

/** Planner stage whose bounded response walk hit `WITNESS_RESPONSE_MAX_JSON_LEAVES` / `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`. */
export type LeafTruncationStage =
  | 'response_own_id'
  | 'minted_entity_ids'
  | 'readback_echo'
  | 'back_resolve_minted'
  | 'readback_values'
export type LeafTruncationSink = (stage: LeafTruncationStage, exchangeId: string) => void
const leafTruncationSinks = new WeakMap<object, LeafTruncationSink>()

/**
 * Per-plan truncation sink memoized on `key` (one `planTrace` input): each distinct `(stage, exchangeId)` clip emits
 * one secret-free `verify.witness_replay.response_leaf_truncated.<stage>` counter, so a fail-closed walk that drops a
 * candidate (no minted ids / no own-id match / no readback echo) is never a silent miss.
 */
export function witnessLeafTruncationSink(
  key: object,
  emit: ((event: VerifyTelemetryCounterEvent) => void) | undefined,
  oracleId: string,
): LeafTruncationSink {
  const memo = leafTruncationSinks.get(key)
  if (memo) return memo
  const seen = new Set<string>()
  const sink: LeafTruncationSink = (stage, exchangeId) => {
    const k = `${stage}\u0000${exchangeId}`
    if (seen.has(k)) return
    seen.add(k)
    emit?.({
      type: 'swarm.verify_finding.telemetry_counter',
      counter: `verify.witness_replay.response_leaf_truncated.${stage}`,
      oracleId,
    })
  }
  leafTruncationSinks.set(key, sink)
  return sink
}

/** Detect credentials minted by earlier `attackerSteps` (`hop_k`) consumed in `consumer`'s auth headers. */
export function detectHopMintedCredentialRef(
  hops: readonly TraceStep[],
  consumer: TraceStep,
): HopCredentialBinding[] {
  const out: HopCredentialBinding[] = []
  const earlier = hops.filter(h => h.fact.seq < consumer.fact.seq)
  if (earlier.length === 0) return out
  const match = (tok: string, cName?: string) => {
    if (tok.length < 6) return null
    for (let i = earlier.length - 1; i >= 0; i -= 1) {
      const hop = earlier[i]!
      const hopIndex = hops.indexOf(hop) + 1
      if (cName) {
        const sc = Object.entries(hop.fact.responseHeaders)
        if (sc.some(([k, v]) => norm(k) === 'set-cookie' && v.includes(`${cName}=${tok}`)))
          return { hopIndex, jsonPath: `${SET_COOKIE_CAP_PREFIX}${cName}` }
      }
      const sent = reqBlob(hop.fact)
      const walk = extractFlightAwareJsonLeaves(hop.fact.rawResponseBody, hop.fact.responseHeaders)
      for (const [p, v] of walk.leaves)
        if (v === tok && !sent.includes(v)) return { hopIndex, jsonPath: p }
    }
    return null
  }
  for (const [rawHeaderName, rawVal] of Object.entries(consumer.fact.requestHeaders)) {
    const headerName = norm(rawHeaderName)
    const val = rawVal.trim()
    if (!val || !CREDENTIAL_HEADERS.has(headerName)) continue
    const add = (hit: { hopIndex: number; jsonPath: string }, prefix: string, suffix: string) => {
      const handle = `cap:hop_${hit.hopIndex}:${hit.jsonPath}`
      const consumerExchangeId = consumer.fact.exchangeId
      out.push({ ...hit, consumerExchangeId, headerName, rawHeaderName, prefix, suffix, handle })
    }
    if (headerName !== 'cookie') {
      const m = AUTH_SCHEME_RE.exec(val)
      const hit = match(m ? m[2]!.trim() : val)
      if (hit) add(hit, m ? m[1]! : '', '')
      continue
    }
    const pairs = val.split(';').map(s => s.trim())
    for (let i = 0; i < pairs.length; i += 1) {
      const eq = pairs[i]!.indexOf('=')
      if (eq <= 0) continue
      const cName = pairs[i]!.slice(0, eq).trim()
      const hit = match(pairs[i]!.slice(eq + 1).trim(), cName)
      if (!hit) continue
      const b = pairs.slice(0, i).join('; ')
      const a = pairs.slice(i + 1).join('; ')
      add(hit, `${b ? `${b}; ` : ''}${cName}=`, a ? `; ${a}` : '')
      break
    }
  }
  return out
}

const isCleanEmptyGet = (f: Readonly<HostExchangeFact>) =>
  isCleanEmptyQueryGet({
    method: f.method,
    path: f.pathAndQuery,
    requestHeaders: f.requestHeaders,
    ...(f.rawRequestBody !== null ? { requestBody: f.rawRequestBody } : {}),
  })
const isArgLeaf = (l: SlotNode) =>
  l.mutable &&
  l.kind === 'scalar' &&
  (l.location === 'query' || l.location === 'body') &&
  l.meta?.protocolControl !== true &&
  l.meta?.flightSentinel !== true &&
  l.meta?.flightControlPart !== true &&
  l.value !== null &&
  l.value !== undefined

/**
 * Clean victim/attacker baseline for the witness planner: a 2xx read that is either an empty-query GET or whose query /
 * tRPC / GraphQL arguments carry NO baseline-shaped id and NO target entity / FK value of the terminal
 * (`terminalTargets`), so the listing is not scoped to the record under test. Shared low-cardinality format / enum /
 * pagination args (`?media=json`, `type:"DOCUMENT"`, `page`, `perPage`) keep the listing eligible.
 */
export function isUnscopedListRead(s: TraceStep, terminalCarried: ReadonlySet<string>): boolean {
  if (!isOk(s.fact) || !s.tpl.decoded.isReadOperation) return false
  if (isCleanEmptyGet(s.fact)) return true
  if (Object.keys(s.fact.requestHeaders).some(k => norm(k) === 'range')) return false
  return s.tpl.tree.leaves.every(l => {
    if (!isArgLeaf(l)) return true
    const v = String(l.value)
    return !isValidBaselineId(v.trim()) && !terminalCarried.has(v) && !terminalCarried.has(v.trim())
  })
}

/**
 * Mode 2 / Mode 3 baseline anchor, in parity with the verifier's `isCleanEmptyQueryGet` anchor harvest: an unscoped
 * listing that replays as a clean empty-input read. Only a bodyless REST GET query is canonicalized away at replay
 * (`canonicalBaseline`); a tRPC / GraphQL envelope is replayed as recorded, so any non-empty argument (`first: 5`)
 * would leave the verifier without a victim anchor. Such a listing is never planned, leaving the seed / factory modes.
 */
function isReplayableBaselineAnchor(s: TraceStep, terminalCarried: ReadonlySet<string>): boolean {
  if (!isUnscopedListRead(s, terminalCarried)) return false
  if (isCleanEmptyGet(s.fact)) return true
  return s.tpl.decoded.transport === 'rest' && !(s.fact.rawRequestBody ?? '').trim()
}

/** Terminal request text plus the values of attested tenant headers it sent (header-carried ids). */
function terminalReqBlob(ctx: ModePlanContext): string {
  const hdrs = Object.entries(ctx.terminal.fact.requestHeaders)
    .filter(([k, v]) => ctx.allowedTenantHeaders.has(norm(k)) && isValidBaselineId(v.trim()))
    .map(([, v]) => v.trim())
  return [reqBlob(ctx.terminal.fact), ...hdrs].join('\n')
}

/** Target entity / FK values the terminal carries in its patchable query/body/path slots, plus attested tenant headers. */
function terminalCarried(ctx: ModePlanContext): Set<string> {
  const out = new Set<string>()
  for (const l of ctx.terminal.tpl.tree.leaves) {
    if (l.mutable && l.kind === 'scalar' && isEntityRefSlotValue(l)) out.add(String(l.value))
  }
  for (const [k, v] of Object.entries(ctx.terminal.fact.requestHeaders))
    if (ctx.allowedTenantHeaders.has(norm(k)) && v.trim()) out.add(v.trim())
  return out
}

function collectPool(ctx: ModePlanContext) {
  const cited = new Set(ctx.steps.map(s => s.fact.exchangeId))
  const pool = [...ctx.steps]
  for (const f of ctx.sourceLog.orderedExchanges()) {
    if (f.actor && ctx.personas.has(f.actor) && !cited.has(f.exchangeId))
      pool.push({ fact: f, persona: f.actor, tpl: ctx.templateOf(f) })
  }
  const attT = tOf(ctx.personas, ctx.terminal.persona)
  const carried = terminalCarried(ctx)
  const seen = new Set<string>()
  const candidates = [...pool].reverse().filter(s => {
    const id = s.fact.exchangeId
    const vt = tOf(ctx.personas, s.persona)
    if (seen.has(id) || s.fact.seq >= ctx.terminal.fact.seq || s.persona === ctx.terminal.persona)
      return false
    return (
      !ctx.hops.includes(s) &&
      Boolean(vt && vt !== attT && isReplayableBaselineAnchor(s, carried) && seen.add(id))
    )
  })
  return { pool, candidates, carried }
}

function attBaseSetup(
  ctx: ModePlanContext,
  pool: readonly TraceStep[],
  vBase: TraceStep,
  id: string,
  carried: ReadonlySet<string>,
) {
  const attT = tOf(ctx.personas, ctx.terminal.persona)
  const vicT = tOf(ctx.personas, vBase.persona)
  const existing = [...pool].reverse().find(s => {
    const sentHdrs = Object.values(s.fact.requestHeaders).join('\n')
    const same =
      s.tpl.operationKey === vBase.tpl.operationKey &&
      !reqBlob(s.fact).includes(id) &&
      !sentHdrs.includes(id)
    return (
      s.fact.exchangeId !== ctx.terminal.fact.exchangeId &&
      isReplayableBaselineAnchor(s, carried) &&
      tOf(ctx.personas, s.persona) === attT &&
      same
    )
  })
  if (existing) return { attackerBaseline: existing, attBindings: [], stripHeaders: [] }
  const attBindings: VariantBinding[] = []
  const stripHeaders: string[] = []
  const attHdrs = ctx.tenantHeadersByTenant.get(attT)
  const vicHdrs = ctx.tenantHeadersByTenant.get(vicT)
  for (const k of Object.keys(vBase.fact.requestHeaders)) {
    const lc = norm(k)
    if (!ctx.allowedTenantHeaders.has(lc) && !attHdrs?.has(lc) && !vicHdrs?.has(lc)) continue
    const attVal = attHdrs?.get(lc)
    const slot = vBase.tpl.tree.leaves.find(
      l => l.location === 'header' && norm(l.name) === lc && l.mutable,
    )
    if (attVal && slot) attBindings.push({ slotPath: slot.path, value: attVal })
    else if (!attVal) stripHeaders.push(lc)
  }
  for (const l of vBase.tpl.tree.leaves) {
    if (!l.mutable || typeof l.value !== 'string' || vicT.length < 2 || norm(l.value) !== vicT)
      continue
    if (!attBindings.some(b => b.slotPath === l.path))
      attBindings.push({ slotPath: l.path, value: attT })
  }
  for (const l of vBase.tpl.tree.leaves) {
    if (l.location !== 'path' || !l.mutable || attBindings.some(b => b.slotPath === l.path))
      continue
    const own = attackerContainerOf(ctx, vBase, l, attT, vicT)
    if (own !== null) attBindings.push({ slotPath: l.path, value: own })
  }
  return { attackerBaseline: null, attBindings, stripHeaders }
}

/**
 * Attacker-tenant counterpart of a victim-tenant container id embedded in a baseline collection path
 * (`/accounts/1/conversations`, `/spaces/OrgA/pages`): the persona ledger's same-kind attacker-tenant entity, else the
 * segment the attacker tenant's own recorded exchanges carry at the same position of the same route shape. `null` when the
 * segment is not victim-exclusive (shared literals such as `api` / `rest` are never rebound).
 */
function attackerContainerOf(
  ctx: ModePlanContext,
  vBase: TraceStep,
  leaf: SlotNode,
  attT: string,
  vicT: string,
): string | null {
  const idx = leaf.meta?.pathSegmentIndex
  const v = String(leaf.value ?? '')
  if (typeof idx !== 'number' || !v || !attT || !vicT) return null
  const facts = ctx.sourceLog.orderedExchanges()
  const byTenant = (t: string) => facts.filter(f => f.actor && tOf(ctx.personas, f.actor) === t)
  const attFacts = byTenant(attT)
  const termId = ctx.terminal.fact.exchangeId
  if (attFacts.some(f => f.exchangeId !== termId && pathSegsOf(f)[idx] === v)) return null
  const owned = ctx.tenantEntities?.find(e => e.resourceId === v && norm(e.tenant) === vicT)
  const peer = owned
    ? ctx.tenantEntities!.find(e => e.entityKind === owned.entityKind && norm(e.tenant) === attT)
    : undefined
  if (peer && peer.resourceId !== v) return peer.resourceId
  const looksContainer =
    isEntityRefSlotValue(leaf) || (alnum(v).length >= 2 && alnum(v) === alnum(vicT))
  if (!looksContainer || !byTenant(vicT).some(f => pathSegsOf(f)[idx] === v)) return null
  const vSegs = pathSegsOf(vBase.fact)
  for (const f of [...attFacts].reverse()) {
    const s = pathSegsOf(f)
    const same = vSegs.slice(0, idx).every((x, i) => s[i] === x)
    const next = idx + 1 >= vSegs.length || s[idx + 1] === vSegs[idx + 1]
    if (s.length > idx && s[idx] !== v && same && next) return s[idx]!
  }
  return null
}

function findLeafPath(f: Readonly<HostExchangeFact>, val: string): string | null {
  const walk = extractFlightAwareJsonLeaves(f.rawResponseBody, f.responseHeaders)
  for (const [p, v] of walk.leaves) if (v === val) return p
  return null
}

/** Mode 2 planner: 4-arm `victim_baseline_read` round for pre-existing tenant records. */
export function planBaselineReadArms(ctx: ModePlanContext): BaselineReadPlan | null {
  if (!ctx.terminal.tpl.decoded.isReadOperation) return null
  const termReq = terminalReqBlob(ctx)
  const termRes = ctx.terminal.fact.rawResponseBody ?? ''
  const { pool, candidates, carried: termCarried } = collectPool(ctx)
  for (const cand of candidates) {
    const json = parseJsonOrFlight(cand.fact.rawResponseBody, cand.fact.responseHeaders)
    const carried = extractBaselineObjectIds(json).filter(id => termReq.includes(id))
    const baselineId = carried.find(id => termRes.includes(id)) ?? carried[0]
    if (!baselineId) continue
    const att = attBaseSetup(ctx, pool, cand, baselineId, termCarried)
    const baselineIdPath = findLeafPath(cand.fact, baselineId)
    return { victimBaseline: cand, ...att, baselineId, baselineIdPath }
  }
  return null
}

/**
 * Mode 3 slot shape of a write: its FK-shaped body slots (`fkBodySlotField`: relation keys, array elements
 * `tagIds.0`, nested ORM `parent.connect.id`) and whether a DISTINCT free string slot can carry the attacker mutation
 * canary. An id-only write on ANY transport (REST `{ projectId }`, Server Action `[{ tagId }]`) has none, so Mode 3
 * can never bind it and the seed / setup-free modes take over.
 */
export function secondaryFkWriteSlots(tpl: CompiledRequestTemplate): {
  readonly fkLeaves: readonly SlotNode[]
  readonly hasCanarySlot: boolean
} {
  const fkLeaves = tpl.tree.leaves.filter(l => fkBodySlotField(l) !== null)
  const hasCanarySlot = tpl.tree.leaves.some(
    l =>
      isArgLeaf(l) &&
      l.location === 'body' &&
      typeof l.value === 'string' &&
      !fkLeaves.includes(l) &&
      !isEntityRefSlotValue(l),
  )
  return { fkLeaves, hasCanarySlot }
}

const HTML_MEDIA_RE = /^(?:text\/html|application\/xhtml\+xml)\s*(?:;|$)/i
export const isHtmlStep = (s: TraceStep): boolean => {
  const ct = Object.entries(s.fact.responseHeaders).find(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  return HTML_MEDIA_RE.test((ct?.[1] ?? '').trim())
}
const pathOnly = (f: Readonly<HostExchangeFact>): string => f.pathAndQuery.split('?', 1)[0] ?? ''

/**
 * Mode 3 readback selection (structural, zero word lists). Structured JSON / Flight reads rank strictly first, preferring
 * an own post-terminal read that echoes the terminal's recorded mutation-slot value (the slot the replay overwrites
 * with the mutation canary) AND the victim FK, so an unrelated read merely naming the FK never wins. Only when no
 * structured read qualifies on a Server Action terminal: the latest same-path `text/html` page GET, flagged
 * `requiresRscUpgrade` (the replay re-reads it as `RSC: 1` Flight and fails closed otherwise). Any other unstructured
 * read is a last resort, as before.
 */
function selectSecondaryFkReadback(
  ctx: ModePlanContext,
  okReads: readonly TraceStep[],
  victimFkId: string,
  preds: {
    readonly aid: string | undefined
    readonly isOwn: (s: TraceStep) => boolean
    readonly isHit: (s: TraceStep) => boolean
    readonly isAtt: (s: TraceStep) => boolean
    readonly isVic: (s: TraceStep) => boolean
  },
): { readonly readback: TraceStep | null; readonly requiresRscUpgrade: boolean } {
  const { aid, isOwn, isHit, isAtt, isVic } = preds
  const mutVal = ctx.mutationSlotValue ?? ''
  const body = (s: TraceStep) => s.fact.rawResponseBody ?? ''
  const echoesMut = (s: TraceStep) => mutVal.length > 0 && body(s).includes(mutVal)
  const exclAid = (s: TraceStep) => s.fact.exchangeId !== aid
  const ownAfterEcho = (s: TraceStep) =>
    isOwn(s) && s.fact.seq > ctx.terminal.fact.seq && echoesMut(s)
  const tiers: readonly ((s: TraceStep) => boolean)[] = [
    s => exclAid(s) && ownAfterEcho(s) && body(s).includes(victimFkId),
    s => ownAfterEcho(s) && body(s).includes(victimFkId),
    s => exclAid(s) && ownAfterEcho(s),
    s => exclAid(s) && isHit(s),
    s => exclAid(s) && isAtt(s),
    isAtt,
    s => isVic(s) && echoesMut(s),
    isVic,
  ]
  const structured = (s: TraceStep) =>
    !isHtmlStep(s) &&
    parseJsonOrFlight(s.fact.rawResponseBody, s.fact.responseHeaders) !== undefined
  const pickFrom = (pool: readonly TraceStep[]) =>
    tiers.reduce<TraceStep | undefined>((hit, t) => hit ?? pool.find(t), undefined)
  const structuredHit = pickFrom(okReads.filter(structured))
  if (structuredHit) return { readback: structuredHit, requiresRscUpgrade: false }
  if (ctx.terminal.tpl.decoded.transport === 'next-action') {
    const termPath = pathOnly(ctx.terminal.fact)
    const pages = okReads.filter(s => isHtmlStep(s) && pathOnly(s.fact) === termPath)
    const page = pages.find(s => isOwn(s) && echoesMut(s)) ?? pages.find(isOwn) ?? pages.find(isVic)
    if (page) return { readback: page, requiresRscUpgrade: true }
  }
  return {
    readback: pickFrom(okReads.filter(s => !structured(s))) ?? null,
    requiresRscUpgrade: false,
  }
}

/** Mode 3 planner: 5-arm `secondary_fk_write` round for `tenancy_secondary_fk`. */
export function planSecondaryFkWriteArms(ctx: ModePlanContext): SecondaryFkWriteModePlan | null {
  if (ctx.terminal.tpl.decoded.isReadOperation) return null
  const { fkLeaves, hasCanarySlot } = secondaryFkWriteSlots(ctx.terminal.tpl)
  if (fkLeaves.length === 0 || !hasCanarySlot) return null
  const { pool, candidates, carried } = collectPool(ctx)
  const okReads = pool.filter(s => s.tpl.decoded.isReadOperation && isOk(s.fact)).reverse()
  const termPath = ctx.terminal.tpl.decoded.key.pathTemplate
  const termSeq = ctx.terminal.fact.seq
  for (const cand of candidates) {
    // Single-object anchors (`/me`, `{id}` reads) are PLANNED like listings; the kernel still requires a collection /
    // FK-ref anchor (`anchorIsCollection`) and fails closed on a single-object one.
    const json = parseJsonOrFlight(cand.fact.rawResponseBody, cand.fact.responseHeaders)
    const baseIds = new Set(extractBaselineObjectIds(json))
    for (const leaf of fkLeaves) {
      const victimFkId = String(leaf.value).trim()
      // A nested ORM `id` tests every relation ancestor against child-listing rows (`parent.connect.id` -> `parent`).
      const fields = fkRelationFields(leaf)
      const onScanTruncated = ctx.onSecondaryFkScanTruncated
      const childField = fields.find(f =>
        extractChildFkRefValues(json, f, { onScanTruncated }).includes(victimFkId),
      )
      if (!baseIds.has(victimFkId) && !childField) continue
      const fkField = childField ?? fields[0]!
      const att = attBaseSetup(ctx, pool, cand, victimFkId, carried)
      const cid = cand.fact.exchangeId
      const aid = att.attackerBaseline?.fact.exchangeId
      const isOwn = (s: TraceStep) =>
        s.fact.exchangeId !== cid && s.persona === ctx.terminal.persona
      const isHit = (s: TraceStep) =>
        isOwn(s) && s.fact.seq > termSeq && (s.fact.rawResponseBody ?? '').includes(victimFkId)
      const isAtt = (s: TraceStep) =>
        isHit(s) || (isOwn(s) && s.tpl.decoded.key.pathTemplate === termPath)
      const isVic = (s: TraceStep) =>
        s.fact.exchangeId !== cid && s.persona === cand.persona && s.fact.seq > termSeq
      const preds = { aid, isOwn, isHit, isAtt, isVic }
      const { readback, requiresRscUpgrade } = selectSecondaryFkReadback(
        ctx,
        okReads,
        victimFkId,
        preds,
      )
      const victimFkPath = findLeafPath(cand.fact, victimFkId)
      return {
        victimBaseline: cand,
        ...att,
        victimFkId,
        victimFkPath,
        fkField,
        ownFkSlotPath: leaf.path,
        readback,
        anchorKind: baseIds.has(victimFkId) ? 'own_id' : 'fk_ref',
        requiresRscUpgrade,
      }
    }
  }
  return null
}

/** Unified pure AuthZ witness mode selector across all 4 modes. */
export function planAuthzWitnessMode(
  ctx: ModePlanContext,
  hopCreds: readonly HopCredentialBinding[],
) {
  const isRead = ctx.terminal.tpl.decoded.isReadOperation
  const wantFk = ctx.oracle === 'tenancy_secondary_fk' || (!ctx.hasVictimSeedSetup && !isRead)
  const secondaryFk = wantFk ? planSecondaryFkWriteArms(ctx) : null
  const baselineRead =
    !secondaryFk && !ctx.hasVictimSeedSetup && isRead ? planBaselineReadArms(ctx) : null
  let witnessMode: AuthzWitnessMode = hopCreds.length > 0 ? 'hop_cap_auth' : 'victim_seed'
  if (secondaryFk) witnessMode = 'secondary_fk_write'
  else if (baselineRead) witnessMode = hopCreds.length > 0 ? 'hop_cap_auth' : 'baseline_read'
  else if (!ctx.hasVictimSeedSetup && ctx.hasSetupFreeRbac) witnessMode = 'rbac_setup_free'
  return { witnessMode, baselineRead, secondaryFk }
}

/**
 * `capability_unbound` repair: the attacker persona's latest UNCITED 2xx exchange recorded before `consumer` whose
 * response minted the credential `consumer` sends in `headerName` (promoted to an `attackerSteps` hop and re-minted
 * fail-closed every round by the replayer). `null` when no recorded exchange of that persona minted it.
 */
export function findUncitedMintHop(
  sourceLog: HostFactLog,
  templateOf: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate,
  consumer: TraceStep,
  headerName: string,
  excluded: ReadonlySet<string>,
): TraceStep | null {
  const pool: TraceStep[] = []
  for (const f of sourceLog.orderedExchanges()) {
    if (f.actor !== consumer.persona || f.seq >= consumer.fact.seq || !isOk(f)) continue
    if (!excluded.has(f.exchangeId)) pool.push({ fact: f, persona: f.actor, tpl: templateOf(f) })
  }
  const hit = detectHopMintedCredentialRef(pool, consumer).find(b => b.headerName === headerName)
  return hit ? (pool[hit.hopIndex - 1] ?? null) : null
}
