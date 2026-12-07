/**
 * Victim setup back-resolution & readback selection helpers for witness replay planning:
 *   1. `samePathVictimWrite` — client-named REST upsert back-resolution on exact terminal path (opaque Server Action
 *      writes resolve through `opaqueActionVictimWrite`: same page-route shape + shared action-body argument id).
 *   2. `parentScopedChildVictimWrite` — parent-container cascade back-resolution for destructive terminals.
 *   3. `sharedCascadeParentIds` + `findVictimParentOwnershipRead` — victim parent-ownership prelude discovery.
 *   4. `selectWitnessReadback` — setup-id-bound, parent-scoped, and anchored-before-unanchored readback selection.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../../run-safety-budgets.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  extractFlightAwareJsonLeaves,
  isEntityRefSlotValue,
  isHtmlStep,
  type LeafTruncationSink,
  parseJsonOrFlight,
} from './trace-witness-modes.ts'
import type { TracePlan, TraceStep, WitnessReplayFailure } from './trace-witness-plan.ts'
import { canonicalizeReadbackTemplate, samePathShape } from './trace-witness-target-alignment.ts'
import {
  bestFamilyRead,
  latestPreferring,
  type FamilyReadContext,
} from './trace-witness-readback-family.ts'
import {
  carriedValues,
  hasFreeTextBodySlot,
  hasToken,
  isOkReadbackStep,
  isOkSetupWrite,
  isPatchableLeaf,
  isStructuredOkRead,
  isVictimFlightReadback,
  mintedEntityIdsOf,
  pickEchoingReadback,
  selectEchoedSeedsAndAnchor,
  stringBodyLeaves,
} from './trace-witness-seed-slots.ts'
import { collectSetupReadbackEcho, type SetupReadbackEcho } from './trace-witness-readback-echo.ts'
import { opaqueActionVictimWrite } from './trace-witness-action-backsetup.ts'
import {
  resolveWitnessReplayMode,
  rscEchoView,
  synthesizeVictimRscReadback,
} from './trace-witness-rsc-anchor.ts'
import {
  normalizeEntityId,
  requestCarriedIdVictimWrite,
} from './trace-witness-request-id-backsetup.ts'

const UPSERT_METHODS: ReadonlySet<string> = new Set(['PUT', 'PATCH', 'POST'])
// Shorter body strings (enums, flags) echo by coincidence.
const MIN_ECHO_CHARS = 6

const tenantOf = (personas: ReadonlyMap<string, ResolvedPersona>, persona: string): string =>
  personas.get(persona)?.tenantRef?.trim().toLowerCase() ?? ''

/** Path without query string or trailing slash (the root path stays `/`). */
const barePath = (pathAndQuery: string): string => {
  const path = pathAndQuery.split('?')[0] ?? ''
  return path.length > 1 ? path.replace(/\/+$/, '') : path
}

const isRest = (s: TraceStep): boolean => s.tpl.decoded.transport === 'rest'
const isOkStatus = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300

function terminalEntityRefs(
  terminal: TraceStep,
  excludedValues: ReadonlySet<string>,
  excludedTenants: readonly string[],
): Map<string, boolean> {
  const refs = new Map<string, boolean>()
  const loweredTenants = new Set(excludedTenants.filter(Boolean))
  for (const l of terminal.tpl.tree.leaves) {
    if (!isPatchableLeaf(l) || !isEntityRefSlotValue(l)) continue
    const v = String(l.value)
    if (excludedValues.has(v) || loweredTenants.has(v.toLowerCase())) continue
    refs.set(v, (refs.get(v) ?? false) || l.location === 'body')
  }
  return refs
}

/**
 * Latest uncited victim write (from `earlierLatestFirst`, newest first) that upserted the very resource the attacker's
 * read terminal returned; `null` when no write meets every structural condition.
 */
export function samePathVictimWrite(
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: TraceStep,
  earlierLatestFirst: readonly TraceStep[],
): TraceStep | null {
  if (!terminal.tpl.decoded.isReadOperation || !isRest(terminal)) return null
  const attackerTenant = tenantOf(personas, terminal.persona)
  if (attackerTenant === '') return null
  const path = barePath(terminal.fact.pathAndQuery)
  const attackerSent = `${terminal.fact.pathAndQuery}\n${terminal.fact.rawRequestBody ?? ''}`
  const returned = terminal.fact.rawResponseBody ?? ''
  if (returned.length === 0) return null
  for (const s of earlierLatestFirst) {
    const victimTenant = tenantOf(personas, s.persona)
    if (victimTenant === '' || victimTenant === attackerTenant) continue
    if (s.fact.origin !== terminal.fact.origin || !isRest(s)) continue
    if (!UPSERT_METHODS.has(s.fact.method.toUpperCase())) continue
    if (!isOkStatus(s)) continue
    if (barePath(s.fact.pathAndQuery) !== path) continue
    const leaked = stringBodyLeaves(s.tpl).some(l => {
      const v = String(l.value)
      return v.length >= MIN_ECHO_CHARS && !attackerSent.includes(v) && returned.includes(v)
    })
    if (leaked) return s
  }
  return null
}

/**
 * Uncited cross-tenant victim child-create write targeting a pre-existing parent container that a non-read terminal
 * also targets. Ranked purely by structure: body-to-body FK match > has victim readback > recency (`seq` desc).
 */
export function parentScopedChildVictimWrite(args: {
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminal: TraceStep
  readonly earlierLatestFirst: readonly TraceStep[]
  readonly attackerOwnedValues: ReadonlySet<string>
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
  readonly victimReadSteps?: readonly TraceStep[] | undefined
  readonly onTruncated?: LeafTruncationSink | undefined
}): TraceStep | null {
  const { personas, terminal, earlierLatestFirst, attackerOwnedValues, tenantHeadersByTenant } =
    args
  if (terminal.tpl.decoded.isReadOperation) return null
  const attackerTenant = tenantOf(personas, terminal.persona)
  if (attackerTenant === '') return null
  const terminalRefs = terminalEntityRefs(terminal, attackerOwnedValues, [attackerTenant])
  if (terminalRefs.size === 0) return null
  const readSteps = (args.victimReadSteps ?? []).filter(isOkReadbackStep)
  const scored: Array<{
    readonly step: TraceStep
    readonly bodyToBody: number
    readonly hasReadback: number
  }> = []
  for (const s of earlierLatestFirst) {
    const victimTenant = tenantOf(personas, s.persona)
    if (victimTenant === '' || victimTenant === attackerTenant) continue
    if (s.fact.origin !== terminal.fact.origin) continue
    const minted = mintedEntityIdsOf(s, args.onTruncated)
    if (minted.length === 0) continue
    const tenantHdrVals = new Set(tenantHeadersByTenant.get(victimTenant)?.values() ?? [])
    let matched = false
    let bodyToBody = false
    for (const l of s.tpl.tree.leaves) {
      if (!isPatchableLeaf(l) || !isEntityRefSlotValue(l)) continue
      const v = String(l.value)
      if (!terminalRefs.has(v) || v.toLowerCase() === victimTenant || tenantHdrVals.has(v)) continue
      matched = true
      if (l.location === 'body' && terminalRefs.get(v) === true) bodyToBody = true
    }
    if (!matched) continue
    const hasReadback = readSteps.some(
      r =>
        r.persona === s.persona &&
        r.fact.origin === s.fact.origin &&
        r.fact.seq > s.fact.seq &&
        minted.some(id => (r.fact.rawResponseBody ?? '').includes(id)),
    )
    scored.push({ step: s, bodyToBody: bodyToBody ? 1 : 0, hasReadback: hasReadback ? 1 : 0 })
  }
  scored.sort(
    (a, b) =>
      b.bodyToBody - a.bodyToBody ||
      b.hasReadback - a.hasReadback ||
      b.step.fact.seq - a.step.fact.seq,
  )
  return scored[0]?.step ?? null
}

/** Shared non-attacker parent entity IDs carried by both `setup` and `terminal`, ordered body-to-body first. */
export function sharedCascadeParentIds(args: {
  readonly setup: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly victimTenant: string
  readonly attackerOwnedValues: ReadonlySet<string>
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
}): string[] {
  const { setup, terminal, victimTenant, attackerOwnedValues, tenantHeadersByTenant } = args
  const tenantHdrVals = new Set(tenantHeadersByTenant.get(victimTenant)?.values() ?? [])
  const excluded = new Set([...attackerOwnedValues, ...tenantHdrVals])
  const terminalRefs = terminalEntityRefs(terminal, excluded, [victimTenant])
  if (terminalRefs.size === 0) return []
  const shared = new Map<string, boolean>()
  for (const s of setup) {
    for (const l of s.tpl.tree.leaves) {
      if (!isPatchableLeaf(l) || !isEntityRefSlotValue(l)) continue
      const v = String(l.value)
      if (!terminalRefs.has(v)) continue
      const b2b = l.location === 'body' && terminalRefs.get(v) === true
      shared.set(v, (shared.get(v) ?? false) || b2b)
    }
  }
  return [...shared.entries()].sort((a, b) => Number(b[1]) - Number(a[1])).map(([id]) => id)
}

/** True iff `step`'s JSON/Flight response contains a plain object with own `'self'` id equal to `pid` (bounded). */
function responseHasOwnObjectId(
  step: TraceStep,
  pid: string,
  onTruncated?: LeafTruncationSink,
): boolean {
  const raw = step.fact.rawResponseBody ?? ''
  if (!raw.includes(pid)) return false
  const root = parseJsonOrFlight(raw, step.fact.responseHeaders)
  if (root === undefined) return false
  let leaves = 0
  let truncated = extractFlightAwareJsonLeaves(raw, step.fact.responseHeaders).truncated
  let found = false
  const walk = (node: unknown, depth: number): void => {
    if (found || truncated || !node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) return void (truncated ||= node.length > 0)
      for (const item of node) walk(item, depth + 1)
      return
    }
    const entries = Object.entries(node as Record<string, unknown>)
    if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) return void (truncated ||= entries.length > 0)
    for (const [k, v] of entries) {
      if (typeof v === 'string' || typeof v === 'number') {
        if (leaves >= WITNESS_RESPONSE_MAX_JSON_LEAVES) return void (truncated = true)
        leaves += 1
        if (baselineIdKeyKind(k) === 'self' && String(v).trim() === pid) return void (found = true)
      } else if (v && typeof v === 'object') {
        walk(v, depth + 1)
      }
    }
  }
  walk(root, 0)
  if (truncated) onTruncated?.('response_own_id', step.fact.exchangeId)
  return !truncated && found
}

/**
 * Victim parent-ownership prelude read for cascade-delete terminals: when neither `readback` carries a shared parent id
 * nor any step in `prelude` already returns that parent as an own object, finds the first structured 2xx victim read in
 * `candidateReads` (caller supplies cited newest-first, then logged newest-first) returning `{ id: pid }`.
 */
export function findVictimParentOwnershipRead(args: {
  readonly parentIds: readonly string[]
  readonly victimPersona: string
  readonly origin: string
  readonly readback: TraceStep | null
  readonly prelude: readonly TraceStep[]
  readonly candidateReads: readonly TraceStep[]
  readonly onTruncated?: LeafTruncationSink | undefined
}): TraceStep | null {
  const { parentIds, victimPersona, origin, readback, prelude, candidateReads, onTruncated } = args
  if (parentIds.length === 0) return null
  const rbCarried = readback ? carriedValues([readback]) : new Set<string>()
  const eligible = candidateReads.filter(
    r => r.persona === victimPersona && r.fact.origin === origin && isOkReadbackStep(r),
  )
  for (const pid of parentIds) {
    if (rbCarried.has(pid)) return null
    const ownsPid = (s: TraceStep) => responseHasOwnObjectId(s, pid, onTruncated)
    if (prelude.some(s => s.persona === victimPersona && ownsPid(s))) return null
    const hit = eligible.find(ownsPid)
    if (hit) return hit
  }
  return null
}

/** Request text an entity id is matched against: path + query (the tRPC `batch` transport flag dropped) + body. */
function entityRequestText(s: TraceStep): string {
  const [path = '', query] = s.fact.pathAndQuery.split('?', 2)
  const kept = (query ?? '').split('&').filter(e => e && e !== 'batch=1' && e !== 'batch=true')
  return `${kept.length > 0 ? `${path}?${kept.join('&')}` : path}\n${s.fact.rawRequestBody ?? ''}`
}

/** Whole-token presence of `id` in `s`'s request: an integer PK `1` never matches `?batch=1`, `12` or `id_1x`. */
export const requestCarriesId = (s: TraceStep, id: string): boolean =>
  id.length > 0 && hasToken(entityRequestText(s), id)

/**
 * Back-resolve an uncited victim setup write: direct minted-id match (terminal ids normalized: decoded + trimmed) ->
 * same-path upsert -> opaque-action body-arg match -> request-carried client id -> parent-scoped child create.
 * Free-text creates rank ahead of read-shaped (list / lookup) Flight Server Actions, whose responses echo existing ids.
 */
export function resolveVictimBackSetup(args: {
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly earlierWrites: readonly TraceStep[]
  readonly uncitedOk: () => readonly TraceStep[]
  readonly attackerOwned: () => ReadonlySet<string>
  readonly tenantHeadersByTenant: ReadonlyMap<string, ReadonlyMap<string, string>>
  readonly onTruncated?: LeafTruncationSink
}): TraceStep | null {
  const { personas, steps, terminal, earlierWrites, attackerOwned, tenantHeadersByTenant } = args
  const carried = new Set([...carriedValues([terminal])].map(normalizeEntityId).filter(Boolean))
  const latest = earlierWrites
    .filter(s => !s.tpl.decoded.isReadOperation && isOkSetupWrite(s))
    .reverse()
  const earlier = [...latest.filter(s => !isOkReadbackStep(s)), ...latest.filter(isOkReadbackStep)]
  const mintedOf = (s: TraceStep): string[] => {
    const walk = extractFlightAwareJsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders)
    if (walk.truncated) args.onTruncated?.('back_resolve_minted', s.fact.exchangeId)
    return [...walk.leaves.values()]
      .filter(v => !requestCarriesId(s, v))
      .map(v => v.trim())
      .filter(Boolean)
  }
  const direct =
    earlier.find(s => mintedOf(s).some(v => carried.has(v))) ??
    samePathVictimWrite(personas, terminal, earlier) ??
    opaqueActionVictimWrite({ personas, terminal, earlierLatestFirst: earlier, attackerOwned }) ??
    requestCarriedIdVictimWrite({
      ...{ personas, terminal, earlierLatestFirst: earlier, attackerOwned, tenantHeadersByTenant },
      priorSteps: [...steps, ...earlierWrites],
    })
  if (direct) return direct
  const victimReadSteps = [
    ...steps.filter(s => s.persona !== terminal.persona && s !== terminal),
    ...args.uncitedOk(),
  ].filter(isOkReadbackStep)
  return parentScopedChildVictimWrite({
    personas,
    terminal,
    earlierLatestFirst: earlier,
    attackerOwnedValues: attackerOwned(),
    tenantHeadersByTenant,
    victimReadSteps,
    onTruncated: args.onTruncated,
  })
}

/** Collect bounded readback echo evidence for `setup` from cited + uncited victim reads and prior writes. */
export function gatherVictimReadbackEcho(args: {
  readonly victim: string
  readonly terminal: TraceStep
  readonly steps: readonly TraceStep[]
  readonly setup: readonly TraceStep[]
  readonly uncitedVictimOk: readonly TraceStep[]
  readonly onTruncated?: LeafTruncationSink
}): Map<TraceStep, SetupReadbackEcho> {
  const { victim, terminal, steps, setup, uncitedVictimOk } = args
  const setupIds = new Set(setup.map(s => s.fact.exchangeId))
  const okWrite = (s: TraceStep) => !s.tpl.decoded.isReadOperation && isOkSetupWrite(s)
  const victimReads = [
    ...steps.filter(
      s => s.persona === victim && s !== terminal && !setupIds.has(s.fact.exchangeId),
    ),
    ...uncitedVictimOk,
  ].filter(isOkReadbackStep)
  const priorWrites = [
    ...steps.filter(s => s.persona === victim && !setupIds.has(s.fact.exchangeId) && okWrite(s)),
    ...uncitedVictimOk.filter(okWrite),
  ]
  return collectSetupReadbackEcho(setup, victimReads, priorWrites, args.onTruncated)
}

/** Resolve an optional victim parent-ownership prelude read (cited newest-first, then logged newest-first). */
export function resolveParentOwnershipPrelude(args: {
  readonly parentIds: readonly string[]
  readonly victimPersona: string
  readonly terminal: TraceStep
  readonly steps: readonly TraceStep[]
  readonly uncitedVictimOk: readonly TraceStep[]
  readonly readback: TraceStep | null
  readonly basePrelude: readonly TraceStep[]
  readonly onTruncated?: LeafTruncationSink | undefined
}): TraceStep | null {
  const { parentIds, victimPersona, terminal, steps, uncitedVictimOk, readback, basePrelude } = args
  if (parentIds.length === 0) return null
  // A victim Flight Server Action read (opaque on the wire) can prove parent ownership like a structured REST read.
  const isRead = (s: TraceStep) =>
    (s.tpl.decoded.isReadOperation && isStructuredOkRead(s)) ||
    isVictimFlightReadback(s, victimPersona, terminal, basePrelude)
  const citedReads = steps
    .filter(s => s.persona === victimPersona && s !== terminal && isRead(s))
    .reverse()
  const loggedReads = uncitedVictimOk.filter(isRead).reverse()
  return findVictimParentOwnershipRead({
    parentIds,
    victimPersona,
    origin: terminal.fact.origin,
    readback,
    prelude: basePrelude,
    candidateReads: [...citedReads, ...loggedReads],
    onTruncated: args.onTruncated,
  })
}

export interface SelectReadbackArgs {
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly setup: readonly TraceStep[]
  readonly victimPersona: string
  readonly sameTenantAsTerminal: boolean
  /** Same-tenant personas (terminal persona included) whose reads may serve as the victim's readback template. */
  readonly sameTenantPersonas?: ReadonlySet<string>
  readonly seedValues: readonly string[]
  readonly boundValues: readonly string[]
  readonly sharedParentIds: readonly string[]
  readonly loggedAll: () => readonly TraceStep[]
  readonly onTruncated?: LeafTruncationSink
  /** Plane-1 captured readback fallback, consulted only when no cited / logged read qualifies (non-REST terminals). */
  readonly capturedReadback?: (pick: CapturedReadbackPick) => TraceStep | null
}

interface CapturedReadbackPick {
  readonly isReadPersona: (persona: string) => boolean
  readonly anchored: (s: TraceStep) => boolean
  readonly ctx: FamilyReadContext
}

/**
 * Victim readback selector: same-template read (skipping 405/501), echoing structured/Flight readbacks ranked by
 * parent scope + setup-id binding, anchored cited/logged reads (before any unanchored cited read), same-family reads,
 * and REST non-read setup-id/same-op fallbacks.
 */
export function selectWitnessReadback(args: SelectReadbackArgs): TraceStep | null {
  const {
    steps,
    terminal,
    setup,
    victimPersona,
    sameTenantAsTerminal,
    seedValues,
    boundValues,
    sharedParentIds,
    loggedAll,
    onTruncated,
  } = args
  // RBAC (same tenant): any same-tenant persona's read is a readback template; the replayer re-sends it as the victim.
  const isReadPersona = (p: string) =>
    p === victimPersona || (sameTenantAsTerminal && (args.sameTenantPersonas?.has(p) ?? false))
  const isVR = (s: TraceStep) =>
    isReadPersona(s.persona) &&
    s.fact.exchangeId !== terminal.fact.exchangeId &&
    s.tpl.decoded.isReadOperation
  const reads = steps.filter(isVR)
  const rest = terminal.tpl.decoded.transport === 'rest'
  const isNextAction = terminal.tpl.decoded.transport === 'next-action'
  const samePath = (s: TraceStep) =>
    s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate
  const sameMatch = (s: TraceStep) =>
    rest ? samePath(s) : s.tpl.operationKey === terminal.tpl.operationKey
  const same =
    reads.find(s => isOkStatus(s) && sameMatch(s)) ??
    reads.find(s => s.fact.status !== 405 && s.fact.status !== 501 && sameMatch(s))
  const respValsCache = new Map<string, Set<string>>()
  const responseValues = (s: TraceStep): Set<string> => {
    let set = respValsCache.get(s.fact.exchangeId)
    if (!set) {
      const walk = extractFlightAwareJsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders)
      if (walk.truncated) onTruncated?.('readback_values', s.fact.exchangeId)
      set = new Set(walk.leaves.values())
      respValsCache.set(s.fact.exchangeId, set)
    }
    return set
  }
  const mintedOf = (s: TraceStep): string[] => {
    const sent = `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}`
    return [...responseValues(s)].filter(v => !sent.includes(v))
  }
  const minted = new Set([...setup.flatMap(mintedOf), ...boundValues])
  const bound = [...carriedValues([terminal])].filter(v => minted.has(v))
  const created = mintedOf(terminal)
  const binds = (s: TraceStep) =>
    bound.some(v => carriedValues([s]).has(v)) ||
    (s.fact.seq > terminal.fact.seq && created.some(v => responseValues(s).has(v)))
  const echoes = (s: TraceStep) => seedValues.some(v => (s.fact.rawResponseBody ?? '').includes(v))
  const setupMintedIds = new Set(setup.flatMap(s => mintedEntityIdsOf(s, onTruncated)))
  const cascadeParents = new Set(sharedParentIds)
  const isStructuredOrFlight = (s: TraceStep) =>
    isStructuredOkRead(s) || isVictimFlightReadback(s, victimPersona, terminal, setup)
  const returnsSetupId = (s: TraceStep) =>
    setupMintedIds.size > 0 &&
    isStructuredOrFlight(s) &&
    [...setupMintedIds].some(id => responseValues(s).has(id))
  const carriesParent = (s: TraceStep) =>
    cascadeParents.size > 0 && [...cascadeParents].some(pid => carriedValues([s]).has(pid))
  const loggedReads = () => loggedAll().filter(isVR)
  let sameOpIdsCache: Set<string> | null = null
  const sameOpIds = (): Set<string> => {
    if (!sameOpIdsCache) {
      sameOpIdsCache = new Set()
      const lastSetup = setup.at(-1)
      const allReads = [...reads, ...loggedReads()]
      if (lastSetup && !allReads.some(r => echoes(r) || returnsSetupId(r))) {
        const setupIds = new Set(setup.map(x => x.fact.exchangeId))
        for (const w of [...steps, ...loggedAll()]) {
          if (
            w.persona !== victimPersona ||
            w.fact.seq >= lastSetup.fact.seq ||
            setupIds.has(w.fact.exchangeId) ||
            w.tpl.operationKey !== lastSetup.tpl.operationKey ||
            w.tpl.decoded.isReadOperation ||
            !isOkSetupWrite(w)
          )
            continue
          for (const id of mintedEntityIdsOf(w, onTruncated)) sameOpIdsCache.add(id)
        }
      }
    }
    return sameOpIdsCache
  }
  const sameOpReadback = (s: TraceStep): boolean => {
    const ids = sameOpIds()
    return ids.size > 0 && isStructuredOkRead(s) && [...ids].some(id => responseValues(s).has(id))
  }
  const anchored = (s: TraceStep) => binds(s) || echoes(s) || returnsSetupId(s) || sameOpReadback(s)
  const ctx: FamilyReadContext = { victimPersona, responseValues, created, onTruncated }
  const picked =
    pickLoggedReadback() ??
    (rest || !args.capturedReadback
      ? null
      : args.capturedReadback({ isReadPersona, anchored, ctx }))
  if (!picked) return picked
  // An inherited readback (same-op / family / captured / page) addressing an older victim object of the target's kind
  // is rebound onto the target setup id; the replayer's `idRebindings` then maps it to the fresh per-round id.
  return canonicalizeReadbackTemplate(picked, {
    terminal,
    targetIds: bound,
    anchoredIds: new Set([...setupMintedIds, ...boundValues, ...sharedParentIds]),
    sameOpIds: sameOpIds(),
    scopeIds: carriedValues(setup),
  })

  function pickLoggedReadback(): TraceStep | null {
    const needsEcho =
      seedValues.length > 0 && !terminal.tpl.decoded.isReadOperation && !sameTenantAsTerminal
    if (same && (!needsEcho || echoes(same))) return same
    if (needsEcho) {
      const picked = pickEchoingReadback({
        citedReads: reads,
        loggedReads: loggedReads(),
        allSteps: [...steps, ...loggedAll()],
        victimPersona,
        terminal,
        setup,
        binds,
        echoes,
        prefers: s => carriesParent(s) && (binds(s) || returnsSetupId(s)),
        returnsSetupId,
      })
      if (picked) return picked
      if (same) return same
    }
    const structuredOk = (s: TraceStep) => !isNextAction || isStructuredOkRead(s)
    const allowSetupFallback = !rest || !terminal.tpl.decoded.isReadOperation
    const isAnchoredStep = (s: TraceStep) =>
      binds(s) || (allowSetupFallback && (returnsSetupId(s) || sameOpReadback(s)))
    const rankAnchored = (pool: readonly TraceStep[]): TraceStep | undefined => {
      const eligible = pool.filter(s => isAnchoredStep(s) && (rest || structuredOk(s)))
      if (eligible.length === 0) return undefined
      const rev = [...eligible].reverse()
      return (
        (rest ? rev.find(s => isOkStatus(s) && samePath(s)) : undefined) ??
        rev.find(s => carriesParent(s) && isStructuredOkRead(s)) ??
        rev.find(carriesParent) ??
        rev.find(s => binds(s) && isStructuredOkRead(s)) ??
        rev.find(s => returnsSetupId(s) && isStructuredOkRead(s)) ??
        rev.find(s => sameOpReadback(s) && isStructuredOkRead(s)) ??
        eligible.find(binds) ??
        rev[0]
      )
    }
    const citedAnchored =
      (!rest && !isNextAction
        ? bestFamilyRead(terminal, reads.filter(anchored), anchored, ctx)
        : null) ?? rankAnchored(reads)
    if (citedAnchored) return citedAnchored
    const logged = loggedReads()
    const loggedAnchored = rest
      ? rankAnchored(logged)
      : isNextAction
        ? rankAnchored(logged)
        : (bestFamilyRead(terminal, logged.filter(anchored), anchored, ctx) ??
          rankAnchored(logged.filter(s => samePath(s) && structuredOk(s))))
    if (loggedAnchored) return loggedAnchored
    if (isNextAction) {
      const flightAnchored = [...steps, ...loggedAll()].filter(
        s =>
          isVictimFlightReadback(s, victimPersona, terminal, setup) &&
          (binds(s) || returnsSetupId(s)),
      )
      if (flightAnchored.length > 0)
        return flightAnchored.find(carriesParent) ?? flightAnchored.at(-1)!
    }
    const unanchoredCited =
      bestFamilyRead(terminal, reads, anchored, ctx) ??
      (!rest ? reads.find(s => samePath(s) && structuredOk(s)) : undefined) ??
      (isNextAction ? latestPreferring(reads.filter(isStructuredOkRead), anchored) : undefined)
    if (unanchoredCited) return unanchoredCited
    if (rest) return [...logged].reverse().find(s => isOkStatus(s) && samePath(s)) ?? null
    const family = bestFamilyRead(terminal, logged, anchored, ctx)
    if (family || !isNextAction) return family
    // Server Action on an App Router page: the same-path 2xx victim `text/html` page GET (else a host-synthesized
    // victim-scoped page GET) is re-read as `RSC: 1` Flight (`needsRscReadbackUpgrade`), failing closed without props.
    // Matched by route SHAPE: the victim's page carries the victim scope (`/<vicScope>/...`), the attacker's
    // action page the attacker scope; a page carrying a bound / setup-minted id ranks first.
    const isPage = (s: TraceStep) =>
      isOkStatus(s) && isHtmlStep(s) && samePathShape(s.tpl, terminal.tpl)
    const pages = [...reads, ...logged].reverse().filter(isPage)
    const carriesSetupId = (s: TraceStep) =>
      [...carriedValues([s])].some(v => setupMintedIds.has(v) || bound.includes(v))
    // Synthesis serves only the destructive (`delete`) lane: a terminal whose recorded response echoes a victim seed /
    // bound id is a read-semantics action (replayed in `read` mode against its own response), never given a page readback.
    const lane = { mode: 'write', witnessMode: 'victim_seed' } as const
    const destructive =
      resolveWitnessReplayMode(lane, terminal, { sameTenant: sameTenantAsTerminal }) === 'delete'
    const readEcho = [...responseValues(terminal)].some(
      v =>
        bound.includes(v) || seedValues.some(sv => sv.length >= MIN_ECHO_CHARS && v.includes(sv)),
    )
    const keepIds = new Set([...setupMintedIds, ...bound])
    const victimSteps = [...setup, ...steps, ...loggedAll()]
    return (
      pages.find(carriesSetupId) ??
      pages[0] ??
      (destructive && !readEcho
        ? synthesizeVictimRscReadback(terminal, victimPersona, victimSteps, keepIds)
        : null)
    )
  }
}

export interface SeededPlanCtx {
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  readonly setup: readonly TraceStep[]
  readonly victim: string
  readonly allSeeds: ReadonlyMap<TraceStep, readonly string[]>
  readonly binds: (s: TraceStep) => boolean
  readonly seedBound: boolean
  readonly uncitedVictimOk: readonly TraceStep[]
  readonly overLimit: (frames: readonly TraceStep[]) => WitnessReplayFailure | null
  readonly onTruncated: LeafTruncationSink | undefined
  readonly pickReadback: (
    seedValues: readonly string[],
    cascade: readonly string[],
  ) => TraceStep | null
  /** Shared cascade parent ids of the setup the terminal carries (`sharedCascadeParentIds`). */
  readonly cascadeParents: () => string[]
  readonly mkPlan: (seeded: {
    readonly prelude: readonly TraceStep[]
    readonly readback: TraceStep | null
    readonly seedSlots: ReadonlyMap<TraceStep, readonly string[]>
    readonly anchor: TraceStep
  }) => TracePlan | WitnessReplayFailure
}

/**
 * Seeded victim plan tail: readback, echoed seed re-anchoring, and the cascade parent-ownership prelude. Shared cascade
 * parents are computed for an ID-only write terminal when no setup binds the terminal OR when re-anchoring moved the
 * anchor off the binding setup (a parent create re-anchored onto a child create whose minted id the terminal never
 * carries), so the kernel's parent-ownership proof still gets its victim read.
 */
export function finalizeSeededPlan(c: SeededPlanCtx): TracePlan | WitnessReplayFailure {
  const { terminal, hops, setup, victim, allSeeds, binds } = c
  const bound = [...setup].reverse().find(binds)
  const initialAnchor = bound && allSeeds.has(bound) ? bound : setup.find(s => allSeeds.has(s))!
  const recordedSeedValues = [...allSeeds].flatMap(([s, paths]) =>
    s.tpl.tree.leaves.filter(l => paths.includes(l.path)).map(l => String(l.value)),
  )
  const idOnlyWrite = !terminal.tpl.decoded.isReadOperation && !hasFreeTextBodySlot(terminal.tpl)
  const preCascade = idOnlyWrite && !c.seedBound ? c.cascadeParents() : []
  const readback = c.pickReadback(recordedSeedValues, preCascade)
  // RSC page readbacks echo seeds through their projected props (canary-guided), not only the raw Flight text.
  const { seedSlots, anchor } = selectEchoedSeedsAndAnchor(
    terminal,
    rscEchoView(readback, recordedSeedValues),
    allSeeds,
    bound,
    initialAnchor,
  )
  const cascade = idOnlyWrite && c.seedBound && !binds(anchor) ? c.cascadeParents() : preCascade
  const basePrelude = [...setup, ...hops].sort((a, b) => a.fact.seq - b.fact.seq)
  const parentRead = resolveParentOwnershipPrelude({
    parentIds: cascade,
    victimPersona: victim,
    terminal,
    steps: c.steps,
    uncitedVictimOk: c.uncitedVictimOk,
    readback,
    basePrelude,
    onTruncated: c.onTruncated,
  })
  if (parentRead) {
    const parentErr = c.overLimit([parentRead])
    if (parentErr) return parentErr
  }
  const prelude =
    parentRead && !basePrelude.some(s => s.fact.exchangeId === parentRead.fact.exchangeId)
      ? [parentRead, ...basePrelude]
      : basePrelude
  return c.mkPlan({ prelude, readback, seedSlots, anchor })
}
