/**
 * Bounded object-subtree readback echo evidence for non-echoing victim creates (split from
 * `trace-witness-seed-slots.ts`): which recorded setup values a later structured victim read persisted.
 */
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../../run-safety-budgets.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  extractFlightAwareJsonLeaves,
  parseJsonOrFlight,
  type LeafTruncationSink,
} from './trace-witness-modes.ts'
import type { TraceStep } from './trace-witness-plan.ts'
import {
  isOkReadbackStep,
  isOkSetupWrite,
  isSeedableLeaf,
  mintedEntityIdsOf,
  stringBodyLeaves,
} from './trace-witness-seed-slots.ts'

export interface SetupReadbackEcho {
  /** Exact scalar string values inside the victim readback object(s) carrying this setup step's minted id. */
  readonly objectValues: ReadonlySet<string>
  /** Values repeated at the same relative key path in sibling records with a different id (schema defaults / enums). */
  readonly siblingRepeatedValues: ReadonlySet<string>
  /** Slot paths proven echoed on an earlier same-operationKey create of the same persona (when this create has no readback yet). */
  readonly inheritedEchoPaths: ReadonlySet<string>
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function ownIdValuesOf(obj: Record<string, unknown>): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(obj)) {
    if ((typeof v !== 'string' && typeof v !== 'number') || baselineIdKeyKind(k) === null) continue
    const trimmed = String(v).trim()
    if (trimmed) out.push(trimmed)
  }
  return out
}

type LeafBudget = { count: number; truncated: boolean }
type EchoEvidence = Readonly<{ objectValues: Set<string>; siblingRepeatedValues: Set<string> }>

function collectRelativeLeaves(
  node: unknown,
  relPath: string,
  depth: number,
  budget: LeafBudget,
  out: Array<readonly [string, string]>,
): void {
  if (budget.truncated) return
  if (node && typeof node === 'object') {
    const entries = Object.entries(node as Record<string, unknown>)
    if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
      return void (budget.truncated ||= entries.length > 0)
    for (const [k, v] of entries)
      collectRelativeLeaves(v, `${relPath}/${k}`, depth + 1, budget, out)
  } else if (typeof node === 'string' || typeof node === 'number') {
    if (budget.count >= WITNESS_RESPONSE_MAX_JSON_LEAVES) return void (budget.truncated = true)
    budget.count += 1
    if (typeof node === 'string' && node.length > 0) out.push([relPath, node])
  }
}

function extractReadbackObjectEvidence(
  raw: string,
  headers: Readonly<Record<string, string>>,
  idSet: ReadonlySet<string>,
): EchoEvidence | 'truncated' | null {
  if (extractFlightAwareJsonLeaves(raw, headers).truncated) return 'truncated'
  const root = parseJsonOrFlight(raw, headers)
  if (root === undefined) return null
  const objectValues = new Set<string>()
  const siblingRepeatedValues = new Set<string>()
  const budget: LeafBudget = { count: 0, truncated: false }
  const visit = (node: unknown, depth: number, enclosing: readonly unknown[] | null): void => {
    if (budget.truncated || !node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) return void (budget.truncated ||= node.length > 0)
      for (const item of node) visit(item, depth + 1, node)
      return
    }
    const obj = node as Record<string, unknown>
    if (ownIdValuesOf(obj).some(v => idSet.has(v))) {
      const objLeaves: Array<readonly [string, string]> = []
      collectRelativeLeaves(obj, '', depth, budget, objLeaves)
      if (budget.truncated) return
      for (const [, val] of objLeaves) objectValues.add(val)
      if (enclosing) {
        const sibPairs = new Set<string>()
        for (const sib of enclosing) {
          if (sib === obj || !isPlainObject(sib)) continue
          const sibIds = ownIdValuesOf(sib)
          if (sibIds.length === 0 || sibIds.some(v => idSet.has(v))) continue
          const sibLeaves: Array<readonly [string, string]> = []
          collectRelativeLeaves(sib, '', depth, budget, sibLeaves)
          if (budget.truncated) return
          for (const [p, val] of sibLeaves) sibPairs.add(`${p}\u0000${val}`)
        }
        for (const [p, val] of objLeaves)
          if (sibPairs.has(`${p}\u0000${val}`)) siblingRepeatedValues.add(val)
      }
    }
    const entries = Object.entries(obj)
    if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
      return void (budget.truncated ||= entries.length > 0)
    for (const [, v] of entries) if (v && typeof v === 'object') visit(v, depth + 1, null)
  }
  visit(root, 0, null)
  return budget.truncated ? 'truncated' : { objectValues, siblingRepeatedValues }
}

/**
 * Bounded object-subtree readback evidence for non-echoing victim creates: matches each setup step's minted entity id
 * against later structured victim reads (`isStructuredOkRead` or read-shaped Flight Server Actions) to collect exact
 * persisted scalar string values and sibling-repeated schema defaults, with same-operationKey inheritance when a newer
 * create has no recorded readback yet.
 */
export function collectSetupReadbackEcho(
  setup: readonly TraceStep[],
  victimReads: readonly TraceStep[],
  priorSamePersonaWrites?: readonly TraceStep[],
  onTruncated?: LeafTruncationSink,
): Map<TraceStep, SetupReadbackEcho> {
  const out = new Map<TraceStep, SetupReadbackEcho>()
  const eligibleReads = victimReads.filter(isOkReadbackStep)
  if (setup.length === 0 || eligibleReads.length === 0) return out
  const gather = (step: TraceStep, ids: readonly string[]) => {
    const idSet = new Set(ids)
    const objectValues = new Set<string>()
    const siblingRepeatedValues = new Set<string>()
    for (const r of eligibleReads) {
      if (r.fact.origin !== step.fact.origin || r.fact.seq <= step.fact.seq) continue
      const raw = r.fact.rawResponseBody ?? ''
      if (!ids.some(id => raw.includes(id))) continue
      const ev = extractReadbackObjectEvidence(raw, r.fact.responseHeaders, idSet)
      if (ev === 'truncated') onTruncated?.('readback_echo', r.fact.exchangeId)
      if (!ev || ev === 'truncated') continue
      ev.objectValues.forEach(v => objectValues.add(v))
      ev.siblingRepeatedValues.forEach(v => siblingRepeatedValues.add(v))
    }
    return { objectValues, siblingRepeatedValues }
  }
  for (const s of setup) {
    const ids = mintedEntityIdsOf(s, onTruncated)
    if (ids.length === 0) continue
    const { objectValues, siblingRepeatedValues } = gather(s, ids)
    const inheritedEchoPaths = new Set<string>()
    if (objectValues.size === 0 && priorSamePersonaWrites?.length) {
      const priors = priorSamePersonaWrites
        .filter(
          p =>
            p.persona === s.persona &&
            p.fact.seq < s.fact.seq &&
            p.tpl.operationKey === s.tpl.operationKey &&
            !p.tpl.decoded.isReadOperation &&
            isOkSetupWrite(p),
        )
        .sort((a, b) => b.fact.seq - a.fact.seq)
      for (const prev of priors) {
        const prevIds = mintedEntityIdsOf(prev, onTruncated)
        const prevEv = prevIds.length > 0 ? gather(prev, prevIds) : null
        if (!prevEv || prevEv.objectValues.size === 0) continue
        const matched = stringBodyLeaves(prev.tpl).filter(
          l => isSeedableLeaf(l) && prevEv.objectValues.has(String(l.value)),
        )
        if (matched.length === 0) continue
        const uniq = matched.filter(l => !prevEv.siblingRepeatedValues.has(String(l.value)))
        for (const l of uniq.length > 0 ? uniq : matched) inheritedEchoPaths.add(l.path)
        break
      }
    }
    if (objectValues.size > 0 || inheritedEchoPaths.size > 0)
      out.set(s, { objectValues, siblingRepeatedValues, inheritedEchoPaths })
  }
  return out
}
