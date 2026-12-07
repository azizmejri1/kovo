/**
 * Witness target alignment (pure, zero transport, zero word lists): which victim seed slot keeps the kernel's
 * `innermostCanaryObjectId` bound to the entity the attacker terminal targets, and which stale same-kind entity id a
 * readback template inherited from an older victim object.
 *
 * Seed alignment mirrors the kernel walk structurally (`baselineIdKeyKind(key) === 'self'` own-id keys): a canary
 * seeded into a nested child object carrying its own id (`items.0.headline.default` under `items.0.id`) binds the
 * CHILD id, never the root entity the probe addresses, so the kernel fails `probe_target_object_mismatch`.
 *
 * Readback canonicalization rebinds ONLY a structurally proven same-kind stale entity id (same-operation victim mint,
 * same path slot as the terminal's target, or the single entity-ref leaf of the same id stem) onto the plan's target
 * setup id; the replayer's `idRebindings` then maps it to the fresh per-round id. Scope / tenant ids never move.
 */
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import { compileVariant } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { isEntityRefSlotValue, parseJsonOrFlight } from './trace-witness-modes.ts'
import { idStem, slotPropertyKey } from './trace-witness-slot-key.ts'
import type { TraceStep } from './trace-witness-plan.ts'

/** `2` target-id aligned, `1` root-entity slot, `0` nested child-object slot (its own id is not the target). */
export type SeedAlignmentRank = 0 | 1 | 2

// @syntactic-regex: wire-grammar — slot-path separators (`body.items.0.headline.default`).
const SLOT_SEP_RE = /[./[\]]+/
// @syntactic-regex: wire-grammar — array index segment of a slot path.
const INDEX_RE = /^\d+$/

const isSelfIdKey = (k: string): boolean => baselineIdKeyKind(k) === 'self'
/** Shared stem of bare own-id keys (never a real key: contains a NUL). */
const SELF_ID_STEM = '\u0000self'
const scalarId = (v: unknown): string | null =>
  typeof v === 'string' || typeof v === 'number' ? String(v).trim() || null : null

/**
 * True when a request leaf sits inside a nested object (below the root argument / entity container) whose sibling
 * leaves carry an own `'self'` id key: `body.items.0.headline.default` beside `body.items.0.id`.
 */
export function isNestedUnderOwnIdObject(leaf: SlotNode, leaves: readonly SlotNode[]): boolean {
  const segs = leaf.path.split(SLOT_SEP_RE).filter(Boolean)
  // Root container: the location root plus leading positional argument indices (`body`, `body.0`).
  let root = 1
  while (root < segs.length && INDEX_RE.test(segs[root]!)) root++
  for (let end = segs.length - 1; end > root; end--) {
    const prefix = `${segs.slice(0, end).join('.')}.`
    const hasOwnId = leaves.some(l => {
      if (l === leaf || !l.path.startsWith(prefix)) return false
      const rest = l.path.slice(prefix.length)
      return !SLOT_SEP_RE.test(rest) && isSelfIdKey(rest) && scalarId(l.value) !== null
    })
    if (hasOwnId) return true
  }
  return false
}

const holds = (node: unknown, v: string, d: number): boolean => {
  if (d > VERIFY_PAYLOAD_MAX_LEAF_DEPTH || node === null || node === undefined) return false
  if (typeof node === 'string' || typeof node === 'number') return String(node).includes(v)
  return typeof node === 'object' && Object.values(node).some(x => holds(x, v, d + 1))
}
const ownIdOf = (rec: Record<string, unknown>): string | null => {
  for (const [k, v] of Object.entries(rec)) if (isSelfIdKey(k) && scalarId(v)) return scalarId(v)
  return null
}

/** Own ids of every object on the path to `v` (outermost first), mirroring the kernel's innermost canary walk. */
function ownIdChain(node: unknown, v: string, d = 0): string[] | null {
  if (d > VERIFY_PAYLOAD_MAX_LEAF_DEPTH || !node || typeof node !== 'object' || !holds(node, v, d))
    return null
  const kids = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>)
  const own = Array.isArray(node) ? null : ownIdOf(node as Record<string, unknown>)
  for (const k of kids) {
    if (!k || typeof k !== 'object' || !holds(k, v, d + 1)) continue
    const inner = ownIdChain(k, v, d + 1)
    if (inner) return own ? [own, ...inner] : inner
  }
  return own ? [own] : []
}

/**
 * Alignment rank of a victim seed leaf of `step`: `2` when the innermost own-id object holding its recorded value in
 * `step`'s response is a terminal target id, `0` when the value sits in a nested child object whose own id differs
 * from the outer entity id (response) or under a nested own-id request object, else `1`.
 */
export function seedLeafAlignmentRank(
  leaf: SlotNode,
  step: TraceStep,
  targetIds: ReadonlySet<string>,
): SeedAlignmentRank {
  const v = String(leaf.value)
  const chain = v
    ? ownIdChain(parseJsonOrFlight(step.fact.rawResponseBody, step.fact.responseHeaders), v)
    : null
  const innermost = chain?.at(-1)
  if (innermost !== undefined && targetIds.has(innermost)) return 2
  if (chain && new Set(chain).size > 1) return 0
  return isNestedUnderOwnIdObject(leaf, step.tpl.tree.leaves) ? 0 : 1
}

/**
 * Same route shape of two templates' concrete paths: equal segment count, each segment equal or both entity-ref shaped
 * (digit-bearing tokens; `isEntityRefSlotValue`). Cuid scope / entity segments (`/<vicScope>/x/<id>` vs
 * `/<attScope>/x/<id>`) match even though the codec's `pathTemplate` folds only UUID / numeric / long-hex ids.
 */
export function samePathShape(a: CompiledRequestTemplate, b: CompiledRequestTemplate): boolean {
  const segs = (t: CompiledRequestTemplate) => t.tree.leaves.filter(l => l.location === 'path')
  const [sa, sb] = [segs(a), segs(b)]
  if (sa.length !== sb.length) return false
  return sa.every((l, i) => {
    const r = sb[i]!
    return (
      String(l.value) === String(r.value) || (isEntityRefSlotValue(l) && isEntityRefSlotValue(r))
    )
  })
}

export interface ReadbackCanonicalArgs {
  readonly terminal: TraceStep
  /** Terminal-carried target ids minted by the setup (or the factory seed's recorded target value), first wins. */
  readonly targetIds: readonly string[]
  /** Ids the readback may already carry (setup-minted / bound / shared cascade parents): canonicalization is skipped. */
  readonly anchoredIds: ReadonlySet<string>
  /** Ids minted by earlier victim creates of the setup's exact operation (same entity kind). */
  readonly sameOpIds: ReadonlySet<string>
  /** Victim scope / tenant container ids that must never be rebound. */
  readonly scopeIds: ReadonlySet<string>
}

const patchable = (l: SlotNode): boolean =>
  l.mutable &&
  l.kind === 'scalar' &&
  l.meta?.protocolControl !== true &&
  l.meta?.flightSentinel !== true &&
  l.meta?.flightControlPart !== true &&
  l.location !== 'header' &&
  scalarId(l.value) !== null

/** Stale same-kind entity id of `tpl` (structural proof only), or `null`. */
function staleEntityId(tpl: CompiledRequestTemplate, primaryId: string, a: ReadbackCanonicalArgs) {
  const leaves = tpl.tree.leaves.filter(patchable)
  const free = (v: string) => v !== primaryId && !a.scopeIds.has(v) && !a.anchoredIds.has(v)
  const sameOp = leaves.find(l => a.sameOpIds.has(String(l.value)) && free(String(l.value)))
  if (sameOp) return String(sameOp.value)
  const termLeaves = a.terminal.tpl.tree.leaves.filter(patchable)
  const termSeg = termLeaves.find(l => l.location === 'path' && String(l.value) === primaryId)
  const idx = termSeg?.meta?.pathSegmentIndex
  if (typeof idx === 'number' && samePathShape(tpl, a.terminal.tpl)) {
    const seg = leaves.find(l => l.location === 'path' && l.meta?.pathSegmentIndex === idx)
    if (seg && free(String(seg.value))) return String(seg.value)
  }
  // Bare own-id keys (`id`, `uuid`) canonicalize to one self stem on the same transport: a tRPC
  // `?input={"json":{"id":11}}` read aligns with the terminal's `{"json":{"id":42}}`.
  const sameTransport = tpl.decoded.transport === a.terminal.tpl.decoded.transport
  const stemOf = (l: SlotNode): string => {
    const key = slotPropertyKey(l.path)
    return idStem(key) || (sameTransport && isSelfIdKey(key) ? SELF_ID_STEM : '')
  }
  const stems = new Set(
    termLeaves
      .filter(l => l.location !== 'path' && String(l.value) === primaryId)
      .map(stemOf)
      .filter(Boolean),
  )
  const refs = leaves.filter(
    l => l.location !== 'path' && baselineIdKeyKind(slotPropertyKey(l.path)) !== null,
  )
  const only = refs.length === 1 ? refs[0]! : null
  return only && stems.has(stemOf(only)) && free(String(only.value)) ? String(only.value) : null
}

/**
 * Entity ids the terminal itself carries (first-seen order): path entity-ref segments and `id` / `<entity>Id` keyed
 * scalars (`teamId`, `organisationId`, `webhookId`). Scope / tenant ids are excluded by the caller.
 */
function carriedEntityIds(terminal: TraceStep, scopeIds: ReadonlySet<string>): string[] {
  const ids = terminal.tpl.tree.leaves
    .filter(patchable)
    .filter(l =>
      l.location === 'path'
        ? isEntityRefSlotValue(l)
        : baselineIdKeyKind(slotPropertyKey(l.path)) !== null,
    )
    .map(l => String(l.value))
    .filter(v => !scopeIds.has(v))
  return [...new Set(ids)]
}

/**
 * Plan-time rebinding of a readback template's stale same-kind entity id onto the plan's target setup id (the
 * recorded `fact` stays untouched). With no setup target id (setup-free RBAC), the terminal's own carried entity ids
 * are the targets: the first one with a structurally proven stale same-kind id in the readback wins. Returns
 * `readback` unchanged when it already carries an anchored / target id, no target id exists, no stale id is
 * structurally proven, or the recompile fails operation identity.
 */
export function canonicalizeReadbackTemplate(
  readback: TraceStep,
  args: ReadbackCanonicalArgs,
): TraceStep {
  const first = args.targetIds[0]
  const fromTerminal = (): string[] => carriedEntityIds(args.terminal, args.scopeIds)
  const targets = args.targetIds.length > 0 ? (first ? [first] : []) : fromTerminal()
  if (targets.length === 0) return readback
  const carried = readback.tpl.tree.leaves.filter(patchable).map(l => String(l.value))
  if (carried.some(v => targets.includes(v) || args.anchoredIds.has(v))) return readback
  for (const primaryId of targets) {
    const stale = staleEntityId(readback.tpl, primaryId, args)
    if (!stale) continue
    const bindings = readback.tpl.tree.leaves
      .filter(l => patchable(l) && String(l.value) === stale)
      .map(l => ({ slotPath: l.path, value: primaryId }))
    const out = compileVariant(readback.tpl, bindings)
    return out.ok ? { ...readback, tpl: { ...readback.tpl, tree: out.tree } } : readback
  }
  return readback
}
