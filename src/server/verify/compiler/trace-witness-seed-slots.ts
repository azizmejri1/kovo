/**
 * Victim seed-slot selection for witness replay (pure, zero transport): the ONE writable free-text request-body slot
 * of each victim setup step that the host re-mints with a fresh victim canary every round.
 *
 * Entity refs / FKs (id-keyed fields or opaque id-shaped values), URLs and paths, emails, numerals, boolean / null
 * literals, and timestamps are never seed slots: overwriting them turns the replayed setup create into a 4xx
 * (`victim_anchor_unverified`). Closed-set enum literals (`OIDC`, `in_progress`) are never seeded from an unleaked
 * fallback; a lower-case enum-shaped value is only a last resort for a field the terminal response itself leaks.
 */
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { TENANCY_CANARY_RE } from '../inline/choreograph-primitives.ts'
import { baselineIdKeyKind, isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'
import type { TraceStep } from './trace-witness-plan.ts'

// kovo-cap: render:longest single-token value treated as a closed-set (enum-shaped) slot value
const ENUM_TOKEN_CHARS = 32
// kovo-cap: render:fewest separator-joined segments of a free-text slug (`kovo-ub-org-a-task`); shorter lower-case
// tokens (`in_progress`, `high`) stay closed-set enum literals
const SLUG_MIN_SEGMENTS = 3
const UPPER_TOKEN_RE = /^[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*$/
const LOWER_TOKEN_RE = /^[a-z0-9]+(?:[_.:-][a-z0-9]+)*$/
const URL_OR_PATH_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/|www\.)/i
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const NUMERAL_RE = /^[-+]?\d+(?:[.,]\d+)*$/
const LITERAL_RE = /^(?:true|false|null|undefined|nan)$/i
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}\S*)?$/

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

const slotKey = (slotPath: string): string =>
  slotPath
    .split(/[./[\]]+/)
    .filter(Boolean)
    .at(-1) ?? slotPath

/**
 * Closed-set literal: an ALL-CAPS token (`OIDC`, `READ_WRITE`) or a short lower-case token of fewer than
 * `SLUG_MIN_SEGMENTS` segments (`high`, `in_progress`). Hyphenated free-text slugs (`kovo-ub-org-a-task`) are NOT enums.
 */
export function isEnumShaped(v: string): boolean {
  if (v.length > ENUM_TOKEN_CHARS) return false
  if (UPPER_TOKEN_RE.test(v)) return true
  return LOWER_TOKEN_RE.test(v) && v.split(/[_.:-]/).length < SLUG_MIN_SEGMENTS
}

/**
 * Entity-ref value under a non-id key (`project: "prj_a_4410"`, a UUID / cuid): a digit-bearing baseline-id token. A
 * host canary (`kovo_tc_*`) the agent wrote into a text field is free text: that field is exactly where it was seeded.
 */
const isIdShapedValue = (v: string): boolean =>
  isValidBaselineId(v) && /\d/.test(v) && !TENANCY_CANARY_RE.test(v)

/** A body slot the host may overwrite with a canary without breaking the create: free text, never an FK / URL / scalar. */
function isSeedableLeaf(leaf: SlotNode): boolean {
  const v = String(leaf.value).trim()
  if (!v || baselineIdKeyKind(slotKey(leaf.path)) !== null || isIdShapedValue(v)) return false
  return ![URL_OR_PATH_RE, EMAIL_RE, NUMERAL_RE, LITERAL_RE, TIMESTAMP_RE].some(re => re.test(v))
}

/** Best single slot: whitespace-bearing prose over a slug / token, then the longest value; `null` when none qualify. */
function bestSlot(leaves: readonly SlotNode[]): SlotNode | null {
  const score = (l: SlotNode) => (/\s/.test(String(l.value).trim()) ? 1 : 0)
  const ranked = [...leaves].sort(
    (a, b) => score(b) - score(a) || String(b.value).length - String(a.value).length,
  )
  return ranked[0] ?? null
}

/**
 * Seed slot per victim setup step (exactly one path each): a free-text field the terminal response leaks, else one the
 * setup response echoes, else (last resort) a leaked lower-case enum-shaped field. With no leaked / echoed slot in any
 * step, the latest step's best unleaked free-text field. `carried` is the attacker request text (reused values never seed).
 */
export function seedSlotsOf(
  setup: readonly TraceStep[],
  carried: string,
  terminalResp: string,
): Map<TraceStep, string[]> {
  const out = new Map<TraceStep, string[]>()
  const free = (ls: readonly SlotNode[]) => ls.filter(l => !isEnumShaped(String(l.value)))
  const lowerEnum = (ls: readonly SlotNode[]) =>
    ls.filter(l => isEnumShaped(String(l.value)) && !UPPER_TOKEN_RE.test(String(l.value)))
  const seedable = (s: TraceStep) =>
    stringBodyLeaves(s.tpl).filter(l => !carried.includes(String(l.value)) && isSeedableLeaf(l))
  for (const s of setup) {
    const leaves = seedable(s)
    const leaked = leaves.filter(l => terminalResp.includes(String(l.value)))
    const echoed = leaves.filter(l => (s.fact.rawResponseBody ?? '').includes(String(l.value)))
    const pick = bestSlot(free(leaked)) ?? bestSlot(free(echoed)) ?? bestSlot(lowerEnum(leaked))
    if (pick) out.set(s, [pick.path])
  }
  if (out.size > 0) return out
  for (const s of [...setup].reverse()) {
    const pick = bestSlot(free(seedable(s)))
    if (pick) return new Map([[s, [pick.path]]])
  }
  return out
}
