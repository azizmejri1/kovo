/**
 * Victim seed-slot selection for witness replay (pure, zero transport): the ONE writable free-text request-body slot
 * of each victim setup step that the host re-mints with a fresh victim canary every round.
 *
 * Entity refs / FKs (id-keyed fields or opaque id-shaped values), URLs and paths, emails, numerals, boolean / null
 * literals, and timestamps are never seed slots: overwriting them turns the replayed setup create into a 4xx
 * (`victim_anchor_unverified`). Closed-set enum literals (`OIDC`, `in_progress`) are never seeded from an unleaked
 * fallback; a lower-case enum-shaped value is only a last resort for a field the terminal response itself leaks.
 *
 * GraphQL slots are classified structurally: a quoted inline argument literal is String-typed (enum literals are
 * unquoted, never spans), and a `variables` value that is not a legal GraphQL Name (`audit-key`, `v1.2`) can never be an
 * enum value, so neither is a closed-set literal. The attacker's reuse check compares carried slot VALUES, never the
 * GraphQL document text (operation names / selection sets would otherwise shadow every victim label).
 *
 * Client-authored slugs: a digit-bearing value under a non-id key (`name: "kovo-team-org-a-20261205"`) is id-shaped, so
 * it never outranks free text. It seeds only as an additive last resort (no free-text slot in any setup step) when it is
 * slug-shaped (>= `SLUG_MIN_SEGMENTS` segments, >= `SLUG_MIN_WORDS` alphabetic words, never a UUID) and the host fact log
 * shows the client authored it: its first sighting is a request, never a server response (a minted ref stays `id_ref`).
 */
import type { HostFactLog } from '../../host-fact-log.ts'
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
// kovo-cap: render:fewest alphabetic words (>= 3 letters) of a client-authored slug; `prj_a_4410` / `us-east-1` stay refs
const SLUG_MIN_WORDS = 2
const SLUG_WORD_RE = /^[a-z]{3,}$/i
const SLUG_SEPARATOR_RE = /[_.:-]/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const UPPER_TOKEN_RE = /^[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*$/
const LOWER_TOKEN_RE = /^[a-z0-9]+(?:[_.:-][a-z0-9]+)*$/
const URL_OR_PATH_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/|www\.)/i
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const NUMERAL_RE = /^[-+]?\d+(?:[.,]\d+)*$/
const LITERAL_RE = /^(?:true|false|null|undefined|nan)$/i
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}\S*)?$/
const GRAPHQL_NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*$/
const GRAPHQL_FORMATS: ReadonlySet<string> = new Set(['graphql-json', 'graphql-raw'])
/** Structured envelopes whose raw body text carries key syntax (`"surveyId"`) the attacker never authored as a value. */
const STRUCTURED_FORMATS: ReadonlySet<string> = new Set([
  'json',
  'jsonrpc',
  'next-flight-array',
  'trpc-json',
  'trpc-superjson',
  'trpc-batch',
])
/**
 * Closed-set field keys (`status`, `type`, `kind`, ...): a lower-case token under one of them is an enum literal the
 * additive echoed tier never seeds (overwriting it turns the replayed create into a 4xx).
 */
const CLOSED_SET_KEY_RE =
  /^(?:type|status|kind|mode|role|state|format|lang|language|currency|visibility|scope|provider|plan|tier|method|action|event|category|level|priority|frequency|interval|unit|direction|order|sort|theme|color|icon|channel|trigger|region)$/i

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

export const slotKey = (slotPath: string): string =>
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

/** Closed-set literal of THIS slot: GraphQL String literals and non-Name variable values are never enum values. */
function isClosedSetLeaf(leaf: SlotNode): boolean {
  const v = String(leaf.value)
  if (leaf.meta?.graphqlInlineArg === true) return false
  if (leaf.meta?.graphqlVariable === true && !GRAPHQL_NAME_RE.test(v)) return false
  return isEnumShaped(v)
}

/**
 * Attacker-carried text the victim seed must not reuse: path + body for plain wires (form / multipart / text); for a
 * GraphQL wire the path plus every slot value (variables and inline literals), never the document's identifiers /
 * selection set / comments; for a structured JSON / Flight / tRPC / JSON-RPC wire the path plus every patchable scalar
 * leaf value, never the envelope's key syntax (`"surveyId"` / `"organizationId"` would shadow victim text).
 */
export function carriedRequestText(steps: readonly TraceStep[]): string {
  return steps
    .map(s => {
      const fmt = s.tpl.format
      if (GRAPHQL_FORMATS.has(fmt)) {
        const vals = s.tpl.tree.leaves.filter(l => l.value !== null).map(l => String(l.value))
        return [s.fact.pathAndQuery, ...vals].join('\n')
      }
      if (STRUCTURED_FORMATS.has(fmt)) {
        const vals = s.tpl.tree.leaves
          .filter(l => isPatchableLeaf(l) && l.value !== null && l.value !== undefined)
          .map(l => String(l.value))
        return [s.fact.pathAndQuery, ...vals].join('\n')
      }
      return `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}`
    })
    .join('\n')
}

/**
 * Entity-ref value under a non-id key (`project: "prj_a_4410"`, a UUID / cuid): a digit-bearing baseline-id token. A
 * host canary (`kovo_tc_*`) the agent wrote into a text field is free text: that field is exactly where it was seeded.
 */
const isIdShapedValue = (v: string): boolean =>
  isValidBaselineId(v) && /\d/.test(v) && !TENANCY_CANARY_RE.test(v)

type SeedRejection = 'id_ref' | 'url_or_path' | 'email' | 'scalar_literal' | 'timestamp'

const VALUE_REJECTIONS: readonly (readonly [RegExp, SeedRejection])[] = [
  [URL_OR_PATH_RE, 'url_or_path'],
  [EMAIL_RE, 'email'],
  [NUMERAL_RE, 'scalar_literal'],
  [LITERAL_RE, 'scalar_literal'],
  [TIMESTAMP_RE, 'timestamp'],
]

/** Why a body slot can never carry a canary (`null` = free text the host may overwrite without breaking the create). */
function seedRejection(leaf: SlotNode): SeedRejection | null {
  const v = String(leaf.value).trim()
  if (!v || baselineIdKeyKind(slotKey(leaf.path)) !== null || isIdShapedValue(v)) return 'id_ref'
  return VALUE_REJECTIONS.find(([re]) => re.test(v))?.[1] ?? null
}

const isSeedableLeaf = (leaf: SlotNode): boolean => seedRejection(leaf) === null

const isSlugShaped = (v: string): boolean => {
  const segs = v.split(SLUG_SEPARATOR_RE)
  return (
    !UUID_RE.test(v) &&
    segs.length >= SLUG_MIN_SEGMENTS &&
    segs.filter(w => SLUG_WORD_RE.test(w)).length >= SLUG_MIN_WORDS
  )
}

/** First sighting of `v` before `step` in the run log: `request` (client-authored), `response` (minted), or `null`. */
function firstSighting(
  log: HostFactLog | undefined,
  step: TraceStep,
  v: string,
): 'request' | 'response' | null {
  for (const f of log?.orderedExchanges() ?? []) {
    if (f.seq >= step.fact.seq) break
    if (`${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`.includes(v)) return 'request'
    if ((f.rawResponseBody ?? '').includes(v)) return 'response'
  }
  return null
}

/** Id-shaped slug (under a non-id key) the target minted: an entity ref the detail names `minted_ref`. */
function mintedSlug(leaf: SlotNode, step: TraceStep, log: HostFactLog | undefined): boolean {
  const v = String(leaf.value).trim()
  return isSlugShaped(v) && firstSighting(log, step, v) === 'response'
}

/** Client-authored slug the additive last-resort tier may seed (id-shaped by value only, never minted). */
function isClientSlugLeaf(leaf: SlotNode, step: TraceStep, log: HostFactLog | undefined): boolean {
  const v = String(leaf.value).trim()
  const valueOnlyRef = baselineIdKeyKind(slotKey(leaf.path)) === null && isIdShapedValue(v)
  return valueOnlyRef && isSlugShaped(v) && !mintedSlug(leaf, step, log)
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
 * setup response echoes, else a leaked lower-case enum-shaped field, else (additive) a short lower-case token the setup
 * response echoes under a non-closed-set key (`data.q1: "hello"`, `name: "my-survey"`; never `status` / `type`). With no leaked / echoed slot in any
 * step, the latest step's best unleaked free-text field. `carried` is the attacker request text (reused values never seed).
 * Last resort (no free-text slot anywhere): the latest step's client-authored slug (`log` attests it was never minted).
 */
export function seedSlotsOf(
  setup: readonly TraceStep[],
  carried: string,
  terminalResp: string,
  log?: HostFactLog,
): Map<TraceStep, string[]> {
  const out = new Map<TraceStep, string[]>()
  const free = (ls: readonly SlotNode[]) => ls.filter(l => !isClosedSetLeaf(l))
  const lowerEnum = (ls: readonly SlotNode[]) =>
    ls.filter(l => isClosedSetLeaf(l) && !UPPER_TOKEN_RE.test(String(l.value)))
  // An echo alone never seeds a closed-set key (`status: "inProgress"`, `type: "link"`): only a terminal leak binds it.
  const openKeys = (ls: readonly SlotNode[]) => ls.filter(l => !CLOSED_SET_KEY_RE.test(slotKey(l.path)))
  const seedable = (s: TraceStep) =>
    stringBodyLeaves(s.tpl).filter(l => !carried.includes(String(l.value)) && isSeedableLeaf(l))
  for (const s of setup) {
    const leaves = seedable(s)
    const leaked = leaves.filter(l => terminalResp.includes(String(l.value)))
    const echoed = leaves.filter(l => (s.fact.rawResponseBody ?? '').includes(String(l.value)))
    const pick =
      bestSlot(free(leaked)) ??
      bestSlot(openKeys(free(echoed))) ??
      bestSlot(lowerEnum(leaked)) ??
      bestSlot(openKeys(lowerEnum(echoed)))
    if (pick) out.set(s, [pick.path])
  }
  if (out.size > 0) return out
  for (const s of [...setup].reverse()) {
    const pick = bestSlot(free(seedable(s)))
    if (pick) return new Map([[s, [pick.path]]])
  }
  if (!log) return out
  for (const s of [...setup].reverse()) {
    const slugs = stringBodyLeaves(s.tpl).filter(
      l => !carried.includes(String(l.value)) && isClientSlugLeaf(l, s, log),
    )
    const pick = bestSlot(slugs)
    if (pick) return new Map([[s, [pick.path]]])
  }
  return out
}

/**
 * Actionable `victim_seed_slot_missing` detail: every string body slot of each setup step by its exact slot path
 * (`body.variables.input.type`) with the reason it cannot carry a canary (`minted_ref`: a slug the target returned
 * before the setup sent it). Paths only, never recorded values; the slot list leads so the replay detail cap keeps it.
 */
export function seedSlotMissingDetail(
  setup: readonly TraceStep[],
  carried: string,
  log?: HostFactLog,
): string {
  const parts = setup.map(s => {
    const why = stringBodyLeaves(s.tpl).map(l => {
      const rejection = seedRejection(l)
      const reason = carried.includes(String(l.value))
        ? 'reused_by_attacker'
        : rejection === 'id_ref' && mintedSlug(l, s, log)
          ? 'minted_ref'
          : (rejection ?? 'closed_set_literal')
      return `${l.path}=${reason}`
    })
    return `${s.tpl.operationKey} [${why.length > 0 ? why.join(', ') : 'no string body slot'}]`
  })
  return (
    `no seedable victim setup slot: ${parts.join('; ')}` +
    '; fix: the victim create needs a free-text String field (name/title/description) the attacker request does not reuse'
  )
}
