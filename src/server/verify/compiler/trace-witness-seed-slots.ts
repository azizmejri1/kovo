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
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { TENANCY_CANARY_RE } from '../inline/choreograph-primitives.ts'
import { baselineIdKeyKind, isValidBaselineId } from '../inline/live-tenancy-baseline-helpers.ts'
import { extractFlightAwareJsonLeaves } from './trace-witness-modes.ts'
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
 * Closed-set field keys (`status`, `type`, `kind`, ...): a single-token value under one of them (including camelCase
 * enum literals such as `inProgress` or `openText`) is an enum literal that never seeds (overwriting it turns the
 * replayed create into a 4xx).
 */
const CLOSED_SET_KEYS: ReadonlySet<string> = new Set([
  'type',
  'status',
  'kind',
  'mode',
  'role',
  'state',
  'format',
  'locale',
  'lang',
  'language',
  'currency',
  'visibility',
  'scope',
  'provider',
  'plan',
  'tier',
  'method',
  'action',
  'event',
  'category',
  'level',
  'priority',
  'frequency',
  'interval',
  'unit',
  'direction',
  'order',
  'sort',
  'theme',
  'color',
  'icon',
  'channel',
  'trigger',
  'region',
])

const isClosedSetKey = (key: string): boolean => CLOSED_SET_KEYS.has(key.toLowerCase())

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

/** Entity-ref leaf: an id-keyed field (`surveyId`, `organizationId`, ...), an id-shaped value, or a closed-set enum. */
function isEntityRefLeaf(leaf: SlotNode): boolean {
  if (baselineIdKeyKind(slotKey(leaf.path)) !== null) return true
  const text = String(leaf.value).trim()
  return isEnumShaped(text) || (isValidBaselineId(text) && /\d/.test(text))
}

/** True when `tpl` carries at least one writable non-entity-ref string body slot. */
export const hasFreeTextBodySlot = (tpl: CompiledRequestTemplate): boolean =>
  stringBodyLeaves(tpl).some(leaf => !isEntityRefLeaf(leaf))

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
  // Single-token values under closed-set keys (`status: "inProgress"`, `type: "link"`) are enum literals and never seed.
  const openKeys = (ls: readonly SlotNode[]) =>
    ls.filter(l => !isClosedSetKey(slotKey(l.path)) || /\s/.test(String(l.value).trim()))
  const seedable = (s: TraceStep) =>
    stringBodyLeaves(s.tpl).filter(l => !carried.includes(String(l.value)) && isSeedableLeaf(l))
  for (const s of setup) {
    const leaves = seedable(s)
    const leaked = leaves.filter(l => terminalResp.includes(String(l.value)))
    const echoed = leaves.filter(l => (s.fact.rawResponseBody ?? '').includes(String(l.value)))
    const pick =
      bestSlot(openKeys(free(leaked))) ??
      bestSlot(openKeys(free(echoed))) ??
      bestSlot(openKeys(lowerEnum(leaked))) ??
      bestSlot(openKeys(lowerEnum(echoed)))
    if (pick) out.set(s, [pick.path])
  }
  if (out.size > 0) return out
  for (const s of [...setup].reverse()) {
    const pick = bestSlot(openKeys(free(seedable(s))))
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

// ---------------------------------------------------------------------------------------------------------------
// Step response / readback family classifiers shared by witness planning, factory seeding, and replay mode selection
// ---------------------------------------------------------------------------------------------------------------

const SELF_PROFILE_SEGMENTS: ReadonlySet<string> = new Set([
  'me',
  'session',
  'sessions',
  'auth',
  'profile',
  'account',
])
export const isSelfProfilePath = (pathTemplate: string): boolean =>
  pathTemplate
    .toLowerCase()
    .split('/')
    .some(seg => SELF_PROFILE_SEGMENTS.has(seg))

function headerContentType(headers: Readonly<Record<string, string>>): string {
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() === 'content-type') return v.toLowerCase()
  }
  return ''
}

const isOkStatus = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300

/** True when a victim setup write returned a semantically `ok` 2xx response (drops 4xx/5xx and Flight errors). */
export function isOkSetupWrite(s: TraceStep): boolean {
  if (!isOkStatus(s)) return false
  const { status, responseHeaders: headers, rawResponseBody: body } = s.fact
  if (
    decodeProtocolResponse(s.tpl.decoded, {
      status: status!,
      headers,
      ...(body !== null ? { body } : {}),
    }).outcome === 'ok'
  )
    return true
  return (
    s.tpl.decoded.transport === 'next-action' &&
    headerContentType(headers).includes('application/json') &&
    decodeProtocolResponse(
      { ...s.tpl.decoded, transport: 'rest' },
      { status: status!, headers, ...(body !== null ? { body } : {}) },
    ).outcome === 'ok'
  )
}

/** 2xx JSON or Flight (`text/x-component`) read response (never `text/html`). */
export function isStructuredOkRead(s: TraceStep): boolean {
  if (!isOkStatus(s)) return false
  const ct = headerContentType(s.fact.responseHeaders)
  if (ct.includes('text/html') || ct.includes('application/xhtml')) return false
  if (ct.includes('application/json') || ct.includes('+json') || ct.includes('text/x-component'))
    return true
  const raw = (s.fact.rawResponseBody ?? '').trim()
  if (!raw || (raw[0] !== '{' && raw[0] !== '[')) return false
  try {
    JSON.parse(raw)
    return true
  } catch {
    return false
  }
}

/** Victim 2xx Server Action returning Flight data with no free-text body slots (read-shaped Flight readback). */
function isVictimFlightReadback(
  s: TraceStep,
  victimPersona: string,
  terminal: TraceStep,
  setup: readonly TraceStep[],
): boolean {
  if (s.persona !== victimPersona || s === terminal || setup.includes(s)) return false
  if (s.tpl.decoded.transport !== 'next-action' || hasFreeTextBodySlot(s.tpl)) return false
  if (!isOkStatus(s) || !headerContentType(s.fact.responseHeaders).includes('text/x-component'))
    return false
  const { status, responseHeaders: headers, rawResponseBody: body } = s.fact
  if (
    decodeProtocolResponse(s.tpl.decoded, {
      status: status!,
      headers,
      ...(body !== null ? { body } : {}),
    }).outcome !== 'ok'
  )
    return false
  return extractFlightAwareJsonLeaves(body, headers).leaves.size > 0
}

/** Drop ID-only victim Server Action steps (e.g. Flight reads) when another seedable victim write exists. */
export function pruneIdOnlyActionSetup(
  setup: readonly TraceStep[],
  carried: string,
  terminalResp: string,
  log?: HostFactLog,
): TraceStep[] {
  if (setup.length <= 1) return [...setup]
  const hasSeed = (s: TraceStep) => seedSlotsOf([s], carried, terminalResp, log).size > 0
  const pruned = setup.filter(s => s.tpl.decoded.transport !== 'next-action' || hasSeed(s))
  return pruned.length > 0 && pruned.some(hasSeed) ? pruned : [...setup]
}

/** Seed entries whose recorded value is leaked in a read-shaped Server Action terminal's own Flight response. */
export function nextActionReadEchoedSeeds(
  terminal: TraceStep,
  allSeeds: ReadonlyMap<TraceStep, readonly string[]>,
): Map<TraceStep, readonly string[]> {
  if (terminal.tpl.decoded.transport !== 'next-action' || hasFreeTextBodySlot(terminal.tpl))
    return new Map()
  const carried = carriedRequestText([terminal])
  const respVals = [
    ...extractFlightAwareJsonLeaves(
      terminal.fact.rawResponseBody,
      terminal.fact.responseHeaders,
    ).leaves.values(),
  ]
  if (respVals.length === 0) return new Map()
  return new Map(
    [...allSeeds].filter(([s, paths]) =>
      paths.some(p => {
        const v = s.tpl.tree.leaves.find(l => l.path === p)?.value
        return (
          typeof v === 'string' &&
          v.length > 0 &&
          !carried.includes(v) &&
          respVals.some(rv => rv.includes(v))
        )
      }),
    ),
  )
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
function sameFamilyRead(
  terminal: TraceStep,
  s: TraceStep,
  allowSelf?: (step: TraceStep) => boolean,
): boolean {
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
    if (r.transport !== 'rest' || !r.isReadOperation || !isStructuredOkRead(s)) return false
    if (isSelfProfilePath(r.key.pathTemplate) && !allowSelf?.(s)) return false
    if (r.key.pathTemplate === t.key.pathTemplate || r.key.pathTemplate.startsWith('/api/'))
      return true
    return headerContentType(s.fact.responseHeaders).includes('text/x-component')
  }
  return false
}

function fieldOverlap(terminal: TraceStep, s: TraceStep): number {
  const sent = new Set(stringBodyLeaves(terminal.tpl).map(l => slotKey(l.path)))
  const seen = new Set(
    [
      ...extractFlightAwareJsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves.keys(),
    ].map(slotKey),
  )
  return [...sent].filter(k => seen.has(k)).length
}

/** Highest-overlap same-family readback candidate in `pool`. */
export function bestFamilyRead(
  terminal: TraceStep,
  pool: readonly TraceStep[],
  allowSelf?: (step: TraceStep) => boolean,
): TraceStep | null {
  let best: TraceStep | null = null
  let bestScore = -1
  for (const s of pool) {
    if (!isOkStatus(s) || !sameFamilyRead(terminal, s, allowSelf)) continue
    const score = fieldOverlap(terminal, s)
    if (score >= bestScore) [best, bestScore] = [s, score]
  }
  return best
}

/** Pick the best structured (JSON/Flight, non-HTML) or victim Flight Server Action readback echoing a victim seed. */
export function pickEchoingReadback(args: {
  readonly citedReads: readonly TraceStep[]
  readonly loggedReads: readonly TraceStep[]
  readonly allSteps: readonly TraceStep[]
  readonly victimPersona: string
  readonly terminal: TraceStep
  readonly setup: readonly TraceStep[]
  readonly binds: (s: TraceStep) => boolean
  readonly echoes: (s: TraceStep) => boolean
}): TraceStep | null {
  const citedStructured = args.citedReads.filter(isStructuredOkRead)
  const loggedStructured = args.loggedReads.filter(isStructuredOkRead)
  const structured = [...citedStructured, ...loggedStructured]
  const restHit =
    structured.find(s => args.binds(s) && args.echoes(s)) ??
    [...citedStructured]
      .reverse()
      .find(s => !isSelfProfilePath(s.tpl.decoded.key.pathTemplate) && args.echoes(s)) ??
    [...loggedStructured]
      .reverse()
      .find(s => !isSelfProfilePath(s.tpl.decoded.key.pathTemplate) && args.echoes(s))
  if (restHit) return restHit
  const flightPool = args.allSteps.filter(
    s => isVictimFlightReadback(s, args.victimPersona, args.terminal, args.setup) && args.echoes(s),
  )
  return flightPool.find(args.binds) ?? flightPool.at(-1) ?? null
}

/**
 * Narrow `allSeeds` to the setup step(s) echoed by `readback` (or a read-shaped Server Action terminal's Flight
 * response), and re-anchor `anchor` onto the echoed setup step so `arms.victim_setup` always carries `victimCanary`.
 */
export function selectEchoedSeedsAndAnchor(
  terminal: TraceStep,
  readback: TraceStep | null,
  allSeeds: ReadonlyMap<TraceStep, readonly string[]>,
  bound: TraceStep | undefined,
  initialAnchor: TraceStep,
): { readonly seedSlots: Map<TraceStep, readonly string[]>; readonly anchor: TraceStep } {
  const echo = (s: TraceStep, path: string): boolean => {
    const v = s.tpl.tree.leaves.find(l => l.path === path)?.value
    return (
      typeof v === 'string' && v.length > 0 && (readback?.fact.rawResponseBody ?? '').includes(v)
    )
  }
  const actionReadSeeds = nextActionReadEchoedSeeds(terminal, allSeeds)
  const echoedSeeds =
    actionReadSeeds.size > 0
      ? actionReadSeeds
      : new Map([...allSeeds].filter(([s, paths]) => paths.some(p => echo(s, p))))
  const anchor =
    echoedSeeds.size > 0 && !echoedSeeds.has(initialAnchor)
      ? [...echoedSeeds.keys()].at(-1)!
      : initialAnchor
  const seedSlots =
    echoedSeeds.size > 0
      ? echoedSeeds
      : anchor === bound
        ? new Map([[anchor, allSeeds.get(anchor)!]])
        : new Map(allSeeds)
  return { seedSlots, anchor }
}
