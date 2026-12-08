/**
 * Same-resource readback family of a multiplexed witness write (pure, zero transport): tRPC router, GraphQL root-field
 * family, and Next-Action page / API / Flight reads, ranked for `selectWitnessReadback`.
 *
 * GraphQL family membership is structural only (zero word lists): a contiguous camelCase / snake_case trailing-token
 * suffix of the mutation root field (`createOneItem` -> `item` matches `items` / `findManyItems`), a query response that
 * echoes a created value or an entity ref the mutation carried (a nested child create read back on its parent
 * collection), or a query returning the same response shape including the mutation-canary field key.
 *
 * Plane-1 captured fallback: when no logged read qualifies, the newest `WITNESS_CAPTURED_READBACK_MAX_CANDIDATES`
 * captured same-origin same-transport same-tenant 2xx reads are scored the same way. A captured frame is only a request
 * TEMPLATE — the replayer re-executes it live as `readback_before` / `readback_after` each round; the untouched kernel
 * judges the fresh transcript, never the capture.
 */
import { WITNESS_CAPTURED_READBACK_MAX_CANDIDATES } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import {
  extractFlightAwareJsonLeaves,
  isEntityRefSlotValue,
  type LeafTruncationSink,
} from './trace-witness-modes.ts'
import type { ReplayTraceInput, TraceStep } from './trace-witness-plan.ts'
import {
  headerContentType,
  isOkReadbackStep,
  isOkStatus,
  isPatchableLeaf,
  isStructuredOkRead,
  stringBodyLeaves,
} from './trace-witness-seed-slots.ts'
import { selectMutationCanaryBinding } from './trace-witness-slot-helpers.ts'
import { slotPropertyKey as slotKey } from './trace-witness-slot-key.ts'
import { templateOf } from './trace-witness-tenant-headers.ts'

/** Plane-1 captured working read (`CapturedWireVault.listReplayable()`), offered as a witness readback template. */
export interface CapturedReadTemplate {
  readonly captureId: string
  readonly persona: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | null
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly rawResponseBody: string | null
}

/** Shared per-selection state from `selectWitnessReadback` (memoized response values, created values, victim). */
export interface FamilyReadContext {
  readonly victimPersona: string
  readonly responseValues: (s: TraceStep) => ReadonlySet<string>
  readonly created: readonly string[]
  readonly onTruncated?: LeafTruncationSink | undefined
}

// kovo-cap: render:shortest trailing identifier token that can bind a GraphQL family alone (`id` / `by` never do)
const MIN_FAMILY_TOKEN_CHARS = 3
// kovo-cap: render:fewest shared response-shape keys that bind a GraphQL query with no name / value evidence
const MIN_SHAPE_KEY_OVERLAP = 2

const identWords = (ident: string): string[] =>
  ident
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
/** Syntactic trailing-`s` plural fold applied identically to both sides (`items` / `item`). */
const stemTok = (t: string): string => (t.length > 3 && t.endsWith('s') ? t.slice(0, -1) : t)
const opParts = (tpl: CompiledRequestTemplate) => {
  const [, kind = '', names = ''] = tpl.decoded.opId.split(':')
  return { kind, names: names.split(',').filter(Boolean) }
}
const mountOf = (p: string): string => p.slice(0, p.lastIndexOf('/'))

const containsRun = (hay: readonly string[], run: readonly string[]): boolean => {
  for (let i = 0; i + run.length <= hay.length; i++)
    if (run.every((t, j) => hay[i + j] === t)) return true
  return false
}

/**
 * Longest contiguous trailing-token suffix of a mutation root field found inside a query root field (0 = none). The
 * leading verb token is skipped when the field has more than one token; a suffix must end in a >= 3-char token.
 */
function gqlTokenSuffixScore(mutationField: string, queryField: string): number {
  const m = identWords(mutationField).map(stemTok)
  const q = identWords(queryField).map(stemTok)
  if ((m.at(-1) ?? '').length < MIN_FAMILY_TOKEN_CHARS) return 0
  for (let k = m.length > 1 ? 1 : 0; k < m.length; k++)
    if (containsRun(q, m.slice(k))) return m.length - k
  const legacy = m.length > 1 ? m.slice(1).join('') : (m[0] ?? '')
  return legacy && queryField.toLowerCase().includes(legacy) ? 1 : 0
}

const gqlNameScore = (terminal: TraceStep, s: TraceStep): number => {
  let best = 0
  for (const mf of opParts(terminal.tpl).names)
    for (const qf of opParts(s.tpl).names) best = Math.max(best, gqlTokenSuffixScore(mf, qf))
  return best
}

const isGqlQueryOnPath = (terminal: TraceStep, s: TraceStep): boolean =>
  s.tpl.decoded.transport === 'graphql' &&
  s.tpl.decoded.key.pathTemplate === terminal.tpl.decoded.key.pathTemplate &&
  opParts(s.tpl).kind === 'query'

/** Same-resource read family of a multiplexed write (tRPC router, GraphQL root-field name, Next-Action page/API/Flight). */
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
  if (t.transport === 'graphql')
    return isGqlQueryOnPath(terminal, s) && gqlNameScore(terminal, s) > 0
  if (t.transport === 'next-action') {
    // A read-shaped Next-Action Flight read (no free-text slot, semantically ok Flight payload) reads the entity too.
    if (r.transport === 'next-action') return isOkReadbackStep(s)
    if (r.transport !== 'rest' || !r.isReadOperation || !isStructuredOkRead(s)) return false
    if (r.key.pathTemplate === t.key.pathTemplate || r.key.pathTemplate.startsWith('/api/'))
      return true
    return headerContentType(s.fact.responseHeaders).includes('text/x-component')
  }
  return false
}

function responseKeys(s: TraceStep, onTruncated?: LeafTruncationSink): Set<string> {
  const walk = extractFlightAwareJsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders)
  if (walk.truncated) onTruncated?.('readback_values', s.fact.exchangeId)
  return new Set([...walk.leaves.keys()].map(slotKey).filter(k => !k.startsWith('__')))
}

function fieldOverlap(terminal: TraceStep, s: TraceStep): number {
  const sent = new Set(stringBodyLeaves(terminal.tpl).map(l => slotKey(l.path)))
  return [...responseKeys(s)].filter(k => sent.has(k)).length
}

/** Terminal-side GraphQL binding facts: carried entity refs, own response keys, and the mutation-canary field key. */
function gqlTerminalFacts(terminal: TraceStep, ctx: FamilyReadContext) {
  const carried = terminal.tpl.tree.leaves
    .filter(l => l.location !== 'header' && isPatchableLeaf(l) && isEntityRefSlotValue(l))
    .map(l => String(l.value))
  const [binding] = selectMutationCanaryBinding({ terminal, seedSlots: new Map() }, [], '')
  return {
    carried,
    mutKey: binding?.slotPath ? slotKey(binding.slotPath) : '',
    own: responseKeys(terminal, ctx.onTruncated),
  }
}

/** GraphQL structural evidence of one same-path 2xx structured candidate query. */
function gqlEvidence(
  terminal: TraceStep,
  s: TraceStep,
  ctx: FamilyReadContext,
  t: ReturnType<typeof gqlTerminalFacts>,
) {
  const vals = ctx.responseValues(s)
  const keys = responseKeys(s, ctx.onTruncated)
  const shared = [...keys].filter(k => t.own.has(k)).length
  return {
    postEchoesCreated: s.fact.seq > terminal.fact.seq && ctx.created.some(v => vals.has(v)),
    echoesCarriedRef: t.carried.some(v => vals.has(v)),
    hasMutKey: t.mutKey !== '' && keys.has(t.mutKey),
    shape: shared >= MIN_SHAPE_KEY_OVERLAP && (t.mutKey === '' || keys.has(t.mutKey)),
    shared,
  }
}

/** Latest step in `pool` satisfying `preferred`, else the latest step (`null` for an empty pool). */
export const latestPreferring = (
  pool: readonly TraceStep[],
  preferred: (s: TraceStep) => boolean,
): TraceStep | null => [...pool].reverse().find(preferred) ?? pool.at(-1) ?? null

const rankAbove = (a: readonly number[], b: readonly number[]): boolean => {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i]! > b[i]!
  return true
}

/**
 * Best same-family readback candidate in `pool`: an `anchored` read (binds the victim entity or echoes the victim seed)
 * first, so an unanchored structured read (a caller-profile JSON) only wins when nothing anchors; then the highest
 * request/response field overlap, latest on ties. With `ctx`, a GraphQL write also admits structurally bound queries,
 * ranked `[post-echo, anchored, carried-ref, canary key, name suffix, overlap, victim persona]`, latest on ties.
 */
export function bestFamilyRead(
  terminal: TraceStep,
  pool: readonly TraceStep[],
  anchored: (step: TraceStep) => boolean,
  ctx?: FamilyReadContext,
): TraceStep | null {
  const gql = ctx !== undefined && terminal.tpl.decoded.transport === 'graphql'
  let best: TraceStep | null = null
  let bestRank: readonly number[] = []
  let facts: ReturnType<typeof gqlTerminalFacts> | null = null
  for (const s of pool) {
    if (!isOkStatus(s)) continue
    let rank: number[]
    if (gql && isGqlQueryOnPath(terminal, s) && isStructuredOkRead(s)) {
      const ev = gqlEvidence(terminal, s, ctx, (facts ??= gqlTerminalFacts(terminal, ctx)))
      const name = gqlNameScore(terminal, s)
      if (!ev.postEchoesCreated && !ev.echoesCarriedRef && name === 0 && !ev.shape) continue
      const overlap = ev.shared + fieldOverlap(terminal, s)
      const flags = [ev.postEchoesCreated, anchored(s), ev.echoesCarriedRef, ev.hasMutKey]
      rank = [...flags.map(Number), name, overlap, s.persona === ctx.victimPersona ? 1 : 0]
    } else if (sameFamilyRead(terminal, s)) rank = [anchored(s) ? 1 : 0, fieldOverlap(terminal, s)]
    else continue
    if (best === null || rankAbove(rank, bestRank)) [best, bestRank] = [s, rank]
  }
  return best
}

/**
 * Plane-1 captured readback fallback: newest same-origin, same-transport captured 2xx reads by a read persona, capped at
 * `WITNESS_CAPTURED_READBACK_MAX_CANDIDATES` (a clip emits `verify.witness_replay.captured_readback_candidates_truncated`)
 * and scored by `bestFamilyRead`. Each candidate is a synthetic unsequenced step (`seq: -1`, `exchangeId: captureId`).
 */
export function pickCapturedReadback(
  input: Pick<
    ReplayTraceInput,
    'capturedReadTemplates' | 'emitTelemetryCounter' | 'oracle' | 'personas'
  >,
  args: {
    readonly terminal: TraceStep
    readonly isReadPersona: (persona: string) => boolean
    readonly allow: ReadonlySet<string> | undefined
    readonly anchored: (s: TraceStep) => boolean
    readonly ctx: FamilyReadContext
  },
): TraceStep | null {
  const { terminal, allow } = args
  if (!input.capturedReadTemplates) return null
  const personaOf = (label: string): string | undefined =>
    input.personas.has(label)
      ? label
      : [...input.personas.keys()].find(k => k.toLowerCase() === label.trim().toLowerCase())
  const scratch = new HostFactLog()
  const pool: TraceStep[] = []
  for (const f of input.capturedReadTemplates()) {
    const persona = personaOf(f.persona)
    if (!persona || !args.isReadPersona(persona) || f.origin !== terminal.fact.origin) continue
    if (f.status < 200 || f.status >= 300) continue
    const {
      origin,
      method,
      pathAndQuery,
      status,
      requestHeaders,
      rawRequestBody,
      responseHeaders,
    } = f
    const fact = scratch.recordExchange({
      ...{ origin, method, pathAndQuery, status, requestHeaders, rawRequestBody, responseHeaders },
      ...{ rawResponseBody: f.rawResponseBody, exchangeId: f.captureId, seq: -1, actor: persona },
    })
    const tpl = templateOf(fact, allow)
    const step = { fact, persona, tpl }
    // Read operations, plus read-shaped Next-Action Flight frames (no free-text slot, ok Flight payload).
    const readShaped = tpl.decoded.isReadOperation || isOkReadbackStep(step)
    if (tpl.decoded.transport !== terminal.tpl.decoded.transport || !readShaped) continue
    pool.push(step)
  }
  if (pool.length > WITNESS_CAPTURED_READBACK_MAX_CANDIDATES)
    input.emitTelemetryCounter?.({
      type: 'swarm.verify_finding.telemetry_counter',
      counter: 'verify.witness_replay.captured_readback_candidates_truncated',
      oracleId: input.oracle ?? 'witness_replay',
    })
  // Newest last: `bestFamilyRead` keeps the latest candidate on rank ties.
  return bestFamilyRead(
    terminal,
    pool.slice(-WITNESS_CAPTURED_READBACK_MAX_CANDIDATES),
    args.anchored,
    args.ctx,
  )
}
