/**
 * C17 Move 1 — structured `WorkingSetMemo` pinned across branch compaction folds (Seam Edge C17-E3).
 *
 * Branch tail compaction (`branch-compaction.ts`) folds older assistant(toolCall)/tool(toolResult) turns into one summary
 * message. Before this memo, a fold kept only the recorded exchange index, so Flash forgot which files/lines it had already
 * audited, the response shapes it had mapped, the tenant/entity IDs it had discovered, and its own prose deductions. The
 * memo extracts those facts STRUCTURALLY (tool names, argument keys, and parsed result JSON — zero semantic regexes or
 * wordlists), merges them with the memo carried by an earlier summary, and renders one bounded marker line that the next
 * fold re-parses, so the working set survives any number of compactions.
 *
 * Bounded by construction: every section keeps its most recent `MAX_*` entries (each entry clipped), so the rendered line
 * stays a few KB regardless of branch length. Values come only from model-visible tool results (already redacted by the
 * tool layer) and the model's own prose; nothing new is exposed.
 */
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { isSourceCallTool } from './source-call-budgets.ts'

/** One paired tool call (+ parsed result) or one assistant prose block observed in the folded delta. */
export type WorkingSetObservation =
  | {
      readonly kind: 'call'
      readonly tool: string
      readonly args: Readonly<Record<string, unknown>>
      readonly result: unknown
      /** Wire target already sanitized by the exchange index (`origin+path`, query/userinfo stripped, token segments masked). */
      readonly url?: string
    }
  | { readonly kind: 'text'; readonly text: string }

export interface WorkingSetMemo {
  /** Audited source locations (`read path:start-end/total`, `grep "q" @prefix: N hits [...]`). */
  readonly sourceNotes: readonly string[]
  /** Flash's own prose deductions (latest first-class reasoning, clipped). */
  readonly deductions: readonly string[]
  /** Mapped response shapes (`METHOD path status -> {keyA,keyB}`). */
  readonly schemaShapes: readonly string[]
  /** Discovered tenant/entity identifiers (`key=value`) from response bodies. */
  readonly entityIds: readonly string[]
}

const MEMO_MARKER =
  'Working-set memo (audited source, deductions, response shapes, entity IDs; pinned across compactions): '
// kovo-cap: render:working-set memo sections; oldest entries age out first, newest always kept
const MAX_SOURCE_NOTES = 48
// kovo-cap: render:working-set memo deductions; oldest prose ages out first
const MAX_DEDUCTIONS = 12
// kovo-cap: render:working-set memo response shapes; oldest age out first
const MAX_SCHEMA_SHAPES = 24
// kovo-cap: render:working-set memo entity IDs; oldest age out first
const MAX_ENTITY_IDS = 48
// kovo-cap: render:per-entry clips / shape keys / grep locations / ID length keep each memo line compact
const MAX_NOTE_CHARS = 240,
  MAX_DEDUCTION_CHARS = 600,
  MAX_SHAPE_KEYS = 16,
  MAX_ID_VALUE_CHARS = 40,
  MAX_GREP_LOCATIONS = 4
const MAX_WALK_DEPTH = 3
// kovo-cap: render:array elements sampled per body level when collecting entity IDs
const MAX_ID_SAMPLE_ELEMENTS = 8

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const clip = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 3)}...` : s)
const strArg = (args: Readonly<Record<string, unknown>>, key: string): string =>
  typeof args[key] === 'string' ? (args[key] as string).trim() : ''

/** `read_source` / `grep_source` / other source tools -> one audited-location note (null for failed calls). */
function sourceNoteOf(
  tool: string,
  args: Readonly<Record<string, unknown>>,
  result: unknown,
): string | null {
  if (!isRecord(result) || result.ok === false) return null
  if (tool === 'read_source') {
    const path = typeof result.path === 'string' ? result.path : strArg(args, 'path')
    if (!path) return null
    if (result.kind === 'directory')
      return clip(`listed ${path}/ (${String(result.totalEntries ?? '?')} files)`, MAX_NOTE_CHARS)
    return clip(
      `read ${path}:${String(result.startLine ?? '?')}-${String(result.endLine ?? '?')}/${String(result.totalLines ?? '?')}`,
      MAX_NOTE_CHARS,
    )
  }
  if (tool === 'grep_source') {
    const locations = Array.isArray(result.matches)
      ? result.matches
          .slice(0, MAX_GREP_LOCATIONS)
          .map(m => (typeof m === 'string' ? m.slice(0, Math.max(0, m.indexOf(': '))) : ''))
          .filter(Boolean)
      : []
    const mode = args.regex === true ? 'regex ' : ''
    const where = strArg(args, 'pathPrefix') || '.'
    return clip(
      `grep ${mode}"${strArg(args, 'query')}" @${where}: ${String(result.totalMatches ?? '?')} hits [${locations.join(', ')}]`,
      MAX_NOTE_CHARS,
    )
  }
  const detail =
    strArg(args, 'command') ||
    strArg(args, 'query') ||
    strArg(args, 'symbol') ||
    strArg(args, 'path')
  return clip(`${tool}${detail ? ` ${detail}` : ''}`, MAX_NOTE_CHARS)
}

/** Top-level key set of a JSON body (first element for arrays), e.g. `{id,tenantId,items[]}`. */
function shapeOf(body: unknown): string | null {
  const node = Array.isArray(body) ? body[0] : body
  if (!isRecord(node)) return null
  const keys = Object.keys(node)
    .slice(0, MAX_SHAPE_KEYS)
    .map(k => (Array.isArray(node[k]) ? `${k}[]` : k))
  if (keys.length === 0) return null
  return `${Array.isArray(body) ? '[' : ''}{${keys.join(',')}}${Array.isArray(body) ? ']' : ''}`
}

/**
 * Scalar identifiers in a JSON body: values of keys named `id` or suffixed `Id` / `_id` (structural key suffix only).
 * Bearer-like values (longer than an ID, or dot-segmented like a JWT) are never pinned.
 */
function entityIdsOf(body: unknown, out: string[], depth = 0): void {
  if (depth > MAX_WALK_DEPTH || out.length >= MAX_ENTITY_IDS) return
  if (Array.isArray(body)) {
    for (const x of body.slice(0, MAX_ID_SAMPLE_ELEMENTS)) entityIdsOf(x, out, depth + 1)
    return
  }
  if (!isRecord(body)) return
  for (const [k, v] of Object.entries(body)) {
    const lower = k.toLowerCase()
    const idKey = lower === 'id' || lower.endsWith('_id') || (k.length > 2 && k.endsWith('Id'))
    const text = typeof v === 'string' || typeof v === 'number' ? String(v) : ''
    if (idKey && text.length > 0 && text.length <= MAX_ID_VALUE_CHARS && text.split('.').length < 3)
      out.push(`${k}=${text}`)
    else if (typeof v === 'object' && v !== null) entityIdsOf(v, out, depth + 1)
  }
}

function wireFactsOf(
  args: Readonly<Record<string, unknown>>,
  result: unknown,
  url: string | undefined,
): { shape: string | null; ids: string[] } {
  if (!isRecord(result) || result.wireSent !== true || typeof result.bodyPreview !== 'string')
    return { shape: null, ids: [] }
  const body = safeJsonParse<unknown>(result.bodyPreview, undefined)
  const shape = shapeOf(body)
  const method = (strArg(args, 'method') || 'GET').toUpperCase()
  const ids: string[] = []
  entityIdsOf(body, ids)
  return {
    shape: shape
      ? clip(`${method} ${url ?? '?'} ${String(result.status ?? '?')} -> ${shape}`, MAX_NOTE_CHARS)
      : null,
    ids,
  }
}

/** Recency-ordered merge: re-sighted entries move to the end; the oldest overflow ages out. */
function mergeRecent(prior: readonly string[], next: readonly string[], max: number): string[] {
  const merged = new Map<string, true>()
  for (const s of [...prior, ...next]) {
    merged.delete(s)
    merged.set(s, true)
  }
  return [...merged.keys()].slice(-max)
}

/** Fold the observations of one compaction into the memo carried by the previous summary (if any). */
export function buildWorkingSetMemo(
  prior: WorkingSetMemo | undefined,
  observations: readonly WorkingSetObservation[],
): WorkingSetMemo {
  const sourceNotes: string[] = [],
    deductions: string[] = [],
    schemaShapes: string[] = [],
    entityIds: string[] = []
  for (const o of observations) {
    if (o.kind === 'text') {
      const text = o.text.trim()
      if (text) deductions.push(clip(text, MAX_DEDUCTION_CHARS))
      continue
    }
    const wire = wireFactsOf(o.args, o.result, o.url)
    if (wire.shape) schemaShapes.push(wire.shape)
    entityIds.push(...wire.ids)
    if (isSourceCallTool(o.tool)) {
      const note = sourceNoteOf(o.tool, o.args, o.result)
      if (note) sourceNotes.push(note)
    }
  }
  return {
    sourceNotes: mergeRecent(prior?.sourceNotes ?? [], sourceNotes, MAX_SOURCE_NOTES),
    deductions: mergeRecent(prior?.deductions ?? [], deductions, MAX_DEDUCTIONS),
    schemaShapes: mergeRecent(prior?.schemaShapes ?? [], schemaShapes, MAX_SCHEMA_SHAPES),
    entityIds: mergeRecent(prior?.entityIds ?? [], entityIds, MAX_ENTITY_IDS),
  }
}

const stringList = (v: unknown, max: number, chars: number): string[] =>
  Array.isArray(v)
    ? v
        .filter((x): x is string => typeof x === 'string' && x.length > 0)
        .map(x => clip(x, chars))
        .slice(-max)
    : []

/** Re-parse the memo marker line of an earlier compaction summary (undefined when absent or malformed). */
export function parseWorkingSetMemo(content: string): WorkingSetMemo | undefined {
  const at = content.indexOf(MEMO_MARKER)
  if (at < 0) return undefined
  const parsed = safeJsonParse<unknown>(
    content.slice(at + MEMO_MARKER.length).split('\n', 1)[0] ?? '',
    undefined,
  )
  if (!isRecord(parsed)) return undefined
  return {
    sourceNotes: stringList(parsed.sourceNotes, MAX_SOURCE_NOTES, MAX_NOTE_CHARS),
    deductions: stringList(parsed.deductions, MAX_DEDUCTIONS, MAX_DEDUCTION_CHARS),
    schemaShapes: stringList(parsed.schemaShapes, MAX_SCHEMA_SHAPES, MAX_NOTE_CHARS),
    entityIds: stringList(parsed.entityIds, MAX_ENTITY_IDS, MAX_NOTE_CHARS),
  }
}

/** One marker line for the compaction summary; undefined when the memo is empty. */
export function renderWorkingSetMemo(memo: WorkingSetMemo): string | undefined {
  const sections = Object.entries(memo).filter(([, v]) => Array.isArray(v) && v.length > 0)
  return sections.length > 0
    ? `${MEMO_MARKER}${JSON.stringify(Object.fromEntries(sections))}`
    : undefined
}
