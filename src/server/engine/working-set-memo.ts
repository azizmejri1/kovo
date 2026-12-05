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
 * Bounded by construction: every section keeps its most recent entries under `WORKING_SET_MEMO_BUDGET` (run-safety
 * budgets; each entry clipped with a `...` marker), so the rendered line stays a few KB regardless of branch length. Entries
 * aged out or skipped by a bound are tallied in `omitted`, which renders with the memo (never a silent drop). Values come only from model-visible tool results (already redacted by the
 * tool layer) and the model's own prose; nothing new is exposed.
 */
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { WORKING_SET_MEMO_BUDGET as B } from '../run-safety-budgets.ts'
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

type WorkingSetSection = 'sourceNotes' | 'deductions' | 'schemaShapes' | 'entityIds'
const SECTIONS: readonly WorkingSetSection[] = [
  'sourceNotes',
  'deductions',
  'schemaShapes',
  'entityIds',
]

export interface WorkingSetMemo {
  /** Audited source locations (`read path:start-end/total`, `grep "q" @prefix: N hits [...]`). */
  readonly sourceNotes: readonly string[]
  /** Flash's own prose deductions (latest first-class reasoning, clipped). */
  readonly deductions: readonly string[]
  /** Mapped response shapes (`METHOD path status -> {keyA,keyB}`). */
  readonly schemaShapes: readonly string[]
  /** Discovered tenant/entity identifiers (`key=value`) from response bodies. */
  readonly entityIds: readonly string[]
  /** Cumulative entries aged out of / skipped by a `WORKING_SET_MEMO_BUDGET` bound, per section (rendered when non-zero). */
  readonly omitted: Readonly<Record<WorkingSetSection, number>>
}

const MEMO_MARKER =
  'Working-set memo (audited source, deductions, response shapes, entity IDs; pinned across compactions): '
const SECTION_CAPS: Readonly<Record<WorkingSetSection, readonly [entries: number, chars: number]>> =
  {
    sourceNotes: [B.sourceNotes, B.noteChars],
    deductions: [B.deductions, B.deductionChars],
    schemaShapes: [B.schemaShapes, B.noteChars],
    entityIds: [B.entityIds, B.noteChars],
  }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const clip = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 3)}...` : s)
const strArg = (args: Readonly<Record<string, unknown>>, key: string): string =>
  typeof args[key] === 'string' ? (args[key] as string).trim() : ''
const moreMarker = (total: number, shown: number): string[] =>
  total > shown ? [`+${total - shown}`] : []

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
      return clip(`listed ${path}/ (${String(result.totalEntries ?? '?')} files)`, B.noteChars)
    return clip(
      `read ${path}:${String(result.startLine ?? '?')}-${String(result.endLine ?? '?')}/${String(result.totalLines ?? '?')}`,
      B.noteChars,
    )
  }
  if (tool === 'grep_source') {
    const matches = Array.isArray(result.matches) ? result.matches : []
    const locations = matches
      .slice(0, B.grepLocations)
      .map(m => (typeof m === 'string' ? m.slice(0, Math.max(0, m.indexOf(': '))) : ''))
      .filter(Boolean)
    const mode = args.regex === true ? 'regex ' : ''
    const where = strArg(args, 'pathPrefix') || '.'
    const shown = [...locations, ...moreMarker(matches.length, B.grepLocations)]
    return clip(
      `grep ${mode}"${strArg(args, 'query')}" @${where}: ${String(result.totalMatches ?? '?')} hits [${shown.join(', ')}]`,
      B.noteChars,
    )
  }
  const detail =
    strArg(args, 'command') ||
    strArg(args, 'query') ||
    strArg(args, 'symbol') ||
    strArg(args, 'path')
  return clip(`${tool}${detail ? ` ${detail}` : ''}`, B.noteChars)
}

/** Top-level key set of a JSON body (first element for arrays), e.g. `{id,tenantId,items[]}`; `+N` marks omitted keys. */
function shapeOf(body: unknown): string | null {
  const node = Array.isArray(body) ? body[0] : body
  if (!isRecord(node)) return null
  const all = Object.keys(node)
  const keys = all.slice(0, B.shapeKeys).map(k => (Array.isArray(node[k]) ? `${k}[]` : k))
  if (keys.length === 0) return null
  const list = [...keys, ...moreMarker(all.length, B.shapeKeys)].join(',')
  return `${Array.isArray(body) ? '[' : ''}{${list}}${Array.isArray(body) ? ']' : ''}`
}

/**
 * Scalar identifiers in a JSON body: values of keys named `id` or suffixed `Id` / `_id` (structural key suffix only).
 * Bearer-like values (longer than an ID, or dot-segmented like a JWT) are never pinned. Every value or subtree the walk
 * bounds skip (depth, sampled array elements, entry cap, bearer-like value) is counted in `acc.skipped`.
 */
function entityIdsOf(body: unknown, acc: { ids: string[]; skipped: number }, depth = 0): void {
  if (typeof body !== 'object' || body === null) return
  if (depth > B.walkDepth || acc.ids.length >= B.entityIds) {
    acc.skipped += 1
    return
  }
  if (Array.isArray(body)) {
    for (const x of body.slice(0, B.idSampleElements)) entityIdsOf(x, acc, depth + 1)
    acc.skipped += Math.max(0, body.length - B.idSampleElements)
    return
  }
  for (const [k, v] of Object.entries(body)) {
    const lower = k.toLowerCase()
    const idKey = lower === 'id' || lower.endsWith('_id') || (k.length > 2 && k.endsWith('Id'))
    const text = typeof v === 'string' || typeof v === 'number' ? String(v) : ''
    if (idKey && text.length > 0) {
      if (
        text.length <= B.idValueChars &&
        text.split('.').length < 3 &&
        acc.ids.length < B.entityIds
      )
        acc.ids.push(`${k}=${text}`)
      else acc.skipped += 1
    } else entityIdsOf(v, acc, depth + 1)
  }
}

function wireFactsOf(
  args: Readonly<Record<string, unknown>>,
  result: unknown,
  url: string | undefined,
): { shape: string | null; ids: string[]; idsSkipped: number } {
  if (!isRecord(result) || result.wireSent !== true || typeof result.bodyPreview !== 'string')
    return { shape: null, ids: [], idsSkipped: 0 }
  const body = safeJsonParse<unknown>(result.bodyPreview, undefined)
  const shape = shapeOf(body)
  const method = (strArg(args, 'method') || 'GET').toUpperCase()
  const acc = { ids: [] as string[], skipped: 0 }
  entityIdsOf(body, acc)
  return {
    shape: shape
      ? clip(`${method} ${url ?? '?'} ${String(result.status ?? '?')} -> ${shape}`, B.noteChars)
      : null,
    ids: acc.ids,
    idsSkipped: acc.skipped,
  }
}

/** Recency-ordered merge: re-sighted entries move to the end; the oldest overflow ages out (and is counted). */
function mergeRecent(
  prior: readonly string[],
  next: readonly string[],
  max: number,
): { kept: string[]; agedOut: number } {
  const merged = new Map<string, true>()
  for (const s of [...prior, ...next]) {
    merged.delete(s)
    merged.set(s, true)
  }
  const all = [...merged.keys()]
  return { kept: all.slice(-max), agedOut: Math.max(0, all.length - max) }
}

/** Fold the observations of one compaction into the memo carried by the previous summary (if any). */
export function buildWorkingSetMemo(
  prior: WorkingSetMemo | undefined,
  observations: readonly WorkingSetObservation[],
): WorkingSetMemo {
  const fresh: Record<WorkingSetSection, string[]> = {
    sourceNotes: [],
    deductions: [],
    schemaShapes: [],
    entityIds: [],
  }
  let idsSkipped = 0
  for (const o of observations) {
    if (o.kind === 'text') {
      const text = o.text.trim()
      if (text) fresh.deductions.push(clip(text, B.deductionChars))
      continue
    }
    const wire = wireFactsOf(o.args, o.result, o.url)
    if (wire.shape) fresh.schemaShapes.push(wire.shape)
    fresh.entityIds.push(...wire.ids)
    idsSkipped += wire.idsSkipped
    if (isSourceCallTool(o.tool)) {
      const note = sourceNoteOf(o.tool, o.args, o.result)
      if (note) fresh.sourceNotes.push(note)
    }
  }
  const sections = {} as Record<WorkingSetSection, string[]>
  const omitted = {} as Record<WorkingSetSection, number>
  for (const key of SECTIONS) {
    const { kept, agedOut } = mergeRecent(prior?.[key] ?? [], fresh[key], SECTION_CAPS[key][0])
    sections[key] = kept
    omitted[key] = (prior?.omitted[key] ?? 0) + agedOut + (key === 'entityIds' ? idsSkipped : 0)
  }
  return { ...sections, omitted }
}

const stringList = (
  v: unknown,
  [max, chars]: readonly [number, number],
): { list: string[]; dropped: number } => {
  const all = Array.isArray(v)
    ? v.filter((x): x is string => typeof x === 'string' && x.length > 0).map(x => clip(x, chars))
    : []
  return { list: all.slice(-max), dropped: Math.max(0, all.length - max) }
}
const countOf = (v: unknown): number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : 0

/** Re-parse the memo marker line of an earlier compaction summary (undefined when absent or malformed). */
export function parseWorkingSetMemo(content: string): WorkingSetMemo | undefined {
  const at = content.indexOf(MEMO_MARKER)
  if (at < 0) return undefined
  const parsed = safeJsonParse<unknown>(
    content.slice(at + MEMO_MARKER.length).split('\n', 1)[0] ?? '',
    undefined,
  )
  if (!isRecord(parsed)) return undefined
  const priorOmitted = isRecord(parsed.omitted) ? parsed.omitted : {}
  const sections = {} as Record<WorkingSetSection, string[]>
  const omitted = {} as Record<WorkingSetSection, number>
  for (const key of SECTIONS) {
    const { list, dropped } = stringList(parsed[key], SECTION_CAPS[key])
    sections[key] = list
    omitted[key] = countOf(priorOmitted[key]) + dropped
  }
  return { ...sections, omitted }
}

/** One marker line for the compaction summary (with the non-zero `omitted` tallies); undefined when the memo is empty. */
export function renderWorkingSetMemo(memo: WorkingSetMemo): string | undefined {
  const sections = SECTIONS.filter(key => memo[key].length > 0).map(
    key => [key, memo[key]] as const,
  )
  if (sections.length === 0) return undefined
  const omitted = SECTIONS.filter(key => memo.omitted[key] > 0).map(
    key => [key, memo.omitted[key]] as const,
  )
  const payload = {
    ...Object.fromEntries(sections),
    ...(omitted.length > 0 ? { omitted: Object.fromEntries(omitted) } : {}),
  }
  return `${MEMO_MARKER}${JSON.stringify(payload)}`
}
