/**
 * C17 Move 1 / C22 — structured `WorkingSetMemo` pinned across context folds (Seam Edge C17-E3).
 *
 * The context fold (`context-compactor.ts`) replaces older assistant(toolCall)/tool(toolResult) turns with one summary
 * message. Without this memo a fold kept only a lossy headline, so Flash forgot which files/lines it had already audited,
 * the response shapes it had mapped, the tenant/entity IDs it had discovered, the `scriptRunId -> hostExchangeIds` runs it
 * could cite, and its own prose deductions. The memo extracts those facts STRUCTURALLY from EVERY (parallel) tool result of
 * a folded turn (tool names, argument keys, and parsed result JSON — zero semantic regexes or wordlists) and merges them
 * into the memo carried from earlier folds, so the working set survives any number of compactions.
 *
 * Bounded by construction: every section keeps its most recent entries under `WORKING_SET_MEMO_BUDGET` (run-safety
 * budgets; each entry clipped with a `...` marker), and `renderWorkingSetSummary` fits the whole summary into ONE
 * priority-ordered `maxChars` budget (pinned receipts -> anomaly receipts -> scriptRuns -> exchange index -> entityIds ->
 * schemaShapes -> deductions -> sourceNotes). Entries aged out or skipped by a bound are tallied in `omitted`, which
 * renders with the summary (never a silent drop). Values come only from model-visible tool results (already redacted by
 * the tool layer) and the model's own prose; nothing new is exposed.
 */
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { WORKING_SET_MEMO_BUDGET as B } from '../run-safety-budgets.ts'
import { cleanUrl, decodeAssistantTurn, type AssistantToolCall } from './branch-compaction.ts'
import type { ContextMessage } from './context-fork.ts'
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

type WorkingSetSection = 'sourceNotes' | 'deductions' | 'schemaShapes' | 'entityIds' | 'scriptRuns'
const SECTIONS: readonly WorkingSetSection[] = [
  'sourceNotes',
  'deductions',
  'schemaShapes',
  'entityIds',
  'scriptRuns',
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
  /** Recorded sandbox runs (`scriptRunId -> [hostExchangeId,...]`), citable in `verify_finding` after the fold. */
  readonly scriptRuns: readonly string[]
  /** Cumulative entries aged out of / skipped by a `WORKING_SET_MEMO_BUDGET` bound, per section (rendered when non-zero). */
  readonly omitted: Readonly<Record<WorkingSetSection, number>>
}

const SECTION_CAPS: Readonly<Record<WorkingSetSection, readonly [entries: number, chars: number]>> =
  {
    sourceNotes: [B.sourceNotes, B.noteChars],
    deductions: [B.deductions, B.deductionChars],
    schemaShapes: [B.schemaShapes, B.noteChars],
    entityIds: [B.entityIds, B.noteChars],
    // A run line lists its host exchange IDs, so it gets the long-entry clip (IDs also stay pinned in the exchange index).
    scriptRuns: [B.entityIds, B.deductionChars],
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

/** `run_sandbox_script` result -> `scriptRunId -> [hostExchangeIds]` (null when the result carries no run id). */
function scriptRunOf(result: unknown): string | null {
  if (!isRecord(result) || typeof result.scriptRunId !== 'string' || !result.scriptRunId.trim())
    return null
  const ids = Array.isArray(result.hostExchangeIds)
    ? result.hostExchangeIds.filter((x): x is string => typeof x === 'string')
    : []
  return clip(`${result.scriptRunId.trim()} -> [${ids.join(',')}]`, B.deductionChars)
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
    scriptRuns: [],
  }
  let idsSkipped = 0
  for (const o of observations) {
    if (o.kind === 'text') {
      const text = o.text.trim()
      if (text) fresh.deductions.push(clip(text, B.deductionChars))
      continue
    }
    const wire = wireFactsOf(o.args, o.result, o.url)
    const run = scriptRunOf(o.result)
    if (run) fresh.scriptRuns.push(run)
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

/**
 * Paired tool calls (+ parsed results) and assistant prose of a folded message run, in order — EVERY parallel tool
 * result of a turn (not just the first), and the prose of turns that also issued tool calls.
 */
export function workingSetObservationsOf(
  messages: readonly ContextMessage[],
): WorkingSetObservation[] {
  const calls = new Map<string, AssistantToolCall>()
  const out: WorkingSetObservation[] = []
  for (const msg of messages) {
    const turn = decodeAssistantTurn(msg)
    if (turn) {
      if (turn.text) out.push({ kind: 'text', text: turn.text })
      for (const c of turn.calls) calls.set(c.id, c)
      continue
    }
    const call = msg.role === 'tool' && msg.name ? calls.get(msg.name) : undefined
    if (!call) continue
    const url = cleanUrl(call.arguments.origin, call.arguments.path ?? call.arguments.url)
    const result = safeJsonParse<unknown>(msg.content, undefined)
    out.push({
      kind: 'call',
      tool: call.tool,
      args: call.arguments,
      result,
      ...(url ? { url } : {}),
    })
  }
  return out
}

/** Summary sections in budget priority order (highest first). */
export const SUMMARY_PRIORITY = [
  'pinnedExchanges',
  'anomalyReceipts',
  'scriptRuns',
  'exchanges',
  'entityIds',
  'schemaShapes',
  'deductions',
  'sourceNotes',
] as const
export type SummarySection = (typeof SUMMARY_PRIORITY)[number]

const SUMMARY_LABELS: Readonly<Record<SummarySection, string>> = {
  pinnedExchanges: 'Pinned evidence receipts (verdict-cited or scriptRun-recorded; cite verbatim)',
  anomalyReceipts: 'Anomaly receipts (5xx or 2xx on a mutating method; cite verbatim)',
  scriptRuns:
    'Recorded sandbox runs (scriptRunId -> hostExchangeIds; cite verbatim in verify_finding)',
  exchanges: 'Recorded exchange index (oldest->newest; cite these exchangeIds verbatim)',
  entityIds: 'Discovered entity IDs',
  schemaShapes: 'Mapped response shapes',
  deductions: 'Your earlier deductions',
  sourceNotes: 'Audited source locations (do not re-read unless needed)',
}
const OMITTED_LABEL = 'Omitted entries (counted, not shown; re-run to recover)'
/** Upper bound of the omitted-tally payload (every section at the largest count). */
const OMITTED_LINE_MAX_PAYLOAD = JSON.stringify(
  Object.fromEntries(SUMMARY_PRIORITY.map(k => [k, Number.MAX_SAFE_INTEGER])),
)

export interface WorkingSetSummaryInput {
  readonly memo: WorkingSetMemo
  /** Rendered exchange-index rows, chronological. */
  readonly pinnedExchanges: readonly string[]
  readonly anomalyReceipts: readonly string[]
  readonly exchanges: readonly string[]
}

export interface WorkingSetSummary {
  readonly lines: readonly string[]
  /** Entries that fit the budget, per section (chronological). */
  readonly kept: Readonly<Record<SummarySection, readonly string[]>>
  /** Cumulative aged-out tallies plus entries this render's budget skipped, per section. */
  readonly omitted: Readonly<Partial<Record<SummarySection, number>>>
}

/**
 * Fit the whole fold summary into ONE `maxChars` budget in {@link SUMMARY_PRIORITY} order. Within a section the newest
 * entries win (oldest skipped first); every skipped entry is counted in `omitted` and rendered on its own line.
 */
export function renderWorkingSetSummary(
  input: WorkingSetSummaryInput,
  maxChars: number,
): WorkingSetSummary {
  const source: Record<SummarySection, readonly string[]> = {
    pinnedExchanges: input.pinnedExchanges,
    anomalyReceipts: input.anomalyReceipts,
    scriptRuns: input.memo.scriptRuns,
    exchanges: input.exchanges,
    entityIds: input.memo.entityIds,
    schemaShapes: input.memo.schemaShapes,
    deductions: input.memo.deductions,
    sourceNotes: input.memo.sourceNotes,
  }
  // Reserve room for the omitted-tally line so the summary never overruns its budget.
  const reserve = OMITTED_LABEL.length + OMITTED_LINE_MAX_PAYLOAD.length + 2
  let remaining = Math.max(0, Math.floor(maxChars) - reserve)
  const kept = {} as Record<SummarySection, readonly string[]>
  const omitted: Partial<Record<SummarySection, number>> = {}
  const lines: string[] = []
  for (const key of SUMMARY_PRIORITY) {
    const all = source[key]
    const header = SUMMARY_LABELS[key].length + 4
    let take = 0
    let used = header
    for (let i = all.length - 1; i >= 0; i -= 1) {
      const cost = JSON.stringify(all[i]).length + 1
      if (used + cost > remaining) break
      used += cost
      take += 1
    }
    const list = all.slice(all.length - take)
    kept[key] = list
    const aged = isMemoSection(key) ? input.memo.omitted[key] : 0
    if (all.length - take + aged > 0) omitted[key] = all.length - take + aged
    if (list.length === 0) continue
    remaining -= used
    lines.push(`${SUMMARY_LABELS[key]}: ${JSON.stringify(list)}`)
  }
  if (Object.keys(omitted).length > 0) lines.push(`${OMITTED_LABEL}: ${JSON.stringify(omitted)}`)
  return { lines, kept, omitted }
}

const isMemoSection = (key: SummarySection): key is WorkingSetSection =>
  (SECTIONS as readonly string[]).includes(key)

/** Empty memo (first fold). */
export const emptyWorkingSetMemo = (): WorkingSetMemo => buildWorkingSetMemo(undefined, [])
