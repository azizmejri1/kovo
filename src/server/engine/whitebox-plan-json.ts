/**
 * White-box planner (`wb_plan`) chunk-response JSON extraction. Pure, no I/O: recovers the planner's hypotheses
 * array from a structured tool call or from free text (markdown fences, prose-wrapped payloads, trailing text,
 * trailing commas, truncated arrays) and builds the single compact JSON-repair turn used when a chunk response is
 * still unparseable, so one malformed chunk never silently drops its hypotheses.
 */
import type { InvestigatorAction } from './option7-coordinator.ts'

export const PLANNER_TOOL_NAME = 'submit_whitebox_hypotheses'
export type WhiteBoxPlanExtractSource = 'tool_call' | 'json_text' | 'recovered_truncated_json' | 'empty' | 'parse_error'
export interface ActionExtractResult {
  readonly items: readonly unknown[]; readonly source: WhiteBoxPlanExtractSource; readonly parseFailure?: string
  /** Longest unparseable free text of a `parse_error` turn (capped), fed to the one compact repair turn. */
  readonly rawText?: string
}

const MAX_BALANCED_SPANS = 8, MAX_REPAIR_TEXT_CHARS = 12_000
const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const nonEmptyStr = (v: unknown): string | undefined => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined)
const tryJsonParse = (raw: string): unknown => { try { return JSON.parse(raw) } catch { return undefined } }

/** Pure character scanner removing trailing commas before `]` or `}` outside JSON strings. */
function stripTrailingCommas(raw: string): string {
  let out = '', inStr = false, esc = false
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!
    if (inStr) { out += ch; if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue }
    if (ch === '"') { inStr = true; out += ch; continue }
    if (ch === ',') {
      let j = i + 1
      while (j < raw.length && (raw[j] === ' ' || raw[j] === '\t' || raw[j] === '\n' || raw[j] === '\r')) j += 1
      if (raw[j] === ']' || raw[j] === '}') continue
    }
    out += ch
  }
  return out
}

function tryJsonWithCleanup(raw: string): unknown {
  const trimmed = raw.trim()
  if (trimmed.length === 0) return undefined
  const direct = tryJsonParse(trimmed)
  if (direct !== undefined) return direct
  const cleaned = stripTrailingCommas(trimmed)
  return cleaned !== trimmed ? tryJsonParse(cleaned) : undefined
}

function extractCodeFenceBodies(raw: string): string[] {
  const out: string[] = []
  let pos = 0
  while (pos < raw.length) {
    const start = raw.indexOf('```', pos)
    if (start < 0) break
    const afterOpen = raw.indexOf('\n', start + 3), bodyStart = afterOpen >= 0 ? afterOpen + 1 : start + 3
    const end = raw.indexOf('```', bodyStart)
    if (end < 0) { const tail = raw.slice(bodyStart).trim(); if (tail.length > 0) out.push(tail); break }
    const body = raw.slice(bodyStart, end).trim()
    if (body.length > 0) out.push(body)
    pos = end + 3
  }
  return out
}

/**
 * Top-level balanced `{...}` / `[...]` spans in `raw` (string/escape aware), in document order. Lets the parser
 * recover a valid JSON payload wrapped in prose, a one-line ```json fence, or followed by trailing text that itself
 * contains brackets (which defeats a naive first-open / last-close slice).
 */
export function balancedJsonSpans(raw: string, maxSpans = MAX_BALANCED_SPANS): string[] {
  const spans: string[] = []
  for (let start = 0; start < raw.length && spans.length < maxSpans; start += 1) {
    const open = raw[start]
    if (open !== '{' && open !== '[') continue
    const stack: string[] = []
    let inStr = false, esc = false, end = -1
    for (let i = start; i < raw.length; i += 1) {
      const ch = raw[i]!
      if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue }
      if (ch === '"') inStr = true
      else if (ch === '{' || ch === '[') stack.push(ch === '{' ? '}' : ']')
      else if (ch === '}' || ch === ']') { if (stack.pop() !== ch) break; if (stack.length === 0) { end = i; break } }
    }
    if (end < 0) continue
    spans.push(raw.slice(start, end + 1)); start = end
  }
  return spans
}

/** Tolerant planner JSON: direct parse, fenced bodies, then balanced spans (preferring a hypotheses-shaped payload). */
export function parseJsonTolerant(raw: string): unknown {
  const trimmed = raw.trim()
  if (trimmed.length === 0) return undefined
  const direct = tryJsonWithCleanup(trimmed)
  if (direct !== undefined) return direct
  for (const body of extractCodeFenceBodies(trimmed)) { const p = tryJsonWithCleanup(body); if (p !== undefined) return p }
  let firstParsed: unknown
  for (const span of balancedJsonSpans(trimmed)) {
    const p = tryJsonWithCleanup(span)
    if (p === undefined) continue
    if (unwrapArray(p) !== null) return p
    firstParsed ??= p
  }
  return firstParsed
}

export function unwrapArray(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value
  if (!isPlainRecord(value)) return null
  const inner = value.hypotheses ?? value.items ?? value.chains ?? value.plans
  return Array.isArray(inner) ? inner : null
}

/** Recover complete hypothesis objects before cutoff in truncated JSON arrays or wrapper objects. */
export function recoverCompleteJsonObjects(raw: string): unknown[] {
  for (const src of [raw, ...extractCodeFenceBodies(raw)]) {
    const recovered: unknown[] = []
    let inStr = false, esc = false, depth = 0, objStart = -1, insideArray = false
    for (let i = 0; i < src.length; i += 1) {
      const ch = src[i]!
      if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue }
      if (ch === '"') { inStr = true; continue }
      if (ch === '[' && depth === 0) { insideArray = true; continue }
      if (ch === '{') {
        if (depth === 0) {
          const nextBracket = src.indexOf('[', i + 1), nextClose = src.indexOf('}', i + 1)
          const prefix = src.slice(i, Math.min(src.length, i + 48)).toLowerCase()
          if (!insideArray && nextBracket > i && (nextClose < 0 || nextBracket < nextClose)
            && (prefix.includes('"hypotheses"') || prefix.includes('"items"') || prefix.includes('"chains"') || prefix.includes('"plans"'))) continue
          objStart = i
        }
        depth += 1
      } else if (ch === '}' && depth > 0) {
        depth -= 1
        if (depth === 0 && objStart >= 0) {
          const parsed = tryJsonWithCleanup(src.slice(objStart, i + 1)); objStart = -1
          if (isPlainRecord(parsed)) {
            const inner = unwrapArray(parsed)
            if (inner) recovered.push(...inner)
            else if (nonEmptyStr(parsed.title) || nonEmptyStr(parsed.summary)) recovered.push(parsed)
          }
        }
      }
    }
    if (recovered.length > 0) return recovered
  }
  return []
}

function extractFromCandidateValue(candidate: unknown): ActionExtractResult | null {
  const direct = unwrapArray(candidate)
  if (direct !== null) return { items: direct, source: 'tool_call' }
  if (typeof candidate === 'string' && candidate.trim().length > 0) {
    const parsed = unwrapArray(parseJsonTolerant(candidate))
    if (parsed !== null) return { items: parsed, source: 'json_text' }
    const recovered = recoverCompleteJsonObjects(candidate)
    if (recovered.length > 0) {
      return { items: recovered, source: 'recovered_truncated_json', parseFailure: `Recovered ${recovered.length} complete hypothesis object(s) from truncated JSON text` }
    }
  }
  return null
}

const WRAPPER_KEYS = ['hypotheses', 'items', 'chains', 'plans', 'dossiers', 'results'] as const
const MAX_COERCE_DEPTH = 4

/**
 * C11-A tolerant `submit_whitebox_hypotheses` argument coercion: an array; a JSON-stringified array / wrapper (strictly
 * parsed, double-encoding tolerated); a wrapper object (`{ hypotheses | items | chains | plans | dossiers | results }`, nested
 * up to {@link MAX_COERCE_DEPTH} levels); or ONE bare hypothesis object (title/summary) -> `[object]`. `null` when nothing
 * list-shaped is present (truncated text falls through to the span/truncation recovery in {@link extractFromCandidateValue}).
 */
export function coerceHypothesisList(value: unknown, depth = 0): unknown[] | null {
  if (depth > MAX_COERCE_DEPTH) return null
  if (Array.isArray(value)) return value
  if (typeof value === 'string') {
    const parsed = value.trim().length > 0 ? tryJsonWithCleanup(value) : undefined
    return parsed === undefined ? null : coerceHypothesisList(parsed, depth + 1)
  }
  if (!isPlainRecord(value)) return null
  for (const key of WRAPPER_KEYS) {
    if (value[key] === undefined) continue
    const inner = coerceHypothesisList(value[key], depth + 1)
    if (inner) return inner
  }
  return nonEmptyStr(value.title) || nonEmptyStr(value.summary) ? [value] : null
}

const TITLE_KEYS = ['title', 'summary', 'name', 'hypothesis', 'description'] as const
const LIST_FIELDS = ['routes', 'steps', 'sourceFiles', 'relatedFiles'] as const
const STRING_FIELDS = ['assetKey', 'category', 'invariant', 'file', 'appId', 'detail'] as const
const ENUM_FIELDS = ['evidenceSource', 'authState'] as const
const MAX_LIST_ENTRIES = 32

/** One list entry as text: strings / finite numbers, or a `{ method?, path | route | url }` / `{ file, line? }` / `{ text | description | step }` record. */
function listEntryText(entry: unknown): string | undefined {
  if (typeof entry === 'number' && Number.isFinite(entry)) return String(entry)
  const direct = nonEmptyStr(entry)
  if (direct !== undefined) return direct
  if (!isPlainRecord(entry)) return undefined
  const target = nonEmptyStr(entry.path) ?? nonEmptyStr(entry.route) ?? nonEmptyStr(entry.url)
  if (target !== undefined) { const method = nonEmptyStr(entry.method); return method ? `${method.toUpperCase()} ${target}` : target }
  const file = nonEmptyStr(entry.file)
  if (file !== undefined) return typeof entry.line === 'number' && Number.isFinite(entry.line) ? `${file}:${Math.floor(entry.line)}` : file
  return nonEmptyStr(entry.text) ?? nonEmptyStr(entry.description) ?? nonEmptyStr(entry.step) ?? nonEmptyStr(entry.action)
}

/** `string[]` from an array, a single string (or a JSON-stringified array), else `undefined` (field dropped). */
function coerceStringList(value: unknown): string[] | undefined {
  if (typeof value === 'string') {
    const t = value.trim()
    if (t.startsWith('[')) { const parsed = tryJsonWithCleanup(t); if (Array.isArray(parsed)) return coerceStringList(parsed) }
    return t.length > 0 ? [t] : []
  }
  if (!Array.isArray(value)) return undefined
  return value.map(listEntryText).filter((v): v is string => v !== undefined).slice(0, MAX_LIST_ENTRIES)
}

/** Normalize ONE hypothesis item (never throws); `null` when it is unsalvageable (not an object / no title-like text). */
export function salvageHypothesisItem(raw: unknown): Record<string, unknown> | null {
  const value = typeof raw === 'string' ? tryJsonWithCleanup(raw) : raw
  if (!isPlainRecord(value)) return null
  const title = TITLE_KEYS.map(k => nonEmptyStr(value[k])).find(v => v !== undefined)
  if (title === undefined) return null
  const out: Record<string, unknown> = { ...value, title }
  for (const key of LIST_FIELDS) {
    if (value[key] === undefined) continue
    const list = coerceStringList(value[key])
    if (list === undefined) delete out[key]; else out[key] = list
  }
  for (const key of STRING_FIELDS) {
    if (value[key] === undefined) continue
    const text = typeof value[key] === 'number' && Number.isFinite(value[key]) ? String(value[key]) : nonEmptyStr(value[key])
    if (text === undefined) delete out[key]; else out[key] = text
  }
  for (const key of ENUM_FIELDS) {
    const text = nonEmptyStr(value[key])
    if (text === undefined) { if (value[key] !== undefined) delete out[key]; continue }
    out[key] = [...text.toLowerCase()].map(ch => (ch === ' ' || ch === '-' || ch === '\t' ? '_' : ch)).join('')
  }
  if (value.priority !== undefined) {
    const n = typeof value.priority === 'number' ? value.priority : typeof value.priority === 'string' ? Number(value.priority.trim()) : Number.NaN
    if (Number.isFinite(n)) out.priority = n; else delete out.priority
  }
  return out
}

/** C11-A per-item salvage: keep every salvageable hypothesis, count (never echo) the dropped malformed items. */
export function salvageHypothesisItems(rawItems: readonly unknown[]): { readonly items: Array<Record<string, unknown>>; readonly dropped: number } {
  const items: Array<Record<string, unknown>> = []
  let dropped = 0
  for (const raw of rawItems) {
    let item: Record<string, unknown> | null = null
    try { item = salvageHypothesisItem(raw) } catch { item = null }
    if (item) items.push(item); else dropped += 1
  }
  return { items, dropped }
}

/** Longest free-text candidate in the turn (raw material for one compact JSON-repair turn), capped. */
function longestText(actions: readonly InvestigatorAction[]): string | undefined {
  let best = ''
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    for (const c of [rec.arguments, rec.hypotheses, rec.summary, rec.text, rec.content, rec.directive]) if (typeof c === 'string' && c.trim().length > best.length) best = c.trim()
  }
  return best ? best.slice(0, MAX_REPAIR_TEXT_CHARS) : undefined
}

/** Extract planner hypotheses from one turn's actions (tool call first, then tolerant text recovery). */
export function extractHypothesesFromActions(actions: readonly InvestigatorAction[]): ActionExtractResult {
  if (actions.length === 0) return { items: [], source: 'empty', parseFailure: 'turnDriver returned zero actions' }
  let sawToolCallFailure: string | undefined, sawNonEmptyText = false, textLen = 0
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    if (rec.tool !== PLANNER_TOOL_NAME) continue
    for (const c of [rec.hypotheses, rec.arguments, rec.items, rec.chains, rec.plans, rec.dossiers, rec.results]) {
      const list = c === undefined ? null : coerceHypothesisList(c)
      if (list) return { items: list, source: 'tool_call' }
    }
    for (const c of [rec.hypotheses, rec.arguments, rec.items, rec.chains, rec.plans, rec]) {
      const extracted = extractFromCandidateValue(c)
      if (extracted) return extracted.source === 'json_text' ? { ...extracted, source: 'tool_call' } : extracted
    }
    sawToolCallFailure = `${PLANNER_TOOL_NAME} tool call did not contain a valid hypotheses array`
  }
  for (const action of actions) {
    if (!isPlainRecord(action)) continue
    const rec = action as Record<string, unknown>
    for (const c of [rec.hypotheses, rec.items, rec.chains, rec.plans, rec.arguments, rec.summary, rec.text, rec.content, rec.hypothesis, rec.directive, rec]) {
      if (typeof c === 'string' && c.trim().length > 0) { sawNonEmptyText = true; textLen = Math.max(textLen, c.trim().length) }
      const extracted = extractFromCandidateValue(c)
      if (extracted) return extracted
    }
  }
  const rawText = longestText(actions)
  return {
    items: [], source: 'parse_error', ...(rawText ? { rawText } : {}),
    parseFailure: sawToolCallFailure ?? (sawNonEmptyText ? `Unparseable non-JSON planner response (${textLen} chars)` : 'Planner response contained no structured hypotheses or JSON text'),
  }
}

/**
 * The single compact repair turn for an unparseable chunk: re-emit the prior free text as strict JSON (no source
 * re-send) when there is text to repair, else a plain re-ask of the original chunk prompt.
 */
export function buildChunkRepairMessages(systemPrompt: string, userPrompt: string, rawText: string | undefined): Array<{ role: 'system' | 'user'; content: string }> {
  if (!rawText) return [{ role: 'system', content: systemPrompt }, { role: 'user', content: `${userPrompt}\n\nYour previous reply contained no hypotheses. Call "${PLANNER_TOOL_NAME}" now.` }]
  return [
    { role: 'system', content: `You convert a white-box verification planner reply into strict JSON. Call "${PLANNER_TOOL_NAME}" with { "hypotheses": [...] } or reply with ONLY a raw JSON array. Keep every hypothesis field the reply already states; never invent new routes, origins, or personas.` },
    { role: 'user', content: `Previous planner reply (not valid JSON):\n${rawText}` },
  ]
}
