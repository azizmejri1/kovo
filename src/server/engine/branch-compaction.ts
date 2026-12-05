/**
 * Branch delta-tail compaction that preserves recorded exchange citations.
 *
 * When an investigator branch's delta tail grows past the coordinator threshold, older
 * assistant(toolCall)/tool(toolResult) turns are folded into one summary message. A prose-only
 * summary drops every `exchangeId` the worker recorded earlier (baselines, controls, spoofed
 * variants), so a later `verify_chain` / `verify_corroborated` call cannot cite them. This helper
 * folds the same turns but appends a bounded, structured exchange index — `(exchangeId, method,
 * origin+path, status, principalId)` only — to the summary. Response bodies, request headers,
 * request bodies, and query strings are never copied. The index carries forward across repeated
 * compactions (it is re-parsed from a previous summary message) and is deduplicated to `maxIndexEntries`
 * unique exchange IDs by FITNESS, not blind FIFO: receipts cited by a verdict tool (`verify_chain` /
 * `verify_claim` / `verify_corroborated` / `run_experiment` exchange-id arguments) and anomaly receipts
 * (5xx, or 2xx on a mutating method) are pinned and evicted last; plain reads age out first. Entries
 * that do fall off are never silently lost: they fold into an aggregated ledger summary
 * (`METHOD status principal xN` counts) that also carries forward across compactions.
 *
 * Pure: takes the delta tail and returns a new array; the frozen shared prefix is never passed in,
 * so it stays byte-identical by construction. Tool-call/tool-result adjacency is preserved: the cut
 * never starts the kept tail with an orphaned `tool` message.
 *
 * Immutable KV-cache prefix (C12): `messages[0]` (system prompt + static tool rules) and `messages[1]` (branch
 * dossier) are frozen at branch start. `createKvPrefixGuard` (applied at the provider seam by `live-turn-driver.ts`)
 * re-emits the frozen pair byte-for-byte on every turn and moves any upstream rewrite of them (live digests, world
 * updates) into ONE append-only tail delta (`buildTurnDeltaMessage`), recording `kvPrefixHash` / `kvPrefixMutations`.
 */
import { hashContextPrefix, type ContextMessage } from './context-fork.ts'
import { assistantOutputOf } from './live-transcript-writer.ts'
import { forgetSourceCallSignatures, isSourceCallTool, sourceCallSignature, type SourceCallBudgetState } from './source-call-budgets.ts'
import { VERDICT_TOOLS } from './tools/index.ts'
import { buildWorkingSetMemo, parseWorkingSetMemo, renderWorkingSetMemo, type WorkingSetMemo, type WorkingSetObservation } from './working-set-memo.ts'

// kovo-cap: render:prompt index window; evicted entries fold into the aggregated ledger summary, pins are evicted last
export const DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES = 24

export interface BranchExchangeIndexEntry {
  readonly exchangeId: string
  readonly method?: string
  readonly url?: string
  readonly status?: number
  readonly principalId?: string
}

// kovo-cap: render:compaction sliding keep window (messages); folded turns survive in the exchange index + WorkingSetMemo
export const DEFAULT_BRANCH_KEEP_RECENT_MESSAGES = 24
// kovo-cap: render:compaction sliding keep window (UTF-8 bytes); the caller's keepRecent floor is always kept verbatim
export const DEFAULT_BRANCH_KEEP_RECENT_BYTES = 64 * 1024

export interface CompactBranchDeltaOptions {
  /** Max unique exchange IDs kept in the index (most recent wins). */
  readonly maxIndexEntries?: number
  /**
   * Sliding keep window: the verbatim tail extends past the caller's `keepRecent` floor up to this many messages while it
   * fits {@link windowBytes} (default {@link DEFAULT_BRANCH_KEEP_RECENT_MESSAGES}; pass 0 for an exact `keepRecent` cut).
   */
  readonly windowMessages?: number
  /** UTF-8 byte budget of the sliding keep window (default {@link DEFAULT_BRANCH_KEEP_RECENT_BYTES}). */
  readonly windowBytes?: number
  /** Branch/asset source-call stall guard: signatures whose results this fold evicted are re-allowed (C17-E3). */
  readonly sourceBudget?: SourceCallBudgetState
  /** Structured run note when the fold re-allows evicted source calls in {@link sourceBudget} (never a silent reset). */
  readonly onNote?: (note: string) => void
}

export interface BranchCompaction {
  readonly messages: ContextMessage[]
  /** Canonical signatures (`sourceCallSignature`) of source calls whose results were folded out of the context. */
  readonly evictedSourceSignatures: ReadonlySet<string>
  /** Working set pinned in the summary (undefined when nothing was folded). */
  readonly workingSet?: WorkingSetMemo
}

/** One tool call inside an assistant turn (`id` pairs it with the `tool` message carrying the same `name`). */
export interface AssistantToolCall {
  readonly id: string
  readonly tool: string
  readonly arguments: Record<string, unknown>
}

/** A whole assistant turn: Flash's prose plus every (parallel) tool call it issued, kept together in ONE message. */
export interface AssistantTurn {
  readonly text?: string
  readonly calls: readonly AssistantToolCall[]
}

const INDEX_MARKER = 'Recorded exchange index (oldest->newest; cite these exchangeIds verbatim in verify_chain/verify_corroborated): '
const PINNED_MARKER = 'Pinned evidence receipts (verdict-cited or anomaly; kept across compactions): '
const EVICTED_MARKER = 'Older exchanges summarized (not individually indexed; re-run to cite): '
/** Distinct aggregate rows kept in the evicted-ledger summary (byte guard; overflow folds into one `other` row). */
// kovo-cap: render:evicted-summary rows; overflow counts fold into the `other` row, never dropped
const MAX_EVICTED_SUMMARY_ROWS = 32
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const EXCHANGE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/
const EXCHANGE_ID_SCAN_RE = /"(?:exchangeId|exchangeIds)"\s*:\s*(?:"([^"\\]{1,80})"|\[([^\]]{0,4000})\])/g
const METHOD_RE = /^[A-Z]{1,10}$/
const PRINCIPAL_RE = /^[A-Za-z0-9_.:@-]{1,64}$/
const MAX_URL_CHARS = 160
const TOKENISH_SEGMENT_RE = /^(?:[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9_~+=-]{41,})$/

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

function parseJson(text: string): unknown {
  try { return JSON.parse(text) } catch { return undefined }
}

/** Encode one assistant turn (prose + grouped tool calls) as a single history message; tool results follow by call id. */
export function encodeAssistantTurn(turn: AssistantTurn): ContextMessage {
  const text = turn.text?.trim()
  const toolCalls = turn.calls.map(c => ({ id: c.id, tool: c.tool, arguments: c.arguments }))
  const content = JSON.stringify({ ...(text ? { text } : {}), toolCalls })
  return { role: 'assistant', ...(toolCalls[0] ? { name: toolCalls[0].id } : {}), content }
}

/**
 * Group one model turn's actions into an {@link AssistantTurn}: prose from `attachAssistantOutput` (thinking stays
 * host-private), every parallel call in order up to and including a settling `complete` (later calls never execute).
 */
export function assistantTurnOf(
  actions: readonly ({ readonly tool: string; readonly callId?: unknown } & object)[],
  nextId: () => string,
): AssistantTurn {
  const doneAt = actions.findIndex(a => a.tool === 'complete'), text = assistantOutputOf(actions)?.text
  const calls = (doneAt >= 0 ? actions.slice(0, doneAt + 1) : actions).map(({ tool, callId, ...args }): AssistantToolCall =>
    ({ id: typeof callId === 'string' && callId ? callId : nextId(), tool, arguments: args as Record<string, unknown> }))
  return { ...(text?.trim() ? { text } : {}), calls }
}

/**
 * Decode an assistant history message: the grouped `{ text?, toolCalls }` turn, the legacy one-call `{ tool, arguments }`
 * message (id = `msg.name`), or plain prose. Returns null for non-assistant messages.
 */
export function decodeAssistantTurn(msg: ContextMessage): AssistantTurn | null {
  if (msg.role !== 'assistant') return null
  const parsed = parseJson(msg.content)
  if (isRecord(parsed) && Array.isArray(parsed.toolCalls)) {
    const calls = parsed.toolCalls.flatMap((c, i): AssistantToolCall[] => {
      if (!isRecord(c) || typeof c.tool !== 'string') return []
      const id = typeof c.id === 'string' && c.id ? c.id : `${msg.name ?? 'call'}_${i}`
      return [{ id, tool: c.tool, arguments: isRecord(c.arguments) ? c.arguments : {} }]
    })
    return { ...(typeof parsed.text === 'string' && parsed.text.trim() ? { text: parsed.text } : {}), calls }
  }
  if (isRecord(parsed) && typeof parsed.tool === 'string') {
    return { calls: [{ id: msg.name ?? '', tool: parsed.tool, arguments: isRecord(parsed.arguments) ? parsed.arguments : {} }] }
  }
  return msg.content.trim() ? { text: msg.content, calls: [] } : { calls: [] }
}

function cleanExchangeId(v: unknown): string | undefined {
  return typeof v === 'string' && EXCHANGE_ID_RE.test(v.trim()) ? v.trim() : undefined
}

/** origin + path with query/fragment stripped and token-like path segments masked; never a body. */
function cleanUrl(origin: unknown, path: unknown): string | undefined {
  const rawPath = typeof path === 'string' ? path.trim() : ''
  const rawOrigin = typeof origin === 'string' ? origin.trim() : ''
  if (!rawPath && !rawOrigin) return undefined
  let base = rawOrigin.replace(/\/+$/, '')
  let p = rawPath
  const abs = /^https?:\/\/[^/?#]+/i.exec(p)
  if (abs) { base = abs[0]; p = p.slice(abs[0].length) }
  base = base.replace(/^(https?:\/\/)[^@/]*@/i, '$1') // drop userinfo
  p = p.split(/[?#]/, 1)[0] ?? ''
  const maskedPath = p.split('/').map(seg => (TOKENISH_SEGMENT_RE.test(seg) ? '{token}' : seg)).join('/')
  const url = `${base}${maskedPath && !maskedPath.startsWith('/') ? '/' : ''}${maskedPath}`
  return url ? (url.length > MAX_URL_CHARS ? `${url.slice(0, MAX_URL_CHARS - 3)}...` : url) : undefined
}

function cleanStatus(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isInteger(v) && v >= 100 && v <= 599 ? v : undefined
}

function entryFrom(exchangeId: string, args: Record<string, unknown> | undefined, status: number | undefined, defaultMethod?: string): BranchExchangeIndexEntry {
  const method = typeof args?.method === 'string' ? args.method.trim().toUpperCase() : defaultMethod
  const principalId = typeof args?.principalId === 'string' ? args.principalId.trim() : undefined
  const url = args ? cleanUrl(args.origin, args.path ?? args.url) : undefined
  return {
    exchangeId,
    ...(method && METHOD_RE.test(method) ? { method } : {}),
    ...(url ? { url } : {}),
    ...(status !== undefined ? { status } : {}),
    ...(principalId && PRINCIPAL_RE.test(principalId) ? { principalId } : {}),
  }
}

/** Fallback for truncated / non-JSON tool results: recover IDs only from `exchangeId(s)` keys. */
function scanExchangeIds(text: string): string[] {
  const out: string[] = []
  for (const m of text.matchAll(EXCHANGE_ID_SCAN_RE)) {
    if (m[1] !== undefined) { const id = cleanExchangeId(m[1]); if (id) out.push(id) }
    else for (const q of (m[2] ?? '').matchAll(/"([^"\\]{1,80})"/g)) { const id = cleanExchangeId(q[1]); if (id) out.push(id) }
  }
  return out
}

function parsePriorIndex(content: string): BranchExchangeIndexEntry[] {
  const at = content.indexOf(INDEX_MARKER)
  if (at < 0) return []
  const parsed = parseJson(content.slice(at + INDEX_MARKER.length).split('\n', 1)[0] ?? '')
  if (!Array.isArray(parsed)) return []
  const out: BranchExchangeIndexEntry[] = []
  for (const raw of parsed) {
    if (!isRecord(raw)) continue
    const exchangeId = cleanExchangeId(raw.exchangeId)
    if (!exchangeId) continue
    const e = entryFrom(exchangeId, { method: raw.method, path: raw.url, principalId: raw.principalId }, cleanStatus(raw.status))
    out.push(e)
  }
  return out
}

/** Extract the structured exchange index from a run of delta messages (chronological, not yet deduped). */
export function extractBranchExchangeIndex(messages: readonly ContextMessage[]): BranchExchangeIndexEntry[] {
  const argsByCall = new Map<string, { tool: string; args: Record<string, unknown> }>()
  const out: BranchExchangeIndexEntry[] = []
  for (const msg of messages) {
    if (msg.role === 'user') { out.push(...parsePriorIndex(msg.content)); continue }
    if (msg.role === 'assistant') {
      for (const call of decodeAssistantTurn(msg)?.calls ?? []) {
        if (call.id) argsByCall.set(call.id, { tool: call.tool, args: call.arguments })
      }
      continue
    }
    if (msg.role !== 'tool') continue
    const call = msg.name ? argsByCall.get(msg.name) : undefined
    const result = parseJson(msg.content)
    if (!isRecord(result)) {
      for (const id of scanExchangeIds(msg.content)) out.push(entryFrom(id, call?.args, undefined))
      continue
    }
    const defaultMethod = call?.tool === 'race_burst' ? 'POST' : undefined
    const single = cleanExchangeId(result.exchangeId)
    if (single) out.push(entryFrom(single, call?.args, cleanStatus(result.status), defaultMethod))
    if (Array.isArray(result.exchangeIds)) {
      // race_burst only records 2xx successes; individual statuses are not in the summary.
      for (const raw of result.exchangeIds) { const id = cleanExchangeId(raw); if (id) out.push(entryFrom(id, call?.args, undefined, defaultMethod)) }
    }
  }
  return out
}

/** Anomaly receipt: a server error, or a successful state-changing request (a potential terminal / setup exchange). */
export function isAnomalyReceipt(e: BranchExchangeIndexEntry): boolean {
  if (e.status === undefined) return false
  return e.status >= 500 || (e.status >= 200 && e.status < 300 && e.method !== undefined && MUTATING_METHODS.has(e.method))
}

/** Exchange IDs cited as arguments of a verdict tool call (`*ExchangeId` / `*ExchangeIds` keys at any depth). */
export function extractVerdictCitedExchangeIds(messages: readonly ContextMessage[]): string[] {
  const out: string[] = []
  const walk = (node: unknown, depth: number): void => {
    if (depth > 6 || node === null || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node) walk(x, depth + 1); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const key = k.toLowerCase()
      if (key.endsWith('exchangeid')) { const id = cleanExchangeId(v); if (id) out.push(id) }
      else if (key.endsWith('exchangeids') && Array.isArray(v)) { for (const x of v) { const id = cleanExchangeId(x); if (id) out.push(id) } }
      else if (v && typeof v === 'object') walk(v, depth + 1)
    }
  }
  for (const msg of messages) {
    if (msg.role === 'user') { out.push(...parsePriorPinned(msg.content)); continue }
    for (const call of decodeAssistantTurn(msg)?.calls ?? []) if (VERDICT_TOOLS.has(call.tool)) walk(call.arguments, 0)
  }
  return out
}

function parseMarkerJson(content: string, marker: string): unknown {
  const at = content.indexOf(marker)
  return at < 0 ? undefined : parseJson(content.slice(at + marker.length).split('\n', 1)[0] ?? '')
}

function parsePriorPinned(content: string): string[] {
  const parsed = parseMarkerJson(content, PINNED_MARKER)
  return Array.isArray(parsed) ? parsed.map(cleanExchangeId).filter((x): x is string => x !== undefined) : []
}

/** Aggregate key of one evicted entry: never an id, body, or query — method, status, principal, path-free. */
const evictedKeyOf = (e: BranchExchangeIndexEntry): string => `${e.method ?? '?'} ${e.status ?? '?'} ${e.principalId ?? '?'}`

function parsePriorEvicted(messages: readonly ContextMessage[]): Map<string, number> {
  const out = new Map<string, number>()
  for (const msg of messages) {
    if (msg.role !== 'user') continue
    const parsed = parseMarkerJson(msg.content, EVICTED_MARKER)
    if (!isRecord(parsed)) continue
    for (const [k, v] of Object.entries(parsed)) if (typeof v === 'number' && Number.isInteger(v) && v > 0 && k.length <= 120) out.set(k, (out.get(k) ?? 0) + v)
  }
  return out
}

export interface BranchExchangeIndexSelection {
  readonly kept: BranchExchangeIndexEntry[]
  readonly evicted: BranchExchangeIndexEntry[]
}

/**
 * Dedupe by exchangeId (later sightings fill missing fields, keep latest position), then fitness-select `max` entries:
 * pinned receipts (verdict-cited / anomaly) are evicted last, otherwise the oldest entry goes first. Kept entries stay in
 * chronological order; evicted entries are returned for aggregate summarization (never silently dropped).
 */
export function selectBranchExchangeIndex(entries: readonly BranchExchangeIndexEntry[], max = DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES, pinned: ReadonlySet<string> = new Set()): BranchExchangeIndexSelection {
  const merged = new Map<string, BranchExchangeIndexEntry>()
  for (const e of entries) {
    const prev = merged.get(e.exchangeId)
    merged.delete(e.exchangeId)
    merged.set(e.exchangeId, prev ? { ...prev, ...e } : e)
  }
  const all = [...merged.values()]
  const cap = Math.max(0, Math.floor(max))
  if (all.length <= cap) return { kept: all, evicted: [] }
  const isPinned = (e: BranchExchangeIndexEntry): boolean => pinned.has(e.exchangeId) || isAnomalyReceipt(e)
  const plain = all.filter(e => !isPinned(e)), pins = all.filter(isPinned)
  // Evict oldest plain entries first; only when pins alone exceed the cap do the oldest pins go.
  const evictCount = all.length - cap
  const evictedIds = new Set([...plain, ...pins].slice(0, evictCount).map(e => e.exchangeId))
  return { kept: all.filter(e => !evictedIds.has(e.exchangeId)), evicted: all.filter(e => evictedIds.has(e.exchangeId)) }
}

function renderEvictedSummary(counts: Map<string, number>): string | undefined {
  if (counts.size === 0) return undefined
  const rows = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
  const out: Record<string, number> = {}
  let other = 0
  rows.forEach(([k, v], i) => { if (i < MAX_EVICTED_SUMMARY_ROWS) out[k] = v; else other += v })
  if (other > 0) out.other = (out.other ?? 0) + other
  return `${EVICTED_MARKER}${JSON.stringify(out)}`
}

/** Paired tool calls (+ parsed results) and assistant prose of a folded run, in order, for the WorkingSetMemo. */
function foldedObservations(messages: readonly ContextMessage[]): WorkingSetObservation[] {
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
    const url = call ? cleanUrl(call.arguments.origin, call.arguments.path ?? call.arguments.url) : undefined
    if (call) out.push({ kind: 'call', tool: call.tool, args: call.arguments, result: parseJson(msg.content), ...(url ? { url } : {}) })
  }
  return out
}

function sourceSignaturesOf(messages: readonly ContextMessage[]): Set<string> {
  const out = new Set<string>()
  for (const msg of messages) {
    for (const c of decodeAssistantTurn(msg)?.calls ?? []) if (isSourceCallTool(c.tool)) out.add(sourceCallSignature(c.tool, c.arguments))
  }
  return out
}

/** Verbatim tail length: the `keepRecent` floor, extended by the sliding window while it fits the byte budget. */
function keptTailLength(deltaMessages: readonly ContextMessage[], keepRecent: number, options: CompactBranchDeltaOptions): number {
  const floor = Math.max(0, Math.floor(keepRecent))
  const windowMessages = Math.max(floor, Math.floor(options.windowMessages ?? DEFAULT_BRANCH_KEEP_RECENT_MESSAGES))
  const windowBytes = Math.max(0, Math.floor(options.windowBytes ?? DEFAULT_BRANCH_KEEP_RECENT_BYTES))
  let keep = 0, bytes = 0
  for (let i = deltaMessages.length - 1; i >= 0 && keep < windowMessages; i -= 1) {
    bytes += Buffer.byteLength(deltaMessages[i]!.content, 'utf8')
    if (keep >= floor && bytes > windowBytes) break
    keep += 1
  }
  return keep
}

/**
 * Fold everything before the verbatim tail into one summary message carrying the bounded structured exchange index and
 * the {@link WorkingSetMemo} (audited source notes, deductions, response shapes, entity IDs; re-parsed and merged across
 * repeated folds). The tail keeps at least `keepRecent` messages and slides up to `windowMessages` / `windowBytes`.
 * Reports the source-call signatures whose results left the context (C17-E3) so the stall guard re-allows them.
 */
export function compactBranchDelta(
  branchId: string, deltaMessages: readonly ContextMessage[], keepRecent: number, options: CompactBranchDeltaOptions = {},
): BranchCompaction {
  const unchanged: BranchCompaction = { messages: [...deltaMessages], evictedSourceSignatures: new Set() }
  const keep = keptTailLength(deltaMessages, keepRecent, options)
  if (deltaMessages.length <= keep) return unchanged
  let cut = deltaMessages.length - keep
  while (cut > 0 && cut < deltaMessages.length && deltaMessages[cut]!.role === 'tool') cut -= 1
  if (cut === 0 && deltaMessages[0]?.role === 'tool') while (cut < deltaMessages.length && deltaMessages[cut]!.role === 'tool') cut += 1
  if (cut === 0) return unchanged
  const folded = deltaMessages.slice(0, cut), tail = deltaMessages.slice(cut)
  const cited = new Set(extractVerdictCitedExchangeIds(folded))
  const { kept: index, evicted } = selectBranchExchangeIndex(extractBranchExchangeIndex(folded), options.maxIndexEntries ?? DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES, cited)
  const evictedCounts = parsePriorEvicted(folded)
  for (const e of evicted) evictedCounts.set(evictedKeyOf(e), (evictedCounts.get(evictedKeyOf(e)) ?? 0) + 1)
  const pinnedKept = index.filter(e => cited.has(e.exchangeId)).map(e => e.exchangeId)
  // Each summary already merged every earlier memo, so the latest folded summary's memo is the full prior working set.
  const priorMemo = folded.reduce<WorkingSetMemo | undefined>(
    (acc, m) => (m.role === 'user' ? parseWorkingSetMemo(m.content) ?? acc : acc), undefined)
  const workingSet = buildWorkingSetMemo(priorMemo, foldedObservations(folded))
  const prose = `Context tail compaction: ${cut} earlier delta message(s) on branch '${branchId}' were folded into this structured summary; the immutable shared prefix above is unchanged and remains byte-identical.`
  const evictedLine = renderEvictedSummary(evictedCounts), memoLine = renderWorkingSetMemo(workingSet)
  const lines = [
    prose, ...(index.length > 0 ? [`${INDEX_MARKER}${JSON.stringify(index)}`] : []),
    ...(pinnedKept.length > 0 ? [`${PINNED_MARKER}${JSON.stringify(pinnedKept)}`] : []),
    ...(evictedLine ? [evictedLine] : []), ...(memoLine ? [memoLine] : []),
  ]
  const stillVisible = sourceSignaturesOf(tail)
  const evictedSourceSignatures = new Set([...sourceSignaturesOf(folded)].filter(sig => !stillVisible.has(sig)))
  const sb = options.sourceBudget, forgotten = sb ? forgetSourceCallSignatures(sb, evictedSourceSignatures) : 0
  if (sb && forgotten > 0) {
    const totals = `compactionForgets=${sb.compactionForgets} stallRefusals=${sb.stallRefusals}`
    options.onNote?.(`branch ${branchId} compaction re-allowed ${forgotten} evicted source call(s) in the stall guard (${totals})`)
  }
  return { messages: [{ role: 'user', content: lines.join('\n') }, ...tail], evictedSourceSignatures, workingSet }
}

/** Array form of {@link compactBranchDelta} (the branch loop's call site); pass `options.sourceBudget` to sync the stall guard. */
export function compactBranchDeltaMessages(branchId: string, deltaMessages: readonly ContextMessage[], keepRecent: number, options: CompactBranchDeltaOptions = {}): ContextMessage[] {
  return compactBranchDelta(branchId, deltaMessages, keepRecent, options).messages
}

/** `messages[0]` (system prompt + static tool rules) and `messages[1]` (immutable branch dossier) form the KV-cache prefix. */
const KV_PREFIX_MESSAGES = 2
const TURN_DELTA_HEADER = '[host] Turn delta (append-only; supersedes the matching lines of the frozen prompt prefix above):'
const PREFIX_LABELS: readonly string[] = ['Updated system-prompt lines', 'Updated branch-dossier lines']

export interface TurnDeltaSection {
  readonly label: string
  readonly lines: readonly string[]
}

/** Render dynamic per-turn host state as ONE compact tail `user` message (never folded back into messages[0..1]). */
export function buildTurnDeltaMessage(sections: readonly TurnDeltaSection[]): ContextMessage | undefined {
  const blocks = sections.filter(s => s.lines.length > 0).map(s => [`${s.label}:`, ...s.lines].join('\n'))
  return blocks.length > 0 ? { role: 'user', content: [TURN_DELTA_HEADER, ...blocks].join('\n') } : undefined
}

/** Contiguous changed line window of `next` vs `frozen` (common leading/trailing lines trimmed; pure removals yield []). */
function changedLineWindow(frozen: string, next: string): string[] {
  const a = frozen.split('\n'), b = next.split('\n')
  let head = 0, tail = 0
  while (head < a.length && head < b.length && a[head] === b[head]) head += 1
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1
  return b.slice(head, b.length - tail)
}

export interface KvPrefixTelemetry {
  /** SHA-256 over the most recently SENT messages[0..1]. */
  readonly kvPrefixHash: string | null
  /** True while no guarded turn ever sent a messages[0..1] that differed from its branch's frozen prefix. */
  readonly kvPrefixStable: boolean
  /** Guarded turns whose SENT messages[0..1] differed from the branch's frozen prefix (must stay 0). */
  readonly kvPrefixMutations: number
  /** Turns whose upstream rewrite of messages[0..1] was healed into an append-only tail delta. */
  readonly kvPrefixDriftAbsorbed: number
  readonly guardedTurns: number
  readonly branches: number
}

export interface KvPrefixGuardOutcome {
  readonly messages: readonly ContextMessage[]
  readonly kvPrefixHash: string
  /** messages[0..1] indexes whose upstream rewrite was moved into the tail delta this turn. */
  readonly driftedIndexes: readonly number[]
  /** True on the first drift-absorbing turn of this branch (one structured event per branch). */
  readonly firstDrift: boolean
}

export interface KvPrefixGuard {
  apply(branchKey: string, turn: number, messages: readonly ContextMessage[]): KvPrefixGuardOutcome
  telemetry(): KvPrefixTelemetry
}

const sameRoles = (a: readonly ContextMessage[], b: readonly ContextMessage[]): boolean => a.length === b.length && a.every((m, i) => m.role === b[i]!.role)

/**
 * Branch-scoped immutable-prefix guard. Turn 1 (or the first sighting of a branch key) freezes messages[0..1]; every later
 * turn re-sends that frozen pair byte-for-byte and appends the changed line window of any upstream rewrite as a tail delta,
 * so the provider KV prefix cache is never invalidated by host-side state. Frozen prefixes are content-addressed by hash
 * (branches of one asset share one copy), so memory scales with distinct prefixes, not turns.
 */
export function createKvPrefixGuard(): KvPrefixGuard {
  const frozenByHash = new Map<string, readonly ContextMessage[]>()
  const branches = new Map<string, { hash: string; drifted: boolean }>()
  let mutations = 0, absorbed = 0, guardedTurns = 0, lastHash: string | null = null
  const freeze = (branchKey: string, head: readonly ContextMessage[], hash: string): { hash: string; drifted: boolean } => {
    if (!frozenByHash.has(hash)) frozenByHash.set(hash, Object.freeze(head.map(m => Object.freeze({ ...m }))))
    const state = { hash, drifted: false }
    branches.set(branchKey, state)
    return state
  }
  return {
    apply(branchKey, turn, messages) {
      const head = messages.slice(0, KV_PREFIX_MESSAGES), headHash = hashContextPrefix(head)
      if (head.length < KV_PREFIX_MESSAGES) return { messages, kvPrefixHash: headHash, driftedIndexes: [], firstDrift: false }
      guardedTurns += 1
      const prior = turn > 1 ? branches.get(branchKey) : undefined
      // A structural (role) change under a live branch key is a genuine new prefix: re-freeze and count it honestly.
      const reusable = prior !== undefined && sameRoles(frozenByHash.get(prior.hash)!, head)
      if (prior && !reusable) mutations += 1
      const state = prior && reusable ? prior : freeze(branchKey, head, headHash)
      const frozen = frozenByHash.get(state.hash)!
      const driftedIndexes: number[] = []
      let out = messages
      if (headHash !== state.hash) {
        const sections: TurnDeltaSection[] = []
        frozen.forEach((m, i) => {
          const cur = head[i]!
          if (cur.content === m.content && (cur.name ?? '') === (m.name ?? '')) return
          driftedIndexes.push(i)
          sections.push({ label: PREFIX_LABELS[i] ?? `Updated prefix message ${i}`, lines: changedLineWindow(m.content, cur.content) })
        })
        const delta = buildTurnDeltaMessage(sections)
        out = [...frozen, ...messages.slice(KV_PREFIX_MESSAGES), ...(delta ? [delta] : [])]
        absorbed += 1
      }
      const sentHash = hashContextPrefix(out.slice(0, KV_PREFIX_MESSAGES))
      if (sentHash !== state.hash) mutations += 1
      lastHash = sentHash
      const firstDrift = driftedIndexes.length > 0 && !state.drifted
      if (firstDrift) state.drifted = true
      return { messages: out, kvPrefixHash: sentHash, driftedIndexes, firstDrift }
    },
    telemetry: () => ({ kvPrefixHash: lastHash, kvPrefixStable: mutations === 0, kvPrefixMutations: mutations, kvPrefixDriftAbsorbed: absorbed, guardedTurns, branches: branches.size }),
  }
}
