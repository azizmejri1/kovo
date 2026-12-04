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
 * compactions (it is re-parsed from a previous summary message) and is deduplicated and capped to
 * the most recent `maxIndexEntries` unique exchange IDs.
 *
 * Pure: takes the delta tail and returns a new array; the frozen shared prefix is never passed in,
 * so it stays byte-identical by construction. Tool-call/tool-result adjacency is preserved: the cut
 * never starts the kept tail with an orphaned `tool` message.
 */
import type { ContextMessage } from './context-fork.ts'

export const DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES = 24

export interface BranchExchangeIndexEntry {
  readonly exchangeId: string
  readonly method?: string
  readonly url?: string
  readonly status?: number
  readonly principalId?: string
}

export interface CompactBranchDeltaOptions {
  /** Max unique exchange IDs kept in the index (most recent wins). */
  readonly maxIndexEntries?: number
}

const INDEX_MARKER = 'Recorded exchange index (oldest->newest; cite these exchangeIds verbatim in verify_chain/verify_corroborated): '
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
      const call = parseJson(msg.content)
      if (msg.name && isRecord(call) && typeof call.tool === 'string') argsByCall.set(msg.name, { tool: call.tool, args: isRecord(call.arguments) ? call.arguments : {} })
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

/** Dedupe by exchangeId (later sightings fill missing fields, keep latest position), cap to the most recent `max`. */
export function dedupeBranchExchangeIndex(entries: readonly BranchExchangeIndexEntry[], max = DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES): BranchExchangeIndexEntry[] {
  const merged = new Map<string, BranchExchangeIndexEntry>()
  for (const e of entries) {
    const prev = merged.get(e.exchangeId)
    merged.delete(e.exchangeId)
    merged.set(e.exchangeId, prev ? { ...prev, ...e } : e)
  }
  const all = [...merged.values()]
  const cap = Math.max(0, Math.floor(max))
  return cap === 0 ? [] : all.slice(-cap)
}

/**
 * Fold all but the most recent `keepRecent` delta messages into one summary message that carries a
 * bounded structured exchange index. Returns the input unchanged when nothing can be folded.
 */
export function compactBranchDeltaMessages(branchId: string, deltaMessages: readonly ContextMessage[], keepRecent: number, options: CompactBranchDeltaOptions = {}): ContextMessage[] {
  const keep = Math.max(0, Math.floor(keepRecent))
  if (deltaMessages.length <= keep) return [...deltaMessages]
  let cut = deltaMessages.length - keep
  while (cut > 0 && cut < deltaMessages.length && deltaMessages[cut]!.role === 'tool') cut -= 1
  if (cut === 0 && deltaMessages[0]?.role === 'tool') while (cut < deltaMessages.length && deltaMessages[cut]!.role === 'tool') cut += 1
  if (cut === 0) return [...deltaMessages]
  const folded = deltaMessages.slice(0, cut)
  const index = dedupeBranchExchangeIndex(extractBranchExchangeIndex(folded), options.maxIndexEntries ?? DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES)
  const prose = `Context tail compaction: ${cut} earlier delta message(s) on branch '${branchId}' were folded into this structured summary; the immutable shared prefix above is unchanged and remains byte-identical.`
  const summary: ContextMessage = { role: 'user', content: index.length > 0 ? `${prose}\n${INDEX_MARKER}${JSON.stringify(index)}` : prose }
  return [summary, ...deltaMessages.slice(cut)]
}
