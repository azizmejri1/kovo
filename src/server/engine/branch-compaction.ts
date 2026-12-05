/**
 * Branch exchange-index primitives + the immutable KV-cache prefix guard.
 *
 * The index helpers extract a bounded `(exchangeId, method, origin+path, status, principalId)` index from EVERY (parallel)
 * tool result of a run of delta messages (incl. `run_sandbox_script` `hostExchangeId(s)`); never bodies, headers, or
 * queries. Verdict-cited and anomaly receipts (5xx, or 2xx on a mutating method) are pinned and evicted last. The single
 * fold engine using them is `context-compactor.ts`. `createKvPrefixGuard` (provider seam, `live-turn-driver.ts`) re-emits
 * the frozen head (`messages[0..1]`: system prompt + dossier) byte-for-byte, moves upstream rewrites into ONE append-only
 * tail delta (`kvPrefixHash` / `kvPrefixMutations`), and tracks WHOLE-conversation prefix reuse between consecutive sent
 * arrays (`conversationPrefixReuseBytes`, `conversationPrefixInvalidations`) so `messages[2..N]` thrash is visible.
 */
import { hashContextPrefix, type ContextMessage } from './context-fork.ts'
import { VERDICT_TOOLS } from './tools/index.ts'

// kovo-cap: render:prompt index window; evicted entries fold into the aggregated ledger summary, pins are evicted last
export const DEFAULT_BRANCH_EXCHANGE_INDEX_ENTRIES = 24

export interface BranchExchangeIndexEntry {
  readonly exchangeId: string
  readonly method?: string
  readonly url?: string
  readonly status?: number
  readonly principalId?: string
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
export function cleanUrl(origin: unknown, path: unknown): string | undefined {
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

/** Extract the structured exchange index from a run of delta messages (chronological, not yet deduped). */
export function extractBranchExchangeIndex(messages: readonly ContextMessage[]): BranchExchangeIndexEntry[] {
  const argsByCall = new Map<string, { tool: string; args: Record<string, unknown> }>()
  const out: BranchExchangeIndexEntry[] = []
  for (const msg of messages) {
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
    const host = cleanExchangeId(result.hostExchangeId)
    if (host) out.push(entryFrom(host, call?.args, cleanStatus(result.status), defaultMethod))
    // run_sandbox_script: per-exchange `{ hostExchangeId, method, path, status }` rows carry their own wire facts.
    if (Array.isArray(result.exchanges)) {
      for (const ex of result.exchanges) {
        const id = isRecord(ex) ? cleanExchangeId(ex.hostExchangeId ?? ex.exchangeId) : undefined
        if (id && isRecord(ex)) out.push(entryFrom(id, ex, cleanStatus(ex.status)))
      }
    }
    // race_burst only records 2xx successes; individual statuses are not in the summary.
    for (const list of [result.exchangeIds, result.hostExchangeIds]) {
      if (!Array.isArray(list)) continue
      for (const raw of list) {
        const id = cleanExchangeId(raw)
        if (id) out.push(entryFrom(id, call?.args, undefined, defaultMethod))
      }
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
    for (const call of decodeAssistantTurn(msg)?.calls ?? []) if (VERDICT_TOOLS.has(call.tool)) walk(call.arguments, 0)
  }
  return out
}

/** Aggregate ledger key of one evicted entry: never an id, body, or query — method, status, principal, path-free. */
export const exchangeLedgerKey = (e: BranchExchangeIndexEntry): string => `${e.method ?? '?'} ${e.status ?? '?'} ${e.principalId ?? '?'}`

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

/** Default frozen head: `messages[0]` (system prompt + static tool rules) and `messages[1]` (immutable branch dossier). */
const KV_FROZEN_HEAD_MESSAGES = 2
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
  /** SHA-256 over the most recently SENT frozen head (`messages[0..prefixMessages-1]`). */
  readonly kvPrefixHash: string | null
  /** True while no guarded turn ever sent a frozen head that differed from its branch's frozen prefix. */
  readonly kvPrefixStable: boolean
  /** Guarded turns whose SENT frozen head differed from the branch's frozen prefix (must stay 0). */
  readonly kvPrefixMutations: number
  /** Turns whose upstream rewrite of the frozen head was healed into an append-only tail delta. */
  readonly kvPrefixDriftAbsorbed: number
  readonly guardedTurns: number
  readonly branches: number
  /** UTF-8 bytes of each sent array's longest common message prefix with the branch's previous sent array (cache reuse). */
  readonly conversationPrefixReuseBytes: number
  /** UTF-8 bytes of every sent array after the branch's first turn (denominator of the reuse ratio). */
  readonly conversationPrefixSentBytes: number
  /** Turns whose sent array did not extend the previous one verbatim (any `messages[k]` rewrite / fold / dropped delta). */
  readonly conversationPrefixInvalidations: number
}

export interface KvPrefixGuardOutcome {
  readonly messages: readonly ContextMessage[]
  readonly kvPrefixHash: string
  /** Frozen-head indexes whose upstream rewrite was moved into the tail delta this turn. */
  readonly driftedIndexes: readonly number[]
  /** True on the first drift-absorbing turn of this branch (one structured event per branch). */
  readonly firstDrift: boolean
  /** Index of the first sent message that differs from the previous sent array (= its length when it was extended). */
  readonly conversationPrefixMessages: number
}

export interface KvPrefixGuard {
  apply(branchKey: string, turn: number, messages: readonly ContextMessage[]): KvPrefixGuardOutcome
  telemetry(): KvPrefixTelemetry
}

export interface KvPrefixGuardOptions {
  /** Frozen head size (default 2: system prompt + branch dossier). */
  readonly prefixMessages?: number
}

const sameRoles = (a: readonly ContextMessage[], b: readonly ContextMessage[]): boolean => a.length === b.length && a.every((m, i) => m.role === b[i]!.role)
const sameMessage = (a: ContextMessage, b: ContextMessage): boolean =>
  a.role === b.role && (a.name ?? '') === (b.name ?? '') && a.content === b.content
const messageBytes = (m: ContextMessage): number =>
  Buffer.byteLength(m.content, 'utf8') + Buffer.byteLength(m.name ?? '', 'utf8') + m.role.length

interface GuardBranchState { hash: string; drifted: boolean; lastSent?: readonly ContextMessage[] }

/**
 * Branch-scoped immutable-prefix guard. Turn 1 (or the first sighting of a branch key) freezes the head; every later
 * turn re-sends that frozen head byte-for-byte and appends the changed line window of any upstream rewrite as a tail delta,
 * so the provider KV prefix cache is never invalidated by host-side state. Frozen prefixes are content-addressed by hash
 * (branches of one asset share one copy), so memory scales with distinct prefixes, not turns. Whole-conversation reuse
 * compares each sent array with the branch's previous one (by reference-held content, O(bytes) per turn).
 */
export function createKvPrefixGuard(options: KvPrefixGuardOptions = {}): KvPrefixGuard {
  const prefixN = Math.max(1, Math.floor(options.prefixMessages ?? KV_FROZEN_HEAD_MESSAGES))
  const frozenByHash = new Map<string, readonly ContextMessage[]>()
  const branches = new Map<string, GuardBranchState>()
  let mutations = 0, absorbed = 0, guardedTurns = 0, lastHash: string | null = null
  let reuseBytes = 0, sentBytes = 0, invalidations = 0
  const freeze = (branchKey: string, head: readonly ContextMessage[], hash: string): GuardBranchState => {
    if (!frozenByHash.has(hash)) frozenByHash.set(hash, Object.freeze(head.map(m => Object.freeze({ ...m }))))
    const state: GuardBranchState = { hash, drifted: false }
    branches.set(branchKey, state)
    return state
  }
  /** Common prefix of consecutive sent arrays: reuse bytes on extension, one invalidation on any earlier rewrite. */
  const trackConversation = (state: GuardBranchState, out: readonly ContextMessage[], continued: boolean): number => {
    const prev = continued ? state.lastSent : undefined
    state.lastSent = out
    if (!prev) return 0
    let common = 0
    while (common < prev.length && common < out.length && sameMessage(prev[common]!, out[common]!)) common += 1
    for (let i = 0; i < out.length; i += 1) {
      const bytes = messageBytes(out[i]!)
      sentBytes += bytes
      if (i < common) reuseBytes += bytes
    }
    if (common < prev.length) invalidations += 1
    return common
  }
  return {
    apply(branchKey, turn, messages) {
      const head = messages.slice(0, prefixN), headHash = hashContextPrefix(head)
      if (head.length < prefixN) {
        return { messages, kvPrefixHash: headHash, driftedIndexes: [], firstDrift: false, conversationPrefixMessages: 0 }
      }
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
        out = [...frozen, ...messages.slice(prefixN), ...(delta ? [delta] : [])]
        absorbed += 1
      }
      const sentHash = hashContextPrefix(out.slice(0, prefixN))
      if (sentHash !== state.hash) mutations += 1
      lastHash = sentHash
      const firstDrift = driftedIndexes.length > 0 && !state.drifted
      if (firstDrift) state.drifted = true
      const conversationPrefixMessages = trackConversation(state, out, state === prior)
      return { messages: out, kvPrefixHash: sentHash, driftedIndexes, firstDrift, conversationPrefixMessages }
    },
    telemetry: () => ({
      kvPrefixHash: lastHash, kvPrefixStable: mutations === 0, kvPrefixMutations: mutations, kvPrefixDriftAbsorbed: absorbed, guardedTurns,
      branches: branches.size,
      conversationPrefixReuseBytes: reuseBytes,
      conversationPrefixSentBytes: sentBytes,
      conversationPrefixInvalidations: invalidations,
    }),
  }
}
