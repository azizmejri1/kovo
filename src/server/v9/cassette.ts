/**
 * V9 Bounded LLM Cassette Record & Replay — zero-network, $0.00 deterministic turn
 * recording and playback for Option 7 (`live-turn-driver.ts` + `whitebox-planner.ts`).
 * Loopback origins normalize to `<origin:k>`, ephemeral exchange IDs normalize to
 * `<exchange:last|k>`, and all recorded strings pass `redact()` + fail-closed secret scan.
 */
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { redact, type NamedSecret } from '../redact.ts'
import type { InvestigatorAction, Option7TurnRequest } from './option7-coordinator.ts'

export const CASSETTE_RECORD_ENV = 'KOVO_LLM_CASSETTE_RECORD'
export const CASSETTE_PLAYBACK_ENV = 'KOVO_LLM_CASSETTE_PLAYBACK'
export type CassetteCallKind = 'turn' | 'wb_plan'
export interface CassetteToolCall { readonly name: string; readonly arguments: Record<string, unknown>; readonly callId?: string }
export interface CassetteTurnEntry {
  readonly seq: number; readonly callKind: CassetteCallKind; readonly assetKey: string
  readonly turnIndex: number; readonly text: string; readonly toolCalls: readonly CassetteToolCall[]; readonly stopReason: string
}
export interface CassetteManifest {
  readonly format: 'kovo-v9-cassette-v1'; readonly app?: string; readonly mode?: string; readonly seed?: number
  readonly expectedMinConfirmed?: number; readonly maxFalsePositives?: number; readonly originRoles?: readonly string[]
}
export interface ParsedCassette { readonly manifest: CassetteManifest | null; readonly entries: readonly CassetteTurnEntry[] }

const LOOPBACK_ORIGIN_RE = /https?:\/\/(?:127\.0\.0\.1|localhost):\d+/gi
const ORIGIN_PLACEHOLDER_RE = /<origin:(\d+)>/g
const EXCHANGE_PLACEHOLDER_RE = /<exchange:(last|\d+)>/g
const API_KEY_SECRET_RE = /\b(?:sk-or-v1-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|sk-proj-[A-Za-z0-9_-]{8,}|sk-v9-[A-Za-z0-9_-]{8,}|github_pat_[A-Za-z0-9_]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{16,}|AIza[0-9A-Za-z_-]{35})\b/
const JWT_SECRET_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/
const BEARER_SECRET_RE = /\bBearer\s+(?!cap:cap\d+\b|\[redacted\])([A-Za-z0-9._~+/=-]{8,})/i
const PEM_SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/
const SALT_SECRET_RE = /\b(?:KOVO_RB_HELDOUT_SALT|heldout[_-]?salt)\b[^0-9a-fA-F]{0,8}[0-9a-fA-F]{32,}/i
const HEX48_TOKEN_RE = /\b[0-9a-fA-F]{48}\b/

const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const canonicalOrigin = (raw: string): string | null => {
  try { const u = new URL(raw.trim()); return (u.protocol === 'http:' || u.protocol === 'https:') ? u.origin.toLowerCase() : null } catch { return null }
}

/** Fail-closed secret detector shared by cassette recording and committed-cassette ratchets. */
export function hasSecretLeak(text: string): boolean {
  if (!text) return false
  return API_KEY_SECRET_RE.test(text) || JWT_SECRET_RE.test(text) || BEARER_SECRET_RE.test(text)
    || PEM_SECRET_RE.test(text) || SALT_SECRET_RE.test(text) || HEX48_TOKEN_RE.test(text)
}

/** Normalize loopback origins (`http://127.0.0.1:<port>`) to `<origin:0>`, `<origin:1>`, ... */
export function normalizeLoopbackOrigins(text: string, knownOrigins: readonly string[] = []): string {
  if (!text) return text
  const ordered: string[] = []
  for (const raw of knownOrigins) { const n = canonicalOrigin(raw); if (n && !ordered.includes(n)) ordered.push(n) }
  const extra = new Set<string>()
  for (const hit of text.match(LOOPBACK_ORIGIN_RE) ?? []) { const n = hit.toLowerCase(); if (!ordered.includes(n)) extra.add(n) }
  for (const norm of [...extra].sort()) ordered.push(norm)
  if (ordered.length === 0) return text
  const byOrigin = new Map<string, number>(ordered.map((o, i) => [o, i]))
  return text.replace(LOOPBACK_ORIGIN_RE, m => { const idx = byOrigin.get(m.toLowerCase()); return idx !== undefined ? `<origin:${idx}>` : m })
}

/** Rewrite `<origin:k>` placeholders back to live ephemeral loopback origins. */
export function denormalizeLoopbackOrigins(text: string, targetOrigins: readonly string[]): string {
  if (!text || targetOrigins.length === 0 || !text.includes('<origin:')) return text
  return text.replace(ORIGIN_PLACEHOLDER_RE, (full, rawIdx: string) => {
    const idx = Number(rawIdx)
    return Number.isInteger(idx) && idx >= 0 && idx < targetOrigins.length ? targetOrigins[idx]! : full
  })
}

function extractToolExchangeIds(req: Option7TurnRequest): string[] {
  const ids: string[] = []
  for (const msg of req.messages) {
    if (msg.role !== 'tool') continue
    try {
      const parsed = JSON.parse(msg.content) as { exchangeId?: unknown }
      if (typeof parsed.exchangeId === 'string' && parsed.exchangeId.trim()) ids.push(parsed.exchangeId.trim())
    } catch { /* non-JSON tool result */ }
  }
  return ids
}

function mapStrings(value: unknown, fn: (s: string) => string): unknown {
  if (typeof value === 'string') return fn(value)
  if (Array.isArray(value)) return value.map(item => mapStrings(item, fn))
  if (isPlainRecord(value)) {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) out[k] = mapStrings(v, fn)
    return out
  }
  return value
}

export function classifyCassetteCallKind(req: Option7TurnRequest): CassetteCallKind {
  return req.asset.assetId === 'asset_whitebox_planner' || req.branchId === 'wb_plan_root' ? 'wb_plan' : 'turn'
}

function actionsToCassetteParts(
  actions: readonly InvestigatorAction[],
  knownOrigins: readonly string[],
  secrets: readonly NamedSecret[],
  exchangeIds: readonly string[],
): { text: string; toolCalls: CassetteToolCall[] } {
  const scrub = (s: string): string => {
    const clean = normalizeLoopbackOrigins(redact(s, secrets), knownOrigins)
    if (exchangeIds.length === 0) return clean
    if (clean === exchangeIds[exchangeIds.length - 1]) return '<exchange:last>'
    const idx = exchangeIds.indexOf(clean)
    return idx >= 0 ? `<exchange:${idx}>` : clean
  }
  const toolCalls: CassetteToolCall[] = []
  let text = ''
  for (const action of actions) {
    const rec = action as unknown as Record<string, unknown>
    const name = typeof rec.tool === 'string' ? rec.tool : 'complete'
    const callId = typeof rec.callId === 'string' ? rec.callId : undefined
    const args: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(rec)) if (k !== 'tool' && k !== 'callId' && v !== undefined) args[k] = mapStrings(v, scrub)
    if (name === 'complete' && actions.length === 1 && typeof args.summary === 'string' && Object.keys(args).length === 1) text = args.summary
    toolCalls.push({ name, arguments: args, ...(callId ? { callId } : {}) })
  }
  return { text, toolCalls }
}

function entryToActions(entry: CassetteTurnEntry, targetOrigins: readonly string[], exchangeIds: readonly string[]): readonly InvestigatorAction[] {
  const restore = (s: string): string => {
    const withOrigins = denormalizeLoopbackOrigins(s, targetOrigins)
    if (exchangeIds.length === 0 || !withOrigins.includes('<exchange:')) return withOrigins
    return withOrigins.replace(EXCHANGE_PLACEHOLDER_RE, (full, tok: string) => {
      if (tok === 'last') return exchangeIds[exchangeIds.length - 1] ?? full
      const idx = Number(tok)
      return Number.isInteger(idx) && idx >= 0 && idx < exchangeIds.length ? exchangeIds[idx]! : full
    })
  }
  if (entry.toolCalls.length === 0) return [{ tool: 'complete', summary: restore(entry.text) || 'cassette settled' }]
  return entry.toolCalls.map(tc => {
    const denorm = mapStrings(tc.arguments, restore)
    return { ...(isPlainRecord(denorm) ? denorm : {}), tool: tc.name, ...(tc.callId ? { callId: tc.callId } : {}) } as InvestigatorAction
  })
}

function parseEntryObject(obj: unknown, fallbackSeq: number): CassetteTurnEntry | null {
  if (!isPlainRecord(obj)) return null
  const callKind = obj.callKind === 'wb_plan' ? 'wb_plan' : obj.callKind === 'turn' ? 'turn' : null
  if (!callKind) return null
  const toolCalls: CassetteToolCall[] = (Array.isArray(obj.toolCalls) ? obj.toolCalls : [])
    .filter((tc): tc is Record<string, unknown> => isPlainRecord(tc) && typeof tc.name === 'string')
    .map(tc => ({ name: tc.name as string, arguments: isPlainRecord(tc.arguments) ? tc.arguments : {}, ...(typeof tc.callId === 'string' ? { callId: tc.callId } : {}) }))
  return {
    seq: typeof obj.seq === 'number' && Number.isFinite(obj.seq) ? obj.seq : fallbackSeq, callKind,
    assetKey: typeof obj.assetKey === 'string' && obj.assetKey.trim() ? obj.assetKey.trim() : '*',
    turnIndex: typeof obj.turnIndex === 'number' && Number.isFinite(obj.turnIndex) ? Math.floor(obj.turnIndex) : 1,
    text: typeof obj.text === 'string' ? obj.text : '', toolCalls,
    stopReason: typeof obj.stopReason === 'string' ? obj.stopReason : 'stop',
  }
}

/** Parse either JSONL (optional line-1 manifest header + turn lines) or JSON `{ manifest?, turns }`. */
export function parseCassetteContent(raw: string): ParsedCassette {
  const trimmed = raw.trim()
  if (!trimmed) return { manifest: null, entries: [] }
  if (trimmed.startsWith('{') && trimmed.includes('"turns"')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown
      if (isPlainRecord(parsed) && Array.isArray(parsed.turns)) {
        const manifest = isPlainRecord(parsed.manifest) && parsed.manifest.format === 'kovo-v9-cassette-v1' ? (parsed.manifest as unknown as CassetteManifest) : null
        return { manifest, entries: parsed.turns.map((t, i) => parseEntryObject(t, i + 1)).filter((e): e is CassetteTurnEntry => e !== null) }
      }
    } catch { /* fall through to JSONL */ }
  }
  let manifest: CassetteManifest | null = null
  const entries: CassetteTurnEntry[] = []
  for (const line of trimmed.split('\n')) {
    const clean = line.trim()
    if (!clean) continue
    const obj = JSON.parse(clean) as unknown
    if (!manifest && isPlainRecord(obj) && obj.format === 'kovo-v9-cassette-v1') { manifest = obj as unknown as CassetteManifest; continue }
    const entry = parseEntryObject(obj, entries.length + 1)
    if (entry) entries.push(entry)
  }
  return { manifest, entries }
}

export const loadCassetteFile = (filePath: string): ParsedCassette => parseCassetteContent(readFileSync(filePath, 'utf8'))

/** Pure trim helper: drops idle/redundant complete turns and bounds prose so committed cassettes stay tiny. */
export function trimCassetteEntries(entries: readonly CassetteTurnEntry[], options: { maxEntries?: number; maxTextChars?: number } = {}): CassetteTurnEntry[] {
  const maxEntries = Math.max(1, Math.floor(options.maxEntries ?? 64))
  const maxTextChars = Math.max(120, Math.floor(options.maxTextChars ?? 2_000))
  const seenComplete = new Set<string>(), out: CassetteTurnEntry[] = []
  for (const entry of entries) {
    if (out.length >= maxEntries) break
    const isIdle = entry.callKind === 'turn' && (entry.toolCalls.length === 0 || (entry.toolCalls.length === 1 && entry.toolCalls[0]!.name === 'complete'))
    if (isIdle) { const key = `${entry.callKind}:${entry.assetKey}`; if (seenComplete.has(key)) continue; seenComplete.add(key) }
    const text = entry.callKind === 'wb_plan' ? entry.text : entry.text.slice(0, maxTextChars)
    const toolCalls = entry.toolCalls.map(tc => (
      entry.callKind !== 'wb_plan' && tc.name === 'complete' && typeof tc.arguments.summary === 'string' && tc.arguments.summary.length > maxTextChars
        ? { ...tc, arguments: { ...tc.arguments, summary: tc.arguments.summary.slice(0, maxTextChars) } } : tc
    ))
    out.push({ ...entry, seq: out.length + 1, text, toolCalls })
  }
  return out
}

export function createCassetteRecorder(filePath: string, options: { knownOrigins?: readonly string[]; secrets?: readonly NamedSecret[] } = {}) {
  const knownOrigins = [...(options.knownOrigins ?? [])], secrets = options.secrets ?? []
  let seq = 0, dirReady = false
  return {
    recordTurn(req: Option7TurnRequest, actions: readonly InvestigatorAction[], stopReason = 'stop'): CassetteTurnEntry {
      seq += 1
      const callKind = classifyCassetteCallKind(req)
      const { text, toolCalls } = actionsToCassetteParts(actions, knownOrigins, secrets, extractToolExchangeIds(req))
      const entry: CassetteTurnEntry = { seq, callKind, assetKey: req.asset.assetId, turnIndex: req.turn, text, toolCalls, stopReason }
      const rawLine = JSON.stringify(entry), safeLine = hasSecretLeak(rawLine) ? redact(rawLine, secrets) : rawLine
      if (hasSecretLeak(safeLine)) throw new Error('Cassette recorder refused to persist unredacted secret material.')
      if (!dirReady) { mkdirSync(dirname(filePath), { recursive: true }); dirReady = true }
      appendFileSync(filePath, `${safeLine}\n`, { encoding: 'utf8', mode: 0o600 })
      return entry
    },
  }
}

export function createCassettePlayer(filePath: string, targetOrigins: readonly string[] = []) {
  const loaded = loadCassetteFile(filePath)
  const entries = trimCassetteEntries(loaded.entries, { maxEntries: 10_000, maxTextChars: 32_000 })
  const origins = targetOrigins.map(o => canonicalOrigin(o) ?? o.trim().toLowerCase())
  const consumed = new Array<boolean>(entries.length).fill(false)
  const claim = (predicate: (e: CassetteTurnEntry) => boolean): CassetteTurnEntry | null => {
    for (let i = 0; i < entries.length; i += 1) if (!consumed[i] && predicate(entries[i]!)) { consumed[i] = true; return entries[i]! }
    return null
  }
  return {
    nextTurn(req: Option7TurnRequest): readonly InvestigatorAction[] {
      const callKind = classifyCassetteCallKind(req), assetKey = req.asset.assetId
      const matched = claim(e => e.callKind === callKind && e.assetKey === assetKey && e.turnIndex === req.turn)
        ?? claim(e => e.callKind === callKind && e.assetKey === assetKey)
        ?? (callKind === 'wb_plan' ? claim(e => e.callKind === 'wb_plan') : null)
        ?? claim(e => e.callKind === callKind && e.assetKey === '*' && e.turnIndex === req.turn)
        ?? claim(e => e.callKind === callKind && e.assetKey === '*')
      if (!matched) return [{ tool: 'complete', summary: callKind === 'wb_plan' ? '[]' : 'cassette exhausted' }]
      return entryToActions(matched, origins, extractToolExchangeIds(req))
    },
    remainingCount: () => consumed.filter(c => !c).length,
  }
}
