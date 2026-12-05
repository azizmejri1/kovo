/**
 * V9 durable transcripts — the Option 7 per-turn record contract plus the writer that persists each
 * investigator turn into the worker's `<directory>/agent-sessions/<sessionId>.sqlite`, the same durable
 * session DB that `readWorkerSession()` (`src/server/worker-session-reader.ts`) renders in the Workflow UI.
 *
 * Writes go through pi-durable's own `SqliteStorage` (the storage v8 agent sessions use), so the schema
 * (`entries.id / commit_seq / record`, `record.model[]`) is identical by construction — no hand-rolled SQL.
 * One turn = one entry whose `model` holds the assistant message (`thinking` / `text` / `toolCall`
 * blocks) followed by one `toolResult` per executed action, so read order never depends on seq ties.
 *
 * Every string is redacted (named secrets + credential header/key heuristics) and bounded before it reaches
 * disk. Writes are best-effort and serialized: a failure is reported once and never disrupts the scan loop.
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Message } from '@earendil-works/pi-ai'
import { BACKGROUND_CONTEXT } from '@earendil-works/chord/context'
import type { ConversationId, EntryId } from '@earendil-works/pi-durable'
import { openNodeSqliteStorage } from '@earendil-works/pi-durable/storage/sqlite/node'
import { compileSecretMatcher, redactJsonValue, redactWithMatcher, type NamedSecret, type SecretMatcher } from '../redact.ts'
import type { InvestigatorAction, Option7TurnDriver } from './option7-coordinator.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../run-safety-budgets.ts'

/** One executed tool action inside a completed investigator turn. */
export interface Option7TurnEntry {
  callId: string
  tool: string
  arguments: Record<string, unknown>
  result: string
  isError?: boolean
}

/** Live per-turn record emitted through `Option7EngineDeps.onTurn` (durable transcripts, UI streaming). */
export interface Option7TurnRecord {
  assetId: string
  branchId: string
  turn: number
  turnsExecuted: number
  thinking?: string
  text?: string
  entries: Option7TurnEntry[]
}

/** Assistant reasoning/prose returned alongside a turn's actions (host-private; never model-visible). */
export interface Option7AssistantOutput { readonly thinking?: string; readonly text?: string }

const ASSISTANT_OUTPUTS = new WeakMap<readonly object[], Option7AssistantOutput>()

/** Attach assistant thinking/prose to a turn driver's action list without changing the `InvestigatorAction[]` contract. */
export function attachAssistantOutput<T extends readonly object[]>(actions: T, out: Option7AssistantOutput): T {
  if (out.thinking?.trim() || out.text?.trim()) ASSISTANT_OUTPUTS.set(actions, out)
  return actions
}

export const assistantOutputOf = (actions: readonly object[]): Option7AssistantOutput | undefined => ASSISTANT_OUTPUTS.get(actions)

/**
 * Executor-settled turns: a durable recorder wrapping a driver whose caller executes the returned actions afterwards
 * (lead-market hunter / specialist sessions) cannot see the real tool outcomes. It parks the turn's emit here, and the
 * executor settles it with one result per action (by index), so a quarantined-host `http_send` is recorded as the
 * error it was, never as a placeholder success.
 */
const RESULT_SETTLERS = new WeakMap<readonly object[], (results: readonly (string | undefined)[]) => void>()

export function deferTurnResults<T extends readonly object[]>(actions: T, settle: (results: readonly (string | undefined)[]) => void): T {
  RESULT_SETTLERS.set(actions, settle)
  return actions
}

/** Host-handled turn owners whose drivers are recorded outside the engine branch loop. */
export type HostTurnOwner = 'lead_market' | 'world_seeder'

/**
 * Tools outside a host-handled (lead-market / world-seeder) turn's offered vocabulary are never executed; the durable
 * transcript must say so, never a fabricated success.
 */
export function notOfferedResult(tool: string, handledBy: HostTurnOwner): string {
  const detail = `${tool.slice(0, 64)} is not offered on this ${handledBy.replace('_', '-')} turn; it was ignored and not executed`
  return JSON.stringify({ ok: false, error: 'TOOL_NOT_OFFERED', handledBy, detail })
}

/** Settle a deferred turn exactly once (no-op when the driver was not durably recorded). */
export function settleTurnResults(actions: readonly object[], results: readonly (string | undefined)[]): void {
  const settle = RESULT_SETTLERS.get(actions)
  if (!settle) return
  RESULT_SETTLERS.delete(actions)
  settle(results)
}

/** Build a turn entry; structured `{"ok":false,...}` tool summaries are flagged as errors. */
export function toTurnEntry(callId: string, tool: string, args: Record<string, unknown>, result: string): Option7TurnEntry {
  let isError = false
  if (result.startsWith('{')) { try { isError = (JSON.parse(result) as { ok?: unknown }).ok === false } catch { /* non-JSON summary */ } }
  return { callId, tool, arguments: args, result, ...(isError ? { isError: true } : {}) }
}

/**
 * Per-engine turn emitter: skips empty turns, merges assistant output, and isolates observer failures
 * (the first one is reported through `onObserverError`; later ones are dropped, never rethrown).
 */
export function createTurnEmitter(
  observer: () => ((record: Option7TurnRecord) => void) | undefined,
  onObserverError: (note: string) => void,
): (base: Omit<Option7TurnRecord, 'thinking' | 'text'>, assistant: Option7AssistantOutput | undefined) => void {
  let failed = false
  return (base, assistant) => {
    const onTurn = observer()
    if (!onTurn || (base.entries.length === 0 && !assistant)) return
    try {
      onTurn({ ...base, ...(assistant?.thinking?.trim() ? { thinking: assistant.thinking } : {}), ...(assistant?.text?.trim() ? { text: assistant.text } : {}) })
    } catch (err) {
      if (failed) return
      failed = true
      onObserverError(`onTurn observer error on ${base.branchId} turn ${base.turn}: ${(err instanceof Error ? err.message : String(err)).slice(0, 140)}`)
    }
  }
}

/**
 * Durable row for a turn whose driver threw (every provider failed / stalled after the request may already have been
 * billed): the transcript says the turn failed — never a fabricated success, never a silent gap.
 */
export function failedTurnEntry(callId: string, err: unknown): Option7TurnEntry {
  return toTurnEntry(callId, 'turn_error', {}, JSON.stringify({ ok: false, error: 'TURN_FAILED', ...turnErrorDetail(err) }))
}

/**
 * Error reason for a failed / unwound turn row, bounded by `TURN_ERROR_REASON_MAX_CHARS`. An over-ceiling reason is
 * never silently clipped: it carries `truncated`, the original `detailChars` and the `detailBudget` it was clipped to.
 */
function turnErrorDetail(err: unknown): { detail: string; truncated?: true; detailChars?: number; detailBudget?: string } {
  const raw = err instanceof Error ? err.message : String(err)
  if (raw.length <= TURN_ERROR_REASON_MAX_CHARS) return { detail: raw }
  const detail = raw.slice(0, TURN_ERROR_REASON_MAX_CHARS)
  return { detail, truncated: true, detailChars: raw.length, detailBudget: 'TURN_ERROR_REASON_MAX_CHARS' }
}

/**
 * B3: a call of a turn whose execution unwound (run stop / budget / abort) before its result existed. The durable
 * transcript records it as not completed — never dropped, never a fabricated success.
 */
export function unwoundCallEntry(callId: string, action: { readonly tool: string }, err: unknown): Option7TurnEntry {
  const { tool, callId: _c, ...args } = action as { tool: string; callId?: unknown } & Record<string, unknown>
  return toTurnEntry(callId, tool, args, JSON.stringify({ ok: false, error: 'TURN_UNWOUND', ...turnErrorDetail(err) }))
}

/**
 * Durable-turn recorder for host pipelines that call an `Option7TurnDriver` outside the engine loop (the white-box
 * pre-pass). Every served turn, and every turn whose driver throws, becomes exactly one transcript record, so
 * `turnsUsed > 0 => durableTranscriptTurns > 0` holds even when the pre-pass consumes the run before the engine starts.
 * Actions are recorded with a `handledBy` placeholder result (the pipeline consumes them; they are not executed tools).
 */
export function recordPipelineTurns(
  driver: Option7TurnDriver,
  opts: { readonly handledBy: string; readonly onTurn: ((record: Option7TurnRecord) => void) | undefined; readonly onObserverError?: (note: string) => void },
): { readonly driver: Option7TurnDriver; turns(): number } {
  let turns = 0, callSeq = 0
  const emit = createTurnEmitter(() => opts.onTurn, note => opts.onObserverError?.(note))
  const handled = JSON.stringify({ ok: true, handledBy: opts.handledBy })
  const wrapped: Option7TurnDriver = async req => {
    const base = { assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn }
    let actions: readonly InvestigatorAction[]
    try { actions = await driver(req) } catch (err) {
      emit({ ...base, turnsExecuted: ++turns, entries: [failedTurnEntry(`${opts.handledBy}_${++callSeq}`, err)] }, undefined)
      throw err
    }
    const entries = actions.map(a => {
      const { tool, callId, ...args } = a as { tool: string; callId?: string } & Record<string, unknown>
      return toTurnEntry(callId ?? `${opts.handledBy}_${++callSeq}`, tool, args, handled)
    })
    emit({ ...base, turnsExecuted: ++turns, entries }, assistantOutputOf(actions) ?? { text: `[host] ${opts.handledBy} turn returned no tool calls.` })
    return actions
  }
  return { driver: wrapped, turns: () => turns }
}

/** Per-string ceiling so a single huge response body or reasoning dump cannot bloat the session DB. */
export const MAX_TRANSCRIPT_STRING_CHARS = 16_000
const MAX_ARG_DEPTH = 8
const SAFE_SESSION_ID_RE = /^[A-Za-z0-9._-]{1,160}$/

export interface V9DurableTranscriptWriterOptions {
  /** Kovo data directory (`Store.directory`); the DB lives under `<directory>/agent-sessions/`. */
  readonly directory: string
  /** Worker assignment `sessionId` (the reader resolves `<sessionId>.sqlite`). */
  readonly sessionId: string
  /** Named run secrets (persona tokens, vaulted keys) scrubbed from every persisted string. */
  readonly secrets?: readonly NamedSecret[]
  /** Called at most once with a concise diagnostic when opening or writing the transcript fails. */
  readonly onError?: (message: string) => void
  readonly now?: () => number
}

export interface V9DurableTranscriptWriter {
  readonly sessionPath: string
  /** Queue one completed investigator turn (assistant message + one toolResult per executed action). */
  recordTurn(record: Option7TurnRecord): void
  /** Resolves once every queued turn is committed (never rejects). */
  flush(): Promise<void>
  /** Number of turns committed so far. */
  turnsWritten(): number
  /** Flush and close the durable storage (idempotent; never rejects). */
  close(): Promise<void>
}

function capString(value: string): string {
  return value.length > MAX_TRANSCRIPT_STRING_CHARS
    ? `${value.slice(0, MAX_TRANSCRIPT_STRING_CHARS)}…[truncated ${value.length - MAX_TRANSCRIPT_STRING_CHARS} chars]`
    : value
}

function capJson(value: unknown, depth: number): unknown {
  if (typeof value === 'string') return capString(value)
  if (value === null || typeof value !== 'object') return value
  if (depth >= MAX_ARG_DEPTH) return '[nested value elided]'
  if (Array.isArray(value)) return value.map(item => capJson(item, depth + 1))
  const out = Object.create(null) as Record<string, unknown>
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = capJson(v, depth + 1)
  return out
}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err)).slice(0, 240)

/** Open (or create) the durable v9 transcript for one worker session. Never throws; degrades to a no-op writer. */
export function createV9DurableTranscriptWriter(options: V9DurableTranscriptWriterOptions): V9DurableTranscriptWriter {
  const sessionsDir = join(options.directory, 'agent-sessions')
  const sessionPath = join(sessionsDir, `${options.sessionId}.sqlite`)
  const now = options.now ?? Date.now
  const secrets = options.secrets ?? []
  const matcher: SecretMatcher | undefined = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  let disabled = false
  let closed = false
  let written = 0
  const fail = (message: string): void => {
    if (disabled) return
    disabled = true
    try {
      if (options.onError) options.onError(message)
      else console.warn(`[kovo] v9 transcript: ${message}`)
    } catch { /* diagnostics must never throw into the scan loop */ }
  }

  type Opened = { storage: Awaited<ReturnType<typeof openNodeSqliteStorage>>; conversationId: ConversationId }
  const open = async (): Promise<Opened> => {
    if (!SAFE_SESSION_ID_RE.test(options.sessionId)) throw new Error('unsafe transcript session id')
    mkdirSync(sessionsDir, { recursive: true, mode: 0o700 })
    try { writeFileSync(sessionPath, '', { flag: 'wx', mode: 0o600 }) } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    }
    const storage = await openNodeSqliteStorage(sessionPath)
    try {
      const conversationId = await storage.mintId<ConversationId>()
      await storage.commit([[{ type: 'conversation', value: { id: conversationId } }]], () => undefined, BACKGROUND_CONTEXT)
      return { storage, conversationId }
    } catch (err) {
      await storage.close(BACKGROUND_CONTEXT).catch(() => undefined)
      throw err
    }
  }
  const opened: Promise<Opened | null> = open().catch(err => { fail(`could not open durable transcript: ${errorMessage(err)}`); return null })
  let queue: Promise<unknown> = opened

  const clean = (value: string): string => capString(redactWithMatcher(value, matcher))
  const cleanArgs = (args: Record<string, unknown>): Record<string, unknown> => {
    const capped = capJson(redactJsonValue(args, secrets), 0)
    return capped && typeof capped === 'object' && !Array.isArray(capped) ? capped as Record<string, unknown> : {}
  }

  const buildMessages = (record: Option7TurnRecord): Array<Record<string, unknown>> | null => {
    const timestamp = now()
    const content: Array<Record<string, unknown>> = []
    const thinking = record.thinking?.trim()
    const text = record.text?.trim()
    if (thinking) content.push({ type: 'thinking', thinking: clean(thinking) })
    if (text) content.push({ type: 'text', text: clean(text) })
    for (const entry of record.entries) content.push({ type: 'toolCall', id: entry.callId, name: entry.tool, arguments: cleanArgs(entry.arguments) })
    if (content.length === 0) return null
    return [
      { role: 'assistant', content, timestamp },
      ...record.entries.map(entry => ({
        role: 'toolResult', toolCallId: entry.callId, toolName: entry.tool, isError: Boolean(entry.isError),
        content: [{ type: 'text', text: clean(entry.result) }], timestamp,
      })),
    ]
  }

  const recordTurn = (record: Option7TurnRecord): void => {
    if (disabled || closed) return
    let model: Array<Record<string, unknown>> | null
    try { model = buildMessages(record) } catch (err) { fail(`could not encode turn ${record.turnsExecuted}: ${errorMessage(err)}`); return }
    if (!model) return
    const data = { assetId: record.assetId, branchId: record.branchId, turn: record.turn, turnsExecuted: record.turnsExecuted }
    queue = queue.then(async () => {
      const handle = await opened
      if (!handle || disabled) return
      const id = await handle.storage.mintId<EntryId>()
      await handle.storage.commit([[{
        type: 'entry', value: { id, conversationId: handle.conversationId, kind: 'v9.option7.turn', model: model as unknown as Message[], data },
      }]], () => undefined, BACKGROUND_CONTEXT)
      written += 1
    }).catch(err => fail(`could not persist turn ${record.turnsExecuted}: ${errorMessage(err)}`))
  }

  const flush = (): Promise<void> => queue.then(() => undefined, () => undefined)
  let closing: Promise<void> | null = null
  return {
    sessionPath,
    recordTurn,
    flush,
    turnsWritten: () => written,
    close: () => {
      closed = true
      closing ??= flush().then(async () => {
        const handle = await opened
        await handle?.storage.close(BACKGROUND_CONTEXT)
      }).catch(() => undefined)
      return closing
    },
  }
}
