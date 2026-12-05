/**
 * C22 — single closed-loop hysteresis `ContextCompactor` for multi-turn worker conversations.
 *
 * Replaces fixed-cadence chunk compaction (fold every N turns into a lossy one-line headline of `entries[0]`), which
 * rewrote `messages[2..N]` every few turns — invalidating the provider KV prefix cache each time — and destroyed parallel
 * tool results, `exchangeId`s, and `scriptRunId`s. This compactor:
 *
 *   - Meters the context in TOKENS, closed-loop: `observeTurnUsage` re-bases the gauge on the provider's real reported
 *     `actualInputTokens` and self-calibrates `bytesPerToken` from consecutive observations (the fixed prompt prefix
 *     cancels out of the delta); turns pushed since the last observation add a code-aware `bytes / 2.6` estimate.
 *   - Folds with HIGH-WATER -> LOW-WATER hysteresis: below `triggerTokens`, `push()` is strictly append-only (earlier
 *     messages are never touched, so every turn reuses the whole previous prompt as a cached prefix). At or above it (or
 *     on `compactEmergency()` after a `context_overflow`), the oldest contiguous turns fold in ONE stride until the
 *     estimate is at or below `targetTokens` (default half the trigger). Whole turns fold, so an assistant `toolCalls`
 *     message is never separated from its paired `tool` results; at least `keepRecentFloorTurns` stay verbatim.
 *   - Preserves structure across folds (zero amnesia): the fold summary carries verdict-cited and `scriptRunId`-recorded
 *     receipts (pinned, never pruned), anomaly receipts, `scriptRunId -> hostExchangeIds`, the exchange index of EVERY
 *     parallel entry, entity IDs, response shapes, audited source notes, and the model's deductions, fitted into ONE
 *     priority-ordered `maxSummaryChars` budget (`renderWorkingSetSummary`) with explicit `omitted` counts. Exchanges
 *     that age out of the index fold into an aggregated `METHOD status principal xN` ledger (never silently dropped).
 *   - Re-allows folded source calls in the branch stall guard (`forgetSourceCallSignatures`) and counts `amnesiaRereads`
 *     whenever a folded source-call signature is re-issued after the fold.
 *
 * Call order per turn: `messages()` -> provider request -> `observeTurnUsage(usage)` -> execute tools -> `push(...)`.
 */
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { BRANCH_COMPACTION_BUDGET } from '../run-safety-budgets.ts'
import {
  decodeAssistantTurn,
  encodeAssistantTurn,
  exchangeLedgerKey,
  extractBranchExchangeIndex,
  extractVerdictCitedExchangeIds,
  isAnomalyReceipt,
  selectBranchExchangeIndex,
  type BranchExchangeIndexEntry,
} from './branch-compaction.ts'
import type { ContextMessage } from './context-fork.ts'
import type { Option7TurnEntry } from './live-transcript-writer.ts'
import {
  createEvictedSourceSignatures,
  forgetSourceCallSignatures,
  isSourceCallTool,
  noteSourceCallReissue,
  recordEvictedSourceSignatures,
  sourceCallSignature,
  type SourceCallBudgetState,
} from './source-call-budgets.ts'
import {
  buildWorkingSetMemo,
  emptyWorkingSetMemo,
  renderWorkingSetSummary,
  workingSetObservationsOf,
  type SummarySection,
  type WorkingSetMemo,
} from './working-set-memo.ts'

/** Code-aware BPE prior (JSON tool traffic tokenizes denser than prose) until provider usage calibrates it. */
const PRIOR_BYTES_PER_TOKEN = 2.6
const BYTES_PER_TOKEN_FLOOR = 1
const BYTES_PER_TOKEN_CEILING = 8
/** EMA weight of one calibration sample. */
const CALIBRATION_WEIGHT = 0.3
/** Smallest byte delta between observations that yields a calibration sample (noise guard). */
const CALIBRATION_MIN_BYTES = 512
const LOW_WATER_RATIO = 0.5
/** Share of the low-water target the fold summary may occupy (sets the default `maxSummaryChars`). */
const SUMMARY_TARGET_SHARE = 0.2
// kovo-cap: render:fold-ledger rows; overflow counts fold into the `other` row, never dropped
const LEDGER_ROWS_RENDERED = 32
const LEDGER_LABEL = 'Older exchanges summarized (not individually indexed; re-run to cite)'

export type ContextFoldReason = 'high_water' | 'emergency'

export interface ContextFoldEvent {
  readonly reason: ContextFoldReason
  readonly foldedTurns: number
  readonly evictedTurns: number
  readonly compactions: number
  readonly beforeTokens: number
  readonly afterTokens: number
  readonly pinnedExchangeIds: number
  readonly forgottenSourceCalls: number
  readonly omitted: Readonly<Partial<Record<SummarySection, number>>>
}

export interface ContextTurnUsage {
  /** Provider-reported input tokens of the request just served (whole prompt, including the fixed prefix). */
  readonly actualInputTokens: number
  readonly actualOutputTokens?: number
  readonly cachedInputTokens?: number
}

export interface ContextCompactorStats {
  readonly verbatimTurns: number
  readonly compactions: number
  readonly estimatedInputTokens: number
  readonly amnesiaRereads: number
  readonly evictedTurns: number
  readonly pinnedExchangeIds: number
  readonly bytesPerToken: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
}

export interface ContextCompactorOptions {
  /** High-water mark: reaching it folds the oldest turns. */
  readonly triggerTokens: number
  /** Low-water mark a fold drives the estimate down to (default `0.5 * triggerTokens`). */
  readonly targetTokens?: number
  /** Most recent turns always kept verbatim (default `BRANCH_COMPACTION_BUDGET.keepRecentFloor`). */
  readonly keepRecentFloorTurns?: number
  /** Fold-summary character budget (default 20% of `targetTokens` at the BPE prior). */
  readonly maxSummaryChars?: number
  /** Branch/worker source-call stall guard: folded signatures are re-allowed in it. */
  readonly sourceBudget?: SourceCallBudgetState
  readonly onFold?: (event: ContextFoldEvent) => void
  readonly onAmnesiaReread?: (signature: string) => void
}

export interface ContextCompactor {
  /** Remember one turn: assistant prose + grouped toolCalls, then every paired tool result by callId. */
  push(turn: number, text: string | undefined, entries: readonly Option7TurnEntry[]): void
  /** Calibrate the gauge from the provider's real usage for the request built from the current `messages()`. */
  observeTurnUsage(usage: ContextTurnUsage): void
  /** Fold to half the current estimate after a `context_overflow` (true when anything folded). */
  compactEmergency(): boolean
  messages(): ContextMessage[]
  stats(): ContextCompactorStats
}

interface VerbatimTurn {
  readonly turn: number
  readonly messages: readonly ContextMessage[]
  readonly bytes: number
  readonly sourceSignatures: readonly string[]
}

const messageBytes = (m: ContextMessage): number =>
  Buffer.byteLength(m.content, 'utf8') + Buffer.byteLength(m.name ?? '', 'utf8') + m.role.length
const positive = (v: number | undefined): number =>
  typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : 0
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** `hostExchangeIds` recorded by `run_sandbox_script` results (pinned: a later `verify_finding` cites them). */
function scriptRunHostIds(messages: readonly ContextMessage[]): string[] {
  const out: string[] = []
  for (const m of messages) {
    if (m.role !== 'tool') continue
    const r = safeJsonParse<unknown>(m.content, undefined)
    if (!isRecord(r) || typeof r.scriptRunId !== 'string' || !Array.isArray(r.hostExchangeIds))
      continue
    for (const id of r.hostExchangeIds) if (typeof id === 'string' && id.trim()) out.push(id.trim())
  }
  return out
}

const indexRow = (e: BranchExchangeIndexEntry): string =>
  [e.exchangeId, e.method, e.url, e.status, e.principalId && `as ${e.principalId}`]
    .filter(x => x !== undefined && x !== '')
    .join(' ')

function renderLedger(counts: ReadonlyMap<string, number>): string | undefined {
  if (counts.size === 0) return undefined
  const rows = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
  const out: Record<string, number> = {}
  let other = 0
  rows.forEach(([k, v], i) => {
    if (i < LEDGER_ROWS_RENDERED) out[k] = v
    else other += v
  })
  if (other > 0) out.other = (out.other ?? 0) + other
  return `${LEDGER_LABEL}: ${JSON.stringify(out)}`
}

function buildTurnMessages(
  text: string | undefined,
  entries: readonly Option7TurnEntry[],
): ContextMessage[] {
  const trimmed = text?.trim()
  if (entries.length === 0) return [{ role: 'assistant', content: trimmed || '(no output)' }]
  const calls = entries.map(e => ({
    id: e.callId,
    tool: e.tool,
    arguments: isRecord(e.arguments) ? e.arguments : {},
  }))
  const assistant = encodeAssistantTurn({ ...(trimmed ? { text: trimmed } : {}), calls })
  return [
    assistant,
    ...entries.map(e => ({ role: 'tool' as const, name: e.callId, content: e.result })),
  ]
}

function sourceSignaturesOf(messages: readonly ContextMessage[]): string[] {
  const out: string[] = []
  for (const m of messages) {
    for (const c of decodeAssistantTurn(m)?.calls ?? [])
      if (isSourceCallTool(c.tool)) out.push(sourceCallSignature(c.tool, c.arguments))
  }
  return out
}

export function createContextCompactor(options: ContextCompactorOptions): ContextCompactor {
  const trigger = Math.max(1, Math.floor(options.triggerTokens))
  const target = Math.max(
    0,
    Math.min(trigger - 1, Math.floor(options.targetTokens ?? trigger * LOW_WATER_RATIO)),
  )
  const keepFloor = Math.max(
    1,
    Math.floor(options.keepRecentFloorTurns ?? BRANCH_COMPACTION_BUDGET.keepRecentFloor),
  )
  const maxSummaryChars = Math.max(
    1,
    Math.floor(options.maxSummaryChars ?? target * SUMMARY_TARGET_SHARE * PRIOR_BYTES_PER_TOKEN),
  )
  const turns: VerbatimTurn[] = []
  const evictedSources = createEvictedSourceSignatures()
  const pinned = new Set<string>()
  const ledger = new Map<string, number>()
  let index: BranchExchangeIndexEntry[] = []
  let memo: WorkingSetMemo = emptyWorkingSetMemo()
  let summary: ContextMessage | undefined
  let trackedBytes = 0
  let bytesPerToken = PRIOR_BYTES_PER_TOKEN
  let calibration: { tokens: number; bytes: number; epoch: number } | undefined
  let compactions = 0
  let evictedTurns = 0
  let cachedInputTokens = 0
  let outputTokens = 0

  const estimate = (): number => {
    const pending = (trackedBytes - (calibration?.bytes ?? 0)) / bytesPerToken
    return Math.max(0, Math.ceil((calibration?.tokens ?? 0) + pending))
  }

  /** Fold the oldest turns in ONE stride until the estimate (with a worst-case summary) reaches `goal`. */
  const fold = (reason: ContextFoldReason, goal: number, floor: number): boolean => {
    const foldable = turns.length - floor
    if (foldable <= 0) return false
    const beforeTokens = estimate()
    const summaryBytes = summary ? messageBytes(summary) : 0
    let projected = beforeTokens + (maxSummaryChars - summaryBytes) / bytesPerToken
    let k = 0
    while (k < foldable && (projected > goal || k === 0)) {
      projected -= turns[k]!.bytes / bytesPerToken
      k += 1
    }
    const folded = turns.splice(0, k)
    const foldedMessages = folded.flatMap(t => t.messages)
    memo = buildWorkingSetMemo(memo, workingSetObservationsOf(foldedMessages))
    for (const id of extractVerdictCitedExchangeIds(foldedMessages)) pinned.add(id)
    for (const id of scriptRunHostIds(foldedMessages)) pinned.add(id)
    const merged = [...index, ...extractBranchExchangeIndex(foldedMessages)]
    index = selectBranchExchangeIndex(merged, Number.MAX_SAFE_INTEGER, pinned).kept
    const rowOf = new Map(index.map(e => [indexRow(e), e] as const))
    const indexed = new Set(index.map(e => e.exchangeId))
    const pins = index.filter(e => pinned.has(e.exchangeId))
    const anomalies = index.filter(e => !pinned.has(e.exchangeId) && isAnomalyReceipt(e))
    const plain = index.filter(e => !pinned.has(e.exchangeId) && !isAnomalyReceipt(e))
    const rendered = renderWorkingSetSummary(
      {
        memo,
        // A pin whose receipt aged out before it was cited still renders as a bare, citable id.
        pinnedExchanges: [...pins.map(indexRow), ...[...pinned].filter(id => !indexed.has(id))],
        anomalyReceipts: anomalies.map(indexRow),
        exchanges: plain.map(indexRow),
      },
      maxSummaryChars,
    )
    // Unpinned receipts the budget could not show age out of the index into the aggregate ledger (bounded state).
    const shown = new Set(
      [...rendered.kept.anomalyReceipts, ...rendered.kept.exchanges].map(r => rowOf.get(r)),
    )
    index = index.filter(e => {
      if (pinned.has(e.exchangeId) || shown.has(e)) return true
      ledger.set(exchangeLedgerKey(e), (ledger.get(exchangeLedgerKey(e)) ?? 0) + 1)
      return false
    })
    const stillVisible = new Set(turns.flatMap(t => t.sourceSignatures))
    const evicted = new Set(
      folded.flatMap(t => t.sourceSignatures).filter(s => !stillVisible.has(s)),
    )
    const forgotten = options.sourceBudget
      ? forgetSourceCallSignatures(options.sourceBudget, evicted)
      : 0
    recordEvictedSourceSignatures(evictedSources, evicted)
    compactions += 1
    evictedTurns += k
    const range = `t${folded[0]!.turn}..t${folded[folded.length - 1]!.turn}`
    const head =
      `[host] Context fold #${compactions}: ${evictedTurns} earlier turn(s) (latest folded: ${range}) were folded ` +
      'into this structured summary; the turns below are verbatim. Cite exchangeIds / scriptRunIds listed here verbatim.'
    const ledgerLine = renderLedger(ledger)
    if (summary) trackedBytes -= messageBytes(summary)
    summary = {
      role: 'user',
      content: [head, ...rendered.lines, ...(ledgerLine ? [ledgerLine] : [])].join('\n'),
    }
    trackedBytes += messageBytes(summary) - folded.reduce((n, t) => n + t.bytes, 0)
    options.onFold?.({
      reason,
      foldedTurns: k,
      evictedTurns,
      compactions,
      beforeTokens,
      afterTokens: estimate(),
      pinnedExchangeIds: pinned.size,
      forgottenSourceCalls: forgotten,
      omitted: rendered.omitted,
    })
    return true
  }

  const foldAtHighWater = (): void => {
    if (estimate() >= trigger) fold('high_water', target, keepFloor)
  }

  return {
    push(turn, text, entries) {
      for (const e of entries) {
        const signature = noteSourceCallReissue(
          evictedSources,
          e.tool,
          isRecord(e.arguments) ? e.arguments : {},
        )
        if (signature) options.onAmnesiaReread?.(signature)
      }
      const messages = buildTurnMessages(text, entries)
      const bytes = messages.reduce((n, m) => n + messageBytes(m), 0)
      turns.push({ turn, messages, bytes, sourceSignatures: sourceSignaturesOf(messages) })
      trackedBytes += bytes
      foldAtHighWater()
    },
    observeTurnUsage(usage) {
      const tokens = positive(usage.actualInputTokens)
      cachedInputTokens += positive(usage.cachedInputTokens)
      outputTokens += positive(usage.actualOutputTokens)
      if (tokens <= 0) return
      const prev = calibration
      if (prev && prev.epoch === compactions) {
        const dBytes = trackedBytes - prev.bytes
        const dTokens = tokens - prev.tokens
        if (dBytes >= CALIBRATION_MIN_BYTES && dTokens > 0) {
          const sample = Math.min(
            BYTES_PER_TOKEN_CEILING,
            Math.max(BYTES_PER_TOKEN_FLOOR, dBytes / dTokens),
          )
          bytesPerToken = bytesPerToken * (1 - CALIBRATION_WEIGHT) + sample * CALIBRATION_WEIGHT
        }
      }
      calibration = { tokens, bytes: trackedBytes, epoch: compactions }
      foldAtHighWater()
    },
    compactEmergency() {
      const goal = Math.min(target, Math.floor(estimate() / 2))
      return fold('emergency', goal, Math.max(1, Math.floor(keepFloor / 2)))
    },
    messages() {
      const out: ContextMessage[] = summary ? [summary] : []
      for (const t of turns) out.push(...t.messages)
      return out
    },
    stats: () => ({
      verbatimTurns: turns.length,
      compactions,
      estimatedInputTokens: estimate(),
      amnesiaRereads: evictedSources.amnesiaRereads,
      evictedTurns,
      pinnedExchangeIds: pinned.size,
      bytesPerToken,
      cachedInputTokens,
      outputTokens,
    }),
  }
}
