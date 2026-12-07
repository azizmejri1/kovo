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
 *   - Pins four NON-evictable structured anchors across every fold (`LosslessAnchors`, rendered verbatim after the memo):
 *     active `captureId` / `hostExchangeId` / `scriptRunId` handles (`{ opKey, status, persona }`), active `setupVictim`
 *     handles, the last verify / prove rejection tuples (`{ opKey, failedStage, reasonCode }`, so a worker never
 *     resubmits a rejected shape after a fold), and a compact `read_source` digest (paths + line ranges).
 *   - Re-allows folded source calls in the branch stall guard (`forgetSourceCallSignatures`) and counts `amnesiaRereads`
 *     whenever a folded source-call signature is re-issued after the fold.
 *
 * Call order per turn: `messages()` -> provider request -> `observeTurnUsage(usage)` -> execute tools -> `push(...)`.
 */
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { BRANCH_COMPACTION_BUDGET } from '../run-safety-budgets.ts'
import {
  COMPACTOR_ANCHOR_SCAN_DEPTH,
  LOSSLESS_ANCHOR_CEILINGS,
} from '../core/budgets/run-safety-budgets-run-scale.ts'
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
import { operationShapeKey } from './swarm-unverified-guard.ts'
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

/** Seam event emitted on every fold that pinned at least one lossless anchor. */
export const LOSSLESS_ANCHOR_FOLD_EVENT = 'compactor.lossless_anchor_folds'
const ANCHOR_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/

/** An active citable wire handle (`captureId`, `hostExchangeId` / `exchangeId`, or `scriptRunId`). */
export interface LosslessHandleAnchor {
  readonly id: string
  readonly kind: 'capture' | 'exchange' | 'script'
  readonly opKey: string
  readonly status?: number
  readonly persona?: string
}

/** An active `ctx.setupVictim` handle (benign seeded victim entity). */
export interface LosslessVictimAnchor {
  readonly entityId: string
  readonly createExchangeId?: string
  readonly kind?: string
  readonly persona?: string
}

/** One verify / prove rejection: the exact shape a worker must not resubmit after a fold. */
export interface LosslessRejectionTuple {
  readonly opKey: string
  readonly failedStage: string
  readonly reasonCode: string
}

export interface LosslessReadFileAnchor {
  readonly path: string
  readonly ranges: readonly string[]
}

export interface LosslessAnchors {
  readonly handles: readonly LosslessHandleAnchor[]
  readonly victims: readonly LosslessVictimAnchor[]
  readonly rejections: readonly LosslessRejectionTuple[]
  readonly readFiles: readonly LosslessReadFileAnchor[]
  /** Anchors pushed out by the bounded LRU (counted, never silently dropped). */
  readonly evicted: number
  /** Object subtrees the anchor scan skipped past `COMPACTOR_ANCHOR_SCAN_DEPTH` (counted, never silent). */
  readonly depthTruncated: number
}

export interface LosslessAnchorLedger {
  observe(entries: readonly Option7TurnEntry[]): void
  /** `opKey` of a verify / prove call's cited trace (`*` when the trace names no host-known operation). */
  opKeyOf(
    args: Readonly<Record<string, unknown>>,
    result?: Readonly<Record<string, unknown>>,
  ): string
  snapshot(): LosslessAnchors
}

const strOf = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined
const idOf = (v: unknown): string | undefined => {
  const s = typeof v === 'number' && Number.isFinite(v) ? String(v) : strOf(v)
  return s && ANCHOR_ID_RE.test(s) ? s : undefined
}
const statusOf = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isInteger(v) && v >= 100 && v <= 599 ? v : undefined
const lastStr = (v: unknown): string | undefined =>
  Array.isArray(v) ? strOf([...v].reverse().find(x => typeof x === 'string')) : undefined

/** `origin METHOD /shape` of a wire node (concrete ids folded), or `undefined` without method + path. */
function nodeOpKey(
  node: Readonly<Record<string, unknown>>,
  args: Readonly<Record<string, unknown>>,
): string | undefined {
  const method = strOf(node.method) ?? strOf(args.method)
  const rawPath =
    strOf(node.path) ?? strOf(node.pathTemplate) ?? strOf(node.url) ?? strOf(args.path)
  if (!method || !rawPath) return undefined
  let origin = strOf(node.origin) ?? strOf(args.origin)
  let path = rawPath
  if (URL.canParse(rawPath)) {
    const u = new URL(rawPath)
    origin = u.origin
    path = u.pathname
  }
  const shape = operationShapeKey(method, path.split('?')[0]!.split('#')[0]! || '/')
  return origin ? `${origin.toLowerCase()} ${shape}` : shape
}

const lruSet = <K, V>(map: Map<K, V>, key: K, value: V, cap: number): number => {
  map.delete(key)
  map.set(key, value)
  let evicted = 0
  for (const k of map.keys()) {
    if (map.size <= cap) break
    map.delete(k)
    evicted += 1
  }
  return evicted
}

/** Append `range` (deduplicated); the oldest ranges past `cap` are dropped and COUNTED in `dropped`. */
function mergeRange(
  ranges: string[],
  range: string,
  cap: number,
): { readonly ranges: string[]; readonly dropped: number } {
  const next = [...ranges.filter(r => r !== range), range]
  const dropped = Math.max(0, next.length - cap)
  return { ranges: next.slice(dropped), dropped }
}

/** Bounded, non-evictable structured anchors maintained on EVERY pushed turn (rendered into every fold summary). */
export function createLosslessAnchorLedger(): LosslessAnchorLedger {
  const L = LOSSLESS_ANCHOR_CEILINGS
  const handles = new Map<string, LosslessHandleAnchor>()
  const victims = new Map<string, LosslessVictimAnchor>()
  const rejections = new Map<string, LosslessRejectionTuple>()
  const readFiles = new Map<string, string[]>()
  let evicted = 0
  let depthTruncated = 0

  const addHandle = (h: LosslessHandleAnchor): void => {
    evicted += lruSet(handles, h.id, h, L.handles)
  }
  const visit = (node: unknown, args: Readonly<Record<string, unknown>>, depth: number): void => {
    if (node === null || typeof node !== 'object') return
    if (depth > COMPACTOR_ANCHOR_SCAN_DEPTH) {
      depthTruncated += 1
      return
    }
    if (Array.isArray(node)) {
      for (const item of node) visit(item, args, depth + 1)
      return
    }
    const rec = node as Record<string, unknown>
    const opKey = nodeOpKey(rec, args) ?? '*'
    const status = statusOf(rec.status)
    const persona = strOf(rec.persona) ?? strOf(rec.principalId) ?? strOf(args.persona)
    const facts = { opKey, ...(status ? { status } : {}), ...(persona ? { persona } : {}) }
    const capture = idOf(rec.captureId)
    if (capture) addHandle({ id: capture, kind: 'capture', ...facts })
    const exchange = idOf(rec.hostExchangeId) ?? idOf(rec.exchangeId)
    if (exchange) addHandle({ id: exchange, kind: 'exchange', ...facts })
    const entityId = idOf(rec.entityId)
    if (entityId && (idOf(rec.createExchangeId) || rec.canary !== undefined)) {
      const createExchangeId = idOf(rec.createExchangeId)
      const kind = strOf(rec.kind)
      const victim: LosslessVictimAnchor = {
        entityId,
        ...(createExchangeId ? { createExchangeId } : {}),
        ...(kind ? { kind } : {}),
        ...(persona ? { persona } : {}),
      }
      evicted += lruSet(victims, `${kind ?? ''}|${entityId}`, victim, L.victims)
    }
    for (const value of Object.values(rec)) visit(value, args, depth + 1)
  }

  const ledger: LosslessAnchorLedger = {
    observe(entries) {
      for (const e of entries) {
        const args = isRecord(e.arguments) ? e.arguments : {}
        const parsed = safeJsonParse<unknown>(e.result, undefined)
        const result = isRecord(parsed) ? parsed : undefined
        if (e.tool === 'read_source') {
          const path = strOf(args.path) ?? strOf(args.file)
          if (path) {
            const start = typeof args.startLine === 'number' ? args.startLine : 1
            const end = typeof args.endLine === 'number' ? args.endLine : undefined
            const range = end !== undefined ? `${start}-${end}` : `${start}-`
            const merged = mergeRange(readFiles.get(path) ?? [], range, L.rangesPerFile)
            evicted += merged.dropped
            evicted += lruSet(readFiles, path, merged.ranges, L.readFiles)
          }
        }
        if (!result) continue
        visit(result, args, 0)
        const runId = idOf(result.scriptRunId)
        if (runId && Array.isArray(result.exchanges)) {
          const last = [...result.exchanges].reverse().find(isRecord)
          const opKey = last ? (nodeOpKey(last, args) ?? '*') : '*'
          addHandle({ id: runId, kind: 'script', opKey })
        }
        // Verdict-shaped results only (verify / prove tools carry `verified` / `confirmed`); tool-name agnostic.
        if (result.verified === false || result.confirmed === false) {
          const failedStage =
            strOf(result.failureCode) ??
            strOf(result.failedStage) ??
            strOf(result.error) ??
            'rejected'
          const reasonCode = strOf(result.rejectedBy) ?? strOf(result.errorCode) ?? failedStage
          const tuple = { opKey: ledger.opKeyOf(args, result), failedStage, reasonCode }
          const key = `${tuple.opKey}|${tuple.failedStage}|${tuple.reasonCode}`
          evicted += lruSet(rejections, key, tuple, L.rejections)
        }
      }
    },
    opKeyOf(args, result) {
      const np =
        result && isRecord(result.nonProgress) ? strOf(result.nonProgress.endpoint) : undefined
      if (np && np !== '*') return np
      const cited = [
        strOf(args.scriptRunId),
        strOf(args.terminalExchangeId),
        lastStr(args.attackerSteps),
        lastStr(args.exchangeIds),
        strOf(args.captureId),
      ]
      for (const id of cited) {
        const h = id ? handles.get(id) : undefined
        if (h && h.opKey !== '*') return h.opKey
      }
      const reproducer = Array.isArray(args.reproducer) ? args.reproducer : []
      const step = reproducer[reproducer.length - 1]
      return (isRecord(step) && nodeOpKey(step, {})) || '*'
    },
    snapshot: () => ({
      handles: [...handles.values()],
      victims: [...victims.values()],
      rejections: [...rejections.values()],
      readFiles: [...readFiles.entries()].map(([path, ranges]) => ({ path, ranges })),
      evicted,
      depthTruncated,
    }),
  }
  return ledger
}

/** Compact, model-visible rendering of the pinned anchors (empty sections omitted). */
export function renderLosslessAnchors(a: LosslessAnchors): string[] {
  const lines: string[] = []
  if (a.handles.length > 0) {
    const rows = a.handles.map(h =>
      [h.id, h.kind, h.opKey, h.status, h.persona && `as ${h.persona}`].filter(Boolean).join(' '),
    )
    lines.push(`Pinned handles (cite verbatim): ${rows.join('; ')}`)
  }
  if (a.victims.length > 0) {
    const rows = a.victims.map(v =>
      [
        v.kind,
        v.entityId,
        v.createExchangeId && `created by ${v.createExchangeId}`,
        v.persona && `as ${v.persona}`,
      ]
        .filter(Boolean)
        .join(' '),
    )
    lines.push(`Pinned setupVictim handles: ${rows.join('; ')}`)
  }
  if (a.rejections.length > 0) {
    const rows = a.rejections.map(r => `${r.opKey} -> ${r.failedStage} (${r.reasonCode})`)
    lines.push(`Rejected verify shapes (do NOT resubmit unchanged): ${rows.join('; ')}`)
  }
  if (a.readFiles.length > 0) {
    const rows = a.readFiles.map(f => `${f.path}:${f.ranges.join(',')}`)
    lines.push(`Source already read: ${rows.join('; ')}`)
  }
  return lines
}

/** Per-fold anchor counts (`compactor.lossless_anchor_folds` detail). */
export interface LosslessAnchorFoldCounts {
  readonly handles: number
  readonly victims: number
  readonly rejections: number
  readonly readFiles: number
  readonly evicted: number
  readonly depthTruncated: number
}

const anchorCounts = (a: LosslessAnchors): LosslessAnchorFoldCounts => ({
  handles: a.handles.length,
  victims: a.victims.length,
  rejections: a.rejections.length,
  readFiles: a.readFiles.length,
  evicted: a.evicted,
  depthTruncated: a.depthTruncated,
})

/** A fresh source-call budget a worker hands its compactor (folded signatures are re-allowed in it). */
export const createWorkerSourceBudget = (): SourceCallBudgetState => ({
  totalCalls: 0,
  repeats: new Map(),
  wireProgressResets: 0,
  stallRefusals: 0,
  compactionForgets: 0,
})

/**
 * Worker compactor seams shared by the swarm hunters and the Code Auditor: a compactor-owned source budget (fed by
 * `push()` from every source-tool call the worker loop pushes; folds forget evicted signatures in it), `<prefix>.folded` /
 * `<prefix>.amnesia_rereads` telemetry, and `compactor.lossless_anchor_folds` on every anchor-pinning fold.
 */
export function workerCompactorSeams(
  emit: (kind: string, detail: Readonly<Record<string, unknown>>) => void,
  prefix: string,
): Pick<ContextCompactorOptions, 'sourceBudget' | 'onFold' | 'onAmnesiaReread'> {
  return {
    sourceBudget: createWorkerSourceBudget(),
    onFold: ev => {
      emit(`${prefix}.folded`, { ...ev })
      const pinned =
        ev.anchors.handles + ev.anchors.victims + ev.anchors.rejections + ev.anchors.readFiles
      if (pinned > 0)
        emit(LOSSLESS_ANCHOR_FOLD_EVENT, { compactions: ev.compactions, pinned, ...ev.anchors })
    },
    onAmnesiaReread: () => emit(`${prefix}.amnesia_rereads`, {}),
  }
}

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
  /** Lossless anchors pinned into this fold's summary (never evicted by the summary budget). */
  readonly anchors: LosslessAnchorFoldCounts
}

export interface ContextTurnUsage {
  /** Provider-reported input tokens of the request just served (whole prompt, including the fixed prefix). */
  readonly actualInputTokens: number
  readonly actualOutputTokens?: number
  readonly cachedInputTokens?: number
  /** Provider-reported USD of the turn's served request(s) (per-worker spend metering, e.g. CAM mission USD share). */
  readonly costUsd?: number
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
  /** Source calls metered into the worker's `sourceBudget` (0 without one). */
  readonly sourceCalls: number
  /** Folded source-call signatures re-allowed in the worker's `sourceBudget`. */
  readonly compactionForgets: number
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
  /** The pinned lossless anchors (handles, victims, rejection tuples, read-file digest). */
  anchors(): LosslessAnchorLedger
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
  const anchors = createLosslessAnchorLedger()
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
    const pinnedAnchors = anchors.snapshot()
    if (summary) trackedBytes -= messageBytes(summary)
    summary = {
      role: 'user',
      content: [
        head,
        ...rendered.lines,
        ...renderLosslessAnchors(pinnedAnchors),
        ...(ledgerLine ? [ledgerLine] : []),
      ].join('\n'),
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
      anchors: anchorCounts(pinnedAnchors),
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
        const budget = options.sourceBudget
        if (budget && isSourceCallTool(e.tool)) {
          const sig = sourceCallSignature(e.tool, isRecord(e.arguments) ? e.arguments : {})
          budget.totalCalls += 1
          budget.repeats.set(sig, (budget.repeats.get(sig) ?? 0) + 1)
        }
      }
      anchors.observe(entries)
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
      sourceCalls: options.sourceBudget?.totalCalls ?? 0,
      compactionForgets: options.sourceBudget?.compactionForgets ?? 0,
    }),
    anchors: () => anchors,
  }
}
