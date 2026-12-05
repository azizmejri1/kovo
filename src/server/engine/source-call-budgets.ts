/**
 * Canonical source-tool classification and signature helper used by `working-set-memo.ts` and
 * `context-compactor.ts`, plus the evicted-signature ledger behind `amnesiaRereads`.
 */

/** Canonical source-call tool classification (single source of truth for every source-guard site). */
export const SOURCE_CALL_TOOLS: ReadonlySet<string> = new Set([
  'read_source',
  'grep_source',
  'repo_bash',
  'code_graph',
])

/** True when `tool` is a white-box source tool. */
export function isSourceCallTool(tool: string): boolean {
  return SOURCE_CALL_TOOLS.has(tool)
}

export interface SourceCallBudgetState {
  totalCalls: number
  readonly repeats: Map<string, number>
  wireProgressResets: number
  stallRefusals: number
  compactionForgets: number
}

/** Canonical, order-independent signature of one source-tool call (tool + sorted primitive arguments). */
export function sourceCallSignature(tool: string, args: Readonly<Record<string, unknown>>): string {
  const keys = Object.keys(args).filter(k => k !== 'tool' && k !== 'callId').sort()
  const parts = keys.map(k => {
    const v = args[k]
    const text = typeof v === 'string' ? v.trim().replace(/\s+/g, ' ') : JSON.stringify(v ?? null)
    return `${k}=${text}`
  })
  return `${tool}|${parts.join('&')}`
}

/** Re-allow source calls whose results compaction folded out of the branch context; returns how many were forgotten. */
export function forgetSourceCallSignatures(
  state: SourceCallBudgetState,
  signatures: Iterable<string>,
): number {
  let forgotten = 0
  for (const signature of signatures) if (state.repeats.delete(signature)) forgotten += 1
  state.compactionForgets += forgotten
  return forgotten
}

/**
 * Signatures of source calls whose results a context fold evicted from the model-visible window. Re-issuing one of them
 * after the fold is an `amnesiaReread` (the model forgot it already audited that location); each re-issue is counted once
 * and the signature leaves the ledger (it is visible again until a later fold evicts it anew).
 */
export interface EvictedSourceSignatures {
  readonly signatures: Set<string>
  amnesiaRereads: number
}

export function createEvictedSourceSignatures(): EvictedSourceSignatures {
  return { signatures: new Set(), amnesiaRereads: 0 }
}

/** Record evicted source-call signatures; returns how many were newly tracked. */
export function recordEvictedSourceSignatures(
  ledger: EvictedSourceSignatures,
  signatures: Iterable<string>,
): number {
  let added = 0
  for (const signature of signatures) {
    if (ledger.signatures.has(signature)) continue
    ledger.signatures.add(signature)
    added += 1
  }
  return added
}

/** Note one issued call: returns its signature when it re-reads an evicted source location (counted), else null. */
export function noteSourceCallReissue(
  ledger: EvictedSourceSignatures,
  tool: string,
  args: Readonly<Record<string, unknown>>,
): string | null {
  if (!isSourceCallTool(tool)) return null
  const signature = sourceCallSignature(tool, args)
  if (!ledger.signatures.delete(signature)) return null
  ledger.amnesiaRereads += 1
  return signature
}
