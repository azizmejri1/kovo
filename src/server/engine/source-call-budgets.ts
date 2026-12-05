/**
 * Canonical source-tool classification and signature helper used by `working-set-memo.ts` and
 * `branch-compaction.ts`.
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
