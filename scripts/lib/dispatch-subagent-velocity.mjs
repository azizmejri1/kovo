/**
 * In-worker subagent velocity helpers for `scripts/dispatch-worker.mjs` (extracted to keep the
 * dispatcher under its size ratchet):
 *  - `SUBAGENT_PARALLELISM_LINES`: the In-Worktree Subagent Parallelism & Checkpointing block of
 *    the implement-mode Worker Velocity & Headroom preamble.
 *  - `createSubagentInvocationCounter()`: counts DISTINCT subagent invocations seen in Claude Code
 *    `stream-json` frames (root `Agent` / `Task` tool_use ids ∪ subagent `parent_tool_use_id` roots).
 */

/** Built-in tool names that launch a Claude Code subagent. */
export const SUBAGENT_TOOL_NAMES = Object.freeze(['Agent', 'Task'])

/** Fan-out thresholds referenced by the preamble (kept as constants so tests pin the copy). */
export const PARALLEL_FILE_THRESHOLD = 4
export const WIP_CHECKPOINT_FILE_THRESHOLD = 10
export const WIP_CHECKPOINT_MINUTES = 15

export const SUBAGENT_PARALLELISM_LINES = Object.freeze([
  '- In-worktree subagent parallelism & checkpointing:',
  `  - Whenever the task touches >= ${PARALLEL_FILE_THRESHOLD} files, deletes/renames a widely imported symbol or module, or has >= 2 ` +
    'independent implementation/test/debug clusters, fan out 2–4 parallel `Agent` calls in a SINGLE turn.',
  '  - Use built-in `Explore` subagents for parallel read-only caller/import/test mapping BEFORE editing, and `general-purpose` ' +
    'subagents for parallel edits across strictly disjoint file subsets (e.g. core wiring vs. legacy test migration batch A vs. ' +
    'batch B vs. new E2E test) or to diagnose >= 2 independent test failures concurrently.',
  '  - Safety: give each subagent an explicit, disjoint file list; subagents MUST NOT run `git add`, `git commit`, or ' +
    '`git checkout`. You (the root session) integrate, run `tsc --noEmit` + targeted tests + `sim-gate.sh`, and commit — ' +
    'no `index.lock` races or file clobbers.',
  `  - ${WIP_CHECKPOINT_MINUTES}-minute WIP checkpoint: on large refactors (>= ${WIP_CHECKPOINT_FILE_THRESHOLD} files), make a clean, ` +
    'compiling WIP commit once the core production files compile, BEFORE chasing cascading test migrations.',
])

function contentBlocks(frame) {
  const content = frame?.message?.content
  return Array.isArray(content) ? content : []
}

/**
 * Stateful counter. `observe(frame)` accepts one parsed stream-json frame; `count()` returns the
 * number of distinct subagent invocations (0 when none). An `Agent` tool_use id and the
 * `parent_tool_use_id` its subagent frames carry are the same id, so they dedupe.
 */
export function createSubagentInvocationCounter() {
  const ids = new Set()
  function observe(frame) {
    if (!frame || typeof frame !== 'object') return
    const parent = frame.parent_tool_use_id
    if (typeof parent === 'string' && parent.length > 0) ids.add(parent)
    if (frame.type !== 'assistant') return
    for (const block of contentBlocks(frame)) {
      if (
        block?.type === 'tool_use' &&
        SUBAGENT_TOOL_NAMES.includes(block.name) &&
        typeof block.id === 'string' &&
        block.id
      ) {
        ids.add(block.id)
      }
    }
  }
  return { observe, count: () => ids.size }
}
