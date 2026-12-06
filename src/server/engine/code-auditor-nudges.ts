/**
 * Code Auditor emission steering (pure helpers for `code-auditor-worker.ts`).
 *
 * The auditor's only output channel is `emit_blueprint`; a long run of read-only turns with no blueprint wastes the
 * white-box sink index the host already compiled. These helpers render (a) the `auditor_sink_hypotheses` entrypoint
 * lane, (b) the periodic dry-streak checkpoint nudge, and (c) the unread-hypothesis targets that back the one-shot
 * premature `complete()` refusal. Every rendered seed carries only `kind`, `operationKey` and `file:line` (zero source
 * text), and the nudge cadence is a checkpoint, never a turn cap.
 */
import {
  AUDITOR_DRY_STREAK_NUDGE_TURNS,
  AUDITOR_NUDGE_SEED_LIMIT,
  AUDITOR_REFUSAL_TARGET_LIMIT,
} from '../run-safety-budgets.ts'
import type { AppKnowledgeIndex } from './app-knowledge-index.ts'
import type { PromptLane } from './prompt-budget.ts'
import type { SwarmWorkerAction } from './swarm-worker.ts'

const normPath = (p: string): string => p.trim().replace(/^\.?\/+/, '')

/** Record the repo file a `read_source` (`path`) / `repo_search` (`file`) call inspected. */
export function recordAuditorReadFile(readFiles: Set<string>, action: SwarmWorkerAction): void {
  for (const key of ['path', 'file'] as const) {
    const value = action[key]
    if (typeof value === 'string' && value.trim()) readFiles.add(normPath(value))
  }
}

const wasRead = (readFiles: ReadonlySet<string>, file: string | undefined): boolean => {
  if (!file) return false
  const f = normPath(file)
  for (const r of readFiles) if (r === f || r.endsWith(`/${f}`) || f.endsWith(`/${r}`)) return true
  return false
}

const loc = (file: string, line: number): string => (line > 0 ? `${file}:${line}` : file)

/** `auditor_sink_hypotheses` lane: compiled route-bound sink hypotheses (omitted by the caller when empty). */
export function sinkHypothesisLane(knowledge: AppKnowledgeIndex): PromptLane {
  const items = knowledge.surface.sinkHypotheses.map(h => {
    // Unbound parameter names and request framing feed emit_blueprint's requestShape directly (zero source text).
    const framing = [
      h.unboundParams.length > 0 ? ` [unbound: ${h.unboundParams.join(', ')}]` : '',
      h.requestShapeHint ? ` [request shape: ${h.requestShapeHint}]` : '',
    ].join('')
    return (
      `sink-hypothesis ${h.kind} ${h.operationKey} @ ${loc(h.entrypointFile, h.entrypointLine)} -> ` +
      `${loc(h.file, h.line)} (oracle ${h.suggestedOracle}): ${h.summary}${framing}`
    )
  })
  return {
    id: 'auditor_sink_hypotheses',
    priority: 1,
    header: `## Route-bound sink hypotheses (Track 1 / Track 2 seeds) (${items.length})`,
    items,
    reach: 'repo_search kinds [sink_hypothesis]',
  }
}

interface AuditorSeed {
  readonly kind: string
  readonly operationKey: string
  readonly file: string
  readonly line: number
  readonly files: readonly string[]
}

const hypothesisSeeds = (knowledge: AppKnowledgeIndex): AuditorSeed[] =>
  knowledge.surface.sinkHypotheses.map(h => ({
    kind: h.kind,
    operationKey: h.operationKey,
    file: h.entrypointFile || h.file,
    line: h.entrypointFile ? h.entrypointLine : h.line,
    files: [h.entrypointFile, h.file].filter(Boolean),
  }))

/** Host-known Track 1 / Track 2 seeds, risk order: sink hypotheses, guard asymmetries, unverified role premises. */
function auditorSeeds(knowledge: AppKnowledgeIndex): AuditorSeed[] {
  const { surface } = knowledge
  return [
    ...hypothesisSeeds(knowledge),
    ...knowledge.entries
      .filter(e => e.kind === 'guard_asymmetry' && e.file)
      .map(e => ({
        kind: 'guard_asymmetry',
        operationKey: e.symbol ?? e.module ?? '',
        file: e.file!,
        line: e.line ?? 0,
        files: [e.file!],
      })),
    ...surface.rolePremises
      .filter(p => !p.hostVerified && p.file)
      .map(p => ({
        kind: 'role_premise',
        operationKey: p.operationKey,
        file: p.file,
        line: p.line,
        files: [p.file],
      })),
  ]
}

const renderSeed = (s: AuditorSeed): string =>
  `${s.kind} ${s.operationKey || '(unnamed)'} @ ${loc(s.file, s.line)}`

const unreadSeeds = (
  seeds: readonly AuditorSeed[],
  readFiles: ReadonlySet<string>,
): AuditorSeed[] => seeds.filter(s => !s.files.some(f => wasRead(readFiles, f)))

/**
 * Sink-hypothesis targets for the premature `complete()` refusal: non-empty only when hypotheses exist and NONE of
 * their entrypoint / sink files was read (top `AUDITOR_REFUSAL_TARGET_LIMIT` rendered; `overflow` counts the rest).
 */
export function unauditedHypothesisTargets(
  knowledge: AppKnowledgeIndex,
  readFiles: ReadonlySet<string>,
): { readonly total: number; readonly overflow: number; readonly reason: string } {
  const hyps = hypothesisSeeds(knowledge)
  if (hyps.length === 0 || hyps.some(s => s.files.some(f => wasRead(readFiles, f))))
    return { total: 0, overflow: 0, reason: '' }
  const targets = hyps.slice(0, AUDITOR_REFUSAL_TARGET_LIMIT).map(renderSeed)
  const overflow = hyps.length - targets.length
  const reason =
    `zero blueprints and none of the ${hyps.length} host sink hypotheses was read: audit ${targets.join('; ')}` +
    (overflow > 0 ? ` (…+${overflow} more via repo_search kinds [sink_hypothesis])` : '') +
    ' (read_source / repo_search) and emit_blueprint or call complete() again'
  return { total: hyps.length, overflow, reason }
}

/** True on the dry-streak checkpoint turns (every `AUDITOR_DRY_STREAK_NUDGE_TURNS` turns without a new blueprint). */
export const isDryStreakCheckpoint = (turnsSinceEmit: number): boolean =>
  turnsSinceEmit > 0 && turnsSinceEmit % AUDITOR_DRY_STREAK_NUDGE_TURNS === 0

/** Dry-streak checkpoint: nudge text plus the full unread-seed count it was rendered from (never silent truncation). */
export interface DryStreakNudge {
  readonly text: string
  readonly totalUnreadSeeds: number
  readonly truncated: boolean
}

/** Actionable emission checkpoint text (unread seeds cited only while zero blueprints were streamed). */
export function dryStreakNudge(
  knowledge: AppKnowledgeIndex,
  readFiles: ReadonlySet<string>,
  turnsSinceEmit: number,
  emitted: number,
): DryStreakNudge {
  if (emitted > 0)
    return {
      text:
        `Checkpoint: ${turnsSinceEmit} turns since your last blueprint (${emitted} streamed). Stream the next ` +
        'closed trace with emit_blueprint now, switch to the other audit track, or call complete() if both tracks ' +
        'are exhausted.',
      totalUnreadSeeds: 0,
      truncated: false,
    }
  const unread = unreadSeeds(auditorSeeds(knowledge), readFiles)
  const seeds = unread.slice(0, AUDITOR_NUDGE_SEED_LIMIT).map(renderSeed)
  const overflow = unread.length - seeds.length
  const text = [
    `Checkpoint: ${turnsSinceEmit} turns without streaming a single blueprint.`,
    seeds.length > 0
      ? `Unread host seeds: ${seeds.join('; ')}${overflow > 0 ? ` (…+${overflow} more via repo_search)` : ''}.`
      : '',
    'A confirmed Track 1 sibling guard gap (or a weak / missing role guard hypothesis) is already a complete ' +
      'blueprint: call emit_blueprint for it now. Use repo_search (kinds sink_hypothesis, guard_asymmetry, ' +
      'role_premise) instead of repeating grep_source.',
  ]
    .filter(Boolean)
    .join(' ')
  return {
    text,
    totalUnreadSeeds: unread.length,
    truncated: unread.length > AUDITOR_NUDGE_SEED_LIMIT,
  }
}
