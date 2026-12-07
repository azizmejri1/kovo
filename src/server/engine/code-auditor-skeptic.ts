/**
 * Gate B of blueprint admission: a stateless, 1-turn fresh Flash skeptic (~$0.002 per candidate).
 *
 * The skeptic sees ONLY jailed source slices (`readJailedSourceWindow`, total `<= sliceBudgetBytes`, registered in
 * `CODE_AUDITOR_SKEPTIC_BOUNDS`) around the auditor's cited `traceChain` and `guardChain` locations (locations the budget
 * could not show are counted as `omittedLocations`, never silently dropped), and is asked to FALSIFY the claim by citing one
 * all-path dominating guard, predicate, or sanitizer line. A refutation counts only when its `counterLine` is a line
 * it was actually shown (anti-hallucination: an uncited or out-of-slice refutation admits). Any LLM timeout, error,
 * or unparseable answer fails safe to `admit` (`failSafe: true`): the live kernel still decides every finding, so the
 * skeptic can only shed noise, never suppress a lead on its own failure.
 */
import { CODE_AUDITOR_SKEPTIC_BOUNDS } from '../core/budgets/run-safety-budgets-swarm.ts'
import { readJailedSourceWindow } from './source-tools.ts'
import { swarmErrorText } from './swarm-blackboard.ts'

export interface SkepticLocation {
  readonly file: string
  readonly line: number
}

export interface SkepticClaim {
  readonly vulnClass: string
  readonly sinkFile: string
  readonly sinkLine?: number
  readonly traceChain: readonly SkepticLocation[]
  readonly guardChain?: readonly SkepticLocation[]
  readonly rationale?: string
}

export interface SkepticLlmRequest {
  readonly system: string
  readonly user: string
  readonly maxOutputTokens: number
  readonly signal: AbortSignal
}

/** Minimal 1-turn completion port (a fresh session per call; no tools, no history). */
export interface SkepticLlmPort {
  complete(req: SkepticLlmRequest): Promise<{ readonly text: string; readonly costUsd?: number }>
}

export interface SkepticDecision {
  readonly decision: 'admit' | 'refute'
  readonly reason: string
  readonly counterLine?: SkepticLocation
  readonly failSafe?: true
  readonly costUsd: number
  readonly sliceBytes: number
  /** Cited locations the slice budget could not show (budget exhausted or the window overran what was left). */
  readonly omittedLocations: number
}

export const CODE_AUDITOR_SKEPTIC_SYSTEM: string =
  'You are a skeptical reviewer in an authorized defensive code audit. You get one claim that a code path is ' +
  'reachable without an effective check, plus the only source slices you may use. Try to FALSIFY it: find one ' +
  'check, predicate, or sanitizer that dominates EVERY path from the entry to the sink and neutralizes the claim. ' +
  'If you find one, answer refute and cite its exact file:line from the slices. If no slice shows such a dominating ' +
  'check, answer admit. Answer with one JSON object only: ' +
  '{"decision":"admit"|"refute","counterLine":"<file>:<line>","reason":"<one sentence>"}.'

interface Slice {
  readonly file: string
  readonly startLine: number
  readonly endLine: number
  readonly content: string
}

/** Jailed slices around every cited location (deduped, budgeted; unreadable locations are skipped, cut ones counted). */
function collectSkepticSlices(repoDir: string, claim: SkepticClaim) {
  const b = CODE_AUDITOR_SKEPTIC_BOUNDS
  const locs: SkepticLocation[] = [
    ...(claim.guardChain ?? []),
    ...claim.traceChain,
    ...(claim.sinkLine ? [{ file: claim.sinkFile, line: claim.sinkLine }] : []),
  ]
  const slices: Slice[] = []
  let used = 0,
    omitted = 0
  const covered = (l: SkepticLocation) =>
    slices.some(s => s.file === l.file && l.line >= s.startLine && l.line <= s.endLine)
  for (const loc of locs) {
    if (!loc.file || !Number.isInteger(loc.line) || loc.line < 1 || covered(loc)) continue
    const remaining = b.sliceBudgetBytes - used
    if (remaining <= 0) {
      omitted += 1
      continue
    }
    const read = readJailedSourceWindow(repoDir, loc.file, {
      startLine: Math.max(1, loc.line - b.sliceRadiusLines),
      endLine: loc.line + b.sliceRadiusLines,
      maxContentBytes: remaining,
    })
    if (!read.ok) continue
    const bytes = Buffer.byteLength(read.content, 'utf8')
    if (bytes > remaining) {
      omitted += 1
      continue
    }
    used += bytes
    slices.push({
      file: read.relPath,
      startLine: read.startLine,
      endLine: read.endLine,
      content: read.content,
    })
  }
  return { slices, omitted }
}

function renderSkepticUser(claim: SkepticClaim, slices: readonly Slice[]): string {
  const at = (l: SkepticLocation) => `${l.file}:${l.line}`
  return [
    `Claim: ${claim.vulnClass} at ${claim.sinkFile}${claim.sinkLine ? `:${claim.sinkLine}` : ''}.`,
    claim.rationale ? `Auditor rationale: ${claim.rationale}` : '',
    `Trace: ${claim.traceChain.map(at).join(' -> ') || '(none)'}`,
    `Cited checks: ${(claim.guardChain ?? []).map(at).join(', ') || '(none)'}`,
    ...slices.map(s => `--- ${s.file} lines ${s.startLine}-${s.endLine} ---\n${s.content}`),
  ]
    .filter(Boolean)
    .join('\n')
}

const parseLocation = (raw: unknown): SkepticLocation | undefined => {
  if (typeof raw !== 'string') return undefined
  const m = /^(.+):(\d+)$/.exec(raw.trim())
  return m ? { file: m[1]!.trim().replace(/^\.\//, ''), line: Number(m[2]) } : undefined
}

/** First JSON object in the answer (models may wrap it in prose or a fence). */
function parseAnswer(text: string): Record<string, unknown> | undefined {
  const open = text.indexOf('{')
  const close = text.lastIndexOf('}')
  if (open < 0 || close <= open) return undefined
  try {
    const parsed: unknown = JSON.parse(text.slice(open, close + 1))
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : undefined
  } catch {
    return undefined
  }
}

type SliceStats = Pick<SkepticDecision, 'sliceBytes' | 'omittedLocations'>
const admitFailSafe = (reason: string, costUsd: number, stats: SliceStats): SkepticDecision => ({
  decision: 'admit',
  reason,
  failSafe: true,
  costUsd,
  ...stats,
})

/** Run Gate B on one candidate. Never throws. */
export async function runFlashSkeptic(
  claim: SkepticClaim,
  deps: { readonly repoDir: string; readonly llm: SkepticLlmPort; readonly timeoutMs?: number },
): Promise<SkepticDecision> {
  const b = CODE_AUDITOR_SKEPTIC_BOUNDS
  const { slices, omitted } = collectSkepticSlices(deps.repoDir, claim)
  const sliceBytes = slices.reduce((n, s) => n + Buffer.byteLength(s.content, 'utf8'), 0)
  const stats: SliceStats = { sliceBytes, omittedLocations: omitted }
  if (slices.length === 0)
    return admitFailSafe('no readable source slice for the cited chain', 0, stats)
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), deps.timeoutMs ?? b.timeoutMs)
  timer.unref?.()
  let text: string
  let costUsd = 0
  try {
    const timeout = new Promise<never>((_, reject) =>
      controller.signal.addEventListener('abort', () => reject(new Error('skeptic timeout')), {
        once: true,
      }),
    )
    const answer = await Promise.race([
      deps.llm.complete({
        system: CODE_AUDITOR_SKEPTIC_SYSTEM,
        user: renderSkepticUser(claim, slices),
        maxOutputTokens: b.maxOutputTokens,
        signal: controller.signal,
      }),
      timeout,
    ])
    text = answer.text
    costUsd = Math.max(0, answer.costUsd ?? 0)
  } catch (err) {
    const why = controller.signal.aborted ? 'timeout' : 'error'
    return admitFailSafe(`skeptic ${why}: ${swarmErrorText(err, b.errorChars)}`, 0, stats)
  } finally {
    clearTimeout(timer)
  }
  const parsed = parseAnswer(text)
  if (!parsed) return admitFailSafe('unparseable skeptic answer', costUsd, stats)
  const reason =
    typeof parsed.reason === 'string' ? parsed.reason.trim().slice(0, b.reasonChars) : ''
  if (parsed.decision !== 'refute') return { decision: 'admit', reason, costUsd, ...stats }
  const counter = parseLocation(parsed.counterLine)
  const shown =
    counter &&
    slices.some(
      s => s.file === counter.file && counter.line >= s.startLine && counter.line <= s.endLine,
    )
  if (!counter || !shown) {
    return admitFailSafe('refutation cited no line from the provided slices', costUsd, stats)
  }
  return { decision: 'refute', reason, counterLine: counter, costUsd, ...stats }
}
