/**
 * Inverted-terminal re-plan for witness replay (pure, zero transport).
 *
 * Live class (label-studio / chatwoot / grafana `victim_seed_slot_missing`): the investigator cites the VICTIM's own
 * after-readback as the terminal (`victim create → victim read → attacker write → *victim read`). The planner then
 * resolves the attacker's write as the "victim setup", whose body has no free-text slot, and fails with a seed miss.
 *
 * On that seed miss only, the host re-plans the same cited exchanges with the attacker write as the terminal when the
 * shape is unambiguous: the cited terminal is a read, no attacker hops were cited, and the latest earlier 2xx write by
 * another persona references an id (a response leaf under an id key, absent from the create request) that a 2xx write
 * of the terminal's persona minted before it. The victim reads stay cited, so they are the replay's readbacks; the
 * untouched confirmation kernel still settles the re-planned witness. Otherwise the original seed miss is returned.
 */
import type { JsonLeafWalk, ReplayTraceInput, TracePlan, TraceStep } from './trace-witness-plan.ts'
import type { WitnessReplayFailure, WitnessReplayFailureCode } from './trace-witness-plan.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { seedSlotMissingDetail, slotKey } from './trace-witness-seed-slots.ts'

export interface SeedMissContext {
  readonly input: ReplayTraceInput
  readonly steps: readonly TraceStep[]
  readonly terminal: TraceStep
  readonly hops: readonly TraceStep[]
  readonly setup: readonly TraceStep[]
  readonly carried: string
}

/** Planner primitives injected by `trace-witness-plan.ts` (no runtime import cycle). */
export interface SeedMissDeps {
  readonly planTrace: (input: ReplayTraceInput) => TracePlan | WitnessReplayFailure
  readonly fail: (
    code: WitnessReplayFailureCode,
    detail: string,
    key: string,
  ) => WitnessReplayFailure
  readonly jsonLeaves: (
    raw: string | null,
    headers: Readonly<Record<string, string>>,
  ) => JsonLeafWalk
}

const ALNUM_RE = /[A-Za-z0-9]/
const isOk = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300
const isWrite = (s: TraceStep): boolean => !s.tpl.decoded.isReadOperation && isOk(s)
const requestText = (s: TraceStep): string =>
  `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}`

/** `v` occurs in `text` as a whole token (not inside a longer alphanumeric run: `16` never matches `v16` / `160`). */
function hasToken(text: string, v: string): boolean {
  for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + 1)) {
    const before = text[i - 1] ?? ''
    const after = text[i + v.length] ?? ''
    if (!ALNUM_RE.test(before) && !ALNUM_RE.test(after)) return true
  }
  return false
}

/** Ids a write minted: response leaves under an id key (`id`, `uid`, `teamId`) the request never carried. */
function mintedIds(s: TraceStep, deps: SeedMissDeps): string[] {
  const sent = requestText(s)
  const leaves = deps.jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves
  return [...leaves]
    .filter(([path, v]) => v.trim() !== '' && baselineIdKeyKind(slotKey(path)) !== null)
    .map(([, v]) => v)
    .filter(v => !hasToken(sent, v))
}

/**
 * The attacker write an inverted cited terminal (victim readback) should have been, else `null`: both the write and the
 * cited read reference one id a 2xx write of the reading persona minted before the attacker wrote.
 */
export function invertedTerminalWrite(ctx: SeedMissContext, deps: SeedMissDeps): TraceStep | null {
  const { input, steps, terminal, hops } = ctx
  if (!terminal.tpl.decoded.isReadOperation || hops.length > 0) return null
  if ((input.attackerSteps?.length ?? 0) > 0) return null
  const before = steps.filter(s => s.fact.seq < terminal.fact.seq)
  const write = [...before].reverse().find(s => s.persona !== terminal.persona && isWrite(s))
  if (!write) return null
  const victimWrites = before.filter(
    s => s.persona === terminal.persona && s.fact.seq < write.fact.seq && isWrite(s),
  )
  const [sent, read] = [requestText(write), requestText(terminal)]
  const ids = victimWrites.flatMap(v => mintedIds(v, deps))
  return ids.some(v => hasToken(sent, v) && hasToken(read, v)) ? write : null
}

/**
 * `victim_seed_slot_missing` settlement: re-plan an inverted cited terminal on its attacker write (that plan, its victim
 * readback defaulting to the cited victim read; or its failure prefixed with the re-plan), else the per-slot seed-miss
 * detail of the resolved setup.
 */
export function settleSeedMiss(
  ctx: SeedMissContext,
  deps: SeedMissDeps,
): TracePlan | WitnessReplayFailure {
  const key = ctx.terminal.tpl.operationKey
  const write = invertedTerminalWrite(ctx, deps)
  if (write) {
    const replanned = deps.planTrace({ ...ctx.input, terminalExchangeId: write.fact.exchangeId })
    if ((replanned as WitnessReplayFailure).ok !== false) {
      const plan = replanned as TracePlan
      const seedPlan = plan.seedSlots.size > 0 && plan.victimPersona === ctx.terminal.persona
      return plan.readback || !seedPlan ? plan : { ...plan, readback: ctx.terminal }
    }
    const f = replanned as WitnessReplayFailure
    const note = `cited terminal is ${ctx.terminal.persona}'s readback; re-planned on attacker write ${write.tpl.operationKey}: `
    return deps.fail(f.failureCode, `${note}${f.detail}`, f.offendingKey ?? key)
  }
  const detail = seedSlotMissingDetail(ctx.setup, ctx.carried, ctx.input.sourceLog)
  return deps.fail('victim_seed_slot_missing', detail, key)
}
