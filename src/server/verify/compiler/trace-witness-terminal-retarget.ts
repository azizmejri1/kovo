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
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import type {
  JsonLeafWalk,
  ReplayTraceInput,
  TracePlan,
  TraceStep,
  WitnessReplayFailure,
  WitnessReplayFailureCode,
} from './trace-witness-plan.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import {
  hasFreeTextBodySlot,
  hasToken,
  isPatchableLeaf,
  seedSlotMissingDetail,
} from './trace-witness-seed-slots.ts'
import { slotPropertyKey } from './trace-witness-slot-key.ts'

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
  readonly templateOf: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate
}

const isOk = (s: TraceStep): boolean =>
  s.fact.status !== null && s.fact.status >= 200 && s.fact.status < 300
const isWrite = (s: TraceStep): boolean => !s.tpl.decoded.isReadOperation && isOk(s)
const requestText = (s: TraceStep): string =>
  `${s.fact.pathAndQuery}\n${s.fact.rawRequestBody ?? ''}`

/** Ids a write minted: response leaves under an id key (`id`, `uid`, `teamId`) the request never carried. */
function mintedIds(s: TraceStep, deps: SeedMissDeps): string[] {
  const sent = requestText(s)
  const leaves = deps.jsonLeaves(s.fact.rawResponseBody, s.fact.responseHeaders).leaves
  return [...leaves]
    .filter(([path, v]) => v.trim() !== '' && baselineIdKeyKind(slotPropertyKey(path)) !== null)
    .map(([, v]) => v)
    .filter(v => !hasToken(sent, v))
}

function isReadLikeTerminal(
  terminal: TraceStep,
  before: readonly TraceStep[],
  deps: SeedMissDeps,
): boolean {
  if (terminal.tpl.decoded.isReadOperation) return true
  if (terminal.tpl.decoded.transport !== 'next-action' || !isOk(terminal)) return false
  if (hasFreeTextBodySlot(terminal.tpl)) return false
  if (deps.jsonLeaves(terminal.fact.rawResponseBody, terminal.fact.responseHeaders).leaves.size > 0)
    return true
  return before.some(
    s =>
      s.persona === terminal.persona && s.tpl.operationKey === terminal.tpl.operationKey && isOk(s),
  )
}

function collectVictimWrites(
  ctx: SeedMissContext,
  before: readonly TraceStep[],
  writeSeq: number,
  deps: SeedMissDeps,
): TraceStep[] {
  const citedIds = new Set(ctx.steps.map(s => s.fact.exchangeId))
  const out: TraceStep[] = before.filter(
    s => s.persona === ctx.terminal.persona && s.fact.seq < writeSeq && isWrite(s),
  )
  for (const f of ctx.input.sourceLog.orderedExchanges()) {
    if (f.seq >= writeSeq) break
    if (f.actor !== ctx.terminal.persona || citedIds.has(f.exchangeId)) continue
    if (f.status === null || f.status < 200 || f.status >= 300) continue
    const step: TraceStep = { fact: f, persona: ctx.terminal.persona, tpl: deps.templateOf(f) }
    if (isWrite(step)) out.push(step)
  }
  return out
}

/**
 * The attacker write an inverted cited terminal (victim readback) should have been, else `null`: both the write and the
 * cited read (or its response / cited prior read on the same concrete readback) reference one id a 2xx write of the
 * reading persona minted before the attacker wrote. When `extraSetupIds` is provided, any uncited `sourceLog` victim
 * parent writes that minted a matched id are appended for inclusion in the re-planned trace.
 */
export function invertedTerminalWrite(
  ctx: SeedMissContext,
  deps: SeedMissDeps,
  extraSetupIds?: string[],
): TraceStep | null {
  const { input, steps, terminal, hops } = ctx
  if (hops.length > 0 || (input.attackerSteps?.length ?? 0) > 0) return null
  const before = steps.filter(s => s.fact.seq < terminal.fact.seq)
  if (!isReadLikeTerminal(terminal, before, deps)) return null
  const write = [...before].reverse().find(s => s.persona !== terminal.persona && isWrite(s))
  if (!write) return null
  const victimWrites = collectVictimWrites(ctx, before, write.fact.seq, deps)
  const [sent, read] = [requestText(write), requestText(terminal)]
  const termResp = terminal.fact.rawResponseBody ?? ''
  const citedIds = new Set(steps.map(s => s.fact.exchangeId))
  const priorSameReads: TraceStep[] = before.filter(
    s =>
      s.persona === terminal.persona &&
      isOk(s) &&
      s.tpl.operationKey === terminal.tpl.operationKey &&
      s.fact.pathAndQuery === terminal.fact.pathAndQuery &&
      (s.fact.rawRequestBody ?? '') === (terminal.fact.rawRequestBody ?? ''),
  )
  for (const f of input.sourceLog.orderedExchanges()) {
    if (f.seq >= write.fact.seq) break
    if (f.actor !== terminal.persona || citedIds.has(f.exchangeId)) continue
    if (f.status === null || f.status < 200 || f.status >= 300) continue
    if (
      f.pathAndQuery !== terminal.fact.pathAndQuery ||
      (f.rawRequestBody ?? '') !== (terminal.fact.rawRequestBody ?? '')
    )
      continue
    const tpl = deps.templateOf(f)
    if (tpl.operationKey === terminal.tpl.operationKey)
      priorSameReads.push({ fact: f, persona: terminal.persona, tpl })
  }
  const readMentions = (v: string): boolean =>
    hasToken(read, v) ||
    hasToken(termResp, v) ||
    priorSameReads.some(r => hasToken(r.fact.rawResponseBody ?? '', v))
  const victimTenant = (input.personas.get(terminal.persona)?.tenantRef ?? '').trim().toLowerCase()
  const attackerTenant = (input.personas.get(write.persona)?.tenantRef ?? '').trim().toLowerCase()
  let matched = false
  for (const vw of victimWrites) {
    const vwMinted = mintedIds(vw, deps)
    const directHit = vwMinted.some(v => hasToken(sent, v) && readMentions(v))
    let parentHit = false
    if (!directHit && vwMinted.length > 0) {
      const vwCarryRefs = vw.tpl.tree.leaves
        .filter(l => isPatchableLeaf(l) && isEntityRefSlotValue(l))
        .map(l => String(l.value))
        .filter(v => {
          const lc = v.toLowerCase()
          return lc !== victimTenant && lc !== attackerTenant
        })
      parentHit = vwCarryRefs.some(
        parentId =>
          hasToken(sent, parentId) &&
          ((vwMinted.some(readMentions) && readMentions(parentId)) ||
            (citedIds.has(vw.fact.exchangeId) && hasToken(read, parentId))),
      )
    }
    if (!directHit && !parentHit) continue
    matched = true
    if (
      extraSetupIds &&
      !citedIds.has(vw.fact.exchangeId) &&
      !extraSetupIds.includes(vw.fact.exchangeId)
    )
      extraSetupIds.push(vw.fact.exchangeId)
  }
  return matched ? write : null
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
  const extraSetupIds: string[] = []
  const write = invertedTerminalWrite(ctx, deps, extraSetupIds)
  if (write) {
    // Every matched uncited parent write rides along; the planner's own cited-exchange ceiling fails loudly if exceeded.
    const exchangeIds = [...extraSetupIds, ...ctx.input.exchangeIds]
    const replanned = deps.planTrace({
      ...ctx.input,
      exchangeIds,
      terminalExchangeId: write.fact.exchangeId,
    })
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
