/**
 * Conflict- and validation-reactive victim setup replay (bounded, fail-closed, zero word lists).
 *
 * A replayed victim create that the target rejects as a duplicate / invalid write (`409`, `400`, `422`, or a 2xx in-band
 * protocol error) is re-sent at most `WITNESS_REPLAY_RECOVERY_BUDGETS.maxSetupConflictRetriesPerRound` times:
 *   1. enum-seed rollback — a rejected lower-case enum seed slot rolls to the next `seedSlotCandidatesOf` slot;
 *   2. otherwise format-preserving salting of up to `maxMutatedSiblingSlotsPerRetry` client-authored sibling slots.
 * Rejected attempts are transmitted but never recorded (`transmit` before `record`), so the kernel transcript holds only
 * the winning create (or the final failure). Never retried: auth denial, `404`/`405`/`501`, `5xx`. What worked is
 * remembered across rounds (`SetupRecoveryMemo`) so the next round succeeds on its first send with a fresh nonce.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { VariantBinding } from '../../protocol/request-compiler.ts'
import { WITNESS_REPLAY_RECOVERY_BUDGETS } from '../../run-safety-budgets.ts'
import { isBindableCreateResponse } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  compileWith,
  record,
  stepCreds,
  transmit,
  type RoundCtx,
} from './trace-witness-round-io.ts'
import {
  fail,
  isFailure,
  type TracePlan,
  type TraceStep,
  type WitnessReplayFailure,
} from './trace-witness-plan.ts'
import {
  carriedRequestText,
  carriedValues,
  isClosedSetLeaf,
  seedSlotCandidatesOf,
} from './trace-witness-seed-slots.ts'
import {
  isRetryableSetupConflict,
  saltNonce,
  saltSlotValue,
  selectSiblingSaltSlots,
} from './trace-witness-unique-slots.ts'

type SetupResponse = Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>

/** A replayed victim setup that did not land (non-bindable status or protocol error envelope) cannot anchor a round. */
export function victimSetupFailure(s: TraceStep, fact: SetupResponse): WitnessReplayFailure | null {
  const status = fact.status ?? 0
  const body = fact.rawResponseBody !== null ? { body: fact.rawResponseBody } : {}
  const res = { status, headers: fact.responseHeaders, ...body }
  if (
    isBindableCreateResponse(status, fact.responseHeaders) &&
    decodeProtocolResponse(s.tpl.decoded, res).outcome === 'ok'
  )
    return null
  const msg = `replayed victim setup ${s.tpl.operationKey} returned HTTP ${status}: no fresh victim entity to target`
  return fail('victim_setup_failed', msg, s.tpl.operationKey)
}

const counter = (ctx: RoundCtx, name: string) =>
  ctx.input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: `verify.witness_replay.${name}`,
    oracleId: ctx.input.oracle ?? 'witness_replay',
  })

const personaEmailsOf = (ctx: RoundCtx): Set<string> =>
  new Set(
    [...ctx.input.personas.values()]
      .map(p => (p.loginConfig?.email ?? '').trim().toLowerCase())
      .filter(Boolean),
  )

/**
 * Replay the plan's anchor setup step with bounded recovery; returns the recorded winning (or final failing) fact.
 * `idBindings` are the round's id rebindings for the step (never salted).
 */
export async function replaySetupWithRecovery(
  ctx: RoundCtx,
  plan: TracePlan,
  s: TraceStep,
  victimCanary: string,
  idBindings: (extra: readonly VariantBinding[]) => VariantBinding[],
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const key = s.fact.exchangeId
  const memo = ctx.recovery
  const override = memo.seedOverrides.get(key)
  let seedPaths: readonly string[] = override ? [override] : (plan.seedSlots.get(s) ?? [])
  let saltPaths = memo.uniqueSlots.get(key) ?? []
  const triedSeeds = new Set(seedPaths)
  const creds = stepCreds(plan, s, s.persona)
  for (let attempt = 0; ; attempt += 1) {
    const nonce = saltNonce()
    const leafOf = (p: string) => s.tpl.tree.leaves.find(l => l.path === p)
    const salts = saltPaths.flatMap(p => {
      const leaf = leafOf(p)
      return leaf ? [{ slotPath: p, value: saltSlotValue(String(leaf.value), nonce) }] : []
    })
    const seeds = seedPaths.map(slotPath => ({ slotPath, value: victimCanary }))
    const bindings = idBindings([...seeds, ...salts])
    const sent = await transmit(ctx, compileWith(s.tpl, bindings), s.persona, creds)
    if (isFailure(sent)) return sent
    const res: SetupResponse = {
      status: sent.res.status,
      responseHeaders: sent.res.headers ?? {},
      rawResponseBody: sent.res.bodyText ?? null,
    }
    const landed = !victimSetupFailure(s, res)
    if (landed || !isRetryableSetupConflict(s, res)) return record(ctx, sent, s.persona)
    if (attempt >= WITNESS_REPLAY_RECOVERY_BUDGETS.maxSetupConflictRetriesPerRound) {
      counter(ctx, 'setup_conflict_retry_exhausted')
      return record(ctx, sent, s.persona)
    }
    const seedLeaf = seedPaths.length === 1 ? leafOf(seedPaths[0]!) : undefined
    const nextSeed =
      res.status !== 409 && seedLeaf && isClosedSetLeaf(seedLeaf)
        ? seedSlotCandidatesOf(
            s,
            carriedRequestText([plan.terminal, ...plan.hops]),
            plan.terminal.fact.rawResponseBody ?? '',
            ctx.input.sourceLog,
          ).find(c => !triedSeeds.has(c.slotPath) && !saltPaths.includes(c.slotPath))
        : undefined
    if (nextSeed) {
      seedPaths = [nextSeed.slotPath]
      triedSeeds.add(nextSeed.slotPath)
      memo.seedOverrides.set(key, nextSeed.slotPath)
      continue
    }
    const pick = selectSiblingSaltSlots({
      step: s,
      excludePaths: new Set([
        ...seedPaths,
        ...bindings.flatMap(b => (b.slotPath ? [b.slotPath] : [])),
      ]),
      carried: carriedValues([plan.terminal, ...plan.hops]),
      log: ctx.input.sourceLog,
      personaEmails: personaEmailsOf(ctx),
      errorBody: res.rawResponseBody ?? '',
      maxSlots: WITNESS_REPLAY_RECOVERY_BUDGETS.maxMutatedSiblingSlotsPerRetry,
    })
    if (pick.capped) counter(ctx, 'setup_conflict_slot_cap_hit')
    const fresh = pick.slotPaths.filter(p => !saltPaths.includes(p))
    if (fresh.length === 0) {
      if (attempt > 0) counter(ctx, 'setup_conflict_retry_exhausted')
      return record(ctx, sent, s.persona)
    }
    saltPaths = [...saltPaths, ...fresh]
    memo.uniqueSlots.set(key, saltPaths)
  }
}
