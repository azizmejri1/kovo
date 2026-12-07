/**
 * Fail-closed `RSC: 1` readback upgrade for Next.js Server Action witnesses whose only readback is the action page's
 * same-path `text/html` GET (App Router pages expose created / deleted entities only through the Server Component).
 *
 * The first readback of a round is re-sent with `RSC: 1` + `Accept: text/x-component` and accepted only when the
 * response is 2xx `text/x-component` AND `projectRscFlightProps` yields component props; the same upgraded frame is
 * then latched for every later readback of the round, so the before/after pair targets one concrete frame. Anything
 * else emits `verify.witness_replay.rsc_readback_upgrade_rejected` and fails closed (`readback_unavailable`), never
 * silently downgrading to HTML.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { CompileVariantResult } from '../../protocol/request-compiler.ts'
import { WITNESS_REPLAY_RECOVERY_BUDGETS } from '../../run-safety-budgets.ts'
import { projectRscFlightProps } from '../inline/rsc-flight-projection.ts'
import { isHtmlStep } from './trace-witness-modes.ts'
import { isSynthesizedRscReadback } from './trace-witness-rsc-anchor.ts'
import {
  fail,
  isFailure,
  type HopCredentialBinding,
  type TracePlan,
  type WitnessReplayFailure,
} from './trace-witness-plan.ts'
import { record, send, transmit, type RoundCtx } from './trace-witness-round-io.ts'

const FLIGHT_MEDIA_RE = /^text\/x-component\s*(?:;|$)/i

/**
 * True when this plan's readback must be re-read as RSC Flight: Mode 3 flag, a Server Action HTML page readback, or a
 * host-synthesized victim-scoped page readback (`synthesizeVictimRscReadback`, no recorded page `GET`).
 */
export function needsRscReadbackUpgrade(plan: TracePlan): boolean {
  if (plan.secondaryFk) return plan.secondaryFk.requiresRscUpgrade
  return Boolean(
    plan.readback &&
    plan.terminal.tpl.decoded.transport === 'next-action' &&
    (isHtmlStep(plan.readback) || isSynthesizedRscReadback(plan.readback)),
  )
}

function upgradedFrame(frame: CompileVariantResult): CompileVariantResult {
  if (!frame.ok) return frame
  const kept = Object.entries(frame.request.headers).filter(([k]) => {
    const lc = k.trim().toLowerCase()
    return lc !== 'rsc' && lc !== 'accept'
  })
  const headers = { ...Object.fromEntries(kept), rsc: '1', accept: 'text/x-component' }
  return { ...frame, request: { ...frame.request, headers } }
}

/** Per-round upgrade state: the first readback probes (bounded), later readbacks reuse the latched frame. */
export interface RscReadbackLatch {
  probes: number
}

export async function sendRscReadback(
  ctx: RoundCtx,
  latch: RscReadbackLatch,
  frame: CompileVariantResult,
  persona: string | null,
  creds: readonly HopCredentialBinding[],
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const up = upgradedFrame(frame)
  if (latch.probes >= WITNESS_REPLAY_RECOVERY_BUDGETS.maxRscUpgradeProbesPerRound)
    return send(ctx, up, persona, undefined, creds)
  latch.probes += 1
  const sent = await transmit(ctx, up, persona, creds)
  if (isFailure(sent)) return sent
  const { status, headers, bodyText } = sent.res
  const ct = Object.entries(headers ?? {}).find(([k]) => k.trim().toLowerCase() === 'content-type')
  const emit = ctx.input.emitTelemetryCounter
  const oracleId = ctx.input.oracle ?? 'witness_replay'
  const sink = (counter: string) =>
    emit?.({ type: 'swarm.verify_finding.telemetry_counter', counter, oracleId })
  const ok =
    status >= 200 &&
    status < 300 &&
    FLIGHT_MEDIA_RE.test((ct?.[1] ?? '').trim()) &&
    projectRscFlightProps(headers, bodyText, sink, { anchors: [...ctx.idMap.values()] }) !==
      undefined
  if (ok) return record(ctx, sent, persona)
  sink('verify.witness_replay.rsc_readback_upgrade_rejected')
  const msg = `RSC: 1 readback upgrade of ${sent.req.operationKey} returned HTTP ${status} without projectable Flight props`
  return fail('readback_unavailable', msg, sent.req.operationKey)
}
