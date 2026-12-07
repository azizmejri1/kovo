/**
 * Witness replay round I/O primitives (split from `trace-witness-replayer.ts`): compile, transmit with sealed host
 * credentials (logged only as their `cap:*` handles), record into the round's isolated fact log, and replay the
 * plan's auxiliary `x-*` credential mints at the very start of a round.
 */
import { admissionDenialCode } from '../../boundary/transport/admission-denial.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  compileControlEnvelope,
  compileVariant,
  type CompiledRequestTemplate,
  type CompileVariantResult,
  type VariantBinding,
} from '../../protocol/request-compiler.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import type { KindIdRegistry } from './trace-witness-kind-idmap.ts'
import { SET_COOKIE_CAP_PREFIX } from './trace-witness-modes.ts'
import { recordRoundExchange, type RoundCapabilityFacts } from './trace-witness-round-recorder.ts'
import {
  ANON_PRINCIPAL,
  fail,
  isFailure,
  jsonLeaves,
  leafLimitFailure,
  type HopCredentialBinding,
  type ReplayTraceInput,
  type TracePlan,
  type WitnessReplayFailure,
} from './trace-witness-plan.ts'

/** Setup recovery learned in an earlier round: rolled-back seed slot and salted unique sibling slots per setup step. */
export interface SetupRecoveryMemo {
  readonly seedOverrides: Map<string, string>
  readonly uniqueSlots: Map<string, readonly string[]>
}

export const compileWith = (tpl: CompiledRequestTemplate, bindings: readonly VariantBinding[]) =>
  bindings.length > 0 ? compileVariant(tpl, bindings) : compileControlEnvelope(tpl)

export interface RoundCtx {
  readonly input: ReplayTraceInput
  readonly log: HostFactLog
  readonly idMap: Map<string, string>
  readonly idPaths: Map<string, string>
  readonly ambiguous: Map<string, string[]>
  readonly pinned: Set<string>
  /** Kind-scoped id rebindings (`project=1` vs `export=1`) learned alongside the flat `idMap`. */
  readonly kindIds: KindIdRegistry
  readonly caps: Map<string, string>
  readonly sealedHopCreds: Map<string, string>
  /** Cross-round setup recovery learned by `replaySetupWithRecovery` (scoped to one replay call). */
  readonly recovery: SetupRecoveryMemo
}

export type WireRequest = Extract<CompileVariantResult, { ok: true }>['request']
export type TransportResponse = Awaited<ReturnType<LiveChoreographTransport>>
type CapabilityFacts = RoundCapabilityFacts

export function extractFreshHopCred(
  binding: HopCredentialBinding,
  resHeaders: Readonly<Record<string, string>> | undefined,
  resBody: string | null | undefined,
): string | null {
  if (!binding.jsonPath.startsWith(SET_COOKIE_CAP_PREFIX))
    return jsonLeaves(resBody, resHeaders).leaves.get(binding.jsonPath)?.trim() || null
  const name = binding.jsonPath.slice(SET_COOKIE_CAP_PREFIX.length)
  for (const [k, raw] of Object.entries(resHeaders ?? {})) {
    if (k.trim().toLowerCase() !== 'set-cookie') continue
    for (const part of raw.split(/\r?\n|,(?=\s*[A-Za-z0-9_.-]+=)/)) {
      const [ck, ...rest] = (part.split(';', 1)[0] ?? '').split('=')
      if (ck?.trim() === name && rest.length > 0) return rest.join('=').trim() || null
    }
  }
  return null
}

export async function transmit(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
  hopCreds: readonly HopCredentialBinding[] = [],
): Promise<
  { req: WireRequest; res: TransportResponse; consumedCreds: string[] } | WitnessReplayFailure
> {
  if (!compiled.ok)
    return fail('frame_compile_failed', `${compiled.reasonCode}: ${compiled.detail}`)
  const req = compiled.request
  const wireHeaders = { ...req.headers }
  const loggedHeaders = { ...req.headers }
  const consumedCreds: string[] = []
  for (const b of hopCreds) {
    const fresh = ctx.sealedHopCreds.get(b.handle)
    if (!fresh) return fail('capability_unbound', `unminted ${b.handle}`, req.operationKey)
    wireHeaders[b.rawHeaderName] = `${b.prefix}${fresh}${b.suffix}`
    loggedHeaders[b.rawHeaderName] = b.handle
    consumedCreds.push(b.handle)
  }
  try {
    const res = await ctx.input.transport({
      ...req,
      headers: wireHeaders,
      principalId: persona ?? ANON_PRINCIPAL,
    })
    return { req: { ...req, headers: loggedHeaders }, res, consumedCreds }
  } catch (err) {
    const denied = admissionDenialCode(err)
    if (denied)
      return fail('admission_denied', `host admission denied: ${denied}`, req.operationKey)
    const msg = err instanceof Error ? err.message : String(err)
    return fail('transport_error', msg, req.operationKey)
  }
}

export const record = (
  ctx: RoundCtx,
  sent: { req: WireRequest; res: TransportResponse; consumedCreds?: readonly string[] },
  persona: string | null,
  caps: CapabilityFacts = {},
): Readonly<HostExchangeFact> =>
  recordRoundExchange(ctx.log, ctx.input.personas, sent, persona, caps)

export async function send(
  ctx: RoundCtx,
  compiled: CompileVariantResult,
  persona: string | null,
  caps?: CapabilityFacts,
  hopCreds: readonly HopCredentialBinding[] = [],
): Promise<Readonly<HostExchangeFact> | WitnessReplayFailure> {
  const sent = await transmit(ctx, compiled, persona, hopCreds)
  return isFailure(sent) ? sent : record(ctx, sent, persona, caps)
}

/**
 * Replay every auxiliary credential mint of the plan (same persona, recorded frame) and seal each fresh `x-*`
 * credential under its `cap:aux_<k>:<path>` handle. Runs before every kernel anchor of the round; a mint that does
 * not re-issue its credential fails closed (`capability_unbound`).
 */
export async function replayAuxCredMints(
  ctx: RoundCtx,
  plan: TracePlan,
): Promise<WitnessReplayFailure | null> {
  for (const [i, { step, bindings }] of plan.auxCredMints.entries()) {
    const sent = await transmit(ctx, compileWith(step.tpl, []), step.persona)
    if (isFailure(sent)) return sent
    const walk = jsonLeaves(sent.res.bodyText ?? null, sent.res.headers)
    const overLimit = leafLimitFailure(
      walk,
      `replayed credential mint ${i + 1}`,
      step.tpl.operationKey,
    )
    if (overLimit) return overLimit
    for (const b of bindings) {
      const fresh = extractFreshHopCred(b, sent.res.headers, sent.res.bodyText)
      if (!fresh) {
        const msg = `credential mint ${i + 1} did not re-issue ${b.handle} in this round (status ${sent.res.status})`
        return fail('capability_unbound', msg, step.tpl.operationKey)
      }
      ctx.sealedHopCreds.set(b.handle, fresh)
    }
    record(ctx, sent, step.persona, { emitted: bindings.map(b => b.handle) })
  }
  return null
}

/** Sealed aux credential bindings of a replayed non-hop step, only when it is sent as its recorded persona. */
export const stepCreds = (
  plan: TracePlan,
  step:
    | { readonly fact: { readonly exchangeId: string }; readonly persona: string }
    | null
    | undefined,
  persona: string | null,
): readonly HopCredentialBinding[] =>
  step && step.persona === persona ? (plan.stepCredBindings.get(step.fact.exchangeId) ?? []) : []
