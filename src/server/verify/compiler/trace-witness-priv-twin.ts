/**
 * Privileged-control sibling twin fixtures for witness replay: locate the probe target slot, rank entity-kind hints,
 * mint a same-tenant sibling through `RunEntityFactory`, and send the privileged control against that sibling so the
 * probe target is never consumed. Also owns the disposable-twin delete (REST `DELETE` or a structural RPC delete op).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { CompileVariantResult, VariantBinding } from '../../protocol/request-compiler.ts'
import type { SlotNode, SlotValue } from '../../protocol/slot-codec.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import {
  singularizeSegment,
  type FactorySetupRequest,
  type FactorySetupResponse,
} from './trace-witness-factory-seed.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import {
  fail,
  isDeleteOperation,
  isFailure,
  rpcOpNameParts,
  type HopCredentialBinding,
  type TracePlan,
  type TraceStep,
  type WitnessReplayFailure,
} from './trace-witness-plan.ts'
import { compileWith, send, type RoundCtx } from './trace-witness-round-io.ts'
import { recordRoundExchange } from './trace-witness-round-recorder.ts'
import { isPatchableLeaf } from './trace-witness-seed-slots.ts'
import { entityKindStem, idStem, slotPropertyKey } from './trace-witness-slot-key.ts'

export const PRIV_CONTROL_SIBLING_MINTED_COUNTER = 'priv_control.sibling_entity_minted'
/** `verify.witness_replay.priv_control_sibling_mint_failed.<reasonCode>`: factory mint failed (not `no_recipe`). */
export const PRIV_CONTROL_SIBLING_MINT_FAILED_COUNTER = 'priv_control_sibling_mint_failed'
const REASON_CODE_RE = /^[a-z][a-z0-9_]{0,47}$/

export interface SiblingTargetPlan {
  readonly targetValue: string
  readonly slotPaths: readonly string[]
  readonly isPathOrQuery: boolean
  /** Ranked: factory seed hints -> target slot/param stem -> op-name entity segments -> REST path segments. */
  readonly kindHints: readonly string[]
}

export type SiblingDispatchOutcome =
  | {
      readonly status: 'sent'
      readonly fact: Readonly<HostExchangeFact>
      readonly control: CompileVariantResult
    }
  | { readonly status: 'no_recipe' }
  | { readonly status: 'mint_failed'; readonly reasonCode: string }

/** `no_recipe` / `mint_failed:<code>` diagnostic token of a sibling dispatch that did not send. */
export const siblingOutcomeToken = (o: SiblingDispatchOutcome): string =>
  o.status === 'mint_failed' ? `mint_failed:${o.reasonCode}` : o.status

export function emitPrivCounter(ctx: RoundCtx, suffix: string): void {
  ctx.input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: `verify.witness_replay.${suffix}`,
    oracleId: ctx.input.oracle ?? 'witness_replay',
  })
}

function decodePrivControl(
  step: Pick<TraceStep, 'tpl'>,
  fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>,
) {
  const { status, responseHeaders: headers, rawResponseBody: body } = fact
  if (status === null || status < 200 || status >= 300) return null
  return decodeProtocolResponse(step.tpl.decoded, {
    status,
    headers,
    ...(body !== null ? { body } : {}),
  })
}

/**
 * GraphQL partial success on a privileged READ control: `2xx` whose envelope carries only non-auth field errors
 * (`error` / `invalid`, never `denied` / `not_found`) beside substantive `data`. Writes never take this tolerance.
 */
export function isPrivControlGqlPartial(
  step: Pick<TraceStep, 'tpl'>,
  fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>,
): boolean {
  if (step.tpl.decoded.transport !== 'graphql' || !step.tpl.decoded.isReadOperation) return false
  const d = decodePrivControl(step, fact)
  return d !== null && (d.outcome === 'error' || d.outcome === 'invalid') && d.hasSubstantiveData
}

export function isPrivControlOk(
  step: Pick<TraceStep, 'tpl'>,
  fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>,
): boolean {
  return decodePrivControl(step, fact)?.outcome === 'ok' || isPrivControlGqlPartial(step, fact)
}

const scalarVal = (l: SlotNode): string | null =>
  typeof l.value === 'string' || typeof l.value === 'number' ? String(l.value) : null

export function pathStemOf(step: TraceStep, target: SlotNode, targetValue: string): string {
  const param = typeof target.meta?.paramName === 'string' ? idStem(target.meta.paramName) : ''
  if (param) return param
  const sibling = step.tpl.tree.leaves
    .filter(l => l !== target && l.location !== 'path' && scalarVal(l) === targetValue)
    .map(l => idStem(slotPropertyKey(l.path)))
    .find(Boolean)
  if (sibling) return sibling
  const idx = target.meta?.pathSegmentIndex
  const segs = step.tpl.tree.leaves.filter(l => l.location === 'path')
  const prev = typeof idx === 'number' ? segs.find(l => l.meta?.pathSegmentIndex === idx - 1) : null
  const prevSeg = prev ? scalarVal(prev) : null
  return prevSeg && !isEntityRefSlotValue(prev!) ? singularizeSegment(prevSeg) : ''
}

/** Ranked, deduped entity-kind hints (each followed by its singular form when it differs). */
function rankKindHints(step: TraceStep, plan: TracePlan, stem: string, targetValue: string) {
  const isRest = step.tpl.decoded.transport === 'rest'
  const opEntity = isRest ? [] : (rpcOpNameParts(step.tpl.decoded.opId)?.entity ?? [])
  // RPC endpoint paths (`/graphql`, `/api/trpc/x.y`) carry transport prefixes, not entity kinds.
  const segs = isRest
    ? (step.fact.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
    : []
  const raw = [
    ...(plan.factorySeed?.kindHints ?? []),
    stem,
    ...opEntity,
    ...segs.filter(s => s !== targetValue).reverse(),
  ]
  const out = new Set<string>()
  for (const h of raw.map(s => s.trim())) {
    if (h.length < 2) continue
    out.add(h)
    const single = singularizeSegment(h)
    if (single.length >= 2) out.add(single)
  }
  return [...out]
}

export function findSiblingTarget(
  step: TraceStep,
  plan: TracePlan,
  idBindings: readonly VariantBinding[],
  mutationBindings: readonly VariantBinding[],
): SiblingTargetPlan | null {
  const mutPaths = new Set(mutationBindings.flatMap(b => (b.slotPath ? [b.slotPath] : [])))
  const leafByPath = new Map(step.tpl.tree.leaves.map(l => [l.path, l]))
  const isRest = step.tpl.decoded.transport === 'rest'
  const boundLeaves = idBindings
    .map(b => (b.slotPath ? leafByPath.get(b.slotPath) : undefined))
    .filter((l): l is SlotNode => Boolean(l && !mutPaths.has(l.path) && l.location !== 'header'))
  const eligible =
    boundLeaves.length > 0
      ? boundLeaves
      : step.tpl.tree.leaves.filter(
          l =>
            isPatchableLeaf(l) &&
            !mutPaths.has(l.path) &&
            l.location !== 'header' &&
            l.kind === 'scalar' &&
            l.meta?.protocolControl !== true &&
            l.meta?.flightSentinel !== true &&
            isEntityRefSlotValue(l),
        )
  if (eligible.length === 0) return null
  const seeded = plan.factorySeed
    ? eligible.find(l => l.path === plan.factorySeed!.targetSlot)
    : undefined
  const target =
    seeded ??
    (isRest
      ? (eligible.filter(l => l.location === 'path').at(-1) ?? eligible.at(-1))
      : (eligible.find(l => l.location === 'body') ?? eligible.at(-1)))
  const targetValue = target ? scalarVal(target) : null
  if (!target || targetValue === null) return null
  const slotPaths = [
    ...new Set([
      target.path,
      ...step.tpl.tree.leaves
        .filter(
          l =>
            isPatchableLeaf(l) &&
            !mutPaths.has(l.path) &&
            l.location !== 'header' &&
            scalarVal(l) === targetValue,
        )
        .map(l => l.path),
    ]),
  ]
  const isPathOrQuery = slotPaths.some(p => {
    const loc = leafByPath.get(p)?.location
    return loc === 'path' || loc === 'query'
  })
  const stem =
    target.location === 'path'
      ? pathStemOf(step, target, targetValue)
      : entityKindStem(slotPropertyKey(target.path))
  const kindHints = rankKindHints(step, plan, stem, targetValue)
  if (kindHints.length === 0) return null
  return { targetValue, slotPaths, isPathOrQuery, kindHints }
}

/**
 * Mint a sibling entity (first kind hint with a learned recipe that succeeds; a failing recipe moves on to the next
 * hint) and send the privileged control against it. Every privileged credential must already be sealed: a missing one
 * fails closed (`capability_unbound`) rather than sending unauthenticated factory requests.
 */
export async function mintAndSendSiblingControl(
  ctx: RoundCtx,
  step: TraceStep,
  persona: string,
  target: SiblingTargetPlan,
  idBindings: readonly VariantBinding[],
  upfrontControlBindings: readonly VariantBinding[],
  creds: readonly HopCredentialBinding[],
  nonce: string,
): Promise<SiblingDispatchOutcome | WitnessReplayFailure> {
  const factory = ctx.input.entityFactory
  if (!factory) return { status: 'no_recipe' }
  const unsealed = creds.find(b => !ctx.sealedHopCreds.has(b.handle))
  if (unsealed) {
    const msg = `privileged sibling fixture as ${persona} has unminted credential ${unsealed.handle}`
    return fail('capability_unbound', msg, step.tpl.operationKey)
  }
  const transport = async (req: FactorySetupRequest): Promise<FactorySetupResponse> => {
    const wireHeaders: Record<string, string> = { ...req.headers }
    const loggedHeaders: Record<string, string> = { ...req.headers }
    const consumedCreds: string[] = []
    for (const b of creds) {
      wireHeaders[b.rawHeaderName] = `${b.prefix}${ctx.sealedHopCreds.get(b.handle)!}${b.suffix}`
      loggedHeaders[b.rawHeaderName] = b.handle
      consumedCreds.push(b.handle)
    }
    const res = await ctx.input.transport({ ...req, headers: wireHeaders, principalId: persona })
    recordRoundExchange(
      ctx.log,
      ctx.input.personas,
      { req: { ...req, headers: loggedHeaders }, res, consumedCreds },
      persona,
    )
    return res
  }
  const mintCanary = (p: string): string =>
    mintTenancyCanaryIntoLedger({ purpose: 'victim_seed', principalId: p }, ctx.input.personas, [])!
      .token
  const planId = `priv_control:${step.fact.exchangeId}:${nonce}`
  let siblingId: string | null = null
  let lastFailure: string | null = null
  for (const kind of target.kindHints) {
    const out = await factory.mintAndBind(persona, kind, 'victim_seed', planId, {
      transport,
      mintCanary,
    })
    if (out.ok) {
      siblingId = out.handle.entityId
      break
    }
    if (out.reasonCode === 'no_recipe') continue
    lastFailure = REASON_CODE_RE.test(out.reasonCode) ? out.reasonCode : 'other'
    emitPrivCounter(ctx, `${PRIV_CONTROL_SIBLING_MINT_FAILED_COUNTER}.${lastFailure}`)
  }
  if (!siblingId) {
    return lastFailure
      ? { status: 'mint_failed', reasonCode: lastFailure }
      : { status: 'no_recipe' }
  }
  ctx.input.emitTelemetryCounter?.({
    type: 'swarm.verify_finding.telemetry_counter',
    counter: PRIV_CONTROL_SIBLING_MINTED_COUNTER,
    oracleId: ctx.input.oracle ?? 'witness_replay',
  })
  const leafByPath = new Map(step.tpl.tree.leaves.map(l => [l.path, l]))
  const targetSet = new Set(target.slotPaths)
  const siblingBindings: VariantBinding[] = [
    ...idBindings.filter(b => !b.slotPath || !targetSet.has(b.slotPath)),
    ...target.slotPaths.map(slotPath => {
      const leaf = leafByPath.get(slotPath)
      const value: SlotValue =
        typeof leaf?.value === 'number' && Number.isFinite(Number(siblingId))
          ? Number(siblingId)
          : siblingId!
      return { slotPath, value }
    }),
    ...upfrontControlBindings.filter(b => !b.slotPath || !targetSet.has(b.slotPath)),
  ]
  const siblingControl = compileWith(step.tpl, siblingBindings)
  const fact = await send(ctx, siblingControl, persona, undefined, creds)
  if (isFailure(fact)) return fact
  return { status: 'sent', fact, control: siblingControl }
}

export interface DisposableTwinDeleteInput {
  readonly ctx: RoundCtx
  readonly plan: TracePlan
  readonly persona: string
  readonly probe: CompileVariantResult
  readonly upfrontControlBindings: readonly VariantBinding[]
  readonly step: TraceStep
  readonly idBindings: readonly VariantBinding[]
  readonly mutationBindings: readonly VariantBinding[]
  readonly nonce: string
  readonly isRbac: boolean
  readonly resolveCreds: () => Promise<readonly HopCredentialBinding[] | WitnessReplayFailure>
}

export interface DisposableTwinDeleteResult {
  readonly fact: Readonly<HostExchangeFact>
  readonly control: CompileVariantResult
  readonly probe: CompileVariantResult
  readonly resalted: false
}

/**
 * C26-W2 disposable twin for a destructive RBAC delete (REST `DELETE` or a structural RPC delete op): the privileged
 * persona deletes a fresh `RunEntityFactory`-minted same-tenant sibling (`fixture_priv`) on the exact probe template,
 * never the probe target (`fixture_target`). The host-recorded mint exchange is the kernel's twin attestation (its
 * earliest transcript mention). REST needs a path/query sibling slot; RPC deletes address the target in the body.
 * Without a mintable sibling the control fails closed unsent (`privileged_control_rejected`).
 */
export async function sendDisposableTwinDelete(
  input: DisposableTwinDeleteInput,
): Promise<DisposableTwinDeleteResult | WitnessReplayFailure> {
  const { ctx, plan, persona, step, idBindings, mutationBindings } = input
  const opKey = step.tpl.operationKey
  const isRest = step.tpl.decoded.transport === 'rest'
  const target =
    input.isRbac && isDeleteOperation(step.tpl, step.fact.method) && ctx.input.entityFactory
      ? findSiblingTarget(step, plan, idBindings, mutationBindings)
      : null
  const reject = (why: string) => {
    emitPrivCounter(ctx, 'priv_control_delete_consumes_target')
    const detail = `privileged control ${opKey} as ${persona} would consume the probe target (same-path delete): ${why}`
    return fail('privileged_control_rejected', detail, opKey)
  }
  if (!target || (isRest && !target.isPathOrQuery)) return reject('no disposable twin fixture slot')
  const creds = await input.resolveCreds()
  if (isFailure(creds)) return creds
  const args = [idBindings, input.upfrontControlBindings, creds, input.nonce] as const
  const sib = await mintAndSendSiblingControl(ctx, step, persona, target, ...args)
  if (isFailure(sib)) return sib
  if (sib.status !== 'sent') return reject(`disposable twin fixture ${siblingOutcomeToken(sib)}`)
  if (!isPrivControlOk(step, sib.fact)) return reject(`twin delete HTTP ${sib.fact.status ?? 0}`)
  emitPrivCounter(ctx, 'priv_control_delete_disposable_twin')
  return { fact: sib.fact, control: sib.control, probe: input.probe, resalted: false }
}
