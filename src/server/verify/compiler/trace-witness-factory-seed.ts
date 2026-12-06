/**
 * C25 W0-C witness victim auto-seeding: when a trace cites no victim-persona write (the planner would fail closed with
 * `no_victim_setup`, e.g. an integer-PK / short-slug / query-param target that Mode 2 baseline ids disqualify), the run's
 * `RunEntityFactory` mints a fresh benign `kovo_tc_` victim entity per round from a learned Plane-1 / static create recipe.
 * The setup create is sent as the victim persona through the round's own transport + fact log, its canary is minted into
 * the round's scoped mint ledger, and the terminal's target id slot (plus every secondary slot carrying the same value,
 * e.g. Next-Action positional `[{ surveyId }]` args) is rebound to the minted entity. The untouched kernel decides.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import type { SlotNode } from '../../protocol/slot-codec.ts'
import { mintTenancyCanaryIntoLedger } from '../inline/live-tenancy-verifier.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { isEntityRefSlotValue } from './trace-witness-modes.ts'
import type { TraceStep, WitnessReplayFailure } from './trace-witness-plan.ts'
import { recordRoundExchange } from './trace-witness-round-recorder.ts'

/** Setup-arm request/response as the factory sends it (structural `WorldSetupRequest` / `WorldSetupResponse`). */
export interface FactorySetupRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId: string
}
export interface FactorySetupResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}
type FactoryMintOutcome =
  | {
      readonly ok: true
      readonly handle: {
        readonly entityId: string
        readonly canary: string
        readonly createExchangeId: string
      }
    }
  | { readonly ok: false; readonly reasonCode: string; readonly status?: number }

/** Structural port of `RunEntityFactory` (verify names no engine type). */
export interface WitnessEntityFactoryPort {
  mintAndBind(
    persona: string,
    kind: string,
    purpose: 'victim_seed',
    planId: string,
    opts: {
      readonly transport: (req: FactorySetupRequest) => Promise<FactorySetupResponse>
      readonly mintCanary: (persona: string, purpose: string) => string
    },
  ): Promise<FactoryMintOutcome>
}

export interface FactorySeedPlan {
  readonly victimPersona: string
  /** Ordered entity-kind hints (target id-key stem, operation-id parts, path segments); the first learned recipe wins. */
  readonly kindHints: readonly string[]
  /** Recorded terminal value of the target id slot (rebound to the minted entity id every round). */
  readonly targetValue: string
  readonly targetSlot: string
}

// kovo-cap: render:diagnostic detail shown to the investigator (mirrors the planner's failure detail ceiling)
const DETAIL_CHARS = 240
const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase()
const leafKey = (p: string) => p.split(/[./[\]]+/).pop() ?? p
// @syntactic-regex: identifier grammar — strip a trailing id suffix from a camel/snake FK key (`surveyId` -> `survey`).
const ID_SUFFIX_RE = /[_-]?(?:id|uuid|guid)$/i
const scalar = (l: SlotNode): string | null =>
  typeof l.value === 'string' || typeof l.value === 'number' ? String(l.value) : null

/** Resolve the victim persona, target id slot, and recipe kind hints for factory auto-seeding (pure). */
export function resolveFactorySeed(
  personas: ReadonlyMap<string, ResolvedPersona>,
  terminal: TraceStep,
  hops: readonly TraceStep[],
): FactorySeedPlan | null {
  const attT = norm(personas.get(terminal.persona)?.tenantRef)
  const busy = new Set([terminal.persona, ...hops.map(h => h.persona)])
  const victimPersona = [...personas.entries()].find(
    ([k, p]) => !busy.has(k) && norm(p.tenantRef) !== '' && norm(p.tenantRef) !== attT,
  )?.[0]
  if (!attT || !victimPersona) return null
  const targets = terminal.tpl.tree.leaves.filter(
    l =>
      l.mutable &&
      l.kind === 'scalar' &&
      l.meta?.protocolControl !== true &&
      l.meta?.flightSentinel !== true &&
      l.location !== 'header' &&
      isEntityRefSlotValue(l),
  )
  const target = targets.filter(l => l.location === 'path').at(-1) ?? targets[0]
  const targetValue = target ? scalar(target) : null
  if (!target || targetValue === null) return null
  const stem = target.location === 'path' ? '' : leafKey(target.path).replace(ID_SUFFIX_RE, '')
  const opName = terminal.tpl.decoded.opId.split(':').at(-1) ?? ''
  const segs = (terminal.fact.pathAndQuery.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const hints = [stem, ...opName.split(/[.,/:]/), ...segs.filter(s => s !== targetValue).reverse()]
  const kindHints = [...new Set(hints.map(h => h.trim()).filter(h => h.length >= 2))]
  return { victimPersona, kindHints, targetValue, targetSlot: target.path }
}

/** Per-round victim mint: setup sends recorded into the round log, canary minted into the round's scoped ledger. */
export async function seedVictimViaFactory(
  args: {
    readonly input: {
      readonly entityFactory?: WitnessEntityFactoryPort | null
      readonly personas: ReadonlyMap<string, ResolvedPersona>
      readonly transport: LiveChoreographTransport
    }
    readonly log: HostFactLog
    readonly idMap: Map<string, string>
    readonly pinned: Set<string>
  },
  plan: { readonly factorySeed: FactorySeedPlan | null; readonly terminal: TraceStep },
  ledger: HostCanaryMintRecord[],
  round: number,
): Promise<
  { readonly canary: string; readonly createExchangeId: string } | WitnessReplayFailure | null
> {
  const factory = args.input.entityFactory
  const seed = plan.factorySeed
  if (!factory || !seed) return null
  const personas = args.input.personas
  const transport = async (req: FactorySetupRequest): Promise<FactorySetupResponse> => {
    const res = await args.input.transport({ ...req, principalId: seed.victimPersona })
    recordRoundExchange(args.log, personas, { req, res }, seed.victimPersona)
    return res
  }
  const mintCanary = (persona: string, purpose: string): string =>
    mintTenancyCanaryIntoLedger(
      { purpose: purpose === 'attacker_mutation' ? purpose : 'victim_seed', principalId: persona },
      personas,
      ledger,
    )!.token
  const planId = `witness:${plan.terminal.fact.exchangeId}:${round}`
  let last = 'no_recipe'
  for (const kind of seed.kindHints) {
    const out = await factory.mintAndBind(seed.victimPersona, kind, 'victim_seed', planId, {
      transport,
      mintCanary,
    })
    if (out.ok) {
      args.idMap.set(seed.targetValue, out.handle.entityId)
      args.pinned.add(seed.targetValue)
      return { canary: out.handle.canary, createExchangeId: out.handle.createExchangeId }
    }
    last = `${out.reasonCode}${out.status !== undefined ? ` (status ${out.status})` : ''}`
    if (out.reasonCode !== 'no_recipe') break
  }
  const detail = `entity factory could not mint a ${seed.kindHints.join('/')} victim for ${seed.targetSlot}: ${last}`
  return {
    ok: false,
    failureCode: 'no_victim_setup',
    detail: detail.slice(0, DETAIL_CHARS),
    offendingKey: plan.terminal.tpl.operationKey,
  }
}
