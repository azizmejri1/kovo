/**
 * Per-persona auxiliary credential-mint binding for NON-hop witness replay steps (pure planner, zero transport).
 *
 * Templates strip every broker-owned credential header, so a victim setup / baseline / readback that sent a session-
 * minted `x-*` API credential (`x-api-key`, `x-auth-token`) would replay without it and fail (`401` ->
 * `victim_setup_failed`). For each such step the same persona's latest UNCITED 2xx exchange that minted the value is
 * promoted to an auxiliary mint step, replayed at the very start of each round (before every kernel anchor, outside
 * every intervening-mutation window) and bound as a sealed `cap:aux_<k>:<path>` handle. `anon_control` never binds
 * one. Mint steps per round are capped by `WITNESS_REPLAY_RECOVERY_BUDGETS.maxAuxCredMintStepsPerRound`.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { CompiledRequestTemplate } from '../../protocol/request-compiler.ts'
import { WITNESS_REPLAY_RECOVERY_BUDGETS } from '../../run-safety-budgets.ts'
import {
  detectHopMintedCredentialRef,
  findUncitedMintHop,
  type HopCredentialBinding,
} from './trace-witness-modes.ts'
import type { TraceStep } from './trace-witness-plan.ts'

export const AUX_CRED_MINT_LIMIT_COUNTER = 'verify.witness_replay.aux_cred_mint_limit_exceeded'

export interface AuxCredMintStep {
  readonly step: TraceStep
  readonly bindings: readonly HopCredentialBinding[]
}

export interface AuxCredPlan {
  readonly auxCredMints: readonly AuxCredMintStep[]
  /** Consumer exchange id -> sealed aux credential bindings injected when that step is replayed. */
  readonly stepCredBindings: ReadonlyMap<string, readonly HopCredentialBinding[]>
}

/** Every session-minted `x-*` credential header of `step` its vault persona does not own and no binding covers yet. */
function staticCredHeaders(
  step: TraceStep,
  bindings: readonly HopCredentialBinding[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): string[] {
  const p = personas.get(step.persona)
  const owned = new Set(
    [p?.headerName, ...Object.keys(p?.extraHeaders ?? {})].map(s => (s ?? '').trim().toLowerCase()),
  )
  const bound = new Set(
    bindings.filter(b => b.consumerExchangeId === step.fact.exchangeId).map(b => b.headerName),
  )
  const out: string[] = []
  for (const [k, v] of Object.entries(step.fact.requestHeaders)) {
    const lc = k.trim().toLowerCase()
    const nonBroker = CREDENTIAL_HEADERS.has(lc) && lc.startsWith('x-')
    if (v.trim() && nonBroker && !owned.has(lc) && !bound.has(lc) && !out.includes(lc)) out.push(lc)
  }
  return out
}

/** First unbound session-minted `x-*` credential header of `step` (`null` when every one is owned or bound). */
export function findStaticCredHeader(
  step: TraceStep,
  bindings: readonly HopCredentialBinding[],
  personas: ReadonlyMap<string, ResolvedPersona>,
): string | null {
  return staticCredHeaders(step, bindings, personas)[0] ?? null
}

/**
 * Plan auxiliary mint steps for `consumers` (victim setup, parent read, baselines, readback). A header with no
 * recorded same-persona mint stays unbound (replayed as before). `over_limit` when distinct mint steps exceed
 * `maxAuxCredMintStepsPerRound`; the caller emits {@link AUX_CRED_MINT_LIMIT_COUNTER} and fails closed.
 */
export function planAuxCredMints(args: {
  readonly sourceLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly consumers: readonly TraceStep[]
  readonly excluded: ReadonlySet<string>
  readonly templateOf: (fact: Readonly<HostExchangeFact>) => CompiledRequestTemplate
}): AuxCredPlan | 'over_limit' {
  const mints: TraceStep[] = []
  const all: HopCredentialBinding[] = []
  const stepCredBindings = new Map<string, HopCredentialBinding[]>()
  const excluded = new Set([...args.excluded, ...args.consumers.map(c => c.fact.exchangeId)])
  for (const consumer of args.consumers) {
    if (stepCredBindings.has(consumer.fact.exchangeId)) continue
    const bound: HopCredentialBinding[] = []
    for (const header of staticCredHeaders(consumer, [], args.personas)) {
      const mint = findUncitedMintHop(args.sourceLog, args.templateOf, consumer, header, excluded)
      if (!mint) continue
      let k = mints.findIndex(m => m.fact.exchangeId === mint.fact.exchangeId)
      if (k < 0) {
        if (mints.length >= WITNESS_REPLAY_RECOVERY_BUDGETS.maxAuxCredMintStepsPerRound)
          return 'over_limit'
        k = mints.push(mint) - 1
      }
      const hit = detectHopMintedCredentialRef([mint], consumer).find(b => b.headerName === header)
      if (!hit) continue
      const binding = { ...hit, hopIndex: k + 1, handle: `cap:aux_${k + 1}:${hit.jsonPath}` }
      bound.push(binding)
      all.push(binding)
    }
    if (bound.length > 0) stepCredBindings.set(consumer.fact.exchangeId, bound)
  }
  const auxCredMints = mints.map((step, i) => {
    const mine = all.filter(b => b.hopIndex === i + 1)
    return {
      step,
      bindings: mine.filter((b, j) => mine.findIndex(x => x.handle === b.handle) === j),
    }
  })
  return { auxCredMints, stepCredBindings }
}
