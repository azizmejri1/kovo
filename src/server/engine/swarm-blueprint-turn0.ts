/**
 * C34 W2: production wiring of the `$0` Turn-0 `BlueprintRecipeExecutor` into the swarm coordinator.
 *
 * Every recipe-carrying `bp/*` unit the CAM streams runs through the executor BEFORE it may take a hunter slot:
 *   - `confirmed`       the kernel-confirmed finding lands on the blackboard (Sibling-Sweep fan-out) and the unit
 *                       settles at `$0` (zero hunter turns);
 *   - `refuted_clean`   the unit settles refuted at `$0` (damping its Gate-A root cause); no hunter wakes;
 *   - `repair_fallback` the structured `turn0Diagnostic` rides onto the unit, which joins the `bp` hunter lane as a
 *                       clamped repair hunter (`swarm.blueprint.hunter_repair_launched`).
 * `verify_finding` runs through the swarm's ONE production tool executor (capture forks, custody, the untouched
 * confirmation kernel, finding persistence): Turn 0 never owns a second verify path. Recipe actors bind from the run's
 * structured principals (privilege tier + attested tenant id; never role names), failing closed to `persona_unbound`.
 */
import { isAnonReplayPersona } from '../core/auth/replay-sentinel-header.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { detectTrpcSuperjson } from '../verify/rpc/explore-rpc-protocol.ts'
import { capturedTrpcProtocolFrames } from './autorize-handoff.ts'
import {
  BLUEPRINT_TURN0_SOURCE,
  BlueprintRecipeExecutor,
  type BlueprintRecipeExecutorDeps,
  type BlueprintTurn0Result,
  type Turn0PersonaBinding,
  withTurn0Receipt,
} from './blueprint-recipe-executor.ts'
import type { CamVerificationRecipeV1 } from './code-auditor-recipe.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import {
  swarmErrorText,
  type SwarmConfirmedFinding,
  type SwarmWorkUnit,
} from './swarm-blackboard.ts'
import {
  BLUEPRINT_OUTCOME_SETTLED_EVENT,
  turn0RefutationEvidence,
} from './swarm-blueprint-settlement.ts'
import type { BlueprintQueueStats } from './swarm-wind-down.ts'
import type { SwarmToolExecutor } from './swarm-worker.ts'
import type { VerifyFindingOutcome } from './tools/verify-finding.ts'
import { parseToolSummary } from './tools/registry.ts'

/** Host ports the Turn-0 lane binds recipes through (the run's principals, object ledger and captured wire). */
export interface SwarmBlueprintTurn0Ports {
  readonly principals: readonly GridPrincipal[]
  readonly objectLedger?: BlueprintRecipeExecutorDeps['objectLedger']
  readonly trpcTransformer?: BlueprintRecipeExecutorDeps['trpcTransformer']
}

/** The engine's Turn-0 ports: run principals, the `PersonaObjectLedger`, the Plane-1 `CapturedWireVault` tRPC frames. */
export function blueprintTurn0Ports(deps: {
  readonly principals: readonly GridPrincipal[]
  readonly personaLedger?: NonNullable<BlueprintRecipeExecutorDeps['objectLedger']> | null
  readonly capturedWireVault?: Pick<CapturedWireVaultPort, 'listTemplates'> | null
}): SwarmBlueprintTurn0Ports {
  const vault = deps.capturedWireVault
  return {
    principals: deps.principals,
    ...(deps.personaLedger ? { objectLedger: deps.personaLedger } : {}),
    ...(vault ? { trpcTransformer: vaultTrpcTransformer(vault) } : {}),
  }
}

/** Host-observed tRPC envelope of an origin: its own captured frames first, the run's frames otherwise. */
export function vaultTrpcTransformer(
  vault: Pick<CapturedWireVaultPort, 'listTemplates'>,
): (origin: string) => 'superjson' | 'plain' {
  return origin => {
    const scoped = capturedTrpcProtocolFrames({
      listTemplates: filter => vault.listTemplates({ ...filter, origin }),
    })
    const verdict =
      detectTrpcSuperjson(scoped) ?? detectTrpcSuperjson(capturedTrpcProtocolFrames(vault))
    return verdict === true ? 'superjson' : 'plain'
  }
}

/** Structured privilege order of an attackable persona (`service` principals are unordered: never bound). */
const TIER_RANK: Readonly<Partial<Record<GridPrincipal['privilegeTier'], number>>> = {
  low: 1,
  mid: 2,
  high: 3,
}
const rankOf = (p: GridPrincipal): number => TIER_RANK[p.privilegeTier] ?? -1

/**
 * Pure: bind a recipe's victim / attacker actors to run principals. The victim is the highest-privilege active persona
 * that admits an attacker of the recipe's structured role: another attested tenant (`cross_tenant_member`), a strictly
 * lower tier in the same attested tenant (`same_tenant_lower_role`), the lowest tier (`self`), or none (`anonymous`).
 * `null` when no persona pair fits (the executor reports `persona_unbound` and a repair hunter takes over).
 */
export function resolveTurn0Personas(
  principals: readonly GridPrincipal[],
  recipe: CamVerificationRecipeV1,
): Turn0PersonaBinding | null {
  const anon = principals.find(p => p.privilegeTier === 'anon' || isAnonReplayPersona(p.id))
  const anonymous = anon?.id ?? 'anon'
  const live = principals
    .filter(p => p.authState === 'active' && rankOf(p) > 0 && !isAnonReplayPersona(p.id))
    .sort((a, b) => rankOf(b) - rankOf(a))
  const role = recipe.defect.attackerRole
  const fits = (victim: GridPrincipal, a: GridPrincipal): boolean =>
    role === 'cross_tenant_member'
      ? !!victim.tenantId && !!a.tenantId && a.tenantId !== victim.tenantId
      : !!victim.tenantId && a.tenantId === victim.tenantId && rankOf(a) < rankOf(victim)
  for (const victim of live) {
    if (role === 'anonymous') return { victim: victim.id, attacker: null, anonymous }
    if (role === 'self') return { victim: victim.id, attacker: live.at(-1)!.id, anonymous }
    const attacker = [...live].reverse().find(a => a.id !== victim.id && fits(victim, a))
    if (attacker) return { victim: victim.id, attacker: attacker.id, anonymous }
  }
  return null
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '')
const TRACE_MODES = ['A', 'B', 'C', 'D'] as const

/** Pure: the kernel settlement a production `verify_finding` tool summary carries (tool errors stay structured). */
export function turn0VerdictOf(raw: string): VerifyFindingOutcome {
  const s = parseToolSummary(raw) ?? {}
  const mode = TRACE_MODES.find(m => m === s.mode) ?? null
  if (s.verified === true)
    return {
      verified: true,
      mode,
      oracleId: str(s.oracleId),
      vulnClass: str(s.vulnClass),
      reason: str(s.reason),
      roundsConfirmed: typeof s.roundsConfirmed === 'number' ? s.roundsConfirmed : 1,
      exchangeIds: Array.isArray(s.exchangeIds)
        ? s.exchangeIds.filter(v => typeof v === 'string')
        : [],
      findingId: str(s.findingId) || null,
      findingCreated: true,
    }
  const message = str(s.message)
  return {
    verified: false,
    mode,
    failureCode: str(s.failureCode) || str(s.errorCode) || 'turn0_unparsed_verdict',
    rejectedBy: str(s.rejectedBy) || 'verify_finding',
    offendingKey: str(s.offendingKey) || null,
    responsePreview: str(s.responsePreview),
    nextHint: str(s.nextHint) || str(s.hint),
    round: typeof s.round === 'number' ? s.round : null,
    ...(message ? { reason: message } : {}),
  }
}

type Emit = (kind: string, detail: Readonly<Record<string, unknown>>) => void

export interface SwarmBlueprintTurn0LaneOptions {
  readonly ports?: SwarmBlueprintTurn0Ports | null
  /** The swarm's production tool executor (the same `verify_finding` path every hunter uses). */
  readonly executeTool: SwarmToolExecutor
  /** A kernel-confirmed Turn-0 finding (recorded on the board: the coordinator fans out its Sibling-Sweep). */
  readonly onConfirmed: (finding: SwarmConfirmedFinding) => void
  /** Fires whenever the lane drains (no recipe or late verify still in flight). */
  readonly onDrained: () => void
  /** The swarm's stop signal: a verdict landing after a stop settles nothing. */
  readonly signal: AbortSignal
  readonly emit: Emit
}

/** Coordinator hand-off of one Turn-0 verdict. */
export interface SwarmTurn0Settlement {
  /** A repair fallback (with its receipt) or a crashed lane (no receipt): the unit needs a hunter. */
  readonly repair: (unit: SwarmWorkUnit) => void
  /** Settled at `$0` with zero hunter turns. */
  readonly settled: (outcome: 'confirmed' | 'refuted') => void
}

/** Coordinator-owned Turn-0 lane: bounded executor pool + in-flight accounting + `$0` settlement counts. */
export class SwarmBlueprintTurn0Lane {
  private readonly executor: BlueprintRecipeExecutor
  private readonly opts: SwarmBlueprintTurn0LaneOptions
  private inFlight = 0
  private seq = 0
  private readonly settled = { confirmed: 0, refuted: 0 }

  constructor(opts: SwarmBlueprintTurn0LaneOptions) {
    this.opts = opts
    const ports = opts.ports
    this.executor = new BlueprintRecipeExecutor({
      verifyFinding: args => this.track(() => this.verify(args)),
      resolvePersonas: recipe => resolveTurn0Personas(ports?.principals ?? [], recipe),
      ...(ports?.objectLedger ? { objectLedger: ports.objectLedger } : {}),
      ...(ports?.trpcTransformer ? { trpcTransformer: ports.trpcTransformer } : {}),
      emit: opts.emit,
    })
  }

  /** Recipes + late verify calls still in flight (the swarm is never idle while one runs). */
  get pending(): number {
    return this.inFlight
  }

  /** `$0` Turn-0 settlements folded into the hunter queue's blueprint verification accounting. */
  mergeStats(stats: BlueprintQueueStats): BlueprintQueueStats {
    const { confirmed, refuted } = this.settled
    return { ...stats, confirmed: stats.confirmed + confirmed, refuted: stats.refuted + refuted }
  }

  /**
   * Run one recipe unit at Turn 0 and hand its verdict to the coordinator before the lane counts it drained: a
   * repair fallback carries its `turn0Diagnostic`; an executor crash hands the unit over without a receipt.
   */
  submit(unit: SwarmWorkUnit, to: SwarmTurn0Settlement): void {
    void this.track(async () => {
      let res: BlueprintTurn0Result | null = null
      try {
        res = await this.executor.execute(unit)
      } catch (err) {
        this.opts.emit('swarm.blueprint.turn0_crashed', {
          module: unit.module,
          error: swarmErrorText(err),
        })
      }
      if (this.opts.signal.aborted) return
      try {
        if (!res || res.outcome === 'repair_fallback')
          return to.repair(res ? withTurn0Receipt(unit, res) : unit)
        const settled = this.noteSettled(res)
        // Unproven refutation: demoted to a repair fallback carrying its receipt (never damped as `live_refuted`).
        if (settled === null)
          return to.repair(withTurn0Receipt(unit, { ...res, outcome: 'repair_fallback' }))
        to.settled(settled)
      } catch (err) {
        this.opts.emit('swarm.blueprint.turn0_settle_failed', {
          module: unit.module,
          error: swarmErrorText(err),
        })
      }
    })
  }

  /**
   * Fail closed: a non-confirmed unit settles `refuted` ONLY on non-null `turn0RefutationEvidence` (the one genuine-denial
   * rule); `null` evidence never damps the unit as `live_refuted` and hands it to a repair hunter instead.
   */
  private noteSettled(res: BlueprintTurn0Result): 'confirmed' | 'refuted' | null {
    const confirmed = res.outcome === 'confirmed'
    const evidence = confirmed ? null : turn0RefutationEvidence(res.diagnostic)
    if (!confirmed && !evidence) {
      this.opts.emit('swarm.blueprint.turn0_refutation_unproven', {
        module: res.module,
        reasonCode: res.diagnostic?.reasonCode ?? null,
      })
      return null
    }
    const outcome = confirmed ? 'confirmed' : 'refuted'
    this.settled[outcome] += 1
    this.opts.emit(BLUEPRINT_OUTCOME_SETTLED_EVENT, {
      module: res.module,
      outcome,
      stopReason: BLUEPRINT_TURN0_SOURCE,
      confirmedFindings: confirmed ? 1 : 0,
      refutationSource: confirmed ? null : 'turn0',
      refutationKind: evidence?.kind ?? null,
      refutationCode: evidence?.code ?? null,
    })
    return outcome
  }

  private async verify(args: Parameters<BlueprintRecipeExecutorDeps['verifyFinding']>[0]) {
    const workerId = `${BLUEPRINT_TURN0_SOURCE}-${++this.seq}`
    const out = await this.opts.executeTool(workerId, {
      ...args,
      tool: 'verify_finding',
      callId: `${workerId}_verify`,
    })
    // A kernel confirmation is recorded even when it lands after the recipe's timeout already settled the unit.
    if (typeof out !== 'string' && out.confirmedFinding)
      this.opts.onConfirmed({ ...out.confirmedFinding, workerId })
    return { outcome: turn0VerdictOf(typeof out === 'string' ? out : out.result) }
  }

  private async track<T>(fn: () => Promise<T>): Promise<T> {
    this.inFlight += 1
    try {
      return await fn()
    } finally {
      this.inFlight -= 1
      if (this.inFlight === 0) this.opts.onDrained()
    }
  }
}
