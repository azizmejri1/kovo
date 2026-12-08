/**
 * Floor recipes — the host recipe context: bounded exchange sending, host race-batch stamping,
 * transcript/OOB/browser-trace recording, and `finally`-guarded state restores. Split out of
 * `floor-recipes.ts`; the facade subclass owns the step projection and the exchange budgets.
 */
import { randomUUID } from 'node:crypto'
import type {
  ReceiptBrowserTrace,
  ReceiptOobEvent,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
} from '../../proof-receipt.ts'
import type { FloorRequireSide } from '../../kernel/floor/recipe-verdicts.ts'
import type { FloorRequestSpec } from './floor-recipes.ts'
import type {
  FloorActor,
  FloorBrowserInput,
  FloorBrowserSessionResult,
  FloorBrowserStep,
  FloorExchange,
  FloorOobQuery,
  FloorRecipeArgs,
  FloorRecipeContext,
  FloorRecipeDeps,
  FloorRecipeId,
  FloorRecipeStep,
  FloorRestoreCallback,
  FloorRestoreDegradationEvent,
  FloorRestoreHandle,
} from './floor-recipes-types.ts'
import { FloorRecipeAbort, carrierTextOf, isSuccess } from './floor-recipes-core.ts'

/** Persona handles the broker treats as unauthenticated. */
export const ANONYMOUS_ACTOR_HANDLES = new Set([
  '',
  'anon',
  'anonymous',
  'guest',
  'public',
  'unauthenticated',
])

/** Exchange budgets the facade passes in (the facade owns the bound constants). */
export interface RecipeContextLimits {
  /** Hard bound on recorded recipe exchanges per run. */
  readonly maxSteps: number
  /** Hard bound on `finally`-guarded cleanup/restore exchanges per run. */
  readonly maxRestoreSteps: number
}

/** Host-only race-runner stamp `sendBurst` puts on every exchange of one synchronized burst. */
interface HostRaceBatchStamp {
  /** Host-minted (`race_<uuid>`), one per burst; never sourced from deps, recipe args, or the target. */
  raceBatchId: string
  /** Host clock when the batch was dispatched to the race runner (epoch ms). */
  startedAt: number
  /** Host clock when the race runner returned the batch (epoch ms). */
  endedAt: number
}

interface RecordedMissing {
  roles: string[]
  side: FloorRequireSide
  message: string
}

function inferRequireSide(role: string): FloorRequireSide {
  if (/control|baseline|entitled|reset/i.test(role)) return 'control'
  if (/probe|tautology|contradiction|burst|sink|callback/i.test(role)) return 'probe'
  return 'harness'
}

export abstract class RecipeContextBase implements FloorRecipeContext {
  readonly runId: string
  readonly args: FloorRecipeArgs
  readonly steps: FloorRecipeStep[] = []
  readonly missing: RecordedMissing[] = []
  readonly restoreDegradations: FloorRestoreDegradationEvent[] = []
  private readonly deps: FloorRecipeDeps
  private readonly entries: ReceiptTranscriptEntry[] = []
  private readonly oobEvents: ReceiptOobEvent[] = []
  private readonly traces: ReceiptBrowserTrace[] = []
  private readonly restores: Array<{
    fn: FloorRestoreCallback
    meta?: FloorRestoreHandle | undefined
  }> = []
  private exchangeCount = 0
  private cleanupCount = 0

  private readonly limits: RecipeContextLimits

  constructor(args: FloorRecipeArgs, deps: FloorRecipeDeps, limits: RecipeContextLimits) {
    const cleanRunId = typeof deps.runId === 'string' ? deps.runId.trim() : ''
    if (!cleanRunId)
      throw new Error(
        'FloorRecipeDeps.runId is required (silent synthetic runId fallback is forbidden).',
      )
    this.runId = cleanRunId
    this.args = args
    this.deps = deps
    this.limits = limits
  }

  get exchangeIds(): string[] {
    return this.steps.map(step => step.exchangeId)
  }
  get oobEventIds(): string[] {
    return this.oobEvents.map(event => event.id)
  }
  bindEntryStamps(
    exchangeId: string,
    stamps: Partial<
      Pick<
        ReceiptTranscriptEntry,
        'hostBooleanPair' | 'hostRedirectCanaryHost' | 'hostRedirectCanary' | 'hostTimingChallenge'
      >
    >,
  ): void {
    const idx = this.entries.findIndex(e => e.exchangeId === exchangeId)
    if (idx >= 0) this.entries[idx] = { ...this.entries[idx]!, ...stamps }
  }
  transcript(): ReceiptTranscript {
    return {
      runId: this.runId,
      entries: [...this.entries],
      oobEvents: [...this.oobEvents],
      ...(this.traces.length > 0 ? { browserTraces: [...this.traces] } : {}),
    }
  }

  /** Project one Layer-1 exchange onto the recorded recipe step (owned by the facade subclass). */
  protected abstract buildRecordedStep(
    spec: FloorRequestSpec,
    exchange: FloorExchange,
    index: number,
    exchangeId: string,
  ): FloorRecipeStep

  /**
   * `race` is stamped only by `sendBurst` (never by the recipe, deps fixture, or target response):
   * the host-minted batch id plus the host clock's dispatch/completion bounds for the batch, which
   * mark the entry as one exchange of a host race-runner burst (`op: 'race'`).
   */
  private recordExchange(
    spec: FloorRequestSpec,
    exchange: FloorExchange,
    index: number,
    measuredDurationMs?: number,
    race?: HostRaceBatchStamp,
  ): FloorRecipeStep {
    const rawId = exchange.exchangeId ?? this.deps.nextExchangeId?.() ?? `fr-${index}`
    const exchangeId = this.entries.some(e => e.exchangeId === rawId) ? `${rawId}-${index}` : rawId
    const recorded = this.buildRecordedStep(spec, exchange, index, exchangeId)
    this.steps.push(recorded)
    this.entries.push({
      exchangeId,
      origin: this.args.origin,
      step: recorded.step,
      durationMs: exchange.durationMs ?? measuredDurationMs ?? 0,
      carrierText: exchange.carrierText ?? carrierTextOf(spec),
      evidenceRole: spec.role,
      ...(spec.hostBooleanPair ? { hostBooleanPair: spec.hostBooleanPair } : {}),
      ...(spec.hostRedirectCanary
        ? {
            hostRedirectCanaryHost: spec.hostRedirectCanary.host,
            hostRedirectCanary: spec.hostRedirectCanary,
          }
        : {}),
      ...(race
        ? {
            op: 'race',
            raceBatchId: race.raceBatchId,
            startedAt: race.startedAt,
            endedAt: race.endedAt,
          }
        : {}),
    })
    return recorded
  }

  /**
   * Best-effort non-transcript read used before `baseline_write` so a mutating recipe can capture
   * the owner's pre-test value for `finally` restoration without altering receipt transcripts.
   */
  async readPreBaselineSnapshot(spec: FloorRequestSpec): Promise<FloorExchange | null> {
    if (!spec.pathAndQuery.trim()) return null
    try {
      return await this.deps.request(spec)
    } catch {
      return null
    }
  }

  registerRestore(fn: FloorRestoreCallback, meta?: FloorRestoreHandle): void {
    this.restores.push({ fn, meta })
  }

  private async sendCleanup(
    spec: FloorRequestSpec,
    options: { recordInTranscript?: boolean } = {},
  ): Promise<FloorRecipeStep> {
    if (this.cleanupCount >= this.limits.maxRestoreSteps) {
      throw new Error(
        `Cleanup exceeded the ${this.limits.maxRestoreSteps}-exchange restore budget.`,
      )
    }
    if (!spec.pathAndQuery.trim()) {
      throw new Error(`Cleanup sent an empty path for role ${spec.role}.`)
    }
    this.cleanupCount += 1
    const startedAt = Date.now()
    const sender = this.deps.cleanupRequest ?? this.deps.request
    const exchange = await sender(spec)
    const durationMs = Math.max(0, Date.now() - startedAt)
    if (options.recordInTranscript) {
      this.exchangeCount += 1
      return this.recordExchange(spec, exchange, this.exchangeCount, durationMs)
    }
    const exchangeId = exchange.exchangeId ?? `fr-cleanup-${this.cleanupCount}`
    return this.buildRecordedStep(spec, exchange, this.cleanupCount, exchangeId)
  }

  async drainRestores(recipeId: FloorRecipeId): Promise<void> {
    if (this.restores.length === 0) return
    const pending = [...this.restores].reverse()
    this.restores.length = 0
    for (const item of pending) {
      let lastSpec: FloorRequestSpec | undefined
      let failedReason: string | null = null
      let failedStatus: number | null | undefined
      try {
        const result = await item.fn({
          sendCleanup: async (spec, opts) => {
            lastSpec = spec
            return this.sendCleanup(spec, opts)
          },
        })
        if (result && !isSuccess(result)) {
          failedStatus = result.exchange.status
          failedReason = `State restore returned non-2xx status (${result.exchange.status ?? 'no status'}).`
        }
      } catch (err) {
        failedReason = err instanceof Error ? err.message.slice(0, 300) : String(err).slice(0, 300)
      }
      if (failedReason !== null) {
        const actor = item.meta?.actor ?? lastSpec?.actor
        let sessionInvalidated = false
        let sessionReminted = false
        if (
          actor &&
          !ANONYMOUS_ACTOR_HANDLES.has(actor.handle.trim().toLowerCase()) &&
          this.deps.invalidatePersonaSession
        ) {
          try {
            const outcome = await this.deps.invalidatePersonaSession(actor)
            sessionInvalidated = Boolean(outcome?.invalidated)
            sessionReminted = Boolean(outcome?.reminted)
          } catch {
            // Session invalidation failure is itself captured by the degradation event below.
          }
        }
        const event: FloorRestoreDegradationEvent = {
          recipeId,
          role: item.meta?.role ?? lastSpec?.role ?? 'state_restore',
          actorHandle: actor?.handle ?? 'anonymous',
          origin: this.args.origin,
          method: (item.meta?.method ?? lastSpec?.method ?? this.args.method).toUpperCase(),
          pathAndQuery: item.meta?.pathAndQuery ?? lastSpec?.pathAndQuery ?? this.args.pathAndQuery,
          reason: failedReason,
          ...(failedStatus !== undefined ? { status: failedStatus } : {}),
          sessionInvalidated,
          sessionReminted,
        }
        this.restoreDegradations.push(event)
        try {
          this.deps.onRestoreDegradation?.(event)
        } catch {
          // Degradation telemetry must never mask the primary recipe result.
        }
      }
    }
  }

  async send(spec: FloorRequestSpec): Promise<FloorRecipeStep> {
    if (this.exchangeCount >= this.limits.maxSteps) {
      throw new FloorRecipeAbort(
        'step_budget_exceeded',
        `Recipe exceeded the ${this.limits.maxSteps}-exchange budget.`,
        ['step_budget'],
      )
    }
    if (!spec.pathAndQuery.trim()) {
      throw new FloorRecipeAbort(
        'recipe_error',
        `Recipe sent an empty path for role ${spec.role}.`,
        [spec.role],
      )
    }
    this.exchangeCount += 1
    const index = this.exchangeCount
    const startedAt = Date.now()
    const exchange = await this.deps.request(spec)
    return this.recordExchange(spec, exchange, index, Math.max(0, Date.now() - startedAt))
  }

  async sendBurst(specs: readonly FloorRequestSpec[]): Promise<FloorRecipeStep[]> {
    if (specs.length === 0) return []
    if (this.exchangeCount + specs.length > this.limits.maxSteps) {
      throw new FloorRecipeAbort(
        'step_budget_exceeded',
        `Recipe exceeded the ${this.limits.maxSteps}-exchange budget.`,
        ['step_budget'],
      )
    }
    for (const spec of specs) {
      if (!spec.pathAndQuery.trim()) {
        throw new FloorRecipeAbort(
          'recipe_error',
          `Recipe sent an empty path for role ${spec.role}.`,
          [spec.role],
        )
      }
    }
    const startIndex = this.exchangeCount + 1
    this.exchangeCount += specs.length
    // C-5: one host-minted batch id per synchronized burst, stamped on every burst entry together
    // with the host clock's dispatch/completion bounds, so the conserved_balance receipt rule can
    // prove the mutations ran in ONE host race-runner batch. The unsynchronized `Promise.all`
    // fallback is not the race runner and stays unstamped (the receipt rule then fails closed).
    if (!this.deps.burst) {
      const exchanges = await Promise.all(
        specs.map(spec => Promise.resolve(this.deps.request(spec))),
      )
      return specs.map((spec, idx) => this.recordExchange(spec, exchanges[idx]!, startIndex + idx))
    }
    const raceBatchId = `race_${randomUUID()}`
    const startedAt = Date.now()
    const exchanges = await this.deps.burst(specs)
    const race: HostRaceBatchStamp = {
      raceBatchId,
      startedAt,
      endedAt: Math.max(startedAt, Date.now()),
    }
    return specs.map((spec, idx) =>
      this.recordExchange(spec, exchanges[idx]!, startIndex + idx, undefined, race),
    )
  }

  async oob(query: FloorOobQuery): Promise<ReceiptOobEvent | null> {
    const event = this.deps.oob ? await this.deps.oob(query) : null
    if (event && !this.oobEvents.some(existing => existing.id === event.id))
      this.oobEvents.push(event)
    return event
  }

  async browser(input: FloorBrowserInput): Promise<ReceiptBrowserTrace | null> {
    const trace = this.deps.browserTrace ? await this.deps.browserTrace(input) : null
    if (trace && !this.traces.some(existing => existing.id === trace.id)) this.traces.push(trace)
    return trace
  }

  async browserSession(input: {
    origin: string
    steps: readonly FloorBrowserStep[]
    canaryToken: string
    actor: FloorActor
  }): Promise<FloorBrowserSessionResult | null> {
    const result = this.deps.browserSession ? await this.deps.browserSession(input) : null
    if (result)
      for (const trace of [
        ...result.traces,
        ...(result.cleanTraces ?? []).map(clean => ({ ...clean, sinks: [] })),
      ]) {
        if (!this.traces.some(existing => existing.id === trace.id)) this.traces.push(trace)
      }
    return result
  }

  require(condition: boolean, role: string, message: string, side?: FloorRequireSide): boolean {
    if (!condition)
      this.missing.push({ roles: [role], side: side ?? inferRequireSide(role), message })
    return condition
  }
}
