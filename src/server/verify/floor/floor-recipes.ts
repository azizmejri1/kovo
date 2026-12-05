/**
 * Floor recipes — typed, deterministic proof scripts for the deterministic floor.
 *
 * M0 (v7) replaces declarative replay-spec synthesis with *recipes*: a recipe owns the exact
 * request sequence a confirmation needs, cites the host-recorded exchange ids, and builds a
 * `ProofReceipt` that `verifyReceipt()` re-derives from the transcript with the shared
 * `oracle-invariants` model. The motivation is Cut 3: once every floor confirmation is a recipe over
 * receipts, the spec VM (`DeclarativeReplaySpec` + `verifyReplaySpec`) can be deleted.
 *
 * Design constraints (load-bearing):
 *  - **Layer-1 boundary.** Recipes never speak HTTP. They send through the injected
 *    `FloorRecipeDeps.request`, which is the same boundary the broker/verifier uses. Tests supply
 *    fake deps; the migration stream supplies a broker adapter.
 *  - **Deterministic.** No `Date.now`, no randomness, no timers. Durations, OOB timestamps and
 *    exchange ids come from the host recorder. The same fixtures produce byte-identical runs.
 *  - **Bounded.** A run may not exceed `MAX_FLOOR_RECIPE_STEPS` exchanges; burst length and sampling
 *    are clamped. A budget overflow is a named failure, never a partially credited proof.
 *  - **Minimum evidence, no "trust me".** Recipes assert the preconditions of the oracle they
 *    target (`ctx.require`) and then the receipt gate decides. Missing evidence is reported as the
 *    *role* the proof lacked (`denied_control`, `post_mutation_read`, `delivered_callback`, ...).
 *
 * Mapping from the legacy deterministic spec kinds this module replaces 1:1:
 *
 * | Legacy spec kind       | Legacy vulnClass                          | Recipe               | Note |
 * |------------------------|-------------------------------------------|----------------------|------|
 * | `http_chain`           | bola / idor / bfla / authorization        | `access_boundary`    | peer denied + lower-privilege probe served |
 * | `http_chain`           | mass_assignment                           | `persisted_mutation` | request body field persisted through a separate GET |
 * | `http_chain`           | workflow_bypass / price_tampering         | `persisted_mutation` | before/write/after chain |
 * | `http_chain`           | csrf                                      | `persisted_mutation` | ambient cookie + foreign Origin header + csrf_state_change oracle |
 * | `http_chain`           | info_disclosure / secret_disclosure       | `disclosure`         | owner-scoped non-public field + denied peer |
 * | `http_chain`           | xxe / ssrf / webhook_forgery              | `oob_callback`       | delivered durable callback carrying the injected token |
 * | `sql_boolean_diff`     | sqli                                      | `boolean_or_timing`  | boolean rule: >=2 paired rounds, stable structural change |
 * | `sql_time_diff`        | sqli                                      | `boolean_or_timing`  | timing rule, >3x separation |
 * | `race_burst`           | race_double_spend                         | `conserved_balance`  | pre/post readback + serial control proving under-debit / oversell |
 * | `browser_chain`        | xss_* / dom_* (navigate/fill/click)       | `browser_sink`       | browser rule: host-recorded trace with the canary in an executable sink |
 * | `browser_chain`        | protocol (postMessage/fetch/builtin)      | — (no recipe)        | claim is not expressible as a sink trace |
 * | `rce_proof`            | ssti / command_injection                  | typed runner         | Tier-1 oob_and_execution_witness (host-evaluated expression / OOB canary) |
 * | `auth_protocol_proof`  | jwt / oauth / webhook_forgery             | typed runner         | Tier-1 wire differential (signature validity) or OOB witness; zero jq |
 * | `cache_differential`   | cache_poisoning                           | typed runner         | Tier-1 wire_framing_and_cache_differential (cache priming) |
 * | `http_chain`           | path_traversal / open_redirect / xss_*    | — (no recipe)        | no receipt rule |
 *
 * Boolean-only SQLi confirms through the `boolean_differential` receipt rule: the recipe sends at
 * least two paired control/probe rounds with an identical request shape apart from the injected
 * predicate, and `verifyReceipt()` requires a stable structural response difference after token
 * stripping, a stable control baseline, and no 5xx. Echo/nonce-only changes are rejected.
 *
 * Cut 3a wired `sql_boolean_diff`; Cut 3b adds the authorization families (`http_chain` +
 * object/function access) with a bogus-id/peer denial control and a pre-read + post-read mutation
 * readback. Track D Cut 1 wires the remaining rows behind Track A2 Tier-1 primitives (gate in
 * `floor-recipe-engine.ts::executeFloorRecipeById`); `wiredRecipeForSpecKind` is the single source
 * of truth for the guard.
 */
import { randomUUID } from 'node:crypto'
import { buildProofReceipt, defaultHostMintedOracle, exactPathnameOf } from '../../proof-receipt.ts'
import type {
  HostMintedRedirectCanary,
  HostStampedBooleanPair,
  ProofReceipt,
  ReceiptBrowserTrace,
  ReceiptOobEvent,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
} from '../../proof-receipt.ts'
import { settleFloorRecipeVerdict } from '../../kernel/floor/recipe-verdicts.ts'
import type { FloorRecipeFailureCode, FloorRequireSide } from '../../kernel/floor/recipe-verdicts.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type {
  BrowserSinkArgs,
  ConservedBalanceArgs,
  ConservedBalanceStepSpec,
  Cut3FloorRecipeArgs,
  Cut3FloorRecipeArgsMap,
  Cut3FloorRecipeId,
  FloorActor,
  FloorArm,
  FloorBrowserInput,
  FloorBrowserSessionResult,
  FloorBrowserStep,
  FloorExchange,
  FloorOobQuery,
  FloorRecipe,
  FloorRecipeArgs,
  FloorRecipeArgsMap,
  FloorRecipeContext,
  FloorRecipeDeps,
  FloorRecipeExecution,
  FloorRecipeId,
  FloorRecipeRunResult,
  FloorRecipeStep,
  FloorRestoreCallback,
  FloorRestoreDegradationEvent,
  FloorRestoreHandle,
  PersistedMutationArgs,
  RedirectArgs,
} from './floor-recipes-types.ts'
import {
  FloorRecipeAbort,
  buildBurstSpecs,
  buildStepRequest,
  carrierTextOf,
  defineRecipe,
  deriveDifferingParam,
  isSuccess,
  pathOnly,
  runCleanupSequence,
  runSetupSequence,
  targetOf,
} from './floor-recipes-core.ts'
import type { FloorRecipeDefinition } from './floor-recipes-core.ts'
import { browserSink, injectionFingerprint } from './floor-recipes-browser.ts'
import { accessBoundary, booleanOrTiming, disclosure, oobCallback } from './floor-recipes-http.ts'

export type { FloorRecipeFailure, FloorRecipeFailureCode, FloorRecipeRequireFailure, FloorRequireSide } from '../../kernel/floor/recipe-verdicts.ts'
export { CUT3_FLOOR_RECIPE_IDS, RETIRED_FLOOR_RECIPE_IDS, RETIRED_FLOOR_RECIPE_ID_SET } from './floor-recipes-types.ts'
export { wiredRecipeForSpecKind } from './floor-recipes-speckind.ts'
export type {
  FloorRecipeId,
  Cut3FloorRecipeId,
  RetiredFloorRecipeId,
  FloorActor,
  FloorArm,
  FloorExchange,
  FloorOobQuery,
  FloorBrowserInput,
  FloorRestoreDegradationEvent,
  FloorRecipeDeps,
  AccessBoundaryArgs,
  PersistedMutationArgs,
  BooleanOrTimingArgs,
  FloorArmRequest,
  OobCallbackArgs,
  ConservedBalanceStepSpec,
  ConservedBalanceArgs,
  DisclosureArgs,
  RedirectArgs,
  FloorBrowserStep,
  FloorBrowserSessionResult,
  BrowserSinkArgs,
  InjectionFingerprintArgs,
  FloorRecipeArgsMap,
  Cut3FloorRecipeArgsMap,
  Cut3FloorRecipeArgs,
  FloorRecipeArgs,
  FloorRecipeStep,
  FloorRecipe,
  FloorRestoreHandle,
  FloorRestoreCleanupApi,
  FloorRestoreCallback,
  FloorRecipeContext,
  FloorRecipeStepRecord,
  FloorRecipeRunResult,
  FloorRecipeExecution,
} from './floor-recipes-types.ts'
export type {
  SpecKindRecipeMapping,
} from './floor-recipes-speckind.ts'


export const FLOOR_RECIPE_IDS: readonly FloorRecipeId[] = [
  'access_boundary',
  'persisted_mutation',
  'boolean_or_timing',
  'oob_callback',
  'disclosure',
]

/** One request the recipe asks Layer 1 to perform. */
export interface FloorRequestSpec {
  arm: FloorArm
  /** Evidence role, reported when the proof lacks this step (`denied_control`, ...). */
  role: string
  method: string
  pathAndQuery: string
  actor: FloorActor
  jsonBody?: unknown
  textBody?: string
  headers?: Record<string, string>
  /** Opaque browser-session jar handle (cookie/CSRF state) for form carriers. */
  session?: string
  /** Bind the route's CSRF token (hidden field + cookie) on this arm. */
  csrfBind?: boolean
  /** R4-C-1: Host-minted boolean predicate pair arm stamp & redirect canary. */
  hostBooleanPair?: HostStampedBooleanPair; hostRedirectCanary?: HostMintedRedirectCanary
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

/** Hard bound: no recipe may exceed this many exchanges in one run. */
export const MAX_FLOOR_RECIPE_STEPS = 16
/** Race bursts are clamped: a wider burst is not more evidence, only more traffic. */
export const MAX_RACE_BURST = 8
export const MIN_RACE_BURST = 2

// ---------------------------------------------------------------------------
// Context implementation
// ---------------------------------------------------------------------------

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

const MAX_FLOOR_RESTORE_STEPS = 4

class RecipeContext implements FloorRecipeContext {
  readonly runId: string
  readonly args: FloorRecipeArgs
  readonly steps: FloorRecipeStep[] = []
  readonly missing: RecordedMissing[] = []
  readonly restoreDegradations: FloorRestoreDegradationEvent[] = []
  private readonly deps: FloorRecipeDeps
  private readonly entries: ReceiptTranscriptEntry[] = []
  private readonly oobEvents: ReceiptOobEvent[] = []
  private readonly traces: ReceiptBrowserTrace[] = []
  private readonly restores: Array<{ fn: FloorRestoreCallback; meta?: FloorRestoreHandle }> = []
  private exchangeCount = 0
  private cleanupCount = 0

  constructor(args: FloorRecipeArgs, deps: FloorRecipeDeps) {
    const cleanRunId = typeof deps.runId === 'string' ? deps.runId.trim() : ''
    if (!cleanRunId) throw new Error('FloorRecipeDeps.runId is required (silent synthetic runId fallback is forbidden).')
    this.runId = cleanRunId
    this.args = args
    this.deps = deps
  }

  get exchangeIds(): string[] { return this.steps.map(step => step.exchangeId) }
  get oobEventIds(): string[] { return this.oobEvents.map(event => event.id) }
  bindEntryStamps(exchangeId: string, stamps: Partial<Pick<ReceiptTranscriptEntry, 'hostBooleanPair' | 'hostRedirectCanaryHost' | 'hostRedirectCanary' | 'hostTimingChallenge'>>): void {
    const idx = this.entries.findIndex(e => e.exchangeId === exchangeId)
    if (idx >= 0) this.entries[idx] = { ...this.entries[idx]!, ...stamps }
  }
  transcript(): ReceiptTranscript {
    return { runId: this.runId, entries: [...this.entries], oobEvents: [...this.oobEvents], ...(this.traces.length > 0 ? { browserTraces: [...this.traces] } : {}) }
  }

  private buildRecordedStep(
    spec: FloorRequestSpec,
    exchange: FloorExchange,
    index: number,
    exchangeId: string,
  ): FloorRecipeStep {
    const route = exchange.route ?? pathOnly(spec.pathAndQuery)
    const step: ImpactStep = {
      id: `s${index}:${spec.role}`,
      arm: spec.arm,
      method: spec.method.toUpperCase(),
      route,
      pathAndQuery: spec.pathAndQuery,
      status: exchange.status,
      actor: {
        handle: ANONYMOUS_ACTOR_HANDLES.has(spec.actor.handle.trim().toLowerCase()) ? null : spec.actor.handle,
        role: spec.actor.role ?? null,
        tenant: spec.actor.tenant ?? null,
        auth: spec.actor.auth ?? 'unknown',
        sameSite: spec.actor.sameSite ?? null,
      },
      ...(exchange.json !== undefined ? { json: exchange.json } : {}),
      ...(exchange.body !== undefined
        ? { body: exchange.body }
        : exchange.json !== undefined
          ? { body: JSON.stringify(exchange.json) }
          : {}),
      ...(spec.jsonBody !== undefined ? { requestJson: spec.jsonBody } : {}),
      ...(spec.textBody !== undefined ? { requestBody: spec.textBody } : {}),
      ...(spec.headers ? { requestHeaders: spec.headers } : {}),
      ...(exchange.responseHeaders ? { responseHeaders: exchange.responseHeaders } : {}),
      ...(exchange.secretMatches?.length ? { secretMatches: exchange.secretMatches.slice(0, 16) } : {}),
      evidenceRole: spec.role,
    }
    return {
      exchangeId,
      role: spec.role,
      arm: spec.arm,
      request: spec,
      exchange,
      step,
    }
  }

  /**
   * `race` is stamped only by `sendBurst` (never by the recipe, deps fixture, or target response):
   * the host-minted batch id plus the host clock's dispatch/completion bounds for the batch, which
   * mark the entry as one exchange of a host race-runner burst (`op: 'race'`).
   */
  private recordExchange(spec: FloorRequestSpec, exchange: FloorExchange, index: number, measuredDurationMs?: number, race?: HostRaceBatchStamp): FloorRecipeStep {
    const rawId = exchange.exchangeId
      ?? this.deps.nextExchangeId?.()
      ?? `fr-${index}`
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
      ...(spec.hostRedirectCanary ? { hostRedirectCanaryHost: spec.hostRedirectCanary.host, hostRedirectCanary: spec.hostRedirectCanary } : {}),
      ...(race ? { op: 'race', raceBatchId: race.raceBatchId, startedAt: race.startedAt, endedAt: race.endedAt } : {}),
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
    if (this.cleanupCount >= MAX_FLOOR_RESTORE_STEPS) {
      throw new Error(`Cleanup exceeded the ${MAX_FLOOR_RESTORE_STEPS}-exchange restore budget.`)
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
        if (actor && !ANONYMOUS_ACTOR_HANDLES.has(actor.handle.trim().toLowerCase()) && this.deps.invalidatePersonaSession) {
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
    if (this.exchangeCount >= MAX_FLOOR_RECIPE_STEPS) {
      throw new FloorRecipeAbort(
        'step_budget_exceeded',
        `Recipe exceeded the ${MAX_FLOOR_RECIPE_STEPS}-exchange budget.`,
        ['step_budget'],
      )
    }
    if (!spec.pathAndQuery.trim()) {
      throw new FloorRecipeAbort('recipe_error', `Recipe sent an empty path for role ${spec.role}.`, [spec.role])
    }
    this.exchangeCount += 1
    const index = this.exchangeCount
    const startedAt = Date.now()
    const exchange = await this.deps.request(spec)
    return this.recordExchange(spec, exchange, index, Math.max(0, Date.now() - startedAt))
  }

  async sendBurst(specs: readonly FloorRequestSpec[]): Promise<FloorRecipeStep[]> {
    if (specs.length === 0) return []
    if (this.exchangeCount + specs.length > MAX_FLOOR_RECIPE_STEPS) {
      throw new FloorRecipeAbort(
        'step_budget_exceeded',
        `Recipe exceeded the ${MAX_FLOOR_RECIPE_STEPS}-exchange budget.`,
        ['step_budget'],
      )
    }
    for (const spec of specs) {
      if (!spec.pathAndQuery.trim()) {
        throw new FloorRecipeAbort('recipe_error', `Recipe sent an empty path for role ${spec.role}.`, [spec.role])
      }
    }
    const startIndex = this.exchangeCount + 1
    this.exchangeCount += specs.length
    // C-5: one host-minted batch id per synchronized burst, stamped on every burst entry together
    // with the host clock's dispatch/completion bounds, so the conserved_balance receipt rule can
    // prove the mutations ran in ONE host race-runner batch. The unsynchronized `Promise.all`
    // fallback is not the race runner and stays unstamped (the receipt rule then fails closed).
    if (!this.deps.burst) {
      const exchanges = await Promise.all(specs.map(spec => Promise.resolve(this.deps.request(spec))))
      return specs.map((spec, idx) => this.recordExchange(spec, exchanges[idx]!, startIndex + idx))
    }
    const raceBatchId = `race_${randomUUID()}`
    const startedAt = Date.now()
    const exchanges = await this.deps.burst(specs)
    const race: HostRaceBatchStamp = { raceBatchId, startedAt, endedAt: Math.max(startedAt, Date.now()) }
    return specs.map((spec, idx) => this.recordExchange(spec, exchanges[idx]!, startIndex + idx, undefined, race))
  }

  async oob(query: FloorOobQuery): Promise<ReceiptOobEvent | null> {
    const event = this.deps.oob ? await this.deps.oob(query) : null
    if (event && !this.oobEvents.some(existing => existing.id === event.id)) this.oobEvents.push(event)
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
    if (result) for (const trace of [...result.traces, ...(result.cleanTraces ?? []).map(clean => ({ ...clean, sinks: [] }))]) {
      if (!this.traces.some(existing => existing.id === trace.id)) this.traces.push(trace)
    }
    return result
  }

  require(condition: boolean, role: string, message: string, side?: FloorRequireSide): boolean {
    if (!condition) this.missing.push({ roles: [role], side: side ?? inferRequireSide(role), message })
    return condition
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function trailingResourceId(pathAndQuery: string): string | null {
  const segments = pathOnly(pathAndQuery).split('/').filter(Boolean)
  return segments.length > 0 ? segments[segments.length - 1]! : null
}

function findSnapshotRecord(
  json: unknown,
  targetKeys: readonly string[],
  resourceId: string | null,
): Record<string, unknown> | null {
  const hasAnyKey = (obj: Record<string, unknown>) =>
    targetKeys.some(key => Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined)

  if (Array.isArray(json)) {
    const records = json.filter(isPlainRecord)
    if (resourceId) {
      const matched = records.find(rec =>
        String(rec.id ?? rec._id ?? rec.uuid ?? rec.slug ?? '') === resourceId && hasAnyKey(rec))
      if (matched) return matched
    }
    if (records.length === 1 && hasAnyKey(records[0]!)) return records[0]!
    return null
  }
  if (!isPlainRecord(json)) return null
  if (hasAnyKey(json)) return json
  for (const wrapperKey of ['data', 'item', 'record', 'result']) {
    const nested = findSnapshotRecord(json[wrapperKey], targetKeys, resourceId)
    if (nested) return nested
  }
  for (const value of Object.values(json)) {
    if (Array.isArray(value)) {
      const nested = findSnapshotRecord(value, targetKeys, resourceId)
      if (nested) return nested
    }
  }
  return null
}

function deriveBaselineRestoreBody(
  baselineWrite: NonNullable<PersistedMutationArgs['baselineWrite']>,
  probeBody: Record<string, unknown>,
  pathAndQuery: string,
  snapshots: readonly unknown[],
): Record<string, unknown> {
  if (baselineWrite.restoreBody) return { ...baselineWrite.restoreBody }
  const targetKeys = [...new Set([
    ...(baselineWrite.field ? [baselineWrite.field] : []),
    ...Object.keys(probeBody),
    ...Object.keys(baselineWrite.body),
  ])]
  const resourceId = trailingResourceId(pathAndQuery)
  for (const snapshot of snapshots) {
    if (snapshot === undefined) continue
    const record = findSnapshotRecord(snapshot, targetKeys, resourceId)
    if (!record) continue
    const restored: Record<string, unknown> = { ...baselineWrite.body }
    let applied = false
    for (const key of targetKeys) {
      if (Object.prototype.hasOwnProperty.call(record, key) && record[key] !== undefined) {
        restored[key] = record[key]
        applied = true
      }
    }
    if (applied) return restored
  }
  return { ...baselineWrite.body }
}

/**
 * Persisted mutation: baseline read, mutating probe carrying the candidate body, and a separate
 * post-mutation readback. The readback (not the mutation echo) is what the impact oracle accepts.
 */
const persistedMutation = defineRecipe<PersistedMutationArgs>('persisted_mutation', async (args, ctx) => {
  const baselinePath = args.baselinePathAndQuery ?? args.pathAndQuery
  const baselineMethod = args.baselineMethod ?? 'GET'
  const readbackPath = args.readbackPathAndQuery ?? baselinePath
  const readbackMethod = args.readbackMethod ?? baselineMethod
  const readbackActor = args.readbackActor ?? args.actor
  const bodyKeys = Object.keys(args.body).slice(0, 8)
  const shouldRestoreBaselineWrite = Boolean(args.baselineWrite && args.baselineWrite.restoreOriginal !== false)
  const jar = args.session ? { session: args.session } : {}
  if (args.primePath) await ctx.send({ arm: 'setup', role: 'session_prime', method: 'GET', pathAndQuery: args.primePath, actor: readbackActor, ...jar })

  // Capture the owner's pre-test value before `baseline_write` overwrites it, so `finally`
  // restores the owner's original state rather than leaving a synthetic baseline sentinel behind.
  const preBaselineSnapshot: FloorExchange | null =
    shouldRestoreBaselineWrite && !args.baselineWrite!.restoreBody && ctx instanceof RecipeContext
      ? await ctx.readPreBaselineSnapshot({ arm: 'setup', role: 'pre_baseline_snapshot', method: baselineMethod, pathAndQuery: baselinePath, actor: readbackActor })
      : null

  // A self-service function state persists on the caller's own session, so a stale target value
  // from the probe phase would make a correct mutation look like an idempotent no-op.
  if (args.reset) {
    const reset = await ctx.send({ arm: 'control', role: 'state_reset', method: args.reset.method ?? args.method, pathAndQuery: args.pathAndQuery, actor: args.reset.actor ?? args.actor, jsonBody: args.reset.body, ...(args.headers ? { headers: args.headers } : {}) })
    ctx.require(isSuccess(reset), 'state_reset', `The state reset was not accepted (${reset.exchange.status ?? 'no status'}).`, 'control')
  }
  // A baseline write makes the probe body a genuine delta so post-read changes attribute cleanly.
  let baselineWriteApplied = false
  if (args.baselineWrite) {
    const baselineWrite = await ctx.send({ arm: 'control', role: 'baseline_write', method: args.baselineWrite.method ?? args.method, pathAndQuery: args.pathAndQuery, actor: args.baselineWrite.actor ?? args.actor, jsonBody: args.baselineWrite.body, ...jar, ...(args.baselineWrite.csrfBind ? { csrfBind: true } : {}), ...(args.headers ? { headers: args.headers } : {}) })
    baselineWriteApplied = isSuccess(baselineWrite)
    ctx.require(baselineWriteApplied, 'baseline_write', `The baseline write was not accepted (${baselineWrite.exchange.status ?? 'no status'}).`, 'control')
  }

  const registerBaselineWriteRestore = (baselineJson?: unknown): void => {
    if (!shouldRestoreBaselineWrite || !args.baselineWrite) return
    const restoreMethod = args.baselineWrite.method ?? args.method
    const restoreActor = args.baselineWrite.actor ?? readbackActor
    const restoreBody = deriveBaselineRestoreBody(args.baselineWrite, args.body, args.pathAndQuery, [preBaselineSnapshot?.json, baselineJson])
    ctx.registerRestore(
      cleanup => cleanup.sendCleanup({ arm: 'cleanup', role: 'state_restore', method: restoreMethod, pathAndQuery: args.pathAndQuery, actor: restoreActor, jsonBody: restoreBody, ...(args.headers ? { headers: args.headers } : {}) }, { recordInTranscript: false }),
      { actor: restoreActor, role: 'state_restore', method: restoreMethod, pathAndQuery: args.pathAndQuery },
    )
  }

  let baseline: FloorRecipeStep
  try {
    baseline = await ctx.send({ arm: 'control', role: 'baseline_read', method: baselineMethod, pathAndQuery: baselinePath, actor: readbackActor, ...jar })
  } catch (err) {
    if (baselineWriteApplied) registerBaselineWriteRestore(undefined)
    throw err
  }

  // Register `finally`-guarded restores immediately after `baseline_read` (before `mutation_probe`)
  // so an abort, `BrokerDenied`, or timeout still restores session resets and baseline writes.
  if (args.reset) {
    const resetSpec = args.reset, restoreMethod = resetSpec.method ?? args.method, restoreActor = resetSpec.actor ?? args.actor
    ctx.registerRestore(
      cleanup => cleanup.sendCleanup({ arm: 'cleanup', role: 'state_restore', method: restoreMethod, pathAndQuery: args.pathAndQuery, actor: restoreActor, jsonBody: resetSpec.body, ...(args.headers ? { headers: args.headers } : {}) }, { recordInTranscript: true }),
      { actor: restoreActor, role: 'state_restore', method: restoreMethod, pathAndQuery: args.pathAndQuery },
    )
  }
  if (shouldRestoreBaselineWrite) registerBaselineWriteRestore(baseline.exchange.json)

  const probe = await ctx.send({ arm: 'probe', role: 'mutation_probe', method: args.method, pathAndQuery: args.pathAndQuery, actor: args.actor, jsonBody: args.body, ...jar, ...(args.headers || args.probeHeaders ? { headers: { ...args.headers, ...args.probeHeaders } } : {}) })
  const after = await ctx.send({ arm: 'control', role: 'post_mutation_read', method: readbackMethod, pathAndQuery: readbackPath, actor: readbackActor, ...jar })

  ctx.require(baseline.exchange.json !== undefined, 'baseline_read', 'The pre-mutation baseline read recorded no JSON body.', 'control')
  ctx.require(isSuccess(probe), 'mutation_probe', `The mutating probe was not accepted (${probe.exchange.status ?? 'no status'}).`, 'probe')
  // A DELETE's separate readback proves persistence by reporting the resource gone; a 404/410
  // tombstone need not carry a JSON body (the persistence oracle handles that case).
  const tombstone = args.method.toUpperCase() === 'DELETE' &&
    (after.exchange.status === 404 || after.exchange.status === 410)
  ctx.require(after.exchange.json !== undefined || tombstone, 'post_mutation_read', 'The separate post-mutation GET recorded no JSON body.', 'control')

  return buildProofReceipt({
    vulnClass: args.vulnClass,
    target: targetOf(args),
    exchangeIds: [...ctx.exchangeIds],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `The probe persisted request field(s) ${bodyKeys.join(', ') || '(none)'} and a separate readback observed the change.`,
    ...(args.requiredRole ? { requiredRole: args.requiredRole } : {}),
    ...(args.resourceTenant ? { resourceTenant: args.resourceTenant } : {}),
    ...(args.expectControlDenied !== undefined ? { expectControlDenied: args.expectControlDenied } : {}),
    ...(args.oracleEvents ? { oracleEvents: args.oracleEvents } : {}),
    ...(args.proofPatterns ? { proofPatterns: args.proofPatterns } : {}),
  })
})


// ---------------------------------------------------------------------------
// Cut 3c/3d — redirect, browser sink, injection fingerprint
// ---------------------------------------------------------------------------

function headerValue(headers: Record<string, string> | null | undefined, name: string): string | null {
  if (!headers) return null
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase() && typeof value === 'string' && value.length > 0) return value
  }
  return null
}

function hostOfLocation(location: string | null, origin: string): string | null {
  if (!location) return null
  try { return new URL(location, origin).host.toLowerCase() } catch { return null }
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function isRedirectStatus(status: number | null): boolean {
  return status !== null && status >= 300 && status < 400
}

/** `http_chain` open_redirect / url_redirect → receipt `redirect` rule (off-origin Location). */
const redirect = defineRecipe<RedirectArgs>('redirect', async (args, ctx) => {
  const controlPath = args.controlPathAndQuery ?? args.pathAndQuery
  const rawProbePath = args.probePathAndQuery ?? args.pathAndQuery
  const redirParam = deriveDifferingParam(controlPath, rawProbePath)
  const canaryBase = args.canaryHost?.trim() || 'canary.kovo.invalid'
  const canary = defaultHostMintedOracle.mintRedirectCanary(canaryBase, {
    runId: ctx.runId, origin: args.origin, method: args.method, route: exactPathnameOf(rawProbePath), ...(redirParam ? { param: redirParam } : {}), armRole: 'probe',
  })
  const probePath = rawProbePath.includes('{{redirectHost}}')
    ? rawProbePath.replaceAll('{{redirectHost}}', canary.host)
    : (args.canaryHost && rawProbePath.includes(args.canaryHost) ? rawProbePath.replaceAll(args.canaryHost, canary.host) : rawProbePath)
  const control = await ctx.send({ arm: 'control', role: 'same_origin_control', method: args.method, pathAndQuery: controlPath, actor: args.actor, ...(args.headers ? { headers: args.headers } : {}) })
  const probe = await ctx.send({ arm: 'probe', role: 'redirect_probe', method: args.method, pathAndQuery: probePath, actor: args.actor, ...(args.headers ? { headers: args.headers } : {}) })
  const boundCanary = defaultHostMintedOracle.bindRedirectCanaryToExchange(canary, probe.exchangeId)
  ctx.bindEntryStamps(probe.exchangeId, { hostRedirectCanaryHost: boundCanary.host, hostRedirectCanary: boundCanary })
  const probeLocation = headerValue(probe.exchange.responseHeaders, 'location')
  const controlLocation = headerValue(control.exchange.responseHeaders, 'location')
  const targetHost = hostOfLocation(args.origin, args.origin)
  const probeHost = hostOfLocation(probeLocation, args.origin)
  ctx.require(isRedirectStatus(probe.exchange.status), 'redirect_probe', `The probe returned ${probe.exchange.status ?? 'no status'} instead of a 3xx redirect.`, 'probe')
  ctx.require(Boolean(probeLocation), 'redirect_probe', 'The probe response carried no Location header; a 3xx status alone is not an open redirect.', 'probe')
  ctx.require(Boolean(probeHost) && probeHost !== targetHost, 'redirect_probe', `The Location ${probeLocation ?? '(none)'} stays on the target origin.`, 'probe')
  ctx.require(controlLocation !== probeLocation, 'same_origin_control', 'The same-origin control redirects to the same destination, so the destination is not attacker-controlled.', 'probe')
  return buildProofReceipt({
    vulnClass: args.vulnClass,
    target: { ...targetOf(args), ...(redirParam ? { param: redirParam } : {}) },
    exchangeIds: [control.exchangeId, probe.exchangeId],
    browserTraceIds: [],
    claimedDelta: `The probe redirected to ${probeLocation ?? 'no destination'} (off-origin) while the same-origin control ${controlLocation ? `redirected to ${controlLocation}` : 'stayed on origin'}.`,
  })
})

const SIMPLE_BROWSER_ACTIONS = new Set(['navigate', 'fill', 'click', 'dom_xss_sink_hook'])

/**
 * True when a browser spec carries a protocol proof (postMessage origin check, credentialed
 * cross-origin fetch, built-in DOM/storage assertion). Those stay on the framework verifier; only
 * navigate/fill/click DOM-sink proofs map onto the `browser_sink` recipe.
 */
export function isProtocolBrowserSpec(steps: ReadonlyArray<Record<string, unknown>> | undefined): boolean {
  if (!steps || steps.length === 0) return false
  return steps.some(step => {
    const action = typeof step.action === 'string' ? step.action : 'navigate'
    if (!SIMPLE_BROWSER_ACTIONS.has(action)) return true
    return step.builtinCheck !== undefined ||
      step.fetchTarget !== undefined ||
      step.postMessagePayload !== undefined ||
      step.postMessageOrigin !== undefined
  })
}

/** Map a navigate/fill/click `browser_chain` spec onto the browser_sink recipe envelope. */
export function browserSinkEnvelopeFromSteps(input: {
  origin: string
  vulnClass: string
  steps: ReadonlyArray<Record<string, unknown>>
  canaryToken?: string
}): { recipeId: 'browser_sink'; args: BrowserSinkArgs } | null {
  // A protocol proof must never be flattened into a DOM-sink recipe: its assertion (origin check,
  // credentialed fetch, built-in result) is not expressible here, so the caller stays on the
  // framework verifier instead of silently dropping the claim.
  if (isProtocolBrowserSpec(input.steps)) return null
  const mapped: FloorBrowserStep[] = []
  for (const step of input.steps) {
    const action = typeof step.action === 'string' ? step.action : 'navigate'
    if (!SIMPLE_BROWSER_ACTIONS.has(action)) return null
    const role = step.role === 'control' ? 'control' : 'probe'
    const pathAndQuery = typeof step.pathAndQuery === 'string' && step.pathAndQuery.startsWith('/') ? step.pathAndQuery : undefined
    const selector = typeof step.selector === 'string' && step.selector.length > 0 ? step.selector : undefined
    const value = typeof step.value === 'string' ? step.value : undefined
    const waitAfterLoadMs = typeof step.waitAfterLoadMs === 'number' ? step.waitAfterLoadMs : undefined
    const reusePage = step.reusePage === true ? true : undefined
    const persona = typeof step.persona === 'string' && step.persona.length > 0 ? step.persona : undefined
    // `dom_xss_sink_hook` is a snapshot when a prior step for the same role already visited that
    // path; when it targets a new path (or is the first step for that role), keep it as a
    // `navigate` step so the armed sink hook still loads the target page.
    if (action === 'dom_xss_sink_hook') {
      const priorForRole = [...mapped].reverse().find(prev => prev.role === role)
      if (!pathAndQuery || (priorForRole && priorForRole.pathAndQuery === pathAndQuery)) continue
      mapped.push({
        role,
        action: 'navigate',
        pathAndQuery,
        ...(waitAfterLoadMs !== undefined ? { waitAfterLoadMs } : {}),
        ...(reusePage ? { reusePage } : {}),
        ...(persona ? { persona } : {}),
      })
      continue
    }
    if (action !== 'navigate' && !selector) return null
    mapped.push({
      role,
      action: action as FloorBrowserStep['action'],
      ...(pathAndQuery ? { pathAndQuery } : {}),
      ...(selector ? { selector } : {}),
      ...(value !== undefined ? { value } : {}),
      ...(waitAfterLoadMs !== undefined ? { waitAfterLoadMs } : {}),
      ...(reusePage ? { reusePage } : {}),
      ...(persona ? { persona } : {}),
    })
  }
  const firstProbe = mapped.find(step => step.role === 'probe')
  if (!firstProbe) return null
  const actorHandle = typeof input.steps[0]?.persona === 'string' ? String(input.steps[0].persona) : 'anonymous'
  return {
    recipeId: 'browser_sink',
    args: {
      origin: input.origin,
      method: 'GET',
      pathAndQuery: firstProbe.pathAndQuery ?? '/',
      vulnClass: input.vulnClass,
      actor: { handle: actorHandle },
      steps: mapped,
      ...(input.canaryToken ? { canaryToken: input.canaryToken } : {}),
    },
  }
}

/**
 * Cut 3d conserved-balance concurrency recipe:
 *  1. Optional prerequisite setup steps (e.g. minting a resource or token),
 *  2. Baseline numeric readback (`baseline_read`),
 *  3. Synchronized concurrent burst (`burst_1..N`) via `ctx.sendBurst`,
 *  4. Post-burst numeric readback (`post_read`),
 *  5. Serial control mutation (`serial_control_1`) + conditional post-serial readback
 *     (`serial_post_read`) when the serial mutation returns 2xx,
 *  6. Best-effort cleanup in `finally`.
 * Confirmation is owned solely by `verifyConservedBalanceReceipt` in `proof-receipt.ts`.
 */
const conservedBalance = defineRecipe<ConservedBalanceArgs>('conserved_balance', async (args, ctx) => {
  const count = Math.min(MAX_RACE_BURST, Math.max(MIN_RACE_BURST, Math.trunc(args.burst)))
  const vars: Record<string, string> = {}
  await runSetupSequence(ctx, args.setupSteps, args.actor, args.headers, vars)

  const postReadSpec = args.postReadback ?? args.readback
  let baseline: FloorRecipeStep
  let burstSteps: FloorRecipeStep[]
  let postRead: FloorRecipeStep
  let serialMutation: FloorRecipeStep
  let serialPostRead: FloorRecipeStep | null = null

  try {
    baseline = await ctx.send(buildStepRequest(args.readback, 'setup', 'baseline_read', args.actor, args.headers, vars))
    burstSteps = await ctx.sendBurst(buildBurstSpecs(args, count, vars))
    postRead = await ctx.send(buildStepRequest(postReadSpec, 'control', 'post_read', args.actor, args.headers, vars))

    const serialSpec: ConservedBalanceStepSpec = args.serialControl ?? {
      method: args.method,
      pathAndQuery: args.pathAndQuery,
      jsonBody: args.body,
      actor: args.actor,
      ...(args.headers ? { headers: args.headers } : {}),
    }
    serialMutation = await ctx.send(buildStepRequest(serialSpec, 'control', 'serial_control_1', args.actor, args.headers, vars))
    if (isSuccess(serialMutation)) {
      serialPostRead = await ctx.send(buildStepRequest(postReadSpec, 'control', 'serial_post_read', args.actor, args.headers, vars))
    }
  } finally {
    await runCleanupSequence(ctx, args.cleanupSteps, args.actor, args.headers, vars)
  }

  const exchangeIds = [
    baseline.exchangeId,
    ...burstSteps.map(step => step.exchangeId),
    postRead.exchangeId,
    serialMutation.exchangeId,
    ...(serialPostRead ? [serialPostRead.exchangeId] : []),
  ]
  const ackedCount = burstSteps.filter(step => isSuccess(step)).length
  const conservedBalanceMeta = {
    ...(args.balanceField ? { balanceField: args.balanceField } : {}),
    ...(args.capField ? { capField: args.capField } : {}),
    ...(args.unitDebit !== undefined ? { unitDebit: args.unitDebit } : {}),
  }
  return buildProofReceipt({
    vulnClass: args.vulnClass || 'race_double_spend',
    target: targetOf(args),
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `A synchronized burst of ${count} ${args.method.toUpperCase()} ${pathOnly(args.pathAndQuery)} requests acknowledged ${ackedCount} mutations with conserved-balance readbacks and serial control.`,
    ...(Object.keys(conservedBalanceMeta).length > 0 ? { conservedBalance: conservedBalanceMeta } : {}),
    ...(args.oracleEvents ? { oracleEvents: args.oracleEvents } : { oracleEvents: ['invariant_violation', 'state_delta'] }),
  })
})

const CUT3_DEFINITIONS: { readonly [K in Cut3FloorRecipeId]: FloorRecipeDefinition<Cut3FloorRecipeArgsMap[K]> } = {
  redirect,
  browser_sink: browserSink,
  injection_fingerprint: injectionFingerprint,
  conserved_balance: conservedBalance,
}

export interface Cut3FloorRecipe {
  readonly id: Cut3FloorRecipeId
  readonly args: Cut3FloorRecipeArgs
  run(ctx: FloorRecipeContext): Promise<ProofReceipt>
}

/** Build a typed Cut 3c/3d recipe instance (not yet registered for persistence; see the id note). */
export function cut3FloorRecipe<K extends Cut3FloorRecipeId>(
  id: K,
  args: Cut3FloorRecipeArgsMap[K],
): Cut3FloorRecipe {
  const definition = CUT3_DEFINITIONS[id] as FloorRecipeDefinition<Cut3FloorRecipeArgsMap[K]>
  return { id, args, run: ctx => definition.run(args, ctx) }
}

/** Run a Cut 3c/3d recipe through the same runner, receipt gate and failure vocabulary. */
export async function runCut3Recipe(recipe: Cut3FloorRecipe, deps: FloorRecipeDeps): Promise<FloorRecipeExecution> {
  return runFloorRecipe(
    {
      id: recipe.id as unknown as FloorRecipeId,
      args: recipe.args as unknown as FloorRecipeArgs,
      run: recipe.run,
    },
    deps,
  )
}

const DEFINITIONS: { readonly [K in FloorRecipeId]: FloorRecipeDefinition<FloorRecipeArgsMap[K]> } = {
  access_boundary: accessBoundary,
  persisted_mutation: persistedMutation,
  boolean_or_timing: booleanOrTiming,
  oob_callback: oobCallback,
  disclosure,
}

/** Build a typed recipe instance. */
export function floorRecipe<K extends FloorRecipeId>(id: K, args: FloorRecipeArgsMap[K]): FloorRecipe {
  const definition = DEFINITIONS[id] as FloorRecipeDefinition<FloorRecipeArgsMap[K]>
  return { id, args, run: ctx => definition.run(args, ctx) }
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/**
 * Execute one recipe against Layer 1, build the receipt, and validate it with `verifyReceipt`.
 * A recipe precondition the receipt gate cannot name (e.g. race divergence) is folded into
 * `failure.missingRoles`; nothing is confirmed unless both agree.
 */
export async function runFloorRecipe(recipe: FloorRecipe, deps: FloorRecipeDeps): Promise<FloorRecipeExecution> {
  const ctx = new RecipeContext(recipe.args, deps)
  let receipt: ProofReceipt
  let abort: { code: FloorRecipeFailureCode; message: string; missingRoles: readonly string[] } | undefined
  try {
    receipt = await recipe.run(ctx)
  } catch (error) {
    const thrown = error instanceof FloorRecipeAbort ? error : null
    abort = {
      code: thrown?.code ?? 'recipe_error',
      message: thrown?.message ?? `Recipe threw: ${error instanceof Error ? error.message.slice(0, 300) : String(error).slice(0, 300)}`,
      missingRoles: thrown?.missingRoles ?? [],
    }
    receipt = fallbackReceipt(recipe.args, ctx.exchangeIds, ctx.oobEventIds)
  } finally {
    await ctx.drainRestores(recipe.id)
  }

  const transcript = ctx.transcript()
  // Kernel verdict: receipt gate + recipe preconditions (relayed, never decided here).
  const settled = settleFloorRecipeVerdict({
    recipeId: recipe.id,
    receipt,
    transcript,
    runId: ctx.runId,
    missing: ctx.missing,
    ...(abort ? { abort } : {}),
  })

  const result: FloorRecipeRunResult = {
    recipeId: recipe.id,
    confirmed: settled.confirmed,
    steps: ctx.steps.map(step => ({
      exchangeId: step.exchangeId,
      role: step.role,
      arm: step.arm,
      method: step.request.method.toUpperCase(),
      pathAndQuery: step.request.pathAndQuery,
      status: step.exchange.status,
      durationMs: step.exchange.durationMs ?? null,
    })),
    exchangeIds: ctx.exchangeIds,
    oobEventIds: ctx.oobEventIds,
    transcript,
    verification: settled.verification,
    ...(ctx.restoreDegradations.length > 0 ? { restoreDegradations: [...ctx.restoreDegradations] } : {}),
  }
  return {
    result,
    receipt,
    ...(settled.failure ? { failure: settled.failure } : {}),
  }
}

function fallbackReceipt(args: FloorRecipeArgs, exchangeIds: readonly string[], oobEventIds: readonly string[]): ProofReceipt {
  return buildProofReceipt({
    vulnClass: args.vulnClass,
    target: targetOf(args),
    exchangeIds: [...exchangeIds],
    oobEventIds: [...oobEventIds],
    browserTraceIds: [],
    claimedDelta: 'The recipe aborted before it could produce confirmation evidence.',
  })
}

// ---------------------------------------------------------------------------
// Layer-1 broker adapter (production `FloorRecipeDeps`)
// ---------------------------------------------------------------------------

/** Persona handles the broker treats as unauthenticated. */
const ANONYMOUS_ACTOR_HANDLES = new Set(['', 'anon', 'anonymous', 'guest', 'public', 'unauthenticated'])

const BROKER_HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])

export interface FloorRecipeBrokerOptions {
  broker: RequestBroker
  grant: Grant
  signal: AbortSignal
  /** Assignment origin every recipe exchange is sent to. */
  origin: string
  /** R3-16 (C2): Mandatory host runId for per-run HMAC nonce ledger binding (throws if empty). */
  runId: string
  assignmentId?: string
  /**
   * Probe class carried on every brokered request. The broker uses it for the same policy,
   * evidence and telemetry it applies to a probe exchange (`5xx` evidence, tracer tags, logs).
   */
  probeClass?: string
  /** Run-scoped headers (staging tenant/run tag) every exchange inherits. */
  headers?: Record<string, string>
  /** Host recorder; its return value is the persisted exchange id the receipt cites. */
  recordExchange?: (exchange: BrokerExchangeResult) => string | void
  /** Reflection canary header for probes that prove in-band execution. */
  traceId?: string
  /** Durable callback lookup (Layer-2 relay) for `oob_callback` recipes. */
  oob?: FloorRecipeDeps['oob']
  /** Brokers authenticate by persona handle; recipes name their actors by handle. */
  personaFor?: (actor: FloorActor) => string | null
  /** Independent bounded timeout in ms for `finally`-guarded cleanup/restore requests (default 5000ms). */
  cleanupTimeoutMs?: number
  /** Optional observer for structured restore degradation events. */
  onRestoreDegradation?: (event: FloorRestoreDegradationEvent) => void
  /** Test seam: override the exchange projection (never used in production). */
  mapExchange?: (exchange: BrokerExchangeResult, spec: FloorRequestSpec) => Omit<FloorExchange, 'exchangeId'>
}

/**
 * Map one host-recorded broker exchange onto the recipe's Layer-1 view. JSON is parsed only when the
 * broker says the wire body was JSON, so an HTML error page is never mistaken for a record.
 */
export function exchangeToFloorExchange(
  exchange: BrokerExchangeResult,
  spec: FloorRequestSpec,
): Omit<FloorExchange, 'exchangeId'> {
  let json: unknown
  if (exchange.mediaType.includes('json')) {
    try { json = JSON.parse(exchange.body) } catch { json = undefined }
  }
  return {
    status: exchange.status,
    ...(json !== undefined ? { json } : {}),
    body: exchange.body,
    durationMs: exchange.durationMs,
    carrierText: carrierTextOf(spec),
    route: exchange.finalPathAndQuery ?? exchange.pathAndQuery,
    responseHeaders: exchange.respHeaders,
    ...(exchange.secretMatches?.length
      ? { secretMatches: exchange.secretMatches.slice(0, 16).map(match => match.sha256Prefix) }
      : {}),
  }
}

/**
 * The production `FloorRecipeDeps`: every recipe exchange goes through the existing
 * `RequestBroker.executeHttp` path with the run's grant/scope/rate/destructive guards, the same
 * staging headers and probe class as the differential probe, and the run's exchange recorder so the
 * receipt cites persisted exchange ids.
 */
export function brokerFloorRecipeDeps(options: FloorRecipeBrokerOptions): FloorRecipeDeps {
  const cleanRunId = typeof options.runId === 'string' ? options.runId.trim() : ''
  if (!cleanRunId) throw new Error('FloorRecipeBrokerOptions.runId is required (silent synthetic runId fallback is forbidden).')
  const personaFor = options.personaFor
    ?? ((actor: FloorActor) => (ANONYMOUS_ACTOR_HANDLES.has(actor.handle.trim().toLowerCase()) ? null : actor.handle))
  const toBrokerRequest = (spec: FloorRequestSpec): BrokerHttpRequest => {
    const method = spec.method.toUpperCase()
    if (!BROKER_HTTP_METHODS.has(method)) {
      throw new FloorRecipeAbort('recipe_error', `Recipe asked for unsupported method ${method}.`, [spec.role])
    }
    const persona = personaFor(spec.actor)
    const body = spec.textBody ?? (spec.jsonBody !== undefined ? JSON.stringify(spec.jsonBody) : undefined)
    const headers = { ...(options.headers ?? {}), ...(spec.headers ?? {}) }
    return {
      origin: options.origin,
      method: method as BrokerHttpRequest['method'],
      pathAndQuery: spec.pathAndQuery,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(persona ? { persona } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(options.probeClass ? { probeClass: options.probeClass } : {}),
      ...(options.runId ? { runId: options.runId } : {}),
      ...(options.assignmentId ? { assignmentId: options.assignmentId } : {}),
      ...(options.traceId ? { traceId: options.traceId } : {}),
      ...(spec.session ? { session: spec.session } : {}),
      ...(spec.csrfBind ? { csrfBind: true as never } : {}),
      followRedirects: false,
    }
  }
  const project = (exchange: BrokerExchangeResult, spec: FloorRequestSpec): FloorExchange => {
    const exchangeId = options.recordExchange?.(exchange)
    const projected = options.mapExchange
      ? options.mapExchange(exchange, spec)
      : exchangeToFloorExchange(exchange, spec)
    return {
      ...projected,
      ...(typeof exchangeId === 'string' && exchangeId ? { exchangeId } : {}),
    }
  }
  return {
    runId: cleanRunId,
    async request(spec: FloorRequestSpec): Promise<FloorExchange> {
      const exchange = await options.broker.executeHttp(toBrokerRequest(spec), options.grant, options.signal)
      return project(exchange, spec)
    },
    async cleanupRequest(spec: FloorRequestSpec): Promise<FloorExchange> {
      const exchange = await options.broker.executeCleanupHttp(
        toBrokerRequest(spec),
        options.grant,
        ...(options.cleanupTimeoutMs !== undefined ? [{ timeoutMs: options.cleanupTimeoutMs }] : []),
      )
      return project(exchange, spec)
    },
    async invalidatePersonaSession(actor: FloorActor): Promise<{ invalidated: boolean; reminted: boolean }> {
      const persona = personaFor(actor)
      if (!persona) return { invalidated: false, reminted: false }
      const outcome = await options.broker.invalidateAndRemintPersonaSession({
        personaHandle: persona,
        runId: options.runId,
        origin: options.origin,
        grant: options.grant,
      })
      return {
        invalidated: outcome.invalidatedJars > 0 || outcome.reminted,
        reminted: outcome.reminted,
      }
    },
    onRestoreDegradation(event: FloorRestoreDegradationEvent): void {
      options.broker.emitRestoreDegradationEvent({
        runId: options.runId,
        grant: options.grant,
        message: `Floor recipe ${event.recipeId} state restore failed for ${event.actorHandle} on ${event.method} ${event.pathAndQuery}: ${event.reason}`,
        detail: {
          recipeId: event.recipeId,
          role: event.role,
          actorHandle: event.actorHandle,
          origin: event.origin,
          method: event.method,
          pathAndQuery: event.pathAndQuery,
          reason: event.reason,
          ...(event.status !== undefined ? { status: event.status } : {}),
          sessionInvalidated: event.sessionInvalidated,
          sessionReminted: event.sessionReminted,
        },
      })
      options.onRestoreDegradation?.(event)
    },
    async burst(specs: readonly FloorRequestSpec[]): Promise<FloorExchange[]> {
      const brokerReqs = specs.map(toBrokerRequest)
      const burstResult = await options.broker.executeRaceBurst(brokerReqs, options.grant, options.signal)
      return specs.map((spec, idx) => project(burstResult.results[idx]!, spec))
    },
    ...(options.oob ? { oob: options.oob } : {}),
  }
}
