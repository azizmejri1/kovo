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
import { buildProofReceipt, defaultHostMintedOracle, exactPathnameOf } from '../../proof-receipt.ts'
import type {
  HostMintedRedirectCanary,
  HostStampedBooleanPair,
  ProofReceipt,
} from '../../proof-receipt.ts'
import { settleFloorRecipeVerdict } from '../../kernel/floor/recipe-verdicts.ts'
import type { FloorRecipeFailureCode } from '../../kernel/floor/recipe-verdicts.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import type {
  BrowserSinkArgs,
  ConservedBalanceArgs,
  ConservedBalanceStepSpec,
  Cut3FloorRecipeArgs,
  Cut3FloorRecipeArgsMap,
  Cut3FloorRecipeId,
  FloorActor,
  FloorArm,
  FloorBrowserStep,
  FloorExchange,
  FloorRecipe,
  FloorRecipeArgs,
  FloorRecipeArgsMap,
  FloorRecipeContext,
  FloorRecipeDeps,
  FloorRecipeExecution,
  FloorRecipeId,
  FloorRecipeRunResult,
  FloorRecipeStep,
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
import { SIMPLE_BROWSER_ACTIONS, browserSink, injectionFingerprint, isProtocolBrowserSpec } from './floor-recipes-browser.ts'
import { accessBoundary, booleanOrTiming, disclosure, oobCallback } from './floor-recipes-http.ts'
import { ANONYMOUS_ACTOR_HANDLES, RecipeContextBase } from './floor-recipes-context.ts'
import { deriveBaselineRestoreBody } from './floor-recipes-snapshot.ts'
import { buildBrokerFloorRecipeDeps } from './floor-recipes-broker.ts'
import type { FloorRecipeBrokerOptions } from './floor-recipes-broker.ts'

export type { FloorRecipeFailure, FloorRecipeFailureCode, FloorRecipeRequireFailure, FloorRequireSide } from '../../kernel/floor/recipe-verdicts.ts'
export { CUT3_FLOOR_RECIPE_IDS, RETIRED_FLOOR_RECIPE_IDS, RETIRED_FLOOR_RECIPE_ID_SET } from './floor-recipes-types.ts'
export { wiredRecipeForSpecKind } from './floor-recipes-speckind.ts'
export { isProtocolBrowserSpec } from './floor-recipes-browser.ts'
export type { FloorRecipeBrokerOptions } from './floor-recipes-broker.ts'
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


/** Hard bound: no recipe may exceed this many exchanges in one run. */
export const MAX_FLOOR_RECIPE_STEPS = 16
/** Race bursts are clamped: a wider burst is not more evidence, only more traffic. */
export const MAX_RACE_BURST = 8
export const MIN_RACE_BURST = 2

// ---------------------------------------------------------------------------
// Context implementation
// ---------------------------------------------------------------------------

const MAX_FLOOR_RESTORE_STEPS = 4

/** The host recipe context; the facade owns the step projection and the exchange budgets. */
class RecipeContext extends RecipeContextBase {
  constructor(args: FloorRecipeArgs, deps: FloorRecipeDeps) {
    super(args, deps, { maxSteps: MAX_FLOOR_RECIPE_STEPS, maxRestoreSteps: MAX_FLOOR_RESTORE_STEPS })
  }

  protected buildRecordedStep(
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
  return buildBrokerFloorRecipeDeps(options, exchangeToFloorExchange)
}
