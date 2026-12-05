/**
 * Floor recipes — public recipe ids, actor/exchange/deps contracts, per-recipe argument shapes and the
 * context/run-result types. Split out of `floor-recipes.ts` (the facade re-exports every public type).
 */
import type { AmbientAuth, ImpactStep, InjectionFamily, RoleName } from '../../oracle-invariants.ts'
import type {
  ProofReceipt,
  ReceiptBrowserTrace,
  ReceiptOobEvent,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
  ReceiptVerification,
} from '../../proof-receipt.ts'
import type { FloorTimingDialect } from './floor-timing-construct.ts'
import type { FloorRecipeFailure, FloorRequireSide } from '../../kernel/floor/recipe-verdicts.ts'
import type { UniversalPrimitiveDecision } from '../../v8-oracle-families.ts'
import type { FloorRequestSpec } from './floor-recipes.ts'

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export type FloorRecipeId =
  | 'access_boundary'
  | 'persisted_mutation'
  | 'boolean_or_timing'
  | 'oob_callback'
  | 'disclosure'

/**
 * Cut 3c/3d recipe ids. They are intentionally **not** in `FloorRecipeId` yet: the persisted
 * envelope enum (`src/replay-spec.ts`) and the retest title table (`floor-recipe-engine.ts`) own that
 * set, and both are outside this stream's lease. These recipes are complete and independently
 * runnable/testable; registering them for persistence is a one-line follow-up in each of those two
 * files (reported in the handoff).
 */
export type Cut3FloorRecipeId =
  | 'redirect'
  | 'browser_sink'
  | 'injection_fingerprint'
  | 'conserved_balance'
export const CUT3_FLOOR_RECIPE_IDS: readonly Cut3FloorRecipeId[] = [
  'redirect',
  'browser_sink',
  'injection_fingerprint',
  'conserved_balance',
]

/** Historical persisted floor recipe IDs retired from execution (fail closed with RETIRED_LEGACY_SPEC_REASON). */
export const RETIRED_FLOOR_RECIPE_IDS = ['race_burst'] as const
export type RetiredFloorRecipeId = (typeof RETIRED_FLOOR_RECIPE_IDS)[number]
export const RETIRED_FLOOR_RECIPE_ID_SET: ReadonlySet<string> = new Set(RETIRED_FLOOR_RECIPE_IDS)

/** A persona the recipe sends as. Host-resolved in production; explicit in fixtures. */
export interface FloorActor {
  handle: string
  role?: RoleName | null
  tenant?: string | null
  auth?: AmbientAuth
  sameSite?: string | null
}

export type FloorArm = 'control' | 'probe' | 'setup' | 'cleanup'

/** One host-recorded exchange. Ids/timings are the host's, never the recipe's. */
export interface FloorExchange {
  /** Host exchange id. Defaults to a per-run deterministic `fr-N` when omitted. */
  exchangeId?: string
  status: number | null
  json?: unknown
  body?: string
  /** Host-measured wall-clock duration (timing receipts). */
  durationMs?: number
  carrierText?: string
  route?: string
  responseHeaders?: Record<string, string> | null
  /** Pre-redaction credential fingerprints observed by the broker (never raw values). */
  secretMatches?: readonly string[]
}

export interface FloorOobQuery {
  token: string
  injectedAtMs?: number
}

/** The Layer-1 seam. Production supplies a broker adapter; tests supply fixtures. */
export interface FloorBrowserInput {
  origin: string
  url: string
  actor: FloorActor
  marker?: string
}

export interface FloorRestoreDegradationEvent {
  recipeId: FloorRecipeId
  role: string
  actorHandle: string
  origin: string
  method: string
  pathAndQuery: string
  reason: string
  status?: number | null
  sessionInvalidated: boolean
  sessionReminted: boolean
}

export interface FloorRecipeDeps {
  /** R3-16 (C2): Mandatory host runId for per-run HMAC nonce ledger binding (throws if empty). */
  runId: string
  request(spec: FloorRequestSpec): Promise<FloorExchange> | FloorExchange
  /**
   * Optional broker cleanup-allowance request seam used when draining `ctx.registerRestore(...)`
   * inside `runFloorRecipe`'s `finally` block (independent short timeout signal; strictly inside
   * ScopePolicy and approval/lease gates). Defaults to `request` when omitted.
   */
  cleanupRequest?(spec: FloorRequestSpec): Promise<FloorExchange> | FloorExchange
  /**
   * Optional persona session invalidation + re-mint seam invoked if a registered state restore
   * fails or is denied so drifted session state cannot bleed into subsequent probes.
   */
  invalidatePersonaSession?(
    actor: FloorActor,
  ):
    | Promise<{ invalidated: boolean; reminted: boolean }>
    | { invalidated: boolean; reminted: boolean }
  /**
   * Optional structured degradation event sink invoked when a state restore fails or is denied.
   */
  onRestoreDegradation?(event: FloorRestoreDegradationEvent): void
  /** Optional synchronized concurrent burst execution (production wires `broker.executeRaceBurst`). */
  burst?(specs: readonly FloorRequestSpec[]): Promise<FloorExchange[]> | FloorExchange[]
  /** Durable callback lookup for the token the injection exchange carried. */
  oob?(query: FloorOobQuery): Promise<ReceiptOobEvent | null> | ReceiptOobEvent | null
  /**
   * Host-recorded browser trace for a Layer-3 sink proof. Optional: a recipe that needs it fails
   * closed (`browser_trace`) rather than inventing trace ids.
   */
  browserTrace?(
    input: FloorBrowserInput,
  ): Promise<ReceiptBrowserTrace | null> | ReceiptBrowserTrace | null
  /**
   * Execute an ordered browser session (navigate/fill/click) and return the canary-bearing traces.
   * Optional: a recipe that needs it fails closed (`browser_trace`).
   */
  browserSession?(input: {
    origin: string
    steps: readonly FloorBrowserStep[]
    canaryToken: string
    actor: FloorActor
  }): Promise<FloorBrowserSessionResult | null> | FloorBrowserSessionResult | null
  /** Stable id source; defaults to a per-run counter. */
  nextExchangeId?(): string
}

export interface FloorRecipeBaseArgs {
  origin: string
  method: string
  pathAndQuery: string
  /** Receipt class (`bola`, `bfla`, `mass_assignment`, `business_logic`, `blind_sqli`, `ssrf`, ...). */
  vulnClass: string
  param?: string
  /** Headers applied to the probe/mutating request (e.g. a foreign `Origin` for CSRF). */
  headers?: Record<string, string>
}

export interface AccessBoundaryArgs extends FloorRecipeBaseArgs {
  owner: FloorActor
  probe: FloorActor
  /** Same-route control that must be denied; defaults to a peer of `probe`. */
  denied?: FloorActor
  /**
   * Control path the denied actor requests. Defaults to `pathAndQuery` (a same-route sibling arm).
   * When a route only denies nonexistent identifiers, this is the bogus-id variant: the denial is
   * still an authenticated negative control, and the impact oracle decides whether it is boundary
   * evidence or merely selectivity.
   */
  deniedPathAndQuery?: string
  deniedMethod?: string
  /**
   * What the negative control proves. `denial` (default) requires a 4xx. `denial_or_distinct`
   * accepts the legacy collection-reference shape: a bogus identifier returns 2xx but a body
   * different from the entitled read, so the route is selective without a denial. The impact
   * oracle still decides confirmation; this only keeps the recipe from discarding a valid control.
   */
  controlEvidence?: 'denial' | 'denial_or_distinct'
  requiredRole?: RoleName
  resourceTenant?: string
  expectControlDenied?: boolean
  oracleEvents?: string[]
}

export interface PersistedMutationArgs extends FloorRecipeBaseArgs {
  actor: FloorActor
  /** Request body whose persisted fields are the claimed impact. */
  body: Record<string, unknown>
  baselinePathAndQuery?: string
  baselineMethod?: string
  readbackPathAndQuery?: string
  readbackMethod?: string
  readbackActor?: FloorActor
  /**
   * Control write that puts the mutated field in a known-different state before the pre-read, so
   * the probe's body is a genuine delta instead of re-sending the value the record already holds.
   * Reuses the existing persistence oracle (`findPersistence`): the write is a control arm and its
   * resulting value must differ from the probe's post-read.
   */
  baselineWrite?: {
    body: Record<string, unknown>
    actor?: FloorActor
    method?: string
    /** Primary mutated field chosen by `pickBaselineWrite`, prioritized when restoring original value. */
    field?: string
    /** Explicit restore body when the owner's pre-test value is already known. */
    restoreBody?: Record<string, unknown>
    /** Restore the owner's original value in `finally` (defaults to `true`). */
    restoreOriginal?: boolean
    /** Bind the route's anti-CSRF token on the control write (CSRF differential control arm). */
    csrfBind?: boolean
  }
  /** Session jar for every arm, a same-origin page primed first, and probe-only headers (foreign Origin). */
  session?: string
  primePath?: string
  probeHeaders?: Record<string, string>
  /**
   * Control write restoring the probe actor's own state before the proof. Self-service function
   * state (identity assumption) is a persistent session mutation, so without a reset the pre-read
   * may already carry the target value and the replay looks like an idempotent no-op.
   */
  reset?: { body: Record<string, unknown>; actor?: FloorActor; method?: string }
  requiredRole?: RoleName
  resourceTenant?: string
  expectControlDenied?: boolean
  oracleEvents?: string[]
  proofPatterns?: string[]
}

export interface BooleanOrTimingArgs extends FloorRecipeBaseArgs {
  /**
   * `boolean` = control-vs-variant structural differential; `timing` = conditional delay;
   * `status` = the paired status-boolean triangle (benign 2xx baseline, 2xx tautology, <500
   * contradiction) for sinks whose rows do not separate structurally.
   */
  mode: 'boolean' | 'timing' | 'status'
  actor?: FloorActor
  /** Path with the baseline (true) predicate; defaults to `pathAndQuery`. */
  controlPathAndQuery?: string
  /** Path with the injected/false predicate; defaults to `pathAndQuery`. */
  probePathAndQuery?: string
  /** Status mode: path of the failing contradiction arm (defaults to `probePathAndQuery`). */
  contradictionPathAndQuery?: string
  /** JSON body carrying the baseline value (JSON-located parameters cannot move a query string). */
  controlJsonBody?: unknown
  /** JSON body carrying the injected predicate. */
  probeJsonBody?: unknown
  /** Status mode: JSON body of the contradiction arm. */
  contradictionJsonBody?: unknown
  /** Paired rounds for the boolean/status rules (clamped to 2..4; timing ignores it). */
  rounds?: number
  /** Receipt class; defaults to `sqli` (boolean/timing) or `sqli_status` (status mode). */
  receiptClass?: string
  /**
   * Operand the probe proved the predicate with. A response-grounded value (or the empty term of the
   * tautology pair) must travel onto the recorded spec so a patch retest replays the same pair
   * instead of rotating back to a seed literal the target's data does not contain.
   */
  baselineValue?: string
  /** Shape of the proven predicate; carried for the recorded spec's replay. */
  quoteStyle?: 'single' | 'double' | 'numeric'
  /** Exact proven single-template shape (`{{baseline}}` / `{{sql_expr}}` placeholders). */
  valueTemplate?: string
  /**
   * Full per-arm request overrides. Needed for carriers the path/body shortcuts cannot express:
   * a header parameter, a path segment, an XML document, or a GraphQL variable envelope.
   */
  controlRequest?: FloorArmRequest
  probeRequest?: FloorArmRequest
  contradictionRequest?: FloorArmRequest
  /** Opaque session jar and CSRF binding applied to every arm (form carriers). */
  session?: string
  csrfBind?: boolean
  /** Same-origin page fetched first so the jar obtains cookies + a CSRF token. */
  primePath?: string
  /** Timing mode: host dialect construct table and requested delay (minted and clamped by the host). */
  timingDialect?: FloorTimingDialect
  delayMs?: number
}

/** Per-arm request override used by the boolean/status/timing modes. */
export interface FloorArmRequest {
  pathAndQuery?: string
  headers?: Record<string, string>
  jsonBody?: unknown
  textBody?: string
  session?: string
  csrfBind?: boolean
}

export interface OobCallbackArgs extends FloorRecipeBaseArgs {
  actor?: FloorActor
  /** Canary token that must appear in the injection exchange and the callback. */
  token: string
  injectPathAndQuery?: string
  injectJsonBody?: unknown
  injectTextBody?: string
  injectHeaders?: Record<string, string>
  oracleEvents?: string[]
  /** Benign control arm (sent first) carrying its own host canary, which must never call back. */
  controlToken?: string
  controlPathAndQuery?: string
  controlJsonBody?: unknown
  controlTextBody?: string
  controlHeaders?: Record<string, string>
}

export interface ConservedBalanceStepSpec {
  method: string
  pathAndQuery: string
  jsonBody?: unknown
  headers?: Record<string, string>
  actor?: FloorActor
  /** Optional JSON dot-path extractions stored into `{{varName}}` for downstream steps. */
  extract?: ReadonlyArray<{ varName: string; selector: string }>
}

export interface ConservedBalanceArgs extends FloorRecipeBaseArgs {
  actor: FloorActor
  /** Body for each concurrent burst mutation (supports `{{var}}` from `setupSteps`). */
  body: Record<string, unknown>
  /** Number of synchronized burst requests, clamped to 2..8. */
  burst: number
  /** Request used to read the conserved numeric field before and after the burst. */
  readback: ConservedBalanceStepSpec
  /** Optional override for post-burst and post-serial readbacks if distinct from `readback`. */
  postReadback?: ConservedBalanceStepSpec
  /** Optional ordered prerequisite steps (e.g. minting a token) run before the baseline read. */
  setupSteps?: readonly ConservedBalanceStepSpec[]
  /** Optional serial control mutation override (defaults to the burst method/path/body). */
  serialControl?: ConservedBalanceStepSpec
  /** Optional cleanup steps run in `finally` (never cited as proof evidence). */
  cleanupSteps?: readonly ConservedBalanceStepSpec[]
  /** Explicit numeric conserved field name for `verifyConservedBalanceReceipt`. */
  balanceField?: string
  /** Explicit cap/limit field name for `verifyConservedBalanceReceipt`. */
  capField?: string
  /** Expected unit debit per acknowledged mutation when the request body omits an amount field. */
  unitDebit?: number
  oracleEvents?: string[]
}

export interface DisclosureArgs extends FloorRecipeBaseArgs {
  /** Entitled reader of the victim record (control). */
  owner: FloorActor
  /** Unauthorized reader (probe). */
  probe: FloorActor
  /** Peer whose same-route read must be denied; defaults to a peer of `probe`. */
  denied?: FloorActor
  /** The probe actor's own record, used as the disclosure baseline. */
  baselinePathAndQuery?: string
  requiredRole?: RoleName
  resourceTenant?: string
  proofPatterns?: string[]
  oracleEvents?: string[]
}

export interface RedirectArgs extends FloorRecipeBaseArgs {
  actor: FloorActor
  /** Same-origin control request; defaults to `pathAndQuery`. */
  controlPathAndQuery?: string
  /** Probe request carrying the attacker-controlled destination; defaults to `pathAndQuery`. */
  probePathAndQuery?: string
  /** Optional canary host the `Location` must match (a regex is derived from it). */
  canaryHost?: string
}

export interface FloorBrowserStep {
  role: 'control' | 'probe'
  action: 'navigate' | 'fill' | 'click'
  pathAndQuery?: string
  selector?: string
  value?: string
  waitAfterLoadMs?: number
  reusePage?: boolean
  persona?: string
}

export interface FloorBrowserSessionResult {
  traces: ReceiptBrowserTrace[]
  /** True when a cited probe trace recorded the canary reaching an executable sink. */
  sinkHit: boolean
  /** Host-observed 2xx loads with no execution effect (`sinks: []`): transcript-only, never cited. */
  cleanTraces?: ReceiptBrowserTrace[]
}

export interface BrowserSinkArgs extends FloorRecipeBaseArgs {
  actor: FloorActor
  /** URL the browser session loads; defaults to `origin + pathAndQuery`. */
  url?: string
  /** Sink names the host trace must contain (e.g. `dom_xss`, `postmessage`). */
  expectSinks?: readonly string[]
  /** Marker the driver looks for in the trace (never a payload). */
  marker?: string
  /** Ordered browser steps (navigate / fill / click); `{{canary_token}}` is interpolated. */
  steps?: readonly FloorBrowserStep[]
  /** Verifier-minted canary substituted into the steps and required in the probe sink. */
  canaryToken?: string
}

export interface InjectionFingerprintArgs extends FloorRecipeBaseArgs {
  actor: FloorActor
  /** The injected value (the payload itself; sent only to the target). */
  payload: string
  /** Benign value for the control arm; defaults to `kovo-benign`. */
  controlValue?: string
  /** Injection family used to select the fingerprint vocabulary. */
  family?: InjectionFamily
  /** JSON body template; `param` is replaced per arm. */
  jsonBody?: unknown
}

export interface FloorRecipeArgsMap {
  access_boundary: AccessBoundaryArgs
  persisted_mutation: PersistedMutationArgs
  boolean_or_timing: BooleanOrTimingArgs
  oob_callback: OobCallbackArgs
  disclosure: DisclosureArgs
}

export interface Cut3FloorRecipeArgsMap {
  redirect: RedirectArgs
  browser_sink: BrowserSinkArgs
  injection_fingerprint: InjectionFingerprintArgs
  conserved_balance: ConservedBalanceArgs
}

export type Cut3FloorRecipeArgs = Cut3FloorRecipeArgsMap[Cut3FloorRecipeId]

export type FloorRecipeArgs = FloorRecipeArgsMap[FloorRecipeId]

export interface FloorRecipeStep {
  exchangeId: string
  role: string
  arm: FloorArm
  request: FloorRequestSpec
  exchange: FloorExchange
  step: ImpactStep
}

/** A recipe is `{ id, args, run(ctx) }`; `run` only talks to Layer 1 through `ctx`. */
export interface FloorRecipe {
  readonly id: FloorRecipeId
  readonly args: FloorRecipeArgs
  run(ctx: FloorRecipeContext): Promise<ProofReceipt>
}

export interface FloorRestoreHandle {
  /** Actor whose session should be invalidated/re-minted if this restore fails or is denied. */
  actor?: FloorActor
  /** Evidence/cleanup role label (defaults to `'state_restore'`). */
  role?: string
  method?: string
  pathAndQuery?: string
}

export interface FloorRestoreCleanupApi {
  sendCleanup(
    spec: FloorRequestSpec,
    options?: { recordInTranscript?: boolean },
  ): Promise<FloorRecipeStep>
}

export type FloorRestoreCallback = (
  cleanup: FloorRestoreCleanupApi,
) => Promise<FloorRecipeStep | void> | FloorRecipeStep | void

export interface FloorRecipeContext {
  readonly runId: string
  readonly args: FloorRecipeArgs
  /** Exchanges recorded so far (bounded). */
  readonly steps: readonly FloorRecipeStep[]
  /** Host exchange ids recorded so far, in order. */
  readonly exchangeIds: readonly string[]
  bindEntryStamps(
    exchangeId: string,
    stamps: Partial<
      Pick<
        ReceiptTranscriptEntry,
        'hostBooleanPair' | 'hostRedirectCanaryHost' | 'hostRedirectCanary' | 'hostTimingChallenge'
      >
    >,
  ): void
  send(spec: FloorRequestSpec): Promise<FloorRecipeStep>
  /** Execute 2..8 requests concurrently (via `deps.burst` when wired, else `Promise.all`). */
  sendBurst(specs: readonly FloorRequestSpec[]): Promise<FloorRecipeStep[]>
  oob(query: FloorOobQuery): Promise<ReceiptOobEvent | null>
  /** Record (and cite) a host-recorded browser trace; null when the host produced none. */
  browser(input: FloorBrowserInput): Promise<ReceiptBrowserTrace | null>
  /** Run an ordered browser session through the host seam. */
  browserSession(input: {
    origin: string
    steps: readonly FloorBrowserStep[]
    canaryToken: string
    actor: FloorActor
  }): Promise<FloorBrowserSessionResult | null>
  /**
   * Register a state-restore callback drained in LIFO order inside `runFloorRecipe`'s `finally`
   * block using the broker cleanup allowance (independent short timeout signal, strictly inside
   * ScopePolicy and approval/lease gates).
   */
  registerRestore(fn: FloorRestoreCallback, meta?: FloorRestoreHandle): void
  /**
   * Record a preconditions the oracle needs that the receipt gate alone cannot name. Returns the
   * condition so a recipe can continue gathering the rest of the minimum evidence.
   */
  require(condition: boolean, role: string, message: string, side?: FloorRequireSide): boolean
}

export interface FloorRecipeStepRecord {
  exchangeId: string
  role: string
  arm: FloorArm
  method: string
  pathAndQuery: string
  status: number | null
  durationMs: number | null
}

export interface FloorRecipeRunResult {
  recipeId: FloorRecipeId
  confirmed: boolean
  steps: FloorRecipeStepRecord[]
  exchangeIds: string[]
  oobEventIds: string[]
  transcript: ReceiptTranscript
  verification: ReceiptVerification
  /** Structured degradation events emitted when any `finally`-guarded state restore failed or was denied. */
  restoreDegradations?: FloorRestoreDegradationEvent[]
}

export interface FloorRecipeExecution {
  result: FloorRecipeRunResult
  receipt: ProofReceipt
  failure?: FloorRecipeFailure
  /** Track A2 Tier-1 universal primitive verdict that gated this execution (set by `executeFloorRecipeById`). */
  primitive?: UniversalPrimitiveDecision
}
