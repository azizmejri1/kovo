/**
 * Unified host↔worker RPC contract (V9-A6) — worker copy (`worker/` is its own Docker build context).
 *
 * Single source of truth for the wire/type contract between the worker SDKs (`worker/kovo_verify/kovo_verify.ts`,
 * `worker/ptc_client.ts`) and the host (`VerifyRpcServer`, `PtcRpcServer`). Zero dependencies, zero `node:*` imports,
 * no dynamic RegExp. Both SDKs import this file TYPE-ONLY (`import type` / `export type`, erased by Node type
 * stripping), so each SDK still executes standalone when staged alone into a temp dir or container.
 *
 * The block between the CANONICAL markers is byte-identical to `src/shared/worker-rpc.ts` (layer rules forbid a
 * cross import in either direction); tests/v9-shared-worker-rpc.test.ts enforces parity — edit both copies together.
 */
// BEGIN CANONICAL WORKER-RPC CONTRACT
/** Contract version stamped on every host↔worker RPC surface; bump on any breaking wire/type change. */
export const WORKER_RPC_CONTRACT_VERSION = 'kovo-worker-rpc/v1'

/* ── PTC (`worker/ptc_client.ts` ↔ `PtcRpcServer`) HTTP + race-burst wire types ── */
export interface PtcClientOptions { socketPath?: string; tokenFile?: string; timeoutMs?: number }
export interface PtcHttpOptions {
  as?: string; persona?: string; origin?: string; headers?: Record<string, string>; body?: unknown; followRedirects?: boolean; timeoutMs?: number
  [key: string]: unknown
}
export interface PtcHttpRequest extends PtcHttpOptions { method?: string; pathAndQuery?: string; path?: string; url?: string }
export interface PtcHttpResponse {
  exchangeId?: string; stagedPath?: string | null; origin?: string; finalOrigin?: string; redirectOrigins?: string[]
  /** Host hint when the request was routed to a different in-scope origin than the one asked for (e.g. cross-origin 404). */
  originHint?: string
  status?: number; mediaType?: string; respHeaders?: Record<string, string | string[]>; setCookies?: string[]
  bodyBytes?: number; bodySha256?: string; bodyPreview?: string; durationMs?: number
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json?: any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  body?: any
  text?: string
  [key: string]: unknown
}
export interface PtcBatchResponse { count?: number; stagedPath?: string | null; results?: PtcHttpResponse[]; [key: string]: unknown }
export interface PtcRaceResponse extends PtcBatchResponse { summary?: Record<string, unknown> }
export type RaceBarrier = 'auto' | 'h2' | 'http1'
export type RaceBurstMode = 'h2-single-packet' | 'http1-fallback'
export interface PtcRaceBurstRequest {
  requests: PtcHttpRequest[]; barrier?: RaceBarrier; session?: string; origin?: string; timeoutMs?: number
  minDistinctOutcomes?: number; expectAllSuccess?: boolean; readRoute?: string | PtcHttpRequest; readMethod?: string; readPersona?: string
  balanceField?: string; capField?: string; unitDebit?: number; vulnClass?: string
}
export interface PtcRaceBurstResponse {
  mode: RaceBurstMode; fallbackReason: string | null; raceBatchId?: string; count?: number; stagedPath?: string | null
  summary?: Record<string, unknown>; results: PtcHttpResponse[]; exchanges?: PtcHttpResponse[]; baseline?: PtcHttpResponse | null; post?: PtcHttpResponse | null
}

/* ── kovo_verify (`worker/kovo_verify/kovo_verify.ts` ↔ `VerifyRpcServer`) claims, proofs, exchanges, crypto, async, chains ── */
export type ClaimKind = 'status' | 'header' | 'body_contains' | 'jsonpath' | 'css' | 'dom_sentinel' | 'oob' | 'timing' | 'composite_receipt' | 'host_evaluated_expression'
export interface StatusClaim { kind: 'status'; exchangeId: string; expected: number | number[]; message?: string }
export interface HeaderClaim { kind: 'header'; exchangeId: string; name: string; equals?: string; matches?: string; absent?: boolean; message?: string }
export interface BodyClaim { kind: 'body_contains'; exchangeId: string; text: string; absent?: boolean; vulnClass?: string; controlRequestBody?: unknown; probeRequestBody?: unknown; message?: string }
export interface JsonPathClaim { kind: 'jsonpath'; exchangeId: string; path: string; equals?: unknown; matches?: string; exists?: boolean; message?: string }
export interface CssClaim { kind: 'css'; exchangeId: string; selector: string; exists?: boolean; count?: number; textEquals?: string; textContains?: string; message?: string }
export interface SentinelsClaim { kind: 'dom_sentinel'; exchangeId: string; sentinel: string; mode?: 'source' | 'executed'; message?: string }
export interface OobClaim { kind: 'oob'; exchangeId: string; expectHit?: boolean; message?: string }
export interface TimingClaim { kind: 'timing'; controlIds: string[]; variantIds: string[]; minPairs?: number; maxPValue?: number; message?: string }
export interface StructuralDiffClaim { kind: 'structural_diff'; controlIds: string[]; variantIds: string[]; minRounds?: number; minDeltaTokens?: number; maxSimilarity?: number; message?: string }
export interface RaceClaim { kind: 'race'; exchangeIds: string[]; burstExchangeIds?: string[]; baselineExchangeId?: string; postExchangeId?: string; serialExchangeIds?: string[]; serialPreExchangeId?: string; serialPostExchangeId?: string; balanceField?: string; capField?: string; unitDebit?: number; vulnClass?: string; requestBody?: unknown; mode?: 'h2-single-packet' | 'http1-fallback'; minDistinctOutcomes?: number; expectAllSuccess?: boolean; message?: string }
export interface ImpactClaim { kind: 'impact'; impactClass: 'authorization' | 'bfla' | 'mass_assignment' | 'csrf' | 'injection'; vulnClass?: string; probeExchangeId: string; controlExchangeIds?: string[]; beforeExchangeId?: string; afterExchangeId?: string; requiredRole?: string; resourceTenant?: string; expectControlDenied?: boolean; oracleEvents?: string[]; proofPatterns?: string[]; actorRoles?: Record<string, string>; actorTenants?: Record<string, string>; requestBody?: unknown; ambient?: { kind: 'cookie' | 'bearer' | 'header' | 'unknown'; sameSite?: string }; message?: string }
export interface BoundaryClaim { kind: 'boundary'; boundaryClass: 'auth' | 'mfa' | 'access' | 'other'; vulnClass?: string; controlExchangeId: string; probeExchangeId: string; expectControlDenied?: boolean; controlRequestBody?: unknown; probeRequestBody?: unknown; actorRoles?: Record<string, string>; actorTenants?: Record<string, string>; message?: string }
export interface CompositeReceiptClaim { kind: 'composite_receipt'; verificationId?: string; chainId: string; terminalVulnClass: string; cwe?: string; route?: string; exchangeIds: string[]; terminalExchangeId?: string; replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'; hopCount?: number; compositeReceipt?: Record<string, unknown>; rejectedBy?: string | null; missingEvidence?: string[]; reason?: string; message?: string }
export interface HostEvaluatedExpressionClaim { kind: 'host_evaluated_expression'; vulnClass?: string; controlIds: string[]; probeIds: string[]; hostMintedChallengeIds: string[]; message?: string }
export type VerifyClaim = StatusClaim | HeaderClaim | BodyClaim | JsonPathClaim | CssClaim | SentinelsClaim | OobClaim | TimingClaim | StructuralDiffClaim | RaceClaim | ImpactClaim | BoundaryClaim | CompositeReceiptClaim | HostEvaluatedExpressionClaim
export type ProofRole = 'setup' | 'control' | 'probe' | 'cleanup' | 'control_denied' | 'variant_crossed' | 'before_get' | 'mutation' | 'after_get' | 'oob_mint' | 'oob_injection' | 'oob_wait' | 'pending_oob' | 'race'
export interface ProofTranscriptEntry { exchangeId: string; role: ProofRole; personaHandle: string | null; method: string | null; pathAndQuery: string | null; status: number | null; durationMs: number; note?: string }
export interface ProofFeedback { rejectedBy: string | null; missingEvidence: string[]; transcriptSummary: ProofTranscriptEntry[] }
export interface AccessBoundaryProof extends ProofFeedback { ok: boolean; confirmed?: boolean; claim: BoundaryClaim; control: HttpExchange; probe: HttpExchange; transcript: { control_denied: string; variant_crossed: string }; evidence: { controlStatus: number; variantStatus: number; controlDenied: boolean; crossed: boolean } }
export interface PersistedMutationProof extends ProofFeedback { ok: boolean; confirmed?: boolean; claim: ImpactClaim; before: HttpExchange; mutation: HttpExchange; after: HttpExchange; delta: { fieldPath: string; before: unknown; after: unknown; changed: boolean; changedFields: string[]; added: string[]; removed: string[] }; expectationMatched: boolean }
export interface DifferentialProof extends ProofFeedback { ok: boolean; confirmed?: boolean; mode: 'boolean' | 'timing'; controlIds: string[]; variantIds: string[]; claim: StructuralDiffClaim | TimingClaim; stats: Record<string, number | string | boolean | string[]>; exchanges: { control: HttpExchange[]; variant: HttpExchange[] } }
export interface OobCallbackProof extends ProofFeedback { ok: boolean; confirmed?: boolean; claim: OobClaim; token: string; url: string; dnsHost: string; hit: boolean; stage: 'immediate' | 'late' | 'pending' | 'none'; promoted: boolean; subscriptionId: string | null; exchanges: { mint: string; injection: string | null; wait: string | null } }
export interface RaceBurstProof extends ProofFeedback { ok: boolean; confirmed?: boolean; claim: RaceClaim; mode: 'h2-single-packet' | 'http1-fallback'; fallbackReason: string | null; summary: Record<string, unknown>; exchanges: Array<{ exchangeId: string; status: number; durationMs: number; bodySha256: string }>; baseline?: HttpExchange | null; post?: HttpExchange | null; serial?: HttpExchange | null; serialPost?: HttpExchange | null }
export interface InjectionDifferentialProof extends ProofFeedback { ok: boolean; confirmed?: boolean; control: HttpExchange; probe: HttpExchange; claim?: VerifyClaim; claims: VerifyClaim[]; evaluated: boolean }
export interface SignedUrlMintProof extends ProofFeedback { ok: boolean; confirmed?: boolean; variant: 'key_traversal' | 'unauth_write_mint' | null; provider: 'gcs' | 'aws_s3' | 'azure_blob' | 'cloudflare_r2' | null; endpoint: string; control: HttpExchange; probe: HttpExchange; claim?: VerifyClaim; claims: VerifyClaim[]; evidence: Record<string, unknown>; reason: string }

export interface AccessBoundaryInput { controlPersona?: string | null; probePersona?: string | null; route: HttpTarget; probeRoute?: HttpTarget; expectControlDenied?: boolean; method?: string; controlOptions?: HttpOptions; probeOptions?: HttpOptions; controlSession?: string; probeSession?: string; boundaryClass?: 'auth' | 'access'; vulnClass?: string; actorRoles?: Record<string, string>; actorTenants?: Record<string, string>; message?: string }
export interface PersistedMutationInput { readRoute: HttpTarget; mutation: HttpTarget | { target: HttpTarget; method?: string; body?: string; headers?: Record<string, string>; as?: string; session?: string }; fieldPath: string; expectDelta: unknown | ((before: unknown, after: unknown, delta: PersistedMutationProof['delta']) => boolean); readPersona?: string; mutatePersona?: string; readMethod?: string; readSession?: string; impactClass?: 'authorization' | 'bfla' | 'mass_assignment' | 'csrf'; requiredRole?: string; resourceTenant?: string; oracleEvents?: string[]; actorRoles?: Record<string, string>; actorTenants?: Record<string, string>; message?: string }
export interface DifferentialArmInput { target: HttpTarget; options?: HttpOptions }
export interface BooleanOrTimingDiffInput { control: DifferentialArmInput | HttpTarget; variant: DifferentialArmInput | HttpTarget; mode: 'boolean' | 'timing'; rounds?: number; minSimilarityDelta?: number; minDeltaTokens?: number; maxSimilarity?: number; maxPValue?: number; session?: string; message?: string }
export interface OobInjectionInput { target: HttpTarget; method?: string; headers?: Record<string, string>; body?: string; as?: string }
export interface OobCallbackInput { inject: ((canary: { url: string; token: string; dnsHost: string }) => Promise<HttpExchange | void> | HttpExchange | void) | OobInjectionInput; token?: string; timeoutMs?: number; immediateMs?: number; windowMs?: number; message?: string }
export interface RaceRequestInput { target?: HttpTarget; url?: HttpTarget; path?: string; origin?: string; method?: string; headers?: Record<string, string>; body?: string | Record<string, unknown> | unknown[]; jsonBody?: unknown; textBody?: string; as?: string }
export interface RaceBurstInput { requests: Array<RaceRequestInput | HttpTarget>; barrier?: 'auto' | 'h2' | 'http1'; session?: string; minDistinctOutcomes?: number; expectAllSuccess?: boolean; readRoute?: HttpTarget; readMethod?: string; readPersona?: string; serialRequest?: RaceRequestInput | HttpTarget; balanceField?: string; capField?: string; unitDebit?: number; vulnClass?: string; baselineExchangeId?: string; postExchangeId?: string; serialExchangeIds?: string[]; serialPreExchangeId?: string; serialPostExchangeId?: string; message?: string }
export interface InjectionDifferentialInput { control?: DifferentialArmInput | HttpTarget; probe?: DifferentialArmInput | HttpTarget; variant?: DifferentialArmInput | HttpTarget; url?: string; path?: string; pathAndQuery?: string; endpoint?: string; route?: string; method?: string; headers?: Record<string, string>; as?: string; controlBody?: string | Record<string, unknown>; probeBody?: string | Record<string, unknown>; expectedOutput?: string; vulnClass?: string; session?: string; message?: string }
export interface SignedUrlMintInput { control?: DifferentialArmInput | HttpTarget; probe?: DifferentialArmInput | HttpTarget; controlExchangeId?: string; probeExchangeId?: string; variant?: 'auto' | 'key_traversal' | 'unauth_write_mint'; url?: string; path?: string; pathAndQuery?: string; endpoint?: string; route?: string; method?: string; headers?: Record<string, string>; as?: string; controlBody?: string | Record<string, unknown>; probeBody?: string | Record<string, unknown>; session?: string; message?: string }
export interface ProofResult { sdk: 'kovo_verify.ts'; nonce: string; title: string; severity: string; description?: string; claims: VerifyClaim[] }
export interface RpcContext { nonce: string; runId: string; targetOrigins: string[]; sdkVersion: string }
export interface RpcEnvelope { ok: boolean; result?: unknown; error?: string }
export interface HttpExchange { exchangeId: string; status: number; method: string; pathAndQuery: string; finalPathAndQuery?: string; redirectOrigins?: string[]; mediaType: string; headers: Record<string, string>; body: string; text: string; json: unknown; data: unknown; bodyPreview: string; bodyBytes: number; bodySha256: string; durationMs: number; personaHandle: string | null; raceBatchId?: string; consumedCapabilityId?: string | null; consumedCapabilities?: string[]; derivedFromCapabilityIds?: string[]; protocol?: 'h2'; /** `text/event-stream` responses: parsed JSON `data:` frames in order (`json` stays null). */ sseFrames?: unknown[] }
export interface RaceBurstHopResult { mode: 'h2-single-packet' | 'http1-fallback'; fallbackReason: string | null; raceBatchId: string; summary: Record<string, unknown>; results: HttpExchange[]; exchanges: HttpExchange[]; baseline?: HttpExchange; post?: HttpExchange }
export type CapabilityTarget = 'bearer' | 'header' | 'cookie' | 'url' | 'json' | 'body'; export interface CapabilityInjectionSpec { handle: string; target?: CapabilityTarget; headerName?: string; cookieName?: string; queryParam?: string; /** `target: 'json' | 'body'`: JSON request-body field path (`token`, `$.a.b`). */ bodyField?: string; jsonPath?: string }
export interface SealedCapabilityResult { handle: string; meta: Record<string, unknown>; exchangeId: string; sealExchangeId: string; scrubbedPreview: string }
export interface HmacSignInput { secretHandle: string; payload: string | Record<string, unknown> | unknown[]; alg?: HmacSignAlg; encoding?: HmacSignEncoding; hopReceiptId?: string; slot?: string }
export interface HmacSignResult { exchangeId: string; signature: string; handle: string; derivedHandle: string; attestation: { derivedFromCapabilityId: string; alg: string; encoding: string; payloadDigest: string; signatureDigest: string; sourceSecretDigest: string; runId: string; timestampMs: number } }; export type HashAlg = 'sha256' | 'sha512' | 'sha1'; export type HashEncoding = 'hex' | 'base64' | 'base64url'; /** `ctx.hash` input: sealed `cap:...` handle (or sealed result) digested host-side as `alg((prefix ?? '') + value + (suffix ?? ''))`. */ export interface HashInput { inputHandle: string | { handle: string }; alg?: HashAlg; encoding?: HashEncoding; prefix?: string; suffix?: string; hopReceiptId?: string; slot?: string }; export interface HashResult { exchangeId: string; attestationId: string; handle: string; derivedHandle: string; digest: string; alg: HashAlg; encoding: HashEncoding; derivedFromCapabilityId: string; attestation: { derivedFromCapabilityId: string; derivedCapabilityId: string; alg: string; encoding: string; runId: string; timestampMs: number } }
export interface JwtSignInput { secretHandle: string; claims: Record<string, unknown>; alg?: 'HS256' | 'HS384' | 'HS512'; header?: Record<string, unknown>; hopReceiptId?: string; slot?: string; ttlMs?: number | null; allowedOrigins?: string[] }
export interface JwtSignResult { exchangeId: string; derivedHandle: string; handle: string; token: string; attestation: { derivedFromCapabilityId: string; derivedHandle: string; alg: string; claimsDigest: string; tokenDigest: string; sourceSecretDigest: string; runId: string; timestampMs: number } }
export interface AsyncMatchPredicate { status?: number | number[]; bodyContains?: string; bodyMatches?: string; jsonPath?: string; equals?: unknown; in?: unknown[]; matches?: string; header?: { name: string; equals?: string; matches?: string } }
export interface AsyncAwaitInput extends HttpOptions { pollRequest?: HttpTarget | (HttpOptions & { path?: string; url?: string; origin?: string }); path?: string; url?: string; pathAndQuery?: string; endpoint?: string; route?: string; target?: HttpTarget; origin?: string; matchPredicate?: AsyncMatchPredicate; expectStatus?: number | number[]; profile?: 'fast_lab' | 'wan'; timeoutMs?: number; intervalMs?: number; maxAttempts?: number; triggerExchangeId?: string | { exchangeId: string }; tTriggerMs?: number; correlationId?: string; correlationIds?: string[]; entityId?: string }
export interface AsyncAwaitResult { pollRecordId: string; converged: boolean; status: 'converged' | 'timeout' | 'aborted' | 'max_attempts' | 'monotonic_violation'; exchangeId: string | null; exchange: HttpExchange | null; evidence: Record<string, unknown> }
export type HopSurface = 'http' | 'graphql' | 'ws' | 'sse' | 'browser' | 'webhook' | 'async_job' | 'idp' | 'cdn' | 'storage'
export type ReplayMode = 'fresh_clean_replay' | 'one_shot_transcript'
export type OracleFamily = 'dual_tenant_abac' | 'temporal_revocation' | 'economic_conservation' | 'cryptographic_scope_replay' | 'parser_cache_differential' | 'cross_surface_pivot'
export interface ProofReceiptInput { vulnClass: string; target: { origin: string; method?: string; pathAndQuery?: string; param?: string }; exchangeIds?: string[]; oobEventIds?: string[]; browserTraceIds?: string[]; claimedDelta: string; oracleEvents?: string[]; requiredRole?: 'viewer' | 'member' | 'admin' | 'owner'; resourceTenant?: string; expectControlDenied?: boolean; proofPatterns?: string[]; injectedAtMs?: number; conservedBalance?: { balanceField?: string; capField?: string; unitDebit?: number } }
export interface HopTargetObject { origin: string; method?: string; pathAndQuery?: string; param?: string }
export type HopTargetInput = string | HopTargetObject
export interface HopReceiptInput { hopId: string; surface?: HopSurface; target: HopTargetInput; method?: string; exchangeIds?: string[]; oobEventIds?: string[]; browserTraceIds?: string[]; claimedDelta: string; producedCapabilities?: string[]; consumedCapabilities?: string[]; entityId?: string; canaryToken?: string; proofReceipt?: ProofReceiptInput }
export type CausalEdgeInput =
  | ({ kind: 'value_binding'; fromHopId: string; toHopId: string; sourceExchangeId?: string; targetExchangeId?: string } & ({ capabilityHandle: string; valueDigest?: string } | { capabilityHandle?: string; valueDigest: string }))
  | { kind: 'derived_crypto_binding'; fromHopId: string; toHopId: string; sourceCapabilityId: string; derivedCapabilityId?: string; alg?: string }
  | { kind: 'state_transition_binding'; fromHopId: string; toHopId: string; entityId: string; ablationExchangeIds: string[]; mutationKind?: string }
  | { kind: 'async_pivot_binding'; fromHopId: string; toHopId: string; correlationId: string; channel: 'poll_convergence' | 'oob_relay' | 'browser_trace' | 'async_job'; oobEventId?: string; browserTraceId?: string; pollRecordId?: string }
export interface TerminalImpactInput { terminalHopId: string; claimedImpact?: string; summary?: string; terminalExchangeId?: string; proofReceipt?: ProofReceiptInput; oracleFamily?: OracleFamily; oracleInput?: Record<string, unknown>; preChainControlExchangeIds?: string[]; postChainReadbackExchangeIds?: string[]; modeAFailureExchangeId?: string }
export interface CompositeProofReceiptInput { chainId: string; terminalVulnClass: string; hops: HopReceiptInput[]; causalEdges?: CausalEdgeInput[]; terminalImpact: TerminalImpactInput; replayMode?: ReplayMode; benchmarkMode?: boolean }
export interface CompositeVerificationResult { confirmed: boolean; ok?: boolean; verified?: boolean; verificationId?: string; chainId: string; terminalVulnClass: string; replayMode: ReplayMode; modeBVerified: boolean; hopCount: number; verifiedEdges: Array<Record<string, unknown>>; reason: string; failedStage?: string; rejectedBy?: string | null; missingEvidence?: string[]; claim?: CompositeReceiptClaim; terminalVerification?: Record<string, unknown>; evidence?: Record<string, unknown> }
export interface BrowserExchange { exchangeId: string; status: number; url: string; html: string; title?: string; executedSentinels: string[]; durationMs: number }
export interface OobHandle { exchangeId: string; token: string; url: string; dnsHost: string }
export interface OobCheck extends OobHandle { hit: boolean; checkExchangeId?: string; hits: Array<{ protocol: string; token: string; remoteIp?: string; timestamp?: number }> }
export interface HttpOptions { as?: string; persona?: string; session?: string; role?: HttpRole; arm?: HttpRole; isControl?: boolean; control?: boolean; method?: string; headers?: Record<string, string>; body?: string | Record<string, unknown> | unknown[]; jsonBody?: unknown; /** Alias of `jsonBody`: serialized as the JSON request body (`cap:...` handles inside string values are resolved host-side). */ json?: unknown; textBody?: string; /** Query params appended host-side (`cap:...` values resolved host-side). */ query?: Record<string, string | number | boolean | Array<string | number | boolean>>; followRedirects?: boolean; timeoutMs?: number; capability?: string | CapabilityInjectionSpec; capabilityTarget?: CapabilityTarget; capabilityHeaderName?: string; capabilityCookieName?: string; capabilityQueryParam?: string; capabilityBodyField?: string; capabilityJsonPath?: string; authMutation?: Record<string, unknown>; entityId?: string; correlationIds?: string[]; evidenceRole?: string; replayAttempt?: 'mode_a' | 'ablation_control' | 'primary' }
export type HttpTargetString = `/${string}` | `http://${string}` | `https://${string}` | `cap:${string}` | `${'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS'} ${string}`
export type HttpTargetObj = HttpOptions & { exchangeId?: never; url?: string; path?: string; pathAndQuery?: string; endpoint?: string; route?: string; target?: HttpTarget; origin?: string }
export type HttpTarget = string | (HttpOptions & { url?: string; path?: string; pathAndQuery?: string; endpoint?: string; route?: string; target?: HttpTarget; origin?: string })
export interface Expectations {
  status(exchange: { exchangeId: string }, expected: number | number[], message?: string): StatusClaim; statusNot(exchange: { exchangeId: string }, unexpected: number, message?: string): StatusClaim
  header(exchange: { exchangeId: string }, name: string, expected?: string | { equals?: string; matches?: string; absent?: boolean }, message?: string): HeaderClaim
  bodyContains(exchange: { exchangeId: string }, text: string, message?: string): BodyClaim; bodyAbsent(exchange: { exchangeId: string }, text: string, message?: string): BodyClaim
  jsonPath(exchange: { exchangeId: string }, path: string, expected?: unknown, message?: string): JsonPathClaim
  css(exchange: { exchangeId: string }, selector: string, expected?: { exists?: boolean; count?: number; textEquals?: string; textContains?: string }, message?: string): CssClaim
  domSentinel(exchange: { exchangeId: string }, sentinel: string, mode?: 'source' | 'executed', message?: string): SentinelsClaim; oob(exchange: { exchangeId: string }, expectHit?: boolean, message?: string): OobClaim
}
export type ExchangeRef = string | { exchangeId: string }; /** `'readback'` is an SDK alias: sent as a clean `control`-arm readback (inside `ch.hop`/`ch.step` it lands in the chain readback slot, exactly like `ch.readback`). */ export type HttpRole = 'setup' | 'control' | 'probe' | 'cleanup' | 'readback'
export interface ChainBuilderOptions { chainId: string; terminalVulnClass: string; replayMode?: ReplayMode; benchmarkMode?: boolean }
export interface ChainHopOptions { surface?: HopSurface; target?: HopTargetInput; method?: string; role?: HttpRole; arm?: HttpRole; claimedDelta?: string; entityId?: string; canaryToken?: string; exchangeIds?: string[]; oobEventIds?: string[]; browserTraceIds?: string[]; producedCapabilities?: string[]; consumedCapabilities?: string[]; proofReceipt?: ProofReceiptInput }
export interface ChainStepOptions extends HttpOptions { hopId?: string; surface?: HopSurface; claimedDelta?: string; canaryToken?: string; proofReceipt?: ProofReceiptInput; producedCapabilities?: string[]; consumedCapabilities?: string[] }
export interface ChainRaceBurstOptions extends ChainHopOptions, Omit<HttpOptions, 'role' | 'arm'> { hopId?: string; requests?: Array<RaceRequestInput | HttpTarget>; request?: RaceRequestInput | HttpTarget; count?: number; concurrency?: number; barrier?: 'auto' | 'h2' | 'http1'; readRoute?: HttpTarget; readMethod?: string; readPersona?: string; baseline?: ExchangeRef; readback?: ExchangeRef; url?: string; path?: string; pathAndQuery?: string; endpoint?: string; route?: string; origin?: string }
export interface StateTransitionEdgeInput { fromHopId: string; toHopId: string; entityId: string; ablationExchange?: ExchangeRef | ExchangeRef[]; ablationExchanges?: ExchangeRef | ExchangeRef[]; ablation?: ExchangeRef | ExchangeRef[]; ablationExchangeIds?: string[]; mutationKind?: string }
export interface ChainProveOptions { terminalHopId?: string; claimedImpact?: string; summary?: string; terminalExchange?: ExchangeRef; terminalExchangeId?: string; control?: ExchangeRef | ExchangeRef[]; controlExchanges?: ExchangeRef | ExchangeRef[]; preChainControlExchangeIds?: string[]; readback?: ExchangeRef | ExchangeRef[]; postChainReadbackExchangeIds?: string[]; modeAFailureExchange?: ExchangeRef; modeAFailureExchangeId?: string; oracleFamily?: OracleFamily; oracleInput?: Record<string, unknown>; proofReceipt?: ProofReceiptInput; replayMode?: ReplayMode; benchmarkMode?: boolean }

/* ── Seal custody kinds, HMAC enums, Tier-1 evidence primitives ──
 * `SealCapabilityInput` itself stays declared in kovo_verify.ts (AST-parsed there for custody-kind parity);
 * `SealCapabilityKind` mirrors its `kind` union and is parity-tested by tests/v9-shared-worker-rpc.test.ts. */
export type SealCapabilityKind = 'bearer_token' | 'api_token' | 'cookie' | 'signed_url' | 'oidc_assertion' | 'signing_salt' | 'hmac_key' | 'jwt' | 'header_secret' | 'generic_secret'
export type SealCapabilityResult = SealedCapabilityResult
export type HmacSignAlg = 'sha256' | 'sha384' | 'sha512'
export type HmacSignEncoding = 'hex' | 'base64' | 'base64url'
export type UniversalEvidencePrimitive = 'causal_dag' | 'access_differential' | 'state_delta_and_conservation' | 'wire_framing_and_cache_differential' | 'oob_and_execution_witness'
export interface PrimitiveOracleSpec { primitive: UniversalEvidencePrimitive; oracleFamily?: OracleFamily; oracleInput: Record<string, unknown> }

/* ── Canonical composite receipt step + causal edge (shape-identical to HopReceiptInput / CausalEdgeInput) ── */
export type CompositeReceiptStep = HopReceiptInput
export type CompositeCausalEdge = CausalEdgeInput
export type CompositeCausalEdgeKind = CompositeCausalEdge['kind']
export const COMPOSITE_CAUSAL_EDGE_KINDS = ['value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding'] as const satisfies readonly CompositeCausalEdgeKind[]
export const HOP_SURFACES = ['http', 'graphql', 'ws', 'sse', 'browser', 'webhook', 'async_job', 'idp', 'cdn', 'storage'] as const satisfies readonly HopSurface[]
export const ASYNC_PIVOT_CHANNELS = ['poll_convergence', 'oob_relay', 'browser_trace', 'async_job'] as const

/* ── Host↔worker RPC actions: logical op → typed args/result, plus the exact wire `op` each one sends ── */
export const WORKER_RPC_OPS = [
  'http.send', 'http.race_burst', 'browser.visit', 'oob.mint', 'oob.check', 'capability.seal', 'crypto.hmac_sign', 'crypto.hash', 'crypto.jwt_sign', 'async.await',
  'prove.access_boundary', 'prove.persisted_mutation', 'prove.boolean_diff', 'prove.timing_diff', 'prove.oob_callback', 'prove.race_burst', 'prove.injection_diff', 'prove.signed_url_mint', 'composite.verify',
  'ptc.http', 'ptc.batch', 'ptc.race', 'ptc.browser', 'ptc.oob', 'ptc.probe', 'ptc.analyze', 'ptc.searchRun', 'ptc.repo', 'ptc.recordFact', 'ptc.queryCves',
] as const
export type WorkerRpcOp = (typeof WORKER_RPC_OPS)[number]
export const WORKER_RPC_OP_SET: ReadonlySet<string> = new Set<string>(WORKER_RPC_OPS)
/** Exact `op` string carried by the `{ op, args }` socket envelope (`ptc.*` → `PtcRpcServer`, everything else → `VerifyRpcServer`). */
export const WORKER_RPC_WIRE_OPS: Readonly<Record<WorkerRpcOp, string>> = {
  'http.send': 'http.send', 'http.race_burst': 'race.burst', 'browser.visit': 'browser', 'oob.mint': 'oob', 'oob.check': 'oob', 'capability.seal': 'capability.seal',
  'crypto.hmac_sign': 'crypto.hmacSign', 'crypto.hash': 'crypto.hash', 'crypto.jwt_sign': 'crypto.jwtSign', 'async.await': 'async.awaitResult',
  'prove.access_boundary': 'prove.accessBoundary', 'prove.persisted_mutation': 'prove.persistedMutation', 'prove.boolean_diff': 'prove.differential', 'prove.timing_diff': 'prove.differential',
  'prove.oob_callback': 'prove.oob', 'prove.race_burst': 'prove.race', 'prove.injection_diff': 'prove.injection', 'prove.signed_url_mint': 'prove.signedUrlMint', 'composite.verify': 'composite.verify',
  'ptc.http': 'http', 'ptc.batch': 'http', 'ptc.race': 'http', 'ptc.browser': 'browser', 'ptc.oob': 'oob', 'ptc.probe': 'probe', 'ptc.analyze': 'analyze',
  'ptc.searchRun': 'searchRun', 'ptc.repo': 'repo', 'ptc.recordFact': 'recordFact', 'ptc.queryCves': 'queryCves',
}
/** Wire args for `capability.seal` (the SDK resolves `exchange`/`hopId`/selector aliases before sending). */
export interface SealCapabilityArgs { exchangeId: string; slot: string; hopReceiptId?: string; jsonPath?: string; header?: string; cookie?: string; locationQuery?: string; queryParam?: string; regex?: string; value?: string; kind?: SealCapabilityKind; ttlMs?: number | null; defaultHeaderName?: string; defaultCookieName?: string; allowedOrigins?: string[] }
export interface HttpSendArgs extends HttpOptions { origin?: string; path: string; method: string; sessionGroupRole?: string }
export type PtcSearchRunTarget = 'endpoints' | 'exchanges' | 'exchange_detail' | 'facts' | 'peer_traces'
export interface WorkerRpcArgsMap {
  'http.send': HttpSendArgs; 'http.race_burst': { requests: HttpSendArgs[]; barrier?: RaceBarrier }; 'browser.visit': { origin?: string; path: string; as?: string; waitForSelector?: string; timeoutMs?: number }
  'oob.mint': { action: 'mint'; label?: string; origin?: string }; 'oob.check': { action: 'check' | 'wait'; token: string; exchangeId?: string; timeoutMs?: number; immediateMs?: number }
  'capability.seal': SealCapabilityArgs; 'crypto.hmac_sign': HmacSignInput; 'crypto.hash': HashInput; 'crypto.jwt_sign': JwtSignInput; 'async.await': AsyncAwaitInput
  'prove.access_boundary': AccessBoundaryInput; 'prove.persisted_mutation': Omit<PersistedMutationInput, 'expectDelta'> & { expectDelta?: unknown; hasCustomExpectFn?: boolean }
  'prove.boolean_diff': BooleanOrTimingDiffInput & { mode: 'boolean' }; 'prove.timing_diff': BooleanOrTimingDiffInput & { mode: 'timing' }
  'prove.oob_callback': Omit<OobCallbackInput, 'inject'> & { inject?: OobInjectionInput; phase?: 'start' | 'finish' }; 'prove.race_burst': RaceBurstInput
  'prove.injection_diff': InjectionDifferentialInput; 'prove.signed_url_mint': SignedUrlMintInput; 'composite.verify': { receipt: CompositeProofReceiptInput }
  'ptc.http': PtcHttpRequest; 'ptc.batch': { mode: 'batch'; requests: PtcHttpRequest[]; [key: string]: unknown }; 'ptc.race': Partial<Omit<PtcRaceBurstRequest, 'requests'>> & { mode: 'race'; requests: PtcHttpRequest[] }
  'ptc.browser': Record<string, unknown>; 'ptc.oob': Record<string, unknown>; 'ptc.probe': Record<string, unknown>; 'ptc.analyze': Record<string, unknown>
  'ptc.searchRun': { target?: PtcSearchRunTarget; kind?: string; [key: string]: unknown }; 'ptc.repo': { action?: 'search' | 'read' | 'list'; [key: string]: unknown }
  'ptc.recordFact': Record<string, unknown>; 'ptc.queryCves': Record<string, unknown>
}
export interface WorkerRpcResultMap {
  'http.send': HttpExchange; 'http.race_burst': PtcRaceBurstResponse; 'browser.visit': BrowserExchange; 'oob.mint': OobHandle; 'oob.check': OobCheck; 'capability.seal': SealedCapabilityResult
  'crypto.hmac_sign': HmacSignResult; 'crypto.hash': HashResult; 'crypto.jwt_sign': JwtSignResult; 'async.await': AsyncAwaitResult
  'prove.access_boundary': AccessBoundaryProof; 'prove.persisted_mutation': PersistedMutationProof; 'prove.boolean_diff': DifferentialProof; 'prove.timing_diff': DifferentialProof
  'prove.oob_callback': OobCallbackProof; 'prove.race_burst': RaceBurstProof; 'prove.injection_diff': InjectionDifferentialProof; 'prove.signed_url_mint': SignedUrlMintProof; 'composite.verify': CompositeVerificationResult
  'ptc.http': PtcHttpResponse; 'ptc.batch': PtcBatchResponse; 'ptc.race': PtcRaceResponse; 'ptc.browser': unknown; 'ptc.oob': unknown; 'ptc.probe': unknown; 'ptc.analyze': unknown
  'ptc.searchRun': unknown; 'ptc.repo': unknown; 'ptc.recordFact': unknown; 'ptc.queryCves': unknown
}
/** Discriminated union over every host↔worker RPC action (narrow on `op`). */
export type WorkerRpcAction = { [O in WorkerRpcOp]: { op: O; args: WorkerRpcArgsMap[O] } }[WorkerRpcOp]
export type WorkerRpcActionOf<O extends WorkerRpcOp> = Extract<WorkerRpcAction, { op: O }>
export type WorkerRpcResult<O extends WorkerRpcOp> = WorkerRpcResultMap[O]

/* ── Canonical crypto / binding alias normalizers (pure, zero deps, static regexes only) ── */
export class WorkerRpcContractError extends Error {
  readonly op: string; readonly field: string
  constructor(op: string, field: string, message: string) { super(`${op}.${field}: ${message}`); this.name = 'WorkerRpcContractError'; this.op = op; this.field = field }
}
const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const optString = (v: unknown): string | undefined => typeof v === 'string' && v.trim() ? v.trim() : undefined
const typeName = (v: unknown): string => v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v
/** First alias whose value is neither `undefined` nor `null` — identical to the SDK/host `a ?? b ?? c` precedence. */
const firstPresent = (r: Record<string, unknown>, keys: readonly string[]): unknown => { for (const k of keys) if (r[k] !== undefined && r[k] !== null) return r[k]; return undefined }
/** Sanitized, bounded key listing for diagnostics (key names only — never values). */
export function describeArgKeys(raw: unknown): string { return (isRecord(raw) ? Object.keys(raw).slice(0, 12).map(k => k.replace(/[^\w.-]/g, '').slice(0, 32)).filter(Boolean).join(', ') : '') || 'none' }

export function isWorkerRpcOp(v: unknown): v is WorkerRpcOp { return typeof v === 'string' && WORKER_RPC_OP_SET.has(v) }
/** Validate an untyped `{ op, args }` envelope into a typed action (args must be a plain object; per-op fields are host-validated). */
export function parseWorkerRpcAction(raw: unknown): WorkerRpcAction {
  if (!isRecord(raw)) throw new WorkerRpcContractError('rpc', 'action', `expected { op, args }; got ${typeName(raw)}.`)
  if (!isWorkerRpcOp(raw.op)) throw new WorkerRpcContractError('rpc', 'op', `unknown op ${JSON.stringify(String(raw.op ?? '')).slice(0, 48)}; expected one of ${WORKER_RPC_OPS.join(' | ')}.`)
  const args = raw.args === undefined ? {} : raw.args
  if (!isRecord(args)) throw new WorkerRpcContractError(raw.op, 'args', `expected a plain object; got ${typeName(args)}.`)
  return { op: raw.op, args } as WorkerRpcAction
}

/** Object keys probed (in order) when a capability is passed as an object (sealed result, `{ handle }`, `{ derivedHandle }`, nested capability…). */
export const CAPABILITY_HANDLE_KEYS = ['handle', 'derivedHandle', 'capability', 'capabilityHandle', 'sealedHandle', 'sealedCapability', 'cap', 'capId', 'capabilityId', 'sourceCapabilityId', 'derivedCapabilityId', 'tokenHandle', 'artifactHandle', 'secretHandle', 'keyHandle', 'inputHandle', 'token', 'id'] as const
/** Unwrap a capability handle: trimmed string, or the first non-blank string under `CAPABILITY_HANDLE_KEYS` in (nested, ≤4 levels) objects / single-element arrays; otherwise the input unchanged. */
export function unwrapCapabilityHandle(val: unknown, depth = 0): unknown {
  if (typeof val === 'string') return val.trim() || val
  if (depth > 4 || val === null || typeof val !== 'object') return val
  if (Array.isArray(val)) return val.length === 1 ? unwrapCapabilityHandle(val[0], depth + 1) : val
  for (const k of CAPABILITY_HANDLE_KEYS) {
    const c = (val as Record<string, unknown>)[k], u = typeof c === 'string' ? c.trim() : c && typeof c === 'object' ? unwrapCapabilityHandle(c, depth + 1) : ''
    if (typeof u === 'string' && u) return u
  }
  return val
}
const resolveHandle = (v: unknown): string => { const u = unwrapCapabilityHandle(v); return typeof u === 'string' ? u.trim() : '' }

/** Advertised aliases (diagnostics name exactly these). Tolerated legacy camelCase spellings (never advertised): hmac `secret`/`key`, hash `sourceHandle`, payload `input`, alg `algorithm` (+ hmac `hash`). */
export const HMAC_SIGN_HANDLE_ALIASES = ['secretHandle', 'handle', 'capability', 'keyHandle'] as const
export const HASH_HANDLE_ALIASES = ['inputHandle', 'secretHandle', 'handle', 'capability', 'keyHandle'] as const
export const PAYLOAD_ALIASES = ['payload', 'data', 'body', 'message'] as const
export const HMAC_SIGN_ALGS = ['sha256', 'sha384', 'sha512'] as const satisfies readonly HmacSignAlg[]
export const HASH_ALGS = ['sha256', 'sha512', 'sha1'] as const satisfies readonly HashAlg[]
export const DIGEST_ENCODINGS = ['hex', 'base64', 'base64url'] as const satisfies readonly HmacSignEncoding[]
const HMAC_HANDLE_PRECEDENCE = [...HMAC_SIGN_HANDLE_ALIASES, 'secret', 'key'] as const
/** Mirrors host `crypto.hash` precedence (`inputHandle ?? handle ?? capability ?? secretHandle ?? …`). */
const HASH_HANDLE_PRECEDENCE = ['inputHandle', 'handle', 'capability', 'secretHandle', 'keyHandle', 'sourceHandle'] as const
const PAYLOAD_PRECEDENCE = [...PAYLOAD_ALIASES, 'input'] as const

/** Wire payload bytes: strings are kept EXACTLY (no trim / re-encode); JSON objects/arrays are `JSON.stringify`-ed (same bytes the SDK and host sign); anything else → `undefined`. */
export function serializeRpcPayload(v: unknown): string | undefined { return typeof v === 'string' ? v : v !== null && typeof v === 'object' ? JSON.stringify(v) : undefined }
function pickEnum<T extends string>(op: string, field: string, raw: unknown, allowed: readonly T[], fallback: T): T {
  if (raw === undefined || raw === null) return fallback
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : ''
  if ((allowed as readonly string[]).includes(v)) return v as T
  throw new WorkerRpcContractError(op, field, `must be one of ${allowed.join(' | ')} (default ${fallback}); got ${typeof raw === 'string' ? JSON.stringify(raw.slice(0, 32)) : typeName(raw)}.`)
}
const slotIds = (r: Record<string, unknown>): { hopReceiptId?: string; slot?: string } => ({ ...(optString(r.hopReceiptId) ? { hopReceiptId: r.hopReceiptId as string } : {}), ...(optString(r.slot) ? { slot: r.slot as string } : {}) })
function requireArgsObject(op: string, raw: unknown, shape: string): Record<string, unknown> {
  if (isRecord(raw)) return raw
  throw new WorkerRpcContractError(op, 'args', `expected an options object ${shape}; got ${typeName(raw)}.`)
}

export interface NormalizedHmacSignArgs { secretHandle: string; payload: string; alg: HmacSignAlg; encoding: HmacSignEncoding; hopReceiptId?: string; slot?: string }
/**
 * Canonical `crypto.hmac_sign` args. Handle: `secretHandle | handle | capability | keyHandle` (cap:... string or a nested sealed
 * `{ handle }` / `{ derivedHandle }` object). Payload: `payload | data | body | message` — strings signed byte-exact, objects/arrays
 * JSON.stringify-ed, missing or non-serializable payloads fail closed. `alg` defaults to sha256, `encoding` to hex.
 */
export function normalizeHmacSignArgs(raw: unknown): NormalizedHmacSignArgs {
  const op = 'hmac_sign', r = requireArgsObject(op, raw, '{ secretHandle, payload, alg?, encoding? }')
  const secretHandle = resolveHandle(firstPresent(r, HMAC_HANDLE_PRECEDENCE))
  if (!secretHandle) throw new WorkerRpcContractError(op, 'secretHandle', `missing sealed secret handle — pass one of ${HMAC_SIGN_HANDLE_ALIASES.join(' | ')} (cap:... string or the sealed { handle } result of seal_capability({ ..., kind: 'hmac_key' })); received keys: [${describeArgKeys(r)}].`)
  const rawPayload = firstPresent(r, PAYLOAD_PRECEDENCE)
  if (rawPayload === undefined) throw new WorkerRpcContractError(op, 'payload', `missing payload — pass one of ${PAYLOAD_ALIASES.join(' | ')} (strings are signed byte-exact; JSON objects/arrays are JSON.stringify-ed); received keys: [${describeArgKeys(r)}].`)
  const payload = serializeRpcPayload(rawPayload)
  if (payload === undefined) throw new WorkerRpcContractError(op, 'payload', `must be a string or a JSON object/array; got ${typeName(rawPayload)}.`)
  return { secretHandle, payload, alg: pickEnum(op, 'alg', firstPresent(r, ['alg', 'algorithm', 'hash']), HMAC_SIGN_ALGS, 'sha256'), encoding: pickEnum(op, 'encoding', r.encoding, DIGEST_ENCODINGS, 'hex'), ...slotIds(r) }
}

export interface NormalizedHashArgs { inputHandle: string; alg: HashAlg; encoding: HashEncoding; prefix?: string; suffix?: string; hopReceiptId?: string; slot?: string; payload?: string }
/**
 * Canonical `crypto.hash` args: digest = `alg((prefix ?? '') + sealedValue + (suffix ?? ''))`. Handle: `inputHandle | secretHandle | handle |
 * capability | keyHandle` (nested `{ handle }` objects unwrap). A `payload | data | body | message` value is NOT part of the digest; it is
 * carried through serialized (never silently dropped) so the host can surface it — bind payload bytes with `hmac_sign` instead.
 */
export function normalizeHashArgs(raw: unknown): NormalizedHashArgs {
  const op = 'hash', r = requireArgsObject(op, raw, '{ inputHandle, alg?, encoding?, prefix?, suffix? }')
  const inputHandle = resolveHandle(firstPresent(r, HASH_HANDLE_PRECEDENCE))
  if (!inputHandle) throw new WorkerRpcContractError(op, 'inputHandle', `missing sealed input handle — pass one of ${HASH_HANDLE_ALIASES.join(' | ')} (cap:... string or the sealed { handle } result of seal_capability); received keys: [${describeArgKeys(r)}].`)
  for (const k of ['prefix', 'suffix'] as const) if (r[k] !== undefined && typeof r[k] !== 'string') throw new WorkerRpcContractError(op, k, `must be a string; got ${typeName(r[k])}.`)
  const rawPayload = firstPresent(r, PAYLOAD_PRECEDENCE), payload = rawPayload === undefined ? undefined : serializeRpcPayload(rawPayload)
  if (rawPayload !== undefined && payload === undefined) throw new WorkerRpcContractError(op, 'payload', `must be a string or a JSON object/array; got ${typeName(rawPayload)}.`)
  return {
    inputHandle, alg: pickEnum(op, 'alg', firstPresent(r, ['alg', 'algorithm']), HASH_ALGS, 'sha256'), encoding: pickEnum(op, 'encoding', r.encoding, DIGEST_ENCODINGS, 'hex'),
    ...(typeof r.prefix === 'string' ? { prefix: r.prefix } : {}), ...(typeof r.suffix === 'string' ? { suffix: r.suffix } : {}), ...slotIds(r), ...(payload !== undefined ? { payload } : {}),
  }
}

const EDGE_KIND_ALIASES: Readonly<Record<string, CompositeCausalEdgeKind>> = {
  value_binding: 'value_binding', value: 'value_binding', capability_binding: 'value_binding', derived_crypto_binding: 'derived_crypto_binding', derived_crypto: 'derived_crypto_binding', crypto_binding: 'derived_crypto_binding',
  state_transition_binding: 'state_transition_binding', state_transition: 'state_transition_binding', async_pivot_binding: 'async_pivot_binding', async_pivot: 'async_pivot_binding',
}
const stringList = (op: string, field: string, v: unknown, unwrap = false): string[] | undefined => {
  if (v === undefined) return undefined
  if (!Array.isArray(v)) throw new WorkerRpcContractError(op, field, `must be an array of strings; got ${typeName(v)}.`)
  const out: string[] = []
  for (const x of v) { const s = unwrap ? resolveHandle(x) : optString(x) ?? ''; if (s && !out.includes(s)) out.push(s) }
  return out
}
/** Validate + canonicalize one `causalEdges[]` entry (kind aliases, handle unwrap, required per-kind fields; nothing is guessed). */
export function normalizeCompositeCausalEdge(raw: unknown, idx = 0): CompositeCausalEdge {
  const op = 'composite.verify', at = `causalEdges[${idx}]`
  if (!isRecord(raw)) throw new WorkerRpcContractError(op, at, `must be an object { kind, fromHopId, toHopId, ... }; got ${typeName(raw)}.`)
  const kindRaw = raw.kind ?? raw.type, kind = typeof kindRaw === 'string' ? EDGE_KIND_ALIASES[kindRaw.trim().toLowerCase().replace(/[\s-]+/g, '_')] : undefined
  if (!kind) throw new WorkerRpcContractError(op, `${at}.kind`, `must be one of ${COMPOSITE_CAUSAL_EDGE_KINDS.join(' | ')}; got ${typeof kindRaw === 'string' ? JSON.stringify(kindRaw.slice(0, 48)) : typeName(kindRaw)}.`)
  const fromHopId = optString(raw.fromHopId), toHopId = optString(raw.toHopId)
  if (!fromHopId || !toHopId) throw new WorkerRpcContractError(op, at, `${kind} requires non-empty fromHopId and toHopId.`)
  const need = (field: string, value: string | undefined, hint: string): string => { if (value) return value; throw new WorkerRpcContractError(op, `${at}.${field}`, `${kind} requires ${hint}.`) }
  const opt = (field: string): Record<string, string> => { const v = optString(raw[field]); return v ? { [field]: v } : {} }
  switch (kind) {
    case 'value_binding': {
      const capabilityHandle = resolveHandle(firstPresent(raw, ['capabilityHandle', 'capability', 'handle'])), valueDigest = optString(raw.valueDigest), ex = { ...opt('sourceExchangeId'), ...opt('targetExchangeId') }
      if (capabilityHandle) return { kind, fromHopId, toHopId, capabilityHandle, ...(valueDigest ? { valueDigest } : {}), ...ex }
      return { kind, fromHopId, toHopId, valueDigest: need('capabilityHandle', valueDigest, 'capabilityHandle (or capability | handle) or valueDigest'), ...ex }
    }
    case 'derived_crypto_binding': {
      const sourceCapabilityId = need('sourceCapabilityId', resolveHandle(firstPresent(raw, ['sourceCapabilityId', 'capability', 'handle'])) || undefined, 'sourceCapabilityId (the sealed signing-key handle)')
      const derivedCapabilityId = resolveHandle(raw.derivedCapabilityId)
      return { kind, fromHopId, toHopId, sourceCapabilityId, ...(derivedCapabilityId ? { derivedCapabilityId } : {}), ...opt('alg') }
    }
    case 'state_transition_binding': {
      const entityId = need('entityId', optString(raw.entityId), 'an explicit non-empty entityId (never auto-guessed)'), ablationExchangeIds = stringList(op, `${at}.ablationExchangeIds`, raw.ablationExchangeIds) ?? []
      if (!ablationExchangeIds.length) throw new WorkerRpcContractError(op, `${at}.ablationExchangeIds`, `${kind} requires explicit non-empty ablationExchangeIds (never auto-guessed).`)
      return { kind, fromHopId, toHopId, entityId, ablationExchangeIds, ...opt('mutationKind') }
    }
    case 'async_pivot_binding': {
      const correlationId = need('correlationId', optString(raw.correlationId), 'a non-empty correlationId'), channel = raw.channel
      if (!(ASYNC_PIVOT_CHANNELS as readonly unknown[]).includes(channel)) throw new WorkerRpcContractError(op, `${at}.channel`, `must be one of ${ASYNC_PIVOT_CHANNELS.join(' | ')}.`)
      return { kind, fromHopId, toHopId, correlationId, channel: channel as (typeof ASYNC_PIVOT_CHANNELS)[number], ...opt('oobEventId'), ...opt('browserTraceId'), ...opt('pollRecordId') }
    }
  }
}
/** Validate + canonicalize one `hops[]` step (hopId/target/claimedDelta required; id lists de-duplicated; capability lists unwrapped). */
export function normalizeCompositeReceiptStep(raw: unknown, idx = 0): CompositeReceiptStep {
  const op = 'composite.verify', at = `hops[${idx}]`
  if (!isRecord(raw)) throw new WorkerRpcContractError(op, at, `must be an object { hopId, target, claimedDelta, ... }; got ${typeName(raw)}.`)
  const hopId = optString(raw.hopId)
  if (!hopId) throw new WorkerRpcContractError(op, `${at}.hopId`, 'requires a non-empty hopId.')
  const surface = raw.surface ?? 'http'
  if (!(HOP_SURFACES as readonly unknown[]).includes(surface)) throw new WorkerRpcContractError(op, `${at}.surface`, `must be one of ${HOP_SURFACES.join(' | ')}.`)
  let target: HopTargetInput
  if (typeof raw.target === 'string' && raw.target.trim()) target = raw.target.trim()
  else if (isRecord(raw.target) && optString(raw.target.origin)) {
    const t = raw.target
    target = { origin: optString(t.origin)!, ...(optString(t.method) ? { method: optString(t.method)!.toUpperCase() } : {}), ...(typeof t.pathAndQuery === 'string' ? { pathAndQuery: t.pathAndQuery } : {}), ...(optString(t.param) ? { param: optString(t.param)! } : {}) }
  } else throw new WorkerRpcContractError(op, `${at}.target`, 'requires a non-empty target string or { origin, method?, pathAndQuery?, param? }.')
  const claimedDelta = optString(raw.claimedDelta)
  if (!claimedDelta) throw new WorkerRpcContractError(op, `${at}.claimedDelta`, 'requires a non-empty claimedDelta.')
  const lists: Partial<Record<'exchangeIds' | 'oobEventIds' | 'browserTraceIds' | 'producedCapabilities' | 'consumedCapabilities', string[]>> = {}
  for (const k of ['exchangeIds', 'oobEventIds', 'browserTraceIds', 'producedCapabilities', 'consumedCapabilities'] as const) { const v = stringList(op, `${at}.${k}`, raw[k], k.endsWith('Capabilities')); if (v) lists[k] = v }
  const strs: Record<string, string> = {}
  for (const k of ['method', 'entityId', 'canaryToken'] as const) { const v = optString(raw[k]); if (v) strs[k] = k === 'method' ? v.toUpperCase() : v }
  return { hopId, surface: surface as HopSurface, target, claimedDelta, ...strs, ...lists, ...(isRecord(raw.proofReceipt) ? { proofReceipt: raw.proofReceipt as unknown as ProofReceiptInput } : {}) }
}
// END CANONICAL WORKER-RPC CONTRACT
