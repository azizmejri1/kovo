/**
 * V9-B Option 7 investigator tool executors — the four structured actions the live loop serves:
 * `http_send` (broker-boundary + negative-cache + capability minting/probing), `race_burst`
 * (isolated lease + duplicate-key JSON + scoped broker race seam, never raw sockets), `fork_branch`
 * (cache-preserving fork + dead-end pruning) and `verify_chain` (autocompiled ReplaySpec ->
 * injected differential verifier). Pure orchestration over the shared `Option7ToolContext`;
 * every outcome is a structured one-way summary string, never parsed back.
 */
import type { CrownJewelAsset, SecurityInvariant } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import { assertPersonaOriginScope, callerAuthorizationCredentialTag, policyDenialOf, policyTargetOf, renderPolicyDenial, type V9PolicyTarget } from './broker-policy.ts'
import { isAuthInfraRoute, probeNewCapabilityAgainstGrid } from './capability-matrix-prober.ts'
import type { BrokerSendFn, CapabilityProbeOptions, CapabilityUnlockEvent } from './capability-matrix-prober.ts'
import { CausalAutoCompileError, compileCausalReplayDraft } from './causal-autocompiler.ts'
import type { BrokerExchangeRecord, CapabilityNodeRecord, CausalAutoCompilerOptions, CausalChainCompileInput, CompiledReplayDraft, DerivedCryptoBindingRecord } from './causal-autocompiler.ts'
import type { ContextForkManager } from './context-fork.ts'
import { collectDerivedCryptoBindings, executeHmacSign, normalizeCapabilityId, substituteRequestCapabilities } from './crypto-tools.ts'
import type { EvidenceBus } from './evidence-bus.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { buildMissingDeniedControlHint } from './idor-prompt-helpers.ts'
import { ATTACKER_PROVENANCE_CONTROLLESS_HINT, callerProbeVariantCredentialTag, checkControlLessVerifyCap, checkStructuralVerifyRejectCap, checkVerifyChainTerminalStatus, extractNextActionResponseCapture, extractRateLimitResponseHeaders, markRateLimitedRoute, MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS, normalizeVerifyRejectReason, recordControlLessVerifyRejection, recordStructuralVerifyReject, isStructuralVerifyReject, structuralVerifyKey, renderHeaderPresenceSentinelHint, renderVerifyCorroboratedReminder, shouldBypassProbeCaches, STRUCTURAL_VERIFY_REJECT_HINT, type VerifyDedupLedger } from './probing-helpers.ts'
import { assertPrincipalAllowed, isDeniedObservation, isSucceedingObservation, PrincipalScopeDeniedError } from './proxy-grid.ts'
import { decodeProtocolRequest, decodeProtocolResponse, describeSemanticOutcome, isProtocolReadOperation, isSemanticSuccess, semanticHttpStatus } from '../protocol/index.ts'
import type { GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import { renderCompiledDraftHint, renderForkDirective, renderWritePersonaRetryHint } from './prompt-views.ts'
import type { ProviderCircuitBreakerRouter } from './provider-circuit-breaker.ts'
import type { ResourceIsolationLedger } from './resource-isolation.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { buildDuplicateKeyJsonBody } from './duplicate-key-json.ts'
import { executeGrepSource, executeReadSource } from './source-tools.ts'
import { executeRepoBashTool } from './repo-bash.ts'
import { executeVerifyCorroborated } from './corroborated-verify.ts'
import { executeProveBoundary } from './option7-prove-boundary.ts'
import { executeProveHypothesis, redirectAuthzVerifyChain } from './option7-prove-hypothesis.ts'
import { buildV11ClaimFromArgs, executeOracleToolAction, VERIFY_CLAIM_ORACLES, type HostAdjudicatedToolOutcome, type OracleToolAction, type SubmitVerifyScriptHandler, type SubmitVerifyScriptOutcome } from './oracle-tool-handlers.ts'
import { decodeRecordedResponseJson } from './corroborated-verify-helpers.ts'
import type { AdjudicatorBugClass, ExperimentArm, ExperimentArmRole } from '../verify/adjudicator/transcript-adjudicator.ts'
import { checkVerifyChainLedgerShortCircuit, formatAlreadyConfirmedVerifyResponse, matchConfirmedForVerifyChain, recordVerifyChainNonRecoverableReject, type ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import { autoChoreographDirectOracleVerify } from './verify-auto-choreograph.ts'
import { bugClassFromVulnClassHint, classifyMissingFactSlot, describeMissingFactRecovery, isAdjudicableTerminalStatus, type MissingFactSlot } from '../verify/adjudicator/transcript-adjudicator.ts'
import { buildAsyncNextStepHint, buildMintedCapabilitySummaries, buildVerifyHint, coerceStringRecord, hasControlOrSpace, isPlainRecord, JOB_HANDLE_KEYS, normalizeHttpOriginAndPath, sanitizeQueryRecord, SIGNED_URL_KEYS, summarizeText, type GridCapabilityTransport } from './option7-helpers.ts'
import { selectSecondaryTenancyOracle, type LiveTenancyOracleId, type LiveTenancyVerifyMode, type VerifyChainOracleHints, type VerifyChainPreflightRejectEvent, type VerifyChainPreflightSink } from '../verify/inline/live-tenancy-verifier.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import type { ArmScopedPrincipalPolicy, EngineHttpResponse, InvestigatorAction, Option7ConfirmedFinding, Option7EngineDeps, Option7HttpTransport, Option7RaceTransport, Option7Verifier, Option7VerifyRequest, Option7VerifyVerdict, RawResponseCapture } from './option7-coordinator.ts'

export type { GridCapabilityTransport, MintedCapabilityKind } from './option7-helpers.ts'
export interface AuthXRayState { readonly report: AuthXRayReport | null; readonly brief: string; readonly error?: string }
export interface Option7ToolCounts { forksCreated: number; prefixCachePreservedCount: number; negativeCacheHits: number; capabilityUnlocks: number; raceBurstsExecuted: number; autoCompiledDrafts: number; policyDenials: number; turnsExecuted: number }

/** Internal seam between the coordinator engine and the tool executors. */
export interface Option7ToolContext {
  readonly deps: Option7EngineDeps; readonly now: () => number; readonly bus: EvidenceBus
  readonly grid: import('./proxy-grid.ts').ProxyGrid
  readonly ledger: ResourceIsolationLedger; readonly forks: ContextForkManager
  readonly compiler: import('./causal-autocompiler.ts').CausalChainAutoCompiler
  readonly circuit: ProviderCircuitBreakerRouter
  readonly vault: Map<string, { value: string; transport: GridCapabilityTransport }>
  readonly exchanges: BrokerExchangeRecord[]; readonly capabilityNodes: CapabilityNodeRecord[]
  readonly confirmed: Option7ConfirmedFinding[]; readonly notes: string[]
  readonly counts: Option7ToolCounts
  readonly allowedOrigins: readonly string[]
  /** Run-scoped `verify_chain` dedup ledger & confirmed-endpoint ledger shared by Wave 1, forks, and Wave 2. */
  readonly verifyDedup: VerifyDedupLedger
  readonly confirmedEndpoints?: ConfirmedEndpointLedger
  principalPolicy(): PrincipalScopePolicy | readonly string[]; allowedPrincipalIds(): readonly string[]
  checkDuplicateGet(origin: string, dedupKey: string): { status: number; exchangeId: string } | undefined
  recordSucceededGet(origin: string, dedupKey: string, entry: { status: number; exchangeId: string }): void
  invalidateOriginGets(origin: string): void
  capabilityHeaders(capabilityId: string | undefined): Record<string, string>
  rawCapture(response: EngineHttpResponse): RawResponseCapture | undefined
  enqueueBranchHint(branchId: string, content: string): void
  consumeSourceReadBudget(assetId: string): { allowed: boolean; used: number; limit: number }; /** Run CodeMemo seam for `read_source` / `grep_source` (absent => direct jailed read). */ memoSourceTool?(tool: string, args: Readonly<Record<string, unknown>>, read: () => string): string
  recordExchange(input: { origin: string; method: string; path: string; status: number; query?: Record<string, string>; headers?: Record<string, string>; body?: string; principalId?: string; consumedCapabilities?: string[]; mintedCapabilities?: string[]; derivedCryptoBindings?: readonly DerivedCryptoBindingRecord[]; responseJson?: unknown; isRaceBurst?: boolean; hostExchangeId?: string; responseHeaders?: Record<string, string>; responseBody?: string }): string
  resolveHostExchangeId(exchangeId: string): string
  markExchangeVerified(exchangeId: string): void
  detectMintedCapabilities(response: EngineHttpResponse, origin: string, principalId: string, exchangeId: string): string[]; /** Monotonic host canary-mint count (direct-oracle verify-cap evidence watermark; absent => 0). */ mintWatermark?(): number
  brokerSendFn(asset: CrownJewelAsset, principalId: string | undefined, capabilityId: string): BrokerSendFn
  publishUnlocks(asset: CrownJewelAsset, capabilityId: string, principalId: string | undefined, unlocks: readonly CapabilityUnlockEvent[]): void
  runBranchLoop(branchId: string, asset: CrownJewelAsset, maxTurns: number): Promise<void>
  maxTurns(): number
}

const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']), MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const AUTO_PROBE_OPTIONS: CapabilityProbeOptions = { includeMutations: true, maxProbes: 8, concurrency: 2 }
const BODY_PREVIEW_CHARS = 4096, INSPECT_BODY_MAX_CHARS = 256 * 1024, INSPECT_PAGE_MAX_CHARS = 16 * 1024, INSPECT_MAX_BODIES_PER_RUN = 1024
/** Run-scoped redacted full response bodies for `inspect_exchange` (keyed by the run's exchange ledger; oldest evicted first). */
const INSPECT_BODIES = new WeakMap<object, Map<string, string>>()
const LEASE_TTL_MS = 30_000, outcomeSummary = (fields: Readonly<Record<string, unknown>>): string => JSON.stringify(fields)
const BENIGN_GET_HEADERS: ReadonlySet<string> = new Set(['accept', 'accept-encoding', 'accept-language', 'content-type', 'user-agent'])
const canonicalEntries = (rec?: Readonly<Record<string, string>>, skip?: ReadonlySet<string>): string =>
  rec ? Object.entries(rec).filter(([k]) => !skip?.has(k.toLowerCase())).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, v]) => `${k.toLowerCase()}=${v}`).join('&') : ''
const buildGetDedupKey = (cred: string, path: string, query?: Readonly<Record<string, string>>, headers?: Readonly<Record<string, string>>): string => { const hdrs = canonicalEntries(headers, BENIGN_GET_HEADERS); return `${cred}|${path}|${canonicalEntries(query)}${hdrs ? `|${hdrs}` : ''}` }
/** Caller headers overlaid by capability headers, case-insensitively (no duplicate `Authorization`/`authorization`). */
function withCapabilityHeaders(ctx: Option7ToolContext, raw: unknown, capabilityId: string | undefined): Record<string, string> {
  const cap = capabilityId !== undefined ? ctx.capabilityHeaders(capabilityId) : {}
  const capNames = new Set(Object.keys(cap).map(k => k.toLowerCase()))
  return { ...Object.fromEntries(Object.entries(coerceStringRecord(raw)).filter(([k]) => !capNames.has(k.toLowerCase()))), ...cap }
}
/** Default race seam: concurrent fan-out through the scoped (broker-backed) transport. The engine never dials raw sockets. */
const fanOutRace = (transport: Option7HttpTransport): Option7RaceTransport => ({ count, timeoutMs: _perCallTimeoutUnsupported, ...one }) =>
  Promise.all(Array.from({ length: count }, () => transport(one)))
/** True when an error represents run-level termination (budget/abort/deadline) rather than a recoverable tool error. */
export function isRunStopError(ctx: Pick<Option7ToolContext, 'deps'>, err: unknown): boolean {
  if (err instanceof Error && err.name === 'BudgetExceededError') return true
  const stopped = ctx.deps.signal?.aborted === true || (ctx.deps.shouldStop?.() ?? null) !== null
  if (!stopped) return false
  return err instanceof Error && (err.name === 'AbortError' || err.message === 'Run duration limit reached.' || err.message === 'Run aborted.')
}
function toolErrorSummary(tool: string, errorCode: string, message: string, hint: string, extra?: Readonly<Record<string, unknown>>): string {
  return outcomeSummary({ ok: false, tool, errorCode, message: message.slice(0, 260), hint, wireSent: false, ...(extra ?? {}) })
}
/** Convert any operational or malformed-input error into a structured JSON tool error for LLM self-correction. */
export function formatToolError(ctx: Option7ToolContext, tool: string, err: unknown, target?: V9PolicyTarget): string {
  const policy = policyDenialOf(ctx, err, target)
  if (policy !== null) { const d = renderPolicyDenial(ctx, policy, target?.branchId); return toolErrorSummary(tool, d.errorCode, d.message, d.hint, d.extra) }
  if (err instanceof PrincipalScopeDeniedError) {
    ctx.counts.policyDenials += 1
    ctx.notes.push(`policy denial for principal '${err.principalId}'`)
    return toolErrorSummary(tool, 'PRINCIPAL_SCOPE_DENIED', err.message, 'Use an allowed principalId from the system prompt.', { denied: 'PRINCIPAL_SCOPE_DENIED', principalId: err.principalId, allowedPrincipalIds: err.allowedPrincipalIds, ...(err.policyName !== undefined ? { policyName: err.policyName } : {}) })
  }
  if (err instanceof CausalAutoCompileError) return toolErrorSummary(tool, err.code, err.message, 'Capture a valid multi-hop or differential exchange sequence before calling verify_chain.', { compiled: false, code: err.code })
  const name = err instanceof Error ? err.name : '', msg = err instanceof Error ? err.message : String(err)
  const code = (err as { code?: unknown } | null)?.code
  if (name === 'BrokerDenied') {
    const isMalformed = msg.toLowerCase().includes('malformed')
    return toolErrorSummary(tool, isMalformed ? 'MALFORMED_PATH' : 'BROKER_DENIED', msg, isMalformed
      ? 'Pass an approved http(s) origin and a relative path starting with / without spaces or control characters.'
      : 'Check that origin is in approved scope, path is valid, and the request complies with run tier/policy.')
  }
  if (name === 'BrokerCircuitOpen') return toolErrorSummary(tool, 'BROKER_CIRCUIT_OPEN', msg, 'Origin circuit breaker is open; pause probes to this origin or pivot to another route.')
  if (err instanceof TypeError) return toolErrorSummary(tool, 'INVALID_TOOL_ARGS', msg, 'Check required tool argument names/types and retry.')
  if (name === 'AbortError' || (typeof code === 'string' && (code.startsWith('E') || code.startsWith('UND_ERR_')))) return toolErrorSummary(tool, 'TRANSPORT_ERROR', msg, 'Transient transport or timeout error; retry with a valid target or inspect another route.')
  return toolErrorSummary(tool, 'TOOL_EXECUTION_ERROR', msg, 'Adjust tool arguments or try an alternative verification step.')
}
/** Model-visible body: vault values -> `cap:cap<N>`, persona secrets -> placeholders, heuristic redaction over the FULL (bounded) body; callers parse it BEFORE slicing a preview. */
function redactResponseBody(response: EngineHttpResponse, ctx: Option7ToolContext): string {
  const raw = ctx.rawCapture(response)
  const source = typeof raw?.body === 'string' && raw.body.length > 0 ? raw.body : response.bodyText
  if (typeof source !== 'string' || source.length === 0) return ''
  const sealed = ctx.grid.sealSecretsWithHandles(source.slice(0, INSPECT_BODY_MAX_CHARS))
  const seenValues = new Set<string>()
  const namedSecrets: NamedSecret[] = []
  for (const [capabilityId, record] of ctx.vault) {
    if (record.value.length === 0 || seenValues.has(record.value)) continue
    seenValues.add(record.value)
    namedSecrets.push({ value: record.value, placeholder: `cap:${capabilityId}` })
  }
  for (const s of raw?.secrets ?? []) {
    if (s.value.length === 0 || seenValues.has(s.value)) continue
    seenValues.add(s.value)
    namedSecrets.push(s)
  }
  return redact(sealed, namedSecrets)
}
function sourceBudgetDenied(ctx: Option7ToolContext, tool: string, asset: CrownJewelAsset): string | null {
  const budget = ctx.consumeSourceReadBudget(asset.assetId)
  return budget.allowed ? null : toolErrorSummary(tool, 'SOURCE_READ_BUDGET_REACHED', `Source read budget (${budget.limit}) reached for '${asset.assetId}'.`, 'Switch to live http_send / race_burst probes and verify_chain.', { used: budget.used, limit: budget.limit })
}
function checkAllowedOrigin(ctx: Option7ToolContext, tool: string, origin: string): string | null {
  return ctx.allowedOrigins.length === 0 || ctx.allowedOrigins.includes(origin) ? null : toolErrorSummary(tool, 'ORIGIN_NOT_ALLOWED', `Origin '${origin}' is not in the approved live origins for this run.`, 'Retry using one of the approved live origins.', { allowedOrigins: [...ctx.allowedOrigins] })
}
/** Dispatch one structured investigator action to its executor under a fail-safe structured error boundary. */
export async function executeInvestigatorAction(ctx: Option7ToolContext, branchId: string, asset: CrownJewelAsset, action: InvestigatorAction): Promise<string> {
  const tool: string = isPlainRecord(action) && typeof action.tool === 'string' ? action.tool : 'unknown'
  try {
    if (tool === 'inspect_exchange') return executeInspectExchange(ctx, action as unknown as Readonly<Record<string, unknown>>)
    if (tool === 'verify_claim') return await executeVerifyClaim(ctx, branchId, asset, action as unknown as Readonly<Record<string, unknown>>)
    if (tool === 'run_experiment') return await executeRunExperiment(ctx, asset, action as unknown as Readonly<Record<string, unknown>>)
    if (tool === 'prove_hypothesis') return await executeProveHypothesis({ allowedOrigins: ctx.allowedOrigins, personaIds: ctx.deps.principals.map(p => p.id), host: ctx.deps.oracleHandlers?.proveHypothesis ?? null, onConfirmed: (res, attacker) => recordHostAdjudicatedFinding(ctx, asset, res, `hypothesis_${res.oracleId}`, attacker) }, asset, action) // C11 declarative proof compiler adapter (default-OFF: KOVO_PROVE_HYPOTHESIS_V1)
    if (tool === 'prove_boundary') return await executeProveBoundary(ctx, asset, action as unknown as Readonly<Record<string, unknown>>, { verify: a => executeVerifyChain(ctx, branchId, asset, a as unknown as VerifyChainActionInput), responseJson: (res, origin) => parseResponseJson(redactResponseBody(res, ctx), res.headers ?? ctx.rawCapture(res)?.headers, origin), isRunStop: err => isRunStopError(ctx, err) })
    if (tool === 'code_graph') {
      const denied = sourceBudgetDenied(ctx, tool, asset)
      if (denied !== null) return denied
      return await executeOracleToolAction({ allowedOrigins: ctx.allowedOrigins, oracleHandlers: ctx.deps.oracleHandlers, confirmed: ctx.confirmed, ...(ctx.confirmedEndpoints ? { confirmedEndpoints: ctx.confirmedEndpoints } : {}), notes: ctx.notes }, asset, action as unknown as OracleToolAction)
    }
    switch (action.tool) {
      case 'http_send': return await executeHttpSend(ctx, asset, action)
      case 'hmac_sign': return executeHmacSign(ctx, action)
      case 'race_burst': return await executeRaceBurst(ctx, branchId, asset, action)
      case 'fork_branch': return await executeForkBranch(ctx, branchId, asset, action)
      case 'verify_chain': return redirectAuthzVerifyChain(ctx.deps.oracleHandlers?.proveHypothesis, action) ?? await executeVerifyChain(ctx, branchId, asset, action) // model-issued single-hop authz -> typed use_prove_hypothesis (flag + compiler only)
      case 'verify_corroborated': return await executeVerifyCorroborated(ctx, asset, action)
      case 'read_source':
      case 'grep_source':
      case 'repo_bash': {
        const repoDir = typeof ctx.deps.repoDir === 'string' ? ctx.deps.repoDir.trim() : ''
        if (repoDir.length === 0 || (action.tool === 'repo_bash' && !ctx.deps.repoBash)) return toolErrorSummary(tool, 'SOURCE_TOOLS_UNAVAILABLE', 'Source tools are only available in white-box mode.', 'Use http_send against approved live origins.')
        const denied = sourceBudgetDenied(ctx, tool, asset)
        if (denied !== null) return denied
        if (action.tool === 'repo_bash') return await executeRepoBashTool(ctx.deps.repoBash!, action); const read = (): string => action.tool === 'read_source' ? executeReadSource(repoDir, action) : executeGrepSource(repoDir, action); return ctx.memoSourceTool?.(action.tool, action as unknown as Readonly<Record<string, unknown>>, read) ?? read() // C12 CodeMemo: repeated slices across branches / hunters hit the run memo
      }
      case 'complete': return outcomeSummary({ tool: 'complete', settled: true, note: action.summary ?? 'settled' })
      default: return toolErrorSummary(tool, 'UNKNOWN_TOOL', `unknown tool '${tool}'`, 'Use an available tool from the tool list.')
    }
  } catch (err) {
    if (isRunStopError(ctx, err)) throw err
    ctx.notes.push(`tool '${tool}' error on ${asset.assetId}: ${(err instanceof Error ? err.message : String(err)).slice(0, 180)}`)
    return formatToolError(ctx, tool, err, policyTargetOf(branchId, action))
  }
}

const isAnonPrincipal = (id: string): boolean => id === '' || id === 'anon' || id === 'anonymous'
const CAP_401_AUTH_HINT = "HTTP 401 with capabilityId on a route where this persona previously got 403 — retry with this persona's own session WITHOUT capabilityId (or check if session token needs refresh)."
/** V10-P1: canonical Operation IR key of a recorded exchange (REST: `METHOD /normalized/path`, identical to the legacy shape match). */
const exOperationKey = (ex: BrokerExchangeRecord): string => decodeProtocolRequest({ method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}), ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: ex.body } : {}) }).operationKey
const buildCap401AuthHint = (ctx: Option7ToolContext, origin: string, operationKey: string, lowerPrincipal: string, capabilityId: string | undefined, status: number): string | undefined =>
  status === 401 && capabilityId !== undefined && !isAnonPrincipal(lowerPrincipal)
    && ctx.exchanges.some(ex => ex.status === 403 && ex.origin.toLowerCase() === origin && exOperationKey(ex) === operationKey
      && (ex.personaId ?? '').trim().toLowerCase() === lowerPrincipal && (ex.consumedCapabilities?.length ?? 0) === 0)
    ? CAP_401_AUTH_HINT : undefined

function hasPriorRouteDenial(ctx: Option7ToolContext, origin: string, method: string, operationKey: string, lowerPrincipal: string, usedCap: boolean): boolean {
  return ctx.exchanges.some(ex => {
    if (ex.origin.toLowerCase() !== origin || exOperationKey(ex) !== operationKey) return false
    const exPersona = (ex.personaId ?? '').trim().toLowerCase()
    if (method === 'GET') {
      if (ex.status !== 400 && ex.status !== 401 && ex.status !== 403 && ex.status !== 404) return false
      return !(ex.status === 401 && isAnonPrincipal(exPersona) && !isAnonPrincipal(lowerPrincipal) && !usedCap)
    }
    return (ex.status === 401 || ex.status === 403) && (exPersona !== lowerPrincipal || (usedCap && (ex.consumedCapabilities?.length ?? 0) === 0))
  })
}

/** Parse the FULL redacted body (JSON object, JSON array e.g. tRPC batches, or Next.js RSC Flight) — never a truncated preview. */
export function parseResponseJson(body: string, headers: Readonly<Record<string, string>> | undefined, origin: string): unknown {
  let parsed: unknown, t = body.trim()
  if (t.startsWith('{') || t.startsWith('[')) { try { parsed = JSON.parse(t) } catch { parsed = undefined } }
  return decodeRecordedResponseJson(parsed, headers, body, origin)
}

export type DiscoveredCapabilityKind = 'bearer' | 'cookie' | 'api_key' | 'header' | 'signing_key' | 'signed_url' | 'job_handle'
export type DiscoveredCapabilityPassIn = 'headers' | 'url' | 'hmac_sign'
export interface DiscoveredCapabilitySummary { readonly handle: string; readonly kind: DiscoveredCapabilityKind; readonly passIn: DiscoveredCapabilityPassIn; readonly headerName?: string; readonly source?: string; readonly usageHint: string }
const normalizeSourceLeafKey = (source?: string): string => {
  const beforeQuery = source ? (source.split('?')[0] ?? '') : '', leaf = beforeQuery.includes('.') ? beforeQuery.slice(beforeQuery.lastIndexOf('.') + 1) : (beforeQuery.includes(':') ? beforeQuery.slice(beforeQuery.lastIndexOf(':') + 1) : beforeQuery)
  let out = ''
  for (const ch of leaf.toLowerCase()) if (ch !== '_' && ch !== '-') out += ch
  return out
}
/** Build actionable `discoveredCapabilities` summaries telling the agent exact `cap:capN` handle, kind, and where to pass it. */
export function buildDiscoveredCapabilities(mintedIds: readonly string[], getCapability: (id: string) => { readonly kind: string } | undefined, vault: ReadonlyMap<string, { readonly transport: GridCapabilityTransport }>, nodes: ReadonlyArray<{ readonly capabilityId: string; readonly sourceSelector?: string }>): DiscoveredCapabilitySummary[] {
  const out: DiscoveredCapabilitySummary[] = []
  for (const id of mintedIds) {
    const cap = getCapability(id), rec = vault.get(id)
    if (!cap || !rec) continue
    const handle = `cap:${id}`, source = nodes.find(n => n.capabilityId === id)?.sourceSelector, leaf = normalizeSourceLeafKey(source), src = source ? { source } : {}
    if (cap.kind === 'signing_key') {
      out.push({ handle, kind: 'signing_key', passIn: 'hmac_sign', ...src, usageHint: `Call hmac_sign({"capabilityId":"${id}","message":<payload>}) to sign requests with ${handle}.` })
    } else if (rec.transport.kind === 'signing_key') {
      const isSignedUrl = (source?.includes('?') === true) || source === 'header:location' || SIGNED_URL_KEYS.has(leaf)
      const isJob = !isSignedUrl && JOB_HANDLE_KEYS.has(leaf)
      out.push({ handle, kind: isJob ? 'job_handle' : 'signed_url', passIn: 'url', ...src, usageHint: isJob ? `Use ${handle} in the job/export/trace URL path via http_send to poll status or fetch final output.` : `Follow/redeem this signed URL via http_send with ${handle} in the URL path/query to retrieve the protected resource.` })
    } else if (rec.transport.kind === 'bearer') {
      out.push({ handle, kind: 'bearer', passIn: 'headers', headerName: 'Authorization', ...src, usageHint: `Pass capabilityId="${id}" in http_send (never copy it into a raw Authorization header).` })
    } else if (rec.transport.kind === 'cookie') {
      out.push({ handle, kind: 'cookie', passIn: 'headers', headerName: 'Cookie', ...src, usageHint: `Session cookie ${handle} is broker-owned: live targets deny raw Cookie headers and cookie capabilityIds (HEADER_COOKIE_DIRECT). Authenticate via the minting persona's principalId and cite this exchange in verify_chain.` })
    } else {
      const headerName = rec.transport.headerName ?? 'x-api-key'
      out.push({ handle, kind: cap.kind === 'api_key' ? 'api_key' : 'header', passIn: 'headers', headerName, ...src, usageHint: `Pass capabilityId="${id}" or header ${headerName}: "${handle}" in http_send.` })
    }
  }
  return out
}
/** Map structured confirmation-kernel rejection codes via typed `MissingFactSlot` to a crisp 1-sentence next-step recovery hint (persona-agnostic when `roster` is given). */
export function buildVerifyRecoveryHint(reason: string, roster?: readonly HintPersona[]): string | undefined {
  const slot = classifyMissingFactSlot(undefined, undefined, reason)
  if (!slot) return undefined
  const hint = slot === 'attacker_provenance_control' ? ATTACKER_PROVENANCE_CONTROLLESS_HINT : slot === 'denied_control' ? buildMissingDeniedControlHint() : describeMissingFactRecovery(slot)
  return roster ? personalizeRecoveryHint(hint, roster) : hint
}
/** Runtime persona for recovery hints (`GridPrincipal` is assignable; vault personas map `handle` / `tenantRef`). */
export interface HintPersona { readonly id: string; readonly tenantId?: string | null; readonly role?: string | null; readonly privilegeTier?: string | null }
const hintRank = (p: HintPersona): number => { const t = `${p.role ?? ''} ${p.privilegeTier ?? ''} ${p.id}`.toLowerCase(); return /owner|admin|high|service/.test(t) ? 3 : /manager|editor|mid/.test(t) ? 2 : /member|viewer|user|low/.test(t) ? 1 : 0 }
/** Rewrite the shared hint table's lab persona literals to THIS scan's roster: victim tenant = largest non-anon tenant (owner = top rank, member = a lower rank), attacker = top-ranked persona of another tenant; unknown roles fall back to generic labels; victim_seed hints name the tenancy `mint_canary` call. */
export function personalizeRecoveryHint(hint: string, roster: readonly HintPersona[]): string {
  const groups = new Map<string, HintPersona[]>()
  for (const p of roster) if (!isAnonPrincipal(p.id.trim().toLowerCase())) { const t = (p.tenantId ?? '').trim().toLowerCase(); groups.set(t, [...(groups.get(t) ?? []), p]) }
  const [victims = [], ...others] = [...groups.values()].sort((a, b) => b.length - a.length).map(g => [...g].sort((a, b) => hintRank(b) - hintRank(a)))
  const owner = victims[0], low = victims.at(-1), member = low && owner && hintRank(low) < hintRank(owner) ? low : undefined, attacker = others.flat().sort((a, b) => hintRank(b) - hintRank(a))[0]
  return hint.replace(/\borg_a_owner\b/g, owner?.id ?? 'victim persona').replace(/\borg_a_member\b/g, member?.id ?? 'attacker persona').replace(/\borg_b_owner\b/g, attacker?.id ?? 'attacker persona').replace(/\borg_b\b/g, attacker ? `${attacker.id} (cross-tenant)` : 'cross-tenant persona').replace('host-minted victim_seed canary', `host-minted victim_seed canary — mint_canary({"purpose":"victim_seed"}) returns it in \`token\` (no URL); write it into a resource created as ${owner?.id ?? 'the victim persona'}`)
}
function recordCrossHopUnlocks(params: {
  readonly ctx: Option7ToolContext; readonly asset: CrownJewelAsset; readonly usedCapIds: readonly string[]; readonly routeKey: string; readonly origin: string
  readonly method: string; readonly pathTemplate: string; readonly credentialKey: string; readonly principalId: string; readonly exchangeId: string
  readonly response: EngineHttpResponse; /** V10-P1: `false` when a 2xx envelope decoded as denied/invalid/error — never an unlock. */ readonly semanticOk?: boolean
}): { readonly unlockCount: number; readonly diffFromControl?: 'opened_2xx' | 'cross_tenant_data' | 'state_mutated' } {
  const { ctx, asset, usedCapIds, routeKey, origin, method, pathTemplate, credentialKey, principalId, exchangeId, response, semanticOk = true } = params
  if (usedCapIds.length === 0 || !semanticOk || response.status < 200 || response.status >= 300) return { unlockCount: 0 }
  const priorObs = ctx.grid.getObservations(routeKey), deniedPrior = [...priorObs].reverse().find(o => isDeniedObservation(o) && o.credentialKey !== credentialKey) ?? null
  const diffFromControl: 'opened_2xx' | 'cross_tenant_data' | 'state_mutated' =
    response.crossTenantData === true ? 'cross_tenant_data' : (response.stateMutated === true ? 'state_mutated' : 'opened_2xx')
  let unlockCount = 0
  const stateEpoch = ctx.grid.getStateEpoch()
  for (const capId of usedCapIds) {
    const cap = ctx.grid.getCapability(capId)
    if (!cap || cap.mintedByExchangeId === exchangeId) continue
    const alreadyUnlocked = priorObs.some(o => isSucceedingObservation(o) && (o.credentialKey === credentialKey || o.credentialKey === `cap:${capId}`))
    if (alreadyUnlocked) continue
    const ev: CapabilityUnlockEvent = { routeKey, origin, method, pathTemplate, credentialKey, capabilityId: capId, principalId, previousStatus: deniedPrior ? deniedPrior.status : null, previousCredentialKey: deniedPrior ? deniedPrior.credentialKey : null, unlockedStatus: response.status, exchangeId, stateEpoch, crossOrigin: origin.toLowerCase() !== cap.mintedOrigin.toLowerCase(), diffFromControl }
    ctx.publishUnlocks(asset, capId, principalId, [ev])
    unlockCount += 1
  }
  return { unlockCount, ...(unlockCount > 0 ? { diffFromControl } : {}) }
}
async function probeMintedCapabilities(ctx: Option7ToolContext, asset: CrownJewelAsset, minted: readonly string[], principalId: string, exchangeId: string, origin: string, pathTemplate: string): Promise<number> {
  let unlockCount = 0
  for (const mintedId of minted) {
    ctx.bus.publish({ kind: 'capability_minted', assetId: asset.assetId, principalId, capabilityId: mintedId, sourceExchangeId: exchangeId, origin, pathTemplate })
    const capability = ctx.grid.getCapability(mintedId), vaultRecord = ctx.vault.get(mintedId)
    if (!capability || !vaultRecord || vaultRecord.transport.kind === 'signing_key') continue
    try {
      const unlocks = await probeNewCapabilityAgainstGrid(ctx.grid, { kind: 'capability', capability, transportValue: vaultRecord.value }, ctx.brokerSendFn(asset, principalId, mintedId), AUTO_PROBE_OPTIONS)
      ctx.publishUnlocks(asset, mintedId, principalId, unlocks)
      unlockCount += unlocks.length
    } catch (err) {
      if (isRunStopError(ctx, err)) throw err
      ctx.notes.push(`capability matrix probe failed for '${mintedId}': ${(err instanceof Error ? err.message : String(err)).slice(0, 160)}`)
    }
  }
  return unlockCount
}

async function executeHttpSend(ctx: Option7ToolContext, asset: CrownJewelAsset, action: Extract<InvestigatorAction, { tool: 'http_send' }>): Promise<string> {
  const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
  if (principalId.length === 0) return toolErrorSummary('http_send', 'MISSING_PRINCIPAL', 'http_send requires a non-empty principalId', 'Specify an allowed principalId from the system prompt.')
  const normalized = normalizeHttpOriginAndPath(action.origin, action.path)
  if (!normalized.ok) {
    const extra = normalized.errorCode === 'MALFORMED_ORIGIN' && ctx.allowedOrigins.length > 0 ? { allowedOrigins: [...ctx.allowedOrigins] } : undefined
    return toolErrorSummary('http_send', normalized.errorCode, normalized.message, normalized.hint, extra)
  }
  const { origin, rawOriginTrimmed, path } = normalized
  const originDenied = checkAllowedOrigin(ctx, 'http_send', origin)
  if (originDenied !== null) return originDenied
  const method = (typeof action.method === 'string' ? action.method : 'GET').trim().toUpperCase() || 'GET'
  if (!HTTP_METHODS.has(method)) return toolErrorSummary('http_send', 'INVALID_TOOL_ARGS', `http_send unsupported HTTP method '${method}'`, 'Use one of GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE.')
  const pathTemplate = normalizePathTemplate(path)
  const query = sanitizeQueryRecord(action.query)
  const body = Array.isArray(action.duplicateKeyEntries) ? buildDuplicateKeyJsonBody(action.duplicateKeyEntries) : (typeof action.body === 'string' ? action.body : undefined)
  // V10-P1: route / dedup / negative-cache identity is the logical operation (GraphQL op, tRPC proc, Next-Action id, JSON-RPC method).
  const op = decodeProtocolRequest({ origin, method, path, ...(query ? { query } : {}), headers: coerceStringRecord(action.headers), ...(body !== undefined ? { body } : {}) })
  const routeKey = `${origin} ${op.operationKey}`
  try {
    assertPrincipalAllowed(principalId, ctx.principalPolicy(), { origin, routeKey })
  } catch (err) {
    if (err instanceof PrincipalScopeDeniedError) {
      ctx.counts.policyDenials += 1
      ctx.notes.push(`policy denial for principal '${err.principalId}' at ${origin}${pathTemplate}`)
      return outcomeSummary({ ok: false, errorCode: 'PRINCIPAL_SCOPE_DENIED', denied: 'PRINCIPAL_SCOPE_DENIED', principalId: err.principalId, allowedPrincipalIds: err.allowedPrincipalIds, ...(err.policyName !== undefined ? { policyName: err.policyName } : {}), origin, method, pathTemplate, wireSent: false })
    }
    throw err
  }
  const capabilityId = normalizeCapabilityId(action.capabilityId)
  if (capabilityId !== undefined && !ctx.vault.has(capabilityId)) return toolErrorSummary('http_send', 'UNKNOWN_CAPABILITY', `unknown capabilityId '${capabilityId}'`, 'Only use capabilityIds previously minted in this run.')
  if (capabilityId === undefined) assertPersonaOriginScope(ctx, principalId, origin)
  const headers = withCapabilityHeaders(ctx, action.headers, capabilityId)
  const sub = substituteRequestCapabilities(ctx.grid, { path, query, headers, body })
  if (!sub.ok) return toolErrorSummary('http_send', 'UNKNOWN_CAPABILITY', `unknown capability handle(s): ${sub.unknownHandles.join(', ')}`, 'Only embed cap:cap<N> handles previously minted in this run.')
  let effectiveSubPath = sub.path
  if (sub.usedCapabilityIds.length > 0 && (effectiveSubPath.startsWith('/http://') || effectiveSubPath.startsWith('/https://') || effectiveSubPath.startsWith('//'))) {
    const reNorm = normalizeHttpOriginAndPath(rawOriginTrimmed, effectiveSubPath.slice(1))
    if (!reNorm.ok) return toolErrorSummary('http_send', reNorm.errorCode, reNorm.message, reNorm.hint)
    effectiveSubPath = reNorm.path
  }
  const derived = collectDerivedCryptoBindings(ctx.grid, { path: effectiveSubPath, query: sub.query, headers: sub.headers, body: sub.body })
  const usedCapIds = [...new Set([...(capabilityId !== undefined ? [capabilityId] : []), ...sub.usedCapabilityIds, ...derived.capabilityIds])]
  const consumedCaps = usedCapIds.map(id => `cap:${id}`)
  // C13-A + CA-W2: caller-set Authorization, X-Forwarded-For, and webhook signature headers each key their own variant.
  const principalCred = `${principalId}${callerAuthorizationCredentialTag(headers)}`
  const baseCredKey = capabilityId !== undefined ? `cap:${capabilityId}`
    : sub.usedCapabilityIds.length > 0 ? `${principalCred}+${sub.usedCapabilityIds.join(',')}`
    : derived.capabilityIds.length > 0 ? `${principalCred}+hmac:${derived.capabilityIds.join(',')}` : principalCred
  const credentialKey = `${baseCredKey}${callerProbeVariantCredentialTag(sub.headers)}`
  const cacheBypass = shouldBypassProbeCaches(ctx.grid, routeKey, origin, sub.headers, asset.codeAuditHypotheses)
  const negation = cacheBypass.skipNegativeCache ? { hit: false as const } : ctx.grid.negativeCache.checkNegativeCache({ origin, method, pathTemplate, credentialKey, operationKey: op.operationKey, requestHeaders: sub.headers }, ctx.grid.getStateEpoch())
  if (negation.hit) {
    ctx.counts.negativeCacheHits += 1
    const authHint = buildCap401AuthHint(ctx, origin, op.operationKey, principalId.toLowerCase(), capabilityId, negation.cachedStatus)
    return outcomeSummary({ negativeCacheHit: true, cachedStatus: negation.cachedStatus, epoch: negation.epoch, hitCount: negation.hitCount, firstExchangeId: negation.firstExchangeId, hint: negation.hint, ...(authHint !== undefined ? { authHint } : {}), origin, method, pathTemplate, credentialKey, durationMs: 0, wireSent: false })
  }
  const readDedup = (method === 'GET' || (op.transport !== 'rest' && isProtocolReadOperation(op))) && !cacheBypass.skipGetDedup
  const getDedupKey = readDedup ? `${buildGetDedupKey(credentialKey, effectiveSubPath, sub.query, sub.headers)}${method === 'GET' ? '' : `|${op.operationKey}|${body ?? ''}`}` : ''
  const cachedGet = readDedup ? ctx.checkDuplicateGet(origin, getDedupKey) : undefined
  if (cachedGet !== undefined) {
    return outcomeSummary({ ok: true, cachedDuplicateGet: true, status: cachedGet.status, exchangeId: cachedGet.exchangeId, wireSent: false, durationMs: 0, hint: 'Already fetched this exact GET (200) with no intervening mutation. Do NOT repeat passive GETs; advance to POST/PATCH/PUT mutations, a different persona, race_burst, or verify_chain!' })
  }
  const response = await ctx.deps.transport({ origin: rawOriginTrimmed, method, path: effectiveSubPath, headers: sub.headers, ...(sub.query ? { query: sub.query } : {}), ...(sub.body !== undefined ? { body: sub.body } : {}), principalId, ...(capabilityId !== undefined ? { capabilityId } : {}) })
  const lowerPrincipal = principalId.toLowerCase(), rawCap = ctx.rawCapture(response)
  const semantic = decodeProtocolResponse(op, { status: response.status, headers: response.headers ?? rawCap?.headers ?? {}, body: rawCap?.body ?? response.bodyText ?? '' })
  const hintStatus = semanticHttpStatus(response.status, semantic), semanticOk = isSemanticSuccess(semantic)
  const priorDeniedOnRoute = hasPriorRouteDenial(ctx, origin, method, op.operationKey, lowerPrincipal, consumedCaps.length > 0)
  const authHint = buildCap401AuthHint(ctx, origin, op.operationKey, lowerPrincipal, capabilityId, hintStatus)
  const parseBody = redactResponseBody(response, ctx), safeResponseJson = response.status >= 200 && response.status < 300 ? parseResponseJson(parseBody, response.headers ?? rawCap?.headers, origin) : undefined
  const nextCapture = extractNextActionResponseCapture(headers, response.headers ?? rawCap?.headers, rawCap?.body ?? response.bodyText, () => [...[...ctx.vault].map(([id, r]) => ({ value: r.value, placeholder: `cap:${id}` })), ...(rawCap?.secrets ?? [])])
  const exchangeId = ctx.recordExchange({
    origin, method, path, status: response.status, headers: { ...headers }, ...(query ? { query } : {}), ...(body !== undefined ? { body } : {}), principalId,
    ...(consumedCaps.length > 0 ? { consumedCapabilities: consumedCaps } : {}), ...(derived.bindings.length > 0 ? { derivedCryptoBindings: derived.bindings } : {}),
    ...(safeResponseJson !== undefined ? { responseJson: safeResponseJson } : {}), ...(response.exchangeId ? { hostExchangeId: response.exchangeId } : {}),
    ...nextCapture,
  })
  const rateLimitHeaders = extractRateLimitResponseHeaders(response.headers ?? ctx.rawCapture(response)?.headers)
  if (rateLimitHeaders !== undefined || response.status === 429) markRateLimitedRoute(ctx.grid, routeKey)
  if (readDedup && response.status === 200 && semanticOk && rateLimitHeaders === undefined) ctx.recordSucceededGet(origin, getDedupKey, { status: 200, exchangeId })
  else if (MUTATING_METHODS.has(method) && !op.isReadOperation && response.status >= 200 && response.status < 300) ctx.invalidateOriginGets(origin)
  const usedAt = ctx.now()
  if (capabilityId !== undefined) ctx.grid.recordCapabilityUsage({ capabilityId, handle: `cap:${capabilityId}`, exchangeId, location: 'transport', usedAt })
  for (const u of sub.usages) ctx.grid.recordCapabilityUsage({ capabilityId: u.capabilityId, handle: `cap:${u.capabilityId}`, exchangeId, location: u.location, usedAt })
  if (!ctx.grid.getRoute(routeKey)) { const candidate: GridRoute = { routeKey, origin, method, pathTemplate, authSchemes: [], isMutation: MUTATING_METHODS.has(method) && !op.isReadOperation, isAuthInfra: false, authoritative: true, operationKey: op.operationKey }; candidate.isAuthInfra = isAuthInfraRoute(candidate); ctx.grid.upsertRoute(candidate) }
  const crossHop = recordCrossHopUnlocks({ ctx, asset, usedCapIds, routeKey, origin, method, pathTemplate, credentialKey, principalId, exchangeId, response, semanticOk })
  ctx.grid.recordObservation({ routeKey, credentialKey, status: response.status, stateEpoch: ctx.grid.getStateEpoch(), exchangeId, observedAt: ctx.now(), ...(crossHop.diffFromControl !== undefined ? { diffFromControl: crossHop.diffFromControl } : {}), operationKey: op.operationKey, semanticOutcome: semantic.outcome, ...(semantic.denialReason !== undefined ? { denialReason: semantic.denialReason } : {}), requestHeaders: sub.headers })
  const minted = ctx.detectMintedCapabilities(response, origin, principalId, exchangeId)
  const { mintedTransports, capabilitiesMinted } = buildMintedCapabilitySummaries(minted, id => ctx.grid.getCapability(id), ctx.vault, ctx.capabilityNodes)
  const discoveredCapabilities = buildDiscoveredCapabilities(minted, id => ctx.grid.getCapability(id), ctx.vault, ctx.capabilityNodes)
  const unlockCount = crossHop.unlockCount + await probeMintedCapabilities(ctx, asset, minted, principalId, exchangeId, origin, pathTemplate)
  const asyncNextStepHint = buildAsyncNextStepHint(response.status, ctx.rawCapture(response)?.body ?? response.bodyText)
  const hasQueryToken = Boolean(effectiveSubPath.includes('?') || (sub.query && Object.keys(sub.query).length > 0))
  const baseVerifyHint = asyncNextStepHint ? undefined : buildVerifyHint(method, pathTemplate, hintStatus, exchangeId, minted.length, unlockCount, capabilityId, principalId, { priorDeniedOnRoute, usedCapability: consumedCaps.length > 0, hasQueryToken }), corroboratedHint = renderVerifyCorroboratedReminder(asset.codeAuditHypotheses, { origin, status: response.status })
  const verifyHint = [baseVerifyHint, corroboratedHint].filter(Boolean).join(' ') || undefined
  const retryHint = [renderHeaderPresenceSentinelHint({ leads: asset.codeAuditHypotheses, origin, method, pathTemplate, status: hintStatus, principalId, headers, usedCapability: consumedCaps.length > 0, exchanges: ctx.exchanges, currentExchangeId: exchangeId }), renderWritePersonaRetryHint({ method, pathTemplate, status: hintStatus, principalId, principals: ctx.deps.principals, allowedPrincipalIds: ctx.allowedPrincipalIds(), origin })].filter(Boolean).join(' ') || undefined
  const redactedBody = redactResponseBody(response, ctx) // re-redact AFTER minting: freshly vaulted values render as cap:capN handles, never raw
  storeInspectBody(ctx, exchangeId, redactedBody)
  return outcomeSummary({
    status: response.status, exchangeId, wireSent: true, ...describeSemanticOutcome(op, semantic, response.status), ...(rateLimitHeaders !== undefined ? { rateLimitHeaders } : {}), ...(minted.length > 0 ? { mintedCapabilities: minted, mintedTransports, capabilitiesMinted, discoveredCapabilities } : {}),
    ...(unlockCount > 0 ? { capabilityUnlocks: unlockCount } : {}), ...(asyncNextStepHint !== undefined ? { asyncNextStepHint } : {}), ...(verifyHint !== undefined ? { verifyHint } : {}), ...(authHint !== undefined ? { authHint } : {}), ...(retryHint !== undefined ? { retryHint } : {}),
    bodyPreview: redactedBody.slice(0, BODY_PREVIEW_CHARS), ...(redactedBody.length > BODY_PREVIEW_CHARS ? { bodyChars: redactedBody.length, bodyTruncated: true, inspectHint: `Preview truncated; call inspect_exchange({"exchangeId":"${exchangeId}","jsonPath":"$..."}) or page with offset/limit.` } : {}),
  })
}

async function executeRaceBurst(ctx: Option7ToolContext, branchId: string, asset: CrownJewelAsset, action: Extract<InvestigatorAction, { tool: 'race_burst' }>): Promise<string> {
  const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
  if (principalId.length === 0) return toolErrorSummary('race_burst', 'MISSING_PRINCIPAL', 'race_burst requires a non-empty principalId', 'Specify an allowed principalId from the system prompt.')
  const rawUrl = typeof action.url === 'string' ? action.url.trim() : ''
  if (rawUrl.length === 0 || hasControlOrSpace(rawUrl)) return toolErrorSummary('race_burst', 'MALFORMED_PATH', `race_burst url is empty or contains whitespace/control characters: ${summarizeText(rawUrl)}`, 'Pass a valid http(s) URL without whitespace or control characters.')
  let target: URL
  try { target = new URL(rawUrl) } catch { return toolErrorSummary('race_burst', 'MALFORMED_PATH', `race_burst url is not parseable: ${summarizeText(rawUrl)}`, 'Pass a full http(s) URL such as http://127.0.0.1:PORT/v1/resource.') }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return toolErrorSummary('race_burst', 'MALFORMED_ORIGIN', `race_burst unsupported protocol '${target.protocol}'`, 'Use an approved http:// or https:// target URL.')
  const origin = target.origin.toLowerCase()
  const originDenied = checkAllowedOrigin(ctx, 'race_burst', origin)
  if (originDenied !== null) return originDenied
  const method = (typeof action.method === 'string' ? action.method : 'POST').trim().toUpperCase() || 'POST'
  if (!HTTP_METHODS.has(method)) return toolErrorSummary('race_burst', 'INVALID_TOOL_ARGS', `race_burst unsupported HTTP method '${method}'`, 'Use one of GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE.')
  const pathTemplate = normalizePathTemplate(target.pathname)
  const resourceId = `race:${origin} ${method} ${pathTemplate}`
  try {
    assertPrincipalAllowed(principalId, ctx.principalPolicy(), { origin, routeKey: resourceId })
  } catch (err) {
    if (err instanceof PrincipalScopeDeniedError) {
      ctx.counts.policyDenials += 1
      return outcomeSummary({ ok: false, errorCode: 'PRINCIPAL_SCOPE_DENIED', denied: 'PRINCIPAL_SCOPE_DENIED', principalId: err.principalId, wireSent: false })
    }
    throw err
  }
  const capabilityId = normalizeCapabilityId(action.capabilityId)
  if (capabilityId !== undefined && !ctx.vault.has(capabilityId)) return toolErrorSummary('race_burst', 'UNKNOWN_CAPABILITY', `unknown capabilityId '${capabilityId}'`, 'Only use capabilityIds previously minted in this run.')
  if (capabilityId === undefined) assertPersonaOriginScope(ctx, principalId, origin)
  const body = Array.isArray(action.duplicateKeyEntries) ? buildDuplicateKeyJsonBody(action.duplicateKeyEntries) : (typeof action.body === 'string' ? action.body : undefined)
  const headers = withCapabilityHeaders(ctx, action.headers, capabilityId), path = `${target.pathname}${target.search}`
  const sub = substituteRequestCapabilities(ctx.grid, { path, headers, body })
  if (!sub.ok) return toolErrorSummary('race_burst', 'UNKNOWN_CAPABILITY', `unknown capability handle(s): ${sub.unknownHandles.join(', ')}`, 'Only embed cap:cap<N> handles previously minted in this run.')
  const derived = collectDerivedCryptoBindings(ctx.grid, { path: sub.path, headers: sub.headers, body: sub.body })
  const consumedCaps = [...new Set([...(capabilityId !== undefined ? [`cap:${capabilityId}`] : []), ...sub.usedCapabilityIds.map(id => `cap:${id}`), ...derived.capabilityIds.map(id => `cap:${id}`)])]
  const lease = ctx.ledger.acquireResourceLease(branchId, resourceId, { ttlMs: LEASE_TTL_MS, nowMs: ctx.now() })
  if (!lease.acquired) {
    return outcomeSummary({ ok: false, errorCode: 'RESOURCE_LEASE_HELD', denied: 'RESOURCE_LEASE_HELD', resourceId, ...(lease.holderInvestigatorId !== null ? { holder: lease.holderInvestigatorId } : {}), reason: lease.reason })
  }
  ctx.ledger.registerResource({ investigatorId: branchId, resourceType: 'race_burst_target', resourceId, origin, createdAt: ctx.now() })
  try {
    const requestedCount = action.count ?? ctx.deps.raceBurstCount ?? 4
    const count = Math.min(20, Math.max(2, Math.floor(Number.isFinite(requestedCount) ? requestedCount : 4)))
    const race = ctx.deps.raceTransport ?? fanOutRace(ctx.deps.transport)
    const responses = await race({ origin: target.origin, method, path: sub.path, headers: sub.headers, ...(sub.body !== undefined ? { body: sub.body } : {}), principalId, ...(capabilityId !== undefined ? { capabilityId } : {}), count, ...(ctx.deps.raceTimeoutMs !== undefined ? { timeoutMs: ctx.deps.raceTimeoutMs } : {}) })
    ctx.counts.raceBurstsExecuted += 1
    const statusCounts: Record<string, number> = {}
    for (const r of responses) statusCounts[String(r.status)] = (statusCounts[String(r.status)] ?? 0) + 1
    const successes = responses.filter(r => r.status >= 200 && r.status < 300)
    if (MUTATING_METHODS.has(method) && successes.length > 0) ctx.invalidateOriginGets(origin)
    const duplicateSuccessCount = successes.length >= 2 ? successes.length : 0
    const anomalyDetected = MUTATING_METHODS.has(method) && duplicateSuccessCount >= 2
    const durations = responses.map(r => r.durationMs).filter((d): d is number => typeof d === 'number' && Number.isFinite(d))
    if (anomalyDetected) ctx.bus.publish({ kind: 'race_anomaly', assetId: asset.assetId, origin, method, pathTemplate, successCount: successes.length, totalSockets: responses.length, duplicateKeyUsed: Array.isArray(action.duplicateKeyEntries) })
    const usedAt = ctx.now()
    const exchangeIds = successes.map(r => {
      const exId = ctx.recordExchange({ origin, method, path, status: r.status, headers: { ...headers }, ...(body !== undefined ? { body } : {}), principalId, ...(consumedCaps.length > 0 ? { consumedCapabilities: consumedCaps } : {}), ...(derived.bindings.length > 0 ? { derivedCryptoBindings: derived.bindings } : {}), isRaceBurst: true, ...(r.exchangeId ? { hostExchangeId: r.exchangeId } : {}) })
      if (capabilityId !== undefined) ctx.grid.recordCapabilityUsage({ capabilityId, handle: `cap:${capabilityId}`, exchangeId: exId, location: 'transport', usedAt })
      for (const u of sub.usages) ctx.grid.recordCapabilityUsage({ capabilityId: u.capabilityId, handle: `cap:${u.capabilityId}`, exchangeId: exId, location: u.location, usedAt })
      return exId
    })
    if (successes[0] && exchangeIds[0] && consumedCaps.length > 0) {
      const raceRouteKey = `${origin} ${decodeProtocolRequest({ origin, method, path, headers, ...(body !== undefined ? { body } : {}) }).operationKey}`, raceUsedIds = consumedCaps.map(c => c.slice(4))
      const raceCredKey = capabilityId !== undefined ? `cap:${capabilityId}` : `${principalId}+${raceUsedIds.join(',')}`
      const raceUnlock = recordCrossHopUnlocks({ ctx, asset, usedCapIds: raceUsedIds, routeKey: raceRouteKey, origin, method, pathTemplate, credentialKey: raceCredKey, principalId, exchangeId: exchangeIds[0], response: successes[0] })
      if (raceUnlock.unlockCount > 0) ctx.grid.recordObservation({ routeKey: raceRouteKey, credentialKey: raceCredKey, status: successes[0].status, stateEpoch: ctx.grid.getStateEpoch(), exchangeId: exchangeIds[0], observedAt: usedAt, diffFromControl: raceUnlock.diffFromControl })
    }
    const raceVerifyHint = anomalyDetected && exchangeIds[0]
      ? `Duplicate 2xx race burst (${successes.length}/${responses.length}) on ${method} ${pathTemplate}. Call verify_chain({"terminalExchangeId":"${exchangeIds[0]}","invariant":"state_conservation"}) now.`
      : undefined
    return outcomeSummary({ raceBurst: true, count: responses.length, successCount: successes.length, duplicateSuccessCount, anomalyDetected, spreadMs: durations.length >= 2 ? Math.max(...durations) - Math.min(...durations) : 0, statusCounts, ...(exchangeIds.length > 0 ? { exchangeIds } : {}), ...(raceVerifyHint ? { verifyHint: raceVerifyHint } : {}), wireSent: true })
  } finally {
    ctx.ledger.releaseResourceLease(branchId, resourceId)
    ctx.ledger.unregisterResource(branchId, resourceId)
  }
}

async function executeForkBranch(ctx: Option7ToolContext, branchId: string, asset: CrownJewelAsset, action: Extract<InvestigatorAction, { tool: 'fork_branch' }>): Promise<string> {
  const reason = typeof action.reason === 'string' ? action.reason.trim() : ''
  if (reason.length === 0) return toolErrorSummary('fork_branch', 'INVALID_TOOL_ARGS', 'fork_branch requires a non-empty reason', 'Provide a brief reason string describing the hypothesis for this branch.')
  const fork = ctx.forks.forkBranch(branchId, { reason, directive: typeof action.directive === 'string' ? action.directive : '' })
  if (!fork.ok) return outcomeSummary({ ok: false, errorCode: fork.code, forked: false, code: fork.code, message: fork.message })
  const child = fork.branch; ctx.counts.forksCreated += 1
  let identityOk = false
  try { identityOk = ctx.forks.verifyPrefixIdentity(branchId, child.branchId) } catch (err) { ctx.notes.push(`prefix identity check threw for ${child.branchId}: ${err instanceof Error ? err.message : String(err)}`) }
  if (identityOk) ctx.counts.prefixCachePreservedCount += 1
  else ctx.notes.push(`prefix identity check FAILED for child ${child.branchId} of ${branchId}`)
  ctx.forks.appendDelta(child.branchId, {
    role: 'user',
    content: renderForkDirective({ branchId: child.branchId, parentBranchId: branchId, assetId: asset.assetId, depth: child.depth, reason, focusRoutes: asset.routes.slice(0, 4), invariants: asset.invariants.map(invariant => invariant.kind) }),
  })
  const confirmedBefore = ctx.confirmed.length
  let branchError: string | undefined
  try { await ctx.runBranchLoop(child.branchId, asset, ctx.maxTurns()) } catch (err) {
    if (isRunStopError(ctx, err)) { ctx.forks.pruneBranch(child.branchId, 'run stopped during child branch'); throw err }
    branchError = (err instanceof Error ? err.message : String(err)).slice(0, 200)
    ctx.notes.push(`child branch '${child.branchId}' isolated error: ${branchError}`)
  }
  const producedFinding = ctx.confirmed.length > confirmedBefore
  if (producedFinding) ctx.forks.completeBranch(child.branchId, 'fork produced a confirmed finding')
  else ctx.forks.pruneBranch(child.branchId, branchError ? `branch error: ${branchError}` : 'dead end: no confirmed finding on this branch')
  return outcomeSummary({ ...(branchError ? { ok: false, errorCode: 'BRANCH_ERROR', message: branchError } : {}), forked: true, childBranchId: child.branchId, depth: child.depth, prefixCachePreserved: identityOk, pruned: !producedFinding })
}

function pickInvariantForDraft(asset: CrownJewelAsset, draft: CompiledReplayDraft, preferredKind?: string, terminalIsRaceBurst = false): SecurityInvariant {
  const pref = typeof preferredKind === 'string' ? preferredKind.trim().toLowerCase() : ''
  if (pref.length > 0) { const explicit = asset.invariants.find(inv => inv.kind === pref); if (explicit) return explicit }
  if (terminalIsRaceBurst) {
    const conservation = asset.invariants.find(inv => inv.kind === 'state_conservation')
    if (conservation) return conservation
  }
  const terminalKey = `${draft.terminal.origin.toLowerCase()} ${draft.terminal.method} ${normalizePathTemplate(draft.terminal.path)}`
  const targeted = asset.invariants.filter(invariant => invariant.targetRouteKeys.includes(terminalKey))
  if (targeted.length > 0) return targeted[0]!
  const mutating = draft.terminal.impactTier === 'privileged_state_mutation' || draft.terminal.impactTier === 'resource_mutation'
  if (mutating) { const boundary = asset.invariants.find(invariant => invariant.kind === 'privilege_boundary'); if (boundary !== undefined) return boundary }
  return asset.invariants[0]!
}

type VerifyChainActionInput = Extract<InvestigatorAction, { tool: 'verify_chain' }> & {
  readonly oracle?: string; readonly mode?: string; readonly ownerExchangeId?: string; readonly controlExchangeId?: string
}

const findRecordedExchange = (ctx: Option7ToolContext, id: string): BrokerExchangeRecord | undefined => ctx.exchanges.find(ex => ex.exchangeId === id || ctx.resolveHostExchangeId(ex.exchangeId) === id || (ex as { hostExchangeId?: string }).hostExchangeId === id)

function buildMinimalTenancyDraftStub(ex: BrokerExchangeRecord, forced: boolean): CompiledReplayDraft {
  const impactTier = MUTATING_METHODS.has(ex.method.toUpperCase()) ? 'privileged_state_mutation' as const : 'read_disclosure' as const
  return {
    replaySpec: undefined as unknown as CompiledReplayDraft['replaySpec'],
    causalEdges: [],
    hops: [{ hopId: 'hop_1', exchangeId: ex.exchangeId, seq: ex.seq, origin: ex.origin, method: ex.method, path: ex.path, status: ex.status, ...(ex.personaId ? { personaId: ex.personaId } : {}), consumedCapabilities: [], mintedCapabilities: [], derivations: [] }],
    terminal: { exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method, path: ex.path, status: ex.status, resourceFamily: normalizePathTemplate(ex.path), impactTier, forced, candidateRanking: [], readbacks: {} },
    control: { source: 'synthesized', request: { origin: ex.origin, method: ex.method, path: ex.path }, expectedStatus: [401, 403, 404] },
    kovoVerifySnippet: '',
    diagnostics: { maxDepth: 1, cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, prunedExchangeIds: [], redactedSecretCount: 0, droppedCredentialHeaders: [] },
  }
}

/** Composite-receipt is reserved for GENUINE multi-hop chains (>= 2 causal stages): a derived-crypto edge, or an attacker-side state-changing / state-transition / async hop feeding a distinct terminal stage. Read-only prerequisites (csrf/nonce/id lookups) and victim seeds are single-boundary premises judged by the HostTranscriptAdjudicator. */
export function isGenuineMultiHopDraft(draft: Pick<CompiledReplayDraft, 'causalEdges' | 'hops'>): boolean {
  const hops = new Map(draft.hops.map(h => [h.hopId, h])), who = (p?: string): string => (p ?? '').trim().toLowerCase(), actor = who(draft.hops.at(-1)?.personaId), stage = (h: { method: string; path: string }): string => `${h.method.toUpperCase()} ${normalizePathTemplate(h.path)}`
  return draft.causalEdges.some(e => { const from = hops.get(e.fromHopId), to = hops.get(e.toHopId); return e.kind === 'derived_crypto_binding' || (!!from && !!to && who(from.personaId) === actor && stage(from) !== stage(to) && (e.kind !== 'value_binding' || MUTATING_METHODS.has(from.method.toUpperCase()))) })
}
/** Structured adjudicator `missingFacts` (verifier evidence first, else the typed slot of the kernel reason) so the agent knows the exact next request. */
const missingFactFields = (v: Option7VerifyVerdict): { readonly missingFacts?: readonly MissingFactSlot[] } => { const slot = (typeof v.evidence?.missingFact === 'string' ? v.evidence.missingFact as MissingFactSlot : null) ?? classifyMissingFactSlot(undefined, undefined, v.reason); return slot ? { missingFacts: [slot] } : {} }; const v11ChoreoFields = (v: Option7VerifyVerdict) => v.evidence?.autoChoreographed === true ? { autoChoreographed: true, choreographedSteps: String(v.evidence.choreographedSteps ?? '').split(',').filter(Boolean) } : {} // verifier-side KOVO_V11_CONTROL_CHOREOGRAPHY pass
const AUTHZ_ORACLE_BY_CLASS: Readonly<Record<string, LiveTenancyOracleId>> = { authz_tenancy: 'tenancy_canary', authz_rbac: 'intra_tenant_rbac_bfla' }
/** `submit_verify_script` hits `claims_missing` only when the reproducer's OWN host transcript was empty: re-judge the run's recorded brokered exchanges through the same direct-oracle HostTranscriptAdjudicator seam as `verify_chain({ oracle })` (zero extra wire traffic unless `KOVO_V11_CONTROL_CHOREOGRAPHY` auto-choreographs a typed missing control), else return typed `exchange_capture_missing` — `claims_missing` never reaches the agent. */
export function withRecordedTranscriptAdjudication(handler: SubmitVerifyScriptHandler, verifier: Option7Verifier, exchanges: readonly RecordedRequestExchange[], personas: ReadonlyMap<string, ResolvedPersona>): SubmitVerifyScriptHandler {
  return Object.assign(async (args: Parameters<SubmitVerifyScriptHandler>[0]): Promise<SubmitVerifyScriptOutcome> => {
    const res = await handler(args)
    if (res.confirmed || res.failedStage !== 'claims_missing' || exchanges.length === 0) return res
    const cls = bugClassFromVulnClassHint(args.vulnClass), hinted = cls ? AUTHZ_ORACLE_BY_CLASS[cls] : undefined, usable = cls && !hinted ? [] : [...exchanges].reverse().filter(ex => !isAnonPrincipal((ex.persona ?? '').trim().toLowerCase()) && isAdjudicableTerminalStatus({ method: ex.method, path: ex.pathAndQuery, headers: ex.requestHeaders, body: ex.requestJson ?? ex.requestBody, status: ex.status, responseHeaders: ex.responseHeaders, responseBody: ex.responseBody, responseJson: ex.responseJson })).slice(0, 32)
    const evidenced = usable.map(ex => ({ ex, o: selectSecondaryTenancyOracle(exchanges, personas, ex.exchangeId) })).find(c => c.o !== null && (!hinted || c.o === hinted)), term = evidenced?.ex ?? (hinted ? usable[0] : undefined), oracle = hinted ?? evidenced?.o ?? null // newest exchange whose host persona evidence selects the oracle
    if (!term || !oracle) return { ...res, failedStage: 'exchange_capture_missing', rejectedBy: 'host_transcript_adjudicator', missingFacts: [], recoveryHint: 'Next step: the reproducer recorded zero host-brokered exchanges — send every request through ctx.http / ctx.race / ctx.browser (no raw fetch, no early return) so the HostTranscriptAdjudicator can judge the transcript.' }
    const ex: BrokerExchangeRecord = { exchangeId: term.exchangeId, seq: exchanges.indexOf(term) + 1, origin: term.origin, method: term.method, path: term.pathAndQuery, status: term.status, ...(term.persona ? { personaId: term.persona } : {}) }; const invariant: SecurityInvariant = { id: 'inv_submit_verify_script', kind: oracle === 'tenancy_canary' ? 'tenant_isolation' : 'privilege_boundary', targetRouteKeys: [], requiredEvidence: [], priority: 100 }; const asset: CrownJewelAsset = { assetId: 'submit_verify_script', category: 'submit_verify_script', title: 'submit_verify_script recorded-transcript adjudication', origins: [term.origin], routes: [], principals: [], invariants: [invariant], crossServiceSecretFlows: [], asymmetryCount: 0, score: 0 }
    const v = await verifier({ draft: buildMinimalTenancyDraftStub(ex, true), asset, invariant, replay: async () => { throw new Error('recorded-transcript adjudication never replays') }, oracleHints: { oracle, terminalExchangeId: term.exchangeId } } as Option7VerifyRequest & { readonly oracleHints?: VerifyChainOracleHints })
    if (v.verified) return { confirmed: v.verified, reason: v.reason, findingId: String(v.evidence?.findingId ?? ''), origin: term.origin, method: term.method.toUpperCase(), path: term.pathAndQuery.split('?')[0] ?? '/', vulnClass: typeof v.evidence?.vulnClass === 'string' ? v.evidence.vulnClass : (args.vulnClass ?? oracle) }
    const mf = missingFactFields(v), slot = mf.missingFacts?.[0]; return { confirmed: false, reason: v.reason.slice(0, 240), failedStage: slot ? `missing_${slot}` : 'transcript_adjudication_rejected', rejectedBy: oracle, adjudicatorPath: oracle, missingFacts: mf.missingFacts ?? [], ...(slot ? { recoveryHint: personalizeRecoveryHint(describeMissingFactRecovery(slot), [...personas.values()].map(p => ({ id: p.handle, tenantId: p.tenantRef ?? null, role: p.privilege ?? p.roleLabel }))) } : {}) }
  }, { ...(handler.getScriptBudget ? { getScriptBudget: handler.getScriptBudget } : {}), ...(handler.adjudicateClaim ? { verifyClaim: (claim: Parameters<NonNullable<SubmitVerifyScriptHandler['verifyClaim']>>[0], vulnClassHint?: string) => handler.adjudicateClaim!(claim, exchanges, vulnClassHint) } : {}) })
}

function buildDirectOracleCapDraft(ctx: Option7ToolContext, oracle: LiveTenancyOracleId, termEx: BrokerExchangeRecord, draft: CompiledReplayDraft, watermark = false): CompiledReplayDraft {
  const opKey = exOperationKey(termEx), originLc = termEx.origin.toLowerCase()
  const isReadEx = (ex: BrokerExchangeRecord): boolean => ex.method.toUpperCase() === 'GET' || exOperationKey(ex).includes('#gql:query:')
  const personas = [...new Set((oracle === 'tenancy_canary' ? ctx.exchanges : ctx.exchanges.filter(ex => ex.origin.toLowerCase() === originLc && exOperationKey(ex) === opKey)).map(ex => (ex.personaId ?? 'anon').trim().toLowerCase()))].sort().join(',')
  const hasRb = MUTATING_METHODS.has(termEx.method.toUpperCase()) && ctx.exchanges.some(ex => ex.seq < termEx.seq && isReadEx(ex) && ex.status < 300) && ctx.exchanges.some(ex => ex.seq > termEx.seq && isReadEx(ex)) ? 'rb1' : 'rb0'
  const capPath = `${opKey.slice(opKey.indexOf(' ') + 1).replace('#', '/__op__/')}/__ev__/p_${personas}/${hasRb}${watermark ? `/__wm__/w${ctx.exchanges.length}m${ctx.mintWatermark?.() ?? 0}` : ''}` // evidence shape (persona set + readback flag); `watermark` adds recorded exchanges + canary mints: a retry after NEW evidence is never an identical duplicate
  return { ...draft, terminal: { ...draft.terminal, path: capPath }, hops: [{ ...draft.hops[0]!, method: `${oracle}:${termEx.method}`, path: capPath }] }
}

const checkDirectOracleCap = (ctx: Option7ToolContext, oracle: LiveTenancyOracleId, termEx: BrokerExchangeRecord, draft: CompiledReplayDraft): ReturnType<typeof checkStructuralVerifyRejectCap> => { const shape = checkStructuralVerifyRejectCap(ctx.verifyDedup, buildDirectOracleCapDraft(ctx, oracle, termEx, draft)); return shape.blocked ? shape : checkStructuralVerifyRejectCap(ctx.verifyDedup, buildDirectOracleCapDraft(ctx, oracle, termEx, draft, true)) }
/** C3-P1 S4: only structural rejects count on the evidence-shape key; semantic rejects (`victim_mint_unbound`, `missing_privileged_control`, ...) count ONLY on the watermarked key (keyed at record time), so they can block nothing but a byte-identical retry with zero new exchanges / mints — never brick the operation. */
function recordDirectOracleStructuralReject(ctx: Option7ToolContext, oracle: LiveTenancyOracleId, termEx: BrokerExchangeRecord, draft: CompiledReplayDraft, reason: string): { readonly count: number; readonly hint?: string } {
  const ledger = ctx.verifyDedup, normalizedReason = normalizeVerifyRejectReason(reason); let count = 0
  for (const key of [...(isStructuralVerifyReject(reason) ? [false] : []), true].map(wm => structuralVerifyKey(buildDirectOracleCapDraft(ctx, oracle, termEx, draft, wm)))) { const prev = ledger.structural.get(key), n = prev && prev.normalizedReason === normalizedReason ? prev.count + 1 : 1; count = Math.max(count, n); if (prev || ledger.structural.size < 512) ledger.structural.set(key, { normalizedReason, count: n, lastReason: reason }) }
  return count >= MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS ? { count, hint: buildVerifyRecoveryHint(reason, ctx.deps.principals) ?? STRUCTURAL_VERIFY_REJECT_HINT } : { count }
}

async function executeVerifyChain(ctx: Option7ToolContext, branchId: string, asset: CrownJewelAsset, rawAction: Extract<InvestigatorAction, { tool: 'verify_chain' }>): Promise<string> {
  const action = rawAction as VerifyChainActionInput
  if (action.oracle === 'field_scope_rls' || action.oracle === 'identity_binding' || action.oracle === 'anti_abuse_parity') return executeVerifyClaim(ctx, branchId, asset, { ...action, probeExchangeId: action.terminalExchangeId }) // v11 oracles: typed claim args via verify_claim
  const oracle: LiveTenancyOracleId | undefined = action.oracle === 'tenancy_canary' || action.oracle === 'intra_tenant_rbac_bfla' ? action.oracle : action.oracle === 'capability_lattice' ? 'intra_tenant_rbac_bfla' : undefined
  const mode: LiveTenancyVerifyMode | undefined = action.mode === 'read' || action.mode === 'write' || action.mode === 'delete' ? action.mode : undefined
  const rawOwner = typeof action.ownerExchangeId === 'string' && action.ownerExchangeId.trim().length > 0 ? action.ownerExchangeId.trim() : undefined
  const rawCtrl = typeof action.controlExchangeId === 'string' && action.controlExchangeId.trim().length > 0 ? action.controlExchangeId.trim() : undefined
  const ownerExId = rawOwner ? (findRecordedExchange(ctx, rawOwner)?.exchangeId ?? rawOwner) : undefined, ctrlExId = rawCtrl ? (findRecordedExchange(ctx, rawCtrl)?.exchangeId ?? rawCtrl) : undefined
  const emitPreflight = (failedStage: VerifyChainPreflightRejectEvent['failedStage'], errorCode: string, terminalExchangeId?: string): void => {
    try { (ctx.deps.verifier as VerifyChainPreflightSink).onPreflightReject?.({ assetId: asset.assetId, failedStage, rejectedBy: 'option7_preflight', errorCode, ...(terminalExchangeId ? { terminalExchangeId: ctx.resolveHostExchangeId(terminalExchangeId) } : {}), ...(oracle ? { oracleId: oracle } : {}) }) } catch { /* telemetry never aborts tool */ }
  }
  if (ctx.exchanges.length === 0) { emitPreflight('preflight_no_recorded_exchanges', 'NO_RECORDED_EXCHANGES'); return toolErrorSummary('verify_chain', 'NO_RECORDED_EXCHANGES', 'verify_chain: no recorded exchanges to compile yet', 'Send HTTP probes via http_send before calling verify_chain.') }
  if (asset.invariants.length === 0) { emitPreflight('preflight_no_invariants', 'NO_INVARIANTS'); return toolErrorSummary('verify_chain', 'NO_INVARIANTS', 'verify_chain: asset has no falsifiable invariants', 'Complete this asset or switch to an asset with security invariants.') }
  const rawTerm = typeof action.terminalExchangeId === 'string' ? action.terminalExchangeId.trim() : ''
  const matchedEx = rawTerm.length > 0 ? findRecordedExchange(ctx, rawTerm) : undefined
  if (rawTerm.length > 0 && !matchedEx) {
    const recent = ctx.exchanges.slice(-8).map(ex => ex.exchangeId)
    emitPreflight('preflight_causal_compile_failed', 'UNKNOWN_EXCHANGE_ID', rawTerm)
    return toolErrorSummary('verify_chain', 'UNKNOWN_EXCHANGE_ID', `verify_chain: unknown terminalExchangeId '${rawTerm}'`, `Cite an exchangeId recorded in this run (recent: ${recent.join(', ')}).`, { compiled: false, verified: false, recentExchangeIds: recent })
  }
  const matchedTerm = matchedEx?.exchangeId
  if (oracle) {
    const assetOrigins = new Set(asset.origins.map(o => o.trim().toLowerCase()).filter(Boolean))
    const allowDenialDiff = Boolean(ctrlExId || action.mode === 'denial_differential')
    const isUsableTerminal = (ex: BrokerExchangeRecord): boolean => isAdjudicableTerminalStatus({ method: ex.method, path: ex.path, headers: ex.headers, body: ex.body, status: ex.status, responseHeaders: ex.responseHeaders, responseBody: ex.responseBody, responseJson: ex.responseJson, allowDenialDifferential: allowDenialDiff })
    const isAuthPreferred = (ex: BrokerExchangeRecord): boolean => isUsableTerminal(ex) && !isAnonPrincipal((ex.personaId ?? '').trim().toLowerCase())
    const termEx = matchedEx ?? [...ctx.exchanges].reverse().find(ex => isAuthPreferred(ex) && (assetOrigins.size === 0 || assetOrigins.has(ex.origin.trim().toLowerCase()))) ?? [...ctx.exchanges].reverse().find(ex => isUsableTerminal(ex) && (assetOrigins.size === 0 || assetOrigins.has(ex.origin.trim().toLowerCase()))) ?? [...ctx.exchanges].reverse().find(isUsableTerminal)
    if (!termEx) { emitPreflight('preflight_terminal_not_succeeding', 'TERMINAL_NOT_SUCCEEDING'); return toolErrorSummary('verify_chain', 'TERMINAL_NOT_SUCCEEDING', `verify_chain (${oracle}): no usable 2xx/3xx/differential terminal exchange found`, 'Record a 2xx, 3xx, or differential terminal exchange and pass its ex_N as terminalExchangeId.', { compiled: false, verified: false }) }
    const shortCircuit = checkVerifyChainLedgerShortCircuit(ctx.confirmedEndpoints, { origin: termEx.origin, method: termEx.method, path: termEx.path, operationKey: exOperationKey(termEx), oracle, ...(action.invariant ? { invariant: action.invariant } : {}) })
    if (shortCircuit !== undefined) { ctx.markExchangeVerified(termEx.exchangeId); return shortCircuit }
    if (!isUsableTerminal(termEx)) {
      const non2xx = checkVerifyChainTerminalStatus(ctx.exchanges, termEx.exchangeId)
      emitPreflight('preflight_terminal_not_succeeding', 'TERMINAL_NOT_SUCCEEDING', termEx.exchangeId)
      return toolErrorSummary('verify_chain', 'TERMINAL_NOT_SUCCEEDING', non2xx?.message ?? `terminal exchange ${termEx.exchangeId} returned status ${termEx.status}`, non2xx?.hint ?? 'Cite a 2xx, 3xx, or paired denial-differential terminal exchange.', { compiled: false, verified: false, terminalExchangeId: termEx.exchangeId, status: termEx.status, ...(non2xx?.sibling2xxExchangeId ? { sibling2xxExchangeId: non2xx.sibling2xxExchangeId } : {}) })
    }
    ctx.markExchangeVerified(termEx.exchangeId)
    const draft = buildMinimalTenancyDraftStub(termEx, Boolean(matchedEx)), draftId = `direct_${oracle}_${termEx.exchangeId}`
    const structuralCap = ctx.verifyDedup ? checkDirectOracleCap(ctx, oracle, termEx, draft) : null
    if (structuralCap?.blocked) { emitPreflight('preflight_structural_verify_cap', 'STRUCTURAL_VERIFY_REJECT_CAP', termEx.exchangeId); return outcomeSummary({ compiled: false, directOracle: oracle, draftId, verified: false, cachedDenial: true, structuralRejects: structuralCap.count, reason: structuralCap.lastReason, nextActionHint: buildVerifyRecoveryHint(structuralCap.lastReason, ctx.deps.principals) ?? structuralCap.hint }) }
    const preferredInv = action.invariant ?? (oracle === 'tenancy_canary' ? 'tenant_isolation' : 'privilege_boundary')
    const invariant = pickInvariantForDraft(asset, draft, preferredInv, false)
    const oracleHints: VerifyChainOracleHints = { oracle, ...(mode ? { mode } : {}), ...(ownerExId ? { ownerExchangeId: ctx.resolveHostExchangeId(ownerExId) } : {}), ...(ctrlExId ? { controlExchangeId: ctx.resolveHostExchangeId(ctrlExId) } : {}), terminalExchangeId: ctx.resolveHostExchangeId(termEx.exchangeId) }
    const firstVerdict = await ctx.deps.verifier({ draft, asset, invariant, replay: ctx.deps.transport, oracleHints } as Option7VerifyRequest & { readonly oracleHints?: VerifyChainOracleHints })
    const v11Choreo = v11ChoreoFields(firstVerdict), choreo = firstVerdict.verified || v11Choreo.autoChoreographed ? null : await autoChoreographDirectOracleVerify({ ctx, asset, invariant, oracle, termEx, draft, oracleHints, firstVerdict, buildDraft: buildMinimalTenancyDraftStub, isRunStop: err => isRunStopError(ctx, err) })
    const verdict = choreo ? choreo.verdict : firstVerdict, finalDraft = choreo ? choreo.draft : draft, finalTerm = choreo ? choreo.termEx : termEx
    const choreoFields = choreo?.choreographed ? { autoChoreographed: true, choreographedSteps: choreo.steps } : v11Choreo // v11 verifier-side choreography supersedes the v10 pass (never stacked)
    const principalId = finalTerm.personaId ?? 'unknown'
    if (!verdict.verified) {
      recordVerifyChainNonRecoverableReject(ctx.confirmedEndpoints, { origin: finalDraft.terminal.origin, method: finalDraft.terminal.method, path: finalDraft.terminal.path, operationKey: exOperationKey(finalTerm), oracle, reason: verdict.reason, ...(verdict.evidence ? { evidence: verdict.evidence } : {}) })
      const srec = ctx.verifyDedup && structuralCap ? recordDirectOracleStructuralReject(ctx, oracle, termEx, draft, verdict.reason) : { count: 0 }
      if (ctx.verifyDedup && choreo?.choreographed && finalTerm.exchangeId !== termEx.exchangeId) recordDirectOracleStructuralReject(ctx, oracle, finalTerm, finalDraft, verdict.reason)
      const nextActionHint = buildVerifyRecoveryHint(verdict.reason, ctx.deps.principals) ?? srec.hint
      return outcomeSummary({ compiled: false, directOracle: oracle, draftId, verified: false, reason: verdict.reason, ...missingFactFields(verdict), ...choreoFields, ...(srec.count > 0 ? { structuralRejects: srec.count } : {}), ...(nextActionHint !== undefined ? { nextActionHint } : {}) })
    }
    const finding: Option7ConfirmedFinding = { findingId: `v9_finding_${ctx.confirmed.length + 1}`, assetId: asset.assetId, invariantKind: invariant.kind, principalId, draftId, summary: verdict.reason, terminal: { origin: finalDraft.terminal.origin, method: finalDraft.terminal.method, path: finalDraft.terminal.path, impactTier: finalDraft.terminal.impactTier }, verifierReason: verdict.reason }
    ctx.confirmed.push(finding)
    ctx.confirmedEndpoints?.record({ findingId: finding.findingId, origin: finalDraft.terminal.origin, method: finalDraft.terminal.method, path: finalDraft.terminal.path, operationKey: exOperationKey(finalTerm), oracleId: oracle, ...(typeof verdict.evidence?.vulnClass === 'string' ? { vulnClass: verdict.evidence.vulnClass } : {}), invariantKind: invariant.kind, source: 'verify_chain' })
    ctx.bus.publish({ kind: 'invariant_falsified', assetId: asset.assetId, invariantKind: invariant.kind, principalId, findingId: finding.findingId, draftId, summary: verdict.reason })
    return outcomeSummary({ compiled: false, directOracle: oracle, draftId, verified: true, findingId: finding.findingId, reason: verdict.reason, ...choreoFields })
  }
  const alreadyMatched = matchedEx ? matchConfirmedForVerifyChain(ctx.confirmedEndpoints, { origin: matchedEx.origin, method: matchedEx.method, path: matchedEx.path, operationKey: exOperationKey(matchedEx), ...(action.invariant ? { invariant: action.invariant } : {}), resolvedInvariant: MUTATING_METHODS.has(matchedEx.method.toUpperCase()) ? (asset.invariants.find(i => i.kind === 'privilege_boundary')?.kind ?? asset.invariants[0]?.kind) : asset.invariants[0]?.kind, isRaceBurst: matchedEx.isRaceBurst === true }) : undefined
  if (alreadyMatched && matchedEx) { ctx.markExchangeVerified(matchedEx.exchangeId); return formatAlreadyConfirmedVerifyResponse(alreadyMatched) }
  const matchedIs3xx = Boolean(matchedEx && matchedEx.status >= 300 && matchedEx.status < 400)
  const non2xx = matchedIs3xx ? null : checkVerifyChainTerminalStatus(ctx.exchanges, matchedTerm)
  if (non2xx !== null) { emitPreflight('preflight_terminal_not_succeeding', 'TERMINAL_NOT_SUCCEEDING', non2xx.exchangeId); return toolErrorSummary('verify_chain', 'TERMINAL_NOT_SUCCEEDING', non2xx.message, non2xx.hint, { compiled: false, verified: false, terminalExchangeId: non2xx.exchangeId, status: non2xx.status, ...(non2xx.sibling2xxExchangeId ? { sibling2xxExchangeId: non2xx.sibling2xxExchangeId } : {}) }) }
  const input: CausalChainCompileInput = { brokerExchanges: [...ctx.exchanges], capabilityNodes: [...ctx.capabilityNodes], ...(matchedTerm ? { terminalExchangeId: matchedTerm } : {}) }
  const options: CausalAutoCompilerOptions = { maxDepth: ctx.compiler.maxDepth }
  const compileDraft = ctx.deps.draftCompiler ?? ((draftInput: CausalChainCompileInput, draftOptions?: CausalAutoCompilerOptions) => compileCausalReplayDraft(draftInput, draftOptions ?? options))
  let draft: CompiledReplayDraft
  try { draft = compileDraft(input, options) } catch (err) {
    if (matchedTerm) ctx.markExchangeVerified(matchedTerm)
    if (err instanceof CausalAutoCompileError) { emitPreflight('preflight_causal_compile_failed', err.code, matchedTerm); const nextActionHint = buildVerifyRecoveryHint(err.message, ctx.deps.principals); return outcomeSummary({ ok: false, errorCode: err.code, compiled: false, code: err.code, message: err.message, hint: nextActionHint ?? 'Record a valid differential or multi-hop exchange sequence before calling verify_chain.', ...(nextActionHint !== undefined ? { nextActionHint } : {}) }) }
    throw err
  }
  ctx.markExchangeVerified(draft.terminal.exchangeId)
  if (matchedTerm && matchedTerm !== draft.terminal.exchangeId) ctx.markExchangeVerified(matchedTerm)
  const terminalExchange = ctx.exchanges.find(exchange => exchange.exchangeId === draft.terminal.exchangeId)
  const invariant = pickInvariantForDraft(asset, draft, action.invariant, terminalExchange?.isRaceBurst === true)
  const alreadyCompiled = matchConfirmedForVerifyChain(ctx.confirmedEndpoints, { origin: draft.terminal.origin, method: draft.terminal.method, path: draft.terminal.path, ...(terminalExchange ? { operationKey: exOperationKey(terminalExchange) } : {}), ...(action.invariant ? { invariant: action.invariant } : {}), resolvedInvariant: invariant.kind, isRaceBurst: terminalExchange?.isRaceBurst === true })
  if (alreadyCompiled) return formatAlreadyConfirmedVerifyResponse(alreadyCompiled)
  ctx.counts.autoCompiledDrafts += 1
  const draftId = `draft_${ctx.counts.autoCompiledDrafts}`
  const verifyCap = checkControlLessVerifyCap(ctx.verifyDedup, draft)
  if (verifyCap.blocked) { emitPreflight('preflight_control_less_verify_cap', 'CONTROL_LESS_VERIFY_CAP', draft.terminal.exchangeId); return outcomeSummary({ compiled: true, draftId, verified: false, cachedDenial: true, attackerProvenanceRejects: verifyCap.count, reason: verifyCap.lastReason, nextActionHint: verifyCap.hint }) }
  const structuralCap = checkStructuralVerifyRejectCap(ctx.verifyDedup, draft)
  if (structuralCap.blocked) { emitPreflight('preflight_structural_verify_cap', 'STRUCTURAL_VERIFY_REJECT_CAP', draft.terminal.exchangeId); return outcomeSummary({ compiled: true, draftId, verified: false, cachedDenial: true, structuralRejects: structuralCap.count, reason: structuralCap.lastReason, nextActionHint: structuralCap.hint }) }
  ctx.enqueueBranchHint(branchId, renderCompiledDraftHint(draft))
  const oracleHints: VerifyChainOracleHints | undefined = (mode || ownerExId || ctrlExId) ? { ...(mode ? { mode } : {}), ...(ownerExId ? { ownerExchangeId: ctx.resolveHostExchangeId(ownerExId) } : {}), ...(ctrlExId ? { controlExchangeId: ctx.resolveHostExchangeId(ctrlExId) } : {}), terminalExchangeId: ctx.resolveHostExchangeId(draft.terminal.exchangeId) } : undefined
  const verdict = await ctx.deps.verifier({ draft, asset, invariant, replay: ctx.deps.transport, ...(oracleHints ? { oracleHints } : {}) } as Option7VerifyRequest & { readonly oracleHints?: VerifyChainOracleHints })
  const principalId = terminalExchange?.personaId ?? 'unknown'
  if (!verdict.verified) {
    const rec = recordControlLessVerifyRejection(ctx.verifyDedup, verifyCap.key, verifyCap.controlLess, verdict.reason), srec = recordStructuralVerifyReject(ctx.verifyDedup, structuralCap.key, verdict.reason)
    const nextActionHint = rec.hint ?? srec.hint ?? buildVerifyRecoveryHint(verdict.reason, ctx.deps.principals)
    return outcomeSummary({ compiled: true, draftId, verified: false, reason: verdict.reason, ...missingFactFields(verdict), ...v11ChoreoFields(verdict), ...(rec.count > 0 ? { attackerProvenanceRejects: rec.count } : {}), ...(srec.count > 0 ? { structuralRejects: srec.count } : {}), ...(nextActionHint !== undefined ? { nextActionHint } : {}) })
  }
  const finding: Option7ConfirmedFinding = { findingId: `v9_finding_${ctx.confirmed.length + 1}`, assetId: asset.assetId, invariantKind: invariant.kind, principalId, draftId, summary: verdict.reason, terminal: { origin: draft.terminal.origin, method: draft.terminal.method, path: draft.terminal.path, impactTier: draft.terminal.impactTier }, verifierReason: verdict.reason }
  ctx.confirmed.push(finding)
  ctx.confirmedEndpoints?.record({ findingId: finding.findingId, origin: draft.terminal.origin, method: draft.terminal.method, path: draft.terminal.path, ...(terminalExchange ? { operationKey: exOperationKey(terminalExchange) } : {}), ...(typeof verdict.evidence?.oracleId === 'string' ? { oracleId: verdict.evidence.oracleId } : {}), ...(typeof verdict.evidence?.vulnClass === 'string' ? { vulnClass: verdict.evidence.vulnClass } : {}), invariantKind: invariant.kind, source: 'verify_chain' })
  ctx.bus.publish({ kind: 'invariant_falsified', assetId: asset.assetId, invariantKind: invariant.kind, principalId, findingId: finding.findingId, draftId, summary: verdict.reason })
  return outcomeSummary({ compiled: true, draftId, verified: true, findingId: finding.findingId, reason: verdict.reason })
}
function storeInspectBody(ctx: Option7ToolContext, exchangeId: string, body: string): void {
  let bodies = INSPECT_BODIES.get(ctx.exchanges)
  if (!bodies) INSPECT_BODIES.set(ctx.exchanges, bodies = new Map())
  bodies.set(exchangeId, body)
  if (bodies.size > INSPECT_MAX_BODIES_PER_RUN) bodies.delete(bodies.keys().next().value!)
}
/** Minimal `$`-rooted JSON path (`.key`, `[N]`, `['key']`) over a parsed redacted body; `ok: false` on malformed paths (never partially applied). */
export function evalJsonPath(root: unknown, path: string): { readonly ok: boolean; readonly found: boolean; readonly value?: unknown } {
  const p = path.trim()
  if (!p.startsWith('$')) return { ok: false, found: false }
  let cur: unknown = root, consumed = 1
  for (const m of p.slice(1).matchAll(/\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\[['"]([^'"\]]*)['"]\]/g)) {
    if (m.index !== consumed - 1) return { ok: false, found: false }
    consumed += m[0].length
    if (m[2] !== undefined) { if (!Array.isArray(cur) || Number(m[2]) >= cur.length) return { ok: true, found: false }; cur = cur[Number(m[2])]; continue }
    const key = m[1] ?? m[3] ?? ''
    if (!isPlainRecord(cur) || !Object.hasOwn(cur, key)) return { ok: true, found: false }
    cur = cur[key]
  }
  return consumed === p.length ? { ok: true, found: true, value: cur } : { ok: false, found: false }
}
const pageText = (text: string, action: Readonly<Record<string, unknown>>): Record<string, unknown> => {
  const num = (v: unknown, d: number): number => (typeof v === 'number' && Number.isFinite(v) ? Math.floor(v) : d)
  const offset = Math.min(Math.max(0, num(action.offset, 0)), text.length), limit = Math.min(Math.max(1, num(action.limit, BODY_PREVIEW_CHARS)), INSPECT_PAGE_MAX_CHARS)
  const slice = text.slice(offset, offset + limit)
  return { totalChars: text.length, offset, returnedChars: slice.length, ...(offset + slice.length < text.length ? { nextOffset: offset + slice.length } : {}), text: slice }
}
/** `inspect_exchange`: the full REDACTED response body of a recorded exchange — exact JSON path lookup or paged slices (zero wire traffic). */
function executeInspectExchange(ctx: Option7ToolContext, action: Readonly<Record<string, unknown>>): string {
  const raw = typeof action.exchangeId === 'string' ? action.exchangeId.trim() : '', ex = raw ? findRecordedExchange(ctx, raw) : undefined
  if (!ex) return toolErrorSummary('inspect_exchange', 'UNKNOWN_EXCHANGE_ID', `inspect_exchange: unknown exchangeId '${raw}'`, `Cite an exchangeId recorded in this run (recent: ${ctx.exchanges.slice(-8).map(e => e.exchangeId).join(', ')}).`)
  const body = INSPECT_BODIES.get(ctx.exchanges)?.get(ex.exchangeId)
  if (body === undefined) return toolErrorSummary('inspect_exchange', 'BODY_NOT_CAPTURED', `inspect_exchange: no response body was captured for ${ex.exchangeId}`, 'Only http_send exchanges keep a redacted body (race_burst replicas keep metadata); re-send via http_send to inspect it.', { exchangeId: ex.exchangeId })
  const meta = { ok: true, tool: 'inspect_exchange', exchangeId: ex.exchangeId, method: ex.method, path: ex.path, status: ex.status, principalId: ex.personaId ?? 'anon', wireSent: false }
  const jsonPath = typeof action.jsonPath === 'string' ? action.jsonPath.trim() : ''
  if (jsonPath.length === 0) return outcomeSummary({ ...meta, ...pageText(body, action) })
  const json = parseResponseJson(body, ex.responseHeaders, ex.origin)
  if (json === undefined) return toolErrorSummary('inspect_exchange', 'BODY_NOT_JSON', `inspect_exchange: ${ex.exchangeId} body is not JSON / RSC Flight`, 'Omit jsonPath and page the raw body with offset/limit.', { exchangeId: ex.exchangeId })
  const hit = evalJsonPath(json, jsonPath)
  if (!hit.ok) return toolErrorSummary('inspect_exchange', 'INVALID_JSON_PATH', `inspect_exchange: unsupported jsonPath '${jsonPath.slice(0, 120)}'`, 'Use $-rooted dot/bracket paths such as $.data.createNote.id or $[0].result.data.json.id.')
  const valueType = !hit.found ? 'missing' : hit.value === null ? 'null' : Array.isArray(hit.value) ? 'array' : typeof hit.value
  return outcomeSummary({ ...meta, jsonPath, found: hit.found, valueType, ...(hit.found ? pageText(typeof hit.value === 'string' ? hit.value : JSON.stringify(hit.value) ?? 'null', action) : {}) })
}

export function recordHostAdjudicatedFinding(ctx: Option7ToolContext, asset: CrownJewelAsset, res: HostAdjudicatedToolOutcome, draftId: string, principalId: string): void {
  const kind = res.oracleId.includes('tenancy') || res.oracleId === 'field_scope_rls' ? 'tenant_isolation' : 'privilege_boundary', invariant = asset.invariants.find(i => i.kind === kind) ?? asset.invariants[0]
  const origin = res.origin ?? asset.origins[0] ?? ctx.allowedOrigins[0] ?? '', method = (res.method ?? 'GET').toUpperCase(), path = res.path ?? '/', findingId = res.findingId ?? `v9_finding_${ctx.confirmed.length + 1}`, invariantKind = invariant?.kind ?? kind
  ctx.confirmed.push({ findingId, assetId: asset.assetId, invariantKind, principalId, draftId, summary: res.reason, terminal: { origin, method, path, impactTier: MUTATING_METHODS.has(method) ? 'privileged_state_mutation' : 'read_disclosure' }, verifierReason: res.reason })
  ctx.confirmedEndpoints?.record({ findingId, origin, method, path, oracleId: res.oracleId, vulnClass: res.vulnClass, invariantKind, source: 'verify_chain' })
  ctx.bus.publish({ kind: 'invariant_falsified', assetId: asset.assetId, invariantKind, principalId, findingId, draftId, summary: res.reason })
}
const adjudicatedSummary = (tool: string, oracle: string, res: HostAdjudicatedToolOutcome, roster: readonly HintPersona[], extra: Readonly<Record<string, unknown>>): string => outcomeSummary({
  tool, oracle, verified: res.confirmed, reason: res.reason, adjudicatorPath: res.adjudicatorPath, ...extra, ...(res.findingId ? { findingId: res.findingId } : {}), ...(res.replayVerifiedCount !== undefined ? { replayVerifiedCount: res.replayVerifiedCount } : {}),
  ...(res.confirmed ? {} : { rejectedBy: res.rejectedBy, missingFacts: res.missingFact ? [res.missingFact] : [], ...(res.missingFact || res.recoveryHint ? { nextActionHint: personalizeRecoveryHint(res.recoveryHint ?? describeMissingFactRecovery(res.missingFact!), roster) } : {}) }),
})
const strArg = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
/** `verify_claim`: point the HostTranscriptAdjudicator straight at recorded exchange ids (K1 via the direct-oracle `verify_chain` seam; K2a / K3 / K4 / M6b as typed v11 claims) — never gated behind the causal autocompiler. */
async function executeVerifyClaim(ctx: Option7ToolContext, branchId: string, asset: CrownJewelAsset, action: Readonly<Record<string, unknown>>): Promise<string> {
  const oracle = strArg(action.oracle)
  if (oracle === 'tenancy_canary') return executeVerifyChain(ctx, branchId, asset, { tool: 'verify_chain', oracle, terminalExchangeId: strArg(action.probeExchangeId) || strArg(action.terminalExchangeId), ...Object.fromEntries(['ownerExchangeId', 'controlExchangeId', 'mode', 'invariant'].filter(k => strArg(action[k])).map(k => [k, strArg(action[k])])) } as VerifyChainActionInput)
  const verifyClaim = ctx.deps.oracleHandlers?.submitVerifyScript?.verifyClaim
  if (!verifyClaim) return toolErrorSummary('verify_claim', 'VERIFY_CLAIM_UNAVAILABLE', 'verify_claim is not wired for this run (no host transcript adjudicator).', 'Use verify_chain or submit_verify_script.')
  const built = buildV11ClaimFromArgs(action, id => { const ex = findRecordedExchange(ctx, id); return ex ? ctx.resolveHostExchangeId(ex.exchangeId) : null })
  if (!built.ok) return toolErrorSummary('verify_claim', built.errorCode, `verify_claim (${oracle || 'no oracle'}): ${built.errorCode === 'UNKNOWN_EXCHANGE_ID' ? 'unknown exchange id(s)' : 'missing argument(s)'}: ${built.missing.join(', ')}`, built.errorCode === 'UNKNOWN_EXCHANGE_ID' ? 'Cite exchange ids recorded in this run (ex_N from http_send).' : `Pass oracle (one of ${VERIFY_CLAIM_ORACLES.join(' | ')}) and its required exchange ids.`, { missing: built.missing })
  const res = await verifyClaim(built.claim, strArg(action.vulnClass) || undefined)
  if (res.confirmed) recordHostAdjudicatedFinding(ctx, asset, res, `claim_${oracle}`, strArg(action.attackerPrincipal) || 'host_transcript')
  return adjudicatedSummary('verify_claim', oracle, res, ctx.deps.principals, { directClaim: true })
}
const EXPERIMENT_ORACLE_CLASS: Readonly<Record<string, AdjudicatorBugClass>> = { tenancy_canary: 'authz_tenancy', intra_tenant_rbac_bfla: 'authz_rbac', capability_lattice: 'authz_rbac', flow_canary: 'authz_tenancy' }
const EXPERIMENT_ARM_ROLES: ReadonlySet<string> = new Set(['victim_setup', 'privileged_control', 'attacker_baseline', 'before_readback', 'probe', 'after_readback', 'anon_control', 'denied_control']), NON_PROBE_EXPERIMENT_ARM_ROLES: ReadonlySet<string> = new Set(['victim_setup', 'privileged_control', 'before_readback', 'after_readback']) // C5-P1: victim/privileged arms admit arm-only (home-victim high-privilege) personas exactly like `http_send` `arm: setup|control`; attacker probe/baseline/denied arms never do
export const armScopedExperimentPolicy = (base: PrincipalScopePolicy | readonly string[], role: string): PrincipalScopePolicy | readonly string[] => (!NON_PROBE_EXPERIMENT_ARM_ROLES.has(role) || !('allowedPrincipalIds' in base) ? base : { ...base, allowedPrincipalIds: [...new Set([...base.allowedPrincipalIds, ...((base as ArmScopedPrincipalPolicy).armOnlyPrincipalIds ?? [])])] })
/** `run_experiment`: host-executed multi-arm plan (fresh per-persona credentials + CSRF), adjudicated + clean-replayed by the shared `executeExperimentPlan`. */ async function executeRunExperiment(ctx: Option7ToolContext, asset: CrownJewelAsset, action: Readonly<Record<string, unknown>>): Promise<string> {
  const run = ctx.deps.oracleHandlers?.runExperimentPlan, oracle = strArg(action.oracle), bugClass = EXPERIMENT_ORACLE_CLASS[oracle], canary = strArg(action.canary)
  if (!run) return toolErrorSummary('run_experiment', 'RUN_EXPERIMENT_UNAVAILABLE', 'run_experiment is not wired for this run.', 'Record each arm with http_send and call verify_chain / verify_claim.')
  if (!bugClass || (oracle === 'flow_canary' && !canary)) return bugClass ? toolErrorSummary('run_experiment', 'INVALID_TOOL_ARGS', 'run_experiment flow_canary needs canary: a FRESH victim_seed token the victim_setup arm writes', 'Call mint_canary({"purpose":"victim_seed","principalId":"<victim>"}) and retry with that canary.') : toolErrorSummary('run_experiment', 'UNSUPPORTED_ORACLE', `run_experiment adjudicates ${Object.keys(EXPERIMENT_ORACLE_CLASS).join(' | ')} plans (got '${oracle}')`, 'For field_scope_rls / identity_binding / anti_abuse_parity, record each arm with http_send then call verify_claim with the exchange ids.')
  const seedId = strArg(action.seedExchangeId), seed = seedId ? findRecordedExchange(ctx, seedId) : undefined, seedTokens = new Set(`${seed?.path ?? ''}\n${typeof seed?.body === 'string' ? seed.body : ''}`.match(/kovo_tc_[0-9a-f]{32}/g) ?? []), swap = (s: string): string => (canary && seedTokens.size === 1 ? s.replaceAll([...seedTokens][0]!, canary) : s) // a replayed seed writes the FRESH canary
  if (seedId && !seed) return toolErrorSummary('run_experiment', 'UNKNOWN_EXCHANGE_ID', `run_experiment: unknown seedExchangeId '${seedId}'`, 'Cite a recorded victim create exchange (ex_N) or include an explicit victim_setup arm.')
  const rawArms = Array.isArray(action.arms) ? action.arms.filter(isPlainRecord) : []
  const seedArm = seed && !rawArms.some(a => a.role === 'victim_setup') ? [{ role: 'victim_setup', principalId: seed.personaId ?? 'anon', origin: seed.origin, method: seed.method, path: swap(seed.path), ...(typeof seed.body === 'string' ? { body: swap(seed.body) } : {}), ...(seed.headers?.['content-type'] ? { headers: { 'content-type': seed.headers['content-type'] } } : {}) }] : []
  const arms: ExperimentArm[] = []
  for (const [i, a] of [...seedArm, ...rawArms].entries()) {
    const role = strArg(a.role), principalId = strArg(a.principalId), method = (strArg(a.method) || 'GET').toUpperCase(), norm = normalizeHttpOriginAndPath(strArg(a.origin) || asset.origins[0] || ctx.allowedOrigins[0] || '', strArg(a.path))
    if (!EXPERIMENT_ARM_ROLES.has(role) || principalId.length === 0 || !HTTP_METHODS.has(method) || !norm.ok) return toolErrorSummary('run_experiment', 'INVALID_TOOL_ARGS', `run_experiment arm ${i}: needs role (${[...EXPERIMENT_ARM_ROLES].join('|')}), principalId, method and a relative path${norm.ok ? '' : ` (${norm.message})`}`, 'Fix the arm and retry.', { armIndex: i })
    const originDenied = checkAllowedOrigin(ctx, 'run_experiment', norm.origin); if (originDenied !== null) return originDenied
    assertPrincipalAllowed(principalId, armScopedExperimentPolicy(ctx.principalPolicy(), role), { origin: norm.origin, routeKey: `${norm.origin} ${method} ${normalizePathTemplate(norm.path)}` })
    const headers = coerceStringRecord(a.headers), body = typeof a.body === 'string' ? a.body : undefined
    arms.push({ role: role as ExperimentArmRole, origin: norm.origin, method, path: norm.path, ...(Object.keys(headers).length > 0 ? { headers } : {}), ...(body !== undefined ? { body } : {}), ...(isAnonPrincipal(principalId.toLowerCase()) ? {} : { principalId }) })
  }
  if (arms.length === 0 || arms.length > 16 || !arms.some(a => a.role === 'probe')) return toolErrorSummary('run_experiment', 'INVALID_TOOL_ARGS', `run_experiment needs 1-16 arms including a probe arm (got ${arms.length})`, 'Add the attacker/member probe arm (plus victim_setup / controls) and retry.')
  const mode = strArg(action.mode), vulnClassHint = strArg(action.vulnClass), { principalId: _probePrincipal, ...anonReplay } = arms.findLast(a => a.role === 'probe')!
  if (oracle === 'flow_canary' && !arms.some(a => a.role === 'anon_control')) arms.push({ ...anonReplay, role: 'anon_control' }) // flow_canary's anon control replays the probe bytes verbatim
  const res = await run({ bugClass, origin: arms.at(-1)!.origin, arms, ...(mode === 'read' || mode === 'write' || mode === 'delete' ? { mode } : {}), ...(vulnClassHint ? { vulnClassHint } : {}), ...(canary ? { canary, ...(oracle === 'flow_canary' ? { flowCanary: canary } : {}) } : {}) })
  if (res.confirmed) recordHostAdjudicatedFinding(ctx, asset, res, `experiment_${oracle}`, arms.findLast(a => a.role === 'probe')?.principalId ?? 'anon')
  return adjudicatedSummary('run_experiment', oracle, res, ctx.deps.principals, { hostExchangeIds: res.exchangeIds.slice(0, 16), wireSent: true })
}
