/**
 * C17 Swarm Tool Executor — dispatches the sharp primitives cleanly under a fail-safe JSON boundary:
 *   - `http_send`: brokered HTTP with verbatim `hostExchangeId` + `arm` preservation & `HostFactLog` mirroring
 *   - `inspect_exchange`: full redacted body lookup / JSONPath extraction (zero wire traffic)
 *   - `run_sandbox_script`: pooled `--network none` TS exploration REPL (`sandbox-repl.ts` + `ExploreRpcServer`)
 *   - `verify_finding`: THE single unified verdict tool (AuthZ 2x witness replay + all 10 Wave 3 Non-AuthZ oracles)
 *   - `race_burst`, `hmac_sign`, `mint_canary`, `check_canary`, `browser_verify`, `read_source`, `grep_source`,
 *     `repo_bash`, `code_graph`, `complete` (plus swarm-host tools handled by `SwarmWorker`).
 */
import type { HostFactLog } from '../host-fact-log.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  describeSemanticOutcome,
  isProtocolReadOperation,
  isSemanticSuccess,
  semanticHttpStatus,
} from '../protocol/index.ts'
import { SyntheticWireTargetError } from '../protocol/wire-target.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { liveExchangeWallClock } from '../verify/compiler/oob-custody-trace-assembly.ts'
import type { ArmedExchangeIndex } from './armed-exchange-index.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import {
  assertPersonaOriginScope,
  callerAuthorizationCredentialTag,
  policyDenialOf,
  policyTargetOf,
  renderPolicyDenial,
  type V9PolicyTarget,
} from './broker-policy.ts'
import type { ConfirmedEndpointLedger } from './confirmed-endpoint-ledger.ts'
import { decodeRecordedResponseJson } from './exchange-custody-helpers.ts'
import {
  collectDerivedCryptoBindings,
  executeHmacSign,
  normalizeCapabilityId,
  substituteRequestCapabilities,
} from './crypto-tools.ts'
import { buildDuplicateKeyJsonBody } from './duplicate-key-json.ts'
import type {
  BrokerExchangeRecord,
  CapabilityNodeRecord,
  CrownJewelAsset,
  DerivedCryptoBindingRecord,
} from './engine-types.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type {
  EngineHttpResponse,
  InvestigatorAction,
  NonProbeArm,
  Option7ConfirmedFinding,
  Option7EngineDeps,
  RawResponseCapture,
} from './option7-types.ts'
import {
  buildAsyncNextStepHint,
  buildMintedCapabilitySummaries,
  coerceStringRecord,
  hasControlOrSpace,
  isPlainRecord,
  normalizeHttpOriginAndPath,
  sanitizeQueryRecord,
  summarizeText,
  type GridCapabilityTransport,
} from './option7-helpers.ts'
import { isAnonReplayPersona } from '../core/auth/replay-sentinel-header.ts'
import { buildPersonaSecretNeedles } from '../boundary/custody/vault.ts'
import { capturedForkSources, resolveCapturedFork, swapEntityIdOf } from './captured-fork-source.ts'
import {
  buildDiscoveredCapabilities,
  checkAllowedOrigin,
  executeInspectExchange,
  executeRaceBurst,
  executeRunSandboxScript,
  executeVerifyFindingAction,
  storeInspectBody,
  toolErrorSummary,
  type SpilledInspectExchange,
  withCapabilityHeaders,
  type DiscoveredCapabilityKind,
  type DiscoveredCapabilityPassIn,
  type DiscoveredCapabilitySummary,
} from './option7-tool-executors.ts'
import { executeOracleToolAction } from './oracle-tool-handlers.ts'
import {
  callerProbeVariantCredentialTag,
  extractNextActionResponseCapture,
  extractRateLimitResponseHeaders,
  markRateLimitedRoute,
  shouldBypassProbeCaches,
} from './probing-helpers.ts'
import { renderWritePersonaRetryHint } from './prompt-views.ts'
import {
  assertPrincipalAllowed,
  isAuthInfraRoute,
  isDeniedObservation,
  isSucceedingObservation,
  PrincipalScopeDeniedError,
  type GridRoute,
  type PrincipalScopePolicy,
  type ProxyGrid,
} from './proxy-grid.ts'
import { executeRepoBashTool } from './repo-bash.ts'
import type { ResourceIsolationLedger } from './resource-isolation.ts'
import { executeReadCallChain, type ReadCallChainContext } from './code-auditor-callchain-pack.ts'
import { executeGrepSourceAsync, executeReadSource } from './source-tools.ts'

export { buildDiscoveredCapabilities }
export type {
  DiscoveredCapabilityKind,
  DiscoveredCapabilityPassIn,
  DiscoveredCapabilitySummary,
} from './option7-tool-executors.ts'
export type { GridCapabilityTransport, MintedCapabilityKind } from './option7-helpers.ts'

/** C17-E1: an engine exchange record keyed by the broker's verbatim host exchange id, tagged with its arm. */
export type ArmedExchangeRecord = BrokerExchangeRecord & { readonly arm?: 'probe' | NonProbeArm }
export interface AuthXRayState {
  readonly report: AuthXRayReport | null
  readonly brief: string
  readonly error?: string
}
export interface Option7ToolCounts {
  forksCreated: number
  prefixCachePreservedCount: number
  negativeCacheHits: number
  raceBurstsExecuted: number
  autoCompiledDrafts: number
  policyDenials: number
  turnsExecuted: number
}

/** Internal seam between the C17 coordinator / swarm workers and the tool executors. */
export interface Option7ToolContext {
  readonly deps: Option7EngineDeps
  readonly now: () => number
  readonly grid: ProxyGrid
  readonly factLog: HostFactLog
  readonly ledger: ResourceIsolationLedger
  readonly vault: Map<string, { value: string; transport: GridCapabilityTransport }>
  readonly exchanges: ArmedExchangeRecord[]
  /** O(1) `exchangeId` / `hostExchangeId` -> record index over `exchanges` (resolve refs here, never by linear scan). */
  readonly exchangeIndex: ArmedExchangeIndex
  readonly capabilityNodes: CapabilityNodeRecord[]
  readonly scriptRunExchanges: Map<string, readonly string[]>
  readonly exchangeArm?: NonProbeArm
  readonly confirmed: Option7ConfirmedFinding[]
  readonly notes: string[]
  readonly counts: Option7ToolCounts
  readonly allowedOrigins: readonly string[]
  readonly confirmedEndpoints?: ConfirmedEndpointLedger
  /** C22 `SwarmContextBudget.toolResultBytes`: per-result byte budget for `read_source` / `grep_source`. */
  readonly toolResultBytes?: number
  /** Session route + guard IR (`read_call_chain` guard bodies / sibling table); absent on black-box runs. */
  readonly routeGuards?: ReadCallChainContext['routeGuards']
  principalPolicy(): PrincipalScopePolicy | readonly string[]
  allowedPrincipalIds(): readonly string[]
  checkDuplicateGet(origin: string, dedupKey: string): { status: number; exchangeId: string } | undefined
  recordSucceededGet(origin: string, dedupKey: string, entry: { status: number; exchangeId: string }): void
  invalidateOriginGets(origin: string): void
  capabilityHeaders(capabilityId: string | undefined): Record<string, string>
  rawCapture(response: EngineHttpResponse): RawResponseCapture | undefined
  recordExchange(input: {
    origin: string
    method: string
    path: string
    status: number
    query?: Record<string, string>
    headers?: Record<string, string>
    body?: string
    principalId?: string
    arm?: NonProbeArm
    consumedCapabilities?: string[]
    mintedCapabilities?: string[]
    derivedCryptoBindings?: readonly DerivedCryptoBindingRecord[]
    responseJson?: unknown
    isRaceBurst?: boolean
    hostExchangeId?: string
    responseHeaders?: Record<string, string>
    responseBody?: string
  }): string
  detectMintedCapabilities(
    response: EngineHttpResponse,
    origin: string,
    principalId: string,
    exchangeId: string,
  ): string[]
}

const HTTP_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
// kovo-cap: render:model-facing exchange preview & inspect pagination
const BODY_PREVIEW_CHARS = 4096
const INSPECT_BODY_MAX_CHARS = 256 * 1024
const BENIGN_GET_HEADERS: ReadonlySet<string> = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'content-type',
  'user-agent',
])
const outcomeSummary = (fields: Readonly<Record<string, unknown>>): string => JSON.stringify(fields)

const canonicalEntries = (
  rec?: Readonly<Record<string, string>>,
  skip?: ReadonlySet<string>,
): string =>
  rec
    ? Object.entries(rec)
        .filter(([k]) => !skip?.has(k.toLowerCase()))
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([k, v]) => `${k.toLowerCase()}=${v}`)
        .join('&')
    : ''

const buildGetDedupKey = (
  cred: string,
  path: string,
  query?: Readonly<Record<string, string>>,
  headers?: Readonly<Record<string, string>>,
): string => {
  const hdrs = canonicalEntries(headers, BENIGN_GET_HEADERS)
  return `${cred}|${path}|${canonicalEntries(query)}${hdrs ? `|${hdrs}` : ''}`
}

export function isRunStopError(ctx: Pick<Option7ToolContext, 'deps'>, err: unknown): boolean {
  if (err instanceof Error && err.name === 'BudgetExceededError') return true
  const stopped = ctx.deps.signal?.aborted === true || (ctx.deps.shouldStop?.() ?? null) !== null
  if (!stopped) return false
  return (
    err instanceof Error &&
    (err.name === 'AbortError' ||
      err.message === 'Run duration limit reached.' ||
      err.message === 'Run aborted.')
  )
}

/** Typed broker admission denial of a wire URL carrying a `#fragment` (synthetic `#gql:` / `#next-action:` op keys). */
const URL_FRAGMENT_FORBIDDEN = 'url_fragment_forbidden'
const URL_FRAGMENT_FORBIDDEN_HINT =
  'Do not send raw #gql:/#next-action: fragments in wire URLs; send POST to the real HTTP mount with the GraphQL/action body.'

export function formatToolError(
  ctx: Option7ToolContext,
  tool: string,
  err: unknown,
  target?: V9PolicyTarget,
): string {
  const policy = policyDenialOf(ctx, err, target)
  if (policy !== null) {
    const d = renderPolicyDenial(ctx, policy, target?.branchId)
    return toolErrorSummary(tool, d.errorCode, d.message, d.hint, d.extra)
  }
  if (err instanceof PrincipalScopeDeniedError) {
    ctx.counts.policyDenials += 1
    ctx.notes.push(`policy denial for principal '${err.principalId}'`)
    return toolErrorSummary(
      tool,
      'PRINCIPAL_SCOPE_DENIED',
      err.message,
      'Use an allowed principalId from the system prompt (or pass arm:"setup" for home-tenant owner seeding).',
      {
        denied: 'PRINCIPAL_SCOPE_DENIED',
        principalId: err.principalId,
        allowedPrincipalIds: err.allowedPrincipalIds,
        ...(err.policyName !== undefined ? { policyName: err.policyName } : {}),
      },
    )
  }
  const name = err instanceof Error ? err.name : ''
  const msg = err instanceof Error ? err.message : String(err)
  const code = (err as { code?: unknown } | null)?.code
  if (err instanceof SyntheticWireTargetError)
    return toolErrorSummary(tool, err.code, err.message, err.hint)
  if (name === 'BrokerDenied' && (err as { reasonCode?: unknown }).reasonCode === URL_FRAGMENT_FORBIDDEN)
    return toolErrorSummary(tool, URL_FRAGMENT_FORBIDDEN, msg, URL_FRAGMENT_FORBIDDEN_HINT)
  if (name === 'BrokerDenied') {
    const isMalformed = msg.toLowerCase().includes('malformed')
    return toolErrorSummary(
      tool,
      isMalformed ? 'MALFORMED_PATH' : 'BROKER_DENIED',
      msg,
      isMalformed
        ? 'Pass an approved http(s) origin and a relative path starting with /.'
        : 'Check that origin is in approved scope and the request complies with run tier/policy.',
    )
  }
  if (name === 'BrokerCircuitOpen')
    return toolErrorSummary(tool, 'BROKER_CIRCUIT_OPEN', msg, 'Origin circuit breaker is open.')
  if (err instanceof TypeError)
    return toolErrorSummary(tool, 'INVALID_TOOL_ARGS', msg, 'Check required tool argument types.')
  if (name === 'AbortError' || (typeof code === 'string' && (code.startsWith('E') || code.startsWith('UND_ERR_'))))
    return toolErrorSummary(tool, 'TRANSPORT_ERROR', msg, 'Transient transport or timeout error.')
  return toolErrorSummary(tool, 'TOOL_EXECUTION_ERROR', msg, 'Adjust tool arguments and retry.')
}

function redactResponseBody(response: EngineHttpResponse, ctx: Option7ToolContext): string {
  const raw = ctx.rawCapture(response)
  const source = typeof raw?.body === 'string' && raw.body.length > 0 ? raw.body : response.bodyText
  if (typeof source !== 'string' || source.length === 0) return ''
  const sealed = ctx.grid.sealSecretsWithHandles(source.slice(0, INSPECT_BODY_MAX_CHARS))
  const seen = new Set<string>()
  const namedSecrets: NamedSecret[] = []
  for (const [capId, rec] of ctx.vault) {
    if (rec.value.length === 0 || seen.has(rec.value)) continue
    seen.add(rec.value)
    namedSecrets.push({ value: rec.value, placeholder: `cap:${capId}` })
  }
  for (const s of raw?.secrets ?? []) {
    if (s.value.length === 0 || seen.has(s.value)) continue
    seen.add(s.value)
    namedSecrets.push(s)
  }
  return redact(sealed, namedSecrets)
}

/** Durable `inspect_exchange` source past the body ring: the session fact log record, redacted like a live body. */
function spilledInspectBody(ctx: Option7ToolContext, exchangeId: string): SpilledInspectExchange | undefined {
  const fact = ctx.factLog.getExchange(exchangeId)
  if (!fact || fact.rawResponseBody === null) return undefined
  const response = {
    ...{ status: fact.status ?? 0, exchangeId },
    ...{ headers: fact.responseHeaders, bodyText: fact.rawResponseBody },
  }
  const personaNeedles = ctx.deps.personas ? buildPersonaSecretNeedles(ctx.deps.personas) : []
  return {
    ...{ origin: fact.origin, method: fact.method, path: fact.pathAndQuery, status: fact.status },
    principalId: fact.actor ?? 'anon',
    responseHeaders: { ...fact.responseHeaders },
    body: redact(redactResponseBody(response, ctx), personaNeedles),
  }
}

const FORK_FROM_HINT = 'Fork a ctx.captured() captureId or a recorded hostExchangeId.'
/** `http_send({ forkFrom, patch?, swapEntityId? })`: the action with method / path / headers / body forked from a capture. */
function forkedHttpSend(ctx: Option7ToolContext, action: HttpSendAction): HttpSendAction | string {
  const ref = action.forkFrom
  if (!ref) return action
  const id = (ref.captureId ?? ref.hostExchangeId ?? '').trim()
  const swap = swapEntityIdOf(action.swapEntityId)
  const res = resolveCapturedFork(capturedForkSources(ctx), id, {
    ...(action.patch ? { patch: action.patch } : {}),
    ...(swap ? { swapEntityId: swap } : {}),
    ...(action.method ? { method: action.method } : {}),
    ...(action.path ? { pathOverride: action.path } : {}),
    ...(action.body !== undefined ? { body: action.body } : {}),
    ...(action.headers ? { headers: action.headers } : {}),
  })
  if (!res.ok)
    return toolErrorSummary('http_send', res.errorCode, res.message, FORK_FROM_HINT)
  const { origin, method, path, headers, body } = res.request
  return { ...action, origin: action.origin ?? origin, method, path, headers, ...(body !== undefined ? { body } : {}) }
}

export function parseResponseJson(
  body: string,
  headers: Readonly<Record<string, string>> | undefined,
  origin: string,
): unknown {
  let parsed: unknown
  const t = body.trim()
  if (t.startsWith('{') || t.startsWith('[')) {
    try {
      parsed = JSON.parse(t)
    } catch {
      parsed = undefined
    }
  }
  return decodeRecordedResponseJson(parsed, headers, body, origin)
}

/** Dispatch one structured investigator / swarm action under a fail-safe structured error boundary. */
export async function executeInvestigatorAction(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: InvestigatorAction,
): Promise<string> {
  const tool: string = isPlainRecord(action) && typeof action.tool === 'string' ? action.tool : 'unknown'
  try {
    switch (action.tool) {
      case 'http_send':
        return await executeHttpSend(ctx, asset, action)
      case 'inspect_exchange':
        return executeInspectExchange(ctx, action, parseResponseJson, id => spilledInspectBody(ctx, id))
      case 'run_sandbox_script':
        return await executeRunSandboxScript(ctx, action)
      case 'verify_finding':
        return await executeVerifyFindingAction(ctx, asset, action)
      case 'hmac_sign':
        return executeHmacSign(ctx, action)
      case 'race_burst':
        return await executeRaceBurst(ctx, branchId, asset, action)
      case 'mint_canary':
      case 'check_canary':
      case 'browser_verify':
      case 'code_graph':
        return await executeOracleToolAction(
          {
            allowedOrigins: ctx.allowedOrigins,
            oracleHandlers: ctx.deps.oracleHandlers,
            confirmed: ctx.confirmed,
            notes: ctx.notes,
            ...(ctx.confirmedEndpoints ? { confirmedEndpoints: ctx.confirmedEndpoints } : {}),
          },
          asset,
          action,
        )
      case 'read_source':
      case 'grep_source':
      case 'read_call_chain':
      case 'repo_bash': {
        const repoDir = typeof ctx.deps.repoDir === 'string' ? ctx.deps.repoDir.trim() : ''
        if (repoDir.length === 0 || (action.tool === 'repo_bash' && !ctx.deps.repoBash)) {
          return toolErrorSummary(
            tool,
            'SOURCE_TOOLS_UNAVAILABLE',
            'Source tools are only available in white-box mode.',
            'Use http_send or run_sandbox_script against approved live origins.',
          )
        }
        if (action.tool === 'repo_bash') return await executeRepoBashTool(ctx.deps.repoBash!, action)
        const budget = { toolResultBytes: ctx.toolResultBytes }
        if (action.tool === 'read_source') return executeReadSource(repoDir, action, budget)
        if (action.tool === 'read_call_chain') {
          const guards = ctx.routeGuards ? { routeGuards: ctx.routeGuards } : {}
          return executeReadCallChain({ repoDir, ...guards, ...budget }, action)
        }
        // Literal scans run off the event loop on the host-compute lane (regex stays on the step-budgeted VM).
        const signal = ctx.deps.signal ? { signal: ctx.deps.signal } : {}
        return await executeGrepSourceAsync(repoDir, action, { ...budget, ...signal })
      }
      case 'spawn_worker':
      case 'claim_work':
      case 'repo_search':
      case 'record_recipe':
        return toolErrorSummary(
          tool,
          'SWARM_HOST_TOOL',
          `${tool} is served directly by the SwarmWorker host loop.`,
          'Invoke it inside a SwarmWorker turn.',
        )
      case 'complete':
        return outcomeSummary({
          tool: 'complete',
          settled: true,
          note: action.summary ?? action.reason ?? 'settled',
        })
      default:
        return toolErrorSummary(
          tool,
          'UNKNOWN_TOOL',
          `unknown tool '${tool}'`,
          'Use an available tool from the tool list.',
        )
    }
  } catch (err) {
    if (isRunStopError(ctx, err)) throw err
    ctx.notes.push(
      `tool '${tool}' error on ${asset.assetId}: ${(err instanceof Error ? err.message : String(err)).slice(0, 180)}`,
    )
    return formatToolError(ctx, tool, err, policyTargetOf(branchId, action))
  }
}

type HttpSendAction = Extract<InvestigatorAction, { tool: 'http_send' }>

async function executeHttpSend(ctx: Option7ToolContext, asset: CrownJewelAsset, sent: HttpSendAction): Promise<string> {
  const action = forkedHttpSend(ctx, sent)
  if (typeof action === 'string') return action
  const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
  if (principalId.length === 0)
    return toolErrorSummary('http_send', 'MISSING_PRINCIPAL', 'http_send requires principalId', 'Specify an allowed principalId.')
  const normalized = normalizeHttpOriginAndPath(action.origin, action.path)
  if (!normalized.ok) {
    const extra = normalized.errorCode === 'MALFORMED_ORIGIN' && ctx.allowedOrigins.length > 0 ? { allowedOrigins: [...ctx.allowedOrigins] } : undefined
    return toolErrorSummary('http_send', normalized.errorCode, normalized.message, normalized.hint, extra)
  }
  const { origin, rawOriginTrimmed, path } = normalized
  const originDenied = checkAllowedOrigin(ctx, 'http_send', origin)
  if (originDenied !== null) return originDenied
  const method = (typeof action.method === 'string' ? action.method : 'GET').trim().toUpperCase() || 'GET'
  if (!HTTP_METHODS.has(method))
    return toolErrorSummary('http_send', 'INVALID_TOOL_ARGS', `unsupported method '${method}'`, 'Use GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE.')
  const pathTemplate = normalizePathTemplate(path)
  const query = sanitizeQueryRecord(action.query)
  const body = Array.isArray(action.duplicateKeyEntries)
    ? buildDuplicateKeyJsonBody(action.duplicateKeyEntries)
    : typeof action.body === 'string'
      ? action.body
      : undefined
  const op = decodeProtocolRequest({
    origin,
    method,
    path,
    ...(query ? { query } : {}),
    headers: coerceStringRecord(action.headers),
    ...(body !== undefined ? { body } : {}),
  })
  const routeKey = `${origin} ${op.operationKey}`
  const explicitArm: NonProbeArm | undefined =
    action.arm === 'setup' || action.arm === 'control' ? action.arm : ctx.exchangeArm
  const rawPol = ctx.principalPolicy()
  const armOnly = !Array.isArray(rawPol) && 'armOnlyPrincipalIds' in rawPol
    ? ((rawPol as { readonly armOnlyPrincipalIds?: readonly string[] }).armOnlyPrincipalIds ?? [])
    : []
  const effectiveArm: NonProbeArm | undefined =
    explicitArm ?? (armOnly.includes(principalId) ? 'setup' : undefined)
  if (!effectiveArm) {
    assertPrincipalAllowed(principalId, rawPol, { origin, routeKey })
  }
  const capabilityId = normalizeCapabilityId(action.capabilityId)
  if (capabilityId !== undefined && !ctx.vault.has(capabilityId))
    return toolErrorSummary('http_send', 'UNKNOWN_CAPABILITY', `unknown capabilityId '${capabilityId}'`, 'Only use minted capabilityIds.')
  if (capabilityId === undefined) assertPersonaOriginScope(ctx, principalId, origin)
  const headers = withCapabilityHeaders(ctx, action.headers, capabilityId)
  const sub = substituteRequestCapabilities(ctx.grid, { path, query, headers, body })
  if (!sub.ok)
    return toolErrorSummary('http_send', 'UNKNOWN_CAPABILITY', `unknown handles: ${sub.unknownHandles.join(', ')}`, 'Only embed minted cap:cap<N> handles.')
  const derived = collectDerivedCryptoBindings(ctx.grid, { path: sub.path, query: sub.query, headers: sub.headers, body: sub.body })
  const usedCapIds = [...new Set([...(capabilityId !== undefined ? [capabilityId] : []), ...sub.usedCapabilityIds, ...derived.capabilityIds])]
  const consumedCaps = usedCapIds.map(id => `cap:${id}`)
  const principalCred = `${principalId}${callerAuthorizationCredentialTag(headers)}`
  const baseCredKey = capabilityId !== undefined ? `cap:${capabilityId}` : principalCred
  const credentialKey = `${baseCredKey}${callerProbeVariantCredentialTag(sub.headers)}`
  // Negative-knowledge + read-dedup hits are ADVISORY metadata (`previouslySeen*`, `negativeCacheHit`), never a wire
  // blocker; the per-operation NK identity keeps multiplexed GraphQL / tRPC operations on one route isolated.
  const cacheBypass = shouldBypassProbeCaches(ctx.grid, routeKey, sub.headers)
  const negation = cacheBypass.skipNegativeCache
    ? { hit: false as const }
    : ctx.grid.negativeCache.checkNegativeCache(
        { origin, method, pathTemplate, credentialKey, operationKey: op.operationKey, requestHeaders: sub.headers },
        ctx.grid.getStateEpoch(),
      )
  if (negation.hit) ctx.counts.negativeCacheHits += 1
  const readDedup =
    (method === 'GET' || (op.transport !== 'rest' && isProtocolReadOperation(op))) && !cacheBypass.skipGetDedup
  const getDedupKey = readDedup ? buildGetDedupKey(credentialKey, sub.path, sub.query, sub.headers) : ''
  const cachedGet = readDedup ? ctx.checkDuplicateGet(origin, getDedupKey) : undefined
  const previouslySeen = negation.hit
    ? { previouslySeenStatus: negation.cachedStatus, previouslySeenExchangeId: negation.firstExchangeId, negativeCacheHit: true }
    : cachedGet
      ? { previouslySeenStatus: cachedGet.status, previouslySeenExchangeId: cachedGet.exchangeId }
      : {}
  const sentAtMs = Date.now()
  const response = await ctx.deps.transport({
    origin: rawOriginTrimmed,
    method,
    path: sub.path,
    headers: sub.headers,
    ...(sub.query ? { query: sub.query } : {}),
    ...(sub.body !== undefined ? { body: sub.body } : {}),
    principalId,
    ...(capabilityId !== undefined ? { capabilityId } : {}),
    ...(effectiveArm ? { arm: effectiveArm } : {}),
  })
  const rawCap = ctx.rawCapture(response)
  const semantic = decodeProtocolResponse(op, {
    status: response.status,
    headers: response.headers ?? rawCap?.headers ?? {},
    body: rawCap?.body ?? response.bodyText ?? '',
  })
  const hintStatus = semanticHttpStatus(response.status, semantic)
  const semanticOk = isSemanticSuccess(semantic)
  const parseBody = redactResponseBody(response, ctx)
  const safeResponseJson =
    response.status >= 200 && response.status < 300
      ? parseResponseJson(parseBody, response.headers ?? rawCap?.headers, origin)
      : undefined
  const nextCapture = extractNextActionResponseCapture(
    headers,
    response.headers ?? rawCap?.headers,
    rawCap?.body ?? response.bodyText,
    () => [
      ...[...ctx.vault].map(([id, r]) => ({ value: r.value, placeholder: `cap:${id}` })),
      ...(rawCap?.secrets ?? []),
    ],
  )
  const armField = effectiveArm ? { arm: effectiveArm } : {}
  const exchangeId = ctx.recordExchange({
    origin,
    method,
    path,
    status: response.status,
    headers: { ...headers },
    ...(query ? { query } : {}),
    ...(body !== undefined ? { body } : {}),
    principalId,
    ...armField,
    ...(consumedCaps.length > 0 ? { consumedCapabilities: consumedCaps } : {}),
    ...(derived.bindings.length > 0 ? { derivedCryptoBindings: derived.bindings } : {}),
    ...(safeResponseJson !== undefined ? { responseJson: safeResponseJson } : {}),
    ...(response.exchangeId ? { hostExchangeId: response.exchangeId } : {}),
    ...nextCapture,
  })
  // Mirror verbatim into HostFactLog if the live transport has not already recorded this exact exchangeId.
  if (!ctx.factLog.getExchange(exchangeId)) {
    ctx.factLog.recordExchange({
      exchangeId,
      origin,
      method,
      pathAndQuery: sub.path,
      status: response.status,
      requestHeaders: { ...sub.headers },
      rawRequestBody: sub.body ?? null,
      responseHeaders: response.headers ?? {},
      rawResponseBody: response.bodyText ?? null,
      actor: isAnonReplayPersona(principalId) ? null : principalId,
      sessionRole: effectiveArm ?? 'probe',
      durationMs: response.durationMs,
      ...liveExchangeWallClock({ sentAtMs, durationMs: response.durationMs }),
    })
  }
  const rateLimitHeaders = extractRateLimitResponseHeaders(response.headers ?? rawCap?.headers)
  if (rateLimitHeaders !== undefined || response.status === 429) markRateLimitedRoute(ctx.grid, routeKey)
  if (readDedup && response.status === 200 && semanticOk && rateLimitHeaders === undefined)
    ctx.recordSucceededGet(origin, getDedupKey, { status: 200, exchangeId })
  else if (MUTATING_METHODS.has(method) && !op.isReadOperation && response.status >= 200 && response.status < 300)
    ctx.invalidateOriginGets(origin)
  if (!ctx.grid.getRoute(routeKey)) {
    const candidate: GridRoute = {
      routeKey,
      origin,
      method,
      pathTemplate,
      authSchemes: [],
      isMutation: MUTATING_METHODS.has(method) && !op.isReadOperation,
      isAuthInfra: false,
      authoritative: true,
      operationKey: op.operationKey,
    }
    candidate.isAuthInfra = isAuthInfraRoute(candidate)
    ctx.grid.upsertRoute(candidate)
  }
  ctx.grid.recordObservation({
    routeKey,
    credentialKey,
    status: response.status,
    stateEpoch: ctx.grid.getStateEpoch(),
    exchangeId,
    observedAt: ctx.now(),
    operationKey: op.operationKey,
    semanticOutcome: semantic.outcome,
    ...(semantic.denialReason !== undefined ? { denialReason: semantic.denialReason } : {}),
    requestHeaders: sub.headers,
  })
  const minted = ctx.detectMintedCapabilities(response, origin, principalId, exchangeId)
  const { mintedTransports, capabilitiesMinted } = buildMintedCapabilitySummaries(
    minted,
    id => ctx.grid.getCapability(id),
    ctx.vault,
    ctx.capabilityNodes,
  )
  const discoveredCapabilities = buildDiscoveredCapabilities(
    minted,
    id => ctx.grid.getCapability(id),
    ctx.vault,
    ctx.capabilityNodes,
  )
  const asyncNextStepHint = buildAsyncNextStepHint(response.status, rawCap?.body ?? response.bodyText)
  const retryHint = renderWritePersonaRetryHint({
    method,
    pathTemplate,
    status: hintStatus,
    principalId,
    principals: ctx.deps.principals,
    allowedPrincipalIds: ctx.allowedPrincipalIds(),
    origin,
  })
  const redactedBody = redactResponseBody(response, ctx)
  storeInspectBody(ctx, exchangeId, redactedBody)
  return outcomeSummary({
    status: response.status,
    exchangeId,
    hostExchangeId: exchangeId,
    wireSent: true,
    ...armField,
    ...previouslySeen,
    ...describeSemanticOutcome(op, semantic, response.status),
    ...(rateLimitHeaders !== undefined ? { rateLimitHeaders } : {}),
    ...(minted.length > 0 ? { mintedCapabilities: minted, mintedTransports, capabilitiesMinted, discoveredCapabilities } : {}),
    ...(asyncNextStepHint ? { asyncNextStepHint } : {}),
    ...(retryHint ? { retryHint } : {}),
    bodyPreview: redactedBody.slice(0, BODY_PREVIEW_CHARS),
    ...(redactedBody.length > BODY_PREVIEW_CHARS
      ? {
          bodyChars: redactedBody.length,
          bodyTruncated: true,
          inspectHint: `Preview truncated; call inspect_exchange({"exchangeId":"${exchangeId}","jsonPath":"$..."}) or page with offset/limit.`,
        }
      : {}),
  })
}
