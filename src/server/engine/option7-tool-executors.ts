/**
 * Extracted tool executors for `option7-tools.ts` (`run_sandbox_script`, `verify_finding`,
 * `race_burst`, `inspect_exchange`, and `buildDiscoveredCapabilities`) so each engine module
 * stays well below the 750-line size budget.
 */
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { OPTION7_REJECT_PREVIEW_CHARS } from '../run-safety-budgets.ts'
import { liveExchangeWallClock } from '../verify/compiler/oob-custody-trace-assembly.ts'
import { assertPersonaOriginScope } from './broker-policy.ts'
import { normalizeCapabilityId, substituteRequestCapabilities } from './crypto-tools.ts'
import {
  capturedForkSources,
  FORK_HINT,
  resolveReproducerCaptureSteps,
} from './captured-fork-source.ts'
import { buildDuplicateKeyJsonBody } from './duplicate-key-json.ts'
import type {
  BrokerExchangeRecord,
  CrownJewelAsset,
  SecurityInvariantKind,
} from './engine-types.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import {
  coerceStringRecord,
  hasControlOrSpace,
  isPlainRecord,
  JOB_HANDLE_KEYS,
  SIGNED_URL_KEYS,
  summarizeText,
  type GridCapabilityTransport,
} from './option7-helpers.ts'
import { isAnonPrincipal } from './option7-reject-feedback.ts'
import type { Option7ToolContext } from './option7-tools.ts'
import type {
  InvestigatorAction,
  Option7HttpTransport,
  Option7RaceTransport,
} from './option7-types.ts'
import { assertPrincipalAllowed } from './proxy-grid.ts'
import { runSandboxScript } from './sandbox-repl.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from './tools/verify-finding.ts'

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
// kovo-cap: render:model-facing exchange preview & inspect pagination
const BODY_PREVIEW_CHARS = 4096
const INSPECT_PAGE_MAX_CHARS = 16 * 1024
const INSPECT_MAX_BODIES_PER_RUN = 1024
const LEASE_TTL_MS = 30_000
const INSPECT_BODIES = new WeakMap<object, Map<string, string>>()

const outcomeSummary = (fields: Readonly<Record<string, unknown>>): string => JSON.stringify(fields)

export function toolErrorSummary(
  tool: string,
  errorCode: string,
  message: string,
  hint: string,
  extra?: Readonly<Record<string, unknown>>,
): string {
  return outcomeSummary({
    ok: false,
    tool,
    errorCode,
    message: message.slice(0, 260),
    hint,
    wireSent: false,
    ...(extra ?? {}),
  })
}

const fanOutRace =
  (transport: Option7HttpTransport): Option7RaceTransport =>
  ({ count, timeoutMs: _ignored, ...one }) =>
    Promise.all(Array.from({ length: count }, () => transport(one)))

export function withCapabilityHeaders(
  ctx: Option7ToolContext,
  raw: unknown,
  capabilityId: string | undefined,
): Record<string, string> {
  const cap = capabilityId !== undefined ? ctx.capabilityHeaders(capabilityId) : {}
  const capNames = new Set(Object.keys(cap).map(k => k.toLowerCase()))
  return {
    ...Object.fromEntries(
      Object.entries(coerceStringRecord(raw)).filter(([k]) => !capNames.has(k.toLowerCase())),
    ),
    ...cap,
  }
}

export function checkAllowedOrigin(
  ctx: Option7ToolContext,
  tool: string,
  origin: string,
): string | null {
  return ctx.allowedOrigins.length === 0 || ctx.allowedOrigins.includes(origin)
    ? null
    : toolErrorSummary(
        tool,
        'ORIGIN_NOT_ALLOWED',
        `Origin '${origin}' is not in the approved live origins for this run.`,
        'Retry using one of the approved live origins.',
        { allowedOrigins: [...ctx.allowedOrigins] },
      )
}

export function storeInspectBody(ctx: Option7ToolContext, exchangeId: string, body: string): void {
  let map = INSPECT_BODIES.get(ctx.exchanges)
  if (!map) {
    map = new Map()
    INSPECT_BODIES.set(ctx.exchanges, map)
  }
  if (map.size >= INSPECT_MAX_BODIES_PER_RUN) {
    const oldest = map.keys().next().value
    if (oldest !== undefined) map.delete(oldest)
  }
  map.set(exchangeId, body)
}

export async function executeRunSandboxScript(
  ctx: Option7ToolContext,
  action: Extract<InvestigatorAction, { tool: 'run_sandbox_script' }>,
): Promise<string> {
  const pool = ctx.deps.sandboxReplPool
  if (!pool) {
    return toolErrorSummary(
      'run_sandbox_script',
      'SANDBOX_REPL_UNAVAILABLE',
      'run_sandbox_script pool is unavailable for this run.',
      'Use http_send + inspect_exchange + verify_finding directly.',
    )
  }
  const signal = ctx.deps.signal ?? new AbortController().signal
  const out = await runSandboxScript(
    pool,
    {
      code: action.code,
      ...(action.timeoutMs !== undefined ? { timeoutMs: action.timeoutMs } : {}),
      ...(action.purpose ? { purpose: action.purpose } : {}),
    },
    signal,
  )
  const exchangeIds = out.exchanges.map(e => e.hostExchangeId)
  if (exchangeIds.length > 0) ctx.scriptRunExchanges.set(out.scriptRunId, exchangeIds)
  return outcomeSummary({
    tool: 'run_sandbox_script',
    ok: out.ok,
    scriptRunId: out.scriptRunId,
    exitCode: out.exitCode,
    timedOut: out.timedOut,
    durationMs: out.durationMs,
    result: out.result,
    stdout: out.stdout,
    stderr: out.stderr,
    ...(out.error ? { error: out.error } : {}),
    exchanges: out.exchanges,
    hostExchangeIds: exchangeIds,
    wireSent: exchangeIds.length > 0,
  })
}

/** Host-confirmed terminal endpoint of a script-proof verdict (the `submit_verify_script` persisted finding). */
export interface VerifyFindingConfirmedEndpoint {
  readonly origin: string
  readonly method: string
  readonly path: string
}
/** Optional seam field the live adapter attaches to a confirmed script-proof `verify_finding` verdict. */
export interface ConfirmedEndpointHint {
  readonly confirmedEndpoint?: VerifyFindingConfirmedEndpoint
}

function confirmedEndpointOf(verdict: object): VerifyFindingConfirmedEndpoint | null {
  const ep = (verdict as ConfirmedEndpointHint).confirmedEndpoint
  return ep &&
    typeof ep === 'object' &&
    typeof ep.origin === 'string' &&
    ep.origin.trim() &&
    typeof ep.method === 'string' &&
    ep.method.trim() &&
    typeof ep.path === 'string' &&
    ep.path.startsWith('/')
    ? { origin: ep.origin, method: ep.method, path: ep.path }
    : null
}

/**
 * P0 #3: remembers each confirmed script proof's persisted endpoint by `findingId` (`note`, on the `runScriptProof`
 * result) and re-attaches it to the matching `verify_finding` verdict (`attach`), which otherwise drops it.
 */
export function createScriptProofEndpointTracker(): {
  readonly note: (res: {
    readonly confirmed: boolean
    readonly findingId?: string
    readonly origin?: string
    readonly method?: string
    readonly path?: string
  }) => VerifyFindingConfirmedEndpoint | null
  readonly attach: <T extends VerifyFindingOutcome>(out: T) => T & ConfirmedEndpointHint
} {
  const byFindingId = new Map<string, VerifyFindingConfirmedEndpoint>()
  return {
    note: res => {
      const endpoint = confirmedEndpointOf({
        confirmedEndpoint: res.confirmed
          ? { origin: res.origin, method: res.method, path: res.path }
          : undefined,
      })
      if (endpoint && res.findingId) byFindingId.set(res.findingId, endpoint)
      return endpoint
    },
    attach: out => {
      const confirmedEndpoint =
        out.verified && out.findingId ? byFindingId.get(out.findingId) : undefined
      return confirmedEndpoint ? { ...out, confirmedEndpoint } : out
    },
  }
}

function recordConfirmedVerifyFinding(
  ctx: Option7ToolContext,
  asset: CrownJewelAsset,
  args: VerifyFindingArgs,
  verdict: Extract<VerifyFindingOutcome, { verified: true }>,
): {
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly path: string
} {
  // A script proof carries its own confirmed endpoint: never attribute it to an unrelated last-recorded exchange.
  const confirmedEndpoint = confirmedEndpointOf(verdict)
  const lastFact =
    verdict.exchangeIds.length > 0
      ? ctx.factLog.orderedExchanges(verdict.exchangeIds).at(-1)
      : confirmedEndpoint
        ? undefined
        : ctx.exchanges.at(-1)
  const origin =
    confirmedEndpoint?.origin ??
    (lastFact && 'origin' in lastFact ? lastFact.origin : undefined) ??
    asset.origins[0] ??
    ctx.allowedOrigins[0] ??
    ''
  const method = (confirmedEndpoint?.method ?? lastFact?.method ?? 'GET').toUpperCase()
  const path =
    confirmedEndpoint?.path ??
    (lastFact && 'pathAndQuery' in lastFact
      ? lastFact.pathAndQuery
      : lastFact && 'path' in lastFact
        ? lastFact.path
        : '/')
  const findingId = verdict.findingId ?? `vf_${ctx.confirmed.length + 1}`
  const invariantKind: SecurityInvariantKind =
    verdict.oracleId === 'tenancy_canary'
      ? 'tenant_isolation'
      : verdict.oracleId === 'intra_tenant_rbac_bfla'
        ? 'privilege_boundary'
        : 'input_execution_safety'
  const principalId =
    lastFact && 'actor' in lastFact && lastFact.actor
      ? lastFact.actor
      : lastFact && 'personaId' in lastFact && lastFact.personaId
        ? lastFact.personaId
        : 'host_verified'
  if (!ctx.confirmed.some(f => f.findingId === findingId)) {
    ctx.confirmed.push({
      findingId,
      assetId: asset.assetId,
      invariantKind,
      principalId,
      draftId: `verify_finding:${verdict.oracleId}`,
      summary: args.title?.trim() || verdict.reason,
      terminal: {
        origin,
        method,
        path,
        impactTier: MUTATING_METHODS.has(method) ? 'privileged_state_mutation' : 'read_disclosure',
      },
      verifierReason: verdict.reason,
    })
  }
  ctx.confirmedEndpoints?.record({
    findingId,
    origin,
    method,
    path,
    oracleId: verdict.oracleId,
    vulnClass: verdict.vulnClass,
    invariantKind,
    source: 'verify_chain',
  })
  ctx.bus.publish({
    kind: 'invariant_falsified',
    assetId: asset.assetId,
    invariantKind,
    principalId,
    findingId,
    draftId: `verify_finding:${verdict.oracleId}`,
    summary: verdict.reason,
  })
  return { findingId, origin, method, path }
}

function buildPersonasMap(ctx: Option7ToolContext): ReadonlyMap<string, ResolvedPersona> {
  if (ctx.deps.personas) return ctx.deps.personas
  const map = new Map<string, ResolvedPersona>()
  for (const p of ctx.deps.principals) {
    if (isAnonPrincipal(p.id.toLowerCase())) continue
    map.set(p.id, {
      handle: p.id,
      tenantRef: p.tenantId,
      privilege: p.privilegeTier === 'high' ? 'owner' : 'member',
      roleLabel: p.role,
      authKind: 'bearer',
    } as ResolvedPersona)
  }
  return map
}

export async function executeVerifyFindingAction(
  ctx: Option7ToolContext,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'verify_finding' }>,
): Promise<string> {
  const { tool: _tool, callId: _callId, reproducer, ...rest } = action
  // Mode C `{ captureId }` steps fork to concrete requests BEFORE custody / kernel see the reproducer.
  const steps = reproducer
    ? resolveReproducerCaptureSteps(reproducer, capturedForkSources(ctx))
    : null
  if (steps && !steps.ok)
    return toolErrorSummary('verify_finding', steps.errorCode, steps.message, FORK_HINT)
  const vfArgs: VerifyFindingArgs = { ...rest, ...(steps ? { reproducer: steps.steps } : {}) }
  const verdict = ctx.deps.verifyFinding
    ? await ctx.deps.verifyFinding(vfArgs)
    : await executeVerifyFinding(vfArgs, {
        factLog: ctx.factLog,
        personas: buildPersonasMap(ctx),
        runId: ctx.deps.runId,
        repoRoot: ctx.deps.repoDir ?? null,
        resolveScriptRun: id => ctx.scriptRunExchanges.get(id),
        transport: async req => {
          const res = await ctx.deps.transport({
            origin: req.origin,
            method: req.method,
            path: req.path,
            headers: req.headers,
            ...(req.body !== undefined ? { body: req.body } : {}),
            principalId: req.principalId,
          })
          return {
            exchangeId: res.exchangeId,
            status: res.status,
            headers: res.headers ?? {},
            bodyText: res.bodyText ?? '',
          }
        },
        emit: ev => ctx.deps.onEvent?.(ev.type, ev.type, { ...ev }),
      })
  if (verdict.verified) {
    const rec = recordConfirmedVerifyFinding(ctx, asset, vfArgs, verdict)
    return outcomeSummary({
      tool: 'verify_finding',
      verified: true,
      confirmed: verdict.verified,
      mode: verdict.mode,
      oracleId: verdict.oracleId,
      vulnClass: verdict.vulnClass,
      reason: verdict.reason,
      roundsConfirmed: verdict.roundsConfirmed,
      findingId: rec.findingId,
      origin: rec.origin,
      method: rec.method,
      path: rec.path,
      exchangeIds: verdict.exchangeIds,
    })
  }
  return outcomeSummary({
    tool: 'verify_finding',
    verified: false,
    confirmed: false,
    mode: verdict.mode,
    failureCode: verdict.failureCode,
    rejectedBy: verdict.rejectedBy,
    offendingKey: verdict.offendingKey,
    responsePreview:
      typeof verdict.responsePreview === 'string'
        ? verdict.responsePreview.slice(0, OPTION7_REJECT_PREVIEW_CHARS)
        : verdict.responsePreview,
    nextHint: verdict.nextHint,
    round: verdict.round,
  })
}

export async function executeRaceBurst(
  ctx: Option7ToolContext,
  branchId: string,
  asset: CrownJewelAsset,
  action: Extract<InvestigatorAction, { tool: 'race_burst' }>,
): Promise<string> {
  const principalId = typeof action.principalId === 'string' ? action.principalId.trim() : ''
  if (!principalId)
    return toolErrorSummary(
      'race_burst',
      'MISSING_PRINCIPAL',
      'race_burst requires principalId',
      'Specify an allowed principalId.',
    )
  const rawUrl = typeof action.url === 'string' ? action.url.trim() : ''
  if (!rawUrl || hasControlOrSpace(rawUrl))
    return toolErrorSummary(
      'race_burst',
      'MALFORMED_PATH',
      `invalid url: ${summarizeText(rawUrl)}`,
      'Pass a valid http(s) URL.',
    )
  let target: URL
  try {
    target = new URL(rawUrl)
  } catch {
    return toolErrorSummary(
      'race_burst',
      'MALFORMED_PATH',
      `unparseable url: ${summarizeText(rawUrl)}`,
      'Pass a valid http(s) URL.',
    )
  }
  const origin = target.origin.toLowerCase()
  const originDenied = checkAllowedOrigin(ctx, 'race_burst', origin)
  if (originDenied !== null) return originDenied
  const method =
    (typeof action.method === 'string' ? action.method : 'POST').trim().toUpperCase() || 'POST'
  const pathTemplate = normalizePathTemplate(target.pathname)
  const resourceId = `race:${origin} ${method} ${pathTemplate}`
  assertPrincipalAllowed(principalId, ctx.principalPolicy(), { origin, routeKey: resourceId })
  const capabilityId = normalizeCapabilityId(action.capabilityId)
  if (capabilityId === undefined) assertPersonaOriginScope(ctx, principalId, origin)
  const body = Array.isArray(action.duplicateKeyEntries)
    ? buildDuplicateKeyJsonBody(action.duplicateKeyEntries)
    : typeof action.body === 'string'
      ? action.body
      : undefined
  const headers = withCapabilityHeaders(ctx, action.headers, capabilityId)
  const path = `${target.pathname}${target.search}`
  const sub = substituteRequestCapabilities(ctx.grid, { path, headers, body })
  if (!sub.ok)
    return toolErrorSummary(
      'race_burst',
      'UNKNOWN_CAPABILITY',
      `unknown handles: ${sub.unknownHandles.join(', ')}`,
      'Only embed minted cap:cap<N> handles.',
    )
  const lease = ctx.ledger.acquireResourceLease(branchId, resourceId, {
    ttlMs: LEASE_TTL_MS,
    nowMs: ctx.now(),
  })
  if (!lease.acquired)
    return outcomeSummary({
      ok: false,
      errorCode: 'RESOURCE_LEASE_HELD',
      resourceId,
      reason: lease.reason,
    })
  ctx.ledger.registerResource({
    investigatorId: branchId,
    resourceType: 'race_burst_target',
    resourceId,
    origin,
    createdAt: ctx.now(),
  })
  try {
    const requestedCount = action.count ?? 4
    const count = Math.min(
      20,
      Math.max(2, Math.floor(Number.isFinite(requestedCount) ? requestedCount : 4)),
    )
    const race = ctx.deps.raceTransport ?? fanOutRace(ctx.deps.transport)
    const sentAtMs = Date.now()
    const responses = await race({
      origin: target.origin,
      method,
      path: sub.path,
      headers: sub.headers,
      ...(sub.body !== undefined ? { body: sub.body } : {}),
      principalId,
      ...(capabilityId !== undefined ? { capabilityId } : {}),
      count,
      ...(ctx.deps.raceTimeoutMs !== undefined ? { timeoutMs: ctx.deps.raceTimeoutMs } : {}),
    })
    ctx.counts.raceBurstsExecuted += 1
    const statusCounts: Record<string, number> = {}
    for (const r of responses)
      statusCounts[String(r.status)] = (statusCounts[String(r.status)] ?? 0) + 1
    const successes = responses.filter(r => r.status >= 200 && r.status < 300)
    if (MUTATING_METHODS.has(method) && successes.length > 0) ctx.invalidateOriginGets(origin)
    const exchangeIds = responses.map(r => {
      const exId = ctx.recordExchange({
        origin,
        method,
        path,
        status: r.status,
        headers: { ...headers },
        ...(body !== undefined ? { body } : {}),
        principalId,
        isRaceBurst: true,
        ...(r.exchangeId ? { hostExchangeId: r.exchangeId } : {}),
      })
      if (!ctx.factLog.getExchange(exId)) {
        ctx.factLog.recordExchange({
          exchangeId: exId,
          origin,
          method,
          pathAndQuery: sub.path,
          status: r.status,
          requestHeaders: { ...sub.headers },
          rawRequestBody: sub.body ?? null,
          responseHeaders: r.headers ?? {},
          rawResponseBody: r.bodyText ?? null,
          actor: isAnonPrincipal(principalId.toLowerCase()) ? null : principalId,
          sessionRole: 'probe',
          durationMs: r.durationMs,
          ...liveExchangeWallClock({ sentAtMs, durationMs: r.durationMs }),
        })
      }
      return exId
    })
    const anomalyDetected = MUTATING_METHODS.has(method) && successes.length >= 2
    if (anomalyDetected) {
      ctx.bus.publish({
        kind: 'race_anomaly',
        assetId: asset.assetId,
        origin,
        method,
        pathTemplate,
        successCount: successes.length,
        totalSockets: responses.length,
        duplicateKeyUsed: Array.isArray(action.duplicateKeyEntries),
      })
    }
    return outcomeSummary({
      raceBurst: true,
      count: responses.length,
      successCount: successes.length,
      anomalyDetected,
      statusCounts,
      exchangeIds,
      wireSent: true,
    })
  } finally {
    ctx.ledger.releaseResourceLease(branchId, resourceId)
    ctx.ledger.unregisterResource(branchId, resourceId)
  }
}

function evalJsonPath(
  root: unknown,
  path: string,
): { ok: boolean; found: boolean; value?: unknown } {
  const p = path.trim()
  if (!p.startsWith('$')) return { ok: false, found: false }
  let cur: unknown = root
  let consumed = 1
  for (const m of p.slice(1).matchAll(/\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\[['"]([^'"\]]*)['"]\]/g)) {
    if (m.index !== consumed - 1) return { ok: false, found: false }
    consumed += m[0].length
    if (m[2] !== undefined) {
      if (!Array.isArray(cur) || Number(m[2]) >= cur.length) return { ok: true, found: false }
      cur = cur[Number(m[2])]
      continue
    }
    const key = m[1] ?? m[3] ?? ''
    if (!isPlainRecord(cur) || !Object.hasOwn(cur, key)) return { ok: true, found: false }
    cur = cur[key]
  }
  return consumed === p.length ? { ok: true, found: true, value: cur } : { ok: false, found: false }
}

const pageText = (
  text: string,
  action: Readonly<Record<string, unknown>>,
): Record<string, unknown> => {
  const num = (v: unknown, d: number): number =>
    typeof v === 'number' && Number.isFinite(v) ? Math.floor(v) : d
  const offset = Math.min(Math.max(0, num(action.offset, 0)), text.length)
  const limit = Math.min(Math.max(1, num(action.limit, BODY_PREVIEW_CHARS)), INSPECT_PAGE_MAX_CHARS)
  const slice = text.slice(offset, offset + limit)
  return {
    totalChars: text.length,
    offset,
    returnedChars: slice.length,
    ...(offset + slice.length < text.length ? { nextOffset: offset + slice.length } : {}),
    text: slice,
  }
}

/** A durably recorded exchange whose body the in-memory inspect ring no longer holds (already redacted). */
export type SpilledInspectExchange = Pick<BrokerExchangeRecord, 'method' | 'path' | 'origin'> & {
  readonly status: number | null
  readonly principalId: string
  readonly responseHeaders: Record<string, string>
  readonly body: string
}

/** `inspect_exchange`: the body ring, else (evicted / REPL / reproducer ids) the run's durable exchange record. */
export function executeInspectExchange(
  ctx: Option7ToolContext,
  action: Readonly<Record<string, unknown>>,
  parseJson: (
    body: string,
    headers: Readonly<Record<string, string>> | undefined,
    origin: string,
  ) => unknown,
  spill: (exchangeId: string) => SpilledInspectExchange | undefined = () => undefined,
): string {
  const raw = typeof action.exchangeId === 'string' ? action.exchangeId.trim() : ''
  const ex = raw
    ? ctx.exchanges.find(e => e.exchangeId === raw || e.hostExchangeId === raw)
    : undefined
  const ringBody = ex ? INSPECT_BODIES.get(ctx.exchanges)?.get(ex.exchangeId) : undefined
  const spilled = raw && ringBody === undefined ? spill(ex?.hostExchangeId ?? raw) : undefined
  if (!ex && !spilled) {
    return toolErrorSummary(
      'inspect_exchange',
      'UNKNOWN_EXCHANGE_ID',
      `inspect_exchange: unknown exchangeId '${raw}'`,
      `Cite a hostExchangeId recorded in this run (recent: ${ctx.exchanges
        .slice(-8)
        .map(e => e.exchangeId)
        .join(', ')}).`,
    )
  }
  const body = ringBody ?? spilled?.body
  const exchangeId = ex?.exchangeId ?? raw
  if (body === undefined) {
    return toolErrorSummary(
      'inspect_exchange',
      'BODY_NOT_CAPTURED',
      `inspect_exchange: no response body captured for ${exchangeId}`,
      'Re-send via http_send to capture and inspect the response body.',
      { exchangeId },
    )
  }
  const view = ex ? { ...ex, principalId: ex.personaId ?? 'anon' } : spilled!
  const meta = {
    ok: true,
    tool: 'inspect_exchange',
    exchangeId,
    method: view.method,
    path: view.path,
    status: view.status,
    principalId: view.principalId,
    wireSent: false,
    ...(spilled ? { source: 'run_exchange_record' } : {}),
  }
  const jsonPath = typeof action.jsonPath === 'string' ? action.jsonPath.trim() : ''
  if (jsonPath.length === 0) return outcomeSummary({ ...meta, ...pageText(body, action) })
  const json = parseJson(body, view.responseHeaders, view.origin)
  if (json === undefined)
    return toolErrorSummary(
      'inspect_exchange',
      'BODY_NOT_JSON',
      `${exchangeId} body is not JSON`,
      'Omit jsonPath and page with offset/limit.',
    )
  const hit = evalJsonPath(json, jsonPath)
  if (!hit.ok)
    return toolErrorSummary(
      'inspect_exchange',
      'INVALID_JSON_PATH',
      `unsupported jsonPath '${jsonPath.slice(0, 120)}'`,
      'Use $-rooted dot/bracket paths.',
    )
  const valueType = !hit.found
    ? 'missing'
    : hit.value === null
      ? 'null'
      : Array.isArray(hit.value)
        ? 'array'
        : typeof hit.value
  return outcomeSummary({
    ...meta,
    jsonPath,
    found: hit.found,
    valueType,
    ...(hit.found
      ? pageText(
          typeof hit.value === 'string' ? hit.value : (JSON.stringify(hit.value) ?? 'null'),
          action,
        )
      : {}),
  })
}

export type DiscoveredCapabilityKind =
  | 'bearer'
  | 'cookie'
  | 'api_key'
  | 'header'
  | 'signing_key'
  | 'signed_url'
  | 'job_handle'
export type DiscoveredCapabilityPassIn = 'headers' | 'url' | 'hmac_sign'
export interface DiscoveredCapabilitySummary {
  readonly handle: string
  readonly kind: DiscoveredCapabilityKind
  readonly passIn: DiscoveredCapabilityPassIn
  readonly headerName?: string
  readonly source?: string
  readonly usageHint: string
}

const normalizeSourceLeafKey = (source?: string): string => {
  const beforeQuery = source ? (source.split('?')[0] ?? '') : ''
  const leaf = beforeQuery.includes('.')
    ? beforeQuery.slice(beforeQuery.lastIndexOf('.') + 1)
    : beforeQuery.includes(':')
      ? beforeQuery.slice(beforeQuery.lastIndexOf(':') + 1)
      : beforeQuery
  let out = ''
  for (const ch of leaf.toLowerCase()) if (ch !== '_' && ch !== '-') out += ch
  return out
}

export function buildDiscoveredCapabilities(
  mintedIds: readonly string[],
  getCapability: (id: string) => { readonly kind: string } | undefined,
  vault: ReadonlyMap<string, { readonly transport: GridCapabilityTransport }>,
  nodes: ReadonlyArray<{ readonly capabilityId: string; readonly sourceSelector?: string }>,
): DiscoveredCapabilitySummary[] {
  const out: DiscoveredCapabilitySummary[] = []
  for (const id of mintedIds) {
    const cap = getCapability(id),
      rec = vault.get(id)
    if (!cap || !rec) continue
    const handle = `cap:${id}`,
      source = nodes.find(n => n.capabilityId === id)?.sourceSelector,
      leaf = normalizeSourceLeafKey(source),
      src = source ? { source } : {}
    if (cap.kind === 'signing_key') {
      out.push({
        handle,
        kind: 'signing_key',
        passIn: 'hmac_sign',
        ...src,
        usageHint: `Call hmac_sign({"capabilityId":"${id}","message":<payload>}).`,
      })
    } else if (rec.transport.kind === 'signing_key') {
      const isSignedUrl =
        source?.includes('?') === true || source === 'header:location' || SIGNED_URL_KEYS.has(leaf)
      const isJob = !isSignedUrl && JOB_HANDLE_KEYS.has(leaf)
      out.push({
        handle,
        kind: isJob ? 'job_handle' : 'signed_url',
        passIn: 'url',
        ...src,
        usageHint: `Use ${handle} in the URL path/query via http_send.`,
      })
    } else if (rec.transport.kind === 'bearer') {
      out.push({
        handle,
        kind: 'bearer',
        passIn: 'headers',
        headerName: 'Authorization',
        ...src,
        usageHint: `Pass capabilityId="${id}" in http_send.`,
      })
    } else if (rec.transport.kind === 'cookie') {
      out.push({
        handle,
        kind: 'cookie',
        passIn: 'headers',
        headerName: 'Cookie',
        ...src,
        usageHint: `Authenticate via principalId and cite this hostExchangeId in verify_finding.`,
      })
    } else {
      const headerName = rec.transport.headerName ?? 'x-api-key'
      out.push({
        handle,
        kind: cap.kind === 'api_key' ? 'api_key' : 'header',
        passIn: 'headers',
        headerName,
        ...src,
        usageHint: `Pass capabilityId="${id}" or header ${headerName}: "${handle}" in http_send.`,
      })
    }
  }
  return out
}
