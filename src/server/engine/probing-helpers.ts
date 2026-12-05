/**
 * V9 C8 Probing Helpers — pure, deterministic primitives shared across white-box planning,
 * prompt rendering, and `verify_chain` deduplication:
 *   1. Phase-0 `runtimeServerActions` (40/42-hex `Next-Action` IDs) joining into WB-1 routes & dossiers;
 *   2. App `basePath` preservation without stripping or double-prefixing;
 *   3. Run-wide control-less `verify_chain` retry cap (shared `VerifyDedupLedger`, hop-count agnostic) + pivot guidance;
 *   4. Identical structural (route mismatch / redacted-capability) `verify_chain` rejection cap (C9-A);
 *   5. Modern-SaaS corroborated lead classification + the `verify_corroborated` reminder for live hints/nudges (C15-A).
 *
 * Strictly generic defensive QA framing; zero dynamic `RegExp`, zero prose regexes.
 */
import { createHash } from 'node:crypto'
import type { BrokerExchangeRecord, CodeAuditHypothesis, CompiledReplayDraft } from './engine-types.ts'
import { callerAuthorizationCredentialTag, SYNTHETIC_INVALID_BEARER_SENTINEL } from './broker-policy.ts'
import { isGlueOrPreflightVerifyReject, type VerifyRejectEvidence } from './confirmed-endpoint-ledger.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { extractNextActionHeader } from '../core/http/next-flight.ts'
import { decodeProtocolRequest, decodeProtocolResponse, isSemanticDenial, type DecodedResponse } from '../protocol/index.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { CodeGuidedHypothesis, VerificationHint } from './whitebox-dossiers.ts'

/** Live Next.js App Router Server Action extracted during Phase-0 client-bundle analysis. */
export interface RuntimeServerAction {
  readonly origin: string
  readonly actionId: string
  readonly exportName?: string
  readonly pagePath?: string
  readonly pageRoute?: string
}

const HEX_ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
const REPEATED_SLASH_RE = /\/{2,}/g
const HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE', 'ANY'])

/** True when `raw` is a live 40- or 42-hex Next.js Server Action hash (never a JS export name). */
export function isHexActionId(raw: string | undefined): boolean {
  return typeof raw === 'string' && HEX_ACTION_ID_RE.test(raw.trim())
}

/** Normalize an app `basePath` (e.g. `"/hub/"` -> `"/hub"`; root `"/"` or blank -> `""`). */
export function normalizeBasePath(raw: string | undefined): string {
  if (typeof raw !== 'string') return ''
  const trimmed = raw.trim()
  if (trimmed.length === 0) return ''
  const withSlash = trimmed.startsWith('/') ? trimmed : `/${trimmed}`
  const collapsed = withSlash.replace(REPEATED_SLASH_RE, '/')
  const cleaned = collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed
  return cleaned === '/' ? '' : cleaned
}

/**
 * Prefix `rawPath` with `basePath` while preserving query strings, never stripping `basePath`,
 * never double-prefixing (`/hub/hub/...`), and leaving placeholders or `action:<name>` markers intact.
 */
export function applyBasePath(basePath: string | undefined, rawPath: string): string {
  const bp = normalizeBasePath(basePath)
  if (!rawPath) return bp || '/'
  if (rawPath.startsWith('{') && !rawPath.startsWith('{/')) return rawPath
  if (rawPath.startsWith('action:') || rawPath.startsWith('/action:')) return rawPath
  if (rawPath.startsWith('http://') || rawPath.startsWith('https://')) {
    try {
      const u = new URL(rawPath)
      return `${u.origin}${applyBasePath(bp, u.pathname)}${u.search}${u.hash}`
    } catch {
      return rawPath
    }
  }
  const qIdx = rawPath.indexOf('?')
  const pathPart = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath
  const queryPart = qIdx >= 0 ? rawPath.slice(qIdx) : ''
  const withSlash = pathPart.startsWith('/') ? pathPart : `/${pathPart}`
  const collapsed = withSlash.replace(REPEATED_SLASH_RE, '/')
  const p = collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed
  if (!bp) return `${p}${queryPart}`
  if (p === bp || p.startsWith(`${bp}/`)) return `${p}${queryPart}`
  const joined = p === '/' ? bp : `${bp}${p}`
  return `${joined}${queryPart}`
}

/** Apply `basePath` to a route token (`"POST /api/users"`, `"POST https://host/api/users"`, or `"/api/users"`). */
export function applyBasePathToRouteToken(basePath: string | undefined, token: string): string {
  const bp = normalizeBasePath(basePath)
  const trimmed = token.trim()
  if (!bp || !trimmed) return trimmed
  const parts = trimmed.split(' ').filter(Boolean)
  if (parts.length >= 2 && HTTP_METHODS.has(parts[0]!.toUpperCase())) {
    const rest = parts.slice(1).join(' ')
    return `${parts[0]!.toUpperCase()} ${applyBasePath(bp, rest)}`
  }
  return applyBasePath(bp, trimmed)
}

/** Resolve the concrete page path on which a live Next.js Server Action is invoked (`POST <pagePath>`). */
export function resolveServerActionPagePath(action: Pick<RuntimeServerAction, 'pagePath' | 'pageRoute'>): string {
  const raw = (action.pagePath ?? action.pageRoute ?? '/').trim()
  if (!raw) return '/'
  const withSlash = raw.startsWith('/') ? raw : `/${raw}`
  const collapsed = withSlash.replace(REPEATED_SLASH_RE, '/')
  return collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed
}

function cleanActionLookupKey(raw: string | undefined): string {
  if (typeof raw !== 'string') return ''
  let s = raw.trim()
  if (s.startsWith('/')) s = s.slice(1)
  if (s.toLowerCase().startsWith('action:')) s = s.slice('action:'.length)
  return s.trim().toLowerCase()
}

/** Match an export name or action hash against Phase-0 `runtimeServerActions`, preferring the app's bound origins. */
export function matchRuntimeServerAction(
  exportOrId: string | undefined,
  actions: readonly RuntimeServerAction[] | undefined,
  preferredOrigins?: readonly string[],
): RuntimeServerAction | undefined {
  const needle = cleanActionLookupKey(exportOrId)
  if (!needle || !actions || actions.length === 0) return undefined
  const pref = new Set((preferredOrigins ?? []).map(o => o.trim().toLowerCase()).filter(Boolean))
  const candidates = actions.filter(a => {
    if (!isHexActionId(a.actionId)) return false
    const idMatch = a.actionId.trim().toLowerCase() === needle
    const nameMatch = typeof a.exportName === 'string' && a.exportName.trim().toLowerCase() === needle
    return idMatch || nameMatch
  })
  if (candidates.length === 0) return undefined
  candidates.sort((a, b) => {
    const aPref = pref.has(a.origin.trim().toLowerCase()) ? 1 : 0
    const bPref = pref.has(b.origin.trim().toLowerCase()) ? 1 : 0
    if (bPref !== aPref) return bPref - aPref
    const aHasPage = Boolean((a.pagePath ?? a.pageRoute ?? '').trim()) ? 1 : 0
    const bHasPage = Boolean((b.pagePath ?? b.pageRoute ?? '').trim()) ? 1 : 0
    return bHasPage - aHasPage
  })
  return candidates[0]
}

/** Build a Server Action `VerificationHint` carrying the exact 40-hex `Next-Action` header when matched. */
export function buildServerActionVerificationHint(
  exportName: string,
  matched: RuntimeServerAction | undefined,
  baseHint?: VerificationHint,
): VerificationHint {
  if (!matched || !isHexActionId(matched.actionId)) {
    return baseHint ?? { requiredHeaders: ['Next-Action'], actionId: exportName }
  }
  const actionId = matched.actionId.trim().toLowerCase()
  const pagePath = resolveServerActionPagePath(matched)
  const label = matched.exportName?.trim() || exportName
  const lead = `POST ${pagePath} with header Next-Action: ${actionId} (40-hex hash for '${label}', NEVER the JS export name), Accept: text/x-component, Content-Type: text/plain;charset=UTF-8, and a JSON-array body of positional args ([] for 0-arg; never a {} object).`
  const controlVsVariant = baseHint?.controlVsVariant && !baseHint.controlVsVariant.includes(actionId)
    ? `${lead} ${baseHint.controlVsVariant}`.slice(0, 380)
    : lead
  return {
    ...(baseHint ?? {}),
    requiredHeaders: [`Next-Action: ${actionId}`, 'Accept: text/x-component', 'Content-Type: text/plain;charset=UTF-8'],
    actionId,
    controlVsVariant,
    inspectSignal: baseHint?.inspectSignal ?? 'Check whether the action executes (2xx + persisted side effect) where guarded siblings are denied.',
  }
}

function extractActionCandidateFromHypothesis(h: CodeAuditHypothesis): string | undefined {
  const guided = h as Partial<CodeGuidedHypothesis>
  if (guided.verificationHint?.actionId) return guided.verificationHint.actionId
  if (h.pathTemplate && (h.pathTemplate.startsWith('action:') || h.pathTemplate.startsWith('/action:'))) return h.pathTemplate
  if (h.routeOrAction) {
    const idx = h.routeOrAction.toLowerCase().indexOf('action:')
    if (idx >= 0) {
      const tail = h.routeOrAction.slice(idx + 'action:'.length).trim()
      const end = tail.search(/[\s),;]/u)
      const token = end >= 0 ? tail.slice(0, end) : tail
      if (token) return token
    }
  }
  return undefined
}

/** Join Phase-0 `runtimeServerActions` 40-hex IDs + page paths into any matching Server Action hypotheses. */
export function enrichHypothesesWithServerActions<T extends CodeAuditHypothesis>(
  hypotheses: readonly T[],
  actions: readonly RuntimeServerAction[] | undefined,
): T[] {
  if (!actions || actions.length === 0) return [...hypotheses]
  return hypotheses.map(h => {
    const candidate = extractActionCandidateFromHypothesis(h)
    if (!candidate) return h
    const matched = matchRuntimeServerAction(candidate, actions, h.origin ? [h.origin] : undefined)
    if (!matched) return h
    const pagePath = resolveServerActionPagePath(matched)
    const exportName = matched.exportName?.trim() || (isHexActionId(candidate) ? matched.actionId.toLowerCase() : cleanActionLookupKey(candidate))
    const guided = h as Partial<CodeGuidedHypothesis>
    const verificationHint = buildServerActionVerificationHint(exportName, matched, guided.verificationHint)
    const needsPagePath = !h.pathTemplate || h.pathTemplate.startsWith('action:') || h.pathTemplate.startsWith('/action:')
    const pathTemplate = needsPagePath ? pagePath : h.pathTemplate
    const routeOrAction = `POST ${pathTemplate} (Next-Action: ${matched.actionId.trim().toLowerCase()} -> ${exportName})`
    const origin = h.origin || matched.origin.trim().toLowerCase()
    return {
      ...h,
      ...(origin ? { origin } : {}),
      method: 'POST',
      pathTemplate,
      routeOrAction,
      verificationHint,
    }
  })
}

/** Read Phase-0 `next_server_actions` note facts persisted by `NextServerActionLedger.flush` from storage. */
export function loadRuntimeServerActionsFromStorage(
  storage: {
    listFacts?: (runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }) => ReadonlyArray<{
      id: string; kind: string; origin?: string | null; data?: Record<string, unknown> | null; tainted?: boolean
    }>
  },
  runId: string,
): RuntimeServerAction[] {
  const out: RuntimeServerAction[] = []
  const seen = new Set<string>()
  try {
    const facts = storage.listFacts?.(runId, { includeTainted: false, kind: 'note', limit: 200 }) ?? []
    for (const fact of facts) {
      if (fact.tainted) continue
      const data = fact.data && typeof fact.data === 'object' ? fact.data : null
      if (!data || data.subkind !== 'next_server_actions' || !Array.isArray(data.actions)) continue
      const fallbackOrigin = typeof data.origin === 'string' && data.origin.trim() ? data.origin.trim() : (typeof fact.origin === 'string' ? fact.origin.trim() : '')
      for (const raw of data.actions) {
        if (!raw || typeof raw !== 'object') continue
        const rec = raw as Record<string, unknown>
        const actionId = typeof rec.actionId === 'string' ? rec.actionId.trim().toLowerCase() : ''
        if (!isHexActionId(actionId)) continue
        const origin = (typeof rec.origin === 'string' && rec.origin.trim() ? rec.origin.trim() : fallbackOrigin).toLowerCase()
        if (!origin) continue
        const key = `${origin}|${actionId}`
        if (seen.has(key)) continue
        seen.add(key)
        const exportName = typeof rec.exportName === 'string' && rec.exportName.trim() ? rec.exportName.trim() : undefined
        const pagePath = typeof rec.pagePath === 'string' && rec.pagePath.trim() ? rec.pagePath.trim()
          : (typeof rec.pageRoute === 'string' && rec.pageRoute.trim() ? rec.pageRoute.trim() : undefined)
        out.push({ origin, actionId, ...(exportName ? { exportName } : {}), ...(pagePath ? { pagePath } : {}) })
      }
    }
  } catch { /* Phase-0 facts are additive */ }
  return out
}

const isAnonPersona = (p: string | undefined): boolean => {
  const s = (p ?? '').trim().toLowerCase()
  return s.length === 0 || s === 'anon' || s === 'anonymous'
}

export type CorroboratedLeadKind = 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'
export type CorroboratedLeadView = Partial<Pick<CodeAuditHypothesis, 'origin' | 'sinkKind' | 'authCheck' | 'file' | 'pathTemplate' | 'summary' | 'detail'>>
  & Partial<Pick<CodeGuidedHypothesis, 'anomalyKind' | 'evidenceSource' | 'advisoryId' | 'packageName' | 'verificationHint'>>
  & { readonly title?: string; readonly evidence?: string }

function hasXffHeaderHint(hint: VerificationHint | undefined): boolean {
  if (!hint?.requiredHeaders) return false
  return hint.requiredHeaders.some(raw => typeof raw === 'string' && raw.toLowerCase().includes('x-forwarded-for'))
}

function proseIndicatesXffRateLimitBypass(prose: string): boolean {
  if (prose.length === 0) return false
  if (prose.includes('xff_ratelimit_bypass') || prose.includes('trust_proxy_rate_limit_bypass')) return true
  const hasRateLimit = prose.includes('rate limit') || prose.includes('rate-limit') || prose.includes('ratelimit')
    || prose.includes('rate_limit') || prose.includes('429') || prose.includes('throttl')
  if (!hasRateLimit) return false
  return prose.includes('x-forwarded-for') || prose.includes('x_forwarded_for') || prose.includes('forwarded-for')
    || prose.includes('forwarded_for') || prose.includes('trust proxy') || prose.includes('trust_proxy')
    || prose.includes('trust-proxy') || prose.includes('trusted_proxy_hop_count') || prose.includes('xff')
}

/** C14-A/C15-A/CA-W2: which modern-SaaS corroborated oracle (confirmed ONLY by `verify_corroborated`) a dossier lead maps to. */
export function hasCorroboratedModernSaasLead(h: CorroboratedLeadView): CorroboratedLeadKind | null {
  if (h.evidenceSource === 'sca_config') return 'sca_corroborated_cve'
  const sink = typeof h.sinkKind === 'string' ? h.sinkKind.toLowerCase() : ''
  const auth = typeof h.authCheck === 'string' ? h.authCheck.toLowerCase() : ''
  const anomaly = typeof h.anomalyKind === 'string' ? h.anomalyKind.toLowerCase() : ''
  if (sink.includes('signed_url') || sink.includes('presign') || anomaly.includes('signed_url') || (anomaly === 'unbounded_upload' && auth.includes('content_length_range'))) return 'signed_url_upload_policy'
  if (anomaly === 'missing_rate_limit_vs_siblings') return null
  if (
    sink.includes('rate_limit')
    || auth.includes('forwarded_for')
    || auth.includes('x-forwarded-for')
    || auth.includes('trust_proxy')
    || auth.includes('trusted_proxy_hop_count')
    || anomaly === 'trust_proxy_rate_limit_bypass'
    || anomaly === 'xff_ratelimit_bypass'
    || anomaly === 'xff_keyed_rate_limiter'
    || anomaly.includes('forwarded_for')
    || anomaly.includes('trust_proxy')
    || anomaly.includes('trusted_proxy_hop_count')
    || anomaly.includes('xff')
    || hasXffHeaderHint(h.verificationHint)
  ) return 'xff_ratelimit_bypass'
  const prose = [h.title, h.summary, h.detail, h.evidence, h.verificationHint?.controlVsVariant, h.verificationHint?.inspectSignal]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .join(' ')
    .toLowerCase()
  return proseIndicatesXffRateLimitBypass(prose) ? 'xff_ratelimit_bypass' : null
}

/** Live response statuses after which a corroborated-lead card is reminded to call `verify_corroborated`. */
const CORROBORATED_HINT_STATUSES: ReadonlySet<number> = new Set([200, 201, 400, 422, 429])

/**
 * C15-A / CA-W1: concise `verify_corroborated` reminder carrying concrete `(advisoryId, packageName)` pairs for
 * `sca_config` leads plus exact example calls for `signed_url_upload_policy` and `xff_ratelimit_bypass` leads
 * (restricted to leads on `origin` when given; leads without an origin always match). With `status`, only fires for
 * live statuses that can complete a corroboration recipe. `undefined` when no corroborated lead applies.
 */
export type HeaderPresenceLeadView = Partial<Pick<CodeAuditHypothesis, 'origin' | 'method' | 'pathTemplate' | 'authCheck' | 'sinkKind' | 'summary' | 'detail'>>
  & Partial<Pick<CodeGuidedHypothesis, 'anomalyKind' | 'authStrength'>>

/** True when a dossier lead indicates a header-presence-only, weak-guard, or missing-gateway auth boundary. */
export function isHeaderPresenceOrGatewayHypothesis(h: HeaderPresenceLeadView): boolean {
  if (h.anomalyKind === 'missing_gateway_vs_siblings' || h.anomalyKind === 'weak_guard_vs_siblings' || h.authStrength === 'header_presence_only') return true
  const auth = typeof h.authCheck === 'string' ? h.authCheck.toLowerCase() : ''
  if (auth.includes('header_presence_only') || auth.includes('missing_gateway_vs_siblings') || auth.includes('weak_guard_vs_siblings')) return true
  const detail = typeof h.detail === 'string' ? h.detail.toLowerCase() : ''
  if (detail.includes('header_presence_only') || detail.includes('missing_gateway_vs_siblings') || detail.includes('weak_guard_vs_siblings')) return true
  const summary = typeof h.summary === 'string' ? h.summary.toLowerCase() : ''
  return summary.includes('header_presence_only') || summary.includes('missing_gateway_vs_siblings') || summary.includes('weak_guard_vs_siblings')
}

const RATE_LIMIT_RESPONSE_HEADER_NAMES: ReadonlySet<string> = new Set([
  'ratelimit', 'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset', 'ratelimit-policy',
  'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'retry-after',
])
const MAX_RATE_LIMIT_HEADER_VALUE_CHARS = 160
const MAX_TRACKED_RATE_LIMITED_ROUTES = 512
const RATE_LIMITED_ROUTES_BY_GRID = new WeakMap<object, Set<string>>()

/** Extract allowlisted rate-limit and `Retry-After` response headers (lowercase keys) for `http_send` summaries. */
export function extractRateLimitResponseHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Readonly<Record<string, string>> | undefined {
  if (!headers) return undefined
  const out: Record<string, string> = {}
  let found = false
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = rawKey.trim().toLowerCase()
    if (!RATE_LIMIT_RESPONSE_HEADER_NAMES.has(key) || typeof rawVal !== 'string') continue
    const val = rawVal.trim().slice(0, MAX_RATE_LIMIT_HEADER_VALUE_CHARS)
    if (val.length === 0) continue
    out[key] = val
    found = true
  }
  return found ? out : undefined
}

/** Record that `routeKey` returned rate-limit headers or HTTP 429 on this run's grid (bounds memory per grid). */
export function markRateLimitedRoute(grid: object, routeKey: string): void {
  let set = RATE_LIMITED_ROUTES_BY_GRID.get(grid)
  if (!set) { set = new Set(); RATE_LIMITED_ROUTES_BY_GRID.set(grid, set) }
  if (set.has(routeKey) || set.size >= MAX_TRACKED_RATE_LIMITED_ROUTES) return
  set.add(routeKey)
}

function isRateLimitedRoute(grid: object, routeKey: string): boolean {
  return RATE_LIMITED_ROUTES_BY_GRID.get(grid)?.has(routeKey) === true
}

function normalizeXffHeaderValue(headers: Readonly<Record<string, string>> | undefined): string {
  if (!headers) return ''
  const parts: string[] = []
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    if (rawKey.trim().toLowerCase() !== 'x-forwarded-for' || typeof rawVal !== 'string') continue
    for (const seg of rawVal.split(',')) {
      const cleaned = seg.trim().toLowerCase()
      if (cleaned.length > 0) parts.push(cleaned)
    }
  }
  return parts.join(',')
}

function isSimpleIpListText(text: string): boolean {
  if (text.length === 0 || text.length > 48) return false
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i)
    const ok = (code >= 48 && code <= 57) || (code >= 97 && code <= 102) || code === 46 || code === 58 || code === 44
    if (!ok) return false
  }
  return true
}

function isWebhookSignatureHeaderName(lowerName: string): boolean {
  if (lowerName === 'signature') return true
  return lowerName.endsWith('-signature') || lowerName.endsWith('-signature-256') || lowerName.endsWith('-signature-512')
    || lowerName.endsWith('-signature-sha256') || lowerName.endsWith('-signature-sha512')
    || lowerName.endsWith('-hmac') || lowerName.endsWith('-hmac-sha256') || lowerName.endsWith('-hmac-sha512')
}

function hasExplicitXffHeader(headers: Readonly<Record<string, string>> | undefined): boolean {
  return normalizeXffHeaderValue(headers).length > 0
}

/**
 * Advisory probe-cache bypass for `http_send`: a rate-limited route never reports a negative-knowledge hit (its
 * denials are throttling, not policy), and an explicit `X-Forwarded-For` probe never reports a read-dedup hit.
 */
export function shouldBypassProbeCaches(
  grid: object,
  routeKey: string,
  headers: Readonly<Record<string, string>> | undefined,
): { readonly skipNegativeCache: boolean; readonly skipGetDedup: boolean } {
  const rateLimited = isRateLimitedRoute(grid, routeKey)
  return { skipNegativeCache: rateLimited, skipGetDedup: rateLimited || hasExplicitXffHeader(headers) }
}

/**
 * CA-W2: credential-key suffix for caller-set probe-variant headers (`X-Forwarded-For` and webhook signature headers
 * such as `Stripe-Signature`, `X-Hub-Signature-256`, `X-Signature`). Distinct values produce distinct keys so a prior
 * 401 never suppresses subsequent XFF or webhook-signature probes; signature values are SHA-256 digested (never logged).
 */
export function callerProbeVariantCredentialTag(headers: Readonly<Record<string, string>> | undefined): string {
  if (!headers) return ''
  let tag = ''
  const xff = normalizeXffHeaderValue(headers)
  if (xff.length > 0) {
    tag += isSimpleIpListText(xff) ? `+xff:${xff}` : `+xff:${createHash('sha256').update(xff).digest('hex').slice(0, 12)}`
  }
  const sigEntries: Array<readonly [string, string]> = []
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const lower = rawKey.trim().toLowerCase()
    if (!isWebhookSignatureHeaderName(lower) || typeof rawVal !== 'string') continue
    const val = rawVal.trim()
    if (val.length === 0) continue
    sigEntries.push([lower, val])
  }
  if (sigEntries.length > 0) {
    sigEntries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    const names = [...new Set(sigEntries.map(([k]) => k))].slice(0, 3).join(',')
    const digest = createHash('sha256').update(sigEntries.map(([k, v]) => `${k}=${v}`).join('\n')).digest('hex').slice(0, 12)
    tag += `+sig:${names}:${digest}`
  }
  return tag
}

const NEXT_ACTION_RESPONSE_HEADER_ALLOWLIST: ReadonlySet<string> = new Set(['content-type', 'x-action-redirect', 'location', 'x-nextjs-redirect'])
export const MAX_NEXT_ACTION_RESPONSE_BODY_CHARS = 4096
/** Classification-only capture for `Next-Action` exchanges: allowlisted response headers + a capped, redacted body; `{}` otherwise (zero bloat). */
export function extractNextActionResponseCapture(
  reqHeaders: Readonly<Record<string, string>> | undefined, resHeaders: Readonly<Record<string, string>> | undefined, resBody: string | undefined, secrets: readonly NamedSecret[] | (() => readonly NamedSecret[]) = [],
): { responseHeaders?: Record<string, string>; responseBody?: string } {
  if (extractNextActionHeader(reqHeaders) === null) return {}
  const named = (typeof secrets === 'function' ? secrets() : secrets).filter(s => s.value.length > 0)
  const responseHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(resHeaders ?? {})) if (typeof v === 'string' && NEXT_ACTION_RESPONSE_HEADER_ALLOWLIST.has(k.trim().toLowerCase())) responseHeaders[k.trim().toLowerCase()] = redact(v.slice(0, 512), named)
  const body = typeof resBody === 'string' && resBody.length > 0 ? redact(resBody.slice(0, 4 * MAX_NEXT_ACTION_RESPONSE_BODY_CHARS), named).slice(0, MAX_NEXT_ACTION_RESPONSE_BODY_CHARS) : undefined
  return { ...(Object.keys(responseHeaders).length > 0 ? { responseHeaders } : {}), ...(body !== undefined ? { responseBody: body } : {}) }
}
