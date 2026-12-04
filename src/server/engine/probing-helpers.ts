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
import type { CodeAuditHypothesis } from './asset-triage.ts'
import { callerAuthorizationCredentialTag, SYNTHETIC_INVALID_BEARER_SENTINEL } from './broker-policy.ts'
import type { BrokerExchangeRecord, CompiledReplayDraft } from './causal-autocompiler.ts'
import { isGlueOrPreflightVerifyReject, type VerifyRejectEvidence } from './confirmed-endpoint-ledger.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { extractNextActionHeader } from '../core/http/next-flight.ts'
import { decodeProtocolRequest, decodeProtocolResponse, isSemanticDenial, type DecodedResponse } from '../protocol/index.ts'
import { redact, type NamedSecret } from '../redact.ts'
import type { CodeGuidedHypothesis, VerificationHint } from './whitebox-app-auditor.ts'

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
const MAX_TRACKED_VERIFY_REJECT_KEYS = 512

/** Maximum rejected control-less `verify_chain` attempts per terminal `(origin, method, normalizedPath)` per ENTIRE run (all waves, any hop count). */
export const MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES = 2

/** Actionable worker guidance when a control-less 200 endpoint fails at `attacker_provenance`. */
export const ATTACKER_PROVENANCE_CONTROLLESS_HINT =
  'Rejected at attacker_provenance: a credential-less 200 endpoint with no 401/403 denied control cannot be confirmed by retrying the same single-hop request. Either supply a bound 401/403 denied control (e.g., missing/invalid header 401 vs bypass 200) or pivot to another lead.'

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

/**
 * True when the compiled draft's terminal request is made without an authenticated attacker persona and no observed
 * 401/403 denied control is bound. Keyed on the terminal hop only, so padding a chain with extra (1-hop vs N-hop)
 * setup hops never re-arms a control-less retry; adding an authenticated terminal persona or a real 401/403 control does.
 */
export function isControlLessDraft(draft: CompiledReplayDraft): boolean {
  const terminalHop = draft.hops.find(h => h.exchangeId === draft.terminal.exchangeId) ?? draft.hops[draft.hops.length - 1]
  const hasAuthPersona = terminalHop !== undefined && !isAnonPersona(terminalHop.personaId)
  const hasDeniedControl = draft.control.source === 'observed'
    && (draft.control.observedStatus === 401 || draft.control.observedStatus === 403)
  return !hasAuthPersona && !hasDeniedControl
}

interface ControlLessRejectEntry { count: number; lastReason: string }
interface StructuralRejectEntry { normalizedReason: string; count: number; lastReason: string }

/**
 * C10-A: run-scoped `verify_chain` dedup state. The coordinator owns exactly one ledger per run and every Wave-1 asset
 * owner, fork, and Wave-2 continuation round shares it, so a control-less endpoint's retry budget can never reset
 * between waves, branches, or chain-length variants.
 */
export interface VerifyDedupLedger {
  readonly controlLess: Map<string, ControlLessRejectEntry>
  readonly structural: Map<string, StructuralRejectEntry>
}

export function createVerifyDedupLedger(): VerifyDedupLedger {
  return { controlLess: new Map(), structural: new Map() }
}

function normalizeOriginForKey(raw: string): string {
  const trimmed = raw.trim().toLowerCase()
  try { return new URL(trimmed).origin } catch { return trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed }
}

/** Optional obligation/oracle scope folded (hashed) into negative-cache keys so one oracle's rejects never veto another's. */
export interface VerifyDedupScope { readonly oracle?: string; readonly obligation?: string }
type DraftStep = NonNullable<CompiledReplayDraft['replaySpec']>['steps'][number]
/**
 * C2-P1: decoded logical-operation suffix (`#gql:query:OpA`, `#<Next-Action id>`, JSON-RPC method) of one hop's replay
 * step (terminal falls back to the last `probe` step), or `''` for REST/tRPC (the path already names the operation) and
 * drafts without a replay spec. Multiplexed endpoints (`POST /graphql`) are thereby keyed per operation, never per URL.
 */
function draftOperationSuffix(draft: CompiledReplayDraft, origin: string, method: string, hopId: string | undefined, terminal: boolean): string {
  const steps = (draft.replaySpec as { steps?: readonly DraftStep[] } | undefined)?.steps
  const step = Array.isArray(steps) ? steps.find(s => s.id === hopId) ?? (terminal ? [...steps].reverse().find(s => s.role === 'probe') : undefined) : undefined
  if (!step) return ''
  const r = step.request, body = r.jsonBody !== undefined ? r.jsonBody : r.textBody
  const dec = decodeProtocolRequest({ origin, method, path: r.pathAndQuery, ...(r.headers ? { headers: r.headers as Record<string, string> } : {}), ...(body !== undefined ? { body } : {}) })
  return dec.transport === 'rest' || dec.transport === 'trpc' || dec.opId.length === 0 ? '' : `#${dec.opId}`
}
function scopeSuffix(scope: VerifyDedupScope | undefined): string {
  const parts = [scope?.oracle, scope?.obligation].map(v => (typeof v === 'string' ? v.trim().toLowerCase() : ''))
  return parts.some(v => v.length > 0) ? `|ob:${createHash('sha256').update(parts.join('\u0000')).digest('hex').slice(0, 12)}` : ''
}
/** Full decoded terminal operation `(normalizedOrigin, METHOD, normalizedTerminalPath[#opId])`. */
function terminalOperationKey(draft: CompiledReplayDraft): string {
  const t = draft.terminal, method = t.method.trim().toUpperCase(), hopId = draft.hops.find(h => h.exchangeId === t.exchangeId)?.hopId ?? draft.hops.at(-1)?.hopId
  return `${normalizeOriginForKey(t.origin)}|${method}|${normalizePathTemplate(t.path)}${draftOperationSuffix(draft, t.origin, method, hopId, true)}`
}
/** Run-wide control-less key: decoded terminal operation + optional obligation/oracle hash; hop count and hop shape are ignored. */
export function controlLessVerifyKey(draft: CompiledReplayDraft, scope?: VerifyDedupScope): string {
  return `${terminalOperationKey(draft)}${scopeSuffix(scope)}`
}

/** Generic pivot guidance once the run-wide control-less budget for one terminal route is exhausted (any rejection reason). */
export const CONTROLLESS_VERIFY_BUDGET_HINT =
  'Run-wide control-less verify_chain budget exhausted for this terminal route: re-submitting it (as a 1-hop or longer chain, in any wave) cannot change the verdict. Bind a real 401/403 denied control or an authenticated attacker persona on the terminal request, or pivot to another lead.'

const capHintFor = (reason: string): string =>
  reason.toLowerCase().includes('attacker_provenance') ? ATTACKER_PROVENANCE_CONTROLLESS_HINT : CONTROLLESS_VERIFY_BUDGET_HINT

/** Check whether control-less `verify_chain` attempts on the same terminal `(origin, method, path)` hit the run-wide cap. */
export function checkControlLessVerifyCap(
  ledger: VerifyDedupLedger,
  draft: CompiledReplayDraft,
  scope?: VerifyDedupScope,
): { readonly blocked: true; readonly count: number; readonly lastReason: string; readonly hint: string }
  | { readonly blocked: false; readonly key: string; readonly controlLess: boolean } {
  const controlLess = isControlLessDraft(draft)
  const key = controlLessVerifyKey(draft, scope)
  if (!controlLess) return { blocked: false, key, controlLess: false }
  const existing = ledger.controlLess.get(key)
  if (existing && existing.count >= MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES) {
    return { blocked: true, count: existing.count, lastReason: existing.lastReason, hint: capHintFor(existing.lastReason) }
  }
  return { blocked: false, key, controlLess: true }
}

/**
 * Record one rejected control-less `verify_chain` attempt (any KERNEL semantic rejection counts toward the run-wide cap;
 * glue/preflight/decoder misses never do) and return pivot guidance: the attacker-provenance hint immediately, or the
 * generic budget hint once the cap is reached.
 */
export function recordControlLessVerifyRejection(
  ledger: VerifyDedupLedger,
  key: string,
  controlLess: boolean,
  reason: string,
  evidence?: VerifyRejectEvidence,
): { readonly count: number; readonly hint?: string } {
  if (!controlLess || isGlueOrPreflightVerifyReject({ reason, ...(evidence ? { evidence } : {}) })) return { count: 0 }
  const prev = ledger.controlLess.get(key)
  const nextCount = (prev?.count ?? 0) + 1
  if (prev || ledger.controlLess.size < MAX_TRACKED_VERIFY_REJECT_KEYS) {
    ledger.controlLess.set(key, { count: nextCount, lastReason: reason })
  }
  const provenance = reason.toLowerCase().includes('attacker_provenance')
  return provenance || nextCount >= MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES ? { count: nextCount, hint: capHintFor(reason) } : { count: nextCount }
}

/** C9-A: maximum identical structural (route/redaction-placeholder) `verify_chain` rejections per draft shape per run. */
export const MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS = 2

/** Actionable worker guidance when the same compiled draft keeps failing a deterministic structural check. */
export const STRUCTURAL_VERIFY_REJECT_HINT =
  'Rejected twice with the same deterministic structural reason (hop route/exchange mismatch or a redacted capability placeholder). Re-running the identical chain cannot change the verdict; record a different causal exchange sequence (another persona, a fresh resource, or a bound denied control) or pivot to another lead.'

const REDACTED_CAP_PLACEHOLDER_RE = /\[redacted:cap:[^\]\s]{1,256}\]/g
const QUOTED_EXCHANGE_ID_RE = /"(?:gx|ex|exch|bx)[-_][A-Za-z0-9_-]{1,128}"/g
const LONG_HEX_RUN_RE = /\b[0-9a-f]{6,}\b/gi

/**
 * Canonicalize a verifier rejection reason so per-attempt noise (re-sealed capability slot
 * suffixes like `cap_1_<6hex>`, signed exchange ids, hex nonces) never makes an identical
 * structural failure look new.
 */
export function normalizeVerifyRejectReason(reason: string): string {
  return reason
    .replace(REDACTED_CAP_PLACEHOLDER_RE, '[redacted:cap]')
    .replace(QUOTED_EXCHANGE_ID_RE, '"<exchange>"')
    .replace(LONG_HEX_RUN_RE, '<hex>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 512)
}

/** True when a rejection reason is a deterministic structural mismatch that an identical retry cannot fix. */
export function isStructuralVerifyReject(reason: string): boolean {
  const r = reason.toLowerCase()
  return r.includes('[redacted:cap:') || r.includes('disagrees with signed exchange')
}


/**
 * Draft-shape key: the decoded terminal operation plus every hop's `(method, normalizedPath[#opId])` and an optional
 * obligation/oracle hash, so two rejects on GraphQL `OpA` at `POST /graphql` never block `OpB` on the same URL.
 */
export function structuralVerifyKey(draft: CompiledReplayDraft, scope?: VerifyDedupScope): string {
  const hopShape = draft.hops.map(h => { const m = h.method.trim().toUpperCase(); return `${m} ${normalizePathTemplate(h.path)}${draftOperationSuffix(draft, h.origin, m, h.hopId, false)}` }).join('>')
  return `${terminalOperationKey(draft)}|${hopShape}${scopeSuffix(scope)}`
}

/** Check whether an identical draft shape already failed the same structural check the maximum number of times. */
export function checkStructuralVerifyRejectCap(
  ledger: VerifyDedupLedger,
  draft: CompiledReplayDraft,
  scope?: VerifyDedupScope,
): { readonly blocked: true; readonly count: number; readonly lastReason: string; readonly hint: string } | { readonly blocked: false; readonly key: string } {
  const key = structuralVerifyKey(draft, scope)
  const existing = ledger.structural.get(key)
  if (existing && existing.count >= MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS) {
    return { blocked: true, count: existing.count, lastReason: existing.lastReason, hint: STRUCTURAL_VERIFY_REJECT_HINT }
  }
  return { blocked: false, key }
}

/** Record one structural rejection; identical normalized reasons accumulate, a different reason restarts the count. */
export function recordStructuralVerifyReject(ledger: VerifyDedupLedger, key: string, reason: string, evidence?: VerifyRejectEvidence): { readonly count: number; readonly hint?: string } {
  if (!isStructuralVerifyReject(reason) || isGlueOrPreflightVerifyReject({ reason, ...(evidence ? { evidence } : {}) })) return { count: 0 }
  const normalizedReason = normalizeVerifyRejectReason(reason)
  const bucket = ledger.structural
  const prev = bucket.get(key)
  const count = prev && prev.normalizedReason === normalizedReason ? prev.count + 1 : 1
  if (prev || bucket.size < MAX_TRACKED_VERIFY_REJECT_KEYS) bucket.set(key, { normalizedReason, count, lastReason: reason })
  return count >= MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS ? { count, hint: STRUCTURAL_VERIFY_REJECT_HINT } : { count }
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
export function renderVerifyCorroboratedReminder(
  leads: readonly CorroboratedLeadView[] | undefined, opts?: { readonly origin?: string; readonly status?: number },
): string | undefined {
  if (opts?.status !== undefined && !CORROBORATED_HINT_STATUSES.has(opts.status)) return undefined
  const liveOrigin = opts?.origin ? normalizeOriginForKey(opts.origin) : undefined
  const kinds = new Set<CorroboratedLeadKind>()
  const scaPairs: Array<{ readonly advisoryId: string; readonly packageName: string }> = []
  const seenSca = new Set<string>()
  const signedUrls: Array<{ readonly handlerFile: string; readonly handlerSymbol: string }> = []
  const seenSigned = new Set<string>()
  let hasXff = false
  for (const h of leads ?? []) {
    if (liveOrigin && h.origin && normalizeOriginForKey(h.origin) !== liveOrigin) continue
    const kind = hasCorroboratedModernSaasLead(h)
    if (!kind) continue
    kinds.add(kind)
    if (kind === 'sca_corroborated_cve') {
      const advisoryId = typeof h.advisoryId === 'string' ? h.advisoryId.trim() : ''
      const packageName = typeof h.packageName === 'string' ? h.packageName.trim() : ''
      if (advisoryId || packageName) {
        const key = `${advisoryId.toLowerCase()}|${packageName.toLowerCase()}`
        if (!seenSca.has(key) && scaPairs.length < 4) {
          seenSca.add(key)
          scaPairs.push({ advisoryId: advisoryId || '<advisoryId>', packageName: packageName || '<packageName>' })
        }
      }
    } else if (kind === 'signed_url_upload_policy') {
      const handlerFile = typeof h.file === 'string' && h.file.trim() ? h.file.trim() : '<handlerFile>'
      const handlerSymbol = typeof h.pathTemplate === 'string' && h.pathTemplate.trim() ? h.pathTemplate.trim() : '<routeOrHandler>'
      const key = `${handlerFile}|${handlerSymbol}`
      if (!seenSigned.has(key) && signedUrls.length < 2) {
        seenSigned.add(key)
        signedUrls.push({ handlerFile, handlerSymbol })
      }
    } else if (kind === 'xff_ratelimit_bypass') {
      hasXff = true
    }
  }
  if (kinds.size === 0) return undefined
  const examples: string[] = []
  if (kinds.has('sca_corroborated_cve')) {
    const pairs = scaPairs.length > 0 ? scaPairs : [{ advisoryId: '<advisoryId>', packageName: '<packageName>' }]
    for (const p of pairs) {
      examples.push(`verify_corroborated(${JSON.stringify({ kind: 'sca_corroborated_cve', advisoryId: p.advisoryId, packageName: p.packageName, liveExchangeId: '<liveExId>', negativeControlExchangeId: '<404ExId>' })})`)
    }
  }
  if (kinds.has('signed_url_upload_policy')) {
    const items = signedUrls.length > 0 ? signedUrls : [{ handlerFile: '<handlerFile>', handlerSymbol: '<routeOrHandler>' }]
    for (const s of items) {
      examples.push(`verify_corroborated(${JSON.stringify({ kind: 'signed_url_upload_policy', handlerFile: s.handlerFile, handlerSymbol: s.handlerSymbol, liveExchangeId: '<mintExId>' })})`)
    }
  }
  if (hasXff) {
    examples.push(`verify_corroborated(${JSON.stringify({ kind: 'xff_ratelimit_bypass', baselineExchangeIds: ['<b1>', '<b2>', '<b3>'], spoofedExchangeId: '<s1>', spoofedFollowUpExchangeId: '<s2>', postSpoofControlExchangeId: '<c1>' })})`)
  }
  return `This card has corroborated lead(s) [${[...kinds].join(', ')}]: once the lead's recipe exchanges are recorded, call ${examples.join(' ; ')} per lead — verify_chain cannot confirm them.`
}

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

function isSentinelProbingLead(h: HeaderPresenceLeadView): boolean {
  if (isHeaderPresenceOrGatewayHypothesis(h)) return true
  const sink = typeof h.sinkKind === 'string' ? h.sinkKind.toLowerCase() : ''
  const auth = typeof h.authCheck === 'string' ? h.authCheck.toLowerCase() : ''
  return sink.includes('auth_bypass') || auth.includes('auth_bypass')
}

export interface HeaderPresenceSentinelHintInput {
  readonly leads: readonly HeaderPresenceLeadView[] | undefined
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly status: number
  readonly principalId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly usedCapability?: boolean
  readonly exchanges?: readonly Pick<BrokerExchangeRecord, 'exchangeId' | 'origin' | 'method' | 'path' | 'status' | 'headers' | 'personaId' | 'consumedCapabilities'>[]
  readonly currentExchangeId?: string
}

/**
 * Proactive `anon` 401/403 sentinel nudge: fires at most once per `(origin, method, pathTemplate)` when an unauthenticated
 * request with no `Authorization` header receives HTTP 401/403 on a card with a matching header-presence / missing-gateway /
 * auth-bypass lead on that origin, and no prior exchange on that route already sent the synthetic sentinel.
 */
export function renderHeaderPresenceSentinelHint(input: HeaderPresenceSentinelHintInput): string | undefined {
  if (input.status !== 401 && input.status !== 403) return undefined
  if (!isAnonPersona(input.principalId) || input.usedCapability === true) return undefined
  if (callerAuthorizationCredentialTag(input.headers) !== '') return undefined
  const liveOrigin = normalizeOriginForKey(input.origin)
  const hasLead = (input.leads ?? []).some(h => isSentinelProbingLead(h) && (!h.origin || normalizeOriginForKey(h.origin) === liveOrigin))
  if (!hasLead) return undefined
  const normMethod = input.method.trim().toUpperCase()
  const normPath = normalizePathTemplate(input.pathTemplate)
  for (const ex of input.exchanges ?? []) {
    if (input.currentExchangeId && ex.exchangeId === input.currentExchangeId) continue
    if (normalizeOriginForKey(ex.origin) !== liveOrigin || ex.method.trim().toUpperCase() !== normMethod || normalizePathTemplate(ex.path) !== normPath) continue
    if (callerAuthorizationCredentialTag(ex.headers) === '+authz:synthetic-sentinel') return undefined
    if ((ex.status === 401 || ex.status === 403) && isAnonPersona(ex.personaId) && callerAuthorizationCredentialTag(ex.headers) === '' && (ex.consumedCapabilities?.length ?? 0) === 0) return undefined
  }
  return `HTTP ${input.status} on ${normMethod} ${normPath} as 'anon' with no Authorization header on a header-presence/auth-bypass lead: retry ONCE as principalId="anon" with header Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL} (allowed on anon) to test for header-presence-only auth checks.`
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

function hasOriginXffLead(leads: readonly CorroboratedLeadView[] | undefined, origin: string): boolean {
  if (!leads || leads.length === 0) return false
  const liveOrigin = normalizeOriginForKey(origin)
  for (const h of leads) {
    if (h.origin && normalizeOriginForKey(h.origin) !== liveOrigin) continue
    if (hasCorroboratedModernSaasLead(h) === 'xff_ratelimit_bypass') return true
  }
  return false
}

/** Decide whether `http_send` must skip `negativeCache` and/or passive GET dedup to avoid suppressing rate-limit/XFF bursts. */
export function shouldBypassProbeCaches(
  grid: object,
  routeKey: string,
  origin: string,
  headers: Readonly<Record<string, string>> | undefined,
  leads: readonly CorroboratedLeadView[] | undefined,
): { readonly skipNegativeCache: boolean; readonly skipGetDedup: boolean } {
  const rateLimited = isRateLimitedRoute(grid, routeKey)
  const xffLead = hasOriginXffLead(leads, origin)
  const explicitXff = hasExplicitXffHeader(headers)
  return { skipNegativeCache: rateLimited || xffLead, skipGetDedup: rateLimited || xffLead || explicitXff }
}

export interface Non2xxTerminalRejection {
  readonly exchangeId: string
  readonly status: number
  readonly message: string
  readonly hint: string
  readonly sibling2xxExchangeId?: string
}

type TerminalExchangeView = Pick<BrokerExchangeRecord, 'exchangeId' | 'origin' | 'method' | 'path' | 'status' | 'query' | 'headers' | 'body' | 'responseJson' | 'responseHeaders' | 'responseBody'>
const exchangeOperationKey = (ex: TerminalExchangeView): string =>
  decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.query ? { query: ex.query } : {}), ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: ex.body } : {}) }).operationKey
/** V10-P1: a recorded `2xx` whose captured envelope decodes as a decisive negative (`denied`/`invalid`/`not_found`); `null` without captured evidence. */
function semanticNegativeOf(ex: TerminalExchangeView): DecodedResponse | null {
  if (ex.status < 200 || ex.status >= 300 || (ex.responseJson === undefined && ex.responseBody === undefined)) return null
  const res = decodeProtocolResponse({ origin: ex.origin, method: ex.method, path: ex.path, ...(ex.headers ? { headers: ex.headers } : {}), ...(ex.body !== undefined ? { body: ex.body } : {}) },
    { status: ex.status, ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}), ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}), ...(ex.responseBody !== undefined ? { body: ex.responseBody } : {}) })
  return isSemanticDenial(res) || res.outcome === 'invalid' || res.outcome === 'not_found' ? res : null
}

/**
 * Audit #8 D5: fast-reject `verify_chain` before compilation or Docker verify spawn when the cited
 * `terminalExchangeId` recorded a non-2xx HTTP status (the confirmation kernel always rejects non-2xx terminals),
 * or (V10-P1) a `2xx` whose GraphQL / tRPC / JSON-RPC / Next-Action / REST envelope decoded as a semantic denial.
 * Siblings match per logical operation (Operation IR key), never merely per URL path.
 */
export function checkVerifyChainTerminalStatus(exchanges: readonly TerminalExchangeView[], terminalExchangeId: string | undefined): Non2xxTerminalRejection | null {
  if (!terminalExchangeId) return null
  const term = exchanges.find(ex => ex.exchangeId === terminalExchangeId), semantic = term ? semanticNegativeOf(term) : null
  if (!term) return null
  if (term.status >= 200 && term.status < 300 && semantic === null) return null
  const termOrigin = normalizeOriginForKey(term.origin), termOp = exchangeOperationKey(term)
  let sibling2xx: string | undefined
  for (let i = exchanges.length - 1; i >= 0; i -= 1) {
    const ex = exchanges[i]!
    if (ex.status < 200 || ex.status >= 300 || ex.exchangeId === term.exchangeId) continue
    if (normalizeOriginForKey(ex.origin) === termOrigin && exchangeOperationKey(ex) === termOp && semanticNegativeOf(ex) === null) { sibling2xx = ex.exchangeId; break }
  }
  const what = semantic ? `HTTP ${term.status} but its ${semantic.transport} envelope decoded as '${semantic.outcome}'${semantic.denialReason ? ` (${semantic.denialReason})` : ''}` : `HTTP ${term.status} (non-2xx)`
  const message = `verify_chain: cited terminal exchange '${term.exchangeId}' returned ${what}; the confirmation kernel only confirms 2xx succeeding terminals.`
  const hint = sibling2xx
    ? `Do NOT cite a non-2xx exchange in verify_chain. Cite the latest same-route 2xx sibling '${sibling2xx}' instead (if it proves a boundary bypass), or record a succeeding 2xx probe first.`
    : 'Do NOT cite a non-2xx exchange in verify_chain — a 400/401/403 on a signed webhook or OAuth/auth endpoint means the signature or credential check held; obtain a signing capability via hmac_sign, record a succeeding 2xx bypass, or move on.'
  return { exchangeId: term.exchangeId, status: term.status, message, hint, ...(sibling2xx ? { sibling2xxExchangeId: sibling2xx } : {}) }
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
