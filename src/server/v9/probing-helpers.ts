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
import type { CodeAuditHypothesis } from './asset-triage.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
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

/** Run-wide control-less key: `(normalizedOrigin, METHOD, normalizedTerminalPath)`; hop count and hop shape are ignored. */
export function controlLessVerifyKey(draft: CompiledReplayDraft): string {
  return `${normalizeOriginForKey(draft.terminal.origin)}|${draft.terminal.method.trim().toUpperCase()}|${normalizePathTemplate(draft.terminal.path)}`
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
): { readonly blocked: true; readonly count: number; readonly lastReason: string; readonly hint: string }
  | { readonly blocked: false; readonly key: string; readonly controlLess: boolean } {
  const controlLess = isControlLessDraft(draft)
  const key = controlLessVerifyKey(draft)
  if (!controlLess) return { blocked: false, key, controlLess: false }
  const existing = ledger.controlLess.get(key)
  if (existing && existing.count >= MAX_CONTROLLESS_ATTACKER_PROVENANCE_RETRIES) {
    return { blocked: true, count: existing.count, lastReason: existing.lastReason, hint: capHintFor(existing.lastReason) }
  }
  return { blocked: false, key, controlLess: true }
}

/**
 * Record one rejected control-less `verify_chain` attempt (any rejection reason counts toward the run-wide cap) and
 * return pivot guidance: the attacker-provenance hint immediately, or the generic budget hint once the cap is reached.
 */
export function recordControlLessVerifyRejection(
  ledger: VerifyDedupLedger,
  key: string,
  controlLess: boolean,
  reason: string,
): { readonly count: number; readonly hint?: string } {
  if (!controlLess) return { count: 0 }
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


/** Draft-shape key: terminal `(origin, method, normalizedPath)` plus every hop's `(method, normalizedPath)`. */
export function structuralVerifyKey(draft: CompiledReplayDraft): string {
  const hopShape = draft.hops.map(h => `${h.method.trim().toUpperCase()} ${normalizePathTemplate(h.path)}`).join('>')
  return `${draft.terminal.origin.trim().toLowerCase()}|${draft.terminal.method.trim().toUpperCase()}|${normalizePathTemplate(draft.terminal.path)}|${hopShape}`
}

/** Check whether an identical draft shape already failed the same structural check the maximum number of times. */
export function checkStructuralVerifyRejectCap(
  ledger: VerifyDedupLedger,
  draft: CompiledReplayDraft,
): { readonly blocked: true; readonly count: number; readonly lastReason: string; readonly hint: string } | { readonly blocked: false; readonly key: string } {
  const key = structuralVerifyKey(draft)
  const existing = ledger.structural.get(key)
  if (existing && existing.count >= MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS) {
    return { blocked: true, count: existing.count, lastReason: existing.lastReason, hint: STRUCTURAL_VERIFY_REJECT_HINT }
  }
  return { blocked: false, key }
}

/** Record one structural rejection; identical normalized reasons accumulate, a different reason restarts the count. */
export function recordStructuralVerifyReject(ledger: VerifyDedupLedger, key: string, reason: string): { readonly count: number; readonly hint?: string } {
  if (!isStructuralVerifyReject(reason)) return { count: 0 }
  const normalizedReason = normalizeVerifyRejectReason(reason)
  const bucket = ledger.structural
  const prev = bucket.get(key)
  const count = prev && prev.normalizedReason === normalizedReason ? prev.count + 1 : 1
  if (prev || bucket.size < MAX_TRACKED_VERIFY_REJECT_KEYS) bucket.set(key, { normalizedReason, count, lastReason: reason })
  return count >= MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS ? { count, hint: STRUCTURAL_VERIFY_REJECT_HINT } : { count }
}

export type CorroboratedLeadKind = 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'
type CorroboratedLeadView = Pick<CodeAuditHypothesis, 'origin' | 'sinkKind' | 'authCheck'> & Partial<Pick<CodeGuidedHypothesis, 'anomalyKind' | 'evidenceSource'>>

/** C14-A/C15-A: which modern-SaaS corroborated oracle (confirmed ONLY by `verify_corroborated`) a dossier lead maps to. */
export function hasCorroboratedModernSaasLead(h: CorroboratedLeadView): CorroboratedLeadKind | null {
  if (h.evidenceSource === 'sca_config') return 'sca_corroborated_cve'
  const sink = typeof h.sinkKind === 'string' ? h.sinkKind.toLowerCase() : ''
  const auth = typeof h.authCheck === 'string' ? h.authCheck.toLowerCase() : ''
  const anomaly = typeof h.anomalyKind === 'string' ? h.anomalyKind.toLowerCase() : ''
  if (sink.includes('signed_url') || sink.includes('presign') || anomaly.includes('signed_url') || (anomaly === 'unbounded_upload' && auth.includes('content_length_range'))) return 'signed_url_upload_policy'
  if (sink.includes('rate_limit') || auth.includes('forwarded_for') || anomaly.includes('forwarded_for') || anomaly.includes('rate_limit')) return 'xff_ratelimit_bypass'
  return null
}

/** Live response statuses after which a corroborated-lead card is reminded to call `verify_corroborated`. */
const CORROBORATED_HINT_STATUSES: ReadonlySet<number> = new Set([200, 201, 400, 422, 429])

/**
 * C15-A: concise `verify_corroborated` reminder when the active card carries modern-SaaS corroborated leads (restricted to
 * leads on `origin` when given; leads without an origin always match). With `status`, only fires for live statuses that
 * can complete a corroboration recipe. `undefined` when no corroborated lead applies.
 */
export function renderVerifyCorroboratedReminder(
  leads: readonly CorroboratedLeadView[] | undefined, opts?: { readonly origin?: string; readonly status?: number },
): string | undefined {
  if (opts?.status !== undefined && !CORROBORATED_HINT_STATUSES.has(opts.status)) return undefined
  const liveOrigin = opts?.origin ? normalizeOriginForKey(opts.origin) : undefined
  const kinds = new Set<CorroboratedLeadKind>()
  for (const h of leads ?? []) {
    if (liveOrigin && h.origin && normalizeOriginForKey(h.origin) !== liveOrigin) continue
    const kind = hasCorroboratedModernSaasLead(h)
    if (kind) kinds.add(kind)
  }
  if (kinds.size === 0) return undefined
  return `This card has corroborated lead(s) [${[...kinds].join(', ')}]: once the lead's recipe exchanges are recorded, call verify_corroborated({"kind":"${[...kinds][0]}",...}) per lead — verify_chain cannot confirm them.`
}
