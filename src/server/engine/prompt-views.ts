/**
 * V9-B Prompt Views — strictly ONE-WAY pure rendering functions (TypedIR -> string).
 *
 * Zero regexes, zero reverse-parsing: these views render typed records into bounded,
 * deterministic investigator prompt text and never interpret prose back into structure.
 * All copy is framed in defensive QA / verification terminology. Every renderer clamps its
 * output to an explicit `maxChars` budget by trimming whole lines (never mid-semantic splices).
 */
import type { CodeAuditHypothesis, CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import type { EvidenceBusEvent } from './evidence-bus.ts'
import { personaAllowsOrigin, SYNTHETIC_INVALID_BEARER_SENTINEL } from './broker-policy.ts'
import { renderCrossAccountIdorRecipe } from './idor-prompt-helpers.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import { isProveHypothesisOffered, PROVE_HYPOTHESIS_PROMPT_RULE } from './option7-prove-hypothesis.ts'
import {
  applyBasePath, enrichHypothesesWithServerActions, hasCorroboratedModernSaasLead, isHeaderPresenceOrGatewayHypothesis, isHexActionId, normalizeBasePath, resolveServerActionPagePath,
  type RuntimeServerAction,
} from './probing-helpers.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { PersonaObjectEntry, PersonaObjectLedger } from './persona-object-ledger.ts'
import type { AuthXRayCodeSlice } from './source-tools.ts'
import type { WireExemplar, WireTemplateCatalog } from './wire-template-catalog.ts'
import { MAX_SOURCE_CALLS_PER_ASSET } from './source-call-budgets.ts'
import { repoBashPromptRule } from './repo-bash.ts'
import type { CodeGuidedHypothesis, VerificationHint } from './whitebox-app-auditor.ts'
import { compareDossiersDeterministicFirst, isDeterministicDossier } from './whitebox-hypothesis-selection.ts'
import { entityFitness, entityTokensOfPath } from '../verify/inline/live-tenancy-baseline-helpers.ts'

/** Byte-stable rule for the structured `verdictGate` diagnostic on every verify reject (`verdict-gate.ts`): act on `nextValidAction`, never replay. */
export const VERDICT_GATE_PROMPT_RULE = '- Verify rejects carry verdictGate {failedStage, reasonCode, nextValidAction, strikesRemaining}. nextValidAction "repair_then_retry": fix exactly the named failedStage / reasonCode with NEW evidence, then retry once (an identical retry is a counted strike). "advance_frontier": this operation + oracle circuit is tripped; stop retrying it and move to a different operation or hypothesis. "await_world_ready": the world is still materializing (zero penalty); do other work and retry later, unchanged.'

export interface AssetOwnerSystemPromptInput {
  readonly asset: CrownJewelAsset
  readonly principals: readonly GridPrincipal[]
  readonly allowedPrincipalIds?: readonly string[]
  readonly allowedOrigins?: readonly string[]
  readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>
  readonly hasSourceTools?: boolean
  /** Sandboxed read-only `repo_bash` is wired (white-box runs on a real worker backend only). */
  readonly hasRepoBash?: boolean
  readonly authXRayBrief?: string
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly preInlinedCodeSlices?: readonly AuthXRayCodeSlice[]
  readonly browserEndpointsCount?: number
  readonly personaLedger?: Pick<PersonaObjectLedger, 'list' | 'size'> | null
  readonly wireCatalog?: Pick<WireTemplateCatalog, 'topTemplates' | 'size'> | null
  readonly maxChars?: number
}

/** One focused work item (a single code-audit hypothesis / lead) plus its complete local context. */
export interface FocusedItemDossierInput {
  readonly hypothesis: CodeAuditHypothesis
  /** Source slices (those on the item's file / related files first) and guard-diff lines, all rendered untruncated. */
  readonly handlerSlices?: readonly AuthXRayCodeSlice[]; readonly guardDiff?: string | readonly string[]
  readonly wireExemplars?: readonly WireExemplar[]; readonly wireCatalog?: Pick<WireTemplateCatalog, 'topTemplates' | 'size'> | null
  readonly personaLedger?: Pick<PersonaObjectLedger, 'list' | 'size'> | null; readonly allowedOrigins?: readonly string[]; readonly maxChars?: number
}

export interface PersonaWorldStateInput {
  readonly personaLedger?: Pick<PersonaObjectLedger, 'list' | 'size'> | null
  readonly wireCatalog?: Pick<WireTemplateCatalog, 'topTemplates' | 'size'> | null
  readonly allowedOrigins?: readonly string[]
  readonly maxChars?: number
}

export interface WritePersonaRetryHintInput {
  readonly method: string
  readonly pathTemplate: string
  readonly status: number
  readonly principalId: string
  readonly principals: readonly GridPrincipal[]
  readonly allowedPrincipalIds: readonly string[]
  readonly origin?: string
}

export interface ServiceOriginCorrelationInput {
  readonly allowedOrigins: readonly string[]
  readonly liveRoutes: readonly GridRoute[]
  readonly authXRay?: AuthXRayReport | null
}

export interface ForkDirectiveInput {
  readonly branchId: string
  readonly parentBranchId: string
  readonly assetId: string
  readonly depth: number
  readonly reason: string
  readonly focusRoutes: readonly GridRoute[]
  readonly invariants: readonly SecurityInvariantKind[]
}

const DEFAULT_SYSTEM_BUDGET = 6800
const DEFAULT_WHITEBOX_SYSTEM_BUDGET = 18_000
const DEFAULT_DIGEST_BUDGET = 1800
const DEFAULT_WORLD_STATE_BUDGET = 1600
const DEFAULT_DRAFT_BUDGET = 1200
const DEFAULT_DIRECTIVE_BUDGET = 900
/** System-prompt budget shares (not item counts): routes / full hypotheses / one-line hypothesis index, then an omission line. */
const ROUTE_SECTION_SHARE = 0.12, HYPOTHESIS_SECTION_SHARE = 0.3, INDEX_SECTION_SHARE = 0.05
/** Focused 1-item dossier single-turn budget (chars) and the system-prompt budget for a focused 1-lead asset. */
export const DEFAULT_FOCUSED_DOSSIER_BUDGET = 24_000
const DEFAULT_FOCUSED_SYSTEM_BUDGET = 36_000
const MAX_INVARIANTS_RENDERED = 6
const GENERIC_PATH_SEGMENTS: ReadonlySet<string> = new Set(['api', 'v1', 'v2', 'v3', 'v4', 'v5', 'rest', 'svc', 'service', 'services', ':id'])
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const READONLY_ROLE_TOKENS: ReadonlySet<string> = new Set([
  'viewer', 'readonly', 'guest', 'observer', 'outsider', 'unauthenticated', 'public', 'anonymous', 'anon', 'limited',
])

function isAnonId(id: string): boolean {
  const lower = id.trim().toLowerCase()
  return lower === 'anon' || lower === 'anonymous'
}

function isReadOnlyPrincipal(principal: GridPrincipal | undefined, principalId?: string): boolean {
  if (principal?.multiTenant) return false
  const id = principal?.id ?? principalId ?? ''
  if (isAnonId(id) || principal?.privilegeTier === 'anon') return true
  const roleTokens = splitIdentifierTokens(principal?.role ?? '')
  const idTokens = splitIdentifierTokens(id)
  return roleTokens.some(t => READONLY_ROLE_TOKENS.has(t)) || idTokens.some(t => READONLY_ROLE_TOKENS.has(t))
}

function isWriteCapablePrincipal(principal: GridPrincipal): boolean {
  if (principal.authState === 'revoked' || principal.privilegeTier === 'anon' || isAnonId(principal.id)) return false
  return principal.multiTenant || !isReadOnlyPrincipal(principal)
}

/** Crisp escalation hint when anon gets 401 or a read-only/viewer persona gets 403 on a mutating HTTP method. */
export function renderWritePersonaRetryHint(input: WritePersonaRetryHintInput): string | undefined {
  const method = input.method.trim().toUpperCase()
  if (!MUTATING_METHODS.has(method)) return undefined
  const acting = input.principals.find(p => p.id === input.principalId)
  const anonDenied = input.status === 401 && (isAnonId(input.principalId) || acting?.privilegeTier === 'anon')
  const viewerDenied = input.status === 403 && isReadOnlyPrincipal(acting, input.principalId)
  if (!anonDenied && !viewerDenied) return undefined
  const allowSet = input.allowedPrincipalIds.length > 0 ? new Set(input.allowedPrincipalIds) : null
  const writeCandidates = input.principals
    .filter(p => p.id !== input.principalId && (!allowSet || allowSet.has(p.id)) && isWriteCapablePrincipal(p) && (!input.origin || personaAllowsOrigin(p.originAllowlist, input.origin)))
    .map(p => p.id)
  if (writeCandidates.length === 0) return undefined
  return `HTTP ${input.status} on ${method} ${input.pathTemplate} as '${input.principalId}'. Retry this mutation with a write-capable allowed persona: ${writeCandidates.join(', ')}.`
}

type DossierHypothesis = CodeAuditHypothesis & Partial<Pick<CodeGuidedHypothesis, 'appId' | 'basePath' | 'anomalyKind' | 'authStrength' | 'relatedFiles' | 'evidenceSource' | 'authState' | 'verificationHint' | 'packageName' | 'advisoryId'>>

function selectOriginMatchedHypotheses(
  hypotheses: readonly CodeAuditHypothesis[],
  liveOrigins: readonly string[],
): DossierHypothesis[] {
  if (hypotheses.length === 0) return []
  const originSet = new Set(liveOrigins.map(o => o.trim().toLowerCase()))
  const scored = hypotheses.map((raw, idx) => {
    const h = raw as DossierHypothesis
    const hypOrigin = typeof h.origin === 'string' ? h.origin.trim().toLowerCase() : ''
    const originMatch = originSet.size === 0 ? 1 : (hypOrigin && originSet.has(hypOrigin) ? 2 : !hypOrigin ? 1 : 0)
    return { h, idx, originMatch, deterministic: isDeterministicDossier(h) }
  })
  const hasMatchingOrUnbound = scored.some(s => s.originMatch > 0)
  const filtered = hasMatchingOrUnbound ? scored.filter(s => s.originMatch > 0) : scored
  // C9-A: when several repos share one live origin, host-derived deterministic leads (sca_config, then sibling_diff by
  // severity) ALWAYS lead the host brief; origin specificity only orders the speculative (static_matrix / llm_audit) tail.
  filtered.sort((a, b) =>
    (Number(b.deterministic) - Number(a.deterministic))
    || (a.deterministic ? 0 : b.originMatch - a.originMatch)
    || compareDossiersDeterministicFirst(a.h, b.h)
    || (b.originMatch - a.originMatch)
    || (a.idx - b.idx),
  )
  return filtered.map(s => s.h)
}

function formatVerificationHintLine(hint: VerificationHint, complete = false): string | undefined {
  const parts: string[] = []
  if (hint.requiredHeaders && hint.requiredHeaders.length > 0) parts.push(`headers=[${(complete ? hint.requiredHeaders : hint.requiredHeaders.slice(0, 6)).join(', ')}]`)
  if (hint.actionId) parts.push(`action=${hint.actionId}`)
  if (hint.selfRegisterEndpoint) parts.push(`self_register=${hint.selfRegisterEndpoint}`)
  if (hint.controlVsVariant) parts.push(`differential=${hint.controlVsVariant}`)
  if (hint.inspectSignal) parts.push(`inspect=${hint.inspectSignal}`)
  const joined = parts.join(' | ')
  return parts.length > 0 ? `  verify_hint: ${complete ? joined : joined.slice(0, 380)}` : undefined
}

/**
 * C12-A: exact Next.js App Router Server Action (React Flight) wire format. An object body sent as `application/json`
 * makes the Flight argument decoder throw an unhandled HTTP 500 BEFORE the action body runs (even for authenticated
 * principals), so workers must send the positional-argument array as `text/plain`. Rendered only when live leads exist.
 */
const NEXT_ACTION_USAGE_RULE = [
  'Next.js Server Actions: ALWAYS send the exact 40-character hex hash in the Next-Action header (copy the 40- or 42-hex id verbatim), NEVER the JS function name!',
  'Server Action Flight wire format: POST <pageRoute> with headers Next-Action: <40-or-42-hex-id>, Accept: text/x-component, Content-Type: text/plain;charset=UTF-8 and a body that is a JSON ARRAY of the positional arguments matching the source function parameter list (e.g. [] for a 0-arg action, ["arg1"] or [{"key":"val"}]).',
  'NEVER send a bare JSON object body {} with Content-Type: application/json to a Next-Action — the Flight deserializer rejects it with HTTP 500 before the action runs (a 500 there is a malformed-request artifact, not a finding or a denial).',
].join('\n')

function hasServerActionHint(h: DossierHypothesis): boolean {
  if (h.verificationHint?.actionId) return true
  if (h.verificationHint?.requiredHeaders?.some(hdr => hdr.toLowerCase().startsWith('next-action'))) return true
  return Boolean(h.routeOrAction?.toLowerCase().includes('next-action') || h.pathTemplate?.startsWith('action:'))
}

/** C14-A: same-parent nonexistent sibling of the live route (sca negative control); `undefined` without a concrete path. */
function siblingCanaryPath(path: string | undefined): string | undefined {
  const clean = (path ?? '').split('?')[0]!.replace(/\/+$/, '')
  const cut = clean.lastIndexOf('/')
  return clean.startsWith('/') && cut >= 0 && clean.length > 1 ? `${clean.slice(0, cut)}/nonexistent-canary-404` : undefined
}

/** C14-A: concise exact `verify_corroborated` recipe for a modern-SaaS corroborated lead (rendered ONLY for matching leads). */
function renderCorroborateLine(h: DossierHypothesis, renderedPath: string | undefined): string | undefined {
  const corrKind = hasCorroboratedModernSaasLead(h)
  const method = (h.method ?? 'GET').toUpperCase(), route = renderedPath ? `${method} ${renderedPath}` : 'the live route'
  if (corrKind === 'sca_corroborated_cve') {
    const sibling = siblingCanaryPath(renderedPath) ?? '<same parent dir>/nonexistent-canary-404'
    const args = JSON.stringify({ kind: 'sca_corroborated_cve', advisoryId: h.advisoryId ?? '<advisory= from this lead>', packageName: h.packageName ?? '<package= from this lead>', liveExchangeId: '<step 1 id>', negativeControlExchangeId: '<step 2 id>' })
    return `  corroborate (REQUIRED): (1) http_send ${route} -> liveExchangeId; (2) http_send ${method} ${sibling} (ONE nonexistent sibling under the exact same parent dir) -> negativeControlExchangeId; (3) verify_corroborated(${args}).`
  }
  if (corrKind === 'signed_url_upload_policy') {
    const args = JSON.stringify({ kind: 'signed_url_upload_policy', handlerFile: h.file || '<exact dossier file path>', handlerSymbol: h.pathTemplate || '<route path "/..." or handler function name>', liveExchangeId: '<mint exchange id>' })
    return `  corroborate (REQUIRED): (1) http_send ${route} as anon/unprivileged to mint the upload URL -> liveExchangeId; (2) verify_corroborated(${args}) — handlerFile = the exact dossier file, handlerSymbol = the route path "/..." (or the named handler function).`
  }
  if (corrKind === 'xff_ratelimit_bypass') {
    const args = JSON.stringify({ kind: 'xff_ratelimit_bypass', baselineExchangeIds: ['<b1>', '<b2>', '<b3>'], spoofedExchangeId: '<s1>', spoofedFollowUpExchangeId: '<s2>', postSpoofControlExchangeId: '<c1>' })
    return `  corroborate (REQUIRED): on ${route} send (1) 3 baseline requests (same IP, NO X-Forwarded-For), (2) 2 requests with the SAME spoofed header X-Forwarded-For: 198.51.100.77 (TEST-NET-2), (3) 1 post-spoof baseline control (NO X-Forwarded-For); then verify_corroborated(${args}).`
  }
  return undefined
}

function renderHypothesisPreambleLines(shown: readonly DossierHypothesis[]): string[] {
  if (shown.length === 0) return []
  const basePaths = [...new Set(shown.map(h => normalizeBasePath(h.basePath)).filter(Boolean))]
  const lines: string[] = [
    '## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)',
    'Verify these concrete code-guided verification dossiers FIRST using read_source (up to 120 numbered lines per call / sibling appRoot files) + http_send + hmac_sign/duplicateKeyEntries/race_burst + verify_chain:',
  ]
  if (basePaths.length > 0) {
    lines.push(`Active app basePath(s): ${basePaths.join(', ')} — ALWAYS preserve the basePath prefix on every live HTTP probe to that app (e.g. ${basePaths[0]}/api/...; never strip it and never double-prefix it).`)
  }
  if (shown.some(hasServerActionHint)) lines.push(NEXT_ACTION_USAGE_RULE)
  if (shown.some(h => hasCorroboratedModernSaasLead(h) !== null)) lines.push('Leads marked "corroborate (REQUIRED)" are confirmed ONLY by verify_corroborated (not verify_chain): run each exact recipe and call verify_corroborated once per lead.')
  return lines
}

function hypothesisRoute(h: DossierHypothesis): { renderedPath: string | undefined; routePart: string; locPart: string } {
  const bp = normalizeBasePath(h.basePath)
  const renderedPath = h.pathTemplate ? (bp ? applyBasePath(bp, h.pathTemplate) : h.pathTemplate) : undefined
  const routePart = h.routeOrAction || (renderedPath ? `${h.method ?? ''} ${renderedPath}`.trim() : '')
  const locPart = h.file ? `${h.file}${typeof h.line === 'number' && h.line > 0 ? `:${h.line}` : ''}` : ''
  return { renderedPath, routePart, locPart }
}

/** One hypothesis entry; `complete` renders the full detail and every related file (focused 1-item dossiers). */
function renderHypothesisEntryLines(h: DossierHypothesis, index: number, complete = false): string[] {
  const lines: string[] = []
  const bp = normalizeBasePath(h.basePath)
  const { renderedPath, routePart, locPart } = hypothesisRoute(h)
  const meta = [locPart, h.appId && `app=${h.appId}`, bp && `basePath=${bp}`, h.evidenceSource && `source=${h.evidenceSource}`, h.authState && `authState=${h.authState}`,
    h.sinkKind && `sink=${h.sinkKind}`, h.authCheck && `auth=${h.authCheck}`, h.ownershipCheck && `owner=${h.ownershipCheck}`].filter((m): m is string => Boolean(m))
  const header = [routePart, meta.length > 0 ? `(${meta.join('; ')})` : ''].filter(Boolean).join(' ')
  const fullBody = (h.detail && h.detail.trim().length > h.summary.trim().length ? h.detail : h.summary).trim()
  const body = complete ? fullBody : fullBody.slice(0, 320)
  lines.push(`- [H${index + 1}] ${header ? `${header} — ` : ''}${body}`)
  if (complete && h.detail && h.detail.trim() !== fullBody && h.summary.trim() !== fullBody) lines.push(`  summary: ${h.summary.trim()}`)
  if (Array.isArray(h.relatedFiles) && h.relatedFiles.length > 0) {
    lines.push(`  related_files: ${(complete ? h.relatedFiles : h.relatedFiles.slice(0, 6)).join(', ')}`)
  }
  if (h.verificationHint) {
    const hintLine = formatVerificationHintLine(h.verificationHint, complete)
    if (hintLine) lines.push(hintLine)
  }
  if (isHeaderPresenceOrGatewayHypothesis(h)) {
    lines.push(`  header_probe: Header-presence-only / missing-gateway route — run anon differential: (1) control principalId="anon" with NO Authorization header (expect 401/403), then (2) variant principalId="anon" with header Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL} (the ONLY synthetic Authorization sentinel allowed on anon; never send on persona arms).`)
  }
  const corroborateLine = renderCorroborateLine(h, renderedPath)
  if (corroborateLine) lines.push(corroborateLine)
  return lines
}

/** Compact one-line index entry (pointer only) for a hypothesis past the full-render share. */
function renderHypothesisIndexLine(h: DossierHypothesis, index: number): string {
  const { routePart, locPart } = hypothesisRoute(h)
  return `- [H${index + 1}] ${[routePart, locPart ? `@ ${locPart}` : '', h.evidenceSource ? `source=${h.evidenceSource}` : ''].filter(Boolean).join(' ')} — ${h.summary.trim().slice(0, 120)}`
}

/** Zero-silent-drop accounting line for a budget-paged section (total + omitted + cursor). */
function renderOmissionLine(kind: string, shown: number, total: number, cursor: string, reach: string): string {
  return `- ... shown ${shown} of ${total} ${kind}; ${total - shown} omitted for this turn's budget (cursor=${cursor}) — ${reach}`
}

/** Render items from `start` in order while their whole-block cost fits `budget` (the first block always fits when `start === 0`). */
function takeWithinBudget<T>(items: readonly T[], start: number, budget: number, render: (item: T, index: number) => string[]): { lines: string[]; next: number } {
  const lines: string[] = []
  let used = 0, i = start
  for (; i < items.length; i += 1) {
    const block = render(items[i]!, i), cost = block.reduce((acc, l) => acc + l.length + 1, 0)
    if ((i > 0 || lines.length > 0) && used + cost > budget) break
    lines.push(...block); used += cost
  }
  return { lines, next: i }
}

/** Hypotheses in priority order: full entries within `fullBudget`, one-line index entries within `indexBudget`, then an omission line. */
function renderCodeAuditHypothesisLines(shown: readonly DossierHypothesis[], fullBudget = Number.POSITIVE_INFINITY, indexBudget = 0, cursorPrefix = 'hyp'): string[] {
  if (shown.length === 0) return []
  const full = takeWithinBudget(shown, 0, fullBudget, (h, i) => renderHypothesisEntryLines(h, i))
  const index = takeWithinBudget(shown, full.next, indexBudget, (h, i) => [renderHypothesisIndexLine(h, i)])
  const omitted = index.next < shown.length ? [renderOmissionLine('code-audit hypothesis dossier(s)', index.next, shown.length, `${cursorPrefix}:${index.next}`, 'settle the shown ones first; reach the rest via the kickoff route directory (and code_graph / grep_source when source is mounted).')] : []
  return [...renderHypothesisPreambleLines(shown), ...full.lines, ...index.lines, ...omitted]
}

function renderRuntimeServerActionLines(
  actions: readonly RuntimeServerAction[] | undefined,
  liveOrigins: readonly string[],
): string[] {
  if (!actions || actions.length === 0) return []
  const originSet = new Set(liveOrigins.map(o => o.trim().toLowerCase()))
  const valid = actions.filter(a => isHexActionId(a.actionId) && (originSet.size === 0 || originSet.has(a.origin.trim().toLowerCase())))
  if (valid.length === 0) return []
  const lines: string[] = [
    '## Runtime Next.js Server Actions (Phase-0 Extracted 40-Hex Next-Action IDs)',
    NEXT_ACTION_USAGE_RULE,
  ]
  for (const a of valid.slice(0, 16)) {
    const pagePath = resolveServerActionPagePath(a)
    lines.push(`- POST ${a.origin.trim().toLowerCase()}${pagePath} — Next-Action: ${a.actionId.trim().toLowerCase()}${a.exportName ? ` (export: ${a.exportName})` : ''}`)
  }
  return lines
}

function isHttpOrigin(origin: string): boolean {
  const lower = origin.trim().toLowerCase()
  return lower.startsWith('http://') || lower.startsWith('https://')
}

function splitIdentifierTokens(raw: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of raw.toLowerCase()) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) cur += ch
    else if (cur.length > 0) { out.push(cur); cur = '' }
  }
  if (cur.length > 0) out.push(cur)
  return out.filter(t => t.length >= 2 && t !== 'service' && t !== 'svc' && t !== 'src' && t !== 'app' && t !== 'local' && t !== 'localhost')
}

function significantPathSegments(pathTemplate: string): string[] {
  const segs = normalizePathTemplate(pathTemplate).split('/').filter(Boolean)
  return segs.filter(s => !GENERIC_PATH_SEGMENTS.has(s.toLowerCase()) && !s.startsWith(':')).slice(0, 2)
}

/**
 * Correlate Auth X-Ray source service folders (`service:<name>`) with approved live origins using
 * discovered endpoint path overlap and hostname tokens; falls back to all approved live origins
 * when no discovered routes match yet so every live origin (including IDP) remains discoverable.
 */
export function correlateServiceOrigins(input: ServiceOriginCorrelationInput): Record<string, readonly string[]> {
  const liveOrigins = [...new Set(input.allowedOrigins.map(o => o.trim().toLowerCase()).filter(isHttpOrigin))]
  const report = input.authXRay
  if (!report || liveOrigins.length === 0) return {}

  const liveByOrigin = new Map<string, { methodPaths: Set<string>; paths: Set<string>; segs: Set<string>; hostTokens: Set<string> }>()
  for (const origin of liveOrigins) {
    let host = ''
    try { host = new URL(origin).hostname } catch { host = origin }
    liveByOrigin.set(origin, { methodPaths: new Set(), paths: new Set(), segs: new Set(), hostTokens: new Set(splitIdentifierTokens(host)) })
  }
  for (const route of input.liveRoutes) {
    const origin = route.origin.trim().toLowerCase()
    const bucket = liveByOrigin.get(origin)
    if (!bucket) continue
    const normPath = normalizePathTemplate(route.pathTemplate)
    if (normPath === '/') continue
    bucket.methodPaths.add(`${route.method.toUpperCase()} ${normPath}`)
    bucket.paths.add(normPath)
    for (const seg of significantPathSegments(normPath)) bucket.segs.add(seg.toLowerCase())
  }

  const routesBySvc = new Map<string, typeof report.routes>()
  for (const route of report.routes) {
    const key = `service:${route.service.toLowerCase()}`
    const arr = routesBySvc.get(key)
    if (arr) arr.push(route)
    else routesBySvc.set(key, [route])
  }

  const out: Record<string, readonly string[]> = {}
  for (const [svcKey, svcRoutes] of [...routesBySvc.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const svcTokens = splitIdentifierTokens(svcKey.slice('service:'.length))
    const scores: Array<{ origin: string; score: number }> = []
    for (const origin of liveOrigins) {
      const bucket = liveByOrigin.get(origin)!
      let score = 0
      for (const tok of svcTokens) if (bucket.hostTokens.has(tok)) score += 3
      for (const route of svcRoutes) {
        const normPath = normalizePathTemplate(route.path)
        const method = route.method === 'ALL' ? 'GET' : route.method.toUpperCase()
        if (bucket.methodPaths.has(`${method} ${normPath}`)) score += 10
        else if (bucket.paths.has(normPath)) score += 4
        else {
          for (const seg of significantPathSegments(normPath)) {
            if (bucket.segs.has(seg.toLowerCase())) { score += 2; break }
          }
        }
      }
      scores.push({ origin, score })
    }
    scores.sort((a, b) => b.score - a.score || a.origin.localeCompare(b.origin))
    const best = scores[0]?.score ?? 0
    if (best >= 4) {
      out[svcKey] = scores.filter(s => s.score === best).map(s => s.origin)
    } else if (best > 0) {
      out[svcKey] = scores.map(s => s.origin)
    } else {
      out[svcKey] = [...liveOrigins]
    }
  }
  return out
}

function clampBudget(requested: number | undefined, fallback: number): number {
  return typeof requested === 'number' && Number.isFinite(requested) ? Math.max(120, Math.floor(requested)) : fallback
}

function renderRouteLine(
  route: GridRoute,
  serviceOriginMap?: Readonly<Record<string, readonly string[]>>,
  allowedOrigins?: readonly string[],
): string {
  const flags: string[] = []
  if (route.isMutation) flags.push('mutation')
  if (route.isAuthInfra) flags.push('auth_infra')
  if (!route.authoritative) flags.push('symbolic')
  const schemes = route.authSchemes.length > 0 ? route.authSchemes.slice(0, 4).join(',') : 'none'
  if (route.origin.startsWith('service:')) {
    const mapped = serviceOriginMap?.[route.origin] ?? allowedOrigins ?? []
    const liveHint = mapped.length > 0 ? `; live_origins=${mapped.slice(0, 4).join('|')}` : ''
    return `- ${route.method} ${route.pathTemplate} [source=${route.origin}${liveHint}; auth=${schemes}${flags.length > 0 ? `;${flags.join(',')}` : ''}]`
  }
  return `- ${route.method} ${route.origin}${route.pathTemplate} [auth=${schemes}${flags.length > 0 ? `;${flags.join(',')}` : ''}]`
}

function renderInvariantLines(invariants: readonly SecurityInvariant[]): string[] {
  return invariants.slice(0, MAX_INVARIANTS_RENDERED).map(invariant => {
    const targets = invariant.targetRouteKeys.length
    return `- ${invariant.kind} (priority ${invariant.priority}, ${targets} target route(s)); falsification requires: ${invariant.requiredEvidence.join(' + ')}`
  })
}

const MAX_PERSONA_ORIGINS_RENDERED = 6

/** Persona origin scope suffix: `; valid ONLY on: a, b; use principalId="anon" for all other origins` (empty when unknown/anon). */
function renderOriginScope(p: GridPrincipal): string {
  const list = p.originAllowlist
  if (list === undefined || p.privilegeTier === 'anon') return ''
  if (list.length === 0) return '; valid on NO approved origin (do not use for live requests)'
  const shown = list.slice(0, MAX_PERSONA_ORIGINS_RENDERED).join(', ')
  const more = list.length > MAX_PERSONA_ORIGINS_RENDERED ? ` (+${list.length - MAX_PERSONA_ORIGINS_RENDERED} more)` : ''
  return `; valid ONLY on: ${shown}${more}; use principalId="anon" for all other origins`
}

/**
 * C5-P1 single definition of live arm-only personas: every ACTIVE principal the scope policy withholds from
 * `allowedPrincipalIds` (the live seam's home-victim high-privilege personas). They are admitted ONLY on non-probe
 * arms (`http_send` `arm: "setup" | "control"`, `run_experiment` victim_setup / privileged_control / readback arms).
 */
export function armOnlyPrincipalIdsOf(principals: readonly GridPrincipal[], allowedPrincipalIds: readonly string[] | undefined): string[] {
  if (!allowedPrincipalIds || allowedPrincipalIds.length === 0) return []
  const allowSet = new Set(allowedPrincipalIds)
  return principals.filter(p => p.authState === 'active' && p.privilegeTier !== 'anon' && !allowSet.has(p.id)).map(p => p.id)
}

const PROBE_PERSONA_TAG = ' [PROBE]'
const SETUP_CONTROL_ONLY_TAG = ' [SETUP_CONTROL_ONLY — pass arm:"setup" or arm:"control" on http_send (or use it on run_experiment victim_setup / privileged_control / readback arms); NEVER the probe/attacker]'

function renderPersonaLines(principals: readonly GridPrincipal[], allowedPrincipalIds?: readonly string[], allowAnonSentinelException = false, liveOrigins?: readonly string[]): string[] {
  const allowSet = allowedPrincipalIds && allowedPrincipalIds.length > 0 ? new Set(allowedPrincipalIds) : null
  const armOnlyIds = new Set(armOnlyPrincipalIdsOf(principals, allowedPrincipalIds))
  const selectable: GridPrincipal[] = []
  const seen = new Set<string>()
  for (const principal of principals) {
    if (allowSet && !allowSet.has(principal.id)) continue
    selectable.push(principal)
    seen.add(principal.id)
  }
  if (allowSet) {
    for (const id of allowSet) {
      if (seen.has(id) || (id === 'anonymous' && seen.has('anon'))) continue
      const isAnon = id === 'anon' || id === 'anonymous'
      selectable.push({
        id, tenantId: isAnon ? 'public' : 'unresolved', role: isAnon ? 'unauthenticated' : 'member',
        privilegeTier: isAnon ? 'anon' : 'low', authState: 'active', multiTenant: false,
      })
      seen.add(id)
    }
  }
  const chosen = (selectable.length > 0 ? selectable : [...principals]).slice(0, 10)
  const armOnly = principals.filter(p => armOnlyIds.has(p.id)).slice(0, 6)
  const authRule = allowAnonSentinelException
    ? `Authenticate ONLY via principalId: NEVER pass Cookie or Authorization in headers (the broker owns persona credentials and denies caller-set ones) — EXCEPTION (principalId="anon" only): Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL} IS allowed on anon hops to test header-presence-only auth checks. A persona is valid ONLY on its listed origins; use principalId="anon" everywhere else.`
    : 'Authenticate ONLY via principalId: NEVER pass Cookie or Authorization in headers (the broker owns persona credentials and denies caller-set ones). A persona is valid ONLY on its listed origins; use principalId="anon" everywhere else.'
  const lines: string[] = [
    '## Available personas (pass exact principalId to http_send / race_burst; never invent secrets)',
    `Available principalIds: ${chosen.map(p => p.id).join(', ')}`,
    ...(armOnly.length > 0 ? [`Setup/control-only principalIds (victim/privileged arms only, never the probe): ${armOnly.map(p => p.id).join(', ')}`] : []),
    authRule,
  ]
  for (const p of [...chosen, ...armOnly]) {
    const armTag = armOnlyIds.has(p.id) ? SETUP_CONTROL_ONLY_TAG : allowSet && armOnlyIds.size > 0 ? PROBE_PERSONA_TAG : ''
    const tag = p.authState === 'revoked'
      ? ' [REVOKED — strictly for revocation-boundary verification]'
      : p.multiTenant
        ? ' [WRITE-CAPABLE MULTI-TENANT MEMBER — use for cross-tenant/cache-bleed & mutation probes]'
        : isWriteCapablePrincipal(p)
          ? ' [WRITE-CAPABLE MEMBER]'
          : p.privilegeTier !== 'anon'
            ? ' [READ-ONLY — use write-capable members for POST/PATCH/PUT/DELETE]'
            : ''
    lines.push(`- ${p.id}: role=${p.role} tenant=${p.tenantId} tier=${p.privilegeTier} auth=${p.authState} multiTenant=${p.multiTenant}${armTag}${tag}${renderOriginScope(p)}`)
  }
  const idorRecipe = renderCrossAccountIdorRecipe(chosen, liveOrigins)
  if (idorRecipe) lines.push(idorRecipe)
  return lines
}

function fitLinesToBudget(lines: readonly string[], budget: number, suffixWhenTrimmed: string): string {
  const kept: string[] = []
  let used = 0
  for (const line of lines) {
    const cost = kept.length === 0 ? line.length : line.length + 1
    if (used + cost > budget) break
    kept.push(line)
    used += cost
  }
  if (kept.length === lines.length) return kept.join('\n')
  let text = kept.join('\n')
  const marker = `\n${suffixWhenTrimmed}`
  while (text.length + marker.length > budget && text.length > 0) text = text.slice(0, Math.max(0, text.length - 100))
  return `${text}${marker}`.slice(0, budget)
}

function formatWireExemplarSummary(ex: WireExemplar): string {
  const hdrs: string[] = []
  if (ex.protocolHeaders.nextAction) hdrs.push(`Next-Action:${ex.protocolHeaders.nextAction}`)
  if (ex.protocolHeaders.xTrpcSource) hdrs.push(`x-trpc-source:${ex.protocolHeaders.xTrpcSource}`)
  if (ex.protocolHeaders.apolloRequirePreflight) hdrs.push(`apollo-require-preflight:${ex.protocolHeaders.apolloRequirePreflight}`)
  if (ex.protocolHeaders.contentType) hdrs.push(`ct:${ex.protocolHeaders.contentType}`)
  if (ex.protocolHeaders.hasCsrfToken) hdrs.push(`csrf:${ex.protocolHeaders.csrfHeaderName ?? 'present'}`)
  const body = ex.redactedBodySkeleton
  let bodyPart = ''
  if (body) {
    if (body.kind === 'graphql') {
      const vars = body.variablesShape ? ` vars=${JSON.stringify(body.variablesShape).slice(0, 100)}` : ''
      bodyPart = ` body=graphql(${body.graphqlOperationName ?? 'op'}${vars})`
    } else if (body.kind === 'form') {
      bodyPart = ` body=form[${(body.formFields ?? []).slice(0, 8).join(',')}]`
    } else if (body.jsonShape !== undefined) {
      bodyPart = ` body=${body.kind}:${JSON.stringify(body.jsonShape).slice(0, 120)}`
    } else if (body.preview) {
      bodyPart = ` body=${body.kind}:${body.preview.slice(0, 80)}`
    }
  }
  const idsPart = ex.extractedEntityIds.length > 0
    ? ` ids=[${ex.extractedEntityIds.slice(0, 4).map(id => `${id.fieldName}=${id.resourceId}`).join(', ')}]`
    : ''
  return `- ${ex.method} ${ex.origin}${ex.path} [status=${ex.responseStatus}; persona=${ex.personaLabel}${hdrs.length > 0 ? `; headers=${hdrs.join(',')}` : ''}]${bodyPart}${idsPart}`
}

/** One-way bounded Persona World State block (non-secret entity IDs grouped by persona/tenant/role + top wire templates). */
export function renderPersonaWorldState(input: PersonaWorldStateInput): string {
  const entries: readonly PersonaObjectEntry[] = input.personaLedger && input.personaLedger.size > 0 ? input.personaLedger.list() : []
  const templates: readonly WireExemplar[] = input.wireCatalog && input.wireCatalog.size > 0
    ? input.wireCatalog.topTemplates(6, input.allowedOrigins)
    : []
  if (entries.length === 0 && templates.length === 0) return ''
  const budget = clampBudget(input.maxChars, DEFAULT_WORLD_STATE_BUDGET)
  const lines: string[] = ['## Persona World State (non-secret IDs & working wire templates)']
  if (entries.length > 0) {
    const grouped = new Map<string, { ownerPersona: string; tenant: string; role: string; items: PersonaObjectEntry[] }>()
    for (const entry of entries) {
      const key = `${entry.ownerPersona.toLowerCase()}|${entry.tenant}|${entry.role}`
      const bucket = grouped.get(key)
      if (bucket) bucket.items.push(entry)
      else grouped.set(key, { ownerPersona: entry.ownerPersona, tenant: entry.tenant, role: entry.role, items: [entry] })
    }
    const groups = [...grouped.values()].sort((a, b) => a.tenant.localeCompare(b.tenant) || a.role.localeCompare(b.role) || a.ownerPersona.localeCompare(b.ownerPersona))
    lines.push('Known non-secret object IDs by persona (use for cross-org and intra-tenant role/secondary-FK differential checks):')
    for (const group of groups.slice(0, 6)) {
      const shown = group.items.slice(0, 8).map(e => `${e.fieldName}=${e.resourceId} (${e.entityKind})`).join(', ')
      const extra = group.items.length > 8 ? ` (+${group.items.length - 8} more)` : ''
      lines.push(`- ${group.ownerPersona} [tenant=${group.tenant} role=${group.role}]: ${shown}${extra}`)
    }
  }
  if (templates.length > 0) {
    lines.push('Working redacted wire templates (reuse exact protocol headers and body skeletons):')
    for (const ex of templates) lines.push(formatWireExemplarSummary(ex))
  }
  return fitLinesToBudget(lines, budget, '... (world state trimmed to budget)')
}

/** Byte-stable operating rules for the zero-wire inspection, direct-adjudication and host-experiment tools (contract-tested against `OPTION7_PI_TOOLS`). */
export const OPTION7_VERIFY_TOOL_RULES: readonly string[] = [
  '- Truncated preview (bodyTruncated): inspect_exchange({"exchangeId":"ex_N","jsonPath":"$.data.createNote.id"}) reads the full redacted body (exact path, or offset/limit pages); never guess ids.',
  '- verify_claim({"oracle":"...", <ex_N ids per tool schema>}) adjudicates recorded exchanges directly: tenancy_canary | intra_tenant_rbac_bfla | capability_lattice | field_scope_rls | identity_binding | anti_abuse_parity | flow_canary. On reject, record the named missingFacts exchange and retry.',
  '- mint_canary({"purpose":"victim_seed","principalId":"<victim>"}) returns a tenancy token: write it into ONE resource created by that persona (fresh token per attempt). run_experiment({"oracle":"...","canary":"...","arms":[...]}) runs victim_setup / probe / control arms on the host with fresh credentials + CSRF and replays cleanly; submit_verify_script({"script":"..."}) remains for ctx.http / ctx.browser / ctx.canary / ctx.race / ctx.oast reproducers.',
  '- flow_canary (any dialect): 1) mint_canary victim_seed for the victim; 2) victim creates a resource carrying it; 3) run_experiment({"oracle":"flow_canary","canary":"...","arms":[victim_setup, probe]}) or verify_claim({"oracle":"flow_canary","canary":"...","seedExchangeId":"ex_S","probeExchangeId":"ex_P","anonControlExchangeId":"ex_A"}).',
]

function sliceMatchesItem(slice: AuthXRayCodeSlice, files: ReadonlySet<string>): boolean {
  return files.has(slice.file) || [...files].some(f => f.length > 0 && (slice.file.endsWith(`/${f}`) || f.endsWith(`/${slice.file}`)))
}

/**
 * Focused 1-item dossier: the COMPLETE local context of one work item (full detail + verify recipe, guard diff, matching
 * handler slices, the exact-operation wire exemplar, entity-matched persona IDs) within one single-turn byte budget.
 * Blocks render whole, in that priority order; a block that cannot fit is reported (`[host] ... omitted`), never spliced.
 */
export function renderFocusedItemDossier(input: FocusedItemDossierInput): string {
  const budget = clampBudget(input.maxChars, DEFAULT_FOCUSED_DOSSIER_BUDGET), h = input.hypothesis as DossierHypothesis
  const blocks: Array<{ title: string; lines: string[] }> = [{ title: 'item', lines: [...renderHypothesisPreambleLines([h]), `### Focused dossier (1 item, complete context): ${hypothesisRoute(h).routePart || h.id}`, ...renderHypothesisEntryLines(h, 0, true)] }]
  const guard = [...(typeof input.guardDiff === 'string' ? [input.guardDiff] : input.guardDiff ?? []), h.authCheck && `this handler auth check: ${h.authCheck}`, h.ownershipCheck && `this handler ownership check: ${h.ownershipCheck}`,
    h.anomalyKind && `anomaly: ${h.anomalyKind}${h.authStrength ? ` (auth strength ${h.authStrength})` : ''}`].filter((g): g is string => typeof g === 'string' && g.trim().length > 0).map(g => `- ${g.trim()}`)
  if (guard.length > 0) blocks.push({ title: 'guard diff', lines: ['### Guard diff', ...guard] })
  const files = new Set([h.file, ...(h.relatedFiles ?? [])].filter((f): f is string => typeof f === 'string' && f.length > 0))
  for (const slice of [...(input.handlerSlices ?? [])].sort((a, b) => Number(sliceMatchesItem(b, files)) - Number(sliceMatchesItem(a, files)))) blocks.push({ title: `handler slice ${slice.file}:${slice.startLine}`, lines: [`### Handler slice ${slice.file}:${slice.startLine}-${slice.endLine} (${slice.reason})`, ...slice.code.split('\n')] })
  const itemPath = h.pathTemplate ? normalizePathTemplate(h.pathTemplate) : '', itemMethod = (h.method ?? '').toUpperCase()
  const exemplarPool = [...(input.wireExemplars ?? []), ...(input.wireCatalog && input.wireCatalog.size > 0 ? input.wireCatalog.topTemplates(input.wireCatalog.size, input.allowedOrigins) : [])]
  const exemplars = itemPath ? [...new Map(exemplarPool.filter(ex => normalizePathTemplate(ex.pathTemplate || ex.path) === itemPath && (!itemMethod || ex.method.toUpperCase() === itemMethod)).map(ex => [`${ex.method} ${ex.origin}${ex.path}`, ex] as const)).values()] : []
  if (exemplars.length > 0) blocks.push({ title: 'wire exemplar', lines: ['### Wire exemplar(s) for this exact operation (reuse protocol headers + body skeleton)', ...exemplars.map(formatWireExemplarSummary)] })
  const itemTokens = entityTokensOfPath(itemPath || h.routeOrAction || ''), byPersona = new Map<string, PersonaObjectEntry[]>()
  for (const e of itemTokens.size > 0 && input.personaLedger && input.personaLedger.size > 0 ? input.personaLedger.list() : []) {
    if (entityFitness(itemTokens, `/${e.entityKind}`) > 0) byPersona.set(`${e.ownerPersona}|${e.tenant}|${e.role}`, [...(byPersona.get(`${e.ownerPersona}|${e.tenant}|${e.role}`) ?? []), e])
  }
  if (byPersona.size > 0) blocks.push({ title: 'persona ids', lines: ['### Entity-matched persona object IDs (same entity type as this route; use for owner vs. attacker differentials)',
    ...[...byPersona.values()].map(g => `- ${g[0]!.ownerPersona} [tenant=${g[0]!.tenant} role=${g[0]!.role}]: ${g.map(e => `${e.fieldName}=${e.resourceId} (${e.entityKind})`).join(', ')}`)] })
  const out: string[] = [], omitted: string[] = []
  let used = 0
  for (const block of blocks) {
    const cost = block.lines.reduce((acc, l) => acc + l.length + 1, 0)
    if (out.length > 0 && used + cost > budget - 200) omitted.push(block.title); else { out.push(...block.lines); used += cost }
  }
  if (omitted.length > 0) out.push(`[host] ${omitted.length} dossier block(s) omitted for the single-turn budget (${omitted.join('; ')}); read them with read_source.`)
  return fitLinesToBudget(out, budget, '... (focused dossier trimmed to budget)')
}

/** One-way system prompt for one focused Asset Owner investigator. */
export function renderAssetOwnerSystemPrompt(input: AssetOwnerSystemPromptInput): string {
  const hypotheses = input.codeAuditHypotheses ?? input.asset.codeAuditHypotheses ?? []
  const hasInlinedSlices = input.hasSourceTools === true && Array.isArray(input.preInlinedCodeSlices) && input.preInlinedCodeSlices.length > 0
  // A 1-item asset (e.g. a Lead Market focused lead) gets the complete focused dossier as its primary context.
  const focused = hypotheses.length === 1
  const budget = clampBudget(input.maxChars, focused ? DEFAULT_FOCUSED_SYSTEM_BUDGET : (hasInlinedSlices || hypotheses.length > 0) ? DEFAULT_WHITEBOX_SYSTEM_BUDGET : DEFAULT_SYSTEM_BUDGET)
  const asset = input.asset
  const liveOrigins = [...new Set([
    ...(input.allowedOrigins ?? []),
    ...asset.origins.filter(isHttpOrigin),
  ].map(o => o.trim().toLowerCase()).filter(isHttpOrigin))]
  const lines: string[] = []
  lines.push('# Defensive verification mission: crown-jewel asset owner')
  lines.push(`You are the authorized security QA investigator for asset '${asset.assetId}' (${asset.category}).`)
  lines.push('Your goal is exclusively defensive: detect, differentially verify, and help remediate authorization weaknesses in this authorized target. Report evidence, never exploit it.')
  if (liveOrigins.length > 0) {
    lines.push('## Allowed Live Origins')
    lines.push(`Allowed Live Origins: ${liveOrigins.join(', ')} — NEVER send requests to unmapped hostnames like http://service-* or service:*.`)
  }
  const mapEntries = Object.entries(input.serviceOriginMap ?? {})
  if (mapEntries.length > 0) {
    lines.push('## Source service -> live origin mapping')
    for (const [svc, origins] of mapEntries.slice(0, 8)) {
      lines.push(`- ${svc} -> ${origins.length === 1 ? origins[0] : `probe across [${origins.join(', ')}]`}`)
    }
  }
  const shownHypotheses = hypotheses.length > 0
    ? selectOriginMatchedHypotheses(enrichHypothesesWithServerActions(hypotheses, input.runtimeServerActions), liveOrigins)
    : []
  const dossierSlices = new Set<AuthXRayCodeSlice>()
  if (focused && shownHypotheses.length === 1) {
    const h = shownHypotheses[0]!, files = new Set([h.file, ...(h.relatedFiles ?? [])].filter((f): f is string => typeof f === 'string' && f.length > 0))
    for (const slice of hasInlinedSlices ? input.preInlinedCodeSlices! : []) if (sliceMatchesItem(slice, files)) dossierSlices.add(slice)
    lines.push(...renderFocusedItemDossier({ hypothesis: h, handlerSlices: [...dossierSlices], personaLedger: input.personaLedger, wireCatalog: input.wireCatalog, allowedOrigins: liveOrigins, maxChars: Math.floor(budget * 0.55) }).split('\n'))
  } else if (shownHypotheses.length > 0) {
    lines.push(...renderCodeAuditHypothesisLines(shownHypotheses, Math.floor(budget * HYPOTHESIS_SECTION_SHARE), Math.floor(budget * INDEX_SECTION_SHARE), `hyp:${asset.assetId}`))
  }
  lines.push(...renderRuntimeServerActionLines(input.runtimeServerActions, liveOrigins))
  lines.push(`## Asset scope (${liveOrigins.length} live origin(s))`)
  for (const origin of liveOrigins.slice(0, 8)) lines.push(`- origin ${origin}`)
  lines.push('## Route surface (discovered)')
  lines.push(...renderBudgetedRouteLines(asset, input.serviceOriginMap, liveOrigins, Math.floor(budget * ROUTE_SECTION_SHARE)))
  lines.push(...renderPersonaLines(input.principals, input.allowedPrincipalIds, shownHypotheses.some(isHeaderPresenceOrGatewayHypothesis), liveOrigins))
  const worldState = renderPersonaWorldState({ personaLedger: input.personaLedger, wireCatalog: input.wireCatalog, allowedOrigins: liveOrigins })
  if (worldState.length > 0) lines.push(...worldState.split('\n'))
  lines.push('## Falsifiable security invariants (confirm or refute each)')
  const invariantLines = renderInvariantLines(asset.invariants)
  if (invariantLines.length > 0) lines.push(...invariantLines)
  else lines.push('- none derived; record observations and settle')
  if (typeof input.browserEndpointsCount === 'number' && input.browserEndpointsCount > 0) {
    lines.push(`## Browser discovery captured ${input.browserEndpointsCount} live endpoint observation(s) (already merged into the route surface above).`)
  }
  lines.push('## Operating rules')
  lines.push('- Use http_send and race_burst ONLY against Allowed Live Origins above using exact Available principalIds; attach capabilityId when replaying a minted capability and omit it on controls.')
  if (input.hasSourceTools === true) {
    lines.push(`- White-box budget discipline: read_source returns up to 120 numbered lines per call (page with startLine/endLine) and lists sibling files when given an appRoot directory path; pace read_source/grep_source at ~${MAX_SOURCE_CALLS_PER_ASSET} calls per asset (guidance, not a quota; top suspicious handler snippets are pre-inlined below), then IMMEDIATELY execute live http_send chains (POST/PATCH/PUT/GET), race_burst, and verify_chain across the mapped Allowed Live Origins.`)
    lines.push('- When code_graph is available, trace route -> middleware -> handler -> DB/ORM sink chains with it (route_handler, middleware_chain, callers) BEFORE raw grep_source/read_source.')
    if (input.hasRepoBash === true) lines.push(`${repoBashPromptRule()} Only an identical repo_bash call repeated with no new evidence is refused.`)
  }
  // Run-constant flag => byte-stable messages[0]; prove_hypothesis redirects single-hop authz verify_chain, so that recipe is never advertised beside it.
  if (isProveHypothesisOffered()) lines.push(PROVE_HYPOTHESIS_PROMPT_RULE, '- Call verify_chain({"terminalExchangeId":"ex_N"}) immediately as soon as a revoked-token access or forged-webhook state mutation succeeds (cross-tenant and role-boundary hypotheses go to prove_hypothesis). ALWAYS pass terminalExchangeId (the succeeding authenticated 2xx ex_N exchange — never anon).')
  else lines.push('- Call verify_chain({"terminalExchangeId":"ex_N"}) immediately as soon as a cross-tenant read, privilege escalation, revoked-token access, or forged-webhook state mutation succeeds. ALWAYS pass terminalExchangeId (the succeeding authenticated attacker/member 2xx ex_N exchange — never anon).', '- Tenancy & RBAC differentials: record a baseline exchange as the owning persona (ownerExchangeId), a denied control exchange (controlExchangeId), then the same request as the attacker/member persona (terminalExchangeId: authenticated 2xx ex_N, never anon); call verify_chain({"terminalExchangeId":"ex_N","oracle":"tenancy_canary","mode":"read","ownerExchangeId":"ex_M","controlExchangeId":"ex_K"}) for cross-tenant isolation or verify_chain({"terminalExchangeId":"ex_N","oracle":"intra_tenant_rbac_bfla","ownerExchangeId":"ex_M","controlExchangeId":"ex_K"}) for member-vs-owner role boundaries.')
  lines.push('- Unique-identity create/register/signup/invite routes (unique email, username, slug): use a fresh, never-before-submitted identifier on every create attempt (never re-submit one an earlier exchange already created, which only yields a duplicate 400/409). verify_chain re-binds those fields to a fresh per-attempt nonce on replay, so cite the successful 2xx creation exchange. Open self-registration (201) alone is not a finding unless chained (register -> login -> access a denied protected route).')
  lines.push('- Follow acquired capabilities (session tokens, invite tokens, API keys, delegation keys, signing keys, cookies) straight to terminal reads/mutations across all allowed live origins.')
  lines.push('- Opaque capability handles: vaulted secrets appear in previews as cap:cap<N>; attach capabilityId for standard header/cookie injection OR embed cap:cap<N> directly in http_send/race_burst path, query, headers, or body (host substitutes raw values fail-closed).')
  lines.push('- Cryptographic signing: call hmac_sign({"capabilityId":"cap<N>","message":"...","algorithm":"sha256","encoding":"hex"}) to compute host-side HMAC digests from vaulted signing keys without exposing key material.')
  lines.push('- Duplicate-key JSON & concurrency: pass duplicateKeyEntries: [[key, value], ...] to http_send or race_burst to serialize repeated JSON keys cleanly. Use race_burst only on isolated resources; use fork_branch for focused hypotheses; settle with complete once invariants are confirmed or refuted.')
  lines.push(...OPTION7_VERIFY_TOOL_RULES, VERDICT_GATE_PROMPT_RULE)
  if (typeof input.authXRayBrief === 'string' && input.authXRayBrief.length > 0) {
    lines.push('## White-box auth X-ray brief (static analysis)')
    lines.push(input.authXRayBrief)
  }
  const remainingSlices = hasInlinedSlices ? input.preInlinedCodeSlices!.filter(slice => !dossierSlices.has(slice)) : []
  if (remainingSlices.length > 0) {
    lines.push('## Pre-inlined suspicious handler snippets (white-box)')
    for (const slice of remainingSlices) {
      lines.push(`### ${slice.file}:${slice.startLine}-${slice.endLine} (${slice.reason})`)
      lines.push(...slice.code.split('\n'))
    }
  }
  return fitLinesToBudget(lines, budget, '... (system prompt trimmed to budget)')
}

/** Routes in triage priority order while their budget share lasts, then an explicit total / omitted / cursor line. */
function renderBudgetedRouteLines(asset: CrownJewelAsset, serviceOriginMap: AssetOwnerSystemPromptInput['serviceOriginMap'], liveOrigins: readonly string[], share: number): string[] {
  const { lines, next } = takeWithinBudget(asset.routes, 0, share, route => [renderRouteLine(route, serviceOriginMap, liveOrigins)])
  return next < asset.routes.length ? [...lines, renderOmissionLine('route(s)', next, asset.routes.length, `routes:${asset.assetId}:${next}`, 'the kickoff route directory and code_graph route_handler / grep_source reach the rest.')] : lines
}

/** One-way fork directive appended into the child branch's delta (never into the frozen prefix). */
export function renderForkDirective(input: ForkDirectiveInput, maxChars?: number): string {
  const budget = clampBudget(maxChars, DEFAULT_DIRECTIVE_BUDGET)
  const lines: string[] = []
  lines.push(`# Fork directive ${input.branchId} (from ${input.parentBranchId}, depth ${input.depth})`)
  lines.push(`Asset ${input.assetId} — reason: ${input.reason}`)
  lines.push('Focus routes for this branch:')
  for (const route of input.focusRoutes.slice(0, 6)) lines.push(renderRouteLine(route))
  if (input.focusRoutes.length > 6) lines.push(`- ... ${input.focusRoutes.length - 6} more focus route(s)`)
  lines.push(`Invariant focus for this branch: ${input.invariants.length > 0 ? input.invariants.join(', ') : 'none'}`)
  lines.push('Investigate only this branch focus; keep the shared prefix untouched so provider prompt caching stays byte-identical.')
  return fitLinesToBudget(lines, budget, '... (directive trimmed to budget)')
}

function digestLine(event: EvidenceBusEvent): string {
  switch (event.kind) {
    case 'capability_minted':
      return `- capability ${event.capabilityId} minted on ${event.origin}${event.pathTemplate} by principal ${event.principalId} (exchange ${event.sourceExchangeId})`
    case 'access_unlocked': {
      const from = event.fromStatus === null ? 'no-request' : String(event.fromStatus)
      return `- unlock: ${event.method} ${event.origin}${event.pathTemplate} moved ${from} -> ${event.toStatus} via capability ${event.capabilityId} (principal ${event.principalId})`
    }
    case 'auth_asymmetry':
      return `- auth asymmetry [${event.severity}] ${event.method} ${event.path} on service ${event.service}: ${event.asymmetryKind}; expected guards: ${event.missingGuards.join(',') || 'unknown'}`
    case 'browser_endpoint':
      return `- browser discovery: ${event.method} ${event.origin}${event.pathTemplate} (${event.source})`
    case 'race_anomaly':
      return `- race anomaly: ${event.method} ${event.origin}${event.pathTemplate} -> ${event.successCount}/${event.totalSockets} concurrent successes; duplicateKeyUsed=${event.duplicateKeyUsed}`
    case 'invariant_falsified':
      return `- invariant falsified: ${event.invariantKind} on asset ${event.assetId} by principal ${event.principalId}${event.findingId !== undefined ? ` (finding ${event.findingId})` : ''}: ${event.summary}`
    default:
      return '- unknown evidence event'
  }
}

/** One-way unread evidence digest for one asset owner turn (typed events -> bounded text). */
export function renderEvidenceBusDigest(events: readonly EvidenceBusEvent[], maxChars?: number): string {
  const budget = clampBudget(maxChars, DEFAULT_DIGEST_BUDGET)
  if (!Array.isArray(events) || events.length === 0) return ''
  const lines: string[] = [`# Evidence bus unread digest (${events.length} event(s))`]
  for (const event of events) lines.push(digestLine(event))
  return fitLinesToBudget(lines, budget, '... (digest trimmed to budget)')
}

/** One-way compiled-draft hint appended before differential verification of a causal chain. */
export function renderCompiledDraftHint(draft: CompiledReplayDraft, maxChars?: number): string {
  const budget = clampBudget(maxChars, DEFAULT_DRAFT_BUDGET)
  const lines: string[] = []
  lines.push('# Auto-compiled causal replay draft ready for differential verification')
  lines.push(
    `- terminal: ${draft.terminal.method} ${draft.terminal.origin}${draft.terminal.path} (status ${draft.terminal.status}, tier ${draft.terminal.impactTier}, family ${draft.terminal.resourceFamily})`,
  )
  lines.push(`- chain: ${draft.hops.length} hop(s), ${draft.causalEdges.length} causal binding(s); control source ${draft.control.source}`)
  if (draft.control.observedStatus !== undefined) lines.push(`- observed control status: ${draft.control.observedStatus}`)
  const readbacks: string[] = []
  if (draft.terminal.readbacks.preMutation !== undefined) readbacks.push(draft.terminal.readbacks.preMutation.source)
  if (draft.terminal.readbacks.postMutation !== undefined) readbacks.push(draft.terminal.readbacks.postMutation.source)
  if (readbacks.length > 0) lines.push(`- state readbacks: ${readbacks.join(', ')}`)
  lines.push(
    `- diagnostics: cycleBreaks=${draft.diagnostics.cycleBreaks.length} depthTruncations=${draft.diagnostics.depthTruncations.length} prunedExchanges=${draft.diagnostics.prunedExchangeCount} redactedSecrets=${draft.diagnostics.redactedSecretCount}`,
  )
  lines.push('- proposed remediation follows the compiled replay spec; confirm only through the differential verifier.')
  return fitLinesToBudget(lines, budget, '... (draft hint trimmed to budget)')
}
