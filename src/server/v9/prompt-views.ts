/**
 * V9-B Prompt Views — strictly ONE-WAY pure rendering functions (TypedIR -> string).
 *
 * Zero regexes, zero reverse-parsing: these views render typed records into bounded,
 * deterministic investigator prompt text and never interpret prose back into structure.
 * All copy is framed in defensive QA / verification terminology. Every renderer clamps its
 * output to an explicit `maxChars` budget by trimming whole lines (never mid-semantic splices).
 */
import type { CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
import type { AuthXRayReport } from './auth-xray.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import type { EvidenceBusEvent } from './evidence-bus.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { AuthXRayCodeSlice } from './source-tools.ts'

export interface AssetOwnerSystemPromptInput {
  readonly asset: CrownJewelAsset
  readonly principals: readonly GridPrincipal[]
  readonly allowedPrincipalIds?: readonly string[]
  readonly allowedOrigins?: readonly string[]
  readonly serviceOriginMap?: Readonly<Record<string, readonly string[]>>
  readonly hasSourceTools?: boolean
  readonly authXRayBrief?: string
  readonly preInlinedCodeSlices?: readonly AuthXRayCodeSlice[]
  readonly browserEndpointsCount?: number
  readonly maxChars?: number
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
const DEFAULT_WHITEBOX_SYSTEM_BUDGET = 12_800
const DEFAULT_DIGEST_BUDGET = 1800
const DEFAULT_DRAFT_BUDGET = 1200
const DEFAULT_DIRECTIVE_BUDGET = 900
const MAX_ROUTES_RENDERED = 14
const MAX_INVARIANTS_RENDERED = 6
const GENERIC_PATH_SEGMENTS: ReadonlySet<string> = new Set(['api', 'v1', 'v2', 'v3', 'v4', 'v5', 'rest', 'svc', 'service', 'services', ':id'])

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

function renderPersonaLines(principals: readonly GridPrincipal[], allowedPrincipalIds?: readonly string[]): string[] {
  const allowSet = allowedPrincipalIds && allowedPrincipalIds.length > 0 ? new Set(allowedPrincipalIds) : null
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
  const lines: string[] = [
    '## Available personas (pass exact principalId to http_send / race_burst / verify_chain; never invent secrets)',
    `Available principalIds: ${chosen.map(p => p.id).join(', ')}`,
  ]
  for (const p of chosen) {
    const note = p.authState === 'revoked' ? ' [REVOKED — strictly for revocation-boundary verification]' : ''
    lines.push(`- ${p.id}: role=${p.role} tenant=${p.tenantId} tier=${p.privilegeTier} auth=${p.authState} multiTenant=${p.multiTenant}${note}`)
  }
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

/** One-way system prompt for one focused Asset Owner investigator. */
export function renderAssetOwnerSystemPrompt(input: AssetOwnerSystemPromptInput): string {
  const hasInlinedSlices = input.hasSourceTools === true && Array.isArray(input.preInlinedCodeSlices) && input.preInlinedCodeSlices.length > 0
  const budget = clampBudget(input.maxChars, hasInlinedSlices ? DEFAULT_WHITEBOX_SYSTEM_BUDGET : DEFAULT_SYSTEM_BUDGET)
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
  lines.push(`## Asset scope (${liveOrigins.length} live origin(s))`)
  for (const origin of liveOrigins.slice(0, 8)) lines.push(`- origin ${origin}`)
  lines.push('## Route surface (discovered)')
  for (const route of asset.routes.slice(0, MAX_ROUTES_RENDERED)) lines.push(renderRouteLine(route, input.serviceOriginMap, liveOrigins))
  if (asset.routes.length > MAX_ROUTES_RENDERED) lines.push(`- ... ${asset.routes.length - MAX_ROUTES_RENDERED} more route(s) omitted for budget`)
  lines.push(...renderPersonaLines(input.principals, input.allowedPrincipalIds))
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
    lines.push('- White-box budget discipline: spend AT MOST 3-5 turns on read_source/grep_source (hard cap: 8 calls per asset; top suspicious handler snippets are pre-inlined below), then IMMEDIATELY execute live http_send chains (POST/PATCH/PUT/GET), race_burst, and verify_chain across the mapped Allowed Live Origins.')
  }
  lines.push('- Call verify_chain({"terminalExchangeId":"..."}) immediately as soon as a cross-tenant read, privilege escalation, revoked-token access, or forged-webhook state mutation succeeds.')
  lines.push('- Follow acquired capabilities (session tokens, invite tokens, API keys, delegation keys, signing keys, cookies) straight to terminal reads/mutations across all allowed live origins.')
  lines.push('- Opaque capability handles: vaulted secrets appear in previews as cap:cap<N>; attach capabilityId for standard header/cookie injection OR embed cap:cap<N> directly in http_send/race_burst path, query, headers, or body (host substitutes raw values fail-closed).')
  lines.push('- Cryptographic signing: call hmac_sign({"capabilityId":"cap<N>","message":"...","algorithm":"sha256","encoding":"hex"}) to compute host-side HMAC digests from vaulted signing keys without exposing key material.')
  lines.push('- Duplicate-key JSON & concurrency: pass duplicateKeyEntries: [[key, value], ...] to http_send or race_burst to serialize repeated JSON keys cleanly. Use race_burst only on isolated resources; use fork_branch for focused hypotheses; settle with complete once invariants are confirmed or refuted.')
  if (typeof input.authXRayBrief === 'string' && input.authXRayBrief.length > 0) {
    lines.push('## White-box auth X-ray brief (static analysis)')
    lines.push(input.authXRayBrief)
  }
  if (hasInlinedSlices) {
    lines.push('## Pre-inlined suspicious handler snippets (white-box)')
    for (const slice of input.preInlinedCodeSlices!) {
      lines.push(`### ${slice.file}:${slice.startLine}-${slice.endLine} (${slice.reason})`)
      lines.push(...slice.code.split('\n'))
    }
  }
  return fitLinesToBudget(lines, budget, '... (system prompt trimmed to budget)')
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
