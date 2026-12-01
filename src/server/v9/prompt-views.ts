/**
 * V9-B Prompt Views — strictly ONE-WAY pure rendering functions (TypedIR -> string).
 *
 * Zero regexes, zero reverse-parsing: these views render typed records into bounded,
 * deterministic investigator prompt text and never interpret prose back into structure.
 * All copy is framed in defensive QA / verification terminology. Every renderer clamps its
 * output to an explicit `maxChars` budget by trimming whole lines (never mid-semantic splices).
 */
import type { CrownJewelAsset, SecurityInvariant, SecurityInvariantKind } from './asset-triage.ts'
import type { CompiledReplayDraft } from './causal-autocompiler.ts'
import type { EvidenceBusEvent } from './evidence-bus.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'

export interface AssetOwnerSystemPromptInput {
  readonly asset: CrownJewelAsset
  readonly principals: readonly GridPrincipal[]
  readonly authXRayBrief?: string
  readonly browserEndpointsCount?: number
  readonly maxChars?: number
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

const DEFAULT_SYSTEM_BUDGET = 6000
const DEFAULT_DIGEST_BUDGET = 1800
const DEFAULT_DRAFT_BUDGET = 1200
const DEFAULT_DIRECTIVE_BUDGET = 900
const MAX_ROUTES_RENDERED = 14
const MAX_INVARIANTS_RENDERED = 6

function clampBudget(requested: number | undefined, fallback: number): number {
  return typeof requested === 'number' && Number.isFinite(requested) ? Math.max(120, Math.floor(requested)) : fallback
}

function renderRouteLine(route: GridRoute): string {
  const flags: string[] = []
  if (route.isMutation) flags.push('mutation')
  if (route.isAuthInfra) flags.push('auth_infra')
  if (!route.authoritative) flags.push('symbolic')
  const schemes = route.authSchemes.length > 0 ? route.authSchemes.slice(0, 4).join(',') : 'none'
  return `- ${route.method} ${route.origin}${route.pathTemplate} [auth=${schemes}${flags.length > 0 ? `;${flags.join(',')}` : ''}]`
}

function renderInvariantLines(invariants: readonly SecurityInvariant[]): string[] {
  return invariants.slice(0, MAX_INVARIANTS_RENDERED).map(invariant => {
    const targets = invariant.targetRouteKeys.length
    return `- ${invariant.kind} (priority ${invariant.priority}, ${targets} target route(s)); falsification requires: ${invariant.requiredEvidence.join(' + ')}`
  })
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
  const budget = clampBudget(input.maxChars, DEFAULT_SYSTEM_BUDGET)
  const asset = input.asset
  const lines: string[] = []
  lines.push('# Defensive verification mission: crown-jewel asset owner')
  lines.push(`You are the authorized security QA investigator for asset '${asset.assetId}' (${asset.category}).`)
  lines.push('Your goal is exclusively defensive: detect, differentially verify, and help remediate authorization weaknesses in this authorized target. Report evidence, never exploit it.')
  lines.push(`## Asset scope (${asset.origins.length} origins)`)
  for (const origin of asset.origins.slice(0, 8)) lines.push(`- origin ${origin}`)
  lines.push('## Route surface (discovered)')
  for (const route of asset.routes.slice(0, MAX_ROUTES_RENDERED)) lines.push(renderRouteLine(route))
  if (asset.routes.length > MAX_ROUTES_RENDERED) lines.push(`- ... ${asset.routes.length - MAX_ROUTES_RENDERED} more route(s) omitted for budget`)
  lines.push('## Acting principals (authorized personas for this run)')
  for (const principal of input.principals.slice(0, 8)) {
    lines.push(
      `- ${principal.id}: tenant=${principal.tenantId} role=${principal.role} tier=${principal.privilegeTier} auth=${principal.authState} multiTenant=${principal.multiTenant}`,
    )
  }
  lines.push('## Falsifiable security invariants (confirm or refute each)')
  const invariantLines = renderInvariantLines(asset.invariants)
  if (invariantLines.length > 0) lines.push(...invariantLines)
  else lines.push('- none derived; record observations and settle')
  if (typeof input.authXRayBrief === 'string' && input.authXRayBrief.length > 0) {
    lines.push('## White-box auth X-ray brief (static analysis)')
    lines.push(input.authXRayBrief)
  }
  if (typeof input.browserEndpointsCount === 'number' && input.browserEndpointsCount > 0) {
    lines.push(`## Browser discovery captured ${input.browserEndpointsCount} live endpoint observation(s) (already merged into the route surface above).`)
  }
  lines.push('## Operating rules')
  lines.push('- Use http_send for differential probes; attach capabilityId when replaying a minted capability; controls must omit it.')
  lines.push('- Use race_burst only on isolated resources; duplicate-key JSON bodies are constructed via the provided duplicateKeyEntries option.')
  lines.push('- Use fork_branch to parallelize a hypothesis without losing prompt-cache identity; use verify_chain to compile and differentially confirm a causal chain.')
  lines.push('- Settle with complete once every invariant is confirmed or refuted with recorded evidence.')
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
