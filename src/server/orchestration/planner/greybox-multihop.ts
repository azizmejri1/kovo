/**
 * Universal LLM-driven grey-box multi-hop synthesis, Mode-A composite proof obligation,
 * structured persona forwarding, and strike-1 preflight / composite-rejection repair helpers.
 *
 * Strictly zero app/route hardcoding and strictly 0% execution when `--no-llm` / `capabilityTier === 0`.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { extractDeclaredOperations, parseDeclaredChainHops, type WorldGraphDeclaredOperation, type WorldGraphSpecInput } from '../../discovery/graph/world-graph.ts'
import {
  BEHAV_DOSSIER_PROMPT_MAX_BYTES,
  collectGreyBoxBehavioralDossier,
  compactBehavioralDossierForPrompt,
  type BehavioralDossierInput,
  type GreyBoxBehavioralDossier,
} from '../../discovery/providers/greybox-behavioral-dossier.ts'
import { derivePersonaTenancy, isMultiTenantTenancy, type LlmPlannerStepProposal, type PersonaTenancy, type PersonaTenancyInput } from '../../llm-planner.ts'
import { classifyPersonaMetadata, type PersonaPrivilegeClassification } from '../../persona-privilege.ts'
import { summarizeKovoVerifyOutcome, type KovoVerifyToolResult } from '../../runtime/agent/agent-prompts.ts'
import type { Assignment, ChainStep, Fact, Run, Store } from '../../store.ts'
import {
  buildGreyBoxOperationPersonaCoverage,
  formatCanonicalChainHops,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
  normalizeHopEndpoint,
  synthesizeCoverageGuidedGreyBoxChains,
  type GreyBoxOperationPersonaCoverage,
  type StructuredChainHopInput,
  type StructuredMultiHopStepFields,
} from './greybox-coverage.ts'
import { summarizeGreyBoxArchetypes } from './greybox-fanout-archetypes.ts'

export {
  formatCanonicalChainHops,
  MODE_A_COMPOSITE_PROOF_DIRECTIVE,
  type StructuredChainHopInput,
  type StructuredMultiHopStepFields,
}
export interface StructuredPublicPersona { handle: string; roleLabel: string; originAllowlist: string[]; tenantRef?: string | null; privilege?: string | null; configIndex: number }
export interface GreyBoxPersonaProfile {
  handle: string; privilege: PersonaPrivilegeClassification['privilege']; tier: PersonaPrivilegeClassification['tier']
  tenants: string[]; rolesByTenant: Record<string, string>; multiTenant: boolean; revokedStale: boolean; elevated: boolean; allowedAsHop1Entry: boolean
}

export const KOVO_VERIFY_PROOF_CALL_RE =
  /\.\s*prove\s*\(|\b(?:verify_composite_proof|prove_composite|proveComposite|prove_[a-z_]+|prove[A-Z][A-Za-z]+|verify_[a-z_]+|submit_[a-z_]+)\s*\(/

const STRIP_JS_COMMENTS_RE = /\/\*[\s\S]*?\*\/|(^|[^:\\])\/\/[^\n]*/gm
const COMPOSITE_REPAIR_REASONS = new Set(['terminal_impact_unproven', 'derived_credential_requires_composite'])
const COMPOSITE_REPAIR_HINT =
  'Repair: probe missing hops cheaply with request_http / request_http_batch first, then switch from standalone prove_access_boundary to ctx.chain(...).prove() / ctx.prove_composite(...) (Mode A fresh_clean_replay), binding a pre-chain { arm: "control" } ch.control(...) request to the terminal route before Hop 1, sealing derived tokens/handles via ch.seal(...) / ctx.seal_capability so every ch.hop(...) reaches terminalHopId, and proving unauthorized terminal impact in ONE cohesive script.'
const GREYBOX_WORKER_BINDING_GUIDANCE =
  'Execution hygiene: (a) harvest concrete entity IDs, slugs, folder/project/resource names, and any persona-accessible API tokens/PATs/keys from initial read/variable/list endpoints BEFORE probing downstream parameterized/search/stream/mutating routes (never fabricate placeholder IDs); (b) when a persona holds multiple credential forms (cookie + PAT/API token/bearer header) or a prior hop leaks a minted session/token/PAT/SCIM credential, bind THAT exact credential form by sealing it via ctx.seal_capability and passing { capability: { handle, target: "bearer" } } (or cookie/header) while OMITTING as/persona — never set raw Authorization or fall back to the original low-priv persona; (c) when a prior response leaks any signing secret/salt/key (*Secret/*Salt/*Key/hmac*) and a downstream webhook/signed POST returns 401/403, seal it (kind: "hmac_key") and sign the payload with ctx.hmac_sign (outside ch.hop/ch.step) before posting; (d) when a non-JSON/CSV cross-tenant export URL has a query param referencing own tenant (?tenant=<own>), include a 2xx own-tenant baseline GET on the same route shape (swapping only the tenant path segment to own tenant) so the host verifies the foreign CSV diff; (e) on generic search/query/index/listing/filter probes use attacker-side single-tenant low-priv personas of the primary tenant (never multi-tenant/dual-member or secondary/peer-tenant personas unless the step explicitly targets a cross-tenant resource), and on OAuth/redirect routes test registered redirect_uri + relative subpath parameters (next, state, return_to) separately; (f) send every request to the exact origin its route was discovered on with the credential kind of its declared auth scheme (auth=...), and on a 404 carrying originHint retry the hinted origin / path casing instead of guessing.'

/** Forward full structured persona metadata (`privilege`, `tenantRef`, `configIndex`) from a run grant. */
export function structuredPersonasFromGrant(grant: {
  personas?: ReadonlyMap<string, { handle: string; roleLabel: string; originAllowlist: string[]; tenantRef?: string | null; privilege?: string | null }>
}): StructuredPublicPersona[] {
  return [...(grant.personas?.values() ?? [])].map((p, configIndex) => ({
    handle: p.handle, roleLabel: p.roleLabel, originAllowlist: p.originAllowlist,
    tenantRef: p.tenantRef ?? null, privilege: p.privilege ?? null, configIndex,
  }))
}

export function isStructuredMultiHopStep(step: StructuredMultiHopStepFields): boolean {
  return step.stepKind === 'multi_hop_chain' || (step.chainHops?.length ?? 0) >= 2
}

/**
 * Phase-0 pre-Round-0 Grey-Box behavioral recon orchestrator: runs `collectGreyBoxBehavioralDossier`
 * only when `!sourceMounted && capabilityTier > 0 && !noLlm`, compacts to <= 10 KB, persists as a
 * non-secret `greybox_behavioral_dossier` run fact (so WorldGraph picks it up on Round 1+), and
 * returns the compact dossier for Round-0 threat-model synthesis. Never emits findings directly.
 */
export async function collectAndPersistGreyBoxBehavioralDossier(
  input: BehavioralDossierInput & { storage: Store; run: Run; anchorWorker: Assignment },
): Promise<GreyBoxBehavioralDossier | null> {
  if (input.sourceMounted || input.capabilityTier <= 0 || input.noLlm) return null
  const raw = await collectGreyBoxBehavioralDossier(input)
  if (!raw) return null
  const compact = compactBehavioralDossierForPrompt(raw, BEHAV_DOSSIER_PROMPT_MAX_BYTES)
  const defaultOrigin = input.approvedOrigins[0] ?? input.run.candidates[0]?.origin ?? ''
  if (defaultOrigin) {
    const elicitedCount = compact.routes.filter(r => Boolean(r.elicitedError)).length
    const summary = `Grey-box Stage-1 behavioral dossier (${compact.probesExecuted} probes): ${compact.anomalies.length} anomalies, ${compact.producerConsumerLinks.length} producer->consumer links, ${elicitedCount} elicited schemas, ${compact.graphql.length} graphql.`
    try {
      input.storage.addFact(input.run, input.anchorWorker, {
        kind: 'note',
        origin: defaultOrigin,
        summary: summary.slice(0, 580),
        sourceOrigins: [...input.approvedOrigins],
        data: { subkind: 'greybox_behavioral_dossier', producer: 'phase0_behavioral_dossier', dossier: compact },
      })
    } catch {
      // Advisory persistence failure must never block Round-0 threat-model synthesis
    }
  }
  return compact
}

/**
 * Grey-box Round-0 threat-model synthesis input: strictly LLM-only (`!sourceMounted && capabilityTier > 0 && profilesCount > 0`).
 * Projects a compact schema-only OpenAPI operation catalog across all approved origins + persona tenancy/profiles
 * + Phase-0 endpointParams/apiDependencies + optional compact <= 10 KB Stage-1 behavioral dossier.
 */
export function buildGreyBoxThreatModelContext(input: {
  sourceMounted: boolean; capabilityTier: number; profilesCount: number; approvedOrigins: readonly string[]
  specs: readonly WorldGraphSpecInput[]; endpoints: readonly { origin: string; method: string; pathTemplate: string }[]
  endpointParams: readonly unknown[]; apiDependencies: readonly unknown[]; personas: readonly PersonaTenancyInput[]
  behavioralDossier?: GreyBoxBehavioralDossier | null
}): { specs: Array<{ name: string; kind: string; origin?: string | null; preview: string }>; personaTenancy: PersonaTenancy[]; observation: Record<string, unknown> } | null {
  if (input.sourceMounted || input.capabilityTier <= 0 || input.profilesCount <= 0) return null
  const normalizedParams = input.endpointParams.flatMap(raw => {
    if (!raw || typeof raw !== 'object') return []
    const r = raw as Record<string, unknown>
    const name = typeof r.name === 'string' ? r.name : typeof r.param === 'string' ? r.param : ''
    return name ? [{ origin: typeof r.origin === 'string' ? r.origin : undefined, method: typeof r.method === 'string' ? r.method : undefined, pathTemplate: typeof r.pathTemplate === 'string' ? r.pathTemplate : typeof r.path === 'string' ? r.path : undefined, name }] : []
  })
  const originCount = Math.max(1, input.approvedOrigins.length)
  const ops = extractDeclaredOperations({
    specs: input.specs, endpoints: input.endpoints, endpointParams: normalizedParams,
    approvedOrigins: input.approvedOrigins, maxOperations: Math.min(240, Math.max(160, originCount * 48)),
  })
  const byOrigin = new Map<string, string[]>()
  const countsByOrigin = new Map<string, { total: number; reads: number; writes: number }>()
  for (const op of ops) {
    const meta = [op.authScheme ?? op.authRequirement ? `auth=${op.authScheme ?? op.authRequirement}` : '', op.eventStream ? 'stream=text/event-stream' : '', op.params?.length ? `params=[${op.params.join(',')}]` : '', op.bodyKeys?.length ? `body=[${op.bodyKeys.join(',')}]` : ''].filter(Boolean).join(' ')
    const opTarget = op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate
    const list = byOrigin.get(op.origin) ?? []; list.push(`${originCount > 1 ? `${op.origin} ` : ''}${op.method} ${opTarget}${meta ? ` (${meta})` : ''}`); byOrigin.set(op.origin, list)
    const stat = countsByOrigin.get(op.origin) ?? { total: 0, reads: 0, writes: 0 }
    stat.total += 1; if (MUTATING_HTTP_METHODS.has(op.method)) stat.writes += 1; else stat.reads += 1; countsByOrigin.set(op.origin, stat)
  }
  const compactSpecs = [...byOrigin.entries()].map(([origin, lines]) => ({
    name: `openapi-catalog:${origin}`, kind: 'openapi_catalog', origin, preview: lines.join('\n').slice(0, 6400),
  }))
  const personaTenancy = derivePersonaTenancy(input.personas)
  const tenancyByHandle = new Map(personaTenancy.map(entry => [entry.handle.toLowerCase(), entry.rolesByTenant]))
  const personaProfiles: GreyBoxPersonaProfile[] = input.personas.map(p => {
    const cls = classifyPersonaMetadata({ handle: p.handle, roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege })
    const revokedStale = isRevokedStalePersona(p, cls), multiTenant = !cls.elevated && isMultiTenantPersona(cls)
    return {
      handle: p.handle, privilege: revokedStale ? 'revoked' : cls.privilege,
      tier: revokedStale ? 'revoked_stale' : multiTenant ? 'multi_tenant' : cls.tier,
      tenants: cls.tenants, rolesByTenant: tenancyByHandle.get(p.handle.toLowerCase()) ?? {},
      multiTenant, revokedStale, elevated: cls.elevated, allowedAsHop1Entry: !cls.elevated,
    }
  })
  const revokedStalePersonas = personaProfiles.filter(p => p.revokedStale).map(p => p.handle)
  const multiTenantPersonas = personaProfiles.filter(p => p.multiTenant).map(p => p.handle)
  const disallowedHop1Personas = personaProfiles.filter(p => !p.allowedAsHop1Entry).map(p => p.handle)
  const personaGuidanceParts: string[] = [
    'Never assign an elevated persona onto Hop 1 (prevents persona_shortcut_rejected); start Hop 1 from an unauthenticated, revoked/stale, or low-privilege persona and explicitly describe multi-persona handoffs (e.g., unauth/revoked/low-priv Hop 1 -> leaked/minted capability -> downstream tenant/privileged terminal). On search/query/filter endpoints, start Hop 1 only with a primary standard member or revoked/stale persona (never multi-tenant or cross-tenant member).',
  ]
  if (revokedStalePersonas.length > 0) personaGuidanceParts.push(`Revoked/stale personas available (${revokedStalePersonas.join(', ')}): synthesize stale-session / revoked-token / former-member credential reuse chains assigning that persona as Hop 1 role.`)
  if (multiTenantPersonas.length > 0) personaGuidanceParts.push(`Multi-tenant personas available (${multiTenantPersonas.join(', ')}): synthesize cross-tenant pivot / session-context confusion chains leveraging their multi-org memberships as Hop 1 role (excluding search/query/filter Hop 1).`)
  const coverage: GreyBoxOperationPersonaCoverage = buildGreyBoxOperationPersonaCoverage({
    declaredOperations: ops,
    personas: personaProfiles,
    maxEntries: 36,
  })
  const compactDossier = input.behavioralDossier
    ? compactBehavioralDossierForPrompt(input.behavioralDossier, BEHAV_DOSSIER_PROMPT_MAX_BYTES)
    : null
  const dossierDirective = compactDossier
    ? 'Stage-1 live behavioralDossier attached (keys/statuses/headers only; never emit findings directly — every finding still requires full Mode-A kovo_verify fresh_clean_replay confirmation): prioritize observed behavioral anomalies (revoked_persona_2xx, public_cache_with_custom_header, dual_tenant_cross_org_diff, cross_tenant_or_unauth_2xx, redirect_3xx_location), elicited 400/403/422 required field/header contracts (elicitedError), GraphQL/SSE schemas, and cross-origin producerConsumerLinks when synthesizing multi-hop chains.'
    : ''
  const observation: Record<string, unknown> = {
    kind: 'greybox_multihop_synthesis', approvedOrigins: [...input.approvedOrigins],
    operationsByOrigin: Object.fromEntries(countsByOrigin.entries()),
    declaredOperationsCount: ops.length,
    declaredOperations: ops.slice(0, Math.min(200, Math.max(120, originCount * 40))),
    personaTenancy, personaProfiles,
    ...(revokedStalePersonas.length ? { revokedStalePersonas } : {}),
    ...(multiTenantPersonas.length ? { multiTenantPersonas } : {}),
    ...(disallowedHop1Personas.length ? { disallowedHop1Personas } : {}),
    ...(coverage.uncoveredOperations.length ? {
      uncoveredOperationMatrix: coverage.uncoveredOperations,
      uncoveredBySurface: coverage.uncoveredBySurface,
      availablePersonaTiers: coverage.availablePersonaTiers,
    } : {}),
    ...(compactDossier ? { behavioralDossier: compactDossier } : {}),
    apiDependenciesCount: input.apiDependencies.length,
    directive: [
      'Grey-box multi-hop synthesis (no mounted source): synthesize 3-6 end-to-end 2-5 hop initialSteps with stepKind="multi_hop_chain", ordered chainHops=[{hop,origin,method,endpoint,role}], and terminalVulnClass. Connect discovery/leak/mint/webhook/stream/search/cache/export producers across ANY approved origins to privileged/cross-tenant/export/admin/mutating terminals (do NOT emit fixed 2-hop same-prefix pairs ending on intermediate stubs).',
      ...personaGuidanceParts,
      coverage.directive,
      summarizeGreyBoxArchetypes(ops),
      dossierDirective,
      GREYBOX_WORKER_BINDING_GUIDANCE,
      'Workers should probe cheaply with request_http / request_http_batch first and call kovo_verify ONLY once they have a complete end-to-end chain verified in ONE cohesive ctx.chain(...).prove() / ctx.prove_composite script.',
    ].filter(Boolean).join(' '),
  }
  return { specs: compactSpecs, personaTenancy, observation }
}

/**
 * Persist a `chain_hypothesis` fact and enrich any structured multi-hop step (`stepKind === 'multi_hop_chain'`
 * or `chainHops.length >= 2`) with canonical `Hop 1 (...) -> ...`, skills, `dependsOnFactIds`, and Mode-A directive.
 */
export function prepareMultiHopChainStepForPersistence(input: {
  storage: Store; run: Run; anchorWorker?: Assignment | null
  step: StructuredMultiHopStepFields & { title: string; hypothesis: string; category: string; skills: readonly string[] }
  validOrigins: readonly string[]; parentFactIds?: readonly string[]
}): { isMultiHop: boolean; skills: string[]; dependsOnFactIds: string[]; hypothesis: string; chainFactId: string | null; hopDepth: number } {
  const baseParents = [...new Set(input.parentFactIds ?? [])]
  if (!isStructuredMultiHopStep(input.step)) {
    return { isMultiHop: false, skills: [...input.step.skills], dependsOnFactIds: baseParents, hypothesis: input.step.hypothesis, chainFactId: null, hopDepth: 1 }
  }
  const defaultOrigin = input.validOrigins[0] ?? input.run.candidates[0]?.origin ?? ''
  const canonicalChain = formatCanonicalChainHops(input.step.chainHops, defaultOrigin, input.step.terminalVulnClass)
  const hopDepth = Math.max(2, input.step.chainHops?.length ?? parseDeclaredChainHops(input.step.hypothesis).length)
  const skills = [...new Set([...input.step.skills, 'multihop-chains', 'chain-primitives'])]
  const hypParts = [input.step.hypothesis.trim()]
  if (canonicalChain && !/\bhop\s*1\b/i.test(input.step.hypothesis)) hypParts.push(`Chain trajectory: ${canonicalChain}.`)
  if (!input.step.hypothesis.includes('ctx.prove_composite')) hypParts.push(MODE_A_COMPOSITE_PROOF_DIRECTIVE)
  const hypothesis = hypParts.filter(Boolean).join(' ')
  let chainFactId: string | null = null
  const workers = input.anchorWorker ? [input.anchorWorker] : input.storage.workerList(input.run.id)
  const anchor = input.anchorWorker ?? workers.find(w => w.phase === 'investigation') ?? workers[0]
  if (anchor && defaultOrigin) {
    const summaryText = canonicalChain ? `Chain hypothesis: ${input.step.title} | ${canonicalChain}` : `Chain hypothesis: ${input.step.title} | ${input.step.hypothesis}`
    try {
      chainFactId = input.storage.addFact(input.run, anchor, {
        kind: 'note', origin: defaultOrigin, summary: summaryText.slice(0, 580), sourceOrigins: [...input.validOrigins],
        data: {
          subkind: 'chain_hypothesis', producer: 'llm_planner', source: 'llm_planner',
          hypothesis: canonicalChain || input.step.hypothesis, category: input.step.category,
          ...(input.step.chainHops?.length ? { chainHops: input.step.chainHops } : {}),
          ...(input.step.terminalVulnClass ? { terminalVulnClass: input.step.terminalVulnClass } : {}),
        },
      }).id
    } catch { chainFactId = null }
  }
  return { isMultiHop: true, skills, dependsOnFactIds: [...new Set([...baseParents, ...(chainFactId ? [chainFactId] : [])])], hypothesis, chainFactId, hopDepth }
}

export interface GreyBoxPersonaCandidate {
  handle: string; roleLabel: string; tenantRef?: string | null; privilege?: string | null; configIndex?: number
}

interface ClassifiedPersona<T extends GreyBoxPersonaCandidate> {
  persona: T; cls: PersonaPrivilegeClassification; index: number; revokedStale: boolean; multiTenant: boolean
}

const PUBLIC_ROLE_RE = /^(?:anon|anonymous|unauthenticated|none|public|no[_-]?auth|guest|outsider)$/i
const PUBLIC_HOP_LABEL_RE = /\b(?:as\s+(?:anonymous|anon|unauthenticated|none|public)|auth\s*[:=]\s*(?:none|optional|public)|unauthenticated|no[-_\s]?auth)\b/i
const PUBLIC_ENTRY_TEXT_RE = /\bauth\s*[:=]\s*(?:none|optional)\b|\b(?:hop\s*1|entry(?:\s+hop)?|initial\s+(?:hop|request))[^.]{0,90}\b(?:unauthenticated|anonymous|public|auth\s*[:=]\s*(?:none|optional))\b|\b(?:unauthenticated|public|anonymous)\s+(?:hop\s*1|entry)\b/i
const EXPLICIT_BOLA_STEP_RE = /\b(?:bola|idor|horizontal\s+privilege)\b/i
const CROSS_TENANT_MENTION_RE = /\b(?:cross[-_\s]?tenant|cross[-_\s]?org|cross[-_\s]?persona|tenant\s+isolation|other\s+tenant|another\s+tenant)\b/i
const WRITE_OR_WORKFLOW_CHAIN_RE = /\b(?:write|create|mutat(?:e|ion|ing)|automation|order|comment|search|promot(?:e|ion)|workflow|pipeline|approve|approval|transfer|payout|webhook|stream|sse|event|export|cache|invite|mint|redeem|redirect|chain|hop\s*2)\b|->|→|=>/i
const CROSS_TENANT_SECONDARY_ENTRY_RE = /\b(?:public[-_\s]?cache|cache[-_\s]?poison|open[-_\s]?redirect|redirect[-_\s]?hijack|callback[-_\s]?hijack|invite[-_\s]?redeem|redeem[-_\s]?invite|resolve[-_\s]?invite|outsider[-_\s]?tenant|secondary[-_\s]?tenant|attacker[-_\s]?tenant)\b/i
const VIEWER_ONLY_READ_INTENT_RE = /\b(?:read[-_\s]?only\s+viewer|viewer\s+bypass|viewer\s+escalat|viewer\s+can\s+read)\b/i
const REVOKED_STALE_META_RE = /(?:^|[^a-z0-9])(?:revoked|demoted|stale|expired|disabled|suspended|former|deactivated|terminated)(?:[^a-z0-9]|$)/i
const REVOKED_STALE_STEP_RE = /\b(?:revoked|stale|expired|demoted|former|deactivated|suspended|disabled|terminated)\s+(?:token|pat|key|session|credential|cred|member|user|account|persona|access|grant|cookie|jwt|auth)\b|\b(?:token|pat|key|session|credential)\s+(?:revocation|reuse|replay|after\s+revocation|still\s+valid|not\s+revoked)\b/i
const MULTI_TENANT_PIVOT_STEP_RE = /\b(?:multi[-_\s]?tenant|dual[-_\s]?(?:tenant|org|membership)|tenant[-_\s]?switch|switch[-_\s]?tenant|org[-_\s]?switch|cross[-_\s]?(?:tenant|org)\s+(?:pivot|bridge|leak|escalation|chain|token|session|capability|export|access)|shared[-_\s]?member|session[-_\s]?context\s+confusion)\b/i
const READ_DISCOVERY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PARAM_SEGMENT_RE = /\/:[^/]+/
export const PURE_DISCOVERY_COLLECTION_RE = /\/(?:search|query|find|discover|catalog|list|health|healthz|ready|readyz|livez|status|metrics|ping|version)(?:\/|$)/i
const SEARCH_QUERY_HOP1_RE = /\/(?:search|query|find|filter|facets?|lookup|suggest|index)(?:\/|\?|$)/i
const SEARCH_HOP1_PHRASE_RE = /\bsearch[-_\s]?(?:index|projects?|endpoint|surface)\b/i
const HIGH_VALUE_GET_SURFACE_RE = /\/(?:events?|streams?|sse|exports?|archives?|audits?|vaults?|tokens?|secrets?|artifacts?|downloads?|profiles?|caches?|feeds?|webhooks?|deliveries|callbacks?|jobs?|tasks?|runs?|sessions?|keys?|credentials?|bundles?|snapshots?|reports?)(?:\/|$)/i
const EARLY_EXIT_WALL_RATIO = 0.5
const DEFAULT_EARLY_EXIT_MAX_STEPS = 3

function isPublicAuthRequirement(authRequirement?: string): boolean {
  return Boolean(authRequirement?.split('|').some(t => /^(?:none|optional|public|anonymous|unauthenticated)$/i.test(t.trim())))
}

function isRevokedStalePersona(persona: GreyBoxPersonaCandidate, cls: PersonaPrivilegeClassification): boolean {
  if (cls.revokedStale) return true
  if (cls.elevated) return false
  return [(persona.privilege ?? '').trim(), (persona.roleLabel ?? '').trim(), persona.handle].some(v => REVOKED_STALE_META_RE.test(v))
}

function isMultiTenantPersona(cls: PersonaPrivilegeClassification): boolean {
  return cls.multiTenant || cls.tenants.length >= 2
}

function classifyPersonas<T extends GreyBoxPersonaCandidate>(personas: readonly T[]): ClassifiedPersona<T>[] {
  return personas.map((persona, index) => {
    const cls = classifyPersonaMetadata({ handle: persona.handle, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege })
    const revokedStale = isRevokedStalePersona(persona, cls)
    return {
      persona,
      cls,
      index: typeof persona.configIndex === 'number' && Number.isFinite(persona.configIndex) ? persona.configIndex : index,
      revokedStale,
      multiTenant: !cls.elevated && !revokedStale && isMultiTenantPersona(cls),
    }
  })
}

function isAsciiAlnum(ch: string): boolean { const code = ch.charCodeAt(0); return (code >= 48 && code <= 57) || (code >= 97 && code <= 122) }

export function hasAlnumBoundaryToken(haystack: string, needle: string): boolean {
  if (!needle) return false
  const haystackLower = haystack.toLowerCase(), needleLower = needle.toLowerCase()
  let from = 0
  while (from <= haystackLower.length - needleLower.length) {
    const idx = haystackLower.indexOf(needleLower, from)
    if (idx === -1) return false
    const afterIdx = idx + needleLower.length
    if ((idx === 0 || !isAsciiAlnum(haystackLower[idx - 1]!)) && (afterIdx === haystackLower.length || !isAsciiAlnum(haystackLower[afterIdx]!))) return true
    from = idx + 1
  }
  return false
}

function inferPrimaryTenant<T extends GreyBoxPersonaCandidate>(classified: readonly ClassifiedPersona<T>[], contextText: string): string | null {
  const stats = new Map<string, { count: number; hasElevated: boolean; minIndex: number }>()
  for (const entry of classified) {
    for (const tenant of entry.cls.tenants) {
      const cur = stats.get(tenant) ?? { count: 0, hasElevated: false, minIndex: entry.index }
      cur.count += 1
      if (entry.cls.elevated) cur.hasElevated = true
      if (entry.index < cur.minIndex) cur.minIndex = entry.index
      stats.set(tenant, cur)
    }
  }
  if (stats.size === 0) return null
  const normalizedContext = contextText.toLowerCase().replaceAll('-', '_')
  const mentioned = [...stats.keys()].filter(tenant =>
    hasAlnumBoundaryToken(normalizedContext, tenant.replaceAll('-', '_')),
  )
  if (mentioned.length === 1) return mentioned[0]!
  return [...stats.entries()].sort((a, b) =>
    (((b[1].hasElevated ? 10 : 0) + b[1].count * 2) - ((a[1].hasElevated ? 10 : 0) + a[1].count * 2))
    || (a[1].minIndex - b[1].minIndex) || a[0].localeCompare(b[0]),
  )[0]![0]
}

function selectDefaultLowPrivPersonas<T extends { handle: string }>(personas: readonly T[], variantHints: readonly string[]) {
  const controlPersona = personas[0]
  const variantPersona = controlPersona
    ? variantHints.map(h => personas.find(p => p.handle.toLowerCase() === h && p.handle !== controlPersona.handle)).find(Boolean)
      ?? personas.find(p => p.handle !== controlPersona.handle)
    : undefined
  return { controlPersona, variantPersona }
}

function extractExplicitHop1Role(stepText: string, parentFacts?: readonly Fact[]): string | null {
  const chainFact = parentFacts?.find(f => (f.kind as string) === 'chain_hypothesis' || f.data?.subkind === 'chain_hypothesis')
  if (Array.isArray(chainFact?.data?.chainHops)) {
    const first = [...(chainFact!.data!.chainHops as StructuredChainHopInput[])].sort((a, b) => (a.hop ?? 1) - (b.hop ?? 1))[0]
    if (typeof first?.role === 'string' && first.role.trim()) return first.role.trim().toLowerCase()
  }
  const firstHop = parseDeclaredChainHops(stepText)[0]
  const hopRole = /\bas\s+([A-Za-z0-9._:-]+)\b/i.exec(firstHop?.label ?? '')?.[1]?.trim().toLowerCase()
  return hopRole || null
}

function pickNonElevatedPeer<T extends GreyBoxPersonaCandidate>(
  classified: readonly ClassifiedPersona<T>[],
  controlHandle: string,
  hints: readonly string[],
  preferredPredicate?: (e: ClassifiedPersona<T>) => boolean,
): T | undefined {
  const isPeer = (e: ClassifiedPersona<T>) => !e.cls.elevated && e.persona.handle !== controlHandle
  const hinted = hints
    .map(h => classified.find(e => isPeer(e) && e.persona.handle.toLowerCase() === h && (!preferredPredicate || preferredPredicate(e)))?.persona)
    .find(Boolean)
    ?? hints.map(h => classified.find(e => isPeer(e) && e.persona.handle.toLowerCase() === h)?.persona).find(Boolean)
  if (hinted) return hinted
  if (preferredPredicate) {
    const pref = classified.find(e => isPeer(e) && !e.revokedStale && preferredPredicate(e))?.persona
      ?? classified.find(e => isPeer(e) && preferredPredicate(e))?.persona
    if (pref) return pref
  }
  return classified.find(e => isPeer(e) && !e.revokedStale)?.persona
    ?? classified.find(e => isPeer(e))?.persona
}

function extractFirstHopMethod(stepText: string, parentFacts?: readonly Fact[]): string | null {
  const chainFact = parentFacts?.find(f => (f.kind as string) === 'chain_hypothesis' || f.data?.subkind === 'chain_hypothesis')
  if (Array.isArray(chainFact?.data?.chainHops)) {
    const first = [...(chainFact!.data!.chainHops as StructuredChainHopInput[])].sort((a, b) => (a.hop ?? 1) - (b.hop ?? 1))[0]
    if (typeof first?.method === 'string' && first.method.trim()) return first.method.trim().toUpperCase()
  }
  const firstHop = parseDeclaredChainHops(stepText)[0]
  return firstHop?.method ? firstHop.method.trim().toUpperCase() : null
}

function extractFirstHopEndpoint(stepText: string, parentFacts?: readonly Fact[]): string | null {
  const chainFact = parentFacts?.find(f => (f.kind as string) === 'chain_hypothesis' || f.data?.subkind === 'chain_hypothesis')
  if (Array.isArray(chainFact?.data?.chainHops)) {
    const first = [...(chainFact!.data!.chainHops as StructuredChainHopInput[])].sort((a, b) => (a.hop ?? 1) - (b.hop ?? 1))[0]
    if (typeof first?.endpoint === 'string' && first.endpoint.trim()) return first.endpoint.trim()
  }
  const firstHop = parseDeclaredChainHops(stepText)[0]
  return firstHop?.endpoint ? firstHop.endpoint.trim() : null
}

/** Hop 1 is a search/query/filter/index/lookup surface (declared endpoint first; prose fallback only when no Hop-1 endpoint is declared). */
function isSearchHop1Step(stepText: string, parentFacts?: readonly Fact[]): boolean {
  const firstHopEndpoint = extractFirstHopEndpoint(stepText, parentFacts)
  return firstHopEndpoint ? SEARCH_QUERY_HOP1_RE.test(firstHopEndpoint) : SEARCH_QUERY_HOP1_RE.test(stepText) || SEARCH_HOP1_PHRASE_RE.test(stepText)
}

function hasMultiHopStructure(step: { skills?: readonly string[] }, stepText: string, parentFacts?: readonly Fact[]): boolean {
  const chainFact = parentFacts?.find(f => (f.kind as string) === 'chain_hypothesis' || f.data?.subkind === 'chain_hypothesis')
  if (Array.isArray(chainFact?.data?.chainHops) && chainFact!.data!.chainHops.length >= 2) return true
  if (parseDeclaredChainHops(stepText).length >= 2) return true
  if (step.skills?.some(s => s === 'multihop-chains' || s === 'chain-primitives' || s === 'minted-capability-escalation')) return true
  return false
}

/**
 * Grey-box persona selector (`!codeSlice`):
 *  - Unblocks `revokedStale` and non-elevated `multiTenant` personas in BOTH single- and multi-tenant runs.
 *  - Never selects an `elevated` persona onto Hop 1 (`persona_shortcut_rejected`).
 *  - Restricts `EXPLICIT_BOLA_STEP_RE` shortcutting strictly to genuine single-step BOLA/IDOR checks —
 *    multi-hop write/workflow chains default Hop 1 to `rank === 1` standard member (never read-only `viewer`),
 *    unless explicitly requiring `revokedStale`, `multiTenant`, or secondary-tenant cross-tenant entry.
 *  - Strictly 0% effect under `--no-llm` / `capabilityTier === 0`.
 */
export function selectGreyBoxChainPersonas<T extends GreyBoxPersonaCandidate>(input: GreyBoxPersonaSelectionInput<T>): GreyBoxPersonaSelection<T> {
  const selected = selectGreyBoxChainPersonasUnscoped(input)
  if (!input.personas.length || input.noLlm || (input.capabilityTier !== undefined && input.capabilityTier <= 0)) return selected
  return scopeGenericSelectionToAttackerSide(input, selected)
}

type GreyBoxPersonaSelectionInput<T extends GreyBoxPersonaCandidate> = {
  personas: readonly T[]; step: Pick<ChainStep, 'title' | 'hypothesis' | 'category'> & { skills?: readonly string[] }
  parentFacts?: readonly Fact[]; variantHints?: readonly string[]; capabilityTier?: number; noLlm?: boolean
}
type GreyBoxPersonaSelection<T> = { controlPersona: T | undefined; variantPersona: T | undefined }

/** Step explicitly targets a cross-tenant / peer-tenant resource (BOLA matrix, tenant pivot, secondary-tenant entry). */
function isExplicitCrossTenantStep(stepText: string, skills?: readonly string[]): boolean {
  return Boolean(skills?.includes('bola-idor-race')) || EXPLICIT_BOLA_STEP_RE.test(stepText) || CROSS_TENANT_MENTION_RE.test(stepText)
    || MULTI_TENANT_PIVOT_STEP_RE.test(stepText) || CROSS_TENANT_SECONDARY_ENTRY_RE.test(stepText)
}

/**
 * Generic grey-box investigations in a multi-tenant run stay on attacker-side personas: a peer/victim-tenant
 * (non-primary tenant) or multi-tenant persona is never a DEFAULT control/variant (prevents opportunistic
 * peer-persona listing/search probes -> `persona_shortcut_rejected`). Personas the step names explicitly
 * (handle, `[acting_persona=]`, parent-hop hints) and revoked-credential hypotheses are preserved.
 */
function scopeGenericSelectionToAttackerSide<T extends GreyBoxPersonaCandidate>(input: GreyBoxPersonaSelectionInput<T>, selected: GreyBoxPersonaSelection<T>): GreyBoxPersonaSelection<T> {
  const stepText = `${input.step.title} ${input.step.hypothesis}`, isSearchHop1 = isSearchHop1Step(stepText, input.parentFacts)
  if ((!isSearchHop1 && isExplicitCrossTenantStep(stepText, input.step.skills)) || !isMultiTenantTenancy(derivePersonaTenancy(input.personas))) return selected
  const classified = classifyPersonas(input.personas)
  const primaryTenant = inferPrimaryTenant(classified, `${stepText} ${(input.parentFacts ?? []).map(f => f.summary).join(' ')}`)
  if (!primaryTenant) return selected
  const explicitTag = /\[acting_persona=([A-Za-z0-9._:-]+)\]/i.exec(stepText)?.[1]?.trim().toLowerCase()
  const hints = new Set((input.variantHints ?? []).map(h => h.trim().toLowerCase()).filter(Boolean))
  const attackerSide = (e: ClassifiedPersona<T>) => !e.cls.multiTenant && e.cls.tenants.length <= 1 && (e.cls.tenants.length === 0 || e.cls.tenants[0] === primaryTenant)
  const keep = (persona: T | undefined): boolean => {
    if (!persona) return true
    const handle = persona.handle.toLowerCase()
    const entry = classified.find(e => e.persona.handle === persona.handle)
    // Search Hop 1: only an explicit `[acting_persona=]` pin or a revoked-credential hypothesis may leave the attacker side (never prose/hint mentions).
    return !entry || attackerSide(entry) || handle === explicitTag || (!isSearchHop1 && (hints.has(handle) || hasAlnumBoundaryToken(stepText, persona.handle)))
      || (entry.revokedStale && REVOKED_STALE_STEP_RE.test(stepText))
  }
  const controlPersona = keep(selected.controlPersona) ? selected.controlPersona
    : (classified.find(e => attackerSide(e) && !e.cls.elevated && !e.revokedStale && e.cls.rank === 1) ?? classified.find(e => attackerSide(e) && !e.cls.elevated))?.persona ?? selected.controlPersona
  const variantOk = selected.variantPersona && selected.variantPersona.handle !== controlPersona?.handle && keep(selected.variantPersona)
  const variantPersona = variantOk ? selected.variantPersona
    : classified.find(e => attackerSide(e) && !e.cls.elevated && !e.revokedStale && e.persona.handle !== controlPersona?.handle)?.persona
  return { controlPersona, variantPersona }
}

function selectGreyBoxChainPersonasUnscoped<T extends GreyBoxPersonaCandidate>(input: GreyBoxPersonaSelectionInput<T>): GreyBoxPersonaSelection<T> {
  const hints = (input.variantHints ?? []).map(h => h.trim().toLowerCase()).filter(Boolean)
  if (!input.personas.length || input.noLlm || (input.capabilityTier !== undefined && input.capabilityTier <= 0)) {
    return selectDefaultLowPrivPersonas(input.personas, hints)
  }
  const stepText = `${input.step.title} ${input.step.hypothesis}`
  const contextText = `${stepText} ${(input.parentFacts ?? []).map(f => f.summary).join(' ')}`
  const classified = classifyPersonas(input.personas)
  const explicitTag = /\[acting_persona=([A-Za-z0-9._:-]+)\]/i.exec(stepText)?.[1]?.trim().toLowerCase()
  const explicitHop1Role = extractExplicitHop1Role(stepText, input.parentFacts)
  const firstHopMethod = extractFirstHopMethod(stepText, input.parentFacts)
  const isSearchHop1 = isSearchHop1Step(stepText, input.parentFacts)
  const isMultiHop = hasMultiHopStructure(input.step, stepText, input.parentFacts)
  const isWriteOrWorkflow = isMultiHop || Boolean(firstHopMethod && MUTATING_HTTP_METHODS.has(firstHopMethod)) || WRITE_OR_WORKFLOW_CHAIN_RE.test(stepText)
  const primaryTenant = inferPrimaryTenant(classified, contextText)
  const inPrimary = (e: ClassifiedPersona<T>) => Boolean(primaryTenant && e.cls.tenants.includes(primaryTenant))
  const isLowActive = (e: ClassifiedPersona<T>) => !e.cls.elevated && !e.revokedStale

  // 1) Revoked / stale credential hypotheses (single- or multi-tenant): unblock `revokedStale` personas.
  const revokedCandidates = classified.filter(e => !e.cls.elevated && e.revokedStale)
  if (revokedCandidates.length > 0) {
    const explicitRevoked = revokedCandidates.find(e =>
      e.persona.handle.toLowerCase() === explicitHop1Role
      || e.persona.handle.toLowerCase() === explicitTag
      || hasAlnumBoundaryToken(stepText, e.persona.handle),
    )
    if (explicitRevoked || REVOKED_STALE_STEP_RE.test(stepText)) {
      const chosen = explicitRevoked ?? revokedCandidates.find(inPrimary) ?? revokedCandidates[0]!
      return { controlPersona: chosen.persona, variantPersona: pickNonElevatedPeer(classified, chosen.persona.handle, hints, inPrimary) }
    }
  }

  // 2) Multi-tenant cross-org pivot hypotheses: unblock non-elevated `multiTenant` personas (never on search/query/filter Hop 1).
  const multiTenantCandidates = classified.filter(e => !e.cls.elevated && e.multiTenant)
  const isBolaMatrixSkill = Boolean(input.step.skills?.includes('bola-idor-race'))
  if (!isSearchHop1 && multiTenantCandidates.length > 0) {
    const explicitMulti = multiTenantCandidates.find(e =>
      e.persona.handle.toLowerCase() === explicitHop1Role
      || e.persona.handle.toLowerCase() === explicitTag
      || hasAlnumBoundaryToken(stepText, e.persona.handle),
    )
    if (explicitMulti || ((!isBolaMatrixSkill || isMultiHop) && MULTI_TENANT_PIVOT_STEP_RE.test(stepText))) {
      const chosen = explicitMulti ?? multiTenantCandidates.find(inPrimary) ?? multiTenantCandidates[0]!
      const otherTenantPeer = (e: ClassifiedPersona<T>) => !primaryTenant || !e.cls.tenants.includes(primaryTenant)
      return { controlPersona: chosen.persona, variantPersona: pickNonElevatedPeer(classified, chosen.persona.handle, hints, otherTenantPeer) }
    }
  }

  // 3) Explicit non-elevated Hop-1 role declared on `chainHops[0].role` / `Hop 1 (... as <handle>)`.
  //    Refuses elevated personas, blocks multiTenant/crossTenantMember on search/query/filter Hop 1, AND prevents
  //    read-only `viewer` (rank=0) from starving `rank===1` standard members on multi-hop write/workflow chains.
  if (explicitHop1Role && !PUBLIC_ROLE_RE.test(explicitHop1Role)) {
    const explicitHop1 = classified.find(e => !e.cls.elevated && e.persona.handle.toLowerCase() === explicitHop1Role)
    const blockedOnSearch = Boolean(isSearchHop1 && explicitHop1 && (explicitHop1.multiTenant || (primaryTenant && !inPrimary(explicitHop1))))
    if (explicitHop1 && !blockedOnSearch) {
      const upgradeViewer = explicitHop1.cls.rank === 0 && isWriteOrWorkflow && !VIEWER_ONLY_READ_INTENT_RE.test(stepText)
      const sameTenantMember = upgradeViewer
        ? (classified.find(e => isLowActive(e) && !e.multiTenant && e.cls.rank === 1 && explicitHop1.cls.tenants.some(t => e.cls.tenants.includes(t)))
          ?? classified.find(e => isLowActive(e) && !e.multiTenant && e.cls.rank === 1 && inPrimary(e))
          ?? classified.find(e => isLowActive(e) && e.cls.rank === 1))
        : undefined
      const chosen = sameTenantMember ?? explicitHop1
      return { controlPersona: chosen.persona, variantPersona: pickNonElevatedPeer(classified, chosen.persona.handle, hints, inPrimary) }
    }
  }

  const safeDefaultSelection = () => {
    const def = selectDefaultLowPrivPersonas(input.personas, hints)
    const defCls = def.controlPersona ? classified.find(e => e.persona.handle === def.controlPersona!.handle) : undefined
    if (defCls?.cls.elevated || defCls?.multiTenant) {
      const singleLow = classified.find(e => isLowActive(e) && !e.multiTenant && e.cls.rank === 1) ?? classified.find(e => isLowActive(e) && !e.multiTenant) ?? classified.find(e => !e.cls.elevated)
      if (singleLow) return { controlPersona: singleLow.persona, variantPersona: pickNonElevatedPeer(classified, singleLow.persona.handle, hints) }
    }
    return def
  }

  // 4) Genuine single-step BOLA/IDOR matrix probes preserve default low-priv selection; multi-hop chains & search Hop 1 do NOT.
  const isSingleStepBola = !isMultiHop && !isSearchHop1 && (isBolaMatrixSkill || (!isWriteOrWorkflow && (EXPLICIT_BOLA_STEP_RE.test(stepText) || CROSS_TENANT_MENTION_RE.test(stepText))))
  if (isSingleStepBola) return safeDefaultSelection()
  if (!isMultiTenantTenancy(derivePersonaTenancy(input.personas))) {
    if ((isSearchHop1 || (firstHopMethod && MUTATING_HTTP_METHODS.has(firstHopMethod) && isMultiHop))) {
      const stdMember = classified.find(e => isLowActive(e) && !e.multiTenant && e.cls.rank === 1) ?? classified.find(e => isLowActive(e) && !e.multiTenant)
      if (stdMember) return { controlPersona: stdMember.persona, variantPersona: pickNonElevatedPeer(classified, stdMember.persona.handle, hints) }
    }
    return safeDefaultSelection()
  }
  if (!primaryTenant) return safeDefaultSelection()

  // 5) Multi-tenant cross-tenant outsider/secondary-tenant entry (public-cache / redirect / invite-redeem; never search Hop 1):
  //    prefer non-primary-tenant standard member (`member_b`), else primary-tenant `rank === 1` standard member (`member_a`).
  const wantsSecondaryTenant = !isSearchHop1 && CROSS_TENANT_MENTION_RE.test(stepText) && CROSS_TENANT_SECONDARY_ENTRY_RE.test(stepText)
  const isSinglePrimary = (e: ClassifiedPersona<T>) => !e.multiTenant && inPrimary(e)
  const isSingleSecondary = (e: ClassifiedPersona<T>) => !e.multiTenant && e.cls.tenants.length > 0 && !inPrimary(e)
  const chosenControl = (wantsSecondaryTenant
    ? (classified.find(e => isLowActive(e) && e.cls.rank === 1 && isSingleSecondary(e))
      ?? classified.find(e => isLowActive(e) && isSingleSecondary(e)))
    : undefined)
    ?? classified.find(e => isLowActive(e) && e.cls.rank === 1 && isSinglePrimary(e))
    ?? classified.find(e => isLowActive(e) && e.cls.rank === 1 && inPrimary(e))
    ?? classified.find(e => isLowActive(e) && isSinglePrimary(e))
    ?? classified.find(e => isLowActive(e) && inPrimary(e))
    ?? classified.find(e => !e.cls.elevated && inPrimary(e))
  if (!chosenControl) return safeDefaultSelection()

  const controlHandle = chosenControl.persona.handle
  const explicitVariant = explicitTag ? classified.find(e => !e.cls.elevated && e.persona.handle.toLowerCase() === explicitTag && e.persona.handle !== controlHandle)?.persona : undefined
  const wantCrossPeer = !isSearchHop1 && (wantsSecondaryTenant || CROSS_TENANT_MENTION_RE.test(stepText))
  // Search Hop 1: peers stay single-tenant primary-tenant attacker-side (never peer-tenant or multi-tenant); no peer -> undefined variant.
  const peerFilter = isSearchHop1 ? isSinglePrimary : wantCrossPeer ? (e: ClassifiedPersona<T>) => (wantsSecondaryTenant ? inPrimary(e) : !inPrimary(e)) : inPrimary
  const hintVariant = hints.map(h => classified.find(e => !e.cls.elevated && e.persona.handle.toLowerCase() === h && e.persona.handle !== controlHandle && peerFilter(e))?.persona).find(Boolean)
  const fallbackPeer = classified.find(e => isLowActive(e) && e.persona.handle !== controlHandle && e.cls.rank === 1 && peerFilter(e))?.persona
    ?? classified.find(e => isLowActive(e) && e.persona.handle !== controlHandle && peerFilter(e))?.persona
    ?? (isSearchHop1 ? undefined : classified.find(e => isLowActive(e) && e.persona.handle !== controlHandle && inPrimary(e))?.persona
      ?? classified.find(e => !e.cls.elevated && e.persona.handle !== controlHandle)?.persona)
  return { controlPersona: chosenControl.persona, variantPersona: explicitVariant ?? hintVariant ?? fallbackPeer }
}

function detectPublicEntryHop(input: {
  chainFact?: Fact; hops: ReturnType<typeof parseDeclaredChainHops>; rawChainSource: string
  routes: readonly { method: string; path: string }[]; declaredOperations?: readonly WorldGraphDeclaredOperation[]
}): { isPublic: boolean; strictAnonymous: boolean } {
  const firstStructured = Array.isArray(input.chainFact?.data?.chainHops)
    ? [...(input.chainFact!.data!.chainHops as StructuredChainHopInput[])].sort((a, b) => (a.hop ?? 1) - (b.hop ?? 1))[0]
    : undefined
  if (firstStructured?.role && PUBLIC_ROLE_RE.test(firstStructured.role.trim())) {
    return { isPublic: true, strictAnonymous: /^(?:anon|anonymous|unauthenticated|none)$/i.test(firstStructured.role.trim()) }
  }
  const firstHop = input.hops[0]
  if (firstHop?.label && PUBLIC_HOP_LABEL_RE.test(firstHop.label)) {
    return { isPublic: true, strictAnonymous: /\b(?:as\s+(?:anonymous|anon|unauthenticated|none)|unauthenticated)\b/i.test(firstHop.label) }
  }
  if (PUBLIC_ENTRY_TEXT_RE.test(input.rawChainSource)) {
    return { isPublic: true, strictAnonymous: /\b(?:as\s+(?:anonymous|anon|unauthenticated|none)|unauthenticated\s+hop\s*1)\b/i.test(input.rawChainSource) }
  }
  const rawEntry = firstStructured?.endpoint ?? firstHop?.endpoint ?? input.routes[0]?.path
  if (!rawEntry || !input.declaredOperations?.length) return { isPublic: false, strictAnonymous: false }
  const hashIdx = rawEntry.indexOf('#')
  const entryOpName = hashIdx >= 0 ? rawEntry.slice(hashIdx + 1).trim() : undefined
  const parsed = normalizeHopEndpoint(hashIdx >= 0 ? rawEntry.slice(0, hashIdx) : rawEntry)
  const entryOrigin = firstStructured?.origin?.trim() || parsed.origin
  const entryMethod = (firstStructured?.method ?? firstHop?.method ?? input.routes[0]?.method ?? '').trim().toUpperCase()
  const matchedOp = input.declaredOperations.find(op =>
    normalizeRouteTemplate(op.pathTemplate) === parsed.path
    && (!entryOrigin || op.origin === entryOrigin)
    && (!entryMethod || entryMethod === 'ANY' || op.method.toUpperCase() === entryMethod)
    && (!entryOpName || !op.operationName || op.operationName === entryOpName),
  )
  return { isPublic: Boolean(matchedOp && isPublicAuthRequirement(matchedOp.authRequirement)), strictAnonymous: false }
}

/** Build `proofObligation` for grey-box multi-hop assignments (`!codeSlice && isMultiHopChainStep(step)`). */
export function buildGreyBoxMultiHopProofObligation(input: {
  step: Pick<ChainStep, 'title' | 'hypothesis' | 'category'>; parentFacts: readonly Fact[]
  routes: readonly { method: string; path: string }[]; controlPersona?: { handle: string }; variantPersona?: { handle: string }
  declaredOperations?: readonly WorldGraphDeclaredOperation[]; specs?: readonly WorldGraphSpecInput[]
  approvedOrigins?: readonly string[]; personas?: readonly GreyBoxPersonaCandidate[]; capabilityTier?: number; noLlm?: boolean
}): { route: string; chain: string; controlPersona?: string; variantPersona?: string; deliverable: string } {
  const chainFact = input.parentFacts.find(f => (f.kind as string) === 'chain_hypothesis' || f.data?.subkind === 'chain_hypothesis')
  const rawChainSource = [typeof chainFact?.data?.hypothesis === 'string' ? chainFact.data.hypothesis : '', chainFact?.summary ?? '', input.step.hypothesis].filter(Boolean).join(' ')
  const hops = parseDeclaredChainHops(rawChainSource)
  const terminalHop = hops[hops.length - 1]
  const route = terminalHop?.endpoint ? `${terminalHop.method ?? 'ANY'} ${terminalHop.endpoint}` : input.routes[0] ? `${input.routes[0].method} ${input.routes[0].path}` : 'ANY /'
  const chain = hops.length >= 2
    ? hops.map(h => `Hop ${h.hop} ${[h.method, h.endpoint].filter(Boolean).join(' ') || h.label}`).join(' -> ').slice(0, 220)
    : (chainFact?.summary || input.step.hypothesis).slice(0, 220)
  const originCount = Math.max(1, input.approvedOrigins?.length ?? 1)
  const maxOperations = Math.min(240, Math.max(160, originCount * 48))
  const declaredOperations = input.declaredOperations ?? (input.specs?.length ? extractDeclaredOperations({ specs: input.specs, approvedOrigins: input.approvedOrigins, maxOperations }) : undefined)
  const allowAuthAware = !input.noLlm && (input.capabilityTier === undefined || input.capabilityTier > 0)
  const publicEntry = allowAuthAware ? detectPublicEntryHop({ chainFact, hops, rawChainSource, routes: input.routes, declaredOperations }) : { isPublic: false, strictAnonymous: false }
  const classified = input.personas?.length ? classifyPersonas(input.personas) : []

  if (publicEntry.isPublic) {
    const entryPath = extractFirstHopEndpoint(`${input.step.title} ${rawChainSource}`, input.parentFacts) ?? input.routes[0]?.path ?? ''
    const isSearchCollection = Boolean(entryPath && (SEARCH_QUERY_HOP1_RE.test(entryPath) || PURE_DISCOVERY_COLLECTION_RE.test(normalizeRouteTemplate(entryPath))))
    const targetTenant = classified.length ? inferPrimaryTenant(classified, `${input.step.title} ${rawChainSource}`) : null
    const outsider = classified.find(e => !e.cls.elevated && !e.revokedStale && e.cls.tenants.length === 0 && e.cls.rank === 0)?.persona
    const nonTargetLowPriv = classified.find(e => !e.cls.elevated && !e.revokedStale && e.cls.tenants.length > 0 && (!targetTenant || !e.cls.tenants.includes(targetTenant)))?.persona
    const controlHandle = outsider && PUBLIC_ROLE_RE.test(outsider.handle.trim()) ? outsider.handle : 'anonymous'
    const attackerSel = isSearchCollection && !publicEntry.strictAnonymous && input.personas?.length ? selectGreyBoxChainPersonas({ personas: input.personas, step: input.step, parentFacts: input.parentFacts, capabilityTier: input.capabilityTier, noLlm: input.noLlm }) : undefined
    const variantHandle = publicEntry.strictAnonymous ? controlHandle : isSearchCollection ? (attackerSel?.controlPersona?.handle ?? outsider?.handle ?? controlHandle) : (nonTargetLowPriv?.handle ?? outsider?.handle ?? controlHandle)
    return {
      route, chain, controlPersona: controlHandle, variantPersona: variantHandle,
      deliverable: `Hop 1 is public/auth=none: probe hops cheaply with request_http / request_http_batch first, then call kovo_verify ONLY once the full chain works end-to-end. ${GREYBOX_WORKER_BINDING_GUIDANCE} Execute Hop 1 unauthenticated (or with ${isSearchCollection ? 'an attacker-side single-tenant low-priv persona — never a peer/victim-tenant, multi-tenant, or elevated persona' : 'a non-target-tenant low-priv persona — never an in-tenant viewer or elevated persona'} on Hop 1), bind a pre-chain { arm: "control" } ch.control(...) request to the terminal route before Hop 1, seal intermediate capabilities via ch.seal(...) / ctx.seal_capability so every ch.hop(...) reaches terminalHopId, and confirm terminal impact via ctx.chain(...).prove() or ctx.prove_composite(..., { replayMode: "fresh_clean_replay" }).`,
    }
  }

  // Prevent disallowed elevated persona from being forced onto Hop 1 (`persona_shortcut_rejected`).
  let resolvedControl = input.controlPersona?.handle
  let resolvedVariant = (input.variantPersona ?? input.controlPersona)?.handle
  if (allowAuthAware && resolvedControl && classified.length > 0) {
    const ctrlEntry = classified.find(e => e.persona.handle === resolvedControl)
    if (ctrlEntry?.cls.elevated) {
      const nonElev = classified.find(e => !e.cls.elevated)
      if (nonElev) {
        resolvedControl = nonElev.persona.handle
        if (!resolvedVariant || resolvedVariant === ctrlEntry.persona.handle) {
          resolvedVariant = pickNonElevatedPeer(classified, nonElev.persona.handle, [])?.handle ?? nonElev.persona.handle
        }
      }
    }
  }
  const ctrlEntry = resolvedControl ? classified.find(e => e.persona.handle === resolvedControl) : undefined
  const handoffNote = ctrlEntry?.revokedStale
    ? ` Start Hop 1 with revoked/stale persona "${resolvedControl}" (never an elevated Hop-1 shortcut) and carry any leaked/minted capability via ch.seal(...) into downstream hops.`
    : ctrlEntry?.multiTenant
      ? ` Start Hop 1 with multi-tenant persona "${resolvedControl}" to test cross-tenant pivot/handoff via ch.seal(...) into the downstream target terminal.`
      : (resolvedControl && resolvedVariant && resolvedControl !== resolvedVariant)
        ? ` Support explicit multi-persona handoffs (low-priv/revoked/unauth Hop 1 -> sealed capability via ch.seal(...) -> downstream tenant/privileged terminal) without using an elevated persona on Hop 1.`
        : ''
  return {
    route, chain,
    ...(resolvedControl ? { controlPersona: resolvedControl, variantPersona: resolvedVariant ?? resolvedControl } : {}),
    deliverable: `Probe hops cheaply with request_http / request_http_batch first; call kovo_verify ONLY once you have a complete end-to-end chain ending on the terminal target.${handoffNote} ${GREYBOX_WORKER_BINDING_GUIDANCE} Execute all hops in ONE kovo_verify script binding a pre-chain { arm: "control" } ch.control(...) request to the terminal route before Hop 1, seal intermediate capabilities via ch.seal(...) / ctx.seal_capability so every ch.hop(...) reaches terminalHopId, and confirm terminal impact via ctx.chain(...).prove() or ctx.prove_composite(..., { replayMode: "fresh_clean_replay" }).`,
  }
}

/**
 * Filter genuinely pure collection list/search/health GET discovery endpoints without `:id` / concrete
 * item ID path parameters out of the cross-tenant BOLA test queue, while keeping all genuine object-level
 * item routes (`/api/orders/42`, `/api/projects/:id`, `/api/invoices/inv-123`), non-GET routes, and
 * high-value stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache GETs.
 */
export function filterBolaQueueForCollectionDiscovery<T extends { origin: string; endpoint: string; method?: string }>(
  items: readonly T[],
  options?: { sourceMounted?: boolean; capabilityTier?: number; declaredOperations?: readonly WorldGraphDeclaredOperation[] },
): T[] {
  if (options?.sourceMounted || (options?.capabilityTier !== undefined && options.capabilityTier <= 0)) return [...items]
  const declaredItemPrefixes = new Set<string>()
  for (const op of options?.declaredOperations ?? []) {
    const match = /^(\/[^:]*?)\/:[^/]+/.exec(normalizeRouteTemplate(op.pathTemplate))
    if (match?.[1]) declaredItemPrefixes.add(`${op.origin}|${match[1].replace(/\/+$/, '') || '/'}`)
  }
  return items.filter(item => {
    if (!READ_DISCOVERY_METHODS.has((item.method ?? 'GET').toUpperCase())) return true
    const norm = normalizeRouteTemplate(item.endpoint)
    if (PARAM_SEGMENT_RE.test(norm)) return true
    if (HIGH_VALUE_GET_SURFACE_RE.test(norm)) return true
    return declaredItemPrefixes.has(`${item.origin}|${norm.replace(/\/+$/, '') || '/'}`) && !PURE_DISCOVERY_COLLECTION_RE.test(norm)
  })
}

export interface GreyBoxEarlyExitGuardInput {
  sourceMounted: boolean; capabilityTier: number; plannerMode: 'llm' | 'deterministic-fallback'; planDone: boolean
  maxDurationMs: number; elapsedMs: number; remainingStepBudget: number; approvedOrigins: readonly string[]
  declaredOperations: readonly WorldGraphDeclaredOperation[]
  confirmedRefs?: readonly { origin?: string | null; method?: string | null; path: string }[]
  existingSteps?: readonly Pick<ChainStep, 'title' | 'hypothesis' | 'sourceOrigins'>[]
  probedOrigins?: readonly string[]; plannedNewSteps?: readonly Pick<LlmPlannerStepProposal, 'title'>[]; maxSynthesizedSteps?: number
  personas?: readonly GreyBoxPersonaCandidate[]
}

export interface GreyBoxEarlyExitGuardResult {
  declined: boolean; done: boolean; reason?: string; synthesizedSteps: LlmPlannerStepProposal[]
}

/**
 * Grey-box premature early-exit guard (strictly LLM-only: `!sourceMounted && capabilityTier > 0
 * && plannerMode === 'llm'`). Declines `done: true` before 50% wall budget when unconfirmed
 * `declaredOperations` or unprobed origins remain and synthesizes 1-3 deduplicated coverage-guided
 * 2-5 hop `multi_hop_chain` steps prioritizing 0-step uncovered high-value surfaces.
 * Zero effect under `--no-llm` or `capabilityTier === 0`.
 */
export function evaluateGreyBoxEarlyExitGuard(input: GreyBoxEarlyExitGuardInput): GreyBoxEarlyExitGuardResult {
  if (input.sourceMounted || input.capabilityTier <= 0 || input.plannerMode !== 'llm' || !input.planDone
    || !(input.maxDurationMs > 0 && input.elapsedMs < input.maxDurationMs * EARLY_EXIT_WALL_RATIO) || input.remainingStepBudget <= 0) {
    return { declined: false, done: input.planDone, synthesizedSteps: [] }
  }
  const approvedSet = new Set(input.approvedOrigins)
  const confirmedOriginPaths = new Set((input.confirmedRefs ?? []).map(r => `${r.origin ?? ''}|${normalizeRouteTemplate(r.path)}`))
  const confirmedAnyPaths = new Set((input.confirmedRefs ?? []).filter(r => !r.origin).map(r => normalizeRouteTemplate(r.path)))
  const unconfirmedOps = input.declaredOperations.filter(op => {
    if (approvedSet.size > 0 && !approvedSet.has(op.origin)) return false
    const norm = normalizeRouteTemplate(op.pathTemplate)
    return !confirmedOriginPaths.has(`${op.origin}|${norm}`) && !confirmedAnyPaths.has(norm)
  })
  const probedSet = new Set<string>([...(input.probedOrigins ?? []), ...(input.existingSteps ?? []).flatMap(s => s.sourceOrigins)])
  const unprobedOrigins = input.approvedOrigins.filter(origin => !probedSet.has(origin))
  if (unconfirmedOps.length === 0 && unprobedOrigins.length === 0) return { declined: false, done: true, synthesizedSteps: [] }

  const maxSteps = Math.min(input.maxSynthesizedSteps ?? DEFAULT_EARLY_EXIT_MAX_STEPS, Math.max(0, input.remainingStepBudget))
  const synthesized = synthesizeCoverageGuidedGreyBoxChains({
    unconfirmedOps,
    unprobedOrigins,
    approvedOrigins: input.approvedOrigins,
    existingSteps: input.existingSteps,
    plannedNewSteps: input.plannedNewSteps,
    confirmedRefs: input.confirmedRefs,
    personas: input.personas,
    maxSteps,
  })
  return synthesized.length ? { declined: true, done: false, reason: 'unexplored_greybox_surface', synthesizedSteps: synthesized } : { declined: false, done: true, synthesizedSteps: [] }
}

/**
 * Strike-1 0-cost preflight for standard `kovo_verify`: rejects seal-only / exploration scripts
 * lacking any proof call (`KOVO_VERIFY_PROOF_CALL_RE`) before launching a container.
 */
export function preflightSealOnlyKovoVerifyScript(script: string): KovoVerifyToolResult | null {
  const cleaned = script.replace(STRIP_JS_COMMENTS_RE, '$1').trim()
  if (!cleaned || KOVO_VERIFY_PROOF_CALL_RE.test(cleaned)) return null
  const directive =
    '[PREFLIGHT REJECTED — no proof call in kovo_verify script] Do NOT use kovo_verify for exploration or seal-only checkpoints (sealed handles do not persist across separate scripts). Probe hops cheaply with request_http / request_http_batch first, then call kovo_verify ONLY once you have a complete end-to-end chain with ch.control(...) bound to the terminal target and every ch.hop(...) reaching terminalHopId, ending in ch.prove(), ctx.chain(...).prove(), ctx.prove_composite(...), or ctx.prove_*(...).'
  return {
    ...summarizeKovoVerifyOutcome({
      confirmed: false,
      reason: 'checkpoint_only_preflight',
      detail: directive,
      usageHint: directive,
      rejectedBy: 'checkpoint_only_preflight',
      missingEvidence: ['proof_call'],
    }),
    blocked: true,
    usageHint: directive,
  }
}

/** Append a concise Mode-A composite-proof repair hint on `terminal_impact_unproven` / `derived_credential_requires_composite`. */
export function applyCompositeRejectionRepairHint<T extends KovoVerifyToolResult>(
  outcome: T,
  ...rejectedByCandidates: Array<string | null | undefined>
): T {
  const matched = rejectedByCandidates.find(code => typeof code === 'string' && COMPOSITE_REPAIR_REASONS.has(code))
  if (!matched) return outcome
  const existingHint = typeof outcome.usageHint === 'string' ? outcome.usageHint.trim() : ''
  const usageHint = existingHint && !existingHint.includes('prove_composite')
    ? `${COMPOSITE_REPAIR_HINT} ${existingHint}`
    : existingHint || COMPOSITE_REPAIR_HINT
  const existingDetail = typeof outcome.detail === 'string' ? outcome.detail.trim() : ''
  const detail = existingDetail.includes('pre-chain { arm: "control" }')
    ? existingDetail
    : (existingDetail ? `${existingDetail} ${COMPOSITE_REPAIR_HINT}` : COMPOSITE_REPAIR_HINT)
  return { ...outcome, detail, usageHint }
}
