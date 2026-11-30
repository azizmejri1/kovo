/**
 * Universal LLM-driven grey-box multi-hop synthesis, Mode-A composite proof obligation,
 * structured persona forwarding, and strike-1 preflight / composite-rejection repair helpers.
 *
 * Strictly zero app/route hardcoding and strictly 0% execution when `--no-llm` / `capabilityTier === 0`.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { extractDeclaredOperations, parseDeclaredChainHops, type WorldGraphDeclaredOperation, type WorldGraphSpecInput } from '../../discovery/graph/world-graph.ts'
import { declaredOperationResourcePrefix } from '../../discovery/graph/world-graph-openapi.ts'
import { derivePersonaTenancy, isMultiTenantTenancy, type LlmPlannerStepProposal, type PersonaTenancy, type PersonaTenancyInput } from '../../llm-planner.ts'
import { classifyPersonaMetadata, type PersonaPrivilegeClassification } from '../../persona-privilege.ts'
import { summarizeKovoVerifyOutcome, type KovoVerifyToolResult } from '../../runtime/agent/agent-prompts.ts'
import type { Assignment, ChainStep, Fact, Run, Store } from '../../store.ts'

export interface StructuredChainHopInput {
  hop?: number
  origin?: string
  method?: string
  endpoint: string
  role?: string
}

export interface StructuredMultiHopStepFields {
  stepKind?: 'single_surface' | 'multi_hop_chain'
  chainHops?: readonly StructuredChainHopInput[]
  terminalVulnClass?: string
}

export interface StructuredPublicPersona {
  handle: string
  roleLabel: string
  originAllowlist: string[]
  tenantRef?: string | null
  privilege?: string | null
  configIndex: number
}

export const MODE_A_COMPOSITE_PROOF_DIRECTIVE =
  'Verify ALL stages in ONE cohesive kovo_verify script from ONE starting low-privilege persona (never use a target-tenant persona on the probe arm): run clean denied control BEFORE Stage 1, seal intermediate handles/tokens/keys with ctx.seal_capability, chain across sibling services (using ctx.hmac_sign/ctx.jwt_sign/ctx.await_async/ctx.prove_race_burst as needed), and confirm the full DAG via ctx.prove_composite (Mode A fresh_clean_replay) — never stop at an intermediate info-disclosure, job creation, cache prime, or token/link stub.'

export const KOVO_VERIFY_PROOF_CALL_RE =
  /\.\s*prove\s*\(|\b(?:verify_composite_proof|prove_composite|proveComposite|prove_[a-z_]+|prove[A-Z][A-Za-z]+|verify_[a-z_]+|submit_[a-z_]+)\s*\(/

const STRIP_JS_COMMENTS_RE = /\/\*[\s\S]*?\*\/|(^|[^:\\])\/\/[^\n]*/gm
const COMPOSITE_REPAIR_REASONS = new Set(['terminal_impact_unproven', 'derived_credential_requires_composite'])
const COMPOSITE_REPAIR_HINT =
  'Repair: switch from standalone prove_access_boundary to ctx.chain(...).prove() / ctx.prove_composite(...) (Mode A fresh_clean_replay), starting with a pre-chain { arm: "control" } request on the terminal route before Hop 1, sealing derived tokens/handles via ctx.seal_capability, and proving unauthorized terminal impact in ONE cohesive script.'

/** Forward full structured persona metadata (`privilege`, `tenantRef`, `configIndex`) from a run grant. */
export function structuredPersonasFromGrant(grant: {
  personas?: ReadonlyMap<string, {
    handle: string
    roleLabel: string
    originAllowlist: string[]
    tenantRef?: string | null
    privilege?: string | null
  }>
}): StructuredPublicPersona[] {
  return [...(grant.personas?.values() ?? [])].map((p, configIndex) => ({
    handle: p.handle,
    roleLabel: p.roleLabel,
    originAllowlist: p.originAllowlist,
    tenantRef: p.tenantRef ?? null,
    privilege: p.privilege ?? null,
    configIndex,
  }))
}

export function isStructuredMultiHopStep(step: StructuredMultiHopStepFields): boolean {
  return step.stepKind === 'multi_hop_chain' || (step.chainHops?.length ?? 0) >= 2
}

function normalizeHopEndpoint(raw: string): { origin?: string; path: string } {
  const trimmed = raw.trim()
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const url = new URL(trimmed)
      return { origin: url.origin, path: normalizeRouteTemplate(`${url.pathname}${url.search}`) }
    } catch {
      return { path: '/' }
    }
  }
  return { path: normalizeRouteTemplate(trimmed.startsWith('/') ? trimmed : `/${trimmed}`) }
}

/** Format structured `chainHops` into canonical `Hop 1 (METHOD /path) -> Hop 2 (...)` syntax. */
export function formatCanonicalChainHops(
  chainHops: readonly StructuredChainHopInput[] | undefined,
  defaultOrigin?: string,
  terminalVulnClass?: string,
): string {
  if (!chainHops?.length) return ''
  const ordered = chainHops.map((h, idx) => ({ ...h, hopNum: typeof h.hop === 'number' && Number.isInteger(h.hop) && h.hop > 0 ? h.hop : idx + 1 }))
    .sort((a, b) => a.hopNum - b.hopNum)
  const parts = ordered.map(h => {
    const parsed = normalizeHopEndpoint(h.endpoint)
    const method = (h.method?.trim() || 'ANY').toUpperCase()
    const hopOrigin = h.origin?.trim() || parsed.origin
    const originSuffix = hopOrigin && hopOrigin !== defaultOrigin ? ` on ${hopOrigin}` : ''
    const roleSuffix = h.role?.trim() ? ` as ${h.role.trim()}` : ''
    return `Hop ${h.hopNum} (${method} ${parsed.path}${originSuffix}${roleSuffix})`
  })
  const tail = terminalVulnClass?.trim() ? ` [terminal=${terminalVulnClass.trim()}]` : ''
  return `${parts.join(' -> ')}${tail}`
}

/**
 * Grey-box Round-0 threat-model synthesis input: strictly LLM-only (`!sourceMounted && capabilityTier > 0 && profilesCount > 0`).
 * Projects a compact schema-only OpenAPI operation catalog across all approved origins + persona tenancy
 * + Phase-0 endpointParams/apiDependencies instead of raw truncated spec blobs.
 */
export function buildGreyBoxThreatModelContext(input: {
  sourceMounted: boolean
  capabilityTier: number
  profilesCount: number
  approvedOrigins: readonly string[]
  specs: readonly WorldGraphSpecInput[]
  endpoints: readonly { origin: string; method: string; pathTemplate: string }[]
  endpointParams: readonly unknown[]
  apiDependencies: readonly unknown[]
  personas: readonly PersonaTenancyInput[]
}): {
  specs: Array<{ name: string; kind: string; origin?: string | null; preview: string }>
  personaTenancy: PersonaTenancy[]
  observation: Record<string, unknown>
} | null {
  if (input.sourceMounted || input.capabilityTier <= 0 || input.profilesCount <= 0) return null
  const normalizedParams = input.endpointParams.flatMap(raw => {
    if (!raw || typeof raw !== 'object') return []
    const r = raw as Record<string, unknown>
    const name = typeof r.name === 'string' ? r.name : typeof r.param === 'string' ? r.param : ''
    if (!name) return []
    return [{
      origin: typeof r.origin === 'string' ? r.origin : undefined,
      method: typeof r.method === 'string' ? r.method : undefined,
      pathTemplate: typeof r.pathTemplate === 'string' ? r.pathTemplate : typeof r.path === 'string' ? r.path : undefined,
      name,
    }]
  })
  const ops = extractDeclaredOperations({
    specs: input.specs,
    endpoints: input.endpoints,
    endpointParams: normalizedParams,
    approvedOrigins: input.approvedOrigins,
    maxOperations: 120,
  })
  const byOrigin = new Map<string, string[]>()
  for (const op of ops) {
    const meta = [
      op.authRequirement ? `auth=${op.authRequirement}` : '',
      op.params?.length ? `params=[${op.params.join(',')}]` : '',
      op.bodyKeys?.length ? `body=[${op.bodyKeys.join(',')}]` : '',
    ].filter(Boolean).join(' ')
    const opTarget = op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate
    const line = `${op.method} ${opTarget}${meta ? ` (${meta})` : ''}`
    const list = byOrigin.get(op.origin) ?? []
    list.push(line)
    byOrigin.set(op.origin, list)
  }
  const compactSpecs = [...byOrigin.entries()].map(([origin, lines]) => ({
    name: `openapi-catalog:${origin}`,
    kind: 'openapi_catalog',
    origin,
    preview: lines.join('\n').slice(0, 5000),
  }))
  const personaTenancy = derivePersonaTenancy(input.personas)
  const observation: Record<string, unknown> = {
    kind: 'greybox_multihop_synthesis',
    approvedOrigins: [...input.approvedOrigins],
    declaredOperationsCount: ops.length,
    declaredOperations: ops.slice(0, 90),
    personaTenancy,
    apiDependenciesCount: input.apiDependencies.length,
    directive:
      'Grey-box multi-hop synthesis (no mounted source): synthesize 3-6 end-to-end 2-5 hop initialSteps with stepKind="multi_hop_chain", ordered chainHops=[{hop,origin,method,endpoint,role}], and terminalVulnClass. Push past intermediate handles, jobs, invites, caches, or minted tokens across all approved origins to terminal protected impact verified in ONE cohesive ctx.prove_composite script.',
  }
  return { specs: compactSpecs, personaTenancy, observation }
}

/**
 * Persist a `chain_hypothesis` fact and enrich any structured multi-hop step (`stepKind === 'multi_hop_chain'`
 * or `chainHops.length >= 2`) with canonical `Hop 1 (...) -> ...`, skills, `dependsOnFactIds`, and Mode-A directive.
 */
export function prepareMultiHopChainStepForPersistence(input: {
  storage: Store
  run: Run
  anchorWorker?: Assignment | null
  step: StructuredMultiHopStepFields & {
    title: string
    hypothesis: string
    category: string
    skills: readonly string[]
  }
  validOrigins: readonly string[]
  parentFactIds?: readonly string[]
}): {
  isMultiHop: boolean
  skills: string[]
  dependsOnFactIds: string[]
  hypothesis: string
  chainFactId: string | null
  hopDepth: number
} {
  const baseParents = [...new Set(input.parentFactIds ?? [])]
  if (!isStructuredMultiHopStep(input.step)) {
    return {
      isMultiHop: false,
      skills: [...input.step.skills],
      dependsOnFactIds: baseParents,
      hypothesis: input.step.hypothesis,
      chainFactId: null,
      hopDepth: 1,
    }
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
    const summaryText = canonicalChain
      ? `Chain hypothesis: ${input.step.title} | ${canonicalChain}`
      : `Chain hypothesis: ${input.step.title} | ${input.step.hypothesis}`
    try {
      const fact = input.storage.addFact(input.run, anchor, {
        kind: 'note',
        origin: defaultOrigin,
        summary: summaryText.slice(0, 580),
        data: {
          subkind: 'chain_hypothesis',
          producer: 'llm_planner',
          source: 'llm_planner',
          hypothesis: canonicalChain || input.step.hypothesis,
          ...(input.step.chainHops?.length ? { chainHops: input.step.chainHops } : {}),
          ...(input.step.terminalVulnClass ? { terminalVulnClass: input.step.terminalVulnClass } : {}),
          category: input.step.category,
        },
        sourceOrigins: [...input.validOrigins],
      })
      chainFactId = fact.id
    } catch {
      chainFactId = null
    }
  }

  return {
    isMultiHop: true,
    skills,
    dependsOnFactIds: [...new Set([...baseParents, ...(chainFactId ? [chainFactId] : [])])],
    hypothesis,
    chainFactId,
    hopDepth,
  }
}

export interface GreyBoxPersonaCandidate {
  handle: string; roleLabel: string; tenantRef?: string | null; privilege?: string | null; configIndex?: number
}

interface ClassifiedPersona<T extends GreyBoxPersonaCandidate> {
  persona: T; cls: PersonaPrivilegeClassification; index: number
}

const PUBLIC_ROLE_RE = /^(?:anon|anonymous|unauthenticated|none|public|no[_-]?auth|guest|outsider)$/i
const PUBLIC_HOP_LABEL_RE = /\b(?:as\s+(?:anonymous|anon|unauthenticated|none|public)|auth\s*[:=]\s*(?:none|optional|public)|unauthenticated|no[-_\s]?auth)\b/i
const PUBLIC_ENTRY_TEXT_RE = /\bauth\s*[:=]\s*(?:none|optional)\b|\b(?:hop\s*1|entry(?:\s+hop)?|initial\s+(?:hop|request))[^.]{0,90}\b(?:unauthenticated|anonymous|public|auth\s*[:=]\s*(?:none|optional))\b|\b(?:unauthenticated|public|anonymous)\s+(?:hop\s*1|entry)\b/i
const EXPLICIT_BOLA_STEP_RE = /\b(?:bola|idor|cross[-_\s]?tenant|cross[-_\s]?org|cross[-_\s]?persona|tenant\s+isolation|horizontal\s+privilege|other\s+tenant|another\s+tenant)\b/i
const READ_DISCOVERY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PARAM_SEGMENT_RE = /\/:[^/]+/
const PURE_DISCOVERY_COLLECTION_RE = /\/(?:search|query|find|events|stream|sse|feed|logs|metrics|variables|discover|catalog|list|health|status)(?:\/|$)/i
const EARLY_EXIT_WALL_RATIO = 0.5
const DEFAULT_EARLY_EXIT_MAX_STEPS = 3

function isPublicAuthRequirement(authRequirement?: string): boolean {
  return Boolean(authRequirement?.split('|').some(t => /^(?:none|optional|public|anonymous|unauthenticated)$/i.test(t.trim())))
}

function classifyPersonas<T extends GreyBoxPersonaCandidate>(personas: readonly T[]): ClassifiedPersona<T>[] {
  return personas.map((persona, index) => ({
    persona,
    cls: classifyPersonaMetadata({ handle: persona.handle, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef, privilege: persona.privilege }),
    index: typeof persona.configIndex === 'number' && Number.isFinite(persona.configIndex) ? persona.configIndex : index,
  }))
}

function isAsciiAlnum(ch: string): boolean {
  const code = ch.charCodeAt(0)
  return (code >= 48 && code <= 57) || (code >= 97 && code <= 122)
}

export function hasAlnumBoundaryToken(haystack: string, needle: string): boolean {
  if (!needle) return false
  const haystackLower = haystack.toLowerCase()
  const needleLower = needle.toLowerCase()
  let from = 0
  while (from <= haystackLower.length - needleLower.length) {
    const idx = haystackLower.indexOf(needleLower, from)
    if (idx === -1) return false
    const beforeOk = idx === 0 || !isAsciiAlnum(haystackLower[idx - 1]!)
    const afterIdx = idx + needleLower.length
    const afterOk = afterIdx === haystackLower.length || !isAsciiAlnum(haystackLower[afterIdx]!)
    if (beforeOk && afterOk) return true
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

/**
 * Multi-tenant grey-box persona selector (`!codeSlice`): for tenant-internal workflows (not explicit
 * cross-tenant BOLA/IDOR probes), prefers a primary-tenant standard low-priv member (`rank === 1`)
 * over an unrelated cross-tenant persona or read-only viewer (`rank === 0`). Preserves single-tenant,
 * explicit BOLA/IDOR, and `--no-llm` / `capabilityTier === 0` behavior.
 */
export function selectGreyBoxChainPersonas<T extends GreyBoxPersonaCandidate>(input: {
  personas: readonly T[]; step: Pick<ChainStep, 'title' | 'hypothesis' | 'category'> & { skills?: readonly string[] }
  parentFacts?: readonly Fact[]; variantHints?: readonly string[]; capabilityTier?: number; noLlm?: boolean
}): { controlPersona: T | undefined; variantPersona: T | undefined } {
  const hints = (input.variantHints ?? []).map(h => h.trim().toLowerCase()).filter(Boolean)
  if (!input.personas.length || input.noLlm || (input.capabilityTier !== undefined && input.capabilityTier <= 0)) {
    return selectDefaultLowPrivPersonas(input.personas, hints)
  }
  if (!isMultiTenantTenancy(derivePersonaTenancy(input.personas))) return selectDefaultLowPrivPersonas(input.personas, hints)
  const stepText = `${input.step.title} ${input.step.hypothesis}`
  if (input.step.skills?.includes('bola-idor-race') || EXPLICIT_BOLA_STEP_RE.test(stepText)) {
    return selectDefaultLowPrivPersonas(input.personas, hints)
  }
  const classified = classifyPersonas(input.personas)
  const primaryTenant = inferPrimaryTenant(classified, `${stepText} ${(input.parentFacts ?? []).map(f => f.summary).join(' ')}`)
  if (!primaryTenant) return selectDefaultLowPrivPersonas(input.personas, hints)

  const inPrimary = (e: ClassifiedPersona<T>) => e.cls.tenants.includes(primaryTenant)
  const isSinglePrimary = (e: ClassifiedPersona<T>) => !e.cls.multiTenant && inPrimary(e)
  const isLow = (e: ClassifiedPersona<T>) => !e.cls.elevated && !e.cls.revokedStale
  const chosenControl = classified.find(e => isLow(e) && e.cls.rank === 1 && isSinglePrimary(e))
    ?? classified.find(e => isLow(e) && e.cls.rank === 1 && inPrimary(e))
    ?? classified.find(e => isLow(e) && isSinglePrimary(e))
    ?? classified.find(e => isLow(e) && inPrimary(e))
  if (!chosenControl) return selectDefaultLowPrivPersonas(input.personas, hints)

  const controlHandle = chosenControl.persona.handle
  const explicitTag = /\[acting_persona=([A-Za-z0-9._:-]+)\]/i.exec(stepText)?.[1]?.trim().toLowerCase()
  const explicitVariant = explicitTag ? classified.find(e => e.persona.handle.toLowerCase() === explicitTag && e.persona.handle !== controlHandle)?.persona : undefined
  const sameTenantHintVariant = hints.map(h => classified.find(e => e.persona.handle.toLowerCase() === h && e.persona.handle !== controlHandle && inPrimary(e))?.persona).find(Boolean)
  const sameTenantPeer = classified.find(e => isLow(e) && e.persona.handle !== controlHandle && e.cls.rank === 1 && inPrimary(e))?.persona
    ?? classified.find(e => isLow(e) && e.persona.handle !== controlHandle && inPrimary(e))?.persona
  return { controlPersona: chosenControl.persona, variantPersona: explicitVariant ?? sameTenantHintVariant ?? sameTenantPeer }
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
  const declaredOperations = input.declaredOperations ?? (input.specs?.length ? extractDeclaredOperations({ specs: input.specs, approvedOrigins: input.approvedOrigins, maxOperations: 120 }) : undefined)
  const allowAuthAware = !input.noLlm && (input.capabilityTier === undefined || input.capabilityTier > 0)
  const publicEntry = allowAuthAware ? detectPublicEntryHop({ chainFact, hops, rawChainSource, routes: input.routes, declaredOperations }) : { isPublic: false, strictAnonymous: false }

  if (publicEntry.isPublic) {
    const classified = input.personas?.length ? classifyPersonas(input.personas) : []
    const targetTenant = classified.length ? inferPrimaryTenant(classified, `${input.step.title} ${rawChainSource}`) : null
    const outsider = classified.find(e => !e.cls.elevated && !e.cls.revokedStale && e.cls.tenants.length === 0 && e.cls.rank === 0)?.persona
    const nonTargetLowPriv = classified.find(e => !e.cls.elevated && !e.cls.revokedStale && e.cls.tenants.length > 0 && (!targetTenant || !e.cls.tenants.includes(targetTenant)))?.persona
    const controlHandle = outsider && PUBLIC_ROLE_RE.test(outsider.handle.trim()) ? outsider.handle : 'anonymous'
    const variantHandle = publicEntry.strictAnonymous ? controlHandle : (nonTargetLowPriv?.handle ?? outsider?.handle ?? controlHandle)
    return {
      route, chain, controlPersona: controlHandle, variantPersona: variantHandle,
      deliverable: 'Hop 1 is public/auth=none: execute Hop 1 unauthenticated (or with a non-target-tenant low-priv persona — never an in-tenant viewer of the target tenant), starting with a pre-chain { arm: "control" } request on the terminal route, seal intermediate capabilities via ctx.seal_capability, and confirm terminal impact via ctx.chain(...).prove() or ctx.prove_composite(..., { replayMode: "fresh_clean_replay" }).',
    }
  }
  return {
    route, chain,
    ...(input.controlPersona ? { controlPersona: input.controlPersona.handle, variantPersona: (input.variantPersona ?? input.controlPersona).handle } : {}),
    deliverable: 'Execute all hops in ONE kovo_verify script starting with a pre-chain { arm: "control" } request on the terminal route, seal intermediate capabilities via ctx.seal_capability, and confirm terminal impact via ctx.chain(...).prove() or ctx.prove_composite(..., { replayMode: "fresh_clean_replay" }).',
  }
}

/**
 * Filter pure search/collection/stream GET discovery endpoints without `:id` / concrete item ID path
 * parameters out of the cross-tenant BOLA test queue, while keeping all genuine object-level item
 * routes (`/api/orders/42`, `/api/projects/:id`, `/api/invoices/inv-123`) and non-GET routes.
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
}

export interface GreyBoxEarlyExitGuardResult {
  declined: boolean; done: boolean; reason?: string; synthesizedSteps: LlmPlannerStepProposal[]
}

function hostLabel(origin: string): string {
  try { return new URL(origin).host } catch { return origin.slice(0, 60) }
}

function formatOpEndpoint(op: WorldGraphDeclaredOperation): string {
  return op.operationName ? `${op.pathTemplate}#${op.operationName}` : op.pathTemplate
}

function buildEarlyExitChainProposal(hop1: WorldGraphDeclaredOperation, hop2: WorldGraphDeclaredOperation): LlmPlannerStepProposal {
  const crossOrigin = hop1.origin !== hop2.origin
  const origins = crossOrigin ? [hop1.origin, hop2.origin] : [hop1.origin]
  const ep1 = formatOpEndpoint(hop1)
  const ep2 = formatOpEndpoint(hop2)
  const hop1Role = isPublicAuthRequirement(hop1.authRequirement) ? 'unauthenticated' : undefined
  const chainHops: StructuredChainHopInput[] = [
    { hop: 1, origin: hop1.origin, method: hop1.method, endpoint: ep1, ...(hop1Role ? { role: hop1Role } : {}) },
    { hop: 2, origin: hop2.origin, method: hop2.method, endpoint: ep2 },
  ]
  const terminalVulnClass = crossOrigin ? 'cross_origin_privilege_chain' : 'multi_hop_access_boundary'
  const canonical = formatCanonicalChainHops(chainHops, origins[0], terminalVulnClass)
  const title = (crossOrigin
    ? `Grey-box cross-origin chain · ${hostLabel(hop1.origin)} → ${hostLabel(hop2.origin)} · ${ep1} -> ${ep2}`
    : `Grey-box multi-hop chain · ${hostLabel(hop1.origin)} · ${ep1} -> ${ep2}`).slice(0, 200)
  return {
    title,
    hypothesis: `Explore unconfirmed declaredOperations trajectory: ${canonical}. ${MODE_A_COMPOSITE_PROOF_DIRECTIVE}`.slice(0, 1200),
    category: 'broken-access-control', priority: crossOrigin ? 88 : 84, origins,
    skills: crossOrigin ? ['multihop-chains', 'chain-primitives', 'cross-host-chaining'] : ['multihop-chains', 'chain-primitives'],
    dependsOnFactIds: [], dependsOnStepIds: [], stepKind: 'multi_hop_chain', chainHops, terminalVulnClass,
  }
}

/**
 * Grey-box premature early-exit guard (strictly LLM-only: `!sourceMounted && capabilityTier > 0
 * && plannerMode === 'llm'`). Declines `done: true` before 50% wall budget when unconfirmed
 * `declaredOperations` or unprobed origins remain and synthesizes 1-3 deduplicated `multi_hop_chain`
 * steps. Zero effect under `--no-llm` or `capabilityTier === 0`.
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

  const seenTitles = new Set<string>([...(input.existingSteps ?? []).map(s => s.title.trim().toLowerCase()), ...(input.plannedNewSteps ?? []).map(s => s.title.trim().toLowerCase())])
  const existingBlob = (input.existingSteps ?? []).map(s => `${s.title} ${s.hypothesis}`).join('\n').toLowerCase()
  const maxSteps = Math.min(input.maxSynthesizedSteps ?? DEFAULT_EARLY_EXIT_MAX_STEPS, Math.max(0, input.remainingStepBudget))
  const synthesized: LlmPlannerStepProposal[] = []
  const seenPairs = new Set<string>()

  const tryAddPair = (hop1: WorldGraphDeclaredOperation, hop2: WorldGraphDeclaredOperation) => {
    if (synthesized.length >= maxSteps) return
    const ep1 = formatOpEndpoint(hop1)
    const ep2 = formatOpEndpoint(hop2)
    const pairKey = `${hop1.origin}|${hop1.method}|${ep1}->${hop2.origin}|${hop2.method}|${ep2}`
    if (seenPairs.has(pairKey)) return
    const proposal = buildEarlyExitChainProposal(hop1, hop2)
    const titleKey = proposal.title.trim().toLowerCase()
    if (seenTitles.has(titleKey)) return
    if (existingBlob.includes(ep1.toLowerCase()) && existingBlob.includes(ep2.toLowerCase())
      && existingBlob.includes(hostLabel(hop1.origin).toLowerCase()) && existingBlob.includes(hostLabel(hop2.origin).toLowerCase())) return
    seenPairs.add(pairKey); seenTitles.add(titleKey); synthesized.push(proposal)
  }

  const byOrigin = new Map<string, WorldGraphDeclaredOperation[]>()
  for (const op of unconfirmedOps) { const list = byOrigin.get(op.origin) ?? []; list.push(op); byOrigin.set(op.origin, list) }
  const pickEntryOp = (ops: readonly WorldGraphDeclaredOperation[]) =>
    ops.find(op => isPublicAuthRequirement(op.authRequirement)) ?? ops.find(op => !MUTATING_HTTP_METHODS.has(op.method)) ?? ops[0]!
  const pickTerminalOp = (ops: readonly WorldGraphDeclaredOperation[], exclude?: WorldGraphDeclaredOperation) => {
    const pool = exclude ? ops.filter(op => op !== exclude) : ops
    return pool.find(op => MUTATING_HTTP_METHODS.has(op.method) && (!exclude || declaredOperationResourcePrefix(op.pathTemplate) !== declaredOperationResourcePrefix(exclude.pathTemplate)))
      ?? pool.find(op => !exclude || declaredOperationResourcePrefix(op.pathTemplate) !== declaredOperationResourcePrefix(exclude.pathTemplate))
      ?? pool.find(op => MUTATING_HTTP_METHODS.has(op.method)) ?? pool[0] ?? ops[0]!
  }

  const orderedOrigins = [...new Set([...unprobedOrigins, ...byOrigin.keys()])].filter(o => approvedSet.size === 0 || approvedSet.has(o))
  for (let i = 0; i < orderedOrigins.length && synthesized.length < maxSteps; i += 1) {
    const originA = orderedOrigins[i]!
    const originB = orderedOrigins.find((o, idx) => idx !== i && (byOrigin.has(o) || unprobedOrigins.includes(o)))
    if (!originB) continue
    const opsA = byOrigin.get(originA), opsB = byOrigin.get(originB)
    tryAddPair(opsA?.length ? pickEntryOp(opsA) : { origin: originA, method: 'GET', pathTemplate: '/' }, opsB?.length ? pickTerminalOp(opsB) : { origin: originB, method: 'POST', pathTemplate: '/' })
  }
  for (const [, ops] of byOrigin) {
    if (synthesized.length >= maxSteps || ops.length < 2) continue
    const hop1 = pickEntryOp(ops)
    const hop2 = pickTerminalOp(ops, hop1)
    if (hop1 !== hop2) tryAddPair(hop1, hop2)
    for (const candidate of ops) {
      if (synthesized.length >= maxSteps) break
      if (candidate !== hop1 && declaredOperationResourcePrefix(candidate.pathTemplate) !== declaredOperationResourcePrefix(hop1.pathTemplate)) tryAddPair(hop1, candidate)
    }
  }
  for (const origin of unprobedOrigins) {
    if (synthesized.length >= maxSteps) break
    const ops = byOrigin.get(origin)
    const hop1 = ops?.[0] ?? { origin, method: 'GET', pathTemplate: '/' }
    tryAddPair(hop1, ops?.[1] ?? { origin, method: 'POST', pathTemplate: hop1.pathTemplate === '/' ? '/api' : hop1.pathTemplate })
  }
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
    '[PREFLIGHT REJECTED — no proof call in kovo_verify script] Do NOT use kovo_verify for exploration or seal-only checkpoints (sealed handles do not persist across separate scripts). Use http_request to inspect hops first, then submit ONE kovo_verify script ending in ctx.chain(...).prove(), ctx.prove_composite(...), or ctx.prove_*(...).'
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
