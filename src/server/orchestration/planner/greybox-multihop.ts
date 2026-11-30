/**
 * Universal LLM-driven grey-box multi-hop synthesis, Mode-A composite proof obligation,
 * structured persona forwarding, and strike-1 preflight / composite-rejection repair helpers.
 *
 * Strictly zero app/route hardcoding and strictly 0% execution when `--no-llm` / `capabilityTier === 0`.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { extractDeclaredOperations, parseDeclaredChainHops, type WorldGraphSpecInput } from '../../discovery/graph/world-graph.ts'
import { derivePersonaTenancy, type PersonaTenancy, type PersonaTenancyInput } from '../../llm-planner.ts'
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
    maxOperations: 80,
  })
  const byOrigin = new Map<string, string[]>()
  for (const op of ops) {
    const meta = [
      op.authRequirement ? `auth=${op.authRequirement}` : '',
      op.params?.length ? `params=[${op.params.join(',')}]` : '',
      op.bodyKeys?.length ? `body=[${op.bodyKeys.join(',')}]` : '',
    ].filter(Boolean).join(' ')
    const line = `${op.method} ${op.pathTemplate}${meta ? ` (${meta})` : ''}`
    const list = byOrigin.get(op.origin) ?? []
    list.push(line)
    byOrigin.set(op.origin, list)
  }
  const compactSpecs = [...byOrigin.entries()].map(([origin, lines]) => ({
    name: `openapi-catalog:${origin}`,
    kind: 'openapi_catalog',
    origin,
    preview: lines.join('\n').slice(0, 3200),
  }))
  const personaTenancy = derivePersonaTenancy(input.personas)
  const observation: Record<string, unknown> = {
    kind: 'greybox_multihop_synthesis',
    approvedOrigins: [...input.approvedOrigins],
    declaredOperationsCount: ops.length,
    declaredOperations: ops.slice(0, 60),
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

/** Build `proofObligation` for grey-box multi-hop assignments (`!codeSlice && isMultiHopChainStep(step)`). */
export function buildGreyBoxMultiHopProofObligation(input: {
  step: Pick<ChainStep, 'title' | 'hypothesis' | 'category'>
  parentFacts: readonly Fact[]
  routes: readonly { method: string; path: string }[]
  controlPersona?: { handle: string }
  variantPersona?: { handle: string }
}): {
  route: string
  chain: string
  controlPersona?: string
  variantPersona?: string
  deliverable: string
} {
  const chainFact = input.parentFacts.find(f =>
    (f.kind as string) === 'chain_hypothesis' || f.data?.subkind === 'chain_hypothesis',
  )
  const rawChainSource = [
    typeof chainFact?.data?.hypothesis === 'string' ? chainFact.data.hypothesis : '',
    chainFact?.summary ?? '',
    input.step.hypothesis,
  ].filter(Boolean).join(' ')
  const hops = parseDeclaredChainHops(rawChainSource)
  const terminalHop = hops[hops.length - 1]
  const route = terminalHop?.endpoint
    ? `${terminalHop.method ?? 'ANY'} ${terminalHop.endpoint}`
    : input.routes[0]
      ? `${input.routes[0].method} ${input.routes[0].path}`
      : 'ANY /'
  const chain = hops.length >= 2
    ? hops.map(h => `Hop ${h.hop} ${[h.method, h.endpoint].filter(Boolean).join(' ') || h.label}`).join(' -> ').slice(0, 220)
    : (chainFact?.summary || input.step.hypothesis).slice(0, 220)
  return {
    route,
    chain,
    ...(input.controlPersona
      ? {
          controlPersona: input.controlPersona.handle,
          variantPersona: (input.variantPersona ?? input.controlPersona).handle,
        }
      : {}),
    deliverable:
      'Execute all hops in ONE kovo_verify script starting with a pre-chain { arm: "control" } request on the terminal route, seal intermediate capabilities via ctx.seal_capability, and confirm terminal impact via ctx.chain(...).prove() or ctx.prove_composite(..., { replayMode: "fresh_clean_replay" }).',
  }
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
