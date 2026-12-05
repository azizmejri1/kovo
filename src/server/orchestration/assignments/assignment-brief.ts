/**
 * Assignment evidence brief (v5.1 agentic throughput).
 *
 * The agentic layer is throughput-starved: a specialist that spends its first turns rediscovering
 * routes/personas/baselines cannot spend them probing. This module renders a deliberately tiny,
 * deterministic packet (<= 1.5 KB; <= 4 KB when the caller expands a code slice) from data the
 * session already has, so turn 1 can probe.
 *
 * v7 M1 adds an optional white-box `code` slice: mounts, input schema, auth chain and a 4–8 hop
 * sink path with exact file:line. The slice is built by `buildCodeDataflowSlice` (program graph)
 * and always re-fitted here to {@link ASSIGNMENT_BRIEF_CODE_MAX_BYTES}; `codeExpansion: 'full'`
 * raises the slice and brief budgets for a coordinator-requested expansion.
 *
 * Invariants:
 *  - Pure: no I/O, no clock, no randomness.
 *  - Deterministic ordering: highest-signal material first, stable tie-breakers.
 *  - Hard byte cap: the returned text is always valid JSON and never exceeds
 *    {@link ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE} (4 KB); reduction is a fixed ladder, not a
 *    blind slice.
 *  - No secrets or response bodies: only names, status codes, top-level keys, and short scalar
 *    state/numeric samples. Secret-shaped keys/values and body-like fields are dropped.
 */

import { buildRecordCoverageBriefGuidance } from '../../coverage-category.ts'
import { renderCodeDataflowSlice } from '../../discovery/graph/program-graph.ts'
import {
  classifyPersonaMetadata,
  classifyPersonaPrivilege,
  type PersonaPrivilegeClassification,
  type PersonaPrivilegeTier,
} from '../../persona-privilege.ts'
import { redact } from '../../redact.ts'
import {
  type AssignmentBriefPacketHost,
  buildAssignmentBriefPacketWith,
  isExplicitMultiHopMission,
  isMultiHopBriefInput,
} from './assignment-brief-packet.ts'
import {
  routeSignal,
  type SelectableBriefEndpoint,
  selectBalancedBriefOriginRoutes,
} from './assignment-brief-routes.ts'
import {
  cleanEncoding,
  cleanHarvestedId,
  cleanParamName,
  cleanPath,
  cleanText,
  isSecretValue,
  JWT_RE,
  KEY_PREFIX_RE,
  normalizeConfirmed,
  OPAQUE_CAP_HANDLE_GLOBAL_RE,
  sanitizeCapabilityHandle,
  truncateUtf8Head,
} from './assignment-brief-sanitize.ts'
import {
  ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES,
  ASSIGNMENT_BRIEF_CODE_MAX_BYTES,
  ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES,
  type AssignmentBriefCheckpointHop,
  type AssignmentBriefCheckpointNextGoal,
  type AssignmentBriefDetLead,
  type AssignmentBriefHopCheckpoint,
  type AssignmentBriefInput,
  type AssignmentBriefMultiHopContract,
  type AssignmentBriefProofObligation,
  type AssignmentBriefPrunedBranch,
  type AssignmentBriefResult,
  type AssignmentBriefRoute,
  type FittedHopCheckpointResult,
  HOP_CHECKPOINT_SCHEMA_V1,
  type RenderedHopCheckpoint,
  type WorkingState,
} from './assignment-brief-types.ts'

export {
  ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES,
  ASSIGNMENT_BRIEF_CODE_MAX_BYTES,
  ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  type AssignmentBriefBaseline,
  type AssignmentBriefCheckpointHop,
  type AssignmentBriefCheckpointNextGoal,
  type AssignmentBriefConfirmedRef,
  type AssignmentBriefDetLead,
  type AssignmentBriefHopCheckpoint,
  type AssignmentBriefInput,
  type AssignmentBriefMultiHopContract,
  type AssignmentBriefPersona,
  type AssignmentBriefProofObligation,
  type AssignmentBriefPrunedBranch,
  type AssignmentBriefResult,
  type AssignmentBriefRoute,
  type AssignmentBriefWorkflowNotebook,
  type FittedHopCheckpointResult,
  HOP_CHECKPOINT_SCHEMA_V1,
  type MissionKind,
  type RenderedHopCheckpoint,
  type SettlementSpecTarget,
} from './assignment-brief-types.ts'

export {
  sanitizeCapabilityHandle,
} from './assignment-brief-sanitize.ts'

export {
  assertAssignmentBriefSize,
  isMultiHopBriefInput,
  measureAssignmentBriefBytes,
} from './assignment-brief-packet.ts'

export { classifyPersonaPrivilege, type PersonaPrivilegeClassification, type PersonaPrivilegeTier }

const SECRET_KEY_RE = /(?:secret|token|passw|pwd|api[_-]?key|authorization|cookie|session|jwt|bearer|credential|private[_-]?key|client[_-]?secret)/i
const BODY_KEY_RE = /(?:body|content|html|snippet|payload|response|raw|markup|text)/i

const BEARER_RE = /(bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi
const NAMED_SECRET_RE =
  /((?:secret|token|password|passwd|api[_-]?key|access[_-]?key|signing[_-]?salt|hmac[_-]?key|client[_-]?secret|session[_-]?(?:id|key|token)|cookie|sig(?:nature)?|auth)[ \t]*[:=][ \t]*)[^\s&"',;]+/gi

const PEM_KEY_RE = /-----BEGIN [^-\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\n]*PRIVATE KEY-----|$)/g
const RAW_HEX_SECRET_RE = /(?<![A-Za-z0-9_:-])[0-9a-fA-F]{40,}(?![A-Za-z0-9_:-])/g

/** Remove token-shaped fragments and body-like key/value pairs from free text while preserving valid opaque `cap:...` handles. */
export function redactBriefText(value: unknown, maxBytes = 200): string {
  let text = cleanText(value, maxBytes * 2)
  if (!text) return ''
  // Protect valid opaque `cap:...` handles from key:value redaction patterns before scrubbing.
  const preservedHandles: string[] = []
  text = text.replace(OPAQUE_CAP_HANDLE_GLOBAL_RE, match => {
    const clean = sanitizeCapabilityHandle(match)
    if (!clean) return '[redacted]'
    const idx = preservedHandles.push(clean) - 1
    return `\u0001CAP${idx}\u0002`
  })
  text = redact(text)
    .replace(PEM_KEY_RE, '[redacted-key]')
    .replace(JWT_RE, '[redacted-jwt]')
    .replace(BEARER_RE, '$1[redacted]')
    .replace(KEY_PREFIX_RE, '[redacted]')
    .replace(NAMED_SECRET_RE, '$1[redacted]')
    .replace(RAW_HEX_SECRET_RE, '[redacted-hex]')
    .replace(/\b(?:body|html|content)\s*[:=]\s*[^\s]+/gi, '[body omitted]')
  text = text.replace(/\u0001CAP(\d+)\u0002/g, (_m, idx) => preservedHandles[Number(idx)] ?? '')
  return truncateUtf8Head(text, maxBytes)
}

function normalizeRoute(route: AssignmentBriefRoute): AssignmentBriefRoute {
  const origin = typeof route.origin === 'string' ? cleanText(route.origin.split(/[?#]/, 1)[0], 120) : ''
  const params = [...new Set((route.params ?? []).map(cleanParamName).filter(Boolean))].slice(0, 8)
  const encoding = cleanEncoding(route.encoding)
  return {
    ...(origin ? { origin } : {}),
    method: (route.method || 'GET').toUpperCase().replace(/[^A-Z]/g, '').slice(0, 10) || 'GET',
    path: cleanPath(route.path),
    ...(params.length ? { params } : {}),
    ...(encoding ? { encoding } : {}),
    ...(route.csrfRequired ? { csrfRequired: true } : {}),
    ...(typeof route.riskScore === 'number' && Number.isFinite(route.riskScore)
      ? { riskScore: Math.max(0, Math.min(100, Math.round(route.riskScore))) }
      : {}),
  }
}

function sortRoutes(routes: readonly AssignmentBriefRoute[]): AssignmentBriefRoute[] {
  const seen = new Set<string>()
  const normalized: AssignmentBriefRoute[] = []
  for (const route of routes) {
    const next = normalizeRoute(route)
    const key = `${next.origin ?? ''} ${next.method} ${next.path} ${(next.params ?? []).join(',')}`
    if (seen.has(key)) continue
    seen.add(key)
    normalized.push(next)
  }
  return normalized.sort((a, b) => {
    const signal = routeSignal(b) - routeSignal(a)
    if (signal !== 0) return signal
    if ((a.origin ?? '') !== (b.origin ?? '')) return (a.origin ?? '') < (b.origin ?? '') ? -1 : 1
    if (a.path !== b.path) return a.path < b.path ? -1 : 1
    return a.method < b.method ? -1 : a.method > b.method ? 1 : 0
  })
}

function interleaveMultiOriginRoutes(
  routes: readonly AssignmentBriefRoute[],
  publicOrigins: readonly string[],
  primaryOrigin: string,
  maxTotal: number,
): AssignmentBriefRoute[] {
  const sorted = sortRoutes(routes)
  const buckets = new Map<string, AssignmentBriefRoute[]>()
  for (const route of sorted) {
    const bucketOrigin = route.origin || primaryOrigin
    const list = buckets.get(bucketOrigin)
    if (list) list.push(route)
    else buckets.set(bucketOrigin, [route])
  }
  const orderedOrigins = [
    ...publicOrigins.filter(orig => buckets.has(orig)),
    ...[...buckets.keys()].filter(orig => !publicOrigins.includes(orig)).sort(),
  ]
  const interleaved: AssignmentBriefRoute[] = []
  let depth = 0
  while (interleaved.length < maxTotal) {
    let added = false
    for (const orig of orderedOrigins) {
      const bucket = buckets.get(orig)
      if (bucket && depth < bucket.length) {
        interleaved.push(bucket[depth]!)
        added = true
        if (interleaved.length >= maxTotal) break
      }
    }
    if (!added) break
    depth += 1
  }
  return interleaved
}

export function selectBriefRoutes(
  endpoints: readonly SelectableBriefEndpoint[],
  options: {
    publicOrigins: readonly string[]
    targetOrigins: readonly string[]
    confirmedPaths: ReadonlySet<string>
    confirmedOriginPaths: ReadonlySet<string>
    normalizePath: (path: string) => string
  },
): AssignmentBriefRoute[] {
  const { publicOrigins, targetOrigins, confirmedPaths, confirmedOriginPaths, normalizePath } = options
  if (publicOrigins.length <= 1) {
    const originEndpoints = endpoints.filter(ep => targetOrigins.includes(ep.origin))
    const unconfirmed = originEndpoints.filter(ep => !confirmedPaths.has(normalizePath(ep.pathTemplate)))
    return selectBalancedBriefOriginRoutes(unconfirmed.length > 0 ? unconfirmed : originEndpoints, 6)
      .map(ep => ({ method: ep.method, path: ep.pathTemplate, riskScore: ep.riskScore }))
  }
  const maxPerOrigin = 4
  const maxMultiOriginTotal = 20
  const perOrigin = new Map<string, SelectableBriefEndpoint[]>()
  for (const orig of publicOrigins) {
    const epsForOrigin = endpoints.filter(ep => ep.origin === orig)
    if (epsForOrigin.length === 0) continue
    const unconfirmed = epsForOrigin.filter(ep => !confirmedOriginPaths.has(`${orig} ${normalizePath(ep.pathTemplate)}`))
    perOrigin.set(orig, selectBalancedBriefOriginRoutes(unconfirmed.length > 0 ? unconfirmed : epsForOrigin, maxPerOrigin))
  }
  const routes: AssignmentBriefRoute[] = []
  for (let slot = 0; slot < maxPerOrigin && routes.length < maxMultiOriginTotal; slot += 1) {
    for (const orig of publicOrigins) {
      const ep = perOrigin.get(orig)?.[slot]
      if (!ep) continue
      routes.push({ origin: ep.origin, method: ep.method, path: ep.pathTemplate, riskScore: ep.riskScore })
      if (routes.length >= maxMultiOriginTotal) break
    }
  }
  return routes
}

function normalizeProofObligation(
  obligation: AssignmentBriefProofObligation,
): Record<string, unknown> | undefined {
  const raw = typeof obligation.route === 'string' ? obligation.route.trim().slice(0, 180) : ''
  if (!raw) return undefined
  const matched = /^([A-Za-z]{2,10})\s+(.*)$/.exec(raw)
  const routeMethod = (obligation.method || matched?.[1] || '')
    .toUpperCase().replace(/[^A-Z]/g, '').slice(0, 10)
  const routePath = cleanPath(matched?.[2] ?? raw)
  const params = [...new Set((obligation.params ?? []).map(cleanParamName).filter(Boolean))].slice(0, 8)
  const auth = cleanText(obligation.auth, 16)
  const sink = redactBriefText(obligation.sink, 96)
  const chain = redactBriefText(obligation.chain, 200)
  const controlPersona = cleanText(obligation.controlPersona, 48)
  const variantPersona = cleanText(obligation.variantPersona, 48)
  const deliverable = redactBriefText(obligation.deliverable, 240)
  return {
    route: `${routeMethod || 'ANY'} ${routePath}`,
    ...(params.length ? { params } : {}),
    ...(auth ? { auth } : {}),
    ...(sink ? { sink } : {}),
    ...(chain ? { chain } : {}),
    ...(controlPersona ? { controlPersona } : {}),
    ...(variantPersona ? { variantPersona } : {}),
    ...(deliverable ? { deliverable } : {}),
  }
}

function normalizeDetLead(lead: AssignmentBriefDetLead): Record<string, unknown> {
  return {
    probeClass: cleanText(lead.probeClass, 40) || 'unknown',
    ...(lead.exchangeId ? { exchangeId: cleanText(lead.exchangeId, 64) } : {}),
    signalSummary: redactBriefText(lead.signalSummary, 180),
    ...(lead.verifyFailureReason
      ? { verifyFailureReason: redactBriefText(lead.verifyFailureReason, 120) }
      : {}),
  }
}

const VALID_CHECKPOINT_MODES = new Set(['pivot', 'fuse', 'discover', 'sweep'] as const)

function cleanCheckpointEndpoint(value: unknown, maxBytes = 120): string {
  if (typeof value !== 'string') return '/'
  const trimmed = value.trim()
  if (!trimmed) return '/'
  const methodMatch = /^([A-Za-z]{2,10})\s+(.*)$/.exec(trimmed)
  if (methodMatch) {
    const method = methodMatch[1]!.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 10)
    const pathPart = redactBriefText(cleanPath(methodMatch[2]!), Math.max(16, maxBytes - method.length - 1))
    return truncateUtf8Head(`${method} ${pathPart || '/'}`, maxBytes)
  }
  const stripped = trimmed.split(/[?#]/, 1)[0] || '/'
  const scrubbed = redactBriefText(stripped, maxBytes).replace(/\s+/g, '')
  if (!scrubbed) return '/'
  return scrubbed.startsWith('/') ? scrubbed : `/${scrubbed}`
}

function normalizeCheckpointHop(hop: AssignmentBriefCheckpointHop, compact = false): AssignmentBriefCheckpointHop {
  const hopNum = Number.isFinite(hop.hop) ? Math.max(1, Math.min(8, Math.trunc(hop.hop))) : 1
  const receiptId = redactBriefText(hop.receiptId, 48) || `hop-${hopNum}`
  const capId = sanitizeCapabilityHandle(hop.capId) || `cap:redacted:hop_${hopNum}`
  const out: AssignmentBriefCheckpointHop = { hop: hopNum, receiptId, capId }
  const kind = redactBriefText(hop.kind, 32)
  const surface = redactBriefText(hop.surface, 24)
  const service = redactBriefText(hop.service, 48)
  const tenant = redactBriefText(hop.tenant, 36)
  const actor = redactBriefText(hop.actor, 36)
  if (kind) out.kind = kind
  if (surface) out.surface = surface
  if (service) out.service = service
  if (tenant) out.tenant = tenant
  if (actor) out.actor = actor
  if (!compact) {
    const role = redactBriefText(hop.role, 32)
    const at = hop.at ? cleanCheckpointEndpoint(hop.at, 72) : ''
    const binding = redactBriefText(hop.binding, 32)
    if (role) out.role = role
    if (at) out.at = at
    if (binding) out.binding = binding
  }
  return out
}

/**
 * Scrub and deterministically fit a v8 `hopCheckpoint` to `<= maxBytes` (hard cap `<= 2048 B`).
 * Preserves valid opaque `cap:...` handles, parent hops, next-hop pivot target, and `doNotRediscover: true`
 * while stripping all raw secrets and query-string credentials.
 */
export function fitHopCheckpointForBrief(
  input: AssignmentBriefHopCheckpoint,
  maxBytes = ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES,
): FittedHopCheckpointResult {
  const cap = Math.max(256, Math.min(Math.floor(maxBytes), ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES))
  const mode = input.mode && VALID_CHECKPOINT_MODES.has(input.mode) ? input.mode : 'pivot'
  const depth = Number.isFinite(input.depth) ? Math.max(0, Math.min(8, Math.trunc(input.depth))) : 0
  const targetHop = Number.isFinite(input.targetHop)
    ? Math.max(1, Math.min(8, Math.trunc(input.targetHop!)))
    : Math.max(1, Math.min(8, depth + 1))
  const branchKey = redactBriefText(input.branchKey, 64) || 'branch-0'
  const fuseWithBranchKey = input.fuseWithBranchKey ? redactBriefText(input.fuseWithBranchKey, 64) : ''
  const evi = typeof input.evi === 'number' && Number.isFinite(input.evi)
    ? Number(Math.max(0, input.evi).toFixed(6))
    : undefined

  const orderedInputHops = [...(input.verifiedHops ?? [])].sort((a, b) => (a.hop - b.hop) || a.receiptId.localeCompare(b.receiptId))
  const baseOmitted = typeof input.omittedEarlierHops === 'number' && Number.isFinite(input.omittedEarlierHops)
    ? Math.max(0, Math.trunc(input.omittedEarlierHops))
    : 0

  // Collect only valid opaque `cap:...` handles (from explicit list + verified hops).
  const handleSet = new Set<string>()
  for (const h of input.capabilityHandles ?? []) {
    const clean = sanitizeCapabilityHandle(h)
    if (clean) handleSet.add(clean)
  }
  for (const hop of orderedInputHops) {
    const clean = sanitizeCapabilityHandle(hop.capId)
    if (clean) handleSet.add(clean)
  }
  const allHandles = [...handleSet].slice(0, 16)

  const prunedBranches: AssignmentBriefPrunedBranch[] = (input.prunedBranches ?? [])
    .slice(0, 8)
    .map(b => ({
      surface: redactBriefText(b.surface, 72) || 'unknown',
      ...(b.hypothesis ? { hypothesis: redactBriefText(b.hypothesis, 48) } : {}),
      reason: redactBriefText(b.reason, 48) || 'invariant_enforced_hardened',
    }))

  const makeNextGoal = (goalBytes: number, endpointBytes: number, includeOptional: boolean): AssignmentBriefCheckpointNextGoal => {
    const ng = input.nextGoal
    const method = ng.method ? ng.method.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 10) : ''
    const out: AssignmentBriefCheckpointNextGoal = {
      endpoint: cleanCheckpointEndpoint(ng.endpoint, endpointBytes),
      goal: redactBriefText(ng.goal, goalBytes) || 'Advance next hop',
    }
    if (method) out.method = method
    const surface = redactBriefText(ng.surface, 24)
    const service = redactBriefText(ng.service, 48)
    const hypothesisClass = redactBriefText(ng.hypothesisClass, 48)
    if (surface) out.surface = surface
    if (service) out.service = service
    if (hypothesisClass) out.hypothesisClass = hypothesisClass
    if (includeOptional) {
      const targetSurfaceKey = redactBriefText(ng.targetSurfaceKey, 80)
      const expectedBinding = redactBriefText(ng.expectedBinding, 32)
      const targetTenant = redactBriefText(ng.targetTenant, 36)
      const targetRole = redactBriefText(ng.targetRole, 32)
      if (targetSurfaceKey) out.targetSurfaceKey = targetSurfaceKey
      if (expectedBinding) out.expectedBinding = expectedBinding
      if (targetTenant) out.targetTenant = targetTenant
      if (targetRole) out.targetRole = targetRole
    }
    return out
  }

  const cleanNbList = (items: readonly string[] | undefined, maxItems: number, maxLen: number): string[] =>
    [...new Set((items ?? []).map(v => redactBriefText(v, maxLen)).filter(Boolean))].slice(0, maxItems)
  const rawNb = input.workflowNotebook
  const notebook: NonNullable<RenderedHopCheckpoint['workflowNotebook']> | undefined = rawNb
    ? (() => {
        const discoveredRoutes = cleanNbList(rawNb.discoveredRoutes, 10, 88)
        const verifiedHypotheses = cleanNbList(rawNb.verifiedHypotheses, 6, 110)
        const triedRecipes = cleanNbList(rawNb.triedRecipes, 10, 110)
        const openHypotheses = cleanNbList(rawNb.openHypotheses, 6, 110)
        if (!discoveredRoutes.length && !verifiedHypotheses.length && !triedRecipes.length && !openHypotheses.length) return undefined
        return {
          ...(discoveredRoutes.length ? { discoveredRoutes } : {}),
          ...(verifiedHypotheses.length ? { verifiedHypotheses } : {}),
          ...(triedRecipes.length ? { triedRecipes } : {}),
          ...(openHypotheses.length ? { openHypotheses } : {}),
        }
      })()
    : undefined

  const build = (
    hops: AssignmentBriefCheckpointHop[],
    omitted: number,
    handles: string[],
    pruned: AssignmentBriefPrunedBranch[],
    goalBytes: number,
    endpointBytes: number,
    includeOptional: boolean,
    nb?: RenderedHopCheckpoint['workflowNotebook'],
  ): RenderedHopCheckpoint => ({
    schema: HOP_CHECKPOINT_SCHEMA_V1,
    branchKey,
    depth,
    targetHop,
    mode,
    ...(includeOptional && evi !== undefined ? { evi } : {}),
    verifiedHops: hops,
    ...(omitted > 0 ? { omittedEarlierHops: omitted } : {}),
    capabilityHandles: handles,
    ...(includeOptional && fuseWithBranchKey ? { fuseWithBranchKey } : {}),
    nextGoal: makeNextGoal(goalBytes, endpointBytes, includeOptional),
    ...(pruned.length ? { prunedBranches: pruned } : {}),
    ...(nb && Object.keys(nb).length ? { workflowNotebook: nb } : {}),
    doNotRediscover: true,
  })

  const measure = (cp: RenderedHopCheckpoint) => Buffer.byteLength(JSON.stringify(cp), 'utf8')

  const fullHops = orderedInputHops.map(h => normalizeCheckpointHop(h, false))
  const full = build(fullHops, baseOmitted, allHandles, prunedBranches, 180, 96, true, notebook)
  const fullBytes = measure(full)
  if (fullBytes <= cap) return { checkpoint: full, bytes: fullBytes, truncated: false }

  if (notebook) {
    const trimmedNb: NonNullable<RenderedHopCheckpoint['workflowNotebook']> = {
      ...(notebook.discoveredRoutes ? { discoveredRoutes: [...notebook.discoveredRoutes] } : {}),
      ...(notebook.verifiedHypotheses ? { verifiedHypotheses: [...notebook.verifiedHypotheses] } : {}),
      ...(notebook.triedRecipes ? { triedRecipes: [...notebook.triedRecipes] } : {}),
      ...(notebook.openHypotheses ? { openHypotheses: [...notebook.openHypotheses] } : {}),
    }
    const trimOrder = ['triedRecipes', 'discoveredRoutes', 'openHypotheses', 'verifiedHypotheses'] as const
    for (const key of trimOrder) {
      while (trimmedNb[key]?.length) {
        trimmedNb[key]!.pop()
        if (!trimmedNb[key]!.length) delete trimmedNb[key]
        const candidate = build(fullHops, baseOmitted, allHandles, prunedBranches, 180, 96, true, Object.keys(trimmedNb).length ? trimmedNb : undefined)
        const bytes = measure(candidate)
        if (bytes <= cap) return { checkpoint: candidate, bytes, truncated: true }
      }
    }
  }

  const passes = [
    { compact: false, goalBytes: 180, endpointBytes: 96, opt: true, keepPruned: true },
    { compact: false, goalBytes: 160, endpointBytes: 88, opt: true, keepPruned: false },
    { compact: true, goalBytes: 110, endpointBytes: 64, opt: false, keepPruned: false },
    { compact: true, goalBytes: 64, endpointBytes: 48, opt: false, keepPruned: false },
  ] as const

  for (const pass of passes) {
    const hops = orderedInputHops.map(h => normalizeCheckpointHop(h, pass.compact))
    const pruned = pass.keepPruned ? prunedBranches.slice(0, 2) : []
    for (let keep = hops.length; keep >= 0; keep -= 1) {
      const slice = keep === 0 ? [] : hops.slice(hops.length - keep)
      const omitted = baseOmitted + (hops.length - slice.length)
      const handles = keep === 0 ? allHandles.slice(-Math.min(allHandles.length, 4)) : allHandles
      const candidate = build(slice, omitted, handles, pruned, pass.goalBytes, pass.endpointBytes, pass.opt)
      const bytes = measure(candidate)
      if (bytes <= cap) return { checkpoint: candidate, bytes, truncated: true }
    }
  }

  // Final guaranteed-under-cap fallback preserving opaque handle + target + doNotRediscover.
  const minimal: RenderedHopCheckpoint = {
    schema: HOP_CHECKPOINT_SCHEMA_V1,
    branchKey: truncateUtf8Head(branchKey, 24),
    depth,
    targetHop,
    mode,
    verifiedHops: [],
    ...(baseOmitted + orderedInputHops.length > 0 ? { omittedEarlierHops: baseOmitted + orderedInputHops.length } : {}),
    capabilityHandles: allHandles.slice(-1).map(h => truncateUtf8Head(h, 48)),
    nextGoal: {
      endpoint: cleanCheckpointEndpoint(input.nextGoal.endpoint, 32),
      goal: redactBriefText(input.nextGoal.goal, 28) || 'Advance hop',
    },
    doNotRediscover: true,
  }
  const minimalBytes = measure(minimal)
  if (minimalBytes <= cap) return { checkpoint: minimal, bytes: minimalBytes, truncated: true }
  minimal.capabilityHandles = []
  minimal.nextGoal = { endpoint: '/', goal: 'Pivot' }
  minimal.branchKey = truncateUtf8Head(branchKey, 12)
  return { checkpoint: minimal, bytes: measure(minimal), truncated: true }
}

export const MULTIHOP_ATTACKER_ORIGIN_RULE =
  'Run discovery & attack hops as low-privilege/attacker persona(s) ONLY — NEVER privileged victim/owner/admin shortcuts (negative control only, passing { arm: "control" }). For invite, tenant-resolution, rebind, or cross-tenant entry flows, choose an outsider persona whose tenant differs from the target tenant. Shared/multi-tenant persona crossing into non-admin tenant -> dual_tenant_abac (not broken_access_control). Ablation = SAME actor as toHop.'

export const MULTIHOP_CONTINUE_CHAIN_RULE =
  'Explore with http_request/kovo_http first; NEVER seal-only kovo_verify. Never submit a proof for reading your own tenant resource or stopping at an intermediate invite/token/metadata/job/export-handle/role-write mint — seal (ctx.seal_capability) and chain to cross-tenant/unauthorized victim impact on terminalHopId via ctx.chain(...).prove().'

export const RECORD_COVERAGE_BRIEF_GUIDANCE = buildRecordCoverageBriefGuidance()

export const MULTIHOP_OPTIONAL_HELPERS_NOTE =
  'Crypto/async hops: ctx.hmac_sign({ secretHandle, payload, alg: "sha256", encoding: "hex" }) | ctx.jwt_sign({ secretHandle, claims, alg: "HS256", hopReceiptId, slot }) | ctx.hash(handle, "sha256", "hex") (or { inputHandle, alg, encoding, prefix, suffix }; returns { handle, digest }) -> derived_crypto_binding; never copy [redacted:...] response placeholders into requests — seal the field and pass { capability: { handle, target: "json", bodyField } } or interpolate the cap:... handle; ctx.await_async({ pollRequest, matchPredicate, triggerExchangeId, correlationId }) -> async_pivot_binding; state mutation -> state_transition_binding (entityId, ablationExchangeIds as SAME actor as toHop).'

/** Exact Mode-A TypeScript kovo_verify recipe (<= 18 lines, live SDK parameter names). */
export const MULTIHOP_MODE_A_TS_RECIPE = [
  '// Explore via http_request/kovo_http first; NEVER seal-only kovo_verify. Run Hop 1..N + ctx.chain(...).prove() / ctx.prove_composite in ONE script.',
  'const actor = "<attacker_persona>" // low-priv attacker; negative control MUST pass { arm: "control" } as SAME actor as toHop',
  'const ctrl = await ctx.http("/api/target", { as: actor, arm: "control" })',
  'const h1 = await ctx.http_send("/api/hop1", { as: actor, role: "probe" })',
  'const cap = await ctx.seal_capability({ exchange: h1, hopReceiptId: "1", slot: "tok", jsonPath: "$.token" })',
  'const h2 = await ctx.http_send("/api/target", { capability: cap.handle, role: "probe" })',
  'await ctx.prove_composite({',
  '  // Match terminalVulnClass to actual impact: broken_access_control|privilege_escalation|stale_privilege_use|cross_tenant_export|economic_conservation|webhook_forgery (dual_tenant_abac ONLY for cross-tenant ABAC w/denied terminal ctrl)',
  '  chainId: "chain-1", terminalVulnClass: "broken_access_control", replayMode: "fresh_clean_replay",',
  '  hops: [',
  '    { hopId: "hop_1", surface: "http", target: { origin: ctx.targetOrigin, method: "GET", pathAndQuery: "/api/hop1" }, exchangeIds: [h1.exchangeId], producedCapabilities: [cap.handle], claimedDelta: "Hop 1 capability obtained." },',
  '    { hopId: "hop_2", surface: "http", target: { origin: ctx.targetOrigin, method: "GET", pathAndQuery: "/api/target" }, exchangeIds: [h2.exchangeId], consumedCapabilities: [cap.handle], claimedDelta: "Hop 2 boundary crossed." },',
  '  ],',
  '  // causalEdges.kind: value_binding | derived_crypto_binding | state_transition_binding (ablation as SAME actor as toHop) | async_pivot_binding',
  '  causalEdges: [{ kind: "value_binding", fromHopId: "hop_1", toHopId: "hop_2", capabilityHandle: cap.handle }],',
  '  terminalImpact: { terminalHopId: "hop_2", claimedImpact: "Unauthorized cross-tenant/victim terminal impact confirmed.", preChainControlExchangeIds: [ctrl.exchangeId], postChainReadbackExchangeIds: [h2.exchangeId] },',
  '})',
  'return ctx.result({ title: "Multi-hop chain confirmed" })',
].join('\n')

const COMPACT_MULTIHOP_MODE_A_RECIPE =
  'a="<attacker_persona>"; ctx.http(t,{as:a,arm:"control"}); h1=http_send(hop1,{as:a,role:"probe"}); cap=seal_capability({exchange:h1,slot:"tok",jsonPath:"$.token"}); http_send(t,{capability:cap.handle,role:"probe"}); prove_composite({chainId,terminalVulnClass:"<broken_access_control|privilege_escalation|stale_privilege_use|cross_tenant_export|economic_conservation|webhook_forgery;dual_tenant_abac w/ctrl>",hops,causalEdges:[value_binding|derived_crypto_binding|state_transition_binding|async_pivot_binding],terminalImpact,replayMode:"fresh_clean_replay"})'

export function buildMultiHopProofContract(compact = false, _input?: AssignmentBriefInput): AssignmentBriefMultiHopContract {
  if (compact) {
    return {
      attackerOriginRule: 'Low-priv(no victim/owner/admin); outsider persona on invite/rebind; non-admin tenant->dual_tenant_abac; SAME actor; {arm:"control"}.',
      continueChainRule: 'kovo_http; no own-tenant; ctx.seal_capability->terminalHopId+ctx.chain().prove() in SAME script.',
      modeATsRecipe: COMPACT_MULTIHOP_MODE_A_RECIPE,
    }
  }
  return {
    attackerOriginRule: MULTIHOP_ATTACKER_ORIGIN_RULE,
    continueChainRule: MULTIHOP_CONTINUE_CHAIN_RULE,
    optionalHelpers: MULTIHOP_OPTIONAL_HELPERS_NOTE,
    modeATsRecipe: MULTIHOP_MODE_A_TS_RECIPE,
  }
}

function normalizeAndOrderBriefPersonas(
  rawPersonas: AssignmentBriefInput['personas'],
): WorkingState['personas'] {
  const personaSeen = new Set<string>()
  return (rawPersonas ?? [])
    .map((p, idx) => {
      const handle = cleanText(p.handle, 48)
      const priv = classifyPersonaMetadata({
        handle,
        role: p.role,
        privilege: p.privilege,
        tenant: p.tenant,
        tenantRef: p.tenantRef,
        tenants: p.tenants,
        memberships: p.memberships,
      })
      const role = p.role ? cleanText(p.role, 48) : undefined
      const harvestedIds = [...new Set((p.harvestedIds ?? []).map(cleanHarvestedId).filter(Boolean))].slice(0, 6)
      const configIndex = typeof p.configIndex === 'number' && Number.isFinite(p.configIndex) ? p.configIndex : idx
      return {
        handle,
        ...(role ? { role } : {}),
        roleTier: priv.tier,
        elevated: priv.elevated,
        multiTenant: priv.multiTenant,
        revokedStale: priv.revokedStale,
        privRank: priv.rank,
        configIndex,
        harvestedIds,
      }
    })
    .filter(p => {
      if (!p.handle || personaSeen.has(p.handle)) return false
      personaSeen.add(p.handle)
      return true
    })
    .sort((a, b) => (a.privRank - b.privRank) || (a.configIndex - b.configIndex))
    .slice(0, 6)
    .map(({ privRank: _rank, configIndex: _cfg, ...rest }) => rest)
}

function buildWorkingState(input: AssignmentBriefInput): WorkingState {
  const primaryOrigin = cleanText(input.origin.split(/[?#]/, 1)[0], 180)
  const rawPublicOrigins = [...new Set(
    (input.publicOrigins ?? [])
      .map(o => cleanText(typeof o === 'string' ? o.split(/[?#]/, 1)[0] : '', 180))
      .filter(Boolean),
  )].slice(0, 8)
  const publicOrigins = rawPublicOrigins.length > 1 ? rawPublicOrigins : []
  const routes = publicOrigins.length > 1
    ? interleaveMultiOriginRoutes(input.routes ?? [], publicOrigins, primaryOrigin, 20)
    : sortRoutes(input.routes ?? []).slice(0, 12)
  const linked = sortRoutes(input.linkedRoutes ?? []).slice(0, 8)

  const personas = normalizeAndOrderBriefPersonas(input.personas)

  let baseline: WorkingState['baseline']
  if (input.baseline) {
    const status = typeof input.baseline.status === 'number' && Number.isFinite(input.baseline.status)
      ? Math.trunc(input.baseline.status)
      : undefined
    const keys = [...new Set((input.baseline.topLevelKeys ?? [])
      .map(key => cleanText(key, 48))
      .filter(key => key && !SECRET_KEY_RE.test(key) && !BODY_KEY_RE.test(key)))]
      .sort()
      .slice(0, 12)
    const sample: Array<[string, string | number | boolean]> = []
    for (const [key, value] of Object.entries(input.baseline.sampleNumericOrStateFields ?? {})) {
      if (sample.length >= 10) break
      if (!key || SECRET_KEY_RE.test(key) || BODY_KEY_RE.test(key)) continue
      if (typeof value === 'number' && Number.isFinite(value)) {
        sample.push([cleanText(key, 48), value])
      } else if (typeof value === 'boolean') {
        sample.push([cleanText(key, 48), value])
      } else if (typeof value === 'string') {
        const clean = cleanText(value, 40)
        if (!clean || isSecretValue(clean) || clean.length > 40) continue
        sample.push([cleanText(key, 48), clean])
      }
    }
    sample.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    if (status !== undefined || keys.length || sample.length) baseline = { status, keys, sample }
  }

  const confirmedSeen = new Set<string>()
  const confirmed = (input.alreadyConfirmedOnOrigin ?? [])
    .map(normalizeConfirmed)
    .filter(ref => {
      const key = `${ref.method} ${ref.path} ${ref.param ?? ''} ${ref.cwe ?? ''}`
      if (confirmedSeen.has(key)) return false
      confirmedSeen.add(key)
      return true
    })
    .sort((a, b) => {
      const left = `${a.path} ${a.method}`
      const right = `${b.path} ${b.method}`
      return left < right ? -1 : left > right ? 1 : 0
    })
    .slice(0, 30)

  const codeBudget = input.codeExpansion === 'full'
    ? ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES
    : ASSIGNMENT_BRIEF_CODE_MAX_BYTES
  const code = input.codeSlice
    ? renderCodeDataflowSlice(input.codeSlice, codeBudget).slice
    : undefined
  const decoupled = input.decoupledProofPipeline ?? (process.env.KOVO_DECOUPLED_PROOF_PIPELINE === '1')
  const hopCheckpointBudget = ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES
  const fittedCheckpoint = input.hopCheckpoint
    ? fitHopCheckpointForBrief(input.hopCheckpoint, hopCheckpointBudget)
    : undefined
  const proofObligation = !decoupled && input.proofObligation ? normalizeProofObligation(input.proofObligation) : undefined
  const explicitMultiHop = !decoupled && isExplicitMultiHopMission(input)
  const multiHopProofContract = !decoupled && isMultiHopBriefInput(input)
    ? buildMultiHopProofContract(!explicitMultiHop, input)
    : undefined

  return {
    publicOrigins,
    routes,
    linked,
    personas,
    ...(baseline ? { baseline } : {}),
    confirmed,
    ...(input.detLead ? { detLead: normalizeDetLead(input.detLead) } : {}),
    ...(code ? { code } : {}),
    ...(fittedCheckpoint ? { hopCheckpoint: fittedCheckpoint.checkpoint } : {}),
    ...(multiHopProofContract ? { multiHopProofContract } : {}),
    multiHopContractCompacted: Boolean(multiHopProofContract && !explicitMultiHop),
    ...(proofObligation ? { proofObligation } : {}),
    ...(!decoupled ? { coverageContract: RECORD_COVERAGE_BRIEF_GUIDANCE } : {}),
    codeBudget,
    hopCheckpointBudget,
  }
}

const ASSIGNMENT_BRIEF_PACKET_HOST: AssignmentBriefPacketHost = Object.freeze({
  buildWorkingState,
  fitHopCheckpointForBrief,
  buildMultiHopProofContract,
})

/**
 * Render the brief plus deterministic reduction metadata.
 *
 * The reduction ladder keeps the highest-signal material longest: det_lead, hopCheckpoint,
 * multiHopProofContract, then the top route(s), then personas/confirmed refs, then baseline
 * keys/samples, then linked routes.
 */
export function buildAssignmentBriefPacket(input: AssignmentBriefInput, maxBytes?: number): AssignmentBriefResult {
  return buildAssignmentBriefPacketWith(ASSIGNMENT_BRIEF_PACKET_HOST, input, maxBytes)
}

/** Render the compact packet as JSON text (always <= {@link ASSIGNMENT_BRIEF_MAX_BYTES} unless expanded). */
export function buildAssignmentBrief(input: AssignmentBriefInput, maxBytes?: number): string {
  return buildAssignmentBriefPacket(input, maxBytes).text
}
