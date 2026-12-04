/**
 * V10 Recall Accelerator — Run-scoped Confirmed Endpoint Ledger & Prompt Digest.
 *
 * Tracks every confirmed `(origin, method, pathTemplate/operationKey, vulnClass/family)` per
 * `Option7Engine` run (from `matrix_sweep`, `verify_chain`, `submit_verify_script`, and
 * `verify_corroborated`), short-circuits duplicate `verify_chain` calls before they burn
 * auto-choreography exchanges or `structuralVerifyRejects` cap slots, and renders a compact
 * (<= 600 char) confirmed/remaining status block for the investigator's initial and rolling turns.
 *
 * Strictly run-scoped (zero module-level mutable state), zero dynamic or prose RegExp (WS-20),
 * and fail-closed on distinct endpoints, distinct protocol operations, and distinct vuln classes.
 */
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { CodeAuditHypothesis, SecurityInvariantKind } from './asset-triage.ts'
import type { ExecutableLeadInput } from './lead-market.ts'
import { normalizePathTemplate } from './negative-knowledge.ts'
import type { GridRoute } from './proxy-grid.ts'

export type ConfirmedEndpointSource = 'matrix_sweep' | 'verify_chain' | 'submit_verify_script' | 'verify_corroborated'

export type NonRecoverableRejectCode =
  | 'missing_role_restriction_premise'
  | 'public_operation_veto'
  | 'public_route_or_anon_canary_leak'

export interface NonRecoverableRejectEntry {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  /** Canonical operation key: REST `METHOD /normalized/path` or protocol `POST /graphql#gql:mutation:foo`. */
  readonly operationKey: string
  readonly oracle: string
  readonly reasonCode: NonRecoverableRejectCode
}

export interface RecordNonRecoverableRejectInput {
  readonly origin?: string
  readonly method: string
  readonly path: string
  readonly operationKey?: string
  readonly oracle: string
  readonly reason?: string
  readonly reasonCode?: string
  readonly scriptReason?: string
  readonly evidence?: VerifyRejectEvidence
}

export interface MatchNonRecoverableRejectInput {
  readonly origin?: string
  readonly method: string
  readonly path: string
  readonly operationKey?: string
  readonly oracle?: string
}

export interface ConfirmedEndpointEntry {
  readonly findingId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  /** Canonical operation key: REST `METHOD /normalized/path` or protocol `POST /graphql#gql:query:foo`. */
  readonly operationKey: string
  readonly vulnClass: string
  readonly oracleId?: string
  readonly invariantKind?: SecurityInvariantKind
  readonly family: string
  readonly source: ConfirmedEndpointSource
}

export interface RecordConfirmedEndpointInput {
  readonly findingId: string
  readonly origin?: string
  readonly method: string
  readonly path: string
  readonly operationKey?: string
  readonly vulnClass?: string
  readonly oracleId?: string
  readonly invariantKind?: SecurityInvariantKind
  readonly source: ConfirmedEndpointSource
}

export interface MatchConfirmedEndpointInput {
  readonly origin?: string
  readonly method: string
  readonly path: string
  readonly operationKey?: string
  readonly vulnClass?: string
  readonly oracleId?: string
  readonly invariantKind?: string
  /** True only when the caller passed neither an explicit `oracle` nor an explicit `invariant`. */
  readonly implicitInvariant?: boolean
}

export interface ConfirmedStatusDigestInput {
  readonly ledger: ConfirmedEndpointLedger
  readonly matrixRemainingLeads?: readonly ExecutableLeadInput[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly assetRoutes?: readonly GridRoute[]
}

interface NormalizedKnownRoute {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly segments: readonly string[]
  readonly staticCount: number
}

const MAX_CONFIRMED_DIGEST_CHARS = 600
const DIGEST_HEADER = '## Confirmed & Remaining Status'
const CONFIRMED_PREFIX = 'Already confirmed (DO NOT re-probe or re-verify): ['
const REMAINING_PREFIX = 'Remaining unconfirmed leads/anomalies (PRIORITIZE THESE): ['
const NON_QUALIFYING_PREFIX = 'Non-qualifying (STOP retrying): ['
const MAX_DIGEST_NON_QUALIFYING_ITEMS = 4
const NON_RECOVERABLE_REJECT_CODES: readonly NonRecoverableRejectCode[] = [
  'missing_role_restriction_premise',
  'public_operation_veto',
  'public_route_or_anon_canary_leak',
]
const AUTHZ_FAMILIES: ReadonlySet<string> = new Set(['tenancy', 'rbac', 'authz'])
const VALID_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])

function isCodeIdentChar(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 97 && code <= 122) || code === 95
}

function containsCodeToken(haystackLower: string, token: string): boolean {
  let pos = haystackLower.indexOf(token)
  while (pos >= 0) {
    const beforeOk = pos === 0 || !isCodeIdentChar(haystackLower.charCodeAt(pos - 1))
    const end = pos + token.length
    const afterOk = end === haystackLower.length || !isCodeIdentChar(haystackLower.charCodeAt(end))
    if (beforeOk && afterOk) return true
    pos = haystackLower.indexOf(token, pos + 1)
  }
  return false
}

/** Extract a strictly permanent non-recoverable reject code, or `undefined` for any recoverable/state-dependent reject. */
export function extractNonRecoverableRejectCode(input: {
  readonly reason?: string
  readonly reasonCode?: string
  readonly scriptReason?: string
  readonly evidence?: Readonly<Record<string, string | number | boolean>>
}): NonRecoverableRejectCode | undefined {
  const explicitCandidates = [
    input.reasonCode,
    typeof input.evidence?.reasonCode === 'string' ? input.evidence.reasonCode : undefined,
    typeof input.evidence?.rejectedBy === 'string' ? input.evidence.rejectedBy : undefined,
  ]
  for (const raw of explicitCandidates) {
    if (typeof raw !== 'string') continue
    const norm = raw.trim().toLowerCase()
    for (const code of NON_RECOVERABLE_REJECT_CODES) {
      if (norm === code) return code
    }
  }
  for (const raw of [input.reason, input.scriptReason]) {
    if (typeof raw !== 'string' || raw.length === 0) continue
    const lower = raw.toLowerCase()
    for (const code of NON_RECOVERABLE_REJECT_CODES) {
      if (containsCodeToken(lower, code)) return code
    }
  }
  return undefined
}

/** Structured verifier evidence carried with a reject (`rejectClass` / `failedStage` / `rejectedBy` codes, never raw bodies). */
export type VerifyRejectEvidence = Readonly<Record<string, string | number | boolean>>

/** Host glue / preflight / decoder stages: a miss here says nothing about the endpoint, so it is NEVER negatively cached. */
const GLUE_REJECT_CODES: ReadonlySet<string> = new Set([
  'glue_preflight', 'host_preflight', 'option7_preflight', 'trace_compiler', 'script_runtime', 'trace_compile_failed',
  'script_execution_error', 'verify_backend_unavailable', 'exchange_capture_missing', 'exchange_match_missing',
  'claims_missing', 'selector_undecodable', 'v9_kernel_compile_failed', 'v9_kernel_script_error', 'v9_no_verify_backend',
  'v9_no_recorded_exchanges', 'v9_no_matched_host_exchanges',
])
const GLUE_REASON_MARKERS: readonly string[] = [
  'script proof error:', 'compile: failed', 'no verify backend', 'no recorded exchanges', 'no matched host exchanges',
  'exchange_capture_missing', 'exchange_match_missing', 'trace_compile_failed', 'script_execution_error', 'verify_backend_unavailable',
]

/**
 * C2-P1: true when a `verify_chain` reject came from host glue (trace compile, script runtime, missing capture/match,
 * no verify backend, preflight, decoder) rather than a kernel semantic verdict. Structured codes win; reason text is a
 * conservative fallback for callers that only carry the rendered reason.
 */
export function isGlueOrPreflightVerifyReject(input: {
  readonly reason?: string
  readonly reasonCode?: string
  readonly scriptReason?: string
  readonly evidence?: VerifyRejectEvidence
}): boolean {
  const ev = input.evidence
  if (ev?.rejectClass === 'kernel_semantic') return false
  for (const raw of [ev?.rejectClass, ev?.failedStage, ev?.rejectedBy, ev?.gap, input.reasonCode]) {
    if (typeof raw !== 'string') continue
    const code = raw.trim().toLowerCase()
    if (GLUE_REJECT_CODES.has(code) || code.startsWith('preflight_')) return true
  }
  for (const raw of [input.reason, input.scriptReason]) {
    if (typeof raw !== 'string' || raw.length === 0) continue
    const lower = raw.toLowerCase()
    if (GLUE_REASON_MARKERS.some(m => lower.includes(m))) return true
  }
  return false
}

function normalizeOrigin(raw?: string): string {
  if (typeof raw !== 'string') return ''
  let s = raw.trim().toLowerCase()
  while (s.endsWith('/')) s = s.slice(0, -1)
  return s
}

function normalizeMethod(raw?: string): string {
  const m = typeof raw === 'string' ? raw.trim().toUpperCase() : ''
  return m.length > 0 ? m : 'GET'
}

function canonicalizeParamSegment(segment: string): string {
  if (segment.length > 1 && segment.startsWith(':')) return ':id'
  if (segment.length > 2 && segment.startsWith('{') && segment.endsWith('}')) return ':id'
  if (segment.length > 2 && segment.startsWith('[') && segment.endsWith(']')) return ':id'
  return segment
}

function canonicalizePathShape(rawPath: string): string {
  const trimmed = rawPath.trim()
  const shaped = normalizePathTemplate(trimmed.length > 0 ? trimmed : '/')
  const parts = shaped.split('/').filter(Boolean).map(canonicalizeParamSegment)
  return parts.length === 0 ? '/' : `/${parts.join('/')}`
}

function splitOpSuffix(operationKey?: string): { readonly baseMethod?: string; readonly basePath?: string; readonly suffix: string } {
  if (typeof operationKey !== 'string') return { suffix: '' }
  const trimmed = operationKey.trim()
  if (trimmed.length === 0) return { suffix: '' }
  const hashIdx = trimmed.indexOf('#')
  const suffix = hashIdx >= 0 ? trimmed.slice(hashIdx).trim() : ''
  const head = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).trim()
  const spIdx = head.indexOf(' ')
  if (spIdx > 0) {
    const maybeMethod = head.slice(0, spIdx).trim().toUpperCase()
    const maybePath = head.slice(spIdx + 1).trim()
    if (VALID_METHODS.has(maybeMethod) && maybePath.startsWith('/')) {
      return { baseMethod: maybeMethod, basePath: maybePath, suffix }
    }
  }
  return { suffix }
}

function normalizeVulnFamily(input: { readonly oracleId?: string; readonly vulnClass?: string; readonly invariantKind?: string }): string {
  const oracle = typeof input.oracleId === 'string' ? input.oracleId.trim().toLowerCase() : ''
  if (oracle === 'tenancy_canary') return 'tenancy'
  if (oracle === 'intra_tenant_rbac_bfla') return 'rbac'
  if (oracle.length > 0) return oracle

  const vc = typeof input.vulnClass === 'string' ? input.vulnClass.trim().toLowerCase() : ''
  if (vc.length > 0) {
    if (vc.includes('sqli') || vc.includes('sql_inject') || vc.includes('sql-inject')) return 'sqli'
    if (vc.includes('xss') || vc.includes('cross_site_script')) return 'xss'
    if (vc.includes('ssrf')) return 'ssrf'
    if (vc.includes('ssti')) return 'ssti'
    if (vc.includes('xxe')) return 'xxe'
    if (vc.includes('cmdi') || vc.includes('command_inject') || vc.includes('rce')) return 'rce'
    if (vc.includes('path_traversal') || vc === 'lfi') return 'path_traversal'
    if (vc.includes('redirect')) return 'open_redirect'
    if (vc.includes('race') || vc.includes('toctou') || vc.includes('state_conservation')) return 'state_conservation'
    if (vc.includes('hmac') || vc.includes('jwt') || vc.includes('forgery') || vc.includes('webhook') || vc.includes('signature')) return 'trust_boundary_forgery'
    if (vc.includes('revok') || vc.includes('session_fix') || vc.includes('credential_revocation')) return 'credential_revocation'
    if (vc.includes('idor') || vc.includes('bola') || vc.includes('cross_tenant') || vc.includes('tenant_isolation') || vc.includes('tenancy') || vc.includes('secondary_fk')) return 'tenancy'
    if (vc.includes('bfla') || vc.includes('mass_assignment') || vc.includes('rbac') || vc.includes('privilege') || vc.includes('broken_access') || vc.includes('role_guard') || vc.includes('missing_role') || vc.includes('authz')) return 'rbac'
    return vc
  }

  const inv = typeof input.invariantKind === 'string' ? input.invariantKind.trim().toLowerCase() : ''
  if (inv === 'tenant_isolation') return 'tenancy'
  if (inv === 'privilege_boundary') return 'rbac'
  if (inv.length > 0) return inv
  return 'authz'
}

function defaultVulnLabel(input: RecordConfirmedEndpointInput): string {
  const vc = typeof input.vulnClass === 'string' ? input.vulnClass.trim() : ''
  if (vc.length > 0) return vc
  if (input.oracleId === 'tenancy_canary') return 'idor'
  if (input.oracleId === 'intra_tenant_rbac_bfla') return 'bfla'
  if (typeof input.oracleId === 'string' && input.oracleId.trim().length > 0) return input.oracleId.trim()
  if (input.invariantKind === 'tenant_isolation') return 'idor'
  if (input.invariantKind === 'privilege_boundary') return 'bfla'
  return input.invariantKind ?? 'authz'
}

/** Run-scoped in-memory ledger of confirmed endpoints (zero module-level mutable state). */
export class ConfirmedEndpointLedger {
  private readonly entries: ConfirmedEndpointEntry[] = []
  private readonly dedupKeys = new Set<string>()
  private readonly nonRecoverableRejects: NonRecoverableRejectEntry[] = []
  private readonly nonRecoverableKeys = new Set<string>()
  private knownRoutes: NormalizedKnownRoute[] = []
  private revision = 0

  get size(): number { return this.entries.length }
  get nonRecoverableRejectSize(): number { return this.nonRecoverableRejects.length }
  get version(): number { return this.revision }

  setKnownRoutes(routes: readonly GridRoute[]): void {
    const out: NormalizedKnownRoute[] = []
    const seen = new Set<string>()
    for (const r of routes) {
      const origin = normalizeOrigin(r.origin)
      const method = normalizeMethod(r.method)
      const pathTemplate = canonicalizePathShape(r.pathTemplate)
      const key = `${origin}|${method}|${pathTemplate}`
      if (seen.has(key)) continue
      seen.add(key)
      const segments = pathTemplate.split('/').filter(Boolean)
      const staticCount = segments.filter(s => s !== ':id').length
      out.push({ origin, method, pathTemplate, segments, staticCount })
    }
    this.knownRoutes = out
  }

  normalizeEndpoint(input: { readonly origin?: string; readonly method: string; readonly path: string; readonly operationKey?: string }): {
    readonly origin: string; readonly method: string; readonly pathTemplate: string; readonly operationKey: string
  } {
    const origin = normalizeOrigin(input.origin)
    const op = splitOpSuffix(input.operationKey)
    const method = normalizeMethod(input.method || op.baseMethod)
    const rawPath = input.path && input.path.trim().length > 0 ? input.path : (op.basePath ?? '/')
    const shaped = canonicalizePathShape(rawPath)
    const matchedPath = this.matchKnownRoute(origin, method, shaped)
    const pathTemplate = op.suffix.length > 0 ? `${matchedPath}${op.suffix}` : matchedPath
    return { origin, method, pathTemplate, operationKey: `${method} ${pathTemplate}` }
  }

  record(input: RecordConfirmedEndpointInput): ConfirmedEndpointEntry {
    const norm = this.normalizeEndpoint(input)
    const vulnClass = defaultVulnLabel(input)
    const family = normalizeVulnFamily({
      ...(input.oracleId ? { oracleId: input.oracleId } : {}),
      ...(input.vulnClass ? { vulnClass: input.vulnClass } : {}),
      ...(input.invariantKind ? { invariantKind: input.invariantKind } : {}),
    })
    const dedupKey = `${norm.origin}|${norm.operationKey}|${family}`
    const existing = this.dedupKeys.has(dedupKey)
      ? this.entries.find(e => e.origin === norm.origin && e.operationKey === norm.operationKey && e.family === family)
      : undefined
    if (existing) return existing
    const entry: ConfirmedEndpointEntry = {
      findingId: input.findingId,
      origin: norm.origin,
      method: norm.method,
      pathTemplate: norm.pathTemplate,
      operationKey: norm.operationKey,
      vulnClass,
      ...(input.oracleId ? { oracleId: input.oracleId } : {}),
      ...(input.invariantKind ? { invariantKind: input.invariantKind } : {}),
      family,
      source: input.source,
    }
    this.dedupKeys.add(dedupKey)
    this.entries.push(entry)
    this.revision += 1
    return entry
  }

  match(query: MatchConfirmedEndpointInput): ConfirmedEndpointEntry | undefined {
    if (this.entries.length === 0) return undefined
    const norm = this.normalizeEndpoint(query)
    const queryFamily = normalizeVulnFamily({
      ...(query.oracleId ? { oracleId: query.oracleId } : {}),
      ...(query.vulnClass ? { vulnClass: query.vulnClass } : {}),
      ...(query.invariantKind ? { invariantKind: query.invariantKind } : {}),
    })
    for (const entry of this.entries) {
      if (entry.operationKey !== norm.operationKey) continue
      if (entry.origin.length > 0 && norm.origin.length > 0 && entry.origin !== norm.origin) continue
      if (entry.family === queryFamily) return entry
      if (query.implicitInvariant === true && AUTHZ_FAMILIES.has(entry.family) && AUTHZ_FAMILIES.has(queryFamily)) return entry
    }
    return undefined
  }

  list(): readonly ConfirmedEndpointEntry[] { return this.entries }

  recordNonRecoverableReject(input: RecordNonRecoverableRejectInput): NonRecoverableRejectEntry | undefined {
    const oracle = typeof input.oracle === 'string' ? input.oracle.trim().toLowerCase() : ''
    if (oracle.length === 0) return undefined
    const reasonCode = extractNonRecoverableRejectCode(input)
    if (!reasonCode || isGlueOrPreflightVerifyReject(input)) return undefined // glue/preflight misses never become permanent vetoes
    const norm = this.normalizeEndpoint(input)
    const key = `${norm.origin}|${norm.operationKey}|${oracle}`
    if (this.nonRecoverableKeys.has(key)) {
      return this.nonRecoverableRejects.find(e => e.origin === norm.origin && e.operationKey === norm.operationKey && e.oracle === oracle)
    }
    const entry: NonRecoverableRejectEntry = {
      origin: norm.origin,
      method: norm.method,
      pathTemplate: norm.pathTemplate,
      operationKey: norm.operationKey,
      oracle,
      reasonCode,
    }
    this.nonRecoverableKeys.add(key)
    this.nonRecoverableRejects.push(entry)
    this.revision += 1
    return entry
  }

  matchNonRecoverableReject(query: MatchNonRecoverableRejectInput): NonRecoverableRejectEntry | undefined {
    if (this.nonRecoverableRejects.length === 0) return undefined
    const oracle = typeof query.oracle === 'string' ? query.oracle.trim().toLowerCase() : ''
    if (oracle.length === 0) return undefined
    const norm = this.normalizeEndpoint(query)
    for (const entry of this.nonRecoverableRejects) {
      if (entry.operationKey !== norm.operationKey) continue
      if (entry.oracle !== oracle) continue
      if (entry.origin.length > 0 && norm.origin.length > 0 && entry.origin !== norm.origin) continue
      return entry
    }
    return undefined
  }

  listNonRecoverableRejects(): readonly NonRecoverableRejectEntry[] { return this.nonRecoverableRejects }

  clear(): void {
    this.entries.length = 0
    this.dedupKeys.clear()
    this.nonRecoverableRejects.length = 0
    this.nonRecoverableKeys.clear()
    this.knownRoutes = []
    this.revision = 0
  }

  private matchKnownRoute(origin: string, method: string, candidatePath: string): string {
    if (this.knownRoutes.length === 0) return candidatePath
    const candSegs = candidatePath.split('/').filter(Boolean)
    let best: NormalizedKnownRoute | null = null
    for (const route of this.knownRoutes) {
      if (route.method !== method) continue
      if (origin.length > 0 && route.origin.length > 0 && route.origin !== origin) continue
      if (route.segments.length !== candSegs.length) continue
      let ok = true
      for (let i = 0; i < candSegs.length; i += 1) {
        if (route.segments[i] !== ':id' && route.segments[i] !== candSegs[i]) { ok = false; break }
      }
      if (ok && (!best || route.staticCount > best.staticCount)) best = route
    }
    return best ? best.pathTemplate : candidatePath
  }
}

/** Match an incoming `verify_chain` attempt against run-scoped confirmed endpoints without weakening distinct classes. */
export function matchConfirmedForVerifyChain(
  ledger: ConfirmedEndpointLedger | undefined,
  input: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly operationKey?: string
    readonly oracle?: string
    readonly invariant?: string
    readonly resolvedInvariant?: SecurityInvariantKind
    readonly isRaceBurst?: boolean
  },
): ConfirmedEndpointEntry | undefined {
  if (!ledger || ledger.size === 0) return undefined
  const explicitOracle = typeof input.oracle === 'string' && input.oracle.trim().length > 0 ? input.oracle.trim() : undefined
  const explicitInv = typeof input.invariant === 'string' && input.invariant.trim().length > 0 ? input.invariant.trim() : undefined
  if (explicitOracle) {
    return ledger.match({
      origin: input.origin, method: input.method, path: input.path,
      ...(input.operationKey ? { operationKey: input.operationKey } : {}),
      oracleId: explicitOracle, ...(explicitInv ? { invariantKind: explicitInv } : {}),
    })
  }
  if (explicitInv) {
    return ledger.match({
      origin: input.origin, method: input.method, path: input.path,
      ...(input.operationKey ? { operationKey: input.operationKey } : {}),
      invariantKind: explicitInv,
    })
  }
  if (input.isRaceBurst) {
    return ledger.match({
      origin: input.origin, method: input.method, path: input.path,
      ...(input.operationKey ? { operationKey: input.operationKey } : {}),
      invariantKind: 'state_conservation',
    })
  }
  return ledger.match({
    origin: input.origin, method: input.method, path: input.path,
    ...(input.operationKey ? { operationKey: input.operationKey } : {}),
    ...(input.resolvedInvariant ? { invariantKind: input.resolvedInvariant } : {}),
    implicitInvariant: true,
  })
}

/** Structured short-circuit response for duplicate `verify_chain` calls on already-confirmed endpoints. */
export function formatAlreadyConfirmedVerifyResponse(entry: ConfirmedEndpointEntry): string {
  return JSON.stringify({
    verified: true,
    alreadyConfirmed: true,
    findingId: entry.findingId,
    message: `ALREADY CONFIRMED on ${entry.method} ${entry.pathTemplate} (${entry.vulnClass}). Do NOT re-verify this endpoint — immediately pivot to remaining unconfirmed endpoints/anomalies.`,
  })
}

/** Match an incoming `verify_chain` attempt against cached permanent non-recoverable rejects (strict oracle match). */
export function matchNonRecoverableRejectForVerifyChain(
  ledger: ConfirmedEndpointLedger | undefined,
  input: MatchNonRecoverableRejectInput,
): NonRecoverableRejectEntry | undefined {
  if (!ledger || ledger.nonRecoverableRejectSize === 0) return undefined
  return ledger.matchNonRecoverableReject(input)
}

/** Structured short-circuit response for repeated `verify_chain` calls on permanently non-qualifying endpoints. */
export function formatNonRecoverableRejectVerifyResponse(entry: NonRecoverableRejectEntry): string {
  return JSON.stringify({
    verified: false,
    cachedNonRecoverableReject: true,
    reasonCode: entry.reasonCode,
    message: `PERMANENTLY NON-QUALIFYING (${entry.reasonCode}) on ${entry.method} ${entry.pathTemplate} for ${entry.oracle}. Host premises/publicness will not change — STOP retrying this endpoint and pivot immediately to a different unconfirmed endpoint.`,
  })
}

/** Combined ledger pre-check for `verify_chain`: returns already-confirmed or cached-non-recoverable JSON response, else `undefined`. */
export function checkVerifyChainLedgerShortCircuit(
  ledger: ConfirmedEndpointLedger | undefined,
  input: Parameters<typeof matchConfirmedForVerifyChain>[1],
): string | undefined {
  const confirmed = matchConfirmedForVerifyChain(ledger, input)
  if (confirmed) return formatAlreadyConfirmedVerifyResponse(confirmed)
  const rejected = matchNonRecoverableRejectForVerifyChain(ledger, {
    origin: input.origin, method: input.method, path: input.path,
    ...(input.operationKey ? { operationKey: input.operationKey } : {}),
    ...(input.oracle ? { oracle: input.oracle } : {}),
  })
  return rejected ? formatNonRecoverableRejectVerifyResponse(rejected) : undefined
}

/** Record a rejected `verify_chain` outcome if (and ONLY if) it failed with a permanently non-recoverable code. */
export function recordVerifyChainNonRecoverableReject(
  ledger: ConfirmedEndpointLedger | undefined,
  input: RecordNonRecoverableRejectInput,
): NonRecoverableRejectEntry | undefined {
  return ledger?.recordNonRecoverableReject(input)
}

function parseMethodAndPathHint(raw?: string): { readonly method: string; readonly path: string; readonly operationKey?: string } | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (trimmed.length === 0) return null
  const sp = trimmed.indexOf(' ')
  if (sp > 0) {
    const method = trimmed.slice(0, sp).trim().toUpperCase()
    const rest = trimmed.slice(sp + 1).trim()
    if (VALID_METHODS.has(method) && rest.startsWith('/')) {
      const hashIdx = rest.indexOf('#')
      const path = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest
      return { method, path, ...(hashIdx >= 0 ? { operationKey: `${method} ${rest}` } : {}) }
    }
  }
  if (trimmed.startsWith('/')) return { method: 'GET', path: trimmed }
  return null
}

function packBoundedList(items: readonly string[], maxChars: number, emptyFallback: string, maxItems?: number): string {
  if (maxChars <= 0) return ''
  if (items.length === 0) return emptyFallback.length <= maxChars ? emptyFallback : emptyFallback.slice(0, maxChars)
  const limit = maxItems !== undefined ? Math.min(items.length, maxItems) : items.length
  const kept: string[] = []
  let used = 0
  for (let i = 0; i < limit; i += 1) {
    const item = items[i]!
    const sep = kept.length > 0 ? 2 : 0
    const remainingAfter = items.length - i - 1
    const tailReserve = remainingAfter > 0 ? `, +${remainingAfter} more`.length : 0
    if (used + sep + item.length + tailReserve <= maxChars) {
      kept.push(item)
      used += sep + item.length
    } else {
      break
    }
  }
  if (kept.length === 0) {
    const first = items[0]!
    return maxChars <= 3 ? first.slice(0, maxChars) : `${first.slice(0, maxChars - 3)}...`
  }
  const omitted = items.length - kept.length
  return omitted > 0 ? `${kept.join(', ')}, +${omitted} more` : kept.join(', ')
}

function allocateBudgets(needs: readonly number[], totalBudget: number): number[] {
  const alloc = needs.map(() => 0)
  let remaining = Math.max(0, totalBudget)
  let active = needs.map((_, idx) => idx)
  while (active.length > 0 && remaining > 0) {
    const share = Math.floor(remaining / active.length)
    const nextActive: number[] = []
    let settledAny = false
    for (const idx of active) {
      if (needs[idx]! <= share) {
        alloc[idx] = needs[idx]!
        remaining -= needs[idx]!
        settledAny = true
      } else {
        nextActive.push(idx)
      }
    }
    if (!settledAny) {
      const base = Math.floor(remaining / nextActive.length)
      let extra = remaining - base * nextActive.length
      for (const idx of nextActive) {
        alloc[idx] = base + (extra > 0 ? 1 : 0)
        if (extra > 0) extra -= 1
      }
      break
    }
    active = nextActive
  }
  return alloc
}

/** Render a compact (<= 600 char) confirmed-vs-remaining digest for initial kickoff and rolling turn updates. */
export function renderConfirmedStatusDigest(input: ConfirmedStatusDigestInput): string {
  const { ledger } = input
  const matrixLeads = input.matrixRemainingLeads ?? []
  if (ledger.size === 0 && matrixLeads.length === 0 && ledger.nonRecoverableRejectSize === 0) return ''

  const confirmedItems = ledger.list().map(e => `${e.method} ${e.pathTemplate} (${e.vulnClass})`)
  const nonQualItems: string[] = []
  const seenNonQual = new Set<string>()
  for (const entry of ledger.listNonRecoverableRejects()) {
    const label = `${entry.method} ${entry.pathTemplate}: ${entry.reasonCode}`
    if (seenNonQual.has(label)) continue
    seenNonQual.add(label)
    nonQualItems.push(label)
  }
  const remainingItems: string[] = []
  const seenRemaining = new Set<string>()
  const pushRemaining = (cand: { readonly origin?: string; readonly method: string; readonly path: string; readonly operationKey?: string; readonly vulnClass?: string }): void => {
    const norm = ledger.normalizeEndpoint(cand)
    const vc = typeof cand.vulnClass === 'string' && cand.vulnClass.trim().length > 0 ? cand.vulnClass.trim() : undefined
    const family = normalizeVulnFamily({ ...(vc ? { vulnClass: vc } : {}) })
    if (ledger.match({
      origin: norm.origin, method: norm.method, path: norm.pathTemplate, operationKey: norm.operationKey,
      ...(vc ? { vulnClass: vc } : {}), implicitInvariant: !vc,
    })) return
    const leadOracle = family === 'rbac' ? 'intra_tenant_rbac_bfla' : family === 'tenancy' ? 'tenancy_canary' : undefined
    if (leadOracle && ledger.matchNonRecoverableReject({ origin: norm.origin, method: norm.method, path: norm.pathTemplate, operationKey: norm.operationKey, oracle: leadOracle })) return
    const key = `${norm.operationKey}|${family}`
    if (seenRemaining.has(key)) return
    seenRemaining.add(key)
    remainingItems.push(vc ? `${norm.method} ${norm.pathTemplate} (${vc})` : `${norm.method} ${norm.pathTemplate}`)
  }

  for (const lead of matrixLeads) {
    const parsed = parseMethodAndPathHint(lead.operationKey)
    const method = lead.method ?? parsed?.method
    const path = lead.pathTemplate ?? parsed?.path
    if (!method || !path) continue
    pushRemaining({ ...(lead.origin ? { origin: lead.origin } : {}), method, path, ...(lead.operationKey ? { operationKey: lead.operationKey } : {}), vulnClass: lead.vulnClass })
  }
  for (const lead of input.policyLeads ?? []) {
    const parsed = parseMethodAndPathHint(lead.routeHint)
    if (!parsed) continue
    pushRemaining({ method: parsed.method, path: parsed.path, ...(parsed.operationKey ? { operationKey: parsed.operationKey } : {}), vulnClass: 'bfla' })
  }
  for (const h of input.codeAuditHypotheses ?? []) {
    const parsed = h.pathTemplate?.startsWith('/')
      ? { method: normalizeMethod(h.method), path: h.pathTemplate }
      : parseMethodAndPathHint(h.routeOrAction)
    if (!parsed) continue
    const vc = (h.category ?? h.sinkKind ?? '').trim() || undefined
    pushRemaining({ ...(h.origin ? { origin: h.origin } : {}), method: parsed.method, path: parsed.path, ...(vc ? { vulnClass: vc } : {}) })
  }
  if (remainingItems.length < 3) {
    for (const r of input.assetRoutes ?? []) {
      if (r.isAuthInfra) continue
      const normPath = canonicalizePathShape(r.pathTemplate)
      if (normPath === '/') continue
      pushRemaining({ origin: r.origin, method: r.method, path: normPath, ...(r.operationKey ? { operationKey: r.operationKey } : {}) })
    }
  }

  const fullConf = confirmedItems.length > 0 ? confirmedItems.join(', ') : 'none'
  const fullRem = remainingItems.length > 0 ? remainingItems.join(', ') : 'none'
  if (nonQualItems.length === 0) {
    const fixedLen = DIGEST_HEADER.length + 1 + CONFIRMED_PREFIX.length + 1 + 1 + REMAINING_PREFIX.length + 1
    const itemBudget = Math.max(0, MAX_CONFIRMED_DIGEST_CHARS - fixedLen)
    const [confBudget, remBudget] = allocateBudgets([fullConf.length, fullRem.length], itemBudget)
    const confText = packBoundedList(confirmedItems, confBudget!, 'none')
    const remText = packBoundedList(remainingItems, remBudget!, 'none')
    const out = `${DIGEST_HEADER}\n${CONFIRMED_PREFIX}${confText}]\n${REMAINING_PREFIX}${remText}]`
    return out.length <= MAX_CONFIRMED_DIGEST_CHARS ? out : out.slice(0, MAX_CONFIRMED_DIGEST_CHARS)
  }
  const fixedLen = DIGEST_HEADER.length + 1 + CONFIRMED_PREFIX.length + 1 + 1 + REMAINING_PREFIX.length + 1 + 1 + NON_QUALIFYING_PREFIX.length + 1
  const itemBudget = Math.max(0, MAX_CONFIRMED_DIGEST_CHARS - fixedLen)
  const fullNonQual = packBoundedList(nonQualItems, itemBudget, 'none', MAX_DIGEST_NON_QUALIFYING_ITEMS)
  const [confBudget, remBudget, nonQualBudget] = allocateBudgets([fullConf.length, fullRem.length, fullNonQual.length], itemBudget)
  const confText = packBoundedList(confirmedItems, confBudget!, 'none')
  const remText = packBoundedList(remainingItems, remBudget!, 'none')
  const nonQualText = packBoundedList(nonQualItems, nonQualBudget!, 'none', MAX_DIGEST_NON_QUALIFYING_ITEMS)
  const out = `${DIGEST_HEADER}\n${CONFIRMED_PREFIX}${confText}]\n${REMAINING_PREFIX}${remText}]\n${NON_QUALIFYING_PREFIX}${nonQualText}]`
  return out.length <= MAX_CONFIRMED_DIGEST_CHARS ? out : out.slice(0, MAX_CONFIRMED_DIGEST_CHARS)
}

/** Wrap a `submitVerifyScript` callback so confirmed Tier-2 script proofs also register in the run's confirmed ledger. */
export function wrapConfirmedSubmitVerifyScript<
  TArgs extends { readonly vulnClass?: string },
  TRes extends { readonly confirmed: boolean; readonly findingId?: string; readonly origin?: string; readonly method?: string; readonly path?: string; readonly vulnClass?: string },
  TExtra extends object = Record<string, never>,
>(fn: ((args: TArgs) => Promise<TRes>) & TExtra, ledger: ConfirmedEndpointLedger, fallbackFindingId: () => string): ((args: TArgs) => Promise<TRes>) & TExtra {
  const wrapped = async (args: TArgs): Promise<TRes> => {
    const res = await fn(args)
    if (res.confirmed && res.method && res.path) {
      const vc = res.vulnClass ?? args.vulnClass
      ledger.record({
        findingId: res.findingId ?? fallbackFindingId(),
        ...(res.origin ? { origin: res.origin } : {}),
        method: res.method, path: res.path,
        ...(vc ? { vulnClass: vc } : {}),
        source: 'submit_verify_script',
      })
    }
    return res
  }
  const extra = 'getScriptBudget' in fn && typeof (fn as { getScriptBudget?: unknown }).getScriptBudget === 'function'
    ? { getScriptBudget: (fn as { getScriptBudget: unknown }).getScriptBudget }
    : {}
  return Object.assign(wrapped, extra) as ((args: TArgs) => Promise<TRes>) & TExtra
}

function upsertDigestBlock(content: string, digest: string): string {
  if (digest.length === 0) return content
  const idx = content.indexOf(DIGEST_HEADER)
  if (idx < 0) return `${content}\n${digest}`
  const lines = content.slice(idx).split('\n')
  let count = 1
  while (count < lines.length && (
    lines[count]!.startsWith(CONFIRMED_PREFIX)
    || lines[count]!.startsWith(REMAINING_PREFIX)
    || lines[count]!.startsWith(NON_QUALIFYING_PREFIX)
  )) {
    count += 1
  }
  const blockEnd = idx + lines.slice(0, count).join('\n').length
  return `${content.slice(0, idx)}${digest}${content.slice(blockEnd)}`
}

/** Inject stable world-state prefix + changed live world-state and confirmed/remaining digest without disturbing trailing tool turns. */
export function applyLiveWorldStateAndDigest<T extends { readonly role: string; readonly content: string }>(input: {
  readonly messages: readonly T[]
  readonly into: 'system' | 'user'
  readonly initialWorldState: string
  readonly liveWorldState: string
  readonly worldStateHeader: string
  readonly confirmedDigest: string
}): readonly T[] {
  const { messages, into, initialWorldState, liveWorldState, worldStateHeader, confirmedDigest } = input
  const appendAt = (list: readonly T[], idx: number, block: string, marker: string): readonly T[] =>
    block.length === 0 || !list[idx] || list[idx].content.includes(marker)
      ? list
      : list.map((m, i) => (i === idx ? { ...m, content: `${m.content}\n${block}` } : m))
  const applyDigestToLastUser = (list: readonly T[]): readonly T[] => {
    if (confirmedDigest.length === 0) return list
    const idx = list.findLastIndex(m => m.role === 'user')
    if (idx < 0 || !list[idx]) return list
    const updated = upsertDigestBlock(list[idx].content, confirmedDigest)
    return updated === list[idx].content ? list : list.map((m, i) => (i === idx ? { ...m, content: updated } : m))
  }
  if (into === 'user') {
    const lastUser = messages.findLastIndex(m => m.role === 'user')
    return applyDigestToLastUser(appendAt(messages, lastUser, liveWorldState, worldStateHeader))
  }
  const sysIdx = messages.findIndex(m => m.role === 'system')
  const withInitial = appendAt(messages, sysIdx, initialWorldState, worldStateHeader)
  const withLiveTail = liveWorldState.length > 0 && liveWorldState !== initialWorldState
    ? [...withInitial, { role: 'user', content: `[host] Live world-state update (supersedes any earlier snapshot):\n${liveWorldState}` } as unknown as T]
    : withInitial
  return applyDigestToLastUser(withLiveTail)
}
