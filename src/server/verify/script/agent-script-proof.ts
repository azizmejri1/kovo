/**
 * Unified agent-script proof execution and retest (v7 M5 + v8 CompositeProofReceipt).
 *
 * One place that runs a Layer-3 `kovo_verify` script for both live execution and patch retest:
 * every attempt opens a real worker session with the attempt's RPC directory mounted, shares an
 * optional run-scoped `DerivedCapabilityVault`, and captures both single-hop `ProofReceipt`s and
 * multi-hop `CompositeProofReceipt`s without monkey-patching `VerifyRpcServer`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import { agentScriptProofEnvelopeSchema } from '../../../replay-spec.ts'
import type { AgentScriptProofEnvelope } from '../../../replay-spec.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import {
  compositeProofReceiptSchema,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type CompositeVerifyOptions,
  type HostSignedTranscript,
} from '../../composite-receipt.ts'
import { parsePersonaPrivilegeProfile } from '../../causal-proof-compiler.ts'
import { DerivedCapabilityVault, type DerivedCapabilityMeta } from '../../boundary/custody/derived.ts'
import { evaluateCompositeScriptVerdict, type V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
import { createEgressSanitizer, type EgressSanitizer } from '../../boundary/egress/sanitizer.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { isCredentiallessExchange, UNAUTHENTICATED_HOP_ACTOR } from '../../core/dedup/root-violation-edge.ts'
/** Re-exported for retest replay: the host `'unauthenticated'` hop actor replays credentialless (never a default persona). */
export { personaForHopActor } from '../../core/dedup/root-violation-edge.ts'
import { parseRoleMemberships, resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { buildAgentScriptReceipt } from '../../proof-receipt.ts'
import type { ProofReceipt, ReceiptVerification, ScriptProofExchange } from '../../proof-receipt.ts'
import type { TerminalOracleResult } from '../../terminal-oracle-registry.ts'
import {
  TranscriptStore,
  VerifyRpcServer,
  verifyScript,
  type VerifyAttemptSession,
  type VerifyRpcSessionOptions,
  type VerifyReason,
  type VerifyTranscriptRecord,
  type VerifyVerdict,
} from '../rpc/verify-rpc.ts'
import {
  assessRetestHealth,
  buildAgentScriptRetestInputs,
  classifyAgentScriptOracleFailure,
  isFixedEligibleFailureReason,
  type RetestFailureReason,
  type RetestHealthAssessment,
} from '../../retest-health.ts'
import {
  prepareSessionScratchDir,
  resolveDoodScratchConfig,
  type WorkerBackend,
} from '../../runtime/sandbox/worker-backend.ts'
import type { ReplayVerificationResult, RetestReplayResult, VerifyReplaySpecParams } from '../replay/replay-verifier.ts'

export function resolveVerifyRpcHostDir(
  assignmentId: string,
  attempt: 1 | 2,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const dood = resolveDoodScratchConfig(env)
  if (dood) {
    const safeAssignment = assignmentId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 48) || 'verify'
    const sid = `${safeAssignment}-verify-${attempt}-${randomUUID().slice(0, 8)}`
    return prepareSessionScratchDir(sid, 'rpc', env)
  }
  const containerRaw = env.KOVO_CONTAINER_SCRATCH_DIR?.trim()
  if (!containerRaw) return undefined
  if (/[\0,\r\n]/.test(containerRaw) || !containerRaw.startsWith('/') || containerRaw.split(/[\\/]+/).includes('..')) {
    throw new Error('Invalid KOVO_CONTAINER_SCRATCH_DIR path.')
  }
  const resolvedBase = posix.resolve(containerRaw)
  if (resolvedBase === '/') {
    throw new Error('KOVO_CONTAINER_SCRATCH_DIR must not be root "/".')
  }
  mkdirSync(resolvedBase, { recursive: true, mode: 0o755 })
  return mkdtempSync(join(resolvedBase, 'kovo-verify-rpc-'))
}

export const PERSISTED_SCRIPT_INTEGRITY_ERROR =
  'Persisted proof script integrity check failed (SHA-256 mismatch; script was redacted or modified after confirmation).'

/**
 * R2-H-16: Verify that a persisted executable proof script's SHA-256 matches its recorded
 * `scriptSha256` (and optional proof-table `expectedSha256`) before re-execution. A mismatch
 * (e.g. from legacy heuristic redaction or tampering) MUST fail closed as `inconclusive` — never
 * `fixed` or `dismissed`.
 */
export function verifyPersistedScriptIntegrity(
  envelope: Pick<AgentScriptProofEnvelope, 'script' | 'scriptSha256'>,
  expectedSha256?: string | null,
): { ok: true; actualSha256: string } | { ok: false; actualSha256: string; reason: string } {
  const actualSha256 = createHash('sha256').update(envelope.script).digest('hex')
  const recorded = typeof envelope.scriptSha256 === 'string' ? envelope.scriptSha256.trim().toLowerCase() : ''
  if (!recorded || actualSha256 !== recorded) {
    return { ok: false, actualSha256, reason: PERSISTED_SCRIPT_INTEGRITY_ERROR }
  }
  if (expectedSha256 && actualSha256 !== expectedSha256.trim().toLowerCase()) {
    return { ok: false, actualSha256, reason: PERSISTED_SCRIPT_INTEGRITY_ERROR }
  }
  return { ok: true, actualSha256 }
}

export function persistedAgentScriptOf(spec: unknown): { envelope: AgentScriptProofEnvelope; origin: string } | null {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return null
  const record = spec as Record<string, unknown>
  const parsed = agentScriptProofEnvelopeSchema.safeParse(record.agentScript)
  if (!parsed.success) return null
  return { envelope: parsed.data, origin: typeof record.origin === 'string' ? record.origin : '' }
}

export type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
export { selectDeepestConfirmedComposite } from '../../kernel/receipts/composite-script.ts'

export const LEGACY_PYTHON_PROOF_REASON =
  "Legacy Python agent_script proof is no longer supported; re-verify with TypeScript (runtime='ts')."

export interface AgentScriptProofParams {
  script: string
  runtime: 'ts'
  title?: string
  broker: RequestBroker
  grant: Grant
  backend: WorkerBackend
  runId: string
  assignmentId: string
  targetOrigins: readonly string[]
  signal: AbortSignal
  timeoutMs?: number
  canaryBroker?: CanaryBroker
  /** Shared per-run Layer-1 DerivedCapabilityVault across worker sessions. */
  capabilityVault?: DerivedCapabilityVault
  /** Alias for `capabilityVault`. */
  v8Vault?: DerivedCapabilityVault
  /** Host-enforced composite receipt verification options. */
  compositeVerifyOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  /** Explicit opt-in to run Attempt 2 and compare cross-attempt fingerprints (default: false — 1x clean host-signed replay). */
  doubleReplay?: boolean
  /** Run-scoped tenancy mint ledger: script `ctx.canary.mint({ purpose })` mints land where the transcript adjudicator reads them (session-local when omitted). */
  hostMintLedger?: VerifyRpcSessionOptions['hostMintLedger']
}

export type AgentScriptVerifyReason = VerifyReason | RetestFailureReason

export interface AgentScriptVerifyVerdict extends Omit<VerifyVerdict, 'reason'> {
  reason: AgentScriptVerifyReason
}

export interface AgentScriptProofResult {
  verdict: AgentScriptVerifyVerdict
  /** Host-recorded exchanges of the last passing attempt (empty when no attempt passed). */
  exchanges: ScriptProofExchange[]
  /** Present only when the claims map onto a single-hop receipt rule AND `verifyReceipt` confirms it. */
  receipt: { receipt: ProofReceipt; verification: ReceiptVerification } | null
  /** Present when the script submits a multi-hop `CompositeProofReceipt`. */
  compositeReceipt: V8CompositeProofBundle | null
  vulnClass: string | null
  transcriptDigests: string[]
  sealedCapabilities: DerivedCapabilityMeta[]
  transcriptRecords: VerifyTranscriptRecord[]
  hostTranscript: HostSignedTranscript | null
  /** Script-declared attribution (never evidence by itself). */
  claimTitle: string | null
  severity: string | null
  description: string | null
}

export function safeVaultRunId(runId: string): string {
  return /^[A-Za-z0-9._-]{1,128}$/.test(runId)
    ? runId
    : runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 128) || 'run'
}

const REDACTED_CAP_PLACEHOLDER_RE = /^\[redacted:(cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+)\]$/
const guardedVaults = new WeakSet<DerivedCapabilityVault>()

/**
 * Prevent double-run / cross-worker re-sealing from overwriting a real derived secret with its own
 * Layer-1 redaction placeholder (`[redacted:cap:hop_<id>:<slot>]`).
 */
export function guardVaultAgainstPlaceholderReseal(vault: DerivedCapabilityVault): DerivedCapabilityVault {
  if (guardedVaults.has(vault)) return vault
  guardedVaults.add(vault)
  const origSeal = vault.seal.bind(vault)
  vault.seal = (input) => {
    const match = typeof input.rawValue === 'string'
      ? REDACTED_CAP_PLACEHOLDER_RE.exec(input.rawValue.trim())
      : null
    if (match?.[1]) {
      const existing = vault.getMeta(match[1])
      if (existing && vault.hasActive(existing.handle)) return existing
    }
    return origSeal(input)
  }
  return vault
}

type HostEntry = NonNullable<HostSignedTranscript['entries']>[number]
const NETWORK_OPS: ReadonlySet<string> = new Set(['http', 'http2', 'race'])

/** A host network exchange observed with no persona, capability, host-bound identity, session, or credential header. */
function isCredentiallessHostEntry(e: HostEntry): boolean {
  const wire = e.wireCredentialProvenance
  if ((e.op && !NETWORK_OPS.has(e.op)) || wire?.authenticated || (e.step.actor.auth && e.step.actor.auth !== 'unknown')) return false
  const headerNames = e.step.requestHeaders ? [...Object.keys(e.step.requestHeaders), ...(wire?.headerNames ?? []), ...(wire?.cookieNames?.length ? ['cookie'] : [])] : null
  return isCredentiallessExchange([
    e.actorPersona, e.step.actor.handle, e.step.actor.role, e.step.actor.tenant, e.actorRoleLabel, e.actorTenant, e.actorPrivilege,
    e.sessionId, e.consumedCapabilityId, e.consumedCapabilities ?? [], e.cryptoAttestations ?? [], wire?.personaHandle, wire?.session,
  ], headerNames)
}

/**
 * Host persona per composite hop: the first resolved exchange's host persona / actor handle; `'unauthenticated'` when
 * the hop resolved >=1 exchange and every one was observed credentialless; `null` (unknown) otherwise.
 */
export function extractHopActors(receipt: CompositeProofReceipt, transcript: HostSignedTranscript): Record<string, string | null> {
  const byId = new Map((transcript.entries ?? []).map(entry => [entry.exchangeId, entry]))
  const actors: Record<string, string | null> = {}
  for (const hop of receipt.hops) {
    const entries = hop.exchangeIds.map(exId => byId.get(exId)).filter((e): e is HostEntry => Boolean(e))
    const persona = entries.map(e => e.actorPersona || e.step.actor.handle).find(Boolean) ?? null
    actors[hop.hopId] = persona ?? (entries.length > 0 && entries.every(isCredentiallessHostEntry) ? UNAUTHENTICATED_HOP_ACTOR : null)
  }
  return actors
}

interface CapturedRequestBody {
  method: string
  origin: string
  pathAndQuery: string
  body: string
}

function correlateCapturedRequestBodies(
  transcript: TranscriptStore,
  captured: readonly CapturedRequestBody[],
): Map<string, string> {
  const byId = new Map<string, string>()
  if (captured.length === 0) return byId
  const remaining = [...captured]
  for (const rec of transcript.list()) {
    if (!rec.request || (rec.op !== 'http' && rec.op !== 'http2' && rec.op !== 'race')) continue
    const method = rec.request.method.toUpperCase()
    const origin = rec.request.origin
    const pq = rec.request.pathAndQuery
    const idx = remaining.findIndex(item => item.method === method && item.origin === origin && item.pathAndQuery === pq)
    if (idx >= 0) {
      byId.set(rec.exchangeId, remaining[idx]!.body)
      remaining.splice(idx, 1)
    }
  }
  return byId
}

function factLogToScriptExchanges(factLog: HostFactLog, sanitizer: EgressSanitizer): ScriptProofExchange[] {
  return factLog.orderedExchanges().flatMap(fact => {
    if (fact.op === 'browser') return []
    const workerView = factLog.buildWorkerView(fact.exchangeId, sanitizer, 'worker_rpc')
    const body = workerView?.responseBody ?? undefined
    const requestBody = fact.rawRequestBody
    return [{
      exchangeId: fact.exchangeId,
      ...(fact.op ? { op: fact.op } : {}),
      seq: fact.seq,
      ...(fact.startedAt !== undefined ? { startedAt: fact.startedAt } : {}),
      ...(fact.endedAt !== undefined ? { endedAt: fact.endedAt } : {}),
      method: fact.method,
      pathAndQuery: fact.pathAndQuery,
      origin: fact.origin,
      status: fact.status,
      durationMs: fact.durationMs,
      personaHandle: fact.actor,
      sessionRole: fact.sessionRole ?? null,
      actorRoleLabel: fact.actorRoleLabel ?? null,
      ambientAuth: fact.ambientAuth,
      sessionSameSite: fact.sameSite,
      ...(fact.consumedCapabilityId !== undefined ? { consumedCapabilityId: fact.consumedCapabilityId } : {}),
      ...(fact.consumedCapabilities ? { consumedCapabilities: [...fact.consumedCapabilities] } : {}),
      ...(fact.sessionId !== undefined ? { sessionId: fact.sessionId } : {}),
      ...(fact.artifact !== undefined ? { artifact: fact.artifact } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(requestBody !== null ? { requestBody } : {}),
      requestHeaders: { ...fact.requestHeaders },
      responseHeaders: { ...fact.responseHeaders },
    }]
  })
}

function normalizeCompositeForBundle(
  receipt: CompositeProofReceipt,
  verification: CompositeReceiptVerification,
): CompositeProofReceipt {
  const effSummary = receipt.terminalImpact.summary && receipt.terminalImpact.summary.length > 0
    ? receipt.terminalImpact.summary
    : receipt.terminalImpact.claimedImpact
  const terminalImpact = effSummary
    ? { ...receipt.terminalImpact, summary: effSummary, claimedImpact: receipt.terminalImpact.claimedImpact || effSummary }
    : receipt.terminalImpact
  const termEndpoint = verification.terminalEndpoint?.trim() || ''
  const hops = termEndpoint
    ? receipt.hops.map(h => (h.hopId === terminalImpact.terminalHopId && !h.target.pathAndQuery
        ? { ...h, target: { ...h.target, pathAndQuery: termEndpoint } }
        : h))
    : receipt.hops
  return { ...receipt, hops, terminalImpact }
}

/** Subclass capturing host-verified CompositeProofReceipt bundles without instance monkey-patching. */
class CapturingVerifyRpcServer extends VerifyRpcServer {
  private readonly verifiedComposites: V8CompositeProofBundle[] = []

  override verifyComposite(
    rawReceipt: unknown,
    options?: Omit<CompositeVerifyOptions, 'signingKey'>,
  ): CompositeReceiptVerification {
    const verification = super.verifyComposite(rawReceipt, options)
    const parsed = compositeProofReceiptSchema.safeParse(rawReceipt)
    if (parsed.success) {
      const hostTranscript = this.buildHostSignedTranscript()
      const normalized = verification.confirmed
        ? normalizeCompositeForBundle(parsed.data, verification)
        : parsed.data
      this.verifiedComposites.push({
        receipt: normalized,
        verification,
        hopActors: extractHopActors(normalized, hostTranscript),
      })
    }
    return verification
  }

  getVerifiedComposites(): readonly V8CompositeProofBundle[] {
    return this.verifiedComposites
  }
}

/**
 * R4-H-6: Host-attested canonical account grouping for multi-membership session aliases. Personas that share
 * one normalized `loginConfig.email`, or a `<base>__<tenant>` sibling session whose base persona carries the exact
 * same >= 2-tenant `memberships` profile (and no conflicting email), are ONE account. A group that would join two
 * distinct non-empty emails is never aliased. The canonical handle is the one without a `__` suffix, then the
 * shortest, then the lexicographically first. Returns `undefined` unless at least one non-identity alias exists.
 */
function deriveAccountAliases(personas: NonNullable<Grant['personas']>): Record<string, string> | undefined {
  const handles = [...personas.keys()].filter(h => !/^(?:__proto__|constructor|prototype)$/i.test(h.trim()))
  const parent = new Map(handles.map(h => [h, h]))
  const emailOf = (h: string): string => personas.get(h)?.loginConfig?.email?.trim().toLowerCase() || ''
  const compEmail = new Map(handles.map(h => [h, emailOf(h)]))
  const find = (h: string): string => { let r = h; while (parent.get(r) !== r) r = parent.get(r)!; return r }
  const union = (a: string, b: string): void => {
    const ra = find(a), rb = find(b); if (ra === rb) return
    const ea = compEmail.get(ra) || '', eb = compEmail.get(rb) || ''
    if (ea && eb && ea !== eb) return
    parent.set(ra, rb); if (ea && !eb) compEmail.set(rb, ea)
  }
  const membershipInfo = (h: string): { key: string; tenants: ReadonlySet<string> } => {
    const label = personas.get(h)?.roleLabel ?? '', prof = parsePersonaPrivilegeProfile(h, null, label)
    if (prof.allTenants.size < 2) return { key: '', tenants: prof.allTenants }
    const toks = new Set(parseRoleMemberships(label).filter(m => m.role && m.tenant).map(m => `${m.role}:${m.tenant!.trim().toLowerCase()}`))
    for (const m of label.matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)) {
      for (const raw of m[1]!.split(',').map(s => s.trim()).filter(Boolean)) {
        const kv = /^([a-z0-9_.-]{1,40})[:@]([a-z0-9_.:-]{1,64})$/i.exec(raw)
        if (kv) toks.add(`${kv[1]!.toLowerCase()}:${kv[2]!.toLowerCase()}`)
      }
    }
    return { key: [...toks].sort().join(','), tenants: prof.allTenants }
  }
  const byEmail = new Map<string, string>()
  for (const h of handles) {
    const email = emailOf(h), first = email ? byEmail.get(email) : undefined
    if (first) union(h, first)
    else if (email) byEmail.set(email, h)
  }
  for (const h of handles) {
    for (let i = h.indexOf('__'); i > 0; i = h.indexOf('__', i + 1)) {
      const base = h.slice(0, i), suf = h.slice(i + 2).toLowerCase(), sufBase = suf.replace(/[-_]\d+$/, '')
      const ea = emailOf(h), eb = emailOf(base), info = membershipInfo(h), ref = personas.get(h)?.tenantRef?.trim().toLowerCase()
      if (!personas.has(base) || !/^[a-z0-9][a-z0-9._-]*$/i.test(suf)) continue
      if (!info.tenants.has(suf) && !info.tenants.has(sufBase) && !(ref && (suf === ref || sufBase === ref))) continue
      if (info.key && info.key === membershipInfo(base).key && (!ea || !eb || ea === eb)) { union(h, base); break }
    }
  }
  const groups = new Map<string, string[]>()
  for (const h of handles) groups.set(find(h), [...(groups.get(find(h)) ?? []), h])
  const pairs: Array<[string, string]> = []
  for (const members of groups.values()) {
    if (members.length < 2 || new Set(members.map(emailOf).filter(Boolean)).size > 1) continue
    const canonical = [...members].sort((a, b) => Number(a.includes('__')) - Number(b.includes('__')) || a.length - b.length || (a < b ? -1 : a > b ? 1 : 0))[0]!
    for (const h of members) pairs.push([h, canonical])
  }
  return pairs.some(([h, c]) => h !== c) ? Object.fromEntries(pairs) : undefined
}

/** Strict cross-tenant single-tenant owner/admin authz class allowlist (v10; mirrors composite-receipt.ts B1). */
const CROSS_TENANT_OWNER_CLASS_RE = /^(?:bola|idor|cross_tenant)(?:_[a-z0-9_]+)?$|^broken_access_control$/
const CROSS_TENANT_OWNER_EXCLUDED_RE = /abac|cache|presign|export|stale|temporal/i
const GLOBAL_AUTHORITY_TOKEN_RE = /(?:^|[^a-z0-9])(?:super[_-]?admin|sys[_-]?admin|super[_-]?user|root|global|system|staff|operator|service|svc|bot|internal|platform)(?:[^a-z0-9]|$)/i
const REVOKED_AUTHORITY_TOKEN_RE = /(?:^|[^a-z0-9])(?:revoked|demoted|stale|disabled|suspended|former|expired)(?:[^a-z0-9]|$)/i
const SINGLE_TENANT_OWNER_ROLE_RE = /(?:^|[^a-z0-9])(?:owner|admin|org[_-]?admin|tenant[_-]?admin|workspace[_-]?admin)(?:[^a-z0-9]|$)/i
const MULTI_TENANT_ALIAS_RE = /(?:^|[_-])(?:dual|multi[_-]?tenant|cross[_-]?tenant)(?:[_-]|$)|__/i
const HANDLE_TENANT_PREFIX_RE = /^((?:org|tenant|workspace|acct|account|team|company|ws|corp)[_-][a-z0-9]+)[_-](?:owner|admin|member|user|viewer|editor|manager|billing)$/i
const HANDLE_TENANT_SUFFIX_RE = /^(?:owner|admin|member|user|viewer|editor|manager|billing)[_-]((?:org|tenant|workspace|acct|account|team|company|ws|corp)[_-][a-z0-9]+)$/i
const ROUTE_TARGET_TENANT_RE = /(?:^|\/)(?:tenants?|orgs?|organizations?|workspaces?|accounts?)\/([a-z0-9][a-z0-9._-]{1,63})(?:\/|$)/gi
const UNRESOLVED_TENANT_TOKENS: ReadonlySet<string> = new Set([
  '', 'unresolved', 'unknown', 'public', 'global', 'none', 'null', 'undefined', 'default', 'all', 'any', 'system', 'shared',
  'me', 'self', 'current', 'new', 'create', 'list', 'search', 'settings', 'members', 'users', 'roles', 'invites', 'billing', 'exports',
])
const TARGET_TENANT_QUERY_KEYS: ReadonlySet<string> = new Set(['tenant', 'tenantid', 'tenant_id', 'org', 'orgid', 'org_id', 'organization', 'organization_id', 'workspace', 'workspace_id'])
const TARGET_TENANT_JSON_KEYS: ReadonlySet<string> = new Set(['tenant', 'tenantid', 'tenant_id', 'orgid', 'org_id', 'organizationid', 'organization_id', 'workspaceid', 'workspace_id'])

export interface CrossTenantOwnerCandidate {
  readonly handle: string
  readonly privilege?: string | null
  readonly role?: string | null
  readonly roleLabel?: string | null
  readonly tenantRef?: string | null
  readonly tenant?: string | null
  readonly tenants?: readonly string[] | null
  readonly multiTenant?: boolean
  readonly authState?: string | null
}

function normalizeCrossTenantId(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null
  const norm = raw.trim().toLowerCase().replace(/[\s-]+/g, '_')
  return norm.length >= 1 && !UNRESOLVED_TENANT_TOKENS.has(norm) ? norm : null
}

function isAnonCrossHandle(raw: string | null | undefined): boolean {
  const n = (raw ?? '').trim().toLowerCase()
  return !n || n === 'anon' || n === 'anonymous' || n === 'unauthenticated' || n === 'guest'
}

/** True ONLY for strict cross-tenant authz classes (never bfla, privilege_escalation, dual_tenant_abac, temporal_revocation, cache_*, export_*, presign). */
export function isCrossTenantOwnerAuthzClass(vulnClass: string | null | undefined, oracleFamily?: string | null): boolean {
  const fam = (oracleFamily ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (fam && fam !== 'broken_access_control' && (!CROSS_TENANT_OWNER_CLASS_RE.test(fam) || CROSS_TENANT_OWNER_EXCLUDED_RE.test(fam))) return false
  const norm = (vulnClass ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  return norm.length > 0 && CROSS_TENANT_OWNER_CLASS_RE.test(norm) && !CROSS_TENANT_OWNER_EXCLUDED_RE.test(norm)
}

/** Resolve a persona's single normalized tenant ID (returns `null` if unscoped, unresolved, or multi-tenant). */
export function resolvePersonaCrossTenant(actor: CrossTenantOwnerCandidate, allowHandleFallback = true): string | null {
  const handle = (actor.handle ?? '').trim()
  if (isAnonCrossHandle(handle) || actor.multiTenant || MULTI_TENANT_ALIAS_RE.test(handle)) return null
  const roleLabel = actor.roleLabel ?? actor.role ?? null
  const rawExplicitTenant = actor.tenantRef ?? actor.tenant
  const hasExplicitTenantField = typeof rawExplicitTenant === 'string' && rawExplicitTenant.trim().length > 0
  const resolved = resolvePersonaIdentity({
    roleLabel,
    tenantRef: rawExplicitTenant ?? null,
    privilege: actor.privilege ?? null,
    handle,
  })
  const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, roleLabel)
  if (profile.isMixedDual || profile.allTenants.size > 1 || resolved.tenants.length > 1) return null
  const labelMemberships = roleLabel ? parseRoleMemberships(roleLabel) : []
  const tenants = new Set<string>()
  const add = (v?: string | null): void => { const n = normalizeCrossTenantId(v); if (n) tenants.add(n) }
  add(resolved.tenant)
  for (const t of resolved.tenants) add(t)
  add(actor.tenantRef)
  add(actor.tenant)
  for (const t of actor.tenants ?? []) add(t)
  for (const t of profile.allTenants) add(t)
  for (const m of labelMemberships) add(m.tenant)
  if (tenants.size > 1) return null
  if (tenants.size === 1) return [...tenants][0]!
  if (hasExplicitTenantField || !allowHandleFallback) return null
  const m = HANDLE_TENANT_PREFIX_RE.exec(handle) ?? HANDLE_TENANT_SUFFIX_RE.exec(handle)
  return m?.[1] ? normalizeCrossTenantId(m[1]) : null
}

/** Determine whether `actor` is a single-tenant, non-global, non-dual `owner`/`admin` persona with a known tenant. */
export function resolveSingleTenantOwner(actor: CrossTenantOwnerCandidate): { eligible: boolean; tenant: string | null } {
  const handle = (actor.handle ?? '').trim()
  if (isAnonCrossHandle(handle) || actor.multiTenant || actor.authState === 'revoked' || MULTI_TENANT_ALIAS_RE.test(handle)) {
    return { eligible: false, tenant: null }
  }
  const fields = [handle, actor.privilege, actor.role, actor.roleLabel]
  if (fields.some(v => typeof v === 'string' && (v.includes('*') || GLOBAL_AUTHORITY_TOKEN_RE.test(v) || REVOKED_AUTHORITY_TOKEN_RE.test(v)))) {
    return { eligible: false, tenant: null }
  }
  const roleLabel = actor.roleLabel ?? actor.role ?? null
  const labelMemberships = roleLabel ? parseRoleMemberships(roleLabel) : []
  if (labelMemberships.length >= 2 && labelMemberships.some(m => (m.role === 'owner' || m.role === 'admin') && !normalizeCrossTenantId(m.tenant))) {
    return { eligible: false, tenant: null }
  }
  const resolved = resolvePersonaIdentity({
    roleLabel,
    tenantRef: actor.tenantRef ?? actor.tenant ?? null,
    privilege: actor.privilege ?? null,
    handle,
  })
  const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, roleLabel)
  if (profile.isMixedDual || profile.allTenants.size > 1 || resolved.tenants.length > 1) {
    return { eligible: false, tenant: null }
  }
  const cls = classifyPersonaMetadata({
    handle,
    role: actor.role,
    roleLabel: actor.roleLabel,
    privilege: actor.privilege,
    tenant: actor.tenant,
    tenantRef: actor.tenantRef,
    tenants: actor.tenants,
  })
  if (cls.multiTenant || cls.revokedStale) return { eligible: false, tenant: null }
  const isOwnerOrAdmin = resolved.privilege !== null
    ? (resolved.privilege === 'owner' || resolved.privilege === 'admin')
    : [actor.role, actor.roleLabel, handle].some(v => typeof v === 'string' && SINGLE_TENANT_OWNER_ROLE_RE.test(v))
  if (!isOwnerOrAdmin) return { eligible: false, tenant: null }
  const tenant = resolvePersonaCrossTenant(actor)
  return tenant ? { eligible: true, tenant } : { eligible: false, tenant: null }
}

/** Strict fail-closed eligibility gate for a single-tenant owner/admin acting as a cross-tenant attacker. */
export function isCrossTenantOwnerEligible(params: {
  readonly actor: CrossTenantOwnerCandidate
  readonly vulnClass: string | null | undefined
  readonly oracleFamily?: string | null
  readonly targetTenant?: string | null
}): boolean {
  if (!isCrossTenantOwnerAuthzClass(params.vulnClass, params.oracleFamily)) return false
  const owner = resolveSingleTenantOwner(params.actor)
  if (!owner.eligible || !owner.tenant) return false
  if (params.targetTenant !== undefined && params.targetTenant !== null && params.targetTenant.trim() !== '') {
    const target = normalizeCrossTenantId(params.targetTenant)
    if (!target || target === owner.tenant) return false
  }
  return true
}

/** True iff two distinct named personas form a valid cross-tenant pair where any elevated side is a single-tenant non-global owner in a DIFFERENT known tenant. */
export function isCrossTenantOwnerPair(owner: CrossTenantOwnerCandidate, attacker: CrossTenantOwnerCandidate): boolean {
  const oh = (owner.handle ?? '').trim(), ah = (attacker.handle ?? '').trim()
  if (isAnonCrossHandle(oh) || isAnonCrossHandle(ah) || oh.toLowerCase() === ah.toLowerCase()) return false
  if (owner.multiTenant || attacker.multiTenant || owner.authState === 'revoked' || attacker.authState === 'revoked') return false
  if (MULTI_TENANT_ALIAS_RE.test(oh) || MULTI_TENANT_ALIAS_RE.test(ah)) return false
  const checkGlobalOrRevoked = (c: CrossTenantOwnerCandidate): boolean =>
    [c.handle, c.privilege, c.role, c.roleLabel].some(v => typeof v === 'string' && (GLOBAL_AUTHORITY_TOKEN_RE.test(v) || REVOKED_AUTHORITY_TOKEN_RE.test(v)))
  if (checkGlobalOrRevoked(owner) || checkGlobalOrRevoked(attacker)) return false
  const ownerTenant = resolvePersonaCrossTenant(owner)
  const attackerTenant = resolvePersonaCrossTenant(attacker)
  if (!ownerTenant || !attackerTenant || ownerTenant === attackerTenant) return false
  const ownerCls = classifyPersonaMetadata({ handle: oh, role: owner.role, roleLabel: owner.roleLabel, privilege: owner.privilege, tenant: owner.tenant, tenantRef: owner.tenantRef, tenants: owner.tenants })
  const attackerCls = classifyPersonaMetadata({ handle: ah, role: attacker.role, roleLabel: attacker.roleLabel, privilege: attacker.privilege, tenant: attacker.tenant, tenantRef: attacker.tenantRef, tenants: attacker.tenants })
  if (ownerCls.multiTenant || ownerCls.revokedStale || attackerCls.multiTenant || attackerCls.revokedStale) return false
  if (ownerCls.elevated && !resolveSingleTenantOwner(owner).eligible) return false
  if (attackerCls.elevated && !resolveSingleTenantOwner(attacker).eligible) return false
  return true
}

/** Extract an unambiguous target tenant from a recorded exchange's path/query or response JSON (null when absent or ambiguous). */
export function extractTargetTenantFromExchange(ex?: { readonly pathAndQuery?: string; readonly responseJson?: unknown }): string | null {
  if (!ex) return null
  const found = new Set<string>()
  const add = (raw?: unknown): void => { if (typeof raw === 'string') { const n = normalizeCrossTenantId(raw); if (n) found.add(n) } }
  const pq = (ex.pathAndQuery ?? '').trim()
  if (pq) {
    const [pPart = '', qPart = ''] = pq.split('?', 2)
    for (const m of pPart.matchAll(ROUTE_TARGET_TENANT_RE)) add(m[1])
    if (qPart) {
      for (const [k, v] of new URLSearchParams(qPart.split('#', 1)[0] ?? '').entries()) {
        if (TARGET_TENANT_QUERY_KEYS.has(k.trim().toLowerCase())) add(v)
      }
    }
  }
  const walkJson = (node: unknown, depth: number): void => {
    if (depth > 2 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const item of node.slice(0, 8)) walkJson(item, depth + 1); return }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (TARGET_TENANT_JSON_KEYS.has(k.trim().toLowerCase())) add(v)
      else if (depth < 2 && v && typeof v === 'object') walkJson(v, depth + 1)
    }
  }
  walkJson(ex.responseJson, 0)
  return found.size === 1 ? [...found][0]! : null
}

/** Expand v9 verify `allowedPersonas` with eligible single-tenant cross-tenant owners ONLY on strict cross-tenant authz classes. */
export function allowedPersonasForV9Verify(params: {
  readonly baseAllowedPersonas: readonly string[]
  readonly grant: Pick<Grant, 'personas'>
  readonly vulnClass: string | null | undefined
  readonly oracleFamily?: string | null
  readonly ownerPersonaHandle?: string
  readonly terminalPath?: string
  readonly terminalResponseJson?: unknown
}): string[] {
  const base = [...params.baseAllowedPersonas]
  if (!params.grant.personas || params.grant.personas.size === 0) return base
  if (!isCrossTenantOwnerAuthzClass(params.vulnClass, params.oracleFamily)) return base
  const ownerEntry = params.ownerPersonaHandle ? params.grant.personas.get(params.ownerPersonaHandle) : undefined
  const targetTenant = (ownerEntry
    ? resolvePersonaCrossTenant({ handle: ownerEntry.handle, privilege: ownerEntry.privilege, roleLabel: ownerEntry.roleLabel, tenantRef: ownerEntry.tenantRef })
    : (params.ownerPersonaHandle ? resolvePersonaCrossTenant({ handle: params.ownerPersonaHandle }) : null))
    ?? extractTargetTenantFromExchange({ pathAndQuery: params.terminalPath, responseJson: params.terminalResponseJson })
  const out = new Set(base)
  for (const [handle, persona] of params.grant.personas.entries()) {
    if (isCrossTenantOwnerEligible({
      actor: { handle, privilege: persona.privilege, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef },
      vulnClass: params.vulnClass,
      oracleFamily: params.oracleFamily,
      targetTenant,
    })) {
      out.add(handle)
    }
  }
  return [...out]
}

/**
 * H-11 / R4-H-6: Derive `CompositeVerifyOptions` attacker/forbidden-shortcut persona lists from
 * the run's `Grant` whenever the caller did not supply explicit options. Mixed-role / dual-
 * membership personas (admin in tenant A, low-priv in tenant B) stay in `forbiddenShortcutPersonas`
 * by default (never unconditionally in `attackerPersonas`) and are recorded in
 * `dualTenantAbacPersonas` + `personaRoleLabels` so `verifyAttackerProvenance` permits them ONLY
 * when acting in a host-bound non-admin tenant under an explicit `dual_tenant_abac` oracle.
 */
export function buildCompositeVerifyOptionsFromGrant(
  grant: Pick<Grant, 'personas'> & { origin?: string; secrets?: Grant['secrets'] },
  crossTenantContext?: { readonly vulnClass?: string | null; readonly oracleFamily?: string | null; readonly targetTenant?: string | null },
): Omit<CompositeVerifyOptions, 'signingKey'> | undefined {
  if (!grant.personas || grant.personas.size === 0) return undefined
  const attackerPersonas: string[] = [], forbiddenShortcutPersonas: string[] = [], dualTenantAbacPersonas: string[] = []
  const personaRoleLabels: Record<string, string> = {}, personaOriginAllowlists: Record<string, readonly string[]> = {}
  const resolvedTargetTenant = crossTenantContext ? normalizeCrossTenantId(crossTenantContext.targetTenant) : null
  const allowCrossOwnerInContext = Boolean(
    resolvedTargetTenant && isCrossTenantOwnerAuthzClass(crossTenantContext?.vulnClass, crossTenantContext?.oracleFamily),
  )
  const grantSecretPrefixes = new Set<string>()
  const addSecretPrefix = (raw: unknown): void => {
    if (typeof raw !== 'string') return
    const s = raw.trim()
    if (s.length < 2) return
    grantSecretPrefixes.add(createHash('sha256').update(s.length > 4096 ? s.slice(0, 4096) : s, 'utf8').digest('hex').slice(0, 12))
  }
  const grantOrigin = typeof grant.origin === 'string' && grant.origin.trim() ? grant.origin.trim() : null
  for (const s of grant.secrets ?? []) addSecretPrefix(s?.value)
  for (const [handle, persona] of grant.personas.entries()) {
    if (persona.roleLabel?.trim()) personaRoleLabels[handle] = persona.roleLabel
    if (persona.originAllowlist !== undefined) {
      let loginOrigin: string | null = null
      if (persona.loginConfig?.loginUrl) { try { loginOrigin = new URL(persona.loginConfig.loginUrl).origin } catch { loginOrigin = null } }
      personaOriginAllowlists[handle] = [...new Set([...persona.originAllowlist, ...(grantOrigin ? [grantOrigin] : []), ...(persona.loginConfig?.verifyOrigin ? [persona.loginConfig.verifyOrigin] : []), ...(loginOrigin ? [loginOrigin] : [])])]
    }
    addSecretPrefix(persona.secret)
    for (const h of persona.secretHistory ?? []) addSecretPrefix(h)
    const resolved = resolvePersonaIdentity({
      roleLabel: persona.roleLabel,
      tenantRef: persona.tenantRef,
      privilege: persona.privilege,
      handle,
    })
    const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, persona.roleLabel)
    if (profile.alwaysForbidden) {
      if (allowCrossOwnerInContext && isCrossTenantOwnerEligible({
        actor: { handle, privilege: persona.privilege, roleLabel: persona.roleLabel, tenantRef: persona.tenantRef },
        vulnClass: crossTenantContext?.vulnClass,
        oracleFamily: crossTenantContext?.oracleFamily,
        targetTenant: resolvedTargetTenant,
      })) {
        attackerPersonas.push(handle)
      } else {
        forbiddenShortcutPersonas.push(handle)
      }
    } else if (profile.isMixedDual) {
      forbiddenShortcutPersonas.push(handle)
      dualTenantAbacPersonas.push(handle)
    } else {
      attackerPersonas.push(handle)
    }
  }
  if (attackerPersonas.length === 0 && forbiddenShortcutPersonas.length === 0) return undefined
  const accountAliases = deriveAccountAliases(grant.personas)
  return {
    ...(attackerPersonas.length ? { attackerPersonas } : {}),
    ...(forbiddenShortcutPersonas.length ? { forbiddenShortcutPersonas } : {}),
    ...(dualTenantAbacPersonas.length ? { dualTenantAbacPersonas } : {}),
    ...(Object.keys(personaRoleLabels).length ? { personaRoleLabels } : {}),
    ...(Object.keys(personaOriginAllowlists).length ? { personaOriginAllowlists } : {}),
    ...(grantSecretPrefixes.size ? { grantSecretPrefixes: [...grantSecretPrefixes] } : {}),
    ...(accountAliases ? { accountAliases } : {}),
  }
}

export async function runAgentScriptProof(params: AgentScriptProofParams): Promise<AgentScriptProofResult> {
  if (params.runtime !== 'ts') {
    throw new Error(`Unsupported kovo_verify runtime: ${String(params.runtime)}. kovo_verify supports TypeScript only (runtime='ts').`)
  }
  const code = params.script.trim()
  if (!code) throw new Error('An agent proof script is required.')
  if (Buffer.byteLength(code) > 64 * 1024) throw new Error('The agent proof script exceeds the 64 KiB limit.')

  const vault = guardVaultAgainstPlaceholderReseal(
    params.capabilityVault ?? params.v8Vault ?? new DerivedCapabilityVault({ runId: safeVaultRunId(params.runId) }),
  )
  const workerSanitizer = createEgressSanitizer({ capabilityVaults: [vault] })
  const handlesBefore = new Set(vault.list().map(meta => meta.handle))

  type AttemptCapture = {
    claims: Record<string, unknown>[]
    transcript: TranscriptStore
    factLog: HostFactLog
    hostTranscript: HostSignedTranscript | null
    composites: V8CompositeProofBundle[]
    /** A2: host-keyed production single-hop envelope evaluator bound to this attempt's RPC session. */
    evaluateSingleHop: (built: NonNullable<ReturnType<typeof buildAgentScriptReceipt>>) => TerminalOracleResult
    title: string | null
    severity: string | null
    description: string | null
  }
  const attempts = new Map<1 | 2, AttemptCapture>()

  const openAttempt = async (input: { attempt: 1 | 2; nonce: string }): Promise<VerifyAttemptSession> => {
    const capturedReqBodies: CapturedRequestBody[] = []
    const recordReqBody = (req: BrokerHttpRequest) => {
      if (typeof req.body === 'string' && req.body.length > 0) {
        capturedReqBodies.push({
          method: (req.method || 'GET').toUpperCase(),
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          body: req.body,
        })
      }
    }
    const observingBroker = new Proxy(params.broker, {
      get(target, prop) {
        if (prop === 'executeHttp') {
          return (req: BrokerHttpRequest, grant: Grant, signal: AbortSignal) => {
            recordReqBody(req)
            return target.executeHttp(req, grant, signal)
          }
        }
        if (prop === 'executeBatch') {
          return (reqs: readonly BrokerHttpRequest[], grant: Grant, signal: AbortSignal) => {
            for (const req of reqs) recordReqBody(req)
            return target.executeBatch(reqs, grant, signal)
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })
    const rpcHostDir = resolveVerifyRpcHostDir(params.assignmentId, input.attempt)
    const effectiveCompositeVerifyOptions = params.compositeVerifyOptions ?? buildCompositeVerifyOptionsFromGrant(params.grant)
    const server = new CapturingVerifyRpcServer({
      broker: observingBroker,
      grant: params.grant,
      runId: params.runId,
      assignmentId: params.assignmentId,
      nonce: input.nonce,
      targetOrigins: [...params.targetOrigins],
      capabilityVault: vault,
      ...(rpcHostDir ? { hostDir: rpcHostDir } : {}),
      ...(params.canaryBroker ? { canary: params.canaryBroker } : {}),
      ...(params.hostMintLedger ? { hostMintLedger: params.hostMintLedger } : {}),
      ...(effectiveCompositeVerifyOptions ? { compositeVerifyOptions: effectiveCompositeVerifyOptions } : {}),
    })
    try {
      await server.start()
    } catch (error) {
      if (rpcHostDir) {
        try { rmSync(rpcHostDir, { recursive: true, force: true }) } catch { /* ignore */ }
      }
      throw error
    }
    let session: Awaited<ReturnType<WorkerBackend['openSession']>>
    try {
      session = await params.backend.openSession(
        `${params.assignmentId}-verify-${input.attempt}`,
        params.signal,
        { rpcMountDir: server.hostDir },
      )
    } catch (error) {
      await server.close().catch(() => undefined)
      throw error
    }
    const verify = session.verifyScript
    if (!verify) {
      await session.close().catch(() => undefined)
      await server.close().catch(() => undefined)
      throw new Error('This worker backend cannot execute Layer-3 verification scripts.')
    }
    return {
      nonce: input.nonce,
      transcript: server.transcript,
      async execute(candidate, signal) {
        const execution = await verify({
          runtime: candidate.runtime, code: candidate.code, nonce: input.nonce,
          ...(params.timeoutMs ? { timeoutMs: params.timeoutMs } : {}),
        }, signal)
        await server.drainPending()
        const resObj = execution.result && typeof execution.result === 'object' && !Array.isArray(execution.result)
          ? execution.result as Record<string, unknown>
          : {}
        if (server.getVerifiedComposites().length === 0) {
          const directComposite = resObj.compositeReceipt ?? resObj.compositeProofReceipt
          if (directComposite && typeof directComposite === 'object') {
            server.verifyComposite(directComposite)
          }
        }
        const claims = Array.isArray(resObj.claims)
          ? resObj.claims.filter((claim): claim is Record<string, unknown> => Boolean(claim) && typeof claim === 'object' && !Array.isArray(claim))
          : []
        const hostTranscript = server.buildHostSignedTranscript()
        const rawRequestBodies = correlateCapturedRequestBodies(server.transcript, capturedReqBodies)
        const factLog = HostFactLog.fromTranscriptStore(server.transcript, {
          rawRequestBodies,
          hostTranscript,
          sanitizer: workerSanitizer,
        })
        attempts.set(input.attempt, {
          claims,
          transcript: server.transcript,
          factLog,
          hostTranscript,
          composites: [...server.getVerifiedComposites()],
          evaluateSingleHop: built => server.evaluateSingleHopReceipt(built.factLog, built),
          title: typeof resObj.title === 'string' && resObj.title.trim() ? resObj.title.trim() : null,
          severity: typeof resObj.severity === 'string' && resObj.severity.trim() ? resObj.severity.trim() : null,
          description: typeof resObj.description === 'string' && resObj.description.trim() ? resObj.description.trim() : null,
        })
        return {
          result: execution.result,
          stdout: execution.stdout,
          stderr: execution.stderr,
          exitCode: execution.exitCode,
          durationMs: execution.durationMs,
          timedOut: execution.timedOut,
        }
      },
      async close() {
        await session.close().catch(() => undefined)
        await server.close().catch(() => undefined)
      },
    }
  }

  const useDoubleReplay = params.doubleReplay === true
  const verdict = await verifyScript({
    candidate: { name: `agent-proof-${params.runId}.ts`, runtime: 'ts', code },
    openAttempt,
    signal: params.signal,
    fastFailOnAttempt1: true,
    ...(useDoubleReplay ? { doubleReplay: true } : {}),
  })
  const transcriptDigests = verdict.attempts.map(attempt => attempt.transcriptDigest).filter(Boolean)

  const latestCapture = attempts.get(2) ?? attempts.get(1) ?? null
  const transcriptRecords = latestCapture?.transcript.list() ?? []
  const hostTranscript = latestCapture?.hostTranscript ?? null
  const touchedHandles = new Set<string>()
  for (const cap of attempts.values()) {
    for (const rec of cap.transcript.list()) {
      if (rec.artifact?.capabilityHandle) touchedHandles.add(rec.artifact.capabilityHandle)
      if (rec.artifact?.derivedCapabilityId) touchedHandles.add(rec.artifact.derivedCapabilityId)
    }
  }
  const sealedCapabilities = vault.list().filter(
    meta => !handlesBefore.has(meta.handle) || touchedHandles.has(meta.handle),
  )

  // Multi-hop CompositeProofReceipt path: confirms from Attempt 1's clean host-signed receipt by default,
  // or requires both fresh sessions to verify and agree when `doubleReplay: true`. The decision is the pure
  // R3-05 kernel `evaluateCompositeScriptVerdict` (`src/server/kernel/receipts/composite-script.ts`); this
  // shell only relays it with the chosen attempt's host-recorded exchanges and script attribution.
  const a1 = attempts.get(1), a2 = attempts.get(2)
  const chosenCapture = (useDoubleReplay ? a2 : a1) ?? a1
  const compositeDecision = evaluateCompositeScriptVerdict({
    verdict,
    doubleReplay: useDoubleReplay,
    firstComposites: a1?.composites,
    secondComposites: a2?.composites,
    claimTitle: chosenCapture?.title ?? verdict.claimTitle ?? params.title?.trim(),
  })
  if (compositeDecision && chosenCapture) {
    const exchanges = factLogToScriptExchanges(chosenCapture.factLog, workerSanitizer)
    return {
      verdict: compositeDecision.verdict, exchanges, receipt: null, compositeReceipt: compositeDecision.composite,
      vulnClass: compositeDecision.kind === 'confirmed' ? compositeDecision.composite.receipt.terminalVulnClass : null,
      transcriptDigests, sealedCapabilities, transcriptRecords, hostTranscript,
      claimTitle: compositeDecision.claimTitle, severity: chosenCapture.severity, description: chosenCapture.description,
    }
  }

  const hasAuthenticated401 = (list: readonly ScriptProofExchange[]): boolean =>
    list.some(ex => Boolean(ex.personaHandle && ex.personaHandle.trim()) && ex.status === 401)

  const rejectedComposite = a2?.composites.find(c => !c.verification.confirmed)
    ?? a1?.composites.find(c => !c.verification.confirmed)
    ?? null
  // A1: a host-recorded composite rejection is FINAL for the attempt — whether or not the script chose to
  // return its `composite_receipt` claim — unless composite confirmation above already succeeded (including
  // under doubleReplay when attempt 1 confirmed and attempt 2 rejected).
  if (rejectedComposite) {
    const capture = a2 ?? a1
    const exchanges = capture ? factLogToScriptExchanges(capture.factLog, workerSanitizer) : []
    return {
      verdict: {
        ...verdict,
        confirmed: false,
        reason: 'composite_stage_rejected',
        rejectedBy: 'composite_receipt',
        detail: `CompositeProofReceipt rejected at stage '${rejectedComposite.verification.failedStage ?? 'unknown'}': ${rejectedComposite.verification.reason}`,
      },
      exchanges,
      receipt: null,
      compositeReceipt: rejectedComposite,
      vulnClass: null,
      transcriptDigests,
      sealedCapabilities,
      transcriptRecords,
      hostTranscript,
      claimTitle: capture?.title ?? verdict.claimTitle ?? null,
      severity: capture?.severity ?? null,
      description: capture?.description ?? null,
    }
  }

  // Standard single-hop ProofReceipt path.
  const passing = verdict.confirmed
    ? [...attempts.entries()]
        .sort((a, b) => b[0] - a[0])
        .find(([, captured]) => captured.transcript.size > 0)
    : undefined
  if (!passing) {
    const exchanges = latestCapture ? factLogToScriptExchanges(latestCapture.factLog, workerSanitizer) : []
    let typedVerdict: AgentScriptVerifyVerdict = verdict
    if (!verdict.confirmed && verdict.reason === 'oracle_failed') {
      const hasCompositeFailure = verdict.attempts.some(att => att.failures.some(f => f.startsWith('composite_receipt:')))
      const drifted = hasAuthenticated401(exchanges) || verdict.attempts.some(att => att.nonceMismatch || !att.signaturesValid)
      const fallbackOrigin = exchanges.find(exchange => exchange.sessionRole === 'probe')?.origin ?? exchanges[0]?.origin ?? params.targetOrigins[0] ?? ''
      const hasCaptureWithClaims = Boolean(latestCapture && latestCapture.claims.length > 0)
      const builtFallbackReceipt = !hasCompositeFailure && !drifted && hasCaptureWithClaims
        ? buildAgentScriptReceipt({ claims: latestCapture!.claims, exchanges, factLog: latestCapture!.factLog, origin: fallbackOrigin, title: params.title?.trim() || verdict.claimTitle || 'Agent script proof' })
        : null
      // A2: failure classification uses the SAME production single-hop envelope as confirmation (host
      // signing key + grant persona policy), so the reported failure code matches the gate that decides.
      const fallbackOracleCode = builtFallbackReceipt
        ? latestCapture!.evaluateSingleHop(builtFallbackReceipt).singleHop?.failureCode ?? null
        : null
      typedVerdict = {
        ...verdict,
        reason: classifyAgentScriptOracleFailure({ hasCompositeFailure, drifted, hasCaptureWithClaims, receiptBuilt: Boolean(builtFallbackReceipt), verdictReason: verdict.reason, oracleFailureCode: fallbackOracleCode, verdictDetail: verdict.detail, attempts: verdict.attempts, exchanges, vulnClass: builtFallbackReceipt?.receipt.vulnClass ?? null }),
      }
    }
    return {
      verdict: typedVerdict,
      exchanges,
      receipt: null,
      compositeReceipt: null,
      vulnClass: null,
      transcriptDigests,
      sealedCapabilities,
      transcriptRecords,
      hostTranscript,
      claimTitle: latestCapture?.title ?? verdict.claimTitle ?? null,
      severity: latestCapture?.severity ?? null,
      description: latestCapture?.description ?? null,
    }
  }
  const captured = passing[1]
  const attribution = {
    claimTitle: captured.title ?? verdict.claimTitle ?? null,
    severity: captured.severity,
    description: captured.description,
  }
  const exchanges = factLogToScriptExchanges(captured.factLog, workerSanitizer)
  const origin = exchanges.find(exchange => exchange.sessionRole === 'probe')?.origin
    ?? exchanges[0]?.origin
    ?? params.targetOrigins[0]
    ?? ''
  const built = buildAgentScriptReceipt({
    claims: captured.claims,
    exchanges,
    factLog: captured.factLog,
    origin,
    title: params.title?.trim() || verdict.claimTitle || 'Agent script proof',
  })
  if (!built) {
    return {
      verdict: {
        ...verdict,
        confirmed: false,
        reason: 'receipt_unbuildable',
        rejectedBy: 'receipt',
        missingEvidence: [...new Set([...(verdict.missingEvidence ?? []), 'verified_proof_receipt'])],
        detail: 'ProofReceipt could not be built from the script claims: mutating boundary claims require persisted before/after readbacks via ctx.prove_persisted_mutation; read-only boundaries require GET/HEAD.',
      },
      exchanges,
      receipt: null,
      compositeReceipt: null,
      vulnClass: null,
      transcriptDigests,
      sealedCapabilities,
      transcriptRecords,
      hostTranscript,
      ...attribution,
    }
  }
  // A2: single-hop script receipts run the SAME production envelope as composites (host signing key +
  // grant persona policy + unified terminal-impact gate); there is no bare rule-handler shortcut, and a
  // receipt whose 1-node envelope fails attacker provenance, replay mode, or the terminal gate is
  // rejected exactly like a composite.
  const oracleRes = captured.evaluateSingleHop(built)
  const verification: ReceiptVerification = oracleRes.singleHop ?? {
    confirmed: oracleRes.confirmed,
    vulnClass: built.receipt.vulnClass,
    rule: 'none',
    reason: oracleRes.reason,
    observed: built.receipt.claimedDelta,
    expected: 'host-custody verified single-hop receipt',
  }
  if (!verification.confirmed) {
    const reason = classifyAgentScriptOracleFailure({
      hasCompositeFailure: false, drifted: hasAuthenticated401(exchanges), hasCaptureWithClaims: true,
      receiptBuilt: verification.rule !== 'none', verdictReason: verdict.reason,
      oracleFailureCode: verification.failureCode ?? null, rejectedByReceipt: true,
      verdictDetail: verification.reason, attempts: verdict.attempts, exchanges, vulnClass: built.receipt.vulnClass,
    })
    return {
      verdict: {
        ...verdict,
        confirmed: false,
        reason,
        detail: `ProofReceipt verification rejected the script claim (${verification.rule}): ${verification.reason}`,
        rejectedBy: 'receipt',
      },
      exchanges,
      receipt: null,
      compositeReceipt: null,
      vulnClass: null,
      transcriptDigests,
      sealedCapabilities,
      transcriptRecords,
      hostTranscript,
      ...attribution,
    }
  }
  return {
    verdict,
    exchanges,
    receipt: { receipt: built.receipt, verification },
    compositeReceipt: null,
    vulnClass: built.receipt.vulnClass,
    transcriptDigests,
    sealedCapabilities,
    transcriptRecords,
    hostTranscript,
    ...attribution,
  }
}

export async function retestPersistedAgentScript(
  envelope: AgentScriptProofEnvelope,
  params: VerifyReplaySpecParams & {
    origin?: string
    capabilityVault?: DerivedCapabilityVault
    compositeVerifyOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  },
): Promise<RetestReplayResult> {
  if (envelope.runtime !== 'ts') {
    const replay: ReplayVerificationResult = {
      verdict: 'inconclusive',
      outcome: {
        confirmed: false,
        controlPassed: false,
        observed: LEGACY_PYTHON_PROOF_REASON,
        expected: 'the persisted proof script reproduces its confirmation',
        reason: LEGACY_PYTHON_PROOF_REASON,
      },
      exchangeIds: [],
      exchanges: [],
      evidencePayload: {
        mode: 'agent_script',
        runtime: envelope.runtime,
        scriptSha256: envelope.scriptSha256,
        transcriptDigests: [],
        receipt: null,
      },
      evidenceSha256: createHash('sha256').update(JSON.stringify({
        script: envelope.scriptSha256,
        digests: [],
        verdict: 'inconclusive',
        reason: 'legacy_python_unsupported',
      })).digest('hex'),
    }
    return { verdict: 'inconclusive', replay }
  }
  const integrity = verifyPersistedScriptIntegrity(envelope)
  if (!integrity.ok) {
    const replay: ReplayVerificationResult = {
      verdict: 'inconclusive',
      outcome: {
        confirmed: false,
        controlPassed: false,
        observed: integrity.reason,
        expected: 'the persisted proof script SHA-256 matches its recorded confirmation digest',
        reason: integrity.reason,
      },
      exchangeIds: [],
      exchanges: [],
      evidencePayload: {
        mode: 'agent_script',
        runtime: envelope.runtime,
        scriptSha256: envelope.scriptSha256,
        actualScriptSha256: integrity.actualSha256,
        integrityMismatch: true,
        transcriptDigests: [],
        receipt: null,
      },
      evidenceSha256: createHash('sha256').update(JSON.stringify({
        script: envelope.scriptSha256,
        actual: integrity.actualSha256,
        digests: [],
        verdict: 'inconclusive',
        reason: 'script_integrity_mismatch',
      })).digest('hex'),
    }
    return { verdict: 'inconclusive', replay }
  }
  const origin = params.origin?.trim() ?? ''
  const result = await runAgentScriptProof({
    script: envelope.script,
    runtime: envelope.runtime,
    ...(envelope.vulnClass ? { title: `${envelope.vulnClass} agent proof retest` } : {}),
    broker: params.broker,
    grant: params.grant,
    backend: params.backend,
    runId: params.runId ?? 'retest',
    assignmentId: params.assignmentId ?? 'retest',
    targetOrigins: origin ? [origin] : [],
    signal: params.signal,
    ...(params.canaryBroker ? { canaryBroker: params.canaryBroker } : {}),
    ...(params.capabilityVault ? { capabilityVault: params.capabilityVault } : {}),
    ...(params.compositeVerifyOptions ? { compositeVerifyOptions: params.compositeVerifyOptions } : {}),
  })
  const exchangeIds: string[] = []
  const exchanges: BrokerExchangeResult[] = []
  for (const exchange of result.exchanges) {
    const status = exchange.status ?? 0
    const body = exchange.body ?? ''
    const bodyHash = createHash('sha256').update(body).digest('hex')
    const brokerExchange: BrokerExchangeResult = {
      origin: exchange.origin,
      finalOrigin: exchange.origin,
      redirectOrigins: [],
      method: exchange.method.toUpperCase(),
      pathAndQuery: exchange.pathAndQuery,
      personaHandle: exchange.personaHandle ?? null,
      status,
      mediaType: 'application/octet-stream',
      reqHeaders: exchange.requestHeaders ?? {},
      respHeaders: exchange.responseHeaders ?? {},
      setCookies: [],
      bodyPreview: body.slice(0, 4_096),
      body,
      bodySha256: bodyHash,
      bodyBytes: Buffer.byteLength(body),
      bodyTruncated: false,
      durationMs: exchange.durationMs ?? 0,
      secretMatches: [],
      observation: {
        origin: exchange.origin,
        finalOrigin: exchange.origin,
        status,
        mediaType: 'application/octet-stream',
        transportMaxAge: null,
        includeSubDomains: false,
        source: 'public response' as const,
      },
    }
    exchanges.push(brokerExchange)
    const saved = params.onExchange?.(brokerExchange)
    exchangeIds.push(typeof saved === 'string' && saved ? saved : exchange.exchangeId)
  }
  const hasConfirmedProof = result.receipt?.verification.confirmed === true
    || result.compositeReceipt?.verification.confirmed === true
  const confirmed = result.verdict.confirmed && hasConfirmedProof
  const healthInputs = buildAgentScriptRetestInputs({
    confirmed,
    verdictReason: result.verdict.reason,
    verdictDetail: result.verdict.detail,
    attempts: result.verdict.attempts,
    exchanges: result.exchanges,
    compositeRejectedStage: result.compositeReceipt && !result.compositeReceipt.verification.confirmed
      ? (result.compositeReceipt.verification.failedStage ?? 'unknown')
      : null,
    vulnClass: envelope.vulnClass ?? result.vulnClass ?? null,
  })
  const health: RetestHealthAssessment = assessRetestHealth(
    healthInputs.baseline,
    healthInputs.probeArms,
    healthInputs.session,
  )
  const fixedEligible = !confirmed
    && isFixedEligibleFailureReason(result.verdict.reason)
    && health.healthy
    && health.failureReason === 'claim_not_reproduced'
  const replayVerdict = confirmed ? 'confirmed' : fixedEligible ? 'dismissed' : 'inconclusive'
  const outcomeReason = confirmed
    ? result.verdict.detail
    : fixedEligible
      ? result.verdict.detail
      : (health.reason ?? result.verdict.detail)
  const replay: ReplayVerificationResult = {
    verdict: replayVerdict,
    ...(confirmed ? { verificationTier: 'runtime_confirmed' as const } : {}),
    outcome: {
      confirmed,
      controlPassed: confirmed || fixedEligible,
      observed: confirmed
        ? `Agent script ${envelope.runtime} proof reproduced (${result.verdict.attempts.length} fresh runs).`
        : `Agent script proof did not reproduce: ${result.verdict.reason}.`,
      expected: 'the persisted proof script reproduces its confirmation',
      ...(outcomeReason ? { reason: outcomeReason } : {}),
    },
    exchangeIds,
    exchanges,
    evidencePayload: {
      mode: 'agent_script',
      runtime: envelope.runtime,
      scriptSha256: envelope.scriptSha256,
      transcriptDigests: result.transcriptDigests,
      retestHealth: health,
      receipt: result.receipt?.verification ?? result.compositeReceipt?.verification ?? null,
      ...(result.compositeReceipt ? {
        compositeReceipt: result.compositeReceipt.receipt,
        compositeVerification: result.compositeReceipt.verification,
      } : {}),
    },
    evidenceSha256: createHash('sha256').update(JSON.stringify({
      script: envelope.scriptSha256,
      digests: result.transcriptDigests,
      verdict: result.verdict.reason,
      health: health.failureReason,
    })).digest('hex'),
    ...(result.receipt
      ? { receipt: { mode: 'strict' as const, receipt: result.receipt.receipt, verification: result.receipt.verification } }
      : {}),
  }
  return {
    verdict: replay.verdict === 'confirmed' ? 'reproduced' : replay.verdict === 'dismissed' ? 'fixed' : 'inconclusive',
    replay,
  }
}
