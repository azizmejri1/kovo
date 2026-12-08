/**
 * Unified agent-script proof execution and retest (v7 M5 + v8 CompositeProofReceipt).
 *
 * One place that runs a Layer-3 `kovo_verify` script for both live execution and patch retest:
 * every attempt opens a real worker session with the attempt's RPC directory mounted, shares an
 * optional run-scoped `DerivedCapabilityVault`, and captures both single-hop `ProofReceipt`s and
 * multi-hop `CompositeProofReceipt`s without monkey-patching `VerifyRpcServer`.
 */
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { AgentScriptProofEnvelope } from '../../../replay-spec.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { CompositeVerifyOptions } from '../../composite-receipt.ts'
import { parsePersonaPrivilegeProfile } from '../../causal-proof-compiler.ts'
import { DerivedCapabilityVault } from '../../boundary/custody/derived.ts'
import { evaluateCompositeScriptVerdict } from '../../kernel/receipts/composite-script.ts'
import { createEgressSanitizer } from '../../boundary/egress/sanitizer.ts'
/** Re-exported for retest replay: the host `'unauthenticated'` hop actor replays credentialless (never a default persona). */
export { personaForHopActor } from '../../core/dedup/root-violation-edge.ts'
import { parseRoleMemberships, resolvePersonaIdentity } from '../../oracle-invariants.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../../persona-privilege.ts'
import { verifyScript } from '../rpc/verify-rpc.ts'
import { peekSharedLabRunner } from '../../lab-runner.ts'
import { prepareSessionScratchDir, resolveDoodScratchConfig } from '../../runtime/sandbox/worker-backend.ts'
import type { RetestReplayResult, VerifyReplaySpecParams } from '../replay/replay-verifier.ts'
import { deriveAccountAliases } from './agent-script-proof-aliases.ts'
import { createAgentScriptAttemptOpener } from './agent-script-proof-attempt.ts'
import { buildAgentScriptProofOutcome } from './agent-script-proof-outcome.ts'
import {
  buildAgentScriptRetestResult,
  integrityMismatchRetestResult,
  legacyPythonRetestResult,
  verifyPersistedScriptIntegrity,
} from './agent-script-proof-retest.ts'
import type { AgentScriptAttemptCapture, AgentScriptProofParams, AgentScriptProofResult } from './agent-script-proof-types.ts'
import { factLogToScriptExchanges } from './agent-script-proof-transcript.ts'
import { guardVaultAgainstPlaceholderReseal, safeVaultRunId } from './agent-script-proof-vault.ts'

export {
  LEGACY_PYTHON_PROOF_REASON,
  PERSISTED_SCRIPT_INTEGRITY_ERROR,
  persistedAgentScriptOf,
  verifyPersistedScriptIntegrity,
} from './agent-script-proof-retest.ts'
export type {
  AgentScriptProofParams,
  AgentScriptProofResult,
  AgentScriptVerifyReason,
  AgentScriptVerifyVerdict,
} from './agent-script-proof-types.ts'
export { extractHopActors } from './agent-script-proof-transcript.ts'
export { guardVaultAgainstPlaceholderReseal, safeVaultRunId } from './agent-script-proof-vault.ts'
export type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
export { selectDeepestConfirmedComposite } from '../../kernel/receipts/composite-script.ts'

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

type GrantPersonaIdentity = {
  readonly privilege?: string | null | undefined
  readonly roleLabel?: string | null | undefined
  readonly tenantRef?: string | null | undefined
}

/** Grant persona -> cross-tenant candidate; absent identity fields stay absent (never written as `undefined`). */
function crossTenantCandidateOf(handle: string, persona: GrantPersonaIdentity): CrossTenantOwnerCandidate {
  const { privilege, roleLabel, tenantRef } = persona
  return {
    handle,
    ...(privilege !== undefined ? { privilege } : {}),
    ...(roleLabel !== undefined ? { roleLabel } : {}),
    ...(tenantRef !== undefined ? { tenantRef } : {}),
  }
}

/** Candidate -> persona-metadata classifier input under `handle`; absent fields stay absent. */
function personaMetadataOf(handle: string, c: CrossTenantOwnerCandidate): PersonaMetadataInput {
  const { role, roleLabel, privilege, tenant, tenantRef, tenants } = c
  return {
    handle,
    ...(role !== undefined ? { role } : {}),
    ...(roleLabel !== undefined ? { roleLabel } : {}),
    ...(privilege !== undefined ? { privilege } : {}),
    ...(tenant !== undefined ? { tenant } : {}),
    ...(tenantRef !== undefined ? { tenantRef } : {}),
    ...(tenants !== undefined ? { tenants } : {}),
  }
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
  const cls = classifyPersonaMetadata(personaMetadataOf(handle, actor))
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
  readonly oracleFamily?: string | null | undefined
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
  const ownerCls = classifyPersonaMetadata(personaMetadataOf(oh, owner))
  const attackerCls = classifyPersonaMetadata(personaMetadataOf(ah, attacker))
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
function allowedPersonasForV9Verify(params: {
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
    ? resolvePersonaCrossTenant(crossTenantCandidateOf(ownerEntry.handle, ownerEntry))
    : (params.ownerPersonaHandle ? resolvePersonaCrossTenant({ handle: params.ownerPersonaHandle }) : null))
    ?? extractTargetTenantFromExchange({
      ...(params.terminalPath !== undefined ? { pathAndQuery: params.terminalPath } : {}),
      responseJson: params.terminalResponseJson,
    })
  const out = new Set(base)
  for (const [handle, persona] of params.grant.personas.entries()) {
    if (isCrossTenantOwnerEligible({
      actor: crossTenantCandidateOf(handle, persona),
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
    const resolved = resolvePersonaIdentity(crossTenantCandidateOf(handle, persona))
    const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, persona.roleLabel)
    if (profile.alwaysForbidden) {
      if (allowCrossOwnerInContext && isCrossTenantOwnerEligible({
        actor: crossTenantCandidateOf(handle, persona),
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
  const attempts = new Map<1 | 2, AgentScriptAttemptCapture>()
  const openAttempt = createAgentScriptAttemptOpener({
    params,
    vault,
    workerSanitizer,
    attempts,
    resolveRpcHostDir: attempt => resolveVerifyRpcHostDir(params.assignmentId, attempt),
    resolveCompositeVerifyOptions: () => params.compositeVerifyOptions ?? buildCompositeVerifyOptionsFromGrant(params.grant),
    resolveFsSentinel: () => params.fsSentinel ?? peekSharedLabRunner()?.fsSentinelFor(params.runId),
  })

  const useDoubleReplay = params.doubleReplay === true
  const verdict = await verifyScript({
    candidate: { name: `agent-proof-${params.runId}.ts`, runtime: 'ts', code },
    openAttempt,
    ...(params.runId ? { runId: params.runId } : {}),
    signal: params.signal,
    fastFailOnAttempt1: true,
    ...(useDoubleReplay ? { doubleReplay: true } : {}),
    ...(params.usageHint ? { usageHint: params.usageHint } : {}),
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
  return buildAgentScriptProofOutcome({
    params, verdict, attempts, a1, a2, latestCapture, workerSanitizer,
    transcriptDigests, sealedCapabilities, transcriptRecords, hostTranscript,
  })
}

export async function retestPersistedAgentScript(
  envelope: AgentScriptProofEnvelope,
  params: VerifyReplaySpecParams & {
    origin?: string
    capabilityVault?: DerivedCapabilityVault
    compositeVerifyOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  },
): Promise<RetestReplayResult> {
  if (envelope.runtime !== 'ts') return legacyPythonRetestResult(envelope)
  const integrity = verifyPersistedScriptIntegrity(envelope)
  if (!integrity.ok) return integrityMismatchRetestResult(envelope, integrity)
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
  return buildAgentScriptRetestResult(envelope, result, params)
}
