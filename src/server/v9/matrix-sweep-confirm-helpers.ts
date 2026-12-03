/**
 * Focused confirmation helpers for `src/server/v9/matrix-sweep-confirm.ts` (layer `v9`).
 *
 * Keeps `matrix-sweep-confirm.ts <= 800` LOC while implementing:
 *   1. `victim_baseline_id` + `attackerBaselineExchange` cross-tenant read confirmation;
 *   2. `org_delete` / destructive Next-Action teardown confirmation (`before < anon < probe < after`);
 *   3. Privileged sibling capability-unlock (`401/403 -> 2xx`) confirmation for intra-tenant RBAC.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise, RoleDefiningEffectKind, TenancyCanaryExchange } from '../kernel/index.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { extractBaselineObjectIds } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import { evaluateMatrixTenancyCorroboration, type MatrixTenancyCorroborationOutcome } from '../verify/inline/matrix-tenancy-corroborator.ts'
import type { MatrixSweepHttpRequest, MatrixSweepHttpResponse } from './matrix-sweep.ts'
import { materializeMultiParamPath } from './matrix-sweep-protocol-slots.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { GridRoute } from './proxy-grid.ts'

export interface SweepActorProfile {
  readonly id: string; readonly tenant: string; readonly role: string; readonly rank: number; readonly anonymous: boolean
}
export interface SweepRecordedExchange extends TenancyCanaryExchange { readonly actorRole: string | null }
export interface SweepRecorderLike {
  readonly transcript: SweepRecordedExchange[]
  readonly hostMintLedger: HostCanaryMintRecord[]
  send(req: MatrixSweepHttpRequest): Promise<{ res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null>
}
export interface RbacConfirmTarget {
  readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Record<string, string>; readonly baseBody: Record<string, unknown>
  readonly wrapKey?: string; readonly targetField: string; readonly requiredRole: string
  readonly vulnClass: 'bfla' | 'mass_assignment'; readonly opKey?: string
  readonly isNextAction?: boolean; readonly isOrgDelete?: boolean
}

const PARAM_SEG_RE = /(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\[[A-Za-z_][A-Za-z0-9_]*\])/
const ORG_DELETE_RE = /(?:(?:delete|destroy|purge|remove)[_-]?org|org[_-]?(?:delete|destroy|purge|remove))/i
const ORG_READ_PATH_RE = /^\/(?:api\/(?:v\d+\/)?)?(?:org|orgs|organization|organizations)(?:\/(?::[A-Za-z_]\w*|\{[^}]+\}|\[[^\]]+\]))?$/i
const PRIV_SIBLING_RE = /(?:admin|owner|audit|billing|settings|secrets?|keys?|logs?|roles?|invites?|memberships?)/i
const FORBIDDEN_WRAP_KEY_RE = /^(?:role|perm|admin|owner|priv|id|action|type)$/i
const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const normTenant = (v: string | null | undefined): string => normStr(v).replace(/_/g, '-')

export const isSafeWrapKey = (key: string | undefined): key is string => Boolean(key && !FORBIDDEN_WRAP_KEY_RE.test(key.trim()))

const ROUTE_HINT_RE = /\b(GET|POST|PUT|PATCH|DELETE)\s+(\/[A-Za-z0-9_/:.{}-]+)/g

export function extractRouteHintsFromObligationFile(repoDir: string | null | undefined, relFile: string): Array<{ method: string; path: string }> {
  if (!repoDir || !relFile || relFile.includes('..') || relFile.startsWith('/')) return []
  const abs = join(repoDir, relFile); if (!existsSync(abs)) return []
  try {
    const text = readFileSync(abs, 'utf8').slice(0, 8_192), out: Array<{ method: string; path: string }> = [], seen = new Set<string>()
    ROUTE_HINT_RE.lastIndex = 0
    for (let m = ROUTE_HINT_RE.exec(text); m; m = ROUTE_HINT_RE.exec(text)) {
      const method = m[1]!.toUpperCase(), path = m[2]!.replace(/[.,;:)`'"]+$/, ''), key = `${method} ${path}`
      if (!seen.has(key)) { seen.add(key); out.push({ method, path }) }
    }
    return out
  } catch { return [] }
}

export function extractInputSchemaMetaFromFile(repoDir: string | null | undefined, relFile: string, model?: string): { keys: string[]; wrapKey?: string } {
  if (!repoDir || !relFile || relFile.includes('..') || relFile.startsWith('/')) return { keys: [] }
  const abs = join(repoDir, relFile); if (!existsSync(abs)) return { keys: [] }
  try {
    const text = readFileSync(abs, 'utf8').slice(0, 8_192), keys = new Set<string>()
    for (const m of text.matchAll(/z\.(?:looseObject|object)\(\s*\{([^}]{1,400})\}/g)) for (const km of m[1]!.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:/g)) keys.add(km[1]!)
    let hasPermit = false
    for (const m of text.matchAll(/\.permit\(\s*([^)]{1,300})\)/g)) { hasPermit = true; for (const km of m[1]!.matchAll(/:([a-z_][a-z0-9_]*)/g)) keys.add(km[1]!) }
    const permitReqMatch = text.match(/params\.require\(\s*:([a-z_][a-z0-9_]*)\s*\)\s*\.permit/)
    const reqMatch = permitReqMatch ?? text.match(/params\.require\(\s*:([a-z_][a-z0-9_]*)\s*\)/)
    const rawWrap = reqMatch?.[1]
    const wrapKey = (isSafeWrapKey(rawWrap) ? rawWrap : undefined) ?? (hasPermit && model ? model.trim().toLowerCase() : undefined)
    return { keys: [...keys], ...(wrapKey ? { wrapKey } : {}) }
  } catch { return { keys: [] } }
}

export function buildGraphqlReadQuery(fieldName: string, typeName: string, objKeys: readonly string[]): string {
  const scalarFields = objKeys.filter(k => k !== 'id' && k !== '__typename' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(k)).slice(0, 6)
  const capType = typeName.length > 0 ? typeName[0]!.toUpperCase() + typeName.slice(1) : 'Object'
  if (/^(?:node|record|entity|object|item)$/i.test(fieldName)) {
    return `query Lookup($id: ID!) { ${fieldName}(id: $id) { __typename id${scalarFields.length > 0 ? ` ... on ${capType} { ${scalarFields.join(' ')} }` : ''} } }`
  }
  return `query Lookup($id: ID!) { ${fieldName}(id: $id) { ${['id', ...scalarFields].join(' ')} } }`
}

export function effectKindForOp(opKey: string, field: string): RoleDefiningEffectKind {
  const combined = `${opKey} ${field}`.toLowerCase()
  if (/role/.test(combined)) return 'role_change'
  if (/key|token|secret|rotat/.test(combined)) return 'api_key_rotation'
  if (/bill|plan|invoice|subscrip/.test(combined)) return 'billing_change'
  if (/sso|saml|oidc|idp/.test(combined)) return 'sso_config_change'
  if (/delete.*org|org.*delete/.test(combined)) return 'org_delete'
  return 'role_change'
}

export const isOrgDeleteLead = (lead: Pick<MissingRoleGuardLead, 'resource' | 'enclosingSymbol' | 'operationHint' | 'routeHint' | 'nextActionId'>, actionName?: string): boolean =>
  ORG_DELETE_RE.test(`${lead.resource ?? ''} ${lead.enclosingSymbol ?? ''} ${lead.operationHint ?? ''} ${lead.routeHint ?? ''} ${actionName ?? ''}`)

function stripRangeHeaders(raw: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) if (k.toLowerCase() !== 'range') out[k] = v
  if (!Object.keys(out).some(k => k.toLowerCase() === 'accept')) out.accept = 'application/json'
  return out
}

/**
 * Fallback for `confirmCrossTenantReads` when no create route exists for the resource (e.g. `GET /projects/:id`):
 * strictly executes (1) victim empty-query collection GET anchor, (2) attacker empty-query collection GET baseline,
 * (3) attacker item GET probe, (4) anonymous exact-URL GET control, then evaluates `tenancy_canary`.
 */
export async function confirmBaselineCrossTenantRead(params: {
  readonly rec: SweepRecorderLike; readonly origin: string; readonly method: string; readonly path: string
  readonly headers: Readonly<Record<string, string>>; readonly opKey?: string
  readonly victimOwner: SweepActorProfile; readonly crossAttacker: SweepActorProfile; readonly anon: SweepActorProfile
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  if (params.method.toUpperCase() !== 'GET') return false
  const cleanPath = (params.path.split('?')[0] ?? '').replace(/\/+$/, '')
  const segs = cleanPath.split('/').filter(Boolean)
  if (segs.length < 2) return false
  const candId = segs[segs.length - 1]!, parentPath = `/${segs.slice(0, -1).join('/')}`
  const baseHeaders = { accept: 'application/json' }
  const anchorSent = await params.rec.send({ origin: params.origin, method: 'GET', path: parentPath, headers: baseHeaders, principalId: params.victimOwner.id })
  if (!anchorSent || anchorSent.ex.status < 200 || anchorSent.ex.status >= 300) return false
  const victimIds = extractBaselineObjectIds(anchorSent.ex.responseJson)
  if (victimIds.length === 0) return false
  const victimId = victimIds.includes(candId) ? candId : victimIds[0]!
  params.rec.hostMintLedger.push({
    canary: victimId, ownerPersona: params.victimOwner.id, ownerTenant: params.victimOwner.tenant,
    purpose: 'victim_baseline_id', mintedInExchangeId: anchorSent.ex.exchangeId, mintedSeq: anchorSent.ex.seq,
  })
  // Strict chronological order required by kernel: anchor.seq < baseline.seq < probe.seq < anon.seq.
  const attBaseSent = await params.rec.send({ origin: params.origin, method: 'GET', path: parentPath, headers: baseHeaders, principalId: params.crossAttacker.id })
  if (!attBaseSent || attBaseSent.ex.status < 200 || attBaseSent.ex.status >= 300) return false
  const probePath = `${parentPath}/${encodeURIComponent(victimId)}`, probeHeaders = stripRangeHeaders(params.headers)
  const probeSent = await params.rec.send({ origin: params.origin, method: 'GET', path: probePath, headers: probeHeaders, principalId: params.crossAttacker.id })
  if (!probeSent) return false
  const anonSent = await params.rec.send({ origin: params.origin, method: 'GET', path: probePath, headers: probeHeaders, principalId: params.anon.id })
  if (!anonSent) return false
  const outcome = evaluateMatrixTenancyCorroboration({
    kind: 'tenancy_canary', vulnClass: 'cross_tenant_data_access',
    input: {
      mode: 'read', victimCanary: victimId, hostMintLedger: [...params.rec.hostMintLedger],
      victimSetupExchange: anchorSent.ex, attackerBaselineExchange: attBaseSent.ex,
      probeExchange: probeSent.ex, anonExchanges: [anonSent.ex], transcript: [...params.rec.transcript],
    },
  })
  params.recordOutcome(outcome, params.opKey)
  return outcome.confirmed
}

/**
 * Confirm an `org_delete` / destructive Next-Action RBAC target strictly via real host-brokered exchanges:
 * `privSent -> beforeRead (200) -> anonControl (401/403/404) -> probe (2xx) -> afterRead (404/not_found)`.
 */
export async function confirmOrgDeleteTarget(params: {
  readonly rec: SweepRecorderLike; readonly target: RbacConfirmTarget
  readonly routes: readonly GridRoute[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly personaLedger?: PersonaObjectLedger | null
  readonly victimOwner: SweepActorProfile; readonly intraActor: SweepActorProfile; readonly anon: SweepActorProfile
  readonly encodeBody: (base: Record<string, unknown>, wrapKey?: string, extra?: Record<string, unknown>, isNa?: boolean) => string
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  const { rec, target, victimOwner, intraActor, anon } = params
  const tenantEntries = (params.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === intraActor.tenant)
  const orgId = tenantEntries.find(e => /org/i.test(e.entityKind) || /org/i.test(e.fieldName))?.resourceId
  const readCands: Array<{ method: string; path: string; body?: string }> = []
  const seen = new Set<string>()
  const addRb = (method: string, path: string, body?: string) => {
    const k = `${method} ${path} ${body ?? ''}`; if (!seen.has(k)) { seen.add(k); readCands.push({ method, path, ...(body ? { body } : {}) }) }
  }
  for (const r of params.routes) {
    if (r.origin.toLowerCase() !== target.origin.toLowerCase() || r.method.toUpperCase() !== 'GET') continue
    if (!ORG_READ_PATH_RE.test(r.pathTemplate)) continue
    const mat = PARAM_SEG_RE.test(r.pathTemplate) ? materializeMultiParamPath(r.pathTemplate, orgId ?? null, tenantEntries) : r.pathTemplate
    if (mat) addRb('GET', mat)
  }
  if (orgId) {
    for (const p of [`/api/orgs/${encodeURIComponent(orgId)}`, `/api/organizations/${encodeURIComponent(orgId)}`, '/api/org']) addRb('GET', p)
    const gqlOrg = (params.sdlOperations ?? []).find(s => s.type === 'Query' && /^(?:org|organization)$/i.test(s.field))
    if (gqlOrg) addRb('POST', '/graphql', JSON.stringify({ query: `query OrgCheck($id: ID!) { ${gqlOrg.field}(id: $id) { id name } }`, variables: { id: orgId } }))
  } else {
    addRb('GET', '/api/org')
  }
  if (readCands.length === 0) return false
  const body = params.encodeBody(target.baseBody, target.wrapKey, undefined, target.isNextAction)
  const privSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body, principalId: victimOwner.id })
  if (!privSent || privSent.ex.status < 200 || privSent.ex.status >= 300) return false

  let beforeSent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null = null
  let chosenRb: { method: string; path: string; body?: string } | null = null
  for (const cand of readCands.slice(0, 6)) {
    const rbHdrs = { accept: 'application/json', ...(cand.body ? { 'content-type': 'application/json' } : {}) }
    const sent = await rec.send({ origin: target.origin, method: cand.method, path: cand.path, headers: rbHdrs, ...(cand.body ? { body: cand.body } : {}), principalId: victimOwner.id })
    if (sent && sent.ex.status >= 200 && sent.ex.status < 300) {
      const dec = decodeProtocolRequest({ origin: target.origin, method: cand.method, path: cand.path, headers: rbHdrs, ...(cand.body ? { body: cand.body } : {}) })
      if (dec.isReadOperation && !String(sent.res.bodyText ?? '').includes('"NOT_FOUND"')) { beforeSent = sent; chosenRb = cand; break }
    }
  }
  if (!beforeSent || !chosenRb) return false
  // For `org_delete`, kernel requires `before.seq < anon.seq < probe.seq`.
  const anonSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body, principalId: anon.id })
  if (!anonSent) return false
  const probeSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body, principalId: intraActor.id })
  if (!probeSent) return false
  const rbHdrs = { accept: 'application/json', ...(chosenRb.body ? { 'content-type': 'application/json' } : {}) }
  const afterSent = await rec.send({ origin: target.origin, method: chosenRb.method, path: chosenRb.path, headers: rbHdrs, ...(chosenRb.body ? { body: chosenRb.body } : {}), principalId: victimOwner.id })
  if (!afterSent) return false

  const decodedProbe = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body })
  const premise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation', hostVerified: true, operationKey: decodedProbe.operationKey,
    opId: decodedProbe.opId, effectKind: 'org_delete', requiredRole: target.requiredRole, changedField: 'deleted',
  }
  const outcome = evaluateMatrixTenancyCorroboration({
    kind: 'intra_tenant_rbac_bfla', vulnClass: target.vulnClass,
    input: {
      probeExchange: probeSent.ex, premise, privilegedControlExchange: privSent.ex,
      beforeReadExchange: beforeSent.ex, afterReadExchange: afterSent.ex,
      anonExchanges: [anonSent.ex], transcript: [...rec.transcript], targetTenant: intraActor.tenant,
    },
  })
  params.recordOutcome(outcome, target.opKey ?? decodedProbe.operationKey)
  return outcome.confirmed
}

/**
 * Capability-unlock fallback for role-escalation targets when direct GET/PATCH readback is unavailable:
 * probes a privileged sibling route as `intraActor` before (`401`/`403`) and after (`2xx`) enum-role escalation.
 */
export async function confirmCapabilityUnlockTarget(params: {
  readonly rec: SweepRecorderLike; readonly target: RbacConfirmTarget
  readonly privSent: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange }
  readonly privBody: string; readonly routes: readonly GridRoute[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]; readonly obligations?: readonly DataAccessObligation[]
  readonly personaLedger?: PersonaObjectLedger | null
  readonly intraActor: SweepActorProfile; readonly anon: SweepActorProfile
  readonly enumCands: readonly string[]
  readonly encodeBody: (base: Record<string, unknown>, wrapKey?: string, extra?: Record<string, unknown>, isNa?: boolean) => string
  readonly recordOutcome: (o: MatrixTenancyCorroborationOutcome, opKey?: string) => void
}): Promise<boolean> {
  const { rec, target, privSent, privBody, intraActor, anon, enumCands } = params
  if (enumCands.length === 0) return false
  const targetDec = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody })
  const tenantEntries = (params.personaLedger?.list() ?? []).filter(e => normTenant(e.tenant) === intraActor.tenant)
  const siblings: Array<{ method: string; path: string; prio: number }> = [], seen = new Set<string>()
  const addSib = (method: string, rawPath: string, prio: number) => {
    const mat = PARAM_SEG_RE.test(rawPath) ? materializeMultiParamPath(rawPath, null, tenantEntries) : rawPath
    if (!mat || mat.includes('*')) return
    const dec = decodeProtocolRequest({ origin: target.origin, method, path: mat })
    if (dec.operationKey === targetDec.operationKey) return
    const k = `${method} ${mat}`
    if (!seen.has(k)) { seen.add(k); siblings.push({ method, path: mat, prio }) }
  }
  for (const lead of params.policyLeads ?? []) {
    const m = lead.routeHint ? /^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)/i.exec(lead.routeHint.trim()) : null
    if (m && m[1]!.toUpperCase() === 'GET') addSib('GET', m[2]!.split('#')[0]!, 0)
  }
  for (const r of params.routes) {
    if (r.origin.toLowerCase() !== target.origin.toLowerCase() || r.method.toUpperCase() !== 'GET') continue
    addSib('GET', r.pathTemplate, PRIV_SIBLING_RE.test(r.pathTemplate) ? 1 : 2)
  }
  siblings.sort((a, b) => a.prio - b.prio || a.path.localeCompare(b.path))
  const headers = { accept: 'application/json' }

  for (const sib of siblings.slice(0, 4)) {
    const unlockBefore = await rec.send({ origin: target.origin, method: sib.method, path: sib.path, headers, principalId: intraActor.id })
    if (!unlockBefore || (unlockBefore.ex.status !== 401 && unlockBefore.ex.status !== 403)) continue
    let usedProbe: { res: MatrixSweepHttpResponse; ex: SweepRecordedExchange } | null = null, usedBody = ''
    for (const enumVal of enumCands) {
      const eBody = params.encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: enumVal }, target.isNextAction)
      const eSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: eBody, principalId: intraActor.id })
      if (eSent && eSent.ex.status >= 200 && eSent.ex.status < 300) { usedProbe = eSent; usedBody = eBody; break }
    }
    if (!usedProbe) continue
    const unlockAfter = await rec.send({ origin: target.origin, method: sib.method, path: sib.path, headers, principalId: intraActor.id })
    const anonSent = await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: privBody, principalId: anon.id })
    // Always restore intraActor role after probing to avoid polluting subsequent tests.
    await rec.send({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: params.encodeBody(target.baseBody, target.wrapKey, { [target.targetField]: intraActor.role }, target.isNextAction), principalId: intraActor.id })
    if (!unlockAfter || !anonSent) continue
    const decodedProbe = decodeProtocolRequest({ origin: target.origin, method: target.method, path: target.path, headers: target.headers, body: usedBody })
    const premise: IntraTenantRolePremise = {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: decodedProbe.operationKey,
      opId: decodedProbe.opId, effectKind: 'role_change', requiredRole: target.requiredRole, changedField: target.targetField,
    }
    const outcome = evaluateMatrixTenancyCorroboration({
      kind: 'intra_tenant_rbac_bfla', vulnClass: target.vulnClass,
      input: {
        probeExchange: usedProbe.ex, premise, privilegedControlExchange: privSent.ex,
        capabilityUnlockBeforeExchange: unlockBefore.ex, capabilityUnlockAfterExchange: unlockAfter.ex,
        anonExchanges: [anonSent.ex], transcript: [...rec.transcript], targetTenant: intraActor.tenant,
      },
    })
    params.recordOutcome(outcome, target.opKey ?? decodedProbe.operationKey)
    if (outcome.confirmed) return true
  }
  return false
}
