/**
 * Recall v11 auto-choreography primitives shared by the control choreographer, tenant-context rewrite and readback
 * planner: persona/tenant/role resolution, anti-forgery stripping, path helpers and wire types (no tenant/role vocabulary).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import type { ExperimentArm, ExperimentArmRole } from '../adjudicator/transcript-adjudicator.ts'
import { parseJsonSafe } from '../adjudicator/v11-claim-adjudicator.ts'

export interface ChoreographRequest {
  readonly role: ExperimentArmRole
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}
export interface ChoreographResponse {
  readonly exchangeId: string
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly json?: unknown
}
export type ChoreographSendAsPersona = (
  persona: string,
  req: ChoreographRequest,
) => Promise<ChoreographResponse>
export class ChoreographStepUnsent extends Error {
  readonly code: string
  constructor(code: string) {
    super(`choreography step unsent: ${code}`)
    this.name = 'ChoreographStepUnsent'
    this.code = code
  }
}
export interface PersonaTenantContext {
  readonly hostTenant: string
  readonly primary: string | null
  readonly byKind: ReadonlyMap<string, string>
  readonly allIds: readonly string[]
}
export interface PersonaRoleContext {
  readonly privilegedRoles: ReadonlySet<string>
  readonly primaryPrivilegedRole: string | null
  readonly callerRole: string | null
}
export const ANTI_FORGERY_BODY_KEYS: ReadonlySet<string> = new Set([
  '_csrf',
  'csrftoken',
  'csrf_token',
  'xsrftoken',
  'xsrf_token',
  'authenticity_token',
  'csrfmiddlewaretoken',
  '__requestverificationtoken',
  'antiforgerytoken',
])
export const TENANCY_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
export const HOST_MARKER_GLOBAL_RE = /\b(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}\b/g
/** Whole-token host-written marker (`kovo_rb_*` readback marker / `kovo_tc_*` canary): free text, never an entity ref. */
export const isHostMarkerToken = (v: string): boolean =>
  TENANCY_CANARY_RE.test(v) || v.match(HOST_MARKER_GLOBAL_RE)?.[0] === v

export const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''
export const isAnonHandle = (s: string | null | undefined): boolean => {
  const v = norm(s)
  return v === '' || v === 'anon' || v === 'anonymous'
}
export const isNamedTenant = (t: string | null | undefined): boolean => {
  const v = norm(t)
  if (!v) return false
  return classifyPersonaMetadata({ handle: '', tenantRef: v }).tenants.length > 0
}
export const basePathOf = (raw: string): string =>
  (raw.split(/[?#]/)[0] ?? '/').replace(/\/+$/, '') || '/'

export function lookupPersona(
  personas: ReadonlyMap<string, ResolvedPersona>,
  handle: string | null | undefined,
): ResolvedPersona | undefined {
  if (!handle) return undefined
  const direct = personas.get(handle)
  if (direct) return direct
  const want = norm(handle)
  for (const [k, v] of personas) if (norm(k) === want || norm(v.handle) === want) return v
  return undefined
}
export function tenantOf(p: ResolvedPersona | undefined): string {
  if (!p || isAnonHandle(p.handle) || norm(p.privilege) === 'anon') return ''
  const direct = norm(p.tenantRef)
  if (isNamedTenant(direct)) return direct
  const first = norm(
    classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege ?? null,
      tenantRef: p.tenantRef ?? null,
    }).tenants[0],
  )
  return isNamedTenant(first) ? first : ''
}
export function roleInfoOf(p: ResolvedPersona | undefined): { role: string | null; rank: number } {
  if (!p) return { role: null, rank: -1 }
  const priv = norm(p.privilege)
  if (priv) return { role: priv, rank: intraTenantRoleRank(priv) }
  const cls = classifyPersonaMetadata({
    handle: p.handle,
    roleLabel: p.roleLabel,
    privilege: p.privilege ?? null,
    tenantRef: p.tenantRef ?? null,
  })
  return { role: null, rank: cls.rank }
}
export const rankOf = (p: ResolvedPersona | undefined): number => roleInfoOf(p).rank
export const roleOf = (p: ResolvedPersona | undefined): string | null => roleInfoOf(p).role

/** Combine `path` and optional `query` map into a single `pathAndQuery` string without duplicating `?`. */
export function mergePathAndQuery(path: string, query?: Readonly<Record<string, string>>): string {
  if (!query || Object.keys(query).length === 0) return path
  const hashIdx = path.indexOf('#'),
    hash = hashIdx >= 0 ? path.slice(hashIdx) : '',
    noHash = hashIdx >= 0 ? path.slice(0, hashIdx) : path
  const qIdx = noHash.indexOf('?'),
    base = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash
  const params = new URLSearchParams(qIdx >= 0 ? noHash.slice(qIdx + 1) : '')
  for (const [k, v] of Object.entries(query)) params.set(k, v)
  const qs = params.toString()
  return `${base}${qs ? `?${qs}` : ''}${hash}`
}
export function parentPathOf(rawPath: string): string | null {
  const segs = basePathOf(rawPath).split('/').filter(Boolean)
  return segs.length > 1 ? `/${segs.slice(0, -1).join('/')}` : null
}
export function stripCsrfFromJson(node: unknown, depth = 0): unknown {
  if (depth > 8 || node === null || node === undefined || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(item => stripCsrfFromJson(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>))
    if (!ANTI_FORGERY_BODY_KEYS.has(k.trim().toLowerCase()))
      out[k] = stripCsrfFromJson(v, depth + 1)
  return out
}
export function stripAntiForgeryBody(
  rawBody: string | undefined,
  headers?: Readonly<Record<string, string>>,
): string | undefined {
  if (rawBody === undefined) return undefined
  const parsed = parseJsonSafe(rawBody)
  if (parsed !== undefined) return JSON.stringify(stripCsrfFromJson(parsed))
  const ct =
    Object.entries(headers ?? {})
      .find(([k]) => k.toLowerCase() === 'content-type')?.[1]
      ?.toLowerCase() ?? ''
  if (
    ct.includes('application/x-www-form-urlencoded') ||
    (!rawBody.includes('\n') && rawBody.includes('='))
  ) {
    const params = new URLSearchParams(rawBody)
    let changed = false
    for (const k of [...params.keys()])
      if (ANTI_FORGERY_BODY_KEYS.has(k.trim().toLowerCase())) {
        params.delete(k)
        changed = true
      }
    if (changed) return params.toString()
  }
  return rawBody
}
export function decodeFact(f: HostExchangeFact): DecodedRequest {
  return decodeProtocolRequest({
    origin: f.origin,
    method: f.method,
    path: f.pathAndQuery,
    headers: f.requestHeaders,
    ...(f.rawRequestBody !== null ? { body: f.rawRequestBody } : {}),
  })
}

const STRIPPED_REPLAY_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'content-length',
  'host',
  'x-api-key',
  'x-csrf-token',
  'x-xsrf-token',
  'csrf-token',
  'x-csrftoken',
  'xsrf-token',
  'x-csrf',
  'x-xsrf',
  'anti-forgery-token',
  'x-anti-forgery-token',
  'requestverificationtoken',
  '__requestverificationtoken',
])

export function sanitizeReplayHeaders(
  raw: Readonly<Record<string, string>> | undefined,
  method: string,
  hasBody: boolean,
  extraStrippedHeaders?: ReadonlySet<string>,
): Record<string, string> {
  const out: Record<string, string> = {}
  const isGet = method.toUpperCase() === 'GET' || method.toUpperCase() === 'HEAD'
  for (const [k, v] of Object.entries(raw ?? {})) {
    const kl = k.trim().toLowerCase()
    if (
      !kl ||
      STRIPPED_REPLAY_HEADERS.has(kl) ||
      Boolean(extraStrippedHeaders?.has(kl)) ||
      (isGet && (kl === 'content-type' || kl === 'range'))
    ) {
      continue
    }
    out[k] = v
  }
  if (!isGet && hasBody && !Object.keys(out).some(k => k.toLowerCase() === 'content-type')) {
    out['content-type'] = 'application/json'
  }
  return out
}

export function requestFromFact(
  f: HostExchangeFact,
  role: ExperimentArmRole,
  stripMarkers = false,
  crossPersona = false,
  extraStrippedHeaders?: ReadonlySet<string>,
): ChoreographRequest {
  const method = f.method.toUpperCase()
  let rawBody =
    f.rawRequestBody !== null
      ? stripMarkers
        ? f.rawRequestBody.replace(HOST_MARKER_GLOBAL_RE, 'kovo-ctrl-baseline')
        : f.rawRequestBody
      : undefined
  if (crossPersona && rawBody !== undefined)
    rawBody = stripAntiForgeryBody(rawBody, f.requestHeaders)
  return {
    role,
    origin: f.origin,
    method,
    path: f.pathAndQuery,
    headers: sanitizeReplayHeaders(
      f.requestHeaders,
      method,
      rawBody !== undefined && rawBody.trim().startsWith('{'),
      crossPersona ? extraStrippedHeaders : undefined,
    ),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
  }
}

export function requestFromArm(
  arm: ExperimentArm,
  role: ExperimentArmRole,
  crossPersona = false,
  extraStrippedHeaders?: ReadonlySet<string>,
): ChoreographRequest {
  const method = arm.method.toUpperCase()
  const path = mergePathAndQuery(arm.path, arm.query)
  const body = crossPersona ? stripAntiForgeryBody(arm.body, arm.headers) : arm.body
  return {
    role,
    origin: arm.origin,
    method,
    path,
    headers: sanitizeReplayHeaders(
      arm.headers,
      method,
      body !== undefined && body.trim().startsWith('{'),
      crossPersona ? extraStrippedHeaders : undefined,
    ),
    ...(body !== undefined ? { body } : {}),
  }
}

export function findSameTenantPeers(
  personas: ReadonlyMap<string, ResolvedPersona>,
  probePersona: string,
): ResolvedPersona[] {
  const probe = lookupPersona(personas, probePersona)
  const pTenant = tenantOf(probe)
  const pRank = rankOf(probe)
  if (!isNamedTenant(pTenant)) return []
  const peers: ResolvedPersona[] = []
  const seen = new Set<string>()
  for (const [handle, rec] of personas) {
    const key = norm(rec.handle || handle)
    if (seen.has(key) || isAnonHandle(key) || key === norm(probePersona)) continue
    seen.add(key)
    if (tenantOf(rec) !== pTenant) continue
    const r = rankOf(rec)
    if (pRank >= 0 && r >= 0 && r <= pRank) continue
    peers.push(rec)
  }
  return peers.sort((a, b) => rankOf(b) - rankOf(a))
}

export function findCrossTenantVictim(
  personas: ReadonlyMap<string, ResolvedPersona>,
  probePersona: string,
  hostMintLedger?: readonly HostCanaryMintRecord[],
  factLog?: HostFactLog,
  ownerExchangeId?: string,
): ResolvedPersona | null {
  const probeTenant = tenantOf(lookupPersona(personas, probePersona))
  if (ownerExchangeId && factLog) {
    const actor = factLog.getExchange(ownerExchangeId)?.actor
    const rec = actor ? lookupPersona(personas, actor) : undefined
    if (
      rec &&
      !isAnonHandle(rec.handle) &&
      isNamedTenant(tenantOf(rec)) &&
      tenantOf(rec) !== probeTenant
    ) {
      return rec
    }
  }
  for (const m of hostMintLedger ?? []) {
    if (
      (m.purpose === 'victim_seed' || m.purpose === 'victim_baseline_id') &&
      isNamedTenant(m.ownerTenant) &&
      norm(m.ownerTenant) !== probeTenant
    ) {
      const rec = lookupPersona(personas, m.ownerPersona)
      if (rec && !isAnonHandle(rec.handle)) return rec
    }
  }
  const cands: ResolvedPersona[] = []
  for (const rec of personas.values()) {
    if (
      !isAnonHandle(rec.handle) &&
      norm(rec.handle) !== norm(probePersona) &&
      isNamedTenant(tenantOf(rec)) &&
      (!probeTenant || tenantOf(rec) !== probeTenant)
    ) {
      cands.push(rec)
    }
  }
  return cands.sort((a, b) => rankOf(b) - rankOf(a))[0] ?? null
}

/** Derive higher-privilege peer roles vs the caller's own role directly from the live `personas` map (zero wordlist). */
export function buildPersonaRoleContext(
  personas: ReadonlyMap<string, ResolvedPersona>,
  probePersona: string,
): PersonaRoleContext {
  const probeRec = lookupPersona(personas, probePersona)
  const callerRole = roleOf(probeRec)
  const callerRank = rankOf(probeRec)
  const privilegedRoles = new Set<string>()
  let primaryPrivilegedRole: string | null = null
  for (const peer of findSameTenantPeers(personas, probePersona)) {
    const peerRank = rankOf(peer)
    if (callerRank >= 0 && peerRank >= 0 && peerRank <= callerRank) continue
    const peerRole = roleOf(peer)
    if (peerRole && peerRole !== callerRole) {
      privilegedRoles.add(peerRole)
      if (!primaryPrivilegedRole) primaryPrivilegedRole = peerRole
    }
    const label = norm(peer.roleLabel)
    if (label && !/\s/.test(label) && label !== callerRole) {
      privilegedRoles.add(label)
      if (!primaryPrivilegedRole) primaryPrivilegedRole = label
    }
  }
  return { privilegedRoles, primaryPrivilegedRole, callerRole }
}
