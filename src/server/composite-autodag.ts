/**
 * Host-Derived Causal Graph (Auto-DAG) & Normalized Control-Target Matcher.
 *
 * Delegates backwards causal DAG compilation and ancestor-cap rewiring to
 * `causal-proof-compiler.ts`, and provides strict canonical dynamic-ID control matching.
 */
import type { CompositeProofReceipt, HostTranscriptEntry } from './composite-receipt.ts'
import type { HostFactLog } from './host-fact-log.ts'
import { compileCausalChainFromTranscript, isDynamicResourceIdSegment } from './causal-proof-compiler.ts'
import { extractTenantMarkers, originsAgree } from './v8-oracle-families.ts'
import { canonicalNonAuthQuery, cleanExactPath, collectServerMintedEntityIds, entryMatchesEntity, isPreCreationNonexistenceControl } from './v8-oracle-hydrate.ts'

export { isDynamicResourceIdSegment }

/**
 * Given a parsed `CompositeProofReceipt` and the host-authoritative `HostFactLog`,
 * deterministically rewire mis-anchored ancestor-cap `value_binding` edges and derive missing
 * `value_binding`, `derived_crypto_binding`, and valid mutating `state_transition_binding` edges.
 */
export function augmentCompositeReceiptWithAutoDag(
  receipt: CompositeProofReceipt,
  factLog: HostFactLog,
): ReturnType<typeof compileCausalChainFromTranscript> {
  return compileCausalChainFromTranscript(receipt, factLog)
}

function splitCleanPathSegments(rawPath: string | null | undefined): string[] {
  const pathOnly = (rawPath ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '')
  return pathOnly.split('/').filter(Boolean).map(seg => {
    let decoded = seg
    if (seg.includes('%')) {
      try { decoded = decodeURIComponent(seg) } catch { decoded = seg }
    }
    return decoded.toLowerCase()
  })
}

/**
 * Match two request paths under strict canonical dynamic-ID normalization:
 * - Same non-empty segment count, at least one identical static segment.
 * - Every segment either matches literally OR both sides at that slot are dynamic resource IDs
 *   (preserving matching file extensions if present). Static route nouns never wildcard-match.
 */
export function matchesNormalizedCtrlPath(
  controlRawPath: string | null | undefined,
  refRawPath: string | null | undefined,
): boolean {
  const cSegs = splitCleanPathSegments(controlRawPath)
  const rSegs = splitCleanPathSegments(refRawPath)
  if (cSegs.length === 0 || cSegs.length !== rSegs.length) return false
  let staticMatches = 0
  let dynamicMatches = 0
  for (let i = 0; i < cSegs.length; i++) {
    const cs = cSegs[i]!
    const rs = rSegs[i]!
    if (cs === rs) {
      if (!isDynamicResourceIdSegment(cs)) staticMatches += 1
      continue
    }
    const cExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(cs)
    const rExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(rs)
    if (cExt && rExt) {
      if (cExt[2]!.toLowerCase() !== rExt[2]!.toLowerCase()) return false
      if (isDynamicResourceIdSegment(cExt[1]!) && isDynamicResourceIdSegment(rExt[1]!)) {
        dynamicMatches += 1
        continue
      }
      return false
    }
    if (isDynamicResourceIdSegment(cs) && isDynamicResourceIdSegment(rs)) {
      dynamicMatches += 1
      continue
    }
    return false
  }
  return staticMatches >= 1 && dynamicMatches >= 1
}

export interface ControlTargetBindingContext {
  /** True ONLY when an explicit (non-auto-inferred) verified causal edge enters the terminal hop. */
  hasExplicitVerifiedTermEdge: boolean
  /** Host-signed transcript entries used to verify positive same-owner readback for sibling dynamic IDs. */
  entriesById: ReadonlyMap<string, HostTranscriptEntry>
  /** Attacker starting tenants (never credited as foreign owner). */
  attackerTenants: ReadonlySet<string>
}

const is2xxStatus = (st: number | null | undefined): boolean => typeof st === 'number' && st >= 200 && st < 300

function extractDifferingDynamicIds(controlRawPath: string, refRawPath: string): string[] {
  const cSegs = splitCleanPathSegments(controlRawPath)
  const rSegs = splitCleanPathSegments(refRawPath)
  if (cSegs.length === 0 || cSegs.length !== rSegs.length) return []
  const ids: string[] = []
  for (let i = 0; i < cSegs.length; i++) {
    const cs = cSegs[i]!, rs = rSegs[i]!
    if (cs === rs) continue
    const cExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(cs)
    const rExt = /^([^./]+)(\.[a-z0-9]{1,8})$/i.exec(rs)
    if (cExt && rExt && isDynamicResourceIdSegment(cExt[1]!) && isDynamicResourceIdSegment(rExt[1]!)) {
      ids.push(cExt[1]!)
    } else if (isDynamicResourceIdSegment(cs) && isDynamicResourceIdSegment(rs)) {
      ids.push(cs)
    }
  }
  return ids
}

function collectJsonLeavesForId(node: unknown, targetLower: string, depth = 0): boolean {
  if (depth > 5 || node == null) return false
  if (typeof node === 'string') return node.trim().toLowerCase() === targetLower
  if (typeof node === 'number') return String(node) === targetLower
  if (Array.isArray(node)) return node.slice(0, 64).some(x => collectJsonLeavesForId(x, targetLower, depth + 1))
  if (typeof node === 'object') {
    return Object.values(node as Record<string, unknown>).some(v => collectJsonLeavesForId(v, targetLower, depth + 1))
  }
  return false
}

function hasPositiveSameOwnerReadback(
  ctrl: HostTranscriptEntry,
  ref: HostTranscriptEntry,
  ctrlDynamicIds: readonly string[],
  ctx: ControlTargetBindingContext,
): boolean {
  const refOwners = new Set<string>(
    [...extractTenantMarkers(ref.step.json, ref.step.body)].filter(t => !ctx.attackerTenants.has(t)),
  )
  if (refOwners.size === 0) return false
  const candidateIds = new Set<string>(ctrlDynamicIds.map(id => id.trim().toLowerCase()).filter(Boolean))
  if (ctrl.entityId?.trim()) candidateIds.add(ctrl.entityId.trim().toLowerCase())
  if (candidateIds.size === 0) return false

  for (const entry of ctx.entriesById.values()) {
    if (entry.exchangeId === ctrl.exchangeId || entry.exchangeId === ref.exchangeId) continue
    if (!is2xxStatus(entry.step.status)) continue
    const entryOwners = extractTenantMarkers(entry.step.json, entry.step.body)
    if (entryOwners.size === 0 || ![...entryOwners].some(t => refOwners.has(t))) continue
    for (const cid of candidateIds) {
      if (entryMatchesEntity(entry, cid) || collectJsonLeavesForId(entry.step.json, cid)) {
        return true
      }
    }
  }
  return false
}

/**
 * R4-H-5 Authoritative terminal control-target binding primitive.
 *
 * Requires the denied control to target the SAME host-derived object as `ref`:
 *  1. Exact canonical path match (with entityId agreement when host-derived), OR
 *  2. Same host-derived `entityId` across matching normalized route shapes (non-404), OR
 *  3. Sibling dynamic-ID path ONLY when an EXPLICIT (non-auto-inferred) verified causal edge
 *     enters the terminal hop AND a host-signed 2xx readback positively binds the control's
 *     object to the SAME foreign owner/tenant as `ref`.
 *
 * Never accepts merely a sibling dynamic ID of the same route shape (honest per-object RBAC:
 * own object 200 + foreign object 403), and auto-inferred edges never unlock sibling matching.
 */
export function matchesBoundTerminalControl(
  control: HostTranscriptEntry,
  ref: HostTranscriptEntry,
  ctx: ControlTargetBindingContext,
): boolean {
  const cRaw = control.step.pathAndQuery ?? control.step.route ?? ''
  const rRaw = ref.step.pathAndQuery ?? ref.step.route ?? ''
  if (!originsAgree(control, ref)) return false // D2=B: cross-origin or one-sided-origin controls never bind the terminal target
  if (control.step.method.toUpperCase() !== ref.step.method.toUpperCase()) return false
  if (canonicalNonAuthQuery(cRaw) !== canonicalNonAuthQuery(rRaw) && !bindsAcrossEphemeralQuery(control, ref, cRaw, rRaw, ctx)) return false

  const hostEid = ref.entityId?.trim() ?? ''
  const ctrlEid = control.entityId?.trim() ?? ''
  const exactPath = Boolean(cleanExactPath(cRaw) && cleanExactPath(cRaw) === cleanExactPath(rRaw))
  if (exactPath) {
    if (hostEid && ctrlEid && ctrlEid.toLowerCase() !== hostEid.toLowerCase()) return false
    if (control.step.status === 404 && hostEid && !entryMatchesEntity(control, hostEid)) return false
    if (isPreCreationNonexistenceControl(control, hostEid || ctrlEid, ctx.entriesById.values())) return false // R4-H-5: a 404 before the in-chain creation of its entity proves nonexistence, not denial
    return true
  }

  if (control.step.status === 404 || !matchesNormalizedCtrlPath(cRaw, rRaw)) return false
  if (hostEid && ctrlEid && ctrlEid.toLowerCase() === hostEid.toLowerCase()) return true
  if (!ctx.hasExplicitVerifiedTermEdge) return false
  const dynIds = extractDifferingDynamicIds(cRaw, rRaw)
  return hasPositiveSameOwnerReadback(control, ref, dynIds, ctx)
}

/** Tenant / owner / principal / privilege query keys: a control-vs-terminal difference on these always re-scopes the request. */
const SCOPE_QUERY_KEY_RE = /tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain|user|member|principal|role|perm|scope|acl/i
/** Server-minted ephemeral handle keys (job / task / run / ticket / request / batch / export / download / cursor handles). */
const EPHEMERAL_HANDLE_KEY_RE = /(?:job|task|run|handle|ticket|nonce|request|batch|export|download|upload|cursor|attempt|operation)(?:ids?)?$/
const FOREIGN_SCOPED_PATH_RE = /(?:^|\/)(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)\/([^/]+)\/[^/]+/

function nonAuthQueryPairs(raw: string): Array<[string, string]> {
  const q = raw.indexOf('?'); if (q < 0) return []
  const out: Array<[string, string]> = []
  for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0]!).entries()) {
    const lk = k.trim().toLowerCase()
    if (lk && canonicalNonAuthQuery(`?${encodeURIComponent(lk)}=x`) !== '') out.push([lk, v.trim()]) // auth/signature keys are already excluded from control binding
  }
  return out
}

/**
 * R4-H-5 ephemeral query-param control binding. A clean 401/403 control on the EXACT same origin + method + path
 * binds a terminal whose query differs ONLY by terminal-only server-minted ephemeral handles (job/ticket/run IDs),
 * provided the path itself already scopes a foreign (non-attacker) tenant AND a resource beneath it. Fail-closed:
 * any control-side query key must match the terminal exactly, and tenant/owner/principal/privilege keys or values
 * naming a host-known tenant never qualify — so `?orgId=<a>` vs `?orgId=<b>` or an added `?tenant=` stays `query_mismatch`.
 */
export function bindsAcrossEphemeralQuery(control: HostTranscriptEntry, ref: HostTranscriptEntry, cRaw: string, rRaw: string, ctx: ControlTargetBindingContext): boolean {
  if (control.step.status !== 401 && control.step.status !== 403) return false
  const cp = cleanExactPath(cRaw)
  if (!cp || cp !== cleanExactPath(rRaw) || ctx.attackerTenants.size === 0) return false
  const scoped = FOREIGN_SCOPED_PATH_RE.exec(cp)
  let slug = scoped?.[1] ?? ''
  try { slug = decodeURIComponent(slug) } catch { /* keep raw */ }
  slug = slug.trim().toLowerCase()
  const attacker = new Set([...ctx.attackerTenants].map(t => t.trim().toLowerCase()))
  if (!slug || attacker.has(slug)) return false
  const cPairs = nonAuthQueryPairs(cRaw), rPairs = nonAuthQueryPairs(rRaw)
  const valuesOf = (pairs: Array<[string, string]>, k: string): string => pairs.filter(([pk]) => pk === k).map(([, v]) => v).sort().join('\u0000')
  for (const k of new Set(cPairs.map(([pk]) => pk))) if (valuesOf(cPairs, k) !== valuesOf(rPairs, k)) return false
  const extra = rPairs.filter(([k]) => !cPairs.some(([ck]) => ck === k))
  if (extra.length === 0) return false
  const entries = [...ctx.entriesById.values()], minted = collectServerMintedEntityIds(entries)
  const knownTenants = new Set<string>([...attacker, slug])
  for (const e of entries) {
    for (const t of [e.actorTenant, e.step.actor.tenant]) if (t?.trim()) knownTenants.add(t.trim().toLowerCase())
    const m = FOREIGN_SCOPED_PATH_RE.exec(cleanExactPath(e.step.pathAndQuery ?? e.step.route ?? ''))
    if (m?.[1]) knownTenants.add(m[1].toLowerCase())
  }
  for (const t of extractTenantMarkers(ref.step.json, ref.step.body)) knownTenants.add(t.trim().toLowerCase())
  return extra.every(([k, v]) => {
    const nk = k.replace(/[^a-z0-9]/g, ''), nv = v.toLowerCase()
    if (!nv || SCOPE_QUERY_KEY_RE.test(nk) || knownTenants.has(nv)) return false
    return minted.has(nv) || (EPHEMERAL_HANDLE_KEY_RE.test(nk) && nv.length >= 6 && isDynamicResourceIdSegment(nv))
  })
}

/** R4-H-5/R4-H-6 diagnostic: compact summary of why candidate denied controls failed to bind the terminal target. */
export const summarizeCtrlRejectReasons = (reasons: readonly string[]): string => (reasons.length > 0 ? `rejected=[${reasons.slice(0, 3).join('; ')}]` : '')

export const MIXED_DUAL_MUTATION_READBACK_HINT = "terminal_impact_unproven: mixed_dual_tenant_mutation_requires_readback — a state-mutating terminal (POST/PUT/PATCH/DELETE) by a multi-tenant persona holding mixed admin/member standing is only a bare 2xx intermediate acknowledgement; cite postChainReadbackExchangeIds with a host-verified post-mutation readback proving the durable cross-tenant effect (ownership/authorization state change or unlocked downstream foreign-tenant access) backed by a clean denied control on the target/downstream resource, or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"

/**
 * R4-H-5/R4-H-6 universal persisted-readback invariant: a mixed dual-tenant actor's state-mutating terminal under any
 * cross-tenant / access-control class requires a host-verified post-mutation readback, regardless of whether the
 * receipt declares `oracleFamily: 'dual_tenant_abac'`. Returns the rejection hint, or null when the invariant holds.
 */
export function evaluateMixedDualMutationReadbackGuard(p: { termEx: HostTranscriptEntry | undefined; isMixedDualActor: boolean; isCrossTenantCls: boolean; contract: string | null; hasPostMutation: boolean }): string | null {
  if (!p.termEx || !p.isMixedDualActor || p.hasPostMutation) return null
  if (!/^(?:POST|PUT|PATCH|DELETE)$/i.test(p.termEx.step.method.trim())) return null
  return p.isCrossTenantCls || p.contract === 'access_control' ? MIXED_DUAL_MUTATION_READBACK_HINT : null
}
