/**
 * Host-Derived Causal Graph (Auto-DAG) & Normalized Control-Target Matcher.
 *
 * Delegates backwards causal DAG compilation and ancestor-cap rewiring to
 * `causal-proof-compiler.ts`, and provides strict canonical dynamic-ID control matching.
 */
import type { CompositeProofReceipt, HostTranscriptEntry } from './composite-receipt.ts'
import type { HostFactLog } from './host-fact-log.ts'
import { compileCausalChainFromTranscript, extractEntryTenantMarkers, isDynamicResourceIdSegment, parsePersonaPrivilegeProfile } from './causal-proof-compiler.ts'
import { parseRoleMemberships, stepReadsState } from './oracle-invariants.ts'
import { isZeroDeltaPostMutationReadback } from './kernel/invariants/state-witness.ts'; import { extractTenantMarkers, originsAgree } from './v8-oracle-families.ts'
import { canonicalNonAuthQuery, cleanExactPath, collectServerMintedEntityIds, entryMatchesEntity, extractHostTargetMarkers, isPreCreationNonexistenceControl } from './v8-oracle-hydrate.ts'
import { bindsSignedDownloadEphemeralControl, collectDeniedResourceControlTargets, isCredentialIssuanceSegments, resolveRoleMutationAnchor, withDeniedControlRetryHint } from './kernel/support/conversion-guards.ts'
import { nextActionHeadersAgree } from './core/http/next-flight.ts'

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
  /** R4-H-5: optional host-attested tenant slug aliases (`lowercaseSlug -> canonicalTenantId`). */
  tenantAliases?: Readonly<Record<string, string>>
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
  if (!nextActionHeadersAgree(control.step.requestHeaders, ref.step.requestHeaders)) return false // K2: Next.js Server Action selector must match exactly across control and terminal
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

/** Tenant / owner / principal / privilege / resource-selector query keys: a control-vs-terminal difference on these always re-scopes the request. */
const SCOPE_QUERY_KEY_RE = /tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain|user|member|principal|role|perm|scope|acl|project|namespace|env|admin|priv|subject|actor|grant|entitlement|file|path|resource|entity|object|record|doc|target|bucket|repo|folder/i
/** Anchored allowlist of server-minted ephemeral handle keys (job / task / run / ticket / request / batch / export / download / cursor handles). */
const EPHEMERAL_HANDLE_KEY_RE = /^(?:job|task|run|handle|ticket|nonce|request|batch|export|download|upload|cursor|attempt|operation)(?:ids?)?$/
const TENANT_SCOPE_SEG_RE = /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
const SELF_OR_GENERIC_TENANT_SLUG_RE = /^(?:me|self|mine|my|current|default|public|shared|all|any|global|system|internal|none|null|undefined|active|primary)$/
const NON_ALIAS_TENANT_TOKEN_RE = /^(?:__proto__|constructor|prototype|tostring|tolocalestring|valueof|hasownproperty|isprototypeof|propertyisenumerable|__(?:define|lookup)[gs]etter__|admin|owner|root|api|v\d{1,3}|tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
/**
 * R4-H-5: host-attested tenant slug aliases (`lowercaseSlug -> canonicalTenantId`) parsed from persona labels of the form
 * `role [...; slug=<slug>; ...] (<tenantId>)` and merged with explicit host aliases. Fail-closed: null-prototype map; prototype-
 * sensitive or generic tokens, self-aliases, slugs that are themselves an attested tenant ID, and any slug attested to two
 * different tenants are dropped, so an unattested or conflicted slug is never canonicalized.
 */
export function deriveHostTenantAliases(labels?: Readonly<Record<string, string>> | null, explicit?: Readonly<Record<string, string>> | null, knownTenants?: Iterable<string> | null): Readonly<Record<string, string>> | undefined {
  const out = Object.create(null) as Record<string, string>, conflicted = new Set<string>(), tenantIds = new Set<string>()
  const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : ''), unusable = (t: string): boolean => !/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(t) || SELF_OR_GENERIC_TENANT_SLUG_RE.test(t) || NON_ALIAS_TENANT_TOKEN_RE.test(t)
  const add = (rawSlug: unknown, rawTenant: unknown): void => {
    const s = norm(rawSlug), t = norm(rawTenant)
    if (!s || !t || s === t || conflicted.has(s) || unusable(s) || unusable(t)) return
    if (Object.hasOwn(out, s) && out[s] !== t) { conflicted.add(s); delete out[s] } else out[s] = t
  }
  for (const kt of knownTenants ?? []) { const n = norm(kt); if (n) tenantIds.add(n) }
  for (const label of Object.values(labels ?? {})) {
    if (typeof label !== 'string') continue
    for (const seg of label.split('|')) {
      for (const m of parseRoleMemberships(seg)) if (m.tenant) tenantIds.add(norm(m.tenant))
      for (const m of seg.matchAll(/\[([^\]]*)\]\s*\(\s*([^()\s]+)\s*\)/g)) {
        const slugs = [...new Set(m[1]!.split(/[;,]/).map(a => /^slug\s*=\s*(.+)$/i.exec(a.trim())?.[1]).filter((x): x is string => Boolean(x)).map(norm))]
        if (slugs.length > 1) { for (const s of slugs) { conflicted.add(s); delete out[s] } } else if (slugs.length === 1) add(slugs[0], m[2])
      }
    }
  }
  const attestedTenants = new Set(tenantIds)
  for (const [s, t] of Object.entries(explicit ?? {})) add(s, t)
  const allKeys = new Set(Object.keys(out)), allVals = new Set(Object.values(out))
  for (const t of allVals) tenantIds.add(t)
  for (const s of Object.keys(out)) if (tenantIds.has(s) || (allKeys.has(out[s]!) && !attestedTenants.has(out[s]!))) delete out[s] // drop canonical-ID collisions, alias chains, and cycles
  return Object.keys(out).length > 0 ? out : undefined
}
/** R4-H-5: canonicalize a lowercase tenant marker through a {@link deriveHostTenantAliases} map (own keys only). */
export const canonicalTenantOf = (t: string, aliases?: Readonly<Record<string, string>>): string => (aliases && Object.hasOwn(aliases, t) ? aliases[t]! : t)
const PATH_TRAVERSAL_OR_MATRIX_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c/i
const MISSING_PARAM_ERROR_RE = /\b(?:missing[_\s-]?(?:required[_\s-]?)?(?:query[_\s-]?)?param(?:eter)?|required[_\s-]?(?:query[_\s-]?)?param(?:eter)?|param(?:eter)?\s+[a-z0-9_.-]+\s+(?:is\s+)?required)\b/i
const CTRL_REASON_SECRET_RE = /\b(?:bearer|basic|token|apikey)\s+[a-z0-9._~+/=-]+|\?[^\s,;)\]]+|(?:authorization|cookie|x-api-key|secret|password|token|sig(?:nature)?)\s*[:=]\s*[^\s,;)\]]+/gi
const MIXED_DUAL_EXEMPT_CONTRACT_RE = /^(?:injection_or_redirect|oob|browser|v8_economic)$/

function nonAuthQueryPairs(raw: string): Array<[string, string, string]> | null {
  const q = raw.indexOf('?'); if (q < 0) return []
  const out: Array<[string, string, string]> = []
  for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0]!).entries()) {
    const tk = k.trim(), lk = tk.toLowerCase(); if (!lk) return null // malformed empty query key fails closed
    if (canonicalNonAuthQuery(`?${encodeURIComponent(lk)}=x`) !== '') out.push([lk, tk, v.trim()])
  }
  return out
}

function extractScopedForeignPathInfo(rawPath: string, attacker: ReadonlySet<string>, aliases?: Readonly<Record<string, string>>): { slugs: string[]; hasConcreteResourceId: boolean } | null {
  const pathPart = rawPath.split(/[?#]/, 1)[0] ?? ''
  if (!pathPart || PATH_TRAVERSAL_OR_MATRIX_RE.test(pathPart)) return null
  const segs = splitCleanPathSegments(pathPart), slugs: string[] = []
  let lastTenantIdx = -1
  for (let i = 0; i < segs.length - 1; i++) {
    if (!TENANT_SCOPE_SEG_RE.test(segs[i]!)) continue
    const slug = segs[i + 1]!, canonSlug = canonicalTenantOf(slug, aliases)
    if (!slug || slug.includes('/') || slug === '.' || slug === '..' || attacker.has(slug) || attacker.has(canonSlug) || SELF_OR_GENERIC_TENANT_SLUG_RE.test(slug)) return null
    slugs.push(slug); lastTenantIdx = i + 1
  }
  if (slugs.length === 0 || lastTenantIdx >= segs.length - 1) return null
  return { slugs, hasConcreteResourceId: segs.slice(lastTenantIdx + 1).some(s => isDynamicResourceIdSegment(s)) }
}

/**
 * R4-H-5 ephemeral query-param control binding. A clean 401/403 control on the EXACT same origin + method + path
 * binds a terminal whose query differs ONLY by terminal-only server-minted ephemeral handles (job/ticket/run IDs),
 * provided the path itself scopes a foreign (non-attacker) tenant AND pins a concrete dynamic resource ID beneath it.
 * R3-05 #31: otherwise delegates to {@link bindsSignedDownloadEphemeralControl} (foreign-tenant signed download with
 * omitted/placeholder ephemeral handle/signature keys, or a bare-path denial; non-ephemeral scope keys must match).
 */
export function bindsAcrossEphemeralQuery(control: HostTranscriptEntry, ref: HostTranscriptEntry, cRaw: string, rRaw: string, ctx: ControlTargetBindingContext): boolean {
  if ((control.step.status !== 401 && control.step.status !== 403) || isMissingParamDenial(control)) return false
  const cp = cleanExactPath(cRaw); if (!cp || cp !== cleanExactPath(rRaw) || ctx.attackerTenants.size === 0) return false
  const attacker = new Set([...ctx.attackerTenants].map(t => canonicalTenantOf(t.trim().toLowerCase(), ctx.tenantAliases)).filter(Boolean))
  const scoped = extractScopedForeignPathInfo(cRaw, attacker, ctx.tenantAliases), cPairs = nonAuthQueryPairs(cRaw), rPairs = nonAuthQueryPairs(rRaw); if (!cPairs || !rPairs) return false
  const entries = [...ctx.entriesById.values()], minted = collectServerMintedEntityIds(entries.filter(e => e.exchangeId !== ref.exchangeId && e.exchangeId !== control.exchangeId))
  const knownTenants = new Set<string>([...attacker, ...(scoped?.slugs ?? []), ...Object.keys(ctx.tenantAliases ?? {}), ...Object.values(ctx.tenantAliases ?? {})])
  for (const e of entries) {
    for (const t of [e.actorTenant, e.step.actor.tenant]) if (t?.trim()) knownTenants.add(t.trim().toLowerCase())
    if (e.actorRoleLabel) for (const m of parseRoleMemberships(e.actorRoleLabel)) if (m.tenant) knownTenants.add(m.tenant.toLowerCase())
    for (const t of extractTenantMarkers(e.step.json, e.step.body)) knownTenants.add(t.trim().toLowerCase())
    const segs = splitCleanPathSegments(e.step.pathAndQuery ?? e.step.route ?? '')
    for (let i = 0; i < segs.length - 1; i++) if (TENANT_SCOPE_SEG_RE.test(segs[i]!) && segs[i + 1]) knownTenants.add(segs[i + 1]!)
  }
  const bindsPathScopedHandles = (): boolean => {
    const exactValsOf = (pairs: Array<[string, string, string]>, lk: string): Array<[string, string]> => pairs.filter(([pk]) => pk === lk).map(([, tk, v]) => [tk, v] as [string, string]).sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
    const cKeySet = new Set(cPairs.map(([pk]) => pk))
    for (const lk of cKeySet) {
      const cv = exactValsOf(cPairs, lk), rv = exactValsOf(rPairs, lk)
      if (cv.length !== rv.length || cv.some(([ck, val], i) => ck !== rv[i]![0] || val !== rv[i]![1])) return false
    }
    const extra = rPairs.filter(([lk]) => !cKeySet.has(lk)); if (extra.length === 0 || new Set(extra.map(([lk]) => lk)).size !== extra.length) return false
    return extra.every(([lk, , v]) => { const nk = lk.replace(/[^a-z0-9]/g, ''), nv = v.toLowerCase(); return Boolean(nv) && !SCOPE_QUERY_KEY_RE.test(nk) && !knownTenants.has(nv) && !knownTenants.has(canonicalTenantOf(nv, ctx.tenantAliases)) && EPHEMERAL_HANDLE_KEY_RE.test(nk) && (minted.has(nv) || (nv.length >= 6 && isDynamicResourceIdSegment(nv))) })
  }
  return (Boolean(scoped?.hasConcreteResourceId) && bindsPathScopedHandles()) || bindsSignedDownloadEphemeralControl({ cRaw, rRaw, attackerTenants: attacker, canonTenant: t => canonicalTenantOf(t, ctx.tenantAliases), knownTenants, mintedIds: minted, pathScopesForeignTenant: Boolean(scoped), isOpaqueId: isDynamicResourceIdSegment })
}

/** R4-H-5/R4-H-6 diagnostic: compact, secret-scrubbed summary of why candidate denied controls failed to bind the terminal target. */
export function summarizeCtrlRejectReasons(reasons: readonly string[]): string {
  if (reasons.length === 0) return ''
  const clean = reasons.slice(0, 3).map(r => r.replace(/[\r\n]+/g, ' ').replace(CTRL_REASON_SECRET_RE, '[redacted]').trim().slice(0, 120)).filter(Boolean)
  return clean.length > 0 ? `rejected=[${clean.join('; ')}]` : ''
}

export const MIXED_DUAL_MUTATION_READBACK_HINT = "terminal_impact_unproven: mixed_dual_tenant_mutation_requires_readback — a state-mutating terminal (POST/PUT/PATCH/DELETE) by a multi-tenant persona holding mixed admin/member standing is only a bare 2xx intermediate acknowledgement; cite postChainReadbackExchangeIds with a host-verified post-mutation readback proving the durable cross-tenant effect (ownership/authorization state change or unlocked downstream foreign-tenant access) backed by a clean denied control on the target/downstream resource, or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"

export interface MixedDualReadbackAuditContext {
  postRbCandidateIds: readonly string[]; entriesById: ReadonlyMap<string, HostTranscriptEntry>; preChainControlIds: readonly string[]
  attackerTenants: ReadonlySet<string>; knownTenants: ReadonlySet<string>; mintedIds: ReadonlySet<string>; ctrlCtx: ControlTargetBindingContext; tenantAliases?: Readonly<Record<string, string>>
  terminalCtrl?: HostTranscriptEntry; hasEntryBody: (e: HostTranscriptEntry) => boolean; isStubEntry: (e: HostTranscriptEntry) => boolean
  probeActorOf: (e: HostTranscriptEntry) => string | null; roleOf: (e: HostTranscriptEntry) => string | null; sameCred: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  alias: { canonKey: (h: string | null | undefined) => string | null; handlesOf: (h: string | null | undefined) => string[]; sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean; labelOf: (a: string | null | undefined, rl?: string | null) => string | null }
}

const isFiniteNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isStrictlyAfter = (later: HostTranscriptEntry, earlier: HostTranscriptEntry): boolean => {
  const hasSeq = isFiniteNum(later.seq) && isFiniteNum(earlier.seq), hasTs = isFiniteNum(later.timestampMs) && isFiniteNum(earlier.timestampMs)
  if (hasSeq && later.seq! <= earlier.seq!) return false
  return hasTs ? (later.timestampMs! > earlier.timestampMs! || (later.timestampMs === earlier.timestampMs && hasSeq && later.seq! > earlier.seq!)) : (hasSeq && later.seq! > earlier.seq!)
}

function resolveCanonicalMixedDualProfile(termEx: HostTranscriptEntry, ctx: MixedDualReadbackAuditContext) {
  const actor = ctx.probeActorOf(termEx), key = ctx.alias.canonKey(actor), labelParts = new Set<string>(), structured: Array<{ role: string; tenant: string }> = []
  const baseLabel = ctx.alias.labelOf(actor, termEx.actorRoleLabel); if (baseLabel?.trim()) labelParts.add(baseLabel.trim())
  if (key) for (const e of ctx.entriesById.values()) {
    if (ctx.alias.canonKey(ctx.probeActorOf(e)) !== key) continue
    if (e.actorRoleLabel?.trim()) labelParts.add(e.actorRoleLabel.trim())
    const rawA = e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
    if (rawA && !rawA.startsWith('cap:')) {
      const er = (e.actorPrivilege ?? e.step.actor.role ?? '').trim().toLowerCase(), et = (e.actorTenant ?? e.step.actor.tenant ?? '').trim().toLowerCase()
      if (er && et && !structured.some(x => x.role === er && x.tenant === et)) structured.push({ role: er, tenant: et })
    }
  }
  const mergedBase = [...labelParts].join('; '), existing = mergedBase ? parsePersonaPrivilegeProfile(actor, null, mergedBase).allTenants : new Set<string>()
  const extra = structured.filter(p => !existing.has(p.tenant)).map(p => `${p.role}@${p.tenant}`)
  const effLabel = extra.length > 0 ? (mergedBase ? `${mergedBase}; ${extra.join(', ')}` : extra.join(', ')) : (mergedBase || null)
  const prof = parsePersonaPrivilegeProfile(actor, ctx.roleOf(termEx), effLabel)
  const anyForbid = Boolean(actor && ctx.alias.handlesOf(actor).some(h => h !== actor && parsePersonaPrivilegeProfile(h, ctx.roleOf(termEx), effLabel).alwaysForbidden))
  return (prof.alwaysForbidden || !anyForbid) ? prof : { ...prof, alwaysForbidden: true, isMixedDual: false }
}

function concreteResourceIdsOf(e: HostTranscriptEntry, tenantSet: ReadonlySet<string>): Set<string> {
  const out = new Set<string>(), eid = e.entityId?.trim().toLowerCase(); if (eid && !tenantSet.has(eid)) out.add(eid)
  const segs = splitCleanPathSegments(e.step.pathAndQuery ?? e.step.route ?? '')
  for (let i = 0; i < segs.length; i++) if (!(i > 0 && TENANT_SCOPE_SEG_RE.test(segs[i - 1]!)) && isDynamicResourceIdSegment(segs[i]!) && !tenantSet.has(segs[i]!)) out.add(segs[i]!)
  return out
}

function hasHostVerifiedMixedDualReadback(termEx: HostTranscriptEntry, adminTenants: ReadonlySet<string>, allActorTenants: ReadonlySet<string>, isCrossTenantCls: boolean, ctx: MixedDualReadbackAuditContext): boolean {
  const known = new Set<string>([...ctx.knownTenants, ...ctx.attackerTenants, ...allActorTenants]), idTenantSet = new Set<string>([...known, ...Object.keys(ctx.tenantAliases ?? {})])
  const markersOf = (e: HostTranscriptEntry) => extractHostTargetMarkers(e, known, x => extractEntryTenantMarkers(x, known), ctx.mintedIds, ctx.tenantAliases)
  const termForeign = new Set([...markersOf(termEx)].filter(t => !adminTenants.has(t))), termIds = concreteResourceIdsOf(termEx, idTenantSet)
  const termCleanPath = cleanExactPath(termEx.step.pathAndQuery ?? termEx.step.route ?? ''), preSet = new Set(ctx.preChainControlIds)
  const ctrlPool = [...new Set([...ctx.preChainControlIds, ...(ctx.terminalCtrl ? [ctx.terminalCtrl.exchangeId] : [])])].map(id => ctx.entriesById.get(id)).filter((c): c is HostTranscriptEntry => Boolean(c))

  for (const id of ctx.postRbCandidateIds) {
    if (preSet.has(id) || id === termEx.exchangeId) continue
    const rb = ctx.entriesById.get(id)
    if (!rb || !is2xxStatus(rb.step.status) || !stepReadsState({ method: rb.step.method.trim(), requestJson: rb.step.requestJson })) continue
    if (!originsAgree(rb, termEx) || !isStrictlyAfter(rb, termEx) || !ctx.hasEntryBody(rb) || ctx.isStubEntry(rb) || isZeroDeltaPostMutationReadback(rb, termEx, ctx.entriesById)) continue
    const rbMarkers = markersOf(rb), rbNonAdmin = [...rbMarkers].filter(t => !adminTenants.has(t))
    if (rbNonAdmin.length === 0 || (isCrossTenantCls && ctx.attackerTenants.size > 0 && [...rbMarkers].every(t => ctx.attackerTenants.has(t)))) continue
    const sameTargetTenant = termForeign.size === 0 || rbNonAdmin.some(t => termForeign.has(t))
    const rbCleanPath = cleanExactPath(rb.step.pathAndQuery ?? rb.step.route ?? '')
    const sharesTree = Boolean(termCleanPath && rbCleanPath && (termCleanPath === rbCleanPath || termCleanPath.startsWith(`${rbCleanPath}/`) || rbCleanPath.startsWith(`${termCleanPath}/`)) && rbCleanPath.split('/').filter(Boolean).length >= 2)
    const rbIds = concreteResourceIdsOf(rb, known)
    const sharesResource = termIds.size > 0 ? [...termIds].some(tid => rbIds.has(tid) || collectJsonLeavesForId(rb.step.json, tid)) : sharesTree
    if (sameTargetTenant && sharesResource) return true
    if ((ctx.sameCred(rb, termEx) || ctx.alias.sameAccount(rb, termEx)) && ctrlPool.some(c =>
      c.exchangeId !== rb.exchangeId && c.exchangeId !== termEx.exchangeId && (c.step.arm === 'control' || c.replayAttempt === 'ablation_control') &&
      (c.step.status === 401 || c.step.status === 403 || c.step.status === 404) && isStrictlyAfter(rb, c) &&
      (c.exchangeId === ctx.terminalCtrl?.exchangeId || ctx.sameCred(c, rb) || ctx.sameCred(c, termEx)) && matchesBoundTerminalControl(c, rb, ctx.ctrlCtx),
    )) return true
  }
  return false
}

/** R4-H-5/R4-H-6 universal persisted-readback invariant for mixed dual-tenant state-mutating terminals. */
export function evaluateMixedDualMutationReadbackGuard(p: {
  termEx: HostTranscriptEntry | undefined; isMixedDualActor: boolean; isCrossTenantCls: boolean; contract: string | null; hasPostMutation: boolean; readbackCheck?: MixedDualReadbackAuditContext
}): string | null {
  if (!p.termEx || stepReadsState({ method: p.termEx.step.method.trim(), requestJson: p.termEx.step.requestJson })) return null
  if (!p.isCrossTenantCls && (p.contract === null || MIXED_DUAL_EXEMPT_CONTRACT_RE.test(p.contract))) return null
  if (p.readbackCheck) {
    const prof = resolveCanonicalMixedDualProfile(p.termEx, p.readbackCheck)
    if (!p.isMixedDualActor && !prof.isMixedDual) return null
    return hasHostVerifiedMixedDualReadback(p.termEx, prof.adminTenants, prof.allTenants, p.isCrossTenantCls, p.readbackCheck) ? null : MIXED_DUAL_MUTATION_READBACK_HINT
  }
  return p.isMixedDualActor && !p.hasPostMutation ? MIXED_DUAL_MUTATION_READBACK_HINT : null
}
const IDENTITY_COLLECTION_SEG_RE = /^(?:users?|members?|memberships?|roles?|permissions?|groups?|teams?)$/, ACCOUNT_SCOPE_SEG_RE = /^accounts?$/, IDENTITY_SUFFIX_SEG_RE = /^(?:roles?|permissions?|memberships?|members?|privileges?|entitlements?|groups?|scopes?|grants?)$/, IDENTITY_NON_ID_SEG_RE = /^(?:invites?|invitations?|search|bulk|batch|import|export|login|logout|register|signup|password|reset|verify|new|count)$/, ROLE_COLL_LAST_RE = /^(?:memberships?|roles?|permissions?|entitlements?|grants?)$/, SELF_PRONOUN_SEG_RE = /^(?:me|my|self|myself|whoami|current|current[_-]?user|currentuser|userinfo)$/, SELF_NOUN_SEG_RE = /^(?:session|sessions|profile|account|user)$/, ROUTE_PREFIX_SEG_RE = /^(?:api|v\d{1,3}(?:\.\d{1,3})?|auth|oauth2?|rest|scim)$/, HEALTH_LAST_SEG_RE = /^_?(?:health|healthz|healthcheck|ready|readyz|readiness|live|livez|liveness|status|ping|version|metrics|heartbeat|docs|api-docs|swagger|swagger-ui|openapi|redoc|jwks|robots|favicon|info|uptime|alive|about|build|manifest|sitemap|spec|schema)$/, HEALTH_ANY_SEG_RE = /^_?(?:health|healthz|healthcheck|readyz|livez|metrics|\.well-known|api-docs|swagger(?:-ui)?|openapi|redoc)$/, ROLE_MINT_CLASS_RE = /^(?:privilege_escalation|bfla|authz_escalation|broken_access_control|auth_bypass|authentication_bypass|authz_bypass|authorization_bypass|access_control_bypass|rbac_bypass|role_escalation)$/, ANON_ACT_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest|public|none)$/i, FMT_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/
export const ROLE_MUTATION_PROTECTED_EFFECT_HINT = 'role_mutation_requires_protected_effect: mutating a user/role/membership record verified only via self-profile readback (/me, /users/:id) is an intermediate privilege mint — chain a downstream hop or post-chain readback using the elevated session on a distinct privileged endpoint (with a pre-escalation 401/403 control on that endpoint).'
/** Canonical lowercase path segments: scheme/authority/query/hash stripped, percent-decoded (<= 3 rounds, fail-closed on over-encoding/NUL/root-escape), `\` -> `/`, matrix params and `.` dropped, `..` resolved. */ export function canonicalPathSegments(rawPath: string | null | undefined): string[] | null { let p = (rawPath ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0]!; for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(p); i++) { try { p = decodeURIComponent(p) } catch { return null } } if (/%[0-9a-f]{2}/i.test(p) || p.includes('\0')) return null; const out: string[] = []; for (const seg of p.replace(/\\/g, '/').toLowerCase().split('/')) { const s = seg.split(';', 1)[0]!.trim(); if (!s || s === '.') continue; if (s === '..') { if (out.length === 0) return null; out.pop() } else out.push(s) } return out }
const stripExt = (s: string): string => s.replace(FMT_EXT_RE, ''), parsedJsonOf = (e: HostTranscriptEntry): unknown => { if (e.step.json !== undefined) return e.step.json; const t = typeof e.step.body === 'string' ? e.step.body.trim() : ''; if (t && /^[\[{]/.test(t)) { try { return JSON.parse(t) } catch { return undefined } } return undefined }, isTrivialBody = (e: HostTranscriptEntry): boolean => { const j = parsedJsonOf(e), raw = (typeof e.step.body === 'string' ? e.step.body : '').trim(); if (j === undefined) return !raw || /^(?:ok|true|success|accepted|done|null|\{\}|\[\])$/i.test(raw); if (j === null || typeof j !== 'object') return typeof j !== 'string' || !j.trim() || /^(?:ok|true|success|accepted|done)$/i.test(j.trim()); if (Array.isArray(j)) return j.length === 0; const obj = j as Record<string, unknown>, ks = Object.keys(obj); return ks.length === 0 || obj.ok === false || obj.success === false || typeof obj.error === 'string' || ks.every(k => /^(?:ok|success|status|message|result)$/i.test(k) && (typeof obj[k] === 'boolean' || /^(?:ok|true|success|accepted|done)$/i.test(String(obj[k] ?? '').trim()))) }, isAuthEntry = (e: HostTranscriptEntry, p: RoleMutationProtectedEffectContext): boolean => { if (p.isAuthenticated) return p.isAuthenticated(e); const raw = (e.actorPersona !== undefined ? e.actorPersona : e.step.actor.handle)?.trim() ?? ''; return Boolean(raw) && !ANON_ACT_RE.test(raw) && ((e.step.actor.auth as string | undefined) !== 'none' || raw.startsWith('cap:')) }, segsOf = (e: HostTranscriptEntry): string[] | null => canonicalPathSegments(e.step.pathAndQuery ?? e.step.route), isSelfIdentityPath = (segs: readonly string[]): boolean => { const ns = segs.map(stripExt), core = ns.filter(s => !ROUTE_PREFIX_SEG_RE.test(s)); return core.length === 0 || ns.some(s => SELF_PRONOUN_SEG_RE.test(s)) || core.every(s => SELF_NOUN_SEG_RE.test(s)) }, isSelfOrHealthPath = (segs: readonly string[]): boolean => { const ns = segs.map(stripExt); return isSelfIdentityPath(segs) || ns.some(s => HEALTH_ANY_SEG_RE.test(s)) || HEALTH_LAST_SEG_RE.test(ns[ns.length - 1] ?? '') }, targetsSameIdentityRecord = (segs: readonly string[], rec: { base: string; id: string }): boolean => { const joined = segs.join('/'); if (joined === rec.base || joined.startsWith(`${rec.base}/`)) return true; if (!rec.id) return identityRecordOf(segs) !== null || ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1] ?? '')); return identityRecordOf(segs)?.id === rec.id || segs.some((s, i) => i + 1 < segs.length && (IDENTITY_COLLECTION_SEG_RE.test(s) || ACCOUNT_SCOPE_SEG_RE.test(s)) && stripExt(segs[i + 1]!) === rec.id) }, responseTextOf = (e: HostTranscriptEntry): string => (e.step.json !== undefined ? JSON.stringify(e.step.json) : (typeof e.step.body === 'string' ? e.step.body : '')), isMissingParamDenial = (e: HostTranscriptEntry): boolean => MISSING_PARAM_ERROR_RE.test(responseTextOf(e)), endpointKeyOf = (e: HostTranscriptEntry, segs: readonly string[]): string => `${e.step.method.trim().toUpperCase()} /${segs.join('/')}?${canonicalNonAuthQuery(e.step.pathAndQuery ?? e.step.route ?? '')}`
/** Identity record (`base` path through the record ID, plus the ID) addressed by canonical segments, or null for non-identity routes. */ export function identityRecordOf(segs: readonly string[]): { base: string; id: string } | null { for (let i = 0; i + 1 < segs.length; i++) { const noun = segs[i]!, id = stripExt(segs[i + 1]!), rest = segs.slice(i + 2), isColl = IDENTITY_COLLECTION_SEG_RE.test(noun), isGrp = /^(?:groups?|teams?)$/.test(noun); if ((!isColl && !ACCOUNT_SCOPE_SEG_RE.test(noun)) || !id || IDENTITY_COLLECTION_SEG_RE.test(id) || IDENTITY_SUFFIX_SEG_RE.test(id) || IDENTITY_NON_ID_SEG_RE.test(id)) continue; if ((isColl && (!isGrp || rest.length > 0) && rest.length === 0) || (rest.length <= 2 && IDENTITY_SUFFIX_SEG_RE.test(stripExt(rest[0] ?? '')))) return { base: segs.slice(0, i + 2).join('/'), id } } return null }
export interface RoleMutationProtectedEffectContext { termEx: HostTranscriptEntry | undefined; normCls: string; contract: string | null; postRbIds: readonly string[]; preChainControlIds: readonly string[]; chainExchangeIds: readonly string[]; entriesById: ReadonlyMap<string, HostTranscriptEntry>; hasEntryBody: (e: HostTranscriptEntry) => boolean; isStubEntry: (e: HostTranscriptEntry) => boolean; sameActor: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean; isAuthenticated?: (e: HostTranscriptEntry) => boolean }
const isSelfLinkedRecord = (actorEx: HostTranscriptEntry, recId: string, allEntries: readonly HostTranscriptEntry[], p: RoleMutationProtectedEffectContext): boolean => Boolean(recId) && (SELF_PRONOUN_SEG_RE.test(recId) || [actorEx.actorPersona, actorEx.step.actor.handle].some(h => h?.trim().toLowerCase() === recId) || allEntries.some(e => { const segs = segsOf(e); return Boolean(segs) && is2xxStatus(e.step.status) && isSelfIdentityPath(segs!) && isAuthEntry(e, p) && p.sameActor(e, actorEx) && collectJsonLeavesForId(parsedJsonOf(e), recId) })), isProtectedEffectExercise = (rb: HostTranscriptEntry | undefined, t: HostTranscriptEntry, rec: { base: string; id: string }, ctrlPool: readonly HostTranscriptEntry[], allEntries: readonly HostTranscriptEntry[], preSet: ReadonlySet<string>, p: RoleMutationProtectedEffectContext): boolean => { const segs = rb ? segsOf(rb) : null; if (!rb || !segs || rb.exchangeId === t.exchangeId || preSet.has(rb.exchangeId) || rb.step.arm === 'control' || rb.replayAttempt === 'ablation_control' || /^(?:HEAD|OPTIONS)$/i.test(rb.step.method.trim()) || !is2xxStatus(rb.step.status) || !isStrictlyAfter(rb, t) || !originsAgree(rb, t) || !isAuthEntry(rb, p) || !(isAuthEntry(t, p) ? p.sameActor(rb, t) : isSelfLinkedRecord(rb, rec.id, allEntries, p)) || !p.hasEntryBody(rb) || p.isStubEntry(rb) || isTrivialBody(rb) || isZeroDeltaPostMutationReadback(rb, t, p.entriesById) || isSelfOrHealthPath(segs) || isCredentialIssuanceSegments(segs) || targetsSameIdentityRecord(segs, rec)) return false; const key = endpointKeyOf(rb, segs); return ctrlPool.some(c => { const cSegs = segsOf(c); return Boolean(cSegs) && c.exchangeId !== rb.exchangeId && c.exchangeId !== t.exchangeId && (c.step.status === 401 || c.step.status === 403) && (c.step.arm === 'control' || c.replayAttempt === 'ablation_control') && c.cleanSession !== false && isStrictlyAfter(t, c) && originsAgree(c, rb) && originsAgree(c, t) && !isMissingParamDenial(c) && endpointKeyOf(c, cSegs!) === key && isAuthEntry(c, p) && p.sameActor(c, rb) }) }, observedReadKey = (e: HostTranscriptEntry, recId: string): string | null => { const segs = segsOf(e); return segs && is2xxStatus(e.step.status) && stepReadsState(e.step) && identityRecordOf(segs)?.id === recId ? endpointKeyOf(e, segs) : null }, isIndependentlyObservedThirdPartyMutation = (t: HostTranscriptEntry, recId: string, pool: readonly HostTranscriptEntry[], allEntries: readonly HostTranscriptEntry[], p: RoleMutationProtectedEffectContext): boolean => Boolean(recId) && !isSelfLinkedRecord(t, recId, allEntries, p) && pool.some(rb => { const key = observedReadKey(rb, recId); return Boolean(key) && isStrictlyAfter(rb, t) && originsAgree(rb, t) && isAuthEntry(rb, p) && !p.sameActor(rb, t) && p.hasEntryBody(rb) && !p.isStubEntry(rb) && !isTrivialBody(rb) && !isZeroDeltaPostMutationReadback(rb, t, p.entriesById) && pool.some(bl => bl.exchangeId !== rb.exchangeId && (bl.step.arm === 'control' || bl.replayAttempt === 'ablation_control') && isStrictlyAfter(t, bl) && originsAgree(bl, rb) && isAuthEntry(bl, p) && p.sameActor(bl, rb) && observedReadKey(bl, recId) === key && responseTextOf(bl) !== responseTextOf(rb)) })
/** R4-H-5/R4-H-6 universal role-mint invariant: a state-mutating access-control terminal (or upstream role-mutation ancestor followed only by credential issuance/listing at the terminal) on a user/member/role/membership identity record is an intermediate privilege mint — it confirms only with a host-verified {@link isProtectedEffectExercise} in `postChainReadbackExchangeIds` or an independently observed third-party mutation. */ export function evaluateRoleMutationProtectedEffectGuard(p: RoleMutationProtectedEffectContext): string | null { const t = p.termEx; if (!t || (!ROLE_MINT_CLASS_RE.test(p.normCls.trim().toLowerCase()) && p.contract !== 'access_control')) return null; const classify = (e: HostTranscriptEntry): { base: string; id: string } | null => { if (stepReadsState({ method: e.step.method.trim(), requestJson: e.step.requestJson })) return null; const raw = e.step.pathAndQuery ?? e.step.route, segs = canonicalPathSegments(raw) ?? splitCleanPathSegments(raw); return identityRecordOf(segs) ?? (segs.length > 0 && (ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1]!)) || isSelfIdentityPath(segs) || (segs.length >= 2 && /^(?:groups?|teams?)$/.test(segs[segs.length - 2]!) && /^(?:users?|members?)$/.test(stripExt(segs[segs.length - 1]!)))) ? { base: segs.join('/'), id: '' } : null) }; const chainEntries = [...new Set(p.chainExchangeIds)].map(id => p.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)), anchor = resolveRoleMutationAnchor({ termEx: t, chainEntries, segsOf, classifyRoleMutation: classify, isStrictlyAfter, is2xx: is2xxStatus, isNonProtectedDownstream: (s, r) => isCredentialIssuanceSegments(s) || isSelfOrHealthPath(s) || targetsSameIdentityRecord(s, r) }); if (!anchor) return null; const { mutEx: m, rec, includeTermInHint } = anchor, preSet = new Set(p.preChainControlIds), ctrlPool = [...new Set([...p.chainExchangeIds, ...p.preChainControlIds])].map(id => p.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)), pool = [...new Set([...p.chainExchangeIds, ...p.preChainControlIds, ...p.postRbIds])].map(id => p.entriesById.get(id)).filter((e): e is HostTranscriptEntry => Boolean(e)), allEntries = [...p.entriesById.values()]; return isIndependentlyObservedThirdPartyMutation(m, rec.id, pool, allEntries, p) || p.postRbIds.some(id => isProtectedEffectExercise(p.entriesById.get(id), m, rec, ctrlPool, allEntries, preSet, p)) ? null : withDeniedControlRetryHint(ROLE_MUTATION_PROTECTED_EFFECT_HINT, collectDeniedResourceControlTargets({ citedReadbacks: [...(includeTermInHint ? [t] : []), ...p.postRbIds.map(id => p.entriesById.get(id))], controlPool: ctrlPool, segsOf, isEligibleControl: (c, cSegs) => c.exchangeId !== m.exchangeId && c.exchangeId !== t.exchangeId && isStrictlyAfter(m, c) && originsAgree(c, m) && !isMissingParamDenial(c) && isAuthEntry(c, p) && (!isAuthEntry(m, p) || p.sameActor(c, m)) && !isSelfOrHealthPath(cSegs) && !targetsSameIdentityRecord(cSegs, rec) })) } // R3-05 #31: credential/token/key/session mints (at post-readback or terminal hop) never count as the protected effect; the hint names an already-denied non-credential control to re-exercise
