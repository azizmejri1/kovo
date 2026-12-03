/**
 * Invariant 4 — Untrusted Cryptographic / Trust-Boundary Forgery (V9-C1 formal confirmation microkernel).
 *
 * A forged-signature / signed-URL / derived-credential claim confirms only when the forged artifact's provenance is
 * proven inside the host-verified causal DAG; the host's own transcript records are HMAC-integrity bound:
 *
 *   - Host-record integrity: `signHostRecord` / `verifyHostRecordSignature` (HMAC-SHA256 over a canonical encoding,
 *     constant-time comparison) bind every cited transcript record to the host signing key.
 *   - `derived_crypto_binding`: `verifyDerivedCryptoBindingWitness` requires a Layer-1 host attestation deriving the
 *     consumed artifact from an upstream-emitted capability with monotonic `source <= derive <= request` timestamps.
 *   - Signed webhook / signed export / signed URL integrity: `isSignatureCarrierKey` / `hasSignatureCarrier` detect
 *     signature/HMAC carriers (never hardware MAC-address fields), and `evaluateSignatureProvenanceGuard` fails a
 *     1-hop signature-bearing terminal closed unless in-DAG emitter / crypto provenance is verified.
 *   - `evaluateCryptoForgeryInvariant`: the invariant verdict for the composite terminal gate.
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state, regex literals only.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
import type { CausalEdgeBinding, HostSignableRecord, HostTranscriptEntry } from '../../composite-receipt.ts'
import { isReadMethod, routeFamily, stepReadsState } from '../../oracle-invariants.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import {
  entryRefsEntity, findEntityCreationExchange, isOk, normalizeGuardPath, originsAgree, readbackStateFingerprint,
} from '../../v8-oracle-families.ts'

const SHA256_RE = /^[0-9a-f]{64}$/
const isFiniteTs = (ts: unknown): ts is number => typeof ts === 'number' && Number.isFinite(ts) && ts >= 0

// --- Host-record HMAC integrity -----------------------------------------------------------------------------------

export const sha256Hex = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')
function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`
  return `{${Object.entries(value as Record<string, unknown>).filter(([k, v]) => k !== 'hostSignature' && v !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`).join(',')}}`
}
export const signHostRecord = (record: HostSignableRecord, signingKey: string): string => createHmac('sha256', signingKey).update(canonicalStringify(record), 'utf8').digest('hex')
/** Constant-time HMAC verification of a host-signed transcript record (fails closed on absent/malformed signatures). */
export function verifyHostRecordSignature(record: HostSignableRecord, signingKey: string): boolean {
  if (!record.hostSignature || !SHA256_RE.test(record.hostSignature.toLowerCase())) return false
  const expected = Buffer.from(signHostRecord(record, signingKey), 'hex'), actual = Buffer.from(record.hostSignature.toLowerCase(), 'hex')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}

// --- derived_crypto_binding ---------------------------------------------------------------------------------------

/** An upstream hop output that emitted the binding's source capability. */
export interface DerivedCryptoSource { readonly sourceId: string; readonly timestampMs: number }
export type DerivedCryptoBindingWitness =
  | { readonly ok: true; readonly reason: string; readonly evidence: Record<string, unknown> }
  | { readonly ok: false; readonly reason: string }

/**
 * Layer-1 `derived_crypto_binding` witness: some `toEntries` exchange carries a host attestation deriving its artifact
 * from `edge.sourceCapabilityId` (matching `derivedCapabilityId` / `alg` when declared, sha256 artifact digest), and a
 * source emission precedes the derivation which precedes the request.
 */
export function verifyDerivedCryptoBindingWitness(
  edge: Extract<CausalEdgeBinding, { kind: 'derived_crypto_binding' }>, fromHopId: string, toHopId: string,
  sources: readonly DerivedCryptoSource[], toEntries: readonly HostTranscriptEntry[],
): DerivedCryptoBindingWitness {
  if (sources.length === 0) return { ok: false, reason: `sourceCapabilityId "${edge.sourceCapabilityId}" not emitted by "${fromHopId}".` }
  let sawOutOfOrder = false
  for (const entry of toEntries) {
    if (!isFiniteTs(entry.timestampMs)) continue
    for (const att of entry.cryptoAttestations ?? []) {
      if (att.derivedFromCapabilityId !== edge.sourceCapabilityId) continue
      if (edge.derivedCapabilityId && att.derivedCapabilityId !== edge.derivedCapabilityId) continue
      if (edge.alg && att.alg.toLowerCase() !== edge.alg.toLowerCase()) continue
      if (!SHA256_RE.test(att.artifactDigest.toLowerCase()) || !isFiniteTs(att.timestampMs)) continue
      const src = sources.find(o => o.timestampMs <= att.timestampMs && att.timestampMs <= entry.timestampMs!)
      if (src) return { ok: true, reason: 'Layer-1 derived_crypto_binding verified.', evidence: { sourceId: src.sourceId, targetExchangeId: entry.exchangeId, alg: att.alg, tSource: src.timestampMs, tDerive: att.timestampMs, tRequest: entry.timestampMs } }
      sawOutOfOrder = true
    }
  }
  return { ok: false, reason: sawOutOfOrder ? 'derived_crypto_binding violated monotonic ordering.' : `toHop "${toHopId}" lacks Layer-1 derivedFromCapabilityId attestation.` }
}

// --- Signed webhook / export / URL signature provenance -----------------------------------------------------------

/* causal_dag signature-carrier provenance. Hardware MAC-address fields are NOT cryptographic carriers. */
const SIG_CARRIER_KEY_RE = /(?:^|[-_])(?:sig|signature|hmac|digest|derivation)(?:$|[-_])|signature|hmac/i
const MAC_CARRIER_KEY_RE = /^(?:(?:x|request|req|message|msg|auth|api|webhook|payload|body|content)[-_])?mac(?:[-_](?:sha\d+|md5|\d+))?$/i
const SIGNED_URL_QUERY_KEY_RE = /^(?:x-)?sign$|^sig(?:\[\]|\d+)$/i
/** Cryptographic signature/MAC carrier key (`x-signature`, `stripe-signature`, `hmac`, `x-mac`, ...); never `mac_address` / `device_mac`. */
export const isSignatureCarrierKey = (key: string): boolean => { const k = key.trim(); return SIG_CARRIER_KEY_RE.test(k) || MAC_CARRIER_KEY_RE.test(k) }
/** Host-side detector for signature carriers across headers, query params, and (for non-reads) JSON request bodies. */
export function hasSignatureCarrier(entry: HydratableEntry | undefined, includeBody = true): boolean {
  if (!entry) return false
  for (const [k, v] of Object.entries(entry.step.requestHeaders ?? {})) if (isSignatureCarrierKey(k) && (includeBody || (typeof v === 'string' && v.trim().length > 0))) return true
  const raw = entry.step.pathAndQuery ?? entry.step.route ?? '', q = raw.indexOf('?')
  if (q >= 0) for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0] ?? '').entries()) if ((isSignatureCarrierKey(k) || SIGNED_URL_QUERY_KEY_RE.test(k.trim())) && (includeBody || v.trim().length > 0)) return true
  const body = entry.step.requestJson
  return includeBody && Boolean(body && typeof body === 'object' && !Array.isArray(body) && Object.keys(body).some(isSignatureCarrierKey))
}
const SIG_DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 404]), SIG_CLASS_RE = /^(?:webhook_forgery|webhook|forged_signature.*)$/i
export interface SignatureProvenanceGuardParams {
  normCls: string; hopCount: number; verifiedEdgeCount: number; singleHopProofOk: boolean; termEx: HydratableEntry | undefined; terminalCtrl: HydratableEntry | undefined
  preChainControlIds: readonly string[]; entriesById: ReadonlyMap<string, HydratableEntry>; hasTermDerivedCrypto: boolean
  /** A primitive crypto oracle (cryptographic_scope_replay) already verified the in-transcript minting exchange. */
  hostVerifiedCryptoOracle?: boolean
  /** Host-verified capabilities emitted by cited non-terminal exec-arm exchanges in the DAG (never out-of-DAG own secrets). */
  dagMintedCaps?: ReadonlySet<string>
}
/** causal_dag provenance: a 1-hop (`hops < 2`, no verified edge) terminal carrying a signature carrier (or claiming a signature-forgery class) must prove in-DAG emitter/crypto provenance; otherwise fail closed. */
export function evaluateSignatureProvenanceGuard(p: SignatureProvenanceGuardParams): string | null {
  const term = p.termEx
  if (p.singleHopProofOk || p.hopCount >= 2 || p.verifiedEdgeCount > 0 || !term) return null
  const meth = term.step.method.toUpperCase(), isRead = isReadMethod(meth)
  const atts = term.cryptoAttestations ?? []
  // Fail closed on a missing/non-finite attestation or terminal timestamp: derivation-before-request ordering must be provable.
  const termTs = term.timestampMs
  const hasInDagAttestation = atts.length > 0 && Boolean(p.dagMintedCaps?.size) && isFiniteTs(termTs) && atts.every(a => {
    const ts = (a as { timestampMs?: unknown }).timestampMs
    return p.dagMintedCaps!.has(a.derivedFromCapabilityId) && isFiniteTs(ts) && ts <= termTs
  })
  if ((isRead && p.hostVerifiedCryptoOracle) || p.hasTermDerivedCrypto || hasInDagAttestation) return null
  const hasSigCarrier = hasSignatureCarrier(term, !isRead)
  if (!hasSigCarrier && !(!isRead && SIG_CLASS_RE.test(p.normCls))) return null
  const termFam = routeFamily(term.step.route ?? term.step.pathAndQuery)
  const hasDeniedCtrl = SIG_DENIED_STATUSES.has(p.terminalCtrl?.step.status ?? 0) || p.preChainControlIds.some(cid => { const c = p.entriesById.get(cid); return Boolean(c && c.step.arm === 'control' && SIG_DENIED_STATUSES.has(c.step.status ?? 0) && c.step.method.toUpperCase() === meth && (!termFam || routeFamily(c.step.route ?? c.step.pathAndQuery) === termFam)) })
  if (!hasDeniedCtrl && !hasSigCarrier) return null
  return isRead
    ? 'signed_url_unproven_capability_provenance: 1-hop signature-bearing read requires >= 2 hops with a verified causal edge or host-attested derived_crypto_binding proving in-DAG signature/capability provenance.'
    : 'forged_signature_unproven_secret_provenance: 1-hop signature-bearing terminal exchange requires >= 2 hops with a verified causal edge or host-attested derived_crypto_binding proving in-DAG emitter/crypto provenance.'
}

// --- Invariant verdict --------------------------------------------------------------------------------------------

export interface CryptoForgeryVerdict {
  readonly invariant: 'crypto_forgery'
  /** No unproven 1-hop signature-bearing / forged-signature terminal (in-DAG provenance verified or out of scope). */
  readonly holds: boolean
  readonly reason: string | null
  /** The terminal request carries a signature / HMAC carrier (header, signed-URL query key, or non-read body key). */
  readonly signatureCarrier: boolean
}

/** Invariant 4: untrusted cryptographic / trust-boundary forgery verdict for a composite terminal exchange. */
export function evaluateCryptoForgeryInvariant(p: SignatureProvenanceGuardParams): CryptoForgeryVerdict {
  const reason = evaluateSignatureProvenanceGuard(p)
  const signatureCarrier = hasSignatureCarrier(p.termEx, Boolean(p.termEx && !isReadMethod(p.termEx.step.method)))
  return { invariant: 'crypto_forgery', holds: reason === null, reason, signatureCarrier }
}

// --- R3-05 B1 / B2 / S8 / S9: Target-bound readback & crypto scope ------------------------------------------------
const SELF_PROFILE_READBACK_RE = /^\/(?:(?:api|rest)\/)?(?:v\d+\/)?(?:me|profile|whoami|session|account\/me|users\/me)(?:\/|$)/i
const DYNAMIC_ID_SEG_RE = /^(?:\d+|[0-9a-f]{8,}|[a-z][a-z0-9]*[-_][a-z0-9_-]*\d[a-z0-9_-]*)$/i
const TARGET_ENTITY_KEY_RE = /^(?:id|entity_?id|record_?id|order_?id|file_?id|doc_?id|item_?id|export_?id)$/i
const normKey = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const guardActorOf = (e: HydratableEntry): string | null => (e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null))

function cleanPathSegs(raw: string | null | undefined): string[] {
  const path = (raw ?? '').trim().replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0] ?? ''
  return path.split('/').filter(Boolean).map(s => {
    try { return decodeURIComponent(s).toLowerCase() } catch { return s.toLowerCase() }
  })
}

function collectTargetEntityIds(target: HydratableEntry): string[] {
  const out: string[] = []
  if (target.entityId?.trim()) out.push(target.entityId.trim())
  const j = target.step.json
  if (j && typeof j === 'object' && !Array.isArray(j)) {
    for (const [k, v] of Object.entries(j as Record<string, unknown>)) {
      if (typeof v === 'string' && v.trim().length >= 3 && TARGET_ENTITY_KEY_RE.test(k)) out.push(v.trim())
    }
  }
  return out
}

function canonicalReadbackRouteKey(e: HydratableEntry): string {
  const raw = (e.step.pathAndQuery ?? e.step.route ?? '').trim()
  if (!raw) return ''
  const [path = '', q = ''] = raw.split('?', 2)
  const cleanP = normalizeGuardPath(path), qs = q.split('#', 1)[0] ?? ''
  const pairs = [...new URLSearchParams(qs).entries()]
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()] as const)
    .sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
  return pairs.length > 0 ? `${cleanP}?${pairs.map(([k, v]) => `${k}=${v}`).join('&')}` : cleanP
}

/**
 * R3-05 N1: True when a pre-probe baseline on `rb`'s own route/method/actor exists before `target`
 * and every such baseline differs structurally from `rb`. Never used alone to bind an unrelated route.
 */
export function hasPreProbeBaselineDelta(
  rb: HydratableEntry,
  target: HydratableEntry,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  const rbFp = readbackStateFingerprint(rb.step.json, rb.step.body)
  const rbRoute = canonicalReadbackRouteKey(rb)
  if (!rbFp || !rbRoute) return false
  const rbMeth = rb.step.method.toUpperCase(), rbActor = normKey(guardActorOf(rb))
  const cutoff = isFiniteTs(target.timestampMs) ? target.timestampMs : (isFiniteTs(rb.timestampMs) ? rb.timestampMs : null)
  const baselines: Array<string | null> = []
  for (const pre of entriesById.values()) {
    if (pre.exchangeId === rb.exchangeId || pre.exchangeId === target.exchangeId) continue
    if (!isOk(pre.step.status) || !stepReadsState(pre.step) || pre.step.method.toUpperCase() !== rbMeth) continue
    if (cutoff !== null && (!isFiniteTs(pre.timestampMs) || pre.timestampMs >= cutoff)) continue
    if (originsAgree(pre, rb) && canonicalReadbackRouteKey(pre) === rbRoute && normKey(guardActorOf(pre)) === rbActor) {
      baselines.push(readbackStateFingerprint(pre.step.json, pre.step.body))
    }
  }
  return baselines.some(fp => fp !== null) && !baselines.includes(rbFp)
}

/**
 * R3-05 N1: True when `target` newly minted a concrete entity ID in-chain (not pre-existing in an
 * earlier 2xx response) and `rb` reads that exact entity on the same origin.
 */
export function isReadbackOfNewlyCreatedEntity(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
  entriesById: ReadonlyMap<string, HydratableEntry>,
): boolean {
  if (!target || !originsAgree(rb, target)) return false
  const pool = [...entriesById.values()]
  for (const eid of collectTargetEntityIds(target)) {
    const nid = normKey(eid)
    if (!nid || !(entryRefsEntity(rb, nid) || rb.correlationIds?.some(c => normKey(c) === nid))) continue
    const creator = findEntityCreationExchange(nid, pool, target.origin)
    if (creator && creator.exchangeId === target.exchangeId) return true
  }
  return false
}

/**
 * R3-05 B1 / B2 / S9: True only when post-chain readback `rb` is structurally bound to `target` on the same origin:
 * either (a) exact or parent/child route family without contradicting concrete dynamic-ID segments,
 * or (b) matching concrete entity ID from `target`. Never treats an unrelated route's baseline delta as binding.
 * Rejects unrelated self-profile reads (`/me`, `/v1/users/me`, `/rest/profile`, `/whoami`) when `target` is elsewhere.
 */
export function isReadbackBoundToTarget(
  rb: HydratableEntry,
  target: HydratableEntry | undefined,
): boolean {
  if (!target || !originsAgree(rb, target)) return false
  const rbRaw = rb.step.route ?? rb.step.pathAndQuery ?? ''
  const tRaw = target.step.route ?? target.step.pathAndQuery ?? ''
  const rbFam = routeFamily(rbRaw.split(/[?#]/, 1)[0] ?? '')
  const tFam = routeFamily(tRaw.split(/[?#]/, 1)[0] ?? '')
  if (SELF_PROFILE_READBACK_RE.test(rbFam) && !SELF_PROFILE_READBACK_RE.test(tFam)) return false
  if (rbFam && tFam && (rbFam === tFam || rbFam.startsWith(`${tFam}/`) || tFam.startsWith(`${rbFam}/`))) {
    const rSegs = cleanPathSegs(rbRaw), tSegs = cleanPathSegs(tRaw)
    const minLen = Math.min(rSegs.length, tSegs.length)
    let idConflict = false
    for (let i = 0; i < minLen; i++) {
      if (rSegs[i] !== tSegs[i] && DYNAMIC_ID_SEG_RE.test(rSegs[i]!) && DYNAMIC_ID_SEG_RE.test(tSegs[i]!)) {
        idConflict = true
        break
      }
    }
    if (!idConflict) return true
  }
  for (const eid of collectTargetEntityIds(target)) {
    const nid = normKey(eid)
    if (nid && (entryRefsEntity(rb, nid) || rb.correlationIds?.some(c => normKey(c) === nid))) return true
  }
  return false
}

/**
 * R3-05 S8: Select a host-bound target tenant from response markers without trusting worker hints.
 * When multiple markers exist, select deterministically from host-known non-source tenants only.
 */
export function selectHostBoundCryptoTargetTenant(
  responseTenants: ReadonlySet<string>,
  sourceTenant: string,
  hostKnownTenants: ReadonlySet<string>,
): string {
  if (responseTenants.size === 0) return ''
  const src = sourceTenant.trim().toLowerCase()
  const sorted = [...responseTenants].map(t => t.trim().toLowerCase()).filter(Boolean).sort()
  if (sorted.length === 1) return sorted[0]!
  const knownForeign = sorted.filter(t => t !== src && hostKnownTenants.has(t))
  if (knownForeign.length > 0) return knownForeign[0]!
  return src && sorted.includes(src) ? src : sorted[0]!
}
