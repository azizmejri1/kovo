/**
 * Pure R3-05 confirmation-kernel guard for stale-privilege / revoked-credential terminal claims
 * (`stale_privilege_use`, `temporal_revocation`, `session_revocation`, `session_fixation`, or any receipt whose
 * v8 oracle family is `temporal_revocation`).
 *
 * The composite terminal gate maps these labels onto `auth_or_logic` / `v8_temporal`, so the generic own-scope
 * access guard never runs for them and an own-tenant read or write could confirm on a control that never denied
 * the unmodified credential. This guard closes that gap with four structural invariants (no route, app, or
 * tenant tables):
 *
 *   A. Control legitimacy: when every denied (401/403) terminal control used a mutated / synthetic credential,
 *      carried no credential while the terminal was authenticated, or differed from the terminal only in a
 *      URL signature query parameter, the denial says nothing about the stale privilege. A `temporal_revocation`
 *      `primaryDeniedCheck` counts as a terminal control, and a defective one always rejects.
 *   B. Credential continuity: after an in-chain revocation event, an accepted post-revocation hop by the same
 *      principal that presents a credential artifact absent from every pre-revocation exchange of that principal
 *      is a freshly regenerated session, not the revoked one.
 *   C. Own-scope impact: inside the actor's own tenant (no host-verified foreign data or foreign persisted
 *      mutation) the claim confirms only through (1) a confirmed `temporal_revocation` oracle with an in-chain 2xx
 *      revocation, a clean primary denial, and the same credential artifact on the denied and accepted surfaces,
 *      or (2) a privilege-tier elevation: the terminal authenticates with a credential minted inside the verified
 *      DAG, a clean denied control by the base credential, and a substantive protected effect.
 *   D. Readback independence: a post-chain readback that IS the terminal exchange never counts as independent
 *      persisted-impact evidence.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { stepReadsState } from '../../oracle-invariants.ts'
import { normalizeGuardPath } from '../../v8-oracle-families.ts'
import { isSignatureCarrierKey } from '../invariants/crypto-forgery.ts'
import { normalizeV8OracleInputKeys, type HydratableEntry } from '../../v8-oracle-hydrate.ts'

/** Host transcript view consumed by the guard (a `HydratableEntry` plus optional composite metadata). */
export type StalePrivilegeEntry = HydratableEntry & { cleanSession?: boolean; replayAttempt?: string }

export interface StalePrivilegeGuardParams<T extends StalePrivilegeEntry> {
  /** Normalized `terminalVulnClass`. */
  normCls: string
  /** Explicit `terminalImpact.oracleFamily` or the family resolved by the default v8 dispatcher. */
  oracleFamily?: string | null
  /** Raw `terminalImpact.oracleInput` (exchange-id references only; records are always re-read from the host transcript). */
  oracleInput?: Record<string, unknown> | null
  /** True only when the default v8 dispatcher CONFIRMED `temporal_revocation` from explicit oracle input. */
  temporalOracleConfirmed: boolean
  termEx: T | undefined
  /** Clean denied control already bound to the terminal by the composite gate (if any). */
  terminalCtrl: T | undefined
  preChainControlIds: readonly string[]
  postChainReadbackIds: readonly string[]
  /** Every exchange id cited by a receipt hop. */
  chainExchangeIds: readonly string[]
  entriesById: ReadonlyMap<string, T>
  hasForeignTenantData: boolean
  /** Host-verified persisted mutation in a tenant the attacker does not belong to. */
  foreignPersistedMutation: boolean
  /** Verified post-mutation readback selected by the composite gate (if any). */
  postMutationReadbackId?: string | null
  /** The terminal authenticated with a credential minted inside the verified upstream DAG (never a login mint). */
  termMintedCred: boolean
  isStub: boolean
  /** Host credential identity (same persona / account / capability lineage). */
  sameCred: (a: T, b: T) => boolean
}

const STALE_PRIVILEGE_CLASS_RE = /^(?:stale_privilege_use|temporal_revocation|session_revocation|session_fixation)$/
const OWN_SCOPE_CLASS_RE = /^(?:stale_privilege_use|temporal_revocation|session_revocation|session_fixation)$/
const ANON_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest|public|none|null)$/i
const SYNTH_CREDENTIAL_RE = /kovo-synth-invalid-/i
const CREDENTIAL_HEADER_RE = /^(?:(?:proxy-)?authorization|cookie|x-api-key|x-auth-token|x-access-token|x-session-token)$/i
const SESSION_COOKIE_NAME_RE = /sess|sid|auth|token|jwt|login|remember|identity/i
const REDACTED_VALUE_RE = /^(?:bearer\s+|basic\s+)?(?:<[^>]*>|\[[^\]]*\]|\*+|redacted|scrubbed)$/i
const REVOCATION_SEG_RE = /^(?:revoke|revocation|revoked|logout|log_out|log-out|signout|sign_out|sign-out|logoff|invalidate|terminate|deactivate|disable|suspend|demote|downgrade|expire)$/i
const CREDENTIAL_SEG_RE = /^(?:sessions?|tokens?|api[_-]?keys?|keys|pats?|credentials?|grants?|memberships?|members|invites?|invitations?|refresh[_-]?tokens?|roles?)$/i
const GRANT_SEG_RE = /^(?:accept|approve|grant|join|redeem|activate|enable|register|signup|sign[_-]?up|login|log[_-]?in|signin|sign[_-]?in|create|enroll|provision|assign|promote|upgrade)$/i

const isDeniedStatus = (s: number | null | undefined): boolean => s === 401 || s === 403
const is2xx = (s: number | null | undefined): boolean => typeof s === 'number' && s >= 200 && s < 300
const reads = (e: StalePrivilegeEntry): boolean => stepReadsState(e.step as Parameters<typeof stepReadsState>[0])
const pathOf = (e: StalePrivilegeEntry): string => e.step.pathAndQuery ?? e.step.route ?? ''
const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
/** Strict host chronology (timestamp, then sequence); unordered entries fail closed (never "before"). */
const isBefore = (a: StalePrivilegeEntry, b: StalePrivilegeEntry): boolean => finite(a.timestampMs) && finite(b.timestampMs) ? (a.timestampMs < b.timestampMs || (a.timestampMs === b.timestampMs && finite(a.seq) && finite(b.seq) && a.seq < b.seq)) : (finite(a.seq) && finite(b.seq) && a.seq < b.seq)
const allDeniedFor = <T extends StalePrivilegeEntry>(m: T, ids: readonly string[], byId: ReadonlyMap<string, T>, sameCred: (a: T, b: T) => boolean): boolean => {
  const mp = splitQuery(pathOf(m)).path, mm = m.step.method.toUpperCase()
  return Boolean(mp && ids.some(id => { const c = byId.get(id); return Boolean(c && c.exchangeId !== m.exchangeId && isDeniedStatus(c.step.status) && c.step.method.toUpperCase() === mm && splitQuery(pathOf(c)).path === mp && sameCred(c, m) && !controlDefect(c, m, sameCred)) }))
}

function readRecordField(input: Record<string, unknown>, field: string): string {
  for (const key of [field, `${field}ExchangeId`]) {
    const v = input[key]
    if (typeof v === 'string' && v.trim()) return v.trim()
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const o = v as Record<string, unknown>, id = typeof o.exchangeId === 'string' ? o.exchangeId : typeof o.id === 'string' ? o.id : ''
      if (id.trim()) return id.trim()
    }
  }
  return ''
}

/** Broker-mutated or synthetic credential (authMutation, `kovo-synth-invalid-*`, mutated wire provenance). */
function usesMutatedCredential(e: StalePrivilegeEntry): boolean {
  if (e.wireCredentialProvenance?.authMutated) return true
  const step = e.step as unknown as Record<string, unknown>, request = step.request as Record<string, unknown> | undefined
  if ([(e as unknown as Record<string, unknown>).authMutation, step.authMutation, request?.authMutation].some(m => m !== undefined && m !== null && m !== false)) return true
  return Object.values(e.step.requestHeaders ?? {}).some(v => typeof v === 'string' && SYNTH_CREDENTIAL_RE.test(v))
}

function hasCredentialHeader(e: StalePrivilegeEntry): boolean {
  return Object.entries(e.step.requestHeaders ?? {}).some(([k, v]) => CREDENTIAL_HEADER_RE.test(k.trim()) && typeof v === 'string' && v.trim().length > 0)
}

/** Wire-level authentication: broker provenance when present, else an attributed non-anonymous principal or credential header. */
function isAuthenticated(e: StalePrivilegeEntry): boolean {
  const wp = e.wireCredentialProvenance
  if (wp) return Boolean(wp.authenticated)
  const actor = (e.actorPersona !== undefined ? e.actorPersona : e.step.actor.handle) ?? ''
  if (e.step.actor.auth === 'none') return false
  return Boolean(actor.trim() && !ANON_RE.test(actor.trim())) || hasCredentialHeader(e) || (e.consumedCapabilities?.length ?? 0) > 0
}

function splitQuery(raw: string): { path: string; params: Array<[string, string]> } {
  const [path = '', rest = ''] = raw.split('?', 2), query = rest.split('#', 1)[0] ?? ''
  return { path: normalizeGuardPath(path), params: query ? [...new URLSearchParams(query).entries()] : [] }
}

/** Control that repeats the terminal request with only URL signature parameters altered: proves signature validation, never authorization. */
function isSignatureOnlyVariation<T extends StalePrivilegeEntry>(c: T, term: T, sameCred: (a: T, b: T) => boolean): boolean {
  if (c.step.method.toUpperCase() !== term.step.method.toUpperCase() || !sameCred(c, term)) return false
  const cq = splitQuery(pathOf(c)), tq = splitQuery(pathOf(term))
  if (!cq.path || cq.path !== tq.path) return false
  const sigOf = (ps: Array<[string, string]>) => ps.filter(([k]) => isSignatureCarrierKey(k)).map(([k, v]) => `${k.toLowerCase()}=${v}`).sort().join('&')
  const restOf = (ps: Array<[string, string]>) => ps.filter(([k]) => !isSignatureCarrierKey(k)).map(([k, v]) => `${k.toLowerCase()}=${v}`).sort().join('&')
  const cSig = sigOf(cq.params), tSig = sigOf(tq.params)
  return Boolean((cSig || tSig) && cSig !== tSig && restOf(cq.params) === restOf(tq.params))
}

export type ControlCredentialDefect = 'mutated_or_synthetic_credential' | 'unauthenticated_control' | 'url_signature_only_variation'
/** Defect that disqualifies a denied control from proving the unmodified credential was refused (null = clean); shared with `kernel/invariants/credential-provenance.ts`. */
export function controlDefect<T extends StalePrivilegeEntry>(c: T, term: T, sameCred: (a: T, b: T) => boolean): ControlCredentialDefect | null {
  if (usesMutatedCredential(c)) return 'mutated_or_synthetic_credential'
  if (isAuthenticated(term) && !isAuthenticated(c)) return 'unauthenticated_control'
  if (isSignatureOnlyVariation(c, term, sameCred)) return 'url_signature_only_variation'
  return null
}

interface CredentialComponent { readonly key: string; readonly token: string }
/** Host-observed wire credential components (auth headers, session cookies, consumed capabilities); redacted values are unobservable. */
function credentialComponents(e: StalePrivilegeEntry): CredentialComponent[] {
  const out: CredentialComponent[] = []
  for (const [rawKey, rawVal] of Object.entries(e.step.requestHeaders ?? {})) {
    const k = rawKey.trim().toLowerCase(), v = typeof rawVal === 'string' ? rawVal.trim() : ''
    if (!CREDENTIAL_HEADER_RE.test(k) || !v || REDACTED_VALUE_RE.test(v)) continue
    if (k !== 'cookie') { out.push({ key: `${k}:${v}`, token: v.replace(/^(?:bearer|basic|token)\s+/i, '') }); continue }
    for (const pair of v.split(';')) {
      const [name = '', ...val] = pair.split('='), value = val.join('=').trim()
      if (SESSION_COOKIE_NAME_RE.test(name) && value && !REDACTED_VALUE_RE.test(value)) out.push({ key: `cookie:${name.trim()}=${value}`, token: value })
    }
  }
  for (const cap of new Set(e.consumedCapabilities ?? [])) out.push({ key: `cap:${cap}`, token: '' })
  return out
}
/** Canonical credential artifact (sorted component keys); null when unobservable. */
const credentialArtifact = (e: StalePrivilegeEntry): string | null => { const keys = credentialComponents(e).map(c => c.key).sort(); return keys.length > 0 ? keys.join('|') : null }
const responseText = (e: StalePrivilegeEntry): string => typeof e.step.body === 'string' && e.step.body ? e.step.body : e.step.json !== undefined ? JSON.stringify(e.step.json) : ''

/** Structural revocation shape: a mutating 2xx whose path names a revocation verb, or a DELETE of a credential/session/membership noun. */
function isRevocationShaped(e: StalePrivilegeEntry): boolean {
  if (!is2xx(e.step.status) || reads(e)) return false
  const segs = normalizeGuardPath(pathOf(e)).split('/').filter(Boolean)
  if (segs.some(s => REVOCATION_SEG_RE.test(s))) return true
  return e.step.method.toUpperCase() === 'DELETE' && segs.slice(-3).some(s => CREDENTIAL_SEG_RE.test(s))
}
function isGrantShaped(e: StalePrivilegeEntry): boolean {
  const segs = normalizeGuardPath(pathOf(e)).split('/').filter(Boolean)
  return segs.length > 0 && !isRevocationShaped(e) && segs.some(s => GRANT_SEG_RE.test(s))
}

/**
 * Fail-closed stale-privilege / temporal-revocation terminal guard. Returns a `terminal_impact_unproven` reason, or
 * null when the class is out of scope or every applicable invariant holds.
 */
export function evaluateStalePrivilegeUseGuard<T extends StalePrivilegeEntry>(p: StalePrivilegeGuardParams<T>): string | null {
  const fam = (p.oracleFamily ?? '').trim().toLowerCase(), temporalFam = fam === 'temporal_revocation'
  if (!STALE_PRIVILEGE_CLASS_RE.test(p.normCls) && !temporalFam) return null
  const term = p.termEx; if (!term) return null
  const byId = p.entriesById, input = p.oracleInput && typeof p.oracleInput === 'object' ? normalizeV8OracleInputKeys(p.oracleInput) : {}
  const oracleEntry = (field: string): T | undefined => { const id = readRecordField(input, field); return id ? byId.get(id) : undefined }
  const rev = oracleEntry('revocationEvent'), prim = oracleEntry('primaryDeniedCheck'), sec = oracleEntry('secondarySuccess'), base = oracleEntry('preRevocationBaseline')

  // Rule A: denied terminal controls must refuse the UNMODIFIED credential of the terminal principal.
  const termPath = splitQuery(pathOf(term)).path, termMethod = term.step.method.toUpperCase()
  const sameOp = (c: T): boolean => c.step.method.toUpperCase() === termMethod && splitQuery(pathOf(c)).path === termPath
  const seen = new Set<string>(), denied: T[] = []
  for (const c of [p.terminalCtrl, prim, ...p.preChainControlIds.map(id => byId.get(id)).filter((c): c is T => Boolean(c && sameOp(c)))]) {
    if (!c || seen.has(c.exchangeId) || c.exchangeId === term.exchangeId || !isDeniedStatus(c.step.status)) continue
    seen.add(c.exchangeId); denied.push(c)
  }
  const primDefect = prim && isDeniedStatus(prim.step.status) ? controlDefect(prim, sec ?? term, p.sameCred) : null
  if (primDefect) return `terminal_impact_unproven: control_credential_mutated — temporal_revocation primaryDeniedCheck "${prim!.exchangeId}" (${primDefect}) never proves the unmodified revoked credential was refused.`
  const cleanDenied = denied.filter(c => !controlDefect(c, term, p.sameCred))
  if (denied.length > 0 && cleanDenied.length === 0) return `terminal_impact_unproven: control_credential_mutated — every denied control on the stale-privilege terminal (${denied.map(c => `${c.exchangeId}:${controlDefect(c, term, p.sameCred)}`).join(', ')}) used a mutated/synthetic credential, no credential, or a forged URL signature; none proves the unmodified credential/persona was denied.`

  // Rule B: an accepted post-revocation hop must present the credential the principal held BEFORE revocation, never a silently
  // re-authenticated one. Credentials minted inside the verified DAG after the revocation (e.g. invite redemption) carry their own
  // causal provenance and are out of scope; a derived token is accounted for when a pre-revocation minting response surfaced it.
  const cited = new Set([...p.chainExchangeIds, ...p.preChainControlIds]), chain = [...cited].map(id => byId.get(id)).filter((e): e is T => Boolean(e))
  const actorOf = (e: T): string => ((e.actorPersona !== undefined ? e.actorPersona : e.step.actor.handle) ?? '').trim()
  const revocations = [...(rev && is2xx(rev.step.status) && !reads(rev) ? [rev] : []), ...chain.filter(e => e.exchangeId !== term.exchangeId && isRevocationShaped(e))]
  const accepted = [term, ...(sec && is2xx(sec.step.status) && sec.exchangeId !== term.exchangeId ? [sec] : [])]
  for (const r of revocations) {
    const postMinted = new Set(chain.filter(e => isBefore(r, e) && !reads(e)).flatMap(e => e.emittedCapabilities ?? []))
    const preEntries = [...new Set([...chain, ...(base ? [base] : []), r])].filter(e => e === r || isBefore(e, r))
    const preCaps = new Set(preEntries.filter(e => !reads(e)).flatMap(e => e.emittedCapabilities ?? [])), mintBodies = preEntries.filter(e => !reads(e) && (e.emittedCapabilities?.length ?? 0) > 0).map(responseText)
    for (const hop of accepted) {
      if (!isBefore(r, hop) || postMinted.has(actorOf(hop)) || (hop.consumedCapabilities ?? []).some(c => postMinted.has(c))) continue
      const comps = credentialComponents(hop), preKeys = new Set(preEntries.filter(e => p.sameCred(e, hop) && !usesMutatedCredential(e)).flatMap(e => credentialComponents(e).map(c => c.key)))
      const hasPreWire = [...preKeys].some(k => !k.startsWith('cap:')), hopHasWire = comps.some(c => !c.key.startsWith('cap:'))
      if (!hasPreWire && hopHasWire && preEntries.some(e => p.sameCred(e, hop) && !usesMutatedCredential(e))) return `terminal_impact_unproven: credential_regenerated_after_revocation — post-revocation exchange "${hop.exchangeId}" introduced a wire credential absent from every pre-revocation exchange of the same principal (revocation "${r.exchangeId}").`
      if (comps.length === 0 || !hasPreWire) continue
      const fresh = comps.find(c => !preKeys.has(c.key) && !(c.key.startsWith('cap:') && preCaps.has(c.key.slice(4))) && !(c.token.length >= 8 && mintBodies.some(b => b.includes(c.token))))
      if (fresh) return `terminal_impact_unproven: credential_regenerated_after_revocation — post-revocation exchange "${hop.exchangeId}" presented a credential artifact absent from every pre-revocation exchange of the same principal (revocation "${r.exchangeId}"); a freshly re-authenticated session is not the revoked credential.`
    }
  }

  // Rule C (+ Rule D): own-scope stale-privilege claims need a verified revocation boundary or a verified privilege-tier elevation.
  if (!OWN_SCOPE_CLASS_RE.test(p.normCls) && !temporalFam) return null
  if (p.hasForeignTenantData || p.foreignPersistedMutation) return null
  const independentRb = Boolean(p.postMutationReadbackId && p.postMutationReadbackId !== term.exchangeId && byId.has(p.postMutationReadbackId))
  const effectOk = !reads(term) ? independentRb : !p.isStub
  // The accepted secondary must replay the revoked artifact: the one denied on the primary surface, or (stale-generation split) the
  // pre-revocation baseline's.
  const primArt = prim ? credentialArtifact(prim) : null, secArt = sec ? credentialArtifact(sec) : null, baseArt = base ? credentialArtifact(base) : null
  const secReplaysRevoked = !secArt || secArt === primArt || secArt === baseArt || (!primArt && !baseArt)
  const revKey = rev?.entityId?.trim() ?? '', revBound = Boolean(rev && (isRevocationShaped(rev) || (!isGrantShaped(rev) && Boolean(revKey) && (revKey === actorOf(term) || revKey === prim?.entityId?.trim() || revKey === sec?.entityId?.trim() || (term.consumedCapabilities ?? []).includes(revKey)))))
  const revocationProof = p.temporalOracleConfirmed && Boolean(rev && prim && sec) && cited.has(rev!.exchangeId) && is2xx(rev!.step.status) && !reads(rev!) && revBound
    && isDeniedStatus(prim!.step.status) && is2xx(sec!.step.status) && isBefore(rev!, prim!) && isBefore(rev!, sec!) && (!base || (is2xx(base.step.status) && isBefore(base, rev!)))
    && secReplaysRevoked && effectOk && (sec!.exchangeId === term.exchangeId || reads(sec!) || independentRb)
  if (revocationProof) return null
  const ctrl = p.terminalCtrl, ctrlActor = ctrl ? actorOf(ctrl) : '', termCap = actorOf(term)
  const capEmitters = chain.filter(e => e.exchangeId !== term.exchangeId && isBefore(e, term) && ((e.emittedCapabilities ?? []).includes(termCap) || (e.cryptoAttestations ?? []).some(a => a.derivedCapabilityId === termCap)))
  const nonSelfOwnedElevation = capEmitters.length === 0 || capEmitters.some(m => !p.sameCred(m, ctrl!) || m.consumedCapabilities?.some(c => chain.some(u => isBefore(u, m) && (u.emittedCapabilities ?? []).includes(c))) || allDeniedFor(m, p.preChainControlIds, byId, p.sameCred))
  // Elevation flip: the BASE (non-capability) principal is cleanly denied while the DAG-minted credential succeeds.
  const elevationProof = p.termMintedCred && Boolean(ctrl && cleanDenied.includes(ctrl) && ctrlActor && !ctrlActor.startsWith('cap:') && ctrlActor !== termCap) && nonSelfOwnedElevation && effectOk
  if (elevationProof) return null
  const selfRb = p.postChainReadbackIds.length > 0 && p.postChainReadbackIds.every(id => id === term.exchangeId)
  return `terminal_impact_unproven: own-tenant stale-privilege claim requires a confirmed temporal_revocation oracle (in-chain 2xx revocation, clean primary denial, same credential artifact on denied and accepted surfaces) or a verified privilege-tier elevation (DAG-minted terminal credential, clean base-credential denied control, protected effect with independent readback)${selfRb ? '; self_referential_readback — postChainReadbackExchangeIds citing the terminal exchange are not independent readback evidence' : ''}.`
}
