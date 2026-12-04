/**
 * V11-M6a K4 Identity Binding Witness oracle (`identity_binding`, mechanism `selector_free_self_read`).
 *
 * Covers dual-principal session confusion, OAuth `state`/account-linking hijack, invite/workspace-join binding and
 * derived-token binding defects. Pure, synchronous, fail-closed: zero I/O, zero wall clock / randomness, zero
 * module-level mutable state.
 *
 * Confirms only when ALL hold on the host-built `EvidenceFactGraph`:
 *   1. credential `C` (the self-read credential) is explicitly attacker-provenanced: the claim declares the attacker
 *      as owner AND no non-attacker exchange ever carries or receives any `C` atom (no victim session reuse);
 *   2. binding flow `F` runs under exactly `C` as the attacker, is a binding/linking/OAuth/invite-shaped 2xx/3xx op,
 *      and strictly precedes the self-read;
 *   3. the self-read `R` under `C` is selector-free: no query/fragment, no decoded selector args, no templated or
 *      id-shaped path segment, only allowlisted headers, and zero victim identifier / canary anywhere in the request;
 *   4. `R` returns host-minted canary `c`, minted exactly once by a distinct named victim via a 2xx write carrying `c`;
 *   5. `c` is never echoed by a non-victim request, never seen by anon / third parties, never seen by the attacker
 *      before `F`;
 *   6. zero-consent: no non-attacker principal (victim or third party) performed ANY consent / invite / accept /
 *      link / share / grant-shaped exchange anywhere in the graph.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import { detectShareOrGrantSignals, hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'

export interface IdentityBindingClaim {
  /** Host-minted victim canary `c`. */
  readonly canary: string
  readonly attackerPrincipal: string
  readonly victimPrincipal: string
  /** Host-declared owner of the self-read credential `C`; must be the attacker (missing => fail closed). */
  readonly credentialOwner: string
  /** Binding / linking / OAuth / invite flow `F` executed under `C`. */
  readonly bindingExchangeId: string
  /** Selector-free self-read `R` under `C` (e.g. `/me`, `/session`). */
  readonly selfReadExchangeId: string
  /** Extra host-known victim identifiers (user id, email, handle) that must never appear in `R`. */
  readonly victimIdentifiers?: readonly string[]
}
export interface IdentityBindingInput { readonly graph: EvidenceFactGraph; readonly claim: IdentityBindingClaim }
export interface IdentityBindingVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'identity_binding'
  readonly mechanism: 'selector_free_self_read'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly attacker: string | null; readonly victim: string | null
    readonly bindingExchangeId: string | null; readonly selfReadExchangeId: string | null; readonly bindingOperationKey: string | null
  }
}

const MIN_CANARY_LEN = 12, MIN_ATOM_LEN = 8, STRONG_ATOM_LEN = 12, MIN_IDENT_LEN = 4, MAX_IDENT_LEN = 128, MAX_DEPTH = 6, MAX_ITEMS = 64
const CRED_HDRS: readonly string[] = ['authorization', 'cookie', 'x-api-key', 'x-auth-token']
const SELF_READ_HDRS: ReadonlySet<string> = new Set((
  'host content-length content-type accept accept-encoding accept-language connection user-agent date cache-control pragma '
  + 'authorization cookie x-api-key x-auth-token origin referer x-requested-with x-csrf-token x-xsrf-token if-none-match if-modified-since'
).split(' '))
const IDENT_KEYS: ReadonlySet<string> = new Set('id uid sub email username login handle slug userid accountid memberid'.split(' '))
const CONSENT_RE = /(?:invit|accept|approv|consent|grant|share|collaborat|member|delegat|link|connect|authori[sz]|join|transfer|imperson|act-?as|redeem)/
const BINDING_RE = /(?:link|connect|oauth|callback|invit|accept|join|bind|sso|saml|oidc|merge|associat|claim|consent|authori[sz]|identit|redeem|token)/
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'POST'])

type Ctx = { attacker?: string | null; victim?: string | null; f?: FactExchange; r?: FactExchange }

const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const isRec = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
const keyNorm = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
/** Id-shaped path segment: >= 2 digits, a digit plus `_`/`-`, or >= 20 chars (e.g. `u_8f3a`, `12345`, opaque slugs). */
const isIdSegment = (s: string): boolean => {
  const digits = s.replace(/\D+/g, '').length
  return digits >= 2 || (digits === 1 && /[_-]/.test(s)) || s.length >= 20
}
const pathOnly = (ex: FactExchange): string => (ex.pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase()
function serialize(v: unknown): string {
  if (v === undefined) return ''
  try { return JSON.stringify(v) ?? '' } catch { return '' }
}
const responseText = (ex: FactExchange): string => `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}\n${serialize(ex.responseHeaders)}`
const sawCanary = (ex: FactExchange, c: string): boolean => `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}`.includes(c)

/** Credential atoms of an exchange: bearer/api-key tokens and individual cookie values (>= 8 chars). */
function credAtoms(ex: FactExchange): string[] {
  const out: string[] = []
  for (const h of CRED_HDRS) {
    const v = ex.requestHeaders[h]
    if (typeof v !== 'string' || !v.trim()) continue
    const parts = h === 'cookie' ? v.split(';').map(p => p.slice(p.indexOf('=') + 1)) : [v.trim().split(/\s+/).pop() ?? '']
    for (const p of parts) if (p.trim().length >= MIN_ATOM_LEN) out.push(p.trim())
  }
  return out
}
const credKey = (ex: FactExchange): string => CRED_HDRS.map(h => ex.requestHeaders[h] ?? '').join('\u0000')
/** Every surface of an exchange that could carry or deliver a credential atom (request headers + full response). */
const credSurface = (ex: FactExchange): string => `${serialize(ex.requestHeaders)}\n${responseText(ex)}`

/** Victim identifier tokens: canary, handle, claim identifiers, victim object ids and id-keyed leaves. */
function victimIdentifiers(graph: EvidenceFactGraph, victim: string, c: string, extra: readonly string[], objectId: string | null): Set<string> {
  const out = new Set<string>([c, victim, ...(objectId ? [objectId] : [])])
  for (const x of extra) if (typeof x === 'string') out.add(x.trim())
  const walk = (node: unknown, key: string, depth: number): void => {
    if (depth > MAX_DEPTH || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') {
      const k = keyNorm(key)
      if (IDENT_KEYS.has(k) || k.endsWith('id')) out.add(String(node).trim())
      return
    }
    if (Array.isArray(node)) { for (const x of node.slice(0, MAX_ITEMS)) walk(x, key, depth + 1); return }
    if (isRec(node)) for (const [k, v] of Object.entries(node)) walk(v, k, depth + 1)
  }
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== victim) continue
    for (const oid of ex.objectIds) out.add(oid)
    walk(ex.responseJson, '', 0); walk(ex.requestJson, '', 0)
  }
  return new Set([...out].filter(t => t.length >= MIN_IDENT_LEN && t.length <= MAX_IDENT_LEN))
}

/** Consent/invite/accept/link/share/grant-shaped exchange (path, opId, or share/grant payload signals). */
const isConsentShaped = (ex: FactExchange): boolean =>
  CONSENT_RE.test(pathOnly(ex)) || CONSENT_RE.test(ex.opId.toLowerCase()) || detectShareOrGrantSignals(ex, false).length > 0

/** Selector-free self-read guard; returns a rejection code or null. */
function selectorViolation(r: FactExchange, idents: ReadonlySet<string>): string | null {
  if (r.pathAndQuery.includes('?') || r.pathAndQuery.includes('#')) return 'selector_query'
  const sel = selectorValues(r)
  if (sel === null) return 'selector_undecodable'
  if (sel.length > 0) return 'selector_args'
  const literal = r.pathAndQuery.split(/[?#]/, 1)[0] ?? ''
  if (r.pathTemplate !== literal || literal.split('/').filter(Boolean).some(isIdSegment)) return 'selector_path_param'
  if (Object.keys(r.requestHeaders).some(h => !SELF_READ_HDRS.has(h))) return 'selector_header'
  if (r.transport === 'rest' && ((r.requestBody ?? '').trim() !== '' || (r.requestJson !== undefined && r.requestJson !== null))) {
    return 'selector_body'
  }
  for (const t of idents) if (hasReflectionInRequest(r, t)) return 'selector_victim_identifier'
  return null
}

function verdict(ok: boolean, rejectedBy: string | null, reason: string, ctx: Ctx = {}): IdentityBindingVerdict {
  return Object.freeze({
    confirmed: ok, oracleId: 'identity_binding', mechanism: 'selector_free_self_read',
    transport: ctx.r?.transport ?? 'unknown', rejectedBy, reason,
    evidence: Object.freeze({
      attacker: ctx.attacker ?? null, victim: ctx.victim ?? null, bindingExchangeId: ctx.f?.exchangeId ?? null,
      selfReadExchangeId: ctx.r?.exchangeId ?? null, bindingOperationKey: ctx.f?.operationKey ?? null,
    }),
  })
}
const reject = (stage: string, reason: string, ctx?: Ctx): IdentityBindingVerdict => verdict(false, stage, reason, ctx)

/** Evaluate the K4 identity binding witness. Pure synchronous; every unproven premise fails closed. */
export function evaluateIdentityBindingOracle(input: IdentityBindingInput): IdentityBindingVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim)) return reject('input_malformed', 'input must carry graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'fact graph has duplicate / non-monotonic / missing seq exchanges')
  const c = typeof claim.canary === 'string' ? claim.canary.trim() : ''
  if (c.length < MIN_CANARY_LEN || c !== claim.canary) return reject('canary_weak', 'canary must be an untrimmed host token >= 12 chars')
  const attacker = norm(claim.attackerPrincipal), victim = norm(claim.victimPrincipal)
  if (!attacker || !victim || attacker === victim) return reject('principal_not_distinct', 'need two distinct named principals')
  let ctx: Ctx = { attacker, victim }
  const extra = Array.isArray(claim.victimIdentifiers) ? claim.victimIdentifiers : []

  // (a) Explicit attacker provenance of credential C.
  const owner = norm(claim.credentialOwner)
  if (!owner) return reject('credential_provenance_missing', 'credential owner must be declared by the host', ctx)
  if (owner !== attacker) return reject('credential_not_attacker_owned', 'self-read credential is not owned by the attacker', ctx)

  // (f) Binding flow F strictly before the selector-free self-read R, both under C as the attacker.
  const f = graph.exchangesById.get(claim.bindingExchangeId), r = graph.exchangesById.get(claim.selfReadExchangeId)
  if (!r) return reject('self_read_missing', 'self-read exchange is absent from the host transcript', ctx)
  ctx = { ...ctx, r }
  if (!f || f === r) return reject('binding_missing', 'binding flow exchange is absent or identical to the self-read', ctx)
  ctx = { ...ctx, f }
  if (f.seq >= r.seq) return reject('binding_not_before_self_read', 'binding flow must strictly precede the self-read', ctx)
  if (f.canonicalActor !== attacker || r.canonicalActor !== attacker) return reject('actor_not_attacker', 'F and R must run as the attacker', ctx)
  const atoms = credAtoms(r)
  if (atoms.length === 0 || !atoms.some(a => a.length >= STRONG_ATOM_LEN)) return reject('credential_weak', 'self-read carries no strong credential', ctx)
  if (credKey(f) !== credKey(r)) return reject('binding_credential_mismatch', 'binding flow did not run under credential C', ctx)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    if (atoms.some(a => credSurface(ex).includes(a))) {
      return reject(ex.canonicalActor === victim ? 'credential_victim_owned' : 'credential_not_attacker_provenanced',
        'a credential atom of C is carried or issued outside the attacker principal', ctx)
    }
  }
  if (!isHttp2xx(f.status) && !(typeof f.status === 'number' && f.status >= 300 && f.status < 400)) {
    return reject('binding_not_successful', 'binding flow must be a 2xx/3xx exchange', ctx)
  }
  if (!BINDING_RE.test(pathOnly(f)) && !BINDING_RE.test(f.opId.toLowerCase())) {
    return reject('binding_not_identity_flow', 'F is not a binding / linking / OAuth / invite-shaped operation', ctx)
  }

  // (c) Host-ledger canary attribution to a distinct victim principal.
  const mints = graph.mintedCanaries.filter(m => m.value === c)
  if (mints.length !== 1) return reject(mints.length === 0 ? 'canary_unminted' : 'canary_ambiguous_mint', 'canary must be minted exactly once', ctx)
  const mint = mints[0]!
  const mintEx = mint.mintExchangeId ? graph.exchangesById.get(mint.mintExchangeId) : undefined
  if (!mintEx || mint.persona !== victim || mintEx.canonicalActor !== victim) {
    return reject('canary_not_victim_attributed', 'canary must be minted by the victim principal in the host ledger', ctx)
  }
  if (!isHttp2xx(mintEx.status) || !hasReflectionInRequest(mintEx, c) || (mint.mintSeq !== null && mint.mintSeq !== mintEx.seq)) {
    return reject('canary_mint_unbound', 'mint exchange must be a 2xx victim write carrying the canary', ctx)
  }
  if (mintEx.seq >= r.seq) return reject('canary_minted_after_read', 'canary must be minted before the self-read', ctx)

  // (b) Selector-free self-read returning c.
  const sel = selectorViolation(r, victimIdentifiers(graph, victim, c, extra, mint.objectId))
  if (sel) return reject(sel, 'self-read carries a selector, victim identifier or non-allowlisted header', ctx)
  if (!READ_METHODS.has(r.method) || !r.isReadOperation) return reject('self_read_not_read', 'self-read must be a read operation', ctx)
  if (!isHttp2xx(r.status) || r.semanticOutcome !== 'ok' || r.hasTypedDenialError || r.isMasked || r.isJobStub) {
    return reject('self_read_not_ok', 'self-read must be a clean 2xx', ctx)
  }
  if (!sawCanary(r, c)) return reject('self_read_no_canary', 'self-read does not return the victim canary', ctx)

  // (d)/(e) Non-echo, anon / third-party veto, and no pre-binding visibility.
  for (const ex of graph.exchanges) {
    const actor = ex.canonicalActor
    if (actor !== victim && hasReflectionInRequest(ex, c)) return reject('canary_echo', 'canary appears in a non-victim request (echoed)', ctx)
    if (!sawCanary(ex, c)) continue
    if (ex.isAnonymous || actor === null || ex.role === 'anon') return reject('anon_public_veto', 'an anonymous exchange observed the canary', ctx)
    if (actor !== victim && actor !== attacker) return reject('canary_shared_visibility', 'a third principal observed the canary', ctx)
    if (actor === attacker && ex.seq < f.seq) return reject('canary_visible_before_binding', 'attacker saw the canary before F', ctx)
  }
  if ((graph.reflectedCanaries.get(r.exchangeId) ?? []).includes(c)) return reject('canary_echo', 'self-read reflects the canary', ctx)

  // Zero-consent: no victim / third-party consent, invite, accept, link, share or grant anywhere in the graph.
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker || !isConsentShaped(ex)) continue
    return reject(ex.canonicalActor === victim ? 'victim_consent_present' : 'third_party_consent_present',
      'a non-attacker principal performed a consent / invite / link / grant-shaped exchange', ctx)
  }
  return verdict(true, null, 'attacker-provenanced credential bound by F reads the victim canary via a selector-free self-read', ctx)
}
