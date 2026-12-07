/**
 * V11-M6a K4 Identity Binding Witness (`identity_binding` / `selector_free_self_read`). Pure, sync, fail-closed. Confirms
 * only if: attacker-owned C (never outside the attacker, never issued naming the victim, no unseen cross-principal
 * artifact); binding-shaped F under C after a same-shape pre-F control lacking c (nobody else acts after it), before
 * selector-free self-read R on one origin; R returns victim-minted c; no echo / anon / third-party view; zero consent.
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import { detectShareOrGrantSignals, hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'

export interface IdentityBindingClaim {
  readonly canary: string
  readonly attackerPrincipal: string
  readonly victimPrincipal: string
  readonly credentialOwner: string
  readonly bindingExchangeId: string
  readonly selfReadExchangeId: string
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
export const CRED_HDRS: readonly string[] = ['authorization', 'cookie', 'x-api-key', 'x-auth-token']
const TOKEN_HDRS: readonly string[] = [...CRED_HDRS, 'origin', 'referer']
const SELF_READ_HDRS: ReadonlySet<string> = new Set((
  'host content-length content-type accept accept-encoding accept-language connection user-agent date cache-control pragma '
  + 'authorization cookie x-api-key x-auth-token origin referer x-requested-with x-csrf-token x-xsrf-token if-none-match if-modified-since'
).split(' '))
const IDENT_KEYS: ReadonlySet<string> = new Set('id uid sub email username login handle slug userid accountid memberid'.split(' '))
const CONSENT_RE = /(?:invit|accept|approv|consent|grant|share|collaborat|member|delegat|link|connect|authori[sz]|join|transfer|imperson|act-?as|redeem)/
const CONSENT2_RE = /(?:confirm|allow|activat|pair|device)/
/** Action verbs: a consent-shaped GET on such a route (device / join approval link) is a consent act, not recon. */
const ACTION_RE = /(?:accept|approv|consent|confirm|allow|activat|pair|join|redeem|authori[sz]|imperson|act-?as|delegat|transfer|promot|elevat)/
const BINDING_RE = /(?:link|connect|oauth|callback|invit|accept|join|bind|sso|saml|oidc|merge|associat|claim|consent|authori[sz]|identit|redeem|token)/
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'POST'])

type Ctx = { attacker?: string | null; victim?: string | null; f?: FactExchange; r?: FactExchange }

const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const isRec = (v: unknown): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v)
const keyNorm = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
const isIdSegment = (s: string): boolean => {
  const digits = s.replace(/\D+/g, '').length
  return digits >= 2 || (digits === 1 && /[_-]/.test(s)) || s.length >= 20
}
export const pathOnly = (ex: FactExchange): string => (ex.pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase()
export function serialize(v: unknown): string {
  if (v === undefined) return ''
  try { return JSON.stringify(v) ?? '' } catch { return '' }
}
export const responseText = (ex: FactExchange): string => `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}\n${serialize(ex.responseHeaders)}`
const sawCanary = (ex: FactExchange, c: string): boolean => `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}`.includes(c)
export const reqBody = (ex: FactExchange): string => `${ex.requestBody ?? ''} ${serialize(ex.requestJson)}`

/** Bearer / api-key tokens and cookie values (>= 8 chars). */
export function credAtoms(ex: FactExchange): string[] {
  const out: string[] = []
  for (const h of CRED_HDRS) {
    const v = ex.requestHeaders[h]
    if (typeof v !== 'string' || !v.trim()) continue
    const parts = h === 'cookie' ? v.split(';').map(p => p.slice(p.indexOf('=') + 1)) : [v.trim().split(/\s+/).pop() ?? '']
    for (const p of parts) if (p.trim().length >= MIN_ATOM_LEN) out.push(p.trim())
  }
  return out
}
export const credKey = (ex: FactExchange): string => CRED_HDRS.map(h => ex.requestHeaders[h] ?? '').join('\u0000')
const credSurface = (ex: FactExchange): string => `${serialize(ex.requestHeaders)}\n${responseText(ex)}`
const shape = (ex: FactExchange, cred = credKey(ex)): string => [ex.origin, ex.method, ex.pathAndQuery, reqBody(ex), cred].join('\u0000')
/** Rotated C': every strong R atom F did not present is minted verbatim in F's response (Set-Cookie / JSON token), never
 * supplied on F's or any earlier request (echoed attacker token) and never seen in a response before F. */
export function rotationAttested(graph: EvidenceFactGraph, f: FactExchange, r: FactExchange): boolean {
  const held = new Set(credAtoms(f)), fresh = credAtoms(r).filter(a => !held.has(a))
  const prior = (x: FactExchange, a: string): boolean => x.seq <= f.seq
    && (hasReflectionInRequest(x, a) || serialize(x.requestHeaders).includes(a) || (x.seq < f.seq && responseText(x).includes(a)))
  return held.size > 0 && fresh.length > 0
    && fresh.every(a => a.length >= STRONG_ATOM_LEN && responseText(f).includes(a) && !graph.exchanges.some(x => prior(x, a)))
}
/** Consent-shaped read without an action verb (members / invitations list): recon unless it targets the flow. */
export const isRecon = (ex: FactExchange): boolean => ex.isReadOperation && !ACTION_RE.test(`${pathOnly(ex)} ${ex.opId.toLowerCase()}`)
/** Consent exchanges on F's target: name the attacker or victim object, hit F's operation, or hand F an artifact. */
export function bindingTargets(graph: EvidenceFactGraph, attacker: string, f: FactExchange, objectId: string | null, c: string) {
  const idents = new Set<string>([attacker, c, ...(objectId ? [objectId] : [])])
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== attacker || ex.seq >= f.seq) continue
    for (const oid of ex.objectIds) idents.add(oid)
    if (isRec(ex.responseJson)) for (const [k, v] of Object.entries(ex.responseJson)) {
      if (typeof v === 'string' && (IDENT_KEYS.has(keyNorm(k)) || keyNorm(k).endsWith('id'))) idents.add(v.trim())
    }
  }
  const ids = new Set([...idents].filter(t => t.length > 0 && t.length <= MAX_IDENT_LEN))
  return (ex: FactExchange): boolean => namesVictim(ex, ids) || ex.operationKey === f.operationKey || pathOnly(ex) === pathOnly(f)
    || [...artifacts(ex)].some(t => hasReflectionInRequest(f, t))
}
/** Token-shaped artifacts (>= 2 digits and letters) an exchange holds or was issued. */
export const artifacts = (ex: FactExchange): Set<string> => new Set([...credAtoms(ex), ...(responseText(ex).match(/[\w-]{8,}/g) ?? [])]
  .filter(t => /\d\D*\d/.test(t) && /[a-z][^a-z]*[a-z]/i.test(t)))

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
  return new Set([...out].filter(t => t.length > 0 && t.length <= MAX_IDENT_LEN))
}
/** Decoded reflection (>= 4 chars) or exact alnum token match (short ids). */
function namesVictim(ex: FactExchange, idents: ReadonlySet<string>): boolean {
  const hdrs = TOKEN_HDRS.map(h => ex.requestHeaders[h] ?? '').join(' ')
  const tk = new Set(`${ex.pathAndQuery} ${reqBody(ex)} ${hdrs}`.toLowerCase().split(/[^a-z0-9]+/))
  for (const t of idents) if (t.length < MIN_IDENT_LEN ? tk.has(t.toLowerCase()) : hasReflectionInRequest(ex, t)) return true
  return false
}

export const isConsentShaped = (ex: FactExchange): boolean => [pathOnly(ex), ex.opId.toLowerCase(), ex.isReadOperation ? '' : reqBody(ex).toLowerCase()]
  .some(s => CONSENT_RE.test(s) || CONSENT2_RE.test(s)) || detectShareOrGrantSignals(ex, false).length > 0

function selectorViolation(r: FactExchange, idents: ReadonlySet<string>): string | null {
  if (r.pathAndQuery.includes('?') || r.pathAndQuery.includes('#')) return 'selector_query'
  const sel = selectorValues(r)
  if (sel === null) return 'selector_undecodable'
  if (sel.length > 0) return 'selector_args'
  const literal = r.pathAndQuery
  if (r.pathTemplate !== literal || !/^(?:\/[a-z][\w.-]*)+$/i.test(literal) || literal.split('/').some(isIdSegment)) return 'selector_path_param'
  if (Object.keys(r.requestHeaders).some(h => !SELF_READ_HDRS.has(h))) return 'selector_header'
  if (r.transport === 'rest' && ((r.requestBody ?? '').trim() !== '' || (r.requestJson !== undefined && r.requestJson !== null))) {
    return 'selector_body'
  }
  return namesVictim(r, idents) ? 'selector_victim_identifier' : null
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

export function evaluateIdentityBindingOracle(input: IdentityBindingInput): IdentityBindingVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim)) return reject('input_malformed', 'need graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  const c = typeof claim.canary === 'string' ? claim.canary.trim() : ''
  if (c.length < MIN_CANARY_LEN || c !== claim.canary) return reject('canary_weak', 'canary < 12 chars or padded')
  const attacker = norm(claim.attackerPrincipal), victim = norm(claim.victimPrincipal)
  if (!attacker || !victim || attacker === victim) return reject('principal_not_distinct', 'principals not distinct')
  let ctx: Ctx = { attacker, victim }
  const extra = Array.isArray(claim.victimIdentifiers) ? claim.victimIdentifiers : []

  // (a) Explicit attacker provenance of credential C.
  const owner = norm(claim.credentialOwner)
  if (!owner) return reject('credential_provenance_missing', 'C owner undeclared', ctx)
  if (owner !== attacker) return reject('credential_not_attacker_owned', 'C not attacker-owned', ctx)

  // (f) Binding flow F strictly before the selector-free self-read R, both under C as the attacker on one origin.
  const f = graph.exchangesById.get(claim.bindingExchangeId), r = graph.exchangesById.get(claim.selfReadExchangeId)
  if (!r) return reject('self_read_missing', 'R absent', ctx)
  ctx = { ...ctx, r }
  if (!f || f === r) return reject('binding_missing', 'F absent or R', ctx)
  ctx = { ...ctx, f }
  if (f.seq >= r.seq) return reject('binding_not_before_self_read', 'F not before R', ctx)
  if (f.canonicalActor !== attacker || r.canonicalActor !== attacker) return reject('actor_not_attacker', 'F/R not attacker', ctx)
  const atoms = credAtoms(r)
  if (atoms.length === 0 || !atoms.some(a => a.length >= STRONG_ATOM_LEN)) return reject('credential_weak', 'R lacks strong C', ctx)
  const rotated = credKey(f) !== credKey(r)
  if (rotated && !rotationAttested(graph, f, r)) return reject('binding_credential_mismatch', 'F not under C and C not minted by F', ctx)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    if (atoms.some(a => credSurface(ex).includes(a))) {
      return reject(ex.canonicalActor === victim ? 'credential_victim_owned' : 'credential_not_attacker_provenanced',
        'C seen outside attacker', ctx)
    }
  }
  if (!isHttp2xx(f.status) && !(typeof f.status === 'number' && f.status >= 300 && f.status < 400)) {
    return reject('binding_not_successful', 'F not 2xx/3xx', ctx)
  }
  if (!BINDING_RE.test(pathOnly(f)) && !BINDING_RE.test(f.opId.toLowerCase())) {
    return reject('binding_not_identity_flow', 'F not binding-shaped', ctx)
  }

  // (c) Host-ledger canary attribution to a distinct victim principal.
  const mints = graph.mintedCanaries.filter(m => m.value === c)
  if (mints.length !== 1) return reject(mints.length === 0 ? 'canary_unminted' : 'canary_ambiguous_mint', 'mint count != 1', ctx)
  const mint = mints[0]!
  const mintEx = mint.mintExchangeId ? graph.exchangesById.get(mint.mintExchangeId) : undefined
  if (!mintEx || mint.persona !== victim || mintEx.canonicalActor !== victim) {
    return reject('canary_not_victim_attributed', 'mint not by victim', ctx)
  }
  if (!isHttp2xx(mintEx.status) || !hasReflectionInRequest(mintEx, c) || (mint.mintSeq !== null && mint.mintSeq !== mintEx.seq)) {
    return reject('canary_mint_unbound', 'mint not a 2xx write of c', ctx)
  }
  if (mintEx.seq >= r.seq) return reject('canary_minted_after_read', 'mint after R', ctx)
  if (f.origin !== r.origin || mintEx.origin !== r.origin) return reject('origin_mismatch', 'origins differ', ctx)

  // (b) Selector-free self-read returning c; C never issued to a request naming the victim (e.g. login as the victim).
  const idents = victimIdentifiers(graph, victim, c, extra, mint.objectId)
  const sel = selectorViolation(r, idents)
  if (sel) return reject(sel, 'R carries a selector', ctx)
  if (!READ_METHODS.has(r.method) || !r.isReadOperation) return reject('self_read_not_read', 'R not a read', ctx)
  if (!isHttp2xx(r.status) || r.semanticOutcome !== 'ok' || r.hasTypedDenialError || r.isMasked || r.isJobStub) {
    return reject('self_read_not_ok', 'R not clean 2xx', ctx)
  }
  if (!sawCanary(r, c)) return reject('self_read_no_canary', 'R lacks c', ctx)
  // (d)/(e) Non-echo, anon / third-party veto, and no pre-binding visibility.
  for (const ex of graph.exchanges) {
    const actor = ex.canonicalActor
    if (actor !== victim && hasReflectionInRequest(ex, c)) return reject('canary_echo', 'c echoed', ctx)
    if (!sawCanary(ex, c)) continue
    if (ex.isAnonymous || actor === null || ex.role === 'anon') return reject('anon_public_veto', 'anon saw c', ctx)
    if (actor !== victim && actor !== attacker) return reject('canary_shared_visibility', 'third party saw c', ctx)
    if (actor === attacker && ex.seq < f.seq) return reject('canary_visible_before_binding', 'attacker saw c before F', ctx)
  }
  if ((graph.reflectedCanaries.get(r.exchangeId) ?? []).includes(c)) return reject('canary_echo', 'R reflects c', ctx)

  const issued = (ex: FactExchange): boolean => atoms.some(a => responseText(ex).includes(a) && !serialize(ex.requestHeaders).includes(a))
  if (graph.exchanges.some(ex => issued(ex) && namesVictim(ex, idents))) {
    return reject('credential_victim_derived', 'C issued naming victim', ctx)
  }

  // Causal control: a same-shape read under C after the mint and before F lacks c; nobody else acts after it.
  const sameShape = (x: FactExchange): boolean => shape(x) === shape(r) || (rotated && shape(x) === shape(r, credKey(f)))
  const ctl = graph.exchanges.filter(x => x.canonicalActor === attacker && x.seq > mintEx.seq && x.seq < f.seq && sameShape(x)
    && isHttp2xx(x.status) && x.semanticOutcome === 'ok' && !sawCanary(x, c)).pop()
  if (!ctl) return reject('pre_binding_control_missing', 'no pre-F control lacking c', ctx)
  if (graph.exchanges.some(x => x.canonicalActor !== attacker && x.seq > ctl.seq)) {
    return reject('foreign_activity_after_control', 'foreign exchange after control', ctx)
  }

  // Zero-consent: no victim / third-party consent, invite, accept, link, share, grant or device approval anywhere.
  const onBinding = bindingTargets(graph, attacker, f, mint.objectId, c)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker || !isConsentShaped(ex)) continue
    if (isRecon(ex) && !onBinding(ex)) continue
    return reject(ex.canonicalActor === victim ? 'victim_consent_present' : 'third_party_consent_present',
      'non-attacker consent', ctx)
  }
  // Zero hand-off: no artifact (code, token, id) issued to one side reaches the other side's request unless that side saw it.
  const named = graph.exchanges.filter(x => x.canonicalActor !== null)
  for (const src of named) {
    for (const t of artifacts(src)) {
      const hit = named.find(d => d.seq > src.seq && (d.canonicalActor === attacker) !== (src.canonicalActor === attacker) && hasReflectionInRequest(d, t)
        && !named.some(y => y.canonicalActor === d.canonicalActor && y.seq < d.seq && responseText(y).includes(t)))
      if (hit) return reject('cross_principal_handoff', 'artifact handed across principals', ctx)
    }
  }
  return verdict(true, null, 'attacker C bound by F self-reads victim c', ctx)
}
