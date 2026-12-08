/**
 * `flow-canary` oracle (pure, sync, fail-closed): a host-minted canary must flow victim seed request bytes ->
 * cross-tenant probe response bytes under attested custody. Byte-substring tests only; OOB tokens are HMAC-bound.
 */

import { createHmac, timingSafeEqual } from 'node:crypto'

/** `Uint8Array` (read as latin1) or text. */
export type FlowBytes = string | Uint8Array

export interface FlowCanaryMint {
  readonly value: string; readonly purpose: string; readonly ownerPrincipalId: string; readonly ownerTenantId?: string; readonly seq: number
}

/** Host-flagged share/grant (`target`: grantee, `public`/`*`, or `null` = unresolved). */
export interface FlowCanaryShareGrant { readonly target: string | null }

export interface FlowCanaryFact {
  readonly exchangeId: string; readonly seq: number; readonly principalId: string; readonly tenantId: string | null
  readonly isAnonymous?: boolean; readonly status: number
  /** `<METHOD> <path-and-query>` */
  readonly requestTarget: string
  /** Non-credential header bytes. */
  readonly requestHeaderBytes?: FlowBytes
  readonly requestBytes: FlowBytes; readonly responseBytes: FlowBytes; readonly shareGrant?: FlowCanaryShareGrant
}

export interface FlowCanaryInput {
  readonly canary: string; readonly mintLedger: ReadonlyMap<string, FlowCanaryMint>; readonly factLog: readonly FlowCanaryFact[]
  readonly seedExchangeId: string; readonly probeExchangeId: string; readonly anonControlExchangeId: string
  /** Host-attested prober identities (e.g. login email); an unresolved seed grant is exempt only when supplied and unnamed. */
  readonly probeIdentifiers?: readonly string[]
}

export type FlowCanaryMissingFact = 'mint' | 'seed' | 'probe' | 'anon_control'

export type FlowCanaryReasonCode =
  | 'confirmed' | 'malformed_input' | 'input_over_cap' | 'canary_unminted' | 'ledger_value_mismatch' | 'canary_wrong_purpose'
  | 'canary_low_entropy' | 'exchange_missing' | 'duplicate_exchange' | 'seq_order' | 'attacker_minted_canary'
  | 'seed_principal_mismatch' | 'seed_not_2xx' | 'tenant_missing' | 'same_tenant' | 'same_principal' | 'probe_anonymous'
  | 'probe_not_2xx' | 'anon_not_anonymous' | 'seed_lacks_canary' | 'probe_lacks_canary' | 'probe_reflection'
  | 'attacker_prior_reflection' | 'canary_custody_taint' | 'anon_target_mismatch' | 'anon_control_inconclusive'
  | 'anon_window_tainted' | 'public_resource' | 'canary_predates_seed' | 'intervening_share_grant'

export interface FlowCanaryVerdict {
  readonly confirmed: boolean; readonly oracleId: 'flow_canary'; readonly reasonCode: FlowCanaryReasonCode
  readonly missingFact: FlowCanaryMissingFact | null; readonly rejectedBy: FlowCanaryReasonCode | null; readonly reason: string
  /** Veto witness on reject, probe on confirm. */
  readonly witnessExchangeId: string | null
}

const CANARY_RE = /^[A-Za-z0-9_-]{20,256}$/, MIN_DISTINCT_CHARS = 10, ECHO_WINDOW = 10, FACT_CEILING = 20_000, BYTES_CEILING = 8 * 1024 * 1024
const ANON_IDS: ReadonlySet<string> = new Set(['anon', 'anonymous'])
const PUBLIC_TARGETS: ReadonlySet<string> = new Set(['public', '*', 'all', 'anyone', 'everyone', 'anon', 'anonymous', 'link'])
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', HEX = '0123456789abcdef'
const PCT_RE = /%([0-9a-fA-F]{2})/g, UESC_RE = /\\u([0-9a-fA-F]{4})/g, XESC_RE = /\\x([0-9a-fA-F]{2})/g
const ENT_HEX_RE = /&#x([0-9a-fA-F]{1,6});?/g, ENT_DEC_RE = /&#([0-9]{1,7});?/g

const norm = (s: unknown): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const SAFE_READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
/** R3-05 (BH4-08 review): share/visibility/membership or mutating-verb tokens and method overrides on a safe-method request. */
const SHARE_HINT_RE = /(?:shar|grant|invit|publi|visib|privat|access|acl|collab|join|accept|redeem|revok|transfer|assign|(?:^|[^a-z])add(?:[^a-z]|$))/i
const VERB_HINT_RE = /(?:delet|remov|updat|creat|edit|enabl|disabl|archiv|restor|method|action)/i
/** Bodiless `<METHOD> <path>` safe read without state hints; unparseable targets fail closed (not safe). */
const isSafeRead = (r: Rec): boolean => SAFE_READ_METHODS.has((r.f.requestTarget.trim().split(/\s+/, 1)[0] ?? '').toUpperCase())
  && !r.body.trim() && !SHARE_HINT_RE.test(r.f.requestTarget) && !VERB_HINT_RE.test(r.f.requestTarget) && !/method/i.test(r.hdr)
const isAnon = (f: FlowCanaryFact): boolean => f.isAnonymous === true || ANON_IDS.has(norm(f.principalId))

function bin(b: unknown): string | null {
  if (typeof b === 'string') return b.length <= BYTES_CEILING ? b : null
  if (!(b instanceof Uint8Array) || b.length > BYTES_CEILING) return null
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return s
}

const cp = (h: string, radix: number): string => { const n = parseInt(h, radix); return n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : '' }
const hx = (_m: string, h: string): string => cp(h, 16)
/** Percent / `\u` / `\x` / HTML-entity decode, 3 rounds. */
function decoded(s: string): string {
  let cur = s
  for (let i = 0; i < 3; i++) {
    const next = cur.replace(PCT_RE, hx).replace(UESC_RE, hx).replace(XESC_RE, hx).replace(ENT_HEX_RE, hx).replace(ENT_DEC_RE, (_m, h: string) => cp(h, 10))
    if (next === cur) break
    cur = next
  }
  return cur
}

function b64(b: readonly number[]): string {
  let s = ''
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!
  }
  return s
}

/** Lower-cased raw, hex, utf16le/be and offset-stable base64(url) cores of `v`. */
function forms(v: string): string[] {
  const codes = [...v].map(ch => ch.charCodeAt(0))
  const out = [v, codes.map(c => HEX[c >> 4]! + HEX[c & 15]!).join(''),
    codes.map(c => String.fromCharCode(c, 0)).join(''), codes.map(c => String.fromCharCode(0, c)).join('')]
  for (let k = 0; k < 3; k++) {
    const core = b64([...new Array<number>(k).fill(0), ...codes]).slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + codes.length)) / 6))
    out.push(core, core.replaceAll('+', '-').replaceAll('/', '_'))
  }
  return out.map(f => f.toLowerCase())
}

/** Forms of the full canary and of every `ECHO_WINDOW`-char substring. */
function needles(canary: string): { full: readonly string[]; windowed: readonly string[] } {
  const windowed = new Set<string>()
  for (let i = 0; i + ECHO_WINDOW <= canary.length; i++) for (const f of forms(canary.slice(i, i + ECHO_WINDOW))) windowed.add(f)
  return { full: forms(canary), windowed: [...windowed] }
}

/** Lower-cased raw, decoded and NFKC-folded (also latin1 re-read as UTF-8) views. */
const view = (h: string): string => {
  const d = decoded(h)
  const u = /[^\0-\xff]/.test(d) ? '' : new TextDecoder().decode(Uint8Array.from(d, ch => ch.charCodeAt(0)))
  return `${h}\0${d}\0${d.normalize('NFKC')}\0${u.normalize('NFKC')}`.toLowerCase()
}
const carries = (hay: string, set: readonly string[]): boolean => { const v = view(hay); return set.some(n => v.includes(n)) }

/** Marks canary spans equal to a >=3-char alnum token; true once <=1/8 unmarked (split / junk-strip echo). */
function cover(c: string, v: string, hit: boolean[]): boolean {
  for (const t of v.split(/[^a-z0-9]+/)) for (let i = t.length > 2 ? c.indexOf(t) : -1; i >= 0; i = c.indexOf(t, i + 1)) hit.fill(true, i, i + t.length)
  return hit.filter(x => !x).length * 8 <= c.length
}

interface Rec { readonly f: FlowCanaryFact; readonly req: string; readonly res: string; readonly body: string; readonly hdr: string }

function verdict(code: FlowCanaryReasonCode, reason: string, witness: string | null, missing: FlowCanaryMissingFact | null = null): FlowCanaryVerdict {
  const confirmed = code === 'confirmed'
  return Object.freeze({ confirmed, oracleId: 'flow_canary' as const, reasonCode: code, missingFact: missing,
    rejectedBy: confirmed ? null : code, reason, witnessExchangeId: witness })
}

function index(log: unknown): Map<string, Rec> | FlowCanaryVerdict {
  if (!Array.isArray(log)) return verdict('malformed_input', 'factLog must be an array', null)
  if (log.length > FACT_CEILING) return verdict('input_over_cap', `factLog exceeds ${FACT_CEILING} facts`, null)
  const byId = new Map<string, Rec>(), seqs = new Set<number>()
  for (const f of log as FlowCanaryFact[]) {
    const ok = f && typeof f === 'object' && typeof f.exchangeId === 'string' && f.exchangeId.length > 0 && Number.isSafeInteger(f.seq)
      && f.seq >= 0 && typeof f.principalId === 'string' && (f.tenantId == null || typeof f.tenantId === 'string')
      && Number.isInteger(f.status) && typeof f.requestTarget === 'string'
    if (!ok) return verdict('malformed_input', 'malformed factLog entry', null)
    const body = bin(f.requestBytes), hdr = f.requestHeaderBytes === undefined ? '' : bin(f.requestHeaderBytes), res = bin(f.responseBytes)
    if (body === null || hdr === null || res === null) return verdict('input_over_cap', 'bytes malformed or over cap', f.exchangeId)
    if (byId.has(f.exchangeId) || seqs.has(f.seq)) return verdict('duplicate_exchange', 'duplicate exchangeId or seq', f.exchangeId)
    byId.set(f.exchangeId, { f, req: `${f.requestTarget}\n${hdr}\n${body}`, res, body, hdr })
    seqs.add(f.seq)
  }
  return byId
}

/** Every predicate is required; any gap rejects with a typed `reasonCode`. */
export function evaluateFlowCanary(input: FlowCanaryInput): FlowCanaryVerdict {
  if (!input || typeof input !== 'object' || typeof input.canary !== 'string' || !(input.mintLedger instanceof Map)) {
    return verdict('malformed_input', 'needs canary string + mintLedger Map', null)
  }
  const { canary } = input
  const mint = input.mintLedger.get(canary)
  if (!mint) return verdict('canary_unminted', 'canary was never host-minted', null, 'mint')
  if (mint.value !== canary) return verdict('ledger_value_mismatch', 'ledger value differs from key', null, 'mint')
  if (mint.purpose !== 'tenancy_seed') return verdict('canary_wrong_purpose', `mint purpose '${String(mint.purpose)}' is not tenancy_seed`, null)
  if (!CANARY_RE.test(canary) || new Set(canary).size < MIN_DISTINCT_CHARS || !Number.isSafeInteger(mint.seq)) {
    return verdict('canary_low_entropy', 'canary is not a high-entropy token', null)
  }
  const idx = index(input.factLog)
  if (!(idx instanceof Map)) return idx
  const seedR = idx.get(input.seedExchangeId), probeR = idx.get(input.probeExchangeId), anonR = idx.get(input.anonControlExchangeId)
  if (!seedR) return verdict('exchange_missing', 'seed absent', null, 'seed')
  if (!probeR) return verdict('exchange_missing', 'probe absent', null, 'probe')
  if (!anonR) return verdict('exchange_missing', 'anon control absent', null, 'anon_control')
  const seed = seedR.f, probe = probeR.f, anon = anonR.f
  if (seedR === probeR || seedR === anonR || probeR === anonR) return verdict('duplicate_exchange', 'seed/probe/anon must be distinct', probe.exchangeId)
  if (!(mint.seq < seed.seq && seed.seq < probe.seq && seed.seq < anon.seq)) {
    return verdict('seq_order', 'needs mint < seed < probe, seed < anon', probe.exchangeId)
  }
  const owner = norm(mint.ownerPrincipalId), seedTenant = norm(seed.tenantId), probeTenant = norm(probe.tenantId), probePrincipal = norm(probe.principalId)
  if (!owner || owner === probePrincipal) return verdict('attacker_minted_canary', 'canary minted for the prober', probe.exchangeId)
  if (norm(seed.principalId) !== owner || (mint.ownerTenantId !== undefined && norm(mint.ownerTenantId) !== seedTenant)) {
    return verdict('seed_principal_mismatch', 'seed not sent by mint owner', seed.exchangeId)
  }
  if (seed.status < 200 || seed.status > 299) return verdict('seed_not_2xx', `seed status ${seed.status} is not 2xx`, seed.exchangeId)
  if (!seedTenant || !probeTenant) return verdict('tenant_missing', 'seed/probe tenant unattested', probe.exchangeId)
  if (seedTenant === probeTenant) return verdict('same_tenant', 'probe tenant equals seed tenant', probe.exchangeId)
  if (isAnon(probe)) return verdict('probe_anonymous', 'probe is anonymous', probe.exchangeId)
  if (probePrincipal === owner) return verdict('same_principal', 'probe principal is seed principal', probe.exchangeId)
  if (probe.status < 200 || probe.status > 299) return verdict('probe_not_2xx', `probe status ${probe.status} is not 2xx`, probe.exchangeId)
  if (!isAnon(anon) || norm(anon.tenantId)) return verdict('anon_not_anonymous', 'anon control is authenticated', anon.exchangeId)
  // BH4-09: seed/probe custody uses the same encoded `full` needle set (raw, hex, base64, url/entity-decoded) as the vetoes.
  const { full, windowed } = needles(canary)
  if (!carries(`${seed.requestTarget}\n${seedR.body}`, full)) return verdict('seed_lacks_canary', 'seed lacks canary', seed.exchangeId)
  if (!carries(probeR.res, full)) return verdict('probe_lacks_canary', 'probe response lacks canary', probe.exchangeId)

  if (carries(probeR.req, windowed)) return verdict('probe_reflection', 'probe request carries the canary', probe.exchangeId)
  const ordered = [...idx.values()].sort((a, b) => a.f.seq - b.f.seq), horizon = Math.max(probe.seq, anon.seq)
  for (const r of ordered) {
    if (r.f.seq > probe.seq) break
    const attackerSide = norm(r.f.principalId) === probePrincipal || norm(r.f.tenantId) === probeTenant
    if (attackerSide && carries(r.req, windowed)) return verdict('attacker_prior_reflection', 'attacker request carried the canary', r.f.exchangeId)
  }
  const lc = canary.toLowerCase(), hit = [...lc].map(ch => !/[a-z0-9]/.test(ch))
  for (const r of ordered) {
    if (r.f.seq > horizon) break
    if (r === seedR) continue
    if (carries(r.req, windowed)) return verdict('canary_custody_taint', 'a non-seed request carried the canary', r.f.exchangeId)
    if (r.f.seq <= probe.seq && cover(lc, view(r.req), hit)) return verdict('canary_custody_taint', 'non-seed requests reassemble the canary', r.f.exchangeId)
  }
  if (anon.requestTarget !== probe.requestTarget || anonR.body !== probeR.body || anonR.hdr !== probeR.hdr) {
    return verdict('anon_target_mismatch', 'anon control must replay probe target/header/body', anon.exchangeId)
  }
  if (anon.status < 200 || anon.status >= 500 || anon.status === 408 || anon.status === 429) {
    return verdict('anon_control_inconclusive', `anon control status ${anon.status} is inconclusive`, anon.exchangeId)
  }
  if (carries(anonR.res, full)) return verdict('public_resource', 'anon control response exposes the canary', anon.exchangeId)
  const lo = Math.min(probe.seq, anon.seq)
  for (const r of ordered) {
    const f = r.f
    if (f.seq < seed.seq && carries(r.res, full)) return verdict('canary_predates_seed', 'canary in a pre-seed response', f.exchangeId)
    if (f.seq >= horizon) break
    const victimSide = norm(f.tenantId) === seedTenant || norm(f.principalId) === owner
    // BH4-08: only victim state changes (non-safe method or share/grant) taint the window; parallel safe reads do not.
    if (victimSide && f.seq > lo && (f.shareGrant !== undefined || !isSafeRead(r))) {
      return verdict('anon_window_tainted', 'victim acted between probe and anon', f.exchangeId)
    }
    const g = f.shareGrant
    if (victimSide && g !== undefined) {
      const t = norm(g?.target), reaches = t === probeTenant || t === probePrincipal || PUBLIC_TARGETS.has(t)
      // C20-M1 (R3-05): an unresolved seed grant (e.g. invite route) is exempt only under host-attested prober ids, none named
      // (an email grantee needs an attested email); else it may be the share that legitimately reaches the prober.
      const ids = Array.isArray(input.probeIdentifiers) ? [probePrincipal, probeTenant, ...input.probeIdentifiers.map(norm)] : null
      const sv = r === seedR ? view(r.req) : '', seedNamesProber = !ids || ids.some(x => x.length >= 3 && sv.includes(x))
        || (sv.includes('@') && !ids.some(x => x.includes('@')))
      if (r === seedR ? reaches || (!t && seedNamesProber) : !t || reaches) {
        return verdict('intervening_share_grant', 'victim share reaches prober or public', f.exchangeId)
      }
    }
  }
  return verdict('confirmed', 'canary flowed seed -> cross-tenant probe under clean custody', probe.exchangeId)
}

export type OobCustodyCode = 'ok' | 'oob_malformed' | 'oob_weak_key' | 'oob_bad_signature' | 'oob_out_of_window' | 'oob_replayed'
export interface OobCustodyBinding {
  readonly runNonce: string; readonly probeExchangeId: string; readonly targetOrigin: string; readonly hmacKey: string | Uint8Array
  /** Host collector receipt time; `windowMs` is capped at 10 min. Replay Set required. */
  readonly receivedAtMs: number; readonly windowMs?: number; readonly consumedTokens: ReadonlySet<string>
}
const OOB_RE = /^kovo-oob1\.(\d{13})\.([\w-]{43})$/
const okId = (s: unknown): boolean => typeof s === 'string' && s.length >= 8 && !/[\0\s]/.test(s)
/** `kovo-oob1.<issuedAtMs>.<b64url HMAC-SHA256(run, probe, origin, issuedAtMs)>`; cross-run/probe, stale, replayed fail. */
export function verifySignedOobCustodyToken(token: unknown, b: OobCustodyBinding): { readonly ok: boolean; readonly reasonCode: OobCustodyCode } {
  const r = (reasonCode: OobCustodyCode) => Object.freeze({ ok: reasonCode === 'ok', reasonCode })
  const m = typeof token === 'string' ? OOB_RE.exec(token) : null
  let origin = ''
  try { origin = new URL(b.targetOrigin).origin } catch { origin = '' }
  if (!m || !/^https?:\/\//.test(origin) || !okId(b.runNonce) || !okId(b.probeExchangeId) || !Number.isSafeInteger(b.receivedAtMs)
    || !(b.consumedTokens instanceof Set)) return r('oob_malformed')
  const key = typeof b.hmacKey === 'string' ? Buffer.from(b.hmacKey) : b.hmacKey instanceof Uint8Array ? b.hmacKey : null
  if (!key || key.length < 32 || new Set(key).size < 8) return r('oob_weak_key')
  const sig = createHmac('sha256', key).update(['kovo-oob1', b.runNonce, b.probeExchangeId, origin, m[1]].join('\0')).digest('base64url')
  if (!timingSafeEqual(Buffer.from(sig), Buffer.from(m[2]!))) return r('oob_bad_signature')
  const age = b.receivedAtMs - Number(m[1])
  if (!(age >= 0 && age <= Math.min(b.windowMs ?? 6e5, 6e5))) return r('oob_out_of_window')
  return r(b.consumedTokens.has(m[0]) ? 'oob_replayed' : 'ok')
}
