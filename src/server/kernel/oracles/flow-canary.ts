/**
 * Council Option C Move 5: byte-level, dialect-free `flow-canary` kernel oracle (pure, synchronous, fail-closed).
 *
 * Confirms a cross-tenant read only when a host-minted, high-entropy canary flows victim seed request bytes ->
 * attacker probe response bytes under host-attested custody (`mintLedger`, `factLog`, principal/tenant, `seq`).
 * Every check is a byte-substring test over recorded bytes: no protocol codec and no structured-body parse,
 * so the verdict is identical across REST, tRPC superjson, GraphQL, RSC Flight, XML, HTML and decoded binary.
 */

/** Recorded bytes: a `Uint8Array` (read as latin1 bytes) or text (ASCII needles match its UTF-8 bytes 1:1). */
export type FlowBytes = string | Uint8Array

export interface FlowCanaryMint {
  readonly value: string
  readonly purpose: string
  readonly ownerPrincipalId: string
  readonly ownerTenantId?: string
  readonly seq: number
}

/** Host-flagged explicit share / grant / visibility mutation (`target`: grantee id, `public`/`*`, or `null` = unresolved). */
export interface FlowCanaryShareGrant {
  readonly target: string | null
}

export interface FlowCanaryFact {
  readonly exchangeId: string
  readonly seq: number
  readonly principalId: string
  readonly tenantId: string | null
  readonly isAnonymous?: boolean
  readonly status: number
  /** `<METHOD> <path-and-query>` as sent (header-free, credential-free). */
  readonly requestTarget: string
  /** Non-credential request header bytes (scanned by the reflection / custody vetoes). */
  readonly requestHeaderBytes?: FlowBytes
  /** Request body bytes. */
  readonly requestBytes: FlowBytes
  readonly responseBytes: FlowBytes
  readonly shareGrant?: FlowCanaryShareGrant
}

export interface FlowCanaryInput {
  readonly canary: string
  readonly mintLedger: ReadonlyMap<string, FlowCanaryMint>
  readonly factLog: readonly FlowCanaryFact[]
  readonly seedExchangeId: string
  readonly probeExchangeId: string
  readonly anonControlExchangeId: string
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
  readonly confirmed: boolean
  readonly oracleId: 'flow_canary'
  readonly reasonCode: FlowCanaryReasonCode
  readonly missingFact: FlowCanaryMissingFact | null
  readonly rejectedBy: FlowCanaryReasonCode | null
  readonly reason: string
  /** Offending / proving exchange (veto witness on reject, probe on confirm). */
  readonly witnessExchangeId: string | null
}

const CANARY_RE = /^[A-Za-z0-9_-]{20,256}$/
const MIN_DISTINCT_CHARS = 10
const ECHO_WINDOW = 10
const FACT_CEILING = 20_000
const BYTES_CEILING = 8 * 1024 * 1024
const ANON_IDS: ReadonlySet<string> = new Set(['anon', 'anonymous'])
const PUBLIC_TARGETS: ReadonlySet<string> = new Set(['public', '*', 'all', 'anyone', 'everyone', 'anon', 'anonymous', 'link'])
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const HEX = '0123456789abcdef'
const PCT_RE = /%([0-9a-fA-F]{2})/g
const UESC_RE = /\\u([0-9a-fA-F]{4})/g
const XESC_RE = /\\x([0-9a-fA-F]{2})/g
const ENT_HEX_RE = /&#x([0-9a-fA-F]{1,6});?/g
const ENT_DEC_RE = /&#([0-9]{1,7});?/g

const norm = (s: unknown): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnon = (f: FlowCanaryFact): boolean => f.isAnonymous === true || ANON_IDS.has(norm(f.principalId))

function bin(b: unknown): string | null {
  if (typeof b === 'string') return b.length <= BYTES_CEILING ? b : null
  if (!(b instanceof Uint8Array) || b.length > BYTES_CEILING) return null
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return s
}

const cp = (h: string, radix: number): string => {
  const n = parseInt(h, radix)
  return n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''
}
/** Percent / `\u` / `\x` / HTML-entity decoded view (up to 3 rounds, so double encoding is unwrapped). */
function decoded(s: string): string {
  let cur = s
  for (let i = 0; i < 3; i++) {
    const next = cur.replace(PCT_RE, (_m, h: string) => cp(h, 16)).replace(UESC_RE, (_m, h: string) => cp(h, 16))
      .replace(XESC_RE, (_m, h: string) => cp(h, 16)).replace(ENT_HEX_RE, (_m, h: string) => cp(h, 16))
      .replace(ENT_DEC_RE, (_m, h: string) => cp(h, 10))
    if (next === cur) break
    cur = next
  }
  return cur
}

function b64(b: readonly number[]): string {
  let s = ''
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    s += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63]
  }
  return s
}

/** Lower-cased encoded forms of `v`: raw, hex, utf16le, utf16be, and offset-stable base64 / base64url cores. */
function forms(v: string): string[] {
  const codes = [...v].map(ch => ch.charCodeAt(0))
  const out = [v, codes.map(c => HEX[c >> 4] + HEX[c & 15]).join(''),
    codes.map(c => String.fromCharCode(c, 0)).join(''), codes.map(c => String.fromCharCode(0, c)).join('')]
  for (let k = 0; k < 3; k++) {
    const core = b64([...new Array<number>(k).fill(0), ...codes]).slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + codes.length)) / 6))
    out.push(core, core.replaceAll('+', '-').replaceAll('/', '_'))
  }
  return out.map(f => f.toLowerCase())
}

/** Needle sets: the full canary's forms, and the forms of every contiguous `ECHO_WINDOW`-char substring. */
function needles(canary: string): { full: readonly string[]; windowed: readonly string[] } {
  const windowed = new Set<string>()
  for (let i = 0; i + ECHO_WINDOW <= canary.length; i++) for (const f of forms(canary.slice(i, i + ECHO_WINDOW))) windowed.add(f)
  return { full: forms(canary), windowed: [...windowed] }
}

const carries = (hay: string, set: readonly string[]): boolean => {
  const raw = hay.toLowerCase()
  const dec = decoded(hay).toLowerCase()
  return set.some(n => raw.includes(n) || dec.includes(n))
}

interface Rec { readonly f: FlowCanaryFact; readonly req: string; readonly res: string; readonly body: string }

function verdict(code: FlowCanaryReasonCode, reason: string, witness: string | null, missing: FlowCanaryMissingFact | null = null): FlowCanaryVerdict {
  const confirmed = code === 'confirmed'
  return Object.freeze({
    confirmed, oracleId: 'flow_canary' as const, reasonCode: code, missingFact: missing,
    rejectedBy: confirmed ? null : code, reason, witnessExchangeId: witness,
  })
}

function index(log: unknown): Map<string, Rec> | FlowCanaryVerdict {
  if (!Array.isArray(log)) return verdict('malformed_input', 'factLog must be an array', null)
  if (log.length > FACT_CEILING) return verdict('input_over_cap', `factLog exceeds ${FACT_CEILING} facts`, null)
  const byId = new Map<string, Rec>()
  const seqs = new Set<number>()
  for (const f of log as FlowCanaryFact[]) {
    const ok = f && typeof f === 'object' && typeof f.exchangeId === 'string' && f.exchangeId.length > 0 && Number.isSafeInteger(f.seq)
      && f.seq >= 0 && typeof f.principalId === 'string' && (f.tenantId == null || typeof f.tenantId === 'string')
      && Number.isInteger(f.status) && typeof f.requestTarget === 'string'
    if (!ok) return verdict('malformed_input', 'factLog entry is not a well-formed custody record', null)
    const body = bin(f.requestBytes)
    const hdr = f.requestHeaderBytes === undefined ? '' : bin(f.requestHeaderBytes)
    const res = bin(f.responseBytes)
    if (body === null || hdr === null || res === null) return verdict('input_over_cap', 'exchange bytes malformed or over cap', f.exchangeId)
    if (byId.has(f.exchangeId) || seqs.has(f.seq)) return verdict('duplicate_exchange', 'duplicate exchangeId or seq in factLog', f.exchangeId)
    byId.set(f.exchangeId, { f, req: `${f.requestTarget}\n${hdr}\n${body}`, res, body })
    seqs.add(f.seq)
  }
  return byId
}

/** Evaluate the byte-level flow-canary proof. Every predicate is required; any gap rejects with a typed `reasonCode`. */
export function evaluateFlowCanary(input: FlowCanaryInput): FlowCanaryVerdict {
  if (!input || typeof input !== 'object' || typeof input.canary !== 'string' || !(input.mintLedger instanceof Map)) {
    return verdict('malformed_input', 'input requires a canary string and a mintLedger Map', null)
  }
  const { canary } = input
  const mint = input.mintLedger.get(canary)
  if (!mint) return verdict('canary_unminted', 'canary was never host-minted', null, 'mint')
  if (mint.value !== canary) return verdict('ledger_value_mismatch', 'ledger record value differs from its key', null, 'mint')
  if (mint.purpose !== 'tenancy_seed') return verdict('canary_wrong_purpose', `mint purpose '${String(mint.purpose)}' is not tenancy_seed`, null)
  if (!CANARY_RE.test(canary) || new Set(canary).size < MIN_DISTINCT_CHARS || !Number.isSafeInteger(mint.seq)) {
    return verdict('canary_low_entropy', 'canary is not a >=20-char high-entropy URL/JSON-safe token', null)
  }
  const idx = index(input.factLog)
  if (!(idx instanceof Map)) return idx
  const seedR = idx.get(input.seedExchangeId)
  const probeR = idx.get(input.probeExchangeId)
  const anonR = idx.get(input.anonControlExchangeId)
  if (!seedR) return verdict('exchange_missing', 'seed exchange absent from factLog', null, 'seed')
  if (!probeR) return verdict('exchange_missing', 'probe exchange absent from factLog', null, 'probe')
  if (!anonR) return verdict('exchange_missing', 'anon control exchange absent from factLog', null, 'anon_control')
  const seed = seedR.f
  const probe = probeR.f
  const anon = anonR.f
  if (seedR === probeR || seedR === anonR || probeR === anonR) return verdict('duplicate_exchange', 'seed/probe/anon must be distinct', probe.exchangeId)
  if (!(mint.seq < seed.seq && seed.seq < probe.seq && seed.seq < anon.seq)) {
    return verdict('seq_order', 'requires mint.seq < seed.seq < probe.seq and seed.seq < anon.seq', probe.exchangeId)
  }
  const owner = norm(mint.ownerPrincipalId)
  const seedTenant = norm(seed.tenantId)
  const probeTenant = norm(probe.tenantId)
  const probePrincipal = norm(probe.principalId)
  if (!owner || owner === probePrincipal) return verdict('attacker_minted_canary', 'canary minted for the probing principal', probe.exchangeId)
  if (norm(seed.principalId) !== owner || (mint.ownerTenantId !== undefined && norm(mint.ownerTenantId) !== seedTenant)) {
    return verdict('seed_principal_mismatch', 'seed was not sent by the mint owner', seed.exchangeId)
  }
  if (seed.status < 200 || seed.status > 299) return verdict('seed_not_2xx', `seed status ${seed.status} is not 2xx`, seed.exchangeId)
  if (!seedTenant || !probeTenant) return verdict('tenant_missing', 'seed and probe tenants must both be attested', probe.exchangeId)
  if (seedTenant === probeTenant) return verdict('same_tenant', 'probe tenant equals seed tenant', probe.exchangeId)
  if (isAnon(probe)) return verdict('probe_anonymous', 'probe must be an authenticated cross-tenant principal', probe.exchangeId)
  if (probePrincipal === owner) return verdict('same_principal', 'probe principal equals the seed principal', probe.exchangeId)
  if (probe.status < 200 || probe.status > 299) return verdict('probe_not_2xx', `probe status ${probe.status} is not 2xx`, probe.exchangeId)
  if (!isAnon(anon) || norm(anon.tenantId)) return verdict('anon_not_anonymous', 'anon control is not unauthenticated', anon.exchangeId)
  if (!`${seed.requestTarget}\n${seedR.body}`.includes(canary)) return verdict('seed_lacks_canary', 'seed request bytes lack the canary', seed.exchangeId)
  if (!probeR.res.includes(canary)) return verdict('probe_lacks_canary', 'probe response bytes lack the canary', probe.exchangeId)

  const { full, windowed } = needles(canary)
  if (carries(probeR.req, windowed)) {
    return verdict('probe_reflection', 'probe request carries the canary (or an encoding / >=10-char fragment)', probe.exchangeId)
  }
  const ordered = [...idx.values()].sort((a, b) => a.f.seq - b.f.seq)
  const horizon = Math.max(probe.seq, anon.seq)
  for (const r of ordered) {
    if (r.f.seq > probe.seq) break
    const attackerSide = norm(r.f.principalId) === probePrincipal || norm(r.f.tenantId) === probeTenant
    if (attackerSide && carries(r.req, windowed)) {
      return verdict('attacker_prior_reflection', 'attacker-side request carried the canary before the probe', r.f.exchangeId)
    }
  }
  for (const r of ordered) {
    if (r.f.seq > horizon) break
    if (r !== seedR && carries(r.req, windowed)) return verdict('canary_custody_taint', 'a non-seed request carried the canary', r.f.exchangeId)
  }
  if (anon.requestTarget !== probe.requestTarget || anonR.body !== probeR.body) {
    return verdict('anon_target_mismatch', 'anon control must replay the probe target and body bytes', anon.exchangeId)
  }
  if (anon.status < 200 || anon.status >= 500 || anon.status === 408 || anon.status === 429) {
    return verdict('anon_control_inconclusive', `anon control status ${anon.status} is inconclusive`, anon.exchangeId)
  }
  if (carries(anonR.res, full)) return verdict('public_resource', 'anon control response exposes the canary', anon.exchangeId)
  const lo = Math.min(probe.seq, anon.seq)
  for (const r of ordered) {
    const f = r.f
    if (f.seq < seed.seq && carries(r.res, full)) return verdict('canary_predates_seed', 'canary appeared in a response before the seed', f.exchangeId)
    if (f.seq >= horizon) break
    const victimSide = norm(f.tenantId) === seedTenant || norm(f.principalId) === owner
    if (victimSide && f.seq > lo) return verdict('anon_window_tainted', 'victim activity between probe and anon control', f.exchangeId)
    const g = f.shareGrant
    if (victimSide && g !== undefined) {
      const t = norm(g?.target)
      if (!t || t === probeTenant || t === probePrincipal || PUBLIC_TARGETS.has(t)) {
        return verdict('intervening_share_grant', 'victim share/grant reaches the probe tenant or public', f.exchangeId)
      }
    }
  }
  return verdict('confirmed', 'host-minted canary flowed seed request -> cross-tenant probe response under clean custody', probe.exchangeId)
}
