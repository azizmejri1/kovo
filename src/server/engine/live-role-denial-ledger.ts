/**
 * Same-tenant live role-denial ledger (`layer: engine`, run-scoped defensive differential record). Indexes principal
 * exchanges by (origin, METHOD, pathAndQuery, canonical body) and pairs an owner control (2xx, decoded `ok`, substantive)
 * with a member variant denial (403, typed `denied` 2xx envelope, or GET page denial: 401/403/non-self redirect vs owner
 * 200) by a DIFFERENT principal of the SAME non-empty tenant under non-credential header parity. Anonymous / cross-tenant
 * never pair; bodies are decoded once and dropped (only ids, statuses, hashed keys kept). `LIVE_ROLE_DENIAL_LEDGER_BUDGETS`.
 */
import { createHash } from 'node:crypto'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import {
  decodeProtocolResponse,
  isSemanticDenial,
  isSemanticSuccess,
} from '../protocol/operation-ir.ts'
import { isPlainObj, parseJsonSafe } from '../protocol/slot-codec-framings.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import type { LiveDynamicDenialWitness } from '../verify/inline/live-dynamic-role-premises.ts'
import { CSRF_HEADER_NAMES } from './captured-wire-vault.ts'

export const LIVE_DENIAL_LEDGER_PAIRS_RECORDED = 'rbac.live_denial_ledger.pairs_recorded'
export const LIVE_DENIAL_LEDGER_TRUNCATED = 'rbac.live_denial_ledger.truncated'

export interface LiveRoleDenialExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  /** `credKey`: persona / principal id (`null` or anonymous => never recorded); `tenant`: its tenant (empty => never paired). */
  readonly status: number
  readonly credKey: string | null
  readonly tenant: string | null
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string | null
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}
export type LiveRoleDenialKind = 'operation_denial' | 'page_denial'
export interface LiveRoleDenialPair {
  readonly kind: LiveRoleDenialKind
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly tenant: string
  readonly ownerCredKey: string
  readonly memberCredKey: string
  readonly ownerExchangeId: string
  readonly memberExchangeId: string
  readonly memberStatus: number
  /** First principal-shaped GET 2xx by the member AFTER its denial (the member session was still live), else `null`. */
  readonly memberAliveExchangeId: string | null
}
export type LiveRoleDenialCounter =
  | typeof LIVE_DENIAL_LEDGER_PAIRS_RECORDED
  | typeof LIVE_DENIAL_LEDGER_TRUNCATED
export interface LiveRoleDenialLedgerOptions {
  readonly count?: (counter: LiveRoleDenialCounter) => void
  readonly maxPairs?: number
}

type MemberClass = 'typed_denied' | 'forbidden' | 'unauth' | 'redirect_away'
interface Classified {
  readonly seq: number
  readonly key: string
  readonly parity: string
  readonly exchangeId: string
  readonly pathAndQuery: string
  readonly status: number
  readonly origin: string
  readonly method: string
  readonly credKey: string
  readonly tenant: string
  readonly member: MemberClass | null
  readonly snapshot: RecordedRequestExchange
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}
interface AliveEvent {
  readonly seq: number
  readonly exchangeId: string
  readonly snapshot: RecordedRequestExchange
}
interface LedgerRecord {
  readonly pair: LiveRoleDenialPair
  readonly memberSeq: number
  readonly ownerSnapshot: RecordedRequestExchange
  readonly memberSnapshot: RecordedRequestExchange
  readonly aliveSnapshot: RecordedRequestExchange | null
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}
/** Credential-carrying + anti-forgery + broker-owned framing headers: excluded from the request-header parity check. */
const PARITY_EXCLUDED: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS,
  ...BROKER_OWNED_HEADERS,
  ...CSRF_HEADER_NAMES,
  'x-antiforgery-token',
  'connection',
  'transfer-encoding',
  'keep-alive',
  'te',
  'upgrade',
  'accept-encoding',
])
const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS
const ANON_CRED_KEYS: ReadonlySet<string> = new Set([
  'anon',
  'anonymous',
  'unauthenticated',
  'none',
])
const PAGE_DENIAL_CLASSES: ReadonlySet<MemberClass> = new Set([
  'forbidden',
  'unauth',
  'redirect_away',
])
const OPERATION_DENIAL_CLASSES: ReadonlySet<MemberClass> = new Set(['forbidden', 'typed_denied'])
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')
const is2xx = (s: number): boolean => s >= 200 && s < 300
/** Key-sorted JSON text; `null` past `maxCanonicalBodyDepth` (the caller then keys on the verbatim trimmed body). */
function stable(v: unknown, depth: number): string | null {
  if (depth > B.maxCanonicalBodyDepth) return null
  if (!Array.isArray(v) && !isPlainObj(v)) return JSON.stringify(v) ?? 'null'
  const arr = Array.isArray(v),
    parts: string[] = []
  for (const k of arr ? [...v.keys()] : Object.keys(v).sort()) {
    const inner = stable((v as Record<string | number, unknown>)[k], depth + 1)
    if (inner === null) return null
    parts.push(arr ? inner : `${JSON.stringify(k)}:${inner}`)
  }
  return arr ? `[${parts.join(',')}]` : `{${parts.join(',')}}`
}
function canonicalBody(body: string | null | undefined): string {
  if (typeof body !== 'string' || body.trim().length === 0) return ''
  const parsed = parseJsonSafe(body)
  return (parsed.ok ? stable(parsed.value, 0) : null) ?? body.trim()
}
function parityOf(headers: Readonly<Record<string, string>> | undefined): string {
  const rows = Object.entries(headers ?? {}).map(
    ([k, v]) => [k.trim().toLowerCase(), String(v).trim()] as const,
  )
  return sha(
    rows
      .filter(([k]) => !PARITY_EXCLUDED.has(k))
      .map(([k, v]) => `${k}:${v}`)
      .sort()
      .join('\n'),
  )
}
/** Typed principal identity record: `id`|`userId`|`memberId` AND `email`|`username`, top-level or under `user`/`data`/`data.user`. */
function isPrincipalShaped(body: string | null | undefined): boolean {
  const parsed = parseJsonSafe(body ?? undefined)
  if (!parsed.ok || !isPlainObj(parsed.value)) return false
  const shaped = (o: Record<string, unknown>): boolean =>
    ['id', 'userId', 'memberId'].some(k => typeof o[k] === 'string' || typeof o[k] === 'number') &&
    ['email', 'username'].some(k => typeof o[k] === 'string')
  if (shaped(parsed.value)) return true
  const keys = Object.keys(parsed.value),
    only = keys.length === 1 ? parsed.value[keys[0]!] : undefined
  if (isPlainObj(only) && shaped(only)) return true
  const data = parsed.value.data
  if (isPlainObj(data) && isPlainObj(data.user) && shaped(data.user)) return true
  const user = parsed.value.user
  return isPlainObj(user) && shaped(user)
}
const REDIRECT_HEADERS: ReadonlySet<string> = new Set([
  'location',
  'x-nextjs-redirect',
  'x-action-redirect',
])
function redirectHeaderOf(headers: Readonly<Record<string, string>> | undefined): string {
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (REDIRECT_HEADERS.has(k.toLowerCase()) && v.trim()) return v.trim()
  }
  return ''
}
function isNonSelfRedirect(ex: LiveRoleDenialExchange): boolean {
  const base = `${ex.origin}${ex.pathAndQuery}`
  const rawLoc = redirectHeaderOf(ex.responseHeaders)
  const low = rawLoc.toLowerCase()
  const loc = low.endsWith(';replace')
    ? rawLoc.slice(0, -8).trim()
    : low.endsWith(';push')
      ? rawLoc.slice(0, -5).trim()
      : rawLoc
  if (!loc || !URL.canParse(base) || !URL.canParse(loc, base)) return false
  const from = new URL(base),
    to = new URL(loc, base)
  return to.origin !== from.origin || to.pathname !== from.pathname
}
const SNAPSHOT_STRIPPED_HEADERS: ReadonlySet<string> = new Set([
  ...BROKER_OWNED_HEADERS,
  ...CSRF_HEADER_NAMES,
  'x-antiforgery-token',
])
function toWitnessSnapshot(
  ex: LiveRoleDenialExchange,
  origin: string,
  method: string,
  credKey: string,
  seq: number,
): RecordedRequestExchange {
  const reqHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(ex.requestHeaders ?? {})) {
    if (!SNAPSHOT_STRIPPED_HEADERS.has(k.trim().toLowerCase())) reqHeaders[k] = v
  }
  const reqParsed = parseJsonSafe(ex.requestBody ?? undefined)
  const resParsed = parseJsonSafe(ex.responseBody ?? undefined)
  return {
    exchangeId: ex.exchangeId,
    origin,
    method,
    pathAndQuery: ex.pathAndQuery,
    persona: credKey,
    status: ex.status,
    requestHeaders: reqHeaders,
    ...(typeof ex.requestBody === 'string' ? { requestBody: ex.requestBody } : {}),
    ...(reqParsed.ok ? { requestJson: reqParsed.value } : {}),
    responseHeaders: { ...(ex.responseHeaders ?? {}) },
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...(resParsed.ok ? { responseJson: resParsed.value } : {}),
    timestampMs: seq,
  }
}

export class LiveRoleDenialLedger {
  private readonly count: (counter: LiveRoleDenialCounter) => void
  private readonly maxPairs: number
  private readonly index = new Map<string, Classified[]>()
  private readonly entryKeys = new Set<string>()
  private readonly pairKeys = new Set<string>()
  private readonly records: LedgerRecord[] = []
  private readonly lastDenialSeq = new Map<string, number>()
  private readonly alive = new Map<string, AliveEvent[]>()
  private readonly aliveTargets = new Map<string, string>()
  private seq = 0

  constructor(opts: LiveRoleDenialLedgerOptions = {}) {
    this.count = opts.count ?? (() => undefined)
    this.maxPairs = Math.min(opts.maxPairs ?? B.maxPairs, B.maxPairs)
  }

  get pairsRecorded(): number {
    return this.records.length
  }
  pairs(): readonly LiveRoleDenialPair[] {
    return Object.freeze(this.records.map(r => r.pair))
  }

  /** Observed principal-shaped GET endpoint for `(credKey, origin)` (used to re-check session liveness post-denial). */
  aliveProbeTarget(credKey: string, origin: string): string | null {
    const key = `${credKey.trim()}|${origin.trim().toLowerCase().replace(/\/+$/, '')}`
    return this.aliveTargets.get(key) ?? null
  }

  /** Plain-data denial witnesses (`owner`, `member`, `memberAlive` exchanges) for dynamic kernel premise resolution. */
  witnesses(filter?: {
    readonly origin?: string
    readonly tenant?: string
    readonly memberCredKey?: string
  }): readonly LiveDynamicDenialWitness[] {
    const wantOrigin = filter?.origin?.trim().toLowerCase().replace(/\/+$/, '')
    const wantTenant = filter?.tenant?.trim().toLowerCase()
    const wantMember = filter?.memberCredKey?.trim().toLowerCase()
    const out: LiveDynamicDenialWitness[] = []
    for (const r of this.records) {
      if (wantOrigin && r.pair.origin !== wantOrigin) continue
      if (wantTenant && r.pair.tenant !== wantTenant) continue
      if (wantMember && r.pair.memberCredKey.toLowerCase() !== wantMember) continue
      out.push(
        Object.freeze({
          kind: r.pair.kind,
          origin: r.pair.origin,
          method: r.pair.method,
          pathAndQuery: r.pair.pathAndQuery,
          tenant: r.pair.tenant,
          ownerExchange: r.ownerSnapshot,
          memberExchange: r.memberSnapshot,
          memberAliveExchange: r.aliveSnapshot,
          ...(r.routeModuleId ? { routeModuleId: r.routeModuleId } : {}),
          ...(r.routeExclusiveVerified !== undefined
            ? { routeExclusiveVerified: r.routeExclusiveVerified }
            : {}),
          ...(r.sharedScopeIds?.length ? { sharedScopeIds: r.sharedScopeIds } : {}),
        }),
      )
    }
    return Object.freeze(out)
  }

  recordExchange(ex: LiveRoleDenialExchange): void {
    const c = this.classify(ex)
    if (!c) return
    const slot = this.index.get(c.key) ?? []
    for (const prior of slot) {
      if (c.member === null && prior.member !== null) this.tryPair(c, prior)
      else if (c.member !== null && prior.member === null) this.tryPair(prior, c)
    }
    const entryKey = `${c.key}|${c.credKey}|${c.member ?? 'owner'}|${c.parity}`
    if (this.entryKeys.has(entryKey)) return
    const full =
      (!this.index.has(c.key) && this.index.size >= B.maxIndexedKeys) ||
      slot.length >= B.maxEntriesPerKey
    if (full) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.entryKeys.add(entryKey)
    this.index.set(c.key, [...slot, c])
  }

  /** Explicit owner-control vs member-variant pair (same rules as auto-pairing); `true` when recorded. */
  recordPair(owner: LiveRoleDenialExchange, member: LiveRoleDenialExchange): boolean {
    const o = this.classify(owner),
      m = this.classify(member)
    return Boolean(o && m && o.member === null && m.member !== null && this.tryPair(o, m))
  }

  dispose(): void {
    for (const m of [
      this.index,
      this.lastDenialSeq,
      this.alive,
      this.aliveTargets,
      this.entryKeys,
      this.pairKeys,
    ])
      m.clear()
    this.records.length = 0
  }

  /** Decode once (bodies dropped after this call); `null` = never indexable (anonymous, tenantless, or no differential side). */
  private classify(ex: LiveRoleDenialExchange): Classified | null {
    const credKey = (ex.credKey ?? '').trim()
    if (!credKey || ANON_CRED_KEYS.has(credKey.toLowerCase())) return null
    const seq = (this.seq += 1),
      method = ex.method.trim().toUpperCase(),
      origin = ex.origin.trim().toLowerCase().replace(/\/+$/, '')
    const snapshot = toWitnessSnapshot(ex, origin, method, credKey, seq)
    if (method === 'GET' && is2xx(ex.status) && isPrincipalShaped(ex.responseBody)) {
      const targetKey = `${credKey}|${origin}`
      if (this.aliveTargets.has(targetKey) || this.aliveTargets.size < B.maxIndexedKeys)
        this.aliveTargets.set(targetKey, ex.pathAndQuery)
      this.noteAlive(credKey, ex.exchangeId, seq, snapshot)
    }
    const tenant = (ex.tenant ?? '').trim().toLowerCase()
    if (!tenant) return null
    const body = ex.responseBody ?? ''
    const dRes = decodeProtocolResponse(
      {
        origin: ex.origin,
        method,
        path: ex.pathAndQuery,
        headers: ex.requestHeaders,
        body: ex.requestBody ?? undefined,
      },
      { status: ex.status, headers: ex.responseHeaders, body },
    )
    let member: MemberClass | null
    if (
      (ex.status >= 300 && ex.status < 400 && isNonSelfRedirect(ex)) ||
      (is2xx(ex.status) && redirectHeaderOf(ex.responseHeaders) !== '' && isNonSelfRedirect(ex))
    )
      member = 'redirect_away'
    else if (
      is2xx(ex.status) &&
      isSemanticSuccess(dRes) &&
      dRes.hasSubstantiveData &&
      body.trim().length > 0
    )
      member = null
    else if (is2xx(ex.status) && isSemanticDenial(dRes)) member = 'typed_denied'
    else if (ex.status === 403) member = 'forbidden'
    else if (ex.status === 401) member = 'unauth'
    else return null
    if (member !== null) this.noteDenial(credKey, seq)
    const key = `${origin}|${method}|${ex.pathAndQuery}|${sha(canonicalBody(ex.requestBody))}`
    const { exchangeId, pathAndQuery, status } = ex,
      parity = parityOf(ex.requestHeaders)
    return {
      seq,
      key,
      parity,
      exchangeId,
      pathAndQuery,
      status,
      origin,
      method,
      credKey,
      tenant,
      member,
      snapshot,
      ...(ex.routeModuleId ? { routeModuleId: ex.routeModuleId } : {}),
      ...(ex.routeExclusiveVerified !== undefined
        ? { routeExclusiveVerified: ex.routeExclusiveVerified }
        : {}),
      ...(ex.sharedScopeIds?.length ? { sharedScopeIds: ex.sharedScopeIds } : {}),
    }
  }

  private tryPair(o: Classified, m: Classified): boolean {
    if (
      o.key !== m.key ||
      o.tenant !== m.tenant ||
      o.parity !== m.parity ||
      o.credKey === m.credKey ||
      !m.member
    )
      return false
    const kind: LiveRoleDenialKind | null =
      m.method === 'GET' && o.status === 200 && PAGE_DENIAL_CLASSES.has(m.member)
        ? 'page_denial'
        : OPERATION_DENIAL_CLASSES.has(m.member)
          ? 'operation_denial'
          : null
    if (!kind) return false
    const pairKey = `${o.key}|${o.credKey}|${m.credKey}|${kind}`
    if (this.pairKeys.has(pairKey)) return false
    if (this.records.length >= this.maxPairs) {
      this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
      return false
    }
    this.pairKeys.add(pairKey)
    const aliveHit = (this.alive.get(m.credKey) ?? []).find(a => a.seq > m.seq) ?? null
    const routeModuleId = m.routeModuleId ?? o.routeModuleId
    const routeExclusiveVerified = m.routeExclusiveVerified ?? o.routeExclusiveVerified
    const sharedScopeIds = m.sharedScopeIds ?? o.sharedScopeIds
    this.records.push({
      memberSeq: m.seq,
      ownerSnapshot: o.snapshot,
      memberSnapshot: m.snapshot,
      aliveSnapshot: aliveHit?.snapshot ?? null,
      ...(routeModuleId ? { routeModuleId } : {}),
      ...(routeExclusiveVerified !== undefined ? { routeExclusiveVerified } : {}),
      ...(sharedScopeIds?.length ? { sharedScopeIds } : {}),
      pair: Object.freeze({
        kind,
        origin: o.origin,
        method: o.method,
        pathAndQuery: o.pathAndQuery,
        tenant: o.tenant,
        ownerCredKey: o.credKey,
        memberCredKey: m.credKey,
        ownerExchangeId: o.exchangeId,
        memberExchangeId: m.exchangeId,
        memberStatus: m.status,
        memberAliveExchangeId: aliveHit?.exchangeId ?? null,
      }),
    })
    this.count(LIVE_DENIAL_LEDGER_PAIRS_RECORDED)
    return true
  }

  private noteDenial(credKey: string, seq: number): void {
    if (this.lastDenialSeq.has(credKey) || this.lastDenialSeq.size < B.maxIndexedKeys)
      this.lastDenialSeq.set(credKey, seq)
    else this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
  }

  /** First principal-shaped GET 2xx per denial window of `credKey`; back-fills that member's alive-less earlier pairs. */
  private noteAlive(
    credKey: string,
    exchangeId: string,
    seq: number,
    snapshot: RecordedRequestExchange,
  ): void {
    const denied = this.lastDenialSeq.get(credKey),
      events = this.alive.get(credKey) ?? []
    if (denied === undefined || (events.at(-1)?.seq ?? -1) > denied) return
    const full =
      (events.length === 0 && this.alive.size >= B.maxIndexedKeys) ||
      events.length >= B.maxEntriesPerKey
    if (full) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.alive.set(credKey, [...events, { seq, exchangeId, snapshot }])
    for (const [i, r] of this.records.entries()) {
      if (
        r.pair.memberCredKey !== credKey ||
        r.pair.memberAliveExchangeId !== null ||
        r.memberSeq >= seq
      )
        continue
      this.records[i] = {
        ...r,
        aliveSnapshot: snapshot,
        pair: Object.freeze({ ...r.pair, memberAliveExchangeId: exchangeId }),
      }
    }
  }
}
