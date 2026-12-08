/**
 * Per-Run HMAC-Bound Nonce Ledger (`R3-16`).
 *
 * Backs `HostMintedOracle` with cryptographically bound per-run HMAC-SHA256 stamps:
 *   - One fresh 32-byte secret key per `runId` (generated via `crypto.randomBytes(32)`,
 *     NEVER exposed to workers or serialized into worker-facing metadata).
 *   - Every stamp is HMAC-bound to `{ runId, oracleId, armRole, origin, method, route,
 *     param, exchangeId, payloadDigest, mintedAtMs }` so cross-run, cross-oracle,
 *     cross-exchange, cross-arm, or cross-origin citations fail closed.
 *   - Hot-path probes stay strictly in memory (zero DB writes per probe); only **cited**
 *     stamps are handed to the injected `NonceLedgerPersistence` port so post-restart retests
 *     re-verify cleanly without DB bloat. The SQLite adapter lives in `storage/repos/nonces.ts`.
 *   - Pure kernel (W4-C1): zero I/O, zero module-level mutable state, and no wall clock — time comes
 *     from the injected `NonceLedgerOptions.now` clock. Per-run disposal (R2-08) is wired by the
 *     owner of each ledger instance via `disposeRun(runId)`.
 *   - Preserves non-nonce binding kinds (`persona_tenant`, `canary`, `state_ledger`,
 *     `crypto_signature`, etc.) for authz/economic/OOB oracles.
 */
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { sealHostMintedMacStamp, type HostMinted } from './evidence-provenance.ts'
import type { OracleBindingKind } from './oracle-spec.ts'

export type NonceOracleId = 'timing' | 'redirect' | 'boolean' | 'expression' | 'canary'

/** Authoritative mapping of non-nonce binding kinds preserved alongside nonce-bound oracles. */
export const NON_NONCE_ORACLE_BINDING_KINDS: ReadonlySet<OracleBindingKind> = new Set([
  'persona_tenant',
  'canary',
  'state_ledger',
  'crypto_signature',
  'none_ticketed',
])

export interface NonceBinding {
  readonly runId: string
  readonly oracleId: NonceOracleId
  readonly armRole?: string | null
  readonly origin?: string | null
  readonly method?: string | null
  readonly route?: string | null
  readonly param?: string | null
  readonly exchangeId?: string | null
}

export interface NonceStamp {
  readonly stampId: string
  readonly runId: string
  readonly oracleId: NonceOracleId
  readonly armRole: string | null
  readonly origin: string | null
  readonly method: string | null
  readonly route: string | null
  readonly param: string | null
  readonly exchangeId: string | null
  readonly payloadDigest: string
  readonly mac: string
  readonly mintedAtMs: number
}

export interface NonceVerifyExpected {
  readonly runId: string
  readonly oracleId: NonceOracleId
  readonly armRole?: string | null
  readonly origin?: string | null
  readonly method?: string | null
  readonly route?: string | null
  readonly param?: string | null
  readonly exchangeId?: string | null
  readonly payloadDigest?: string | null
}

export interface PersistedNonceStampRecord {
  readonly stamp: NonceStamp
  readonly payloadJson: string | null
  readonly citedAtMs: number
}

export interface NonceLedgerPersistence {
  saveRunKeyIfAbsent(runId: string, keyHex: string, createdAtMs: number): void
  loadRunKey(runId: string): string | null
  saveCitedStamp(record: PersistedNonceStampRecord): void
  loadCitedStamp(stampId: string): PersistedNonceStampRecord | null
  listCitedStampsForRun(runId: string): readonly PersistedNonceStampRecord[]
  deleteRun(runId: string): void
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i
const MAX_IN_MEMORY_STAMPS_PER_RUN = 4096

function normNullable(v: string | null | undefined): string | null {
  if (typeof v !== 'string') return null
  const t = v.trim()
  return t.length > 0 ? t : null
}

function normOrigin(v: string | null | undefined): string | null {
  const s = normNullable(v)
  return s ? s.replace(/\/+$/, '').toLowerCase() : null
}

function normMethod(v: string | null | undefined): string | null {
  const s = normNullable(v)
  return s ? s.toUpperCase() : null
}

function normRoute(v: string | null | undefined): string | null {
  const s = normNullable(v)
  if (!s) return null
  const noQuery = s.split('?')[0]!.split('#')[0]!
  return noQuery.replace(/\/+$/, '') || '/'
}

function normArmRole(v: string | null | undefined): string | null {
  const s = normNullable(v)
  return s ? s.toLowerCase() : null
}

export function hashNoncePayload(payload: unknown): string {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload ?? null)
  return createHash('sha256').update(serialized, 'utf8').digest('hex')
}

export function stampMatchesChallengeId(stampId: string, challengeId: string): boolean {
  return stampId === challengeId || stampId.startsWith(`${challengeId}@`)
}

function canonicalStampInput(stamp: Omit<NonceStamp, 'mac'>): string {
  return JSON.stringify({
    v: 1,
    stampId: stamp.stampId,
    runId: stamp.runId,
    oracleId: stamp.oracleId,
    armRole: stamp.armRole,
    origin: stamp.origin,
    method: stamp.method,
    route: stamp.route,
    param: stamp.param,
    exchangeId: stamp.exchangeId,
    payloadDigest: stamp.payloadDigest,
    mintedAtMs: stamp.mintedAtMs,
  })
}

function computeStampMac(key: Buffer, stamp: Omit<NonceStamp, 'mac'>): string {
  return createHmac('sha256', key).update(canonicalStampInput(stamp), 'utf8').digest('hex')
}

function constantTimeHexEqual(aHex: string, bHex: string): boolean {
  if (!SHA256_HEX_RE.test(aHex) || !SHA256_HEX_RE.test(bHex)) return false
  const a = Buffer.from(aHex.toLowerCase(), 'hex')
  const b = Buffer.from(bHex.toLowerCase(), 'hex')
  return a.length === b.length && timingSafeEqual(a, b)
}

interface InMemoryStampEntry {
  readonly stamp: HostMinted<NonceStamp>
  readonly payloadJson: string | null
  cited: boolean
}

export interface NonceLedgerOptions {
  readonly persistence?: NonceLedgerPersistence
  /**
   * Injected clock for `mintStamp` / `citeStamp` timestamps when the caller does not supply one.
   * Defaults to a deterministic `() => 0`; host callers that persist cited stamps inject a wall clock.
   */
  readonly now?: () => number
}

const DETERMINISTIC_ZERO_CLOCK = (): number => 0

/**
 * Per-run HMAC-SHA256 nonce ledger.
 *
 * Security invariants:
 *   1. Secret HMAC keys are strictly private (`#runKeys`), generated via `randomBytes(32)` per
 *      `runId`, and NEVER returned by any public method or included in any stamp/error.
 *   2. Hot-path `mintStamp` / `bindStampToExchange` NEVER write to SQLite.
 *   3. `citeStamp` persists ONLY cited stamps (+ the run key) so restart re-verification works.
 *   4. Cross-run, cross-oracle, cross-exchange, cross-arm, and cross-origin reuse fails closed.
 */
export class NonceLedger {
  readonly #runKeys = new Map<string, Buffer>()
  readonly #stampsByRun = new Map<string, Map<string, InMemoryStampEntry>>()
  readonly #persistence?: NonceLedgerPersistence
  readonly #clock: () => number

  constructor(options: NonceLedgerOptions = {}) {
    this.#persistence = options.persistence
    this.#clock = options.now ?? DETERMINISTIC_ZERO_CLOCK
  }

  private loadValidatedPersistedKey(runId: string): Buffer | null {
    const persistedHex = this.#persistence?.loadRunKey(runId)
    if (typeof persistedHex !== 'string' || !SHA256_HEX_RE.test(persistedHex)) return null
    return Buffer.from(persistedHex, 'hex')
  }

  private getOrCreateRunKey(runId: string): Buffer {
    const existing = this.#runKeys.get(runId)
    if (existing) return existing
    const key = this.loadValidatedPersistedKey(runId) ?? randomBytes(32)
    this.#runKeys.set(runId, key)
    return key
  }

  private lookupRunKey(runId: string): Buffer | null {
    const existing = this.#runKeys.get(runId)
    if (existing) return existing
    const key = this.loadValidatedPersistedKey(runId)
    if (!key) return null
    this.#runKeys.set(runId, key)
    return key
  }

  mintStamp(
    binding: NonceBinding,
    payload: unknown,
    options: { stampId?: string; mintedAtMs?: number; persistPayload?: boolean; payloadDigestOverride?: string } = {},
  ): HostMinted<NonceStamp> {
    const runId = normNullable(binding.runId)
    if (!runId) {
      throw new Error('NonceLedger.mintStamp requires a non-empty host runId.')
    }
    const stampId = normNullable(options.stampId) ?? `nst_${binding.oracleId}_${randomUUID()}`
    const key = this.getOrCreateRunKey(runId)
    const mintedAtMs = options.mintedAtMs ?? this.#clock()
    const payloadJson = options.persistPayload === false
      ? null
      : (typeof payload === 'string' ? payload : JSON.stringify(payload ?? null))
    const payloadDigest = payloadJson === null && options.payloadDigestOverride
      ? options.payloadDigestOverride
      : hashNoncePayload(payloadJson ?? payload)
    const body: Omit<NonceStamp, 'mac'> = {
      stampId,
      runId,
      oracleId: binding.oracleId,
      armRole: normArmRole(binding.armRole),
      origin: normOrigin(binding.origin),
      method: normMethod(binding.method),
      route: normRoute(binding.route),
      param: normNullable(binding.param),
      exchangeId: normNullable(binding.exchangeId),
      payloadDigest,
      mintedAtMs,
    }
    const mac = computeStampMac(key, body)
    const stamp = sealHostMintedMacStamp(Object.freeze({ ...body, mac }))
    this.storeInMemory(stamp, payloadJson)
    return stamp
  }

  /**
   * Derive a target/arm/exchange-bound child stamp (`<rootId>@<suffix>`) from an existing minted
   * stamp (in-memory only), preserving `payloadDigest`. Strictly monotonic (R3-16 C1b): a child
   * may ONLY fill `null` parent dimensions; overriding any non-null parent dimension with a
   * different value (or `null`) fails closed and returns `null`.
   */
  bindStamp(
    baseStamp: NonceStamp,
    binding: Partial<Omit<NonceBinding, 'runId' | 'oracleId'>>,
    suffix?: string,
  ): HostMinted<NonceStamp> | null {
    const baseRunId = normNullable(baseStamp.runId)
    if (!baseRunId) return null
    const entry = this.resolveEntry(baseStamp.stampId, baseRunId)
    if (!entry) return null
    const key = this.lookupRunKey(entry.stamp.runId)
    if (!key) return null
    const expectedMac = computeStampMac(key, entry.stamp)
    if (!constantTimeHexEqual(baseStamp.mac, expectedMac)) return null
    if (canonicalStampInput(baseStamp) !== canonicalStampInput(entry.stamp)) return null
    const mergeDim = (
      parent: string | null,
      requested: string | null | undefined,
      normalize: (value: string | null | undefined) => string | null,
    ): string | null | undefined => {
      if (requested === undefined) return parent
      const normReq = normalize(requested)
      if (parent !== null) return normReq === parent ? parent : undefined
      return normReq
    }
    const armRole = mergeDim(entry.stamp.armRole, binding.armRole, normArmRole)
    const origin = mergeDim(entry.stamp.origin, binding.origin, normOrigin)
    const method = mergeDim(entry.stamp.method, binding.method, normMethod)
    const route = mergeDim(entry.stamp.route, binding.route, normRoute)
    const param = mergeDim(entry.stamp.param, binding.param, normNullable)
    const exchangeId = mergeDim(entry.stamp.exchangeId, binding.exchangeId, normNullable)
    if (
      armRole === undefined || origin === undefined || method === undefined ||
      route === undefined || param === undefined || exchangeId === undefined
    ) {
      return null
    }
    const rootId = entry.stamp.stampId.split('@')[0]!
    const cleanSuffix = normNullable(suffix) ?? normNullable(binding.exchangeId) ?? normArmRole(binding.armRole) ?? randomUUID().slice(0, 8)
    return this.mintStamp(
      {
        runId: entry.stamp.runId,
        oracleId: entry.stamp.oracleId,
        armRole,
        origin,
        method,
        route,
        param,
        exchangeId,
      },
      entry.payloadJson,
      {
        stampId: `${rootId}@${cleanSuffix}`,
        mintedAtMs: entry.stamp.mintedAtMs,
        persistPayload: entry.payloadJson !== null,
        ...(entry.payloadJson === null ? { payloadDigestOverride: entry.stamp.payloadDigest } : {}),
      },
    )
  }

  /**
   * Derive a per-exchange HMAC-bound stamp from an existing minted stamp (in-memory only).
   * Binds `exchangeId` (and optional `armRole` / target refinements) with a deterministic
   * child stampId (`<parentStampId>@<exchangeId>`) while preserving `payloadDigest` so the
   * stamp cannot be cited on any other exchange or swapped onto another challenge payload.
   */
  bindStampToExchange(
    baseStamp: NonceStamp,
    exchangeId: string,
    armRole?: string | null,
    extra?: { origin?: string | null; method?: string | null; route?: string | null; param?: string | null },
  ): HostMinted<NonceStamp> | null {
    const cleanExId = normNullable(exchangeId)
    if (!cleanExId) return null
    return this.bindStamp(
      baseStamp,
      { ...extra, ...(armRole !== undefined ? { armRole } : {}), exchangeId: cleanExId },
      cleanExId,
    )
  }

  /**
   * Mark a minted stamp as **cited** and persist ONLY this stamp (and its run's HMAC key)
   * through the persistence port so post-restart retest re-verification succeeds without DB
   * writes on hot probes. `citedAtMs` defaults to the injected clock.
   */
  citeStamp(stampIdOrStamp: string | NonceStamp, options: { citedAtMs?: number; runId?: string } = {}): boolean {
    const isObj = typeof stampIdOrStamp !== 'string'
    const stampId = isObj ? stampIdOrStamp.stampId : stampIdOrStamp
    const scopedRunId = isObj ? normNullable(stampIdOrStamp.runId) : normNullable(options.runId)
    if (isObj && !scopedRunId) return false
    const entry = this.resolveEntry(stampId, scopedRunId)
    if (!entry) return false
    const key = this.lookupRunKey(entry.stamp.runId)
    if (!key) return false
    if (isObj) {
      const recomputedMac = computeStampMac(key, entry.stamp)
      if (
        !constantTimeHexEqual(entry.stamp.mac, recomputedMac)
        || !constantTimeHexEqual(stampIdOrStamp.mac, recomputedMac)
        || canonicalStampInput(stampIdOrStamp) !== canonicalStampInput(entry.stamp)
      ) {
        return false
      }
    }
    if (this.#persistence) {
      const persisted = this.#persistence.loadCitedStamp(entry.stamp.stampId)
      if (persisted && persisted.stamp.runId !== entry.stamp.runId) return false
      entry.cited = true
      const now = options.citedAtMs ?? this.#clock()
      this.#persistence.saveRunKeyIfAbsent(entry.stamp.runId, key.toString('hex'), now)
      this.#persistence.saveCitedStamp({
        stamp: entry.stamp,
        payloadJson: entry.payloadJson,
        citedAtMs: now,
      })
      return true
    }
    entry.cited = true
    return true
  }

  /**
   * Load persisted/in-memory non-secret payload JSON for a stamp ONLY after verifying its
   * per-run HMAC MAC, `runId` (when supplied), and `hashNoncePayload(payloadJson) === payloadDigest`
   * (B3: rejects tampered SQLite `payload_json` rows fail-closed).
   */
  getVerifiedPayload<T = unknown>(stampId: string, expectedRunId?: string | null): T | null {
    const normRun = normNullable(expectedRunId)
    const entry = this.resolveEntry(stampId, normRun)
    if (!entry || entry.payloadJson === null) return null
    const key = this.lookupRunKey(entry.stamp.runId)
    if (!key) return null
    const expectedMac = computeStampMac(key, entry.stamp)
    if (!constantTimeHexEqual(entry.stamp.mac, expectedMac)) return null
    if (normRun !== null && entry.stamp.runId !== normRun) return null
    if (hashNoncePayload(entry.payloadJson) !== entry.stamp.payloadDigest) return null
    try {
      return JSON.parse(entry.payloadJson) as T
    } catch {
      return null
    }
  }

  /**
   * Cryptographically verify a `NonceStamp` against its per-run HMAC key AND expected binding tuple.
   * B1: ZERO wildcards — whenever `expected.X !== undefined`, `stored.X` MUST be non-null and equal.
   * B3: Re-checks `hashNoncePayload(payloadJson) === stored.payloadDigest` whenever payload is stored.
   */
  verifyStamp(
    stamp: NonceStamp | null | undefined,
    expected: NonceVerifyExpected,
    options: { citeOnVerify?: boolean } = {},
  ): HostMinted<NonceStamp> | null {
    if (!stamp || typeof stamp.stampId !== 'string' || typeof stamp.mac !== 'string') return null
    const expectedRunId = normNullable(expected.runId)
    if (expectedRunId === null) return null
    const entry = this.resolveEntry(stamp.stampId, expectedRunId)
    if (!entry) return null
    const stored = entry.stamp
    if (stored.runId !== expectedRunId) return null
    const key = this.lookupRunKey(stored.runId)
    if (!key) return null

    // 1. Constant-time HMAC verification + payloadDigest integrity check.
    const recomputedMac = computeStampMac(key, stored)
    if (!constantTimeHexEqual(stored.mac, recomputedMac)) return null
    if (!constantTimeHexEqual(stamp.mac, recomputedMac)) return null
    if (canonicalStampInput(stamp) !== canonicalStampInput(stored)) return null
    if (entry.payloadJson !== null && hashNoncePayload(entry.payloadJson) !== stored.payloadDigest) return null

    // 2. Strict binding tuple checks (B1: fail closed on ANY missing/null or mismatched dimension).
    if (NON_NONCE_ORACLE_BINDING_KINDS.has(stored.oracleId as unknown as OracleBindingKind)) {
      if (stored.oracleId !== 'canary') return null
    }
    if (stored.oracleId !== expected.oracleId) return null

    if (expected.origin !== undefined) {
      const expOrigin = normOrigin(expected.origin)
      if (expOrigin === null || stored.origin === null || stored.origin !== expOrigin) return null
    } else if (stored.origin !== null) {
      return null
    }
    if (expected.method !== undefined) {
      const expMethod = normMethod(expected.method)
      if (expMethod === null || stored.method === null || stored.method !== expMethod) return null
    } else if (stored.method !== null) {
      return null
    }
    if (expected.route !== undefined) {
      const expRoute = normRoute(expected.route)
      if (expRoute === null || stored.route === null || stored.route !== expRoute) return null
    } else if (stored.route !== null) {
      return null
    }
    if (expected.param !== undefined) {
      const expParam = normNullable(expected.param)
      if (expParam === null || stored.param === null || stored.param !== expParam) return null
    } else if (stored.param !== null) {
      return null
    }
    if (expected.armRole !== undefined) {
      const expArmRole = normArmRole(expected.armRole)
      if (expArmRole === null || stored.armRole === null || stored.armRole !== expArmRole) return null
    } else if (stored.armRole !== null) {
      return null
    }
    if (expected.exchangeId !== undefined) {
      const expExchangeId = normNullable(expected.exchangeId)
      if (expExchangeId === null || stored.exchangeId === null || stored.exchangeId !== expExchangeId) return null
    } else if (stored.exchangeId !== null) {
      return null
    }

    if (expected.payloadDigest !== undefined) {
      const expDigest = normNullable(expected.payloadDigest)
      if (expDigest === null || stored.payloadDigest !== expDigest) return null
    }

    if (options.citeOnVerify) {
      this.citeStamp(stored)
    }
    return stored
  }

  /** Number of in-memory stamps currently tracked for a run (diagnostic/test helper). */
  inMemoryStampCount(runId?: string): number {
    if (runId !== undefined) {
      const normRunId = normNullable(runId)
      return normRunId ? (this.#stampsByRun.get(normRunId)?.size ?? 0) : 0
    }
    let total = 0
    for (const runMap of this.#stampsByRun.values()) total += runMap.size
    return total
  }

  /** Dispose all in-memory keys and stamps for a completed/deleted run (wired to `registerRunDisposer` by the ledger owner). */
  disposeRun(runId: string): void {
    const normRunId = normNullable(runId)
    if (!normRunId) return
    this.#runKeys.delete(normRunId)
    this.#stampsByRun.delete(normRunId)
  }

  private resolveEntry(stampId: string, scopedRunId?: string | null): InMemoryStampEntry | null {
    const normRun = normNullable(scopedRunId)
    if (normRun !== null) {
      const inMem = this.#stampsByRun.get(normRun)?.get(stampId)
      if (inMem) return inMem
    } else {
      let match: InMemoryStampEntry | null = null
      for (const runMap of this.#stampsByRun.values()) {
        const candidate = runMap.get(stampId)
        if (!candidate) continue
        if (match) return null // Ambiguous stampId across multiple runs without explicit runId → fail closed.
        match = candidate
      }
      if (match) return match
    }
    const persisted = this.#persistence?.loadCitedStamp(stampId)
    if (!persisted) return null
    if (normRun !== null && persisted.stamp.runId !== normRun) return null
    // B3: Cryptographically verify MAC and payloadDigest BEFORE hydrating any persisted SQLite row.
    const key = this.lookupRunKey(persisted.stamp.runId)
    if (!key) return null
    const expectedMac = computeStampMac(key, persisted.stamp)
    if (!constantTimeHexEqual(persisted.stamp.mac, expectedMac)) return null
    if (persisted.payloadJson !== null && hashNoncePayload(persisted.payloadJson) !== persisted.stamp.payloadDigest) {
      return null
    }
    const hydrated: InMemoryStampEntry = {
      stamp: sealHostMintedMacStamp(persisted.stamp),
      payloadJson: persisted.payloadJson,
      cited: true,
    }
    this.storeInMemory(hydrated.stamp, hydrated.payloadJson, true)
    return hydrated
  }

  private storeInMemory(stamp: HostMinted<NonceStamp>, payloadJson: string | null, cited = false): void {
    let runMap = this.#stampsByRun.get(stamp.runId)
    if (!runMap) {
      runMap = new Map<string, InMemoryStampEntry>()
      this.#stampsByRun.set(stamp.runId, runMap)
    }
    runMap.delete(stamp.stampId)
    runMap.set(stamp.stampId, { stamp, payloadJson, cited })
    if (runMap.size > MAX_IN_MEMORY_STAMPS_PER_RUN) {
      const oldest = runMap.keys().next().value
      if (oldest !== undefined) runMap.delete(oldest)
    }
  }
}
