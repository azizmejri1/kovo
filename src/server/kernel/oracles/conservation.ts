/**
 * Pure R3-05 universal impact oracle: economic / quota conservation under concurrency (Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. NEVER accepts caller-supplied balances or deltas: every number is
 * read from Plane-1 host-witnessed read responses via `extractWireLeaves` at ONE declared canonical leaf path (exactly
 * one numeric leaf per read, else reject). Requires:
 *   - host-asserted `zeroInterveningMutations === true` and monotonic host sequence numbers
 *     (`before < every mutation < after` per twin; the two twins' windows never interleave);
 *   - four GET/HEAD reads with one principal, credential fingerprint and `authorization` / `cookie` binding, shared by
 *     every mutation's principal + fingerprint (`read_binding_mismatch`);
 *   - a SERIAL control twin and a CONCURRENT burst issuing the same mutation multiset (surface, principal, credential
 *     fingerprint, request headers and body) against the same read surface from the same starting leaf value; the
 *     serial twin establishes the per-unit delta `d = Δserial / serialSuccesses` (non-zero); async `202`
 *     acknowledgements are never counted as settled;
 *   - a burst with `concurrency >= 2` and `>= 2` successful (200/201/204) mutations whose observed delta is a whole
 *     multiple `k·d` with `k ≠ min(burstSuccesses, serialSuccesses)` and `0 <= k <= burstSuccesses`:
 *     `k < min` is a lost update, `k > serialSuccesses` is over-admission. Non-multiples (unexplained drift) reject.
 */
import type { UniversalImpactVerdict } from './universal-impact.ts'
import {
  exchangeSurface, exchangeSucceeded, isReadMethod, requestHeaderValues, responseWireLeaves, wireHeaderValues, wireLeafNumberAt,
  witnessedExchangesError, type WitnessedWireExchange,
} from '../wire-leaves.ts'

export interface ConservationTwin {
  readonly before: WitnessedWireExchange
  readonly mutations: readonly WitnessedWireExchange[]
  readonly after: WitnessedWireExchange
}
export interface ConcurrentBurstTwin extends ConservationTwin {
  /** Host barrier width the burst was released with. */
  readonly concurrency: number
}
export interface EconomicConservationInput {
  /** Canonical wire-leaf path of the conserved balance / quota (e.g. `json:$.wallet.balance`). */
  readonly leafPath: string
  /** Host assertion: no mutation outside the twins touched the leaf during either window. */
  readonly zeroInterveningMutations: boolean
  readonly serialTwin: ConservationTwin
  readonly concurrentBurst: ConcurrentBurstTwin
}
export type EconomicConservationVerdict = UniversalImpactVerdict & { readonly oracleId: 'economic_conservation' }

// kovo-cap: physical:CONSERVATION_BURST_REQUESTS — burst / serial twins larger than this are not evaluated.
const MAX_TWIN_REQUESTS = 256
const SETTLED_SUCCESS: ReadonlySet<number> = new Set([200, 201, 204])
const LEAF_PATH_RE = /^(?:json|flight|form|multipart|xml|sse|hdr|cookie):\S+$/
const MULTIPLE_EPSILON = 1e-9

const verdict = (confirmed: boolean, subRule: string | null, rejectedBy: string | null, reason: string,
  evidence: Record<string, unknown> = {}): EconomicConservationVerdict =>
  Object.freeze({ confirmed, oracleId: 'economic_conservation' as const, subRule, rejectedBy, reason, evidence: Object.freeze(evidence) })
const reject = (rejectedBy: string, reason: string, evidence?: Record<string, unknown>): EconomicConservationVerdict =>
  verdict(false, null, rejectedBy, `Conservation violation not proven: ${reason}`, evidence)

const isTwin = (t: unknown): t is ConservationTwin =>
  Boolean(t && typeof t === 'object' && Array.isArray((t as ConservationTwin).mutations))
/**
 * Full request identity of one mutation: surface + acting binding + request headers + body. Comparing surfaces alone let
 * a burst split across personas (per-principal quotas), resend different amounts, or share one idempotency key while the
 * serial twin used distinct ones, any of which fakes a lost update / over-admission (R3-05 review, r305-c23-*).
 */
const fpOf = (m: WitnessedWireExchange): string => (typeof m.credentialFingerprint === 'string' ? m.credentialFingerprint.trim() : '')
const actor = (m: WitnessedWireExchange): string => JSON.stringify([m.principal.trim(), fpOf(m)])
/** Acting binding + credential headers of a read: all four reads must be the SAME persona's view (BH6-C23). */
const readBinding = (r: WitnessedWireExchange): string =>
  JSON.stringify([actor(r), requestHeaderValues(r, 'authorization').sort(), requestHeaderValues(r, 'cookie').sort()])
const mutationIdentity = (m: WitnessedWireExchange): string => JSON.stringify([
  exchangeSurface(m), m.principal.trim(), fpOf(m),
  [...wireHeaderValues(m.requestHeaders).values].map(([k, v]) => [k, [...v].map(x => x.trim()).sort()]),
  typeof m.requestBody === 'string' ? m.requestBody : '',
])
const mutationMultiset = (t: ConservationTwin): string => t.mutations.map(mutationIdentity).sort().join('\n')
const windowOf = (t: ConservationTwin): [number, number] => [t.before.seq, t.after.seq]

function twinOrderError(t: ConservationTwin, label: string): string | null {
  let prev = t.before.seq
  for (const m of t.mutations) {
    if (m.seq <= t.before.seq || m.seq >= t.after.seq) return `${label}_mutation_outside_read_window`
    if (label === 'serial' && m.seq <= prev) return 'serial_mutations_not_sequential'
    prev = m.seq
  }
  return t.before.seq < t.after.seq ? null : `${label}_reads_not_monotonic`
}

/** Economic conservation verdict over a serial control twin and a concurrent burst. */
export function evaluateEconomicConservation(input: EconomicConservationInput): EconomicConservationVerdict {
  if (input === null || typeof input !== 'object') return reject('missing_input', 'no input')
  if (typeof input.leafPath !== 'string' || !LEAF_PATH_RE.test(input.leafPath)) return reject('invalid_leaf_path', 'no canonical leaf path declared')
  if (input.zeroInterveningMutations !== true) return reject('intervening_mutations_not_excluded', 'the host could not exclude intervening mutations')
  const s = input.serialTwin, b = input.concurrentBurst
  if (!isTwin(s)) return reject('missing_serial_twin', 'a serial control twin is required')
  if (!isTwin(b)) return reject('missing_concurrent_burst', 'a concurrent burst is required')
  if (s.mutations.length === 0 || s.mutations.length > MAX_TWIN_REQUESTS || b.mutations.length > MAX_TWIN_REQUESTS) {
    return reject('twin_size_out_of_bounds', 'twin mutation counts are out of bounds')
  }
  const exErr = witnessedExchangesError([
    [s.before, 'serial_before'], [s.after, 'serial_after'], [b.before, 'burst_before'], [b.after, 'burst_after'],
    ...s.mutations.map((m, i) => [m, `serial_mutation_${i}`] as const), ...b.mutations.map((m, i) => [m, `burst_mutation_${i}`] as const),
  ])
  if (exErr) return reject(exErr, 'every read and mutation must be a distinct host-witnessed exchange')
  if (!Number.isSafeInteger(b.concurrency) || b.concurrency < 2 || b.concurrency > b.mutations.length) {
    return reject('burst_not_concurrent', 'the burst needs concurrency >= 2 within its mutation count')
  }
  const orderErr = twinOrderError(s, 'serial') ?? twinOrderError(b, 'burst')
  if (orderErr) return reject(orderErr, 'host sequence numbers are not monotonic')
  const [s0, s1] = windowOf(s), [b0, b1] = windowOf(b)
  if (!(s1 < b0 || b1 < s0)) return reject('twin_windows_interleave', 'the serial and burst windows overlap')
  const readSurface = exchangeSurface(s.before)
  if ([s.after, b.before, b.after].some(r => exchangeSurface(r) !== readSurface) || ![s.before, s.after, b.before, b.after].every(exchangeSucceeded)) {
    return reject('read_surface_mismatch', 'all four reads must be successful reads of one surface')
  }
  if (s.mutations.length !== b.mutations.length || mutationMultiset(s) !== mutationMultiset(b)) {
    return reject('twin_workload_mismatch', 'serial twin and burst must issue identical request multisets')
  }
  // Persona A's serial view vs persona B's burst view (per-user quotas) fakes a lost update / over-admission.
  const reads = [s.before, s.after, b.before, b.after], bind = readBinding(s.before)
  if (!reads.every(r => isReadMethod(r.method) && readBinding(r) === bind) || ![...s.mutations, ...b.mutations].every(m => actor(m) === actor(s.before))) {
    return reject('read_binding_mismatch', 'all four reads and every mutation must use one principal / credential binding')
  }
  if (s.mutations.some(m => exchangeSurface(m) === readSurface)) return reject('mutation_is_read_surface', 'a mutation hit the read surface')
  if ([...s.mutations, ...b.mutations].some(m => m.status === 202)) return reject('async_mutation_unsettled', '202 Accepted is not a settled effect')
  const vals = [s.before, s.after, b.before, b.after].map(r => {
    const set = responseWireLeaves(r)
    return set.truncated ? null : wireLeafNumberAt(set.leaves, input.leafPath)
  })
  if (vals.some(v => v === null)) return reject('conservation_leaf_missing_or_non_numeric', 'each read needs exactly one numeric leaf at the path')
  const [sb, sa, bb, ba] = vals as [number, number, number, number]
  if (sb !== bb) return reject('twins_start_state_mismatch', 'serial twin and burst start from different leaf values')
  const sOk = s.mutations.filter(m => m.status !== null && SETTLED_SUCCESS.has(m.status)).length
  const bOk = b.mutations.filter(m => m.status !== null && SETTLED_SUCCESS.has(m.status)).length
  if (sOk < 1) return reject('serial_twin_no_success', 'the serial twin admitted no mutation')
  if (bOk < 2) return reject('burst_insufficient_successes', 'the burst needs >= 2 successful mutations')
  const unit = (sa - sb) / sOk
  if (!Number.isFinite(unit) || unit === 0) return reject('serial_twin_no_unit_effect', 'the serial twin established no per-unit delta')
  const k = (ba - bb) / unit, kr = Math.round(k)
  const evidence = { leafPath: input.leafPath, serialSuccesses: sOk, burstSuccesses: bOk, unitMultiple: k, concurrency: b.concurrency }
  if (!Number.isFinite(k) || Math.abs(k - kr) > MULTIPLE_EPSILON * Math.max(1, Math.abs(k))) {
    return reject('burst_delta_not_unit_multiple', 'the burst delta is not explained by the per-unit delta (unattributed drift)', evidence)
  }
  if (kr === Math.min(bOk, sOk)) return reject('burst_conserved', 'the concurrent burst conserved the balance / quota (clean twin)', evidence)
  if (kr < 0 || kr > bOk) return reject('burst_delta_outside_admitted_range', 'the burst delta exceeds what its successes can explain', evidence)
  const subRule = kr > sOk ? 'over_admission' : 'lost_update'
  return verdict(true, subRule, null, `Concurrent burst violated conservation (${subRule}) relative to the serial control twin.`, {
    ...evidence, serialWindow: [s0, s1], burstWindow: [b0, b1],
  })
}
