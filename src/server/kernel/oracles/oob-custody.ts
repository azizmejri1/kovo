/**
 * `oob-custody` oracle (pure, sync, fail-closed) for `ssrf` / `xxe` / `blind_oob`. Confirms only an HTTP(S)
 * collector callback carrying the probe token whose HMAC binding (run, exchange, origin) the kernel re-verifies
 * (and the collector attested), received in (probe sent, ended + grace], plus a silent inert-carrier control twin
 * (own signed token, same origin/method/route/slot) watched at least as long as the probe callback took.
 * DNS-only hits never confirm; a fetched inert control means a generic prefetcher.
 */
import { verifySignedOobCustodyToken, type OobCustodyCode } from './flow-canary.ts'
import { normalizeHttpOrigin } from './sca-corroborated-cve.ts'

export type OobCustodyVulnClass = 'ssrf' | 'xxe' | 'blind_oob'

/** One host collector receipt attributed to an arm's token. */
export interface OobCollectorHit {
  readonly token: string
  readonly tokenRunId: string
  /** Collector listener protocol (`http`, `https`, `dns`, ...); only `http` / `https` can confirm. */
  readonly protocol: string
  /** Host collector's own HMAC check; the kernel re-verifies independently and both must agree. */
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
}

/** One request arm that carried a host-minted OOB token in `carrierSlot`. */
export interface OobCarrierArm {
  readonly exchangeId: string
  /** `live` = fetchable carrier (probe); `inert` = non-fetching carrier of the same slot (control twin). */
  readonly carrierRole: 'live' | 'inert'
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** Collector watch for this arm's token closed at this time (all hits up to it are in `oobHits`). */
  readonly observedUntilMs: number
  readonly oobHits: readonly OobCollectorHit[]
}

export interface OobCustodyInput {
  readonly vulnClass: string
  readonly runId: string
  readonly hmacKey: string | Uint8Array
  readonly graceMs?: number
  readonly probe: OobCarrierArm
  readonly inertControl?: OobCarrierArm | null
  /** Tokens already spent as proof by earlier verdicts (replay guard). */
  readonly consumedTokens?: ReadonlySet<string>
}

export type OobCustodyReasonCode =
  | 'confirmed'
  | 'oob_unsupported_class'
  | 'oob_malformed_input'
  | 'oob_no_hit'
  | 'oob_token_mismatch'
  | 'oob_dns_only'
  | 'oob_run_mismatch'
  | 'oob_hmac_unverified'
  | 'oob_bad_signature'
  | 'oob_replayed'
  | 'oob_token_minted_after_send'
  | 'oob_out_of_window'
  | 'oob_missing_inert_control'
  | 'oob_control_not_structural_twin'
  | 'oob_control_not_independent'
  | 'oob_control_token_unverified'
  | 'oob_control_window_too_short'
  | 'oob_inert_control_fetched'

export interface OobCustodyVerdict {
  readonly oracle: 'oob_custody'
  readonly confirmed: boolean
  readonly reasonCode: OobCustodyReasonCode
  readonly reason: string
  readonly probeExchangeId: string | null
  readonly controlExchangeId: string | null
  readonly hitReceivedAtMs: number | null
}

const SUPPORTED_CLASSES: ReadonlySet<string> = new Set(['ssrf', 'xxe', 'blind_oob'])
const CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https'])
const MAX_GRACE_MS = 60_000
const FALLBACK_GRACE_MS = 15_000
/** Kernel-side cap mirrored from `verifySignedOobCustodyToken` (token age at receipt). */
const TOKEN_AGE_CAP_MS = 600_000
const MAX_HITS_PER_ARM = 64
const MAX_FIELD_CHARS = 2048

/** Hit-stage ordering: the furthest stage any hit reached decides the rejection reason. */
const HIT_STAGES: readonly OobCustodyReasonCode[] = Object.freeze([
  'oob_token_mismatch',
  'oob_dns_only',
  'oob_run_mismatch',
  'oob_hmac_unverified',
  'oob_bad_signature',
  'oob_replayed',
  'oob_token_minted_after_send',
  'oob_out_of_window',
  'confirmed',
])

function verdict(
  reasonCode: OobCustodyReasonCode,
  reason: string,
  probeExchangeId: string | null = null,
  controlExchangeId: string | null = null,
  hitReceivedAtMs: number | null = null,
): OobCustodyVerdict {
  return Object.freeze({
    oracle: 'oob_custody' as const,
    confirmed: reasonCode === 'confirmed',
    reasonCode,
    reason,
    probeExchangeId,
    controlExchangeId,
    hitReceivedAtMs,
  })
}

const okText = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_FIELD_CHARS
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0

/** `kovo-oob1.<issuedAtMs>.<sig>` issued-at, or null (format itself is re-checked by the signature verifier). */
function tokenIssuedAtMs(token: string): number | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const n = Number(parts[1])
  return Number.isSafeInteger(n) && n > 0 ? n : null
}

function armShapeOk(a: OobCarrierArm | null | undefined): a is OobCarrierArm {
  if (!a || typeof a !== 'object') return false
  if (!okText(a.exchangeId) || !okText(a.origin) || !okText(a.method) || !okText(a.pathTemplate)) return false
  if (!okText(a.carrierSlot) || !okText(a.token) || normalizeHttpOrigin(a.origin) === null) return false
  if (!okMs(a.startedAtMs) || !okMs(a.endedAtMs) || !okMs(a.observedUntilMs)) return false
  if (a.endedAtMs < a.startedAtMs || a.observedUntilMs < a.endedAtMs) return false
  return Array.isArray(a.oobHits) && a.oobHits.length <= MAX_HITS_PER_ARM
}

function signatureCode(token: string, arm: OobCarrierArm, input: OobCustodyInput, atMs: number): OobCustodyCode {
  return verifySignedOobCustodyToken(token, {
    runNonce: input.runId,
    probeExchangeId: arm.exchangeId,
    targetOrigin: arm.origin,
    hmacKey: input.hmacKey,
    receivedAtMs: atMs,
    windowMs: TOKEN_AGE_CAP_MS,
    // A non-`Set` replay ledger reaches the verifier as-is and fails closed (never silently emptied).
    consumedTokens: (input.consumedTokens ?? new Set<string>()) as Set<string>,
  }).reasonCode
}

/** Furthest stage one probe hit reaches; `confirmed` = HTTP(S), run-bound, doubly HMAC-verified, in window. */
function hitStage(hit: OobCollectorHit, input: OobCustodyInput, windowEndMs: number): OobCustodyReasonCode {
  const probe = input.probe
  if (!hit || typeof hit !== 'object' || hit.token !== probe.token || !okMs(hit.receivedAtMs)) return 'oob_token_mismatch'
  if (typeof hit.protocol !== 'string' || !CONFIRMING_PROTOCOLS.has(hit.protocol.toLowerCase())) return 'oob_dns_only'
  if (hit.tokenRunId !== input.runId) return 'oob_run_mismatch'
  if (hit.hmacVerified !== true) return 'oob_hmac_unverified'
  const sig = signatureCode(hit.token, probe, input, hit.receivedAtMs)
  if (sig === 'oob_replayed') return 'oob_replayed'
  if (sig === 'oob_out_of_window') return 'oob_out_of_window'
  if (sig !== 'ok') return 'oob_bad_signature'
  const issuedAt = tokenIssuedAtMs(hit.token)
  if (issuedAt === null || issuedAt > probe.startedAtMs) return 'oob_token_minted_after_send'
  if (!(hit.receivedAtMs > probe.startedAtMs && hit.receivedAtMs <= windowEndMs)) return 'oob_out_of_window'
  return 'confirmed'
}

const HIT_REASONS: Readonly<Record<string, string>> = Object.freeze({
  oob_token_mismatch: 'no collector hit carries the probe token',
  oob_dns_only: 'only non-HTTP (DNS) callbacks observed; resolver or prefetch noise cannot prove a server-side fetch',
  oob_run_mismatch: 'collector hit is bound to a different run',
  oob_hmac_unverified: 'host collector did not verify the token HMAC',
  oob_bad_signature: 'kernel HMAC re-verification of the probe token failed',
  oob_replayed: 'probe token was already spent as proof',
  oob_token_minted_after_send: 'probe token was issued after the probe request was sent',
  oob_out_of_window: 'callback arrived outside [probe sent, probe ended + grace]',
})

/** Pure synchronous OOB custody verdict over a probe arm and its inert-carrier control twin. */
export function evaluateOobCustody(input: OobCustodyInput): OobCustodyVerdict {
  if (!input || typeof input !== 'object' || !SUPPORTED_CLASSES.has(String(input.vulnClass))) {
    return verdict('oob_unsupported_class', 'oob-custody covers ssrf, xxe and blind_oob only')
  }
  const grace = input.graceMs ?? FALLBACK_GRACE_MS
  const probe = input.probe
  if (!okText(input.runId) || !Number.isSafeInteger(grace) || grace < 0 || grace > MAX_GRACE_MS) {
    return verdict('oob_malformed_input', 'runId or graceMs is missing or out of bounds')
  }
  if (!armShapeOk(probe) || probe.carrierRole !== 'live') {
    return verdict('oob_malformed_input', 'probe arm is malformed or is not the live carrier')
  }
  if (probe.oobHits.length === 0) return verdict('oob_no_hit', 'collector observed no callback for the probe', probe.exchangeId)

  const windowEndMs = probe.endedAtMs + grace
  let best = -1
  let hitAt: number | null = null
  for (const hit of probe.oobHits) {
    const code = hitStage(hit, input, windowEndMs)
    best = Math.max(best, HIT_STAGES.indexOf(code))
    // Earliest confirming callback = the probe's observed latency (bounds the control's required watch).
    if (code === 'confirmed' && (hitAt === null || hit.receivedAtMs < hitAt)) hitAt = hit.receivedAtMs
  }
  const probeCode = HIT_STAGES[best] ?? 'oob_token_mismatch'
  if (probeCode !== 'confirmed' || hitAt === null) {
    return verdict(probeCode, HIT_REASONS[probeCode] ?? 'probe callback rejected', probe.exchangeId)
  }

  const ctrl = input.inertControl
  if (ctrl === null || ctrl === undefined) {
    return verdict('oob_missing_inert_control', 'no inert-carrier control twin; generic URL prefetch cannot be excluded', probe.exchangeId)
  }
  if (!armShapeOk(ctrl) || ctrl.carrierRole !== 'inert') {
    return verdict('oob_malformed_input', 'inert control arm is malformed or is not an inert carrier', probe.exchangeId)
  }
  const cid = ctrl.exchangeId
  const sameShape =
    normalizeHttpOrigin(ctrl.origin) === normalizeHttpOrigin(probe.origin) &&
    ctrl.method.toUpperCase() === probe.method.toUpperCase() &&
    ctrl.pathTemplate === probe.pathTemplate &&
    ctrl.carrierSlot === probe.carrierSlot
  if (!sameShape) {
    return verdict('oob_control_not_structural_twin', 'control differs from the probe in origin, method, route or carrier slot', probe.exchangeId, cid)
  }
  if (cid === probe.exchangeId || ctrl.token === probe.token) {
    return verdict('oob_control_not_independent', 'control reuses the probe exchange or token', probe.exchangeId, cid)
  }
  const ctrlIssued = tokenIssuedAtMs(ctrl.token)
  if (signatureCode(ctrl.token, ctrl, input, ctrl.observedUntilMs) !== 'ok' || ctrlIssued === null || ctrlIssued > ctrl.startedAtMs) {
    return verdict('oob_control_token_unverified', 'control token is not a host-minted run/exchange-bound token', probe.exchangeId, cid)
  }
  if (ctrl.observedUntilMs - ctrl.startedAtMs < hitAt - probe.startedAtMs) {
    return verdict('oob_control_window_too_short', 'control was watched for less time than the probe callback took', probe.exchangeId, cid)
  }
  if (ctrl.oobHits.length !== 0) {
    return verdict('oob_inert_control_fetched', 'inert-carrier control also triggered a callback (generic prefetch/crawl)', probe.exchangeId, cid)
  }
  return verdict('confirmed', 'HTTP callback with kernel-verified run-bound token; inert control twin stayed silent', probe.exchangeId, cid, hitAt)
}
