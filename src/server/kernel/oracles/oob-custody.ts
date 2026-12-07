/**
 * `oob-custody` oracle (pure, sync, fail-closed) for `ssrf` / `xxe` / `blind_oob`. Confirms only an HTTP(S)
 * collector callback carrying the probe token whose HMAC binding (run, exchange, origin) the kernel re-verifies
 * (and the collector attested), received in (probe sent, ended + grace], plus a silent inert-carrier control twin
 * (own signed token, same origin/method/route/slot) watched at least as long as the probe callback took.
 * DNS-only hits never confirm; a fetched inert control means a generic prefetcher. A callback alone only proves
 * the target fetched an external URL — exactly what a by-design "test webhook" does — so confirmation also needs a
 * boundary tier: Tier A (`response_secret_readback`, the probe response echoes the broker's per-token secret, a
 * full-read fetch) or Tier B (`internal_imds_boundary`, a host-attested `imds_hit` on the air-gapped internal IMDS
 * sentinel). Blind external-only custody fails closed as `oob_external_blind_webhook_only`.
 */
import { createHash } from 'node:crypto'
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

/** Host canary-broker receipt for an SSRF companion canary (`readback_served` / `imds_hit`). */
export interface OobBoundaryReceipt {
  readonly token: string
  readonly tokenRunId: string
  readonly receiptKind: string
  readonly protocol: string
  readonly receivedAtMs: number
  /** Broker-attested sha256 hex of the secret body it served (`responseSecretSha256` / `imdsCanaryTokenSha256`). */
  readonly servedSecretSha256: string
}

/** Boundary-tier evidence: host transcript planes of probe / control plus broker receipts. */
export interface OobBoundaryEvidence {
  /** Tier A: host-held 128-bit hex `responseSecret` + broker `readback_served` receipt. */
  readonly readback?: { readonly responseSecret: string; readonly receipt: OobBoundaryReceipt } | null
  /** Tier B: every broker receipt on the run's IMDS sentinel token over the watch. */
  readonly imdsReceipts?: readonly OobBoundaryReceipt[]
  /** Every request plane of the probe (line, headers, body) as host-recorded. */
  readonly probeRequestText: string
  readonly probeResponseBody: string
  readonly controlRequestText: string
  readonly controlResponseBody: string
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
  /** Tier A / Tier B evidence; absent = blind external callback (never confirms). */
  readonly boundary?: OobBoundaryEvidence | null
}

export type OobBoundaryTier = 'response_secret_readback' | 'internal_imds_boundary'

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
  | 'oob_external_blind_webhook_only'
  | 'oob_readback_unattested'
  | 'oob_readback_echo_not_isolated'
  | 'oob_imds_unattested'
  | 'oob_imds_control_overlap'

export interface OobCustodyVerdict {
  readonly oracle: 'oob_custody'
  readonly confirmed: boolean
  readonly reasonCode: OobCustodyReasonCode
  readonly reason: string
  readonly probeExchangeId: string | null
  readonly controlExchangeId: string | null
  readonly hitReceivedAtMs: number | null
  readonly boundaryTier: OobBoundaryTier | null
}

const SUPPORTED_CLASSES: ReadonlySet<string> = new Set(['ssrf', 'xxe', 'blind_oob'])
const CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https'])
const MAX_GRACE_MS = 60_000
const FALLBACK_GRACE_MS = 15_000
/** Kernel-side cap mirrored from `verifySignedOobCustodyToken` (token age at receipt). */
const TOKEN_AGE_CAP_MS = 600_000
const MAX_HITS_PER_ARM = 64
const MAX_FIELD_CHARS = 2048
const MAX_PLANE_CHARS = 1_048_576
const MAX_BOUNDARY_RECEIPTS = 64
const RESPONSE_SECRET_RE = /^[0-9a-f]{32}$/
const SHA256_HEX_RE = /^[0-9a-f]{64}$/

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
  boundaryTier: OobBoundaryTier | null = null,
): OobCustodyVerdict {
  return Object.freeze({
    oracle: 'oob_custody' as const,
    confirmed: reasonCode === 'confirmed',
    reasonCode,
    reason,
    probeExchangeId,
    controlExchangeId,
    hitReceivedAtMs,
    boundaryTier: reasonCode === 'confirmed' ? boundaryTier : null,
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
  const tier = boundaryTier(input, ctrl)
  if (tier.code === 'oob_malformed_input') {
    return verdict(tier.code, 'boundary evidence planes are malformed', probe.exchangeId, cid)
  }
  if (tier.code !== 'ok') return verdict(tier.code, BOUNDARY_REASONS[tier.code], probe.exchangeId, cid)
  const why = tier.tier === 'response_secret_readback'
    ? 'probe response read back the broker secret'
    : 'target reached the internal IMDS sentinel'
  const msg = `HTTP callback with kernel-verified run-bound token, silent inert twin; ${why}`
  return verdict('confirmed', msg, probe.exchangeId, cid, hitAt, tier.tier)
}

type BoundaryCode = 'oob_external_blind_webhook_only' | 'oob_readback_unattested' | 'oob_readback_echo_not_isolated'
  | 'oob_imds_unattested' | 'oob_imds_control_overlap'
type TierResult = { readonly code: 'ok'; readonly tier: OobBoundaryTier } | { readonly code: BoundaryCode | 'oob_malformed_input' }

const BOUNDARY_REASONS: Readonly<Record<BoundaryCode, string>> = Object.freeze({
  oob_external_blind_webhook_only: 'blind external callback only (by-design webhook shape); no secret readback or internal boundary hit',
  oob_readback_unattested: 'responseSecret readback is not bound to a broker-attested readback_served receipt in the probe window',
  oob_readback_echo_not_isolated: 'responseSecret appears in a request plane or in the inert control response (echo, not a fetch)',
  oob_imds_unattested: 'IMDS receipt is not a run-bound, broker-attested HTTP imds_hit in the probe window',
  oob_imds_control_overlap: 'an IMDS receipt falls inside the inert control watch, so it cannot be attributed to the probe',
})

const okPlane = (v: unknown): v is string => typeof v === 'string' && v.length <= MAX_PLANE_CHARS
const sha256Hex = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

/** Run-bound HTTP(S) broker receipt of `kind`, attested by a sha256 digest, not the inert control's token. */
function receiptOk(r: OobBoundaryReceipt | null | undefined, kind: string, input: OobCustodyInput, ctrl: OobCarrierArm): boolean {
  if (!r || typeof r !== 'object' || r.receiptKind !== kind || !okText(r.token) || r.token === ctrl.token) return false
  if (r.tokenRunId !== input.runId || !okMs(r.receivedAtMs)) return false
  if (typeof r.protocol !== 'string' || !CONFIRMING_PROTOCOLS.has(r.protocol.toLowerCase())) return false
  return typeof r.servedSecretSha256 === 'string' && SHA256_HEX_RE.test(r.servedSecretSha256)
}

/** Tier A: the probe response (only) echoes the broker secret whose digest the readback receipt attests. */
function readbackTier(b: OobBoundaryEvidence, input: OobCustodyInput, ctrl: OobCarrierArm): TierResult | null {
  const rb = b.readback
  if (rb === null || rb === undefined) return null
  const p = input.probe
  const secret = typeof rb === 'object' ? rb.responseSecret : undefined
  if (typeof secret !== 'string' || !RESPONSE_SECRET_RE.test(secret) || !receiptOk(rb.receipt, 'readback_served', input, ctrl)) {
    return { code: 'oob_readback_unattested' }
  }
  // The echo is in the probe's own response, so the fetch must land while that exchange was in flight.
  const at = rb.receipt.receivedAtMs
  if (rb.receipt.servedSecretSha256 !== sha256Hex(secret) || !(at > p.startedAtMs && at <= p.endedAtMs)) {
    return { code: 'oob_readback_unattested' }
  }
  const planes = [b.probeRequestText, b.controlRequestText, b.controlResponseBody].map(x => x.toLowerCase())
  if (planes.some(x => x.includes(secret))) return { code: 'oob_readback_echo_not_isolated' }
  return b.probeResponseBody.toLowerCase().includes(secret) ? { code: 'ok', tier: 'response_secret_readback' } : null
}

/** Tier B: all `imds_hit`s in the probe window (run-shared sentinel: stray hits void attribution), none in control. */
function imdsTier(b: OobBoundaryEvidence, input: OobCustodyInput, ctrl: OobCarrierArm): TierResult | null {
  const rs = b.imdsReceipts
  if (rs === undefined || (Array.isArray(rs) && rs.length === 0)) return null
  if (!Array.isArray(rs) || rs.length > MAX_BOUNDARY_RECEIPTS) return { code: 'oob_imds_unattested' }
  const p = input.probe
  const end = p.endedAtMs + (input.graceMs ?? FALLBACK_GRACE_MS)
  for (const r of rs) {
    if (!receiptOk(r, 'imds_hit', input, ctrl) || r.token === p.token) return { code: 'oob_imds_unattested' }
    if (r.receivedAtMs >= ctrl.startedAtMs && r.receivedAtMs <= ctrl.observedUntilMs) return { code: 'oob_imds_control_overlap' }
    if (!(r.receivedAtMs > p.startedAtMs && r.receivedAtMs <= end)) return { code: 'oob_imds_unattested' }
  }
  return { code: 'ok', tier: 'internal_imds_boundary' }
}

/** First proven tier (A before B); otherwise the most specific tier failure, else the blind-webhook veto. */
function boundaryTier(input: OobCustodyInput, ctrl: OobCarrierArm): TierResult {
  const b = input.boundary
  const blind: TierResult = { code: 'oob_external_blind_webhook_only' }
  if (b === null || b === undefined) return blind
  if (typeof b !== 'object') return { code: 'oob_malformed_input' }
  const planes = [b.probeRequestText, b.probeResponseBody, b.controlRequestText, b.controlResponseBody]
  if (!planes.every(okPlane)) return { code: 'oob_malformed_input' }
  const a = readbackTier(b, input, ctrl)
  if (a?.code === 'ok') return a
  const i = imdsTier(b, input, ctrl)
  if (i?.code === 'ok') return i
  return a ?? i ?? blind
}

/** Host-forwarded K4 tier, stamped on a host OOB event ONLY from a confirmed `evaluateOobCustody` verdict. */
export interface OobReceiptCustodyBoundary {
  readonly tier: OobBoundaryTier
  readonly probeExchangeId: string
}

const BOUNDARY_TIERS: ReadonlySet<string> = new Set<OobBoundaryTier>(['response_secret_readback', 'internal_imds_boundary'])

/**
 * Receipt-plane parity with K4 (`proof-receipt.ts` `rule === 'oob'`): a delivered callback alone is a by-design
 * webhook shape, so every cited event must carry a K4 boundary tier bound to the receipt's unique carrier exchange.
 */
export function oobReceiptBoundaryCode(
  events: readonly { readonly custodyBoundary?: OobReceiptCustodyBoundary | null }[],
  carrierExchangeId: string,
): 'ok' | 'oob_external_blind_webhook_only' {
  const bound = (b: OobReceiptCustodyBoundary | null | undefined): boolean =>
    Boolean(b) && typeof b === 'object' && BOUNDARY_TIERS.has(b!.tier) && okText(b!.probeExchangeId) &&
    b!.probeExchangeId === carrierExchangeId
  return events.length > 0 && events.every(e => bound(e?.custodyBoundary)) ? 'ok' : 'oob_external_blind_webhook_only'
}
