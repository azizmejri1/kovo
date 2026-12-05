/**
 * Trace-proof compiler constants and exchange primitives: header/key vocabularies with no ratchet pins,
 * protocol-operation decoding (read vs. mutation, canonical operation keys), and small JSON/path helpers.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import { type DecodedRequest, decodeProtocolRequest } from '../../protocol/index.ts'
import { type CanonicalOperationKey, mintOperationKey } from '../../protocol/operation-key.ts'
import type { RecordedRequestExchange, StepPlan } from './trace-proof-compiler-types.ts'

export const HOP_BY_HOP = new Set(
  'host content-length connection keep-alive proxy-connection transfer-encoding te trailer upgrade accept-encoding dnt'.split(
    ' ',
  ),
)
// Audit #6 D21: framework routing selectors (e.g. a Server Action id baked into a public page/chunk) are public build
// constants, never capabilities — always replayed literally so they can't fabricate a value_binding hop.
const FRAMEWORK_ROUTING_HDRS =
  'next-action next-router-state-tree next-router-prefetch next-router-segment-prefetch next-url rsc'.split(
    ' ',
  )
export const SKIP_TAINT_HDRS = new Set([
  ...HOP_BY_HOP,
  ...FRAMEWORK_ROUTING_HDRS,
  ...'authorization cookie proxy-authorization content-type accept accept-language user-agent origin referer cache-control pragma'.split(
    ' ',
  ),
])
/** Audit #10 D2b: host redaction placeholder (mirrors `REDACTION_SENTINEL_RE` in boundary/custody/derived.ts) incl. its URL-encoded form. */
export const UNIQUE_FRESH_IDENT_RE = /(?<![\w$])uniq_\d+(?![\w$])/g
export const URL_KEY_RE = /(?:url|href|download|redirect|callback)/i
export const ID_KEY_RE =
  /^(?:id|.*_id|.*Id|code|slug|ref|key|handle|job|order|export|invite|token)$/i
export const SHORT_SKIP_RE = /^(?:v\d+|0+|1|2|3|ok|no|on|id|en)$/i
export const ENTITY_SEG_RE = /^(?=.*\d)[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/
export const UUID_VAL_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
export const UNIQUE_KEY_RE =
  /^(?:email|e_?mail|username|user_?name|handle|slug|org_?slug|tenant_?slug|subdomain|account_?name)$/i
export const EMAIL_VAL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/,
  SIMPLE_ENTITY_ID_RE = /^[a-zA-Z]{2,20}[_-]\d{2,16}$/
export const REPEATED_CHAR_RE = /^(.)\1+$/,
  JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/
export const SIGNATURE_QUERY_KEYS = new Set(['sig', 'signature', 'hmac', 'x-amz-signature'])
export const INVALID_CONTROL_SIGNATURE = '0'.repeat(16)
export const AUTH_QUERY_KEYS = new Set([
  'sig',
  'signature',
  'hmac',
  'mac',
  'x-amz-signature',
  'token',
  'jwt',
  'access_token',
  'code',
  'state',
  'nonce',
  'ts',
  'timestamp',
  'expires',
  'exp',
])
export const ECONOMIC_CONSERVATION_CLASSES = new Set([
  'economic_conservation',
  'conserved_balance',
  'over_refund',
  'double_spend',
  'race_condition',
  'race',
  'race_double_spend',
  'race_burst',
])
const RACE_MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH'])
export const NON_TERMINAL_ENTITY_STATUSES = [
  'draft',
  'pending',
  'open',
  'created',
  'new',
  'queued',
  'ready',
  'unapproved',
  'unpaid',
  'waiting',
] as const
export const TERMINAL_ENTITY_STATUSES = [
  'approved',
  'completed',
  'finalized',
  'settled',
  'closed',
  'cancelled',
  'canceled',
  'paid',
  'archived',
  'revoked',
  'consumed',
  'used',
  'redeemed',
  'deleted',
  'rejected',
  'executed',
  'confirmed',
  'processed',
  'done',
  'expired',
] as const
// C8-S4: read/write and control/race identity come from the decoded protocol operation (Operation IR), never the raw HTTP
// verb alone: a GraphQL query over POST is a read, and two GraphQL mutations / Server Actions on one route are distinct ops.
const decodedOpByExchange = new WeakMap<RecordedRequestExchange, DecodedRequest>()
function decodeExchangeOp(ex: RecordedRequestExchange): DecodedRequest {
  let decoded = decodedOpByExchange.get(ex)
  if (!decoded) {
    decoded = decodeProtocolRequest({
      origin: ex.origin,
      method: ex.method || 'GET',
      path: ex.pathAndQuery || '/',
      headers: ex.requestHeaders,
      body: ex.requestJson ?? ex.requestBody,
    })
    decodedOpByExchange.set(ex, decoded)
  }
  return decoded
}
export const isReadExchange = (ex: RecordedRequestExchange): boolean =>
  decodeExchangeOp(ex).isReadOperation
export const isRaceMutationExchange = (ex: RecordedRequestExchange): boolean =>
  RACE_MUTATING_METHODS.has((ex.method || '').toUpperCase()) && !isReadExchange(ex)
/** Control/race target identity: `METHOD /clean/path` (+ `#<opId>` for multiplexed protocols); `path` overrides for path-agnostic op identity. */
export const exchangeOperationKey = (
  ex: RecordedRequestExchange,
  path = cleanControlPath(ex.pathAndQuery),
): CanonicalOperationKey =>
  mintOperationKey({ method: ex.method || 'GET', endpoint: path, opId: decodeExchangeOp(ex).opId })
export const stepClaimedDelta = (p: StepPlan): CanonicalOperationKey =>
  mintOperationKey({
    method: p.exchange.method,
    endpoint: p.deltaPath,
    opId: decodeExchangeOp(p.exchange).opId,
  })
export const slugifyChainId = (title: string): string => {
  const s = title
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 42)
  return s ? `trace_${s}` : 'trace_chain'
}
export function tryParseJson(raw?: string): unknown {
  if (typeof raw !== 'string') return undefined
  const t = raw.replace(/^\uFEFF/, '').trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try {
    return JSON.parse(t)
  } catch {
    return undefined
  }
}
export const getHeaderCI = (
  headers: Record<string, string> | undefined,
  name: string,
): string | undefined =>
  headers
    ? Object.entries(headers).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1]
    : undefined
export const normOrigin = (o?: string): string => {
  const t = (o ?? '').trim().replace(/\/+$/, '').toLowerCase()
  if (!t) return ''
  try {
    return new URL(t).origin.toLowerCase()
  } catch {
    return t
  }
}
export const cleanControlPath = (p?: string): string => {
  const raw = (p ?? '').split(/[?#]/, 1)[0] ?? ''
  const withSlash = raw.startsWith('/') ? raw : `/${raw}`
  return withSlash.replace(/\/+$/, '').toLowerCase() || '/'
}
