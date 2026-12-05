/**
 * Trace-proof compiler value sources: economic-equation inference, sealing eligibility predicates,
 * JSON-binding templates, and request entity extraction.
 * Split verbatim out of `src/server/trace-proof-compiler.ts` (the public facade).
 */
import { isStaticRouteLiteral } from '../../core/url/static-route-literal.ts'
import {
  EMAIL_VAL_RE,
  ENTITY_SEG_RE,
  getHeaderCI,
  ID_KEY_RE,
  JS_IDENT_RE,
  REPEATED_CHAR_RE,
  SHORT_SKIP_RE,
  SIMPLE_ENTITY_ID_RE,
  tryParseJson,
  UNIQUE_KEY_RE,
  UUID_VAL_RE,
} from './trace-proof-compiler-constants.ts'
import { shannonEntropy } from './trace-proof-compiler-host.ts'
import type { ExtractedSource, RecordedRequestExchange } from './trace-proof-compiler-types.ts'

/** Zero-RegExp O(n) scanner returning true when a raw JSON object string repeats any key in the same object scope. */
export function hasDuplicateJsonKey(raw?: string): boolean {
  if (typeof raw !== 'string') return false
  const s = raw.trim()
  if (s.length < 7 || s[0] !== '{') return false
  const scopes: Array<Set<string> | null> = []
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i)
    if (c === 123) {
      scopes.push(new Set())
      continue
    }
    if (c === 91) {
      scopes.push(null)
      continue
    }
    if (c === 125 || c === 93) {
      scopes.pop()
      continue
    }
    if (c !== 34) continue
    const start = i + 1
    let end = start
    while (end < s.length) {
      const ch = s.charCodeAt(end)
      if (ch === 92) {
        end += 2
        continue
      }
      if (ch === 34) break
      end += 1
    }
    const str = s.slice(start, end)
    i = end
    let j = end + 1
    while (
      j < s.length &&
      (s.charCodeAt(j) === 32 ||
        s.charCodeAt(j) === 9 ||
        s.charCodeAt(j) === 10 ||
        s.charCodeAt(j) === 13)
    )
      j += 1
    const top = scopes[scopes.length - 1]
    if (top && j < s.length && s.charCodeAt(j) === 58) {
      if (top.has(str)) return true
      top.add(str)
    }
  }
  return false
}
export type ValidEconomicEquation =
  | 'balance_minting'
  | 'over_refund'
  | 'underpaid_fulfillment'
  | 'ineligible_discount'
const ECON_PAID_KEYS = new Set([
  'paidamount',
  'paid_amount',
  'paid',
  'paidcents',
  'paid_cents',
  'orderamount',
  'order_amount',
  'amountpaid',
  'amount_paid',
  'totalpaid',
  'total_paid',
])
const ECON_REFUND_KEYS = new Set([
  'refundedtotal',
  'refunded_total',
  'baselinerefunded',
  'baseline_refunded',
  'refundedamount',
  'refunded_amount',
  'refunded',
  'totalrefunded',
  'total_refunded',
])
const ECON_BALANCE_KEYS = new Set([
  'balance',
  'balances',
  'balancecents',
  'balance_cents',
  'walletbalance',
  'wallet_balance',
  'accountbalance',
  'account_balance',
  'availablebalance',
  'available_balance',
  'credits',
  'creditbalance',
  'credit_balance',
  'entries',
  'transactions',
  'ledger',
])
const ECON_FULFILLED_KEYS = new Set([
  'fulfilledvalue',
  'fulfilled_value',
  'ordertotal',
  'order_total',
  'totalamount',
  'total_amount',
  'itemvalue',
  'subtotal',
  'price',
  'value',
])
const ECON_STATE_KEYS = new Set([
  'fulfillmentstate',
  'fulfillment_state',
  'orderstatus',
  'order_status',
  'status',
  'state',
])
const ECON_DISCOUNT_KEYS = new Set([
  'discountapplied',
  'discount_applied',
  'discountamount',
  'discount_amount',
  'discount',
])
const ECON_THRESHOLD_KEYS = new Set([
  'requiredthreshold',
  'required_threshold',
  'minorderamount',
  'min_order_amount',
  'minimumsubtotal',
  'threshold',
  'minspend',
])
/** Infer a valid `economic_conservation` equation enum value supported by the confirmation kernel. */
export function inferEconomicEquationFromJson(json: unknown): ValidEconomicEquation {
  if (!json || typeof json !== 'object') return 'balance_minting'
  let hasPaid = false,
    hasRefund = false,
    hasBalance = false,
    hasFulfilled = false,
    hasState = false,
    hasDiscount = false,
    hasThreshold = false
  const walk = (node: unknown, depth: number): void => {
    if (depth > 3 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      if (depth === 0 && node.length > 0) hasBalance = true
      return
    }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const lk = k.toLowerCase()
      if (typeof v === 'number' && Number.isFinite(v)) {
        if (ECON_PAID_KEYS.has(lk)) hasPaid = true
        if (ECON_REFUND_KEYS.has(lk)) hasRefund = true
        if (ECON_BALANCE_KEYS.has(lk)) hasBalance = true
        if (ECON_FULFILLED_KEYS.has(lk)) hasFulfilled = true
        if (ECON_DISCOUNT_KEYS.has(lk)) hasDiscount = true
        if (ECON_THRESHOLD_KEYS.has(lk)) hasThreshold = true
      } else if (typeof v === 'string' && v.trim()) {
        if (ECON_STATE_KEYS.has(lk)) hasState = true
      } else if (Array.isArray(v) && ECON_BALANCE_KEYS.has(lk)) {
        hasBalance = true
      } else if (v && typeof v === 'object') {
        if (ECON_BALANCE_KEYS.has(lk)) hasBalance = true
        walk(v, depth + 1)
      }
    }
  }
  walk(json, 0)
  if (hasPaid && hasRefund) return 'over_refund'
  if (hasBalance) return 'balance_minting'
  if (hasPaid && hasFulfilled && hasState) return 'underpaid_fulfillment'
  if (hasThreshold && hasDiscount) return 'ineligible_discount'
  return 'balance_minting'
}
export function inferEconomicEquation(readbackEx?: RecordedRequestExchange): ValidEconomicEquation {
  return inferEconomicEquationFromJson(
    readbackEx?.responseJson !== undefined
      ? readbackEx.responseJson
      : tryParseJson(readbackEx?.responseBody),
  )
}
const isEligible = (v: string, blocked: ReadonlySet<string>): boolean => {
  const t = v.trim()
  return (
    t.length >= 6 &&
    !t.toLowerCase().includes('[redacted') &&
    !blocked.has(t.toLowerCase()) &&
    !REPEATED_CHAR_RE.test(t) &&
    new Set(t).size >= 3
  )
}
const canSeal = (v: string, blocked: ReadonlySet<string>): boolean =>
  isEligible(v, blocked) && shannonEntropy(v.trim()) >= 1.2
/** C9-A: a static endpoint route literal (e.g. an `x-*` matched-path echo) is never a sealable capability. */
export const canSealSource = (src: ExtractedSource, blocked: ReadonlySet<string>): boolean =>
  !isStaticRouteLiteral(src.value) &&
  (src.kind === 'jsonUrlQuery'
    ? src.value.trim().length >= 8 &&
      isEligible(src.value, blocked) &&
      shannonEntropy(src.value.trim()) >= 1.5
    : canSeal(src.value, blocked))
const PLAIN_SLUG_RE = /^[a-z][a-z_-]{1,31}$/i
export const isPlainNonSecretSlug = (src: ExtractedSource): boolean =>
  src.kind === 'jsonPath' &&
  !src.isSecretKey &&
  !isSignedUrlSource(src) &&
  PLAIN_SLUG_RE.test(src.value.trim()) &&
  !/\d/.test(src.value.trim())
export const isShortDynamicId = (src: ExtractedSource, blocked: ReadonlySet<string>): boolean => {
  const t = src.value.trim()
  return (
    src.kind === 'jsonPath' &&
    Boolean(src.isIdKey) &&
    t.length >= 2 &&
    t.length <= 16 &&
    !blocked.has(t.toLowerCase()) &&
    !SHORT_SKIP_RE.test(t) &&
    (/^\d{2,}$/.test(t) || (/[a-z]/i.test(t) && /\d/.test(t)))
  )
}
export const isCreatedResourceId = (
  ex: RecordedRequestExchange,
  src: ExtractedSource,
  blocked: ReadonlySet<string>,
): boolean => {
  if (ex.method.toUpperCase() !== 'POST' || (ex.status !== 200 && ex.status !== 201)) return false
  if (src.kind !== 'jsonPath' || !src.jsAccess || src.isSecretKey || isSignedUrlSource(src))
    return false
  const t = src.value.trim()
  return (
    t.length >= 4 &&
    t.length <= 128 &&
    !t.toLowerCase().includes('[redacted') &&
    !blocked.has(t.toLowerCase()) &&
    !REPEATED_CHAR_RE.test(t)
  )
}
export const isVerifiableBindingDigest = (raw: string): boolean => {
  const t = raw.trim()
  if (t.length < 5 || t.length > 2048 || /\s/.test(t) || /\[redacted/i.test(t)) return false
  const unique = new Set(t).size,
    h = shannonEntropy(t)
  if (
    (t.length >= 8 && /\d/.test(t) && /[a-z]/i.test(t) && unique >= 4 && h >= 2.0) ||
    (t.length >= 16 && unique >= 8 && h >= 3.0)
  )
    return true
  if (/^\d+$/.test(t)) return false
  return (
    UUID_VAL_RE.test(t) ||
    /^[0-9a-f]{8,}$/i.test(t) ||
    ((t.includes('-') || t.includes('_')) && /\d/.test(t)) ||
    (/^[a-z0-9]{6,}$/i.test(t) && /[a-z]/i.test(t) && /\d/.test(t))
  )
}
export const requestEchoesValue = (ex: RecordedRequestExchange, val: string): boolean => {
  if (!val) return false
  const pq = ex.pathAndQuery || '/'
  if (pq.includes(val)) return true
  if (typeof ex.requestBody === 'string' && ex.requestBody.includes(val)) return true
  if (ex.requestJson !== undefined) {
    try {
      if (JSON.stringify(ex.requestJson).includes(val)) return true
    } catch {
      /* ignore */
    }
  }
  return false
}
export const buildTemplate = (parts: Array<{ lit?: string; expr?: string }>): string =>
  parts.every(p => p.expr === undefined)
    ? JSON.stringify(parts.map(p => p.lit ?? '').join(''))
    : `\`${parts.map(p => (p.expr !== undefined ? `\${${p.expr}}` : (p.lit ?? '').replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$\{/g, '\\${'))).join('')}\``
export function renderJsonBindings(
  node: unknown,
  prefix: string,
  resolve: (val: string, path: string, isString: boolean) => string | undefined,
): string {
  if (typeof node === 'string' || typeof node === 'number')
    return resolve(String(node), prefix, typeof node === 'string') ?? JSON.stringify(node)
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (Array.isArray(node))
    return `[${node.map((x, i) => renderJsonBindings(x, `${prefix}[${i}]`, resolve)).join(', ')}]`
  return `{ ${Object.entries(node as Record<string, unknown>)
    .map(
      ([k, v]) =>
        `${JS_IDENT_RE.test(k) ? k : JSON.stringify(k)}: ${renderJsonBindings(v, prefix ? `${prefix}.${k}` : k, resolve)}`,
    )
    .join(', ')} }`
}
export function detectUniqueFields(bodyJson: unknown, bound: ReadonlySet<string>): string[] {
  const out: string[] = []
  const walk = (n: unknown, pre: string, d: number): void => {
    if (d > 3 || !n || typeof n !== 'object' || Array.isArray(n)) return
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      const p = pre ? `${pre}.${k}` : k
      if (
        typeof v === 'string' &&
        !bound.has(p) &&
        (UNIQUE_KEY_RE.test(k) || EMAIL_VAL_RE.test(v.trim()))
      )
        out.push(p)
      else if (v && typeof v === 'object') walk(v, p, d + 1)
    }
  }
  walk(bodyJson, '', 0)
  return out
}
const isSignedUrlValue = (v: string): boolean => {
  const t = v.trim()
  return (
    /^https?:\/\//i.test(t) ||
    (t.startsWith('/') &&
      !t.startsWith('//') &&
      (t.includes('?') || /\/[a-zA-Z0-9._-]{16,}/.test(t)))
  )
}
export const isSignedUrlSource = (src: ExtractedSource): boolean =>
  isSignedUrlValue(src.value) || Boolean(src.kind === 'jsonPath' && src.isUrlKey)
export const appendEncodedKv = (
  parts: Array<{ lit?: string; expr?: string }>,
  pairs: Array<{ k: string; expr?: string; raw?: string }>,
): void => {
  pairs.forEach((qp, i) => {
    if (i > 0) parts.push({ lit: '&' })
    if (qp.expr !== undefined)
      parts.push({ lit: `${encodeURIComponent(qp.k)}=` }, { expr: qp.expr })
    else parts.push({ lit: `${encodeURIComponent(qp.k)}=${encodeURIComponent(qp.raw ?? '')}` })
  })
}
export function extractRequestEntities(
  ex: RecordedRequestExchange,
  blocked: ReadonlySet<string>,
): string[] {
  const out: string[] = []
  const add = (v: string) => {
    const t = v.trim()
    if (
      ENTITY_SEG_RE.test(t) &&
      !blocked.has(t.toLowerCase()) &&
      !SHORT_SKIP_RE.test(t) &&
      !out.includes(t)
    )
      out.push(t)
  }
  const isStructuredId = (t: string): boolean =>
    !/^\d+$/.test(t) &&
    (SIMPLE_ENTITY_ID_RE.test(t) ||
      UUID_VAL_RE.test(t) ||
      /^[a-zA-Z]{2,16}[_-][a-zA-Z0-9_-]*\d[a-zA-Z0-9_-]*$/.test(t))
  const rawPq = ex.pathAndQuery || '/',
    qIdx = rawPq.indexOf('?')
  const rawPath = qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq,
    rawQuery = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  rawPath.split('/').forEach((seg, idx) => {
    if (idx >= 1 && seg) {
      try {
        add(decodeURIComponent(seg))
      } catch {
        add(seg)
      }
    }
  })
  if (rawQuery) {
    for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
      const t = v.trim()
      if (ID_KEY_RE.test(k) || isStructuredId(t)) add(t)
    }
  }
  const walkBody = (node: unknown, depth: number, lastKey: string): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') {
      const t = String(node).trim()
      if (ID_KEY_RE.test(lastKey) || (typeof node === 'string' && isStructuredId(t))) add(t)
    } else if (Array.isArray(node)) {
      for (let i = 0; i < Math.min(node.length, 25); i += 1) walkBody(node[i], depth + 1, lastKey)
    } else if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>))
        walkBody(v, depth + 1, k)
    }
  }
  const body = ex.requestJson !== undefined ? ex.requestJson : tryParseJson(ex.requestBody)
  if (body !== undefined) walkBody(body, 0, '')
  else if (
    typeof ex.requestBody === 'string' &&
    (getHeaderCI(ex.requestHeaders, 'content-type') ?? '')
      .toLowerCase()
      .includes('application/x-www-form-urlencoded')
  ) {
    for (const [k, v] of new URLSearchParams(ex.requestBody).entries()) {
      const t = v.trim()
      if (ID_KEY_RE.test(k) || isStructuredId(t)) add(t)
    }
  }
  return out
}
