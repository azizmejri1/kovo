import { redactHost } from './redact-host.ts'

/** Encoded-form expansion of exact secret values (split from `src/server/redact.ts`). */

function htmlEscapeBasic(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function jsonUnicodeEscape(value: string): string {
  return value.replace(
    /[<>&'"=\\/+]/g,
    ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`,
  )
}

function collectEncodingForms(
  value: string,
  minEncodedLength: number,
  forms: Set<string>,
  allowCookieSubValue: boolean,
): void {
  forms.add(value)
  const add = (candidate: string, floor = minEncodedLength) => {
    if (candidate && candidate !== value && candidate.length >= floor) forms.add(candidate)
  }
  const encoded = encodeURIComponent(value)
  if (encoded !== value) {
    add(encoded, Math.max(6, minEncodedLength))
    const lowerEncoded = encoded.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
    add(lowerEncoded, Math.max(6, minEncodedLength))
    if (encoded.includes('%20')) {
      add(encoded.replaceAll('%20', '+'), Math.max(6, minEncodedLength))
      add(lowerEncoded.replaceAll('%20', '+'), Math.max(6, minEncodedLength))
    }
    // Double URL-encoding (upper & lower hex) catches double-encoded reflection/redirect channels.
    const doubleEncoded = encodeURIComponent(encoded)
    add(doubleEncoded, Math.max(8, minEncodedLength))
    const lowerDoubleEncoded = doubleEncoded.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
    add(lowerDoubleEncoded, Math.max(8, minEncodedLength))
  }
  const buf = Buffer.from(value, 'utf8')
  const b64 = buf.toString('base64')
  add(b64)
  add(b64.replace(/=+$/, ''))
  const b64UrlEnc = encodeURIComponent(b64)
  if (b64UrlEnc !== b64) add(b64UrlEnc)
  const b64url = buf.toString('base64url')
  add(b64url)
  // Hex encoding (lower + upper) for secrets >= 6 bytes to avoid colliding with short hex words.
  if (buf.length >= 6) {
    const hexLower = buf.toString('hex')
    add(hexLower, Math.max(12, minEncodedLength * 2))
    add(hexLower.toUpperCase(), Math.max(12, minEncodedLength * 2))
  }
  const jsonEscaped = JSON.stringify(value).slice(1, -1)
  add(jsonEscaped)
  if (/[<>&'"=\\/+]/.test(value)) {
    add(jsonUnicodeEscape(value), Math.max(6, minEncodedLength))
  }
  if (value.includes('/')) {
    add(value.replaceAll('/', '\\/'))
    add(jsonEscaped.replaceAll('/', '\\/'))
  }
  if (/[&<>"']/.test(value)) {
    const htmlEsc = htmlEscapeBasic(value)
    add(htmlEsc)
    if (value.includes("'")) add(htmlEsc.replaceAll('&#39;', '&#x27;'))
  }
  // Cookie value-only stripping: if a registered secret is a `name=value` cookie pair,
  // also scrub the bare value (and its encoded forms) when echoed without the cookie name.
  if (allowCookieSubValue) {
    const eqIdx = value.indexOf('=')
    if (eqIdx > 0 && eqIdx < value.length - 1) {
      const cookieName = value.slice(0, eqIdx)
      const cookieVal = value.slice(eqIdx + 1)
      if (
        /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/.test(cookieName) &&
        !cookieVal.includes(';') &&
        cookieVal.length >= Math.max(6, minEncodedLength)
      ) {
        collectEncodingForms(cookieVal, Math.max(6, minEncodedLength), forms, false)
      }
    }
  }
}

const variantCache = new Map<string, readonly string[]>()

function computeEncodingVariants(value: string, minEncodedLength: number): readonly string[] {
  const forms = new Set<string>()
  collectEncodingForms(value, minEncodedLength, forms, true)
  return [...forms]
}

export function getCachedEncodingVariants(value: string, minEncodedLength = 4): readonly string[] {
  const { MAX_VARIANT_CACHE_VALUE_LENGTH, MAX_VARIANT_CACHE_ENTRIES } = redactHost()
  if (value.length > MAX_VARIANT_CACHE_VALUE_LENGTH) {
    return computeEncodingVariants(value, minEncodedLength)
  }
  const cacheKey = `${minEncodedLength}\u0000${value}`
  const cached = variantCache.get(cacheKey)
  if (cached) return cached
  const computed = computeEncodingVariants(value, minEncodedLength)
  if (variantCache.size >= MAX_VARIANT_CACHE_ENTRIES) {
    const oldestKey = variantCache.keys().next().value
    if (oldestKey !== undefined) variantCache.delete(oldestKey)
  }
  variantCache.set(cacheKey, computed)
  return computed
}

/**
 * Generates exact encoded variants of a registered secret for zero-heuristic scrubbing (M-14):
 * raw, URL-encoded (uppercase/lowercase/form + double URL-encoded), base64 (padded/unpadded/URL-encoded),
 * base64url, hex (lower/upper), JSON-escaped, JSON `\uXXXX` unicode-escaped, PHP slash-escaped (`\/`),
 * HTML-entity-encoded, and cookie value-only stripped forms.
 */
export function buildSecretEncodingVariants(value: string, minEncodedLength = 4): string[] {
  return [...getCachedEncodingVariants(value, minEncodedLength)]
}
