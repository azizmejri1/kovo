import {
  isTokenShaped,
  redactPemPrivateKeys,
  SECRET_QUERY_PARAM_RE,
  SENSITIVE_HTTP_HEADER_RE,
} from '../../../secret-redaction.ts'
import type { RedactedWireBody } from '../../../shared/brands.ts'
import { redactHost } from './redact-host.ts'
import { compileSecretMatcher, type SecretMatcher } from './redact-matcher.ts'
import {
  BASIC_AUTH_TOKEN_RE,
  isSyntheticProbeSentinelKeyValue,
  isSyntheticProbeSentinelMatch,
  isSyntheticProbeSentinelValue,
  OPAQUE_V9_CAP_FOLLOWING_RE,
  OPAQUE_V9_CAP_HANDLE_QUOTED_RE,
  OPAQUE_V9_CAP_HANDLE_RE,
  OPAQUE_V9_CAP_HEADER_RE,
} from './redact-sentinel.ts'
import type { NamedSecret } from './redact-types.ts'

/**
 * Heuristic text / header / JSON redaction over the exact-secret matcher (split from `src/server/redact.ts`).
 * Sole minter of the Plane-2 `RedactedWireBody` brand: only text that finished `applyHeuristicRedaction` carries it.
 */

function replacePatternOnView(
  text: string,
  view: string,
  pattern: RegExp,
  renderReplacement: (match: RegExpExecArray, origText: string) => string,
): string {
  const re = redactHost().cloneRegExp(pattern)
  let match = re.exec(view)
  if (!match) return text
  const parts: string[] = []
  let cursor = 0
  while (match) {
    const start = match.index
    const end = start + match[0].length
    parts.push(text.slice(cursor, start), renderReplacement(match, text))
    cursor = end
    if (match[0].length === 0) re.lastIndex += 1
    match = re.exec(view)
  }
  parts.push(text.slice(cursor))
  return parts.join('')
}

export const MAX_REDACT_INPUT_BYTES = 4_194_304

function applyHeuristicRedaction(text: string): RedactedWireBody {
  const { credentialPatterns, maskStructuredCapabilityTags, redactHeaderLineMatch } = redactHost()
  // Shorter than the smallest credential pattern: nothing to scrub, the text is already wire-safe.
  if (!text || text.length < 7) return text as RedactedWireBody
  let out = text
  out = out.replace(credentialPatterns[0]!, '[redacted]')
  if (out.includes('eyJ')) {
    out = out.replace(credentialPatterns[1]!, '[redacted]')
  }
  out = redactPemPrivateKeys(out)
  if (out.includes(':')) {
    const view = maskStructuredCapabilityTags(out)
    out =
      view === out
        ? out.replace(credentialPatterns[2]!, redactHeaderLineMatch)
        : replacePatternOnView(out, view, credentialPatterns[2]!, (m, orig) => {
            const origMatch = orig.slice(m.index, m.index + m[0].length)
            const colon = origMatch.indexOf(':')
            const hdrVal = colon >= 0 ? origMatch.slice(colon + 1).trim() : ''
            return OPAQUE_V9_CAP_HEADER_RE.test(hdrVal)
              ? origMatch
              : redactHeaderLineMatch(origMatch)
          })
  }
  out = out.replace(credentialPatterns[3]!, (m: string, index: number, orig: string) =>
    isSyntheticProbeSentinelMatch(orig, m, index) ? m : '[redacted]',
  )
  out = out.replace(BASIC_AUTH_TOKEN_RE, (m: string, value: string) =>
    isTokenShaped(value) ? '[redacted]' : m,
  )
  if (out.includes(':') || out.includes('=')) {
    const view = maskStructuredCapabilityTags(out)
    out =
      view === out
        ? out.replace(
            credentialPatterns[4]!,
            (
              m: string,
              jsonPrefix: string | undefined,
              preserved: string | undefined,
              index: number,
              orig: string,
            ) =>
              isSyntheticProbeSentinelKeyValue(m, jsonPrefix, orig.slice(index + m.length))
                ? m
                : jsonPrefix
                  ? `${jsonPrefix}${preserved !== undefined ? preserved : '"[redacted]"'}`
                  : '[redacted]',
          )
        : replacePatternOnView(out, view, credentialPatterns[4]!, (m, orig) => {
            const origMatch = orig.slice(m.index, m.index + m[0].length)
            const jsonPrefix = m[1]
            if (
              isSyntheticProbeSentinelKeyValue(
                origMatch,
                jsonPrefix,
                orig.slice(m.index + m[0].length),
              )
            )
              return origMatch
            if (!jsonPrefix) {
              const sep = origMatch.search(/[:=]/)
              let kvVal = sep >= 0 ? origMatch.slice(sep + 1).trim() : ''
              if (
                kvVal.length >= 2 &&
                ((kvVal[0] === '"' && kvVal[kvVal.length - 1] === '"') ||
                  (kvVal[0] === "'" && kvVal[kvVal.length - 1] === "'"))
              ) {
                kvVal = kvVal.slice(1, -1)
              }
              if (OPAQUE_V9_CAP_HANDLE_RE.test(kvVal)) return origMatch
              if (
                /^bearer$/i.test(kvVal) &&
                OPAQUE_V9_CAP_FOLLOWING_RE.test(orig.slice(m.index + m[0].length))
              )
                return origMatch
              return '[redacted]'
            }
            const origPrefix = orig.slice(m.index, m.index + jsonPrefix.length)
            const origValue = orig.slice(m.index + jsonPrefix.length, m.index + m[0].length)
            if (OPAQUE_V9_CAP_HANDLE_QUOTED_RE.test(origValue)) return `${origPrefix}${origValue}`
            const preserved = m[2]
            return `${origPrefix}${preserved !== undefined ? preserved : '"[redacted]"'}`
          })
  }
  return out as RedactedWireBody
}

/**
 * Export-only scrub of signed-URL / secret query parameters (`X-Amz-Signature`, `X-Goog-Credential`, `sig`, `key`, …)
 * to `name=[redacted]`, keeping redaction placeholders, opaque v9 capability handles and the anon probe sentinel.
 *
 * Deliberately NOT part of write-time `redact()`: `recordExchange()` persists `broker_exchanges.response_body` through
 * `redact()`, and the `signed_url_mint` confirmation oracle must read the minted signature there to prove a real
 * cryptographic grant. Every user-facing / external surface goes through `redactForExport*` instead.
 */
export function redactSignedUrlQueryParams(text: string): string {
  if (!text || !text.includes('=')) return text
  return text.replace(
    SECRET_QUERY_PARAM_RE,
    (m: string, lead: string, name: string, value: string) =>
      value.startsWith('[') ||
      OPAQUE_V9_CAP_HANDLE_RE.test(value) ||
      value.startsWith('cap:hop_') ||
      isSyntheticProbeSentinelValue(value)
        ? m
        : `${lead}${name}=[redacted]`,
  )
}

export function redactWithMatcher(text: string, matcher?: SecretMatcher): RedactedWireBody {
  if (!text) return applyHeuristicRedaction(text)
  const bounded =
    text.length > MAX_REDACT_INPUT_BYTES
      ? `${text.slice(0, MAX_REDACT_INPUT_BYTES)}…[truncated]`
      : text
  const exact = matcher ? matcher.redact(bounded) : bounded
  return applyHeuristicRedaction(exact)
}

/**
 * Declared `string` (not `RedactedWireBody`) on purpose: callers that post-process the result (IAST pattern scrub,
 * kernel canary re-insertion) reassign it to plain text; brand-requiring sinks use `redactForExport` / the sanitizer.
 */
export function redact(text: string, secrets: readonly NamedSecret[] = []): string {
  if (!text) return text
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  return redactWithMatcher(text, matcher)
}

/**
 * User-facing / external redaction (SARIF, v9 narratives & corroborated copy, proof display text): everything `redact()`
 * scrubs plus signed-URL query parameters. Never use on write-time evidence an oracle re-reads (see `redactSignedUrlQueryParams`).
 */
export function redactForExport(
  text: string,
  secrets: readonly NamedSecret[] = [],
): RedactedWireBody {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  // The signed-URL scrub only replaces query values inside already-redacted text, so the result stays Plane-2.
  return redactSignedUrlQueryParams(redactWithMatcher(text, matcher)) as RedactedWireBody
}

const RESERVED_PROTO_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

export function createSafeRedactedObject<T extends Record<string, unknown>>(
  source: Record<string, unknown>,
): T {
  if (Object.getPrototypeOf(source) === null) {
    return Object.create(null) as T
  }
  for (const key of Object.keys(source)) {
    if (RESERVED_PROTO_OBJECT_KEYS.has(key)) {
      return Object.create(null) as T
    }
  }
  return {} as T
}

export function defineSafeOwnProperty(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  })
}

export function redactHeaders(
  headers: Record<string, string | string[] | undefined>,
  secrets: readonly NamedSecret[] = [],
): Record<string, string> {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  const out = createSafeRedactedObject<Record<string, string>>(headers as Record<string, unknown>)
  for (const [key, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined) continue
    const value = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue)
    // C15-A: the fixed public synthetic probe sentinel on `Authorization` is not a secret; keep it verbatim so recorded
    // anon header-presence variants stay replayable. Every other value (and every other sensitive header) still redacts.
    const keepSentinel =
      /^authorization$/i.test(key) &&
      /^[ \t]*Bearer[ \t]/i.test(value) &&
      isSyntheticProbeSentinelValue(value)
    defineSafeOwnProperty(
      out,
      key,
      keepSentinel
        ? value
        : SENSITIVE_HTTP_HEADER_RE.test(key)
          ? '[redacted]'
          : redactWithMatcher(value, matcher),
    )
  }
  return out
}

export function scrubSensitiveSubtree(value: unknown): unknown {
  if (typeof value === 'string') return '[redacted]'
  if (Array.isArray(value)) return value.map(item => scrubSensitiveSubtree(item))
  if (value && typeof value === 'object') {
    const src = value as Record<string, unknown>
    const out = createSafeRedactedObject<Record<string, unknown>>(src)
    for (const [k, v] of Object.entries(src)) {
      defineSafeOwnProperty(out, k, scrubSensitiveSubtree(v))
    }
    return out
  }
  return value
}

/**
 * Structural JSON redaction: every string leaf AND object key is scrubbed as decoded text, and a numeric/boolean
 * leaf whose literal text carries an exact needle becomes its redacted string. Redaction therefore never runs over
 * serialized JSON syntax, so a needle can never eat a quote/escape or replace a bare token (`true`, a number) with an
 * unquoted placeholder — the result always re-serializes to valid JSON. Prefer this over
 * `JSON.parse(redact(JSON.stringify(x)))`, which corrupts the document whenever a needle meets JSON syntax.
 */
function redactJsonNode<T>(value: T, matcher?: SecretMatcher, forExport = false): T {
  const { sensitiveCredentialKeyPattern } = redactHost()
  if (typeof value === 'string') {
    const out = redactWithMatcher(value, matcher)
    return (forExport ? redactSignedUrlQueryParams(out) : out) as unknown as T
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    if (!matcher) return value
    const literal = String(value)
    const scrubbed = matcher.redact(literal)
    return (scrubbed === literal ? value : scrubbed) as unknown as T
  }
  if (Array.isArray(value))
    return value.map(item => redactJsonNode(item, matcher, forExport)) as unknown as T
  if (value && typeof value === 'object') {
    const src = value as Record<string, unknown>
    const out = createSafeRedactedObject<Record<string, unknown>>(src)
    for (const [k, v] of Object.entries(src)) {
      defineSafeOwnProperty(
        out,
        redactWithMatcher(k, matcher),
        sensitiveCredentialKeyPattern.test(k) || SENSITIVE_HTTP_HEADER_RE.test(k)
          ? scrubSensitiveSubtree(v)
          : redactJsonNode(v, matcher, forExport),
      )
    }
    return out as T
  }
  return value
}

export function redactJsonValue<T>(value: T, secrets: readonly NamedSecret[] = []): T {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  return redactJsonNode(value, matcher)
}

/** `redactJsonValue` for user-facing / external JSON (adds the export-only signed-URL query-param scrub to every string). */
export function redactJsonValueForExport<T>(value: T, secrets: readonly NamedSecret[] = []): T {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  return redactJsonNode(value, matcher, true)
}

/**
 * Value-shape redaction of the display-only free text on a persisted agent-script proof row
 * (`receipt.verification.{reason,observed,expected}`, `receipt.receipt.claimedDelta`). Replay-critical fields
 * (targets, exchange ids, proof patterns, the compiled Verify Fix predicate) are intentionally never rewritten:
 * they carry persona placeholders, not raw secrets, and re-verification replays them verbatim.
 */
export function redactProofReceiptDisplayText<T extends { receipt?: unknown } | null | undefined>(
  proof: T,
): T {
  const row = proof?.receipt
  if (!row || typeof row !== 'object') return proof
  const { verification, receipt } = row as {
    verification?: Record<string, unknown>
    receipt?: Record<string, unknown>
  }
  const scrub = (
    rec: Record<string, unknown> | undefined,
    keys: readonly string[],
  ): Record<string, unknown> | undefined => {
    if (!rec || typeof rec !== 'object') return rec
    const out = { ...rec }
    for (const k of keys) if (typeof out[k] === 'string') out[k] = redactForExport(out[k] as string)
    return out
  }
  return {
    ...proof,
    receipt: {
      ...(row as Record<string, unknown>),
      ...(verification
        ? { verification: scrub(verification, ['reason', 'observed', 'expected']) }
        : {}),
      ...(receipt ? { receipt: scrub(receipt, ['claimedDelta']) } : {}),
    },
  } as T
}
