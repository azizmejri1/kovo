import {
  JWT_RE, KNOWN_CREDENTIAL_TOKEN_RE, SENSITIVE_HTTP_HEADER_RE,
} from '../secret-redaction.ts'
import { bindRedactHost } from './core/redact/redact-host.ts'
import { compileSecretMatcher } from './core/redact/redact-matcher.ts'
import { extractBearerValue, extractHeaderValue, extractKeyValue } from './core/redact/redact-scan.ts'
import { SYNTHETIC_PROBE_SENTINEL_HEADER_LEAD_RE } from './core/redact/redact-sentinel.ts'
import type { CredentialDescriptor, NamedSecret } from './core/redact/redact-types.ts'

/**
 * Secret / PII redaction facade. The implementation lives in `core/redact/*`; this module keeps the ratchet-pinned
 * primitives (semantic credential regexes, structured capability-tag mask, exact-secret bounds, RegExp construction)
 * and binds them into the sub-modules' host port at load. Public symbols are re-exported unchanged.
 */
export type { NamedSecret, SecretMatch, SecretMatchKind, SecretScanOptions } from './core/redact/redact-types.ts'
export { secretMatchKinds } from './core/redact/redact-types.ts'
export { isSyntheticProbeSentinelValue } from './core/redact/redact-sentinel.ts'
export { buildSecretEncodingVariants } from './core/redact/redact-variants.ts'
export { compileSecretMatcher, SecretMatcher, type SecretMatcherOptions } from './core/redact/redact-matcher.ts'
export {
  redact, redactForExport, redactHeaders, redactJsonValue, redactJsonValueForExport, redactProofReceiptDisplayText,
  redactSignedUrlQueryParams, redactWithMatcher,
} from './core/redact/redact-heuristic.ts'
export { isSafeMetadataPath, scanSecretHeaders, scanSecrets, sha256Prefix } from './core/redact/redact-scan.ts'
export { type PiiRedactionOptions, redactPii, redactZdr, redactZdrJsonValue } from './core/redact/redact-pii.ts'

/** Canonical sensitive header names live in the browser-safe shared module (`src/secret-redaction.ts`). */
export { SENSITIVE_HTTP_HEADER_RE }

const SECRET_KEY_SUFFIX_CORE = '(?:password|passwd|api[_-]?key|signing[_-]?key|webhook[_-]?key|delegation[_-]?key|private[_-]?key|encryption[_-]?key|master[_-]?key|hmac[_-]?key|jwt[_-]?key|secret[_-]?key(?:[_-]?base)?|secret[_-]?access[_-]?key|(?:webhook|hmac|sign(?:ing)?|mac|password|passwd|secret|token|auth|session|encryption|master|jwt|api|hash|crypto|kdf|cookie|csrf|key)[_-]?salt|token|secret|session[_-]?(?:id|key|cookie)|service[_-]?role[_-]?key)'

const SECRET_KEY_CORE = `(?:[A-Za-z0-9_-]*${SECRET_KEY_SUFFIX_CORE}|authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)`

const credentialPatterns = [
  KNOWN_CREDENTIAL_TOKEN_RE,
  JWT_RE,
  /(?<!")\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-refresh-token|x-session-token|x-session-id|x-csrf-token|x-xsrf-token|x-amz-security-token|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential)\s*:\s*[^\n\r"]+/gi,
  /\bBearer\s+[a-z0-9._~+/=-]{8,}/gi,
  new RegExp(
    `("${SECRET_KEY_CORE}"\\s*:\\s*)(?:(null|\\{|\\[|"")|"(?:\\\\.|[^"\\\\])*"|-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?|true|false)|(?<![A-Za-z0-9_-])${SECRET_KEY_CORE}["']?\\s*[:=]\\s*(?:"(?:\\\\.|[^"\\\\])*"|'[^']*'|[^\\s&,;}"']+)`,
    'gi',
  ),
]

/**
 * Closed-grammar structured Kovo capability handles and fan-out tags carrying only opaque
 * receipt/digest handles and closed enum labels (zero raw secret material):
 *   - `[cap_fanout:cap:hop_<id>:<slot>:(?:mutation|read_export|dual)]`
 *   - `[persona:cap:hop_<id>:<slot>:secret]`
 *   - `cap:hop_<id>:<slot>` (and bare `cap:hop_<id>:<slot>:(?:mutation|read_export|dual)`)
 *   - `cap:cap<N>` (opaque host-minted v9 capability handle)
 *
 * Masked strictly for heuristic header/key-value patterns (`credentialPatterns[2]` & `[4]`)
 * AFTER exact secret matching, known credential prefixes, JWTs, PEM blocks, and Bearer tokens
 * have already run unconditionally on the unmasked text.
 */
const STRUCTURED_CAPABILITY_TAG_RE =
  /\[cap_fanout:cap:hop_[A-Za-z0-9._-]{1,128}:[A-Za-z0-9._-]{1,64}:(?:mutation|read_export|dual)\]|\[persona:cap:hop_[A-Za-z0-9._-]{1,128}:[A-Za-z0-9._-]{1,64}:secret\]|(?<![A-Za-z0-9_.-])cap:hop_[A-Za-z0-9._-]{1,128}:[A-Za-z0-9._-]{0,63}[A-Za-z0-9_-](?::(?:mutation|read_export|dual))?(?![A-Za-z0-9_:=-]|\.[A-Za-z0-9_-])|(?<![A-Za-z0-9_.-])cap:cap\d+(?![A-Za-z0-9_:=-]|\.[A-Za-z0-9_-])/g

const CAPABILITY_TAG_MASK_CHAR = '\uE000'

/**
 * Heuristic header-line match (`credentialPatterns[2]`, greedy to end of line): keep a leading exact sentinel value
 * verbatim and still redact any further header-shaped secret in the remainder of the line; otherwise `[redacted]`.
 */
function redactHeaderLineMatch(match: string): string {
  const colon = match.indexOf(':')
  const lead = colon >= 0 ? SYNTHETIC_PROBE_SENTINEL_HEADER_LEAD_RE.exec(match.slice(colon + 1)) : null
  if (!lead) return '[redacted]'
  const keepEnd = colon + 1 + lead[0].length
  return `${match.slice(0, keepEnd)}${match.slice(keepEnd).replace(new RegExp(credentialPatterns[2]!.source, 'gi'), '[redacted]')}`
}

function maskStructuredCapabilityTags(text: string): string {
  if (!text.includes('cap:hop_') && !text.includes('cap:cap')) return text
  return text.replace(STRUCTURED_CAPABILITY_TAG_RE, m => CAPABILITY_TAG_MASK_CHAR.repeat(m.length))
}

const MAX_VARIANT_CACHE_ENTRIES = 8_192
const MAX_VARIANT_CACHE_VALUE_LENGTH = 1_024

export const DEFAULT_MAX_EXACT_SECRETS = 5_000
export const MAX_SECRET_VARIANT_INPUT_CHARS = 8_192
export const MAX_EXACT_SECRET_CHARS = 16_384
const MAX_MATCHER_LRU_ENTRIES = 32

function sameSecretEntries(a: readonly NamedSecret[], b: readonly NamedSecret[]): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]!.value !== b[i]!.value || a[i]!.placeholder !== b[i]!.placeholder) return false
  }
  return true
}

/**
 * Exact-value secret redaction ONLY (zero heuristic keyword regexes).
 * Safe for model tool arguments, scripts, code, and structured JSON payloads.
 */
export function redactExactValues(
  text: string,
  secrets: readonly NamedSecret[] = [],
  options: { minLength?: number } = {},
): string {
  if (!text || secrets.length === 0) return text
  return compileSecretMatcher(secrets, { minLength: options.minLength ?? 4 }).redact(text)
}

/**
 * Structural detection mirrors `credentialPatterns` above: the same shapes that redaction
 * scrubs are fingerprintable. Keep these two lists in sync when redaction patterns change.
 */
const credentialDescriptors: readonly CredentialDescriptor[] = [
  { kind: 'credential', pattern: credentialPatterns[0]!, minValueLength: 0 },
  { kind: 'jwt', pattern: credentialPatterns[1]!, minValueLength: 0 },
  { kind: 'credential_header', pattern: credentialPatterns[2]!, extract: extractHeaderValue, minValueLength: 6, maskCapabilityTags: true },
  { kind: 'bearer', pattern: credentialPatterns[3]!, extract: extractBearerValue, minValueLength: 6 },
  { kind: 'key_value', pattern: credentialPatterns[4]!, extract: extractKeyValue, minValueLength: 6, maskCapabilityTags: true },
]

const sensitiveCredentialKeyPattern = new RegExp(
  `^(?:[A-Za-z0-9_-]*${SECRET_KEY_SUFFIX_CORE}|credentials?|authorization|cookie|set-cookie)$`,
  'i',
)

/** True when Zero-Data-Retention (ZDR) mode is enabled via environment configuration. */
export function isZdrModeEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env.KOVO_ZDR_MODE ?? '').trim().toLowerCase()
  return raw === '1' || raw === 'true' || raw === 'yes'
}

bindRedactHost(Object.freeze({
  credentialPatterns,
  credentialDescriptors,
  sensitiveCredentialKeyPattern,
  maskStructuredCapabilityTags,
  redactHeaderLineMatch,
  sameSecretEntries,
  cloneRegExp: (pattern: RegExp): RegExp => new RegExp(pattern.source, pattern.flags),
  MAX_VARIANT_CACHE_ENTRIES,
  MAX_VARIANT_CACHE_VALUE_LENGTH,
  DEFAULT_MAX_EXACT_SECRETS,
  MAX_SECRET_VARIANT_INPUT_CHARS,
  MAX_EXACT_SECRET_CHARS,
  MAX_MATCHER_LRU_ENTRIES,
}))
