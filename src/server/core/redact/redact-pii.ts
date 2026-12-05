import { SENSITIVE_HTTP_HEADER_RE } from '../../../secret-redaction.ts'
import {
  createSafeRedactedObject,
  defineSafeOwnProperty,
  MAX_REDACT_INPUT_BYTES,
  redactWithMatcher,
  scrubSensitiveSubtree,
} from './redact-heuristic.ts'
import { redactHost } from './redact-host.ts'
import { compileSecretMatcher, type SecretMatcher } from './redact-matcher.ts'
import type { NamedSecret } from './redact-types.ts'

/** PII / zero-data-retention redaction layered over secret redaction (split from `src/server/redact.ts`). */

// ============================================================================
// v7 M4: Zero-Data-Retention (ZDR) & PII Redaction
// ============================================================================

export interface PiiRedactionOptions {
  secrets?: readonly NamedSecret[]
  /** Scrub email addresses (`[pii:email]`). Default true. */
  emails?: boolean
  /** Scrub US SSN shapes (`[pii:ssn]`). Default true. */
  ssns?: boolean
  /** Scrub Luhn-valid payment card numbers (`[pii:card]`). Default true. */
  cards?: boolean
  /** Scrub phone numbers (`[pii:phone]`). Default true. */
  phones?: boolean
  /** Scrub IPv4 client addresses (`[pii:ip]`). Default false. */
  ipAddresses?: boolean
  /** Scrub auth tokens, cookies, JWTs, API keys, and named secrets. Default true. */
  credentials?: boolean
}

const emailPiiPattern = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g

const ssnPiiPattern =
  /(?<![A-Za-z0-9-])(?!000|666|9\d\d)\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}(?![A-Za-z0-9-])/g

const cardCandidatePattern = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g

const phonePiiPattern =
  /(?<![A-Za-z0-9-])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)|\d{1,4})[\s.-]?\d{2,4}[\s.-]?\d{3,4}(?:[\s.-]?\d{2,4})?|\(\d{3}\)\s?\d{3}[-\s]\d{4}|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)(?![A-Za-z0-9-])/g

const ipv4PiiPattern =
  /(?<!\d)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!\d)/g

const sensitivePiiKeyPattern =
  /^(?:ssn|social[_-]?security|credit[_-]?card|card[_-]?number|pan|cvv|cvc|phone|phone[_-]?number|mobile|email|email[_-]?address|dob|date[_-]?of[_-]?birth|tax[_-]?id|passport|national[_-]?id)$/i

function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let alt = false
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48
    if (n < 0 || n > 9) return false
    if (alt) {
      n *= 2
      if (n > 9) n -= 9
    }
    sum += n
    alt = !alt
  }
  return sum % 10 === 0
}

/**
 * Scrubs credentials (tokens, cookies, JWTs, named secrets) and PII (emails, SSNs, Luhn-valid
 * payment cards, phone numbers, optional IPs) from free text for ZDR storage and portable exports.
 */
function redactPiiWithMatcher(
  text: string,
  options: PiiRedactionOptions,
  matcher?: SecretMatcher,
): string {
  if (!text) return text
  let out =
    options.credentials === false
      ? text.length > MAX_REDACT_INPUT_BYTES
        ? `${text.slice(0, MAX_REDACT_INPUT_BYTES)}…[truncated]`
        : text
      : redactWithMatcher(text, matcher)
  if (options.emails !== false) {
    out = out.replace(emailPiiPattern, '[pii:email]')
  }
  if (options.cards !== false) {
    out = out.replace(cardCandidatePattern, match => {
      const digits = match.replace(/\D/g, '')
      return passesLuhn(digits) ? '[pii:card]' : match
    })
  }
  if (options.ssns !== false) {
    out = out.replace(ssnPiiPattern, '[pii:ssn]')
  }
  if (options.phones !== false) {
    out = out.replace(phonePiiPattern, match => {
      // Avoid redacting ISO dates like 2026-11-24 or version strings.
      if (/^\d{4}-\d{2}-\d{2}$/.test(match.trim())) return match
      const digitCount = match.replace(/\D/g, '').length
      return digitCount >= 10 && digitCount <= 15 ? '[pii:phone]' : match
    })
  }
  if (options.ipAddresses === true) {
    out = out.replace(ipv4PiiPattern, '[pii:ip]')
  }
  return out
}

export function redactPii(text: string, options: PiiRedactionOptions = {}): string {
  if (!text) return text
  const secrets = options.secrets ?? []
  const matcher =
    options.credentials !== false && secrets.length > 0
      ? compileSecretMatcher(secrets, { minLength: 4 })
      : undefined
  return redactPiiWithMatcher(text, options, matcher)
}

/** Full ZDR text scrubber (all credentials + emails/SSNs/cards/phones). */
export function redactZdr(text: string, secrets: readonly NamedSecret[] = []): string {
  return redactPii(text, { secrets })
}

function redactZdrJsonNode<T>(value: T, options: PiiRedactionOptions, matcher?: SecretMatcher): T {
  const { sensitiveCredentialKeyPattern } = redactHost()
  if (typeof value === 'string')
    return redactPiiWithMatcher(value, options, matcher) as unknown as T
  if (Array.isArray(value))
    return value.map(item => redactZdrJsonNode(item, options, matcher)) as unknown as T
  if (value && typeof value === 'object') {
    const src = value as Record<string, unknown>
    const out = createSafeRedactedObject<Record<string, unknown>>(src)
    for (const [k, v] of Object.entries(src)) {
      if (sensitiveCredentialKeyPattern.test(k) || SENSITIVE_HTTP_HEADER_RE.test(k)) {
        defineSafeOwnProperty(out, k, scrubSensitiveSubtree(v))
      } else if (sensitivePiiKeyPattern.test(k)) {
        defineSafeOwnProperty(
          out,
          k,
          typeof v === 'string' || typeof v === 'number'
            ? '[pii:redacted]'
            : scrubSensitiveSubtree(v),
        )
      } else {
        defineSafeOwnProperty(out, k, redactZdrJsonNode(v, options, matcher))
      }
    }
    return out as T
  }
  return value
}

/** Recursively scrubs secrets AND PII across JSON payloads (including PII-named keys). */
export function redactZdrJsonValue<T>(value: T, options: PiiRedactionOptions = {}): T {
  const secrets = options.secrets ?? []
  const matcher =
    options.credentials !== false && secrets.length > 0
      ? compileSecretMatcher(secrets, { minLength: 4 })
      : undefined
  return redactZdrJsonNode(value, options, matcher)
}
