/**
 * Assignment brief text sanitizers: UTF-8 truncation, opaque capability handles, and secret-shaped value filters.
 */

import type { AssignmentBriefConfirmedRef } from './assignment-brief-types.ts'

const SECRET_VALUE_RE =
  /^(?:bearer\s+)?[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$|^(?:sk|pk|ghp|gho|ghs|ghu|ghr|xox[baprs])_[A-Za-z0-9_-]{10,}$|^(?:sk-or-v1|sk-ant|sk-proj)-[A-Za-z0-9_-]{8,}$|^github_pat_[A-Za-z0-9_]{10,}$|^AKIA[0-9A-Z]{16}$/i
export const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g

export const KEY_PREFIX_RE =
  /\b(?:(?:sk|pk|ghp|gho|ghs|ghu|ghr|xox[baprs])_[A-Za-z0-9_-]{10,}|(?:sk-or-v1|sk-ant|sk-proj)-[A-Za-z0-9_-]{8,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16})\b/g

const OPAQUE_CAP_HANDLE_RE =
  /^cap:(?:hop_[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}|[A-Za-z0-9][A-Za-z0-9._-]{1,63}:[A-Za-z0-9][A-Za-z0-9._-]{1,63})$/
export const OPAQUE_CAP_HANDLE_GLOBAL_RE =
  /\bcap:(?:hop_[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}|[A-Za-z0-9][A-Za-z0-9._-]{1,63}:[A-Za-z0-9][A-Za-z0-9._-]{1,63})\b/g

export function cleanText(value: unknown, maxBytes: number): string {
  if (typeof value !== 'string') return ''
  const flattened = value
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  return truncateUtf8Head(flattened, maxBytes)
}

/** Validate an opaque v8 capability handle (`cap:hop_<id>:<slot>` or `cap:<ns>:<slot>`), rejecting raw secrets. */
export function sanitizeCapabilityHandle(value: unknown): string {
  if (typeof value !== 'string') return ''
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 128) return ''
  if (!OPAQUE_CAP_HANDLE_RE.test(trimmed)) return ''
  if (isSecretValue(trimmed) || JWT_RE.test(trimmed) || KEY_PREFIX_RE.test(trimmed)) return ''
  // Reset stateful global regexes after `.test()`.
  JWT_RE.lastIndex = 0
  KEY_PREFIX_RE.lastIndex = 0
  return trimmed
}

export function truncateUtf8Head(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return ''
  const buf = Buffer.from(text, 'utf8')
  if (buf.length <= maxBytes) return text
  let end = maxBytes
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end--
  return buf.subarray(0, end).toString('utf8')
}

export function isSecretValue(value: unknown): boolean {
  return typeof value === 'string' && SECRET_VALUE_RE.test(value.trim())
}

export function cleanPath(value: unknown): string {
  if (typeof value !== 'string') return '/'
  const withoutQuery = value.split(/[?#]/, 1)[0] || '/'
  const normalized = withoutQuery.replace(/[\u0000-\u001f\u007f\s]+/g, '').slice(0, 160)
  return normalized.startsWith('/') ? normalized : `/${normalized}`
}

export function cleanParamName(value: unknown): string {
  if (typeof value !== 'string') return ''
  return value
    .trim()
    .split('=', 1)[0]!
    .replace(/[^A-Za-z0-9_.:[\]-]/g, '')
    .slice(0, 48)
}

export function cleanEncoding(value: unknown): string {
  if (typeof value !== 'string') return ''
  return value
    .trim()
    .replace(/[^A-Za-z0-9_-]/g, '')
    .slice(0, 24)
}

export function cleanHarvestedId(value: unknown): string {
  if (typeof value !== 'string') return ''
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 120) return ''
  if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) return ''
  if (isSecretValue(trimmed)) return ''
  return trimmed
}

export function normalizeConfirmed(ref: AssignmentBriefConfirmedRef): Record<string, unknown> {
  const param = cleanParamName(ref.param ?? '')
  const cwe =
    typeof ref.cwe === 'string'
      ? ref.cwe
          .trim()
          .replace(/[^A-Za-z0-9-]/g, '')
          .slice(0, 24)
      : ''
  const findingId = typeof ref.findingId === 'string' ? cleanText(ref.findingId, 64) : ''
  return {
    method:
      (ref.method || 'GET')
        .toUpperCase()
        .replace(/[^A-Z]/g, '')
        .slice(0, 10) || 'GET',
    path: cleanPath(ref.path),
    ...(param ? { param } : {}),
    ...(cwe ? { cwe } : {}),
    ...(findingId ? { findingId } : {}),
  }
}
