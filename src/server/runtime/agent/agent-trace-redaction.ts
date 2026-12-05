/**
 * Agentic trace redaction: in-memory secret registry plus bounded recursive sanitization.
 * Split out of `agent-trace.ts`. The secret map is memory-only and never serialized.
 */
import { maxArrayItems, truncateUtf8 } from './agent-trace-values.ts'

const maxObjectKeys = 64
const maxSanitizeDepth = 6

// ---------------------------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------------------------

export interface SecretRegistration {
  kind: string
  label: string
  /** Deterministic placeholder written to the trace. */
  placeholder: string
}

function normalizeToken(value: string): string {
  const cleaned = (value ?? '')
    .trim()
    .replace(/[^A-Za-z0-9_.-]+/g, '_')
    .replace(/^_+|_+$/g, '')
  return cleaned || 'unknown'
}

function placeholderFor(kind: string, label: string): string {
  const k = normalizeToken(kind)
  const l = normalizeToken(label)
  return k === 'canary' ? `<<CANARY:${l}>>` : `<<SECRET:${k}:${l}>>`
}

const genericRedactions: Array<[RegExp, string]> = [
  // JWTs, including partially registered ones that named replacement did not cover.
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g, '<<SECRET:generic:jwt>>'],
  // Provider/API keys.
  [/\b(?:sk-or-v1|sk-ant|sk-proj|sk)-[A-Za-z0-9_-]{12,}\b/g, '<<SECRET:generic:api_key>>'],
  [/\b(?:github_pat|gh[pousr])_[A-Za-z0-9_]{8,}\b/g, '<<SECRET:generic:api_key>>'],
  // Authorization headers / bearer tokens.
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer <<SECRET:generic:bearer>>'],
  [/\bBasic\s+[A-Za-z0-9+/=]{8,}/gi, 'Basic <<SECRET:generic:basic>>'],
  // Cookie headers and cookie-ish key/value pairs. Never re-redact an existing placeholder.
  [
    /\b(cookie|set-cookie)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|(?!<<)[^\s,;&}\]]+)/gi,
    '$1=<<SECRET:generic:cookie>>',
  ],
  // Generic credential assignments (api_key=..., token: ..., password=...).
  [
    /\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|(?!<<)[^\s,;&}\]]+)/gi,
    '$1=<<SECRET:generic:api_key>>',
  ],
]

/**
 * Raw secret values keyed by the public (serialization-safe) registration object. Keeping them
 * out of the registration shape means logging/stringifying a registry can never leak a value.
 */
const rawSecretValues = new WeakMap<SecretRegistration, string>()

/**
 * In-memory secret map. Values registered here are replaced by deterministic placeholders
 * before any trace write. The map is never serialized; on resume the caller re-registers the
 * same values and the placeholders line up.
 */
export class SecretRegistry {
  readonly #entries = new Map<string, SecretRegistration>()

  get size(): number {
    return this.#entries.size
  }

  register(kind: string, label: string, value: string): string | null {
    if (typeof value !== 'string' || value.length < 4) return null
    const registration: SecretRegistration = {
      kind: normalizeToken(kind),
      label: normalizeToken(label),
      placeholder: placeholderFor(kind, label),
    }
    this.#entries.set(`${registration.kind}:${registration.label}`, registration)
    // Stash the raw value on a non-enumerable symbol-keyed map entry to keep the public shape
    // serialization-safe even if someone stringifies a registration.
    rawSecretValues.set(registration, value)
    return registration.placeholder
  }

  clear(): void {
    for (const registration of this.#entries.values()) rawSecretValues.delete(registration)
    this.#entries.clear()
  }

  redact(text: string): string {
    if (typeof text !== 'string' || text.length === 0) return text
    let out = text
    const registrations = [...this.#entries.values()]
      .map(registration => ({ registration, value: rawSecretValues.get(registration) ?? '' }))
      .filter(entry => entry.value.length >= 4)
      // Longest first so a secret that contains another secret wins.
      .sort((a, b) => b.value.length - a.value.length)
    for (const { registration, value } of registrations) {
      const placeholder = registration.placeholder
      out = out.replaceAll(value, placeholder)
      const encoded = encodeURIComponent(value)
      if (encoded !== value && encoded.length >= 6) out = out.replaceAll(encoded, placeholder)
      const b64 = Buffer.from(value, 'utf8').toString('base64')
      if (b64 !== value && b64.length >= 8) out = out.replaceAll(b64, placeholder)
      const b64url = Buffer.from(value, 'utf8').toString('base64url')
      if (b64url !== value && b64url !== b64 && b64url.length >= 8)
        out = out.replaceAll(b64url, placeholder)
    }
    // Placeholders are opaque: shield them before each generic pass so key/value patterns
    // (including placeholders introduced by an earlier pass) can never rewrite them.
    const placeholders: string[] = []
    const shield = (value: string): string =>
      value.replace(/<<(?:SECRET|CANARY):[A-Za-z0-9_.:-]+>>/g, match => {
        placeholders.push(match)
        return `<<PH:${placeholders.length - 1}>>`
      })
    for (const [pattern, replacement] of genericRedactions) {
      out = shield(out).replace(pattern, replacement)
    }
    out = out.replace(/<<PH:(\d+)>>/g, (_match, index: string) => placeholders[Number(index)] ?? '')
    return out
  }
  redactValue<T>(value: T): T {
    return sanitizeValue(value, this) as T
  }
}

/** Process-wide registry used by adapters that do not pass their own. */
export const defaultSecretRegistry = new SecretRegistry()

/** Recursively redact + bound arbitrary adapter input before it enters an event. */
export function sanitizeValue(value: unknown, secrets: SecretRegistry, depth = 0): unknown {
  if (value === null || value === undefined) return value
  if (typeof value === 'string') {
    const redacted = secrets.redact(value)
    return truncateUtf8(redacted).text
  }
  if (typeof value === 'number') return Number.isFinite(value) ? value : null
  if (typeof value === 'boolean') return value
  if (typeof value === 'bigint') return value.toString()
  if (typeof value === 'function' || typeof value === 'symbol') return undefined
  if (depth >= maxSanitizeDepth) return '[depth-limit]'
  if (Array.isArray(value)) {
    return value.slice(0, maxArrayItems).map(item => sanitizeValue(item, secrets, depth + 1))
  }
  if (value instanceof Error) {
    return { name: value.name, message: truncateUtf8(secrets.redact(value.message)).text }
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(value as Record<string, unknown>).slice(
      0,
      maxObjectKeys,
    )) {
      const sanitized = sanitizeValue(entry, secrets, depth + 1)
      if (sanitized !== undefined) out[key] = sanitized
    }
    return out
  }
  return undefined
}
