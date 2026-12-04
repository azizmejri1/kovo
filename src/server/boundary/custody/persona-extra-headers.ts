/**
 * Operator-supplied extra request headers for static (cookie / bearer / header) personas.
 *
 * Real SaaS targets often need BOTH a browser session cookie (UI / tRPC / RSC routes) AND an
 * API header (for example `x-api-key` on management endpoints) for the same identity. The
 * primary credential stays in the persona's 0600 credential file; the extra headers live in a
 * sibling 0600 `<credential>.headers` JSON sidecar so the legacy single-secret file format is
 * untouched. Every extra header value is a primary credential for redaction purposes.
 *
 * Validation errors name the offending header only — never its value.
 */
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import type { PersonaCredentialFrame, ResolvedPersona } from './vault.ts'

const PERSONA_EXTRA_HEADERS_SUFFIX = '.headers'
const MAX_PERSONA_EXTRA_HEADERS = 32
const MAX_PERSONA_EXTRA_HEADER_VALUE = 8_192
const extraHeaderNamePattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/

/** Hop-by-hop / framing headers an operator may never smuggle onto a persona. */
const FORBIDDEN_EXTRA_HEADERS = new Set([
  'host', 'content-length', 'connection', 'transfer-encoding', 'upgrade', 'keep-alive',
  'te', 'trailer', 'proxy-authorization', 'proxy-connection',
])

/** Header name carrying the persona's primary credential, lower-cased. */
function primaryCredentialHeaderName(authKind: string, headerName?: string | null): string | null {
  if (authKind === 'cookie') return 'cookie'
  if (authKind === 'bearer') return 'authorization'
  if (authKind === 'header') return (headerName || 'X-Api-Key').toLowerCase()
  return null
}

/**
 * Strictly validate an operator-supplied `headers` map. Throws (naming the header, never the
 * value) on anything malformed so misconfiguration fails fast instead of silently dropping.
 */
export function normalizePersonaExtraHeaders(
  input: unknown,
  primary: { authKind: string; headerName?: string | null },
): Record<string, string> {
  if (input === undefined || input === null) return {}
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Persona "headers" must be an object mapping header names to string values.')
  }
  const entries = Object.entries(input as Record<string, unknown>)
  if (entries.length > MAX_PERSONA_EXTRA_HEADERS) {
    throw new Error(`Persona "headers" may declare at most ${MAX_PERSONA_EXTRA_HEADERS} headers.`)
  }
  const primaryName = primaryCredentialHeaderName(primary.authKind, primary.headerName)
  const out: Record<string, string> = {}
  const seen = new Set<string>()
  for (const [rawName, rawValue] of entries) {
    const name = rawName.trim()
    const lower = name.toLowerCase()
    if (!extraHeaderNamePattern.test(name)) {
      throw new Error(`Persona header name ${JSON.stringify(name.slice(0, 64))} is not a valid HTTP header name.`)
    }
    if (FORBIDDEN_EXTRA_HEADERS.has(lower)) throw new Error(`Persona header "${name}" is not allowed.`)
    if (lower === primaryName) {
      throw new Error(`Persona header "${name}" duplicates the persona's primary credential header; put it in "secret".`)
    }
    if (seen.has(lower)) throw new Error(`Persona header "${name}" is declared more than once.`)
    if (typeof rawValue !== 'string' || !rawValue.trim()) {
      throw new Error(`Persona header "${name}" must have a non-empty string value.`)
    }
    if (rawValue.length > MAX_PERSONA_EXTRA_HEADER_VALUE || /[\r\n\0]/.test(rawValue)) {
      throw new Error(`Persona header "${name}" has an invalid value (too long or contains control characters).`)
    }
    seen.add(lower)
    out[name] = rawValue.trim()
  }
  return out
}

/** Persist the extra-header sidecar (owner-only). No-op for an empty map. */
export function writePersonaExtraHeadersFile(credentialPath: string, headers: Record<string, string> | undefined): void {
  if (!headers || Object.keys(headers).length === 0) return
  const path = credentialPath + PERSONA_EXTRA_HEADERS_SUFFIX
  writeFileSync(path, JSON.stringify({ v: 1, headers }), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/** Read the extra-header sidecar; `undefined` when absent. Fails closed on unsafe permissions. */
export function readPersonaExtraHeadersFile(credentialPath: string): Record<string, string> | undefined {
  const path = credentialPath + PERSONA_EXTRA_HEADERS_SUFFIX
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw err
  }
  if ((stat.mode & 0o077) !== 0) throw new Error('Persona extra-header file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return undefined
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as { headers?: unknown }
  // Primary-header collisions are rejected at write time; re-validate shape/size here only.
  const headers = normalizePersonaExtraHeaders(parsed.headers, { authKind: 'none' })
  return Object.keys(headers).length > 0 ? headers : undefined
}

/**
 * Credential frame for a static persona: extra headers first, then the primary credential
 * header, which always wins on a (case-insensitive) name collision.
 */
export function staticPersonaFrame(persona: ResolvedPersona, secret: string): PersonaCredentialFrame {
  const primaryName = persona.authKind === 'bearer'
    ? 'Authorization'
    : persona.authKind === 'cookie' ? 'Cookie' : (persona.headerName ?? 'X-Api-Key')
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(persona.extraHeaders ?? {})) {
    if (name.toLowerCase() !== primaryName.toLowerCase()) headers[name] = value
  }
  headers[primaryName] = persona.authKind === 'bearer' ? 'Bearer ' + secret : secret
  return { headers, cookies: [], storage: null }
}
