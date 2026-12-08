import type { NamedSecret } from '../../redact.ts'
import {
  type BrowserStorageBundle,
  isBrowserSessionConfig,
  type ResolvedPersona,
} from './vault-types.ts'
import type { PersonaCredentialBundle, PersonaStorageSnapshot } from './vault-bundle.ts'
import { refreshPersonaSecret, refreshPersonaSession } from './vault-credential-files.ts'

/** Minimum length for exact-scrub heuristic/derived persona secret needles (R3-H-10; raised from 4 to 8). */
export const MIN_PERSONA_SECRET_NEEDLE_LENGTH = 8
/** Minimum length for primary operator credentials (R4-H-2: never dropped by heuristic entropy/dictionary gates). */
export const MIN_PRIMARY_SECRET_NEEDLE_LENGTH = 4
/** Minimum length for high-entropy values from non-auth-named generic cookies (R3-H-10). */
export const MIN_GENERIC_COOKIE_NEEDLE_LENGTH = 16

/**
 * Explicit provenance tier for secret needles (R4-H-2):
 *  - `'primary_credential'`: operator-supplied credentials (`persona.secret`, static `secretHistory`,
 *    minted non-cookie session value, every value in an operator-configured `Cookie` header).
 *    Always registered with only the minimal length floor (`>= 4` chars) so weak/short/dictionary
 *    test credentials are never leaked in plaintext.
 *  - `'heuristic_derived'`: target-emitted or harvested tokens (`Set-Cookie`, `scrubTokens`,
 *    `bundleSecrets`, `extractBrowserBundleSecrets`, login session history). Filtered strictly by
 *    `isAcceptableSecretNeedle` and auth-relevant cookie-name / entropy checks so target-injected
 *    protocol substrings or benign preference cookies never pollute exact scrubbing.
 */
export type SecretNeedleProvenance = 'primary_credential' | 'heuristic_derived'

const NON_SECRET_SENTINELS = new Set(['browser_session', 'browser-session-state'])
/**
 * JSON literal grammar tokens. A cookie flag pair such as XWiki's `rememberme=true` inside an operator-supplied
 * `Cookie` header is not credential material; registering it as an exact needle rewrites every boolean/null token
 * in serialized JSON into an unquoted `[persona:<handle>:secret]` and corrupts the document.
 */
const JSON_LITERAL_TOKENS = new Set(['true', 'false', 'null'])
const PROVIDER_PROTOCOL_EVENT_RE =
  /^(?:response\.[a-z0-9_.]+|message_(?:start|delta|stop)|content_block_(?:start|delta|stop)|(?:text|thinking|signature|input_json)_delta)$/i
const PLAIN_LOWERCASE_IDENT_RE = /^[a-z]+(?:[._-][a-z]+)+$/

const PROTOCOL_AND_GENERIC_WORDS = new Set([
  'user',
  'auto',
  'text',
  'true',
  'false',
  'none',
  'null',
  'system',
  'model',
  'input',
  'output',
  'concise',
  'detailed',
  'assistant',
  'developer',
  'function',
  'function_call',
  'function_call_output',
  'custom_tool_call',
  'custom_tool_call_output',
  'input_text',
  'output_text',
  'summary_text',
  'tool_use',
  'tool_result',
  'tool_choice',
  'required',
  'optional',
  'completed',
  'in_progress',
  'incomplete',
  'disabled',
  'enabled',
  'adaptive',
  'summarized',
  'ephemeral',
  'undefined',
  'standard',
  'default',
  'anonymous',
  'localhost',
  'unused',
  'ready',
  'pending',
  'error',
  'aborted',
  'browser_session',
  'browser-session-state',
  'application/json',
  'text/html',
  'text/plain',
  'message',
  'messages',
  'reasoning',
  'thinking',
  'refusal',
  'image',
  'document',
  'object',
  'string',
  'number',
  'boolean',
  'array',
  'properties',
  'strict',
  'high',
  'medium',
  'low',
])

const JWT_LIKE_RE = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?$/
const COOKIE_PAIR_SINGLE_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}=[^;\r\n]*$/
const SENSITIVE_HEADER_NAME_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-xsrf-token|x-csrf-token)$/i
const SENSITIVE_HEADER_STEM_RE = /csrf|xsrf|token|secret|api[-_]?key|session|auth/i
const AUTH_COOKIE_STEM_RE =
  /(?:^|[._-])(?:sid|sess|session|sessionid|jsessionid|phpsessid|aspsessionid|auth|token|jwt|access|refresh|csrf|xsrf|secret|key|apikey|cred|credential|oauth|oidc|saml|sso|bearer|ticket|nonce|remember|login|logged|client|passport|devise|warden|identity|principal|mfa|totp|otp|recovery|challenge|hmac|sig|signature|appsession|csrftoken)(?:$|[._-\d])/i
const AUTH_COOKIE_SUBSTR_RE =
  /(?:session|token|csrf|xsrf|auth|jwt|secret|apikey|phpsessid|jsessionid)/i
const AUTH_COOKIE_FRAMEWORK_RE =
  /^(?:__session|__client(?:_uat)?|sb-[a-z0-9._-]+|next-auth(?:\.[a-z0-9._-]+)?|authjs(?:\.[a-z0-9._-]+)?|better-auth(?:\.[a-z0-9._-]+)?|connect\.sid|\.aspnetcore\.[a-z0-9._-]+|asp\.net_sessionid|wordpress_(?:logged_in|sec)_[a-f0-9]+|cognitoidentityserviceprovider\.|cf_authorization|ory_kratos_session|a0:[a-z0-9._-]+|laravel_session|ci_session|rack\.session|express\.sid)$/i

function shannonEntropyBitsPerChar(value: string): number {
  if (!value) return 0
  const counts = new Map<string, number>()
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let entropy = 0
  const len = value.length
  for (const count of counts.values()) {
    const p = count / len
    entropy -= p * Math.log2(p)
  }
  return entropy
}

function distinctCharCount(value: string): number {
  return new Set(value).size
}

function alnumClassCount(value: string): number {
  let classes = 0
  if (/[a-z]/.test(value)) classes += 1
  if (/[A-Z]/.test(value)) classes += 1
  if (/[0-9]/.test(value)) classes += 1
  return classes
}

function isSensitiveHeaderName(name: string): boolean {
  return SENSITIVE_HEADER_NAME_RE.test(name) || SENSITIVE_HEADER_STEM_RE.test(name)
}

/**
 * Identifies cookie names associated with authentication, session state, CSRF/XSRF, or IdP tokens.
 */
export function isAuthRelevantCookieName(name: string): boolean {
  const trimmed = name.trim()
  if (!trimmed) return false
  const stripped = trimmed.replace(/^__(?:Host|Secure)-/i, '')
  return (
    AUTH_COOKIE_FRAMEWORK_RE.test(trimmed) ||
    AUTH_COOKIE_FRAMEWORK_RE.test(stripped) ||
    AUTH_COOKIE_STEM_RE.test(stripped) ||
    AUTH_COOKIE_SUBSTR_RE.test(stripped)
  )
}

/**
 * Checks whether a value has high-entropy token characteristics suitable for scrubbing even when
 * carried under a generic (non-auth-named) cookie (R3-H-10).
 */
export function isHighEntropySecretValue(value: string): boolean {
  const trimmed = value.trim()
  if (!trimmed || /\s/.test(trimmed)) return false
  if (JWT_LIKE_RE.test(trimmed)) return true
  if (trimmed.length < MIN_GENERIC_COOKIE_NEEDLE_LENGTH) return false
  if (PROTOCOL_AND_GENERIC_WORDS.has(trimmed.toLowerCase())) return false
  if (PROVIDER_PROTOCOL_EVENT_RE.test(trimmed) || PLAIN_LOWERCASE_IDENT_RE.test(trimmed))
    return false
  const distinct = distinctCharCount(trimmed)
  if (distinct < 6) return false
  const entropy = shannonEntropyBitsPerChar(trimmed)
  if (entropy < 3.0) return false
  const classes = alnumClassCount(trimmed)
  if (classes >= 2) return true
  return trimmed.length >= 24 && entropy >= 3.3 && distinct >= 10
}

/**
 * Minimal floor for primary operator-supplied credentials (R4-H-2):
 * accepts any non-sentinel secret of >= 4 chars regardless of dictionary class, casing, or entropy,
 * except bare JSON literal tokens (`true`/`false`/`null`), which are flags, never credentials.
 */
export function isAcceptablePrimarySecretNeedle(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed.length < MIN_PRIMARY_SECRET_NEEDLE_LENGTH) return false
  if (NON_SECRET_SENTINELS.has(trimmed)) return false
  if (JSON_LITERAL_TOKENS.has(trimmed.toLowerCase())) return false
  return true
}

/**
 * Quality gate for heuristic/derived exact-scrub secret needles (R3-H-10 / R4-H-2 / R4-H-17):
 *  - length >= 8 characters (blocks short words like `user`, `auto`, `text`, `true`, `none`)
 *  - rejects protocol/generic dictionary tokens, provider SSE event names, and low-entropy strings
 *  - for 8..11 char values, rejects plain lowercase/underscore dictionary words (e.g. `input_text`,
 *    `standard`, `dark_mode`) while retaining real mixed-class tokens, passwords, and session IDs
 */
export function isAcceptableSecretNeedle(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed.length < MIN_PERSONA_SECRET_NEEDLE_LENGTH) return false
  if (JWT_LIKE_RE.test(trimmed)) return true
  if (PROTOCOL_AND_GENERIC_WORDS.has(trimmed.toLowerCase())) return false
  if (PROVIDER_PROTOCOL_EVENT_RE.test(trimmed)) return false
  if (distinctCharCount(trimmed) < 4) return false
  if (shannonEntropyBitsPerChar(trimmed) < 1.8) return false
  if (trimmed.length < 12 && /^[a-z_]+$/.test(trimmed)) return false
  return true
}

/**
 * Decides whether a heuristic/derived `(cookieName, cookieValue)` pair qualifies for exact scrubbing:
 *  - Auth/session-relevant cookie names require >= 8 chars + non-trivial needle quality.
 *  - Arbitrary/preference cookie names require high-entropy tokens >= 16 chars (or JWTs).
 */
export function isScrubbableCookieNeedle(name: string, value: string): boolean {
  const cleaned = value.trim().replace(/^["']|["']$/g, '')
  if (cleaned.length < MIN_PERSONA_SECRET_NEEDLE_LENGTH) return false
  if (PROTOCOL_AND_GENERIC_WORDS.has(cleaned.toLowerCase())) return false
  if (PROVIDER_PROTOCOL_EVENT_RE.test(cleaned)) return false
  if (isAuthRelevantCookieName(name)) {
    return isAcceptableSecretNeedle(cleaned)
  }
  return isHighEntropySecretValue(cleaned)
}

function stripBase64Padding(value: string): string {
  let end = value.length
  while (end > 0 && value[end - 1] === '=') end -= 1
  return value.slice(0, end)
}

/**
 * Secret parts of an HTTP `Basic` credential (`Basic <b64(user:password)>`): the bare base64 token, the decoded
 * `user:password` pair, and the password. The user id alone is an identifier, never a needle. Returns `[]` for
 * non-Basic values and only the token when it does not canonically decode as UTF-8 base64 (no garbage needles).
 */
function basicCredentialSecretParts(value: string): string[] {
  const trimmed = value.trim()
  if (trimmed.slice(0, 6).toLowerCase() !== 'basic ') return []
  const token = trimmed.slice(6).trim()
  if (!token) return []
  const decoded = Buffer.from(token, 'base64').toString('utf8')
  const canonical = Buffer.from(decoded, 'utf8').toString('base64')
  if (!decoded || stripBase64Padding(canonical) !== stripBase64Padding(token)) return [token]
  const colon = decoded.indexOf(':')
  return colon < 0 ? [token, decoded] : [token, decoded, decoded.slice(colon + 1)]
}

export function looksLikeCookieHeaderString(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.includes('=')) return false
  if (COOKIE_PAIR_SINGLE_RE.test(trimmed)) return true
  if (!trimmed.includes(';')) return false
  const parts = trimmed
    .split(';')
    .map(p => p.trim())
    .filter(Boolean)
  if (parts.length === 0) return false
  return parts.every(p => COOKIE_PAIR_SINGLE_RE.test(p))
}

export interface SecretNeedleBuilder {
  addRaw(
    placeholder: string,
    value: string | undefined,
    provenance: SecretNeedleProvenance,
  ): boolean
  addCookiePair(
    placeholder: string,
    name: string,
    value: string,
    provenance: SecretNeedleProvenance,
  ): boolean
  addCookieHeader(
    placeholder: string,
    rawCookieHeader: string | undefined,
    provenance: SecretNeedleProvenance,
    options?: { isSetCookie?: boolean },
  ): boolean
  addHeader(
    placeholder: string,
    headerName: string,
    headerValue: string,
    provenance: SecretNeedleProvenance,
  ): void
  addBundle(
    placeholder: string,
    bundle: PersonaCredentialBundle | undefined,
    provenance?: SecretNeedleProvenance,
  ): void
  addBrowserBundle(
    placeholder: string,
    bundle: BrowserStorageBundle | undefined,
    provenance?: SecretNeedleProvenance,
  ): void
  addPersona(
    persona: ResolvedPersona,
    options?: { placeholder?: string; refreshFromDisk?: boolean | undefined },
  ): void
  build(): NamedSecret[]
  values(): string[]
}

/**
 * Shared provenance-tiered exact-secret needle builder (R4-H-2 / R4-H-17).
 *
 * Single authoritative policy shared by `personaSecrets`, `bundleSecrets`,
 * `extractBrowserBundleSecrets`, `writePersonaSessionFile`, `extractScrubbableCookieMapNeedles`,
 * and `verify-rpc.ts` (`getKernelSecrets`).
 */
export function createSecretNeedleBuilder(): SecretNeedleBuilder {
  const out: NamedSecret[] = []
  const seen = new Set<string>()

  const pushVerified = (placeholder: string, value: string): boolean => {
    if (!value) return false
    const key = `${placeholder}\0${value}`
    if (seen.has(key)) return false
    seen.add(key)
    out.push({ value, placeholder })
    return true
  }

  const addRaw = (
    placeholder: string,
    value: string | undefined,
    provenance: SecretNeedleProvenance,
  ): boolean => {
    if (!value) return false
    const accept =
      provenance === 'primary_credential'
        ? isAcceptablePrimarySecretNeedle
        : isAcceptableSecretNeedle
    if (!accept(value)) return false
    const pushed = pushVerified(placeholder, value)
    // A `Basic` credential also leaks as its bare token, decoded pair, or password: register each under the same gate.
    for (const part of basicCredentialSecretParts(value)) {
      if (accept(part)) pushVerified(placeholder, part)
    }
    return pushed
  }

  const addCookiePair = (
    placeholder: string,
    name: string,
    value: string,
    provenance: SecretNeedleProvenance,
  ): boolean => {
    if (!name.trim()) return false
    const cleaned = value.trim().replace(/^["']|["']$/g, '')
    if (!cleaned) return false
    if (provenance === 'primary_credential') {
      if (!isAcceptablePrimarySecretNeedle(cleaned)) return false
      pushVerified(placeholder, cleaned)
      return true
    }
    if (!isScrubbableCookieNeedle(name, cleaned)) return false
    pushVerified(placeholder, cleaned)
    return true
  }

  const addCookieHeader = (
    placeholder: string,
    rawCookieHeader: string | undefined,
    provenance: SecretNeedleProvenance,
    options: { isSetCookie?: boolean } = {},
  ): boolean => {
    const trimmedHeader = (rawCookieHeader ?? '').trim()
    if (!trimmedHeader) return false
    const isSetCookie = Boolean(options.isSetCookie)
    const pairs = isSetCookie ? [trimmedHeader.split(';')[0] ?? ''] : trimmedHeader.split(';')
    let matchedAny = false
    for (const pair of pairs) {
      const eq = pair.indexOf('=')
      if (eq <= 0) continue
      const cookieName = pair.slice(0, eq).trim()
      const cookieValue = pair
        .slice(eq + 1)
        .trim()
        .replace(/^["']|["']$/g, '')
      if (addCookiePair(placeholder, cookieName, cookieValue, provenance)) {
        matchedAny = true
      }
    }
    if (!matchedAny && provenance === 'primary_credential' && !trimmedHeader.includes('=')) {
      return addRaw(placeholder, trimmedHeader, 'primary_credential')
    }
    const headerMinLen =
      provenance === 'primary_credential'
        ? MIN_PRIMARY_SECRET_NEEDLE_LENGTH
        : MIN_PERSONA_SECRET_NEEDLE_LENGTH
    if (matchedAny && trimmedHeader.length >= headerMinLen) {
      const fullValue = isSetCookie ? pairs[0]!.trim() : trimmedHeader
      if (fullValue.length >= headerMinLen) {
        pushVerified(placeholder, fullValue)
      }
    }
    return matchedAny
  }

  const addHeader = (
    placeholder: string,
    headerName: string,
    headerValue: string,
    provenance: SecretNeedleProvenance,
  ): void => {
    if (provenance === 'heuristic_derived' && !isSensitiveHeaderName(headerName)) return
    const lower = headerName.toLowerCase()
    if (lower === 'cookie' || lower === 'set-cookie') {
      addCookieHeader(placeholder, headerValue, provenance, { isSetCookie: lower === 'set-cookie' })
      return
    }
    const trimmed = headerValue.replace(/^Bearer\s+/i, '').trim()
    addRaw(placeholder, trimmed, provenance)
  }

  const addBundle = (
    placeholder: string,
    bundle: PersonaCredentialBundle | undefined,
    provenance: SecretNeedleProvenance = 'heuristic_derived',
  ): void => {
    if (!bundle) return
    for (const cookie of bundle.cookies ?? []) {
      addCookiePair(placeholder, cookie.name, cookie.value, provenance)
    }
    for (const [name, value] of Object.entries(bundle.headers ?? {})) {
      addHeader(placeholder, name, value, provenance)
    }
    const collectStorageSecrets = (snapshot: PersonaStorageSnapshot | undefined) => {
      for (const scope of [snapshot?.localStorage, snapshot?.sessionStorage]) {
        for (const [key, value] of Object.entries(scope ?? {})) {
          if (
            /token|jwt|auth|secret|key|session|credential/i.test(key) ||
            JWT_LIKE_RE.test(value.trim())
          ) {
            addRaw(placeholder, value, provenance)
          }
        }
      }
    }
    collectStorageSecrets(bundle.storage)
    for (const snapshot of Object.values(bundle.storageByOrigin ?? {})) {
      collectStorageSecrets(snapshot)
    }
    for (const attachment of bundle.attachments ?? []) {
      for (const [name, value] of Object.entries(attachment.headers ?? {})) {
        addHeader(placeholder, name, value, provenance)
      }
    }
  }

  const addBrowserBundle = (
    placeholder: string,
    bundle: BrowserStorageBundle | undefined,
    provenance: SecretNeedleProvenance = 'heuristic_derived',
  ): void => {
    if (!bundle) return
    for (const cookie of bundle.storageState.cookies) {
      addCookiePair(placeholder, cookie.name, cookie.value, provenance)
    }
    for (const origin of bundle.storageState.origins) {
      for (const item of origin.localStorage) {
        if (
          /token|jwt|auth|secret|key|session|credential|refresh|clerk|supabase/i.test(item.name) ||
          item.value.startsWith('eyJ')
        ) {
          addRaw(placeholder, item.value, provenance)
        }
      }
    }
    const addHeaderMap = (headers: Record<string, string> | undefined) => {
      for (const [name, value] of Object.entries(headers ?? {})) {
        addHeader(placeholder, name, value, provenance)
      }
    }
    addHeaderMap(bundle.observedHeaders)
    for (const originHeaders of Object.values(bundle.observedHeadersByOrigin ?? {})) {
      addHeaderMap(originHeaders)
    }
  }

  const addPersona = (
    persona: ResolvedPersona,
    options: { placeholder?: string; refreshFromDisk?: boolean | undefined } = {},
  ): void => {
    if (options.refreshFromDisk !== false) {
      try {
        if (persona.authKind === 'login') {
          refreshPersonaSession(persona)
        } else {
          refreshPersonaSecret(persona)
        }
      } catch {
        /* keep cached history if file permissions changed */
      }
    }

    const placeholder = options.placeholder ?? `[persona:${persona.handle}:secret]`
    const isBrowserSession =
      persona.authKind === 'login' &&
      isBrowserSessionConfig(persona.loginConfig as { adapter?: string } | null)

    // 1. Primary static operator credential (always primary_credential except browser_session sentinel/bundle fallback).
    if (persona.secret) {
      if (persona.authKind === 'cookie') {
        addCookieHeader(placeholder, persona.secret, 'primary_credential')
      } else if (isBrowserSession) {
        const isPrimaryNonCookieSession =
          persona.session &&
          persona.session.headerType !== 'cookie' &&
          persona.secret === persona.session.value
        if (isPrimaryNonCookieSession) {
          addRaw(placeholder, persona.secret, 'primary_credential')
        } else if (looksLikeCookieHeaderString(persona.secret)) {
          addCookieHeader(placeholder, persona.secret, 'heuristic_derived')
        } else {
          addRaw(placeholder, persona.secret, 'heuristic_derived')
        }
      } else {
        // bearer, header, or login email+password / clerk_client password: ALWAYS primary_credential!
        addRaw(placeholder, persona.secret, 'primary_credential')
      }
    }

    // 2. Active minted session value.
    if (persona.session?.value) {
      if (persona.session.headerType === 'cookie') {
        // Target-emitted Set-Cookie session header: apply cookie-name/entropy heuristic gate (R4-H-17).
        addCookieHeader(placeholder, persona.session.value, 'heuristic_derived')
      } else {
        // Single minted bearer/header credential: always primary_credential (R4-H-2).
        addRaw(placeholder, persona.session.value, 'primary_credential')
      }
    }

    // 3. Historical operator secrets (primary for static personas; heuristic for login mixed history).
    for (const raw of persona.secretHistory ?? []) {
      if (!raw) continue
      if (persona.authKind === 'cookie') {
        addCookieHeader(placeholder, raw, 'primary_credential')
      } else if (persona.authKind !== 'login') {
        addRaw(placeholder, raw, 'primary_credential')
      } else {
        // Never misparse a login password containing `=` as a cookie pair.
        if (!isBrowserSession && raw === persona.secret) {
          addRaw(placeholder, raw, 'primary_credential')
        } else if (looksLikeCookieHeaderString(raw)) {
          addCookieHeader(placeholder, raw, 'heuristic_derived')
        } else {
          addRaw(placeholder, raw, 'heuristic_derived')
        }
      }
    }

    // 4. Target-derived session scrubTokens & bundle secrets: always heuristic_derived.
    for (const tok of persona.session?.scrubTokens ?? []) {
      if (!tok) continue
      if (looksLikeCookieHeaderString(tok)) {
        addCookieHeader(placeholder, tok, 'heuristic_derived')
      } else {
        addRaw(placeholder, tok, 'heuristic_derived')
      }
    }
    addBundle(placeholder, persona.session?.bundle, 'heuristic_derived')
    addBundle(
      placeholder,
      persona.extraHeaders ? { headers: persona.extraHeaders } : undefined,
      'primary_credential',
    )
  }

  return {
    addRaw,
    addCookiePair,
    addCookieHeader,
    addHeader,
    addBundle,
    addBrowserBundle,
    addPersona,
    build: () => [...out],
    values: () => [...new Set(out.map(entry => entry.value))],
  }
}

/**
 * Extracts scrubbable exact-needle values from a target-emitted `Set-Cookie` / browser cookie map,
 * applying the auth-relevant cookie-name + entropy rule per `(name, value)` pair (R4-H-17).
 */
export function extractScrubbableCookieMapNeedles(cookies: ReadonlyMap<string, string>): string[] {
  if (cookies.size === 0) return []
  const builder = createSecretNeedleBuilder()
  let matchedAny = false
  const pairs: string[] = []
  for (const [name, value] of cookies.entries()) {
    pairs.push(`${name}=${value}`)
    if (builder.addCookiePair('[cookie]', name, value, 'heuristic_derived')) {
      matchedAny = true
    }
  }
  const fullHeader = pairs.join('; ')
  if (matchedAny && fullHeader.length >= MIN_PERSONA_SECRET_NEEDLE_LENGTH) {
    builder.addCookieHeader('[cookie]', fullHeader, 'heuristic_derived')
  }
  return builder.values()
}

/** All secret material inside a bundle (auth-relevant cookie values, sensitive headers, token-like storage). */
export function bundleSecrets(bundle: PersonaCredentialBundle | undefined): string[] {
  if (!bundle) return []
  const builder = createSecretNeedleBuilder()
  builder.addBundle('[bundle]', bundle, 'heuristic_derived')
  return builder.values()
}
