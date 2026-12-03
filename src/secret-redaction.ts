/**
 * Canonical, browser-safe credential redaction shared by every user-facing surface.
 *
 * One source of truth for the secret *shapes* Kovo scrubs (known token prefixes, JWTs, PEM private keys,
 * auth-scheme tokens, sensitive header names, signed-URL / secret query parameters, credential-named JSON
 * fields). Imported by the server redactor (`src/server/redact.ts`), the UI proof cards / clipboard /
 * fix-prompt (`src/components/run/views/finding-proof-model.ts`) and the report summary
 * (`src/report-summary.ts`). The zero-dependency CLI (`packages/cli/src/fix-prompt.mjs`) ships standalone
 * and mirrors these rules; `tests/redaction-parity.test.ts` pins all surfaces to the same adversarial vector.
 *
 * Constraints: no `node:*` imports (runs in the browser) and only literal RegExps (WS-20 boundary guard).
 * Every pattern is linear: alternatives are disjoint and there is no nested quantification.
 */

export const REDACTED = '[redacted]'

/** Header names whose values are credentials, session material, or request signatures (anchored, case-insensitive). */
export const SENSITIVE_HTTP_HEADER_RE = /^(?:authorization|proxy-authorization|www-authenticate|proxy-authenticate|cookie|set-cookie|set-cookie2|x-forwarded-cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-refresh-token|x-session-token|x-session-id|x-csrf-token|x-xsrf-token|csrf-token|xsrf-token|x-amz-security-token|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential|x-forwarded-authorization|private-token|x-vault-token|x-(?=[a-z0-9-]*(?:key|secret|salt|token)$)[a-z0-9-]*?(?:delegation|signing|hmac|webhook|secret|api|service|internal)[a-z0-9-]*(?:key|secret|salt|token))$/i

/**
 * Known credential prefixes / shapes: OpenRouter / Anthropic / OpenAI (`sk-…`), GitHub (`ghp_`, `gho_`, `ghu_`,
 * `ghs_`, `ghr_`, `github_pat_`), AWS access key ids (`AKIA` / `ASIA`), Stripe (`sk_live_`, `sk_test_`, `rk_live_`,
 * `whsec_`), Slack (`xox[baprs]-`), GitLab (`glpat-`), SendGrid, Google (`AIza`), npm, PyPI, Hugging Face.
 */
export const KNOWN_CREDENTIAL_TOKEN_RE = /\b(?:sk-or-v1-[A-Za-z0-9_-]+|sk-ant-[A-Za-z0-9_-]+|sk-proj-[A-Za-z0-9_-]+|sk-[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9_]+|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{16,}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}|AIza[0-9A-Za-z_-]{35}|npm_[0-9A-Za-z]{20,}|pypi-[0-9A-Za-z_-]{20,}|hf_[0-9A-Za-z]{20,})\b/g

/** Compact JWS/JWT (`eyJ<header>.<payload>[.<signature>]`). */
export const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g

/** `Bearer` / `Basic` / `Token` credentials; the value is redacted only when it is token-shaped (see `isTokenShaped`). */
const AUTH_SCHEME_TOKEN_RE = /\b(Bearer|Basic|Token)([ \t]+)([A-Za-z0-9._~+/=-]{8,})/gi

/**
 * Signed-URL and secret query parameters (`?X-Amz-Signature=`, `&X-Goog-Credential=`, `?Signature=`, `&sig=`,
 * `?token=`, `&access_token=`, `?key=`, …). The name must be the whole parameter name, so `key_count=5`,
 * `primary_key=…` and `signature_algorithm=RS256` are left alone.
 */
export const SECRET_QUERY_PARAM_RE = /([?&;][ \t]?)(x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential|signature|sig|token|access_token|id_token|refresh_token|api_key|apikey|api-key|key|secret|client_secret|password|passwd|session|sessionid|session_id|auth)=([^&\s'"#<>`)\]]+)/gi

/** `Header-Name: value` at a line start or inside a quoted argument (`-H 'Cookie: …'`). */
const HEADER_LINE_RE = /(^|['"`])([ \t]*)([A-Za-z][A-Za-z0-9_-]{0,63})([ \t]*:[ \t]*)([^'"`\n]*)/gm
/** Inline `Cookie: a=b; …` / `Set-Cookie: …` anywhere in prose (the value must carry a cookie pair). */
const INLINE_COOKIE_HEADER_RE = /\b((?:set-)?cookie[ \t]*:[ \t]*)([^\n\r'"`]*=[^\n\r'"`]*)/gi
/** Inline credential header anywhere in prose; redacted only when the value is token-shaped. */
const INLINE_TOKEN_HEADER_RE = /\b((?:proxy-)?authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-refresh-token|x-session-token|x-session-id|x-csrf-token|x-xsrf-token|x-amz-security-token|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential)([ \t]*:[ \t]*)([^\s'"`<>]{6,})/gi
/** Credential-named JSON string fields (`"password": "…"`, `"client_secret":"…"`, `"refresh_token": "…"`). */
const SECRET_JSON_FIELD_RE = /("[A-Za-z0-9_-]{0,48}?(?:password|passwd|secret|token|api[_-]?key|apikey|session[_-]?id|credentials?|private[_-]?key|access[_-]?key|authorization|cookie)"[ \t]*:[ \t]*)"((?:[^"\\\n]|\\.){0,4096})"/gi

/** Already-redacted placeholders (`[redacted]`, `[persona:user_a:secret]`) stay so commands remain runnable. */
const PLACEHOLDER_RE = /^\[[^\]\n]{1,80}\]?$/
/** The broker's fixed public anon header-presence probe sentinel is not a secret (mirrors `src/server/redact.ts`). */
const SYNTHETIC_PROBE_SENTINEL = 'kovo-invalid-probe'

export function isRedactionPlaceholder(value: string): boolean {
  return PLACEHOLDER_RE.test(value.trim())
}

/**
 * True for values that look like a credential rather than English prose: a digit, token punctuation (`_ ~ + / =`),
 * an internal `.`, or an upper-case letter after the first character. `Bearer authentication`, `Token expiry.`,
 * `Basic Authentication` and kebab-case words stay readable.
 */
export function isTokenShaped(value: string): boolean {
  if (value === SYNTHETIC_PROBE_SENTINEL) return false
  return /[0-9_~+/=]/.test(value) || /[A-Z]/.test(value.slice(1)) || /\.[A-Za-z0-9]/.test(value)
}

export function isSensitiveHttpHeaderName(name: string): boolean {
  return SENSITIVE_HTTP_HEADER_RE.test(String(name ?? '').trim())
}

// ---------------------------------------------------------------- PEM private keys (linear indexOf scanner, R2-H-27)

const PEM_BEGIN_PREFIX = '-----BEGIN '
const PEM_END_PREFIX = '-----END '
const PEM_SUFFIX = 'PRIVATE KEY-----'
const PEM_SUFFIX_LABEL = 'PRIVATE KEY'

function findPemMarker(text: string, prefix: string, fromIndex: number): { start: number; end: number } | null {
  let pos = fromIndex
  while (pos < text.length) {
    const idx = text.indexOf(prefix, pos)
    if (idx === -1) return null
    let cursor = idx + prefix.length
    while (cursor < text.length) {
      const ch = text.charCodeAt(cursor)
      if (ch === 45 /* '-' */ || ch === 10 /* '\n' */) break
      cursor += 1
    }
    if (
      cursor < text.length &&
      text.charCodeAt(cursor) === 45 &&
      cursor - (idx + prefix.length) >= PEM_SUFFIX_LABEL.length &&
      text.startsWith(PEM_SUFFIX, cursor - PEM_SUFFIX_LABEL.length)
    ) {
      return { start: idx, end: cursor + 5 }
    }
    pos = cursor > idx + prefix.length ? cursor : idx + prefix.length
  }
  return null
}

/**
 * Strictly linear O(n) spans of complete `-----BEGIN … PRIVATE KEY-----` … `-----END … PRIVATE KEY-----` blocks.
 * Never backtracks on unclosed BEGIN markers; public `CERTIFICATE` / `PUBLIC KEY` blocks are not matched.
 */
export function findPemPrivateKeySpans(text: string, maxSpans = Infinity): Array<{ start: number; end: number }> {
  if (!text.includes(PEM_BEGIN_PREFIX) || !text.includes(PEM_END_PREFIX)) return []
  const spans: Array<{ start: number; end: number }> = []
  let pos = 0
  while (spans.length < maxSpans && pos < text.length) {
    const begin = findPemMarker(text, PEM_BEGIN_PREFIX, pos)
    if (!begin) break
    const end = findPemMarker(text, PEM_END_PREFIX, begin.end)
    if (!end) break
    spans.push({ start: begin.start, end: end.end })
    pos = end.end
  }
  return spans
}

export function redactPemPrivateKeys(text: string): string {
  const spans = findPemPrivateKeySpans(text)
  if (spans.length === 0) return text
  const parts: string[] = []
  let cursor = 0
  for (const span of spans) {
    parts.push(text.slice(cursor, span.start), REDACTED)
    cursor = span.end
  }
  parts.push(text.slice(cursor))
  return parts.join('')
}

// ---------------------------------------------------------------- composed redactors

/** Redact secret-bearing query parameters (`name=[redacted]`), keeping placeholders and benign parameters. */
export function redactSecretQueryParams(text: string): string {
  return text.replace(SECRET_QUERY_PARAM_RE, (m, lead: string, name: string, value: string) =>
    value.startsWith('[') ? m : `${lead}${name}=${REDACTED}`)
}

/**
 * Value-shape credential redaction for arbitrary free text (titles, narratives, bodies, cURL, Markdown): known token
 * prefixes, JWTs, PEM private keys, `Bearer`/`Basic`/`Token` credentials (scheme kept), sensitive header lines,
 * signed-URL / secret query parameters, and credential-named JSON string fields. Idempotent; never throws on junk.
 */
export function redactCredentialText(input: string): string {
  let text = String(input ?? '')
  if (text.length < 6) return text
  text = text.replace(KNOWN_CREDENTIAL_TOKEN_RE, REDACTED)
  if (text.includes('eyJ')) text = text.replace(JWT_RE, REDACTED)
  text = redactPemPrivateKeys(text)
  text = text.replace(AUTH_SCHEME_TOKEN_RE, (m, scheme: string, sp: string, value: string) => (isTokenShaped(value) ? `${scheme}${sp}${REDACTED}` : m))
  if (text.includes(':')) {
    text = text
      .replace(HEADER_LINE_RE, (m, lead: string, sp: string, name: string, sep: string, value: string) => {
        const v = value.trim()
        return v && isSensitiveHttpHeaderName(name) && !isRedactionPlaceholder(v) ? `${lead}${sp}${name}${sep}${REDACTED}` : m
      })
      .replace(INLINE_COOKIE_HEADER_RE, (m, prefix: string, value: string) => (isRedactionPlaceholder(value) ? m : `${prefix}${REDACTED}`))
      .replace(INLINE_TOKEN_HEADER_RE, (m, name: string, sep: string, value: string) =>
        !value.startsWith('[') && isTokenShaped(value) ? `${name}${sep}${REDACTED}` : m)
      .replace(SECRET_JSON_FIELD_RE, (m, prefix: string, value: string) => (!value || isRedactionPlaceholder(value) ? m : `${prefix}"${REDACTED}"`))
  }
  if (text.includes('=')) text = redactSecretQueryParams(text)
  return text
}

/** Header map with sensitive names replaced by `[redacted]` and every other value passed through `redactCredentialText`. */
export function redactCredentialHeaders(headers: unknown): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return out
  for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue
    const val = v == null ? '' : Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : JSON.stringify(v) ?? ''
    out[k] = isSensitiveHttpHeaderName(k) ? REDACTED : redactCredentialText(val)
  }
  return out
}
