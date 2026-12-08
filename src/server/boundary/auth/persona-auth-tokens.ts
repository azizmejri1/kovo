/**
 * Persona-auth credential primitives shared by every login strategy: JWT / TOTP / bearer-token decoding,
 * credential-response hygiene (CAPTCHA/MFA abort guard, unexpected-redirect refusal, secret-safe error text),
 * and the Clerk session-token minter.
 */

import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import { createHmac } from 'node:crypto'
import { extractSetCookies } from './persona-auth-cookies.ts'
import { redact } from '../../redact.ts'

export const CAPTCHA_PATTERN =
  /challenges\.cloudflare\.com|cf-turnstile|turnstile|captcha_invalid|captcha_missing|captcha_failed|captcha_required|recaptcha|hcaptcha|arkoselabs|funcaptcha|bot_detected|anti[_-]?bot|verify you are human|complete the captcha/i
const MFA_PATTERN =
  /needs_second_factor|second_factor|mfa_required|two_factor|totp_required|multi[- ]?factor/i

export function captchaAbortMessage(target: string): string {
  return `Authentication aborted: CAPTCHA / Cloudflare Turnstile challenge detected on ${target}. Kovo never bypasses CAPTCHA or anti-bot challenges — use a Session Cookie / Bearer persona or disable CAPTCHA for dedicated test accounts.`
}

export function decodeJwtPayload(
  jwt: string,
): { exp?: number; iat?: number; sub?: string; sid?: string } | null {
  try {
    const [, payloadSegment] = jwt.split('.')
    if (payloadSegment === undefined) return null
    const b64 = payloadSegment.replace(/-/g, '+').replace(/_/g, '/')
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
    const decoded = Buffer.from(b64 + pad, 'base64').toString('utf8')
    const parsed = JSON.parse(decoded) as Record<string, unknown>
    return {
      ...(typeof parsed.exp === 'number' ? { exp: parsed.exp } : {}),
      ...(typeof parsed.iat === 'number' ? { iat: parsed.iat } : {}),
      ...(typeof parsed.sub === 'string' ? { sub: parsed.sub } : {}),
      ...(typeof parsed.sid === 'string' ? { sid: parsed.sid } : {}),
    }
  } catch {
    return null
  }
}

export function decodeClerkPublishableKey(key: string): string | null {
  const encoded = /^pk_(?:live|test)_([A-Za-z0-9+/=_-]+)$/.exec(key.trim())?.[1]
  if (encoded === undefined) return null
  try {
    const raw = encoded.replace(/-/g, '+').replace(/_/g, '/')
    const pad = raw.length % 4 === 0 ? '' : '='.repeat(4 - (raw.length % 4))
    const host = Buffer.from(raw + pad, 'base64')
      .toString('utf8')
      .replace(/\$+$/, '')
      .trim()
    if (!host || !/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(host)) return null
    return `https://${host.toLowerCase()}`
  } catch {
    return null
  }
}

export function getJsonPath(obj: unknown, path: string): string | null {
  const parts = path
    .split('.')
    .map(s => s.trim())
    .filter(Boolean)
  let cur: unknown = obj
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || !(part in (cur as Record<string, unknown>))) {
      return null
    }
    cur = (cur as Record<string, unknown>)[part]
  }
  return typeof cur === 'string' && cur.trim() ? cur.trim() : null
}

export function sanitizeErrorText(text: string, secrets: readonly string[]): string {
  const named = secrets
    .filter(s => s.length >= 4)
    .map(value => ({ value, placeholder: '[redacted]' }))
  return redact(text, named).slice(0, 320)
}

const BENIGN_MFA_SCHEMA_FIELD_RE =
  /"[a-z0-9_]*(?:second_factor|two_factor|mfa)[a-z0-9_]*"\s*:\s*(?:false|null|\[\s*\])/gi

/** `mfaAbortMessage` renders the operator-facing MFA copy owned by the `persona-auth.ts` facade. */
export function checkResponseForCaptchaOrMfa(
  text: string,
  target: string,
  email: string,
  mfaAbortMessage: (email: string) => string,
): void {
  if (CAPTCHA_PATTERN.test(text)) {
    throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(target))
  }
  const mfaScanText = text.replace(BENIGN_MFA_SCHEMA_FIELD_RE, '')
  if (MFA_PATTERN.test(mfaScanText)) {
    throw new PersonaAuthError('MFA_REQUIRED', mfaAbortMessage(email))
  }
}

const JWT_SHAPE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/

/** RFC 6238 TOTP over HMAC-SHA1 (6 digits / 30 s by default). */
export function generateTotp(
  seed: string,
  options: { digits?: number; period?: number; atMs?: number } = {},
): string {
  const normalized = normalizeTotpSeed(seed)
  if (!normalized) throw new PersonaAuthError('AUTH_FAILED', 'TOTP seed is not valid base32.')
  const digits = options.digits ?? 6
  const period = options.period ?? 30
  const counter = Math.floor((options.atMs ?? Date.now()) / 1000 / period)
  const message = Buffer.alloc(8)
  message.writeUInt32BE(Math.floor(counter / 2 ** 32), 0)
  message.writeUInt32BE(counter >>> 0, 4)
  const digest = createHmac('sha1', normalized).update(message).digest()
  // RFC 4226 dynamic truncation: 31-bit big-endian word at the low-nibble offset of the last byte.
  const offset = digest.readUInt8(digest.length - 1) & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 10 ** digits).padStart(digits, '0')
}

/** Accepts raw base32 or an `otpauth://totp/...?secret=...` URI. */
export function normalizeTotpSeed(seed: string): Buffer | null {
  const raw = seed.trim()
  if (!raw) return null
  let secret = raw
  if (/^otpauth:\/\//i.test(raw)) {
    try {
      const url = new URL(raw)
      secret = url.searchParams.get('secret') ?? ''
    } catch {
      return null
    }
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const cleaned = secret.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase()
  if (!cleaned || /[^A-Z2-7]/.test(cleaned)) return null
  let bits = 0
  let value = 0
  const bytes: number[] = []
  for (const char of cleaned) {
    value = (value << 5) | alphabet.indexOf(char)
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return bytes.length ? Buffer.from(bytes) : null
}

function isJwtLike(value: string): boolean {
  return (
    value.length > 40 && value.length < 8192 && JWT_SHAPE.test(value) && value.startsWith('eyJ')
  )
}

export function extractBearerToken(headerValue: string | undefined): string | null {
  if (!headerValue) return null
  const match = /^Bearer\s+(\S+)$/i.exec(headerValue.trim())
  if (!match || !match[1]) return null
  return isJwtLike(match[1]) ? match[1] : null
}

export function rejectUnexpectedRedirect(res: Response, label: string): void {
  if (res.status >= 300 && res.status < 400) {
    const location = res.headers.get('location') ?? ''
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${label} returned an unexpected ${res.status} redirect${location ? ` to ${location.slice(0, 200)}` : ''}; Kovo never replays credentials across redirects.`,
    )
  }
}

export function decodeJwtPayloadObject(jwt: string): Record<string, unknown> | null {
  try {
    const [, payloadSegment] = jwt.split('.')
    if (payloadSegment === undefined) return null
    const b64 = payloadSegment.replace(/-/g, '+').replace(/_/g, '/')
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
    const parsed = JSON.parse(Buffer.from(b64 + pad, 'base64').toString('utf8')) as unknown
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

export function isJwtTokenCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 45 || // -
    code === 95 || // _
    code === 46 // .
  )
}

export function createClerkTokenMinter(
  deps: PersonaAuthStrategyDeps,
  params: {
    persona: ResolvedPersona
    fapiOrigin: string
    targetOrigin: string
    clerkAllowlist: readonly string[]
    sessionId: string
    initialClientCookie: string
    authHeaderToken?: string
    email: string
    extraSecrets?: readonly string[]
    tenantId?: string | null | undefined
    persist?: boolean
  },
): {
  mintFreshToken: (
    signal?: AbortSignal,
  ) => Promise<{ jwt: string; expiresAt: number; session: MintedPersonaSession }>
  getClientCookie: () => string
} {
  let clientCookie = params.initialClientCookie
  let jwt = ''
  let inFlight: Promise<{ jwt: string; expiresAt: number; session: MintedPersonaSession }> | null =
    null
  const extraSecrets = (params.extraSecrets ?? []).filter(Boolean)

  const mintFreshToken = (
    refreshSignal?: AbortSignal,
  ): Promise<{ jwt: string; expiresAt: number; session: MintedPersonaSession }> => {
    deps.killSwitch.assertAllowed(params.tenantId ?? null)
    if (refreshSignal?.aborted) {
      return Promise.reject(
        refreshSignal.reason instanceof Error
          ? refreshSignal.reason
          : new PersonaAuthError('AUTH_FAILED', 'Clerk token refresh aborted.'),
      )
    }
    if (inFlight) return inFlight
    const task = (async (): Promise<{
      jwt: string
      expiresAt: number
      session: MintedPersonaSession
    }> => {
      try {
        if (!params.sessionId) {
          throw new PersonaAuthError(
            'AUTH_FAILED',
            'Clerk sign-in did not return a session ID for token refresh.',
          )
        }
        const tokenHeaders: Record<string, string> = {
          Accept: 'application/json',
          Origin: params.targetOrigin,
        }
        if (clientCookie) tokenHeaders.Cookie = `__client=${clientCookie}`
        else if (params.authHeaderToken) tokenHeaders.Authorization = params.authHeaderToken

        const tokenUrl = `${params.fapiOrigin}/v1/client/sessions/${encodeURIComponent(params.sessionId)}/tokens`
        const tokenTarget = await deps.assertCredentialTarget(
          tokenUrl,
          params.clerkAllowlist,
          'Clerk token URL',
        )
        const tokRes = await deps.credentialFetch(
          tokenUrl,
          { method: 'POST', headers: tokenHeaders },
          tokenTarget,
          refreshSignal,
          deps.timeoutMs,
          params.tenantId,
        )
        const tokText = await tokRes.text()
        rejectUnexpectedRedirect(tokRes, 'Clerk token refresh')
        let tokJson: Record<string, unknown> = {}
        let tokParsed = false
        try {
          tokJson = tokText ? (JSON.parse(tokText) as Record<string, unknown>) : {}
          tokParsed = true
        } catch {
          // Non-JSON response checked below
        }
        if (!tokParsed) {
          checkResponseForCaptchaOrMfa(
            tokText,
            params.fapiOrigin,
            params.email,
            deps.mfaAbortMessage,
          )
        }
        const tokErrors = Array.isArray(tokJson.errors)
          ? (tokJson.errors as Array<Record<string, unknown>>)
          : []
        for (const errObj of tokErrors) {
          const joined = `${String(errObj.code ?? '')} ${String(errObj.message ?? '')} ${String(errObj.long_message ?? '')}`
          checkResponseForCaptchaOrMfa(
            joined,
            params.fapiOrigin,
            params.email,
            deps.mfaAbortMessage,
          )
        }
        if (!tokRes.ok) {
          throw new PersonaAuthError(
            'AUTH_FAILED',
            `Clerk token refresh failed (${tokRes.status}): ${sanitizeErrorText(tokText, [...extraSecrets, clientCookie, jwt])}`,
          )
        }
        if (!tokParsed) {
          throw new PersonaAuthError(
            'AUTH_FAILED',
            'Clerk token refresh returned non-JSON response.',
          )
        }
        const rotatedCookies = extractSetCookies(tokRes.headers)
        const rotatedClient = rotatedCookies.get('__client')
        const previousClientCookie = clientCookie
        if (rotatedClient) clientCookie = rotatedClient

        const freshJwt = typeof tokJson.jwt === 'string' ? tokJson.jwt : ''
        if (!freshJwt) {
          throw new PersonaAuthError(
            'AUTH_FAILED',
            'Clerk token refresh response did not contain a JWT.',
          )
        }
        const claims = decodeJwtPayload(freshJwt)
        const iat = claims?.iat ?? Math.floor(Date.now() / 1000)
        const expiresAt = claims?.exp ? claims.exp * 1000 : Date.now() + 55_000
        const cookieHeader = `__session=${freshJwt}; __client_uat=${iat}`
        const scrubTokens = [
          freshJwt,
          previousClientCookie,
          clientCookie,
          rotatedClient ?? '',
          params.authHeaderToken ?? '',
          ...extraSecrets,
        ].filter(Boolean)
        const session = deps.finishSession(
          params.persona.sessionPath,
          {
            headerType: 'cookie',
            value: cookieHeader,
            expiresAt,
            adapterUsed: 'clerk',
            scrubTokens,
          },
          params.persist !== false,
        )
        jwt = freshJwt
        return { jwt: freshJwt, expiresAt, session }
      } finally {
        inFlight = null
      }
    })()
    inFlight = task
    return task
  }

  return {
    mintFreshToken,
    getClientCookie: () => clientCookie,
  }
}
