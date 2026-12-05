/**
 * Persona-auth Clerk `__client` cookie strategy (MFA / passkey apps): resolve the Frontend API host, look up the
 * operator-captured client's active session, then mint and auto-refresh short-lived session JWTs. The facade
 * supplies the rejection-message pattern that classifies a failed lookup as invalid credentials.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import {
  checkResponseForCaptchaOrMfa,
  createClerkTokenMinter,
  rejectUnexpectedRedirect,
  sanitizeErrorText,
} from './persona-auth-tokens.ts'
import { extractSetCookies } from './persona-auth-cookies.ts'
import {
  clerkFapiAllowlist,
  isClerkCredentialHost,
  resolveClerkFapiOrigin,
} from './persona-auth-login.ts'
import { normalizeClerkClientCookie } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'

export async function clerkClientCookieLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  clientRejectionPattern: RegExp,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  rawClientCookie: string,
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
): Promise<AuthenticateResult> {
  const initialClientCookie = normalizeClerkClientCookie(rawClientCookie)
  if (!initialClientCookie) {
    throw new PersonaAuthError(
      'INVALID_CREDENTIALS',
      'Clerk __client cookie is empty or invalid. Copy the __client cookie value from DevTools → Application → Cookies on clerk.<yourdomain> or *.clerk.accounts.dev.',
    )
  }

  const fapiOrigin = await resolveClerkFapiOrigin(
    deps,
    persona,
    config,
    targetOrigin,
    null,
    signal,
    tenantId,
  )
  if (!isClerkCredentialHost(fapiOrigin, persona.originAllowlist, config.loginUrl)) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `Clerk Frontend API host ${fapiOrigin} is outside the persona origin allowlist.`,
    )
  }
  const clerkAllowlist = clerkFapiAllowlist(persona, config, fapiOrigin)
  const clientUrl = `${fapiOrigin}/v1/client`
  const clientTarget = await deps.assertCredentialTarget(
    clientUrl,
    clerkAllowlist,
    'Clerk client URL',
  )

  const res = await deps.credentialFetch(
    clientUrl,
    {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        Origin: targetOrigin,
        Cookie: `__client=${initialClientCookie}`,
      },
    },
    clientTarget,
    signal,
    deps.timeoutMs,
    tenantId,
  )

  const rawText = await res.text()
  rejectUnexpectedRedirect(res, 'Clerk client lookup')
  let body: Record<string, unknown> = {}
  let parsedJson = false
  try {
    body = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
    parsedJson = true
  } catch {
    // Non-JSON response handled below
  }

  const actorLabel = config.email || persona.handle
  if (!parsedJson) {
    checkResponseForCaptchaOrMfa(rawText, fapiOrigin, actorLabel, deps.mfaAbortMessage)
  }
  const errors = Array.isArray(body.errors) ? (body.errors as Array<Record<string, unknown>>) : []
  for (const errObj of errors) {
    const joined = `${String(errObj.code ?? '')} ${String(errObj.message ?? '')} ${String(errObj.long_message ?? '')}`
    checkResponseForCaptchaOrMfa(joined, fapiOrigin, actorLabel, deps.mfaAbortMessage)
  }

  if (!res.ok || errors.length > 0) {
    const firstErr = errors[0]
    const errMsg = String(
      firstErr?.long_message || firstErr?.message || firstErr?.code || `HTTP ${res.status}`,
    )
    const isInvalid =
      res.status === 401 ||
      res.status === 403 ||
      res.status === 422 ||
      clientRejectionPattern.test(errMsg)
    throw new PersonaAuthError(
      isInvalid ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
      `Clerk __client cookie lookup failed (${res.status}): ${sanitizeErrorText(errMsg, [rawClientCookie, initialClientCookie])}`,
    )
  }

  const respObj =
    body.response && typeof body.response === 'object'
      ? (body.response as Record<string, unknown>)
      : body.client && typeof body.client === 'object'
        ? (body.client as Record<string, unknown>)
        : body
  const sessions = Array.isArray(respObj.sessions)
    ? (respObj.sessions as Array<Record<string, unknown>>)
    : []
  const usableSessions = sessions.filter(s => {
    if (typeof s.id !== 'string' || !s.id) return false
    if (
      typeof s.status === 'string' &&
      /^(?:ended|expired|revoked|removed|abandoned)$/i.test(s.status)
    )
      return false
    return true
  })
  const lastActiveId =
    typeof respObj.last_active_session_id === 'string' && respObj.last_active_session_id
      ? respObj.last_active_session_id
      : ''
  const matchedLastActive = lastActiveId
    ? usableSessions.find(s => s.id === lastActiveId)
    : undefined
  const sessionId =
    (matchedLastActive && typeof matchedLastActive.id === 'string' ? matchedLastActive.id : '') ||
    (lastActiveId && sessions.length === 0 ? lastActiveId : '') ||
    (typeof usableSessions[0]?.id === 'string' ? (usableSessions[0].id as string) : '')

  if (!sessionId) {
    throw new PersonaAuthError(
      'INVALID_CREDENTIALS',
      'Clerk __client cookie has no active session (cookie may be expired or signed out). Sign in again in your browser and copy a fresh __client cookie from DevTools.',
    )
  }

  const rotatedCookies = extractSetCookies(res.headers)
  const effectiveClientCookie = rotatedCookies.get('__client') || initialClientCookie
  const { mintFreshToken } = createClerkTokenMinter(deps, {
    persona,
    fapiOrigin,
    targetOrigin,
    clerkAllowlist,
    sessionId,
    initialClientCookie: effectiveClientCookie,
    email: actorLabel,
    extraSecrets: [rawClientCookie, initialClientCookie, effectiveClientCookie],
    tenantId,
    persist,
  })

  const { expiresAt, session } = await mintFreshToken(signal)
  const refreshIntervalSec = config.refreshIntervalSec ?? deps.clerkRefreshSec
  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'clerk',
    headerType: 'cookie',
    expiresAt,
    session,
    ...(persist
      ? {
          refreshIntervalSec,
          refresh: async (refreshSignal?: AbortSignal) => {
            await mintFreshToken(refreshSignal)
          },
        }
      : {}),
  }
}
