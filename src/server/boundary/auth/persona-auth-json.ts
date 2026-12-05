/**
 * Persona-auth JSON API login strategy: optional CSRF pre-fetch seeding, credential POST, then bearer
 * (Authorization header / `tokenJsonPath` / standard token fields) or Set-Cookie session minting with an
 * optional single-flight refresh-token loop. Calls back into `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */
import { PersonaAuthError } from './persona-auth-types.ts'
import type { AuthenticateResult, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import {
  checkResponseForCaptchaOrMfa,
  decodeJwtPayload,
  extractBearerToken,
  getJsonPath,
  rejectUnexpectedRedirect,
  sanitizeErrorText,
} from './persona-auth-tokens.ts'
import { cookiesToHeader, extractSetCookies } from './persona-auth-cookies.ts'
import { credentialOriginHeaders } from './persona-cookie-jar.ts'
import { extractScrubbableCookieMapNeedles, writePersonaSessionFile } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import {
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
  runPersonaRefreshFlight,
} from './persona-refresh-flight.ts'

/** Login-scoped inputs a JSON bearer session needs to persist itself and drive its refresh-token loop. */
interface JsonBearerContext {
  readonly deps: PersonaAuthStrategyDeps
  readonly persona: ResolvedPersona
  readonly config: PersonaLoginConfig
  readonly password: string
  readonly tenantId: string | null | undefined
  readonly persist: boolean
  readonly runId: string | undefined
  readonly refreshToken: string | null
  readonly refreshUrl: string | null
  readonly tokenPath: string
  readonly refreshTokenPath: string
  readonly refreshIntervalSec: number
}

/** Persist a minted JSON-login bearer token and attach its single-flight refresh loop when configured. */
function persistJsonBearer(
  ctx: JsonBearerContext,
  token: string,
  scrub: string[],
): AuthenticateResult {
  const { deps, persona, config, password, tenantId, persist, runId, refreshToken, refreshUrl } =
    ctx
  const { tokenPath, refreshTokenPath, refreshIntervalSec } = ctx
  const claims = decodeJwtPayload(token)
  const expiresAt = claims?.exp ? claims.exp * 1000 : undefined
  const flightKey = personaRefreshFlightKey('json', persona)
  if (persist) recordPersonaRefreshToken(flightKey, refreshToken, runId)
  let currentRefreshToken = refreshToken
  const doRefresh =
    refreshUrl && refreshToken
      ? (refreshSignal?: AbortSignal): Promise<void> => {
          deps.killSwitch.assertAllowed(tenantId ?? null)
          if (refreshSignal?.aborted) {
            return Promise.reject(
              refreshSignal.reason instanceof Error
                ? refreshSignal.reason
                : new PersonaAuthError('AUTH_FAILED', 'JSON token refresh aborted.'),
            )
          }
          return runPersonaRefreshFlight(
            flightKey,
            async () => {
              currentRefreshToken = latestPersonaRefreshToken(flightKey, currentRefreshToken)
              const refreshTarget = await deps.assertCredentialTarget(
                refreshUrl,
                persona.originAllowlist,
                'JSON refresh URL',
              )
              const rr = await deps.credentialFetch(
                refreshUrl,
                {
                  method: 'POST',
                  headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json',
                    ...credentialOriginHeaders(refreshUrl, config.headers),
                  },
                  body: JSON.stringify({ refresh_token: currentRefreshToken }),
                },
                refreshTarget,
                refreshSignal,
                deps.timeoutMs,
                tenantId,
              )
              const rt = await rr.text()
              rejectUnexpectedRedirect(rr, 'JSON refresh')
              if (!rr.ok) {
                // kovo-cap: render:refresh-failure-detail-excerpt
                throw new PersonaAuthError(
                  'AUTH_FAILED',
                  `JSON refresh failed (${rr.status}): ${sanitizeErrorText(rt.slice(0, 160), [currentRefreshToken ?? '', password])}`,
                )
              }
              let rb: unknown = null
              try {
                rb = rt ? JSON.parse(rt) : null
              } catch {
                rb = null
              }
              const nextToken = rb ? getJsonPath(rb, tokenPath) : null
              if (!nextToken)
                throw new PersonaAuthError(
                  'AUTH_FAILED',
                  'JSON refresh response missing access token.',
                )
              const nextRefresh = rb ? getJsonPath(rb, refreshTokenPath) : null
              currentRefreshToken = nextRefresh ?? currentRefreshToken
              recordPersonaRefreshToken(flightKey, currentRefreshToken, runId)
              writePersonaSessionFile(persona.sessionPath!, {
                headerType: 'bearer',
                value: nextToken,
                expiresAt: decodeJwtPayload(nextToken)?.exp
                  ? decodeJwtPayload(nextToken)!.exp! * 1000
                  : undefined,
                adapterUsed: 'json',
                scrubTokens: [nextToken, currentRefreshToken ?? '', ...scrub],
              })
            },
            { runId },
          )
        }
      : undefined
  const session = deps.finishSession(
    persona.sessionPath,
    {
      headerType: 'bearer',
      value: token,
      expiresAt,
      adapterUsed: 'json',
      scrubTokens: [token, ...(currentRefreshToken ? [currentRefreshToken] : []), ...scrub],
    },
    persist,
  )
  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'json',
    headerType: 'bearer',
    expiresAt,
    session,
    ...(persist && doRefresh ? { refresh: doRefresh, refreshIntervalSec } : {}),
  }
}

export async function jsonLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
  runId?: string,
): Promise<AuthenticateResult> {
  // Optional v5 session-hardening knobs (accepted structurally so older persisted configs stay valid).
  const ext = config as PersonaLoginConfig & {
    csrfPrefetchUrl?: string
    refreshUrl?: string
    refreshTokenJsonPath?: string
  }
  const loginUrl = config.loginUrl || `${targetOrigin}/api/auth/login`
  const emailField = config.emailField || 'email'
  const passwordField = config.passwordField || 'password'
  const loginHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    ...credentialOriginHeaders(loginUrl, config.headers),
  }
  let csrfCookies = new Map<string, string>()

  // Optional CSRF pre-fetch: cookie + token seeding for JSON logins behind CSRF middleware.
  if (ext.csrfPrefetchUrl) {
    try {
      const csrfTarget = await deps.assertCredentialTarget(
        ext.csrfPrefetchUrl,
        persona.originAllowlist,
        'CSRF pre-fetch URL',
      )
      const csrfRes = await deps.credentialFetch(
        ext.csrfPrefetchUrl,
        {
          method: 'GET',
          headers: { Accept: 'application/json,text/html;q=0.9,*/*;q=0.8' },
          redirect: 'manual',
        },
        csrfTarget,
        signal,
        Math.min(deps.timeoutMs, 8_000),
        tenantId,
      )
      // kovo-cap: physical:CSRF_PREFETCH_BODY_OOM_GUARD — bytes of the CSRF pre-fetch body scanned for a token.
      const csrfText = (await csrfRes.text()).slice(0, 100_000)
      checkResponseForCaptchaOrMfa(csrfText, ext.csrfPrefetchUrl, email, deps.mfaAbortMessage)
      csrfCookies = extractSetCookies(csrfRes.headers)
      if (csrfCookies.size > 0) loginHeaders.Cookie = cookiesToHeader(csrfCookies)
      let token = csrfRes.headers.get('x-csrf-token') || csrfRes.headers.get('x-xsrf-token') || ''
      if (!token) {
        try {
          const parsed = JSON.parse(csrfText) as unknown
          for (const path of ['csrfToken', 'csrf_token', 'xsrfToken', 'token', 'data.csrfToken']) {
            const candidate = getJsonPath(parsed, path)
            if (candidate) {
              token = candidate
              break
            }
          }
        } catch {
          const meta =
            /<meta[^>]+(?:name|property)=["'](?:csrf-token|xsrf-token|_csrf)["'][^>]*content=["']([^"']+)["']/i.exec(
              csrfText,
            )
          if (meta?.[1]) token = meta[1]
        }
      }
      if (token) loginHeaders['X-CSRF-Token'] = token
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      if (err instanceof PersonaAuthError) throw err
      // Pre-fetch is best-effort; the login itself remains authoritative.
    }
  }

  const loginTarget = await deps.assertCredentialTarget(
    loginUrl,
    persona.originAllowlist,
    'JSON login URL',
  )
  const res = await deps.credentialFetch(
    loginUrl,
    {
      method: 'POST',
      headers: loginHeaders,
      body: JSON.stringify({
        ...(config.extraBodyFields ?? {}),
        [emailField]: email,
        [passwordField]: password,
      }),
    },
    loginTarget,
    signal,
    deps.timeoutMs,
    tenantId,
  )

  const rawText = await res.text()
  rejectUnexpectedRedirect(res, 'JSON login')
  checkResponseForCaptchaOrMfa(rawText, loginUrl, email, deps.mfaAbortMessage)

  let body: unknown = null
  try {
    body = rawText ? JSON.parse(rawText) : null
  } catch {
    body = null
  }

  if (!res.ok) {
    const rec = body && typeof body === 'object' ? (body as Record<string, unknown>) : {}
    // kovo-cap: render:login-failure-detail-excerpt
    const detail = String(rec.error || rec.message || rawText.slice(0, 160) || `HTTP ${res.status}`)
    throw new PersonaAuthError(
      res.status === 401 || res.status === 403 ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
      `JSON login failed (${res.status}): ${sanitizeErrorText(detail, [password])}`,
    )
  }

  const refreshTokenPath = ext.refreshTokenJsonPath || 'refresh_token'
  const refreshToken = body && typeof body === 'object' ? getJsonPath(body, refreshTokenPath) : null
  const refreshUrl = ext.refreshUrl ?? null
  const tokenPath = config.tokenJsonPath || 'access_token'
  const refreshIntervalSec =
    config.refreshIntervalSec ??
    Math.max(
      60,
      Math.min(
        900,
        Math.floor(
          ((decodeJwtPayload(getJsonPath(body ?? {}, tokenPath) ?? '')?.exp ?? 0) * 1000 -
            Date.now()) /
            2000,
        ) || 300,
      ),
    )

  const bearerContext: JsonBearerContext = {
    deps,
    persona,
    config,
    password,
    tenantId,
    persist,
    runId,
    refreshToken,
    refreshUrl,
    tokenPath,
    refreshTokenPath,
    refreshIntervalSec,
  }
  const persistBearer = (token: string, scrub: string[]): AuthenticateResult =>
    persistJsonBearer(bearerContext, token, scrub)

  // 1. Explicit Authorization response header (IdP / gateway style).
  const authResponseToken = extractBearerToken(res.headers.get('authorization') ?? undefined)
  if (authResponseToken) return persistBearer(authResponseToken, [])

  // 2. Explicit tokenJsonPath.
  if (config.tokenJsonPath && body) {
    const token = getJsonPath(body, config.tokenJsonPath)
    if (!token) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `JSON login succeeded (${res.status}) but tokenJsonPath "${config.tokenJsonPath}" was not found in response.`,
      )
    }
    return persistBearer(token, [])
  }

  // 3. Set-Cookie session (R4-H-17: apply auth-relevant cookie-name quality rule per pair).
  // CSRF pre-fetch cookies stay in the jar unless the login response overwrites them by name.
  const loginCookies = extractSetCookies(res.headers)
  const cookies = loginCookies.size > 0 ? new Map([...csrfCookies, ...loginCookies]) : loginCookies
  if (cookies.size > 0) {
    const cookieHeader = cookiesToHeader(cookies)
    const scrubTokens = extractScrubbableCookieMapNeedles(cookies)
    const session = deps.finishSession(
      persona.sessionPath,
      {
        headerType: 'cookie',
        value: cookieHeader,
        adapterUsed: 'json',
        scrubTokens,
      },
      persist,
    )
    return {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'json',
      headerType: 'cookie',
      session,
    }
  }

  // 4. Standard JSON token fields.
  const candidatePaths = [
    'access_token',
    'token',
    'accessToken',
    'session.token',
    'session.access_token',
    'session.accessToken',
    'data.token',
    'data.access_token',
    'data.accessToken',
  ]
  if (body) {
    for (const path of candidatePaths) {
      const token = getJsonPath(body, path)
      if (token) return persistBearer(token, [])
    }
  }

  throw new PersonaAuthError(
    'AUTH_FAILED',
    `JSON login returned HTTP ${res.status} without Set-Cookie headers or a recognizable token field. Specify tokenJsonPath or verify the login endpoint.`,
  )
}
