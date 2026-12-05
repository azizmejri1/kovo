/**
 * Persona-auth credential login strategies that talk to an identity provider: Clerk Frontend API
 * email+password sign-in (FAPI host derivation + allowlist) and interactive enterprise OIDC/OAuth2 SSO.
 * Strategies call back into `PersonaAuthManager` through `PersonaAuthStrategyDeps`.
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormContext,
  PlaywrightFormPage,
} from './persona-auth-types.ts'
import {
  CAPTCHA_PATTERN,
  captchaAbortMessage,
  checkResponseForCaptchaOrMfa,
  createClerkTokenMinter,
  decodeJwtPayload,
  generateTotp,
  normalizeTotpSeed,
  rejectUnexpectedRedirect,
  sanitizeErrorText,
} from './persona-auth-tokens.ts'
import { isLoopbackLiteral } from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  ResolvedPersona,
} from '../custody/vault.ts'
import type { PersonaLoginConfig } from '../../../domain.ts'
import {
  allowedHostnames,
  allowlistOrigins,
  buildImportedBundle,
  captureStorageSnapshot,
  extractSetCookies,
  isOriginInScope,
} from './persona-auth-cookies.ts'
import {
  bindWireTruthBearers,
  harvestStorageTokenCandidates,
  observeWireBearer,
  selectLoginWireTruthBearers,
} from './session-liveness.ts'
import {
  installFormContextEgressGuards,
  resolveValidatedFormHosts,
} from './persona-auth-browser.ts'
import { isCredentialScopeHost, normalizeHostname, registrableDomain } from '../../public-suffix.ts'
import { newHardenedBrowserContext } from '../browser/launch.ts'

/**
 * A Clerk/IdP credential host must be named exactly: an allowlisted host, a host explicitly
 * configured by the operator (`config.loginUrl`), or `clerk.<registrable>` derived from an
 * allowlisted host whose apex is a real registrable domain (never a shared tenant suffix).
 */
export function isClerkCredentialHost(
  originOrHost: string,
  allowlist: readonly string[],
  operatorNamed?: string,
): boolean {
  let host: string
  try {
    host = normalizeHostname(new URL(originOrHost).hostname)
  } catch {
    host = normalizeHostname(originOrHost)
  }
  if (!host) return false
  const exact = allowedHostnames(allowlist)
  if (exact.includes(host)) return true
  if (operatorNamed) {
    try {
      if (normalizeHostname(new URL(operatorNamed).hostname) === host) return true
    } catch {
      // Ignore malformed operator input.
    }
  }
  if (!host.startsWith('clerk.')) return false
  const apex = host.slice('clerk.'.length)
  if (!registrableDomain(apex)) return false
  return exact.some(allowed => registrableDomain(allowed) === apex)
}

export async function resolveClerkFapiOrigin(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  targetOrigin: string,
  detectedFapiOrigin: string | null,
  signal?: AbortSignal,
  tenantId?: string | null,
): Promise<string> {
  const allowlist = persona.originAllowlist
  let operatorOriginFallback: string | null = null
  if (config.loginUrl) {
    const parsed = new URL(config.loginUrl)
    // If operator supplied a Clerk FAPI URL (e.g. https://clerk.dyad.sh), use its origin directly.
    // If it matches targetOrigin with a page path, still inspect HTML first. Either way the host
    // must be named explicitly (exact allowlist host, derived clerk.<apex>, or this operator URL).
    if (!isClerkCredentialHost(parsed.origin, allowlist, config.loginUrl)) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Clerk login URL host ${parsed.hostname} is outside the persona origin allowlist.`,
      )
    }
    if (
      parsed.origin !== targetOrigin ||
      /^clerk\./i.test(parsed.hostname) ||
      parsed.pathname.includes('/v1/client')
    ) {
      return parsed.origin
    }
    if (isLoopbackLiteral(parsed.hostname)) {
      operatorOriginFallback = parsed.origin
    }
  }
  if (detectedFapiOrigin && isClerkCredentialHost(detectedFapiOrigin, allowlist, config.loginUrl))
    return detectedFapiOrigin
  const inspected = await deps.inspectTargetOrigin(
    targetOrigin,
    allowlist,
    signal,
    config.loginUrl,
    tenantId,
  )
  if (inspected.clerkFapiOrigin) return inspected.clerkFapiOrigin
  if (operatorOriginFallback) return operatorOriginFallback
  // Only the target origin's registrable domain may host its Clerk instance, and only when the
  // apex is a real registrable domain — never a shared tenant suffix (github.io, vercel.app…)
  // and never a bare last-two-label host (the old `co.uk` bug).
  const targetHost = new URL(targetOrigin).hostname
  if (!isCredentialScopeHost(targetHost)) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `Cannot derive a Clerk Frontend API host for ${targetOrigin}: the host is a shared public/private suffix. Configure an explicit Clerk login URL.`,
    )
  }
  const registrable = registrableDomain(targetHost)
  if (!registrable) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `Cannot derive a Clerk Frontend API host for ${targetOrigin}; configure an explicit Clerk login URL inside the persona allowlist.`,
    )
  }
  const derived = `https://clerk.${registrable}`
  if (!isClerkCredentialHost(derived, allowlist, config.loginUrl)) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `Derived Clerk host ${derived} is outside the persona origin allowlist.`,
    )
  }
  return derived
}

export function clerkFapiAllowlist(
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  fapiOrigin: string,
): readonly string[] {
  if (!config.loginUrl) return persona.originAllowlist
  try {
    const parsed = new URL(config.loginUrl)
    if (
      parsed.protocol === 'https:' &&
      parsed.origin === fapiOrigin &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.clerk\.accounts\.dev$/i.test(
        normalizeHostname(parsed.hostname),
      )
    ) {
      return [...persona.originAllowlist, fapiOrigin]
    }
  } catch {
    // Ignore malformed loginUrl; assertCredentialTarget will reject it.
  }
  return persona.originAllowlist
}

export async function clerkLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  detectedClerkFapiOrigin: string | null,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
): Promise<AuthenticateResult> {
  const fapiOrigin = await resolveClerkFapiOrigin(
    deps,
    persona,
    config,
    targetOrigin,
    detectedClerkFapiOrigin,
    signal,
    tenantId,
  )
  const clerkAllowlist = clerkFapiAllowlist(persona, config, fapiOrigin)
  const signInUrl = `${fapiOrigin}/v1/client/sign_ins`
  const signInTarget = await deps.assertCredentialTarget(
    signInUrl,
    clerkAllowlist,
    'Clerk sign-in URL',
  )
  const form = new URLSearchParams({
    identifier: email,
    password,
    strategy: 'password',
  })

  const res = await deps.credentialFetch(
    signInUrl,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        Origin: targetOrigin,
      },
      body: form.toString(),
    },
    signInTarget,
    signal,
    deps.timeoutMs,
    tenantId,
  )

  const rawText = await res.text()
  rejectUnexpectedRedirect(res, 'Clerk sign-in')
  let body: Record<string, unknown> = {}
  let parsedJson = false
  try {
    body = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {}
    parsedJson = true
  } catch {
    // Non-JSON response checked below
  }

  // Strict CAPTCHA / Turnstile / MFA detection
  if (!parsedJson) {
    checkResponseForCaptchaOrMfa(rawText, fapiOrigin, email, deps.mfaAbortMessage)
  }
  const errors = Array.isArray(body.errors) ? (body.errors as Array<Record<string, unknown>>) : []
  for (const errObj of errors) {
    const joined = `${String(errObj.code ?? '')} ${String(errObj.message ?? '')} ${String(errObj.long_message ?? '')}`
    checkResponseForCaptchaOrMfa(joined, fapiOrigin, email, deps.mfaAbortMessage)
  }

  const respObj =
    body.response && typeof body.response === 'object'
      ? (body.response as Record<string, unknown>)
      : {}
  const statusStr = typeof respObj.status === 'string' ? respObj.status : ''
  if (statusStr === 'needs_second_factor') {
    throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
  }

  if (!res.ok || errors.length > 0) {
    const firstErr = errors[0]
    const errMsg = String(
      firstErr?.long_message || firstErr?.message || firstErr?.code || `HTTP ${res.status}`,
    )
    const isCred =
      res.status === 401 ||
      res.status === 422 ||
      /password|identifier|credential|not_found/i.test(errMsg)
    throw new PersonaAuthError(
      isCred ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED',
      `Clerk sign-in failed (${res.status}): ${sanitizeErrorText(errMsg, [password])}`,
    )
  }

  const cookies = extractSetCookies(res.headers)
  const clientCookie = cookies.get('__client') ?? ''
  const authHeaderToken = res.headers.get('authorization') ?? ''

  const clientObj =
    body.client && typeof body.client === 'object' ? (body.client as Record<string, unknown>) : {}
  const sessions = Array.isArray(clientObj.sessions)
    ? (clientObj.sessions as Array<Record<string, unknown>>)
    : []

  const sessionId =
    (typeof respObj.created_session_id === 'string' && respObj.created_session_id) ||
    (typeof clientObj.last_active_session_id === 'string' && clientObj.last_active_session_id) ||
    (typeof sessions[0]?.id === 'string' ? (sessions[0].id as string) : '')

  const matchingSession = sessions.find(s => s.id === sessionId) ?? sessions[0]
  const lastActiveToken =
    matchingSession?.last_active_token && typeof matchingSession.last_active_token === 'object'
      ? (matchingSession.last_active_token as Record<string, unknown>)
      : undefined
  const createdToken =
    respObj.created_session_token && typeof respObj.created_session_token === 'object'
      ? (respObj.created_session_token as Record<string, unknown>)
      : undefined

  let jwt =
    (typeof lastActiveToken?.jwt === 'string' && lastActiveToken.jwt) ||
    (typeof createdToken?.jwt === 'string' && createdToken.jwt) ||
    (typeof body.jwt === 'string' && body.jwt) ||
    cookies.get('__session') ||
    ''

  const { mintFreshToken, getClientCookie } = createClerkTokenMinter(deps, {
    persona,
    fapiOrigin,
    targetOrigin,
    clerkAllowlist,
    sessionId,
    initialClientCookie: clientCookie,
    authHeaderToken,
    email,
    extraSecrets: [password],
    tenantId,
    persist,
  })

  let expiresAt: number
  let session: MintedPersonaSession
  if (!jwt) {
    if (!sessionId || (!clientCookie && !authHeaderToken)) {
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `Clerk sign-in succeeded (status=${statusStr || 'unknown'}) but returned no __session JWT or refreshable __client session.`,
      )
    }
    const minted = await mintFreshToken(signal)
    jwt = minted.jwt
    expiresAt = minted.expiresAt
    session = minted.session
  } else {
    const claims = decodeJwtPayload(jwt)
    const iat = claims?.iat ?? Math.floor(Date.now() / 1000)
    expiresAt = claims?.exp ? claims.exp * 1000 : Date.now() + 55_000
    const cookieHeader = `__session=${jwt}; __client_uat=${iat}`
    const scrubTokens = [jwt, clientCookie, authHeaderToken].filter(Boolean)
    session = deps.finishSession(
      persona.sessionPath,
      {
        headerType: 'cookie',
        value: cookieHeader,
        expiresAt,
        adapterUsed: 'clerk',
        scrubTokens,
      },
      persist,
    )
  }

  const refreshIntervalSec = config.refreshIntervalSec ?? deps.clerkRefreshSec
  const canRefresh = persist && Boolean(sessionId && (getClientCookie() || authHeaderToken))
  return {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'clerk',
    headerType: 'cookie',
    expiresAt,
    session,
    refreshIntervalSec: canRefresh ? refreshIntervalSec : undefined,
    refresh: canRefresh
      ? async (refreshSignal?: AbortSignal) => {
          await mintFreshToken(refreshSignal)
        }
      : undefined,
  }
}

/**
 * Interactive enterprise SSO login: Playwright-driven OIDC/OAuth2 through the persona's
 * existing origin allowlist (the `authOrigins` contract), with optional TOTP generation.
 * Every navigation/subresource is origin-guarded and DNS-pinned exactly like the form adapter.
 */
export async function oidcLoginStrategy(
  deps: PersonaAuthStrategyDeps,
  persona: ResolvedPersona,
  config: PersonaLoginConfig,
  email: string,
  password: string,
  targetOrigin: string,
  signal?: AbortSignal,
  tenantId?: string | null,
  persist = true,
): Promise<AuthenticateResult> {
  deps.killSwitch.assertAllowed(tenantId ?? null)
  if (signal?.aborted) {
    throw signal.reason instanceof Error
      ? signal.reason
      : new PersonaAuthError('AUTH_FAILED', 'OIDC login aborted.')
  }
  const ext = config as PersonaLoginConfig & {
    authOrigins?: string[]
    totpSeed?: string
    headers?: Record<string, string>
    postLoginUrl?: string
  }
  const loginUrl = config.loginUrl || targetOrigin
  const loginTarget = await deps.assertCredentialTarget(
    loginUrl,
    persona.originAllowlist,
    'OIDC login URL',
    { requireResolution: false },
  )
  // `authOrigins` are the existing allowlisted origins (target + IdP); a runtime extra list is
  // only honoured when every entry is already inside that allowlist.
  const authOrigins = [
    ...new Set([
      ...allowlistOrigins(persona.originAllowlist),
      loginTarget.url.origin,
      ...(Array.isArray(ext.authOrigins) ? ext.authOrigins : []),
    ]),
  ].filter(
    origin => origin === loginTarget.url.origin || isOriginInScope(origin, persona.originAllowlist),
  )
  const allowedOrigins = new Set<string>([...authOrigins, loginTarget.url.origin])
  const scopeForSubresources = [...persona.originAllowlist, loginTarget.url.origin]
  const totpSeed = typeof ext.totpSeed === 'string' ? ext.totpSeed : ''
  if (totpSeed && !normalizeTotpSeed(totpSeed)) {
    throw new PersonaAuthError('AUTH_FAILED', 'Persona TOTP seed is not valid base32.')
  }
  const validatedLoginUrl = loginTarget.url.toString()

  const pinnedHosts = await resolveValidatedFormHosts(
    deps,
    [
      normalizeHostname(loginTarget.url.hostname),
      normalizeHostname(new URL(targetOrigin).hostname),
      ...allowedHostnames(persona.originAllowlist),
      ...authOrigins.map(origin => {
        try {
          return normalizeHostname(new URL(origin).hostname)
        } catch {
          return ''
        }
      }),
    ],
    allowedOrigins,
  )

  let browser: PlaywrightFormBrowserLike | undefined
  let context: PlaywrightFormContext | undefined
  let page: PlaywrightFormPage | undefined
  let loopbackProxy: EgressLoopbackProxy | undefined
  let captchaRouteHit = false
  const interceptedBearer = new Set<string>()
  const wireBearers = new Map<string, Record<string, string>>()

  const captchaVisible = async (p: PlaywrightFormPage): Promise<boolean> => {
    if (captchaRouteHit) return true
    const frameUrls = p.frames?.().map(f => f.url()) ?? []
    if (frameUrls.some(u => CAPTCHA_PATTERN.test(u))) return true
    const dom = (await p.evaluate(() => {
      const selectors = [
        'iframe[src*="challenges.cloudflare.com"]',
        'iframe[src*="turnstile"]',
        'iframe[src*="recaptcha"]',
        'iframe[src*="hcaptcha"]',
        'iframe[src*="arkoselabs"]',
        'input[name="cf-turnstile-response"]',
        '.cf-turnstile',
        '.g-recaptcha',
        '.h-captcha',
        '[data-captcha-provider]',
      ]
      if (selectors.some(selector => document.querySelector(selector))) return { captcha: true }
      const text = (document.body?.innerText || '').slice(0, 4000)
      return {
        captcha: /verify you are human|complete the captcha|cloudflare security check/i.test(text),
      }
    })) as unknown as { captcha?: boolean } | boolean
    if (typeof dom === 'boolean') return dom
    return Boolean(dom && typeof dom === 'object' && dom.captcha)
  }
  const otpVisible = async (p: PlaywrightFormPage): Promise<boolean> =>
    (await p
      .locator(
        'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="verification" i], input[id*="otp" i]',
      )
      .first()
      .count()) > 0
  const submit = async (p: PlaywrightFormPage, fallbackSelector: string): Promise<void> => {
    const btn = p
      .locator(
        'button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Log in"), button:has-text("Continue"), button:has-text("Verify"), button:has-text("Next")',
      )
      .first()
    if ((await btn.count()) > 0) await btn.click({ timeout: 5_000 })
    else await p.locator(fallbackSelector).first().press?.('Enter', { timeout: 5_000 })
  }

  try {
    loopbackProxy = await deps.createFormLoopbackProxy({
      allowedOrigins,
      scopeForSubresources,
      pinnedHosts,
    })
    browser = await deps.launchBrowser(pinnedHosts)
    context = await newHardenedBrowserContext(browser, {
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: loopbackProxy.proxyConfig,
    })
    await installFormContextEgressGuards(deps, context, allowedOrigins, scopeForSubresources)
    await context.route('**/*', async route => {
      const reqUrl = route.request().url()
      const bearer = observeWireBearer(wireBearers, reqUrl, route.request().headers?.(), origin =>
        isOriginInScope(origin, persona.originAllowlist),
      )
      if (bearer) interceptedBearer.add(bearer)
      if (CAPTCHA_PATTERN.test(reqUrl)) {
        captchaRouteHit = true
        await route.abort('blockedbyclient')
        return
      }
      let parsed: URL
      try {
        parsed = new URL(reqUrl)
      } catch {
        await route.abort('blockedbyclient')
        return
      }
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        if (
          parsed.protocol === 'about:' ||
          parsed.protocol === 'data:' ||
          parsed.protocol === 'blob:'
        ) {
          if (route.fulfill)
            await route.fulfill({ status: 200, contentType: 'text/plain', body: '' })
          else await route.abort('blockedbyclient')
        } else {
          await route.abort('blockedbyclient')
        }
        return
      }
      try {
        const origin = parsed.origin
        const method = (route.request().method?.() ?? 'GET').toUpperCase()
        const resourceType = route.request().resourceType?.() ?? 'document'
        const isReadOnly = method === 'GET' || method === 'HEAD'
        const exactAllowed = allowedOrigins.has(origin)
        const inScopeSubresource =
          isReadOnly && resourceType !== 'document' && isOriginInScope(origin, scopeForSubresources)
        if (parsed.protocol === 'http:' && !exactAllowed) {
          await route.abort('blockedbyclient')
          return
        }
        if (!exactAllowed && !inScopeSubresource) {
          await route.abort('blockedbyclient')
          return
        }
        const safety = await deps.browserHostSafety(origin, scopeForSubresources)
        if (!safety.safe) {
          await route.abort('blockedbyclient')
          return
        }
        const pinned = pinnedHosts.get(normalizeHostname(parsed.hostname))
        if (pinned && !safety.addresses.some(address => pinned.includes(address))) {
          await route.abort('blockedbyclient')
          return
        }
        await route.continue()
      } catch {
        await route.abort('blockedbyclient')
      }
    })

    page = await context.newPage()
    await page.goto(validatedLoginUrl, { waitUntil: 'domcontentloaded', timeout: deps.timeoutMs })
    await page.waitForTimeout(400)

    // A script tag alone is never proof of a challenge. Only a rendered widget/challenge
    // endpoint is; and after submission, only an actual challenge failure blocks the login.
    if (await captchaVisible(page)) {
      throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(validatedLoginUrl))
    }

    const ssoSelector =
      '[data-kovo-sso], a[href*="authorize?client_id"], a[href*="/oauth2/"], a[href*="/oidc/"], button:has-text("Single sign-on"), button:has-text("SSO"), button:has-text("Sign in with"), button:has-text("Continue with")'
    const ssoButton = page.locator(ssoSelector).first()
    if ((await ssoButton.count()) > 0) {
      await ssoButton.click({ timeout: 5_000 })
      await page.waitForLoadState?.('domcontentloaded', { timeout: 5_000 }).catch(() => undefined)
      await page.waitForTimeout(600)
    }

    const emailSelector =
      'input[type="email"], input[name="identifier"], input[name*="email" i], input[name*="user" i], input[autocomplete="email"], input[autocomplete="username"]'
    const passwordSelector = 'input[type="password"]'
    const emailInput = page.locator(emailSelector).first()
    if ((await emailInput.count()) > 0) {
      await emailInput.fill(email, { timeout: 5_000 })
      await submit(page, emailSelector)
      await page.waitForTimeout(800)
    }

    let passwordInput = page.locator(passwordSelector).first()
    if ((await passwordInput.count()) > 0) {
      await passwordInput.fill(password, { timeout: 5_000 })
      await submit(page, passwordSelector)
    }

    await page.waitForTimeout(800)
    // TOTP challenge (only when the IdP actually presents a code field).
    if (await otpVisible(page)) {
      if (!totpSeed) {
        throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
      }
      const otpInput = page
        .locator(
          'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="verification" i], input[id*="otp" i]',
        )
        .first()
      await otpInput.fill(generateTotp(totpSeed), { timeout: 5_000 })
      await submit(page, 'input[autocomplete="one-time-code"], input[name*="otp" i]')
      await page.waitForTimeout(800)
    }

    await page.waitForLoadState?.('networkidle', { timeout: 5_000 }).catch(() => undefined)
    await page.waitForTimeout(500)

    // Post-submit: a challenge that actually blocked the login is terminal; otherwise proceed.
    if (await captchaVisible(page)) {
      throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(validatedLoginUrl))
    }
    if (await otpVisible(page)) {
      throw new PersonaAuthError('MFA_REQUIRED', deps.mfaAbortMessage(email))
    }
    const finalUrl = page.url()
    if (
      new URL(finalUrl).origin === loginTarget.url.origin &&
      (await page.locator(passwordSelector).first().count()) > 0
    ) {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `OIDC login on ${validatedLoginUrl} did not complete.`,
      )
    }

    const rawCookies = await context.cookies([...persona.originAllowlist])
    const cookieRecords: PersonaCookieRecord[] = []
    for (const cookie of rawCookies) {
      if (!cookie.name || !cookie.value || !cookie.domain) continue
      cookieRecords.push({
        name: cookie.name,
        value: cookie.value,
        domain: cookie.domain,
        path: cookie.path ?? '/',
        ...(cookie.httpOnly ? { httpOnly: true } : {}),
        ...(cookie.secure ? { secure: true } : {}),
        ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
        ...(typeof cookie.expires === 'number' && cookie.expires > 0
          ? { expires: Math.floor(cookie.expires * 1000) }
          : {}),
      })
    }
    const loginBearers = selectLoginWireTruthBearers(
      targetOrigin,
      wireBearers,
      await harvestStorageTokenCandidates(page),
    )
    const { storageTokens, primary: bearerToken } = loginBearers
    const headersByOrigin = new Map<string, Record<string, string>>()
    if (ext.headers && typeof ext.headers === 'object') {
      for (const origin of allowlistOrigins(persona.originAllowlist)) {
        headersByOrigin.set(origin, { ...ext.headers })
      }
    }
    const storageByOrigin = await captureStorageSnapshot(page, persona.originAllowlist)

    if (!cookieRecords.length && !bearerToken) {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `OIDC login on ${validatedLoginUrl} produced no session cookies or Bearer JWT for allowlisted origins.`,
      )
    }

    let session: MintedPersonaSession
    if (!cookieRecords.length && bearerToken) {
      const claims = decodeJwtPayload(bearerToken)
      session = {
        headerType: 'bearer',
        value: bearerToken,
        adapterUsed: 'form',
        ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
        scrubTokens: [bearerToken, ...storageTokens, ...interceptedBearer],
      }
    } else {
      bindWireTruthBearers(headersByOrigin, loginBearers.byOrigin, origin =>
        isOriginInScope(origin, persona.originAllowlist),
      )
      const imported = buildImportedBundle({
        cookies: cookieRecords,
        headersByOrigin,
        storageByOrigin,
        allowlist: persona.originAllowlist,
        fallbackOrigin: loginTarget.url.origin,
      })
      session = { ...imported.session, adapterUsed: 'form' }
      if (bearerToken)
        session.scrubTokens = [
          ...new Set([
            ...(session.scrubTokens ?? []),
            bearerToken,
            ...storageTokens,
            ...interceptedBearer,
          ]),
        ]
    }
    deps.finishSession(persona.sessionPath, session, persist)
    const claims = session.headerType === 'bearer' ? decodeJwtPayload(session.value) : null
    return {
      personaId: persona.id,
      handle: persona.handle,
      adapterUsed: 'form',
      headerType: session.headerType,
      ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
      session,
    }
  } finally {
    await page?.close().catch(() => undefined)
    await context?.close().catch(() => undefined)
    await browser?.close().catch(() => undefined)
    await loopbackProxy?.close().catch(() => undefined)
  }
}
