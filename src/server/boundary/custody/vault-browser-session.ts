import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import type {
  BrowserStorageBundle,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
} from './vault-types.ts'
import {
  cleanHostDomain,
  cookieNamePattern,
  MAX_COOKIE_VALUE,
  MAX_STORAGE_VALUE,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCookieRecord,
  type PersonaOriginAttachment,
  type PersonaStorageSnapshot,
  sanitizeHeaders,
  sanitizeHeadersByOrigin,
} from './vault-bundle.ts'
import {
  maxScrubHistoryEntries,
  readVerifiedSecretFile,
  readVerifiedSessionFile,
} from './vault-credential-files.ts'
import {
  bundleSecrets,
  createSecretNeedleBuilder,
  looksLikeCookieHeaderString,
} from './vault-secret-needles.ts'

const MAX_STORAGE_STATE_COOKIES = 256
const MAX_STORAGE_STATE_ORIGINS = 64
const MAX_STORAGE_STATE_ITEMS_PER_ORIGIN = 256

/** Validate and sanitize an untrusted Playwright `storageState` object. */
export function normalizePlaywrightStorageState(input: unknown): PlaywrightStorageState {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('storageState must be a JSON object with cookies and/or origins.')
  }
  const rec = input as { cookies?: unknown; origins?: unknown }
  if (!Array.isArray(rec.cookies) && !Array.isArray(rec.origins)) {
    throw new Error('storageState must contain a "cookies" or "origins" array.')
  }

  const cookies: PlaywrightStorageCookie[] = []
  const seenCookies = new Set<string>()
  if (Array.isArray(rec.cookies)) {
    for (const raw of rec.cookies.slice(0, MAX_STORAGE_STATE_COOKIES)) {
      if (!raw || typeof raw !== 'object') continue
      const c = raw as Record<string, unknown>
      if (typeof c.name !== 'string' || !cookieNamePattern.test(c.name)) continue
      if (
        typeof c.value !== 'string' ||
        c.value.length > MAX_COOKIE_VALUE ||
        /[\r\n\0]/.test(c.value)
      )
        continue
      if (typeof c.domain !== 'string') continue
      const rawDomain = c.domain.trim()
      const cleanDomain = cleanHostDomain(rawDomain)
      if (!cleanDomain) continue
      const preservedDomain = rawDomain.startsWith('.') ? `.${cleanDomain}` : cleanDomain
      const path =
        typeof c.path === 'string' && c.path.startsWith('/') && !/[\r\n;]/.test(c.path)
          ? c.path.slice(0, 256)
          : '/'
      const key = `${c.name}\0${preservedDomain}\0${path}`
      if (seenCookies.has(key)) continue
      seenCookies.add(key)
      const expires =
        typeof c.expires === 'number' && Number.isFinite(c.expires)
          ? c.expires > 1e12
            ? Math.floor(c.expires / 1000)
            : c.expires
          : -1
      const sameSite: 'Strict' | 'Lax' | 'None' =
        c.sameSite === 'Strict' || c.sameSite === 'Lax' || c.sameSite === 'None'
          ? c.sameSite
          : 'Lax'
      cookies.push({
        name: c.name,
        value: c.value,
        domain: preservedDomain,
        path,
        expires,
        httpOnly: c.httpOnly === true,
        secure: c.secure === true,
        sameSite,
      })
    }
  }

  const origins: PlaywrightStorageOrigin[] = []
  const seenOrigins = new Set<string>()
  if (Array.isArray(rec.origins)) {
    for (const rawOrigin of rec.origins.slice(0, MAX_STORAGE_STATE_ORIGINS)) {
      if (!rawOrigin || typeof rawOrigin !== 'object') continue
      const o = rawOrigin as { origin?: unknown; localStorage?: unknown }
      if (typeof o.origin !== 'string') continue
      let origin: string
      try {
        const parsed = new URL(o.origin)
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue
        origin = parsed.origin
      } catch {
        continue
      }
      if (seenOrigins.has(origin)) continue
      seenOrigins.add(origin)
      const localStorage: Array<{ name: string; value: string }> = []
      if (Array.isArray(o.localStorage)) {
        for (const item of o.localStorage.slice(0, MAX_STORAGE_STATE_ITEMS_PER_ORIGIN)) {
          if (!item || typeof item !== 'object') continue
          const pair = item as { name?: unknown; value?: unknown }
          if (typeof pair.name !== 'string' || !pair.name || pair.name.length > 256) continue
          if (typeof pair.value !== 'string' || pair.value.length > MAX_STORAGE_VALUE) continue
          localStorage.push({ name: pair.name, value: pair.value })
        }
      }
      origins.push({ origin, localStorage })
    }
  }

  return { cookies, origins }
}

/**
 * Normalize either a raw Playwright `storageState` JSON object or a wrapped `BrowserStorageBundle`.
 */
export function normalizeBrowserStorageBundle(
  input: unknown,
  fallbackTargetOrigin?: string,
  extraObservedHeaders?: Record<string, string>,
): BrowserStorageBundle {
  let rawObj: unknown = input
  if (typeof input === 'string') {
    try {
      rawObj = JSON.parse(input)
    } catch {
      throw new Error('Browser session storageState must be valid JSON.')
    }
  }
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    throw new Error('Browser session bundle must be a JSON object.')
  }
  const rec = rawObj as Record<string, unknown>
  const isWrapped =
    rec.kind === 'browser_session' && rec.storageState && typeof rec.storageState === 'object'
  const storageState = normalizePlaywrightStorageState(isWrapped ? rec.storageState : rec)
  const rawTarget =
    typeof rec.targetOrigin === 'string' && rec.targetOrigin.trim()
      ? rec.targetOrigin.trim()
      : (fallbackTargetOrigin?.trim() ?? '')
  let targetOrigin = ''
  if (rawTarget) {
    try {
      const parsed = new URL(rawTarget)
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') targetOrigin = parsed.origin
    } catch {
      // Fall back to first origin below.
    }
  }
  if (!targetOrigin && storageState.origins[0]?.origin) {
    targetOrigin = storageState.origins[0].origin
  }
  if (!targetOrigin) {
    throw new Error('Browser session bundle requires a valid HTTP(S) targetOrigin.')
  }
  const mergedHeaders = sanitizeHeaders({
    ...(isWrapped && rec.observedHeaders && typeof rec.observedHeaders === 'object'
      ? (rec.observedHeaders as Record<string, unknown>)
      : {}),
    ...(extraObservedHeaders ?? {}),
  })
  const observedHeadersByOrigin = isWrapped
    ? sanitizeHeadersByOrigin(rec.observedHeadersByOrigin)
    : {}
  return {
    v: 1,
    kind: 'browser_session',
    targetOrigin,
    capturedAt:
      typeof rec.capturedAt === 'number' && Number.isFinite(rec.capturedAt)
        ? Math.floor(rec.capturedAt)
        : Date.now(),
    storageState,
    ...(Object.keys(mergedHeaders).length ? { observedHeaders: mergedHeaders } : {}),
    ...(Object.keys(observedHeadersByOrigin).length ? { observedHeadersByOrigin } : {}),
  }
}

/** Collect sensitive auth/session tokens, cookies, and headers inside a `BrowserStorageBundle` for redaction. */
export function extractBrowserBundleSecrets(bundle: BrowserStorageBundle): string[] {
  const builder = createSecretNeedleBuilder()
  builder.addBrowserBundle('[browser_bundle]', bundle, 'heuristic_derived')
  return builder.values()
}

export function readBrowserSessionCredentialFile(path: string): {
  bundle: BrowserStorageBundle
  mtimeMs: number
  ino: number
} {
  const { secret: raw, mtimeMs, ino } = readVerifiedSecretFile(path)
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error('Persona browser session credential file is corrupted.')
  }
  const bundle = normalizeBrowserStorageBundle(parsed)
  return { bundle, mtimeMs, ino }
}

/** Atomically persist a `BrowserStorageBundle` to the persona's mode-0600 credential file. */
export function writeBrowserSessionCredentialFile(
  path: string,
  bundle: BrowserStorageBundle,
): BrowserStorageBundle {
  const normalized = normalizeBrowserStorageBundle(bundle)
  const dir = dirname(path)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  const tmpPath = `${path}.${randomUUID()}.tmp`
  try {
    writeFileSync(tmpPath, JSON.stringify(normalized), { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, path)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
  return normalized
}

function decodeJwtExpiryMs(jwt: string): number | undefined {
  try {
    const parts = jwt.split('.')
    if (parts.length < 2) return undefined
    const b64 = parts[1]!.replace(/-/g, '+').replace(/_/g, '/')
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
    const parsed = JSON.parse(Buffer.from(b64 + pad, 'base64').toString('utf8')) as {
      exp?: unknown
    }
    if (typeof parsed.exp === 'number' && Number.isFinite(parsed.exp) && parsed.exp > 0) {
      return Math.floor(parsed.exp * 1000)
    }
  } catch {
    // Non-JWT token
  }
  return undefined
}

function cookieMatchesOriginHost(cookieDomain: string, host: string): boolean {
  const cleanCookie = cookieDomain.replace(/^\.+/, '').toLowerCase()
  const cleanHost = host.toLowerCase()
  return Boolean(
    cleanCookie && (cleanHost === cleanCookie || cleanHost.endsWith(`.${cleanCookie}`)),
  )
}

/**
 * Project a universal `BrowserStorageBundle` into a `MintedPersonaSession` scoped to
 * `originAllowlist` (combining cookies, observed Authorization/auth headers, and localStorage).
 */
export function buildSessionFromBrowserBundle(
  bundle: BrowserStorageBundle,
  originAllowlist: readonly string[],
  extraScrubTokens: readonly string[] = [],
): MintedPersonaSession {
  const allowedOrigins: Array<{ origin: string; url: URL }> = []
  for (const entry of originAllowlist) {
    try {
      const parsed = new URL(entry)
      allowedOrigins.push({ origin: parsed.origin, url: parsed })
    } catch {
      // Ignore malformed entries.
    }
  }

  const nowMs = Date.now()
  const scopedCookies: PersonaCookieRecord[] = []
  for (const c of bundle.storageState.cookies) {
    if (!c.name || !c.value) continue
    const expiresMs =
      typeof c.expires === 'number' && c.expires > 0
        ? c.expires < 1e12
          ? Math.floor(c.expires * 1000)
          : Math.floor(c.expires)
        : undefined
    if (expiresMs && expiresMs < nowMs) continue
    const matchesAny = allowedOrigins.some(({ url }) =>
      cookieMatchesOriginHost(c.domain, url.hostname),
    )
    if (!matchesAny) continue
    scopedCookies.push({
      name: c.name,
      value: c.value,
      domain: c.domain.replace(/^\.+/, '').toLowerCase(),
      path: c.path || '/',
      ...(c.httpOnly ? { httpOnly: true } : {}),
      ...(c.secure ? { secure: true } : {}),
      ...(c.sameSite ? { sameSite: c.sameSite } : {}),
      ...(expiresMs ? { expires: expiresMs } : {}),
    })
  }

  const storageByOrigin: Record<string, PersonaStorageSnapshot> = {}
  const storageOrigins: string[] = []
  for (const originEntry of bundle.storageState.origins) {
    if (!allowedOrigins.some(a => a.origin === originEntry.origin)) continue
    if (!originEntry.localStorage.length) continue
    const perOriginLocal: Record<string, string> = {
      ...(storageByOrigin[originEntry.origin]?.localStorage ?? {}),
    }
    for (const pair of originEntry.localStorage) {
      perOriginLocal[pair.name] = pair.value
    }
    if (Object.keys(perOriginLocal).length) {
      storageByOrigin[originEntry.origin] = { localStorage: perOriginLocal }
      if (!storageOrigins.includes(originEntry.origin)) storageOrigins.push(originEntry.origin)
    }
  }

  const observedHeaders = sanitizeHeaders(bundle.observedHeaders ?? {})
  const observedHeadersByOrigin = sanitizeHeadersByOrigin(bundle.observedHeadersByOrigin)
  const hasPerOriginHeaders = Object.keys(observedHeadersByOrigin).length > 0
  const primaryOrigin =
    allowedOrigins.find(a => a.origin === bundle.targetOrigin) ?? allowedOrigins[0]
  const primaryOriginHeaders = primaryOrigin
    ? (observedHeadersByOrigin[primaryOrigin.origin] ??
      (Object.keys(observedHeaders).length ? observedHeaders : undefined))
    : Object.keys(observedHeaders).length
      ? observedHeaders
      : undefined
  const effectiveTopHeaders =
    primaryOriginHeaders ?? Object.values(observedHeadersByOrigin)[0] ?? {}
  const authHeaderEntry = Object.entries(effectiveTopHeaders).find(
    ([k]) => k.toLowerCase() === 'authorization',
  )
  const bearerMatch = authHeaderEntry ? /^Bearer\s+(\S+)$/i.exec(authHeaderEntry[1].trim()) : null
  const bearerToken = bearerMatch?.[1]?.trim() || null

  const attachments: PersonaOriginAttachment[] = allowedOrigins.map(({ origin }) => {
    const originHeaders =
      observedHeadersByOrigin[origin] ??
      (!hasPerOriginHeaders && Object.keys(observedHeaders).length ? observedHeaders : undefined)
    return {
      origin,
      ...(originHeaders && Object.keys(originHeaders).length
        ? { headers: { ...originHeaders } }
        : {}),
      ...(storageOrigins.includes(origin) ? { storage: 'both' as const } : {}),
    }
  })

  const hasStorage = storageOrigins.length > 0
  const hasAnyHeaders = Object.keys(observedHeaders).length > 0 || hasPerOriginHeaders
  if (!scopedCookies.length && !hasAnyHeaders && !hasStorage) {
    throw new Error(
      'Browser session contains no usable cookies, auth headers, or localStorage for the allowed origins.',
    )
  }

  const primaryCookies = primaryOrigin
    ? scopedCookies.filter(c => cookieMatchesOriginHost(c.domain, primaryOrigin.url.hostname))
    : scopedCookies
  const cookieHeader = (primaryCookies.length ? primaryCookies : scopedCookies)
    .map(c => `${c.name}=${c.value}`)
    .join('; ')

  const primaryStorage = primaryOrigin ? storageByOrigin[primaryOrigin.origin] : undefined
  const fallbackStorage =
    primaryStorage ?? (storageOrigins[0] ? storageByOrigin[storageOrigins[0]] : undefined)

  const personaBundle = normalizePersonaBundle({
    cookies: scopedCookies,
    ...(!hasPerOriginHeaders && Object.keys(observedHeaders).length
      ? { headers: observedHeaders }
      : {}),
    ...(hasStorage
      ? {
          ...(fallbackStorage ? { storage: fallbackStorage } : {}),
          storageOrigins,
          storageByOrigin,
        }
      : {}),
    attachments,
  })

  // Estimate earliest expiry from observed Bearer JWT or JWT-shaped cookies
  let expiresAt: number | undefined
  if (bearerToken) {
    expiresAt = decodeJwtExpiryMs(bearerToken)
  }
  for (const c of scopedCookies) {
    if (c.value.startsWith('eyJ')) {
      const jwtExp = decodeJwtExpiryMs(c.value)
      if (jwtExp && (!expiresAt || jwtExp < expiresAt)) expiresAt = jwtExp
    } else if (c.expires && c.expires > nowMs && (!expiresAt || c.expires < expiresAt)) {
      expiresAt = c.expires
    }
  }

  const headerType: 'cookie' | 'bearer' | 'header' = bearerToken
    ? 'bearer'
    : cookieHeader
      ? 'cookie'
      : 'header'
  const firstCustomHeader = Object.entries(effectiveTopHeaders)[0]
  const value = bearerToken
    ? bearerToken
    : cookieHeader || firstCustomHeader?.[1] || 'browser-session-state'
  const headerName =
    headerType === 'header' ? (firstCustomHeader?.[0] ?? 'Authorization') : undefined

  const scrubTokens = [
    ...new Set([
      ...extractBrowserBundleSecrets(bundle),
      ...bundleSecrets(personaBundle),
      ...extraScrubTokens.filter(Boolean),
    ]),
  ]

  return {
    headerType,
    ...(headerName ? { headerName } : {}),
    value,
    ...(expiresAt ? { expiresAt } : {}),
    adapterUsed: 'browser_session',
    scrubTokens,
    ...(personaBundle ? { bundle: personaBundle } : {}),
  }
}

export function writePersonaSessionFile(
  sessionPath: string,
  session: MintedPersonaSession,
): MintedPersonaSession {
  const dir = dirname(sessionPath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)

  // Preserve historical minted session values & extra scrub tokens (e.g. __client, prior JWTs)
  // so personaSecrets() always scrubs every prior & current token after rotation.
  const builder = createSecretNeedleBuilder()
  const addToken = (tok: string | undefined, treatAsCookieHeader = false) => {
    if (!tok) return
    if (treatAsCookieHeader || looksLikeCookieHeaderString(tok)) {
      builder.addCookieHeader('[session]', tok, 'heuristic_derived')
      return
    }
    builder.addRaw('[session]', tok, 'heuristic_derived')
  }

  try {
    const existing = readVerifiedSessionFile(sessionPath)
    if (existing) {
      addToken(existing.session.value, existing.session.headerType === 'cookie')
      for (const tok of existing.session.scrubTokens ?? []) addToken(tok)
    }
  } catch {
    // Ignore missing/unparseable prior session file.
  }

  addToken(session.value, session.headerType === 'cookie')
  for (const tok of session.scrubTokens ?? []) addToken(tok)
  const bundle = normalizePersonaBundle(session.bundle)
  builder.addBundle('[session]', bundle, 'heuristic_derived')
  const mergedScrub = builder.values()

  const payload: MintedPersonaSession = {
    headerType: session.headerType,
    ...(session.headerName ? { headerName: session.headerName } : {}),
    value: session.value,
    ...(session.expiresAt !== undefined ? { expiresAt: session.expiresAt } : {}),
    adapterUsed: session.adapterUsed,
    scrubTokens: mergedScrub.slice(-maxScrubHistoryEntries),
    ...(bundle ? { bundle } : {}),
    updatedAt: Date.now(),
  }

  const tmpPath = `${sessionPath}.${randomUUID()}.tmp`
  try {
    writeFileSync(tmpPath, JSON.stringify(payload), { mode: 0o600, flag: 'wx' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, sessionPath)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
  return payload
}
