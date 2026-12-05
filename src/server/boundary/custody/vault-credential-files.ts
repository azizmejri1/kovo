import { accessSync, constants, readFileSync, statSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { staticPersonaFrame } from './persona-extra-headers.ts'
import type { LoginCredentialFilePayload, ResolvedPersona } from './vault-types.ts'
import {
  frameForSessionOrigin,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCredentialFrame,
  type PersonaStorageSnapshot,
  storageHydrationScript,
} from './vault-bundle.ts'

export const maxScrubHistoryEntries = 64

export function readVerifiedSecretFile(path: string): {
  secret: string
  mtimeMs: number
  ino: number
} {
  const stat = statSync(path)
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona credential must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) throw new Error('Persona credential is unavailable.')
  accessSync(path, constants.R_OK)
  const secret = readFileSync(path, 'utf8').replace(/[\r\n]+$/, '')
  if (!secret) throw new Error('Persona credential is unavailable.')
  return { secret, mtimeMs: stat.mtimeMs, ino: stat.ino }
}

export function readVerifiedSessionFile(
  path: string,
): { session: MintedPersonaSession; mtimeMs: number; ino: number } | null {
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona session file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return null
  accessSync(path, constants.R_OK)
  const raw = readFileSync(path, 'utf8').trim()
  if (!raw) return null
  const parsed = JSON.parse(raw) as Partial<MintedPersonaSession>
  if (
    (parsed.headerType !== 'cookie' &&
      parsed.headerType !== 'bearer' &&
      parsed.headerType !== 'header') ||
    typeof parsed.value !== 'string' ||
    !parsed.value
  ) {
    return null
  }
  const bundle = normalizePersonaBundle(parsed.bundle)
  const session: MintedPersonaSession = {
    headerType: parsed.headerType,
    headerName:
      typeof parsed.headerName === 'string' && parsed.headerName ? parsed.headerName : undefined,
    value: parsed.value,
    expiresAt: typeof parsed.expiresAt === 'number' ? parsed.expiresAt : undefined,
    adapterUsed: typeof parsed.adapterUsed === 'string' ? parsed.adapterUsed : 'login',
    scrubTokens: Array.isArray(parsed.scrubTokens)
      ? parsed.scrubTokens.filter((v): v is string => typeof v === 'string' && v.length > 0)
      : undefined,
    ...(bundle ? { bundle } : {}),
    updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : undefined,
  }
  return { session, mtimeMs: stat.mtimeMs, ino: stat.ino }
}

/**
 * Normalize a user-pasted Clerk `__client` cookie value.
 * Accepts a raw token string, `__client=<value>` (with optional attributes),
 * or a full `Cookie:` / `Set-Cookie:` header containing `__client=<value>`.
 */
export function normalizeClerkClientCookie(raw: string): string {
  let text = raw.trim()
  if (!text) return ''
  text = text.replace(/^(?:set-)?cookie\s*:\s*/i, '').trim()
  if (!text) return ''

  const parts = text.split(';')
  for (const part of parts) {
    const trimmed = part.trim()
    const match = /^__client\s*=\s*(.+)$/i.exec(trimmed)
    if (match) {
      let val = match[1].trim()
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1).trim()
      }
      if (!val || /[\r\n\0\s]/.test(val)) return ''
      return val
    }
  }

  // Multi-cookie header without a __client entry is not a valid __client token.
  if (text.includes(';')) return ''
  if (
    (text.startsWith('"') && text.endsWith('"')) ||
    (text.startsWith("'") && text.endsWith("'"))
  ) {
    text = text.slice(1, -1).trim()
  }
  if (!text || /[\r\n\0\s]/.test(text)) return ''
  // Reject another single named cookie (e.g. `__session=abc`), while still allowing base64 `=` padding.
  if (text.includes('=') && !/^[A-Za-z0-9+/_.-]+={1,2}$/.test(text)) return ''
  return text
}

export function readLoginCredentialFile(
  path: string,
  options: { allowEmptyEmail?: boolean } = {},
): {
  email: string
  password: string
  mtimeMs: number
  ino: number
} {
  const { secret: raw, mtimeMs, ino } = readVerifiedSecretFile(path)
  let parsed: Partial<LoginCredentialFilePayload>
  try {
    parsed = JSON.parse(raw) as Partial<LoginCredentialFilePayload>
  } catch {
    throw new Error('Persona login credential file is corrupted.')
  }
  if (
    typeof parsed.email !== 'string' ||
    (!options.allowEmptyEmail && !parsed.email) ||
    typeof parsed.password !== 'string' ||
    !parsed.password
  ) {
    throw new Error(
      options.allowEmptyEmail
        ? 'Persona login credential file is missing credential secret.'
        : 'Persona login credential file is missing email or password.',
    )
  }
  return { email: parsed.email, password: parsed.password, mtimeMs, ino }
}

function appendHistory(persona: ResolvedPersona, values: readonly (string | undefined)[]) {
  const history = persona.secretHistory ?? (persona.secret ? [persona.secret] : [])
  for (const val of values) {
    if (val && !history.includes(val)) history.push(val)
  }
  persona.secretHistory = history
}

export function refreshPersonaSecret(persona: ResolvedPersona): string {
  if (persona.authKind === 'login') {
    refreshPersonaSession(persona)
    return persona.secret
  }
  if (!persona.secretPath) return persona.secret
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(persona.secretPath)
  } catch {
    return persona.secret
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona credential must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return persona.secret
  if (stat.mtimeMs !== persona.secretMtimeMs || stat.ino !== persona.secretIno) {
    accessSync(persona.secretPath, constants.R_OK)
    const fresh = readFileSync(persona.secretPath, 'utf8').replace(/[\r\n]+$/, '')
    if (fresh) {
      appendHistory(persona, [persona.secret, fresh])
      persona.secret = fresh
      persona.secretMtimeMs = stat.mtimeMs
      persona.secretIno = stat.ino
    }
  }
  return persona.secret
}

export function refreshPersonaSession(persona: ResolvedPersona): MintedPersonaSession | null {
  if (persona.authKind !== 'login') return null
  if (!persona.sessionPath) return persona.session ?? null
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(persona.sessionPath)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return persona.session ?? null
    throw err
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona session file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return persona.session ?? null
  if (
    stat.mtimeMs !== persona.sessionMtimeMs ||
    stat.ino !== persona.sessionIno ||
    !persona.session
  ) {
    const read = readVerifiedSessionFile(persona.sessionPath)
    if (read) {
      appendHistory(persona, [
        persona.session?.value,
        ...(persona.session?.scrubTokens ?? []),
        read.session.value,
        ...(read.session.scrubTokens ?? []),
      ])
      persona.session = read.session
      persona.sessionMtimeMs = read.mtimeMs
      persona.sessionIno = read.ino
    }
  }
  return persona.session ?? null
}

/**
 * Remove local 0600 persona credential & minted session files for one or more credential IDs.
 * Intended to run after a project-deletion transaction commits so credential files are never
 * orphaned on disk and a rolled-back transaction never loses credentials.
 */
export function deletePersonaCredentialFiles(
  dataDirectory: string,
  credentialIds: readonly string[],
): number {
  let removed = 0
  const credDir = join(dataDirectory, 'credentials')
  for (const credentialId of credentialIds) {
    if (!credentialId || credentialId.includes('..') || /[\\/\0]/.test(credentialId)) continue
    const basePath = join(credDir, credentialId)
    for (const candidate of [basePath, `${basePath}.session`, `${basePath}.headers`]) {
      try {
        unlinkSync(candidate)
        removed += 1
      } catch {
        // Already absent or unreadable; best-effort cleanup.
      }
    }
  }
  return removed
}

export function buildPersonaHeader(
  persona: ResolvedPersona,
  origin: string,
): Record<string, string> | null {
  if (!persona.originAllowlist.includes(origin)) return null
  let frame: PersonaCredentialFrame | null = null
  if (persona.authKind === 'login') {
    frame = frameForSessionOrigin(
      refreshPersonaSession(persona),
      persona.originAllowlist,
      origin,
      persona.headerName,
    )
  } else {
    frame = staticPersonaFrame(persona, refreshPersonaSecret(persona))
  }
  if (!frame || !Object.keys(frame.headers).length) return null
  return frame.headers
}

/**
 * Browser-facing attachment for one origin: Playwright-compatible cookie records (with
 * `httpOnly`/`secure`/`sameSite` preserved), request headers for API calls, and the storage
 * snapshot to hydrate via `storageHydrationScript()`. Returns null outside the allowlist.
 */
export interface PersonaBrowserAttachment {
  origin: string
  headers: Record<string, string>
  cookies: Array<{
    name: string
    value: string
    domain: string
    path: string
    httpOnly: boolean
    secure: boolean
    sameSite?: 'Strict' | 'Lax' | 'None'
    expires?: number
  }>
  storage: PersonaStorageSnapshot | null
  initScript: string | null
}

export function buildPersonaBrowserAttachment(
  persona: ResolvedPersona,
  origin: string,
): PersonaBrowserAttachment | null {
  if (!persona.originAllowlist.includes(origin)) return null
  let frame: PersonaCredentialFrame | null
  if (persona.authKind === 'login') {
    frame = frameForSessionOrigin(
      refreshPersonaSession(persona),
      persona.originAllowlist,
      origin,
      persona.headerName,
    )
  } else {
    frame = staticPersonaFrame(persona, refreshPersonaSecret(persona))
  }
  if (!frame) return null
  let secureByOrigin = true
  try {
    secureByOrigin = new URL(origin).protocol === 'https:'
  } catch {
    secureByOrigin = true
  }
  return {
    origin,
    headers: frame.headers,
    cookies: frame.cookies.map(cookie => ({
      name: cookie.name,
      value: cookie.value,
      domain: cookie.domain,
      path: cookie.path,
      httpOnly: cookie.httpOnly === true,
      secure: cookie.secure === true || secureByOrigin,
      ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
      ...(cookie.expires ? { expires: cookie.expires } : {}),
    })),
    storage: frame.storage,
    initScript: storageHydrationScript(frame.storage),
  }
}
