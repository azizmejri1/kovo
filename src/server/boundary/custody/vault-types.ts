import type { PersonaAuthKind, PersonaLoginConfig, PersonaPrivilege } from '../../../domain.ts'
import type { MintedPersonaSession } from './vault-bundle.ts'

export interface LoginCredentialFilePayload {
  v: 1
  email: string
  password: string
}

/** Playwright `context.storageState()` cookie shape. */
export interface PlaywrightStorageCookie {
  name: string
  value: string
  domain: string
  path: string
  expires: number
  httpOnly: boolean
  secure: boolean
  sameSite: 'Strict' | 'Lax' | 'None'
}

/** Playwright `context.storageState()` per-origin localStorage shape. */
export interface PlaywrightStorageOrigin {
  origin: string
  localStorage: Array<{ name: string; value: string }>
}

/** Full Playwright `storageState` JSON payload (cookies across app + IdP domains + localStorage). */
export interface PlaywrightStorageState {
  cookies: PlaywrightStorageCookie[]
  origins: PlaywrightStorageOrigin[]
}

/**
 * Storable universal browser session bundle persisted ONLY in the persona's mode-0600
 * credential file on disk (never in SQLite or PublicPersona).
 */
export interface BrowserStorageBundle {
  v: 1
  kind: 'browser_session'
  targetOrigin: string
  capturedAt: number
  storageState: PlaywrightStorageState
  /** Optional Authorization / custom auth headers observed on target-origin requests. */
  observedHeaders?: Record<string, string>
  /** Q4: Optional per-origin observed auth headers when captured across sibling origins. */
  observedHeadersByOrigin?: Record<string, Record<string, string>>
}

export type BrowserSessionLoginConfig = Omit<PersonaLoginConfig, 'adapter'> & {
  adapter: 'browser_session'
  /** Optional path on targetOrigin visited during headless storageState auto-refresh (default '/'). */
  verifyPath?: string
}

export function isBrowserSessionConfig(
  config: { adapter?: string } | null | undefined,
): config is BrowserSessionLoginConfig {
  return Boolean(config && config.adapter === 'browser_session')
}

export interface ResolvedPersona {
  id: string
  handle: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  authKind: PersonaAuthKind
  headerName: string | null
  loginConfig?: PersonaLoginConfig | null
  credentialId?: string
  secret: string
  canaryMarkers: string[]
  secretPath?: string
  secretMtimeMs?: number
  secretIno?: number
  secretHistory?: string[]
  sessionPath?: string | undefined
  sessionMtimeMs?: number | undefined
  sessionIno?: number | undefined
  session?: MintedPersonaSession | null
  /** Operator-supplied extra headers sent alongside a static persona's primary credential (0600 `.headers` sidecar). */
  extraHeaders?: Record<string, string>
}
