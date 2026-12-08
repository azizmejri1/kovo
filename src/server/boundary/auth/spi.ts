/**
 * `AuthAdapter` SPI (Wave 1 W1-A, `boundary/auth`, seam `auth` in `scripts/layer-map.json`).
 *
 * `PersonaAuthManager.authenticatePersona` resolves a strategy id (explicit `loginConfig.adapter`,
 * `auto` detection, or `browser_session`) and dispatches through an `AuthAdapterRegistry`
 * (`./registry.ts`). Each adapter lives in `./adapters/<id>.ts`; adding one is an adapter file + a
 * test + <= 2 registry lines.
 *
 * Adapters receive a per-call `AuthAdapterContext`:
 *   - `host`    — the manager's built-in strategy primitives (kill-switch gated, DNS-pinned,
 *                 credential-scrubbing); built-in adapters delegate here.
 *   - `egress`  — `EgressBoundary` for adapters that need their own target transport.
 *   - `custody` — `CustodyVault` for persona/credential custody and origin scope admission.
 *   - `scope`   — `ScopeEvaluator` for origin/request scope decisions.
 * Adapters never import storage/orchestration modules (boundary layer: shared/core/boundary only).
 */
import type { PersonaLoginConfig } from '../../../domain.ts'
import type { ScopeEvaluator } from '../../core/scope/spi.ts'
import type { CustodyVault } from '../custody/spi.ts'
import type { BrowserSessionLoginConfig, ResolvedPersona } from '../custody/vault.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import type { AuthenticateResult } from './persona-auth.ts'

/** Email+password (or Clerk `__client` cookie) login request for a credential strategy. */
export interface CredentialAuthRequest {
  readonly kind: 'credential'
  readonly persona: ResolvedPersona
  readonly config: PersonaLoginConfig
  readonly email: string
  readonly password: string
  readonly targetOrigin: string
  readonly signal?: AbortSignal | undefined
  readonly tenantId: string | null
  readonly persist: boolean
  /** Clerk Frontend API origin discovered by `auto` detection (`null` when not detected). */
  readonly detectedClerkFapiOrigin: string | null
  /** Supabase origin/anon key discovered by `auto` detection. */
  readonly detectedSupabase?: { origin: string | null; apiKey: string | null } | undefined
}

/** Captured browser-session refresh request (`loginConfig.adapter === 'browser_session'`). */
export interface BrowserSessionAuthRequest {
  readonly kind: 'browser_session'
  readonly persona: ResolvedPersona
  readonly config: BrowserSessionLoginConfig
  /** Default target origin (`persona.originAllowlist[0]`); adapters may prefer a configured verify origin. */
  readonly defaultTargetOrigin: string
  readonly signal?: AbortSignal | undefined
  readonly tenantId: string | null
  readonly runId?: string | undefined
  readonly persist: boolean
}

/** Built-in strategy primitives implemented by `PersonaAuthManager` (bound per call). */
export interface AuthStrategyHost {
  authenticateForm(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateJson(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateOidc(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateClerk(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateClerkClientCookie(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateSupabase(request: CredentialAuthRequest): Promise<AuthenticateResult>
  authenticateBrowserSession(request: BrowserSessionAuthRequest, targetOrigin: string): Promise<AuthenticateResult>
}

export interface AuthAdapterContext {
  readonly host: AuthStrategyHost
  readonly egress: EgressBoundary
  readonly custody: CustodyVault
  readonly scope: ScopeEvaluator
}

interface AuthAdapterBase {
  /** Strategy id matched against the resolved `loginConfig.adapter` (or `browser_session`). */
  readonly id: string
  /** One-line human description (diagnostics / settings UI). */
  readonly description: string
}

export interface CredentialAuthAdapter extends AuthAdapterBase {
  readonly requestKind: 'credential'
  authenticate(request: CredentialAuthRequest, context: AuthAdapterContext): Promise<AuthenticateResult>
}

export interface BrowserSessionAuthAdapter extends AuthAdapterBase {
  readonly requestKind: 'browser_session'
  authenticate(request: BrowserSessionAuthRequest, context: AuthAdapterContext): Promise<AuthenticateResult>
}

export type AuthAdapter = CredentialAuthAdapter | BrowserSessionAuthAdapter

/** Immutable strategy-id -> adapter registry. */
export interface AuthAdapterRegistry {
  get(id: string): AuthAdapter | undefined
  has(id: string): boolean
  /** Registered strategy ids in registration order. */
  ids(): string[]
  /** New registry with `adapter` added (throws when its id is already registered). */
  with(adapter: AuthAdapter): AuthAdapterRegistry
}
