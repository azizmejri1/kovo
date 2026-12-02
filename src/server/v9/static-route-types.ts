/**
 * Shared record types for the WB-1 static route matrix (`static-route-matrix.ts`) and its extractors
 * (`static-route-js.ts`, `static-route-polyglot.ts`). Types only; no runtime code.
 */
import type { SiblingGuardAnomaly } from './sibling-guard-diff.ts'

export type StaticRouteKind =
  | 'http_route' | 'nextjs_route_handler' | 'nextjs_server_action' | 'cms_collection' | 'graphql_endpoint' | 'webhook_handler' | 'agent_skill'

export type StaticSinkTag =
  | 'external_fetch_or_paid_api' | 'db_query_or_orm' | 'signed_url_mint' | 'stripe_or_billing' | 'email_send' | 'oauth_redirect'
  | 'shell_or_sandbox_exec' | 'file_write' | 'cookie_set' | 'html_or_eval' | 'proxy_trust_config'

/** Functional role of a guard / auth call (classified from its identifier, never from prose). */
export type GuardRole = 'auth' | 'admin' | 'gateway' | 'rate_limit' | 'webhook_signature' | 'csrf' | 'upload'

/** `header_presence_only`: the guard body reads a header/cookie but never calls a validator (verify/compare/session/DB/remote). */
export type GuardStrength = 'validated' | 'header_presence_only' | 'opaque'

export type GuardScope = 'mount' | 'router' | 'route' | 'decorator' | 'next_middleware' | 'global'

export type StaticConfigSignalCode =
  | 'trust_proxy_all' | 'trust_proxy_hops' | 'ip_rate_limiter' | 'rate_limiter_custom_key' | 'server_action_missing_auth'
  | 'cms_auth_collection' | 'cms_public_create' | 'cms_public_read' | 'cms_forgot_password_enabled' | 'sql_jsonb_column'
  | 'sql_rls_disabled' | 'sql_grant_public' | 'signed_upload_missing_length_range' | 'upload_without_limits'
  | 'graphql_introspection_enabled' | 'webhook_signature_verified' | 'skill_shell_tool' | 'skill_network_tool'
  | 'next_middleware_auth' | 'global_guard'

export interface StaticGuardRef {
  readonly name: string; readonly role?: GuardRole; readonly strength: GuardStrength; readonly scope: GuardScope
  readonly file: string; readonly line: number
  /** File defining the guard when resolved through a local import. */
  readonly definedIn?: string
}

export interface StaticAuthCall { readonly name: string; readonly role: GuardRole; readonly validates: boolean; readonly file: string; readonly line: number }
export interface StaticSinkHit { readonly tag: StaticSinkTag; readonly callee: string; readonly file: string; readonly line: number }
export interface StaticConfigSignal { readonly code: StaticConfigSignalCode; readonly file: string; readonly line: number; readonly detail?: string }

export interface StaticRouteEntry {
  readonly appId: string; readonly file: string; readonly line: number; readonly endLine: number
  readonly method: string; readonly path: string; readonly kind: StaticRouteKind
  /** Parent router identity (`file#receiver`), path-prefix group, or per-kind app group used for sibling comparison. */
  readonly routerGroup: string
  /** Exact middleware / guard identifiers (mount + router + route level, in application order). */
  readonly middlewares: readonly string[]
  readonly guards: readonly StaticGuardRef[]
  readonly authCalls: readonly StaticAuthCall[]
  /** Strongest auth evidence: `none`, header-presence-only guard, opaque (package) guard, or validated. */
  readonly authStrength: 'none' | GuardStrength
  readonly sinks: readonly StaticSinkHit[]
  readonly configSignals: readonly StaticConfigSignal[]
  /** Resolved local files (middleware / handler / helper / sink / mounting router) needed to audit the full chain. */
  readonly relatedFiles: readonly string[]
  /** Route carries an explicit public marker (`@Public()`-style decorator). */
  readonly declaredPublic?: boolean
}

export interface StaticMatrixTelemetry {
  readonly filesScanned: number; readonly bytesRead: number; readonly parseErrors: number; readonly skippedLargeFiles: number
  readonly truncated: boolean; readonly truncatedReason?: 'max_files' | 'max_bytes' | 'max_entries'
  readonly maxFiles: number; readonly maxBytes: number; readonly durationMs: number
  readonly routesByKind: Readonly<Partial<Record<StaticRouteKind, number>>>
}

export interface StaticRouteMatrix {
  readonly appId: string
  readonly routes: readonly StaticRouteEntry[]
  /** App-wide config signals (trust proxy, rate limiter keying, SQL migration grants, ...). */
  readonly appSignals: readonly StaticConfigSignal[]
  readonly anomalies: readonly SiblingGuardAnomaly[]
  readonly telemetry: StaticMatrixTelemetry
}

export type FileLang = 'js' | 'py' | 'go' | 'sql' | 'skill'
export interface WalkedFile { readonly appRel: string; readonly abs: string; readonly lang: FileLang; readonly text: string }

// ---- internal extractor records ----

export interface CallRef { readonly chain: readonly string[]; readonly line: number }

export interface FnSummary {
  readonly name: string; readonly line: number; readonly endLine: number
  /** Calls whose root may resolve to a local function / local import (followed for 1-2 hop attribution). */
  readonly refs: CallRef[]
  readonly sinks: StaticSinkHit[]
  readonly authCalls: StaticAuthCall[]
  readonly signals: StaticConfigSignal[]
  readsHeaders: boolean
  validates: boolean
  readonly methods: Set<string>
}

export interface ImportBinding { readonly spec: string; readonly imported: string; readonly resolved?: string }

export interface MwRef { readonly name: string; readonly chain: readonly string[]; readonly line: number; readonly uploadLimits?: boolean }

export interface UseArg { readonly mw: MwRef; readonly localRouter?: string; readonly importFile?: string }

export interface RawUse { readonly receiver: string; readonly pos: number; readonly line: number; readonly prefix?: string; readonly args: readonly UseArg[] }

export interface RawRoute {
  readonly kind: StaticRouteKind; readonly method: string; readonly path: string; readonly line: number; readonly endLine: number
  readonly pos: number; readonly receiver?: string
  readonly mws: MwRef[]; readonly scopeOf: (m: MwRef) => GuardScope
  readonly handler?: FnSummary; readonly handlerRef?: readonly string[]
  readonly signals: StaticConfigSignal[]; readonly declaredPublic?: boolean; readonly routerGroup?: string
}

export interface JsFacts {
  readonly appRel: string; readonly cite: string
  readonly imports: Map<string, ImportBinding>
  /** Module-level SDK / client singletons (`const openai = new OpenAI()`) -> package spec. */
  readonly clientVars: Map<string, string>
  readonly reexports: Map<string, { file: string; imported: string }>
  readonly starReexports: string[]
  readonly functions: Map<string, FnSummary>
  defaultExport?: string
  readonly routerVars: Map<string, { prefix: string }>
  readonly routes: RawRoute[]
  readonly uses: RawUse[]
  readonly signals: StaticConfigSignal[]
  readonly globalGuards: MwRef[]
  readonly hasRoutes: boolean
  readonly nextMiddleware?: { matchers: string[] | undefined; authNames: string[]; line: number }
}
