/**
 * Request admission public types (split from `request-admission.ts`; re-exported by the facade).
 */
import type { ApprovalPolicy, CapabilityTier } from '../../../domain.ts'
import type { AuthMutation } from '../../../replay-spec.ts'
import type { EnvironmentMode, ScopeHook, ScopeSurface } from '../../core/scope/policy.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import type { AdmissionGrant } from './request-admission.ts'
import type { MultipartBodyPart, StateChangeApprovalContext } from './approval-judge.ts'

/** Internal redirect callback used by the broker to enforce the current effective scope policy. */
export type AdmissionScopeHopValidator = (url: URL, redirectHop: boolean) => AdmissionDecision

export type SyntheticAuthMutation =
  | { kind: 'synthetic_invalid_bearer' }
  | { kind: 'synthetic_invalid_api_key'; headerName?: string }

export type BrokerAuthMutation = AuthMutation | SyntheticAuthMutation

export type AdmissionTier = 'offline' | 'passive' | 'supervised' | 'autonomous'
export type AdmissionOutcome = 'allow' | 'deny' | 'require_approval'

export type AdmissionRequestKind =
  | 'http'
  | 'http2'
  | 'browser'
  | 'websocket'
  | 'public_root'
  | 'dns'
  | 'tls'

export type AdmissionReasonCode =
  | 'allowed'
  | 'allowed_read_only'
  | 'allowed_graphql_readonly'
  | 'allowed_environment_contract'
  | 'allowed_approval_lease'
  | 'allowed_sandbox_allowlist'
  | 'allowed_state_change_approved'
  | 'allowed_local_lab'
  | 'kill_switch_active'
  | 'tier_offline'
  | 'tier_insufficient'
  | 'malformed_origin'
  | 'malformed_path'
  | 'origin_escape'
  | 'url_fragment_forbidden'
  | 'protocol_not_allowed'
  | 'port_not_allowed'
  | 'query_not_allowed'
  | 'out_of_scope'
  | 'origin_role_restricted'
  | 'auth_origin_active_probe'
  | 'asset_origin_active_probe'
  | 'readonly_environment'
  | 'staging_denylist'
  | 'staging_untagged_mutation'
  | 'explicit_denylist'
  | 'session_destructive_logout'
  | 'destructive_payload'
  | 'webshell_signature'
  | 'forbidden_header'
  | 'invalid_header'
  | 'conflicting_body_multipart'
  | 'persona_required'
  | 'local_lab_redirect_escape'
  | 'approval_required'
  | 'budget_exhausted'
  | 'rate_limited'
  | 'batch_size_invalid'
  | 'missing_grant'

export type RequestMutationKind =
  | 'read_only_http'
  | 'graphql_readonly_query'
  | 'graphql_mutation_or_unverified'
  | 'jsonrpc_read_method'
  | 'jsonrpc_mutation'
  | 'jsonrpc_destructive'
  | 'jsonrpc_malformed'
  | 'http_mutation'
  | 'multipart_upload'
  | 'compressed_mutation'

export interface RequestMutationClassification {
  kind: RequestMutationKind
  /** R2-H-1: Effective HTTP verb including method-override headers and `_method` carriers. */
  effectiveMethod: string
  /** R2-H-1: True when any method-override header or `_method` query/form/JSON field is present. */
  hasMethodOverride: boolean
  /** R3-H-1(b): True when the request body exceeds the 64 KiB deterministic classification window. */
  hasOverCapBody: boolean
  /** R3-H-1(b): True when the request body could not be completely parsed/scanned for method overrides. */
  overrideScanIncomplete: boolean
  /** R3-H-1(b): Authoritative override-risk flag (explicit override, over-cap body, compressed, or unscannable). */
  hasOverrideRisk: boolean
  /** R2-H-1: Override carrier names when `hasMethodOverride` is true. */
  methodOverrideCarriers?: string[]
  isReadOnly: boolean
  isVerifiedGraphqlRead: boolean
  isStateChanging: boolean
  isStructuralMutation: boolean
  hasMultipart: boolean
  hasCompressedBody: boolean
  isJsonRpc: boolean
  jsonRpcMethods?: string[]
}

export interface AdmissionRequest {
  kind?: AdmissionRequestKind | undefined
  origin: string
  method?: string | undefined
  pathAndQuery?: string | undefined
  /** Host-only local-lab opt-in to preserve raw relative/encoded path segments on `kind: 'http'`. */
  rawWirePath?: boolean | undefined
  headers?: Record<string, string> | undefined
  body?: string | undefined
  multipartParts?: readonly MultipartBodyPart[] | undefined
  personaHandle?: string | null | undefined
  authMutation?: BrokerAuthMutation | undefined
  /** Explicit opt-in for deliberate revocation testing: lets a persona request reach a logout / signout path. */
  allowSessionDestructive?: boolean | undefined
  scopeHook?: ScopeHook | null | undefined
  surface?: ScopeSurface | undefined
  redirectHop?: boolean | undefined
  isRaceBurst?: boolean | undefined
  /** Override query allowance (false for passive root discovery). Defaults to true. */
  allowQuery?: boolean | undefined
  /** Validate caller-supplied headers against forbidden/control-char rules. Defaults to true. */
  checkCallerHeaders?: boolean | undefined
  /** Strip `:`-prefixed HTTP/2 pseudo-headers when validating caller headers. */
  stripPseudoHeaders?: boolean | undefined
  /** WebSocket-specific outbound inputs checked against the destructive denylist. */
  wsSendMessages?: readonly string[] | undefined
  wsOriginHeader?: string | undefined
  wsSubprotocols?: readonly string[] | undefined
  /** Canonical lower-case header map produced once by admission validation. */
  normalizedHeaders?: Record<string, string> | undefined
  /** Optional semantic or numeric tier override for standalone evaluation. */
  tierOverride?: CapabilityTier | AdmissionTier | undefined
  /** H-3: Optional per-request confirmed GraphQL endpoints list. */
  confirmedGraphqlEndpoints?: readonly string[] | undefined
  /**
   * Q4: Optional run-scoped predicate returning true ONLY when the exact SHA-256 digest of a
   * caller-supplied `Authorization: Bearer` token was observed in an in-scope non-privileged
   * exchange response during the same run (and is never a Vault secret).
   */
  isAuthorizedEphemeralBearer?: ((tokenDigestSha256: string) => boolean) | undefined
  runId?: string | undefined
  assignmentId?: string | undefined
}

export interface AdmissionDecision {
  outcome: AdmissionOutcome
  allowed: boolean
  reason: string
  reasonCode: AdmissionReasonCode
  matchedRule: string | null
  effectiveTier: AdmissionTier
  capabilityTier: CapabilityTier
  normalizedMethod: string
  normalizedOrigin: string | null
  normalizedPath: string
  /** Verbatim wire request-target preserved ONLY for admitted host-only local-lab `rawWirePath` HTTP requests. */
  rawPath?: string
  localLab?: boolean
  parsedUrl?: URL
  classification?: RequestMutationClassification
  normalizedHeaders?: Record<string, string> | undefined
  /** Q4: True when a caller-supplied Authorization header passed via provenance-bound ephemeral digest match. */
  ephemeralObservedAuth?: boolean
  approvalContext?: StateChangeApprovalContext
  retryAfterMs?: number
}

export interface BatchAdmissionDecision {
  outcome: AdmissionOutcome
  allowed: boolean
  reason: string
  reasonCode: AdmissionReasonCode
  matchedRule: string | null
  effectiveTier: AdmissionTier
  capabilityTier: CapabilityTier
  decisions: AdmissionDecision[]
  failedIndex: number | null
  /** H-4: SHA-256 digest binding the batch admission decision to ALL targets (never target[0] alone). */
  targetsHash?: string
}

export interface AdmissionBudgetContext {
  origin: string
  method: string
  pathAndQuery: string
  effectiveTier: AdmissionTier
  capabilityTier: CapabilityTier
  kind: AdmissionRequestKind
  weight: number
  runId?: string
  assignmentId?: string
}

export interface AdmissionRateLimitContext extends AdmissionBudgetContext {
  maxRpsPerOrigin?: number
}

export type AdmissionHookResult =
  | { allowed: true }
  | {
      allowed: false
      reasonCode?: 'budget_exhausted' | 'rate_limited'
      reason: string
      retryAfterMs?: number
    }

export interface AdmissionExplicitDenylist {
  origins?: readonly string[]
  pathPrefixes?: readonly string[]
}

export interface RequestAdmissionEngineOptions {
  grantLookup?: (request: AdmissionRequest) => AdmissionGrant | null | undefined
  budgetCheck?: (ctx: AdmissionBudgetContext) => AdmissionHookResult
  rateLimitCheck?: (ctx: AdmissionRateLimitContext) => AdmissionHookResult
  killSwitchCheck?: (tenantId: string | null) => { active: boolean; reason?: string }
  explicitDenylist?: AdmissionExplicitDenylist
  scopeHopValidator?: AdmissionScopeHopValidator
  env?: ConfigEnv
}

export interface GrantApprovalDegradation {
  kind: 'admission.env_mode_lookup_degraded'
  runId: string
  error: string
}

export interface GrantApprovalContext {
  effectivePolicy: ApprovalPolicy | undefined
  liveEnvironmentMode: EnvironmentMode | undefined
  explicitEnvironmentMode: boolean
  degradation?: GrantApprovalDegradation
}

export interface ValidateCallerHeadersOptions {
  allowSelfMintedBearer?: boolean
  allowSyntheticInvalidProbe?: boolean
  stripPseudoHeaders?: boolean
  isAuthorizedEphemeralBearer?: (tokenDigestSha256: string) => boolean
}

export interface JsonRpcInspection {
  isJsonRpc: boolean
  malformed: boolean
  methods: string[]
  hasDestructiveMethod: boolean
  hasMutationMethod: boolean
  allReadNamed: boolean
}

/** Facade-pinned strict JSON validator + JSON-RPC inspector injected into the mutation classifier (see `request-admission.ts`). */
export interface RequestMutationHost {
  validateStrictJsonValue(raw: string): boolean
  inspectJsonRpcPayload(
    body: string | null | undefined,
    headers?: Record<string, string>,
  ): JsonRpcInspection
}
