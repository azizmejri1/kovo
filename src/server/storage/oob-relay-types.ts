/**
 * Public type surface of the async out-of-band (OOB) relay (`oob-relay.ts` facade re-exports
 * every symbol here unchanged).
 */
export type OobProtocol = 'http' | 'dns' | 'smtp'

export type OobSubscriptionStatus = 'pending' | 'promoted' | 'expired'

export type OobRejectionReason =
  | 'invalid_token'
  | 'unknown_token'
  | 'token_mismatch'
  | 'source_not_allowlisted'
  | 'artifact_missing'
  | 'artifact_mismatch'
  | 'subscription_expired'
  | 'token_quota_exceeded'
  | 'run_quota_exceeded'
  | 'protected_quota_exceeded'
  | 'ip_rate_limited'

export interface OobDnsAnswer {
  type: 'A' | 'AAAA' | 'TXT' | 'CNAME' | 'NS'
  /** IPv4/IPv6 literal for A/AAAA, text for TXT, target name for CNAME/NS. */
  value: string
  ttl?: number
}

export interface OobDnsQuery {
  name: string
  type: number
  typeName: string
}

/**
 * Authoritative DNS hook. Operators either implement this directly (route 53, Cloudflare,
 * PowerDNS, Knot, ...) or wrap an existing provider. The relay's UDP/TCP listeners call it
 * for every query; returning `null` falls back to the built-in token answers.
 */
export interface OobDnsProvider {
  readonly name?: string
  resolve(query: OobDnsQuery): OobDnsAnswer | null | Promise<OobDnsAnswer | null>
}

export interface OobAcmeHttpChallenge {
  status?: number
  body: string
  contentType?: string
}

/**
 * ACME hook points. Kovo deliberately does not embed a CA: operators plug in
 * certbot/acme.sh/Caddy/their existing ACME client and provide a loader (plus an optional
 * renewal hook). Without one, the public HTTPS profile refuses to start.
 */
export interface OobAcmeHooks {
  loadCertificate(): Promise<{ cert: string; key: string }> | { cert: string; key: string }
  renew?(current: {
    cert: string
    key: string
  }): Promise<{ cert: string; key: string }> | { cert: string; key: string }
  /** Path prefix the public HTTP listener answers ACME HTTP-01 challenges on. */
  httpChallengePath?: string
  /** Optional HTTP-01 responder; return null/undefined to fall through to the callback handler. */
  answerHttpChallenge?(pathAndQuery: string): OobAcmeHttpChallenge | null
}

export interface OobSmtpCallbackInput {
  token: string
  sourceIp?: string
  artifact?: string
  callbackId?: string
  detail?: Record<string, unknown>
}

/** SMTP is extensible: the relay delegates to an operator-provided provider. */
export interface OobSmtpProvider {
  start(context: { onCallback(input: OobSmtpCallbackInput): void }): Promise<void> | void
  stop?(): Promise<void> | void
}

export interface OobPublicRelayConfig {
  enabled?: boolean
  publicBaseUrl?: string
  http?: { host?: string; port?: number }
  https?: {
    host?: string
    port?: number
    certPath?: string
    keyPath?: string
    acme?: OobAcmeHooks
  }
  dns?: {
    domain?: string
    host?: string
    udpPort?: number
    tcpPort?: number
    provider?: OobDnsProvider
  }
  smtp?: { host?: string; port?: number; provider?: OobSmtpProvider }
  allowlist?: string[]
}

export interface OobRelayProfile {
  mode: 'loopback' | 'public'
  publicEnabled: boolean
  publicBaseUrl: string | null
  http: { host: string; port: number; enabled: boolean }
  https: {
    host: string
    port: number
    enabled: boolean
    certificate: 'acme-hook' | 'files' | 'missing'
    acme: OobAcmeHooks | null
    certPath: string | null
    keyPath: string | null
  }
  dns: {
    domain: string
    host: string
    udpPort: number
    tcpPort: number
    /** Authoritative DNS is required for a deployable public profile. */
    authoritative: boolean
    provider: OobDnsProvider | null
  }
  smtp: { host: string; port: number; enabled: boolean; provider: OobSmtpProvider | null }
  allowlist: string[]
  /** Human-readable reasons the public profile may not start (empty when startable). */
  problems: string[]
}

export interface OobBinding {
  runId: string
  assignmentId: string
  canaryId: string
  token: string
  /** Causal artifact (exchange id, proof-script step, injected parameter ref...). */
  artifact: string
}

export interface OobSubscriptionInput extends OobBinding {
  id?: string
  protocol?: OobProtocol
  /** Short synchronous window; defaults to 3 s. */
  immediateMs?: number
  /** Durable window; defaults to 15 min and is capped at 30 min. */
  windowMs?: number
  allowlist?: string[]
}

export interface OobSubscription extends OobBinding {
  id: string
  protocol: OobProtocol
  status: OobSubscriptionStatus
  createdAt: number
  immediateMs: number
  windowMs: number
  expiresAt: number
  promotedAt: number | null
  callbackId: string | null
  allowlist: string[]
}

export interface OobCallbackInput {
  token: string
  /** Stable id for idempotent re-delivery. Derived when omitted. */
  callbackId?: string
  protocol?: OobProtocol
  sourceIp?: string
  method?: string
  path?: string
  query?: string
  artifact?: string
  runId?: string
  assignmentId?: string
  canaryId?: string
  receivedAt?: number
  detail?: Record<string, unknown>
}

export interface OobCallback {
  callbackId: string
  token: string
  protocol: OobProtocol
  sourceIp: string
  method: string
  path: string
  query: string
  artifact: string | null
  runId: string | null
  assignmentId: string | null
  canaryId: string | null
  receivedAt: number
  claimedBy: string | null
  detail: Record<string, unknown> | null
}

export interface OobRejection {
  event: 'oob_rejected'
  callbackId: string
  token: string | null
  reason: OobRejectionReason
  detail: Record<string, unknown> | null
  at: number
}

export type OobRecordResult =
  | { accepted: true; duplicate: false; callback: OobCallback }
  | { accepted: false; duplicate: false; rejection: OobRejection }
  | { accepted: true; duplicate: true; callback: OobCallback }

export interface OobPromotion {
  stage: 'immediate' | 'late'
  subscription: OobSubscription
  callback: OobCallback
  latencyMs: number
}

export interface OobCorrelationResult {
  matched: boolean
  stage: 'immediate' | 'pending'
  subscription: OobSubscription
  callback: OobCallback | null
}

export interface OobCheckResult {
  matched: boolean
  callbacks: OobCallback[]
  subscriptions: OobSubscription[]
  detail: OobCallback | null
}

export interface OobAwaitOptions {
  timeoutMs?: number
  pollMs?: number
  signal?: AbortSignal
}

export interface OobCorrelateOptions {
  immediateMs?: number
  pollMs?: number
  sleep?: (ms: number) => Promise<void>
  signal?: AbortSignal
}

export interface OobIpRateLimitResult {
  allowed: boolean
  sourceIp: string
  count: number
  limit: number
  resetAt: number
}

export interface OobQuotaTelemetry {
  totalDropped: number
  droppedPerToken: number
  droppedPerRun: number
  droppedProtected: number
  droppedPerIp: number
  pruneRuns: number
  prunedRows: number
  trackedSourceIps: number
  budgets: {
    maxCallbacksPerToken: number
    maxCallbacksPerRun: number
    maxProtectedCallbacks: number
    maxCallbacksPerIpWindow: number
    ipRateLimitWindowMs: number
    maxTrackedSourceIps: number
  }
}

export interface OobRelayStatus {
  mode: 'loopback' | 'public'
  publicEnabled: boolean
  pending: number
  delivered: number
  promoted: number
  expired: number
  rejected: number
  bindings: number
  lastCallbackAt: number | null
  immediateMs: number
  windowMs: number
  problems: string[]
  quota: OobQuotaTelemetry
}

export interface OobUnsubscribeRunResult {
  runId: string
  expiredSubscriptions: number
  removedBindings: number
}

export interface OobRelayOptions {
  /** Store directory; when provided, `oob-relay.sqlite` makes relay state restart-safe. */
  directory?: string
  profile?: OobPublicRelayConfig
  env?: Record<string, string | undefined>
  now?: () => number
  immediateMs?: number
  windowMs?: number
  allowlist?: string[]
  /** Bounded cap for persisted `oob_rejections` rows (defaults to `MAX_STORED_OOB_REJECTIONS = 5000`). */
  maxRejections?: number
  /** Bounded cap for historical claimed `oob_callbacks` rows (`claimed_by IS NOT NULL`). */
  maxClaimedCallbacks?: number
  /** Bounded cap for unclaimed `oob_callbacks` rows (`claimed_by IS NULL`, excluding active `pending_oob` tokens). */
  maxUnclaimedCallbacks?: number
  /** Retention TTL (ms) for historical claimed callbacks (0 disables TTL eviction). */
  claimedCallbackTtlMs?: number
  /** Retention TTL (ms) for orphaned unclaimed callbacks (0 disables TTL eviction). */
  unclaimedCallbackTtlMs?: number
  /** Per-token persisted callback quota (`run-safety-budgets.ts` `oobMaxCallbacksPerToken`). */
  maxCallbacksPerToken?: number
  /** Per-run persisted callback quota (`run-safety-budgets.ts` `oobMaxCallbacksPerRun`). */
  maxCallbacksPerRun?: number
  /** Separate hard cap on total protected unclaimed callbacks across active `pending_oob` subscriptions. */
  maxProtectedCallbacks?: number
  /** Per-IP callback rate limit per window (`run-safety-budgets.ts` `oobMaxCallbacksPerIpWindow`). */
  maxCallbacksPerIpWindow?: number
  /** Window duration in ms for per-IP ingest rate limiting (defaults to 60_000 ms). */
  ipRateLimitWindowMs?: number
  /** Bounded LRU capacity for tracked source IPs in the per-IP rate limiter (defaults to 4_096). */
  maxTrackedSourceIps?: number
  /** Optional assignment count for scaling run-level OOB safety budgets. */
  maxAssignments?: number
  /** Amortized pruning cadence: accepted inserts/claims between prune sweeps (defaults to 64 for production caps). */
  pruneBatchSize?: number
  /** Amortized pruning cadence: minimum ms between prune sweeps (defaults to 5_000 ms). */
  pruneIntervalMs?: number
  logger?: (rejection: OobRejection) => void
}
