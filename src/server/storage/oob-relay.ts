/**
 * Async out-of-band (OOB) relay: durable `pending_oob` correlation, callback integrity,
 * and deployable public relay profiles.
 *
 * Design goals (see plans/better-architecture.md §1.6 / Phase 3):
 *  - Two-stage correlation: a short immediate window (default 3 s) plus a durable
 *    `pending_oob` subscription (default 15 min, capped at 30 min) that promotes late
 *    callbacks (background jobs, PDF/email/webhook workers) into verified candidates.
 *  - Restart-safe: subscriptions, delivered callbacks, rejected callbacks and canary
 *    bindings live in an operator-owned SQLite file, so a new relay instance resumes
 *    exactly where the previous one stopped.
 *  - Idempotent: every callback is keyed by a stable callback id; re-delivery never
 *    double-counts and a promotion can only claim a callback once.
 *  - Fail-closed public profile: loopback is the default. A public HTTP/HTTPS/DNS(/SMTP)
 *    profile activates only from explicit operator configuration and refuses to open
 *    public listeners when any required piece (ACME hook or cert files, authoritative
 *    DNS provider, public base URL) is missing.
 *
 * Module layout (this file is the backward-compatible facade; it re-exports every symbol):
 *  - `oob-relay-types.ts`     public types (`Oob*`, `OobRelayOptions`)
 *  - `oob-relay-ip.ts`        IP normalization, allowlists, bounded per-IP rate limiter
 *  - `oob-relay-rows.ts`      callback ids and SQLite row decoding
 *  - `oob-relay-state.ts` -> `oob-relay-ingest.ts` -> `oob-relay-correlate.ts`
 *                             the `OobRelay` class chain (state, ingest, correlation)
 *
 * This module never opens public listeners on its own. The listener wiring lives in
 * `canary-broker.ts` behind `startPublicProfile()`.
 */
import { registerOobRelayModule } from '../core/ports/storage-boundary-ports.ts'
import { resolveRunSafetyBudgets } from '../run-safety-budgets.ts'
import { OobRelayCorrelator } from './oob-relay-correlate.ts'
import { maxWindowMs } from './oob-relay-ingest.ts'
import { BoundedIpRateLimiter } from './oob-relay-ip.ts'
import type { OobRelaySettings } from './oob-relay-state.ts'
import type {
  OobPublicRelayConfig,
  OobRelayOptions,
  OobRelayProfile,
  OobRelayStatus,
} from './oob-relay-types.ts'

export { ipInAllowlist } from './oob-relay-ip.ts'
export type {
  OobProtocol,
  OobSubscriptionStatus,
  OobRejectionReason,
  OobDnsAnswer,
  OobDnsQuery,
  OobDnsProvider,
  OobAcmeHttpChallenge,
  OobAcmeHooks,
  OobSmtpCallbackInput,
  OobSmtpProvider,
  OobPublicRelayConfig,
  OobRelayProfile,
  OobBinding,
  OobSubscriptionInput,
  OobSubscription,
  OobCallbackInput,
  OobCallback,
  OobRejection,
  OobRecordResult,
  OobPromotion,
  OobCorrelationResult,
  OobCheckResult,
  OobAwaitOptions,
  OobCorrelateOptions,
  OobIpRateLimitResult,
  OobQuotaTelemetry,
  OobRelayStatus,
  OobUnsubscribeRunResult,
  OobRelayOptions,
} from './oob-relay-types.ts'

export class OobProfileError extends Error {
  readonly problems: string[]
  constructor(message: string, problems: string[] = []) {
    super(message)
    this.name = 'OobProfileError'
    this.problems = problems
  }
}

const defaultImmediateMs = 3_000
export const defaultOobWindowMs = 15 * 60_000
const defaultDnsDomain = 'canary.kovo.invalid'
/** Separate bounded retention cap for historical claimed callbacks (`claimed_by IS NOT NULL`). */
export const MAX_STORED_CLAIMED_OOB_CALLBACKS = 15_000
/** Separate bounded retention cap for unclaimed callbacks (`claimed_by IS NULL`); active `pending_oob` tokens are never evicted. */
export const MAX_STORED_UNCLAIMED_OOB_CALLBACKS = 5_000
/** Default TTL for historical claimed callbacks (7 days). */
export const DEFAULT_CLAIMED_CALLBACK_TTL_MS = 7 * 24 * 60 * 60_000
/** Default TTL for orphaned unclaimed callbacks without an active `pending_oob` subscription (24 hours). */
export const DEFAULT_UNCLAIMED_CALLBACK_TTL_MS = 24 * 60 * 60_000
/** Bounded ring-cap for `oob_rejections` so external OOB spam cannot fill host disk. */
export const MAX_STORED_OOB_REJECTIONS = 5_000
const DEFAULT_IP_RATE_LIMIT_WINDOW_MS = 60_000
const DEFAULT_MAX_TRACKED_SOURCE_IPS = 4_096
const DEFAULT_PRUNE_BATCH_SIZE = 64
const DEFAULT_PRUNE_INTERVAL_MS = 5_000
const MAX_CACHED_TOKEN_COUNTS = 16_384
const MAX_CACHED_RUN_COUNTS = 4_096

function parsePort(value: string | undefined, fallback: number): number {
  if (!value) return fallback
  const parsed = Number(value)
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 65_535 ? parsed : fallback
}

function normalizeDomain(value: string | undefined): string | null {
  if (!value) return null
  const trimmed = value.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  return trimmed || null
}

function normalizePublicBaseUrl(raw: string | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim().replace(/\/+$/, '')
  if (!trimmed) return null
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '')
  } catch {
    return null
  }
}

export function resolveOobRelayProfile(
  config: OobPublicRelayConfig = {},
  env: Record<string, string | undefined> = process.env,
): OobRelayProfile {
  const envEnabled = env.KOVO_OOB_PUBLIC === '1' || env.KOVO_OOB_PUBLIC?.toLowerCase() === 'true'
  const hasExplicitConfig = Boolean(
    config.enabled ||
    config.publicBaseUrl ||
    config.http ||
    config.https ||
    config.dns ||
    config.smtp ||
    envEnabled ||
    env.KOVO_OOB_PUBLIC_URL ||
    env.KOVO_OOB_TLS_CERT ||
    env.KOVO_OOB_TLS_KEY ||
    env.KOVO_OOB_DNS_TCP_PORT,
  )

  const publicBaseUrl = normalizePublicBaseUrl(
    config.publicBaseUrl ?? env.KOVO_OOB_PUBLIC_URL ?? env.KOVO_CANARY_PUBLIC_URL,
  )
  const domain = normalizeDomain(config.dns?.domain ?? env.KOVO_OOB_DNS_DOMAIN ?? env.KOVO_CANARY_DNS_DOMAIN)
  const acme = config.https?.acme ?? null
  const certPath = config.https?.certPath ?? env.KOVO_OOB_TLS_CERT ?? null
  const keyPath = config.https?.keyPath ?? env.KOVO_OOB_TLS_KEY ?? null
  const dnsProvider = config.dns?.provider ?? null
  const smtpProvider = config.smtp?.provider ?? null
  const allowlist = [...(config.allowlist ?? [])].map(entry => entry.trim()).filter(Boolean)

  if (!hasExplicitConfig) {
    return {
      mode: 'loopback',
      publicEnabled: false,
      publicBaseUrl: null,
      http: { host: '127.0.0.1', port: 0, enabled: true },
      https: {
        host: '127.0.0.1', port: 443, enabled: false, certificate: 'missing',
        acme: null, certPath: null, keyPath: null,
      },
      dns: {
        domain: domain ?? normalizeDomain(env.KOVO_CANARY_DNS_DOMAIN) ?? defaultDnsDomain,
        host: '127.0.0.1',
        udpPort: parsePort(env.KOVO_CANARY_DNS_PORT, 0),
        tcpPort: 0,
        authoritative: false,
        provider: dnsProvider,
      },
      smtp: { host: '127.0.0.1', port: 0, enabled: false, provider: smtpProvider },
      allowlist,
      problems: [],
    }
  }

  const problems: string[] = []
  const certificate: OobRelayProfile['https']['certificate'] =
    acme ? 'acme-hook' : (certPath && keyPath ? 'files' : 'missing')

  if (!publicBaseUrl) problems.push('public base URL is not configured (KOVO_OOB_PUBLIC_URL)')
  else if (!publicBaseUrl.startsWith('https://')) problems.push('public base URL must be https for external OOB callbacks')
  if (certificate === 'missing') problems.push('HTTPS certificate source is missing: provide ACME hooks or cert/key files')
  if (!domain) problems.push('authoritative DNS domain is not configured (KOVO_OOB_DNS_DOMAIN)')
  if (!dnsProvider) problems.push('authoritative DNS provider hook is not configured')
  if (config.dns && config.dns.tcpPort === undefined && env.KOVO_OOB_DNS_TCP_PORT === undefined) {
    // TCP DNS is advertised by an authoritative profile; default to 53 when unset is acceptable.
  }

  return {
    mode: 'public',
    publicEnabled: problems.length === 0,
    publicBaseUrl,
    http: {
      host: config.http?.host ?? env.KOVO_OOB_HTTP_HOST ?? '0.0.0.0',
      port: config.http?.port ?? parsePort(env.KOVO_OOB_HTTP_PORT, 80),
      enabled: true,
    },
    https: {
      host: config.https?.host ?? env.KOVO_OOB_HTTPS_HOST ?? '0.0.0.0',
      port: config.https?.port ?? parsePort(env.KOVO_OOB_HTTPS_PORT, 443),
      enabled: true,
      certificate,
      acme,
      certPath: certPath ?? null,
      keyPath: keyPath ?? null,
    },
    dns: {
      domain: domain ?? defaultDnsDomain,
      host: config.dns?.host ?? env.KOVO_OOB_DNS_HOST ?? '0.0.0.0',
      udpPort: config.dns?.udpPort ?? parsePort(env.KOVO_OOB_DNS_UDP_PORT, 53),
      tcpPort: config.dns?.tcpPort ?? parsePort(env.KOVO_OOB_DNS_TCP_PORT, 53),
      authoritative: Boolean(domain && dnsProvider),
      provider: dnsProvider,
    },
    smtp: {
      host: config.smtp?.host ?? env.KOVO_OOB_SMTP_HOST ?? '0.0.0.0',
      port: config.smtp?.port ?? parsePort(env.KOVO_OOB_SMTP_PORT, 25),
      enabled: Boolean(smtpProvider),
      provider: smtpProvider,
    },
    allowlist,
    problems,
  }
}

export function assertPublicProfileStartable(profile: OobRelayProfile): OobRelayProfile {
  if (profile.mode !== 'public' || !profile.publicEnabled) {
    throw new OobProfileError(
      'Public OOB relay profile is not enabled; set explicit operator configuration before opening public listeners.',
      profile.problems,
    )
  }
  return profile
}

/** Resolve option/env/budget defaults for one relay (the original `OobRelay` constructor math). */
function resolveOobRelaySettings(options: OobRelayOptions): OobRelaySettings {
  const env = options.env ?? process.env
  const profile = resolveOobRelayProfile(options.profile, env)
  const immediateMs = Math.max(0, options.immediateMs ?? defaultImmediateMs)
  const defaultWindowMs = Math.min(Math.max(1_000, options.windowMs ?? defaultOobWindowMs), maxWindowMs)
  const defaultAllowlist = [...(options.allowlist ?? [])]
  const maxStoredRejections = Math.max(1, Math.trunc(options.maxRejections ?? MAX_STORED_OOB_REJECTIONS))
  const maxClaimedCallbacks = Math.max(0, Math.trunc(options.maxClaimedCallbacks ?? MAX_STORED_CLAIMED_OOB_CALLBACKS))
  const maxUnclaimedCallbacks = Math.max(1, Math.trunc(options.maxUnclaimedCallbacks ?? MAX_STORED_UNCLAIMED_OOB_CALLBACKS))
  const claimedCallbackTtlMs = Math.max(0, Math.trunc(options.claimedCallbackTtlMs ?? DEFAULT_CLAIMED_CALLBACK_TTL_MS))
  const unclaimedCallbackTtlMs = Math.max(0, Math.trunc(options.unclaimedCallbackTtlMs ?? DEFAULT_UNCLAIMED_CALLBACK_TTL_MS))

  const budgets = resolveRunSafetyBudgets({
    ...(options.maxAssignments !== undefined ? { maxAssignments: options.maxAssignments } : {}),
    env,
    overrides: {
      ...(options.maxCallbacksPerToken !== undefined ? { oobMaxCallbacksPerToken: options.maxCallbacksPerToken } : {}),
      ...(options.maxCallbacksPerRun !== undefined ? { oobMaxCallbacksPerRun: options.maxCallbacksPerRun } : {}),
      ...(options.maxProtectedCallbacks !== undefined ? { oobMaxProtectedCallbacks: options.maxProtectedCallbacks } : {}),
      ...(options.maxCallbacksPerIpWindow !== undefined ? { oobMaxCallbacksPerIpWindow: options.maxCallbacksPerIpWindow } : {}),
    },
  })
  const maxCallbacksPerToken = budgets.oobMaxCallbacksPerToken
  const maxCallbacksPerRun = budgets.oobMaxCallbacksPerRun
  const maxProtectedCallbacks = budgets.oobMaxProtectedCallbacks
  const ipRateLimiter = new BoundedIpRateLimiter({
    maxPerWindow: budgets.oobMaxCallbacksPerIpWindow,
    windowMs: options.ipRateLimitWindowMs ?? DEFAULT_IP_RATE_LIMIT_WINDOW_MS,
    maxTrackedIps: options.maxTrackedSourceIps ?? DEFAULT_MAX_TRACKED_SOURCE_IPS,
  })

  const smallestRetentionCap = Math.min(
    Math.max(1, maxClaimedCallbacks),
    maxUnclaimedCallbacks,
  )
  const defaultBatch = Math.min(
    DEFAULT_PRUNE_BATCH_SIZE,
    Math.max(1, Math.floor(smallestRetentionCap / 4)),
  )
  const pruneBatchSize = Math.max(1, Math.trunc(options.pruneBatchSize ?? defaultBatch))
  const positiveTtls = [claimedCallbackTtlMs, unclaimedCallbackTtlMs].filter(ttl => ttl > 0)
  const minTtl = positiveTtls.length > 0 ? Math.min(...positiveTtls) : DEFAULT_PRUNE_INTERVAL_MS
  const pruneIntervalMs = Math.max(
    1,
    Math.trunc(options.pruneIntervalMs ?? Math.min(DEFAULT_PRUNE_INTERVAL_MS, minTtl)),
  )
  return {
    profile,
    defaultImmediateMs: immediateMs,
    defaultWindowMs,
    defaultAllowlist,
    maxStoredRejections,
    maxClaimedCallbacks,
    maxUnclaimedCallbacks,
    claimedCallbackTtlMs,
    unclaimedCallbackTtlMs,
    maxCallbacksPerToken,
    maxCallbacksPerRun,
    maxProtectedCallbacks,
    ipRateLimiter,
    pruneBatchSize,
    pruneIntervalMs,
    maxCachedTokenCounts: MAX_CACHED_TOKEN_COUNTS,
    maxCachedRunCounts: MAX_CACHED_RUN_COUNTS,
  }
}

export class OobRelay extends OobRelayCorrelator {
  constructor(options: OobRelayOptions = {}) {
    super(options, resolveOobRelaySettings(options))
  }
}

// Boundary-facing relay module port (`canary-broker.ts` builds and starts its relay through it).
const oobRelayModule = {
  OobRelay,
  OobProfileError,
  resolveOobRelayProfile,
  assertPublicProfileStartable,
  normalizePublicBaseUrl,
}
registerOobRelayModule(oobRelayModule)

declare module '../core/ports/storage-boundary-ports.ts' {
  interface StorageBoundaryTypeRegistry {
    oobRelayModule: typeof oobRelayModule
  }
}

/** Compact board-safe summary: no tokens, artifacts, or callback payloads. */
export function summarizeOobRelayStatus(status: OobRelayStatus): Record<string, unknown> {
  return {
    mode: status.mode,
    publicEnabled: status.publicEnabled,
    pending: status.pending,
    delivered: status.delivered,
    promoted: status.promoted,
    expired: status.expired,
    rejected: status.rejected,
    quotaDropped: status.quota.totalDropped,
    lastCallbackAt: status.lastCallbackAt,
    windowMs: status.windowMs,
    immediateMs: status.immediateMs,
    problems: status.problems.length,
  }
}
