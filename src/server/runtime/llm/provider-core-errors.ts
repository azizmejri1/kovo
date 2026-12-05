/**
 * Typed provider failure errors plus the HTTP/body helpers that build them (quota bodies,
 * Retry-After parsing, local request-mutation 400 diagnostics). Classification lives in `provider.ts`.
 */
import type { ProviderFailureKind } from '../../core/ports/llm-judge.ts'
import type { NamedSecret } from '../../redact.ts'
import { failureKindPolicy, type FailureStatusRule } from './failure-policy.ts'
import { redactProviderText } from './provider-stream.ts'

export interface ProviderFailureOptions {
  kind: ProviderFailureKind
  status?: number
  retryAfterMs?: number
  emitted?: boolean
  retryable?: boolean
  hard?: boolean
  profileId?: string
  cause?: unknown
}

export class ProviderFailureError extends Error {
  readonly kind: ProviderFailureKind
  readonly status?: number
  readonly retryAfterMs?: number
  readonly emitted: boolean
  readonly retryable: boolean
  readonly hard: boolean
  readonly profileId?: string

  constructor(message: string, opts: ProviderFailureOptions) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined)
    this.name = 'ProviderFailureError'
    this.kind = opts.kind
    this.status = opts.status
    this.retryAfterMs = opts.retryAfterMs
    this.emitted = Boolean(opts.emitted)
    this.hard = opts.hard ?? failureKindPolicy(opts.kind).hard
    this.retryable = opts.retryable ?? failureKindPolicy(opts.kind).retryable
    this.profileId = opts.profileId
  }
}

export class QuotaExhaustedError extends ProviderFailureError {
  override readonly status = 402
  constructor(
    message: string,
    opts: Omit<ProviderFailureOptions, 'kind' | 'status' | 'hard' | 'retryable'> = {},
  ) {
    super(message, { ...opts, kind: 'quota', status: 402, hard: true, retryable: false })
    this.name = 'QuotaExhaustedError'
  }
}

export class BudgetExceededError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BudgetExceededError'
  }
}

export class ProviderRequestMutationError extends Error {
  readonly status = 400
  constructor(message: string) {
    super(message)
    this.name = 'ProviderRequestMutationError'
  }
}

const LOCAL_MUTATION_400_PLACEHOLDER_RE = /\[persona:[^\]]+\]|\[redacted(?::[^\]]+)?\]/

const LOCAL_MUTATION_400_SCHEMA_RE =
  /(?:invalid_value|invalid_request_error|invalid enum|expected one of|must be one of|unknown (?:role|type|variant|field)|unrecognized|not valid json|\brole\b|\btool_choice\b|\breasoning(?:\.(?:effort|summary))?\b|\binput_text\b|\boutput_text\b)/i

export function extractConciseProviderErrorDetail(
  errText: string,
  key: string,
  secrets: readonly NamedSecret[],
): string {
  let detail = ''
  if (errText) {
    try {
      const parsed = JSON.parse(errText) as {
        error?: { message?: unknown } | string
        message?: unknown
      }
      if (parsed && typeof parsed === 'object') {
        if (
          parsed.error &&
          typeof parsed.error === 'object' &&
          typeof parsed.error.message === 'string'
        ) {
          detail = parsed.error.message
        } else if (typeof parsed.error === 'string') {
          detail = parsed.error
        } else if (typeof parsed.message === 'string') {
          detail = parsed.message
        }
      }
    } catch {
      detail = errText
    }
  }
  const normalized = detail.replace(/\s+/g, ' ').trim()
  if (!normalized) return ''
  return redactProviderText(normalized, key, secrets).slice(0, 200)
}

export function diagnoseLocalMutation400(
  errText: string,
  locallyMutated: boolean,
  key: string,
  secrets: readonly NamedSecret[],
): string | null {
  if (!errText) return null
  const echoesPlaceholder = LOCAL_MUTATION_400_PLACEHOLDER_RE.test(errText)
  const schemaFailureAfterMutation = locallyMutated && LOCAL_MUTATION_400_SCHEMA_RE.test(errText)
  if (!echoesPlaceholder && !schemaFailureAfterMutation) return null
  const detail = extractConciseProviderErrorDetail(errText, key, secrets)
  return detail
    ? `Local provider request mutation caused HTTP 400: ${detail}`
    : 'Local provider request mutation caused HTTP 400 (provider rejected locally modified request payload).'
}

export function isQuotaBody(body: string): boolean {
  const lower = body.toLowerCase()
  if (
    /(?:requests? per minute|tokens? per minute|rpm|tpm|rate.?limit.*retry)/i.test(lower) &&
    !/(?:insufficient|quota|credit|balance|billing|spend.?limit|exceeded your current quota)/i.test(
      lower,
    )
  ) {
    return false
  }
  return /(?:insufficient[_\s]?(?:credits?|quota|balance|funds)|exceeded your current quota|billing|spend.?limit|credit.?limit|out of credits)/i.test(
    lower,
  )
}

export function parseRetryAfterMs(
  headerValue: string | null | undefined,
  nowMs = Date.now(),
): number | undefined {
  if (!headerValue) return undefined
  const trimmed = headerValue.trim()
  if (!trimmed) return undefined
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed)
    return Number.isFinite(seconds) && seconds >= 0 ? Math.round(seconds * 1000) : undefined
  }
  const timestamp = Date.parse(trimmed)
  if (!Number.isFinite(timestamp)) return undefined
  return Math.max(0, timestamp - nowMs)
}

export type FailureContext = {
  emitted: boolean
  profileId?: string
  cause?: Error
  retryAfterMs?: number
}

/** Typed failure for an HTTP status rule from `FAILURE_POLICY` (quota always surfaces as `QuotaExhaustedError`). */
export function failureFromStatusRule(
  rule: FailureStatusRule,
  status: number,
  msg: string,
  ctx: FailureContext,
): ProviderFailureError {
  const message = msg || (rule.message ?? `The model provider returned HTTP ${status}.`)
  if (rule.kind === 'quota')
    return new QuotaExhaustedError(message, {
      emitted: ctx.emitted,
      profileId: ctx.profileId,
      cause: ctx.cause,
    })
  return new ProviderFailureError(message, {
    kind: rule.kind,
    status,
    retryAfterMs: rule.carriesRetryAfter ? ctx.retryAfterMs : undefined,
    emitted: ctx.emitted,
    retryable: rule.retryable,
    hard: rule.hard,
    profileId: ctx.profileId,
    cause: ctx.cause,
  })
}

/** Typed failure for a kind with its `FAILURE_POLICY` default retryability/hardness. */
export function failureFromKind(
  kind: ProviderFailureKind,
  msg: string,
  ctx: FailureContext,
  extra: { status?: number; retryAfterMs?: number } = {},
): ProviderFailureError {
  const { retryable, hard } = failureKindPolicy(kind)
  return new ProviderFailureError(msg, {
    kind,
    status: extra.status,
    retryAfterMs: extra.retryAfterMs,
    emitted: ctx.emitted,
    retryable,
    hard,
    profileId: ctx.profileId,
    cause: ctx.cause,
  })
}

export function withProviderFailureContext(
  failure: ProviderFailureError,
  opts: { emitted?: boolean; profileId?: string },
): ProviderFailureError {
  const nextEmitted = opts.emitted ?? failure.emitted
  const nextProfileId = opts.profileId ?? failure.profileId
  if (nextEmitted === failure.emitted && nextProfileId === failure.profileId) return failure
  if (failure instanceof QuotaExhaustedError || failure.kind === 'quota') {
    return new QuotaExhaustedError(failure.message, {
      retryAfterMs: failure.retryAfterMs,
      emitted: nextEmitted,
      profileId: nextProfileId,
      cause: failure.cause,
    })
  }
  return new ProviderFailureError(failure.message, {
    kind: failure.kind,
    status: failure.status,
    retryAfterMs: failure.retryAfterMs,
    emitted: nextEmitted,
    retryable: failure.retryable,
    hard: failure.hard,
    profileId: nextProfileId,
    cause: failure.cause,
  })
}
