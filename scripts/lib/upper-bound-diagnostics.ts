/**
 * Secret-free structured failure evidence for `scripts/oracle-upper-bound.ts` (defensive QA verifier-ceiling runs).
 *
 * The runner tears down each case's run data dir, so failing rows used to carry only `{ rejectedBy, failedStage }`.
 * Before teardown we read two structured projections from the run's `Store`:
 *   - `detail`: a `<= 200` char `key=value` digest of the LAST `v9.option7.verify_result` event (allowlisted keys only);
 *   - `exchangeStatuses`: the last `16` broker exchanges as `{ persona, method, path, status }`.
 * Header / body / preview columns are never selected; query strings are dropped; known persona secrets and
 * token-shaped values are redacted.
 */
import type { SynthExecutionResult } from './synth-llm/execution-harness.ts'

export const UPPER_BOUND_DETAIL_MAX_CHARS = 200
export const UPPER_BOUND_EXCHANGE_STATUS_CAP = 16
const PATH_MAX_CHARS = 160
const REDACTED = '[redacted]'

export interface UpperBoundExchangeStatus {
  readonly persona: string | null
  readonly method: string
  readonly path: string
  readonly status: number
}

export interface UpperBoundCaseDiagnostics {
  readonly detail: string | null
  readonly exchangeStatuses: readonly UpperBoundExchangeStatus[]
}

/** Minimal read surface of the run `Store` (its SQLite client). */
export interface UpperBoundDiagnosticsStore {
  readonly client: {
    prepare(sql: string): { all(...params: unknown[]): unknown[] }
  }
}

/** Ordered allowlist of `verify_result` detail keys folded into the digest (never request/response material). */
const REJECT_DETAIL_KEYS = [
  'failedStage',
  'compositeFailedStage',
  'errorCode',
  'rejectedBy',
  'reason',
  'rejectClass',
  'oracleId',
  'offendingKey',
  'operationKey',
  'mode',
] as const
const CONFIRM_DETAIL_KEYS = ['oracleId', 'vulnClass', 'mode', 'roundsConfirmed'] as const

/** Redact known secrets and token-shaped values; collapse whitespace / control characters. */
export function scrubDiagnosticText(text: string, secrets: readonly string[]): string {
  let out = text
  for (const s of secrets) if (s && s.length >= 4) out = out.split(s).join(REDACTED)
  return (
    out
      .replace(/\b(bearer|basic)\s+\S+/gi, `$1 ${REDACTED}`)
      .replace(
        /\b(authorization|cookie|set-cookie|token|api[_-]?key|session|password|secret)\s*[:=]\s*[^\s&;,]+/gi,
        `$1=${REDACTED}`,
      )
      .replace(/\beyJ[\w-]+\.[\w-]+(?:\.[\w-]+)?/g, REDACTED)
      // Opaque 32+ char alnum runs mixing letters and digits (UUIDs, slug paths, snake_case reason codes survive).
      .replace(/(?=[A-Za-z0-9_+=]*\d)(?=[A-Za-z0-9_+=]*[A-Za-z])[A-Za-z0-9_+=]{32,}/g, REDACTED)
      .replace(/[\u0000-\u001f\u007f\s]+/g, ' ')
      .trim()
  )
}

function capChars(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`
}

/** `<= 200` char `key=value` digest of one `verify_result` event detail (allowlisted keys, scrubbed values). */
export function formatVerifyResultDetail(
  detail: Readonly<Record<string, unknown>>,
  secrets: readonly string[],
): string | null {
  const verified = detail.verified === true
  const parts: string[] = [verified ? 'confirmed' : 'rejected']
  const seen = new Set<string>()
  for (const key of verified ? CONFIRM_DETAIL_KEYS : REJECT_DETAIL_KEYS) {
    const raw = detail[key]
    if (typeof raw !== 'string' && typeof raw !== 'number') continue
    const value = scrubDiagnosticText(String(raw), secrets)
    if (!value || seen.has(value)) continue
    seen.add(value)
    parts.push(`${key}=${value}`)
  }
  return parts.length > 1 ? capChars(parts.join(' '), UPPER_BOUND_DETAIL_MAX_CHARS) : null
}

/** Path only (query / fragment dropped), scrubbed and capped. */
export function projectExchangePath(pathAndQuery: string, secrets: readonly string[]): string {
  const path = pathAndQuery.split(/[?#]/, 1)[0] || '/'
  return capChars(scrubDiagnosticText(path, secrets), PATH_MAX_CHARS)
}

function parseDetail(text: unknown): Record<string, unknown> | null {
  if (typeof text !== 'string' || !text) return null
  try {
    const v: unknown = JSON.parse(text)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  } catch {
    return null
  }
}

/** Read the secret-free diagnostics for `runId` (explicit column lists: header / body columns are never read). */
export function collectUpperBoundDiagnostics(
  storage: UpperBoundDiagnosticsStore,
  runId: string,
  secrets: readonly string[],
): UpperBoundCaseDiagnostics {
  const verifyRows = storage.client
    .prepare(
      "SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id DESC LIMIT 1",
    )
    .all(runId) as Array<{ detail?: unknown }>
  const last = parseDetail(verifyRows[0]?.detail)
  const exchangeRows = storage.client
    .prepare(
      'SELECT persona_handle, method, path_and_query, status FROM broker_exchanges WHERE run_id = ? ' +
        'ORDER BY created_at DESC, rowid DESC LIMIT ?',
    )
    .all(runId, UPPER_BOUND_EXCHANGE_STATUS_CAP) as Array<Record<string, unknown>>
  const exchangeStatuses = exchangeRows.reverse().map(row => ({
    persona:
      typeof row.persona_handle === 'string' && row.persona_handle
        ? scrubDiagnosticText(row.persona_handle, secrets)
        : null,
    method: String(row.method ?? '-')
      .toUpperCase()
      .slice(0, 16),
    path: projectExchangePath(String(row.path_and_query ?? ''), secrets),
    status: Number(row.status) || 0,
  }))
  return { detail: last ? formatVerifyResultDetail(last, secrets) : null, exchangeStatuses }
}

/** Top-5 secret-free `failedStage|reasonCode` tuples of a run's rejected verdicts. */
export function topRejectedAttempts(topRejected: SynthExecutionResult['topRejected']) {
  return Object.entries(topRejected)
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, 5)
    .map(([key, count]) => {
      const [failedStage = '-', reasonCode = '-'] = key.split('|')
      return { failedStage, reasonCode, count }
    })
}
