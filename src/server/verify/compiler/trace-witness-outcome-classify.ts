/**
 * Record-not-found classification for a replayed privileged control (witness replay, Lane P2).
 *
 * A backend that scopes writes by creator / record ownership commonly answers a privileged update on an
 * entity it filters out with an ORM record-not-found error wrapped in HTTP `500` (or a `2xx` RPC / GraphQL
 * error envelope). That is the same "control addressed a target this persona cannot reach" class as a
 * `404`/`410`, so the caller retries on a host-minted sibling twin instead of failing `non_retryable`.
 *
 * Classification is structural only — never message prose:
 *   1. HTTP `404` / `410`;
 *   2. the protocol codec's decoded outcome is `not_found` (GraphQL / tRPC / JSON-RPC structured envelopes);
 *   3. an error-envelope code slot (`code` / `errorCode` / `error_code` / `sqlState` / `sqlstate`) at a fixed
 *      envelope position carries a structured not-found code: the shared codec code map (`NOT_FOUND`, numeric
 *      `404`/`410`), tRPC `-32004`, Prisma `P2025` / `P2001`, SQLSTATE `02000` / `P0002`, or `NO_DATA_FOUND`.
 * Fail closed: any envelope code that decodes as a denial vetoes, a semantically `ok` response is never
 * not-found, and a root-level code counts only on a non-`2xx` (on a `2xx` the root is the data payload).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { classifyErrorCode, isRecord, parseJsonLoose } from '../../protocol/codecs/rest.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { TraceStep } from './trace-witness-plan.ts'

/** HTTP statuses that alone mean the addressed record is gone. */
const NOT_FOUND_STATUSES: ReadonlySet<number> = new Set([404, 410])

/** Structured ORM / SQL / RPC record-not-found codes (exact, case-insensitive code match; never prose). */
const RECORD_NOT_FOUND_CODES: ReadonlySet<string> = new Set([
  'P2025', // Prisma: record required by update / delete / connect not found
  'P2001', // Prisma: record searched for in the where condition does not exist
  '02000', // SQLSTATE no_data
  'P0002', // PL/pgSQL no_data_found
  'NO_DATA_FOUND', // Oracle / PL/SQL predefined exception
  '-32004', // tRPC NOT_FOUND (JSON-RPC style numeric code)
])

/** Keys that carry a machine-readable error code inside an error envelope. */
const CODE_KEYS: readonly string[] = ['code', 'errorCode', 'error_code', 'sqlState', 'sqlstate']

type CodeVerdict = 'not_found' | 'denied' | null

function codeVerdict(value: unknown): CodeVerdict {
  if (typeof value !== 'string' && typeof value !== 'number') return null
  const shared = classifyErrorCode(value)
  if (shared === 'denied' || shared === 'not_found') return shared
  return RECORD_NOT_FOUND_CODES.has(String(value).trim().toUpperCase()) ? 'not_found' : null
}

const child = (node: unknown, key: string): unknown => (isRecord(node) ? node[key] : undefined)

/** Fixed error-envelope positions under one error object (tRPC `json` wrap, RPC `data`, GraphQL `extensions`). */
function errorScopes(err: unknown): unknown[] {
  const json = child(err, 'json')
  return [
    err,
    json,
    child(json, 'data'),
    child(err, 'data'),
    child(err, 'meta'),
    child(err, 'cause'),
    child(err, 'extensions'),
  ]
}

/** Code-bearing objects of one response item; the root itself only when the response is a non-`2xx`. */
function envelopeScopes(item: unknown, includeRoot: boolean): unknown[] {
  const errors = child(item, 'errors')
  const listed = Array.isArray(errors) ? errors.flatMap(errorScopes) : []
  const rootScopes = includeRoot ? [...errorScopes(item), child(item, 'error')] : []
  return [...rootScopes, ...errorScopes(child(item, 'error')), ...listed]
}

function envelopeVerdict(body: string | null, includeRoot: boolean): CodeVerdict {
  const parsed = parseJsonLoose(body ?? undefined)
  const items = Array.isArray(parsed) ? parsed : [parsed]
  let found = false
  for (const scope of items.flatMap(it => envelopeScopes(it, includeRoot))) {
    if (!isRecord(scope)) continue
    for (const key of CODE_KEYS) {
      const verdict = codeVerdict(scope[key])
      if (verdict === 'denied') return 'denied'
      if (verdict === 'not_found') found = true
    }
  }
  return found ? 'not_found' : null
}

/**
 * True when the response says the control's addressed record was not found (gone, or filtered out for this
 * persona), decoded from HTTP status, the protocol codec, or a structured ORM / RPC error-envelope code.
 */
export function isRecordNotFoundOutcome(
  step: Pick<TraceStep, 'tpl'>,
  fact: Pick<HostExchangeFact, 'status' | 'responseHeaders' | 'rawResponseBody'>,
): boolean {
  const { status, responseHeaders: headers, rawResponseBody: body } = fact
  if (status === null) return false
  if (NOT_FOUND_STATUSES.has(status)) return true
  const decoded = decodeProtocolResponse(step.tpl.decoded, {
    status,
    headers,
    ...(body !== null ? { body } : {}),
  }).outcome
  if (decoded === 'ok' || decoded === 'denied') return false
  if (decoded === 'not_found') return true
  return envelopeVerdict(body, status < 200 || status >= 300) === 'not_found'
}
