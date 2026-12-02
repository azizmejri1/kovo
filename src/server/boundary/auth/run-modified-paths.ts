import { normalizeScopeOrigin } from '../../core/scope/policy.ts'

/** Broker exchange columns needed to decide whether a run modified a route. */
export interface RunWriteExchangeRow {
  origin: string
  method: string
  pathAndQuery: string
  status: number
}

const READ_ONLY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** Only a 2xx/3xx answer to a state-changing request is treated as a route modification. */
export function isRunMutationExchange(row: Pick<RunWriteExchangeRow, 'method' | 'status'>): boolean {
  const method = typeof row.method === 'string' ? row.method.trim().toUpperCase() : ''
  if (!method || READ_ONLY_METHODS.has(method)) return false
  return Number.isInteger(row.status) && row.status >= 200 && row.status < 400
}

/**
 * C7-B: Build the origin-scoped modified-path set that guards unattended browser session refresh.
 *
 * Every entry is `<normalizedRequestOrigin><pathAndQuery>`, scoped to the origin the write was
 * SENT to. The redirect/final origin is never paired with the request path: a write to origin B
 * that redirects to origin A did not modify that path on A, and pairing them used to lock out
 * persona refresh on A's `/`. Rejected writes (4xx/5xx) and read-only methods are ignored.
 */
export function collectRunModifiedPaths(rows: Iterable<RunWriteExchangeRow>): string[] {
  const modified = new Set<string>()
  for (const row of rows) {
    if (!isRunMutationExchange(row)) continue
    const path = row.pathAndQuery?.trim()
    if (!path || !path.startsWith('/') || path.startsWith('//')) continue
    const origin = normalizeScopeOrigin(row.origin)
    if (origin) modified.add(`${origin}${path}`)
  }
  return [...modified]
}
