/**
 * Recall v11 auto-choreography: honest `priv_control` evidence for NON-IDEMPOTENT mutations.
 *
 * Replaying the probe's exact request as the privileged persona AFTER the probe fails for creates with a unique field
 * (`409` against the probe's just-created row) and deletes of an object the probe already removed (`404`), which
 * leaves the kernel with `missing_privileged_control`. Two host capabilities fix that class without touching the kernel:
 *   1. reuse an EARLIER 2xx exchange by a higher-ranked same-tenant peer on the probe's exact concrete target;
 *   2. for REST creates that collide, retry both legs with distinct unique-field suffixes (REST controls are bound by
 *      op + path + query, so the body perturbation keeps the same concrete target).
 * The kernel's ordering / same-target / 2xx / role checks still adjudicate every cited exchange untouched.
 */
import { randomBytes } from 'node:crypto'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../adjudicator/v11-claim-adjudicator.ts'

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
/** Status codes a replayed create returns when it collides with the probe's just-created unique row. */
const UNIQUE_CONFLICT_STATUSES: ReadonlySet<number> = new Set([400, 409, 422])
const UNIQUE_FIELD_KEYS: ReadonlySet<string> = new Set(['email', 'emailaddress', 'username', 'login', 'handle', 'slug', 'name'])
const HOST_MARKER_RE = /kovo_(?:rb|tc|canary)_/
const DELETE_OP_RE = /(?:^|[._/-])(?:delete|remove|destroy|purge)(?:$|[._/-])/i

export interface ReusablePrivilegedControlQuery {
  readonly factLog: HostFactLog; readonly termFact: HostExchangeFact; readonly termDecoded: DecodedRequest
  /** Normalized handles of higher-ranked same-tenant peers (the only personas that may supply a privileged control). */
  readonly peerHandles: ReadonlySet<string>
  /** Resolve an exchange actor to its canonical normalized persona handle. */
  readonly handleOf: (actor: string | null) => string
  readonly probeTenant: string; readonly preferHandle?: string
}

/**
 * Earlier 2xx exchange by a higher-ranked same-tenant peer on the probe's EXACT concrete target (same op and
 * path+query; plus identical request body on multiplexed tRPC / GraphQL / RPC transports) that precedes the probe.
 * Stricter than the kernel's own `sameConcreteTarget` / ordering checks. Latest match wins; `preferHandle` first.
 */
export function findReusablePrivilegedControl(q: ReusablePrivilegedControlQuery): HostExchangeFact | null {
  const { termFact, termDecoded } = q, termBody = parseJsonSafe(termFact.rawRequestBody)
  const sameBody = (raw: string | null): boolean => termDecoded.transport === 'rest' || (raw ?? '') === (termFact.rawRequestBody ?? '')
    || (termBody !== undefined && JSON.stringify(parseJsonSafe(raw)) === JSON.stringify(termBody))
  const hits = q.factLog.orderedExchanges().filter(f => {
    if (f.exchangeId === termFact.exchangeId || f.seq >= termFact.seq || !q.peerHandles.has(q.handleOf(f.actor))) return false
    const status = f.status
    if (status === null || status < 200 || status >= 300 || norm(f.origin) !== norm(termFact.origin) || f.method.toUpperCase() !== termFact.method.toUpperCase()) return false
    if ((f.actorTenant && norm(f.actorTenant) !== q.probeTenant) || f.pathAndQuery !== termFact.pathAndQuery || !sameBody(f.rawRequestBody)) return false
    const dec = decodeProtocolRequest({ origin: f.origin, method: f.method, path: f.pathAndQuery, headers: f.requestHeaders, ...(f.rawRequestBody !== null ? { body: f.rawRequestBody } : {}) })
    if (dec.operationKey !== termDecoded.operationKey) return false
    const json = parseJsonSafe(f.rawResponseBody)
    return decodeProtocolResponse(dec, { status, headers: f.responseHeaders, ...(f.rawResponseBody !== null ? { body: f.rawResponseBody } : {}), ...(json !== undefined ? { json } : {}) }).outcome === 'ok'
  })
  const preferred = q.preferHandle ? hits.filter(f => q.handleOf(f.actor) === norm(q.preferHandle)) : []
  return (preferred.length ? preferred : hits).at(-1) ?? null
}

/** Suffix unique-ish JSON string fields (email local part, username / slug / name) so a control replay cannot collide. */
function perturbUniqueFields(rawBody: string | undefined, tag: string): string | undefined {
  const json = parseJsonSafe(rawBody ?? null)
  if (!json || typeof json !== 'object') return undefined
  let changed = false
  const walk = (node: unknown, depth: number): unknown => {
    if (depth > 6 || !node || typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(n => walk(n, depth + 1))
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (typeof v === 'string' && v.trim() && UNIQUE_FIELD_KEYS.has(k.trim().toLowerCase().replace(/[_-]/g, '')) && !HOST_MARKER_RE.test(v)) {
        const at = v.lastIndexOf('@')
        out[k] = at > 0 ? `${v.slice(0, at)}-${tag}${v.slice(at)}` : `${v}-${tag}`
        changed = true
      } else out[k] = walk(v, depth + 1)
    }
    return out
  }
  const out = walk(json, 0)
  return changed ? JSON.stringify(out) : undefined
}

/**
 * Replay the privileged control leg; when a REST create collided with the probe's unique row (`400` / `409` / `422`),
 * retry it once with a unique-field-suffixed body and give the probe replay its own distinct suffix. Any other
 * transport / op / status, or a body without a unique field, returns the verbatim attempt. Multiplexed transports are
 * never perturbed: the kernel binds their controls by identical body.
 */
export async function privilegedReplayWithConflictRetry<R extends { readonly body?: string }, S extends { readonly ok: boolean; readonly status: number }>(input: {
  readonly termDecoded: DecodedRequest; readonly method: string; readonly privReq: R; readonly probeReq: R
  readonly send: (label: string, req: R) => Promise<S | null>
}): Promise<{ readonly privRes: S | null; readonly probeReq: R }> {
  const { termDecoded, privReq, probeReq } = input, first = await input.send('priv_control', privReq)
  if (!first || first.ok || !UNIQUE_CONFLICT_STATUSES.has(first.status) || termDecoded.transport !== 'rest' || input.method.toUpperCase() !== 'POST'
    || DELETE_OP_RE.test(termDecoded.operationKey)) return { privRes: first, probeReq }
  const privBody = perturbUniqueFields(privReq.body, `kcp${randomBytes(4).toString('hex')}`)
  const probeBody = perturbUniqueFields(probeReq.body, `kca${randomBytes(4).toString('hex')}`)
  if (!privBody || !probeBody) return { privRes: first, probeReq }
  return { privRes: await input.send('priv_control_perturbed', { ...privReq, body: privBody }), probeReq: { ...probeReq, body: probeBody } }
}
