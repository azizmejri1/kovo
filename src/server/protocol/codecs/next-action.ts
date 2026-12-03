/**
 * V10-P1 Next.js Server Action codec — a request carrying an unambiguous `Next-Action` header is the
 * logical operation `next-action:<actionId>` scoped to its page path (`POST /settings#next-action:<id>`),
 * so two actions posted to the same page never share negative-cache or dedup state.
 *
 * Response classification delegates to the single authoritative Flight classifier
 * (`classifyNextActionResponse` in `core/http/next-flight.ts`) and is fail-closed: auth redirects and
 * RSC auth-denial frames are `denied`; RSC error frames, stale action ids, and any unrecognized 2xx
 * shape are never `ok`. Defensive QA framing only; pure, synchronous, zero I/O.
 */
import { classifyNextActionResponse, extractNextActionHeader } from '../../core/http/next-flight.ts'
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView } from '../operation-ir.ts'
import { headerCI, isRecord, outcomeFromHttpStatus, slotsFromRecord, valueTypeOf } from './rest.ts'

const MAX_ACTION_ARGS = 32

/** Decode a Server Action request; `null` unless exactly one non-empty `Next-Action` value is present. */
export function decodeNextActionRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const actionId = extractNextActionHeader(req.headers)
  if (actionId === null) return null
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  if (Array.isArray(req.bodyJson)) {
    req.bodyJson.slice(0, MAX_ACTION_ARGS).forEach((v, i) => {
      args[`$${i}`] = v
      argSlots.push({ name: `$${i}`, location: 'body', valueType: valueTypeOf(v) })
    })
  } else if (isRecord(req.bodyJson)) {
    Object.assign(args, req.bodyJson)
    argSlots.push(...slotsFromRecord(req.bodyJson, 'body'))
  }
  return { opId: `next-action:${actionId.toLowerCase()}`, isReadOperation: false, args, argSlots }
}

/** Classify a Server Action response via the shared Flight classifier; unrecognized shapes fail closed. */
export function decodeNextActionResponse(req: ProtocolRequestView, res: ProtocolResponseView): CodecResponseDecode {
  if (headerCI(res.headers, 'x-nextjs-action-not-found')) return { outcome: 'invalid', hasSubstantiveData: false }
  const cls = classifyNextActionResponse({
    status: res.status, headers: res.headers, body: res.bodyText ?? null, requestHeaders: req.headers,
    ...(req.origin ? { requestOrigin: req.origin } : {}),
  })
  if (cls === 'auth_redirect' || cls === 'rsc_auth_denial') return { outcome: 'denied', denialReason: cls, hasSubstantiveData: false }
  if (cls === 'success') return { outcome: 'ok', hasSubstantiveData: true }
  if (cls === 'rsc_error') return { outcome: 'error', hasSubstantiveData: false }
  const base = outcomeFromHttpStatus(res.status)
  if (base === 'denied') return { outcome: 'denied', denialReason: `http_${res.status}`, hasSubstantiveData: false }
  return { outcome: base === 'ok' ? 'error' : base, hasSubstantiveData: false }
}
