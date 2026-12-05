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
import { classifyNextActionResponse, decodeNextFlightPayload, extractNextActionHeader } from '../../core/http/next-flight.ts'
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView } from '../operation-ir.ts'
import {
  assignArgs, headerCI, isRecord, outcomeFromHttpStatus, parseMultipartFields, setArg, slotsFromRecord, valueTypeOf,
} from './rest.ts'

const MAX_ACTION_ARGS = 32
/** Action ids are opaque URL-safe tokens (Next.js emits 40-42 hex chars); spaces, commas, quotes, CR/LF are rejected. */
const ACTION_ID_RE = /^[0-9a-z_-]{1,128}$/i
const NO_JS_ACTION_FIELD_RE = /^\$ACTION_ID_([0-9a-f]{8,128})$/i

/**
 * Decode a Server Action request: an unambiguous, well-formed `Next-Action` header, or a no-JS progressive-enhancement
 * multipart form post carrying exactly one `$ACTION_ID_<hex>` field. `null` otherwise (absent, conflicting, malformed).
 */
export function decodeNextActionRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const fields = parseMultipartFields(req)
  const formIds = new Set((fields ?? []).map(([k]) => NO_JS_ACTION_FIELD_RE.exec(k)?.[1]?.toLowerCase()).filter(Boolean))
  const header = extractNextActionHeader(req.headers)
  const actionId = header ?? (!Object.keys(req.headers).some(k => k.trim().toLowerCase() === 'next-action') && formIds.size === 1 ? [...formIds][0]! : null)
  if (actionId === null || !ACTION_ID_RE.test(actionId)) return null
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  if (Array.isArray(req.bodyJson)) {
    req.bodyJson.slice(0, MAX_ACTION_ARGS).forEach((v, i) => {
      setArg(args, `$${i}`, v)
      argSlots.push({ name: `$${i}`, location: 'body', valueType: valueTypeOf(v) })
    })
  } else if (isRecord(req.bodyJson)) {
    assignArgs(args, req.bodyJson)
    argSlots.push(...slotsFromRecord(req.bodyJson, 'body'))
  } else if (fields) {
    for (const [k, v] of fields) {
      if (Object.hasOwn(args, k)) continue
      setArg(args, k, v)
      argSlots.push({ name: k, location: 'body', valueType: 'string' })
    }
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
  if (cls === 'success') {
    const data = decodeNextFlightPayload(res.bodyText ?? '', headerCI(res.headers, 'content-type'), req.origin ?? null)
    return { outcome: 'ok', hasSubstantiveData: true, ...(data !== undefined ? { dataPayload: data } : {}) }
  }
  if (cls === 'rsc_error') return { outcome: 'error', hasSubstantiveData: false }
  const base = outcomeFromHttpStatus(res.status)
  if (base === 'denied') return { outcome: 'denied', denialReason: `http_${res.status}`, hasSubstantiveData: false }
  return { outcome: base === 'ok' ? 'error' : base, hasSubstantiveData: false }
}
