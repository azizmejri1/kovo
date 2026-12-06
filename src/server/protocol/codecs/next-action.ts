/**
 * V10-P1 Next.js Server Action codec — fail-closed Flight response classification, pure and zero I/O; a well-formed
 * `Next-Action` id is `next-action:<id>` scoped to its page path so actions on one page never share dedup state.
 */
import { classifyNextActionResponse, decodeNextFlightPayload, extractNextActionHeader } from '../../core/http/next-flight.ts'
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView } from '../operation-ir.ts'
import { assignArgs, headerCI, isRecord, isSubstantive, outcomeFromHttpStatus, parseMultipartFields, setArg, slotsFromRecord, valueTypeOf } from './rest.ts'

const MAX_ACTION_ARGS = 32
const ACTION_ID_RE = /^[0-9a-z_-]{1,128}$/i
const NO_JS_ACTION_FIELD_RE = /^\$ACTION_ID_([0-9a-f]{8,128})$/i
const NESTED_ARG_MAX = 64
const NESTED_ARG_DEPTH = 8
const ARG_PROTO_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])

function nestedArgSlots(v: unknown, p: string, out: ArgSlot[], d = 0): void {
  if (out.length >= NESTED_ARG_MAX || d >= NESTED_ARG_DEPTH) return
  const push = (x: unknown, name: string): void => {
    out.push({ name, location: 'body', valueType: valueTypeOf(x) })
    nestedArgSlots(x, name, out, d + 1)
  }
  if (Array.isArray(v)) for (let i = 0; i < Math.min(v.length, MAX_ACTION_ARGS); i += 1) push(v[i], `${p}[${i}]`)
  else if (isRecord(v)) for (const [k, x] of Object.entries(v)) if (!ARG_PROTO_KEYS.has(k) && out.length < NESTED_ARG_MAX) push(x, `${p}.${k}`)
}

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
      nestedArgSlots(v, `$${i}`, argSlots)
    })
  } else if (isRecord(req.bodyJson)) {
    assignArgs(args, req.bodyJson)
    argSlots.push(...slotsFromRecord(req.bodyJson, 'body'))
    for (const [k, v] of Object.entries(req.bodyJson)) nestedArgSlots(v, k, argSlots)
  } else if (fields) {
    for (const [k, v] of fields) {
      if (Object.hasOwn(args, k)) continue
      setArg(args, k, v)
      argSlots.push({ name: k, location: 'body', valueType: 'string' })
    }
  }
  return { opId: `next-action:${actionId.toLowerCase()}`, isReadOperation: false, args, argSlots }
}

export function decodeNextActionResponse(req: ProtocolRequestView, res: ProtocolResponseView): CodecResponseDecode {
  if (headerCI(res.headers, 'x-nextjs-action-not-found')) return { outcome: 'invalid', hasSubstantiveData: false }
  const cls = classifyNextActionResponse({
    status: res.status, headers: res.headers, body: res.bodyText ?? null, requestHeaders: req.headers,
    ...(req.origin ? { requestOrigin: req.origin } : {}),
  })
  if (cls === 'auth_redirect' || cls === 'rsc_auth_denial') return { outcome: 'denied', denialReason: cls, hasSubstantiveData: false }
  if (cls === 'success') {
    const data = decodeNextFlightPayload(res.bodyText ?? '', headerCI(res.headers, 'content-type'), req.origin ?? null, true)
    return { outcome: 'ok', hasSubstantiveData: isSubstantive(data), ...(data !== undefined ? { dataPayload: data } : {}) }
  }
  if (cls === 'rsc_error') return { outcome: 'error', hasSubstantiveData: false }
  const base = outcomeFromHttpStatus(res.status)
  if (base === 'denied') return { outcome: 'denied', denialReason: `http_${res.status}`, hasSubstantiveData: false }
  return { outcome: base === 'ok' ? 'error' : base, hasSubstantiveData: false }
}
