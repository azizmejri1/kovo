/**
 * V10-P1 tRPC codec: `/<prefix>/trpc/<proc[,proc]>` (+ `?batch=1`), SuperJSON `{ json, meta }` unwrap, batch
 * sub-operations, and error envelopes (`data.code` / numeric codes / `httpStatus`) -> semantic outcomes, so a
 * `200`/`207` batch carrying `UNAUTHORIZED` is never a success. Pure, sync, zero I/O, static regex literals only.
 */
import type { ArgSlot, CodecRequestMatch, CodecResponseDecode, ProtocolRequestView, ProtocolResponseView, SemanticOutcome } from '../operation-ir.ts'
import { classifyErrorObject, isRecord, isSubstantive, outcomeFromHttpStatus, parseJsonLoose, slotsFromRecord, valueTypeOf, worstOutcome } from './rest.ts'

const PROC_RE = /^[A-Za-z_$][\w$-]*(?:\.[A-Za-z_$][\w$-]*)*$/
const PRIMITIVE_RE = /^(?:-?\d[\d.eE+-]*|true|false|null)$/
const MAX_BATCH = 32
/** tRPC's JSON-RPC-style numeric error codes. */
const NUMERIC_CODES: ReadonlyMap<number, SemanticOutcome> = new Map([
  [-32001, 'denied'], [-32003, 'denied'], [-32004, 'not_found'], [-32600, 'invalid'], [-32700, 'invalid'], [-32022, 'invalid'], [-32012, 'invalid'],
])

/** Strip a SuperJSON `{ json, meta? }` wrapper; any other value passes through. */
function unwrapSuperJson(value: unknown): unknown {
  if (isRecord(value) && 'json' in value && Object.keys(value).every(k => k === 'json' || k === 'meta')) return value.json
  return value
}

/** THE shared tRPC route rule: `trpc` is the penultimate segment; the full (untruncated) procedure list, else `null`. */
export function trpcProceduresOf(path: string): string[] | null {
  const segs = (path.split('?')[0] ?? '').split('/').filter(Boolean)
  if (segs.length < 2 || segs.map(s => s.toLowerCase()).lastIndexOf('trpc') !== segs.length - 2) return null
  const procs = segs[segs.length - 1]!.split(',').map(p => p.trim()).filter(Boolean)
  return procs.length > 0 && procs.every(p => PROC_RE.test(p)) ? procs : null
}

/** JSON input incl. bare primitives (`42`, `true`, `null`); `undefined` when absent / malformed. */
function parseInput(text: string | undefined): unknown {
  const t = text?.trim() ?? ''
  try { return PRIMITIVE_RE.test(t) ? JSON.parse(t) : parseJsonLoose(t) } catch { return undefined }
}

/** Decode a tRPC request; `null` unless the path ends in `trpc/<procedure[,procedure...]>`. */
export function decodeTrpcRequest(req: ProtocolRequestView): CodecRequestMatch | null {
  const segs = req.pathTemplate.split('/').filter(Boolean)
  const procs = trpcProceduresOf(req.pathTemplate)
  if (!procs) return null
  const idx = segs.length - 2
  const isBatch = procs.length > 1 || req.query.batch === '1' || req.query.batch === 'true'
  // Position-preserving batch pathTemplate & opId so slot-swapped batches never bind across different procedures.
  const pathTemplate = `/${[...segs.slice(0, idx + 1), procs.join(',')].join('/')}`
  const location: ArgSlot['location'] = req.method === 'GET' ? 'query' : 'body'
  const rawInput = req.method === 'GET' ? parseInput(req.query.input) : (req.bodyJson ?? parseInput(req.bodyText))
  // An oversized batch keeps its exact identity but exposes no arg slots (fail closed, never truncated).
  const inputs: unknown[] = procs.length > MAX_BATCH ? [] : isBatch
    ? procs.map((_, i) => (Array.isArray(rawInput) ? rawInput[i] : isRecord(rawInput) ? rawInput[String(i)] : undefined))
    : [rawInput]
  const args: Record<string, unknown> = {}
  // Own-property defines: a wire `__proto__` key is kept as data, never a prototype mutation.
  const put = (k: string, value: unknown) => Object.defineProperty(args, k, { value, enumerable: true, writable: true, configurable: true })
  const argSlots: ArgSlot[] = []
  inputs.forEach((raw, i) => {
    const input = unwrapSuperJson(raw)
    const prefix = isBatch ? `${i}.` : ''
    if (isRecord(input)) {
      for (const [k, v] of Object.entries(input)) put(`${prefix}${k}`, v)
      argSlots.push(...slotsFromRecord(input, location, prefix))
    } else if (input !== undefined) {
      put(`${prefix}input`, input)
      argSlots.push({ name: `${prefix}input`, location, valueType: valueTypeOf(input) })
    }
  })
  const subOperations = procs.map(p => `trpc:${p}`)
  return {
    opId: isBatch ? `trpc:batch:${procs.join(',')}` : `trpc:${procs[0]}`, isReadOperation: req.method === 'GET',
    ...(isBatch ? { isBatch: true, subOperations } : {}), args, argSlots, pathTemplate,
  }
}

interface OneDecode { readonly outcome: SemanticOutcome; readonly reason?: string; readonly substantive: boolean; readonly data?: unknown }

function decodeOne(item: unknown, status: number): OneDecode {
  const httpBase = outcomeFromHttpStatus(status)
  if (!isRecord(item)) return { outcome: httpBase === 'ok' ? 'error' : httpBase, substantive: false }
  if (item.error !== undefined && item.error !== null) {
    const err = unwrapSuperJson(item.error)
    const hit = classifyErrorObject(err)
    if (hit) return { outcome: hit.outcome, reason: hit.reason, substantive: false }
    const numeric = isRecord(err) && typeof err.code === 'number' ? NUMERIC_CODES.get(err.code) : undefined
    if (numeric) return { outcome: numeric, reason: `trpc_${String((err as Record<string, unknown>).code)}`, substantive: false }
    return { outcome: httpBase === 'ok' ? 'error' : httpBase, reason: 'trpc_error', substantive: false }
  }
  if (isRecord(item.result)) {
    const data = unwrapSuperJson(item.result.data)
    return { outcome: httpBase === 'ok' ? 'ok' : httpBase, substantive: isSubstantive(data), data }
  }
  return { outcome: httpBase === 'ok' ? 'error' : httpBase, reason: 'unrecognized_envelope', substantive: false }
}

/** Classify a tRPC response (single or batched, incl. `207` multi-status), fail-closed on unknown envelopes. */
export function decodeTrpcResponse(res: ProtocolResponseView, isBatch: boolean): CodecResponseDecode {
  if (res.json === undefined) {
    const base = outcomeFromHttpStatus(res.status)
    return { outcome: base === 'ok' ? 'error' : base, ...(base === 'denied' ? { denialReason: `http_${res.status}` } : {}), hasSubstantiveData: false }
  }
  // tRPC batches answer 207 Multi-Status; per-item envelopes carry the real outcome.
  const status = isBatch && res.status === 207 ? 200 : res.status
  // v10 streaming batches answer `{"0":..,"1":..}` (gaps are non-envelopes). Non-canonical (`00`) or mixed digit keys
  // and > MAX_BATCH items fail closed: an element is never dropped or truncated.
  const json = res.json as Record<string, unknown>, keys = isBatch && isRecord(json) ? Object.keys(json) : []
  const digits = keys.filter(k => /^\d+$/.test(k)), n = digits.reduce((m, k) => Math.max(m, Number(k) + 1), 0)
  const items = Array.isArray(json) ? json : n > 0 ? Array.from({ length: Math.min(n, MAX_BATCH + 1) }, (_, i) => json[i]) : null
  if ((n > 0 && (digits.length < keys.length || digits.some(k => /^0\d/.test(k)))) || (items && items.length > MAX_BATCH)) {
    return { outcome: 'error', hasSubstantiveData: false }
  }
  const decoded = (items ?? [res.json]).map(it => decodeOne(it, status))
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  const payload = items ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  return {
    outcome, ...(outcome === 'denied' ? { denialReason: reason ?? `http_${res.status}` } : {}),
    hasSubstantiveData: decoded.some(d => d.substantive), ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}
