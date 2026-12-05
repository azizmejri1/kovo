/**
 * `EgressGateway` shared wire helpers: default budgets, hop-by-hop / cross-origin header sets,
 * null-prototype header parsing, request body normalization, response decompression, and
 * kill-switch signal binding.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { Duplex } from 'node:stream'
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'

// ---------------------------------------------------------------------------
// Defaults & Header Sets
// ---------------------------------------------------------------------------

export const DEFAULT_TIMEOUT_MS = 15_000
export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

export const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

export const CROSS_ORIGIN_STRIP_HEADERS = new Set([
  'authorization',
  'cookie',
  'proxy-authorization',
])

// ---------------------------------------------------------------------------
// Header / Body Helpers
// ---------------------------------------------------------------------------

export function headersToRecord(initHeaders?: HeadersInit): Record<string, string> {
  const record: Record<string, string> = {}
  new Headers(initHeaders).forEach((value, key) => {
    record[key] = value
  })
  return record
}

export const RESERVED_PROTO_HEADER_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

const SINGLE_VALUE_HTTP_HEADERS = new Set([
  'age',
  'authorization',
  'content-length',
  'content-type',
  'etag',
  'expires',
  'from',
  'host',
  'if-modified-since',
  'if-unmodified-since',
  'last-modified',
  'location',
  'max-forwards',
  'proxy-authorization',
  'referer',
  'retry-after',
  'server',
  'user-agent',
])

export function isReservedProtoHeaderKey(name: string): boolean {
  return RESERVED_PROTO_HEADER_KEYS.has(name.toLowerCase())
}

/**
 * R3-C-1: Parse Node's flat `IncomingMessage.rawHeaders` array directly into a null-prototype
 * `IncomingHttpHeaders` map, skipping reserved prototype accessor keys (`__proto__`, `constructor`,
 * `prototype`). Never touches Node's lazy `IncomingMessage.headers` getter, which assigns onto a
 * plain object and throws `ERR_PROTO_ACCESS` when an upstream sends a reserved header name.
 */
export function parseRawHeadersNullProto(
  rawHeaders: readonly string[] | undefined,
): IncomingHttpHeaders {
  const out = Object.create(null) as IncomingHttpHeaders
  if (!Array.isArray(rawHeaders)) return out
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const lower = String(rawHeaders[i]).toLowerCase()
    if (!lower || RESERVED_PROTO_HEADER_KEYS.has(lower)) continue
    const value = String(rawHeaders[i + 1])
    if (lower === 'set-cookie') {
      const existing = out['set-cookie']
      if (Array.isArray(existing)) existing.push(value)
      else out['set-cookie'] = [value]
    } else if (lower === 'cookie') {
      out.cookie = out.cookie !== undefined ? `${out.cookie}; ${value}` : value
    } else if (SINGLE_VALUE_HTTP_HEADERS.has(lower)) {
      if (out[lower] === undefined) out[lower] = value
    } else {
      const existing = out[lower]
      out[lower] = existing === undefined ? value : `${existing}, ${value}`
    }
  }
  return out
}

export function cloneNullProtoHeaders(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const out = Object.create(null) as IncomingHttpHeaders
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue
    if (RESERVED_PROTO_HEADER_KEYS.has(key.toLowerCase())) continue
    out[key] = Array.isArray(value) ? [...value] : value
  }
  return out
}

export function responseHeadersFromRawHeaders(rawHeaders: readonly string[] | undefined): Headers {
  const headers = new Headers()
  if (!Array.isArray(rawHeaders)) return headers
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i])
    const lower = name.toLowerCase()
    if (!lower || RESERVED_PROTO_HEADER_KEYS.has(lower)) continue
    headers.append(name, String(rawHeaders[i + 1]))
  }
  return headers
}

export async function normalizeRequestBody(
  body: BodyInit | null | undefined,
): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined
  if (typeof body === 'string') return Buffer.from(body, 'utf8')
  if (Buffer.isBuffer(body)) return body
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  if (body instanceof ArrayBuffer) return Buffer.from(body)
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8')
  if (typeof (body as Blob).arrayBuffer === 'function') {
    return Buffer.from(await (body as Blob).arrayBuffer())
  }
  return Buffer.from(String(body), 'utf8')
}

export function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308
}

export function bindEgressKillSwitchSignal(
  ks: GlobalKillSwitch,
  signal: AbortSignal | null | undefined,
  tenantId: string | null,
): { signal: AbortSignal; release: () => void } {
  return ks.bindSignal(signal ?? new AbortController().signal, tenantId)
}

export function createResponseDecompressor(
  rawEncoding: string | string[] | undefined,
): { decoder: Duplex; encoding: string } | null {
  const encoding = (Array.isArray(rawEncoding) ? rawEncoding.join(', ') : (rawEncoding ?? ''))
    .toLowerCase()
    .trim()
  if (encoding === 'gzip' || encoding === 'x-gzip') return { decoder: createGunzip(), encoding }
  if (encoding === 'deflate') return { decoder: createInflate(), encoding }
  if (encoding === 'br') return { decoder: createBrotliDecompress(), encoding }
  return null
}

/**
 * Strip RFC 9110/9113 hop-by-hop headers (plus any header names listed in `Connection` and
 * `:pseudo-headers` / `host`) before sending an HTTP/2 request (`C-1`).
 */
export function stripHttp2HopByHopHeaders(
  headers: Record<string, string> | undefined,
): Record<string, string> {
  const connectionListed = new Set<string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.toLowerCase() !== 'connection') continue
    for (const token of v.split(',')) {
      const name = token.trim().toLowerCase()
      if (name) connectionListed.add(name)
    }
  }
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.trimStart().startsWith(':')) continue
    const lower = k.toLowerCase()
    if (lower === 'host' || HOP_BY_HOP_HEADERS.has(lower) || connectionListed.has(lower)) continue
    out[lower] = v
  }
  return out
}

/**
 * Shared transport catch path: returns the error to throw. A kill-switch trip (the bound signal's
 * reason, or a switch that is now active, which throws here) wins over the transport error it
 * caused; any other error is returned as-is.
 */
export function killSwitchAwareEgressError(
  ks: GlobalKillSwitch,
  tenantId: string | null,
  signal: AbortSignal,
  err: unknown,
): unknown {
  if (signal.aborted && signal.reason instanceof KillSwitchTrippedError) {
    return signal.reason
  }
  if (ks.isActive(tenantId)) ks.assertAllowed(tenantId)
  return err
}
