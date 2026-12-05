/**
 * Request-broker pure helpers shared across layers: multipart encoding, caller-header
 * canonicalization, redirect header stripping, HTTP/2 hop-by-hop headers, and the public-root
 * observation classifiers (security headers, CORS, Set-Cookie summaries).
 *
 * Split out of `broker-http.ts` / `broker-race.ts` (behavior-preserving, verbatim moves).
 */
import { randomBytes } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { referrerPolicies } from '../../../domain.ts'
import { containsWebshellSignature } from '../../../replay-spec.ts'
import { isBehavioralIdentityCookie } from '../identity/cookie-ablation.ts'
import {
  hasDestructiveContent,
  validateCallerHeaders,
  type ValidateCallerHeadersOptions,
} from './request-admission.ts'
import {
  BrokerDenied,
  type BrokerMultipartPart,
  type PublicObservation,
  type RawHttpResponse,
  type SetCookieSummary,
} from './broker-types.ts'

const maxMultipartBytes = 256 * 1024
const maxMultipartParts = 16

export const crossOriginSensitiveHeaders = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
])
const postToGetContentHeaders = new Set(['content-type', 'content-encoding', 'content-length'])

export function encodeMultipartParts(parts: readonly BrokerMultipartPart[]): {
  contentType: string
  body: string
} {
  if (parts.length === 0 || parts.length > maxMultipartParts) {
    throw new BrokerDenied(`multipartParts must contain between 1 and ${maxMultipartParts} parts.`)
  }
  let totalBytes = 0
  for (const part of parts) {
    if (!part.name || /[\r\n\0"]/.test(part.name) || part.name.length > 128) {
      throw new BrokerDenied('Invalid multipart part name.')
    }
    if (part.filename && (/[\r\n\0"]/.test(part.filename) || part.filename.length > 256)) {
      throw new BrokerDenied('Invalid multipart filename.')
    }
    if (!part.contentType || /[\r\n\0]/.test(part.contentType) || part.contentType.length > 128) {
      throw new BrokerDenied('Invalid multipart contentType.')
    }
    const serialized = `${part.name}\n${part.filename ?? ''}\n${part.contentType}\n${part.content}`
    if (hasDestructiveContent(serialized)) {
      throw new BrokerDenied('Multipart upload blocked by Kovo destructive-payload denylist.')
    }
    if (containsWebshellSignature(serialized)) {
      throw new BrokerDenied('Multipart upload blocked by Kovo webshell signature filter.')
    }
    totalBytes += Buffer.byteLength(part.content, 'utf8')
    if (totalBytes > maxMultipartBytes) {
      throw new BrokerDenied(`Multipart upload exceeds Kovo 256 KiB limit (${totalBytes} bytes).`)
    }
  }

  const boundary = `----KovoBoundary${randomBytes(12).toString('hex')}`
  const chunks: string[] = []
  for (const part of parts) {
    chunks.push(`--${boundary}\r\n`)
    const disposition = part.filename
      ? `Content-Disposition: form-data; name="${part.name}"; filename="${part.filename}"\r\n`
      : `Content-Disposition: form-data; name="${part.name}"\r\n`
    chunks.push(disposition)
    chunks.push(`Content-Type: ${part.contentType}\r\n\r\n`)
    chunks.push(part.content)
    chunks.push('\r\n')
  }
  chunks.push(`--${boundary}--\r\n`)
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: chunks.join(''),
  }
}

export function canonicalizeCallerHeaders(
  headers: Record<string, string> | undefined,
  options: ValidateCallerHeadersOptions = {},
): Record<string, string> {
  const checked = validateCallerHeaders(headers, options)
  if (!checked.ok) throw new BrokerDenied(checked.reason)
  return checked.headers
}

export function stripRedirectHeaders(
  headers: Record<string, string>,
  crossOrigin: boolean,
  postToGet: boolean,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    if (crossOrigin && crossOriginSensitiveHeaders.has(lower)) continue
    if (postToGet && postToGetContentHeaders.has(lower)) continue
    out[lower] = value
  }
  return out
}

export const H2_HOP_BY_HOP_HEADERS = new Set([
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

function header(headers: IncomingHttpHeaders, key: string): string | undefined {
  const value = headers[key]
  return Array.isArray(value) ? value.join(', ') : value
}

function referrerPolicy(value: string | undefined): PublicObservation['referrerPolicy'] {
  if (value === undefined) return 'absent'
  if (value.includes('"')) return 'unrecognized'
  const tokens = value.split(',').map(token => token.trim())
  return (
    tokens.findLast((token): token is (typeof referrerPolicies)[number] =>
      referrerPolicies.some(policy => policy === token),
    ) ?? 'unrecognized'
  )
}

function contentSecurityPolicy(
  headers: IncomingHttpHeaders,
): PublicObservation['contentSecurityPolicy'] {
  const enforced = header(headers, 'content-security-policy')
  const reportOnly = header(headers, 'content-security-policy-report-only')
  if (enforced !== undefined) return enforced.trim() ? 'enforced' : 'unrecognized'
  if (reportOnly !== undefined) return reportOnly.trim() ? 'report-only' : 'unrecognized'
  return 'absent'
}

function frameProtection(headers: IncomingHttpHeaders): PublicObservation['frameProtection'] {
  const csp = header(headers, 'content-security-policy')
  const xfo = header(headers, 'x-frame-options')
  const frameAncestors = Boolean(csp && /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(csp))
  const validXfo = Boolean(xfo && /^(?:deny|sameorigin)\s*$/i.test(xfo.split(',', 1)[0]))
  if (frameAncestors && validXfo) return 'both'
  if (frameAncestors) return 'csp-frame-ancestors'
  if (validXfo) return 'x-frame-options'
  if (xfo !== undefined) return 'unrecognized'
  return 'absent'
}

function serverDisclosure(headers: IncomingHttpHeaders): PublicObservation['serverDisclosure'] {
  if (header(headers, 'x-powered-by')) return 'technology'
  const server = header(headers, 'server')?.trim()
  if (!server) return 'absent'
  return /(?:\d|\/|next|express|php|asp\.net|nginx|apache)/i.test(server) ? 'technology' : 'generic'
}

function corsPolicy(
  headers: IncomingHttpHeaders,
  requestOrigin?: string,
): PublicObservation['corsPolicy'] | undefined {
  const acao = header(headers, 'access-control-allow-origin')?.trim()
  const acac = header(headers, 'access-control-allow-credentials')?.trim().toLowerCase() === 'true'
  if (!acao) return undefined
  if (acao === '*') return 'wildcard'
  if (requestOrigin && acao === requestOrigin) {
    return acac ? 'reflected-origin-with-credentials' : 'reflected-origin'
  }
  return 'restricted'
}

export function parseSetCookies(headers: IncomingHttpHeaders): SetCookieSummary[] {
  const raw = headers['set-cookie']
  if (!raw) return []
  const items = Array.isArray(raw) ? raw : [raw]
  // kovo-cap: render:Set-Cookie summary window of the PublicObservation report (not a frontier)
  return items.slice(0, 32).map(cookie => {
    const parts = cookie.split(';')
    const name = parts[0]?.split('=', 1)[0]?.trim() || 'cookie'
    const attrs = parts.slice(1).map(p => p.trim())
    const secure = attrs.some(a => /^secure$/i.test(a))
    const httpOnly = attrs.some(a => /^httponly$/i.test(a))
    const sameSiteAttr = attrs.find(a => /^samesite=/i.test(a))
    const sameSite = sameSiteAttr ? (sameSiteAttr.split('=', 2)[1]?.trim() ?? null) : null
    return { name: name.slice(0, 128), secure, httpOnly, sameSite }
  })
}

function sessionCookiePolicy(
  headers: IncomingHttpHeaders,
): PublicObservation['sessionCookiePolicy'] | undefined {
  const cookies = parseSetCookies(headers)
  if (!cookies.length) return undefined
  // Behavioral, name-agnostic: a Set-Cookie is identity-bearing when its value is high-entropy or JWT-shaped.
  const raw = ([] as string[]).concat(headers['set-cookie'] ?? [])
  const sessionCookies = cookies.filter((_c, i) =>
    isBehavioralIdentityCookie(raw[i]?.split(';', 1)[0]?.split('=').slice(1).join('=') ?? ''),
  )
  if (!sessionCookies.length) return 'none'
  const allSecure = sessionCookies.every(c => c.secure)
  const allHttpOnly = sessionCookies.every(c => c.httpOnly)
  if (allSecure && allHttpOnly) return 'secure-httponly'
  if (allSecure) return 'secure-only'
  return 'insecure'
}

export function observed(
  origin: string,
  url: URL,
  response: RawHttpResponse,
  source: PublicObservation['source'],
  requestOriginHeader?: string,
): PublicObservation {
  const transport = header(response.headers, 'strict-transport-security') ?? ''
  const ages = transport.split(';').filter(directive => /^\s*max-age\s*(?:=|$)/i.test(directive))
  const parsed =
    ages.length === 1 ? ages[0].match(/^\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*$/i) : null
  const maxAge = parsed ? Number(parsed[1] ?? parsed[2]) : NaN
  const rawType =
    header(response.headers, 'content-type')?.split(';', 1)[0].trim().toLowerCase() ?? ''
  const typeOptions = header(response.headers, 'x-content-type-options')
  const nosniff = typeOptions?.split(',', 1)[0].trim().toLowerCase() === 'nosniff'
  const cors = corsPolicy(response.headers, requestOriginHeader)
  const cookies = sessionCookiePolicy(response.headers)
  return {
    origin,
    finalOrigin: url.origin,
    status: response.status,
    mediaType: /^[a-z0-9.+-]{1,40}\/[a-z0-9.+-]{1,60}$/.test(rawType) ? rawType : 'unknown',
    transportMaxAge: Number.isSafeInteger(maxAge) && maxAge >= 0 ? maxAge : null,
    includeSubDomains: /(?:^|;)\s*includeSubDomains\s*(?:;|$)/i.test(transport),
    source,
    contentTypeOptions: typeOptions === undefined ? 'absent' : nosniff ? 'nosniff' : 'unrecognized',
    referrerPolicy: referrerPolicy(header(response.headers, 'referrer-policy')),
    contentSecurityPolicy: contentSecurityPolicy(response.headers),
    frameProtection: frameProtection(response.headers),
    serverDisclosure: serverDisclosure(response.headers),
    ...(cors ? { corsPolicy: cors } : {}),
    ...(cookies ? { sessionCookiePolicy: cookies } : {}),
  }
}
