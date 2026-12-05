/**
 * Transport configuration for the RequestBroker Layer-1 transport (split from `transport.ts`):
 * header profiles, egress proxy parsing and mTLS material loading. All parsing fails closed.
 */
import { readFileSync, statSync } from 'node:fs'
import ipaddr from 'ipaddr.js'
import { isMetadataOrLinkLocalAddress } from '../egress/gateway.ts'
import { isValidHttpToken } from './request-admission.ts'

// ---------------------------------------------------------------------------
// Configuration (all fail-closed)
// ---------------------------------------------------------------------------

export class TransportConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'TransportConfigError'
  }
}

export type EgressProxy = {
  /** Scheme of the proxy listener. `socks5h` resolves the target name at the proxy. */
  protocol: 'http:' | 'https:' | 'socks5:' | 'socks5h:'
  host: string
  port: number
  /** Base64 `Proxy-Authorization` value for HTTP proxies. */
  authorization?: string
  username?: string
  password?: string
}

export type MtlsMaterial = {
  certPath: string
  keyPath: string
  caPath?: string
  cert: string
  key: string
  ca?: string
}

export type HeaderProfile = {
  userAgent?: string
  headers: Record<string, string>
}

export type TransportConfig = {
  http2: boolean
  proxy?: EgressProxy
  mtls?: MtlsMaterial
  headerProfile?: HeaderProfile
  /** Maximum pooled HTTP/2 sessions (LRU-evicted). */
  http2MaxSessions?: number
}

const forbiddenProfileHeaders =
  /^(?:host|connection|keep-alive|transfer-encoding|upgrade|proxy-connection|proxy-authorization|content-length)$/i
export const crlf = /[\r\n\0]/

export function canonicalizeUniqueHeaders(
  headers: Record<string, string>,
  source: string,
): Record<string, string> {
  const out = Object.create(null) as Record<string, string>
  for (const [name, value] of Object.entries(headers)) {
    if (!isValidHttpToken(name) || crlf.test(value)) {
      throw new TransportConfigError(`${source} contains an invalid header name or value`)
    }
    const lower = name.toLowerCase()
    if (Object.hasOwn(out, lower)) {
      throw new TransportConfigError(
        `${source} contains duplicate case-insensitive header ${lower}`,
      )
    }
    out[lower] = value
  }
  return out
}

function assertHeaderValue(name: string, value: string): void {
  if (!isValidHttpToken(name) || crlf.test(value)) {
    throw new TransportConfigError(
      `header profile entry ${JSON.stringify(name)} contains invalid syntax`,
    )
  }
  if (forbiddenProfileHeaders.test(name)) {
    throw new TransportConfigError(`header profile may not set transport-managed header ${name}`)
  }
}

export function parseBooleanFlag(raw: string | undefined, name: string): boolean | undefined {
  if (raw === undefined || raw === '') return undefined
  if (raw === '1' || raw.toLowerCase() === 'true') return true
  if (raw === '0' || raw.toLowerCase() === 'false') return false
  throw new TransportConfigError(`${name} must be 0 or 1 (got ${JSON.stringify(raw)})`)
}

export function parseHeaderProfileFile(path: string): HeaderProfile {
  let raw: string
  try {
    if (!statSync(path).isFile()) throw new Error('not a regular file')
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    throw new TransportConfigError(`KOVO_UA_PROFILE could not be read: ${(err as Error).message}`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new TransportConfigError(`KOVO_UA_PROFILE is not valid JSON: ${(err as Error).message}`)
  }
  return normalizeHeaderProfile(parsed, 'KOVO_UA_PROFILE')
}

export function normalizeHeaderProfile(value: unknown, source: string): HeaderProfile {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TransportConfigError(`${source} must be an object`)
  }
  const record = value as Record<string, unknown>
  const profile: HeaderProfile = { headers: {} }
  let headerDisplayNames: Record<string, string> | undefined
  if (record.userAgent !== undefined) {
    if (typeof record.userAgent !== 'string' || record.userAgent.trim() === '') {
      throw new TransportConfigError(`${source}.userAgent must be a non-empty string`)
    }
    if (crlf.test(record.userAgent))
      throw new TransportConfigError(`${source}.userAgent contains CR/LF/NUL`)
    profile.userAgent = record.userAgent
  }
  const headers = record.headers === undefined ? {} : record.headers
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new TransportConfigError(`${source}.headers must be an object`)
  }
  for (const [name, raw] of Object.entries(headers as Record<string, unknown>)) {
    if (typeof raw !== 'string')
      throw new TransportConfigError(`${source}.headers.${name} must be a string`)
    assertHeaderValue(name, raw)
    profile.headers[name] = raw
    ;(headerDisplayNames ??= {})[name.toLowerCase()] = name
  }
  // Flat profile files are also accepted (e.g. { "userAgent": "...", "Accept-Language": "en" }).
  for (const [name, raw] of Object.entries(record)) {
    if (name === 'userAgent' || name === 'headers') continue
    if (typeof raw !== 'string')
      throw new TransportConfigError(`${source}.${name} must be a string`)
    assertHeaderValue(name, raw)
    profile.headers[name] = raw
    ;(headerDisplayNames ??= {})[name.toLowerCase()] = name
  }
  const canonical = canonicalizeUniqueHeaders(profile.headers, source)
  if (headerDisplayNames) {
    for (const [lower, display] of Object.entries(headerDisplayNames))
      profile.headers[display] = canonical[lower]!
  }
  return profile
}

export function normalizeProxy(raw: string): EgressProxy {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new TransportConfigError('KOVO_EGRESS_PROXY is not a valid URL')
  }
  if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(url.protocol)) {
    throw new TransportConfigError(
      `KOVO_EGRESS_PROXY scheme ${url.protocol} is unsupported (http/https/socks5/socks5h only)`,
    )
  }
  if (!url.hostname) throw new TransportConfigError('KOVO_EGRESS_PROXY is missing a host')
  if ((url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) {
    throw new TransportConfigError('KOVO_EGRESS_PROXY must not contain a path, query, or fragment')
  }
  const rawHostname = url.hostname.replace(/^\[|\]$/g, '')
  let proxyHost: string
  if (ipaddr.isValid(rawHostname)) {
    const parsed = ipaddr.process(rawHostname)
    if (isMetadataOrLinkLocalAddress(parsed.toString()) || parsed.range() === 'unspecified') {
      throw new TransportConfigError(
        'KOVO_EGRESS_PROXY host is a metadata, link-local, or unspecified address',
      )
    }
    proxyHost = parsed.toNormalizedString()
  } else {
    if (
      rawHostname.includes(':') ||
      !/^[a-z0-9.-]+$/i.test(rawHostname) ||
      rawHostname.includes('..')
    ) {
      throw new TransportConfigError('KOVO_EGRESS_PROXY host is invalid')
    }
    const hostname = rawHostname.toLowerCase().replace(/\.+$/, '')
    if (
      !hostname ||
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname === 'metadata.google.internal' ||
      hostname.endsWith('.internal')
    ) {
      throw new TransportConfigError(
        'KOVO_EGRESS_PROXY host is a local or metadata-only destination',
      )
    }
    proxyHost = hostname
  }
  const port = url.port
    ? Number(url.port)
    : url.protocol === 'https:'
      ? 443
      : url.protocol === 'http:'
        ? 80
        : 1080
  if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
    throw new TransportConfigError('KOVO_EGRESS_PROXY has an invalid port')
  }
  const proxy: EgressProxy = {
    protocol: url.protocol as EgressProxy['protocol'],
    host: proxyHost,
    port,
  }
  if (url.username || url.password) {
    let username: string
    let password: string
    try {
      username = decodeURIComponent(url.username)
      password = decodeURIComponent(url.password)
    } catch {
      throw new TransportConfigError('KOVO_EGRESS_PROXY credentials are not valid percent-encoding')
    }
    if (crlf.test(username) || crlf.test(password)) {
      throw new TransportConfigError('KOVO_EGRESS_PROXY credentials contain CR/LF/NUL')
    }
    proxy.username = username
    proxy.password = password
    proxy.authorization = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`
  }
  return proxy
}

export function loadMtls(env: Record<string, string | undefined>): MtlsMaterial | undefined {
  const certPath = env.KOVO_MTLS_CERT
  const keyPath = env.KOVO_MTLS_KEY
  const caPath = env.KOVO_MTLS_CA
  if (!certPath && !keyPath) {
    if (caPath)
      throw new TransportConfigError('KOVO_MTLS_CA requires KOVO_MTLS_CERT and KOVO_MTLS_KEY')
    return undefined
  }
  if (!certPath || !keyPath) {
    throw new TransportConfigError('mTLS requires both KOVO_MTLS_CERT and KOVO_MTLS_KEY')
  }
  const read = (path: string, label: string): string => {
    try {
      if (!statSync(path).isFile()) throw new Error('not a regular file')
      const value = readFileSync(path, 'utf8')
      if (value.trim() === '') throw new Error('empty file')
      return value
    } catch (err) {
      throw new TransportConfigError(`${label} could not be read: ${(err as Error).message}`)
    }
  }
  return {
    certPath,
    keyPath,
    ...(caPath ? { caPath } : {}),
    cert: read(certPath, 'KOVO_MTLS_CERT'),
    key: read(keyPath, 'KOVO_MTLS_KEY'),
    ...(caPath ? { ca: read(caPath, 'KOVO_MTLS_CA') } : {}),
  }
}

export const defaultUserAgent = 'Kovo/2 defensive evidence review'

/**
 * Merge the authorized header profile into caller headers: the profile User-Agent always wins,
 * other profile headers only fill gaps the caller left open.
 */
export function applyHeaderProfile(
  config: TransportConfig,
  headers: Record<string, string>,
): Record<string, string> {
  const merged = canonicalizeUniqueHeaders(headers, 'HTTP headers')
  if (config.headerProfile?.userAgent) merged['user-agent'] = config.headerProfile.userAgent
  for (const [k, v] of Object.entries(config.headerProfile?.headers ?? {})) {
    // Only fill gaps unless the profile explicitly overrides the caller's authorized header.
    if (merged[k] === undefined) merged[k] = v
  }
  return merged
}
