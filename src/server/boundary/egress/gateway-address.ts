/**
 * `EgressGateway` address classification (IPv4 + IPv6 via ipaddr.js), single-resolution pinned
 * DNS lookup, and pre-dial scope/denylist/SSRF validation (`resolveAndValidateHost`).
 */
import { lookup as dnsLookup } from 'node:dns/promises'
import ipaddr from 'ipaddr.js'
import { resolveSafetyConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { isLoopbackLiteral, stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import { isIpLiteralHost, normalizeHostname } from '../../public-suffix.ts'
import { EgressDeniedError } from './gateway-types.ts'
import type {
  DetailedAddressClass,
  AddressClass,
  EgressDenyCode,
  PinnedAddress,
} from './gateway-types.ts'
import type { EgressPolicy } from './gateway.ts'

export { stripBracketsAndZone }

// ---------------------------------------------------------------------------
// Constants & Address Classification (IPv4 + IPv6 via ipaddr.js)
// ---------------------------------------------------------------------------

/** Cloud metadata endpoints that are NEVER permitted — even under `allowLocalLab` or `allowedPrivateHosts`. */
const CLOUD_METADATA_IPS = new Set([
  '169.254.169.254', // AWS / GCP / Azure / DigitalOcean IMDSv1 & v2
  '169.254.170.2', // AWS ECS task metadata
  '100.100.100.200', // Alibaba Cloud metadata
  'fd00:ec2::254', // AWS IPv6 IMDS
])

/**
 * Fine-grained IPv4/IPv6 classification using `ipaddr.js`.
 * `ipaddr.process()` automatically unmaps IPv4-mapped IPv6 addresses (`::ffff:169.254.169.254`,
 * `::ffff:127.0.0.1`, `::ffff:10.0.0.1`) so dual-stack smuggling cannot bypass SSRF checks.
 */
export function classifyDetailedAddress(address: string): DetailedAddressClass {
  const bare = stripBracketsAndZone(address)
  if (!bare) return 'blocked'
  if (bare.toLowerCase() === 'localhost') return 'loopback'
  try {
    const ip = ipaddr.process(bare)
    const normalized = ip.toString().toLowerCase()
    if (CLOUD_METADATA_IPS.has(normalized)) return 'metadata_or_link_local'
    const range = ip.range()
    if (range === 'linkLocal') return 'metadata_or_link_local'
    if (range === 'loopback') return 'loopback'
    if (range === 'private' || range === 'uniqueLocal' || range === 'carrierGradeNat') {
      return 'private'
    }
    if (range === 'unicast') {
      // For IPv6, restrict `public` to global unicast `2000::/3` (matching broker.ts:isPublicAddress).
      if (ip.kind() === 'ipv4' || (ip.toByteArray()[0] ?? 0) >> 5 === 1) {
        return 'public'
      }
      return 'blocked'
    }
    return 'blocked'
  } catch {
    return 'blocked'
  }
}

/** Coarse address class (`'public' | 'loopback' | 'blocked'`) compatible with `persona-auth.ts`. */
export function classifyAddress(address: string): AddressClass {
  const detailed = classifyDetailedAddress(address)
  if (detailed === 'public') return 'public'
  if (detailed === 'loopback') return 'loopback'
  return 'blocked'
}

export function isPublicIpAddress(address: string): boolean {
  return classifyDetailedAddress(address) === 'public'
}

export function isMetadataOrLinkLocalAddress(address: string): boolean {
  return classifyDetailedAddress(address) === 'metadata_or_link_local'
}

// ---------------------------------------------------------------------------
// DNS Resolution & Pinned Lookup
// ---------------------------------------------------------------------------

export async function defaultResolveHost(hostname: string): Promise<string[]> {
  const bare = stripBracketsAndZone(hostname)
  if (!bare) return []
  if (isIpLiteralHost(bare)) return [bare]
  if (bare.toLowerCase() === 'localhost') return ['127.0.0.1', '::1']
  try {
    const records = await dnsLookup(bare, { all: true, order: 'verbatim' })
    return records.map(entry => entry.address)
  } catch {
    return []
  }
}

function toPinnedAddresses(addresses: readonly (string | PinnedAddress)[]): PinnedAddress[] {
  const out: PinnedAddress[] = []
  const seen = new Set<string>()
  for (const item of addresses) {
    const raw = typeof item === 'string' ? item : item.address
    const clean = stripBracketsAndZone(raw)
    if (!clean || seen.has(clean)) continue
    let family: 4 | 6 = 4
    if (typeof item !== 'string' && (item.family === 4 || item.family === 6)) {
      family = item.family
    } else if (ipaddr.isValid(clean)) {
      family = ipaddr.parse(clean).kind() === 'ipv6' ? 6 : 4
    }
    seen.add(clean)
    out.push({ address: clean, family })
  }
  return out
}

/**
 * Custom Node `dns.lookup` pinned strictly to the addresses validated for `expectedHost`.
 * Refuses any other hostname and never falls back to the system resolver.
 */
export function createPinnedLookup(
  expectedHost: string,
  addresses: readonly (string | PinnedAddress)[],
): (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void {
  const host = normalizeHostname(stripBracketsAndZone(expectedHost))
  const pinned = toPinnedAddresses(addresses)
  return (hostname, options, callback) => {
    const asked = normalizeHostname(stripBracketsAndZone(String(hostname)))
    if (!host || !pinned.length || asked !== host) {
      callback(
        new Error(
          `Pinned resolver refused ${asked || '<empty>'} (validated host: ${host || '<none>'}).`,
        ),
      )
      return
    }
    const opts = (options && typeof options === 'object' ? options : {}) as {
      family?: number
      all?: boolean
    }
    const wanted =
      opts.family === 4 || opts.family === 6
        ? pinned.filter(entry => entry.family === opts.family)
        : pinned
    if (!wanted.length) {
      callback(
        new Error(`Pinned resolver has no address for family ${String(opts.family)} on ${host}.`),
      )
      return
    }
    if (opts.all) {
      callback(null, wanted)
      return
    }
    callback(null, wanted[0]!.address, wanted[0]!.family)
  }
}

// ---------------------------------------------------------------------------
// Docker control-plane endpoint denylist (unconditional, even under `allowLocalLab`)
// ---------------------------------------------------------------------------

/** Default Compose socket-proxy endpoint (README topology) — never a legitimate egress target. */
const DEFAULT_DOCKER_PROXY_ENDPOINT = { host: 'docker-proxy', port: 2375 } as const
const DOCKER_TCP_DEFAULT_PORT = 2375

export interface DockerControlEndpoint {
  host: string
  port: number
}

/**
 * Docker daemon / socket-proxy endpoints that egress must NEVER reach: the default
 * `docker-proxy:2375` plus the configured `DOCKER_HOST` when it is a `tcp://` / `http(s)://` URL.
 */
export function dockerControlEndpoints(env?: ConfigEnv): DockerControlEndpoint[] {
  const out: DockerControlEndpoint[] = [{ ...DEFAULT_DOCKER_PROXY_ENDPOINT }]
  const raw = resolveSafetyConfig(env).dockerHost
  if (!raw || !/^(?:tcp|https?):\/\//i.test(raw)) return out
  try {
    const parsed = new URL(raw.replace(/^tcp:/i, 'http:'))
    const host = normalizeHostname(stripBracketsAndZone(parsed.hostname))
    if (!host) return out
    const isTcp = /^tcp:/i.test(raw)
    const port = parsed.port
      ? Number(parsed.port)
      : isTcp
        ? DOCKER_TCP_DEFAULT_PORT
        : parsed.protocol === 'https:'
          ? 443
          : 80
    if (!out.some(e => e.host === host && e.port === port)) out.push({ host, port })
  } catch {
    // Malformed DOCKER_HOST: the default docker-proxy endpoint is still denied.
  }
  return out
}

function effectivePort(url: URL): number {
  if (url.port) return Number(url.port)
  return url.protocol === 'https:' ? 443 : 80
}

function sameIpAddress(a: string, b: string): boolean {
  try {
    return ipaddr.process(a).toString() === ipaddr.process(b).toString()
  } catch {
    return false
  }
}

/** True when `host:port` (or any of its pinned addresses on `port`) is a Docker control endpoint. */
async function hitsDockerControlEndpoint(
  hostname: string,
  port: number,
  pinned: readonly PinnedAddress[] | null,
  policy: EgressPolicy,
): Promise<DockerControlEndpoint | null> {
  for (const endpoint of dockerControlEndpoints()) {
    if (endpoint.port !== port) continue
    if (endpoint.host === hostname) return endpoint
    if (!pinned) continue
    const endpointAddrs = isIpLiteralHost(endpoint.host)
      ? [endpoint.host]
      : await (policy.resolveHost ?? defaultResolveHost)(endpoint.host).catch(() => [])
    const loopbackEndpoint = isLoopbackLiteral(endpoint.host)
    for (const entry of pinned) {
      if (endpointAddrs.some(addr => sameIpAddress(addr, entry.address))) return endpoint
      if (loopbackEndpoint && classifyDetailedAddress(entry.address) === 'loopback') return endpoint
    }
  }
  return null
}

// ---------------------------------------------------------------------------
// Policy Evaluation & Pre-Dial Validation
// ---------------------------------------------------------------------------

function normalizeHostEntry(entry: string): string {
  const trimmed = entry.trim()
  if (!trimmed) return ''
  if (trimmed.includes('://')) {
    try {
      return normalizeHostname(stripBracketsAndZone(new URL(trimmed).hostname))
    } catch {
      return ''
    }
  }
  return normalizeHostname(stripBracketsAndZone(trimmed))
}

function matchesHostList(host: string, entries: readonly string[] | undefined): boolean {
  if (!entries || entries.length === 0) return false
  for (const raw of entries) {
    const pattern = raw.trim().toLowerCase()
    if (!pattern) continue
    if (pattern.startsWith('*.')) {
      const suffix = normalizeHostname(pattern.slice(2))
      if (suffix && host !== suffix && host.endsWith(`.${suffix}`)) return true
      continue
    }
    const normalized = normalizeHostEntry(raw)
    if (normalized && host === normalized) return true
  }
  return false
}

export function matchesOriginList(origin: string, entries: readonly string[] | undefined): boolean {
  if (!entries || entries.length === 0) return false
  for (const entry of entries) {
    try {
      if (new URL(entry).origin === origin) return true
    } catch {
      // Ignore malformed allowlist entries.
    }
  }
  return false
}

export function denyWithAudit(
  policy: EgressPolicy,
  url: string,
  origin: string,
  code: EgressDenyCode,
  reason: string,
): never {
  policy.onDenied?.({ url, origin, code, reason })
  throw new EgressDeniedError(code, reason)
}

/**
 * Validate scheme, userinfo, denylist, origin scope, DNS resolution, and every resolved IP
 * address against `policy`. Returns the pinned address list that MUST be dialed verbatim.
 */
export async function resolveAndValidateHost(
  urlInput: string | URL,
  policy: EgressPolicy = {},
  method = 'GET',
): Promise<{ url: URL; hostname: string; addresses: PinnedAddress[] }> {
  let url: URL
  try {
    url = urlInput instanceof URL ? new URL(urlInput.toString()) : new URL(urlInput)
  } catch {
    denyWithAudit(
      policy,
      String(urlInput),
      '',
      'invalid_url',
      'Egress destination is not a valid URL.',
    )
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'scheme_blocked',
      `Unsupported egress URL scheme ${url.protocol}.`,
    )
  }
  if (url.username || url.password) {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'userinfo_blocked',
      'Egress URL must not contain embedded credentials.',
    )
  }

  const hostname = normalizeHostname(stripBracketsAndZone(url.hostname))
  if (!hostname) {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'invalid_url',
      'Egress URL is missing a valid hostname.',
    )
  }

  if (matchesHostList(hostname, policy.deniedHosts)) {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'host_denied',
      `Egress destination host "${hostname}" is denied by policy.`,
    )
  }

  // Docker daemon / socket-proxy endpoints are denied unconditionally (even `allowLocalLab`).
  const port = effectivePort(url)
  const denyDockerEndpoint = (endpoint: DockerControlEndpoint): never =>
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'host_denied',
      `Egress destination "${hostname}:${port}" is a Docker control endpoint (${endpoint.host}:${endpoint.port}); never permitted.`,
    )
  const namedDockerHit = await hitsDockerControlEndpoint(hostname, port, null, policy)
  if (namedDockerHit) denyDockerEndpoint(namedDockerHit)

  const allowLocalLab = Boolean(policy.allowLocalLab)
  const privateHostAllowed = matchesHostList(hostname, policy.allowedPrivateHosts)
  const loopbackOnlyHostAllowed = matchesHostList(hostname, policy.allowedLoopbackOnlyHosts)
  const exactOriginAllowed = matchesOriginList(url.origin, policy.allowedOrigins)

  // H10-egress: intersect `allowedOrigins` AND `allowOrigin` (never OR) when both are specified.
  if (policy.allowedOrigins !== undefined && !exactOriginAllowed) {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'scope_denied',
      `Egress origin "${url.origin}" is outside the allowed origins.`,
    )
  }
  if (policy.allowOrigin) {
    const verdict = policy.allowOrigin(url.origin, method.toUpperCase(), url)
    const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
    if (!allowed) {
      const detail =
        typeof verdict === 'object' && verdict.reason
          ? verdict.reason
          : `Egress origin "${url.origin}" is outside scope.`
      denyWithAudit(policy, url.href, url.origin, 'scope_denied', detail)
    }
  }

  const loopbackHost = isLoopbackLiteral(hostname)
  const httpPermitted =
    policy.allowHttp === true ||
    (policy.allowHttp !== false &&
      (allowLocalLab ||
        (loopbackHost && (privateHostAllowed || loopbackOnlyHostAllowed || exactOriginAllowed))))
  if (url.protocol === 'http:' && !httpPermitted) {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'scheme_blocked',
      `Plaintext HTTP egress to "${hostname}" is not permitted; use HTTPS.`,
    )
  }

  const rawAddresses =
    policy.pinnedAddresses && policy.pinnedAddresses.length > 0
      ? [...policy.pinnedAddresses]
      : await (policy.resolveHost ?? defaultResolveHost)(hostname)
  const pinned = toPinnedAddresses(rawAddresses)
  if (pinned.length === 0) {
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'dns_empty',
      `Egress host "${hostname}" did not resolve; refusing unpinned connection.`,
    )
  }

  const resolvedDockerHit = await hitsDockerControlEndpoint(hostname, port, pinned, policy)
  if (resolvedDockerHit) denyDockerEndpoint(resolvedDockerHit)

  for (const entry of pinned) {
    const kind = classifyDetailedAddress(entry.address)
    if (kind === 'metadata_or_link_local') {
      denyWithAudit(
        policy,
        url.href,
        url.origin,
        'metadata_blocked',
        `Egress host "${hostname}" resolved to link-local/cloud-metadata address (${entry.address}); never permitted.`,
      )
    }
    if (kind === 'public') continue
    if (kind === 'loopback') {
      if (allowLocalLab || privateHostAllowed || loopbackOnlyHostAllowed) continue
      denyWithAudit(
        policy,
        url.href,
        url.origin,
        'loopback_blocked',
        `Egress host "${hostname}" resolved to loopback address (${entry.address}) without local-lab or explicit loopback allowlist.`,
      )
    }
    if (kind === 'private') {
      if (allowLocalLab || privateHostAllowed) continue
      denyWithAudit(
        policy,
        url.href,
        url.origin,
        'private_ip_blocked',
        `Egress host "${hostname}" resolved to private/ULA address (${entry.address}); refused by SSRF policy.`,
      )
    }
    denyWithAudit(
      policy,
      url.href,
      url.origin,
      'private_ip_blocked',
      `Egress host "${hostname}" resolved to non-public address (${entry.address}); refused by SSRF policy.`,
    )
  }

  return { url, hostname, addresses: pinned }
}
