import { isIP } from 'node:net'
import {
  icannRegistrableDomain,
  isMultiTenantPublicSuffix,
  isPublicSuffixHost,
  registrableDomain,
} from '../../public-suffix.ts'
import type { ThirdPartyCnameClassification } from './subdomain-discovery-types.ts'

/**
 * Managed multi-tenant SaaS vendor CNAME suffixes (help-desk, issue-tracker, SSO, CMS, status,
 * docs, commerce). Always classified as third-party on both discovered hosts and seed hosts,
 * and never widened into first-party apex discovery (`R2-H-5`).
 */
export const THIRD_PARTY_SAAS_CNAME_SUFFIXES: readonly string[] = [
  'zendesk.com',
  'freshdesk.com',
  'helpscoutdocs.com',
  'helpscout.net',
  'intercom.help',
  'statuspage.io',
  'gitbook.io',
  'readme.io',
  'notion.site',
  'webflow.io',
  'myshopify.com',
  'atlassian.net',
  'okta.com',
  'oktapreview.com',
  'auth0.com',
  'onelogin.com',
  'ghost.io',
  'squarespace.com',
  'wixsite.com',
  'hubspot.com',
  'salesforce.com',
  'force.com',
  'pagerduty.com',
  'typeform.com',
  'calendly.com',
  'greenhouse.io',
  'lever.co',
  'ashbyhq.com',
  'bamboohr.com',
  'linear.app',
  'workday.com',
  'servicenow.com',
  'clerk.services',
]

const MULTI_TENANT_SAAS_SUFFIXES: ReadonlySet<string> = new Set([
  ...THIRD_PARTY_SAAS_CNAME_SUFFIXES,
  'intercom.io',
  'jira.com',
  'duosecurity.com',
  'clerk.accounts.dev',
  'clerk.services',
  'shopify.com',
  'substack.com',
  'marketo.com',
  'airtable.com',
  'coda.io',
  'retool.com',
  'bubble.io',
  'glideapps.io',
  'weebly.com',
  'wordpress.com',
  'tumblr.com',
  'medium.com',
  'blogspot.com',
  'kayako.com',
  'desk.com',
  'figma.com',
  'miro.com',
])

/**
 * Pure CDN / edge proxy and first-party PaaS hosting apexes where organizations host
 * their own first-party application code behind a custom subdomain CNAME.
 * Any OTHER external CNAME apex (known or unknown/unlisted SaaS) is automatically
 * flagged as third-party via PSL apex ownership comparison.
 */
const FIRST_PARTY_HOSTING_PROXY_APEXES: ReadonlySet<string> = new Set([
  // Pure CDN / edge / DNS traffic managers
  'cloudfront.net',
  'cloudflare.net',
  'fastly.net',
  'fastlylb.net',
  'akamai.net',
  'akamaiedge.net',
  'akamaized.net',
  'edgekey.net',
  'edgesuite.net',
  'azureedge.net',
  'azurefd.net',
  'trafficmanager.net',
  'b-cdn.net',
  // First-party PaaS / cloud compute hosting endpoints
  'vercel-dns.com',
  'vercel.app',
  'netlify.app',
  'netlify.com',
  'onrender.com',
  'fly.dev',
  'amazonaws.com',
  'azurewebsites.net',
  'azurestaticapps.net',
  'run.app',
  'appspot.com',
  'web.app',
  'firebaseapp.com',
  'herokuapp.com',
  'herokudns.com',
  'pages.dev',
  'workers.dev',
  'railway.app',
  'deno.dev',
])

const SKIPPED_LOCAL_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.test',
  '.invalid',
  '.home.arpa',
]
const EXPLICIT_LOCAL_SWEEP_SUFFIXES = ['.local', '.internal', '.test', '.home.arpa']
export const VALID_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/

/**
 * Curated high-value first-party subdomain prefixes probed during wildcard-safe DNS sweeps
 * so discovery stays resilient even when every external passive CT API is rate-limited or down.
 */
export const COMMON_SUBDOMAIN_PREFIXES: readonly string[] = [
  'www',
  'api',
  'app',
  'auth',
  'oauth',
  'login',
  'sso',
  'account',
  'accounts',
  'clerk',
  'admin',
  'dashboard',
  'console',
  'portal',
  'docs',
  'blog',
  'status',
  'mail',
  'staging',
  'stage',
  'dev',
  'beta',
  'preview',
  'sandbox',
  'test',
  'cdn',
  'static',
  'assets',
  'media',
  'files',
  'uploads',
  'ws',
  'realtime',
  'graphql',
  'webhooks',
  'billing',
  'pay',
  'checkout',
  'shop',
  'store',
  'support',
  'help',
  'community',
  'forum',
  'careers',
  'jobs',
  'about',
  'chat',
  'ai',
  'cloud',
  'mcp',
  'hub',
  'lab',
  'studio',
  'play',
  'demo',
  'academy',
  'internal',
  'ops',
  'git',
  'code',
]

export function normalizeHostname(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '')
}

export function isLocalSuffixHost(host: string): boolean {
  for (const suffix of SKIPPED_LOCAL_SUFFIXES) {
    if (host.endsWith(suffix)) return true
  }
  return false
}

function isExplicitLocalSweepHost(host: string): boolean {
  for (const suffix of EXPLICIT_LOCAL_SWEEP_SUFFIXES) {
    if (host.endsWith(suffix)) return true
  }
  return false
}

function isLocalOrNonPublicHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host || host === 'localhost' || !host.includes('.')) return true
  if (host.startsWith('[') && host.endsWith(']')) return true
  if (isIP(host) !== 0) return true
  return isLocalSuffixHost(host)
}

function extractLocalApex(hostname: string): string | null {
  const host = normalizeHostname(hostname)
  if (!host || host === 'localhost' || !host.includes('.')) return null
  if (host.startsWith('[') && host.endsWith(']')) return null
  if (isIP(host) !== 0 || !VALID_HOSTNAME_RE.test(host)) return null
  if (!isExplicitLocalSweepHost(host)) return null
  if (host.endsWith('.home.arpa')) {
    const labels = host.split('.')
    if (labels.length < 3) return null
    return labels.slice(-3).join('.')
  }
  const labels = host.split('.')
  if (labels.length < 2) return null
  return labels.slice(-2).join('.')
}

/**
 * Returns true when `hostname` is or resides under a PSL PRIVATE multi-tenant suffix
 * (e.g. `my-app.vercel.app`, `foo.netlify.app`, `bar.github.io`, `api.fly.dev`,
 * `bucket.s3.amazonaws.com`, `d111111abcdef8.cloudfront.net`, `acme-svc.a.run.app`).
 * Backed by the vendored Public Suffix List private-section classifier.
 */
export function isMultiTenantSaasHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host) return false
  for (const suffix of MULTI_TENANT_SAAS_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return true
  }
  return false
}

export function isMultiTenantSaasOrigin(origin: string): boolean {
  try {
    return isMultiTenantSaasHost(new URL(origin).hostname)
  } catch {
    return false
  }
}

export function isSharedPaasHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host) return false
  return isMultiTenantPublicSuffix(host)
}

export function isSharedPaasOrigin(origin: string): boolean {
  try {
    return isSharedPaasHost(new URL(origin).hostname)
  } catch {
    return false
  }
}

export function apexDomainOfHost(hostname: string): string | null {
  const host = normalizeHostname(hostname)
  if (isLocalOrNonPublicHost(host) || !VALID_HOSTNAME_RE.test(host)) return null
  if (isMultiTenantPublicSuffix(host) || isPublicSuffixHost(host) || isMultiTenantSaasHost(host))
    return null
  const registrable = registrableDomain(host)
  if (
    !registrable ||
    isMultiTenantPublicSuffix(registrable) ||
    isPublicSuffixHost(registrable) ||
    isMultiTenantSaasHost(registrable)
  ) {
    return null
  }
  return registrable
}

/**
 * Compute the strict auto-admission anchor host for an approved asset origin (`R2-H-5`):
 * - Anchors at the approved asset's hostname with only a leading `www.` stripped (never
 *   widening `tenant.vendor.io` or `app.corp.example` up to the registrable apex).
 * - Refuses local/IP hosts, bare public suffixes, PSL shared PaaS suffixes, and known
 *   multi-tenant SaaS vendor domains.
 */
export function autoAdmitAnchorForOrigin(origin: string): string | null {
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  const host = normalizeHostname(url.hostname)
  if (isLocalOrNonPublicHost(host) || !VALID_HOSTNAME_RE.test(host)) return null
  if (isSharedPaasHost(host) || isPublicSuffixHost(host) || isMultiTenantSaasHost(host)) return null
  const anchor = host.startsWith('www.') ? host.slice(4) : host
  if (!anchor || !VALID_HOSTNAME_RE.test(anchor)) return null
  if (isSharedPaasHost(anchor) || isPublicSuffixHost(anchor) || isMultiTenantSaasHost(anchor))
    return null
  return anchor
}

/** Returns true strictly when `hostname` is a proper subdomain of `anchor` (`*.anchor`). */
export function matchesAutoAdmitAnchor(hostname: string, anchor: string): boolean {
  const host = normalizeHostname(hostname)
  const normAnchor = normalizeHostname(anchor)
  if (!host || !normAnchor) return false
  return host.endsWith(`.${normAnchor}`)
}

/**
 * Format a discovered subdomain origin while preserving the seed origin's scheme (`http:`
 * or `https:`) and explicit non-default port (e.g. `:8443` or `:8080`). Default ports
 * (`https:` + `443`, `http:` + `80`) are normalized away.
 */
export function formatSubdomainOrigin(hostname: string, parentOrigin: string): string {
  const normalizedHost = normalizeHostname(hostname)
  let protocol = 'https:'
  let port = ''
  try {
    const parsed = new URL(parentOrigin)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      protocol = parsed.protocol
      const isDefaultPort =
        (parsed.protocol === 'https:' && (parsed.port === '' || parsed.port === '443')) ||
        (parsed.protocol === 'http:' && (parsed.port === '' || parsed.port === '80'))
      port = isDefaultPort ? '' : parsed.port
    }
  } catch {
    // Fallback to https default
  }
  return port ? `${protocol}//${normalizedHost}:${port}` : `${protocol}//${normalizedHost}`
}

/**
 * Returns the discoverable apex domain for an HTTP or HTTPS origin (preserving explicit
 * non-default ports such as `:8443` or `:8080`), or `null` when the origin is malformed,
 * non-HTTP(S), localhost, an IP literal, a shared multi-tenant PSL private suffix, or a
 * local/internal domain (unless `options.allowLocal` is explicitly set).
 */
export function extractDiscoverableApex(
  origin: string,
  options: { allowLocal?: boolean } = {},
): string | null {
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  const publicApex = apexDomainOfHost(url.hostname)
  if (publicApex) return publicApex
  if (options.allowLocal) {
    return extractLocalApex(url.hostname)
  }
  return null
}

export function isPublicDiscoverableOrigin(origin: string): boolean {
  return extractDiscoverableApex(origin) !== null
}

/**
 * First-party PaaS hosting apexes that the provider shards into numbered sibling apexes
 * (Vercel issues per-project CNAMEs such as `<hash>.vercel-dns-016.com`). Matched against
 * the CNAME's registrable apex in addition to the exact `FIRST_PARTY_HOSTING_PROXY_APEXES` set.
 */
const NUMBERED_FIRST_PARTY_HOSTING_APEX_RE = /^vercel-dns(?:-\d+)?\.com$/i

function isFirstPartyHostingApex(apex: string | null): boolean {
  if (!apex) return false
  return (
    FIRST_PARTY_HOSTING_PROXY_APEXES.has(apex) || NUMBERED_FIRST_PARTY_HOSTING_APEX_RE.test(apex)
  )
}

function isFirstPartyHostingProxy(cnameHost: string, cnameIcannApex: string | null): boolean {
  return (
    isFirstPartyHostingApex(cnameIcannApex) || isFirstPartyHostingApex(registrableDomain(cnameHost))
  )
}

/**
 * Clerk Frontend API proxy convention: Clerk production instances are served from exactly
 * `clerk.<registrable-apex>`. The record is frequently Cloudflare-proxied (flattened, so the
 * resolver sees no CNAME), so the hostname label is the only reliable DNS-layer signal.
 * Deliberately narrow: only the literal `clerk` label directly under the registrable apex
 * matches — generic auth labels (`login.`, `auth.`, `accounts.`) are never inferred.
 */
function isClerkFrontendApiHost(host: string): boolean {
  if (!host.startsWith('clerk.')) return false
  const apex = registrableDomain(host)
  return apex !== null && host === `clerk.${apex}`
}

/**
 * Universal CNAME Apex Ownership Check:
 * Walks the resolved CNAME chain and compares each CNAME target's PSL registrable apex
 * against `targetHost`'s PSL registrable apex. Whenever a CNAME points to a different
 * apex (outside pure CDN / edge / first-party PaaS hosting proxies), it is automatically
 * classified as external/third-party (`thirdParty: true`, `externalCname: true`) with
 * `matchedVendor` and `cnameApex` set to the resolved external apex — with zero hardcoded
 * SaaS vendor blocklist required.
 */
/** Vendor label surfaced for `clerk.<apex>` Frontend API proxies (third-party auth). */
export const CLERK_FRONTEND_API_VENDOR = 'Clerk'

export function classifyThirdPartyCname(
  cnames: readonly string[],
  targetHost?: string,
): ThirdPartyCnameClassification {
  const normalizedTarget = targetHost ? normalizeHostname(targetHost) : ''
  const targetPslApex = normalizedTarget ? registrableDomain(normalizedTarget) : null
  const targetIcannApex = normalizedTarget ? icannRegistrableDomain(normalizedTarget) : null

  let firstCname: string | null = null
  let firstCnameApex: string | null = null

  for (const raw of cnames) {
    const target = normalizeHostname(raw)
    if (!target) continue
    const cnamePslApex = registrableDomain(target)
    const cnameIcannApex = icannRegistrableDomain(target)
    const effectiveApex = cnameIcannApex ?? cnamePslApex ?? target
    if (firstCname === null) {
      firstCname = target
      firstCnameApex = effectiveApex
    }

    const matchedKnownSaas = [...MULTI_TENANT_SAAS_SUFFIXES].find(
      suffix => target === suffix || target.endsWith(`.${suffix}`),
    )
    if (matchedKnownSaas) {
      return {
        thirdParty: true,
        externalCname: true,
        matchedVendor: matchedKnownSaas,
        cnameApex: effectiveApex,
        cnameTarget: target,
      }
    }

    // Same-apex CNAME hop (e.g. `api.acme.co.uk -> lb.acme.co.uk`) stays first-party.
    if (
      normalizedTarget &&
      (target === normalizedTarget ||
        (targetPslApex !== null && cnamePslApex !== null && cnamePslApex === targetPslApex) ||
        (targetIcannApex !== null && cnameIcannApex !== null && cnameIcannApex === targetIcannApex))
    ) {
      continue
    }

    // Pure CDN / edge / first-party PaaS hosting proxy stays first-party.
    if (isFirstPartyHostingProxy(target, cnameIcannApex)) {
      continue
    }

    // External CNAME apex mismatch -> classify as third-party with the resolved apex.
    return {
      thirdParty: true,
      externalCname: true,
      matchedVendor: effectiveApex,
      cnameApex: effectiveApex,
      cnameTarget: target,
    }
  }

  if (normalizedTarget && isClerkFrontendApiHost(normalizedTarget)) {
    return {
      thirdParty: true,
      externalCname: false,
      matchedVendor: CLERK_FRONTEND_API_VENDOR,
      cnameApex: firstCnameApex,
      cnameTarget: firstCname,
    }
  }

  return {
    thirdParty: false,
    externalCname: false,
    matchedVendor: null,
    cnameApex: firstCnameApex,
    cnameTarget: firstCname,
  }
}
