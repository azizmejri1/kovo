/**
 * Plain-English, oracle-specific finding copy for kernel-corroborated modern-SaaS findings
 * (`signed_url_upload_policy`, `xff_ratelimit_bypass`, `sca_corroborated_cve` / version CVEs, unknown fallback),
 * structured proof fields for the UI proof card, and white-box handler `codeLocations`.
 *
 * Pure: no I/O. Copy never repeats the title verbatim and never mentions internal engine/oracle jargon.
 */
import type { CodeLocation } from '../../domain.ts'
import { clampAtBoundary } from './finding-narrative.ts'
import { resolveVulnTaxonomy } from '../../vuln-taxonomy.ts'
import { redactForExport, redactJsonValueForExport } from '../redact.ts'

export interface CorroboratedCopyInput {
  readonly oracleId: string
  readonly title: string
  readonly method: string
  readonly path: string
  /** Kernel verdict evidence (host-derived, structured). */
  readonly evidence: Readonly<Record<string, unknown>>
}

export interface CorroboratedFindingCopy {
  readonly impact: string
  readonly remediation: string
  readonly recheck: string
  /** One-line plain-English summary of what was confirmed. */
  readonly summary: string
  /** Plain-English description of the observed proof (what Kovo saw), never truncated mid-token. */
  readonly observed: string
  /** User-facing verification line. */
  readonly verification: string
}

const str = (v: unknown): string | null => (typeof v === 'string' && v.trim().length > 0 ? v.trim() : null)
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const routeOf = (method: string, path: string): string => `${method.trim().toUpperCase()} ${(path.split('?')[0] ?? path) || '/'}`

const PROVIDER_NAMES: Readonly<Record<string, string>> = { gcs: 'Google Cloud Storage', s3: 'Amazon S3', azure: 'Azure Blob Storage', r2: 'Cloudflare R2' }
const providerName = (p: string | null): string => (p ? PROVIDER_NAMES[p.toLowerCase()] ?? p : 'cloud storage')

function signedUrlCopy(route: string, ev: Readonly<Record<string, unknown>>): CorroboratedFindingCopy {
  const unauth = ev.unauthenticatedMint === true || ev.personaPrivilege === 'anon'
  const provider = providerName(str(ev.provider))
  const bucket = str(ev.bucket)
  const handler = str(ev.handlerFile)
  const status = num(ev.status)
  const expiresAtMs = num(ev.expiresAtMs)
  const bucketDesc = bucket ? ` for the ${provider} bucket "${bucket}"` : ` for ${provider}`
  const who = unauth ? 'An unauthenticated caller' : 'Any caller allowed to use this endpoint'
  return {
    impact: `${who} can request a signed upload URL from ${route}${bucketDesc}, and the URL carries no server-enforced file size limit. An attacker can upload arbitrarily large or unlimited files straight into storage, driving up storage and egress bills (denial of wallet), exhausting quota, or using the bucket to host abusive content.`,
    remediation: [
      unauth ? `Require authentication and authorization on ${route} before minting upload URLs.` : null,
      'Enforce a strict server-side upload size bound in the signed policy (a content-length-range condition for GCS/S3 POST policies, or a signed Content-Length / x-goog-content-length-range header for PUT URLs), restrict the allowed Content-Type and object key prefix, and keep signed URL expirations short (minutes, not hours).',
      handler ? `The URL is minted in ${handler}.` : null,
    ].filter(Boolean).join(' '),
    recheck: unauth
      ? `Request a new signed upload URL from ${route} without credentials and confirm it is refused (401/403); then request one as an authorized user and confirm the signed policy enforces a maximum Content-Length bound.`
      : `Request a new signed upload URL from ${route} and confirm the signed policy enforces a maximum Content-Length bound, so storage rejects uploads above the limit.`,
    summary: `${unauth ? 'Unauthenticated callers' : 'Callers'} can mint ${provider} signed upload URLs${bucket ? ` for "${bucket}"` : ''} with no file size limit.`,
    observed: [
      `${route} ${status !== null ? `answered HTTP ${status} with` : 'returned'} a ${provider} signed upload URL${bucket ? ` for bucket "${bucket}"` : ''} that has no size bound`,
      expiresAtMs !== null ? `, valid until ${new Date(expiresAtMs).toISOString()}` : '',
      unauth ? '; no credentials were required to mint it' : '',
      handler ? `. The handler in ${handler} signs the URL without a content-length condition.` : '.',
    ].join(''),
    verification: '',
  }
}

function xffCopy(route: string, ev: Readonly<Record<string, unknown>>): CorroboratedFindingCopy {
  const baseline = Array.isArray(ev.baselineRemaining) ? ev.baselineRemaining.filter((x): x is number => typeof x === 'number') : []
  const spoofed = num(ev.spoofedRemaining), follow = num(ev.spoofedFollowUpRemaining), control = num(ev.postSpoofControlRemaining)
  const ip = str(ev.spoofedClientIp)
  return {
    impact: `${route} keys its rate-limit quota on the client-supplied X-Forwarded-For header. By sending a different spoofed IP address with each request, an attacker gets a fresh quota bucket every time and bypasses throttling entirely, enabling credential brute-force, scraping, or compute and cost exhaustion that the rate limit was meant to stop.`,
    remediation: 'Do not trust client-supplied X-Forwarded-For (or similar proxy) headers. Configure the reverse proxy / edge trust boundary (for example, set the framework\'s trusted-proxy setting to the exact number of proxy hops) so only the platform-appended client IP or the socket remote address keys rate-limit buckets, strip inbound forwarding headers at the edge, and add per-account limits on authenticated endpoints.',
    recheck: `Replay consecutive requests to ${route} with and without a spoofed X-Forwarded-For header and confirm all requests decrement the same rate-limit quota bucket.`,
    summary: `Spoofing X-Forwarded-For gives a fresh rate-limit quota on ${route}.`,
    observed: [
      baseline.length > 0 ? `Normal requests drained the remaining quota ${baseline.join(' → ')}` : 'Normal requests drained the remaining quota',
      `; a request with a spoofed X-Forwarded-For${ip ? ` (${ip})` : ''} received a fresh quota`,
      spoofed !== null && follow !== null ? ` (${spoofed} → ${follow} remaining)` : '',
      control !== null ? `, while a normal control request afterwards still saw ${control} remaining in the original bucket.` : '.',
    ].join(''),
    verification: '',
  }
}

function scaCopy(route: string, ev: Readonly<Record<string, unknown>>): CorroboratedFindingCopy {
  const pkg = str(ev.packageName) ?? 'the affected dependency'
  const ver = str(ev.installedVersion)
  const fixed = str(ev.fixedVersion)
  const advisory = str(ev.advisoryId) ?? 'a published advisory'
  const config = str(ev.configFile), symbol = str(ev.matchedSymbolOrDirective), lockfile = str(ev.lockfilePath)
  const status = num(ev.status), negStatus = num(ev.negativeControlStatus)
  const pv = ver ? `${pkg}@${ver}` : pkg
  return {
    impact: `${pv} is affected by ${advisory}, and the vulnerable feature is ${config ? `enabled in ${config} and ` : ''}reachable on the live application at ${route}. An attacker can exploit this known, publicly documented vulnerability against your deployment, with the impact described in the advisory.`,
    remediation: [
      `Upgrade ${pkg} to ${fixed ? `${fixed} or later` : `a version that fixes ${advisory}`}${lockfile ? `, update ${lockfile},` : ''} and redeploy.`,
      symbol && config ? `If you cannot upgrade immediately, disable or restrict the affected feature (${symbol} in ${config}).` : null,
    ].filter(Boolean).join(' '),
    recheck: `Confirm the deployed build resolves ${pkg} to ${fixed ? `${fixed} or later` : 'a fixed version'}, then re-request ${route} and confirm the vulnerable behavior is no longer reachable.`,
    summary: `${pv} (${advisory}) is deployed and its vulnerable feature is reachable at ${route}.`,
    observed: `${route} ${status !== null ? `answered HTTP ${status}` : 'responded'}${negStatus !== null ? ` while a control request to a non-existent sibling route answered HTTP ${negStatus}` : ''}, and the repository pins ${pv}${lockfile ? ` in ${lockfile}` : ''}${config ? ` with the affected feature configured in ${config}` : ''}.`,
    verification: '',
  }
}

function fallbackCopy(route: string): CorroboratedFindingCopy {
  return {
    impact: `The live application at ${route} accepted a request that its security controls should have rejected. Kovo confirmed the behavior by comparing a normal control request with a test request against the running service, so the weakness is exploitable as deployed.`,
    remediation: `Add server-side validation and authorization on ${route} so the tested request is rejected, then redeploy.`,
    recheck: `After deploying the fix, repeat the control and test requests to ${route} and confirm the test request is now rejected like the control.`,
    summary: `A security control on ${route} can be bypassed.`,
    observed: `${route} handled the test request differently from the control request in the way that indicates the control is missing.`,
    verification: '',
  }
}

/** Check names in the verification sentence; every key is a `src/vuln-taxonomy.ts` class (exhaustiveness gate). */
export const CORROBORATED_ORACLE_LABELS: Readonly<Record<string, string>> = {
  signed_url_upload_policy: 'signed upload URL policy',
  xff_ratelimit_bypass: 'rate-limit spoofing',
  sca_corroborated_cve: 'vulnerable dependency',
  version_cve: 'vulnerable dependency',
}

/** Oracle-specific plain-English copy for a kernel-corroborated finding. */
export function corroboratedFindingCopy(input: CorroboratedCopyInput): CorroboratedFindingCopy {
  const route = routeOf(input.method, input.path)
  const ev = input.evidence ?? {}
  const base = input.oracleId === 'signed_url_upload_policy' ? signedUrlCopy(route, ev)
    : input.oracleId === 'xff_ratelimit_bypass' ? xffCopy(route, ev)
      : input.oracleId === 'sca_corroborated_cve' || input.oracleId === 'version_cve' ? scaCopy(route, ev)
        : fallbackCopy(route)
  const impact = base.impact.trim().toLowerCase() === input.title.trim().toLowerCase() ? `${base.impact} ${base.summary}` : base.impact
  const observed = redactForExport(base.observed)
  const verification = clampAtBoundary(`Confirmed by Kovo's ${CORROBORATED_ORACLE_LABELS[input.oracleId] ?? resolveVulnTaxonomy(input.oracleId)?.label ?? 'corroborated'} check against host-recorded requests: ${observed}`, 600)
  // Evidence strings (bucket, IPs, package names, handler paths) are interpolated verbatim: scrub credential shapes.
  return {
    impact: redactForExport(impact), remediation: redactForExport(base.remediation), recheck: redactForExport(base.recheck), summary: redactForExport(base.summary),
    observed, verification: redactForExport(verification),
  }
}

const PROOF_FIELDS: Readonly<Record<string, readonly string[]>> = {
  signed_url_upload_policy: ['provider', 'authScheme', 'host', 'bucket', 'objectKey', 'unauthenticatedMint', 'handlerFile', 'handlerSymbol', 'expiresAtMs', 'status', 'persona', 'personaPrivilege', 'signedExchangeId', 'policyInspectedCount'],
  xff_ratelimit_bypass: ['origin', 'method', 'normalizedPath', 'limitPolicy', 'step', 'baselineRemaining', 'spoofedRemaining', 'spoofedFollowUpRemaining', 'postSpoofControlRemaining', 'baselineClientIp', 'spoofedClientIp', 'baselineExchangeIds', 'spoofedExchangeId', 'spoofedFollowUpExchangeId', 'postSpoofControlExchangeId', 'spoofDeltaMs', 'totalSpanMs'],
  sca_corroborated_cve: ['advisoryId', 'packageName', 'installedVersion', 'fixedVersion', 'lockfilePath', 'configFile', 'matchedSymbolOrDirective', 'expectedRoutePattern', 'origin', 'method', 'livePath', 'status', 'negativeControlStatus', 'contentType', 'signedExchangeId', 'negativeControlExchangeId'],
}

const isPlainProofValue = (v: unknown): boolean =>
  v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))
  || (Array.isArray(v) && v.length <= 64 && v.every(x => typeof x === 'string' || (typeof x === 'number' && Number.isFinite(x))))

/**
 * Structured, allowlisted proof metadata for the UI's oracle-aware proof card (stored as `proofReceipt.oracleEvidence`),
 * so the UI never scrapes prose or parses a truncated JSON string. XFF adds the canonical aliases the card renders.
 */
export function corroboratedProofFields(oracleId: string, evidence: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const keys = PROOF_FIELDS[oracleId] ?? Object.keys(evidence).slice(0, 32)
  const out: Record<string, unknown> = { oracleId }
  for (const k of keys) {
    const v = evidence[k]
    if (v !== undefined && isPlainProofValue(v)) out[k] = Array.isArray(v) ? [...v] : typeof v === 'string' ? v.slice(0, 512) : v
  }
  if (oracleId === 'xff_ratelimit_bypass') {
    out.headerName = 'X-Forwarded-For'
    if (out.spoofedClientIp !== undefined) out.spoofedIp = out.spoofedClientIp
    if (out.postSpoofControlRemaining !== undefined) out.controlRemaining = out.postSpoofControlRemaining
  }
  // Stored as `proofReceipt.oracleEvidence` and rendered/copied by the UI: never carry raw credential material.
  return redactJsonValueForExport(out)
}

/**
 * Structured white-box code location for a host-resolved handler. `handlerFile` is relative to `repoDir`. When `repoDir`
 * is the project's multi-repo root (`<data>/repos/<projectId>`, layout `<owner>/<repo>/...`), the leading `<owner>/<repo>`
 * segments become `repo`; otherwise `repoDir` is one mounted repo and its trailing `<owner>/<repo>` names it.
 */
export function handlerCodeLocation(input: {
  readonly repoDir: string
  readonly multiRepoRoot: boolean
  readonly handlerFile: string
  readonly handlerSymbol?: string | null
  readonly startLine?: number | null
  readonly endLine?: number | null
}): CodeLocation | null {
  const segs = input.handlerFile.replace(/\\/g, '/').split('/').filter(seg => seg && seg !== '.')
  if (segs.length === 0 || segs.includes('..')) return null
  const dirSegs = input.repoDir.replace(/\\/g, '/').split('/').filter(Boolean)
  const multi = input.multiRepoRoot && segs.length >= 3
  const repo = multi ? segs.slice(0, 2).join('/') : (dirSegs.slice(-2).join('/') || 'repo')
  const file = (multi ? segs.slice(2) : segs).join('/')
  const start = typeof input.startLine === 'number' && input.startLine >= 1 ? Math.floor(input.startLine) : 1
  const end = typeof input.endLine === 'number' && input.endLine >= start ? Math.floor(input.endLine) : start
  const symbol = input.handlerSymbol?.trim()
  return { repo: repo.slice(0, 200), file: file.slice(0, 500), startLine: start, endLine: end, ...(symbol ? { label: `Handler ${symbol}`.slice(0, 200) } : {}) }
}
