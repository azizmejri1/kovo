/**
 * Pure R3-05 confirmation-kernel oracle: Corroborated SCA × Config × Live-Endpoint CVE (`CC-BC`).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed verdict producer. Confirms an advisory ONLY when
 * all three independent evidence layers corroborate each other:
 *   1. Verified lockfile/SCA record (`isDevOnly === false`, safe repo-relative `lockfilePath`,
 *      strict SemVer with npm-strict prerelease matching and either explicit `vulnerableRange` or
 *      same-major/same-0.x-minor `fixedVersion`, accepting GHSA spaces and OSV `introduced: "0"`);
 *   2. White-box AST/config witness (`configStatus === 'confirmed_config_match'`, `configFile`
 *      scoped under `dirname(lockfilePath)`, `matchedSymbolOrDirective`, exact-segment
 *      `expectedRoutePattern` preserving `basePath` and never equal to `basePath`);
 *   3. Branded host-verified live broker exchange + mandatory host-verified `negativeControl`
 *      soft-404 witness on a sibling path, authorized in `inScopeOrigins`, exact case-sensitive
 *      route match (rejecting `;` matrix params), live status in `{200, 201, 400, 422}` (no `405`),
 *      non-HTML API check (stripping leading HTML comments; fail-closed if body & type both absent).
 *
 * Defensive QA framing: falsifies dependency-only alerts, backport mismatches, and soft-404s fail-closed.
 */
import { createHash } from 'node:crypto'

export type ModernSaasOracleId = 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'
export type ScaSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface ModernSaasOracleVerdict {
  readonly confirmed: boolean
  readonly oracleId: ModernSaasOracleId
  readonly severity?: ScaSeverity
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

const HOST_VERIFIED_WITNESS_BRAND: unique symbol = Symbol('kovo.kernel.hostVerifiedExchangeWitness')
const VALID_WITNESS_SOURCES: ReadonlySet<string> = new Set(['broker_transcript', 'proof_receipt'])
const CONTROL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
const HEX_DIGEST_RE = /^[0-9a-f]{32,128}$/i

/** Branded witness proving an exchange was minted by the host broker/receipt verifier (never a raw boolean). */
export interface HostVerifiedExchangeWitness {
  readonly [HOST_VERIFIED_WITNESS_BRAND]: true
  readonly signedExchangeId: string
  readonly verifiedBy: 'broker_transcript' | 'proof_receipt'
  readonly contentDigest?: string
}

export function createHostVerifiedExchangeWitness(
  signedExchangeId: string,
  verifiedBy: 'broker_transcript' | 'proof_receipt' = 'broker_transcript',
  contentDigest?: string,
): HostVerifiedExchangeWitness {
  const id = typeof signedExchangeId === 'string' ? signedExchangeId.trim() : ''
  if (!id || CONTROL_OR_SPACE_RE.test(id)) throw new TypeError('HostVerifiedExchangeWitness: signedExchangeId must be a non-empty clean string.')
  if (!VALID_WITNESS_SOURCES.has(verifiedBy)) throw new TypeError('HostVerifiedExchangeWitness: invalid verifiedBy source.')
  if (contentDigest !== undefined) {
    const digest = typeof contentDigest === 'string' ? contentDigest.trim().toLowerCase() : ''
    if (!HEX_DIGEST_RE.test(digest)) throw new TypeError('HostVerifiedExchangeWitness: contentDigest must be a valid hex digest (32-128 hex chars).')
    return Object.freeze({ [HOST_VERIFIED_WITNESS_BRAND]: true as const, signedExchangeId: id, verifiedBy, contentDigest: digest })
  }
  return Object.freeze({ [HOST_VERIFIED_WITNESS_BRAND]: true as const, signedExchangeId: id, verifiedBy })
}

export interface HostExchangeDigestInput {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly rawRequestBody?: string | null
  readonly rawResponseBody?: string | null
}

function canonicalHeaderEntries(headers: Readonly<Record<string, string>> | null | undefined): Array<readonly [string, string]> {
  if (!headers || typeof headers !== 'object') return []
  return Object.entries(headers)
    .map(([k, v]) => [k.toLowerCase(), String(v)] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
}

/** Single authoritative SHA-256 content digest for binding HostVerifiedExchangeWitness to HostFactLog. */
export function computeHostExchangeContentDigest(input: HostExchangeDigestInput): string {
  return createHash('sha256')
    .update(JSON.stringify({
      exchangeId: input.exchangeId.trim(),
      origin: input.origin.trim().toLowerCase(),
      method: input.method.trim().toUpperCase(),
      pathAndQuery: input.pathAndQuery,
      status: input.status,
      requestHeaders: canonicalHeaderEntries(input.requestHeaders),
      responseHeaders: canonicalHeaderEntries(input.responseHeaders),
      rawRequestBody: input.rawRequestBody ?? '',
      rawResponseBody: input.rawResponseBody ?? '',
    }))
    .digest('hex')
}

export function isHostVerifiedExchangeWitness(value: unknown): value is HostVerifiedExchangeWitness {
  if (value === null || typeof value !== 'object') return false
  const rec = value as Record<PropertyKey, unknown>
  if (rec[HOST_VERIFIED_WITNESS_BRAND] !== true) return false
  if (rec.contentDigest !== undefined && (typeof rec.contentDigest !== 'string' || !HEX_DIGEST_RE.test(rec.contentDigest))) return false
  return typeof rec.signedExchangeId === 'string' && rec.signedExchangeId.trim().length > 0 && !CONTROL_OR_SPACE_RE.test(rec.signedExchangeId) && typeof rec.verifiedBy === 'string' && VALID_WITNESS_SOURCES.has(rec.verifiedBy)
}

export interface ScaVulnerableRangeBound { readonly introduced?: string | null; readonly fixed?: string | null; readonly lastAffected?: string | null }
export type ScaConfigMatchStatus = 'confirmed_config_match' | 'plausible_only' | 'not_applicable' | 'declared_only' | 'disabled'
export type ScaReachabilityStatus = 'imported_and_called' | 'imported_only' | 'declared_only' | 'not_applicable'

export interface ScaLockfileWitness {
  readonly advisoryId: string
  readonly packageName: string
  readonly installedVersion: string
  readonly fixedVersion?: string | null
  readonly vulnerableRange?: string | ScaVulnerableRangeBound | null
  readonly lockfilePath: string
  readonly isDevOnly: boolean
  /** Optional subpath targeted by the advisory (e.g., `hono/css`, `@scope/pkg/subpath`, or bare `css`). */
  readonly requiredSubpath?: string | null
  /** Optional symbols targeted by the advisory (e.g., `['css', 'Style']`). */
  readonly requiredSymbols?: readonly string[] | null
  /** Authoritative CVSS v3/v4 numeric score (`0.0..10.0`), propagated to verdict severity. */
  readonly cvssScore?: number | null
  /** Advisory severity string (`critical|high|medium|low|info`; overridden by numeric `cvssScore` when both exist). */
  readonly advisorySeverity?: ScaSeverity | string | null
}

export interface ScaConfigWitness {
  readonly configStatus: ScaConfigMatchStatus | string
  readonly configFile: string
  readonly matchedSymbolOrDirective: string
  readonly expectedRoutePattern: string
  readonly basePath?: string | null
  readonly expectedMethod?: string | null
  /** Static import/call-graph reachability status (`declared_only` / `not_applicable` always reject fail-closed). */
  readonly reachabilityStatus?: ScaReachabilityStatus | string | null
  /** Repo-verified imported subpaths (mandatory non-empty match when the advisory targets a subpath). */
  readonly verifiedSubpaths?: readonly string[] | null
  /** Repo-verified imported/called symbols (mandatory non-empty match when `requiredSymbols` is declared). */
  readonly verifiedSymbols?: readonly string[] | null
  /** Optional repo-relative source files where subpath/symbol reachability was verified (scoped to lockfile workspace). */
  readonly reachabilityEvidenceFiles?: readonly string[] | null
}

export interface ScaLiveBrokerExchange {
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly signedExchangeId?: string
  readonly origin: string
  readonly method: string
  readonly livePath: string
  readonly status: number | null
  readonly bodyHash: string
  readonly contentType?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
}

export interface ScaCorroboratedCveInput {
  readonly lockfile: ScaLockfileWitness
  readonly config: ScaConfigWitness
  readonly exchange: ScaLiveBrokerExchange
  readonly negativeControl: ScaLiveBrokerExchange
  readonly inScopeOrigins: readonly string[]
  readonly expectApiResponse?: boolean
}

interface ParsedSemver { readonly major: number; readonly minor: number; readonly patch: number; readonly prerelease: readonly (number | string)[] }
interface ParsedComparator { readonly op: '<' | '<=' | '>' | '>=' | '='; readonly ver: ParsedSemver }

const ADVISORY_ID_RE = /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i
const PACKAGE_NAME_RE = /^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._/-]{0,213}$/i
const SEMVER_RE = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/
const NUMERIC_IDENT_RE = /^(?:0|[1-9]\d*)$/
const LEADING_ZERO_DIGITS_RE = /^0\d+$/
const PRERELEASE_IDENT_RE = /^[0-9A-Za-z-]+$/
const RANGE_TOKEN_RE = /^(<=|>=|<|>|=)?\s*([^\s,]+)\s*(?:,\s*)?/
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/
const PERCENT_TRAVERSAL_RE = /%(?:2e|2f|5c|3b)/i
const HTTP_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i
const HTML_BODY_START_RE = /^(?:<!doctype\s+html\b|<html\b)/i
const HTML_FRAGMENT_START_RE = /^(?:<!doctype\s+html\b|<(?:html|head|body|script|div)\b)/i
const LIVE_REACHABLE_STATUSES: ReadonlySet<number> = new Set([200, 201, 400, 422])
const ZERO_SEMVER: ParsedSemver = Object.freeze({ major: 0, minor: 0, patch: 0, prerelease: Object.freeze([]) })
const REACHABLE_IMPORT_STATUSES: ReadonlySet<string> = new Set(['imported_and_called', 'imported_only'])
const SUBPATH_SPEC_RE = /^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._/-]{0,213}$/i
const SEVERITY_MAP: ReadonlyMap<string, ScaSeverity> = new Map([
  ['critical', 'critical'], ['high', 'high'], ['medium', 'medium'], ['moderate', 'medium'],
  ['low', 'low'], ['info', 'info'], ['informational', 'info'], ['none', 'info'],
])

function splitPackageAndSubpath(pkg: string): { readonly basePkg: string; readonly inlineSubpath: string | null } {
  const clean = pkg.trim().replace(/\/+$/, '')
  const segs = clean.split('/').filter(Boolean)
  if (clean.startsWith('@')) {
    if (segs.length <= 2) return { basePkg: clean, inlineSubpath: null }
    return { basePkg: `${segs[0]}/${segs[1]}`, inlineSubpath: clean }
  }
  if (segs.length <= 1) return { basePkg: clean, inlineSubpath: null }
  return { basePkg: segs[0]!, inlineSubpath: clean }
}

function normalizeSubpathSpec(raw: unknown, basePkg: string): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim().replace(/^\.\//, '').replace(/\/+$/, '')
  if (!trimmed || CONTROL_OR_SPACE_RE.test(trimmed) || trimmed.includes('\\') || trimmed.includes('..') || !SUBPATH_SPEC_RE.test(trimmed)) return null
  if (trimmed === basePkg) return trimmed
  if (trimmed.startsWith(`${basePkg}/`)) return trimmed
  if (!trimmed.startsWith('@') && !basePkg.startsWith('@') && trimmed.includes('/')) return trimmed
  if (trimmed.startsWith('@') && trimmed.split('/').length >= 3) return trimmed
  return `${basePkg}/${trimmed.replace(/^\/+/, '')}`
}

function resolveScaSeverity(cvssScore: unknown, advisorySeverity: unknown): { readonly ok: true; readonly severity: ScaSeverity; readonly cvssScore: number | null } | { readonly ok: false; readonly rejectedBy: string; readonly reason: string } {
  let parsedScore: number | null = null
  let rawScore: number | null = null
  if (cvssScore !== undefined && cvssScore !== null) {
    if (typeof cvssScore !== 'number' || !Number.isFinite(cvssScore) || cvssScore < 0 || cvssScore > 10) {
      return { ok: false, rejectedBy: 'sca_invalid_cvss_score', reason: `Invalid CVSS score "${String(cvssScore)}"; expected a finite number in [0.0, 10.0].` }
    }
    rawScore = cvssScore
    parsedScore = Math.round(cvssScore * 10) / 10
  }
  let parsedLabel: ScaSeverity | null = null
  if (advisorySeverity !== undefined && advisorySeverity !== null && String(advisorySeverity).trim() !== '') {
    if (typeof advisorySeverity !== 'string') {
      return { ok: false, rejectedBy: 'sca_invalid_severity', reason: `Invalid advisorySeverity type "${typeof advisorySeverity}".` }
    }
    const mapped = SEVERITY_MAP.get(advisorySeverity.trim().toLowerCase())
    if (!mapped) return { ok: false, rejectedBy: 'sca_invalid_severity', reason: `Unrecognized advisorySeverity "${advisorySeverity.trim()}".` }
    parsedLabel = mapped
  }
  if (parsedScore !== null && rawScore !== null) {
    const severity: ScaSeverity = rawScore >= 9.0 ? 'critical' : rawScore >= 7.0 ? 'high' : rawScore >= 4.0 ? 'medium' : rawScore > 0 ? 'low' : 'info'
    return { ok: true, severity, cvssScore: parsedScore }
  }
  return { ok: true, severity: parsedLabel ?? 'medium', cvssScore: null }
}

function fail(rejectedBy: string, missingEvidence: readonly string[], reason: string, evidence: Record<string, unknown> = {}): ModernSaasOracleVerdict {
  return Object.freeze({ confirmed: false, oracleId: 'sca_corroborated_cve', reason, rejectedBy, missingEvidence: Object.freeze([...missingEvidence]), evidence: Object.freeze({ ...evidence }) })
}

function parseStrictSemver(raw: unknown): ParsedSemver | null {
  if (typeof raw !== 'string') return null
  const m = SEMVER_RE.exec(raw.trim())
  if (!m) return null
  const [major, minor, patch] = [Number(m[1]), Number(m[2]), Number(m[3])]
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) return null
  const prerelease: Array<number | string> = []
  if (m[4] !== undefined) {
    for (const part of m[4].split('.')) {
      if (!part || !PRERELEASE_IDENT_RE.test(part) || LEADING_ZERO_DIGITS_RE.test(part)) return null
      prerelease.push(NUMERIC_IDENT_RE.test(part) ? Number(part) : part)
    }
  }
  if (m[5] !== undefined && m[5].split('.').some(p => !p || !PRERELEASE_IDENT_RE.test(p))) return null
  return { major, minor, patch, prerelease }
}

const sameTuple = (a: ParsedSemver, b: ParsedSemver): boolean => a.major === b.major && a.minor === b.minor && a.patch === b.patch

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0
  if (a.prerelease.length === 0) return 1
  if (b.prerelease.length === 0) return -1
  for (let i = 0; i < Math.max(a.prerelease.length, b.prerelease.length); i += 1) {
    const x = a.prerelease[i], y = b.prerelease[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    if (x === y) continue
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1
    if (typeof x === 'number') return -1
    if (typeof y === 'number') return 1
    return x < y ? -1 : 1
  }
  return 0
}

function parseClauseComparators(clause: string): ParsedComparator[] | null {
  let rest = clause.trim()
  if (!rest) return null
  const out: ParsedComparator[] = []
  while (rest.length > 0) {
    const m = RANGE_TOKEN_RE.exec(rest)
    if (!m) return null
    const op = (m[1] ?? '=') as ParsedComparator['op']
    const ver = parseStrictSemver(m[2])
    if (!ver) return null
    out.push({ op, ver })
    rest = rest.slice(m[0].length).trim()
  }
  return out.length > 0 ? out : null
}

function clauseMatchesNpmStrict(installed: ParsedSemver, comps: readonly ParsedComparator[]): boolean {
  for (const c of comps) {
    const cmp = compareSemver(installed, c.ver)
    const holds = c.op === '<' ? cmp < 0 : c.op === '<=' ? cmp <= 0 : c.op === '>' ? cmp > 0 : c.op === '>=' ? cmp >= 0 : cmp === 0
    if (!holds) return false
  }
  // npm-strict prerelease rule: a prerelease version only satisfies a comparator set if at least
  // one comparator in the set has a prerelease tag on the exact same [major, minor, patch] tuple.
  if (installed.prerelease.length > 0) {
    return comps.some(c => c.ver.prerelease.length > 0 && sameTuple(installed, c.ver))
  }
  return true
}

function evaluateVulnerableRange(installed: ParsedSemver, range: string | ScaVulnerableRangeBound): { readonly ok: boolean; readonly matched: boolean; readonly error?: string } {
  if (typeof range === 'string') {
    const trimmed = range.trim()
    if (!trimmed) return { ok: false, matched: false, error: 'empty_range' }
    const clauses = trimmed.split('||').map(c => c.trim())
    if (clauses.some(c => !c)) return { ok: false, matched: false, error: 'empty_clause' }
    let anyMatched = false
    for (const clause of clauses) {
      const comps = parseClauseComparators(clause)
      if (!comps) return { ok: false, matched: false, error: `invalid_clause:${clause}` }
      if (clauseMatchesNpmStrict(installed, comps)) anyMatched = true
    }
    return { ok: true, matched: anyMatched }
  }
  if (range !== null && typeof range === 'object') {
    const comps: ParsedComparator[] = []
    if (range.introduced !== undefined && range.introduced !== null && String(range.introduced).trim() !== '') {
      const rawIntro = typeof range.introduced === 'string' ? range.introduced.trim() : ''
      const intro = rawIntro === '0' ? ZERO_SEMVER : parseStrictSemver(rawIntro)
      if (!intro) return { ok: false, matched: false, error: 'invalid_introduced_semver' }
      comps.push({ op: '>=', ver: intro })
    }
    if (range.fixed !== undefined && range.fixed !== null && String(range.fixed).trim() !== '') {
      const fixed = parseStrictSemver(range.fixed)
      if (!fixed) return { ok: false, matched: false, error: 'invalid_fixed_semver' }
      comps.push({ op: '<', ver: fixed })
    }
    if (range.lastAffected !== undefined && range.lastAffected !== null && String(range.lastAffected).trim() !== '') {
      const last = parseStrictSemver(range.lastAffected)
      if (!last) return { ok: false, matched: false, error: 'invalid_last_affected_semver' }
      comps.push({ op: '<=', ver: last })
    }
    if (comps.length === 0) return { ok: false, matched: false, error: 'empty_bound_object' }
    return { ok: true, matched: clauseMatchesNpmStrict(installed, comps) }
  }
  return { ok: false, matched: false, error: 'unsupported_range_type' }
}

export function isSafeRepoRelativePath(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false
  const p = raw.trim()
  if (!p || p !== raw || CONTROL_CHAR_RE.test(p) || p.startsWith('/') || p.endsWith('/') || p.includes('\\') || p.includes('://')) return false
  if (WINDOWS_DRIVE_RE.test(p) || PERCENT_TRAVERSAL_RE.test(p)) return false
  return p.split('/').every(s => s.length > 0 && s !== '.' && s !== '..')
}

function isUnderLockfileWorkspace(configFile: string, lockfilePath: string): boolean {
  const slash = lockfilePath.lastIndexOf('/')
  if (slash < 0) return true
  const dirPrefix = `${lockfilePath.slice(0, slash)}/`
  return configFile.startsWith(dirPrefix)
}

export function normalizeHttpOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || CONTROL_OR_SPACE_RE.test(trimmed)) return null
  let parsed: URL
  try { parsed = new URL(trimmed) } catch { return null }
  if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || !parsed.hostname || parsed.username || parsed.password) return null
  if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) return null
  return parsed.origin.toLowerCase()
}

export function getHeaderCI(headers: Readonly<Record<string, string>> | null | undefined, name: string): string | null {
  if (!headers || typeof headers !== 'object') return null
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === lower && typeof v === 'string') return v
  return null
}

function normalizeCleanPath(raw: unknown, allowQuery: boolean): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.startsWith('/') || trimmed.startsWith('//') || CONTROL_OR_SPACE_RE.test(trimmed)) return null
  if (trimmed.includes('\\') || PERCENT_TRAVERSAL_RE.test(trimmed)) return null
  const qIdx = trimmed.indexOf('?'), hIdx = trimmed.indexOf('#')
  if (!allowQuery && (qIdx >= 0 || hIdx >= 0)) return null
  const pathOnly = trimmed.slice(0, Math.min(qIdx >= 0 ? qIdx : trimmed.length, hIdx >= 0 ? hIdx : trimmed.length))
  const segs = pathOnly.split('/').slice(1)
  if (pathOnly.length > 1 && segs[segs.length - 1] === '') segs.pop()
  if (segs.some(s => s === '' || s === '.' || s === '..' || s.includes(';'))) return null
  return segs.length === 0 ? '/' : `/${segs.join('/')}`
}

const isParamSegment = (s: string): boolean =>
  (s.startsWith(':') && s.length > 1) || (s.startsWith('{') && s.endsWith('}') && s.length > 2) || (s.startsWith('[') && s.endsWith(']') && s.length > 2 && !s.startsWith('[...'))

const isWildcardSegment = (s: string): boolean =>
  s === '*' || (s.startsWith('[...') && s.endsWith(']') && s.length > 5) || (s.startsWith(':') && s.endsWith('*'))

function pathMatchesRoutePattern(liveNormalized: string, patternNormalized: string): boolean {
  const patSegs = patternNormalized === '/' ? [] : patternNormalized.slice(1).split('/')
  const liveSegs = liveNormalized === '/' ? [] : liveNormalized.slice(1).split('/')
  if (patSegs.length === 0) return liveSegs.length === 0
  const hasWildcard = isWildcardSegment(patSegs[patSegs.length - 1]!)
  const fixedPat = hasWildcard ? patSegs.slice(0, -1) : patSegs
  if (hasWildcard ? liveSegs.length < fixedPat.length : liveSegs.length !== fixedPat.length) return false
  for (let i = 0; i < fixedPat.length; i += 1) {
    const pSeg = fixedPat[i]!
    if (!isParamSegment(pSeg) && pSeg !== liveSegs[i]!) return false
  }
  return true
}

function isTrueSiblingPath(liveNormalized: string, negNormalized: string): boolean {
  const liveSegs = liveNormalized === '/' ? [] : liveNormalized.slice(1).split('/')
  const negSegs = negNormalized === '/' ? [] : negNormalized.slice(1).split('/')
  if (liveSegs.length === 0 || negSegs.length !== liveSegs.length) return false
  for (let i = 0; i < liveSegs.length - 1; i += 1) if (negSegs[i] !== liveSegs[i]) return false
  const negFinal = negSegs[negSegs.length - 1]!
  return negFinal.length > 0 && negFinal !== liveSegs[liveSegs.length - 1]! && !isParamSegment(negFinal) && !isWildcardSegment(negFinal)
}

function extractContentTypeMime(contentType: unknown, headers: Readonly<Record<string, string>> | null | undefined): string | null {
  let raw = typeof contentType === 'string' && contentType.trim() ? contentType.trim() : null
  if (!raw && headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === 'content-type' && typeof v === 'string' && v.trim()) { raw = v.trim(); break }
    }
  }
  return raw ? raw.split(';')[0]!.trim().toLowerCase() : null
}

function stripLeadingHtmlComments(body: string): string {
  let s = body.trimStart()
  while (s.startsWith('<!--')) {
    const end = s.indexOf('-->', 4)
    if (end < 0) return s
    s = s.slice(end + 3).trimStart()
  }
  return s
}

function resolveExchangeId(ex: ScaLiveBrokerExchange): string | null {
  if (!isHostVerifiedExchangeWitness(ex.hostWitness)) return null
  if (ex.signedExchangeId !== undefined && (typeof ex.signedExchangeId !== 'string' || ex.signedExchangeId.trim() !== ex.hostWitness.signedExchangeId)) return null
  return ex.hostWitness.signedExchangeId
}

export function evaluateScaCorroboratedCve(input: ScaCorroboratedCveInput): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !input.lockfile || !input.config || !input.exchange || !input.negativeControl) {
    return fail('sca_malformed_input', ['lockfile', 'config', 'exchange', 'negativeControl'], 'Corroborated SCA oracle requires lockfile, config, exchange, and negativeControl objects.')
  }
  const { lockfile, config, exchange, negativeControl } = input

  // Layer 1: Verified Lockfile / SCA Record
  const advisoryId = typeof lockfile.advisoryId === 'string' ? lockfile.advisoryId.trim() : ''
  if (!advisoryId || !ADVISORY_ID_RE.test(advisoryId)) return fail('sca_invalid_advisory_id', ['valid_advisory_id'], 'Lockfile witness requires a valid CVE or GHSA advisory identifier.')
  const packageName = typeof lockfile.packageName === 'string' ? lockfile.packageName.trim() : ''
  if (!packageName || !PACKAGE_NAME_RE.test(packageName) || packageName.includes('..')) return fail('sca_invalid_package_name', ['valid_package_name'], 'Lockfile witness requires a valid non-empty package name.')
  if (lockfile.isDevOnly !== false) return fail('sca_dev_only_or_unclassified', ['explicit_production_dependency'], `Package ${packageName} must explicitly attest isDevOnly === false.`)
  if (!isSafeRepoRelativePath(lockfile.lockfilePath)) return fail('sca_invalid_lockfile_path', ['repo_relative_lockfile_path'], 'Lockfile path must be a clean repo-relative path without traversal.')
  const installed = parseStrictSemver(lockfile.installedVersion)
  if (!installed) return fail('sca_invalid_installed_semver', ['valid_installed_semver'], `Installed version "${String(lockfile.installedVersion ?? '')}" is not valid strict SemVer.`)

  const hasFixed = typeof lockfile.fixedVersion === 'string' && lockfile.fixedVersion.trim() !== ''
  const hasRange = lockfile.vulnerableRange !== undefined && lockfile.vulnerableRange !== null && (typeof lockfile.vulnerableRange !== 'string' || lockfile.vulnerableRange.trim() !== '')
  if (!hasFixed && !hasRange) return fail('sca_missing_version_bound', ['fixed_version_or_vulnerable_range'], 'Lockfile witness must specify either a valid fixedVersion or explicit vulnerableRange.')
  if (hasFixed) {
    const fixed = parseStrictSemver(lockfile.fixedVersion)
    if (!fixed) return fail('sca_invalid_fixed_semver', ['valid_fixed_semver'], `Fixed version "${String(lockfile.fixedVersion)}" is not valid strict SemVer.`)
    if (!hasRange && (installed.major !== fixed.major || (installed.major === 0 && installed.minor !== fixed.minor))) {
      return fail('sca_fixed_version_branch_mismatch', ['vulnerable_range_or_same_major_fixed_version'], `fixedVersion-only witness (${lockfile.fixedVersion!.trim()}) crosses major/0.x-minor branch from installed ${lockfile.installedVersion.trim()}; supply explicit vulnerableRange to prevent backport false positives.`)
    }
    if (!clauseMatchesNpmStrict(installed, [{ op: '<', ver: fixed }])) {
      return fail('sca_version_already_patched', ['installed_version_lt_fixed_version'], `Installed version ${lockfile.installedVersion.trim()} is not strictly vulnerable below fixed version ${lockfile.fixedVersion!.trim()}.`, { advisoryId, packageName })
    }
  }
  if (hasRange) {
    const rangeResult = evaluateVulnerableRange(installed, lockfile.vulnerableRange!)
    if (!rangeResult.ok) return fail('sca_invalid_vulnerable_range', ['valid_vulnerable_range'], `Vulnerable range could not be parsed strictly (${rangeResult.error ?? 'invalid'}).`)
    if (!rangeResult.matched) return fail('sca_version_outside_vulnerable_range', ['installed_version_in_vulnerable_range'], `Installed version ${lockfile.installedVersion.trim()} does not match the declared vulnerable range under strict SemVer rules.`, { advisoryId, packageName })
  }

  const sev = resolveScaSeverity(lockfile.cvssScore, lockfile.advisorySeverity)
  if (!sev.ok) return fail(sev.rejectedBy, ['valid_cvss_or_advisory_severity'], sev.reason)

  // Layer 2: AST / Config Corroboration Witness + Subpath/Symbol Reachability
  if (config.configStatus !== 'confirmed_config_match') {
    return fail('sca_config_not_confirmed', ['confirmed_config_match'], `Config corroboration status "${String(config.configStatus ?? '')}" rejected; strict "confirmed_config_match" is required.`)
  }
  let normReachStatus: string | null = null
  if (config.reachabilityStatus !== undefined && config.reachabilityStatus !== null) {
    if (typeof config.reachabilityStatus !== 'string') return fail('sca_subpath_not_reachable', ['verified_subpath_or_symbol_reachability'], 'Config reachabilityStatus must be a valid string when provided.')
    normReachStatus = config.reachabilityStatus.trim().toLowerCase()
    if (!REACHABLE_IMPORT_STATUSES.has(normReachStatus)) {
      return fail('sca_subpath_not_reachable', ['verified_subpath_or_symbol_reachability'], `SCA reachabilityStatus "${config.reachabilityStatus.trim()}" rejected fail-closed; declared_only/not_applicable leads cannot confirm.`)
    }
  }
  const { basePkg, inlineSubpath } = splitPackageAndSubpath(packageName)
  let targetSubpath: string | null = inlineSubpath
  if (lockfile.requiredSubpath !== undefined && lockfile.requiredSubpath !== null && String(lockfile.requiredSubpath).trim() !== '') {
    const normSub = normalizeSubpathSpec(lockfile.requiredSubpath, basePkg)
    if (!normSub || normSub === basePkg) return fail('sca_invalid_required_subpath', ['valid_required_subpath'], `Lockfile requiredSubpath "${String(lockfile.requiredSubpath)}" is invalid.`)
    targetSubpath = normSub
  }
  const verifiedSubpaths: string[] = []
  if (config.verifiedSubpaths !== undefined && config.verifiedSubpaths !== null) {
    if (!Array.isArray(config.verifiedSubpaths)) return fail('sca_subpath_not_reachable', ['verified_subpath_reachability'], 'Config verifiedSubpaths must be an array when provided.')
    for (const rawSub of config.verifiedSubpaths) {
      const normSub = normalizeSubpathSpec(rawSub, basePkg)
      if (!normSub) return fail('sca_subpath_not_reachable', ['verified_subpath_reachability'], `Invalid verifiedSubpaths entry "${String(rawSub)}".`)
      if (!verifiedSubpaths.includes(normSub)) verifiedSubpaths.push(normSub)
    }
  }
  if (targetSubpath !== null) {
    if (verifiedSubpaths.length === 0 || !verifiedSubpaths.includes(targetSubpath)) {
      return fail('sca_subpath_not_reachable', ['verified_subpath_reachability'], `Advisory ${advisoryId} targets subpath "${targetSubpath}", but verifiedSubpaths [${verifiedSubpaths.join(', ') || 'none'}] does not prove subpath import/reachability.`, { advisoryId, packageName, requiredSubpath: targetSubpath, verifiedSubpaths })
    }
  }
  const requiredSymbols: string[] = []
  if (lockfile.requiredSymbols !== undefined && lockfile.requiredSymbols !== null) {
    if (!Array.isArray(lockfile.requiredSymbols)) return fail('sca_symbol_not_reachable', ['verified_symbol_reachability'], 'Lockfile requiredSymbols must be an array when provided.')
    for (const sym of lockfile.requiredSymbols) {
      const clean = typeof sym === 'string' ? sym.trim() : ''
      if (!clean || CONTROL_OR_SPACE_RE.test(clean)) return fail('sca_symbol_not_reachable', ['verified_symbol_reachability'], 'Lockfile requiredSymbols contains an invalid symbol name.')
      if (!requiredSymbols.includes(clean)) requiredSymbols.push(clean)
    }
  }
  const verifiedSymbols: string[] = []
  if (config.verifiedSymbols !== undefined && config.verifiedSymbols !== null) {
    if (!Array.isArray(config.verifiedSymbols)) return fail('sca_symbol_not_reachable', ['verified_symbol_reachability'], 'Config verifiedSymbols must be an array when provided.')
    for (const sym of config.verifiedSymbols) {
      const clean = typeof sym === 'string' ? sym.trim() : ''
      if (!clean || CONTROL_OR_SPACE_RE.test(clean)) return fail('sca_symbol_not_reachable', ['verified_symbol_reachability'], 'Config verifiedSymbols contains an invalid symbol name.')
      if (!verifiedSymbols.includes(clean)) verifiedSymbols.push(clean)
    }
  }
  if (requiredSymbols.length > 0 && !requiredSymbols.some(s => verifiedSymbols.includes(s))) {
    return fail('sca_symbol_not_reachable', ['verified_symbol_reachability'], `Advisory ${advisoryId} requires symbol reachability (${requiredSymbols.join(', ')}), but verifiedSymbols [${verifiedSymbols.join(', ') || 'none'}] matched none.`, { advisoryId, packageName, requiredSymbols, verifiedSymbols })
  }
  if (config.reachabilityEvidenceFiles !== undefined && config.reachabilityEvidenceFiles !== null) {
    if (!Array.isArray(config.reachabilityEvidenceFiles) || config.reachabilityEvidenceFiles.length === 0) {
      return fail('sca_invalid_reachability_evidence', ['valid_reachability_evidence_files'], 'Config reachabilityEvidenceFiles must be a non-empty array of workspace-scoped repo-relative paths when provided.')
    }
    for (const file of config.reachabilityEvidenceFiles) {
      if (!isSafeRepoRelativePath(file) || !isUnderLockfileWorkspace(file, lockfile.lockfilePath)) {
        return fail('sca_invalid_reachability_evidence', ['valid_reachability_evidence_files'], `Reachability evidence file "${String(file)}" is invalid or outside lockfile workspace "${lockfile.lockfilePath}".`)
      }
    }
  }
  if (!isSafeRepoRelativePath(config.configFile)) return fail('sca_invalid_config_file', ['repo_relative_config_file'], 'Config witness file path must be a clean repo-relative path without traversal.')
  if (!isUnderLockfileWorkspace(config.configFile, lockfile.lockfilePath)) {
    return fail('sca_config_outside_lockfile_workspace', ['config_under_lockfile_workspace'], `Config file "${config.configFile}" is outside lockfile workspace "${lockfile.lockfilePath}".`)
  }
  const symbol = typeof config.matchedSymbolOrDirective === 'string' ? config.matchedSymbolOrDirective.trim() : ''
  if (!symbol || CONTROL_CHAR_RE.test(symbol)) return fail('sca_missing_config_symbol', ['matched_symbol_or_directive'], 'Config witness requires a non-empty matchedSymbolOrDirective.')
  const expectedRoute = normalizeCleanPath(config.expectedRoutePattern, false)
  if (!expectedRoute) return fail('sca_invalid_expected_route', ['valid_expected_route_pattern'], 'Config witness requires a valid normalized expectedRoutePattern starting with "/".')
  let normBase: string | null = null
  if (config.basePath !== undefined && config.basePath !== null && String(config.basePath).trim() !== '') {
    normBase = normalizeCleanPath(config.basePath, false)
    if (!normBase) return fail('sca_invalid_base_path', ['valid_base_path'], 'Config witness basePath must be a valid clean path starting with "/".')
    if (normBase !== '/') {
      if (expectedRoute === normBase) return fail('sca_live_path_mismatch', ['specific_route_under_base_path'], `Expected route "${expectedRoute}" cannot equal bare basePath "${normBase}".`)
      if (!expectedRoute.startsWith(`${normBase}/`)) return fail('sca_route_missing_base_path', ['base_path_preserved_in_route'], `Expected route "${expectedRoute}" does not preserve configured basePath "${normBase}".`)
    }
  }

  // Layer 3: Branded Host-Verified Live Exchange + Mandatory Soft-404 Negative Control
  if (!Array.isArray(input.inScopeOrigins) || input.inScopeOrigins.length === 0) {
    return fail('sca_missing_in_scope_origins', ['non_empty_in_scope_origins'], 'Corroborated SCA oracle requires a non-empty inScopeOrigins allowlist.')
  }
  const allowedOrigins = new Set(input.inScopeOrigins.map(o => normalizeHttpOrigin(o)).filter((o): o is string => o !== null))
  if (allowedOrigins.size === 0) return fail('sca_missing_in_scope_origins', ['valid_in_scope_origins'], 'inScopeOrigins contains no valid http:// or https:// origins.')

  const exchangeId = resolveExchangeId(exchange)
  if (!exchangeId) return fail('sca_unverified_exchange', ['branded_host_verified_witness'], 'Live exchange requires a valid branded HostVerifiedExchangeWitness.')
  const negId = resolveExchangeId(negativeControl)
  if (!negId || negId === exchangeId) return fail('sca_unverified_negative_control', ['distinct_branded_negative_control'], 'Soft-404 negativeControl requires a distinct valid branded HostVerifiedExchangeWitness.')

  const origin = normalizeHttpOrigin(exchange.origin)
  if (!origin) return fail('sca_invalid_origin', ['valid_http_or_https_origin'], 'Live exchange requires a valid http:// or https:// origin.')
  if (!allowedOrigins.has(origin)) return fail('sca_origin_out_of_scope', ['in_scope_origin'], `Live exchange origin "${origin}" is outside the authorized in-scope origins.`)
  const negOrigin = normalizeHttpOrigin(negativeControl.origin)
  if (negOrigin !== origin) return fail('sca_negative_control_mismatch', ['same_origin_negative_control'], 'Negative control must target the exact same origin as the live exchange.')

  const method = typeof exchange.method === 'string' ? exchange.method.trim().toUpperCase() : ''
  if (!method || !HTTP_METHOD_RE.test(method)) return fail('sca_invalid_method', ['valid_http_method'], `Live exchange HTTP method "${String(exchange.method ?? '')}" is invalid.`)
  const negMethod = typeof negativeControl.method === 'string' ? negativeControl.method.trim().toUpperCase() : ''
  if (negMethod !== method) return fail('sca_negative_control_mismatch', ['same_method_negative_control'], 'Negative control must use the exact same HTTP method as the live exchange.')
  if (config.expectedMethod !== undefined && config.expectedMethod !== null) {
    if (typeof config.expectedMethod !== 'string') return fail('sca_invalid_expected_method', ['valid_expected_method'], 'Config expectedMethod must be a string when provided.')
    const expMethod = config.expectedMethod.trim().toUpperCase()
    if (expMethod && expMethod !== 'ANY' && method !== expMethod) return fail('sca_method_mismatch', ['expected_http_method'], `Live exchange method ${method} does not match expected config method ${expMethod}.`)
  }

  const livePath = normalizeCleanPath(exchange.livePath, true)
  if (!livePath) return fail('sca_invalid_live_path', ['valid_live_path'], 'Live exchange path must be a clean path starting with "/" without traversal or ";" matrix parameters.')
  if (!pathMatchesRoutePattern(livePath, expectedRoute)) {
    return fail('sca_live_path_mismatch', ['live_path_matching_expected_route'], `Live exchange path "${livePath}" does not match expected route pattern "${expectedRoute}".`, { expectedRoutePattern: expectedRoute, livePath })
  }
  const negPath = normalizeCleanPath(negativeControl.livePath, true)
  if (!negPath || !isTrueSiblingPath(livePath, negPath)) {
    return fail('sca_invalid_negative_control_path', ['true_sibling_negative_control_path'], 'Negative control must have the exact same segment count and parent segments as livePath, differing only in a literal final segment.')
  }

  const status = exchange.status
  if (typeof status !== 'number' || !Number.isInteger(status) || !LIVE_REACHABLE_STATUSES.has(status)) {
    return fail('sca_endpoint_not_reachable', ['live_reachable_handler_status'], `Live exchange returned status ${String(status ?? 'null')}; expected a live handler status (200/201/400/422).`, { status: status ?? null, livePath })
  }
  const negStatus = negativeControl.status
  if (typeof negStatus !== 'number' || !Number.isInteger(negStatus) || negStatus < 100 || negStatus >= 600) {
    return fail('sca_invalid_negative_control_status', ['valid_negative_control_status'], 'Negative control requires a valid HTTP status code.')
  }
  const liveBodyHash = typeof exchange.bodyHash === 'string' ? exchange.bodyHash.trim().toLowerCase() : ''
  const negBodyHash = typeof negativeControl.bodyHash === 'string' ? negativeControl.bodyHash.trim().toLowerCase() : ''
  if (!liveBodyHash || !negBodyHash || CONTROL_OR_SPACE_RE.test(liveBodyHash) || CONTROL_OR_SPACE_RE.test(negBodyHash)) {
    return fail('sca_missing_body_hash', ['live_and_control_body_hashes'], 'Both live exchange and negative control require non-empty bodyHash digests.')
  }

  const mime = extractContentTypeMime(exchange.contentType, exchange.responseHeaders)
  const negMime = extractContentTypeMime(negativeControl.contentType, negativeControl.responseHeaders)
  if (negStatus === status && (negBodyHash === liveBodyHash || negMime === mime)) {
    return fail('sca_soft_404_match', ['distinct_from_negative_control'], `Live response (${status}, ${mime ?? 'none'}) matches sibling soft-404 negative control on "${negPath}".`, { status, negStatus, negPath })
  }
  if (input.expectApiResponse !== false) {
    const hasBody = typeof exchange.responseBody === 'string' && exchange.responseBody.trim().length > 0
    if (!mime && !hasBody) return fail('sca_missing_content_type_and_body', ['content_type_or_response_body'], 'API response corroboration requires Content-Type or responseBody to rule out HTML catch-alls.')
    const strippedBody = hasBody ? stripLeadingHtmlComments(exchange.responseBody!) : ''
    const htmlSniffed = mime ? HTML_BODY_START_RE.test(strippedBody) : HTML_FRAGMENT_START_RE.test(strippedBody)
    if (mime === 'text/html' || mime === 'application/xhtml+xml' || htmlSniffed) {
      return fail('sca_spa_html_catchall', ['non_html_api_response'], `Live exchange on "${livePath}" returned an HTML document (${mime ?? 'html_body'}), rejecting SPA catch-all false positive.`, { status, contentType: mime, livePath })
    }
  }

  return Object.freeze({
    confirmed: true,
    oracleId: 'sca_corroborated_cve',
    severity: sev.severity,
    reason: `Corroborated ${advisoryId} (${sev.severity}${sev.cvssScore !== null ? `, CVSS ${sev.cvssScore}` : ''}) on ${packageName}@${lockfile.installedVersion.trim()} (${lockfile.lockfilePath}) with config match in ${config.configFile} (${symbol}) and host-verified ${method} ${livePath} -> ${status} vs control ${negPath} -> ${negStatus}.`,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      advisoryId, packageName, installedVersion: lockfile.installedVersion.trim(), fixedVersion: hasFixed ? lockfile.fixedVersion!.trim() : null,
      severity: sev.severity, ...(sev.cvssScore !== null ? { cvssScore: sev.cvssScore } : {}),
      ...(targetSubpath !== null ? { requiredSubpath: targetSubpath, verifiedSubpaths: Object.freeze([...verifiedSubpaths]) } : {}),
      ...(verifiedSymbols.length > 0 ? { verifiedSymbols: Object.freeze([...verifiedSymbols]) } : {}),
      ...(normReachStatus !== null ? { reachabilityStatus: normReachStatus } : {}),
      lockfilePath: lockfile.lockfilePath, configFile: config.configFile, matchedSymbolOrDirective: symbol, expectedRoutePattern: expectedRoute,
      signedExchangeId: exchangeId, negativeControlExchangeId: negId, origin, method, livePath, status, negativeControlStatus: negStatus, contentType: mime,
    }),
  })
}
