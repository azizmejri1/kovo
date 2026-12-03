/**
 * Pure R3-05 confirmation-kernel oracle: Corroborated SCA x Config x Live-Endpoint CVE (`CC-BC`).
 * Synchronous, deterministic, zero-I/O, fail-closed: confirms only when non-dev lockfile SemVer,
 * workspace-scoped config + subpath/symbol reachability, and host-verified live vs sibling control agree.
 * Defensive QA framing: falsifies dependency-only alerts, backport mismatches, and soft-404s.
 */
import { createHash } from 'node:crypto'

export type ModernSaasOracleId = 'sca_corroborated_cve' | 'signed_url_upload_policy' | 'xff_ratelimit_bypass'
export type ScaSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type ScaConfigMatchStatus = 'confirmed_config_match' | 'plausible_only' | 'not_applicable' | 'declared_only' | 'disabled'
export type ScaReachabilityStatus = 'imported_and_called' | 'imported_only' | 'declared_only' | 'not_applicable'

export interface ModernSaasOracleVerdict {
  readonly confirmed: boolean; readonly oracleId: ModernSaasOracleId; readonly severity?: ScaSeverity
  readonly reason: string; readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]; readonly evidence: Readonly<Record<string, unknown>>
}

const HOST_VERIFIED_WITNESS_BRAND: unique symbol = Symbol('kovo.kernel.hostVerifiedExchangeWitness')
const VALID_WITNESS_SOURCES: ReadonlySet<string> = new Set(['broker_transcript', 'proof_receipt'])
export const CONTROL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
export const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
export const HTTP_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i
const HEX_DIGEST_RE = /^[0-9a-f]{32,128}$/i

export interface HostVerifiedExchangeWitness {
  readonly [HOST_VERIFIED_WITNESS_BRAND]: true; readonly signedExchangeId: string
  readonly verifiedBy: 'broker_transcript' | 'proof_receipt'; readonly contentDigest?: string
}
export interface HostExchangeDigestInput {
  readonly exchangeId: string; readonly origin: string; readonly method: string; readonly pathAndQuery: string
  readonly status: number | null; readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly rawRequestBody?: string | null; readonly rawResponseBody?: string | null
}
export interface ScaVulnerableRangeBound {
  readonly introduced?: string | null; readonly fixed?: string | null; readonly lastAffected?: string | null
}
export interface ScaLockfileWitness {
  readonly advisoryId: string; readonly packageName: string; readonly installedVersion: string
  readonly fixedVersion?: string | null; readonly vulnerableRange?: string | ScaVulnerableRangeBound | null
  readonly lockfilePath: string; readonly isDevOnly: boolean
  readonly requiredSubpath?: string | null; readonly requiredSymbols?: readonly string[] | null
  readonly cvssScore?: number | null; readonly advisorySeverity?: ScaSeverity | string | null
}
export interface ScaConfigWitness {
  readonly configStatus: ScaConfigMatchStatus | string; readonly configFile: string
  readonly matchedSymbolOrDirective: string; readonly expectedRoutePattern: string
  readonly basePath?: string | null; readonly expectedMethod?: string | null
  readonly reachabilityStatus?: ScaReachabilityStatus | string | null
  readonly verifiedSubpaths?: readonly string[] | null; readonly verifiedSymbols?: readonly string[] | null
  readonly reachabilityEvidenceFiles?: readonly string[] | null
}
export interface ScaLiveBrokerExchange {
  readonly hostWitness: HostVerifiedExchangeWitness; readonly signedExchangeId?: string
  readonly origin: string; readonly method: string; readonly livePath: string; readonly status: number | null
  readonly bodyHash: string; readonly contentType?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null; readonly responseBody?: string | null
}
export interface ScaCorroboratedCveInput {
  readonly lockfile: ScaLockfileWitness; readonly config: ScaConfigWitness
  readonly exchange: ScaLiveBrokerExchange; readonly negativeControl: ScaLiveBrokerExchange
  readonly inScopeOrigins: readonly string[]; readonly expectApiResponse?: boolean
}

interface ParsedSemver { major: number; minor: number; patch: number; prerelease: readonly (number | string)[] }
interface ParsedComparator { op: '<' | '<=' | '>' | '>=' | '='; ver: ParsedSemver }

const ADVISORY_ID_RE = /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i
const PACKAGE_NAME_RE = /^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._/-]{0,213}$/i
const SEMVER_RE = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/
const NUMERIC_IDENT_RE = /^(?:0|[1-9]\d*)$/
const LEADING_ZERO_DIGITS_RE = /^0\d+$/
const PRERELEASE_IDENT_RE = /^[0-9A-Za-z-]+$/
const RANGE_TOKEN_RE = /^(<=|>=|<|>|=)?\s*([^\s,]+)\s*(?:,\s*)?/
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/
const PERCENT_TRAVERSAL_RE = /%(?:2e|2f|5c|3b)/i
const HTML_BODY_START_RE = /^(?:<!doctype\s+html\b|<html\b)/i
const HTML_FRAGMENT_START_RE = /^(?:<!doctype\s+html\b|<(?:html|head|body|script|div)\b)/i
const LIVE_REACHABLE_STATUSES: ReadonlySet<number> = new Set([200, 201, 400, 422])
const ZERO_SEMVER: ParsedSemver = Object.freeze({ major: 0, minor: 0, patch: 0, prerelease: Object.freeze([]) })
const REACHABLE_IMPORT_STATUSES: ReadonlySet<string> = new Set(['imported_and_called', 'imported_only'])
const SEVERITY_MAP: ReadonlyMap<string, ScaSeverity> = new Map([
  ['critical', 'critical'], ['high', 'high'], ['medium', 'medium'], ['moderate', 'medium'],
  ['low', 'low'], ['info', 'info'], ['informational', 'info'], ['none', 'info'],
])

const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const hasText = (v: unknown): boolean => v != null && String(v).trim() !== ''
const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v)
const splitSegs = (p: string): string[] => (p === '/' ? [] : p.slice(1).split('/'))

export function createHostVerifiedExchangeWitness(
  signedExchangeId: string,
  verifiedBy: 'broker_transcript' | 'proof_receipt' = 'broker_transcript',
  contentDigest?: string,
): HostVerifiedExchangeWitness {
  const id = cleanStr(signedExchangeId)
  if (!id || CONTROL_OR_SPACE_RE.test(id)) throw new TypeError('Invalid signedExchangeId.')
  if (!VALID_WITNESS_SOURCES.has(verifiedBy)) throw new TypeError('Invalid verifiedBy source.')
  const digest = contentDigest === undefined ? undefined : cleanStr(contentDigest).toLowerCase()
  if (digest !== undefined && !HEX_DIGEST_RE.test(digest)) throw new TypeError('Invalid hex contentDigest.')
  return Object.freeze({
    [HOST_VERIFIED_WITNESS_BRAND]: true as const, signedExchangeId: id, verifiedBy,
    ...(digest !== undefined ? { contentDigest: digest } : {}),
  })
}

function canonicalHeaderEntries(headers: Readonly<Record<string, string>> | null | undefined) {
  if (!headers || typeof headers !== 'object') return [] as Array<readonly [string, string]>
  return Object.entries(headers)
    .map(([k, v]) => [k.toLowerCase(), String(v)] as const)
    .sort((a, b) => (a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
}

export function computeHostExchangeContentDigest(input: HostExchangeDigestInput): string {
  return createHash('sha256').update(JSON.stringify({
    exchangeId: input.exchangeId.trim(), origin: input.origin.trim().toLowerCase(), method: input.method.trim().toUpperCase(),
    pathAndQuery: input.pathAndQuery, status: input.status,
    requestHeaders: canonicalHeaderEntries(input.requestHeaders), responseHeaders: canonicalHeaderEntries(input.responseHeaders),
    rawRequestBody: input.rawRequestBody ?? '', rawResponseBody: input.rawResponseBody ?? '',
  })).digest('hex')
}

export function isHostVerifiedExchangeWitness(value: unknown): value is HostVerifiedExchangeWitness {
  if (value === null || typeof value !== 'object') return false
  const r = value as Record<PropertyKey, unknown>
  if (r[HOST_VERIFIED_WITNESS_BRAND] !== true) return false
  if (r.contentDigest !== undefined && (typeof r.contentDigest !== 'string' || !HEX_DIGEST_RE.test(r.contentDigest))) return false
  return typeof r.signedExchangeId === 'string' && r.signedExchangeId.trim().length > 0
    && !CONTROL_OR_SPACE_RE.test(r.signedExchangeId) && typeof r.verifiedBy === 'string' && VALID_WITNESS_SOURCES.has(r.verifiedBy)
}

export function rejectModernSaasVerdict(
  oracleId: ModernSaasOracleId,
  rejectedBy: string,
  missingEvidence: readonly string[],
  reason: string,
  evidence: Record<string, unknown> = {},
): ModernSaasOracleVerdict {
  return Object.freeze({
    confirmed: false, oracleId, reason, rejectedBy,
    missingEvidence: Object.freeze([...missingEvidence]), evidence: Object.freeze({ ...evidence }),
  })
}

const rej = (suffix: string, need: string, reason: string, ev: Record<string, unknown> = {}) =>
  rejectModernSaasVerdict('sca_corroborated_cve', `sca_${suffix}`, [need], reason, ev)

function splitPackageAndSubpath(pkg: string) {
  const clean = pkg.trim().replace(/\/+$/, ''), segs = clean.split('/').filter(Boolean)
  const limit = clean.startsWith('@') ? 2 : 1
  if (segs.length <= limit) return { basePkg: clean, inlineSubpath: null as string | null }
  return { basePkg: segs.slice(0, limit).join('/'), inlineSubpath: clean }
}

function normalizeSubpathSpec(raw: unknown, basePkg: string): string | null {
  if (typeof raw !== 'string') return null
  const t = raw.trim().replace(/^\.\//, '').replace(/\/+$/, '')
  if (!t || CONTROL_OR_SPACE_RE.test(t) || t.includes('\\') || t.includes('..') || !PACKAGE_NAME_RE.test(t)) return null
  if (t === basePkg || t.startsWith(`${basePkg}/`)) return t
  if ((!t.startsWith('@') && !basePkg.startsWith('@') && t.includes('/')) || (t.startsWith('@') && t.split('/').length >= 3)) return t
  return `${basePkg}/${t.replace(/^\/+/, '')}`
}

function parseCleanSymbolList(raw: unknown): string[] | null {
  if (!Array.isArray(raw)) return null
  const out: string[] = []
  for (const sym of raw) {
    const clean = cleanStr(sym)
    if (!clean || CONTROL_OR_SPACE_RE.test(clean)) return null
    if (!out.includes(clean)) out.push(clean)
  }
  return out
}

function resolveScaSeverity(cvssScore: unknown, advisorySeverity: unknown) {
  let rawScore: number | null = null
  if (cvssScore != null) {
    if (typeof cvssScore !== 'number' || !Number.isFinite(cvssScore) || cvssScore < 0 || cvssScore > 10) {
      return { ok: false as const, suffix: 'invalid_cvss_score', reason: `Invalid CVSS score "${String(cvssScore)}".` }
    }
    rawScore = cvssScore
  }
  let parsedLabel: ScaSeverity | null = null
  if (hasText(advisorySeverity)) {
    if (typeof advisorySeverity !== 'string') {
      return { ok: false as const, suffix: 'invalid_severity', reason: `Invalid advisorySeverity type "${typeof advisorySeverity}".` }
    }
    const mapped = SEVERITY_MAP.get(advisorySeverity.trim().toLowerCase())
    if (!mapped) return { ok: false as const, suffix: 'invalid_severity', reason: `Unrecognized advisorySeverity "${advisorySeverity.trim()}".` }
    parsedLabel = mapped
  }
  if (rawScore !== null) {
    const severity: ScaSeverity = rawScore >= 9 ? 'critical' : rawScore >= 7 ? 'high' : rawScore >= 4 ? 'medium' : rawScore > 0 ? 'low' : 'info'
    return { ok: true as const, severity, cvssScore: Math.round(rawScore * 10) / 10 }
  }
  return { ok: true as const, severity: parsedLabel ?? 'medium', cvssScore: null as number | null }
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

const sameTuple = (a: ParsedSemver, b: ParsedSemver) => a.major === b.major && a.minor === b.minor && a.patch === b.patch

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  const diff = a.major - b.major || a.minor - b.minor || a.patch - b.patch
  if (diff) return diff < 0 ? -1 : 1
  const ap = a.prerelease, bp = b.prerelease
  if (!ap.length && !bp.length) return 0
  if (!ap.length) return 1
  if (!bp.length) return -1
  for (let i = 0; i < Math.max(ap.length, bp.length); i += 1) {
    const x = ap[i], y = bp[i]
    if (x === y) continue
    if (x === undefined) return -1
    if (y === undefined) return 1
    if (typeof x === typeof y) return x < y ? -1 : 1
    return typeof x === 'number' ? -1 : 1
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
    const ver = parseStrictSemver(m[2])
    if (!ver) return null
    out.push({ op: (m[1] ?? '=') as ParsedComparator['op'], ver })
    rest = rest.slice(m[0].length).trim()
  }
  return out.length > 0 ? out : null
}

function clauseMatchesNpmStrict(installed: ParsedSemver, comps: readonly ParsedComparator[]): boolean {
  for (const c of comps) {
    const cmp = compareSemver(installed, c.ver)
    const ok = c.op === '<' ? cmp < 0 : c.op === '<=' ? cmp <= 0 : c.op === '>' ? cmp > 0 : c.op === '>=' ? cmp >= 0 : cmp === 0
    if (!ok) return false
  }
  return installed.prerelease.length === 0 || comps.some(c => c.ver.prerelease.length > 0 && sameTuple(installed, c.ver))
}

function evaluateVulnerableRange(installed: ParsedSemver, range: string | ScaVulnerableRangeBound) {
  const err = (error: string) => ({ ok: false as const, matched: false as const, error })
  if (typeof range === 'string') {
    const trimmed = range.trim()
    if (!trimmed) return err('empty_range')
    const clauses = trimmed.split('||').map(c => c.trim())
    if (clauses.some(c => !c)) return err('empty_clause')
    let matched = false
    for (const clause of clauses) {
      const comps = parseClauseComparators(clause)
      if (!comps) return err(`invalid_clause:${clause}`)
      if (clauseMatchesNpmStrict(installed, comps)) matched = true
    }
    return { ok: true as const, matched }
  }
  if (range !== null && typeof range === 'object') {
    const comps: ParsedComparator[] = []
    const specs: ReadonlyArray<readonly [unknown, ParsedComparator['op'], string, boolean]> = [
      [range.introduced, '>=', 'invalid_introduced_semver', true],
      [range.fixed, '<', 'invalid_fixed_semver', false],
      [range.lastAffected, '<=', 'invalid_last_affected_semver', false],
    ]
    for (const [val, op, e, allowZero] of specs) {
      if (!hasText(val)) continue
      const ver = allowZero && typeof val === 'string' && val.trim() === '0' ? ZERO_SEMVER : parseStrictSemver(val)
      if (!ver) return err(e)
      comps.push({ op, ver })
    }
    return comps.length === 0 ? err('empty_bound_object') : { ok: true as const, matched: clauseMatchesNpmStrict(installed, comps) }
  }
  return err('unsupported_range_type')
}

export function isSafeRepoRelativePath(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false
  const p = raw.trim()
  if (!p || p !== raw || CONTROL_CHAR_RE.test(p) || p.startsWith('/') || p.endsWith('/') || p.includes('\\') || p.includes('://')) return false
  if (WINDOWS_DRIVE_RE.test(p) || PERCENT_TRAVERSAL_RE.test(p)) return false
  return p.split('/').every(s => s.length > 0 && s !== '.' && s !== '..')
}

const isUnderLockfileWorkspace = (file: string, lockfilePath: string) => {
  const slash = lockfilePath.lastIndexOf('/')
  return slash < 0 || file.startsWith(`${lockfilePath.slice(0, slash)}/`)
}

export function normalizeHttpOrigin(raw: unknown): string | null {
  const trimmed = cleanStr(raw)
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

export function normalizeCleanPath(raw: unknown, allowQuery: boolean): string | null {
  const t = cleanStr(raw)
  if (!t || !t.startsWith('/') || t.startsWith('//') || CONTROL_OR_SPACE_RE.test(t) || t.includes('\\') || PERCENT_TRAVERSAL_RE.test(t)) return null
  const qIdx = t.indexOf('?'), hIdx = t.indexOf('#')
  if (!allowQuery && (qIdx >= 0 || hIdx >= 0)) return null
  const pathOnly = t.slice(0, Math.min(qIdx >= 0 ? qIdx : t.length, hIdx >= 0 ? hIdx : t.length))
  const segs = pathOnly.split('/').slice(1)
  if (pathOnly.length > 1 && segs[segs.length - 1] === '') segs.pop()
  if (segs.some(s => s === '' || s === '.' || s === '..' || s.includes(';'))) return null
  return segs.length === 0 ? '/' : `/${segs.join('/')}`
}

const isParamSegment = (s: string) =>
  (s.startsWith(':') && s.length > 1) || (s.startsWith('{') && s.endsWith('}') && s.length > 2)
  || (s.startsWith('[') && s.endsWith(']') && s.length > 2 && !s.startsWith('[...'))

const isWildcardSegment = (s: string) =>
  s === '*' || (s.startsWith('[...') && s.endsWith(']') && s.length > 5) || (s.startsWith(':') && s.endsWith('*'))

function pathMatchesRoutePattern(live: string, pat: string): boolean {
  const patSegs = splitSegs(pat), liveSegs = splitSegs(live)
  if (patSegs.length === 0) return liveSegs.length === 0
  const hasWild = isWildcardSegment(patSegs[patSegs.length - 1]!)
  const fixedPat = hasWild ? patSegs.slice(0, -1) : patSegs
  if (hasWild ? liveSegs.length < fixedPat.length : liveSegs.length !== fixedPat.length) return false
  return fixedPat.every((pSeg, i) => isParamSegment(pSeg) || pSeg === liveSegs[i])
}

function isTrueSiblingPath(live: string, neg: string): boolean {
  const liveSegs = splitSegs(live), negSegs = splitSegs(neg)
  if (liveSegs.length === 0 || negSegs.length !== liveSegs.length) return false
  for (let i = 0; i < liveSegs.length - 1; i += 1) if (negSegs[i] !== liveSegs[i]) return false
  const nf = negSegs[negSegs.length - 1]!
  return nf.length > 0 && nf !== liveSegs[liveSegs.length - 1]! && !isParamSegment(nf) && !isWildcardSegment(nf)
}

export function extractContentTypeMime(contentType: unknown, headers: Readonly<Record<string, string>> | null | undefined): string | null {
  let raw = cleanStr(contentType) || null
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
  const id = ex.hostWitness.signedExchangeId
  return ex.signedExchangeId === undefined || (typeof ex.signedExchangeId === 'string' && ex.signedExchangeId.trim() === id) ? id : null
}

export function evaluateScaCorroboratedCve(input: ScaCorroboratedCveInput): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !input.lockfile || !input.config || !input.exchange || !input.negativeControl) {
    return rejectModernSaasVerdict(
      'sca_corroborated_cve', 'sca_malformed_input', ['lockfile', 'config', 'exchange', 'negativeControl'],
      'Requires lockfile, config, exchange, and negativeControl.',
    )
  }
  const { lockfile: lf, config: cfg, exchange: ex, negativeControl: neg } = input

  // Layer 1: Lockfile / SCA Record
  const advisoryId = cleanStr(lf.advisoryId)
  if (!advisoryId || !ADVISORY_ID_RE.test(advisoryId)) return rej('invalid_advisory_id', 'valid_advisory_id', 'Invalid CVE/GHSA advisoryId.')
  const packageName = cleanStr(lf.packageName)
  if (!packageName || !PACKAGE_NAME_RE.test(packageName) || packageName.includes('..')) {
    return rej('invalid_package_name', 'valid_package_name', 'Invalid packageName.')
  }
  if (lf.isDevOnly !== false) return rej('dev_only_or_unclassified', 'explicit_production_dependency', `${packageName} must attest isDevOnly === false.`)
  if (!isSafeRepoRelativePath(lf.lockfilePath)) return rej('invalid_lockfile_path', 'repo_relative_lockfile_path', 'Invalid lockfilePath.')
  const verRaw = cleanStr(lf.installedVersion), installed = parseStrictSemver(lf.installedVersion)
  if (!installed) return rej('invalid_installed_semver', 'valid_installed_semver', `Invalid SemVer "${String(lf.installedVersion ?? '')}".`)

  const fixedRaw = cleanStr(lf.fixedVersion), hasFixed = fixedRaw !== ''
  const hasRange = lf.vulnerableRange != null && (typeof lf.vulnerableRange !== 'string' || lf.vulnerableRange.trim() !== '')
  if (!hasFixed && !hasRange) return rej('missing_version_bound', 'fixed_version_or_vulnerable_range', 'Requires fixedVersion or vulnerableRange.')
  if (hasFixed) {
    const fixed = parseStrictSemver(lf.fixedVersion)
    if (!fixed) return rej('invalid_fixed_semver', 'valid_fixed_semver', `Invalid fixed SemVer "${String(lf.fixedVersion)}".`)
    if (!hasRange && (installed.major !== fixed.major || (installed.major === 0 && installed.minor !== fixed.minor))) {
      return rej(
        'fixed_version_branch_mismatch', 'vulnerable_range_or_same_major_fixed_version',
        `fixedVersion ${fixedRaw} crosses branch from ${verRaw}; supply vulnerableRange.`,
      )
    }
    if (!clauseMatchesNpmStrict(installed, [{ op: '<', ver: fixed }])) {
      return rej('version_already_patched', 'installed_version_lt_fixed_version', `${verRaw} not below ${fixedRaw}.`, { advisoryId, packageName })
    }
  }
  if (hasRange) {
    const rr = evaluateVulnerableRange(installed, lf.vulnerableRange!)
    if (!rr.ok) return rej('invalid_vulnerable_range', 'valid_vulnerable_range', `Invalid vulnerableRange (${rr.error ?? 'invalid'}).`)
    if (!rr.matched) {
      return rej('version_outside_vulnerable_range', 'installed_version_in_vulnerable_range', `${verRaw} outside range.`, { advisoryId, packageName })
    }
  }

  const sev = resolveScaSeverity(lf.cvssScore, lf.advisorySeverity)
  if (!sev.ok) return rej(sev.suffix, 'valid_cvss_or_advisory_severity', sev.reason)

  // Layer 2: Config Corroboration + Subpath/Symbol Reachability
  if (cfg.configStatus !== 'confirmed_config_match') {
    return rej('config_not_confirmed', 'confirmed_config_match', `configStatus "${String(cfg.configStatus ?? '')}" rejected.`)
  }
  let normReachStatus: string | null = null
  if (cfg.reachabilityStatus != null) {
    if (typeof cfg.reachabilityStatus !== 'string') {
      return rej('subpath_not_reachable', 'verified_subpath_or_symbol_reachability', 'reachabilityStatus must be a string.')
    }
    normReachStatus = cfg.reachabilityStatus.trim().toLowerCase()
    if (!REACHABLE_IMPORT_STATUSES.has(normReachStatus)) {
      return rej('subpath_not_reachable', 'verified_subpath_or_symbol_reachability', `reachabilityStatus "${cfg.reachabilityStatus.trim()}" rejected.`)
    }
  }
  const { basePkg, inlineSubpath } = splitPackageAndSubpath(packageName)
  let targetSubpath: string | null = inlineSubpath
  if (hasText(lf.requiredSubpath)) {
    const normSub = normalizeSubpathSpec(lf.requiredSubpath, basePkg)
    if (!normSub || normSub === basePkg) {
      return rej('invalid_required_subpath', 'valid_required_subpath', `Invalid requiredSubpath "${String(lf.requiredSubpath)}".`)
    }
    targetSubpath = normSub
  }
  const verifiedSubpaths: string[] = []
  if (cfg.verifiedSubpaths != null) {
    if (!Array.isArray(cfg.verifiedSubpaths)) return rej('subpath_not_reachable', 'verified_subpath_reachability', 'verifiedSubpaths must be an array.')
    for (const rawSub of cfg.verifiedSubpaths) {
      const normSub = normalizeSubpathSpec(rawSub, basePkg)
      if (!normSub) return rej('subpath_not_reachable', 'verified_subpath_reachability', `Invalid verifiedSubpaths "${String(rawSub)}".`)
      if (!verifiedSubpaths.includes(normSub)) verifiedSubpaths.push(normSub)
    }
  }
  if (targetSubpath !== null && !verifiedSubpaths.includes(targetSubpath)) {
    return rej(
      'subpath_not_reachable', 'verified_subpath_reachability',
      `${advisoryId} subpath "${targetSubpath}" missing from [${verifiedSubpaths.join(', ') || 'none'}].`,
      { advisoryId, packageName, requiredSubpath: targetSubpath, verifiedSubpaths },
    )
  }
  const requiredSymbols = lf.requiredSymbols == null ? [] : parseCleanSymbolList(lf.requiredSymbols)
  if (!requiredSymbols) return rej('symbol_not_reachable', 'verified_symbol_reachability', 'Invalid requiredSymbols.')
  const verifiedSymbols = cfg.verifiedSymbols == null ? [] : parseCleanSymbolList(cfg.verifiedSymbols)
  if (!verifiedSymbols) return rej('symbol_not_reachable', 'verified_symbol_reachability', 'Invalid verifiedSymbols.')
  if (requiredSymbols.length > 0 && !requiredSymbols.some(s => verifiedSymbols.includes(s))) {
    return rej(
      'symbol_not_reachable', 'verified_symbol_reachability',
      `${advisoryId} symbols (${requiredSymbols.join(', ')}) unmatched by [${verifiedSymbols.join(', ') || 'none'}].`,
      { advisoryId, packageName, requiredSymbols, verifiedSymbols },
    )
  }
  if (cfg.reachabilityEvidenceFiles != null) {
    if (!Array.isArray(cfg.reachabilityEvidenceFiles) || cfg.reachabilityEvidenceFiles.length === 0) {
      return rej('invalid_reachability_evidence', 'valid_reachability_evidence_files', 'reachabilityEvidenceFiles must be non-empty.')
    }
    for (const file of cfg.reachabilityEvidenceFiles) {
      if (!isSafeRepoRelativePath(file) || !isUnderLockfileWorkspace(file, lf.lockfilePath)) {
        return rej('invalid_reachability_evidence', 'valid_reachability_evidence_files', `Evidence "${String(file)}" outside lockfile workspace.`)
      }
    }
  }
  if (!isSafeRepoRelativePath(cfg.configFile)) return rej('invalid_config_file', 'repo_relative_config_file', 'Invalid configFile.')
  if (!isUnderLockfileWorkspace(cfg.configFile, lf.lockfilePath)) {
    return rej('config_outside_lockfile_workspace', 'config_under_lockfile_workspace', `"${cfg.configFile}" outside "${lf.lockfilePath}" workspace.`)
  }
  const symbol = cleanStr(cfg.matchedSymbolOrDirective)
  if (!symbol || CONTROL_CHAR_RE.test(symbol)) return rej('missing_config_symbol', 'matched_symbol_or_directive', 'Missing matchedSymbolOrDirective.')
  const expectedRoute = normalizeCleanPath(cfg.expectedRoutePattern, false)
  if (!expectedRoute) return rej('invalid_expected_route', 'valid_expected_route_pattern', 'Invalid expectedRoutePattern.')
  if (hasText(cfg.basePath)) {
    const normBase = normalizeCleanPath(cfg.basePath, false)
    if (!normBase) return rej('invalid_base_path', 'valid_base_path', 'Invalid basePath.')
    if (normBase !== '/') {
      if (expectedRoute === normBase) {
        return rej('live_path_mismatch', 'specific_route_under_base_path', `Route "${expectedRoute}" equals basePath "${normBase}".`)
      }
      if (!expectedRoute.startsWith(`${normBase}/`)) {
        return rej('route_missing_base_path', 'base_path_preserved_in_route', `Route "${expectedRoute}" misses basePath "${normBase}".`)
      }
    }
  }

  // Layer 3: Host-Verified Live Exchange + Sibling Soft-404 Negative Control
  if (!Array.isArray(input.inScopeOrigins) || input.inScopeOrigins.length === 0) {
    return rej('missing_in_scope_origins', 'non_empty_in_scope_origins', 'Requires non-empty inScopeOrigins.')
  }
  const allowedOrigins = new Set(input.inScopeOrigins.map(o => normalizeHttpOrigin(o)).filter((o): o is string => o !== null))
  if (allowedOrigins.size === 0) return rej('missing_in_scope_origins', 'valid_in_scope_origins', 'No valid origins in inScopeOrigins.')

  const exchangeId = resolveExchangeId(ex)
  if (!exchangeId) return rej('unverified_exchange', 'branded_host_verified_witness', 'Live exchange lacks valid branded witness.')
  const negId = resolveExchangeId(neg)
  if (!negId || negId === exchangeId) {
    return rej('unverified_negative_control', 'distinct_branded_negative_control', 'Negative control lacks distinct branded witness.')
  }

  const origin = normalizeHttpOrigin(ex.origin)
  if (!origin) return rej('invalid_origin', 'valid_http_or_https_origin', 'Invalid live origin.')
  if (!allowedOrigins.has(origin)) return rej('origin_out_of_scope', 'in_scope_origin', `Origin "${origin}" out of scope.`)
  if (normalizeHttpOrigin(neg.origin) !== origin) {
    return rej('negative_control_mismatch', 'same_origin_negative_control', 'Negative control origin mismatch.')
  }

  const method = cleanStr(ex.method).toUpperCase()
  if (!method || !HTTP_METHOD_RE.test(method)) return rej('invalid_method', 'valid_http_method', `Invalid method "${String(ex.method ?? '')}".`)
  if (cleanStr(neg.method).toUpperCase() !== method) {
    return rej('negative_control_mismatch', 'same_method_negative_control', 'Negative control method mismatch.')
  }
  if (cfg.expectedMethod != null) {
    if (typeof cfg.expectedMethod !== 'string') return rej('invalid_expected_method', 'valid_expected_method', 'expectedMethod must be a string.')
    const expMethod = cfg.expectedMethod.trim().toUpperCase()
    if (expMethod && expMethod !== 'ANY' && method !== expMethod) {
      return rej('method_mismatch', 'expected_http_method', `Method ${method} !== expected ${expMethod}.`)
    }
  }

  const livePath = normalizeCleanPath(ex.livePath, true)
  if (!livePath) return rej('invalid_live_path', 'valid_live_path', 'Invalid livePath.')
  if (!pathMatchesRoutePattern(livePath, expectedRoute)) {
    return rej(
      'live_path_mismatch', 'live_path_matching_expected_route',
      `Live "${livePath}" mismatches "${expectedRoute}".`, { expectedRoutePattern: expectedRoute, livePath },
    )
  }
  const negPath = normalizeCleanPath(neg.livePath, true)
  if (!negPath || !isTrueSiblingPath(livePath, negPath)) {
    return rej('invalid_negative_control_path', 'true_sibling_negative_control_path', 'Negative control must be a true sibling path.')
  }

  const status = ex.status
  if (!isInt(status) || !LIVE_REACHABLE_STATUSES.has(status)) {
    return rej(
      'endpoint_not_reachable', 'live_reachable_handler_status',
      `Status ${String(status ?? 'null')} not reachable.`, { status: status ?? null, livePath },
    )
  }
  const negStatus = neg.status
  if (!isInt(negStatus) || negStatus < 100 || negStatus >= 600) {
    return rej('invalid_negative_control_status', 'valid_negative_control_status', 'Invalid negativeControl status.')
  }
  const liveBodyHash = cleanStr(ex.bodyHash).toLowerCase(), negBodyHash = cleanStr(neg.bodyHash).toLowerCase()
  if (!liveBodyHash || !negBodyHash || CONTROL_OR_SPACE_RE.test(liveBodyHash) || CONTROL_OR_SPACE_RE.test(negBodyHash)) {
    return rej('missing_body_hash', 'live_and_control_body_hashes', 'Missing bodyHash digests.')
  }

  const mime = extractContentTypeMime(ex.contentType, ex.responseHeaders)
  const negMime = extractContentTypeMime(neg.contentType, neg.responseHeaders)
  if (negStatus === status && (negBodyHash === liveBodyHash || negMime === mime)) {
    return rej(
      'soft_404_match', 'distinct_from_negative_control',
      `Live (${status}, ${mime ?? 'none'}) matches control "${negPath}".`, { status, negStatus, negPath },
    )
  }
  if (input.expectApiResponse !== false) {
    const hasBody = typeof ex.responseBody === 'string' && ex.responseBody.trim().length > 0
    if (!mime && !hasBody) return rej('missing_content_type_and_body', 'content_type_or_response_body', 'Requires Content-Type or responseBody.')
    const strippedBody = hasBody ? stripLeadingHtmlComments(ex.responseBody!) : ''
    const htmlSniffed = mime ? HTML_BODY_START_RE.test(strippedBody) : HTML_FRAGMENT_START_RE.test(strippedBody)
    if (mime === 'text/html' || mime === 'application/xhtml+xml' || htmlSniffed) {
      return rej(
        'spa_html_catchall', 'non_html_api_response',
        `Live "${livePath}" returned HTML (${mime ?? 'html_body'}).`, { status, contentType: mime, livePath },
      )
    }
  }

  const cvssTag = sev.cvssScore !== null ? `, CVSS ${sev.cvssScore}` : ''
  return Object.freeze({
    confirmed: true, oracleId: 'sca_corroborated_cve', severity: sev.severity,
    reason: `Corroborated ${advisoryId} (${sev.severity}${cvssTag}) on ${packageName}@${verRaw} (${lf.lockfilePath}) `
      + `with ${cfg.configFile} (${symbol}) and ${method} ${livePath} -> ${status} vs ${negPath} -> ${negStatus}.`,
    rejectedBy: null, missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      advisoryId, packageName, installedVersion: verRaw, fixedVersion: hasFixed ? fixedRaw : null,
      severity: sev.severity, ...(sev.cvssScore !== null ? { cvssScore: sev.cvssScore } : {}),
      ...(targetSubpath !== null ? { requiredSubpath: targetSubpath, verifiedSubpaths: Object.freeze([...verifiedSubpaths]) } : {}),
      ...(verifiedSymbols.length > 0 ? { verifiedSymbols: Object.freeze([...verifiedSymbols]) } : {}),
      ...(normReachStatus !== null ? { reachabilityStatus: normReachStatus } : {}),
      lockfilePath: lf.lockfilePath, configFile: cfg.configFile, matchedSymbolOrDirective: symbol,
      expectedRoutePattern: expectedRoute, signedExchangeId: exchangeId, negativeControlExchangeId: negId,
      origin, method, livePath, status, negativeControlStatus: negStatus, contentType: mime,
    }),
  })
}
