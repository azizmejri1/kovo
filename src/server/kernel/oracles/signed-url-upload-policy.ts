/**
 * Pure R3-05 confirmation-kernel oracle: AST + Live Unbounded Signed-URL Upload Policy (`CC-BC`).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed verdict producer. Confirms an unbounded
 * cloud-storage presigned upload policy ONLY when BOTH layers hold:
 *   1. White-box AST handler witness (`missingSizeBoundInSource === true`, clean repo-relative
 *      `handlerFile`, `handlerSymbol`, and non-empty `allowedBuckets` scope);
 *   2. Branded host-verified 2xx JSON mint exchange with explicit `personaPrivilege ∈ {'anon',
 *      'unprivileged'}` (and `wireCredentialProvenance.authenticated === false` for `'anon'`),
 *      anti-reflection check over `requestBody`/`requestHeaders`, bucket allowlist match,
 *      non-expired high-entropy cloud upload URL (no duplicate auth params, no example AWS creds,
 *      strict header token syntax), and zero size-bounding constraints (including `content-md5`,
 *      `x-amz-checksum-*`, `x-goog-hash`, non-`UNSIGNED-PAYLOAD` `x-amz-content-sha256`,
 *      `x-upload-content-length`, POST policy `content-length-range`, and deep-scanned `responseJson`).
 *
 * Defensive QA framing: falsifies bounded upload policies, reflections, expired URLs, and read-only URLs fail-closed.
 */
import { carrierEchoesSignedUrlNeedles, normalizeRequestCarrier } from '../../proof-kernel/reflection.ts'
import { REDACTED_PLACEHOLDER_RE, canonicalizeStoragePathname, classifyCloudStorageHost, extractBucketAndKey, isHighEntropySignature, queryParamCI, type SignedCloudStorageProvider, type SignedUrlWireProvenance } from '../support/signed-url-parse.ts'
import { isHostVerifiedExchangeWitness, isSafeRepoRelativePath, type HostVerifiedExchangeWitness, type ModernSaasOracleId, type ModernSaasOracleVerdict } from './sca-corroborated-cve.ts'

export { createHostVerifiedExchangeWitness, isHostVerifiedExchangeWitness } from './sca-corroborated-cve.ts'
export type { HostVerifiedExchangeWitness, ModernSaasOracleId, ModernSaasOracleVerdict } from './sca-corroborated-cve.ts'

export type SignedUrlPersonaPrivilege = 'anon' | 'unprivileged' | 'privileged'
export interface SignedUrlHandlerWitness { readonly handlerFile: string; readonly handlerSymbol: string; readonly missingSizeBoundInSource: boolean; readonly allowedBuckets: readonly string[]; readonly unauthenticatedMint?: boolean }
export interface SignedUrlPolicyBrokerExchange {
  readonly hostWitness: HostVerifiedExchangeWitness; readonly signedExchangeId?: string; readonly status: number | null
  readonly persona: string; readonly personaPrivilege: SignedUrlPersonaPrivilege; readonly wireCredentialProvenance?: SignedUrlWireProvenance | null
  readonly requestBody?: string | null; readonly requestHeaders?: Readonly<Record<string, string>> | null; readonly pathAndQuery?: string | null
  readonly contentType?: string | null; readonly responseHeaders?: Readonly<Record<string, string>> | null; readonly responseJson: Readonly<Record<string, unknown>>
  readonly mintedUrl: string; readonly mintedMethod?: string | null; readonly mintedHeaders?: Readonly<Record<string, string>> | null
  readonly policy?: string | Readonly<Record<string, unknown>> | null; readonly fields?: Readonly<Record<string, unknown>> | null
}
export interface SignedUrlUploadPolicyInput { readonly handler: SignedUrlHandlerWitness; readonly exchange: SignedUrlPolicyBrokerExchange; readonly nowMs: number }
interface ParsedUploadTarget {
  readonly provider: SignedCloudStorageProvider; readonly authScheme: string; readonly host: string; readonly bucket: string; readonly objectKey: string
  readonly signatureParam: string; readonly signature: string; readonly signedHeaders: readonly string[]; readonly urlWriteSignal: boolean
  readonly azurePerms: string | null; readonly issuedAtMs: number | null; readonly expiresAtMs: number | null; readonly expiresDeltaSec: number | null
}

const CONTROL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/
const PERCENT_TRAVERSAL_RE = /%(?:2e|2f|5c)/i
const POSITIVE_INT_RE = /^\d+$/
const HEADER_TOKEN_RE = /^[a-z0-9-]+$/
const HTTP_METHOD_RE = /^(?:GET|HEAD|PUT|POST|PATCH|DELETE|OPTIONS)$/i
const METHOD_FIELD_KEYS: ReadonlySet<string> = new Set(['method', 'httpmethod', 'http_method', 'uploadmethod', 'upload_method'])
const ISO_BASIC_UTC_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/
const ISO_EXT_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?Z)?$/
const JSON_MIME_RE = /^application\/(?:[a-z0-9.+-]+\+)?json$/i
const PRIVILEGED_PERSONA_RE = /(?:admin|administrator|superadmin|super_admin|owner|root|staff|operator|system|privileged|service[_-]?account|internal|maintainer)/i
const AWS_EXAMPLE_CREDENTIAL = 'AKIAIOSFODNN7EXAMPLE'
const MIN_EPOCH_MS = 1_000_000_000_000
const MAX_FUTURE_DATE_SKEW_MS = 300_000
const MAX_PRESIGN_EXPIRES_SEC = 604_800
const MAX_SCAN_DEPTH = 8
const PROTO_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const SIZE_BOUND_KEYS: ReadonlySet<string> = new Set([
  'x-goog-content-length-range', 'content-length', 'max-content-length', 'x-amz-content-length-range',
  'content-length-range', 'content-md5', 'x-goog-hash', 'x-upload-content-length',
])
const UNIQUE_AUTH_PARAMS: ReadonlySet<string> = new Set([
  'x-goog-signedheaders', 'x-goog-signature', 'x-goog-algorithm', 'x-goog-date', 'x-goog-expires',
  'x-amz-signedheaders', 'x-amz-signature', 'x-amz-algorithm', 'x-amz-date', 'x-amz-expires', 'x-amz-credential',
  'x-amz-content-sha256', 'signature', 'expires', 'googleaccessid', 'awsaccesskeyid', 'sig', 'sp', 'se', 'policy',
])

const isSizeBoundKey = (nk: string): boolean => SIZE_BOUND_KEYS.has(nk) || nk.startsWith('x-amz-checksum-')

function fail(rejectedBy: string, missingEvidence: readonly string[], reason: string, evidence: Record<string, unknown> = {}): ModernSaasOracleVerdict {
  return Object.freeze({ confirmed: false, oracleId: 'signed_url_upload_policy', reason, rejectedBy, missingEvidence: Object.freeze([...missingEvidence]), evidence: Object.freeze({ ...evidence }) })
}

function lookupFieldCI(record: Readonly<Record<string, unknown>> | null | undefined, key: string): unknown {
  if (!record || typeof record !== 'object') return undefined
  const lower = key.toLowerCase()
  for (const [k, v] of Object.entries(record)) if (k.toLowerCase() === lower) return v
  return undefined
}

function parseUtcIsoMs(raw: string | null, re: RegExp): number | null {
  if (!raw) return null
  const m = re.exec(raw.trim())
  if (!m) return null
  const [y, mo, d, h, mi, s] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4] ?? '0'), Number(m[5] ?? '0'), Number(m[6] ?? '0')]
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null
  const ms = Date.UTC(y, mo - 1, d, h, mi, s), check = new Date(ms)
  return check.getUTCFullYear() === y && check.getUTCMonth() === mo - 1 && check.getUTCDate() === d ? ms : null
}
const parseIsoBasicUtcMs = (raw: string | null): number | null => parseUtcIsoMs(raw, ISO_BASIC_UTC_RE)
const parseIsoExtUtcMs = (raw: string | null): number | null => parseUtcIsoMs(raw, ISO_EXT_UTC_RE)

function decodeBase64Strict(raw: string): string | null {
  const norm = raw.trim().replace(/-/g, '+').replace(/_/g, '/')
  if (!norm || CONTROL_OR_SPACE_RE.test(norm)) return null
  const padNeeded = (4 - (norm.length % 4)) % 4
  if (padNeeded === 3) return null
  const padded = norm.includes('=') ? norm : `${norm}${'='.repeat(padNeeded)}`
  if (padded.length % 4 !== 0) return null
  const bytes: number[] = []
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = BASE64_ALPHABET.indexOf(padded[i]!), c1 = BASE64_ALPHABET.indexOf(padded[i + 1]!)
    const p2 = padded[i + 2]!, p3 = padded[i + 3]!
    const c2 = p2 === '=' ? -2 : BASE64_ALPHABET.indexOf(p2), c3 = p3 === '=' ? -2 : BASE64_ALPHABET.indexOf(p3)
    if (c0 < 0 || c1 < 0 || c2 === -1 || c3 === -1 || (c2 === -2 && c3 !== -2)) return null
    if ((c2 === -2 || c3 === -2) && i + 4 !== padded.length) return null
    bytes.push((c0 << 2) | (c1 >> 4))
    if (c2 !== -2) bytes.push(((c1 & 0x0f) << 4) | (c2 >> 2))
    if (c3 !== -2) bytes.push(((c2 & 0x03) << 6) | c3)
  }
  try { return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes)) } catch { return null }
}

function parsePolicyDocument(raw: unknown): Record<string, unknown> | null {
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
    const proto = Object.getPrototypeOf(raw)
    return proto === Object.prototype || proto === null ? (raw as Record<string, unknown>) : null
  }
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  const jsonText = trimmed.startsWith('{') ? trimmed : decodeBase64Strict(trimmed)
  if (!jsonText) return null
  try {
    const parsed: unknown = JSON.parse(jsonText)
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null
  } catch { return null }
}

function inspectPolicyDocument(doc: Record<string, unknown>): { readonly valid: boolean; readonly bounded: boolean; readonly matchedKey: string | null; readonly expiresAtMs: number | null } {
  const expiresAtMs = typeof doc.expiration === 'string' ? parseIsoExtUtcMs(doc.expiration) : null
  if (!Array.isArray(doc.conditions) || expiresAtMs === null) return { valid: false, bounded: false, matchedKey: null, expiresAtMs }
  for (const cond of doc.conditions) {
    if (Array.isArray(cond)) {
      const op = typeof cond[0] === 'string' ? cond[0].trim().toLowerCase() : ''
      if (op === 'content-length-range') return { valid: true, bounded: true, matchedKey: 'content-length-range', expiresAtMs }
      const field = typeof cond[1] === 'string' ? cond[1].trim().toLowerCase().replace(/^\$/, '') : ''
      if (field && (isSizeBoundKey(field) || (field === 'x-amz-content-sha256' && String(cond[2] ?? '').toUpperCase() !== 'UNSIGNED-PAYLOAD'))) {
        return { valid: true, bounded: true, matchedKey: field, expiresAtMs }
      }
    } else if (cond !== null && typeof cond === 'object') {
      for (const [k, v] of Object.entries(cond as Record<string, unknown>)) {
        const nk = k.trim().toLowerCase().replace(/^\$/, '')
        if (isSizeBoundKey(nk) || (nk === 'x-amz-content-sha256' && String(v ?? '').toUpperCase() !== 'UNSIGNED-PAYLOAD')) {
          return { valid: true, bounded: true, matchedKey: nk, expiresAtMs }
        }
      }
    }
  }
  return { valid: true, bounded: false, matchedKey: null, expiresAtMs }
}

function parseStrictSignedHeaders(raw: string): readonly string[] | null {
  const tokens = raw.split(';').map(h => h.trim().toLowerCase())
  if (tokens.length === 0 || tokens.some(t => !HEADER_TOKEN_RE.test(t))) return null
  return tokens
}

function findDuplicateAuthParam(sp: URLSearchParams): string | null {
  const counts = new Map<string, number>()
  for (const [k] of sp.entries()) {
    const nk = k.trim().toLowerCase()
    if (!UNIQUE_AUTH_PARAMS.has(nk)) continue
    const next = (counts.get(nk) ?? 0) + 1
    if (next > 1) return nk
    counts.set(nk, next)
  }
  return null
}

interface ResponseScanAcc {
  readonly policies: Array<{ readonly source: string; readonly value: unknown }>
  readonly targetUrl: string
  foundTargetUrl: boolean
  responseMethod: string | null
}

function deepScanResponseJson(node: unknown, depth: number, seen: WeakSet<object>, acc: ResponseScanAcc): { readonly ok: boolean; readonly boundedKey: string | null } {
  if (node === null || node === undefined) return { ok: true, boundedKey: null }
  if (typeof node === 'string') {
    const trimmed = node.trim()
    if (acc.targetUrl && trimmed === acc.targetUrl) acc.foundTargetUrl = true
    return trimmed.toLowerCase() === 'content-length-range' ? { ok: true, boundedKey: 'content-length-range' } : { ok: true, boundedKey: null }
  }
  if (typeof node !== 'object') return { ok: true, boundedKey: null }
  if (depth > MAX_SCAN_DEPTH || seen.has(node)) return { ok: false, boundedKey: null }
  seen.add(node)
  if (Array.isArray(node)) {
    for (const item of node) {
      const r = deepScanResponseJson(item, depth + 1, seen, acc)
      if (!r.ok || r.boundedKey) { seen.delete(node); return r }
    }
    seen.delete(node)
    return { ok: true, boundedKey: null }
  }
  const proto = Object.getPrototypeOf(node)
  if (proto !== Object.prototype && proto !== null) { seen.delete(node); return { ok: false, boundedKey: null } }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (PROTO_KEYS.has(k)) { seen.delete(node); return { ok: false, boundedKey: null } }
    const nk = k.trim().toLowerCase()
    if (isSizeBoundKey(nk) || (nk === 'x-amz-content-sha256' && String(v ?? '').toUpperCase() !== 'UNSIGNED-PAYLOAD')) { seen.delete(node); return { ok: true, boundedKey: nk } }
    if (METHOD_FIELD_KEYS.has(nk) && typeof v === 'string' && HTTP_METHOD_RE.test(v.trim())) acc.responseMethod = v.trim().toUpperCase()
    if (nk === 'policy' && v !== null && v !== undefined) acc.policies.push({ source: 'responseJson.policy', value: v })
    const r = deepScanResponseJson(v, depth + 1, seen, acc)
    if (!r.ok || r.boundedKey) { seen.delete(node); return r }
  }
  seen.delete(node)
  return { ok: true, boundedKey: null }
}

function parseUploadTarget(
  mintedUrl: unknown,
  mintedMethod: string | null,
  fields: Readonly<Record<string, unknown>> | null | undefined,
  hasPolicyDoc: boolean,
): { readonly ok: true; readonly target: ParsedUploadTarget; readonly parsedUrl: URL } | { readonly ok: false; readonly rejectedBy: string; readonly missing: string[]; readonly reason: string } {
  if (typeof mintedUrl !== 'string') return { ok: false, rejectedBy: 'signed_url_invalid_url', missing: ['valid_https_url'], reason: 'Minted signed URL must be a string.' }
  const trimmed = mintedUrl.trim()
  if (!trimmed || REDACTED_PLACEHOLDER_RE.test(trimmed)) return { ok: false, rejectedBy: 'signed_url_missing_or_redacted', missing: ['valid_minted_signed_url'], reason: 'Minted signed URL is missing or contains a redacted placeholder.' }
  if (trimmed.toUpperCase().includes(AWS_EXAMPLE_CREDENTIAL)) return { ok: false, rejectedBy: 'signed_url_example_credential_rejected', missing: ['real_cloud_credential'], reason: 'AWS documentation example credential AKIAIOSFODNN7EXAMPLE is rejected.' }
  let parsed: URL
  try { parsed = new URL(trimmed) } catch { return { ok: false, rejectedBy: 'signed_url_invalid_url', missing: ['valid_https_url'], reason: 'Minted signed URL could not be parsed strictly via URL.' } }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) return { ok: false, rejectedBy: 'signed_url_unsafe_url_components', missing: ['clean_https_cloud_url'], reason: 'Minted signed URL must be clean https:// without credentials or custom port.' }
  const host = parsed.hostname.toLowerCase(), provider = classifyCloudStorageHost(host)
  if (!provider) return { ok: false, rejectedBy: 'signed_url_non_cloud_storage_host', missing: ['cloud_storage_host'], reason: `Host "${host}" is not a recognized cloud-storage presigned upload host.` }

  const sp = parsed.searchParams
  const dupParam = findDuplicateAuthParam(sp)
  if (dupParam) return { ok: false, rejectedBy: 'signed_url_duplicate_auth_param', missing: ['unique_signing_query_params'], reason: `Duplicate signing query parameter "${dupParam}" rejected fail-closed.` }

  const { bucket, objectKey } = extractBucketAndKey(provider, host, canonicalizeStoragePathname(parsed.pathname))
  const fieldKey = lookupFieldCI(fields, 'key')
  const effectiveKey = objectKey || (typeof fieldKey === 'string' ? fieldKey.trim() : '')
  if (!bucket || (!effectiveKey && !hasPolicyDoc)) return { ok: false, rejectedBy: 'signed_url_missing_bucket_or_key', missing: ['bucket_and_object_key'], reason: 'Minted signed URL lacks a valid cloud-storage bucket or object key.' }

  if (provider === 'gcs') {
    const v4Sig = queryParamCI(sp, 'X-Goog-Signature'), v4Hdr = queryParamCI(sp, 'X-Goog-SignedHeaders'), v4Alg = queryParamCI(sp, 'X-Goog-Algorithm')
    if (v4Sig && v4Hdr) {
      if (v4Alg && !v4Alg.toUpperCase().startsWith('GOOG4-')) return { ok: false, rejectedBy: 'signed_url_invalid_gcs_algorithm', missing: ['valid_gcs_v4_algorithm'], reason: `Unexpected GCS V4 algorithm "${v4Alg}".` }
      if (!isHighEntropySignature(v4Sig)) return { ok: false, rejectedBy: 'signed_url_low_entropy_signature', missing: ['high_entropy_signature'], reason: 'GCS V4 X-Goog-Signature failed cryptographic entropy validation.' }
      const signedHeaders = parseStrictSignedHeaders(v4Hdr)
      if (!signedHeaders) return { ok: false, rejectedBy: 'signed_url_invalid_signed_header_token', missing: ['valid_signed_headers'], reason: 'X-Goog-SignedHeaders contains invalid or encoded header token characters.' }
      const dateMs = parseIsoBasicUtcMs(queryParamCI(sp, 'X-Goog-Date')), expRaw = queryParamCI(sp, 'X-Goog-Expires')
      const expSec = expRaw && POSITIVE_INT_RE.test(expRaw) ? Number(expRaw) : null
      if (dateMs === null || expSec === null || expSec <= 0) return { ok: false, rejectedBy: 'signed_url_missing_or_invalid_expiry', missing: ['valid_x_goog_date_and_expires'], reason: 'GCS V4 URL requires valid X-Goog-Date and positive X-Goog-Expires parameters.' }
      const urlWriteSignal = signedHeaders.includes('content-type') || signedHeaders.some(h => h.startsWith('x-goog-')) || Boolean(queryParamCI(sp, 'uploadType') || queryParamCI(sp, 'x-goog-resumable'))
      return { ok: true, parsedUrl: parsed, target: { provider, authScheme: 'gcs_v4', host, bucket, objectKey: effectiveKey, signatureParam: 'X-Goog-Signature', signature: v4Sig, signedHeaders, urlWriteSignal, azurePerms: null, issuedAtMs: dateMs, expiresAtMs: dateMs + expSec * 1000, expiresDeltaSec: expSec } }
    }
    const v2Sig = queryParamCI(sp, 'Signature'), v2Exp = queryParamCI(sp, 'Expires'), v2Id = queryParamCI(sp, 'GoogleAccessId')
    if (v2Sig && v2Exp && v2Id && POSITIVE_INT_RE.test(v2Exp)) {
      if (!isHighEntropySignature(v2Sig)) return { ok: false, rejectedBy: 'signed_url_low_entropy_signature', missing: ['high_entropy_signature'], reason: 'GCS V2 Signature failed cryptographic entropy validation.' }
      return { ok: true, parsedUrl: parsed, target: { provider, authScheme: 'gcs_v2', host, bucket, objectKey: effectiveKey, signatureParam: 'Signature', signature: v2Sig, signedHeaders: [], urlWriteSignal: Boolean(queryParamCI(sp, 'uploadType') || queryParamCI(sp, 'x-goog-resumable')), azurePerms: null, issuedAtMs: null, expiresAtMs: Number(v2Exp) * 1000, expiresDeltaSec: null } }
    }
    const postSig = lookupFieldCI(fields, 'x-goog-signature') ?? lookupFieldCI(fields, 'signature')
    if (mintedMethod === 'POST' && hasPolicyDoc && typeof postSig === 'string' && isHighEntropySignature(postSig)) {
      return { ok: true, parsedUrl: parsed, target: { provider, authScheme: 'gcs_post_policy', host, bucket, objectKey: effectiveKey, signatureParam: 'fields.signature', signature: postSig.trim(), signedHeaders: [], urlWriteSignal: true, azurePerms: null, issuedAtMs: null, expiresAtMs: null, expiresDeltaSec: null } }
    }
    return { ok: false, rejectedBy: 'signed_url_missing_gcs_signature', missing: ['gcs_v4_or_v2_signature'], reason: 'GCS URL lacks required V4 or V2 signing parameters.' }
  }

  if (provider === 'aws_s3' || provider === 'cloudflare_r2') {
    const cred = queryParamCI(sp, 'X-Amz-Credential') ?? queryParamCI(sp, 'AWSAccessKeyId') ?? String(lookupFieldCI(fields, 'x-amz-credential') ?? '')
    if (cred.toUpperCase().includes(AWS_EXAMPLE_CREDENTIAL)) return { ok: false, rejectedBy: 'signed_url_example_credential_rejected', missing: ['real_cloud_credential'], reason: 'AWS documentation example credential AKIAIOSFODNN7EXAMPLE is rejected.' }
    const v4Sig = queryParamCI(sp, 'X-Amz-Signature'), v4Hdr = queryParamCI(sp, 'X-Amz-SignedHeaders'), v4Alg = queryParamCI(sp, 'X-Amz-Algorithm')
    if (v4Sig && v4Hdr) {
      if (v4Alg && !v4Alg.toUpperCase().startsWith('AWS4-')) return { ok: false, rejectedBy: 'signed_url_invalid_s3_algorithm', missing: ['valid_s3_v4_algorithm'], reason: `Unexpected AWS S3 V4 algorithm "${v4Alg}".` }
      if (!isHighEntropySignature(v4Sig)) return { ok: false, rejectedBy: 'signed_url_low_entropy_signature', missing: ['high_entropy_signature'], reason: 'AWS S3 V4 X-Amz-Signature failed cryptographic entropy validation.' }
      const signedHeaders = parseStrictSignedHeaders(v4Hdr)
      if (!signedHeaders) return { ok: false, rejectedBy: 'signed_url_invalid_signed_header_token', missing: ['valid_signed_headers'], reason: 'X-Amz-SignedHeaders contains invalid or encoded header token characters.' }
      const dateMs = parseIsoBasicUtcMs(queryParamCI(sp, 'X-Amz-Date')), expRaw = queryParamCI(sp, 'X-Amz-Expires')
      const expSec = expRaw && POSITIVE_INT_RE.test(expRaw) ? Number(expRaw) : null
      if (dateMs === null || expSec === null || expSec <= 0) return { ok: false, rejectedBy: 'signed_url_missing_or_invalid_expiry', missing: ['valid_x_amz_date_and_expires'], reason: 'AWS S3/R2 V4 URL requires valid X-Amz-Date and positive X-Amz-Expires parameters.' }
      const urlWriteSignal = signedHeaders.includes('content-type') || signedHeaders.some(h => h.startsWith('x-amz-')) || Boolean(queryParamCI(sp, 'uploadId') || queryParamCI(sp, 'partNumber') || queryParamCI(sp, 'x-amz-acl'))
      return { ok: true, parsedUrl: parsed, target: { provider, authScheme: 'aws_s3_v4', host, bucket, objectKey: effectiveKey, signatureParam: 'X-Amz-Signature', signature: v4Sig, signedHeaders, urlWriteSignal, azurePerms: null, issuedAtMs: dateMs, expiresAtMs: dateMs + expSec * 1000, expiresDeltaSec: expSec } }
    }
    const postSig = lookupFieldCI(fields, 'x-amz-signature') ?? lookupFieldCI(fields, 'signature')
    if (mintedMethod === 'POST' && hasPolicyDoc && typeof postSig === 'string' && isHighEntropySignature(postSig)) {
      return { ok: true, parsedUrl: parsed, target: { provider, authScheme: 'aws_s3_post_policy', host, bucket, objectKey: effectiveKey, signatureParam: 'fields.X-Amz-Signature', signature: postSig.trim(), signedHeaders: [], urlWriteSignal: true, azurePerms: null, issuedAtMs: null, expiresAtMs: null, expiresDeltaSec: null } }
    }
    return { ok: false, rejectedBy: 'signed_url_missing_s3_signature', missing: ['aws_s3_v4_signature'], reason: 'AWS S3/R2 URL lacks required V4 or signed POST policy parameters.' }
  }

  const sig = queryParamCI(sp, 'sig'), perms = queryParamCI(sp, 'sp'), se = queryParamCI(sp, 'se')
  if (!sig || !perms || !se) return { ok: false, rejectedBy: 'signed_url_missing_azure_sas', missing: ['azure_sas_sig_sp_se'], reason: 'Azure Blob SAS URL requires sig, sp, and se query parameters.' }
  if (!isHighEntropySignature(sig)) return { ok: false, rejectedBy: 'signed_url_low_entropy_signature', missing: ['high_entropy_signature'], reason: 'Azure Blob SAS sig failed cryptographic entropy validation.' }
  if (!/[wc]/i.test(perms)) return { ok: false, rejectedBy: 'signed_url_readonly_azure_sas', missing: ['azure_sas_write_or_create_permission'], reason: `Azure Blob SAS sp="${perms}" lacks write/create (w/c) permissions.` }
  const expiresAtMs = parseIsoExtUtcMs(se)
  if (expiresAtMs === null) return { ok: false, rejectedBy: 'signed_url_missing_or_invalid_expiry', missing: ['valid_azure_sas_se'], reason: `Azure Blob SAS expiry se="${se}" is invalid.` }
  return { ok: true, parsedUrl: parsed, target: { provider, authScheme: 'azure_blob_sas', host, bucket, objectKey: effectiveKey, signatureParam: 'sig', signature: sig, signedHeaders: [], urlWriteSignal: true, azurePerms: perms, issuedAtMs: null, expiresAtMs, expiresDeltaSec: null } }
}

function extractContentTypeMime(contentType: unknown, headers: Readonly<Record<string, string>> | null | undefined): string | null {
  let raw = typeof contentType === 'string' && contentType.trim() ? contentType.trim() : null
  if (!raw && headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === 'content-type' && typeof v === 'string' && v.trim()) { raw = v.trim(); break }
  }
  return raw ? raw.split(';')[0]!.trim().toLowerCase() : null
}

export function evaluateSignedUrlUploadPolicy(input: SignedUrlUploadPolicyInput): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !input.handler || !input.exchange) {
    return fail('signed_url_policy_malformed_input', ['handler', 'exchange'], 'Signed-URL upload policy oracle requires handler, exchange, and nowMs.')
  }
  const { handler, exchange, nowMs } = input
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < MIN_EPOCH_MS) {
    return fail('signed_url_invalid_now_ms', ['valid_epoch_ms_clock'], 'Oracle requires an explicit finite epoch-ms nowMs timestamp for expiry checks.')
  }

  // Layer 1: AST / White-Box Handler Witness + Bucket Allowlist
  if (!isSafeRepoRelativePath(handler.handlerFile)) return fail('signed_url_invalid_handler_file', ['repo_relative_handler_file'], 'Handler witness requires a clean repo-relative handlerFile path without traversal.')
  const handlerSymbol = typeof handler.handlerSymbol === 'string' ? handler.handlerSymbol.trim() : ''
  if (!handlerSymbol || CONTROL_CHAR_RE.test(handlerSymbol)) return fail('signed_url_missing_handler_symbol', ['handler_symbol'], 'Handler witness requires a non-empty handlerSymbol.')
  if (handler.missingSizeBoundInSource !== true) return fail('signed_url_size_bound_present_in_source', ['missing_size_bound_in_source'], 'Handler witness must prove missingSizeBoundInSource === true.')
  if (!Array.isArray(handler.allowedBuckets) || handler.allowedBuckets.length === 0) {
    return fail('signed_url_missing_bucket_allowlist', ['white_box_allowed_buckets'], 'Handler witness requires a non-empty allowedBuckets allowlist.')
  }
  const allowedBuckets = new Set(handler.allowedBuckets.filter((b): b is string => typeof b === 'string' && b.trim().length > 0).map(b => b.trim().toLowerCase()))
  if (allowedBuckets.size === 0) return fail('signed_url_missing_bucket_allowlist', ['white_box_allowed_buckets'], 'Handler witness allowedBuckets contains no valid bucket names.')

  // Layer 2: Branded Host-Verified Exchange, Persona Privilege, JSON Response & Anti-Reflection
  if (!isHostVerifiedExchangeWitness(exchange.hostWitness)) return fail('signed_url_unverified_exchange', ['branded_host_verified_witness'], 'Mint exchange requires a valid branded HostVerifiedExchangeWitness.')
  const exchangeId = exchange.hostWitness.signedExchangeId
  if (exchange.signedExchangeId !== undefined && (typeof exchange.signedExchangeId !== 'string' || exchange.signedExchangeId.trim() !== exchangeId)) {
    return fail('signed_url_unverified_exchange', ['matching_signed_exchange_id'], 'Mint exchange signedExchangeId disagrees with branded HostVerifiedExchangeWitness.')
  }
  const status = exchange.status
  if (typeof status !== 'number' || !Number.isInteger(status) || status < 200 || status >= 300) return fail('signed_url_non_2xx_mint', ['mint_2xx_status'], `Mint exchange returned status ${String(status ?? 'null')}; 2xx status is required.`)
  const persona = typeof exchange.persona === 'string' ? exchange.persona.trim() : ''
  if (!persona || CONTROL_CHAR_RE.test(persona)) return fail('signed_url_missing_persona', ['anon_or_unprivileged_persona'], 'Mint exchange requires a non-empty persona label.')
  if (exchange.personaPrivilege !== 'anon' && exchange.personaPrivilege !== 'unprivileged') {
    return fail('signed_url_invalid_persona_privilege', ['explicit_anon_or_unprivileged_privilege'], `Explicit personaPrivilege in {"anon","unprivileged"} is required; received "${String(exchange.personaPrivilege ?? 'undefined')}".`)
  }
  if (PRIVILEGED_PERSONA_RE.test(persona)) return fail('signed_url_privileged_persona_rejected', ['anon_or_unprivileged_persona'], `Persona "${persona}" matches a privileged role pattern and is rejected.`)
  if (handler.unauthenticatedMint === true && exchange.personaPrivilege !== 'anon') {
    return fail('signed_url_unauth_mint_persona_mismatch', ['anon_persona_for_unauth_mint'], 'Handler witness claims unauthenticatedMint === true, requiring personaPrivilege === "anon".')
  }
  if (exchange.personaPrivilege === 'anon' && (!exchange.wireCredentialProvenance || exchange.wireCredentialProvenance.authenticated !== false)) {
    return fail('signed_url_anon_wire_provenance_missing', ['unauthenticated_wire_credential_provenance'], 'Anonymous mint confirmation requires wireCredentialProvenance.authenticated === false.')
  }

  const mime = extractContentTypeMime(exchange.contentType, exchange.responseHeaders)
  if (!mime || !JSON_MIME_RE.test(mime)) return fail('signed_url_non_json_mint_response', ['json_mint_response_content_type'], `Mint exchange Content-Type "${mime ?? 'none'}" must be JSON.`)
  if (!exchange.responseJson || typeof exchange.responseJson !== 'object' || Array.isArray(exchange.responseJson)) {
    return fail('signed_url_missing_response_json', ['parsed_response_json_object'], 'Mint exchange requires a parsed responseJson object for fail-closed size-bound inspection.')
  }

  const mintedMethod = typeof exchange.mintedMethod === 'string' && exchange.mintedMethod.trim() ? exchange.mintedMethod.trim().toUpperCase() : null
  if (mintedMethod === 'GET' || mintedMethod === 'HEAD') return fail('signed_url_readonly_get_method', ['upload_put_or_post_method'], `Minted URL uses read-only method ${mintedMethod}.`)
  if (mintedMethod !== null && mintedMethod !== 'PUT' && mintedMethod !== 'POST') return fail('signed_url_invalid_minted_method', ['upload_put_or_post_method'], `Unsupported mintedMethod "${mintedMethod}".`)

  const trimmedMintedUrl = typeof exchange.mintedUrl === 'string' ? exchange.mintedUrl.trim() : ''
  const scanAcc: ResponseScanAcc = { policies: [], targetUrl: trimmedMintedUrl, foundTargetUrl: false, responseMethod: null }
  const respScan = deepScanResponseJson(exchange.responseJson, 0, new WeakSet(), scanAcc)
  if (!respScan.ok) return fail('signed_url_unparseable_response_json', ['clean_response_json'], 'Mint responseJson failed safe structural inspection; failing closed.')
  if (respScan.boundedKey) return fail('signed_url_bounded_response_json', ['unbounded_mint_response'], `Mint responseJson enforces size constraint via "${respScan.boundedKey}".`)
  const locationHdr = lookupFieldCI(exchange.responseHeaders, 'location')
  const urlInResponse = scanAcc.foundTargetUrl || (typeof locationHdr === 'string' && trimmedMintedUrl.length > 0 && locationHdr.trim() === trimmedMintedUrl)
  if (scanAcc.responseMethod === 'GET' || scanAcc.responseMethod === 'HEAD') return fail('signed_url_readonly_get_method', ['upload_put_or_post_method'], `Mint responseJson declares read-only method ${scanAcc.responseMethod}.`)
  if (mintedMethod !== null && scanAcc.responseMethod !== null && scanAcc.responseMethod !== mintedMethod) {
    return fail('signed_url_method_conflict_with_response', ['consistent_minted_method'], `Caller mintedMethod (${mintedMethod}) conflicts with responseJson method (${scanAcc.responseMethod}).`)
  }

  const policyCandidates = scanAcc.policies
  let queryPolicyRaw: string | null = null
  if (trimmedMintedUrl) { try { queryPolicyRaw = queryParamCI(new URL(trimmedMintedUrl).searchParams, 'policy') } catch { /* validated strictly below */ } }
  const fieldPolicyRaw = lookupFieldCI(exchange.fields, 'policy')
  if (queryPolicyRaw !== null) policyCandidates.push({ source: 'query.policy', value: queryPolicyRaw })
  if (exchange.policy !== undefined && exchange.policy !== null) policyCandidates.push({ source: 'exchange.policy', value: exchange.policy })
  if (fieldPolicyRaw !== undefined && fieldPolicyRaw !== null) policyCandidates.push({ source: 'fields.policy', value: fieldPolicyRaw })

  const parsedTarget = parseUploadTarget(exchange.mintedUrl, mintedMethod, exchange.fields, policyCandidates.length > 0)
  if (!parsedTarget.ok) return fail(parsedTarget.rejectedBy, parsedTarget.missing, parsedTarget.reason)
  const { target, parsedUrl } = parsedTarget
  if (!urlInResponse) return fail('signed_url_not_in_response', ['minted_url_bound_to_response_json'], 'Minted signed URL does not appear verbatim in responseJson or Location header.')

  if (!allowedBuckets.has(target.bucket)) return fail('signed_url_bucket_not_in_allowlist', ['in_scope_storage_bucket'], `Minted bucket "${target.bucket}" is not in white-box allowedBuckets.`)

  // Anti-reflection over normalized request carrier
  const carrier = normalizeRequestCarrier({ pathAndQuery: exchange.pathAndQuery, requestBody: exchange.requestBody, requestHeaders: exchange.requestHeaders })
  if (carrier.malformedEscape) return fail('signed_url_malformed_request_carrier', ['clean_request_carrier'], `Request carrier contained malformed escape (${carrier.malformedReason}); anti-reflection fails closed.`)
  if (carrierEchoesSignedUrlNeedles(carrier, [target.signature, trimmedMintedUrl])) {
    return fail('signed_url_reflected_from_request', ['server_generated_signed_url'], 'Minted signed URL or signature was reflected from the request body/headers rather than server-minted.')
  }

  if (!(mintedMethod === 'PUT' || mintedMethod === 'POST' || target.urlWriteSignal || policyCandidates.length > 0)) {
    return fail('signed_url_missing_upload_intent', ['upload_method_or_write_signed_headers'], `Signed ${target.provider} URL lacks PUT/POST method or write-capable signed headers/params.`)
  }
  if (target.issuedAtMs !== null && target.issuedAtMs > nowMs + MAX_FUTURE_DATE_SKEW_MS) {
    return fail('signed_url_future_dated', ['non_future_signing_date'], `Minted ${target.authScheme} signing timestamp (${target.issuedAtMs}) is >5m in the future relative to nowMs (${nowMs}).`)
  }
  if (target.expiresDeltaSec !== null && target.expiresDeltaSec > MAX_PRESIGN_EXPIRES_SEC) {
    return fail('signed_url_excessive_expiry', ['expiry_within_7_days'], `Minted ${target.authScheme} expiry (${target.expiresDeltaSec}s) exceeds 7-day cap (${MAX_PRESIGN_EXPIRES_SEC}s).`)
  }
  if (target.expiresAtMs !== null && target.expiresAtMs <= nowMs) return fail('signed_url_expired', ['non_expired_signed_url'], `Minted ${target.authScheme} URL expired at ${target.expiresAtMs} <= nowMs ${nowMs}.`)
  if (target.expiresAtMs !== null && target.expiresAtMs - nowMs > MAX_PRESIGN_EXPIRES_SEC * 1000) {
    return fail('signed_url_excessive_expiry', ['expiry_within_7_days'], `Minted ${target.authScheme} expiry exceeds 7 days from nowMs.`)
  }

  // Fail-closed unbounded checks across query params, SignedHeaders, mintedHeaders, fields, and POST policies
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    const nk = k.trim().toLowerCase()
    if (isSizeBoundKey(nk) || (nk === 'x-amz-content-sha256' && v.trim().toUpperCase() !== 'UNSIGNED-PAYLOAD')) {
      return fail('signed_url_bounded_query_param', ['unbounded_upload_url'], `Minted signed URL enforces size bound via query parameter "${nk}".`)
    }
  }
  const shaHeaderVal = String(lookupFieldCI(exchange.mintedHeaders, 'x-amz-content-sha256') ?? queryParamCI(parsedUrl.searchParams, 'x-amz-content-sha256') ?? '').trim().toUpperCase()
  for (const hdr of target.signedHeaders) {
    if (isSizeBoundKey(hdr) || (hdr === 'x-amz-content-sha256' && shaHeaderVal !== 'UNSIGNED-PAYLOAD')) {
      return fail('signed_url_bounded_signed_header', ['unbounded_upload_url'], `Minted signed URL signs size-bounding header "${hdr}" in SignedHeaders.`)
    }
  }
  for (const [src, map] of [['minted_headers', exchange.mintedHeaders], ['fields', exchange.fields]] as const) {
    if (!map || typeof map !== 'object') continue
    for (const [k, v] of Object.entries(map)) {
      const nk = k.trim().toLowerCase()
      if (isSizeBoundKey(nk) || (nk === 'x-amz-content-sha256' && String(v ?? '').trim().toUpperCase() !== 'UNSIGNED-PAYLOAD')) {
        return fail(src === 'minted_headers' ? 'signed_url_bounded_minted_header' : 'signed_url_bounded_post_field', ['unbounded_upload_url'], `Mint ${src} enforces size-bounding key "${nk}".`)
      }
    }
  }
  let policyExpiryMs: number | null = null
  for (const candidate of policyCandidates) {
    const doc = parsePolicyDocument(candidate.value)
    if (!doc) return fail('signed_url_unparseable_policy', ['parseable_post_policy_without_size_bound'], `Policy document in ${candidate.source} could not be decoded/parsed strictly; failing closed.`)
    const check = inspectPolicyDocument(doc)
    if (!check.valid) return fail('signed_url_unparseable_policy', ['valid_post_policy_conditions_and_expiration'], `Policy document in ${candidate.source} lacks valid conditions or expiration; failing closed.`)
    if (check.bounded) return fail('signed_url_bounded_post_policy', ['unbounded_post_policy'], `Signed upload policy in ${candidate.source} enforces "${check.matchedKey}" size constraint.`)
    if (check.expiresAtMs !== null && check.expiresAtMs <= nowMs) return fail('signed_url_expired', ['non_expired_post_policy'], `POST policy in ${candidate.source} expired at ${check.expiresAtMs} <= nowMs ${nowMs}.`)
    if (check.expiresAtMs !== null && check.expiresAtMs - nowMs > MAX_PRESIGN_EXPIRES_SEC * 1000) return fail('signed_url_excessive_expiry', ['expiry_within_7_days'], `POST policy expiration in ${candidate.source} exceeds 7 days from nowMs.`)
    policyExpiryMs = check.expiresAtMs
  }
  if (target.expiresAtMs === null && policyExpiryMs === null) {
    return fail('signed_url_missing_or_invalid_expiry', ['valid_expiry_timestamp'], 'Minted upload URL lacks a verifiable non-expired timestamp.')
  }

  return Object.freeze({
    confirmed: true,
    oracleId: 'signed_url_upload_policy',
    reason: `Confirmed unbounded ${target.authScheme} upload URL on ${target.host}/${target.bucket} minted for "${persona}" (${exchangeId}) matching ${handler.handlerFile}:${handlerSymbol}.`,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      handlerFile: handler.handlerFile, handlerSymbol, unauthenticatedMint: handler.unauthenticatedMint === true,
      signedExchangeId: exchangeId, status, persona, personaPrivilege: exchange.personaPrivilege, provider: target.provider,
      authScheme: target.authScheme, host: target.host, bucket: target.bucket, objectKey: target.objectKey,
      signatureParam: target.signatureParam, expiresAtMs: target.expiresAtMs ?? policyExpiryMs, policyInspectedCount: policyCandidates.length,
    }),
  })
}
