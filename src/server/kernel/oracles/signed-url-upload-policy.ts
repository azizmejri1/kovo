/**
 * Pure R3-05 confirmation-kernel oracle: AST + Live Unbounded Signed-URL Upload Policy (`CC-BC`).
 * Synchronous, deterministic, zero-I/O, fail-closed: confirms only when a white-box AST handler
 * witness (missingSizeBoundInSource + bucket allowlist) and a host-verified 2xx JSON mint exchange
 * (non-privileged persona, anti-reflection, valid non-expired upload URL, zero size bounds) agree.
 * Defensive QA framing: falsifies bounded upload policies, reflections, expired URLs, and read-only URLs.
 */
import { carrierEchoesSignedUrlNeedles, normalizeRequestCarrier } from '../../proof-kernel/reflection.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  REDACTED_PLACEHOLDER_RE, canonicalizeStoragePathname, classifyCloudStorageHost,
  extractBucketAndKey, isHighEntropySignature, queryParamCI,
  type SignedCloudStorageProvider, type SignedUrlWireProvenance,
} from '../support/signed-url-parse.ts'
import {
  CONTROL_CHAR_RE, CONTROL_OR_SPACE_RE, HTTP_METHOD_RE, extractContentTypeMime,
  isHostVerifiedExchangeWitness, isSafeRepoRelativePath, rejectModernSaasVerdict,
  type HostVerifiedExchangeWitness, type ModernSaasOracleId, type ModernSaasOracleVerdict,
} from './sca-corroborated-cve.ts'

export { createHostVerifiedExchangeWitness, isHostVerifiedExchangeWitness } from './sca-corroborated-cve.ts'
export type { HostVerifiedExchangeWitness, ModernSaasOracleId, ModernSaasOracleVerdict } from './sca-corroborated-cve.ts'

export type SignedUrlPersonaPrivilege = 'anon' | 'unprivileged' | 'privileged'
export interface SignedUrlHandlerWitness {
  readonly handlerFile: string; readonly handlerSymbol: string; readonly missingSizeBoundInSource: boolean
  readonly allowedBuckets: readonly string[]; readonly unauthenticatedMint?: boolean
}
export interface SignedUrlPolicyBrokerExchange {
  readonly hostWitness: HostVerifiedExchangeWitness; readonly signedExchangeId?: string; readonly status: number | null
  readonly persona: string; readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly wireCredentialProvenance?: SignedUrlWireProvenance | null
  readonly requestBody?: string | null; readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly pathAndQuery?: string | null; readonly contentType?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null; readonly responseJson: Readonly<Record<string, unknown>>
  readonly mintedUrl: string; readonly mintedMethod?: string | null
  readonly mintedHeaders?: Readonly<Record<string, string>> | null
  readonly policy?: string | Readonly<Record<string, unknown>> | null
  readonly fields?: Readonly<Record<string, unknown>> | null
}
export interface SignedUrlUploadPolicyInput {
  readonly handler: SignedUrlHandlerWitness; readonly exchange: SignedUrlPolicyBrokerExchange; readonly nowMs: number
}
interface ParsedUploadTarget {
  readonly provider: SignedCloudStorageProvider; readonly authScheme: string; readonly host: string
  readonly bucket: string; readonly objectKey: string; readonly signatureParam: string; readonly signature: string
  readonly signedHeaders: readonly string[]; readonly urlWriteSignal: boolean; readonly azurePerms: string | null
  readonly issuedAtMs: number | null; readonly expiresAtMs: number | null; readonly expiresDeltaSec: number | null
}

const POSITIVE_INT_RE = /^\d+$/
const HEADER_TOKEN_RE = /^[a-z0-9-]+$/
const METHOD_FIELD_KEYS: ReadonlySet<string> = new Set(['method', 'httpmethod', 'http_method', 'uploadmethod', 'upload_method'])
const ISO_BASIC_UTC_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/
const ISO_EXT_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?Z)?$/
const JSON_MIME_RE = /^application\/(?:[a-z0-9.+-]+\+)?json$/i
const PRIVILEGED_PERSONA_RE =
  /(?:admin|administrator|superadmin|super_admin|owner|root|staff|operator|system|privileged|service[_-]?account|internal|maintainer)/i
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
const isSizeBoundEntry = (nk: string, val: unknown, trim = false): boolean => {
  if (isSizeBoundKey(nk)) return true
  if (nk !== 'x-amz-content-sha256') return false
  const s = String(val ?? '')
  return (trim ? s.trim() : s).toUpperCase() !== 'UNSIGNED-PAYLOAD'
}
const rej = (suffix: string, need: string, reason: string) =>
  rejectModernSaasVerdict('signed_url_upload_policy', `signed_url_${suffix}`, [need], reason)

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

function inspectPolicyDocument(doc: Record<string, unknown>) {
  const expiresAtMs = typeof doc.expiration === 'string' ? parseUtcIsoMs(doc.expiration, ISO_EXT_UTC_RE) : null
  if (!Array.isArray(doc.conditions) || expiresAtMs === null) return { valid: false, bounded: false, matchedKey: null as string | null, expiresAtMs }
  for (const cond of doc.conditions) {
    if (Array.isArray(cond)) {
      const op = typeof cond[0] === 'string' ? cond[0].trim().toLowerCase() : ''
      if (op === 'content-length-range') return { valid: true, bounded: true, matchedKey: 'content-length-range', expiresAtMs }
      const field = typeof cond[1] === 'string' ? cond[1].trim().toLowerCase().replace(/^\$/, '') : ''
      if (field && isSizeBoundEntry(field, cond[2])) return { valid: true, bounded: true, matchedKey: field, expiresAtMs }
    } else if (cond !== null && typeof cond === 'object') {
      for (const [k, v] of Object.entries(cond as Record<string, unknown>)) {
        const nk = k.trim().toLowerCase().replace(/^\$/, '')
        if (isSizeBoundEntry(nk, v)) return { valid: true, bounded: true, matchedKey: nk, expiresAtMs }
      }
    }
  }
  return { valid: true, bounded: false, matchedKey: null as string | null, expiresAtMs }
}

function parseStrictSignedHeaders(raw: string): readonly string[] | null {
  const tokens = raw.split(';').map(h => h.trim().toLowerCase())
  return tokens.length > 0 && tokens.every(t => HEADER_TOKEN_RE.test(t)) ? tokens : null
}

function findDuplicateAuthParam(sp: URLSearchParams): string | null {
  const seen = new Set<string>()
  for (const [k] of sp.entries()) {
    const nk = k.trim().toLowerCase()
    if (!UNIQUE_AUTH_PARAMS.has(nk)) continue
    if (seen.has(nk)) return nk
    seen.add(nk)
  }
  return null
}

interface ResponseScanAcc {
  readonly policies: Array<{ readonly source: string; readonly value: unknown }>
  readonly targetUrl: string; foundTargetUrl: boolean; responseMethod: string | null
}

function deepScanResponseJson(node: unknown, depth: number, seen: WeakSet<object>, acc: ResponseScanAcc): { ok: boolean; boundedKey: string | null } {
  if (node == null) return { ok: true, boundedKey: null }
  if (typeof node === 'string') {
    const trimmed = node.trim()
    if (acc.targetUrl && trimmed === acc.targetUrl) acc.foundTargetUrl = true
    return { ok: true, boundedKey: trimmed.toLowerCase() === 'content-length-range' ? 'content-length-range' : null }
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
    if (isSizeBoundEntry(nk, v)) { seen.delete(node); return { ok: true, boundedKey: nk } }
    if (METHOD_FIELD_KEYS.has(nk) && typeof v === 'string' && HTTP_METHOD_RE.test(v.trim())) acc.responseMethod = v.trim().toUpperCase()
    if (nk === 'policy' && v != null) acc.policies.push({ source: 'responseJson.policy', value: v })
    const r = deepScanResponseJson(v, depth + 1, seen, acc)
    if (!r.ok || r.boundedKey) { seen.delete(node); return r }
  }
  seen.delete(node)
  return { ok: true, boundedKey: null }
}

type ParseTargetResult =
  | { readonly ok: true; readonly target: ParsedUploadTarget; readonly parsedUrl: URL }
  | { readonly ok: false; readonly suffix: string; readonly missing: string; readonly reason: string }

function parseUploadTarget(
  mintedUrl: unknown,
  mintedMethod: string | null,
  fields: Readonly<Record<string, unknown>> | null | undefined,
  hasPolicyDoc: boolean,
): ParseTargetResult {
  const bad = (suffix: string, missing: string, reason: string): ParseTargetResult => ({ ok: false, suffix, missing, reason })
  if (typeof mintedUrl !== 'string') return bad('invalid_url', 'valid_https_url', 'mintedUrl must be a string.')
  const trimmed = mintedUrl.trim()
  if (!trimmed || REDACTED_PLACEHOLDER_RE.test(trimmed)) return bad('missing_or_redacted', 'valid_minted_signed_url', 'mintedUrl missing or redacted.')
  if (trimmed.toUpperCase().includes(AWS_EXAMPLE_CREDENTIAL)) {
    return bad('example_credential_rejected', 'real_cloud_credential', `Example credential ${AWS_EXAMPLE_CREDENTIAL} rejected.`)
  }
  let parsed: URL
  try { parsed = new URL(trimmed) } catch { return bad('invalid_url', 'valid_https_url', 'mintedUrl could not be parsed.') }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    return bad('unsafe_url_components', 'clean_https_cloud_url', 'mintedUrl must be clean https:// without creds/port.')
  }
  const host = parsed.hostname.toLowerCase(), provider = classifyCloudStorageHost(host)
  if (!provider) return bad('non_cloud_storage_host', 'cloud_storage_host', `Unrecognized cloud-storage host "${host}".`)

  const sp = parsed.searchParams, dupParam = findDuplicateAuthParam(sp)
  if (dupParam) return bad('duplicate_auth_param', 'unique_signing_query_params', `Duplicate signing param "${dupParam}".`)

  const { bucket, objectKey } = extractBucketAndKey(provider, host, canonicalizeStoragePathname(parsed.pathname))
  const fieldKey = lookupFieldCI(fields, 'key')
  const effectiveKey = objectKey || (typeof fieldKey === 'string' ? fieldKey.trim() : '')
  if (!bucket || (!effectiveKey && !hasPolicyDoc)) {
    return bad('missing_bucket_or_key', 'bucket_and_object_key', 'mintedUrl lacks valid bucket or object key.')
  }

  const okT = (
    authScheme: string, signatureParam: string, signature: string, signedHeaders: readonly string[],
    urlWriteSignal: boolean, azurePerms: string | null, issuedAtMs: number | null,
    expiresAtMs: number | null, expiresDeltaSec: number | null,
  ): ParseTargetResult => ({
    ok: true, parsedUrl: parsed,
    target: {
      provider, authScheme, host, bucket, objectKey: effectiveKey, signatureParam, signature,
      signedHeaders, urlWriteSignal, azurePerms, issuedAtMs, expiresAtMs, expiresDeltaSec,
    },
  })

  const parseSigV4 = (cfg: {
    prefix: string; algPrefix: string; algErr: string; algNeed: string; expNeed: string
    scheme: string; hdrPrefix: string; extraWriteParams: readonly string[]
  }): ParseTargetResult | null => {
    const sig = queryParamCI(sp, `${cfg.prefix}-Signature`), hdr = queryParamCI(sp, `${cfg.prefix}-SignedHeaders`)
    if (!sig || !hdr) return null
    const alg = queryParamCI(sp, `${cfg.prefix}-Algorithm`)
    if (alg && !alg.toUpperCase().startsWith(cfg.algPrefix)) return bad(cfg.algErr, cfg.algNeed, `Unexpected algorithm "${alg}".`)
    if (!isHighEntropySignature(sig)) return bad('low_entropy_signature', 'high_entropy_signature', `${cfg.prefix}-Signature low entropy.`)
    const signedHeaders = parseStrictSignedHeaders(hdr)
    if (!signedHeaders) return bad('invalid_signed_header_token', 'valid_signed_headers', `${cfg.prefix}-SignedHeaders has invalid tokens.`)
    const dateMs = parseUtcIsoMs(queryParamCI(sp, `${cfg.prefix}-Date`), ISO_BASIC_UTC_RE)
    const expRaw = queryParamCI(sp, `${cfg.prefix}-Expires`)
    const expSec = expRaw && POSITIVE_INT_RE.test(expRaw) ? Number(expRaw) : null
    if (dateMs === null || expSec === null || expSec <= 0) {
      return bad('missing_or_invalid_expiry', cfg.expNeed, `${cfg.scheme} requires valid Date and positive Expires.`)
    }
    const write = signedHeaders.includes('content-type') || signedHeaders.some(h => h.startsWith(cfg.hdrPrefix))
      || cfg.extraWriteParams.some(p => Boolean(queryParamCI(sp, p)))
    return okT(cfg.scheme, `${cfg.prefix}-Signature`, sig, signedHeaders, write, null, dateMs, dateMs + expSec * 1000, expSec)
  }

  const parsePostPolicy = (fieldSigKey: string, scheme: string, sigParam: string): ParseTargetResult | null => {
    const postSig = lookupFieldCI(fields, fieldSigKey) ?? lookupFieldCI(fields, 'signature')
    if (mintedMethod === 'POST' && hasPolicyDoc && typeof postSig === 'string' && isHighEntropySignature(postSig)) {
      return okT(scheme, sigParam, postSig.trim(), [], true, null, null, null, null)
    }
    return null
  }

  if (provider === 'gcs') {
    const v4 = parseSigV4({
      prefix: 'X-Goog', algPrefix: 'GOOG4-', algErr: 'invalid_gcs_algorithm', algNeed: 'valid_gcs_v4_algorithm',
      expNeed: 'valid_x_goog_date_and_expires', scheme: 'gcs_v4', hdrPrefix: 'x-goog-', extraWriteParams: ['uploadType', 'x-goog-resumable'],
    })
    if (v4) return v4
    const v2Sig = queryParamCI(sp, 'Signature'), v2Exp = queryParamCI(sp, 'Expires'), v2Id = queryParamCI(sp, 'GoogleAccessId')
    if (v2Sig && v2Exp && v2Id && POSITIVE_INT_RE.test(v2Exp)) {
      if (!isHighEntropySignature(v2Sig)) return bad('low_entropy_signature', 'high_entropy_signature', 'GCS V2 Signature low entropy.')
      const write = Boolean(queryParamCI(sp, 'uploadType') || queryParamCI(sp, 'x-goog-resumable'))
      return okT('gcs_v2', 'Signature', v2Sig, [], write, null, null, Number(v2Exp) * 1000, null)
    }
    return parsePostPolicy('x-goog-signature', 'gcs_post_policy', 'fields.signature')
      ?? bad('missing_gcs_signature', 'gcs_v4_or_v2_signature', 'GCS URL lacks V4/V2 signing params.')
  }

  if (provider === 'aws_s3' || provider === 'cloudflare_r2') {
    const cred = queryParamCI(sp, 'X-Amz-Credential') ?? queryParamCI(sp, 'AWSAccessKeyId') ?? String(lookupFieldCI(fields, 'x-amz-credential') ?? '')
    if (cred.toUpperCase().includes(AWS_EXAMPLE_CREDENTIAL)) {
      return bad('example_credential_rejected', 'real_cloud_credential', `Example credential ${AWS_EXAMPLE_CREDENTIAL} rejected.`)
    }
    const v4 = parseSigV4({
      prefix: 'X-Amz', algPrefix: 'AWS4-', algErr: 'invalid_s3_algorithm', algNeed: 'valid_s3_v4_algorithm',
      expNeed: 'valid_x_amz_date_and_expires', scheme: 'aws_s3_v4', hdrPrefix: 'x-amz-', extraWriteParams: ['uploadId', 'partNumber', 'x-amz-acl'],
    })
    if (v4) return v4
    return parsePostPolicy('x-amz-signature', 'aws_s3_post_policy', 'fields.X-Amz-Signature')
      ?? bad('missing_s3_signature', 'aws_s3_v4_signature', 'AWS S3/R2 URL lacks V4 or signed POST policy params.')
  }

  const sig = queryParamCI(sp, 'sig'), perms = queryParamCI(sp, 'sp'), se = queryParamCI(sp, 'se')
  if (!sig || !perms || !se) return bad('missing_azure_sas', 'azure_sas_sig_sp_se', 'Azure SAS requires sig, sp, and se.')
  if (!isHighEntropySignature(sig)) return bad('low_entropy_signature', 'high_entropy_signature', 'Azure SAS sig low entropy.')
  if (!/[wc]/i.test(perms)) return bad('readonly_azure_sas', 'azure_sas_write_or_create_permission', `Azure SAS sp="${perms}" lacks w/c.`)
  const expiresAtMs = parseUtcIsoMs(se, ISO_EXT_UTC_RE)
  if (expiresAtMs === null) return bad('missing_or_invalid_expiry', 'valid_azure_sas_se', `Invalid Azure SAS se="${se}".`)
  return okT('azure_blob_sas', 'sig', sig, [], true, perms, null, expiresAtMs, null)
}

export function evaluateSignedUrlUploadPolicy(input: SignedUrlUploadPolicyInput): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !input.handler || !input.exchange) {
    return rejectModernSaasVerdict(
      'signed_url_upload_policy', 'signed_url_policy_malformed_input', ['handler', 'exchange'],
      'Requires handler, exchange, and nowMs.',
    )
  }
  const { handler, exchange: ex, nowMs } = input
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < MIN_EPOCH_MS) {
    return rej('invalid_now_ms', 'valid_epoch_ms_clock', 'Requires explicit finite epoch-ms nowMs.')
  }

  // Layer 1: AST / White-Box Handler Witness + Bucket Allowlist
  if (!isSafeRepoRelativePath(handler.handlerFile)) return rej('invalid_handler_file', 'repo_relative_handler_file', 'Invalid handlerFile.')
  const handlerSymbol = typeof handler.handlerSymbol === 'string' ? handler.handlerSymbol.trim() : ''
  if (!handlerSymbol || CONTROL_CHAR_RE.test(handlerSymbol)) return rej('missing_handler_symbol', 'handler_symbol', 'Missing handlerSymbol.')
  if (handler.missingSizeBoundInSource !== true) {
    return rej('size_bound_present_in_source', 'missing_size_bound_in_source', 'Requires missingSizeBoundInSource === true.')
  }
  if (!Array.isArray(handler.allowedBuckets) || handler.allowedBuckets.length === 0) {
    return rej('missing_bucket_allowlist', 'white_box_allowed_buckets', 'Requires non-empty allowedBuckets.')
  }
  const allowedBuckets = new Set(
    handler.allowedBuckets.filter((b): b is string => typeof b === 'string' && b.trim().length > 0).map(b => b.trim().toLowerCase()),
  )
  if (allowedBuckets.size === 0) return rej('missing_bucket_allowlist', 'white_box_allowed_buckets', 'No valid bucket names in allowedBuckets.')

  // Layer 2: Host-Verified Exchange, Persona Privilege, JSON Response & Anti-Reflection
  if (!isHostVerifiedExchangeWitness(ex.hostWitness)) return rej('unverified_exchange', 'branded_host_verified_witness', 'Invalid hostWitness.')
  const exchangeId = ex.hostWitness.signedExchangeId
  if (ex.signedExchangeId !== undefined && (typeof ex.signedExchangeId !== 'string' || ex.signedExchangeId.trim() !== exchangeId)) {
    return rej('unverified_exchange', 'matching_signed_exchange_id', 'signedExchangeId disagrees with hostWitness.')
  }
  const status = ex.status
  if (typeof status !== 'number' || !Number.isInteger(status) || !isHttp2xx(status)) {
    return rej('non_2xx_mint', 'mint_2xx_status', `Mint status ${String(status ?? 'null')} is not 2xx.`)
  }
  const persona = typeof ex.persona === 'string' ? ex.persona.trim() : ''
  if (!persona || CONTROL_CHAR_RE.test(persona)) return rej('missing_persona', 'anon_or_unprivileged_persona', 'Missing persona.')
  if (ex.personaPrivilege !== 'anon' && ex.personaPrivilege !== 'unprivileged') {
    return rej(
      'invalid_persona_privilege', 'explicit_anon_or_unprivileged_privilege',
      `Invalid personaPrivilege "${String(ex.personaPrivilege ?? 'undefined')}".`,
    )
  }
  if (PRIVILEGED_PERSONA_RE.test(persona)) {
    return rej('privileged_persona_rejected', 'anon_or_unprivileged_persona', `Privileged persona "${persona}" rejected.`)
  }
  if (handler.unauthenticatedMint === true && ex.personaPrivilege !== 'anon') {
    return rej('unauth_mint_persona_mismatch', 'anon_persona_for_unauth_mint', 'unauthenticatedMint requires personaPrivilege === "anon".')
  }
  if (ex.personaPrivilege === 'anon' && (!ex.wireCredentialProvenance || ex.wireCredentialProvenance.authenticated !== false)) {
    return rej(
      'anon_wire_provenance_missing', 'unauthenticated_wire_credential_provenance',
      'Anonymous mint requires wireCredentialProvenance.authenticated === false.',
    )
  }

  const mime = extractContentTypeMime(ex.contentType, ex.responseHeaders)
  if (!mime || !JSON_MIME_RE.test(mime)) {
    return rej('non_json_mint_response', 'json_mint_response_content_type', `Content-Type "${mime ?? 'none'}" must be JSON.`)
  }
  if (!ex.responseJson || typeof ex.responseJson !== 'object' || Array.isArray(ex.responseJson)) {
    return rej('missing_response_json', 'parsed_response_json_object', 'Requires parsed responseJson object.')
  }

  const mintedMethod = typeof ex.mintedMethod === 'string' && ex.mintedMethod.trim() ? ex.mintedMethod.trim().toUpperCase() : null
  if (mintedMethod === 'GET' || mintedMethod === 'HEAD') return rej('readonly_get_method', 'upload_put_or_post_method', `Read-only method ${mintedMethod}.`)
  if (mintedMethod !== null && mintedMethod !== 'PUT' && mintedMethod !== 'POST') {
    return rej('invalid_minted_method', 'upload_put_or_post_method', `Unsupported mintedMethod "${mintedMethod}".`)
  }

  const trimmedMintedUrl = typeof ex.mintedUrl === 'string' ? ex.mintedUrl.trim() : ''
  const scanAcc: ResponseScanAcc = { policies: [], targetUrl: trimmedMintedUrl, foundTargetUrl: false, responseMethod: null }
  const respScan = deepScanResponseJson(ex.responseJson, 0, new WeakSet(), scanAcc)
  if (!respScan.ok) return rej('unparseable_response_json', 'clean_response_json', 'responseJson failed safe inspection.')
  if (respScan.boundedKey) return rej('bounded_response_json', 'unbounded_mint_response', `responseJson size bound "${respScan.boundedKey}".`)
  const locationHdr = lookupFieldCI(ex.responseHeaders, 'location')
  const urlInResponse = scanAcc.foundTargetUrl || (typeof locationHdr === 'string' && trimmedMintedUrl.length > 0 && locationHdr.trim() === trimmedMintedUrl)
  if (scanAcc.responseMethod === 'GET' || scanAcc.responseMethod === 'HEAD') {
    return rej('readonly_get_method', 'upload_put_or_post_method', `responseJson read-only method ${scanAcc.responseMethod}.`)
  }
  if (mintedMethod !== null && scanAcc.responseMethod !== null && scanAcc.responseMethod !== mintedMethod) {
    return rej('method_conflict_with_response', 'consistent_minted_method', `mintedMethod (${mintedMethod}) !== responseJson (${scanAcc.responseMethod}).`)
  }

  const policyCandidates = scanAcc.policies
  let queryPolicyRaw: string | null = null
  if (trimmedMintedUrl) { try { queryPolicyRaw = queryParamCI(new URL(trimmedMintedUrl).searchParams, 'policy') } catch { /* validated below */ } }
  const fieldPolicyRaw = lookupFieldCI(ex.fields, 'policy')
  if (queryPolicyRaw !== null) policyCandidates.push({ source: 'query.policy', value: queryPolicyRaw })
  if (ex.policy != null) policyCandidates.push({ source: 'exchange.policy', value: ex.policy })
  if (fieldPolicyRaw != null) policyCandidates.push({ source: 'fields.policy', value: fieldPolicyRaw })

  const parsedTarget = parseUploadTarget(ex.mintedUrl, mintedMethod, ex.fields, policyCandidates.length > 0)
  if (!parsedTarget.ok) return rej(parsedTarget.suffix, parsedTarget.missing, parsedTarget.reason)
  const { target, parsedUrl } = parsedTarget
  if (!urlInResponse) return rej('not_in_response', 'minted_url_bound_to_response_json', 'mintedUrl absent from responseJson/Location.')
  if (!allowedBuckets.has(target.bucket)) return rej('bucket_not_in_allowlist', 'in_scope_storage_bucket', `Bucket "${target.bucket}" not in allowedBuckets.`)

  // Anti-reflection over normalized request carrier
  const carrier = normalizeRequestCarrier({ pathAndQuery: ex.pathAndQuery, requestBody: ex.requestBody, requestHeaders: ex.requestHeaders })
  if (carrier.malformedEscape) return rej('malformed_request_carrier', 'clean_request_carrier', `Malformed escape (${carrier.malformedReason}).`)
  if (carrierEchoesSignedUrlNeedles(carrier, [target.signature, trimmedMintedUrl])) {
    return rej('reflected_from_request', 'server_generated_signed_url', 'mintedUrl or signature reflected from request.')
  }

  if (!(mintedMethod === 'PUT' || mintedMethod === 'POST' || target.urlWriteSignal || policyCandidates.length > 0)) {
    return rej('missing_upload_intent', 'upload_method_or_write_signed_headers', `${target.provider} URL lacks upload intent.`)
  }
  if (target.issuedAtMs !== null && target.issuedAtMs > nowMs + MAX_FUTURE_DATE_SKEW_MS) {
    return rej('future_dated', 'non_future_signing_date', `Signing timestamp ${target.issuedAtMs} >5m ahead of nowMs ${nowMs}.`)
  }
  if (target.expiresDeltaSec !== null && target.expiresDeltaSec > MAX_PRESIGN_EXPIRES_SEC) {
    return rej('excessive_expiry', 'expiry_within_7_days', `Expiry ${target.expiresDeltaSec}s exceeds ${MAX_PRESIGN_EXPIRES_SEC}s cap.`)
  }
  if (target.expiresAtMs !== null && target.expiresAtMs <= nowMs) {
    return rej('expired', 'non_expired_signed_url', `${target.authScheme} URL expired at ${target.expiresAtMs} <= ${nowMs}.`)
  }
  if (target.expiresAtMs !== null && target.expiresAtMs - nowMs > MAX_PRESIGN_EXPIRES_SEC * 1000) {
    return rej('excessive_expiry', 'expiry_within_7_days', `${target.authScheme} expiry exceeds 7 days from nowMs.`)
  }

  // Fail-closed unbounded checks across query params, SignedHeaders, mintedHeaders, fields, and POST policies
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    const nk = k.trim().toLowerCase()
    if (isSizeBoundEntry(nk, v, true)) return rej('bounded_query_param', 'unbounded_upload_url', `Query param "${nk}" bounds upload size.`)
  }
  const shaHeaderVal = String(
    lookupFieldCI(ex.mintedHeaders, 'x-amz-content-sha256') ?? queryParamCI(parsedUrl.searchParams, 'x-amz-content-sha256') ?? '',
  ).trim().toUpperCase()
  for (const hdr of target.signedHeaders) {
    if (isSizeBoundEntry(hdr, shaHeaderVal)) return rej('bounded_signed_header', 'unbounded_upload_url', `SignedHeaders binds "${hdr}".`)
  }
  for (const [src, map] of [['minted_headers', ex.mintedHeaders], ['fields', ex.fields]] as const) {
    if (!map || typeof map !== 'object') continue
    for (const [k, v] of Object.entries(map)) {
      const nk = k.trim().toLowerCase()
      if (isSizeBoundEntry(nk, v, true)) {
        return rej(src === 'minted_headers' ? 'bounded_minted_header' : 'bounded_post_field', 'unbounded_upload_url', `Mint ${src} binds "${nk}".`)
      }
    }
  }
  let policyExpiryMs: number | null = null
  for (const candidate of policyCandidates) {
    const doc = parsePolicyDocument(candidate.value)
    if (!doc) return rej('unparseable_policy', 'parseable_post_policy_without_size_bound', `Unparseable policy in ${candidate.source}.`)
    const check = inspectPolicyDocument(doc)
    if (!check.valid) return rej('unparseable_policy', 'valid_post_policy_conditions_and_expiration', `Invalid policy in ${candidate.source}.`)
    if (check.bounded) return rej('bounded_post_policy', 'unbounded_post_policy', `Policy in ${candidate.source} enforces "${check.matchedKey}".`)
    if (check.expiresAtMs !== null && check.expiresAtMs <= nowMs) {
      return rej('expired', 'non_expired_post_policy', `Policy in ${candidate.source} expired at ${check.expiresAtMs}.`)
    }
    if (check.expiresAtMs !== null && check.expiresAtMs - nowMs > MAX_PRESIGN_EXPIRES_SEC * 1000) {
      return rej('excessive_expiry', 'expiry_within_7_days', `Policy in ${candidate.source} exceeds 7 days.`)
    }
    policyExpiryMs = check.expiresAtMs
  }
  if (target.expiresAtMs === null && policyExpiryMs === null) {
    return rej('missing_or_invalid_expiry', 'valid_expiry_timestamp', 'Minted URL lacks a verifiable non-expired timestamp.')
  }

  return Object.freeze({
    confirmed: true, oracleId: 'signed_url_upload_policy',
    reason: `Confirmed unbounded ${target.authScheme} upload URL on ${target.host}/${target.bucket} `
      + `minted for "${persona}" (${exchangeId}) matching ${handler.handlerFile}:${handlerSymbol}.`,
    rejectedBy: null, missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      handlerFile: handler.handlerFile, handlerSymbol, unauthenticatedMint: handler.unauthenticatedMint === true,
      signedExchangeId: exchangeId, status, persona, personaPrivilege: ex.personaPrivilege, provider: target.provider,
      authScheme: target.authScheme, host: target.host, bucket: target.bucket, objectKey: target.objectKey,
      signatureParam: target.signatureParam, expiresAtMs: target.expiresAtMs ?? policyExpiryMs,
      policyInspectedCount: policyCandidates.length,
    }),
  })
}
