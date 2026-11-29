/**
 * Pure R3-05 confirmation-kernel `signed_url_mint` oracle types and signed cloud-storage URL parsing (W4-A3).
 *
 * Moved verbatim out of the demoted I/O shell `src/server/verify/script/verify-support.ts`; consumed by
 * `signed-url-exchange.ts`, `signed-url-traversal.ts` and the oracle entry `signed-url-mint.ts`.
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import type { NormalizedRequestCarrier } from '../../proof-kernel/reflection.ts'

export type SignedCloudStorageProvider = 'gcs' | 'aws_s3' | 'azure_blob' | 'cloudflare_r2'
export type SignedUrlMintVariant = 'key_traversal' | 'unauth_write_mint'

export interface ParsedSignedCloudUrl {
  readonly rawUrl: string
  readonly provider: SignedCloudStorageProvider
  readonly host: string
  readonly bucket: string
  readonly canonicalPathname: string
  readonly objectKey: string
  readonly parentDir: string
  readonly normalizedParentDir: string
  readonly signatureParam: string
  readonly signature: string
  readonly algorithm: string | null
  readonly writeCapable: boolean
  readonly writeReason: string | null
}

export interface SignedUrlMintExchange {
  readonly exchangeId?: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly actorHandle?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null
  readonly requestJson?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly wireCredentialProvenance?: SignedUrlWireProvenance | null
  readonly consumedCapabilityId?: string | null
  readonly consumedCapabilities?: readonly string[]
}

export interface SignedUrlMintAssessment {
  readonly confirmed: boolean
  readonly variant: SignedUrlMintVariant | null
  readonly provider: SignedCloudStorageProvider | null
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: string[]
  readonly evidence: Record<string, unknown>
}

const GCS_STORAGE_HOST_RE = /^(?:storage\.googleapis\.com|storage\.cloud\.google\.com|[a-z0-9][a-z0-9._-]{1,62}\.storage\.googleapis\.com)$/i
const AWS_S3_HOST_RE = /^(?:[a-z0-9][a-z0-9.-]*\.)?s3(?:[.-](?:accelerate|dualstack|[a-z0-9-]+))?\.amazonaws\.com$/i
const AZURE_BLOB_HOST_RE = /^[a-z0-9][a-z0-9-]{1,62}\.blob\.core\.windows\.net$/i
const CLOUDFLARE_R2_HOST_RE = /^[a-z0-9][a-z0-9.-]*\.r2\.cloudflarestorage\.com$/i
export const SIGNATURE_TOKEN_RE = /^[A-Za-z0-9+/_=-]{32,1024}$/
export const HTTPS_URL_CANDIDATE_RE = /https:\/\/[^\s"'<>\\`]{16,4096}/gi
export const DYNAMIC_PATH_SEG_RE = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[0-9]{6,}|[A-Za-z0-9_-]{24,})$/i
export const WRITE_URL_FIELD_RE = /(?:upload|put|write|signed|presigned).*url|url/i
export const WRITE_ROUTE_HINT_RE = /(?:upload|presign|signed[-_]?url|put[-_]?url|create[-_]?upload|generate[-_]?upload)/i
export const REDACTED_PLACEHOLDER_RE = /\[redacted(?::[^\]]{0,160})?\]/i

export function shannonEntropy(value: string): number {
  if (!value) return 0
  const counts = new Map<string, number>()
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!
    counts.set(ch, (counts.get(ch) ?? 0) + 1)
  }
  let entropy = 0
  for (const count of counts.values()) {
    const p = count / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

export function isHighEntropySignature(raw: string | null | undefined): boolean {
  if (!raw) return false
  let decoded = raw.trim()
  try { decoded = decodeURIComponent(decoded) } catch { /* keep trimmed */ }
  if (decoded.length < 32 || !SIGNATURE_TOKEN_RE.test(decoded)) return false
  const distinct = new Set(decoded).size
  if (distinct < 8) return false
  return shannonEntropy(decoded) >= 2.5
}

export function queryParamCI(params: URLSearchParams, name: string): string | null {
  const lower = name.toLowerCase()
  for (const [k, v] of params.entries()) {
    if (k.toLowerCase() === lower && v.trim().length > 0) return v.trim()
  }
  return null
}

export function classifyCloudStorageHost(hostname: string): SignedCloudStorageProvider | null {
  const host = hostname.toLowerCase()
  if (GCS_STORAGE_HOST_RE.test(host)) return 'gcs'
  if (AWS_S3_HOST_RE.test(host)) return 'aws_s3'
  if (AZURE_BLOB_HOST_RE.test(host)) return 'azure_blob'
  if (CLOUDFLARE_R2_HOST_RE.test(host)) return 'cloudflare_r2'
  return null
}

export function canonicalizeStoragePathname(rawPathname: string): string {
  // Decode percent-encoded dot / slash sequences so `%2e%2e` or `%2f` traversal resolves canonically.
  let decoded = rawPathname
  try {
    decoded = rawPathname
      .replace(/%2e/gi, '.')
      .replace(/%2f/gi, '/')
      .replace(/%5c/gi, '/')
      .replace(/\\/g, '/')
  } catch { /* keep raw */ }
  const segments: string[] = []
  for (const rawSeg of decoded.split('/')) {
    if (!rawSeg || rawSeg === '.') continue
    if (rawSeg === '..') {
      segments.pop()
      continue
    }
    segments.push(rawSeg)
  }
  return `/${segments.join('/')}`
}

export function extractBucketAndKey(
  provider: SignedCloudStorageProvider,
  host: string,
  canonicalPathname: string,
): { bucket: string; objectKey: string; parentDir: string; normalizedParentDir: string } {
  const parts = canonicalPathname.split('/').filter(Boolean)
  let bucket = ''
  let keyParts: string[] = []
  if (provider === 'gcs') {
    const virtualMatch = /^([a-z0-9][a-z0-9._-]{1,62})\.storage\.googleapis\.com$/i.exec(host)
    if (virtualMatch) {
      bucket = virtualMatch[1]!.toLowerCase()
      keyParts = parts
    } else {
      bucket = (parts[0] ?? '').toLowerCase()
      keyParts = parts.slice(1)
    }
  } else if (provider === 'aws_s3') {
    const virtualMatch = /^([a-z0-9][a-z0-9.-]*?)\.s3(?:[.-](?:accelerate|dualstack|[a-z0-9-]+))?\.amazonaws\.com$/i.exec(host)
    if (virtualMatch) {
      bucket = virtualMatch[1]!.toLowerCase()
      keyParts = parts
    } else {
      bucket = (parts[0] ?? '').toLowerCase()
      keyParts = parts.slice(1)
    }
  } else if (provider === 'azure_blob') {
    const acct = host.split('.')[0]?.toLowerCase() ?? ''
    const container = (parts[0] ?? '').toLowerCase()
    bucket = container ? `${acct}/${container}` : acct
    keyParts = parts.slice(1)
  } else {
    bucket = (parts[0] ?? '').toLowerCase()
    keyParts = parts.slice(1)
  }

  const dirParts = parts.length > 1 ? parts.slice(0, -1) : []
  const parentDir = dirParts.length > 0 ? `/${dirParts.join('/')}/` : '/'
  const normDirParts = dirParts.map((seg, idx) => {
    if (idx === 0 && bucket && seg.toLowerCase() === bucket) return seg.toLowerCase()
    const isDynamic = DYNAMIC_PATH_SEG_RE.test(seg) && (/\d/.test(seg) || seg.length >= 24)
    return isDynamic ? '<dynamic>' : seg.toLowerCase()
  })
  const normalizedParentDir = normDirParts.length > 0 ? `/${normDirParts.join('/')}/` : '/'
  return {
    bucket,
    objectKey: keyParts.join('/'),
    parentDir,
    normalizedParentDir,
  }
}

export function parseSignedCloudUrl(rawUrl: string): ParsedSignedCloudUrl | null {
  const trimmed = rawUrl.trim().replace(/[),.;]+$/, '')
  if (!trimmed.toLowerCase().startsWith('https://')) return null
  let parsed: URL
  try { parsed = new URL(trimmed) } catch { return null }
  if (parsed.protocol !== 'https:') return null
  if (parsed.username || parsed.password || parsed.port) return null
  const host = parsed.hostname.toLowerCase()
  const provider = classifyCloudStorageHost(host)
  if (!provider) return null

  const sp = parsed.searchParams
  let signatureParam = ''
  let signature = ''
  let algorithm: string | null = null
  let writeCapable = false
  let writeReason: string | null = null

  if (provider === 'gcs') {
    const v4Sig = queryParamCI(sp, 'X-Goog-Signature')
    const v4Alg = queryParamCI(sp, 'X-Goog-Algorithm')
    const v2Sig = queryParamCI(sp, 'Signature')
    const v2Id = queryParamCI(sp, 'GoogleAccessId')
    const v2Exp = queryParamCI(sp, 'Expires')
    if (v4Sig && v4Alg) {
      signatureParam = 'X-Goog-Signature'
      signature = v4Sig
      algorithm = v4Alg
      const signedHeaders = (queryParamCI(sp, 'X-Goog-SignedHeaders') ?? '').toLowerCase()
      if (signedHeaders.includes('content-type') || signedHeaders.includes('x-goog-') || queryParamCI(sp, 'uploadType') || queryParamCI(sp, 'x-goog-resumable')) {
        writeCapable = true
        writeReason = 'gcs_signed_write_headers'
      }
    } else if (v2Sig && v2Id && v2Exp) {
      signatureParam = 'Signature'
      signature = v2Sig
      algorithm = 'GOOG2-RSA-SHA256'
    } else {
      return null
    }
  } else if (provider === 'aws_s3' || provider === 'cloudflare_r2') {
    const v4Sig = queryParamCI(sp, 'X-Amz-Signature')
    const v4Alg = queryParamCI(sp, 'X-Amz-Algorithm')
    const v2Sig = queryParamCI(sp, 'Signature')
    const v2Key = queryParamCI(sp, 'AWSAccessKeyId')
    const v2Exp = queryParamCI(sp, 'Expires')
    if (v4Sig && v4Alg) {
      signatureParam = 'X-Amz-Signature'
      signature = v4Sig
      algorithm = v4Alg
      const signedHeaders = (queryParamCI(sp, 'X-Amz-SignedHeaders') ?? '').toLowerCase()
      if (signedHeaders.includes('content-type') || signedHeaders.includes('x-amz-') || queryParamCI(sp, 'uploadId') || queryParamCI(sp, 'partNumber') || queryParamCI(sp, 'x-amz-acl')) {
        writeCapable = true
        writeReason = 's3_signed_write_headers'
      }
    } else if (v2Sig && v2Key && v2Exp) {
      signatureParam = 'Signature'
      signature = v2Sig
      algorithm = 'AWS2-HMAC-SHA1'
    } else {
      return null
    }
  } else {
    // Azure Blob SAS strictly requires `sig`, `se`, and write/create permission in `sp`.
    const sig = queryParamCI(sp, 'sig')
    const se = queryParamCI(sp, 'se')
    const perms = queryParamCI(sp, 'sp')
    if (!sig || !se || !perms || !/[wc]/i.test(perms)) return null
    signatureParam = 'sig'
    signature = sig
    algorithm = 'AZURE-SAS'
    writeCapable = true
    writeReason = `azure_sas_sp:${perms}`
  }

  if (!isHighEntropySignature(signature)) return null
  const canonicalPathname = canonicalizeStoragePathname(parsed.pathname)
  const { bucket, objectKey, parentDir, normalizedParentDir } = extractBucketAndKey(provider, host, canonicalPathname)
  if (!bucket || !objectKey) return null

  return {
    rawUrl: trimmed,
    provider,
    host,
    bucket,
    canonicalPathname,
    objectKey,
    parentDir,
    normalizedParentDir,
    signatureParam,
    signature,
    algorithm,
    writeCapable,
    writeReason,
  }
}

/** Structural, non-secret subset of the broker wire credential provenance read by the signed-URL oracle. */
export interface SignedUrlWireProvenance {
  readonly authenticated: boolean
  /** Primary auth source summary for the final hop (e.g. `persona_and_jar`). */
  readonly source: string
  /** Distinct contributing credential sources on the wire. */
  readonly sources: readonly string[]
  readonly personaHandle: string | null
  readonly session: string | null
  /** Names only (never values) of Persona Vault / Session Jar contributed headers and cookies. */
  readonly vaultHeaderNames: readonly string[]
  readonly vaultCookieNames: readonly string[]
  readonly jarCookieNames: readonly string[]
}

/** Assessment-local fail-closed rejection builder shared by the signed-URL variant evaluators. */
export type SignedUrlMintFail = (
  rejectedBy: string,
  missingEvidence: string[],
  reason: string,
  extra?: Record<string, unknown>,
) => SignedUrlMintAssessment

/** Signed cloud URLs extracted from one exchange (plus write-envelope hints). */
export interface SignedCloudUrlExtraction {
  urls: ParsedSignedCloudUrl[]
  hasWriteEnvelopeHint: boolean
  writeHintReason: string | null
}

/**
 * Gate-checked control/probe view (same origin, method and route; 2xx probe with at least one
 * non-echoed server-generated signed URL) shared by the `assessSignedUrlMintDifferential` variants.
 */
export interface SignedUrlMintContext {
  readonly input: { readonly controlSessionId?: string | null; readonly probeSessionId?: string | null }
  readonly control: SignedUrlMintExchange
  readonly probe: SignedUrlMintExchange
  readonly ablation: SignedUrlMintExchange | null | undefined
  readonly fail: SignedUrlMintFail
  readonly ctlCarrier: NormalizedRequestCarrier
  readonly prbCarrier: NormalizedRequestCarrier
  readonly ablCarrier: NormalizedRequestCarrier | null
  readonly ctlStatus: number | null
  readonly prbStatus: number | null
  readonly prbMethod: string
  readonly prbRoute: string
  readonly probeExtracted: SignedCloudUrlExtraction
  readonly nonEchoedProbeUrls: ParsedSignedCloudUrl[]
}
