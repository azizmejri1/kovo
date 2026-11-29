/**
 * Pure R3-05 confirmation-kernel exchange-level helpers for the `signed_url_mint` oracle (W4-A3):
 * signed-URL extraction from host-recorded exchanges, request-plane redaction checks, canonical
 * origin/route/body keys, persona handle normalization and nested-prefix injection detection.
 * Moved verbatim out of the demoted I/O shell `src/server/verify/script/verify-support.ts`.
 */
import type { NormalizedRequestCarrier } from '../../proof-kernel/reflection.ts'
import {
  HTTPS_URL_CANDIDATE_RE,
  REDACTED_PLACEHOLDER_RE,
  WRITE_URL_FIELD_RE,
  parseSignedCloudUrl,
  type ParsedSignedCloudUrl,
  type SignedCloudUrlExtraction,
  type SignedUrlMintExchange,
} from './signed-url-parse.ts'

export function extractSignedCloudUrls(exchange: SignedUrlMintExchange): {
  urls: ParsedSignedCloudUrl[]
  hasWriteEnvelopeHint: boolean
  writeHintReason: string | null
} {
  const candidates: string[] = []
  const seen = new Set<string>()
  let hasWriteEnvelopeHint = false
  let writeHintReason: string | null = null

  const pushCandidate = (value: string) => {
    const trimmed = value.trim()
    if (!trimmed || seen.has(trimmed) || candidates.length >= 24) return
    seen.add(trimmed)
    candidates.push(trimmed)
  }

  for (const [k, v] of Object.entries(exchange.responseHeaders ?? {})) {
    if (k.toLowerCase() === 'location' && typeof v === 'string') pushCandidate(v)
  }

  let parsedJson: unknown = exchange.responseJson
  if (parsedJson === undefined && typeof exchange.responseBody === 'string' && exchange.responseBody.trim()) {
    try { parsedJson = JSON.parse(exchange.responseBody) } catch { parsedJson = undefined }
  }
  const visitJson = (val: unknown, depth: number): void => {
    if (depth > 6 || val === null || val === undefined) return
    if (typeof val === 'string') {
      if (val.includes('https://')) {
        for (const match of val.matchAll(HTTPS_URL_CANDIDATE_RE)) pushCandidate(match[0])
      }
      return
    }
    if (Array.isArray(val)) {
      for (const item of val.slice(0, 32)) visitJson(item, depth + 1)
      return
    }
    if (typeof val === 'object') {
      for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
        const lk = k.toLowerCase()
        if (typeof child === 'string') {
          if (/^(?:method|http_?method|verb)$/i.test(lk) && /^(?:PUT|POST)$/i.test(child.trim())) {
            hasWriteEnvelopeHint = true
            writeHintReason = `response_method:${child.trim().toUpperCase()}`
          } else if (/(?:upload|put|write)_?url/i.test(lk) && child.includes('https://')) {
            hasWriteEnvelopeHint = true
            writeHintReason = `response_field:${k}`
          } else if (WRITE_URL_FIELD_RE.test(lk) && child.includes('https://')) {
            pushCandidate(child)
          }
          if (child.includes('https://')) {
            for (const match of child.matchAll(HTTPS_URL_CANDIDATE_RE)) pushCandidate(match[0])
          }
        } else if (lk === 'fields' && child && typeof child === 'object' && !Array.isArray(child)) {
          // S3 presigned POST policy envelope
          const fObj = child as Record<string, unknown>
          if (
            Object.hasOwn(fObj, 'Policy')
            || Object.hasOwn(fObj, 'policy')
            || Object.hasOwn(fObj, 'X-Amz-Signature')
            || Object.hasOwn(fObj, 'x-amz-signature')
          ) {
            hasWriteEnvelopeHint = true
            writeHintReason = 's3_presigned_post_fields'
          }
          visitJson(child, depth + 1)
        } else {
          visitJson(child, depth + 1)
        }
      }
    }
  }
  if (parsedJson !== undefined) visitJson(parsedJson, 0)
  if (typeof exchange.responseBody === 'string' && exchange.responseBody.includes('https://')) {
    for (const match of exchange.responseBody.matchAll(HTTPS_URL_CANDIDATE_RE)) pushCandidate(match[0])
  }

  const urls: ParsedSignedCloudUrl[] = []
  const seenUrls = new Set<string>()
  for (const raw of candidates) {
    const parsed = parseSignedCloudUrl(raw)
    if (parsed && !seenUrls.has(parsed.rawUrl)) {
      seenUrls.add(parsed.rawUrl)
      urls.push(parsed)
    }
  }
  return { urls, hasWriteEnvelopeHint, writeHintReason }
}

export function requestCarrierText(exchange: SignedUrlMintExchange): string {
  const headerVals = Object.entries(exchange.requestHeaders ?? {})
    .map(([k, v]) => `${k}:${v}`)
    .join('\n')
  const bodyText = typeof exchange.requestBody === 'string'
    ? exchange.requestBody
    : exchange.requestJson !== undefined
      ? (typeof exchange.requestJson === 'string' ? exchange.requestJson : JSON.stringify(exchange.requestJson))
      : ''
  return `${exchange.pathAndQuery}\n${headerVals}\n${bodyText}`
}

export function normalizeOriginKey(origin: string): string {
  if (typeof origin !== 'string') return ''
  const trimmed = origin.trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    if (parsed.username || parsed.password) return ''
    if (!parsed.origin || parsed.origin === 'null') return ''
    return parsed.origin.toLowerCase()
  } catch {
    return ''
  }
}

export function canonicalRoutePath(pathAndQuery: string): string {
  return pathAndQuery.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase() || '/'
}

export function containsRedactedRequestPlane(exchange: SignedUrlMintExchange): boolean {
  return REDACTED_PLACEHOLDER_RE.test(requestCarrierText(exchange))
}

export function stableCanonicalJson(value: unknown, depth = 0): string {
  if (depth > 8) return 'null'
  if (value === undefined) return 'null'
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(v => stableCanonicalJson(v, depth + 1)).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableCanonicalJson(v, depth + 1)}`).join(',')}}`
}

export function canonicalExchangeBody(exchange: SignedUrlMintExchange): string {
  if (exchange.requestJson !== undefined) {
    if (typeof exchange.requestJson === 'string') {
      const trimmed = exchange.requestJson.trim()
      if (!trimmed) return ''
      try { return stableCanonicalJson(JSON.parse(trimmed)) } catch { return trimmed }
    }
    return stableCanonicalJson(exchange.requestJson)
  }
  if (typeof exchange.requestBody === 'string') {
    const trimmed = exchange.requestBody.trim()
    if (!trimmed) return ''
    try { return stableCanonicalJson(JSON.parse(trimmed)) } catch { return trimmed }
  }
  return ''
}

export function normalizedPersonaHandle(value: string | null | undefined): string | null {
  const trimmed = (value ?? '').trim().toLowerCase()
  if (!trimmed || /^(?:anonymous|anon|unauthenticated|none)$/.test(trimmed)) return null
  return trimmed
}

export function isUnauthenticatedExchange(exchange: SignedUrlMintExchange): boolean {
  if (normalizedPersonaHandle(exchange.actorHandle)) return false
  if (exchange.consumedCapabilityId) return false
  if (exchange.consumedCapabilities && exchange.consumedCapabilities.length > 0) return false
  const wp = exchange.wireCredentialProvenance
  if (wp && (
    wp.authenticated === true
    || Boolean(normalizedPersonaHandle(wp.personaHandle))
    || wp.sources.some(s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed')
    || wp.source === 'persona_and_jar'
    || wp.vaultHeaderNames.length > 0
    || wp.vaultCookieNames.length > 0
    || wp.jarCookieNames.length > 0
  )) {
    return false
  }
  for (const [k, v] of Object.entries(exchange.requestHeaders ?? {})) {
    const lk = k.toLowerCase()
    if ((lk === 'authorization' || lk === 'cookie' || lk === 'proxy-authorization') && v.trim().length > 0) {
      return false
    }
  }
  return true
}

export function hasPathInjectionIntoNestedDir(
  control: ParsedSignedCloudUrl,
  probe: ParsedSignedCloudUrl,
  prbCarrier: NormalizedRequestCarrier,
): boolean {
  if (prbCarrier.malformedEscape) return false
  if (probe.normalizedParentDir === control.normalizedParentDir) return false
  const probeSegs = probe.normalizedParentDir.split('/').filter(Boolean)
  const ctlSegs = control.normalizedParentDir.split('/').filter(Boolean)
  const extraSegs = probeSegs.slice(ctlSegs.length).filter(seg => seg !== '<dynamic>' && seg.length >= 2)
  if (extraSegs.length === 0) return false
  const decodedAll = [...prbCarrier.inputComponents, ...prbCarrier.comparables].join('\n').toLowerCase()
  const hasSep = decodedAll.includes('/') || decodedAll.includes('..') || decodedAll.includes('\\')
  return hasSep && extraSegs.some(seg => decodedAll.includes(seg))
}
