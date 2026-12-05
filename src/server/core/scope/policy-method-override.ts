/**
 * Effective HTTP verb resolution: method-override header, query and body carrier detection (R2-H-1).
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import {
  firstNonWsIndex,
  hasDuplicateHeader,
  headerValue,
  lastNonWsIndex,
} from './policy-text-scan.ts'
import {
  scanFormUrlEncodedMethodOverrides,
  scanJsonMethodOverrides,
  scanMultipartMethodOverrides,
} from './policy-override-body-scan.ts'

export function isReadOnlyHttpMethod(method: string, body?: string | null): boolean {
  const upper = method.toUpperCase()
  if (upper === 'GET' || upper === 'HEAD') return true
  if (upper === 'OPTIONS') return body === undefined || body === null || body === ''
  return false
}

// ---------------------------------------------------------------------------
// R2-H-1: Effective HTTP verb & method-override carrier detection
// ---------------------------------------------------------------------------

/** HTTP method-override headers honored by Rails, Laravel, Symfony, Express, Spring, etc. */
export const METHOD_OVERRIDE_HEADERS = new Set([
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
])

const HTTP_METHOD_TOKEN_RE = /^[A-Z][A-Z0-9_-]{0,15}$/
const METHOD_OVERRIDE_PRIORITY: readonly string[] = ['DELETE', 'PUT', 'PATCH', 'POST']
// kovo-cap: physical:OVERRIDE_BODY_SCAN_DOS_GUARD — attacker-controlled body length classified per request.
/** Deterministic body classification window (64 KiB). Bodies above this fail closed as override-risk (`R3-H-1(b)`). */
export const MAX_OVERRIDE_BODY_SCAN_CHARS = 64 * 1024
// kovo-cap: physical:OVERRIDE_BODY_SCAN_DOS_GUARD — linear-scan CPU/memory ceiling per request body.
/** Hard ceiling for linear-time method-override scanning to bound memory/CPU; larger bodies fail closed as unscannable. */
const MAX_OVERRIDE_FULL_SCAN_CHARS = 4 * 1024 * 1024

export interface MethodOverrideDetection {
  /** True whenever any method-override header, query param, or body field is present, or a body exceeded the full-scan ceiling. */
  hasOverride: boolean
  /** R3-H-1(b): True whenever the request body exceeded the 64 KiB deterministic classification window. */
  bodyExceedsScanWindow: boolean
  /** R3-H-1(b): True whenever the request body could not be completely parsed/scanned for override carriers. */
  scanIncomplete: boolean
  /**
   * R3-H-1(b): Single authoritative override-risk flag shared across scope policy, admission,
   * durable leases, and the judge: true if an override carrier was detected, the body exceeded
   * the 64 KiB scan window, or scanning could not complete cleanly.
   */
  hasOverrideRisk: boolean
  /** Effective HTTP verb accounting for override carriers (fails closed toward destructive verbs). */
  effectiveMethod: string
  /** Resolved override verb if an override carrier was present, otherwise `null`. */
  overriddenVerb: string | null
  /** Human-readable list of detected override carrier locations (names only, never secret values). */
  carriers: string[]
}

/**
 * Compute the effective HTTP verb including method-override headers (`X-HTTP-Method-Override`,
 * `X-HTTP-Method`, `X-Method-Override`) and `_method` query/form/JSON/multipart fields (`R2-H-1`).
 *
 * R3-H-1(b) / R4-H-14: Bodies exceeding the 64 KiB classification window ALWAYS fail closed via
 * `bodyExceedsScanWindow` / `hasOverrideRisk`, and override-carrier extraction up to 4 MiB uses
 * strictly O(n) single-pass tokenizers (zero backtracking regexes, zero whole-body allocations).
 */
export function detectMethodOverride(input: {
  method: string
  pathAndQuery?: string
  headers?: Record<string, string | string[] | undefined>
  body?: string | null
}): MethodOverrideDetection {
  const baseMethod = (input.method || 'GET').trim().toUpperCase() || 'GET'
  const carriers: string[] = []
  const candidates: string[] = []
  let bodyExceedsScanWindow = false
  let scanIncomplete = false

  const pushVerb = (raw: string | undefined) => {
    if (!raw) return
    for (const part of raw.split(',')) {
      const token = part.trim().toUpperCase()
      if (token && HTTP_METHOD_TOKEN_RE.test(token)) {
        candidates.push(token)
      }
    }
  }

  // 1. Method-override headers (case-insensitive)
  for (const [key, value] of Object.entries(input.headers ?? {})) {
    const lower = key.toLowerCase()
    if (!METHOD_OVERRIDE_HEADERS.has(lower)) continue
    const raw = Array.isArray(value) ? value.join(',') : (value ?? '')
    if (raw.trim().length > 0) {
      carriers.push(`header:${lower}`)
      pushVerb(raw)
    }
  }

  // 2. `_method` query parameter
  const pathAndQuery = input.pathAndQuery ?? ''
  const qIdx = pathAndQuery.indexOf('?')
  if (qIdx >= 0) {
    const hIdx = pathAndQuery.indexOf('#', qIdx)
    const rawQuery = hIdx >= 0 ? pathAndQuery.slice(qIdx + 1, hIdx) : pathAndQuery.slice(qIdx + 1)
    if (rawQuery) {
      let foundQueryOverride = false
      const params = new URLSearchParams(rawQuery)
      for (const [k, v] of params.entries()) {
        if (k.toLowerCase() === '_method' && v.trim().length > 0) {
          foundQueryOverride = true
          carriers.push('query:_method')
          pushVerb(v)
        }
      }
      if (!foundQueryOverride) {
        const queryFallbackRe = /(?:^|&|%26)(?:_|%5f)method=([^&#\s]{1,32})/gi
        let m: RegExpExecArray | null
        while ((m = queryFallbackRe.exec(rawQuery)) !== null) {
          let val = m[1]!
          try {
            val = decodeURIComponent(val.replaceAll('+', ' '))
          } catch {
            /* keep raw */
          }
          if (val.trim().length > 0) {
            carriers.push('query:_method')
            pushVerb(val)
          }
        }
      }
    }
  }

  // 3. `_method` form-urlencoded, JSON, or multipart body field (strictly O(n) single-pass tokenizers)
  const rawBody = input.body
  const contentEncoding = headerValue(input.headers, 'content-encoding').trim()
  const hasCompressedEncoding = contentEncoding !== '' && !/^identity$/i.test(contentEncoding)
  if (hasCompressedEncoding) {
    scanIncomplete = true
  }

  if (typeof rawBody === 'string' && rawBody.length > 0) {
    bodyExceedsScanWindow = rawBody.length > MAX_OVERRIDE_BODY_SCAN_CHARS

    if (
      hasDuplicateHeader(input.headers, 'content-type') ||
      hasDuplicateHeader(input.headers, 'content-encoding')
    ) {
      scanIncomplete = true
    }

    if (rawBody.length > MAX_OVERRIDE_FULL_SCAN_CHARS) {
      scanIncomplete = true
      carriers.push('body:exceeds_scan_cap')
    } else if (!hasCompressedEncoding) {
      const contentType = headerValue(input.headers, 'content-type').toLowerCase()
      const mediaType = contentType.split(';', 1)[0]!.trim()

      // Form-urlencoded body (explicit content-type or form-like key=value syntax)
      // Note: `/(?:^|&|%26)(?:_|%5f)method=/i` has zero quantifiers and runs strictly in O(n).
      const looksFormLike =
        mediaType === 'application/x-www-form-urlencoded' ||
        contentType.includes('application/x-www-form-urlencoded') ||
        (!contentType.includes('json') && /(?:^|&|%26)(?:_|%5f)method=/i.test(rawBody))
      if (looksFormLike) {
        const formVerbs = scanFormUrlEncodedMethodOverrides(rawBody)
        for (const v of formVerbs) {
          carriers.push('form:_method')
          pushVerb(v)
        }
        if (formVerbs.length === 0 && rawBody.includes('%26')) {
          const formFallbackRe = /(?:^|&|%26)(?:_|%5f)method=([^&#\s]{1,32})/gi
          let m: RegExpExecArray | null
          while ((m = formFallbackRe.exec(rawBody)) !== null) {
            let val = m[1]!
            try {
              val = decodeURIComponent(val.replaceAll('+', ' '))
            } catch {
              /* keep raw */
            }
            if (val.trim().length > 0) {
              carriers.push('form:_method')
              pushVerb(val)
            }
          }
        }
      }

      // JSON object body with `_method` field (full parse within 64 KiB window; O(n) single-pass scan above 64 KiB)
      const firstWs = firstNonWsIndex(rawBody)
      const firstCode = firstWs < rawBody.length ? rawBody.charCodeAt(firstWs) : -1
      const isJsonCandidate =
        firstCode === 0x7b /* '{' */ ||
        mediaType === 'application/json' ||
        /^application\/[a-z0-9.+-]+\+json$/i.test(mediaType)
      if (isJsonCandidate) {
        if (!bodyExceedsScanWindow) {
          const trimmed = rawBody.trim()
          let parsedOk = false
          if (firstCode === 0x7b /* '{' */ || firstCode === 0x5b /* '[' */) {
            try {
              const parsed = JSON.parse(trimmed) as unknown
              parsedOk = true
              if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
                  if (
                    k.toLowerCase() === '_method' &&
                    typeof v === 'string' &&
                    v.trim().length > 0
                  ) {
                    carriers.push('json:_method')
                    pushVerb(v)
                  }
                }
              }
            } catch {
              scanIncomplete = true
            }
          } else {
            try {
              JSON.parse(trimmed)
              parsedOk = true
            } catch {
              scanIncomplete = true
            }
          }
          if (!parsedOk || /_method|\\u005f/i.test(trimmed)) {
            for (const v of scanJsonMethodOverrides(trimmed)) {
              carriers.push('json:_method')
              pushVerb(v)
            }
          }
        } else {
          // Beyond 64 KiB (`bodyExceedsScanWindow = true`, already fail-closed): avoid allocating
          // giant JS object graphs via `JSON.parse`; run strictly O(n) single-pass key extraction.
          const lastWs = lastNonWsIndex(rawBody)
          const lastCode = lastWs >= 0 ? rawBody.charCodeAt(lastWs) : -1
          if (
            (firstCode === 0x7b && lastCode !== 0x7d) ||
            (firstCode === 0x5b && lastCode !== 0x5d)
          ) {
            scanIncomplete = true
          }
          for (const v of scanJsonMethodOverrides(rawBody)) {
            carriers.push('json:_method')
            pushVerb(v)
          }
        }
      }

      // Multipart form-data field named `_method` (strictly O(n) single-pass CRLF/header tokenizer)
      const isMultipartContentType = /^multipart\//i.test(mediaType)
      if (isMultipartContentType && !/\bboundary\s*=\s*\S+/i.test(contentType)) {
        scanIncomplete = true
      }
      const mpScan = scanMultipartMethodOverrides(rawBody)
      if (mpScan.found) {
        carriers.push('multipart:_method')
        for (const v of mpScan.verbs) {
          pushVerb(v)
        }
      }
    }
  }

  const hasOverride = carriers.length > 0
  const hasOverrideRisk = hasOverride || bodyExceedsScanWindow || scanIncomplete

  if (!hasOverride) {
    return {
      hasOverride: false,
      bodyExceedsScanWindow,
      scanIncomplete,
      hasOverrideRisk,
      effectiveMethod: baseMethod,
      overriddenVerb: null,
      carriers: [],
    }
  }

  let chosen: string | null = null
  for (const preferred of METHOD_OVERRIDE_PRIORITY) {
    if (candidates.includes(preferred)) {
      chosen = preferred
      break
    }
  }
  chosen ??= candidates[0] ?? null

  return {
    hasOverride: true,
    bodyExceedsScanWindow,
    scanIncomplete,
    hasOverrideRisk,
    effectiveMethod: chosen ?? baseMethod,
    overriddenVerb: chosen,
    carriers: [...new Set(carriers)],
  }
}
