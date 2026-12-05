/**
 * Linear-time body scanners (form, JSON, multipart) that surface method-override verbs smuggled in request bodies.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import {
  equalsAsciiIgnoreCase,
  isAsciiHws,
  isAsciiWs,
  matchAsciiIgnoreCase,
  skipHws,
  trimEndHws,
} from './policy-text-scan.ts'

/**
 * Single-pass O(n) `&`-delimited form-urlencoded `_method` scanner (`R4-H-14`).
 * Avoids allocating huge `URLSearchParams` entry arrays on multi-megabyte bodies while
 * matching plain (`_method=...`) and percent-encoded (`%5fmethod=...`) keys identically.
 */
export function scanFormUrlEncodedMethodOverrides(body: string): string[] {
  const verbs: string[] = []
  const len = body.length
  let pos = 0

  while (pos < len) {
    const amp = body.indexOf('&', pos)
    const segEnd = amp === -1 ? len : amp
    const eq = body.indexOf('=', pos)
    if (eq !== -1 && eq < segEnd) {
      const keyLen = eq - pos
      if (keyLen >= 7 && keyLen <= 32) {
        let isMethodKey = keyLen === 7 && matchAsciiIgnoreCase(body, pos, eq, '_method')
        if (!isMethodKey) {
          const rawKey = body.slice(pos, eq)
          let decodedKey = rawKey
          try {
            decodedKey = decodeURIComponent(rawKey.replaceAll('+', ' '))
          } catch {
            /* keep raw */
          }
          isMethodKey = decodedKey.trim().toLowerCase() === '_method'
        }
        if (isMethodKey) {
          const valEnd = Math.min(segEnd, eq + 1 + 64)
          const rawVal = body.slice(eq + 1, valEnd)
          let decodedVal = rawVal
          try {
            decodedVal = decodeURIComponent(rawVal.replaceAll('+', ' '))
          } catch {
            /* keep raw */
          }
          if (decodedVal.trim().length > 0) {
            verbs.push(decodedVal)
          }
        }
      }
    }
    pos = amp === -1 ? len : amp + 1
  }

  return verbs
}

/**
 * Strictly O(n) single-pass JSON `"_method"` / `"\u005fmethod"` scanner (`R4-H-14`).
 * Cursor advances monotonically with zero backtracking and zero whole-body object allocation.
 */
export function scanJsonMethodOverrides(text: string): string[] {
  const verbs: string[] = []
  const len = text.length
  let pos = 0

  while (pos < len) {
    const q = text.indexOf('"', pos)
    if (q === -1 || q + 9 >= len) break
    // Skip escaped quotes inside string literals
    if (q > 0 && text.charCodeAt(q - 1) === 0x5c /* '\\' */) {
      pos = q + 1
      continue
    }
    const nextCh = text.charCodeAt(q + 1)
    let afterKey = -1
    if (nextCh === 0x5f /* '_' */ && matchAsciiIgnoreCase(text, q + 1, len, '_method"')) {
      afterKey = q + 9
    } else if (
      nextCh === 0x5c /* '\\' */ &&
      matchAsciiIgnoreCase(text, q + 1, len, '\\u005fmethod"')
    ) {
      afterKey = q + 14
    }
    if (afterKey === -1) {
      pos = q + 1
      continue
    }

    let cur = afterKey
    while (cur < len && isAsciiWs(text.charCodeAt(cur))) cur += 1
    if (cur >= len || text.charCodeAt(cur) !== 0x3a /* ':' */) {
      pos = cur
      continue
    }
    cur += 1
    while (cur < len && isAsciiWs(text.charCodeAt(cur))) cur += 1
    if (cur >= len || text.charCodeAt(cur) !== 0x22 /* '"' */) {
      pos = cur
      continue
    }
    const valStart = cur + 1
    const valLimit = Math.min(len, valStart + 64)
    let valEnd = valStart
    let closed = false
    while (valEnd < valLimit) {
      const c = text.charCodeAt(valEnd)
      if (c === 0x22 /* '"' */) {
        closed = true
        break
      }
      if (c === 0x5c /* '\\' */ || c === 0x0a || c === 0x0d) break
      valEnd += 1
    }
    if (closed && valEnd > valStart) {
      const val = text.slice(valStart, valEnd).trim()
      if (val.length > 0) verbs.push(val)
      pos = valEnd + 1
    } else {
      pos = valEnd
    }
  }

  return verbs
}

/**
 * Single-pass O(end - start) scan of semicolon-delimited `Content-Disposition` parameters
 * looking for `name="_method"` / `name=_method` / `name='_method'` (case-insensitive).
 */
function paramsContainMethodName(body: string, start: number, end: number): boolean {
  let cur = start
  while (cur < end) {
    const nextSemi = body.indexOf(';', cur)
    const segEnd = nextSemi === -1 || nextSemi > end ? end : nextSemi
    let p = skipHws(body, cur, segEnd)
    if (matchAsciiIgnoreCase(body, p, segEnd, 'name')) {
      p = skipHws(body, p + 4, segEnd)
      if (p < segEnd && body.charCodeAt(p) === 0x3d /* '=' */) {
        p = skipHws(body, p + 1, segEnd)
        const vEnd = trimEndHws(body, p, segEnd)
        if (p < vEnd) {
          const first = body.charCodeAt(p)
          if (first === 0x22 /* '"' */ || first === 0x27 /* "'" */) {
            p += 1
            if (
              matchAsciiIgnoreCase(body, p, vEnd, '_method') &&
              (p + 7 === vEnd || body.charCodeAt(p + 7) === first)
            ) {
              return true
            }
          } else if (
            matchAsciiIgnoreCase(body, p, vEnd, '_method') &&
            (p + 7 === vEnd || isAsciiHws(body.charCodeAt(p + 7)))
          ) {
            return true
          }
        }
      }
    }
    cur = nextSemi === -1 || nextSemi >= end ? end : nextSemi + 1
  }
  return false
}

/**
 * Strictly O(n) single-pass CRLF/LF multipart `Content-Disposition` tokenizer (`R4-H-14`).
 *
 * Replaces the quadratic `[^\r\n]*\bname` regex so even adversarial 2 MiB single-line bodies
 * with repeated disposition prefixes finish in a few milliseconds with zero backtracking and
 * zero whole-body string lowercasing.
 */
export function scanMultipartMethodOverrides(body: string): { found: boolean; verbs: string[] } {
  let found = false
  const verbs: string[] = []
  const len = body.length
  let pos = 0

  while (pos < len) {
    const lineStart = pos
    const lfIdx = body.indexOf('\n', pos)
    const lineEnd = lfIdx === -1 ? len : lfIdx
    const contentEnd =
      lineEnd > lineStart && body.charCodeAt(lineEnd - 1) === 0x0d ? lineEnd - 1 : lineEnd
    pos = lfIdx === -1 ? len : lfIdx + 1

    const hStart = skipHws(body, lineStart, contentEnd)
    if (hStart >= contentEnd) continue
    const firstCh = body.charCodeAt(hStart)
    if (firstCh !== 0x63 /* 'c' */ && firstCh !== 0x43 /* 'C' */) continue
    if (!matchAsciiIgnoreCase(body, hStart, contentEnd, 'content-disposition')) continue

    const afterName = skipHws(body, hStart + 19, contentEnd)
    if (afterName >= contentEnd || body.charCodeAt(afterName) !== 0x3a /* ':' */) continue

    const valStart = skipHws(body, afterName + 1, contentEnd)
    const firstSemi = body.indexOf(';', valStart)
    const typeEnd = trimEndHws(
      body,
      valStart,
      firstSemi === -1 || firstSemi > contentEnd ? contentEnd : firstSemi,
    )
    const isFormData = equalsAsciiIgnoreCase(body, valStart, typeEnd, 'form-data')
    let matchedMethod =
      isFormData &&
      firstSemi !== -1 &&
      firstSemi < contentEnd &&
      paramsContainMethodName(body, firstSemi + 1, contentEnd)

    // Consume RFC 5322 obs-fold continuation lines (leading SP/HTAB with non-empty content) monotonically.
    while (pos < len) {
      if (!isAsciiHws(body.charCodeAt(pos))) break
      const foldStart = pos
      const foldLf = body.indexOf('\n', pos)
      const foldEnd = foldLf === -1 ? len : foldLf
      const foldContentEnd =
        foldEnd > foldStart && body.charCodeAt(foldEnd - 1) === 0x0d ? foldEnd - 1 : foldEnd
      if (skipHws(body, foldStart, foldContentEnd) >= foldContentEnd) break
      pos = foldLf === -1 ? len : foldLf + 1
      if (isFormData && !matchedMethod) {
        matchedMethod = paramsContainMethodName(body, foldStart, foldContentEnd)
      }
    }

    if (!matchedMethod) continue
    found = true

    // Advance monotonically through remaining headers of this MIME part until the blank line separator.
    let reachedBlankLine = false
    for (let hdrLines = 0; hdrLines < 32 && pos < len; hdrLines += 1) {
      const peekStart = pos
      const peekLf = body.indexOf('\n', pos)
      const peekEnd = peekLf === -1 ? len : peekLf
      const peekContentEnd =
        peekEnd > peekStart && body.charCodeAt(peekEnd - 1) === 0x0d ? peekEnd - 1 : peekEnd
      if (peekContentEnd === peekStart) {
        pos = peekLf === -1 ? len : peekLf + 1
        reachedBlankLine = true
        break
      }
      if (
        (peekContentEnd - peekStart >= 2 &&
          body.charCodeAt(peekStart) === 0x2d /* '-' */ &&
          body.charCodeAt(peekStart + 1) === 0x2d) /* '-' */ ||
        matchAsciiIgnoreCase(
          body,
          skipHws(body, peekStart, peekContentEnd),
          peekContentEnd,
          'content-disposition',
        )
      ) {
        break
      }
      pos = peekLf === -1 ? len : peekLf + 1
    }

    if (reachedBlankLine && pos < len) {
      let vPos = pos
      const wsLimit = Math.min(len, vPos + 64)
      while (vPos < wsLimit && isAsciiWs(body.charCodeAt(vPos))) vPos += 1
      const tokStart = vPos
      const tokLimit = Math.min(len, tokStart + 16)
      while (vPos < tokLimit) {
        const c = body.charCodeAt(vPos)
        const isTokenChar =
          (c >= 0x41 && c <= 0x5a) ||
          (c >= 0x61 && c <= 0x7a) ||
          (c >= 0x30 && c <= 0x39) ||
          c === 0x5f ||
          c === 0x2d
        if (!isTokenChar) break
        vPos += 1
      }
      if (vPos > tokStart) {
        verbs.push(body.slice(tokStart, vPos))
      }
    }
  }

  return { found, verbs }
}
