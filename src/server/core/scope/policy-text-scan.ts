/**
 * Allocation-free ASCII scanning and header lookup primitives shared by the scope-policy body/header classifiers.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */

export function isAsciiHws(code: number): boolean {
  return code === 0x20 /* ' ' */ || code === 0x09 /* '\t' */
}

export function isAsciiWs(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d
}

export function skipHws(text: string, start: number, end: number): number {
  let i = start
  while (i < end && isAsciiHws(text.charCodeAt(i))) i += 1
  return i
}

export function trimEndHws(text: string, start: number, end: number): number {
  let i = end
  while (i > start && isAsciiHws(text.charCodeAt(i - 1))) i -= 1
  return i
}

export function firstNonWsIndex(text: string): number {
  let i = 0
  const n = text.length
  while (i < n && isAsciiWs(text.charCodeAt(i))) i += 1
  return i
}

export function lastNonWsIndex(text: string): number {
  let i = text.length - 1
  while (i >= 0 && isAsciiWs(text.charCodeAt(i))) i -= 1
  return i
}

/** Zero-allocation ASCII case-insensitive prefix match within `[offset, end)`. */
export function matchAsciiIgnoreCase(
  text: string,
  offset: number,
  end: number,
  lowerNeedle: string,
): boolean {
  const nLen = lowerNeedle.length
  if (offset + nLen > end) return false
  for (let k = 0; k < nLen; k += 1) {
    let c = text.charCodeAt(offset + k)
    if (c >= 0x41 && c <= 0x5a) c += 0x20
    if (c !== lowerNeedle.charCodeAt(k)) return false
  }
  return true
}

/** Zero-allocation ASCII case-insensitive exact match on `[start, end)`. */
export function equalsAsciiIgnoreCase(
  text: string,
  start: number,
  end: number,
  lowerNeedle: string,
): boolean {
  return end - start === lowerNeedle.length && matchAsciiIgnoreCase(text, start, end, lowerNeedle)
}

/** Zero-allocation linear JSON/GraphQL number scanner (replaces `.exec(text.slice(i))`). */
export function scanJsonNumberEnd(text: string, start: number): number {
  const n = text.length
  let i = start
  if (i < n && text.charCodeAt(i) === 0x2d /* '-' */) i += 1
  if (i >= n) return -1
  const first = text.charCodeAt(i)
  if (first === 0x30 /* '0' */) {
    i += 1
  } else if (first >= 0x31 && first <= 0x39 /* '1'-'9' */) {
    i += 1
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c >= 0x30 && c <= 0x39) i += 1
      else break
    }
  } else {
    return -1
  }
  if (i < n && text.charCodeAt(i) === 0x2e /* '.' */) {
    i += 1
    const fracStart = i
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c >= 0x30 && c <= 0x39) i += 1
      else break
    }
    if (i === fracStart) return -1
  }
  if (i < n && (text.charCodeAt(i) === 0x65 /* 'e' */ || text.charCodeAt(i) === 0x45) /* 'E' */) {
    i += 1
    if (i < n && (text.charCodeAt(i) === 0x2b /* '+' */ || text.charCodeAt(i) === 0x2d) /* '-' */)
      i += 1
    const expStart = i
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c >= 0x30 && c <= 0x39) i += 1
      else break
    }
    if (i === expStart) return -1
  }
  return i
}

export function headerValue(
  headers: Record<string, string | string[] | undefined> | undefined,
  name: string,
): string {
  if (!headers) return ''
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name) continue
    return Array.isArray(value) ? (value[0] ?? '') : (value ?? '')
  }
  return ''
}

export function hasDuplicateHeader(
  headers: Record<string, string | string[] | undefined> | undefined,
  name: string,
): boolean {
  if (!headers) return false
  let seen = 0
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name) continue
    if (Array.isArray(value)) {
      if (value.length > 1) return true
      if (value.length === 1) seen += 1
    } else if (value !== undefined) {
      seen += 1
    }
    if (seen > 1) return true
  }
  return false
}
