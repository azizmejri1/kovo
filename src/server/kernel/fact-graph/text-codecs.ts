/**
 * Micro-Kernel v2 Cut C3a — Pure Text & Encoding Canonicalization Helpers.
 *
 * Pure leaf helper for `hasReflectionInRequest`: recursive URL percent decoding (fail-closed on
 * malformed escapes), JSON `\uXXXX`/backslash unescaping, HTML named & numeric entity decoding,
 * zero-width stripping, and 3-alignment Base64 / Base64URL encoding & decoding.
 *
 * Strictly pure: zero I/O, zero Date.now(), zero Math.random(), zero module-level mutable state,
 * static regex literals only (WS-20), lines <= 160 chars.
 */

const MAX_SCAN_CHARS = 65_536
const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060\uFEFF\u00AD]/g

function encodeBase64Bytes(bytes: Uint8Array | readonly number[]): string {
  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!
    const b = i + 1 < bytes.length ? bytes[i + 1]! : -1
    const c = i + 2 < bytes.length ? bytes[i + 2]! : -1
    out += B64_STD[a >> 2]! + B64_STD[((a & 3) << 4) | (b >= 0 ? b >> 4 : 0)]!
    out += b >= 0 ? B64_STD[((b & 15) << 2) | (c >= 0 ? c >> 6 : 0)]! : '='
    out += c >= 0 ? B64_STD[c & 63]! : '='
  }
  return out
}

/** Pure Base64 / Base64URL ASCII decoder (zero Node `Buffer` dependency). */
export function decodeBase64Ascii(raw: string, minLen = 8): string | null {
  const norm = raw.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')
  if (norm.length < minLen || norm.length % 4 === 1) return null
  const pad = norm.length % 4 === 0 ? norm : norm + '='.repeat(4 - (norm.length % 4))
  const bytes: number[] = []
  for (let i = 0; i < pad.length; i += 4) {
    const a = B64_STD.indexOf(pad[i]!)
    const b = B64_STD.indexOf(pad[i + 1]!)
    const c = pad[i + 2] === '=' ? -1 : B64_STD.indexOf(pad[i + 2]!)
    const d = pad[i + 3] === '=' ? -1 : B64_STD.indexOf(pad[i + 3]!)
    if (a < 0 || b < 0 || (pad[i + 2] !== '=' && c < 0) || (pad[i + 3] !== '=' && d < 0)) return null
    bytes.push((a << 2) | (b >> 4))
    if (c >= 0) bytes.push(((b & 15) << 4) | (c >> 2))
    if (d >= 0) bytes.push(((c & 3) << 6) | d)
  }
  return String.fromCharCode(...bytes)
}

/** Compute all 3 byte-alignment-invariant Base64 & Base64URL core substrings for `needle`. */
export function threeAlignmentBase64Cores(needle: string): string[] {
  const bytes = new TextEncoder().encode(needle)
  if (bytes.length < 4) return []
  const cores: string[] = []
  for (const pad of [0, 1, 2] as const) {
    const padded = pad === 0 ? bytes : pad === 1 ? [0, ...bytes] : [0, 0, ...bytes]
    const full = Math.floor(padded.length / 3) * 4
    const rem = padded.length % 3
    const core = encodeBase64Bytes(padded).slice(pad === 0 ? 0 : pad + 1, rem === 0 ? full : full + rem)
    if (core.length < 4) continue
    cores.push(core)
    const urlCore = core.replace(/\+/g, '-').replace(/\//g, '_')
    if (urlCore !== core) cores.push(urlCore)
  }
  return cores
}

function decodePercentRecursive(raw: string): { text: string; malformed: boolean } {
  let cur = raw.slice(0, MAX_SCAN_CHARS).replace(/\+/g, ' ')
  for (let p = 0; p < 3 && cur.includes('%'); p += 1) {
    let next = ''
    let changed = false
    for (let i = 0; i < cur.length; i += 1) {
      if (cur[i] !== '%') { next += cur[i]!; continue }
      if (i + 1 >= cur.length) return { text: cur, malformed: true }
      const hex = i + 2 < cur.length ? cur.slice(i + 1, i + 3) : ''
      if (hex.length === 2 && /^[0-9a-fA-F]{2}$/.test(hex)) {
        next += String.fromCharCode(Number.parseInt(hex, 16))
        i += 2
        changed = true
      } else if (/[0-9a-zA-Z]/.test(cur[i + 1]!)) {
        return { text: cur, malformed: true }
      } else {
        next += '%'
      }
    }
    if (!changed) break
    cur = next
  }
  return { text: cur, malformed: false }
}

/** Recursively canonicalize URI percent, JSON `\uXXXX`/escapes, HTML entities, and zero-width chars. */
export function canonicalizeReflectionText(raw: string): { text: string; malformed: boolean } {
  const pct = decodePercentRecursive(raw)
  let cur = pct.text
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\(["\\/nrt])/g, (_, ch: string) => (ch === 'n' ? '\n' : ch === 'r' ? '\r' : ch === 't' ? '\t' : ch))
  for (let i = 0; i < 2 && cur.includes('&'); i += 1) {
    const next = cur
      .replace(/&#0*(\d{1,7});/g, (f, n: string) => {
        const c = Number(n)
        return c >= 1 && c <= 0x10ffff ? String.fromCodePoint(c) : f
      })
      .replace(/&#x0*([0-9a-f]{1,6});/gi, (f, h: string) => {
        const c = Number.parseInt(h, 16)
        return c >= 1 && c <= 0x10ffff ? String.fromCodePoint(c) : f
      })
      .replace(/&nbsp;/gi, ' ')
      .replace(/&quot;/gi, '"')
      .replace(/&apos;/gi, "'")
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&amp;/gi, '&')
    if (next === cur) break
    cur = next
  }
  return { text: cur.replace(ZERO_WIDTH_RE, ''), malformed: pct.malformed }
}
