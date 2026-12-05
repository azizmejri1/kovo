/**
 * Request-broker ephemeral-token extraction: bounded discovery of short-lived bearer/JWT tokens in a
 * response (headers, JSON body walk, linear JWT scan) for the H-8 ephemeral caller channel.
 *
 * Split out of `broker.ts` (behavior-preserving). Run/token retention and the privileged-persona
 * gate stay in `./broker.ts`.
 */
import { createHash } from 'node:crypto'
import { scanJwtCandidatesLinear } from '../auth/persona-auth.ts'

const EPHEMERAL_TOKEN_KEY_RE =
  /^(?:access_?token|auth_?token|id_?token|jwt|jwt_?token|bearer_?token|session_?token|api_?token|token)$/i
const EPHEMERAL_TOKEN_HEADERS = [
  'authorization',
  'x-auth-token',
  'x-access-token',
  'x-jwt-token',
  'x-session-token',
] as const
const MAX_EPHEMERAL_BODY_SCAN_BYTES = 256 * 1024
const MAX_EPHEMERAL_TEXT_SCAN_BYTES = 64 * 1024

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function isSignedJwtToken(value: string): boolean {
  if (value.length < 24 || value.length > 8192 || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  if (parts.length !== 3) return false
  return (
    parts[0]!.length >= 8 &&
    parts[1]!.length >= 8 &&
    parts[2]!.length >= 8 &&
    /^[A-Za-z0-9_-]+$/.test(parts[0]!) &&
    /^[A-Za-z0-9_-]+$/.test(parts[1]!) &&
    /^[A-Za-z0-9_-]+$/.test(parts[2]!)
  )
}

export function extractCandidateEphemeralTokens(
  rawHeaders: Record<string, string>,
  rawBody: string,
  mediaType: string,
): string[] {
  const candidates = new Set<string>()
  const push = (raw: string) => {
    if (candidates.size >= 32) return
    const trimmed = raw
      .trim()
      .replace(/^Bearer\s+/i, '')
      .trim()
    if (trimmed.length < 16 || trimmed.length > 8192 || /[\s\r\n\0]/.test(trimmed)) return
    candidates.add(trimmed)
  }

  for (const name of EPHEMERAL_TOKEN_HEADERS) {
    const val = rawHeaders[name]
    if (val) push(val)
  }

  if (rawBody && rawBody.length <= MAX_EPHEMERAL_BODY_SCAN_BYTES) {
    const lowerMedia = mediaType.toLowerCase()
    const trimmedBody = rawBody.trimStart()
    if (lowerMedia.includes('json') || trimmedBody.startsWith('{') || trimmedBody.startsWith('[')) {
      try {
        const parsed = JSON.parse(rawBody) as unknown
        let visited = 0
        const walk = (node: unknown, depth: number) => {
          if (depth > 6 || visited >= 256 || candidates.size >= 32 || !node) return
          visited += 1
          if (Array.isArray(node)) {
            // kovo-cap: physical:EPHEMERAL_TOKEN_WALK_OOM_GUARD — array fan-out per JSON node (bounds the token walk).
            for (const item of node.slice(0, 64)) walk(item, depth + 1)
            return
          }
          if (typeof node === 'object') {
            for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
              if (candidates.size >= 32) break
              if (typeof v === 'string') {
                if (EPHEMERAL_TOKEN_KEY_RE.test(k) || isSignedJwtToken(v)) {
                  push(v)
                }
              } else if (v && typeof v === 'object') {
                walk(v, depth + 1)
              }
            }
          }
        }
        walk(parsed, 0)
      } catch {
        // Not valid JSON; fall through to linear JWT scan below.
      }
    }
  }

  if (rawBody && candidates.size < 32) {
    const sample =
      rawBody.length > MAX_EPHEMERAL_TEXT_SCAN_BYTES
        ? rawBody.slice(0, MAX_EPHEMERAL_TEXT_SCAN_BYTES)
        : rawBody
    for (const jwt of scanJwtCandidatesLinear(sample)) {
      if (isSignedJwtToken(jwt)) push(jwt)
      if (candidates.size >= 32) break
    }
  }

  return [...candidates]
}
