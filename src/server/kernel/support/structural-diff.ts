/**
 * Pure R3-05 confirmation-kernel structural (noise-tolerant) comparison primitives (W4-A3).
 *
 * Per-request tokens (CSRF nonces, UUIDs, ISO timestamps, request ids, long hex/base64 blobs) are
 * normalized before similarity, so a rotating nonce never fakes a differential and a single real
 * field delta inside a large HTML shell is still detected when it is stable across rounds. Consumed
 * by the kernel claim evaluator (`verify-claims.ts`) and prove handlers (`verify-prove-handlers.ts`);
 * the demoted I/O shell `src/server/verify/script/verify-support.ts` re-exports them for its callers.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { createHash, createHmac } from 'node:crypto'
import { responseSimilarity } from '../../core/text/response-similarity.ts'

const STRUCTURAL_KEYED_TOKEN_RE = /(["']?(?:csrf|xsrf|nonce|authenticity[_-]?token|request[_-]?id|trace[_-]?id|correlation[_-]?id|span[_-]?id|session[_-]?id|etag|server[_-]?time|request[_-]?time)["']?[ \t]{0,8}[:=][ \t]{0,8})("[^"\r\n]{0,256}"|'[^'\r\n]{0,256}'|[^\s,;&}<]{1,256})/gi
const STRUCTURAL_UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi
const STRUCTURAL_ISO_TS_RE = /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?/g
const STRUCTURAL_EPOCH_RE = /\b1[5-9]\d{11}\b|\b2\d{12}\b/g
const STRUCTURAL_LONG_HEX_RE = /\b[0-9a-f]{16,256}\b/gi
const STRUCTURAL_LONG_OPAQUE_RE = /[A-Za-z0-9+/_=-]{24,256}/g
const STRUCTURAL_REDACTED_RE = /\[redacted(?::[^\]]{1,160})?\]/gi
const TAG_NONCE_KEY_RE = /(?:csrf|xsrf|nonce|authenticity|request[_-]?id)/i
const MAX_TAG_SCAN_LEN = 512
/** Cap structural normalization input to 8 KiB (head + tail) so large adversarial bodies stay linear and fast. */
export const MAX_STRUCTURAL_NORMALIZE_BYTES = 8_192

function readQuotedAttrValue(tag: string, eqPos: number): { start: number; end: number; value: string } | null {
  let i = eqPos + 1
  while (i < tag.length && (tag[i] === ' ' || tag[i] === '\t' || tag[i] === '\r' || tag[i] === '\n')) i += 1
  if (i >= tag.length) return null
  const quote = tag[i]
  if (quote !== '"' && quote !== "'") return null
  const close = tag.indexOf(quote, i + 1)
  if (close === -1 || close - i > 256) return null
  return { start: i, end: close + 1, value: tag.slice(i + 1, close) }
}

/** Linear O(N) tag-scoped scanner replacing the quadratic `STRUCTURAL_TAG_NONCE_RE` regex. */
function stripTagNonceValues(input: string): string {
  if (!input.includes('<')) return input
  let out = ''
  let pos = 0
  while (pos < input.length) {
    const lt = input.indexOf('<', pos)
    if (lt === -1) {
      out += input.slice(pos)
      break
    }
    const gt = input.indexOf('>', lt + 1)
    if (gt === -1) {
      out += input.slice(pos)
      break
    }
    if (gt - lt > MAX_TAG_SCAN_LEN) {
      out += input.slice(pos, lt + 1)
      pos = lt + 1
      continue
    }
    const tag = input.slice(lt, gt + 1)
    let hasNonceAttr = false
    let valueSpan: { start: number; end: number } | null = null
    // Linear attribute scan inside the bounded tag (<= 512 chars).
    for (let i = 1; i < tag.length - 1; i += 1) {
      const ch = tag[i]!
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '/') continue
      const nameStart = i
      while (i < tag.length - 1 && /[A-Za-z0-9_:-]/.test(tag[i]!)) i += 1
      const attrName = tag.slice(nameStart, i).toLowerCase()
      while (i < tag.length - 1 && (tag[i] === ' ' || tag[i] === '\t')) i += 1
      if (tag[i] !== '=') continue
      const quoted = readQuotedAttrValue(tag, i)
      if (!quoted) continue
      i = quoted.end - 1
      if ((attrName === 'name' || attrName === 'id') && TAG_NONCE_KEY_RE.test(quoted.value)) {
        hasNonceAttr = true
      } else if (attrName === 'content' || attrName === 'value') {
        valueSpan = { start: quoted.start, end: quoted.end }
      }
    }
    out += input.slice(pos, lt)
    if (hasNonceAttr && valueSpan) {
      out += `${tag.slice(0, valueSpan.start)}"<dynamic>"${tag.slice(valueSpan.end)}`
    } else {
      out += tag
    }
    pos = gt + 1
  }
  return out
}

/** Strip run-scoped nonces and other dynamic tokens before structural comparison. */
export function normalizeStructuralTokens(input: string): string {
  if (!input) return input
  const bounded = input.length > MAX_STRUCTURAL_NORMALIZE_BYTES
    ? `${input.slice(0, 6_144)}\n${input.slice(-2_048)}`
    : input
  let out = stripTagNonceValues(bounded)
    .replace(STRUCTURAL_REDACTED_RE, '<redacted>')
    .replace(STRUCTURAL_KEYED_TOKEN_RE, '$1"<dynamic>"')
    .replace(STRUCTURAL_UUID_RE, '<uuid>')
    .replace(STRUCTURAL_ISO_TS_RE, '<timestamp>')
    .replace(STRUCTURAL_EPOCH_RE, '<epoch>')
    .replace(STRUCTURAL_LONG_HEX_RE, '<hex>')
  // Long opaque values are dynamic when they mix letters and digits (base64url/ULID/idempotency
  // keys). Plain prose and long alphabetic DOM class names are preserved.
  out = out.replace(STRUCTURAL_LONG_OPAQUE_RE, token =>
    /[A-Za-z]/.test(token) && /\d/.test(token) ? '<opaque>' : token)
  return out
}

export interface StructuralDiff {
  similarity: number
  changedTokens: string[]
  normalizedEqual: boolean
}

function structuralTokenSet(normalized: string): Set<string> {
  return new Set(normalized.toLowerCase().split(/[^a-z0-9]+/).filter(token => token.length >= 2))
}

/** Structural comparison over already-normalized strings (avoids redundant normalization in loops). */
export function structuralDiffNormalized(normalizedA: string, normalizedB: string, maxTokens = 32): StructuralDiff {
  if (normalizedA === normalizedB) {
    return { similarity: 1, changedTokens: [], normalizedEqual: true }
  }
  const tokensA = structuralTokenSet(normalizedA)
  const tokensB = structuralTokenSet(normalizedB)
  const changed = new Set<string>()
  for (const token of tokensA) if (!tokensB.has(token)) changed.add(token)
  for (const token of tokensB) if (!tokensA.has(token)) changed.add(token)
  const limit = Number.isFinite(maxTokens) ? Math.max(0, Math.floor(maxTokens)) : 32
  return {
    similarity: responseSimilarity(normalizedA, normalizedB),
    changedTokens: [...changed].sort().slice(0, limit),
    normalizedEqual: false,
  }
}

/** Structural comparison that ignores dynamic tokens and reports the field-level delta. */
export function structuralDiff(a: string, b: string, maxTokens = 32): StructuralDiff {
  return structuralDiffNormalized(normalizeStructuralTokens(a), normalizeStructuralTokens(b), maxTokens)
}

/** Tokens that changed in every round (a stable field delta, not per-request jitter). */
export function intersectStructuralDeltas(deltas: readonly (readonly string[])[]): string[] {
  if (deltas.length === 0) return []
  const [first, ...rest] = deltas
  return first!.filter(token => rest.every(other => other.includes(token)))
}

export interface WorkerStructuralDiffResult {
  passed: boolean
  stableControl: boolean
  stableVariant: boolean
  similarity: number
  stableDeltaCount: number
  /** Keyed HMAC digests of changed tokens — NEVER plaintext lowercased fragments (R3-H-2). */
  stableDeltaDigests: string[]
  rounds: number
}

/**
 * R3-H-2: Evaluate structural differential strictly over worker-visible scrubbed bodies
 * and return counts + keyed HMAC digests instead of raw lowercased plaintext tokens.
 */
export function evaluateWorkerStructuralDiff(
  controls: readonly string[],
  variants: readonly string[],
  options: { minDeltaTokens?: number; maxSimilarity?: number; digestKey: string },
): WorkerStructuralDiffResult {
  if (controls.length === 0 || variants.length === 0 || typeof options?.digestKey !== 'string' || options.digestKey.length === 0) {
    return { passed: false, stableControl: false, stableVariant: false, similarity: 1, stableDeltaCount: 0, stableDeltaDigests: [], rounds: 0 }
  }
  const normControls = controls.map(normalizeStructuralTokens)
  const normVariants = variants.map(normalizeStructuralTokens)
  const stableControl = !normControls.some(body => !structuralDiffNormalized(normControls[0]!, body).normalizedEqual)
  const stableVariant = !normVariants.some(body => !structuralDiffNormalized(normVariants[0]!, body).normalizedEqual)
  if (!stableControl || !stableVariant) {
    return { passed: false, stableControl, stableVariant, similarity: 1, stableDeltaCount: 0, stableDeltaDigests: [], rounds: controls.length }
  }
  const roundDeltas = normControls.map((body, idx) => structuralDiffNormalized(body, normVariants[idx] ?? normVariants[0]!).changedTokens)
  const stableDelta = intersectStructuralDeltas(roundDeltas)
  const cross = structuralDiffNormalized(normControls[0]!, normVariants[0]!)
  const rawMinDelta = options.minDeltaTokens ?? 1
  const rawMaxSim = options.maxSimilarity ?? 1
  const minDelta = Number.isFinite(rawMinDelta) ? Math.max(1, Math.min(Math.floor(rawMinDelta), 32)) : Number.POSITIVE_INFINITY
  const maxSimilarity = Number.isFinite(rawMaxSim) ? Math.min(Math.max(rawMaxSim, 0), 1) : 0
  const passed = !cross.normalizedEqual && stableDelta.length >= minDelta && cross.similarity < maxSimilarity
  const stableDeltaDigests = stableDelta.slice(0, 16).map(tok =>
    `hmac:${createHmac('sha256', options.digestKey).update(tok, 'utf8').digest('hex').slice(0, 16)}`)
  return {
    passed,
    stableControl,
    stableVariant,
    similarity: Number(cross.similarity.toFixed(4)),
    stableDeltaCount: stableDelta.length,
    stableDeltaDigests,
    rounds: controls.length,
  }
}

/**
 * R4-H-4: Compute worker-facing `bodyBytes` and `bodySha256` strictly over the
 * worker-visible vault-scrubbed body (NEVER over plaintext injected sealed values).
 */
export function computeWorkerVisibleBodyDigest(
  rawBody: string | null | undefined,
  scrubFn: (text: string) => string,
): { scrubbedBody: string; bodyBytes: number; bodySha256: string } {
  const scrubbedBody = rawBody ? scrubFn(rawBody) : ''
  return {
    scrubbedBody,
    bodyBytes: Buffer.byteLength(scrubbedBody, 'utf8'),
    bodySha256: createHash('sha256').update(scrubbedBody, 'utf8').digest('hex'),
  }
}
