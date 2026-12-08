/**
 * Pure control-vs-variant response diff (core layer; Council #31 Wave 0).
 *
 * Host half of the single control-vs-variant diff contract; the worker's `diff-response` offline analyzer
 * (`worker/analyzers/inspectors.ts`) implements the identical contract — same `ResponseDiffSummary` shape
 * including `truncated`, same `RESPONSE_DIFF_MAX_TOKENS` ceiling. `worker/**` is isolated from `src/**` in
 * both directions (only the type-only `worker/protocol.ts` may be imported by the host), so no single
 * physical module can serve both images; full output parity (every field, in- and over-ceiling) and ceiling
 * equality are pinned by `tests/check-strict-scope.test.ts`. Change both sides together.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { RESPONSE_DIFF_MAX_TOKENS } from '../../run-safety-budgets.ts'

/** One side of a differential comparison (status, body text, response media type). */
type ResponseDiffSide = {
  status?: number
  body?: string
  mediaType?: string
}

/** Structured control-vs-variant comparison summary. */
type ResponseDiffSummary = {
  statusChanged: boolean
  controlStatus: number | undefined
  probeStatus: number | undefined
  mediaTypeChanged: boolean
  lengthDelta: number
  tokenSimilarity: number
  likelySpaCatchall: boolean
  /** Either side exceeded `RESPONSE_DIFF_MAX_TOKENS`; `tokenSimilarity` then covers only each side's leading tokens. */
  truncated: boolean
}

/** Jaccard similarity at/above which two 200 HTML responses are treated as the same SPA shell. */
const SPA_CATCHALL_SIMILARITY = 0.85

function bodyTokenSet(body: string): { tokens: Set<string>; truncated: boolean } {
  const words = body
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(word => word.length > 2)
  return {
    tokens: new Set(words.slice(0, RESPONSE_DIFF_MAX_TOKENS)),
    truncated: words.length > RESPONSE_DIFF_MAX_TOKENS,
  }
}

function jaccardSimilarity(left: ReadonlySet<string>, right: ReadonlySet<string>): number {
  let shared = 0
  for (const token of left) if (right.has(token)) shared += 1
  const union = left.size + right.size - shared
  return union === 0 ? 1 : Number((shared / union).toFixed(4))
}

function isHtml200(side: ResponseDiffSide): boolean {
  return side.status === 200 && (side.mediaType ?? '').includes('html')
}

/** Compare a control response against a variant; flags a likely SPA catch-all shell. */
export function diffResponse(
  control: ResponseDiffSide,
  probe: ResponseDiffSide,
): ResponseDiffSummary {
  const controlBody = control.body ?? ''
  const probeBody = probe.body ?? ''
  const controlTokens = bodyTokenSet(controlBody)
  const probeTokens = bodyTokenSet(probeBody)
  const tokenSimilarity = jaccardSimilarity(controlTokens.tokens, probeTokens.tokens)
  return {
    statusChanged: control.status !== probe.status,
    controlStatus: control.status,
    probeStatus: probe.status,
    mediaTypeChanged: control.mediaType !== probe.mediaType,
    lengthDelta: probeBody.length - controlBody.length,
    tokenSimilarity,
    likelySpaCatchall:
      isHtml200(control) && isHtml200(probe) && tokenSimilarity >= SPA_CATCHALL_SIMILARITY,
    truncated: controlTokens.truncated || probeTokens.truncated,
  }
}
