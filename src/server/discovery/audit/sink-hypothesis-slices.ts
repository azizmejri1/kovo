/**
 * Rank-then-allocate `codeSlice` budget for compiled sink hypotheses (defensive white-box QA, `$0` LLM).
 *
 * The compiler emits families in a fixed order (route families first, template documents last, each in file-lex order),
 * so spending the briefing char budget at emit time starves whatever emits late. Instead every hypothesis is collected
 * first, ranked structurally, and the budget is allocated round-robin across hypothesis kinds in rank order:
 *   1-2. `structuralPriorityTier` (route evidence tier x request-shape hint x multi-action alternates, 18 bands): a
 *      concrete `k=v` dispatch guard on a crawled-space route (exact or same-space) outranks every unguarded crawled
 *      page, while cross-space projections and unrouted (`template:<file>`) leads never cross into crawled space;
 *   3. more caller-controlled unbound names first;
 *   4. fewer call / include hops first;
 *   5. deterministic `file:line` (then id).
 * No vocabulary: only operation-key shape, hint presence and counts.
 */
import { TEMPLATE_SLICE_HEADER_BUDGETS as HEADER } from '../../run-safety-budgets.ts'
import {
  ALTERNATE_ROUTES_HINT_MARKER,
  ROUTE_MATCH_TIER,
  type RouteMatchTier,
  UNROUTED_TEMPLATE_OPERATION_PREFIX,
} from './sink-template-compile.ts'

export interface SliceCandidate {
  readonly id: string
  readonly kind: string
  readonly file: string
  readonly line: number
  readonly operationKey: string
  readonly hops: number
  readonly unboundParams: readonly string[]
  readonly requestShapeHint?: string
  readonly routeMatchTier?: RouteMatchTier
}

export interface SliceAllocation {
  /** Hypothesis id -> rendered code slice (absent = no slice: dropped or empty source). */
  readonly slices: ReadonlyMap<string, string>
  /** Hypotheses whose non-empty slice did not fit the remaining budget. */
  readonly slicesDropped: number
}

/** A hypothesis whose entry is a Phase-0 operation (not an offline `template:<file>` lead). */
export const isLiveBoundOperation = (operationKey: string): boolean =>
  !operationKey.startsWith(UNROUTED_TEMPLATE_OPERATION_PREFIX)

/** Route evidence tier of a hypothesis: the compiled template tier, else exact for a live-bound operation key. */
export const routeMatchTierOf = (
  h: Pick<SliceCandidate, 'operationKey' | 'routeMatchTier'>,
): RouteMatchTier =>
  h.routeMatchTier ??
  (isLiveBoundOperation(h.operationKey) ? ROUTE_MATCH_TIER.exact : ROUTE_MATCH_TIER.unrouted)

/** A concrete `k=v` dispatch guard (a literal value, never a `<expr>` placeholder) inside a request-shape hint. */
export const DISPATCH_GUARD_RE = /[A-Za-z_]\w*=[^<\s,;]+/

/** Request-shape hint strength: 2 = concrete dispatch guard, 1 = free hint only, 0 = no hint. */
export function requestShapeHintRank(hint: string | undefined): 0 | 1 | 2 {
  if (!hint) return 0
  return DISPATCH_GUARD_RE.test(hint) ? 2 : 1
}

/** The request-shape hint lists extra live routes (a multi-action mount serving the same document). */
export const hasAlternateRoutesHint = (hint: string | undefined): boolean =>
  Boolean(hint?.includes(ALTERNATE_ROUTES_HINT_MARKER))

/**
 * Single authoritative 18-band structural rank (0..17, higher first), shared by slice allocation and
 * `sinkHypothesisRisk` (zero drift):
 *   - offline `unrouted` (tier 0)            -> bands  0..3  (guard+alt > guard > free > none)
 *   - speculative cross-space `projected`(1) -> bands  4..7  (never crosses into crawled space)
 *   - crawled-space unguarded (`same_space` 2 -> 8..10; `exact` 3 -> 11..13; alt > free > none)
 *   - crawled-space concrete `k=v` guarded   (`same_space` 2 -> 14..15; `exact` 3 -> 16..17; alt > single)
 * Within crawled space a static-source dispatch guard is stronger target-branch evidence than a crawled link.
 */
export function structuralPriorityTier(
  h: Pick<SliceCandidate, 'operationKey' | 'routeMatchTier' | 'requestShapeHint'>,
): number {
  const tier = routeMatchTierOf(h)
  const hint = requestShapeHintRank(h.requestShapeHint)
  const alt = hasAlternateRoutesHint(h.requestShapeHint) ? 1 : 0
  if (tier <= ROUTE_MATCH_TIER.projected) return tier * 4 + (hint === 2 ? 2 + alt : hint)
  const exact = tier === ROUTE_MATCH_TIER.exact ? 1 : 0
  if (hint === 2) return 14 + exact * 2 + alt
  return 8 + exact * 3 + (hint === 1 ? 1 + alt : 0)
}

/** Structural slice priority (negative = `a` first). */
export function compareSliceCandidates(a: SliceCandidate, b: SliceCandidate): number {
  return (
    structuralPriorityTier(b) - structuralPriorityTier(a) ||
    b.unboundParams.length - a.unboundParams.length ||
    a.hops - b.hops ||
    (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) ||
    a.line - b.line ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  )
}

/** Rank order, interleaved round-robin across kinds (kinds ordered by their best-ranked member). */
export function sliceAllocationOrder<T extends SliceCandidate>(candidates: readonly T[]): T[] {
  const lanes = new Map<string, T[]>()
  for (const c of [...candidates].sort(compareSliceCandidates)) {
    const lane = lanes.get(c.kind) ?? []
    lane.push(c)
    lanes.set(c.kind, lane)
  }
  const ordered = [...lanes.values()]
  const out: T[] = []
  for (let k = 0; out.length < candidates.length; k += 1) {
    for (const lane of ordered) if (k < lane.length) out.push(lane[k]!)
  }
  return out
}

/** Spend `maxChars` over the ranked, kind-interleaved candidates; a slice that does not fit is dropped and counted. */
export function allocateCodeSlices<T extends SliceCandidate>(
  candidates: readonly T[],
  sliceOf: (c: T) => string,
  maxChars: number,
): SliceAllocation {
  const slices = new Map<string, string>()
  let used = 0
  let slicesDropped = 0
  for (const c of sliceAllocationOrder(candidates)) {
    const text = sliceOf(c)
    if (!text) continue
    if (used + text.length > maxChars) {
      slicesDropped += 1
      continue
    }
    used += text.length
    slices.set(c.id, text)
  }
  return { slices, slicesDropped }
}

// ---- header-preserving code slice -------------------------------------------------------------------------------

export interface CodeSliceRender {
  /** Lines kept above the sink line. */
  readonly before: number
  /** Total rendered line ceiling (header + sink window). */
  readonly lines: number
  readonly lineChars: number
}
/** XML template document body opener (wiki page documents keep their declared prolog above it). */
const XML_BODY_OPEN = '<content>'
/** Script / macro block opener (template-language grammar: a non-closing wiki macro or a macro definition). */
const BLOCK_OPENER_RE = /^\s*(?:\{\{(?!\/)|<?#macro\b)/

const nonEmptyIdx = (lines: readonly string[], from: number, to: number): number[] => {
  const out: number[] = []
  for (let i = Math.max(0, from); i < Math.min(lines.length, to); i += 1)
    if (lines[i]!.trim()) out.push(i)
  return out
}

interface PrologPick {
  readonly idx: readonly number[]
  /** Declared header lines were dropped by a `TEMPLATE_SLICE_HEADER_BUDGETS` ceiling. */
  readonly clipped: boolean
}

/**
 * Declared-prolog line indexes (< `limit`): XML lead + trailing pre-body lines, else the first non-empty lines. The
 * declared header of a plain template is its leading contiguous non-empty run (a blank line ends it).
 */
function prologIdx(rel: string, lines: readonly string[], limit: number, max: number): PrologPick {
  const body = rel.toLowerCase().endsWith('.xml')
    ? lines.findIndex(l => l.includes(XML_BODY_OPEN))
    : -1
  if (body < 0 || body >= limit) {
    const all = nonEmptyIdx(lines, 0, limit)
    const idx = all.slice(0, Math.min(max, HEADER.plainProlog))
    let head = 0
    while (head < all.length && all[head] === all[0]! + head) head += 1
    return { idx, clipped: head > idx.length }
  }
  const pre = nonEmptyIdx(lines, 0, body + 1).filter(i => !lines[i]!.trimStart().startsWith('<?'))
  const lead = pre.slice(0, Math.min(HEADER.prologLead, max))
  const tail = max > lead.length ? pre.slice(lead.length).slice(lead.length - max) : []
  const idx = [...lead, ...tail]
  return { idx, clipped: idx.length < pre.length }
}

/**
 * `<= render.lines` source lines around a sink. Non-template hypotheses: the plain `[line - before, +lines)` window.
 * Template hypotheses past the top keep their declared prolog, the nearest enclosing block opener and (multi-hop) the
 * entry document's prolog, so the hunter sees the document's actual dialect. Structural only (zero vocabulary).
 * `onHeaderTruncated` fires once when a header ceiling (`TEMPLATE_SLICE_HEADER_BUDGETS`) drops declared header lines.
 */
export function renderHypothesisCodeSlice(
  h: {
    readonly file: string
    readonly line: number
    readonly entrypointFile: string
    readonly entrypointKind: string
  },
  text: string,
  entryText: string | undefined,
  render: CodeSliceRender,
  onHeaderTruncated?: () => void,
): string {
  const clip = (l: string): string =>
    l.length > render.lineChars ? `${l.slice(0, render.lineChars)}…` : l
  const lines = text.split('\n')
  const from = Math.max(0, h.line - render.before)
  const plain = (n: number): string =>
    lines
      .slice(from, from + n)
      .map(clip)
      .join('\n')
  if (h.entrypointKind !== 'template') return plain(render.lines)
  const entry = entryText !== undefined && h.entrypointFile !== h.file ? entryText.split('\n') : []
  const entryPick = prologIdx(h.entrypointFile, entry, entry.length, HEADER.entry)
  const entryLines = entryPick.idx.map(i => entry[i]!)
  const ownPick = from > 0 ? prologIdx(h.file, lines, from, HEADER.prolog) : undefined
  const own = ownPick?.idx ?? []
  let opener = -1
  for (let i = from - 1; i > (own.at(-1) ?? -1) && opener < 0; i -= 1)
    if (BLOCK_OPENER_RE.test(lines[i]!)) opener = i
  const picked = [...own, ...(opener >= 0 ? [opener] : [])]
  const kept = picked.slice(0, HEADER.prolog + HEADER.opener)
  if (entryPick.clipped || ownPick?.clipped || kept.length < picked.length) onHeaderTruncated?.()
  if (kept.length === 0 && entryLines.length === 0) return plain(render.lines)
  const header = [
    ...(entryLines.length > 0 ? [`// entry header (${h.entrypointFile})`, ...entryLines] : []),
    ...kept.map(i => lines[i]!),
    ...(kept.length > 0 && kept.at(-1)! < from - 1 ? [`... (line ${from + 1})`] : []),
  ].map(clip)
  const remaining = Math.max(0, render.lines - header.length)
  return [...header, ...lines.slice(from, from + remaining).map(clip)].join('\n')
}
