/**
 * Secondary composite-receipt preservation for merged chain findings (free functions behind
 * `FindingsRepository.preserveMergedSecondaryReceipts` in `./findings.ts`): verified 2xx readback
 * extraction, receipt dedupe keys, and the bounded, ordered `secondaryCompositeReceipts` list.
 */
import type { Finding } from '../../../domain.ts'
import { extractCompositeChainDedupSignature } from '../../core/dedup/composite-chain-dedup.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import type { SecondaryReceiptSource } from './findings-mutations.ts'

interface PreservedReadbackEndpoint {
  exchangeId: string
  method: string
  pathAndQuery: string
  status?: number
}

type SpecLookup = (specId: string) => { spec: unknown; proofReceipt?: unknown } | undefined

type ExchangeLookup = (
  exchangeId: string,
) => { id: string; method: string; pathAndQuery: string; status: number } | undefined

function isValidCompositeReceiptObj(raw: unknown): raw is Record<string, unknown> {
  if (!raw || typeof raw !== 'object') return false
  const r = raw as { chainId?: unknown; hops?: unknown }
  return (
    typeof r.chainId === 'string' &&
    r.chainId.trim().length > 0 &&
    Array.isArray(r.hops) &&
    r.hops.length >= 1
  )
}

function normalizeReadbackPathForSecondary(raw: unknown): string {
  if (typeof raw !== 'string') return ''
  const t = raw.trim()
  if (!t) return ''
  if (/^https?:\/\//i.test(t)) {
    try {
      return new URL(t).pathname.trim()
    } catch {
      return ''
    }
  }
  return t.split('#')[0]!.split('?')[0]!.trim()
}

function extractVerified2xxReadbacksForSecondary(
  receipt: Record<string, unknown>,
  ev: Record<string, unknown> | null | undefined,
  specRow: { spec: unknown; proofReceipt?: unknown } | undefined,
  lookupExchange: ExchangeLookup,
): { readbacks: PreservedReadbackEndpoint[]; transcriptSummary: PreservedReadbackEndpoint[] } {
  const rawIds = (receipt.terminalImpact as { postChainReadbackExchangeIds?: unknown } | undefined)
    ?.postChainReadbackExchangeIds
  const citedIds = [
    ...new Set(
      (Array.isArray(rawIds) ? rawIds : []).filter(
        (id): id is string => typeof id === 'string' && id.trim().length > 0,
      ),
    ),
  ]
  if (!citedIds.length) return { readbacks: [], transcriptSummary: [] }
  const resolved = new Map<string, PreservedReadbackEndpoint>()
  const rejected = new Set<string>()
  const indexItems = (
    items: unknown,
    requireExplicit2xx: boolean,
    ignoreProofStepIds = false,
  ): void => {
    if (!Array.isArray(items)) return
    for (const item of items) {
      if (!item || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      const id =
        typeof rec.exchangeId === 'string' && rec.exchangeId.trim()
          ? rec.exchangeId.trim()
          : typeof rec.id === 'string' && rec.id.trim()
            ? rec.id.trim()
            : ''
      if (!id || (ignoreProofStepIds && /^proof_\d+$/i.test(id))) continue
      const resp =
        rec.response && typeof rec.response === 'object'
          ? (rec.response as Record<string, unknown>)
          : null
      const st = [
        rec.status,
        rec.statusCode,
        rec.expectedStatus,
        resp?.status,
        resp?.statusCode,
      ].find(v => typeof v === 'number' && Number.isFinite(v)) as number | undefined
      if (st !== undefined ? st < 200 || st >= 300 : requireExplicit2xx) {
        rejected.add(id)
        resolved.delete(id)
        continue
      }
      const req =
        rec.request && typeof rec.request === 'object'
          ? (rec.request as Record<string, unknown>)
          : null
      const method =
        typeof (rec.method ?? req?.method) === 'string'
          ? String(rec.method ?? req?.method)
              .trim()
              .toUpperCase()
          : ''
      const path = normalizeReadbackPathForSecondary(
        rec.pathAndQuery ??
          rec.path ??
          rec.route ??
          rec.url ??
          req?.pathAndQuery ??
          req?.path ??
          req?.route ??
          req?.url,
      )
      if (!method || !path) {
        rejected.add(id)
        resolved.delete(id)
        continue
      }
      if (!rejected.has(id) && !resolved.has(id))
        resolved.set(id, {
          exchangeId: id,
          method,
          pathAndQuery: path,
          ...(st !== undefined ? { status: st } : {}),
        })
    }
  }
  const scan = (c: unknown, seen = new Set<object>()): void => {
    if (!c || typeof c !== 'object' || seen.has(c)) return
    seen.add(c)
    const o = c as Record<string, unknown>
    indexItems(o.steps, true, true)
    indexItems(o.transcriptSummary, true)
    indexItems(o.exchanges, true)
    indexItems(o.postChainReadbackEndpoints, false)
    for (const k of ['receipt', 'evidence', 'verification', 'compositeVerification'])
      scan(o[k], seen)
  }
  scan(ev)
  scan(specRow?.spec)
  scan(specRow?.proofReceipt)
  const readbacks: PreservedReadbackEndpoint[] = []
  const transcriptSummary: PreservedReadbackEndpoint[] = []
  for (const id of citedIds) {
    if (rejected.has(id)) continue
    let hit = resolved.get(id)
    if (!hit) {
      const ex = lookupExchange(id)
      if (ex) {
        if (ex.status < 200 || ex.status >= 300) {
          rejected.add(id)
          continue
        }
        const path = normalizeReadbackPathForSecondary(ex.pathAndQuery)
        const method = ex.method.trim().toUpperCase()
        if (method && path) hit = { exchangeId: id, method, pathAndQuery: path, status: ex.status }
      }
    }
    if (hit) {
      readbacks.push(hit)
      if (typeof hit.status === 'number') transcriptSummary.push(hit)
    }
  }
  return { readbacks, transcriptSummary }
}

function computeSecondaryReceiptKey(
  ev: Record<string, unknown> | null | undefined,
  receipt: Record<string, unknown>,
  readbacks: readonly PreservedReadbackEndpoint[],
): string {
  const sig = extractCompositeChainDedupSignature({
    origin: null,
    evidence: { ...(ev ?? {}), compositeReceipt: receipt },
  })
  const hops = receipt.hops as Array<Record<string, unknown>>
  const hopKeyOf = (h: Record<string, unknown> | undefined): string => {
    const t =
      h?.target && typeof h.target === 'object' ? (h.target as Record<string, unknown>) : null
    const p = normalizeReadbackPathForSecondary(t?.pathAndQuery ?? t?.path ?? t?.url)
    if (!p) return ''
    const m = typeof t?.method === 'string' && t.method.trim() ? t.method.trim().toUpperCase() : '*'
    return `${m} ${normalizeEndpointTemplate(p)}`
  }
  const termHopId = (receipt.terminalImpact as { terminalHopId?: unknown } | undefined)
    ?.terminalHopId
  const termHop =
    (typeof termHopId === 'string' ? hops.find(h => h?.hopId === termHopId) : undefined) ??
    hops[hops.length - 1]
  const termKey = sig?.terminalKey ?? hopKeyOf(termHop)
  const hopKeys =
    sig && sig.nonGenericHopKeys.size > 0
      ? [...sig.nonGenericHopKeys].sort().join(',')
      : [...new Set(hops.map(hopKeyOf).filter(Boolean))].sort().join(',')
  const baseSig = `${hops.length}|${termKey}|${hopKeys}`
  const rawIds = (receipt.terminalImpact as { postChainReadbackExchangeIds?: unknown } | undefined)
    ?.postChainReadbackExchangeIds
  const rbKey =
    readbacks.length > 0
      ? [...new Set(readbacks.map(r => `${r.method} ${normalizeEndpointTemplate(r.pathAndQuery)}`))]
          .sort()
          .join(',')
      : [
          ...new Set(
            (Array.isArray(rawIds) ? rawIds : []).filter(
              (id): id is string => typeof id === 'string' && id.trim().length > 0,
            ),
          ),
        ]
          .sort()
          .join(',')
  return rbKey ? `${baseSig}|rb:${rbKey}` : baseSig
}

export function preserveSecondaryCompositeReceipts(
  winner: Finding,
  sources: readonly SecondaryReceiptSource[],
  lookupSpec: SpecLookup,
  lookupExchange: ExchangeLookup,
  maxReceipts: number,
): Finding {
  if (winner.status !== 'confirmed') return winner
  const winnerEv = (winner as Finding & { evidence?: Record<string, unknown> }).evidence
  if (!winnerEv || typeof winnerEv !== 'object') return winner
  const primarySpecId = winner.replaySpecId ?? null
  const primarySpec = primarySpecId ? lookupSpec(primarySpecId) : undefined
  const primaryReceipt = isValidCompositeReceiptObj(winnerEv.compositeReceipt)
    ? winnerEv.compositeReceipt
    : null
  const primaryReadbacks = primaryReceipt
    ? extractVerified2xxReadbacksForSecondary(primaryReceipt, winnerEv, primarySpec, lookupExchange)
        .readbacks
    : []
  const primaryKey = primaryReceipt
    ? computeSecondaryReceiptKey(winnerEv, primaryReceipt, primaryReadbacks)
    : null
  const seen = new Set<string>(primaryKey ? [primaryKey] : [])
  const currentList = Array.isArray(winnerEv.secondaryCompositeReceipts)
    ? winnerEv.secondaryCompositeReceipts
    : []
  const collected: Array<Record<string, unknown>> = []
  let addedCount = 0
  const ingestExisting = (list: unknown): void => {
    if (!Array.isArray(list)) return
    for (const item of list) {
      if (!item || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      if (!isValidCompositeReceiptObj(rec.compositeReceipt)) continue
      const ver = rec.compositeVerification as { confirmed?: unknown } | undefined
      if (ver && typeof ver === 'object' && ver.confirmed === false) continue
      const specId =
        typeof rec.replaySpecId === 'string' && rec.replaySpecId.trim()
          ? rec.replaySpecId.trim()
          : null
      const rb = extractVerified2xxReadbacksForSecondary(
        rec.compositeReceipt,
        rec,
        specId ? lookupSpec(specId) : undefined,
        lookupExchange,
      ).readbacks
      const key = computeSecondaryReceiptKey(rec, rec.compositeReceipt, rb)
      if (seen.has(key)) continue
      seen.add(key)
      collected.push(
        typeof rec.chainSignature === 'string' && rec.chainSignature
          ? rec
          : { ...rec, chainSignature: key },
      )
    }
  }
  ingestExisting(currentList)
  const initialCount = collected.length
  for (const src of sources) {
    if (src.finding.status !== 'confirmed') continue
    const srcEv = (src.finding as Finding & { evidence?: Record<string, unknown> }).evidence
    ingestExisting(srcEv?.secondaryCompositeReceipts)
    const specId = src.replaySpecId ?? src.finding.replaySpecId ?? null
    const specRow = specId ? lookupSpec(specId) : undefined
    const receipt = isValidCompositeReceiptObj(srcEv?.compositeReceipt)
      ? srcEv.compositeReceipt
      : isValidCompositeReceiptObj(
            (specRow?.proofReceipt as Record<string, unknown> | null)?.compositeReceipt,
          )
        ? ((specRow!.proofReceipt as Record<string, unknown>).compositeReceipt as Record<
            string,
            unknown
          >)
        : isValidCompositeReceiptObj(
              (specRow?.spec as Record<string, unknown> | null)?.compositeReceipt,
            )
          ? ((specRow!.spec as Record<string, unknown>).compositeReceipt as Record<string, unknown>)
          : null
    if (!receipt) continue
    let ver: unknown = srcEv?.compositeVerification ?? srcEv?.verification
    if (ver && typeof ver === 'object' && (ver as { confirmed?: unknown }).confirmed === false)
      continue
    if (!ver && specRow) {
      const sv =
        (specRow.proofReceipt as Record<string, unknown> | null)?.compositeVerification ??
        (specRow.spec as Record<string, unknown> | null)?.compositeVerification
      if (sv && typeof sv === 'object' && (sv as { confirmed?: unknown }).confirmed === true)
        ver = sv
    }
    const { readbacks, transcriptSummary } = extractVerified2xxReadbacksForSecondary(
      receipt,
      srcEv,
      specRow,
      lookupExchange,
    )
    const key = computeSecondaryReceiptKey(srcEv, receipt, readbacks)
    if (seen.has(key)) continue
    seen.add(key)
    addedCount += 1
    const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
    collected.push({
      chainSignature: key,
      chainId: str(receipt.chainId),
      hopCount: (receipt.hops as unknown[]).length,
      compositeReceipt: receipt,
      ...(ver ? { compositeVerification: ver } : {}),
      ...(specId ? { replaySpecId: specId } : {}),
      ...(readbacks.length ? { postChainReadbackEndpoints: readbacks } : {}),
      ...(transcriptSummary.length ? { transcriptSummary } : {}),
      ...(srcEv?.hopActors !== undefined ? { hopActors: srcEv.hopActors } : {}),
      ...(str(srcEv?.terminalEndpoint) ? { terminalEndpoint: str(srcEv?.terminalEndpoint) } : {}),
      ...(str(srcEv?.terminalOracleFamily)
        ? { terminalOracleFamily: str(srcEv?.terminalOracleFamily) }
        : {}),
    })
  }
  if (
    addedCount === 0 &&
    collected.length === initialCount &&
    currentList.length === collected.length
  )
    return winner
  const secondaryCompositeReceipts = collected
    .sort(
      (a, b) =>
        (Array.isArray(b.postChainReadbackEndpoints) && b.postChainReadbackEndpoints.length
          ? 1
          : 0) -
          (Array.isArray(a.postChainReadbackEndpoints) && a.postChainReadbackEndpoints.length
            ? 1
            : 0) ||
        Number(b.hopCount ?? 0) - Number(a.hopCount ?? 0) ||
        String(a.chainSignature ?? '').localeCompare(String(b.chainSignature ?? '')),
    )
    .slice(0, maxReceipts)
  return { ...winner, evidence: { ...winnerEv, secondaryCompositeReceipts } } as Finding
}
