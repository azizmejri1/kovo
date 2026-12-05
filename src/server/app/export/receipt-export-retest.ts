/**
 * Portable ProofReceipt export — composite patch-retest metadata resolution and extraction of
 * persisted `CompositeProofReceipt` records from `replay_specs` / `retest_runs`.
 */
import { compositeProofReceiptSchema } from '../../composite-receipt.ts'
import type { CompositePatchRetestVerdict } from '../../remediation/patch-workflow.ts'
import type { NamedSecret } from '../../redact.ts'
import type { replaySpecs, retestRuns } from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import { scrubText } from './receipt-export-common.ts'
import type {
  CompositeReceiptExportInput,
  PortablePatchRetestProof,
} from './receipt-export-types.ts'

const VALID_COMPOSITE_VERDICTS = new Set<CompositePatchRetestVerdict>([
  'fixed',
  'still_vulnerable',
  'inconclusive',
  'precondition_changed',
])

function isValidCompositeVerdict(value: unknown): value is CompositePatchRetestVerdict {
  return (
    typeof value === 'string' && VALID_COMPOSITE_VERDICTS.has(value as CompositePatchRetestVerdict)
  )
}

/** Membership check for cross-module callers (boolean, not a verdict-typed guard). */
export function isKnownCompositeVerdict(value: unknown): boolean {
  return isValidCompositeVerdict(value)
}

export function mapCompositeVerdictToRetestVerdict(
  verdict: CompositePatchRetestVerdict,
): 'reproduced' | 'fixed' | 'inconclusive' {
  if (verdict === 'fixed') return 'fixed'
  if (verdict === 'still_vulnerable') return 'reproduced'
  // Fail-closed invariant: precondition_changed and inconclusive NEVER map to 'fixed'.
  return 'inconclusive'
}

function isHopIdChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 45 || // -
    code === 46 || // .
    code === 58 || // :
    code === 95
  ) // _
}

/**
 * Legacy pre-Q8 fallback parser for old retest summaries that lacked structured `patchBrokeHopId` /
 * `compositeVerdict` fields. Only invoked when NO structured metadata is present AND verdict === 'fixed'.
 */
function parseLegacyPatchBrokeHopId(summary: string): string | null {
  const needle = 'patchBrokeHopId'
  const lower = summary.toLowerCase()
  let pos = 0
  while (pos < lower.length) {
    const idx = lower.indexOf(needle.toLowerCase(), pos)
    if (idx < 0) return null
    if (idx > 0 && isHopIdChar(summary.charCodeAt(idx - 1))) {
      pos = idx + needle.length
      continue
    }
    let cur = idx + needle.length
    while (cur < summary.length && (summary[cur] === ' ' || summary[cur] === '\t')) cur += 1
    if (summary[cur] !== ':' && summary[cur] !== '=') {
      pos = idx + needle.length
      continue
    }
    cur += 1
    while (cur < summary.length && (summary[cur] === ' ' || summary[cur] === '\t')) cur += 1
    if (summary[cur] === '"' || summary[cur] === "'") cur += 1
    const start = cur
    while (cur < summary.length && cur - start < 128 && isHopIdChar(summary.charCodeAt(cur)))
      cur += 1
    if (cur > start) return summary.slice(start, cur)
    pos = idx + needle.length
  }
  return null
}

interface StructuredCompositeRetestMeta {
  patchBrokeHopId: string | null
  compositeVerdict: CompositePatchRetestVerdict | null
  patchRetestVerdict: 'reproduced' | 'fixed' | 'inconclusive' | null
  hasStructured: boolean
}

function parseCompositeRetestObject(raw: unknown): {
  patchBrokeHopId: string | null
  compositeVerdict: CompositePatchRetestVerdict | null
  hasStructured: boolean
  retestRunId: string | null
  patchId: string | null
} {
  if (!raw || typeof raw !== 'object') {
    return {
      patchBrokeHopId: null,
      compositeVerdict: null,
      hasStructured: false,
      retestRunId: null,
      patchId: null,
    }
  }
  const rec = raw as Record<string, unknown>
  const nested =
    rec.compositeRetest && typeof rec.compositeRetest === 'object'
      ? (rec.compositeRetest as Record<string, unknown>)
      : null
  const rawVerdict = rec.compositeVerdict ?? nested?.compositeVerdict
  const compositeVerdict = isValidCompositeVerdict(rawVerdict) ? rawVerdict : null
  const rawHop = rec.patchBrokeHopId !== undefined ? rec.patchBrokeHopId : nested?.patchBrokeHopId
  const patchBrokeHopId = typeof rawHop === 'string' && rawHop.trim() ? rawHop.trim() : null
  const rawRetestRunId = rec.retestRunId ?? nested?.retestRunId
  const retestRunId =
    typeof rawRetestRunId === 'string' && rawRetestRunId.trim() ? rawRetestRunId.trim() : null
  const rawPatchId = rec.patchId ?? nested?.patchId
  const patchId = typeof rawPatchId === 'string' && rawPatchId.trim() ? rawPatchId.trim() : null
  const hasStructured = compositeVerdict !== null || rawHop !== undefined || nested !== null
  return { patchBrokeHopId, compositeVerdict, hasStructured, retestRunId, patchId }
}

export function loadRetestCompositeArtifacts(
  storage: Store,
  runId: string,
  retestRows: ReadonlyArray<typeof retestRuns.$inferSelect>,
): Map<string, Record<string, unknown>> {
  const retestArtifactsById = new Map<string, Record<string, unknown>>()
  for (const rt of retestRows) {
    for (const evId of rt.evidenceIds ?? []) {
      if (retestArtifactsById.has(evId)) continue
      try {
        const art = storage.artifact(runId, evId)
        const parsed = JSON.parse(art.content) as unknown
        if (
          parsed &&
          typeof parsed === 'object' &&
          (parsed as Record<string, unknown>).kind === 'composite_patch_retest'
        ) {
          retestArtifactsById.set(evId, parsed as Record<string, unknown>)
        }
      } catch {
        /* non-JSON or missing artifact */
      }
    }
  }
  return retestArtifactsById
}

function resolveStructuredCompositeRetestMeta(
  specProofObj: Record<string, unknown>,
  latestRetest: typeof retestRuns.$inferSelect | undefined,
  retestArtifactsById?: ReadonlyMap<string, Record<string, unknown>>,
): StructuredCompositeRetestMeta {
  // R4-H-10: Authoritative finding-level `retest_runs` (newest by `createdAt`) ALWAYS outranks
  // stale `replay_specs.proof_receipt` metadata. Never let a stale spec-level verdict override a
  // newer authoritative finding retest (e.g., an unstructured "reproduced" Verify Fix run).
  const fromRetestRow = parseCompositeRetestObject(latestRetest)
  let fromArtifact: ReturnType<typeof parseCompositeRetestObject> = {
    patchBrokeHopId: null,
    compositeVerdict: null,
    hasStructured: false,
    retestRunId: null,
    patchId: null,
  }
  if (!fromRetestRow.hasStructured && latestRetest && retestArtifactsById) {
    for (const evId of latestRetest.evidenceIds ?? []) {
      const art = retestArtifactsById.get(evId)
      if (art) {
        const parsed = parseCompositeRetestObject(art)
        if (parsed.hasStructured) {
          fromArtifact = parsed
          break
        }
      }
    }
  }

  const fromSpecProof = parseCompositeRetestObject(specProofObj)
  const specMatchesLatestRetest = Boolean(
    latestRetest &&
    fromSpecProof.hasStructured &&
    !fromSpecProof.patchId &&
    fromSpecProof.retestRunId === latestRetest.id &&
    (!fromSpecProof.compositeVerdict ||
      mapCompositeVerdictToRetestVerdict(fromSpecProof.compositeVerdict) === latestRetest.verdict),
  )

  const primary = latestRetest
    ? fromRetestRow.hasStructured
      ? fromRetestRow
      : fromArtifact.hasStructured
        ? fromArtifact
        : specMatchesLatestRetest
          ? fromSpecProof
          : {
              patchBrokeHopId: null,
              compositeVerdict: null,
              hasStructured: false,
              retestRunId: null,
              patchId: null,
            }
    : !fromSpecProof.patchId
      ? fromSpecProof
      : {
          patchBrokeHopId: null,
          compositeVerdict: null,
          hasStructured: false,
          retestRunId: null,
          patchId: null,
        }

  const compositeVerdict = primary.compositeVerdict
  const patchRetestVerdict: 'reproduced' | 'fixed' | 'inconclusive' | null = compositeVerdict
    ? mapCompositeVerdictToRetestVerdict(compositeVerdict)
    : (latestRetest?.verdict ?? null)

  let patchBrokeHopId: string | null = primary.patchBrokeHopId
  // Legacy fallback ONLY when NO structured fields exist anywhere AND the retest verdict is 'fixed'.
  if (
    !primary.hasStructured &&
    !patchBrokeHopId &&
    latestRetest &&
    latestRetest.verdict === 'fixed'
  ) {
    patchBrokeHopId = parseLegacyPatchBrokeHopId(latestRetest.summary)
  }

  // Fail-closed invariant: non-fixed verdicts NEVER carry a patchBrokeHopId.
  if (compositeVerdict && compositeVerdict !== 'fixed') {
    patchBrokeHopId = null
  } else if (patchRetestVerdict && patchRetestVerdict !== 'fixed') {
    patchBrokeHopId = null
  }

  return {
    patchBrokeHopId,
    compositeVerdict,
    patchRetestVerdict,
    hasStructured: primary.hasStructured,
  }
}

/**
 * Extract persisted `CompositeProofReceipt` records from `replaySpecs` and matching `retestRuns`
 * using structured `patchBrokeHopId` and `compositeVerdict` metadata (selecting the newest
 * authoritative finding-level retest by `createdAt` and falling back cleanly only for legacy
 * pre-Q8 records that lack structured fields).
 */
export function extractStoreCompositeReceipts(
  specRows: ReadonlyArray<typeof replaySpecs.$inferSelect>,
  retestRows: ReadonlyArray<typeof retestRuns.$inferSelect> = [],
  findingsById?: ReadonlyMap<string, { title?: string; severity?: string; cwe?: string | null }>,
  retestArtifactsById?: ReadonlyMap<string, Record<string, unknown>>,
): CompositeReceiptExportInput[] {
  const retestsByFinding = new Map<string, Array<typeof retestRuns.$inferSelect>>()
  for (const rt of retestRows) {
    const arr = retestsByFinding.get(rt.findingId) ?? []
    arr.push(rt)
    retestsByFinding.set(rt.findingId, arr)
  }
  for (const arr of retestsByFinding.values()) {
    if (arr.length > 1) {
      arr.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0))
    }
  }

  const extracted: CompositeReceiptExportInput[] = []
  for (const specRow of specRows) {
    const rawProof = specRow.proofReceipt as unknown
    if (!rawProof || typeof rawProof !== 'object') continue
    const obj = rawProof as Record<string, unknown>
    const candidate =
      obj.compositeReceipt ??
      (Array.isArray(obj.hops) && typeof obj.chainId === 'string' ? obj : undefined)
    if (!candidate) continue
    const parsed = compositeProofReceiptSchema.safeParse(candidate)
    if (!parsed.success) continue

    const findingMeta = findingsById?.get(specRow.findingId)
    const latestRetest = (retestsByFinding.get(specRow.findingId) ?? [])[0]
    const meta = resolveStructuredCompositeRetestMeta(obj, latestRetest, retestArtifactsById)
    const rawVer = obj.compositeVerification as
      | CompositeReceiptExportInput['verification']
      | undefined
    const hopActors =
      obj.hopActors && typeof obj.hopActors === 'object'
        ? (obj.hopActors as Record<string, string | null>)
        : undefined

    extracted.push({
      findingId: specRow.findingId,
      title: findingMeta?.title ?? null,
      severity: findingMeta?.severity ?? null,
      cwe: findingMeta?.cwe ?? null,
      receipt: parsed.data,
      ...(rawVer ? { verification: rawVer } : {}),
      ...(hopActors ? { hopActors } : {}),
      ...(meta.patchBrokeHopId ? { patchBrokeHopId: meta.patchBrokeHopId } : {}),
      ...(meta.patchRetestVerdict ? { patchRetestVerdict: meta.patchRetestVerdict } : {}),
      ...(meta.compositeVerdict ? { compositeVerdict: meta.compositeVerdict } : {}),
    })
  }
  return extracted
}

/**
 * Redact one finding's `retest_runs` rows into portable patch-retest proofs, preferring structured
 * composite retest metadata (row first, then linked `composite_patch_retest` artifacts).
 */
export function buildPortablePatchRetests(
  rows: ReadonlyArray<typeof retestRuns.$inferSelect>,
  retestArtifactsById: ReadonlyMap<string, Record<string, unknown>>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortablePatchRetestProof[] {
  return rows.map(rt => {
    const rtDirect = parseCompositeRetestObject(rt)
    let rtStruct = rtDirect
    if (!rtStruct.hasStructured) {
      for (const evId of rt.evidenceIds ?? []) {
        const art = retestArtifactsById.get(evId)
        if (art) {
          const parsed = parseCompositeRetestObject(art)
          if (parsed.hasStructured) {
            rtStruct = parsed
            break
          }
        }
      }
    }
    const effectiveVerdict = rtStruct.compositeVerdict
      ? mapCompositeVerdictToRetestVerdict(rtStruct.compositeVerdict)
      : rt.verdict
    const effectiveHopId = rtStruct.compositeVerdict
      ? rtStruct.compositeVerdict === 'fixed' && rtStruct.patchBrokeHopId
        ? scrubText(rtStruct.patchBrokeHopId, secrets, zdr)
        : null
      : rtStruct.hasStructured && effectiveVerdict === 'fixed' && rtStruct.patchBrokeHopId
        ? scrubText(rtStruct.patchBrokeHopId, secrets, zdr)
        : undefined
    return {
      retestId: rt.id,
      verdict: effectiveVerdict,
      summary: scrubText(rt.summary, secrets, zdr),
      exchangeIds: [...rt.exchangeIds],
      testedAt: new Date(rt.createdAt).toISOString(),
      ...(rtStruct.compositeVerdict ? { compositeVerdict: rtStruct.compositeVerdict } : {}),
      ...(effectiveHopId !== undefined ? { patchBrokeHopId: effectiveHopId } : {}),
    }
  })
}
