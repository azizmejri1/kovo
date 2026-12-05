import { createHash } from 'node:crypto'
import type { BrokerExchangeResult } from '../../../boundary/transport/broker.ts'
import type { ParamLocation } from '../../../../domain.ts'

export const HTTP_METHOD_SET = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])

// ---------------------------------------------------------------------------------------------
// Soft-404 / SPA catch-all calibration
// ---------------------------------------------------------------------------------------------

export interface SoftNotFoundCalibration {
  statuses: number[]
  mediaTypes: string[]
  lengths: number[]
  signatures: string[]
}

/** Structural hash of a response body: strips volatile ids/digits and collapses whitespace. */
export function bodyStructuralSignature(body: string): string {
  const normalized = body
    .slice(0, 64 * 1024)
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
    .replace(/\b[0-9a-f]{16,}\b/gi, '<hex>')
    .replace(/\d+/g, '<n>')
    .replace(/\s+/g, ' ')
    .trim()
  return createHash('sha256').update(normalized).digest('hex').slice(0, 16)
}

/** True when a response structurally matches a calibrated soft-404 / SPA catch-all probe. */
export function isSoftNotFound(
  calibration: SoftNotFoundCalibration,
  ex: Pick<BrokerExchangeResult, 'status' | 'mediaType' | 'body'>,
): boolean {
  if (calibration.statuses.length === 0) return false
  const ranked = calibration.statuses
    .map((status, i) => ({
      status,
      media: calibration.mediaTypes[i] ?? '',
      len: calibration.lengths[i] ?? 0,
      sig: calibration.signatures[i] ?? '',
    }))
    .filter(entry => entry.status === ex.status && entry.media === ex.mediaType)
  if (ranked.length === 0) return false
  const signature = bodyStructuralSignature(ex.body)
  for (const entry of ranked) {
    if (entry.sig && entry.sig === signature) return true
    const tolerance = Math.max(32, Math.round(entry.len * 0.02))
    if (Math.abs(entry.len - ex.body.length) <= tolerance) return true
  }
  return false
}

// ---------------------------------------------------------------------------------------------
// Parameter discovery: provenance, confidence and generic candidate derivation
// ---------------------------------------------------------------------------------------------
//
// Layer-2 surfaces are randomized: a held-out app may rename a search/filter parameter that the
// crawler never sees verbatim. Recon therefore records *where a name came from* and how much the
// evidence supports it. Only an `observed` name (seen on the wire, declared by the target, or
// verified by a response differential) is treated as surface truth. An `inferred` name exists to
// let the deterministic floor form a hypothesis; the floor still has to prove the differential, so
// a wrong inferred name ends as `inconclusive`/`hypothesis_miss`, never as a finding.

export type ParamProvenance = 'observed' | 'inferred_bundle' | 'inferred_html' | 'inferred_ast'

export interface DiscoveredParamCandidate {
  name: string
  location: ParamLocation
  /**
   * Explicit, preserved provenance tag:
   *  - `observed[:detail]` — seen on the wire or declared by the target (link query key, form
   *    field, redirect query key, OpenAPI/route-map declaration, validation body hint);
   *  - `inferred_bundle[:sensitive]` — visible in shipped client JS;
   *  - `inferred_html[:sensitive]` — inferred from an HTML/JSON document field or route semantics;
   *  - `inferred_ast[:sensitive]` — harvested from a parsed request/AST shape.
   * The optional `:sensitive` suffix means a bounded control-vs-probe differential showed the
   * target reads the name. It is still not a confirmation: `verifyReceipt`/oracle invariants must
   * prove the value crossed a security boundary.
   */
  source: string
}

/** Provenance rank for deterministic ordering (observed first, then inferred families). */
const PROVENANCE_RANK: Record<ParamProvenance, number> = {
  observed: 0,
  inferred_bundle: 1,
  inferred_html: 2,
  inferred_ast: 3,
}

function legacyInferredProvenance(raw: string): ParamProvenance {
  if (raw.includes('bundle') || raw.includes('xhr') || raw.includes('graphql'))
    return 'inferred_bundle'
  if (raw.includes('response_field') || raw.includes('route_vocabulary') || raw.includes('html'))
    return 'inferred_html'
  return 'inferred_ast'
}

/** True when a bounded sensitivity differential showed the target reads this name. */
export function paramSourceSensitivityPassed(source: string): boolean {
  return /:sensitive\b/i.test(source)
}

/**
 * Observed vs inferred. Wire/declaration evidence is `observed`. Anything that only exists in
 * shipped client code, a document field, or a parsed shape is one of the explicit inferred tags,
 * even after it passes a sensitivity check.
 */
export function paramProvenanceOfSource(source: string): ParamProvenance {
  const raw = source.toLowerCase()
  if (raw.startsWith('observed:') || raw === 'observed') return 'observed'
  if (raw.startsWith('js_ast') || raw.startsWith('inferred_ast')) return 'inferred_ast'
  if (raw.startsWith('inferred_bundle')) return 'inferred_bundle'
  if (raw.startsWith('inferred_html')) return 'inferred_html'
  if (raw.startsWith('inferred:')) return legacyInferredProvenance(raw)
  // Legacy declaration/wire sources.
  return 'observed'
}

/** Total order for discovered parameters: provenance rank, then name/location/source. */
export function compareDiscoveredParams(
  a: DiscoveredParamCandidate,
  b: DiscoveredParamCandidate,
): number {
  const rankA = PROVENANCE_RANK[paramProvenanceOfSource(a.source)]
  const rankB = PROVENANCE_RANK[paramProvenanceOfSource(b.source)]
  if (rankA !== rankB) return rankA - rankB
  return (
    a.name.localeCompare(b.name) ||
    a.location.localeCompare(b.location) ||
    a.source.localeCompare(b.source)
  )
}

export interface ParamDiscoveryEndpointMetric {
  endpoint: string
  observed: number
  inferred: number
  sensitivityPassed: number
  byProvenance: Record<ParamProvenance, number>
  bySource: Record<string, number>
}

export interface ParamDiscoverySummary {
  endpoints: ParamDiscoveryEndpointMetric[]
  totals: {
    observed: number
    inferred: number
    sensitivityPassed: number
    byProvenance: Record<ParamProvenance, number>
    bySource: Record<string, number>
  }
}

export const emptyProvenanceCounts = (): Record<ParamProvenance, number> => ({
  observed: 0,
  inferred_bundle: 0,
  inferred_html: 0,
  inferred_ast: 0,
})
