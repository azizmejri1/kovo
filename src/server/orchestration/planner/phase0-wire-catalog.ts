/**
 * Phase 0 -> run WorldState feed: every HTTP / browser discovery exchange Phase 0 observes is recorded straight into
 * the run's registered `WireTemplateCatalog` (opened by `Execution` before Phase 0, see `engine/run-world-state.ts`) as
 * it is captured, instead of waiting for the v9 seam's stored-exchange backfill.
 *
 * Invariants:
 *   - zero side effects when no live catalog is registered for `runId` (nothing is created or registered here);
 *   - zero cross-run leakage: the catalog is looked up strictly by the exchange's own run id;
 *   - the catalog keeps templates + entity IDs only and re-redacts every field with the run's secrets; response
 *     bodies are offered only when JSON-typed;
 *   - a catalog failure never breaks Phase 0 exchange recording (logged with the run id, never swallowed silently).
 */
import type { BrokerExchangeResult } from '../../boundary/transport/broker.ts'
import type { NamedSecret } from '../../redact.ts'
import { getRunWireCatalog } from '../../engine/wire-template-catalog.ts'

const JSON_MEDIA_RE = /\bjson\b/i

/** Record one Phase 0 exchange into the run's live catalog. Returns true when an exemplar was stored or upgraded. */
export function recordPhase0ExchangeInRunCatalog(
  runId: string,
  ex: Pick<BrokerExchangeResult, 'origin' | 'method' | 'pathAndQuery' | 'personaHandle' | 'status' | 'mediaType' | 'reqHeaders' | 'body' | 'bodyPreview'>,
  secrets: readonly NamedSecret[],
): boolean {
  const catalog = getRunWireCatalog(runId)
  if (!catalog || catalog.disposed) return false
  try {
    const body = typeof ex.body === 'string' && ex.body.length > 0 ? ex.body : ex.bodyPreview
    return catalog.record({
      origin: ex.origin, method: ex.method, path: ex.pathAndQuery, requestHeaders: ex.reqHeaders ?? {}, responseStatus: ex.status,
      ...(JSON_MEDIA_RE.test(ex.mediaType ?? '') && body ? { responseBody: body } : {}),
      personaLabel: ex.personaHandle?.trim() || 'anon', secrets,
    }) !== null
  } catch (err) {
    console.warn(`[phase0-wire-catalog] run ${runId}: catalog capture skipped: ${err instanceof Error ? err.name : 'error'}`)
    return false
  }
}
