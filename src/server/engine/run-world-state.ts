/**
 * Run-scoped v9 WorldState lifecycle (the run's `WireTemplateCatalog` + its `PersonaObjectLedger` feed).
 *
 * `Execution` opens the catalog BEFORE Phase 0 (`prepareRunForV9`) so every run-scoped capture
 * (`getRunWireCatalog(runId)`) lands in the catalog the live v9 seam later adopts. At seam build the catalog is
 * backfilled from the run's host-recorded (already redacted) Phase-0 exchanges and replayed into the ledger, so the
 * engine starts with a populated WorldState instead of waiting for its own traffic.
 *
 * Release is instance-aware: a superseded task can never tear down a newer task's catalog, and catalogs are keyed
 * per run (zero cross-run sharing). The `v9-wire-template-catalog` run disposer remains the final backstop.
 */
import type { NamedSecret } from '../redact.ts'
import type { Store } from '../store.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import { getRunWireCatalog, registerRunWireCatalog, unregisterRunWireCatalog, WireTemplateCatalog } from './wire-template-catalog.ts'

/** Newest stored exchanges replayed into the catalog at seam build (also `searchExchanges`' own hard row cap). */
export const STORED_EXCHANGE_BACKFILL_LIMIT = 100

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Register a fresh run catalog (always fresh, so a superseded task's teardown can never dispose this one). */
export function openV9RunWorldState(runId: string): WireTemplateCatalog {
  const catalog = new WireTemplateCatalog()
  registerRunWireCatalog(runId, catalog)
  return catalog
}

/** Instance-aware, idempotent release: unregister only while `catalog` is still the run's registered one; else dispose the orphan. */
export function releaseV9RunWorldState(runId: string, catalog: WireTemplateCatalog): void {
  if (getRunWireCatalog(runId) === catalog) { unregisterRunWireCatalog(runId); return }
  void catalog.dispose().catch((err: unknown) => console.warn(`[v9-worldstate] run ${runId}: wire catalog disposal failed: ${errorText(err)}`))
}

/**
 * Backfill the run catalog from host-recorded (already redacted) exchanges on approved origins (all origins when the
 * list is empty). Response previews are parsed only when JSON-typed; the catalog re-redacts and keeps templates +
 * entity IDs only. Returns the number of exemplars recorded or upgraded; a store failure is logged and yields 0.
 */
export function hydrateWireCatalogFromStoredExchanges(
  catalog: WireTemplateCatalog,
  storage: Pick<Store, 'searchExchanges'>,
  runId: string,
  approvedOrigins: readonly string[],
  secrets: readonly NamedSecret[],
): number {
  if (catalog.disposed || typeof storage.searchExchanges !== 'function') return 0
  const approved = new Set(approvedOrigins.map(o => o.toLowerCase()))
  let rows: ReturnType<Store['searchExchanges']>
  try { rows = storage.searchExchanges(runId, '', { limit: STORED_EXCHANGE_BACKFILL_LIMIT }) } catch (err) {
    console.warn(`[v9-worldstate] run ${runId}: stored exchange backfill skipped: ${errorText(err)}`)
    return 0
  }
  let recorded = 0
  for (const row of [...rows].reverse()) { // oldest first, so a later richer exemplar upgrades an earlier one
    if (approved.size > 0 && !approved.has(row.origin.toLowerCase())) continue
    const isJson = /\bjson\b/i.test(row.mediaType)
    const ex = catalog.record({
      origin: row.origin, method: row.method, path: row.pathAndQuery, requestHeaders: row.reqHeaders ?? {}, responseStatus: row.status,
      ...(isJson && row.bodyPreview ? { responseBody: row.bodyPreview } : {}), personaLabel: row.personaHandle?.trim() || 'anon', secrets,
    })
    if (ex) recorded += 1
  }
  return recorded
}

/**
 * Seam-side adoption: the live catalog opened before Phase 0 (or a freshly registered one on resume / direct seam
 * builds), backfilled from stored exchanges, replayed into `personaLedger`, then subscribed for live captures.
 */
export function adoptV9RunWorldState(input: {
  readonly runId: string
  readonly storage: Pick<Store, 'searchExchanges'>
  readonly approvedOrigins: readonly string[]
  readonly secrets: readonly NamedSecret[]
  readonly personaLedger: PersonaObjectLedger
}): WireTemplateCatalog {
  const existing = getRunWireCatalog(input.runId)
  const catalog = existing && !existing.disposed ? existing : openV9RunWorldState(input.runId)
  hydrateWireCatalogFromStoredExchanges(catalog, input.storage, input.runId, input.approvedOrigins, input.secrets)
  input.personaLedger.hydrateFromWireExemplars(catalog.snapshot(), input.secrets)
  catalog.onRecord(ex => { input.personaLedger.hydrateFromWireExemplars([ex], input.secrets) })
  return catalog
}
