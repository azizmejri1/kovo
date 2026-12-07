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
 *
 * C24 W0-A: each catalog owns the run's Plane-1 `CapturedWireVault` (opened with the catalog, so Phase-0 captures are
 * kept losslessly); `composeRun` binds it onto `RunGraph.capturedWireVault` via `resolveRunCapturedWireVault`.
 */
import { STORED_EXCHANGE_BACKFILL_BUDGET } from '../core/budgets/run-safety-budgets-workload.ts'
import type { NamedSecret } from '../redact.ts'
import type { Store } from '../store.ts'
import type { CapturedWireVault } from './captured-wire-vault.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import { getRunWireCatalog, registerRunWireCatalog, unregisterRunWireCatalog, WireTemplateCatalog } from './wire-template-catalog.ts'

/** Store surface the WorldState backfill reads (and reports truncation through, when it carries a run-event sink). */
export type WorldStateStore = Pick<Store, 'searchExchanges'> & Partial<Pick<Store, 'event'>>
type StoredExchangeRow = ReturnType<Store['searchExchanges']>[number]

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Secret-free structured run event (counts only); a closed store is logged, never thrown into seam build. */
function emitWorldStateEvent(
  storage: WorldStateStore, runId: string, kind: string, message: string, detail: Record<string, unknown>,
): void {
  try { storage.event?.(runId, kind, message, detail) } catch (err) {
    console.warn(`[v9-worldstate] run ${runId}: ${kind} event dropped: ${errorText(err)}`)
  }
}

/**
 * Newest stored exchanges (at most `STORED_EXCHANGE_BACKFILL_BUDGET.maxRows`), oldest first. The store serves pages of
 * at most `storePageRows`: a saturated run-wide page fans out one page per approved origin; a page that stays
 * saturated, or a reached ceiling, is reported as `v9.worldstate.backfill_truncated`.
 */
function readStoredExchangeBackfill(
  storage: WorldStateStore, runId: string, approvedOrigins: readonly string[],
): StoredExchangeRow[] {
  const { maxRows, storePageRows } = STORED_EXCHANGE_BACKFILL_BUDGET
  const rows: StoredExchangeRow[] = []
  const seen = new Set<string>()
  const scopes: Array<string | null> = [null]
  let saturatedScopes = 0
  let pagesRead = 0
  for (; pagesRead < scopes.length && rows.length < maxRows; pagesRead++) {
    const origin = scopes[pagesRead]
    const page = storage.searchExchanges(runId, '', { limit: maxRows, ...(origin ? { origin } : {}) })
    const saturated = page.length >= Math.min(maxRows, storePageRows)
    if (saturated && origin === null && approvedOrigins.length > 1) scopes.push(...approvedOrigins)
    else if (saturated) saturatedScopes += 1
    // Fan-out pages overlap the run-wide page: dedupe them by exchange id.
    for (const row of page) {
      if (rows.length >= maxRows || (pagesRead > 0 && seen.has(row.id))) continue
      seen.add(row.id)
      rows.push(row)
    }
  }
  if (saturatedScopes > 0 || rows.length >= maxRows) {
    emitWorldStateEvent(storage, runId, 'v9.worldstate.backfill_truncated',
      `Stored-exchange backfill kept ${rows.length} row(s); ${saturatedScopes} store page(s) saturated.`,
      { rows: rows.length, maxRows, storePageRows, saturatedScopes, pagesRead })
  }
  // Pages are newest first: reverse, then a stable sort keeps same-instant rows in that oldest-first order.
  return rows.reverse().sort((a, b) => a.createdAt - b.createdAt)
}

/** Register a fresh run catalog (always fresh, so a superseded task's teardown can never dispose this one). */
export function openV9RunWorldState(runId: string): WireTemplateCatalog {
  const catalog = new WireTemplateCatalog()
  registerRunWireCatalog(runId, catalog)
  return catalog
}

/**
 * The run's Plane-1 vault, bound to `runId`: the live catalog's vault (opened before Phase 0) or, when no live
 * catalog exists (resume / direct composition), a freshly registered catalog's vault that the seam later adopts.
 */
export function resolveRunCapturedWireVault(runId: string): CapturedWireVault {
  const existing = getRunWireCatalog(runId)
  const catalog = existing && !existing.disposed ? existing : openV9RunWorldState(runId)
  catalog.vault.bindRun(runId)
  return catalog.vault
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
  storage: WorldStateStore,
  runId: string,
  approvedOrigins: readonly string[],
  secrets: readonly NamedSecret[],
): number {
  if (catalog.disposed || typeof storage.searchExchanges !== 'function') return 0
  const approved = new Set(approvedOrigins.map(o => o.toLowerCase()))
  let rows: StoredExchangeRow[]
  try { rows = readStoredExchangeBackfill(storage, runId, approvedOrigins) } catch (err) {
    console.warn(`[v9-worldstate] run ${runId}: stored exchange backfill skipped: ${errorText(err)}`)
    return 0
  }
  let recorded = 0
  for (const row of rows) { // oldest first, so a later richer exemplar upgrades an earlier one
    if (approved.size > 0 && !approved.has(row.origin.toLowerCase())) continue
    // JSON and Next.js Flight (`text/x-component`) previews both carry entity IDs; the catalog decodes either.
    const decodable = /\bjson\b|^text\/x-component\b/i.test(row.mediaType)
    const respHeaders = row.respHeaders ?? {}
    const hasContentType = Object.keys(respHeaders).some(k => k.toLowerCase() === 'content-type')
    const responseHeaders = hasContentType || !row.mediaType ? respHeaders : { ...respHeaders, 'content-type': row.mediaType }
    const ex = catalog.record({
      origin: row.origin, method: row.method, path: row.pathAndQuery, requestHeaders: row.reqHeaders ?? {}, responseStatus: row.status,
      responseHeaders, ...(decodable && row.bodyPreview ? { responseBody: row.bodyPreview } : {}),
      personaLabel: row.personaHandle?.trim() || 'anon', hostExchangeId: row.id, secrets,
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
  readonly storage: WorldStateStore
  readonly approvedOrigins: readonly string[]
  readonly secrets: readonly NamedSecret[]
  readonly personaLedger: PersonaObjectLedger
}): WireTemplateCatalog {
  const existing = getRunWireCatalog(input.runId)
  const catalog = existing && !existing.disposed ? existing : openV9RunWorldState(input.runId)
  catalog.onTruncated(stats => emitWorldStateEvent(input.storage, input.runId, 'v9.worldstate.catalog_truncated',
    `Wire catalog reached ${stats.maxExemplars} exemplars over ${stats.observedOps} observed op(s).`, { ...stats }))
  hydrateWireCatalogFromStoredExchanges(catalog, input.storage, input.runId, input.approvedOrigins, input.secrets)
  input.personaLedger.hydrateFromWireExemplars(catalog.snapshot(), input.secrets)
  catalog.onRecord(ex => { input.personaLedger.hydrateFromWireExemplars([ex], input.secrets) })
  return catalog
}
