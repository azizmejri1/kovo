/**
 * C14 Wave 2B: pure per-origin fold over the run's {@link OperationLedgerRow}s.
 *
 * Rows are bucketed STRICTLY by their true request origin (`row.origin`, minted by the WireTap from the
 * request URL, never the page origin): an `api.lab` call issued from an `app.lab` page folds into the
 * `api.lab` bucket only. There is no HTML gate — API-only origins that never served a document (and were
 * therefore skipped by the browser crawl) still receive every operation the SPA issued against them.
 *
 * `foldOperationLedger` is pure (no I/O, inputs untouched). `persistLedgerFold` is the single applier that
 * turns a fold into endpoint + parameter rows on each bucket's own origin.
 */
import type { EndpointSource, ParamLocation } from '../../../domain.ts'
import type { OperationDisposition, OperationLedgerRow } from '../../core/discovery/operation-ledger-types.ts'
import type { ArgSlot, ProtocolTransport } from '../../protocol/operation-ir.ts'
import type { EndpointRow, Store } from '../../store.ts'

const ANONYMOUS = 'anonymous'

export interface FoldedOperation {
  readonly opKey: string
  readonly method: string
  readonly routeTemplate: string
  readonly transport: ProtocolTransport
  readonly contentType?: string
  /** `location:name` -> shape-only slot. */
  readonly argSlots: ReadonlyMap<string, ArgSlot>
  readonly dispositions: ReadonlySet<OperationDisposition>
  readonly personas: ReadonlySet<string>
}

export interface OriginOperationFold {
  readonly origin: string
  readonly rowCount: number
  /** `opKey` -> folded operation (first-seen order). */
  readonly operations: ReadonlyMap<string, FoldedOperation>
  readonly stateIds: ReadonlySet<string>
}

interface MutableOperation {
  opKey: string
  method: string
  routeTemplate: string
  transport: ProtocolTransport
  contentType?: string
  argSlots: Map<string, ArgSlot>
  dispositions: Set<OperationDisposition>
  personas: Set<string>
}

interface MutableBucket {
  origin: string
  rowCount: number
  operations: Map<string, MutableOperation>
  stateIds: Set<string>
}

/** Stable identity of one argument slot within an operation. */
function argSlotKey(slot: Pick<ArgSlot, 'location' | 'name'>): string {
  return `${slot.location}:${slot.name}`
}

function foldRow(bucket: MutableBucket, row: OperationLedgerRow): void {
  bucket.rowCount += 1
  bucket.stateIds.add(row.stateId)
  let op = bucket.operations.get(row.opKey)
  if (!op) {
    op = {
      opKey: row.opKey,
      method: row.method,
      routeTemplate: row.routeTemplate,
      transport: row.transport,
      ...(row.contentType ? { contentType: row.contentType } : {}),
      argSlots: new Map(),
      dispositions: new Set(),
      personas: new Set(),
    }
    bucket.operations.set(row.opKey, op)
  }
  if (!op.contentType && row.contentType) op.contentType = row.contentType
  for (const slot of row.bodyShape) {
    const key = argSlotKey(slot)
    if (!op.argSlots.has(key)) op.argSlots.set(key, slot)
  }
  op.dispositions.add(row.disposition)
  op.personas.add(row.persona ?? ANONYMOUS)
}

/**
 * Fold ledger rows into per-origin buckets keyed on each row's TRUE origin. `include` optionally restricts
 * the fold (e.g. to the UI states one crawl visited). Pure: identical input -> identical output.
 */
export function foldOperationLedger(
  rows: readonly OperationLedgerRow[],
  include?: (row: OperationLedgerRow) => boolean,
): ReadonlyMap<string, OriginOperationFold> {
  const buckets = new Map<string, MutableBucket>()
  for (const row of rows) {
    if (include && !include(row)) continue
    let bucket = buckets.get(row.origin)
    if (!bucket) {
      bucket = { origin: row.origin, rowCount: 0, operations: new Map(), stateIds: new Set() }
      buckets.set(row.origin, bucket)
    }
    foldRow(bucket, row)
  }
  return buckets
}

/** Map an Operation IR slot onto the endpoint-param location vocabulary. */
function paramLocationOf(slot: ArgSlot, op: Pick<FoldedOperation, 'transport' | 'contentType'>): ParamLocation {
  if (slot.location !== 'body') return slot.location
  if (op.transport === 'graphql') return 'graphql_var'
  const media = op.contentType ?? ''
  if (media.includes('json')) return 'json'
  if (media.includes('xml')) return 'xml'
  return 'form'
}

export interface LedgerFoldSink {
  readonly storage: Pick<Store, 'upsertEndpoint' | 'upsertEndpointParam'>
  readonly runId: string
  readonly scopeRevision: number
  readonly source: EndpointSource
  /** Scope gate per bucket origin (folded origins outside the grant are never written). */
  readonly canRead: (origin: string) => boolean
  readonly riskScore: (method: string, pathTemplate: string) => number
}

/** Persist each origin bucket onto ITS OWN origin; returns written endpoint / param counts. */
export function persistLedgerFold(fold: ReadonlyMap<string, OriginOperationFold>, sink: LedgerFoldSink): { endpoints: number; params: number } {
  let endpoints = 0
  let params = 0
  for (const bucket of fold.values()) {
    if (!sink.canRead(bucket.origin)) continue
    for (const op of bucket.operations.values()) {
      const ep: EndpointRow = sink.storage.upsertEndpoint({
        runId: sink.runId,
        scopeRevision: sink.scopeRevision,
        origin: bucket.origin,
        method: op.method,
        pathTemplate: op.routeTemplate,
        source: sink.source,
        riskScore: sink.riskScore(op.method, op.routeTemplate),
      })
      endpoints += 1
      for (const slot of op.argSlots.values()) {
        sink.storage.upsertEndpointParam({
          runId: sink.runId,
          endpointId: ep.id,
          name: slot.name,
          location: paramLocationOf(slot, op),
          inferredType: slot.valueType,
          source: sink.source,
        })
        params += 1
      }
    }
  }
  return { endpoints, params }
}
