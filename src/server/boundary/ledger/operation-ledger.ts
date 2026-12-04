/**
 * C14 Wave 2A: run-scoped, origin-bucketed Operation Ledger.
 *
 * The scoped browser's single WireTap decodes every intercepted request's intent through the Operation IR
 * (`decodeProtocolRequest` + `mintOperationKey`, read-only) BEFORE policy evaluation and records one
 * immutable, shape-only {@link OperationLedgerRow} per distinct observation — for sent AND denied requests —
 * keyed on the true request origin. Rows never carry raw values: argument slots are names + value types,
 * headers are names only, and every free-text field is passed through the run's secret redactor.
 *
 * Bounded by a PHYSICAL byte budget (not an item count); once hit, further distinct rows are dropped and the
 * ledger reports structured `ledger_truncated` telemetry. Ledgers are disposed with their run
 * (`registerRunDisposer`).
 */
import { createHash } from 'node:crypto'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { ArgSlot, ProtocolTransport } from '../../protocol/operation-ir.ts'
import { mintOperationKey } from '../../protocol/operation-key.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import type {
  OperationDisposition,
  OperationLedgerRow,
  OperationLedgerSnapshot,
  OperationLedgerSource,
  OperationLedgerTruncation,
} from '../../core/discovery/operation-ledger-types.ts'

/** Physical per-run ledger budget (serialized row bytes). */
const MAX_OPERATION_LEDGER_BYTES = 4 * 1024 * 1024
/** Bodies above this size are keyed on method + path only (no body decode) to bound per-request CPU. */
const MAX_INTENT_DECODE_BODY_BYTES = 1024 * 1024

/** Decoded, shape-only request intent (everything a row needs except the boundary outcome). */
export interface OperationIntent {
  readonly origin: string
  readonly method: string
  readonly routeTemplate: string
  readonly opKey: string
  readonly transport: ProtocolTransport
  readonly isReadOperation: boolean
  readonly contentType?: string
  readonly bodyShape: readonly ArgSlot[]
  readonly headerNames: readonly string[]
}

const MULTIPART_PART_NAME_RE = /content-disposition:\s*form-data;([^\r\n]*)/gi
const MULTIPART_NAME_RE = /(?:^|;)\s*name="([^"\r\n]*)"/i
const MULTIPART_FILENAME_RE = /(?:^|;)\s*filename\*?=/i

/** Shape-only multipart slots: part names + `file`/`string` value type (part bodies are never read). */
function multipartSlots(body: string): ArgSlot[] {
  const out: ArgSlot[] = []
  const seen = new Set<string>()
  for (const match of body.matchAll(MULTIPART_PART_NAME_RE)) {
    const params = match[1] ?? ''
    const name = MULTIPART_NAME_RE.exec(params)?.[1]
    if (!name || seen.has(name)) continue
    seen.add(name)
    out.push({ name, location: 'body', valueType: MULTIPART_FILENAME_RE.test(params) ? 'file' : 'string' })
  }
  return out
}

function headerValueCI(headers: Readonly<Record<string, string>>, name: string): string {
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === name) return v
  return ''
}

/**
 * Decode a wire request into its canonical, shape-only operation intent. Pure and total: malformed bodies fall
 * back to the REST key. `secrets` redact the template/key/slot names so persona material can never leak into
 * the ledger even when an app embeds tokens in its paths.
 */
export function decodeOperationIntent(input: {
  readonly url: URL
  readonly method: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
  readonly secrets: readonly NamedSecret[]
}): OperationIntent {
  const body = input.body ?? undefined
  const decodable = body === undefined || body.length <= MAX_INTENT_DECODE_BODY_BYTES
  const decoded = decodeProtocolRequest({
    origin: input.url.origin,
    method: input.method,
    path: `${input.url.pathname}${input.url.search}`,
    headers: input.headers,
    ...(decodable && body !== undefined ? { body } : {}),
  })
  const mediaType = headerValueCI(input.headers, 'content-type').split(';', 1)[0]!.trim().toLowerCase()
  const decodedSlots = decoded.argSlots
  const bodyShape = decodable && body !== undefined && mediaType.startsWith('multipart/') && !decodedSlots.some(s => s.location === 'body')
    ? [...decodedSlots, ...multipartSlots(body)]
    : decodedSlots
  const clean = (text: string) => redact(text, input.secrets)
  return {
    origin: input.url.origin,
    method: decoded.key.method,
    routeTemplate: clean(decoded.key.pathTemplate),
    opKey: clean(mintOperationKey(decoded)),
    transport: decoded.transport,
    isReadOperation: decoded.isReadOperation,
    ...(mediaType ? { contentType: mediaType } : {}),
    bodyShape: Object.freeze(bodyShape.map(slot => Object.freeze({ name: clean(slot.name), location: slot.location, valueType: slot.valueType }))),
    headerNames: Object.freeze([...new Set(Object.keys(input.headers).map(name => name.toLowerCase()))].sort()),
  }
}

/** Boundary outcome attached to a decoded intent when it is recorded. */
export interface OperationOutcome {
  readonly persona: string | null
  readonly stateId: string
  readonly disposition: OperationDisposition
  readonly denyReason?: string
  readonly source: OperationLedgerSource
}

function rowIdentity(intent: OperationIntent, outcome: OperationOutcome): string {
  return JSON.stringify([
    intent.origin, intent.method, intent.opKey, intent.transport, intent.contentType ?? '',
    intent.bodyShape.map(s => `${s.location}:${s.name}:${s.valueType}`), intent.headerNames,
    outcome.persona, outcome.stateId, outcome.disposition, outcome.denyReason ?? '', outcome.source,
  ])
}

/** Run-scoped ledger: dedupes identical observations, buckets by true origin, bounded by bytes. */
export class OperationLedger {
  readonly runId: string
  readonly capBytes: number
  private readonly rowsById = new Map<string, OperationLedgerRow>()
  private readonly hits = new Map<string, number>()
  private usedBytes = 0
  private droppedRows = 0

  constructor(runId: string, capBytes: number = MAX_OPERATION_LEDGER_BYTES) {
    this.runId = runId
    this.capBytes = capBytes
  }

  /** Record one observation; returns the (possibly pre-existing) row, or null when the byte budget dropped it. */
  record(intent: OperationIntent, outcome: OperationOutcome): OperationLedgerRow | null {
    const identity = rowIdentity(intent, outcome)
    const ledgerId = createHash('sha256').update(identity).digest('hex').slice(0, 16)
    const existing = this.rowsById.get(ledgerId)
    if (existing) {
      this.hits.set(ledgerId, (this.hits.get(ledgerId) ?? 0) + 1)
      return existing
    }
    const row: OperationLedgerRow = Object.freeze({
      ledgerId,
      origin: intent.origin,
      method: intent.method,
      routeTemplate: intent.routeTemplate,
      opKey: intent.opKey,
      transport: intent.transport,
      ...(intent.contentType ? { contentType: intent.contentType } : {}),
      bodyShape: intent.bodyShape,
      headerNames: intent.headerNames,
      persona: outcome.persona,
      stateId: outcome.stateId,
      disposition: outcome.disposition,
      ...(outcome.denyReason ? { denyReason: outcome.denyReason } : {}),
      source: outcome.source,
    })
    const bytes = Buffer.byteLength(JSON.stringify(row))
    if (this.usedBytes + bytes > this.capBytes) {
      if (this.droppedRows === 0) {
        console.warn(JSON.stringify({ event: 'ledger_truncated', capBytes: this.capBytes, usedBytes: this.usedBytes }))
      }
      this.droppedRows += 1
      return null
    }
    this.usedBytes += bytes
    this.rowsById.set(ledgerId, row)
    return row
  }

  truncation(): OperationLedgerTruncation | null {
    return this.droppedRows > 0 ? { code: 'ledger_truncated', droppedRows: this.droppedRows, capBytes: this.capBytes } : null
  }

  snapshot(): OperationLedgerSnapshot {
    const rows = [...this.rowsById.values()]
    const byOrigin: Record<string, OperationLedgerRow[]> = {}
    for (const row of rows) (byOrigin[row.origin] ??= []).push(row)
    return Object.freeze({
      runId: this.runId,
      rows: Object.freeze(rows),
      byOrigin: Object.freeze(byOrigin),
      repeatHits: Object.freeze(Object.fromEntries(this.hits)),
      truncation: this.truncation(),
    })
  }
}

const ledgersByRun = new Map<string, OperationLedger>()
registerRunDisposer('operation-ledger:run-ledgers', runId => { ledgersByRun.delete(runId) })

/** The run's ledger (created on first use); disposed with the run via `registerRunDisposer`. */
export function operationLedgerForRun(runId: string): OperationLedger {
  const key = runId.trim()
  let ledger = ledgersByRun.get(key)
  if (!ledger) {
    ledger = new OperationLedger(key)
    ledgersByRun.set(key, ledger)
  }
  return ledger
}
