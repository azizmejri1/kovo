/**
 * C14 Wave 2A: secret-free Operation Ledger row contract.
 *
 * Every request the scoped browser's single WireTap observes — sent, denied by policy, negotiated locally
 * (Apollo APQ), or failed at the broker — is recorded as ONE immutable shape-only row keyed on the request's
 * true origin (never the page origin). Rows carry the canonical Operation IR identity (`opKey`) plus
 * `ArgSlot` shapes (name / location / value type) and header NAMES only: zero raw argument values, header
 * values, query values, or bodies ever enter the ledger.
 */
import type { ArgSlot, ProtocolTransport } from '../../protocol/operation-ir.ts'

/** What happened to the observed request at the browser boundary. */
export type OperationDisposition =
  | 'sent'
  | 'denied_policy'
  | 'negotiated'
  | 'budget_exhausted'
  | 'quarantined'
  | 'failed_network'

/** Where the operation intent came from (`js_ast` rows are minted by bundle analysis, not the wire). */
export type OperationLedgerSource = 'wire' | 'denied_intent' | 'js_ast'

export interface OperationLedgerRow {
  /** Stable content-derived id (64-bit hex) of the row identity; identical observations dedupe onto it. */
  readonly ledgerId: string
  /** True request origin (`parsedUrl.origin`), never the page origin. */
  readonly origin: string
  readonly method: string
  /** Operation IR path template (dynamic id segments folded to `:id`; query never included). */
  readonly routeTemplate: string
  /** Canonical operation identity (`mintOperationKey(decodeProtocolRequest(...))`). */
  readonly opKey: string
  readonly transport: ProtocolTransport
  /** Media type only (parameters such as multipart boundaries are dropped). */
  readonly contentType?: string
  /** Shape-only argument slots (names + value types; never values). */
  readonly bodyShape: readonly ArgSlot[]
  /** Sorted, lowercased request header names (never values). */
  readonly headerNames: readonly string[]
  /** Persona the request would ride (null = anonymous / not attached). */
  readonly persona: string | null
  /** 64-bit affordance fingerprint of the UI state (page route) that issued the request. */
  readonly stateId: string
  readonly disposition: OperationDisposition
  /** Policy / guard reason code for non-`sent` dispositions (codes only, never free text). */
  readonly denyReason?: string
  readonly source: OperationLedgerSource
}

/** Structured truncation telemetry: the physical byte cap was hit and later distinct rows were dropped. */
export interface OperationLedgerTruncation {
  readonly code: 'ledger_truncated'
  readonly droppedRows: number
  readonly capBytes: number
}

export interface OperationLedgerSnapshot {
  readonly runId: string
  readonly rows: readonly OperationLedgerRow[]
  /** Origin-bucketed view of `rows` (insertion order preserved per origin). */
  readonly byOrigin: Readonly<Record<string, readonly OperationLedgerRow[]>>
  /** Repeat observations folded onto an existing row (`ledgerId` -> extra hit count). */
  readonly repeatHits: Readonly<Record<string, number>>
  readonly truncation: OperationLedgerTruncation | null
}
