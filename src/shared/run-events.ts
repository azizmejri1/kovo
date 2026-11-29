/**
 * Versioned run-event SSE contract (`RunEventDto`, `v: 1`) shared by the host route and the UI.
 *
 * Type-only (zero runtime values) so it is safe in both bundles. It captures the contract that
 * `GET /api/runs/:runId/events` (`src/routes/api.runs.$runId.events.ts`) streams today and that
 * the run workspace (`src/components/run/data.tsx` / `model.ts`) consumes:
 *
 *  - Stream preamble: one `retry: 700` reconnect hint.
 *  - Event frames: `id: <event id>\ndata: <JSON RunEventWireV1>\n\n`, ascending by `id`, batched
 *    at most 1000 rows per store read; `Last-Event-ID` (or `?since=`) resumes after a cursor.
 *  - Keepalive comments (`: keepalive`) after 15s of write inactivity.
 *
 * The wire row does not carry `runId` (the route is run-scoped); the UI boundary normalizes it to
 * `RunEventV1` (`runId: string | null`). `kind` is an open dotted namespace (`run.*`, `finding.*`,
 * `report.*`, `project.*`, plus exact lifecycle kinds), so payloads stay `Record<string, unknown>`.
 *
 * Structural parity with the store row type and the UI `RunEvent` interface is enforced at compile
 * time by `tests/golden-run-event-dto.test.ts`. Bump `RunEventDtoVersion` on any breaking change.
 */

/** Current run-event DTO contract version. */
export type RunEventDtoVersion = 1

/** One run event row exactly as JSON-serialized into an SSE `data:` line (v1). */
export interface RunEventWireV1 {
  /** Positive, strictly increasing per-run cursor; mirrored in the SSE `id:` field. */
  id: number
  kind: string
  message: string
  detail: Record<string, unknown>
  /** Epoch milliseconds. */
  createdAt: number
}

/** Run event after the UI boundary normalizes a wire row (v1). */
export interface RunEventV1 extends RunEventWireV1 {
  runId: string | null
}

/** Version-tagged run event DTO; `v` is the discriminant for future contract revisions. */
export interface RunEventDtoV1 extends RunEventV1 {
  v: 1
}

/** Discriminated union of every supported run-event DTO revision. */
export type RunEventDto = RunEventDtoV1

/** Parsed SSE frame variants emitted by the run-event stream. */
export type RunEventStreamFrame =
  | { type: 'retry'; retryMs: 700 }
  | { type: 'keepalive' }
  | { type: 'event'; id: number; data: RunEventWireV1 }

