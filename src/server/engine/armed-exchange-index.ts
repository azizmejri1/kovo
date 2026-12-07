/**
 * C26 W1: O(1) exchange-reference index kept beside the swarm session's append-only `exchanges` log
 * (`layer: engine`). Long, high-concurrency runs record thousands of exchanges; id-collision checks and
 * exchange-reference resolution must never degrade into a linear scan of that log per call (quadratic over a run).
 */
import type { ArmedExchangeRecord } from './option7-tools.ts'

export class ArmedExchangeIndex {
  /** `exchangeId` and `hostExchangeId` aliases -> record; the first record claiming a reference keeps it. */
  private readonly byRef = new Map<string, ArmedExchangeRecord>()

  /** True when `ref` already names a recorded exchange (by `exchangeId` or `hostExchangeId`). */
  has(ref: string): boolean {
    return this.byRef.has(ref)
  }

  /**
   * Resolve an exchange reference exactly like the first-match scan
   * `exchanges.find(e => e.exchangeId === ref || e.hostExchangeId === ref)`: records are indexed in append order and
   * a reference is never re-pointed, so the earliest record wins.
   */
  get(ref: string): ArmedExchangeRecord | undefined {
    return this.byRef.get(ref)
  }

  /** Index one appended record under its `exchangeId` and (when distinct) its `hostExchangeId`. */
  add(rec: ArmedExchangeRecord): void {
    for (const ref of [rec.exchangeId, rec.hostExchangeId]) {
      if (ref !== undefined && !this.byRef.has(ref)) this.byRef.set(ref, rec)
    }
  }
}
