/**
 * Compile-time type-parity helpers shared by the `tests/golden-*.test.ts` characterization suites.
 * (Non-test helper: lives under `tests/golden/` and never contains `*.test.ts` files.)
 */

/** Strict identity: `true` only when TypeScript considers `A` and `B` the identical type. */
export type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false

/** `true` when `A` and `B` are mutually assignable. */
export type MutuallyAssignable<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false

/** `true` when both types expose exactly the same property keys (required + optional). */
export type SameKeys<A, B> = [keyof A] extends [keyof B] ? ([keyof B] extends [keyof A] ? true : false) : false

/** Structural parity: mutually assignable AND identical key sets (catches added/removed optional fields). */
export type Parity<A, B> = MutuallyAssignable<A, B> extends true ? SameKeys<A, B> : false

/** Runtime no-op whose type argument must resolve to `true`; a drift fails `tsc --noEmit`. */
export function assertTrue<T extends true>(): T | undefined {
  return undefined
}

/** JSON wire round-trip (drops `undefined` members exactly like `JSON.stringify` on the wire). */
export function jsonRoundTrip<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}
