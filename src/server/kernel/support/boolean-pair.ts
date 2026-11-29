/**
 * Pure R3-05 confirmation-kernel host-minted boolean pair primitives (W4-A3, R4-C-1 / R3-C-4).
 *
 * Boolean predicate pairs are minted ONLY through the kernel host-minted oracle seam
 * (`defaultHostMintedOracle.mintBooleanPair`, which registers and binds every pair). W4-A3 retired the
 * former standalone, unregistered mint fallback (a second minting path never used in production), so
 * `mintHostBooleanPair` requires the oracle. This module also holds the canonical predicate parity guard.
 */
import { verifyBooleanArmBaseParityCore } from '../../proof-kernel/boolean-differential.ts'
import type { HostMintedBooleanPairChallenge } from '../../proof-receipt.ts'

export type BooleanPairStyle = 'numeric' | 'single_quote' | 'double_quote'

export interface HostMintedBooleanPair {
  readonly challengeId: string
  readonly baseValue: string
  readonly style: BooleanPairStyle
  readonly param?: string | null
  readonly trueSuffix: string
  readonly falseSuffix: string
  readonly trueValue: string
  readonly falseValue: string
  readonly mintedAtMs: number
}

/** Shape of the kernel host-minted oracle seam that registers + binds every minted boolean pair. */
export interface BooleanPairMintOracle {
  mintBooleanPair(
    baseValue: string,
    opts?: { style?: BooleanPairStyle; param?: string | null },
  ): HostMintedBooleanPairChallenge
}

/**
 * R4-C-1 / R3-C-4: Mint a host-owned boolean predicate pair bound to a non-empty `baseValue` through the
 * kernel oracle seam (e.g. `defaultHostMintedOracle`) so the minted pair is registered in the kernel
 * oracle; the oracle enforces the equal-length, same-character-multiset digit-permutation invariants.
 * Fails closed on an empty / non-string base value or a missing oracle (no unregistered fallback mint).
 */
export function mintHostBooleanPair(
  baseValue: string,
  options: { style?: BooleanPairStyle; param?: string | null; oracle: BooleanPairMintOracle },
): HostMintedBooleanPair {
  if (typeof baseValue !== 'string' || baseValue.trim().length === 0) {
    throw new Error('mintHostBooleanPair requires a non-empty baseValue (empty-base standalone predicates are forbidden).')
  }
  if (!options?.oracle || typeof options.oracle.mintBooleanPair !== 'function') {
    throw new Error('mintHostBooleanPair requires the kernel host-minted oracle (unregistered standalone boolean pairs are forbidden).')
  }
  const style: BooleanPairStyle = options.style ?? 'numeric'
  return options.oracle.mintBooleanPair(baseValue, {
    style,
    ...(options.param !== undefined ? { param: options.param } : {}),
  })
}

/**
 * R4-C-1 / R3-17: Handler-side defense-in-depth wrapper into `proof-kernel/boolean-differential.ts`
 * enforcing byte-identical non-empty base values, canonical predicate skeletons, and
 * equal-length/same-character-multiset invariants before probe dispatch.
 */
export function verifyBooleanArmBaseParity(input: {
  controlValue: string
  variantValue: string
  baselineValue?: string
  hostPair?: HostMintedBooleanPair
}): { ok: true; sharedBase: string | null; controlTruth: boolean | null; variantTruth: boolean | null } | { ok: false; reason: string } {
  return verifyBooleanArmBaseParityCore(input)
}
