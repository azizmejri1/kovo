/**
 * Kernel-eligible victim canary mint selection for the live tenancy verifier.
 *
 * The confirmation kernel (`evaluateTenancyCanary`) exempts a `victim_baseline_id` from the 128-bit canary entropy check ONLY in
 * read mode; every other victim canary (any `victim_seed`, and any baseline id in write/delete mode) must be a high-entropy host
 * mint. A low-entropy selection is a guaranteed `canary_entropy_insufficient` reject, so when the heuristic selection chain picks
 * one while a kernel-eligible mint exists, this swaps in the eligible mint instead. Purely structural (purpose + the kernel's own
 * entropy predicate); it never weakens the kernel — the swapped-in mint still goes through the full untouched kernel.
 */
import type {
  HostCanaryMintRecord,
  TenancyCanaryMode,
} from '../../kernel/oracles/tenancy-canary.ts'
import { isHighEntropyTenancyCanary } from '../../kernel/oracles/tenancy-secondary-fk.ts'

export interface CanaryMintSelectionInput {
  readonly mode: TenancyCanaryMode
  /** Mint picked by the heuristic selection chain (may be undefined). */
  readonly selected: HostCanaryMintRecord | undefined
  /** Victim mint candidates in caller priority order (seeds before baseline ids). */
  readonly candidates: readonly HostCanaryMintRecord[]
  /** Ordered preference predicates (e.g. "anchored with an after-read", then "anchored"); earlier wins. */
  readonly preferences?: readonly ((m: HostCanaryMintRecord) => boolean)[]
}

/** True when the kernel would accept `m` past its canary-shape gate in `mode` (read-mode baseline exemption preserved as-is). */
export function isKernelEligibleVictimMint(
  mode: TenancyCanaryMode,
  m: HostCanaryMintRecord,
): boolean {
  if (m.purpose === 'victim_seed') return isHighEntropyTenancyCanary(m.canary)
  return m.purpose === 'victim_baseline_id' && mode === 'read'
}

/**
 * Returns `selected` unchanged when it is kernel-eligible (or no eligible alternative exists, so the kernel reports the honest
 * reject). Otherwise returns the best eligible candidate: first match of each preference in order, then a bound mint, then the
 * first eligible candidate. `secondary_fk_write` uses its own evaluator and planner, so it is passed through untouched.
 */
export function selectKernelEligibleMint(
  input: CanaryMintSelectionInput,
): HostCanaryMintRecord | undefined {
  const { mode, selected } = input
  if (mode === 'secondary_fk_write') return selected
  if (selected && isKernelEligibleVictimMint(mode, selected)) return selected
  const pool = input.candidates.filter(m => m !== selected && isKernelEligibleVictimMint(mode, m))
  if (pool.length === 0) return selected
  for (const pref of input.preferences ?? []) {
    const hit = pool.find(pref)
    if (hit) return hit
  }
  return pool.find(m => Boolean(m.mintedInExchangeId)) ?? pool[0]
}
