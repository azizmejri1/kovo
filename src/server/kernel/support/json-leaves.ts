/**
 * C32-W1-K2 JSON leaf collection for the capability lattice (pure kernel support).
 *
 * The premise-free causal tiers that once used path-aware leaves here are retired (see `CausalEscalationPremise`).
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
const MAX_VALUE_DEPTH = 16

const norm = (v: string): string => v.trim().toLowerCase()
const isRec = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Case-folded string / number leaves of `node` (depth-bounded) added to `out`. */
export function collectLeaves(node: unknown, out = new Set<string>(), depth = 0): Set<string> {
  if (depth > MAX_VALUE_DEPTH) return out
  if (Array.isArray(node)) for (const x of node) collectLeaves(x, out, depth + 1)
  else if (isRec(node)) for (const v of Object.values(node)) collectLeaves(v, out, depth + 1)
  else if (typeof node === 'string' || typeof node === 'number') out.add(norm(String(node)))
  return out
}
