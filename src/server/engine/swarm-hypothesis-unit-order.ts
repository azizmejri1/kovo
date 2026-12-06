/**
 * Family-diversity ordering of the Tier-0 `hyp/*` sink-hypothesis units (split from `swarm-blackboard.ts`).
 *
 * Units drain strictly in plan order, so a pure risk sort lets one bulk family (dozens of route clusters of the same
 * sink family) occupy every early slot and starve a family with a single unit until the wall clock expires. This
 * orders units round-robin across families: round `k` takes each family's `k`-th best unit, and inside a round the
 * rarer family (fewer compiled hypotheses) runs first. The first wave therefore holds one unit of EVERY family, with
 * the bulk family's best unit last. Structural only: no family vocabulary, no per-app table.
 */

/** One planned hypothesis unit group: its sink family and the structural rank inputs. */
export interface HypothesisUnitGroup {
  readonly module: string
  readonly family: string
  /** Riskiest member's structural risk (`sinkHypothesisRisk`). */
  readonly risk: number
  /** Hypotheses bound into this unit. */
  readonly ids: number
}

const byModule = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Within-family order: riskiest first, then the denser unit, then module (byte-stable). */
const withinFamily = (a: HypothesisUnitGroup, b: HypothesisUnitGroup): number =>
  b.risk - a.risk || b.ids - a.ids || byModule(a.module, b.module)

/**
 * Round-robin across sink families; each round orders families rarest-first (fewest hypotheses), then by the
 * family's best risk, then family name. Deterministic for identical input (shared KV-prefix stability).
 */
export function orderHypothesisUnitsByFamilyDiversity<T extends HypothesisUnitGroup>(
  groups: readonly T[],
): T[] {
  const families = new Map<string, { units: T[]; hypotheses: number; bestRisk: number }>()
  for (const g of groups) {
    const f = families.get(g.family) ?? { units: [], hypotheses: 0, bestRisk: 0 }
    f.units.push(g)
    f.hypotheses += g.ids
    f.bestRisk = Math.max(f.bestRisk, g.risk)
    families.set(g.family, f)
  }
  const ranked = [...families.entries()]
    .sort(
      ([an, a], [bn, b]) =>
        a.hypotheses - b.hypotheses || b.bestRisk - a.bestRisk || byModule(an, bn),
    )
    .map(([, f]) => f.units.sort(withinFamily))
  const out: T[] = []
  const rounds = Math.max(0, ...ranked.map(units => units.length))
  for (let round = 0; round < rounds; round += 1)
    for (const units of ranked) {
      const unit = units[round]
      if (unit !== undefined) out.push(unit)
    }
  return out
}
