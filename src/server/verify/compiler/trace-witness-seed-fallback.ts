/**
 * Witness factory-seed fallback policy (pure, zero transport) for `seedVictimViaFactory`:
 *   - `shouldInvokeFactorySeedFallback`: when every ranked kind hint lacked a recipe, learn live create recipes from
 *     the run's host-recorded facts (`LiveEntityFactoryPort.learnFromExchanges`: REPL / witness traffic the Plane-1
 *     vault never captured) exactly once, then retry the hints;
 *   - `rankFactoryKindHints`: ordered entity-kind hints of the terminal's target across REST / tRPC / GraphQL /
 *     Server Action metadata (target slot stem, operation-name parts plus their camelCase / snake_case entity tails,
 *     REST page segments), never a numeral, content hash, or the transport's own name.
 */

export interface FactorySeedFallbackState {
  /** Reason code of the last `mintAndBind` outcome across the ranked hints (`no_recipe` when none had a recipe). */
  readonly lastReason: string
  /** The factory port exposes live recipe learning and the round has a recorded source log to learn from. */
  readonly canLearnLive: boolean
  /** Live learning already ran for this round (the fallback runs at most once). */
  readonly learnedLive: boolean
}

/** True when the factory seed should learn live recipes from recorded facts and retry (every hint lacked a recipe). */
export function shouldInvokeFactorySeedFallback(state: FactorySeedFallbackState): boolean {
  return state.lastReason === 'no_recipe' && state.canLearnLive && !state.learnedLive
}

/** A usable recipe kind hint: not a numeral / content hash / the transport's own name (`0`, a 40-hex digest, `trpc`). */
const isKindHint = (h: string, transport: string): boolean =>
  h.length >= 2 &&
  !/^\d+$/.test(h) &&
  !/^[0-9a-f]{16,}$/i.test(h) &&
  h.toLowerCase() !== transport.toLowerCase()

/**
 * Entity tails of a compound operation name, longest first: `updateSurveyResponse` -> `SurveyResponse`, `Response`;
 * `create_survey` -> `survey`. A one-word name has none (the name itself is already a hint).
 */
export function operationEntityTails(name: string): string[] {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[\s_-]+/)
    .filter(Boolean)
  const out: string[] = []
  for (let i = 1; i < words.length; i += 1) {
    const tail = words.slice(i)
    out.push(tail[0]!.charAt(0).toLowerCase() + tail[0]!.slice(1) + tail.slice(1).join(''))
  }
  return out
}

/** Ordered, de-duplicated factory kind hints (see module doc). */
export function rankFactoryKindHints(input: {
  /** Entity-kind stem of the terminal's target slot (`surveyId` -> `survey`, path param name, preceding segment). */
  readonly stem: string
  /** Operation name (`survey.update`, `updateSurvey`, a Server Action export) from the decoded op id. */
  readonly opName: string
  /** REST / page path segments (empty for multiplexed tRPC / GraphQL mounts). */
  readonly pathSegments: readonly string[]
  readonly targetValue: string
  readonly transport: string
}): string[] {
  const opParts = input.opName.split(/[.,/:]/).filter(Boolean)
  const hints = [
    input.stem,
    ...opParts.flatMap(p => [p, ...operationEntityTails(p)]),
    ...input.pathSegments.filter(s => s !== input.targetValue).reverse(),
  ]
  return [...new Set(hints.map(h => h.trim()).filter(h => isKindHint(h, input.transport)))]
}
