/**
 * Scripted Option-7 turn drivers for single-asset investigator tests.
 *
 * Two engine defaults make one shared turn driver see more sessions than a scripted test intends:
 *   - the asset frontier always drains the omitted triage tail after the wave, so `maxAssets: 1` bounds the wave, not the
 *     run: tail assets open their own investigator branches (concurrently under `assetConcurrency > 1`);
 *   - full-duplex hunters (Lead Market) execute live tools, so a hunter fed the investigator script sends real traffic.
 *
 * `pinToWaveAsset` serves the inner driver only to investigator branches (`br_N`, minted by `ContextForkManager`) of the
 * first asset that requests a turn (the frontier dispatches the best-first wave asset first). Every other session
 * (tail-asset branches, hunters, Stage 0.5 seeder, Tier-2 synthesis) settles with `complete` without touching the script.
 */
import type {
  InvestigatorAction,
  Option7TurnDriver,
} from '../../src/server/engine/option7-coordinator.ts'

const INVESTIGATOR_BRANCH_RE = /^br_\d+$/
const SETTLE = [
  { tool: 'complete', summary: 'not the scripted wave-asset investigator' } as InvestigatorAction,
]

export function pinToWaveAsset(driver: Option7TurnDriver): Option7TurnDriver {
  let owner: string | undefined
  return async req => {
    if (!INVESTIGATOR_BRANCH_RE.test(req.branchId)) return SETTLE
    owner ??= req.asset.assetId
    return req.asset.assetId === owner ? driver(req) : SETTLE
  }
}
