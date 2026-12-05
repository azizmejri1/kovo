/**
 * Scripted Option-7 turn drivers for single-asset tests.
 *
 * The asset frontier always drains the omitted triage tail after the wave, so `maxAssets: 1` bounds the wave, not the
 * run: tail assets open their own branches (concurrently under `assetConcurrency > 1`). A test that scripts ONE asset's
 * turns from a shared action queue must not let a tail branch consume that queue. `pinToWaveAsset` serves the inner
 * driver only to the first asset that requests a turn (the frontier dispatches the best-first wave asset first) and
 * settles every other asset's branch with `complete` without touching the script.
 */
import type { InvestigatorAction, Option7TurnDriver } from '../../src/server/engine/option7-coordinator.ts'

const TAIL_COMPLETE = [{ tool: 'complete', summary: 'tail asset: the scripted test drives only the wave asset' } as InvestigatorAction]

export function pinToWaveAsset(driver: Option7TurnDriver): Option7TurnDriver {
  let owner: string | undefined
  return async req => {
    owner ??= req.asset.assetId
    return req.asset.assetId === owner ? driver(req) : TAIL_COMPLETE
  }
}
