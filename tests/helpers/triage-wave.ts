/**
 * Test shorthand for the selected triage wave. Production has one triage entry point (`triageCrownJewelAssetsDetailed`,
 * consumed by the Option-7 `AssetFrontier`); tests that only assert on the wave read `.assets` through this helper.
 */
import { triageCrownJewelAssetsDetailed, type AssetTriageInput, type CrownJewelAsset } from '../../src/server/engine/asset-triage.ts'

export const triageCrownJewelAssets = (input: AssetTriageInput): CrownJewelAsset[] => triageCrownJewelAssetsDetailed(input).assets
