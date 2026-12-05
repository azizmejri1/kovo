/**
 * App-layer `KovoConfig` loader (C15-1B).
 *
 * The composition root reads the process env exactly once per call here and hands the resulting
 * deeply frozen, typed config down to lower layers (which accept it via `ConfigSource`). Parsing
 * itself lives in `src/server/core/config/schema.ts` so there is one canonical parser per key.
 */
import { buildKovoConfig } from '../../core/config/index.ts'
import type { ConfigEnv, KovoConfig } from '../../core/config/index.ts'

/** Build the typed, frozen `KovoConfig` from `env` (defaults to the live process env). */
export function loadKovoConfig(env: ConfigEnv = process.env): Readonly<KovoConfig> {
  return buildKovoConfig(env)
}
