/**
 * App-layer `KovoConfig` loader (C15-1B).
 *
 * The composition root (`AppRuntime`) reads the process env exactly once here into a deeply frozen,
 * typed config. Parsing itself lives in `src/server/core/config/schema.ts` so there is one canonical parser per key.
 */
import { buildKovoConfig } from '../../core/config/index.ts'
import type { ConfigEnv, KovoConfig } from '../../core/config/index.ts'

/** Build the typed, frozen `KovoConfig` from `env` (defaults to the live process env). */
export function loadKovoConfig(env: ConfigEnv = process.env): Readonly<KovoConfig> {
  return buildKovoConfig(env)
}
