/** App-layer config entrypoint: `loadKovoConfig` plus the shared typed `KovoConfig` surface. */
export { loadKovoConfig } from './load-config.ts'
export type {
  ConfigEnv,
  ConfigKeyKind,
  KovoConfig,
  OperationalConfig,
  SafetyConfig,
  TestOnlyConfig,
} from '../../core/config/index.ts'
