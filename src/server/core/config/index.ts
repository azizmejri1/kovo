/**
 * Lower-layer access to the typed `KovoConfig` (C15-1B).
 *
 * `runtimeEnv()` is the ONLY `process.env` reader allowed in `src/server/core/`. Everything else in
 * core / boundary / discovery receives an injected config (or env snapshot) or reads
 * `readRuntimeConfig()` — never through its own hand-rolled parser.
 *
 * `readRuntimeConfig()` returns the `KovoConfig` explicitly bound by the composition root
 * (`AppRuntime` with an injected `config`, via `bindRuntimeConfig`). When nothing is bound it is
 * rebuilt from the LIVE env on every call (no memoization), so tests that flip
 * `process.env.KOVO_ALLOW_LOCAL_LAB` between cases keep their exact semantics.
 */
import { buildKovoConfig, buildSafetyConfig } from './schema.ts'
import type { ConfigEnv, KovoConfig, SafetyConfig } from './schema.ts'

export { buildKovoConfig, TARGET_LOAD_ENV_KEYS } from './schema.ts'
export type {
  ConfigEnv,
  ConfigKeyKind,
  KovoConfig,
  OperationalConfig,
  SafetyConfig,
  TargetLoadKnob,
  TargetLoadOverrides,
} from './schema.ts'

/** Injected config (full or safety-only) or a raw env snapshot. */
export type ConfigSource = Readonly<Pick<KovoConfig, 'safety'>> | ConfigEnv

/** The live process env, typed read-only. The single sanctioned `process.env` access in core. */
function runtimeEnv(): ConfigEnv {
  return process.env
}

let boundConfig: Readonly<KovoConfig> | null = null

/**
 * Bind the process-wide `KovoConfig` that `readRuntimeConfig()` serves. Called only by the
 * composition root (`AppRuntime`) for an explicitly injected config. The returned release unbinds
 * it only if it is still the bound config (a later binding is left in place).
 */
export function bindRuntimeConfig(config: Readonly<KovoConfig>): () => void {
  boundConfig = config
  return () => {
    if (boundConfig === config) boundConfig = null
  }
}

/** The explicitly bound `KovoConfig`, else a fresh frozen one built from the live runtime env. */
export function readRuntimeConfig(): Readonly<KovoConfig> {
  return boundConfig ?? buildKovoConfig(runtimeEnv())
}

function isInjectedConfig(source: ConfigSource): source is Readonly<Pick<KovoConfig, 'safety'>> {
  const safety = (source as { safety?: unknown }).safety
  return typeof safety === 'object' && safety !== null
}

/** Safety slice from an injected config, an env snapshot, or (default) the runtime config. */
export function resolveSafetyConfig(source?: ConfigSource): Readonly<SafetyConfig> {
  if (source === undefined) return readRuntimeConfig().safety
  return isInjectedConfig(source) ? source.safety : buildSafetyConfig(source)
}

/** Process-level local-lab opt-in (`KOVO_ALLOW_LOCAL_LAB=1`), read from config first, else env. */
export function isLocalLabAllowed(source?: ConfigSource): boolean {
  return resolveSafetyConfig(source).allowLocalLab
}

/**
 * Effective local-lab gate: the grant must request it AND the operator must have opted in.
 * Replaces every `Boolean(grant.allowLocalLab && process.env.KOVO_ALLOW_LOCAL_LAB === '1')`.
 */
export function grantAllowsLocalLab(
  grant: { readonly allowLocalLab?: boolean | null } | null | undefined,
  source?: ConfigSource,
): boolean {
  return Boolean(grant?.allowLocalLab) && isLocalLabAllowed(source)
}
