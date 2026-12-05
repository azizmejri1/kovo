/**
 * Lower-layer access to the typed `KovoConfig` (C15-1B).
 *
 * `runtimeEnv()` is the ONLY `process.env` reader allowed in `src/server/core/`. Everything else in
 * core / boundary / discovery receives an injected config (or env snapshot) and falls back to the
 * live runtime env through this module — never through its own hand-rolled parser.
 *
 * The fallback is read LIVE on every call (no memoization) so tests that flip
 * `process.env.KOVO_ALLOW_LOCAL_LAB` between cases keep their exact semantics.
 */
import { buildKovoConfig, buildSafetyConfig } from './schema.ts'
import type { ConfigEnv, KovoConfig, SafetyConfig } from './schema.ts'

export {
  buildKovoConfig,
  buildSafetyConfig,
  KOVO_CONFIG_KEYS,
  parseClampedInt,
  parsePortList,
  parseSafetyFlag,
  TARGET_LOAD_ENV_KEYS,
} from './schema.ts'
export type {
  ConfigEnv,
  ConfigKeyDescriptor,
  ConfigKeyKind,
  KovoConfig,
  KovoConfigKey,
  OperationalConfig,
  SafetyConfig,
  TargetLoadKnob,
  TestOnlyConfig,
} from './schema.ts'

/** Injected config (full or safety-only) or a raw env snapshot. */
export type ConfigSource = Readonly<Pick<KovoConfig, 'safety'>> | ConfigEnv

/** The live process env, typed read-only. The single sanctioned `process.env` access in core. */
export function runtimeEnv(): ConfigEnv {
  return process.env
}

/** Live, frozen `KovoConfig` built from the current runtime env (rebuilt per call; never cached). */
export function readRuntimeConfig(): Readonly<KovoConfig> {
  return buildKovoConfig(runtimeEnv())
}

function isInjectedConfig(source: ConfigSource): source is Readonly<Pick<KovoConfig, 'safety'>> {
  const safety = (source as { safety?: unknown }).safety
  return typeof safety === 'object' && safety !== null
}

/** Safety slice from an injected config, an env snapshot, or (default) the live runtime config. */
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
