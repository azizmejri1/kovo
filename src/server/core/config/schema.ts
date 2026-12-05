/**
 * Single typed `KovoConfig` schema (C15-1B).
 *
 * One declarative registry of every host env key this layer understands, one set of canonical
 * parsers, and one pure `buildKovoConfig(env)` that turns an env snapshot into a deeply frozen,
 * typed config. Lower layers never hand-roll `=== '1'` / `['1','true','on','yes']` parsers; they
 * read through `src/server/core/config` (see `index.ts`) or receive an injected config.
 *
 * ZERO-FEATURE-FLAGS: `ConfigKeyKind` deliberately has NO `'pipeline'` member. Pipeline / stage
 * toggles are not configuration — certify a stage on an integration branch and merge it ON as the
 * only path. Registering a key with any other kind fails to compile (`satisfies` below).
 */

/** The only legal config key kinds. Adding `'pipeline'` here is forbidden by AGENTS.md. */
export type ConfigKeyKind = 'operational' | 'safety' | 'test-only'

/** Read-only env snapshot (compatible with `process.env` and plain test records). */
export type ConfigEnv = Readonly<Record<string, string | undefined>>

export interface ConfigKeyDescriptor {
  readonly env: string
  readonly kind: ConfigKeyKind
  readonly summary: string
}

/** Target-load knob env names (authoritative; re-exported by `target-load-policy.ts`). */
export const TARGET_LOAD_ENV_KEYS = Object.freeze({
  loopbackOriginMaxInFlight: 'KOVO_BROKER_LOOPBACK_IN_FLIGHT',
  externalApexMaxRps: 'KOVO_EXTERNAL_APEX_MAX_RPS',
  externalIpMaxRps: 'KOVO_EXTERNAL_IP_MAX_RPS',
  externalIpMaxInFlight: 'KOVO_EXTERNAL_IP_MAX_IN_FLIGHT',
  phase0OriginConcurrency: 'KOVO_PHASE0_ORIGIN_CONCURRENCY',
  phase0BrowserConcurrency: 'KOVO_PHASE0_BROWSER_CONCURRENCY',
  baselineCaptureConcurrency: 'KOVO_BASELINE_CAPTURE_CONCURRENCY',
  phaseBConcurrency: 'KOVO_PHASE_B_CONCURRENCY',
  workerConcurrency: 'KOVO_WORKER_CONCURRENCY',
} as const)

export type TargetLoadKnob = keyof typeof TARGET_LOAD_ENV_KEYS

const TARGET_LOAD_DESCRIPTORS = Object.fromEntries(
  Object.entries(TARGET_LOAD_ENV_KEYS).map(([knob, env]) => [
    knob,
    {
      env,
      kind: 'operational',
      summary: `Target-load knob \`${knob}\` (clamped by target-load-policy).`,
    },
  ]),
) as { readonly [K in TargetLoadKnob]: ConfigKeyDescriptor }

/** Declarative registry of every key `buildKovoConfig` reads. */
export const KOVO_CONFIG_KEYS = Object.freeze({
  allowLocalLab: {
    env: 'KOVO_ALLOW_LOCAL_LAB',
    kind: 'safety',
    summary:
      'Operator opt-in for http / loopback / private local-lab targets (exactly "1"; fail-closed).',
  },
  offline: {
    env: 'KOVO_OFFLINE',
    kind: 'safety',
    summary: 'Air-gapped mode: no non-loopback egress (exactly "1").',
  },
  allowLocalModel: {
    env: 'KOVO_ALLOW_LOCAL_MODEL',
    kind: 'safety',
    summary: 'Permit loopback model endpoints (exactly "1").',
  },
  allowedPorts: {
    env: 'KOVO_ALLOWED_PORTS',
    kind: 'safety',
    summary: 'Comma-separated operator-approved non-default ports.',
  },
  dataDir: {
    env: 'KOVO_DATA_DIR',
    kind: 'safety',
    summary: 'Kovo data directory (credentials, sqlite); defaults to ".kovo".',
  },
  telemetry: {
    env: 'KOVO_TELEMETRY',
    kind: 'operational',
    summary: 'Telemetry kill-switch when "0" / "false".',
  },
  doNotTrack: {
    env: 'DO_NOT_TRACK',
    kind: 'operational',
    summary: 'Telemetry kill-switch when "1".',
  },
  ...TARGET_LOAD_DESCRIPTORS,
  nodeEnv: {
    env: 'NODE_ENV',
    kind: 'test-only',
    summary: '"test" marks a test process (telemetry kill-switch).',
  },
} as const satisfies Record<string, ConfigKeyDescriptor>)

export type KovoConfigKey = keyof typeof KOVO_CONFIG_KEYS

export interface SafetyConfig {
  readonly allowLocalLab: boolean
  readonly offline: boolean
  readonly allowLocalModel: boolean
  readonly allowedPorts: readonly number[]
  readonly dataDir: string
}

export interface OperationalConfig {
  /** True when `KOVO_TELEMETRY=0|false` or `DO_NOT_TRACK=1` (opt-in consent can never override). */
  readonly telemetryKillSwitch: boolean
  /** Finite numeric target-load overrides as set by the operator (clamping stays in target-load-policy). */
  readonly targetLoad: Readonly<Partial<Record<TargetLoadKnob, number>>>
}

export interface TestOnlyConfig {
  readonly nodeEnvTest: boolean
}

export interface KovoConfig {
  readonly safety: SafetyConfig
  readonly operational: OperationalConfig
  readonly testOnly: TestOnlyConfig
}

// ---------------------------------------------------------------------------
// Canonical parsers (the ONLY env value parsers lower layers should use)
// ---------------------------------------------------------------------------

/** Canonical safety opt-in: exactly `'1'`. Fail-closed — `'true'`, `'yes'`, `' 1'` stay OFF. */
export function parseSafetyFlag(raw: string | undefined): boolean {
  return raw === '1'
}

/** Blank / non-finite / below-`min` keeps `fallback`; otherwise floored and clamped to `[min, max]`. */
export function parseClampedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === '') return fallback
  const parsed = Number(raw.trim())
  if (!Number.isFinite(parsed) || parsed < min) return fallback
  return Math.max(min, Math.min(max, Math.floor(parsed)))
}

/** Comma-separated TCP ports; keeps only integers in `[1, 65535]`. */
export function parsePortList(raw: string | undefined): number[] {
  if (!raw) return []
  const out: number[] = []
  for (const part of raw.split(',')) {
    const n = Number(part.trim())
    if (Number.isInteger(n) && n > 0 && n <= 65535) out.push(n)
  }
  return out
}

function parseFiniteNumber(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === '') return undefined
  const parsed = Number(raw.trim())
  return Number.isFinite(parsed) ? parsed : undefined
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/** Parse only the safety slice (hot-path friendly: touches five keys). */
export function buildSafetyConfig(env: ConfigEnv): Readonly<SafetyConfig> {
  return Object.freeze({
    allowLocalLab: parseSafetyFlag(env[KOVO_CONFIG_KEYS.allowLocalLab.env]),
    offline: parseSafetyFlag(env[KOVO_CONFIG_KEYS.offline.env]),
    allowLocalModel: parseSafetyFlag(env[KOVO_CONFIG_KEYS.allowLocalModel.env]),
    allowedPorts: Object.freeze(parsePortList(env[KOVO_CONFIG_KEYS.allowedPorts.env])),
    dataDir: env[KOVO_CONFIG_KEYS.dataDir.env] ?? '.kovo',
  })
}

function buildTargetLoadOverrides(
  env: ConfigEnv,
): Readonly<Partial<Record<TargetLoadKnob, number>>> {
  const out: Partial<Record<TargetLoadKnob, number>> = {}
  for (const knob of Object.keys(TARGET_LOAD_ENV_KEYS) as TargetLoadKnob[]) {
    const value = parseFiniteNumber(env[TARGET_LOAD_ENV_KEYS[knob]])
    if (value !== undefined) out[knob] = value
  }
  return Object.freeze(out)
}

/** Mirrors `telemetry.ts` exactly (`KOVO_TELEMETRY=0|false`); never widen without updating it. */
const TELEMETRY_OFF = new Set(['0', 'false'])

/** Pure: env snapshot → deeply frozen, typed `KovoConfig`. Never reads `process.env` itself. */
export function buildKovoConfig(env: ConfigEnv): Readonly<KovoConfig> {
  return Object.freeze({
    safety: buildSafetyConfig(env),
    operational: Object.freeze({
      telemetryKillSwitch:
        TELEMETRY_OFF.has((env[KOVO_CONFIG_KEYS.telemetry.env] ?? '').trim().toLowerCase()) ||
        parseSafetyFlag(env[KOVO_CONFIG_KEYS.doNotTrack.env]?.trim()),
      targetLoad: buildTargetLoadOverrides(env),
    }),
    testOnly: Object.freeze({ nodeEnvTest: env[KOVO_CONFIG_KEYS.nodeEnv.env] === 'test' }),
  })
}
