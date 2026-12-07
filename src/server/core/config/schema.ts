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
export type ConfigKeyKind = 'operational' | 'safety'

/** Read-only env snapshot (compatible with `process.env` and plain test records). */
export type ConfigEnv = Readonly<Record<string, string | undefined>>

interface ConfigKeyDescriptor {
  readonly env: string
  readonly kind: ConfigKeyKind
  readonly summary: string
}

/** LLM cassette env names (authoritative; `buildEngineRunConfig` reads them). */
export const CASSETTE_RECORD_ENV = 'KOVO_LLM_CASSETTE_RECORD'
export const CASSETTE_PLAYBACK_ENV = 'KOVO_LLM_CASSETTE_PLAYBACK'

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

/**
 * LLM runtime budget env names (C22; authoritative; read by `core/budgets/run-safety-budgets-llm.ts`).
 * All operational tuning knobs clamped to finite physical ceilings — never pipeline forks.
 */
export const LLM_RUNTIME_ENV_KEYS = Object.freeze({
  compactTokens: 'KOVO_WORKING_SET_COMPACT_TOKENS',
  promptMaxChars: 'KOVO_PROMPT_MAX_CHARS',
  toolOutputMaxBytes: 'KOVO_TOOL_OUTPUT_MAX_BYTES',
  sandboxReplConcurrency: 'KOVO_SANDBOX_REPL_CONCURRENCY',
  hostComputeConcurrency: 'KOVO_HOST_COMPUTE_CONCURRENCY',
} as const)

export type LlmRuntimeKnob = keyof typeof LLM_RUNTIME_ENV_KEYS

const LLM_RUNTIME_DESCRIPTORS = Object.fromEntries(
  Object.entries(LLM_RUNTIME_ENV_KEYS).map(([knob, env]) => [
    knob,
    {
      env,
      kind: 'operational',
      summary: `LLM runtime budget \`${knob}\` (positive int; clamped by run-safety-budgets-llm).`,
    },
  ]),
) as { readonly [K in LlmRuntimeKnob]: ConfigKeyDescriptor }

/** Declarative registry of every host env key this layer owns (`buildKovoConfig` + budget resolvers). */
export const KOVO_CONFIG_KEYS = Object.freeze({
  allowLocalLab: {
    env: 'KOVO_ALLOW_LOCAL_LAB',
    kind: 'safety',
    summary:
      'Operator opt-in for http / loopback / private local-lab targets (exactly "1"; fail-closed).',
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
  dockerHost: {
    env: 'DOCKER_HOST',
    kind: 'safety',
    summary: 'Docker daemon endpoint; tcp/http(s) endpoints are unconditionally egress-denied.',
  },
  ...TARGET_LOAD_DESCRIPTORS,
  ...LLM_RUNTIME_DESCRIPTORS,
  maxDurationMs: {
    env: 'KOVO_MAX_DURATION_MS',
    kind: 'operational',
    summary: 'Host-level run wall-clock window in ms (positive finite; else unset).',
  },
  llmTurnTimeoutMs: {
    env: 'KOVO_LLM_TURN_TIMEOUT_MS',
    kind: 'operational',
    summary:
      'Per-turn LLM provider total timeout in ms (positive finite; clamped by resolveLlmTurnTimeoutBudgets; else provider policy).',
  },
  llmCassettePlayback: {
    env: CASSETTE_PLAYBACK_ENV,
    kind: 'operational',
    summary:
      'Retired in-process cassette playback: fails fast when set (replay over SSE via Synth-LLM replayCassettePolicy).',
  },
  llmCassetteRecord: {
    env: CASSETTE_RECORD_ENV,
    kind: 'operational',
    summary: 'LLM cassette file to record live turns into.',
  },
} as const satisfies Record<string, ConfigKeyDescriptor>)

export interface SafetyConfig {
  readonly allowLocalLab: boolean
  readonly allowedPorts: readonly number[]
  readonly dataDir: string
  /** Trimmed `DOCKER_HOST`, `null` when unset/blank (egress denylist input). */
  readonly dockerHost: string | null
}

/**
 * One parsed target-load knob: a finite number, `null` when the key is SET but blank / unparseable,
 * or absent when the key is unset. `null` vs absent matters for `KOVO_PHASE_B_CONCURRENCY`, whose
 * presence (even invalid) blocks the `KOVO_WORKER_CONCURRENCY` fallback. Clamping and defaults
 * stay in `target-load-policy.ts`, which reads ONLY this map (no env parsing of its own).
 */
export type TargetLoadOverrides = Readonly<Partial<Record<TargetLoadKnob, number | null>>>

interface OperationalConfig {
  readonly targetLoad: TargetLoadOverrides
}

export interface KovoConfig {
  readonly safety: SafetyConfig
  readonly operational: OperationalConfig
}

/**
 * Engine run-control slice (C15 G5). Built separately from `KovoConfig` so the frozen app-level shape
 * stays pinned; engine callers read it through `readEngineRunConfig()` in `index.ts`.
 */
export interface EngineRunConfig {
  /** Positive finite `KOVO_MAX_DURATION_MS`, else `undefined`. */
  readonly maxDurationMs: number | undefined
  /** Positive finite `KOVO_LLM_TURN_TIMEOUT_MS`, else `undefined` (bounded by `resolveLlmTurnTimeoutBudgets`). */
  readonly llmTurnTimeoutMs: number | undefined
  /** Trimmed playback path, or `''` when unset. */
  readonly llmCassettePlaybackPath: string
  /** Trimmed record path, or `''` when unset OR when playback is active (playback wins). */
  readonly llmCassetteRecordPath: string
}

// ---------------------------------------------------------------------------
// Canonical parsers (module-internal; lower layers consume the built `KovoConfig`)
// ---------------------------------------------------------------------------

/** Canonical safety opt-in: exactly `'1'`. Fail-closed — `'true'`, `'yes'`, `' 1'` stay OFF. */
function parseSafetyFlag(raw: string | undefined): boolean {
  return raw === '1'
}

/** Comma-separated TCP ports; keeps only integers in `[1, 65535]`. */
function parsePortList(raw: string | undefined): number[] {
  if (!raw) return []
  const out: number[] = []
  for (const part of raw.split(',')) {
    const n = Number(part.trim())
    if (Number.isInteger(n) && n > 0 && n <= 65535) out.push(n)
  }
  return out
}

/**
 * Phase-0 lanes keep their legacy leading-integer parse (`'3abc'` → 3, `'1e1'` → 1); every other
 * knob uses `Number` (`'1e1'` → 10, `'3abc'` → invalid). Frozen by `tests/target-load-lane-policy.test.ts`.
 */
const LEADING_INT_KNOBS: ReadonlySet<TargetLoadKnob> = new Set([
  'phase0OriginConcurrency',
  'phase0BrowserConcurrency',
])

function parseTargetLoadKnob(knob: TargetLoadKnob, raw: string): number | null {
  const trimmed = raw.trim()
  if (trimmed === '') return null
  const parsed = LEADING_INT_KNOBS.has(knob) ? Number.parseInt(trimmed, 10) : Number(trimmed)
  return Number.isFinite(parsed) ? parsed : null
}

/** Positive finite number (`Number` semantics: `' 5 '` → 5, `''` / `'0'` / `'abc'` → `undefined`). */
function parsePositiveNumber(raw: string | undefined): number | undefined {
  const n = Number(raw)
  return Number.isFinite(n) && n > 0 ? n : undefined
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/** Parse only the engine run-control slice. */
export function buildEngineRunConfig(env: ConfigEnv): Readonly<EngineRunConfig> {
  const playback = env[KOVO_CONFIG_KEYS.llmCassettePlayback.env]?.trim() || ''
  const record = playback ? '' : env[KOVO_CONFIG_KEYS.llmCassetteRecord.env]?.trim() || ''
  return Object.freeze({
    maxDurationMs: parsePositiveNumber(env[KOVO_CONFIG_KEYS.maxDurationMs.env]),
    llmTurnTimeoutMs: parsePositiveNumber(env[KOVO_CONFIG_KEYS.llmTurnTimeoutMs.env]),
    llmCassettePlaybackPath: playback,
    llmCassetteRecordPath: record,
  })
}

/** Parse only the safety slice (hot-path friendly: touches four keys). */
export function buildSafetyConfig(env: ConfigEnv): Readonly<SafetyConfig> {
  return Object.freeze({
    allowLocalLab: parseSafetyFlag(env[KOVO_CONFIG_KEYS.allowLocalLab.env]),
    allowedPorts: Object.freeze(parsePortList(env[KOVO_CONFIG_KEYS.allowedPorts.env])),
    dataDir: env[KOVO_CONFIG_KEYS.dataDir.env] ?? '.kovo',
    dockerHost: env[KOVO_CONFIG_KEYS.dockerHost.env]?.trim() || null,
  })
}

function buildTargetLoadOverrides(env: ConfigEnv): TargetLoadOverrides {
  const out: Partial<Record<TargetLoadKnob, number | null>> = {}
  for (const knob of Object.keys(TARGET_LOAD_ENV_KEYS) as TargetLoadKnob[]) {
    const raw = env[TARGET_LOAD_ENV_KEYS[knob]]
    if (raw !== undefined) out[knob] = parseTargetLoadKnob(knob, raw)
  }
  return Object.freeze(out)
}

/** Pure: env snapshot → deeply frozen, typed `KovoConfig`. Never reads `process.env` itself. */
export function buildKovoConfig(env: ConfigEnv): Readonly<KovoConfig> {
  return Object.freeze({
    safety: buildSafetyConfig(env),
    operational: Object.freeze({ targetLoad: buildTargetLoadOverrides(env) }),
  })
}
