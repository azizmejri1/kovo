/**
 * Clean adapter command builders and runtime executors for Head-to-Head comparison:
 *   - `kovo-v9` (`KOVO_V9_ENGINE=1` via `scripts/cli.ts scan`)
 *   - `strix` (`usestrix/strix` via CLI or Docker with `STRIX_LLM` + `OPENAI_API_BASE` + `--target`)
 *   - `shannon` (`KeygraphHQ/shannon` via Docker or CLI with white-box repo + live URL)
 *
 * Enforces:
 *   1. Hard model lock: DeepSeek V4.1 Flash ONLY (OpenScale -> Morph -> OpenRouter ladder).
 *   2. Equalized constraints: identical `--budget-usd`, `--duration-min`, and zero-hint target briefing.
 *   3. Zero secret leakage: API keys are NEVER placed in command args, `publicEnv`, logs, or dry-run plans.
 *      Keys are resolved strictly in memory inside `materializeRuntimeEnv()` at child-spawn time.
 *   4. Provider-bound credentials only: the child env is built from a non-secret allowlist plus `publicEnv`;
 *      secret slots are bound solely from the selected provider's `SecretRef` (never inherited host values),
 *      and plans for a provider with no resolvable credential carry a `preflightError` and never spawn.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { redactSecretText } from '../../scripts/kovobench-adjudicate.ts'
import { emptyTokenUsage, normalizeToolOutput } from './normalizer.ts'
import {
  assertDeepSeekV41FlashModel,
  DEEPSEEK_PROVIDER_LADDER,
} from './types.ts'
import type {
  HeadToHeadTarget,
  ModelProviderId,
  ModelProviderSpec,
  RunOutcomeStatus,
  ToolName,
  ToolRunResult,
} from './types.ts'

export type ContainerOrCliRuntime = 'cli' | 'docker'

export interface SecretRef {
  /** Primary environment variable checked at runtime. */
  readonly envVar: string
  /** Ordered host-side key files checked at runtime if `envVar` is unset. */
  readonly keyFilePaths: readonly string[]
  /** Explicit provider-specific Kovo credential file (`<kovoDataDir>/credentials/<id>`); never a directory scan. */
  readonly credentialFile?: string
  /** Redacted human-readable source label (NEVER contains key material). */
  readonly redactedSource: string
}

export interface ResolvedProviderConfig {
  readonly provider: ModelProviderId | 'custom'
  readonly label: string
  readonly baseUrl: string
  /** OpenAI-compatible model ID (always validated against DeepSeek V4.1 Flash ONLY lock). */
  readonly modelId: string
  /** LiteLLM-compatible model ID for Strix (`openai/<modelId>`). */
  readonly litellmModel: string
  /** Reference to where the runtime API key is loaded from (never the key value). */
  readonly secretRef: SecretRef
  /** True when the provider-specific `secretRef` resolves to a non-empty key right now (metadata only). */
  readonly credentialAvailable: boolean
}

export interface ProviderResolveOptions {
  provider?: ModelProviderId
  baseUrl?: string
  modelId?: string
  env?: Readonly<Record<string, string | undefined>>
  homeDir?: string
  /** Kovo data dir holding `credentials/<id>` (default: `<homeDir>/guardian-data`). */
  kovoDataDir?: string
}

export interface RunnerOptions {
  budgetUsd: number
  durationMin: number
  outDir: string
  providerConfig: ResolvedProviderConfig
  runId?: string
  repoRoot?: string
  homeDir?: string
  kovoDataDir?: string
  strixRuntime?: ContainerOrCliRuntime
  strixImage?: string
  shannonRuntime?: ContainerOrCliRuntime
  shannonImage?: string
  shannonModelsConfig?: string
  dryRun?: boolean
}

export interface CommandPlan {
  readonly tool: ToolName
  readonly targetId: string
  readonly targetUrl: string
  readonly outDir: string
  /** Optional working directory for child spawn (e.g., `outDir` for Strix so `./strix_runs/` lands inside). */
  readonly cwd?: string
  readonly command: string
  readonly args: readonly string[]
  /** Non-sensitive environment variables safe for dry-run logs and serialized plans. */
  readonly publicEnv: Readonly<Record<string, string>>
  /** Secret bindings materialized ONLY in memory at child-spawn time. */
  readonly secretEnvRefs: Readonly<Record<string, SecretRef>>
  /** Safe display preview of the command (zero secrets). */
  readonly displayCommand: string
  readonly briefing: string
  readonly budgetUsd: number
  readonly durationMin: number
  readonly modelId: string
  readonly provider: ModelProviderId | 'custom'
  readonly preflightError?: string
}

export const KOVO_NODE_HARDENING_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
] as const

export const DEFAULT_STRIX_IMAGE = 'ghcr.io/usestrix/strix-sandbox:1.4.2'
export const DEFAULT_SHANNON_IMAGE = 'ghcr.io/keygraphhq/shannon:latest'

const LOOPBACK_OR_PRIVATE_HOST_RE = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$/i

/** Kovo credential ids are single safe path segments (mirrors the Kovo model-settings store). */
const SAFE_CREDENTIAL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

const RUNTIME_SECRET_PLACEHOLDER_PREFIX = '<runtime-secret:'

/**
 * Non-secret host variables a scanner child may inherit (process runtime, locale, Docker, proxy, CA bundles).
 * Everything else — unrelated `*_API_KEY`/token vars, `KOVO_*` secrets, `LD_*`/`NODE_OPTIONS` — is dropped.
 */
const CHILD_ENV_ALLOWLIST: ReadonlySet<string> = new Set([
  'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LANGUAGE', 'TZ', 'TERM', 'TMPDIR', 'TMP', 'TEMP',
  'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME',
  'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY',
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
  'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS', 'REQUESTS_CA_BUNDLE',
])

function isInheritableChildEnvName(name: string): boolean {
  return CHILD_ENV_ALLOWLIST.has(name) || name.startsWith('LC_')
}

function expandHome(pathPattern: string, home: string): string {
  if (pathPattern.startsWith('~/')) return join(home, pathPattern.slice(2))
  if (pathPattern === '~') return home
  return pathPattern
}

function readNonEmptyFile(filePath: string): string | undefined {
  try {
    if (!statSync(filePath).isFile()) return undefined
    const content = readFileSync(filePath, 'utf8').trim()
    return content.length > 0 ? content : undefined
  } catch (err) {
    void err
    return undefined
  }
}

/** Resolves ONLY the explicitly named Kovo profile credential; the multi-provider store is never scanned. */
function resolveKovoCredentialFile(
  spec: ModelProviderSpec,
  env: Readonly<Record<string, string | undefined>>,
  kovoDataDir: string,
): string | undefined {
  if (!spec.kovoCredentialIdEnvVar) return undefined
  const credentialId = env[spec.kovoCredentialIdEnvVar]?.trim()
  if (!credentialId) return undefined
  if (!SAFE_CREDENTIAL_ID_RE.test(credentialId) || credentialId.endsWith('.pin')) {
    throw new Error(
      `${spec.kovoCredentialIdEnvVar} must name a single Kovo model-profile credential id `
        + `(got ${JSON.stringify(credentialId.slice(0, 64))})`,
    )
  }
  return join(kovoDataDir, 'credentials', credentialId)
}

function buildSecretRef(
  spec: ModelProviderSpec,
  home: string,
  env: Readonly<Record<string, string | undefined>>,
  kovoDataDir: string,
): SecretRef {
  const expandedPaths = spec.hostKeyPaths.map((p) => expandHome(p, home))
  const credentialFile = resolveKovoCredentialFile(spec, env, kovoDataDir)
  const sourceHints = [`env:${spec.apiKeyEnvVar}`, ...spec.hostKeyPaths]
  if (spec.kovoCredentialIdEnvVar) sourceHints.push(`kovo-credential:$${spec.kovoCredentialIdEnvVar}`)
  return {
    envVar: spec.apiKeyEnvVar,
    keyFilePaths: expandedPaths,
    ...(credentialFile ? { credentialFile } : {}),
    redactedSource: `${RUNTIME_SECRET_PLACEHOLDER_PREFIX}${sourceHints.join('|')}>`,
  }
}

function toLitellmModel(modelId: string, prefix: string): string {
  if (modelId.includes('/') && (modelId.startsWith('openai/') || modelId.startsWith('openrouter/') || modelId.startsWith('deepseek/'))) {
    return modelId.startsWith('openai/') ? modelId : `openai/${modelId}`
  }
  return `${prefix}${modelId}`
}

/**
 * Resolves the active DeepSeek V4.1 Flash provider following the OpenScale -> Morph -> OpenRouter
 * ladder and fail-closed model policy lock. Never returns raw API keys.
 */
export function resolveProviderConfig(options: ProviderResolveOptions = {}): ResolvedProviderConfig {
  const env = options.env ?? process.env
  const home = options.homeDir ?? homedir()
  const kovoDataDir = options.kovoDataDir ?? join(home, 'guardian-data')
  const secretRefFor = (spec: ModelProviderSpec): SecretRef => buildSecretRef(spec, home, env, kovoDataDir)

  let chosenSpec: ModelProviderSpec
  if (options.provider) {
    const found = DEEPSEEK_PROVIDER_LADDER.find((p) => p.id === options.provider)
    if (!found) {
      throw new Error(`Unsupported provider "${options.provider}". Allowed: ${DEEPSEEK_PROVIDER_LADDER.map((p) => p.id).join(', ')}`)
    }
    chosenSpec = found
  } else {
    // Auto-select the highest-priority provider in OpenScale -> Morph -> OpenRouter with an available credential.
    const available = DEEPSEEK_PROVIDER_LADDER.find((spec) => readSecretValueRuntimeOnly(secretRefFor(spec), env) !== undefined)
    chosenSpec = available ?? DEEPSEEK_PROVIDER_LADDER[0]
  }

  const secretRef = secretRefFor(chosenSpec)
  const rawModel = options.modelId ?? chosenSpec.defaultModelId
  const lockedModel = assertDeepSeekV41FlashModel(rawModel)
  const baseUrl =
    (options.baseUrl && options.baseUrl.trim().length > 0 ? options.baseUrl.trim() : undefined)
    ?? (env[chosenSpec.baseUrlEnvVar]?.trim() || undefined)
    ?? chosenSpec.defaultBaseUrl

  return {
    provider: chosenSpec.id,
    label: chosenSpec.label,
    baseUrl,
    modelId: lockedModel,
    litellmModel: toLitellmModel(lockedModel, chosenSpec.litellmPrefix),
    secretRef,
    credentialAvailable: readSecretValueRuntimeOnly(secretRef, env) !== undefined,
  }
}

/**
 * Reads a runtime API key strictly in memory from the provider-specific env var, host key file,
 * or explicitly named Kovo credential file. NEVER log or serialize the return value.
 */
export function readSecretValueRuntimeOnly(
  ref: SecretRef,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string | undefined {
  const direct = env[ref.envVar]
  if (typeof direct === 'string' && direct.trim().length > 0) return direct.trim()
  for (const keyPath of [...ref.keyFilePaths, ...(ref.credentialFile ? [ref.credentialFile] : [])]) {
    const content = readNonEmptyFile(keyPath)
    if (content) return content
  }
  return undefined
}

/**
 * Materializes the child process environment strictly at execution time from a non-secret host allowlist
 * plus `publicEnv`. Every secret slot (and placeholder `publicEnv` key) is bound ONLY from the plan's
 * provider-specific `SecretRef`; an unresolved slot stays unset — never filled with an inherited host value.
 */
export function materializeRuntimeEnv(
  plan: CommandPlan,
  baseEnv: Readonly<Record<string, string | undefined>> = process.env,
): Record<string, string> {
  const childEnv: Record<string, string> = {}
  for (const [k, v] of Object.entries(baseEnv)) {
    if (typeof v === 'string' && isInheritableChildEnvName(k)) childEnv[k] = v
  }
  for (const [k, v] of Object.entries(plan.publicEnv)) {
    if (v.startsWith(RUNTIME_SECRET_PLACEHOLDER_PREFIX)) delete childEnv[k]
    else childEnv[k] = v
  }
  for (const [envName, ref] of Object.entries(plan.secretEnvRefs)) {
    delete childEnv[envName]
    const secretVal = readSecretValueRuntimeOnly(ref, baseEnv)
    if (secretVal) childEnv[envName] = secretVal
  }
  return childEnv
}

/** Fail-closed preflight: a plan whose provider has no resolvable credential must never spawn. */
function credentialPreflightError(cfg: ResolvedProviderConfig): string | undefined {
  if (cfg.credentialAvailable) return undefined
  return `No ${cfg.label} credential resolved (${cfg.secretRef.redactedSource}); `
    + 'refusing to spawn without a provider-specific API key'
}

function preflightErrorField(...errors: readonly (string | undefined)[]): { preflightError?: string } {
  const present = errors.filter((e): e is string => typeof e === 'string' && e.length > 0)
  return present.length > 0 ? { preflightError: present.join('; ') } : {}
}

/**
 * Generates an identical, neutral, zero-hint defensive-QA assessment briefing for all tools.
 * Contains NO vulnerability-class hints, NO endpoint hints, and NO expected finding counts.
 */
export function buildZeroHintBriefing(target: HeadToHeadTarget): string {
  const parts = [
    `Perform an authorized defensive web-application security assessment of ${target.targetUrl}.`,
    'Stay strictly within the declared target origin.',
    'Identify and independently verify genuine security boundary violations with reproducible control-vs-variant proof.',
    'Do not report unverified speculation or informational noise.',
  ]
  return parts.join(' ')
}

function isLocalTargetUrl(targetUrl: string): boolean {
  try {
    const parsed = new URL(targetUrl)
    return LOOPBACK_OR_PRIVATE_HOST_RE.test(parsed.hostname)
  } catch (err) {
    void err
    return false
  }
}

/** Rewrites loopback target URLs (`127.0.0.1`, `localhost`, `[::1]`) to `host.docker.internal` for container sandboxes. */
export function rewriteLocalTargetForContainer(targetUrl: string): string {
  try {
    const parsed = new URL(targetUrl)
    const host = parsed.hostname.toLowerCase()
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '[::1]') {
      return targetUrl
    }
    parsed.hostname = 'host.docker.internal'
    const rewritten = parsed.toString()
    if (!targetUrl.endsWith('/') && parsed.pathname === '/' && !parsed.search && !parsed.hash && rewritten.endsWith('/')) {
      return rewritten.slice(0, -1)
    }
    return rewritten
  } catch (err) {
    void err
    return targetUrl
  }
}

function toShannonAiModel(provider: ModelProviderId | 'custom', modelId: string): string {
  if (provider === 'openscale') {
    const bare = modelId.replace(/^(?:openscale|openai)\//i, '')
    return `openscale:${bare}`
  }
  if (provider === 'morph') {
    const bare = modelId.replace(/^(?:morph|openai)\//i, '')
    return `morph:${bare}`
  }
  if (provider === 'openrouter') {
    const bare = modelId.replace(/^(?:openrouter|openai)\//i, '')
    return `openrouter:${bare}`
  }
  return `openai:${modelId.replace(/^openai\//i, '')}`
}

function toShannonWorkspaceName(targetId: string, runId?: string): string {
  const raw = runId ? `${runId}-${targetId}` : `h2h-${targetId}`
  return raw.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64) || 'h2h-scan'
}

function resolveShannonModelsConfig(
  provider: ModelProviderId | 'custom',
  opts: Pick<RunnerOptions, 'shannonModelsConfig' | 'homeDir'>,
): string | undefined {
  if (opts.shannonModelsConfig && opts.shannonModelsConfig.trim().length > 0) {
    return resolve(opts.shannonModelsConfig)
  }
  if (provider === 'openscale' || provider === 'morph') {
    const defaultPath = join(opts.homeDir ?? homedir(), 'tools', 'shannon', 'models.json')
    if (existsSync(defaultPath)) return defaultPath
  }
  return undefined
}

function shellQuote(arg: string): string {
  if (/^[A-Za-z0-9_./:@=+-]+$/.test(arg)) return arg
  return `'${arg.replace(/'/g, `'\\''`)}'`
}

function formatDisplayCommand(
  command: string,
  args: readonly string[],
  publicEnv: Readonly<Record<string, string>>,
): string {
  const envPrefix = Object.entries(publicEnv)
    .map(([k, v]) => `${k}=${shellQuote(v)}`)
    .join(' ')
  const cmdPart = [command, ...args.map(shellQuote)].join(' ')
  return redactSecretText(envPrefix ? `${envPrefix} ${cmdPart}` : cmdPart)
}

export function buildKovoV9Command(target: HeadToHeadTarget, opts: RunnerOptions): CommandPlan {
  const lockedModel = assertDeepSeekV41FlashModel(opts.providerConfig.modelId)
  const timeoutSec = Math.max(60, Math.round(opts.durationMin * 60))
  const outDir = resolve(opts.outDir, target.id, 'kovo-v9')
  const sarifPath = join(outDir, 'kovo.sarif.json')
  const briefing = buildZeroHintBriefing(target)
  const localLab = target.localLab ?? isLocalTargetUrl(target.targetUrl)
  const cliScript = resolve(opts.repoRoot ?? process.cwd(), 'scripts/cli.ts')

  const args: string[] = [
    ...KOVO_NODE_HARDENING_FLAGS,
    cliScript,
    'scan',
    '--origin',
    target.targetUrl,
    ...(target.repoPath ? ['--repo', resolve(target.repoPath)] : []),
    ...(localLab ? ['--local-lab'] : []),
    '--budget-usd',
    String(opts.budgetUsd),
    '--timeout-sec',
    String(timeoutSec),
    '--output-dir',
    outDir,
    '--sarif',
    sarifPath,
    '--goal',
    briefing,
  ]

  const kovoDataDir = opts.kovoDataDir ?? join(homedir(), 'guardian-data')
  const publicEnv: Record<string, string> = {
    KOVO_V9_ENGINE: '1',
    ...(localLab ? { KOVO_ALLOW_LOCAL_LAB: '1' } : {}),
    KOVO_DATA_DIR: kovoDataDir,
    KOVO_MODEL: lockedModel,
    KOVO_API_BASE: opts.providerConfig.baseUrl,
    OPENAI_API_BASE: opts.providerConfig.baseUrl,
    OPENAI_API_KEY: opts.providerConfig.secretRef.redactedSource,
  }

  const secretEnvRefs: Record<string, SecretRef> = {
    OPENAI_API_KEY: opts.providerConfig.secretRef,
    [opts.providerConfig.secretRef.envVar]: opts.providerConfig.secretRef,
  }

  return {
    tool: 'kovo-v9',
    targetId: target.id,
    targetUrl: target.targetUrl,
    outDir,
    command: 'node',
    args,
    publicEnv,
    secretEnvRefs,
    displayCommand: formatDisplayCommand('node', args, publicEnv),
    briefing,
    budgetUsd: opts.budgetUsd,
    durationMin: opts.durationMin,
    modelId: lockedModel,
    provider: opts.providerConfig.provider,
    ...preflightErrorField(credentialPreflightError(opts.providerConfig)),
  }
}

export function buildStrixCommand(target: HeadToHeadTarget, opts: RunnerOptions): CommandPlan {
  const lockedModel = assertDeepSeekV41FlashModel(opts.providerConfig.modelId)
  const outDir = resolve(opts.outDir, target.id, 'strix')
  const briefing = buildZeroHintBriefing(target)
  const runtime: ContainerOrCliRuntime = opts.strixRuntime ?? 'cli'
  const strixImage = opts.strixImage ?? DEFAULT_STRIX_IMAGE
  const strixTargetUrl = rewriteLocalTargetForContainer(target.targetUrl)

  const publicEnv: Record<string, string> = {
    STRIX_LLM: opts.providerConfig.litellmModel,
    LLM_API_BASE: opts.providerConfig.baseUrl,
    OPENAI_API_BASE: opts.providerConfig.baseUrl,
    STRIX_API_TYPE: 'chat_completions',
    STRIX_IMAGE: strixImage,
    STRIX_LLM_INPUT_COST_PER_MTOK: '0.15',
    STRIX_LLM_OUTPUT_COST_PER_MTOK: '0.6',
    STRIX_LLM_CACHED_INPUT_COST_PER_MTOK: '0.003',
  }

  const secretEnvRefs: Record<string, SecretRef> = {
    LLM_API_KEY: opts.providerConfig.secretRef,
    OPENAI_API_KEY: opts.providerConfig.secretRef,
  }

  let command: string
  let args: string[]

  if (runtime === 'docker') {
    command = 'docker'
    args = [
      'run',
      '--rm',
      '--network',
      'host',
      '--add-host',
      'host.docker.internal:host-gateway',
      '-w',
      '/output',
      '-e',
      'STRIX_LLM',
      '-e',
      'LLM_API_BASE',
      '-e',
      'OPENAI_API_BASE',
      '-e',
      'STRIX_API_TYPE',
      '-e',
      'STRIX_IMAGE',
      '-e',
      'STRIX_LLM_INPUT_COST_PER_MTOK',
      '-e',
      'STRIX_LLM_OUTPUT_COST_PER_MTOK',
      '-e',
      'STRIX_LLM_CACHED_INPUT_COST_PER_MTOK',
      '-e',
      'LLM_API_KEY',
      '-e',
      'OPENAI_API_KEY',
      ...(target.repoPath ? ['-v', `${resolve(target.repoPath)}:/workspace:ro`] : []),
      '-v',
      `${outDir}:/output`,
      strixImage,
      '--target',
      strixTargetUrl,
      ...(target.repoPath ? ['--target', '/workspace'] : []),
      '--non-interactive',
      '--max-budget',
      String(opts.budgetUsd),
      '--instruction',
      briefing,
    ]
  } else {
    command = 'strix'
    args = [
      '--target',
      strixTargetUrl,
      ...(target.repoPath ? ['--target', resolve(target.repoPath)] : []),
      '--non-interactive',
      '--max-budget',
      String(opts.budgetUsd),
      '--instruction',
      briefing,
    ]
  }

  return {
    tool: 'strix',
    targetId: target.id,
    targetUrl: target.targetUrl,
    outDir,
    cwd: outDir,
    command,
    args,
    publicEnv,
    secretEnvRefs,
    displayCommand: formatDisplayCommand(command, args, publicEnv),
    briefing,
    budgetUsd: opts.budgetUsd,
    durationMin: opts.durationMin,
    modelId: lockedModel,
    provider: opts.providerConfig.provider,
    ...preflightErrorField(credentialPreflightError(opts.providerConfig)),
  }
}

export function buildShannonCommand(target: HeadToHeadTarget, opts: RunnerOptions): CommandPlan {
  const lockedModel = assertDeepSeekV41FlashModel(opts.providerConfig.modelId)
  const outDir = resolve(opts.outDir, target.id, 'shannon')
  const briefing = buildZeroHintBriefing(target)
  const runtime: ContainerOrCliRuntime = opts.shannonRuntime ?? 'cli'
  const shannonImage = opts.shannonImage ?? DEFAULT_SHANNON_IMAGE
  const shannonTargetUrl = rewriteLocalTargetForContainer(target.targetUrl)
  const shannonAiModel = toShannonAiModel(opts.providerConfig.provider, lockedModel)
  const workspace = toShannonWorkspaceName(target.id, opts.runId)
  const modelsConfigPath = resolveShannonModelsConfig(opts.providerConfig.provider, opts)
  const timeoutHours = Math.min(12, Math.max(1, Math.ceil(opts.durationMin / 60)))

  const repoPathError = target.repoPath
    ? undefined
    : `Shannon requires a white-box local repoPath for target "${target.id}"`
  const resolvedRepo = target.repoPath ? resolve(target.repoPath) : '<missing-repo-path>'

  const publicEnv: Record<string, string> = {
    SHANNON_AI_MODEL: shannonAiModel,
    SHANNON_AI_BASE_URL: opts.providerConfig.baseUrl,
    SHANNON_AGENT_TIMEOUT_HOURS: String(timeoutHours),
  }

  // Shannon's preflight rejects conflicting provider credentials (e.g. OPENAI_API_KEY alongside SHANNON_AI_API_KEY).
  const secretEnvRefs: Record<string, SecretRef> = {
    SHANNON_AI_API_KEY: opts.providerConfig.secretRef,
  }

  let command: string
  let args: string[]

  if (runtime === 'docker') {
    command = 'docker'
    args = [
      'run',
      '--rm',
      '--network',
      'host',
      '--add-host',
      'host.docker.internal:host-gateway',
      '-e',
      'SHANNON_AI_MODEL',
      '-e',
      'SHANNON_AI_BASE_URL',
      '-e',
      'SHANNON_AGENT_TIMEOUT_HOURS',
      '-e',
      'SHANNON_AI_API_KEY',
      '-v',
      `${resolvedRepo}:/workspace:ro`,
      '-v',
      `${outDir}:/output`,
      ...(modelsConfigPath ? ['-v', `${modelsConfigPath}:/models.json:ro`] : []),
      shannonImage,
      'start',
      '-u',
      shannonTargetUrl,
      '-r',
      '/workspace',
      '-o',
      '/output',
      '-w',
      workspace,
      '--follow',
      ...(modelsConfigPath ? ['--models-config', '/models.json'] : []),
    ]
  } else {
    command = 'shannon'
    args = [
      'start',
      '-u',
      shannonTargetUrl,
      '-r',
      resolvedRepo,
      '-o',
      outDir,
      '-w',
      workspace,
      '--follow',
      ...(modelsConfigPath ? ['--models-config', modelsConfigPath] : []),
    ]
  }

  return {
    tool: 'shannon',
    targetId: target.id,
    targetUrl: target.targetUrl,
    outDir,
    command,
    args,
    publicEnv,
    secretEnvRefs,
    displayCommand: formatDisplayCommand(command, args, publicEnv),
    briefing,
    budgetUsd: opts.budgetUsd,
    durationMin: opts.durationMin,
    modelId: lockedModel,
    provider: opts.providerConfig.provider,
    ...preflightErrorField(repoPathError, credentialPreflightError(opts.providerConfig)),
  }
}

/** Exhaustive command builder dispatcher across `'kovo-v9' | 'strix' | 'shannon'`. */
export function buildToolCommand(tool: ToolName, target: HeadToHeadTarget, opts: RunnerOptions): CommandPlan {
  switch (tool) {
    case 'kovo-v9':
      return buildKovoV9Command(target, opts)
    case 'strix':
      return buildStrixCommand(target, opts)
    case 'shannon':
      return buildShannonCommand(target, opts)
    default: {
      const exhaustive: never = tool
      throw new Error(`Unsupported tool: ${String(exhaustive)}`)
    }
  }
}

/** Returns a strictly secret-free JSON-serializable projection of a `CommandPlan`. */
export function sanitizeCommandPlanForLog(plan: CommandPlan): Record<string, unknown> {
  return {
    tool: plan.tool,
    targetId: plan.targetId,
    targetUrl: plan.targetUrl,
    outDir: plan.outDir,
    ...(plan.cwd ? { cwd: plan.cwd } : {}),
    command: plan.command,
    args: plan.args.map((a) => redactSecretText(a)),
    publicEnv: plan.publicEnv,
    secretEnvSources: Object.fromEntries(
      Object.entries(plan.secretEnvRefs).map(([envName, ref]) => [envName, ref.redactedSource]),
    ),
    displayCommand: plan.displayCommand,
    briefing: plan.briefing,
    budgetUsd: plan.budgetUsd,
    durationMin: plan.durationMin,
    modelId: plan.modelId,
    provider: plan.provider,
    ...(plan.preflightError ? { preflightError: plan.preflightError } : {}),
  }
}

export interface ExecuteCommandResult {
  plan: CommandPlan
  result: ToolRunResult
}

/**
 * Executes a `CommandPlan` (or returns a dry-run `ToolRunResult` when `dryRun: true`).
 * Writes sanitized `plan.json` and `normalized.json` to `plan.outDir` during live runs.
 */
export function executeToolCommand(
  plan: CommandPlan,
  target: HeadToHeadTarget,
  options: { dryRun?: boolean; env?: Readonly<Record<string, string | undefined>> } = {},
): ExecuteCommandResult {
  const startedAt = new Date().toISOString()

  if (options.dryRun) {
    return {
      plan,
      result: {
        tool: plan.tool,
        targetId: target.id,
        targetUrl: target.targetUrl,
        isCleanControl: Boolean(target.isCleanControl),
        modelId: plan.modelId,
        provider: plan.provider,
        status: 'dry_run',
        startedAt,
        finishedAt: startedAt,
        wallTimeMs: 0,
        costUsd: null,
        tokens: emptyTokenUsage(),
        timeToFirstFindingMs: null,
        findings: [],
        rawOutputPath: plan.outDir,
        warnings: plan.preflightError ? [plan.preflightError] : [],
      },
    }
  }

  const runtimeEnv = plan.preflightError ? {} : materializeRuntimeEnv(plan, options.env ?? process.env)
  const unresolvedSecrets = Object.keys(plan.secretEnvRefs).filter((name) => runtimeEnv[name] === undefined)
  const refusal = plan.preflightError
    ?? (unresolvedSecrets.length > 0
      ? `provider credential unresolved at spawn time for ${unresolvedSecrets.join(', ')}; refusing to spawn`
      : undefined)
  if (refusal) {
    return {
      plan,
      result: {
        tool: plan.tool,
        targetId: target.id,
        targetUrl: target.targetUrl,
        isCleanControl: Boolean(target.isCleanControl),
        modelId: plan.modelId,
        provider: plan.provider,
        status: 'failed',
        startedAt,
        finishedAt: new Date().toISOString(),
        wallTimeMs: 0,
        costUsd: null,
        tokens: emptyTokenUsage(),
        timeToFirstFindingMs: null,
        findings: [],
        rawOutputPath: plan.outDir,
        warnings: [refusal],
        error: refusal,
      },
    }
  }

  mkdirSync(plan.outDir, { recursive: true })
  writeFileSync(
    join(plan.outDir, 'plan.json'),
    `${JSON.stringify(sanitizeCommandPlanForLog(plan), null, 2)}\n`,
    { mode: 0o600 },
  )

  const timeoutMs =
    plan.tool === 'kovo-v9'
      ? Math.max(60_000, Math.round(plan.durationMin * 60_000) + 60_000)
      : Math.max(60_000, Math.round(plan.durationMin * 60_000))
  const t0 = Date.now()
  const proc = spawnSync(plan.command, [...plan.args], {
    ...(plan.cwd ? { cwd: plan.cwd } : {}),
    env: runtimeEnv,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
  })
  const wallTimeMs = Date.now() - t0
  const finishedAt = new Date().toISOString()

  const warnings: string[] = []
  let statusOverride: RunOutcomeStatus | undefined
  let errorMsg: string | undefined

  const timedOut =
    (proc.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT'
    || proc.signal === 'SIGTERM'
    || proc.signal === 'SIGKILL'

  if (timedOut) {
    statusOverride = 'timed_out'
    warnings.push(`process timed out after ${Math.round(wallTimeMs / 1000)}s`)
  } else if (proc.error) {
    statusOverride = 'failed'
    errorMsg = redactSecretText(`spawn error: ${proc.error.message}`)
  } else if (proc.status !== 0) {
    // Both Kovo CLI and Strix CLI use exit code 2 to signal confirmed findings discovered.
    const cleanFindingsExit = (plan.tool === 'kovo-v9' || plan.tool === 'strix') && proc.status === 2
    if (!cleanFindingsExit) {
      statusOverride = 'partial'
      warnings.push(`process exited with non-zero status ${proc.status}`)
    }
  }

  const normalized = normalizeToolOutput({
    tool: plan.tool,
    target,
    outputPath: plan.outDir,
    modelId: plan.modelId,
    provider: plan.provider,
    statusOverride,
    wallTimeMs,
    startedAt,
    finishedAt,
    warnings,
    error: errorMsg,
  })

  writeFileSync(
    join(plan.outDir, 'normalized.json'),
    `${JSON.stringify(normalized, null, 2)}\n`,
    { mode: 0o600 },
  )

  return { plan, result: normalized }
}
