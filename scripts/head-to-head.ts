#!/usr/bin/env node
/**
 * Head-to-Head Comparison Harness CLI (`Kovo v9 vs. Strix vs. Shannon`, DeepSeek V4.1 Flash ONLY).
 *
 * Modes:
 *   - `dry-run`: builds equalized, secret-free command plans for each (target, tool) pair and writes
 *                `dry-run-plan.json` without executing scanners.
 *   - `run`:     executes selected tools under identical `--budget-usd`, `--duration-min`, and zero-hint
 *                briefings, normalizes outputs, optionally pipes findings into `scripts/kovobench-adjudicate.ts`,
 *                and emits `scorecard.json` + `scorecard.md`.
 *   - `score`:   loads existing normalized or raw tool outputs under `--inputs` (default `--out-dir`),
 *                optionally runs or ingests `scripts/kovobench-adjudicate.ts` verdicts, and emits
 *                `scorecard.json` + `scorecard.md`.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  assertTriageDirOutsideRepo,
  redactSecretText,
  safePathSegment,
  TriagePathInsideRepoError,
} from './kovobench-adjudicate.ts'
import { normalizeToolOutput, toAdjudicationInput } from '../tools/head-to-head/normalizer.ts'
import {
  buildToolCommand,
  executeToolCommand,
  resolveProviderConfig,
  sanitizeCommandPlanForLog,
} from '../tools/head-to-head/runners.ts'
import type { CommandPlan, ContainerOrCliRuntime } from '../tools/head-to-head/runners.ts'
import { buildHeadToHeadScorecard, renderScorecardMarkdown } from '../tools/head-to-head/scorecard.ts'
import {
  assertDeepSeekV41FlashModel,
  DEEPSEEK_V41_FLASH_POLICY_LABEL,
  HEAD_TO_HEAD_MODES,
  MODEL_PROVIDER_IDS,
  TOOL_NAMES,
} from '../tools/head-to-head/types.ts'
import type {
  AdjudicationReport,
  HeadToHeadMode,
  HeadToHeadScorecard,
  HeadToHeadTarget,
  ModelProviderId,
  TargetManifest,
  ToolName,
  ToolRunResult,
} from '../tools/head-to-head/types.ts'

export interface HeadToHeadCliArgs {
  help: boolean
  mode: HeadToHeadMode
  tools: ToolName[]
  targetsPath?: string
  budgetUsd: number
  durationMin: number
  outDir: string
  inputsDir?: string
  runId: string
  provider?: ModelProviderId
  baseUrl?: string
  modelId?: string
  strixRuntime: ContainerOrCliRuntime
  shannonRuntime: ContainerOrCliRuntime
  shannonModelsConfig?: string
  adjudicate: boolean
  adjudicationReports: string[]
  triageDir?: string
  kovoDataDir?: string
  /** Explicit opt-in to write raw tool output / finding payloads under an in-repo `--out-dir`. */
  allowInRepoOutDir: boolean
}

const DEFAULT_BUDGET_USD = 5
const DEFAULT_DURATION_MIN = 30
/** Out-of-repo default output root (host-side state, like the KB-1 0-day triage dir). */
export const DEFAULT_OUT_SUBDIR = '.config/kovo/head-to-head'

function defaultRunId(): string {
  return `h2h-${new Date().toISOString().replace(/[:.]/g, '-')}`
}

/** Default `--out-dir`: `~/.config/kovo/head-to-head/<runId>` — never cwd-relative, never inside the repo. */
export function defaultOutDir(runId: string, home: string = homedir()): string {
  return join(home, DEFAULT_OUT_SUBDIR, safePathSegment(runId))
}

function parseToolList(raw: string): ToolName[] {
  const parts = raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0)
  if (parts.length === 0) {
    throw new Error('--tools must specify at least one tool (kovo-v9, strix, shannon)')
  }
  const out: ToolName[] = []
  for (const part of parts) {
    if (!(TOOL_NAMES as readonly string[]).includes(part)) {
      throw new Error(`unknown tool "${part}"; expected one of: ${TOOL_NAMES.join(', ')}`)
    }
    const tool = part as ToolName
    if (!out.includes(tool)) out.push(tool)
  }
  return out
}

function parsePositiveNumber(raw: string, flagName: string): number {
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`${flagName} must be a positive number (got "${raw}")`)
  }
  return parsed
}

function parseRuntime(raw: string, flagName: string): ContainerOrCliRuntime {
  const lowered = raw.trim().toLowerCase()
  if (lowered === 'cli' || lowered === 'docker') return lowered
  throw new Error(`${flagName} must be "cli" or "docker" (got "${raw}")`)
}

/** Parses CLI flags (`--flag value` and `--flag=value`); throws on unknown or invalid values. */
export function parseCliArgs(argv: readonly string[]): HeadToHeadCliArgs {
  const runId = defaultRunId()
  const args: HeadToHeadCliArgs = {
    help: false,
    mode: 'dry-run',
    tools: [...TOOL_NAMES],
    budgetUsd: DEFAULT_BUDGET_USD,
    durationMin: DEFAULT_DURATION_MIN,
    outDir: defaultOutDir(runId),
    runId,
    strixRuntime: 'cli',
    shannonRuntime: 'cli',
    adjudicate: false,
    adjudicationReports: [],
    allowInRepoOutDir: false,
  }
  let explicitOutDir = false

  const takeValue = (flag: string, inline: string | undefined, idx: number): { val: string; nextIdx: number } => {
    if (inline !== undefined) {
      if (inline.length === 0) throw new Error(`missing value for ${flag}`)
      return { val: inline, nextIdx: idx }
    }
    const next = argv[idx + 1]
    if (next === undefined || next.length === 0 || next.startsWith('-')) {
      throw new Error(`missing value for ${flag}`)
    }
    return { val: next, nextIdx: idx + 1 }
  }

  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i]
    if (raw === '-h' || raw === '--help') {
      args.help = true
      continue
    }
    if (raw === '--adjudicate') {
      args.adjudicate = true
      continue
    }
    if (raw === '--allow-in-repo-out-dir') {
      args.allowInRepoOutDir = true
      continue
    }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const inline = eq > 0 ? raw.slice(eq + 1) : undefined

    switch (flag) {
      case '--mode': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        if (!(HEAD_TO_HEAD_MODES as readonly string[]).includes(val)) {
          throw new Error(`invalid --mode "${val}"; expected: ${HEAD_TO_HEAD_MODES.join(' | ')}`)
        }
        args.mode = val as HeadToHeadMode
        break
      }
      case '--tools': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.tools = parseToolList(val)
        break
      }
      case '--targets': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.targetsPath = resolve(val)
        break
      }
      case '--budget-usd': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.budgetUsd = parsePositiveNumber(val, '--budget-usd')
        break
      }
      case '--duration-min': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.durationMin = parsePositiveNumber(val, '--duration-min')
        break
      }
      case '--out-dir': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.outDir = resolve(val)
        explicitOutDir = true
        break
      }
      case '--inputs': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.inputsDir = resolve(val)
        break
      }
      case '--run-id': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.runId = val
        if (!explicitOutDir) args.outDir = defaultOutDir(val)
        break
      }
      case '--provider': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        if (!(MODEL_PROVIDER_IDS as readonly string[]).includes(val)) {
          throw new Error(`invalid --provider "${val}"; expected: ${MODEL_PROVIDER_IDS.join(' | ')}`)
        }
        args.provider = val as ModelProviderId
        break
      }
      case '--base-url': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.baseUrl = val
        break
      }
      case '--model': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.modelId = assertDeepSeekV41FlashModel(val)
        break
      }
      case '--strix-runtime': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.strixRuntime = parseRuntime(val, '--strix-runtime')
        break
      }
      case '--shannon-runtime': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.shannonRuntime = parseRuntime(val, '--shannon-runtime')
        break
      }
      case '--shannon-models-config': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.shannonModelsConfig = resolve(val)
        break
      }
      case '--adjudication-report': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.adjudicationReports.push(resolve(val))
        break
      }
      case '--triage-dir': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.triageDir = resolve(val)
        break
      }
      case '--kovo-data-dir': {
        const { val, nextIdx } = takeValue(flag, inline, i)
        i = nextIdx
        args.kovoDataDir = resolve(val)
        break
      }
      default:
        throw new Error(`unknown argument: ${raw}`)
    }
  }

  return args
}

export function formatUsage(): string {
  return [
    'Head-to-Head Comparison Harness (Kovo v9 vs. Strix vs. Shannon)',
    `Model Policy: ${DEEPSEEK_V41_FLASH_POLICY_LABEL}`,
    '',
    'Usage:',
    '  node scripts/head-to-head.ts --mode <dry-run|run|score> --targets <manifest.json> [options]',
    '',
    'Options:',
    '  --mode <dry-run|run|score>      Execution mode (default: dry-run)',
    '  --tools <list>                  Comma-separated tools: kovo-v9,strix,shannon (default: all)',
    '  --targets <json-manifest>       Target manifest JSON (array or { "targets": [...] })',
    '  --budget-usd <n>                Identical per-target USD budget cap (default: 5)',
    '  --duration-min <n>              Identical per-target time limit in minutes (default: 30)',
    `  --out-dir <dir>                 Output directory for plans, runs, and scorecards (default: ~/${DEFAULT_OUT_SUBDIR}/<run-id>)`,
    '  --allow-in-repo-out-dir         Allow run / --adjudicate payloads under an --out-dir inside the repo',
    '  --inputs <dir>                  Input run directory for --mode score (default: --out-dir)',
    '  --run-id <id>                   Run identifier for scorecards and adjudication',
    '  --provider <id>                 DeepSeek provider: openscale | morph | openrouter',
    '  --base-url <url>                Override OpenAI-compatible API base URL',
    '  --model <id>                    DeepSeek V4.1 Flash model ID override (hard-locked)',
    '  --strix-runtime <cli|docker>    Strix invocation runtime (default: cli)',
    '  --shannon-runtime <cli|docker>  Shannon invocation runtime (default: cli)',
    '  --shannon-models-config <path>  Shannon pi models.json path (default: ~/tools/shannon/models.json for openscale/morph)',
    '  --adjudicate                    Pipe normalized findings into scripts/kovobench-adjudicate.ts',
    '  --adjudication-report <path>    Load pre-computed kovobench-adjudicate.ts report JSON (repeatable)',
    '  --triage-dir <dir>              Out-of-repo 0-day triage dir forwarded to kovobench-adjudicate.ts',
    '  --kovo-data-dir <dir>           Kovo data dir (default: ~/guardian-data)',
    '  -h, --help                      Show this help message',
    '',
    'Credentials (provider-specific only; --mode run refuses to start when none resolves):',
    '  openscale: $OPENSCALE_API_KEY | ~/.config/guardian-fixtures/openscale.key',
    '  morph:     $MORPH_API_KEY | ~/.config/guardian-fixtures/morph.key',
    '  openrouter: $OPENROUTER_API_KEY | ~/.config/guardian-fixtures/openrouter.key |',
    '              <kovo-data-dir>/credentials/$KOVO_H2H_OPENROUTER_CREDENTIAL_ID',
  ].join('\n')
}

export function loadTargetsManifest(manifestPath: string): HeadToHeadTarget[] {
  const raw = JSON.parse(readFileSync(manifestPath, 'utf8')) as unknown
  const list = Array.isArray(raw)
    ? raw
    : (raw && typeof raw === 'object' && Array.isArray((raw as TargetManifest).targets)
      ? (raw as TargetManifest).targets
      : null)
  if (!list || list.length === 0) {
    throw new Error(`Target manifest ${manifestPath} must contain a non-empty array of targets`)
  }
  const seen = new Set<string>()
  const targets: HeadToHeadTarget[] = []
  for (const item of list) {
    if (!item || typeof item !== 'object') {
      throw new Error('Every target entry must be an object')
    }
    const t = item as Partial<HeadToHeadTarget>
    if (typeof t.id !== 'string' || t.id.trim().length === 0) {
      throw new Error('Every target requires a non-empty string "id"')
    }
    if (typeof t.targetUrl !== 'string' || t.targetUrl.trim().length === 0) {
      throw new Error(`Target "${t.id}" requires a non-empty string "targetUrl"`)
    }
    if (seen.has(t.id)) {
      throw new Error(`Duplicate target id "${t.id}" in manifest`)
    }
    seen.add(t.id)
    targets.push(t as HeadToHeadTarget)
  }
  return targets
}

/** Loads previously normalized or raw tool results under `<inputsDir>/<targetId>/<tool>/`. */
export function discoverStoredResults(
  inputsDir: string,
  targets: readonly HeadToHeadTarget[],
  tools: readonly ToolName[],
  modelId: string,
  provider: ModelProviderId | 'custom',
): ToolRunResult[] {
  const results: ToolRunResult[] = []
  for (const target of targets) {
    for (const tool of tools) {
      const toolDir = join(inputsDir, target.id, tool)
      if (!existsSync(toolDir)) continue
      const normalizedFile = join(toolDir, 'normalized.json')
      if (existsSync(normalizedFile)) {
        const loaded = JSON.parse(readFileSync(normalizedFile, 'utf8')) as ToolRunResult
        results.push(loaded)
      } else {
        results.push(
          normalizeToolOutput({
            tool,
            target,
            outputPath: toolDir,
            modelId,
            provider,
          }),
        )
      }
    }
  }
  return results
}

function resolveRepoRoot(): string {
  const scriptDir = dirname(fileURLToPath(import.meta.url))
  return resolve(scriptDir, '..')
}

function buildAdjudicateCommandArgs(
  repoRoot: string,
  inputJsonPath: string,
  reportOutPath: string,
  runId: string,
  triageDir?: string,
): { command: string; args: string[] } {
  const adjudicateScript = join(repoRoot, 'scripts/kovobench-adjudicate.ts')
  const args = [
    adjudicateScript,
    '--input',
    inputJsonPath,
    '--out',
    reportOutPath,
    '--run-id',
    runId,
    // The KB-1 triage guard must check the known guardian root, not whatever cwd the operator launched from.
    '--repo-root',
    repoRoot,
    ...(triageDir ? ['--triage-dir', triageDir] : []),
  ]
  return { command: 'node', args }
}

/** Refuses an `--out-dir` that would hold raw tool output / finding payloads inside the repo (KB-1 parity). */
function assertOutDirOutsideRepo(outDir: string, repoRoot: string): void {
  try {
    assertTriageDirOutsideRepo(outDir, repoRoot)
  } catch (err) {
    if (!(err instanceof TriagePathInsideRepoError)) throw err
    throw new Error(
      `Refusing --out-dir ${outDir}: it holds unredacted finding payloads and resolves inside the repository `
        + `(${repoRoot}) or cannot be resolved safely; choose an out-of-repo dir (default ~/${DEFAULT_OUT_SUBDIR}/<run-id>) `
        + 'or pass --allow-in-repo-out-dir',
    )
  }
}

export interface HeadToHeadCliOutcome {
  mode: HeadToHeadMode
  runId: string
  outDir: string
  plans: CommandPlan[]
  results: ToolRunResult[]
  scorecard?: HeadToHeadScorecard
  scorecardJsonPath?: string
  scorecardMarkdownPath?: string
  dryRunPlanPath?: string
  adjudicationReportPath?: string
}

export function runHeadToHeadCli(
  args: HeadToHeadCliArgs,
  deps: { env?: Readonly<Record<string, string | undefined>>; homeDir?: string; repoRoot?: string } = {},
): HeadToHeadCliOutcome {
  if (!args.targetsPath) {
    throw new Error('--targets <manifest.json> is required (see --help)')
  }

  const repoRoot = deps.repoRoot ?? resolveRepoRoot()
  const targets = loadTargetsManifest(args.targetsPath)
  const providerConfig = resolveProviderConfig({
    provider: args.provider,
    baseUrl: args.baseUrl,
    modelId: args.modelId,
    env: deps.env,
    homeDir: deps.homeDir,
    kovoDataDir: args.kovoDataDir,
  })

  // Fail fast (before any directory or payload is written) on misconfiguration.
  if (args.mode === 'run' && !providerConfig.credentialAvailable) {
    throw new Error(
      `--mode run preflight failed: no ${providerConfig.label} credential resolved `
        + `(${providerConfig.secretRef.redactedSource}); refusing to spawn scanners without a provider-specific API key`,
    )
  }
  if ((args.mode === 'run' || args.adjudicate) && !args.allowInRepoOutDir) {
    assertOutDirOutsideRepo(args.outDir, repoRoot)
  }
  if (args.adjudicate && args.triageDir) {
    assertTriageDirOutsideRepo(args.triageDir, repoRoot)
  }

  mkdirSync(args.outDir, { recursive: true })

  if (args.mode === 'dry-run') {
    const plans: CommandPlan[] = []
    const results: ToolRunResult[] = []
    for (const target of targets) {
      for (const tool of args.tools) {
        const plan = buildToolCommand(tool, target, {
          budgetUsd: args.budgetUsd,
          durationMin: args.durationMin,
          outDir: args.outDir,
          providerConfig,
          runId: args.runId,
          repoRoot,
          homeDir: deps.homeDir,
          kovoDataDir: args.kovoDataDir,
          strixRuntime: args.strixRuntime,
          shannonRuntime: args.shannonRuntime,
          shannonModelsConfig: args.shannonModelsConfig,
          dryRun: true,
        })
        plans.push(plan)
        results.push(executeToolCommand(plan, target, { dryRun: true, env: deps.env }).result)
      }
    }

    const adjInputPath = join(args.outDir, 'adjudication-input.json')
    const adjReportPath = join(args.outDir, 'adjudication-report.json')
    const adjudicationCommand = args.adjudicate
      ? buildAdjudicateCommandArgs(repoRoot, adjInputPath, adjReportPath, args.runId, args.triageDir)
      : undefined

    const dryRunPayload = {
      schema: 'kovo.head-to-head-dry-run/v1',
      runId: args.runId,
      modelLock: DEEPSEEK_V41_FLASH_POLICY_LABEL,
      provider: {
        id: providerConfig.provider,
        label: providerConfig.label,
        baseUrl: providerConfig.baseUrl,
        modelId: providerConfig.modelId,
        litellmModel: providerConfig.litellmModel,
        credentialAvailable: providerConfig.credentialAvailable,
        secretSource: providerConfig.secretRef.redactedSource,
      },
      budgetUsd: args.budgetUsd,
      durationMin: args.durationMin,
      tools: args.tools,
      targets: targets.map((t) => ({
        id: t.id,
        targetUrl: t.targetUrl,
        isCleanControl: Boolean(t.isCleanControl),
        expectedVulnsCount: t.expectedVulns?.length ?? 0,
        hasRepoPath: Boolean(t.repoPath),
      })),
      plans: plans.map(sanitizeCommandPlanForLog),
      ...(adjudicationCommand ? { adjudicationCommand } : {}),
    }

    const dryRunPlanPath = join(args.outDir, 'dry-run-plan.json')
    writeFileSync(dryRunPlanPath, `${JSON.stringify(dryRunPayload, null, 2)}\n`, { mode: 0o600 })
    return {
      mode: 'dry-run',
      runId: args.runId,
      outDir: args.outDir,
      plans,
      results,
      dryRunPlanPath,
    }
  }

  const plans: CommandPlan[] = []
  let results: ToolRunResult[] = []

  if (args.mode === 'run') {
    for (const target of targets) {
      for (const tool of args.tools) {
        const plan = buildToolCommand(tool, target, {
          budgetUsd: args.budgetUsd,
          durationMin: args.durationMin,
          outDir: args.outDir,
          providerConfig,
          runId: args.runId,
          repoRoot,
          homeDir: deps.homeDir,
          kovoDataDir: args.kovoDataDir,
          strixRuntime: args.strixRuntime,
          shannonRuntime: args.shannonRuntime,
          shannonModelsConfig: args.shannonModelsConfig,
          dryRun: false,
        })
        plans.push(plan)
        const execOutcome = executeToolCommand(plan, target, { dryRun: false, env: deps.env })
        results.push(execOutcome.result)
      }
    }
  } else {
    const inputsDir = args.inputsDir ?? args.outDir
    results = discoverStoredResults(inputsDir, targets, args.tools, providerConfig.modelId, providerConfig.provider)
  }

  const loadedAdjudications: AdjudicationReport[] = []
  for (const reportPath of args.adjudicationReports) {
    const parsed = JSON.parse(readFileSync(reportPath, 'utf8')) as AdjudicationReport
    loadedAdjudications.push(parsed)
  }

  let adjudicationReportPath: string | undefined
  if (args.adjudicate) {
    const adjPayload = toAdjudicationInput(args.runId, results)
    const adjInputPath = join(args.outDir, 'adjudication-input.json')
    adjudicationReportPath = join(args.outDir, 'adjudication-report.json')
    writeFileSync(adjInputPath, `${JSON.stringify(adjPayload, null, 2)}\n`, { mode: 0o600 })

    const adjCmd = buildAdjudicateCommandArgs(repoRoot, adjInputPath, adjudicationReportPath, args.runId, args.triageDir)
    const res = spawnSync(adjCmd.command, adjCmd.args, {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    })
    if (res.error || res.status !== 0) {
      const detail = redactSecretText(res.stderr || res.error?.message || `exit_${res.status}`)
      throw new Error(`kovobench-adjudicate failed: ${detail.slice(0, 600)}`)
    }
    const generatedReport = JSON.parse(readFileSync(adjudicationReportPath, 'utf8')) as AdjudicationReport
    loadedAdjudications.push(generatedReport)
  }

  const scorecard = buildHeadToHeadScorecard({
    runId: args.runId,
    results,
    targets,
    adjudication: loadedAdjudications.length > 0 ? loadedAdjudications : undefined,
    tools: args.tools,
  })
  const markdown = renderScorecardMarkdown(scorecard)
  const scorecardJsonPath = join(args.outDir, 'scorecard.json')
  const scorecardMarkdownPath = join(args.outDir, 'scorecard.md')
  writeFileSync(scorecardJsonPath, `${JSON.stringify(scorecard, null, 2)}\n`, { mode: 0o600 })
  writeFileSync(scorecardMarkdownPath, markdown, { mode: 0o600 })

  return {
    mode: args.mode,
    runId: args.runId,
    outDir: args.outDir,
    plans,
    results,
    scorecard,
    scorecardJsonPath,
    scorecardMarkdownPath,
    adjudicationReportPath,
  }
}

function main(argv: readonly string[]): number {
  const args = parseCliArgs(argv)
  if (args.help) {
    console.log(formatUsage())
    return 0
  }
  const outcome = runHeadToHeadCli(args)
  if (outcome.mode === 'dry-run') {
    console.log(
      JSON.stringify(
        {
          mode: outcome.mode,
          runId: outcome.runId,
          planCount: outcome.plans.length,
          dryRunPlanPath: outcome.dryRunPlanPath,
        },
        null,
        2,
      ),
    )
    return 0
  }
  console.log(
    JSON.stringify(
      {
        mode: outcome.mode,
        runId: outcome.runId,
        runsScored: outcome.results.length,
        scorecardJsonPath: outcome.scorecardJsonPath,
        scorecardMarkdownPath: outcome.scorecardMarkdownPath,
        ...(outcome.adjudicationReportPath ? { adjudicationReportPath: outcome.adjudicationReportPath } : {}),
      },
      null,
      2,
    ),
  )
  return 0
}

const isMain = Boolean(
  process.argv[1]
  && (import.meta.url === pathToFileURL(resolve(process.argv[1])).href
    || (existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href)),
)

if (isMain) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    const msg = redactSecretText(err instanceof Error ? err.message : String(err))
    console.error(`head-to-head: ${msg}`)
    process.exitCode = 2
  }
}
