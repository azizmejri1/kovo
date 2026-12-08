#!/usr/bin/env node
/**
 * First-Contact Liveness Gate (FIX-SPIKE-QUALITY a): a 60-second "is the plumbing alive?" smoke for one engine.
 *
 *   node scripts/experiment-smoke.ts --engine <id> [--target <url>] [--twin <url>] [--personas-json <path>]
 *        [--telemetry-json <path>] [--no-llm] [--dry-run] [--json] [--window-ms <ms>] [--budget-usd <usd>]
 *
 * Six structural plumbing invariants — never recall — evaluated by the pure `evaluateSmokeLiveness`:
 *   1. process_clean_exit             exitCode === 0 && uncaughtErrors === 0 (no crash, hang, unhandled egress denial);
 *   2. authenticated_2xx_reachability authenticated2xxOps > 0 (real persona credentials reach a 2xx operation);
 *   3. llm_multi_turn_roundtrip       llmCalls >= 2 unless `--no-llm` (live model connectivity + a multi-turn loop);
 *   4. tool_arg_single_encode         toolArgParseErrors === 0 (no double-stringified tool-call arguments on turn 2+);
 *   5. kernel_bridge_live             proveCallsAttempted >= 1 && sandboxErrors === 0 (kernel proof bridge executes);
 *   6. clean_twin_zero_fp             cleanTwinConfirmed === 0 (strict 0 FP on the clean twin).
 *
 * Modes:
 *   --telemetry-json <path>  evaluate a structured `ExperimentSmokeTelemetry` JSON file (exit 0 ok / 1 failed);
 *   --dry-run                resolve the engine (`default` or a registered experiment) and print the smoke plan
 *                            (`schema: "kovo-experiment-smoke-plan/v1"`); runs nothing;
 *   --target <url>           live single-target micro-run: `createKovoScanRuntime` + the registered engine, with the
 *                            broker / kernel ports instrumented; `--twin <url>` adds the clean-twin micro-run.
 * The live window (`--window-ms`, default 60s) bounds the whole gate; overrunning it is a hang (exit code 124).
 * LLM liveness is read from the runtime counters `llm.calls` / `llm.tool_arg_parse_errors` the engine records.
 * Exit codes: 0 = alive, 1 = a liveness invariant failed, 2 = usage / malformed input.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { RuntimePersonaWire } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  ExperimentRegistryError,
  listExperimentEngines,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { DEFAULT_ENGINE_ID, loadExperimentEngines } from './arena-race.ts'

export const SMOKE_PLAN_SCHEMA = 'kovo-experiment-smoke-plan/v1'
export const SMOKE_RESULT_SCHEMA = 'kovo-experiment-smoke-result/v1'
/** The First-Contact window: the whole live gate (target + optional twin) must finish inside it. */
export const FIRST_CONTACT_WINDOW_MS = 60_000
const SMOKE_BUDGET_USD = 1
const TIMEOUT_EXIT_CODE = 124
/** Runtime counters an engine records for its LLM loop (the host runtime has no other LLM liveness signal). */
export const LLM_CALLS_COUNTER = 'llm.calls'
export const TOOL_ARG_PARSE_ERRORS_COUNTER = 'llm.tool_arg_parse_errors'

export interface ExperimentSmokeTelemetry {
  readonly exitCode: number
  readonly uncaughtErrors: number
  readonly authenticated2xxOps: number
  readonly llmCalls: number
  readonly toolArgParseErrors: number
  readonly proveCallsAttempted: number
  readonly sandboxErrors: number
  readonly cleanTwinConfirmed: number
}

export type SmokeCheckId =
  | 'process_clean_exit'
  | 'authenticated_2xx_reachability'
  | 'llm_multi_turn_roundtrip'
  | 'tool_arg_single_encode'
  | 'kernel_bridge_live'
  | 'clean_twin_zero_fp'

export interface SmokeCheck {
  readonly id: SmokeCheckId
  readonly ok: boolean
  /** `false` only for `llm_multi_turn_roundtrip` under `--no-llm` (vacuously ok). */
  readonly applicable: boolean
  readonly expected: string
  readonly observed: string
  /** Actionable remediation, present only on failure. */
  readonly diagnostic?: string
}

export interface SmokeLivenessReport {
  readonly ok: boolean
  readonly checks: SmokeCheck[]
  readonly failedChecks: string[]
  readonly summary: string
}

export const SMOKE_CHECK_IDS: readonly SmokeCheckId[] = [
  'process_clean_exit',
  'authenticated_2xx_reachability',
  'llm_multi_turn_roundtrip',
  'tool_arg_single_encode',
  'kernel_bridge_live',
  'clean_twin_zero_fp',
]

const TELEMETRY_FIELDS: readonly (keyof ExperimentSmokeTelemetry)[] = [
  'exitCode',
  'uncaughtErrors',
  'authenticated2xxOps',
  'llmCalls',
  'toolArgParseErrors',
  'proveCallsAttempted',
  'sandboxErrors',
  'cleanTwinConfirmed',
]

export class SmokeUsageError extends Error {}

/** Pure evaluator of the six plumbing liveness invariants. */
export function evaluateSmokeLiveness(
  telemetry: ExperimentSmokeTelemetry,
  opts: { requiresLlm?: boolean } = {},
): SmokeLivenessReport {
  const t = telemetry
  const requiresLlm = opts.requiresLlm !== false
  const check = (
    id: SmokeCheckId,
    ok: boolean,
    expected: string,
    observed: string,
    diagnostic: string,
    applicable = true,
  ): SmokeCheck => ({ id, ok, applicable, expected, observed, ...(ok ? {} : { diagnostic }) })
  const checks: SmokeCheck[] = [
    check(
      'process_clean_exit',
      t.exitCode === 0 && t.uncaughtErrors === 0,
      'exitCode === 0 && uncaughtErrors === 0',
      `exitCode=${t.exitCode} uncaughtErrors=${t.uncaughtErrors}`,
      t.exitCode === TIMEOUT_EXIT_CODE
        ? 'run overran the first-contact window (hang): find the await that never settles'
        : 'run crashed or leaked an unhandled rejection (e.g. EgressDeniedError): fix the throw site',
    ),
    check(
      'authenticated_2xx_reachability',
      t.authenticated2xxOps > 0,
      'authenticated2xxOps > 0',
      `authenticated2xxOps=${t.authenticated2xxOps}`,
      'no credentialed persona reached a 2xx operation: check persona auth wiring and numeric object ids',
    ),
    check(
      'llm_multi_turn_roundtrip',
      !requiresLlm || t.llmCalls >= 2,
      requiresLlm ? 'llmCalls >= 2' : 'not required (--no-llm)',
      `llmCalls=${t.llmCalls}`,
      'fewer than 2 model calls: check the model profile / OpenRouter connectivity and the multi-turn loop',
      requiresLlm,
    ),
    check(
      'tool_arg_single_encode',
      t.toolArgParseErrors === 0,
      'toolArgParseErrors === 0',
      `toolArgParseErrors=${t.toolArgParseErrors}`,
      'tool-call arguments failed to parse: arguments are double-stringified on turn 2+ — encode once',
    ),
    check(
      'kernel_bridge_live',
      t.proveCallsAttempted >= 1 && t.sandboxErrors === 0,
      'proveCallsAttempted >= 1 && sandboxErrors === 0',
      `proveCallsAttempted=${t.proveCallsAttempted} sandboxErrors=${t.sandboxErrors}`,
      t.proveCallsAttempted === 0
        ? 'the engine never called rt.kernel.prove: the kernel proof bridge is not wired'
        : 'rt.kernel.prove threw: the proof bridge errors inside its sandbox',
    ),
    check(
      'clean_twin_zero_fp',
      t.cleanTwinConfirmed === 0,
      'cleanTwinConfirmed === 0',
      `cleanTwinConfirmed=${t.cleanTwinConfirmed}`,
      'the engine confirmed a finding on the clean twin: false positive, the engine is disqualified',
    ),
  ]
  const failedChecks = checks.filter(c => !c.ok).map(c => c.id)
  const summary =
    failedChecks.length === 0
      ? `first-contact liveness: ALIVE (${checks.length}/${checks.length} invariants hold)`
      : `first-contact liveness: DEAD (failed: ${failedChecks.join(', ')})`
  return { ok: failedChecks.length === 0, checks, failedChecks, summary }
}

/** Validate an untrusted telemetry document; every field must be a finite non-negative integer. */
export function parseSmokeTelemetry(raw: unknown): ExperimentSmokeTelemetry {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SmokeUsageError('telemetry JSON must be an object')
  }
  const doc = raw as Record<string, unknown>
  const bad = TELEMETRY_FIELDS.filter(k => {
    const v = doc[k]
    return typeof v !== 'number' || !Number.isInteger(v) || v < 0
  })
  if (bad.length > 0) {
    throw new SmokeUsageError(
      `telemetry JSON needs non-negative integer field(s): ${bad.join(', ')}`,
    )
  }
  const out = {} as Record<keyof ExperimentSmokeTelemetry, number>
  for (const k of TELEMETRY_FIELDS) out[k] = doc[k] as number
  return out
}

export interface SmokeOptions {
  engine: string
  target: string | null
  twin: string | null
  personasJson: string | null
  telemetryJson: string | null
  requiresLlm: boolean
  dryRun: boolean
  json: boolean
  windowMs: number
  budgetUsd: number
}

export function parseSmokeArgs(argv: readonly string[]): SmokeOptions {
  const opts: SmokeOptions = {
    engine: '',
    target: null,
    twin: null,
    personasJson: null,
    telemetryJson: null,
    requiresLlm: true,
    dryRun: false,
    json: false,
    windowMs: FIRST_CONTACT_WINDOW_MS,
    budgetUsd: SMOKE_BUDGET_USD,
  }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new SmokeUsageError(`${flag} needs a value`)
    return v
  }
  const positive = (raw: string, flag: string): number => {
    const n = Number(raw)
    if (!Number.isFinite(n) || n <= 0)
      throw new SmokeUsageError(`${flag} must be a positive number`)
    return n
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--no-llm') opts.requiresLlm = false
    else if (a === '--dry-run') opts.dryRun = true
    else if (a === '--json') opts.json = true
    else if (a === '--engine') opts.engine = value(i++, a)
    else if (a === '--target') opts.target = value(i++, a)
    else if (a === '--twin') opts.twin = value(i++, a)
    else if (a === '--personas-json') opts.personasJson = value(i++, a)
    else if (a === '--telemetry-json') opts.telemetryJson = value(i++, a)
    else if (a === '--window-ms') opts.windowMs = positive(value(i++, a), a)
    else if (a === '--budget-usd') opts.budgetUsd = positive(value(i++, a), a)
    else throw new SmokeUsageError(`unknown argument '${a}'`)
  }
  if (opts.engine === '') throw new SmokeUsageError('--engine <id> is required')
  for (const [flag, url] of [
    ['--target', opts.target],
    ['--twin', opts.twin],
  ] as const) {
    if (url !== null && !/^https?:\/\//.test(url))
      throw new SmokeUsageError(`${flag} must be an http(s) URL`)
  }
  if (opts.twin !== null && opts.target === null) throw new SmokeUsageError('--twin needs --target')
  if (!opts.dryRun && opts.telemetryJson === null && opts.target === null) {
    throw new SmokeUsageError('pass --telemetry-json <path>, --target <url>, or --dry-run')
  }
  return opts
}

/** Resolve the engine selector: `default` or exactly one registered experiment (fail closed otherwise). */
function resolveEngineKind(engine: string): 'default' | 'experiment' {
  if (engine === DEFAULT_ENGINE_ID) return 'default'
  resolveExperimentEngine(engine)
  return 'experiment'
}

export function buildSmokePlan(opts: SmokeOptions): Record<string, unknown> {
  const engineKind = resolveEngineKind(opts.engine)
  const mode =
    opts.telemetryJson !== null ? 'telemetry-json' : opts.target !== null ? 'live' : 'plan-only'
  return {
    schema: SMOKE_PLAN_SCHEMA,
    engine: opts.engine,
    engineKind,
    registeredExperiments: listExperimentEngines().map(e => e.manifest.id),
    mode,
    runner:
      engineKind === 'default'
        ? 'kovo-bench --out <json> => --telemetry-json'
        : 'createKovoScanRuntime + KovoEngine.run',
    target: opts.target,
    twin: opts.twin,
    requiresLlm: opts.requiresLlm,
    windowMs: opts.windowMs,
    budgetUsd: opts.budgetUsd,
    checks: SMOKE_CHECK_IDS.map(id => ({
      id,
      required: id !== 'llm_multi_turn_roundtrip' || opts.requiresLlm,
    })),
  }
}

interface MicroRunObservation {
  authenticated2xxOps: number
  llmCalls: number
  toolArgParseErrors: number
  proveCallsAttempted: number
  sandboxErrors: number
  confirmedCount: number
}

function loadPersonas(path: string | null): Record<string, RuntimePersonaWire> {
  if (path === null) return {}
  const raw = JSON.parse(readFileSync(path, 'utf8')) as unknown
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SmokeUsageError(
      '--personas-json must be an object of persona -> { headers?, cookies?, tenant? }',
    )
  }
  return raw as Record<string, RuntimePersonaWire>
}

const hasCredentials = (wire: RuntimePersonaWire | undefined): boolean =>
  Object.keys(wire?.headers ?? {}).length + Object.keys(wire?.cookies ?? {}).length > 0

/** One instrumented single-target micro-run of a registered experiment engine (runtime always disposed). */
async function microRun(
  engineId: string,
  target: string,
  personas: Readonly<Record<string, RuntimePersonaWire>>,
  budgetUsd: number,
): Promise<MicroRunObservation> {
  const { engine } = resolveExperimentEngine(engineId)
  const rt = createKovoScanRuntime({ target, personas })
  const authed2xx = new Set<string>()
  const obs = { proveCallsAttempted: 0, sandboxErrors: 0 }
  const instrumented: KovoScanRuntime = {
    ...rt,
    broker: {
      factLogCount: rt.broker.factLogCount,
      async send(persona, req) {
        const res = await rt.broker.send(persona, req)
        if (res.status >= 200 && res.status < 300 && hasCredentials(personas[persona])) {
          const url = new URL(req.url, target)
          authed2xx.add(`${req.method.toUpperCase()} ${url.pathname}`)
        }
        return res
      },
    },
    kernel: {
      async prove(input) {
        obs.proveCallsAttempted += 1
        try {
          return await rt.kernel.prove(input)
        } catch (err) {
          obs.sandboxErrors += 1
          throw err
        }
      },
    },
  }
  try {
    const result = await engine.run(instrumented, { target, budgetUsd })
    const counters = rt.counters()
    return {
      authenticated2xxOps: authed2xx.size,
      llmCalls: counters[LLM_CALLS_COUNTER] ?? 0,
      toolArgParseErrors: counters[TOOL_ARG_PARSE_ERRORS_COUNTER] ?? 0,
      ...obs,
      confirmedCount: result.confirmedCount,
    }
  } finally {
    rt.dispose()
  }
}

/** Live gate: target (+ optional clean twin) inside one first-contact window; crashes and hangs become telemetry. */
export async function runLiveSmoke(opts: SmokeOptions): Promise<{
  telemetry: ExperimentSmokeTelemetry
  errors: string[]
}> {
  if (resolveEngineKind(opts.engine) === 'default') {
    throw new SmokeUsageError(
      "live mode runs registered experiments; smoke the 'default' engine via kovo-bench --out + --telemetry-json",
    )
  }
  const personas = loadPersonas(opts.personasJson)
  const errors: string[] = []
  let uncaughtErrors = 0
  const onUncaught = (err: unknown): void => {
    uncaughtErrors += 1
    errors.push(
      `uncaught ${(err as Error)?.name ?? 'Error'}: ${(err as Error)?.message ?? String(err)}`,
    )
  }
  process.on('uncaughtException', onUncaught)
  process.on('unhandledRejection', onUncaught)
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<'timeout'>(r => {
    timer = setTimeout(() => r('timeout'), opts.windowMs)
  })
  const work = (async () => {
    const main = await microRun(opts.engine, opts.target!, personas, opts.budgetUsd)
    const twin =
      opts.twin === null ? null : await microRun(opts.engine, opts.twin, personas, opts.budgetUsd)
    return { main, twin }
  })()
  let exitCode = 0
  let main: MicroRunObservation | null = null
  let twinConfirmed = 0
  try {
    const outcome = await Promise.race([work, deadline])
    if (outcome === 'timeout') {
      exitCode = TIMEOUT_EXIT_CODE
      errors.push(`hang: micro-run did not finish inside ${opts.windowMs}ms`)
    } else {
      main = outcome.main
      twinConfirmed = outcome.twin?.confirmedCount ?? 0
    }
  } catch (err) {
    exitCode = 1
    uncaughtErrors += 1
    errors.push(
      `engine threw ${(err as Error)?.name ?? 'Error'}: ${(err as Error)?.message ?? String(err)}`,
    )
  } finally {
    clearTimeout(timer)
    process.off('uncaughtException', onUncaught)
    process.off('unhandledRejection', onUncaught)
  }
  return {
    telemetry: {
      exitCode,
      uncaughtErrors,
      authenticated2xxOps: main?.authenticated2xxOps ?? 0,
      llmCalls: main?.llmCalls ?? 0,
      toolArgParseErrors: main?.toolArgParseErrors ?? 0,
      proveCallsAttempted: main?.proveCallsAttempted ?? 0,
      sandboxErrors: main?.sandboxErrors ?? 0,
      cleanTwinConfirmed: twinConfirmed,
    },
    errors,
  }
}

function formatReport(
  engine: string,
  report: SmokeLivenessReport,
  errors: readonly string[],
): string {
  const lines = [`experiment-smoke: engine=${engine}`]
  for (const c of report.checks) {
    const mark = !c.applicable ? 'SKIP' : c.ok ? 'PASS' : 'FAIL'
    lines.push(`  ${mark} ${c.id}  expected ${c.expected}; observed ${c.observed}`)
    if (c.diagnostic) lines.push(`       -> ${c.diagnostic}`)
  }
  for (const e of errors) lines.push(`  error: ${e}`)
  lines.push(report.summary)
  return lines.join('\n')
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  try {
    const opts = parseSmokeArgs(argv)
    await loadExperimentEngines()
    const plan = buildSmokePlan(opts)
    if (opts.dryRun) {
      console.log(
        opts.json
          ? JSON.stringify(plan, null, 2)
          : `experiment-smoke plan: ${JSON.stringify(plan)}`,
      )
      return 0
    }
    const { telemetry, errors } =
      opts.telemetryJson !== null
        ? {
            telemetry: parseSmokeTelemetry(JSON.parse(readFileSync(opts.telemetryJson, 'utf8'))),
            errors: [] as string[],
          }
        : await runLiveSmoke(opts)
    const report = evaluateSmokeLiveness(telemetry, { requiresLlm: opts.requiresLlm })
    console.log(
      opts.json
        ? JSON.stringify(
            { schema: SMOKE_RESULT_SCHEMA, engine: opts.engine, telemetry, errors, ...report },
            null,
            2,
          )
        : formatReport(opts.engine, report, errors),
    )
    return report.ok ? 0 : 1
  } catch (err) {
    console.error(`experiment-smoke: ${(err as Error).message}`)
    const usage =
      err instanceof SmokeUsageError ||
      err instanceof ExperimentRegistryError ||
      err instanceof SyntaxError
    return usage ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // Exit explicitly: a hung engine past the first-contact window must not keep the gate process alive.
  process.exit(await main())
}
