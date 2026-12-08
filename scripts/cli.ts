#!/usr/bin/env -S node --disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { assetOriginForEnvironment, personaHandle } from '../src/domain.ts'
import type { CapabilityTier, Finding, PersonaPrivilege } from '../src/domain.ts'
import { projectRunFindings, type OperatorTriageOverlay } from '../src/findings-view.ts'
import { formatUnverifiedLeadsJson, selectStoredLeads, selectUnverifiedLeads } from '../src/server/app/export/leads-export.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { autoCertifyAdvisoriesForRun, runAdvisoryCli } from '../src/server/app/cli/advisory-cli.ts'
import { loadKnownAdvisoriesFile, type KnownAdvisoryRecord } from '../src/server/app/export/advisory-export.ts'
import { armRunSeedSurface, disarmRunSeedSurface, parseSeedSurfaceLeads, type SeedSurfaceLead } from '../src/server/engine/index.ts'
import { Execution, productionTurnTimeouts } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { assertLocalLabAllowed, getSharedLabRunner, LabRunner } from '../src/server/lab-runner.ts'
import { acquireScanFsSentinel, type ScanFsSentinel } from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { normalizeRole } from '../src/server/oracle-invariants.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { normalizePersonaExtraHeaders } from '../src/server/boundary/custody/persona-extra-headers.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { exportReportSarif, type SarifLog } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import {
  armRunCodeAuditorBackend, disarmRunCodeAuditorBackend, type CodeAuditorBackendConfig,
} from '../src/server/engine/code-auditor-backend.ts'
import {
  AUDITOR_BACKEND_HELP, isAuditorBackendFlag, resolveAuditorBackendFlags, type AuditorBackendFlags,
} from './lib/cli-auditor-backend-args.ts'

export type FailOnSeverity = 'critical' | 'high' | 'medium' | 'low'

export interface CliOptions {
  command: 'scan' | 'help'
  repos: string[]
  diffBase?: string
  origins: string[]
  tier?: CapabilityTier
  personas: string[]
  maxRps: number
  budgetUsd: number
  budgetRequests?: number
  sarifPath?: string
  failOn: FailOnSeverity
  localLab: boolean
  composeFile?: string
  labPort?: number
  labHealthPath?: string
  labSeedCommand?: string
  iast: boolean
  outputDir: string
  goal?: string
  timeoutSec: number
  /** True when the operator passed `--timeout-sec` explicitly (makes it the engine's explicit run budget). */
  timeoutExplicit?: boolean
  /** `--no-llm`: run `Execution` with zero LLM (no model profile required): the deterministic Recall v10 matrix sweep
   *  (the sole `--no-llm` path; `KOVO_V10_MATRIX_SWEEP` only gates the agentic sweep). */
  noLlm: boolean
  /** Dev-only stage ablation: `--seed-surface <json>` leads injected into the Lead Market at T=0 (discovery hints only). */
  seedSurfacePath?: string
  /** `--seed-surface-only`: run ONLY the seeded leads (no white-box pre-pass, matrix sweep, browser crawl, or hunters). */
  seedSurfaceOnly: boolean
  /** `--advisory-out <dir>`: Gate-6 auto-certify + local human-review advisory bundle per confirmed CVSS >= 7.0 finding. */
  advisoryOut?: string
  /** `--known-advisories <file>`: offline OSV/GHSA records for the advisory duplicate check (needs --advisory-out). */
  knownAdvisoriesPath?: string
  /** Dual-Role Code Auditor backend (`--auditor-*`; absent => the default single-model auditor). */
  auditorBackend?: CodeAuditorBackendConfig
  help: boolean
}

export interface ParsedPersonaConfig {
  handle: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  authKind: 'cookie' | 'bearer' | 'header'
  headerName?: string
  /** Optional extra request headers sent alongside the primary credential (JSON persona files only). */
  headers?: Record<string, string>
  originAllowlist: string[]
  secret: string
  canaryMarkers: string[]
}

const SEVERITY_ORDER: Record<string, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

export function formatCliHelp(): string {
  return [
    'Kovo Headless Security Scanner CLI',
    '',
    'Usage:',
    '  kovo scan [options]',
    '',
    'Options:',
    '  --repo <path>              Local repository path to mount read-only into /repos (repeatable)',
    '  --diff-base <ref>          PR-diff CI mode: scope audit to `git diff --name-only <ref>...HEAD`',
    '  --origin <url>             Approved target origin URL (repeatable)',
    '  --tier <0-3>               Capability tier (0=offline/static, 1=read-only, 2=auth, 3=active/HITL)',
    '  --persona <handle:file>    Persona credential file (repeatable; file MUST be mode 0600)',
    '                             JSON form: {"secret","authKind":"cookie|bearer|header","headerName",',
    '                             "headers":{"x-api-key":"..."}} sends extra headers with the credential',
    '  --max-rps <n>              Max requests per second per origin (default: 5)',
    '  --budget-usd <n>           Max LLM spend budget in USD (default: 15)',
    '  --budget-requests <n>      Max brokered requests (default: 4000 public / 10000 local-lab)',
    '  --sarif <path>             Write OASIS SARIF 2.1.0 report JSON to path',
    '  --fail-on <severity>       Exit code 2 threshold: critical|high|medium|low (default: high)',
    '  --local-lab                Enable local-lab HTTP/port target mode (requires KOVO_ALLOW_LOCAL_LAB=1)',
    '  --compose <file>           Docker Compose file relative to --repo for --local-lab stack',
    '  --lab-port <n>             Internal port for --local-lab container (default: 8080)',
    '  --lab-health <path>        Health check path for --local-lab container (default: /health)',
    '  --lab-seed <cmd>           Deterministic persona seed command for --local-lab stack',
    '  --iast                     Enable opt-in local-lab IAST & coverage telemetry side-channel',
    '  --output-dir <dir>         Output directory for SQLite state, Markdown & JSON reports',
    '  --goal <text>              Custom assessment goal prompt',
    '  --timeout-sec <n>          Maximum run duration in seconds (default: 900)',
    '  --no-llm                   Zero-LLM scan (no model profile needed): runs the deterministic Recall v10 matrix',
    '                             sweep (the sole --no-llm path).',
    '                             Without it a live scan requires an enabled model profile and fails fast with',
    '                             V9_MODEL_REQUIRED',
    '  --seed-surface <json>      Dev-only stage ablation: JSON array of leads ({method, path, vulnClass, opId?, origin?,',
    '                             notes?}) seeded into the Lead Market at T=0. Hints only: every finding still needs live',
    '                             brokered verification + the confirmation kernel. Not with --no-llm',
    '  --seed-surface-only        With --seed-surface: probe ONLY the seeded leads (skips white-box pre-pass, matrix sweep,',
    '                             browser crawl, and background hunters) and finish when they settle',
    '  --advisory-out <dir>       Gate-6 auto-certify + write local GitHub PVR advisory bundles for confirmed',
    '                             CVSS >= 7.0 findings (human review only; never submitted). See "kovo advisory --help"',
    '  --known-advisories <file>  Offline OSV/GHSA JSON records for the advisory duplicate check',
    ...AUDITOR_BACKEND_HELP,
    '  -h, --help                 Show this help message',
    '',
    'Exit Codes:',
    '  0  Completed cleanly with zero confirmed/static_verified findings >= --fail-on',
    '  1  Fatal error, invalid arguments, policy violation, or incomplete/failed run',
    '  2  One or more confirmed/static_verified findings >= --fail-on threshold',
  ].join('\n')
}

function validateOriginForCli(raw: string, localLab: boolean): string {
  if (localLab) {
    assertLocalLabAllowed('local-lab')
  }
  return assetOriginForEnvironment(localLab ? 'local-lab' : 'public').parse(raw)
}

export function parseCliArgs(argv: readonly string[]): CliOptions {
  const args = [...argv]
  let command: 'scan' | 'help' = 'scan'
  if (args[0] === 'scan') {
    args.shift()
  } else if (args[0] === 'help' || args[0] === '--help' || args[0] === '-h') {
    return {
      command: 'help',
      repos: [],
      origins: [],
      personas: [],
      maxRps: 5,
      budgetUsd: 15,
      failOn: 'high',
      localLab: false,
      iast: false,
      outputDir: resolve('.kovo', 'cli-run'),
      timeoutSec: 900,
      noLlm: false,
      seedSurfaceOnly: false,
      help: true,
    }
  } else if (args[0] && !args[0].startsWith('-')) {
    throw new Error(`Unknown Kovo CLI command: "${args[0]}". Expected "kovo scan".`)
  }

  const opts: CliOptions = {
    command,
    repos: [],
    origins: [],
    personas: [],
    maxRps: 5,
    budgetUsd: 15,
    failOn: 'high',
    localLab: false,
    iast: false,
    outputDir: resolve('.kovo', `cli-run-${Date.now()}`),
    timeoutSec: 900,
    noLlm: false,
    seedSurfaceOnly: false,
    help: false,
  }

  const nextValue = (flag: string, i: number): string => {
    const val = args[i + 1]
    if (val === undefined || val.startsWith('--')) {
      throw new Error(`Missing value for ${flag}.`)
    }
    return val
  }

  const auditorFlags: AuditorBackendFlags = {}
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (isAuditorBackendFlag(arg)) {
      auditorFlags[arg] = nextValue(arg, i++)
      continue
    }
    switch (arg) {
      case '-h':
      case '--help':
        opts.help = true
        opts.command = 'help'
        return opts
      case '--repo':
        opts.repos.push(resolve(nextValue(arg, i)))
        i++
        break
      case '--diff-base':
        opts.diffBase = nextValue(arg, i).trim()
        i++
        break
      case '--origin':
        opts.origins.push(nextValue(arg, i).trim())
        i++
        break
      case '--tier': {
        const raw = Number(nextValue(arg, i))
        if (!Number.isInteger(raw) || raw < 0 || raw > 3) {
          throw new Error(`Invalid --tier value "${args[i + 1]}": expected integer 0, 1, 2, or 3.`)
        }
        opts.tier = raw as CapabilityTier
        i++
        break
      }
      case '--persona':
        opts.personas.push(nextValue(arg, i))
        i++
        break
      case '--max-rps': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 1 || n > 20) {
          throw new Error(`Invalid --max-rps value "${args[i + 1]}": expected integer 1..20.`)
        }
        opts.maxRps = n
        i++
        break
      }
      case '--budget-usd': {
        const n = Number(nextValue(arg, i))
        if (!Number.isFinite(n) || n < 0.1 || n > 500) {
          throw new Error(`Invalid --budget-usd value "${args[i + 1]}": expected 0.1..500.`)
        }
        opts.budgetUsd = n
        i++
        break
      }
      case '--budget-requests': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 0 || n > 25_000) {
          throw new Error(`Invalid --budget-requests value "${args[i + 1]}": expected 0..25000.`)
        }
        opts.budgetRequests = n
        i++
        break
      }
      case '--sarif':
        opts.sarifPath = resolve(nextValue(arg, i))
        i++
        break
      case '--fail-on': {
        const val = nextValue(arg, i).toLowerCase()
        if (!['critical', 'high', 'medium', 'low'].includes(val)) {
          throw new Error(`Invalid --fail-on value "${val}": expected critical|high|medium|low.`)
        }
        opts.failOn = val as FailOnSeverity
        i++
        break
      }
      case '--local-lab':
        opts.localLab = true
        break
      case '--compose':
        opts.composeFile = nextValue(arg, i).trim()
        i++
        break
      case '--lab-port': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 1 || n > 65_535) {
          throw new Error(`Invalid --lab-port value "${args[i + 1]}": expected integer 1..65535.`)
        }
        opts.labPort = n
        i++
        break
      }
      case '--lab-health':
        opts.labHealthPath = nextValue(arg, i).trim()
        i++
        break
      case '--lab-seed':
        opts.labSeedCommand = nextValue(arg, i).trim()
        i++
        break
      case '--iast':
        opts.iast = true
        break
      case '--no-llm':
        opts.noLlm = true
        break
      case '--seed-surface':
        opts.seedSurfacePath = resolve(nextValue(arg, i))
        i++
        break
      case '--seed-surface-only':
        opts.seedSurfaceOnly = true
        break
      case '--output-dir':
        opts.outputDir = resolve(nextValue(arg, i))
        i++
        break
      case '--advisory-out':
        opts.advisoryOut = resolve(nextValue(arg, i))
        i++
        break
      case '--known-advisories':
        opts.knownAdvisoriesPath = resolve(nextValue(arg, i))
        i++
        break
      case '--goal':
        opts.goal = nextValue(arg, i).trim()
        i++
        break
      case '--timeout-sec': {
        const n = Number(nextValue(arg, i))
        if (!Number.isFinite(n) || n < 5 || n > 14_400) {
          throw new Error(`Invalid --timeout-sec value "${args[i + 1]}".`)
        }
        opts.timeoutSec = Math.floor(n)
        opts.timeoutExplicit = true
        i++
        break
      }
      default:
        throw new Error(`Unknown CLI flag: "${arg}". Run "kovo scan --help" for usage.`)
    }
  }

  const auditorBackend = resolveAuditorBackendFlags(auditorFlags, opts.noLlm)
  if (auditorBackend.kind !== 'default') opts.auditorBackend = auditorBackend
  if (opts.knownAdvisoriesPath && !opts.advisoryOut) throw new Error('--known-advisories requires --advisory-out <dir>.')
  if (opts.seedSurfaceOnly && !opts.seedSurfacePath) throw new Error('--seed-surface-only requires --seed-surface <json>.')
  if (opts.seedSurfacePath && opts.noLlm) throw new Error('--seed-surface drives the agentic engine\'s Lead Market; it cannot be combined with --no-llm.')
  return opts
}

/** Max seed-surface file size (the ablation use case is 1-5 routes; `MAX_SEED_SURFACE_LEADS` bounds the parsed array). */
export const MAX_SEED_SURFACE_FILE_BYTES = 64 * 1024

/**
 * Load + strictly validate a `--seed-surface` file before any SQLite / engine work (missing, non-regular, oversized,
 * malformed JSON, or any invalid lead throws). Leads naming an `origin` must match an approved `--origin`.
 */
export function loadSeedSurfaceFile(path: string, approvedOrigins: readonly string[]): SeedSurfaceLead[] {
  let size: number
  try {
    const st = statSync(path)
    if (!st.isFile()) throw new Error('not a regular file')
    size = st.size
  } catch (err) {
    throw new Error(`Invalid --seed-surface "${path}": ${err instanceof Error ? err.message : String(err)}`)
  }
  if (size > MAX_SEED_SURFACE_FILE_BYTES) throw new Error(`Invalid --seed-surface "${path}": file exceeds ${MAX_SEED_SURFACE_FILE_BYTES} bytes.`)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new Error(`Invalid --seed-surface "${path}": malformed JSON (${err instanceof Error ? err.message : String(err)}).`)
  }
  let leads: SeedSurfaceLead[]
  try {
    leads = parseSeedSurfaceLeads(raw)
  } catch (err) {
    throw new Error(`Invalid --seed-surface "${path}": ${err instanceof Error ? err.message : String(err)}.`)
  }
  const approved = new Set(approvedOrigins.map(o => o.replace(/\/$/, '').toLowerCase()))
  const outside = leads.find(l => l.origin !== undefined && !approved.has(l.origin))
  if (outside) throw new Error(`Invalid --seed-surface "${path}": lead origin ${outside.origin} is not an approved --origin.`)
  return leads
}

/**
 * Operator-requested engine wall-clock budget for an explicit `--timeout-sec`: the timeout minus a finalize margin
 * (10%, capped at 2 minutes, never below 1 minute) so the engine winds down and writes its report before the CLI
 * deadline stops the run. `undefined` without an explicit `--timeout-sec` keeps the workload-scaled default.
 */
export function cliRequestedRunDurationMs(opts: Pick<CliOptions, 'timeoutSec' | 'timeoutExplicit'>): number | undefined {
  if (!opts.timeoutExplicit || !Number.isFinite(opts.timeoutSec) || opts.timeoutSec <= 0) return undefined
  const totalMs = Math.floor(opts.timeoutSec) * 1000
  return Math.max(60_000, totalMs - Math.min(120_000, Math.floor(totalMs * 0.1)))
}

/**
 * `Execution` wall-clock options for the CLI. An explicit `--timeout-sec` is the run's authoritative budget
 * (`maxDurationMs` → `resolveRunWallClockBudget`'s `explicitMs`), so it is honored both above AND below the
 * workload-scaled default; `requestedMaxDurationMs` is only a floor, which let a 300s CLI poll loop abort a run
 * still budgeted at the scaled ~630s. Without an explicit flag the scaled default is unchanged.
 */
export function cliExecutionDurationOptions(opts: Pick<CliOptions, 'timeoutSec' | 'timeoutExplicit'>): { maxDurationMs?: number } {
  const maxDurationMs = cliRequestedRunDurationMs(opts)
  return maxDurationMs !== undefined ? { maxDurationMs } : {}
}

/** `summary.json` spend: the run row's `spentUsd` when numeric and finite, else 0. */
export function cliSummarySpentUsd(run: { spentUsd?: unknown }): number {
  return typeof run.spentUsd === 'number' && Number.isFinite(run.spentUsd) ? run.spentUsd : 0
}

export function computeGitDiffScope(repoPath: string, diffBase: string): { diffBase: string; changedFiles: string[] } {
  if (!/^[a-zA-Z0-9._/@^~-]+$/.test(diffBase) || diffBase.startsWith('-')) {
    throw new Error(`Invalid --diff-base git ref: "${diffBase}"`)
  }
  if (!existsSync(repoPath) || !statSync(repoPath).isDirectory()) {
    throw new Error(`Repository path does not exist: ${repoPath}`)
  }
  const stdout = execFileSync('git', ['diff', '--name-only', `${diffBase}...HEAD`], {
    cwd: repoPath,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 15_000,
  })
  const changedFiles = stdout
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
  return { diffBase, changedFiles }
}

export function loadPersonaFile(
  spec: string,
  defaultOrigins: readonly string[],
  localLab = false,
): ParsedPersonaConfig {
  const colonIdx = spec.indexOf(':')
  if (colonIdx <= 0 || colonIdx === spec.length - 1) {
    throw new Error(`Invalid --persona "${spec}": expected "<handle>:<file>".`)
  }
  const handle = personaHandle.parse(spec.slice(0, colonIdx))
  const filePath = resolve(spec.slice(colonIdx + 1))
  if (!existsSync(filePath)) {
    throw new Error(`Persona credential file not found: ${filePath}`)
  }
  const st = statSync(filePath)
  if (!st.isFile()) {
    throw new Error(`Persona credential path is not a regular file: ${filePath}`)
  }
  // Non-negotiable Invariant #2: Persona credential files MUST have 0600 owner-only permissions.
  if ((st.mode & 0o077) !== 0) {
    throw new Error(
      `Persona credential file "${filePath}" has unsafe permissions (${(st.mode & 0o777).toString(8)}); must be owner-only (0600).`,
    )
  }

  const raw = readFileSync(filePath, 'utf8').trim()
  if (!raw) {
    throw new Error(`Persona credential file "${filePath}" is empty.`)
  }

  if (raw.startsWith('{')) {
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const secret = typeof parsed.secret === 'string' ? parsed.secret.trim() : ''
    if (!secret) throw new Error(`Persona JSON file "${filePath}" missing non-empty "secret" field.`)
    const authKind = (parsed.authKind === 'cookie' || parsed.authKind === 'bearer' || parsed.authKind === 'header')
      ? parsed.authKind
      : 'bearer'
    const rawAllowlist = Array.isArray(parsed.originAllowlist) && parsed.originAllowlist.length > 0
      ? parsed.originAllowlist.map(o => validateOriginForCli(String(o), localLab))
      : [...defaultOrigins]
    if (!rawAllowlist.length) {
      throw new Error(`Persona "${handle}" requires at least one allowed origin (--origin or originAllowlist).`)
    }
    const tenantRef = typeof parsed.tenantRef === 'string' && parsed.tenantRef.trim() ? parsed.tenantRef.trim() : null
    const privilege = typeof parsed.privilege === 'string' ? normalizeRole(parsed.privilege) : null
    const headerName = typeof parsed.headerName === 'string' ? parsed.headerName : undefined
    let headers: Record<string, string>
    try {
      headers = normalizePersonaExtraHeaders(parsed.headers, { authKind, headerName })
    } catch (err) {
      throw new Error(`Persona JSON file "${filePath}": ${(err as Error).message}`)
    }
    return {
      handle,
      roleLabel: typeof parsed.roleLabel === 'string' && parsed.roleLabel.trim() ? parsed.roleLabel.trim() : handle,
      tenantRef,
      privilege,
      authKind,
      headerName,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      originAllowlist: rawAllowlist,
      secret,
      canaryMarkers: Array.isArray(parsed.canaryMarkers) ? parsed.canaryMarkers.map(String).slice(0, 16) : [],
    }
  }

  if (!defaultOrigins.length) {
    throw new Error(`Persona "${handle}" requires at least one --origin.`)
  }
  return {
    handle,
    roleLabel: handle,
    authKind: raw.includes('=') && raw.includes(';') ? 'cookie' : 'bearer',
    originAllowlist: [...defaultOrigins],
    secret: raw,
    canaryMarkers: [],
  }
}

type ExitCodeFindingRow = {
  id?: string
  origin?: string
  status: string
  severity: Finding['severity'] | string
  verificationTier?: string | null
  verificationStatus?: string | null
  supersededByFindingId?: string | null
  operatorTriage?: OperatorTriageOverlay | null
  sourceOrigins?: readonly string[] | null
  assetId?: string | null
  chainFactIds?: readonly string[] | null
}

/**
 * One authoritative classifier for CLI exit codes and summary counts: every row goes through
 * `projectRunFindings`, so unverified leads (needs_review / pending / inconclusive / dismissed, or
 * `confirmed` rows whose verification class is not runtime-confirmed) can never fail CI.
 */
export function projectCliFindings(findings: ReadonlyArray<ExitCodeFindingRow>, approvedOrigins?: readonly string[]) {
  return projectRunFindings(
    findings.map((f, i) => ({ ...f, id: f.id ?? `cli-row-${i}`, origin: f.origin ?? '', severity: String(f.severity) })),
    approvedOrigins ? { approvedOrigins } : {},
  )
}

export function determineExitCode(
  findings: ReadonlyArray<ExitCodeFindingRow>,
  failOn: FailOnSeverity,
  runStatus?: string,
  approvedOrigins?: readonly string[],
): 0 | 1 | 2 {
  const view = projectCliFindings(findings, approvedOrigins)
  return exitCodeForReportable(view.reportable.map(item => item.effectiveSeverity), failOn, runStatus)
}

/** Reportable (confirmed + static advisory, never suppressed/superseded/out-of-scope) results of an emitted SARIF log. */
export function sarifReportableFindings(log: SarifLog): Array<{ id: string; severity: string; runtimeConfirmed: boolean }> {
  return log.runs.flatMap(run => (run.results ?? []).flatMap(result => {
    const kovo = result.properties?.kovo
    const section = kovo?.tierSection
    if (result.suppressions?.length || (section !== 'confirmed' && section !== 'static_advisory')) return []
    const severity = String(kovo?.effectiveSeverity ?? 'medium')
    return [{ id: String(kovo?.findingId ?? ''), severity, runtimeConfirmed: section === 'confirmed' }]
  }))
}

/**
 * BH1-02: CI exit code from the SARIF log the scan emits, so the exit code and `summary.json` can
 * never disagree with SARIF (operator triage, superseded rows, scope/goalRevision, severityOverride).
 */
export function determineExitCodeFromSarif(log: SarifLog, failOn: FailOnSeverity, runStatus?: string): 0 | 1 | 2 {
  return exitCodeForReportable(sarifReportableFindings(log).map(f => f.severity), failOn, runStatus)
}

function exitCodeForReportable(severities: readonly string[], failOn: FailOnSeverity, runStatus?: string): 0 | 1 | 2 {
  const threshold = SEVERITY_ORDER[failOn] ?? SEVERITY_ORDER.high
  if (severities.some(sev => (SEVERITY_ORDER[sev] ?? 0) >= threshold)) return 2
  // Per SPEC-v3 §4.7A: exit 0 ONLY on complete runs; incomplete/stopped/paused/budget_paused/failed runs exit 1.
  if (runStatus && runStatus !== 'complete') {
    return 1
  }
  return 0
}

/**
 * Skip symlinks when copying a repository into the project's read-only mount. A repository can
 * contain a link to /etc/passwd or to a directory outside the tree; following it would make the
 * host read/write through the link when the copy later serves scans or patch checks.
 */
function isNonSymlinkCopyEntry(src: string): boolean {
  try {
    return !lstatSync(src).isSymbolicLink()
  } catch {
    return false
  }
}

/** Defense in depth: fail closed if a link slipped through the copy filter (e.g. a race). */
function assertNoSymlinksUnder(root: string): void {
  const stack: string[] = [root]
  while (stack.length > 0) {
    const dir = stack.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      const st = lstatSync(full)
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing to mount repository copy containing a symlink: ${entry.name}`)
      }
      if (st.isDirectory()) stack.push(full)
    }
  }
}

/** Owner segment for CLI `--repo` mounts: `listMountedRepos()` expects `<owner>/<repo>` (2 levels deep). */
export const CLI_LOCAL_REPO_OWNER = 'local'

/** Sanitize a source directory basename into a `listMountedRepos()`-safe segment (`[a-zA-Z0-9._-]{1,128}`, no dot prefix). */
export function cliLocalRepoName(repoPath: string): string {
  const name = basename(repoPath).replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '').slice(0, 120)
  return name || 'repo'
}

/**
 * Stage each `--repo <dir>` as a read-only copy at `<destReposDir>/local/<safeName>` (two levels deep, matching
 * the `<owner>/<repo>` layout `listMountedRepos()` / `resolveV9RepoDir()` read). Returns `local/<safeName>` per repo.
 */
export function mountLocalReposReadOnlyCopy(repos: readonly string[], destReposDir: string): string[] {
  const ownerDir = join(destReposDir, CLI_LOCAL_REPO_OWNER)
  mkdirSync(ownerDir, { recursive: true, mode: 0o700 })
  const mountedNames: string[] = []
  const used = new Set<string>()
  for (const repoPath of repos) {
    if (!existsSync(repoPath) || !statSync(repoPath).isDirectory()) {
      throw new Error(`Repository directory does not exist: ${repoPath}`)
    }
    const repoReal = realpathSync(repoPath)
    const base = cliLocalRepoName(repoReal)
    let name = base
    for (let n = 2; used.has(name.toLowerCase()); n += 1) name = `${base}-${n}`
    used.add(name.toLowerCase())
    const target = join(ownerDir, name)
    cpSync(repoReal, target, {
      recursive: true,
      dereference: false,
      verbatimSymlinks: false,
      filter: src => {
        const base = basename(src)
        if (base === '.git' || base === 'node_modules' || /^\.env(?:\..+)?$/i.test(base)) return false
        return isNonSymlinkCopyEntry(src)
      },
    })
    try {
      assertNoSymlinksUnder(target)
    } catch (err) {
      rmSync(target, { recursive: true, force: true })
      throw err
    }
    mountedNames.push(`${CLI_LOCAL_REPO_OWNER}/${name}`)
  }
  return mountedNames
}

export interface CliHardeningStatus {
  prototypeClean: boolean
  prototypeSealed: boolean
  disableProtoDelete: boolean
  linearRegexpFallback: boolean
  regexpSelfCheckMs: number | null
  warnings: string[]
}

// Use --disable-proto=delete instead of --disable-proto=throw: playwright-core's colors helper assigns
// `builder.__proto__ = proto` in formatCallLog (playwright-core/lib/utilsBundle.js:591), which throws
// ERR_PROTO_ACCESS under --disable-proto=throw while --disable-proto=delete removes Object.prototype.__proto__
// without breaking Playwright error formatting.
const CLI_RECOMMENDED_HARDENING_FLAGS =
  '--disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000'

export function assertCliObjectPrototypeIntegrity(): void {
  const pollutedKeys = Object.keys(Object.prototype)
  if (pollutedKeys.length > 0) {
    throw new Error(`Object.prototype integrity check failed: unexpected own enumerable properties [${pollutedKeys.join(', ')}]`)
  }
}

export function hardenCliProcess(options?: {
  requireFlags?: boolean
  requireLinearRegexp?: boolean
  sealPrototype?: boolean
  quiet?: boolean
}): CliHardeningStatus {
  assertCliObjectPrototypeIntegrity()

  if (options?.sealPrototype !== false && !Object.isSealed(Object.prototype)) {
    Object.seal(Object.prototype)
  }

  // Under --disable-proto=delete, Node removes `Object.prototype.__proto__` cleanly so `__proto__`
  // reads return undefined and property assignment cannot mutate Object.prototype, while
  // playwright-core/lib/utilsBundle.js:591 (`builder.__proto__ = proto`) does not crash.
  const disableProtoDelete = Object.getOwnPropertyDescriptor(Object.prototype, '__proto__') === undefined

  const nodeOptionsTokens = (process.env.NODE_OPTIONS ?? '').trim().split(/\s+/).filter(Boolean)
  const linearFlagPresent =
    process.execArgv.includes('--enable-experimental-regexp-engine-on-excessive-backtracks')
    || nodeOptionsTokens.includes('--enable-experimental-regexp-engine-on-excessive-backtracks')

  let regexpSelfCheckMs: number | null = null
  let linearRegexpFallback = false
  if (linearFlagPresent) {
    const probeRe = /(a+)+b/
    const t0 = performance.now()
    probeRe.test(`${'a'.repeat(32)}!`)
    regexpSelfCheckMs = Number((performance.now() - t0).toFixed(2))
    linearRegexpFallback = regexpSelfCheckMs < 50
  }

  const warnings: string[] = []
  let linearFailureMessage: string | null = null
  if (!disableProtoDelete) {
    warnings.push(`CLI started without --disable-proto=delete (recommended: node ${CLI_RECOMMENDED_HARDENING_FLAGS} scripts/cli.ts)`)
  }
  if (!linearRegexpFallback) {
    linearFailureMessage = linearFlagPresent
      ? `Linear regexp fallback self-check exceeded 50 ms (${regexpSelfCheckMs} ms).`
      : `CLI requires --enable-experimental-regexp-engine-on-excessive-backtracks to prevent regex backtracking stalls. Launch via "npm run scan" or: node ${CLI_RECOMMENDED_HARDENING_FLAGS} scripts/cli.ts`
    warnings.push(linearFailureMessage)
  }

  const requireFlags = options?.requireFlags ?? process.env.KOVO_REQUIRE_HARDENED_NODE === '1'
  const allowUnhardenedForTest = process.env.KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST === '1'
  // R3-H-11 backstop: linear-regexp fallback is mandatory at startup unless an explicit test opt-out
  // (`KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST=1`) or `requireFlags: false` / `requireLinearRegexp: false` is set.
  const requireLinearRegexp = options?.requireLinearRegexp
    ?? (requireFlags ? true : (options?.requireFlags === false ? false : !allowUnhardenedForTest))

  if (requireFlags && warnings.length > 0) {
    throw new Error(`CLI process hardening check failed: ${warnings.join(' | ')}`)
  }
  if (requireLinearRegexp && linearFailureMessage) {
    throw new Error(`CLI process hardening check failed: ${linearFailureMessage}`)
  }
  if (!options?.quiet) {
    for (const w of warnings) console.warn(`[kovo:hardening] ${w}`)
  }

  return {
    prototypeClean: true,
    prototypeSealed: Object.isSealed(Object.prototype),
    disableProtoDelete,
    linearRegexpFallback,
    regexpSelfCheckMs,
    warnings,
  }
}

export async function runCli(argv: readonly string[]): Promise<0 | 1 | 2> {
  assertCliObjectPrototypeIntegrity()
  if (argv[0] === 'advisory') return runAdvisoryCli(argv.slice(1))
  let opts: CliOptions
  try {
    opts = parseCliArgs(argv)
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  if (opts.help || opts.command === 'help') {
    console.log(formatCliHelp())
    return 0
  }

  if (opts.localLab) {
    try {
      assertLocalLabAllowed('local-lab')
    } catch (err) {
      console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
      return 1
    }
  }

  if (opts.origins.length === 0 && opts.repos.length === 0) {
    console.error('[kovo] Provide at least one --origin <url> or --repo <path>. Run "kovo scan --help".')
    return 1
  }

  let validatedOrigins: string[]
  try {
    validatedOrigins = opts.origins.map(o => validateOriginForCli(o, opts.localLab))
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  // Compute offline PR-diff scoping before launching engine.
  const diffScopes: Array<{ repo: string; diffBase: string; changedFiles: string[] }> = []
  if (opts.diffBase) {
    if (opts.repos.length === 0) {
      console.error('[kovo] --diff-base requires at least one --repo <path>.')
      return 1
    }
    try {
      for (const repoPath of opts.repos) {
        const diff = computeGitDiffScope(repoPath, opts.diffBase)
        diffScopes.push({ repo: basename(repoPath), ...diff })
      }
    } catch (err) {
      console.error(`[kovo] Offline git diff scoping failed: ${err instanceof Error ? err.message : String(err)}`)
      return 1
    }
  }

  // Validate personas upfront (strict 0600 check before touching SQLite).
  let parsedPersonas: ParsedPersonaConfig[]
  try {
    parsedPersonas = opts.personas.map(p => loadPersonaFile(p, validatedOrigins, opts.localLab))
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  // Dev-only stage ablation: validate the seed surface fail-fast, before touching SQLite or booting anything.
  let seedLeads: SeedSurfaceLead[] | null = null
  if (opts.seedSurfacePath) {
    if (validatedOrigins.length === 0 && !opts.localLab) {
      console.error('[kovo] --seed-surface needs a live target to probe (--origin <url> or --local-lab).')
      return 1
    }
    try {
      seedLeads = loadSeedSurfaceFile(opts.seedSurfacePath, validatedOrigins)
    } catch (err) {
      console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
      return 1
    }
  }

  // Offline OSV/GHSA dedupe input: validate fail-fast before touching SQLite.
  let knownAdvisories: KnownAdvisoryRecord[] | undefined
  try {
    knownAdvisories = opts.knownAdvisoriesPath ? loadKnownAdvisoriesFile(opts.knownAdvisoriesPath) : undefined
  } catch (err) {
    console.error(`[kovo] --known-advisories: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  }

  mkdirSync(opts.outputDir, { recursive: true, mode: 0o700 })
  const dataDir = join(opts.outputDir, 'data')
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })

  const labRunner = getSharedLabRunner()
  const storage = new Store(dataDir, { autoRecover: false })
  // One composition root for the whole CLI process: Execution reuses it (no second registry runtime owning
  // the OOB relay / canary broker), and the `finally` below disposes it so no listener or FD outlives the scan.
  const cliRuntime = getAppRuntime({ dataDir, store: storage, maintenance: false, autoStartMaintenance: false })
  await cliRuntime.startupRecover({ labRunner }).catch(() => undefined)
  if (opts.localLab) {
    await labRunner.recoverAll(storage).catch(() => [])
  }
  const engine = new Execution(storage, {
    labRunner, deterministicOnly: opts.noLlm, runtime: cliRuntime, ...cliExecutionDurationOptions(opts),
    turnTimeouts: productionTurnTimeouts(),
  })
  let seededRunId: string | null = null
  let auditorRunId: string | null = null
  let scanSentinel: ScanFsSentinel | undefined

  try {
    const environment: 'public' | 'local-lab' = opts.localLab ? 'local-lab' : 'public'
    const budgetRequests = opts.budgetRequests ?? (opts.localLab ? 10_000 : 4_000)

    // Boot multi-service --internal LabRunner stack when --local-lab + --repo is used without an external --origin
    // (or when --compose / --lab-seed / --iast explicitly requests managed container launch).
    const shouldBootLab = opts.localLab && opts.repos.length > 0 && (
      validatedOrigins.length === 0 || Boolean(opts.composeFile) || Boolean(opts.labSeedCommand) || opts.iast
    )
    const labBootId = randomUUID()
    // `ctx.prove.fileBoundary` sentinels: minted for a lab this CLI boots, else a matching 0600 descriptor hand-off.
    scanSentinel = acquireScanFsSentinel({
      bootLab: shouldBootLab, origins: validatedOrigins, baseDir: tmpdir(), env: process.env, runner: labRunner,
    })
    if (scanSentinel.refused) console.error(`[kovo] FS sentinel hand-off refused (${scanSentinel.refused}).`)
    let labHandle: Awaited<ReturnType<LabRunner['startLabTarget']>> | undefined
    if (shouldBootLab) {
      const telemetryDir = opts.iast ? join(opts.outputDir, 'evidence', 'lab-telemetry') : undefined
      labHandle = await labRunner.startLabTarget({
        runId: labBootId,
        environment: 'local-lab',
        repoDir: opts.repos[0],
        storage,
        telemetryDir,
        labConfig: {
          enabled: true,
          dockerComposeFile: opts.composeFile,
          internalPort: opts.labPort ?? 8080,
          healthPath: opts.labHealthPath ?? '/health',
          seedCommand: opts.labSeedCommand,
          iastEnabled: opts.iast,
          iastRuntime: 'node',
        },
        signal: AbortSignal.timeout(Math.min(opts.timeoutSec * 1000, 120_000)),
        ...(scanSentinel.mount ? { fsSentinelMount: scanSentinel.mount } : {}),
      })
    }

    const effectiveOrigins = validatedOrigins.length > 0
      ? (labHandle ? [...new Set([labHandle.origin, ...validatedOrigins])] : validatedOrigins)
      : (labHandle ? [labHandle.origin] : (opts.localLab ? ['http://127.0.0.1:8080'] : ['https://static-audit.invalid']))

    const tier: CapabilityTier = opts.tier ?? (validatedOrigins.length > 0 || labHandle ? 1 : 0)

    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `CLI Scan (${basename(opts.outputDir)})`,
      seeds: effectiveOrigins,
      environment,
      ...(labHandle ? {
        labConfig: {
          // CLI already booted this stack via shared labRunner; keep enabled: false so Execution does not boot a duplicate stack (M-20).
          enabled: false,
          dockerComposeFile: opts.composeFile,
          internalPort: opts.labPort ?? 8080,
          healthPath: opts.labHealthPath ?? '/health',
          seedCommand: opts.labSeedCommand,
          iastEnabled: opts.iast,
          iastRuntime: 'node' as const,
        },
      } : {}),
    })

    const mountedRepos = opts.repos.length > 0
      ? mountLocalReposReadOnlyCopy(opts.repos, projectReposDir(dataDir, projectId))
      : []

    if (diffScopes.length > 0) {
      storage.upsertProjectSpecRaw(projectId, {
        name: `pr-diff-${opts.diffBase}`,
        kind: 'notes',
        content: diffScopes
          .map(d => `Repository: ${d.repo}\nDiff base: ${d.diffBase}...HEAD\nChanged files (${d.changedFiles.length}):\n${d.changedFiles.map(f => `- ${f}`).join('\n')}`)
          .join('\n\n'),
      })
    }

    const approvedPersonaIds: string[] = []
    for (const p of parsedPersonas) {
      const created = createProjectPersona(storage, {
        requestId: randomUUID(),
        projectId,
        handle: p.handle,
        roleLabel: p.roleLabel,
        ...(p.tenantRef !== undefined ? { tenantRef: p.tenantRef } : {}),
        ...(p.privilege !== undefined ? { privilege: p.privilege } : {}),
        originAllowlist: p.originAllowlist,
        authKind: p.authKind,
        headerName: p.headerName,
        secret: p.secret,
        canaryMarkers: p.canaryMarkers,
      }, p.headers)
      approvedPersonaIds.push(created.id)
    }

    const defaultGoalParts = [
      `Perform a Tier ${tier} defensive security assessment`,
      validatedOrigins.length ? `of ${validatedOrigins.join(', ')}` : 'over mounted source repositories',
      mountedRepos.length ? `with mounted repos: ${mountedRepos.join(', ')}.` : '.',
      diffScopes.length
        ? `PR-diff mode (${opts.diffBase}...HEAD): prioritize changed files and their callers: ${diffScopes.flatMap(d => d.changedFiles).slice(0, 40).join(', ')}.`
        : '',
    ]
    const goal = opts.goal || defaultGoalParts.filter(Boolean).join(' ')

    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal,
      sourceMode: 'public',
      capabilityTier: tier,
      budgetUsd: opts.budgetUsd,
      budgetRequests: Math.min(budgetRequests, 10_000),
      maxRpsPerOrigin: opts.maxRps,
      workerConcurrency: 4,
      workerMaxTurns: 50,
    })
    scanSentinel.attach(runId)
    if (opts.auditorBackend) armRunCodeAuditorBackend((auditorRunId = runId), opts.auditorBackend)

    if (seedLeads) {
      armRunSeedSurface(runId, { leads: seedLeads, only: opts.seedSurfaceOnly })
      seededRunId = runId
    }

    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const allAssetIds = storage.run(runId).candidates.map(c => c.id)

    storage.command({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: allAssetIds,
      consent: true,
      capabilityTier: tier,
      approvedPersonaIds,
      budgetUsd: opts.budgetUsd,
      budgetRequests: Math.min(budgetRequests, 10_000),
      maxRpsPerOrigin: opts.maxRps,
    })

    engine.start()
    engine.wake()

    const deadline = Date.now() + opts.timeoutSec * 1000
    while (Date.now() < deadline) {
      const current = storage.run(runId)
      if (['complete', 'failed', 'stopped', 'paused', 'budget_paused'].includes(current.status)) {
        break
      }
      await delay(1_000)
    }

    let finalRun = storage.run(runId)
    if (finalRun.status === 'running') {
      storage.command({ requestId: randomUUID(), runId, action: 'stop' })
      finalRun = storage.run(runId)
    }

    // Gate-6 auto-certification runs before engine.stop() so the patch workflow still has its backend + lab.
    const advisory = opts.advisoryOut ? await autoCertifyAdvisoriesForRun({
      engine, storage, runId, outDir: opts.advisoryOut, ...(knownAdvisories ? { knownAdvisories } : {}),
    }) : null

    await engine.stop()

    const detail = storage.runDetail(runId)
    const latestReport = detail.reports[0]
    if (latestReport) {
      const md = exportReportMarkdown(storage, runId, latestReport.id)
      writeFileSync(join(opts.outputDir, md.filename), md.content, { mode: 0o600 })
    }

    const sarif = exportReportSarif(storage, runId, latestReport?.id)
    const sarifOut = opts.sarifPath ?? join(opts.outputDir, sarif.filename)
    mkdirSync(resolve(sarifOut, '..'), { recursive: true })
    writeFileSync(sarifOut, sarif.content, { mode: 0o600 })

    // Same scope SARIF uses; an empty approval set (never expected) falls back to unscoped so CI fails closed.
    const scopedOrigins = finalRun.candidates.filter(c => finalRun.approved.includes(c.id)).map(c => c.origin)
    const approvedOrigins = scopedOrigins.length ? scopedOrigins : undefined
    const findingsView = projectCliFindings(detail.findings, approvedOrigins)
    const exitCode = determineExitCodeFromSarif(sarif.log, opts.failOn, finalRun.status)
    const sarifReportable = sarifReportableFindings(sarif.log)
    const unverifiedLeads = selectUnverifiedLeads(findingsView.unverified)
    // C19: kernel-rejected verification leads (finding-free store) join the same leads file.
    const storedLeads = selectStoredLeads(storage.listVerificationLeadsForRun(runId))
    // Leads live in their own file, never in the SARIF failing results or the confirmed counts.
    const leadsPath = join(opts.outputDir, 'leads.json')
    writeFileSync(leadsPath, formatUnverifiedLeadsJson(runId, unverifiedLeads, storedLeads), { mode: 0o600 })
    const summary = {
      runId,
      status: finalRun.status,
      phase: finalRun.phase,
      failOn: opts.failOn,
      exitCode,
      // Reportable = runtime-confirmed + static-verified; unverified leads are counted separately.
      findingsTotal: sarifReportable.length,
      confirmedCount: sarifReportable.filter(f => f.runtimeConfirmed).length,
      unverifiedLeadsCount: unverifiedLeads.length + storedLeads.length,
      leadsPath,
      spentUsd: cliSummarySpentUsd(finalRun),
      sarifPath: sarifOut,
      diffScopes,
      // Stage-ablation runs are NOT full scans; the summary says so explicitly.
      ...(advisory ? { advisory } : {}),
      ...(seedLeads ? { seedSurface: { leads: seedLeads.length, only: opts.seedSurfaceOnly } } : {}),
    }
    writeFileSync(join(opts.outputDir, 'summary.json'), JSON.stringify(summary, null, 2) + '\n', { mode: 0o600 })
    console.log(JSON.stringify(summary))
    return exitCode
  } catch (err) {
    console.error(`[kovo] Scan failed: ${err instanceof Error ? err.message : String(err)}`)
    return 1
  } finally {
    if (seededRunId) disarmRunSeedSurface(seededRunId)
    if (auditorRunId) disarmRunCodeAuditorBackend(auditorRunId)
    await engine.stop().catch(() => undefined)
    await labRunner.stopAll().catch(() => undefined)
    scanSentinel?.release()
    // Closes the OOB relay + canary broker (listen socket, oob-relay.sqlite FD) and the owned store.
    await cliRuntime.dispose().catch(() => undefined)
    storage.close()
  }
}

const isMain = Boolean(
  process.argv[1] &&
  (import.meta.url === pathToFileURL(process.argv[1]).href
    || (existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href)),
)

if (isMain) {
  try {
    hardenCliProcess()
  } catch (err) {
    console.error(`[kovo] ${err instanceof Error ? err.message : String(err)}`)
    process.exitCode = 1
    process.exit(1)
  }
  runCli(process.argv.slice(2))
    .then(code => {
      process.exitCode = code
    })
    .catch(err => {
      console.error(`[kovo] Fatal CLI error: ${err instanceof Error ? err.message : String(err)}`)
      process.exitCode = 1
    })
    .finally(() => scheduleCliExitSafetyNet())
}

/**
 * Bounded entrypoint-only safety net: every scan resource is closed in `runCli`'s `finally`, so the process should
 * exit on its own. If a stray handle still holds the event loop after a grace period, name the handle types on
 * stderr (no values) and exit with the already-computed `process.exitCode` instead of hanging until killed.
 * The timer is `unref()`ed, so it never delays a clean natural exit.
 */
function scheduleCliExitSafetyNet(graceMs = 5_000): void {
  setTimeout(() => {
    const handles = process.getActiveResourcesInfo().filter(kind => kind !== 'Timeout')
    console.error(`[kovo] Open handles kept the CLI alive ${graceMs}ms after the scan finished (${handles.join(', ') || 'unknown'}); exiting.`)
    process.exit(process.exitCode ?? 1)
  }, graceMs).unref()
}
