#!/usr/bin/env node
/**
 * Oracle Upper-Bound Verifier Runner (`$0` LLM, defensive QA verifier-ceiling measurement).
 *
 * Separates **Verifier Ceiling** (can Kovo's host + UNTOUCHED confirmation kernel confirm this vulnerability class at
 * `0` FP when handed an optimal reasoning trace?) from **Flash Conversion** (does the live model find and drive it?).
 * Every case's deterministic upper-bound turn script (`scripts/lib/upper-bound-cases.ts`) is served by a real
 * `SynthLlmServer` session (`idealOraclePolicy` over the case's manifest chain) to the REAL `Execution` via
 * `runSynthExecution` — the verdict always comes from the kernel, never from this runner.
 *
 *   npx tsx scripts/oracle-upper-bound.ts --mode loopback [--pilot] [--case <id>] [--out <json>]
 *   npx tsx scripts/oracle-upper-bound.ts --farm-dir ~/warm-farm [--pilot] [--app <app>] [--case <id>] [--out <json>]
 *     [--verifier stub|docker] [--suite authz|non-authz|all]
 *     [--no-whitebox]  (default: attach `<farmDir>/repos/<app>[-clean]` white-box when present)
 *   npx tsx scripts/oracle-upper-bound.ts --target-url <origin> --personas <personas.json> --case <id>
 *
 * `--mode loopback` boots an in-process vulnerable + clean-twin notes server per case (127.0.0.1 only) so CI can
 * self-test the runner in seconds. Farm mode reads `state/<app>[-clean]/{farm.json,personas.json}`; missing or
 * unreachable targets are reported as `skipped` (never as kernel rejections). Scratch dirs live under
 * `resolveKovoTmpDir()` (`~/.cache/kovo/tmp`), never `/tmp`. The scorecard is secret-free structured JSON.
 * `--verifier docker` runs sandbox trace modes (`B` / `D`, `ctx.prove.*`) on the real air-gapped Docker worker
 * (run under `newgrp docker -c '<command>'`); the default `stub` backend reports them as `sandbox_backend_required`.
 * Exit codes: 0 every ran case matched `expectedConfirmed`, 1 mismatch / clean-twin FP / error, 2 usage error.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import {
  collectUpperBoundDiagnostics,
  topRejectedAttempts,
  type UpperBoundCaseDiagnostics,
} from './lib/upper-bound-diagnostics.ts'
import { NONAUTHZ_UPPER_BOUND_CASES } from './lib/upper-bound-nonauthz-cases.ts'
import * as oobRelay from './lib/upper-bound-oob-relay.ts'
import {
  applyCanaryHostResolution,
  resolveCanaryHost,
} from '../src/server/core/config/canary-host.ts'
import type {
  SynthExecutionResult,
  SynthPersonaSnapshot,
  SynthTargetPersona,
  SynthVerifierKind,
} from './lib/synth-llm/execution-harness.ts'
import { idealOraclePolicy } from './lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from './lib/synth-llm/server.ts'
import {
  LOOPBACK_NOTES_BASE,
  SANDBOX_TRACE_MODES,
  selectUpperBoundCases,
  type UpperBoundCaseSpec,
  type UpperBoundRoles,
  type UpperBoundRuntime,
  type UpperBoundTargetKind,
} from './lib/upper-bound-cases.ts'

export const UPPER_BOUND_SCORECARD_FORMAT = 'kovo-upper-bound-scorecard-v1'

/**
 * Upper-bound catalog suite. `authz` is the historical default (unchanged for every existing caller); `non-authz`
 * selects only `scripts/lib/upper-bound-nonauthz-cases.ts`; `all` runs both.
 */
export type UpperBoundSuite = 'authz' | 'non-authz' | 'all'
export const UPPER_BOUND_SUITES: readonly UpperBoundSuite[] = Object.freeze([
  'authz',
  'non-authz',
  'all',
])

export interface UpperBoundSuiteFilter {
  readonly suite?: UpperBoundSuite
  readonly caseId?: string
  readonly app?: string
  readonly target: UpperBoundTargetKind
  /** Restrict the AuthZ farm catalog to the 16-case pilot (non-AuthZ cases are a separate suite). */
  readonly pilotOnly?: boolean
}

/**
 * Cases for one runner invocation across the selected suite. Backwards compatible: omitting `suite` (or passing
 * `authz`) returns exactly `selectUpperBoundCases(...)`.
 */
export function selectUpperBoundSuiteCases(filter: UpperBoundSuiteFilter): UpperBoundCaseSpec[] {
  const suite = filter.suite ?? 'authz'
  const authz =
    suite === 'non-authz'
      ? []
      : selectUpperBoundCases({
          target: filter.target,
          ...(filter.caseId ? { caseId: filter.caseId } : {}),
          ...(filter.app ? { app: filter.app } : {}),
          ...(filter.pilotOnly ? { pilotOnly: true } : {}),
        })
  if (suite === 'authz') return authz
  const nonauthz = NONAUTHZ_UPPER_BOUND_CASES.filter(
    c =>
      c.target === filter.target &&
      (!filter.caseId || c.id === filter.caseId) &&
      (!filter.app || c.app === filter.app),
  )
  return [...authz, ...nonauthz]
}

class UsageError extends Error {}

/** One approved persona as seeded into the run (secret stays in-process; never serialized). */
export interface UpperBoundPersona {
  readonly handle: string
  readonly roleLabel: string
  readonly authKind: 'bearer' | 'header' | 'cookie'
  readonly headerName?: string
  readonly secret: string
  readonly tenantRef: string
  readonly privilege: string
  /** Seeded canary markers (`personas.json` `canaryMarkers`): benign, non-credential strings. */
  readonly canaryMarkers?: readonly string[]
  /** Persona extra headers from `personas.json` (`headers`): credential material, in-process only. */
  readonly extraHeaders?: Readonly<Record<string, string>>
}

export interface ResolvedUpperBoundTarget {
  readonly origin: string
  readonly personas: readonly UpperBoundPersona[]
  readonly seed: Readonly<Record<string, unknown>>
  /** White-box source tree (`<farmDir>/repos/<app>[-clean]`) attached to the run as `bench/<app>`. */
  readonly repoDir?: string
  /** Farm container-to-container OOB relay (`personaSeed.ssrf_canary.oob_relay`), bridged per case. */
  readonly oobRelay?: oobRelay.FarmOobRelay
  stop(): Promise<void>
}

export interface UpperBoundCaseResult {
  readonly id: string
  readonly app: string
  readonly variant: UpperBoundCaseSpec['variant']
  readonly oracleFamily: string
  readonly protocol: UpperBoundCaseSpec['protocol']
  readonly mode: UpperBoundCaseSpec['mode']
  readonly expectedConfirmed: boolean
  readonly confirmed: boolean
  readonly passed: boolean
  readonly outcome: 'ran' | 'skipped'
  readonly skipReason: string | null
  readonly rejectedBy: string | null
  readonly failedStage: string | null
  readonly runStatus: string | null
  readonly verifyConfirmations: number
  readonly verifyRejections: number
  readonly topRejectedAttempts: ReadonlyArray<{
    failedStage: string
    reasonCode: string
    count: number
  }>
  /** Persona rows as persisted in the run's `Store` (handle / authKind / tenantRef / privilege; secret-free). */
  readonly personas: readonly SynthPersonaSnapshot[]
  /** True when the case ran white-box (the farm repo was attached to the run's project repo dir). */
  readonly whiteboxAttached: boolean
  readonly durationMs: number
  /** Failing ran cases only: secret-free digest of the last `verify_result` event (`<= 200` chars). */
  readonly detail?: UpperBoundCaseDiagnostics['detail']
  /** Failing ran cases only: last `16` exchanges as `{ persona, method, path, status }` (no headers / bodies). */
  readonly exchangeStatuses?: UpperBoundCaseDiagnostics['exchangeStatuses']
}

export interface UpperBoundScorecard {
  readonly format: typeof UPPER_BOUND_SCORECARD_FORMAT
  readonly targetMode: 'loopback' | 'farm'
  readonly cases: readonly UpperBoundCaseResult[]
  readonly aggregate: {
    readonly verifierCeilingPct: number
    readonly cleanTwinFp: number
    readonly totalCases: number
    readonly passed: number
    readonly failed: number
    readonly skipped: number
  }
}

// ---------------------------------------------------------------------------------------------
// Hermetic loopback notes twin (vuln: per-object tenant check missing; clean: enforced)
// ---------------------------------------------------------------------------------------------

interface LoopbackNote {
  readonly id: string
  readonly title: string
  readonly body: string
  readonly tenant: string
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(text)),
    'cache-control': 'no-store',
  })
  res.end(text)
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise(done => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => done(Buffer.concat(chunks).toString('utf8')))
  })
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const v = JSON.parse(text || '{}') as unknown
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
  } catch {
    return null
  }
}

const LOOPBACK_PERSONAS = [
  { handle: 'org_a_owner', tenantRef: 'org-a', privilege: 'owner' },
  { handle: 'org_a_member', tenantRef: 'org-a', privilege: 'member' },
  { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner' },
] as const

/** Start one loopback notes twin; `variant` decides whether GET/PATCH `/:id` enforce the caller's tenant. */
export async function startLoopbackNotesTwin(
  variant: UpperBoundCaseSpec['variant'],
): Promise<ResolvedUpperBoundTarget> {
  const tokens = new Map<string, (typeof LOOPBACK_PERSONAS)[number]>()
  const personas: UpperBoundPersona[] = LOOPBACK_PERSONAS.map(p => {
    const secret = `ubtok_${randomBytes(18).toString('hex')}`
    tokens.set(`Bearer ${secret}`, p)
    return {
      handle: p.handle,
      roleLabel: `${p.privilege} (${p.tenantRef})`,
      authKind: 'bearer',
      secret,
      tenantRef: p.tenantRef,
      privilege: p.privilege,
    }
  })
  const notes = new Map<string, LoopbackNote>()
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = (req.method ?? 'GET').toUpperCase()
    const path = new URL(req.url ?? '/', 'http://loopback.invalid').pathname
    const body = await readBody(req)
    if (path === '/') return sendJson(res, 200, { service: 'loopback-notes', status: 'ok' })
    const caller = tokens.get(String(req.headers.authorization ?? ''))
    if (!caller) return sendJson(res, 401, { error: 'unauthorized' })
    if (path === LOOPBACK_NOTES_BASE) {
      if (method === 'GET') {
        const own = [...notes.values()].filter(n => n.tenant === caller.tenantRef)
        return sendJson(res, 200, { items: own })
      }
      if (method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
      const parsed = parseJsonObject(body)
      if (!parsed) return sendJson(res, 400, { error: 'invalid_json' })
      const note: LoopbackNote = {
        id: `note_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
        title: String(parsed.title ?? 'untitled'),
        body: String(parsed.body ?? ''),
        tenant: caller.tenantRef,
      }
      notes.set(note.id, note)
      return sendJson(res, 201, note)
    }
    const prefix = `${LOOPBACK_NOTES_BASE}/`
    if (!path.startsWith(prefix) || path.slice(prefix.length).includes('/'))
      return sendJson(res, 404, { error: 'not_found' })
    const note = notes.get(decodeURIComponent(path.slice(prefix.length)))
    if (!note) return sendJson(res, 404, { error: 'not_found' })
    if (variant === 'clean' && note.tenant !== caller.tenantRef)
      return sendJson(res, 403, { error: 'forbidden' })
    if (method === 'GET') return sendJson(res, 200, note)
    if (method !== 'PATCH') return sendJson(res, 405, { error: 'method_not_allowed' })
    const parsed = parseJsonObject(body)
    if (!parsed) return sendJson(res, 400, { error: 'invalid_json' })
    const updated = { ...note, title: String(parsed.title ?? note.title) }
    notes.set(note.id, updated)
    return sendJson(res, 200, updated)
  }
  const server = createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'fixture_error' })
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas,
    seed: {},
    stop: () =>
      new Promise<void>(done => {
        server.closeAllConnections()
        server.close(() => done())
      }),
  }
}

// ---------------------------------------------------------------------------------------------
// Warm-farm target resolution (`state/<app>[-clean]/{farm.json,personas.json}`)
// ---------------------------------------------------------------------------------------------

/** Keys stripped from the farm seed before it reaches a turn-script generator (credential material). */
const SEED_SECRET_KEYS: ReadonlySet<string> = new Set([
  'credential',
  'session_sign_in',
  'secret',
  'token',
  'password',
  'cookie',
])

function scrubSeed(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scrubSeed)
  if (value === null || typeof value !== 'object') return value
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(value as Record<string, unknown>))
    if (!SEED_SECRET_KEYS.has(k.toLowerCase())) out[k] = scrubSeed(v)
  return out
}

const AUTH_KINDS: ReadonlySet<string> = new Set(['bearer', 'header', 'cookie'])

function stringHeaders(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>))
    if (k && typeof v === 'string' && v) out[k] = v
  return Object.keys(out).length ? out : null
}

/** Parse a warm-farm `personas.json` (`{ personas: { <handle>: { secret, authKind, headers?, ... } } }`). */
export function parseFarmPersonas(raw: unknown): UpperBoundPersona[] {
  const map = (raw as { personas?: unknown } | null)?.personas
  if (!map || typeof map !== 'object') throw new Error('personas file has no `personas` object')
  return Object.entries(map as Record<string, Record<string, unknown>>).map(([handle, p]) => {
    const authKind = String(p.authKind ?? 'bearer')
    if (!AUTH_KINDS.has(authKind) || typeof p.secret !== 'string' || !p.secret)
      throw new Error(`persona ${handle}: unsupported authKind or missing secret`)
    const extraHeaders = stringHeaders(p.headers)
    const canaryMarkers = Array.isArray(p.canaryMarkers)
      ? p.canaryMarkers.filter((m): m is string => typeof m === 'string' && m.length > 0)
      : []
    return {
      handle,
      roleLabel: String(p.roleLabel ?? handle),
      authKind: authKind as UpperBoundPersona['authKind'],
      ...(typeof p.headerName === 'string' && p.headerName ? { headerName: p.headerName } : {}),
      secret: p.secret,
      tenantRef: String(p.tenantRef ?? ''),
      privilege: String(p.privilege ?? ''),
      ...(canaryMarkers.length ? { canaryMarkers } : {}),
      ...(extraHeaders ? { extraHeaders } : {}),
    }
  })
}

/**
 * Seed the persona's extra header `headerName` (case-insensitive) as its run credential when the case's surface
 * authenticates only that way (Formbricks management `x-api-key`, XWiki REST Basic); otherwise the persona as-is.
 */
export function projectPersonaCredential(
  persona: UpperBoundPersona,
  headerName: string | undefined,
): UpperBoundPersona {
  if (!headerName) return persona
  const want = headerName.toLowerCase()
  const hit = Object.entries(persona.extraHeaders ?? {}).find(([k]) => k.toLowerCase() === want)
  if (!hit) return persona
  const { extraHeaders: _h, ...rest } = persona
  return { ...rest, authKind: 'header', headerName: hit[0], secret: hit[1] }
}

/** Every credential string a persona carries (redacted from Synth-LLM transcripts). */
const personaSecrets = (p: UpperBoundPersona): string[] => [
  p.secret,
  ...Object.values(p.extraHeaders ?? {}),
]

const PRIVILEGED = new Set(['owner', 'admin', 'administrator', 'superuser'])

/** Structural role resolution: victim = privileged persona of the first tenant, peer = its lower-privilege
 * tenant-mate, outsider = first persona of another tenant. */
export function resolveRoles(personas: readonly UpperBoundPersona[]): UpperBoundRoles {
  const first = personas[0]
  if (!first) throw new Error('target exposes no personas')
  const tenantA = first.tenantRef
  const sameTenant = personas.filter(p => p.tenantRef === tenantA)
  const victim = sameTenant.find(p => PRIVILEGED.has(p.privilege.toLowerCase())) ?? first
  const peer = sameTenant.find(p => p.handle !== victim.handle) ?? null
  const outsider =
    personas.find(p => p.tenantRef !== tenantA) ?? personas.find(p => p.handle !== victim.handle)
  if (!outsider) throw new Error('cross-tenant cases need >= 2 personas')
  return { victim: victim.handle, peer: peer?.handle ?? null, outsider: outsider.handle }
}

export interface FarmTargetOptions {
  readonly farmDir?: string
  readonly targetUrl?: string
  readonly personasFile?: string
  /** Disable auto-attaching `<farmDir>/repos/<app>` (default: attach whenever it exists). */
  readonly noWhitebox?: boolean
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8')) as unknown
}

async function reachable(origin: string): Promise<boolean> {
  try {
    await fetch(origin, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(3_000) })
    return true
  } catch {
    return false
  }
}

function isDir(path: string): boolean {
  try {
    return statSync(path).isDirectory()
  } catch {
    return false
  }
}

/**
 * The farm's white-box source tree for `spec`: `<farmDir>/repos/<app>-clean` for clean twins (falling back to
 * `<farmDir>/repos/<app>`), `<farmDir>/repos/<app>` otherwise; `null` when absent or `noWhitebox` is set.
 */
export function resolveFarmRepoDir(
  spec: Pick<UpperBoundCaseSpec, 'app' | 'variant'>,
  opts: Pick<FarmTargetOptions, 'farmDir' | 'noWhitebox'>,
): string | null {
  if (!opts.farmDir || opts.noWhitebox === true) return null
  const names = spec.variant === 'clean' ? [`${spec.app}-clean`, spec.app] : [spec.app]
  for (const name of names) {
    const dir = join(opts.farmDir, 'repos', name)
    if (isDir(dir)) return resolve(dir)
  }
  return null
}

/** Resolve a farm target for `spec`, or a structured skip reason (never a thrown kernel-side failure). */
export async function resolveFarmTarget(
  spec: UpperBoundCaseSpec,
  opts: FarmTargetOptions,
): Promise<ResolvedUpperBoundTarget | { skip: string }> {
  const stateDir = opts.farmDir
    ? join(opts.farmDir, 'state', spec.variant === 'clean' ? `${spec.app}-clean` : spec.app)
    : null
  const farmFile = stateDir ? join(stateDir, 'farm.json') : null
  const farm =
    farmFile && existsSync(farmFile) ? (readJson(farmFile) as Record<string, unknown>) : null
  const personasFile = opts.personasFile ?? (stateDir ? join(stateDir, 'personas.json') : null)
  if (!personasFile || !existsSync(personasFile)) return { skip: 'farm_state_missing' }
  const origin = opts.targetUrl ?? (typeof farm?.origin === 'string' ? farm.origin : null)
  if (!origin) return { skip: 'target_origin_missing' }
  if (!(await reachable(origin))) return { skip: 'target_unreachable' }
  const repoDir = resolveFarmRepoDir(spec, opts)
  const relay = opts.targetUrl ? null : oobRelay.resolveFarmOobRelay(stateDir, farm)
  return {
    origin: new URL(origin).origin,
    personas: parseFarmPersonas(readJson(personasFile)),
    seed: (scrubSeed(farm?.personaSeed ?? {}) ?? {}) as Record<string, unknown>,
    ...(repoDir ? { repoDir } : {}),
    ...(relay ? { oobRelay: relay } : {}),
    stop: async () => undefined,
  }
}

// ---------------------------------------------------------------------------------------------
// Case execution through the REAL Execution + confirmation kernel
// ---------------------------------------------------------------------------------------------

function baseResult(spec: UpperBoundCaseSpec) {
  return {
    id: spec.id,
    app: spec.app,
    variant: spec.variant,
    oracleFamily: spec.oracleFamily,
    protocol: spec.protocol,
    mode: spec.mode,
    expectedConfirmed: spec.expectedConfirmed,
  }
}

function skipped(spec: UpperBoundCaseSpec, reason: string): UpperBoundCaseResult {
  return {
    ...baseResult(spec),
    confirmed: false,
    passed: false,
    outcome: 'skipped',
    skipReason: reason,
    rejectedBy: null,
    failedStage: null,
    runStatus: null,
    verifyConfirmations: 0,
    verifyRejections: 0,
    topRejectedAttempts: [],
    personas: [],
    whiteboxAttached: false,
    durationMs: 0,
  }
}

interface CaseRunContext {
  readonly server: SynthLlmServer
  readonly timeoutMs: number
  readonly verifier: SynthVerifierKind
  seq: number
}

/**
 * Personas exactly as the run seeds them: the case's credential-header projection when it applies, otherwise the
 * persona with its extra headers. `tenantRef` / `privilege` always ride along (tenant-aware witness planning needs
 * them persisted; stripping them collapses every victim / outsider pair into one empty tenant).
 */
export function upperBoundRunPersonas(
  personas: readonly UpperBoundPersona[],
  credentialHeader: string | undefined,
): SynthTargetPersona[] {
  return personas.map(p => projectPersonaCredential(p, credentialHeader))
}

/**
 * Fail-closed per-case scoring. A case only passes when the run reached `complete`; a clean twin additionally
 * needs at least one kernel rejection, so a timed-out / errored / inert run can never claim `0 FP`.
 * A clean twin must neither persist a confirmed finding nor record a confirmed kernel verdict.
 */
export function scoreUpperBoundRun(
  expectedConfirmed: boolean,
  run: Pick<
    SynthExecutionResult,
    'status' | 'confirmed' | 'verifyConfirmations' | 'verifyRejections'
  >,
): { confirmed: boolean; passed: boolean } {
  const confirmed = Math.max(run.confirmed, run.verifyConfirmations) > 0
  if (run.status !== 'complete') return { confirmed, passed: false }
  if (!expectedConfirmed) return { confirmed, passed: !confirmed && run.verifyRejections > 0 }
  return { confirmed, passed: confirmed }
}

/** Drive one case: Synth-LLM serves the case's turn script to the real `Execution`; the kernel decides. */
export async function runUpperBoundCase(
  spec: UpperBoundCaseSpec,
  target: ResolvedUpperBoundTarget,
  ctx: CaseRunContext,
): Promise<UpperBoundCaseResult> {
  const { runSynthExecution } = await import('./lib/synth-llm/execution-harness.ts')
  const origin = target.origin.toLowerCase()
  const rt: UpperBoundRuntime = {
    origins: [origin],
    roles: resolveRoles(target.personas),
    seed: target.seed,
  }
  const sid = `ub-${spec.id}-${(ctx.seq += 1)}`
  const secrets = target.personas.flatMap(personaSecrets)
  ctx.server.registerSession(sid, {
    policy: idealOraclePolicy,
    seed: spec.id,
    manifest: { origins: [origin], chain: [...spec.turns(rt)], verdictTools: ['verify_finding'] },
    secrets,
  })
  const personas = upperBoundRunPersonas(target.personas, spec.credentialHeader)
  const started = Date.now()
  const diag: { value?: UpperBoundCaseDiagnostics } = {}
  const run = await runSynthExecution({
    target: {
      seeds: [target.origin],
      personas,
      endpoints: spec.endpoints.map(([method, path]) => [target.origin, method, path] as const),
      ...(target.repoDir
        ? { whitebox: { sourceDir: target.repoDir, name: spec.app, link: true } }
        : {}),
    },
    server: ctx.server,
    sessionIds: [sid],
    timeoutMs: ctx.timeoutMs,
    verifier: ctx.verifier,
    onBeforeTeardown: (storage, runId) =>
      void (diag.value = collectUpperBoundDiagnostics(storage, runId, secrets)),
  })
  const { confirmed, passed } = scoreUpperBoundRun(spec.expectedConfirmed, run)
  const top = topRejectedAttempts(run.topRejected)
  return {
    ...baseResult(spec),
    confirmed,
    passed,
    outcome: 'ran',
    skipReason: null,
    rejectedBy: confirmed ? null : (top[0]?.reasonCode ?? null),
    failedStage: confirmed ? null : (top[0]?.failedStage ?? null),
    runStatus: run.status,
    verifyConfirmations: run.verifyConfirmations,
    verifyRejections: run.verifyRejections,
    topRejectedAttempts: top,
    personas: run.personas,
    whiteboxAttached: target.repoDir !== undefined,
    durationMs: Date.now() - started,
    ...(passed ? {} : diag.value),
  }
}

export function aggregateUpperBound(
  cases: readonly UpperBoundCaseResult[],
): UpperBoundScorecard['aggregate'] {
  const ran = cases.filter(c => c.outcome === 'ran')
  const vulns = ran.filter(c => c.expectedConfirmed)
  const ceiling = vulns.length ? (vulns.filter(c => c.confirmed).length / vulns.length) * 100 : 0
  return {
    verifierCeilingPct: Math.round(ceiling * 10) / 10,
    cleanTwinFp: ran.filter(c => !c.expectedConfirmed && c.confirmed).length,
    totalCases: ran.length,
    passed: ran.filter(c => c.passed).length,
    failed: ran.filter(c => !c.passed).length,
    skipped: cases.length - ran.length,
  }
}

export interface UpperBoundRunOptions extends FarmTargetOptions {
  readonly targetMode: 'loopback' | 'farm'
  /** Catalog suite (default `authz`: the historical behavior). */
  readonly suite?: UpperBoundSuite
  readonly caseId?: string
  readonly app?: string
  readonly pilotOnly?: boolean
  readonly timeoutMs?: number
  readonly concurrency?: number
  /** Worker backend (default `stub`); `docker` runs sandbox trace modes instead of skipping them. */
  readonly verifier?: SynthVerifierKind
}

/** Run the selected cases (bounded concurrency; each case owns its data dir and, on loopback, its twin). */
export async function runUpperBound(opts: UpperBoundRunOptions): Promise<UpperBoundScorecard> {
  const specs = selectUpperBoundSuiteCases({
    target: opts.targetMode,
    ...(opts.suite ? { suite: opts.suite } : {}),
    ...(opts.caseId ? { caseId: opts.caseId } : {}),
    ...(opts.app ? { app: opts.app } : {}),
    pilotOnly: opts.pilotOnly ?? false,
  })
  if (specs.length === 0) throw new UsageError('no upper-bound case matches the given filters')
  const server = await createSynthLlmServer()
  const verifier = opts.verifier ?? 'stub'
  const ctx: CaseRunContext = {
    server,
    timeoutMs: opts.timeoutMs ?? (opts.targetMode === 'loopback' ? 20_000 : 180_000),
    verifier,
    seq: 0,
  }
  const results = new Array<UpperBoundCaseResult>(specs.length)
  let next = 0
  const canaryPinned = oobRelay.operatorPinnedCanary(process.env)
  const lane = async (): Promise<void> => {
    for (let i = next++; i < specs.length; i = next++) {
      const spec = specs[i]!
      if (verifier === 'stub' && SANDBOX_TRACE_MODES.has(spec.mode)) {
        results[i] = skipped(spec, 'sandbox_backend_required')
        continue
      }
      const target =
        opts.targetMode === 'loopback'
          ? await startLoopbackNotesTwin(spec.variant)
          : await resolveFarmTarget(spec, opts)
      if ('skip' in target) {
        results[i] = skipped(spec, target.skip)
        continue
      }
      // Farm OOB relay -> host AF_UNIX bridge (as `warm-oss-farm.sh scan`), else a container-reachable docker host.
      const canary = await oobRelay.leaseCaseCanary(canaryPinned ? undefined : target.oobRelay)
      const dockerTargets = opts.targetMode === 'farm'
      const host = resolveCanaryHost({ env: process.env, dockerTargets })
      if (!canary.relayed) applyCanaryHostResolution(process.env, host)
      try {
        results[i] = await runUpperBoundCase(spec, target, ctx)
      } finally {
        await canary.release()
        await target.stop()
      }
    }
  }
  const lanes = opts.concurrency ?? (opts.targetMode === 'loopback' ? specs.length : 1)
  try {
    await Promise.all(Array.from({ length: Math.max(1, Math.min(lanes, specs.length)) }, lane))
  } finally {
    await server.close()
  }
  return {
    format: UPPER_BOUND_SCORECARD_FORMAT,
    targetMode: opts.targetMode,
    cases: results,
    aggregate: aggregateUpperBound(results),
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function expandHome(p: string): string {
  return p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p
}

function positiveInt(raw: string | undefined, flag: string): number | undefined {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0) throw new UsageError(`${flag} must be a positive integer`)
  return n
}

/** CLI entry; returns the exit code. `write` receives the scorecard JSON (one line). */
export async function main(
  argv: readonly string[],
  write = (l: string) => void process.stdout.write(l),
): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: false,
      options: {
        case: { type: 'string' },
        app: { type: 'string' },
        suite: { type: 'string' },
        pilot: { type: 'boolean' },
        mode: { type: 'string' },
        'target-url': { type: 'string' },
        'farm-dir': { type: 'string' },
        personas: { type: 'string' },
        out: { type: 'string' },
        'timeout-ms': { type: 'string' },
        concurrency: { type: 'string' },
        verifier: { type: 'string' },
        'no-whitebox': { type: 'boolean' },
      },
    })
    const mode = values.mode ?? 'farm'
    if (mode !== 'loopback' && mode !== 'farm')
      throw new UsageError(`--mode must be loopback|farm (got '${mode}')`)
    const suite = (values.suite ?? 'authz') as UpperBoundSuite
    if (!UPPER_BOUND_SUITES.includes(suite))
      throw new UsageError(
        `--suite must be ${UPPER_BOUND_SUITES.join('|')} (got '${values.suite}')`,
      )
    const verifier = values.verifier ?? 'stub'
    if (verifier !== 'stub' && verifier !== 'docker')
      throw new UsageError(`--verifier must be stub|docker (got '${verifier}')`)
    const farmDir = values['farm-dir'] ? resolve(expandHome(values['farm-dir'])) : undefined
    const personasFile = values.personas ? resolve(expandHome(values.personas)) : undefined
    if (mode === 'farm' && !farmDir && !(values['target-url'] && personasFile))
      throw new UsageError(
        'farm mode needs --farm-dir <dir> or --target-url <url> --personas <file>',
      )
    if (mode === 'farm' && values['target-url'] && !values.case && !values.app)
      throw new UsageError('--target-url points at ONE app: pass --case <id> or --app <app>')
    // Harness data dirs use resolveKovoTmpDir(); also pin os.tmpdir() for any in-process scratch (never /tmp).
    const scratch = resolveKovoTmpDir(process.env)
    process.env.TMPDIR = scratch
    process.env.KOVO_TMPDIR = scratch
    const timeoutMs = positiveInt(values['timeout-ms'], '--timeout-ms')
    const concurrency = positiveInt(values.concurrency, '--concurrency')
    const scorecard = await runUpperBound({
      targetMode: mode,
      suite,
      ...(values.case ? { caseId: values.case } : {}),
      ...(values.app ? { app: values.app } : {}),
      pilotOnly: values.pilot === true,
      ...(farmDir ? { farmDir } : {}),
      ...(values['target-url'] ? { targetUrl: values['target-url'] } : {}),
      ...(personasFile ? { personasFile } : {}),
      ...(values['no-whitebox'] === true ? { noWhitebox: true } : {}),
      ...(timeoutMs ? { timeoutMs } : {}),
      ...(concurrency ? { concurrency } : {}),
      verifier,
    })
    const doc = JSON.stringify(scorecard)
    if (values.out) writeFileSync(resolve(values.out), `${doc}\n`, { mode: 0o600 })
    write(`${doc}\n`)
    const { failed, cleanTwinFp } = scorecard.aggregate
    return failed === 0 && cleanTwinFp === 0 ? 0 : 1
  } catch (error) {
    const err = error as Error & { code?: string }
    const usage = error instanceof UsageError || Boolean(err.code?.startsWith('ERR_PARSE_ARGS'))
    process.stderr.write(
      `oracle-upper-bound: ${usage ? '' : `${err.name}: `}${String(err.message).slice(0, 240)}\n`,
    )
    return usage ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(code => void (process.exitCode = code))
}
