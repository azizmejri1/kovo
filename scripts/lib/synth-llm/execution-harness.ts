/**
 * Full-`Execution` driver for Synth-LLM suites: boots a REAL `Execution` + SQLite `Store` with model profiles that
 * point at Synth-LLM session endpoints (`/s/<sid>/v1`, `protocol: 'responses'`), runs one approved local-lab scan
 * against a caller-supplied hermetic target, and returns a secret-free structured snapshot captured before teardown.
 * Target specifics (apps, personas, routes) stay in the calling test.
 */
import { randomUUID } from 'node:crypto'
import { constants as fsConstants, cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { type PersonaPrivilege, personaPrivileges } from '../../../src/domain.ts'
import { getAppRuntime } from '../../../src/server/app-runtime.ts'
import { Execution } from '../../../src/server/execution.ts'
import { listProjectPersonas } from '../../../src/server/boundary/custody/vault.ts'
import { projectReposDir } from '../../../src/server/remediation/github-connector.ts'
import { saveModelProfile } from '../../../src/server/runtime/llm/model-settings.ts'
import {
  LinuxWorkerBackend,
  type WorkerBackend,
} from '../../../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../../../src/server/store.ts'
import { readWorkerSession } from '../../../src/server/worker-session-reader.ts'
import { applyEnv, SIM_GATE_NO_CHROMIUM } from '../../../tests/sim/cassette-replay-harness.ts'
import { createStubWorkerBackend } from '../../../tests/sim/flight-sim.ts'
import { setupApprovedRun, stopExecution } from '../../../tests/v4-tier-helpers.ts'
import { inspectDockerWorkerImage, resolveWorkerImageRef } from '../../benchmark-backend.ts'
import { resolveKovoTmpDir } from '../kovo-tmpdir.mjs'
import { countLeadEvents, countVerificationLeads, type LeadEventCounts } from './invariants.ts'
import type { SynthLlmServer } from './server.ts'

export interface SynthTargetPersona {
  readonly handle: string
  readonly roleLabel: string
  readonly authKind: 'bearer' | 'cookie' | 'header'
  /** Credential header name for `header` personas (default `X-Api-Key` in the vault). */
  readonly headerName?: string
  readonly secret: string
  /** Tenant the persona belongs to: tenant-aware witness planning (victim vs attacker tenant) keys off it. */
  readonly tenantRef?: string
  /** `viewer | member | admin | owner`; empty = unset. Any other value fails fast (never silently dropped). */
  readonly privilege?: string
  readonly canaryMarkers?: readonly string[]
  /** Credential headers sent alongside the primary credential (in-process only; 0600 vault sidecar). */
  readonly extraHeaders?: Readonly<Record<string, string>>
}

/** Secret-free projection of a persona row as persisted in the run's `Store` (structured seam evidence). */
export interface SynthPersonaSnapshot {
  readonly handle: string
  readonly authKind: string
  readonly tenantRef: string | null
  readonly privilege: string | null
}

/** Worker backend for the run: `stub` (hermetic default) or the real air-gapped Docker worker (`ctx.prove.*`). */
export type SynthVerifierKind = 'stub' | 'docker'

export interface SynthHermeticTarget {
  readonly seeds: readonly string[]
  readonly personas: readonly SynthTargetPersona[]
  readonly endpoints: ReadonlyArray<readonly [origin: string, method: string, pathTemplate: string]>
  /** Optional white-box source tree attached to the project's repo dir as `bench/<name>`. */
  readonly whitebox?: SynthWhiteboxRepo
}

export interface SynthWhiteboxRepo {
  readonly sourceDir: string
  readonly name: string
  /**
   * Zero-copy attach for large warm-farm repos (default `false`: exact deep copy for small fixtures). Server repo
   * discovery (`listMountedRepos`) deliberately refuses symlinked mounts, so this clones the tree copy-on-write
   * (`COPYFILE_FICLONE` reflinks: metadata-only on btrfs / xfs, transparent copy fallback elsewhere). The mount is a
   * real directory the run can read, writes never reach `sourceDir`, and teardown only removes the clone.
   */
  readonly link?: boolean
}

/** Attach `wb` under `<reposDir>/bench/<name>`; returns the mounted path. */
export function attachWhiteboxRepo(reposDir: string, wb: SynthWhiteboxRepo): string {
  const benchDir = join(reposDir, 'bench')
  mkdirSync(benchDir, { recursive: true })
  const dest = join(benchDir, wb.name)
  if (wb.link === true)
    cpSync(resolve(wb.sourceDir), dest, {
      recursive: true,
      mode: fsConstants.COPYFILE_FICLONE,
      verbatimSymlinks: true,
    })
  else cpSync(wb.sourceDir, dest, { recursive: true })
  return dest
}

export interface SynthExecutionInput {
  readonly target: SynthHermeticTarget
  readonly server: Pick<SynthLlmServer, 'baseUrlFor'>
  /** Synth session ids, one model profile each, in priority order (first = primary). */
  readonly sessionIds: readonly string[]
  readonly timeoutMs?: number
  readonly budgetRequests?: number
  /** Default `stub`; `docker` runs sandbox trace modes (scriptRunId / `ctx.prove.*`) on the real worker image. */
  readonly verifier?: SynthVerifierKind
  /**
   * Read-only inspection of the run's `Store` after the run settles and before its data dir is torn down (callers
   * extract secret-free structured diagnostics; never persist or return raw rows).
   */
  readonly onBeforeTeardown?: (storage: Store, runId: string) => void
}

export interface SynthExecutionResult {
  readonly status: string
  readonly phase: string
  readonly elapsedMs: number
  readonly spentTokens: number
  readonly confirmed: number
  readonly turnsUsed: number
  readonly durableTranscriptTurns: number
  readonly verifyRejections: number
  readonly verifyConfirmations: number
  readonly eventKinds: Readonly<Record<string, number>>
  /** Secret-free `failedStage|errorCode` tuples of rejected verdicts (structured failure evidence). */
  readonly topRejected: Readonly<Record<string, number>>
  /** Persisted `verification_leads` rows for the run (`0` while the table does not exist yet). */
  readonly unverifiedLeadsCount: number
  readonly leadAdmissionEvaluated: number
  readonly leadRefutedCount: number
  readonly leadsAdmittedFromForbiddenCodes: number
  /** Persona rows as persisted in the run's `Store` (handle / authKind / tenantRef / privilege only). */
  readonly personas: readonly SynthPersonaSnapshot[]
}

const V9_WORKER_TITLE = 'Option 7 v9 Engine'
const TERMINAL = new Set(['complete', 'failed', 'stopped', 'budget_paused'])

/** Finite ceiling for a run that keeps making progress, as a multiple of the idle `timeoutMs`. */
const PROGRESS_CEILING_FACTOR = 6
const PROGRESS_PROBE_MS = 250

/**
 * Wait for a terminal run status. `timeoutMs` is an IDLE budget: it restarts whenever the run appends events, so a
 * CPU-starved run (oversubscribed CI host) that is still progressing is not scored mid-flight as a spurious
 * `I3:non_terminal_status`, while a hung run (no new events) still fails after `timeoutMs`. A progressing run is
 * bounded by `PROGRESS_CEILING_FACTOR * timeoutMs` wall time.
 */
export async function waitSynthRunTerminal(
  storage: Pick<Store, 'client' | 'run'>,
  runId: string,
  timeoutMs: number,
): Promise<ReturnType<Store['run']>> {
  const progress = storage.client.prepare('SELECT COUNT(*) AS n FROM events WHERE run_id = ?')
  const eventCount = () => Number((progress.get(runId) as { n: number } | undefined)?.n ?? 0)
  const started = Date.now()
  const ceiling = started + timeoutMs * PROGRESS_CEILING_FACTOR
  let idleDeadline = started + timeoutMs
  let lastCount = eventCount()
  const probeMs = Math.max(1, Math.min(PROGRESS_PROBE_MS, Math.floor(timeoutMs / 4)))
  let nextProbe = started + probeMs
  for (let now = started; now < idleDeadline && now < ceiling; now = Date.now()) {
    const cur = storage.run(runId)
    if (TERMINAL.has(cur.status)) return cur
    if (now >= nextProbe) {
      nextProbe = now + probeMs
      const count = eventCount()
      if (count !== lastCount) [lastCount, idleDeadline] = [count, now + timeoutMs]
    }
    await delay(20)
  }
  return storage.run(runId)
}

type EventSnapshot = Pick<
  SynthExecutionResult,
  'eventKinds' | 'verifyRejections' | 'verifyConfirmations' | 'topRejected'
> &
  LeadEventCounts

function snapshot(storage: Store, runId: string): EventSnapshot {
  const rows = storage.client
    .prepare('SELECT kind, detail FROM events WHERE run_id = ?')
    .all(runId) as Array<{ kind: string; detail: string | null }>
  const eventKinds: Record<string, number> = {}
  let verifyRejections = 0
  let verifyConfirmations = 0
  const topRejected: Record<string, number> = {}
  for (const row of rows) {
    eventKinds[row.kind] = (eventKinds[row.kind] ?? 0) + 1
    if (row.kind !== 'v9.option7.verify_result' || !row.detail) continue
    const d = JSON.parse(row.detail) as Record<string, unknown>
    if (d.verified === true) {
      verifyConfirmations += 1
      continue
    }
    verifyRejections += 1
    const key = [d.failedStage ?? d.compositeFailedStage, d.errorCode ?? d.rejectedBy]
      .map(v => String(v ?? '-'))
      .join('|')
    topRejected[key] = (topRejected[key] ?? 0) + 1
  }
  return {
    eventKinds,
    verifyRejections,
    verifyConfirmations,
    topRejected,
    ...countLeadEvents(rows),
  }
}

function transcriptTurns(storage: Store, runId: string): { turnsUsed: number; durable: number } {
  const worker = storage.workerList(runId).find(w => w.title === V9_WORKER_TITLE)
  if (!worker || worker.turnsUsed === 0) return { turnsUsed: worker?.turnsUsed ?? 0, durable: 0 }
  return {
    turnsUsed: worker.turnsUsed,
    durable: readWorkerSession(storage, runId, worker.id).turns.length,
  }
}

const PRIVILEGES: ReadonlySet<string> = new Set(personaPrivileges)

/** Map a target persona onto `setupApprovedRun`'s persona shape, keeping tenancy + extra-header fields intact. */
export function toApprovedRunPersona(p: SynthTargetPersona) {
  const privilege = p.privilege?.trim().toLowerCase() ?? ''
  if (privilege && !PRIVILEGES.has(privilege))
    throw new Error(
      `persona ${p.handle}: unsupported privilege (want ${personaPrivileges.join('|')})`,
    )
  const extra = p.extraHeaders && Object.keys(p.extraHeaders).length ? p.extraHeaders : null
  return {
    handle: p.handle,
    roleLabel: p.roleLabel,
    authKind: p.authKind,
    ...(p.headerName ? { headerName: p.headerName } : {}),
    secret: p.secret,
    ...(p.canaryMarkers?.length ? { canaryMarkers: [...p.canaryMarkers] } : {}),
    ...(p.tenantRef?.trim() ? { tenantRef: p.tenantRef.trim() } : {}),
    ...(privilege ? { privilege: privilege as PersonaPrivilege } : {}),
    ...(extra ? { extraHeaders: { ...extra } } : {}),
  }
}

/**
 * Worker backend for one run. `docker` mirrors `kovo-bench --verifier docker`: the resolved worker image must be
 * present (fail fast otherwise, never a silent stub fallback) and containers are tagged with the run's workspace.
 */
async function createRunBackend(
  verifier: SynthVerifierKind,
  storage: Store,
): Promise<WorkerBackend> {
  if (verifier === 'stub') return createStubWorkerBackend()
  const imageRef = resolveWorkerImageRef()
  const image = await inspectDockerWorkerImage(imageRef)
  if (!image)
    throw new Error(
      `verifier docker: Docker or the ${imageRef} worker image is unavailable ` +
        "(run under `newgrp docker -c '<command>'` with the worker image built)",
    )
  return new LinuxWorkerBackend({
    image: imageRef,
    imageId: image.imageId,
    sourceHash: image.sourceHash,
    workspace: { id: storage.workspace.id, directory: storage.directory },
  })
}

function personaSnapshot(storage: Store, projectId: string): SynthPersonaSnapshot[] {
  return listProjectPersonas(storage, projectId)
    .map(p => ({
      handle: p.handle,
      authKind: p.authKind,
      tenantRef: p.tenantRef ?? null,
      privilege: p.privilege ?? null,
    }))
    .sort((a, b) => (a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0))
}

/** Process-constant harness env (identical for every run), so concurrent runs may share one lease safely. */
const HARNESS_ENV: Readonly<Record<string, string | undefined>> = {
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  PLAYWRIGHT_BROWSERS_PATH: SIM_GATE_NO_CHROMIUM,
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_LLM_CASSETTE_PLAYBACK: undefined,
  KOVO_LLM_CASSETTE_RECORD: undefined,
}
let envLeases = 0
let restoreHarnessEnv: (() => void) | null = null

/** Ref-counted env lease: the first concurrent run applies `HARNESS_ENV`, the last one restores the caller's env. */
function acquireHarnessEnv(): () => void {
  if (envLeases++ === 0) restoreHarnessEnv = applyEnv(HARNESS_ENV)
  let released = false
  return () => {
    if (released) return
    released = true
    if (--envLeases === 0) {
      restoreHarnessEnv?.()
      restoreHarnessEnv = null
    }
  }
}

/**
 * Run one hermetic scan through the real `Execution` against Synth-LLM sessions. The run's data dir is passed
 * explicitly to the `Store` / app runtime (never via process-global `KOVO_DATA_DIR`), so callers may run several
 * seeds concurrently in isolated data dirs.
 */
export async function runSynthExecution(input: SynthExecutionInput): Promise<SynthExecutionResult> {
  const dataDir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'kovo-synth-llm-'))
  const releaseEnv = acquireHarnessEnv()
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  let backend: WorkerBackend | null = null
  try {
    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    for (const [i, sid] of input.sessionIds.entries()) {
      await saveModelProfile(
        {
          name: `Synth-${sid}`,
          endpoint: input.server.baseUrlFor(sid),
          model: 'kovo-synth',
          protocol: 'responses',
          key: `sk-synth-${randomUUID().replace(/-/g, '')}`,
          priority: 100 - i,
          enabled: true,
          contextWindow: 128_000,
          maxTokens: 4096,
          thinkingLevel: 'medium',
          roleAffinity: 'tactical',
          inputCostPerMtok: 1,
          cachedInputCostPerMtok: 0.25,
          outputCostPerMtok: 2,
        },
        storage,
        { skipConnectionCheck: true },
      )
    }
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [...input.target.seeds],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: input.budgetRequests ?? 300,
      personas: input.target.personas.map(toApprovedRunPersona),
    })
    const wb = input.target.whitebox
    if (wb) attachWhiteboxRepo(projectReposDir(dataDir, setup.projectId), wb)
    for (const [origin, method, pathTemplate] of input.target.endpoints) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
        method,
        pathTemplate,
        source: 'openapi',
      })
    }
    backend = await createRunBackend(input.verifier ?? 'stub', storage)
    const started = Date.now()
    execution = new Execution(storage, {
      backend,
      deterministicSweep: false,
      runtime,
    })
    execution.start()
    const run = await waitSynthRunTerminal(storage, setup.runId, input.timeoutMs ?? 20_000)
    const elapsedMs = Date.now() - started
    await stopExecution(execution as never)
    execution = null
    const turns = transcriptTurns(storage, setup.runId)
    input.onBeforeTeardown?.(storage, setup.runId)
    return {
      status: run.status,
      phase: run.phase,
      elapsedMs,
      spentTokens: run.spentTokens,
      confirmed: storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed').length,
      turnsUsed: turns.turnsUsed,
      durableTranscriptTurns: turns.durable,
      ...snapshot(storage, setup.runId),
      unverifiedLeadsCount: countVerificationLeads(storage, setup.runId),
      personas: personaSnapshot(storage, setup.projectId),
    }
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (backend instanceof LinuxWorkerBackend)
      await backend.reclaimInactive().catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage) {
      try {
        storage.close()
      } catch {
        /* already closed */
      }
    }
    releaseEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
}

/**
 * Structured-clone variant of `SynthExecutionInput` for `streamSynthExecutionBatch`: session base URLs (`baseUrlFor`)
 * resolved by the thread that owns the Synth-LLM server, so a batch can run on a `worker_threads` worker.
 */
export interface SynthExecutionJob extends Omit<
  SynthExecutionInput,
  'server' | 'onBeforeTeardown'
> {
  readonly baseUrls: Readonly<Record<string, string>>
}

/** One finished batch job: `index` is the job's position in the input array. */
export interface SynthExecutionBatchItem {
  readonly index: number
  readonly result: SynthExecutionResult
}

/**
 * Run jobs with bounded in-process concurrency (each in its own explicit data dir) and yield every result as soon
 * as its own run finishes (completion order, tagged with the job index), so a caller never waits on a sibling run.
 * The first job failure rejects the stream.
 */
export async function* streamSynthExecutionBatch(
  jobs: readonly SynthExecutionJob[],
  concurrency = 1,
): AsyncGenerator<SynthExecutionBatchItem> {
  const done: SynthExecutionBatchItem[] = []
  let failure: { readonly error: unknown } | undefined
  let wake: (() => void) | undefined
  const notify = (): void => {
    wake?.()
    wake = undefined
  }
  let next = 0
  const lane = async (): Promise<void> => {
    for (let i = next++; i < jobs.length && !failure; i = next++) {
      const { baseUrls, ...rest } = jobs[i]!
      const baseUrlFor = (sid: string): string => {
        const url = baseUrls[sid]
        if (!url) throw new Error(`streamSynthExecutionBatch: no base URL for session ${sid}`)
        return url
      }
      try {
        done.push({
          index: i,
          result: await runSynthExecution({ ...rest, server: { baseUrlFor } }),
        })
      } catch (error) {
        failure ??= { error }
      }
      notify()
    }
  }
  const lanes = Promise.all(
    Array.from({ length: Math.max(1, Math.min(concurrency, jobs.length)) }, lane),
  )
  for (let yielded = 0; yielded < jobs.length;) {
    if (failure) throw failure.error
    const item = done.shift()
    if (item) {
      yielded += 1
      yield item
      continue
    }
    await new Promise<void>(resolve => {
      wake = resolve
    })
  }
  await lanes
}
