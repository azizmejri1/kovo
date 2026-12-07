/**
 * Core of `scripts/oss-hunter-factory.mjs` (fresh-OSS cohort scans, Council 27 W0F, C27-E13 / C27-E14).
 *
 * Defensive QA only. Per cohort-manifest target (`src/server/runtime/lab/oss-target-catalog.ts`):
 *   1. `(repo, sha)` ledger dedupe (`${KOVO_STATE_DIR:-~/.config/kovo}/oss-factory-ledger.json`);
 *   2. coordinated-disclosure preflight (`SECURITY.md` or manifest-asserted GitHub PVR), else skipped;
 *   3. placement across `{local, kovo-worker-1..N}` through the existing `scripts/pool-scheduler.mjs` CLI;
 *   4. local onboarding (`oss-onboarder.ts`): networked Phase-A build, verified `--internal` zero-egress Phase-B
 *      runtime, per-run 256-bit out-of-root FS sentinels, generic persona plan; then the optional `--scan-cmd`
 *      against the loopback lab origin, the post-scan air-gap + sentinel checks, and a ledger entry.
 * Remote placements re-run the CLI on the worker via `pool-scheduler.mjs remote-exec` (`--node local --only ..`): the
 * manifest and its checkouts must exist at the same paths there. Local onboarding needs `KOVO_ALLOW_LOCAL_LAB=1`.
 *
 * Policy: local-only, zero auto-submit. There is no submit flag; results stay on this host for human triage.
 */
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { DockerRunner } from '../../src/server/lab-runner.ts'
import {
  LAB_FS_SENTINEL_FILE_ENV,
  writeLabFsSentinelDescriptor,
} from '../../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type {
  LabAirgapVerification,
  LabFsSentinelMount,
  LabTargetHandle,
  StartLabTargetParams,
} from '../../src/server/runtime/lab/lab-runner-types.ts'
import {
  checkLabFsSentinels,
  onboardOssTarget,
  planOssLabPhases,
  removeLabFsSentinel,
  verifyLabAirgap,
} from '../../src/server/runtime/lab/oss-onboarder.ts'
import {
  appendOssFactoryLedgerEntry,
  assertOssFactoryPolicy,
  defaultOssFactoryLedgerPath,
  loadOssCohortManifest,
  loadOssFactoryLedger,
  ossFactoryLedgerKey,
  planOssCohort,
  type OssFactoryLedgerEntry,
  type OssTargetPlan,
} from '../../src/server/runtime/lab/oss-target-catalog.ts'

const POOL_SCHEDULER = join(dirname(fileURLToPath(import.meta.url)), '..', 'pool-scheduler.mjs')
export const FACTORY_USAGE_EXIT = 2
const FAIL_EXIT = 1
/** Physical bound on one scan command (ms). */
const SCAN_TIMEOUT_MS = 2 * 60 * 60_000
/** Physical bound on captured scan stdout (bytes) used for the read-sentinel leak check. */
const SCAN_STDOUT_BYTES = 64 * 1024 * 1024
/** Physical bound on one pool-scheduler placement call (ms). */
const PLACEMENT_TIMEOUT_MS = 30_000

export const FACTORY_USAGE = `Usage:
  node scripts/oss-hunter-factory.mjs --cohort <manifest.json> [--dry-run] [--verify-airgap] [--json]
      [--ledger <path>] [--only <owner/name@sha>] [--node <name>] [--no-place] [--scan-cmd <cmd>]
  --scan-cmd placeholders: {origin} {runId}; the command also receives KOVO_LAB_ORIGIN / KOVO_LAB_RUN_ID.
Local-only, zero auto-submit: findings never leave this host.
Exit: 0 ok, 1 a target failed, 2 usage / manifest / policy error.`

export interface FactoryOptions {
  cohort: string
  dryRun: boolean
  verifyAirgap: boolean
  json: boolean
  place: boolean
  ledger?: string
  only?: string
  node?: string
  scanCmd?: string
}

/** The slice of `LabRunner` the live onboarding path drives (tests inject a fake-Docker `LabRunner`). */
export interface FactoryLabRunner {
  startLabTarget(params: StartLabTargetParams): Promise<LabTargetHandle>
  stopLabTarget(runId: string): Promise<void>
  readonly supervisor: { docker: DockerRunner }
}

export interface FactoryDeps {
  createLabRunner?: () => Promise<FactoryLabRunner>
}

async function defaultLabRunner(): Promise<FactoryLabRunner> {
  const { LabRunner } = await import('../../src/server/lab-runner.ts')
  return new LabRunner({ env: process.env })
}

type Placement =
  | { action: 'place'; node: string; source: string; leaseId?: string }
  | { action: 'wait'; reason: string; source: string }

interface TargetRow {
  repo: string
  sha: string
  decision: OssTargetPlan['decision']
  disclosure: OssTargetPlan['disclosure']
  placement?: Placement
  airgapPlan?: ReturnType<typeof planOssLabPhases>
  status?: OssFactoryLedgerEntry['status'] | 'deferred'
  runId?: string
  origin?: string
  airgap?: LabAirgapVerification
  postScanAirgap?: LabAirgapVerification
  scanExitCode?: number
  remoteExitCode?: number | null
  sentinels?: ReturnType<typeof checkLabFsSentinels>
  events?: Array<{ kind: string; detail: Record<string, unknown> }>
  error?: string
}

const VALUE_FLAGS: Readonly<Record<string, 'cohort' | 'ledger' | 'only' | 'node' | 'scanCmd'>> = {
  '--cohort': 'cohort',
  '--ledger': 'ledger',
  '--only': 'only',
  '--node': 'node',
  '--scan-cmd': 'scanCmd',
}

export function parseFactoryArgs(argv: readonly string[]): FactoryOptions {
  const opts: Partial<FactoryOptions> & Omit<FactoryOptions, 'cohort'> = {
    dryRun: false,
    verifyAirgap: false,
    json: false,
    place: true,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]
    const key = VALUE_FLAGS[flag]
    if (flag === '--dry-run') opts.dryRun = true
    else if (flag === '--verify-airgap') opts.verifyAirgap = true
    else if (flag === '--json') opts.json = true
    else if (flag === '--no-place') opts.place = false
    else if (key) {
      const value = argv[i + 1]
      if (value === undefined || value.startsWith('--')) throw new Error(`${flag} needs a value`)
      opts[key] = value
      i += 1
    } else if (/^--(?:auto-)?submit\b/.test(flag)) {
      throw new Error(`${flag} refused: the factory is local-only and never auto-submits`)
    } else throw new Error(`unknown argument ${flag}`)
  }
  if (!opts.cohort) throw new Error('--cohort <manifest.json> is required')
  assertOssFactoryPolicy({ localOnly: true, autoSubmit: false })
  return { ...opts, cohort: opts.cohort }
}

function placeTarget(opts: FactoryOptions): Placement {
  if (opts.node) return { action: 'place', node: opts.node, source: 'flag' }
  if (!opts.place) return { action: 'place', node: 'local', source: 'no-place' }
  const args = [POOL_SCHEDULER, 'pick', '--job', 'bench-scan', '--json']
  if (opts.dryRun) args.push('--dry-run', '--no-lease')
  const res = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: PLACEMENT_TIMEOUT_MS })
  const line = (res.stdout ?? '').trim().split('\n').filter(Boolean).at(-1)
  if (!line)
    return { action: 'wait', reason: `pool_scheduler_exit_${res.status}`, source: 'pool-scheduler' }
  const parsed = JSON.parse(line) as {
    action?: string
    node?: string
    reason?: string
    leaseId?: string
  }
  return parsed.action === 'place' && parsed.node
    ? {
        action: 'place',
        node: parsed.node,
        source: 'pool-scheduler',
        ...(parsed.leaseId ? { leaseId: parsed.leaseId } : {}),
      }
    : { action: 'wait', reason: parsed.reason ?? 'unknown', source: 'pool-scheduler' }
}

/**
 * Run the scan child. The lab's FS sentinels reach it as a host-only 0600 descriptor (`KOVO_LAB_FS_SENTINEL_FILE`,
 * never the secret itself) that the child adopts only when its primary origin is this lab's origin.
 */
function runScan(
  cmd: string,
  handle: LabTargetHandle,
  runId: string,
  sentinel: LabFsSentinelMount,
): { exitCode: number; stdout: string } {
  const rendered = cmd.replaceAll('{origin}', handle.origin).replaceAll('{runId}', runId)
  // Inside the 0700 sentinel host dir (only `read` + `write/` are bind-mounted), so it never enters a container.
  const descriptorPath = join(sentinel.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(descriptorPath, sentinel, handle.origin)
  try {
    const res = spawnSync('sh', ['-c', rendered], {
      encoding: 'utf8',
      timeout: SCAN_TIMEOUT_MS,
      maxBuffer: SCAN_STDOUT_BYTES,
      env: {
        ...process.env,
        KOVO_LAB_ORIGIN: handle.origin,
        KOVO_LAB_RUN_ID: runId,
        [LAB_FS_SENTINEL_FILE_ENV]: descriptorPath,
      },
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    return { exitCode: res.status ?? FAIL_EXIT, stdout: res.stdout ?? '' }
  } finally {
    rmSync(descriptorPath, { force: true })
  }
}

/** Live local path: onboard -> optional scan -> post-scan air-gap re-proof -> FS sentinel check -> stop + cleanup. */
async function scanLocal(
  plan: OssTargetPlan,
  opts: FactoryOptions,
  row: TargetRow,
  runner: FactoryLabRunner,
): Promise<void> {
  const runId = `oss-${plan.target.sha.slice(0, 12)}-${randomBytes(4).toString('hex')}`
  const events: NonNullable<TargetRow['events']> = []
  row.events = events
  const onboarded = await onboardOssTarget({
    target: plan.target,
    runId,
    runner,
    sentinelBaseDir: tmpdir(),
    emit: (kind, _message, detail) => events.push({ kind, detail }),
  })
  try {
    Object.assign(row, { runId, origin: onboarded.handle.origin, airgap: onboarded.handle.airgap })
    let stdout = ''
    if (opts.scanCmd) {
      const scan = runScan(opts.scanCmd, onboarded.handle, runId, onboarded.sentinel)
      stdout = scan.stdout
      row.scanExitCode = scan.exitCode
    }
    // Re-prove zero egress AFTER the scan: no container gained a network attachment while it ran.
    row.postScanAirgap = await verifyLabAirgap(
      (args, signal) => runner.supervisor.docker(args, signal),
      {
        networkName: onboarded.handle.networkName,
        containerNames: onboarded.handle.containerNames,
      },
    )
    row.sentinels = checkLabFsSentinels(onboarded.sentinel, stdout)
    const scanFailed = row.scanExitCode !== undefined && row.scanExitCode !== 0
    const sentinelTripped = row.sentinels.writeTripped || row.sentinels.readLeaked
    row.status =
      scanFailed || !row.postScanAirgap.ok || sentinelTripped
        ? 'failed'
        : opts.scanCmd
          ? 'scanned'
          : 'onboarded'
  } finally {
    await runner.stopLabTarget(runId)
    removeLabFsSentinel(onboarded.sentinel)
  }
}

function scanRemote(plan: OssTargetPlan, node: string, opts: FactoryOptions, row: TargetRow): void {
  const cmd = [
    'node scripts/oss-hunter-factory.mjs --node local --json',
    '--cohort',
    JSON.stringify(opts.cohort),
    '--only',
    JSON.stringify(`${plan.target.repo}@${plan.target.sha}`),
    ...(opts.verifyAirgap ? ['--verify-airgap'] : []),
    ...(opts.scanCmd ? ['--scan-cmd', JSON.stringify(opts.scanCmd)] : []),
  ].join(' ')
  const res = spawnSync(
    process.execPath,
    [
      POOL_SCHEDULER,
      'remote-exec',
      '--host',
      node,
      '--node-name',
      node,
      '--job-kind',
      'bench-scan',
      '--cmd',
      cmd,
      '--json',
    ],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
  )
  row.remoteExitCode = res.status
  row.status = res.status === 0 ? 'scanned' : 'failed'
}

export async function runFactory(
  opts: FactoryOptions,
  log: (line: string) => void = line => process.stdout.write(`${line}\n`),
  deps: FactoryDeps = {},
): Promise<number> {
  const manifest = loadOssCohortManifest(opts.cohort)
  const ledgerPath = resolve(opts.ledger ?? defaultOssFactoryLedgerPath(process.env.KOVO_STATE_DIR))
  const only = opts.only?.toLowerCase()
  const plans = planOssCohort(manifest, loadOssFactoryLedger(ledgerPath)).filter(
    p => !only || ossFactoryLedgerKey(p.target.repo, p.target.sha) === only,
  )
  const targets: TargetRow[] = []
  let failed = 0
  for (const plan of plans) {
    const row: TargetRow = {
      repo: plan.target.repo,
      sha: plan.target.sha,
      decision: plan.decision,
      disclosure: plan.disclosure,
    }
    targets.push(row)
    if (plan.decision !== 'scan') continue
    const placement = placeTarget(opts)
    row.placement = placement
    if (opts.dryRun) {
      // Every preflighted target gets its planned networked Phase-A build + `--internal` Phase-B network argv.
      const dryRunId = `oss-dry-run-${plan.target.sha.slice(0, 12)}`
      row.airgapPlan = planOssLabPhases({
        runId: dryRunId,
        networkName: `kovo-lab-${dryRunId}`,
        target: plan.target,
      })
      continue
    }
    if (placement.action !== 'place') {
      row.status = 'deferred'
      continue
    }
    try {
      if (placement.node === 'local')
        await scanLocal(plan, opts, row, await (deps.createLabRunner ?? defaultLabRunner)())
      else scanRemote(plan, placement.node, opts, row)
    } catch (err) {
      row.status = 'failed'
      row.error = err instanceof Error ? err.message.slice(0, 300) : 'unknown error'
    } finally {
      if (placement.leaseId) {
        spawnSync(process.execPath, [POOL_SCHEDULER, 'release', '--lease-id', placement.leaseId], {
          stdio: 'ignore',
        })
      }
    }
    const status = row.status === 'deferred' || row.status === undefined ? 'failed' : row.status
    if (status === 'failed') failed += 1
    appendOssFactoryLedgerEntry(ledgerPath, {
      repo: plan.target.repo,
      sha: plan.target.sha,
      cohort: manifest.cohort,
      status,
      at: new Date().toISOString(),
    })
  }
  const report = {
    cohort: manifest.cohort,
    dryRun: opts.dryRun,
    policy: { localOnly: true, autoSubmit: false },
    ledger: ledgerPath,
    targets,
  }
  if (opts.json) log(JSON.stringify(report, null, 2))
  else
    for (const t of targets) {
      log(`${t.repo}@${t.sha.slice(0, 12)} ${t.decision} ${t.status ?? t.placement?.action ?? ''}`)
      if (t.airgapPlan) {
        log(`  phase-a: docker ${t.airgapPlan.build.join(' ')}`)
        log(`  phase-b: docker ${t.airgapPlan.runtimeNetwork.join(' ')}`)
      }
    }
  return failed > 0 ? FAIL_EXIT : 0
}
