/** RPC handlers for the per-run local LabRunner stack (`src/actions.ts` lab server functions). */
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { egressFetch, isLoopbackLiteral } from '../../boundary/egress/gateway.ts'
import { assertLocalLabAllowed } from '../../lab-runner.ts'
import type { LabFsSentinelMount } from '../../runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../../runtime/lab/oss-onboarder.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import type { LabTargetHandle } from '../../lab-runner.ts'
import { resolvePrimaryLabRepoDir } from '../../worker-session-reader.ts'
import type { ActionContext } from '../action-context.ts'

/** Out-of-root FS sentinels minted by product lab launches (`ctx.prove.fileBoundary`), keyed by run id. */
const ownedSentinelsByRun = new Map<string, LabFsSentinelMount>()

function releaseOwnedLabFsSentinel(runId: string): void {
  const mount = ownedSentinelsByRun.get(runId)
  ownedSentinelsByRun.delete(runId)
  if (mount) removeLabFsSentinel(mount)
}

// Product-launched lab sentinels never outlive their run (lab stop releases them earlier).
registerRunDisposer('lab:owned-fs-sentinel', releaseOwnedLabFsSentinel)

export function serializeLabTarget(handle: LabTargetHandle | undefined) {
  if (!handle) return null
  return {
    targetId: handle.targetId,
    runId: handle.runId,
    networkName: handle.networkName,
    containerName: handle.containerName,
    containerNames: handle.containerNames,
    origin: handle.origin,
    baseUrls: handle.baseUrls,
    hostPort: handle.hostPort,
    internalPort: handle.internalPort,
    healthPath: handle.healthPath,
    seededPersonas: handle.seededPersonas,
    startedAt: handle.startedAt,
  }
}

async function startRunLab({ store, execution }: ActionContext, data: { runId: string }) {
  const db = store()
  const run = db.run(data.runId)
  const project = db.project(run.projectId)
  assertLocalLabAllowed(project.environment)
  if (!project.labConfig?.enabled) {
    throw new Error('Enable local lab in Project settings before starting LabRunner.')
  }
  const repoDir = resolvePrimaryLabRepoDir(db.directory, project.id, project.labConfig.repo)
  // Per-run out-of-root FS sentinels (`ctx.prove.fileBoundary`), removed on lab stop or run cleanup.
  releaseOwnedLabFsSentinel(run.id) // a relaunch stops the previous stack first
  const fsSentinelMount = mintLabFsSentinel({ baseDir: tmpdir() })
  ownedSentinelsByRun.set(run.id, fsSentinelMount)
  try {
    const handle = await execution().labRunner.startLabTarget({
      runId: run.id,
      environment: project.environment,
      repoDir,
      labConfig: project.labConfig,
      storage: db,
      projectId: project.id,
      fsSentinelMount,
      ...(project.labConfig.iastEnabled
        ? { telemetryDir: join(db.directory, 'evidence', 'lab-telemetry') }
        : {}),
      signal: AbortSignal.timeout(120_000),
    })
    return { target: serializeLabTarget(handle) }
  } catch (err) {
    releaseOwnedLabFsSentinel(run.id)
    throw err
  }
}

async function stopRunLab({ execution }: ActionContext, data: { runId: string }) {
  try {
    await execution().labRunner.stopLabTarget(data.runId)
  } finally {
    releaseOwnedLabFsSentinel(data.runId)
  }
  return { stopped: true }
}

async function checkRunLabHealth({ execution }: ActionContext, data: { runId: string }) {
  const handle = execution().labRunner.getTarget(data.runId)
  if (!handle) {
    return { running: false, healthy: false, message: 'Lab stack is not running.' }
  }
  try {
    const originUrl = new URL(handle.origin)
    if (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') {
      throw new Error(`Lab health check refused unsupported scheme "${originUrl.protocol}".`)
    }
    if (originUrl.username || originUrl.password) {
      throw new Error('Lab health check refused embedded credentials in lab origin.')
    }
    if (!isLoopbackLiteral(originUrl.hostname)) {
      throw new Error(`Lab health check refused non-loopback origin host "${originUrl.hostname}".`)
    }
    const rawPath = handle.healthPath.trim()
    const path = rawPath.startsWith('/') ? rawPath : '/' + rawPath
    if (path.startsWith('//')) {
      throw new Error('Lab health check refused protocol-relative healthPath.')
    }
    const targetUrl = new URL(path, originUrl.origin)
    if (targetUrl.origin !== originUrl.origin || targetUrl.username || targetUrl.password) {
      throw new Error('Lab health check refused healthPath escaping the pinned loopback origin.')
    }
    // Lab targets are host-bound loopback proxies (`http://127.0.0.1:<port>`): dial through the canonical
    // EgressGateway pinned strictly to that loopback origin + host (public/RFC1918/ULA/metadata blocked, no redirects).
    const res = await egressFetch(targetUrl.href, { method: 'GET', redirect: 'manual' }, {
      allowedOrigins: [originUrl.origin],
      allowedLoopbackOnlyHosts: [originUrl.hostname],
      followRedirects: false,
      timeoutMs: 3_000,
    })
    await res.body?.cancel().catch(() => undefined)
    return {
      running: true,
      healthy: res.status < 500,
      statusCode: res.status,
      origin: handle.origin,
      message: `HTTP ${res.status} at ${targetUrl.href}`,
    }
  } catch (err) {
    return {
      running: true,
      healthy: false,
      origin: handle.origin,
      message: err instanceof Error ? err.message : 'Health check failed.',
    }
  }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const labRpc = Object.freeze({
  startRunLab,
  stopRunLab,
  checkRunLabHealth,
})
