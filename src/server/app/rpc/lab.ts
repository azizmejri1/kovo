/** RPC handlers for the per-run local LabRunner stack (`src/actions.ts` lab server functions). */
import { join } from 'node:path'
import { egressFetch } from '../../boundary/egress/gateway.ts'
import { assertLocalLabAllowed } from '../../lab-runner.ts'
import type { LabTargetHandle } from '../../lab-runner.ts'
import { resolvePrimaryLabRepoDir } from '../../worker-session-reader.ts'
import type { ActionContext } from '../action-context.ts'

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
  const handle = await execution().labRunner.startLabTarget({
    runId: run.id,
    environment: project.environment,
    repoDir,
    labConfig: project.labConfig,
    storage: db,
    projectId: project.id,
    ...(project.labConfig.iastEnabled
      ? { telemetryDir: join(db.directory, 'evidence', 'lab-telemetry') }
      : {}),
    signal: AbortSignal.timeout(120_000),
  })
  return { target: serializeLabTarget(handle) }
}

async function stopRunLab({ execution }: ActionContext, data: { runId: string }) {
  await execution().labRunner.stopLabTarget(data.runId)
  return { stopped: true }
}

async function checkRunLabHealth({ execution }: ActionContext, data: { runId: string }) {
  const handle = execution().labRunner.getTarget(data.runId)
  if (!handle) {
    return { running: false, healthy: false, message: 'Lab stack is not running.' }
  }
  try {
    const path = handle.healthPath.startsWith('/') ? handle.healthPath : '/' + handle.healthPath
    // Lab targets are host-bound loopback proxies (`http://127.0.0.1:<port>`): dial through the canonical
    // EgressGateway pinned to that loopback host only (RFC1918/ULA/metadata stay blocked, no redirects).
    const res = await egressFetch(`${handle.origin}${path}`, { method: 'GET', redirect: 'manual' }, {
      allowHttp: true,
      allowedLoopbackOnlyHosts: [new URL(handle.origin).hostname],
      followRedirects: false,
      timeoutMs: 3_000,
    })
    await res.body?.cancel().catch(() => undefined)
    return {
      running: true,
      healthy: res.status < 500,
      statusCode: res.status,
      origin: handle.origin,
      message: `HTTP ${res.status} at ${handle.origin}${path}`,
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
