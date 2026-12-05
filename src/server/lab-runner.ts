import { createHash, randomUUID } from 'node:crypto'
import type { ParsedComposeDocument } from './compose-parse.ts'
import { existsSync, mkdtempSync, readFileSync, realpathSync, statSync } from 'node:fs'
import type { Server as TcpServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  ContainerSupervisor,
  LAB_OWNER_PID_LABEL,
  bindLabSignalHooks,
  getSharedContainerSupervisor,
  labRunRecordPath,
  labStateDir,
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
} from './runtime/sandbox/container-supervisor.ts'
import type {
  ContainerSupervisorOptions,
  LabContainerStatus,
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  LabRunRecord,
  LabSignalHookOptions,
  LabSignalHookTarget,
  PersistedLabContainerRef,
} from './runtime/sandbox/container-supervisor.ts'
import {
  LAB_DB_VOLUMES_ENV,
  LAB_LABELS,
  LAB_PATHS,
  LAB_PROXY_IMAGE_DEFAULT,
  LAB_PROXY_IMAGE_ENV,
  assertSafeLabImageReference,
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
  buildLabProxyRunArgs,
  buildWritableDataOverlay,
  createLabProxyDir,
  createLoopbackSocketForwarder,
  defaultLabDatabasePort,
  deriveHealthPathFromHealthcheck,
  detectLabDatabaseKind,
  labProxySocketMode,
  resolveLabContainerUser,
  resolveLabServiceContainerUser,
  resolveLabStackServices,
  resolveStartCommand,
  rewriteSqliteDatabaseUrl,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForContainerPort,
  waitForHealthCheck,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './lab-proxy.ts'
import type { LabConfig, LabServiceSpec, LabWritableOverlay } from './lab-proxy.ts'
import { buildIastContainerWiring, provisionRunTelemetryDir } from './lab-telemetry.ts'
import { parseComposeInWorker } from './runtime/sandbox/untrusted-compute-pool.ts'
import { LabRunnerBase, assertLocalLabAllowed } from './runtime/lab/lab-runner-base.ts'
import { applyUnifiedDiffToDirectory, copySanitizedRepo, safeResolveUnderRoot } from './runtime/lab/lab-runner-repo-sandbox.ts'
import type {
  LabTargetHandle,
  LaunchedLabService,
  LaunchLabServiceParams,
  StartLabTargetParams,
} from './runtime/lab/lab-runner-types.ts'

// Re-export ContainerSupervisor and extracted proxy, network, compose, overlay, and IAST telemetry modules.
export {
  ContainerSupervisor,
  LAB_OWNER_PID_LABEL,
  bindLabSignalHooks,
  getSharedContainerSupervisor,
  labRunRecordPath,
  labStateDir,
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
}
export type {
  ContainerSupervisorOptions,
  LabContainerStatus,
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  LabRunRecord,
  LabSignalHookOptions,
  LabSignalHookTarget,
  PersistedLabContainerRef,
}
export {
  LAB_CONTAINER_USER_ENV,
  LAB_DB_VOLUMES_ENV,
  LAB_LABELS,
  LAB_PATHS,
  LAB_PROXY_IMAGE_DEFAULT,
  LAB_PROXY_IMAGE_ENV,
  LAB_PROXY_SCRIPT,
  LAB_STATE_DIR_ENV,
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
  buildLabProxyRunArgs,
  buildWritableDataOverlay,
  createLabProxyDir,
  createLoopbackSocketForwarder,
  defaultLabDatabasePort,
  deriveHealthPathFromHealthcheck,
  detectLabDatabaseKind,
  labDataVolumeName,
  labProxySocketMode,
  normalizeImageRepository,
  parseAndSanitizeComposeYaml,
  resolveLabContainerUser,
  rewriteSqliteDatabaseUrl,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './lab-proxy.ts'
export type {
  DockerRunner,
  LabConfig,
  LabContainerRunArgsInput,
  LabDatabaseKind,
  LabProxyRunArgsInput,
  LabServiceHealthcheck,
  LabServiceSpec,
  LabWritableOverlay,
  LabWritableOverlayInput,
} from './lab-proxy.ts'
export {
  MAX_IAST_TELEMETRY_RUN_DIRS,
  MAX_IAST_TELEMETRY_TOTAL_BYTES,
  assertIastTelemetryDirWritable,
  buildIastTelemetryMountArgs,
  createPerRunIastTelemetryDir,
  ingestLabTelemetry,
  prepareIastTelemetryDir,
  pruneLabTelemetryDirs,
} from './lab-telemetry.ts'
export type { IngestLabTelemetryInput, IngestLabTelemetryResult } from './lab-telemetry.ts'
// Re-export the extracted lab-runner base, repo-sandbox, and type sub-modules (runtime/lab/lab-runner-*.ts).
export { applyUnifiedDiffToDirectory, assertLocalLabAllowed, safeResolveUnderRoot }
export type {
  LabRunnerOptions,
  LabTargetHandle,
  SeededPersonaSummary,
  StartLabTargetParams,
} from './runtime/lab/lab-runner-types.ts'

/** Default and bounded resource limits for local-lab target containers so 12 concurrent worker containers fit comfortably in host RAM. */
export const DEFAULT_LAB_MEMORY_LIMIT = '512m'
export const MAX_LAB_MEMORY_LIMIT_MB = 2048
export const DEFAULT_LAB_CPUS = '1.0'
export const MAX_LAB_CPUS = 4.0
export const DEFAULT_LAB_PIDS_LIMIT = 128
export const MAX_LAB_PIDS_LIMIT = 512

function parseDockerMemoryLimitMb(raw: string | undefined): number | null {
  if (!raw) return null
  const match = /^(\d+(?:\.\d+)?)\s*([kmg])?b?$/i.exec(raw.trim())
  if (!match) return null
  const amount = Number(match[1])
  if (!Number.isFinite(amount) || amount <= 0) return null
  const unit = (match[2] ?? 'm').toLowerCase()
  if (unit === 'g') return Math.round(amount * 1024)
  if (unit === 'k') return Math.max(1, Math.round(amount / 1024))
  return Math.round(amount)
}

/** Resolve bounded memory, CPU, and PIDs limits for a local-lab service container. */
export function resolveLabServiceResourceLimits(
  service: Pick<LabServiceSpec, 'memoryLimit' | 'cpus' | 'pidsLimit'>,
  labConfig: Pick<LabConfig, 'memoryLimit' | 'cpus' | 'pidsLimit'>,
  env: NodeJS.ProcessEnv = process.env,
): { memoryLimit: string; cpus: string; pidsLimit: number } {
  const maxMemMbRaw = parseDockerMemoryLimitMb(env.KOVO_LAB_MAX_MEMORY_LIMIT)
  const maxMemMb = maxMemMbRaw ? Math.max(128, Math.min(8192, maxMemMbRaw)) : MAX_LAB_MEMORY_LIMIT_MB
  const rawMemory = (service.memoryLimit ?? labConfig.memoryLimit ?? '').trim()
  const parsedMemMb = parseDockerMemoryLimitMb(rawMemory)
  const memoryLimit = parsedMemMb !== null
    ? `${Math.max(64, Math.min(maxMemMb, parsedMemMb))}m`
    : DEFAULT_LAB_MEMORY_LIMIT

  const rawCpus = Number((service.cpus ?? labConfig.cpus ?? '').trim())
  const cpus = Number.isFinite(rawCpus) && rawCpus > 0
    ? Math.max(0.25, Math.min(MAX_LAB_CPUS, rawCpus)).toFixed(2).replace(/\.00$/, '.0')
    : DEFAULT_LAB_CPUS

  const rawPids = service.pidsLimit ?? labConfig.pidsLimit
  const pidsLimit = typeof rawPids === 'number' && Number.isFinite(rawPids) && rawPids > 0
    ? Math.max(32, Math.min(MAX_LAB_PIDS_LIMIT, Math.floor(rawPids)))
    : DEFAULT_LAB_PIDS_LIMIT

  return { memoryLimit, cpus, pidsLimit }
}

// ===========================================================================
// LabRunner lifecycle orchestrator (service launch + target start; shared state lives in LabRunnerBase)
// ===========================================================================

export class LabRunner extends LabRunnerBase {
  protected async launchServiceContainer(params: LaunchLabServiceParams): Promise<LaunchedLabService> {
    const { runId, networkName, sanitizedRepoDir, service, labConfig, isPrimary, telemetryDir, storage, signal } = params
    const needsHostWritableMount = Boolean(isPrimary && telemetryDir && labConfig.iastEnabled)
    const containerUser = resolveLabServiceContainerUser(this.env, { needsHostWritableMount })
    const shortId = createHash('sha256').update(`${runId}:${service.name}:${randomUUID()}`).digest('hex').slice(0, 10)
    const safeSvc = service.name.replace(/[^a-z0-9_-]/g, '').slice(0, 20) || 'svc'
    const containerName = `kovo-lab-${safeSvc}-${shortId}`
    const { memoryLimit, cpus, pidsLimit } = resolveLabServiceResourceLimits(service, labConfig, this.env)

    let imageName: string
    let builtImage = false
    let cmd: string[] = []
    const mountArgs: string[] = []

    const dockerfileRel = service.dockerfile
      ?? (isPrimary
        ? (labConfig.dockerfile
          || (!service.image && !service.command && !service.startCommand && !labConfig.startCommand && !labConfig.image && existsSync(join(sanitizedRepoDir, 'Dockerfile'))
            ? 'Dockerfile'
            : undefined))
        : undefined)

    const rawCommand = service.command ?? service.startCommand ?? (isPrimary ? labConfig.startCommand : undefined)
    const rawEntrypoint = service.entrypoint
    let entrypointArg: string | undefined
    if (Array.isArray(rawEntrypoint) && rawEntrypoint.length > 0) {
      entrypointArg = rawEntrypoint[0]
    } else if (typeof rawEntrypoint === 'string' && rawEntrypoint.trim()) {
      entrypointArg = rawEntrypoint.trim()
    }

    if (dockerfileRel) {
      const dockerfileFull = safeResolveUnderRoot(sanitizedRepoDir, dockerfileRel)
      if (!existsSync(dockerfileFull)) {
        throw new Error(`Lab Dockerfile not found: ${dockerfileRel}`)
      }
      imageName = assertSafeLabImageReference(`kovo-lab-img-${safeSvc}-${shortId}:local`, `lab build "${service.name}"`)
      const buildSignal = AbortSignal.any([
        AbortSignal.timeout(labConfig.buildTimeoutMs ?? 120_000),
        ...(signal ? [signal] : []),
      ])
      await this.docker(
        ['build', '--pull=false', '--network', 'none', '-f', dockerfileFull, '-t', imageName, '--', sanitizedRepoDir],
        buildSignal,
      )
      builtImage = true
      if (Array.isArray(rawCommand)) {
        cmd = rawCommand
      } else if (typeof rawCommand === 'string' && rawCommand.trim()) {
        cmd = ['sh', '-c', rawCommand.trim()]
      }
    } else if (service.image || service.command || service.startCommand) {
      imageName = service.image || labConfig.image || 'node:24-bookworm-slim'
      if (Array.isArray(rawCommand)) {
        cmd = rawCommand
      } else if (typeof rawCommand === 'string' && rawCommand.trim()) {
        cmd = ['sh', '-c', rawCommand.trim()]
      } else if (isPrimary) {
        const resolved = resolveStartCommand(sanitizedRepoDir, { ...labConfig, image: imageName })
        imageName = resolved.image
        cmd = resolved.cmd
      }
      mountArgs.push('--mount', `type=bind,source=${sanitizedRepoDir},target=/app,readonly`, '--workdir', '/app')
    } else {
      const resolved = resolveStartCommand(sanitizedRepoDir, labConfig)
      imageName = resolved.image
      cmd = resolved.cmd
      mountArgs.push('--mount', `type=bind,source=${sanitizedRepoDir},target=/app,readonly`, '--workdir', '/app')
    }

    if (Array.isArray(rawEntrypoint) && rawEntrypoint.length > 1) {
      cmd = [...rawEntrypoint.slice(1), ...cmd]
    }

    const mergedEnv: Record<string, string> = { ...(isPrimary ? labConfig.env : undefined), ...(service.env ?? {}) }
    const dbKind = detectLabDatabaseKind({ image: imageName, command: cmd, env: mergedEnv })
    if (dbKind === 'sqlite' && mergedEnv.DATABASE_URL) {
      mergedEnv.DATABASE_URL = rewriteSqliteDatabaseUrl(mergedEnv.DATABASE_URL)
    }

    const extraInternalEnv: Record<string, string> = {}
    const volumes: string[] = []
    let overlay: LabWritableOverlay | null = null
    if (dbKind) {
      overlay = buildWritableDataOverlay({
        kind: dbKind,
        serviceName: service.name,
        runId,
        containerUser,
        backing: this.env[LAB_DB_VOLUMES_ENV] === '1' ? 'volume' : 'tmpfs',
      })
      mountArgs.push(...overlay.mountArgs)
      Object.assign(extraInternalEnv, overlay.env)
      if (overlay.volumeName) {
        await this.docker([
          'volume', 'create',
          '--label', `${LAB_LABELS.lab}=1`,
          '--label', `${LAB_LABELS.run}=${runId}`,
          '--label', `${LAB_LABELS.service}=${service.name}`,
          overlay.volumeName,
        ], signal)
        volumes.push(overlay.volumeName)
      }
    }

    if (isPrimary && telemetryDir) {
      const iastWiring = buildIastContainerWiring(telemetryDir, labConfig)
      mountArgs.push(...iastWiring.mountArgs)
      Object.assign(extraInternalEnv, iastWiring.extraEnv)
    }

    const dbDefaultPort = dbKind ? defaultLabDatabasePort(dbKind) : undefined
    const internalPort = service.internalPort
      ?? dbDefaultPort
      ?? (isPrimary ? (labConfig.internalPort ?? 8080) : 8080)

    imageName = assertSafeLabImageReference(imageName, `lab service "${service.name}"`)

    const runArgs = buildLabContainerRunArgs({
      containerName,
      networkName,
      runId,
      serviceName: service.name,
      imageName,
      cmd,
      internalPort,
      mountArgs,
      env: mergedEnv,
      extraEnv: extraInternalEnv,
      memoryLimit,
      cpus,
      pidsLimit,
      user: containerUser,
      readOnly: overlay ? overlay.readOnlyRootfs : true,
      writableTmpfs: overlay?.tmpfsArgs ?? [],
      networkAliases: service.networkAliases,
      extraLabels: this.supervisor.ownerExtraLabels(),
      ...(entrypointArg ? { entrypoint: entrypointArg } : {}),
    })

    try {
      await this.docker(runArgs, signal)
      this.supervisor.recordContainerRow(storage, runId, containerName, imageName, 'running')
      const containerId = (await this.docker(['inspect', '-f', '{{.Id}}', containerName], signal)).trim()
      const rawIp = (await this.docker(
        ['inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', containerName],
        signal,
      )).trim()
      if (!rawIp || !/^\d+\.\d+\.\d+\.\d+$/.test(rawIp)) {
        throw new Error(`Failed to resolve internal bridge IP for lab container ${containerName}.`)
      }
      if (!/^[a-f0-9]{12,64}$/.test(containerId)) {
        throw new Error(`Failed to resolve container id for lab container ${containerName}.`)
      }
      return { containerName, containerId, containerIp: rawIp, imageName, builtImage, volumes }
    } catch (err) {
      this.supervisor.markContainerOrphaned(storage, runId, containerName)
      await this.supervisor.removeContainerAndRow(storage, runId, containerName)
      await this.supervisor.cleanupDockerArtifacts({ volumes, images: builtImage ? [imageName] : [] })
      throw err
    }
  }

  async startLabTarget(params: StartLabTargetParams): Promise<LabTargetHandle> {
    assertLocalLabAllowed(params.environment)
    validateLabRunId(params.runId)
    params.signal?.throwIfAborted()

    if (!existsSync(params.repoDir) || !statSync(params.repoDir).isDirectory()) {
      throw new Error(`Lab repository directory does not exist: ${params.repoDir}`)
    }

    const labConfig: LabConfig = params.labConfig ?? {}
    const containerUser = resolveLabContainerUser(this.env)

    // Strict pre-launch validation BEFORE touching Docker or creating any networks/containers!
    const safeComposeEnv = this.env !== process.env ? this.env : {}
    let composeDocument: ParsedComposeDocument | undefined
    if (labConfig.dockerComposeFile?.trim()) {
      const composePath = safeResolveUnderRoot(params.repoDir, labConfig.dockerComposeFile.trim())
      if (!existsSync(composePath)) {
        throw new Error(`Docker Compose file not found: ${labConfig.dockerComposeFile}`)
      }
      const composeYaml = readFileSync(composePath, 'utf8')
      // Isolate untrusted compose YAML parsing inside bounded worker_threads pool (H-38).
      composeDocument = await parseComposeInWorker(composeYaml, { env: safeComposeEnv, signal: params.signal })
    }
    const { primaryService, sidecarServices } = resolveLabStackServices({
      labConfig,
      composeDocument,
      env: safeComposeEnv,
    })

    if (this.supervisor.hasActiveRun(params.runId)) {
      await this.stopLabTarget(params.runId)
    }

    // Guard against concurrent recoverAll() reaping containers while this run is mid-boot (H4).
    this.supervisor.markBooting(params.runId)

    const internalPort = primaryService.internalPort ?? labConfig.internalPort ?? 8080
    const healthPath = primaryService.healthPath
      ?? deriveHealthPathFromHealthcheck(primaryService.healthcheck)
      ?? labConfig.healthPath
      ?? '/health'
    const runSlug = params.runId.replace(/[^a-z0-9]/gi, '').slice(0, 8).toLowerCase() || 'run'
    const shortRand = createHash('sha256').update(`${params.runId}:${randomUUID()}`).digest('hex').slice(0, 8)
    const networkName = `kovo-lab-${runSlug}-${shortRand}`

    const sanitizedRepoDir = mkdtempSync(join(tmpdir(), LAB_PATHS.repoPrefix))
    const repoReal = realpathSync(params.repoDir)
    copySanitizedRepo(repoReal, sanitizedRepoDir, repoReal)

    const { telemetryDir, ownsTelemetryDir, ephemeralTelemetryDir } = provisionRunTelemetryDir({
      iastEnabled: labConfig.iastEnabled,
      baseTelemetryDir: params.telemetryDir,
      runId: params.runId,
      containerUser,
    })

    const proxyDir = createLabProxyDir(params.runId, containerUser)
    const proxyContainerName = `kovo-lab-proxy-${shortRand}`
    const socketMode = labProxySocketMode(containerUser)

    let networkCreated = false
    let proxyStarted = false
    const containerNames: string[] = []
    const containerIds: string[] = []
    const builtImages: string[] = []
    const volumes: string[] = []
    let forwarder: TcpServer | undefined

    try {
      await this.docker(buildLabNetworkCreateArgs(params.runId, networkName), params.signal)
      networkCreated = true

      const baseUrls: Record<string, string> = {}

      for (const sidecar of sidecarServices) {
        const launched = await this.launchServiceContainer({
          runId: params.runId,
          networkName,
          sanitizedRepoDir,
          service: sidecar,
          labConfig,
          isPrimary: false,
          storage: params.storage,
          signal: params.signal,
        })
        containerNames.push(launched.containerName)
        containerIds.push(launched.containerId)
        volumes.push(...launched.volumes)
        if (launched.builtImage) builtImages.push(launched.imageName)
        const sidecarKind = detectLabDatabaseKind({ image: sidecar.image, command: sidecar.command, env: sidecar.env })
        const sidecarPort = sidecar.internalPort ?? defaultLabDatabasePort(sidecarKind ?? 'sqlite')
        if (sidecarPort) {
          if (!sidecarKind) baseUrls[sidecar.name] = `http://${sidecar.name}:${sidecarPort}`
          await waitForContainerPort(this.docker, launched.containerName, sidecarPort, {
            kind: sidecarKind,
            timeoutMs: 8_000,
            signal: params.signal,
          })
        }
      }

      const primaryLaunched = await this.launchServiceContainer({
        runId: params.runId,
        networkName,
        sanitizedRepoDir,
        service: primaryService,
        labConfig,
        isPrimary: true,
        telemetryDir,
        storage: params.storage,
        signal: params.signal,
      })
      containerNames.push(primaryLaunched.containerName)
      containerIds.push(primaryLaunched.containerId)
      volumes.push(...primaryLaunched.volumes)
      if (primaryLaunched.builtImage) builtImages.push(primaryLaunched.imageName)

      writeLabProxyTarget(proxyDir, primaryLaunched.containerName, internalPort)
      const rawProxyImage = this.env[LAB_PROXY_IMAGE_ENV]
      const proxyImage = assertSafeLabImageReference(
        rawProxyImage !== undefined && rawProxyImage !== '' ? rawProxyImage : LAB_PROXY_IMAGE_DEFAULT,
        'lab proxy',
      )
      await this.docker(buildLabProxyRunArgs({
        containerName: proxyContainerName,
        networkName,
        runId: params.runId,
        proxyDir,
        image: proxyImage,
        user: containerUser,
        targetHost: primaryLaunched.containerName,
        targetPort: internalPort,
        socketMode,
      }), params.signal)
      proxyStarted = true
      this.supervisor.recordContainerRow(params.storage, params.runId, proxyContainerName, proxyImage, 'running')
      let socketPath: string
      try {
        socketPath = await waitForLabProxySocket(proxyDir, 15_000, params.signal)
      } catch (err) {
        const status = await this.docker(
          ['inspect', '-f', '{{.State.Status}} exit={{.State.ExitCode}}', proxyContainerName],
          AbortSignal.timeout(5_000),
        ).catch(() => 'unavailable')
        throw new Error(`${err instanceof Error ? err.message : String(err)} (proxy container: ${status.trim()}).`)
      }
      const proxy = await createLoopbackSocketForwarder(socketPath)
      forwarder = proxy.server

      const origin = `http://127.0.0.1:${proxy.port}`
      baseUrls[primaryService.name] = origin
      baseUrls.primary = origin

      await waitForHealthCheck(origin, healthPath, labConfig.healthTimeoutMs ?? 30_000, params.signal)

      const seededPersonas = await this.runSeedCommand({
        seedCommand: labConfig.seedCommand,
        containerName: primaryLaunched.containerName,
        origin,
        storage: params.storage,
        projectId: params.projectId,
        signal: params.signal,
      })

      const handle: LabTargetHandle = {
        targetId: `${params.runId}:${primaryLaunched.containerName}`,
        runId: params.runId,
        networkName,
        containerName: primaryLaunched.containerName,
        containerNames: [...containerNames],
        containerIp: primaryLaunched.containerIp,
        imageName: primaryLaunched.imageName,
        origin,
        baseUrls,
        hostPort: proxy.port,
        internalPort,
        healthPath,
        sanitizedRepoDir,
        seededPersonas,
        ...(telemetryDir ? { telemetryDir } : {}),
        startedAt: Date.now(),
        stop: () => this.stopLabTarget(params.runId),
      }

      this.supervisor.registerActiveRun(params.runId, {
        handle,
        labConfig,
        primaryService,
        builtImages,
        containerNames,
        containerIds,
        volumes,
        forwarder: proxy.server,
        proxyContainerName,
        proxyDir,
        ownsTelemetryDir,
        ...(params.storage ? { storage: params.storage } : {}),
      })

      return handle
    } catch (err) {
      if (forwarder) {
        await new Promise<void>(res => forwarder!.close(() => res())).catch(() => undefined)
      }
      if (proxyStarted) {
        this.supervisor.markContainerOrphaned(params.storage, params.runId, proxyContainerName)
        await this.supervisor.removeContainerAndRow(params.storage, params.runId, proxyContainerName)
      }
      await Promise.all(containerNames.map(async cname => {
        this.supervisor.markContainerOrphaned(params.storage, params.runId, cname)
        await this.supervisor.removeContainerAndRow(params.storage, params.runId, cname)
      }))
      await this.supervisor.sweepOrphanContainersForRun(params.runId)
      await this.supervisor.cleanupDockerArtifacts({
        volumes,
        images: builtImages,
        networkName: networkCreated ? networkName : undefined,
      })
      safeRemoveLabTempDir(sanitizedRepoDir, [LAB_PATHS.repoPrefix])
      safeRemoveLabTempDir(proxyDir, [LAB_PATHS.proxyPrefix])
      if (ephemeralTelemetryDir && telemetryDir) safeRemoveLabTempDir(telemetryDir)
      removeLabRunRecord(this.stateDir, params.runId)
      throw err
    } finally {
      this.supervisor.clearBooting(params.runId)
    }
  }
}

let sharedLabRunner: LabRunner | undefined

/** Process-wide shared LabRunner backed by `getSharedContainerSupervisor()` (M-20). */
export function getSharedLabRunner(): LabRunner {
  if (!sharedLabRunner) {
    sharedLabRunner = new LabRunner({ supervisor: getSharedContainerSupervisor() })
  }
  return sharedLabRunner
}
