import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { COMPOSE_PARSER_LIMITS, synthesizeComposeEnv } from './compose-parse.ts'
import type { ParsedComposeDocument } from './compose-parse.ts'
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import type { Server as TcpServer } from 'node:net'
import { dirname, join } from 'node:path'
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
import type { DockerRunner, LabConfig, LabServiceSpec, LabWritableOverlay } from './lab-proxy.ts'
import { buildIastContainerWiring, provisionRunTelemetryDir } from './lab-telemetry.ts'
import { parseComposeInWorker } from './runtime/sandbox/untrusted-compute-pool.ts'
import { LabRunnerBase, assertLocalLabAllowed } from './runtime/lab/lab-runner-base.ts'
import { applyUnifiedDiffToDirectory, safeResolveUnderRoot, stageSanitizedRepo } from './runtime/lab/lab-runner-repo-sandbox.ts'
import { createLabNetworkOnSubnetSlot } from './runtime/lab/lab-proxy-container-args.ts'
import {
  forgetLabProvisioning,
  provisionLabPersonasAndCustody,
  seedCommandWithPersonaPlan,
} from './runtime/lab/lab-persona-provisioner.ts'
import {
  LAB_HEALTH_PATH_CANDIDATES,
  LAB_PORT_ENV_DEFAULT,
  buildLabFsSentinelMountArgs,
  buildLabImageBuildArgs,
  discoverLabHttpEndpoint,
  labFsSentinelHostView,
  readImageExposedTcpPorts,
  verifyLabAirgap,
} from './runtime/lab/oss-onboarder.ts'
import type { LabHttpEndpoint } from './runtime/lab/oss-onboarder.ts'
import type {
  LabAirgapVerification,
  LabBuildNetworkMode,
  LabFsSentinelHostView,
  LabFsSentinelMount,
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

  // Operator ceiling for real multi-service OSS stacks (JVM / worker pools), mirroring KOVO_LAB_MAX_MEMORY_LIMIT.
  const maxPidsRaw = Number(env.KOVO_LAB_MAX_PIDS_LIMIT)
  const maxPids = Number.isInteger(maxPidsRaw) && maxPidsRaw > 0 ? Math.max(32, Math.min(4096, maxPidsRaw)) : MAX_LAB_PIDS_LIMIT
  const rawPids = service.pidsLimit ?? labConfig.pidsLimit
  const pidsLimit = typeof rawPids === 'number' && Number.isFinite(rawPids) && rawPids > 0
    ? Math.max(32, Math.min(maxPids, Math.floor(rawPids)))
    : DEFAULT_LAB_PIDS_LIMIT

  return { memoryLimit, cpus, pidsLimit }
}

/** Run event on the lab store; lab callers may hand a container-registry-only store (`LabContainerStore`). */
function labRunEvent(
  storage: StartLabTargetParams['storage'],
  runId: string,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  if (typeof storage?.event === 'function') storage.event(runId, kind, message, detail)
}

/** Read + parse the Compose file; required `${VAR}`s with no value get `.env.example` values or synthesized secrets. */
async function parseLabCompose(
  params: StartLabTargetParams,
  labConfig: LabConfig,
  safeComposeEnv: Record<string, string | undefined>,
): Promise<ParsedComposeDocument | undefined> {
  const composeFile = labConfig.dockerComposeFile?.trim()
  if (!composeFile) return undefined
  const composePath = safeResolveUnderRoot(params.repoDir, composeFile)
  if (!existsSync(composePath)) {
    throw new Error(`Docker Compose file not found: ${labConfig.dockerComposeFile}`)
  }
  const composeYaml = readFileSync(composePath, 'utf8')
  const examplePath = safeResolveUnderRoot(params.repoDir, join(dirname(composeFile), '.env.example'))
  const envExample = existsSync(examplePath) && statSync(examplePath).size <= COMPOSE_PARSER_LIMITS.maxBytes
    ? readFileSync(examplePath, 'utf8')
    : undefined
  // Per-run 256-bit seed: synthesized secrets are fresh per run and deterministic within it.
  const synthesis = synthesizeComposeEnv({
    composeYaml,
    env: safeComposeEnv,
    ...(envExample !== undefined ? { envExample } : {}),
    seed: randomBytes(32).toString('hex'),
  })
  if (synthesis.fromExample.length + synthesis.synthesized.length > 0) {
    labRunEvent(params.storage, params.runId, 'lab.compose_env.synthesized', 'Synthesized missing compose env vars', {
      fromExample: synthesis.fromExample.length,
      synthesized: synthesis.synthesized.length,
    })
  }
  // Isolate untrusted compose YAML parsing inside bounded worker_threads pool (H-38).
  return parseComposeInWorker(composeYaml, { env: synthesis.env, signal: params.signal })
}

/**
 * Phase-B proof before seeding: (1) when asked, the live zero-egress check (fails closed); (2) image-agnostic endpoint
 * discovery — configured port/path win, otherwise the `PORT` env default + image `EXPOSE` ports x the path set.
 */
async function proveLabRuntime(
  docker: DockerRunner,
  params: StartLabTargetParams,
  input: {
    networkName: string
    containerNames: string[]
    proxyDir: string
    primary: LaunchedLabService
    origin: string
    portCandidate: number
    explicitPort: number | undefined
    explicitHealthPath: string | undefined
    healthTimeoutMs: number
  },
): Promise<{ airgap: LabAirgapVerification | undefined; endpoint: LabHttpEndpoint }> {
  const airgap = params.runtimeInternalOnly
    ? await verifyLabAirgap(docker, {
      networkName: input.networkName,
      containerNames: input.containerNames,
      signal: params.signal,
    })
    : undefined
  if (airgap && !airgap.ok) {
    throw new Error(
      `Lab scan runtime is not air-gapped (internal=${airgap.internal}, strayNetworks=${airgap.strayNetworks}).`,
    )
  }
  const exposed = input.explicitPort === undefined
    ? await readImageExposedTcpPorts(docker, input.primary.imageName, params.signal)
    : { ports: [], inspectFailed: false }
  const endpoint = await discoverLabHttpEndpoint({
    ports: [...new Set([input.portCandidate, ...exposed.ports])],
    paths: input.explicitHealthPath ? [input.explicitHealthPath] : LAB_HEALTH_PATH_CANDIDATES,
    retarget: port => writeLabProxyTarget(input.proxyDir, input.primary.containerName, port),
    probe: (path, timeoutMs) => waitForHealthCheck(input.origin, path, timeoutMs, params.signal),
    timeoutMs: input.healthTimeoutMs,
    signal: params.signal,
  })
  labRunEvent(params.storage, params.runId, 'lab.http_endpoint.discovered', 'Lab HTTP endpoint discovered', {
    attempts: endpoint.attempts,
    exposedPorts: exposed.ports.length,
    imageInspectFailed: exposed.inspectFailed,
    portFromConfig: input.explicitPort !== undefined,
    healthPathFromConfig: input.explicitHealthPath !== undefined,
    port: endpoint.port,
  })
  return { airgap, endpoint }
}

// ===========================================================================
// LabRunner lifecycle orchestrator (service launch + target start; shared state lives in LabRunnerBase)
// ===========================================================================

export class LabRunner extends LabRunnerBase {
  /** Per-run 2-phase launch profile (Phase-A build network + FS sentinels on every service); reused by patch rebuilds. */
  private readonly launchProfiles = new Map<string, { buildNetworkMode: LabBuildNetworkMode; fsSentinelMount?: LabFsSentinelMount }>()

  /** Host view of the run's out-of-root FS sentinels (`ctx.prove.fileBoundary`); undefined when none was minted. */
  fsSentinelFor(runId: string): LabFsSentinelHostView | undefined {
    const mount = this.launchProfiles.get(runId)?.fsSentinelMount
    return mount ? labFsSentinelHostView(mount) : undefined
  }
  /** Bind sentinels of a lab launched elsewhere (CLI boot id, scan-child hand-off) to `runId`; cleared on stop/stopAll. */
  adoptFsSentinel(runId: string, fsSentinelMount: LabFsSentinelMount): void {
    if (!this.launchProfiles.has(runId)) this.launchProfiles.set(runId, { buildNetworkMode: 'none', fsSentinelMount })
  }

  override async stopLabTarget(runId: string): Promise<void> {
    try {
      await super.stopLabTarget(runId)
    } finally {
      this.launchProfiles.delete(runId)
      forgetLabProvisioning(runId)
    }
  }

  override async stopAll(): Promise<void> {
    const runIds = [...this.launchProfiles.keys()]
    try {
      await super.stopAll()
    } finally {
      for (const runId of runIds) {
        this.launchProfiles.delete(runId)
        forgetLabProvisioning(runId)
      }
    }
  }

  protected async launchServiceContainer(params: LaunchLabServiceParams): Promise<LaunchedLabService> {
    const { runId, networkName, sanitizedRepoDir, service, labConfig, isPrimary, telemetryDir, storage, signal } = params
    const profile = this.launchProfiles.get(runId)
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
      // Phase A (build): package / base-layer pulls only when the run opted in; Phase B (run) is always `--internal`.
      const buildNetwork = profile?.buildNetworkMode ?? 'none'
      await this.docker(
        buildLabImageBuildArgs({ buildNetworkMode: buildNetwork, dockerfile: dockerfileFull, imageName, contextDir: sanitizedRepoDir }),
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

    if (profile?.fsSentinelMount) mountArgs.push(...buildLabFsSentinelMountArgs(profile.fsSentinelMount)) // on every service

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
    if (params.runtimeInternalOnly === false) {
      throw new Error('Lab scan runtime is always zero-egress (--internal); runtimeInternalOnly=false is refused.')
    }

    if (!existsSync(params.repoDir) || !statSync(params.repoDir).isDirectory()) {
      throw new Error(`Lab repository directory does not exist: ${params.repoDir}`)
    }

    const labConfig: LabConfig = params.labConfig ?? {}
    const containerUser = resolveLabContainerUser(this.env)

    // Strict pre-launch validation BEFORE touching Docker or creating any networks/containers!
    const safeComposeEnv = this.env !== process.env ? this.env : {}
    const composeDocument = await parseLabCompose(params, labConfig, safeComposeEnv)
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

    // The implicit single-service stack pre-fills `:8080` + `/health`; only real configuration counts as explicit.
    const implicitStack = !composeDocument && !labConfig.services?.length
    const explicitPort = implicitStack ? labConfig.internalPort : primaryService.internalPort ?? labConfig.internalPort
    const explicitHealthPath = implicitStack
      ? labConfig.healthPath
      : primaryService.healthPath ?? deriveHealthPathFromHealthcheck(primaryService.healthcheck) ?? labConfig.healthPath
    let internalPort = explicitPort ?? LAB_PORT_ENV_DEFAULT
    let healthPath = explicitHealthPath ?? LAB_HEALTH_PATH_CANDIDATES[0]
    const runSlug = params.runId.replace(/[^a-z0-9]/gi, '').slice(0, 8).toLowerCase() || 'run'
    const shortRand = createHash('sha256').update(`${params.runId}:${randomUUID()}`).digest('hex').slice(0, 8)
    const networkName = `kovo-lab-${runSlug}-${shortRand}`

    const staged = stageSanitizedRepo(realpathSync(params.repoDir), LAB_PATHS.repoPrefix)
    const sanitizedRepoDir = staged.dir
    labRunEvent(params.storage, params.runId, 'lab.sandbox_staged', 'Repo staged on disk-backed CoW scratch', staged.detail)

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
      this.launchProfiles.set(params.runId, {
        buildNetworkMode: params.buildNetworkMode ?? 'none',
        ...(params.fsSentinelMount ? { fsSentinelMount: params.fsSentinelMount } : {}),
      })
      const subnetSlot = await createLabNetworkOnSubnetSlot({
        docker: this.docker, runId: params.runId, networkName, signal: params.signal,
      })
      networkCreated = true
      labRunEvent(params.storage, params.runId, 'lab.network.subnet_allocated', `Lab bridge on ${subnetSlot.subnet}`, { ...subnetSlot })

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

      const { airgap, endpoint } = await proveLabRuntime(this.docker, params, {
        networkName,
        containerNames: [...containerNames, proxyContainerName],
        proxyDir,
        primary: primaryLaunched,
        origin,
        portCandidate: internalPort,
        explicitPort,
        explicitHealthPath,
        healthTimeoutMs: labConfig.healthTimeoutMs ?? 30_000,
      })
      internalPort = endpoint.port
      healthPath = endpoint.healthPath

      const seedCommand = labConfig.seedCommand?.trim() && params.personaPlan
        ? seedCommandWithPersonaPlan(labConfig.seedCommand, params.personaPlan)
        : labConfig.seedCommand
      const seededPersonas = await this.runSeedCommand({
        seedCommand,
        containerName: primaryLaunched.containerName,
        origin,
        storage: params.storage,
        projectId: params.projectId,
        signal: params.signal,
      })
      provisionLabPersonasAndCustody({
        runId: params.runId,
        seeded: seededPersonas,
        ...(params.personaPlan ? { plan: params.personaPlan } : {}),
        ...(params.fsSentinelMount ? { fsSentinel: params.fsSentinelMount } : {}),
        emit: (kind, message, detail) => labRunEvent(params.storage, params.runId, kind, message, detail),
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
        ...(airgap ? { airgap } : {}),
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
      this.launchProfiles.delete(params.runId)
      forgetLabProvisioning(params.runId)
      throw err
    } finally {
      this.supervisor.clearBooting(params.runId)
    }
  }
}

let sharedLabRunner: LabRunner | undefined

/** The shared LabRunner when one exists (never constructs one: non-lab runs stay side-effect free). */
export function peekSharedLabRunner(): LabRunner | undefined {
  return sharedLabRunner
}

/** Process-wide shared LabRunner backed by `getSharedContainerSupervisor()` (M-20). */
export function getSharedLabRunner(): LabRunner {
  if (!sharedLabRunner) {
    sharedLabRunner = new LabRunner({ supervisor: getSharedContainerSupervisor() })
  }
  return sharedLabRunner
}
