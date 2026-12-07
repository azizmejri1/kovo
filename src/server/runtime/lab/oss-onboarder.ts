/**
 * C27-E13 fresh-OSS onboarder: boots an upstream checkout as a 2-phase local lab and proves it is air-gapped.
 *
 *   Phase A (build)  — `docker build --network default` so a fresh upstream Dockerfile can pull base layers / packages.
 *   Phase B (scan)   — every container runs on the per-run `--internal` bridge; `verifyLabAirgap` re-reads the live
 *                      Docker state (network `Internal`, per-container network attachments) and fails closed.
 *
 * Also owns the per-run out-of-root FS sentinels (256-bit read secret + writable dir, never under `/app`), the
 * image-agnostic HTTP endpoint discovery that replaces the fixed `:8080` + `/health` assumption, and the post-scan
 * sentinel check. Events: `oss_factory.sentinel.mounted`, `oss_factory.target.onboarded` (counts / fingerprints only).
 */
import { createHash, randomBytes } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join, posix } from 'node:path'
import type { DockerRunner, LabConfig } from '../../lab-proxy.ts'
import { planLabPersonas, readLabProvisioning } from './lab-persona-provisioner.ts'
import { buildLabNetworkCreateArgs } from './lab-proxy-container-args.ts'
import type {
  LabAirgapVerification,
  LabBuildNetworkMode,
  LabFsSentinelHostView,
  LabFsSentinelMount,
  LabTargetHandle,
  StartLabTargetParams,
} from './lab-runner-types.ts'
import type { OssCatalogTarget } from './oss-target-catalog.ts'

/** Fallback container port: the synthetic `PORT` env every lab container receives. */
export const LAB_PORT_ENV_DEFAULT = 8080
/** Health paths probed when none is configured (any non-5xx answer is healthy). */
export const LAB_HEALTH_PATH_CANDIDATES: readonly string[] = ['/health', '/']
/** Physical bound on one endpoint probe slice inside the overall health deadline. */
const PROBE_SLICE_MS = 1_000
/** Fresh upstream builds pull layers / packages: wider physical bound than the 120s fixture default. */
const OSS_BUILD_TIMEOUT_MS = 15 * 60_000
const OSS_HEALTH_TIMEOUT_MS = 3 * 60_000
const SAFE_CONTAINER_PATH = /^\/[A-Za-z0-9._/-]{1,200}$/
const HEX_256 = /^[0-9a-f]{64}$/
/** Container app root every lab target is served from (FS sentinels must live outside it). */
const LAB_APP_ROOT = '/app'

export type LabEvent = (kind: string, message: string, detail: Record<string, unknown>) => void

export interface LabHttpEndpoint {
  readonly port: number
  readonly healthPath: string
  readonly attempts: number
}

// ---------------------------------------------------------------------------
// 2-phase argv
// ---------------------------------------------------------------------------

/** Phase-A image build argv: the ONE build argv builder (LabRunner launches and the factory dry-run plan share it). */
export function buildLabImageBuildArgs(input: {
  buildNetworkMode: LabBuildNetworkMode
  dockerfile: string
  imageName: string
  contextDir: string
}): string[] {
  return [
    'build',
    '--pull=false',
    '--network',
    input.buildNetworkMode,
    '-f',
    input.dockerfile,
    '-t',
    input.imageName,
    '--',
    input.contextDir,
  ]
}

/** Dry-run view of an onboarding: networked Phase-A build argv vs. the Phase-B `--internal` runtime network argv. */
export function planOssLabPhases(input: {
  runId: string
  networkName: string
  target: OssCatalogTarget
}): {
  build: string[]
  runtimeNetwork: string[]
} {
  return {
    build: buildLabImageBuildArgs({
      buildNetworkMode: 'default',
      dockerfile: input.target.dockerfile ?? 'Dockerfile',
      imageName: 'kovo-lab-img-<service>:local',
      contextDir: '<sanitized-checkout>',
    }),
    runtimeNetwork: buildLabNetworkCreateArgs(input.runId, input.networkName),
  }
}

// ---------------------------------------------------------------------------
// FS sentinels
// ---------------------------------------------------------------------------

/** Mint per-run out-of-root FS sentinels: `<hostDir>/read` (0444, 256-bit hex) + `<hostDir>/write/` (0777). */
export function mintLabFsSentinel(input: {
  baseDir: string
  random?: (bytes: number) => Buffer
}): LabFsSentinelMount {
  const random = input.random ?? randomBytes
  const readSecret = random(32).toString('hex')
  const tag = random(4).toString('hex')
  const hostDir = mkdtempSync(join(input.baseDir, 'kovo-lab-sentinel-'))
  chmodSync(hostDir, 0o700)
  writeFileSync(join(hostDir, 'read'), `${readSecret}\n`, { mode: 0o444 })
  mkdirSync(join(hostDir, 'write'))
  chmodSync(join(hostDir, 'write'), 0o777)
  return {
    readPath: `/var/lib/kovo-sentinel-${tag}/secret`,
    readSecret,
    writeDir: `/var/tmp/kovo-sentinel-${tag}`,
    hostDir,
  }
}

function assertOutOfRootPath(path: string, label: string): void {
  const normalized = posix.normalize(path)
  if (
    !SAFE_CONTAINER_PATH.test(path) ||
    normalized !== path ||
    path === '/' ||
    path.split('/').includes('..')
  ) {
    throw new Error(`Unsafe FS sentinel ${label} "${path}" rejected.`)
  }
  if (normalized === '/app' || normalized.startsWith('/app/')) {
    throw new Error(`FS sentinel ${label} must live outside the app root (/app).`)
  }
}

/**
 * Validate a sentinel spec: out-of-root `readPath`, 256-bit `readSecret`, `<hostDir>/read` file and, unless the spec is
 * read-only (sentinel planted into a pre-started container, no host-visible write dir), out-of-root `writeDir` plus
 * `<hostDir>/write/`. Returns the host paths backing the sentinels.
 */
export function validateLabFsSentinelSpec(spec: LabFsSentinelMount): {
  readHost: string
  writeHost: string
} {
  assertOutOfRootPath(spec.readPath, 'readPath')
  if (!HEX_256.test(spec.readSecret))
    throw new Error('FS sentinel readSecret must be 256-bit lowercase hex.')
  const readHost = join(spec.hostDir, 'read')
  const writeHost = join(spec.hostDir, 'write')
  if (!existsSync(readHost) || !statSync(readHost).isFile())
    throw new Error('FS sentinel host directory is incomplete (expected read file).')
  if (spec.readOnly === true) return { readHost, writeHost }
  assertOutOfRootPath(spec.writeDir, 'writeDir')
  if (!existsSync(writeHost) || !statSync(writeHost).isDirectory())
    throw new Error('FS sentinel host directory is incomplete (expected read file + write dir).')
  return { readHost, writeHost }
}

/** Validated bind-mount argv for the sentinels (read file readonly, write dir writable); read-only specs refused. */
export function buildLabFsSentinelMountArgs(spec: LabFsSentinelMount): string[] {
  if (spec.readOnly === true)
    throw new Error(
      'Read-only FS sentinels are planted into a running container, never bind-mounted.',
    )
  const { readHost, writeHost } = validateLabFsSentinelSpec(spec)
  for (const value of [readHost, writeHost]) {
    if (value.includes(',')) throw new Error('FS sentinel host path must not contain commas.')
  }
  return [
    '--mount',
    `type=bind,source=${readHost},target=${spec.readPath},readonly`,
    '--mount',
    `type=bind,source=${writeHost},target=${spec.writeDir}`,
  ]
}

/** Post-scan sentinel check: write dir entries prove an out-of-root write; the secret in evidence proves a read. */
export function checkLabFsSentinels(
  spec: LabFsSentinelMount,
  evidenceText = '',
): {
  writeTripped: boolean
  writeEntries: number
  readLeaked: boolean
} {
  const writeHost = join(spec.hostDir, 'write')
  const writeEntries = existsSync(writeHost) ? readdirSync(writeHost).length : 0
  return {
    writeTripped: writeEntries > 0,
    writeEntries,
    readLeaked: evidenceText.includes(spec.readSecret),
  }
}

/** Host view of minted sentinels for `ctx.prove.fileBoundary` (write-dir listing as name + content sha256). */
export function labFsSentinelHostView(spec: LabFsSentinelMount): LabFsSentinelHostView {
  const writeHost = join(spec.hostDir, 'write')
  return {
    readSecret: spec.readSecret,
    readPath: spec.readPath,
    writeDir: spec.writeDir,
    ...(spec.readOnly === true ? { readOnly: true } : {}),
    webRoot: LAB_APP_ROOT,
    snapshotWriteDir: () =>
      existsSync(writeHost)
        ? readdirSync(writeHost)
            .sort()
            .flatMap(name => {
              const full = join(writeHost, name)
              if (!statSync(full).isFile()) return [{ name, contentSha256: '' }]
              const contentSha256 = createHash('sha256').update(readFileSync(full)).digest('hex')
              return [{ name, contentSha256 }]
            })
        : [],
  }
}

export function removeLabFsSentinel(spec: LabFsSentinelMount): void {
  if (!spec.hostDir.includes('kovo-lab-sentinel-')) return
  rmSync(spec.hostDir, { recursive: true, force: true })
}

// ---------------------------------------------------------------------------
// Air-gap verification + endpoint discovery
// ---------------------------------------------------------------------------

/** Re-read live Docker state: the run network must be `--internal` and no container may sit on another network. */
export async function verifyLabAirgap(
  docker: DockerRunner,
  input: { networkName: string; containerNames: readonly string[]; signal?: AbortSignal },
): Promise<LabAirgapVerification> {
  const internalRaw = await docker(
    ['network', 'inspect', '-f', '{{.Internal}}', input.networkName],
    input.signal,
  )
  const internal = internalRaw.trim() === 'true'
  let strayNetworks = 0
  for (const name of input.containerNames) {
    const raw = (
      await docker(['inspect', '-f', '{{json .NetworkSettings.Networks}}', name], input.signal)
    ).trim()
    const parsed: unknown = raw ? JSON.parse(raw) : {}
    const networks = parsed && typeof parsed === 'object' ? Object.keys(parsed) : []
    strayNetworks += networks.filter(n => n !== input.networkName).length
    if (networks.length === 0) strayNetworks += 1
  }
  return {
    ok: internal && strayNetworks === 0,
    internal,
    containersChecked: input.containerNames.length,
    strayNetworks,
  }
}

/** TCP ports an image declares via `EXPOSE` (empty when the image declares none or inspect fails). */
export async function readImageExposedTcpPorts(
  docker: DockerRunner,
  image: string,
  signal?: AbortSignal,
): Promise<{ ports: number[]; inspectFailed: boolean }> {
  const raw = await docker(
    ['image', 'inspect', '-f', '{{json .Config.ExposedPorts}}', '--', image],
    signal,
  )
    .then(out => ({ out, failed: false }))
    .catch((err: unknown) => ({
      out: '',
      failed: true,
      error: err instanceof Error ? err.name : 'unknown',
    }))
  const text = raw.out.trim()
  if (!text || text === 'null') return { ports: [], inspectFailed: raw.failed }
  const parsed: unknown = JSON.parse(text)
  const ports =
    parsed && typeof parsed === 'object'
      ? Object.keys(parsed).flatMap(key => {
          const match = /^(\d{1,5})\/tcp$/.exec(key)
          return match ? [Number(match[1])] : []
        })
      : []
  return {
    ports: ports.filter(p => p >= 1 && p <= 65_535).sort((a, b) => a - b),
    inspectFailed: raw.failed,
  }
}

/**
 * Image-agnostic endpoint discovery through the lab proxy: retarget the proxy at each candidate port and probe each
 * candidate path until one answers below 5xx or the deadline expires (throws with the attempt count).
 */
export async function discoverLabHttpEndpoint(input: {
  ports: readonly number[]
  paths: readonly string[]
  retarget: (port: number) => void
  probe: (path: string, timeoutMs: number) => Promise<void>
  timeoutMs: number
  signal?: AbortSignal
}): Promise<LabHttpEndpoint> {
  const deadline = Date.now() + input.timeoutMs
  let attempts = 0
  let lastError = 'no probe ran'
  while (Date.now() < deadline) {
    for (const port of input.ports) {
      input.retarget(port)
      for (const healthPath of input.paths) {
        input.signal?.throwIfAborted()
        const remaining = deadline - Date.now()
        if (remaining <= 0) break
        attempts += 1
        const single = input.ports.length === 1 && input.paths.length === 1
        try {
          await input.probe(healthPath, single ? remaining : Math.min(PROBE_SLICE_MS, remaining))
          return { port, healthPath, attempts }
        } catch (err) {
          if (input.signal?.aborted) throw err
          lastError = err instanceof Error ? err.message : String(err)
        }
      }
    }
  }
  throw new Error(
    `Lab HTTP endpoint discovery exhausted ${attempts} probe(s) over ${input.ports.length} port(s) x ` +
      `${input.paths.length} path(s) (${lastError}).`,
  )
}

// ---------------------------------------------------------------------------
// Onboarding
// ---------------------------------------------------------------------------

export interface OssOnboardResult {
  readonly handle: LabTargetHandle
  readonly sentinel: LabFsSentinelMount
}

/** LabConfig for a catalog target (no target-specific knowledge: everything comes from the manifest). */
export function ossTargetLabConfig(target: OssCatalogTarget): LabConfig {
  return {
    enabled: true,
    ...(target.composeFile ? { dockerComposeFile: target.composeFile } : {}),
    ...(target.dockerfile ? { dockerfile: target.dockerfile } : {}),
    ...(target.internalPort ? { internalPort: target.internalPort } : {}),
    ...(target.healthPath ? { healthPath: target.healthPath } : {}),
    ...(target.seedCommand ? { seedCommand: target.seedCommand } : {}),
    buildTimeoutMs: OSS_BUILD_TIMEOUT_MS,
    healthTimeoutMs: OSS_HEALTH_TIMEOUT_MS,
  }
}

/**
 * Onboard one catalog target: networked Phase-A build, verified `--internal` Phase-B runtime, out-of-root FS
 * sentinels, and the generic persona plan (when the manifest names a seed hook). The caller stops the lab and
 * removes the sentinel (`removeLabFsSentinel`) when the scan finishes.
 */
export async function onboardOssTarget(input: {
  target: OssCatalogTarget
  runId: string
  runner: { startLabTarget(params: StartLabTargetParams): Promise<LabTargetHandle> }
  sentinelBaseDir: string
  emit: LabEvent
  signal?: AbortSignal
  random?: (bytes: number) => Buffer
}): Promise<OssOnboardResult> {
  const { target } = input
  const sentinel = mintLabFsSentinel({ baseDir: input.sentinelBaseDir, random: input.random })
  const personaPlan =
    target.seedCommand && target.personaRoles.length > 0
      ? planLabPersonas({
          tenants: target.tenants,
          roles: target.personaRoles,
          random: input.random,
        })
      : undefined
  let handle: LabTargetHandle
  try {
    handle = await input.runner.startLabTarget({
      runId: input.runId,
      environment: 'local-lab',
      repoDir: target.checkout,
      labConfig: ossTargetLabConfig(target),
      buildNetworkMode: 'default',
      runtimeInternalOnly: true,
      fsSentinelMount: sentinel,
      ...(personaPlan ? { personaPlan } : {}),
      ...(input.signal ? { signal: input.signal } : {}),
    })
  } catch (err) {
    removeLabFsSentinel(sentinel)
    throw err
  }
  input.emit('oss_factory.sentinel.mounted', 'Per-run out-of-root FS sentinels mounted', {
    readSentinelBits: sentinel.readSecret.length * 4,
    writeSentinel: true,
    readSecretFingerprint: createHash('sha256')
      .update(sentinel.readSecret)
      .digest('hex')
      .slice(0, 16),
  })
  const provisioning = readLabProvisioning(input.runId)
  input.emit('oss_factory.target.onboarded', 'Fresh OSS target onboarded into the air-gapped lab', {
    containers: handle.containerNames.length,
    buildNetworkMode: 'default',
    airgapVerified: handle.airgap?.ok === true,
    strayNetworks: handle.airgap?.strayNetworks ?? null,
    internalPort: handle.internalPort,
    healthPath: handle.healthPath,
    personas: provisioning?.personas ?? 0,
    planCoverage: provisioning?.planCoverage ?? 0,
    crossTenantPairs: provisioning?.crossTenantPairs ?? 0,
  })
  return { handle, sentinel }
}
