import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, chownSync, mkdirSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { parseComposeDocument } from './compose-parse.ts'
import { MAX_SERVICE_COUNT } from './core/compose/compose-parse-limits.ts'
import type { ComposeHealthcheckSpec, ParsedComposeDocument } from './compose-parse.ts'
import { choosePrimaryService, validateComposeServiceSource } from './runtime/lab/lab-proxy-compose.ts'
import type { LabProxyRunArgsInput } from './runtime/lab/lab-proxy-relay.ts'
import {
  FORBIDDEN_COMPOSE_KEYS,
  LAB_CONTAINER_USER_ENV,
  LAB_LABELS,
  LAB_PROXY_DIR_PREFIX,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
  composeHealthcheckToSpec,
  validateEnvMap,
  validateVolumeSpec,
} from './runtime/lab/lab-proxy-spec.ts'
import type { LabConfig, LabServiceSpec } from './runtime/lab/lab-proxy-spec.ts'

// Backward-compatible facade: cohesive lab helpers live in `./runtime/lab/lab-proxy-*.ts`. Code that
// reads `process.env`, holds a baselined cap/slice, or dials raw `fetch` stays pinned here.
export {
  LAB_CONTAINER_USER_ENV,
  LAB_DB_VOLUMES_ENV,
  LAB_LABELS,
  LAB_PATHS,
  LAB_PROXY_IMAGE_ENV,
  LAB_STATE_DIR_ENV,
  SAFE_ENV_KEY,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  deriveHealthPathFromHealthcheck,
  validateEnvMap,
} from './runtime/lab/lab-proxy-spec.ts'
export type { DockerRunner, LabConfig, LabServiceHealthcheck, LabServiceSpec } from './runtime/lab/lab-proxy-spec.ts'
export { choosePrimaryService } from './runtime/lab/lab-proxy-compose.ts'
export {
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
  buildSyntheticEnvArgs,
  buildWritableDataOverlay,
  defaultLabDatabasePort,
  detectLabDatabaseKind,
  labDataVolumeName,
  normalizeImageRepository,
  rewriteSqliteDatabaseUrl,
} from './runtime/lab/lab-proxy-container-args.ts'
export type {
  LabContainerRunArgsInput,
  LabDatabaseKind,
  LabWritableOverlay,
  LabWritableOverlayInput,
} from './runtime/lab/lab-proxy-container-args.ts'
export {
  createLoopbackSocketForwarder,
  labProxySocketMode,
  resolveStartCommand,
  safeRemoveLabTempDir,
  validateLabRunId,
  waitForContainerPort,
  waitForLabProxySocket,
  writeLabProxyTarget,
} from './runtime/lab/lab-proxy-relay.ts'
export type { LabProxyRunArgsInput } from './runtime/lab/lab-proxy-relay.ts'

/** Lab containers per run share the Compose service cap (one registered limit, `compose-parse-limits.ts`). */
export const MAX_LAB_CONTAINERS = MAX_SERVICE_COUNT

/** Proxy container image: a known-good Node runtime that runs only the trusted relay script. */
export const LAB_PROXY_IMAGE_DEFAULT = 'node:24-bookworm-slim'

/** Dedicated unprivileged uid:gid (`nobody:nogroup`) that owns no Kovo host files. */
export const DEFAULT_UNPRIVILEGED_LAB_USER = '65534:65534'

/**
 * Choose the non-root user lab containers run as. Defaults to the invoking uid:gid so a bind
 * mounted, owner-only IAST telemetry dir or proxy handshake dir stays writable without world
 * permissions; when Kovo itself runs as root the container falls back to nobody:nogroup.
 */
export function resolveLabContainerUser(env: NodeJS.ProcessEnv = process.env): string {
  const override = env[LAB_CONTAINER_USER_ENV]?.trim()
  const candidate = override && override.length > 0
    ? override
    : (() => {
      const uid = typeof process.getuid === 'function' ? process.getuid() : undefined
      if (uid === undefined || uid === 0) return DEFAULT_UNPRIVILEGED_LAB_USER
      const gid = typeof process.getgid === 'function' ? process.getgid() : uid
      return `${uid}:${gid}`
    })()
  return assertValidNonRootNumericUser(candidate, LAB_CONTAINER_USER_ENV)
}

/**
 * Resolve the non-root user for untrusted lab service containers (compose / repo workloads).
 * Runs as the dedicated unprivileged `65534:65534` user (which owns no Kovo host files) by default;
 * falls back to `resolveLabContainerUser(env)` only when `KOVO_LAB_USER` is explicitly set by the
 * operator or when the container must write to a host-owned 0700 IAST telemetry mount.
 */
export function resolveLabServiceContainerUser(
  env: NodeJS.ProcessEnv = process.env,
  options: { needsHostWritableMount?: boolean } = {},
): string {
  const override = env[LAB_CONTAINER_USER_ENV]?.trim()
  if (override && override.length > 0) {
    return resolveLabContainerUser(env)
  }
  if (options.needsHostWritableMount) {
    return resolveLabContainerUser(env)
  }
  return DEFAULT_UNPRIVILEGED_LAB_USER
}

// ===========================================================================
// Compose & service spec validation
// ===========================================================================


export function validateRawServiceObject(raw: Record<string, unknown>, fallbackName?: string): LabServiceSpec {
  const name = String(raw.name ?? fallbackName ?? '').trim()
  if (!SAFE_SERVICE_NAME.test(name)) {
    throw new Error(`Invalid lab service name "${name}": must match ${SAFE_SERVICE_NAME.source}.`)
  }

  for (const key of Object.keys(raw)) {
    const lower = key.toLowerCase()
    if (FORBIDDEN_COMPOSE_KEYS.has(lower)) {
      const val = raw[key]
      const isEmptyList = Array.isArray(val) && val.length === 0
      const isFalseFlag = lower === 'privileged' && (val === false || val === 'false')
      if (!isEmptyList && !isFalseFlag) {
        throw new Error(`Forbidden unsafe compose directive "${key}" rejected on lab service "${name}".`)
      }
    }
    if (lower === 'volumes') {
      const vols = Array.isArray(raw[key]) ? raw[key] as unknown[] : (raw[key] ? [raw[key]] : [])
      for (const vol of vols) validateVolumeSpec(vol, name)
    }
  }

  const envObj = (raw.env ?? raw.environment) as Record<string, string> | undefined
  if (envObj && typeof envObj === 'object' && !Array.isArray(envObj)) {
    validateEnvMap(envObj, `service "${name}"`)
  }

  const internalPort = raw.internalPort !== undefined ? Number(raw.internalPort) : undefined
  if (internalPort !== undefined && (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65_535)) {
    throw new Error(`Invalid internalPort "${raw.internalPort}" on lab service "${name}".`)
  }

  const dockerfile = typeof raw.dockerfile === 'string' && raw.dockerfile.trim()
    ? raw.dockerfile.trim()
    : undefined
  if (dockerfile && (dockerfile.startsWith('/') || dockerfile.includes('..') || dockerfile.includes('\0'))) {
    throw new Error(`Unsafe dockerfile path "${dockerfile}" rejected on lab service "${name}".`)
  }

  const rawCommand = raw.command ?? raw.startCommand
  let command: string | string[] | undefined
  if (Array.isArray(rawCommand)) {
    command = rawCommand.map(v => String(v))
  } else if (typeof rawCommand === 'string' && rawCommand.trim()) {
    command = rawCommand.trim()
  }

  const rawEntrypoint = raw.entrypoint
  let entrypoint: string | string[] | undefined
  if (Array.isArray(rawEntrypoint)) {
    entrypoint = rawEntrypoint.map(v => String(v))
  } else if (typeof rawEntrypoint === 'string' && rawEntrypoint.trim()) {
    entrypoint = rawEntrypoint.trim()
  }

  const rawDeps = raw.dependsOn ?? raw.depends_on
  const dependsOn = Array.isArray(rawDeps)
    ? rawDeps.map(d => String(d).trim()).filter(Boolean)
    : undefined

  const rawAliases = raw.networkAliases
  const networkAliases = Array.isArray(rawAliases)
    ? rawAliases.map(alias => String(alias).trim()).filter(alias => SAFE_SERVICE_NAME.test(alias)).slice(0, 8)
    : undefined

  const rawHealthcheck = raw.healthcheck
  const healthcheck = rawHealthcheck && typeof rawHealthcheck === 'object' && !Array.isArray(rawHealthcheck)
    ? composeHealthcheckToSpec(rawHealthcheck as ComposeHealthcheckSpec)
    : undefined

  let image: string | undefined
  if (raw.image !== undefined && raw.image !== null) {
    if (typeof raw.image !== 'string') {
      throw new Error(`Unsafe lab service "${name}" image reference rejected: image reference must be a string.`)
    }
    if (raw.image.length > 0) {
      image = assertSafeLabImageReference(raw.image, `lab service "${name}"`)
    }
  }

  return {
    name,
    image,
    dockerfile,
    startCommand: typeof raw.startCommand === 'string' && raw.startCommand.trim() ? raw.startCommand.trim() : undefined,
    command,
    entrypoint,
    internalPort,
    healthPath: typeof raw.healthPath === 'string' && raw.healthPath.trim() ? raw.healthPath.trim() : undefined,
    healthcheck,
    env: envObj && typeof envObj === 'object' && !Array.isArray(envObj) ? { ...envObj } : undefined,
    memoryLimit: typeof raw.memoryLimit === 'string' && raw.memoryLimit.trim() ? raw.memoryLimit.trim() : undefined,
    cpus: typeof raw.cpus === 'string' && raw.cpus.trim() ? raw.cpus.trim() : undefined,
    pidsLimit: typeof raw.pidsLimit === 'number' && Number.isInteger(raw.pidsLimit) ? raw.pidsLimit : undefined,
    dependsOn,
    networkAliases,
  }
}

/**
 * Validate and sanitize an already-parsed Compose document (e.g. returned by `parseComposeInWorker`).
 * Never touches raw YAML or `process.env` on the main event loop.
 */
export function sanitizeParsedComposeDocument(document: ParsedComposeDocument): LabServiceSpec[] {
  if (document.services.length > MAX_LAB_CONTAINERS) {
    throw new Error(`Lab stack exceeds maximum limit of ${MAX_LAB_CONTAINERS} containers per run (got ${document.services.length}).`)
  }
  return document.services.map(validateComposeServiceSource)
}

/**
 * Parse and sanitize a Docker Compose document. Replaces the v5 indentation-regex parser with the
 * bounded YAML parser in `compose-parse.ts`; every security decision stays in this module.
 * Never defaults to or forwards host `process.env` into `${VAR}` interpolation.
 */
export function parseAndSanitizeComposeYaml(
  yamlText: string,
  options: { env?: Record<string, string | undefined>; maxServices?: number } = {},
): LabServiceSpec[] {
  const safeEnv = options.env && options.env !== process.env ? options.env : {}
  const document = parseComposeDocument(yamlText, {
    env: safeEnv,
    maxServices: options.maxServices ?? MAX_LAB_CONTAINERS,
  })
  return sanitizeParsedComposeDocument(document)
}

// ===========================================================================
// Loopback -> proxy-container relay script & proxy container argv
// ===========================================================================

/**
 * Trusted relay script executed by the proxy container. It has no user input: it binds a Unix
 * socket inside the bind-mounted proxy dir, re-reads the target file for every connection (so a
 * patch rebuild can retarget it without restarting the proxy), and pipes bytes to the service by
 * container DNS name on the internal network. No host TCP port is ever published.
 */
export const LAB_PROXY_SCRIPT = [
  "const net=require('net'),fs=require('fs')",
  "const dir='/kovo-proxy'",
  "const sock=dir+'/proxy.sock'",
  "const targetFile=dir+'/target'",
  "function target(){",
  "  try{",
  "    const raw=fs.readFileSync(targetFile,'utf8').trim()",
  "    const idx=raw.lastIndexOf(':')",
  "    if(idx>0){",
  "      const host=raw.slice(0,idx)",
  "      const port=Number(raw.slice(idx+1))",
  "      if(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(host)&&Number.isInteger(port)&&port>0&&port<65536)return{host,port}",
  "    }",
  "  }catch{}",
  "  return{host:process.env.KOVO_PROXY_TARGET_HOST||'127.0.0.1',port:Number(process.env.KOVO_PROXY_TARGET_PORT||'8080')}",
  "}",
  "try{fs.unlinkSync(sock)}catch{}",
  "net.createServer(client=>{",
  "  const {host,port}=target()",
  "  const upstream=net.connect({host,port})",
  "  const teardown=()=>{try{client.destroy()}catch{};try{upstream.destroy()}catch{}}",
  "  client.pipe(upstream)",
  "  upstream.pipe(client)",
  "  client.on('error',teardown)",
  "  upstream.on('error',teardown)",
  "  client.on('close',()=>{try{upstream.destroy()}catch{}})",
  "  upstream.on('close',()=>{try{client.destroy()}catch{}})",
  "  upstream.setTimeout(120000,teardown)",
  "  client.setTimeout(120000,teardown)",
  "}).listen(sock,()=>{",
  "  try{fs.chmodSync(sock,process.env.KOVO_PROXY_SOCKET_MODE==='666'?0o666:0o600)}catch{}",
  "  console.log('kovo-lab-proxy-ready')",
  "})",
].join('\n')

/**
 * Pure builder for the proxy container argv. The proxy is on the same `--internal` user-defined
 * network as the lab services (so it resolves them by container DNS), carries the run label for
 * reaping, runs non-root with all capabilities dropped, and publishes zero ports.
 */
export function buildLabProxyRunArgs(input: LabProxyRunArgsInput): string[] {
  const image = assertSafeLabImageReference(input.image ?? LAB_PROXY_IMAGE_DEFAULT, 'lab proxy')
  const containerUser = assertValidNonRootNumericUser(input.user, LAB_CONTAINER_USER_ENV)
  if (!SAFE_SERVICE_NAME.test(input.targetHost) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(input.targetHost)) {
    throw new Error(`Unsafe lab proxy target host "${input.targetHost}" rejected.`)
  }
  if (!Number.isInteger(input.targetPort) || input.targetPort < 1 || input.targetPort > 65_535) {
    throw new Error(`Unsafe lab proxy target port "${input.targetPort}" rejected.`)
  }
  if (!isAbsolute(input.proxyDir) || input.proxyDir.includes(',') || input.proxyDir.includes('\0')) {
    throw new Error('Lab proxy dir must be a clean absolute path.')
  }
  return [
    'run', '-d',
    '--pull=never',
    '--name', input.containerName,
    '--network', input.networkName,
    '--user', containerUser,
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,nodev,size=16m',
    '--memory', input.memoryLimit ?? '128m',
    '--memory-swap', input.memoryLimit ?? '128m',
    '--cpus', input.cpus ?? '0.5',
    '--pids-limit', String(input.pidsLimit ?? 64),
    '--label', `${LAB_LABELS.lab}=1`,
    '--label', `${LAB_LABELS.run}=${input.runId}`,
    '--label', `${LAB_LABELS.role}=proxy`,
    '--mount', `type=bind,source=${input.proxyDir},target=/kovo-proxy`,
    '-e', 'KOVO_PROXY_SOCKET_MODE=' + input.socketMode,
    '-e', 'KOVO_PROXY_TARGET_HOST=' + input.targetHost,
    '-e', 'KOVO_PROXY_TARGET_PORT=' + String(input.targetPort),
    '--',
    image,
    'node', '-e', LAB_PROXY_SCRIPT,
  ]
}

/** Create the owner-only proxy handshake dir (socket + target file live here). */
export function createLabProxyDir(
  runId: string,
  containerUser = resolveLabContainerUser(),
  baseDir = tmpdir(),
): string {
  mkdirSync(baseDir, { recursive: true, mode: 0o755 })
  const hostUid = typeof process.getuid === 'function' ? process.getuid() : undefined
  const containerUid = Number(containerUser.split(':')[0])
  if (hostUid !== undefined && hostUid !== 0 && containerUid !== hostUid) {
    throw new Error(
      `Lab proxy handshake dir must be writable by the lab container user (uid ${containerUid}); ` +
      `Kovo runs as uid ${hostUid}. Set ${LAB_CONTAINER_USER_ENV}=${hostUid}:${containerUser.split(':')[1]} ` +
      'or run Kovo as root.',
    )
  }
  const slug = runId.replace(/[^a-z0-9]/gi, '').slice(0, 12).toLowerCase() || 'run'
  const dir = mkdtempSync(join(baseDir, `${LAB_PROXY_DIR_PREFIX}${slug}-`))
  chmodSync(dir, 0o700)
  if (hostUid === 0) {
    const [uidRaw, gidRaw] = containerUser.split(':')
    try { chownSync(dir, Number(uidRaw), Number(gidRaw)) } catch { /* perms stay 0700 */ }
  }
  return dir
}

export async function waitForHealthCheck(
  origin: string,
  healthPath: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<void> {
  const path = healthPath.startsWith('/') ? healthPath : '/' + healthPath
  const url = `${origin}${path}`
  const deadline = Date.now() + timeoutMs
  let lastError = 'No response received'

  while (Date.now() < deadline) {
    signal?.throwIfAborted()
    try {
      const res = await fetch(url, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.any([
          AbortSignal.timeout(2_500),
          ...(signal ? [signal] : []),
        ]),
      })
      if (res.status < 500) {
        await res.body?.cancel().catch(() => undefined)
        return
      }
      lastError = `HTTP ${res.status}`
      await res.body?.cancel().catch(() => undefined)
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err)
    }
    await delay(250, undefined, { signal }).catch(() => undefined)
  }

  throw new Error(`Lab target health check timed out after ${timeoutMs}ms at ${url} (${lastError}).`)
}

export function parseSeededPersonasFromStdout(stdout: string): Array<{
  handle: string
  roleLabel: string
  authKind: 'cookie' | 'bearer' | 'header'
  headerName?: string
  secret: string
  canaryMarkers: string[]
}> {
  const lines = stdout.trim().split('\n').map(l => l.trim()).filter(Boolean)
  let parsed: unknown = null
  try {
    parsed = JSON.parse(stdout.trim())
  } catch {
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        parsed = JSON.parse(lines[i])
        break
      } catch {
        // Keep searching upward for JSON line
      }
    }
  }
  if (!parsed || typeof parsed !== 'object') return []
  const rawList = Array.isArray(parsed)
    ? parsed
    : (Array.isArray((parsed as Record<string, unknown>).personas) ? (parsed as Record<string, unknown>).personas as unknown[] : [])
  const out: Array<{
    handle: string
    roleLabel: string
    authKind: 'cookie' | 'bearer' | 'header'
    headerName?: string
    secret: string
    canaryMarkers: string[]
  }> = []
  for (const item of rawList) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    const handle = typeof rec.handle === 'string' ? rec.handle.trim() : ''
    const secret = typeof rec.secret === 'string' ? rec.secret.trim() : ''
    if (!handle || !/^[a-z0-9][a-z0-9_-]{0,47}$/.test(handle) || !secret) continue
    const authKind = rec.authKind === 'cookie' || rec.authKind === 'header' || rec.authKind === 'bearer'
      ? rec.authKind
      : 'bearer'
    const roleLabel = typeof rec.roleLabel === 'string' && rec.roleLabel.trim() ? rec.roleLabel.trim() : handle
    const headerName = typeof rec.headerName === 'string' && rec.headerName.trim() ? rec.headerName.trim() : undefined
    const canaryMarkers = Array.isArray(rec.canaryMarkers) ? rec.canaryMarkers.map(String).slice(0, 16) : []
    out.push({ handle, roleLabel, authKind, headerName, secret, canaryMarkers })
  }
  return out
}

export function resolveLabStackServices(params: {
  labConfig: LabConfig
  composeYaml?: string
  composeDocument?: ParsedComposeDocument
  env?: NodeJS.ProcessEnv
}): { services: LabServiceSpec[]; primaryService: LabServiceSpec; sidecarServices: LabServiceSpec[] } {
  const { labConfig, composeYaml, composeDocument, env } = params
  validateEnvMap(labConfig.env, 'labConfig.env')
  const validatedLabImage = labConfig.image !== undefined && labConfig.image !== ''
    ? assertSafeLabImageReference(labConfig.image, 'labConfig.image')
    : undefined

  const safeEnv = env && env !== process.env ? env : {}
  const composeServices = composeDocument !== undefined
    ? sanitizeParsedComposeDocument(composeDocument)
    : composeYaml !== undefined
      ? parseAndSanitizeComposeYaml(composeYaml, { env: safeEnv })
      : undefined

  let explicitServices: LabServiceSpec[] | undefined
  if (Array.isArray(labConfig.services) && labConfig.services.length > 0) {
    if (labConfig.services.length > MAX_LAB_CONTAINERS) {
      throw new Error(`Lab stack exceeds maximum limit of ${MAX_LAB_CONTAINERS} containers per run (got ${labConfig.services.length}).`)
    }
    explicitServices = labConfig.services.map(raw =>
      validateRawServiceObject(raw as unknown as Record<string, unknown>),
    )
  }

  const services: LabServiceSpec[] = explicitServices
    ?? composeServices
    ?? [{
      name: 'app',
      image: validatedLabImage,
      dockerfile: labConfig.dockerfile,
      startCommand: labConfig.startCommand,
      internalPort: labConfig.internalPort ?? 8080,
      healthPath: labConfig.healthPath ?? '/health',
      env: labConfig.env,
      memoryLimit: labConfig.memoryLimit,
      cpus: labConfig.cpus,
      pidsLimit: labConfig.pidsLimit,
    }]

  if (services.length > MAX_LAB_CONTAINERS) {
    throw new Error(`Lab stack exceeds maximum limit of ${MAX_LAB_CONTAINERS} containers per run (got ${services.length}).`)
  }

  const primaryService = choosePrimaryService(services, labConfig)
  const sidecarServices = services.filter(s => s !== primaryService)
  return { services, primaryService, sidecarServices }
}

function dockerHost(): string {
  const host = process.env.DOCKER_HOST || 'unix:///var/run/docker.sock'
  if (!/^unix:\/\/\/[^/?#\r\n][^?#\r\n]*$/.test(host)) {
    throw new Error('Kovo LabRunner requires a local Docker Unix socket.')
  }
  return host
}

function dockerEnv() {
  return {
    PATH: process.env.PATH,
    DOCKER_HOST: dockerHost(),
    XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR,
  }
}

export function runDocker(args: string[], signal?: AbortSignal): Promise<string> {
  signal?.throwIfAborted()
  return new Promise((resolvePromise, reject) => {
    const proc = spawn('docker', args, {
      signal,
      env: dockerEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const stdoutChunks: Buffer[] = []
    const stderrChunks: Buffer[] = []
    proc.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk))
    proc.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk))
    proc.once('error', err => reject(signal?.aborted ? signal.reason : err))
    proc.once('close', code => {
      if (code === 0) {
        resolvePromise(Buffer.concat(stdoutChunks).toString('utf8'))
      } else {
        const stderr = Buffer.concat(stderrChunks).toString('utf8').trim()
        reject(new Error(`Docker command failed (${args.slice(0, 3).join(' ')}): ${stderr || `exit ${code}`}`))
      }
    })
  })
}

export function spawnDockerSync(args: string[], timeoutMs = 5_000): string {
  try {
    const result = spawnSync('docker', args, {
      env: dockerEnv(),
      timeout: timeoutMs,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return typeof result.stdout === 'string' ? result.stdout : ''
  } catch {
    return ''
  }
}
