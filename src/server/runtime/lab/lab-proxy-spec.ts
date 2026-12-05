import { validateOciImageReference } from '../../compose-parse.ts'
import type { ComposeHealthcheckSpec } from '../../compose-parse.ts'

export interface LabServiceHealthcheck {
  test?: string | string[]
  intervalMs?: number
  timeoutMs?: number
  retries?: number
  startPeriodMs?: number
  disabled?: boolean
}

export interface LabServiceSpec {
  name: string
  image?: string
  dockerfile?: string
  startCommand?: string
  command?: string | string[]
  entrypoint?: string | string[]
  internalPort?: number
  healthPath?: string
  healthcheck?: LabServiceHealthcheck
  env?: Record<string, string>
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
  dependsOn?: string[]
  networkAliases?: string[]
}

export interface LabConfig {
  enabled?: boolean
  repo?: string
  startCommand?: string
  dockerfile?: string
  dockerComposeFile?: string
  healthPath?: string
  internalPort?: number
  image?: string
  env?: Record<string, string>
  buildTimeoutMs?: number
  healthTimeoutMs?: number
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
  services?: LabServiceSpec[]
  seedCommand?: string
  iastEnabled?: boolean
  iastRuntime?: 'node' | 'python' | 'jvm' | 'generic'
}

export type DockerRunner = (args: string[], signal?: AbortSignal) => Promise<string>

export const SAFE_ENV_KEY = /^[A-Z_][A-Z0-9_]{0,63}$/
export const SAFE_SERVICE_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/
export const SAFE_LABEL_VALUE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/

/** Docker labels used to persist and reap every lab resource. */
export const LAB_LABELS = {
  lab: 'dev.kovo.lab',
  run: 'dev.kovo.run',
  service: 'dev.kovo.service',
  role: 'dev.kovo.role',
} as const

export const LAB_PROXY_IMAGE_ENV = 'KOVO_LAB_PROXY_IMAGE'
export const LAB_DB_VOLUMES_ENV = 'KOVO_LAB_DB_VOLUMES'
export const LAB_STATE_DIR_ENV = 'KOVO_LAB_STATE_DIR'
export const LAB_PROXY_TARGET_FILE = 'target'
export const LAB_PROXY_SOCKET_FILE = 'proxy.sock'
export const LAB_PROXY_DIR_PREFIX = 'kovo-lab-proxy-'
const LAB_REPO_DIR_PREFIX = 'kovo-lab-repo-'
const LAB_TELEMETRY_DIR_PREFIX = 'kovo-lab-telemetry-'

/** Scratch-directory prefixes; exported so recovery/cleanup policies are unit-testable. */
export const LAB_PATHS = {
  repoPrefix: LAB_REPO_DIR_PREFIX,
  proxyPrefix: LAB_PROXY_DIR_PREFIX,
  telemetryPrefix: LAB_TELEMETRY_DIR_PREFIX,
} as const

export const FORBIDDEN_ENV_KEYS = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'LD_DEBUG',
  'PATH',
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'PYTHONHOME',
  'PERL5OPT',
  'RUBYOPT',
  'BASH_ENV',
  'ENV',
  'IFS',
  'GCONV_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'HOSTALIASES',
  'OPENSSL_CONF',
])

export const FORBIDDEN_COMPOSE_KEYS = new Set([
  'privileged',
  'network_mode',
  'cap_add',
  'ports',
  'devices',
  'pid',
  'ipc',
  'uts',
  'userns_mode',
  'security_opt',
  'sysctls',
  'extra_hosts',
])

/** Operator override for the lab container uid:gid. Must be a non-root numeric user. */
export const LAB_CONTAINER_USER_ENV = 'KOVO_LAB_USER'

export function assertValidNonRootNumericUser(candidate: string, label: string): string {
  // Parse numerically: Docker accepts leading zeros (`00:00` is uid 0), so a textual check on the
  // first character is not enough. Reject any non-numeric form and any uid/gid that resolves to 0.
  const match = /^(\d{1,10}):(\d{1,10})$/.exec(candidate)
  if (!match) {
    throw new Error(`${label} must be numeric uid:gid.`)
  }
  const uid = Number(match[1])
  const gid = Number(match[2])
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid) || uid < 0 || gid < 0) {
    throw new Error(`${label} must be numeric uid:gid.`)
  }
  if (uid === 0 || gid === 0) {
    throw new Error(`Lab containers must run as a non-root user; ${label}=0:* or *:0 is rejected.`)
  }
  return `${uid}:${gid}`
}

/**
 * Validate a container image reference against the strict OCI `[registry/]repo[:tag][@digest]`
 * grammar before it enters any service spec or `docker run` / `docker build` argv.
 */
export function assertSafeLabImageReference(image: unknown, context = 'lab container'): string {
  const result = validateOciImageReference(image)
  if (!result.ok) {
    const preview =
      typeof image === 'string'
        ? image.replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 64)
        : String(image).slice(0, 64)
    throw new Error(`Unsafe ${context} image reference "${preview}" rejected: ${result.reason}.`)
  }
  return result.image
}

// ===========================================================================
// Compose & service spec validation
// ===========================================================================

export function validateEnvMap(env: Record<string, string> | undefined, context: string): void {
  if (!env) return
  for (const key of Object.keys(env)) {
    if (!SAFE_ENV_KEY.test(key)) {
      throw new Error(
        `Unsafe environment variable key "${key}" rejected in ${context}: must match ${SAFE_ENV_KEY.source}.`,
      )
    }
    if (FORBIDDEN_ENV_KEYS.has(key)) {
      throw new Error(`Forbidden unsafe environment variable key "${key}" rejected in ${context}.`)
    }
  }
}

export function validateVolumeSpec(raw: unknown, serviceName: string): void {
  const value =
    typeof raw === 'string'
      ? raw.trim()
      : raw && typeof raw === 'object' && 'source' in raw
        ? String((raw as Record<string, unknown>).source ?? '')
        : String(raw ?? '')
  if (!value) return
  const hostSide = value.includes(':') ? value.split(':')[0] : value
  const normalized = hostSide.trim()
  // Allow only clean paths strictly inside sanitized /repos; reject all other host bind mounts or traversals.
  if (
    normalized.includes('..') ||
    (normalized.startsWith('/') && !normalized.startsWith('/repos/') && normalized !== '/repos') ||
    normalized.startsWith('.') ||
    normalized.startsWith('~') ||
    normalized.includes('docker.sock')
  ) {
    throw new Error(
      `Forbidden unsafe volume bind mount "${value}" rejected on lab service "${serviceName}".`,
    )
  }
}

export function composeHealthcheckToSpec(
  healthcheck: ComposeHealthcheckSpec | undefined,
): LabServiceHealthcheck | undefined {
  if (!healthcheck) return undefined
  if (healthcheck.test === undefined) return undefined
  const spec: LabServiceHealthcheck = { test: healthcheck.test }
  if (healthcheck.intervalMs !== undefined) spec.intervalMs = healthcheck.intervalMs
  if (healthcheck.timeoutMs !== undefined) spec.timeoutMs = healthcheck.timeoutMs
  if (healthcheck.retries !== undefined) spec.retries = healthcheck.retries
  if (healthcheck.startPeriodMs !== undefined) spec.startPeriodMs = healthcheck.startPeriodMs
  if (healthcheck.disabled !== undefined) spec.disabled = healthcheck.disabled
  return spec
}

/**
 * Derive a readiness path from a Compose healthcheck command. Only a bounded http(s) URL is
 * considered; everything else returns undefined and the caller falls back to the configured
 * healthPath + TCP readiness probe.
 */
export function deriveHealthPathFromHealthcheck(
  healthcheck: LabServiceHealthcheck | undefined,
): string | undefined {
  if (!healthcheck || healthcheck.disabled) return undefined
  const test = healthcheck.test
  const parts = Array.isArray(test) ? test : typeof test === 'string' ? [test] : []
  for (const part of parts) {
    const match = /https?:\/\/[^\s/'"`]+(\/[^\s'"`]*)?/.exec(part)
    if (match) {
      const path = (match[1] ?? '/').split('?')[0]
      if (path.startsWith('/') && path.length <= 256) return path
    }
  }
  return undefined
}
