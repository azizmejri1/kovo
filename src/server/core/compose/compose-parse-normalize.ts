/** Compose service normalization (structural only; security decisions stay in `lab-runner.ts`). */
import { isPlainMapping } from './compose-parse-lines.ts'
import { validateOciImageReference } from './compose-parse-oci.ts'
import { ComposeParseError } from './compose-parse-types.ts'
import type {
  ComposeBuildSpec,
  ComposeHealthcheckSpec,
  ComposeServiceSource,
  ComposeVolumeSpec,
  NormalizedComposeService,
} from './compose-parse-types.ts'

// ---------------------------------------------------------------------------
// Compose normalization
// ---------------------------------------------------------------------------

export const TOP_LEVEL_KEYS = new Set(['version', 'name', 'services', 'networks', 'volumes'])
export const REJECTED_TOP_LEVEL_KEYS = new Set(['secrets', 'configs', 'include'])

const SERVICE_KEYS = new Set([
  'image',
  'build',
  'command',
  'entrypoint',
  'environment',
  'env_file',
  'expose',
  'ports',
  'depends_on',
  'volumes',
  'volumes_from',
  'healthcheck',
  'networks',
  'network_mode',
  'container_name',
  'hostname',
  'user',
  'working_dir',
  'restart',
  'labels',
  'cap_add',
  'cap_drop',
  'devices',
  'privileged',
  'read_only',
  'tmpfs',
  'pid',
  'ipc',
  'uts',
  'userns_mode',
  'security_opt',
  'sysctls',
  'extra_hosts',
  'shm_size',
  'stop_grace_period',
  'pids_limit',
  'mem_limit',
  'cpus',
  'platform',
  'tty',
  'stdin_open',
  'init',
  'logging',
  'deploy',
  'profiles',
  'secrets',
  'configs',
  'extends',
  'links',
  'ulimits',
  'oom_score_adj',
  'memswap_limit',
  'dns',
  'dns_search',
  'domainname',
  'mac_address',
])
const REJECTED_SERVICE_KEYS = new Set([
  'env_file',
  'volumes_from',
  'extends',
  'links',
  'tmpfs',
  'deploy',
  'profiles',
  'secrets',
  'configs',
])

export function ensureStringScalar(value: unknown, label: string): string {
  if (typeof value === 'string') return value.trim()
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  throw new ComposeParseError(`${label} must be a scalar`)
}

function normalizeStringOrArray(value: unknown, label: string): string | string[] {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (!trimmed) throw new ComposeParseError(`${label} must not be empty`)
    return trimmed
  }
  if (Array.isArray(value)) {
    const out = value.map((entry, index) => {
      if (typeof entry !== 'string' && typeof entry !== 'number') {
        throw new ComposeParseError(`${label}[${index}] must be a scalar`)
      }
      return String(entry)
    })
    if (out.length === 0) throw new ComposeParseError(`${label} must not be an empty list`)
    if (out.length > 64) throw new ComposeParseError(`${label} exceeds 64 entries`)
    return out
  }
  throw new ComposeParseError(`${label} must be a string or a list of strings`)
}

function normalizeEnvironment(value: unknown): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined
  const out: Record<string, string> = {}
  const assign = (key: unknown, val: unknown): void => {
    const name = ensureStringScalar(key, 'environment key')
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(name)) {
      throw new ComposeParseError(`invalid environment variable name "${name}"`)
    }
    if (val === null || val === undefined) return
    if (typeof val !== 'string' && typeof val !== 'number' && typeof val !== 'boolean') {
      throw new ComposeParseError(`environment variable "${name}" must be a scalar`)
    }
    if (Object.keys(out).length >= 64) throw new ComposeParseError('environment exceeds 64 entries')
    out[name] = String(val)
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      if (typeof entry !== 'string')
        throw new ComposeParseError('environment list entries must be strings')
      const eq = entry.indexOf('=')
      if (eq <= 0) {
        assign(entry, undefined)
      } else {
        assign(entry.slice(0, eq), entry.slice(eq + 1))
      }
    }
    return out
  }
  if (isPlainMapping(value)) {
    for (const [key, val] of Object.entries(value)) assign(key, val)
    return out
  }
  throw new ComposeParseError('environment must be a mapping or a list of KEY=VALUE strings')
}

function normalizeExpose(value: unknown): number[] {
  if (value === undefined) return []
  const list = Array.isArray(value) ? value : [value]
  const out: number[] = []
  for (const entry of list) {
    const text = ensureStringScalar(entry, 'expose entry').split('/')[0].trim()
    const port = Number(text)
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      throw new ComposeParseError(`invalid expose port "${text}"`)
    }
    out.push(port)
  }
  return [...new Set(out)]
}

function normalizePorts(value: unknown): string[] {
  if (value === undefined) return []
  const list = Array.isArray(value) ? value : [value]
  if (list.length > 32) throw new ComposeParseError('ports exceeds 32 entries')
  return list.map(entry => {
    if (isPlainMapping(entry)) {
      const target = entry.target
      if (target === undefined) throw new ComposeParseError('ports mapping requires "target"')
      return `${ensureStringScalar(entry.published ?? '', 'ports.published')}:${ensureStringScalar(target, 'ports.target')}`
    }
    return ensureStringScalar(entry, 'ports entry')
  })
}

function normalizeDependsOn(value: unknown): string[] {
  if (value === undefined || value === null) return []
  const names = Array.isArray(value)
    ? value.map(entry => ensureStringScalar(entry, 'depends_on entry'))
    : isPlainMapping(value)
      ? Object.keys(value)
      : [ensureStringScalar(value, 'depends_on')]
  for (const name of names) {
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) {
      throw new ComposeParseError(`invalid depends_on service name "${name}"`)
    }
  }
  return [...new Set(names)]
}

function normalizeVolumes(value: unknown): ComposeVolumeSpec[] {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) throw new ComposeParseError('volumes must be a list')
  if (value.length > 32) throw new ComposeParseError('volumes exceeds 32 entries')
  const out: ComposeVolumeSpec[] = []
  for (const entry of value) {
    if (typeof entry === 'string') {
      const parts = entry.split(':')
      const source = parts.length > 1 ? parts[0].trim() : undefined
      const target = parts.length > 1 ? parts[1].trim() : parts[0].trim()
      const readOnly = parts.slice(2).some(flag => flag.trim() === 'ro')
      const type: ComposeVolumeSpec['type'] =
        source === undefined
          ? 'volume'
          : source.startsWith('/') || source.startsWith('.') || source.startsWith('~')
            ? 'bind'
            : 'volume'
      out.push({
        type,
        ...(source ? { source } : {}),
        ...(target ? { target } : {}),
        readOnly,
        raw: entry,
      })
      continue
    }
    if (isPlainMapping(entry)) {
      const type = ensureStringScalar(
        entry.type ?? 'volume',
        'volumes.type',
      ) as ComposeVolumeSpec['type']
      if (type !== 'bind' && type !== 'volume' && type !== 'tmpfs') {
        throw new ComposeParseError(`unsupported volume type "${type}"`)
      }
      out.push({
        type,
        ...(entry.source !== undefined
          ? { source: ensureStringScalar(entry.source, 'volumes.source') }
          : {}),
        ...(entry.target !== undefined
          ? { target: ensureStringScalar(entry.target, 'volumes.target') }
          : {}),
        ...(entry.read_only === true ? { readOnly: true } : {}),
        raw: JSON.stringify(entry),
      })
      continue
    }
    throw new ComposeParseError('volumes entries must be strings or mappings')
  }
  return out
}

function parseDurationMs(value: unknown, label: string): number {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0)
      throw new ComposeParseError(`${label} must be positive`)
    return Math.round(value)
  }
  if (typeof value !== 'string') throw new ComposeParseError(`${label} must be a duration string`)
  const match = /^(\d+(?:\.\d+)?)(ms|s|m|h)$/.exec(value.trim())
  if (!match) throw new ComposeParseError(`${label} must be a duration like "10s" or "500ms"`)
  const amount = Number(match[1])
  const multiplier =
    match[2] === 'ms' ? 1 : match[2] === 's' ? 1_000 : match[2] === 'm' ? 60_000 : 3_600_000
  const ms = Math.round(amount * multiplier)
  if (!Number.isFinite(ms) || ms <= 0 || ms > 3_600_000)
    throw new ComposeParseError(`${label} is out of range`)
  return ms
}

function normalizeHealthcheck(value: unknown): ComposeHealthcheckSpec | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value === 'string') return { test: value }
  if (!isPlainMapping(value)) throw new ComposeParseError('healthcheck must be a mapping')
  const allowed = new Set(['test', 'interval', 'timeout', 'retries', 'start_period', 'disable'])
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new ComposeParseError(`unsupported healthcheck key "${key}"`)
  }
  const spec: ComposeHealthcheckSpec = {}
  if (value.test !== undefined) {
    spec.test = normalizeStringOrArray(value.test, 'healthcheck.test')
    if (Array.isArray(spec.test)) {
      if (spec.test.length > 16) throw new ComposeParseError('healthcheck.test exceeds 16 entries')
      if (spec.test.some(entry => entry.length > 1_024)) {
        throw new ComposeParseError('healthcheck.test entry exceeds 1024 characters')
      }
    } else if (spec.test.length > 4_096) {
      throw new ComposeParseError('healthcheck.test exceeds 4096 characters')
    }
  }
  if (value.interval !== undefined)
    spec.intervalMs = parseDurationMs(value.interval, 'healthcheck.interval')
  if (value.timeout !== undefined)
    spec.timeoutMs = parseDurationMs(value.timeout, 'healthcheck.timeout')
  if (value.start_period !== undefined)
    spec.startPeriodMs = parseDurationMs(value.start_period, 'healthcheck.start_period')
  if (value.retries !== undefined) {
    const retries = Number(value.retries)
    if (!Number.isInteger(retries) || retries < 0 || retries > 100) {
      throw new ComposeParseError('healthcheck.retries must be an integer between 0 and 100')
    }
    spec.retries = retries
  }
  if (value.disable !== undefined) {
    if (typeof value.disable !== 'boolean')
      throw new ComposeParseError('healthcheck.disable must be a boolean')
    spec.disabled = value.disable
  }
  return spec
}

function normalizeNetworks(value: unknown): { networks: string[]; aliases: string[] } {
  if (value === undefined || value === null) return { networks: [], aliases: [] }
  const namePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
  const aliasPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
  const networks: string[] = []
  const aliases: string[] = []

  const addAlias = (alias: unknown): void => {
    const text = ensureStringScalar(alias, 'network alias')
    if (!aliasPattern.test(text)) throw new ComposeParseError(`invalid network alias "${text}"`)
    if (aliases.length >= 8) throw new ComposeParseError('network aliases exceed 8 entries')
    if (!aliases.includes(text)) aliases.push(text)
  }

  if (Array.isArray(value)) {
    for (const entry of value) {
      const name = ensureStringScalar(entry, 'networks entry')
      if (!namePattern.test(name)) throw new ComposeParseError(`invalid network name "${name}"`)
      networks.push(name)
    }
    return { networks, aliases }
  }
  if (isPlainMapping(value)) {
    for (const [name, settings] of Object.entries(value)) {
      if (!namePattern.test(name)) throw new ComposeParseError(`invalid network name "${name}"`)
      networks.push(name)
      if (settings === null || settings === undefined) continue
      if (!isPlainMapping(settings))
        throw new ComposeParseError(`network "${name}" settings must be a mapping`)
      if (settings.aliases !== undefined) {
        const list = Array.isArray(settings.aliases) ? settings.aliases : [settings.aliases]
        for (const alias of list) addAlias(alias)
      }
    }
    return { networks, aliases }
  }
  throw new ComposeParseError('networks must be a list or a mapping')
}

function normalizeBuild(value: unknown): ComposeBuildSpec {
  if (typeof value === 'string') {
    const context = value.trim()
    if (!context) throw new ComposeParseError('build context must not be empty')
    return { context }
  }
  if (!isPlainMapping(value)) throw new ComposeParseError('build must be a string or a mapping')
  const allowed = new Set(['context', 'dockerfile', 'target', 'args'])
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new ComposeParseError(`unsupported build key "${key}"`)
  }
  const context =
    value.context === undefined ? '.' : ensureStringScalar(value.context, 'build.context')
  const spec: ComposeBuildSpec = { context }
  if (value.dockerfile !== undefined)
    spec.dockerfile = ensureStringScalar(value.dockerfile, 'build.dockerfile')
  if (value.target !== undefined) spec.target = ensureStringScalar(value.target, 'build.target')
  if (value.args !== undefined) {
    const args = normalizeEnvironment(value.args)
    if (args) spec.args = args
  }
  return spec
}

export function normalizeService(name: string, config: unknown): ComposeServiceSource {
  if (!isPlainMapping(config)) {
    throw new ComposeParseError(`service "${name}" must be a mapping`)
  }
  for (const key of Object.keys(config)) {
    if (key.startsWith('x-')) continue
    if (REJECTED_SERVICE_KEYS.has(key)) {
      throw new ComposeParseError(`unsupported compose service key "${key}" on service "${name}"`)
    }
    if (!SERVICE_KEYS.has(key)) {
      throw new ComposeParseError(`unsupported compose service key "${key}" on service "${name}"`)
    }
  }

  const normalized: NormalizedComposeService = {
    name,
    expose: [],
    ports: [],
    dependsOn: [],
    volumes: [],
    networks: [],
    networkAliases: [],
  }

  if (config.image !== undefined && config.image !== null) {
    if (typeof config.image !== 'string') {
      throw new ComposeParseError(`service "${name}" image must be a string`)
    }
    const imageCheck = validateOciImageReference(config.image)
    if (!imageCheck.ok) {
      throw new ComposeParseError(
        `service "${name}" has invalid image reference: ${imageCheck.reason}`,
      )
    }
    normalized.image = imageCheck.image
  }
  if (config.build !== undefined) normalized.build = normalizeBuild(config.build)
  if (config.command !== undefined)
    normalized.command = normalizeStringOrArray(config.command, `service "${name}" command`)
  if (config.entrypoint !== undefined) {
    normalized.entrypoint = normalizeStringOrArray(
      config.entrypoint,
      `service "${name}" entrypoint`,
    )
  }
  const environment = normalizeEnvironment(config.environment)
  if (environment) normalized.environment = environment
  normalized.expose = normalizeExpose(config.expose)
  normalized.ports = normalizePorts(config.ports)
  normalized.dependsOn = normalizeDependsOn(config.depends_on)
  normalized.volumes = normalizeVolumes(config.volumes)
  const healthcheck = normalizeHealthcheck(config.healthcheck)
  if (healthcheck) normalized.healthcheck = healthcheck
  const networkSettings = normalizeNetworks(config.networks)
  normalized.networks = networkSettings.networks
  normalized.networkAliases = networkSettings.aliases
  if (config.user !== undefined && config.user !== null) {
    normalized.user = ensureStringScalar(config.user, `service "${name}" user`)
  }
  if (config.working_dir !== undefined) {
    normalized.workingDir = ensureStringScalar(config.working_dir, `service "${name}" working_dir`)
  }
  if (config.restart !== undefined) {
    normalized.restart = ensureStringScalar(config.restart, `service "${name}" restart`)
  }

  return { name, config, normalized }
}
