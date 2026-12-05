import type { ComposeServiceSource } from '../../compose-parse.ts'
import {
  FORBIDDEN_COMPOSE_KEYS,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  composeHealthcheckToSpec,
  deriveHealthPathFromHealthcheck,
  validateEnvMap,
} from './lab-proxy-spec.ts'
import type { LabConfig, LabServiceSpec } from './lab-proxy-spec.ts'

const COMPOSE_UNSUPPORTED_SERVICE_DIRECTIVES: ReadonlyMap<string, string> = new Map([
  ['env_file', 'env_file is not supported; pass environment values explicitly'],
  ['volumes_from', 'volumes_from is not supported'],
  ['extends', 'extends is not supported'],
  ['links', 'links is not supported'],
  ['tmpfs', 'tmpfs overlays are not supported; DB data dirs are provisioned automatically'],
  ['deploy', 'deploy is not supported; use memoryLimit/cpus/pidsLimit'],
  ['profiles', 'profiles are not supported'],
  ['secrets', 'secrets are not supported'],
  ['configs', 'configs are not supported'],
])

export function validateComposeServiceSource(source: ComposeServiceSource): LabServiceSpec {
  const { name, config, normalized } = source
  if (!SAFE_SERVICE_NAME.test(name)) {
    throw new Error(`Invalid lab service name "${name}": must match ${SAFE_SERVICE_NAME.source}.`)
  }

  // Reject every forbidden/unsupported directive explicitly: never let an unrecognised Compose
  // key silently become no-op semantics.
  for (const key of Object.keys(config)) {
    if (key.startsWith('x-')) continue
    const lower = key.toLowerCase()
    if (COMPOSE_UNSUPPORTED_SERVICE_DIRECTIVES.has(lower)) {
      throw new Error(
        `Unsupported compose service directive "${key}" rejected on lab service "${name}": ` +
          `${COMPOSE_UNSUPPORTED_SERVICE_DIRECTIVES.get(lower)}.`,
      )
    }
    if (FORBIDDEN_COMPOSE_KEYS.has(lower)) {
      const value = config[key]
      const isEmptyList = Array.isArray(value) && value.length === 0
      const isFalseFlag = lower === 'privileged' && (value === false || value === 'false')
      if (!isEmptyList && !isFalseFlag) {
        throw new Error(
          `Forbidden unsafe compose directive "${key}" rejected on lab service "${name}".`,
        )
      }
    }
  }

  if (normalized.ports.length > 0) {
    throw new Error(
      `Forbidden unsafe compose directive "ports" rejected on lab service "${name}": ` +
        'lab targets are reached through a loopback-only proxy and never publish host ports.',
    )
  }

  if (normalized.volumes.length > 0) {
    throw new Error(
      `Forbidden unsafe compose volume directive rejected on lab service "${name}": ` +
        'host bind mounts and pre-existing volumes are not supported; databases get a per-run writable overlay.',
    )
  }

  if (normalized.build) {
    const context = normalized.build.context
    if (context !== '.' && context !== './') {
      throw new Error(`Forbidden unsafe compose build context "${context}" on service "${name}".`)
    }
    if (normalized.build.args && Object.keys(normalized.build.args).length > 0) {
      throw new Error(`Unsupported compose build.args on service "${name}".`)
    }
    if (normalized.build.target !== undefined) {
      throw new Error(`Unsupported compose build.target on service "${name}".`)
    }
  }

  const dockerfile = normalized.build?.dockerfile
  if (
    dockerfile &&
    (dockerfile.startsWith('/') || dockerfile.includes('..') || dockerfile.includes('\0'))
  ) {
    throw new Error(`Unsafe dockerfile path "${dockerfile}" rejected on lab service "${name}".`)
  }

  if (normalized.user !== undefined) {
    const userValue = normalized.user.trim()
    const [uidPart = '', gidPart] = userValue.split(':')
    if (
      /^0+$/.test(uidPart) ||
      uidPart.toLowerCase() === 'root' ||
      (gidPart !== undefined && (/^0+$/.test(gidPart) || gidPart.toLowerCase() === 'root'))
    ) {
      throw new Error(
        `Forbidden root user "${userValue}" rejected on lab service "${name}"; lab containers must run as non-root.`,
      )
    }
  }

  let image: string | undefined
  if (normalized.image !== undefined) {
    image = assertSafeLabImageReference(normalized.image, `compose service "${name}"`)
  } else if (config.image !== undefined && config.image !== null) {
    image = assertSafeLabImageReference(config.image, `compose service "${name}"`)
  }

  const env = normalized.environment
  if (env) validateEnvMap(env, `service "${name}"`)

  const healthcheck = composeHealthcheckToSpec(normalized.healthcheck)
  const healthPath = deriveHealthPathFromHealthcheck(healthcheck)

  const internalPort = normalized.expose.length > 0 ? normalized.expose[0] : undefined
  if (
    internalPort !== undefined &&
    (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65_535)
  ) {
    throw new Error(`Invalid expose port "${internalPort}" on lab service "${name}".`)
  }

  const command = normalized.command
  const dependsOn = normalized.dependsOn.length > 0 ? normalized.dependsOn : undefined
  const networkAliases =
    normalized.networkAliases.length > 0 ? normalized.networkAliases : undefined

  return {
    name,
    image,
    dockerfile,
    command,
    entrypoint: normalized.entrypoint,
    internalPort,
    healthPath,
    healthcheck,
    env,
    dependsOn,
    networkAliases,
  }
}

export function choosePrimaryService(
  services: readonly LabServiceSpec[],
  labConfig: LabConfig,
): LabServiceSpec {
  return (
    services.find(s => s.name === 'app') ??
    services.find(s => s.name === 'web' || s.name === 'api') ??
    (labConfig.internalPort
      ? services.find(s => s.internalPort === labConfig.internalPort)
      : undefined) ??
    services[0]
  )
}
