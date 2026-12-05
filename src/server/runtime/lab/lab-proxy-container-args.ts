import { createHash, randomUUID } from 'node:crypto'
import {
  FORBIDDEN_ENV_KEYS,
  LAB_CONTAINER_USER_ENV,
  LAB_LABELS,
  SAFE_ENV_KEY,
  SAFE_LABEL_VALUE,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'

// ===========================================================================
// Writable database overlays & container run argv
// ===========================================================================

export type LabDatabaseKind = 'postgres' | 'mysql' | 'mariadb' | 'redis' | 'mongo' | 'sqlite'

const DB_DEFAULT_PORTS: Record<Exclude<LabDatabaseKind, 'sqlite'>, number> = {
  postgres: 5432,
  mysql: 3306,
  mariadb: 3306,
  redis: 6379,
  mongo: 27017,
}

/** Strip registry, tag and digest from an image reference so `docker.io/library/postgres:16` -> `postgres`. */
export function normalizeImageRepository(image: string | undefined): string | undefined {
  if (!image) return undefined
  const withoutDigest = image.split('@')[0]
  const lastSegment = withoutDigest.slice(withoutDigest.lastIndexOf('/') + 1)
  const repo = lastSegment.split(':')[0].trim().toLowerCase()
  return repo || undefined
}

/**
 * Detect a database service from its image/command/env. Detection only decides where a writable
 * data dir is mounted; it never relaxes isolation (cap-drop ALL / no-new-privileges stay on).
 */
export function detectLabDatabaseKind(input: {
  image?: string
  command?: string | string[]
  env?: Record<string, string | undefined>
}): LabDatabaseKind | null {
  const repo = normalizeImageRepository(input.image)
  if (repo) {
    if (repo === 'postgres' || repo === 'postgresql') return 'postgres'
    if (repo === 'mysql') return 'mysql'
    if (repo === 'mariadb') return 'mariadb'
    if (repo === 'redis') return 'redis'
    if (repo === 'mongo' || repo === 'mongodb') return 'mongo'
    if (repo.includes('sqlite')) return 'sqlite'
  }
  const commandText = Array.isArray(input.command) ? input.command.join(' ') : (input.command ?? '')
  const envText = Object.entries(input.env ?? {})
    .map(([key, value]) => `${key}=${value ?? ''}`)
    .join(' ')
  const haystack = `${commandText} ${envText}`.toLowerCase()
  if (/\bpostgres(?:ql)?\b|\bpostmaster\b/.test(haystack)) return 'postgres'
  if (/\bmariadbd?\b/.test(haystack)) return 'mariadb'
  if (/\bmysqld\b/.test(haystack)) return 'mysql'
  if (/\bredis-server\b/.test(haystack)) return 'redis'
  if (/\bmongod\b/.test(haystack)) return 'mongo'
  if (/\bsqlite3?\b|sqlite:|\.(?:db|sqlite|sqlite3)\b/.test(haystack)) return 'sqlite'
  return null
}

/** Default container port for a detected database (used for readiness probes and base URLs). */
export function defaultLabDatabasePort(kind: LabDatabaseKind): number | undefined {
  return kind === 'sqlite' ? undefined : DB_DEFAULT_PORTS[kind]
}

export function labDataVolumeName(runId: string, serviceName: string, nonce?: string): string {
  const runSlug =
    runId
      .replace(/[^a-z0-9]/gi, '')
      .slice(0, 12)
      .toLowerCase() || 'run'
  const svcSlug =
    serviceName
      .replace(/[^a-z0-9]/gi, '')
      .slice(0, 20)
      .toLowerCase() || 'svc'
  const suffix = (
    nonce ?? createHash('sha256').update(`${runId}:${serviceName}:${randomUUID()}`).digest('hex')
  ).slice(0, 8)
  return `kovo-lab-vol-${runSlug}-${svcSlug}-${suffix}`
}

export interface LabWritableOverlayInput {
  kind: LabDatabaseKind
  serviceName: string
  runId: string
  containerUser: string
  /** `tmpfs` (default) keeps DB state ephemeral; `volume` uses a labelled per-run named volume. */
  backing?: 'tmpfs' | 'volume'
  nonce?: string
  sizeMb?: number
}

export interface LabWritableOverlay {
  kind: LabDatabaseKind
  dataDir: string
  readOnlyRootfs: boolean
  tmpfsArgs: string[]
  mountArgs: string[]
  env: Record<string, string>
  volumeName?: string
}

function tmpfsSpec(
  target: string,
  options: { uid: number; gid: number; mode: number; sizeMb: number },
): string {
  return `${target}:rw,nosuid,nodev,size=${options.sizeMb}m,uid=${options.uid},gid=${options.gid},mode=0${options.mode.toString(8)}`
}

/**
 * Plan the writable data-dir overlay for a database service.
 */
export function buildWritableDataOverlay(input: LabWritableOverlayInput): LabWritableOverlay {
  const [uidRaw, gidRaw] = input.containerUser.split(':')
  const uid = Number(uidRaw)
  const gid = Number(gidRaw)
  if (!Number.isInteger(uid) || !Number.isInteger(gid) || uid <= 0 || gid <= 0) {
    throw new Error(
      `${LAB_CONTAINER_USER_ENV} must resolve to a non-root numeric uid:gid for writable overlays.`,
    )
  }
  const backing = input.backing ?? 'tmpfs'
  const sizeMb = input.sizeMb ?? 256
  const dataTmpfs = tmpfsSpec('<data>', { uid, gid, mode: 0o700, sizeMb })
  const socketTmpfs = (target: string, mode: number): string =>
    tmpfsSpec(target, { uid, gid, mode, sizeMb: 16 })

  const plan = (
    dataDir: string,
    extraTmpfs: string[],
    env: Record<string, string> = {},
  ): LabWritableOverlay => {
    const overlay: LabWritableOverlay = {
      kind: input.kind,
      dataDir,
      // DB init writes outside the data dir on some images; the data dir is still uid-scoped.
      readOnlyRootfs: false,
      tmpfsArgs: [],
      mountArgs: [],
      env,
    }
    if (backing === 'volume') {
      overlay.volumeName = labDataVolumeName(input.runId, input.serviceName, input.nonce)
      overlay.mountArgs.push(
        '--mount',
        `type=volume,source=${overlay.volumeName},target=${dataDir}`,
      )
    } else {
      overlay.tmpfsArgs.push(dataTmpfs.replace('<data>', dataDir))
    }
    overlay.tmpfsArgs.push(...extraTmpfs)
    return overlay
  }

  switch (input.kind) {
    case 'postgres': {
      const dataDir = '/var/lib/postgresql/data'
      return plan(dataDir, [socketTmpfs('/var/run/postgresql', 0o775)], { PGDATA: dataDir })
    }
    case 'mysql':
      return plan('/var/lib/mysql', [socketTmpfs('/var/run/mysqld', 0o775)])
    case 'mariadb':
      return plan('/var/lib/mysql', [socketTmpfs('/run/mysqld', 0o775)])
    case 'redis':
      return plan('/data', [])
    case 'mongo':
      return plan('/data/db', [socketTmpfs('/data/configdb', 0o700)])
    case 'sqlite':
      // SQLite runs inside the app container: keep the app rootfs read-only but give the DB file a
      // writable per-run data dir, and point DATABASE_URL at it when the URL names a repo file.
      return {
        ...plan('/app/data', [socketTmpfs('/data', 0o700)], { KOVO_LAB_DATA_DIR: '/app/data' }),
        readOnlyRootfs: true,
      }
  }
}

/** Rewrite a repo-relative sqlite URL to the writable per-run data dir. Bounded, no host paths. */
export function rewriteSqliteDatabaseUrl(value: string): string {
  const match =
    /^sqlite:(?:\/\/)?(?:file:)?(?:\.\/)?\/?(?:[A-Za-z0-9._-]+\/)?([A-Za-z0-9._-]{1,128}\.(?:db|sqlite|sqlite3))$/i.exec(
      value.trim(),
    )
  if (!match) return value
  return `sqlite:/app/data/${match[1]}`
}

export function buildSyntheticEnvArgs(
  internalPort: number,
  env: Record<string, string> | undefined,
  extraInternalEnv: Record<string, string> = {},
): string[] {
  const synthetic: Record<string, string> = {
    PORT: String(internalPort),
    HOST: '0.0.0.0',
    NODE_ENV: 'test',
    KOVO_LAB: '1',
  }
  for (const [k, v] of Object.entries(env ?? {})) {
    if (!SAFE_ENV_KEY.test(k) || FORBIDDEN_ENV_KEYS.has(k)) {
      throw new Error(`Forbidden unsafe environment variable key "${k}" rejected.`)
    }
    synthetic[k] = String(v).slice(0, 1024)
  }
  for (const [k, v] of Object.entries(extraInternalEnv)) {
    synthetic[k] = v
  }
  const args: string[] = []
  for (const [k, v] of Object.entries(synthetic)) {
    args.push('-e', `${k}=${v}`)
  }
  return args
}

export interface LabContainerRunArgsInput {
  containerName: string
  networkName: string
  runId: string
  serviceName: string
  imageName: string
  cmd: string[]
  internalPort: number
  mountArgs: string[]
  env: Record<string, string>
  extraEnv: Record<string, string>
  memoryLimit: string
  cpus: string
  pidsLimit: number
  user: string
  /** Defaults to true. Only database images that initialise outside their data dir opt out. */
  readOnly?: boolean
  /** Extra `--tmpfs <spec>` mounts (writable DB overlays). */
  writableTmpfs?: string[]
  /** Extra network aliases (Compose `networks.<name>.aliases`). */
  networkAliases?: string[]
  /** Docker `--entrypoint` override (Compose `entrypoint`). */
  entrypoint?: string
  /** Additional non-security labels (role markers). */
  extraLabels?: Record<string, string>
}

/** Pure builder for the `docker run` argv; exported so security invariants are unit-testable. */
export function buildLabContainerRunArgs(input: LabContainerRunArgsInput): string[] {
  const imageName = assertSafeLabImageReference(
    input.imageName,
    `lab container "${input.serviceName}"`,
  )
  const containerUser = assertValidNonRootNumericUser(input.user, LAB_CONTAINER_USER_ENV)
  const aliases = [...new Set([input.serviceName, ...(input.networkAliases ?? [])])].filter(alias =>
    SAFE_SERVICE_NAME.test(alias),
  )
  const labels: string[] = [
    `${LAB_LABELS.lab}=1`,
    `${LAB_LABELS.run}=${input.runId}`,
    `${LAB_LABELS.service}=${input.serviceName}`,
  ]
  for (const [key, value] of Object.entries(input.extraLabels ?? {})) {
    if (!/^dev\.kovo\.[a-z-]{1,32}$/.test(key) || !SAFE_LABEL_VALUE.test(value)) continue
    labels.push(`${key}=${value}`)
  }
  const args: string[] = [
    'run',
    '-d',
    '--pull=never',
    '--name',
    input.containerName,
    '--network',
    input.networkName,
  ]
  for (const alias of aliases) args.push('--network-alias', alias)
  args.push('--user', containerUser, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges')
  if (input.readOnly !== false) args.push('--read-only')
  args.push('--tmpfs', '/tmp:rw,nosuid,nodev,size=64m')
  for (const spec of input.writableTmpfs ?? []) args.push('--tmpfs', spec)
  args.push(
    '--memory',
    input.memoryLimit,
    '--memory-swap',
    input.memoryLimit,
    '--cpus',
    input.cpus,
    '--pids-limit',
    String(input.pidsLimit),
  )
  for (const label of labels) args.push('--label', label)
  if (input.entrypoint) args.push('--entrypoint', input.entrypoint)
  args.push(
    ...buildSyntheticEnvArgs(input.internalPort, input.env, input.extraEnv),
    ...input.mountArgs,
    '--',
    imageName,
    ...input.cmd,
  )
  return args
}

/** Pure builder for the per-run `--internal` bridge network argv. */
export function buildLabNetworkCreateArgs(runId: string, networkName: string): string[] {
  if (!SAFE_SERVICE_NAME.test(networkName)) {
    throw new Error(`Unsafe lab network name "${networkName}" rejected.`)
  }
  return [
    'network',
    'create',
    '--driver',
    'bridge',
    '--internal',
    '-o',
    'com.docker.network.bridge.inhibit_ipv4=true',
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${runId}`,
    networkName,
  ]
}
