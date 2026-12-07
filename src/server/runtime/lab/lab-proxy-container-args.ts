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

/** Pure builder for the per-run `--internal` bridge network argv (`subnet` pins an allocator `/28` slot). */
export function buildLabNetworkCreateArgs(
  runId: string,
  networkName: string,
  subnet?: string,
): string[] {
  if (!SAFE_SERVICE_NAME.test(networkName)) {
    throw new Error(`Unsafe lab network name "${networkName}" rejected.`)
  }
  if (subnet !== undefined && !/^10\.220\.\d{1,3}\.\d{1,3}\/28$/.test(subnet)) {
    throw new Error(`Unsafe lab network subnet "${subnet}" rejected.`)
  }
  return [
    'network',
    'create',
    '--driver',
    'bridge',
    '--internal',
    '-o',
    'com.docker.network.bridge.inhibit_ipv4=true',
    ...(subnet ? ['--subnet', subnet] : []),
    '--label',
    `${LAB_LABELS.lab}=1`,
    '--label',
    `${LAB_LABELS.run}=${runId}`,
    networkName,
  ]
}

// ===========================================================================
// Deterministic `/28` bridge subnet slots
// ===========================================================================

/**
 * Lab bridge address pool: `10.220.0.0/18` carved into non-overlapping `/28` slots. Docker's default
 * pools hand every bridge a `/16`-`/20` and run dry after ~31 networks; a `/28` (13 container hosts
 * after network/broadcast/gateway) fits the compose service ceiling plus the loopback proxy, so 12+
 * concurrent `--internal` labs never exhaust the daemon's address space.
 */
const LAB_SUBNET_POOL = Object.freeze({
  cidr: '10.220.0.0/18',
  slotPrefix: 28,
  slotCount: 1 << (28 - 18),
})

/** CIDR of one pool slot: slot `n` covers `10.220.0.0 + 16n .. +15`. */
function labSubnetForSlot(slot: number): string {
  if (!Number.isInteger(slot) || slot < 0 || slot >= LAB_SUBNET_POOL.slotCount) {
    throw new Error(`Lab subnet slot ${slot} outside the ${LAB_SUBNET_POOL.cidr} pool.`)
  }
  const offset = slot * 16
  return `10.220.${offset >> 8}.${offset & 255}/${LAB_SUBNET_POOL.slotPrefix}`
}

/**
 * In-process slot ledger. The start slot is a deterministic hash of the network name and probing is
 * linear, so allocation is collision-free within the process; `markForeign` records slots another
 * daemon network already owns (Docker rejected the create with an overlap) so the probe skips them.
 */
class LabSubnetAllocator {
  private readonly byKey = new Map<string, number>()
  private readonly held = new Set<number>()
  private readonly foreign = new Set<number>()

  get slotsInUse(): number {
    return this.held.size
  }

  allocate(key: string): { slot: number; subnet: string } | null {
    const existing = this.byKey.get(key)
    if (existing !== undefined) return { slot: existing, subnet: labSubnetForSlot(existing) }
    const capacity = LAB_SUBNET_POOL.slotCount
    // A full pass that only finds foreign-marked slots forgets them once: those networks may be gone.
    if (this.held.size + this.foreign.size >= capacity && this.foreign.size > 0)
      this.foreign.clear()
    const start = createHash('sha256').update(key).digest().readUInt32BE(0) % capacity
    for (let i = 0; i < capacity; i += 1) {
      const slot = (start + i) % capacity
      if (this.held.has(slot) || this.foreign.has(slot)) continue
      this.held.add(slot)
      this.byKey.set(key, slot)
      return { slot, subnet: labSubnetForSlot(slot) }
    }
    return null
  }

  /** Release `key`'s slot; `foreign` keeps the slot skipped because another network owns it. */
  release(key: string, foreign = false): boolean {
    const slot = this.byKey.get(key)
    if (slot === undefined) return false
    this.byKey.delete(key)
    this.held.delete(slot)
    if (foreign) this.foreign.add(slot)
    return true
  }
}

const sharedLabSubnetAllocator = new LabSubnetAllocator()

/** Docker's IPAM rejection when a requested `--subnet` collides with an existing network. */
const SUBNET_OVERLAP_RE = /pool overlaps/i

interface LabSubnetAllocation {
  slot: number
  subnet: string
  attempts: number
  slotsInUse: number
  slotCapacity: number
}

/**
 * Create the per-run `--internal` bridge on an allocator `/28` slot. Overlap rejections mark the slot
 * foreign and probe onward (each retry consumes a distinct slot, so the loop is bounded by the pool);
 * any other Docker failure releases the slot and propagates.
 */
export async function createLabNetworkOnSubnetSlot(input: {
  docker: (args: string[], signal?: AbortSignal) => Promise<string>
  runId: string
  networkName: string
  signal?: AbortSignal
}): Promise<LabSubnetAllocation> {
  const allocator = sharedLabSubnetAllocator
  for (let attempts = 1; attempts <= LAB_SUBNET_POOL.slotCount; attempts += 1) {
    const claim = allocator.allocate(input.networkName)
    if (!claim) break
    try {
      await input.docker(
        buildLabNetworkCreateArgs(input.runId, input.networkName, claim.subnet),
        input.signal,
      )
    } catch (err) {
      const overlap = SUBNET_OVERLAP_RE.test(err instanceof Error ? err.message : String(err))
      allocator.release(input.networkName, overlap)
      if (overlap) continue
      throw err
    }
    return {
      ...claim,
      attempts,
      slotsInUse: allocator.slotsInUse,
      slotCapacity: LAB_SUBNET_POOL.slotCount,
    }
  }
  throw new Error(
    `Lab subnet pool ${LAB_SUBNET_POOL.cidr} exhausted (${allocator.slotsInUse}/${LAB_SUBNET_POOL.slotCount} ` +
      '/28 slots held); stop idle labs or remove stale kovo-lab networks.',
  )
}

/** Return a removed lab network's `/28` slot to the pool. */
export function releaseLabNetworkSubnet(networkName: string): boolean {
  return sharedLabSubnetAllocator.release(networkName)
}
