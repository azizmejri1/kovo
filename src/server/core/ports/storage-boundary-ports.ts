/**
 * Storage -> {boundary, discovery, runtime} inversion ports (Council 15 Phase 2B: zero
 * `boundary/discovery/runtime -> storage` and `runtime -> remediation` edges).
 *
 * - Typed row contracts + {@link BoundaryRowsPort}: the persona / canary / project-asset / run-write
 *   queries boundary code issues. `storage/repos/boundary-rows.ts` implements the port and the
 *   `Store` facade exposes it as `store.boundaryRows`, so boundary modules never touch drizzle tables.
 * - Load-time registrations (fail fast when absent, never a silent fallback):
 *   - the durable OOB relay module (class, profile error, profile resolution), registered by
 *     `storage/oob-relay.ts` when it loads (and therefore whenever `store.ts` loads);
 *   - the process-default `Store` accessor, registered by `store.ts` when it loads;
 *   - the synced-repository reader, registered by `remediation/github-connector.ts` when it loads.
 * - {@link StorageBoundaryTypeRegistry}: an open interface the registering storage modules augment with
 *   their concrete types, so ports hand back the exact class (`OobRelay`, `Store`) with no casts and
 *   no type-level import from the consuming layer.
 */
import type { PersonaAuthKind, PersonaLoginConfig, PersonaPrivilege } from '../../../domain.ts'

/**
 * Concrete storage types, filled in by declaration merging from the registering storage modules
 * (`storage/oob-relay.ts`: `oobRelayModule`; `store.ts`: `store`).
 */
export interface StorageBoundaryTypeRegistry {}

type Registered<Key extends string> =
  StorageBoundaryTypeRegistry extends Record<Key, infer T> ? T : never

/** The `storage/oob-relay.ts` exports the canary broker builds and starts its relay with. */
type OobRelayModulePort = Registered<'oobRelayModule'>
/** The durable OOB relay (`storage/oob-relay.ts` `OobRelay`). */
export type RegisteredOobRelay = InstanceType<OobRelayModulePort['OobRelay']>
/** `OobRelayOptions` accepted by the relay constructor. */
export type RegisteredOobRelayOptions = NonNullable<
  ConstructorParameters<OobRelayModulePort['OobRelay']>[0]
>
/** The concrete storage facade (`store.ts` `Store`). */
type RegisteredStore = Registered<'store'>

/** One `personas` row (`storage/schema.ts`). */
export interface PersonaRow {
  id: string
  projectId: string
  workspaceId: string
  handle: string
  roleLabel: string
  tenantRef: string | null
  privilege: PersonaPrivilege | null
  originAllowlist: string[]
  authKind: PersonaAuthKind
  headerName: string | null
  loginConfig: PersonaLoginConfig | null
  credentialId: string
  canaryMarkers: string[]
  createdAt: number
}

/** Insert shape for a project persona; the workspace id is bound by the repository. */
export type PersonaRowInsert = Omit<PersonaRow, 'workspaceId'>

/** One `canaries` row (`storage/schema.ts`). */
export interface CanaryRow {
  id: string
  runId: string
  assignmentId: string
  token: string
  purpose: string
  protocol: 'http' | 'dns' | 'both'
  dnsHost: string | null
  hitCount: number
  triggered: boolean
  triggerDetail: Record<string, unknown> | null
  createdAt: number
  triggeredAt: number | null
}

/** Broker write exchange columns read by `boundary/auth/run-modified-paths.ts`. */
export interface RunWriteExchangeColumns {
  origin: string
  method: string
  pathAndQuery: string
  status: number
  mediaType: string
  reqHeaders: Record<string, string>
}

/**
 * Persona / canary / project-asset / run-write row access for the boundary layer. Every persona
 * query is scoped to the store workspace; callers keep their own retry and fault handling.
 */
export interface BoundaryRowsPort {
  insertPersona(values: PersonaRowInsert): void
  findProjectPersona(projectId: string, personaId: string): PersonaRow | undefined
  updateProjectPersona(projectId: string, personaId: string, patch: Partial<PersonaRowInsert>): void
  deletePersona(personaId: string): void
  listProjectPersonaRows(projectId: string): PersonaRow[]
  /** `(origin, thirdParty)` for every asset of the project. */
  projectAssetOrigins(projectId: string): Array<{ origin: string; thirdParty: boolean }>
  /** `runId` when it belongs to the project in this workspace, else `null`. */
  projectRunId(projectId: string, runId: string): string | null
  /** Non-terminal (not complete/stopped/failed) project run ids, newest first. */
  nonTerminalProjectRunIds(projectId: string): string[]
  /** Non-safe-method (write) exchanges recorded for the runs. */
  runWriteExchanges(runIds: readonly string[]): RunWriteExchangeColumns[]
  insertCanary(
    values: Pick<CanaryRow, 'id' | 'runId' | 'assignmentId' | 'token' | 'purpose' | 'createdAt'>,
  ): void
  /** Canary row by token, optionally constrained to the run. */
  findCanary(token: string, runId?: string): CanaryRow | undefined
  markCanaryTriggered(
    canaryId: string,
    triggerDetail: Record<string, unknown>,
    triggeredAt: number,
  ): void
}

/** Synced-repository layout reader (`remediation/github-repo-sync.ts`). */
interface MountedRepoReaderPort {
  projectReposDir(dataDir: string, projectId: string): string
  listMountedRepos(baseDir: string): string[]
}

let oobRelayModule: OobRelayModulePort | undefined
let defaultStoreAccessor: (() => RegisteredStore) | undefined
let mountedRepoReader: MountedRepoReaderPort | undefined

function unregistered(port: string, owner: string): Error {
  return new Error(`${port} is not registered: load ${owner} in the composition root first.`)
}

/** Installed by `storage/oob-relay.ts` at load time. */
export function registerOobRelayModule(port: OobRelayModulePort): void {
  oobRelayModule = port
}

export function oobRelayModulePort(): OobRelayModulePort {
  if (!oobRelayModule) throw unregistered('The OOB relay module', 'storage/oob-relay.ts')
  return oobRelayModule
}

/** Installed by `store.ts` at load time (the per-data-directory `store()` singleton). */
export function registerDefaultStoreAccessor(accessor: () => RegisteredStore): void {
  defaultStoreAccessor = accessor
}

export function defaultStore(): RegisteredStore {
  if (!defaultStoreAccessor) throw unregistered('The default store accessor', 'store.ts')
  return defaultStoreAccessor()
}

/** Installed by `remediation/github-connector.ts` at load time. */
export function registerMountedRepoReader(port: MountedRepoReaderPort): void {
  mountedRepoReader = port
}

export function mountedRepoReaderPort(): MountedRepoReaderPort {
  if (!mountedRepoReader) {
    throw unregistered('The mounted repository reader', 'remediation/github-connector.ts')
  }
  return mountedRepoReader
}
