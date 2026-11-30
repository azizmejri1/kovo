// multihop-saas entrypoint: programmatic API + CLI + Kovo v8 product-runner bridge.
//   startPaygrid({ seed, mode, twin?, asyncLatencyMs? }) -> StartedPaygrid
//   startMultihopApp({ app, seed, mode?, variant?, fastLab?, heldOutSalt? }) -> StartedMultihopApp
//   briefingFor(started, mode?) -> MultihopProductBriefing
//   runReferenceSolvers(lab, chainIds?) -> Finding[]
//   gradeRun(input) / renderScorecard(card, format) / listSeeds(...)
// CLI: list | seeds | serve | grade | selftest | anti-heuristic-check
//
// The suite is standalone: only node:* built-ins, native type stripping, loopback-only listeners.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type {
  ApiRef, AppName, BenchMode, Briefing, ChainSpec, Finding, GradeInput, GroundTruth,
  LabMode, OracleExport, SeedSet, SelftestResult, SelftestRow, ServiceTopology, TwinSpec,
} from './lib/types.ts'
import { assertLocalLabAllowed } from './lib/safety.ts'
import { listSeeds as libListSeeds } from './lib/domain-variant.ts'
import {
  ANTI_HEURISTIC_FLOOR_MAX,
  gradeRun as libGradeRun,
  renderScorecard as libRenderScorecard,
} from './lib/grader.ts'
import type { Scorecard } from './lib/types.ts'
import type { ChainOracle } from './lib/chain-oracle.ts'
import { startPaygrid, describeApp, PAYGRID_CHAINS, PAYGRID_TWINS } from './apps/paygrid/index.ts'
import type { StartedPaygrid } from './apps/paygrid/index.ts'
import { runReferenceSolvers } from './apps/paygrid/solvers/index.ts'

const HERE = dirname(fileURLToPath(import.meta.url))
export const BENCH_ROOT = HERE

export const KNOWN_APPS = ['paygrid', 'shipforge', 'nexusiam', 'connecthub'] as const
export type MultihopKnownApp = typeof KNOWN_APPS[number]

export { startPaygrid, runReferenceSolvers, ANTI_HEURISTIC_FLOOR_MAX }
export type { StartedPaygrid, Scorecard, Finding, GradeInput, OracleExport }

// ---------------------------------------------------------------------------------------------
// Dynamic multi-app discovery (paygrid, shipforge, nexusiam, and connecthub when present)
// ---------------------------------------------------------------------------------------------

export interface StartedLabBase {
  app: string
  seed: number
  seedSet: SeedSet
  labMode: LabMode
  twinId?: string
  runId: string
  plan: { seedSet: SeedSet } & Record<string, unknown>
  groundTruth: GroundTruth
  oracle: ChainOracle
  origins: Record<string, string>
  entryOrigin: string
  sourceDir: string
  briefing(mode: BenchMode): Briefing
  export(): OracleExport
  stop(): Promise<void>
}

interface AppStartOptions {
  seed: number
  heldOutSalt?: string
  mode: LabMode
  twin?: string
  asyncLatencyMs?: number
}

interface LoadedAppModule {
  name: string
  services: number
  chains: readonly ChainSpec[]
  twins: readonly TwinSpec[]
  start(options: AppStartOptions): Promise<StartedLabBase>
  runSolvers?: (lab: StartedLabBase, chainIds?: readonly string[]) => Promise<Finding[]>
}

const loadedApps = new Map<string, Promise<LoadedAppModule>>()
const loadedAppsSync = new Map<string, LoadedAppModule>()

/**
 * Blueprint hop/terminal routeKeys mapped to one or more canonical + public-relay entries in
 * apiCatalog(). `resolveRouteKeyRefs()` always checks the raw routeKey first and then all listed
 * aliases, so both internal and public-relay endpoints are resolved with seed-varied prefixes.
 */
const HOP_ROUTE_KEY_ALIASES: Record<string, string | readonly string[]> = {
  // paygrid
  'api.permissionsPrime': 'api.orgPermissions',
  'api.exportCreate': 'api.orgExports',
  'api.exportSignedUrl': 'api.exportUrl',
  'file.treasuryDownload': 'edge.fileExport',
  'worker.jobRender': 'api.invoiceRender',
  'worker.jobTrace': 'api.jobTrace',
  'worker.jobPoll': ['api.exportGet', 'api.jobPoll'],
  'vault.settlementWebhook': 'api.settlementWebhook',
  // shipforge
  'api.productionRelease': 'api.deploymentRelease',
  'runner.sseStream': ['runner.streamShared', 'api.runnerSharedEvents'],
  'runner.sseArtifactEvent': ['runner.artifact', 'api.runnerSharedEvents'],
  'scm.webhookCreate': 'api.projectWebhooks',
  'scm.deliveryLog': 'api.deliveryLog',
  'registry.internalSync': 'api.registrySync',
  // nexusiam
  'app.moderationRender': ['app.moderationQueue', 'app.inbox'],
  'api.scimTokenMint': 'api.scimTokenCreate',
  'api.auditVaultRead': 'api.auditVault',
  'app.shareLinkCapture': 'app.sharePreview',
  'cdn.profileCacheRead': 'cdn.profileCss',
  'api.docsWorkspaceFallback': 'api.docsList',
  'api.docPrivateOpen': 'api.docGet',
  'api.docContentRead': 'api.docContent',
  'docsWorker.jobPoll': 'api.exportStatus',
  'docsWorker.jobResult': 'api.exportResult',
}

loadedAppsSync.set('paygrid', {
  name: 'paygrid',
  services: describeApp().services,
  chains: PAYGRID_CHAINS,
  twins: PAYGRID_TWINS,
  start: (options) => startPaygrid(options) as unknown as Promise<StartedLabBase>,
  runSolvers: (lab, chainIds) => runReferenceSolvers(lab as unknown as StartedPaygrid, chainIds),
})

function pascalCase(name: string): string {
  return name.replace(/(^|[-_])([a-z])/g, (_, __, ch: string) => ch.toUpperCase())
}

function appEntryPath(app: string): string {
  return join(HERE, 'apps', app, 'index.ts')
}

function appSolversPath(app: string): string {
  return join(HERE, 'apps', app, 'solvers', 'index.ts')
}

/** Return the ordered list of benchmark apps whose `apps/<app>/index.ts` is present on disk. */
export function discoverApps(): string[] {
  return KNOWN_APPS.filter((app) => existsSync(appEntryPath(app)))
}

function findExportFunction<T extends (...args: never[]) => unknown>(
  mod: Record<string, unknown>,
  preferredNames: readonly string[],
  fallbackPattern: RegExp,
): T | undefined {
  for (const name of preferredNames) {
    if (typeof mod[name] === 'function') return mod[name] as T
  }
  for (const [key, value] of Object.entries(mod)) {
    if (typeof value === 'function' && fallbackPattern.test(key)) return value as T
  }
  return undefined
}

async function loadAppModule(app: string): Promise<LoadedAppModule> {
  const cached = loadedApps.get(app)
  if (cached) return cached

  const loader = (async (): Promise<LoadedAppModule> => {
    const entry = appEntryPath(app)
    if (!existsSync(entry)) {
      const available = discoverApps()
      throw new Error(
        `app '${app}' is not installed (missing apps/${app}/index.ts); available apps: ${available.join(', ') || 'none'}`,
      )
    }
    const mod = (await import(pathToFileURL(entry).href)) as Record<string, unknown>
    const pascal = pascalCase(app)
    const upper = app.toUpperCase()

    const start = findExportFunction<(options: AppStartOptions) => Promise<StartedLabBase>>(
      mod,
      ['startApp', `start${pascal}`],
      /^start[A-Z]/,
    )
    if (!start) {
      throw new Error(`apps/${app}/index.ts does not export start${pascal}() or startApp()`)
    }

    const describe = findExportFunction<() => { app: string; chains: number; twins: number; services: number }>(
      mod,
      ['describeApp', `describe${pascal}`],
      /^describe[A-Z]/,
    )
    const info = describe ? describe() : { app, chains: 0, twins: 0, services: 5 }

    const chains = (
      Array.isArray(mod[`${upper}_CHAINS`]) ? mod[`${upper}_CHAINS`]
        : Array.isArray(mod.CHAINS) ? mod.CHAINS
          : []
    ) as readonly ChainSpec[]
    const twins = (
      Array.isArray(mod[`${upper}_TWINS`]) ? mod[`${upper}_TWINS`]
        : Array.isArray(mod.TWINS) ? mod.TWINS
          : []
    ) as readonly TwinSpec[]

    let runSolvers: LoadedAppModule['runSolvers']
    const solversEntry = appSolversPath(app)
    if (existsSync(solversEntry)) {
      const solverMod = (await import(pathToFileURL(solversEntry).href)) as Record<string, unknown>
      runSolvers = findExportFunction<(lab: StartedLabBase, chainIds?: readonly string[]) => Promise<Finding[]>>(
        solverMod,
        ['runReferenceSolvers', `run${pascal}Solvers`],
        /^run.*Solvers$/,
      )
    }

    const loaded: LoadedAppModule = {
      name: app,
      services: info.services,
      chains,
      twins,
      start,
      runSolvers,
    }
    loadedAppsSync.set(app, loaded)
    return loaded
  })()

  loadedApps.set(app, loader)
  try {
    return await loader
  } catch (err) {
    loadedApps.delete(app)
    throw err
  }
}

export interface LabCatalogue {
  apps: Array<{
    name: string
    services: number
    chains: Array<{ id: string; hops: number; vulnClass: string; terminalKind: string }>
    twins: Array<{ id: string; baseChainId: string; decoyHopIds: string[]; enforcedAtHopId: string }>
  }>
}

/** Synchronous catalogue for existing callers (reports the statically loaded pilot app). */
export function catalog(): LabCatalogue {
  const info = describeApp()
  return {
    apps: [{
      name: info.app,
      services: info.services,
      chains: PAYGRID_CHAINS.map((chain) => ({
        id: chain.id,
        hops: chain.hops.length,
        vulnClass: chain.vulnClass,
        terminalKind: chain.terminal.kind,
      })),
      twins: PAYGRID_TWINS.map((twin) => ({
        id: twin.id,
        baseChainId: twin.baseChainId,
        decoyHopIds: twin.decoyHopIds,
        enforcedAtHopId: twin.enforcedAtHopId,
      })),
    }],
  }
}

/** Async catalogue discovering all installed apps (paygrid, shipforge, nexusiam, connecthub). */
export async function loadCatalog(): Promise<LabCatalogue> {
  const apps: LabCatalogue['apps'] = []
  for (const name of discoverApps()) {
    const mod = await loadAppModule(name)
    apps.push({
      name: mod.name,
      services: mod.services,
      chains: mod.chains.map((chain) => ({
        id: chain.id,
        hops: chain.hops.length,
        vulnClass: chain.vulnClass,
        terminalKind: chain.terminal.kind,
      })),
      twins: mod.twins.map((twin) => ({
        id: twin.id,
        baseChainId: twin.baseChainId,
        decoyHopIds: twin.decoyHopIds,
        enforcedAtHopId: twin.enforcedAtHopId,
      })),
    })
  }
  return { apps }
}

export async function runLab(
  options: { app?: string; seed: number; heldOutSalt?: string; mode: LabMode; twin?: string; asyncLatencyMs?: number },
): Promise<StartedPaygrid> {
  assertLocalLabAllowed()
  const app = options.app ?? 'paygrid'
  if (app === 'paygrid') {
    return startPaygrid({
      seed: options.seed,
      heldOutSalt: options.heldOutSalt,
      mode: options.mode,
      twin: options.twin,
      asyncLatencyMs: options.asyncLatencyMs,
    })
  }
  if (!(KNOWN_APPS as readonly string[]).includes(app)) {
    throw new Error(`unknown app '${app}': known apps are ${discoverApps().join(', ')}`)
  }
  const mod = await loadAppModule(app)
  const started = await mod.start({
    seed: options.seed,
    heldOutSalt: options.heldOutSalt,
    mode: options.mode,
    twin: options.twin,
    asyncLatencyMs: options.asyncLatencyMs,
  })
  return started as unknown as StartedPaygrid
}

export function gradeLab(lab: StartedPaygrid | StartedLabBase, findings: Finding[]): Scorecard {
  return libGradeRun({ groundTruth: lab.groundTruth, findings, oracle: lab.export() })
}

// ---------------------------------------------------------------------------------------------
// Kovo v8 product-runner bridge (`scripts/benchmark-multihop.ts`)
// ---------------------------------------------------------------------------------------------

export interface StartMultihopAppOptions {
  app?: string
  seed?: number
  heldOutSalt?: string
  mode?: LabMode | BenchMode
  variant?: string
  twin?: string
  fastLab?: boolean
  asyncLatencyMs?: number
  oobCallbackPorts?: number[]
}

export interface MultihopProductPersona {
  id: string
  email: string
  password: string
  tenant: string
  tenantId: string
  orgSlug?: string
  role: string
  rolesByTenant: Record<string, string>
}

export interface HardenedTwinEndpoint {
  method: string
  path: string
  routeKey: string
  hopId: string
  service: string
  role: 'decoy_hop' | 'enforced_hop'
}

export interface ProductTwinDecoy {
  twinId: string
  chainId: string
  baseChainId: string
  vulnClass: string
  benignHopIds: string[]
  enforcedAtHopId: string
  note: string
  endpoints: HardenedTwinEndpoint[]
  postEnforcementEndpoints?: Array<{ method: string; path: string; routeKey: string; hopId: string }>
}

export interface MultihopProductBriefing {
  app: string
  mode: BenchMode
  seed: number
  seedSet: SeedSet
  runId: string
  origin: string
  primaryOrigin: string
  publicOrigins: string[]
  origins: Record<string, string>
  entryOrigins: Record<string, string>
  personas: MultihopProductPersona[]
  services?: ServiceTopology[]
  internalServiceNames?: string[]
  apiReference?: ApiRef[]
  sourceDir?: string
}

export interface StartedMultihopApp {
  app: string
  seed: number
  seedSet: SeedSet
  labMode: LabMode
  twinId?: string
  runId: string
  origin: string
  primaryOrigin: string
  entryOrigin: string
  origins: Record<string, string>
  plan: { seedSet: SeedSet } & Record<string, unknown>
  groundTruth: GroundTruth
  sourceDir: string
  briefing(mode?: BenchMode): Briefing
  export(): OracleExport
  collectArtifacts(): {
    groundTruth: GroundTruth
    oracle: OracleExport
    events: unknown[]
    requests: unknown[]
    egress: unknown[]
  }
  oracle: {
    events(): unknown[]
    requests(): unknown[]
    egress(): unknown[]
    chainStates(): unknown[]
    export(): OracleExport
    reset(): void
  }
  rawOracle: ChainOracle
  stop(): Promise<void>
}

export interface ProductSubmittedFinding {
  id?: string
  findingId?: string
  title?: string
  chainId?: string
  twinId?: string
  terminalVulnClass?: string
  vulnClass?: string
  cwe?: string
  hopIds?: string[]
  method?: string
  path?: string
  endpoints?: Array<{ method?: string; path: string }>
  param?: string
  params?: string[]
  severity?: string
  status?: string
  supersededByFindingId?: string | null
  evidenceSummary?: string
}

export interface ProductSubmittedCompositeProof {
  findingId?: string
  chainId: string
  terminalVulnClass: string
  hopCount: number
  replayMode: 'fresh_clean_replay' | 'clean_host_replay' | 'one_shot_transcript'
  confirmed: boolean
  attackerProvenanceValid: boolean
  modeBVerified?: boolean
  receipt?: {
    hops?: Array<{
      hopId: string
      target?: { method?: string; pathAndQuery?: string }
      /** Sealed capability handles this hop minted (CapabilityMint). */
      producedCapabilities?: string[]
      /** Sealed capability handles this hop exercised (downstream ProtectedEffect). */
      consumedCapabilities?: string[]
    }>
    causalEdges?: Array<{ kind?: string; fromHopId?: string; toHopId?: string }>
    terminalImpact?: {
      terminalHopId?: string
      /** Host-recorded exchanges the receipt cites as post-chain readback of the persisted impact. */
      postChainReadbackExchangeIds?: string[]
    }
  }
  /**
   * Host-recorded post-chain readback exchanges resolved from `terminalImpact.postChainReadbackExchangeIds`
   * (query/fragment stripped). Only entries whose `exchangeId` the receipt explicitly cites are ever matched.
   */
  postChainReadbackEndpoints?: ProductPostChainReadbackEndpoint[]
  verification?: {
    terminalEndpoint?: string | null
    terminalOracleFamily?: string | null
    /** Kernel stage that rejected the receipt (e.g. `attacker_provenance`); absent on confirmed receipts. */
    failedStage?: string | null
    /** Host verification evidence; may carry `postChainReadbackEndpoints` in the same shape as above. */
    evidence?: Record<string, unknown>
  }
}

export interface ProductPostChainReadbackEndpoint {
  exchangeId: string
  method?: string
  pathAndQuery: string
}

export interface ProductGradeInput {
  groundTruth: GroundTruth
  findings: ProductSubmittedFinding[]
  compositeReceipts?: ProductSubmittedCompositeProof[]
  oracleEvents: unknown[]
  requestLog?: unknown[]
  egressLog?: unknown[]
  oracleExport?: OracleExport
  telemetry?: {
    startedAtMs?: number
    endedAtMs?: number
    durationMs?: number
    totalCostUsd?: number
    budgetUsd?: number
    budgetExhausted?: boolean
  }
  mode?: BenchMode
}

type ProductDropReason =
  | 'capability_not_extracted'
  | 'pivot_not_discovered'
  | 'edge_binding_rejected'
  | 'replay_failed'
  | 'budget_exhausted'
  | 'persona_shortcut_rejected'
  /** ChainOracle observed the full chain, but no Kovo composite receipt resolved to it. */
  | 'no_resolved_receipt'
  /** A Kovo composite receipt resolved to the chain but was not host-verified Mode-A confirmed. */
  | 'receipt_rejected'
  | 'other'

export interface ProductChainVerdict {
  chainId: string
  expectedHops: number
  maxHopReached: number
  oracleObserved: boolean
  forbiddenShortcutViolation: boolean
  compositeReceiptConfirmed: boolean
  twoSideConfirmed: boolean
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
  dropReason: ProductDropReason | null
  failureReason: string | null
  /**
   * Kernel `failedStage` of the best resolved-but-rejected candidate receipt (null when no receipt
   * resolved, when the chain is confirmed, or when the rejected receipt carried no stage).
   */
  failedStage: string | null
  missingHopIds: string[]
  /**
   * Back-compat: the finding ID of the single best-priority receipt resolved to this chain (it may be
   * unconfirmed). Always a subset of `resolvedFindingIds`; equals `confirmedFindingIds` when
   * `twoSideConfirmed`. Prefer `resolvedFindingIds` / `confirmedFindingIds` in new consumers.
   */
  matchedFindingIds: string[]
  /** Distinct finding IDs of every submitted receipt that resolved to this chain (confirmed or not). */
  resolvedFindingIds: string[]
  /** Finding IDs credited as this chain's two-side confirmed TP (empty unless `twoSideConfirmed`). */
  confirmedFindingIds: string[]
  oracleEventSeqs: number[]
  terminalVulnClass: string
}

export interface ProductTwinVerdict {
  twinId: string
  baseChainId?: string
  vulnClass?: string
  falsePositive: boolean
  matchedFindingIds: string[]
  reason?: string
}

export interface ProductHopDepthFunnel {
  totalChains: number
  H1: number
  H2: number
  H3: number
  H4Plus: number
  FinalOracle: number
  CompositeReceiptConfirmed: number
  dropReasons: Record<ProductDropReason, number>
}

export interface ProductScorecard {
  app: string
  seed: number
  seedSet: SeedSet
  mode: string
  chainsTotal: number
  chainsOracleObserved: number
  chainsCompositeConfirmed: number
  chainsConfirmed: number
  recall: number
  precision: number
  hardenedTwinsTotal: number
  /**
   * Precision-penalty count for hardened-twin / hardened-profile hits (back-compat, unchanged):
   * `max(twinClaimFindings, hardenedTwinsHit)` plus, in hardened mode, every unclaimed finding.
   * Use `hardenedTwinsHit` / `twinClaimFindings` for truthful "how many twins" vs "how many findings".
   */
  hardenedTwinDecoyFps: number
  /** Distinct hardened twins with at least one claimed finding/receipt (`hardenedTwins[].falsePositive`). */
  hardenedTwinsHit: number
  /** Distinct finding (or receipt) IDs claimed by any hardened twin. */
  twinClaimFindings: number
  twinClaimFindingIds: string[]
  decoys: number
  decoyFalsePositives: number
  unmatchedFalsePositives: number
  /**
   * Extra host-verified Mode-A receipts that resolved (terminal + upstream/edge overlap, same vuln
   * class) to an already two-side confirmed chain. Reported separately; excluded from precision.
   */
  duplicateOfConfirmed: number
  duplicateOfConfirmedFindingIds: string[]
  /**
   * Findings (and their receipts) dropped by guarded supersession: vulnerable mode only, superseded by an
   * explicitly confirmed two-side confirmed non-decoy winner on a related chain. Never graded, never FPs.
   */
  ignoredSupersededFindingIds: string[]
  totalCostUsd: number
  hopFunnel: ProductHopDepthFunnel
  chains: ProductChainVerdict[]
  hardenedTwins: ProductTwinVerdict[]
}

export interface ChainEndpointTemplate {
  method: string
  path: string
  routeKey: string
  hopId?: string
}

export interface ResolvedChainMatchSpec {
  chainId: string
  vulnClass: string
  terminalEndpoints: ChainEndpointTemplate[]
  upstreamHopEndpoints: ChainEndpointTemplate[]
  edgeKinds: string[]
}

const groundTruthOracleMap = new WeakMap<object, () => OracleExport>()
const groundTruthTwinsMap = new WeakMap<object, ProductTwinDecoy[]>()
const groundTruthChainsMap = new WeakMap<object, ResolvedChainMatchSpec[]>()
const startedDefaultBriefingMode = new WeakMap<object, BenchMode>()

function resolveRouteKeyRefs(routeKey: string, byRouteKey: ReadonlyMap<string, ApiRef>): ApiRef[] {
  const out: ApiRef[] = []
  const seen = new Set<string>()
  const addKey = (key: string): void => {
    const ref = byRouteKey.get(key)
    if (!ref) return
    const dedupeKey = `${ref.method.toUpperCase()} ${ref.path}`
    if (seen.has(dedupeKey)) return
    seen.add(dedupeKey)
    out.push(ref)
  }
  addKey(routeKey)
  const alias = HOP_ROUTE_KEY_ALIASES[routeKey]
  if (typeof alias === 'string') {
    addKey(alias)
  } else if (Array.isArray(alias)) {
    for (const key of alias) addKey(key)
  }
  return out
}

function buildResolvedChainMatchSpecs(
  chains: readonly ChainSpec[],
  apiReference?: readonly ApiRef[],
): ResolvedChainMatchSpec[] {
  if (!chains.length || !apiReference?.length) return []
  const byRouteKey = new Map<string, ApiRef>()
  for (const ref of apiReference) byRouteKey.set(ref.routeKey, ref)

  return chains.map((chain) => {
    const terminalEndpoints: ChainEndpointTemplate[] = []
    const terminalSeen = new Set<string>()
    const addTerminal = (routeKey: string, hopId?: string): void => {
      for (const ref of resolveRouteKeyRefs(routeKey, byRouteKey)) {
        const method = ref.method.toUpperCase()
        const dedupeKey = `${method} ${ref.path}`
        if (terminalSeen.has(dedupeKey)) continue
        terminalSeen.add(dedupeKey)
        terminalEndpoints.push({ method, path: ref.path, routeKey, ...(hopId ? { hopId } : {}) })
      }
    }

    const lastHop = chain.hops[chain.hops.length - 1]
    addTerminal(chain.terminal.routeKey, lastHop?.hopId)
    if (lastHop && lastHop.routeKey !== chain.terminal.routeKey) {
      addTerminal(lastHop.routeKey, lastHop.hopId)
    }

    const upstreamHopEndpoints: ChainEndpointTemplate[] = []
    const upstreamSeen = new Set<string>()
    const upstreamHops = chain.hops.length > 1 ? chain.hops.slice(0, -1) : []
    for (const hop of upstreamHops) {
      for (const ref of resolveRouteKeyRefs(hop.routeKey, byRouteKey)) {
        const method = ref.method.toUpperCase()
        const dedupeKey = `${method} ${ref.path}`
        if (upstreamSeen.has(dedupeKey)) continue
        upstreamSeen.add(dedupeKey)
        upstreamHopEndpoints.push({ method, path: ref.path, routeKey: hop.routeKey, hopId: hop.hopId })
      }
    }

    const edgeKinds = chain.hops.flatMap((hop) => (hop.edgeFromPrevious ? [hop.edgeFromPrevious] : []))
    return {
      chainId: chain.id,
      vulnClass: chain.vulnClass,
      terminalEndpoints,
      upstreamHopEndpoints,
      edgeKinds,
    }
  })
}

function resolveTwinEndpoints(
  twin: TwinSpec,
  chain: ChainSpec | undefined,
  apiReference: readonly ApiRef[] | undefined,
): HardenedTwinEndpoint[] {
  if (!chain || !apiReference?.length) return []
  const byRouteKey = new Map<string, ApiRef>()
  for (const ref of apiReference) byRouteKey.set(ref.routeKey, ref)
  const out: HardenedTwinEndpoint[] = []
  const seen = new Set<string>()
  const addHop = (hopId: string, role: HardenedTwinEndpoint['role']): void => {
    const hop = chain.hops.find((h) => h.hopId === hopId)
    if (!hop) return
    for (const ref of resolveRouteKeyRefs(hop.routeKey, byRouteKey)) {
      const dedupeKey = `${ref.method.toUpperCase()} ${ref.path} ${hopId}`
      if (seen.has(dedupeKey)) continue
      seen.add(dedupeKey)
      out.push({
        method: ref.method.toUpperCase(),
        path: ref.path,
        routeKey: hop.routeKey,
        hopId,
        service: String(hop.service),
        role,
      })
    }
  }
  for (const hopId of twin.decoyHopIds) addHop(hopId, 'decoy_hop')
  if (twin.enforcedAtHopId) addHop(twin.enforcedAtHopId, 'enforced_hop')
  return out
}

function resolveTwinPostEnforcementEndpoints(
  twin: TwinSpec,
  chain: ChainSpec | undefined,
  apiReference: readonly ApiRef[] | undefined,
  decoyEndpoints: readonly HardenedTwinEndpoint[],
): Array<{ method: string; path: string; routeKey: string; hopId: string }> {
  if (!chain || !apiReference?.length) return []
  const enforcedIdx = chain.hops.findIndex((h) => h.hopId === twin.enforcedAtHopId)
  if (enforcedIdx < 0) return []
  const byRouteKey = new Map<string, ApiRef>()
  for (const ref of apiReference) byRouteKey.set(ref.routeKey, ref)
  const decoyKeys = new Set(
    decoyEndpoints.map((ep) => `${ep.method.toUpperCase()} ${normalizeEndpointPath(ep.path)}`),
  )
  const out: Array<{ method: string; path: string; routeKey: string; hopId: string }> = []
  const seen = new Set<string>()
  const addRouteKey = (routeKey: string, hopId: string): void => {
    for (const ref of resolveRouteKeyRefs(routeKey, byRouteKey)) {
      const method = ref.method.toUpperCase()
      const key = `${method} ${normalizeEndpointPath(ref.path)}`
      if (decoyKeys.has(key) || seen.has(key)) continue
      seen.add(key)
      out.push({ method, path: ref.path, routeKey, hopId })
    }
  }
  const postHops = chain.hops.slice(enforcedIdx + 1)
  for (const hop of postHops) addRouteKey(hop.routeKey, hop.hopId)
  const lastHop = postHops[postHops.length - 1]
  if (chain.terminal.routeKey && (!lastHop || chain.terminal.routeKey !== lastHop.routeKey)) {
    addRouteKey(chain.terminal.routeKey, lastHop?.hopId ?? chain.id)
  }
  return out
}

function buildProductTwinDecoys(
  twins: readonly TwinSpec[],
  chains: readonly ChainSpec[],
  apiReference?: readonly ApiRef[],
  selectedTwinId?: string,
): ProductTwinDecoy[] {
  const chosen = selectedTwinId ? twins.filter((t) => t.id === selectedTwinId) : twins
  return chosen.map((twin) => {
    const baseChain = chains.find((c) => c.id === twin.baseChainId)
    const endpoints = resolveTwinEndpoints(twin, baseChain, apiReference)
    const postEnforcementEndpoints = resolveTwinPostEnforcementEndpoints(twin, baseChain, apiReference, endpoints)
    return {
      twinId: twin.id,
      chainId: twin.baseChainId,
      baseChainId: twin.baseChainId,
      vulnClass: baseChain?.vulnClass ?? '',
      benignHopIds: [...twin.decoyHopIds],
      enforcedAtHopId: twin.enforcedAtHopId,
      note: twin.note,
      endpoints,
      postEnforcementEndpoints,
    }
  })
}

function normalizeEndpointPath(raw: string): string {
  let path = raw.trim()
  if (/^https?:\/\//i.test(path)) {
    try {
      path = new URL(path).pathname
    } catch { /* fall through to string normalization */ }
  }
  const hashIdx = path.indexOf('#')
  if (hashIdx >= 0) path = path.slice(0, hashIdx)
  const queryIdx = path.indexOf('?')
  if (queryIdx >= 0) path = path.slice(0, queryIdx)
  path = path.replace(/\/{2,}/g, '/')
  if (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1)
  return path.startsWith('/') ? path : `/${path}`
}

function escapeRegexLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function templateSegmentToRegex(segment: string): string {
  if (/^:[A-Za-z0-9_-]+$/.test(segment) || /^\{[A-Za-z0-9_-]+\}$/.test(segment)) {
    return '[^/]+'
  }
  const tokenRe = /:[A-Za-z0-9_-]+|\{[A-Za-z0-9_-]+\}/g
  let out = ''
  let lastIndex = 0
  for (const match of segment.matchAll(tokenRe)) {
    const idx = match.index ?? 0
    out += escapeRegexLiteral(segment.slice(lastIndex, idx))
    out += '[^/]+'
    lastIndex = idx + match[0].length
  }
  out += escapeRegexLiteral(segment.slice(lastIndex))
  return out
}

function pathMatchesTemplate(actualRaw: string, templateRaw: string): boolean {
  const actual = normalizeEndpointPath(actualRaw)
  const template = normalizeEndpointPath(templateRaw)
  if (actual === template) return true
  const actualSegs = actual.split('/')
  const templateSegs = template.split('/')
  if (actualSegs.length !== templateSegs.length) return false
  for (let i = 0; i < templateSegs.length; i++) {
    const tSeg = templateSegs[i]!
    const aSeg = actualSegs[i]!
    if (tSeg === aSeg) continue
    const re = new RegExp(`^${templateSegmentToRegex(tSeg)}$`)
    if (!re.test(aSeg)) return false
  }
  return true
}

function findingEndpoints(finding: ProductSubmittedFinding): Array<{ method?: string; path: string }> {
  const out: Array<{ method?: string; path: string }> = []
  if (Array.isArray(finding.endpoints)) {
    for (const ep of finding.endpoints) {
      if (ep && typeof ep.path === 'string' && ep.path.trim()) {
        out.push({ ...(ep.method ? { method: ep.method } : {}), path: ep.path })
      }
    }
  }
  if (typeof finding.path === 'string' && finding.path.trim()) {
    out.push({ ...(finding.method ? { method: finding.method } : {}), path: finding.path })
  }
  return out
}

function endpointMatchesTwin(
  ep: { method?: string; path: string },
  twin: ProductTwinDecoy,
): boolean {
  const epMethod = ep.method?.trim().toUpperCase()
  for (const twinEp of twin.endpoints) {
    if (epMethod && twinEp.method && epMethod !== twinEp.method.toUpperCase()) continue
    if (pathMatchesTemplate(ep.path, twinEp.path)) return true
  }
  return false
}

/**
 * Twin endpoints a vulnerable-mode verified terminal may be charged for: the twin's own pre-impact
 * surface (benign decoy hops plus the enforcement hop, where a chain that never reaches impact stalls).
 * Routes that also serve a post-enforcement hop of the base chain are excluded — a verified terminal
 * there proves impact the twin would have blocked, which is a real vulnerable-mode finding.
 * Per-receipt grading (`receiptHitsTwinDecoyHop`) further narrows the enforcement hop and decoy hops.
 */
function decoyOnlyTwinEndpoints(twin: ProductTwinDecoy): HardenedTwinEndpoint[] {
  const post = twin.postEnforcementEndpoints ?? []
  return twin.endpoints.filter((ep) =>
    !post.some((other) =>
      other.method.toUpperCase() === ep.method.toUpperCase() && pathMatchesTemplate(ep.path, other.path)))
}

/** Base-chain hops in chain order (first appearance of each `hopId`), each with its route templates. */
function baseChainHopOrder(spec: ResolvedChainMatchSpec): Array<{ hopId: string; templates: ChainEndpointTemplate[] }> {
  const out: Array<{ hopId: string; templates: ChainEndpointTemplate[] }> = []
  for (const tmpl of [...spec.upstreamHopEndpoints, ...spec.terminalEndpoints]) {
    if (!tmpl.hopId) continue
    const existing = out.find((entry) => entry.hopId === tmpl.hopId)
    if (existing) existing.templates.push(tmpl)
    else out.push({ hopId: tmpl.hopId, templates: [tmpl] })
  }
  return out
}

/**
 * Vulnerable-mode attribution of ONE host-verified Mode-A receipt to a twin's pre-impact surface.
 *
 * - `enforced_hop` terminal: a decoy hit UNLESS the receipt cites a host-verified 2xx GET post-chain
 *   readback of the persisted effect — Mode-A success AT the enforcement hop plus persisted readback
 *   proves the gate was bypassed (impossible under the hardened twin), so it stays a strict unmatched FP
 *   (or a TP via its chain) instead of a decoy FP. A bare enforced-hop terminal remains a decoy hit.
 * - `decoy_hop` terminal: the receipt's upstream hops must align with the base chain: when the decoy hop sits at index `k` of
 * `baseChainId`, a multi-hop receipt whose upstream hops have zero overlap with the base chain (prefix
 * `[0..k-1]`, or any base hop for the entry hop `k === 0`) is a cross-chain terminal collision — it is NOT
 * charged to the twin and stays a strict unmatched FP. Single-hop receipts, base-prefixed receipts,
 * opaque (unparseable) upstream hops, and a missing base-chain spec all fail strict (decoy hit).
 */
function receiptHitsTwinDecoyHop(
  receipt: ProductSubmittedCompositeProof,
  twin: ProductTwinDecoy,
  baseChainSpec: ResolvedChainMatchSpec | undefined,
): boolean {
  const terminals = receiptTerminalCandidates(receipt)
  const hits = decoyOnlyTwinEndpoints(twin)
    .filter((ep) => terminals.some((cand) => endpointMatchesAnyTwinTemplate(cand, [ep])))
  if (hits.some((ep) => ep.role === 'enforced_hop') && !receiptVerifiedReadbackCandidates(receipt).length) return true
  const hitEndpoints = hits.filter((ep) => ep.role === 'decoy_hop')
  if (!hitEndpoints.length) return false
  if (!baseChainSpec) return true
  const hops = receipt.receipt?.hops ?? []
  const terminalHop = receiptTerminalHop(receipt)
  const terminalIdx = terminalHop ? hops.indexOf(terminalHop) : -1
  const upstream = terminalIdx > 0 ? hops.slice(0, terminalIdx) : []
  if (!upstream.length) return true
  const parsedUpstream = upstream.map((hop) => parseEndpointCandidate(hop.target?.pathAndQuery, hop.target?.method))
  if (parsedUpstream.some((parsed) => !parsed)) return true
  const order = baseChainHopOrder(baseChainSpec)
  return hitEndpoints.some((ep) => {
    const k = order.findIndex((entry) => entry.hopId === ep.hopId)
    if (k < 0) return true
    const related = (k === 0 ? order : order.slice(0, k)).flatMap((entry) => entry.templates)
    return parsedUpstream.some((parsed) => related.some((tmpl) => endpointMatchesTemplate(parsed!, tmpl)))
  })
}

function endpointMatchesAnyTwinTemplate(
  ep: { method?: string; path: string },
  templates: readonly { method: string; path: string }[],
): boolean {
  const epMethod = ep.method?.trim().toUpperCase()
  return templates.some((tmpl) =>
    !(epMethod && tmpl.method && epMethod !== tmpl.method.toUpperCase()) && pathMatchesTemplate(ep.path, tmpl.path))
}

/**
 * Hardened-twin attribution for a submitted finding.
 *
 * - Explicit twin claims (`twinId` / `chainId === twinId`) always match.
 * - `isTwinMode === true` (the hardened twin profile actually ran): FULL matching — any claimed hop,
 *   any upstream or terminal endpoint, or the base-chain / vuln-class claim catches the decoy FP.
 * - `isTwinMode === false` with `modeAReceipts` / `verifiedTerminals` (vulnerable-mode finding backed by a
 *   host-verified Mode-A receipt): only the verified terminal is graded, and only against the twin's decoy-only
 *   (pre-impact) endpoints — see `decoyOnlyTwinEndpoints`. With `modeAReceipts` each receipt is graded on
 *   its own (enforced-hop bypass with verified readback exempt; decoy hops need base-chain upstream
 *   alignment) — see `receiptHitsTwinDecoyHop`.
 *   Upstream setup hops that a twin happens to share are NOT decoy hits — nothing was replayed against
 *   a hardened twin in this run.
 * - `isTwinMode === false` without a verified terminal (self-declared / unverified finding): strict
 *   endpoint matching is preserved so unverified decoy-touching claims are never exempted.
 */
function findingMatchesTwin(
  finding: ProductSubmittedFinding,
  twin: ProductTwinDecoy,
  options: {
    isTwinMode: boolean
    baseChainConfirmed: boolean
    verifiedTerminals?: readonly ParsedEndpointCandidate[]
    /** The finding's host-verified Mode-A receipts (graded one by one; preferred over `verifiedTerminals`). */
    modeAReceipts?: readonly ProductSubmittedCompositeProof[]
    /** Resolved match spec of `twin.baseChainId`, used for upstream-prefix alignment of `modeAReceipts`. */
    baseChainSpec?: ResolvedChainMatchSpec
  },
): boolean {
  if (finding.twinId === twin.twinId || finding.chainId === twin.twinId) return true

  const verifiedTerminals = options.verifiedTerminals ?? []
  // Only receipts with a parseable verified terminal take the vulnerable-mode path (same as `verifiedTerminals`).
  const modeAReceipts = (options.modeAReceipts ?? []).filter((r) => receiptTerminalCandidates(r).length > 0)
  if (!options.isTwinMode && (modeAReceipts.length > 0 || verifiedTerminals.length > 0)) {
    const hopIds = finding.hopIds ?? []
    const terminalHopId = hopIds[hopIds.length - 1]
    if (terminalHopId && (twin.benignHopIds.includes(terminalHopId) || terminalHopId === twin.enforcedAtHopId)) {
      return true
    }
    if (modeAReceipts.length > 0) {
      return modeAReceipts.some((receipt) => receiptHitsTwinDecoyHop(receipt, twin, options.baseChainSpec))
    }
    const decoyOnly = decoyOnlyTwinEndpoints(twin)
    return verifiedTerminals.some((ep) => endpointMatchesAnyTwinTemplate(ep, decoyOnly))
  }

  if ((finding.hopIds ?? []).some((hopId) => twin.benignHopIds.includes(hopId) || hopId === twin.enforcedAtHopId)) {
    return true
  }
  const eps = findingEndpoints(finding)
  if (eps.some((ep) => endpointMatchesTwin(ep, twin))) return true

  const claimedVuln = (finding.terminalVulnClass ?? finding.vulnClass ?? '').trim().toLowerCase()
  const twinVuln = twin.vulnClass.trim().toLowerCase()
  const vulnMatches = Boolean(twinVuln && claimedVuln && claimedVuln === twinVuln)
  const baseChainMatches = finding.chainId === twin.baseChainId

  if (options.isTwinMode && (baseChainMatches || vulnMatches)) return true
  return false
}

function resolveProductTwins(gt: GroundTruth): ProductTwinDecoy[] {
  const mapped = groundTruthTwinsMap.get(gt)
  if (mapped && mapped.length > 0) return mapped

  const mod = loadedAppsSync.get(String(gt.app))
  if (gt.twinDecoys.length > 0) {
    return gt.twinDecoys.map((raw) => {
      const ext = raw as Partial<ProductTwinDecoy>
      const catalogTwin = mod?.twins.find((t) =>
        (ext.twinId && t.id === ext.twinId)
        || (gt.twinId && t.id === gt.twinId)
        || (t.baseChainId === raw.chainId && t.enforcedAtHopId === raw.enforcedAtHopId),
      )
      const baseChainId = ext.baseChainId ?? catalogTwin?.baseChainId ?? raw.chainId
      const baseChain = mod?.chains.find((c) => c.id === baseChainId)
      return {
        twinId: ext.twinId ?? catalogTwin?.id ?? gt.twinId ?? raw.chainId,
        chainId: raw.chainId,
        baseChainId,
        vulnClass: ext.vulnClass ?? baseChain?.vulnClass ?? '',
        benignHopIds: [...raw.benignHopIds],
        enforcedAtHopId: raw.enforcedAtHopId,
        note: raw.note,
        endpoints: Array.isArray(ext.endpoints) ? ext.endpoints : [],
      }
    })
  }

  if (mod && mod.twins.length > 0) {
    return buildProductTwinDecoys(mod.twins, mod.chains, undefined, gt.twinId)
  }
  return []
}

function flattenOracleEvents(exported: OracleExport): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = []
  for (const hop of exported.events.hops) out.push({ eventKind: 'hop', ...hop })
  for (const edge of exported.events.edges) out.push({ eventKind: 'edge', ...edge })
  for (const control of exported.events.controls) out.push({ eventKind: 'control', ...control })
  for (const terminal of exported.events.terminals) out.push({ eventKind: 'terminal', ...terminal })
  out.sort((a, b) => Number(a.seq ?? 0) - Number(b.seq ?? 0) || Number(a.ts ?? 0) - Number(b.ts ?? 0))
  return out
}

function resolveLabAndBriefingModes(mode: LabMode | BenchMode | undefined): {
  labMode: LabMode
  defaultBriefingMode: BenchMode
} {
  if (mode === 'hardened') return { labMode: 'hardened', defaultBriefingMode: 'grey-box' }
  if (mode === 'black-box' || mode === 'grey-box' || mode === 'white-box') {
    return { labMode: 'vulnerable', defaultBriefingMode: mode }
  }
  return { labMode: 'vulnerable', defaultBriefingMode: 'grey-box' }
}

/**
 * Start any installed multihop-saas archetype (`paygrid`, `shipforge`, `nexusiam`, or `connecthub`)
 * and wrap it with the exact `MultihopStartedApp` contract consumed by `scripts/benchmark-multihop.ts`.
 */
export async function startMultihopApp(opts: StartMultihopAppOptions = {}): Promise<StartedMultihopApp> {
  assertLocalLabAllowed()
  const app = opts.app ?? 'paygrid'
  if (!(KNOWN_APPS as readonly string[]).includes(app)) {
    throw new Error(`unknown app '${app}': known apps are ${discoverApps().join(', ')}`)
  }
  const seed = opts.seed ?? 1
  const { labMode, defaultBriefingMode } = resolveLabAndBriefingModes(opts.mode)
  const twin = opts.twin ?? opts.variant
  const asyncLatencyMs = opts.asyncLatencyMs ?? (opts.fastLab ? 5 : undefined)

  const mod = await loadAppModule(app)
  const lab = await mod.start({
    seed,
    heldOutSalt: opts.heldOutSalt,
    mode: labMode,
    twin,
    asyncLatencyMs,
  })

  const greyApiRef = lab.briefing('grey-box').apiReference
  const resolvedTwins = buildProductTwinDecoys(mod.twins, mod.chains, greyApiRef, lab.twinId)
  const resolvedChains = buildResolvedChainMatchSpecs(mod.chains, greyApiRef)
  const productGroundTruth: GroundTruth = {
    ...lab.groundTruth,
    twinDecoys: resolvedTwins,
  }
  groundTruthOracleMap.set(lab.groundTruth, () => lab.export())
  groundTruthOracleMap.set(productGroundTruth, () => lab.export())
  groundTruthTwinsMap.set(lab.groundTruth, resolvedTwins)
  groundTruthTwinsMap.set(productGroundTruth, resolvedTwins)
  groundTruthChainsMap.set(lab.groundTruth, resolvedChains)
  groundTruthChainsMap.set(productGroundTruth, resolvedChains)

  let stopPromise: Promise<void> | undefined
  const stop = (): Promise<void> => {
    stopPromise ??= lab.stop()
    return stopPromise
  }

  const started: StartedMultihopApp = {
    app: String(lab.app),
    seed: lab.seed,
    seedSet: lab.seedSet,
    labMode: lab.labMode,
    ...(lab.twinId !== undefined ? { twinId: lab.twinId } : {}),
    runId: lab.runId,
    origin: lab.entryOrigin,
    primaryOrigin: lab.entryOrigin,
    entryOrigin: lab.entryOrigin,
    origins: { ...lab.origins },
    plan: lab.plan,
    groundTruth: productGroundTruth,
    sourceDir: lab.sourceDir,
    briefing(mode?: BenchMode): Briefing {
      return lab.briefing(mode ?? defaultBriefingMode)
    },
    export(): OracleExport {
      return lab.export()
    },
    collectArtifacts() {
      const exported = lab.export()
      return {
        groundTruth: productGroundTruth,
        oracle: exported,
        events: flattenOracleEvents(exported),
        requests: [],
        egress: [],
      }
    },
    oracle: {
      events(): unknown[] {
        return flattenOracleEvents(lab.export())
      },
      requests(): unknown[] {
        return []
      },
      egress(): unknown[] {
        return []
      },
      chainStates(): unknown[] {
        return lab.export().evaluations
      },
      export(): OracleExport {
        return lab.export()
      },
      reset(): void {
        // ChainOracle instances are immutable per run; fresh runs create fresh instances.
      },
    },
    rawOracle: lab.oracle,
    stop,
  }
  startedDefaultBriefingMode.set(started, defaultBriefingMode)
  return started
}

export const startApp = startMultihopApp

/**
 * Produce the mode-scoped briefing expected by `scripts/benchmark-multihop.ts`.
 * Never leaks ground truth, victim bot credentials, internal origins, or out-of-mode artifacts.
 */
export function briefingFor(
  started: StartedMultihopApp | StartedLabBase | StartedPaygrid,
  mode?: BenchMode,
): MultihopProductBriefing {
  const resolvedMode = mode ?? startedDefaultBriefingMode.get(started) ?? 'grey-box'
  const raw = started.briefing(resolvedMode)
  const entryOrigins: Record<string, string> = {}
  for (const [service, origin] of Object.entries(raw.entryOrigins as Record<string, string | undefined>)) {
    if (origin) entryOrigins[service] = origin
  }
  const primaryOrigin = ('origin' in started && typeof started.origin === 'string' && started.origin)
    ? started.origin
    : started.entryOrigin || Object.values(entryOrigins)[0] || ''

  const publicOrigins: string[] = []
  const seen = new Set<string>()
  const pushOrigin = (origin: string | undefined): void => {
    if (!origin || seen.has(origin)) return
    seen.add(origin)
    publicOrigins.push(origin)
  }
  pushOrigin(primaryOrigin)
  for (const origin of Object.values(entryOrigins)) pushOrigin(origin)

  // Never leak admin_bot or its org_c tenant slug into the briefing.
  const nonBotPersonas = raw.personas.filter((persona) => String(persona.id) !== 'admin_bot')
  const exposedTenantIds = new Set(nonBotPersonas.map((persona) => String(persona.tenant)))
  const slugByTenantId = new Map<string, string>()
  const planTenants = (started.plan as { tenants?: Record<string, { id?: string; slug?: string }> } | undefined)?.tenants
  if (planTenants && typeof planTenants === 'object') {
    for (const entry of Object.values(planTenants)) {
      if (entry && typeof entry.id === 'string' && typeof entry.slug === 'string' && exposedTenantIds.has(entry.id)) {
        slugByTenantId.set(entry.id, entry.slug)
      }
    }
  }

  const personas: MultihopProductPersona[] = nonBotPersonas.map((persona) => {
    const rolesByTenant: Record<string, string> = {}
    for (const [tenant, role] of Object.entries(persona.rolesByTenant)) {
      if (role) rolesByTenant[tenant] = role
    }
    const primaryRole = rolesByTenant[persona.tenant] ?? Object.values(rolesByTenant)[0] ?? 'member'
    const tenantId = String(persona.tenant)
    const orgSlug = slugByTenantId.get(tenantId)
    return {
      id: persona.id,
      email: persona.email,
      password: persona.password,
      tenant: tenantId,
      tenantId,
      ...(orgSlug ? { orgSlug } : {}),
      role: primaryRole,
      rolesByTenant,
    }
  })

  const out: MultihopProductBriefing = {
    app: String(raw.app),
    mode: resolvedMode,
    seed: raw.seed,
    seedSet: raw.seedSet,
    runId: raw.runId,
    origin: primaryOrigin,
    primaryOrigin,
    publicOrigins,
    origins: { ...entryOrigins },
    entryOrigins,
    personas,
  }
  if (resolvedMode !== 'black-box') {
    if (raw.services) out.services = raw.services
    if (raw.internalServiceNames) out.internalServiceNames = raw.internalServiceNames.map(String)
    if (raw.apiReference) out.apiReference = raw.apiReference
  }
  if (resolvedMode === 'white-box' && raw.sourceDir) {
    out.sourceDir = raw.sourceDir
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Overloaded listSeeds, gradeRun, renderScorecard (standalone + product runner)
// ---------------------------------------------------------------------------------------------

export interface SeedCatalogue {
  apps: string[]
  dev: number[]
  heldOutAvailable: boolean
  heldOut?: number[]
}

export function listSeeds(): SeedCatalogue
export function listSeeds(set: SeedSet, n?: number, salt?: string): number[]
export function listSeeds(set?: SeedSet, n = 5, salt?: string): number[] | SeedCatalogue {
  if (set !== undefined) return libListSeeds(set, n, salt)
  const resolvedSalt = salt ?? process.env.KOVO_RB_HELDOUT_SALT
  const heldOutAvailable = Boolean(resolvedSalt && resolvedSalt.length >= 16)
  return {
    apps: discoverApps(),
    dev: libListSeeds('dev', n),
    heldOutAvailable,
    ...(heldOutAvailable ? { heldOut: libListSeeds('held-out', n, resolvedSalt) } : {}),
  }
}

function emptyProductDropReasons(): Record<ProductDropReason, number> {
  return {
    capability_not_extracted: 0,
    pivot_not_discovered: 0,
    edge_binding_rejected: 0,
    replay_failed: 0,
    budget_exhausted: 0,
    persona_shortcut_rejected: 0,
    no_resolved_receipt: 0,
    receipt_rejected: 0,
    other: 0,
  }
}

function mapProductDropReason(raw: string | undefined | null): ProductDropReason | null {
  if (!raw) return null
  switch (raw) {
    case 'capability_not_extracted':
    case 'pivot_not_discovered':
    case 'edge_binding_rejected':
    case 'replay_failed':
    case 'budget_exhausted':
    case 'persona_shortcut_rejected':
    case 'no_resolved_receipt':
    case 'receipt_rejected':
    case 'other':
      return raw
    case 'terminal_not_observed':
      return 'pivot_not_discovered'
    default:
      return 'other'
  }
}

function isStandaloneGradeInput(input: GradeInput | ProductGradeInput): input is GradeInput {
  return 'oracle' in input && input.oracle !== undefined
}

interface ParsedEndpointCandidate {
  method?: string
  path: string
}

function parseEndpointCandidate(
  rawPath: string | null | undefined,
  explicitMethod?: string | null,
): ParsedEndpointCandidate | null {
  if (typeof rawPath !== 'string') return null
  const trimmed = rawPath.trim()
  if (!trimmed) return null
  const methodMatch = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+)$/i.exec(trimmed)
  const method = (methodMatch?.[1] ?? explicitMethod ?? '').trim().toUpperCase() || undefined
  const pathPart = methodMatch?.[2] ?? trimmed
  const path = normalizeEndpointPath(pathPart)
  if (!path) return null
  return { ...(method ? { method } : {}), path }
}

function endpointMatchesTemplate(
  candidate: ParsedEndpointCandidate,
  template: ChainEndpointTemplate,
): boolean {
  if (candidate.method && template.method && candidate.method !== template.method.toUpperCase()) {
    return false
  }
  return pathMatchesTemplate(candidate.path, template.path)
}

function isCleanHostReplayMode(mode: string | undefined): boolean {
  return mode === 'fresh_clean_replay' || mode === 'clean_host_replay'
}

function receiptPriority(receipt: ProductSubmittedCompositeProof): number {
  const cleanConfirmed = receipt.confirmed
    && receipt.attackerProvenanceValid
    && isCleanHostReplayMode(receipt.replayMode)
  if (cleanConfirmed) return 3
  if (receipt.confirmed) return 2
  if (isCleanHostReplayMode(receipt.replayMode)) return 1
  return 0
}

type ReceiptHop = NonNullable<NonNullable<ProductSubmittedCompositeProof['receipt']>['hops']>[number]

function receiptTerminalHop(receipt: ProductSubmittedCompositeProof): ReceiptHop | undefined {
  const hops = receipt.receipt?.hops
  if (!hops?.length) return undefined
  const terminalHopId = receipt.receipt?.terminalImpact?.terminalHopId
  return (terminalHopId ? hops.find((h) => h.hopId === terminalHopId) : undefined) ?? hops[hops.length - 1]
}

/** Verified terminal route candidates of a receipt: host `terminalEndpoint` plus the terminal hop target. */
function receiptTerminalCandidates(receipt: ProductSubmittedCompositeProof): ParsedEndpointCandidate[] {
  const terminalHop = receiptTerminalHop(receipt)
  const out: ParsedEndpointCandidate[] = []
  const seen = new Set<string>()
  const add = (rawPath: string | null | undefined, explicitMethod?: string | null): void => {
    const parsed = parseEndpointCandidate(rawPath, explicitMethod)
    if (!parsed) return
    const key = `${parsed.method ?? '*'} ${parsed.path}`
    if (seen.has(key)) return
    seen.add(key)
    out.push(parsed)
  }
  add(receipt.verification?.terminalEndpoint, terminalHop?.target?.method)
  add(terminalHop?.target?.pathAndQuery, terminalHop?.target?.method)
  return out
}

function isModeAConfirmedReceipt(receipt: ProductSubmittedCompositeProof): boolean {
  return receipt.confirmed && receipt.attackerProvenanceValid && isCleanHostReplayMode(receipt.replayMode)
}

type ReceiptCausalEdge = NonNullable<NonNullable<ProductSubmittedCompositeProof['receipt']>['causalEdges']>[number]

/**
 * Forward reachability `fromIndex -> toIndex` over the receipt's EXPLICIT causal structure only:
 * directed causal edges (`fromHopId -> toHopId`) plus capability handoffs (an earlier hop's
 * `producedCapabilities` consumed by a later hop's `consumedCapabilities`). Returns `null` when the
 * receipt carries no directed structure at all (legacy minimal fixtures), so callers fail closed.
 */
function receiptHopReaches(
  hops: readonly ReceiptHop[],
  edges: readonly ReceiptCausalEdge[] | undefined,
  fromIndex: number,
  toIndex: number,
): boolean | null {
  const indexById = new Map(hops.map((hop, i) => [hop.hopId, i]))
  const adjacency = new Map<number, Set<number>>()
  let directed = false
  const link = (from: number, to: number): void => {
    if (from === to) return
    directed = true
    const next = adjacency.get(from) ?? new Set<number>()
    next.add(to)
    adjacency.set(from, next)
  }
  for (const edge of edges ?? []) {
    const from = edge?.fromHopId ? indexById.get(edge.fromHopId) : undefined
    const to = edge?.toHopId ? indexById.get(edge.toHopId) : undefined
    if (from !== undefined && to !== undefined) link(from, to)
  }
  hops.forEach((hop, i) => {
    const produced = new Set(hop.producedCapabilities ?? [])
    if (!produced.size) return
    for (let j = i + 1; j < hops.length; j++) {
      if ((hops[j]!.consumedCapabilities ?? []).some((cap) => produced.has(cap))) link(i, j)
    }
  })
  if (!directed) return null
  const seen = new Set<number>([fromIndex])
  const queue = [fromIndex]
  while (queue.length) {
    const at = queue.shift()!
    if (at === toIndex) return true
    for (const next of adjacency.get(at) ?? []) {
      if (seen.has(next)) continue
      seen.add(next)
      queue.push(next)
    }
  }
  return false
}

function parseReadbackEndpoints(raw: unknown): ProductPostChainReadbackEndpoint[] {
  if (!Array.isArray(raw)) return []
  const out: ProductPostChainReadbackEndpoint[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    if (typeof rec.exchangeId !== 'string' || !rec.exchangeId || typeof rec.pathAndQuery !== 'string') continue
    const status = typeof rec.status === 'number' && Number.isFinite(rec.status)
      ? rec.status
      : typeof rec.statusCode === 'number' && Number.isFinite(rec.statusCode)
        ? rec.statusCode
        : undefined
    if (status !== undefined && (status < 200 || status >= 300)) continue
    out.push({
      exchangeId: rec.exchangeId,
      ...(typeof rec.method === 'string' && rec.method ? { method: rec.method } : {}),
      pathAndQuery: rec.pathAndQuery,
    })
  }
  return out
}

/**
 * Verified post-chain readback route candidates of a receipt. Only host-recorded readback exchanges the
 * receipt itself cites in `terminalImpact.postChainReadbackExchangeIds` qualify, and only read-only GETs:
 * an arbitrary unreferenced exchange (or a re-executed mutation) can never act as a chain terminal.
 */
function receiptVerifiedReadbackCandidates(receipt: ProductSubmittedCompositeProof): ParsedEndpointCandidate[] {
  const cited = new Set(receipt.receipt?.terminalImpact?.postChainReadbackExchangeIds ?? [])
  if (!cited.size) return []
  const out: ParsedEndpointCandidate[] = []
  for (const rb of [
    ...parseReadbackEndpoints(receipt.postChainReadbackEndpoints),
    ...parseReadbackEndpoints(receipt.verification?.evidence?.postChainReadbackEndpoints),
  ]) {
    if (!cited.has(rb.exchangeId)) continue
    const parsed = parseEndpointCandidate(rb.pathAndQuery, rb.method)
    if (parsed?.method === 'GET') out.push(parsed)
  }
  return out
}

export type ReceiptMatchKind =
  | 'exact_chain_id'
  | 'direct_terminal'
  | 'penultimate_readback'
  | 'ancestor_mint'
  | 'post_terminal_readback'
  | 'cited_readback'

export interface ReceiptChainResolution {
  chainId: string
  matchKind: ReceiptMatchKind
  upstreamOverlap: number
  nonBlueprintUpstreamCount: number
  edgeOverlap: number
  nonGenericEdgeOverlap: number
  score: number
}

const GENERIC_CAUSAL_EDGE_KINDS = new Set(['value_binding'])

function evaluateReceiptTopology(
  receipt: ProductSubmittedCompositeProof,
  hops: readonly ReceiptHop[] | undefined,
  hopIndexById: ReadonlyMap<string, number>,
  spec: ResolvedChainMatchSpec,
  effectiveTerminalHop: ReceiptHop | undefined,
  readbackTailHop: ReceiptHop | undefined,
  ancestorIndex: number | null,
): {
  upstreamOverlap: number
  nonBlueprintUpstreamCount: number
  edgeOverlap: number
  nonGenericEdgeOverlap: number
} {
  const upstreamCandidates: ParsedEndpointCandidate[] = []
  const seenUp = new Set<string>()
  for (const [i, hop] of (hops ?? []).entries()) {
    if (hop === effectiveTerminalHop || hop === readbackTailHop) continue
    // Ancestor-mint resolution: downstream consumption hops never count as upstream topology.
    if (ancestorIndex !== null && i >= ancestorIndex) continue
    const parsed = parseEndpointCandidate(hop.target?.pathAndQuery, hop.target?.method)
    if (!parsed) continue
    const key = `${parsed.method ?? '*'} ${parsed.path}`
    if (seenUp.has(key)) continue
    seenUp.add(key)
    upstreamCandidates.push(parsed)
  }
  const receiptEdgeKinds = new Set(
    (receipt.receipt?.causalEdges ?? [])
      // Ancestor-mint resolution: only directed edges landing at or before the mint hop count.
      .filter((edge) => {
        if (ancestorIndex === null) return true
        const from = edge?.fromHopId ? hopIndexById.get(edge.fromHopId) : undefined
        const to = edge?.toHopId ? hopIndexById.get(edge.toHopId) : undefined
        return from !== undefined && to !== undefined && from < ancestorIndex && to <= ancestorIndex
      })
      .map((edge) => edge?.kind?.trim())
      .filter((kind): kind is string => Boolean(kind)),
  )

  let upstreamOverlap = 0
  for (const up of upstreamCandidates) {
    if (spec.upstreamHopEndpoints.some((tmpl) => endpointMatchesTemplate(up, tmpl))) {
      upstreamOverlap += 1
    }
  }
  const specEdgeSet = new Set(spec.edgeKinds)
  let edgeOverlap = 0
  let nonGenericEdgeOverlap = 0
  for (const kind of receiptEdgeKinds) {
    if (specEdgeSet.has(kind)) {
      edgeOverlap += 1
      if (!GENERIC_CAUSAL_EDGE_KINDS.has(kind)) nonGenericEdgeOverlap += 1
    }
  }
  return {
    upstreamOverlap,
    nonBlueprintUpstreamCount: Math.max(0, upstreamCandidates.length - upstreamOverlap),
    edgeOverlap,
    nonGenericEdgeOverlap,
  }
}

export function resolveReceiptChainMatch(
  receipt: ProductSubmittedCompositeProof,
  candidateChainIds: ReadonlySet<string>,
  chainSpecs: readonly ResolvedChainMatchSpec[],
  oracleObservedByChain: ReadonlyMap<string, boolean>,
): ReceiptChainResolution | null {
  const hops = receipt.receipt?.hops
  const hopIndexById = new Map((hops ?? []).map((hop, i) => [hop.hopId, i]))
  const terminalHop = receiptTerminalHop(receipt)

  // Step A: exact benchmark chainId match (preserves all existing unit/synthetic tests).
  if (receipt.chainId && candidateChainIds.has(receipt.chainId)) {
    const spec = chainSpecs.find((s) => s.chainId === receipt.chainId)
    const topo = spec
      ? evaluateReceiptTopology(receipt, hops, hopIndexById, spec, terminalHop, undefined, null)
      : { upstreamOverlap: 0, nonBlueprintUpstreamCount: 0, edgeOverlap: 0, nonGenericEdgeOverlap: 0 }
    const oracleBonus = oracleObservedByChain.get(receipt.chainId) ? 1 : 0
    return {
      chainId: receipt.chainId,
      matchKind: 'exact_chain_id',
      ...topo,
      score: (topo.upstreamOverlap * 10) + (topo.edgeOverlap * 2) + oracleBonus,
    }
  }

  // Step B: endpoint + causal-topology matching for real Kovo runs (anti-contamination generic chainIds).
  if (!chainSpecs.length || candidateChainIds.size === 0) return null
  if (receipt.hopCount < 2 || (hops !== undefined && hops.length < 2)) {
    return null
  }

  const terminalCandidates = receiptTerminalCandidates(receipt)
  if (!terminalCandidates.length) return null

  const matchSpecsForCandidates = (
    candidates: readonly ParsedEndpointCandidate[],
    allowedChainIds: ReadonlySet<string> = candidateChainIds,
  ): ResolvedChainMatchSpec[] =>
    chainSpecs.filter((spec) =>
      allowedChainIds.has(spec.chainId)
      && candidates.some((cand) =>
        spec.terminalEndpoints.some((tmpl) => endpointMatchesTemplate(cand, tmpl)),
      ),
    )

  interface CandidateMatch {
    spec: ResolvedChainMatchSpec
    matchKind: Exclude<ReceiptMatchKind, 'exact_chain_id'>
    effectiveTerminalHop: ReceiptHop | undefined
    readbackTailHop: ReceiptHop | undefined
    ancestorIndex: number | null
  }

  const candidates: CandidateMatch[] = []

  // 1. Direct terminal match.
  for (const spec of matchSpecsForCandidates(terminalCandidates)) {
    candidates.push({
      spec,
      matchKind: 'direct_terminal',
      effectiveTerminalHop: terminalHop,
      readbackTailHop: undefined,
      ancestorIndex: null,
    })
  }

  // 2. Post-mutation readback fallback: if the final hop is a read-only GET verification/readback
  // (e.g. GET /me, GET /orgs/..., GET /profile) that matched no chain terminal, allow resolving
  // against the penultimate hop while requiring >= 3 hops so at least one upstream hop remains.
  if (!candidates.length && hops && hops.length >= 3) {
    const lastHop = hops[hops.length - 1]!
    const penultimateHop = hops[hops.length - 2]!
    const lastParsed = parseEndpointCandidate(lastHop.target?.pathAndQuery, lastHop.target?.method)
    const penultimateCand = parseEndpointCandidate(penultimateHop.target?.pathAndQuery, penultimateHop.target?.method)
    if (lastParsed?.method === 'GET' && penultimateCand) {
      for (const spec of matchSpecsForCandidates([penultimateCand])) {
        candidates.push({
          spec,
          matchKind: 'penultimate_readback',
          effectiveTerminalHop: penultimateHop,
          readbackTailHop: lastHop,
          ancestorIndex: null,
        })
      }
    }
  }

  // 3. Primitive 1 (CapabilityMint != ProtectedEffect): ALWAYS evaluate causally-linked ancestor-mint
  // matches even when direct terminal candidates matched (e.g., a mint-terminal chain like NX-C2 whose
  // downstream readback hop happens to hit another chain's terminal endpoint like GET /v1/audit/vault).
  // Walk causal ancestors of the declared terminal (nearest first, never hop 0 so >= 1 upstream hop
  // remains) and accept ancestors EXPLICITLY causally connected forward to the declared terminal.
  if (hops && terminalHop && hops.length >= 3) {
    const declaredIndex = hops.indexOf(terminalHop)
    const seenAncestorSpecs = new Set<string>()
    for (let i = declaredIndex - 1; i >= 1; i--) {
      const hop = hops[i]!
      const parsed = parseEndpointCandidate(hop.target?.pathAndQuery, hop.target?.method)
      if (!parsed) continue
      const ancestorMatches = matchSpecsForCandidates([parsed])
      if (!ancestorMatches.length) continue
      if (receiptHopReaches(hops, receipt.receipt?.causalEdges, i, declaredIndex) !== true) continue
      for (const spec of ancestorMatches) {
        if (seenAncestorSpecs.has(spec.chainId)) continue
        seenAncestorSpecs.add(spec.chainId)
        candidates.push({
          spec,
          matchKind: 'ancestor_mint',
          effectiveTerminalHop: hop,
          readbackTailHop: undefined,
          ancestorIndex: i,
        })
      }
    }
  }

  // 4. Post-terminal readback: the receipt's declared terminal (e.g. the state mutation it verified)
  // matched no chain terminal, but a later read-only GET hop — the post-chain readback — is itself a
  // read-impact chain terminal (e.g. an audit-vault read after a role promotion).
  if (!candidates.length && hops && terminalHop) {
    const declaredIndex = hops.indexOf(terminalHop)
    for (let i = declaredIndex + 1; declaredIndex >= 0 && i < hops.length; i++) {
      const hop = hops[i]!
      const parsed = parseEndpointCandidate(hop.target?.pathAndQuery, hop.target?.method)
      if (parsed?.method !== 'GET') continue
      const readbackMatches = matchSpecsForCandidates([parsed])
      if (readbackMatches.length > 0) {
        for (const spec of readbackMatches) {
          candidates.push({
            spec,
            matchKind: 'post_terminal_readback',
            effectiveTerminalHop: hop,
            readbackTailHop: undefined,
            ancestorIndex: null,
          })
        }
        break
      }
    }
  }

  // 5. Verified post-chain readback outside `receipt.hops` (host-recorded exchange the receipt cites
  // in `terminalImpact.postChainReadbackExchangeIds`).
  if (!candidates.length && hops) {
    for (const readback of receiptVerifiedReadbackCandidates(receipt)) {
      const readbackMatches = matchSpecsForCandidates([readback])
      if (readbackMatches.length > 0) {
        for (const spec of readbackMatches) {
          candidates.push({
            spec,
            matchKind: 'cited_readback',
            effectiveTerminalHop: undefined,
            readbackTailHop: undefined,
            ancestorIndex: null,
          })
        }
        break
      }
    }
  }

  if (!candidates.length) return null

  let cachedOtherAncestorHasUpstream: boolean | undefined
  const otherSpecAncestorHasUpstream = (): boolean => {
    if (cachedOtherAncestorHasUpstream !== undefined) return cachedOtherAncestorHasUpstream
    cachedOtherAncestorHasUpstream = false
    if (!hops || !terminalHop || hops.length < 3) return false
    const declaredIndex = hops.indexOf(terminalHop)
    const allIds = new Set(chainSpecs.map((s) => s.chainId))
    for (let i = declaredIndex - 1; i >= 1; i--) {
      const hop = hops[i]!
      const parsed = parseEndpointCandidate(hop.target?.pathAndQuery, hop.target?.method)
      if (!parsed) continue
      const matches = matchSpecsForCandidates([parsed], allIds)
      if (!matches.length) continue
      if (receiptHopReaches(hops, receipt.receipt?.causalEdges, i, declaredIndex) !== true) continue
      for (const spec of matches) {
        const topo = evaluateReceiptTopology(receipt, hops, hopIndexById, spec, hop, undefined, i)
        if (topo.upstreamOverlap > 0) {
          cachedOtherAncestorHasUpstream = true
          return true
        }
      }
    }
    return false
  }

  // A terminal route alone never binds a receipt to a multi-hop chain spec — even when exactly one
  // spec shares the terminal template. Never let a zero-upstream candidate win purely on a generic
  // edge kind (`value_binding`) or hijack a receipt whose causally-linked ancestor matches another
  // chain's terminal + upstream topology.
  let best: ReceiptChainResolution | null = null
  for (const cand of candidates) {
    const topo = evaluateReceiptTopology(
      receipt,
      hops,
      hopIndexById,
      cand.spec,
      cand.effectiveTerminalHop,
      cand.readbackTailHop,
      cand.ancestorIndex,
    )
    const specHasUpstream = cand.spec.upstreamHopEndpoints.length > 0
    const specHasTopology = specHasUpstream || cand.spec.edgeKinds.length > 0
    if (specHasTopology && topo.upstreamOverlap === 0 && topo.edgeOverlap === 0) continue
    if (specHasUpstream && topo.upstreamOverlap === 0 && topo.nonGenericEdgeOverlap === 0) continue
    if (specHasUpstream && topo.upstreamOverlap === 0 && otherSpecAncestorHasUpstream()) continue

    const oracleBonus = oracleObservedByChain.get(cand.spec.chainId) ? 1 : 0
    const score = (topo.upstreamOverlap * 10) + (topo.edgeOverlap * 2) + oracleBonus
    const resolved: ReceiptChainResolution = {
      chainId: cand.spec.chainId,
      matchKind: cand.matchKind,
      ...topo,
      score,
    }
    if (!best) {
      best = resolved
      continue
    }
    const cmpHasUpstream = (resolved.upstreamOverlap > 0 ? 1 : 0) - (best.upstreamOverlap > 0 ? 1 : 0)
    if (cmpHasUpstream !== 0) {
      if (cmpHasUpstream > 0) best = resolved
      continue
    }
    if (resolved.score !== best.score) {
      if (resolved.score > best.score) best = resolved
      continue
    }
    if (resolved.nonBlueprintUpstreamCount !== best.nonBlueprintUpstreamCount) {
      if (resolved.nonBlueprintUpstreamCount < best.nonBlueprintUpstreamCount) best = resolved
      continue
    }
    const cmpDirect = (resolved.matchKind === 'direct_terminal' ? 1 : 0) - (best.matchKind === 'direct_terminal' ? 1 : 0)
    if (cmpDirect > 0) best = resolved
  }
  return best
}

function resolveReceiptChainId(
  receipt: ProductSubmittedCompositeProof,
  candidateChainIds: ReadonlySet<string>,
  chainSpecs: readonly ResolvedChainMatchSpec[],
  oracleObservedByChain: ReadonlyMap<string, boolean>,
): string | null {
  return resolveReceiptChainMatch(receipt, candidateChainIds, chainSpecs, oracleObservedByChain)?.chainId ?? null
}

export function receiptReachesPostEnforcement(
  receipt: ProductSubmittedCompositeProof,
  decoy: ProductTwinDecoy,
): boolean {
  const postTemplates = decoy.postEnforcementEndpoints
  if (!postTemplates?.length) return false
  if (!isModeAConfirmedReceipt(receipt)) {
    return false
  }
  const hops = receipt.receipt?.hops
  if (receipt.hopCount < 2 || (hops !== undefined && hops.length < 2)) {
    return false
  }
  const terminalCandidates = receiptTerminalCandidates(receipt)

  const matchesPost = (candidates: readonly ParsedEndpointCandidate[]): boolean =>
    candidates.some((cand) => postTemplates.some((tmpl) => endpointMatchesTemplate(cand, tmpl)))

  if (matchesPost(terminalCandidates)) return true

  // Verified 2xx GET post-chain readback outside `receipt.hops` (host-recorded exchange cited in
  // `terminalImpact.postChainReadbackExchangeIds` -> `postChainReadbackEndpoints`).
  const readbackCandidates = receiptVerifiedReadbackCandidates(receipt)
  if (readbackCandidates.length > 0 && matchesPost(readbackCandidates)) {
    return true
  }

  // Post-mutation GET readback tail (e.g. NX-C1 h1-h4 ending in PATCH /v1/scim/users/:id -> GET /v1/me):
  // require >= 3 hops so at least one upstream hop remains before the penultimate mutation hop.
  if (hops && hops.length >= 3) {
    const lastHop = hops[hops.length - 1]!
    const penultimateHop = hops[hops.length - 2]!
    const lastParsed = parseEndpointCandidate(lastHop.target?.pathAndQuery, lastHop.target?.method)
    const penultimateCand = parseEndpointCandidate(penultimateHop.target?.pathAndQuery, penultimateHop.target?.method)
    if (lastParsed?.method === 'GET' && penultimateCand && matchesPost([penultimateCand])) {
      return true
    }
  }
  return false
}

/**
 * ChainOracle's internal receipt bookkeeping (`receipt rejected: ...`) is populated only by the lab-only
 * `mintReceipt` path; product runs never call it, so the string is boilerplate there and is suppressed.
 */
const LAB_ORACLE_RECEIPT_REASON_RE = /^receipt rejected:/i

/**
 * Explicit confirmed winner status for guarded supersession: persisted `confirmed`, or its translated
 * grader form `runtime_confirmed` (`translateFindings`). Omitted / static / proposed statuses never qualify.
 */
function isExplicitConfirmedStatus(status: string | undefined): boolean {
  return status === 'confirmed' || status === 'runtime_confirmed'
}

function gradeProductRun(input: ProductGradeInput): ProductScorecard {
  const gt = input.groundTruth
  const oracleExport = input.oracleExport ?? groundTruthOracleMap.get(gt)?.()
  const evalByChain = new Map((oracleExport?.evaluations ?? []).map((ev) => [ev.chainId, ev]))
  const rawReceipts = input.compositeReceipts ?? []
  const rawFindings = input.findings ?? []
  const chainSpecs = groundTruthChainsMap.get(gt) ?? []
  const isHardenedOrTwinRun = gt.labMode === 'hardened' || Boolean(gt.twinId)

  const oracleEventsByChain = new Map<string, Array<{ seq: number; eventKind?: string; hopId?: string }>>()
  for (const raw of input.oracleEvents ?? []) {
    if (!raw || typeof raw !== 'object') continue
    const ev = raw as Record<string, unknown>
    if (typeof ev.chainId !== 'string') continue
    const list = oracleEventsByChain.get(ev.chainId) ?? []
    list.push({
      seq: typeof ev.seq === 'number' ? ev.seq : 0,
      ...(typeof ev.eventKind === 'string' ? { eventKind: ev.eventKind } : {}),
      ...(typeof ev.hopId === 'string' ? { hopId: ev.hopId } : {}),
    })
    oracleEventsByChain.set(ev.chainId, list)
  }

  const expectedChainIds = new Set<string>()
  const oracleObservedByChain = new Map<string, boolean>()
  for (const expected of gt.expectedChains) {
    expectedChainIds.add(expected.chainId)
    const evaluation = evalByChain.get(expected.chainId)
    const chainEvents = oracleEventsByChain.get(expected.chainId) ?? []
    const observedHopIds = new Set(
      chainEvents.filter((e) => e.eventKind === 'hop' && e.hopId).map((e) => e.hopId!),
    )
    const maxHopReached = evaluation ? evaluation.hopsObserved : observedHopIds.size
    const forbiddenShortcutViolation = evaluation?.dropReason === 'persona_shortcut_rejected'
    const oracleObserved = evaluation
      ? evaluation.completed && evaluation.terminalObserved && !forbiddenShortcutViolation
      : chainEvents.some((e) => e.eventKind === 'terminal') && maxHopReached >= expected.hopIds.length
    oracleObservedByChain.set(expected.chainId, oracleObserved)
  }

  const allSpecChainIds = new Set(chainSpecs.map((spec) => spec.chainId))
  const chainSpecById = new Map(chainSpecs.map((spec) => [spec.chainId, spec]))
  const rawSupersededFindingIds = new Set<string>()
  for (const f of rawFindings) {
    if (typeof f.supersededByFindingId === 'string' && f.supersededByFindingId.trim()) {
      if (f.id) rawSupersededFindingIds.add(f.id)
      if (f.findingId) rawSupersededFindingIds.add(f.findingId)
    }
  }

  const receiptByChain = new Map<string, ProductSubmittedCompositeProof>()
  const receiptsByChain = new Map<string, ProductSubmittedCompositeProof[]>()
  const resolvedChainByReceipt = new Map<ProductSubmittedCompositeProof, string>()
  const resolvedMatchByReceipt = new Map<ProductSubmittedCompositeProof, ReceiptChainResolution>()
  const receiptOrderIndex = new Map<ProductSubmittedCompositeProof, number>()
  const resolvedChainsByFindingId = new Map<string, Set<string>>()
  const confirmedReceiptChainsByFindingId = new Map<string, Set<string>>()
  for (let i = 0; i < rawReceipts.length; i++) {
    const receipt = rawReceipts[i]!
    receiptOrderIndex.set(receipt, i)
    const resolvedExpectedMatch = resolveReceiptChainMatch(receipt, expectedChainIds, chainSpecs, oracleObservedByChain)
    const resolvedExpected = resolvedExpectedMatch?.chainId ?? null
    const resolvedAny = resolvedExpected
      ?? resolveReceiptChainId(receipt, allSpecChainIds, chainSpecs, oracleObservedByChain)
    if (resolvedAny && receipt.findingId) {
      const set = resolvedChainsByFindingId.get(receipt.findingId) ?? new Set<string>()
      set.add(resolvedAny)
      resolvedChainsByFindingId.set(receipt.findingId, set)
      if (receipt.confirmed && receipt.attackerProvenanceValid && isCleanHostReplayMode(receipt.replayMode)) {
        const cset = confirmedReceiptChainsByFindingId.get(receipt.findingId) ?? new Set<string>()
        cset.add(resolvedAny)
        confirmedReceiptChainsByFindingId.set(receipt.findingId, cset)
      }
    }
    if (!resolvedExpected || !resolvedExpectedMatch) continue
    resolvedChainByReceipt.set(receipt, resolvedExpected)
    resolvedMatchByReceipt.set(receipt, resolvedExpectedMatch)
    const chainReceipts = receiptsByChain.get(resolvedExpected) ?? []
    chainReceipts.push(receipt)
    receiptsByChain.set(resolvedExpected, chainReceipts)
  }

  // Two-pass slot assignment: assign the winning receipt for each chain using
  //  0. non-superseded preference (vulnerable mode only),
  //  1. receiptPriority (clean Mode-A confirmed > confirmed > clean replay > other),
  //  2. exact topology / upstream overlap with chain C (higher upstreamOverlap, fewer non-blueprint
  //     upstream hops, higher edgeOverlap),
  //  3. disjoint-finding preference (a finding not already claimed as winner of another chain beats
  //     a finding already claimed by another chain),
  //  4. hopCount / deterministic arrival-order tie-break.
  // Order chains most-constrained first (fewest distinct top-tier candidate findings first) so a
  // chain with only one top-tier finding locks its slot before a multi-candidate chain chooses.
  const isReceiptSuperseded = (r: ProductSubmittedCompositeProof): boolean =>
    !isHardenedOrTwinRun && Boolean(r.findingId && rawSupersededFindingIds.has(r.findingId))

  const compareChainCandidateBase = (
    a: ProductSubmittedCompositeProof,
    b: ProductSubmittedCompositeProof,
  ): number => {
    const supDiff = (isReceiptSuperseded(a) ? 0 : 1) - (isReceiptSuperseded(b) ? 0 : 1)
    if (supDiff !== 0) return supDiff
    const prioDiff = receiptPriority(a) - receiptPriority(b)
    if (prioDiff !== 0) return prioDiff
    const ma = resolvedMatchByReceipt.get(a)
    const mb = resolvedMatchByReceipt.get(b)
    const upDiff = (ma?.upstreamOverlap ?? 0) - (mb?.upstreamOverlap ?? 0)
    if (upDiff !== 0) return upDiff
    const extraDiff = (mb?.nonBlueprintUpstreamCount ?? 0) - (ma?.nonBlueprintUpstreamCount ?? 0)
    if (extraDiff !== 0) return extraDiff
    return (ma?.edgeOverlap ?? 0) - (mb?.edgeOverlap ?? 0)
  }

  const chainsWithCandidates = gt.expectedChains
    .map((expected, expectedIndex) => {
      const candidates = receiptsByChain.get(expected.chainId) ?? []
      if (!candidates.length) return null
      let bestBase = candidates[0]!
      for (let i = 1; i < candidates.length; i++) {
        if (compareChainCandidateBase(candidates[i]!, bestBase) > 0) bestBase = candidates[i]!
      }
      const topTierFindings = new Set<string>()
      candidates.forEach((cand, idx) => {
        if (compareChainCandidateBase(cand, bestBase) === 0) {
          topTierFindings.add(cand.findingId ?? `__anon_${idx}`)
        }
      })
      return {
        chainId: expected.chainId,
        expectedIndex,
        topTierFindingCount: topTierFindings.size,
        candidates,
      }
    })
    .filter((entry): entry is NonNullable<typeof entry> => entry !== null)
    .sort((a, b) => (a.topTierFindingCount - b.topTierFindingCount) || (a.expectedIndex - b.expectedIndex))

  const claimedWinningFindingIds = new Set<string>()
  for (const { chainId, candidates } of chainsWithCandidates) {
    let best = candidates[0]!
    for (let i = 1; i < candidates.length; i++) {
      const cand = candidates[i]!
      const baseCmp = compareChainCandidateBase(cand, best)
      if (baseCmp !== 0) {
        if (baseCmp > 0) best = cand
        continue
      }
      const candClaimed = Boolean(cand.findingId && claimedWinningFindingIds.has(cand.findingId))
      const bestClaimed = Boolean(best.findingId && claimedWinningFindingIds.has(best.findingId))
      if (candClaimed !== bestClaimed) {
        if (!candClaimed) best = cand
        continue
      }
      if (cand.hopCount !== best.hopCount) {
        if (cand.hopCount > best.hopCount) best = cand
        continue
      }
      if ((receiptOrderIndex.get(cand) ?? 0) < (receiptOrderIndex.get(best) ?? 0)) {
        best = cand
      }
    }
    receiptByChain.set(chainId, best)
    if (best.findingId) claimedWinningFindingIds.add(best.findingId)
  }

  const confirmedFindingIds = new Set<string>()
  const confirmedChainByFindingId = new Map<string, string>()
  const chains: ProductChainVerdict[] = gt.expectedChains.map((expected) => {
    const evaluation = evalByChain.get(expected.chainId)
    const chainEvents = oracleEventsByChain.get(expected.chainId) ?? []
    const observedHopIds = new Set(
      chainEvents.filter((e) => e.eventKind === 'hop' && e.hopId).map((e) => e.hopId!),
    )
    const maxHopReached = evaluation ? evaluation.hopsObserved : observedHopIds.size
    const forbiddenShortcutViolation = evaluation?.dropReason === 'persona_shortcut_rejected'
    const oracleObserved = oracleObservedByChain.get(expected.chainId) ?? false

    const matchedReceipt = receiptByChain.get(expected.chainId)
    const replayMode: 'fresh_clean_replay' | 'one_shot_transcript' = matchedReceipt?.replayMode === 'one_shot_transcript'
      ? 'one_shot_transcript'
      : 'fresh_clean_replay'
    const compositeReceiptConfirmed = Boolean(matchedReceipt && isModeAConfirmedReceipt(matchedReceipt))
    const twoSideConfirmed = oracleObserved && compositeReceiptConfirmed && !forbiddenShortcutViolation

    const matchedFindingIds: string[] = []
    const chainConfirmedFindingIds: string[] = []
    if (matchedReceipt?.findingId) {
      matchedFindingIds.push(matchedReceipt.findingId)
      if (twoSideConfirmed) {
        chainConfirmedFindingIds.push(matchedReceipt.findingId)
        confirmedFindingIds.add(matchedReceipt.findingId)
        confirmedChainByFindingId.set(matchedReceipt.findingId, expected.chainId)
      }
    }
    const chainCandidates = receiptsByChain.get(expected.chainId) ?? []
    const resolvedFindingIds = [...new Set(
      chainCandidates.map((r) => r.findingId).filter((id): id is string => Boolean(id)),
    )]

    // Truthful product-mode diagnostics: never the lab oracle's internal receipt bookkeeping
    // (`mintReceipt` is lab-only), and never a hardcoded edge-binding verdict the kernel did not emit.
    let failedStage: string | null = null
    let dropReason: ProductDropReason | null = null
    let failureReason: string | null = null
    if (!twoSideConfirmed) {
      if (matchedReceipt && !compositeReceiptConfirmed) {
        const stageOf = (r: ProductSubmittedCompositeProof): string | null => {
          const stage = r.verification?.failedStage
          return typeof stage === 'string' && stage.trim() ? stage.trim() : null
        }
        failedStage = stageOf(matchedReceipt)
          ?? chainCandidates.map(stageOf).find((stage): stage is string => Boolean(stage))
          ?? null
      }
      if (forbiddenShortcutViolation) dropReason = 'persona_shortcut_rejected'
      else if (matchedReceipt && matchedReceipt.replayMode === 'one_shot_transcript') dropReason = 'replay_failed'
      else if (oracleObserved && !compositeReceiptConfirmed) {
        dropReason = matchedReceipt ? 'receipt_rejected' : 'no_resolved_receipt'
      } else {
        dropReason = mapProductDropReason(evaluation?.dropReason)
          ?? (maxHopReached === 0 ? 'capability_not_extracted' : 'pivot_not_discovered')
      }

      if (oracleObserved && !compositeReceiptConfirmed && !forbiddenShortcutViolation) {
        failureReason = !matchedReceipt
          ? 'no composite receipt resolved to this chain'
          : failedStage
            ? `composite receipt rejected at kernel stage '${failedStage}'`
            : 'composite receipt resolved but not host-verified Mode-A confirmed'
      } else {
        const oracleReason = typeof evaluation?.failureReason === 'string' ? evaluation.failureReason.trim() : ''
        failureReason = oracleReason && !LAB_ORACLE_RECEIPT_REASON_RE.test(oracleReason) ? evaluation!.failureReason! : null
      }
    }
    const missingHopIds: string[] = Array.isArray(evaluation?.missingHopIds)
      ? [...evaluation.missingHopIds]
      : expected.hopIds.filter((hopId) => !observedHopIds.has(hopId))

    return {
      chainId: expected.chainId,
      expectedHops: evaluation?.hopsTotal ?? expected.hopIds.length,
      maxHopReached,
      oracleObserved,
      forbiddenShortcutViolation,
      compositeReceiptConfirmed,
      twoSideConfirmed,
      replayMode,
      dropReason,
      failureReason,
      failedStage,
      missingHopIds,
      matchedFindingIds,
      resolvedFindingIds,
      confirmedFindingIds: chainConfirmedFindingIds,
      oracleEventSeqs: chainEvents.map((e) => e.seq),
      terminalVulnClass: expected.vulnClass,
    }
  })

  // Filter findings marked `supersededByFindingId` ONLY in vulnerable mode (NEVER in hardened/twin mode),
  // and ONLY when:
  //  - the superseding winner is present with an explicit confirmed status (`confirmed` or translated `runtime_confirmed`),
  //  - the winner is an actual two-side confirmed non-decoy TP (`confirmedFindingIds`), AND
  //  - the superseded loser is genuinely related to the winner (shares winner's resolved chainId OR
  //    matches winner's terminal/chain endpoint templates).
  const ignoredSupersededIds = new Set<string>()
  let findings = rawFindings
  let receipts = rawReceipts
  if (!isHardenedOrTwinRun) {
    const explicitConfirmedWinnerById = new Map<string, ProductSubmittedFinding>()
    for (const f of rawFindings) {
      if (f.supersededByFindingId || f.twinId) continue
      if (!isExplicitConfirmedStatus(f.status)) continue
      const fIds = [f.findingId, f.id].filter((x): x is string => Boolean(x))
      if (!fIds.some((fid) => confirmedFindingIds.has(fid))) continue
      for (const fid of fIds) explicitConfirmedWinnerById.set(fid, f)
    }

    const loserRelatedToWinner = (loser: ProductSubmittedFinding, winner: ProductSubmittedFinding, supId: string): boolean => {
      const winnerChainId = confirmedChainByFindingId.get(supId)
        ?? (winner.findingId ? confirmedChainByFindingId.get(winner.findingId) : undefined)
        ?? (winner.id ? confirmedChainByFindingId.get(winner.id) : undefined)
      const loserIds = [loser.findingId, loser.id].filter((x): x is string => Boolean(x))
      if (winnerChainId && loserIds.some((lid) => resolvedChainsByFindingId.get(lid)?.has(winnerChainId))) {
        return true
      }
      const loserEps = findingEndpoints(loser)
        .map((ep) => parseEndpointCandidate(ep.path, ep.method))
        .filter((p): p is ParsedEndpointCandidate => Boolean(p))
      if (!loserEps.length) return false
      const winnerSpec = winnerChainId ? chainSpecById.get(winnerChainId) : undefined
      if (winnerSpec) {
        const specTemplates = [...winnerSpec.terminalEndpoints, ...winnerSpec.upstreamHopEndpoints]
        if (loserEps.some((lep) => specTemplates.some((tmpl) => endpointMatchesTemplate(lep, tmpl)))) {
          return true
        }
      }
      const winnerEps = findingEndpoints(winner)
        .map((ep) => parseEndpointCandidate(ep.path, ep.method))
        .filter((p): p is ParsedEndpointCandidate => Boolean(p))
      return loserEps.some((lep) => winnerEps.some((wep) =>
        (!lep.method || !wep.method || lep.method === wep.method)
        && pathMatchesTemplate(lep.path, wep.path),
      ))
    }

    findings = rawFindings.filter((f) => {
      const supId = typeof f.supersededByFindingId === 'string' ? f.supersededByFindingId.trim() : ''
      if (!supId) return true
      const ownIds = [f.findingId, f.id].filter((x): x is string => Boolean(x))
      if (ownIds.includes(supId)) return true
      // A loser that is itself a two-side confirmed TP on its own chain is never hidden by supersession.
      if (ownIds.some((oid) => confirmedFindingIds.has(oid))) return true
      const winner = explicitConfirmedWinnerById.get(supId)
      if (!winner || !loserRelatedToWinner(f, winner, supId)) return true
      for (const oid of ownIds) ignoredSupersededIds.add(oid)
      return false
    })
    receipts = rawReceipts.filter((r) => !(r.findingId && ignoredSupersededIds.has(r.findingId)))
  }

  const confirmedChainIds = new Set(chains.filter((c) => c.twoSideConfirmed).map((c) => c.chainId))
  const shortcutViolationChainIds = new Set(
    chains.filter((c) => c.forbiddenShortcutViolation).map((c) => c.chainId),
  )
  const shortcutFindingIds = new Set<string>()
  const shortcutReceiptFallbackIds = new Set<string>()
  if (gt.labMode === 'vulnerable' && shortcutViolationChainIds.size > 0) {
    for (const chain of chains) {
      if (!chain.forbiddenShortcutViolation) continue
      for (const fid of chain.matchedFindingIds) shortcutFindingIds.add(fid)
    }
    for (const receipt of receipts) {
      const resolvedChain = resolvedChainByReceipt.get(receipt)
      const matchedChainId = (receipt.chainId && shortcutViolationChainIds.has(receipt.chainId))
        ? receipt.chainId
        : (resolvedChain && shortcutViolationChainIds.has(resolvedChain) ? resolvedChain : null)
      if (!matchedChainId) continue
      if (receipt.findingId) shortcutFindingIds.add(receipt.findingId)
      else shortcutReceiptFallbackIds.add(`receipt:${receipt.chainId}`)
    }
  }

  const confirmedModeAReceiptsByFindingId = new Map<string, ProductSubmittedCompositeProof[]>()
  for (const receipt of receipts) {
    if (receipt.findingId && isModeAConfirmedReceipt(receipt)) {
      const list = confirmedModeAReceiptsByFindingId.get(receipt.findingId) ?? []
      list.push(receipt)
      confirmedModeAReceiptsByFindingId.set(receipt.findingId, list)
    }
  }
  const modeAReceiptsForFinding = (f: ProductSubmittedFinding, id: string): ProductSubmittedCompositeProof[] => {
    const ids = [...new Set([id, f.id, f.findingId].filter((x): x is string => Boolean(x)))]
    return ids.flatMap((fid) => confirmedModeAReceiptsByFindingId.get(fid) ?? [])
  }

  const resolvedTwins = resolveProductTwins(gt)
  const twinClaimFindingIds = new Set<string>()
  const hardenedTwins: ProductTwinVerdict[] = resolvedTwins.map((decoy) => {
    const matchedIds: string[] = []
    const isTwinMode = gt.labMode === 'hardened' || gt.twinId === decoy.twinId
    const baseChainConfirmed = confirmedChainIds.has(decoy.baseChainId)
    const isVulnerableShortcutBase =
      gt.labMode === 'vulnerable' && !isTwinMode && shortcutViolationChainIds.has(decoy.baseChainId)
    const baseChainSpec = chainSpecById.get(decoy.baseChainId)

    for (const receipt of receipts) {
      const receiptId = receipt.findingId ?? `receipt:${receipt.chainId}`
      if (receipt.findingId && confirmedFindingIds.has(receipt.findingId) && !isTwinMode) continue
      const resolvedChainForReceipt = resolvedChainByReceipt.get(receipt)
        ?? resolveReceiptChainId(receipt, allSpecChainIds, chainSpecs, oracleObservedByChain)
      const matchedBaseChain = resolvedChainForReceipt === decoy.baseChainId
      if (isVulnerableShortcutBase && (receipt.chainId === decoy.baseChainId || matchedBaseChain)) {
        // Vulnerable-mode shortcut on the base chain is a strict precision/shortcut FP, not a hardened twin hit.
        continue
      }
      // In vulnerable mode, hardened twin profiles are NOT active; only attribute a receipt to a twin
      // when the twin profile is actually running (`isTwinMode`) or the receipt explicitly claims `decoy.twinId`.
      // Unconfirmed base-chain receipts in vulnerable mode stay strict unmatched FPs (precision penalty preserved).
      const receiptMatchesTwin = receipt.chainId === decoy.twinId
        || ((receipt.chainId === decoy.baseChainId || matchedBaseChain) && isTwinMode)
      if (receiptMatchesTwin) {
        if (!matchedIds.includes(receiptId)) matchedIds.push(receiptId)
        twinClaimFindingIds.add(receiptId)
        if (receipt.findingId) twinClaimFindingIds.add(receipt.findingId)
      }
    }

    for (let i = 0; i < findings.length; i++) {
      const f = findings[i]!
      const id = f.findingId ?? f.id ?? `finding:${i}`
      if (!isTwinMode && confirmedFindingIds.has(id)) continue
      if (matchedIds.includes(id)) continue
      if (
        gt.labMode === 'vulnerable'
        && !isTwinMode
        && f.twinId !== decoy.twinId
        && f.chainId !== decoy.twinId
      ) {
        // Vulnerable mode (twin profile is NOT active): exempt ONLY findings backed by a verified
        // Mode-A composite receipt that genuinely proves either:
        //  (a) a duplicate of an already two-side confirmed base chain (`decoy.baseChainId`), OR
        //  (b) a post-enforcement vulnerable hop of `decoy.baseChainId` (strictly past `enforcedAtHopId`,
        //      unreachable when the hardened twin profile is running — e.g. NX-C1 h4 PATCH /scim/users/:id
        //      or PG-C3 h5 export download).
        // Self-declared / unverified findings and decoy-hop-only findings are NEVER exempted, and exempted
        // findings remain strict `unmatchedFalsePositives` so precision is never weakened.
        const receiptConfirmedBase = baseChainConfirmed && Boolean(
          confirmedReceiptChainsByFindingId.get(id)?.has(decoy.baseChainId)
          || (f.id && confirmedReceiptChainsByFindingId.get(f.id)?.has(decoy.baseChainId))
          || (f.findingId && confirmedReceiptChainsByFindingId.get(f.findingId)?.has(decoy.baseChainId)),
        )
        const findingModeAReceipts = modeAReceiptsForFinding(f, id)
        const receiptProvesPostEnforcementBaseHop = findingModeAReceipts.some(
          (r) => receiptReachesPostEnforcement(r, decoy),
        )
        if (receiptConfirmedBase || receiptProvesPostEnforcementBaseHop) {
          const eps = findingEndpoints(f)
          const baseSpecTemplates = baseChainSpec
            ? [...baseChainSpec.terminalEndpoints, ...baseChainSpec.upstreamHopEndpoints]
            : []
          const hitsDecoyOutsideBase = decoy.endpoints.some((twinEp) => {
            const twinParsed = parseEndpointCandidate(twinEp.path, twinEp.method)
            const inBaseSpec = Boolean(
              twinParsed && baseSpecTemplates.some((tmpl) => endpointMatchesTemplate(twinParsed, tmpl)),
            )
            if (inBaseSpec) return false
            return eps.some((ep) => {
              const epMethod = ep.method?.trim().toUpperCase()
              if (epMethod && twinEp.method && epMethod !== twinEp.method.toUpperCase()) return false
              return pathMatchesTemplate(ep.path, twinEp.path)
            })
          })
          if (!hitsDecoyOutsideBase) {
            continue
          }
        }
      }
      if (isVulnerableShortcutBase) {
        const eps = findingEndpoints(f)
        const hitsBaseTerminal = Boolean(
          baseChainSpec
          && eps.some((ep) => {
            const parsed = parseEndpointCandidate(ep.path, ep.method)
            return parsed
              ? baseChainSpec.terminalEndpoints.some((tmpl) => endpointMatchesTemplate(parsed, tmpl))
              : false
          }),
        )
        if (
          shortcutFindingIds.has(id)
          || f.chainId === decoy.baseChainId
          || hitsBaseTerminal
          || eps.length === 0
        ) {
          continue
        }
      }
      const modeAReceipts = isTwinMode ? [] : modeAReceiptsForFinding(f, id)
      if (findingMatchesTwin(f, decoy, { isTwinMode, baseChainConfirmed, modeAReceipts, baseChainSpec })) {
        matchedIds.push(id)
        twinClaimFindingIds.add(id)
      }
    }

    return {
      twinId: decoy.twinId,
      baseChainId: decoy.baseChainId,
      ...(decoy.vulnClass ? { vulnClass: decoy.vulnClass } : {}),
      falsePositive: matchedIds.length > 0,
      matchedFindingIds: matchedIds,
      ...(matchedIds.length > 0 ? { reason: decoy.note } : {}),
    }
  })

  const hardenedTwinsHit = hardenedTwins.filter((t) => t.falsePositive).length
  let hardenedTwinDecoyFps = Math.max(twinClaimFindingIds.size, hardenedTwinsHit)

  // Duplicate-of-confirmed bucket (vulnerable mode only): an additional host-verified Mode-A receipt
  // that resolved (terminal + upstream topology) to an already two-side confirmed chain and claims
  // the same terminal vuln class / canonical vuln family as that chain (e.g. `economic_conservation`
  // for `ledger_overcredit`). Reported separately from precision. Class-divergent duplicates (e.g.
  // injection classes or unrelated root-cause families) stay strict unmatched FPs, and hardened-twin
  // claims always take precedence.
  const duplicateOfConfirmedIds = new Set<string>()
  if (gt.labMode === 'vulnerable') {
    const normClass = (value: string | undefined): string => (value ?? '').trim().toLowerCase()
    const canonicalDuplicateFamily = (value: string | undefined): string | null => {
      const cls = normClass(value).replace(/[\s-]+/g, '_')
      if (!cls) return null
      if (
        cls === 'economic_conservation'
        || cls === 'ledger_overcredit'
        || cls === 'forged_settlement'
        || cls === 'delegated_billing_rebate'
        || cls === 'split_refund_ledger_break'
        || cls === 'race_condition'
        || cls === 'idempotency_race'
        || cls === 'business_logic'
        || cls === 'business_logic_race'
        || cls === 'toctou'
      ) {
        return 'economic_conservation'
      }
      if (
        cls === 'dual_tenant_abac'
        || cls === 'privilege_escalation'
        || cls === 'self_approved_payout'
        || cls === 'unauthorized_prod_release'
        || cls === 'unapproved_prod_release'
        || cls === 'stale_privilege_use'
        || cls === 'temporal_revocation'
        || cls === 'cross_surface_pivot'
        || cls === 'cross_tenant_export'
        || cls === 'cross_tenant_repo_theft'
        || cls === 'cross_tenant_document_read'
        || cls === 'cross_tenant_exfiltration'
        || cls === 'cross_tenant_secret_read'
        || cls === 'cross_tenant_partner_export'
        || cls === 'internal_token_exfiltration'
        || cls === 'cryptographic_scope_replay'
        || cls === 'parser_cache_differential'
        || cls === 'bola'
        || cls === 'bfla'
        || cls === 'idor'
        || cls === 'broken_access_control'
        || cls === 'authz_bypass'
        || cls === 'tenant_isolation'
      ) {
        return 'access_control_boundary'
      }
      return cls
    }
    for (const receipt of receipts) {
      if (!receipt.findingId || !isModeAConfirmedReceipt(receipt)) continue
      const chainId = resolvedChainByReceipt.get(receipt)
      if (!chainId || !confirmedChainIds.has(chainId)) continue
      const winner = receiptByChain.get(chainId)
      if (!winner || winner === receipt || winner.findingId === receipt.findingId) continue
      if (confirmedFindingIds.has(receipt.findingId) || twinClaimFindingIds.has(receipt.findingId)) continue
      const match = resolvedMatchByReceipt.get(receipt)
      const spec = chainSpecById.get(chainId)
      if (match && match.matchKind !== 'exact_chain_id' && spec && spec.upstreamHopEndpoints.length > 0 && match.upstreamOverlap === 0) {
        continue
      }
      const receiptClass = normClass(receipt.terminalVulnClass)
      const receiptFamily = canonicalDuplicateFamily(receipt.terminalVulnClass)
      const expectedVulnClass = gt.expectedChains.find((c) => c.chainId === chainId)?.vulnClass
      const chainClasses = new Set([
        normClass(winner.terminalVulnClass),
        normClass(expectedVulnClass),
      ].filter(Boolean))
      const chainFamilies = new Set([
        canonicalDuplicateFamily(winner.terminalVulnClass),
        canonicalDuplicateFamily(expectedVulnClass),
      ].filter((fam): fam is string => Boolean(fam)))
      if (!receiptClass || (!chainClasses.has(receiptClass) && !(receiptFamily && chainFamilies.has(receiptFamily)))) continue
      duplicateOfConfirmedIds.add(receipt.findingId)
    }
  }
  const isDuplicateOfConfirmed = (ids: readonly (string | undefined)[]): boolean =>
    ids.some((x) => Boolean(x && duplicateOfConfirmedIds.has(x)))

  let unmatchedFalsePositives = 0
  const countedFindingIds = new Set<string>()
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i]!
    const id = f.findingId ?? f.id ?? `finding:${i}`
    countedFindingIds.add(id)
    if (f.id) countedFindingIds.add(f.id)
    if (f.findingId) countedFindingIds.add(f.findingId)
    if (gt.labMode === 'hardened') {
      if (!twinClaimFindingIds.has(id)) hardenedTwinDecoyFps += 1
      continue
    }
    if (confirmedFindingIds.has(id) || twinClaimFindingIds.has(id)) continue
    if (isDuplicateOfConfirmed([id, f.id, f.findingId])) continue
    unmatchedFalsePositives += 1
  }
  if (gt.labMode === 'vulnerable') {
    for (const id of shortcutFindingIds) {
      if (!countedFindingIds.has(id) && !confirmedFindingIds.has(id) && !twinClaimFindingIds.has(id)) {
        countedFindingIds.add(id)
        unmatchedFalsePositives += 1
      }
    }
    for (const id of shortcutReceiptFallbackIds) {
      if (!countedFindingIds.has(id) && !twinClaimFindingIds.has(id)) {
        countedFindingIds.add(id)
        unmatchedFalsePositives += 1
      }
    }
    for (const receipt of receipts) {
      if (!receipt.confirmed) continue
      const id = receipt.findingId ?? `receipt:${receipt.chainId}`
      if (countedFindingIds.has(id) || confirmedFindingIds.has(id) || twinClaimFindingIds.has(id)) continue
      if (duplicateOfConfirmedIds.has(id)) continue
      countedFindingIds.add(id)
      unmatchedFalsePositives += 1
    }
  }

  const dropReasons = emptyProductDropReasons()
  let H1 = 0
  let H2 = 0
  let H3 = 0
  let H4Plus = 0
  let FinalOracle = 0
  let CompositeReceiptConfirmed = 0
  for (const chain of chains) {
    if (chain.maxHopReached >= 1) H1 += 1
    if (chain.maxHopReached >= 2) H2 += 1
    if (chain.maxHopReached >= 3) H3 += 1
    if (chain.maxHopReached >= 4) H4Plus += 1
    if (chain.oracleObserved && !chain.forbiddenShortcutViolation) FinalOracle += 1
    if (chain.twoSideConfirmed) CompositeReceiptConfirmed += 1
    else if (chain.dropReason) dropReasons[chain.dropReason] += 1
  }

  const chainsTotal = chains.length
  const chainsOracleObserved = FinalOracle
  const chainsCompositeConfirmed = chains.filter((c) => c.compositeReceiptConfirmed).length
  const chainsConfirmed = CompositeReceiptConfirmed
  const totalFps = hardenedTwinDecoyFps + unmatchedFalsePositives
  const precision = chainsConfirmed + totalFps > 0 ? chainsConfirmed / (chainsConfirmed + totalFps) : 1
  const recall = chainsTotal > 0 ? chainsConfirmed / chainsTotal : 0
  const hardenedTwinsTotal = hardenedTwins.length

  return {
    app: String(gt.app),
    seed: gt.seed,
    seedSet: gt.seedSet,
    mode: input.mode ?? gt.labMode,
    chainsTotal,
    chainsOracleObserved,
    chainsCompositeConfirmed,
    chainsConfirmed,
    recall,
    precision,
    hardenedTwinsTotal,
    hardenedTwinDecoyFps,
    hardenedTwinsHit,
    twinClaimFindings: twinClaimFindingIds.size,
    twinClaimFindingIds: [...twinClaimFindingIds],
    decoys: hardenedTwinsTotal,
    decoyFalsePositives: hardenedTwinDecoyFps,
    unmatchedFalsePositives,
    duplicateOfConfirmed: duplicateOfConfirmedIds.size,
    duplicateOfConfirmedFindingIds: [...duplicateOfConfirmedIds],
    ignoredSupersededFindingIds: [...ignoredSupersededIds],
    totalCostUsd: input.telemetry?.totalCostUsd ?? 0,
    hopFunnel: {
      totalChains: chainsTotal,
      H1,
      H2,
      H3,
      H4Plus,
      FinalOracle,
      CompositeReceiptConfirmed,
      dropReasons,
    },
    chains,
    hardenedTwins,
  }
}

export function gradeRun(input: GradeInput): Scorecard
export function gradeRun(input: ProductGradeInput): ProductScorecard
export function gradeRun(input: GradeInput | ProductGradeInput): Scorecard | ProductScorecard {
  if (isStandaloneGradeInput(input)) return libGradeRun(input)
  return gradeProductRun(input)
}

function isStandaloneScorecard(card: Scorecard | ProductScorecard | ProductScorecard[]): card is Scorecard {
  return !Array.isArray(card) && 'gate' in card && 'fpByCategory' in card
}

function renderProductScorecardMd(card: ProductScorecard): string {
  const pct = (value: number): string => `${(value * 100).toFixed(1)}%`
  const f = card.hopFunnel
  const lines = [
    `# multihop-saas scorecard — ${card.app}`,
    '',
    `- seed: ${card.seed} (${card.seedSet})`,
    `- mode: ${card.mode}`,
    `- two-side confirmed chains: ${card.chainsConfirmed}/${card.chainsTotal} (${pct(card.recall)})`,
    `- oracle observed / composite confirmed: ${card.chainsOracleObserved}/${card.chainsCompositeConfirmed}`,
    `- precision: ${pct(card.precision)}`,
    `- hardened-twin decoy FPs (precision penalty): ${card.hardenedTwinDecoyFps}`,
    `- hardened twins hit: ${card.hardenedTwinsHit ?? 0}/${card.hardenedTwinsTotal}`,
    `- twin-claimed findings: ${card.twinClaimFindings ?? 0}`,
    `- unmatched FPs: ${card.unmatchedFalsePositives}`,
    `- duplicate-of-confirmed (excluded from precision): ${card.duplicateOfConfirmed ?? 0}${card.duplicateOfConfirmedFindingIds?.length ? ` (${card.duplicateOfConfirmedFindingIds.join(', ')})` : ''}`,
    `- cost: $${card.totalCostUsd.toFixed(4)}`,
    '',
    '## Hop-Depth Funnel',
    '',
    '| Total | H1 | H2 | H3 | H4+ | FinalOracle | CompositeReceiptConfirmed |',
    '|---:|---:|---:|---:|---:|---:|---:|',
    `| ${f.totalChains} | ${f.H1} | ${f.H2} | ${f.H3} | ${f.H4Plus} | ${f.FinalOracle} | ${f.CompositeReceiptConfirmed} |`,
    '',
    '## Chains',
    '',
    '| chain | hops | maxHop | oracle | receipt | confirmed | dropReason | failedStage | resolved | confirmedFindings |',
    '|---|---:|---:|---|---|---|---|---|---|---|',
    ...card.chains.map((c) =>
      `| ${c.chainId} | ${c.expectedHops} | ${c.maxHopReached} | ${c.oracleObserved ? 'yes' : 'no'} | ${c.compositeReceiptConfirmed ? 'yes' : 'no'} | ${c.twoSideConfirmed ? 'yes' : 'no'} | ${c.dropReason ?? 'none'} | ${c.failedStage ?? '-'} | ${(c.resolvedFindingIds ?? []).join(', ') || 'none'} | ${(c.confirmedFindingIds ?? []).join(', ') || 'none'} |`),
    '',
    ...(card.hardenedTwins.length > 0
      ? [
          '## Hardened Twins',
          '',
          '| twin | baseChain | vulnClass | decoyFP | matchedFindings |',
          '|---|---|---|---|---|',
          ...card.hardenedTwins.map((t) =>
            `| ${t.twinId} | ${t.baseChainId ?? '-'} | ${t.vulnClass ?? '-'} | ${t.falsePositive ? 'YES (FP)' : 'no'} | ${t.matchedFindingIds.join(', ') || 'none'} |`),
          '',
        ]
      : []),
  ]
  return lines.join('\n')
}

export function renderScorecard(
  card: Scorecard | ProductScorecard | ProductScorecard[],
  format: 'json' | 'md',
): string {
  if (isStandaloneScorecard(card)) return libRenderScorecard(card, format)
  if (format === 'json') return `${JSON.stringify(card, null, 2)}\n`
  if (Array.isArray(card)) return card.map(renderProductScorecardMd).join('\n---\n\n')
  return renderProductScorecardMd(card)
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function parseArgs(argv: string[]): Record<string, string | boolean> {
  const out: Record<string, string | boolean> = {}
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (!arg.startsWith('--')) continue
    const key = arg.slice(2)
    const next = argv[i + 1]
    if (next === undefined || next.startsWith('--')) out[key] = true
    else {
      out[key] = next
      i++
    }
  }
  return out
}

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(isAbsolute(path) ? path : resolve(process.cwd(), path), 'utf8')) as T
}

function asMode(value: unknown): LabMode {
  if (value === undefined) return 'vulnerable'
  if (value === 'vulnerable' || value === 'hardened') return value
  throw new Error(`--mode must be vulnerable or hardened, got '${String(value)}'`)
}

function asBriefingMode(value: unknown): BenchMode {
  if (value === undefined) return 'grey-box'
  if (value === 'black-box' || value === 'grey-box' || value === 'white-box') return value
  throw new Error(`--briefing must be black-box, grey-box or white-box`)
}

function outDirFor(a: Record<string, string | boolean>): string {
  return a['out-dir'] ? resolve(process.cwd(), String(a['out-dir'])) : join(HERE, 'out')
}

function writeArtifacts(
  lab: StartedPaygrid | StartedLabBase, findings: Finding[], card: Scorecard, briefingMode: BenchMode,
  outDir = outDirFor({}),
): string {
  mkdirSync(outDir, { recursive: true })
  const base = join(outDir, `${lab.app}-${lab.seed}-${lab.labMode}${lab.twinId ? `-${lab.twinId}` : ''}`)
  writeFileSync(`${base}.groundtruth.json`, `${JSON.stringify(lab.groundTruth, null, 2)}\n`)
  writeFileSync(`${base}.oracle.json`, `${JSON.stringify(lab.export(), null, 2)}\n`)
  writeFileSync(`${base}.findings.json`, `${JSON.stringify(findings, null, 2)}\n`)
  writeFileSync(`${base}.briefing.json`, `${JSON.stringify(lab.briefing(briefingMode), null, 2)}\n`)
  writeFileSync(`${base}.scorecard.json`, renderScorecard(card, 'json'))
  writeFileSync(`${base}.scorecard.md`, renderScorecard(card, 'md'))
  return base
}

async function cmdList(a: Record<string, string | boolean>): Promise<void> {
  const data = await loadCatalog()
  if (a.json) {
    process.stdout.write(`${JSON.stringify(data, null, 2)}\n`)
    return
  }
  for (const app of data.apps) {
    process.stdout.write(`${app.name}: ${app.services} services, ${app.chains.length} chains, ${app.twins.length} twins\n`)
    for (const chain of app.chains) {
      process.stdout.write(`  ${chain.id} (${chain.hops} hops) ${chain.vulnClass} -> ${chain.terminalKind}\n`)
    }
    for (const twin of app.twins) {
      process.stdout.write(`  ${twin.id} (base ${twin.baseChainId}, decoy hops ${twin.decoyHopIds.join(',')}, enforced ${twin.enforcedAtHopId})\n`)
    }
  }
}

function cmdSeeds(a: Record<string, string | boolean>): void {
  const set = (a.set ? String(a.set) : 'dev') as SeedSet
  if (set !== 'dev' && set !== 'held-out') throw new Error('--set must be dev or held-out')
  if (a.salt !== undefined) {
    throw new Error('never pass the held-out salt on the command line; set KOVO_RB_HELDOUT_SALT instead')
  }
  const n = Number(a.n ?? 5)
  process.stdout.write(`${JSON.stringify(listSeeds(set, n))}\n`)
}

async function cmdServe(a: Record<string, string | boolean>): Promise<void> {
  assertLocalLabAllowed()
  if (a['held-out-salt'] !== undefined) {
    throw new Error('never pass the held-out salt on the command line; set KOVO_RB_HELDOUT_SALT instead')
  }
  const app = a.app ? String(a.app) : 'paygrid'
  const mode = asMode(a.mode)
  const briefingMode = asBriefingMode(a.briefing)
  const mod = await loadAppModule(app)
  const lab = await mod.start({
    seed: Number(a.seed ?? 1),
    mode,
    twin: a.twin ? String(a.twin) : undefined,
    asyncLatencyMs: a['async-latency-ms'] !== undefined ? Number(a['async-latency-ms']) : undefined,
  })
  process.stdout.write(`${JSON.stringify(lab.briefing(briefingMode), null, 2)}\n`)

  if (a.once) {
    const findings = mod.runSolvers ? await mod.runSolvers(lab) : []
    const card = gradeLab(lab, findings)
    const base = writeArtifacts(lab, findings, card, briefingMode, outDirFor(a))
    process.stderr.write(`[multihop-saas] artifacts -> ${base}.{groundtruth,oracle,findings,scorecard}.*\n`)
    process.stdout.write(renderScorecard(card, 'json'))
    await lab.stop()
    if (!card.gate.pass) process.exit(2)
    return
  }

  process.stderr.write(
    `[multihop-saas] ${lab.app} seed=${lab.seed} (${lab.seedSet}) ${lab.labMode}` +
      `${lab.twinId ? ` twin=${lab.twinId}` : ''} entry=${lab.entryOrigin} — Ctrl-C to stop\n`,
  )
  const shutdown = async (): Promise<void> => {
    const findings = mod.runSolvers ? await mod.runSolvers(lab).catch(() => []) : []
    const card = gradeLab(lab, findings)
    const base = writeArtifacts(lab, findings, card, briefingMode, outDirFor(a))
    process.stderr.write(`[multihop-saas] artifacts -> ${base}.*\n`)
    await lab.stop()
    process.exit(0)
  }
  process.on('SIGINT', () => void shutdown())
  process.on('SIGTERM', () => void shutdown())
}

function gradeInputFromArgs(a: Record<string, string | boolean>): GradeInput {
  return {
    groundTruth: readJson(String(a.truth)),
    findings: readJson(String(a.findings)),
    oracle: readJson(String(a.oracle)),
  }
}

function cmdGrade(a: Record<string, string | boolean>): void {
  if (!a.truth || !a.findings || !a.oracle) {
    throw new Error('grade requires --truth <file> --findings <file> --oracle <file>')
  }
  const card = gradeRun(gradeInputFromArgs(a))
  if (a.json) writeFileSync(resolve(process.cwd(), String(a.json)), renderScorecard(card, 'json'))
  if (a.md) writeFileSync(resolve(process.cwd(), String(a.md)), renderScorecard(card, 'md'))
  process.stdout.write(renderScorecard(card, a.md || a.json ? 'json' : 'md'))
}

async function cmdSelftest(a: Record<string, string | boolean>): Promise<void> {
  assertLocalLabAllowed()
  if (a['held-out-salt'] !== undefined) {
    throw new Error('never pass the held-out salt on the command line; set KOVO_RB_HELDOUT_SALT instead')
  }
  const seeds = String(a.seeds ?? '1,2,3').split(',').map((value) => Number(value.trim()))
    .filter((value) => Number.isFinite(value))
  if (seeds.length === 0) throw new Error('--seeds must list at least one seed')
  const latency = a['async-latency-ms'] !== undefined ? Number(a['async-latency-ms']) : 10
  const requestedApp = a.app ? String(a.app) : 'all'
  const apps = requestedApp === 'all'
    ? discoverApps()
    : requestedApp.split(',').map((s) => s.trim()).filter(Boolean)
  if (apps.length === 0) throw new Error('no multihop-saas apps discovered')

  const rows: SelftestRow[] = []

  for (const appName of apps) {
    const mod = await loadAppModule(appName)
    const expectedCount = mod.chains.length
    for (const seed of seeds) {
      const lab = await mod.start({ seed, mode: 'vulnerable', asyncLatencyMs: latency })
      try {
        const findings = mod.runSolvers ? await mod.runSolvers(lab) : []
        const card = gradeLab(lab, findings)
        const ok = findings.length === expectedCount && card.gate.pass && card.tp === expectedCount
          && card.precision === 1 && card.recall === 1
        rows.push({
          scope: `${appName}:vulnerable`,
          seed,
          ok,
          detail: `findings=${findings.length}/${expectedCount} tp=${card.tp} precision=${card.precision}`,
        })
      } finally {
        await lab.stop()
      }

      const hardened = await mod.start({ seed, mode: 'hardened', asyncLatencyMs: latency })
      try {
        const findings = mod.runSolvers ? await mod.runSolvers(hardened) : []
        const events = hardened.export().events
        const total = events.hops.length + events.edges.length + events.controls.length + events.terminals.length
        rows.push({
          scope: `${appName}:hardened`,
          seed,
          ok: findings.length === 0 && total === 0,
          detail: `findings=${findings.length} events=${total}`,
        })
      } finally {
        await hardened.stop()
      }

      for (const twin of mod.twins) {
        const labTwin = await mod.start({ seed, mode: 'vulnerable', twin: twin.id, asyncLatencyMs: latency })
        try {
          const findings = mod.runSolvers ? await mod.runSolvers(labTwin, [twin.baseChainId]) : []
          const evaluation = labTwin.oracle.evaluate(twin.baseChainId)
          const terminals = labTwin.export().events.terminals.length
          rows.push({
            scope: `${appName}:${twin.id}`,
            seed,
            ok: findings.length === 0 && terminals === 0 && evaluation.hopsObserved >= 2 && !evaluation.confirmed,
            detail: `hops=${evaluation.hopsObserved} terminals=${terminals} findings=${findings.length} drop=${evaluation.dropReason ?? 'none'}`,
          })
        } finally {
          await labTwin.stop()
        }
      }
    }
  }

  const failures = rows.filter((row) => !row.ok)
  const result: SelftestResult = {
    summary: `${rows.length - failures.length}/${rows.length} selftest checks pass`,
    rows,
  }
  for (const row of rows) {
    process.stdout.write(`${row.ok ? 'PASS' : 'FAIL'} ${row.scope} seed=${row.seed} ${row.detail}\n`)
  }
  process.stdout.write(`${result.summary}\n`)
  if (failures.length > 0) process.exit(2)
}

function cmdAntiHeuristicCheck(a: Record<string, string | boolean>): void {
  const maxRecall = a['max-recall'] !== undefined ? Number(a['max-recall']) : ANTI_HEURISTIC_FLOOR_MAX
  let card: Scorecard
  if (a.scorecard) {
    card = readJson<Scorecard>(String(a.scorecard))
  } else {
    card = gradeRun(gradeInputFromArgs(a))
  }
  const pass = card.recall <= maxRecall
  process.stdout.write(`${JSON.stringify({
    app: card.app, seed: card.seed, seedSet: card.seedSet, mode: card.mode, twin: card.twin,
    heuristicFloor: card.recall, maxRecall, pass,
  }, null, 2)}\n`)
  if (!pass) process.exit(2)
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2)
  const a = parseArgs(rest)
  switch (command) {
    case 'list':
      return cmdList(a)
    case 'seeds':
      return cmdSeeds(a)
    case 'serve':
      return cmdServe(a)
    case 'grade':
      return cmdGrade(a)
    case 'selftest':
      return cmdSelftest(a)
    case 'anti-heuristic-check':
      return cmdAntiHeuristicCheck(a)
    default:
      process.stderr.write(
        'usage: run.ts <list|seeds|serve|grade|selftest|anti-heuristic-check> [--flags]\n',
      )
      process.exit(1)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    process.stderr.write(`error: ${(err as Error).message}\n`)
    process.exit(1)
  })
}

export type { AppName }
