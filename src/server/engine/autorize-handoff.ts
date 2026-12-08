/**
 * C24 Pass 2: the `$0` Autorize -> swarm handoff. `RunSession` finishes the shared Autorize replay/confirm stage BEFORE
 * the swarm launches, so the engine reads a frozen `AutorizeAnomalyDossier[]` + the run's Plane-1 `CapturedWireVault`:
 *
 *   - `planAutorizeWorkUnits`: unconfirmed dossiers become Tier-0 `autorize/<transport>/...` work units (scheduled ahead
 *     of every generic route-module unit) coalesced by `(origin, transport, resourcePrefix)` into dense 4-8 operation
 *     units (a lone operation keeps its `autorize/<transport>/<operation>` unit) whose brief carries every dossier's
 *     structured replay arms (`templateId`, owner / probe / anon / attacker-baseline exchange ids, `missingForKernel`);
 *   - `autorizeLiveWireAnomalies` / `autorizeAnomalyTags`: the same dossiers as the Persona World State
 *     `autorize_anomalies` lane and as `ctx.captured({ anomalyOnly: true })` tags;
 *   - `capturedTrpcProtocolFrames`: captured tRPC frames for the Turn-1 `trpcSuperjson` detection.
 *   - `unreachedAnomalyDossiers` / `autorizeDifferentialLeads` (C32 W1): EVERY unconfirmed Plane-1 anomaly survives a
 *     deadline-cut stage as a dossier (the confirmation stage never reached it) and as an `ExecutableLeadInput`.
 * Pure structural logic over host-recorded state (never a model claim, zero app vocabulary).
 */
import { SWARM_AUTORIZE_COALESCE } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { CapturedAnomalyTag } from '../verify/rpc/explore-rpc-captured.ts'
import type { ExploreProtocolFrame } from '../verify/rpc/explore-rpc-protocol.ts'
import type { LiveWireAnomaly } from './app-knowledge-briefing.ts'
import type { AutorizeAnomalyDossier } from './autorize-confirm.ts'
import { makeAutorizeDossier } from './autorize-confirm-helpers.ts'
import type { AutorizeAnomaly, AutorizeAnomalyKind } from './autorize-diff.ts'
import type { ExecutableLeadInput } from './engine-types.ts'
import { swarmClaimKey, type SwarmWorkUnit } from './swarm-blackboard.ts'
import { SWARM_LANE_UNIT_PREFIXES } from './swarm-lane-scheduler.ts'
import { renderWorkClassLeaseLine, resolveWorkClassLease } from './swarm-turn-leases.ts'

/** Prefix of the Tier-0 Autorize anomaly units (owned by the swarm lane registry). */
export const SWARM_AUTORIZE_UNIT_PREFIX = SWARM_LANE_UNIT_PREFIXES.autorize
/** Seam counter: Tier-0 `autorize/*` units the swarm scheduled from the pre-swarm dossiers. */
export const AUTORIZE_HANDOFF_TIER0_UNITS = 'autorize.handoff.tier0_units_scheduled'

/** Dossiers a hunter still has to settle (kernel-confirmed ones are already persisted findings). */
export const unconfirmedAutorizeDossiers = (
  dossiers: readonly AutorizeAnomalyDossier[],
): AutorizeAnomalyDossier[] => dossiers.filter(d => d.status !== 'confirmed')

export const isAutorizeUnitModule = (module: string): boolean =>
  module.startsWith(SWARM_AUTORIZE_UNIT_PREFIX)

/** `autorize/<transport>/<operationKey>` (whitespace folded so the claim key stays one token per segment). */
export function autorizeUnitModuleOf(
  d: Pick<AutorizeAnomalyDossier, 'transport' | 'operationKey'>,
): string {
  return `${SWARM_AUTORIZE_UNIT_PREFIX}${d.transport}/${d.operationKey.trim().split(' ').filter(Boolean).join('_')}`
}

/** `ctx.captured({ anomalyOnly: true })` tags: the dossier's captured owner frame and its anomaly kind. */
export function autorizeAnomalyTags(
  dossiers: readonly AutorizeAnomalyDossier[],
): CapturedAnomalyTag[] {
  return unconfirmedAutorizeDossiers(dossiers).map(d => ({
    captureId: d.captureId,
    diffClass: d.kind,
  }))
}

/** Persona World State `autorize_anomalies` rows (attacker persona + every arm exchange id). */
export function autorizeLiveWireAnomalies(
  dossiers: readonly AutorizeAnomalyDossier[],
): LiveWireAnomaly[] {
  return unconfirmedAutorizeDossiers(dossiers).map(d => ({
    captureId: d.captureId,
    operationKey: d.operationKey,
    diffClass: d.kind,
    persona: d.attackerPersona,
    exchangeIds: [...new Set(d.hostExchangeIds)],
  }))
}

/** Captured tRPC templates as protocol-detection frames (`detectTrpcSuperjson` input). */
export function capturedTrpcProtocolFrames(
  vault: Pick<CapturedWireVaultPort, 'listTemplates'>,
): ExploreProtocolFrame[] {
  return vault.listTemplates({ transport: 'trpc' }).map(f => ({
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    headers: f.requestHeaders,
    body: f.rawRequestBody,
    responseBody: f.rawResponseBody,
    transport: 'trpc',
  }))
}

const armRow = (d: AutorizeAnomalyDossier): string => {
  const a = d.armExchangeIds
  return [
    `templateId=${d.captureId}`,
    `ownerExchangeId=${a.owner ?? 'none'}`,
    `probeExchangeId=${a.probe}`,
    `anonExchangeId=${a.anon}`,
    `attackerBaselineExchangeId=${a.attackerBaseline ?? 'none'}`,
  ].join(' ')
}

function dossierBlock(d: AutorizeAnomalyDossier): string {
  return [
    `- dossier ${d.dossierId} kind=${d.kind} status=${d.status}: attacker ${d.attackerPersona} (tenant ` +
      `${d.attackerTenant}) vs owner ${d.ownerPersona} (tenant ${d.victimTenant}) ${d.method} ${d.pathAndQuery}`,
    `  ${armRow(d)}`,
    `  missingForKernel=${d.rejectedBy ?? 'none'}: ${d.reason}`,
    ...(d.nextStepHint ? [`  next: ${d.nextStepHint}`] : []),
  ].join('\n')
}

/** Seam counter: multi-operation Autorize units created by resource-grouped coalescing. */
export const AUTORIZE_UNIT_COALESCE_GROUPS = 'swarm.unit_coalesce.autorize_groups_created'

/** One multi-operation Autorize unit created by resource-grouped coalescing. */
interface AutorizeCoalescedGroup {
  readonly module: string
  readonly operations: number
}

/** One captured operation (origin x transport x operation) with every unconfirmed dossier on it. */
interface AutorizeOpEntry {
  readonly origin: string
  readonly module: string
  readonly claimKey: string
  readonly prefix: string
  readonly items: AutorizeAnomalyDossier[]
}

const PARAM_SEGMENT = /^(?::|\{|\[|\*|\d+$)/
const foldToken = (s: string): string => s.trim().split(' ').filter(Boolean).join('_')

/** Leading static path segments (dotted RPC procedures fold to their router) up to `resourcePrefixDepth`. */
export function autorizeResourcePrefix(d: Pick<AutorizeAnomalyDossier, 'pathTemplate'>): string {
  const out: string[] = []
  for (const seg of d.pathTemplate.split('?')[0]!.split('/').filter(Boolean)) {
    if (PARAM_SEGMENT.test(seg) || out.length >= SWARM_AUTORIZE_COALESCE.resourcePrefixDepth) break
    out.push(foldToken(seg.split('.')[0]!))
  }
  return out.filter(Boolean).join('/') || '_root'
}

/** Split `items` into `ceil(n / max)` contiguous chunks whose sizes differ by at most one. */
function balancedChunks<T>(items: readonly T[], max: number): T[][] {
  const k = Math.ceil(items.length / max)
  const out: T[][] = []
  for (let i = 0, at = 0; i < k; i++) {
    const size = Math.floor(items.length / k) + (i < items.length % k ? 1 : 0)
    out.push(items.slice(at, (at += size)))
  }
  return out
}

/**
 * Pack one origin x transport's operations: each resource group with >= `minOpsPerUnit` ops is its own (balanced, <=
 * `maxOpsPerUnit`) unit set; sparse groups pool in resource order, and a residual pool below the floor joins the
 * smallest unit with room (else stays its own unit — a transport with < `minOpsPerUnit` ops cannot be denser).
 */
function packAutorizeOps(entries: readonly AutorizeOpEntry[]): AutorizeOpEntry[][] {
  const { minOpsPerUnit: lo, maxOpsPerUnit: hi } = SWARM_AUTORIZE_COALESCE
  const buckets = new Map<string, AutorizeOpEntry[]>()
  for (const e of entries) buckets.set(e.prefix, [...(buckets.get(e.prefix) ?? []), e])
  const packs: AutorizeOpEntry[][] = []
  const sparse: AutorizeOpEntry[] = []
  for (const key of [...buckets.keys()].sort()) {
    const bucket = buckets.get(key)!
    if (bucket.length < lo) sparse.push(...bucket)
    else packs.push(...balancedChunks(bucket, hi))
  }
  if (sparse.length >= lo) return [...packs, ...balancedChunks(sparse, hi)]
  if (sparse.length === 0) return packs
  const host = packs
    .filter(p => p.length + sparse.length <= hi)
    .sort((a, b) => a.length - b.length)[0]
  if (host) host.push(...sparse)
  else packs.push(sparse)
  return packs
}

const replayLine = (head: AutorizeAnomalyDossier): string =>
  `Replay the captured template in run_sandbox_script with ctx.replay("${head.captureId}", { persona: "` +
  `${head.attackerPersona}" }) (ctx.prove.* also accepts { captureId }), supply the missing kernel evidence, ` +
  'and settle with ONE verify_finding verdict.'

function singleOpUnit(e: AutorizeOpEntry): SwarmWorkUnit {
  const head = e.items[0]!
  return {
    origin: e.origin,
    module: e.module,
    claimKey: e.claimKey,
    brief: [
      `Tier-0 Autorize anomaly on ${e.origin}: ${head.operationKey} [${head.transport}] — ${e.items.length} host-replayed ` +
        'differential(s) the $0 stage could NOT kernel-confirm. Settle each one:',
      ...e.items.map(dossierBlock),
      replayLine(head),
      renderWorkClassLeaseLine(resolveWorkClassLease({ module: e.module })),
    ].join('\n'),
  }
}

function coalescedUnit(pack: readonly AutorizeOpEntry[], used: Set<string>): SwarmWorkUnit {
  const first = pack[0]!
  const transport = first.items[0]!.transport
  const prefixes = [...new Set(pack.map(e => e.prefix))]
  const resource = prefixes.length === 1 ? prefixes[0]! : `${prefixes[0]}+${prefixes.length - 1}`
  const stem = `${SWARM_AUTORIZE_UNIT_PREFIX}${transport}/${resource}~${pack.length}ops`
  let module = stem
  for (let n = 2; used.has(module); n++) module = `${stem}~${n}`
  used.add(module)
  const dossiers = pack.reduce((sum, e) => sum + e.items.length, 0)
  return {
    origin: first.origin,
    module,
    claimKey: swarmClaimKey(first.origin, module),
    brief: [
      `Tier-0 Autorize anomaly group on ${first.origin} [${transport}] resource ${prefixes.join(', ')}: ${pack.length} ` +
        `operations, ${dossiers} host-replayed differential(s) the $0 stage could NOT kernel-confirm. Settle each one:`,
      ...pack.flatMap(e => [
        `## ${e.items[0]!.operationKey}`,
        ...e.items.map(dossierBlock),
        replayLine(e.items[0]!),
      ]),
      renderWorkClassLeaseLine(resolveWorkClassLease({ module })),
    ].join('\n'),
  }
}

/**
 * Tier-0 units over every in-scope unconfirmed dossier, coalesced per `(origin, transport, resourcePrefix)` into dense
 * `SWARM_AUTORIZE_COALESCE` operation units (first-seen origin x transport order). Every operation's dossiers land in
 * exactly one brief; a lone operation keeps its legacy single-op unit. Each multi-op unit is reported through
 * `onCoalesced` (the swarm coordinator emits it as `swarm.unit_coalesce.autorize_groups_created`).
 */
export function planAutorizeWorkUnits(
  origins: readonly string[],
  dossiers: readonly AutorizeAnomalyDossier[],
  opts: { readonly onCoalesced?: (group: AutorizeCoalescedGroup) => void } = {},
): SwarmWorkUnit[] {
  const inScope = new Set(origins.map(o => o.toLowerCase()))
  const ops = new Map<string, AutorizeOpEntry>()
  for (const d of unconfirmedAutorizeDossiers(dossiers)) {
    const origin = d.origin.toLowerCase()
    if (!inScope.has(origin)) continue
    const module = autorizeUnitModuleOf(d)
    const claimKey = swarmClaimKey(origin, module)
    const entry = ops.get(claimKey) ?? {
      origin,
      module,
      claimKey,
      prefix: autorizeResourcePrefix(d),
      items: [],
    }
    entry.items.push(d)
    ops.set(claimKey, entry)
  }
  const partitions = new Map<string, AutorizeOpEntry[]>()
  for (const e of ops.values()) {
    const key = `${e.origin} ${e.items[0]!.transport}`
    partitions.set(key, [...(partitions.get(key) ?? []), e])
  }
  const used = new Set<string>()
  return [...partitions.values()].flatMap(packAutorizeOps).map(pack => {
    if (pack.length === 1) return singleOpUnit(pack[0]!)
    const unit = coalescedUnit(pack, used)
    opts.onCoalesced?.({ module: unit.module, operations: pack.length })
    return unit
  })
}

/** Rejection code of a dossier the confirmation stage never reached (stage deadline / stop before its attempt). */
export const AUTORIZE_UNREACHED_REJECTION = 'pre_swarm_confirm_unreached'

const anomalyIdentity = (
  a: Pick<AutorizeAnomaly, 'kind' | 'captureId' | 'attackerPersona' | 'operationKey'>,
): string => `${a.kind}|${a.captureId}|${a.attackerPersona}|${a.operationKey}`

/**
 * Dossiers for every replay anomaly the confirmation stage settled NO dossier for (it stopped first): unconfirmed by
 * construction, carrying the anomaly's structured replay arms, so no host-replayed differential is ever dropped.
 */
export function unreachedAnomalyDossiers(
  anomalies: readonly AutorizeAnomaly[],
  settled: readonly AutorizeAnomalyDossier[],
): AutorizeAnomalyDossier[] {
  const seen = new Set(settled.map(anomalyIdentity))
  const out: AutorizeAnomalyDossier[] = []
  for (const a of anomalies) {
    const id = anomalyIdentity(a)
    if (seen.has(id)) continue
    seen.add(id)
    const { owner, variant, anon, ownCtx } = a.hostExchangeIds
    out.push(
      makeAutorizeDossier(a, {
        status: 'rejected',
        hostExchangeIds: [owner, variant, anon, ownCtx].filter((x): x is string => Boolean(x)),
        rejectedBy: AUTORIZE_UNREACHED_REJECTION,
        reason:
          'Host-replayed differential the pre-swarm confirmation stage did not reach before its deadline.',
        nextStepHint: `Replay ${a.captureId} via ctx.replay and settle with ONE verify_finding verdict.`,
      }),
    )
  }
  return out
}

/** Structural anomaly-kind -> lead vuln class (closed enum map, no vocabulary). */
const LEAD_VULN_CLASS: Readonly<Record<AutorizeAnomalyKind, string>> = {
  ANOMALY_CROSS_TENANT_READ: 'cross_tenant_data_access',
  ANOMALY_TENANT_HEADER_SWAP: 'cross_tenant_data_access',
  ANOMALY_CROSS_TENANT_WRITE: 'cross_tenant_write',
  ANOMALY_INTRA_TENANT_RBAC: 'bfla',
  ANOMALY_UNAUTHENTICATED_EXPOSURE: 'missing_authentication',
}

/** Differential leads (`MatrixSweepResult.leadsProduced`): one per unconfirmed dossier, `authz` oracle. */
export function autorizeDifferentialLeads(
  dossiers: readonly AutorizeAnomalyDossier[],
): ExecutableLeadInput[] {
  return unconfirmedAutorizeDossiers(dossiers).map(d => ({
    id: d.dossierId,
    operationKey: d.operationKey,
    origin: d.origin,
    method: d.method,
    pathTemplate: d.pathTemplate,
    vulnClass: LEAD_VULN_CLASS[d.kind],
    targetOracle: 'authz',
    requiredPersonas: [d.ownerPersona, d.attackerPersona],
    summary:
      `${d.kind} ${d.method} ${d.pathTemplate}: ${d.attackerPersona} vs owner ${d.ownerPersona} ` +
      `(missingForKernel=${d.rejectedBy ?? 'none'})`,
    source: 'autorize_pre_swarm',
  }))
}
