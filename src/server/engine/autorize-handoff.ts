/**
 * C24 Pass 2: the `$0` Autorize -> swarm handoff. `RunSession` finishes the shared Autorize replay/confirm stage BEFORE
 * the swarm launches, so the engine reads a frozen `AutorizeAnomalyDossier[]` + the run's Plane-1 `CapturedWireVault`:
 *
 *   - `planAutorizeWorkUnits`: every unconfirmed dossier becomes a Tier-0 `autorize/<transport>/<operation>` work unit
 *     (one per origin + operation, scheduled ahead of every generic route-module unit) whose brief carries the
 *     structured replay arms (`templateId`, owner / probe / anon / attacker-baseline exchange ids, `missingForKernel`);
 *   - `autorizeLiveWireAnomalies` / `autorizeAnomalyTags`: the same dossiers as the Persona World State
 *     `autorize_anomalies` lane and as `ctx.captured({ anomalyOnly: true })` tags;
 *   - `capturedTrpcProtocolFrames`: captured tRPC frames for the Turn-1 `trpcSuperjson` detection.
 * Pure structural logic over host-recorded state (never a model claim, zero app vocabulary).
 */
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { CapturedAnomalyTag } from '../verify/rpc/explore-rpc-captured.ts'
import type { ExploreProtocolFrame } from '../verify/rpc/explore-rpc-protocol.ts'
import type { LiveWireAnomaly } from './app-knowledge-briefing.ts'
import type { AutorizeAnomalyDossier } from './autorize-confirm.ts'
import { swarmClaimKey, type SwarmWorkUnit } from './swarm-blackboard.ts'

/** Prefix of the Tier-0 Autorize anomaly units (one per origin x captured operation). */
export const SWARM_AUTORIZE_UNIT_PREFIX = 'autorize/'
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

/**
 * Tier-0 units: one per in-scope (origin, operation) with at least one unconfirmed dossier, in dossier order. The brief
 * carries every dossier's structured arms so the hunter replays the captured template instead of re-discovering it.
 */
export function planAutorizeWorkUnits(
  origins: readonly string[],
  dossiers: readonly AutorizeAnomalyDossier[],
): SwarmWorkUnit[] {
  const inScope = new Set(origins.map(o => o.toLowerCase()))
  const groups = new Map<
    string,
    { origin: string; module: string; items: AutorizeAnomalyDossier[] }
  >()
  for (const d of unconfirmedAutorizeDossiers(dossiers)) {
    const origin = d.origin.toLowerCase()
    if (!inScope.has(origin)) continue
    const module = autorizeUnitModuleOf(d)
    const key = swarmClaimKey(origin, module)
    const group = groups.get(key) ?? { origin, module, items: [] }
    group.items.push(d)
    groups.set(key, group)
  }
  return [...groups.entries()].map(([claimKey, g]) => {
    const head = g.items[0]!
    return {
      origin: g.origin,
      module: g.module,
      claimKey,
      brief: [
        `Tier-0 Autorize anomaly on ${g.origin}: ${head.operationKey} [${head.transport}] — ${g.items.length} host-replayed ` +
          'differential(s) the $0 stage could NOT kernel-confirm. Settle each one:',
        ...g.items.map(dossierBlock),
        `Replay the captured template in run_sandbox_script with ctx.replay("${head.captureId}", { persona: "` +
          `${head.attackerPersona}" }) (ctx.prove.* also accepts { captureId }), supply the missing kernel evidence, ` +
          'and settle with ONE verify_finding verdict.',
      ].join('\n'),
    }
  })
}
