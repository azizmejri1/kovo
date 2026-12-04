/**
 * Council 7 Plan B2: Option-7 asset frontier wiring (FrontierStore/MemoryFrontier + FrontierLedger + focused selection).
 *
 * The Option-7 asset-owner path used to iterate the triage wave with a bare `nextIdx++` cursor: assets beyond the
 * triage wave size (`DEFAULT_MAX_ASSETS`) and every operation they carried left the run without a trace. `AssetFrontier`
 * makes that path conservation-accounted:
 *
 *   - every triaged asset (selected wave + omitted tail) and every operation of the triaged surface is discovered in a
 *     `FrontierLedger` (`asset` / `operation` lanes, keyed `lane x protocol x source`);
 *   - wave assets are queued on a `FrontierBacking` (`MemoryFrontier`, or the durable SQLite `FrontierStore` when a run
 *     database is supplied) and pulled best-first by `selectNext()`; the scores reproduce the triage wave order exactly,
 *     so the default (flag-off) run is behavior-identical to the legacy cursor;
 *   - the omitted tail is `droppedByArbitraryCap[TRIAGE_DEFAULT_MAX_ASSETS]` by default (visible, attributable, never
 *     silent) and stays QUEUED under `KOVO_FRONTIER_V2=1`, where the frontier drains it after the wave until a physical
 *     run envelope (deadline / USD / requests / abort) stops the run;
 *   - an asset whose dossier holds exactly one code-audit hypothesis is selected as a FOCUSED 1-item dossier
 *     (`renderAssetOwnerSystemPrompt` renders the complete local context for it).
 *
 * `matrixSweepFrontierCoverage` is the shared slot-frontier projection: BOTH the `--no-llm` cutover and the agentic
 * Option-7 matrix sweep run `executeMatrixSweep` and report its slot accounting through `formatMatrixSweepSummary`, which
 * calls this one projection (seam parity: neither mode can silently lose slots the other accounts for).
 */
import type { DatabaseSync } from 'node:sqlite'
import type { AssetTriageResult, CrownJewelAsset } from './asset-triage.ts'
import { FrontierConservationError, FrontierLedger, type FrontierCoverageSnapshot, type FrontierStopReason } from './frontier-ledger.ts'
import type { MatrixSweepResult } from './matrix-sweep.ts'
import type { GridRoute } from './proxy-grid.ts'
import { frontierProtocol, FrontierStore, MemoryFrontier, type FrontierBacking } from '../storage/repos/frontier-store.ts'

export const KOVO_FRONTIER_V2_ENV = 'KOVO_FRONTIER_V2'

/** `KOVO_FRONTIER_V2=1|true|on` drains the omitted triage tail (default OFF until the Layer-1/Layer-2 flip gate passes). */
export function isFrontierV2Enabled(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  const raw = (env[KOVO_FRONTIER_V2_ENV] ?? '').trim().toLowerCase()
  return raw === '1' || raw === 'true' || raw === 'on' || raw === 'yes'
}

export const ASSET_FRONTIER_LANE = 'asset'
export const OPERATION_FRONTIER_LANE = 'operation'
/** Legacy count cap (`asset-triage.ts` `DEFAULT_MAX_ASSETS` wave size) that drops the omitted tail while V2 is off. */
export const TRIAGE_WAVE_CAP_ID = 'TRIAGE_DEFAULT_MAX_ASSETS'
const TRIAGE_SOURCE = 'triage'
const QUEUED = 'queued', IN_FLIGHT = 'in_flight', DONE = 'done', DROPPED = 'dropped'

/** Canonical operation key of a route (Operation IR key when known, else `METHOD /path`). */
export function routeOperationKey(route: Pick<GridRoute, 'operationKey' | 'method' | 'pathTemplate'>): string {
  return route.operationKey?.trim() || `${route.method.toUpperCase()} ${route.pathTemplate}`
}

/** Ledger id of one operation of the triaged surface (origin-qualified so multi-origin twins stay distinct). */
export function operationFrontierId(route: Pick<GridRoute, 'origin' | 'operationKey' | 'method' | 'pathTemplate'>): string {
  return `op:${route.origin.trim().toLowerCase()} ${routeOperationKey(route)}`
}

const assetFrontierId = (assetId: string): string => `asset:${assetId}`

function assetProtocol(asset: CrownJewelAsset): string {
  const protocols = new Set(asset.routes.map(r => frontierProtocol(routeOperationKey(r))))
  return protocols.size === 1 ? [...protocols][0]! : protocols.size === 0 ? 'none' : 'mixed'
}

/** Omitted triage cards run hypothesis-free: their hypotheses were already carried into the selected wave. */
function withoutCarriedHypotheses(asset: CrownJewelAsset): CrownJewelAsset {
  const { codeAuditHypotheses: _carried, ...rest } = asset
  return rest
}

export interface AssetFrontierOptions {
  readonly triage: Pick<AssetTriageResult, 'assets' | 'omittedAssetCards'>
  /** Drain the omitted tail instead of dropping it at the legacy wave cap (default `isFrontierV2Enabled()`). */
  readonly frontierV2?: boolean
  /** Explicit backing (wins over `store`); default: the unbounded in-memory twin. */
  readonly backing?: FrontierBacking<AssetFrontierPayload>
  /** Durable SQLite frontier (`node:sqlite` handle or path + run id). */
  readonly store?: AssetFrontierStoreOptions
}

export interface AssetFrontierStoreOptions { readonly db: DatabaseSync | string; readonly runId: string }

export interface AssetFrontierPayload { readonly assetId: string; readonly focused: boolean }

export interface AssetFrontierSelection {
  readonly asset: CrownJewelAsset
  /** Exactly one code-audit hypothesis: the asset owner gets the complete focused 1-item dossier. */
  readonly focused: boolean
}

export interface AssetFrontierSnapshot {
  readonly assets: FrontierCoverageSnapshot
  readonly operations: FrontierCoverageSnapshot
  readonly frontierV2: boolean
  readonly focusedSelections: number
}

/**
 * Conservation-accounted asset frontier for the Option-7 asset-owner loop. `selectNext()` is synchronous, so concurrent
 * asset workers pull distinct assets exactly like the legacy shared cursor.
 */
export class AssetFrontier {
  readonly frontierV2: boolean
  /** One conservation law per lane: assets and the operations they carry. */
  readonly assetLedger = new FrontierLedger()
  readonly operationLedger = new FrontierLedger()
  private readonly backing: FrontierBacking<AssetFrontierPayload>
  private readonly assets = new Map<string, CrownJewelAsset>()
  private readonly opsByAsset = new Map<string, string[]>()
  private focusedSelections = 0

  constructor(options: AssetFrontierOptions) {
    this.frontierV2 = options.frontierV2 ?? isFrontierV2Enabled()
    this.backing = options.backing
      ?? (options.store ? new FrontierStore<AssetFrontierPayload>({ db: options.store.db, runId: options.store.runId, pullLane: ASSET_FRONTIER_LANE }) : new MemoryFrontier<AssetFrontierPayload>())
    const wave = options.triage.assets, waveIds = new Set(wave.map(a => a.assetId))
    const tail = (options.triage.omittedAssetCards ?? []).filter(a => !waveIds.has(a.assetId)).map(withoutCarriedHypotheses)
    const ordered = [...wave, ...tail]
    const waveOps = new Set<string>()
    this.backing.transaction(() => ordered.forEach((asset, index) => {
      const inWave = index < wave.length, queued = inWave || this.frontierV2, protocol = assetProtocol(asset)
      this.assets.set(asset.assetId, asset)
      this.assetLedger.discover(assetFrontierId(asset.assetId), { lane: ASSET_FRONTIER_LANE, protocol, source: TRIAGE_SOURCE })
      const ops: string[] = []
      for (const route of asset.routes) {
        const id = operationFrontierId(route)
        this.operationLedger.discover(id, { lane: OPERATION_FRONTIER_LANE, protocol: frontierProtocol(routeOperationKey(route)), source: TRIAGE_SOURCE })
        ops.push(id)
        if (inWave) waveOps.add(id)
      }
      this.opsByAsset.set(asset.assetId, ops)
      // Score = reverse rank: pulling best-first reproduces the triage wave order (then the score-ordered tail) exactly.
      this.backing.put({
        itemKey: assetFrontierId(asset.assetId), lane: ASSET_FRONTIER_LANE, protocol, origin: '*', classSig: '', status: queued ? QUEUED : DROPPED,
        score: ordered.length - index, tieKey: String(index).padStart(8, '0'), features: { wave: inWave },
        payload: { assetId: asset.assetId, focused: (asset.codeAuditHypotheses?.length ?? 0) === 1 }, attempts: 0,
      })
      if (!queued) this.assetLedger.dropByArbitraryCap(assetFrontierId(asset.assetId), TRIAGE_WAVE_CAP_ID)
    }))
    if (this.frontierV2) return
    for (const asset of tail) {
      for (const id of this.opsByAsset.get(asset.assetId)!) if (!waveOps.has(id) && this.operationLedger.stateOf(id) === 'queued') this.operationLedger.dropByArbitraryCap(id, TRIAGE_WAVE_CAP_ID)
    }
  }

  /** Every asset the frontier holds (selected wave first, then the omitted tail). */
  allAssets(): CrownJewelAsset[] { return [...this.assets.values()] }

  /** Best-first pull: dispatches the asset and every operation it owns (operations shared with an earlier asset stay with it). */
  selectNext(): AssetFrontierSelection | null {
    const item = this.backing.peekBest(ASSET_FRONTIER_LANE, QUEUED)
    if (!item) return null
    this.backing.put({ ...item, status: IN_FLIGHT, attempts: item.attempts + 1 })
    this.assetLedger.dispatch(item.itemKey)
    for (const id of this.opsByAsset.get(item.payload.assetId) ?? []) if (this.operationLedger.stateOf(id) === 'queued') this.operationLedger.dispatch(id)
    if (item.payload.focused) this.focusedSelections += 1
    return { asset: this.assets.get(item.payload.assetId)!, focused: item.payload.focused }
  }

  /** The asset owner finished (or failed in isolation): asset + its in-flight operations are probed; a confirmation is a verdict. */
  complete(assetId: string, outcome: { readonly confirmed: boolean }): void {
    const key = assetFrontierId(assetId), item = this.backing.get(key)
    if (!item || item.status !== IN_FLIGHT) return
    this.backing.put({ ...item, status: DONE })
    if (outcome.confirmed) this.assetLedger.recordVerdict(key, outcome)
    else this.assetLedger.recordProbe(key)
    for (const id of this.opsByAsset.get(assetId) ?? []) if (this.operationLedger.stateOf(id) === 'inFlight') this.operationLedger.recordProbe(id)
  }

  /** A run envelope ended the loop: whatever is still queued / in flight stays visible under this stop reason. */
  stop(reason: FrontierStopReason): void {
    this.assetLedger.stop(reason)
    this.operationLedger.stop(reason)
  }

  /** Conservation-asserted per-lane coverage (throws `FrontierConservationError` on any silent loss). */
  snapshot(): AssetFrontierSnapshot {
    this.assetLedger.assertConservation()
    this.operationLedger.assertConservation()
    const queuedBacking = this.backing.count({ lane: ASSET_FRONTIER_LANE, status: QUEUED }), inFlightBacking = this.backing.count({ lane: ASSET_FRONTIER_LANE, status: IN_FLIGHT })
    const totals = this.assetLedger.totals()
    if (totals.queued !== queuedBacking || totals.inFlight !== inFlightBacking) {
      throw new FrontierConservationError(`asset frontier drift: backing queued ${queuedBacking} / inFlight ${inFlightBacking}, ledger queued ${totals.queued} / inFlight ${totals.inFlight}`)
    }
    return { assets: this.assetLedger.getCoverageSnapshot(), operations: this.operationLedger.getCoverageSnapshot(), frontierV2: this.frontierV2, focusedSelections: this.focusedSelections }
  }

  /** Assets still waiting to be pulled. */
  pending(): number { return this.backing.count({ lane: ASSET_FRONTIER_LANE, status: QUEUED }) }

  close(): void { this.backing.close() }
}

/** Maps a host stop string (`aborted`, `deadline`, `budget_usd`, ...) onto the ledger's stop vocabulary. */
export function frontierStopReasonOf(reason: string): FrontierStopReason {
  const r = reason.toLowerCase()
  if (r.includes('deadline') || r.includes('duration') || r.includes('time')) return 'deadline'
  if (r.includes('budget') || r.includes('usd') || r.includes('request') || r.includes('turn')) return 'budget_exhausted'
  return 'cancelled'
}

export interface DrainAssetFrontierOptions {
  readonly concurrency: number
  /** Checked before every pull (non-null = a run envelope ended the loop). */
  readonly stopReason: () => string | null
  /** Runs one asset owner; `halt` = the run stopped mid-asset (the asset stays in flight, visible in the ledger). */
  readonly runAsset: (selection: AssetFrontierSelection) => Promise<{ readonly confirmed: boolean; readonly halt?: boolean }>
}

/**
 * `concurrency` workers pull best-first from the frontier until it is empty or a stop reason appears (recorded on the
 * ledger), then returns the conservation-asserted snapshot and releases the backing (also when a worker throws).
 */
export async function drainAssetFrontier(frontier: AssetFrontier, options: DrainAssetFrontierOptions): Promise<AssetFrontierSnapshot> {
  try {
    return await drainUntilStopped(frontier, options)
  } finally { frontier.close() }
}

async function drainUntilStopped(frontier: AssetFrontier, options: DrainAssetFrontierOptions): Promise<AssetFrontierSnapshot> {
  let stopped: string | null = null
  const worker = async (): Promise<void> => {
    for (;;) {
      const reason = options.stopReason()
      if (reason !== null) { stopped ??= reason; return }
      const selection = frontier.selectNext()
      if (!selection) return
      const out = await options.runAsset(selection)
      if (out.halt) { stopped ??= 'run_stopped'; return }
      frontier.complete(selection.asset.assetId, out)
    }
  }
  await Promise.all(Array.from({ length: Math.min(frontier.pending(), options.concurrency) }, () => worker()))
  if (stopped !== null) frontier.stop(frontierStopReasonOf(stopped))
  return frontier.snapshot()
}

/** Structured run event carrying the conservation-asserted asset-frontier coverage (both Option-7 paths). */
export const ASSET_FRONTIER_EVENT = 'v9.option7.asset_frontier'

export interface AssetFrontierPhaseOptions extends DrainAssetFrontierOptions {
  readonly triage: AssetFrontierOptions['triage']
  /**
   * The Lead Market owns the triage wave: the frontier then holds ONLY the omitted tail, so the tail (and every operation
   * it carries) is never silently skipped by the Lead Market return: it is dropped visibly at the legacy wave cap by
   * default and drained through the asset-owner loop under `KOVO_FRONTIER_V2`.
   */
  readonly leadMarketOwnsWave?: boolean
  readonly frontierV2?: boolean
  readonly store?: AssetFrontierStoreOptions
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
}

export interface AssetFrontierPhaseResult {
  readonly snapshot: AssetFrontierSnapshot
  /** Assets this phase accounts for in the run result (classic: wave, + tail under V2; Lead Market: the drained tail). */
  readonly assets: readonly CrownJewelAsset[]
}

/** Secret-free `v9.option7.asset_frontier` detail (counters only: no asset ids, origins, or paths). */
export function assetFrontierEventDetail(snapshot: AssetFrontierSnapshot, owner: 'asset_owner' | 'lead_market'): Record<string, unknown> {
  return { owner, frontierV2: snapshot.frontierV2, focusedSelections: snapshot.focusedSelections, assets: frontierTelemetry(snapshot.assets), operations: frontierTelemetry(snapshot.operations) }
}

/** Build the run's asset frontier (durable `store` when wired), drain it, and emit `v9.option7.asset_frontier`. */
export async function runAssetFrontierPhase(options: AssetFrontierPhaseOptions): Promise<AssetFrontierPhaseResult> {
  const leadMarket = options.leadMarketOwnsWave === true
  const frontier = new AssetFrontier({
    triage: leadMarket ? { assets: [], omittedAssetCards: options.triage.omittedAssetCards } : options.triage,
    ...(options.frontierV2 !== undefined ? { frontierV2: options.frontierV2 } : {}), ...(options.store ? { store: options.store } : {}),
  })
  const snapshot = await drainAssetFrontier(frontier, options), t = snapshot.assets.totals
  options.onEvent?.(ASSET_FRONTIER_EVENT, `Asset frontier (${leadMarket ? 'lead_market tail' : 'asset_owner'}): ${t.probed}/${t.discovered} probed, ${t.queued} queued, ${t.droppedByArbitraryCap} dropped by cap`, assetFrontierEventDetail(snapshot, leadMarket ? 'lead_market' : 'asset_owner'))
  return { snapshot, assets: frontier.frontierV2 ? frontier.allAssets() : leadMarket ? [] : options.triage.assets }
}

/** Legacy `maxSlots` count cap of the matrix planner (tail beyond the planned slots). */
export const MATRIX_SLOT_CAP_ID = 'MATRIX_SWEEP_MAX_SLOTS'
/** Visited slots the sweep could not route (no approved origin, quarantined host, or the org-delete safety skip). */
export const MATRIX_SLOT_UNROUTABLE_GUARD_ID = 'MATRIX_SWEEP_UNROUTABLE_SLOT'

const SWEEP_STOP_REASONS: Readonly<Record<string, FrontierStopReason>> = {
  aborted: 'cancelled', should_stop: 'cancelled', max_duration: 'deadline', request_budget: 'budget_exhausted',
}

/**
 * Shared slot-frontier projection of one `executeMatrixSweep` result (used by BOTH `--no-llm` and agentic through
 * `formatMatrixSweepSummary`). Every eligible slot lands in exactly one bucket: probed (executed), physically truncated
 * (visited but unroutable), queued (unreached because a run envelope stopped the sweep), or dropped at the planner's
 * `maxSlots` count cap. `assertConservation()` runs before the snapshot is returned.
 */
export function matrixSweepFrontierCoverage(result: Pick<MatrixSweepResult, 'slotsPlanned' | 'slotsExecuted' | 'slotsTotal' | 'slotsUnreached' | 'stopReason'>): FrontierCoverageSnapshot {
  const total = Math.max(result.slotsTotal ?? result.slotsPlanned, result.slotsPlanned)
  const beyondCap = Math.max(0, total - result.slotsPlanned)
  const unreached = Math.max(beyondCap, result.slotsUnreached ?? beyondCap)
  const probed = Math.min(result.slotsExecuted, total - unreached)
  const unroutable = total - unreached - probed
  const ledger = new FrontierLedger(), key = { lane: 'matrix_slot', protocol: 'mixed', source: 'matrix_sweep' }
  for (let i = 0; i < total; i++) ledger.discover(`slot:${i}`, key)
  let i = 0
  for (const end = probed; i < end; i++) { ledger.dispatch(`slot:${i}`); ledger.recordProbe(`slot:${i}`) }
  for (const end = probed + unroutable; i < end; i++) ledger.truncate(`slot:${i}`, MATRIX_SLOT_UNROUTABLE_GUARD_ID)
  // Unreached planned slots stay queued (the stop reason says why); the tail beyond the planner cap is dropped visibly.
  for (let d = 0; d < beyondCap; d++) ledger.dropByArbitraryCap(`slot:${total - 1 - d}`, MATRIX_SLOT_CAP_ID)
  const stop = SWEEP_STOP_REASONS[result.stopReason ?? '']
  if (stop) ledger.stop(stop)
  ledger.assertConservation()
  return ledger.getCoverageSnapshot({ topUnreachedLimit: 1 })
}

/** Secret-free compact frontier counters for run events / `onFact` payloads (identical shape in `--no-llm` and agentic). */
export interface FrontierTelemetry {
  readonly discovered: number; readonly probed: number; readonly queued: number; readonly inFlight: number
  readonly physicallyTruncated: number; readonly droppedByArbitraryCap: number; readonly stopReason: FrontierStopReason | null
}

export function frontierTelemetry(snapshot: FrontierCoverageSnapshot): FrontierTelemetry {
  const t = snapshot.totals
  return { discovered: t.discovered, probed: t.probed, queued: t.queued, inFlight: t.inFlight, physicallyTruncated: t.physicallyTruncated, droppedByArbitraryCap: t.droppedByArbitraryCap, stopReason: snapshot.stopReason }
}
