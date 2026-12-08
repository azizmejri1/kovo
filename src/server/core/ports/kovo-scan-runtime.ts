/**
 * KovoScanRuntime port (EXPERIMENT-HARNESS-ARCH b): the six host-owned capability ports an engine — the
 * default production engine or a quarantined `src/server/experiments/<id>/` engine — may drive. Pure
 * `core/ports` shapes (zero upward imports): the host binds the real broker / kernel / vault / browser /
 * repo / telemetry implementations; an engine never reaches past these ports. `kernel.prove` is the ONLY
 * path to `confirmed: true` — engines report counts from proven receipts, never self-assert a verdict.
 */

export interface RuntimeHttpRequest {
  readonly method: string
  readonly url: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

export interface RuntimeHttpResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

/** A broker-observed wire template (method + path template); never carries credential values. */
export interface RuntimeWireTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly opId?: string
}

export interface RuntimeProveInput {
  readonly oracle: string
  readonly hypothesis: string
  readonly opId?: string
  readonly evidenceRefs: readonly string[]
}

export interface RuntimeProveResult {
  readonly confirmed: boolean
  readonly oracle: string
  readonly reasonCode: string
  readonly receiptId?: string
}

export interface KovoScanRuntime {
  readonly broker: {
    send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse>
    factLogCount(): number
  }
  /** The ONLY path to `confirmed: true`. */
  readonly kernel: { prove(input: RuntimeProveInput): Promise<RuntimeProveResult> }
  readonly vault: {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[]
    roleDenialCount(): number
  }
  readonly browser: {
    navigate(persona: string, url: string): Promise<{ status: number; title?: string }>
  }
  readonly repo: {
    rootDir: string
    readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  } | null
  readonly telemetry: {
    recordCounter(name: string, delta?: number): void
    spendUsd(): number
    elapsedSec(): number
  }
}

export interface KovoEngineConfig {
  readonly target: string
  /** Hard USD budget for the run (the host enforces it through `telemetry.spendUsd()`). */
  readonly budgetUsd: number
  readonly maxTurns?: number
}

export interface KovoEngineResult {
  engineId: string
  target: string
  confirmedCount: number
  nonAuthzConfirmedCount: number
  confirmedByOracle: Record<string, number>
  distinct2xxOps: number
  twoXxRate: number
  turnsUsed: number
  spendUsd: number
  elapsedSec: number
}

export interface KovoEngine {
  readonly id: string
  readonly experimental?: boolean
  run(rt: KovoScanRuntime, cfg: KovoEngineConfig): Promise<KovoEngineResult>
}

export type ExperimentStatus = 'active' | 'graduating' | 'retiring'

export interface ExperimentManifest {
  id: string
  owner: string
  createdAt: string
  hypothesis: string
  winMetric: string
  killCriterion: string
  status?: ExperimentStatus
}
