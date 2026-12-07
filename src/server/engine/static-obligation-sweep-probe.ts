/**
 * C26 W1: bounded-concurrency owner-persona probe runner for the static-obligation sweep (`layer: engine`).
 *
 * Requests run over `STATIC_OBLIGATION_FALLBACK_BUDGET` lanes (polite on external origins, wider on loopback /
 * local-lab) under one workload-scaled request ceiling; the budget is reserved synchronously before each await, so
 * concurrent lanes never overshoot it. Decoded 2xx frames commit to Plane-1 `CapturedWireVault` + `PersonaObjectLedger`
 * in INPUT order (never completion order), keeping vault / ledger order deterministic across lane widths.
 */
import type { ResolvedStaticObligationFallbackBudget } from '../core/budgets/run-safety-budgets-workload.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/operation-ir.ts'
import type { NamedSecret } from '../redact.ts'
import {
  mapAutorizePool,
  type AutorizeReplayResponse,
  type AutorizeReplayTransport,
} from './autorize-replay.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'

/** One owner-persona hydration request. */
export interface OwnerProbe {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
}

/** `sent: false` = refused before the wire (stop / budget); `commit` records the decoded 2xx frame. */
export interface OwnerSend {
  readonly sent: boolean
  readonly ok: boolean
  readonly responseBody?: string
  readonly commit?: () => void
}

export interface OwnerProbeRunnerInput {
  readonly vault: CapturedWireVaultPort
  readonly transport: AutorizeReplayTransport
  readonly personaLedger?: PersonaObjectLedger | null
  readonly secrets?: readonly NamedSecret[]
  readonly ownerId: string
  readonly budget: ResolvedStaticObligationFallbackBudget
  readonly stopped: () => boolean
  /** Covered-op sets the sweep's later passes read; committed frames extend them. */
  readonly coveredOps: Set<string>
  readonly coveredGetPaths: Set<string>
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
}

const is2xx = (status: number): boolean => status >= 200 && status < 300

export class OwnerProbeRunner {
  requestsSent = 0
  framesCaptured = 0
  /** Targets never sent because the run stopped or the request ceiling was reached. */
  unsentTargets = 0
  private readonly input: OwnerProbeRunnerInput

  constructor(input: OwnerProbeRunnerInput) {
    this.input = input
  }

  get exhausted(): boolean {
    return this.requestsSent >= this.input.budget.maxRequests
  }

  /** One owner request (budget reserved before the await); a 2xx decoded frame is committed later, in input order. */
  async send(p: OwnerProbe): Promise<OwnerSend> {
    if (this.input.stopped() || this.exhausted) return { sent: false, ok: false }
    this.requestsSent += 1
    const { origin, method, path, headers, body } = p
    const res = await this.input.transport({
      origin,
      method,
      pathAndQuery: path,
      headers,
      ...(body !== undefined ? { body } : {}),
      persona: this.input.ownerId,
      ...(method !== 'GET' && method !== 'HEAD' ? { csrfBind: true } : {}),
    })
    if (!res || !is2xx(res.status))
      return { sent: true, ok: false, ...(res ? { responseBody: res.responseBody } : {}) }
    const decReq = decodeProtocolRequest({
      origin,
      method,
      path,
      headers,
      ...(body !== undefined ? { body } : {}),
    })
    const decRes = decodeProtocolResponse(decReq, {
      status: res.status,
      headers: res.responseHeaders,
      body: res.responseBody,
    })
    if (decRes.outcome !== 'ok') return { sent: true, ok: false, responseBody: res.responseBody }
    return {
      sent: true,
      ok: true,
      responseBody: res.responseBody,
      commit: () => this.record(p, res),
    }
  }

  /** Probe `items` over `budget.concurrency` lanes; frames commit in INPUT order once every lane has settled. */
  async runPass<T>(
    items: readonly T[],
    probe: (item: T) => Promise<readonly OwnerSend[]>,
  ): Promise<void> {
    const results = await mapAutorizePool(
      items,
      this.input.budget.concurrency,
      probe,
      () => this.input.stopped() || this.exhausted,
    )
    for (const sends of results) {
      if (!sends?.[0]?.sent) this.unsentTargets += 1
      for (const s of sends ?? []) s.commit?.()
    }
  }

  /** Structured truncation telemetry: the request ceiling (not a stop) left planned targets unsent. */
  reportTruncation(): void {
    if (this.unsentTargets === 0 || !this.exhausted) return
    const b = this.input.budget
    this.input.onEvent?.(
      'autorize.static_sweep.budget_truncated',
      `Static-obligation sweep reached its ${b.maxRequests}-request ceiling with ${this.unsentTargets} target(s) unsent.`,
      {
        maxRequests: b.maxRequests,
        requestsSent: this.requestsSent,
        unsentTargets: this.unsentTargets,
        discoveredOps: b.discoveredOps,
        scaled: b.scaled,
        concurrency: b.concurrency,
        targetClass: b.targetClass,
      },
    )
  }

  private record(p: OwnerProbe, res: AutorizeReplayResponse): void {
    const { vault, personaLedger, secrets, coveredOps, coveredGetPaths } = this.input
    const frame = vault.record({
      origin: p.origin,
      method: p.method,
      path: p.path,
      requestHeaders: p.headers,
      ...(p.body !== undefined ? { requestBody: p.body } : {}),
      responseStatus: res.status,
      responseHeaders: res.responseHeaders,
      responseBody: res.responseBody,
      personaLabel: this.input.ownerId,
      hostExchangeId: res.hostExchangeId,
      ...(secrets ? { secrets } : {}),
    })
    if (!frame) return
    this.framesCaptured += 1
    coveredOps.add(frame.operationKey)
    if (p.method === 'GET') {
      coveredGetPaths.add(`${p.origin}|${p.path.split('?')[0] ?? p.path}`)
      coveredGetPaths.add(`${p.origin}|${frame.pathTemplate}`)
    }
    personaLedger?.ingestCapturedFrame(frame, secrets)
  }
}
