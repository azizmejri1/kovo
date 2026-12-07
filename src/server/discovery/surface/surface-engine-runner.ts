import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
} from '../../boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../../boundary/transport/broker.ts'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import { isLogoutPath } from '../../boundary/transport/session-destructive-path.ts'
import type { StopReason } from '../../probes/context.ts'

export const surfaceMaxConcurrency = 2
export const surfaceProbeTimeoutMs = 10_000
const probeBodyCap = 128 * 1024

export function clampProbeTimeoutMs(raw?: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return surfaceProbeTimeoutMs
  return Math.max(500, Math.min(Math.floor(raw), 30_000))
}

export function safeProbePath(path: string): boolean {
  return (
    path.startsWith('/') &&
    !path.startsWith('//') &&
    path.length <= 512 &&
    !/[\r\n\0\\]/.test(path) &&
    !containsDestructivePayload(path)
  )
}

// Broker-routed request runner: request budget, 2-lane concurrency, circuit-breaker / abort stop.

export class StopProbe extends Error {
  readonly reason: StopReason
  constructor(reason: StopReason) {
    super(`probe stopped: ${reason}`)
    this.name = 'StopProbe'
    this.reason = reason
  }
}

export type SendResult =
  | { ok: true; ex: BrokerExchangeResult }
  | { ok: false; kind: 'denied' | 'approval' | 'error'; message: string }

export class ProbeRunner {
  sent = 0
  denied = 0
  stopReason: StopReason | null = null
  readonly staged: BrokerExchangeResult[] = []
  readonly exchangeIds: string[] = []

  readonly broker: RequestBroker
  readonly grant: Grant
  readonly signal: AbortSignal
  readonly max: number
  readonly persona?: string
  readonly onExchange?: (exchange: BrokerExchangeResult) => string | void
  readonly timeoutMs: number

  constructor(
    broker: RequestBroker,
    grant: Grant,
    signal: AbortSignal,
    max: number,
    persona?: string,
    onExchange?: (exchange: BrokerExchangeResult) => string | void,
    timeoutMs = surfaceProbeTimeoutMs,
  ) {
    this.broker = broker
    this.grant = grant
    this.signal = signal
    this.max = max
    this.persona = persona
    this.onExchange = onExchange
    this.timeoutMs = clampProbeTimeoutMs(timeoutMs)
  }

  stop(reason: StopReason): never {
    this.stopReason ??= reason
    throw new StopProbe(this.stopReason)
  }

  async send(req: BrokerHttpRequest): Promise<SendResult> {
    // The approved baseline root (`GET /`) is recorded once and reused. Differential probes must
    // never re-fetch it, otherwise crash-resume duplicates the baseline request.
    if (
      (req.method === 'GET' || req.method === 'HEAD') &&
      (req.pathAndQuery.split('?')[0] || '/') === '/'
    ) {
      return {
        ok: false,
        kind: 'denied',
        message: 'Baseline site root is not re-probed by differential probes.',
      }
    }
    const sendPersona = { persona: this.persona, ...req }.persona ?? req.personaHandle
    if (sendPersona && isLogoutPath(req.pathAndQuery)) {
      const message = 'Authenticated logout/signout paths are never probed (persona session guard).'
      return { ok: false, kind: 'denied', message }
    }
    if (this.stopReason) throw new StopProbe(this.stopReason)
    if (this.signal.aborted) this.stop('aborted')
    if (this.sent >= this.max) this.stop('budget')
    this.sent += 1
    try {
      const ex = await this.broker.executeHttp(
        {
          followRedirects: false,
          maxBodyBytes: probeBodyCap,
          persona: this.persona,
          timeoutMs: this.timeoutMs,
          ...req,
        },
        this.grant,
        this.signal,
      )
      return { ok: true, ex }
    } catch (err) {
      if (err instanceof BrokerCircuitOpen) this.stop('circuit_open')
      if (this.signal.aborted) this.stop('aborted')
      if (err instanceof BrokerApprovalRequired)
        return { ok: false, kind: 'approval', message: err.message }
      if (err instanceof BrokerDenied) {
        this.denied += 1
        return { ok: false, kind: 'denied', message: err.message }
      }
      return { ok: false, kind: 'error', message: err instanceof Error ? err.message : String(err) }
    }
  }

  stage(ex: BrokerExchangeResult): string | undefined {
    this.staged.push(ex)
    const id = this.onExchange?.(ex)
    if (typeof id === 'string' && id) {
      this.exchangeIds.push(id)
      return id
    }
    return undefined
  }

  /** Runs fn over items with at most 2 requests in flight; stops cleanly on StopProbe. */
  async pool<T>(items: readonly T[], fn: (item: T) => Promise<void>): Promise<void> {
    let next = 0
    const lane = async () => {
      while (!this.stopReason) {
        const i = next
        next += 1
        if (i >= items.length) return
        try {
          await fn(items[i])
        } catch (err) {
          if (err instanceof StopProbe) return
          throw err
        }
      }
    }
    await Promise.all(Array.from({ length: surfaceMaxConcurrency }, lane))
  }
}

export function preflight(origin: string, grant: Grant): string {
  if ((grant.tier ?? 1) === 0)
    throw new BrokerDenied('Active discovery is disabled in Tier 0 (offline prepared mode).')
  let normalized: string
  try {
    normalized = new URL(origin).origin
  } catch {
    throw new BrokerDenied('Discovery origin is malformed.')
  }
  if (!grant.canRead(normalized)) {
    grant.audit('denied', normalized)
    throw new BrokerDenied('Discovery origin is outside the current assignment scope.')
  }
  return normalized
}
