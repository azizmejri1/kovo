/**
 * The ONE witness-round recorder: every isolated replay arm (victim setup, entity-factory setup create, baselines, hops,
 * probe, readbacks, anon control) lands in the round's own `HostFactLog` with the sending persona's tenant + privilege,
 * so the kernel re-derives every binding from the same fact shape.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'

export interface RoundCapabilityFacts {
  readonly emitted?: readonly string[]
  readonly consumed?: readonly string[]
}
export interface RoundSentFrame {
  readonly req: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly headers: Readonly<Record<string, string>>
    readonly body?: string
  }
  readonly res: {
    readonly status: number
    readonly exchangeId: string
    readonly headers?: Readonly<Record<string, string>>
    readonly bodyText?: string
  }
  readonly consumedCreds?: readonly string[]
}

export function recordRoundExchange(
  log: HostFactLog,
  personas: ReadonlyMap<string, ResolvedPersona>,
  sent: RoundSentFrame,
  persona: string | null,
  caps: RoundCapabilityFacts = {},
): Readonly<HostExchangeFact> {
  const { req, res } = sent
  const p = persona ? personas.get(persona) : undefined
  const consumed = [...new Set([...(caps.consumed ?? []), ...(sent.consumedCreds ?? [])])]
  return log.recordExchange({
    exchangeId: res.exchangeId,
    method: req.method,
    origin: req.origin,
    pathAndQuery: req.path,
    status: res.status,
    requestHeaders: req.headers,
    rawRequestBody: req.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: persona,
    actorTenant: p?.tenantRef ?? null,
    actorPrivilege: p?.privilege ?? null,
    replayAttempt: 'primary',
    ...(caps.emitted?.length ? { emittedCapabilities: caps.emitted } : {}),
    ...(consumed.length ? { consumedCapabilities: consumed } : {}),
  })
}
