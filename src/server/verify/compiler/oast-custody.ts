/**
 * Host OAST custody for the `oob_custody` kernel family (`ssrf` | `xxe` | `blind_oob`).
 *
 * `ExploreRpcServer` owns one `OastCustodyLedger` per session: a host-only HMAC key (never sent to the container),
 * every `ctx.oast` carrier it minted (`live` = fetchable probe carrier, `inert` = non-fetching control-twin carrier),
 * and — at snapshot time — the host exchanges that carried each carrier plus the collector callbacks observed for
 * it. Each carrying exchange gets a kernel-format token (`kovo-oob1.<issuedAtMs>.<hmac>`) bound to
 * `(runId, exchangeId, origin, issuedAt = mint time)`, so `evaluateOobCustody` re-verifies the binding itself.
 *
 * `oobCustodyFromOast` turns a snapshot plus the cited exchanges (verify_finding Mode A `exchangeIds` / Mode B
 * `scriptRunId`) into a typed `oob_custody` custody request: the probe is the cited exchange carrying a `live`
 * carrier; the inert control twin is a cited (else host-recorded) exchange carrying an `inert` carrier on the
 * same origin / method / route / slot. Nothing is synthesized: a missing callback or control fails closed in
 * the untouched kernel. Pure structural logic, zero app-specific vocabulary.
 */
import { createHmac, randomBytes } from 'node:crypto'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import { NonAuthzLeafDepthExceededError, scalarLeaves } from './non-authz-choreo-primitives.ts'

const OAST_TOKEN_SCHEME = 'kovo-oob1'
const HMAC_KEY_BYTES = 32

export type OastCarrierRole = 'live' | 'inert'

/** One collector callback for a host-minted carrier (`hmacVerified` = host attributed it to its own mint). */
export interface OastCallbackHit {
  readonly protocol: string
  readonly receivedAtMs: number
  readonly hmacVerified: boolean
}

/** One host exchange that carried a minted carrier, with the kernel-format token bound to that exchange. */
export interface OastCarrierBinding {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
}

export interface OastCustodyRecord {
  readonly carrierRole: OastCarrierRole
  readonly mintedAtMs: number
  /** Collector watch for this carrier closed at this time (every hit up to it is in `hits`). */
  readonly observedUntilMs: number
  readonly hits: readonly OastCallbackHit[]
  readonly bindings: readonly OastCarrierBinding[]
}

/** Host-only custody snapshot (`ExploreRpcServer.listOastCustodyRecords()`); never returned to a script. */
export interface OastCustodySnapshot {
  readonly runId: string
  readonly hmacKey: string
  readonly records: readonly OastCustodyRecord[]
}

/** Host-recorded request plane the ledger scans for carriers. */
export interface OastExchangeView {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
  readonly startedAtMs: number
  readonly durationMs: number
}

const pathOnly = (p: string): string => p.split('?')[0] ?? p

/** Kernel-format custody token (`verifySignedOobCustodyToken` re-derives exactly this HMAC). */
function signOastToken(
  hmacKey: string,
  runId: string,
  exchangeId: string,
  origin: string,
  issuedAtMs: number,
): string {
  const sig = createHmac('sha256', hmacKey)
    .update(
      [OAST_TOKEN_SCHEME, runId, exchangeId, new URL(origin).origin, String(issuedAtMs)].join('\0'),
    )
    .digest('base64url')
  return `${OAST_TOKEN_SCHEME}.${issuedAtMs}.${sig}`
}

function bodySlot(body: string, carrier: string): string | null {
  if (!body.toLowerCase().includes(carrier)) return null
  let leaves: ReturnType<typeof scalarLeaves> = []
  try {
    leaves = scalarLeaves(JSON.parse(body))
  } catch (err) {
    // Non-JSON (form / XML / text) or over-deep JSON: the slot is the form field, else the raw body.
    if (!(err instanceof SyntaxError || err instanceof NonAuthzLeafDepthExceededError)) throw err
    for (const [k, v] of new URLSearchParams(body))
      if (v.toLowerCase().includes(carrier)) return `body:${k}`
    return 'body'
  }
  const hit = leaves.find(([, v]) => typeof v === 'string' && v.toLowerCase().includes(carrier))
  return hit ? `body:${hit[0].join('.')}` : 'body'
}

/** Structural slot a carrier rides in (`query:<k>`, `path`, `header:<k>`, `body:<leaf>`), `null` if absent. */
function locateCarrierSlot(view: OastExchangeView, carrier: string): string | null {
  const q = view.pathAndQuery.indexOf('?')
  if (q >= 0)
    for (const [k, v] of new URLSearchParams(view.pathAndQuery.slice(q + 1)))
      if (v.toLowerCase().includes(carrier)) return `query:${k}`
  if (pathOnly(view.pathAndQuery).toLowerCase().includes(carrier)) return 'path'
  for (const [k, v] of Object.entries(view.headers))
    if (v.toLowerCase().includes(carrier)) return `header:${k.toLowerCase()}`
  return view.body ? bodySlot(view.body, carrier) : null
}

interface OastMint {
  readonly carrier: string
  readonly role: OastCarrierRole
  readonly mintedAtMs: number
}

/** Per-session OAST custody: host HMAC key + minted carriers; snapshots bind carriers to recorded exchanges. */
export class OastCustodyLedger {
  private readonly runId: string
  private readonly hmacKey = randomBytes(HMAC_KEY_BYTES).toString('hex')
  private readonly mints = new Map<string, OastMint>()

  constructor(runId: string) {
    this.runId = runId
  }

  recordMint(carrierToken: string, role: OastCarrierRole, mintedAtMs: number): void {
    const carrier = carrierToken.trim().toLowerCase()
    if (carrier) this.mints.set(carrier, { carrier, role, mintedAtMs })
  }

  /** Bind every minted carrier to the exchanges that carried it and attach its collector callbacks. */
  snapshot(
    exchanges: readonly OastExchangeView[],
    callbacksOf: (carrier: string) => readonly { protocol: string; timestamp?: number }[],
    nowMs: number,
  ): OastCustodySnapshot {
    const records = [...this.mints.values()].map(m => ({
      carrierRole: m.role,
      mintedAtMs: m.mintedAtMs,
      observedUntilMs: nowMs,
      hits: callbacksOf(m.carrier).map(h => ({
        protocol: h.protocol,
        receivedAtMs: typeof h.timestamp === 'number' ? h.timestamp : Number.NaN,
        hmacVerified: true,
      })),
      bindings: exchanges.flatMap(ex => {
        const carrierSlot = ex.startedAtMs >= m.mintedAtMs ? locateCarrierSlot(ex, m.carrier) : null
        if (!carrierSlot) return []
        const token = signOastToken(
          this.hmacKey,
          this.runId,
          ex.exchangeId,
          ex.origin,
          m.mintedAtMs,
        )
        const { exchangeId, origin, method, startedAtMs } = ex
        const pathTemplate = pathOnly(ex.pathAndQuery)
        const endedAtMs = startedAtMs + ex.durationMs
        return [
          { exchangeId, origin, method, pathTemplate, carrierSlot, token, startedAtMs, endedAtMs },
        ]
      }),
    }))
    return { runId: this.runId, hmacKey: this.hmacKey, records }
  }
}

interface BoundCarrier {
  readonly record: OastCustodyRecord
  readonly binding: OastCarrierBinding
}

function carrierArm(snapshot: OastCustodySnapshot, c: BoundCarrier, role: OastCarrierRole) {
  // A carrier sent in several exchanges cannot attribute a live callback to one of them (fail closed: no hits).
  const hits = role === 'inert' || c.record.bindings.length === 1 ? c.record.hits : []
  return {
    exchangeId: c.binding.exchangeId,
    carrierRole: role,
    origin: c.binding.origin,
    method: c.binding.method,
    pathTemplate: c.binding.pathTemplate,
    carrierSlot: c.binding.carrierSlot,
    token: c.binding.token,
    startedAtMs: c.binding.startedAtMs,
    endedAtMs: c.binding.endedAtMs,
    observedUntilMs: c.record.observedUntilMs,
    oobHits: hits.map(h => ({
      token: c.binding.token,
      tokenRunId: snapshot.runId,
      protocol: h.protocol,
      hmacVerified: h.hmacVerified,
      receivedAtMs: h.receivedAtMs,
    })),
  }
}

/**
 * `oob_custody` request from host OAST custody: probe = newest cited exchange carrying a `live` carrier (its
 * host-recorded origin / method / route must match the binding), control = an `inert` carrier on the same
 * origin / method / route / slot (cited first). `null` when no cited exchange carries a host-minted carrier.
 */
export function oobCustodyFromOast(
  vulnClass: string,
  facts: readonly Readonly<HostExchangeFact>[],
  snapshot: OastCustodySnapshot,
): NonAuthzCustodyRequest | null {
  const bound = (role: OastCarrierRole): BoundCarrier[] =>
    snapshot.records
      .filter(r => r.carrierRole === role)
      .flatMap(record => record.bindings.map(binding => ({ record, binding })))
  const sameAsFact = ({ binding: b }: BoundCarrier, f: Readonly<HostExchangeFact>) =>
    b.exchangeId === f.exchangeId &&
    b.origin === f.origin &&
    b.method.toUpperCase() === f.method.toUpperCase() &&
    b.pathTemplate === pathOnly(f.pathAndQuery)
  const live = bound('live')
  const probe = [...facts]
    .reverse()
    .map(f => live.find(c => sameAsFact(c, f)))
    .find(Boolean)
  if (!probe) return null
  const p = probe.binding
  const twins = bound('inert').filter(
    ({ binding: b }) =>
      b.exchangeId !== p.exchangeId &&
      b.origin === p.origin &&
      b.method.toUpperCase() === p.method.toUpperCase() &&
      b.pathTemplate === p.pathTemplate &&
      b.carrierSlot === p.carrierSlot,
  )
  const cited = new Set(facts.map(f => f.exchangeId))
  const control = twins.find(c => cited.has(c.binding.exchangeId)) ?? twins.at(-1)
  return {
    family: 'oob_custody',
    input: {
      vulnClass,
      runId: snapshot.runId,
      hmacKey: snapshot.hmacKey,
      probe: carrierArm(snapshot, probe, 'live'),
      inertControl: control ? carrierArm(snapshot, control, 'inert') : null,
    },
  }
}
