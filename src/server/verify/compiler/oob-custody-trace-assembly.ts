/**
 * Mode A (`exchangeIds`) / Mode B (`scriptRunId`) host assembly of the `oob_custody` kernel input for `ssrf` /
 * `xxe` / `blind_oob`. Never fabricates custody: the signed `kovo-oob1` tokens, their carrier slot and the
 * live-vs-inert carrier role are read from the cited exchanges' recorded request plane, and collector receipts /
 * HMAC key / run binding come only from host collector custody. Anything the host did not record is a structured
 * preflight rejection (the kernel never runs) instead of a structurally malformed kernel input.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { OobCarrierArm, OobCollectorHit } from '../../kernel/oracles/oob-custody.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import { scalarLeaves } from './non-authz-choreo-primitives.ts'
import { tryParseJson } from './trace-proof-compiler-constants.ts'
import type { KernelVerdictSettlement } from './trace-to-kernel.ts'

/** Host collector custody over host-minted signed OOB tokens (never worker prose). */
export interface HostOobCollectorCustody {
  readonly runId: string
  readonly hmacKey: string | Uint8Array
  readonly graceMs?: number
  readonly consumedTokens?: ReadonlySet<string>
  /** Collector watch over one token: every receipt up to `observedUntilMs`, or null when never watched. */
  readonly watch: (token: string) => {
    readonly observedUntilMs: number
    readonly hits: readonly OobCollectorHit[]
  } | null
}

export type OobTraceAssemblyCode =
  | 'oob_collector_custody_unavailable'
  | 'oob_signed_token_not_carried'
  | 'oob_live_carrier_missing'
  | 'oob_arm_timing_unrecorded'

export type OobTraceAssembly =
  | {
      readonly ok: true
      readonly request: NonAuthzCustodyRequest
      /** Arm exchanges, probe last (persisted finding target). */
      readonly facts: readonly Readonly<HostExchangeFact>[]
    }
  | { readonly ok: false; readonly code: OobTraceAssemblyCode; readonly reason: string }

interface Carrier {
  readonly fact: Readonly<HostExchangeFact>
  readonly token: string
  readonly slot: string
  readonly role: 'live' | 'inert'
}

/** Kernel token grammar (`kovo-oob1.<issuedAtMs>.<b64url sig>`); the kernel re-verifies the HMAC binding itself. */
const SIGNED_OOB_TOKEN_RE = /kovo-oob1\.\d{13}\.[\w-]{43}(?![\w-])/g
const RUN_BREAK = ' \t\r\n"\'<>`'

/** Live = the token sits inside a fetchable URL in its own value run; inert = a bare (non-fetching) token. */
function carrierRole(value: string, at: number): 'live' | 'inert' {
  let start = at
  while (start > 0 && !RUN_BREAK.includes(value[start - 1]!)) start--
  const prefix = value.slice(start, at)
  return prefix.includes('://') || prefix.startsWith('//') ? 'live' : 'inert'
}

function scanValue(fact: Readonly<HostExchangeFact>, slot: string, value: string, out: Carrier[]) {
  for (const m of value.matchAll(SIGNED_OOB_TOKEN_RE))
    out.push({ fact, token: m[0], slot, role: carrierRole(value, m.index) })
}

/** Every signed OOB token the exchange carried, keyed by its request-plane slot. */
function carriersOf(fact: Readonly<HostExchangeFact>): Carrier[] {
  const out: Carrier[] = []
  const q = fact.pathAndQuery.indexOf('?')
  if (q >= 0)
    for (const [k, v] of new URLSearchParams(fact.pathAndQuery.slice(q + 1)))
      scanValue(fact, `query:${k}`, v, out)
  for (const [k, v] of Object.entries(fact.requestHeaders))
    scanValue(fact, `header:${k.toLowerCase()}`, v, out)
  const body = fact.rawRequestBody ?? ''
  if (body.search(SIGNED_OOB_TOKEN_RE) < 0) return out
  const json = tryParseJson(body)
  const form = (fact.requestHeaders['content-type'] ?? '').includes('x-www-form-urlencoded')
  if (json !== null && typeof json === 'object')
    for (const [path, v] of scalarLeaves(json))
      scanValue(fact, `json:${path.join('.')}`, String(v), out)
  else if (form)
    for (const [k, v] of new URLSearchParams(body)) scanValue(fact, `form:${k}`, v, out)
  else scanValue(fact, 'body', body, out)
  return out
}

const pathOnly = (pathAndQuery: string): string => pathAndQuery.split('?')[0] ?? pathAndQuery

const sameShape = (a: Carrier, b: Carrier): boolean =>
  a.fact.origin === b.fact.origin &&
  a.fact.method.toUpperCase() === b.fact.method.toUpperCase() &&
  pathOnly(a.fact.pathAndQuery) === pathOnly(b.fact.pathAndQuery) &&
  a.slot === b.slot

function armOf(c: Carrier, collector: HostOobCollectorCustody): OobCarrierArm | null {
  const startedAtMs = c.fact.startedAt ?? c.fact.timestampMs
  if (startedAtMs === undefined || !Number.isSafeInteger(startedAtMs)) return null
  const endedAtMs = c.fact.endedAt ?? startedAtMs + c.fact.durationMs
  const watch = collector.watch(c.token)
  return {
    exchangeId: c.fact.exchangeId,
    carrierRole: c.role,
    origin: c.fact.origin,
    method: c.fact.method,
    pathTemplate: pathOnly(c.fact.pathAndQuery),
    carrierSlot: c.slot,
    token: c.token,
    startedAtMs,
    endedAtMs,
    // Never watched => the watch closed when the request ended, with no receipts (kernel: oob_no_hit).
    observedUntilMs: watch?.observedUntilMs ?? endedAtMs,
    oobHits: watch ? [...watch.hits] : [],
  }
}

const fail = (code: OobTraceAssemblyCode, reason: string): OobTraceAssembly => ({
  ok: false,
  code,
  reason,
})

/** Assemble the oob_custody request from cited exchanges + host collector custody, or fail closed (preflight). */
export function assembleOobCustodyFromTrace(
  vulnClass: string,
  facts: readonly Readonly<HostExchangeFact>[],
  collector: HostOobCollectorCustody | undefined,
): OobTraceAssembly {
  if (!collector)
    return fail(
      'oob_collector_custody_unavailable',
      'no host OOB collector custody (HMAC key + callback receipts) is attached to this session',
    )
  const carriers = facts.flatMap(carriersOf)
  if (carriers.length === 0)
    return fail(
      'oob_signed_token_not_carried',
      'no cited exchange carried a host-minted signed OOB token in its request',
    )
  const live = carriers.filter(c => c.role === 'live').at(-1)
  if (!live)
    return fail(
      'oob_live_carrier_missing',
      'no cited exchange carried the signed OOB token inside a fetchable URL (live carrier)',
    )
  const inert = carriers.filter(
    c => c.role === 'inert' && c.token !== live.token && c.fact.exchangeId !== live.fact.exchangeId,
  )
  // Prefer the structural twin; any other inert carrier is relayed so the kernel names the mismatch.
  const control = inert.find(c => sameShape(c, live)) ?? inert[0]
  const probe = armOf(live, collector)
  const inertControl = control ? armOf(control, collector) : null
  if (!probe || (control && !inertControl))
    return fail(
      'oob_arm_timing_unrecorded',
      'host did not record a send time for a cited OOB carrier exchange',
    )
  return {
    ok: true,
    request: {
      family: 'oob_custody',
      input: {
        vulnClass,
        runId: collector.runId,
        hmacKey: collector.hmacKey,
        ...(collector.graceMs !== undefined ? { graceMs: collector.graceMs } : {}),
        ...(collector.consumedTokens ? { consumedTokens: collector.consumedTokens } : {}),
        probe,
        inertControl,
      },
    },
    facts: control ? [control.fact, live.fact] : [live.fact],
  }
}

/** Mode A/B OOB custody could not be assembled from host records: a preflight rejection (the kernel never ran). */
export function oobCustodyUnassembled(
  oracle: string,
  { code, reason }: Extract<OobTraceAssembly, { ok: false }>,
): KernelVerdictSettlement {
  return {
    verified: false,
    failureCode: code,
    rejectedBy: 'verify_finding_custody',
    offendingKey: null,
    reason,
    responsePreview: '',
    nextHint:
      `${oracle} needs a host-minted signed OOB token in a live carrier, a silent inert-carrier twin and host ` +
      `collector receipts (${reason}); run verify_finding({ oracle: "${oracle}", script }) using ctx.prove.oob.`,
    round: null,
  }
}
