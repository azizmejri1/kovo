/**
 * Mode A (`exchangeIds`) / Mode B (`scriptRunId`) host assembly of the `oob_custody` kernel input for `ssrf` /
 * `xxe` / `blind_oob`, from the run's live host OOB collector (the canary broker). Never fabricates custody: the
 * carrier is a broker-minted, run-bound token read from the cited exchanges' recorded request plane (its slot and
 * live-vs-inert role included), and callback receipts come only from the broker's own run-scoped records. The host
 * binds each carrying exchange to a kernel-format `kovo-oob1` token under a host-only HMAC key, so the untouched
 * kernel re-verifies the (run, exchange, origin, issued-at) binding itself. A missing carrier or collector still
 * settles through the kernel (fail-closed), with real exchange timing instead of NaN / empty-key placeholders.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { tokenPattern } from '../../boundary/transport/canary-broker-callback.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type {
  OobBoundaryEvidence,
  OobBoundaryReceipt,
  OobCarrierArm,
} from '../../kernel/oracles/oob-custody.ts'
import type { NonAuthzCustodyRequest } from '../inline/non-authz-dispatch.ts'
import { scalarLeaves } from './non-authz-choreo-primitives.ts'
import { tryParseJson } from './trace-proof-compiler-constants.ts'

/** Collector custody over one host-minted carrier token (never worker prose). */
export interface HostOobCarrierCustody {
  /** Earliest host-recorded send of the carrier (it provably existed by then): the kernel token's issued-at. */
  readonly issuedAtMs: number
  /** Host-recorded exchanges that carried the carrier; a live callback is attributable only when exactly one did. */
  readonly sends: number
  /** Collector watch over the carrier closed at this time (every receipt up to it is in `hits`). */
  readonly observedUntilMs: number
  readonly hits: readonly { readonly protocol: string; readonly receivedAtMs: number }[]
  /** Broker boundary receipts on this token (`readback_served` / `imds_hit`), each with its attested digest. */
  readonly receipts?: readonly HostOobBoundaryReceipt[]
}

/** One broker-attested secret-serving receipt (never the raw secret: only its sha256). */
export interface HostOobBoundaryReceipt {
  readonly kind: string
  readonly protocol: string
  readonly receivedAtMs: number
  readonly servedSecretSha256: string
}

/** Host OOB collector custody: host-only HMAC key, run binding, carrier recognition and run-scoped receipts. */
export interface HostOobCollectorCustody {
  readonly runId: string
  readonly hmacKey: Uint8Array
  readonly graceMs?: number
  readonly consumedTokens?: ReadonlySet<string>
  /** Host-minted carrier tokens appearing in one request-plane value (with their offsets). */
  readonly carriersIn: (
    value: string,
  ) => readonly { readonly token: string; readonly index: number }[]
  /** Custody over one carrier, or null when the collector never minted it for this run. */
  readonly custodyOf: (token: string) => HostOobCarrierCustody | null
}

/** Run-scoped view of the host canary broker (`CanaryBroker.checkCanary`). */
export interface HostOobBrokerView {
  checkCanary(
    token: string,
    options?: { runId?: string },
  ): {
    readonly found: boolean
    readonly hits: readonly {
      readonly protocol: string
      readonly timestamp?: number
      readonly receiptKind?: string
      readonly responseSecretSha256?: string
      readonly imdsCanaryTokenSha256?: string
    }[]
  }
}

interface Carrier {
  readonly fact: Readonly<HostExchangeFact>
  readonly token: string
  readonly slot: string
  readonly role: 'live' | 'inert'
  readonly custody: HostOobCarrierCustody
}

const KERNEL_TOKEN_SCHEME = 'kovo-oob1'
const HMAC_KEY_BYTES = 32
const RUN_BREAK = ' \t\r\n"\'<>`'
/** One host-only signing key per collector (stable across verify_finding calls, never sent to a worker). */
const collectorKeys = new WeakMap<object, Uint8Array>()

const pathOnly = (pathAndQuery: string): string => pathAndQuery.split('?')[0] ?? pathAndQuery

/** Live = the carrier sits inside a fetchable URL in its own value run; inert = a bare (non-fetching) token. */
function carrierRole(value: string, at: number): 'live' | 'inert' {
  let start = at
  while (start > 0 && !RUN_BREAK.includes(value[start - 1]!)) start--
  const prefix = value.slice(start, at)
  return prefix.includes('://') || prefix.startsWith('//') ? 'live' : 'inert'
}

/** Every request-plane value of an exchange, keyed by its structural slot. */
function requestSlots(fact: Readonly<HostExchangeFact>): [string, string][] {
  const out: [string, string][] = []
  const q = fact.pathAndQuery.indexOf('?')
  if (q >= 0)
    for (const [k, v] of new URLSearchParams(fact.pathAndQuery.slice(q + 1)))
      out.push([`query:${k}`, v])
  out.push(['path', pathOnly(fact.pathAndQuery)])
  for (const [k, v] of Object.entries(fact.requestHeaders))
    out.push([`header:${k.toLowerCase()}`, v])
  const body = fact.rawRequestBody ?? ''
  if (!body) return out
  const json = tryParseJson(body)
  const form = (fact.requestHeaders['content-type'] ?? '').includes('x-www-form-urlencoded')
  if (json !== null && typeof json === 'object')
    for (const [path, v] of scalarLeaves(json)) out.push([`json:${path.join('.')}`, String(v)])
  else if (form) for (const [k, v] of new URLSearchParams(body)) out.push([`form:${k}`, v])
  else out.push(['body', body])
  return out
}

/** Host wall-clock window of one live exchange, as stamped on `HostExchangeFact.startedAt` / `endedAt`. */
export interface LiveExchangeWallClock {
  readonly startedAt: number
  readonly endedAt: number
}

/**
 * The one host primitive every live HTTP recording path uses to stamp `startedAt` / `endedAt` on the fact log:
 * `custodyOf` / `armOf` bind carrier sends and callback receipts to this clock, so a fact without it can never carry
 * OOB custody. `sentAtMs` is a host reading taken immediately before the request left (a sound lower bound: no
 * callback can precede it); without one the start is derived from the transport-measured duration. Always returns
 * safe integers with `startedAt <= endedAt` (never NaN timing).
 */
export function liveExchangeWallClock(input: {
  readonly durationMs?: number
  readonly sentAtMs?: number
  readonly endedAtMs?: number
}): LiveExchangeWallClock {
  const now = input.endedAtMs ?? Date.now()
  const endedAt = Number.isFinite(now) ? Math.max(0, Math.round(now)) : Date.now()
  const sent = input.sentAtMs
  if (sent !== undefined && Number.isSafeInteger(sent) && sent >= 0 && sent <= endedAt)
    return { startedAt: sent, endedAt }
  const d = input.durationMs
  const duration = d !== undefined && Number.isFinite(d) ? Math.max(0, Math.ceil(d)) : 0
  return { startedAt: Math.max(0, endedAt - duration), endedAt }
}

function carriersOf(
  fact: Readonly<HostExchangeFact>,
  collector: HostOobCollectorCustody,
): Carrier[] {
  return requestSlots(fact).flatMap(([slot, value]) =>
    collector.carriersIn(value).flatMap(({ token, index }) => {
      const custody = collector.custodyOf(token)
      return custody ? [{ fact, token, slot, role: carrierRole(value, index), custody }] : []
    }),
  )
}

const sameShape = (a: Carrier, b: Carrier): boolean =>
  a.fact.origin === b.fact.origin &&
  a.fact.method.toUpperCase() === b.fact.method.toUpperCase() &&
  pathOnly(a.fact.pathAndQuery) === pathOnly(b.fact.pathAndQuery) &&
  a.slot === b.slot

/** Kernel-format token bound to (run, carrying exchange, origin, issued-at); the kernel re-derives this HMAC. */
function kernelToken(collector: HostOobCollectorCustody, c: Carrier): string {
  const issuedAt = String(c.custody.issuedAtMs)
  let origin = c.fact.origin
  try {
    origin = new URL(c.fact.origin).origin
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
  }
  const sig = createHmac('sha256', collector.hmacKey)
    .update([KERNEL_TOKEN_SCHEME, collector.runId, c.fact.exchangeId, origin, issuedAt].join('\0'))
    .digest('base64url')
  return `${KERNEL_TOKEN_SCHEME}.${issuedAt}.${sig}`
}

const factStartMs = (f: Readonly<HostExchangeFact>): number =>
  f.startedAt ?? f.timestampMs ?? Number.NaN

function armOf(c: Carrier, collector: HostOobCollectorCustody): OobCarrierArm {
  const startedAtMs = factStartMs(c.fact)
  const endedAtMs = c.fact.endedAt ?? startedAtMs + c.fact.durationMs
  const token = kernelToken(collector, c)
  // A live carrier sent in several exchanges cannot attribute a callback to this one (fail closed: no receipts).
  const hits = c.role === 'inert' || c.custody.sends === 1 ? c.custody.hits : []
  return {
    exchangeId: c.fact.exchangeId,
    carrierRole: c.role,
    origin: c.fact.origin,
    method: c.fact.method,
    pathTemplate: pathOnly(c.fact.pathAndQuery),
    carrierSlot: c.slot,
    token,
    startedAtMs,
    endedAtMs,
    observedUntilMs: Math.max(c.custody.observedUntilMs, endedAtMs),
    oobHits: hits.map(h => ({
      token,
      tokenRunId: collector.runId,
      protocol: h.protocol,
      hmacVerified: true,
      receivedAtMs: h.receivedAtMs,
    })),
  }
}

/**
 * Live `ctx.prove.oob` sends the inert control strictly before the probe, and collector custody over it closes at
 * settle time (after the probe), so its watch spans the probe's callback latency. Tier B alone reads that watch as
 * the run-shared IMDS sentinel's attribution window, which then always swallows the probe's own IMDS receipt. When
 * Tier B is the only tier in play (IMDS receipts, no readback echo), a control that ended before the probe started
 * claims only its pre-probe watch: a sentinel hit before the probe still overlaps (fail closed), the window-length
 * check runs against the shorter watch, and every control callback stays in `oobHits`. A control that overlapped or
 * followed the probe, or any readback case, keeps its full settle window.
 */
function controlArm(
  ctrl: OobCarrierArm,
  probe: OobCarrierArm,
  boundary: OobBoundaryEvidence | undefined,
): OobCarrierArm {
  const imdsOnly = !boundary?.readback && (boundary?.imdsReceipts?.length ?? 0) > 0
  if (!imdsOnly || !(ctrl.endedAtMs < probe.startedAtMs)) return ctrl
  const observedUntilMs = Math.max(
    ctrl.endedAtMs,
    Math.min(ctrl.observedUntilMs, probe.startedAtMs - 1),
  )
  return { ...ctrl, observedUntilMs }
}

/** No host-minted live carrier / collector: the kernel still settles the cited probe, with no carrier token. */
function uncarriedProbe(fact: Readonly<HostExchangeFact> | undefined): OobCarrierArm {
  const startedAtMs = fact ? factStartMs(fact) : Number.NaN
  const endedAtMs = fact?.endedAt ?? startedAtMs + (fact?.durationMs ?? 0)
  return {
    exchangeId: fact?.exchangeId ?? '',
    carrierRole: 'live',
    origin: fact?.origin ?? '',
    method: fact?.method ?? 'GET',
    pathTemplate: pathOnly(fact?.pathAndQuery ?? '/'),
    carrierSlot: 'uncarried',
    token: '',
    startedAtMs,
    endedAtMs,
    observedUntilMs: endedAtMs,
    oobHits: [],
  }
}

/** Every host-recorded request plane of an exchange (line, headers, body) as one text. */
const requestText = (f: Readonly<HostExchangeFact>): string =>
  [
    `${f.method} ${f.pathAndQuery}`,
    ...Object.entries(f.requestHeaders).map(([k, v]) => `${k}: ${v}`),
    f.rawRequestBody ?? '',
  ].join('\n')

const HEX_SECRET_CHARS = 32
const isHex = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')

/**
 * The 128-bit hex value in `body` whose sha256 the broker attested it served, if the body echoes one: the host
 * never holds the raw secret, so it recovers it from the exact digest (a non-preimage cannot match).
 */
function echoedSecret(body: string, sha256: string): string | null {
  const text = body.toLowerCase()
  for (let at = 0; at < text.length;) {
    if (!isHex(text[at]!)) {
      at++
      continue
    }
    let end = at
    while (end < text.length && isHex(text[end]!)) end++
    const run = text.slice(at, end)
    if (
      run.length === HEX_SECRET_CHARS &&
      createHash('sha256').update(run, 'utf8').digest('hex') === sha256
    )
      return run
    at = end
  }
  return null
}

/** Optional host-recorded 2-step readback response bodies paired with the probe and inert control arms. */
export interface OobReadbackBodies {
  readonly probeReadbackBody?: string | null
  readonly controlReadbackBody?: string | null
}

const combineResponseBodies = (primary: string, readback?: string | null): string =>
  readback ? (primary ? `${primary}\n${readback}` : readback) : primary

/**
 * Tier A / Tier B boundary evidence for the kernel from broker receipts on the carriers the probe sent: a
 * `readback_served` receipt (single-send token) whose attested secret the probe (or host-recorded probe readback)
 * response echoes, and every `imds_hit` receipt on a carried IMDS sentinel token. Receipts on an arm's own carrier
 * keep that arm's kernel token so the kernel's own-token vetoes still fire. `undefined` (blind external callback)
 * when none exist.
 */
function boundaryOf(
  collector: HostOobCollectorCustody,
  live: Carrier,
  control: Carrier | undefined,
  readbackBodies?: OobReadbackBodies,
): OobBoundaryEvidence | undefined {
  const tokenOf = (c: Carrier): string =>
    c.token === live.token
      ? kernelToken(collector, live)
      : control && c.token === control.token
        ? kernelToken(collector, control)
        : c.token
  const receipt = (c: Carrier, r: HostOobBoundaryReceipt): OobBoundaryReceipt => ({
    token: tokenOf(c),
    tokenRunId: collector.runId,
    receiptKind: r.kind,
    protocol: r.protocol,
    receivedAtMs: r.receivedAtMs,
    servedSecretSha256: r.servedSecretSha256,
  })
  const probeBody = combineResponseBodies(
    live.fact.rawResponseBody ?? '',
    readbackBodies?.probeReadbackBody,
  )
  const controlBody = combineResponseBodies(
    control?.fact.rawResponseBody ?? '',
    readbackBodies?.controlReadbackBody,
  )
  const carried = [...new Map(carriersOf(live.fact, collector).map(c => [c.token, c])).values()]
  let readback: OobBoundaryEvidence['readback'] = null
  for (const c of carried) {
    if (readback || c.custody.sends !== 1) continue
    for (const r of c.custody.receipts ?? []) {
      const secret =
        r.kind === 'readback_served' ? echoedSecret(probeBody, r.servedSecretSha256) : null
      if (secret) {
        readback = { responseSecret: secret, receipt: receipt(c, r) }
        break
      }
    }
  }
  const imdsReceipts = carried.flatMap(c =>
    (c.custody.receipts ?? []).filter(r => r.kind === 'imds_hit').map(r => receipt(c, r)),
  )
  if (!readback && imdsReceipts.length === 0) return undefined
  return {
    readback,
    imdsReceipts,
    probeRequestText: requestText(live.fact),
    probeResponseBody: probeBody,
    controlRequestText: control ? requestText(control.fact) : '',
    controlResponseBody: controlBody,
  }
}

/** Broker receipts with an attested served-secret digest (legacy OOB hits carry none). */
function boundaryReceipts(
  hits: ReturnType<HostOobBrokerView['checkCanary']>['hits'],
): HostOobBoundaryReceipt[] {
  return hits.flatMap(h => {
    const digest = h.receiptKind === 'imds_hit' ? h.imdsCanaryTokenSha256 : h.responseSecretSha256
    if (!h.receiptKind || typeof digest !== 'string' || typeof h.timestamp !== 'number') return []
    if (!Number.isSafeInteger(h.timestamp)) return []
    return [
      {
        kind: h.receiptKind,
        protocol: h.protocol,
        receivedAtMs: h.timestamp,
        servedSecretSha256: digest,
      },
    ]
  })
}

/**
 * Assemble the oob_custody request from cited exchanges + host collector custody. Probe = the newest cited live
 * carrier; control = a cited inert carrier of another token (the structural twin first, else any, so the kernel
 * names the mismatch). `facts` are the arm exchanges, probe last (the persisted finding target).
 */
export function assembleOobCustodyFromTrace(
  vulnClass: string,
  facts: readonly Readonly<HostExchangeFact>[],
  collector: HostOobCollectorCustody | undefined,
  runId = 'verify_finding',
  readbackBodies?: OobReadbackBodies,
): {
  readonly request: NonAuthzCustodyRequest
  readonly facts: readonly Readonly<HostExchangeFact>[]
} {
  const carriers = collector ? facts.flatMap(f => carriersOf(f, collector)) : []
  // An IMDS sentinel is a boundary target, not the OOB collector carrier: prefer a live carrier without imds receipts.
  const lives = carriers.filter(c => c.role === 'live')
  const live =
    lives.filter(c => !(c.custody.receipts ?? []).some(r => r.kind === 'imds_hit')).at(-1) ??
    lives.at(-1)
  if (!collector || !live) {
    const input = { vulnClass, runId: collector?.runId ?? runId, hmacKey: collector?.hmacKey ?? '' }
    const request = {
      family: 'oob_custody' as const,
      input: { ...input, probe: uncarriedProbe(facts.at(-1)) },
    }
    return { request, facts }
  }
  const inert = carriers.filter(
    c => c.role === 'inert' && c.token !== live.token && c.fact.exchangeId !== live.fact.exchangeId,
  )
  const control = inert.find(c => sameShape(c, live)) ?? inert[0]
  const boundary = boundaryOf(collector, live, control, readbackBodies)
  const probe = armOf(live, collector)
  return {
    request: {
      family: 'oob_custody',
      input: {
        vulnClass,
        runId: collector.runId,
        hmacKey: collector.hmacKey,
        ...(collector.graceMs !== undefined ? { graceMs: collector.graceMs } : {}),
        ...(collector.consumedTokens ? { consumedTokens: collector.consumedTokens } : {}),
        probe,
        inertControl: control ? controlArm(armOf(control, collector), probe, boundary) : null,
        ...(boundary ? { boundary } : {}),
      },
    },
    facts: control ? [control.fact, live.fact] : [live.fact],
  }
}

function collectorKey(broker: object): Uint8Array {
  let key = collectorKeys.get(broker)
  if (!key) collectorKeys.set(broker, (key = randomBytes(HMAC_KEY_BYTES)))
  return key
}

/** Every broker-minted carrier in one value (the broker's own non-global token grammar, scanned left to right). */
function brokerCarriers(value: string): { token: string; index: number }[] {
  const out: { token: string; index: number }[] = []
  for (let at = 0; at < value.length;) {
    const m = tokenPattern.exec(value.slice(at))
    if (!m) break
    out.push({ token: m[0].toLowerCase(), index: at + m.index })
    at += m.index + m[0].length
  }
  return out
}

const carries = (f: Readonly<HostExchangeFact>, token: string): boolean =>
  [f.pathAndQuery, ...Object.values(f.requestHeaders), f.rawRequestBody ?? ''].some(v =>
    v.toLowerCase().includes(token),
  )

/**
 * Live host OOB collector custody over the run's canary broker: carriers are broker-minted tokens the broker
 * attributes to `runId`; receipts are its run-scoped callbacks; issued-at / attribution come from the session's
 * host-recorded exchange log.
 */
export function hostOobCollectorFromBroker(
  broker: HostOobBrokerView,
  runId: string,
  sessionExchanges: () => readonly Readonly<HostExchangeFact>[],
  nowMs: () => number = Date.now,
): HostOobCollectorCustody {
  return {
    runId,
    hmacKey: collectorKey(broker),
    carriersIn: brokerCarriers,
    custodyOf: token => {
      const check = broker.checkCanary(token, { runId })
      if (!check.found) return null
      const sent = sessionExchanges()
        .filter(f => carries(f, token))
        .map(factStartMs)
        .filter(Number.isSafeInteger)
      if (sent.length === 0) return null
      return {
        issuedAtMs: Math.min(...sent),
        sends: sent.length,
        observedUntilMs: nowMs(),
        hits: check.hits.flatMap(h =>
          typeof h.timestamp === 'number' && Number.isSafeInteger(h.timestamp)
            ? [{ protocol: h.protocol, receivedAtMs: h.timestamp }]
            : [],
        ),
        receipts: boundaryReceipts(check.hits),
      }
    },
  }
}
