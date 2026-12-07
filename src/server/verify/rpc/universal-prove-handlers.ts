/**
 * Universal `ctx.prove.*` host executors (Council 23 Move 4; defensive control-vs-variant verification).
 *
 * Each handler choreographs its control and variant arms host-side, runs TWO isolated rounds with fresh host-minted
 * blind canaries (`CanaryVault`), stamps symbol-branded `HostVerifiedExchangeWitness` views over the Plane-1 host wire
 * records, and settles ONLY through the kernel `evaluateUniversalImpact`. Caller-supplied numbers, origins, or
 * credential strings never reach an oracle: balances come from `extractWireLeaves` over host-recorded responses, and
 * promoted arms are host-witnessed capability-custody leaves. Confirmed verdicts persist through the run `FindingSink`.
 *   - `prove.isolation` / `prove.accessBoundary`, `prove.mutation` / `prove.persistedMutation`: the legacy boundary /
 *     impact executors with investigator args kept verbatim and promoted arms resolved to capability custody;
 *   - `prove.headerContract`: `cors_credentialed_read` (anonymous same-surface control + optional isolated Chromium
 *     cross-origin read) and `open_redirect` (benign same-path control);
 *   - `prove.revocation`: `same_surface_reuse` (baseline < revocation < replay, anonymous control), settled by the
 *     witnessed effect (`effectRoute`: same binding 2xx on another surface before, 401 there after) — no
 *     caller label or host-minted attestation substitutes for it;
 *   - `prove.conservation`: host-serialized serial twin + concurrent burst over one canonical Plane-1 leaf.
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  createHostVerifiedExchangeWitness,
  evaluateUniversalImpact,
  type BrowserCrossOriginReadWitness,
  type UniversalImpactInput,
  type UniversalImpactVerdict,
} from '../../kernel/index.ts'
import {
  extractWireLeaves,
  isReadMethod,
  privateWireLeaves,
  sealWitnessedWireExchange,
  wireLeafValueDigest,
  type WitnessedWireExchange,
} from '../../kernel/wire-leaves.ts'
import type { HttpMethod } from '../../../domain.ts'
import {
  handleProveAccessBoundary,
  handleProveDifferential,
  handleProveInjection,
  handleProveOob,
  handleProvePersistedMutation,
  handleProveRace,
  handleProveSignedUrlMint,
  type ProveHandlerHost,
} from '../../verify-prove-handlers.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  kernelCustodyReceiptRow,
} from '../confirmed-finding-copy.ts'
import type { FindingSink } from '../finding-sink.ts'
import { agentProofAttribution } from '../inline/exec-verify-finding-identity.ts'
import {
  ownsCapturedSlotSeed,
  resolveProveCaptures,
  type ProveCaptureTemplate,
} from './prove-capture-fork.ts'
import {
  beginCanaryRound,
  canarySecretForRef,
  endCanaryRound,
  mintCanaryRef,
  type CanaryVault,
} from './canary-vault.ts'
import type {
  HostFsSentinelView,
  HostWireRecord,
  PromotedArm,
  VerifyCrossOriginReadRequest,
  VerifyCrossOriginReadResult,
} from './verify-rpc-types.ts'

export interface UniversalProveHost {
  readonly canaryVault: CanaryVault
  readonly legacyHost: ProveHandlerHost
  readonly findingSink?: FindingSink
  send(args: Record<string, unknown>, nonce: string): Promise<{ exchangeId: string }>
  race(args: Record<string, unknown>, nonce: string): Promise<{ results: { exchangeId: string }[] }>
  wire(exchangeId: string): HostWireRecord | undefined
  wireRecords(): Iterable<readonly [string, HostWireRecord]>
  response(exchangeId: string): { body: string | null; headers: Record<string, string> | null }
  promotedArm(arm: string): PromotedArm | undefined
  promote(args: Record<string, unknown>): PromotedArm
  crossOriginRead?(request: VerifyCrossOriginReadRequest): Promise<VerifyCrossOriginReadResult>
  /**
   * Persist one Plane-1 exchange through the run exchange recorder and return its real `broker_exchanges` id (null when
   * the exchange has no host wire record). Absent => no recorder is bound and cited exchanges cannot be persisted.
   */
  persistWireExchange?(exchangeId: string): string | null
  /**
   * Captured working wire template by `captureId` / `templateId` (credential / CSRF headers already dropped). Every
   * `ctx.prove.*` arm spec naming one is forked through `resolveProveArmRequest` before its executor runs.
   */
  capturedTemplate?(id: string): CapturedRequestTemplate | undefined
  /** Reserve one host Plane-1 sequence number for a host attestation event (sentinel mint / directory snapshot). */
  reserveSeq?(): number
  /** The run's attested out-of-root FS sentinel (local lab targets only; absent => `prove.fileBoundary` fails closed). */
  fsSentinel?(): HostFsSentinelView | undefined
  bump(counter: string): void
  /** Secret + canary scrub of a value leaving for Plane-2. */
  scrubRecord<T>(value: T): T
}

/** Concrete captured request a prove arm may start from (`UniversalProveHost.capturedTemplate`). */
export type CapturedRequestTemplate = ProveCaptureTemplate

// kovo-cap: physical:UNIVERSAL_PROVE_ROUNDS — two isolated rounds with fresh canaries (replay-stability floor).
const ROUNDS = 2
// kovo-cap: physical:RACE_BURST_WIDTH — `race.burst` accepts 2..10 requests.
const MAX_BURST = 10
// kovo-cap: physical:RACE_BURST_DEFAULT_WIDTH — default barrier width when the investigator omits `count`.
const DEFAULT_BURST = 3
const PROMOTED_PREFIX = 'cap:'

/** Host-only marker for local-lab raw wire path preservation (never JSON-serializable or worker-settable). */
export const HOST_RAW_WIRE_PATH: unique symbol = Symbol('kovo.host.rawWirePath')
/** Host-only opt-in letting a deliberate revocation arm reach a logout path (`allowSessionDestructive`). */
export const HOST_SESSION_DESTRUCTIVE: unique symbol = Symbol('kovo.host.sessionDestructive')
export const sessionDestructive = (arm: Arm): Arm => ({ ...arm, [HOST_SESSION_DESTRUCTIVE]: true })

type Arm = Record<string, unknown>
/** Structural kernel verdict every universal round settles on (universal impact, file boundary, auth state machine). */
export interface KernelRoundVerdict {
  readonly confirmed: boolean
  readonly oracleId: string
  readonly subRule: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: Readonly<Record<string, unknown>>
}
export interface RoundOutcome {
  readonly verdict: KernelRoundVerdict | UniversalImpactVerdict
  readonly exchangeIds: readonly string[]
  readonly target: { readonly origin: string; readonly method: string; readonly path: string }
  readonly canaryRef?: string
}

export const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
export const rec = (v: unknown): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {}
const pathOnly = (p: string): string => p.split('?', 1)[0] || '/'

/** Arm transport args for a persona handle or a host-promoted capability arm (never a raw credential). */
export function armArgs(host: UniversalProveHost, spec: unknown): { args: Arm; principal: string } {
  const r = typeof spec === 'string' ? { persona: spec } : rec(spec)
  const armId = str(r.arm ?? r.promotedArm)
  if (armId) {
    const p = host.promotedArm(armId)
    if (!p)
      throw new Error(
        `Unknown promoted arm "${armId.slice(0, 80)}"; bind it first with ctx.promoteCapability.`,
      )
    const capability = {
      handle: p.handle,
      target: p.target,
      ...(p.headerName ? { headerName: p.headerName } : {}),
      ...(p.cookieName ? { cookieName: p.cookieName } : {}),
    }
    return { args: { capability }, principal: p.handle }
  }
  const persona = str(r.persona ?? r.as)
  if (persona.startsWith(PROMOTED_PREFIX)) return armArgs(host, { arm: persona })
  return persona ? { args: { persona }, principal: persona } : { args: {}, principal: 'anonymous' }
}

function witnessOf(host: UniversalProveHost, exchangeId: string): WitnessedWireExchange | null {
  const w = host.wire(exchangeId)
  if (!w) return null
  const res = host.response(exchangeId)
  // Host seal (BH6-C23): the kernel re-verifies it, so only this Plane-1 record (never a copy) reaches an oracle.
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(exchangeId, 'broker_transcript'),
    seq: w.seq,
    origin: w.origin,
    method: w.method,
    path: w.pathAndQuery,
    status: w.status,
    principal: w.principal,
    credentialFingerprint: w.credentialFingerprint || null,
    requestHeaders: w.requestHeaders,
    requestBody: w.requestBody,
    responseHeaders: res.headers,
    responseBody: res.body,
  })
}
export const mustWitness = (host: UniversalProveHost, id: string): WitnessedWireExchange => {
  const w = witnessOf(host, id)
  if (!w) throw new Error(`Exchange ${id} has no Plane-1 host wire record.`)
  return w
}
export function targetOf(host: UniversalProveHost, id: string): RoundOutcome['target'] {
  const w = host.wire(id)!
  return { origin: w.origin, method: w.method, path: pathOnly(w.pathAndQuery) }
}

/** A spec names a request when it carries a path / route (`{ captureId }` specs are forked to one up front). */
const namesRequest = (spec: unknown): boolean => Boolean(str(rec(spec).path ?? rec(spec).route))

/** The read arm: a request-shaped `read` / `readRoute` / `route` spec, else a bare route string. */
const readSpecOf = (args: Arm): unknown =>
  [args.read, args.readRoute, args.route].find(namesRequest) ?? {
    path: args.readRoute ?? args.route,
  }

/** Request spec -> transport args (`{ captureId }` specs were already forked by `resolveProveCaptures`). */
export const requestArgs = (spec: unknown, dflt: string): Arm => {
  const r = rec(spec)
  const path = str(r.path ?? r.route ?? (typeof spec === 'string' ? spec : ''))
  if (!path) throw new Error('universal prove request spec requires a path or a captureId.')
  return {
    path,
    method: str(r.method).toUpperCase() || dflt,
    ...(r.headers !== undefined ? { headers: r.headers } : {}),
    ...(typeof r.body === 'string'
      ? { body: r.body }
      : r.json !== undefined
        ? { json: r.json }
        : {}),
    ...(typeof r.origin === 'string' ? { origin: r.origin } : {}),
  }
}

// --- prove.headerContract ---------------------------------------------------------------------------------------

async function corsRound(
  host: UniversalProveHost,
  args: Arm,
  round: number,
  nonce: string,
): Promise<RoundOutcome> {
  const victim = armArgs(host, args.victim ?? args.arm ?? args.persona)
  const req = requestArgs(args, 'GET')
  const canaryRef = mintCanaryRef(
    host.canaryVault,
    { persona: victim.principal, arm: 'probe', round },
    'origin',
  )
  const reqHeaders = { ...rec(req.headers), Origin: canaryRef }
  const v = await host.send(
    {
      ...req,
      ...victim.args,
      headers: reqHeaders,
      sessionGroupRole: 'probe',
      followRedirects: false,
    },
    nonce,
  )
  const a = await host.send(
    { ...req, headers: rec(req.headers), sessionGroupRole: 'control', followRedirects: false },
    nonce,
  )
  const canaryOrigin = canarySecretForRef(host.canaryVault, canaryRef)!
  const victimRead = mustWitness(host, v.exchangeId)
  const anonControl = mustWitness(host, a.exchangeId)
  const browserExecWitness = await browserWitness(host, victimRead, anonControl, canaryOrigin)
  const verdict = evaluateUniversalImpact({
    oracle: 'header_contract',
    input: {
      mode: 'cors_credentialed_read',
      canaryOrigin,
      victimRead,
      anonControl,
      browserExecWitness,
    },
  })
  return {
    verdict,
    exchangeIds: [v.exchangeId, a.exchangeId],
    target: targetOf(host, v.exchangeId),
    canaryRef,
  }
}

/** Isolated Chromium cross-origin credentialed read from the canary origin (absent driver => no witness). */
async function browserWitness(
  host: UniversalProveHost,
  victim: WitnessedWireExchange,
  anon: WitnessedWireExchange,
  canaryOrigin: string,
): Promise<BrowserCrossOriginReadWitness | null> {
  if (!host.crossOriginRead) return null
  const res = await host.crossOriginRead({
    targetUrl: new URL(victim.path, victim.origin).href,
    canaryOrigin,
    method: victim.method,
    personaHandle: victim.principal === 'anonymous' ? null : victim.principal,
    timeoutMs: 15_000,
  })
  const privateDigests = new Set(
    privateWireLeaves(victim, anon).leaves.map(l => wireLeafValueDigest(l.value)),
  )
  const read = res.crossOriginRead ? extractWireLeaves({ body: res.bodyText }) : []
  const hit = read.map(l => wireLeafValueDigest(l.value)).find(d => privateDigests.has(d))
  return {
    hostWitness: createHostVerifiedExchangeWitness(`browser_${randomUUID()}`, 'broker_transcript'),
    engine: res.engine,
    isolated: res.isolated,
    crossOriginRead: res.crossOriginRead,
    canaryOrigin,
    leakedLeafDigest: hit ?? '',
  }
}

async function redirectRound(
  host: UniversalProveHost,
  args: Arm,
  round: number,
  nonce: string,
): Promise<RoundOutcome> {
  const actor = armArgs(host, args.arm ?? args.persona)
  const req = requestArgs(args, 'GET')
  const param = str(args.param) || 'next'
  const canaryRef = mintCanaryRef(
    host.canaryVault,
    { persona: actor.principal, arm: 'probe', round },
    'origin',
  )
  const sep = String(req.path).includes('?') ? '&' : '?'
  const benign = str(args.benignValue) || '/'
  const v = await host.send(
    {
      ...req,
      ...actor.args,
      path: `${req.path}${sep}${param}=${canaryRef}`,
      sessionGroupRole: 'probe',
      followRedirects: false,
    },
    nonce,
  )
  const c = await host.send(
    {
      ...req,
      ...actor.args,
      path: `${req.path}${sep}${param}=${encodeURIComponent(benign)}`,
      sessionGroupRole: 'control',
      followRedirects: false,
    },
    nonce,
  )
  const verdict = evaluateUniversalImpact({
    oracle: 'header_contract',
    input: {
      mode: 'open_redirect',
      canaryOrigin: canarySecretForRef(host.canaryVault, canaryRef)!,
      variantProbe: mustWitness(host, v.exchangeId),
      benignControl: mustWitness(host, c.exchangeId),
    },
  })
  return {
    verdict,
    exchangeIds: [v.exchangeId, c.exchangeId],
    target: targetOf(host, c.exchangeId),
    canaryRef,
  }
}

// --- prove.revocation -------------------------------------------------------------------------------------------

/** The one-shot pre-revocation half (baseline read, optional effect `before`, the revocation itself). */
interface RevocationEvent {
  readonly base: string
  readonly effectBefore: string | null
  readonly rev: string
}

/**
 * A revocation is irreversible, so it is issued ONCE: every round re-replays the stale credential (fresh anonymous
 * control, effect `after`, and replay) against that single host-witnessed baseline < revocation pair.
 */
async function revocationRound(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
  event: { current: RevocationEvent | null },
): Promise<RoundOutcome> {
  const subject = armArgs(host, args.arm ?? args.persona)
  const read = requestArgs(readSpecOf(args), 'GET')
  // Optional witnessed effect: the same binding reads another authenticated surface before and after the revocation.
  const effectSpec = args.effect ?? args.effectRoute
  const effectRead = effectSpec ? requestArgs(effectSpec, 'GET') : null
  const probe = async (req: Arm): Promise<string> =>
    (await host.send({ ...req, ...subject.args, sessionGroupRole: 'probe' }, nonce)).exchangeId
  if (!event.current) {
    const revocation = requestArgs(args.revocation, 'POST')
    const base = await probe(read)
    const effectBefore = effectRead ? await probe(effectRead) : null
    event.current = { base, effectBefore, rev: await probe(sessionDestructive(revocation)) }
  }
  const { base, effectBefore, rev } = event.current
  const anon = (await host.send({ ...read, sessionGroupRole: 'control' }, nonce)).exchangeId
  const effectAfter = effectRead ? await probe(effectRead) : null
  const replay = await probe(read)
  const baseline = mustWitness(host, base)
  const kind = str(args.revocationKind) || 'logout'
  const effectIds = effectBefore && effectAfter ? [effectBefore, effectAfter] : []
  const verdict = evaluateUniversalImpact({
    oracle: 'temporal_revocation',
    input: {
      mode: 'same_surface_reuse',
      revocationKind: kind as 'logout',
      revokedCredentialFingerprint: baseline.credentialFingerprint ?? '',
      baselineAuthRead: baseline,
      revocationEvent: mustWitness(host, rev),
      postRevokeReplay: mustWitness(host, replay),
      anonControl: mustWitness(host, anon),
      revocationEffect: effectIds.length
        ? { before: mustWitness(host, effectIds[0]!), after: mustWitness(host, effectIds[1]!) }
        : null,
    },
  })
  const ids = [base, anon, rev, replay, ...effectIds]
  return { verdict, exchangeIds: ids, target: targetOf(host, base) }
}

// --- prove.conservation -----------------------------------------------------------------------------------------

/** True when no non-twin state-changing exchange was issued inside any twin read window (host-serialized). */
function noInterveningMutations(
  host: UniversalProveHost,
  windows: readonly (readonly [number, number])[],
  twinIds: ReadonlySet<string>,
): boolean {
  for (const [id, w] of host.wireRecords()) {
    if (twinIds.has(id) || isReadMethod(w.method)) continue
    if (windows.some(([lo, hi]) => w.seq > lo && w.seq < hi)) return false
  }
  return true
}

async function conservationRound(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
): Promise<RoundOutcome> {
  const actor = armArgs(host, args.arm ?? args.persona)
  const read = requestArgs(readSpecOf(args), 'GET')
  const mutation = {
    ...requestArgs(args.mutation, 'POST'),
    ...actor.args,
    sessionGroupRole: 'probe',
  }
  const width = Math.min(
    MAX_BURST,
    Math.max(2, Number.isSafeInteger(args.count) ? Number(args.count) : DEFAULT_BURST),
  )
  const reset = args.reset !== undefined ? requestArgs(args.reset, 'POST') : null
  const readArm = { ...read, ...actor.args, sessionGroupRole: 'control' }
  const twin = async (
    concurrent: boolean,
  ): Promise<{ before: string; mutations: string[]; after: string }> => {
    if (reset) await host.send({ ...reset, ...actor.args, sessionGroupRole: 'setup' }, nonce)
    const before = (await host.send(readArm, nonce)).exchangeId
    const mutations: string[] = []
    if (concurrent) {
      const burst = await host.race(
        { requests: Array.from({ length: width }, () => ({ ...mutation })) },
        nonce,
      )
      mutations.push(...burst.results.map(r => r.exchangeId))
    } else {
      for (let i = 0; i < width; i++)
        mutations.push((await host.send({ ...mutation }, nonce)).exchangeId)
    }
    return { before, mutations, after: (await host.send(readArm, nonce)).exchangeId }
  }
  const serial = await twin(false)
  const burst = await twin(true)
  const ids = [
    serial.before,
    ...serial.mutations,
    serial.after,
    burst.before,
    ...burst.mutations,
    burst.after,
  ]
  const seqOf = (id: string): number => host.wire(id)?.seq ?? -1
  const windows = [serial, burst].map(t => [seqOf(t.before), seqOf(t.after)] as const)
  const asTwin = (t: typeof serial) => ({
    before: mustWitness(host, t.before),
    mutations: t.mutations.map(id => mustWitness(host, id)),
    after: mustWitness(host, t.after),
  })
  const verdict = evaluateUniversalImpact({
    oracle: 'economic_conservation',
    input: {
      leafPath: str(args.leafPath),
      zeroInterveningMutations: noInterveningMutations(host, windows, new Set(ids)),
      serialTwin: asTwin(serial),
      concurrentBurst: { ...asTwin(burst), concurrency: width },
    },
  })
  return { verdict, exchangeIds: ids, target: targetOf(host, serial.mutations[0]!) }
}

// --- settlement ---------------------------------------------------------------------------------------------------

const VULN_CLASS: Readonly<Record<string, string>> = {
  cors_credentialed_read: 'cors_misconfiguration',
  open_redirect: 'open_redirect',
  temporal_revocation: 'session_revocation',
  economic_conservation: 'race_condition',
  file_boundary: 'path_traversal',
  auth_state_machine: 'auth_bypass',
}

/**
 * Kernel-attested authenticated attacker of an `auth_state_machine` confirmation (the oracle only confirms a logged-in
 * attacker), recorded as receipt `requiredRole` so CVSS scores the takeover PR:L instead of pre-auth PR:N.
 */
function attestedActor(v: RoundOutcome['verdict']): { readonly requiredRole?: string } {
  const who = v.oracleId === 'auth_state_machine' ? str(v.evidence.attacker) : ''
  return who ? { requiredRole: who } : {}
}

/** Host-minted universal receipt; `receiptSha256` is computed over exactly this object (stored verbatim). */
interface UniversalReceipt {
  readonly oracleId: string
  readonly subRule: string | null
  readonly rounds: readonly {
    readonly exchangeIds: readonly string[]
    readonly evidence: Readonly<Record<string, unknown>>
  }[]
}

/**
 * Persist every transcript exchange a confirmed receipt cites exactly once (→ real `broker_exchanges` ids). Ephemeral
 * transcript ids are never cited on a persisted finding: an id the recorder cannot persist is dropped (and counted).
 */
function persistCitedExchanges(
  host: UniversalProveHost,
  cited: readonly string[],
): ReadonlyMap<string, string> {
  const map = new Map<string, string>()
  if (!host.persistWireExchange) {
    host.bump('rpc.universal_prove.exchange_recorder_absent')
    return map
  }
  for (const id of cited) {
    if (map.has(id)) continue
    const saved = host.persistWireExchange(id)
    if (saved) map.set(id, saved)
    else host.bump('rpc.universal_prove.exchange_persist_missed')
  }
  return map
}

function persistConfirmed(
  host: UniversalProveHost,
  sink: FindingSink,
  rounds: readonly RoundOutcome[],
  minted: { readonly receipt: UniversalReceipt; readonly receiptSha256: string },
  idMap: ReadonlyMap<string, string>,
) {
  const { receipt: universalReceipt, receiptSha256 } = minted
  const last = rounds.at(-1)!
  const { origin, path } = last.target
  const method = last.target.method as HttpMethod
  const sub = last.verdict.subRule ?? last.verdict.oracleId
  const vulnClass = VULN_CLASS[sub] ?? VULN_CLASS[last.verdict.oracleId] ?? last.verdict.oracleId
  const attribution = agentProofAttribution(vulnClass)
  // Only persisted `broker_exchanges` ids are cited (the receipt rounds already carry the rewritten ids).
  const exchangeIds = [...new Set(universalReceipt.rounds.flatMap(r => r.exchangeIds))]
  const transcriptExchangeIds = [...new Set(rounds.flatMap(r => r.exchangeIds))]
  const reason = host.scrubRecord(last.verdict.reason)
  // kovo-cap: render:finding-title
  const title = host.scrubRecord(`${attribution.label} on ${method} ${path}`).slice(0, 200)
  const row = kernelCustodyReceiptRow({
    vulnClass,
    target: { origin, method, pathAndQuery: path },
    exchangeIds,
    confirmed: rounds.every(r => r.verdict.confirmed),
    rule: `${last.verdict.oracleId}:${sub}`,
    reason,
    observed: receiptSha256,
  })
  const receipt = { ...row, receipt: { ...row.receipt, ...attestedActor(last.verdict) } }
  const replaySpec = buildConfirmedProbeReplaySpec({
    origin,
    method,
    pathAndQuery: path,
    stepDescription: `${method} ${path} (${last.verdict.oracleId}:${sub})`,
    title,
    category: attribution.category,
    cwe: attribution.cwe,
    severity: calibratedConfirmedSeverity({ vulnClass, method, receipt, hostCustody: true }),
    severityRationale: `Confirmed ${rounds.length}x by the host confirmation kernel (${last.verdict.oracleId}:${sub}).`,
    impact: attribution.impact || reason,
    remediation: attribution.remediation,
    recheckInstructions: `Re-run ctx.prove on ${method} ${path} (two isolated host rounds).`,
  })
  const ref = sink.confirm({
    kind: 'kernel',
    origin,
    method,
    path,
    vulnClass,
    sourceOrigins: [origin],
    receipt,
    artifact: {
      title: `universal prove · ${last.verdict.oracleId}:${sub} · ${method} ${path}`.slice(0, 200),
      payload: {
        oracleId: last.verdict.oracleId,
        subRule: sub,
        receiptSha256,
        receipt: universalReceipt,
        exchangeIds,
        transcriptExchangeIds,
        exchangeIdMap: Object.fromEntries(idMap),
      },
    },
    replaySpec,
    finding: {
      title,
      status: 'confirmed',
      severity: replaySpec.severity,
      reason,
      remediation: replaySpec.remediation,
      impact: replaySpec.impact,
      recheck: replaySpec.recheckInstructions,
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: `Confirmed by host universal impact kernel (${last.verdict.oracleId}:${sub}) in ${rounds.length} isolated rounds.`,
      exchangeIds,
    },
  })
  if (ref.created) host.bump('finding_sink.universal_prove_confirmed')
  return ref
}

/** Settle `count` isolated kernel rounds (irreversible choreographies pass 1); confirmations persist via the sink. */
export async function settleRounds(
  host: UniversalProveHost,
  runRound: (round: number) => Promise<RoundOutcome>,
  count: number = ROUNDS,
): Promise<unknown> {
  const rounds: RoundOutcome[] = []
  for (let i = 0; i < count; i++) {
    const round = beginCanaryRound(host.canaryVault)
    try {
      rounds.push(await runRound(round))
    } finally {
      endCanaryRound(host.canaryVault)
    }
    if (!rounds.at(-1)!.verdict.confirmed) break
  }
  const confirmed = rounds.length === count && rounds.every(r => r.verdict.confirmed)
  const last = rounds.at(-1)!.verdict
  const sink = confirmed ? host.findingSink : undefined
  // A sink-bound confirmation cites persisted `broker_exchanges` ids; script-only verdicts keep transcript ids.
  const idMap = sink
    ? persistCitedExchanges(
        host,
        rounds.flatMap(r => r.exchangeIds),
      )
    : null
  const cite = (ids: readonly string[]): string[] =>
    idMap ? [...new Set(ids.flatMap(id => idMap.get(id) ?? []))] : [...ids]
  const receipt: UniversalReceipt | null = confirmed
    ? {
        oracleId: last.oracleId,
        subRule: last.subRule,
        rounds: rounds.map(r => ({
          exchangeIds: cite(r.exchangeIds),
          evidence: r.verdict.evidence,
        })),
      }
    : null
  const receiptSha256 = receipt
    ? createHash('sha256').update(JSON.stringify(receipt)).digest('hex')
    : null
  if (receipt) host.bump('rpc.universal_prove.receipts_minted')
  const sinkRef =
    sink && idMap && receipt && receiptSha256
      ? persistConfirmed(host, sink, rounds, { receipt, receiptSha256 }, idMap)
      : null
  return host.scrubRecord({
    ok: confirmed,
    confirmed,
    oracle: last.oracleId,
    subRule: last.subRule,
    rejectedBy: confirmed ? null : last.rejectedBy,
    reason: last.reason,
    rounds: rounds.map((r, i) => ({
      round: i + 1,
      confirmed: r.verdict.confirmed,
      rejectedBy: r.verdict.rejectedBy,
      exchangeIds: r.exchangeIds,
      ...(r.canaryRef ? { canaryRef: r.canaryRef } : {}),
    })),
    ...(receipt ? { receipt: { ...receipt, sha256: receiptSha256 } } : {}),
    ...(sinkRef ? { findingId: sinkRef.findingId } : {}),
  })
}

/** Legacy boundary / impact executors with investigator args kept verbatim and promoted arms resolved. */
function legacyArgs(
  host: UniversalProveHost,
  args: Arm,
  armKeys: readonly [string, string][],
): Arm {
  const out: Arm = { ...args }
  for (const [armKey, optsKey] of armKeys) {
    if (args[armKey] === undefined) continue
    const resolved = armArgs(host, args[armKey])
    out[optsKey] = { ...rec(args[optsKey]), ...resolved.args }
  }
  return out
}

/**
 * Dispatch one `ctx.prove.*` op (fail-closed). Every arm spec carrying `{ captureId }` is forked ONCE here through
 * `resolveProveCaptures` (universal `forkCapturedRequest`) before any executor runs, so all 10 methods share one
 * captured-request resolution path; a top-level `{ captureId, slot }` seed stays with its executor.
 */
export async function handleUniversalProve(
  host: UniversalProveHost,
  op: string,
  rawArgs: Arm,
  nonce: string,
): Promise<unknown> {
  host.bump('rpc.universal_prove.calls')
  const args = resolveProveCaptures(
    rawArgs,
    id => host.capturedTemplate?.(id),
    () => host.bump('rpc.universal_prove.capture_forked'),
    ownsCapturedSlotSeed(op, rawArgs),
  )
  const legacy = host.legacyHost
  if (op === 'prove.isolation' || op === 'prove.accessBoundary') {
    const a = legacyArgs(host, args, [
      ['controlArm', 'controlOptions'],
      ['probeArm', 'probeOptions'],
    ])
    return handleProveAccessBoundary(legacy, a, nonce)
  }
  if (op === 'prove.mutation' || op === 'prove.persistedMutation') {
    // Same promoted-arm / persona arm vocabulary as `prove.isolation` (control/read vs. probe/mutate).
    const a = legacyArgs(host, args, [
      ['controlArm', 'readOptions'],
      ['readArm', 'readOptions'],
      ['probeArm', 'mutateOptions'],
      ['mutateArm', 'mutateOptions'],
    ])
    return handleProvePersistedMutation(legacy, a, nonce)
  }
  if (op === 'prove.headerContract') {
    const mode = str(args.mode) || 'cors_credentialed_read'
    if (mode === 'open_redirect')
      return settleRounds(host, r => redirectRound(host, args, r, nonce))
    if (mode !== 'cors_credentialed_read')
      throw new Error('prove.headerContract mode must be cors_credentialed_read or open_redirect.')
    return settleRounds(host, r => corsRound(host, args, r, nonce))
  }
  if (op === 'prove.revocation') {
    const event = { current: null as RevocationEvent | null }
    return settleRounds(host, () => revocationRound(host, args, nonce, event))
  }
  if (op === 'prove.conservation')
    return settleRounds(host, () => conservationRound(host, args, nonce))
  if (op === 'prove.differential') return handleProveDifferential(legacy, args, nonce)
  if (op === 'prove.oob') return handleProveOob(legacy, args, nonce)
  if (op === 'prove.race') return handleProveRace(legacy, args, nonce)
  if (op === 'prove.injection') return handleProveInjection(legacy, args, nonce)
  if (op === 'prove.signedUrlMint') return handleProveSignedUrlMint(legacy, args, nonce)
  throw new Error('Unsupported universal prove operation.')
}

/** `ctx.promoteCapability`: bind a Plane-1 witnessed leaf as a host session arm (raw strings refused). */
export function handlePromoteCapability(host: UniversalProveHost, args: Arm): unknown {
  const arm = host.promote(args)
  return host.scrubRecord({
    ok: true,
    arm: arm.arm,
    target: arm.target,
    sourceExchangeId: arm.sourceExchangeId,
    leafPath: arm.leafPath,
    provenance: 'host_witnessed_wire_leaf',
  })
}
