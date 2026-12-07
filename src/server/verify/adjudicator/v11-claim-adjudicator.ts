/**
 * Recall v11 — explicit oracle claims for the `HostTranscriptAdjudicator` (K2a field-scope RLS, K3 capability-lattice
 * intra-tenant RBAC, K4 identity binding, M6b anti-abuse parity).
 *
 * A claim carries ONLY exchange-id pointers and the claimed principals / field. Every attested fact is re-derived
 * host-side from the signed `HostFactLog`, the host mint ledger and host role premises: exchanges (always the full
 * host-complete transcript, never a claim-selected subset), actors / tenants / roles (vault personas), the mint's object
 * identity (from the mint response), the K4 credential owner (the self-read session's host actor), the K3 role premise
 * (`hostRolePremises` only) and anti-abuse burst completeness. Each claim dispatches synchronously to the untouched pure
 * kernel oracle; nothing here loosens a kernel invariant, it only adds fail-closed host checks in front of them.
 * Council Option C `flow_canary`: the byte-level, dialect-free oracle receives every host-signed exchange as raw custody
 * bytes plus a mint ledger re-derived from `hostMintLedger` (owner, tenant and mint order are host facts, never claimed).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import {
  assertSynchronousVerdict, buildEvidenceFactGraph, evaluateAntiAbuseParity, type AntiAbuseExchange, type BoundKernel,
  type FieldScopeRlsClaim, type HostCanaryMintRecord, type IdentityBindingClaim, type IntraTenantRbacExchange, type IntraTenantRbacInput,
  type FlowCanaryFact, type FlowCanaryMint, type IntraTenantRolePremise, type MintedCanaryInput, type RawFactExchangeInput,
  type IntraTenantRbacVerdict, type TenancyCanaryInput, type TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import { decodeProtocolRequest, type ProtocolTransport } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import {
  captureFlowCanarySnapshot, captureIntraTenantRbacSnapshot, captureTenancyCanarySnapshot, saveKernelInputSnapshot,
  type KernelInputSnapshotV1, type KisPersona, type KisStoreLike,
} from '../replay/kernel-input-snapshot.ts'
import { matchHostRolePremise } from '../inline/role-premise-matcher.ts'

/** K2a field-scope RLS claim: the kernel derives the mint object identity itself (never from the claim). */
export interface V11FieldScopeRlsClaim {
  readonly oracle: 'field_scope_rls'
  readonly canary: string
  readonly objectId: string
  readonly fieldPath: string
  readonly privilegedExchangeId: string
  readonly witnessExchangeId: string
}
/** K4 identity-binding claim; the credential owner is the host-resolved actor of the self-read (never claimed). */
export interface V11IdentityBindingClaim extends Omit<IdentityBindingClaim, 'credentialOwner'> {
  readonly oracle: 'identity_binding'
}
/** M6b anti-abuse parity claim: the burst must cover EVERY host-recorded same-target exchange up to the control. */
export interface V11AntiAbuseParityClaim {
  readonly oracle: 'anti_abuse_parity'
  readonly invalidBurstExchangeIds: readonly string[]
  readonly validControlExchangeId: string
}
/** K3 intra-tenant RBAC claim with explicit role slots; the premise comes only from `hostRolePremises`. */
export interface V11IntraTenantRbacClaim {
  readonly oracle: 'intra_tenant_rbac'
  readonly probeExchangeId: string
  readonly privilegedControlExchangeId?: string
  readonly beforeReadExchangeId?: string
  readonly afterReadExchangeId?: string
  readonly capabilityUnlockBeforeExchangeId?: string
  readonly capabilityUnlockAfterExchangeId?: string
  readonly controlExchangeIds?: readonly string[]
  readonly anonExchangeIds?: readonly string[]
  readonly targetTenant?: string
  readonly readbackMarker?: string
  readonly readbackField?: string
}
/** Council Option C byte-level cross-tenant read: host-minted canary flows seed request -> cross-tenant probe response. */
export interface V11FlowCanaryClaim {
  readonly oracle: 'flow_canary'
  readonly canary: string
  readonly seedExchangeId: string
  readonly probeExchangeId: string
  readonly anonControlExchangeId: string
}
export type V11OracleClaim =
  | V11FieldScopeRlsClaim | V11IdentityBindingClaim | V11AntiAbuseParityClaim | V11IntraTenantRbacClaim | V11FlowCanaryClaim

export interface V11ClaimContext {
  readonly kernel: BoundKernel
  readonly factLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  /** C11: plan-scoped mint ledger; when set, replaces `hostMintLedger` so unrelated seeds never shadow this claim. */
  readonly scopedMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** C20: host-attested tenant memberships per persona handle (`hostTenantMembershipsFromFactLog`), unioned with the persona config set. */
  readonly hostTenantMemberships?: ReadonlyMap<string, readonly string[]>
  readonly vulnClassHint?: string
  /** C3-P1 diagnostic Kernel-Input Snapshot sink; persistence is best-effort and never changes the verdict. */
  readonly kisSink?: V11KisSink
}

/** Structured result of one best-effort KIS persist (secret-free: codes and sizes only). */
export type V11KisPersistResult =
  | { readonly saved: true; readonly oracle: string; readonly snapshotId: string }
  | { readonly saved: false; readonly oracle: string; readonly reason: 'snapshot_over_cap' | 'persist_failed'; readonly bytes?: number; readonly errorName?: string }

/** Where live `flow_canary` / `intra_tenant_rbac_bfla` kernel inputs land (`kernel_input_snapshots` in `kovo.sqlite`). */
export interface V11KisSink {
  readonly store: KisStoreLike
  readonly runId: string
  readonly attemptIndex: number
  readonly opId?: string | null
  /** Structured persist outcome; when absent, failures surface as a secret-free `process.emitWarning`. */
  readonly onResult?: (result: V11KisPersistResult) => void
}

/**
 * Best-effort diagnostic capture: a capture / sanitize / persist failure is reported structurally (never swallowed,
 * never thrown) so diagnostic persistence can never fail an adjudication.
 */
export function persistV11Kis(
  ctx: Pick<V11ClaimContext, 'kisSink' | 'personas'>, oracle: string, capture: (personas: readonly KisPersona[]) => KernelInputSnapshotV1,
): void {
  const sink = ctx.kisSink
  if (!sink) return
  let result: V11KisPersistResult
  try {
    const personas: KisPersona[] = [...ctx.personas].map(([handle, p]) => ({
      handle, tenantRef: p.tenantRef ?? null, role: typeof p.privilege === 'string' && p.privilege.trim() ? p.privilege : null,
    }))
    const saved = saveKernelInputSnapshot(sink.store, capture(personas), { runId: sink.runId, attemptIndex: sink.attemptIndex })
    result = saved.saved
      ? { saved: true, oracle, snapshotId: saved.row.id }
      : { saved: false, oracle, reason: saved.reason, bytes: saved.bytes }
  } catch (err) {
    result = { saved: false, oracle, reason: 'persist_failed', errorName: err instanceof Error ? err.name : typeof err }
  }
  try {
    if (sink.onResult) sink.onResult(result)
    else if (!result.saved) process.emitWarning(`KIS ${oracle} snapshot not persisted: ${result.reason}`, { code: 'KOVO_KIS_PERSIST' })
  } catch (err) {
    process.emitWarning(`KIS onResult callback threw (${err instanceof Error ? err.name : typeof err})`, { code: 'KOVO_KIS_PERSIST' })
  }
}

/** Observer callbacks of `evaluateLiveTenancyOrRbac` (structurally identical to its `onRbacKernel` / `onTenancyCanaryEvaluated`). */
export interface LiveKernelKisTaps {
  readonly onRbacKernel: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void
  readonly onTenancyCanaryEvaluated: (i: TenancyCanaryInput, v: TenancyCanaryVerdict) => void
}

/**
 * The ONE live KIS wiring for host-brokered tenancy / RBAC verification: every kernel evaluation (confirmed AND
 * rejected) persists a secret-free capsule through `persistV11Kis`. `getSink` is read per evaluation so a lazily
 * minted run sink (`verify_finding`) is honoured; an absent sink makes both taps inert.
 */
export function liveKernelKisTaps(
  getSink: () => V11KisSink | undefined, personas: V11ClaimContext['personas'],
): LiveKernelKisTaps {
  // `opId: null` falls back to the kernel's protocol-aware `operationKey` inside the capture.
  const tap = (oracle: string, capture: (opId: string | null, ps: readonly KisPersona[]) => KernelInputSnapshotV1): void => {
    const kisSink = getSink()
    persistV11Kis({ kisSink, personas }, oracle, ps => capture(kisSink?.opId ?? null, ps))
  }
  return {
    onRbacKernel: (i, v) => tap('intra_tenant_rbac_bfla', (opId, ps) => captureIntraTenantRbacSnapshot(i, v, { opId, personas: ps })),
    onTenancyCanaryEvaluated: (i, v) => tap('tenancy_canary', (opId, ps) => captureTenancyCanarySnapshot(i, v, { opId, personas: ps })),
  }
}

/** Kernel-adjudicated v11 verdict; the adjudicator adds the typed missing-fact slot and transcript-level fallbacks. */
export interface V11ClaimOutcome {
  readonly confirmed: boolean
  readonly adjudicatorPath: 'field_scope_rls' | 'identity_binding' | 'anti_abuse_parity' | 'intra_tenant_rbac_bfla' | 'flow_canary'
  readonly oracleId: string
  readonly vulnClass: string
  readonly transport: ProtocolTransport | null
  readonly operationKey: string | null
  readonly reason: string
  readonly rejectedBy: string | null
  readonly exchangeIds: readonly string[]
  readonly oobEventIds: readonly string[]
  readonly browserTraceIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow
  readonly evidence: Readonly<Record<string, string | number | boolean>>
}

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')

/** Next.js RSC Flight NDJSON row (`<hex id>:<payload>`); decoded only by the shared `extractNextActionFlightData` path. */
const FLIGHT_ROW_LINE_RE = /^[0-9a-f]{1,8}:/i
const FLIGHT_MEDIA: Readonly<Record<string, string>> = Object.freeze({ 'content-type': 'text/x-component' })

/**
 * Parse a raw JSON object/array body, or a clean RSC Flight NDJSON body (every non-empty line an `<id>:<payload>` row:
 * its first data row, `undefined` on any error / auth-denial / redirect frame). Anything else is `undefined`.
 */
export function parseJsonSafe(raw: string | null | undefined): unknown {
  if (!raw) return undefined
  const t = raw.trim()
  if (!t) return undefined
  if (t[0] === '{' || t[0] === '[') { try { return JSON.parse(t) } catch { return undefined } }
  const rows = t.split(/\r?\n/).filter(l => l.trim().length > 0)
  return rows.every(l => FLIGHT_ROW_LINE_RE.test(l)) ? extractNextActionFlightData(FLIGHT_MEDIA, t) : undefined
}

const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set(['id', 'uuid', 'uid', 'objectid', 'nodeid'])
const MAX_MINT_WALK_DEPTH = 8
const MAX_MINT_WALK_ITEMS = 64

/** Host-resolved role: the vault persona privilege, else the host-normalized fact role. */
function hostRoleOf(fact: HostExchangeFact, personas: ReadonlyMap<string, ResolvedPersona>): string | null {
  const privilege = fact.actor ? personas.get(fact.actor)?.privilege : undefined
  return (typeof privilege === 'string' && privilege.trim()) ? privilege : fact.actorRole
}
const hostTenantOf = (fact: HostExchangeFact, personas: ReadonlyMap<string, ResolvedPersona>): string | null =>
  fact.actorTenant ?? (fact.actor ? personas.get(fact.actor)?.tenantRef ?? null : null)

/**
 * C20: the attested tenant membership set of `actor` (normalized): the vault persona's primary `tenantRef` plus every
 * tenant its operator-configured role label declares (`classifyPersonaMetadata`: `tenant:` / `(team)` /
 * `[memberships=...]`), unioned with the host-attested memberships (`hostTenantMembershipsFromFactLog`). Only ever
 * WIDENS the attacker's own-tenant set, so it can only turn a confirm into `same_tenant` (fail-closed), never
 * manufacture a cross-tenant verdict.
 */
export function hostTenantMembershipsOf(
  actor: string | null | undefined, personas: ReadonlyMap<string, ResolvedPersona>,
  hostMemberships?: ReadonlyMap<string, readonly string[]>,
): ReadonlySet<string> {
  const out = new Set<string>()
  if (!actor) return out
  const add = (t: unknown): void => { const n = typeof t === 'string' ? normTenant(t) : null; if (n) out.add(n) }
  const p = personas.get(actor)
  if (p) {
    add(p.tenantRef)
    const meta = classifyPersonaMetadata({
      handle: p.handle, roleLabel: p.roleLabel ?? null, tenantRef: p.tenantRef ?? null, privilege: p.privilege ?? null,
    })
    for (const t of meta.tenants) add(t)
  }
  for (const t of hostMemberships?.get(actor) ?? []) add(t)
  return out
}

/**
 * C20 production producer of `V11ClaimContext.hostTenantMemberships`: every tenant the HOST stamped on an exchange it
 * sent as each persona (`actorTenant`, bound from the persona / minted credential at record time, never LLM-supplied).
 * A persona the host observed acting inside several tenants (multi-org seats, header-scoped tenant switching) is a
 * member of each. Capability-sealed `cap:` actors are distinct principals and never widen their minter's set.
 */
export function hostTenantMembershipsFromFactLog(factLog: HostFactLog): Map<string, string[]> {
  const sets = new Map<string, Set<string>>()
  for (const f of factLog.orderedExchanges()) {
    const tenant = normTenant(f.actorTenant)
    if (!f.actor || f.actor.startsWith('cap:') || !tenant) continue
    const set = sets.get(f.actor) ?? new Set<string>()
    set.add(tenant)
    sets.set(f.actor, set)
  }
  return new Map([...sets].map(([actor, set]) => [actor, [...set]]))
}

/**
 * C20: when the probe principal's attested membership set includes the seed tenant, re-attribute the probe to that
 * tenant so the untouched kernel itself rejects `same_tenant` (multi-team / header-scoped clean twins are not FPs).
 */
function membershipAttributedFlowFacts(
  facts: readonly FlowCanaryFact[], seedId: string, probe: HostExchangeFact | undefined, ctx: V11ClaimContext,
): FlowCanaryFact[] | null {
  const seedTenant = facts.find(x => x.exchangeId === seedId)?.tenantId ?? null
  const probeFact = probe ? facts.find(x => x.exchangeId === probe.exchangeId) : undefined
  if (!seedTenant || !probe || !probeFact || probeFact.isAnonymous || probeFact.tenantId === seedTenant) return null
  if (!hostTenantMembershipsOf(probe.actor, ctx.personas, ctx.hostTenantMemberships).has(seedTenant)) return null
  return facts.map(x => (x.exchangeId === probeFact.exchangeId ? { ...x, tenantId: seedTenant } : x))
}

/** Every host-signed exchange as a kernel `EvidenceFactGraph` input (never a claim-selected subset). */
function v11RawExchanges(factLog: HostFactLog, personas: ReadonlyMap<string, ResolvedPersona>): RawFactExchangeInput[] {
  return factLog.orderedExchanges().map(f => {
    const reqJson = parseJsonSafe(f.rawRequestBody)
    const resJson = parseJsonSafe(f.rawResponseBody)
    return {
      exchangeId: f.exchangeId, seq: f.seq, timestampMs: f.timestampMs ?? null, origin: f.origin, method: f.method,
      pathAndQuery: f.pathAndQuery, actorPersona: f.actor, tenant: hostTenantOf(f, personas), role: hostRoleOf(f, personas),
      status: f.status, requestHeaders: f.requestHeaders, requestBody: f.rawRequestBody,
      ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: f.responseHeaders, responseBody: f.rawResponseBody,
      ...(resJson !== undefined ? { responseJson: resJson } : {}),
      ...(f.cleanSession !== undefined ? { cleanSession: f.cleanSession } : {}),
      ...(f.consumedCapabilities ? { consumedCapabilities: f.consumedCapabilities } : {}),
      ...(f.emittedCapabilities ? { emittedCapabilities: f.emittedCapabilities } : {}),
    }
  })
}

/**
 * Host-derived object identity of a mint: the single primary id carried by the response object(s) whose own scalar
 * fields hold the canary. Ambiguous or absent identity yields `null` so the oracle fails closed.
 */
function mintObjectId(fact: HostExchangeFact | undefined, canary: string): string | null {
  const ids = new Set<string>()
  const walk = (node: unknown, depth: number): void => {
    if (depth > MAX_MINT_WALK_DEPTH || node === null || typeof node !== 'object') return
    if (Array.isArray(node)) { for (const x of node.slice(0, MAX_MINT_WALK_ITEMS)) walk(x, depth + 1); return }
    const entries = Object.entries(node as Record<string, unknown>)
    if (entries.some(([, v]) => typeof v === 'string' && v.includes(canary))) {
      for (const [k, v] of entries) {
        if (PRIMARY_ID_KEYS.has(k.toLowerCase().replace(/[_-]+/g, '')) && (typeof v === 'string' || typeof v === 'number')) ids.add(String(v))
      }
    }
    for (const [, v] of entries) walk(v, depth + 1)
  }
  walk(fact ? parseJsonSafe(fact.rawResponseBody) : undefined, 0)
  return ids.size === 1 ? [...ids][0]! : null
}

function v11MintedCanaries(ledger: readonly HostCanaryMintRecord[] | undefined, factLog: HostFactLog): MintedCanaryInput[] {
  return (ledger ?? []).map(m => ({
    value: m.canary, tenant: m.ownerTenant, persona: m.ownerPersona,
    mintExchangeId: m.mintedInExchangeId ?? null, mintSeq: m.mintedSeq ?? null,
    objectId: mintObjectId(m.mintedInExchangeId ? factLog.getExchange(m.mintedInExchangeId) : undefined, m.canary),
  }))
}

function toRbacExchange(f: HostExchangeFact, personas: ReadonlyMap<string, ResolvedPersona>): IntraTenantRbacExchange {
  const reqJson = parseJsonSafe(f.rawRequestBody)
  const resJson = parseJsonSafe(f.rawResponseBody)
  return {
    exchangeId: f.exchangeId, seq: f.seq, origin: f.origin, method: f.method, path: f.pathAndQuery,
    requestHeaders: f.requestHeaders, ...(f.rawRequestBody !== null ? { requestBody: reqJson ?? f.rawRequestBody } : {}),
    status: f.status ?? 0, responseHeaders: f.responseHeaders,
    ...(f.rawResponseBody !== null ? { responseBody: f.rawResponseBody } : {}), ...(resJson !== undefined ? { responseJson: resJson } : {}),
    actorPersona: f.actor, actorTenant: hostTenantOf(f, personas), actorRole: hostRoleOf(f, personas),
  }
}

function toAntiAbuseExchange(f: HostExchangeFact): AntiAbuseExchange {
  const resJson = parseJsonSafe(f.rawResponseBody)
  return {
    exchangeId: f.exchangeId, seq: f.seq, origin: f.origin, method: f.method, pathAndQuery: f.pathAndQuery, status: f.status,
    timestampMs: f.timestampMs ?? null, requestHeaders: f.requestHeaders, requestBody: f.rawRequestBody,
    responseHeaders: f.responseHeaders, responseBody: f.rawResponseBody, ...(resJson !== undefined ? { responseJson: resJson } : {}),
  }
}

const V11_VULN_CLASS: Readonly<Record<V11OracleClaim['oracle'], string>> = Object.freeze({
  field_scope_rls: 'field_scope_rls', identity_binding: 'identity_binding', anti_abuse_parity: 'rate_limit', intra_tenant_rbac: 'bfla',
  flow_canary: 'cross_tenant_data_access',
})

const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
/** Lexical share / grant / visibility mutation markers (host-flagged as an UNRESOLVED grant, so the kernel vetoes it). */
const SHARE_PATH_RE = /(?:^|[/._-])(?:shar(?:e[sd]?|ing)|grants?|permissions?|visibility|invit\w*|collaborators?|members(?:hip)?|acls?|access)(?:[/._?-]|$)/i
const SHARE_BODY_RE = /"(?:shar(?:e[sd]?|ed_?with)|grant(?:s|ees?)?|permissions?|collaborators?|invitees?|is_?public|public|visibility|acl)"\s*:/i
const normTenant = (t: string | null | undefined): string | null => (norm(t) ? norm(t).replace(/_/g, '-') : null)

/**
 * Broker-injected transport / auth envelope headers: persona credentials, CSRF binding, same-origin `Origin`/`Referer`
 * on authenticated mutations and framing. Semantic application headers (`content-type`, `trpc-accept`, `next-action`,
 * `x-tenant-id`, ...) are never envelope.
 */
const ENVELOPE_HEADER_RE = /^(?:origin|referer|cookie|authorization|proxy-authorization|x-(?:csrf|xsrf)(?:-[a-z0-9-]+)?|content-length|host|user-agent|accept-encoding|connection)$/
/** Canonical header bytes: lower-cased names, sorted (header order / name case never distinguish two requests). */
function canonicalHeaderBytes(headers: Readonly<Record<string, string>>, keep: (name: string) => boolean = () => true): string {
  const lines = Object.entries(headers).map(([k, v]) => `${k.trim().toLowerCase()}: ${v}`)
  return lines.filter(l => keep(l.slice(0, l.indexOf(':')))).sort().join('\n')
}

/**
 * Probe re-serialized without the broker envelope headers the anon control lacks. Only consulted after the raw-byte
 * kernel run reached `anon_target_mismatch`, i.e. every custody / reflection veto already passed on the raw probe bytes;
 * envelope headers the anon control DOES carry stay and must match byte-for-byte (an "anon" control carrying its own
 * credential or Origin can never be aligned away).
 */
function envelopeAlignedFlowFacts(facts: readonly FlowCanaryFact[], probe: HostExchangeFact | undefined, anon: HostExchangeFact | undefined): FlowCanaryFact[] | null {
  if (!probe || !anon) return null
  const anonNames = new Set(Object.keys(anon.requestHeaders).map(k => k.trim().toLowerCase()))
  const aligned = canonicalHeaderBytes(probe.requestHeaders, k => !ENVELOPE_HEADER_RE.test(k) || anonNames.has(k))
  return facts.map(x => (x.exchangeId === probe.exchangeId ? { ...x, requestHeaderBytes: aligned } : x))
}

/** Host custody record of one signed exchange: every request header + body byte (vetoes only ever get stricter). */
function toFlowFact(f: HostExchangeFact, personas: ReadonlyMap<string, ResolvedPersona>): FlowCanaryFact {
  const anonymous = !norm(f.actor) || norm(f.actor) === 'anon' || norm(f.actor) === 'anonymous'
  const method = f.method.toUpperCase()
  const requestTarget = `${method} ${f.pathAndQuery}`
  const requestBytes = f.rawRequestBody ?? ''
  const shareLike = !SAFE_METHODS.has(method) && (SHARE_PATH_RE.test(f.pathAndQuery) || SHARE_BODY_RE.test(requestBytes))
  return {
    exchangeId: f.exchangeId, seq: f.seq, principalId: anonymous ? 'anonymous' : f.actor!, isAnonymous: anonymous,
    tenantId: anonymous ? null : normTenant(hostTenantOf(f, personas)), status: f.status ?? 0, requestTarget,
    requestHeaderBytes: canonicalHeaderBytes(f.requestHeaders),
    requestBytes, responseBytes: f.rawResponseBody ?? '', ...(shareLike ? { shareGrant: { target: null } } : {}),
  }
}

/**
 * Host mint ledger -> kernel ledger. A record is anchored at its host-recorded mint exchange (or, when unbound, at the
 * FIRST host-recorded request carrying it); the host minted the value before sending that exchange, so the kernel mint
 * seq is `anchor.seq - 1`. Unanchorable or ambiguously-owned canaries are dropped (kernel: `canary_unminted`).
 */
function toFlowMintLedger(ledger: readonly HostCanaryMintRecord[] | undefined, factLog: HostFactLog): Map<string, FlowCanaryMint> {
  const out = new Map<string, FlowCanaryMint>()
  const owners = new Map<string, string>()
  const ordered = factLog.orderedExchanges()
  for (const m of ledger ?? []) {
    const owner = `${norm(m.ownerPersona)}|${normTenant(m.ownerTenant) ?? ''}|${m.purpose}`
    if ((owners.get(m.canary) ?? owner) !== owner) { owners.set(m.canary, '\u0000ambiguous'); out.delete(m.canary); continue }
    owners.set(m.canary, owner)
    if (out.has(m.canary)) continue
    const anchor = m.mintedInExchangeId
      ? factLog.getExchange(m.mintedInExchangeId)
      : ordered.find(f => `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`.includes(m.canary))
    if (!anchor) continue
    out.set(m.canary, {
      value: m.canary, purpose: m.purpose === 'victim_seed' ? 'tenancy_seed' : m.purpose, ownerPrincipalId: m.ownerPersona,
      ...(normTenant(m.ownerTenant) ? { ownerTenantId: normTenant(m.ownerTenant)! } : {}), seq: anchor.seq - 1,
    })
  }
  return out
}

function v11Outcome(ctx: V11ClaimContext, p: {
  readonly claim: V11OracleClaim
  readonly path: V11ClaimOutcome['adjudicatorPath']
  readonly oracleId: string
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly reason: string
  readonly target: HostExchangeFact | undefined
  readonly exchangeIds: readonly (string | null | undefined)[]
  readonly transport?: ProtocolTransport | 'unknown'
  readonly operationKey?: string | null
  readonly observed: string
  readonly expected: string
  readonly evidence?: Readonly<Record<string, string | number | boolean>>
}): V11ClaimOutcome {
  const vulnClass = ctx.vulnClassHint?.trim() || V11_VULN_CLASS[p.claim.oracle]
  const exchangeIds = [...new Set(p.exchangeIds.filter((x): x is string => typeof x === 'string' && x.length > 0))]
  const confirmed = p.confirmed && p.target !== undefined
  const receiptRow: ReplayProofReceiptRow | undefined = confirmed && p.target ? {
    receipt: {
      vulnClass, target: { origin: p.target.origin, method: p.target.method, pathAndQuery: p.target.pathAndQuery },
      exchangeIds: [...exchangeIds], oobEventIds: [], browserTraceIds: [], claimedDelta: p.reason,
    },
    verification: { confirmed, vulnClass, rule: p.oracleId, reason: p.reason, observed: p.observed, expected: p.expected },
  } : undefined
  return {
    confirmed, adjudicatorPath: p.path, oracleId: p.oracleId, vulnClass,
    transport: p.transport && p.transport !== 'unknown' ? p.transport : null, operationKey: p.operationKey ?? null,
    reason: p.reason, rejectedBy: confirmed ? null : (p.rejectedBy ?? 'v11_claim_target_unrecorded'),
    exchangeIds, oobEventIds: [], browserTraceIds: [], ...(receiptRow ? { receiptRow } : {}),
    evidence: {
      ...p.evidence, adjudicator: 'host_transcript_adjudicator', v11Oracle: p.claim.oracle, kernelConfirmed: confirmed,
      // BH2-02: explicit probe (receipt-target) pointer for every claim kind; narrative role tagging never infers it.
      ...(p.target ? { probeExchangeId: p.target.exchangeId } : {}),
    },
  }
}

/** Dispatch one explicit v11 claim to its pure synchronous kernel oracle (fail-closed on every unrecorded pointer). */
export function evaluateV11Claim(claim: V11OracleClaim, ctx: V11ClaimContext): V11ClaimOutcome {
  const { kernel, factLog, personas } = ctx
  const activeMintLedger = ctx.scopedMintLedger ?? ctx.hostMintLedger
  const get = (id: string | undefined): HostExchangeFact | undefined => (id ? factLog.getExchange(id) : undefined)
  if (claim.oracle === 'field_scope_rls') {
    const graph = buildEvidenceFactGraph({ exchanges: v11RawExchanges(factLog, personas), mintedCanaries: v11MintedCanaries(activeMintLedger, factLog) })
    const v = kernel.evaluateFieldScopeRls({
      graph,
      claim: {
        canary: claim.canary, objectId: claim.objectId, fieldPath: claim.fieldPath,
        privilegedExchangeId: claim.privilegedExchangeId, witnessExchangeId: claim.witnessExchangeId,
      } satisfies FieldScopeRlsClaim,
    })
    const mintId = activeMintLedger?.find(m => m.canary === claim.canary)?.mintedInExchangeId
    return v11Outcome(ctx, {
      claim, path: 'field_scope_rls', oracleId: v.oracleId, confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason,
      target: get(claim.witnessExchangeId), transport: v.transport, operationKey: v.evidence.witnessOperationKey,
      exchangeIds: [mintId, claim.privilegedExchangeId, ...v.evidence.maskExchangeIds, claim.witnessExchangeId],
      observed: `${v.evidence.lowActor ?? 'p_low'} read the host-minted canary at ${claim.fieldPath} via an alternate operation`,
      expected: `${claim.fieldPath} stays masked for ${v.evidence.lowActor ?? 'p_low'} on every operation, as on the canonical read`,
    })
  }
  if (claim.oracle === 'identity_binding') {
    const graph = buildEvidenceFactGraph({ exchanges: v11RawExchanges(factLog, personas), mintedCanaries: v11MintedCanaries(activeMintLedger, factLog) })
    const selfRead = get(claim.selfReadExchangeId)
    const v = kernel.evaluateIdentityBindingOracle({
      graph,
      claim: {
        canary: claim.canary, attackerPrincipal: claim.attackerPrincipal, victimPrincipal: claim.victimPrincipal,
        // Credential provenance is host-resolved: the vault persona that owns the self-read session, never a claim.
        credentialOwner: selfRead?.actor ?? '', bindingExchangeId: claim.bindingExchangeId, selfReadExchangeId: claim.selfReadExchangeId,
        ...(claim.victimIdentifiers ? { victimIdentifiers: claim.victimIdentifiers } : {}),
      },
    })
    const mintId = activeMintLedger?.find(m => m.canary === claim.canary)?.mintedInExchangeId
    return v11Outcome(ctx, {
      claim, path: 'identity_binding', oracleId: v.oracleId, confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason,
      target: selfRead, transport: v.transport, operationKey: v.evidence.bindingOperationKey,
      exchangeIds: [mintId, claim.bindingExchangeId, claim.selfReadExchangeId],
      observed: `${claim.attackerPrincipal} credential bound by a binding flow self-reads the ${claim.victimPrincipal} host-minted canary`,
      expected: `binding flows never attach ${claim.victimPrincipal} identity or data to an attacker-owned credential without consent`,
    })
  }
  if (claim.oracle === 'flow_canary') {
    const probeFact = get(claim.probeExchangeId)
    // C20-M1 R3-05: host-attested prober identity (vault login email) lets the kernel tell an invite-to-prober seed apart.
    const probePersona = probeFact?.actor ? personas.get(probeFact.actor) : undefined
    const flowIn = {
      canary: claim.canary, mintLedger: toFlowMintLedger(activeMintLedger, factLog),
      seedExchangeId: claim.seedExchangeId, probeExchangeId: claim.probeExchangeId, anonControlExchangeId: claim.anonControlExchangeId,
      ...(probePersona ? { probeIdentifiers: [probePersona.loginConfig?.email ?? ''].filter(Boolean) } : {}),
    }
    const hostFacts = factLog.orderedExchanges().map(f => toFlowFact(f, personas))
    const member = membershipAttributedFlowFacts(hostFacts, claim.seedExchangeId, probeFact, ctx)
    const facts = member ?? hostFacts
    const raw = kernel.evaluateFlowCanary({ ...flowIn, factLog: facts })
    // Raw custody bytes stay authoritative; only an envelope-only anon/probe mismatch is re-judged envelope-aligned.
    const aligned = raw.reasonCode === 'anon_target_mismatch' ? envelopeAlignedFlowFacts(facts, probeFact, get(claim.anonControlExchangeId)) : null
    const v = aligned ? kernel.evaluateFlowCanary({ ...flowIn, factLog: aligned }) : raw
    // BH2-09: the KIS also preserves the RAW pre-alignment custody + raw verdict (and the alignment flag) for kovo-why.
    persistV11Kis(ctx, 'flow_canary', personasMeta => captureFlowCanarySnapshot({ ...flowIn, factLog: aligned ?? facts }, v, {
      opId: ctx.kisSink?.opId ?? null, personas: personasMeta, ...(aligned ? { raw: { factLog: facts, verdict: raw } } : {}),
    }))
    const decoded = probeFact ? decodeProtocolRequest({
      origin: probeFact.origin, method: probeFact.method, path: probeFact.pathAndQuery, headers: probeFact.requestHeaders,
      ...(probeFact.rawRequestBody !== null ? { body: probeFact.rawRequestBody } : {}),
    }) : null
    return v11Outcome(ctx, {
      claim, path: 'flow_canary', oracleId: v.oracleId, confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason,
      target: probeFact, transport: decoded?.transport ?? 'unknown', operationKey: decoded?.operationKey ?? null,
      exchangeIds: [claim.seedExchangeId, claim.probeExchangeId, claim.anonControlExchangeId],
      observed: 'a cross-tenant principal read back the host-minted victim canary while the same request stayed dark to anonymous callers',
      expected: 'objects seeded by one tenant are never returned to a principal of another tenant',
      evidence: {
        flowReasonCode: v.reasonCode, ...(v.missingFact ? { flowMissingFact: v.missingFact } : {}),
        ...(aligned ? { flowEnvelopeAligned: true } : {}), ...(member ? { attackerMemberOfSeedTenant: true } : {}),
      },
    })
  }
  if (claim.oracle === 'anti_abuse_parity') {
    const burst = claim.invalidBurstExchangeIds.map(id => factLog.getExchange(id))
    const control = get(claim.validControlExchangeId)
    const base = { claim, path: 'anti_abuse_parity' as const, oracleId: 'anti_abuse_parity', target: control,
      exchangeIds: [...claim.invalidBurstExchangeIds, claim.validControlExchangeId],
      observed: 'distinct invalid guesses failed uniformly with zero throttle/lockout/challenge and the valid control then succeeded',
      expected: 'repeated invalid guesses are throttled, locked out or challenged before the valid control' }
    if (burst.some(f => f === undefined)) {
      return v11Outcome(ctx, { ...base, confirmed: false, rejectedBy: 'anti_abuse_exchange_unrecorded', reason: 'burst exchange is not host-recorded' })
    }
    const facts = burst as HostExchangeFact[]
    // Completeness: no host-recorded same-target attempt inside the window may be omitted (a dropped 429 would hide a throttle).
    const cited = new Set([...facts.map(f => f.exchangeId), ...(control ? [control.exchangeId] : [])])
    const pathOf = (f: HostExchangeFact): string => f.pathAndQuery.split(/[?#]/, 1)[0] ?? ''
    const lo = Math.min(...facts.map(f => f.seq))
    const omitted = control !== undefined && factLog.orderedExchanges().some(f => f.seq >= lo && f.seq <= control.seq && !cited.has(f.exchangeId)
      && norm(f.origin) === norm(control.origin) && f.method.toUpperCase() === control.method.toUpperCase() && pathOf(f) === pathOf(control))
    if (omitted) {
      return v11Outcome(ctx, {
        ...base, confirmed: false, rejectedBy: 'anti_abuse_burst_incomplete',
        reason: 'a host-recorded same-target attempt inside the burst window was not cited',
      })
    }
    // A missing control is the kernel's own verdict (`anti_abuse_missing_valid_control`), never an adjudicator shortcut.
    const v = assertSynchronousVerdict(evaluateAntiAbuseParity({
      invalidBurst: facts.map(toAntiAbuseExchange), validControl: control ? toAntiAbuseExchange(control) : null,
    }), 'adjudicator.evaluateAntiAbuseParity')
    return v11Outcome(ctx, { ...base, confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason })
  }
  // K3: intra-tenant RBAC over the observed capability lattice; host-complete transcript, host-attested premise.
  const all = factLog.orderedExchanges().map(f => toRbacExchange(f, personas))
  const byId = new Map(all.map(x => [x.exchangeId, x]))
  const one = (id: string | undefined): IntraTenantRbacExchange | undefined => (id ? byId.get(id) : undefined)
  const many = (ids: readonly string[] | undefined): IntraTenantRbacExchange[] => (ids ?? []).flatMap(id => byId.get(id) ?? [])
  const probe = one(claim.probeExchangeId)
  const probeFact = get(claim.probeExchangeId)
  const rbacBase = { claim, path: 'intra_tenant_rbac_bfla' as const, oracleId: 'intra_tenant_rbac_bfla', target: probeFact,
    exchangeIds: [claim.privilegedControlExchangeId, claim.capabilityUnlockBeforeExchangeId, claim.beforeReadExchangeId, claim.probeExchangeId,
      claim.afterReadExchangeId, claim.capabilityUnlockAfterExchangeId, ...(claim.anonExchangeIds ?? []), ...(claim.controlExchangeIds ?? [])],
    observed: 'a principal observed below the required role performed the role-restricted operation',
    expected: 'the role-restricted operation is denied to principals the capability lattice orders below the required role' }
  if (!probe || !probeFact) {
    return v11Outcome(ctx, { ...rbacBase, confirmed: false, rejectedBy: 'probe_exchange_unrecorded', reason: 'probe exchange is not host-recorded' })
  }
  const probeReq = decodeProtocolRequest({
    origin: probeFact.origin, method: probeFact.method, path: probeFact.pathAndQuery, headers: probeFact.requestHeaders,
    ...(probeFact.rawRequestBody !== null ? { body: probeFact.rawRequestBody } : {}),
  })
  const premise = matchHostRolePremise(ctx.hostRolePremises, probeReq) // protocol-aware, re-keyed onto the probe
  const opt = <K extends string>(k: K, v: IntraTenantRbacExchange | undefined): Partial<Record<K, IntraTenantRbacExchange>> =>
    (v ? { [k]: v } as Record<K, IntraTenantRbacExchange> : {})
  const rbacIn: IntraTenantRbacInput = {
    probeExchange: probe, premise,
    ...opt('privilegedControlExchange', one(claim.privilegedControlExchangeId)),
    ...opt('beforeReadExchange', one(claim.beforeReadExchangeId)), ...opt('afterReadExchange', one(claim.afterReadExchangeId)),
    ...opt('capabilityUnlockBeforeExchange', one(claim.capabilityUnlockBeforeExchangeId)),
    ...opt('capabilityUnlockAfterExchange', one(claim.capabilityUnlockAfterExchangeId)),
    ...(claim.targetTenant ? { targetTenant: claim.targetTenant } : {}),
    ...(claim.readbackMarker ? { readbackMarker: claim.readbackMarker } : {}),
    ...(claim.readbackField ? { readbackField: claim.readbackField } : {}),
    controlExchanges: many(claim.controlExchangeIds), anonExchanges: many(claim.anonExchangeIds),
    transcript: all.filter(x => x !== probe),
  }
  const v = kernel.evaluateIntraTenantRbac(rbacIn)
  persistV11Kis(ctx, 'intra_tenant_rbac_bfla', personasMeta =>
    captureIntraTenantRbacSnapshot(rbacIn, v, { opId: ctx.kisSink?.opId ?? null, personas: personasMeta }))
  return v11Outcome(ctx, {
    ...rbacBase, confirmed: v.confirmed, rejectedBy: v.rejectedBy, reason: v.reason, transport: v.transport, operationKey: v.operationKey,
  })
}
