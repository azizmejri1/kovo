/**
 * Recall v11 Move 0 — `$0`-LLM golden-transcript kernel corpus + stage-bitmask ledger.
 *
 * Shared by `tests/v11-golden-kernel-corpus.test.ts` and `scripts/v11-ledger-status.ts`. Loads the 50-entry
 * stage-bitmask ledger and the synthetic host-recorded transcript fixtures under
 * `tests/parity/golden-oss-transcripts/`, validates their invariants, and replays every fixture through the
 * real synchronous confirmation kernel (`createKernel()` public facade) — no LLM, no network, no I/O beyond
 * reading the JSON files. Recall v11 oracles (K2a `field_scope_rls`, K3 `intra_tenant_rbac` lattice, K4
 * `identity_binding`, M6b `anti_abuse_parity`) replay through the live `HostTranscriptAdjudicator`
 * (`adjudicateTranscript` + explicit `v11Claim`), the same seam live scans use.
 *
 * Fixtures are generic multi-tenant SaaS mechanisms (`org_a` / `org_b`, `workspace`, `project`, `document`,
 * `item`): zero target-app identifiers, zero secrets. `assertGenericVocabulary` enforces that statically.
 */
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph, createKernel, type BoundKernel, type DualPrincipalBindingMode, type HostCanaryMintRecord,
  type IntraTenantRolePremise, type TenancyCanaryExchange, type TenancyCanaryInput,
  type TenancyCanaryMode,
} from '../../src/server/kernel/index.ts'
import { decodeProtocolRequest, type ProtocolTransport } from '../../src/server/protocol/operation-ir.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../../src/server/trace-proof-compiler.ts'
import { adjudicateTranscript, type V11OracleClaim } from '../../src/server/verify/adjudicator/transcript-adjudicator.ts'

export const GOLDEN_CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'tests', 'parity', 'golden-oss-transcripts')
export const LEDGER_PATH = join(GOLDEN_CORPUS_DIR, 'stage-bitmask-ledger.json')
export const FIXTURES_DIR = join(GOLDEN_CORPUS_DIR, 'fixtures')

// ---------------------------------------------------------------------------------------------
// Stage-bitmask ledger
// ---------------------------------------------------------------------------------------------

export const BLOCKING_STAGES = ['S0', 'S1', 'S2_3', 'S4', 'S5'] as const
export type BlockingStage = (typeof BLOCKING_STAGES)[number]
export const PRIMITIVES = ['existing', 'K1', 'K2a', 'K3', 'K4', 'AntiAbuse'] as const
export type RequiredPrimitive = (typeof PRIMITIVES)[number]
export const LEDGER_TRANSPORTS = ['rest', 'graphql', 'trpc', 'next-action', 'redirect'] as const
export type LedgerTransport = (typeof LEDGER_TRANSPORTS)[number]
export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const
export type Severity = (typeof SEVERITIES)[number]
export type TargetPhase = 1 | 2 | 3

/** Family -> exact empirical count, the only phase it may target, and the primitives that may unlock it. */
export const FAMILY_SPECS = {
  phase1_baseline: { count: 22, phase: 1, primitives: ['existing', 'K1'] },
  nested_connect: { count: 4, phase: 2, primitives: ['existing', 'K2a'] },
  weak_permission_bfla: { count: 4, phase: 2, primitives: ['existing', 'K3'] },
  graphql_field_rls: { count: 4, phase: 2, primitives: ['existing', 'K2a'] },
  owner_demotion: { count: 1, phase: 2, primitives: ['existing', 'K3'] },
  step_up_2fa: { count: 2, phase: 2, primitives: ['existing', 'K3'] },
  dual_principal: { count: 10, phase: 3, primitives: ['existing', 'K4'] },
  anti_abuse: { count: 3, phase: 3, primitives: ['existing', 'AntiAbuse'] },
} as const satisfies Record<string, { count: number; phase: TargetPhase; primitives: readonly RequiredPrimitive[] }>
export type LedgerFamily = keyof typeof FAMILY_SPECS
export const LEDGER_SIZE = 50
/** `nested_connect` must carry exactly this many `critical` archetypes. */
export const NESTED_CONNECT_CRITICAL = 2

export interface LedgerEntry {
  readonly id: string
  readonly family: LedgerFamily
  readonly transport: LedgerTransport
  readonly severity: Severity
  readonly blockingStages: readonly BlockingStage[]
  readonly targetPhase: TargetPhase
  readonly requiredPrimitive: RequiredPrimitive
  readonly hasFixture: boolean
}

export interface StageBitmaskLedger {
  readonly version: number
  readonly legend: Readonly<Record<string, string>>
  readonly entries: readonly LedgerEntry[]
}

const ID_RE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/
const isOneOf = <T extends string>(xs: readonly T[], v: unknown): v is T => typeof v === 'string' && (xs as readonly string[]).includes(v)

export function loadLedger(path = LEDGER_PATH): StageBitmaskLedger {
  return JSON.parse(readFileSync(path, 'utf8')) as StageBitmaskLedger
}

/** Structural + distribution invariants of the ledger. Returns human-readable violations (empty = valid). */
export function validateLedger(ledger: StageBitmaskLedger): string[] {
  const errs: string[] = []
  const entries: readonly LedgerEntry[] = Array.isArray(ledger.entries) ? ledger.entries : []
  if (entries.length !== LEDGER_SIZE) errs.push(`ledger has ${entries.length} entries, expected ${LEDGER_SIZE}`)
  const seen = new Set<string>()
  const famCounts = new Map<string, number>()
  for (const e of entries) {
    const at = `ledger[${String(e.id)}]`
    if (typeof e.id !== 'string' || !ID_RE.test(e.id)) errs.push(`${at}: id must be kebab-case`)
    if (seen.has(e.id)) errs.push(`${at}: duplicate id`)
    seen.add(e.id)
    if (!Object.hasOwn(FAMILY_SPECS, e.family)) { errs.push(`${at}: unknown family ${String(e.family)}`); continue }
    famCounts.set(e.family, (famCounts.get(e.family) ?? 0) + 1)
    const spec = FAMILY_SPECS[e.family]
    if (!isOneOf(LEDGER_TRANSPORTS, e.transport)) errs.push(`${at}: invalid transport ${String(e.transport)}`)
    if (!isOneOf(SEVERITIES, e.severity)) errs.push(`${at}: invalid severity ${String(e.severity)}`)
    if (e.targetPhase !== spec.phase) errs.push(`${at}: targetPhase ${String(e.targetPhase)} != family phase ${spec.phase}`)
    if (!(spec.primitives as readonly string[]).includes(e.requiredPrimitive)) errs.push(`${at}: primitive ${String(e.requiredPrimitive)} not allowed for ${e.family}`)
    if (typeof e.hasFixture !== 'boolean') errs.push(`${at}: hasFixture must be boolean`)
    const stages = Array.isArray(e.blockingStages) ? e.blockingStages : []
    if (!stages.every(s => isOneOf(BLOCKING_STAGES, s))) errs.push(`${at}: invalid blocking stage`)
    if (new Set(stages).size !== stages.length) errs.push(`${at}: duplicate blocking stage`)
    if (stages.join() !== BLOCKING_STAGES.filter(s => stages.includes(s)).join()) errs.push(`${at}: blockingStages must be in S0..S5 order`)
    // S4 (kernel confirmation) blocks exactly when the kernel lacks the primitive; `existing` archetypes may still be
    // blocked upstream (S0-S2_3) or at reporting (S5).
    if ((e.requiredPrimitive === 'existing') === stages.includes('S4')) errs.push(`${at}: S4 must block iff requiredPrimitive is not existing`)
  }
  for (const [fam, spec] of Object.entries(FAMILY_SPECS)) {
    const n = famCounts.get(fam) ?? 0
    if (n !== spec.count) errs.push(`family ${fam}: ${n} entries, expected ${spec.count}`)
  }
  const nestedCritical = entries.filter(e => e.family === 'nested_connect' && e.severity === 'critical').length
  if (nestedCritical !== NESTED_CONNECT_CRITICAL) errs.push(`nested_connect: ${nestedCritical} critical, expected ${NESTED_CONNECT_CRITICAL}`)
  return errs
}

// ---------------------------------------------------------------------------------------------
// Golden transcript fixtures
// ---------------------------------------------------------------------------------------------

export type GoldenOracle =
  | 'tenancy_canary' | 'intra_tenant_rbac' | 'field_scope_rls' | 'identity_binding' | 'dual_principal_binding' | 'anti_abuse_parity'
const GOLDEN_ORACLES: readonly GoldenOracle[] = [
  'tenancy_canary', 'intra_tenant_rbac', 'field_scope_rls', 'identity_binding', 'dual_principal_binding', 'anti_abuse_parity',
]
/** Oracles replayed through the live `HostTranscriptAdjudicator` seam (v11 explicit claims). */
export const ADJUDICATED_ORACLES: ReadonlySet<GoldenOracle> = new Set(['intra_tenant_rbac', 'field_scope_rls', 'identity_binding', 'anti_abuse_parity'])

export interface GoldenPersona { readonly handle: string; readonly tenant: string; readonly role: string }

/** One host-recorded exchange (structural transcript; synthetic generic bodies only). */
export interface GoldenExchange {
  readonly id: string
  readonly seq: number
  readonly method: string
  readonly path: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseJson?: unknown
  readonly responseBody?: string
}

/** Oracle role bindings: exchange ids for each slot, plus host-attested facts (mint ledger, premise). */
export interface GoldenBindings {
  readonly probe: string
  readonly anon?: readonly string[]
  readonly controls?: readonly string[]
  readonly transcript?: readonly string[]
  readonly beforeRead?: string
  readonly afterRead?: string
  // tenancy_canary
  readonly mode?: TenancyCanaryMode
  readonly victimCanary?: string
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  readonly victimSetup?: string
  readonly attackerBaseline?: string
  readonly mintLedger?: readonly HostCanaryMintRecord[]
  // intra_tenant_rbac (premise.operationKey "@probe" resolves to the probe's decoded operation key)
  readonly premise?: IntraTenantRolePremise
  readonly privilegedControl?: string
  readonly capabilityUnlockBefore?: string
  readonly capabilityUnlockAfter?: string
  readonly targetTenant?: string
  readonly readbackMarker?: string
  readonly readbackField?: string
  // field_scope_rls (K2a): `victimCanary` + `mintLedger` attribute `c`; the probe is the p_low bypass witness.
  readonly objectId?: string
  readonly fieldPath?: string
  readonly privilegedRead?: string
  // identity_binding (K4): `victimCanary` + `mintLedger` attribute `c` to the victim; credential owner is host-resolved.
  readonly attacker?: string
  readonly victim?: string
  readonly binding?: string
  readonly selfRead?: string
  readonly victimIdentifiers?: readonly string[]
  // dual_principal_binding (K4): two-person invite_hijack & oauth_state_swap.
  readonly bindingMode?: DualPrincipalBindingMode
  readonly grantor?: string
  readonly actor?: string
  readonly actorIdentityLeaf?: string
  readonly actorIdentityLeaves?: readonly string[]
  readonly inviteCreate?: string
  readonly recipientLeaf?: string
  readonly bogusControl?: string
  readonly bogusToken?: string
  readonly oauthStart?: string
  readonly stateAtom?: string
  readonly anonControl?: string
  // anti_abuse_parity (M6b): every same-target attempt in the window, then the post-burst valid control.
  readonly invalidBurst?: readonly string[]
  readonly validControl?: string
}

export interface GoldenFixture {
  readonly id: string
  /** Ledger entry id this fixture realizes. */
  readonly archetype: string
  readonly side: 'tp' | 'fp'
  /** FP clean twins name the TP fixture they mirror. */
  readonly twinOf?: string
  readonly description: string
  readonly transport: LedgerTransport
  readonly oracle: GoldenOracle
  /** Kernel verdict today. Must be false on every `fp` twin; a TP flips red when a Move unlocks it. */
  readonly expectedCurrentConfirm: boolean
  readonly origin: string
  readonly personas: readonly GoldenPersona[]
  readonly exchanges: readonly GoldenExchange[]
  readonly bindings: GoldenBindings
}

export function loadFixtures(dir = FIXTURES_DIR): GoldenFixture[] {
  return readdirSync(dir).filter(f => f.endsWith('.json')).sort()
    .map(f => JSON.parse(readFileSync(join(dir, f), 'utf8')) as GoldenFixture)
}

/** Ledger transport -> the kernel codec transport the probe must decode as (redirect terminals ride on REST). */
const KERNEL_TRANSPORT: Readonly<Record<LedgerTransport, ProtocolTransport>> = {
  rest: 'rest', graphql: 'graphql', trpc: 'trpc', 'next-action': 'next-action', redirect: 'rest',
}

/** Fixture shape + cross-reference invariants against the ledger. Returns violations (empty = valid). */
export function validateFixtures(fixtures: readonly GoldenFixture[], ledger: StageBitmaskLedger): string[] {
  const errs: string[] = []
  const byId = new Map(fixtures.map(f => [f.id, f]))
  const ledgerById = new Map(ledger.entries.map(e => [e.id, e]))
  if (byId.size !== fixtures.length) errs.push('duplicate fixture ids')
  for (const f of fixtures) {
    const at = `fixture[${f.id}]`
    const entry = ledgerById.get(f.archetype)
    if (!entry) { errs.push(`${at}: unknown archetype ${f.archetype}`); continue }
    if (!entry.hasFixture) errs.push(`${at}: ledger entry ${entry.id} has hasFixture=false`)
    if (f.transport !== entry.transport) errs.push(`${at}: transport ${f.transport} != ledger ${entry.transport}`)
    if (!GOLDEN_ORACLES.includes(f.oracle)) errs.push(`${at}: unknown oracle`)
    const exIds = new Set(f.exchanges.map(x => x.id))
    if (exIds.size !== f.exchanges.length) errs.push(`${at}: duplicate exchange ids`)
    const seqs = f.exchanges.map(x => x.seq)
    if (new Set(seqs).size !== seqs.length || !seqs.every(s => Number.isInteger(s) && s >= 0)) errs.push(`${at}: seq must be unique non-negative integers`)
    const handles = new Set(f.personas.map(p => p.handle))
    for (const x of f.exchanges) if (x.persona !== null && !handles.has(x.persona)) errs.push(`${at}: exchange ${x.id} has unknown persona`)
    for (const ref of boundExchangeIds(f.bindings)) if (!exIds.has(ref)) errs.push(`${at}: binding references missing exchange ${ref}`)
    if (f.side === 'fp') {
      if (f.expectedCurrentConfirm !== false) errs.push(`${at}: fp twin must expect confirmed=false`)
      const tp = f.twinOf ? byId.get(f.twinOf) : undefined
      if (!tp || tp.side !== 'tp' || tp.archetype !== f.archetype) errs.push(`${at}: fp twin must name a TP of the same archetype`)
    } else {
      if (!fixtures.some(x => x.side === 'fp' && x.twinOf === f.id)) errs.push(`${at}: TP has no paired clean-twin fp fixture`)
      // `existing` <=> the kernel confirms this archetype today.
      if ((entry.requiredPrimitive === 'existing') !== f.expectedCurrentConfirm) {
        errs.push(`${at}: expectedCurrentConfirm=${String(f.expectedCurrentConfirm)} disagrees with ledger primitive ${entry.requiredPrimitive}`)
      }
    }
  }
  for (const e of ledger.entries) {
    if (e.hasFixture && !fixtures.some(f => f.archetype === e.id && f.side === 'tp')) errs.push(`ledger[${e.id}]: hasFixture=true but no TP fixture`)
  }
  return errs
}

function boundExchangeIds(b: GoldenBindings): string[] {
  const singles = [b.probe, b.beforeRead, b.afterRead, b.victimSetup, b.attackerBaseline, b.privilegedControl,
    b.capabilityUnlockBefore, b.capabilityUnlockAfter, b.privilegedRead, b.binding, b.selfRead, b.validControl,
    b.inviteCreate, b.bogusControl, b.oauthStart, b.anonControl]
  return [...singles, ...(b.anon ?? []), ...(b.controls ?? []), ...(b.transcript ?? []), ...(b.invalidBurst ?? [])]
    .filter((x): x is string => typeof x === 'string')
}

// ---------------------------------------------------------------------------------------------
// Kernel replay
// ---------------------------------------------------------------------------------------------

export interface GoldenVerdict {
  readonly id: string
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly probeTransport: ProtocolTransport
  readonly graphIntegrityOk: boolean
}

function toOracleExchange(f: GoldenFixture, x: GoldenExchange): TenancyCanaryExchange {
  const p = x.persona ? f.personas.find(pp => pp.handle === x.persona) : undefined
  return {
    exchangeId: x.id, seq: x.seq, origin: f.origin, method: x.method, path: x.path,
    ...(x.requestHeaders ? { requestHeaders: x.requestHeaders } : {}),
    ...(x.requestBody !== undefined ? { requestBody: x.requestBody } : {}),
    status: x.status,
    ...(x.responseHeaders ? { responseHeaders: x.responseHeaders } : {}),
    ...(x.responseBody !== undefined ? { responseBody: x.responseBody } : {}),
    ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

/**
 * Committed fixture JSON never carries credentials: the host broker holds one opaque session per persona. A credential
 * header recorded on the exchange (credential-mismatch variants) is the host-observed session and always wins — the
 * synthetic per-persona session is only the default, never an overwrite that would erase a recorded mismatch.
 */
const CREDENTIAL_HEADER_RE = /^(?:authorization|cookie)$/i
const withSessionHeader = (x: GoldenExchange): Readonly<Record<string, string>> => {
  const recorded = x.requestHeaders ?? {}
  if (!x.persona || Object.keys(recorded).some(k => CREDENTIAL_HEADER_RE.test(k))) return { ...recorded }
  return { ...recorded, authorization: `Bearer session-${x.persona}` }
}

/**
 * Host-side adjudicator input for a fixture: seq-ordered `RecordedRequestExchange[]` (per-persona session headers),
 * vault personas, the host mint ledger (fixture seq re-based onto host-log seq) and host role premises.
 */
export function buildAdjudicatorFixtureInput(f: GoldenFixture): {
  readonly recordedExchanges: RecordedRequestExchange[]
  readonly personas: Map<string, ResolvedPersona>
  readonly hostMintLedger: HostCanaryMintRecord[]
  readonly hostRolePremises: IntraTenantRolePremise[]
  readonly v11Claim: V11OracleClaim
} {
  const sorted = [...f.exchanges].sort((a, c) => a.seq - c.seq)
  const hostSeq = new Map(sorted.map((x, i) => [x.seq, i + 1]))
  const recordedExchanges: RecordedRequestExchange[] = sorted.map((x, i) => ({
    exchangeId: x.id, origin: f.origin, method: x.method, pathAndQuery: x.path, ...(x.persona ? { persona: x.persona } : {}),
    requestHeaders: withSessionHeader(x),
    ...(x.requestBody !== undefined ? { requestBody: JSON.stringify(x.requestBody), requestJson: x.requestBody } : {}),
    status: x.status, responseHeaders: { ...x.responseHeaders },
    ...(x.responseBody !== undefined ? { responseBody: x.responseBody } : {}),
    ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
    timestampMs: (i + 1) * 10,
  }))
  const personas = new Map(f.personas.map(p => [p.handle, { handle: p.handle, authKind: 'bearer', tenantRef: p.tenant, privilege: p.role } as ResolvedPersona]))
  const b = f.bindings
  const hostMintLedger = (b.mintLedger ?? []).map(m => (m.mintedSeq === undefined ? m : { ...m, mintedSeq: hostSeq.get(m.mintedSeq) ?? -1 }))
  const probe = recordedExchanges.find(x => x.exchangeId === b.probe)
  const probeOp = probe ? decodeProtocolRequest({
    origin: probe.origin, method: probe.method, path: probe.pathAndQuery, headers: probe.requestHeaders ?? {},
    ...(probe.requestBody !== undefined ? { body: probe.requestBody } : {}),
  }).operationKey : ''
  const hostRolePremises = b.premise ? [b.premise.operationKey === '@probe' ? { ...b.premise, operationKey: probeOp } : b.premise] : []
  const v11Claim: V11OracleClaim = f.oracle === 'field_scope_rls'
    ? { oracle: 'field_scope_rls', canary: b.victimCanary ?? '', objectId: b.objectId ?? '', fieldPath: b.fieldPath ?? '',
        privilegedExchangeId: b.privilegedRead ?? '', witnessExchangeId: b.probe }
    : f.oracle === 'identity_binding'
      ? { oracle: 'identity_binding', canary: b.victimCanary ?? '', attackerPrincipal: b.attacker ?? '', victimPrincipal: b.victim ?? '',
          bindingExchangeId: b.binding ?? '', selfReadExchangeId: b.selfRead ?? b.probe,
          ...(b.victimIdentifiers ? { victimIdentifiers: b.victimIdentifiers } : {}) }
      : f.oracle === 'anti_abuse_parity'
        ? { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: b.invalidBurst ?? [], validControlExchangeId: b.validControl ?? '' }
        : {
            oracle: 'intra_tenant_rbac', probeExchangeId: b.probe,
            ...(b.privilegedControl ? { privilegedControlExchangeId: b.privilegedControl } : {}),
            ...(b.beforeRead ? { beforeReadExchangeId: b.beforeRead } : {}), ...(b.afterRead ? { afterReadExchangeId: b.afterRead } : {}),
            ...(b.capabilityUnlockBefore ? { capabilityUnlockBeforeExchangeId: b.capabilityUnlockBefore } : {}),
            ...(b.capabilityUnlockAfter ? { capabilityUnlockAfterExchangeId: b.capabilityUnlockAfter } : {}),
            controlExchangeIds: b.controls ?? [], anonExchangeIds: b.anon ?? [],
            ...(b.targetTenant ? { targetTenant: b.targetTenant } : {}),
            ...(b.readbackMarker ? { readbackMarker: b.readbackMarker } : {}), ...(b.readbackField ? { readbackField: b.readbackField } : {}),
          }
  return { recordedExchanges, personas, hostMintLedger, hostRolePremises, v11Claim }
}

/** Adjudicate one v11 fixture through the live `HostTranscriptAdjudicator` seam (`adjudicateTranscript`). */
export function adjudicateFixture(f: GoldenFixture, kernel: BoundKernel = createKernel()): ReturnType<typeof adjudicateTranscript> {
  const inp = buildAdjudicatorFixtureInput(f)
  return adjudicateTranscript({
    recordedExchanges: inp.recordedExchanges, personas: inp.personas, hostMintLedger: inp.hostMintLedger,
    hostRolePremises: inp.hostRolePremises, terminalExchangeId: f.bindings.probe, v11Claim: inp.v11Claim, kernel,
  })
}

/** Replay one fixture through the kernel facade (pure, synchronous); v11 oracles go through the adjudicator seam. */
export function replayFixture(f: GoldenFixture, kernel: BoundKernel = createKernel()): GoldenVerdict {
  const byId = new Map(f.exchanges.map(x => [x.id, toOracleExchange(f, x)]))
  const get = (id: string | undefined) => (id === undefined ? undefined : byId.get(id))
  const many = (ids: readonly string[] | undefined) => (ids ?? []).map(id => byId.get(id)).filter(x => x !== undefined)
  const b = f.bindings
  const probe = byId.get(b.probe)
  if (!probe) throw new Error(`fixture ${f.id}: probe exchange ${b.probe} missing`)
  const sorted = [...f.exchanges].sort((a, c) => a.seq - c.seq)
  const graph = buildEvidenceFactGraph({ exchanges: sorted.map(x => {
    const p = x.persona ? f.personas.find(pp => pp.handle === x.persona) : undefined
    return {
      exchangeId: x.id, seq: x.seq, origin: f.origin, method: x.method, pathAndQuery: x.path, actorPersona: p?.handle ?? null,
      tenant: p?.tenant ?? null, role: p?.role ?? null, status: x.status, requestHeaders: x.requestHeaders ?? null,
      ...(x.requestBody !== undefined ? { requestJson: x.requestBody } : {}),
      ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
      ...(x.responseBody !== undefined ? { responseBody: x.responseBody } : {}),
    }
  }) })
  const probeTransport = graph.exchangesById.get(b.probe)?.transport ?? 'rest'
  const opt = <K extends string, V>(k: K, v: V | undefined): Partial<Record<K, V>> => (v === undefined ? {} : { [k]: v } as Record<K, V>)
  if (ADJUDICATED_ORACLES.has(f.oracle)) {
    const out = adjudicateFixture(f, kernel)
    return { id: f.id, confirmed: out.confirmed, rejectedBy: out.rejectedBy, probeTransport, graphIntegrityOk: graph.integrity.ok }
  }
  if (f.oracle === 'dual_principal_binding') {
    const dpGraph = buildEvidenceFactGraph({
      exchanges: sorted.map(x => {
        const p = x.persona ? f.personas.find(pp => pp.handle === x.persona) : undefined
        return {
          exchangeId: x.id, seq: x.seq, origin: f.origin, method: x.method, pathAndQuery: x.path,
          actorPersona: p?.handle ?? null, tenant: p?.tenant ?? null, role: p?.role ?? null, status: x.status,
          requestHeaders: withSessionHeader(x), responseHeaders: x.responseHeaders ?? null,
          ...(x.requestBody !== undefined ? { requestBody: JSON.stringify(x.requestBody), requestJson: x.requestBody } : {}),
          ...(x.responseJson !== undefined ? { responseJson: x.responseJson } : {}),
          ...(x.responseBody !== undefined ? { responseBody: x.responseBody } : {}),
        }
      }),
      mintedCanaries: (b.mintLedger ?? []).map(m => ({
        value: m.canary, tenant: m.ownerTenant || null, persona: m.ownerPersona || null,
        mintExchangeId: m.mintedInExchangeId ?? null, mintSeq: m.mintedSeq ?? null,
      })),
    })
    const v = kernel.evaluateDualPrincipalBindingOracle({
      graph: dpGraph,
      claim: {
        mode: b.bindingMode ?? 'invite_hijack', grantorPrincipal: b.grantor ?? '', actorPrincipal: b.actor ?? '',
        beforeReadExchangeId: b.beforeRead ?? '', afterReadExchangeId: b.afterRead ?? '',
        actorIdentityLeaf: b.actorIdentityLeaf ?? b.mutationCanary ?? '',
        ...opt('actorIdentityLeaves', b.actorIdentityLeaves),
        ...opt('inviteCreateExchangeId', b.inviteCreate), ...opt('recipientLeaf', b.recipientLeaf),
        ...opt('redeemExchangeId', b.bindingMode === 'invite_hijack' ? b.probe : undefined),
        ...opt('bogusTokenControlExchangeId', b.bogusControl), ...opt('bogusToken', b.bogusToken),
        ...opt('oauthStartExchangeId', b.oauthStart), ...opt('stateAtom', b.stateAtom),
        ...opt('callbackExchangeId', b.bindingMode === 'oauth_state_swap' ? b.probe : undefined),
        ...opt('anonCallbackControlExchangeId', b.anonControl ?? b.anon?.[0]),
      },
    })
    return { id: f.id, confirmed: v.confirmed, rejectedBy: v.rejectedBy, probeTransport, graphIntegrityOk: dpGraph.integrity.ok }
  }
  if (f.oracle === 'tenancy_canary') {
    const input: TenancyCanaryInput = {
      mode: b.mode ?? 'read', victimCanary: b.victimCanary ?? '', hostMintLedger: b.mintLedger ?? [],
      ...opt('mutationCanary', b.mutationCanary), ...opt('secondaryFkField', b.secondaryFkField),
      ...opt('victimSetupExchange', get(b.victimSetup)), ...opt('attackerBaselineExchange', get(b.attackerBaseline)),
      ...opt('beforeReadExchange', get(b.beforeRead)), ...opt('afterReadExchange', get(b.afterRead)),
      probeExchange: probe, anonExchanges: many(b.anon), controlExchanges: many(b.controls), transcript: many(b.transcript),
    }
    const v = kernel.evaluateTenancyCanary(input)
    return { id: f.id, confirmed: v.confirmed, rejectedBy: v.rejectedBy, probeTransport, graphIntegrityOk: graph.integrity.ok }
  }
  throw new Error(`fixture ${f.id}: oracle ${f.oracle} has no replay route`)
}

export const expectedKernelTransport = (t: LedgerTransport): ProtocolTransport => KERNEL_TRANSPORT[t]

// ---------------------------------------------------------------------------------------------
// Ceiling vs realized summary
// ---------------------------------------------------------------------------------------------

export interface LedgerStatusRow {
  readonly family: LedgerFamily
  readonly entries: number
  readonly existing: number
  readonly phase1: number
  readonly phase2: number
  readonly phase3: number
  readonly fixtures: number
  readonly realized: number
}

export interface LedgerStatus {
  readonly rows: readonly LedgerStatusRow[]
  /** Cumulative predicted ceilings: archetypes confirmable once Move N lands (`kernelReady` = `existing` today). */
  readonly ceilings: { readonly kernelReady: number; readonly phase1: number; readonly phase2: number; readonly phase3: number }
  readonly tpFixtures: number
  readonly tpRealized: number
  readonly fpFixtures: number
  readonly fpConfirmed: number
  /** TP fixtures whose kernel verdict differs from `expectedCurrentConfirm` (promotion prompts / regressions). */
  readonly drift: readonly { readonly id: string; readonly expected: boolean; readonly actual: boolean }[]
}

export function summarizeLedger(ledger: StageBitmaskLedger, fixtures: readonly GoldenFixture[], verdicts: readonly GoldenVerdict[]): LedgerStatus {
  const vById = new Map(verdicts.map(v => [v.id, v]))
  const rows = (Object.keys(FAMILY_SPECS) as LedgerFamily[]).map(family => {
    const es = ledger.entries.filter(e => e.family === family)
    const tps = fixtures.filter(f => f.side === 'tp' && es.some(e => e.id === f.archetype))
    return {
      family, entries: es.length, existing: es.filter(e => e.requiredPrimitive === 'existing').length,
      phase1: es.filter(e => e.targetPhase === 1).length, phase2: es.filter(e => e.targetPhase === 2).length,
      phase3: es.filter(e => e.targetPhase === 3).length, fixtures: tps.length,
      realized: tps.filter(f => vById.get(f.id)?.confirmed === true).length,
    }
  })
  const upTo = (n: TargetPhase) => ledger.entries.filter(e => e.targetPhase <= n).length
  const tps = fixtures.filter(f => f.side === 'tp')
  const fps = fixtures.filter(f => f.side === 'fp')
  return {
    rows,
    ceilings: { kernelReady: ledger.entries.filter(e => e.requiredPrimitive === 'existing').length, phase1: upTo(1), phase2: upTo(2), phase3: upTo(3) },
    tpFixtures: tps.length, tpRealized: tps.filter(f => vById.get(f.id)?.confirmed === true).length,
    fpFixtures: fps.length, fpConfirmed: fps.filter(f => vById.get(f.id)?.confirmed === true).length,
    drift: tps.flatMap(f => {
      const actual = vById.get(f.id)?.confirmed === true
      return actual === f.expectedCurrentConfirm ? [] : [{ id: f.id, expected: f.expectedCurrentConfirm, actual }]
    }),
  }
}

// ---------------------------------------------------------------------------------------------
// Generic-vocabulary lint (zero target-app identifiers)
// ---------------------------------------------------------------------------------------------

/**
 * Every alphabetic word (>= 3 letters, camelCase/snake/kebab split) in the corpus must come from this generic
 * multi-tenant SaaS vocabulary. An allowlist (not a denylist) so no product or repo name ever needs to be
 * written down to be refused.
 */
export const GENERIC_VOCABULARY: ReadonlySet<string> = new Set((
  // structure / schema
  'version legend entries entry family transport severity blocking stages target phase required primitive has fixture fixtures ' +
  'side twin description oracle expected current confirm origin personas persona handle tenant role exchanges exchange seq ' +
  'method path status request response headers header body json bindings probe anon controls control transcript before after ' +
  'read write delete mode victim canary mutation secondary field setup attacker baseline mint ledger owner purpose minted ' +
  'premise kind host verified operation key effect changed privileged capability unlock readback marker guard pattern scope ' +
  'file line symbol schema ref annotation archetype get post put patch content type application text plain ' +
  // stage / primitive legend words
  'surface discovery principal provisioning lead synthesis shaping kernel confirmation report attribution existing confirms ' +
  'today transports envelope binding relation attachment projection hierarchy step dominance dual anti abuse rate limit parity ' +
  'witness move unlock unlocks blocks blocked across without with and the for from via into own other foreign under over not ' +
  'only same new old one two all any per when that this its are is was be as on of to in at by or no an a ' +
  // families
  'nested connect weak permission bfla graphql field rls demotion factor two mfa abuse ' +
  // generic SaaS entities / routes / fields
  'api trpc actions action org orgs workspace workspaces project projects document documents item items task tasks team teams ' +
  'member members membership memberships user users account accounts settings setting invite invites invitation invitations ' +
  'token tokens session sessions auth oauth callback state link linking linked provider identity identities login logout ' +
  'password reset email verify verification code codes otp totp disable enable enabled disabled security billing plan audit ' +
  'log logs export exports key keys rotate list create update query data result results errors error message extensions ' +
  'unauthenticated forbidden unauthorized not found authentication denied required title name note notes secret private public ' +
  'visibility viewer admin editor guest returning select comment comments attach attachments label labels tag tags file files ' +
  'share shares grant grants role roles next redirect location cookie bearer authorization accept rsc router state tree ' +
  'tenancy rbac intra cross bola idor write reads writes deletes deleted created updated success true false null ' +
  'nested link unlink connected disconnected policy policies limit limits attempts attempt reset otp recovery redeem ' +
  'invite accepted accept pending expired reuse reused replay replayed signup sign up in out callback merge merged ' +
  'demote demoted promote promoted superior subject level step elevated amr fresh stale requires require ' +
  'brute force throttle throttled lockout counter many repeated burst parity missing absent present ' +
  'graph envelope codec server slot fk alpha beta core existing done open closed draft archived ' +
  'report reports invoice invoices payment payments webhook webhooks domain domains integration integrations ' +
  'owned belongs belonging attaches attached attaching exposes exposed leaks leak reveals denies deny correctly rejects ' +
  'reject returns return hardened fixed clean leaky scoped checks check enforces enforce restricts restrict ignores ignore ' +
  'cannot can still also then while whose which who where what without within each every both between ' +
  'unchanged changes change keeps keep instead because since after before mirrors mirror twin ' +
  // transcript / legend prose
  'another app assignee authorize batched bound build caller challenge charset claim completes component creates critical ' +
  'defining demotes disables display empty enumerated envelopes escalation filtered finding formed generic high http ' +
  'initiated invalid invited invitee invoking issued join joins kovo links low mechanism medium mismatch never nothing organization ' +
  'payload persistence queries reached redeemed redeems regenerate rejected rename renames resolver resolves rest reverify ' +
  'revoke route seed seeded send shows start stays string swap switch table terminal terminals test through typed ' +
  'unverified utf variables well whitebox src ' +
  // v11 K2a field mask / K3 lattice / K4 identity binding / anti-abuse parity transcript prose
  'applies asserting binds claims correct credentials crossing decrements denials distinct down exactly fail fifteen five flow ' +
  'identifiers joined leave like mask masked masks object observed passwords ratelimit redacted redacts refuses remaining retry ' +
  'self submits throttles too uniformly valid verifies window wrong yet zero ' +
  'actor atom bogus grantor hijack leaf leaves recipient ' +
  // synthetic id prefixes
  'doc prj proj itm inv mem usr gql rcp'
).split(/\s+/).filter(Boolean))

const WORD_SPLIT_RE = /[^A-Za-z]+/
/** Host-minted canary / id hex runs carry no words; drop them before splitting so `a9c1e` never reads as text. */
const HEX_RUN_RE = /(?<![A-Za-z])[0-9a-f]*[0-9][0-9a-f]*(?![A-Za-z])/gi
const splitWords = (s: string): string[] =>
  s.replace(/([a-z])([A-Z])/g, '$1 $2').replace(HEX_RUN_RE, ' ').split(WORD_SPLIT_RE).map(w => w.toLowerCase()).filter(w => w.length >= 3)

/** Returns every non-generic word found in any JSON key or string value (empty = clean). */
export function findNonGenericWords(value: unknown, vocabulary: ReadonlySet<string> = GENERIC_VOCABULARY): string[] {
  const bad = new Set<string>()
  const visit = (v: unknown): void => {
    if (typeof v === 'string') { for (const w of splitWords(v)) if (!vocabulary.has(w)) bad.add(w); return }
    if (Array.isArray(v)) { for (const x of v) visit(x); return }
    if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { visit(k); visit(x) }
  }
  visit(value)
  return [...bad].sort()
}
