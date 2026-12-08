/**
 * C17-E8 + C20-W1 + C21-W1c `TraceToKernelCompiler` — settles witness-replayed AuthZ rounds (`tenancy_canary`,
 * `intra_tenant_rbac_bfla`, `tenancy_secondary_fk`, `flow_canary`, `identity_binding`) and host-claim oracles
 * (`step_up_bypass`, `field_scope_rls`, `signed_url_upload_policy`, `anti_abuse_parity`) against the UNTOUCHED
 * confirmation kernel. Confirmed findings persist via `FindingSink`; rejections are structured non-fatal diagnostics.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import {
  createKernel,
  type BoundKernel,
  type HostCanaryMintRecord,
  type IntraTenantRolePremise,
} from '../../kernel/index.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { buildRecordedExchangesFromFactLog } from '../adjudicator/transcript-adjudicator.ts'
import {
  evaluateV11Claim,
  liveKernelKisTaps,
  parseJsonSafe,
  type V11KisSink,
  type V11OracleClaim,
} from '../adjudicator/v11-claim-adjudicator.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import {
  calibratedConfirmedSeverity,
  kernelCustodyReceiptRow,
  witnessConfirmedCopy,
} from '../confirmed-finding-copy.ts'
import type { FindingSink } from '../finding-sink.ts'
import { protocolOpIdOf, splitOperationSuffix } from '../../protocol/operation-key.ts'
import { decodeFact } from '../inline/choreograph-primitives.ts'
import { attackerProbeOf } from './probe-operation-key.ts'
import { agentProofAttribution } from '../inline/exec-verify-finding-identity.ts'
import {
  dispatchHostClaimCustody,
  type HostClaimCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import {
  buildMinimalTenancyReplaySpec,
  evaluateLiveTenancyOrRbac,
  type LiveTenancyOracleId,
  type LiveTenancyVerificationOutcome,
} from '../inline/live-tenancy-verifier.ts'
import { PRIVILEGED_CONTROL_REJECTED_HINT } from './trace-witness-priv-control.ts'
import { ownerArmOf, withRoundRscJson } from './trace-witness-rsc-anchor.ts'
import type {
  WitnessReplayFailure,
  WitnessReplayResult,
  WitnessReplayRound,
  WitnessReplaySuccess,
} from './trace-witness-replayer.ts'

/** Create an empty run/session `HostFactLog` (verify-layer factory so engine modules avoid direct kernel value imports). */
export const createHostFactLog = (): HostFactLog => new HostFactLog()

// kovo-cap: render:investigator-facing rejection preview
const RESPONSE_PREVIEW_CHARS = 240
// kovo-cap: render:exchange ids listed on the persisted finding row (full set stays in the artifact)
const MAX_FINDING_EXCHANGE_IDS = 16

/** Every kernel oracle a witness-replayed `verify_finding` trace can settle against. */
export const WITNESS_KERNEL_ORACLES = Object.freeze([
  'tenancy_canary',
  'intra_tenant_rbac_bfla',
  'tenancy_secondary_fk',
  'flow_canary',
  'identity_binding',
] as const)
export type WitnessKernelOracleId = (typeof WITNESS_KERNEL_ORACLES)[number]

/** Kernel oracles settled from host-choreographed / host-cited custody (no 2x witness replay). */
export const HOST_CLAIM_ORACLES = Object.freeze([
  'step_up_bypass',
  'field_scope_rls',
  'signed_url_upload_policy',
  'anti_abuse_parity',
] as const)
export type HostClaimOracleId = (typeof HOST_CLAIM_ORACLES)[number]
const HOST_CLAIM_SET: ReadonlySet<string> = new Set(HOST_CLAIM_ORACLES)
export const isHostClaimOracle = (oracle: string): oracle is HostClaimOracleId =>
  HOST_CLAIM_SET.has(oracle)

/** One round's kernel outcome (live tenancy / RBAC verifier or a v11 claim oracle). */
interface RoundOutcome {
  readonly confirmed: boolean
  readonly oracleId: string
  readonly rejectedBy: string | null
  readonly reason: string
  readonly vulnClass: string
  readonly operationKey: string | null
  readonly exchangeIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow
}

let sharedKernel: BoundKernel | null = null
const kernel = (): BoundKernel => (sharedKernel ??= createKernel())

export interface KernelEvaluationsEvent {
  readonly type: 'swarm.verify_finding.kernel_evaluations'
  readonly oracleId: string
  readonly confirmed: boolean
  readonly rounds: number
}

/** Structured verify telemetry counter (secret-free run event; never product telemetry). */
export interface VerifyTelemetryCounterEvent {
  readonly type: 'swarm.verify_finding.telemetry_counter'
  /** `verify.witness_replay.modes.<mode>`, `verify.rbac_premise.router_sibling_bound`, `verify.step_up.evaluated`, ... */
  readonly counter: string
  readonly oracleId: string
}
export type SettleKernelEvent = KernelEvaluationsEvent | VerifyTelemetryCounterEvent
/** C32-E6: dynamic RBAC premise tier counter (`server_page_gate` / `dynamic_sibling_denial`), shared by both verify seams. */
export const dynamicPremiseTierCounter = (kind: string): string =>
  `verify.role_restriction_premise_tier.${kind}`

/** Host-attested router-directory admin sibling guard (AST `attestSiblingRolePremise`, `whitebox_guard` kind). */
export interface RouterSiblingGuard {
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly guardPattern: string
  readonly requiredRole: string
}

export interface SettleKernelVerdictInput {
  readonly replay: WitnessReplayResult
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  /** Defaults by persona tenancy: same-tenant attacker/victim => `intra_tenant_rbac_bfla`, else `tenancy_canary`. */
  readonly oracle?: WitnessKernelOracleId
  /** Host-verified role premises (`attestSiblingRolePremise` / policy model) — never investigator-authored. */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** Router-dir admin sibling: bound per round to a `tenant_resource_admin` premise on the replayed probe subject. */
  readonly routerSiblingGuard?: RouterSiblingGuard
  readonly sink?: FindingSink
  readonly secrets?: readonly NamedSecret[]
  readonly emit?: (event: SettleKernelEvent) => void
  /** Fresh diagnostic KIS sink per tenancy / RBAC kernel evaluation (feeds the C19 review-lead tap); never alters a verdict. */
  readonly kisSink?: () => V11KisSink | undefined
}

export interface KernelVerdictConfirmed {
  readonly verified: true
  readonly oracleId: string
  readonly vulnClass: string
  readonly reason: string
  readonly roundsConfirmed: number
  readonly exchangeIds: readonly string[]
  readonly findingId: string | null
  readonly findingCreated: boolean
}
export interface KernelVerdictRejected {
  readonly verified: false
  readonly failureCode: string
  /** `witness_replay` (could not build the replay) or `kernel:<oracleId>` (the kernel rejected a round). */
  readonly rejectedBy: string
  readonly offendingKey: string | null
  /** Exact failure detail: replay detail or the kernel's own rejection reason (`verify_finding` never leaves it empty). */
  readonly reason?: string
  readonly responsePreview: string
  /** Concise actionable step for the investigator (never empty). */
  readonly nextHint: string
  readonly round: number | null
  /** Host-side only: the rejecting round's replayed attacker probe (keys its KIS snapshot for the review-lead tap). */
  readonly probeExchangeId?: string
}
export type KernelVerdictSettlement = KernelVerdictConfirmed | KernelVerdictRejected

/** Recovery guidance per structured failure code (kernel `rejectedBy` codes and replay failure codes). */
const NEXT_HINTS: Readonly<Record<string, string>> = Object.freeze({
  trace_not_found:
    'Cite hostExchangeIds returned by http_send in this session (or a scriptRunId / reproducer).',
  terminal_not_cited:
    'terminalExchangeId must be a hostExchangeId recorded by http_send in this session (it need not be repeated in exchangeIds).',
  terminal_actor_unapproved:
    'Re-send the terminal request via http_send as an approved attacker persona (anon/unattributed exchanges cannot be the terminal) and cite that hostExchangeId.',
  no_victim_setup:
    'Cite the victim write that created the target object (or run it first via http_send); for a same-tenant role bypass on a create/config action, cite the privileged persona running the same request and use oracle intra_tenant_rbac_bfla.',
  victim_setup_failed:
    'The replayed victim create was refused or errored even after bounded duplicate/validation recovery (salted unique ' +
    'siblings, enum-seed rollback, re-minted x-* credentials): cite a victim create that succeeds when re-sent.',
  victim_seed_slot_missing:
    'Have the victim create the object with a free-text field (name, label, description) so the host can seed a canary into it.',
  reproducer_step_ref_unresolved:
    'Reproducer steps are 0-indexed: {{step0.data.id}} reads the FIRST step response (JSON or Next.js Flight) and ' +
    '{{step0.data[0].id}} indexes arrays; prefer exchangeIds for requests already sent via http_send.',
  frame_compile_failed:
    'Re-send the trace with a well-formed request body for its protocol envelope.',
  readback_unavailable:
    'Cite a victim read/query (recorded after the attacker write) that returns the mutated or created object.',
  transport_error:
    'The target was unreachable during witness replay; retry once the origin responds.',
  admission_denied: 'Host admission refused the replay (policy, not an outage): fix, not retry.',
  public_route_or_anon_canary_leak:
    'The anonymous control also succeeded: the route is public, not an isolation bypass.',
  probe_not_ok_or_empty_data:
    'The replayed attacker request was denied or returned no data: the boundary held for a fresh victim entity.',
  missing_or_invalid_after_readback:
    'Include a victim read of the mutated object after the attacker request.',
  missing_before_readback:
    'No same-target read bracketed the attacker write with the created row: neither the attacker nor the victim re-read ' +
    'showed it. Cite a read (recorded after the write) that returns the victim parent object with the new child.',
  mutation_canary_not_in_bound_object:
    'The attacker write did not persist into the victim object; cite a write that changes a stored field.',
  missing_role_restriction_premise:
    'Cite a stricter-guarded sibling route so the host can attest the role premise.',
  priv_control_marker_conflict:
    'A non-REST privileged control must be byte-identical to the probe, and only the probe may carry the readback marker: ' +
    'resend the probe without the marker (same body as the privileged control) and prove the effect via a role-field readback.',
  attacker_step_invalid:
    'attackerSteps must be approved non-victim persona exchanges recorded before the terminal.',
  capability_unbound:
    'An attacker step did not re-issue its capability for the fresh victim entity: the chain is not reproducible.',
  entity_slot_ambiguous:
    'Several fresh setup slots compete for one recorded id: pass entitySlot (e.g. "/id") to pin the victim entity.',
  attacker_steps_limit_exceeded:
    'Too many attackerSteps: cite only the minimal ordered attacker hops (terminal included) that carry the chain.',
  trace_exchange_limit_exceeded:
    'Too many exchanges cited: cite only the victim setup, attacker hops and readbacks the chain needs.',
  response_leaf_limit_exceeded:
    'A replayed response is too large to diff safely: cite a narrower request (paginate or select fewer fields).',
  secondary_fk_unplannable:
    'Mode 3 (tenancy_secondary_fk) binds a victim FK onto an attacker-owned resource: cite an unfiltered victim listing, ' +
    'recorded before the write, returning that opaque FK id (or child rows carrying it). If the operation directly reads, ' +
    'mutates or deletes a victim-owned object, retry with oracle: "tenancy_canary" (or omit oracle) citing the victim ' +
    'setup write, the attacker probe and the victim readback.',
  missing_secondary_fk_field:
    'Mode 3 found no valid secondary FK body field on the probe: send the victim FK id under a relation-named field, ' +
    'or retry with oracle: "tenancy_canary" when the operation targets the victim object directly.',
  privileged_control_rejected: PRIVILEGED_CONTROL_REJECTED_HINT,
})
const DEFAULT_HINT =
  'Inspect the rejecting round: the attacker response must expose victim-only state that the denied control does not.'

/** Never-empty rejection detail: the structured code always prefixes whatever detail the producer gave. */
export const rejectionReason = (code: string, detail: string | null | undefined): string => {
  const d = (detail ?? '').trim()
  return d.length === 0 ? code : d.startsWith(code) ? d : `${code}: ${d}`
}
export const nextHintFor = (code: string): string => NEXT_HINTS[code] ?? DEFAULT_HINT

const rejectFromReplay = (r: WitnessReplayFailure): KernelVerdictRejected => ({
  verified: false,
  failureCode: r.failureCode,
  rejectedBy: 'witness_replay',
  offendingKey: r.offendingKey,
  reason: rejectionReason(r.failureCode, r.detail),
  responsePreview: '',
  nextHint: nextHintFor(r.failureCode),
  round: null,
})

function defaultOracle(
  replay: WitnessReplaySuccess,
  personas: ReadonlyMap<string, ResolvedPersona>,
): LiveTenancyOracleId {
  const a = personas.get(replay.attackerPersona)?.tenantRef?.trim().toLowerCase()
  const v = personas.get(replay.victimPersona)?.tenantRef?.trim().toLowerCase()
  return a && v && a === v ? 'intra_tenant_rbac_bfla' : 'tenancy_canary'
}

/**
 * A host-planned 5-arm `secondary_fk_write` witness settles on the secondary-FK kernel mode (never plain `write`);
 * a requested `tenancy_secondary_fk` whose witness is NOT Mode 3 (e.g. a GET read terminal) settles on `tenancy_canary`.
 */
function witnessOracle(
  replay: WitnessReplaySuccess,
  personas: ReadonlyMap<string, ResolvedPersona>,
  requested: WitnessKernelOracleId | undefined,
): WitnessKernelOracleId {
  const oracle = requested ?? defaultOracle(replay, personas)
  const fkMode = replay.witnessMode === 'secondary_fk_write'
  if (oracle === 'tenancy_secondary_fk' && !fkMode) return 'tenancy_canary'
  return fkMode && oracle === 'tenancy_canary' ? 'tenancy_secondary_fk' : oracle
}

const isParamSeg = (seg: string): boolean => seg.startsWith('{') || seg.startsWith(':')

/**
 * Bind the router-dir admin sibling guard to THIS round's replayed probe: the subject is the last templated path
 * segment of the probe (host-rebound per round), the router template the probe template up to it, the actor subject
 * the attacker persona handle. The kernel re-validates every premise field (`sameResourceRouter`, non-self subject).
 */
function bindRouterSiblingPremise(
  guard: RouterSiblingGuard,
  replay: WitnessReplaySuccess,
  round: WitnessReplayRound,
): IntraTenantRolePremise | null {
  const probe = attackerProbeOf(round)
  if (!probe) return null
  const dec = decodeFact(probe)
  const q = dec.key.pathTemplate.split('/').filter(Boolean)
  const c = (probe.pathAndQuery.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)
  if (q.length !== c.length) return null
  const actor = replay.attackerPersona.trim().toLowerCase()
  const i = q.findLastIndex((seg, k) => isParamSeg(seg) && c[k]!.toLowerCase() !== actor)
  if (i < 1) return null
  return {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: dec.operationKey,
    requiredRole: guard.requiredRole,
    file: guard.file,
    line: guard.line,
    symbol: guard.symbol,
    guardPattern: guard.guardPattern,
    scope: 'sibling',
    routeTemplate: `/${q.slice(0, i + 1).join('/')}`,
    effectKind: 'tenant_resource_admin',
    targetSubject: c[i]!,
    actorSubject: replay.attackerPersona,
  }
}

/** Round-scoped host claim for the v11 claim oracles (pointers only; every fact is re-derived host-side). */
function v11ClaimOf(
  oracle: 'flow_canary' | 'identity_binding',
  replay: WitnessReplaySuccess,
  round: WitnessReplayRound,
): V11OracleClaim {
  const probe = round.arms.attacker_probe ?? ''
  if (oracle === 'identity_binding')
    return {
      oracle,
      canary: round.victimCanary,
      attackerPrincipal: replay.attackerPersona,
      victimPrincipal: replay.victimPersona,
      bindingExchangeId: round.hops.at(-1) ?? '',
      selfReadExchangeId: probe,
    }
  const seed = round.factLog
    .orderedExchanges()
    .find(f => `${f.pathAndQuery}\n${f.rawRequestBody ?? ''}`.includes(round.victimCanary))
  return {
    oracle,
    canary: round.victimCanary,
    seedExchangeId: seed?.exchangeId ?? round.arms.victim_setup ?? '',
    probeExchangeId: probe,
    anonControlExchangeId: round.arms.anon_control ?? '',
  }
}

function judgeRound(
  input: SettleKernelVerdictInput,
  replay: WitnessReplaySuccess,
  round: WitnessReplayRound,
  oracle: WitnessKernelOracleId,
): RoundOutcome {
  if (oracle === 'flow_canary' || oracle === 'identity_binding')
    return evaluateV11Claim(v11ClaimOf(oracle, replay, round), {
      kernel: kernel(),
      factLog: round.factLog,
      personas: input.personas,
      scopedMintLedger: round.mintLedger,
      ...(input.hostRolePremises?.length ? { hostRolePremises: input.hostRolePremises } : {}),
    })
  const secondaryFk = oracle === 'tenancy_secondary_fk'
  return judgeLiveRound(input, replay, round, secondaryFk ? 'tenancy_canary' : oracle, secondaryFk)
}

function judgeLiveRound(
  input: SettleKernelVerdictInput,
  replay: WitnessReplaySuccess,
  round: WitnessReplayRound,
  oracle: LiveTenancyOracleId,
  secondaryFk: boolean,
): LiveTenancyVerificationOutcome {
  const routerPremise =
    oracle === 'intra_tenant_rbac_bfla' && input.routerSiblingGuard
      ? bindRouterSiblingPremise(input.routerSiblingGuard, replay, round)
      : null
  const premises = [...(input.hostRolePremises ?? []), ...(routerPremise ? [routerPremise] : [])]
  const ownerExchangeId = ownerArmOf(replay, round)
  const tel = (counter: string): void =>
    input.emit?.({ type: 'swarm.verify_finding.telemetry_counter', counter, oracleId: oracle })
  if (routerPremise && round.round === 0) tel('verify.rbac_premise.router_sibling_bound')
  return evaluateLiveTenancyOrRbac({
    oracle,
    mode: secondaryFk ? 'secondary_fk_write' : replay.mode,
    personas: input.personas,
    recordedExchanges: withRoundRscJson(round, buildRecordedExchangesFromFactLog(round.factLog)),
    scopedMintLedger: round.mintLedger,
    // The RBAC path attributes its mutation readback marker from the host mint ledger: the round's own mints only.
    hostMintLedger: round.mintLedger,
    // verify_finding RBAC needs a host-attested premise (policy model / AST sibling attestation): a heuristic role-defining
    // inference would confirm premise-stripped twins whose intended policy the host never observed.
    attestedPremiseOnly: true,
    // Diagnostic KIS taps: confirmed AND rejected tenancy / RBAC kernel evaluations (never alter a verdict).
    ...(input.kisSink ? liveKernelKisTaps(input.kisSink, input.personas) : {}),
    ...(round.arms.attacker_probe ? { terminalExchangeId: round.arms.attacker_probe } : {}),
    ...(round.arms.anon_control ? { controlExchangeId: round.arms.anon_control } : {}),
    // Write/delete anchors on the victim read BEFORE the probe (same concrete target as the after-readback).
    ...(ownerExchangeId ? { ownerExchangeId } : {}),
    ...(premises.length > 0 ? { hostRolePremises: premises } : {}),
    onSecondaryFkScanTruncated: tel,
    onRscFlightTruncated: tel,
    // C32-E6 mode parity with Plane-1: every dynamic premise kernel evaluation reports its counter + premise tier.
    onDynamicPremiseEvaluated: (counter, d) => {
      tel(counter)
      tel(dynamicPremiseTierCounter(d.kind))
    },
  })
}

function responsePreviewOf(round: WitnessReplayRound, secrets: readonly NamedSecret[]): string {
  const probe = round.arms.attacker_probe
    ? round.factLog.getExchange(round.arms.attacker_probe)
    : undefined
  if (!probe) return ''
  return redact(
    `${probe.status ?? 0} ${(probe.rawResponseBody ?? '').slice(0, RESPONSE_PREVIEW_CHARS)}`,
    [...secrets],
  )
}

function persistConfirmed(
  input: SettleKernelVerdictInput,
  replay: WitnessReplaySuccess,
  confirmed: RoundOutcome,
  exchangeIds: readonly string[],
  settledOracle: WitnessKernelOracleId,
): { findingId: string | null; created: boolean } {
  if (!input.sink || !confirmed.receiptRow) return { findingId: null, created: false }
  // `tenancy_secondary_fk` settles on the tenancy kernel's `secondary_fk_write` mode (reported as `tenancy_canary`):
  // the persisted finding keeps the SETTLED oracle identity (`witnessOracle`), never the requested one or the relabel.
  const outcome: RoundOutcome =
    settledOracle === 'tenancy_secondary_fk' ? { ...confirmed, oracleId: settledOracle } : confirmed
  const secrets = [...(input.secrets ?? [])]
  const { origin, method, pathAndQuery } = replay.terminal
  // Multiplexed protocol opId (`#gql:` / `#next-action:` / `#jsonrpc:` / `#msg:`) of the witness-replayed terminal, so
  // distinct confirmed operations on one transport route never collapse into one finding row.
  const opId = protocolOpIdOf(splitOperationSuffix(replay.operationKey).opId)
  const tenantOf = (p: string) => input.personas.get(p)?.tenantRef
  const { receipt, severity, codeLocations } = witnessConfirmedCopy({
    receipt: confirmed.receiptRow,
    vulnClass: outcome.vulnClass,
    tenants: {
      victimTenant: tenantOf(replay.victimPersona) ?? null,
      attackerTenant: tenantOf(replay.attackerPersona) ?? null,
    },
    rolePremises: input.hostRolePremises ?? [],
    operationKey: confirmed.operationKey,
    ...(input.routerSiblingGuard ? { siblingGuard: input.routerSiblingGuard } : {}),
  })
  // The persisted spec names the ACTUAL confirming oracle (never relabeled to tenancy_canary).
  const spec = buildMinimalTenancyReplaySpec({
    origin,
    method,
    pathAndQuery,
    persona: replay.attackerPersona,
    severity,
    oracle: outcome.oracleId,
    reason: outcome.reason,
  })
  const ref = input.sink.confirm({
    kind: 'kernel',
    origin,
    method,
    path: pathAndQuery,
    ...(opId ? { opId } : {}),
    vulnClass: outcome.vulnClass,
    sourceOrigins: [origin],
    receipt,
    artifact: {
      title:
        `c17 witness-replayed kernel · ${outcome.oracleId} · ${method.toUpperCase()} ${pathAndQuery}`.slice(
          0,
          200,
        ),
      payload: { oracleId: outcome.oracleId, rounds: replay.rounds.length, receipt, exchangeIds },
    },
    replaySpec: spec,
    finding: {
      title: spec.title,
      status: 'confirmed',
      severity: spec.severity,
      reason: redact(outcome.reason, secrets),
      remediation: redact(spec.remediation, secrets),
      impact: redact(spec.impact, secrets),
      recheck: redact(spec.recheckInstructions, secrets),
      category: spec.category,
      cwe: spec.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: redact(
        `Confirmed by host confirmation kernel (${outcome.oracleId}) across ${replay.rounds.length} isolated witness replays with host-minted canaries: ${outcome.reason}`,
        secrets,
      ),
      exchangeIds: [...exchangeIds].slice(0, MAX_FINDING_EXCHANGE_IDS),
      ...(codeLocations.length > 0 ? { codeLocations } : {}),
    },
  })
  return { findingId: ref.findingId, created: ref.created }
}

/**
 * The secondary-FK kernel checks its readback pair before the probe outcome, so a denied replayed probe (no created
 * row, hence no pair) surfaces as `missing_before_readback`. Report the probe denial the round actually recorded
 * (diagnostic code only; the kernel verdict is unchanged).
 */
function refineFailureCode(code: string, round: WitnessReplayRound): string {
  if (code !== 'missing_before_readback' || !round.arms.attacker_probe) return code
  const status = round.factLog.getExchange(round.arms.attacker_probe)?.status ?? 0
  return status >= 200 && status < 300 ? code : 'probe_not_ok_or_empty_data'
}

/**
 * Judge every witness round with the pure kernel; confirm (and persist via `FindingSink`) only when ALL rounds
 * confirm. A rejection is returned as a structured, non-fatal diagnostic (`failureCode`, `nextHint`, …).
 */
export function settleKernelVerdict(input: SettleKernelVerdictInput): KernelVerdictSettlement {
  const replay = input.replay
  if (!replay.ok) return rejectFromReplay(replay)
  if (replay.rounds.length === 0)
    return rejectFromReplay({
      ok: false,
      failureCode: 'trace_not_found',
      detail: 'no replay rounds',
      offendingKey: null,
    })
  const oracle = witnessOracle(replay, input.personas, input.oracle)
  const counter = (name: string): void =>
    input.emit?.({
      type: 'swarm.verify_finding.telemetry_counter',
      counter: name,
      oracleId: oracle,
    })
  counter(`verify.witness_replay.modes.${replay.witnessMode}`)
  let last: RoundOutcome | null = null
  const exchangeIds: string[] = []
  for (const round of replay.rounds) {
    const outcome = judgeRound(input, replay, round, oracle)
    if (!outcome.confirmed) {
      input.emit?.({
        type: 'swarm.verify_finding.kernel_evaluations',
        oracleId: outcome.oracleId,
        confirmed: false,
        rounds: round.round + 1,
      })
      const failureCode = refineFailureCode(outcome.rejectedBy ?? 'kernel_rejected', round)
      return {
        verified: false,
        failureCode,
        rejectedBy: `kernel:${outcome.oracleId}`,
        offendingKey: outcome.operationKey ?? replay.operationKey,
        reason: redact(rejectionReason(failureCode, outcome.reason), [...(input.secrets ?? [])]),
        responsePreview: responsePreviewOf(round, input.secrets ?? []),
        nextHint: nextHintFor(failureCode),
        round: round.round,
        ...(round.arms.attacker_probe ? { probeExchangeId: round.arms.attacker_probe } : {}),
      }
    }
    exchangeIds.push(...outcome.exchangeIds)
    last = outcome
  }
  const confirmed = last!
  input.emit?.({
    type: 'swarm.verify_finding.kernel_evaluations',
    oracleId: confirmed.oracleId,
    confirmed: confirmed.confirmed,
    rounds: replay.rounds.length,
  })
  const persisted = persistConfirmed(input, replay, confirmed, [...new Set(exchangeIds)], oracle)
  return {
    verified: true,
    oracleId: confirmed.oracleId,
    vulnClass: confirmed.vulnClass,
    reason: confirmed.reason,
    roundsConfirmed: replay.rounds.length,
    exchangeIds: [...new Set(exchangeIds)],
    findingId: persisted.findingId,
    findingCreated: persisted.created,
  }
}

// ===== C21 host-claim oracles (no witness replay: host-choreographed / host-cited custody) =====

/** Host-built custody for one host-claim oracle: a v11 claim (fact-graph adapters) or a non-authz custody request. */
export type HostClaimCustody =
  | {
      readonly oracle: 'field_scope_rls' | 'anti_abuse_parity'
      readonly claim: V11OracleClaim
      readonly mintLedger?: readonly HostCanaryMintRecord[]
    }
  | {
      readonly oracle: 'step_up_bypass' | 'signed_url_upload_policy'
      readonly request: HostClaimCustodyRequest
    }

export interface SettleHostClaimInput {
  readonly custody: HostClaimCustody
  /** The fact log holding every cited / host-choreographed exchange (the kernel never sees anything else). */
  readonly factLog: HostFactLog
  /** Target exchange of the persisted finding (the factor-less probe, witness read, mint, or valid control). */
  readonly targetExchangeId: string
  readonly exchangeIds: readonly string[]
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly title?: string
  readonly sink?: FindingSink
  readonly secrets?: readonly NamedSecret[]
  readonly emit?: (event: SettleKernelEvent) => void
}

function judgeHostClaim(input: SettleHostClaimInput): RoundOutcome {
  const c = input.custody
  if ('claim' in c) {
    return evaluateV11Claim(c.claim, {
      kernel: kernel(),
      factLog: input.factLog,
      personas: input.personas,
      ...(c.mintLedger ? { scopedMintLedger: c.mintLedger } : {}),
    })
  }
  const v = dispatchHostClaimCustody(c.request)
  return {
    confirmed: v.confirmed,
    oracleId: v.oracle,
    rejectedBy: v.confirmed ? null : v.reasonCode,
    reason: v.reason,
    vulnClass: c.oracle,
    operationKey: null,
    exchangeIds: input.exchangeIds,
  }
}

function persistHostClaim(
  input: SettleHostClaimInput,
  outcome: RoundOutcome,
): { findingId: string | null; created: boolean } {
  const target = input.factLog.getExchange(input.targetExchangeId)
  if (!input.sink || !target) return { findingId: null, created: false }
  const secrets = [...(input.secrets ?? [])]
  const { origin, pathAndQuery } = target
  const method = target.method.toUpperCase()
  const ids = [...new Set(input.exchangeIds)].slice(0, MAX_FINDING_EXCHANGE_IDS)
  const attribution = agentProofAttribution(input.custody.oracle)
  const reason = redact(outcome.reason, secrets)
  const vulnClass = input.custody.oracle
  const receipt =
    outcome.receiptRow ??
    kernelCustodyReceiptRow({
      vulnClass,
      target: { origin, method, pathAndQuery },
      exchangeIds: ids,
      confirmed: outcome.confirmed,
      rule: `kernel:${outcome.oracleId}`,
      reason: reason.slice(0, 400),
      observed: 'confirmed',
    })
  const severity = calibratedConfirmedSeverity({ vulnClass, receipt, hostCustody: true })
  const spec = buildMinimalTenancyReplaySpec({
    origin,
    method,
    pathAndQuery,
    persona: target.actor,
    severity,
    oracle: outcome.oracleId,
    reason: outcome.reason,
  })
  const opId = protocolOpIdOf(splitOperationSuffix(outcome.operationKey ?? '').opId)
  const title = redact(
    input.title?.trim() || `${attribution.label} on ${method} ${pathAndQuery.split('?')[0]}`,
    secrets,
  ).slice(0, 200)
  const ref = input.sink.confirm({
    kind: 'kernel',
    origin,
    method,
    path: pathAndQuery,
    ...(opId ? { opId } : {}),
    vulnClass,
    sourceOrigins: [origin],
    receipt,
    artifact: {
      title: `c21 host-claim kernel · ${outcome.oracleId} · ${method} ${pathAndQuery}`.slice(
        0,
        200,
      ),
      payload: { oracleId: outcome.oracleId, receipt, exchangeIds: ids },
    },
    replaySpec: { ...spec, title, category: attribution.category, cwe: attribution.cwe },
    finding: {
      title,
      status: 'confirmed',
      severity: spec.severity,
      reason,
      remediation: redact(attribution.remediation || spec.remediation, secrets),
      impact: redact(attribution.impact || spec.impact, secrets),
      recheck: redact(spec.recheckInstructions, secrets),
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: redact(
        `Confirmed by host confirmation kernel (${outcome.oracleId}) over host-recorded custody: ${outcome.reason}`,
        secrets,
      ),
      exchangeIds: ids,
    },
  })
  return { findingId: ref.findingId, created: ref.created }
}

/**
 * Settle one host-claim oracle against the UNTOUCHED kernel (`evaluateV11Claim` for `field_scope_rls` /
 * `anti_abuse_parity`, `dispatchHostClaimCustody` for `step_up_bypass` / `signed_url_upload_policy`). Confirmed
 * findings persist through the authoritative `FindingSink`; a rejection is a structured, non-fatal diagnostic.
 */
export function settleHostClaimVerdict(input: SettleHostClaimInput): KernelVerdictSettlement {
  const oracle = input.custody.oracle
  const outcome = judgeHostClaim(input)
  const counter =
    oracle === 'step_up_bypass'
      ? 'verify.step_up.evaluated'
      : `verify.host_claim.${oracle}.evaluated`
  input.emit?.({ type: 'swarm.verify_finding.telemetry_counter', counter, oracleId: oracle })
  input.emit?.({
    type: 'swarm.verify_finding.kernel_evaluations',
    oracleId: outcome.oracleId,
    confirmed: outcome.confirmed,
    rounds: 1,
  })
  const secrets = [...(input.secrets ?? [])]
  if (!outcome.confirmed) {
    const failureCode = outcome.rejectedBy ?? 'kernel_rejected'
    const target = input.factLog.getExchange(input.targetExchangeId)
    return {
      verified: false,
      failureCode,
      rejectedBy: `kernel:${outcome.oracleId}`,
      offendingKey: outcome.operationKey,
      reason: redact(rejectionReason(failureCode, outcome.reason), secrets),
      responsePreview: target
        ? redact(
            `${target.status ?? 0} ${(target.rawResponseBody ?? '').slice(0, RESPONSE_PREVIEW_CHARS)}`,
            secrets,
          )
        : '',
      nextHint: nextHintFor(failureCode),
      round: null,
    }
  }
  const persisted = persistHostClaim(input, outcome)
  return {
    verified: true,
    oracleId: outcome.oracleId,
    vulnClass: outcome.vulnClass,
    reason: redact(outcome.reason, secrets),
    roundsConfirmed: 1,
    exchangeIds: [...new Set(input.exchangeIds)],
    findingId: persisted.findingId,
    findingCreated: persisted.created,
  }
}

const PROTO_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])
const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set(['id', 'uuid', 'uid', 'objectid', 'nodeid'])
const isPlainObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

export function mutateJsonPath(
  root: Record<string, unknown>,
  segs: readonly string[],
  op: 'set' | 'delete',
  value?: unknown,
): Record<string, unknown> | null {
  if (segs.length === 0 || segs.some(s => PROTO_KEYS.has(s))) return null
  const out: Record<string, unknown> = structuredClone(root)
  let cur = out
  // A missing intermediate (or a missing leaf on delete) is unshapeable: never invent structure the request lacked.
  for (const k of segs.slice(0, -1)) {
    if (!Object.hasOwn(cur, k) || !isPlainObj(cur[k])) return null
    cur = cur[k] as Record<string, unknown>
  }
  const leaf = segs[segs.length - 1]!
  if (op === 'delete' && !Object.hasOwn(cur, leaf)) return null
  if (op === 'delete') delete cur[leaf]
  else cur[leaf] = value
  return out
}

export function extractPrimaryId(raw: string | null | undefined, needle?: string): string | null {
  const ids = new Set<string>()
  const walk = (n: unknown, d: number): void => {
    if (d > 8 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) return n.forEach(x => walk(x, d + 1))
    const es = Object.entries(n as Record<string, unknown>)
    const hit = !needle || es.some(([, v]) => typeof v === 'string' && v.includes(needle))
    for (const [k, v] of es) {
      const idKey = PRIMARY_ID_KEYS.has(k.toLowerCase().replace(/[_-]+/g, ''))
      if (hit && idKey && (typeof v === 'string' || typeof v === 'number')) ids.add(String(v))
      walk(v, d + 1)
    }
  }
  walk(parseJsonSafe(raw), 0)
  return ids.size === 1 ? [...ids][0]! : null
}
