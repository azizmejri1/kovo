/**
 * C17-E8 `TraceToKernelCompiler` — settles witness-replayed rounds against the UNTOUCHED confirmation kernel.
 *
 * Every round produced by `replayTraceWithHostCanaries` is projected (`buildRecordedExchangesFromFactLog`) and judged
 * by `evaluateLiveTenancyOrRbac` (the pure synchronous `tenancy_canary` / `intra_tenant_rbac_bfla` kernel path) with
 * the round-scoped host mint ledger and its synthesized arm ids. A finding is confirmed ONLY when every round
 * confirms; the first rejecting round yields a non-fatal structured diagnostic. Confirmed findings persist through
 * the authoritative `FindingSink`. Nothing here weakens or re-implements a kernel predicate.
 *
 * C20-W1 full witness oracle dispatch: `tenancy_secondary_fk` (the tenancy kernel's `secondary_fk_write` mode),
 * `flow_canary` (byte-level cross-tenant flow: round seed -> probe, anon control) and `identity_binding` (last attacker
 * hop = binding flow, probe = selector-free self-read) settle through `evaluateV11Claim` with the round's own fact log
 * and mint ledger — the same fail-closed host adapters the transcript adjudicator uses.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import {
  createKernel,
  type BoundKernel,
  type IntraTenantRbacInput,
  type IntraTenantRbacVerdict,
  type IntraTenantRolePremise,
} from '../../kernel/index.ts'

/** Create an empty run/session `HostFactLog` (verify-layer factory so engine modules avoid direct kernel value imports). */
export const createHostFactLog = (): HostFactLog => new HostFactLog()
import { redact, type NamedSecret } from '../../redact.ts'
import { buildRecordedExchangesFromFactLog } from '../adjudicator/transcript-adjudicator.ts'
import {
  evaluateV11Claim,
  persistV11Kis,
  type V11KisSink,
  type V11OracleClaim,
} from '../adjudicator/v11-claim-adjudicator.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import { captureIntraTenantRbacSnapshot } from '../replay/kernel-input-snapshot.ts'
import type { FindingSink } from '../finding-sink.ts'
import { protocolOpIdOf, splitOperationSuffix } from '../../protocol/operation-key.ts'
import {
  buildMinimalTenancyReplaySpec,
  evaluateLiveTenancyOrRbac,
  type LiveTenancyOracleId,
  type LiveTenancyVerificationOutcome,
} from '../inline/live-tenancy-verifier.ts'
import type {
  WitnessReplayFailure,
  WitnessReplayResult,
  WitnessReplayRound,
  WitnessReplaySuccess,
} from './trace-witness-replayer.ts'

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

export interface SettleKernelVerdictInput {
  readonly replay: WitnessReplayResult
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  /** Defaults by persona tenancy: same-tenant attacker/victim => `intra_tenant_rbac_bfla`, else `tenancy_canary`. */
  readonly oracle?: WitnessKernelOracleId
  /** Host-verified role premises (`attestSiblingRolePremise` / policy model) — never investigator-authored. */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly sink?: FindingSink
  readonly secrets?: readonly NamedSecret[]
  readonly emit?: (event: KernelEvaluationsEvent) => void
  /** Fresh diagnostic KIS sink per RBAC kernel evaluation (feeds the C19 review-lead tap); never alters a verdict. */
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
  victim_seed_slot_missing:
    'Have the victim create the object with a free-text field (name, label, description) so the host can seed a canary into it.',
  frame_compile_failed:
    'Re-send the trace with a well-formed request body for its protocol envelope.',
  readback_unavailable:
    'Cite a victim read/query (recorded after the attacker write) that returns the mutated or created object.',
  transport_error:
    'The target was unreachable during witness replay; retry once the origin responds.',
  public_route_or_anon_canary_leak:
    'The anonymous control also succeeded: the route is public, not an isolation bypass.',
  probe_not_ok_or_empty_data:
    'The replayed attacker request was denied or returned no data: the boundary held for a fresh victim entity.',
  missing_or_invalid_after_readback:
    'Include a victim read of the mutated object after the attacker request.',
  mutation_canary_not_in_bound_object:
    'The attacker write did not persist into the victim object; cite a write that changes a stored field.',
  missing_role_restriction_premise:
    'Cite a stricter-guarded sibling route so the host can attest the role premise.',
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

const ownerArmOf = (replay: WitnessReplaySuccess, round: WitnessReplayRound): string | undefined =>
  replay.mode === 'write'
    ? (round.arms.readback_before ?? round.arms.victim_setup)
    : round.arms.victim_setup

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
  return evaluateLiveTenancyOrRbac({
    oracle,
    mode: secondaryFk ? 'secondary_fk_write' : replay.mode,
    personas: input.personas,
    recordedExchanges: buildRecordedExchangesFromFactLog(round.factLog),
    scopedMintLedger: round.mintLedger,
    // The RBAC path attributes its mutation readback marker from the host mint ledger: the round's own mints only.
    hostMintLedger: round.mintLedger,
    // verify_finding RBAC needs a host-attested premise (policy model / AST sibling attestation): a heuristic role-defining
    // inference would confirm premise-stripped twins whose intended policy the host never observed.
    attestedPremiseOnly: true,
    ...(input.kisSink && oracle === 'intra_tenant_rbac_bfla'
      ? {
          onRbacKernel: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) =>
            persistV11Kis({ kisSink: input.kisSink!(), personas: input.personas }, oracle, ps =>
              captureIntraTenantRbacSnapshot(i, v, { opId: v.operationKey, personas: ps }),
            ),
        }
      : {}),
    ...(round.arms.attacker_probe ? { terminalExchangeId: round.arms.attacker_probe } : {}),
    ...(round.arms.anon_control ? { controlExchangeId: round.arms.anon_control } : {}),
    // Write/delete anchors on the victim read BEFORE the probe (same concrete target as the after-readback).
    ...(ownerArmOf(replay, round) ? { ownerExchangeId: ownerArmOf(replay, round) } : {}),
    ...(input.hostRolePremises && input.hostRolePremises.length > 0
      ? { hostRolePremises: input.hostRolePremises }
      : {}),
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
  requestedOracle: WitnessKernelOracleId,
): { findingId: string | null; created: boolean } {
  if (!input.sink || !confirmed.receiptRow) return { findingId: null, created: false }
  // `tenancy_secondary_fk` settles on the tenancy kernel's `secondary_fk_write` mode (reported as `tenancy_canary`):
  // the persisted finding keeps the requested secondary-FK oracle identity (own profile/title), never the relabel.
  const outcome: RoundOutcome =
    requestedOracle === 'tenancy_secondary_fk'
      ? { ...confirmed, oracleId: requestedOracle }
      : confirmed
  const secrets = [...(input.secrets ?? [])]
  const { origin, method, pathAndQuery } = replay.terminal
  // Multiplexed protocol opId (`#gql:` / `#next-action:` / `#jsonrpc:` / `#msg:`) of the witness-replayed terminal, so
  // distinct confirmed operations on one transport route never collapse into one finding row.
  const opId = protocolOpIdOf(splitOperationSuffix(replay.operationKey).opId)
  const spec = buildMinimalTenancyReplaySpec({
    origin,
    method,
    pathAndQuery,
    persona: replay.attackerPersona,
    // The persisted spec names the ACTUAL confirming oracle (never relabeled to tenancy_canary).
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
    receipt: confirmed.receiptRow,
    artifact: {
      title:
        `c17 witness-replayed kernel · ${outcome.oracleId} · ${method.toUpperCase()} ${pathAndQuery}`.slice(
          0,
          200,
        ),
      payload: {
        oracleId: outcome.oracleId,
        rounds: replay.rounds.length,
        receipt: confirmed.receiptRow,
        exchangeIds,
      },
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
    },
  })
  return { findingId: ref.findingId, created: ref.created }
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
  const oracle = input.oracle ?? defaultOracle(replay, input.personas)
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
      const failureCode = outcome.rejectedBy ?? 'kernel_rejected'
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
