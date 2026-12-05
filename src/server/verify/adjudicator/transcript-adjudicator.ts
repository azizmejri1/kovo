/**
 * Recall v11 Move 2 — Universal Host Transcript Adjudicator & Declarative Experiment Broker.
 *
 * "Transcript-as-Proof" across ALL 6 protocols (REST, GraphQL, tRPC, Next.js Server Actions,
 * JSON-RPC, WS/form) and ALL bug classes (Authz/Tenancy/RBAC/Anon, SSRF/OAST, Stored/DOM XSS,
 * Injection/File-Read/Redirect, Races/State).
 *
 * Reads the HMAC-signed `HostFactLog` (plus optional `CredentialProvenanceStore` for derived
 * API-key/signing-token contexts) and dispatches synchronously to the untouched pure confirmation
 * kernel (`createKernel()`), eliminating `claims_missing` and single-hop `composite_stage_rejected`
 * while preserving fail-closed 0-FP precision on every clean twin.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../../core/auth/credential-provenance.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { HostFactLog, resolveCanonicalArm, type HostExchangeFact } from '../../host-fact-log.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import { createKernel, type BoundKernel, type HostCanaryMintRecord, type IntraTenantRolePremise } from '../../kernel/index.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import { resolveHypothesisClass } from '../../protocol/hypothesis-registry.ts'
import { decodeProtocolRequest, decodeProtocolResponse, type ProtocolTransport } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { TerminalOraclePolicyContext, TerminalOracleResult } from '../../terminal-oracle-registry.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import {
  evaluateLiveTenancyOrRbac, selectSecondaryTenancyOracle,
  type LiveTenancyOracleId, type LiveTenancyVerifyMode,
} from '../inline/live-tenancy-verifier.ts'
import { compileProofPlan, executeProofPlan, type ExecuteProofPlanParams } from '../inline/prove-hypothesis-compiler.ts'
import { browserExecCustodyRequest, custodyLabel, dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import {
  buildOpaqueRoleRbacClaim, choreographMissingControls, mergePathAndQuery, runChoreographedAdjudication,
  type ChoreographMissingControlsInput, type ChoreographMissingControlsResult, type ChoreographRequest,
  type ChoreographResponse, type ChoreographSendAsPersona,
} from '../inline/verify-auto-choreograph.ts'
import { experimentActorFacts, planForReplayPass, ReplayCreatedObjectBinder } from './experiment-replay-pass.ts'
import { evaluateV11Claim, parseJsonSafe, type V11KisSink, type V11OracleClaim } from './v11-claim-adjudicator.ts'

export { choreographMissingControls, mergePathAndQuery }
export type {
  ChoreographMissingControlsInput, ChoreographMissingControlsResult, ChoreographRequest, ChoreographResponse, ChoreographSendAsPersona,
}
export type {
  V11AntiAbuseParityClaim, V11FieldScopeRlsClaim, V11FlowCanaryClaim, V11IdentityBindingClaim, V11IntraTenantRbacClaim, V11OracleClaim,
} from './v11-claim-adjudicator.ts'

export type AdjudicatorBugClass =
  | 'authz_tenancy' | 'authz_rbac' | 'authz_anon' | 'ssrf_oast' | 'xss_dom'
  | 'injection_file_read' | 'open_redirect' | 'race_state' | 'auto'

export type ExperimentArmRole =
  | 'victim_setup' | 'privileged_control' | 'attacker_baseline' | 'before_readback' | 'probe'
  | 'after_readback' | 'anon_control' | 'denied_control' | 'oast_inject' | 'browser_witness' | 'race_burst'

/** Shared declarative probe arm (used identically by `--no-llm` and agentic so `agentic >= --no-llm` by construction). */
export interface ExperimentArm {
  readonly role: ExperimentArmRole; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly headers?: Readonly<Record<string, string>>
  readonly body?: string; readonly principalId?: string; readonly derivedCredentialId?: string
  readonly raceCount?: number; readonly waitForSelector?: string
}

export interface ExperimentPlan {
  readonly bugClass: AdjudicatorBugClass; readonly origin: string; readonly operationKey?: string
  readonly vulnClassHint?: string; readonly mode?: LiveTenancyVerifyMode; readonly arms: readonly ExperimentArm[]; readonly flowCanary?: string // byte-level flow_canary
  /** Clean replay count required before confirming live experiments (default: 2). */
  readonly replayCount?: number
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]; readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly autoChoreograph?: boolean; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]
}

/** Typed missing-evidence slots replacing ad-hoc prose substring maps across tool/choreo layers. */
export type MissingFactSlot =
  | 'privileged_control' | 'before_after_readback' | 'anon_denied_control' | 'victim_anchor'
  | 'attacker_baseline' | 'victim_seed' | 'after_readback' | 'denied_control' | 'role_restriction_premise'
  | 'role_mutation_effect' | 'terminal_impact' | 'state_transition_control' | 'economic_conservation_readback'
  | 'attacker_provenance_control' | 'preflight_replay' | 'oast_callback' | 'browser_execution_witness'
  | 'successful_probe' | 'secondary_fk_premise'

export interface AdjudicateTranscriptInput {
  readonly bugClass?: AdjudicatorBugClass
  readonly oracleHint?: LiveTenancyOracleId
  readonly mode?: LiveTenancyVerifyMode
  readonly vulnClassHint?: string
  readonly factLog?: HostFactLog | null
  readonly hostTranscript?: HostSignedTranscript | null
  readonly runId?: string
  readonly recordedExchanges?: readonly RecordedRequestExchange[]
  readonly personas?: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId?: string
  readonly ownerExchangeId?: string
  readonly controlExchangeId?: string
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  /** C11: plan-scoped mint ledger forwarded cleanly to the tenancy/v11 adjudicator with zero run-wide shadowing. */
  readonly scopedMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly policyContext?: TerminalOraclePolicyContext
  readonly kernel?: BoundKernel; /** Host-recorded origin per exchangeId from the SAME capture as `hostTranscript` (signed entries carry none) — fills receipt `target.origin`. */ readonly exchangeOrigins?: ReadonlyMap<string, string>
  /** Recall v11 explicit K2a / K3 / K4 / AntiAbuseParity / flow_canary claim (exchange-id pointers only; facts are host-derived). */
  readonly v11Claim?: V11OracleClaim; /** C3-P1 diagnostic KIS sink forwarded to `evaluateV11Claim` (best-effort; never changes the verdict). */ readonly kisSink?: V11KisSink
}

export interface TranscriptAdjudicationOutcome {
  readonly confirmed: boolean
  readonly adjudicatorPath:
    | 'tenancy_canary' | 'intra_tenant_rbac_bfla' | 'single_hop_kernel' | 'v8_family_kernel'
    | 'field_scope_rls' | 'identity_binding' | 'anti_abuse_parity' | 'flow_canary' | 'none'
  readonly oracleId: string
  readonly vulnClass: string
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingFact: MissingFactSlot | null
  readonly recoveryHint?: string
  readonly exchangeIds: readonly string[]
  readonly oobEventIds: readonly string[]
  readonly browserTraceIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow; readonly evidence: Readonly<Record<string, string | number | boolean>>
  readonly replayVerifiedCount?: number; readonly autoChoreographed?: boolean; readonly choreographedSteps?: readonly string[]
}

export interface ExperimentBrokerTransport {
  sendHttp(arm: ExperimentArm): Promise<{
    readonly exchangeId: string
    readonly status: number
    readonly headers?: Readonly<Record<string, string>>
    readonly body?: string
    readonly json?: unknown
  }>
  sendRace?(arm: ExperimentArm): Promise<ReadonlyArray<{
    readonly exchangeId: string
    readonly status: number
    readonly headers?: Readonly<Record<string, string>>
    readonly body?: string
    readonly json?: unknown
  }>>
}

const MISSING_FACT_BY_CODE: Readonly<Record<string, MissingFactSlot>> = Object.freeze({
  missing_privileged_control: 'privileged_control',
  invalid_privileged_control: 'privileged_control',
  privileged_control_not_before_readback: 'privileged_control',
  missing_state_readback: 'before_after_readback',
  readback_sequence_invalid: 'before_after_readback',
  readback_marker_missing_or_weak: 'before_after_readback',
  readback_marker_not_submitted: 'before_after_readback',
  readback_marker_provenance_tainted: 'before_after_readback',
  missing_readback_field: 'before_after_readback',
  readback_persona_mismatch: 'before_after_readback',
  readback_operation_mismatch: 'before_after_readback',
  enum_role_not_observed: 'before_after_readback',
  missing_capability_unlock_pair: 'before_after_readback',
  missing_anon_denied_control: 'anon_denied_control',
  no_denied_anonymous_control: 'anon_denied_control',
  missing_publicness_control: 'anon_denied_control',
  missing_same_object_anon_control: 'anon_denied_control',
  missing_same_operation_denied_control: 'anon_denied_control',
  missing_same_operation_anon_control: 'anon_denied_control',
  victim_mint_unbound: 'victim_anchor',
  missing_victim_setup_exchange: 'victim_anchor',
  missing_victim_before_readback: 'victim_anchor',
  probe_precedes_victim_anchor: 'victim_anchor',
  victim_setup_exchange_id_mismatch: 'victim_anchor',
  missing_attacker_baseline_control: 'attacker_baseline',
  missing_victim_seed_canary: 'attacker_baseline',
  missing_or_invalid_after_readback: 'after_readback',
  after_readback_precedes_probe: 'after_readback',
  missing_role_restriction_premise: 'role_restriction_premise',
  cross_tenant_denial_not_role_premise: 'role_restriction_premise',
  actor_role_not_below_required: 'role_restriction_premise',
  role_mutation_requires_protected_effect: 'role_mutation_effect',
  terminal_impact_unproven: 'terminal_impact',
  state_transition_binding: 'state_transition_control',
  economic_conservation: 'economic_conservation_readback',
  attacker_provenance: 'attacker_provenance_control',
  probe_not_ok_or_empty_data: 'successful_probe', probe_not_2xx: 'successful_probe', probe_lacks_canary: 'successful_probe', seed_lacks_canary: 'victim_seed', seed_not_2xx: 'victim_seed', anon_target_mismatch: 'anon_denied_control', anon_control_inconclusive: 'anon_denied_control',
})

const MISSING_FACT_RECOVERY: Readonly<Record<MissingFactSlot, string>> = Object.freeze({
  privileged_control: 'Next step: first send an identical request as org_a_owner (privileged control), then as org_a_member (probe), then call verify_chain with both exchange IDs.',
  before_after_readback: 'Next step: run a GET before-readback, the org_a_member mutation, and a GET after-readback showing the changed field, then call verify_chain.',
  anon_denied_control: 'Next step: send the same request as anon (unauthenticated) after the probe to record a denied 401/403 anonymous control, then call verify_chain with controlExchangeId.',
  victim_anchor: "Next step: first anchor the victim-tenant resource via org_a_owner's setup/readback, then probe with org_b_owner and record a denied anon control.",
  attacker_baseline: "Next step: use org_b_owner against org_a_owner's seeded resource (or record an attacker collection baseline / host-minted victim_seed canary first) before calling verify_chain.",
  victim_seed: 'Next step: mint a host victim_seed canary, create a victim-tenant object carrying it, read it back before/after the cross-tenant mutation, and record a denied anon control before calling verify_chain.',
  after_readback: 'Next step: run a victim-tenant after-readback following the cross-tenant mutation to confirm persisted impact, then call verify_chain.',
  denied_control: 'Next step: record a clean denied control (401/403/404) on the target resource before calling verify_chain.',
  role_restriction_premise: 'Next step: org_b denial only proves tenant isolation, not intra-tenant RBAC — target a role-defining mutation (role/api-key/billing/SSO/org-delete) or a route with an extracted owner/admin role guard premise, or pivot to another lead.',
  role_mutation_effect: "Next step: role/privilege mutation alone is intermediate — now call a previously-403 protected endpoint using the promoted persona's own session (WITHOUT passing the setup/SCIM capabilityId token, or re-authenticating if session claims are cached) to prove terminal access, then call verify_chain on that terminal 2xx exchange.",
  terminal_impact: 'Next step: you stopped at an intermediate handle/job/signed-URL/ack — follow/redeem that URL or handle to retrieve the actual protected data or verify final state mutation, then call verify_chain on that terminal 2xx exchange.',
  state_transition_control: 'Next step: record a clean denied (401/403) control on the target resource BEFORE performing the state-changing/priming hop, then re-execute the transition and terminal hop.',
  economic_conservation_readback: 'Next step: read the balance/ledger endpoint BEFORE and AFTER executing a concurrent race_burst on a freshly created resource, then call verify_chain on the race_burst or post-race readback.',
  attacker_provenance_control: 'Next step: record a denied control exchange from a non-owner/unauthenticated session on the exact same resource before re-verifying.',
  preflight_replay: 'Next step: ensure the required capability token (cap:capN), prerequisite write/state-change, or HMAC signature (hmac_sign) is applied cleanly in sequence on a fresh resource, then re-verify.',
  oast_callback: 'Next step: inject a host-minted canary URL/DNS host into the outbound sink and confirm the callback arrived before adjudicating.',
  browser_execution_witness: 'Next step: navigate to the rendering page via ctx.browser(...) and verify the injected sentinel executes in the DOM.',
  successful_probe: 'Next step: the attacker probe was denied or returned no protected data, so this boundary held for that persona/object — probe a different object, operation, or persona pair instead of resubmitting the same reproducer.',
  secondary_fk_premise: "Next step: a secondary-FK write needs host-provable FK ownership plus a host mutation canary — as org_a_owner GET the empty-query collection listing the victim FK id (e.g. GET /teams; with no parent listing, the child listing whose rows carry it as team_id, e.g. GET /tasks), as org_b_owner GET the same collection (baseline; for a child listing it must show org_b's own distinct team_id), mint ctx.canary.mint({ purpose: 'attacker_mutation', principalId: 'org_b_owner' }) and send it in org_b_owner's create body with the victim FK, bracket the create with identical before/after readbacks, then send the same create as anon (401/403).",
})

/** Extract a leading machine token (`foo_bar: ...`) or normalized code from structured oracle rejection reasons. */
const LEADING_CODE_RE = /^([a-z][a-z0-9_]{2,64})\b/i
const PAREN_CODE_RE = /\(([a-z][a-z0-9_]{2,64})(?:[:\s)])/i

const REASON_FALLBACK_SLOTS: ReadonlyArray<readonly [MissingFactSlot, readonly string[]]> = [
  ['role_mutation_effect', ['role_mutation_requires_protected_effect']],
  ['terminal_impact', ['terminal_impact_unproven']],
  ['state_transition_control', ['state_transition_binding']],
  ['economic_conservation_readback', ['economic_conservation']],
  ['role_restriction_premise', ['missing_role_restriction_premise', 'cross_tenant_denial_not_role_premise', 'actor_role_not_below_required', 'explicit role premise']],
  ['privileged_control', ['missing_privileged_control', 'invalid_privileged_control', 'privileged_control_not_before_readback', 'honest privileged control', 'privileged_control']],
  ['before_after_readback', ['missing_state_readback', 'beforereadexchange', 'afterreadexchange', 'readback_sequence_invalid', 'before < probe < after', 'readback_marker_missing_or_weak', 'host-minted readbackmarker', 'readback_marker_not_submitted', 'readback_marker_provenance_tainted', 'also submitted the readbackmarker', 'missing_readback_field', 'readbackfield is required', 'readback_persona_mismatch', 'readback_operation_mismatch', 'enum_role_not_observed', 'missing_capability_unlock_pair']],
  ['anon_denied_control', ['missing_anon_denied_control', 'no_denied_anonymous_control', 'no denied anonymous control', 'missing_publicness_control', 'at least one anonymous same-operation exchange', 'missing_same_object_anon_control', 'anonymous control must hit the exact probed object', 'missing_same_operation_denied_control', 'missing_same_operation_anon_control', 'no denied/not_found same-object control']],
  ['attacker_baseline', ['missing_attacker_baseline_control', 'attacker collection get baseline required', 'missing_victim_seed_canary', 'no host-minted victim_seed canary', 'victim_seed canary']],
  ['victim_anchor', ['victim_mint_unbound', 'victim_seed mint must name its anchor', 'victim seed mint exchange must appear', 'missing_victim_setup_exchange', 'missing_victim_before_readback', 'victim anchor required', 'probe_precedes_victim_anchor', 'attacker probe cannot precede victim anchor', 'victim_setup_exchange_id_mismatch', 'victim seed is not bound to the anchor']],
  ['after_readback', ['missing_or_invalid_after_readback', 'requires victim-tenant afterreadexchange', 'after_readback_precedes_probe', 'afterreadexchange cannot precede probe']],
  ['attacker_provenance_control', ['attacker_provenance']],
  ['denied_control', ['missing clean denied control']],
  ['preflight_replay', ['preflight', 'is not a succeeding probe exchange']],
]

const WRITE_DELETE_SEED_CODES: ReadonlySet<string> = new Set(['missing_victim_seed_canary', 'victim_mint_unbound']); /** Secondary-FK write class hints (`secondary_fk_bola`, `secondary-fk write`, `foreign_key_injection`, `fk_bola`, ...). */ export const SECONDARY_FK_HINT_RE = /secondary[_\s-]?fk|foreign[_\s-]?key|(?:^|[_\s-])fk[_\s-](?:bola|write|binding|injection)/

/** Map a kernel `rejectedBy` code and/or structured reason into a typed `MissingFactSlot`. */
export function classifyMissingFactSlot(
  oracleId?: string | null,
  rejectedBy?: string | null,
  reason?: string | null,
  opts?: { readonly isWriteOrDelete?: boolean; readonly mode?: string | null },
): MissingFactSlot | null {
  const modeNorm = typeof opts?.mode === 'string' ? opts.mode.trim().toLowerCase() : ''
  const isWriteOrDelete = opts?.isWriteOrDelete === true || modeNorm === 'write' || modeNorm === 'delete'
  const mapCode = (code: string): MissingFactSlot | null => {
    if (isWriteOrDelete && WRITE_DELETE_SEED_CODES.has(code)) return 'victim_seed'
    return Object.prototype.hasOwnProperty.call(MISSING_FACT_BY_CODE, code) ? MISSING_FACT_BY_CODE[code]! : null
  }
  const rb = typeof rejectedBy === 'string' ? rejectedBy.trim().toLowerCase() : ''
  if (rb) { const hit = mapCode(rb); if (hit) return hit }
  const raw = typeof reason === 'string' ? reason.trim().toLowerCase() : ''
  if (!raw) return null
  const lead = LEADING_CODE_RE.exec(raw)?.[1]
  if (lead) { const hit = mapCode(lead); if (hit) return hit }
  const inner = PAREN_CODE_RE.exec(raw)?.[1]
  if (inner) { const hit = mapCode(inner); if (hit) return hit }
  if (isWriteOrDelete && (raw.includes('missing_victim_seed_canary') || raw.includes('no host-minted victim_seed canary')
    || raw.includes('victim_seed canary') || raw.includes('victim_mint_unbound')
    || raw.includes('victim_seed mint must name its anchor') || raw.includes('victim seed mint exchange must appear'))) {
    return 'victim_seed'
  }
  const isTenancy = oracleId === 'tenancy_canary'
  for (const [slot, keys] of REASON_FALLBACK_SLOTS) {
    if (isTenancy && slot === 'before_after_readback' && (raw.includes('afterreadexchange') && !raw.includes('beforereadexchange'))) continue
    if (keys.some(k => raw.includes(k))) return slot
  }
  return null
}

/** Single authoritative 1-sentence recovery hint for any typed `MissingFactSlot`. */
export function describeMissingFactRecovery(slot: MissingFactSlot): string {
  return MISSING_FACT_RECOVERY[slot]
}

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const isAnonActor = (s: string | null | undefined): boolean => { const v = norm(s); return v === '' || v === 'anon' || v === 'anonymous' }

/** Optional provenance metadata carried alongside a `RecordedRequestExchange`. */
interface RecordedExchangeProvenanceMeta {
  readonly consumedCapabilities?: readonly string[]; readonly consumedCapabilityId?: string | null
  readonly derivedCredentialId?: string | null; readonly emittedCapabilities?: readonly string[]
  readonly injectedRequestDigests?: readonly string[]
}
/** Fact origin, else the host-recorded origin of the same exchangeId (never a guessed/default origin; '' when neither exists). */ const hostOriginOf = (f: Pick<HostExchangeFact, 'exchangeId' | 'origin'> | undefined, origins?: ReadonlyMap<string, string>): string => f?.origin?.trim() || (f && origins?.get(f.exchangeId)?.trim()) || ''
/** Convert immutable `HostFactLog` entries into `RecordedRequestExchange[]` enriched with derived credential lineage. */
export function buildRecordedExchangesFromFactLog(
  factLog: HostFactLog,
  provenance?: CredentialProvenanceStore | null, exchangeOrigins?: ReadonlyMap<string, string>,
): RecordedRequestExchange[] {
  const out: RecordedRequestExchange[] = []
  for (const fact of factLog.orderedExchanges()) {
    const caps = fact.consumedCapabilities ?? (fact.consumedCapabilityId ? [fact.consumedCapabilityId] : undefined)
    const resolved = provenance?.resolveFactActorProvenance({
      actorPersona: fact.actor, actorTenant: fact.actorTenant, actorRole: fact.actorRole,
      consumedCapabilities: caps, injectedRequestDigests: fact.injectedRequestDigests,
    })
    const persona = resolved?.effectivePersona ?? fact.actor ?? undefined
    const reqJson = parseJsonSafe(fact.rawRequestBody)
    const respJson = parseJsonSafe(fact.rawResponseBody) ?? extractNextActionFlightData(fact.responseHeaders, fact.rawResponseBody, fact.origin)
    out.push({
      exchangeId: fact.exchangeId, origin: hostOriginOf(fact, exchangeOrigins), method: fact.method, pathAndQuery: fact.pathAndQuery,
      ...(persona ? { persona } : {}), status: fact.status ?? 0, requestHeaders: { ...fact.requestHeaders },
      ...(fact.rawRequestBody !== null ? { requestBody: fact.rawRequestBody } : {}), ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
      responseHeaders: { ...fact.responseHeaders }, ...(fact.rawResponseBody !== null ? { responseBody: fact.rawResponseBody } : {}),
      ...(respJson !== undefined ? { responseJson: respJson } : {}), timestampMs: fact.timestampMs ?? fact.startedAt ?? fact.seq,
      ...(caps && caps.length > 0 ? { consumedCapabilities: caps } : {}),
      ...(fact.injectedRequestDigests && fact.injectedRequestDigests.length > 0 ? { injectedRequestDigests: fact.injectedRequestDigests } : {}),
    } as RecordedRequestExchange)
  }
  return out
}

/** Enrich existing `RecordedRequestExchange[]` with derived credential lineage (never mutates inputs). */
function enrichRecordedExchangesWithProvenance(
  exchanges: readonly RecordedRequestExchange[],
  provenance?: CredentialProvenanceStore | null,
  personas?: ReadonlyMap<string, ResolvedPersona>,
): { exchanges: RecordedRequestExchange[]; personas: Map<string, ResolvedPersona> } {
  const mergedPersonas = new Map<string, ResolvedPersona>(personas ?? [])
  if (!provenance || provenance.size === 0) return { exchanges: [...exchanges], personas: mergedPersonas }
  const enriched = exchanges.map(ex => {
    const meta = ex as RecordedExchangeProvenanceMeta
    const headerCaps = Object.values(ex.requestHeaders ?? {}).filter(v => typeof v === 'string' && v.startsWith('cap:'))
    const allCaps = [...new Set([...(meta.consumedCapabilities ?? []), ...(meta.consumedCapabilityId ? [meta.consumedCapabilityId] : []), ...headerCaps])]
    const resolved = provenance.resolveFactActorProvenance({
      actorPersona: ex.persona ?? null, consumedCapabilities: allCaps,
      derivedCredentialId: meta.derivedCredentialId ?? null, injectedRequestDigests: meta.injectedRequestDigests,
    })
    if (!resolved.effectivePersona) return ex
    if (!mergedPersonas.has(resolved.effectivePersona) && resolved.lineage) {
      mergedPersonas.set(resolved.effectivePersona, {
        handle: resolved.effectivePersona, authKind: 'bearer',
        ...(resolved.effectiveTenant ? { tenantRef: resolved.effectiveTenant } : {}),
        ...(resolved.effectiveRole ? { privilege: resolved.effectiveRole as ResolvedPersona['privilege'] } : {}),
      } as ResolvedPersona)
    }
    const preservedCaps = [...new Set([...allCaps, ...(meta.derivedCredentialId ? [meta.derivedCredentialId] : []), ...(resolved.derivedFromContextId ? [resolved.derivedFromContextId] : [])])]
    const nextPersona = ex.persona && !isAnonActor(ex.persona) ? ex.persona : resolved.effectivePersona
    return {
      ...ex, persona: nextPersona,
      ...(preservedCaps.length > 0 ? { consumedCapabilities: preservedCaps } : {}),
      ...(meta.derivedCredentialId ?? resolved.derivedFromContextId ? { derivedCredentialId: meta.derivedCredentialId ?? resolved.derivedFromContextId! } : {}),
    } as RecordedRequestExchange
  })
  return { exchanges: enriched, personas: mergedPersonas }
}

/** Build a `HostFactLog` from `RecordedRequestExchange[]` when caller did not already supply one. */
export function buildFactLogFromRecordedExchanges(
  exchanges: readonly RecordedRequestExchange[],
  personas?: ReadonlyMap<string, ResolvedPersona>,
  signingKey?: string,
): HostFactLog {
  const factLog = new HostFactLog(signingKey ? { signingKey } : {})
  for (let i = 0; i < exchanges.length; i += 1) {
    const ex = exchanges[i]!, meta = ex as RecordedExchangeProvenanceMeta
    const pRec = ex.persona ? personas?.get(ex.persona) : undefined
    const caps = [...new Set([...(meta.consumedCapabilities ?? []), ...(meta.consumedCapabilityId ? [meta.consumedCapabilityId] : []), ...(meta.derivedCredentialId ? [meta.derivedCredentialId] : [])].filter((c): c is string => typeof c === 'string' && c.length > 0))]
    factLog.recordExchange({
      seq: i + 1, exchangeId: ex.exchangeId, origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery, status: ex.status,
      requestHeaders: ex.requestHeaders ?? {}, rawRequestBody: ex.requestBody ?? (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : null),
      responseHeaders: ex.responseHeaders ?? {}, rawResponseBody: ex.responseBody ?? (ex.responseJson !== undefined ? JSON.stringify(ex.responseJson) : null),
      actor: ex.persona ?? null, ...(pRec?.tenantRef ? { actorTenant: pRec.tenantRef } : {}),
      ...(pRec?.privilege ? { actorRole: pRec.privilege as HostExchangeFact['actorRole'] } : {}),
      ...(caps.length > 0 ? { consumedCapabilities: caps, consumedCapabilityId: meta.consumedCapabilityId ?? meta.derivedCredentialId ?? caps[0]! } : {}),
      ...(meta.emittedCapabilities && meta.emittedCapabilities.length > 0 ? { emittedCapabilities: meta.emittedCapabilities } : {}),
      ...(meta.injectedRequestDigests && meta.injectedRequestDigests.length > 0 ? { injectedRequestDigests: meta.injectedRequestDigests } : {}),
      timestampMs: ex.timestampMs ?? (i + 1) * 10, startedAt: ex.timestampMs ?? (i + 1) * 10,
    })
  }
  return factLog
}

function receiptRowFromSingleHop(receipt: ProofReceipt, res: TerminalOracleResult): ReplayProofReceiptRow | undefined {
  if (!res.singleHop) return undefined
  const s = res.singleHop
  return {
    receipt: { vulnClass: receipt.vulnClass, target: receipt.target, exchangeIds: [...receipt.exchangeIds], oobEventIds: [...receipt.oobEventIds], browserTraceIds: [...receipt.browserTraceIds], claimedDelta: receipt.claimedDelta },
    verification: { confirmed: s.confirmed, vulnClass: s.vulnClass, rule: s.rule, reason: s.reason, observed: s.observed, expected: s.expected },
  }
}

function receiptRowFromRaceState(vulnClass: string, anchor: HostExchangeFact | undefined, origin: string, exchangeIds: readonly string[], res: TerminalOracleResult, raceActionCount: number): ReplayProofReceiptRow | undefined {
  if (!res.confirmed || !anchor) return undefined
  const observed = res.v8Decision?.subRule ? `${res.v8Decision.subRule}: ${res.reason}` : res.reason
  return {
    receipt: { vulnClass, target: { origin, method: anchor.method, pathAndQuery: anchor.pathAndQuery }, exchangeIds: [...exchangeIds], oobEventIds: [], browserTraceIds: [], claimedDelta: `Host-adjudicated ${vulnClass} conservation violation (${res.reason}) across ${raceActionCount} action exchange(s).` },
    verification: { confirmed: res.confirmed, vulnClass, rule: res.familyOrRule || 'economic_conservation', reason: res.reason, observed, expected: 'conserved balance/quantity invariant holds across concurrent or repeated state mutations' },
  }
}

function factCarriesToken(fact: HostExchangeFact, token: string): boolean {
  if (!token) return false
  if (fact.pathAndQuery.includes(token)) return true
  if (fact.rawRequestBody && fact.rawRequestBody.includes(token)) return true
  if (fact.carrierText && fact.carrierText.includes(token)) return true
  return Object.values(fact.requestHeaders).some(v => typeof v === 'string' && v.includes(token))
}

/** Single shared vuln-class-hint -> adjudicator bug-class classifier (`null` when the hint names no class). */
export function bugClassFromVulnClassHint(vulnClassHint: string | null | undefined): Exclude<AdjudicatorBugClass, 'auto'> | null {
  const hint = norm(vulnClassHint)
  if (!hint) return null
  if (SECONDARY_FK_HINT_RE.test(hint)) return 'authz_tenancy' // ahead of the `injection` substring rule (`foreign_key_injection` is a tenancy write)
  if (hint.includes('ssrf') || hint.includes('xxe') || hint.includes('oob') || hint.includes('oast')) return 'ssrf_oast'
  if (hint.includes('xss') || hint.includes('dom') || hint.includes('markup')) return 'xss_dom'
  if (hint.includes('redirect')) return 'open_redirect'
  if (hint.includes('race') || hint.includes('economic') || hint.includes('double_spend') || hint.includes('conservation')) return 'race_state'
  if (hint.includes('sqli') || hint.includes('ssti') || hint.includes('cmdi') || hint.includes('traversal') || hint.includes('lfi') || hint.includes('injection')) return 'injection_file_read'
  if (hint.includes('missing_auth') || hint.includes('unauth')) return 'authz_anon'
  const registered = resolveHypothesisClass(hint) // authoritative authz alias table (taxonomy + Lead Market + oracle ids)
  if (registered && !registered.umbrella) return registered.bugClass
  if (hint.includes('bfla') || hint.includes('rbac') || hint.includes('privilege')) return 'authz_rbac'
  if (hint.includes('tenant') || hint.includes('bola') || hint.includes('idor')) return 'authz_tenancy'
  return null
}

function inferClassFromTranscript(
  factLog: HostFactLog,
  exchanges: readonly RecordedRequestExchange[],
  personas: ReadonlyMap<string, ResolvedPersona>,
  input: AdjudicateTranscriptInput,
): AdjudicatorBugClass {
  if (input.bugClass && input.bugClass !== 'auto') return input.bugClass
  if (input.oracleHint === 'tenancy_canary') return 'authz_tenancy'
  if (input.oracleHint === 'intra_tenant_rbac_bfla') return 'authz_rbac'
  const hinted = bugClassFromVulnClassHint(input.vulnClassHint)
  if (hinted) return hinted
  if (factLog.listOobEvents().some(e => e.delivered && Boolean(e.token))) return 'ssrf_oast'
  if (factLog.listBrowserTraces().some(t => (t.sinks ?? []).length > 0)) return 'xss_dom'
  const ordered = factLog.orderedExchanges()
  const termFact = (input.terminalExchangeId ? factLog.getExchange(input.terminalExchangeId) : undefined) ?? ordered[ordered.length - 1]
  if (termFact?.raceBatchId) return 'race_state'
  if (termFact && typeof termFact.status === 'number' && termFact.status >= 300 && termFact.status < 400 && termFact.hostRedirectCanary) {
    return 'open_redirect'
  }
  const sec = selectSecondaryTenancyOracle(exchanges, personas, input.terminalExchangeId, input.hostMintLedger)
  if (sec === 'tenancy_canary') return 'authz_tenancy'
  if (sec === 'intra_tenant_rbac_bfla') return 'authz_rbac'
  if (termFact && isAnonActor(termFact.actor)) return 'authz_anon'
  return 'authz_tenancy'
}

/**
 * Pure synchronous transcript adjudicator over `HostFactLog` + `createKernel()`.
 * Zero I/O, zero worker prose trust, zero SDK claim calls required (`0` `claims_missing`).
 */
export function adjudicateTranscript(input: AdjudicateTranscriptInput): TranscriptAdjudicationOutcome {
  const kernel = input.kernel ?? createKernel()
  const hydratedFactLog = input.factLog
    ?? (input.hostTranscript ? HostFactLog.fromTranscript(input.hostTranscript, { ...(input.runId ? { runId: input.runId } : {}), ...(input.policyContext?.signingKey ? { signingKey: input.policyContext.signingKey } : {}) }) : null)
  const baseExchanges = input.recordedExchanges && input.recordedExchanges.length > 0
    ? input.recordedExchanges
    : (hydratedFactLog ? buildRecordedExchangesFromFactLog(hydratedFactLog, input.credentialProvenance, input.exchangeOrigins) : [])
  const { exchanges, personas } = enrichRecordedExchangesWithProvenance(baseExchanges, input.credentialProvenance, input.personas)
  const factLog = hydratedFactLog ?? buildFactLogFromRecordedExchanges(exchanges, personas, input.policyContext?.signingKey)
  const ordered = factLog.orderedExchanges()
  // Default terminal = the LAST host-recorded probe-arm exchange (unlabeled exchanges default to `probe`), so a
  // reproducer that closes with a trailing anon/denied control still adjudicates its real attacker probe.
  const termFact = (input.terminalExchangeId ? factLog.getExchange(input.terminalExchangeId) : undefined)
    ?? [...ordered].reverse().find(f => resolveCanonicalArm(f.sessionRole, f.arm) === 'probe')
    ?? ordered[ordered.length - 1]
  const terminalExchangeId = input.terminalExchangeId ?? termFact?.exchangeId, originOf = (f: HostExchangeFact | undefined): string => hostOriginOf(f, input.exchangeOrigins)
  const decodedTerm = termFact
    ? decodeProtocolRequest({ origin: termFact.origin, method: termFact.method, path: termFact.pathAndQuery, headers: termFact.requestHeaders, ...(termFact.rawRequestBody !== null ? { body: termFact.rawRequestBody } : {}) })
    : null
  const transport: ProtocolTransport | 'unknown' = decodedTerm?.transport ?? 'unknown'
  const operationKey = decodedTerm?.operationKey ?? null
  const policy: TerminalOraclePolicyContext = input.policyContext ?? {}

  // 0) Recall v11 explicit oracle claims (K2a / K3 / K4 / AntiAbuseParity) over the full host-signed fact log.
  if (input.v11Claim) {
    const v = evaluateV11Claim(input.v11Claim, {
      kernel, factLog, personas, hostMintLedger: input.hostMintLedger, ...(input.scopedMintLedger ? { scopedMintLedger: input.scopedMintLedger } : {}), hostRolePremises: input.hostRolePremises, vulnClassHint: input.vulnClassHint, kisSink: input.kisSink,
    })
    const missingFact = v.confirmed ? null : classifyMissingFactSlot(v.oracleId, v.rejectedBy, v.reason)
    return { ...v, transport: v.transport ?? transport, operationKey: v.operationKey ?? operationKey, missingFact,
      ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}) }
  }

  const bugClass = inferClassFromTranscript(factLog, exchanges, personas, { ...input, ...(terminalExchangeId ? { terminalExchangeId } : {}) })

  // 1) Cross-tenant / Intra-tenant RBAC across ALL 6 protocols (REST, GraphQL, tRPC, Next-Action, JSON-RPC, WS/form)
  if (bugClass === 'authz_tenancy' || bugClass === 'authz_rbac') {
    const opaqueClaim = bugClass === 'authz_rbac' ? buildOpaqueRoleRbacClaim({ factLog, ordered, termFact, operationKey, personas, ownerExchangeId: input.ownerExchangeId, hostRolePremises: input.hostRolePremises }) : null
    if (opaqueClaim) {
      const v = evaluateV11Claim(opaqueClaim, { kernel, factLog, personas, hostMintLedger: input.hostMintLedger, ...(input.scopedMintLedger ? { scopedMintLedger: input.scopedMintLedger } : {}), hostRolePremises: input.hostRolePremises, vulnClassHint: input.vulnClassHint, kisSink: input.kisSink })
      const missingFact = v.confirmed ? null : classifyMissingFactSlot(v.oracleId, v.rejectedBy, v.reason)
      return { ...v, transport: v.transport ?? transport, operationKey: v.operationKey ?? operationKey, missingFact, ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}) }
    }
    const targetOracle: LiveTenancyOracleId = bugClass === 'authz_tenancy' ? 'tenancy_canary' : 'intra_tenant_rbac_bfla'
    const out = evaluateLiveTenancyOrRbac({
      oracle: targetOracle, ...(input.mode ? { mode: input.mode } : {}), recordedExchanges: exchanges, personas,
      ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(input.ownerExchangeId ? { ownerExchangeId: input.ownerExchangeId } : {}),
      ...(input.controlExchangeId ? { controlExchangeId: input.controlExchangeId } : {}),
      ...(input.hostMintLedger ? { hostMintLedger: input.hostMintLedger } : {}), ...(input.scopedMintLedger ? { scopedMintLedger: input.scopedMintLedger } : {}), ...(input.hostRolePremises ? { hostRolePremises: input.hostRolePremises } : {}),
    })
    const tenancyMode = typeof out.evidence.mode === 'string' ? out.evidence.mode : (input.mode ?? null)
    const isWriteOrDelete = tenancyMode === 'write' || tenancyMode === 'delete' || (!tenancyMode && decodedTerm !== null && !decodedTerm.isReadOperation)
    const slot = out.confirmed ? null : classifyMissingFactSlot(out.oracleId, out.rejectedBy, out.reason, { isWriteOrDelete, mode: tenancyMode }), isSecFk = tenancyMode === 'secondary_fk_write' || SECONDARY_FK_HINT_RE.test(norm(input.vulnClassHint))
    const missingFact: MissingFactSlot | null = !out.confirmed && isSecFk && (slot === null || slot === 'victim_seed' || slot === 'victim_anchor') ? 'secondary_fk_premise' : slot // secondary-FK writes never carry a victim_seed: name the FK-ownership + attacker_mutation premise
    return {
      confirmed: out.confirmed, adjudicatorPath: out.oracleId, oracleId: out.oracleId, vulnClass: out.vulnClass, transport,
      operationKey: out.operationKey ?? operationKey, reason: out.reason, rejectedBy: out.rejectedBy, missingFact,
      ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}),
      exchangeIds: out.exchangeIds, oobEventIds: [], browserTraceIds: [], ...(out.receiptRow ? { receiptRow: out.receiptRow } : {}),
      evidence: { ...out.evidence, adjudicator: 'host_transcript_adjudicator' },
    }
  }

  // 2) SSRF / XXE / OAST — HMAC-signed HostOobCallbackFact + unique request-side carrier exchange
  if (bugClass === 'ssrf_oast') {
    const delivered = factLog.listOobEvents().filter(e => e.delivered && Boolean(e.token))
    if (delivered.length === 0) {
      return {
        confirmed: false, adjudicatorPath: 'single_hop_kernel', oracleId: 'oob', vulnClass: input.vulnClassHint ?? 'ssrf',
        transport, operationKey, reason: 'No delivered host-signed OOB callback observed in HostFactLog.',
        rejectedBy: 'oast_callback', missingFact: 'oast_callback', recoveryHint: describeMissingFactRecovery('oast_callback'),
        exchangeIds: [], oobEventIds: [], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
      }
    }
    const ev = delivered[delivered.length - 1]!
    const carrier = ordered.find(f => factCarriesToken(f, ev.token!)) ?? termFact
    if (!carrier) {
      return {
        confirmed: false, adjudicatorPath: 'single_hop_kernel', oracleId: 'oob', vulnClass: input.vulnClassHint ?? 'ssrf',
        transport, operationKey, reason: 'No request exchange carrying the delivered OOB token was recorded in HostFactLog.',
        rejectedBy: 'oast_callback', missingFact: 'oast_callback', recoveryHint: describeMissingFactRecovery('oast_callback'),
        exchangeIds: [], oobEventIds: [ev.id], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
      }
    }
    const receipt: ProofReceipt = {
      vulnClass: input.vulnClassHint?.trim() || 'ssrf',
      target: { origin: originOf(carrier), method: carrier.method, pathAndQuery: carrier.pathAndQuery },
      exchangeIds: [carrier.exchangeId],
      oobEventIds: [ev.id],
      browserTraceIds: [],
      claimedDelta: `Delivered host-signed OOB callback ${ev.id} correlated to request exchange ${carrier.exchangeId}.`,
    }
    const res = kernel.evaluateTerminalOracle(factLog, { kind: 'single_hop', receipt }, policy)
    const row = receiptRowFromSingleHop(receipt, res)
    return {
      confirmed: res.confirmed, adjudicatorPath: 'single_hop_kernel', oracleId: res.familyOrRule, vulnClass: receipt.vulnClass,
      transport, operationKey, reason: res.reason, rejectedBy: res.confirmed ? null : res.familyOrRule,
      missingFact: res.confirmed ? null : 'oast_callback',
      exchangeIds: receipt.exchangeIds, oobEventIds: receipt.oobEventIds, browserTraceIds: [],
      ...(row ? { receiptRow: row } : {}),
      evidence: { adjudicator: 'host_transcript_adjudicator', oobEventId: ev.id, carrierExchangeId: carrier.exchangeId },
    }
  }

  // 3) Stored / Reflected / DOM XSS — host-recorded BrowserTrace with executed sink/sentinel
  if (bugClass === 'xss_dom') {
    const traces = factLog.listBrowserTraces().filter(t => (t.sinks ?? []).length > 0)
    if (traces.length === 0) {
      return {
        confirmed: false, adjudicatorPath: 'single_hop_kernel', oracleId: 'browser', vulnClass: input.vulnClassHint ?? 'xss_stored',
        transport, operationKey, reason: 'No host-recorded browser trace with executed DOM sink/sentinel observed.',
        rejectedBy: 'browser_execution_witness', missingFact: 'browser_execution_witness', recoveryHint: describeMissingFactRecovery('browser_execution_witness'),
        exchangeIds: termFact ? [termFact.exchangeId] : [], oobEventIds: [], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
      }
    }
    const trace = traces[traces.length - 1]!
    const origin = originOf(termFact) || trace.origin || 'http://127.0.0.1'
    const pathAndQuery = termFact?.pathAndQuery || '/'
    const rawHint = norm(input.vulnClassHint)
    const browserVulnClass = rawHint && (rawHint.startsWith('dom_') || rawHint.startsWith('browser_') || rawHint.startsWith('postmessage')) ? rawHint : 'dom_xss'
    const receipt: ProofReceipt = {
      vulnClass: browserVulnClass,
      target: { origin, method: termFact?.method ?? 'GET', pathAndQuery },
      exchangeIds: termFact ? [termFact.exchangeId] : [],
      oobEventIds: [],
      browserTraceIds: [trace.id],
      claimedDelta: `Host browser trace ${trace.id} recorded DOM sink execution (${(trace.sinks ?? []).slice(0, 3).join(', ')}).`,
    }
    const res = kernel.evaluateTerminalOracle(factLog, { kind: 'single_hop', receipt }, policy)
    const row = receiptRowFromSingleHop(receipt, res)
    return {
      confirmed: res.confirmed, adjudicatorPath: 'single_hop_kernel', oracleId: res.familyOrRule, vulnClass: receipt.vulnClass,
      transport, operationKey, reason: res.reason, rejectedBy: res.confirmed ? null : res.familyOrRule,
      missingFact: res.confirmed ? null : 'browser_execution_witness',
      exchangeIds: receipt.exchangeIds, oobEventIds: [], browserTraceIds: [trace.id],
      ...(row ? { receiptRow: row } : {}),
      evidence: { adjudicator: 'host_transcript_adjudicator', browserTraceId: trace.id, kernelCustody: custodyLabel(dispatchNonAuthzCustody(
        browserExecCustodyRequest({ runId: input.runId ?? '', vulnClass: rawHint, targetOrigin: origin, pathAndQuery, trace }))) },
    }
  }

  // 4) Races / State Conservation — raceBatchId + bracketing readbacks -> v8_family economic_conservation
  if (bugClass === 'race_state') {
    const raceSteps = ordered.filter(f => Boolean(f.raceBatchId))
    const actions = raceSteps.length > 0 ? raceSteps : (termFact ? [termFact] : [])
    const firstSeq = actions[0]?.seq ?? 0
    const lastSeq = actions[actions.length - 1]?.seq ?? firstSeq
    const baseline = [...ordered].reverse().find(f => f.seq < firstSeq && f.method === 'GET' && typeof f.status === 'number' && f.status >= 200 && f.status < 300)
    const finalRb = ordered.find(f => f.seq > lastSeq && f.method === 'GET' && typeof f.status === 'number' && f.status >= 200 && f.status < 300)
    const rawInput: Record<string, unknown> = {
      ...(baseline ? { baselineReadbackExchangeId: baseline.exchangeId } : {}),
      ...(finalRb ? { finalReadbackExchangeId: finalRb.exchangeId } : {}),
      actionExchangeIds: actions.map(a => a.exchangeId),
    }
    const res = kernel.evaluateTerminalOracle(factLog, { kind: 'v8_family', family: 'economic_conservation', rawInput }, policy)
    const missingFact = res.confirmed ? null : 'economic_conservation_readback'
    const vulnClass = input.vulnClassHint?.trim() || 'economic_conservation'
    const exchangeIds = [...new Set([baseline?.exchangeId, ...actions.map(a => a.exchangeId), finalRb?.exchangeId].filter((x): x is string => Boolean(x)))]
    const anchor = actions[actions.length - 1] ?? finalRb ?? baseline ?? termFact
    const row = receiptRowFromRaceState(vulnClass, anchor, originOf(anchor) || originOf(finalRb) || originOf(baseline) || originOf(termFact), exchangeIds, res, actions.length)
    return {
      confirmed: res.confirmed, adjudicatorPath: 'v8_family_kernel', oracleId: 'economic_conservation',
      vulnClass, transport, operationKey,
      reason: res.reason, rejectedBy: res.confirmed ? null : 'economic_conservation', missingFact,
      ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}),
      exchangeIds, oobEventIds: [], browserTraceIds: [],
      ...(row ? { receiptRow: row } : {}),
      evidence: { adjudicator: 'host_transcript_adjudicator', raceActionCount: actions.length },
    }
  }

  // 5) Open Redirect (3xx), Authz-Anon / Denial-Differential, & Injection / File-Read -> single_hop kernel ProofReceipt
  if (!termFact) {
    return {
      confirmed: false, adjudicatorPath: 'none', oracleId: 'none', vulnClass: input.vulnClassHint ?? 'broken_access_control',
      transport, operationKey, reason: 'No host exchanges recorded in HostFactLog.',
      rejectedBy: 'no_recorded_exchanges', missingFact: null,
      exchangeIds: [], oobEventIds: [], browserTraceIds: [], evidence: { adjudicator: 'host_transcript_adjudicator' },
    }
  }
  const explicitCtrl = input.controlExchangeId ? factLog.getExchange(input.controlExchangeId) : undefined
  const inferredCtrl = explicitCtrl
    ?? ordered.find(f => f.exchangeId !== termFact.exchangeId && f.arm === 'control' && norm(f.origin) === norm(termFact.origin))
    ?? ordered.find(f => f.exchangeId !== termFact.exchangeId && norm(f.origin) === norm(termFact.origin) && f.method === termFact.method)
  const citedIds = inferredCtrl ? [inferredCtrl.exchangeId, termFact.exchangeId] : [termFact.exchangeId]
  const armOverrides = new Map<string, ImpactStep['arm']>([[termFact.exchangeId, 'probe']])
  if (inferredCtrl) armOverrides.set(inferredCtrl.exchangeId, 'control')

  const vulnClass = input.vulnClassHint?.trim()
    || (bugClass === 'open_redirect' ? 'open_redirect' : bugClass === 'authz_anon' ? 'missing_authentication' : 'sqli')
  const receipt: ProofReceipt = {
    vulnClass,
    target: { origin: originOf(termFact), method: termFact.method, pathAndQuery: termFact.pathAndQuery },
    exchangeIds: citedIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `Host-adjudicated ${vulnClass} differential on ${termFact.method} ${termFact.pathAndQuery} (status ${termFact.status ?? 'null'}).`,
    ...(bugClass === 'authz_anon' ? { expectControlDenied: true } : {}),
  }
  const res = kernel.evaluateTerminalOracle(factLog, { kind: 'single_hop', receipt, armOverrides }, policy)
  const row = receiptRowFromSingleHop(receipt, res)
  const missingFact = res.confirmed ? null : classifyMissingFactSlot(res.familyOrRule, res.singleHop?.failureCode ?? res.familyOrRule, res.reason)
  return {
    confirmed: res.confirmed, adjudicatorPath: 'single_hop_kernel', oracleId: res.familyOrRule, vulnClass,
    transport, operationKey, reason: res.reason, rejectedBy: res.confirmed ? null : (res.singleHop?.failureCode ?? res.familyOrRule),
    missingFact, ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}),
    exchangeIds: citedIds, oobEventIds: [], browserTraceIds: [],
    ...(row ? { receiptRow: row } : {}),
    evidence: { adjudicator: 'host_transcript_adjudicator', status: termFact.status ?? 0 },
  }
}

export interface AdjudicateWithChoreographyInput extends AdjudicateTranscriptInput {
  readonly sendAsPersona?: ChoreographSendAsPersona; readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]; readonly victimSeedCandidates?: readonly ExperimentArm[]
  readonly maxChoreographExchanges?: number
}

/** Adjudicate a host transcript and auto-choreograph missing differential controls once on typed rejects. */
export async function adjudicateTranscriptWithChoreography(input: AdjudicateWithChoreographyInput): Promise<TranscriptAdjudicationOutcome> {
  const hydratedFactLog = input.factLog
    ?? (input.hostTranscript
      ? HostFactLog.fromTranscript(input.hostTranscript, { ...(input.runId ? { runId: input.runId } : {}), ...(input.policyContext?.signingKey ? { signingKey: input.policyContext.signingKey } : {}) })
      : null)
  const baseExchanges = input.recordedExchanges && input.recordedExchanges.length > 0
    ? input.recordedExchanges
    : (hydratedFactLog ? buildRecordedExchangesFromFactLog(hydratedFactLog, input.credentialProvenance, input.exchangeOrigins) : [])
  const { exchanges, personas } = enrichRecordedExchangesWithProvenance(baseExchanges, input.credentialProvenance, input.personas)
  const factLog = hydratedFactLog ?? buildFactLogFromRecordedExchanges(exchanges, personas, input.policyContext?.signingKey)
  return runChoreographedAdjudication({
    baseInput: { ...input, factLog, recordedExchanges: undefined, personas }, factLog, personas, adjudicate: adjudicateTranscript,
    sendAsPersona: input.sendAsPersona, privilegedWitnessCandidates: input.privilegedWitnessCandidates,
    baselineCollectionCandidates: input.baselineCollectionCandidates, victimSeedCandidates: input.victimSeedCandidates,
    maxChoreographExchanges: input.maxChoreographExchanges,
  })
}

/**
 * Execute a declarative `ExperimentPlan` through the brokered transport (shared by `--no-llm` and
 * agentic), replay cleanly `2×` on first-pass confirmation, and return the kernel-adjudicated verdict.
 */
export async function executeExperimentPlan(params: {
  readonly plan: ExperimentPlan; readonly transport: ExperimentBrokerTransport; readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly credentialProvenance?: CredentialProvenanceStore | null; readonly policyContext?: TerminalOraclePolicyContext
  readonly kernel?: BoundKernel; readonly autoChoreograph?: boolean; readonly kisSink?: V11KisSink
  readonly privilegedWitnessCandidates?: readonly ExperimentArm[]; readonly baselineCollectionCandidates?: readonly ExperimentArm[]
  readonly victimSeedCandidates?: readonly ExperimentArm[]; readonly compiledHypothesis?: Omit<ExecuteProofPlanParams, 'personas' | 'kernel' | 'kisSink'>
}): Promise<TranscriptAdjudicationOutcome> {
  if (params.compiledHypothesis) {
    const ch = params.compiledHypothesis, compiled = await executeProofPlan({ ...ch, plan: ch.plan ?? compileProofPlan(ch.spec, ch.options), personas: params.personas, ...(params.kernel ? { kernel: params.kernel } : {}), ...(params.kisSink ? { kisSink: params.kisSink } : {}) })
    const missingFact = compiled.confirmed ? null : classifyMissingFactSlot(compiled.oracleId, compiled.rejectedBy, compiled.reason)
    const path = compiled.oracleId === 'tenancy_canary' || compiled.oracleId === 'intra_tenant_rbac_bfla' || compiled.oracleId === 'field_scope_rls' || compiled.oracleId === 'identity_binding' || compiled.oracleId === 'anti_abuse_parity' || compiled.oracleId === 'flow_canary' ? compiled.oracleId : 'none'
    return { confirmed: compiled.confirmed, adjudicatorPath: path, oracleId: compiled.oracleId, vulnClass: compiled.vulnClass, transport: decodeProtocolRequest({ origin: ch.spec.target.origin, method: ch.spec.target.method, path: ch.spec.target.path }).transport, operationKey: compiled.operationKey, reason: compiled.reason, rejectedBy: compiled.rejectedBy, missingFact, ...(missingFact ? { recoveryHint: describeMissingFactRecovery(missingFact) } : {}), exchangeIds: compiled.exchangeIds, oobEventIds: [], browserTraceIds: [], ...(compiled.receiptRow ? { receiptRow: compiled.receiptRow } : {}), evidence: compiled.evidence, replayVerifiedCount: compiled.replayVerifiedCount }
  }
  const { transport, personas } = params
  const replayCount = Math.max(1, Math.min(3, Math.floor(params.plan.replayCount ?? 2)))
  const enableChoreo = params.autoChoreograph ?? params.plan.autoChoreograph ?? true
  // Each pass mints + proves its OWN fresh canary on its OWN created object in its OWN fresh fact log (never a pass-1 anchor).
  const createdObjects = new ReplayCreatedObjectBinder()
  const runOnce = async (passIndex: number): Promise<TranscriptAdjudicationOutcome> => {
    const plan = planForReplayPass({
      ...params.plan, ...(params.privilegedWitnessCandidates ? { privilegedWitnessCandidates: params.privilegedWitnessCandidates } : {}),
      ...(params.baselineCollectionCandidates ? { baselineCollectionCandidates: params.baselineCollectionCandidates } : {}),
      ...(params.victimSeedCandidates ? { victimSeedCandidates: params.victimSeedCandidates } : {}),
    }, passIndex, personas).plan
    const witnessCandidates = plan.privilegedWitnessCandidates, baselineCandidates = plan.baselineCollectionCandidates, victimSeedCandidates = plan.victimSeedCandidates
    const factLog = new HostFactLog(params.policyContext?.signingKey ? { signingKey: params.policyContext.signingKey } : {})
    let terminalExchangeId: string | undefined, ownerExchangeId: string | undefined, controlExchangeId: string | undefined, seedExchangeId: string | undefined
    const binder = createdObjects.forPass(passIndex, (plan.hostMintLedger ?? []).map(m => m.canary))
    for (const plannedArm of plan.arms) {
      const arm = binder.shape(plannedArm)
      const resolvedProv = arm.derivedCredentialId ? params.credentialProvenance?.resolveLineage(arm.derivedCredentialId) : null
      const effectivePersona = arm.principalId ?? resolvedProv?.rootPersona ?? null
      const actorFacts = experimentActorFacts(isAnonActor(effectivePersona) ? null : effectivePersona, personas)
      const factArm: ImpactStep['arm'] = arm.role === 'anon_control' || arm.role === 'denied_control' || arm.role === 'privileged_control' || arm.role === 'before_readback' || arm.role === 'after_readback'
        ? 'control' : arm.role === 'victim_setup' ? 'setup' : 'probe'
      const pathAndQuery = mergePathAndQuery(arm.path, arm.query)

      if (arm.role === 'race_burst' && transport.sendRace) {
        const batchId = `race_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`
        for (const r of await transport.sendRace(arm)) {
          factLog.recordExchange({
            exchangeId: r.exchangeId, origin: arm.origin, method: arm.method, pathAndQuery, status: r.status,
            requestHeaders: arm.headers ?? {}, rawRequestBody: arm.body ?? null, responseHeaders: r.headers ?? {},
            rawResponseBody: r.body ?? (r.json !== undefined ? JSON.stringify(r.json) : null),
            ...actorFacts, arm: 'probe', raceBatchId: batchId,
          })
          terminalExchangeId = r.exchangeId
        }
        continue
      }

      const res = await transport.sendHttp(arm), rawResponseBody = res.body ?? (res.json !== undefined ? JSON.stringify(res.json) : null)
      binder.observe(arm, rawResponseBody)
      factLog.recordExchange({
        exchangeId: res.exchangeId, origin: arm.origin, method: arm.method, pathAndQuery, status: res.status,
        requestHeaders: arm.headers ?? {}, rawRequestBody: arm.body ?? null, responseHeaders: res.headers ?? {}, rawResponseBody,
        ...actorFacts, arm: factArm,
        ...(arm.derivedCredentialId ? { consumedCapabilities: [arm.derivedCredentialId] } : {}),
      })
      if (arm.role === 'probe' || arm.role === 'oast_inject') terminalExchangeId = res.exchangeId
      if (arm.role === 'victim_setup' || arm.role === 'privileged_control') { ownerExchangeId = res.exchangeId; if (arm.role === 'victim_setup') seedExchangeId ??= res.exchangeId }
      if (arm.role === 'anon_control' || arm.role === 'denied_control') controlExchangeId = res.exchangeId
    }

    const adjudicateInput: AdjudicateTranscriptInput = {
      bugClass: plan.bugClass, ...(plan.mode ? { mode: plan.mode } : {}), ...(plan.vulnClassHint ? { vulnClassHint: plan.vulnClassHint } : {}),
      factLog, personas, ...(terminalExchangeId ? { terminalExchangeId } : {}), ...(ownerExchangeId ? { ownerExchangeId } : {}),
      ...(controlExchangeId ? { controlExchangeId } : {}), ...(plan.hostMintLedger ? { hostMintLedger: plan.hostMintLedger } : {}),
      ...(plan.hostRolePremises ? { hostRolePremises: plan.hostRolePremises } : {}), credentialProvenance: params.credentialProvenance ?? null,
      ...(params.policyContext ? { policyContext: params.policyContext } : {}), ...(params.kernel ? { kernel: params.kernel } : {}), ...(params.kisSink ? { kisSink: params.kisSink } : {}), ...(plan.flowCanary ? { v11Claim: { oracle: 'flow_canary', canary: plan.flowCanary, seedExchangeId: seedExchangeId ?? '', probeExchangeId: terminalExchangeId ?? '', anonControlExchangeId: controlExchangeId ?? '' } } : {}),
    }
    if (!enableChoreo) return adjudicateTranscript(adjudicateInput)
    return adjudicateTranscriptWithChoreography({
      ...adjudicateInput,
      sendAsPersona: (persona, req) => transport.sendHttp({
        role: req.role, origin: req.origin, method: req.method, path: req.path, ...(req.query ? { query: req.query } : {}),
        ...(req.headers ? { headers: req.headers } : {}), ...(req.body !== undefined ? { body: req.body } : {}), principalId: persona,
      }),
      ...(witnessCandidates ? { privilegedWitnessCandidates: witnessCandidates } : {}),
      ...(baselineCandidates ? { baselineCollectionCandidates: baselineCandidates } : {}),
      ...(victimSeedCandidates ? { victimSeedCandidates } : {}),
    })
  }

  // The receipt stays anchored on pass 1 (the plan's own run-ledger mint); later passes only add independent replays.
  const first = await runOnce(0)
  if (!first.confirmed) return { ...first, replayVerifiedCount: 0 }
  for (let pass = 2; pass <= replayCount; pass += 1) {
    const replayOutcome = await runOnce(pass - 1)
    if (!replayOutcome.confirmed) {
      return { ...replayOutcome, confirmed: false, reason: `Clean replay pass ${pass}/${replayCount} did not reproduce (${replayOutcome.reason}).`, replayVerifiedCount: pass - 1 }
    }
  }
  return { ...first, replayVerifiedCount: replayCount }
}

/** True when an exchange represents a semantically usable terminal for direct adjudication (supports 2xx, 3xx, and denial-differential terminals). */
export function isAdjudicableTerminalStatus(input: {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
  readonly allowDenialDifferential?: boolean
}): boolean {
  if (input.status >= 300 && input.status < 400) return true
  if (input.status >= 200 && input.status < 300) {
    if (input.responseBody === undefined && input.responseJson === undefined) return true
    const req = decodeProtocolRequest({ method: input.method, path: input.path, ...(input.headers ? { headers: input.headers } : {}), ...(input.body !== undefined ? { body: input.body } : {}) })
    const res = decodeProtocolResponse(req, { status: input.status, ...(input.responseHeaders ? { headers: input.responseHeaders } : {}), ...(input.responseBody !== undefined ? { body: input.responseBody } : {}), ...(input.responseJson !== undefined ? { json: input.responseJson } : {}) })
    return res.outcome !== 'denied' || input.allowDenialDifferential === true
  }
  return input.allowDenialDifferential === true && (input.status === 401 || input.status === 403 || input.status === 404)
}
