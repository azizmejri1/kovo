/**
 * C19 W0: closed, fail-closed reject lattice. Maps every confirmation-kernel reject code (and the host glue / safety
 * stage codes) to exactly ONE `LeadRejectClass`. Unknown codes ALWAYS fall to `'refuted'`, so a new kernel code can
 * never silently become a lead. Pure, synchronous, no I/O.
 *
 * Classes:
 *   - `refuted`               kernel saw contradicting evidence / safe behaviour (data table `refuted-reject-codes.ts`)
 *   - `integrity`             evidence integrity / provenance / malformed input failed (never a lead)
 *   - `glue`                  host glue / preflight stage, not a kernel verdict (never a lead)
 *   - `flash_suppliable`      the host can rebind or supply the missing control itself (retry, not a lead)
 *   - `premise_gap`           only the verified role premise was missing (counterfactual + witness may admit)
 *   - `unseedable_custody`    victim custody could not be seeded host-side (custody witness may admit)
 *   - `safety_blocked_destructive` host safety gate held the probe (live sibling witness may admit)
 *   - `taxonomy_unclassified` no oracle covers the attempt's class (witness may admit)
 */
import type { LeadRejectClass } from '../../../lead.ts'
import { REFUTED_KERNEL_REJECT_CODES } from './refuted-reject-codes.ts'

type C = LeadRejectClass
const P: C = 'premise_gap'
const U: C = 'unseedable_custody'
const T: C = 'taxonomy_unclassified'
const F: C = 'flash_suppliable'
const I: C = 'integrity'
const G: C = 'glue'
const S: C = 'safety_blocked_destructive'

/** Non-refuted kernel reject codes (oracle literals) -> class. */
const KERNEL_CODE_CLASS: Readonly<Record<string, C>> = Object.freeze({
  missing_role_restriction_premise: P,
  unverified_role_restriction_premise: P,
  premise_operation_mismatch: P,
  cross_tenant_denial_not_role_premise: P,
  // A malformed role-premise CITATION (bad whitebox guard / schema annotation / effect field, unknown kind) says nothing
  // about the security claim: it is the same gap as a missing premise and must never poison a pending premise_gap key.
  invalid_whitebox_guard_premise: P,
  invalid_schema_role_premise: P,
  invalid_role_defining_mutation_premise: P,
  invalid_dynamic_sibling_scope: P,
  invalid_causal_escalation_mode: P,
  unknown_premise_kind: P,
  canary_unminted: U,
  unminted_or_untrusted_canary: U,
  canary_mint_unbound: U,
  canary_tenant_unbound: U,
  canary_not_victim_attributed: U,
  victim_object_binding_missing: U,
  victim_anchor_unverified: U,
  oob_unsupported_class: T,
  xss_unsupported_class: T,
  timing_dose_mechanism_unknown: T,
  unknown_tamper_kind: T,
  tenant_missing: F,
  invalid_tenant_attribution: F,
  invalid_actor_attribution: F,
  missing_target_tenant_binding: F,
  seed_principal_mismatch: F,
  anon_target_mismatch: F,
  victim_setup_exchange_id_mismatch: F,
  victim_mint_unbound: F,
  victim_mint_exchange_missing: F,
  missing_victim_setup_exchange: F,
  seq_order: F,
  seed_lacks_canary: F,
  missing_privileged_control: F,
  invalid_privileged_control: F,
  privileged_control_not_before_readback: F,
  // C26-W2: a malformed disposable-twin DELETE control is host-resuppliable (re-mint a distinct same-template twin).
  disposable_twin_operation_mismatch: F,
  disposable_twin_entity_collision: F,
  disposable_twin_unattested: F,
  missing_anon_denied_control: F,
  missing_same_object_anon_control: F,
  missing_same_operation_anon_control: F,
  missing_same_operation_denied_control: F,
  missing_attacker_baseline_control: F,
  missing_before_readback: F,
  missing_publicness_control: F,
  missing_valid_control: F,
  missing_post_spoof_control: F,
  oob_missing_inert_control: F,
  xss_missing_clean_twin: F,
  missing_capability_unlock_pair: F,
  missing_state_readback: F,
  pre_binding_control_missing: F,
  missing_spoof_followup: F,
  missing_persona: F,
  // C21 R3-05: an unbound shared-resource readback / absent victim-context anon replay is suppliable evidence.
  tenant_resource_readback_unbound: F,
  tenant_context_anon_not_denied: F,
  // C20 W0: scheduling artifacts (a concurrent worker tainted the anon window / the anon control was inconclusive) are
  // retryable once with a fresh canary; they never prove the target safe, so they must not poison the lead escrow.
  anon_window_tainted: F,
  anon_control_inconclusive: F,
  // C23 W0 conservation / temporal-revocation oracles: a missing twin / control, or a scheduling artifact (non-concurrent
  // burst, interleaved windows, unexcluded intervening writes), is retryable host-suppliable evidence, never a refutation.
  intervening_mutations_not_excluded: F,
  missing_serial_twin: F,
  missing_concurrent_burst: F,
  burst_not_concurrent: F,
  twin_windows_interleave: F,
  anon_control_invalid: F,
  downgraded_role_control_invalid: F,
  // BH6-C23: a caller-labelled logout / token revocation without a host revocation witness or witnessed effect is suppliable.
  revocation_effect_unwitnessed: F,
  // Host RBAC pre-reject: only marker-differing non-REST privileged controls exist (a byte-identical, marker-free control is suppliable).
  priv_control_marker_conflict: F,
  // C32-W0-K1 dynamic RBAC premises: missing/mis-ordered denial or post-denial alive witness is host-resuppliable.
  denial_witness_not_before_probe: F,
  denial_witness_session_unproven: F,
  sibling_witness_not_found: F,
  // C32-W1-K2 Tier 3 causal escalation: an unresolvable causal arm id is host-resuppliable.
  causal_witness_not_found: F,
  graph_integrity: I,
  transcript_integrity_failed: I,
  missing_host_transcript: I,
  missing_transcript: I,
  missing_exchange_sequence: I,
  unverified_exchange: I,
  duplicate_exchange: I,
  duplicate_exchange_id: I,
  input_malformed: I,
  malformed_input: I,
  malformed_exchange: I,
  invalid_input: I,
  invalid_sequence: I,
  exchange_missing: I,
  input_over_cap: I,
  malformed_request_carrier: I,
  unknown: I,
  oob_bad_signature: I,
  oob_hmac_unverified: I,
  oob_replayed: I,
  oob_run_mismatch: I,
  oob_token_minted_after_send: I,
  oob_malformed: I,
  oob_malformed_input: I,
  oob_readback_unattested: I,
  oob_imds_unattested: I,
  xss_malformed_input: I,
  xss_nonce_mismatch: I,
  xss_nonce_run_mismatch: I,
  timing_dose_malformed_input: I,
  timing_dose_sample_cap_exceeded: I,
  sca_malformed_input: I,
  signed_url_policy_malformed_input: I,
  xff_malformed_input: I,
  canary_provenance_tainted: I,
  canary_custody_taint: I,
  mutation_canary_provenance_tainted: I,
  readback_marker_provenance_tainted: I,
  causal_canary_provenance_tainted: I,
  minted_credential_provenance_unbound: I,
  lattice_input_oversized: I,
  anon_wire_provenance_missing: I,
  credential_provenance_missing: I,
  // C23 W0: malformed / mis-shaped conservation or temporal-revocation evidence (never a lead).
  missing_input: I,
  invalid_leaf_path: I,
  twin_size_out_of_bounds: I,
  read_surface_mismatch: I,
  twin_workload_mismatch: I,
  mutation_is_read_surface: I,
  unknown_temporal_revocation_mode: I,
  unknown_revocation_kind: I,
  non_monotonic_revocation_sequence: I,
  // BH6-C23: cross-persona conservation reads / a revocation event not bound to the replayed principal are mis-bound evidence.
  read_binding_mismatch: I,
  revocation_event_not_bound_to_principal: I,
  // C27-W1-K3 auth state machine: a malformed / unattested custody claim is integrity; a mis-ordered, unpaired or
  // window-tainted choreography is host-resuppliable (the host re-runs B < N < T < R under one attacker arm).
  principal_missing: I,
  flawed_parameter_missing: I,
  custody_step_missing: I,
  custody_step_aliased: I,
  mode_invalid: I,
  readback_truncated: I,
  readback_not_read: I,
  transition_missing_flawed_parameter: I,
  credential_swap_unattested: I,
  credential_cross_actor: I,
  bogus_control_not_host_minted: I,
  custody_out_of_order: F,
  concurrent_not_sequential: F,
  redeem_replay_shape_mismatch: F,
  control_after_readback: F,
  readback_shape_mismatch: F,
  control_not_paired: F,
  control_carries_flawed_parameter: F,
  foreign_activity_in_window: F,
  confounding_transition_in_window: F,
  // C27-W1-K2 file boundary: an unattested / weak / mislocated sentinel, unsealed snapshot or exchange, or an unrecorded
  // plane is integrity; arm-shape, chronology and dirty-sentinel-dir defects are host-resuppliable controls.
  unknown_mode: I,
  sentinel_unattested: I,
  sentinel_kind_mismatch: I,
  sentinel_short_or_malformed: I,
  sentinel_predictable: I,
  sentinel_location_invalid: I,
  sentinel_inside_web_root: I,
  snapshot_unattested: I,
  snapshot_run_mismatch: I,
  snapshot_dir_mismatch: I,
  exchange_unattested: I,
  sentinel_echoed_in_request: I,
  response_unrecorded: I,
  request_unrecorded: I,
  arm_method_mismatch: F,
  control_surface_mismatch: F,
  arm_principal_mismatch: F,
  chronology_mismatch: F,
  baseline_not_2xx: F,
  variant_identical_to_control: F,
  sentinel_dir_not_empty: F,
  nonce_in_control_request: F,
})

/**
 * Host (non-kernel) stage codes -> class. The glue entries mirror the engine verify-reject glue set (parity-pinned in
 * the lattice test against `isGlueOrPreflightVerifyReject`); any `preflight_*` code is glue as well.
 */
const HOST_CODE_CLASS: Readonly<Record<string, C>> = Object.freeze({
  glue_preflight: G,
  host_preflight: G,
  option7_preflight: G,
  trace_compiler: G,
  script_runtime: G,
  trace_compile_failed: G,
  script_execution_error: G,
  verify_backend_unavailable: G,
  exchange_capture_missing: G,
  exchange_match_missing: G,
  claims_missing: G,
  selector_undecodable: G,
  v9_kernel_compile_failed: G,
  v9_kernel_script_error: G,
  v9_no_verify_backend: G,
  v9_no_recorded_exchanges: G,
  v9_no_matched_host_exchanges: G,
  singleton_destructive_unprovable: S,
  body_destructive_mutation: S,
  destructive_payload: S,
  // C20 W0: transient throttling is a host scheduling artifact, not a kernel refutation (never poisons escrow).
  throttled_429: G,
  throttled_503: G,
  tier3_approval_required: S,
  tier3_redirect_approval_required: S,
  // The static policy model extracted the probed operation with NO restricting guard: a role premise cannot apply (final).
  premise_not_applicable: 'refuted',
})

/** Missing-premise codes a structural `op_unguarded` coverage settles as final `premise_not_applicable`. */
const MISSING_PREMISE_CODES: ReadonlySet<string> = new Set([
  'missing_role_restriction_premise',
  'unverified_role_restriction_premise',
])

/** Final RBAC reject code: a missing role premise on a policy-extracted operation that carries no restricting guard
 * (`op_unguarded`) is `premise_not_applicable`; guarded / unbound operations keep their `premise_gap` code. */
export function finalRbacPremiseRejectCode(
  code: string,
  premiseCoverage: string | null | undefined,
): string {
  return premiseCoverage === 'op_unguarded' && MISSING_PREMISE_CODES.has(code.trim().toLowerCase())
    ? 'premise_not_applicable'
    : code
}

/** Shared-object reject that is `refuted` unless paired with a same-object host `anon -> 401/403` witness. */
const VICTIM_ANCHOR_PUBLIC_OR_SHARED = 'victim_anchor_public_or_shared'

export interface RejectCodeWitnessContext {
  /** Host recorded an anonymous 401/403 on the exact same operation/object as the probe. */
  readonly anonDeniedOnSameObject?: boolean
}

const own = (table: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(table, key)

/** True when the code is explicitly classified (kernel table, refuted table, or host table); used by totality checks. */
export function isClassifiedRejectCode(code: string): boolean {
  const c = code.trim().toLowerCase()
  return own(KERNEL_CODE_CLASS, c) || own(REFUTED_KERNEL_REJECT_CODES, c) || own(HOST_CODE_CLASS, c)
}

/** Total, closed, fail-closed classification. Unknown / empty codes ALWAYS return `'refuted'`. */
export function classifyKernelRejectCode(
  code: string,
  witness: RejectCodeWitnessContext = {},
): LeadRejectClass {
  if (typeof code !== 'string') return 'refuted'
  const c = code.trim().toLowerCase()
  if (!c) return 'refuted'
  if (c === VICTIM_ANCHOR_PUBLIC_OR_SHARED) {
    return witness.anonDeniedOnSameObject === true ? 'unseedable_custody' : 'refuted'
  }
  if (own(KERNEL_CODE_CLASS, c)) return KERNEL_CODE_CLASS[c]!
  if (own(HOST_CODE_CLASS, c)) return HOST_CODE_CLASS[c]!
  if (c.startsWith('preflight_')) return 'glue'
  return 'refuted'
}

/** Classes that can never become a lead regardless of witnesses. */
export function isHardDropRejectClass(cls: LeadRejectClass): boolean {
  return cls === 'refuted' || cls === 'integrity' || cls === 'glue' || cls === 'flash_suppliable'
}
