/**
 * Floor recipes — the legacy spec-kind -> wired recipe mapping (`wiredRecipeForSpecKind`). Split out of
 * `floor-recipes.ts` and re-exported by the facade.
 */
import type { Cut3FloorRecipeId, FloorRecipeId } from './floor-recipes-types.ts'

// ---------------------------------------------------------------------------
// Legacy spec-kind -> recipe mapping (Cut 3 migration table)
// ---------------------------------------------------------------------------

export interface SpecKindRecipeMapping {
  /** Outer/inner spec kind the legacy synthesizer emits. */
  specKind: string
  /** Legacy `vulnClass` values this row applies to (empty = the kind itself is the key). */
  vulnClasses: readonly string[]
  /** Replacement recipe, or null when the receipt model cannot express the evidence yet. */
  recipe: FloorRecipeId | Cut3FloorRecipeId | null
  note: string
}

/**
 * The rows that are **wired**: `deterministic-engine.ts` runs the recipe instead of evaluating a
 * `DeclarativeReplaySpec`, and `verifyReplaySpec()` hard-refuses the kind/class combination.
 *
 * A row graduates here only after the recipe reproduces the legacy confirmation set on the dev
 * floor; shapes a recipe cannot express are named plan skips (fail-closed), never a silent legacy
 * fallback.
 */
const WIRED_SPECKIND_RECIPES: readonly SpecKindRecipeMapping[] = [
  {
    specKind: 'race_burst',
    vulnClasses: ['race_double_spend'],
    recipe: 'conserved_balance',
    note:
      'Cut 3d: the conserved-balance recipe reads the value before and after a ' +
      'synchronized burst, requires the serial control to debit every acknowledgement, ' +
      'and confirms only an under-debit / oversell / cap overshoot. The legacy race VM ' +
      'branch is retired.',
  },
  {
    specKind: 'sql_time_diff',
    vulnClasses: ['sqli'],
    recipe: 'boolean_or_timing',
    note:
      'Time-based blind SQLi: the engine schedules this probe only after a ' +
      'response-identical boolean arm, and the recipe carries the delay payload. ' +
      'Confirmation is the `timing` receipt rule (vulnClass blind_sqli, >3x ' +
      'separation), never a status.',
  },
  {
    specKind: 'sql_boolean_diff',
    vulnClasses: ['sqli'],
    recipe: 'boolean_or_timing',
    note:
      'Product floor: paired true/false predicate rounds confirmed by the boolean ' +
      'receipt rule. The legacy verifier branch is retained only for the capability ' +
      'harness (scripts/) and patch retest; the live probe deliberately never emits a ' +
      'status-only signal, so the status_differential receipt rule is available for ' +
      'callers that do (xben harness migration), not selected by the floor.',
  },
  {
    specKind: 'browser_chain',
    vulnClasses: ['xss', 'xss_reflected', 'xss_stored', 'dom_xss'],
    recipe: 'browser_sink',
    note:
      'Cut 3d: navigate/fill/click DOM-sink proofs run the browser_sink recipe, which ' +
      'requires a host-recorded trace with the verifier canary in an executable sink. ' +
      'Protocol proofs (postMessage origin check, credentialed cross-origin fetch, ' +
      'built-in DOM/storage assertions) keep the framework verifier branch and are ' +
      'deliberately not wired here.',
  },
  {
    specKind: 'http_chain',
    vulnClasses: [
      'bola',
      'idor',
      'bfla',
      'authorization',
      'cross_tenant_read',
      'cross_tenant_write',
    ],
    recipe: 'access_boundary',
    note:
      'Reads: entitled read + probe read + authenticated denial control (same-route ' +
      'peer, or the bogus-id variant when the route only denies nonexistent ids). ' +
      'Mutations: baseline write/reset + pre-mutation readback + probe mutation + ' +
      'separate post-read, confirmed by the shared authorization oracle (persisted ' +
      'delta / cross-tenant entitlement).',
  },
  // Track D Cut 1: graduated from the legacy verifier; confirmed by receipt + Tier-1 primitive.
  {
    specKind: 'http_chain',
    vulnClasses: [
      'mass_assignment',
      'workflow_bypass',
      'business_logic',
      'price_tampering',
      'csrf',
    ],
    recipe: 'persisted_mutation',
    note:
      'Tier-1 state_delta_and_conservation: signed baseline/final readbacks bracket the ' +
      'probe write, and a probe-only body value must be newly persisted (control-write ' +
      'values may not leak).',
  },
  {
    specKind: 'http_chain',
    vulnClasses: ['info_disclosure', 'secret_disclosure', 'disclosure'],
    recipe: 'disclosure',
    note:
      'Tier-1 access_differential: an authenticated same-route peer is denied while the ' +
      'probe is served a substantive, unmasked, non-own-tenant payload.',
  },
  {
    specKind: 'http_chain',
    vulnClasses: ['xxe', 'ssrf', 'webhook_forgery'],
    recipe: 'oob_callback',
    note:
      'Tier-1 oob_and_execution_witness: the host canary relay observes the probe ' +
      'canary on an independent channel; the benign control canary must stay silent.',
  },
  {
    specKind: 'http_chain',
    vulnClasses: ['sqli', 'injection'],
    recipe: 'injection_fingerprint',
    note:
      'Track D Cut 2: structural engine/parser error differentials (quote-terminated ' +
      'arm vs benign control) run the typed injection_fingerprint recipe; the benign ' +
      'control must not produce the same fingerprint. Confirmation owns a ProofReceipt, ' +
      'never a jq error chain.',
  },
]

/**
 * Resolve the **wired** recipe for a legacy spec kind/class pair. This is the function the verifier
 * uses for its no-fallback assertion, so a wired pair can never silently reach the legacy path.
 */
export function wiredRecipeForSpecKind(
  specKind: string,
  vulnClass?: string | null,
): FloorRecipeId | Cut3FloorRecipeId | null {
  for (const row of WIRED_SPECKIND_RECIPES) {
    if (row.specKind !== specKind) continue
    if (row.vulnClasses.length === 0 || (vulnClass && row.vulnClasses.includes(vulnClass)))
      return row.recipe
  }
  return null
}
