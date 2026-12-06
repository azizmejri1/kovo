/**
 * C19 W0: canonical verification-lead types (layer `shared`, zero Node builtins).
 * A `VerificationLead` is a host-witnessed, kernel-REJECTED attempt an operator may re-verify. It is NOT a finding: no
 * severity / replay spec / verification tier, and its brand makes it unassignable to `Finding`. Admitted only
 * post-settlement by `src/server/verify/leads/lead-admission.ts`.
 */
declare const leadBrand: unique symbol

/** Reject classes that may become a lead when an independent host witness holds. */
export type LeadAdmitClass =
  | 'premise_gap'
  | 'unseedable_custody'
  | 'safety_blocked_destructive'
  | 'taxonomy_unclassified'
/** Closed classification of every kernel / host reject code (unknown codes fail closed to `refuted`). */
export type LeadRejectClass = 'refuted' | 'integrity' | 'glue' | 'flash_suppliable' | LeadAdmitClass
/** Independent host witnesses (P* = premise gap, W* = custody / safety-blocked / CWE-306 unauthenticated exposure). */
export type LeadWitnessKind =
  | 'P1_lower_role_denied'
  | 'P2_higher_principal_mutation'
  | 'P3_static_guard_asymmetry'
  | 'W1_cross_tenant_custody'
  | 'W3_safety_blocked_sibling'
  | 'W4_unauthenticated_exposure'
export type OperatorLeadDisposition = 'open' | 'dismissed' | 'reverify_requested'

/** One host-recorded exchange (never a model-authored claim). `operationKey` is the host-derived operation identity. */
export interface LeadHostExchange {
  readonly exchangeId: string
  readonly kind: 'probe' | 'control' | 'baseline' | 'readback' | 'sibling'
  readonly seq: number | null
  readonly origin: string
  readonly method: string
  readonly operationKey: string
  readonly status: number
  readonly wireSent: boolean
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly isAnonymous: boolean
  readonly objectRef?: string // Host-bound identity of the object the request addressed (same-object comparisons).
  readonly spaCatchall?: boolean // Host SPA catch-all fingerprint matched the response.
  readonly controlMatched?: boolean // Response is byte-equivalent to a negative control for the same operation.
  readonly stateDigest?: string // Host digest of the readback state (P2 before/after comparison).
}
/** Structural mirror of a static missing-role-guard / AuthXRay asymmetry bound to one operation. */
export interface LeadStaticGuardAsymmetry {
  readonly source: 'missing_role_guard' | 'auth_xray'
  readonly operationKey: string
  readonly requiredRoles: readonly string[]
}
/** Victim custody of the probed object: a structural mirror of a `PersonaObjectLedger` entry + attacker baseline. */
export interface LeadCustodyEvidence {
  readonly entity: {
    readonly resourceId: string
    readonly ownerPersona: string
    readonly tenant: string
  }
  /** Resource ids the attacker persona already sees in its own baseline collection reads. */
  readonly attackerBaselineResourceIds: readonly string[]
  /** Host-verified out-of-band / browser / race witness exchange id (alternative to the anon denial). */
  readonly independentWitnessExchangeId?: string
}

/** A kernel-rejected `verify` attempt observed during the run, kept for post-settlement lead admission. */
export interface RejectedVerifyCandidate<TSnapshot = unknown> {
  readonly origin: string
  readonly operationKey: string
  readonly family: string
  readonly oracle: string
  readonly reasonCode: string
  readonly probeExchangeId: string | null
  readonly exchanges: readonly LeadHostExchange[]
  /** Kernel-input snapshot of the rejected attempt (required for the premise-gap counterfactual). */
  readonly kernelSnapshot?: TSnapshot | null
  readonly staticGuards?: readonly LeadStaticGuardAsymmetry[]
  readonly custody?: LeadCustodyEvidence
  /** Role-defining effect from a structural host source (attempted premise / static extractor; never vocabulary). */
  readonly hostEffect?: { readonly effectKind: string; readonly changedField: string }
}

export interface LeadWitness {
  readonly kind: LeadWitnessKind
  readonly exchangeIds: readonly string[]
}
export interface VerificationLead {
  readonly [leadBrand]: 'VerificationLead'
  readonly leadId: string
  readonly admitClass: LeadAdmitClass
  readonly origin: string
  readonly operationKey: string
  readonly family: string
  readonly oracle: string
  readonly reasonCode: string
  readonly probeExchangeId: string
  readonly witnesses: readonly LeadWitness[]
  readonly disposition: OperatorLeadDisposition
  readonly severity?: never
  readonly replaySpecId?: never
  readonly verificationTier?: never
}
type MintedKeys = typeof leadBrand | 'leadId' | 'disposition'
export type VerificationLeadFields = Omit<VerificationLead, MintedKeys>

export type LeadAdmissionDecision =
  | {
      readonly admitted: true
      readonly rejectClass: LeadAdmitClass
      readonly lead: VerificationLead
    }
  | { readonly admitted: false; readonly rejectClass: LeadRejectClass; readonly dropReason: string }

/** Deterministic run-local identity of a lead: one per `(origin, operationKey, family)`. */
export const leadKeyOf = (v: { origin: string; operationKey: string; family: string }): string =>
  `${v.family}|${v.origin}|${v.operationKey}`

/** The only constructor of a `VerificationLead` (always `open`; operators move it via disposition updates). */
export function mintVerificationLead(fields: VerificationLeadFields): VerificationLead {
  const leadId = `lead:${leadKeyOf(fields)}`
  return Object.freeze({ ...fields, leadId, disposition: 'open' }) as VerificationLead
}
