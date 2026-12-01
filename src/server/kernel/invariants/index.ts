/**
 * V9-C1 formal confirmation microkernel: the four orthogonal invariant primitives and their unified entry point.
 *
 *   1. `baseline_disclosure`   — probe payload vs. own-tenant / directory baseline (`baseline-disclosure.ts`).
 *   2. `state_witness`         — before/after state transition on an independent readback (`state-witness.ts`).
 *   3. `credential_provenance` — revoked / stale / lower-role credential provenance (`credential-provenance.ts`).
 *   4. `crypto_forgery`        — untrusted cryptographic / trust-boundary forgery (`crypto-forgery.ts`).
 *
 * `evaluateKernelInvariants` evaluates exactly the invariants whose inputs the caller supplies, in the fixed canonical
 * order above reversed for fail-fast cost (crypto -> credential -> state -> disclosure), and reports every verdict plus
 * the first violation. It never relaxes a verdict: a caller must supply every invariant its claim class requires.
 *
 * Strictly pure: no I/O, no clocks/randomness/env, no async, no module-level mutable state.
 */
import type { StalePrivilegeEntry, StalePrivilegeGuardParams } from '../support/stale-privilege-guard.ts'
import { evaluateBaselineDisclosureInvariant, type BaselineDisclosureInput, type BaselineDisclosureVerdict } from './baseline-disclosure.ts'
import { evaluateCredentialProvenanceInvariant, type CredentialProvenanceVerdict } from './credential-provenance.ts'
import { evaluateCryptoForgeryInvariant, type CryptoForgeryVerdict, type SignatureProvenanceGuardParams } from './crypto-forgery.ts'
import { evaluateStateWitnessInvariant, type StateWitnessInput, type StateWitnessVerdict } from './state-witness.ts'

export * from './baseline-disclosure.ts'
export * from './credential-provenance.ts'
export * from './crypto-forgery.ts'
export * from './state-witness.ts'

export type KernelInvariantId = 'crypto_forgery' | 'credential_provenance' | 'state_witness' | 'baseline_disclosure'

export interface KernelInvariantInputs<T extends StalePrivilegeEntry> {
  readonly cryptoForgery?: SignatureProvenanceGuardParams
  readonly credentialProvenance?: StalePrivilegeGuardParams<T>
  readonly stateWitness?: StateWitnessInput<T>
  readonly baselineDisclosure?: BaselineDisclosureInput
}

export interface KernelInvariantOutcome {
  readonly invariant: KernelInvariantId
  readonly holds: boolean
  readonly reason: string | null
}

export interface KernelInvariantsReport<T extends StalePrivilegeEntry> {
  readonly cryptoForgery?: CryptoForgeryVerdict
  readonly credentialProvenance?: CredentialProvenanceVerdict
  readonly stateWitness?: StateWitnessVerdict<T>
  readonly baselineDisclosure?: BaselineDisclosureVerdict
  /** Outcomes of every evaluated invariant, in evaluation order. */
  readonly outcomes: readonly KernelInvariantOutcome[]
  /** First evaluated invariant that does not hold (fail-closed reason), or null when all supplied invariants hold. */
  readonly firstViolation: KernelInvariantOutcome | null
}

/** Unified V9-C1 kernel invariant entry point (pure, synchronous, deterministic). */
export function evaluateKernelInvariants<T extends StalePrivilegeEntry>(inputs: KernelInvariantInputs<T>): KernelInvariantsReport<T> {
  const cryptoForgery = inputs.cryptoForgery ? evaluateCryptoForgeryInvariant(inputs.cryptoForgery) : undefined
  const credentialProvenance = inputs.credentialProvenance ? evaluateCredentialProvenanceInvariant(inputs.credentialProvenance) : undefined
  const stateWitness = inputs.stateWitness ? evaluateStateWitnessInvariant(inputs.stateWitness) : undefined
  const baselineDisclosure = inputs.baselineDisclosure ? evaluateBaselineDisclosureInvariant(inputs.baselineDisclosure) : undefined
  const outcomes: KernelInvariantOutcome[] = []
  for (const v of [cryptoForgery, credentialProvenance, stateWitness, baselineDisclosure]) {
    if (v) outcomes.push({ invariant: v.invariant, holds: v.holds, reason: v.reason })
  }
  return {
    ...(cryptoForgery ? { cryptoForgery } : {}),
    ...(credentialProvenance ? { credentialProvenance } : {}),
    ...(stateWitness ? { stateWitness } : {}),
    ...(baselineDisclosure ? { baselineDisclosure } : {}),
    outcomes,
    firstViolation: outcomes.find(o => !o.holds) ?? null,
  }
}
