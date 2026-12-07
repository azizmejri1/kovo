/**
 * Host-side restricted-field premise binding for the `mass_assignment` authority twin (R3-05). A leaf is only a
 * restricted-field candidate when a host-verified premise (static extractor fact, keyed by operation template + DTO
 * path) or a host-minted foreign-tenant id backs it; scoring in `pickRestrictedLeaves` only breaks ties among
 * premised leaves. Caller-supplied premise / authority fields are always stripped and re-derived here.
 */
import type { HostCanaryMintRecord } from '../../kernel/oracles/tenancy-canary.ts'
import {
  templateMatches,
  type RestrictedFieldPremise,
  type WriterAuthority,
} from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { AuthorityTwinMassAssignInput } from '../../kernel/oracles/protocol-state.ts'
import { isAuthenticatedActor } from './non-authz-readback-select.ts'
import { pathOnly, samePath, type ScalarLeaf } from './non-authz-choreo-primitives.ts'
import type { WriterPersona } from './non-authz-mass-assign-session.ts'

/** Host premise sources (static extractor facts + the run's tenancy-canary mint ledger). */
export interface MassPremiseSources {
  readonly premises?: readonly RestrictedFieldPremise[]
  readonly mintLedger?: readonly HostCanaryMintRecord[]
  /** Vault-backed writer authority for a principal (never LLM arguments). */
  readonly writerAuthorityOf?: (principalId: string) => WriterAuthority | null
}

export const NO_PREMISE_REASON = 'mass_assignment: mass_assign_no_restricted_field_premise'
export const NO_PREMISE_HINT =
  'No host-verified premise marks any written field as restricted (OpenAPI readOnly / closed input schema, ' +
  'server-managed framework marker, declared allowlist exclusion, privileged sibling writer, or a foreign-tenant ' +
  'host-minted id). An ordinary editable field persisting is not mass assignment.'

const FOREIGN_PURPOSES: ReadonlySet<string> = new Set(['victim_seed', 'victim_baseline_id'])

/** Premise for one DTO-relative write leaf on the write's operation, or `null` (never a guess). */
export function bindRestrictedPremise(
  write: { readonly method: string; readonly pathAndQuery: string },
  fieldPath: readonly string[],
  value: unknown,
  sources: MassPremiseSources,
  authority: WriterAuthority | null,
): RestrictedFieldPremise | null {
  const method = write.method.trim().toUpperCase()
  const path = pathOnly(write.pathAndQuery)
  const declared = (sources.premises ?? []).find(
    p =>
      p.hostVerified === true &&
      p.target.method.trim().toUpperCase() === method &&
      templateMatches(p.target.pathTemplate, path) &&
      samePath(p.fieldPath, fieldPath),
  )
  if (declared) return declared
  const tenant = authority?.tenant
  if (!tenant || value === null || value === undefined) return null
  const mint = (sources.mintLedger ?? []).find(
    m =>
      FOREIGN_PURPOSES.has(m.purpose) &&
      m.canary === String(value) &&
      Boolean(m.ownerTenant) &&
      m.ownerTenant !== tenant &&
      m.ownerPersona !== authority.principalId,
  )
  if (!mint) return null
  const target = { method, pathTemplate: path }
  return {
    kind: 'cross_tenant_reference',
    hostVerified: true,
    target,
    fieldPath: [...fieldPath],
    mint,
  }
}

/** Restricts the restricted-leaf pool to premise-backed leaves (premise binding is the FIRST filter). */
export function restrictPoolToPremised(
  leaves: readonly ScalarLeaf[],
  bind: (leaf: ScalarLeaf) => RestrictedFieldPremise | null,
): ScalarLeaf[] {
  return leaves.filter(l => bind(l) !== null)
}

/** Vault-classified writer authority from the low-privilege persona list (any other authenticated actor = elevated). */
export function writerAuthorityFromPersonas(
  writers: readonly WriterPersona[],
): (principalId: string) => WriterAuthority | null {
  return principalId => {
    if (!isAuthenticatedActor(principalId)) return null
    const persona = writers.find(w => w.id === principalId)
    const privilege = persona ? 'low_priv' : 'elevated'
    return { hostVerified: true, principalId, privilege, tenant: persona?.tenant ?? null }
  }
}

/**
 * Strips any caller-supplied `writerAuthority` / `restrictedFieldPremise` from a mass-assignment twin and re-derives
 * both on the host from the probe arm (principal, operation, restricted write path). PP inputs pass through unchanged.
 */
export function rederiveMassPremise(
  input: AuthorityTwinMassAssignInput,
  sources: MassPremiseSources,
): AuthorityTwinMassAssignInput {
  const {
    writerAuthority: _callerAuthority,
    restrictedFieldPremise: _callerPremise,
    ...rest
  } = input as AuthorityTwinMassAssignInput
  if (input?.vulnClass !== 'mass_assignment') return rest
  const probe = input.probeWrite
  const principal = typeof probe?.principalId === 'string' ? probe.principalId : ''
  const authority = principal ? (sources.writerAuthorityOf?.(principal) ?? null) : null
  const premise =
    probe && Array.isArray(input.restrictedWritePath)
      ? bindRestrictedPremise(
          probe,
          input.restrictedWritePath,
          input.attackerValue,
          sources,
          authority,
        )
      : null
  return {
    ...rest,
    ...(authority ? { writerAuthority: authority } : {}),
    ...(premise ? { restrictedFieldPremise: premise } : {}),
  }
}
