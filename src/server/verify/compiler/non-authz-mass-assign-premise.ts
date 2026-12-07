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
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { isAuthenticatedActor } from './non-authz-readback-select.ts'
import { pathOnly, samePath, type ScalarLeaf } from './non-authz-choreo-primitives.ts'
import type { WriterPersona } from './non-authz-mass-assign-session.ts'

/**
 * Host premise as supplied by static discovery: model-bound white-box premises carry `target: null` (no operation
 * binding yet) and `derived_recompute` facts carry undischarged `pendingConjuncts`. Neither ever binds a write.
 */
export type HostRestrictedFieldPremise = Unbound<RestrictedFieldPremise>
type Unbound<P> = P extends RestrictedFieldPremise
  ? Omit<P, 'target'> & {
      readonly target: RestrictedFieldPremise['target'] | null
      readonly pendingConjuncts?: readonly string[]
    }
  : never

/** Operation-bound, host-verified premise with every conjunct discharged (malformed / unbound input: `false`). */
export function isOperationBoundPremise(
  p: HostRestrictedFieldPremise | null | undefined,
): p is RestrictedFieldPremise {
  const t: unknown = p?.target
  return (
    p?.hostVerified === true &&
    typeof t === 'object' &&
    t !== null &&
    typeof (t as { method?: unknown }).method === 'string' &&
    typeof (t as { pathTemplate?: unknown }).pathTemplate === 'string' &&
    Array.isArray(p.fieldPath) &&
    (p.pendingConjuncts === undefined ||
      (Array.isArray(p.pendingConjuncts) && p.pendingConjuncts.length === 0))
  )
}

/** Kernel-shaped premises among host premises (unbound / unverified / malformed ones are dropped: fail closed). */
export const operationBoundPremises = (
  premises: readonly HostRestrictedFieldPremise[] | null | undefined,
): RestrictedFieldPremise[] =>
  Array.isArray(premises) ? premises.filter(isOperationBoundPremise) : []

/** Host premise sources (static extractor facts + the run's tenancy-canary mint ledger). */
export interface MassPremiseSources {
  readonly premises?: readonly HostRestrictedFieldPremise[]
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

/** Write arm shape the binder decodes (host fact or kernel protocol arm). */
export interface PremiseWrite {
  readonly origin?: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly rawRequestBody?: string | null
  readonly requestJson?: unknown
}

const PATH_BOUND: ReadonlySet<string> = new Set(['rest', 'trpc'])
const lc = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')

/** Decoded `opId` the kernel binds on multiplexed transports (GraphQL / JSON-RPC / Server Action); `null` = path-bound. */
function multiplexedOpId(write: PremiseWrite): string | null {
  const d = decodeProtocolRequest({
    origin: write.origin ?? 'http://host.invalid',
    method: write.method,
    path: write.pathAndQuery,
    headers: write.requestHeaders ?? {},
    body: write.requestJson ?? write.rawRequestBody ?? undefined,
  })
  return PATH_BOUND.has(d.transport) ? null : d.opId
}

/** Premise for one DTO-relative write leaf on the write's operation, or `null` (never a guess). */
export function bindRestrictedPremise(
  write: PremiseWrite,
  fieldPath: readonly string[],
  value: unknown,
  sources: MassPremiseSources,
  authority: WriterAuthority | null,
): RestrictedFieldPremise | null {
  const method = write.method.trim().toUpperCase()
  const path = pathOnly(write.pathAndQuery)
  const opId = multiplexedOpId(write)
  const declared = operationBoundPremises(sources.premises).find(
    p =>
      p.target.method.trim().toUpperCase() === method &&
      templateMatches(p.target.pathTemplate, path) &&
      (opId === null || p.target.opId === opId) &&
      samePath(p.fieldPath, fieldPath),
  )
  if (declared) return declared
  const tenant = lc(authority?.tenant)
  if (!authority || !tenant || typeof value !== 'string') return null
  const mint = (sources.mintLedger ?? []).find(
    m =>
      FOREIGN_PURPOSES.has(m.purpose) &&
      m.canary === value &&
      Boolean(lc(m.ownerTenant)) &&
      lc(m.ownerTenant) !== tenant &&
      lc(m.ownerPersona) !== lc(authority.principalId),
  )
  if (!mint) return null
  const target = { method, pathTemplate: path, ...(opId !== null ? { opId } : {}) }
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
