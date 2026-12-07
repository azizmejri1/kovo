/**
 * Pure R3-05 restricted-field premise gate for `authority_twin_mass_assign` (`mass_assignment` class only).
 * The authority twin proves a field is writable and persisted; this gate proves it is RESTRICTED: a host-attested
 * premise bound to the exact operation + DTO path, plus host-attested writer privilege (role-dependent premises
 * need a low-privilege writer). Sync, zero-I/O, no clock/randomness/regex. Prototype pollution is exempt (its
 * proof is structural: a host-minted canary under a prototype segment).
 */
import type { IntraTenantRolePremise } from './intra-tenant-rbac.ts'
import type { HostCanaryMintRecord } from './tenancy-canary.ts'
import * as H from './protocol-state-helpers.ts'

/** Host-attested writer authority (persona vault classification), never LLM-supplied arguments. */
export interface WriterAuthority {
  readonly hostVerified: boolean
  /** Must equal the principal of both the benign control write and the probe write. */
  readonly principalId: string
  readonly privilege: 'low_priv' | 'elevated'
  readonly tenant: string | null
}

type PremiseBase = {
  readonly hostVerified: boolean
  /** Operation the premise is declared for; `{x}` / `:x` template segments match exactly one path segment. */
  readonly target: { readonly method: string; readonly pathTemplate: string }
  /** DTO-relative field path; must equal the kernel's cleaned restricted write path. */
  readonly fieldPath: H.JsonPath
}
type Site = { readonly file: string; readonly line: number }

/** Host-attested evidence that a field is restricted (role-independent kinds first). */
export type RestrictedFieldPremise = PremiseBase &
  (
    | {
        readonly kind: 'schema_read_only'
        readonly declaration: 'read_only' | 'closed_input_omission'
        readonly schemaRef: string
        readonly file: string
        readonly line: number
      }
    | {
        readonly kind: 'whitebox_server_managed'
        readonly marker: 'declarative_non_editable' | 'derived_recompute'
        readonly bindSite: Site & { readonly obligationId: string }
        readonly managedSite: Site
      }
    | { readonly kind: 'cross_tenant_reference'; readonly mint: HostCanaryMintRecord }
    | {
        readonly kind: 'whitebox_declared_restriction'
        readonly file: string
        readonly line: number
        readonly restriction: string
      }
    | { readonly kind: 'privileged_sibling_writer'; readonly rolePremise: IntraTenantRolePremise }
    | {
        readonly kind: 'capability_unlock'
        readonly deniedBefore: H.ProtocolExchange
        readonly grantedAfter: H.ProtocolExchange
      }
  )

export type RestrictedFieldPremiseKind = RestrictedFieldPremise['kind']

/** Optional fields merged into `AuthorityTwinMassAssignInput` (required for `mass_assignment`). */
export interface MassPremiseFields {
  readonly writerAuthority?: WriterAuthority | null
  readonly restrictedFieldPremise?: RestrictedFieldPremise | null
}

/** Premise kinds that only prove a restriction against a low-privilege writer (permit lists may branch on role). */
const ROLE_DEPENDENT: ReadonlySet<string> = new Set([
  'whitebox_declared_restriction',
  'privileged_sibling_writer',
  'capability_unlock',
])
const PREMISE_KINDS: ReadonlySet<string> = new Set([
  'schema_read_only',
  'whitebox_server_managed',
  'cross_tenant_reference',
  ...ROLE_DEPENDENT,
])
const FOREIGN_MINT_PURPOSES: ReadonlySet<string> = new Set(['victim_seed', 'victim_baseline_id'])

export const MASS_PREMISE_REJECTS = {
  writer_authority_missing: [
    'host_verified_writer_authority',
    'Writer privilege is not host-attested for the writing principal.',
  ],
  restricted_premise_missing: [
    'host_verified_restricted_field_premise',
    'No host-verified premise proves the field is restricted.',
  ],
  restricted_premise_unbound: [
    'premise_bound_to_operation_and_field',
    'Restricted-field premise is for another operation or field.',
  ],
  elevated_writer_role_dependent_premise: [
    'low_priv_writer_for_role_dependent_premise',
    'Role-dependent premise needs a low-privilege writer.',
  ],
  cross_tenant_unproven: [
    'foreign_tenant_host_mint',
    'Reference value is not a host-minted foreign-tenant id.',
  ],
  capability_unlock_unproven: [
    'denied_before_granted_after_unlock',
    'Capability unlock arms are not a denied-then-granted bracket.',
  ],
} as const
export type MassPremiseCode = keyof typeof MASS_PREMISE_REJECTS

export interface MassPremiseContext {
  /** Cleaned restricted write / read paths (DTO-relative). */
  readonly wp: H.JsonPath
  readonly rp: H.JsonPath
  readonly value: H.Scalar
  /** Arms in custody order: before, benign, twin, probe, after. */
  readonly arms: readonly H.ProtocolExchange[]
}

const segOf = (t: string): string[] => {
  const q = t.indexOf('?')
  const segs = (q >= 0 ? t.slice(0, q) : t).split('/').slice(1)
  if (segs.length > 1 && segs[segs.length - 1] === '') segs.pop()
  return segs
}
const isParamSeg = (s: string): boolean =>
  (s.length > 2 && s.startsWith('{') && s.endsWith('}')) || (s.length > 1 && s.startsWith(':'))

/** Pure segment-by-segment template match (`{x}` / `:x` = one non-empty segment); no regex. */
export function templateMatches(template: string, path: string): boolean {
  if (typeof template !== 'string' || !template.startsWith('/') || typeof path !== 'string') return false
  const [ts, ps] = [segOf(template), segOf(path)]
  if (ts.length !== ps.length) return false
  return ts.every((t, i) => (isParamSeg(t) ? ps[i]!.length > 0 : t === ps[i]))
}

const pathKey = (p: H.JsonPath): string => p.join('\u0001')

function crossTenantProven(
  p: Extract<RestrictedFieldPremise, { kind: 'cross_tenant_reference' }>,
  auth: WriterAuthority,
  ctx: MassPremiseContext,
): boolean {
  const m = p.mint
  const probe = ctx.arms[3]!
  if (!m || typeof m !== 'object' || !H.cleanStr(m.canary)) return false
  const [owner, writerTenant] = [H.cleanStr(m.ownerTenant), H.cleanStr(auth.tenant)]
  if (String(ctx.value) !== m.canary || !FOREIGN_MINT_PURPOSES.has(m.purpose)) return false
  if (!owner || !writerTenant || owner === writerTenant) return false
  if (H.cleanStr(m.ownerPersona) === H.cleanStr(auth.principalId)) return false
  return H.finite(m.mintedSeq) && m.mintedSeq < probe.seq
}

function capabilityUnlockProven(
  p: Extract<RestrictedFieldPremise, { kind: 'capability_unlock' }>,
  writer: string,
  ctx: MassPremiseContext,
): boolean {
  const [, , twin, probe, after] = ctx.arms
  const [denied, granted] = [p.deniedBefore, p.grantedAfter]
  const [dt, gt, pt] = [H.targetOf(denied), H.targetOf(granted), H.targetOf(probe)]
  if (!dt || !gt || !pt || !H.sameTarget(dt, gt) || H.sameTarget(dt, pt)) return false
  if (!H.armsDistinct([...ctx.arms, denied, granted])) return false
  if (H.principal(denied) !== writer || H.principal(granted) !== writer) return false
  const order = [twin!.seq, denied.seq, probe!.seq, after!.seq, granted.seq]
  if (order.some((s, i) => i > 0 && s <= order[i - 1]!)) return false
  return H.isAuthDenied(denied.status) && H.isAccepted(granted)
}

/**
 * Restricted-field premise gate (run LAST, after the persistence twin passed): host-verified writer authority bound
 * to the writing principal, a host-verified premise bound to the probe operation and exact DTO path, writer
 * privilege compatible with the premise kind, and self-proving checks for cross-tenant / capability-unlock kinds.
 */
export function assessMassPremise(
  input: MassPremiseFields,
  ctx: MassPremiseContext,
): MassPremiseCode | null {
  const probe = ctx.arms[3]!
  const writer = H.principal(probe)
  const auth = input.writerAuthority
  if (!auth || auth.hostVerified !== true || H.cleanStr(auth.principalId) !== writer) {
    return 'writer_authority_missing'
  }
  if (H.principal(ctx.arms[1]!) !== writer) return 'writer_authority_missing'
  if (auth.privilege !== 'low_priv' && auth.privilege !== 'elevated') return 'writer_authority_missing'
  const p = input.restrictedFieldPremise
  if (!p || p.hostVerified !== true || !PREMISE_KINDS.has(p.kind)) return 'restricted_premise_missing'
  const fp = H.cleanPath(p.fieldPath)
  if (!fp || pathKey(fp) !== pathKey(ctx.wp) || fp.at(-1) !== ctx.rp.at(-1)) {
    return 'restricted_premise_unbound'
  }
  const pt = H.targetOf(probe)
  const method = H.cleanStr(p.target?.method).toUpperCase()
  if (!pt || method !== pt.method || !templateMatches(H.cleanStr(p.target?.pathTemplate), pt.path)) {
    return 'restricted_premise_unbound'
  }
  if (ROLE_DEPENDENT.has(p.kind) && auth.privilege !== 'low_priv') {
    return 'elevated_writer_role_dependent_premise'
  }
  if (p.kind === 'cross_tenant_reference' && !crossTenantProven(p, auth, ctx)) return 'cross_tenant_unproven'
  if (p.kind === 'capability_unlock' && !capabilityUnlockProven(p, writer, ctx)) {
    return 'capability_unlock_unproven'
  }
  if (p.kind === 'privileged_sibling_writer') {
    const rp = p.rolePremise
    if (!rp || rp.hostVerified !== true) return 'restricted_premise_unbound'
    if (rp.kind !== 'role_defining_mutation' || rp.changedField !== fp.at(-1)) {
      return 'restricted_premise_unbound'
    }
  }
  return null
}
