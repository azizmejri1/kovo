/**
 * Risk ranking of the host-known GraphQL operation surface (briefing, unit dossiers, swarm work units).
 *
 * Structural only (no operation-name heuristics): a mutation bound to a white-box role-guard lead (`MissingRoleGuardLead`
 * route hint) or a host role premise (`operationKey`) is privileged by guard evidence, so it ranks first and is tagged
 * `policyBound`: those are the credential / token / app-registration / role-granting writes a lower-privileged member,
 * another tenant, or an anonymous caller must not reach (`intra_tenant_rbac_bfla`, `identity_binding`,
 * `missing_authentication`). Other mutations follow, then reads. Ties stay in stable `mount, type, field` order.
 */
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import {
  parseGraphqlOperationSuffix,
  type GraphqlOperationAtMount,
} from './matrix-sweep-graphql-ops.ts'

/** Oracle families a guard-bound privileged GraphQL mutation is verified under (rendered on its work-unit lead). */
export const PRIVILEGED_GRAPHQL_ORACLES: readonly string[] = Object.freeze([
  'intra_tenant_rbac_bfla',
  'identity_binding',
  'missing_authentication',
])

export interface RankedGraphqlOperation extends GraphqlOperationAtMount {
  /** Guard evidence (role-guard lead or host role premise) binds this operation. */
  readonly policyBound?: true
}

const METHOD_PREFIX_RE = /^(?:GET|POST)\s+/i
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const opKey = (mount: string, type: string, field: string): string => `${mount}|${type}|${field}`

/** `mount|type|field` keys of every op named by a role-guard lead route hint or a role-premise operation key. */
function guardBoundKeys(
  leads: readonly Pick<MissingRoleGuardLead, 'routeHint'>[],
  premiseKeys: readonly string[],
): Set<string> {
  const out = new Set<string>()
  const take = (raw: string | undefined): void => {
    const parsed = raw
      ? parseGraphqlOperationSuffix(raw.trim().replace(METHOD_PREFIX_RE, ''))
      : null
    for (const op of parsed?.ops ?? []) out.add(opKey(parsed!.transportPath, op.type, op.field))
  }
  for (const l of leads) take(l.routeHint)
  for (const k of premiseKeys) take(k)
  return out
}

/** Rank `ops`: guard-bound mutations, other mutations, guard-bound reads, other reads (stable within each band). */
export function rankGraphqlOperations(
  ops: readonly GraphqlOperationAtMount[],
  leads: readonly Pick<MissingRoleGuardLead, 'routeHint'>[],
  premiseKeys: readonly string[],
): RankedGraphqlOperation[] {
  const bound = guardBoundKeys(leads, premiseKeys)
  const tagged: RankedGraphqlOperation[] = ops.map(op =>
    bound.has(opKey(op.mount, op.type, op.field)) ? { ...op, policyBound: true } : op,
  )
  const band = (op: RankedGraphqlOperation): number =>
    (op.type === 'Mutation' ? 0 : 2) + (op.policyBound ? 0 : 1)
  return tagged.sort(
    (a, b) =>
      band(a) - band(b) || cmp(a.mount, b.mount) || cmp(a.type, b.type) || cmp(a.field, b.field),
  )
}
