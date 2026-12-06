/**
 * C8-S6 Principal Topology Graph: the single authoritative N-tenant x M-role actor resolver for the matrix sweep.
 *
 * Replaces the hardcoded 4-persona / 2-tenant singleton resolvers (an `org-a` victim-tenant literal preference in
 * both `matrix-sweep.ts` and `matrix-sweep-confirm.ts`). The graph is built over typed principal nodes only:
 *   - tenants are opaque labels (never parsed from handles; callers supply authoritative tenant ids);
 *   - roles are opaque labels ordered ONLY by the caller-injected `rankRole` (negative rank = unordered/opaque);
 *   - parent/child tenant hierarchies are first-class: a tenant's ancestors are never cross-tenant attackers
 *     against it (legitimate delegated access would be a false positive), while descendants and siblings are;
 *   - ordering is deterministic and invariant under input permutation; label order is consulted only as the final
 *     tie-break between structurally identical tenants/principals, so tenant relabeling yields an isomorphic graph.
 *
 * Every non-public tenant gets a `VictimFrame` (victim owner, intra-tenant lower-privilege actor, every eligible
 * cross-tenant attacker); `primary` is the structurally richest frame (cross-tenant capable, then intra-tenant
 * capable, then role diversity), which reproduces the legacy 2-tenant pair without any label preference.
 */

import { parsePersonaIdentity } from './persona-object-ledger.ts'
import { ROLE_RANK } from '../discovery/audit/policy-model-extractor.ts'
import type { GridPrincipal } from './proxy-grid.ts'

/** A typed principal node. `tenant` must already be normalized and authoritative; the graph never parses `id`. */
export interface PrincipalNode {
  readonly id: string
  readonly tenant: string
  readonly role: string
  readonly anonymous: boolean
  /** Parent tenant (hierarchical orgs / workspaces). Optional; cycles are broken fail-closed. */
  readonly parentTenant?: string | null
}

/** Normalized persona record projected onto the N-tenant x M-role topology graph. */
export interface MatrixSweepPersona {
  readonly persona: string
  readonly tenant: string
  readonly role: string
  readonly anonymous: boolean
  readonly parentTenant?: string | null
}

/** Resolved actor profile for Autorize replay, coverage-gap seeding, and confirmation. */
export interface SweepActorProfile {
  readonly id: string
  readonly tenant: string
  readonly role: string
  readonly rank: number
  readonly anonymous: boolean
}

/** Caller-owned role order: higher = more privileged; any negative rank marks an unordered (opaque) role. */
export type RoleRanker = (role: string) => number

export interface TenantNode<P> {
  readonly tenant: string
  readonly parent: string | null
  /** Ancestor chain, nearest first (excludes the tenant itself). */
  readonly ancestors: readonly string[]
  /** Principals ordered by rank desc, then id. */
  readonly principals: readonly P[]
  /** Distinct ordered (rank >= 0) role labels, rank desc then label. */
  readonly orderedRoles: readonly string[]
}

export interface VictimFrame<P> {
  readonly victimTenant: string
  /** Highest-ranked principal of the victim tenant (owns the victim objects). */
  readonly victimOwner: P | null
  /** Highest ordered-rank principal strictly below the victim owner (intra-tenant BFLA actor); null when roles are unordered. */
  readonly intraActor: P | null
  /** One attacker (highest-ranked principal) per eligible foreign tenant; ancestors of the victim are excluded. */
  readonly crossAttackers: readonly P[]
  /** `crossAttackers[0]` — the strongest foreign principal. */
  readonly crossAttacker: P | null
  /** Foreign tenants excluded as attackers because they are ancestors of the victim (legitimate access). */
  readonly excludedAncestorTenants: readonly string[]
}

export interface PrincipalTopologyPair<P> {
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly victim: P
  readonly attacker: P
}

export interface PrincipalTopologyGraph<P> {
  readonly tenants: readonly TenantNode<P>[]
  readonly anon: P | null
  /** One frame per non-public tenant, ordered by structural richness (primary first). */
  readonly frames: readonly VictimFrame<P>[]
  readonly primary: VictimFrame<P> | null
  frameFor(tenant: string): VictimFrame<P> | undefined
  /** Every (victim tenant, attacker tenant) cross-tenant pair, in frame order. */
  pairs(): readonly PrincipalTopologyPair<P>[]
}

export interface BuildPrincipalTopologyOptions<P> {
  readonly rankRole: RoleRanker
  /** Projects a caller type onto a `PrincipalNode`; defaults to identity for `P extends PrincipalNode`. */
  readonly describe?: (p: P) => PrincipalNode
  /** Extra parent links (tenant -> parent tenant) layered over per-node `parentTenant`. */
  readonly parents?: Readonly<Record<string, string | null | undefined>>
}

/** Normalization-layer sentinels for "no tenant" (not tenant preferences). */
const NON_TENANT_SENTINELS: ReadonlySet<string> = new Set([
  '',
  'public',
  'unresolved',
  'anon',
  'anonymous',
])

const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

export function isRealTenant(tenant: string | null | undefined): boolean {
  return typeof tenant === 'string' && !NON_TENANT_SENTINELS.has(tenant.trim().toLowerCase())
}

function ancestorChain(tenant: string, parentOf: ReadonlyMap<string, string>): string[] {
  const chain: string[] = [],
    seen = new Set<string>([tenant])
  for (let cur = parentOf.get(tenant); cur !== undefined; cur = parentOf.get(cur)) {
    if (seen.has(cur)) break // cycle: fail closed at the first repeat
    seen.add(cur)
    chain.push(cur)
  }
  return chain
}

/** Build the N-tenant x M-role topology. Pure, deterministic, permutation-invariant over `principals`. */
export function buildPrincipalTopologyGraph<P>(
  principals: readonly P[],
  opts: BuildPrincipalTopologyOptions<P>,
): PrincipalTopologyGraph<P> {
  const describe = opts.describe ?? ((p: P) => p as unknown as PrincipalNode)
  const rankOf = (p: P): number => {
    const n = describe(p)
    return n.anonymous ? -1 : opts.rankRole(n.role)
  }
  const byRankDesc = (a: P, b: P): number =>
    rankOf(b) - rankOf(a) || cmpStr(describe(a).id, describe(b).id)

  const anon =
    [...principals]
      .filter(p => describe(p).anonymous)
      .sort((a, b) => cmpStr(describe(a).id, describe(b).id))[0] ?? null
  const authed = principals.filter(p => {
    const n = describe(p)
    return !n.anonymous && isRealTenant(n.tenant)
  })

  const parentOf = new Map<string, string>()
  const parentCandidates = new Map<string, Set<string>>()
  for (const p of authed) {
    const n = describe(p),
      parent = n.parentTenant?.trim()
    if (parent && isRealTenant(parent) && parent !== n.tenant)
      (
        parentCandidates.get(n.tenant) ?? parentCandidates.set(n.tenant, new Set()).get(n.tenant)!
      ).add(parent)
  }
  for (const [tenant, parent] of Object.entries(opts.parents ?? {})) {
    const p = parent?.trim()
    if (p && isRealTenant(p) && p !== tenant)
      (parentCandidates.get(tenant) ?? parentCandidates.set(tenant, new Set()).get(tenant)!).add(p)
  }
  // Conflicting parent claims are resolved order-independently (smallest label); a single claim is the common case.
  for (const [tenant, set] of parentCandidates) parentOf.set(tenant, [...set].sort(cmpStr)[0]!)

  const grouped = new Map<string, P[]>()
  for (const p of authed) {
    const t = describe(p).tenant
    ;(grouped.get(t) ?? grouped.set(t, []).get(t)!).push(p)
  }
  const tenants: TenantNode<P>[] = [...grouped.entries()].map(([tenant, members]) => {
    const sorted = [...members].sort(byRankDesc)
    const ordered = [
      ...new Set(sorted.filter(p => rankOf(p) >= 0).map(p => describe(p).role)),
    ].sort((a, b) => opts.rankRole(b) - opts.rankRole(a) || cmpStr(a, b))
    return Object.freeze({
      tenant,
      parent: parentOf.get(tenant) ?? null,
      ancestors: Object.freeze(ancestorChain(tenant, parentOf)),
      principals: Object.freeze(sorted),
      orderedRoles: Object.freeze(ordered),
    })
  })
  const tenantMap = new Map(tenants.map(t => [t.tenant, t]))

  const frameOf = (node: TenantNode<P>): VictimFrame<P> => {
    const victimOwner = node.principals[0] ?? null,
      ownerRank = victimOwner ? rankOf(victimOwner) : -1
    const below =
      ownerRank >= 0
        ? node.principals.filter(p => p !== victimOwner && rankOf(p) >= 0 && rankOf(p) < ownerRank)
        : []
    const intraActor = below[0] ?? null // principals are rank desc -> the nearest ordered role strictly below the owner
    const ancestors = new Set(node.ancestors),
      excluded: string[] = []
    const crossAttackers: P[] = []
    for (const other of tenants) {
      if (other.tenant === node.tenant) continue
      if (ancestors.has(other.tenant)) {
        excluded.push(other.tenant)
        continue
      }
      const top = other.principals[0]
      if (top) crossAttackers.push(top)
    }
    crossAttackers.sort(
      (a, b) =>
        rankOf(b) - rankOf(a) ||
        cmpStr(describe(a).tenant, describe(b).tenant) ||
        cmpStr(describe(a).id, describe(b).id),
    )
    return Object.freeze({
      victimTenant: node.tenant,
      victimOwner,
      intraActor,
      crossAttackers: Object.freeze(crossAttackers),
      crossAttacker: crossAttackers[0] ?? null,
      excludedAncestorTenants: Object.freeze(excluded.sort(cmpStr)),
    })
  }

  // Structural richness only: cross-tenant capable > intra-tenant capable > role diversity > population > label.
  const score = (f: VictimFrame<P>): readonly number[] => {
    const node = tenantMap.get(f.victimTenant)!
    return [
      f.crossAttacker ? 1 : 0,
      f.intraActor ? 1 : 0,
      node.orderedRoles.length,
      node.principals.length,
      f.victimOwner ? rankOf(f.victimOwner) : -1,
    ]
  }
  const frames = tenants.map(frameOf).sort((a, b) => {
    const sa = score(a),
      sb = score(b)
    for (let i = 0; i < sa.length; i += 1) if (sa[i] !== sb[i]) return sb[i]! - sa[i]!
    return cmpStr(a.victimTenant, b.victimTenant)
  })
  const frameMap = new Map(frames.map(f => [f.victimTenant, f]))
  tenants.sort((a, b) => cmpStr(a.tenant, b.tenant))

  return Object.freeze({
    tenants: Object.freeze(tenants),
    anon,
    frames: Object.freeze(frames),
    primary: frames[0] ?? null,
    frameFor: (tenant: string) => frameMap.get(tenant),
    pairs: () =>
      frames.flatMap(f =>
        f.victimOwner
          ? f.crossAttackers.map(attacker => ({
              victimTenant: f.victimTenant,
              attackerTenant: describe(attacker).tenant,
              victim: f.victimOwner!,
              attacker,
            }))
          : [],
      ),
  })
}

const normTenant = (raw: string): string => raw.trim().toLowerCase().replace(/_/g, '-')

function normalizeRoleToken(tok: string): string | null {
  if (ROLE_RANK.includes(tok)) return tok
  if (tok === 'user') return 'member'
  if (tok === 'readonly') return 'viewer'
  return null
}

function extractRoleToken(raw: string): string | null {
  const lower = raw.trim().toLowerCase()
  if (
    !lower ||
    lower === 'unknown' ||
    lower === 'anon' ||
    lower === 'anonymous' ||
    lower === 'unauthenticated'
  ) {
    return null
  }
  const direct = normalizeRoleToken(lower)
  if (direct) return direct
  if (lower.includes('read-only')) return 'viewer'
  const parts = lower.split(/[^a-z0-9]+/).filter(Boolean)
  const kept = new Set<string>()
  for (let i = 0; i < parts.length; i += 1) {
    if (!(i > 0 && (parts[i - 1] === 'non' || parts[i - 1] === 'not'))) kept.add(parts[i]!)
  }
  for (const r of ROLE_RANK) if (kept.has(r)) return r
  if (kept.has('user')) return 'member'
  if (kept.has('readonly')) return 'viewer'
  return null
}

/** Canonical role privilege rank derived from `ROLE_RANK` (higher = more privileged; anon/opaque = -1). */
export const rankOfRole = (role: string): number => {
  const tok = extractRoleToken(role)
  const idx = tok === null ? -1 : ROLE_RANK.indexOf(tok)
  return idx < 0 ? -1 : ROLE_RANK.length - 1 - idx
}

/** Project `GridPrincipal[]` onto normalized topology personas. */
export function personasFromGridPrincipals(
  principals: readonly GridPrincipal[] | undefined,
): MatrixSweepPersona[] {
  if (!principals || principals.length === 0) return []
  return principals.map(p => {
    const parsed = parsePersonaIdentity(p.id)
    const tenantRaw = normTenant(p.tenantId ?? '')
    const tenant = tenantRaw && tenantRaw !== 'unresolved' ? tenantRaw : normTenant(parsed.tenant)
    const resolvedRole =
      extractRoleToken(p.role ?? '') ??
      extractRoleToken(parsed.role) ??
      (p.privilegeTier === 'high' ? 'owner' : 'member')
    const anonymous = resolvedRole === 'anon' || tenant === 'public' || p.privilegeTier === 'anon'
    return {
      persona: p.id,
      tenant: anonymous ? 'public' : tenant,
      role: anonymous ? 'anon' : resolvedRole,
      anonymous,
    }
  })
}

/** C8-S6: the single N-tenant x M-role actor topology (opaque tenants, `rankOfRole` order, parent/child aware). */
export function buildMatrixSweepTopology<P extends MatrixSweepPersona>(
  personas: readonly P[],
): PrincipalTopologyGraph<P> {
  return buildPrincipalTopologyGraph(personas, {
    rankRole: rankOfRole,
    describe: p => ({
      id: p.persona,
      tenant: p.tenant,
      role: p.role,
      anonymous: p.anonymous,
      parentTenant: p.parentTenant ?? null,
    }),
  })
}

/** Resolve victim owner, intra-tenant actor, cross-tenant attackers, and anon from `PrincipalTopologyGraph`. */
export function resolveMatrixSweepActors(principals: readonly GridPrincipal[]): {
  readonly byId: Map<string, SweepActorProfile>
  readonly victimOwner: SweepActorProfile | null
  readonly intraActor: SweepActorProfile | null
  readonly crossAttacker: SweepActorProfile | null
  readonly anon: SweepActorProfile
  readonly pairs: readonly {
    readonly victim: SweepActorProfile
    readonly attacker: SweepActorProfile
  }[]
} {
  const personas = personasFromGridPrincipals(principals)
  const topology = buildMatrixSweepTopology(personas)
  const toActor = (p: MatrixSweepPersona): SweepActorProfile => ({
    id: p.persona,
    tenant: p.tenant,
    role: p.role,
    rank: p.anonymous ? -1 : rankOfRole(p.role),
    anonymous: p.anonymous,
  })
  const byId = new Map<string, SweepActorProfile>(personas.map(p => [p.persona, toActor(p)]))
  const frame = topology.primary
  const actorOf = (p: MatrixSweepPersona | null | undefined): SweepActorProfile | null =>
    p ? (byId.get(p.persona) ?? null) : null
  const anon = actorOf(topology.anon) ?? {
    id: 'anon',
    tenant: 'public',
    role: 'anon',
    rank: -1,
    anonymous: true,
  }
  return {
    byId,
    victimOwner: actorOf(frame?.victimOwner),
    intraActor: actorOf(frame?.intraActor),
    crossAttacker: actorOf(frame?.crossAttacker),
    anon,
    pairs: topology.pairs().flatMap(p => {
      const victim = actorOf(p.victim)
      const attacker = actorOf(p.attacker)
      return victim && attacker ? [{ victim, attacker }] : []
    }),
  }
}
