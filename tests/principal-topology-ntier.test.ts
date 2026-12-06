/**
 * C8-S6 PrincipalTopologyGraph: N-tenant x M-role coverage, parent/child hierarchies, permutation invariance under
 * tenant relabeling / input reordering, and 2-tenant parity with the legacy matrix-sweep actor pairs.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildMatrixSweepTopology,
  buildPrincipalTopologyGraph,
  rankOfRole,
  resolveMatrixSweepActors,
  type MatrixSweepPersona,
  type PrincipalNode,
  type PrincipalTopologyGraph,
} from '../src/server/engine/principal-topology.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import {
  checkPrincipalTopology,
  scanPrincipalTopologySource,
} from '../scripts/check-principal-topology.ts'

const ROLES = ['owner', 'admin', 'member', 'viewer'] as const
const node = (id: string, tenant: string, role: string, parentTenant?: string): PrincipalNode => ({
  id,
  tenant,
  role,
  anonymous: false,
  ...(parentTenant ? { parentTenant } : {}),
})
const ANON: PrincipalNode = { id: 'anon', tenant: 'public', role: 'anon', anonymous: true }
const build = (ps: readonly PrincipalNode[]): PrincipalTopologyGraph<PrincipalNode> =>
  buildPrincipalTopologyGraph(ps, { rankRole: rankOfRole })

/** Opaque tenant ids (deliberately not `org-*` shaped) x the 4 ordered roles. */
function grid(tenants: readonly string[], roles: readonly string[] = ROLES): PrincipalNode[] {
  return [...tenants.flatMap(t => roles.map(r => node(`${t}~${r}`, t, r))), ANON]
}
/** Order-insensitive structural fingerprint of the graph, with tenant labels mapped through `rename`. */
function fingerprint(
  g: PrincipalTopologyGraph<PrincipalNode>,
  rename: (t: string) => string = t => t,
): string[] {
  const id = (p: PrincipalNode | null): string => (p ? `${rename(p.tenant)}/${p.role}` : '-')
  return g.frames
    .map(f =>
      [
        rename(f.victimTenant),
        id(f.victimOwner),
        id(f.intraActor),
        [...f.crossAttackers.map(id)].sort().join(','),
        [...f.excludedAncestorTenants.map(rename)].sort().join(','),
      ].join('|'),
    )
    .sort()
}
function shuffled<T>(list: readonly T[], seed: number): T[] {
  const out = [...list]
  let s = seed
  for (let i = out.length - 1; i > 0; i -= 1) {
    s = (s * 1103515245 + 12345) % 2147483648
    const j = s % (i + 1)
    ;[out[i], out[j]] = [out[j]!, out[i]!]
  }
  return out
}

describe('PrincipalTopologyGraph — 3 tenants x 4 roles', () => {
  const tenants = ['northwind', 'contoso', 'initech']
  const g = build(grid(tenants))

  test('every tenant is a victim frame with owner, nearest-lower intra actor, and every other tenant as attacker', () => {
    assert.deepEqual(g.frames.map(f => f.victimTenant).sort(), [...tenants].sort())
    for (const f of g.frames) {
      assert.equal(f.victimOwner?.role, 'owner')
      assert.equal(f.victimOwner?.tenant, f.victimTenant)
      assert.equal(f.intraActor?.role, 'admin')
      assert.equal(f.intraActor?.tenant, f.victimTenant)
      assert.deepEqual(
        f.crossAttackers.map(a => a.tenant).sort(),
        tenants.filter(t => t !== f.victimTenant).sort(),
      )
      assert.ok(f.crossAttackers.every(a => a.role === 'owner'))
      assert.equal(f.crossAttacker, f.crossAttackers[0])
    }
    const pairs = g.pairs()
    assert.equal(pairs.length, tenants.length * (tenants.length - 1))
    assert.equal(
      new Set(pairs.map(p => `${p.victimTenant}>${p.attackerTenant}`)).size,
      pairs.length,
    )
    assert.equal(g.anon?.id, 'anon')
  })

  test('invariant under input permutation (byte-identical frames)', () => {
    const base = JSON.stringify(g.frames)
    for (const seed of [1, 7, 42, 1337])
      assert.equal(JSON.stringify(build(shuffled(grid(tenants), seed)).frames), base)
  })

  test('invariant under tenant relabeling (isomorphic graph, no label preference)', () => {
    const relabel: Record<string, string> = {
      northwind: 'zz-last',
      contoso: 'org-a',
      initech: 'aa-first',
    }
    const relabeled = build(
      shuffled(
        grid(tenants).map(p =>
          p.anonymous
            ? p
            : { ...p, tenant: relabel[p.tenant]!, id: `${relabel[p.tenant]}~${p.role}` },
        ),
        3,
      ),
    )
    assert.deepEqual(
      fingerprint(relabeled),
      fingerprint(g, t => relabel[t] ?? t),
    )
  })

  test('primary victim is chosen by structure, and follows its tenant through any relabeling', () => {
    // Only `initech` has an intra-tenant lower role; it must be primary under every labeling (no `org-a` pull).
    const ps = [
      node('n', 'northwind', 'owner'),
      node('c', 'contoso', 'owner'),
      node('i1', 'initech', 'owner'),
      node('i2', 'initech', 'member'),
      ANON,
    ]
    assert.equal(build(ps).primary?.victimTenant, 'initech')
    for (const labels of [
      ['org-a', 'org-b', 'org-c'],
      ['org-c', 'org-b', 'org-a'],
      ['b', 'a', 'c'],
    ]) {
      const map: Record<string, string> = {
        northwind: labels[0]!,
        contoso: labels[1]!,
        initech: labels[2]!,
      }
      assert.equal(
        build(ps.map(p => (p.anonymous ? p : { ...p, tenant: map[p.tenant]! }))).primary
          ?.victimTenant,
        map.initech,
      )
    }
  })
})

describe('PrincipalTopologyGraph — parent/child hierarchies', () => {
  // holding -> {east, west}; west -> west-lab. Ancestors legitimately reach descendants, so they never attack them.
  const ps = [
    ...ROLES.map(r => node(`holding~${r}`, 'holding', r)),
    ...ROLES.map(r => node(`east~${r}`, 'east', r, 'holding')),
    ...ROLES.map(r => node(`west~${r}`, 'west', r, 'holding')),
    ...ROLES.map(r => node(`lab~${r}`, 'west-lab', r, 'west')),
    ANON,
  ]
  const g = build(ps)

  test('every tenant is covered as a victim; ancestors are excluded attackers, descendants and siblings are not', () => {
    assert.deepEqual(g.frames.map(f => f.victimTenant).sort(), [
      'east',
      'holding',
      'west',
      'west-lab',
    ])
    const attackers = (t: string): string[] =>
      g
        .frameFor(t)!
        .crossAttackers.map(a => a.tenant)
        .sort()
    assert.deepEqual(attackers('holding'), ['east', 'west', 'west-lab'])
    assert.deepEqual(attackers('east'), ['west', 'west-lab'])
    assert.deepEqual(attackers('west'), ['east', 'west-lab'])
    assert.deepEqual(attackers('west-lab'), ['east'])
    assert.deepEqual(g.frameFor('west-lab')!.excludedAncestorTenants, ['holding', 'west'])
    assert.deepEqual(g.tenants.find(t => t.tenant === 'west-lab')!.ancestors, ['west', 'holding'])
    assert.ok(
      g
        .pairs()
        .every(
          p =>
            !g.tenants.find(t => t.tenant === p.victimTenant)!.ancestors.includes(p.attackerTenant),
        ),
    )
  })

  test('hierarchy is permutation-invariant and parent cycles fail closed', () => {
    assert.equal(JSON.stringify(build(shuffled(ps, 99)).frames), JSON.stringify(g.frames))
    const cyc = build([
      node('a1', 'alpha', 'owner', 'beta'),
      node('b1', 'beta', 'owner', 'alpha'),
      node('g1', 'gamma', 'owner'),
    ])
    assert.deepEqual(cyc.tenants.find(t => t.tenant === 'alpha')!.ancestors, ['beta'])
    assert.deepEqual(
      cyc.frameFor('alpha')!.crossAttackers.map(a => a.tenant),
      ['gamma'],
    )
  })

  test('parentTenant flows through the matrix-sweep persona topology', () => {
    const personas: MatrixSweepPersona[] = [
      { persona: 'p:owner', tenant: 'parentco', role: 'owner', anonymous: false },
      {
        persona: 'c:owner',
        tenant: 'childco',
        role: 'owner',
        anonymous: false,
        parentTenant: 'parentco',
      },
      {
        persona: 'c:member',
        tenant: 'childco',
        role: 'member',
        anonymous: false,
        parentTenant: 'parentco',
      },
    ]
    const g = buildMatrixSweepTopology(personas),
      child = g.frameFor('childco')!
    assert.equal(
      child.crossAttacker,
      null,
      'the parent tenant is never a cross-tenant attacker against its child',
    )
    assert.deepEqual(child.excludedAncestorTenants, ['parentco'])
    assert.equal(child.intraActor?.persona, 'c:member')
    // Primary must be cross-tenant capable: the child attacking its parent is a valid pair.
    assert.deepEqual(
      [g.primary?.victimTenant, g.primary?.crossAttacker?.persona],
      ['parentco', 'c:owner'],
    )
  })
})

describe('PrincipalTopologyGraph — opaque roles', () => {
  test('unordered roles never yield an intra-tenant actor; tenants stay victims', () => {
    const g = build([
      node('x1', 'acme', 'curator'),
      node('x2', 'acme', 'scribe'),
      node('y1', 'globex', 'curator'),
    ])
    assert.equal(g.frameFor('acme')!.intraActor, null)
    assert.equal(g.frameFor('acme')!.crossAttacker?.tenant, 'globex')
    assert.equal(g.frames.length, 2)
  })
})

describe('2-tenant parity with the legacy matrix-sweep pairs', () => {
  const legacyPrincipals: GridPrincipal[] = [
    {
      id: 'org_a_owner',
      tenantId: 'org-a',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: true,
    },
    {
      id: 'org_a_member',
      tenantId: 'org-a',
      role: 'member',
      privilegeTier: 'low',
      authState: 'active',
      multiTenant: true,
    },
    {
      id: 'org_b_owner',
      tenantId: 'org-b',
      role: 'owner',
      privilegeTier: 'high',
      authState: 'active',
      multiTenant: true,
    },
    {
      id: 'anon',
      tenantId: 'public',
      role: 'anon',
      privilegeTier: 'anon',
      authState: 'active',
      multiTenant: false,
    },
  ]

  test('confirm resolver keeps the legacy victim owner / intra / cross pair', () => {
    const a = resolveMatrixSweepActors(legacyPrincipals)
    assert.deepEqual(
      [a.victimOwner?.id, a.intraActor?.id, a.crossAttacker?.id, a.anon.id],
      ['org_a_owner', 'org_a_member', 'org_b_owner', 'anon'],
    )
  })

  test('the pair follows structure, not the org-a label, and is input-order invariant', () => {
    const swapped = legacyPrincipals.map(p =>
      p.tenantId === 'org-a'
        ? { ...p, tenantId: 'org-b' }
        : p.tenantId === 'org-b'
          ? { ...p, tenantId: 'org-a' }
          : p,
    )
    for (const list of [swapped, [...swapped].reverse()]) {
      const a = resolveMatrixSweepActors(list)
      assert.deepEqual(
        [a.victimOwner?.id, a.intraActor?.id, a.crossAttacker?.id],
        ['org_a_owner', 'org_a_member', 'org_b_owner'],
      )
      assert.equal(a.victimOwner?.tenant, 'org-b')
    }
  })

  test('resolveMatrixSweepActors and buildMatrixSweepTopology resolve the same primary frame', () => {
    const personas: readonly MatrixSweepPersona[] = [
      { persona: 'org-a:owner', tenant: 'org-a', role: 'owner', anonymous: false },
      { persona: 'org-a:member', tenant: 'org-a', role: 'member', anonymous: false },
      { persona: 'org-b:owner', tenant: 'org-b', role: 'owner', anonymous: false },
      { persona: 'anon', tenant: 'public', role: 'anon', anonymous: true },
    ]
    const frame = buildMatrixSweepTopology(personas).primary
    assert.deepEqual(
      [
        frame?.victimTenant,
        frame?.victimOwner?.persona,
        frame?.intraActor?.persona,
        frame?.crossAttacker?.persona,
      ],
      ['org-a', 'org-a:owner', 'org-a:member', 'org-b:owner'],
    )
  })
})

describe('check-principal-topology guard', () => {
  test('passes on the tree and rejects every legacy singleton-resolver shape', () => {
    assert.equal(checkPrincipalTopology().ok, true)
    const rules = (src: string, file = 'src/server/engine/autorize-replay.ts'): string[] =>
      [...new Set(scanPrincipalTopologySource(file, src).map(v => v.rule))].sort()
    const wired = 'resolveMatrixSweepActors(principals)\n'
    assert.deepEqual(
      rules(wired + "const v = authed.some(a => a.tenant === 'org-a') ? 'org-a' : ''"),
      ['tenant_label_literal', 'tenant_literal_compare'],
    )
    assert.deepEqual(rules(wired + "const o = ps.find(p => p.role === 'owner')"), [
      'role_literal_preference',
    ])
    assert.deepEqual(rules(wired + 'function selectVictimTenant() { return null }'), [
      'local_victim_resolver',
    ])
    assert.deepEqual(rules('const x = 1'), ['unwired_topology'])
    assert.deepEqual(rules(wired + "const anon = p.role === 'anon' || p.tenant === 'public'"), [])
    assert.deepEqual(
      rules(
        "export const SYNTHETIC_FALLBACK_PERSONAS = [{ tenant: 'org-a' }]",
        'src/server/engine/principal-topology.ts',
      ),
      [],
    )
    assert.deepEqual(rules("const SYNTHETIC_FALLBACK_PERSONAS = [{ tenant: 'org-a' }]\n" + wired), [
      'tenant_label_literal',
    ])
  })
})
