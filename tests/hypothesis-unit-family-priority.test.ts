/**
 * Tier-0 `hyp/*` unit family-diversity priority (hermetic, <1s).
 *
 * Units drain strictly in plan order and a wall-clock stop drops the tail, so a bulk sink family (dozens of
 * `orm_tenant_scope` route clusters) must never starve a rare family with one or two units. The first wave holds one
 * unit of every family, rarest family first, even when the bulk family's members carry a higher structural risk.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  isHypothesisUnitModule,
  planSwarmWorkUnits,
  type SwarmSinkHypothesisRef,
} from '../src/server/engine/swarm-blackboard.ts'
import { orderHypothesisUnitsByFamilyDiversity } from '../src/server/engine/swarm-hypothesis-unit-order.ts'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'

const ORIGIN = 'http://app.test'

function hyp(
  id: string,
  family: string,
  kind: string,
  operationKey: string,
  unboundParams: readonly string[],
): SwarmSinkHypothesisRef {
  return { id, family, kind, operationKey, entrypointKind: 'http', hops: 0, unboundParams }
}

/** 51 bulk ORM-scope hypotheses (one route cluster each, high risk) + 1 auth + 2 expression + 1 SSRF (low risk). */
function mixedHypotheses(): SwarmSinkHypothesisRef[] {
  const bulk = Array.from({ length: 51 }, (_, i) =>
    hyp(`orm-${i}`, 'orm_tenant_scope', 'unscoped_orm_access', `http:GET /api/res${i}/{id}`, [
      'id',
      'teamId',
      'ownerId',
    ]),
  )
  return [
    ...bulk,
    hyp('auth-0', 'authentication', 'missing_authentication', 'http:POST /api/files/upload', []),
    hyp('expr-0', 'expression_eval', 'template_expression_eval', 'http:GET /bin/view/{page}', []),
    hyp('expr-1', 'expression_eval', 'template_expression_eval', 'http:POST /bin/preview', []),
    hyp('ssrf-0', 'outbound_ssrf', 'outbound_ssrf_sink', 'http:POST /api/webhooks/test', ['url']),
  ]
}

const familyOf = (module: string): string => module.split('/')[1] ?? ''

describe('hypothesis unit family-diversity priority', () => {
  it('places every rare family in the first wave, ahead of the bulk orm_tenant_scope units', () => {
    const units = planSwarmWorkUnits([ORIGIN], [], [], { hypotheses: mixedHypotheses() })
    const hypUnits = units.filter(u => isHypothesisUnitModule(u.module))
    // Every distinct (family x route cluster) is planned exactly once: nothing is dropped by the re-order.
    assert.equal(hypUnits.length, 51 + 1 + 2 + 1)
    assert.equal(new Set(hypUnits.map(u => u.module)).size, hypUnits.length)

    const firstWave = hypUnits.slice(0, 4).map(u => familyOf(u.module))
    // Rarest family first; the bulk family's single best unit closes the first wave.
    assert.deepEqual(firstWave.slice(0, 2).sort(), ['authentication', 'outbound_ssrf'])
    assert.equal(firstWave[2], 'expression_eval')
    assert.equal(firstWave[3], 'orm_tenant_scope')

    const indexOf = (family: string) => hypUnits.findIndex(u => familyOf(u.module) === family)
    const secondOrm = hypUnits.findIndex(
      (u, i) => i > indexOf('orm_tenant_scope') && familyOf(u.module) === 'orm_tenant_scope',
    )
    for (const rare of ['authentication', 'expression_eval', 'outbound_ssrf'])
      assert.ok(indexOf(rare) < secondOrm, `${rare} must precede the bulk orm queue`)
    // Both expression_eval units land before the bulk tail (round 1 starts with the remaining rare unit).
    const exprIdx = hypUnits.flatMap((u, i) =>
      familyOf(u.module) === 'expression_eval' ? [i] : [],
    )
    assert.deepEqual(exprIdx, [2, 4])
    assert.ok(
      hypUnits.find(u => u.module.includes('/api/files'))?.module.startsWith('hyp/authentication/'),
    )
  })

  it('keeps the riskiest unit first within a family and is deterministic', () => {
    const groups = [
      { module: 'hyp/q/a', family: 'q', risk: 1, ids: 1 },
      { module: 'hyp/q/b', family: 'q', risk: 5, ids: 1 },
      { module: 'hyp/q/c', family: 'q', risk: 5, ids: 3 },
      { module: 'hyp/z/a', family: 'z', risk: 0, ids: 1 },
    ]
    const order = orderHypothesisUnitsByFamilyDiversity(groups).map(g => g.module)
    assert.deepEqual(order, ['hyp/z/a', 'hyp/q/c', 'hyp/q/b', 'hyp/q/a'])
    assert.deepEqual(
      orderHypothesisUnitsByFamilyDiversity([...groups].reverse()).map(g => g.module),
      order,
    )
    assert.deepEqual(orderHypothesisUnitsByFamilyDiversity([]), [])
  })

  it('a single-family plan keeps the plain risk order', () => {
    const units = planSwarmWorkUnits([ORIGIN], [], [], {
      hypotheses: [
        hyp('a', 'query_injection', 'dynamic_sql_query', 'http:GET /low', []),
        hyp('b', 'query_injection', 'dynamic_sql_query', 'http:GET /high', ['q', 'sort']),
      ],
    })
    const hypUnits = units.filter(u => isHypothesisUnitModule(u.module)).map(u => u.module)
    assert.deepEqual(hypUnits, ['hyp/query_injection/high', 'hyp/query_injection/low'])
  })
})

/** Full compiled hypothesis (the AppKnowledgeIndex surface shape). */
function compiled(
  id: string,
  family: CompiledSinkHypothesis['family'],
  kind: CompiledSinkHypothesis['kind'],
  operationKey: string,
  unboundParams: readonly string[],
): CompiledSinkHypothesis {
  return {
    ...hyp(id, family, kind, operationKey, unboundParams),
    family,
    kind,
    entrypointKind: 'http',
    file: 'src/a.ts',
    line: 1,
    entrypointFile: 'src/a.ts',
    entrypointLine: 1,
    codeSlice: '',
    suggestedOracle: kind,
    summary: `${kind} lead`,
  }
}

describe('sink hypothesis surface family-diversity order', () => {
  it('ranks a lone missing_authentication lead first on the surface, Turn-1 briefing and architecture map', () => {
    // 50 bulk ORM rows at risk 7 (2 unbound x2 + depth 3) vs one CWE-306 lead at risk 3 (no unbound names).
    const orm = Array.from({ length: 50 }, (_, i) =>
      compiled(
        `orm-${String(i).padStart(2, '0')}`,
        'orm_tenant_scope',
        'unscoped_orm_access',
        `http:GET /api/r${i}/{id}`,
        ['id', 'teamId'],
      ),
    )
    const auth = compiled(
      'auth-0',
      'authentication',
      'missing_authentication',
      'http:POST /api/uploads/pdf',
      [],
    )
    const index = buildAppKnowledgeIndex({
      routes: [],
      staticSurface: {
        routeIr: [],
        sinkHypotheses: [...orm, auth],
        serverActions: { sourceOnly: [] },
      },
    })
    const hs = index.surface.sinkHypotheses
    assert.equal(hs.length, 51, 'nothing dropped by the re-order')
    assert.equal(hs[0]!.kind, 'missing_authentication')
    // Within the bulk family the order stays risk desc then id (byte-stable).
    assert.deepEqual(
      hs.slice(1, 4).map(h => h.id),
      ['orm-00', 'orm-01', 'orm-02'],
    )
    for (const [name, text] of [
      ['turnOneBriefing', index.turnOneBriefing],
      ['architectureMap', index.architectureMap],
    ] as const) {
      const authAt = text.indexOf('missing_authentication http:POST /api/uploads/pdf')
      const ormAt = text.indexOf('unscoped_orm_access')
      assert.ok(authAt >= 0, `${name} lists the CWE-306 lead`)
      assert.ok(
        ormAt < 0 || authAt < ormAt,
        `${name} lists the CWE-306 lead before the bulk ORM rows`,
      )
    }
  })
})
