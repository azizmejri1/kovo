/**
 * `discovery/providers/phase0-sibling-verbs.ts` is a backward-compatible facade over cohesive sibling
 * modules (`-types`, `-routes`, `-probe`). These checks pin the facade's public surface and smoke the
 * lifted route-family extraction and probe helpers. Layer/cycle rules are enforced by the static gates.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import type {
  DiscoveredSiblingVerbEndpoint,
  ExtractSiblingVerbOptions,
  Phase0SiblingVerbPassParams,
  ProbeSiblingVerbParams,
  ProbeSiblingVerbResult,
  SiblingVerbCandidate,
  SiblingVerbEndpointInput,
  SiblingVerbOriginIds,
  SiblingVerbOriginSnapshot,
  SiblingVerbOriginState,
} from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  extractPathFromProbedKey,
  selectLowPrivilegePersona,
} from '../src/server/discovery/providers/phase0-sibling-verbs-probe.ts'
import {
  collectObservedVerbState,
  normalizeOriginSafe,
} from '../src/server/discovery/providers/phase0-sibling-verbs-routes.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type Phase0SiblingVerbsFacadeTypes = [
  DiscoveredSiblingVerbEndpoint,
  ExtractSiblingVerbOptions,
  Phase0SiblingVerbPassParams,
  ProbeSiblingVerbParams,
  ProbeSiblingVerbResult,
  SiblingVerbCandidate,
  SiblingVerbEndpointInput,
  SiblingVerbOriginIds,
  SiblingVerbOriginSnapshot,
  SiblingVerbOriginState,
]

const ORIGIN = 'https://app.example.test'

describe('phase0-sibling-verbs facade split', () => {
  test('facade keeps the exact pre-split runtime export surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'extractSiblingVerbCandidates',
      'probeSiblingVerbCandidates',
      'runPhase0SiblingVerbPass',
    ])
  })

  test('route-family extraction still transfers observed verbs to sibling families', () => {
    const candidates = facade.extractSiblingVerbCandidates({
      endpoints: [
        { origin: ORIGIN, method: 'PATCH', path: '/v1/orders/:id/rebind' },
        { origin: ORIGIN, method: 'POST', path: '/v1/payouts/:id/approve' },
      ],
      observedConcretePathsByOrigin: {
        [ORIGIN]: ['/v1/orders/ord_11/rebind', '/v1/payouts/pay_22/approve'],
      },
    })
    assert.deepEqual(candidates.map(c => c.concretePath).sort(), [
      '/v1/orders/ord_11/approve',
      '/v1/payouts/pay_22/rebind',
    ])
    const state = collectObservedVerbState(
      { endpoints: [{ origin: `${ORIGIN}/x`, method: 'GET', path: '/v1/orders/1/rebind' }] },
      null,
    )
    assert.deepEqual([...state.familiesByOrigin.keys()], [ORIGIN])
  })

  test('lifted helpers keep their pre-split contracts', () => {
    assert.equal(normalizeOriginSafe(`${ORIGIN}/a?b=1`), ORIGIN)
    assert.equal(normalizeOriginSafe('not a url'), null)
    assert.equal(extractPathFromProbedKey(`${ORIGIN} GET /v1/orders/1`), '/v1/orders/1')
    assert.equal(extractPathFromProbedKey('GET /v1/orders'), null)
    assert.equal(
      selectLowPrivilegePersona(['alice'], { tier: 1 } as unknown as Grant, ORIGIN, 'alice'),
      undefined,
    )
  })
})
