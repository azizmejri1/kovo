/**
 * `floor-recipes.ts` facade split guard: the facade keeps the exact pre-split runtime surface, its
 * re-exports are the sibling modules' own bindings (no copies), and every recipe id still resolves
 * to a runnable definition through the facade's tables.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/verify/floor/floor-recipes.ts'
import * as speckind from '../src/server/verify/floor/floor-recipes-speckind.ts'
import * as types from '../src/server/verify/floor/floor-recipes-types.ts'
import type {
  Cut3FloorRecipeArgsMap,
  FloorRecipeArgsMap,
} from '../src/server/verify/floor/floor-recipes.ts'

const PRE_SPLIT_RUNTIME_EXPORTS = [
  'CUT3_FLOOR_RECIPE_IDS',
  'FLOOR_RECIPE_IDS',
  'MAX_FLOOR_RECIPE_STEPS',
  'MAX_RACE_BURST',
  'MIN_RACE_BURST',
  'RETIRED_FLOOR_RECIPE_IDS',
  'RETIRED_FLOOR_RECIPE_ID_SET',
  'brokerFloorRecipeDeps',
  'browserSinkEnvelopeFromSteps',
  'cut3FloorRecipe',
  'exchangeToFloorExchange',
  'floorRecipe',
  'isProtocolBrowserSpec',
  'runCut3Recipe',
  'runFloorRecipe',
  'wiredRecipeForSpecKind',
]

describe('floor-recipes facade split', () => {
  test('the facade exposes exactly the pre-split runtime exports', () => {
    assert.deepEqual(Object.keys(facade).sort(), PRE_SPLIT_RUNTIME_EXPORTS)
  })

  test('re-exported values are the sibling bindings themselves', () => {
    assert.equal(facade.CUT3_FLOOR_RECIPE_IDS, types.CUT3_FLOOR_RECIPE_IDS)
    assert.equal(facade.RETIRED_FLOOR_RECIPE_IDS, types.RETIRED_FLOOR_RECIPE_IDS)
    assert.equal(facade.RETIRED_FLOOR_RECIPE_ID_SET, types.RETIRED_FLOOR_RECIPE_ID_SET)
    assert.equal(facade.wiredRecipeForSpecKind, speckind.wiredRecipeForSpecKind)
  })

  test('every recipe id builds through the facade definition tables', () => {
    for (const id of facade.FLOOR_RECIPE_IDS) {
      const recipe = facade.floorRecipe(id, {} as FloorRecipeArgsMap[typeof id])
      assert.equal(recipe.id, id)
      assert.equal(typeof recipe.run, 'function')
    }
    for (const id of facade.CUT3_FLOOR_RECIPE_IDS) {
      const recipe = facade.cut3FloorRecipe(id, {} as Cut3FloorRecipeArgsMap[typeof id])
      assert.equal(recipe.id, id)
      assert.equal(typeof recipe.run, 'function')
    }
  })

  test('the moved spec-kind table keeps its wired rows', () => {
    const cases: Array<[string, string | null, string | null]> = [
      ['sql_boolean_diff', 'sqli', 'boolean_or_timing'],
      ['browser_chain', 'dom_xss', 'browser_sink'],
      ['http_chain', 'idor', 'access_boundary'],
      ['http_chain', 'csrf', 'persisted_mutation'],
      ['http_chain', 'secret_disclosure', 'disclosure'],
      ['http_chain', 'ssrf', 'oob_callback'],
      ['http_chain', 'injection', 'injection_fingerprint'],
      ['http_chain', 'path_traversal', null],
      ['unknown_kind', null, null],
    ]
    for (const [kind, vulnClass, expected] of cases) {
      assert.equal(facade.wiredRecipeForSpecKind(kind, vulnClass), expected, `${kind}/${vulnClass}`)
    }
  })
})
