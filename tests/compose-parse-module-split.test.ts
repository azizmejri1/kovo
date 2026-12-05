/**
 * Compose parser module split: the `compose-parse.ts` facade must stay a drop-in surface over the
 * `core/compose/` sub-modules (same class identity, same limits, same fail-closed behavior).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  COMPOSE_PARSER_LIMITS,
  ComposeParseError,
  isValidOciImageReference,
  parseCompose,
  parseComposeDocument,
  parseYamlSubset,
  validateOciImageReference,
} from '../src/server/compose-parse.ts'
import {
  MAX_ANCHORS,
  MAX_EXPANDED_NODES,
  MAX_FLOW_ITEMS,
  MAX_SCALAR_LENGTH,
} from '../src/server/core/compose/compose-parse-limits.ts'
import { validateOciImageReference as subModuleValidateOci } from '../src/server/core/compose/compose-parse-oci.ts'
import { ComposeParseError as SubModuleComposeParseError } from '../src/server/core/compose/compose-parse-types.ts'

test('facade re-exports the sub-module class and validator identities', () => {
  assert.equal(ComposeParseError, SubModuleComposeParseError)
  assert.equal(validateOciImageReference, subModuleValidateOci)
  assert.equal(parseCompose, parseComposeDocument)
})

test('COMPOSE_PARSER_LIMITS mirrors the shared limits module', () => {
  assert.deepEqual(COMPOSE_PARSER_LIMITS, {
    maxBytes: 262_144,
    maxLines: 4_000,
    maxDepth: 16,
    maxAnchors: MAX_ANCHORS,
    maxFlowItems: MAX_FLOW_ITEMS,
    maxScalarLength: MAX_SCALAR_LENGTH,
    maxExpandedNodes: MAX_EXPANDED_NODES,
  })
})

test('parses anchors, merge keys, flow collections and interpolation across the split modules', () => {
  const doc = parseComposeDocument(
    [
      'x-base: &base',
      '  image: nginx:1.27',
      '  expose: [80]',
      'services:',
      '  web:',
      '    <<: *base',
      '    environment: { MODE: "${MODE:-dev}" }',
      '    depends_on: [db]',
      '  db:',
      '    image: postgres@sha256:' + 'a'.repeat(64),
      '    healthcheck:',
      '      test: ["CMD", "true"]',
      '      interval: 5s',
    ].join('\n'),
    { env: { MODE: 'prod' } },
  )
  const web = doc.services.find(s => s.name === 'web')
  assert.equal(web?.normalized.image, 'nginx:1.27')
  assert.deepEqual(web?.normalized.expose, [80])
  assert.deepEqual(web?.normalized.environment, { MODE: 'prod' })
  assert.deepEqual(web?.normalized.dependsOn, ['db'])
  assert.equal(doc.services.find(s => s.name === 'db')?.normalized.healthcheck?.intervalMs, 5_000)
})

test('fails closed with ComposeParseError from every sub-module stage', () => {
  assert.throws(() => parseYamlSubset(''), ComposeParseError)
  assert.throws(() => parseYamlSubset('a: [1, 2'), ComposeParseError)
  assert.throws(() => parseYamlSubset('a: *missing'), ComposeParseError)
  assert.throws(
    () => parseComposeDocument('services:\n  web:\n    image: "UPPER/Case"\n'),
    ComposeParseError,
  )
  assert.throws(
    () => parseComposeDocument('services:\n  web:\n    extends: base\n'),
    ComposeParseError,
  )
  assert.equal(isValidOciImageReference('ghcr.io/org/app:1.0'), true)
  assert.equal(validateOciImageReference('bad image').ok, false)
})
