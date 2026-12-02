/**
 * Fast hermetic regression tests for Stream D (`agents/fix-gb-unblind-and-escalation`):
 *   Fix 1: `upsertProjectSpecRaw` JSON value-only redaction & YAML path-key preservation.
 *   Fix 2: `isPromotableCodeAuditFact` & `convertCodeAuditSuspectsToChainSteps` closure/refutation + `!sourceMounted` guards.
 *   Fix 3: Unconditional `revokedStale` detection + stopping read-only `viewer` from hijacking multi-hop Hop 1.
 *   Fix 4: Uncovered Operation × Persona-Tier Coverage Matrix.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { extractDeclaredOperations } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN_IDP = 'https://idp.service.example.invalid'


test('Fix 1: upsertProjectSpecRaw preserves OpenAPI JSON path keys (/oauth/token, /token, /keys, /secret) and YAML path lines while redacting real secret values', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_IDP], tier: 2 })
  const secretBearer = 'Bearer tok_live_supersecret_9876543210abcdef'
  const secretJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123'

  const rawJsonSpec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'Identity Service', version: '1.0.0', description: `Example header: ${secretBearer}` },
    paths: {
      '/oauth/token': {
        post: {
          summary: 'Issue OAuth token',
          description: `Sample token ${secretJwt}`,
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    token: { type: 'string', example: secretBearer },
                    client_secret: { type: 'string', example: 'sk_live_0123456789abcdef012345' },
                  },
                },
              },
            },
          },
        },
      },
      '/token': { post: { summary: 'Legacy token exchange', security: [] } },
      '/v1/keys': { get: { summary: 'List signing keys', security: [{ bearer: [] }] } },
      '/v1/secret': { get: { summary: 'Read vault entry', security: [{ bearer: [] }] } },
    },
  }, null, 2)

  const storedJson = storage.upsertProjectSpecRaw(run.projectId, {
    name: 'idp-openapi.json',
    kind: 'openapi',
    origin: ORIGIN_IDP,
    content: rawJsonSpec,
  })

  // Must remain valid JSON with all path keys and schema property names intact
  const parsed = JSON.parse(storedJson.content) as { info: { description: string }; paths: Record<string, unknown> }
  assert.deepEqual(Object.keys(parsed.paths).sort(), ['/oauth/token', '/token', '/v1/keys', '/v1/secret'])
  assert.ok(!storedJson.content.includes('tok_live_supersecret_9876543210abcdef'), 'bearer secret redacted')
  assert.ok(!storedJson.content.includes(secretJwt), 'JWT secret redacted')
  assert.ok(!storedJson.content.includes('sk_live_0123456789abcdef012345'), 'stripe-like secret redacted')
  assert.match(parsed.info.description, /\[redacted\]/i)

  const ops = extractDeclaredOperations({
    specs: [storedJson],
    approvedOrigins: [ORIGIN_IDP],
  })
  assert.deepEqual(
    ops.map(o => `${o.method} ${o.pathTemplate}`).sort(),
    ['GET /v1/keys', 'GET /v1/secret', 'POST /oauth/token', 'POST /token'],
    'all OpenAPI operations remain parseable after spec ingestion',
  )

  // YAML spec path-key lines are never mangled while secret values are redacted
  const rawYamlSpec = [
    'openapi: 3.0.3',
    'paths:',
    '  /oauth/token:',
    '    post:',
    `      description: Example ${secretBearer}`,
    '  "/token":',
    '    post:',
    '      summary: Token endpoint',
    '  /v1/keys/{id}:',
    '    get:',
    '      summary: Get key',
  ].join('\n')

  const storedYaml = storage.upsertProjectSpecRaw(run.projectId, {
    name: 'idp-openapi.yaml',
    kind: 'openapi',
    origin: ORIGIN_IDP,
    content: rawYamlSpec,
  })
  assert.ok(storedYaml.content.includes('  /oauth/token:'), 'unquoted YAML /oauth/token path key preserved')
  assert.ok(storedYaml.content.includes('  "/token":'), 'quoted YAML "/token" path key preserved')
  assert.ok(storedYaml.content.includes('  /v1/keys/{id}:'), 'parameterized YAML /v1/keys/{id} path key preserved')
  assert.ok(!storedYaml.content.includes('tok_live_supersecret_9876543210abcdef'), 'YAML secret value redacted')
  const yamlOps = extractDeclaredOperations({ specs: [storedYaml], approvedOrigins: [ORIGIN_IDP] })
  assert.equal(yamlOps.length, 3, 'all 3 YAML operations extracted cleanly')
})

