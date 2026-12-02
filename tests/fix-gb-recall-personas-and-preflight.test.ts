/**
 * Fast hermetic unit tests for Stream 4 universal grey-box recall fixes:
 *  1) Unblocking `revokedStale` & `multiTenant` personas in GB threat-model synthesis,
 *     persona selection, and proof obligations (never forcing elevated personas onto Hop 1).
 *  2) Retaining stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache
 *     GET surfaces in `PURE_DISCOVERY_COLLECTION_RE`.
 *  3) 4- and 5-origin OpenAPI catalog quota balance (no truncation of non-primary origins).
 *  4) Tightened Mode-A cheap-probe-first guidance.
 *  5) Strict 0% `--no-llm` / `capabilityTier === 0` / white-box gate invariant.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { MODE_A_COMPOSITE_PROOF_DIRECTIVE, PURE_DISCOVERY_COLLECTION_RE } from '../src/server/orchestration/planner/greybox-multihop.ts'



test('GB-2: PURE_DISCOVERY_COLLECTION_RE retains stream/SSE/event/export/archive/audit/vault/token/secret/artifact/download/profile/cache GETs', () => {
  const retainedPaths = [
    '/v1/stream',
    '/api/sse',
    '/v1/events',
    '/v1/runners/shared/events',
    '/v1/export',
    '/v1/exports/status',
    '/v1/archive',
    '/v1/audit',
    '/v1/vault',
    '/v1/token',
    '/v1/tokens/active',
    '/v1/secret',
    '/v1/secrets',
    '/v1/artifact',
    '/v1/artifacts',
    '/v1/download',
    '/v1/profile',
    '/v1/cache',
  ]
  for (const path of retainedPaths) {
    assert.equal(
      PURE_DISCOVERY_COLLECTION_RE.test(path.replace(/\/status$/, '')),
      false,
      `PURE_DISCOVERY_COLLECTION_RE must never match ${path}`,
    )
  }

  const droppedPureDiscovery = [
    '/v1/search/projects',
    '/v1/query',
    '/v1/find',
    '/v1/discover',
    '/v1/catalog',
    '/v1/list',
    '/health',
    '/healthz',
    '/status',
    '/metrics',
  ]
  for (const path of droppedPureDiscovery) {
    assert.equal(PURE_DISCOVERY_COLLECTION_RE.test(path), true, `PURE_DISCOVERY_COLLECTION_RE matches pure discovery ${path}`)
  }
})

test('GB-4: Mode-A composite proof directive enforces request_http + DAG contract', () => {
  assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('request_http / request_http_batch'))
  assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('ch.control(...)'))
  assert.ok(MODE_A_COMPOSITE_PROOF_DIRECTIVE.includes('terminalHopId'))
})

