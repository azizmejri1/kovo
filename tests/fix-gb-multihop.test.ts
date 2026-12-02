/**
 * Fast hermetic unit tests for universal LLM-driven grey-box multi-hop synthesis,
 * World Graph OpenAPI/capability projection, Mode-A composite proof brief parity,
 * structured low-priv persona ordering, and strike-1 preflight / composite rejection hints.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import {
  buildWorldGraphSnapshot,
  collectOpenChainHypotheses,
} from '../src/server/discovery/graph/world-graph.ts'

const ORIGIN_API = 'https://api.example.invalid'
const ORIGIN_SVC = 'https://worker.example.invalid'

const SAMPLE_OPENAPI = JSON.stringify({
  openapi: '3.0.3',
  security: [{ bearerAuth: [] }],
  components: {
    schemas: {
      JobCreate: { type: 'object', properties: { targetOrg: { type: 'string' }, exportFormat: { type: 'string' } } },
    },
  },
  paths: {
    '/v1/jobs': {
      post: {
        parameters: [{ name: 'tenantId', in: 'query' }],
        requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/JobCreate' } } } },
      },
    },
    '/v1/jobs/{jobId}/ticket': {
      get: {
        security: [],
        parameters: [{ name: 'jobId', in: 'path' }],
      },
    },
  },
})

test('Pillar 1: chain_hypothesis facts surface as open chains; white-box World Graph omits declaredOperations', async t => {
  const { storage } = makeStore(t, 'kovo-gb-mh-p1-')
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_SVC], tier: 2 })
  const asset = run.candidates.find(c => c.origin === ORIGIN_API)!
  const worker = storage.makeWorker(run, 'investigation', asset, 'probe', 'grey-box seed', { sourceOrigins: [ORIGIN_API] })

  const chainFact = storage.addFact(run, worker, {
    kind: 'note',
    origin: ORIGIN_API,
    summary: 'Chain hypothesis: Job mint to internal export | Hop 1 (POST /v1/jobs) -> Hop 2 (GET /v1/jobs/:jobId/token) -> Hop 3 (POST /internal/export)',
    data: {
      subkind: 'chain_hypothesis',
      hypothesis: 'Hop 1 (POST /v1/jobs) -> Hop 2 (GET /v1/jobs/:jobId/token) -> Hop 3 (POST /internal/export)',
    },
    sourceOrigins: [ORIGIN_API, ORIGIN_SVC],
  })

  const openForHold = collectOpenChainHypotheses(storage, run)
  assert.ok(openForHold.some(c => c.id === chainFact.id && c.declaredHops === 3), 'collectOpenChainHypotheses includes chain_hypothesis')

  // White-box mode (programGraph provided) omits grey-box declaredOperations
  const wb = buildWorldGraphSnapshot({
    runId: run.id,
    approvedOrigins: [ORIGIN_API],
    endpoints: [{ origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/jobs' }],
    exchanges: [],
    specs: [{ name: 'api', kind: 'openapi', origin: ORIGIN_API, content: SAMPLE_OPENAPI }],
    programGraph: { routes: [], nodes: [], edges: [] },
  })
  assert.equal(wb.declaredOperations, undefined)
})

