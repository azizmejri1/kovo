import assert from 'node:assert/strict'
import test from 'node:test'
import type { GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import type {
  AutorizeReplayRequest,
  AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  enrichMatrixSweepRoutes,
  runStaticObligationSweep,
} from '../src/server/engine/static-obligation-sweep.ts'

const ORIGIN = 'http://127.0.0.1:4777'

const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org-a:owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: true,
  },
  {
    id: 'org-b:owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: true,
  },
]

const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method,
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})

const SDL_OPS: readonly GraphqlSdlOperation[] = [
  { type: 'Query', field: 'projects', file: 'schema/core.graphql', line: 3 },
  { type: 'Query', field: 'webhooks', file: 'schema/metadata.graphql', line: 7 },
]

/** In-memory GraphQL host: 200 for every POST, recording which mount each operation was sent to. */
function gqlHost(): {
  readonly transport: AutorizeReplayTransport
  readonly sent: AutorizeReplayRequest[]
} {
  const sent: AutorizeReplayRequest[] = []
  let seq = 0
  const transport: AutorizeReplayTransport = async req => {
    sent.push(req)
    return {
      status: 200,
      hostExchangeId: `ex_gql_mount_${++seq}`,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { items: [{ id: 'obj_a_1' }] } }),
    }
  }
  return { transport, sent }
}

const mountsByField = (sent: readonly AutorizeReplayRequest[]): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const req of sent) {
    if (req.method !== 'POST' || !req.body) continue
    const parsed = JSON.parse(req.body) as { operationName?: string }
    const field = parsed.operationName?.replace(/^MatrixSeed_/, '').replace(/Conn$/, '')
    if (field) out[field] = req.pathAndQuery.split('?')[0]!
  }
  return out
}

test('route enrichment seeds both /graphql and a sibling /metadata mount when metadata-schema SDL is present', () => {
  const routes = enrichMatrixSweepRoutes({
    baseRoutes: [route('GET', '/')],
    primaryOrigin: ORIGIN,
    sdlOperations: SDL_OPS,
  })
  const posts = routes.filter(r => r.method === 'POST').map(r => r.pathTemplate)
  assert.ok(posts.includes('/graphql'))
  assert.ok(posts.includes('/metadata'))
})

test('route enrichment adds no /metadata mount when no metadata-schema SDL is present', () => {
  const routes = enrichMatrixSweepRoutes({
    baseRoutes: [route('GET', '/')],
    primaryOrigin: ORIGIN,
    sdlOperations: SDL_OPS.filter(op => !op.file.includes('metadata')),
  })
  assert.deepEqual(
    routes.filter(r => r.method === 'POST').map(r => r.pathTemplate),
    ['/graphql'],
  )
})

test('sweep sends metadata-schema queries to /metadata and core-schema queries to /graphql', async () => {
  const { transport, sent } = gqlHost()
  const result = await runStaticObligationSweep({
    vault: new CapturedWireVault(),
    personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
    principals: PRINCIPALS,
    routes: [route('GET', '/')],
    allowedOrigins: [ORIGIN],
    transport,
    sdlOperations: SDL_OPS,
  })
  assert.equal(result.activated, true)
  const mounts = mountsByField(sent)
  assert.equal(mounts.projects, '/graphql')
  assert.equal(mounts.webhooks, '/metadata')
})

test('sweep prefers GraphQL mounts observed live in the vault over static mount guesses', async () => {
  const vault = new CapturedWireVault()
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({
      query: 'query Viewer { currentUser { id } }',
      operationName: 'Viewer',
    }),
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ data: { currentUser: { id: 'u_a_1' } } }),
    personaLabel: 'org-a:owner',
  })
  const { transport, sent } = gqlHost()
  await runStaticObligationSweep({
    vault,
    personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
    principals: PRINCIPALS,
    routes: [route('GET', '/')],
    allowedOrigins: [ORIGIN],
    transport,
    sdlOperations: SDL_OPS,
  })
  const mounts = mountsByField(sent)
  assert.equal(mounts.projects, '/api/graphql')
  assert.equal(mounts.webhooks, '/metadata')
})
