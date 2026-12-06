// Polyglot Plane-1 Autorize sweep: GraphQL (`POST /graphql`), tRPC SuperJSON (`GET /api/trpc/envelope.get`),
// and REST cross-tenant write (`PATCH /tasks/:id` + causal readback) must each confirm through the untouched
// kernel on a vulnerable twin and stay at 0 FP on the clean twin, plus code-first GraphQL suffix parsing.
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import {
  MAX_SUFFIX_GRAPHQL_OPERATIONS,
  deriveSuffixGraphqlOperations,
  parseGraphqlOperationSuffix,
  withSuffixGraphqlOperations,
} from '../src/server/engine/matrix-sweep-graphql-ops.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'

const PRINCIPALS: readonly GridPrincipal[] = [
  {
    id: 'org_a_owner',
    role: 'owner',
    tenantId: 'org-a',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_a_member',
    role: 'member',
    tenantId: 'org-a',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org_b_owner',
    role: 'owner',
    tenantId: 'org-b',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    role: 'anon',
    tenantId: 'public',
    privilegeTier: 'anon',
    authState: 'unverified',
    multiTenant: false,
  },
]
type Actor = { readonly id: string; readonly tenant: string; readonly anon: boolean }
type Handler = (
  req: IncomingMessage,
  res: ServerResponse,
  actor: Actor,
  url: URL,
  body: string,
) => void
type SeedCall = {
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}

const route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`,
  origin,
  method,
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})
const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
function actorOf(req: IncomingMessage): Actor {
  const p = String(req.headers['x-test-principal'] ?? 'anon')
  if (p === 'org_a_owner' || p === 'org_a_member') return { id: p, tenant: 'org-a', anon: false }
  if (p === 'org_b_owner') return { id: p, tenant: 'org-b', anon: false }
  return { id: 'anon', tenant: 'public', anon: true }
}

async function runPolyglotAutorize(handler: Handler, seeds: readonly SeedCall[], runId: string) {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c))
    try {
      handler(
        req,
        res,
        actorOf(req),
        new URL(req.url ?? '/', 'http://127.0.0.1'),
        Buffer.concat(chunks).toString('utf8'),
      )
    } catch {
      sendJson(res, 400, { error: 'bad_request' })
    }
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const sent: string[] = []
  let n = 0
  const transport: AutorizeReplayTransport = async req => {
    sent.push(
      `${req.persona ?? 'anon'} ${req.method} ${req.pathAndQuery}${req.body ? ` ${req.body}` : ''}`,
    )
    const resp = await fetch(`${origin}${req.pathAndQuery}`, {
      method: req.method,
      headers: { ...req.headers, 'x-test-principal': req.persona ?? 'anon' },
      ...(req.body !== undefined && req.method !== 'GET' ? { body: req.body } : {}),
    })
    const responseHeaders: Record<string, string> = {}
    resp.headers.forEach((v, k) => {
      responseHeaders[k.toLowerCase()] = v
    })
    return {
      status: resp.status,
      hostExchangeId: `ex_${++n}`,
      responseHeaders,
      responseBody: await resp.text(),
    }
  }
  try {
    const vault = new CapturedWireVault()
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    for (const s of seeds) {
      const headers = {
        accept: 'application/json',
        ...(s.body ? { 'content-type': 'application/json' } : {}),
        ...s.headers,
      }
      const r = await transport({
        origin,
        method: s.method,
        pathAndQuery: s.path,
        headers,
        ...(s.body ? { body: s.body } : {}),
        persona: 'org_a_owner',
      })
      assert.ok(r)
      const frame = vault.record({
        origin,
        method: s.method,
        path: s.path,
        requestHeaders: headers,
        ...(s.body ? { requestBody: s.body } : {}),
        responseStatus: r.status,
        responseHeaders: r.responseHeaders,
        responseBody: r.responseBody,
        personaLabel: 'org_a_owner',
        hostExchangeId: r.hostExchangeId,
      })
      if (frame) ledger.ingestCapturedFrame(frame)
    }
    const personas = new Map<string, ResolvedPersona>(
      PRINCIPALS.filter(p => p.id !== 'anon').map(p => [
        p.id,
        {
          id: p.id,
          handle: p.id,
          tenantRef: p.tenantId,
          originAllowlist: [origin],
        } as unknown as ResolvedPersona,
      ]),
    )
    const replay = await executeAutorizeReplay({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      personas,
      allowedOrigins: [origin],
      transport,
    })
    const entityFactory = getRunCanaryRegistry(runId).createFactory({
      ledger,
      allowedOrigins: [origin],
      transport: async req => {
        const r = await transport({
          origin: req.origin,
          method: req.method,
          pathAndQuery: req.path,
          headers: req.headers,
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.principalId ? { persona: req.principalId } : {}),
        })
        if (!r) return { status: 0, exchangeId: '', headers: {}, bodyText: '' }
        return {
          status: r.status,
          exchangeId: r.hostExchangeId,
          headers: r.responseHeaders,
          bodyText: r.responseBody,
        }
      },
    })
    const confirm = await confirmAutorizeAnomalies({
      anomalies: replay.anomalies,
      vault,
      principals: PRINCIPALS,
      transport,
      entityFactory,
      canaryRunId: runId,
    })
    return {
      confirmed: confirm.confirmed.map(o => ({
        oracleId: o.oracleId,
        vulnClass: o.vulnClass,
        method: o.method,
        path: o.path,
      })),
      sent,
      anomalies: replay.anomalies.length,
    }
  } finally {
    await new Promise<void>(r => server.close(() => r()))
  }
}

// (a) GraphQL BOLA (`POST /graphql`: `companies` list anchor + `company(id)` detail read)
function graphqlApp(vulnerable: boolean): Handler {
  const companies = new Map<string, { id: string; name: string; workspaceId: string }>([
    [
      '3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1',
      {
        id: '3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1',
        name: 'Alpha Confidential Account',
        workspaceId: 'org-a',
      },
    ],
    [
      '7b2d4e6f-1c3a-4d8e-8f90-b2b2b2b2b2b2',
      { id: '7b2d4e6f-1c3a-4d8e-8f90-b2b2b2b2b2b2', name: 'Beta Account', workspaceId: 'org-b' },
    ],
  ])
  return (req, res, actor, url, raw) => {
    if (req.method !== 'POST' || url.pathname !== '/graphql')
      return sendJson(res, 404, { error: 'not_found' })
    if (actor.anon)
      return sendJson(res, 200, {
        data: null,
        errors: [{ message: 'Unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }],
      })
    const body = JSON.parse(raw) as { query?: string; variables?: Record<string, unknown> },
      q = String(body.query ?? '')
    if (/\bcompanies\b/.test(q))
      return sendJson(res, 200, {
        data: { companies: [...companies.values()].filter(c => c.workspaceId === actor.tenant) },
      })
    if (/\bcompany\s*\(/.test(q)) {
      const c = companies.get(String(body.variables?.id ?? ''))
      if (!c)
        return sendJson(res, 200, {
          data: { company: null },
          errors: [{ message: 'Not found', extensions: { code: 'NOT_FOUND' } }],
        })
      if (!vulnerable && c.workspaceId !== actor.tenant) {
        return sendJson(res, 200, {
          data: { company: null },
          errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
        })
      }
      return sendJson(res, 200, { data: { company: c } })
    }
    return sendJson(res, 200, { errors: [{ message: 'Unknown operation' }] })
  }
}

// (b) tRPC SuperJSON by-id read (`envelope.find` list anchor + `envelope.get` detail read)
function trpcApp(vulnerable: boolean): Handler {
  const envelopes = new Map<string, { id: string; title: string; teamId: string }>([
    ['envelope_qx7k2m9a', { id: 'envelope_qx7k2m9a', title: 'Alpha NDA Draft', teamId: 'org-a' }],
    ['envelope_zp4w8n3c', { id: 'envelope_zp4w8n3c', title: 'Beta Contract', teamId: 'org-b' }],
  ])
  const err = (res: ServerResponse, status: number, code: string): void =>
    sendJson(res, status, {
      error: { json: { message: code, code: -32000, data: { code, httpStatus: status } } },
    })
  return (req, res, actor, url) => {
    if (actor.anon) return err(res, 401, 'UNAUTHORIZED')
    if (req.method === 'GET' && url.pathname === '/api/trpc/envelope.find') {
      const data = [...envelopes.values()].filter(e => e.teamId === actor.tenant)
      return sendJson(res, 200, { result: { data: { json: { data, count: data.length } } } })
    }
    if (req.method === 'GET' && url.pathname === '/api/trpc/envelope.get') {
      const input = JSON.parse(url.searchParams.get('input') ?? '{}') as {
        json?: { envelopeId?: unknown }
      }
      const env = envelopes.get(String(input.json?.envelopeId ?? ''))
      if (!env) return err(res, 404, 'NOT_FOUND')
      if (!vulnerable && env.teamId !== actor.tenant) return err(res, 404, 'NOT_FOUND')
      return sendJson(res, 200, { result: { data: { json: env } } })
    }
    return err(res, 404, 'NOT_FOUND')
  }
}

// (c) REST cross-tenant write (`PATCH /tasks/:id` + causal readback `GET /tasks/:id`)
function restWriteApp(vulnerable: boolean): Handler {
  const tasks = new Map<string, { id: string; title: string; tenant: string }>([
    ['task_a_0001', { id: 'task_a_0001', title: 'Alpha kickoff', tenant: 'org-a' }],
    ['task_b_0002', { id: 'task_b_0002', title: 'Beta kickoff', tenant: 'org-b' }],
  ])
  return (req, res, actor, url, raw) => {
    if (actor.anon) return sendJson(res, 401, { error: 'unauthorized' })
    const m = /^\/tasks\/([^/]+)$/.exec(url.pathname)
    if (!m) return sendJson(res, 404, { error: 'not_found' })
    const row = tasks.get(m[1]!)
    if (!row) return sendJson(res, 404, { error: 'not_found' })
    if (req.method === 'GET') {
      if (row.tenant !== actor.tenant) return sendJson(res, 403, { error: 'forbidden' })
      return sendJson(res, 200, row)
    }
    if (req.method === 'PATCH') {
      if (!vulnerable && row.tenant !== actor.tenant)
        return sendJson(res, 403, { error: 'forbidden' })
      const body = JSON.parse(raw || '{}') as { title?: string }
      if (typeof body.title === 'string') row.title = body.title
      return sendJson(res, 200, row)
    }
    return sendJson(res, 405, { error: 'method_not_allowed' })
  }
}

const SCENARIOS = [
  {
    name: 'GraphQL BOLA (POST /graphql company)',
    app: graphqlApp,
    seeds: [
      {
        method: 'POST',
        path: '/graphql',
        body: JSON.stringify({ query: 'query Companies { companies { id name } }' }),
      },
      {
        method: 'POST',
        path: '/graphql',
        body: JSON.stringify({
          query: 'query Company($id: ID!) { company(id: $id) { id name } }',
          variables: { id: '3f1c2a9e-0b7d-4c55-9a51-a1a1a1a1a1a1' },
        }),
      },
    ] as readonly SeedCall[],
    expect: { method: 'POST', path: '/graphql', vulnClass: 'cross_tenant_data_access' },
  },
  {
    name: 'tRPC SuperJSON BOLA (GET /api/trpc/envelope.get { envelopeId })',
    app: trpcApp,
    seeds: [
      { method: 'GET', path: '/api/trpc/envelope.find' },
      {
        method: 'GET',
        path: `/api/trpc/envelope.get?input=${encodeURIComponent(JSON.stringify({ json: { envelopeId: 'envelope_qx7k2m9a' } }))}`,
      },
    ] as readonly SeedCall[],
    expect: {
      method: 'GET',
      path: '/api/trpc/envelope.get',
      vulnClass: 'cross_tenant_data_access',
    },
  },
  {
    name: 'REST cross-tenant write (PATCH /tasks/:id + GET /tasks/:id)',
    app: restWriteApp,
    seeds: [
      {
        method: 'PATCH',
        path: '/tasks/task_a_0001',
        body: JSON.stringify({ title: 'Baseline update' }),
      },
      { method: 'GET', path: '/tasks/task_a_0001' },
    ] as readonly SeedCall[],
    expect: { method: 'PATCH', path: '/tasks/task_a_0001', vulnClass: 'cross_tenant_write' },
  },
] as const

test('polyglot Plane-1 Autorize: 3/3 vulnerable twins confirm through the kernel, 0/3 clean twins FP', async t => {
  const tally = { tp: 0, fp: 0 }
  for (let i = 0; i < SCENARIOS.length; i += 1) {
    const s = SCENARIOS[i]!
    const vuln = await runPolyglotAutorize(s.app(true), s.seeds, `run-poly-vuln-${i}`)
    const hit = vuln.confirmed.find(
      c =>
        c.oracleId === 'tenancy_canary' &&
        c.method === s.expect.method &&
        (c.path.split('?')[0] ?? '') === s.expect.path &&
        c.vulnClass === s.expect.vulnClass,
    )
    if (hit) tally.tp += 1
    else
      t.diagnostic(
        `[${s.name}] anomalies=${vuln.anomalies} confirmed=${JSON.stringify(vuln.confirmed)}`,
      )
    const clean = await runPolyglotAutorize(s.app(false), s.seeds, `run-poly-clean-${i}`)
    if (clean.confirmed.length > 0)
      t.diagnostic(`[${s.name}] clean-twin FP: ${JSON.stringify(clean.confirmed)}`)
    tally.fp += clean.confirmed.length
  }
  assert.deepEqual(tally, { tp: 3, fp: 0 })
})

test('code-first GraphQL suffix parsing: `#gql:<kind>:<fields>` + bare `#<opName>` on GraphQL transports only', () => {
  assert.deepEqual(parseGraphqlOperationSuffix('/graphql#gql:query:company,companies'), {
    transportPath: '/graphql',
    ops: [
      { type: 'Query', field: 'company' },
      { type: 'Query', field: 'companies' },
    ],
  })
  assert.deepEqual(parseGraphqlOperationSuffix('/metadata#deleteTwoFactorAuthenticationMethod'), {
    transportPath: '/metadata',
    ops: [{ type: 'Mutation', field: 'deleteTwoFactorAuthenticationMethod' }],
  })
  assert.deepEqual(parseGraphqlOperationSuffix('/api/graphql#currentWorkspace')?.ops, [
    { type: 'Query', field: 'currentWorkspace' },
  ])
  assert.deepEqual(
    parseGraphqlOperationSuffix('/graphql#settings')?.ops,
    [{ type: 'Query', field: 'settings' }],
    'a verb prefix must end at a word boundary',
  )
  for (const raw of [
    '/settings#next-action:abc',
    '/api/items#anchor',
    '/graphql#gql:subscription:onX',
    '/graphql#__schema',
    '/graphql#',
    '/graphql',
    '#gql:query:x',
    '/graphql#gql:query:bad-name',
  ])
    assert.equal(parseGraphqlOperationSuffix(raw), null, raw)
})

test('withSuffixGraphqlOperations: SDL wins dedup, routes collapse to one transport row, lead hints count, idempotent + bounded', () => {
  const o = 'http://127.0.0.1:9'
  const routes = [
    route(o, 'POST', '/graphql#gql:query:company'),
    route(o, 'POST', '/graphql#gql:mutation:createCompany'),
    route(o, 'POST', '/metadata#deleteFoo'),
    route(o, 'GET', '/api/items'),
  ]
  const leads = [
    { routeHint: 'POST /metadata#gql:mutation:updateWorkspaceMember' },
  ] as unknown as NonNullable<Parameters<typeof withSuffixGraphqlOperations>[0]['policyLeads']>
  const sdl = [{ type: 'Query' as const, field: 'company', file: 'schema.graphql', line: 7 }]
  const once = withSuffixGraphqlOperations({ routes, sdlOperations: sdl, policyLeads: leads })
  assert.deepEqual(
    once.routes!.map(r => `${r.method} ${r.pathTemplate}`),
    ['POST /graphql', 'POST /metadata', 'GET /api/items'],
  )
  assert.deepEqual(
    once.sdlOperations!.map(op => `${op.type}:${op.field}@${op.file}`),
    [
      'Query:company@schema.graphql',
      'Mutation:createCompany@/graphql',
      'Mutation:deleteFoo@/metadata',
      'Mutation:updateWorkspaceMember@/metadata',
    ],
  )
  const twice = withSuffixGraphqlOperations(once)
  assert.equal(twice, once, 'second pass is a no-op (every sweep stage may wrap its own deps)')
  const plain = { routes: [route(o, 'GET', '/api/items')] }
  assert.equal(withSuffixGraphqlOperations(plain), plain, 'REST-only deps pass through untouched')
  const huge = Array.from({ length: MAX_SUFFIX_GRAPHQL_OPERATIONS + 40 }, (_, i) =>
    route(o, 'POST', `/graphql#gql:query:field${i}`),
  )
  assert.equal(deriveSuffixGraphqlOperations(huge).length, MAX_SUFFIX_GRAPHQL_OPERATIONS)
  assert.equal(withSuffixGraphqlOperations({ routes: huge }).routes!.length, 1)
})
