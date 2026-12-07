/**
 * `ctx.prove.booleanDiff` arm shaping for REST query-string and GraphQL document requests.
 *
 * Failure class: arm shaping treated an object `query` on a GET arm as a bare JSON body (`{ json: { query } }`, a
 * body on GET), dropped top-level shared `query` / `params`, and left a GraphQL document arm
 * `{ query: '<document>', variables }` unwrapped, so the arm normalizer ignored the string `query` and sent an empty
 * body. Guards (host-minted symbolic `{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}` placeholders only):
 *   - REST GET `query` / `params` arms stay URL query params; shared top-level `query` / `params` merge into every arm;
 *   - GraphQL `{ query: string, variables, operationName }` arms and single templates wrap into `{ json: ... }`;
 *   - a POST bare body whose `query` field is an object stays a JSON body;
 *   - loopback vulnerable twin confirms through host custody; the clean twin stays 0 FP.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { queryDifferentialCustodyFromFacts } from '../src/server/verify/compiler/query-differential-host-custody.ts'
import { normalizeBooleanDiffArgs } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import { shapeDifferentialArgs } from '../src/server/verify/inline/differential-arg-shaping.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4312'
const LIST_ROUTE = '/api/items/'
const GQL_ROUTE = '/graphql'
const GQL_DOC = 'query Items($filter: ItemFilter) { items(filter: $filter) { id } }'
const SECRET = 'tok-qdiff-member'

const shape = (args: Record<string, unknown>): Record<string, unknown> => {
  const shaped = shapeDifferentialArgs(args)
  if (!shaped.ok) assert.fail(shaped.error)
  return shaped.args
}
const arm = (args: Record<string, unknown>, slot: string) =>
  normalizeArmTarget(ORIGIN, args[slot]) as { method: string; path: string; body?: unknown }
const queryOf = (path: string) => Object.fromEntries(new URL(path, ORIGIN).searchParams)
const jsonOf = (body: unknown) => (typeof body === 'string' ? JSON.parse(body) : body)

const restArgs = (extra: Record<string, unknown> = {}) => ({
  method: 'GET',
  path: LIST_ROUTE,
  persona: 'member',
  booleanBase: 'name',
  baseline: { query: { ordering: '{{boolBase}}' } },
  control: { query: { ordering: '{{boolTrue}}' } },
  variant: { query: { ordering: '{{boolFalse}}' } },
  ...extra,
})

const gqlArm = (token: string) => ({
  query: GQL_DOC,
  operationName: 'Items',
  variables: { filter: { f: token } },
})
const gqlArgs = () => ({
  method: 'POST',
  path: GQL_ROUTE,
  persona: 'member',
  booleanBase: 'name',
  baseline: gqlArm('{{boolBase}}'),
  control: gqlArm('{{boolTrue}}'),
  variant: gqlArm('{{boolFalse}}'),
})

describe('REST GET query / params arm shaping', () => {
  test('object query arms stay URL query params (never a JSON body on GET)', () => {
    const args = shape(restArgs())
    for (const slot of ['baseline', 'control', 'variant']) {
      const n = arm(args, slot)
      assert.equal(n.method, 'GET', slot)
      assert.equal(n.body, undefined, `${slot} carries no body`)
      assert.equal(new URL(n.path, ORIGIN).pathname, LIST_ROUTE, slot)
    }
    assert.equal(queryOf(arm(args, 'control').path).ordering, '{{boolTrue}}')
    assert.equal(queryOf(arm(args, 'variant').path).ordering, '{{boolFalse}}')
  })

  test('params alias arms and shared top-level query / params merge into every arm', () => {
    for (const shared of [{ query: { page: '2' } }, { params: { page: '2' } }]) {
      const args = shape({
        ...restArgs(shared),
        baseline: { params: { ordering: '{{boolBase}}' } },
        control: { params: { ordering: '{{boolTrue}}' } },
      })
      for (const slot of ['baseline', 'control', 'variant']) {
        const q = queryOf(arm(args, slot).path)
        assert.equal(q.page, '2', `${slot} inherits the shared query`)
        assert.ok(q.ordering?.startsWith('{{bool'), `${slot} keeps its own slot`)
        assert.equal(arm(args, slot).body, undefined)
      }
    }
    const own = shape(restArgs({ query: { ordering: 'id', page: '2' } }))
    assert.equal(queryOf(arm(own, 'control').path).ordering, '{{boolTrue}}', 'arm keys win')
  })

  test('host pair normalization accepts the shaped GET arms', () => {
    const res = normalizeBooleanDiffArgs(ORIGIN, shape(restArgs()), 's1')
    assert.equal(res.ok, true, res.ok ? '' : res.reason)
  })

  test('POST bare body whose query field is an object stays a JSON body', () => {
    const body = (v: string) => ({ query: { match: { name: v } } })
    const args = shape({
      method: 'POST',
      path: '/api/search',
      control: body('{{boolTrue}}'),
      variant: body('{{boolFalse}}'),
    })
    const n = arm(args, 'control')
    assert.deepEqual(jsonOf(n.body), body('{{boolTrue}}'))
    assert.deepEqual(queryOf(n.path), {})
  })
})

describe('GraphQL document arm shaping', () => {
  test('bare document arms wrap into a JSON body with variables and operationName', () => {
    const args = shape(gqlArgs())
    const n = arm(args, 'control')
    assert.equal(n.method, 'POST')
    assert.deepEqual(jsonOf(n.body), gqlArm('{{boolTrue}}'))
    assert.deepEqual(queryOf(n.path), {})
  })

  test('request-shaped document arms (own path, no method) wrap and default to POST', () => {
    const args = shape({
      persona: 'member',
      control: { path: GQL_ROUTE, ...gqlArm('{{boolTrue}}') },
      variant: { path: GQL_ROUTE, ...gqlArm('{{boolFalse}}') },
    })
    const n = arm(args, 'variant')
    assert.equal(n.method, 'POST')
    assert.deepEqual(jsonOf(n.body), gqlArm('{{boolFalse}}'))
  })

  test('single top-level template expands without dropping variables or operationName', () => {
    const args = shape({
      method: 'POST',
      path: GQL_ROUTE,
      persona: 'member',
      booleanBase: 'name',
      ...gqlArm('{{bool}}'),
    })
    assert.deepEqual(jsonOf(arm(args, 'baseline').body), gqlArm('{{boolBase}}'))
    assert.deepEqual(jsonOf(arm(args, 'control').body), gqlArm('{{boolTrue}}'))
    assert.deepEqual(jsonOf(arm(args, 'variant').body), gqlArm('{{boolFalse}}'))
  })

  test('template wrapper with a document string wraps into JSON', () => {
    const args = shape({
      method: 'POST',
      path: GQL_ROUTE,
      persona: 'member',
      booleanBase: 'name',
      template: gqlArm('{{bool}}'),
    })
    assert.deepEqual(jsonOf(arm(args, 'control').body), gqlArm('{{boolTrue}}'))
  })
})

/** Trailing `a=b` comparison token of the host-minted value holds (no token = plain base value)? */
function comparisonHolds(value: string): boolean {
  const tokens = value.split(' ')
  if (tokens.length === 1) return true
  const cmp = tokens.at(-1)?.split('=') ?? []
  return cmp.length === 2 && cmp[0] === cmp[1]
}

async function startTwin(twin: 'vulnerable' | 'clean') {
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => {
      raw += c
    })
    req.on('end', () => {
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      if (req.headers.authorization !== `Bearer ${SECRET}`) return send(401, {})
      const url = new URL(req.url ?? '/', 'http://x')
      let value: string | null = null
      if (url.pathname === LIST_ROUTE && req.method === 'GET' && !raw) {
        value = url.searchParams.get('ordering')
      } else if (url.pathname === GQL_ROUTE && req.method === 'POST') {
        const doc = JSON.parse(raw || '{}') as ReturnType<typeof gqlArm>
        if (doc.query === GQL_DOC && doc.operationName === 'Items') value = doc.variables?.filter?.f
      }
      if (typeof value !== 'string') return send(400, { error: 'malformed' })
      const items = twin === 'clean' || comparisonHolds(value) ? [{ id: 1 }, { id: 2 }] : []
      return send(200, url.pathname === GQL_ROUTE ? { data: { items } } : { items })
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function grantFor(origin: string): Grant {
  const persona = {
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member',
    privilege: 'member',
    tenantRef: 'org-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: SECRET,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return {
    canRead: o => o.startsWith(origin),
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([['member', persona]]),
  }
}

function rpcCall(server: VerifyRpcServer, args: Record<string, unknown>) {
  return new Promise<{ ok: boolean; error?: string }>((resolve, reject) => {
    const body = JSON.stringify({ op: 'prove.differential', args: { mode: 'boolean', ...args } })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => {
          data += c
        })
        res.on('end', () => resolve(JSON.parse(data)))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

async function custodyFor(twin: 'vulnerable' | 'clean', args: Record<string, unknown>) {
  const app = await startTwin(twin)
  const runId = `run-qdiff-${twin}-${Math.random().toString(16).slice(2, 10)}`
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant: grantFor(app.origin),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [app.origin],
  })
  await rpc.start()
  try {
    const resp = await rpcCall(rpc, args)
    assert.equal(resp.ok, true, resp.error ?? '')
    const log = HostFactLog.fromTranscriptStore(rpc.transcript, { runId })
    const stamped = log.orderedExchanges().filter(f => f.hostBooleanPair)
    try {
      const facts = queryDifferentialCustodyFromFacts('sqli_boolean', stamped, log, runId)
      return dispatchNonAuthzCustody(facts).confirmed
    } catch (err) {
      assert.ok(err instanceof Error)
      return false
    }
  } finally {
    await rpc.close()
    await app.close()
  }
}

describe('loopback REST GET + GraphQL twins through host custody', () => {
  for (const [label, args] of [
    ['REST GET query arms + shared params', restArgs({ params: { page: '2' } })],
    ['GraphQL document arms', gqlArgs()],
  ] as const) {
    test(`${label}: vulnerable twin confirms, clean twin stays 0 FP`, async () => {
      assert.equal(await custodyFor('vulnerable', args), true, `${label} vulnerable`)
      assert.equal(await custodyFor('clean', args), false, `${label} clean`)
    })
  }
})
