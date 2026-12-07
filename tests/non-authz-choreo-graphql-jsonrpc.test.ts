/**
 * Authority-twin mass-assignment choreography over GraphQL and JSON-RPC envelopes (host-side differential probe,
 * verdicts from the untouched confirmation kernel):
 *   - GraphQL mutation whose `variables.data` input object carries ONLY the restricted field: the benign control
 *     re-writes a scalar sibling of the restricted key from the readback object (schema-valid, zero restricted key).
 *   - JSON-RPC `tools/call` whose `params.arguments` carry the restricted field: twin edits stay inside the call
 *     arguments (never `jsonrpc` / `method` / `params.name`), nested restricted copies are scrubbed.
 *   - Clean twins (server drops the restricted field) reject (`restricted_not_persisted`, 0 FP); a 2xx JSON-RPC
 *     error envelope on the control fails closed as a structured choreography reason.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'

// R3-05: host-verified readOnly premises on the restricted field (premise gate).
const MA_PREMISES = onOps(
  readOnlyPremises(
    'POST',
    '/{fam}/{endpoint}',
    ['variables', 'data', 'role'],
    ['params', 'arguments', 'role'],
    ['data', 'role'],
    ['arguments', 'role'],
    ['role'],
  ),
  'gql:mutation:updateWorkspaceMember',
  'jsonrpc:tools/call',
)

const COOKIE = 'sid=member-session-01'
const READ_DOC =
  'query Member($id: ID!) { workspaceMember(id: $id) { __typename id name { firstName } locale role } }'
const WRITE_DOC =
  'mutation Update($id: ID!, $data: WorkspaceMemberUpdateInput!) { updateWorkspaceMember(id: $id, data: $data) { id } }'
const DTO_KEYS = new Set(['name', 'locale', 'role'])
const RPC_KEYS = new Set(['id', 'locale', 'role', 'profile'])

interface Member {
  firstName: string
  locale: string
  role: string
}
const members = new Map<string, Member>()
const writes: Array<{ fam: string; data: Record<string, unknown> }> = []
let server: ReturnType<typeof createServer>
let origin = ''
let seq = 0

const sendJson = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks).toString('utf8')
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
}
const view = (m: Member) => ({
  __typename: 'WorkspaceMember',
  id: 'wm-1',
  name: { firstName: m.firstName },
  locale: m.locale,
  role: m.role,
})
const vulnerable = (fam: string) => fam.startsWith('v')

/** JSON-RPC `tools/call`: arguments need `id` plus at least one updatable field (an id-only call is an error). */
function handleRpc(fam: string, body: Record<string, unknown>, res: ServerResponse) {
  const m = members.get(fam)!
  const params = (body.params ?? {}) as Record<string, unknown>
  const args = (params.arguments ?? {}) as Record<string, unknown>
  writes.push({ fam, data: args })
  const fields = Object.keys(args).filter(k => k !== 'id')
  const valid =
    body.jsonrpc === '2.0' &&
    body.method === 'tools/call' &&
    params.name === 'update_member' &&
    args.id === 'wm-1' &&
    fields.length > 0 &&
    Object.keys(args).every(k => RPC_KEYS.has(k)) &&
    !fam.includes('rpcerr')
  if (!valid)
    return sendJson(res, 200, {
      jsonrpc: '2.0',
      id: body.id,
      error: { code: -32602, message: 'bad' },
    })
  if (typeof args.locale === 'string') m.locale = args.locale
  if (vulnerable(fam) && typeof args.role === 'string') m.role = args.role
  return sendJson(res, 200, {
    jsonrpc: '2.0',
    id: body.id,
    result: { content: [{ type: 'text', text: 'updated' }] },
  })
}

before(async () => {
  server = createServer(async (req, res) => {
    const [, fam, endpoint] = new URL(req.url ?? '/', origin).pathname.split('/')
    if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { error: 'unauthenticated' })
    const m = members.get(fam!)!
    const body = await readBody(req)
    if (endpoint === 'mcp') return handleRpc(fam!, body, res)
    if (body.query === READ_DOC) return sendJson(res, 200, { data: { workspaceMember: view(m) } })
    if (body.query !== WRITE_DOC)
      return sendJson(res, 200, { errors: [{ message: 'unknown document' }] })
    const vars = (body.variables ?? {}) as Record<string, unknown>
    const data = (vars.data ?? {}) as Record<string, unknown>
    writes.push({ fam: fam!, data })
    // GraphQL input-object validation: an empty input object or a non-input key is a schema error.
    const valid =
      vars.id === 'wm-1' &&
      Object.keys(data).length > 0 &&
      Object.keys(data).every(k => DTO_KEYS.has(k))
    if (!valid) return sendJson(res, 400, { errors: [{ message: 'invalid input' }] })
    if (typeof data.locale === 'string') m.locale = data.locale
    if (vulnerable(fam!) && typeof data.role === 'string') m.role = data.role
    return sendJson(res, 200, { data: { updateWorkspaceMember: { id: 'wm-1' } } })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
})

const transport: LiveChoreographTransport = async req => {
  const headers: Record<string, string> = { ...req.headers }
  if (req.principalId && req.principalId !== 'anon') headers.cookie = COOKIE
  const resp = await fetch(`${req.origin}${req.path}`, {
    method: req.method,
    headers,
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  const resHeaders: Record<string, string> = {}
  resp.headers.forEach((v, k) => {
    resHeaders[k] = v
  })
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    status: resp.status,
    headers: resHeaders,
    bodyText: await resp.text(),
  }
}

function record(
  log: HostFactLog,
  fam: string,
  id: string,
  endpoint: string,
  req: unknown,
  res: unknown,
) {
  log.recordExchange({
    exchangeId: `${fam}-${id}`,
    origin,
    method: 'POST',
    pathAndQuery: `/${fam}/${endpoint}`,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(req),
    rawResponseBody: JSON.stringify(res),
    actor: 'member-a',
  })
}

/** Session: the member readback query, then the cited write (no prior benign-field write: no DTO evidence). */
function sessionLog(fam: string, write: { endpoint: string; body: unknown; response: unknown }) {
  const log = new HostFactLog()
  const member = { data: { workspaceMember: view(members.get(fam)!) } }
  record(log, fam, 'read', 'graphql', { query: READ_DOC, variables: { id: 'wm-1' } }, member)
  record(log, fam, 'cited', write.endpoint, write.body, write.response)
  return log
}

const gqlWrite = (data: Record<string, unknown>) => ({
  endpoint: 'graphql',
  body: { query: WRITE_DOC, variables: { id: 'wm-1', data } },
  response: { data: { updateWorkspaceMember: { id: 'wm-1' } } },
})
const rpcWrite = (args: Record<string, unknown>) => ({
  endpoint: 'mcp',
  body: {
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: { name: 'update_member', arguments: args },
  },
  response: { jsonrpc: '2.0', id: 7, result: { content: [{ type: 'text', text: 'updated' }] } },
})

const verify = (fam: string, log: HostFactLog) =>
  verifyNonAuthzFinding({
    restrictedFieldPremises: MA_PREMISES,
    oracle: 'mass_assignment',
    factLog: log,
    exchangeIds: [`${fam}-cited`],
    transport,
  })
const reset = (fam: string) => {
  members.set(fam, { firstName: 'Tim', locale: 'en', role: 'MEMBER' })
  writes.length = 0
}
const carriesKey = (node: unknown, key: string): boolean =>
  node !== null &&
  typeof node === 'object' &&
  Object.entries(node).some(([k, v]) => k === key || carriesKey(v, key))

describe('GraphQL / JSON-RPC mass-assignment twin choreography', () => {
  test('GraphQL input object carrying only the restricted field: sibling benign leaf, vulnerable confirms, clean twin rejects', async () => {
    for (const fam of ['v-gql', 'c-gql']) {
      reset(fam)
      const verdict = await verify(fam, sessionLog(fam, gqlWrite({ role: 'ADMIN' })))
      assert.equal(writes.length, 2, `${fam}: benign control + probe`)
      const [benign, probe] = writes
      // Schema-valid control: a readback sibling of the restricted key, never the restricted key or response-only keys.
      assert.deepEqual(Object.keys(benign!.data), ['locale'])
      assert.match(String(benign!.data.locale), /^en_[0-9a-f]+$/)
      assert.equal(carriesKey(benign!.data, 'role'), false)
      assert.equal(probe!.data.role, 'ADMIN')
      if (vulnerable(fam)) {
        assert.equal(verdict.verified, true, JSON.stringify(verdict))
        assert.equal(verdict.oracleId, 'authority_twin_mass_assign')
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('JSON-RPC tools/call arguments: edits stay inside params.arguments, nested restricted copies scrubbed', async () => {
    for (const fam of ['v-rpc', 'c-rpc']) {
      reset(fam)
      const args = { id: 'wm-1', role: 'ADMIN', profile: { role: 'ADMIN' } }
      const verdict = await verify(fam, sessionLog(fam, rpcWrite(args)))
      assert.equal(writes.length, 2, `${fam}: benign control + probe`)
      const [benign, probe] = writes
      assert.equal(
        carriesKey(benign!.data, 'role'),
        false,
        'control never carries the restricted key',
      )
      assert.equal(JSON.stringify(benign!.data).includes('ADMIN'), false)
      assert.equal(benign!.data.id, 'wm-1')
      assert.match(String(benign!.data.locale), /^en_[0-9a-f]+$/)
      assert.equal(probe!.data.role, 'ADMIN')
      if (vulnerable(fam)) {
        assert.equal(verdict.verified, true, JSON.stringify(verdict))
        assert.equal(verdict.oracleId, 'authority_twin_mass_assign')
      } else {
        assert.equal(verdict.verified, false)
        assert.equal(verdict.failureCode, 'authority_twin_mass_assign_restricted_not_persisted')
      }
    }
  })

  test('a 2xx JSON-RPC error envelope on the benign control fails closed before the probe write', async () => {
    const fam = 'v-rpcerr'
    reset(fam)
    const verdict = await verify(fam, sessionLog(fam, rpcWrite({ id: 'wm-1', role: 'ADMIN' })))
    assert.equal(verdict.verified, false)
    assert.equal(verdict.failureCode, 'mass_assignment_choreography_unavailable')
    assert.match(verdict.verified ? '' : (verdict.reason ?? ''), /JSON-RPC error/)
    assert.equal(writes.length, 1, 'no probe write after a refused control')
    assert.equal(members.get(fam)!.role, 'MEMBER')
  })
})
