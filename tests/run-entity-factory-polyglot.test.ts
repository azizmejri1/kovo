/**
 * `RunEntityFactory` polyglot vault learning: GraphQL create mutations and tRPC SuperJSON create / duplicate frames
 * learned from the Plane-1 vault mint fresh benign canary entities (Mode 1 victim minting).
 *
 *   - Echoing creates (`createPerson { id name }`, `folder.createFolder -> result.data.json`) attest from the response.
 *   - Non-echoing creates (`createCompany { id }`, `template.createTemplate -> { id }`) attest through a learned by-id
 *     readback (GraphQL query variables / tRPC `?input=` JSON), id slot patched via the slot codec.
 *   - Clean twins (0 FP): a 200 GraphQL `errors[]` readback that echoes the canary never attests; a `duplicate*` frame
 *     with no writable text leaf never overwrites its source id with a canary; a different-kind read is never used.
 *   - REST regression: a REST create with a `GET <collection>/{id}` child keeps the REST readback (no readback wire).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'

const ORIGIN = 'http://polyglot.test'
const ALICE = 'org_a_owner'
const JSON_CT = Object.freeze({ 'content-type': 'application/json' })
const CREATE_COMPANY =
  'mutation CreateCompany($data: CompanyCreateInput!) { createCompany(data: $data) { id } }'
const READ_COMPANY = 'query FindCompany($id: ID!) { company(id: $id) { id name } }'
const CREATE_PERSON =
  'mutation CreatePerson($input: PersonInput!) { createPerson(input: $input) { id name { firstName } } }'

interface Row {
  readonly id: string
  readonly owner: string
  readonly text: string
}
interface Call {
  readonly method: string
  readonly path: string
  readonly body?: unknown
}
interface AppOpts {
  /** Clean twin: the company read returns a 200 `errors[]` envelope that still echoes the stored name. */
  readonly companyReadErrors?: boolean
}

function makeApp(opts: AppOpts = {}) {
  const rows = new Map<string, Row>()
  const sent: WorldSetupRequest[] = []
  let seq = 0
  const reply = (status: number, body: unknown): WorldSetupResponse => ({
    status,
    exchangeId: `ex-${++seq}`,
    headers: { ...JSON_CT },
    bodyText: JSON.stringify(body),
  })
  const put = (owner: string, text: string): Row => {
    const row = { id: randomUUID(), owner, text }
    rows.set(row.id, row)
    return row
  }
  const own = (id: unknown, who: string): Row | undefined => {
    const row = rows.get(String(id))
    return row && row.owner === who ? row : undefined
  }
  const graphql = (who: string, env: { query: string; variables?: Record<string, any> }) => {
    const v = env.variables ?? {}
    if (env.query.includes('createCompany(')) {
      return reply(200, { data: { createCompany: { id: put(who, v.data.name).id } } })
    }
    if (env.query.includes('createPerson(')) {
      const row = put(who, v.input.name.firstName)
      return reply(200, { data: { createPerson: { id: row.id, name: { firstName: row.text } } } })
    }
    if (env.query.includes('company(')) {
      const row = own(v.id, who)
      if (!row) return reply(200, { errors: [{ message: 'not found' }], data: null })
      if (opts.companyReadErrors) {
        return reply(200, {
          errors: [{ message: 'denied', extensions: { name: row.text } }],
          data: null,
        })
      }
      return reply(200, { data: { company: { id: row.id, name: row.text } } })
    }
    if (env.query.includes('person(')) {
      const row = own(v.id, who)
      return reply(200, {
        data: { person: row ? { id: row.id, name: { firstName: row.text } } : null },
      })
    }
    return reply(200, { errors: [{ message: 'unknown operation' }], data: null })
  }
  const trpc = (who: string, proc: string, input: Record<string, any>) => {
    if (proc === 'folder.createFolder') {
      const row = put(who, input.name)
      return reply(200, { result: { data: { json: { id: row.id, name: row.text } } } })
    }
    if (proc === 'template.createTemplate') {
      return reply(200, { result: { data: { json: { id: put(who, input.title).id } } } })
    }
    if (proc === 'template.duplicateTemplate') {
      const src = own(input.templateId, who)
      if (!src) return reply(404, { error: { json: { message: 'NOT_FOUND' } } })
      return reply(200, { result: { data: { json: { id: put(who, src.text).id } } } })
    }
    if (proc === 'template.getById') {
      const row = own(input.id, who)
      if (!row) return reply(404, { error: { json: { message: 'NOT_FOUND' } } })
      return reply(200, { result: { data: { json: { id: row.id, title: row.text } } } })
    }
    return reply(404, { error: { json: { message: 'NOT_FOUND' } } })
  }
  const handle = (req: WorldSetupRequest): WorldSetupResponse => {
    const who = req.principalId
    const url = new URL(req.path, ORIGIN)
    if (req.method === 'POST' && (url.pathname === '/graphql' || url.pathname === '/metadata')) {
      return graphql(who, JSON.parse(req.body ?? '{}'))
    }
    if (url.pathname.startsWith('/api/trpc/')) {
      const proc = url.pathname.slice('/api/trpc/'.length)
      const raw =
        req.method === 'GET' ? (url.searchParams.get('input') ?? '{}') : (req.body ?? '{}')
      return trpc(who, proc, (JSON.parse(raw) as { json?: Record<string, any> }).json ?? {})
    }
    if (req.method === 'POST' && url.pathname === '/api/notes') {
      const row = put(who, (JSON.parse(req.body ?? '{}') as { title: string }).title)
      return reply(201, { id: row.id, title: row.text })
    }
    const note = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
    if (req.method === 'GET' && note) {
      const row = own(decodeURIComponent(note[1]!), who)
      return row ? reply(200, { id: row.id, title: row.text }) : reply(404, {})
    }
    return reply(404, {})
  }
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    sent.push(req)
    return handle(req)
  }
  return { rows, sent, handle, transport }
}

let runSeq = 0
function harness(opts: AppOpts = {}) {
  const app = makeApp(opts)
  const vault = new CapturedWireVault()
  const ledger = new PersonaObjectLedger()
  const factory = getRunCanaryRegistry(`polyglot-${(runSeq += 1)}`).createFactory({
    ledger,
    allowedOrigins: [ORIGIN],
    transport: app.transport,
    mintCanary: () => `kovo_tc_${randomBytes(16).toString('hex')}`,
  })
  /** A real working call by the persona, captured into the Plane-1 vault (as browser discovery records it). */
  const capture = (c: Call): unknown => {
    const body = c.body === undefined ? undefined : JSON.stringify(c.body)
    const headers = body === undefined ? {} : { ...JSON_CT }
    const res = app.handle({
      origin: ORIGIN,
      method: c.method,
      path: c.path,
      headers,
      ...(body !== undefined ? { body } : {}),
      principalId: ALICE,
      arm: 'setup',
    })
    vault.record({
      origin: ORIGIN,
      method: c.method,
      path: c.path,
      requestHeaders: headers,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseStatus: res.status,
      responseHeaders: res.headers ?? {},
      responseBody: res.bodyText ?? '',
      personaLabel: ALICE,
    })
    return JSON.parse(res.bodyText ?? 'null')
  }
  return { app, vault, ledger, factory, capture }
}

const gql = (path: string, query: string, variables: Record<string, unknown>): Call => ({
  method: 'POST',
  path,
  body: { query, variables },
})
const trpcPost = (proc: string, json: Record<string, unknown>): Call => ({
  method: 'POST',
  path: `/api/trpc/${proc}`,
  body: { json },
})
const trpcGet = (proc: string, json: Record<string, unknown>): Call => ({
  method: 'GET',
  path: `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify({ json }))}`,
})

test('GraphQL createCompany { id } (no echo) learns a by-id query readback and mints a canary company', async () => {
  const h = harness()
  const made = h.capture(
    gql('/graphql', CREATE_COMPANY, { data: { name: 'Acme Corp', employees: 3 } }),
  )
  const seenId = (made as { data: { createCompany: { id: string } } }).data.createCompany.id
  h.capture(gql('/graphql', READ_COMPANY, { id: seenId }))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  assert.equal(h.factory.recipeFor('company')?.entityKind, 'company')

  const out = await h.factory.mintAndBind(ALICE, 'company', 'victim_seed', 'plan-company')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(out.handle.entityKind, 'company')
  assert.match(out.handle.canary, /^kovo_tc_[0-9a-f]{32}$/)
  assert.ok(out.handle.readbackExchangeId, 'attested by the learned readback exchange')
  assert.equal(out.handle.anchorExchangeId, out.handle.createExchangeId)
  const row = h.app.rows.get(out.handle.entityId)
  assert.equal(row?.owner, ALICE)
  assert.equal(row?.text, out.handle.canary, 'canary landed in the writable text variable')
  const read = h.app.sent.at(-1)!
  assert.equal(read.method, 'POST')
  assert.equal(read.path, '/graphql')
  const env = JSON.parse(read.body ?? '{}') as { query: string; variables: { id: string } }
  assert.equal(env.query, READ_COMPANY, 'readback query text replayed verbatim')
  assert.equal(env.variables.id, out.handle.entityId, 'id variable rebound to the minted entity')
  assert.equal(h.ledger.query({ ownerPersona: ALICE, entityKind: 'company' }).length, 1)
  assert.ok(h.factory.isAttested('company'))
})

test('GraphQL createPerson echoes via variables.input and mints without a readback on /metadata too', async () => {
  const h = harness()
  h.capture(gql('/metadata', CREATE_PERSON, { input: { name: { firstName: 'Ada' } } }))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  const recipe = h.factory.recipeFor('person')
  assert.equal(recipe?.canarySlot, 'body.variables.input.name.firstName')
  const out = await h.factory.mintAndBind(ALICE, 'person', 'victim_seed', 'plan-person')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(out.handle.createHasEchoJson, true)
  assert.equal(h.app.rows.get(out.handle.entityId)?.text, out.handle.canary)
  assert.equal(
    h.app.sent.length,
    1,
    'single create send (passive slot attested from the vault frame)',
  )
})

test('tRPC folder.createFolder (SuperJSON json body) learns + mints from result.data.json.id', async () => {
  const h = harness()
  h.capture(trpcPost('folder.createFolder', { name: 'Inbox', parentId: null }))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  assert.equal(h.factory.recipeFor('folder')?.canarySlot, 'body.json.name')
  const out = await h.factory.mintAndBind(ALICE, 'folder', 'victim_seed', 'plan-folder')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(out.handle.entityKind, 'folder')
  const sent = JSON.parse(h.app.sent[0]!.body ?? '{}') as { json: { name: string; parentId: null } }
  assert.equal(sent.json.name, out.handle.canary)
  assert.equal(sent.json.parentId, null, 'non-text leaves replayed verbatim')
  assert.equal(h.app.rows.get(out.handle.entityId)?.owner, ALICE)
})

test('tRPC template.createTemplate { id } (no echo) attests via a learned ?input= getById readback', async () => {
  const h = harness()
  const made = h.capture(trpcPost('template.createTemplate', { title: 'Weekly report' }))
  const seenId = (made as { result: { data: { json: { id: string } } } }).result.data.json.id
  h.capture(trpcGet('template.getById', { id: seenId }))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  const out = await h.factory.mintAndBind(ALICE, 'template', 'victim_seed', 'plan-template')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(h.app.rows.get(out.handle.entityId)?.text, out.handle.canary)
  const read = h.app.sent.at(-1)!
  assert.equal(read.method, 'GET')
  const input = new URL(read.path, ORIGIN).searchParams.get('input')
  assert.deepEqual(JSON.parse(input ?? '{}'), { json: { id: out.handle.entityId } })
  assert.ok(out.handle.readbackExchangeId)
})

test('clean twin: a 200 GraphQL errors[] readback that echoes the canary never attests (0 FP)', async () => {
  const h = harness({ companyReadErrors: true })
  const made = h.capture(gql('/graphql', CREATE_COMPANY, { data: { name: 'Acme Corp' } }))
  const seenId = (made as { data: { createCompany: { id: string } } }).data.createCompany.id
  h.capture(gql('/graphql', READ_COMPANY, { id: seenId }))
  h.factory.learnFromVault(h.vault)
  const out = await h.factory.mintAndBind(ALICE, 'company', 'victim_seed', 'plan-company')
  assert.ok(!out.ok)
  assert.equal(out.reasonCode, 'canary_unattested')
  assert.equal(h.factory.isAttested('company'), false)
})

test('clean twin: a different-kind read is never used as the readback (no cross-kind attestation)', async () => {
  const h = harness()
  const person = h.capture(
    gql('/graphql', CREATE_PERSON, { input: { name: { firstName: 'Ada' } } }),
  )
  const personId = (person as { data: { createPerson: { id: string } } }).data.createPerson.id
  h.capture(
    gql('/graphql', 'query P($id: ID!) { person(id: $id) { id name { firstName } } }', {
      id: personId,
    }),
  )
  h.capture(gql('/graphql', CREATE_COMPANY, { data: { name: 'Acme Corp' } }))
  assert.equal(h.factory.learnFromVault(h.vault), 2)
  const before = h.app.sent.length
  const out = await h.factory.mintAndBind(ALICE, 'company', 'victim_seed', 'plan-company')
  assert.ok(!out.ok)
  assert.equal(out.reasonCode, 'canary_unattested')
  const sends = h.app.sent.slice(before)
  assert.ok(
    sends.every(r => !(r.body ?? '').includes('person(')),
    'no person query sent for company',
  )
})

test('clean twin: tRPC duplicateTemplate with only a source id never injects a canary into that id', async () => {
  const h = harness()
  // Source template created out-of-band (not in the vault): the vault holds only the duplicate frame.
  const seed = h.app.handle({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/template.createTemplate',
    headers: { ...JSON_CT },
    body: JSON.stringify({ json: { title: 'Seed' } }),
    principalId: ALICE,
    arm: 'setup',
  })
  const srcId = (
    JSON.parse(seed.bodyText ?? '{}') as { result: { data: { json: { id: string } } } }
  ).result.data.json.id
  h.capture(trpcPost('template.duplicateTemplate', { templateId: srcId }))
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  assert.equal(
    h.factory.recipeFor('template')?.canarySlot,
    undefined,
    'source id is never the canary slot',
  )
  const before = h.app.sent.length
  const out = await h.factory.mintAndBind(ALICE, 'template', 'victim_seed', 'plan-dup')
  assert.ok(!out.ok)
  assert.equal(out.reasonCode, 'no_canary_slot')
  assert.equal(h.app.sent.length, before, 'no create sent with a canary in the source id')
})

test('REST regression: POST /api/notes with a GET child keeps the REST readback (no readback wire)', async () => {
  const h = harness()
  const made = h.capture({ method: 'POST', path: '/api/notes', body: { title: 'Board notes' } })
  h.capture({ method: 'GET', path: `/api/notes/${(made as { id: string }).id}` })
  assert.equal(h.factory.learnFromVault(h.vault), 1)
  const recipe = h.factory.recipeFor('note')
  assert.equal(recipe?.readbackPath, '/api/notes/{id}')
  assert.equal((recipe as { readbackWire?: unknown }).readbackWire, undefined)
  const out = await h.factory.mintAndBind(ALICE, 'note', 'victim_seed', 'plan-note')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(h.app.sent.at(-1)!.path, `/api/notes/${encodeURIComponent(out.handle.entityId)}`)
  assert.equal(h.app.rows.get(out.handle.entityId)?.text, out.handle.canary)
})
