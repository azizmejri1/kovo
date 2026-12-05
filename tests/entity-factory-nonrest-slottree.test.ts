import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  WorldSetupRequest,
  WorldSetupResponse,
} from '../src/server/engine/domain-state-materializer.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { buildPersonaRoleContext } from '../src/server/verify/inline/choreograph-primitives.ts'
import { isEnumRoleBody, withEnumRole } from '../src/server/verify/inline/choreograph-readback.ts'
import { rewriteTenantContext } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'http://app.test'
const VICTIM = 'org-a:owner'
const ATTACKER = 'org-b:owner'
const BOUNDARY = 'capturedBoundary42'
const rid = (p: string): string => `${p}${randomBytes(5).toString('hex')}1`
const CREATE_GADGET =
  'mutation CreateGadget($input: GadgetInput!) { createGadget(input: $input) { id title } }'
const LIST_GADGETS = 'query ListGadgets { gadgets { id } }'
const BROKEN_LIST = 'query BrokenGadgets { brokenGadgets { id } }'

interface Row {
  readonly id: string
  readonly owner: string
  readonly fields: Record<string, string>
}

function multipartFields(body: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const m of body.matchAll(/name="([^"]+)"\r\n\r\n([^\r]*)\r\n/g)) out[m[1]!] = m[2]!
  return out
}

/** In-memory non-REST app: GraphQL (200 `errors[]` on failure), form-urlencoded and multipart creates. */
function makeApp() {
  const hangars = new Map<string, Row>(),
    gadgets = new Map<string, Row>(),
    docs = new Map<string, Row>()
  const sent: WorldSetupRequest[] = []
  let seq = 0
  const reply = (status: number, body: unknown): WorldSetupResponse => ({
    status,
    exchangeId: `ex-${++seq}`,
    bodyText: JSON.stringify(body),
  })
  const handle = (req: WorldSetupRequest): WorldSetupResponse => {
    const who = req.principalId
    if (req.method === 'POST' && req.path === '/forms/hangars') {
      const label = new URLSearchParams(req.body ?? '').get('label') ?? ''
      const id = rid('h')
      hangars.set(id, { id, owner: who, fields: { label } })
      return reply(201, { hangar: { id, label } })
    }
    if (req.method === 'POST' && req.path === '/uploads/docs') {
      if (!(req.headers['content-type'] ?? '').startsWith('multipart/form-data; boundary='))
        return reply(415, {})
      const f = multipartFields(req.body ?? ''),
        id = rid('d')
      docs.set(id, { id, owner: who, fields: f })
      return reply(201, { doc: { id, caption: f.caption } })
    }
    if (req.method === 'POST' && req.path === '/graphql') {
      const env = JSON.parse(req.body ?? '{}') as {
        query: string
        variables?: { input?: Record<string, string> }
      }
      if (env.query.includes('brokenGadgets')) {
        // 200 error envelope that still leaks per-persona opaque ids: only the semantic (I3) check can reject it.
        const ids = [...gadgets.values()].filter(g => g.owner === who).map(g => g.id)
        return reply(200, {
          errors: [{ message: 'resolver failure', path: ['brokenGadgets'], extensions: { ids } }],
          data: null,
        })
      }
      const own = [...gadgets.values()].filter(g => g.owner === who)
      if (env.query.includes('gadgets {'))
        return reply(200, { data: { gadgets: own.map(g => ({ id: g.id })) } })
      const input = env.variables?.input ?? {}
      const parent = hangars.get(String(input.hangarId))
      if (!parent || parent.owner !== who) {
        return reply(200, {
          errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }],
          data: null,
        })
      }
      const id = rid('g')
      gadgets.set(id, { id, owner: who, fields: { ...input } })
      return reply(200, { data: { createGadget: { id, title: input.title } } })
    }
    return reply(404, {})
  }
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    sent.push(req)
    return handle(req)
  }
  return { hangars, gadgets, docs, sent, handle, transport }
}

/** Victim's browser-captured non-REST create exemplars (as Stage 0 discovery would record them) + victim hangar in the ledger. */
function seedWorld(app: ReturnType<typeof makeApp>) {
  const catalog = new WireTemplateCatalog()
  const principals = [
    { id: VICTIM, tenantId: 'org-a', role: 'owner' },
    { id: ATTACKER, tenantId: 'org-b', role: 'owner' },
  ]
  const ledger = new PersonaObjectLedger({ principals })
  const capture = (path: string, contentType: string, requestBody: string): WorldSetupResponse => {
    const headers = { 'content-type': contentType }
    const res = app.handle({
      origin: ORIGIN,
      method: 'POST',
      path,
      headers,
      body: requestBody,
      principalId: VICTIM,
      arm: 'setup',
    })
    catalog.record({
      origin: ORIGIN,
      method: 'POST',
      path,
      requestHeaders: headers,
      requestBody,
      responseStatus: res.status,
      responseBody: res.bodyText ?? '',
      personaLabel: VICTIM,
    })
    return res
  }
  capture('/forms/hangars', 'application/x-www-form-urlencoded', 'label=Blue+hangar')
  const victimHangar = [...app.hangars.keys()][0]!
  ledger.record({
    resourceId: victimHangar,
    entityKind: 'hangar',
    ownerPersona: VICTIM,
    tenant: 'org-a',
    role: 'owner',
    fieldName: 'id',
    mintSource: 'browser',
  })
  const variables = { input: { title: 'Spare gadget', hangarId: victimHangar } }
  capture(
    '/graphql',
    'application/json',
    JSON.stringify({ query: CREATE_GADGET, operationName: 'CreateGadget', variables }),
  )
  const parts = ['caption', 'folder'].map(
    n => `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\nx${n}\r\n`,
  )
  const multipart = `${parts.join('')}--${BOUNDARY}--\r\n`
  capture('/uploads/docs', `multipart/form-data; boundary=${BOUNDARY}`, multipart)
  return { catalog, ledger, victimHangar }
}

function setup(runId: string) {
  const app = makeApp(),
    world = seedWorld(app)
  const registry = new RunCanaryRegistry(runId)
  const deps = {
    ledger: world.ledger,
    catalog: world.catalog,
    transport: app.transport,
    allowedOrigins: [ORIGIN],
  }
  const factory = registry.createFactory(deps)
  assert.equal(factory.learnFromCatalog(), 3)
  return { app, ...world, registry, factory }
}

test('C16 factory: GraphQL-variables create mints; foreign FK in variables rebound via a form-urlencoded parent mint', async () => {
  const { app, factory, victimHangar, ledger } = setup('run-gql')
  const recipe = factory.recipeFor('gadget') as
    | { bodyTemplate?: unknown; source: string }
    | undefined
  assert.equal(recipe?.source, 'wire_exemplar')
  assert.equal(
    recipe?.bodyTemplate,
    undefined,
    'non-JSON recipes never expose a JSON-pointer body template',
  )
  const out = await factory.mintAndBind(ATTACKER, 'gadget', 'victim_seed', 'plan-g')
  assert.ok(out.ok, `mint failed: ${JSON.stringify(out)}`)
  const gadget = app.gadgets.get(out.handle.entityId)!
  assert.equal(gadget.owner, ATTACKER)
  assert.equal(gadget.fields.title, out.handle.canary, 'canary echoed in GraphQL `data`')
  assert.equal(out.handle.createHasEchoJson, true)
  assert.equal(out.handle.anchorExchangeId, out.handle.createExchangeId)
  // Foreign FK (victim hangar) in GraphQL variables rebound onto a freshly minted attacker hangar (form-urlencoded create).
  const parentId = gadget.fields.hangarId!
  assert.notEqual(parentId, victimHangar)
  assert.equal(app.hangars.get(parentId)?.owner, ATTACKER)
  assert.ok(
    ledger
      .query({ ownerPersona: ATTACKER, entityKind: 'hangar' })
      .some(e => e.resourceId === parentId),
  )
  const formSend = app.sent.find(r => r.path === '/forms/hangars')!
  assert.equal(formSend.headers['content-type'], 'application/x-www-form-urlencoded')
  assert.match(formSend.body ?? '', /^label=kovo_tc_[0-9a-f]{32}$/)
  const gqlSend = app.sent.find(r => r.path === '/graphql')!
  assert.equal(JSON.parse(gqlSend.body!).query, CREATE_GADGET, 'GraphQL document framing preserved')
  assert.equal(out.requests, 2)
  assert.equal(factory.recipeFor('gadget')?.canarySlot, 'body.variables.input.title')
  // Attested slot + attacker-owned parent => exactly one send next time.
  const again = await factory.mintAndBind(ATTACKER, 'gadget', 'control', 'plan-g')
  assert.ok(again.ok, JSON.stringify(again))
  assert.equal(again.requests, 1)
  assert.equal(app.gadgets.get(again.handle.entityId)?.fields.hangarId, parentId)
})

test('C16 factory: form-urlencoded create mints directly from a catalog exemplar', async () => {
  const { app, factory } = setup('run-form')
  const out = await factory.mintAndBind(VICTIM, 'hangar', 'victim_seed', 'plan-f')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(app.hangars.get(out.handle.entityId)?.fields.label, out.handle.canary)
  assert.equal(out.requests, 1)
  assert.equal(factory.recipeFor('hangar')?.canarySlot, 'body.label')
})

test('C16 factory: multipart create mints via one multi-slot reflection probe (boundary framing preserved)', async () => {
  const { app, factory } = setup('run-mp')
  const out = await factory.mintAndBind(VICTIM, 'doc', 'victim_seed', 'plan-m')
  assert.ok(out.ok, JSON.stringify(out))
  const doc = app.docs.get(out.handle.entityId)!
  assert.equal(doc.fields.caption, out.handle.canary)
  assert.match(
    doc.fields.folder ?? '',
    /^kovo_tc_/,
    'every candidate text part carried a distinct canary',
  )
  assert.notEqual(doc.fields.folder, out.handle.canary)
  assert.equal(out.requests, 1)
  const send = app.sent.find(r => r.path === '/uploads/docs')!
  const boundary = /boundary=(\S+)/.exec(send.headers['content-type'] ?? '')?.[1]
  assert.ok(boundary && (send.body ?? '').endsWith(`--${boundary}--\r\n`))
  assert.equal(factory.recipeFor('doc')?.canarySlot, 'body.caption')
})

test('C16 factory: harvestBaselinePair forwards list body + headers and rejects a 200 GraphQL errors[] list (clean twin)', async () => {
  const { app, factory, registry } = setup('run-bl')
  const victimMint = await factory.mintAndBind(VICTIM, 'gadget', 'victim_seed', 'plan-v')
  assert.ok(victimMint.ok, JSON.stringify(victimMint))
  assert.ok((await factory.mintAndBind(ATTACKER, 'gadget', 'attacker_mutation', 'plan-a')).ok)
  const headers = { 'content-type': 'application/json', 'x-kovo-qa': 'list' }
  const body = JSON.stringify({ query: LIST_GADGETS })
  const listOp = {
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    body,
    headers,
    entityKind: 'gadget',
  }
  const before = app.sent.length
  const ok = await factory.harvestBaselinePair(VICTIM, ATTACKER, listOp, 'plan-bl')
  assert.ok(ok.ok, JSON.stringify(ok))
  assert.equal(ok.baseline.victimBaselineId, victimMint.handle.entityId)
  const lists = app.sent.slice(before)
  assert.deepEqual(
    lists.map(r => r.principalId),
    [VICTIM, ATTACKER],
  )
  for (const r of lists) {
    assert.equal(r.body, listOp.body)
    assert.equal(r.headers['x-kovo-qa'], 'list')
    assert.equal(r.headers['content-type'], 'application/json')
  }
  assert.equal(registry.scopedLedger('plan-bl').baselines.length, 1)
  const twin = await factory.harvestBaselinePair(
    VICTIM,
    ATTACKER,
    { ...listOp, body: JSON.stringify({ query: BROKEN_LIST }) },
    'plan-twin',
  )
  assert.deepEqual(twin, { ok: false, reasonCode: 'list_failed', status: 200 })
  assert.equal(registry.scopedLedger('plan-twin').baselines.length, 0)
  // Object bodies are JSON-encoded with a JSON content-type when the op names none.
  const objOp = {
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    body: { query: LIST_GADGETS },
    entityKind: 'gadget',
  }
  assert.ok((await factory.harvestBaselinePair(VICTIM, ATTACKER, objOp)).ok)
  assert.equal(app.sent.at(-1)?.headers['content-type'], 'application/json')
})

test('C16 factory: a 200 GraphQL errors[] create is create_failed, never a minted entity', async () => {
  const { factory, victimHangar } = setup('run-gql-err')
  const wireBody = JSON.stringify({
    query: CREATE_GADGET,
    variables: { input: { title: 't', hangarId: `${victimHangar}x` } },
  })
  const recipe = {
    entityKind: 'gadget',
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    source: 'explicit' as const,
    contentType: 'application/json',
    wireBody,
  }
  const out = await factory.mintAndBind(VICTIM, recipe, 'victim_seed', 'plan-e')
  assert.deepEqual(
    [out.ok, !out.ok && out.reasonCode, !out.ok && out.status],
    [false, 'create_failed', 200],
  )
})

test('C16 factory: JSON-body regression — wire bytes, headers and JSON-pointer canary slot unchanged', async () => {
  const sent: WorldSetupRequest[] = []
  let seq = 0
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    sent.push(req)
    const body = JSON.parse(req.body ?? '{}') as { outer: { label: string; n: number } }
    return {
      status: 201,
      exchangeId: `ex-${++seq}`,
      bodyText: JSON.stringify({ item: { id: rid('w'), label: body.outer.label } }),
    }
  }
  const registry = new RunCanaryRegistry('run-json')
  const factory = registry.createFactory({
    ledger: new PersonaObjectLedger(),
    transport,
    allowedOrigins: [ORIGIN],
  })
  const out = await factory.mintAndBind(
    VICTIM,
    {
      entityKind: 'widget',
      origin: ORIGIN,
      method: 'POST',
      path: '/api/widgets',
      source: 'explicit',
      bodyTemplate: { outer: { label: 'x', n: 3 } },
    },
    'victim_seed',
    'plan-j',
  )
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(sent.length, 1)
  assert.equal(sent[0]!.body, JSON.stringify({ outer: { label: out.handle.canary, n: 3 } }))
  assert.deepEqual(sent[0]!.headers, {
    accept: 'application/json',
    'content-type': 'application/json',
  })
  assert.equal(factory.recipeFor('widget')?.canarySlot, '/outer/label')
})

test('C16 choreo: rewriteTenantContext patches GraphQL inline args, form-urlencoded and multipart via SlotTree', () => {
  const gqlBody = JSON.stringify({
    query: 'query Q { items(orgId: "org_alpha_11", filter: "open") { id } }',
  })
  const gqlOut = rewriteTenantContext(
    {
      role: 'victim_setup',
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json', 'x-org-id': 'org_alpha_11' },
      body: gqlBody,
    },
    'org_alpha_11',
    'org_beta_22',
  )
  assert.equal(
    JSON.parse(gqlOut.body ?? '{}').query,
    'query Q { items(orgId: "org_beta_22", filter: "open") { id } }',
  )
  assert.equal(gqlOut.headers?.['x-org-id'], 'org_beta_22')

  const formOut = rewriteTenantContext(
    {
      role: 'victim_setup',
      origin: ORIGIN,
      method: 'POST',
      path: '/forms/items',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'orgId=org_alpha_11&label=keep',
    },
    'org_alpha_11',
    'org_beta_22',
  )
  assert.equal(formOut.body, 'orgId=org_beta_22&label=keep')

  const mpBody =
    `--${BOUNDARY}\r\nContent-Disposition: form-data; name="orgId"\r\n\r\norg_alpha_11\r\n` +
    `--${BOUNDARY}\r\nContent-Disposition: form-data; name="label"\r\n\r\nkeep\r\n` +
    `--${BOUNDARY}--\r\n`
  const mpOut = rewriteTenantContext(
    {
      role: 'victim_setup',
      origin: ORIGIN,
      method: 'POST',
      path: '/uploads/items',
      headers: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
      body: mpBody,
    },
    'org_alpha_11',
    'org_beta_22',
  )
  assert.deepEqual(multipartFields(mpOut.body ?? ''), { orgId: 'org_beta_22', label: 'keep' })
  assert.ok((mpOut.body ?? '').endsWith(`--${BOUNDARY}--\r\n`))
})

test('C16 choreo: isEnumRoleBody matches live peer roles (including opaque non-English roles) with zero wordlist', () => {
  const personas = new Map<string, ResolvedPersona>([
    [
      'org_a_gold',
      {
        handle: 'org_a_gold',
        tenantRef: 'org-a',
        privilege: 'tier_gold',
        roleLabel: 'tier_gold',
      } as unknown as ResolvedPersona,
    ],
    [
      'org_a_bronze',
      {
        handle: 'org_a_bronze',
        tenantRef: 'org-a',
        privilege: 'tier_bronze',
        roleLabel: 'tier_bronze',
      } as unknown as ResolvedPersona,
    ],
  ])
  const roleCtx = buildPersonaRoleContext(personas, 'org_a_bronze')
  assert.equal(roleCtx.callerRole, 'tier_bronze')
  assert.equal(roleCtx.primaryPrivilegedRole, 'tier_gold')
  const privReq = {
    role: 'probe' as const,
    origin: ORIGIN,
    method: 'PATCH',
    path: '/api/accounts/acc_01/tier',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ accessLevel: 'tier_gold' }),
  }
  assert.equal(isEnumRoleBody(privReq, roleCtx), true)
  const demoted = withEnumRole(privReq, roleCtx, roleCtx.callerRole!)
  assert.equal(JSON.parse(demoted.body ?? '{}').accessLevel, 'tier_bronze')
  assert.equal(isEnumRoleBody(demoted, roleCtx), false)
})
