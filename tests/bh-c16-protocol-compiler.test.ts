/**
 * Bug-hunt C16 protocol compiler: numeric id preservation (BH3-01), RequestCompiler-routed mutation
 * retargeting (BH3-03), patched header slots on victim-id substitution (BH3-05), and the
 * `attacker_baseline` arm + preserved terminal on re-adjudication (BH3-07).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { compileVariant, decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { BidirectionalSlotCodec } from '../src/server/protocol/slot-codec.ts'
import type {
  AdjudicateTranscriptInput,
  TranscriptAdjudicationOutcome,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  choreographMissingControls,
  runChoreographedAdjudication,
  type ChoreographRequest,
  type ChoreographResponse,
} from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'http://app.local'
const personas = new Map<string, ResolvedPersona>([
  [
    'org_a_member',
    {
      handle: 'org_a_member',
      tenantRef: 'org-a',
      privilege: 'member',
    } as unknown as ResolvedPersona,
  ],
  [
    'org_b_owner',
    { handle: 'org_b_owner', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona,
  ],
])

// ---- BH3-01: numeric ids keep their wire type -------------------------------------------------------------------

test('BH3-01: tRPC numeric documentId patched with "6" stays a JSON number', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/trpc/document.get',
    body: { json: { documentId: 5 } },
  })
  const res = compileVariant(tpl, { value: '6', resolve: { originalValue: '5' } })
  assert.ok(res.ok)
  assert.deepEqual(JSON.parse(res.request.body!), { json: { documentId: 6 } })
})

test('BH3-01: GraphQL inline Int arg and numeric variables stay unquoted numbers', () => {
  const inline = decodeTemplate({
    method: 'POST',
    path: '/graphql',
    body: { query: '{ user(id: 42) { name } }' },
  })
  const a = compileVariant(inline, { value: '43', resolve: { originalValue: '42' } })
  assert.ok(a.ok)
  assert.equal(
    (JSON.parse(a.request.body!) as { query: string }).query,
    '{ user(id: 43) { name } }',
  )

  const vars = decodeTemplate({
    method: 'POST',
    path: '/graphql',
    body: { query: 'query Q($id: Int!) { user(id: $id) { name } }', variables: { id: 42 } },
  })
  const b = compileVariant(vars, { value: '43', resolve: { originalValue: '42' } })
  assert.ok(b.ok)
  assert.deepEqual((JSON.parse(b.request.body!) as { variables: unknown }).variables, { id: 43 })
})

test('BH3-01: codec formats a numeric-text replacement over an Int literal as a bare number', () => {
  const codec = new BidirectionalSlotCodec()
  const tree = codec.decode({
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/graphql' },
    body: '{ user(id: 42) { name } }',
  })
  const leaf = tree.leaves.find(l => l.name === 'id')
  assert.ok(leaf, 'raw GraphQL inline arg slot resolved')
  assert.equal(
    codec.encode(codec.patchSlot(tree, leaf.path, '43')).body,
    '{ user(id: 43) { name } }',
  )
  assert.equal(
    codec.encode(codec.patchSlot(tree, leaf.path, 'u-43')).body,
    '{ user(id: "u-43") { name } }',
    'non-numeric text is quoted',
  )
})

test('BH3-01: string ids stay strings and non-numeric victims never coerce', () => {
  const uuid = '550e8400-e29b-41d4-a716-446655440000'
  const strTpl = decodeTemplate({
    method: 'POST',
    path: '/api/trpc/document.get',
    body: { json: { documentId: uuid } },
  })
  const s = compileVariant(strTpl, { value: '123', resolve: { originalValue: uuid } })
  assert.ok(s.ok)
  assert.deepEqual(
    JSON.parse(s.request.body!),
    { json: { documentId: '123' } },
    'string leaf keeps string type',
  )

  const numTpl = decodeTemplate({
    method: 'POST',
    path: '/api/trpc/document.get',
    body: { json: { documentId: 5 } },
  })
  for (const victim of [uuid, '007', '99999999999999999999']) {
    const n = compileVariant(numTpl, { value: victim, resolve: { originalValue: '5' } })
    assert.ok(n.ok)
    assert.deepEqual(
      JSON.parse(n.request.body!),
      { json: { documentId: victim } },
      `${victim} is not a clean safe number`,
    )
  }
})

// ---- BH3-03: mutation retargeting rides the RequestCompiler -------------------------------------------------------

interface RetargetCase {
  readonly method: string
  readonly path: string
  readonly headers: Record<string, string>
  readonly body: string
  readonly seedArm?: { readonly path: string; readonly body: string }
  readonly createJson: (canary: string) => unknown
  readonly okJson?: unknown
}

async function captureRetargetedProbe(c: RetargetCase): Promise<ChoreographRequest[]> {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: 'ex_probe',
    origin: ORIGIN,
    method: c.method,
    pathAndQuery: c.path,
    status: 200,
    requestHeaders: c.headers,
    rawRequestBody: c.body,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ ok: true }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    actorRole: 'member',
    arm: 'probe',
  })
  const probes: ChoreographRequest[] = []
  let n = 0
  const send = async (persona: string, req: ChoreographRequest): Promise<ChoreographResponse> => {
    n += 1
    if (req.role === 'victim_setup') {
      const canary = /kovo[A-Za-z0-9_-]*/.exec(req.body ?? '')?.[0] ?? ''
      return { exchangeId: `ch_${n}`, status: 200, json: c.createJson(canary) }
    }
    if (req.role === 'probe') probes.push(req)
    if (persona === 'anon')
      return { exchangeId: `ch_${n}`, status: 401, json: { error: 'unauthenticated' } }
    return { exchangeId: `ch_${n}`, status: 200, json: c.okJson ?? { data: { ok: true } } }
  }
  await choreographMissingControls({
    slot: 'victim_seed',
    oracleId: 'tenancy_canary',
    factLog: log,
    personas,
    terminalExchangeId: 'ex_probe',
    sendAsPersona: send,
    ...(c.seedArm
      ? {
          victimSeedCandidates: [
            {
              role: 'victim_setup',
              origin: ORIGIN,
              method: 'POST',
              path: c.seedArm.path,
              body: c.seedArm.body,
            },
          ],
        }
      : {}),
  })
  return probes
}

test('BH3-03: Next.js Server Action array body retargets surveyId and threads the canary into name', async () => {
  const probes = await captureRetargetedProbe({
    method: 'POST',
    path: '/surveys/edit',
    headers: { 'next-action': 'a1b2c3d4e5', 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify([{ surveyId: 'atk-1', name: 'old' }]),
    seedArm: { path: '/api/surveys', body: '{"name":"{{canary}}"}' },
    createJson: canary => ({ id: 'vic-9', name: canary }),
  })
  assert.equal(probes.length, 1)
  const body = JSON.parse(probes[0]!.body!) as Array<Record<string, unknown>>
  assert.ok(Array.isArray(body), 'Server Action array framing preserved')
  assert.equal(body[0]!.surveyId, 'vic-9')
  assert.notEqual(body[0]!.name, 'old', 'mutation canary rides the real text slot')
  assert.equal(body[0]!.title, undefined)
  assert.equal(probes[0]!.headers?.['next-action'], 'a1b2c3d4e5')
})

test('BH3-03: Documenso numeric tRPC ids retarget documentId only (recipientId untouched, stays numeric)', async () => {
  const probes = await captureRetargetedProbe({
    method: 'POST',
    path: '/api/trpc/document.update',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ json: { documentId: 5, recipientId: 9 } }),
    createJson: canary => ({ result: { data: { json: { id: 6, title: canary } } } }),
    okJson: { result: { data: { json: { ok: true } } } },
  })
  assert.equal(probes.length, 1)
  assert.deepEqual(JSON.parse(probes[0]!.body!), { json: { documentId: 6, recipientId: 9 } })
})

test('BH3-03: GraphQL mutation inline arg retargets without injecting a top-level title', async () => {
  const probes = await captureRetargetedProbe({
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: 'mutation { deleteItem(id: "atk-1") { id } }' }),
    seedArm: {
      path: '/graphql',
      body: JSON.stringify({ query: 'mutation { createItem(title: "{{canary}}") { id } }' }),
    },
    createJson: canary => ({ data: { createItem: { id: 'vic-9', title: canary } } }),
  })
  assert.equal(probes.length, 1)
  assert.deepEqual(JSON.parse(probes[0]!.body!), {
    query: 'mutation { deleteItem(id: "vic-9") { id } }',
  })
})

test('BH3-03: sibling *Id keys are never clobbered on REST JSON bodies', async () => {
  const probes = await captureRetargetedProbe({
    method: 'PATCH',
    path: '/api/notes/note-11',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ listId: 'list-3', title: 'mine' }),
    createJson: canary => ({ id: 'note-77', title: canary }),
  })
  assert.equal(probes.length, 1)
  assert.equal(probes[0]!.path, '/api/notes/note-77')
  const body = JSON.parse(probes[0]!.body!) as Record<string, unknown>
  assert.equal(body.listId, 'list-3')
  assert.notEqual(body.title, 'mine')
})

// ---- BH3-05: header slot substitution returns the patched headers ------------------------------------------------

test('BH3-05: RequestCompiler header & path slot substitution returns updated headers cleanly', () => {
  const hdrTemplate = decodeTemplate({
    method: 'GET',
    path: '/api/v1/surveys',
    headers: { 'x-environment-id': 'env-atk-1', accept: 'application/json' },
    allowHeaderNames: new Set(['x-environment-id']),
  })
  const envSlot = hdrTemplate.tree.leaves.find(
    l => l.location === 'header' && l.path.toLowerCase().includes('x-environment-id'),
  )
  assert.ok(envSlot, 'header leaf decoded for x-environment-id')
  const patchedHdr = compileVariant(hdrTemplate, { slotPath: envSlot.path, value: 'env-vic-2' })
  assert.equal(patchedHdr.ok, true)
  if (patchedHdr.ok) {
    assert.equal(patchedHdr.request.headers['x-environment-id'], 'env-vic-2')
    assert.equal(patchedHdr.request.headers.accept, 'application/json')
  }

  const pathTemplate = decodeTemplate({
    method: 'GET',
    path: '/api/items/item-1',
    headers: {},
  })
  const pathLeaf = pathTemplate.tree.leaves.find(
    l => l.location === 'path' && String(l.value) === 'item-1',
  )
  assert.ok(pathLeaf, 'path leaf decoded for item-1')
  const pathOnly = compileVariant(pathTemplate, { slotPath: pathLeaf.path, value: 'item-2' })
  assert.equal(pathOnly.ok, true)
  if (pathOnly.ok) {
    assert.equal(pathOnly.request.path, '/api/items/item-2')
    assert.deepEqual(
      pathOnly.request.headers,
      {},
      'headers stay empty when no header slot was compiled',
    )
  }
})

// ---- BH3-07: attacker_baseline is a control arm and never steals the terminal slot ------------------------------

test('BH3-07: attacker_baseline is tagged control and resolvedTermId is preserved on second adjudication', async () => {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: 'ex_probe',
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/items/item-1',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: '{"title":"x"}',
    responseHeaders: {},
    rawResponseBody: '{"ok":true}',
    actor: 'org_a_member',
    actorTenant: 'org-a',
    actorRole: 'member',
    arm: 'probe',
  })
  const roles = new Map<string, string>()
  let n = 0
  const send = async (_persona: string, req: ChoreographRequest): Promise<ChoreographResponse> => {
    n += 1
    roles.set(`ch_${n}`, req.role)
    return { exchangeId: `ch_${n}`, status: 200, json: { items: [{ id: 'item-9' }] } }
  }
  const inputs: AdjudicateTranscriptInput[] = []
  const adjudicate = (input: AdjudicateTranscriptInput): TranscriptAdjudicationOutcome => {
    inputs.push(input)
    return {
      confirmed: false,
      missingFact: 'attacker_baseline',
      oracleId: 'tenancy_canary',
      rejectedBy: 'missing_attacker_baseline_control',
      evidence: {},
    } as unknown as TranscriptAdjudicationOutcome
  }
  await runChoreographedAdjudication({
    baseInput: { transcript: [] } as unknown as AdjudicateTranscriptInput,
    factLog: log,
    personas,
    adjudicate,
    sendAsPersona: send,
    baselineCollectionCandidates: [
      { role: 'attacker_baseline', origin: ORIGIN, method: 'GET', path: '/api/items' },
    ],
  })
  const baselineId = [...roles].find(([, r]) => r === 'attacker_baseline')?.[0]
  assert.ok(baselineId, 'attacker_baseline arm dispatched')
  assert.equal(log.getExchange(baselineId)?.arm, 'control')
  assert.equal(inputs.length, 2)
  assert.equal(
    inputs[1]!.terminalExchangeId,
    'ex_probe',
    'second adjudication keeps the resolved terminal probe',
  )
})
