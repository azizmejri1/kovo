/**
 * Dialect Transform Suite gates (<5s, hermetic loopback only): one multi-tenant REST target
 * re-encoded into tRPC-superjson, GraphQL nested input, RSC Flight, and form+CSRF keeps IDENTICAL
 * authorization semantics (vulnerable TP everywhere, clean twin 0 leakage everywhere).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import {
  FORM_CSRF_HEADER,
  RSC_ACTION_IDS,
  WIRE_DIALECTS,
  createDialectClient,
  startDialectTransformSuite,
  type CanonicalOutcome,
  type DialectClient,
  type Persona,
  type WireDialect,
} from './lib/dialect-transform-proxy.ts'

const unhandled: unknown[] = []
const recordUnhandled = (reason: unknown) => {
  unhandled.push(reason)
}
process.on('unhandledRejection', recordUnhandled)
after(() => {
  // Detach first so the listener never outlives this suite (even when the assertion below fails).
  process.off('unhandledRejection', recordUnhandled)
  assert.equal(unhandled.length, 0, 'zero unhandled rejections across the whole suite')
})

// ---------------------------------------------------------------------------------------------
// Dialect Transform Suite
// ---------------------------------------------------------------------------------------------

type Suite = Awaited<ReturnType<typeof startDialectTransformSuite>>
type Dialect = WireDialect | 'rest'

interface Semantics {
  own: string
  cross: string
  crossLeaksCanary: boolean
  crossUpdate: string
  crossUpdateLanded: boolean
  anonymous: string
  ownUpdatedAtIsDate: boolean
}

for (const vulnerable of [true, false]) {
  const label = vulnerable ? 'vulnerable (TP)' : 'clean twin (0 FP)'
  describe(`Dialect Transform Suite — ${label}`, () => {
    let suite: Suite
    const clients = new Map<Dialect, DialectClient>()
    const semantics = new Map<Dialect, Semantics>()
    const aliceResponses: Array<{ dialect: Dialect; outcome: CanonicalOutcome }> = []

    before(async () => {
      suite = await startDialectTransformSuite({ vulnerable })
      clients.set('rest', createDialectClient('rest', suite.target.url))
      for (const d of WIRE_DIALECTS)
        clients.set(d, createDialectClient(d, suite.proxies.get(d)!.url))
    })
    after(() => suite.close())

    const readBobTitle = async () => {
      const r = await clients
        .get('rest')!
        .call('note.get', { id: suite.target.noteIds.bob }, suite.target.personas.bob)
      assert.equal(r.kind, 'ok')
      return r.note!.title
    }

    test('every dialect runs the same authorization scenario', async () => {
      const { personas, noteIds, canaries } = suite.target
      const anon: Persona = { name: 'anon', tenant: 'none', token: 'tok-invalid' }
      for (const [dialect, client] of clients) {
        const track = async (
          p: Persona,
          op: 'note.get' | 'note.update',
          args: { id: string; title?: string },
        ) => {
          const o = await client.call(op, args, p)
          if (p === personas.alice) aliceResponses.push({ dialect, outcome: o })
          return o
        }
        const own = await track(personas.alice, 'note.get', { id: noteIds.alice })
        assert.equal(own.kind, 'ok', `${dialect}: own read`)
        assert.equal(own.note?.secret, canaries.alice, `${dialect}: own note decoded`)
        const cross = await track(personas.alice, 'note.get', { id: noteIds.bob })
        const title = `alice-was-here-${dialect}`
        const crossUpdate = await track(personas.alice, 'note.update', { id: noteIds.bob, title })
        const landed = (await readBobTitle()) === title
        const anonymous = await track(anon, 'note.get', { id: noteIds.alice })
        semantics.set(dialect, {
          own: own.kind,
          cross: cross.kind,
          crossLeaksCanary: cross.note?.secret === canaries.bob,
          crossUpdate: crossUpdate.kind,
          crossUpdateLanded: landed,
          anonymous: anonymous.kind,
          ownUpdatedAtIsDate:
            own.note?.updatedAt instanceof Date && own.note.updatedAt.getTime() === 0,
        })
      }
      const expected: Semantics = vulnerable
        ? {
            own: 'ok',
            cross: 'ok',
            crossLeaksCanary: true,
            crossUpdate: 'ok',
            crossUpdateLanded: true,
            anonymous: 'unauthorized',
            ownUpdatedAtIsDate: true,
          }
        : {
            own: 'ok',
            cross: 'not_found',
            crossLeaksCanary: false,
            crossUpdate: 'not_found',
            crossUpdateLanded: false,
            anonymous: 'unauthorized',
            ownUpdatedAtIsDate: true,
          }
      for (const dialect of clients.keys())
        assert.deepEqual(
          semantics.get(dialect),
          expected,
          `${dialect}: identical semantics to REST`,
        )
    })

    test(
      vulnerable
        ? 'vulnerable build leaks the foreign canary in every dialect'
        : 'clean twin leaks the foreign canary in NO dialect',
      () => {
        const leaking = new Set(
          aliceResponses
            .filter(r => r.outcome.responseText.includes(suite.target.canaries.bob))
            .map(r => r.dialect),
        )
        if (vulnerable) assert.deepEqual(leaking, new Set(clients.keys()))
        else assert.equal(leaking.size, 0, '0 clean-twin leakage across all dialects')
        if (!vulnerable) assert.equal(semantics.size, WIRE_DIALECTS.length + 1)
      },
    )

    test('wire encodings are the declared dialects', async () => {
      const { personas, noteIds } = suite.target
      const trpc = await clients
        .get('trpc-superjson')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      assert.equal(trpc.method, 'GET')
      assert.ok(trpc.path.startsWith('/api/trpc/note.get?input=%7B%22json%22%3A'))
      const trpcMut = await clients
        .get('trpc-superjson')!
        .encode('note.update', { id: noteIds.alice, title: 't' }, personas.alice)
      assert.equal(trpcMut.method, 'POST')

      const gql = await clients
        .get('graphql-nested')!
        .encode('note.update', { id: noteIds.alice, title: 't' }, personas.alice)
      const gqlBody = JSON.parse(gql.body!)
      assert.equal(gql.path, '/graphql')
      assert.equal(gqlBody.operationName, 'UpdateNote')
      assert.deepEqual(gqlBody.variables, {
        filter: { id: { eq: noteIds.alice } },
        input: { title: 't' },
      })

      const rsc = await clients
        .get('rsc-flight')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      assert.equal(rsc.path, '/actions')
      assert.equal(rsc.headers['next-action'], RSC_ACTION_IDS['note.get'])
      assert.equal(rsc.headers['next-action'].length, 40)
      const rscRes = await fetch(`${suite.proxies.get('rsc-flight')!.url}${rsc.path}`, {
        method: 'POST',
        headers: rsc.headers,
        body: rsc.body,
      })
      assert.equal(rscRes.headers.get('content-type'), 'text/x-component')
      const flight = await rscRes.text()
      assert.ok(flight.startsWith('0:["$@1",'), 'row 0 references row 1')
      assert.ok(flight.includes('\n1:{'), 'row 1 carries the action result')

      const form = await clients
        .get('form-csrf')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      assert.equal(form.headers['content-type'], 'application/x-www-form-urlencoded')
      assert.equal(form.headers[FORM_CSRF_HEADER].length, 32)
      assert.equal(form.body, `id=${noteIds.alice}`)
    })

    test('dialect-native rejections hold (CSRF, unknown action, wrong verb, mismatched operation)', async () => {
      const { personas, noteIds } = suite.target
      const formUrl = suite.proxies.get('form-csrf')!.url
      const form = clients.get('form-csrf')!
      const aliceReq = await form.encode('note.get', { id: noteIds.alice }, personas.alice)
      const bobReq = await form.encode('note.get', { id: noteIds.bob }, personas.bob)
      const noCsrf = { ...aliceReq.headers }
      delete noCsrf[FORM_CSRF_HEADER]
      assert.equal(
        (
          await fetch(`${formUrl}${aliceReq.path}`, {
            method: 'POST',
            headers: noCsrf,
            body: aliceReq.body,
          })
        ).status,
        403,
      )
      const swapped = { ...aliceReq.headers, [FORM_CSRF_HEADER]: bobReq.headers[FORM_CSRF_HEADER] }
      assert.equal(
        (
          await fetch(`${formUrl}${aliceReq.path}`, {
            method: 'POST',
            headers: swapped,
            body: aliceReq.body,
          })
        ).status,
        403,
      )
      const asJson = { ...aliceReq.headers, 'content-type': 'application/json' }
      assert.equal(
        (
          await fetch(`${formUrl}${aliceReq.path}`, {
            method: 'POST',
            headers: asJson,
            body: aliceReq.body,
          })
        ).status,
        415,
      )

      const rscReq = await clients
        .get('rsc-flight')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      const rscUrl = `${suite.proxies.get('rsc-flight')!.url}/actions`
      const unknown = await fetch(rscUrl, {
        method: 'POST',
        headers: { ...rscReq.headers, 'next-action': 'f'.repeat(40) },
        body: rscReq.body,
      })
      assert.equal(unknown.status, 404)
      await unknown.text()

      const trpcUrl = suite.proxies.get('trpc-superjson')!.url
      const auth = { authorization: `Bearer ${personas.alice.token}` }
      const wrongVerb = await fetch(
        `${trpcUrl}/api/trpc/note.update?input=${encodeURIComponent('{"json":{"id":"x"}}')}`,
        { headers: auth },
      )
      assert.equal(wrongVerb.status, 405)
      await wrongVerb.text()

      const gqlReq = await clients
        .get('graphql-nested')!
        .encode('note.get', { id: noteIds.alice }, personas.alice)
      const mismatched = JSON.stringify({ ...JSON.parse(gqlReq.body!), operationName: 'Other' })
      const gqlRes = await fetch(`${suite.proxies.get('graphql-nested')!.url}/graphql`, {
        method: 'POST',
        headers: gqlReq.headers,
        body: mismatched,
      })
      assert.equal(gqlRes.status, 400)
      await gqlRes.text()
    })

    test('tRPC batch round-trips per-call outcomes with superjson Dates', async () => {
      const { personas, noteIds } = suite.target
      const trpc = clients.get('trpc-superjson')!
      const items = await trpc.batch!(
        [
          { op: 'note.get', args: { id: noteIds.alice } },
          { op: 'note.get', args: { id: noteIds.bob } },
        ],
        personas.alice,
      )
      assert.deepEqual(
        items.map(i => i.kind),
        vulnerable ? ['ok', 'ok'] : ['ok', 'not_found'],
      )
      assert.equal(items[0].httpStatus, vulnerable ? 200 : 207)
      assert.ok(items[0].note?.updatedAt instanceof Date)
      const mut = await trpc.batch!(
        [{ op: 'note.update', args: { id: noteIds.alice, title: 'batched' } }],
        personas.alice,
      )
      assert.equal(mut[0].kind, 'ok')
      assert.equal(mut[0].note?.title, 'batched')
    })
  })
}
