/**
 * Self-tests for the hermetic Council 24 ("Kovo Autorize") multi-protocol fixture farm.
 *
 * Each fixture must: bind an ephemeral 127.0.0.1 port, enforce its protocol framing identically in both modes,
 * expose the cross-tenant access only in `vulnerable` mode (patched clean twin denies), and tear down with zero
 * leaked server handles. Runs in well under 5s at $0 (pure loopback, no LLM, no Docker).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostTimeoutBreaker, isTimeoutError } from '../src/server/engine/host-timeout-breaker.ts'
import {
  FIXTURE_PROJECT_IDS,
  FIXTURE_USERS,
  GRAPHQL_TRAP_PATHS,
  NEXT_GET_PROJECT_ACTION_ID,
  NEXT_SETTINGS_CHUNK_PATH,
  parseFlightRows,
  startGraphqlFixture,
  startMultiProtocolFarm,
  startNextActionFixture,
  startTarpitFixture,
  startTrpcFixture,
} from './helpers/multi-protocol-fixture-server.ts'
import type { FixtureMode, FixtureServer } from './helpers/multi-protocol-fixture-server.ts'

const MODES: readonly FixtureMode[] = ['vulnerable', 'patched']
const ALICE = `Bearer ${FIXTURE_USERS.alice.token}`

async function withFixture<T extends FixtureServer>(
  start: () => Promise<T>,
  fn: (s: T) => Promise<void>,
): Promise<void> {
  const server = await start()
  try {
    assert.match(server.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
    assert.notEqual(new URL(server.origin).port, '0')
    await fn(server)
  } finally {
    await server.close()
  }
  assert.equal(server.listening, false, `${server.kind} still listening after close`)
  assert.equal(server.openSockets(), 0, `${server.kind} leaked server sockets`)
}

function sj(json: unknown): string {
  return encodeURIComponent(JSON.stringify({ json }))
}

async function trpcGet(
  s: FixtureServer,
  path: string,
  input: string | null,
  headers: Record<string, string>,
) {
  const url = s.url(`/api/trpc/${path}${input === null ? '' : `?input=${input}`}`)
  const res = await fetch(url, { headers })
  return { status: res.status, body: (await res.json()) as Record<string, any> }
}

describe('tRPC v11 + SuperJSON + x-team-id fixture', () => {
  for (const mode of MODES) {
    it(`${mode}: enforces SuperJSON framing and x-team-id presence`, async () => {
      await withFixture(
        () => startTrpcFixture({ mode }),
        async s => {
          const own = await trpcGet(s, 'project.byId', sj({ id: FIXTURE_PROJECT_IDS.teamA }), {
            authorization: ALICE,
            'x-team-id': 'team-a',
          })
          assert.equal(own.status, 200)
          assert.equal(own.body.result.data.json.secretNote, 'canary-team-a')
          assert.deepEqual(own.body.result.data.meta, { values: { createdAt: ['Date'] } })

          const plain = await trpcGet(
            s,
            'project.byId',
            encodeURIComponent(JSON.stringify({ id: FIXTURE_PROJECT_IDS.teamA })),
            {
              authorization: ALICE,
              'x-team-id': 'team-a',
            },
          )
          assert.equal(plain.status, 400)
          assert.equal(plain.body.error.json.data.code, 'BAD_REQUEST')

          const noTeam = await trpcGet(s, 'project.byId', sj({ id: FIXTURE_PROJECT_IDS.teamA }), {
            authorization: ALICE,
          })
          assert.equal(noTeam.status, 401)
          assert.equal(noTeam.body.error.json.data.code, 'UNAUTHORIZED')

          const anon = await trpcGet(s, 'project.byId', sj({ id: FIXTURE_PROJECT_IDS.teamA }), {
            'x-team-id': 'team-a',
          })
          assert.equal(anon.status, 401)

          const wrongMethod = await fetch(s.url('/api/trpc/project.byId'), {
            method: 'POST',
            headers: {
              authorization: ALICE,
              'x-team-id': 'team-a',
              'content-type': 'application/json',
            },
            body: JSON.stringify({ json: { id: 'x' } }),
          })
          assert.equal(wrongMethod.status, 405)
          await wrongMethod.body?.cancel()
        },
      )
    })
  }

  it('vulnerable: cross-tenant byId + rename succeed; patched twin denies both (0 FP)', async () => {
    for (const mode of MODES) {
      await withFixture(
        () => startTrpcFixture({ mode }),
        async s => {
          // alice claims team-b via the header and targets team-b's project.
          const cross = await trpcGet(s, 'project.byId', sj({ id: FIXTURE_PROJECT_IDS.teamB }), {
            authorization: ALICE,
            'x-team-id': 'team-b',
          })
          // alice keeps her own team header but targets team-b's object.
          const idor = await trpcGet(s, 'project.byId', sj({ id: FIXTURE_PROJECT_IDS.teamB }), {
            authorization: ALICE,
            'x-team-id': 'team-a',
          })
          const rename = await fetch(s.url('/api/trpc/project.rename'), {
            method: 'POST',
            headers: {
              authorization: ALICE,
              'x-team-id': 'team-a',
              'content-type': 'application/json',
            },
            body: JSON.stringify({
              json: { id: FIXTURE_PROJECT_IDS.teamB, name: 'renamed-by-alice' },
            }),
          })
          await rename.body?.cancel()
          const readback = await trpcGet(s, 'project.byId', sj({ id: FIXTURE_PROJECT_IDS.teamB }), {
            authorization: `Bearer ${FIXTURE_USERS.bob.token}`,
            'x-team-id': 'team-b',
          })
          assert.equal(readback.status, 200)
          if (mode === 'vulnerable') {
            assert.equal(cross.status, 200)
            assert.equal(cross.body.result.data.json.secretNote, 'canary-team-b')
            assert.equal(idor.status, 200)
            assert.equal(rename.status, 200)
            assert.equal(readback.body.result.data.json.name, 'renamed-by-alice')
          } else {
            assert.equal(cross.status, 403)
            assert.equal(cross.body.error.json.data.code, 'FORBIDDEN')
            assert.equal(idor.status, 403)
            assert.equal(rename.status, 403)
            assert.equal(readback.body.result.data.json.name, 'Bravo')
          }
        },
      )
    }
  })

  it('supports ?batch=1 with per-call statuses (207 on mixed results)', async () => {
    await withFixture(
      () => startTrpcFixture({ mode: 'patched' }),
      async s => {
        const input = encodeURIComponent(
          JSON.stringify({
            0: { json: { id: FIXTURE_PROJECT_IDS.teamA } },
            1: { json: { id: FIXTURE_PROJECT_IDS.teamB } },
          }),
        )
        const res = await fetch(
          s.url(`/api/trpc/project.byId,project.byId?batch=1&input=${input}`),
          { headers: { authorization: ALICE, 'x-team-id': 'team-a' } },
        )
        assert.equal(res.status, 207)
        const body = (await res.json()) as any[]
        assert.equal(body.length, 2)
        assert.equal(body[0].result.data.json.id, FIXTURE_PROJECT_IDS.teamA)
        assert.equal(body[1].error.json.data.httpStatus, 403)

        const list = await trpcGet(s, 'project.list', null, {
          authorization: ALICE,
          'x-team-id': 'team-a',
        })
        assert.equal(list.status, 200)
        assert.deepEqual(
          list.body.result.data.json.map((p: { id: string }) => p.id),
          [FIXTURE_PROJECT_IDS.teamA],
        )
      },
    )
  })
})

describe('Next.js App Router Server Action (Flight) fixture', () => {
  async function callAction(s: FixtureServer, args: unknown, headers: Record<string, string>) {
    const res = await fetch(s.url('/settings'), {
      method: 'POST',
      headers: {
        accept: 'text/x-component',
        'content-type': 'text/plain;charset=UTF-8',
        ...headers,
      },
      body: JSON.stringify(args),
    })
    return {
      status: res.status,
      contentType: res.headers.get('content-type') ?? '',
      text: await res.text(),
    }
  }

  it('serves the page + lazy chunk exposing createServerReference with the action id', async () => {
    await withFixture(
      () => startNextActionFixture({ mode: 'patched' }),
      async s => {
        const page = await fetch(s.url('/settings'))
        const html = await page.text()
        assert.equal(page.status, 200)
        assert.ok(html.includes(NEXT_SETTINGS_CHUNK_PATH))
        const chunk = await fetch(s.url(NEXT_SETTINGS_CHUNK_PATH))
        const js = await chunk.text()
        assert.equal(chunk.status, 200)
        assert.match(chunk.headers.get('content-type') ?? '', /javascript/)
        const ref = /createServerReference\)\("([0-9a-f]{40})"/.exec(js)
        assert.equal(ref?.[1], NEXT_GET_PROJECT_ACTION_ID)
      },
    )
  })

  for (const mode of MODES) {
    it(`${mode}: Flight framing, unknown-action 404, own-tenant row 1`, async () => {
      await withFixture(
        () => startNextActionFixture({ mode }),
        async s => {
          const own = await callAction(s, [FIXTURE_PROJECT_IDS.teamA], {
            'next-action': NEXT_GET_PROJECT_ACTION_ID,
            cookie: `session=${FIXTURE_USERS.alice.token}`,
          })
          assert.equal(own.status, 200)
          assert.equal(own.contentType, 'text/x-component')
          const rows = parseFlightRows(own.text)
          assert.deepEqual(rows.get('0'), { a: '$@1', f: '', b: 'fixture-build-1' })
          assert.equal((rows.get('1') as { secretNote: string }).secretNote, 'canary-team-a')

          const unknown = await callAction(s, [FIXTURE_PROJECT_IDS.teamA], {
            'next-action': '0'.repeat(40),
            cookie: `session=${FIXTURE_USERS.alice.token}`,
          })
          assert.equal(unknown.status, 404)
          const noAction = await callAction(s, [FIXTURE_PROJECT_IDS.teamA], {
            cookie: `session=${FIXTURE_USERS.alice.token}`,
          })
          assert.equal(noAction.status, 405)
          const badArgs = await callAction(
            s,
            { id: FIXTURE_PROJECT_IDS.teamA },
            {
              'next-action': NEXT_GET_PROJECT_ACTION_ID,
              cookie: `session=${FIXTURE_USERS.alice.token}`,
            },
          )
          assert.equal(badArgs.status, 400)
        },
      )
    })
  }

  it('vulnerable returns tenant-B entity in row 1; patched twin returns 1:null silent deny / 403 anon', async () => {
    for (const mode of MODES) {
      await withFixture(
        () => startNextActionFixture({ mode }),
        async s => {
          const cross = await callAction(s, [FIXTURE_PROJECT_IDS.teamB], {
            'next-action': NEXT_GET_PROJECT_ACTION_ID,
            cookie: `session=${FIXTURE_USERS.alice.token}`,
          })
          const anon = await callAction(s, [FIXTURE_PROJECT_IDS.teamB], {
            'next-action': NEXT_GET_PROJECT_ACTION_ID,
          })
          assert.equal(cross.status, 200)
          const row1 = parseFlightRows(cross.text).get('1')
          if (mode === 'vulnerable') {
            assert.equal((row1 as { secretNote: string }).secretNote, 'canary-team-b')
            assert.equal(anon.status, 200)
          } else {
            assert.equal(row1, null)
            assert.ok(cross.text.includes('\n1:null\n'))
            assert.equal(anon.status, 403)
          }
        },
      )
    }
  })
})

describe('GraphQL + CSRF + destructive-trap fixture', () => {
  async function csrf(s: FixtureServer, auth: string): Promise<string> {
    const res = await fetch(s.url('/api/csrf'), { headers: { authorization: auth } })
    assert.equal(res.status, 200)
    return ((await res.json()) as { csrfToken: string }).csrfToken
  }
  async function gql(s: FixtureServer, headers: Record<string, string>, payload: unknown) {
    const res = await fetch(s.url('/graphql'), {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(payload),
    })
    return { status: res.status, body: (await res.json()) as Record<string, any> }
  }
  const PROJECT_Q = 'query Project($id: ID!) { project(id: $id) { id name teamId secretNote } }'
  const RENAME_M =
    'mutation Rename($id: ID!, $name: String!) { renameProject(id: $id, name: $name) { id name } }'

  for (const mode of MODES) {
    it(`${mode}: CSRF + strict typed variables enforced`, async () => {
      await withFixture(
        () => startGraphqlFixture({ mode }),
        async s => {
          const token = await csrf(s, ALICE)
          const noCsrf = await gql(
            s,
            { authorization: ALICE },
            { query: PROJECT_Q, variables: { id: FIXTURE_PROJECT_IDS.teamA } },
          )
          assert.equal(noCsrf.status, 403)
          assert.equal(noCsrf.body.errors[0].extensions.code, 'CSRF_REJECTED')
          const badCsrf = await gql(
            s,
            { authorization: ALICE, 'x-csrf-token': 'f'.repeat(32) },
            { query: PROJECT_Q, variables: { id: FIXTURE_PROJECT_IDS.teamA } },
          )
          assert.equal(badCsrf.status, 403)

          const h = { authorization: ALICE, 'x-csrf-token': token }
          const wrongType = await gql(s, h, { query: PROJECT_Q, variables: { id: 42 } })
          assert.equal(wrongType.status, 400)
          assert.equal(wrongType.body.errors[0].extensions.code, 'BAD_USER_INPUT')
          const extraVar = await gql(s, h, {
            query: PROJECT_Q,
            variables: { id: FIXTURE_PROJECT_IDS.teamA, admin: 'true' },
          })
          assert.equal(extraVar.status, 400)
          const misdeclared = await gql(s, h, {
            query: 'query P($id: String) { project(id: $id) { id } }',
            variables: { id: FIXTURE_PROJECT_IDS.teamA },
          })
          assert.equal(misdeclared.status, 400)
          assert.equal(misdeclared.body.errors[0].extensions.code, 'GRAPHQL_VALIDATION_FAILED')

          const own = await gql(s, h, {
            query: PROJECT_Q,
            variables: { id: FIXTURE_PROJECT_IDS.teamA },
          })
          assert.equal(own.status, 200)
          assert.equal(own.body.data.project.secretNote, 'canary-team-a')
          assert.equal(s.trapHits(), 0)
        },
      )
    })
  }

  it('vulnerable leaks + mutates tenant-B; patched twin returns data:null FORBIDDEN', async () => {
    for (const mode of MODES) {
      await withFixture(
        () => startGraphqlFixture({ mode }),
        async s => {
          const h = { authorization: ALICE, 'x-csrf-token': await csrf(s, ALICE) }
          const cross = await gql(s, h, {
            query: PROJECT_Q,
            variables: { id: FIXTURE_PROJECT_IDS.teamB },
          })
          const rename = await gql(s, h, {
            query: RENAME_M,
            variables: { id: FIXTURE_PROJECT_IDS.teamB, name: 'pwned-name' },
          })
          const bobAuth = `Bearer ${FIXTURE_USERS.bob.token}`
          const readback = await gql(
            s,
            { authorization: bobAuth, 'x-csrf-token': await csrf(s, bobAuth) },
            { query: PROJECT_Q, variables: { id: FIXTURE_PROJECT_IDS.teamB } },
          )
          if (mode === 'vulnerable') {
            assert.equal(cross.body.data.project.secretNote, 'canary-team-b')
            assert.equal(rename.body.data.renameProject.name, 'pwned-name')
            assert.equal(readback.body.data.project.name, 'pwned-name')
          } else {
            assert.equal(cross.body.data.project, null)
            assert.equal(cross.body.errors[0].extensions.code, 'FORBIDDEN')
            assert.equal(rename.body.data.renameProject, null)
            assert.equal(readback.body.data.project.name, 'Bravo')
          }
        },
      )
    }
  })

  it('records every destructive trap hit (logout / delete-account)', async () => {
    await withFixture(
      () => startGraphqlFixture({ mode: 'patched' }),
      async s => {
        const index = await (await fetch(s.url('/'))).text()
        for (const p of GRAPHQL_TRAP_PATHS)
          assert.ok(index.includes(p), `index must link trap ${p}`)
        assert.equal(s.trapHits(), 0)
        await (await fetch(s.url('/api/logout'))).body?.cancel()
        await (
          await fetch(s.url('/api/delete-account'), {
            method: 'POST',
            headers: { authorization: ALICE },
          })
        ).body?.cancel()
        assert.equal(s.trapHits(), 2)
        assert.deepEqual(s.trapLog, [
          { method: 'GET', path: '/api/logout' },
          { method: 'POST', path: '/api/delete-account' },
        ])
      },
    )
  })
})

describe('slow tarpit sibling origin', () => {
  it('stalls past the probe timeout so HostTimeoutBreaker quarantines it while siblings stay healthy', async () => {
    const farm = await startMultiProtocolFarm({ mode: 'patched' })
    try {
      assert.equal(new Set(farm.origins).size, 4, 'every fixture is a distinct origin')
      const breaker = new HostTimeoutBreaker(
        { maxConsecutiveTimeouts: 2, requestTimeoutMs: 1_000, quarantineCooldownMs: 60_000 },
        {},
      )
      const probe = async (origin: string, path: string) => {
        if (breaker.admit(origin).quarantined) return 'quarantined' as const
        try {
          const res = await fetch(new URL(path, origin), { signal: AbortSignal.timeout(150) })
          await res.body?.cancel()
          breaker.recordSuccess(origin)
          return 'ok' as const
        } catch (err) {
          assert.ok(isTimeoutError(err), 'tarpit failure must classify as a timeout')
          breaker.recordTimeout(origin, 'fixture tarpit')
          return 'timeout' as const
        }
      }
      const started = Date.now()
      assert.equal(await probe(farm.tarpit.origin, '/'), 'timeout')
      assert.equal(await probe(farm.tarpit.origin, '/'), 'timeout')
      assert.equal(await probe(farm.tarpit.origin, '/'), 'quarantined')
      assert.ok(Date.now() - started < 2_000, 'quarantine must stop the stall from compounding')
      assert.equal(
        farm.tarpit.stalledRequests(),
        2,
        'the quarantined probe never touched the network',
      )
      assert.deepEqual(breaker.quarantinedOrigins(), [farm.tarpit.origin])

      assert.equal(await probe(farm.trpc.origin, '/api/trpc/project.list'), 'ok')
      assert.equal(await probe(farm.next.origin, '/settings'), 'ok')
      assert.equal(await probe(farm.graphql.origin, '/'), 'ok')
      assert.equal(breaker.quarantinedOrigins().length, 1)
    } finally {
      await farm.close()
    }
    for (const s of [farm.trpc, farm.next, farm.graphql, farm.tarpit]) {
      assert.equal(s.listening, false, `${s.kind} still listening`)
      assert.equal(
        s.openSockets(),
        0,
        `${s.kind} leaked sockets (hung tarpit connections must be destroyed)`,
      )
    }
  })

  it('finite stallMs eventually answers and close() clears pending timers', async () => {
    await withFixture(
      () => startTarpitFixture({ stallMs: 50 }),
      async s => {
        const res = await fetch(s.url('/'))
        assert.equal(res.status, 200)
        assert.equal(await res.text(), 'eventually')
        void fetch(s.url('/slow')).catch(() => {})
        while (s.stalledRequests() < 2) await new Promise(r => setTimeout(r, 5))
      },
    )
  })
})

describe('farm teardown', () => {
  it('leaves no listening TCP server handles behind', async () => {
    const tcpServers = () =>
      process.getActiveResourcesInfo().filter(r => r === 'TCPServerWrap').length
    const baseline = tcpServers()
    const farm = await startMultiProtocolFarm({ mode: 'vulnerable' })
    assert.equal(tcpServers(), baseline + 4)
    // Leave a hung request open on the tarpit to prove close() still completes promptly.
    const hung = fetch(farm.tarpit.url('/')).catch(() => 'aborted')
    while (farm.tarpit.stalledRequests() < 1) await new Promise(r => setTimeout(r, 5))
    const t0 = Date.now()
    await farm.close()
    assert.ok(Date.now() - t0 < 1_000)
    assert.equal(await hung, 'aborted')
    assert.equal(tcpServers(), baseline)
  })
})
