import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type {
  AutorizeReplayRequest,
  AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  enrichMatrixSweepRoutes,
  runStaticObligationSweep,
} from '../src/server/engine/static-obligation-sweep.ts'

const ORIGIN = 'http://127.0.0.1:4555'
const VICTIM_ENV = 'env_org_a_1001'
const FOREIGN_ENV = 'env_org_b_2002'
const READ_ACTION = '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b'
const WRITE_ACTION = '9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e'
const PAGE_TEMPLATE = '/environments/:environmentId/surveys'
const VICTIM_PAGE = `/environments/${VICTIM_ENV}/surveys`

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

type ArgCheck = (args: unknown) => boolean

const actionIdOf = (req: AutorizeReplayRequest): string =>
  Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'next-action')?.[1] ?? ''

/** In-memory Server Action host: 2xx Flight row only when the JSON-array args satisfy the action's signature. */
function actionHost(accept: Readonly<Record<string, ArgCheck>>): {
  readonly transport: AutorizeReplayTransport
  readonly sent: AutorizeReplayRequest[]
} {
  const sent: AutorizeReplayRequest[] = []
  let seq = 0
  const transport: AutorizeReplayTransport = async req => {
    sent.push(req)
    const actionId = actionIdOf(req)
    const check = req.method === 'POST' ? accept[actionId.toLowerCase()] : undefined
    let args: unknown = null
    try {
      args = JSON.parse(req.body ?? '')
    } catch {
      args = null
    }
    const ok = Boolean(check && check(args))
    return {
      status: ok ? 200 : check ? 400 : 404,
      hostExchangeId: `ex_hydr_${++seq}`,
      responseHeaders: { 'content-type': ok ? 'text/x-component' : 'application/json' },
      responseBody: ok ? `0:${JSON.stringify({ ok: true, items: [] })}\n` : '{"error":"bad"}',
    }
  }
  return { transport, sent }
}

const isObjectArgWith =
  (key: string, value: string): ArgCheck =>
  args =>
    Array.isArray(args) &&
    args.length === 1 &&
    typeof args[0] === 'object' &&
    args[0] !== null &&
    (args[0] as Record<string, unknown>)[key] === value

const isScalarArg =
  (value: string): ArgCheck =>
  args =>
    Array.isArray(args) && args.length === 1 && args[0] === value

const actionBodies = (sent: readonly AutorizeReplayRequest[], actionId: string): string[] =>
  sent.filter(r => actionIdOf(r) === actionId).map(r => r.body ?? '')

const capturedActionFrames = (vault: CapturedWireVault, actionId: string) =>
  vault.listTemplates().filter(f => f.operationKey.endsWith(`#next-action:${actionId}`))

function withRepo(t: test.TestContext, files: Readonly<Record<string, string>>): string {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-na-hydr-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  for (const [rel, src] of Object.entries(files)) {
    mkdirSync(join(repoDir, rel, '..'), { recursive: true })
    writeFileSync(join(repoDir, rel), src, 'utf8')
  }
  return repoDir
}

test('parsed object signature hydrates its page-scoped key from the victim page URL when the ledger lacks it', async t => {
  const repoDir = withRepo(t, {
    'app/environments/[environmentId]/surveys/actions.ts': `'use server'
export async function getSurveysAction(input: { environmentId: string }) {
  return input
}
`,
  })
  const { transport, sent } = actionHost({
    [READ_ACTION]: isObjectArgWith('environmentId', VICTIM_ENV),
  })
  const routes = enrichMatrixSweepRoutes({
    baseRoutes: [route('GET', '/')],
    primaryOrigin: ORIGIN,
    repoDir,
  })
  const vault = new CapturedWireVault()
  const actions: RuntimeServerAction[] = [
    {
      origin: ORIGIN,
      actionId: READ_ACTION,
      exportName: 'getSurveysAction',
      pageRoute: PAGE_TEMPLATE,
      pagePath: VICTIM_PAGE,
    },
  ]
  const result = await runStaticObligationSweep({
    vault,
    personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
    principals: PRINCIPALS,
    routes,
    allowedOrigins: [ORIGIN],
    transport,
    runtimeServerActions: actions,
    repoDir,
  })
  assert.deepEqual(actionBodies(sent, READ_ACTION), [
    JSON.stringify([{ environmentId: VICTIM_ENV }]),
  ])
  const frames = capturedActionFrames(vault, READ_ACTION)
  assert.equal(frames.length, 1)
  assert.equal(frames[0]!.status, 200)
  assert.equal(frames[0]!.pathAndQuery, VICTIM_PAGE)
  assert.ok(result.framesCaptured >= 1)
})

test('shapeless read action seeds an object arg, then a scalar positional id retry, and captures the 2xx baseline', async t => {
  const { transport, sent } = actionHost({ [READ_ACTION]: isScalarArg(VICTIM_ENV) })
  const vault = new CapturedWireVault()
  await runStaticObligationSweep({
    vault,
    personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
    principals: PRINCIPALS,
    routes: [route('GET', '/')],
    allowedOrigins: [ORIGIN],
    transport,
    runtimeServerActions: [
      {
        origin: ORIGIN,
        actionId: READ_ACTION,
        exportName: 'getEnvironmentAction',
        pageRoute: PAGE_TEMPLATE,
        pagePath: VICTIM_PAGE,
      },
    ],
  })
  assert.deepEqual(actionBodies(sent, READ_ACTION), [
    JSON.stringify([{ environmentId: VICTIM_ENV }]),
    JSON.stringify([VICTIM_ENV]),
  ])
  const frames = capturedActionFrames(vault, READ_ACTION)
  assert.equal(frames.length, 1)
  assert.equal(frames[0]!.rawRequestBody, JSON.stringify([VICTIM_ENV]))
  t.diagnostic(`captured ${frames.length} scalar-arg baseline`)
})

test('unbound page template materializes from the victim-owned captured URL, never a foreign persona URL', async () => {
  const { transport, sent } = actionHost({
    [READ_ACTION]: isObjectArgWith('environmentId', VICTIM_ENV),
  })
  const vault = new CapturedWireVault()
  const page = (persona: string, env: string) =>
    vault.record({
      origin: ORIGIN,
      method: 'GET',
      path: `/environments/${env}/surveys`,
      requestHeaders: { accept: 'application/json' },
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ environment: { id: env } }),
      personaLabel: persona,
      hostExchangeId: `ex_page_${persona}`,
    })
  assert.ok(page('org-b:owner', FOREIGN_ENV))
  assert.ok(page('org-a:owner', VICTIM_ENV))
  await runStaticObligationSweep({
    vault,
    personaLedger: null,
    principals: PRINCIPALS,
    routes: [route('GET', '/')],
    allowedOrigins: [ORIGIN],
    transport,
    runtimeServerActions: [
      {
        origin: ORIGIN,
        actionId: READ_ACTION,
        exportName: 'listSurveysAction',
        pageRoute: PAGE_TEMPLATE,
      },
    ],
  })
  const posts = sent.filter(r => actionIdOf(r) === READ_ACTION)
  assert.equal(posts.length, 1)
  assert.equal(posts[0]!.pathAndQuery, VICTIM_PAGE)
  assert.equal(posts[0]!.body, JSON.stringify([{ environmentId: VICTIM_ENV }]))
  assert.equal(capturedActionFrames(vault, READ_ACTION).length, 1)
})

test('mutating and unnamed actions never receive page-bound ids (read-safe Pass-1 seeding)', async () => {
  const { transport, sent } = actionHost({
    [READ_ACTION]: isObjectArgWith('environmentId', VICTIM_ENV),
    [WRITE_ACTION]: isObjectArgWith('environmentId', VICTIM_ENV),
  })
  const vault = new CapturedWireVault()
  await runStaticObligationSweep({
    vault,
    personaLedger: new PersonaObjectLedger({ principals: PRINCIPALS }),
    principals: PRINCIPALS,
    routes: [route('GET', '/')],
    allowedOrigins: [ORIGIN],
    transport,
    runtimeServerActions: [
      // Unnamed: signature and intent unknown.
      { origin: ORIGIN, actionId: READ_ACTION, pageRoute: PAGE_TEMPLATE, pagePath: VICTIM_PAGE },
      {
        origin: ORIGIN,
        actionId: WRITE_ACTION,
        exportName: 'deleteSurveyAction',
        pageRoute: PAGE_TEMPLATE,
        pagePath: VICTIM_PAGE,
      },
    ],
  })
  for (const id of [READ_ACTION, WRITE_ACTION]) {
    for (const body of actionBodies(sent, id))
      assert.ok(!body.includes(VICTIM_ENV), `${id} got a page id`)
    assert.equal(capturedActionFrames(vault, id).length, 0)
  }
})

test('session-destructive export names are never seeded, even with an empty-arg body', async () => {
  const { transport, sent } = actionHost({ [WRITE_ACTION]: () => true })
  await runStaticObligationSweep({
    vault: new CapturedWireVault(),
    personaLedger: null,
    principals: PRINCIPALS,
    routes: [route('GET', '/')],
    allowedOrigins: [ORIGIN],
    transport,
    runtimeServerActions: [
      {
        origin: ORIGIN,
        actionId: WRITE_ACTION,
        exportName: 'signOutAction',
        pagePath: '/settings',
      },
    ],
  })
  assert.equal(actionBodies(sent, WRITE_ACTION).length, 0)
})
