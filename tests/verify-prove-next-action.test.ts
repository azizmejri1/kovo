/**
 * Next.js App Router Server Action verification seams (non-kernel): `prove.accessBoundary` / `prove.persistedMutation`
 * Flight request framing + Flight readback decoding (incl. non-empty -> empty deletion, 0 FP on an unchanged clean
 * twin), live `file:line` / `paramShape` on the protocol surface, and on-demand role premises bound to
 * `POST <page>#next-action:<id>` through Phase-0 live Server Actions.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/index.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { buildExploreProtocolSurface } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import { attachServerActionShapes } from '../src/server/engine/next-action-hydrate.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { autoResolvedRolePremises } from '../src/server/engine/tools/verify-finding-premises.ts'
import {
  handleProveAccessBoundary,
  handleProvePersistedMutation,
} from '../src/server/verify/inline/verify-prove-handlers-boundary.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const ORIGIN = 'http://127.0.0.1:3000'
const ACTION_ID = 'ab'.repeat(20)
const PAGE = '/environments/:environmentId/surveys/:surveyId/summary'

type Reply = { status: number; body: string; headers?: Record<string, string> }

function fakeHost(responder: (args: Record<string, unknown>, n: number) => Reply) {
  const transcript = new TranscriptStore()
  const sent: Record<string, unknown>[] = []
  const host: ProveHandlerHost = {
    runId: 'run-next-action-prove',
    transcript,
    defaultOrigin: ORIGIN,
    canaryBroker: undefined,
    scrubRecord: v => v,
    async runOob() {
      return {}
    },
    async runRace() {
      return {}
    },
    async runHttpExchange(args, nonce) {
      sent.push(args)
      const res = responder(args, sent.length)
      const method = String(args.method ?? 'GET').toUpperCase()
      const pathAndQuery = String(args.path ?? '/')
      const headers = res.headers ?? { 'content-type': 'application/json' }
      const rec = transcript.record({
        op: 'http',
        startedAt: 1_000 + sent.length * 10,
        durationMs: 5,
        request: {
          origin: ORIGIN,
          method,
          pathAndQuery,
          headers: {},
          bodyBytes: 0,
          bodySha256: '0'.repeat(64),
          nonce,
          sessionRole: String(args.sessionGroupRole ?? 'probe'),
        },
        body: res.body,
        response: {
          status: res.status,
          headers,
          bodyBytes: Buffer.byteLength(res.body),
          bodySha256: '1'.repeat(64),
          mediaType: headers['content-type'] ?? 'application/json',
          redirectOrigins: [],
        },
      })
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers,
        body: res.body,
        bodyPreview: res.body.slice(0, 120),
        bodyBytes: Buffer.byteLength(res.body),
        bodySha256: '1'.repeat(64),
        durationMs: 5,
        personaHandle: null,
      }
    },
  }
  return { host, sent }
}

const header = (args: Record<string, unknown>, name: string): string | undefined => {
  const h = (args.headers ?? {}) as Record<string, string>
  const key = Object.keys(h).find(k => k.toLowerCase() === name)
  return key ? h[key] : undefined
}

const flight = (value: unknown): Reply => ({
  status: 200,
  headers: { 'content-type': 'text/x-component' },
  body: `0:{"a":"$@1","f":"","b":"build"}\n1:${JSON.stringify(value)}\n`,
})

describe('prove handlers frame Next.js Server Action arms', () => {
  it('handleProveAccessBoundary keeps top-level Next-Action headers + array body under both arms', async () => {
    const { host, sent } = fakeHost(() => ({ status: 403, body: '{"error":"forbidden"}' }))
    await handleProveAccessBoundary(
      host,
      {
        route: '/environments/env1/surveys/s1/summary',
        method: 'POST',
        headers: { 'Next-Action': ACTION_ID },
        body: [{ surveyId: 's1' }],
        controlPersona: 'owner',
        probePersona: 'member',
        probeOptions: { headers: { 'x-extra': '1' } },
      },
      'n1',
    )
    assert.equal(sent.length, 2)
    for (const arm of sent) {
      assert.equal(header(arm, 'next-action'), ACTION_ID)
      assert.equal(header(arm, 'content-type'), 'text/plain;charset=UTF-8')
      assert.equal(header(arm, 'accept'), 'text/x-component')
      assert.equal(arm.body, JSON.stringify([{ surveyId: 's1' }]))
      assert.equal(arm.method, 'POST')
    }
    assert.equal(header(sent[1]!, 'x-extra'), '1', 'arm headers merge over the shared defaults')
  })

  it('an actionId + object body wraps the argument in [body] and an arm body replaces the shared one', async () => {
    const { host, sent } = fakeHost(() => ({ status: 200, body: '{"ok":true}' }))
    await handleProveAccessBoundary(
      host,
      {
        route: '/environments/env1/surveys/s1/summary',
        method: 'POST',
        actionId: ACTION_ID,
        json: { surveyId: 's1' },
        controlOptions: { body: { surveyId: 'own' } },
      },
      'n2',
    )
    assert.equal(header(sent[0]!, 'next-action'), ACTION_ID)
    assert.equal(sent[0]!.body, JSON.stringify([{ surveyId: 'own' }]))
    assert.equal(sent[1]!.body, JSON.stringify([{ surveyId: 's1' }]))
    assert.equal(header(sent[1]!, 'content-type'), 'text/plain;charset=UTF-8')
  })

  it('non-Server-Action arms keep the JSON defaults', async () => {
    const { host, sent } = fakeHost(() => ({ status: 200, body: '{"ok":true}' }))
    await handleProveAccessBoundary(
      host,
      { route: '/api/items', method: 'POST', body: { a: 1 } },
      'n3',
    )
    assert.equal(header(sent[0]!, 'content-type'), 'application/json')
    assert.equal(sent[0]!.body, '{"a":1}')
  })
})

describe('handleProvePersistedMutation decodes Flight readbacks', () => {
  const readRoute = {
    path: '/environments/env1/surveys',
    headers: { 'Next-Action': 'cd'.repeat(20) },
    body: [{ environmentId: 'env1' }],
  }
  const mutation = { path: '/environments/env1/surveys/s1/summary', body: { surveyId: 's1' } }

  it('recognizes non-empty -> empty list deletion in delete mode', async () => {
    const { host, sent } = fakeHost((_a, n) =>
      n === 1
        ? flight({ data: [{ id: 's1' }] })
        : n === 2
          ? flight({ data: null })
          : flight({ data: [] }),
    )
    const out = (await handleProvePersistedMutation(
      host,
      { readRoute, mutation, actionId: ACTION_ID, mode: 'delete' },
      'n4',
    )) as { delta: { changed: boolean; collectionPath?: string }; missingEvidence: string[] }
    assert.equal(sent[0]!.method, 'POST', 'a Server Action readback defaults to POST')
    assert.equal(header(sent[1]!, 'next-action'), ACTION_ID)
    assert.equal(sent[1]!.body, JSON.stringify([{ surveyId: 's1' }]))
    assert.equal(header(sent[1]!, 'accept'), 'text/x-component')
    assert.equal(out.delta.changed, true)
    assert.equal(out.delta.collectionPath, 'data')
    assert.ok(!out.missingEvidence.includes('json_readback'), 'Flight readback decoded')
    assert.ok(!out.missingEvidence.includes('delete_readback'))
  })

  it('a fieldPath naming the collection item also binds the deletion', async () => {
    const { host } = fakeHost((_a, n) =>
      n === 1
        ? flight({ data: [{ id: 's1' }] })
        : n === 2
          ? flight({ data: null })
          : flight({ data: [] }),
    )
    const out = (await handleProvePersistedMutation(
      host,
      { readRoute, mutation, actionId: ACTION_ID, mode: 'delete', fieldPath: 'data[0].id' },
      'n5',
    )) as { delta: { changed: boolean }; missingEvidence: string[] }
    assert.equal(out.delta.changed, true)
    assert.ok(!out.missingEvidence.some(m => m.startsWith('field_delta')))
  })

  it('rejects an unchanged clean-twin readback (0 FP)', async () => {
    const { host } = fakeHost((_a, n) =>
      n === 2 ? flight({ data: null }) : flight({ data: [{ id: 's1' }] }),
    )
    const out = (await handleProvePersistedMutation(
      host,
      { readRoute, mutation, actionId: ACTION_ID, mode: 'delete' },
      'n6',
    )) as { ok: boolean; delta: { changed: boolean }; missingEvidence: string[] }
    assert.equal(out.ok, false)
    assert.equal(out.delta.changed, false)
    assert.ok(out.missingEvidence.includes('delete_readback'))
  })

  it('never binds a deletion collection outside delete mode without a collection fieldPath', async () => {
    const { host } = fakeHost((_a, n) =>
      n === 1
        ? flight({ data: [{ id: 's1' }] })
        : n === 2
          ? flight({ data: null })
          : flight({ data: [] }),
    )
    const out = (await handleProvePersistedMutation(
      host,
      { readRoute, mutation, actionId: ACTION_ID },
      'n7',
    )) as { delta: { collectionPath?: string }; missingEvidence: string[] }
    assert.equal(out.delta.collectionPath, undefined)
    assert.ok(!out.missingEvidence.includes('delete_readback'))
  })
})

describe('protocol surface carries Server Action source + param shape', () => {
  const routes: GridRoute[] = [
    {
      routeKey: `GET ${ORIGIN}/`,
      origin: ORIGIN,
      method: 'GET',
      pathTemplate: '/',
      authSchemes: [],
      isMutation: false,
      isAuthInfra: false,
      authoritative: true,
    },
  ]
  const actionFile =
    'apps/web/app/(app)/environments/[environmentId]/surveys/[surveyId]/summary/actions.ts'
  const routeIr: RouteGuardIRRecord[] = [
    {
      opKey: `server_action:POST ${PAGE}#action:deleteSurveyAction`,
      protocol: 'server_action',
      framework: 'next-server-action',
      method: 'POST',
      pathTemplate: PAGE,
      sourceFile: actionFile,
      line: 42,
      mountChain: [],
      guardChain: ['authenticatedActionClient'],
      paramSlots: [],
      provenance: 'proven',
      confidence: 1,
    },
  ]
  const serverActions = [
    { origin: ORIGIN, actionId: ACTION_ID, exportName: 'deleteSurveyAction', pageRoute: PAGE },
  ]

  it('buildAppKnowledgeIndex attaches file:line on paired live BriefingServerAction rows', () => {
    const index = buildAppKnowledgeIndex({ routes, serverActions, staticRoutes: routeIr })
    const row = index.surface.serverActions.find(a => a.actionId === ACTION_ID)
    assert.ok(row)
    assert.equal(row.file, actionFile)
    assert.equal(row.line, 42)
    assert.equal(row.sourceOnly, undefined)
  })

  it('buildExploreProtocolSurface attaches the static paramShape by export name', () => {
    attachServerActionShapes(routes, [
      {
        actionName: 'deleteSurveyAction',
        file: actionFile,
        paramKind: 'object',
        paramNames: ['surveyId'],
        fkFields: ['surveyId'],
        stringFields: [],
        isMutating: true,
      },
    ])
    const surface = buildExploreProtocolSurface({ routes, serverActions })
    const action = surface.serverActions?.find(a => a.actionId === ACTION_ID)
    assert.deepEqual(action?.paramShape, {
      paramKind: 'object',
      paramNames: ['surveyId'],
      isMutating: true,
    })
    assert.ok(!JSON.stringify(action).includes(actionFile), 'no source paths in the REPL catalog')
  })
})

describe('autoResolvedRolePremises binds live Server Actions', () => {
  const write = (root: string, rel: string, lines: string[]) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'))
  }
  const fixture = (twin: 'vulnerable' | 'clean'): string => {
    const root = mkdtempSync(join(tmpdir(), `kovo-na-premise-${twin}-`))
    write(root, 'apps/web/lib/utils/action-client.ts', [
      "import { createSafeActionClient } from 'next-safe-action'",
      'export const actionClient = createSafeActionClient()',
      'export const authenticatedActionClient = actionClient.use(async ({ next }) => {',
      '  const session = await getServerSession()',
      "  if (!session) throw new Error('UNAUTHENTICATED')",
      '  return next({ ctx: { user: session.user } })',
      '})',
    ])
    const guard = "  if (ctx.user.role !== 'owner') throw new Error('FORBIDDEN')"
    write(
      root,
      'apps/web/app/(app)/environments/[environmentId]/surveys/[surveyId]/summary/actions.ts',
      [
        "'use server'",
        "import { authenticatedActionClient } from '@/lib/utils/action-client'",
        'export const updateSurveyAction = authenticatedActionClient.schema(ZUpdate).action(async ({ ctx, parsedInput }) => {',
        guard,
        '  return updateSurvey(parsedInput.surveyId, parsedInput.data)',
        '})',
        '',
        'export const deleteOrganizationAction = authenticatedActionClient.schema(ZDelete).action(async ({ ctx, parsedInput }) => {',
        ...(twin === 'clean' ? [guard] : []),
        '  return deleteOrganization(parsedInput.organizationId)',
        '})',
        '',
        'export const archiveSurveyAction = authenticatedActionClient.schema(ZArchive).action(async ({ ctx, parsedInput }) => {',
        guard,
        '  return archiveSurvey(parsedInput.surveyId)',
        '})',
      ],
    )
    return root
  }
  const actions = [
    {
      origin: ORIGIN,
      actionId: ACTION_ID,
      exportName: 'deleteOrganizationAction',
      pageRoute: PAGE,
    },
    {
      origin: ORIGIN,
      actionId: 'cd'.repeat(20),
      exportName: 'updateSurveyAction',
      pageRoute: PAGE,
    },
  ]
  const opKey = `POST ${PAGE}#next-action:${ACTION_ID}`

  it('resolves the next-action operation key against the authenticatedActionClient sibling-guard lead', () => {
    const root = fixture('vulnerable')
    try {
      const bound = autoResolvedRolePremises(root, opKey, actions)
      assert.equal(bound.kind, 'sibling_handler_premise')
      assert.ok(bound.premises.length > 0)
      assert.ok(bound.premises.every(p => p.operationKey === opKey))
      assert.ok(bound.premises.some(p => p.requiredRole === 'owner'))
      const unbound = autoResolvedRolePremises(root, opKey)
      assert.equal(unbound.kind, null, 'without live actions the next-action key binds nothing')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('binds nothing on the guarded clean twin (0 FP)', () => {
    const root = fixture('clean')
    try {
      const bound = autoResolvedRolePremises(root, opKey, actions)
      assert.ok(bound.kind !== 'sibling_handler_premise')
      assert.ok(!bound.premises.some(p => p.kind === 'role_defining_mutation'))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
