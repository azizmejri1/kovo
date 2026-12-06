import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  executeAutorizeReplay,
  type AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import {
  extractServerActionParamShapesFromRepo,
  hydrateServerActionBody,
} from '../src/server/engine/next-action-hydrate.ts'
import {
  PersonaObjectLedger,
  type PersonaObjectEntry,
} from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  enrichMatrixSweepRoutes,
  runStaticObligationSweep,
} from '../src/server/engine/static-obligation-sweep.ts'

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
    id: 'org-a:member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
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
  {
    id: 'anon',
    tenantId: 'public',
    role: 'anon',
    privilegeTier: 'anon',
    authState: 'active',
    multiTenant: false,
  },
]

const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method.toUpperCase()} ${pathTemplate}`,
  origin,
  method: method.toUpperCase(),
  pathTemplate,
  authSchemes: ['bearer'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase()),
  isAuthInfra: false,
  authoritative: true,
})

const makeEntry = (
  overrides: Partial<PersonaObjectEntry> & {
    resourceId: string
    entityKind: string
    fieldName: string
  },
): PersonaObjectEntry => ({
  ownerPersona: 'org-a:owner',
  tenant: 'org-a',
  role: 'owner',
  mintSource: 'resource_harvest',
  origin: 'http://127.0.0.1:4321',
  ...overrides,
})

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function makeLoopbackTransport(): AutorizeReplayTransport {
  let seq = 0
  return async req => {
    const headers: Record<string, string> = { ...req.headers }
    if (req.persona && req.persona !== 'anon') headers['x-test-actor'] = req.persona
    const res = await fetch(`${req.origin}${req.pathAndQuery}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD'
        ? { body: req.body }
        : {}),
      redirect: 'manual',
    })
    const bodyText = await res.text()
    const outHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => {
      outHeaders[k.toLowerCase()] = v
    })
    return {
      status: res.status,
      hostExchangeId: `ex_na_${++seq}`,
      responseHeaders: outHeaders,
      responseBody: bodyText,
    }
  }
}

test('3: extractServerActionParamShapesFromRepo & hydrateServerActionBody handle object, positional, and wrapped "use server" actions', t => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-na-shapes-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'app', 'dashboard'), { recursive: true })
  mkdirSync(join(repoDir, 'app', 'non-server'), { recursive: true })

  writeFileSync(
    join(repoDir, 'app', 'dashboard', 'actions.ts'),
    `'use server'
import { z } from 'zod'

interface UpdateSurveyInput {
  surveyId: string
  environmentId: string
  title: string
}

const ZCreateWebhookInput = z.object({
  organizationId: z.string(),
  url: z.string(),
  name: z.string(),
})

export async function createApiKeyAction({ environmentId, label }: { environmentId: string; label: string }) {
  return { environmentId, label }
}

export async function updateSurveyAction(input: UpdateSurveyInput) {
  return input
}

export async function moveDocumentAction(id: string, projectId: string, data: { title: string }) {
  return { id, projectId, data }
}

export const createWebhookAction = authenticatedActionClient.schema(ZCreateWebhookInput).action(async ({ parsedInput }) => parsedInput)

export async function getEnvironmentAction(environmentId: string) {
  return { environmentId }
}
`,
    'utf8',
  )

  writeFileSync(
    join(repoDir, 'app', 'non-server', 'helper.ts'),
    `
export async function createIgnoredHelper({ environmentId }: { environmentId: string }) { return environmentId }
`,
    'utf8',
  )

  const shapes = extractServerActionParamShapesFromRepo(repoDir)
  assert.ok(
    !shapes.some(s => s.actionName === 'createIgnoredHelper'),
    'must skip files without "use server" directive',
  )

  const apiKeyShape = shapes.find(s => s.actionName === 'createApiKeyAction')
  assert.ok(apiKeyShape)
  assert.equal(apiKeyShape.paramKind, 'object')
  assert.deepEqual(apiKeyShape.fkFields, ['environmentId'])
  assert.equal(apiKeyShape.isMutating, true)
  assert.equal(apiKeyShape.inferredPagePath, '/dashboard')

  const surveyShape = shapes.find(s => s.actionName === 'updateSurveyAction')
  assert.ok(surveyShape)
  assert.equal(surveyShape.paramKind, 'object')
  assert.deepEqual(surveyShape.fkFields, ['surveyId', 'environmentId'])

  const moveShape = shapes.find(s => s.actionName === 'moveDocumentAction')
  assert.ok(moveShape)
  assert.equal(moveShape.paramKind, 'positional')
  assert.deepEqual(moveShape.fkFields, ['projectId'])
  assert.equal(moveShape.isMutating, true)

  const webhookShape = shapes.find(s => s.actionName === 'createWebhookAction')
  assert.ok(webhookShape)
  assert.equal(webhookShape.paramKind, 'object')
  assert.deepEqual(webhookShape.fkFields, ['organizationId'])

  const readShape = shapes.find(s => s.actionName === 'getEnvironmentAction')
  assert.ok(readShape)
  assert.equal(readShape.isMutating, false)

  const victimEntries: PersonaObjectEntry[] = [
    makeEntry({
      resourceId: 'env_org_a_1001',
      entityKind: 'environment',
      fieldName: 'environmentId',
    }),
    makeEntry({ resourceId: 'proj_org_a_2001', entityKind: 'project', fieldName: 'projectId' }),
    makeEntry({ resourceId: 'doc_org_a_3001', entityKind: 'document', fieldName: 'id' }),
  ]
  const attackerEntries: PersonaObjectEntry[] = [
    makeEntry({
      ownerPersona: 'org-b:owner',
      tenant: 'org-b',
      resourceId: 'doc_org_b_9001',
      entityKind: 'document',
      fieldName: 'id',
    }),
  ]

  // Object arg hydration
  const hydObj = hydrateServerActionBody(apiKeyShape, victimEntries, attackerEntries)
  assert.equal(hydObj.secondaryFkField, 'environmentId')
  assert.equal(hydObj.victimEntityKind, 'environment')
  assert.equal(hydObj.victimFkId, 'env_org_a_1001')
  assert.deepEqual(JSON.parse(hydObj.body), [
    { environmentId: 'env_org_a_1001', label: 'kovo_qa_key' },
  ])

  // Positional arg hydration: attacker primary `id` + victim parent FK `projectId` + nested object placeholder
  const hydPos = hydrateServerActionBody(moveShape, victimEntries, attackerEntries)
  assert.equal(hydPos.secondaryFkField, 'projectId')
  assert.equal(hydPos.victimFkId, 'proj_org_a_2001')
  assert.deepEqual(JSON.parse(hydPos.body), [
    'doc_org_b_9001',
    'proj_org_a_2001',
    { title: 'kovo_qa_probe' },
  ])

  // Canary injection preserves secondary FK
  const hydCanary = hydrateServerActionBody(apiKeyShape, victimEntries, attackerEntries, {
    canary: 'kovo_tc_0123456789abcdef0123456789abcdef',
  })
  assert.deepEqual(JSON.parse(hydCanary.body), [
    { environmentId: 'env_org_a_1001', label: 'kovo_tc_0123456789abcdef0123456789abcdef' },
  ])
})

test('4: runStaticObligationSweep hydrates paired Next.js Server Action bodies into Plane-1 vault and Autorize replay detects vulnerable cross-tenant action with 0 FP on clean twin', async t => {
  const createKeyActionId = '7f3a9b1c2d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a'
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-na-e2e-repo-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  mkdirSync(join(repoDir, 'app', 'dashboard'), { recursive: true })
  writeFileSync(
    join(repoDir, 'app', 'dashboard', 'actions.ts'),
    `'use server'
export async function createApiKeyAction(input: { environmentId: string; label: string }) {
  return input
}
`,
    'utf8',
  )

  const runScenario = async (mode: 'vulnerable' | 'clean') => {
    interface KeyRec {
      id: string
      environmentId: string
      label: string
      ownerTenant: string
    }
    const keys: KeyRec[] = []
    let keySeq = 0
    const observedActionBodies: string[] = []

    const actorOf = (req: IncomingMessage): { id: string; tenant: string; role: string } | null => {
      const h = req.headers['x-test-actor']
      const id = typeof h === 'string' ? h : ''
      const role = id.endsWith(':owner') ? 'owner' : 'member'
      if (id.startsWith('org-a:')) return { id, tenant: 'org-a', role }
      if (id.startsWith('org-b:')) return { id, tenant: 'org-b', role }
      return null
    }
    const sendJson = (res: ServerResponse, status: number, payload: unknown) => {
      res.statusCode = status
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify(payload))
    }

    const server = createServer((req, res) => {
      void (async () => {
        const pathOnly = (req.url ?? '/').split('?')[0] ?? '/'
        const method = (req.method ?? 'GET').toUpperCase()
        const actor = actorOf(req)

        if (method === 'GET' && pathOnly === '/') {
          res.statusCode = 200
          res.setHeader('content-type', 'text/html; charset=utf-8')
          res.end('<!doctype html><html><head></head><body>Dashboard</body></html>')
          return
        }
        if (method === 'GET' && pathOnly === '/api/environments') {
          if (!actor) return sendJson(res, 401, { error: 'unauthenticated' })
          const envs =
            actor.tenant === 'org-a'
              ? [{ id: 'env_org_a_1001', name: 'Org A Prod' }]
              : [{ id: 'env_org_b_2002', name: 'Org B Prod' }]
          return sendJson(res, 200, { environments: envs })
        }
        if (method === 'POST' && pathOnly === '/dashboard') {
          const nextAction =
            typeof req.headers['next-action'] === 'string'
              ? req.headers['next-action'].trim().toLowerCase()
              : ''
          if (nextAction !== createKeyActionId)
            return sendJson(res, 404, { error: 'action_not_found' })
          const raw = await readBody(req)
          observedActionBodies.push(raw)
          res.setHeader('content-type', 'text/x-component')
          if (!actor) {
            res.statusCode = 401
            res.end('0:{"ok":false,"error":"UNAUTHENTICATED"}\n')
            return
          }
          let parsed: unknown
          try {
            parsed = JSON.parse(raw)
          } catch {
            res.statusCode = 400
            res.end('0:{"error":"bad_json"}\n')
            return
          }
          if (!Array.isArray(parsed) || !parsed[0] || typeof parsed[0] !== 'object') {
            res.statusCode = 400
            res.end('0:{"error":"expected_action_args_array"}\n')
            return
          }
          const arg0 = parsed[0] as Record<string, unknown>
          const environmentId = typeof arg0.environmentId === 'string' ? arg0.environmentId : ''
          const label = typeof arg0.label === 'string' ? arg0.label : ''
          if (!environmentId || !label) {
            res.statusCode = 400
            res.end('0:{"error":"missing_fields"}\n')
            return
          }
          const envOwner =
            environmentId === 'env_org_a_1001'
              ? 'org-a'
              : environmentId === 'env_org_b_2002'
                ? 'org-b'
                : null
          if (!envOwner) {
            res.statusCode = 404
            res.end('0:{"error":"env_not_found"}\n')
            return
          }
          if (mode === 'clean' && (envOwner !== actor.tenant || actor.role !== 'owner')) {
            res.statusCode = 403
            res.end('0:{"ok":false,"error":"FORBIDDEN"}\n')
            return
          }
          const rec: KeyRec = {
            id: `key_rec_${++keySeq}_${envOwner}`,
            environmentId,
            label,
            ownerTenant: envOwner,
          }
          keys.push(rec)
          res.statusCode = 200
          res.end(`0:${JSON.stringify(rec)}\n`)
          return
        }
        sendJson(res, 404, { error: 'not_found' })
      })()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    })
    const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
    const transport = makeLoopbackTransport()
    const baseRoutes: GridRoute[] = [
      makeRoute(origin, 'GET', '/'),
      makeRoute(origin, 'GET', '/api/environments'),
      makeRoute(origin, 'POST', '/dashboard'),
    ]
    const routes = enrichMatrixSweepRoutes({ baseRoutes, primaryOrigin: origin, repoDir })
    const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
    const vault = new CapturedWireVault()
    const runtimeServerActions = [
      {
        origin,
        actionId: createKeyActionId,
        exportName: 'createApiKeyAction',
        pagePath: '/dashboard',
      },
    ]

    const sweep = await runStaticObligationSweep({
      vault,
      personaLedger: ledger,
      principals: PRINCIPALS,
      routes,
      allowedOrigins: [origin],
      transport,
      runtimeServerActions,
      repoDir,
    })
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
    return { sweep, replay, observedActionBodies, vault }
  }

  const vuln = await runScenario('vulnerable')
  assert.equal(vuln.sweep.activated, true)
  assert.ok(
    vuln.observedActionBodies.some(b => b.includes('env_org_a_1001')),
    'must hydrate victim environmentId into Next-Action JSON array body',
  )
  assert.ok(
    vuln.vault
      .listReplayable()
      .some(f => f.transport === 'next-action' && f.pathAndQuery === '/dashboard'),
    'paired Next-Action frame must be captured into Plane-1 CapturedWireVault',
  )
  assert.ok(
    vuln.replay.anomalies.some(
      a => a.transport === 'next-action' && a.kind === 'ANOMALY_CROSS_TENANT_WRITE',
    ),
    `vulnerable twin must emit cross-tenant write anomaly on Next-Action, got ${JSON.stringify(vuln.replay.anomalies.map(a => [a.transport, a.kind]))}`,
  )

  const clean = await runScenario('clean')
  assert.equal(
    clean.replay.anomalies.filter(a => a.transport === 'next-action').length,
    0,
    'clean twin returning 403 must produce 0 Next-Action anomalies (0 FP)',
  )
})
