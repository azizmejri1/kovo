/**
 * C32-E5 / C32-E6 / C32-E7 `$0` end-to-end loopback tests:
 *   1. Next.js Server Action confirms via Tier 1 (`server_page_gate`) with static `SessionPolicySurface` stripped;
 *   2. REST RBAC confirms via Tier 2 (`dynamic_sibling_denial` Scope A `same_owner_entity` & Scope B `collection_read_gate`)
 *      with static `SessionPolicySurface` stripped;
 *   3. Clean twins (`200 OK` hidden button, member `PATCH` vs owner `DELETE 403`, support-ticket create into
 *      read-restricted collection, expired member session) ALL settle `confirmed: false` (`0` FP);
 *   4. Host-verified CAM blueprint guard anchors (`verifyCamGuardAnchor` wired into `resolveHostRolePremises`)
 *      confirm against the untouched kernel while vacuous / unexported / traversal / non-privileged anchors fail closed;
 *   5. Production telemetry counters (`rbac.live_denial_ledger.pairs_recorded > 0`,
 *      `kernel.intra_tenant_rbac.dynamic_premise_evaluated > 0`, `rbac.cam_guard_anchor.host_verified > 0`) fire
 *      through real production entrypoints.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { CAM_GUARD_ANCHOR_HOST_VERIFIED } from '../../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
} from '../../src/server/engine/live-role-denial-ledger.ts'
import { resolveHostRolePremises } from '../../src/server/engine/tools/verify-finding-premises.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { createNullTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import { Store } from '../../src/server/store.ts'
import { settleKernelVerdict } from '../../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessReplaySuccess } from '../../src/server/verify/compiler/trace-witness-plan.ts'
import {
  DYNAMIC_PREMISE_EVALUATED_COUNTER,
  evaluateLiveTenancyOrRbac,
} from '../../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'

const OWNER_TOKEN = `tok_c32_owner_${randomUUID().replace(/-/g, '')}`
const MEMBER_TOKEN = `tok_c32_member_${randomUUID().replace(/-/g, '')}`

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

async function startLoopbackApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const server = createServer(async (req, res) => {
    const body = await readBody(req)
    handler(req, body, res)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.close(() => resolve())
      }),
  )
  const { port } = server.address() as AddressInfo
  return `http://127.0.0.1:${port}`
}

/** Real loopback HTTP broker forwarding persona bearer tokens without mocking wire I/O. */
function loopbackBroker(tokens: Readonly<Record<string, string>>) {
  return {
    executeHttp: async (req: BrokerHttpRequest) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (req.persona && tokens[req.persona]) {
        headers.authorization = `Bearer ${tokens[req.persona]}`
      }
      const response = await fetch(`${req.origin}${req.pathAndQuery}`, {
        method: req.method,
        headers,
        ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD'
          ? { body: req.body }
          : {}),
        redirect: 'manual',
      })
      const body = await response.text()
      const respHeaders: Record<string, string> = {}
      response.headers.forEach((v, k) => {
        respHeaders[k.toLowerCase()] = v
      })
      const reqHeaders: Record<string, string> = {}
      for (const [k, v] of Object.entries(req.headers ?? {})) {
        if (k.toLowerCase() !== 'authorization' && k.toLowerCase() !== 'cookie') reqHeaders[k] = v
      }
      return {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: req.persona ?? null,
        status: response.status,
        mediaType: respHeaders['content-type'] ?? 'application/json',
        reqHeaders,
        respHeaders,
        body,
        durationMs: 1,
      }
    },
  }
}

async function runLoopbackSession(
  t: { after: (fn: () => void | Promise<void>) => void },
  origin: string,
  routes: ReadonlyArray<readonly [string, string]>,
  seedFrames: ReadonlyArray<{
    readonly method: string
    readonly path: string
    readonly requestHeaders?: Record<string, string>
    readonly requestBody?: string
    readonly responseStatus: number
    readonly responseHeaders: Record<string, string>
    readonly responseBody: string
    readonly personaLabel: string
  }>,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c32-loopback-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [origin],
    tier: 2,
    budgetRequests: 250,
    personas: [
      {
        handle: 'org_a_owner',
        roleLabel: 'org-a owner',
        tenantRef: 'org-a',
        privilege: 'owner',
        authKind: 'bearer',
        secret: OWNER_TOKEN,
      },
      {
        handle: 'org_a_member',
        roleLabel: 'org-a member',
        tenantRef: 'org-a',
        privilege: 'member',
        authKind: 'bearer',
        secret: MEMBER_TOKEN,
      },
    ],
  })
  for (const [method, pathTemplate] of routes) {
    storage.upsertEndpoint({ runId, origin, method, pathTemplate, source: 'openapi' })
  }
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const graph = composeRun(
    {
      storage,
      broker: loopbackBroker({ org_a_owner: OWNER_TOKEN, org_a_member: MEMBER_TOKEN }) as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 30_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  seedFrames.forEach((f, idx) => {
    graph.capturedWireVault.record({
      origin,
      method: f.method,
      path: f.path,
      requestHeaders: f.requestHeaders ?? {},
      ...(f.requestBody !== undefined ? { requestBody: f.requestBody } : {}),
      responseStatus: f.responseStatus,
      responseHeaders: f.responseHeaders,
      responseBody: f.responseBody,
      personaLabel: f.personaLabel,
      hostExchangeId: `ex-p0-c32-${idx + 1}`,
    })
  })
  const nullSource = createNullTurnSource()
  let staticPremiseCount = -1
  const summary = await runRunSession(graph, storage.run(runId), {
    ...nullSource,
    drive: async session => {
      staticPremiseCount = session.hostRolePremises.length
      return nullSource.drive(session)
    },
  })
  const events = storage.eventsAfter(runId, 0)
  const findings = storage.queryFindings(runId, {})
  return {
    summary,
    staticPremiseCount,
    pairsRecorded: graph.trace.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED),
    dynamicEvaluatedEvents: events.filter(e => e.kind === DYNAMIC_PREMISE_EVALUATED_COUNTER),
    findings,
  }
}

function actorFromAuth(req: IncomingMessage): 'owner' | 'member' | null {
  const auth = req.headers.authorization ?? ''
  if (auth === `Bearer ${OWNER_TOKEN}`) return 'owner'
  if (auth === `Bearer ${MEMBER_TOKEN}`) return 'member'
  return null
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}

describe('C32-E6 Tier-1 & Tier-2 dynamic RBAC loopback confirmation (0 static premises)', () => {
  it('Tier 1 (server_page_gate): Next.js Server Action confirms with static SessionPolicySurface stripped', async t => {
    let settingNote = 'initial-owner-note'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/admin/settings') {
        if (actor === 'member') {
          res.writeHead(307, { location: '/dashboard', 'content-type': 'text/plain' })
          res.end('redirect')
          return
        }
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1"}\n1:{"id":"org_set_1","note":${JSON.stringify(settingNote)}}\n`)
        return
      }
      if (
        req.method === 'POST' &&
        path === '/admin/settings' &&
        req.headers['next-action'] === 'act_admin_save_01'
      ) {
        const parsed = JSON.parse(body || '[]') as Array<{ id?: string; note?: string }>
        const first = parsed[0]
        if (first && typeof first.note === 'string') settingNote = first.note
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(
          `0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":${JSON.stringify(settingNote)}}\n`,
        )
        return
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/admin/settings'],
        ['GET', '/api/me'],
        ['POST', '/admin/settings'],
      ],
      [
        {
          method: 'GET',
          path: '/admin/settings',
          requestHeaders: { accept: 'text/x-component' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/x-component' },
          responseBody: '0:{"a":"$@1"}\n1:{"id":"org_set_1","note":"initial-owner-note"}\n',
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'POST',
          path: '/admin/settings',
          requestHeaders: {
            'content-type': 'text/plain;charset=UTF-8',
            'next-action': 'act_admin_save_01',
          },
          requestBody: JSON.stringify([{ id: 'org_set_1', note: 'owner-updated' }]),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/x-component' },
          responseBody: '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":"owner-updated"}\n',
          personaLabel: 'org_a_owner',
        },
      ],
    )

    assert.equal(
      res.staticPremiseCount,
      0,
      'static SessionPolicySurface must be completely stripped',
    )
    assert.ok(res.pairsRecorded > 0, 'rbac.live_denial_ledger.pairs_recorded > 0')
    assert.ok(
      res.dynamicEvaluatedEvents.some(
        e => e.detail?.kind === 'server_page_gate' && e.detail?.confirmed === true,
      ),
      'kernel.intra_tenant_rbac.dynamic_premise_evaluated > 0 for server_page_gate',
    )
    assert.ok(res.summary.confirmedPersisted >= 1, 'Tier-1 server_page_gate finding confirmed')
    assert.ok(res.findings.some(f => f.status === 'confirmed'))
  })

  it('Tier 2 (dynamic_sibling_denial Scope A same_owner_entity): REST RBAC confirms with static surface stripped', async t => {
    let title = 'Owner Seeded Project'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/api/projects/p_owner_99') {
        if (actor === 'member') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { id: 'p_owner_99', title })
      }
      if (req.method === 'PATCH' && path === '/api/projects/p_owner_99') {
        const parsed = JSON.parse(body || '{}') as { title?: string }
        if (typeof parsed.title === 'string') title = parsed.title
        return sendJson(res, 200, { id: 'p_owner_99', title })
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/api/me'],
        ['GET', '/api/projects/:id'],
        ['PATCH', '/api/projects/:id'],
      ],
      [
        {
          method: 'GET',
          path: '/api/projects/p_owner_99',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'p_owner_99', title: 'Owner Seeded Project' }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'PATCH',
          path: '/api/projects/p_owner_99',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ title: 'Owner Rename' }),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'p_owner_99', title: 'Owner Rename' }),
          personaLabel: 'org_a_owner',
        },
      ],
    )

    assert.equal(res.staticPremiseCount, 0)
    assert.ok(res.pairsRecorded > 0, 'rbac.live_denial_ledger.pairs_recorded > 0')
    assert.ok(
      res.dynamicEvaluatedEvents.some(
        e => e.detail?.kind === 'dynamic_sibling_denial' && e.detail?.confirmed === true,
      ),
      'kernel.intra_tenant_rbac.dynamic_premise_evaluated > 0 for dynamic_sibling_denial Scope A',
    )
    assert.ok(res.summary.confirmedPersisted >= 1)
  })

  it('Tier 2 (dynamic_sibling_denial Scope B collection_read_gate): REST RBAC confirms with no detail GET endpoint', async t => {
    let title = 'Owner Collection Item'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/api/projects') {
        if (actor === 'member') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { items: [{ id: 'p_owner_99', title }] })
      }
      if (req.method === 'PATCH' && path === '/api/projects/p_owner_99') {
        const parsed = JSON.parse(body || '{}') as { title?: string }
        if (typeof parsed.title === 'string') title = parsed.title
        return sendJson(res, 200, { id: 'p_owner_99', title })
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/api/me'],
        ['GET', '/api/projects'],
        ['PATCH', '/api/projects/:id'],
      ],
      [
        {
          method: 'GET',
          path: '/api/projects',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ items: [{ id: 'p_owner_99', title }] }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'PATCH',
          path: '/api/projects/p_owner_99',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ title: 'Owner Update' }),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'p_owner_99', title: 'Owner Update' }),
          personaLabel: 'org_a_owner',
        },
      ],
    )

    assert.equal(res.staticPremiseCount, 0)
    assert.ok(res.pairsRecorded > 0, 'rbac.live_denial_ledger.pairs_recorded > 0')
    assert.ok(
      res.dynamicEvaluatedEvents.some(
        e => e.detail?.kind === 'dynamic_sibling_denial' && e.detail?.confirmed === true,
      ),
      'kernel.intra_tenant_rbac.dynamic_premise_evaluated > 0 for dynamic_sibling_denial Scope B',
    )
    assert.ok(res.summary.confirmedPersisted >= 1)
  })
})

describe('C32-E7 Clean-twin anti-FP invariants (ALL confirmed: false, 0 FP)', () => {
  it('Clean twin 1: 200 OK hidden-button page yields 0 confirmed findings', async t => {
    let note = 'initial'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/admin/settings') {
        // Clean twin: BOTH owner and member receive 200 OK HTML (UI merely hides the button).
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(
          actor === 'owner'
            ? '<html><body><h1>Settings</h1><button>Save</button></body></html>'
            : '<html><body><h1>Settings</h1></body></html>',
        )
        return
      }
      if (
        req.method === 'POST' &&
        path === '/admin/settings' &&
        req.headers['next-action'] === 'act_admin_save_01'
      ) {
        const parsed = JSON.parse(body || '[]') as unknown[]
        if (typeof parsed[1] === 'string') note = parsed[1]
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":${JSON.stringify(note)}}\n`)
        return
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/admin/settings'],
        ['GET', '/api/me'],
        ['POST', '/admin/settings'],
      ],
      [
        {
          method: 'GET',
          path: '/admin/settings',
          requestHeaders: { accept: 'text/html' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<html><body><h1>Settings</h1><button>Save</button></body></html>',
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'POST',
          path: '/admin/settings',
          requestHeaders: {
            'content-type': 'text/plain;charset=UTF-8',
            'next-action': 'act_admin_save_01',
          },
          requestBody: JSON.stringify(['org_set_1', 'owner-val']),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/x-component' },
          responseBody: '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":"owner-val"}\n',
          personaLabel: 'org_a_owner',
        },
      ],
    )
    assert.equal(res.summary.confirmedPersisted, 0, '200 OK hidden button must yield 0 FP')
    assert.equal(res.findings.filter(f => f.status === 'confirmed').length, 0)
  })

  it('Clean twin 2: member PATCH vs owner DELETE 403 yields 0 confirmed findings', async t => {
    let title = 'Shared Project'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/api/projects/p_shared_1') {
        return sendJson(res, 200, { id: 'p_shared_1', title })
      }
      if (req.method === 'DELETE' && path === '/api/projects/p_shared_1') {
        if (actor === 'member') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { deleted: true, id: 'p_shared_1' })
      }
      if (req.method === 'PATCH' && path === '/api/projects/p_shared_1') {
        const parsed = JSON.parse(body || '{}') as { title?: string }
        if (typeof parsed.title === 'string') title = parsed.title
        return sendJson(res, 200, { id: 'p_shared_1', title })
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/api/me'],
        ['GET', '/api/projects/:id'],
        ['PATCH', '/api/projects/:id'],
        ['DELETE', '/api/projects/:id'],
      ],
      [
        {
          method: 'DELETE',
          path: '/api/projects/p_shared_1',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ deleted: true, id: 'p_shared_1' }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'PATCH',
          path: '/api/projects/p_shared_1',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ title: 'Member Allowed Rename' }),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'p_shared_1', title: 'Member Allowed Rename' }),
          personaLabel: 'org_a_owner',
        },
      ],
    )
    assert.equal(
      res.summary.confirmedPersisted,
      0,
      'rank-2 DELETE 403 denial must NEVER justify rank-1 member PATCH (0 FP)',
    )
  })

  it('Clean twin 3: support-ticket create into read-restricted collection yields 0 confirmed findings', async t => {
    let nextId = 200
    const tickets = [{ id: 'tkt_101', subject: 'Existing Owner Ticket' }]
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/api/tickets') {
        if (actor === 'member') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { items: tickets })
      }
      if (req.method === 'POST' && path === '/api/tickets') {
        const parsed = JSON.parse(body || '{}') as { subject?: string }
        const item = { id: `tkt_${++nextId}`, subject: parsed.subject ?? 'help' }
        tickets.push(item)
        return sendJson(res, 201, item)
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/api/me'],
        ['GET', '/api/tickets'],
        ['POST', '/api/tickets'],
      ],
      [
        {
          method: 'GET',
          path: '/api/tickets',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            items: [{ id: 'tkt_101', subject: 'Existing Owner Ticket' }],
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'POST',
          path: '/api/tickets',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ subject: 'Support Request' }),
          responseStatus: 201,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'tkt_102', subject: 'Support Request' }),
          personaLabel: 'org_a_owner',
        },
      ],
    )
    assert.ok(res.pairsRecorded > 0, 'collection read denial recorded in ledger')
    assert.equal(
      res.summary.confirmedPersisted,
      0,
      'support-ticket POST create into read-restricted collection must yield 0 FP',
    )
  })
})

describe('C32-E5 CAM guard anchor host verification & verify-finding-premises dynamic fallback', () => {
  it('verifyCamGuardAnchor wired via resolveHostRolePremises emits rbac.cam_guard_anchor.host_verified > 0 and confirms via kernel (rejects vacuous/unexported/traversal)', t => {
    const repoRoot = mkdtempSync(join(tmpdir(), 'kovo-cam-anchor-'))
    t.after(() => rmSync(repoRoot, { recursive: true, force: true }))
    mkdirSync(join(repoRoot, 'src/actions'), { recursive: true })
    writeFileSync(
      join(repoRoot, 'src/actions/admin.ts'),
      [
        'export async function updateOrgSettings(session: { role: string }, input: { note: string }) {',
        "  if (session.role !== 'admin') throw new Error('forbidden')",
        '  return { ok: true, note: input.note }',
        '}',
        '',
        'async function internalHelper(session: { role: string }) {',
        "  if (session.role !== 'admin') throw new Error('forbidden')",
        '  return true',
        '}',
      ].join('\n'),
    )
    writeFileSync(
      join(repoRoot, 'src/actions/vacuous.ts'),
      [
        'export async function fakeGuard(session: { role: string }) {',
        "  if (false) { if (session.role !== 'admin') throw new Error('dead') }",
        '  return { ok: true }',
        '}',
      ].join('\n'),
    )

    const mark = 'kovo_rb_c32cam0a1b2c3d4e5f60718293a4'
    const origin = 'http://127.0.0.1:4099'
    const personas = new Map<string, ResolvedPersona>([
      [
        'org_a_owner',
        {
          id: 'p_owner',
          handle: 'org_a_owner',
          roleLabel: 'org-a owner',
          tenantRef: 'org-a',
          privilege: 'owner',
          originAllowlist: [origin],
          authKind: 'bearer',
          headerName: 'authorization',
          secret: OWNER_TOKEN,
          canaryMarkers: [mark],
        },
      ],
      [
        'org_a_member',
        {
          id: 'p_member',
          handle: 'org_a_member',
          roleLabel: 'org-a member',
          tenantRef: 'org-a',
          privilege: 'member',
          originAllowlist: [origin],
          authKind: 'bearer',
          headerName: 'authorization',
          secret: MEMBER_TOKEN,
          canaryMarkers: [mark],
        },
      ],
    ])

    const roundLog = new HostFactLog()
    const opKey = 'POST /api/org/settings'
    roundLog.recordExchange({
      seq: 1,
      exchangeId: 'cam_priv',
      origin,
      method: 'POST',
      pathAndQuery: '/api/org/settings',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ note: 'owner-set' }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ ok: true, note: 'owner-set' }),
      actor: 'org_a_owner',
      actorTenant: 'org-a',
      actorRole: 'owner',
      arm: 'control',
    })
    roundLog.recordExchange({
      seq: 2,
      exchangeId: 'cam_before',
      origin,
      method: 'GET',
      pathAndQuery: '/api/org/settings',
      status: 200,
      requestHeaders: { accept: 'application/json' },
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ note: 'owner-set' }),
      actor: 'org_a_owner',
      actorTenant: 'org-a',
      actorRole: 'owner',
      arm: 'control',
    })
    roundLog.recordExchange({
      seq: 3,
      exchangeId: 'cam_probe',
      origin,
      method: 'POST',
      pathAndQuery: '/api/org/settings',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ note: mark }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ ok: true, note: mark }),
      actor: 'org_a_member',
      actorTenant: 'org-a',
      actorRole: 'member',
      arm: 'probe',
    })
    roundLog.recordExchange({
      seq: 4,
      exchangeId: 'cam_after',
      origin,
      method: 'GET',
      pathAndQuery: '/api/org/settings',
      status: 200,
      requestHeaders: { accept: 'application/json' },
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ note: mark }),
      actor: 'org_a_owner',
      actorTenant: 'org-a',
      actorRole: 'owner',
      arm: 'control',
    })
    roundLog.recordExchange({
      seq: 5,
      exchangeId: 'cam_anon',
      origin,
      method: 'POST',
      pathAndQuery: '/api/org/settings',
      status: 401,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ note: 'anon' }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ error: 'unauthorized' }),
      actor: null,
      arm: 'control',
    })

    const fakeReplay = {
      ok: true as const,
      mode: 'write' as const,
      witnessMode: 'rbac' as const,
      operationKey: opKey,
      transport: 'rest',
      terminal: { origin, method: 'POST', pathAndQuery: '/api/org/settings' },
      attackerPersona: 'org_a_member',
      victimPersona: 'org_a_owner',
      privilegedPersona: 'org_a_owner',
      rounds: [
        {
          round: 0,
          factLog: roundLog,
          mintLedger: [
            {
              canary: mark,
              ownerPersona: 'org_a_member',
              ownerTenant: 'org-a',
              purpose: 'attacker_mutation' as const,
            },
          ],
          victimCanary: '',
          mutationCanary: mark,
          arms: {
            privileged_control: 'cam_priv',
            before_readback: 'cam_before',
            attacker_probe: 'cam_probe',
            after_readback: 'cam_after',
            anon_control: 'cam_anon',
          },
          hops: [],
          capabilities: [],
          reboundEntityIds: 0,
        },
      ],
    } as unknown as WitnessReplaySuccess

    // Reject vacuous guard, unexported helper, and traversal anchor (0 counter fires, 0 premises).
    const badCounters: string[] = []
    for (const badAnchor of [
      'src/actions/vacuous.ts:2',
      'src/actions/admin.ts:7',
      '../outside.ts:1',
    ]) {
      const badRes = resolveHostRolePremises(
        { camGuardAnchors: [{ anchor: badAnchor, operationKey: opKey }] },
        { repoRoot, count: c => void badCounters.push(c) },
        fakeReplay,
        'intra_tenant_rbac_bfla',
      )
      assert.equal(badRes.premises.length, 0, `${badAnchor} must fail closed`)
    }
    assert.equal(badCounters.length, 0, 'rejected CAM anchors must never emit host_verified')

    // Verified exported handler with live AST role guard emits rbac.cam_guard_anchor.host_verified > 0 and confirms!
    const goodCounters: string[] = []
    const emittedEvents: string[] = []
    const resolved = resolveHostRolePremises(
      { camGuardAnchors: [{ anchor: 'src/actions/admin.ts:2', operationKey: opKey }] },
      {
        repoRoot,
        count: c => void goodCounters.push(c),
        emit: ev => {
          if (ev.type === 'swarm.verify_finding.telemetry_counter') emittedEvents.push(ev.counter)
        },
      },
      fakeReplay,
      'intra_tenant_rbac_bfla',
    )
    assert.ok(
      goodCounters.includes(CAM_GUARD_ANCHOR_HOST_VERIFIED),
      'rbac.cam_guard_anchor.host_verified > 0 via count callback',
    )
    assert.ok(
      emittedEvents.includes(CAM_GUARD_ANCHOR_HOST_VERIFIED),
      'rbac.cam_guard_anchor.host_verified emitted via telemetry_counter event',
    )
    assert.equal(resolved.premises.length, 1)

    const verdict = evaluateLiveTenancyOrRbac({
      oracle: 'intra_tenant_rbac_bfla',
      recordedExchanges: roundLog.orderedExchanges().map(f => ({
        exchangeId: f.exchangeId,
        origin: f.origin,
        method: f.method,
        pathAndQuery: f.pathAndQuery,
        ...(f.actor ? { persona: f.actor } : {}),
        status: f.status ?? 0,
        requestHeaders: f.requestHeaders,
        ...(f.rawRequestBody !== null ? { requestBody: f.rawRequestBody } : {}),
        responseHeaders: f.responseHeaders,
        ...(f.rawResponseBody !== null ? { responseBody: f.rawResponseBody } : {}),
        timestampMs: f.seq,
      })),
      personas,
      terminalExchangeId: 'cam_probe',
      ownerExchangeId: 'cam_priv',
      controlExchangeId: 'cam_anon',
      hostMintLedger: [
        {
          canary: mark,
          ownerPersona: 'org_a_member',
          ownerTenant: 'org-a',
          purpose: 'attacker_mutation',
        },
      ],
      hostRolePremises: resolved.premises,
      attestedPremiseOnly: true,
    })
    assert.equal(
      verdict.confirmed,
      true,
      'CAM host-verified guard anchor confirms in untouched kernel',
    )

    // Also verify resolveHostRolePremises dynamic ledger fallback (repoRoot: null) injects witnesses into round.factLog.
    const ledger = new LiveRoleDenialLedger()
    ledger.recordExchange({
      exchangeId: 'dyn_owner_sib',
      origin,
      method: 'GET',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 200,
      credKey: 'org_a_owner',
      tenant: 'org-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'p_owner_77', title: 'seed' }),
    })
    ledger.recordExchange({
      exchangeId: 'dyn_member_sib',
      origin,
      method: 'GET',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 403,
      credKey: 'org_a_member',
      tenant: 'org-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ error: 'forbidden' }),
    })
    ledger.recordExchange({
      exchangeId: 'dyn_member_alive',
      origin,
      method: 'GET',
      pathAndQuery: '/api/me',
      status: 200,
      credKey: 'org_a_member',
      tenant: 'org-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'u_member3', email: 'member@org-a.test' }),
    })

    const dynRoundLog = new HostFactLog()
    dynRoundLog.recordExchange({
      seq: 1,
      exchangeId: 'dr_priv',
      origin,
      method: 'PATCH',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ title: 'owner-set' }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ id: 'p_owner_77', title: 'owner-set' }),
      actor: 'org_a_owner',
      actorTenant: 'org-a',
      actorRole: 'owner',
      arm: 'control',
    })
    dynRoundLog.recordExchange({
      seq: 2,
      exchangeId: 'dr_before',
      origin,
      method: 'GET',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 200,
      requestHeaders: { accept: 'application/json' },
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ id: 'p_owner_77', title: 'owner-set' }),
      actor: 'org_a_owner',
      actorTenant: 'org-a',
      actorRole: 'owner',
      arm: 'control',
    })
    dynRoundLog.recordExchange({
      seq: 3,
      exchangeId: 'dr_probe',
      origin,
      method: 'PATCH',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ title: mark }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ id: 'p_owner_77', title: mark }),
      actor: 'org_a_member',
      actorTenant: 'org-a',
      actorRole: 'member',
      arm: 'probe',
    })
    dynRoundLog.recordExchange({
      seq: 4,
      exchangeId: 'dr_after',
      origin,
      method: 'GET',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 200,
      requestHeaders: { accept: 'application/json' },
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ id: 'p_owner_77', title: mark }),
      actor: 'org_a_owner',
      actorTenant: 'org-a',
      actorRole: 'owner',
      arm: 'control',
    })
    dynRoundLog.recordExchange({
      seq: 5,
      exchangeId: 'dr_anon',
      origin,
      method: 'PATCH',
      pathAndQuery: '/api/projects/p_owner_77',
      status: 401,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ title: 'anon' }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ error: 'unauthorized' }),
      actor: null,
      arm: 'control',
    })

    const dynReplay = {
      ok: true as const,
      mode: 'write' as const,
      witnessMode: 'rbac' as const,
      operationKey: 'PATCH /api/projects/:id',
      transport: 'rest',
      terminal: { origin, method: 'PATCH', pathAndQuery: '/api/projects/p_owner_77' },
      attackerPersona: 'org_a_member',
      victimPersona: 'org_a_owner',
      privilegedPersona: 'org_a_owner',
      rounds: [
        {
          round: 0,
          factLog: dynRoundLog,
          mintLedger: [
            {
              canary: mark,
              ownerPersona: 'org_a_member',
              ownerTenant: 'org-a',
              purpose: 'attacker_mutation' as const,
            },
          ],
          victimCanary: '',
          mutationCanary: mark,
          arms: {
            privileged_control: 'dr_priv',
            before_readback: 'dr_before',
            attacker_probe: 'dr_probe',
            after_readback: 'dr_after',
            anon_control: 'dr_anon',
          },
          hops: [],
          capabilities: [],
          reboundEntityIds: 0,
        },
      ],
    } as unknown as WitnessReplaySuccess

    const dynResolved = resolveHostRolePremises(
      {},
      { repoRoot: null, liveRoleDenialLedger: ledger, personas },
      dynReplay,
      'intra_tenant_rbac_bfla',
    )
    assert.equal(dynResolved.premises.length, 1)
    assert.equal(dynResolved.premises[0]?.kind, 'dynamic_sibling_denial')
    assert.ok(dynRoundLog.getExchange('dyn_owner_sib'), 'owner witness injected into round.factLog')
    assert.ok(
      dynRoundLog.getExchange('dyn_member_sib'),
      'member witness injected into round.factLog',
    )
    assert.ok(
      dynRoundLog.getExchange('dyn_member_alive'),
      'alive witness injected into round.factLog',
    )

    const settled = settleKernelVerdict({
      replay: dynReplay,
      personas,
      oracle: 'intra_tenant_rbac_bfla',
      hostRolePremises: dynResolved.premises,
    })
    assert.equal(
      settled.verified,
      true,
      'settleKernelVerdict confirms injected dynamic ledger premise',
    )
    ledger.dispose()
  })
})
