/**
 * Persona session self-revocation guard: passive discovery never sends an authenticated logout / signout request,
 * and `RequestAdmissionEngine` / `RequestBroker` deny unmarked persona logout requests (defense in depth) while
 * anonymous requests and deliberate revocation arms (`allowSessionDestructive`) still reach the target.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  BrokerDenied,
  RequestBroker,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'
import { isLogoutPath } from '../src/server/boundary/transport/session-destructive-path.ts'
import { ProbeRunner } from '../src/server/discovery/surface/surface-engine-runner.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const LOGOUT_PATHS = ['/logout', '/signout', '/auth/logout', '/api/v1/sign-out']
const APP_ORIGIN = 'https://app.example.com'

describe('isLogoutPath (single authoritative matcher)', () => {
  test('matches logout / signout segments, ignoring query and percent-encoding', () => {
    for (const p of [...LOGOUT_PATHS, '/user/log_out?next=/', '/logout.php', '/session/log%6Fut']) {
      assert.equal(isLogoutPath(p), true, p)
    }
    for (const p of [
      '/',
      '/mentionGroups',
      '/api/logouts-report',
      '/blog/about',
      '/?q=/logout',
      '/log',
    ]) {
      assert.equal(isLogoutPath(p), false, p)
    }
  })
})

describe('RequestAdmissionEngine persona logout guard', () => {
  const engine = new RequestAdmissionEngine()
  const grant: AdmissionGrant = {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    canRead: origin => origin === APP_ORIGIN,
  } as AdmissionGrant
  const admit = (pathAndQuery: string, extra: Record<string, unknown> = {}) =>
    engine.admit({ origin: APP_ORIGIN, method: 'GET', pathAndQuery, ...extra }, grant)

  test('denies an unmarked persona GET on every logout / signout path with a structured reason', () => {
    for (const path of LOGOUT_PATHS) {
      const decision = admit(path, { personaHandle: 'org_a_owner' })
      assert.equal(decision.outcome, 'deny', path)
      assert.equal(decision.reasonCode, 'session_destructive_logout', path)
      assert.equal(decision.matchedRule, 'session_guard:authenticated_logout')
    }
  })

  test('anonymous logout, explicit allowSessionDestructive, and non-logout persona reads stay admitted', () => {
    assert.equal(admit('/logout').outcome, 'allow')
    const marked = admit('/logout', { personaHandle: 'org_a_owner', allowSessionDestructive: true })
    assert.equal(marked.outcome, 'allow')
    assert.equal(admit('/mentionGroups', { personaHandle: 'org_a_owner' }).outcome, 'allow')
  })
})

describe('RequestBroker persona logout guard (wire level)', () => {
  test('unmarked persona logout never reaches the wire; anonymous and deliberate revocation do', async t => {
    const seen: Array<{ path: string; auth: string | undefined }> = []
    const server = createServer((req, res) => {
      seen.push({ path: req.url ?? '', auth: req.headers.authorization })
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok')
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const owner: ResolvedPersona = {
      id: 'p-org_a_owner',
      handle: 'org_a_owner',
      roleLabel: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: 'owner-token-0123456789',
      canaryMarkers: [],
    }
    const grant: Grant = {
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 500,
      canRead: o => o === origin,
      audit: () => undefined,
      personas: new Map([['org_a_owner', owner]]),
      secrets: [],
    }
    const broker = new RequestBroker()
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const send = (req: Partial<BrokerHttpRequest>) =>
      broker.executeHttp(
        { origin, method: 'GET', pathAndQuery: '/logout', ...req } as BrokerHttpRequest,
        grant,
        AbortSignal.timeout(5_000),
      )

    await assert.rejects(send({ persona: 'org_a_owner' }), (err: unknown) => {
      assert.ok(err instanceof BrokerDenied)
      assert.match((err as Error).message, /logout\/signout requests are blocked/)
      return true
    })
    await assert.rejects(
      send({ persona: 'org_a_owner', pathAndQuery: '/api/v1/sign-out' }),
      BrokerDenied,
    )
    assert.equal(seen.length, 0, 'denied persona logout never reached the target')

    assert.equal((await send({})).status, 200, 'anonymous GET /logout is admitted')
    const marked = await send({ persona: 'org_a_owner', allowSessionDestructive: true })
    assert.equal(marked.status, 200, 'deliberate revocation arm is admitted')
    assert.deepEqual(seen, [
      { path: '/logout', auth: undefined },
      { path: '/logout', auth: 'Bearer owner-token-0123456789' },
    ])
  })
})

describe('RequestBroker persona logout guard (redirect hop)', () => {
  test('persona never follows a same-origin 3xx into logout; anonymous and revocation arms still do', async t => {
    const seen: Array<{ path: string; auth: string | undefined }> = []
    const server = createServer((req, res) => {
      seen.push({ path: req.url ?? '', auth: req.headers.authorization })
      if (req.url === '/account') {
        res.writeHead(302, { location: '/logout' })
        res.end()
        return
      }
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok')
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const owner: ResolvedPersona = {
      id: 'p-org_a_owner',
      handle: 'org_a_owner',
      roleLabel: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: 'owner-token-0123456789',
      canaryMarkers: [],
    }
    const grant: Grant = {
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 500,
      canRead: o => o === origin,
      audit: () => undefined,
      personas: new Map([['org_a_owner', owner]]),
      secrets: [],
    }
    const broker = new RequestBroker()
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const send = (req: Partial<BrokerHttpRequest>) =>
      broker.executeHttp(
        { origin, method: 'GET', pathAndQuery: '/account', ...req } as BrokerHttpRequest,
        grant,
        AbortSignal.timeout(5_000),
      )
    const logoutHits = () => seen.filter(e => e.path === '/logout').length

    const persona = await send({ persona: 'org_a_owner' })
    assert.equal(persona.status, 302, 'persona receives the 3xx as the final exchange')
    assert.equal(logoutHits(), 0, 'persona redirect never reached /logout')

    const anon = await send({})
    assert.equal(anon.status, 200, 'anonymous request still follows into /logout')
    assert.equal(logoutHits(), 1)

    const marked = await send({ persona: 'org_a_owner', allowSessionDestructive: true })
    assert.equal(marked.status, 200, 'deliberate revocation arm still follows into /logout')
    assert.deepEqual(
      seen.filter(e => e.path === '/logout'),
      [
        { path: '/logout', auth: undefined },
        { path: '/logout', auth: 'Bearer owner-token-0123456789' },
      ],
    )
  })
})

describe('passive discovery skips authenticated logout paths', () => {
  test('surface ProbeRunner refuses persona logout probes without spending budget', async () => {
    const sent: string[] = []
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        sent.push(req.pathAndQuery)
        return { status: 200 } as BrokerExchangeResult
      },
    } as unknown as RequestBroker
    const grant = { origin: APP_ORIGIN } as unknown as Grant
    const runner = new ProbeRunner(broker, grant, AbortSignal.timeout(5_000), 10, 'org_a_owner')
    for (const path of LOGOUT_PATHS) {
      const res = await runner.send({ origin: APP_ORIGIN, method: 'GET', pathAndQuery: path })
      assert.equal(res.ok, false, path)
      assert.equal(res.ok ? '' : res.kind, 'denied', path)
    }
    assert.equal(runner.sent, 0)
    assert.equal(
      (await runner.send({ origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/metric' })).ok,
      true,
    )
    assert.deepEqual(sent, ['/metric'])

    const anon = new ProbeRunner(broker, grant, AbortSignal.timeout(5_000), 10)
    assert.equal(
      (await anon.send({ origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/logout' })).ok,
      true,
    )
  })

  test('Phase-0 recon probes discovered JS tokens under the persona but never its logout routes', async t => {
    const ORIGIN = 'http://logout-guard.test'
    const { storage } = makeStore(t, 'logout-guard-db-')
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 1 })
    t.after(() => runAllRunDisposers(setup.runId))
    const links = [...LOGOUT_PATHS, '/mentionGroups', '/mentionUsers', '/metric']
    const html = `<html><body>${links.map(p => `<a href="${p}">x</a>`).join('')}</body></html>`
    const bundle = links.map(p => `fetch(${JSON.stringify(p)})`).join(';\n')
    const requests: Array<{ path: string; persona: string | undefined }> = []
    let seq = 0
    const respond = (req: BrokerHttpRequest, status: number, mediaType: string, body: string) => ({
      id: `ex-${++seq}`,
      origin: req.origin,
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      status,
      mediaType,
      respHeaders: { 'content-type': mediaType },
      reqHeaders: req.headers ?? {},
      body,
      bodyPreview: body.slice(0, 512),
      bodySha256: '0'.repeat(64),
      truncated: false,
      elapsedMs: 1,
      redirectPaths: [],
      redirectOrigins: [req.origin],
      finalOrigin: req.origin,
      finalPathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null,
    })
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        requests.push({ path: req.pathAndQuery, persona: req.persona })
        if (req.pathAndQuery === '/') {
          const page = html.replace('</body>', '<script src="/app.js"></script></body>')
          return respond(req, 200, 'text/html', page)
        }
        if (req.pathAndQuery === '/app.js')
          return respond(req, 200, 'application/javascript', bundle)
        return respond(req, 200, 'application/json', '{"ok":true}')
      },
    } as unknown as RequestBroker
    const grant = {
      runId: setup.runId,
      scopeRevision: 1,
      tier: 1,
      allowLocalLab: true,
      origin: ORIGIN,
      maxRpsPerOrigin: 1000,
      canRead: (o: string) => o === ORIGIN,
      canWrite: () => false,
      canUseAuth: () => true,
      audit: () => undefined,
      personas: new Map([['org_a_owner', { headers: {}, originAllowlist: [ORIGIN] }]]),
    } as unknown as Grant
    await runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 1,
      origins: [ORIGIN],
      personas: ['org_a_owner'],
      broker,
      grant,
      signal: AbortSignal.timeout(30_000),
      perOriginCap: 200,
      budgetRequests: 400,
    })
    const authed = requests.filter(r => r.persona === 'org_a_owner')
    assert.ok(
      authed.some(r => r.path.startsWith('/mention') || r.path.startsWith('/metric')),
      `discovered tokens were probed under the persona: ${authed.map(r => r.path).join(' ')}`,
    )
    const selfRevoking = authed.filter(r => isLogoutPath(r.path))
    assert.deepEqual(selfRevoking, [], 'no authenticated logout / signout request was ever sent')
  })
})
