/**
 * C7-B: unattended browser-session refresh must only be blocked by a run write that actually
 * modified `(origin, path)` on the persona's own origin. A different origin's `POST /`, a write
 * that merely redirected onto the auth origin, a rejected (4xx/5xx) write, or a read-only `GET /`
 * must never produce `Refusing automated browser session refresh on "/"`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  BrowserSessionRefreshBlockedError,
  isVerifyPathModifiedByRun,
  registerBrowserSessionPersonaFromAction,
  type BrowserSessionChromiumLaunchOptions,
  type PlaywrightBrowserLike,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  collectRunModifiedPaths,
  isRunMutationExchange,
  type RunWriteExchangeRow,
} from '../src/server/boundary/auth/run-modified-paths.ts'
import { assignments, brokerExchanges } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN_A = 'https://app.alpha.example'
const ORIGIN_B = 'https://api.beta.example'

function row(origin: string, method: string, pathAndQuery: string, status: number): RunWriteExchangeRow {
  return { origin, method, pathAndQuery, status }
}

describe('C7-B run-modified-paths origin scoping', () => {
  test('only 2xx/3xx state-changing writes count as mutations', () => {
    assert.equal(isRunMutationExchange({ method: 'POST', status: 201 }), true)
    assert.equal(isRunMutationExchange({ method: 'delete', status: 302 }), true)
    assert.equal(isRunMutationExchange({ method: 'POST', status: 400 }), false)
    assert.equal(isRunMutationExchange({ method: 'PUT', status: 405 }), false)
    assert.equal(isRunMutationExchange({ method: 'PATCH', status: 500 }), false)
    assert.equal(isRunMutationExchange({ method: 'GET', status: 200 }), false)
    assert.equal(isRunMutationExchange({ method: 'HEAD', status: 200 }), false)
  })

  test('POST / on origin B never blocks refresh on origin A "/"', () => {
    const paths = collectRunModifiedPaths([row(ORIGIN_B, 'POST', '/', 200)])
    assert.deepEqual(paths, [`${ORIGIN_B}/`])
    assert.equal(isVerifyPathModifiedByRun('/', ORIGIN_A, paths), false)
    assert.equal(isVerifyPathModifiedByRun('/', ORIGIN_B, paths), true)
  })

  test('GET / and rejected POST / on origin A never block refresh on origin A "/"', () => {
    const paths = collectRunModifiedPaths([
      row(ORIGIN_A, 'GET', '/', 200),
      row(ORIGIN_A, 'POST', '/', 404),
      row(ORIGIN_A, 'POST', '/?probe=1', 405),
    ])
    assert.deepEqual(paths, [])
    assert.equal(isVerifyPathModifiedByRun('/', ORIGIN_A, paths), false)
  })

  test('successful POST / on origin A still blocks refresh on origin A "/" (guard preserved)', () => {
    const paths = collectRunModifiedPaths([row(ORIGIN_A, 'POST', '/', 200)])
    assert.equal(isVerifyPathModifiedByRun('/', ORIGIN_A, paths), true)
  })

  test('malformed rows are ignored without throwing', () => {
    const paths = collectRunModifiedPaths([
      row('not a url', 'POST', '/', 200),
      row(ORIGIN_A, 'POST', '', 200),
      row(ORIGIN_A, 'POST', '//evil.example/', 200),
      row(ORIGIN_A, '', '/x', 200),
    ])
    assert.deepEqual(paths, [])
  })
})

function makeStubBrowser(capture: { launches: number }) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<PlaywrightBrowserLike> => {
    capture.launches += 1
    const visited: string[] = []
    return {
      newContext: async () => ({
        addInitScript: async () => undefined,
        route: async () => undefined,
        routeWebSocket: async () => undefined,
        newPage: async () => ({
          goto: async url => { visited.push(url) },
          waitForLoadState: async () => undefined,
          waitForTimeout: async () => undefined,
          url: () => visited[visited.length - 1] ?? 'about:blank',
          on: () => undefined,
          close: async () => undefined,
        }),
        storageState: async () => ({
          cookies: [{
            name: 'app_session', value: 'rotated_cookie_c7b', domain: 'app.alpha.example', path: '/',
            expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const,
          }],
          origins: [],
        }),
        close: async () => undefined,
      }),
      close: async () => undefined,
    }
  }
}

describe('C7-B PersonaAuthManager refresh on "/" with multi-origin run writes', () => {
  test('cross-origin, redirected, and rejected writes never block refresh; a real same-origin write does', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c7b-refresh-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir, { ftsMode: 'preview' })
    t.after(() => store.close())

    const project = store.createProject({
      requestId: randomUUID(),
      name: 'C7-B Refresh Scope App',
      seeds: [ORIGIN_A, ORIGIN_B],
      environment: 'public',
    })
    const persona = registerBrowserSessionPersonaFromAction(store, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'user-a',
      roleLabel: 'member',
      originAllowlist: [ORIGIN_A],
      verifyPath: '/',
      storageState: {
        cookies: [{
          name: 'app_session', value: 'seed_cookie_c7b', domain: 'app.alpha.example', path: '/',
          expires: -1, httpOnly: true, secure: true, sameSite: 'Lax',
        }],
        origins: [],
      },
    })
    const run = store.setEnvironmentMode(
      store.run(store.createRun(newRun.parse({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'Verify origin-scoped refresh guard',
        capabilityTier: 2,
        approvedPersonaIds: [persona.id],
      })).id),
      'staging_isolated',
    )
    const assignmentId = randomUUID()
    store.db.insert(assignments).values({
      id: assignmentId, runId: run.id, phase: 'investigation', status: 'running',
      scopeRevision: run.scopeRevision, goalRevision: run.goalRevision, sessionId: 'sess-c7b',
      attempt: 1, maxTurns: 5, turnsUsed: 1, requestsUsed: 1, parentFactIds: [],
      sourceOrigins: [ORIGIN_A, ORIGIN_B], title: 'Multi-origin writes', objective: 'Test', createdAt: Date.now(),
    }).run()
    const insertExchange = (origin: string, finalOrigin: string, method: string, pathAndQuery: string, status: number) => {
      store.db.insert(brokerExchanges).values({
        id: randomUUID(), runId: run.id, assignmentId, scopeRevision: run.scopeRevision,
        origin, finalOrigin, redirectOrigins: finalOrigin === origin ? [] : [finalOrigin],
        method, pathAndQuery, personaHandle: 'user-a', status, mediaType: 'application/json',
        reqHeaders: {}, respHeaders: {}, bodyPreview: '{}', bodySha256: '0'.repeat(64),
        secretMatches: [], durationMs: 5, createdAt: Date.now(),
      }).run()
    }
    // Origin B's own `POST /`, a B write that redirected onto A, A's read-only `GET /`, and A's rejected `POST /`.
    insertExchange(ORIGIN_B, ORIGIN_B, 'POST', '/', 200)
    insertExchange(ORIGIN_B, ORIGIN_A, 'POST', '/', 302)
    insertExchange(ORIGIN_A, ORIGIN_A, 'GET', '/', 200)
    insertExchange(ORIGIN_A, ORIGIN_A, 'POST', '/', 405)

    const capture = { launches: 0 }
    const authManager = new PersonaAuthManager({
      launchBrowserSession: makeStubBrowser(capture),
      resolveHost: async () => ['93.184.216.34'],
    })
    t.after(() => authManager.stopAll())

    const first = await authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id)
    assert.equal(first.adapterUsed, 'browser_session')
    const second = await authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id)
    assert.equal(second.adapterUsed, 'browser_session')
    assert.ok(capture.launches >= 1, 'refresh must proceed when "/" on the auth origin was never modified')

    // A real, successful same-origin write to "/" still blocks (stored-content guard preserved).
    insertExchange(ORIGIN_A, ORIGIN_A, 'POST', '/', 201)
    await assert.rejects(
      () => authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id),
      err => err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED',
    )
  })
})
