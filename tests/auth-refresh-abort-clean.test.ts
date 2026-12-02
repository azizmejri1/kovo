/**
 * Cycle 2 Stream B: browser session refresh abort is a clean lifecycle cancellation.
 *
 * Root cause (live Cycle 1 dogfood): when a run finished/aborted, the refresh abort handler closed
 * page/context/browser/proxy concurrently while `page.goto` was still in flight. The loopback proxy
 * could die before Chromium, so the in-flight navigation surfaced as a raw proxy-connection or
 * closed-context error, which persona-auth then wrapped as AUTH_FAILED and emitted as a user-facing
 * `persona.refresh_failed` "Auth issue" warning.
 *
 * These hermetic tests drive the real `refreshBrowserSession` / `PersonaSessionPool` /
 * `PersonaAuthManager` code with an injected fake Chromium (no real browser, no network) and assert
 * behavior only:
 *   - abort mid-navigation tears down strictly page -> context -> browser -> proxy (the proxy stays
 *     reachable until the browser has finished closing) and rejects with BrowserRefreshAbortedError;
 *   - persona-auth treats that cancellation as benign (zero `persona.refresh_failed` events, no
 *     circuit-breaker penalty), while genuine non-aborted failures still warn.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  type PlaywrightBrowserLike,
  type PlaywrightContextLike,
  type PlaywrightPageLike,
  type PlaywrightStorageState,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager, PersonaSessionPool } from '../src/server/boundary/auth/persona-auth.ts'
import {
  BrowserRefreshAbortedError,
  isBrowserRefreshAbortedError,
  isPersonaRefreshCancellation,
} from '../src/server/boundary/auth/refresh-abort.ts'
import { createBrowserSessionPersona } from '../src/server/boundary/custody/vault.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'

const APP_ORIGIN = 'https://app.refresh-abort.example'
const PUBLIC_ADDR = '93.184.216.34'
const resolveHost = async () => [PUBLIC_ADDR]

const CLOSED_TARGET_MESSAGE = 'page.goto: Target page, context or browser has been closed'

function seedStorageState(value = 'sess_cookie_value_abcdef123456'): PlaywrightStorageState {
  return {
    cookies: [{
      name: 'app_session',
      value,
      domain: 'app.refresh-abort.example',
      path: '/',
      expires: -1,
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
    }],
    origins: [],
  }
}

/** TCP liveness probe: true when something is still accepting connections on the proxy port. */
function isListening(server: string | undefined): Promise<boolean> {
  if (!server) return Promise.resolve(false)
  const { hostname, port } = new URL(server)
  return new Promise(resolveProbe => {
    const socket = connect({ host: hostname, port: Number(port) })
    const done = (alive: boolean) => {
      socket.destroy()
      resolveProbe(alive)
    }
    socket.once('connect', () => done(true))
    socket.once('error', () => done(false))
    socket.setTimeout(1_000, () => done(false))
  })
}

const tick = (ms = 5) => new Promise<void>(r => setTimeout(r, ms))

type GotoMode = 'ok' | 'hang-until-closed' | 'timeout'

/**
 * Fake Chromium mirroring Playwright teardown semantics: an in-flight `goto` rejects with a
 * closed-target error once its page closes. Each close() is asynchronous so any concurrent
 * (non-serialized) teardown would interleave in `log`.
 */
function createFakeChromium(opts: { gotoMode: () => GotoMode; contextGate?: Promise<void> }) {
  const log: string[] = []
  const proxyAliveAtCloseEnd: Record<string, boolean> = {}
  let proxyServer: string | undefined
  let gotoCalls = 0
  let launchCalls = 0
  let newContextCalls = 0
  let notifyGoto: (() => void) | null = null
  let gotoStarted = new Promise<void>(r => { notifyGoto = r })

  const closeStep = (name: string) => async () => {
    log.push(`${name}:start`)
    await tick(10)
    proxyAliveAtCloseEnd[name] = await isListening(proxyServer)
    log.push(`${name}:end`)
  }

  const makePage = (): PlaywrightPageLike => {
    let closed = false
    let rejectInFlight: ((err: Error) => void) | null = null
    const doClose = closeStep('page')
    return {
      async goto() {
        gotoCalls += 1
        notifyGoto?.()
        const mode = opts.gotoMode()
        if (mode === 'timeout') throw new Error('page.goto: Timeout 20000ms exceeded.')
        if (mode === 'ok') return null
        return await new Promise<unknown>((_resolve, reject) => {
          if (closed) return reject(new Error(CLOSED_TARGET_MESSAGE))
          rejectInFlight = reject
        })
      },
      async waitForLoadState() {},
      async waitForTimeout() {},
      url: () => `${APP_ORIGIN}/`,
      on() {},
      async close() {
        closed = true
        rejectInFlight?.(new Error(CLOSED_TARGET_MESSAGE))
        await doClose()
      },
    }
  }

  const makeContext = (options?: Record<string, unknown>): PlaywrightContextLike => {
    const proxy = options?.proxy as { server?: string } | undefined
    proxyServer = proxy?.server
    let state = seedStorageState()
    return {
      async newPage() { return makePage() },
      async addInitScript() {},
      async route() {},
      async routeWebSocket() {},
      async storageState() { return state },
      close: closeStep('context'),
    }
  }

  const launchBrowser = async (): Promise<PlaywrightBrowserLike> => {
    launchCalls += 1
    return {
      async newContext(options?: Record<string, unknown>) {
        newContextCalls += 1
        proxyServer = (options?.proxy as { server?: string } | undefined)?.server
        if (opts.contextGate) await opts.contextGate
        return makeContext(options)
      },
      close: closeStep('browser'),
    }
  }

  return {
    log,
    proxyAliveAtCloseEnd,
    launchBrowser,
    get proxyServer() { return proxyServer },
    get gotoCalls() { return gotoCalls },
    get launchCalls() { return launchCalls },
    get newContextCalls() { return newContextCalls },
    waitForGoto: () => gotoStarted,
    resetGotoWaiter: () => { gotoStarted = new Promise<void>(r => { notifyGoto = r }) },
  }
}

function baseRefreshOptions(launchBrowser: () => Promise<PlaywrightBrowserLike>, signal?: AbortSignal) {
  return {
    storageState: seedStorageState(),
    targetOrigin: APP_ORIGIN,
    verifyPath: '/dashboard',
    settleMs: 200,
    timeoutMs: 2_000,
    resolveHost,
    launchBrowser,
    ...(signal ? { signal } : {}),
  }
}

// ---------------------------------------------------------------------------
// 1. refreshBrowserSession: ordered teardown + typed abort
// ---------------------------------------------------------------------------

test('abort mid-navigation tears down page -> context -> browser -> proxy in order and rejects with BrowserRefreshAbortedError', async () => {
  const fake = createFakeChromium({ gotoMode: () => 'hang-until-closed' })
  const controller = new AbortController()
  const pending = refreshBrowserSessionForTest(baseRefreshOptions(fake.launchBrowser, controller.signal))
  const outcome = pending.then(() => null, (err: unknown) => err)

  await fake.waitForGoto()
  assert.equal(await isListening(fake.proxyServer), true, 'refresh proxy must be live while navigation is in flight')
  controller.abort(new Error('run finished'))

  const err = await outcome
  assert.ok(err instanceof BrowserRefreshAbortedError, `expected BrowserRefreshAbortedError, got ${String(err)}`)
  assert.equal(isBrowserRefreshAbortedError(err), true)
  assert.equal(err.name, 'BrowserRefreshAbortedError')
  assert.equal(err.code, 'REFRESH_ABORTED')
  assert.doesNotMatch(err.message, /ERR_PROXY|has been closed/, 'raw Playwright teardown noise must not leak')

  assert.deepEqual(fake.log, [
    'page:start', 'page:end',
    'context:start', 'context:end',
    'browser:start', 'browser:end',
  ], 'teardown must be strictly sequential, each handle closed exactly once')
  assert.deepEqual(fake.proxyAliveAtCloseEnd, { page: true, context: true, browser: true },
    'loopback proxy must outlive page/context/browser teardown')
  assert.equal(await isListening(fake.proxyServer), false, 'proxy must be closed once the refresh settles')
})

test('abort before start rejects with BrowserRefreshAbortedError without launching a browser', async () => {
  const fake = createFakeChromium({ gotoMode: () => 'ok' })
  const controller = new AbortController()
  controller.abort(new Error('already stopped'))
  await assert.rejects(
    refreshBrowserSessionForTest(baseRefreshOptions(fake.launchBrowser, controller.signal)),
    (err: unknown) => isBrowserRefreshAbortedError(err),
  )
  assert.equal(fake.launchCalls, 0)
  assert.deepEqual(fake.log, [])
})

test('abort while the browser context is still being created closes the late context before the proxy', async () => {
  let releaseContext!: () => void
  const contextGate = new Promise<void>(r => { releaseContext = r })
  const fake = createFakeChromium({ gotoMode: () => 'ok', contextGate })
  const controller = new AbortController()
  const outcome = refreshBrowserSessionForTest(baseRefreshOptions(fake.launchBrowser, controller.signal))
    .then(() => null, (err: unknown) => err)

  while (fake.newContextCalls === 0) await tick(2)
  controller.abort(new Error('run aborted'))
  await tick(30) // abort pass closes the already-launched browser; the proxy must stay up
  assert.equal(await isListening(fake.proxyServer), true, 'abort pass must not close the proxy while a handle is still pending')
  releaseContext()

  const err = await outcome
  assert.equal(isBrowserRefreshAbortedError(err), true, `expected typed abort, got ${String(err)}`)
  assert.equal(fake.gotoCalls, 0, 'no navigation may start after abort')
  assert.deepEqual(fake.log, ['browser:start', 'browser:end', 'context:start', 'context:end'],
    'late-acquired context must still be closed, each handle exactly once')
  assert.deepEqual(fake.proxyAliveAtCloseEnd, { browser: true, context: true }, 'proxy must outlive every Chromium handle')
  assert.equal(await isListening(fake.proxyServer), false)
})

test('genuine non-aborted navigation failure keeps its original error and still tears down in order', async () => {
  const fake = createFakeChromium({ gotoMode: () => 'timeout' })
  const err = await refreshBrowserSessionForTest(baseRefreshOptions(fake.launchBrowser, new AbortController().signal))
    .then(() => null, (e: unknown) => e)
  assert.ok(err instanceof Error)
  assert.equal(isBrowserRefreshAbortedError(err), false, 'a real failure must never be classified as cancellation')
  assert.match(err.message, /Timeout/)
  assert.deepEqual(fake.log, [
    'page:start', 'page:end',
    'context:start', 'context:end',
    'browser:start', 'browser:end',
  ])
  assert.equal(await isListening(fake.proxyServer), false)
})

// ---------------------------------------------------------------------------
// 2. PersonaSessionPool: cancellation is not an auth failure
// ---------------------------------------------------------------------------

test('isPersonaRefreshCancellation classifies typed aborts and aborted signals, never kill-switch trips', () => {
  const aborted = new AbortController()
  aborted.abort()
  assert.equal(isPersonaRefreshCancellation(new BrowserRefreshAbortedError()), true)
  assert.equal(isPersonaRefreshCancellation(new Error('boom'), aborted.signal), true)
  assert.equal(isPersonaRefreshCancellation(new Error('boom'), new AbortController().signal), false)
  assert.equal(isPersonaRefreshCancellation(new Error('boom')), false)
  assert.equal(
    isPersonaRefreshCancellation(new KillSwitchTrippedError({ active: true, reason: 'stop', trippedBy: 'test', trippedAt: Date.now(), tenantId: null, generation: 1 }), aborted.signal),
    false,
  )
})

test('PersonaSessionPool: aborted refresh emits no onRefreshError and no backoff; genuine failure still reports', async () => {
  const fakeNow = 1_000_000
  const pool = new PersonaSessionPool({
    minRefreshIntervalMs: 0,
    failureBackoffBaseMs: 10_000,
    circuitBreakerThreshold: 3,
    now: () => fakeNow,
  })
  const errors: unknown[] = []
  let behavior: 'abort' | 'fail' = 'abort'
  const session: MintedPersonaSession = { headerType: 'cookie', value: 'a=b', adapterUsed: 'browser_session' } as MintedPersonaSession
  pool.register('user-a', {
    session,
    allowlist: [APP_ORIGIN],
    refresh: async () => {
      if (behavior === 'abort') throw new BrowserRefreshAbortedError('Browser session refresh aborted.')
      throw new Error('page.goto: Timeout 20000ms exceeded.')
    },
    onRefreshError: err => { errors.push(err) },
  }, 'run-1')

  assert.equal(await pool.refresh('user-a', undefined, 'run-1', { force: true }), 'failed')
  assert.equal(errors.length, 0, 'cancellation must not invoke onRefreshError')
  // No backoff/circuit penalty: the next refresh is attempted immediately (not paced).
  behavior = 'fail'
  assert.equal(await pool.refresh('user-a', undefined, 'run-1', { force: true }), 'failed')
  assert.equal(errors.length, 1, 'genuine failure must still invoke onRefreshError')
  assert.equal(await pool.refresh('user-a', undefined, 'run-1', { force: true }), 'paced', 'genuine failure still backs off')
})

// ---------------------------------------------------------------------------
// 3. PersonaAuthManager run refreshers: stop mid-refresh is silent; real failures warn
// ---------------------------------------------------------------------------

function setupRun(t: { after(fn: () => void | Promise<void>): void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-refresh-abort-'))
  const storage = new Store(dir)
  t.after(() => {
    try { storage.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Refresh Abort App',
    seeds: [APP_ORIGIN],
    environment: 'public',
  })
  const persona = createBrowserSessionPersona(storage, {
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'user-a',
    roleLabel: 'Member',
    originAllowlist: [APP_ORIGIN],
    storageState: seedStorageState(),
    verifyPath: '/dashboard',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify refresh abort is a clean cancellation',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [persona.id],
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  return { storage, projectId: project.id, personaId: persona.id, runId }
}

function refreshFailedEvents(storage: Store, runId: string) {
  storage.flushNow()
  return storage.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.refresh_failed')
}

test('stopRunRefreshers mid-refresh is an idempotent clean cancellation: zero persona.refresh_failed events', async t => {
  const { storage, projectId, personaId, runId } = setupRun(t)
  let mode: GotoMode = 'ok'
  const fake = createFakeChromium({ gotoMode: () => mode })
  const mgr = new PersonaAuthManager({
    resolveHost,
    killSwitch: new GlobalKillSwitch(),
    launchBrowserSession: fake.launchBrowser,
    sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
  })
  t.after(() => mgr.stopAll())

  const results = await mgr.startRunRefreshers(storage, runId, projectId, [personaId])
  assert.equal(results.length, 1)
  assert.equal(results[0]!.adapterUsed, 'browser_session')

  mode = 'hang-until-closed'
  fake.resetGotoWaiter()
  fake.log.length = 0
  const reauth = mgr.requestReauth('user-a', undefined, runId)
  await fake.waitForGoto()

  mgr.stopRunRefreshers(runId)
  mgr.stopRunRefreshers(runId) // idempotent: second stop is a no-op
  assert.equal(await reauth, false)
  await tick(20)

  assert.deepEqual(fake.log, [
    'page:start', 'page:end',
    'context:start', 'context:end',
    'browser:start', 'browser:end',
  ])
  assert.equal(fake.proxyAliveAtCloseEnd.browser, true)
  assert.deepEqual(refreshFailedEvents(storage, runId), [], 'run stop must not surface an Auth issue warning')
  assert.equal(mgr.sessions.has('user-a', runId), false, 'stopped run releases its pool entries')
})

test('genuine non-aborted refresh failure still emits exactly one persona.refresh_failed warning', async t => {
  const { storage, projectId, personaId, runId } = setupRun(t)
  let mode: GotoMode = 'ok'
  const fake = createFakeChromium({ gotoMode: () => mode })
  const mgr = new PersonaAuthManager({
    resolveHost,
    killSwitch: new GlobalKillSwitch(),
    launchBrowserSession: fake.launchBrowser,
    sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
  })
  t.after(() => mgr.stopAll())

  await mgr.startRunRefreshers(storage, runId, projectId, [personaId])
  mode = 'timeout'
  assert.equal(await mgr.requestReauth('user-a', undefined, runId), false)

  const events = refreshFailedEvents(storage, runId)
  assert.equal(events.length, 1, 'real refresh failures must keep warning the operator')
  assert.match(events[0]!.message, /Session refresh warning for persona user-a/)
  assert.match(events[0]!.message, /Timeout/)
})
