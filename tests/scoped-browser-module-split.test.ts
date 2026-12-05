/**
 * `boundary/browser/scoped-browser.ts` facade contract after the sub-module split: the runtime
 * surface is exactly the pre-split one, every moved export is re-exported by identity, and
 * `ScopedBrowser` inherits the pooled-Chromium lifecycle from `ScopedBrowserPool` unchanged.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/boundary/browser/scoped-browser.ts'
import * as contextCapture from '../src/server/boundary/browser/scoped-browser-context-capture.ts'
import * as launchGuards from '../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import * as pool from '../src/server/boundary/browser/scoped-browser-pool.ts'
import * as requestPolicy from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import * as wireVault from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import * as sessionBundle from '../src/server/boundary/browser/scoped-browser-session-bundle.ts'
import * as visitValidation from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import * as interactive from '../src/server/boundary/browser/scoped-browser-interactive.ts'
import * as probeSnapshot from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import * as isolatedVisit from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import * as isolatedSession from '../src/server/boundary/browser/scoped-browser-isolated-session.ts'
import * as pooledVisits from '../src/server/boundary/browser/scoped-browser-pooled-visits.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrowserXhrRecord,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'

const FACADE_RUNTIME_EXPORTS = [
  'BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX',
  'BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX',
  'BrowserWirePlaceholderVault',
  'KOVO_EXECUTION_ATTESTATION_BINDING',
  'ScopedBrowser',
  'browserSocketDenyScript',
  'browserWebRtcGuardScript',
  'buildChromiumLaunchOptions',
  'buildDomSinkHookScript',
  'buildSoft404ProbePaths',
  'buildVerifiedTraceSinks',
  'chromiumLaunchArgs',
  'classifyBrowserHttpRequest',
  'createHostExecutionAttestor',
  'filterCookiesForOrigin',
  'formatChromiumSandboxError',
  'installWebSocketGuard',
  'isAssetOriginAllowed',
  'isBrowserConnectPortAllowed',
  'isChromiumSandboxFailure',
  'isInsecureNoSandboxEnabled',
  'isReadOnlyGraphqlOperation',
  'isReadOnlyRpcOperation',
  'launchChromium',
  'mintExecutionAttestationNonce',
  'originLockInitScript',
  'personaSessionBundle',
  'resolvePersonaForBrowserRequest',
  'visitPage',
  'waitForBrowserSettle',
]

const SUB_MODULES: ReadonlyArray<Record<string, unknown>> = [
  contextCapture,
  launchGuards,
  pool,
  requestPolicy,
  wireVault,
  sessionBundle,
  visitValidation,
  interactive,
  probeSnapshot,
  isolatedVisit,
  isolatedSession,
  pooledVisits,
]

const fakeBroker = {} as RequestBroker

function fakeBrowser(): PlaywrightBrowserLike & { closed: number; fireDisconnect: () => void } {
  const listeners: Array<() => void> = []
  let connected = true
  const browser = {
    closed: 0,
    newContext: async () => {
      throw new Error('no contexts in the split contract test')
    },
    close: async () => {
      browser.closed += 1
      connected = false
    },
    isConnected: () => connected,
    on: (_event: 'disconnected', listener: () => void) => listeners.push(listener),
    off: (_event: 'disconnected', listener: () => void) => {
      const at = listeners.indexOf(listener)
      if (at >= 0) listeners.splice(at, 1)
    },
    fireDisconnect: () => {
      connected = false
      for (const listener of [...listeners]) listener()
    },
  }
  return browser
}

/** Test-only window onto the protected pool launch path inherited by `ScopedBrowser`. */
class PoolProbe extends facade.ScopedBrowser {
  launch(): Promise<PlaywrightBrowserLike> {
    return this.ensurePoolBrowser()
  }
}

describe('scoped-browser facade surface', () => {
  test('runtime exports are exactly the pre-split public surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), FACADE_RUNTIME_EXPORTS)
  })

  test('every moved runtime export is re-exported from its sub-module by identity', () => {
    const facadeRecord = facade as Record<string, unknown>
    let reexported = 0
    for (const mod of SUB_MODULES) {
      for (const [name, value] of Object.entries(mod)) {
        if (!(name in facadeRecord)) continue
        assert.equal(facadeRecord[name], value, `${name} must be the sub-module binding`)
        reexported += 1
      }
    }
    assert.equal(reexported, 18)
  })

  test('sub-module helpers keep their pre-split behavior through the facade', () => {
    const vault = new facade.BrowserWirePlaceholderVault()
    assert.equal(vault.hasPlaceholder('nothing registered'), false)
    assert.equal(facade.isReadOnlyGraphqlOperation('{ viewer { id } }'), true)
    assert.equal(pool.isBrowserConnected(null), false)
  })
})

describe('ScopedBrowser pooled lifecycle via ScopedBrowserPool', () => {
  test('ScopedBrowser extends the pool base and starts with empty telemetry', async () => {
    const browser = new facade.ScopedBrowser(fakeBroker)
    assert.ok(browser instanceof pool.ScopedBrowserPool)
    assert.ok(browser instanceof pooledVisits.ScopedBrowserPooledVisits)
    assert.deepEqual(browser.getPoolStats(), {
      launches: 0,
      contextsCreated: 0,
      contextsClosed: 0,
      pagesCreated: 0,
      activeContexts: 0,
    })
    assert.equal(browser.getRunActiveLeases('run-1'), 0)
    assert.equal(await browser.releaseRun('run-1'), 0)
    assert.equal(await browser.releaseRun(''), 0)
  })

  test('pooled launch is shared, closed on dispose, and reset on disconnect', async () => {
    const launched: Array<ReturnType<typeof fakeBrowser>> = []
    const probe = new PoolProbe(fakeBroker, {
      launchBrowser: async () => {
        const b = fakeBrowser()
        launched.push(b)
        return b
      },
    })
    const [a, b] = await Promise.all([probe.launch(), probe.launch()])
    assert.equal(a, b)
    assert.equal(probe.getPoolStats().launches, 1)

    launched[0]!.fireDisconnect()
    const relaunched = await probe.launch()
    assert.notEqual(relaunched, a)
    assert.equal(probe.getPoolStats().launches, 2)

    const first = probe[Symbol.asyncDispose]()
    assert.equal(probe[Symbol.asyncDispose](), first)
    await first
    assert.equal(launched[1]!.closed, 1)
    await probe.close()
    assert.equal(launched[1]!.closed, 1)
  })
})

function fakeGrant(tier: number, audits: string[] = []): Grant {
  return {
    tier,
    canRead: (origin: string) => origin === 'https://app.example',
    audit: (decision: string, origin: string) => {
      audits.push(`${decision}:${origin}`)
    },
  } as unknown as Grant
}

describe('ScopedBrowser entry points validate before any Chromium launch', () => {
  test('Tier 0 refuses pooled, isolated and session entry points', async () => {
    const browser = new facade.ScopedBrowser(fakeBroker, {
      launchBrowser: async () => assert.fail('must not launch in Tier 0'),
    })
    const signal = new AbortController().signal
    const req = { origin: 'https://app.example', pathAndQuery: '/' }
    const step = {
      id: 's1',
      role: 'setup' as const,
      origin: 'https://app.example',
      pathAndQuery: '/',
    }
    for (const run of [
      () => browser.visitPages([req], fakeGrant(0), signal),
      () => browser.visitPage(req, fakeGrant(0), signal),
      () => browser.runBrowserSession([step], fakeGrant(0), signal),
    ]) {
      await assert.rejects(run(), /disabled in Tier 0/)
    }
  })

  test('isolated visit and session reject unsafe input with an audit and no launch', async () => {
    const browser = new facade.ScopedBrowser(fakeBroker, {
      launchBrowser: async () => assert.fail('must not launch for rejected input'),
    })
    const signal = new AbortController().signal
    const audits: string[] = []
    await assert.rejects(
      browser.visitPage(
        { origin: 'https://app.example', pathAndQuery: '//evil.example/' },
        fakeGrant(1, audits),
        signal,
      ),
      /Invalid browser visit path/,
    )
    await assert.rejects(
      browser.visitPage(
        { origin: 'https://other.example', pathAndQuery: '/' },
        fakeGrant(1, audits),
        signal,
      ),
      /outside the current assignment scope/,
    )
    const fetchStep = {
      id: 's1',
      role: 'probe' as const,
      origin: 'https://app.example',
      pathAndQuery: '/',
      fetchTarget: {
        origin: 'https://app.example',
        pathAndQuery: '/x',
        method: 'POST' as unknown as 'GET',
      },
    }
    await assert.rejects(
      browser.runBrowserSession([fetchStep], fakeGrant(1, audits), signal),
      /read-only GET\/HEAD\/OPTIONS/,
    )
    assert.deepEqual(audits, [
      'denied:https://app.example',
      'denied:https://other.example',
      'denied:https://app.example',
    ])
    assert.deepEqual(await browser.runBrowserSession([], fakeGrant(1), signal), [])
  })

  test('session steps expand the legacy single-action shorthand and bound the action list', () => {
    const [validated] = visitValidation.validateSessionSteps(
      [
        {
          id: 's1',
          role: 'probe',
          origin: 'https://app.example',
          pathAndQuery: '/',
          action: 'click',
          selector: '#go',
          builtinCheck: 'dom_sinks',
        },
      ],
      fakeGrant(1),
      () => false,
    )
    assert.deepEqual(validated!.actions, [
      { type: 'click', selector: '#go' },
      { type: 'evaluate_builtin', builtinCheck: 'dom_sinks' },
    ])
    const many = Array.from({ length: visitValidation.maxInteractiveActions + 5 }, () => ({
      type: 'dom_xss_sink_hook' as const,
    }))
    assert.equal(
      visitValidation.boundedVisitActions(many).length,
      visitValidation.maxInteractiveActions,
    )
    assert.equal(visitValidation.resolveVisitTimeoutMs({ timeoutMs: 1 }), 2_000)
    assert.equal(visitValidation.resolveVisitTimeoutMs({}), visitValidation.maxBrowserTimeoutMs)
  })
})

describe('shared interactive action runner', () => {
  test('falls back to in-page evaluation, matches observed XHRs, and records redacted failures', async () => {
    const evaluated: unknown[] = []
    const page = {
      evaluate: async (_fn: unknown, arg: unknown) => {
        evaluated.push(arg)
        return undefined
      },
      click: async (selector: string) => {
        throw new Error(`click failed on ${selector} with sekret-token`)
      },
    } as unknown as PlaywrightPage
    const xhr: BrowserXhrRecord = {
      method: 'GET',
      url: 'https://app.example/api/items',
      origin: 'https://app.example',
      resourceType: 'xhr',
      status: 200,
    }
    const { actionResults, builtinResults } = await interactive.runInteractiveActions(
      page,
      [
        { type: 'fill', selector: '#q', value: 'hello' },
        { type: 'wait_for_xhr', urlPattern: '/api/items' },
        { type: 'click', selector: '#go' },
        { type: 'dom_xss_sink_hook' },
      ],
      {
        deadline: new AbortController().signal,
        budgetMs: 10_000,
        startedAt: Date.now(),
        xhrRequests: [xhr],
        xhrWaiters: [],
        secrets: [{ value: 'sekret-token', placeholder: '[TOKEN]' }],
        canaryToken: null,
      },
    )
    assert.deepEqual(evaluated, [{ selector: '#q', value: 'hello' }])
    assert.deepEqual(
      actionResults.map(r => [r.type, r.ok]),
      [
        ['fill', true],
        ['wait_for_xhr', true],
        ['click', false],
        ['dom_xss_sink_hook', true],
      ],
    )
    assert.equal(actionResults[1]!.detail, 'Matched XHR GET https://app.example/api/items')
    assert.equal(actionResults[2]!.detail?.includes('sekret-token'), false)
    assert.deepEqual(builtinResults, {})
  })
})
