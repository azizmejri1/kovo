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
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'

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
    assert.equal(reexported, 17)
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
