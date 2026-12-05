/**
 * Facade contract for the `browser-session-auth.ts` module split: the facade keeps exporting the
 * exact pre-split runtime surface (same function identities as the sub-modules), and the extracted
 * interactive-capture runner still routes proxy, context guards, and operator navigation through
 * the facade-owned scope/egress guards, with unchanged input clamping and guaranteed cleanup.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/boundary/auth/browser-session-auth.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionEgressPolicy,
  BrowserSessionRefreshBlockedCode,
  BrowserStorageBundle,
  CaptureKeyInput,
  CaptureMouseInput,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightCdpSessionLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  PlaywrightRouteLike,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
  PlaywrightWebSocketRouteLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
  StartInteractiveCaptureOptions,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import * as interactive from '../src/server/boundary/auth/browser-session-auth-interactive.ts'
import * as origins from '../src/server/boundary/auth/browser-session-auth-origins.ts'
import * as types from '../src/server/boundary/auth/browser-session-auth-types.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

// Compile-time pin: every pre-split type export still resolves through the facade.
type PreSplitFacadeTypes = [
  BrowserSessionChromiumLaunchOptions,
  BrowserSessionEgressPolicy,
  BrowserSessionRefreshBlockedCode,
  BrowserStorageBundle,
  CaptureKeyInput,
  CaptureMouseInput,
  CaptureSessionState,
  CaptureStreamEvent,
  CaptureSummary,
  EscrowedCapture,
  InteractiveCaptureMetadata,
  InteractiveLoginCaptureSession,
  PlaywrightBrowserLike,
  PlaywrightCdpSessionLike,
  PlaywrightContextLike,
  PlaywrightPageLike,
  PlaywrightRouteLike,
  PlaywrightStorageCookie,
  PlaywrightStorageOrigin,
  PlaywrightStorageState,
  PlaywrightWebSocketRouteLike,
  RefreshBrowserSessionOptions,
  RefreshedBrowserSession,
  ScreencastFrame,
  StartInteractiveCaptureOptions,
]

const PRE_SPLIT_VALUE_EXPORTS = [
  'BrowserCaptureManager',
  'BrowserSessionRefreshBlockedError',
  'CAPTURE_TOKEN_PREFIX',
  'CaptureEscrowStore',
  'DEFAULT_CAPTURE_ESCROW_TTL_MS',
  'DEFAULT_CAPTURE_TTL_MS',
  'DEFAULT_CAPTURE_VIEWPORT',
  'DEFAULT_REFRESH_SETTLE_MS',
  'DEFAULT_REFRESH_TIMEOUT_MS',
  'DEFAULT_SCREENCAST_QUALITY',
  'MAX_CAPTURE_ESCROW_ENTRIES',
  'MAX_CAPTURE_ESCROW_TTL_MS',
  'MAX_CAPTURE_TTL_MS',
  'MAX_CONCURRENT_CAPTURES',
  'browserSessionChromiumArgs',
  'buildBrowserSessionChromiumLaunchOptions',
  'classifyInteractiveCapturedOrigins',
  'cookieMatchesAllowedOrigins',
  'createBrowserSessionProxy',
  'evaluateBrowserSessionProxyOrigin',
  'evaluateInteractiveCaptureOrigin',
  'filterStorageStateForRefresh',
  'formatChromiumSandboxLaunchError',
  'formatInteractiveNavigationError',
  'getBrowserCaptureManager',
  'getCaptureEscrowStore',
  'isVerifyPathModifiedByRun',
  'redeemCapturedBrowserSession',
  'refreshBrowserSession',
  'registerBrowserSessionPersonaFromAction',
  'resolveBrowserSessionEgressPolicy',
  'startInteractiveLoginCapture',
  'summarizeBrowserStorageBundle',
  'updateBrowserSessionPersonaFromAction',
  'updateBrowserSessionPersonaMeta',
  'wwwSiblingOrigin',
]

const TARGET = 'https://app.example.com'

interface FakeCaptureStack {
  launch: (opts: BrowserSessionChromiumLaunchOptions) => Promise<PlaywrightBrowserLike>
  cdpSends: Array<{ method: string; params?: Record<string, unknown> }>
  gotoUrls: string[]
  closed: string[]
  routes: string[]
  emitFrame: (payload: Record<string, unknown>) => void
}

function createFakeCaptureStack(opts: { failNewPage?: boolean } = {}): FakeCaptureStack {
  const cdpSends: FakeCaptureStack['cdpSends'] = []
  const gotoUrls: string[] = []
  const closed: string[] = []
  const routes: string[] = []
  let frameListener: ((payload: Record<string, unknown>) => void) | undefined
  let currentUrl = 'about:blank'
  const page: PlaywrightPageLike = {
    async goto(url) {
      gotoUrls.push(url)
      currentUrl = url
      return null
    },
    async waitForTimeout() {},
    url: () => currentUrl,
    title: async () => 'Sign in',
    on() {},
    async close() {
      closed.push('page')
    },
  }
  const cdp: PlaywrightCdpSessionLike = {
    async send(method, params) {
      cdpSends.push({ method, ...(params ? { params } : {}) })
      return undefined
    },
    on(event, listener) {
      if (event === 'Page.screencastFrame') frameListener = listener
    },
    async detach() {
      closed.push('cdp')
    },
  }
  const context: PlaywrightContextLike = {
    async newPage() {
      if (opts.failNewPage) throw new Error('newPage exploded')
      return page
    },
    newCDPSession: async () => cdp,
    async addInitScript() {},
    async route(pattern) {
      routes.push(`http:${pattern}`)
    },
    async routeWebSocket(pattern) {
      routes.push(`ws:${pattern}`)
    },
    storageState: async () => ({
      cookies: [
        {
          name: 'sid',
          value: 'opaque-session',
          domain: 'app.example.com',
          path: '/',
          expires: -1,
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        },
      ],
      origins: [],
    }),
    async close() {
      closed.push('context')
    },
  }
  const browser: PlaywrightBrowserLike = {
    newContext: async () => context,
    async close() {
      closed.push('browser')
    },
  }
  return {
    launch: async () => browser,
    cdpSends,
    gotoUrls,
    closed,
    routes,
    emitFrame: payload => frameListener?.(payload),
  }
}

const scopePolicy: ScopePolicy = {
  mode: 'staging_isolated',
  targetOrigins: [TARGET],
  authOrigins: [],
  routeDenylist: ['/admin'],
}

function startCapture(
  stack: FakeCaptureStack,
  extra: Partial<StartInteractiveCaptureOptions> = {},
) {
  return facade.startInteractiveLoginCapture({
    projectId: 'proj-split',
    targetOrigin: TARGET,
    scopePolicy,
    launchBrowser: stack.launch,
    resolveHost: async () => ['93.184.216.34'],
    ...extra,
  })
}

describe('browser-session-auth facade split', () => {
  test('facade exports exactly the pre-split runtime surface, bound to the sub-module implementations', () => {
    assert.deepEqual(Object.keys(facade).sort(), PRE_SPLIT_VALUE_EXPORTS)
    assert.equal(
      facade.formatInteractiveNavigationError,
      interactive.formatInteractiveNavigationError,
    )
    assert.equal(facade.summarizeBrowserStorageBundle, interactive.summarizeBrowserStorageBundle)
    assert.equal(facade.wwwSiblingOrigin, origins.wwwSiblingOrigin)
    assert.equal(facade.isVerifyPathModifiedByRun, origins.isVerifyPathModifiedByRun)
    assert.equal(facade.BrowserSessionRefreshBlockedError, types.BrowserSessionRefreshBlockedError)
  })

  test('capture runner clamps geometry/input, admits navigation via facade guards, and cleans up', async () => {
    const stack = createFakeCaptureStack()
    const session = await startCapture(stack, {
      viewport: { width: 9_999, height: 10 },
      jpegQuality: 1,
    })
    try {
      assert.match(session.id, /^cap_[0-9a-f]{32}$/)
      assert.deepEqual(session.viewport, { width: 1920, height: 240 })
      assert.deepEqual(stack.gotoUrls, [`${TARGET}/`])
      assert.ok(stack.routes.includes('http:**/*') && stack.routes.includes('ws:**/*'))
      const start = stack.cdpSends.find(s => s.method === 'Page.startScreencast')
      assert.equal(start?.params?.quality, 25)

      const events: CaptureStreamEvent[] = []
      session.subscribe(e => events.push(e))
      stack.emitFrame({ sessionId: 7, data: 'jpeg-bytes', metadata: { deviceWidth: 800 } })
      assert.ok(
        stack.cdpSends.some(
          s => s.method === 'Page.screencastFrameAck' && s.params?.sessionId === 7,
        ),
      )
      assert.equal(session.latestFrame()?.width, 800)
      assert.equal(session.latestFrame()?.height, 240)
      assert.equal(session.latestFrame()?.title, 'Sign in')
      assert.ok(events.some(e => e.type === 'frame'))

      await session.dispatchMouse({ type: 'mousePressed', x: 5_000, y: -3, clickCount: 9 })
      const mouse = stack.cdpSends.find(s => s.method === 'Input.dispatchMouseEvent')?.params
      assert.deepEqual(mouse, {
        type: 'mousePressed',
        x: 1920,
        y: 0,
        button: 'left',
        modifiers: 0,
        clickCount: 3,
      })
      await session.dispatchKey({ type: 'insertText', text: 'k'.repeat(5_000) })
      const typed = stack.cdpSends.find(s => s.method === 'Input.insertText')?.params?.text
      assert.equal(typeof typed === 'string' ? typed.length : -1, 4096)

      await assert.rejects(
        session.navigate('http://app.example.com/'),
        /Plaintext HTTP navigation is blocked/,
      )
      await assert.rejects(session.navigate('https://u:p@app.example.com/'), /embedded credentials/)
      await assert.rejects(session.navigate(`${TARGET}/admin/users`), /denylisted route/)
      assert.deepEqual(await session.navigate(`${TARGET}/login`), { url: `${TARGET}/login` })
      assert.equal(session.lastError(), null)

      const bundle = await session.completeCapture()
      assert.equal(bundle.targetOrigin, TARGET)
      assert.equal(bundle.storageState.cookies[0]?.name, 'sid')
      assert.equal(session.state, 'completed')
      assert.ok(stack.cdpSends.some(s => s.method === 'Page.stopScreencast'))
      assert.deepEqual(stack.closed, ['cdp', 'page', 'context', 'browser'])
      await assert.rejects(
        session.dispatchKey({ type: 'keyDown', key: 'a' }),
        /no longer active \(completed\)/,
      )
    } finally {
      await session.dispose()
    }
  })

  test('capture launch failure closes partially opened resources and rethrows', async () => {
    const stack = createFakeCaptureStack({ failNewPage: true })
    await assert.rejects(startCapture(stack), /newPage exploded/)
    assert.deepEqual(stack.closed, ['context', 'browser'])
  })
})
