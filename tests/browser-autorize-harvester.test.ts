/**
 * Browser harvester loopback tests: `safe_interactive` WireTap policy (framework RPC POSTs admitted, DELETE and
 * session-destructive operations hard-aborted), structural frame / JS-chunk capture, the interactive clicker's real
 * `readOnly` flag + bounded benign form pass, run-scoped baseline persona jars, persona header hydration, seeded
 * SPA exploration, and the stratified multi-persona harvest.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyBrowserHttpRequest,
  harvestDestructiveReason,
  isReadOnlyRpcOperation,
  isSessionDestructiveText,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapCapturedFrame,
  WireTapContext,
  WireTapDeps,
  WireTapJsChunk,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { traverseInteractive } from '../src/server/boundary/browser/scoped-browser-interactive.ts'
import { BrowserLaunchUnavailableError } from '../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { BrowserWirePlaceholderVault } from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import { hydrateContextSession } from '../src/server/boundary/browser/scoped-browser-context-capture.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightContext,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { RequestBroker, resolveJarKey } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  Grant,
  PublicAddress,
  RawHttpResponse,
  RequestBroker as RequestBrokerType,
} from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { SpaStateExplorer } from '../src/server/discovery/explorer/spa-state-explorer.ts'
import {
  AUTORIZE_HARVEST_COUNTERS,
  runAutorizeHarvest,
  sameOriginHarvestPath,
} from '../src/server/discovery/explorer/autorize-harvester.ts'

const APP = 'https://app.harvest.example'
const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const ACTION_ID = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'

function classify(
  method: string,
  path: string,
  opts: { tier?: number; body?: string; harvest?: boolean; headers?: Record<string, string> } = {},
) {
  return classifyBrowserHttpRequest({
    method,
    url: `${APP}${path}`,
    body: opts.body ?? null,
    tier: opts.tier ?? 2,
    canRead: origin => origin === APP,
    allowLocalLab: false,
    scopePolicy: undefined,
    ...(opts.headers ? { headers: opts.headers } : {}),
    ...(opts.harvest ? { harvestMode: 'safe_interactive' as const } : {}),
  })
}

describe('safe_interactive browser request policy', () => {
  test('admits server-action Flight array POSTs, tRPC POSTs and benign PUT/PATCH at Tier 2', () => {
    const flight = classify('POST', '/settings', {
      harvest: true,
      body: JSON.stringify(['draft', { n: 1 }]),
      headers: { 'next-action': ACTION_ID },
    })
    assert.equal(flight.allowed, true)
    assert.equal(
      classify('POST', '/api/trpc/project.create?batch=1', {
        harvest: true,
        body: '{"0":{"json":{"name":"x"}}}',
      }).allowed,
      true,
    )
    assert.equal(
      classify('PUT', '/api/drafts/1', { harvest: true, body: '{"title":"x"}' }).allowed,
      true,
    )
    assert.equal(
      classify('PATCH', '/api/drafts/1', { harvest: true, body: '{"title":"x"}' }).allowed,
      true,
    )
  })

  test('hard-aborts DELETE and session-destructive routes / operations even at Tier 3', () => {
    assert.equal(
      classify('DELETE', '/api/drafts/1', { harvest: true, tier: 3 }).reason,
      'harvest_delete_blocked',
    )
    assert.equal(
      classify('POST', '/api/logout', { harvest: true }).reason,
      'harvest_session_destructive',
    )
    assert.equal(
      classify('GET', '/auth/sign-out', { harvest: true }).reason,
      'harvest_session_destructive',
    )
    assert.equal(
      classify('POST', '/api/account/delete-account', { harvest: true }).reason,
      'harvest_session_destructive',
    )
    const gql = JSON.stringify({ query: 'mutation { deleteAccount(id: 1) { ok } }' })
    assert.equal(
      classify('POST', '/graphql', { harvest: true, body: gql }).reason,
      'harvest_session_destructive',
    )
    const rpc = JSON.stringify({ jsonrpc: '2.0', method: 'user.changePassword', params: {} })
    assert.equal(
      classify('POST', '/rpc', { harvest: true, body: rpc }).reason,
      'harvest_session_destructive',
    )
  })

  test('read_only mode and Tier 1 keep the legacy decisions', () => {
    assert.equal(classify('PUT', '/api/drafts/1', { body: '{}' }).reason, 'tier_too_low')
    assert.equal(
      classify('PUT', '/api/drafts/1', { harvest: true, tier: 1, body: '{}' }).reason,
      'tier_too_low',
    )
    assert.equal(
      classify('POST', '/api/logout', { tier: 2 }).allowed,
      true,
      'destructive guard is harvest-only (legacy unchanged)',
    )
    assert.equal(classify('DELETE', '/api/x', { tier: 3 }).allowed, true)
  })

  test('JSON-RPC batch arrays classify read-only only when every envelope is read-only', () => {
    assert.equal(
      isReadOnlyRpcOperation(JSON.stringify([{ method: 'user.get' }, { method: 'project.list' }])),
      true,
    )
    assert.equal(
      isReadOnlyRpcOperation(
        JSON.stringify([{ method: 'user.get' }, { method: 'project.create' }]),
      ),
      false,
    )
    assert.equal(isReadOnlyRpcOperation(JSON.stringify(['arg-one', 2])), false)
  })

  test('session-destructive predicate covers each family and spares benign text', () => {
    for (const text of [
      'Log out',
      'signout',
      'delete_account',
      'deactivate-org',
      'reset-mfa',
      'revoke all',
      'cancel subscription',
      'transfer ownership',
    ])
      assert.equal(isSessionDestructiveText(text), true, text)
    for (const text of ['Create project', 'Settings', '/api/drafts', 'Invite teammate'])
      assert.equal(isSessionDestructiveText(text), false, text)
    assert.equal(
      harvestDestructiveReason({ method: 'GET', url: new URL(`${APP}/a/%6cogout`) }),
      'harvest_session_destructive',
    )
  })
})

// ---------------------------------------------------------------------------------------------

function fakeRoute(init: {
  url: string
  method?: string
  headers?: Record<string, string>
  body?: string | null
  resourceType?: string
}) {
  const out: { fulfilled: boolean; aborted: string | null } = { fulfilled: false, aborted: null }
  const route: WireTapRoute = {
    request: () => ({
      url: () => init.url,
      method: () => init.method ?? 'GET',
      headers: () => init.headers ?? {},
      postData: () => init.body ?? null,
      resourceType: () => init.resourceType ?? 'fetch',
    }),
    abort: async code => {
      out.aborted = code ?? 'aborted'
    },
    fulfill: async () => {
      out.fulfilled = true
    },
  }
  return { route, out }
}

function makeTapSite(opts: { harvest?: boolean; responseMedia?: string; responseBody?: string }) {
  const calls: Array<{
    method: string
    pathAndQuery: string
    headers: Record<string, string>
    body?: string
  }> = []
  const frames: WireTapCapturedFrame[] = []
  const chunks: WireTapJsChunk[] = []
  const broker = {
    executeHttp: async (req: {
      method: string
      pathAndQuery: string
      headers: Record<string, string>
      body?: string
    }) => {
      calls.push({
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        headers: req.headers,
        ...(req.body ? { body: req.body } : {}),
      })
      const mediaType = opts.responseMedia ?? 'text/x-component'
      return {
        status: 200,
        respHeaders: { 'content-type': mediaType },
        mediaType,
        body: opts.responseBody ?? '0:["$@1",["kovo",null]]',
      } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
  } as unknown as RequestBrokerType
  const grant = {
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    scopePolicy: undefined,
  } as unknown as Grant
  const site: WireTapSite = {
    broker,
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: 'owner',
    brokerScope: {},
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    ...(opts.harvest ? { harvestMode: 'safe_interactive' as const } : {}),
    frameBudget: { chars: 0 },
    onCapturedFrame: frame => {
      frames.push(frame)
    },
    onJsChunk: chunk => {
      chunks.push(chunk)
    },
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
  return { site, calls, frames, chunks }
}

const noopContext: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}

describe('WireTap safe_interactive capture', () => {
  test('forwards a server-action POST and hands the sink request body, non-credential headers and Flight response', async () => {
    const { site, calls, frames } = makeTapSite({ harvest: true })
    const body = JSON.stringify(['kovo_hrv_01', { teamId: 7 }])
    const { route, out } = fakeRoute({
      url: `${APP}/projects`,
      method: 'POST',
      body,
      headers: {
        'next-action': ACTION_ID,
        'x-team-id': 'team_7',
        rsc: '1',
        cookie: 'sid=secret-cookie',
        authorization: 'Bearer zzz',
        'x-api-key': 'kovo_ph_hdr_deadbeef',
      },
    })
    await interceptBrowserRequest(route, noopContext, deps, site)
    assert.equal(out.aborted, null)
    assert.equal(out.fulfilled, true)
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.body, body)
    assert.equal(
      calls[0]!.headers['x-api-key'],
      undefined,
      'host placeholders never reach the broker',
    )
    assert.equal(frames.length, 1)
    const frame = frames[0]!
    assert.equal(frame.requestBody, body)
    assert.equal(frame.requestHeaders['next-action'], ACTION_ID)
    assert.equal(frame.requestHeaders['x-team-id'], 'team_7')
    assert.equal(frame.requestHeaders.rsc, '1')
    assert.equal(frame.requestHeaders.cookie, undefined)
    assert.equal(frame.requestHeaders.authorization, undefined)
    assert.equal(frame.mediaType, 'text/x-component')
    assert.ok(frame.responseBody?.includes('kovo'))
    assert.equal(frame.frameworkRpc, true)
    assert.equal(frame.persona, 'owner')
  })

  test('forwards a tRPC POST', async () => {
    const { site, calls } = makeTapSite({
      harvest: true,
      responseMedia: 'application/json',
      responseBody: '[{"result":{}}]',
    })
    const { route, out } = fakeRoute({
      url: `${APP}/api/trpc/project.create`,
      method: 'POST',
      body: '{"json":{"name":"kovo_hrv_02"}}',
      headers: { 'x-trpc-source': 'react' },
    })
    await interceptBrowserRequest(route, noopContext, deps, site)
    assert.equal(out.aborted, null)
    assert.equal(calls.length, 1)
  })

  test('aborts DELETE and logout / account-delete routes without touching the broker', async () => {
    const { site, calls, frames } = makeTapSite({ harvest: true })
    for (const init of [
      { url: `${APP}/api/projects/1`, method: 'DELETE' },
      { url: `${APP}/api/logout`, method: 'POST', body: '{}' },
      { url: `${APP}/api/logout`, method: 'GET', resourceType: 'document' },
      { url: `${APP}/settings/delete-account`, method: 'POST', body: '{}' },
    ]) {
      const { route, out } = fakeRoute(init)
      await interceptBrowserRequest(route, noopContext, deps, site)
      assert.equal(out.aborted, 'blockedbyclient', `${init.method} ${init.url}`)
    }
    assert.equal(calls.length, 0)
    assert.equal(frames.length, 0)
  })

  test('forwards same-grant script chunks to the chunk sink', async () => {
    const { site, chunks, frames } = makeTapSite({
      harvest: true,
      responseMedia: 'application/javascript',
      responseBody: 'self.__chunk=1',
    })
    const { route } = fakeRoute({
      url: `${APP}/_next/static/chunks/app-page.js`,
      resourceType: 'script',
    })
    await interceptBrowserRequest(route, noopContext, deps, site)
    assert.equal(chunks.length, 1)
    assert.equal(chunks[0]!.body, 'self.__chunk=1')
    assert.equal(frames.length, 0)
  })
})

// ---------------------------------------------------------------------------------------------
// Minimal fake DOM for the in-page interactive scans (no browser binary in the unit gate).

class FakeEl {
  nodeType = 1
  parentElement: FakeEl | null = null
  children: FakeEl[] = []
  attrs: Record<string, string>
  ownText: string
  value = ''
  readOnly = false
  disabled = false
  clicks = 0
  submits = 0
  events: string[] = []
  readonly tagName: string
  constructor(tagName: string, attrs: Record<string, string> = {}, text = '', kids: FakeEl[] = []) {
    this.tagName = tagName.toUpperCase()
    this.attrs = attrs
    this.ownText = text
    for (const kid of kids) {
      kid.parentElement = this
      this.children.push(kid)
    }
  }
  get textContent(): string {
    return [this.ownText, ...this.children.map(c => c.textContent)].join(' ').trim()
  }
  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null
  }
  setAttribute(name: string, value: string): void {
    this.attrs[name] = value
  }
  hasAttribute(name: string): boolean {
    return name in this.attrs
  }
  getBoundingClientRect() {
    return { width: 10, height: 10 }
  }
  dispatchEvent(ev: Event): boolean {
    this.events.push(ev.type)
    return true
  }
  click(): void {
    this.clicks += 1
  }
  requestSubmit(): void {
    this.submits += 1
  }
  closest(sel: string): FakeEl | null {
    for (let node: FakeEl | null = this; node; node = node.parentElement)
      if (matchesCompound(node, sel)) return node
    return null
  }
  descendants(): FakeEl[] {
    return this.children.flatMap(c => [c, ...c.descendants()])
  }
  querySelectorAll(sel: string): FakeEl[] {
    return querySelectorAllFrom(this, sel)
  }
  querySelector(sel: string): FakeEl | null {
    return this.querySelectorAll(sel)[0] ?? null
  }
  get options() {
    return this.children
      .filter(c => c.tagName === 'OPTION')
      .map(c => ({ value: c.attrs.value ?? '', disabled: false }))
  }
}
class FakeInput extends FakeEl {}
class FakeTextArea extends FakeEl {}
class FakeSelect extends FakeEl {}
class FakeForm extends FakeEl {}

function matchesCompound(el: FakeEl, compound: string): boolean {
  const m = /^([a-z]*)(?:#([\w-]+))?((?:\[[^\]]+\])*)$/i.exec(compound.trim())
  if (!m) throw new Error(`unsupported selector ${compound}`)
  if (m[1] && el.tagName.toLowerCase() !== m[1].toLowerCase()) return false
  if (m[2] && el.attrs.id !== m[2]) return false
  for (const attr of (m[3] ?? '').match(/\[[^\]]+\]/g) ?? []) {
    const a = /^\[([\w-]+)(?:(\*?=)"([^"]*)"(?:\s+i)?)?\]$/.exec(attr)
    if (!a) throw new Error(`unsupported attribute selector ${attr}`)
    const actual = el.attrs[a[1]!]
    if (actual === undefined) return false
    if (a[2] === '=' && actual !== a[3]) return false
    if (a[2] === '*=' && !actual.toLowerCase().includes(a[3]!.toLowerCase())) return false
  }
  return true
}

function querySelectorAllFrom(root: FakeEl, selector: string): FakeEl[] {
  return selector.split(',').flatMap(group => {
    const parts = group
      .trim()
      .split(/\s*>\s*|\s+/)
      .filter(Boolean)
    return root.descendants().filter(el => {
      if (!matchesCompound(el, parts[parts.length - 1]!)) return false
      let node = el.parentElement
      for (let i = parts.length - 2; i >= 0; i -= 1) {
        while (node && !matchesCompound(node, parts[i]!)) node = node.parentElement
        if (!node) return false
        node = node.parentElement
      }
      return true
    })
  })
}

function installFakeDom(body: FakeEl): () => void {
  const g = globalThis as Record<string, unknown>
  const saved = [
    'document',
    'HTMLElement',
    'HTMLInputElement',
    'HTMLTextAreaElement',
    'HTMLSelectElement',
    'location',
  ].map(k => [k, g[k]] as const)
  g.document = {
    querySelectorAll: (s: string) => querySelectorAllFrom(body, s),
    querySelector: (s: string) => querySelectorAllFrom(body, s)[0] ?? null,
  }
  g.HTMLElement = FakeEl
  g.HTMLInputElement = FakeInput
  g.HTMLTextAreaElement = FakeTextArea
  g.HTMLSelectElement = FakeSelect
  g.location = { pathname: '/app' }
  return () => {
    for (const [k, v] of saved) {
      if (v === undefined) delete g[k]
      else g[k] = v
    }
  }
}

function fakePage(body: FakeEl): PlaywrightPage & { clicked: string[] } {
  const clicked: string[] = []
  return {
    clicked,
    on: () => undefined,
    goto: async () => null,
    waitForTimeout: async () => undefined,
    waitForLoadState: async () => undefined,
    click: async (selector: string) => {
      const el = querySelectorAllFrom(body, selector)[0]
      if (!el) throw new Error('missing')
      el.click()
      clicked.push(el.attrs.id ?? selector)
    },
    url: () => `${APP}/app`,
    title: async () => '',
    evaluate: async (fn: (arg: never) => unknown, arg?: unknown) => fn(arg as never),
    close: async () => undefined,
  } as unknown as PlaywrightPage & { clicked: string[] }
}

function harvestDom() {
  const title = new FakeInput('input', { name: 'title', type: 'text' })
  const email = new FakeInput('input', { name: 'email', type: 'email' })
  const createForm = new FakeForm('form', { method: 'post' }, '', [
    title,
    email,
    new FakeEl('button', { type: 'submit' }, 'Create project'),
  ])
  const pwForm = new FakeForm('form', {}, '', [
    new FakeInput('input', { name: 'pw', type: 'password' }),
    new FakeEl('button', { type: 'submit' }, 'Save'),
  ])
  const cancelForm = new FakeForm('form', {}, '', [
    new FakeInput('input', { name: 'reason', type: 'text' }),
    new FakeEl('button', { type: 'submit' }, 'Cancel subscription'),
  ])
  const body = new FakeEl('body', {}, '', [
    new FakeEl('nav', {}, '', [
      new FakeEl('button', { id: 'nav-projects' }, 'Projects'),
      new FakeEl('button', { id: 'nav-pw' }, 'Change password'),
    ]),
    new FakeEl('div', { role: 'menuitem', id: 'menu-settings' }, 'Settings'),
    createForm,
    pwForm,
    cancelForm,
  ])
  return { body, createForm, pwForm, cancelForm, title, email }
}

describe('interactive clicker honors readOnly and the session-destructive guard', () => {
  test('readOnly: true never reaches nav/menu pass-1 affordances or forms', async () => {
    const dom = harvestDom()
    const restore = installFakeDom(dom.body)
    try {
      const page = fakePage(dom.body)
      const summary = await traverseInteractive(page, {
        maxClicks: 6,
        readOnlyMode: true,
        timeoutMs: 2_000,
        secrets: [],
        harvestMode: 'safe_interactive',
        maxFormSubmits: 3,
      })
      assert.deepEqual(page.clicked, [])
      assert.equal(summary.formsSubmitted, undefined)
      assert.equal(dom.createForm.submits, 0)
    } finally {
      restore()
    }
  })

  test('readOnly: false clicks nav + menu items, skips destructive controls, and submits only the benign form once', async () => {
    const dom = harvestDom()
    const restore = installFakeDom(dom.body)
    try {
      const page = fakePage(dom.body)
      const fingerprints = new Set<string>()
      const opts = {
        maxClicks: 6,
        readOnlyMode: false,
        timeoutMs: 2_000,
        secrets: [],
        harvestMode: 'safe_interactive' as const,
        maxFormSubmits: 3,
        submittedFormFingerprints: fingerprints,
      }
      const summary = await traverseInteractive(page, opts)
      assert.ok(page.clicked.includes('nav-projects'))
      assert.ok(page.clicked.includes('menu-settings'))
      assert.equal(page.clicked.includes('nav-pw'), false, 'session-destructive control skipped')
      assert.equal(summary.formsSubmitted, 1)
      assert.equal(dom.createForm.submits, 1)
      assert.equal(dom.pwForm.submits, 0)
      assert.equal(dom.cancelForm.submits, 0)
      assert.match(dom.title.value, /^kovo_hrv_[0-9a-f]+$/)
      assert.match(dom.email.value, /^kovo\.hrv\.[0-9a-f]+@example\.com$/)
      const again = await traverseInteractive(page, opts)
      assert.equal(again.formsSubmitted, undefined, 'one submit per form fingerprint')
      assert.equal(dom.createForm.submits, 1)
    } finally {
      restore()
    }
  })
})

// ---------------------------------------------------------------------------------------------

const JAR_ORIGIN = 'https://app.jar.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

function cookiePersona(handle: string): ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [JAR_ORIGIN],
    authKind: 'cookie',
    headerName: null,
    secret: `sid=${handle}-session-token-0001`,
    canaryMarkers: [],
  }
}

describe('run-scoped baseline persona SessionJar', () => {
  test('resolveJarKey promotes baseline persona jars and keeps verification / labeled / isolated jars siloed', () => {
    const a = resolveJarKey({ runId: 'run-1', assignmentId: 'threat_model', persona: 'owner' })
    const b = resolveJarKey({
      runId: 'run-1',
      assignmentId: 'investigation-repl-0',
      persona: 'owner',
    })
    assert.equal(a.runScoped, true)
    assert.equal(a.jarKey, b.jarKey)
    assert.notEqual(
      resolveJarKey({ runId: 'run-2', assignmentId: 'threat_model', persona: 'owner' }).jarKey,
      a.jarKey,
    )
    assert.equal(
      resolveJarKey({
        runId: 'run-1',
        assignmentId: 'x',
        persona: 'owner',
        sessionGroupRole: 'probe',
      }).runScoped,
      false,
    )
    assert.equal(
      resolveJarKey({ runId: 'run-1', assignmentId: 'x', persona: 'owner', session: 'ctrl_clean' })
        .runScoped,
      false,
    )
    assert.equal(
      resolveJarKey({
        runId: 'run-1',
        assignmentId: 'x',
        persona: 'owner',
        jarIsolation: 'isolated',
      }).runScoped,
      false,
    )
    assert.equal(resolveJarKey({ runId: 'run-1', assignmentId: 'x' }).runScoped, false)
  })

  test('cookies / CSRF rotated in threat_model stay live for investigation in the same run only', async () => {
    const seen: Array<{ path: string; cookie: string }> = []
    let rotation = 0
    const transport = async (
      url: URL,
      _addr: PublicAddress,
      _signal: AbortSignal,
      options?: { headers?: Record<string, string> },
    ): Promise<RawHttpResponse> => {
      const headers = Object.fromEntries(
        Object.entries(options?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
      )
      seen.push({ path: url.pathname, cookie: headers.cookie ?? '' })
      if (url.pathname === '/bootstrap') {
        rotation += 1
        return {
          status: 200,
          headers: {
            'content-type': 'text/html',
            'set-cookie': [`XSRF-TOKEN=xsrf_rot_${rotation}; Path=/`],
          },
          body: 'ok',
          bodyBytes: 2,
        }
      }
      return {
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{"ok":true}',
        bodyBytes: 11,
      }
    }
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const grant: Grant = {
      origin: JAR_ORIGIN,
      tier: 2,
      maxRpsPerOrigin: 50,
      personas: new Map([['owner', cookiePersona('owner')]]),
      canRead: o => o === JAR_ORIGIN,
      audit: () => {},
    }
    const signal = AbortSignal.timeout(30_000)
    const harvestReq = {
      origin: JAR_ORIGIN,
      method: 'GET' as const,
      pathAndQuery: '/bootstrap',
      persona: 'owner',
      runId: 'run-jar',
      assignmentId: 'threat_model',
      jarIsolation: 'run_scoped' as const,
    }
    await broker.executeHttp(harvestReq, grant, signal)

    const mirrored = broker.sessionCookiesForBrowser(
      { persona: 'owner', runId: 'run-jar', assignmentId: 'investigation' },
      JAR_ORIGIN,
    )
    assert.deepEqual(
      mirrored.map(c => `${c.name}=${c.value}`),
      ['XSRF-TOKEN=xsrf_rot_1'],
    )
    // A later plain persona read from another assignment of the same run (no session label, no csrfBind).
    await broker.executeHttp(
      {
        origin: JAR_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me',
        persona: 'owner',
        runId: 'run-jar',
        assignmentId: 'investigation-repl-1',
      },
      grant,
      signal,
    )
    assert.ok(seen.at(-1)!.cookie.includes('XSRF-TOKEN=xsrf_rot_1'))
    assert.ok(broker.runScopedJarHits >= 1)

    assert.deepEqual(
      broker.sessionCookiesForBrowser(
        { persona: 'owner', runId: 'run-other', assignmentId: 'investigation' },
        JAR_ORIGIN,
      ),
      [],
    )
    assert.deepEqual(
      broker.sessionCookiesForBrowser(
        { persona: 'owner', runId: 'run-jar', assignmentId: 'verify', sessionGroupRole: 'probe' },
        JAR_ORIGIN,
      ),
      [],
    )
    await broker.executeHttp(
      {
        origin: JAR_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/iso',
        persona: 'owner',
        runId: 'run-jar',
        assignmentId: 'clone',
        jarIsolation: 'isolated',
      } as never,
      grant,
      signal,
    )
    assert.equal(
      seen.at(-1)!.cookie.includes('XSRF-TOKEN'),
      false,
      'explicit isolated clone never sees the run jar',
    )
  })
})

describe('persona header hydration', () => {
  test('tenant headers hydrate plain, credential custom headers as origin-scoped placeholders', async () => {
    const vault = new BrowserWirePlaceholderVault()
    let extra: Record<string, string> = {}
    const context = {
      setExtraHTTPHeaders: async (h: Record<string, string>) => {
        extra = h
      },
    } as unknown as PlaywrightContext
    await hydrateContextSession(
      context,
      {
        headers: {
          Authorization: 'Bearer real-token-123',
          'X-Team-Id': 'team_7',
          'x-api-key': 'real-api-key-456',
          Cookie: 'nope=1',
        },
      },
      APP,
      vault,
      [APP],
    )
    assert.match(extra.Authorization ?? '', /^Bearer kovo_ph_auth_/)
    assert.equal(extra['x-team-id'], 'team_7')
    assert.match(extra['x-api-key'] ?? '', /^kovo_ph_hdr_/)
    assert.equal(extra.cookie, undefined)
    const onOrigin = vault.substituteWireHeaders(new URL(`${APP}/x`), {
      'x-api-key': extra['x-api-key']!,
    })
    assert.equal(onOrigin['x-api-key'], 'real-api-key-456')
    const offOrigin = vault.substituteWireHeaders(new URL('https://evil.example/x'), {
      'x-api-key': extra['x-api-key']!,
    })
    assert.equal(offOrigin['x-api-key'], undefined)
    const wrongName = vault.substituteWireHeaders(new URL(`${APP}/x`), {
      'x-other': extra['x-api-key']!,
    })
    assert.equal(wrongName['x-other'], undefined)
  })
})

// ---------------------------------------------------------------------------------------------

describe('SpaStateExplorer seeds and the stratified harvest', () => {
  test('beginPersona seeds initial paths beyond the root (sanitized, de-duplicated)', () => {
    const explorer = new SpaStateExplorer({
      origin: APP,
      maxDepth: 2,
      clean: raw => sameOriginHarvestPath(raw, APP),
    })
    explorer.beginPersona('owner', [
      '/dashboard',
      '/dashboard',
      'https://evil.example/x',
      '/static/app.js',
      '/settings/team',
    ])
    const order: string[] = []
    for (let item = explorer.next(); item; item = explorer.next()) order.push(item.pathAndQuery)
    assert.deepEqual(order, ['/', '/dashboard', '/settings/team'])
  })

  test('runAutorizeHarvest crawls the primary persona interactively and bootstraps the peer read-only', async () => {
    const requests: BrowserVisitRequest[] = []
    const counters: Record<string, number> = {}
    const framesByPersona: Record<string, number> = {}
    const visitPages = async (
      reqs: readonly BrowserVisitRequest[],
    ): Promise<BrowserVisitResult[]> => {
      return reqs.map(req => {
        requests.push(req)
        req.onCapturedFrame?.({
          method: 'POST',
          url: `${APP}${req.pathAndQuery}`,
          origin: APP,
          resourceType: 'fetch',
          persona: req.persona ?? null,
          requestHeaders: {},
          requestBody: '[]',
          requestBodyTruncated: false,
          status: 200,
          mediaType: 'text/x-component',
          responseBody: '0:[]',
          responseBodyTruncated: false,
          frameworkRpc: true,
        })
        const links =
          req.pathAndQuery === '/'
            ? [`${APP}/projects`, `${APP}/logo.png`, 'https://cdn.example/x']
            : []
        return {
          origin: APP,
          finalUrl: `${APP}${req.pathAndQuery}`,
          title: '',
          status: 200,
          domSnippet: '',
          links,
          forms: [],
          xhrRequests: [],
          blockedOrigins: [],
          consoleMessages: [],
          postMessageListeners: {
            count: 0,
            hasOnMessage: false,
            handlers: [],
            observedEvents: 0,
            canaryHandledWithoutOriginCheck: false,
          },
          cookieNames: [],
          localStorageKeys: [],
          sessionStorageKeys: [],
          canaryCheck: { token: null, triggered: false, detail: null },
          domSinkTraces: [],
          interactiveTraversal: {
            candidates: 1,
            clicked: 1,
            skipped: 0,
            visitedUrls: [],
            readOnlyMode: req.readOnlyMode !== false,
            ...(req.harvestMode === 'safe_interactive' ? { formsSubmitted: 1 } : {}),
          },
          exchangeIds: [],
          exchanges: [],
          durationMs: 1,
        } satisfies BrowserVisitResult
      })
    }
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const result = await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-h',
        assignmentId: 'threat_model',
        grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: ['/settings'],
        personas: [
          { persona: 'peer', stratum: 'peer_tenant' },
          { persona: 'owner', stratum: 'primary' },
        ],
      },
      {
        visitPages,
        onCounter: (name, delta) => {
          counters[name] = (counters[name] ?? 0) + delta
        },
        onCapturedFrame: (_f, ctx) => {
          framesByPersona[ctx.persona ?? ''] = (framesByPersona[ctx.persona ?? ''] ?? 0) + 1
        },
      },
    )
    const owner = result.personas.find(p => p.persona === 'owner')!
    const peer = result.personas.find(p => p.persona === 'peer')!
    assert.equal(result.personas[0]!.persona, 'owner', 'primary persona runs first')
    assert.equal(owner.harvestMode, 'safe_interactive')
    assert.deepEqual([...owner.visitedPaths].sort(), ['/', '/projects', '/settings'])
    assert.equal(peer.harvestMode, 'read_only')
    assert.deepEqual(
      [...peer.visitedPaths].sort(),
      ['/', '/projects', '/settings'],
      'peer pairs the owner-reached states',
    )
    for (const req of requests.filter(r => r.persona === 'peer')) {
      assert.equal(req.interactiveTraversal, false)
      assert.equal(req.readOnlyMode, true)
    }
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.personasCrawled], 2)
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.ownerStatesVisited], 3)
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.wireFramesCaptured], 6)
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.formsSubmitted], 3)
    assert.equal(counters[AUTORIZE_HARVEST_COUNTERS.wireFramesCaptured], 6)
    assert.deepEqual(framesByPersona, { owner: 3, peer: 3 })
  })

  test('Tier 1 grants degrade the primary pass to read_only', async () => {
    const seenModes: Array<string | undefined> = []
    const grant = {
      origin: APP,
      tier: 1,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-t1',
        grant,
        signal: AbortSignal.timeout(5_000),
        personas: [{ persona: 'owner', stratum: 'primary' }],
        pageBudget: { primary: 1 },
      },
      {
        visitPages: async reqs => {
          seenModes.push(...reqs.map(r => r.harvestMode))
          return []
        },
      },
    )
    assert.deepEqual(seenModes, ['read_only'])
  })

  test('a missing-executable browser launch error stops on the first visit and surfaces the reason', async () => {
    let calls = 0
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const result = await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-launch',
        grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: ['/dashboard', '/settings', '/projects', '/team'],
        personas: [
          { persona: 'owner', stratum: 'primary' },
          { persona: 'admin', stratum: 'primary' },
          { persona: 'peer', stratum: 'peer_tenant' },
          { persona: 'anon', stratum: 'anonymous' },
        ],
      },
      {
        visitPages: async () => {
          calls += 1
          throw new BrowserLaunchUnavailableError(
            "browserType.launch: Executable doesn't exist at /ms-playwright/chromium_headless_shell-1200/chrome-headless-shell\n" +
              '╔════ Looks like Playwright was just installed ════╗',
          )
        },
      },
    )
    assert.equal(calls, 1, 'no retry across seeds or personas after a fatal launch error')
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.visitFailures], 1)
    assert.equal(result.stoppedReason, 'browser_unavailable')
    assert.equal(result.personas.length, 1)
    assert.ok(result.lastFailureReason, 'lastFailureReason populated')
    assert.match(result.lastFailureReason, /Executable doesn't exist/)
    assert.ok(result.lastFailureReason.length <= 200)
    assert.doesNotMatch(
      result.lastFailureReason,
      /Playwright was just installed/,
      'first line only',
    )
  })

  test('fatal-launch detection is typed: an ENOENT errno fails fast, untyped launch-looking text does not', async () => {
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const harvest = async (makeErr: () => Error) => {
      let calls = 0
      const result = await runAutorizeHarvest(
        {
          origin: APP,
          runId: 'run-typed-launch',
          grant,
          signal: AbortSignal.timeout(5_000),
          seedPaths: ['/dashboard', '/settings'],
          personas: [{ persona: 'owner', stratum: 'primary' }],
        },
        {
          visitPages: async () => {
            calls += 1
            throw makeErr()
          },
        },
      )
      return { calls, result }
    }
    const enoent = await harvest(() =>
      Object.assign(new Error('spawn chrome failed'), { code: 'ENOENT' }),
    )
    assert.equal(enoent.calls, 1)
    assert.equal(enoent.result.stoppedReason, 'browser_unavailable')
    const untyped = await harvest(() => new Error("Executable doesn't exist: Failed to launch"))
    assert.equal(untyped.calls, 3, 'message text alone never classifies a launch failure')
    assert.equal(untyped.result.stoppedReason, 'exhausted')
  })

  test('the browser pool wraps launch failures in BrowserLaunchUnavailableError, preserving message, code, and cause', async () => {
    const original = Object.assign(new Error('spawn headless_shell ENOENT'), { code: 'ENOENT' })
    const pool = new ScopedBrowser({} as RequestBrokerType, {
      launchBrowser: async () => {
        throw original
      },
    })
    const err = await (pool as unknown as { ensurePoolBrowser(): Promise<unknown> })
      .ensurePoolBrowser()
      .then(
        () => assert.fail('launch should reject'),
        (e: unknown) => e,
      )
    assert.ok(err instanceof BrowserLaunchUnavailableError)
    assert.equal(err.message, original.message)
    assert.equal(err.code, 'ENOENT')
    assert.equal(err.cause, original)
    assert.equal(BrowserLaunchUnavailableError.wrap(err), err, 'wrap is idempotent')
  })

  test('transient visit errors keep crawling but still record a redacted failure reason', async () => {
    let calls = 0
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const result = await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-transient',
        grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: ['/dashboard', '/settings'],
        personas: [{ persona: 'owner', stratum: 'primary' }],
      },
      {
        visitPages: async () => {
          calls += 1
          throw new Error(
            'page.goto: net::ERR_CONNECTION_RESET Bearer abc.def.ghi ?sid=s3cr3tvalue',
          )
        },
      },
    )
    assert.equal(calls, 3, 'every seed is still attempted')
    assert.equal(result.stoppedReason, 'exhausted')
    assert.match(result.lastFailureReason ?? '', /ERR_CONNECTION_RESET/)
    assert.doesNotMatch(result.lastFailureReason ?? '', /abc\.def\.ghi|s3cr3tvalue/)
  })
})
