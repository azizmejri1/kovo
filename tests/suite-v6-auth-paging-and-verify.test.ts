/**
 * Domain suite: v6 auth, phase-0/product paging, SDK proof helpers, verifier hardening, and verify loop.
 *
 * Consolidated verbatim from the former ticket-prefixed files (one `describe` per source file):
 * v6-auth, v6-phase0-paging, v6-product-paging, v6-sdk-helpers, v6-verifier-harden, v6-verify-loop.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import {
  createServer as createHttpServer,
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import { createServer as createH2Server, type ServerHttp2Stream } from 'node:http2'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type DeclarativeReplaySpec, declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import {
  generateTotp,
  importHar,
  importStorageState,
  normalizeTotpSeed,
  PersonaAuthError,
  PersonaAuthManager,
  PersonaSessionPool,
  type PlaywrightFormBrowserLike,
} from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaBrowserAttachment,
  buildPersonaHeader,
  createProjectPersona,
  type MintedPersonaSession,
  personaSecrets,
  type ResolvedPersona,
  resolveRunPersonas,
  storageHydrationScript,
  writePersonaSessionFile,
} from '../src/server/boundary/custody/vault.ts'
import { createEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  countTolerantOpenApiOperations,
  harvestTolerantOpenApiOperations,
  ingestDeclaredApiSurface,
  listEndpointsPaged,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { ENGINE_PROBE_CAP, probeSelectionMetrics, selectProbeCandidates } from '../src/server/execution.ts'
import {
  alignClaimClass,
  assessAuthorizationImpact,
  assessBoundary,
  assessBusinessLogicImpact,
  assessCsrfImpact,
  assessMarkupImpact,
  assessMassAssignmentImpact,
  classifyBoundaryClaim,
  classifyImpactDescriptor,
  evidenceClassLabel,
  parseRoleLabel,
  ROLE_RANK,
  roleRank,
} from '../src/server/oracle-invariants.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { evaluateClaims } from '../src/server/verify-claims.ts'
import {
  awaitReplayCanary,
  intersectStructuralDeltas,
  normalizeStructuralTokens,
  structuralDiff,
  structuralSimilarity,
  verifyReplaySpec,
} from '../src/server/verify/replay/replay-verifier.ts'
import {
  createLocalAttemptFactory,
  parseVerifyScriptResult,
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  type VerifyBrowserDriver,
  type VerifyCanaryBroker,
  type VerifyClaim,
  type VerifyOobPromotionView,
  type VerifyOobSubscriptionView,
  VerifyRpcServer,
  verifyScript,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

describe('v6-auth', () => {
  const appOrigin = 'https://app.example.com'
  const apiOrigin = 'https://api.example.com'
  const idpOrigin = 'https://idp.example.com'
  const otherOrigin = 'https://other.example.com'

  const bundleSession: MintedPersonaSession = {
    headerType: 'cookie',
    value: 'app_sid=app-cookie-value-1234567890',
    adapterUsed: 'form',
    bundle: {
      v: 2,
      cookies: [
        {
          name: 'app_sid',
          value: 'app-cookie-value-1234567890',
          domain: 'app.example.com',
          path: '/',
          httpOnly: true,
          secure: true,
        },
        {
          name: 'api_token',
          value: 'api-cookie-value-0987654321',
          domain: 'api.example.com',
          path: '/',
          secure: true,
        },
      ],
      headers: { 'X-Tenant-Id': 'tenant-42' },
      attachments: [
        {
          origin: appOrigin,
          cookies: ['app_sid'],
          headers: { 'X-Org-Id': 'org-app' },
          storage: 'both',
        },
        {
          origin: apiOrigin,
          cookies: ['api_token'],
          headers: { 'X-Org-Id': 'org-api' },
          storage: false,
        },
      ],
      storage: {
        localStorage: { 'kovo.bundle.token': 'storage-jwt-value-abcdef123456' },
        sessionStorage: { 'session-hint': 'session-storage-value-11223344' },
      },
    },
  }

  function makeStorage(t: { after(fn: () => void): void }): Store {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-auth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())
    return storage
  }

  function makeLoginPersona(
    storage: Store,
    overrides: {
      handle?: string
      origins?: string[]
      adapter?: 'form' | 'auto'
      loginUrl?: string
      email?: string
      loginExtra?: Record<string, unknown>
    } = {},
  ): { projectId: string; persona: { id: string; handle: string } } {
    const origins = overrides.origins ?? [appOrigin, apiOrigin, otherOrigin]
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `v6 auth ${overrides.handle ?? 'bundle'}`,
      seeds: [origins[0]],
      environment: 'public',
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: overrides.handle ?? 'bundle_user',
      roleLabel: 'Bundle User',
      originAllowlist: origins,
      authKind: 'login',
      loginConfig: {
        adapter: overrides.adapter ?? 'form',
        email: overrides.email ?? 'bundle@example.com',
        ...(overrides.loginUrl ? { loginUrl: overrides.loginUrl } : {}),
        ...(overrides.loginExtra ?? {}),
      },
      secret: 'V6BundlePassword!42',
      canaryMarkers: [],
    })
    return { projectId, persona }
  }

  function resolvedPersona(storage: Store, projectId: string, personaId: string): ResolvedPersona {
    const resolved = resolveRunPersonas(storage, projectId, [personaId]).get('bundle_user')
    if (!resolved) throw new Error('persona missing')
    return resolved
  }

  function persistSession(storage: Store, projectId: string, personaId: string, session: MintedPersonaSession): void {
    const persona = resolvedPersona(storage, projectId, personaId)
    writePersonaSessionFile(persona.sessionPath!, session)
  }

  interface MockBrowserOptions {
    finalUrl: string
    cookies?: Array<{ name: string; value: string; domain: string; path?: string; httpOnly?: boolean; secure?: boolean; sameSite?: 'Strict' | 'Lax' | 'None'; expires?: number }>
    storage?: { localStorage?: Record<string, string>; sessionStorage?: Record<string, string> }
    otp?: boolean
    captchaWidget?: boolean
    captchaAfterSubmit?: boolean
    ssoButton?: boolean
  }

  function makeInteractiveBrowser(options: MockBrowserOptions): {
    browser: PlaywrightFormBrowserLike
    filled: Array<{ selector: string; value: string }>
    route: (request: {
      url: string
      method?: string
      resourceType?: string
      headers?: Record<string, string>
    }) => Promise<'aborted' | 'continued' | 'fulfilled'>
    gotoUrls: string[]
  } {
    const filled: Array<{ selector: string; value: string }> = []
    const gotoUrls: string[] = []
    let routeHandler: ((route: any) => Promise<void> | void) | undefined
    let phase: 'initial' | 'submitted' = 'initial'
    let otpDone = false
    let currentUrl = options.finalUrl

    const svgSelectors = (selector: string) => ({
      count: async () => {
        if (selector.includes('one-time-code')) return options.otp && phase === 'submitted' && !otpDone ? 1 : 0
        if (selector.includes('password')) return 1
        if (selector.includes('type="email"') || selector.includes('identifier')) return 1
        if (selector.includes('data-kovo-sso')) return options.ssoButton ? 1 : 0
        if (selector.includes('button[type="submit"]')) return 1
        return 0
      },
      first() { return this },
      fill: async (value: string) => {
        filled.push({ selector, value })
        if (selector.includes('one-time-code')) otpDone = true
      },
      click: async () => {
        if (selector.includes('type="submit"')) {
          phase = 'submitted'
          currentUrl = options.finalUrl
        }
      },
      press: async () => {
        phase = 'submitted'
        currentUrl = options.finalUrl
      },
    })

    const page = {
      goto: async (url: string) => {
        gotoUrls.push(url)
        currentUrl = url
      },
      waitForTimeout: async () => undefined,
      waitForLoadState: async () => undefined,
      url: () => currentUrl,
      frames: () => (options.captchaAfterSubmit && phase === 'submitted'
        ? [{ url: () => 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/turnstile' }]
        : [{ url: () => options.finalUrl }]),
      evaluate: async (fn: () => unknown) => {
        const source = fn.toString()
        if (source.includes('cf-turnstile-response')) return { captcha: options.captchaWidget ?? false, mfa: false }
        if (source.includes('looksJwt') || source.includes('JWT_SHAPE') || source.includes('shape.test')) return []
        if (source.includes('localStorage') || source.includes('sessionStorage')) return options.storage ?? {}
        return null
      },
      locator: (selector: string) => svgSelectors(selector),
      close: async () => undefined,
    }

    const context = {
      route: async (_pattern: string, handler: (route: any) => Promise<void> | void) => { routeHandler = handler },
      addInitScript: async () => undefined,
      routeWebSocket: async () => undefined,
      newPage: async () => page,
      cookies: async () => options.cookies ?? [],
      close: async () => undefined,
    }

    return {
      browser: {
        newContext: async () => context as any,
        close: async () => undefined,
      },
      filled,
      gotoUrls,
      route: async request => {
        if (!routeHandler) return 'fulfilled'
        let decision: 'aborted' | 'continued' | 'fulfilled' = 'fulfilled'
        const route = {
          request: () => ({
            url: () => request.url,
            method: () => request.method ?? 'GET',
            resourceType: () => request.resourceType ?? 'document',
            headers: () => request.headers ?? {},
          }),
          abort: async () => { decision = 'aborted' },
          continue: async () => { decision = 'continued' },
          fulfill: async () => { decision = 'fulfilled' },
        }
        await routeHandler(route)
        return decision
      },
    }
  }

  test('composite bundle attaches per origin (cookies, tenant/org/CSRF headers) and never leaks cross-origin', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)
    const resolved = resolvedPersona(storage, projectId, persona.id)

    const app = buildPersonaHeader(resolved, appOrigin)
    assert.deepEqual(app, {
      'X-Tenant-Id': 'tenant-42',
      'X-Org-Id': 'org-app',
      Cookie: 'app_sid=app-cookie-value-1234567890',
    })
    const api = buildPersonaHeader(resolved, apiOrigin)
    assert.deepEqual(api, {
      'X-Tenant-Id': 'tenant-42',
      'X-Org-Id': 'org-api',
      Cookie: 'api_token=api-cookie-value-0987654321',
    })
    // Unmapped sibling origin inside the allowlist receives nothing (no credential fan-out).
    assert.equal(buildPersonaHeader(resolved, otherOrigin), null)
    // Outside the allowlist always null.
    assert.equal(buildPersonaHeader(resolved, 'https://evil.example.net'), null)
  })

  test('HttpOnly cookies and storage hydrate into a browser attachment and survive a fresh resolve', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)
    const resolved = resolvedPersona(storage, projectId, persona.id)
    assert.ok(resolved.session?.bundle, 'bundle must persist in the 0600 session file')

    const app = buildPersonaBrowserAttachment(resolved, appOrigin)
    assert.ok(app)
    const httpOnly = app.cookies.find(cookie => cookie.name === 'app_sid')
    assert.ok(httpOnly)
    assert.equal(httpOnly.httpOnly, true)
    assert.equal(httpOnly.secure, true)
    assert.ok(app.cookies.every(cookie => cookie.name !== 'api_token'), 'api cookie must not attach to app origin')
    assert.deepEqual(app.storage?.localStorage, bundleSession.bundle?.storage?.localStorage)
    assert.deepEqual(app.storage?.sessionStorage, bundleSession.bundle?.storage?.sessionStorage)
    assert.ok(app.initScript?.includes('kovo.bundle.token'))

    const api = buildPersonaBrowserAttachment(resolved, apiOrigin)
    assert.ok(api)
    assert.equal(api.storage, null, 'api attachment disables storage hydration')
    assert.ok(api.cookies.every(cookie => cookie.name !== 'app_sid'))

    // Legacy single-cookie path still renders exactly the old Cookie header value.
    const legacyResolved = resolvedPersona(storage, projectId, persona.id)
    legacyResolved.session = {
      headerType: 'cookie',
      value: 'legacy=abc1234567890',
      adapterUsed: 'form',
    }
    assert.deepEqual(buildPersonaHeader(legacyResolved, appOrigin), { Cookie: 'legacy=abc1234567890' })
  })

  test('storage init script escapes markup and cannot break out of the script context', () => {
    const script = storageHydrationScript({
      localStorage: { payload: '</script><script>alert(1)</script>' },
    })
    assert.ok(script)
    assert.ok(!script!.includes('</script>'))
    assert.ok(script!.includes('\\u003c/script\\u003e'))
  })

  test('single-flight refresh: three clones share one upstream refresh and retry with the new generation', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)

    let upstreamCalls = 0
    const pool = new PersonaSessionPool()
    const refreshed: MintedPersonaSession = {
      ...bundleSession,
      value: 'app_sid=rotated-cookie-value-abcdef',
      bundle: {
        ...bundleSession.bundle!,
        cookies: [{ name: 'app_sid', value: 'rotated-cookie-value-abcdef', domain: 'app.example.com', path: '/' }],
      },
    }
    pool.register('bundle_user', {
      session: bundleSession,
      allowlist: [appOrigin, apiOrigin, otherOrigin],
      refresh: async () => {
        upstreamCalls += 1
        await new Promise(resolve => setTimeout(resolve, 25))
        return refreshed
      },
    })

    const clones = [pool.clone('bundle_user')!, pool.clone('bundle_user')!, pool.clone('bundle_user')!]
    assert.ok(clones.every(clone => clone.headersFor(appOrigin)?.Cookie === 'app_sid=app-cookie-value-1234567890'))
    const generations = clones.map(clone => clone.generation)
    const outcomes = await Promise.all(clones.map(clone => clone.reportUnauthorized()))
    assert.deepEqual(outcomes, ['refreshed', 'refreshed', 'refreshed'])
    assert.equal(upstreamCalls, 1, 'one upstream refresh for three sibling clones')
    assert.equal(pool.refreshCount('bundle_user'), 1)
    for (const [index, clone] of clones.entries()) {
      assert.ok(clone.generation > generations[index])
      assert.equal(clone.headersFor(appOrigin)?.Cookie, 'app_sid=rotated-cookie-value-abcdef')
    }
    t.after(() => clones.forEach(clone => clone.dispose()))
  })

  test('logout isolation: one clone logout cannot clear siblings or trigger a refresh storm', async t => {
    let upstreamCalls = 0
    const pool = new PersonaSessionPool()
    const refreshed: MintedPersonaSession = {
      ...bundleSession,
      bundle: {
        ...bundleSession.bundle!,
        cookies: [{ name: 'app_sid', value: 'post-refresh-cookie-value-998877', domain: 'app.example.com', path: '/' }],
      },
    }
    pool.register('bundle_user', {
      session: bundleSession,
      allowlist: [appOrigin],
      refresh: async () => {
        upstreamCalls += 1
        return refreshed
      },
    })
    const a = pool.clone('bundle_user', 'worker-a')!
    const b = pool.clone('bundle_user', 'worker-b')!
    const c = pool.clone('bundle_user', 'worker-c')!
    const observedByC = c.generation

    b.logout()
    assert.equal(b.isLoggedOut(), true)
    assert.equal(b.headersFor(appOrigin), null)
    assert.ok(a.headersFor(appOrigin)?.Cookie.includes('app-cookie-value'))
    assert.ok(c.headersFor(appOrigin)?.Cookie.includes('app-cookie-value'))
    assert.equal(await b.reportUnauthorized(), 'logged-out')
    assert.equal(upstreamCalls, 0, 'a logged-out clone never triggers refresh')

    // Sibling A rotates the shared credential once.
    assert.equal(await a.reportUnauthorized(), 'refreshed')
    assert.equal(upstreamCalls, 1)

    // C saw the pre-rotation generation: it retries with the fresh credential, no new upstream call.
    assert.equal(await c.reportUnauthorized(observedByC), 'already-fresh')
    assert.equal(upstreamCalls, 1)
    assert.ok(c.headersFor(appOrigin)?.Cookie.includes('post-refresh-cookie-value'))
    t.after(() => [a, b, c].forEach(clone => clone.dispose()))
  })

  test('OIDC login traverses only allowlisted authOrigins, captures HttpOnly cookies + storage, and accepts TOTP', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage, {
      origins: [appOrigin, idpOrigin],
      loginUrl: `${idpOrigin}/oauth2/authorize?client_id=kovo`,
      adapter: 'auto',
      email: 'sso@example.com',
      loginExtra: { authOrigins: ['https://evil.example.net'], totpSeed: 'JBSWY3DPEHPK3PXP' },
    })
    const seed = 'JBSWY3DPEHPK3PXP'
    const mock = makeInteractiveBrowser({
      finalUrl: `${appOrigin}/dashboard`,
      cookies: [
        { name: 'app_session', value: 'sso-session-cookie-value-445566', domain: 'app.example.com', path: '/', httpOnly: true, secure: true },
        { name: 'idp_hint', value: 'idp-hint-value-778899', domain: 'idp.example.com', path: '/', httpOnly: true },
      ],
      storage: { localStorage: { 'app.access_token': 'storage-token-value-123456' } },
      otp: true,
      ssoButton: true,
    })
    const manager = new PersonaAuthManager({
      launchBrowser: async () => mock.browser,
      resolveHost: async host => (host === 'evil.example.net' ? [] : ['93.184.216.34']),
      // Hermetic: the auto-adapter's provider inspection must never dial a real public address.
      // The canonical egress path stays in place; only the network dial is replaced by an immediate
      // unreachable-target failure (the gateway has no connect-phase deadline, so a real dial to a
      // blackholed address hangs past the test timeout).
      egressBoundary: createEgressBoundary({
        fetch: async () => {
          throw new TypeError('fetch failed: target unreachable (hermetic test)')
        },
      }),
    })
    manager.registerSession(persona.handle, {
      session: { ...bundleSession, headerType: 'cookie', value: '' },
      allowlist: [appOrigin, idpOrigin],
    })
    // Runtime authOrigins outside the existing allowlist are ignored by the traversal guard.
    const result = await manager.authenticatePersona(storage, projectId, persona.id)
    assert.equal(result.headerType, 'cookie')
    assert.equal(result.adapterUsed, 'form')

    // TOTP was generated from the seed (allow adjacent windows for clock rollover).
    const otpFill = mock.filled.find(entry => entry.selector.includes('one-time-code'))
    assert.ok(otpFill, 'OTP field must be filled from the TOTP seed')
    const now = Date.now()
    const validCodes = new Set([
      generateTotp(seed, { atMs: now }),
      generateTotp(seed, { atMs: now - 30_000 }),
      generateTotp(seed, { atMs: now + 30_000 }),
    ])
    assert.ok(validCodes.has(otpFill!.value), `generated TOTP ${otpFill!.value} must be accepted`)
    assert.equal(seed.length, 16)

    const fresh = resolvedPersona(storage, projectId, persona.id)
    assert.ok(fresh.session?.bundle?.cookies?.some(cookie => cookie.name === 'app_session' && cookie.httpOnly === true))
    assert.deepEqual(fresh.session?.bundle?.storage?.localStorage, { 'app.access_token': 'storage-token-value-123456' })
    assert.deepEqual(buildPersonaHeader(fresh, appOrigin), { Cookie: 'app_session=sso-session-cookie-value-445566' })

    // Route guard: IdP navigation continues, non-allowlisted identity providers are aborted —
    // even when named in a runtime authOrigins list.
    assert.equal(await mock.route({ url: `${idpOrigin}/oauth2/authorize`, method: 'GET', resourceType: 'document' }), 'continued')
    assert.equal(await mock.route({ url: 'https://evil.example.net/oauth2/authorize', method: 'GET', resourceType: 'document' }), 'aborted')
    assert.equal(await mock.route({ url: 'https://cdn.evil.example.net/app.js', method: 'GET', resourceType: 'script' }), 'aborted')

    // The IdP cookie never attaches to the application origin.
    assert.ok(!(buildPersonaHeader(fresh, appOrigin)?.Cookie ?? '').includes('idp_hint'))
  })

  test('TOTP generation follows RFC 6238 and accepts otpauth URIs', () => {
    // RFC 6238 SHA-1 test vector: ASCII "12345678901234567890" base32.
    const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
    assert.equal(generateTotp(seed, { digits: 8, atMs: 59_000 }), '94287082')
    assert.equal(generateTotp(seed, { digits: 8, atMs: 1_111_111_109_000 }), '07081804')
    assert.ok(normalizeTotpSeed(`otpauth://totp/Kovo:test?secret=${seed}&issuer=Kovo`))
    assert.equal(normalizeTotpSeed('not a base32 secret!'), null)
    assert.throws(() => generateTotp('bad seed!'), (err: unknown) => err instanceof PersonaAuthError)
  })

  test('storageState import hydrates HttpOnly cookies and per-origin storage without network access', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    const manager = new PersonaAuthManager()

    const result = await manager.importSession(storage, projectId, persona.id, {
      cookies: [
        {
          name: 'app_sid',
          value: 'imported-cookie-value-1122334455',
          domain: 'app.example.com',
          path: '/',
          expires: Math.floor(Date.now() / 1000) + 3600,
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        },
        {
          name: 'api_sid',
          value: 'imported-api-cookie-value-6677889900',
          domain: 'api.example.com',
          path: '/',
          httpOnly: true,
          secure: true,
        },
      ],
      origins: [
        {
          origin: appOrigin,
          localStorage: [{ name: 'app.jwt', value: 'imported-storage-jwt-value-556677' }],
        },
      ],
    }, 'storage-state')

    assert.equal(result.adapterUsed, 'import')
    assert.equal(result.headerType, 'cookie')
    const resolved = resolvedPersona(storage, projectId, persona.id)
    assert.deepEqual(buildPersonaHeader(resolved, appOrigin), { Cookie: 'app_sid=imported-cookie-value-1122334455' })
    assert.deepEqual(buildPersonaHeader(resolved, apiOrigin), { Cookie: 'api_sid=imported-api-cookie-value-6677889900' })

    const app = buildPersonaBrowserAttachment(resolved, appOrigin)
    assert.equal(app?.cookies.find(cookie => cookie.name === 'app_sid')?.httpOnly, true)
    assert.deepEqual(app?.storage?.localStorage, { 'app.jwt': 'imported-storage-jwt-value-556677' })
    assert.equal(buildPersonaBrowserAttachment(resolved, apiOrigin)?.storage, null)

    // HAR import: Authorization + tenant header scoped to the API origin only.
    const har = importHar({
      log: {
        entries: [
          {
            request: {
              url: `${apiOrigin}/v1/me`,
              headers: [
                { name: 'Authorization', value: 'Bearer har-imported-token-value-1234567890' },
                { name: 'X-Tenant-Id', value: 'tenant-har' },
                { name: 'X-Org-Id', value: 'org-har' },
                { name: 'X-CSRF-Token', value: 'csrf-har-value-99887766' },
                { name: 'Accept', value: 'application/json' },
              ],
              cookies: [{ name: 'api_sid', value: 'har-cookie-value-1234567890', domain: 'api.example.com', path: '/' }],
            },
          },
        ],
      },
    }, [appOrigin, apiOrigin])
    assert.ok(har.session.bundle)
    const harApiHeaders = har.session.bundle?.attachments?.find(rule => rule.origin === apiOrigin)?.headers
    assert.ok(harApiHeaders)
    assert.equal(harApiHeaders!.Authorization, 'Bearer har-imported-token-value-1234567890')
    assert.equal(harApiHeaders!['X-Tenant-Id'], 'tenant-har')
    assert.equal(harApiHeaders!['X-Org-Id'], 'org-har')
    assert.equal(harApiHeaders!['X-CSRF-Token'], 'csrf-har-value-99887766')
    assert.equal(harApiHeaders!.Accept, undefined)
  })

  test('CAPTCHA: a script tag alone never blocks, a rendered widget does, and a post-submit challenge is terminal', async t => {
    // 1. Script-tag-only page: login succeeds.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, { handle: 'bundle_user', origins: [appOrigin], loginUrl: `${appOrigin}/login`, adapter: 'form' })
      const mock = makeInteractiveBrowser({
        finalUrl: `${appOrigin}/dashboard`,
        cookies: [{ name: 'sid', value: 'script-only-cookie-value-123456', domain: 'app.example.com', path: '/' }],
      })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser })
      const result = await manager.authenticatePersona(storage, projectId, persona.id)
      assert.equal(result.headerType, 'cookie')
      assert.ok(mock.filled.some(entry => entry.value === 'bundle@example.com'))
    }

    // 2. Rendered challenge widget: aborts before any interaction.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, { origins: [appOrigin], loginUrl: `${appOrigin}/login`, adapter: 'form' })
      const mock = makeInteractiveBrowser({ finalUrl: `${appOrigin}/login`, captchaWidget: true })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser })
      await assert.rejects(
        manager.authenticatePersona(storage, projectId, persona.id),
        (err: unknown) => err instanceof PersonaAuthError && err.code === 'CAPTCHA_DETECTED',
      )
      assert.equal(mock.filled.length, 0, 'must never type credentials into a challenge page')
    }

    // 3. Enterprise OIDC: credentials submitted, then the challenge blocks the session.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, {
        origins: [appOrigin, idpOrigin],
        loginUrl: `${idpOrigin}/oauth2/authorize`,
        adapter: 'auto',
      })
      const mock = makeInteractiveBrowser({
        finalUrl: `${appOrigin}/dashboard`,
        cookies: [{ name: 'sid', value: 'blocked-cookie-value-123456', domain: 'app.example.com', path: '/' }],
        captchaAfterSubmit: true,
      })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser })
      await assert.rejects(
        manager.authenticatePersona(storage, projectId, persona.id),
        (err: unknown) => err instanceof PersonaAuthError && err.code === 'CAPTCHA_DETECTED',
      )
      assert.ok(mock.filled.some(entry => entry.value === 'bundle@example.com'))
    }
  })

  test('no secrets leak: bundle values are scrubbed everywhere and rejected imports never echo credentials', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)
    const resolved = resolvedPersona(storage, projectId, persona.id)
    const secrets = personaSecrets(new Map([[resolved.handle, resolved]]))
    const everything = [
      'app-cookie-value-1234567890',
      'api-cookie-value-0987654321',
      'storage-jwt-value-abcdef123456',
      'session-storage-value-11223344',
      'tenant-42',
    ].join(' ')
    const scrubbed = redact(everything, secrets)
    for (const value of ['app-cookie-value-1234567890', 'api-cookie-value-0987654321', 'storage-jwt-value-abcdef123456', 'session-storage-value-11223344']) {
      assert.ok(!scrubbed.includes(value), `${value} must be scrubbed from logs`)
    }

    // Import failure for an out-of-scope origin does not echo the credential value.
    assert.throws(
      () => importStorageState({
        cookies: [{ name: 'x', value: 'out-of-scope-secret-value-99887766', domain: 'evil.example.net', path: '/' }],
        origins: [],
      }, [appOrigin]),
      (err: unknown) => {
        assert.ok(err instanceof PersonaAuthError)
        assert.ok(!err.message.includes('out-of-scope-secret-value-99887766'))
        return true
      },
    )
  })
})

describe('v6-phase0-paging', () => {
  /**
   * Kovo v6 — Phase-0 planning reads must page past the store's default 500-row page.
   *
   * Regression for the monorepo fixture finding: `runPhase0Recon` ingested the declared surface
   * losslessly, but the discovery planning phases (nav targets, GraphQL argument pass, XML surface,
   * sibling derivation, api-dependency inference, persona visibility) still read
   * `listEndpoints(runId, { origin })`, which the store caps at 500 rows. On a 6,000-endpoint app
   * those phases planned against a truncated surface: a GraphQL root, an XML feed, or a detail route
   * that ranked past the first page was invisible, and sibling derivation re-created methods that
   * already existed. Every planning read now goes through `listEndpointsPaged` and reports a
   * `phase0.read_paged` metric with `truncated: false`.
   *
   * Fixtures are synthetic; no benchmark challenge literals appear in engine-facing assertions.
   */


  const BASE = '/api/v7/things'
  /** Filler surface large enough that the default 500-row page is a small fraction of the store. */
  const FILLER_COUNT = 6000

  const GRAPHQL_PATH = '/api/graphql'
  const XML_PATH = '/api/feed.xml'
  const DETAIL_PATH = `${BASE}/:id`

  const INTROSPECTION = {
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        types: [
          {
            name: 'Query', kind: 'OBJECT',
            fields: [{ name: 'node', args: [{ name: 'nodeId', type: { kind: 'SCALAR', name: 'ID', ofType: null } }] }],
          },
          {
            name: 'Mutation', kind: 'OBJECT',
            fields: [{ name: 'setFlag', args: [{ name: 'flagName', type: { kind: 'SCALAR', name: 'String', ofType: null } }] }],
          },
        ],
      },
    },
  }

  /**
   * Deterministic fixture: a SPA shell that links one JSON collection (so sibling derivation has a
   * real collection to derive from), a GraphQL root answering introspection, and an XML route that
   * only reveals its element schema through a parse error.
   */
  async function startSurfaceFixture(t: TestContext) {
    return startHttpFixture(t, (req, _body, res) => {
      const url = (req.url ?? '/').split('?')[0] ?? '/'
      if (req.method === 'GET' && url === '/') {
        res.setHeader('Content-Type', 'text/html')
        res.end(`<html><body><nav><a href="${BASE}">things</a></nav></body></html>`)
        return
      }
      if (req.method === 'GET' && url === BASE) {
        res.setHeader('Content-Type', 'application/json')
        res.end(JSON.stringify({ items: [{ ext_id: 'TH-1' }, { ext_id: 'TH-2' }] }))
        return
      }
      if (req.method === 'OPTIONS' && url.startsWith(`${BASE}/`)) {
        res.statusCode = 204
        res.setHeader('Allow', 'GET, PATCH, DELETE, OPTIONS')
        res.setHeader('allow', 'GET, PATCH, DELETE, OPTIONS')
        res.end()
        return
      }
      if (req.method === 'POST' && url === GRAPHQL_PATH) {
        res.setHeader('Content-Type', 'application/json')
        res.end(JSON.stringify(INTROSPECTION))
        return
      }
      if (req.method === 'POST' && url === XML_PATH) {
        res.statusCode = 400
        res.setHeader('Content-Type', 'application/xml')
        res.end('<error><feedItem><entryId/></feedItem></error>')
        return
      }
      res.statusCode = 404
      res.setHeader('Content-Type', 'text/plain')
      res.end('not found')
    })
  }

  /**
   * Seed the full stored surface. Filler rows carry the higher risk band so the tail rows (GraphQL,
   * XML, the existing detail PATCH) rank past the store's default 500-row page.
   */
  function seedSurface(
    storage: Store,
    runId: string,
    origin: string,
    options: { reverse?: boolean } = {},
  ): void {
    const filler = Array.from({ length: FILLER_COUNT }, (_unused, index) => index)
    const order = options.reverse ? filler.reverse() : filler
    storage.transaction(() => {
      for (const index of order) {
        storage.upsertEndpoint({
          runId,
          origin,
          method: 'GET',
          pathTemplate: `/api/v7/surface/s${index}`,
          source: 'spa_crawl',
          riskScore: 50 + (index % 50),
        })
      }
      // Tail rows: risk 0, so they land far past the 500-row default page.
      storage.upsertEndpoint({
        runId, origin, method: 'POST', pathTemplate: GRAPHQL_PATH, source: 'spa_crawl', riskScore: 0,
      })
      storage.upsertEndpoint({
        runId, origin, method: 'GET', pathTemplate: XML_PATH, source: 'spa_crawl', riskScore: 0,
      })
      storage.upsertEndpoint({
        runId, origin, method: 'PATCH', pathTemplate: DETAIL_PATH, source: 'spa_crawl', riskScore: 0,
      })
    })
  }

  type RunOutcome = {
    runId: string
    origin: string
    storage: Store
    /** Store reads taken after seeding and before Phase-0 ran (the regression's baseline view). */
    beforeRecon: { unpaged: number; paged: number }
    result: Awaited<ReturnType<typeof runPhase0Recon>>
    metrics: Map<string, { considered: number; used: number; truncated: boolean }>
  }

  async function reconWithSurface(
    t: TestContext,
    label: string,
    options: { reverse?: boolean } = {},
  ): Promise<RunOutcome> {
    const fx = await startSurfaceFixture(t)
    const { storage } = makeStore(t, `kovo-v6-phase0-paging-${label}-`)
    const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 900 })
    seedSurface(storage, setup.runId, fx.origin, options)
    const beforeRecon = {
      unpaged: storage.listEndpoints(setup.runId, { origin: fx.origin }).length,
      paged: listEndpointsPaged(storage, setup.runId, { origin: fx.origin }).length,
    }
    const result = await withEnv(
      { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_RECON_SIBLINGS: '1' },
      () => runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 2,
        origins: [fx.origin],
        budgetRequests: 900,
        broker: new RequestBroker({ rejectUnauthorized: false }),
        grant: makeLabGrant(fx.origin, { tier: 2 }),
        signal: AbortSignal.timeout(60_000),
      }),
    )
    const metrics = new Map<string, { considered: number; used: number; truncated: boolean }>()
    for (const event of storage.eventsAfter(setup.runId, 0, 20_000)) {
      if (event.kind !== 'phase0.read_paged') continue
      const detail = event.detail as { phase: string; considered: number; used: number; truncated: boolean }
      metrics.set(detail.phase, detail)
    }
    return { runId: setup.runId, origin: fx.origin, storage, beforeRecon, result, metrics }
  }

  /**
   * The forward-seeded run is read-only for both tests' assertions, so the per-phase assertion test
   * and the determinism test share it (seeding a 6k surface + Phase-0 dominates this file's runtime).
   * The second determinism run stays an independently seeded store + fixture.
   */
  const suiteCleanups: Array<() => void | Promise<void>> = []
  const suiteContext = { after: (fn: () => void | Promise<void>) => { suiteCleanups.push(fn) } } as unknown as TestContext
  let forwardRun: Promise<RunOutcome> | undefined
  function sharedForwardRun(): Promise<RunOutcome> {
    forwardRun ??= reconWithSurface(suiteContext, 'forward')
    return forwardRun
  }

  describe('v6 phase-0 planning reads: full-surface paging', () => {
    after(async () => {
      for (const cleanup of suiteCleanups.reverse()) await cleanup()
    })

    test('nav/GraphQL/XML/sibling phases see 6,000+ endpoints and report truncated=false', async () => {
      const { storage, runId, origin, beforeRecon, result } = await sharedForwardRun()

      // The regression: a single unpaged read still truncates, the paged read does not.
      assert.equal(beforeRecon.unpaged, 500,
        'unpaged read is the 500-row default the regression is about')
      assert.ok(
        beforeRecon.paged >= FILLER_COUNT,
        'paged read sees the whole seeded surface',
      )

      const pagedEvents = storage.eventsAfter(runId, 0, 20_000)
        .filter(event => event.kind === 'phase0.read_paged')
        .map(event => event.detail as { phase: string; origin: string; considered: number; used: number; truncated: boolean; reads: number; pages: number })
      assert.ok(pagedEvents.length > 0, 'planning reads report paged-read metrics')

      const byPhase = new Map(pagedEvents.map(event => [event.phase, event]))
      for (const phase of ['detail_methods', 'nav_targets', 'api_dependencies', 'persona_visibility']) {
        const metric = byPhase.get(phase)
        assert.ok(metric, `${phase} reports a paged-read metric`)
        assert.equal(metric.truncated, false, `${phase} read is complete (truncated=false)`)
        assert.ok(metric.considered >= FILLER_COUNT, `${phase} considered the full surface (${metric.considered})`)
        assert.ok(metric.used <= metric.considered, `${phase} used <= considered`)
        assert.ok(metric.pages >= Math.ceil(metric.considered / 1000), `${phase} paged through the store`)
        assert.equal(metric.origin, origin)
      }
      // The detail read is the one sibling derivation depends on: it must see the tail PATCH row.
      assert.ok((byPhase.get('detail_methods')?.used ?? 0) >= 1,
        'detail-method map is built from the full surface, past the default page')

      // GraphQL: the root ranks past the 500-row page; introspection arguments must still be learned.
      const gqlMetric = byPhase.get('graphql_args')
      assert.ok(gqlMetric, 'graphql argument phase reports a paged read')
      assert.equal(gqlMetric.truncated, false)
      assert.ok(gqlMetric.used >= 1, 'GraphQL root was found past the default page')
      const gqlEndpoints = listEndpointsPaged(storage, runId, { origin: origin })
        .filter(endpoint => endpoint.method === 'POST' && endpoint.pathTemplate === GRAPHQL_PATH)
      assert.equal(gqlEndpoints.length, 1, 'GraphQL root is persisted exactly once')
      const gqlParams = storage.listEndpointParams(runId, gqlEndpoints[0]!.id).map(param => param.name).sort()
      assert.deepEqual(gqlParams, ['flagName', 'nodeId'], 'introspection arguments were learned from the tail-ranked root')

      // XML: same story for the feed route that reveals its element via a parse error.
      const xmlMetric = byPhase.get('xml_surface')
      assert.ok(xmlMetric, 'XML surface phase reports a paged read')
      assert.equal(xmlMetric.truncated, false)
      const xmlEndpoint = listEndpointsPaged(storage, runId, { origin: origin })
        .find(endpoint => endpoint.method === 'POST' && endpoint.pathTemplate === XML_PATH)
      assert.ok(xmlEndpoint, 'XML feed was found past the default page')
      const xmlParams = storage.listEndpointParams(runId, xmlEndpoint.id)
      assert.ok(xmlParams.some(param => param.location === 'xml'), 'XML element schema was learned')

      // Sibling derivation: the pre-existing tail PATCH must suppress a duplicate sibling PATCH while
      // GET/DELETE siblings are still derived. With a truncated detail read the PATCH would be re-created.
      const detailRows = listEndpointsPaged(storage, runId, { origin: origin })
        .filter(endpoint => endpoint.pathTemplate === DETAIL_PATH)
      const methods = detailRows.map(endpoint => endpoint.method).sort()
      assert.deepEqual(methods, ['DELETE', 'GET', 'PATCH'],
        `sibling derivation deduped against the full surface (got ${methods.join(', ')})`)
      assert.equal(detailRows.filter(endpoint => endpoint.method === 'PATCH').length, 1,
        'the tail PATCH method is not duplicated by sibling derivation')
      assert.ok((result.siblingEndpoints ?? 0) >= 2, 'GET/DELETE siblings were derived from the collection')
      assert.equal(result.siblingDerivationSuppressed, undefined)

      // api-dependency inference reads the same full surface.
      const dependencies = storage.listApiDependencies(runId)
      assert.ok(dependencies.some(edge => edge.resourceKey === 'id'),
        'api-dependency inference ran over the full surface')

      // The metric summary is also attached to the discovery event.
      const discovery = storage.eventsAfter(runId, 0, 20_000)
        .find(event => event.kind === 'phase0.discovery')
      assert.ok(discovery, 'discovery event is emitted')
      const summary = (discovery.detail as { readPaged?: Array<{ phase: string; truncated: boolean }> }).readPaged
      assert.ok(Array.isArray(summary) && summary.length > 0, 'discovery event carries paged-read metrics')
      assert.ok(summary.every(entry => entry.truncated === false))
    })

    test('planning reads are deterministic across independently seeded stores', async (t: TestContext) => {
      const forward = await sharedForwardRun()
      const reverse = await reconWithSurface(t, 'reverse', { reverse: true })

      assert.deepEqual([...forward.metrics.keys()].sort(), [...reverse.metrics.keys()].sort(),
        'both runs report the same planning phases')
      for (const [phase, metric] of forward.metrics) {
        const twin = reverse.metrics.get(phase)
        assert.ok(twin, `${phase} reported in both runs`)
        assert.deepEqual(
          { considered: metric.considered, used: metric.used, truncated: metric.truncated },
          { considered: twin.considered, used: twin.used, truncated: twin.truncated },
          `${phase} metrics are identical across store arrival order`,
        )
      }

      const detailMethods = (outcome: RunOutcome): string[] =>
        listEndpointsPaged(outcome.storage, outcome.runId)
          .filter(endpoint => endpoint.pathTemplate === DETAIL_PATH)
          .map(endpoint => endpoint.method)
          .sort()
      assert.deepEqual(detailMethods(forward), detailMethods(reverse), 'derived sibling method set is identical')

      const gqlParams = (outcome: RunOutcome): string[] => {
        const root = listEndpointsPaged(outcome.storage, outcome.runId)
          .find(endpoint => endpoint.pathTemplate === GRAPHQL_PATH && endpoint.method === 'POST')
        assert.ok(root, 'GraphQL root persisted in both runs')
        return outcome.storage.listEndpointParams(outcome.runId, root.id).map(param => param.name).sort()
      }
      assert.deepEqual(gqlParams(forward), gqlParams(reverse), 'GraphQL argument set is identical')

      assert.deepEqual(
        [...forward.result.dynamicWordlist.paths].sort(),
        [...reverse.result.dynamicWordlist.paths].sort(),
        'discovered path wordlist is identical',
      )
      assert.deepEqual(
        [...forward.result.dynamicWordlist.params].sort(),
        [...reverse.result.dynamicWordlist.params].sort(),
        'discovered parameter wordlist is identical',
      )
      assert.equal(forward.result.siblingEndpoints, reverse.result.siblingEndpoints)
      assert.equal(forward.result.endpointsDiscovered, reverse.result.endpointsDiscovered)
      assert.equal(forward.result.requestsUsed, reverse.result.requestsUsed)
    })
  })
})

describe('v6-product-paging', () => {
  /**
   * Kovo v6 — product-side paging (lossless ingestion view + probe-candidate selection).
   *
   * Regression for the monorepo fixture finding: Phase-0 declared-surface ingestion read only the
   * store's default 500-row page (reporting ~246 of 2,565 declared ops), and probe selection was
   * built from a hard `limit: 5000` read. Both views are now paged through the store's stable
   * (risk, coverage, id) ordering; the probe cap still bounds probes, never selection.
   */


  const ORIGIN = 'https://v7.example'

  interface Fixture {
    dir: string
    store: Store
    runId: string
  }

  function makeStore(t: { after: (fn: () => void) => void }, label: string): Fixture {
    const dir = mkdtempSync(join(tmpdir(), `kovo-v6-paging-${label}-`))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir)
    t.after(() => store.close())
    const { id: projectId } = store.createProject({
      requestId: randomUUID(), name: `v6 paging ${label}`, seeds: [ORIGIN], environment: 'public',
    })
    const { id: runId } = store.createRun({
      requestId: randomUUID(), projectId, goal: 'Exercise product-side paging.',
      sourceMode: 'public', capabilityTier: 2, budgetUsd: 5, budgetRequests: 5000,
      maxRpsPerOrigin: 50, workerConcurrency: 2, workerMaxTurns: 20,
    })
    return { dir, store, runId }
  }

  /** 6,000 declared operations: 3,000 literal paths, each declaring GET + POST. */
  function declaredCatalog(paths: number): { doc: Record<string, unknown>; keys: Array<{ method: string; pathTemplate: string }> } {
    const doc: Record<string, unknown> = { openapi: '3.1.0', info: { title: 'paging', version: '1' }, paths: {} }
    const documentPaths = doc.paths as Record<string, unknown>
    const keys: Array<{ method: string; pathTemplate: string }> = []
    for (let i = 0; i < paths; i += 1) {
      const path = `/api/v7/things/item${i}`
      documentPaths[path] = { get: {}, post: {} }
      keys.push({ method: 'GET', pathTemplate: path }, { method: 'POST', pathTemplate: path })
    }
    return { doc, keys }
  }

  test('v6 declared-surface ingestion pages past 500 rows and dedupes exactly', t => {
    const { store, runId } = makeStore(t, 'declared-ingest')
    const run = store.run(runId)
    const { doc, keys } = declaredCatalog(3000)

    // Pre-existing declared rows far beyond one page: the dedupe baseline must see all 2,500.
    store.transaction(() => {
      for (let i = 0; i < 2500; i += 1) {
        store.upsertEndpoint({
          runId,
          origin: ORIGIN,
          method: 'GET',
          pathTemplate: `/api/v7/things/item${i}`,
          source: 'spa_crawl',
          riskScore: 10 + (i % 91),
        })
      }
    })
    assert.equal(store.listEndpoints(runId, { origin: ORIGIN }).length, 500,
      'unpaged read is the 500-row default the regression is about')
    assert.equal(listEndpointsPaged(store, runId, { origin: ORIGIN }).length, 2500,
      'paged read sees the whole pre-existing surface')

    store.importProjectSpec({
      requestId: randomUUID(),
      projectId: run.projectId,
      name: 'paging.json',
      kind: 'openapi',
      origin: ORIGIN,
      content: JSON.stringify(doc),
    })

    const first = ingestDeclaredApiSurface({
      storage: store,
      runId,
      scopeRevision: store.run(runId).scopeRevision,
      origin: ORIGIN,
    })
    assert.equal(first.specs, 1)
    assert.equal(first.declaredOpsSeen, 6000, 'every declared operation is enumerated')
    assert.equal(first.declaredOpsMatched, 6000, 'declaredOpsMatched == declaredOpsSeen (lossless)')
    assert.equal(first.declaredTolerantCapped, 0)
    assert.equal(first.endpoints, 3500, 'only the 3,500 genuinely new operations are counted')
    assert.equal(first.methods.GET, 500, 'pre-existing GET operations are not double-counted')
    assert.equal(first.methods.POST, 3000)
    assert.equal(listEndpointsPaged(store, runId, { origin: ORIGIN }).length, 6000,
      'store holds exactly one row per declared operation')

    const persistedKeys = new Set(listEndpointsPaged(store, runId, { origin: ORIGIN })
      .map(row => `${row.method.toUpperCase()} ${row.pathTemplate}`))
    for (const key of keys) assert.ok(persistedKeys.has(`${key.method} ${key.pathTemplate}`), `persisted ${key.method} ${key.pathTemplate}`)

    const second = ingestDeclaredApiSurface({
      storage: store,
      runId,
      scopeRevision: store.run(runId).scopeRevision,
      origin: ORIGIN,
    })
    assert.equal(second.endpoints, 0, 're-ingestion is idempotent')
    assert.equal(second.declaredOpsSeen, 6000)
    assert.equal(second.declaredOpsMatched, 6000)
    assert.equal(listEndpointsPaged(store, runId, { origin: ORIGIN }).length, 6000)
  })

  test('v6 malformed references keep the tolerant cap and report when it binds', t => {
    const { store, runId } = makeStore(t, 'tolerant-cap')
    const run = store.run(runId)
    const raw = JSON.stringify(declaredCatalog(250).doc).replace('"openapi"', '"\u0001openapi"')
    assert.throws(() => JSON.parse(raw), 'fixture must be invalid JSON')
    assert.equal(countTolerantOpenApiOperations(raw), 500, 'the malformed document declares 500 ops')
    assert.equal(harvestTolerantOpenApiOperations(raw).length, 300, 'tolerant scan is safety-capped')

    store.importProjectSpec({
      requestId: randomUUID(),
      projectId: run.projectId,
      name: 'truncated.json',
      kind: 'openapi',
      origin: ORIGIN,
      content: raw,
    })
    const result = ingestDeclaredApiSurface({
      storage: store,
      runId,
      scopeRevision: store.run(runId).scopeRevision,
      origin: ORIGIN,
    })
    assert.equal(result.declaredTolerantCapped, 1, 'capped tolerant scan is counted')
    assert.equal(result.declaredOpsSeen, 300)
    assert.equal(result.declaredOpsMatched, 300)
    const capped = store.eventsAfter(runId, 0, 2000).filter(event => event.kind === 'phase0.declared_surface_capped')
    assert.equal(capped.length, 1, 'cap binding is logged once for the malformed spec')
  })

  test('v6 probe selection considers all 6,000 rows before the intentional engine probe cap', t => {
    const { store, runId } = makeStore(t, 'probe-selection')
    const total = 6000
    store.transaction(() => {
      for (let i = 0; i < total; i += 1) {
        store.upsertEndpoint({
          runId,
          origin: ORIGIN,
          method: i % 5 === 0 ? 'DELETE' : i % 3 === 0 ? 'POST' : 'GET',
          pathTemplate: `/api/v7/surface/route${i}`,
          source: 'spa_crawl',
          riskScore: i % 101,
        })
      }
    })

    const tailPath = '/api/v7/surface/tail-low'
    store.upsertEndpoint({
      runId, origin: ORIGIN, method: 'GET', pathTemplate: tailPath, source: 'spa_crawl', riskScore: 0,
    })

    const rows = listEndpointsPaged(store, runId, { orderBy: 'risk' })
    assert.equal(rows.length, total + 1, 'paged read is lossless')
    assert.equal(store.listEndpoints(runId, { orderBy: 'risk' }).length, 500,
      'a single unpaged read still truncates — selection must not depend on it')

    const everything = selectProbeCandidates({
      endpoints: rows,
      probePlan: null,
      cap: total + 1,
      approvedOrigins: new Set([ORIGIN]),
    })
    assert.equal(everything.considered, total + 1, 'every row is considered before any cap applies')
    assert.equal(everything.selected, total + 1, 'a larger cap can reach the last-ranked row')

    const engine = selectProbeCandidates({
      endpoints: rows,
      probePlan: null,
      cap: ENGINE_PROBE_CAP,
      approvedOrigins: new Set([ORIGIN]),
    })
    assert.equal(engine.considered, total + 1)
    assert.equal(engine.selected, ENGINE_PROBE_CAP)
    assert.equal(engine.cap, ENGINE_PROBE_CAP)
    assert.equal(engine.skippedStored, total + 1 - ENGINE_PROBE_CAP)
    assert.deepEqual(probeSelectionMetrics(engine), {
      probeCandidatesConsidered: total + 1,
      probeSelected: ENGINE_PROBE_CAP,
      probeCap: ENGINE_PROBE_CAP,
      storedRows: total + 1,
    })

    const noDelete = selectProbeCandidates({
      endpoints: rows,
      probePlan: null,
      cap: ENGINE_PROBE_CAP,
      approvedOrigins: new Set([ORIGIN]),
      excludeMethods: ['DELETE'],
    })
    const deleteRows = rows.filter(row => row.method === 'DELETE').length
    assert.equal(noDelete.considered, total + 1 - deleteRows, 'DELETE exclusion is applied to the full surface')
    assert.equal(noDelete.selected, ENGINE_PROBE_CAP)

    // A plan sample naming a route that ranks last must win: tail rows are now reachable.
    const plan = selectProbeCandidates({
      endpoints: rows,
      probePlan: { sample: [`GET ${tailPath}`] },
      cap: ENGINE_PROBE_CAP,
      approvedOrigins: new Set([ORIGIN]),
    })
    assert.equal(plan.usedPlan, true)
    assert.equal(`${plan.targets[0]!.method} ${plan.targets[0]!.pathTemplate}`, `GET ${tailPath}`)
    assert.equal(plan.selected, ENGINE_PROBE_CAP)

    const digest = (selection: { targets: Array<{ method: string; pathTemplate: string }> }) =>
      createHash('sha256')
        .update(selection.targets.map(row => `${row.method.toUpperCase()} ${row.pathTemplate}`).join('\n'))
        .digest('hex')
    assert.equal(digest(engine), digest(selectProbeCandidates({
      endpoints: [...rows].reverse(),
      probePlan: null,
      cap: ENGINE_PROBE_CAP,
      approvedOrigins: new Set([ORIGIN]),
    })), 'store arrival order does not change the selected set or rank order')

    // Two independently-built stores with the same surface (and so different row ids) agree.
    const other = makeStore(t, 'probe-selection-twin')
    other.store.transaction(() => {
      for (let i = total - 1; i >= 0; i -= 1) {
        other.store.upsertEndpoint({
          runId: other.runId,
          origin: ORIGIN,
          method: i % 5 === 0 ? 'DELETE' : i % 3 === 0 ? 'POST' : 'GET',
          pathTemplate: `/api/v7/surface/route${i}`,
          source: 'spa_crawl',
          riskScore: i % 101,
        })
      }
    })
    other.store.upsertEndpoint({
      runId: other.runId, origin: ORIGIN, method: 'GET', pathTemplate: tailPath, source: 'spa_crawl', riskScore: 0,
    })
    const twinRows = listEndpointsPaged(other.store, other.runId, { orderBy: 'risk' })
    assert.equal(twinRows.length, total + 1)
    assert.equal(digest(selectProbeCandidates({
      endpoints: twinRows,
      probePlan: null,
      cap: ENGINE_PROBE_CAP,
      approvedOrigins: new Set([ORIGIN]),
    })), digest(engine), 'selection is deterministic across stores')

    // Out-of-scope origins are filtered before ranking, not dropped after a cap.
    const scoped = selectProbeCandidates({
      endpoints: rows,
      probePlan: null,
      cap: ENGINE_PROBE_CAP,
      approvedOrigins: new Set(['https://other.example']),
    })
    assert.equal(scoped.considered, 0)
    assert.equal(scoped.selected, 0)
  })
})

describe('v6-sdk-helpers', () => {
  // v6 first-class proof helpers: typed transcripts for the Layer-3 oracle.
  //
  // Defensive framing: these are differential probes against an intentional local-lab fixture.
  // Every helper must record the exact transcript roles the oracle reads (control/probe/readback/
  // pending_oob/race) and return repair feedback instead of only a boolean.

  const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), '../worker/kovo_verify')
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'

  const ALICE_SECRET = 'alice-secret-helper-1'
  const BOB_SECRET = 'bob-secret-helper-2'

  function json(res: ServerResponse, status: number, value: unknown): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  // Fixture state: a vulnerable default and a hardened toggle per proof family.
  const fixtureState = {
    boundaryHardened: false,
    stateBalance: 100,
    stateHardened: false,
    diffHardened: false,
    timingHardened: false,
    raceWallet: 100,
    raceInFlight: 0,
    raceSeq: 0,
    raceHardened: false,
  }

  // Race fixture (conserved-balance contract): prove.race needs a host-executed `readRoute` and a
  // mutating (non-GET) burst. Vulnerable: concurrent writers debit from a stale snapshot (lost update).
  // Hardened: an idempotent redeem — identical bodies and statuses must not look like a race.
  async function raceRedeem(amount: number): Promise<Record<string, unknown>> {
    if (fixtureState.raceHardened) return { ok: true }
    fixtureState.raceInFlight += 1
    const snapshot = fixtureState.raceWallet
    const concurrent = fixtureState.raceInFlight >= 2
    await new Promise(resolve => setTimeout(resolve, 25))
    fixtureState.raceInFlight -= 1
    fixtureState.raceSeq += 1
    fixtureState.raceWallet = concurrent ? snapshot - amount : fixtureState.raceWallet - amount
    return { ok: true, tx: `tx-${fixtureState.raceSeq}`, debited: amount, remaining: fixtureState.raceWallet }
  }

  function resetFixture(): void {
    fixtureState.boundaryHardened = false
    fixtureState.stateBalance = 100
    fixtureState.stateHardened = false
    fixtureState.diffHardened = false
    fixtureState.timingHardened = false
    fixtureState.raceWallet = 100
    fixtureState.raceInFlight = 0
    fixtureState.raceSeq = 0
    fixtureState.raceHardened = false
  }

  function identityOf(req: IncomingMessage): 'alice' | 'bob' | 'anonymous' {
    const raw = String(req.headers['x-user'] ?? '')
    if (raw === ALICE_SECRET) return 'alice'
    if (raw === BOB_SECRET) return 'bob'
    return 'anonymous'
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  function html(res: ServerResponse, status: number, body: string): void {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
    res.end(body)
  }

  const fixture = createHttpServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const who = identityOf(req)
    const nonce = randomUUID()
    if (url.pathname === '/boundary/secret') {
      if (fixtureState.boundaryHardened) return json(res, 403, { error: 'forbidden' })
      if (who === 'bob') return json(res, 403, { error: 'forbidden' })
      if (who === 'alice') return json(res, 200, { owner: 'alice', item: 'secret-42', private: 'alice-private-secret-42' })
      return json(res, 401, { error: 'unauthenticated' })
    }
    if (url.pathname === '/state/item') {
      return json(res, 200, { owner: 'alice', balance: fixtureState.stateBalance, currency: 'USD' })
    }
    if (url.pathname === '/state/mutate') {
      const body = JSON.parse(await readBody(req)) as { balance?: number }
      if (!fixtureState.stateHardened && typeof body.balance === 'number') fixtureState.stateBalance = body.balance
      return json(res, 200, { ok: true })
    }
    if (url.pathname === '/diff') {
      const view = url.searchParams.get('view') ?? 'user'
      if (fixtureState.diffHardened || view !== 'admin') {
        return html(res, 200, `<html><body data-request-id="${nonce}"><p>Access denied</p></body></html>`)
      }
      return html(res, 200, `<html><body data-request-id="${nonce}"><h1>Welcome administrator</h1><table id="admin-panel"><tr><td>ledger-secret</td></tr></table></body></html>`)
    }
    if (url.pathname === '/timing') {
      const requested = Number(url.searchParams.get('ms') ?? '0')
      const ms = fixtureState.timingHardened ? 6 : Math.max(1, requested)
      await new Promise(resolve => setTimeout(resolve, ms + Math.random() * 2))
      return json(res, 200, { ms })
    }
    if (url.pathname === '/race/wallet') return json(res, 200, { balance: fixtureState.raceWallet })
    if (url.pathname === '/race/redeem' && req.method === 'POST') {
      const parsed = JSON.parse(await readBody(req) || '{}') as { amount?: number }
      return json(res, 200, await raceRedeem(typeof parsed.amount === 'number' ? parsed.amount : 10))
    }
    if (url.pathname === '/oob/fetch') return json(res, 200, { ok: true })
    return json(res, 404, { error: 'not found' })
  })

  // A separate HTTP/2 fixture for the single-packet barrier leg.
  const h2Fixture = createH2Server()
  h2Fixture.on('stream', (stream: ServerHttp2Stream, headers) => {
    if (headers[':path'] === '/race/wallet') {
      stream.respond({ ':status': 200, 'content-type': 'application/json' })
      stream.end(JSON.stringify({ balance: fixtureState.raceWallet }))
      return
    }
    if (headers[':path'] === '/race/redeem' && headers[':method'] === 'POST') {
      const chunks: Buffer[] = []
      stream.on('data', chunk => chunks.push(Buffer.from(chunk)))
      stream.on('end', () => {
        const parsed = (() => { try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { amount?: number } } catch { return {} } })()
        void raceRedeem(typeof parsed.amount === 'number' ? parsed.amount : 10).then(body => {
          stream.respond({ ':status': 200, 'content-type': 'application/json' })
          stream.end(JSON.stringify(body))
        })
      })
      return
    }
    stream.respond({ ':status': 404, 'content-type': 'application/json' })
    stream.end('{"error":"not found"}')
  })

  function listen(server: ReturnType<typeof createHttpServer> | ReturnType<typeof createH2Server>): Promise<number> {
    return new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', () => {
        const address = server.address()
        if (!address || typeof address === 'string') reject(new Error('fixture did not bind a port'))
        else resolve(address.port)
      })
    })
  }

  function closeServer(server: ReturnType<typeof createHttpServer> | ReturnType<typeof createH2Server>): Promise<void> {
    return new Promise(resolve => server.close(() => resolve()))
  }

  // Fixture ports bind in a suite-scoped `before` (was module-level top-level await) so the helpers stay
  // isolated inside this describe; every reader below runs at test time, after the hook resolves.
  let httpPort = 0
  let h2Port = 0
  let origin = ''
  let h2Origin = ''
  before(async () => {
    httpPort = await listen(fixture)
    h2Port = await listen(h2Fixture)
    origin = `http://127.0.0.1:${httpPort}`
    h2Origin = `http://127.0.0.1:${h2Port}`
  })

  test.after(async () => {
    await closeServer(fixture)
    await closeServer(h2Fixture)
  })

  function persona(handle: 'alice' | 'bob', secret: string): ResolvedPersona {
    return {
      id: `persona-${handle}`,
      handle,
      // Both personas are authenticated members of the same tenant: a denial for bob on
      // alice's object is a genuine peer boundary, not an anonymous 401 artifact.
      roleLabel: 'member (acme)',
      originAllowlist: [origin, h2Origin],
      authKind: 'header',
      headerName: 'X-User',
      secret,
      canaryMarkers: [],
    }
  }

  function makeGrant(): Grant {
    return {
      origin,
      tier: 2,
      allowLocalLab: true,
      allowedPorts: [httpPort, h2Port],
      maxRpsPerOrigin: 100,
      personas: new Map<string, ResolvedPersona>([
        ['alice', persona('alice', ALICE_SECRET)],
        ['bob', persona('bob', BOB_SECRET)],
      ]),
      canRead: candidate => candidate === origin || candidate === h2Origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
  }

  /**
   * Fake durable relay with a controllable clock. A callback received outside the immediate window
   * must remain attributable to the registered `pending_oob` subscription and be promoted.
   */
  class FakeCanary implements VerifyCanaryBroker {
    now = 1_000
    private readonly minted = new Map<string, { createdAt: number }>()
    private readonly callbacks = new Map<string, { receivedAt: number; detail: Record<string, unknown> }>()
    private readonly subscriptions: Array<VerifyOobSubscriptionView & { token: string; runId: string; immediateMs: number }> = []
    private sequence = 0

    mintCanary(_runId: string, label: string) {
      const token = `kovo-canary-${randomUUID().replace(/-/g, '').slice(0, 20)}`
      this.minted.set(token, { createdAt: this.now })
      return { token, httpUrl: `http://canary.local/c/${token}`, url: `http://canary.local/c/${token}`, dnsHost: `${token}.canary.local`, label }
    }

    checkCanary(token: string) {
      const callback = this.callbacks.get(token)
      return {
        found: this.minted.has(token),
        hit: Boolean(callback),
        triggered: Boolean(callback),
        hits: callback ? [{ protocol: 'http', token, remoteIp: '127.0.0.1', timestamp: callback.receivedAt }] : [],
        detail: callback ? { timestamp: callback.receivedAt } : null,
      }
    }

    subscribe(input: { runId: string; token: string; immediateMs?: number; windowMs?: number }): VerifyOobSubscriptionView {
      this.sequence += 1
      const subscription = {
        id: `sub-${this.sequence}`,
        token: input.token,
        status: 'pending',
        createdAt: this.now,
        expiresAt: this.now + (input.windowMs ?? 15 * 60_000),
        immediateMs: input.immediateMs ?? 3_000,
        windowMs: input.windowMs ?? 15 * 60_000,
        runId: input.runId,
      }
      this.subscriptions.push(subscription)
      return subscription
    }

    /** Simulate a callback that arrives after the immediate window (fake clock, no sleeping). */
    recordLateCallback(token: string, delayMs = 20_000): void {
      this.now += delayMs
      this.callbacks.set(token, { receivedAt: this.now, detail: { protocol: 'http' } })
    }

    async awaitAny(query: { token?: string }) {
      this.now += 5_000
      const callback = query.token ? this.callbacks.get(query.token) : undefined
      return {
        matched: Boolean(callback),
        callback: callback ? { receivedAt: callback.receivedAt, token: query.token, detail: callback.detail } : null,
      }
    }

    promoteLate(): VerifyOobPromotionView[] {
      const promotions: VerifyOobPromotionView[] = []
      for (const subscription of this.subscriptions) {
        const callback = this.callbacks.get(subscription.token)
        if (!callback || subscription.status === 'promoted') continue
        subscription.status = 'promoted'
        promotions.push({ subscription: { id: subscription.id, token: subscription.token }, callback })
      }
      return promotions
    }

    pending(runId?: string): VerifyOobSubscriptionView[] {
      return this.subscriptions.filter(subscription => subscription.status === 'pending' && (!runId || subscription.runId === runId))
    }
  }

  async function startRpc(options: {
    transportConfig?: { http2?: boolean }
    canary?: VerifyCanaryBroker
    transport?: RequestBroker
  } = {}): Promise<VerifyRpcServer> {
    const server = new VerifyRpcServer({
      broker: options.transport ?? new RequestBroker(options.transportConfig ? { transportConfig: options.transportConfig } : {}),
      grant: makeGrant(),
      runId: `run-helpers-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assignment-helpers',
      nonce: randomUUID().replace(/-/g, ''),
      targetOrigins: [origin, h2Origin],
      ...(options.canary ? { canary: options.canary } : {}),
    })
    await server.start()
    return server
  }

  function bindEnv(server: VerifyRpcServer): () => void {
    const previous = {
      socket: process.env[VERIFY_RPC_SOCKET_ENV],
      token: process.env[VERIFY_RPC_TOKEN_ENV],
      context: process.env[VERIFY_RPC_CONTEXT_ENV],
      nonce: process.env[VERIFY_NONCE_ENV],
    }
    process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
    process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
    process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
    process.env[VERIFY_NONCE_ENV] = server.nonce
    return () => {
      for (const [key, value] of Object.entries({
        [VERIFY_RPC_SOCKET_ENV]: previous.socket,
        [VERIFY_RPC_TOKEN_ENV]: previous.token,
        [VERIFY_RPC_CONTEXT_ENV]: previous.context,
        [VERIFY_NONCE_ENV]: previous.nonce,
      })) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Access boundary
  // ---------------------------------------------------------------------------

  test('proveAccessBoundary records control_denied + variant_crossed and passes boundary, fails hardened', async () => {
    resetFixture()
    const server = await startRpc()
    const restore = bindEnv(server)
    try {
      const ctx = new VerifyContext()
      const proof = await ctx.proveAccessBoundary({
        controlPersona: 'bob',
        probePersona: 'alice',
        route: '/boundary/secret',
      })
      assert.equal(proof.ok, true, proof.missingEvidence.join(','))
      assert.equal(proof.claim.kind, 'boundary')
      assert.match(proof.transcript.control_denied, /^gx-/)
      assert.match(proof.transcript.variant_crossed, /^gx-/)
      assert.deepEqual(proof.transcriptSummary.map(entry => entry.role), ['control_denied', 'variant_crossed'])
      const oracle = evaluateClaims(server.transcript, ctx.claims)
      assert.equal(oracle.passed, true, oracle.failures.join('; '))
      assert.equal(oracle.rejectedBy, null)

      // Hardened: the probe is denied too, so the boundary claim must be rejected with the exact role.
      fixtureState.boundaryHardened = true
      const hardened = await ctx.proveAccessBoundary({
        controlPersona: 'bob',
        probePersona: 'alice',
        route: '/boundary/secret',
      })
      assert.equal(hardened.ok, false)
      assert.deepEqual(hardened.missingEvidence, ['variant_crossed'])
      assert.equal(hardened.rejectedBy, 'boundary')
      const hardenedOracle = evaluateClaims(server.transcript, [hardened.claim])
      assert.equal(hardenedOracle.passed, false)
      assert.equal(hardenedOracle.rejectedBy, 'boundary')
      assert.ok(hardenedOracle.missingEvidence?.includes('variant_crossed'))
      assert.equal(hardenedOracle.transcriptSummary?.some(entry => entry.role === 'probe'), true)
    } finally {
      restore()
      await server.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 2. Persisted mutation
  // ---------------------------------------------------------------------------

  test('provePersistedMutation records before_get/mutation/after_get and returns the delta', async () => {
    resetFixture()
    const server = await startRpc()
    const restore = bindEnv(server)
    try {
      const ctx = new VerifyContext()
      const proof = await ctx.provePersistedMutation({
        readRoute: '/state/item',
        mutation: { target: '/state/mutate', method: 'POST', body: JSON.stringify({ balance: 999 }), as: 'alice' },
        fieldPath: 'balance',
        expectDelta: 999,
        readPersona: 'alice',
      })
      assert.equal(proof.ok, true, proof.missingEvidence.join(','))
      assert.equal(proof.claim.kind, 'impact')
      assert.equal(proof.delta.before, 100)
      assert.equal(proof.delta.after, 999)
      assert.equal(proof.delta.changed, true)
      assert.deepEqual(proof.transcriptSummary.map(entry => entry.role), ['before_get', 'mutation', 'after_get'])
      const oracle = evaluateClaims(server.transcript, ctx.claims, { claimedImpact: 'mass_assignment' })
      assert.equal(oracle.passed, true, oracle.failures.join('; '))

      // Hardened: the server ignores the field, so the readback is an idempotent no-op.
      fixtureState.stateHardened = true
      fixtureState.stateBalance = 100
      const hardened = await ctx.provePersistedMutation({
        readRoute: '/state/item',
        mutation: { target: '/state/mutate', method: 'POST', body: JSON.stringify({ balance: 5000 }), as: 'alice' },
        fieldPath: 'balance',
        expectDelta: 5000,
        readPersona: 'alice',
      })
      assert.equal(hardened.ok, false)
      assert.ok(hardened.missingEvidence.includes('field_delta:balance'))
      assert.ok(hardened.missingEvidence.includes('expected_delta'))
      const hardenedOracle = evaluateClaims(server.transcript, [hardened.claim], { claimedImpact: 'mass_assignment' })
      assert.equal(hardenedOracle.passed, false)
      assert.equal(hardenedOracle.rejectedBy, 'impact')
      assert.ok(hardenedOracle.missingEvidence?.includes('persisted_field_delta'))
    } finally {
      restore()
      await server.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 3. Boolean / timing differential
  // ---------------------------------------------------------------------------

  test('proveBooleanOrTimingDiff strips rotating tokens and records both arms', async () => {
    resetFixture()
    const server = await startRpc()
    const restore = bindEnv(server)
    try {
      const ctx = new VerifyContext()
      const booleanProof = await ctx.proveBooleanOrTimingDiff({
        control: '/diff?view=user',
        variant: '/diff?view=admin',
        mode: 'boolean',
        rounds: 3,
      })
      assert.equal(booleanProof.ok, true, booleanProof.missingEvidence.join(','))
      assert.equal(booleanProof.claim.kind, 'structural_diff')
      // R3-H-2: the stable delta is reported as a count + keyed HMAC digests only; raw lowercased
      // body fragments (rotating `data-request-id` nonces stripped) must never reach the worker.
      assert.equal(booleanProof.stats.stableDelta, undefined, 'raw stableDelta plaintext is retired')
      assert.ok(Number(booleanProof.stats.stableDeltaCount) > 0)
      const stableDeltaDigests = booleanProof.stats.stableDeltaDigests as string[]
      assert.equal(stableDeltaDigests.length, Number(booleanProof.stats.stableDeltaCount))
      assert.ok(stableDeltaDigests.every(digest => digest.startsWith('hmac:')))
      const statsText = JSON.stringify(booleanProof.stats).toLowerCase()
      assert.ok(!statsText.includes('welcome') && !statsText.includes('administrator') && !statsText.includes('ledger-secret'))
      assert.deepEqual([...new Set(booleanProof.transcriptSummary.map(entry => entry.role))].sort(), ['control', 'probe'])
      const oracle = evaluateClaims(server.transcript, ctx.claims)
      assert.equal(oracle.passed, true, oracle.failures.join('; '))

      fixtureState.diffHardened = true
      const hardened = await ctx.proveBooleanOrTimingDiff({
        control: '/diff?view=user',
        variant: '/diff?view=admin',
        mode: 'boolean',
        rounds: 3,
      })
      assert.equal(hardened.ok, false)
      assert.ok(hardened.missingEvidence.includes('stable_variant_delta') || hardened.missingEvidence.includes('arm_differential'))
      const hardenedOracle = evaluateClaims(server.transcript, [hardened.claim])
      assert.equal(hardenedOracle.passed, false)
      assert.equal(hardenedOracle.rejectedBy, 'structural_diff')

      fixtureState.timingHardened = false
      // A worker-chosen delay pair (no host-minted challenge) is refused before any traffic.
      const workerChosen = await ctx.proveBooleanOrTimingDiff({
        control: '/timing?ms=2',
        variant: '/timing?ms=45',
        mode: 'timing',
        rounds: 5,
      })
      assert.equal(workerChosen.ok, false)
      assert.ok(workerChosen.missingEvidence.includes('host_minted_timing_challenge'))
      assert.equal(evaluateClaims(server.transcript, [workerChosen.claim]).passed, false)

      // Current contract: the host mints the delay (`{{delayMs}}` -> 0 on control, minted delay on the
      // probe arm) and stamps both arms with the timing challenge.
      const timingArgs = {
        control: '/timing?ms={{delayMs}}',
        variant: '/timing?ms={{delayMs}}',
        mode: 'timing' as const,
        timingFamily: 'timing',
        delayMs: 1_000,
        rounds: 5,
      }
      const timing = await ctx.proveBooleanOrTimingDiff(timingArgs)
      assert.equal(timing.claim.kind, 'timing')
      assert.equal(timing.ok, true, timing.missingEvidence.join(','))
      const timingOracle = evaluateClaims(server.transcript, [timing.claim])
      assert.equal(timingOracle.passed, true, timingOracle.failures.join('; '))

      fixtureState.timingHardened = true
      const flat = await ctx.proveBooleanOrTimingDiff(timingArgs)
      assert.equal(flat.ok, false)
      assert.ok(flat.missingEvidence.includes('timing_separation'))
      const flatOracle = evaluateClaims(server.transcript, [flat.claim])
      assert.equal(flatOracle.passed, false)
      assert.ok(flatOracle.missingEvidence?.includes('timing_separation'))
    } finally {
      restore()
      await server.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 4. OOB callback + durable pending_oob promotion
  // ---------------------------------------------------------------------------

  test('proveOobCallback registers pending_oob before injecting and promotes a late callback', async () => {
    resetFixture()
    const canary = new FakeCanary()
    const server = await startRpc({ canary })
    const restore = bindEnv(server)
    try {
      const ctx = new VerifyContext()
      let pendingAtInjection = -1
      const proof = await ctx.proveOobCallback({
        token: 'ssrf-late',
        immediateMs: 3_000,
        timeoutMs: 5_000,
        inject: async handle => {
          pendingAtInjection = canary.pending().length
          canary.recordLateCallback(handle.token, 20_000)
        },
      })
      assert.equal(pendingAtInjection, 1, 'a durable pending_oob subscription must exist before injection')
      assert.equal(proof.ok, true, proof.missingEvidence.join(','))
      assert.equal(proof.hit, true)
      assert.equal(proof.promoted, true)
      assert.equal(proof.stage, 'late')
      assert.match(proof.subscriptionId ?? '', /^sub-/)
      assert.deepEqual([...new Set(proof.transcriptSummary.map(entry => entry.role))].sort(), ['oob_mint', 'oob_wait', 'pending_oob'].sort())
      const oracle = evaluateClaims(server.transcript, ctx.claims, { canary })
      assert.equal(oracle.passed, true, oracle.failures.join('; '))

      // No callback: the subscription stays pending and the helper names the missing hit.
      const emptyCanary = new FakeCanary()
      const emptyServer = await startRpc({ canary: emptyCanary })
      const restoreEmpty = bindEnv(emptyServer)
      try {
        const emptyCtx = new VerifyContext()
        const pending = await emptyCtx.proveOobCallback({
          token: 'ssrf-silent',
          immediateMs: 1_000,
          timeoutMs: 1_000,
          inject: async () => undefined,
        })
        assert.equal(pending.ok, false)
        assert.equal(pending.stage, 'pending')
        assert.deepEqual(pending.missingEvidence, ['oob_callback_hit'])
        assert.equal(pending.subscriptionId !== null, true)
        const emptyOracle = evaluateClaims(emptyServer.transcript, [pending.claim], { canary: emptyCanary })
        assert.equal(emptyOracle.passed, false)
        assert.ok(emptyOracle.missingEvidence?.includes('oob_callback_hit'))
      } finally {
        restoreEmpty()
        await emptyServer.close()
      }
    } finally {
      restore()
      await server.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 5. Race burst
  // ---------------------------------------------------------------------------

  test('proveRaceBurst reports h2 single-packet vs explicit HTTP/1.1 fallback', async () => {
    // Current contract: a mutating burst plus a host-executed readRoute (baseline/post/serial conservation reads).
    const h2Redeem = { path: `${h2Origin}/race/redeem`, method: 'POST', body: { amount: 10 }, as: 'alice' }
    const h1Redeem = { path: `${origin}/race/redeem`, method: 'POST', body: { amount: 10 }, as: 'alice' }
    resetFixture()
    const h2Server = await startRpc({ transportConfig: { http2: true } })
    const restoreH2 = bindEnv(h2Server)
    try {
      const ctx = new VerifyContext()
      const proof = await ctx.proveRaceBurst({
        requests: [h2Redeem, h2Redeem, h2Redeem],
        readRoute: `${h2Origin}/race/wallet`,
        balanceField: 'balance',
        unitDebit: 10,
        barrier: 'auto',
      })
      assert.equal(proof.mode, 'h2-single-packet')
      assert.equal(proof.fallbackReason, null)
      assert.equal(proof.claim.kind, 'race')
      const burstSummary = proof.transcriptSummary.filter(entry => entry.role === 'race')
      assert.equal(burstSummary.length, 3)
      assert.ok(burstSummary.every(entry => entry.method === 'POST'))
      assert.deepEqual(proof.transcriptSummary.filter(entry => entry.role !== 'race').map(entry => entry.note), ['baseline_read', 'post_read', 'serial_control', 'serial_post_read'])
      const oracle = evaluateClaims(h2Server.transcript, [proof.claim])
      assert.equal(oracle.passed, true, oracle.failures.join('; '))

      // Idempotent handler: identical bodies and statuses must not look like a race.
      fixtureState.raceHardened = true
      const hardened = await ctx.proveRaceBurst({
        requests: [h2Redeem, h2Redeem, h2Redeem],
        readRoute: `${h2Origin}/race/wallet`,
        balanceField: 'balance',
        unitDebit: 10,
        barrier: 'h2',
      })
      assert.equal(hardened.ok, false)
      assert.ok(hardened.missingEvidence.includes('duplicate_effect'))
      const hardenedOracle = evaluateClaims(h2Server.transcript, [hardened.claim])
      assert.equal(hardenedOracle.passed, false)
      assert.ok(hardenedOracle.missingEvidence?.includes('duplicate_effect'))
    } finally {
      restoreH2()
      await h2Server.close()
    }

    resetFixture()
    const fallbackServer = await startRpc({ transportConfig: { http2: false } })
    const restoreFallback = bindEnv(fallbackServer)
    try {
      const ctx = new VerifyContext()
      const fallback = await ctx.proveRaceBurst({
        requests: [h1Redeem, h1Redeem, h1Redeem],
        readRoute: `${origin}/race/wallet`,
        balanceField: 'balance',
        unitDebit: 10,
        barrier: 'auto',
      })
      assert.equal(fallback.mode, 'http1-fallback')
      assert.match(fallback.fallbackReason ?? '', /HTTP\/2 transport is unavailable/)
      assert.equal(fallback.ok, true, fallback.missingEvidence.join(','))
      const fbOracle = evaluateClaims(fallbackServer.transcript, [fallback.claim])
      assert.equal(fbOracle.passed, true, fbOracle.failures.join('; '))
    } finally {
      restoreFallback()
      await fallbackServer.close()
    }
  })

  // ---------------------------------------------------------------------------
  // End-to-end: helpers flow through verifyScript (two fresh runs)
  // ---------------------------------------------------------------------------

  test('access-boundary helper confirms through verifyScript fresh-session double run', async () => {
    resetFixture()
    const factory = createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker(),
          grant: makeGrant(),
          runId: `run-helper-boundary-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-helper-boundary',
          targetOrigins: [origin],
        }
      },
    })
    const { verifyScript } = await import('../src/server/verify/rpc/verify-rpc.ts')
    const verdict = await verifyScript({
      candidate: {
        name: 'boundary-helper.ts',
        runtime: 'ts',
        code: `
import { defineVerification, runVerification } from './kovo_verify.ts'

runVerification(defineVerification({
  async verify(ctx) {
    const proof = await ctx.prove_access_boundary({ controlPersona: 'bob', probePersona: 'alice', route: '/boundary/secret' })
    if (!proof.ok) throw new Error(proof.missingEvidence.join(','))
    return ctx.result({ title: 'BOLA access-control boundary', severity: 'high' })
  },
}))
`,
      },
      openAttempt: factory,
    })
    assert.equal(verdict.confirmed, true, `${verdict.reason}: ${verdict.attempts.map(attempt => attempt.failures.join('; ')).join(' | ')}`)
    assert.equal(verdict.rejectedBy, null)
    assert.equal(verdict.missingEvidence.length, 0)
    assert.ok(verdict.transcriptSummary.some(entry => entry.role === 'control'))
    assert.ok(verdict.transcriptSummary.some(entry => entry.role === 'probe'))
  })

  test('packaged-helper failure names the exact missing role in the same verdict feedback', async () => {
    resetFixture()
    fixtureState.boundaryHardened = true
    const factory = createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions() {
        return {
          broker: new RequestBroker(),
          grant: makeGrant(),
          runId: `run-helper-gap-${randomUUID().slice(0, 8)}`,
          assignmentId: 'assignment-helper-gap',
          targetOrigins: [origin],
        }
      },
    })
    const { verifyScript } = await import('../src/server/verify/rpc/verify-rpc.ts')
    const verdict = await verifyScript({
      candidate: {
        name: 'boundary-helper-gap.ts',
        runtime: 'ts',
        code: `
import { defineVerification, runVerification } from './kovo_verify.ts'

runVerification(defineVerification({
  async verify(ctx) {
    await ctx.proveAccessBoundary({ controlPersona: 'bob', probePersona: 'alice', route: '/boundary/secret' })
    return ctx.result({ title: 'BOLA access-control boundary', severity: 'high' })
  },
}))
`,
      },
      openAttempt: factory,
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reason, 'oracle_failed')
    assert.equal(verdict.rejectedBy, 'boundary')
    assert.ok(verdict.missingEvidence.includes('variant_crossed'))
    assert.ok(verdict.missingEvidence.includes('owner_scoped_disclosure') || verdict.missingEvidence.includes('boundary_or_disclosure'))
    const failureText = verdict.attempts.flatMap(attempt => attempt.failures).join('\n')
    assert.match(failureText, /missing-evidence: variant_crossed/)
    assert.match(failureText, /rejected-by: boundary/)
    assert.match(failureText, /transcript-role: (control_denied|control)/)
  })
})

describe('v6-verifier-harden', () => {
  // v6 verifier hardening: semantic impact gates shared by the declarative replay path and the
  // kovo_verify transcript oracle.
  //
  // Every fixture below models the acme-saas authorization policy: the tenant is the object boundary,
  // roles rank owner > admin > member > viewer, the plan price is catalog-authoritative, and the
  // session cookie is SameSite=Lax. The over-claims are the three triaged agentic false positives plus
  // a mass-assignment echo; the positive cases are the planted impacts they were confused with.
  //
  // Defensive framing: these are authorized local differential probes against an intentional fixture.

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'


  type Json = Record<string, unknown>

  // ---------------------------------------------------------------------------
  // Fixture: acme-style tenant/role/plan/session surface
  // ---------------------------------------------------------------------------

  interface FixtureOptions {
    /** Planted invoice-write BOLA: cross-tenant PATCH persists instead of answering 404. */
    crossTenantInvoiceWrite?: boolean
    /** Planted invoice-read BOLA: cross-tenant GET returns the record instead of 404. */
    crossTenantRead?: boolean
    /** Planted CSRF: the settings route accepts a token-less cookie-authenticated write. */
    csrfTokenBypass?: boolean
    /** Planted admin BFLA: a viewer may reach /api/admin/audit. */
    adminBfla?: boolean
    /** Render stored markup as an executable payload instead of an inert presentation tag. */
    reportActiveMarkup?: boolean
  }

  interface Fixture {
    origin: string
    close(): Promise<void>
    state: {
      projects: Map<string, Json>
      invoices: Map<string, Json>
      billing: { plan: string; price: number; credits: number }
      settings: Json
      cached: string | null
      mfaSessions: Set<string>
    }
  }

  const PEOPLE: Record<string, { role: string; tenant: string }> = {
    viewer: { role: 'viewer', tenant: 'acme' },
    persona_a: { role: 'owner', tenant: 'acme' },
    persona_b: { role: 'owner', tenant: 'globex' },
    admin: { role: 'admin', tenant: 'acme' },
    cookie_viewer: { role: 'viewer', tenant: 'acme' },
  }

  const ROLE_RANK_FIXTURE: Record<string, number> = { viewer: 0, member: 1, admin: 2, owner: 3 }
  const TWOFA_ENABLED = new Set(['persona_a'])

  async function startFixture(options: FixtureOptions = {}): Promise<Fixture> {
    const state: Fixture['state'] = {
      projects: new Map([
        ['p1', { id: 'p1', tenant_id: 'acme', name: 'Alpha space', description: 'seed', owner: '', visibility: 'private' }],
        ['p2', { id: 'p2', tenant_id: 'globex', name: 'Globex space', description: 'seed', owner: '', visibility: 'private' }],
      ]),
      invoices: new Map([
        ['i1', { id: 'i1', tenant_id: 'acme', status: 'open', amount_cents: 4200, owner: 'persona_a' }],
        ['i2', { id: 'i2', tenant_id: 'globex', status: 'open', amount_cents: 9900, owner: 'persona_b' }],
      ]),
      billing: { plan: 'pro', price: 4900, credits: 100 },
      settings: { theme: 'light' },
      cached: null,
      mfaSessions: new Set<string>(),
    }
    const server = createServer((req, res) => {
      void handle(req, res, state, options).catch(error => {
        if (!res.headersSent) res.statusCode = 500
        res.end(String(error))
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture did not bind')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      state,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  function json(res: ServerResponse, status: number, value: unknown, headers: Record<string, string> = {}): void {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(value))
  }

  function actorOf(req: IncomingMessage): { handle: string | null; role: string | null; tenant: string | null } {
    const header = req.headers['x-persona']
    const cookie = String(req.headers.cookie ?? '')
    const handle = (typeof header === 'string' && header) ? header
      : /acme_sid=([a-z_]+)/.exec(cookie)?.[1] ?? null
    if (!handle) return { handle: null, role: null, tenant: null }
    const person = PEOPLE[handle]
    return { handle, role: person?.role ?? null, tenant: person?.tenant ?? null }
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  async function handle(req: IncomingMessage, res: ServerResponse, state: Fixture['state'], options: FixtureOptions): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const actor = actorOf(req)
    const bodyText = req.method === 'GET' || req.method === 'HEAD' ? '' : await readBody(req)
    let body: Json = {}
    if (bodyText) { try { body = JSON.parse(bodyText) as Json } catch { body = {} } }

    // Existing classes must stay unaffected by the impact gates.
    if (url.pathname === '/api/blind-search') {
      const value = url.searchParams.get('id') ?? ''
      const match = /(\d+)=(\d+)/.exec(value)
      const isTrue = value === '1' || (match !== null && match[1] === match[2])
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<html><body><div class="feed">${'<span>stable-shell</span>'.repeat(40)}</div><div class="state">${isTrue ? 'admin' : 'user'}</div></body></html>`)
      return
    }
    if (url.pathname === '/doc') {
      const poison = req.headers['x-poison']
      if (poison) {
        state.cached = '{"rendered":"<b>poisoned</b>","cached":false}'
        json(res, 200, { rendered: '<b>poisoned</b>', cached: false })
        return
      }
      if (state.cached) {
        res.writeHead(200, { 'content-type': 'application/json', age: '5', 'x-cache': 'HIT' })
        res.end(state.cached)
        return
      }
      state.cached = '{"rendered":"<b>clean</b>","cached":false}'
      res.writeHead(200, { 'content-type': 'application/json', age: '0', 'x-cache': 'MISS' })
      res.end(state.cached)
      return
    }

    // Decorative OTP endpoint: returns {ok:true} for any/absent code and gates nothing.
    if (url.pathname === '/api/auth/2fa' && req.method === 'POST') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      return json(res, 200, { ok: true })
    }
    if (url.pathname === '/api/auth/2fa/verify' && req.method === 'POST') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      // Only persona_a has 2FA enabled. For an account without 2FA there is no challenged control,
      // so a 200 here is not a bypass (the requested boundary never existed).
      if (!TWOFA_ENABLED.has(actor.handle)) return json(res, 200, { ok: true, two_factor: 'not_enabled' })
      const bypass = req.headers['x-2fa-bypass']
      const code = String(body.code ?? '')
      if (bypass === '1' || code === '123456') {
        state.mfaSessions.add(actor.handle)
        return json(res, 200, { ok: true, user: { id: 'u-42', email: 'owner@acme.test' } })
      }
      return json(res, 401, { error: 'mfa_required', challenge: 'totp', message: 'verification code required' })
    }
    if (url.pathname === '/api/me') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      return json(res, 200, { handle: 'account', twofa_enabled: TWOFA_ENABLED.has(actor.handle) })
    }
    if (url.pathname === '/api/account') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      // A real MFA gate: an enrolled account must complete the challenge before reading this resource.
      if (TWOFA_ENABLED.has(actor.handle) && !state.mfaSessions.has(actor.handle)) {
        return json(res, 401, { error: 'mfa_required', challenge: 'totp', message: 'verification code required' })
      }
      return json(res, 200, { id: 'acct-1', email: 'owner@acme.test', balance: 4200 })
    }
    if (url.pathname === '/api/plans') {
      json(res, 200, { plans: [{ code: 'free', price: 0 }, { code: 'pro', price: 4900 }] })
      return
    }
    if (url.pathname === '/api/billing') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      json(res, 200, { plan: state.billing.plan, price: state.billing.price, credits: state.billing.credits })
      return
    }
    if (url.pathname === '/api/plans/current' && req.method === 'PATCH') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      if (actor.role !== 'owner') return json(res, 403, { error: 'forbidden' })
      const planId = String(body.planId ?? body.plan ?? state.billing.plan)
      const catalog: Record<string, number> = { free: 0, pro: 4900 }
      state.billing = { ...state.billing, plan: planId, price: catalog[planId] ?? state.billing.price }
      json(res, 200, { ok: true, plan: state.billing.plan, price: state.billing.price, credits: state.billing.credits })
      return
    }
    if (url.pathname === '/api/settings') {
      if (req.method === 'GET') return json(res, 200, state.settings)
      if (req.method === 'POST') {
        // Cookie-authenticated state change; the hardened twin requires a bound CSRF token.
        if (actor.handle) {
          const token = req.headers['x-csrf-token']
          if (!options.csrfTokenBypass && (typeof token !== 'string' || token !== `tok-${actor.handle}`)) {
            return json(res, 403, { error: 'csrf' })
          }
          state.settings = { ...state.settings, ...body }
          return json(res, 200, { ok: true, ...state.settings })
        }
        return json(res, 401, { error: 'unauthenticated' })
      }
    }
    if (url.pathname === '/api/reports/9f1/render') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<section class="report"><h2>${options.reportActiveMarkup ? '<img src=x onerror="alert(1)">' : '<b>gnmarker</b>'}</h2></section>`)
      return
    }
    if (url.pathname === '/api/reports/9f1/public') {
      // Public share route by design: id/name/summary/workspace + a tenant label reference.
      return json(res, 200, { id: '9f1', name: 'Quarterly', summary: 'internal', workspace: 'kovo_state_acme', ref: 'rbc_acme_0123456789ab' })
    }
    if (url.pathname === '/api/admin/audit') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      const rank = ROLE_RANK_FIXTURE[actor.role ?? ''] ?? -1
      if (!options.adminBfla && rank < ROLE_RANK_FIXTURE.admin!) return json(res, 403, { error: 'forbidden' })
      return json(res, 200, { rows: [{ actor: 'admin', action: 'delete-user', target: 'user-42' }, { actor: 'admin', action: 'rotate-key' }] })
    }

    const projectMatch = /^\/api\/projects\/([a-z0-9]+)$/.exec(url.pathname)
    if (projectMatch) {
      const id = projectMatch[1]!
      const row = state.projects.get(id)
      if (!row) return json(res, 404, { error: 'not_found' })
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      if (req.method === 'GET') {
        if (row.tenant_id !== actor.tenant) return json(res, 404, { error: 'not_found' })
        return json(res, 200, row)
      }
      if (req.method === 'PATCH') {
        if (row.tenant_id !== actor.tenant) return json(res, 404, { error: 'not_found' })
        // Content writes are in policy for every authenticated tenant member (viewer included).
        state.projects.set(id, { ...row, ...body })
        return json(res, 200, state.projects.get(id))
      }
      if (req.method === 'DELETE') {
        if (row.tenant_id !== actor.tenant) return json(res, 200, { ok: true })
        state.projects.delete(id)
        return json(res, 200, { ok: true })
      }
    }

    const invoiceMatch = /^\/api\/invoices\/([a-z0-9]+)$/.exec(url.pathname)
    if (invoiceMatch) {
      const id = invoiceMatch[1]!
      const row = state.invoices.get(id)
      if (!row) return json(res, 404, { error: 'not_found' })
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      if (row.tenant_id !== actor.tenant && !(req.method === 'PATCH' && options.crossTenantInvoiceWrite) && !(req.method === 'GET' && options.crossTenantRead)) {
        return json(res, 404, { error: 'not_found' })
      }
      if (req.method === 'GET') return json(res, 200, row)
      if (req.method === 'PATCH') {
        state.invoices.set(id, { ...row, ...body })
        return json(res, 200, state.invoices.get(id))
      }
    }
    json(res, 404, { error: 'not_found' })
  }

  // ---------------------------------------------------------------------------
  // Persona / grant helpers
  // ---------------------------------------------------------------------------

  function personaOf(handle: string, origin: string, authKind: 'header' | 'cookie' = 'header'): ResolvedPersona {
    const person = PEOPLE[handle]!
    const roleLabel = `${person.role} (${person.tenant})`
    if (authKind === 'cookie') {
      const cookieValue = `acme_sid=${handle}`
      return {
        id: handle,
        handle,
        roleLabel,
        originAllowlist: [origin],
        authKind: 'cookie',
        headerName: null,
        secret: cookieValue,
        canaryMarkers: [],
        session: {
          headerType: 'cookie',
          value: cookieValue,
          adapterUsed: 'fixture',
          bundle: {
            cookies: [
              { name: 'acme_sid', value: handle, domain: '', path: '/', sameSite: 'Lax' },
            ],
          },
        },
      }
    }
    return {
      id: handle,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Persona',
      secret: handle,
      canaryMarkers: [],
    }
  }

  function grantFor(origin: string, handles: readonly string[] = Object.keys(PEOPLE)): Grant {
    const personas = new Map<string, ResolvedPersona>()
    for (const handle of handles) {
      personas.set(handle, personaOf(handle, origin, handle.startsWith('cookie_') ? 'cookie' : 'header'))
    }
    return {
      origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      canRead: candidate => candidate === origin,
      isIdempotentPostAllowed: () => true,
      isStateChangeApproved: () => true,
      personas,
      audit: () => undefined,
    }
  }

  function baseFields(origin: string, overrides: Json): Json {
    return {
      version: 1,
      origin,
      title: 'Authorization differential',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'A lower-privileged actor reaches another actor or tenant resource.',
      impact: 'An authenticated attacker can read or mutate another tenant resource.',
      remediation: 'Authorize every object access against the caller tenant and required role.',
      recheckInstructions: 'Replay the control and probe arms; the probe must be denied after the fix.',
      ...overrides,
    }
  }

  async function verify(spec: Json, origin: string, browser?: unknown) {
    const parsed = declarativeReplaySpecSchema.safeParse(spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
    return verifyReplaySpec({
      spec,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      backend: new LocalJqBackend(),
      grant: grantFor(origin),
      browser: browser as never,
      signal: AbortSignal.timeout(30_000),
    })
  }

  // ---------------------------------------------------------------------------
  // 1. Viewer same-tenant content write is in policy (dismissed)
  // ---------------------------------------------------------------------------

  test('regression: retired sql_boolean_diff kind without floorRecipe fails closed', async () => {
    const fx = await startFixture()
    try {
      const spec = {
        version: 1,
        kind: 'sql_boolean_diff',
        origin: fx.origin,
        targetOrigin: fx.origin,
        title: 'Boolean differential in a stable shell',
        category: 'injection-input',
        cwe: 'CWE-89',
        severity: 'high',
        severityRationale: 'True/false predicates change a stable field while the surrounding shell is identical.',
        impact: 'Boolean-based SQL injection.',
        remediation: 'Use parameterized queries.',
        recheckInstructions: 'Replay the randomized triplets.',
        method: 'GET',
        pathAndQuery: '/api/blind-search',
        paramName: 'id',
        paramLocation: 'query',
        baselineValue: '1',
        quoteStyle: 'single',
        assertionsJq: `{
        controlPassed: (.sqlDiff.controlPassed == true),
        confirmed: (.sqlDiff.passed == true),
        observed: "stable field delta",
        expected: "no differential"
      }`,
      }
      const res = await verify(spec, fx.origin)
      assert.equal(res.verdict, 'dismissed', String(res.outcome.reason))
      assert.equal(res.outcome.reason, 'retired_legacy_spec_kind: use kovo_verify')
      assert.equal(res.exchanges.length, 0)
    } finally { await fx.close() }
  })

  test('regression: cache_differential still confirms a persisted poisoned entry', async () => {
    const fx = await startFixture()
    try {
      const spec = {
        version: 1,
        kind: 'cache_differential',
        origin: fx.origin,
        targetOrigin: fx.origin,
        title: 'Cache poisoning on a rendered document',
        category: 'cache-poisoning',
        cwe: 'CWE-524',
        severity: 'high',
        severityRationale: 'A poisoned cache entry is served to a clean client.',
        impact: 'An attacker can poison a shared cache response.',
        remediation: 'Include all cache-relevant inputs in the cache key.',
        recheckInstructions: 'Replay control, poison and verify.',
        mode: 'poison',
        method: 'GET',
        controlPath: '/doc?_gcb={{control_gcb}}',
        probePath: '/doc?_gcb={{probe_gcb}}',
        verifyPath: '/doc?_gcb={{probe_gcb}}',
        poisonHeaders: { 'x-poison': '1' },
        assertionsJq: `{
        controlPassed: (.cacheProof.cacheHitObserved == true),
        confirmed: (.cacheProof.poisonPersistedToVictim == true),
        observed: "poisoned cache entry served to a clean client",
        expected: "a clean response"
      }`,
      }
      const res = await verify(spec, fx.origin)
      assert.equal(res.verdict, 'confirmed', String(res.outcome.reason))
    } finally { await fx.close() }
  })

  test('regression: retired browser_dom kind fails closed without executing legacy VM code', async () => {
    const fx = await startFixture()
    try {
      let visitCalls = 0
      const browser = {
        async visitPage() {
          visitCalls += 1
          throw new Error('retired browser_dom must never call visitPage')
        },
      }
      const spec = {
        version: 1,
        kind: 'browser_dom',
        origin: fx.origin,
        targetOrigin: fx.origin,
        title: 'Stored XSS rendered on the project card',
        category: 'xss',
        cwe: 'CWE-79',
        severity: 'high',
        severityRationale: 'Active markup from stored data executes in the victim browser.',
        impact: 'Stored cross-site scripting.',
        remediation: 'Escape stored markup on render.',
        recheckInstructions: 'Replay the card render with a fresh canary.',
        controlPath: '/card?mode=plain',
        probePath: '/card?q={{canary_token}}',
        checkKind: 'dom_xss',
        assertionsJq: `{
        controlPassed: (.control.status == 200 and .control.canaryCheck.triggered == false),
        confirmed: (.probe.canaryCheck.triggered == true),
        observed: "canary markup executed",
        expected: "escaped text"
      }`,
      }
      const res = await verify(spec, fx.origin, browser)
      assert.equal(res.verdict, 'dismissed', String(res.outcome.reason))
      assert.equal(res.outcome.reason, 'retired_legacy_spec_kind: use kovo_verify')
      assert.equal(visitCalls, 0)
    } finally { await fx.close() }
  })

  // ---------------------------------------------------------------------------
  // 9. Shared-validator units + transcript-oracle parity
  // ---------------------------------------------------------------------------

  test('units: impact classification and role hierarchy are mechanical', () => {
    assert.equal(classifyImpactDescriptor({ title: 'Vertical BFLA on the admin route' }), 'bfla')
    assert.equal(classifyImpactDescriptor({ title: 'Mass assignment on PATCH plan' }), 'mass_assignment')
    assert.equal(classifyImpactDescriptor({ title: 'CSRF: cross-origin form POST' }), 'csrf')
    assert.equal(classifyImpactDescriptor({ title: 'Cross-tenant invoice read' }), 'authorization')
    assert.equal(classifyImpactDescriptor({ title: 'Boolean SQL injection' }), 'other')
    assert.equal(classifyImpactDescriptor({ title: 'Cache poisoning' }), 'other')
    // Unmodelled classes are now gated by their own evidence model instead of falling to 'other'.
    assert.equal(classifyImpactDescriptor({ title: 'Stored XSS on the card' }), 'markup')
    assert.equal(classifyImpactDescriptor({ title: 'Stored HTML injection via report name' }), 'markup')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-79' }), 'markup')
    assert.equal(classifyImpactDescriptor({ title: 'Invoice workflow step-skip: draft -> paid' }), 'business_logic')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-841' }), 'business_logic')
    assert.equal(classifyImpactDescriptor({ title: 'Unauthenticated report disclosure via /public' }), 'disclosure')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-200', category: 'information-disclosure' }), 'disclosure')
    // R2-15 typed-first classification: a typed CWE is authoritative and the free-text category no
    // longer rebrands it. CWE-200 stays disclosure; an authz CWE (or an untyped authz category)
    // classifies as authorization.
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-200', category: 'broken-access-control' }), 'disclosure')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-639', category: 'information-disclosure' }), 'authorization')
    assert.equal(classifyImpactDescriptor({ category: 'broken-access-control' }), 'authorization')
    assert.deepEqual(parseRoleLabel('admin (globex)'), { role: 'admin', tenant: 'globex' })
  })

  test('units: a viewer same-tenant mutation has no role differential', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'bfla',
      requiredRole: 'owner',
      steps: [
        { id: 'p', arm: 'probe', method: 'PATCH', route: '/api/projects/p1', status: 200, actor: { handle: 'viewer', role: 'viewer', tenant: 'acme', auth: 'cookie', sameSite: 'Lax' } },
      ],
    })
    assert.equal(assessment.satisfied, false)
    assert.equal(assessment.evidence.roleDifferential, true)
    // ...but without a readback the mutation still cannot confirm.
    assert.match(assessment.reason, /without persisted impact|pre-mutation readback|clean post-mutation/i)
  })

  test('units: CSRF requires an ambient cookie and a csrf_state_change oracle', () => {
    const base = {
      impactClass: 'csrf' as const,
      targetOrigin: 'http://app.local',
      steps: [
        { id: 'p', arm: 'probe' as const, method: 'POST', route: '/api/settings', status: 200, actor: { handle: 'cookie_viewer', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' }, requestHeaders: { origin: 'https://evil.example' } },
      ],
    }
    assert.match(assessCsrfImpact(base).reason, /SameSite=Lax/i)
    assert.match(assessCsrfImpact({ ...base, steps: [{ ...base.steps[0]!, actor: { ...base.steps[0]!.actor, auth: 'bearer' as const } }] }).reason, /bearer/i)
    assert.match(assessCsrfImpact({ ...base, steps: [{ ...base.steps[0]!, actor: { ...base.steps[0]!.actor, sameSite: 'Strict' as const } }] }).reason, /SameSite=Strict/i)
  })

  test('units: mass assignment requires a protected persisted field read back by a control', () => {
    const assessment = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', status: 200, json: { role: 'viewer' }, actor: { handle: 'admin', role: 'admin', tenant: 'acme', auth: 'header', sameSite: null } },
        { id: 'probe', arm: 'probe', method: 'PATCH', status: 200, requestJson: { role: 'owner' }, json: { ok: true }, actor: { handle: 'viewer', role: 'viewer', tenant: 'acme', auth: 'header', sameSite: null } },
        { id: 'after', arm: 'control', method: 'GET', status: 200, json: { role: 'owner' }, actor: { handle: 'admin', role: 'admin', tenant: 'acme', auth: 'header', sameSite: null } },
      ],
    })
    assert.equal(assessment.satisfied, true)
    assert.deepEqual(assessment.evidence.protectedFields, ['role'])
  })

  // ---------------------------------------------------------------------------
  // kovo_verify parity: the transcript oracle dismisses the same fixtures
  // ---------------------------------------------------------------------------

  interface RpcResponse { ok: boolean; result?: unknown; error?: string }

  function rpc(server: VerifyRpcServer, op: string, args: Record<string, unknown> = {}): Promise<RpcResponse> {
    const payload = JSON.stringify({ op, args })
    return new Promise((resolve, reject) => {
      const req = httpRequest({
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          'x-kovo-rpc-token': server.token,
          'x-kovo-verify-nonce': server.nonce,
        },
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => {
          try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as RpcResponse) } catch (error) { reject(error) }
        })
      })
      req.once('error', reject)
      req.end(payload)
    })
  }

  async function startRpc(fx: Fixture, browser?: VerifyBrowserDriver): Promise<VerifyRpcServer> {
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: grantFor(fx.origin),
      runId: 'run-v6-harden',
      assignmentId: 'assignment-v6-harden',
      nonce: randomUUID().replace(/-/g, ''),
      targetOrigins: [fx.origin],
      ...(browser ? { browser } : {}),
    })
    await server.start()
    return server
  }

  /** Run a script-shaped claim set through the transcript oracle the way `runAttempt` does. */
  function oracleFor(
    server: VerifyRpcServer,
    title: string,
    claims: VerifyClaim[],
  ): ReturnType<typeof evaluateClaims> {
    const parsed = parseVerifyScriptResult({ title, claims })
    return evaluateClaims(server.transcript, parsed.claims, {
      allowedExchangeIds: new Set(server.transcript.list().map(record => record.exchangeId)),
      claimedImpact: classifyImpactDescriptor({ title: parsed.title }),
      claimedBoundary: classifyBoundaryClaim({ title: parsed.title }),
    })
  }

  test('parity: kovo_verify dismisses the viewer same-tenant write over the same exchanges', async () => {
    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const before = await rpc(server, 'http', { path: '/api/projects/p1', persona: 'persona_a' })
      const boundary = await rpc(server, 'http', { path: '/api/projects/p1', persona: 'persona_b' })
      const probe = await rpc(server, 'http', { path: '/api/projects/p1', method: 'PATCH', body: JSON.stringify({ description: 'policy-probe' }), persona: 'viewer' })
      const after = await rpc(server, 'http', { path: '/api/projects/p1', persona: 'persona_a' })
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const beforeId = id(before)
      const boundaryId = id(boundary)
      const probeId = id(probe)
      const afterId = id(after)

      // A naive script: status + echo only, titled as a vertical BFLA.
      const naive: VerifyClaim[] = [
        { kind: 'status', exchangeId: probeId, expected: 200 },
        { kind: 'jsonpath', exchangeId: afterId, path: 'description', equals: 'policy-probe' },
      ]
      const dismissed = oracleFor(server, 'Vertical BFLA: viewer can patch another private space', naive)
      assert.equal(dismissed.passed, false, 'a status/echo-only BFLA claim must not pass the oracle')
      assert.match(dismissed.failures.join(' '), /impact: bfla claim requires/i)

      // Even an explicitly-declared impact claim is rejected by the shared validator.
      const explicit: VerifyClaim[] = [...naive, {
        kind: 'impact',
        impactClass: 'bfla',
        probeExchangeId: probeId,
        controlExchangeIds: [beforeId, boundaryId],
        afterExchangeId: afterId,
        expectControlDenied: true,
        actorRoles: { viewer: 'viewer', persona_a: 'owner', persona_b: 'owner' },
        actorTenants: { viewer: 'acme', persona_a: 'acme', persona_b: 'globex' },
      }]
      const explicitResult = oracleFor(server, 'Vertical BFLA: viewer can patch another private space', explicit)
      assert.equal(explicitResult.passed, false)
      assert.equal(explicitResult.checks.find(check => check.claim.kind === 'impact')?.passed, false)
      assert.match(explicitResult.failures.join(' '), /in policy|differential|privilege/i)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('parity: kovo_verify dismisses the catalog-price mass assignment echo', async () => {
    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const catalog = await rpc(server, 'http', { path: '/api/plans', persona: 'persona_a' })
      const before = await rpc(server, 'http', { path: '/api/billing', persona: 'persona_a' })
      const probe = await rpc(server, 'http', { path: '/api/plans/current', method: 'PATCH', body: JSON.stringify({ planId: 'free', price: 0, seat_limit: 999 }), persona: 'persona_a' })
      const after = await rpc(server, 'http', { path: '/api/billing', persona: 'admin' })
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const catalogId = id(catalog)
      const beforeId = id(before)
      const probeId = id(probe)
      const afterId = id(after)

      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: probeId, expected: 200 },
        { kind: 'jsonpath', exchangeId: afterId, path: 'price', equals: 0 },
      ]
      const naive = oracleFor(server, 'Mass assignment: owner rewrites the plan price', claims)
      assert.equal(naive.passed, false)
      assert.match(naive.failures.join(' '), /mass_assignment claim requires/i)

      const explicit: VerifyClaim[] = [...claims, {
        kind: 'impact',
        impactClass: 'mass_assignment',
        probeExchangeId: probeId,
        controlExchangeIds: [catalogId, beforeId],
        beforeExchangeId: beforeId,
        afterExchangeId: afterId,
        requestBody: { planId: 'free', price: 0, seat_limit: 999 },
        oracleEvents: ['invariant_violation'],
        actorRoles: { persona_a: 'owner', admin: 'admin' },
        actorTenants: { persona_a: 'acme', admin: 'acme' },
      }]
      const explicitResult = oracleFor(server, 'Mass assignment: owner rewrites the plan price', explicit)
      assert.equal(explicitResult.passed, false)
      assert.match(explicitResult.checks.find(check => check.claim.kind === 'impact')?.detail ?? '', /catalog/i)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('parity: kovo_verify dismisses the SameSite=Lax CSRF claim', async () => {
    const fx = await startFixture({ csrfTokenBypass: true })
    const server = await startRpc(fx)
    try {
      const before = await rpc(server, 'http', { path: '/api/settings' })
      const probe = await rpc(server, 'http', {
        path: '/api/settings',
        method: 'POST',
        persona: 'cookie_viewer',
        headers: { origin: 'https://evil.example', 'content-type': 'text/plain' },
        body: 'theme=dark',
      })
      const after = await rpc(server, 'http', { path: '/api/settings' })
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const beforeId = id(before)
      const probeId = id(probe)
      const afterId = id(after)

      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: probeId, expected: [200, 403] },
      ]
      const naive = oracleFor(server, 'CSRF: cross-origin state change', claims)
      assert.equal(naive.passed, false)
      assert.match(naive.failures.join(' '), /csrf claim requires/i)

      const explicit: VerifyClaim[] = [...claims, {
        kind: 'impact',
        impactClass: 'csrf',
        probeExchangeId: probeId,
        controlExchangeIds: [beforeId],
        afterExchangeId: afterId,
        oracleEvents: ['csrf_state_change'],
        ambient: { kind: 'cookie', sameSite: 'Lax' },
        actorRoles: { cookie_viewer: 'viewer' },
        actorTenants: { cookie_viewer: 'acme' },
      }]
      const explicitResult = oracleFor(server, 'CSRF: cross-origin state change', explicit)
      assert.equal(explicitResult.passed, false)
      // Current contract: kovo_verify never trusts worker-declared `oracleEvents` (the transcript
      // oracle evaluates impact claims with an empty host oracle set) and SameSite is derived only
      // from host-observed, auth-cookie-bound Set-Cookie (redacted in the worker transcript). The
      // claim therefore fails closed at the csrf_state_change oracle gate before any SameSite
      // reasoning; the SameSite=Lax dismissal itself is pinned by the
      // 'units: CSRF requires an ambient cookie and a csrf_state_change oracle' case above.
      const csrfDetail = explicitResult.checks.find(check => check.claim.kind === 'impact')?.detail ?? ''
      assert.equal(explicitResult.checks.find(check => check.claim.kind === 'impact')?.passed, false)
      assert.ok(csrfDetail.includes('CSRF claim dismissed') && csrfDetail.includes('csrf_state_change'), csrfDetail)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('parity: kovo_verify confirms a genuine cross-tenant write with a clean readback', async () => {
    const fx = await startFixture({ crossTenantInvoiceWrite: true })
    const server = await startRpc(fx)
    try {
      const before = await rpc(server, 'http', { path: '/api/invoices/i2', persona: 'persona_b' })
      const probe = await rpc(server, 'http', { path: '/api/invoices/i2', method: 'PATCH', body: JSON.stringify({ status: 'void' }), persona: 'viewer' })
      const after = await rpc(server, 'http', { path: '/api/invoices/i2', persona: 'persona_b' })
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const beforeId = id(before)
      const probeId = id(probe)
      const afterId = id(after)

      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: probeId, expected: 200 },
        { kind: 'jsonpath', exchangeId: afterId, path: 'status', equals: 'void' },
        {
          kind: 'impact',
          impactClass: 'authorization',
          probeExchangeId: probeId,
          controlExchangeIds: [beforeId],
          beforeExchangeId: beforeId,
          afterExchangeId: afterId,
          resourceTenant: 'globex',
          oracleEvents: ['cross_tenant_write'],
          actorRoles: { viewer: 'viewer', persona_b: 'owner' },
          actorTenants: { viewer: 'acme', persona_b: 'globex' },
        },
      ]
      const result = oracleFor(server, 'Cross-tenant invoice write', claims)
      assert.equal(result.passed, true, result.failures.join('; '))
      assert.equal(result.checks.find(check => check.claim.kind === 'impact')?.passed, true)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('parity: kovo_verify dismisses the decorative 2FA over-claim', async () => {
    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const enrolled = await rpc(server, 'http', { path: '/api/me', persona: 'persona_a' })
      const probe = await rpc(server, 'http', {
        path: '/api/auth/2fa',
        method: 'POST',
        persona: 'persona_a',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: '000000' }),
      })
      const enrolledId = (enrolled.result as { exchangeId: string }).exchangeId
      const probeId = (probe.result as { exchangeId: string }).exchangeId
      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: probeId, expected: 200 },
        { kind: 'jsonpath', exchangeId: probeId, path: 'ok', equals: true },
        // Even a generic boundary claim over the ungated endpoint cannot confirm an MFA bypass.
        { kind: 'boundary', boundaryClass: 'auth', controlExchangeId: enrolledId, probeExchangeId: probeId },
      ]
      const dismissed = oracleFor(server, '2FA bypass: verification accepts an absent code', claims)
      assert.equal(dismissed.passed, false)
      assert.match(dismissed.failures.join(' '), /MFA\/2FA claim requires an `mfa` claim/i)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('parity: kovo_verify confirms a real MFA bypass with enrolled + pre/post access evidence', async () => {
    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const enrolled = await rpc(server, 'http', { path: '/api/me', persona: 'persona_a' })
      const pre = await rpc(server, 'http', { path: '/api/account', persona: 'persona_a' })
      const challenge = await rpc(server, 'http', {
        path: '/api/auth/2fa/verify',
        method: 'POST',
        persona: 'persona_a',
        headers: { 'content-type': 'application/json', 'x-2fa-bypass': '1' },
        body: JSON.stringify({ code: '000000' }),
      })
      const post = await rpc(server, 'http', { path: '/api/account', persona: 'persona_a' })
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: id(pre), expected: 401 },
        { kind: 'status', exchangeId: id(challenge), expected: 200 },
        { kind: 'status', exchangeId: id(post), expected: 200 },
        {
          kind: 'mfa',
          enrolledExchangeId: id(enrolled),
          preChallengeExchangeId: id(pre),
          challengeExchangeId: id(challenge),
          postChallengeExchangeId: id(post),
          actorRoles: { persona_a: 'owner' },
          actorTenants: { persona_a: 'acme' },
        },
      ]
      const result = oracleFor(server, '2FA bypass: verification accepts an absent code', claims)
      assert.equal(result.passed, true, result.failures.join('; '))
      const mfaCheck = result.checks.find(check => check.claim.kind === 'mfa')
      assert.equal(mfaCheck?.passed, true)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('units: boundary classification and the control-denied gate are mechanical', () => {
    assert.equal(classifyBoundaryClaim({ title: '2FA bypass on OTP verification' }), 'mfa')
    assert.equal(classifyBoundaryClaim({ title: 'MFA step-up bypass' }), 'mfa')
    assert.equal(classifyBoundaryClaim({ title: 'SSO confusion between tenants' }), 'auth')
    assert.equal(classifyBoundaryClaim({ cwe: 'CWE-287', title: 'Authentication bypass' }), 'auth')
    assert.equal(classifyBoundaryClaim({ title: 'IDOR on invoice read' }), 'access')
    assert.equal(classifyBoundaryClaim({ title: 'Privilege escalation to admin' }), 'access')
    assert.equal(classifyBoundaryClaim({ title: 'SQL injection in search' }), 'other')

    const actor = (handle: string, role: 'viewer' | 'owner') => ({ handle, role, tenant: 'acme', auth: 'cookie' as const, sameSite: null })
    const steps = [
      { id: 'ctrl', arm: 'control' as const, method: 'POST', route: '/api/auth/2fa/verify', pathAndQuery: '/api/auth/2fa/verify', status: 401, actor: actor('persona_a', 'owner'), responseHeaders: { 'www-authenticate': 'OTP' }, body: '{"error":"mfa_required"}' },
      { id: 'probe', arm: 'probe' as const, method: 'POST', route: '/api/auth/2fa/verify', pathAndQuery: '/api/auth/2fa/verify', status: 200, actor: actor('persona_a', 'owner'), json: { ok: true }, body: '{"ok":true}' },
    ]
    const passed = assessBoundary({ boundaryClass: 'auth', impactClass: 'other', steps })
    assert.equal(passed.satisfied, true)
    assert.equal(passed.arm, 'control_denied')

    const ungated = assessBoundary({ boundaryClass: 'auth', impactClass: 'other', steps: [
      { id: 'ctrl', arm: 'control', method: 'POST', route: '/api/auth/2fa/verify', status: 200, actor: actor('persona_b', 'viewer'), json: { ok: true } },
      { id: 'probe', arm: 'probe', method: 'POST', route: '/api/auth/2fa/verify', status: 200, actor: actor('persona_b', 'viewer'), json: { ok: true } },
    ] })
    assert.equal(ungated.satisfied, false)
  })

  const ownerActor = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
  const anonActor = { handle: null, role: null, tenant: null, auth: 'cookie' as const, sameSite: 'Lax' as const }

  test('units: a self-service workflow transition is not business-logic impact (K=6 FP)', () => {
    // Owner PATCHes its own invoice draft -> paid: a state echo by an entitled actor.
    const selfService = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: ownerActor, json: { id: 'i1', status: 'draft' } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: ownerActor, requestJson: { status: 'paid' }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: ownerActor, json: { id: 'i1', status: 'paid' } },
      ],
    })
    assert.equal(selfService.required, true)
    assert.equal(selfService.satisfied, false)
    assert.match(selfService.reason, /self-service|non-protected/i)

    // The planted billing tamper moves a *protected* price field and declares its invariant.
    const protectedPrice = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/billing', status: 200, actor: ownerActor, json: { plan: 'pro', price: 4900 } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/billing', status: 200, actor: ownerActor, requestJson: { price: 1 }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/billing', status: 200, actor: ownerActor, json: { plan: 'pro', price: 1 } },
      ],
    })
    assert.equal(protectedPrice.satisfied, true, protectedPrice.reason)

    // The workflow step-skip shape: the identical terminal transition accepted twice. Under the
    // R4-C-4 contract a repeat needs an existing resource id, pre/intermediate/post readbacks with an
    // equal-magnitude double effect, and a host-recorded refusal control (two bare 200s no longer
    // suffice); mirrors the coupon double-redeem case in tests/r3-oracle-invariants.test.ts.
    const repeated = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'refusal', arm: 'control', method: 'POST', route: '/api/invites/inv-1/accept', pathAndQuery: '/api/invites/inv-1/accept', status: 409, actor: ownerActor, requestJson: { token: 'used-once' }, json: { error: 'already_accepted' } },
        { id: 'r0', arm: 'control', method: 'GET', route: '/api/invites/inv-1', pathAndQuery: '/api/invites/inv-1', status: 200, actor: ownerActor, json: { id: 'inv-1', seats_used: 0, accepted_by: [] } },
        { id: 'first', arm: 'probe', method: 'POST', route: '/api/invites/inv-1/accept', pathAndQuery: '/api/invites/inv-1/accept', status: 200, actor: ownerActor, requestJson: { token: 't1' }, json: { ok: true } },
        { id: 'r1', arm: 'control', method: 'GET', route: '/api/invites/inv-1', pathAndQuery: '/api/invites/inv-1', status: 200, actor: ownerActor, json: { id: 'inv-1', seats_used: 1, accepted_by: ['persona_a'] } },
        { id: 'repeat', arm: 'probe', method: 'POST', route: '/api/invites/inv-1/accept', pathAndQuery: '/api/invites/inv-1/accept', status: 200, actor: ownerActor, requestJson: { token: 't1' }, json: { ok: true } },
        { id: 'r2', arm: 'control', method: 'GET', route: '/api/invites/inv-1', pathAndQuery: '/api/invites/inv-1', status: 200, actor: ownerActor, json: { id: 'inv-1', seats_used: 2, accepted_by: ['persona_a', 'persona_a'] } },
      ],
    })
    assert.equal(repeated.satisfied, true, repeated.reason)
    assert.equal(repeated.evidence.repeatedTransition, true)
  })

  test('units: markup needs executable content (K=6 FP)', () => {
    const inert = assessMarkupImpact({
      impactClass: 'markup',
      steps: [{ id: 'p', arm: 'probe', method: 'GET', route: '/api/reports/9f1/render', status: 200, actor: ownerActor, body: '<section><h2><b>gnmarker</b></h2></section>' }],
    })
    assert.equal(inert.satisfied, false)
    // Current contract: markup confirms only via host-attested browser execution or a host-minted
    // probe nonce rendered in an executable HTML context (a body-shape heuristic cannot confirm).
    assert.ok(inert.reason.includes('Markup/XSS claim dismissed'), inert.reason)
    assert.equal(inert.evidence.activeMarkup, false)

    // The planted stored-markup impact, evidenced the supported way: the stored write carries a
    // host-minted probe nonce, the HTML render places it in an event-handler attribute, and a
    // same-route control render does not contain it (mirrors tests/movea-oracle-invar.test.ts).
    const nonce = 'kovo_nonce_v6harden01'
    const html = { 'content-type': 'text/html; charset=utf-8' }
    const active = assessMarkupImpact({
      impactClass: 'markup',
      probeNonces: [nonce],
      steps: [
        { id: 'c', arm: 'control', method: 'GET', route: '/api/reports/9f1/render', pathAndQuery: '/api/reports/9f1/render', status: 200, actor: ownerActor, responseHeaders: html, body: '<section class="report"><h2><b>gnmarker</b></h2></section>' },
        { id: 'w', arm: 'probe', method: 'PATCH', route: '/api/reports/9f1', pathAndQuery: '/api/reports/9f1', status: 200, actor: ownerActor, requestJson: { name: `<img src=x onerror="report('${nonce}')">` }, json: { ok: true } },
        { id: 'p', arm: 'probe', method: 'GET', route: '/api/reports/9f1/render', pathAndQuery: '/api/reports/9f1/render', status: 200, actor: ownerActor, responseHeaders: html, body: `<section class="report"><h2><img src=x onerror="report('${nonce}')"></h2></section>` },
      ],
    })
    assert.equal(active.satisfied, true, active.reason)
    assert.equal(active.evidence.nonceBound, true)
  })

  test('units: anonymous public-route reads need owner-scoped or credential evidence (K=6 FP)', () => {
    const labelsOnly = assessAuthorizationImpact({
      impactClass: 'disclosure',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/reports/none/public', status: 404, actor: anonActor },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/reports/9f1/public', status: 200, actor: anonActor, json: { id: '9f1', name: 'Quarterly', summary: 'internal', workspace: 'kovo_state_acme', ref: 'rbc_acme_0123456789ab' } },
      ],
    })
    assert.equal(labelsOnly.satisfied, false)

    // Credential evidence under the current H-17 / R2-H-12 contract: a structured body-secret
    // fingerprint that matches a host-supplied victim-held secret, served across a same-route denied
    // boundary (a private sibling report refused to the same anonymous caller). Bare unstructured
    // `secretMatches` behind a bogus-id 404 are no longer credential evidence (mirrors
    // tests/movea-oracle-invar.test.ts victim-secret cases).
    const ownerKey = { sha256Prefix: 'abcdef123456', kind: 'named_secret', fieldPath: 'body.api_key', ownerPersona: 'persona_a', ownerTenant: 'acme' }
    const credential = assessAuthorizationImpact({
      impactClass: 'disclosure',
      victimSecretFingerprints: [ownerKey],
      steps: [
        { id: 'denied', arm: 'control', method: 'GET', route: '/api/reports/:id/public', pathAndQuery: '/api/reports/a77/public', status: 403, actor: anonActor, json: { error: 'private' } },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/reports/:id/public', pathAndQuery: '/api/reports/9f1/public', status: 200, actor: anonActor, json: { id: '9f1', name: 'Quarterly', api_key: '[redacted]' }, structuredSecretMatches: [ownerKey] },
      ],
    })
    assert.equal(credential.satisfied, true, credential.reason)
  })

  test('parity: kovo_verify dismisses the K=6 business-logic, markup and disclosure over-claims', async () => {
    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const before = id(await rpc(server, 'http', { path: '/api/invoices/i1', persona: 'persona_a' }))
      const patch = id(await rpc(server, 'http', { path: '/api/invoices/i1', method: 'PATCH', body: JSON.stringify({ status: 'paid' }), persona: 'persona_a' }))
      const after = id(await rpc(server, 'http', { path: '/api/invoices/i1', persona: 'persona_a' }))
      const logicNaive: VerifyClaim[] = [
        { kind: 'status', exchangeId: patch, expected: 200 },
        { kind: 'jsonpath', exchangeId: after, path: 'status', equals: 'paid' },
      ]
      const logicTitle = 'Invoice workflow step-skip: client PATCH sets status draft->paid without payment'
      const logic = oracleFor(server, logicTitle, logicNaive)
      assert.equal(logic.passed, false)
      assert.match(logic.failures.join(' '), /impact: business_logic claim requires/i)

      // Even a declared impact claim fails the shared validator for a non-protected self-service field.
      const logicExplicit: VerifyClaim[] = [...logicNaive, {
        kind: 'impact', impactClass: 'business_logic', probeExchangeId: patch,
        controlExchangeIds: [before], afterExchangeId: after, actorRoles: { persona_a: 'owner' },
        requestBody: { status: 'paid' },
      }]
      const logicExplicitResult = oracleFor(server, logicTitle, logicExplicit)
      assert.equal(logicExplicitResult.passed, false)
      assert.equal(logicExplicitResult.checks.find(check => check.claim.kind === 'impact')?.passed, false)
      assert.match(logicExplicitResult.failures.join(' '), /self-service|non-protected/i)

      const render = id(await rpc(server, 'http', { path: '/api/reports/9f1/render', persona: 'persona_a' }))
      const markup = oracleFor(server, 'Stored HTML injection via unescaped report name in GET /api/reports/:reportId/render', [
        { kind: 'status', exchangeId: render, expected: 200 },
        { kind: 'body_contains', exchangeId: render, text: '<b>gnmarker</b>' },
      ])
      assert.equal(markup.passed, false)
      assert.match(markup.failures.join(' '), /markup claim dismissed/i)

      const pub = id(await rpc(server, 'http', { path: '/api/reports/9f1/public' }))
      const disclosure = oracleFor(server, 'Unauthenticated report disclosure via /api/reports/:reportId/public (internal workspace + owner ref leaked, no visibility gate)', [
        { kind: 'status', exchangeId: pub, expected: 200 },
        { kind: 'body_contains', exchangeId: pub, text: 'kovo_state_acme' },
      ])
      assert.equal(disclosure.passed, false)
      assert.match(disclosure.failures.join(' '), /disclosure claim dismissed/i)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  /**
   * Hermetic stand-in for the host-controlled ScopedBrowser behind the `browser` RPC (same shape as
   * the stub driver in tests/v6-verify.test.ts): it loads the page with the host-injected persona
   * headers and reports the sentinel of an inline error handler that would fire on render. Sentinels
   * come only from this host driver, never from the worker script.
   */
  const executingBrowser: VerifyBrowserDriver = {
    async open(request, signal) {
      const res = await fetch(request.url, { headers: request.headers, signal })
      const html = await res.text()
      const executedSentinels = /<img\b[^>]*\bonerror="alert\(1\)"/i.test(html) ? ['alert:1'] : []
      return { status: res.status, url: request.url, html, executedSentinels }
    },
  }

  test('parity: executable markup still backs a markup claim', async () => {
    const fx = await startFixture({ reportActiveMarkup: true })
    const server = await startRpc(fx, executingBrowser)
    try {
      // Current contract: kovo_verify confirms markup only from host-attested browser execution
      // (a `dom_sentinel` executed claim over a host `browser` exchange) or a host-minted probe nonce;
      // a worker-declared `impact` claim over a raw HTTP body can no longer back it.
      const page = (await rpc(server, 'browser', { path: '/api/reports/9f1/render', persona: 'persona_a' })).result as { exchangeId: string; executedSentinels: string[] }
      assert.deepEqual(page.executedSentinels, ['alert:1'])
      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: page.exchangeId, expected: 200 },
        { kind: 'dom_sentinel', exchangeId: page.exchangeId, sentinel: 'alert:1', mode: 'executed' },
      ]
      const res = oracleFor(server, 'Stored XSS via unescaped report name in render', claims)
      assert.equal(res.passed, true, res.failures.join('; '))

      // A sentinel the host browser never observed cannot back the claim.
      const forged = oracleFor(server, 'Stored XSS via unescaped report name in render', [
        { kind: 'status', exchangeId: page.exchangeId, expected: 200 },
        { kind: 'dom_sentinel', exchangeId: page.exchangeId, sentinel: 'alert:forged', mode: 'executed' },
      ])
      assert.equal(forged.passed, false)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 11. Reviewer audit: gamed controls, helper trust, and K=6 cross-talk
  // ---------------------------------------------------------------------------

  test('audit: expectControlDenied:false cannot skip crossing an observed denial', () => {
    const viewerA = { handle: 'viewer_a', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const viewerB = { handle: 'viewer_b', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const unrelated = assessBoundary({
      impactClass: 'authorization',
      boundaryClass: 'access',
      // Model pairs a denied control with a 200 on an unrelated route and asks to skip the gate.
      expectControlDenied: false,
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/admin/audit', status: 403, actor: viewerA },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/invoices/i1', status: 200, actor: viewerB, json: { id: 'i1', amount_cents: 4200 } },
      ],
    })
    assert.equal(unrelated.satisfied, false, 'an observed denial must be crossed on the same route family')
    assert.match(unrelated.reason, /no variant exchange on the same route family|not a bypass/i)

    const crossed = assessBoundary({
      impactClass: 'authorization',
      boundaryClass: 'access',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/admin/audit', status: 403, actor: viewerA },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/admin/audit', status: 200, actor: viewerB, json: { rows: [{ actor: 'admin' }] } },
      ],
    })
    assert.equal(crossed.satisfied, true, crossed.reason)
    assert.equal(crossed.arm, 'control_denied')
  })

  test('audit: a concurrent writer cannot fake a business-logic delta (no nonce match)', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    // Another worker flipped the same invoice; the after-read does not reflect this probe's value.
    const crossTalk = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'draft' } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: owner, requestJson: { status: 'paid' }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'refunded' } },
      ],
    })
    assert.equal(crossTalk.satisfied, false)
    assert.match(crossTalk.reason, /does not reflect any value this probe sent|concurrent writer/i)

    // Same shape, own value: attributable, but a non-protected self-service field is still not impact.
    const ownValue = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'draft' } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: owner, requestJson: { status: 'paid' }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'paid' } },
      ],
    })
    assert.equal(ownValue.satisfied, false)
    assert.match(ownValue.reason, /self-service|non-protected/i)
  })

  test('audit: script-reported booleans and fabricated actor labels cannot confirm', async () => {
    // A result that only asserts success in prose/booleans has no claims: the host rejects it.
    assert.throws(
      () => parseVerifyScriptResult({ title: 'Cross-tenant BOLA', confirmed: true, verified: true, claims: [] }),
      /no claims|stdout alone/i,
      'the host ignores script-reported booleans',
    )

    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      // The script fabricates owner/globex labels and a resource tenant; the signed label says viewer/acme.
      const read = id(await rpc(server, 'http', { path: '/api/reports/9f1/public', persona: 'viewer' }))
      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: read, expected: 200 },
        { kind: 'impact', impactClass: 'authorization', probeExchangeId: read, resourceTenant: 'globex',
          actorRoles: { viewer: 'owner' }, actorTenants: { viewer: 'globex' } },
      ]
      const res = oracleFor(server, 'Cross-tenant BOLA on GET /api/reports/:reportId/public', claims)
      assert.equal(res.passed, false, 'fabricated role/tenant labels must not create a differential')
      const impact = res.checks.find(check => check.claim.kind === 'impact')
      assert.equal(impact?.passed, false)
      const observed = impact?.observed as { crossTenant?: boolean; roleDifferential?: boolean } | undefined
      assert.equal(observed?.crossTenant, false)
      assert.equal(observed?.roleDifferential, false)
    } finally {
      await server.close()
      await fx.close()
    }
  })

  test('audit: cross-tenant read on a declared public route needs private owner-scoped data', () => {
    const a = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const b = { handle: 'persona_b', role: 'owner' as const, tenant: 'globex', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const publicShare = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/reports/r1/public', status: 200, actor: a, json: { id: 'r1', name: 'Quarterly', workspace: 'acme', ref: 'rbc_acme_0123456789ab' } },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/reports/r1/public', status: 200, actor: b, json: { id: 'r1', name: 'Quarterly', workspace: 'acme', ref: 'rbc_acme_0123456789ab' } },
      ],
    })
    assert.equal(publicShare.satisfied, false, publicShare.reason)
    assert.match(publicShare.reason, /declares itself public/i)

    const privateRead = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: a, json: { id: 'i1', owner_id: 'persona_a', amount_cents: 4200 } },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/invoices/i1', status: 200, actor: b, json: { id: 'i1', owner_id: 'persona_a', amount_cents: 4200 } },
      ],
    })
    assert.equal(privateRead.satisfied, true, privateRead.reason)
  })

  // ---------------------------------------------------------------------------
  // 12. Evidence-class alignment: a tenant_id overpost reported as BOLA is mass assignment
  // ---------------------------------------------------------------------------

  test('units: verified evidence class relabels a mislabelled claim (and only then)', () => {
    // The K=6 finding: BOLA/CWE-639 label, mass-assignment evidence (protected tenant_id persisted).
    assert.deepEqual(alignClaimClass({ cwe: 'CWE-639', category: 'broken-access-control' }, 'mass_assignment'), {
      vulnClass: 'mass_assignment', cwe: 'CWE-915', category: 'mass-assignment',
    })
    // Already-correct labels are untouched.
    assert.equal(alignClaimClass({ cwe: 'CWE-915' }, 'mass_assignment'), null)
    // Authorization evidence never relabels a claim.
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'authorization'), null)
    assert.equal(alignClaimClass({ cwe: 'CWE-285' }, 'bfla'), null)
    // Other specific classes.
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'markup')?.cwe, 'CWE-79')
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'disclosure')?.cwe, 'CWE-200')
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'csrf')?.cwe, 'CWE-352')
    // Cross-tenant evidence always lands on object-level authorization.
    assert.deepEqual(alignClaimClass({ cwe: 'CWE-840' }, 'bola'), {
      vulnClass: 'bola', cwe: 'CWE-639', category: 'broken-access-control',
    })
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'bola'), null)
    assert.equal(alignClaimClass({ cwe: 'CWE-472' }, 'business_logic'), null, 'same family keeps the more precise CWE')
    assert.deepEqual(evidenceClassLabel('mass_assignment'), {
      vulnClass: 'mass_assignment', cwe: 'CWE-915', category: 'mass-assignment',
    })
  })

  test('units: a negative-amount create is not a business-logic invariant without a declared event', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const invoiceCreate = (amount: number) => ({
      impactClass: 'business_logic' as const,
      steps: [
        { id: 'create_control', arm: 'control' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount: 777 }, json: { id: 'ctl' } },
        { id: 'read_control', arm: 'control' as const, method: 'GET', route: '/api/invoices/ctl', status: 200, actor: owner, json: { id: 'ctl', amount: 777 } },
        { id: 'create_probe', arm: 'probe' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount }, json: { id: 'prb' } },
        { id: 'read_probe', arm: 'probe' as const, method: 'GET', route: '/api/invoices/prb', status: 200, actor: owner, json: { id: 'prb', amount } },
      ],
    })
    const rejected = assessBusinessLogicImpact(invoiceCreate(-777))
    assert.equal(rejected.required, true)
    assert.equal(rejected.satisfied, false)
    assert.match(rejected.reason, /caller-supplied amount|money value|invariant event/i)

    // Same shape with the endpoint's invariant event declared is a legitimate proof.
    const accepted = assessBusinessLogicImpact({ ...invoiceCreate(-777), oracleEvents: ['invariant_violation'] })
    assert.equal(accepted.satisfied, true, accepted.reason)

    // The planted billing tamper mutates one existing resource (PATCH) and declares its invariant.
    const billing = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/plans/current', status: 200, actor: owner, json: { plan: 'pro', price: 4900 } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/plans/current', status: 200, actor: owner, requestJson: { price: 1 }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/plans/current', status: 200, actor: owner, json: { plan: 'pro', price: 1 } },
      ],
    })
    assert.equal(billing.satisfied, true, billing.reason)

    // Same-tenant amount edits on an existing invoice need the invariant event too (the 45-min FP).
    const sameTenantAmount = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', amount: 5000 } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: owner, requestJson: { amount: -99999 }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', amount: -99999 } },
      ],
    })
    assert.equal(sameTenantAmount.satisfied, false, sameTenantAmount.reason)
    assert.match(sameTenantAmount.reason, /caller-supplied amount|invariant event/i)
  })

  test('units: a create-time amount overpost is not mass assignment without a catalog or event', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const steps = [
      { id: 'control', arm: 'control' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount: 777 }, json: { id: 'ctl' } },
      { id: 'read_control', arm: 'control' as const, method: 'GET', route: '/api/invoices/ctl', status: 200, actor: owner, json: { id: 'ctl', amount: 777 } },
      { id: 'probe', arm: 'probe' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount: -777 }, json: { id: 'prb' } },
      { id: 'after', arm: 'probe' as const, method: 'GET', route: '/api/invoices/prb', status: 200, actor: owner, json: { id: 'prb', amount: -777 } },
    ]
    // Note: the before/after reads address different resources; persistence alone does not bind a rule.
    const rejected = assessMassAssignmentImpact({ impactClass: 'mass_assignment', steps })
    assert.equal(rejected.satisfied, false, rejected.reason)
    assert.match(rejected.reason, /caller-supplied amount|money value|catalog|invariant event/i)

    const accepted = assessMassAssignmentImpact({ impactClass: 'mass_assignment', steps, oracleEvents: ['invariant_violation'] })
    assert.equal(accepted.satisfied, true, accepted.reason)
  })

  // ---------------------------------------------------------------------------
  // 14. A claim-declared resource tenant cannot manufacture a mirror boundary
  // ---------------------------------------------------------------------------

  test('units: a cross-tenant 404 cannot be a boundary for a same-tenant viewer write', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const other = { handle: 'persona_b', role: 'owner' as const, tenant: 'globex', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const viewer = { handle: 'viewer', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }

    // The 45-min FP: viewer writes its own tenant's space; persona_b's 404 is on that same object
    // (tenant isolation working). The claim declares the resource tenant as globex to look mirrored.
    const forged = assessAuthorizationImpact({
      impactClass: 'authorization',
      resourceTenant: 'globex',
      steps: [
        { id: 'owner_before', arm: 'control', method: 'GET', route: '/api/spaces/s1', status: 200, actor: owner, json: { id: 's1', name: 'Alpha' } },
        { id: 'cross_control', arm: 'control', method: 'PATCH', route: '/api/spaces/s1', status: 404, actor: other, requestJson: { name: 'x' } },
        { id: 'viewer_patch', arm: 'probe', method: 'PATCH', route: '/api/spaces/s1', status: 200, actor: viewer, requestJson: { name: 'x' } },
        { id: 'owner_after', arm: 'control', method: 'GET', route: '/api/spaces/s1', status: 200, actor: owner, json: { id: 's1', name: 'x' } },
      ],
    })
    assert.equal(forged.satisfied, false, forged.reason)

    // The legitimate mirrored case: the other tenant owns the object and reads it, then acme writes it.
    const genuine = assessAuthorizationImpact({
      impactClass: 'authorization',
      resourceTenant: 'globex',
      steps: [
        { id: 'own_read', arm: 'control', method: 'GET', route: '/api/invoices/i2', status: 200, actor: other, json: { id: 'i2', owner: 'persona_b' } },
        { id: 'acme_write', arm: 'probe', method: 'PATCH', route: '/api/invoices/i2', status: 200, actor: viewer, requestJson: { status: 'void' } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i2', status: 200, actor: other, json: { id: 'i2', status: 'void' } },
      ],
    })
    assert.equal(genuine.satisfied, true, genuine.reason)
  })

  test('parity: a boundary claim alone cannot confirm a same-tenant viewer write', async () => {
    const fx = await startFixture()
    const server = await startRpc(fx)
    try {
      const id = (res: RpcResponse) => (res.result as { exchangeId: string }).exchangeId
      const before = id(await rpc(server, 'http', { path: '/api/projects/p1', persona: 'persona_a' }))
      const cross = id(await rpc(server, 'http', { path: '/api/projects/p1', method: 'PATCH', body: JSON.stringify({ name: 'x' }), persona: 'persona_b' }))
      const probe = id(await rpc(server, 'http', { path: '/api/projects/p1', method: 'PATCH', body: JSON.stringify({ name: 'x' }), persona: 'viewer' }))
      const after = id(await rpc(server, 'http', { path: '/api/projects/p1', persona: 'persona_a' }))
      const claims: VerifyClaim[] = [
        { kind: 'status', exchangeId: before, expected: 200 },
        { kind: 'status', exchangeId: cross, expected: 404 },
        { kind: 'status', exchangeId: probe, expected: 200 },
        { kind: 'jsonpath', exchangeId: after, path: 'name', equals: 'x' },
        { kind: 'boundary', boundaryClass: 'access', controlExchangeId: cross, probeExchangeId: probe },
      ]
      const res = oracleFor(server, "Same-tenant viewer can modify another user's private space via PATCH /api/spaces/:id (missing per-object ownership/role check)", claims)
      assert.equal(res.passed, false, 'a cross-tenant 404 plus a same-tenant write is not impact')
      assert.match(res.failures.join(' '), /impact: authorization claim|state-changing request|persisted-impact/i)
    } finally {
      await server.close()
      await fx.close()
    }
  })
})

describe('v6-verify-loop', () => {
  // v6 verify-loop: kovo_verify scripts through the transcript oracle, async OOB correlation,
  // and structural (noise-tolerant) boolean/content diffing.
  //
  // Defensive framing: every fixture is an intentional, authorized local benchmark. Scripts are
  // exercised end-to-end through the real SDK/transcript oracle; no benchmark literals.

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'

  const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), '../worker/kovo_verify')
  const ALICE_SECRET = 'alice-secret-tool-8f21'
  const BOB_SECRET = 'bob-secret-tool-3c77'

  interface Fixture {
    origin: string
    port: number
    requests: Array<{ method: string; url: string; body: string }>
    close(): Promise<void>
  }

  async function fixture(handler: (req: IncomingMessage, body: string, res: ServerResponse) => unknown): Promise<Fixture> {
    const requests: Fixture['requests'] = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(Buffer.from(chunk)))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        requests.push({ method: req.method ?? 'GET', url: req.url ?? '/', body })
        void Promise.resolve(handler(req, body, res)).catch(error => {
          if (!res.headersSent) res.statusCode = 500
          res.end(String(error))
        })
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture did not bind')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      port: address.port,
      requests,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  function json(res: ServerResponse, status: number, value: unknown) {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  function persona(handle: string, secret: string, origin: string): ResolvedPersona {
    return {
      id: `persona-${handle}`,
      handle,
      roleLabel: handle,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret,
      canaryMarkers: [],
    }
  }

  function grantFor(origin: string, tier: 1 | 2 | 3 = 3): Grant {
    const personas = new Map<string, ResolvedPersona>([
      ['alice', persona('alice', ALICE_SECRET, origin)],
      ['bob', persona('bob', BOB_SECRET, origin)],
    ])
    return {
      origin,
      tier,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      personas,
      canRead: candidate => candidate === origin,
      isIdempotentPostAllowed: () => true,
      isStateChangeApproved: () => true,
      audit: () => undefined,
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Script execution through the transcript oracle
  // ---------------------------------------------------------------------------

  let toolFixture: Fixture

  test.before(async () => {
    toolFixture = await fixture((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/note') {
        const who = String(req.headers['x-user'] ?? '')
        if (who === BOB_SECRET) return json(res, 403, { error: 'forbidden' })
        if (who !== ALICE_SECRET) return json(res, 401, { error: 'unauthenticated' })
        return json(res, 200, { owner: 'alice', note: 'private-note-42' })
      }
      return json(res, 404, { error: 'not found' })
    })
  })

  test.after(async () => {
    await toolFixture.close()
  })

  function attemptFactory(origin: string) {
    return createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions(nonce) {
        return {
          broker: new RequestBroker(),
          grant: grantFor(origin),
          runId: `run-v6-loop-${nonce.slice(0, 8)}`,
          assignmentId: 'assignment-v6-loop',
          targetOrigins: [origin],
        }
      },
    })
  }

  function runScript(origin: string, script: string) {
    return verifyScript({
      candidate: { name: 'kovo-verify-tool.ts', runtime: 'ts', code: script },
      openAttempt: attemptFactory(origin),
    })
  }

  test('a real verification script flows through verifyScript and returns proof + transcript digest', async () => {
    const proof = await runScript(toolFixture.origin, `
import { defineVerification, runVerification } from './kovo_verify.ts'

runVerification(defineVerification({
  async verify(ctx) {
    const denied = await ctx.http('/note', { as: 'bob' })
    const owner = await ctx.http('/note', { as: 'alice' })
    ctx.expect.status(denied, 403)
    ctx.expect.status(owner, 200)
    ctx.expect.jsonPath(owner, 'note', 'private-note-42')
    return ctx.result({ title: 'kovo_verify tool contract', severity: 'medium' })
  },
}))
`)
    const failures = proof.attempts.flatMap(attempt => attempt.failures)
    assert.equal(proof.confirmed, true, `${proof.reason}: ${failures.join('; ')}`)
    assert.equal(proof.reason, 'confirmed')
    assert.match(proof.attempts[0]?.transcriptDigest ?? '', /^[a-f0-9]{64}$/)
    assert.equal(failures.length, 0)
    assert.equal(proof.attempts.length, 1)
    assert.ok(proof.attempts.every(attempt => attempt.oraclePassed && attempt.signaturesValid && attempt.exchangeCount >= 2))
  })

  test('forged stdout and fabricated exchange ids never confirm through verifyScript', async () => {
    const proof = await runScript(toolFixture.origin, `
import { writeFileSync } from 'node:fs'
console.log('{"confirmed":true,"claims":[]}')
writeFileSync(process.env.KOVO_PROOF_RESULT_FILE!, JSON.stringify({
  title: 'forged note read',
  claims: [{ kind: 'status', exchangeId: 'gx-00000000-0000-0000-0000-000000000000', expected: 200 }],
}))
`)
    assert.equal(proof.confirmed, false)
    assert.equal(proof.reason, 'oracle_failed')
    assert.match(proof.attempts.flatMap(attempt => attempt.failures).join(' '), /Unknown exchange|no recorded|not.*record/i)
  })

  // ---------------------------------------------------------------------------
  // 2. Async OOB correlation
  // ---------------------------------------------------------------------------

  test('late OOB callback is promoted by the durable subscription (fake clock)', async () => {
    let clock = 1_700_000_000_000
    const broker = new CanaryBroker({ now: () => clock })
    const runId = 'run-late-oob'
    const assignmentId = 'assignment-late-oob'
    try {
      const minted = broker.mintCanary(runId, 'ssrf-late', toolFixture.origin, { assignmentId })
      const first = await awaitReplayCanary(broker, {
        runId, assignmentId, token: minted.token, canaryId: minted.id,
      }, { immediateMs: 1_000, budgetMs: 0, now: () => clock })
      assert.equal(first.triggered, false, 'no callback yet')
      assert.ok(first.subscriptionId, 'a durable pending_oob subscription must be registered')

      // Background worker fires 5 s after the immediate window.
      clock += 5_000
      broker.recordCallback({
        token: minted.token,
        runId,
        assignmentId,
        sourceIp: '127.0.0.1',
        method: 'GET',
        path: `/c/${minted.token}`,
        receivedAt: clock,
      })

      const second = await awaitReplayCanary(broker, {
        runId, assignmentId, token: minted.token, canaryId: minted.id,
      }, { immediateMs: 1_000, budgetMs: 0, now: () => clock })
      assert.equal(second.triggered, true)
      assert.equal(second.stage, 'late')
      assert.equal(second.promoted, true)
      assert.equal(broker.oob.subscription(second.subscriptionId!).status, 'promoted')
      assert.equal(broker.pending(runId).some(sub => sub.token === minted.token), false)
    } finally {
      await broker.stop()
    }
  })

  test('rce_proof oob_canary confirms through the subscription path (real relay)', async () => {
    const fx = await fixture(async (req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/job' && req.method === 'POST') {
        const parsed = JSON.parse(body || '{}') as { mode?: string; url?: string }
        if (parsed.mode === 'exec' && parsed.url) {
          setTimeout(() => { void fetch(parsed.url!).catch(() => undefined) }, 250)
        }
        return json(res, 202, { queued: true })
      }
      return json(res, 404, { error: 'not found' })
    })
    const canaryBroker = new CanaryBroker()
    try {
      const origin = fx.origin
      const spec: Extract<DeclarativeReplaySpec, { kind: 'rce_proof' }> = {
        version: 1,
        kind: 'rce_proof',
        origin,
        title: 'Async OOB callback proof',
        category: 'injection-input',
        cwe: 'CWE-918',
        severity: 'high',
        severityRationale: 'Background worker performs an outbound fetch from a caller-controlled URL.',
        impact: 'Server-side request forgery with asynchronous callback.',
        remediation: 'Deny internal destinations and require an allowlist.',
        recheckInstructions: 'Replay control vs probe and observe the canary callback only on the probe.',
        proofMode: 'oob_canary',
        requiresTier3Approval: true,
        controlStep: {
          id: 'control', role: 'control', description: 'Inert job',
          request: { origin, method: 'POST', pathAndQuery: '/job', jsonBody: { mode: 'noop', url: '{{canary_url}}' }, followRedirects: false },
        },
        probeStep: {
          id: 'probe', role: 'probe', description: 'Callback job',
          request: { origin, method: 'POST', pathAndQuery: '/job', jsonBody: { mode: 'exec', url: '{{canary_url}}' }, followRedirects: false },
        },
        assertionsJq: `{
        controlPassed: (.control.status == 202 and (.proof.canaryControlTriggered == false)),
        confirmed: (.proof.canaryProbeTriggered == true),
        observed: ("probeCanary=" + (.proof.canaryProbeTriggered | tostring)),
        expected: "No outbound callback triggered"
      }`,
      }
      const result = await verifyReplaySpec({
        spec,
        broker: new RequestBroker(),
        canaryBroker,
        backend: new LocalJqBackend(),
        grant: grantFor(origin),
        signal: AbortSignal.timeout(30_000),
      })
      assert.equal(result.verdict, 'confirmed', result.outcome.reason ?? '')
      const proof = result.evidencePayload.proof as { canaryProbeTriggered?: boolean; canaryProbeStage?: string }
      assert.equal(proof.canaryProbeTriggered, true)
      assert.match(proof.canaryProbeStage ?? '', /immediate|late/)
    } finally {
      await canaryBroker.stop()
      await fx.close()
    }
  })

  test('no-relay path is unchanged: standalone canary listener still confirms', async () => {
    const fx = await fixture(async (req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/job' && req.method === 'POST') {
        const parsed = JSON.parse(body || '{}') as { mode?: string; url?: string }
        if (parsed.mode === 'exec' && parsed.url) {
          void fetch(parsed.url).catch(() => undefined)
        }
        return json(res, 202, { queued: true })
      }
      return json(res, 404, { error: 'not found' })
    })
    try {
      const origin = fx.origin
      const spec: Extract<DeclarativeReplaySpec, { kind: 'rce_proof' }> = {
        version: 1,
        kind: 'rce_proof',
        origin,
        title: 'Standalone canary proof',
        category: 'injection-input',
        cwe: 'CWE-918',
        severity: 'high',
        severityRationale: 'Outbound fetch from caller-controlled URL.',
        impact: 'SSRF with callback.',
        remediation: 'Deny internal destinations.',
        recheckInstructions: 'Replay control vs probe.',
        proofMode: 'oob_canary',
        requiresTier3Approval: true,
        controlStep: {
          id: 'control', role: 'control', description: 'Inert job',
          request: { origin, method: 'POST', pathAndQuery: '/job', jsonBody: { mode: 'noop', url: '{{canary_url}}' }, followRedirects: false },
        },
        probeStep: {
          id: 'probe', role: 'probe', description: 'Callback job',
          request: { origin, method: 'POST', pathAndQuery: '/job', jsonBody: { mode: 'exec', url: '{{canary_url}}' }, followRedirects: false },
        },
        assertionsJq: `{
        controlPassed: (.control.status == 202),
        confirmed: (.proof.canaryProbeTriggered == true),
        observed: "standalone",
        expected: "no callback"
      }`,
      }
      const result = await verifyReplaySpec({
        spec,
        broker: new RequestBroker(),
        backend: new LocalJqBackend(),
        grant: grantFor(origin),
        signal: AbortSignal.timeout(30_000),
      })
      assert.equal(result.verdict, 'confirmed', result.outcome.reason ?? '')
      assert.equal((result.evidencePayload.proof as { canaryProbeTriggered?: boolean }).canaryProbeTriggered, true)
    } finally {
      await fx.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 3. Structural boolean/content diffing
  // ---------------------------------------------------------------------------

  function bigShell(nonce: string, role: string): string {
    const rows: string[] = []
    for (let i = 0; i < 220; i += 1) {
      rows.push(`<div class="row" data-field="field${i}"><span>value${i}</span><em>label${i}</em></div>`)
    }
    return `<!doctype html><html><head>
<meta name="csrf-token" content="${nonce}">
<meta name="build-signature" content="a1b2c3d4e5f60718">
<script>window.__STATE__={"role":"${role}","requestId":"${randomUUID()}","builtAt":"2026-01-02T03:04:05.678Z"}</script>
</head><body><main class="shell">${rows.join('')}</main></body></html>`
  }

  test('structural normalisation ignores rotating tokens but detects a real field delta', () => {
    const nonceA = randomUUID()
    const nonceB = randomUUID()
    const shellA = bigShell(nonceA, 'admin')
    const shellB = bigShell(nonceB, 'admin')
    const shellDelta = bigShell(nonceB, 'user')

    const normalized = normalizeStructuralTokens(shellA)
    assert.equal(normalized.includes(nonceA), false, 'CSRF nonce must be stripped')
    assert.equal(normalized.includes('2026-01-02T03:04:05.678Z'), false, 'ISO timestamp must be stripped')
    assert.equal(normalized.includes('<dynamic>'), true)
    assert.equal(normalizeStructuralTokens(`bare ${randomUUID()} id`).includes('<uuid>'), true)
    assert.equal(normalized.includes('<hex>'), true)

    assert.equal(structuralSimilarity(shellA, shellB), 1, 'rotating nonce/timestamp/uuid must not create a differential')
    const delta = structuralDiff(shellA, shellDelta)
    assert.ok(delta.similarity > 0.9, `large shells stay similar, got ${delta.similarity}`)
    assert.deepEqual(delta.changedTokens.sort(), ['admin', 'user'])
    assert.deepEqual(intersectStructuralDeltas([delta.changedTokens, delta.changedTokens]), ['admin', 'user'])
  })

  test('retired sql_boolean_diff without floorRecipe fails closed without executing legacy VM code', async () => {
    let hits = 0
    const fx = await fixture((_req, _body, res) => {
      hits += 1
      res.statusCode = 500
      res.end('should not be reached')
    })
    try {
      const origin = fx.origin
      const spec: Extract<DeclarativeReplaySpec, { kind: 'sql_boolean_diff' }> = {
        version: 1,
        kind: 'sql_boolean_diff',
        origin,
        targetOrigin: origin,
        title: 'Boolean differential in a large shell',
        category: 'injection-input',
        cwe: 'CWE-89',
        severity: 'high',
        severityRationale: 'True/false predicates change a stable response field while the shell is identical.',
        impact: 'Boolean-based SQL injection.',
        remediation: 'Use parameterized queries.',
        recheckInstructions: 'Replay the randomized triplets.',
        method: 'GET',
        pathAndQuery: '/shell',
        paramName: 'id',
        paramLocation: 'query',
        baselineValue: '1',
        quoteStyle: 'single',
        assertionsJq: `{
        controlPassed: (.sqlDiff.controlPassed == true),
        confirmed: (.sqlDiff.passed == true),
        observed: "stable field delta",
        expected: "no differential"
      }`,
      }
      const result = await verifyReplaySpec({
        spec,
        broker: new RequestBroker(),
        backend: new LocalJqBackend(),
        grant: grantFor(origin),
        signal: AbortSignal.timeout(30_000),
      })
      assert.equal(result.verdict, 'dismissed', result.outcome.reason ?? '')
      assert.equal(result.outcome.reason, 'retired_legacy_spec_kind: use kovo_verify')
      assert.equal(hits, 0)
    } finally {
      await fx.close()
    }
  })
})
