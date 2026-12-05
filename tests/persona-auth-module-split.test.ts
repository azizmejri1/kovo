/**
 * `persona-auth.ts` trim: the manager is a facade subclass over `PersonaAuthManagerBase`, and the JSON, Clerk
 * `__client` cookie, and Supabase strategies run as `persona-auth-*.ts` functions over `PersonaAuthStrategyDeps`
 * plus facade-owned host inputs (the rejection pattern / provider discovery host). These cases drive the
 * extracted seams with fake deps: binding identity, the shared exact-origin allowlist helper, the hoisted JSON
 * bearer refresh loop, and the injected Clerk rejection pattern.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as facade from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaAuthManagerBase } from '../src/server/boundary/auth/persona-auth-manager-base.ts'
import { clerkClientCookieLoginStrategy } from '../src/server/boundary/auth/persona-auth-clerk-client.ts'
import { isExactAllowlistedOrigin } from '../src/server/boundary/auth/persona-auth-cookies.ts'
import { jsonLoginStrategy } from '../src/server/boundary/auth/persona-auth-json.ts'
import * as provider from '../src/server/boundary/auth/persona-auth-supabase.ts'
import type {
  PersonaAuthStrategyDeps,
  ValidatedCredentialTarget,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { globalKillSwitch } from '../src/server/kill-switch.ts'

const ORIGIN = 'https://app.split.example'

interface FetchCall {
  url: string
  body: string
}

function jwt(payload: Record<string, unknown>): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${enc({ alg: 'none' })}.${enc(payload)}.sig`
}

function fakeDeps(respond: (url: string, call: number) => Response): {
  deps: PersonaAuthStrategyDeps
  calls: FetchCall[]
} {
  const calls: FetchCall[] = []
  const deps: PersonaAuthStrategyDeps = {
    killSwitch: globalKillSwitch,
    timeoutMs: 5_000,
    resolveHost: async () => ['93.184.216.34'],
    launchBrowser: async () => {
      throw new Error('browser not used')
    },
    launchBrowserSession: undefined,
    clerkRefreshSec: 35,
    mfaAbortMessage: email => `mfa:${email}`,
    assertCredentialTarget: async rawUrl =>
      ({
        url: new URL(rawUrl),
        addresses: [],
        exactAllowlisted: true,
      }) as ValidatedCredentialTarget,
    credentialFetch: async (url, init) => {
      calls.push({ url, body: typeof init.body === 'string' ? init.body : '' })
      return respond(url, calls.length)
    },
    finishSession: (sessionPath, session, persist) => {
      if (persist && sessionPath) recordSessionWrite(sessionPath, session)
      return session
    },
    browserHostSafety: async () => ({ safe: true, addresses: [] }),
    createFormLoopbackProxy: async () => {
      throw new Error('proxy not used')
    },
    inspectTargetOrigin: async () => ({ clerkFapiOrigin: null }),
    resolveBrowserRefresherHostInputs: () => {
      throw new Error('refresher inputs not used')
    },
  }
  return { deps, calls }
}

const sessionWrites = new Map<string, unknown>()
function recordSessionWrite(path: string, session: unknown): void {
  sessionWrites.set(path, session)
}

function persona(sessionPath: string, allowlist: readonly string[] = [ORIGIN]): ResolvedPersona {
  return {
    id: 'p-1',
    handle: 'split_user',
    originAllowlist: [...allowlist],
    sessionPath,
  } as unknown as ResolvedPersona
}

test('facade manager extends the base layer and re-exports provider host helpers by identity', () => {
  const manager = new facade.PersonaAuthManager()
  try {
    assert.ok(manager instanceof PersonaAuthManagerBase)
    assert.equal(manager.getKillSwitch(), globalKillSwitch)
    assert.equal(manager.cloneSession('nobody'), null)
  } finally {
    manager.stopAll()
  }
  assert.equal(facade.isHostedSupabaseHost, provider.isHostedSupabaseHost)
  assert.equal(facade.isSupabaseCredentialHost, provider.isSupabaseCredentialHost)
  assert.equal(facade.isHostedSupabaseHost('https://abcdefgh.supabase.co'), true)
  assert.equal(facade.isHostedSupabaseHost('https://abcdefgh.supabase.co.evil.example'), false)
})

test('exact allowlisted origin matches scheme, host, and port and ignores malformed entries', () => {
  const allowlist = ['not a url', 'https://app.example.com', 'http://127.0.0.1:8080']
  assert.equal(isExactAllowlistedOrigin('https://app.example.com', allowlist), true)
  assert.equal(isExactAllowlistedOrigin('http://127.0.0.1:8080', allowlist), true)
  assert.equal(isExactAllowlistedOrigin('http://app.example.com', allowlist), false)
  assert.equal(isExactAllowlistedOrigin('http://127.0.0.1:8081', allowlist), false)
  assert.equal(isExactAllowlistedOrigin('https://sub.app.example.com', allowlist), false)
  assert.equal(isExactAllowlistedOrigin('https://app.example.com', []), false)
})

test('JSON strategy mints a bearer session and its hoisted refresh loop rotates the refresh token', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-json-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sessionPath = join(dir, 'session.json')
  const exp = Math.floor(Date.now() / 1000) + 3_600
  const first = jwt({ sub: 'u', exp })
  const second = jwt({ sub: 'u', exp: exp + 60 })
  const { deps, calls } = fakeDeps((url, n) => {
    if (n === 1) return Response.json({ access_token: first, refresh_token: 'r-1' })
    assert.equal(url, `${ORIGIN}/api/auth/refresh`)
    return Response.json({ access_token: second, refresh_token: 'r-2' })
  })
  const config = {
    adapter: 'json',
    loginUrl: `${ORIGIN}/api/auth/login`,
    refreshUrl: `${ORIGIN}/api/auth/refresh`,
  } as unknown as PersonaLoginConfig
  const result = await jsonLoginStrategy(
    deps,
    persona(sessionPath),
    config,
    'u@split.example',
    'pw-1',
    ORIGIN,
    undefined,
    null,
    true,
    'run-json',
  )
  assert.equal(result.adapterUsed, 'json')
  assert.equal(result.headerType, 'bearer')
  assert.equal(result.session?.value, first)
  assert.equal(result.expiresAt, exp * 1000)
  assert.equal(sessionWrites.get(sessionPath) !== undefined, true)
  assert.equal(typeof result.refresh, 'function')
  assert.equal(typeof result.refreshIntervalSec, 'number')

  await result.refresh!()
  assert.equal(calls.length, 2)
  assert.deepEqual(JSON.parse(calls[1]!.body), { refresh_token: 'r-1' })
  const persisted = JSON.parse(readFileSync(sessionPath, 'utf8')) as {
    value?: string
    adapterUsed?: string
  }
  assert.equal(persisted.value, second)
  assert.equal(persisted.adapterUsed, 'json')
})

test('JSON strategy without a refresh URL returns no refresh loop and persist=false skips the session write', async () => {
  const token = jwt({ sub: 'u', exp: Math.floor(Date.now() / 1000) + 600 })
  const { deps } = fakeDeps(() => Response.json({ data: { accessToken: token } }))
  const sessionPath = join(tmpdir(), `kovo-persona-json-none-${process.pid}.json`)
  const result = await jsonLoginStrategy(
    deps,
    persona(sessionPath),
    { adapter: 'json' } as unknown as PersonaLoginConfig,
    'u@split.example',
    'pw-1',
    ORIGIN,
    undefined,
    null,
    false,
  )
  assert.equal(result.session?.value, token)
  assert.equal(result.refresh, undefined)
  assert.equal(sessionWrites.has(sessionPath), false)
})

test('Clerk __client strategy classifies a failed lookup through the injected rejection pattern', async () => {
  const fapi = 'https://clerk.app.split.example'
  const allowlist = [ORIGIN, fapi]
  const config = { adapter: 'clerk_client', loginUrl: fapi } as unknown as PersonaLoginConfig
  const run = (pattern: RegExp) => {
    const { deps, calls } = fakeDeps(() =>
      Response.json({ errors: [{ message: 'zz-lookup-marker' }] }, { status: 400 }),
    )
    const pending = clerkClientCookieLoginStrategy(
      deps,
      pattern,
      persona('', allowlist),
      config,
      '__client=abc123',
      ORIGIN,
    )
    return { pending, calls }
  }
  const matched = run(/zz-lookup-marker/)
  await assert.rejects(
    matched.pending,
    err => err instanceof facade.PersonaAuthError && err.code === 'INVALID_CREDENTIALS',
  )
  assert.equal(matched.calls[0]?.url, `${fapi}/v1/client`)
  await assert.rejects(
    run(/never-matches/).pending,
    err => err instanceof facade.PersonaAuthError && err.code === 'AUTH_FAILED',
  )
})
