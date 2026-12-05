/**
 * `persona-auth.ts` facade contract after the auth-strategy split: the facade keeps exactly its historical
 * runtime exports, each re-export is the very binding owned by its `persona-auth-*.ts` sub-module (no copies),
 * and the extracted strategies / refreshers still run through the manager-owned primitives (facade MFA copy,
 * `PersonaAuthError` identity, run-refresher host).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as facade from '../src/server/boundary/auth/persona-auth.ts'
import * as browser from '../src/server/boundary/auth/persona-auth-browser.ts'
import * as cookies from '../src/server/boundary/auth/persona-auth-cookies.ts'
import * as login from '../src/server/boundary/auth/persona-auth-login.ts'
import * as refresh from '../src/server/boundary/auth/persona-auth-refresh.ts'
import * as tokens from '../src/server/boundary/auth/persona-auth-tokens.ts'
import * as types from '../src/server/boundary/auth/persona-auth-types.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

/** Runtime (value) exports of `persona-auth.ts` before the split — the facade must keep exactly these. */
const FACADE_VALUE_EXPORTS = [
  'PersonaAuthError',
  'PersonaAuthManager',
  'PersonaSessionCloneImpl',
  'PersonaSessionPool',
  'buildFormChromiumLaunchOptions',
  'classifyAddress',
  'cookieRecordsFromHeader',
  'createPinnedLookup',
  'decodeClerkPublishableKey',
  'detectSessionExpiry',
  'extractSupabaseConfigFromText',
  'fingerprintLoginShell',
  'formChromiumLaunchArgs',
  'formatChromiumSandboxError',
  'generateTotp',
  'importHar',
  'importStorageState',
  'isChromiumSandboxFailure',
  'isClerkCredentialHost',
  'isHostInScope',
  'isHostedSupabaseHost',
  'isInsecureNoSandboxEnabled',
  'isOriginInScope',
  'isSupabaseCredentialHost',
  'launchDefaultChromium',
  'launchPlaywrightChromium',
  'normalizeTotpSeed',
  'personaPoolKey',
  'reauthSucceeded',
  'registrableDomain',
  'scanJwtCandidatesLinear',
]

test('persona-auth facade keeps its exact runtime export surface', () => {
  assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
})

test('every moved facade export is the sub-module binding itself (re-export, never a copy)', () => {
  const owners: Array<[string, Record<string, unknown>]> = [
    ['PersonaAuthError', types],
    ['decodeClerkPublishableKey', tokens],
    ['generateTotp', tokens],
    ['normalizeTotpSeed', tokens],
    ['isHostInScope', cookies],
    ['isOriginInScope', cookies],
    ['PersonaSessionPool', refresh],
    ['PersonaSessionCloneImpl', refresh],
    ['personaPoolKey', refresh],
    ['isClerkCredentialHost', login],
    ['formChromiumLaunchArgs', browser],
    ['buildFormChromiumLaunchOptions', browser],
    ['launchDefaultChromium', browser],
  ]
  const facadeExports = facade as unknown as Record<string, unknown>
  for (const [name, owner] of owners) {
    assert.equal(typeof owner[name], 'function', `${name} must be owned by its sub-module`)
    assert.equal(
      facadeExports[name],
      owner[name],
      `${name} must be re-exported by identity from its sub-module`,
    )
  }
})

test('credential-response guard renders the caller-supplied MFA copy and ignores benign MFA schema fields', () => {
  const copy = (email: string) => `mfa-copy:${email}`
  assert.throws(
    () =>
      tokens.checkResponseForCaptchaOrMfa(
        '{"status":"needs_second_factor"}',
        'https://app.example',
        'a@app.example',
        copy,
      ),
    err =>
      err instanceof facade.PersonaAuthError &&
      err.code === 'MFA_REQUIRED' &&
      err.message === 'mfa-copy:a@app.example',
  )
  assert.throws(
    () =>
      tokens.checkResponseForCaptchaOrMfa(
        'cf-turnstile challenge',
        'https://app.example',
        'a@app.example',
        copy,
      ),
    err => err instanceof facade.PersonaAuthError && err.code === 'CAPTCHA_DETECTED',
  )
  assert.doesNotThrow(() =>
    tokens.checkResponseForCaptchaOrMfa(
      '{"mfa_enabled":false,"two_factor":null}',
      'https://app.example',
      'a@app.example',
      copy,
    ),
  )
})

test('extracted Clerk strategy still raises the facade-owned MFA remediation copy through the manager', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-split-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const targetOrigin = 'https://app.split.example'
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Split Facade',
    seeds: [targetOrigin],
    environment: 'public',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'split_user',
    roleLabel: 'User',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: {
      adapter: 'clerk',
      email: 'split@app.split.example',
      loginUrl: 'https://clerk.split.example',
    },
    secret: 'Password123!',
    canaryMarkers: [],
  })
  const manager = new facade.PersonaAuthManager({
    fetchImpl: async () =>
      new Response(JSON.stringify({ response: { status: 'needs_second_factor' } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, persona.id),
    err =>
      err instanceof facade.PersonaAuthError &&
      err.code === 'MFA_REQUIRED' &&
      err.message.includes('Clerk __client cookie (auto-refresh)'),
  )
})

test('run-refresher delegates route through the manager host before touching storage', async () => {
  const manager = new facade.PersonaAuthManager()
  const unusedStorage = {} as unknown as Store
  await assert.rejects(
    manager.bootstrapEphemeralRunSessions(unusedStorage, {
      scopeId: '  ',
      projectId: 'p',
      approvedPersonaIds: [],
    }),
    err => err instanceof facade.PersonaAuthError && err.code === 'AUTH_FAILED',
  )
  assert.deepEqual(await manager.startRunRefreshers(unusedStorage, 'run-split', 'p', []), [])
  manager.stopAll()
})
