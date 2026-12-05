import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { test } from 'node:test'
import * as custodyIndex from '../src/server/boundary/custody/index.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import * as browserSession from '../src/server/boundary/custody/vault-browser-session.ts'
import * as bundle from '../src/server/boundary/custody/vault-bundle.ts'
import * as credentialFiles from '../src/server/boundary/custody/vault-credential-files.ts'
import * as secretNeedles from '../src/server/boundary/custody/vault-secret-needles.ts'
import * as types from '../src/server/boundary/custody/vault-types.ts'

/** Runtime (value) export surface of the persona vault facade; importers depend on every name. */
const FACADE_VALUE_EXPORTS = [
  'MIN_GENERIC_COOKIE_NEEDLE_LENGTH',
  'MIN_PERSONA_SECRET_NEEDLE_LENGTH',
  'MIN_PRIMARY_SECRET_NEEDLE_LENGTH',
  'assertOriginsWithinProjectScope',
  'buildPersonaBrowserAttachment',
  'buildPersonaHeader',
  'buildPersonaSecretNeedles',
  'buildSessionFromBrowserBundle',
  'bundleSecrets',
  'createBrowserSessionPersona',
  'createProjectPersona',
  'createSecretNeedleBuilder',
  'deletePersonaCredentialFiles',
  'deleteProjectPersona',
  'extractBrowserBundleSecrets',
  'extractScrubbableCookieMapNeedles',
  'frameForSessionOrigin',
  'isAcceptablePrimarySecretNeedle',
  'isAcceptableSecretNeedle',
  'isAuthRelevantCookieName',
  'isBrowserSessionConfig',
  'isHighEntropySecretValue',
  'isPersonaRevoked',
  'isScrubbableCookieNeedle',
  'isSessionExpired',
  'listProjectPersonas',
  'normalizeBrowserStorageBundle',
  'normalizeClerkClientCookie',
  'normalizePersonaBundle',
  'normalizePlaywrightStorageState',
  'originMatchesAttachment',
  'personaRevocationEpoch',
  'personaSecrets',
  'readBrowserSessionCredentialFile',
  'readLoginCredentialFile',
  'readProjectPersonaLoginConfig',
  'refreshPersonaSecret',
  'refreshPersonaSession',
  'resolveRunPersonas',
  'revokePersona',
  'storageHydrationScript',
  'updateBrowserSessionPersona',
  'updateProjectPersona',
  'writeBrowserSessionCredentialFile',
  'writePersonaSessionFile',
  'writeProjectPersonaLoginConfig',
]

test('vault facade keeps its exact runtime export surface', () => {
  assert.deepEqual(Object.keys(vault).sort(), [...FACADE_VALUE_EXPORTS].sort())
  for (const name of FACADE_VALUE_EXPORTS) {
    assert.equal(
      (custodyIndex as Record<string, unknown>)[name],
      (vault as Record<string, unknown>)[name],
      name,
    )
  }
})

test('every facade re-export is the identical binding from exactly one sub-module', () => {
  const subModules: Record<string, Record<string, unknown>> = {
    types,
    bundle,
    credentialFiles,
    secretNeedles,
    browserSession,
  }
  for (const name of FACADE_VALUE_EXPORTS) {
    const owners = Object.entries(subModules).filter(([, mod]) => name in mod)
    assert.ok(owners.length <= 1, `${name} is exported by ${owners.map(([key]) => key).join(', ')}`)
    if (owners.length === 1) {
      assert.equal(owners[0]![1][name], (vault as Record<string, unknown>)[name], name)
    }
  }
})

test('split modules interoperate: sanitized bundle cookies become scrub needles', () => {
  const sessionValue = randomBytes(24).toString('hex')
  const normalized = vault.normalizePersonaBundle({
    cookies: [{ name: 'session', value: sessionValue, domain: 'app.example.test', path: '/' }],
    headers: { 'X-Benign-Canary': 'plain' },
  })
  assert.ok(normalized)
  assert.equal(normalized.cookies?.[0]?.path, '/')
  assert.ok(vault.bundleSecrets(normalized).includes(sessionValue))
  const frame = vault.frameForSessionOrigin(
    {
      headerType: 'cookie',
      headerName: 'session',
      value: sessionValue,
      adapterUsed: 'test',
      bundle: normalized,
    },
    ['https://app.example.test'],
    'https://app.example.test',
  )
  assert.equal(frame?.cookies[0]?.value, sessionValue)
})

test('facade-local revocation epochs stay run-scoped', () => {
  const runId = `run-${randomBytes(4).toString('hex')}`
  assert.equal(vault.personaRevocationEpoch(runId, 'alice'), 0)
  assert.equal(vault.revokePersona(runId, 'alice'), 1)
  assert.equal(vault.isPersonaRevoked(runId, 'alice', 0), true)
  assert.equal(vault.isPersonaRevoked(runId, 'alice', 1), false)
  assert.equal(vault.personaRevocationEpoch(runId, 'bob'), 0)
})
