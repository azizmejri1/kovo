/**
 * `verify-support.ts` facade split: the auth parsers and the ScopedBrowser adapter live in sibling modules,
 * and the facade keeps re-exporting the exact same runtime bindings while it still owns the run/grant registry.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import * as auth from '../src/server/verify/script/verify-support-auth.ts'
import * as browser from '../src/server/verify/script/verify-support-browser.ts'
import * as facade from '../src/server/verify/script/verify-support.ts'

test('facade re-exports the auth helpers as the identical bindings', () => {
  for (const name of [
    'buildHostAuthPlacement',
    'parseCapabilityArg',
    'parseVerifyAuthMutation',
    'resolvePersonaAuthKind',
  ] as const) {
    assert.equal(facade[name], auth[name], `${name} must be re-exported unchanged`)
  }
  assert.equal(
    'createScopedBrowserVerifyDriver' in facade,
    false,
    'the adapter factory stays internal to the facade',
  )
})

test('authMutation validation keeps synthetic passthrough and persona fail-closed behavior', () => {
  assert.equal(facade.parseVerifyAuthMutation(undefined, undefined), undefined)
  assert.deepEqual(
    facade.parseVerifyAuthMutation({ kind: 'synthetic_invalid_bearer' }, undefined),
    {
      kind: 'synthetic_invalid_bearer',
    },
  )
  assert.deepEqual(
    facade.parseVerifyAuthMutation(
      { kind: 'synthetic_invalid_api_key', headerName: ' X-Api-Key ' },
      undefined,
    ),
    { kind: 'synthetic_invalid_api_key', headerName: 'X-Api-Key' },
  )
  assert.throws(
    () => facade.parseVerifyAuthMutation({ kind: 'claim_swap' }, undefined),
    /approved persona/,
  )
  assert.throws(
    () => facade.parseVerifyAuthMutation({ kind: 'nope' }, 'p1'),
    /Unsupported authMutation/,
  )
})

test('host auth placement classifies a bearer wire header and ignores csrf headers', () => {
  const placement = facade.buildHostAuthPlacement({
    injectedAuthHeaders: { Authorization: 'Bearer host-minted', 'X-CSRF-Token': 'c' },
  })
  assert.equal(placement.personaAuthKind, 'bearer')
  assert.equal(placement.mixed, false)
  assert.deepEqual(placement.wireAuthHeaders, ['authorization'])
  assert.equal(placement.capabilityAuthInjected, true)
  assert.equal(Object.isFrozen(placement), true)
})

test('registry-backed driver resolution wraps the bound ScopedBrowser read-only', async () => {
  const visits: Array<Record<string, unknown>> = []
  const scoped: browser.ScopedBrowserLike = {
    async visitPage(req) {
      visits.push(req)
      return {
        finalUrl: '',
        title: 'T',
        status: null,
        domSnippet: '<p>ok</p>',
        attestedSinks: ['sink-a'],
        attestation: { verified: true, attestedSinks: ['sink-b'] },
        canaryCheck: { token: 'tok', triggered: true, attested: true },
      }
    },
  }
  const tier0 = { tier: 0 } as unknown as Grant
  const tier1 = { tier: 1 } as unknown as Grant
  facade.registerScopedBrowserForRun('split-run', scoped)
  try {
    assert.equal(
      facade.resolveScopedBrowserDriverForVerify({
        grant: tier0,
        runId: 'split-run',
        assignmentId: 'a1',
      }),
      undefined,
    )
    const driver = facade.resolveScopedBrowserDriverForVerify({
      grant: tier1,
      runId: 'split-run',
      assignmentId: 'a1',
    })
    assert.ok(driver)
    const page = await driver.open(
      {
        url: 'http://app.test/x?y=1',
        origin: 'http://app.test',
        personaHandle: null,
        headers: {},
        timeoutMs: 1000,
      },
      new AbortController().signal,
    )
    assert.deepEqual(page, {
      status: 200,
      url: 'http://app.test/x?y=1',
      html: '<p>ok</p>',
      title: 'T',
      executedSentinels: ['sink-a', 'sink-b', 'tok'],
    })
    assert.equal(visits[0]?.pathAndQuery, '/x?y=1')
    assert.equal(visits[0]?.readOnlyMode, true)
  } finally {
    facade.unregisterScopedBrowserForRun('split-run')
  }
  assert.equal(
    facade.resolveScopedBrowserDriverForVerify({
      grant: tier1,
      runId: 'split-run',
      assignmentId: 'a1',
    }),
    undefined,
  )
})
