import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import * as facade from '../src/server/redact.ts'
import * as heuristic from '../src/server/core/redact/redact-heuristic.ts'
import { bindRedactHost, redactHost } from '../src/server/core/redact/redact-host.ts'
import * as matcher from '../src/server/core/redact/redact-matcher.ts'
import * as pii from '../src/server/core/redact/redact-pii.ts'
import * as scan from '../src/server/core/redact/redact-scan.ts'
import * as sentinel from '../src/server/core/redact/redact-sentinel.ts'
import * as types from '../src/server/core/redact/redact-types.ts'
import * as variants from '../src/server/core/redact/redact-variants.ts'

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_MAX_EXACT_SECRETS',
  'MAX_EXACT_SECRET_CHARS',
  'MAX_SECRET_VARIANT_INPUT_CHARS',
  'SENSITIVE_HTTP_HEADER_RE',
  'SecretMatcher',
  'buildSecretEncodingVariants',
  'compileSecretMatcher',
  'isSafeMetadataPath',
  'isSyntheticProbeSentinelValue',
  'isZdrModeEnabled',
  'redact',
  'redactExactValues',
  'redactForExport',
  'redactHeaders',
  'redactJsonValue',
  'redactJsonValueForExport',
  'redactPii',
  'redactProofReceiptDisplayText',
  'redactSignedUrlQueryParams',
  'redactWithMatcher',
  'redactZdr',
  'redactZdrJsonValue',
  'scanSecretHeaders',
  'scanSecrets',
  'secretMatchKinds',
  'sha256Prefix',
]

describe('redact facade split', () => {
  test('facade keeps the exact public runtime surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), FACADE_RUNTIME_EXPORTS)
  })

  test('facade re-exports are the sub-module implementations (no wrappers)', () => {
    const owners: Record<string, Record<string, unknown>> = {
      secretMatchKinds: types,
      isSyntheticProbeSentinelValue: sentinel,
      buildSecretEncodingVariants: variants,
      compileSecretMatcher: matcher,
      SecretMatcher: matcher,
      redact: heuristic,
      redactForExport: heuristic,
      redactHeaders: heuristic,
      redactJsonValue: heuristic,
      redactJsonValueForExport: heuristic,
      redactProofReceiptDisplayText: heuristic,
      redactSignedUrlQueryParams: heuristic,
      redactWithMatcher: heuristic,
      isSafeMetadataPath: scan,
      scanSecretHeaders: scan,
      scanSecrets: scan,
      sha256Prefix: scan,
      redactPii: pii,
      redactZdr: pii,
      redactZdrJsonValue: pii,
    }
    for (const [name, owner] of Object.entries(owners)) {
      assert.equal((facade as Record<string, unknown>)[name], owner[name], name)
    }
  })

  test('host port is bound once at facade load, frozen, and rejects a second host', () => {
    const host = redactHost()
    assert.ok(Object.isFrozen(host))
    assert.equal(host.DEFAULT_MAX_EXACT_SECRETS, facade.DEFAULT_MAX_EXACT_SECRETS)
    assert.equal(host.MAX_SECRET_VARIANT_INPUT_CHARS, facade.MAX_SECRET_VARIANT_INPUT_CHARS)
    assert.equal(host.MAX_EXACT_SECRET_CHARS, facade.MAX_EXACT_SECRET_CHARS)
    assert.equal(host.credentialDescriptors.length, host.credentialPatterns.length)
    bindRedactHost(host)
    assert.throws(() => bindRedactHost({ ...host }), /already bound/)
    assert.equal(redactHost(), host)
  })

  test('cloned patterns are fresh instances with identical source and flags', () => {
    const { cloneRegExp, credentialPatterns } = redactHost()
    for (const pattern of credentialPatterns) {
      const clone = cloneRegExp(pattern)
      assert.notEqual(clone, pattern)
      assert.equal(clone.source, pattern.source)
      assert.equal(clone.flags, pattern.flags)
      assert.equal(clone.lastIndex, 0)
    }
  })

  test('host-pinned heuristics still drive text, JSON, and PII redaction', () => {
    assert.equal(facade.redact('x-api-key: abcdef123456'), '[redacted]')
    assert.equal(
      facade.redact('Authorization: Bearer kovo-invalid-probe'),
      'Authorization: Bearer kovo-invalid-probe',
    )
    assert.equal(facade.redact('note x-api-key: cap:cap7'), 'note x-api-key: cap:cap7')
    assert.equal(facade.redact('{"password":"hunter2hunter2"}'), '{"password":"[redacted]"}')
    assert.deepEqual(facade.redactJsonValue({ sessionToken: { nested: 'v' }, ok: 'plain' }), {
      sessionToken: { nested: '[redacted]' },
      ok: 'plain',
    })
    assert.deepEqual(facade.redactZdrJsonValue({ apiKey: 'value', note: 'mail a@b.co' }), {
      apiKey: '[redacted]',
      note: 'mail [pii:email]',
    })
  })

  test('exact-secret matcher cache and scan fingerprints flow through the host', () => {
    const secrets = [{ value: 'canary-secret-value-01', placeholder: '[S1]' }]
    assert.equal(facade.compileSecretMatcher(secrets), facade.compileSecretMatcher([...secrets]))
    assert.equal(facade.redactExactValues('a canary-secret-value-01 b', secrets), 'a [S1] b')
    const matches = facade.scanSecrets('x-api-key: abcdef123456\ncanary-secret-value-01', {
      secrets,
    })
    assert.deepEqual(matches.map(m => m.kind).sort(), [
      'credential_header',
      'key_value',
      'named_secret',
    ])
    for (const m of matches) assert.match(m.sha256Prefix, /^[0-9a-f]{12}$/)
    const long = 'k'.repeat(2_000)
    assert.ok(facade.buildSecretEncodingVariants(long).includes(long))
  })
})
