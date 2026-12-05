/**
 * `runtime/llm/model-settings.ts` is a backward-compatible facade over cohesive sibling modules
 * (`-credentials`, `-profile-failures`, `-pricing`). These checks pin the facade's public surface,
 * prove re-exports are the sibling-owned bindings, and smoke the lifted M-15 pin ledger,
 * failure-metadata, and pricing helpers. Layer/cycle rules are enforced by the static gates.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import * as facade from '../src/server/runtime/llm/model-settings.ts'
import type {
  ModelProfileLoadResult,
  ResolvedCredentialsDir,
  ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import * as credentials from '../src/server/runtime/llm/model-settings-credentials.ts'
import * as failures from '../src/server/runtime/llm/model-settings-profile-failures.ts'
import * as pricing from '../src/server/runtime/llm/model-settings-pricing.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type ModelSettingsFacadeTypes = [
  ModelProfileLoadResult,
  ResolvedCredentialsDir,
  ResolvedModelProfile,
]

/** The pre-split module's runtime export surface, byte-for-byte. */
const FACADE_VALUE_EXPORTS = [
  'CREDENTIALS_DIR_ENV',
  'checkModelConnection',
  'computeCredentialEndpointPin',
  'deleteModelProfile',
  'inspectModelProfileLoad',
  'isProfileHealthy',
  'listModelProfiles',
  'modelReady',
  'normalizeModelEndpoint',
  'privateModelProfiles',
  'privateModelSettings',
  'publicModelSettings',
  'recordProfileFailure',
  'recordProfileSuccess',
  'resolveCredentialsDir',
  'resolveProfilePoolForRole',
  'saveModelProfile',
  'saveModelSettings',
  'setModelProfileEnabled',
]

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-model-settings-split-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('model-settings facade split', () => {
  test('facade keeps the exact pre-split runtime export surface', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
    assert.equal(facade.saveModelSettings, facade.saveModelProfile)
  })

  test('re-exports are the sibling-owned bindings, not copies', () => {
    assert.equal(facade.normalizeModelEndpoint, credentials.normalizeModelEndpoint)
    assert.equal(facade.computeCredentialEndpointPin, credentials.computeCredentialEndpointPin)
  })

  test('endpoint pins normalize origin case and trailing slashes', () => {
    assert.equal(
      credentials.normalizeModelEndpoint(' https://API.Example.test/v1/// '),
      'https://api.example.test/v1',
    )
    assert.equal(
      credentials.computeCredentialEndpointPin('https://api.example.test/v1/', 'responses'),
      credentials.computeCredentialEndpointPin('https://API.example.test/v1', 'responses'),
    )
    assert.notEqual(
      credentials.computeCredentialEndpointPin('https://api.example.test/v1', 'responses'),
      credentials.computeCredentialEndpointPin('https://api.example.test/v1', 'messages'),
    )
  })

  test('pin sidecar + HMAC ledger round-trip and fail closed on tamper', () => {
    withTempDir(dir => {
      const pinPath = credentials.writeCredentialPin(
        dir,
        'model-a',
        'https://api.example.test/v1',
        'responses',
      )
      assert.equal(pinPath, credentials.credentialPinPath(dir, 'model-a'))
      const credDir = join(dir, 'credentials')
      const expected = credentials.computeCredentialEndpointPin(
        'https://api.example.test/v1',
        'responses',
      )
      const pin = credentials.readCredentialPinFromDir(credDir, 'model-a')
      assert.deepEqual(pin, { present: true, pinSha256: expected })
      assert.equal(credentials.readPinLedgerFromDir(credDir).get('model-a'), expected)
      assert.ok(credentials.pinsEqual(expected.toUpperCase(), expected))

      const ledgerPath = join(credDir, '.pin-ledger.json')
      const doc = JSON.parse(readFileSync(ledgerPath, 'utf8')) as { pins: Record<string, string> }
      doc.pins['model-a'] = '0'.repeat(64)
      writeFileSync(ledgerPath, JSON.stringify(doc), { mode: 0o600 })
      assert.throws(() => credentials.readPinLedgerFromDir(credDir), /integrity check failed/)
      assert.throws(() => credentials.assertSafeCredentialId('../escape'), /identifier is invalid/)
    })
  })

  test('profile failure metadata persists per workspace through a structural storage slice', () => {
    withTempDir(dir => {
      const storage = { directory: dir, workspace: { id: 'ws-split' } }
      const meta = {
        kind: 'rate_limited' as const,
        hard: false,
        status: 429,
        retryAfterMs: 1000,
        cooldownUntilMs: 5000,
        recordedAt: 42,
      }
      failures.persistWorkspaceProfileFailureMeta(storage, 'profile-1', meta)
      assert.deepEqual(failures.readWorkspaceProfileFailureMap(storage)['profile-1'], meta)
      const other = { directory: dir, workspace: { id: 'ws-other' } }
      assert.deepEqual(failures.readWorkspaceProfileFailureMap(other), {})
      failures.persistWorkspaceProfileFailureMeta(storage, 'profile-1', null)
      assert.equal(failures.readWorkspaceProfileFailureMap(storage)['profile-1'], undefined)
    })
  })

  test('pricing input normalization keeps the fail-closed USD-cap rules', () => {
    assert.throws(
      () =>
        pricing.normalizeModelProfilePricingInput({
          model: 'vendor/custom',
          inputCostPerMtok: -1,
        } as never),
      /finite non-negative/,
    )
    assert.throws(
      () =>
        pricing.normalizeModelProfilePricingInput({ model: 'vendor/custom' } as never, {
          requireExplicitPricing: true,
        }),
      /Explicit inputCostPerMtok and outputCostPerMtok are required/,
    )
    const explicit = pricing.normalizeModelProfilePricingInput({
      model: 'vendor/custom',
      inputCostPerMtok: 2,
      outputCostPerMtok: 8,
    } as never)
    assert.equal(explicit.cachedInputCostPerMtok, 2)
    const preserved = pricing.normalizeModelProfilePricingInput(
      { model: 'vendor/custom' } as never,
      {
        existing: {
          model: 'Vendor/Custom',
          inputCostPerMtok: 3,
          cachedInputCostPerMtok: 1,
          outputCostPerMtok: 9,
        },
      },
    )
    assert.deepEqual(
      [preserved.inputCostPerMtok, preserved.cachedInputCostPerMtok, preserved.outputCostPerMtok],
      [3, 1, 9],
    )
  })
})
