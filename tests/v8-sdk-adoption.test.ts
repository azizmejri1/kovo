/**
 * v8 SDK Adoption Tests (Queue #18 Bottleneck #2).
 *
 * Verifies (brief-budget and multiHopProofContract cases retired with assignment-brief.ts, c17-p3):
 *  - Every Mode-A SDK method/field name matches live `worker/kovo_verify/kovo_verify.ts`,
 *    `src/server/verify-rpc.ts`, and `compositeProofReceiptSchema` (zero stale field names).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { compositeProofReceiptSchema } from '../src/server/composite-receipt.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(new URL('..', import.meta.url).pathname)

// ============================================================================
// Schema & live SDK signature alignment + zero contamination
// ============================================================================

test('Mode-A recipe SDK surface matches live kovo_verify.ts, verify-rpc.ts, and compositeProofReceiptSchema', () => {
  // The multihop-chains.md prose arm and doc were deleted (Purge D1a, c17-p3); only live SDK surfaces are pinned here.
  const tsSdk = readFileSync(resolve(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts'), 'utf8')
  const moveLedger = loadRepoMoveLedger(REPO_ROOT)
  const verifyRpc = readFileSync(resolve(REPO_ROOT, resolveCanonicalPath('src/server/verify-rpc.ts', moveLedger)), 'utf8')
  const verifySupport = readFileSync(resolve(REPO_ROOT, resolveCanonicalPath('src/server/verify-support.ts', moveLedger)), 'utf8')
  assert.match(
    verifyRpc,
    /import\s*\{[\s\S]*?\bparseCapabilityArg\b[\s\S]*?\}\s*from\s*['"](?:\.\/|\.\.\/script\/)verify-support\.ts['"]/,
    'verify-rpc.ts must import parseCapabilityArg from verify-support.ts',
  )
  const verifyRpcSurface = `${verifyRpc}\n${verifySupport}`
  const compositeSrc = readFileSync(resolve(REPO_ROOT, 'src/server/composite-receipt.ts'), 'utf8')

  // Every Mode-A TS SDK method must exist verbatim in kovo_verify.ts.
  for (const method of [
    'seal_capability',
    'http_send',
    'hmac_sign',
    'jwt_sign',
    'await_async',
    'prove_composite',
  ] as const) {
    assert.ok(tsSdk.includes(`${method}(`), `kovo_verify.ts missing method ${method}`)
  }

  // Every Mode-A TS SDK input/output field must exist verbatim in kovo_verify.ts + verify-rpc.ts.
  const tsSdkFields = [
    'hopReceiptId',
    'slot',
    'jsonPath',
    'header',
    'cookie',
    'regex',
    'value',
    'kind',
    'capability',
    'derivedFromCapabilityId',
    'pollRequest',
    'matchPredicate',
    'triggerExchangeId',
    'correlationId',
  ] as const
  for (const field of tsSdkFields) {
    assert.ok(tsSdk.includes(field), `kovo_verify.ts missing field ${field}`)
    assert.ok(verifyRpcSurface.includes(field), `verify-rpc.ts / verify-support.ts missing field ${field}`)
  }

  // Every Mode-A CompositeProofReceipt field must exist in composite-receipt.ts.
  for (const receiptField of [
    'chainId',
    'terminalVulnClass',
    'claimedDelta',
    'causalEdges',
    'value_binding',
    'derived_crypto_binding',
    'state_transition_binding',
    'ablationExchangeIds',
    'async_pivot_binding',
    'terminalHopId',
    'claimedImpact',
  ]) {
    assert.ok(compositeSrc.includes(receiptField), `composite-receipt.ts missing receipt field ${receiptField}`)
  }

  // Validate a receipt matching the exact Mode-A recipe shape against the live Zod schema.
  const parsedReceipt = compositeProofReceiptSchema.safeParse({
    chainId: 'chain-1',
    terminalVulnClass: 'dual_tenant_abac',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/hop1' },
        exchangeIds: ['ex-1'],
        producedCapabilities: ['cap:hop_1:tok'],
        claimedDelta: 'Hop 1 capability obtained.',
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: { origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/target' },
        exchangeIds: ['ex-2'],
        consumedCapabilities: ['cap:hop_1:tok'],
        claimedDelta: 'Hop 2 boundary crossed.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: 'cap:hop_1:tok' },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      claimedImpact: 'Unauthorized terminal access.',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: ['ex-2'],
    },
  })
  assert.equal(parsedReceipt.success, true, `Mode-A recipe receipt failed Zod schema: ${JSON.stringify(parsedReceipt)}`)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
