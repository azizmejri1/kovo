/**
 * `agent-script-proof.ts` is a facade over cohesive `agent-script-proof-*.ts` sub-modules. These
 * tests pin the backward-compatible runtime surface (same keys, identical re-exported bindings) and
 * walk the moved fail-closed retest / outcome / alias paths once through the facade.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type { AgentScriptProofEnvelope } from '../src/replay-spec.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { VerifyVerdict } from '../src/server/verify/rpc/verify-rpc.ts'
import * as facade from '../src/server/verify/script/agent-script-proof.ts'
import * as outcome from '../src/server/verify/script/agent-script-proof-outcome.ts'
import * as retest from '../src/server/verify/script/agent-script-proof-retest.ts'
import * as transcript from '../src/server/verify/script/agent-script-proof-transcript.ts'
import * as vault from '../src/server/verify/script/agent-script-proof-vault.ts'

type RetestParams = Parameters<typeof facade.retestPersistedAgentScript>[1]

function envelope(overrides: Partial<AgentScriptProofEnvelope> = {}): AgentScriptProofEnvelope {
  const script = 'export default async () => ({ claims: [] })'
  return {
    kind: 'agent_script',
    runtime: 'ts',
    script,
    scriptSha256: createHash('sha256').update(script).digest('hex'),
    verdict: 'confirmed',
    exchangeIds: [],
    transcriptDigests: [],
    ...overrides,
  } as AgentScriptProofEnvelope
}

describe('agent-script-proof facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'LEGACY_PYTHON_PROOF_REASON',
      'PERSISTED_SCRIPT_INTEGRITY_ERROR',
      'allowedPersonasForV9Verify',
      'buildCompositeVerifyOptionsFromGrant',
      'extractHopActors',
      'extractTargetTenantFromExchange',
      'guardVaultAgainstPlaceholderReseal',
      'isCrossTenantOwnerAuthzClass',
      'isCrossTenantOwnerEligible',
      'isCrossTenantOwnerPair',
      'persistedAgentScriptOf',
      'personaForHopActor',
      'resolvePersonaCrossTenant',
      'resolveSingleTenantOwner',
      'resolveVerifyRpcHostDir',
      'retestPersistedAgentScript',
      'runAgentScriptProof',
      'safeVaultRunId',
      'selectDeepestConfirmedComposite',
      'verifyPersistedScriptIntegrity',
    ])
  })

  test('re-exported bindings are the sub-module originals', () => {
    assert.strictEqual(facade.LEGACY_PYTHON_PROOF_REASON, retest.LEGACY_PYTHON_PROOF_REASON)
    assert.strictEqual(
      facade.PERSISTED_SCRIPT_INTEGRITY_ERROR,
      retest.PERSISTED_SCRIPT_INTEGRITY_ERROR,
    )
    assert.strictEqual(facade.persistedAgentScriptOf, retest.persistedAgentScriptOf)
    assert.strictEqual(facade.verifyPersistedScriptIntegrity, retest.verifyPersistedScriptIntegrity)
    assert.strictEqual(facade.extractHopActors, transcript.extractHopActors)
    assert.strictEqual(facade.safeVaultRunId, vault.safeVaultRunId)
    assert.strictEqual(
      facade.guardVaultAgainstPlaceholderReseal,
      vault.guardVaultAgainstPlaceholderReseal,
    )
  })
})

describe('agent-script-proof moved paths', () => {
  test('retest fails closed (inconclusive) for legacy runtimes and tampered scripts', async () => {
    const params = {} as RetestParams
    const legacy = await facade.retestPersistedAgentScript(envelope({ runtime: 'python' }), params)
    assert.equal(legacy.verdict, 'inconclusive')
    assert.equal(legacy.replay.outcome.reason, facade.LEGACY_PYTHON_PROOF_REASON)

    const tampered = envelope({ scriptSha256: '0'.repeat(64) })
    const mismatch = await facade.retestPersistedAgentScript(tampered, params)
    assert.equal(mismatch.verdict, 'inconclusive')
    assert.equal(mismatch.replay.outcome.reason, facade.PERSISTED_SCRIPT_INTEGRITY_ERROR)
    assert.equal(mismatch.replay.evidencePayload?.integrityMismatch, true)
  })

  test('safeVaultRunId sanitizes and the placeholder reseal guard is idempotent', () => {
    assert.equal(facade.safeVaultRunId('run-1.ok'), 'run-1.ok')
    assert.equal(facade.safeVaultRunId('run/../x'), 'run_.._x')
    const fake = { seal: (input: unknown) => input } as unknown as Parameters<
      typeof facade.guardVaultAgainstPlaceholderReseal
    >[0]
    const guarded = facade.guardVaultAgainstPlaceholderReseal(fake)
    const sealAfterFirst = guarded.seal
    assert.strictEqual(facade.guardVaultAgainstPlaceholderReseal(guarded), guarded)
    assert.strictEqual(guarded.seal, sealAfterFirst)
  })

  test('unconfirmed outcome with no captured attempt keeps the verify verdict and empty evidence', () => {
    const verdict = {
      confirmed: false,
      reason: 'script_error',
      detail: 'boom',
      attempts: [],
      claimTitle: 'Claimed',
    } as unknown as VerifyVerdict
    const res = outcome.buildAgentScriptProofOutcome({
      params: { targetOrigins: [] } as unknown as Parameters<
        typeof outcome.buildAgentScriptProofOutcome
      >[0]['params'],
      verdict,
      attempts: new Map(),
      a1: undefined,
      a2: undefined,
      latestCapture: null,
      workerSanitizer: {} as Parameters<
        typeof outcome.buildAgentScriptProofOutcome
      >[0]['workerSanitizer'],
      transcriptDigests: [],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
    })
    assert.strictEqual(res.verdict, verdict)
    assert.deepEqual(res.exchanges, [])
    assert.equal(res.receipt, null)
    assert.equal(res.compositeReceipt, null)
    assert.equal(res.claimTitle, 'Claimed')
  })

  test('grant-derived composite options still carry account aliases for shared-email personas', () => {
    const personas = new Map([
      ['alice', { handle: 'alice', loginConfig: { email: 'Alice@Example.test' } }],
      ['alice_alt', { handle: 'alice_alt', loginConfig: { email: 'alice@example.test' } }],
      ['bob', { handle: 'bob', loginConfig: { email: 'bob@example.test' } }],
    ]) as unknown as NonNullable<Grant['personas']>
    const opts = facade.buildCompositeVerifyOptionsFromGrant({ personas })
    assert.deepEqual(opts?.accountAliases, { alice: 'alice', alice_alt: 'alice' })
  })
})
