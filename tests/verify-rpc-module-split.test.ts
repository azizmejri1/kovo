/**
 * `verify-rpc.ts` module decomposition contract: the facade keeps the exact pre-split runtime surface,
 * `VerifyRpcServer` sits on a strictly ordered single-inheritance chain of `verify-rpc-*.ts` layers
 * with every member defined exactly once, and the facade constructor seam still feeds grant, persona
 * and broker-registered secrets into both the worker-facing and kernel-plane sanitizers.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import * as facade from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import {
  VERIFY_RPC_SDK_VERSION,
  VERIFY_SDK_HEADER,
  VerifyRpcSessionBase,
} from '../src/server/verify/rpc/verify-rpc-session.ts'
import { VerifyRpcExchangeBase } from '../src/server/verify/rpc/verify-rpc-exchange.ts'
import { VerifyRpcBrowserOobBase } from '../src/server/verify/rpc/verify-rpc-browser-oob.ts'
import { VerifyRpcCryptoBase } from '../src/server/verify/rpc/verify-rpc-crypto.ts'
import { VerifyRpcTranscriptBase } from '../src/server/verify/rpc/verify-rpc-transcript.ts'
import { VerifyRpcCapabilityBase } from '../src/server/verify/rpc/verify-rpc-capability.ts'
import { VerifyRpcAsyncPollBase } from '../src/server/verify/rpc/verify-rpc-async-poll.ts'

const PRE_SPLIT_RUNTIME_EXPORTS = [
  'KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS',
  'KOVO_VERIFY_USAGE_HINT',
  'TranscriptStore',
  'VERIFY_NONCE_ENV',
  'VERIFY_NONCE_HEADER',
  'VERIFY_RESULT_ENV',
  'VERIFY_RESULT_MARKER',
  'VERIFY_RPC_CONTAINER_DIR',
  'VERIFY_RPC_CONTEXT_ENV',
  'VERIFY_RPC_CONTEXT_NAME',
  'VERIFY_RPC_HEADER',
  'VERIFY_RPC_SDK_VERSION',
  'VERIFY_RPC_SOCKET_ENV',
  'VERIFY_RPC_SOCKET_NAME',
  'VERIFY_RPC_TOKEN_ENV',
  'VERIFY_RPC_TOKEN_NAME',
  'VERIFY_SDK_HEADER',
  'VerifyRpcServer',
  'causalFingerprints',
  'createLocalAttemptFactory',
  'describeMissingEvidence',
  'mannWhitneyU',
  'normalizeDynamic',
  'parseVerifyScriptResult',
  'prepareVerifyScript',
  'redactStderrPreview',
  'runCandidateLocally',
  'verifyScript',
]

const CHAIN = [
  VerifyRpcServer,
  VerifyRpcCapabilityBase,
  VerifyRpcAsyncPollBase,
  VerifyRpcTranscriptBase,
  VerifyRpcCryptoBase,
  VerifyRpcBrowserOobBase,
  VerifyRpcExchangeBase,
  VerifyRpcSessionBase,
]

describe('verify-rpc module split', () => {
  test('facade keeps the exact pre-split runtime export surface with shared identities', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...PRE_SPLIT_RUNTIME_EXPORTS].sort())
    assert.equal(facade.VERIFY_RPC_SDK_VERSION, VERIFY_RPC_SDK_VERSION)
    assert.equal(facade.VERIFY_RPC_SDK_VERSION, 'kovo_verify/v8')
    assert.equal(facade.VERIFY_SDK_HEADER, VERIFY_SDK_HEADER)
    assert.equal(typeof facade.createLocalAttemptFactory, 'function')
  })

  test('VerifyRpcServer extends one ordered layer chain and defines every member exactly once', () => {
    const protos = CHAIN.map(c => c.prototype as object)
    for (let i = 0; i < protos.length - 1; i++) {
      assert.equal(
        Object.getPrototypeOf(protos[i]),
        protos[i + 1],
        `${CHAIN[i]!.name} must directly extend ${CHAIN[i + 1]!.name}`,
      )
    }
    assert.equal(
      Object.getPrototypeOf(protos.at(-1)),
      Object.prototype,
      'VerifyRpcSessionBase is the chain root',
    )

    const owners = new Map<string, string[]>()
    for (const [i, proto] of protos.entries()) {
      for (const name of Object.getOwnPropertyNames(proto)) {
        if (name === 'constructor') continue
        owners.set(name, [...(owners.get(name) ?? []), CHAIN[i]!.name])
      }
    }
    const shadowed = [...owners].filter(([, by]) => by.length > 1)
    assert.deepEqual(shadowed, [], 'no layer may redefine a member owned by another layer')
    for (const name of [
      'start',
      'close',
      'mount',
      'drainPending',
      'buildHostSignedTranscript',
      'buildHostFactLog',
      'verifyHostSignature',
      'evaluateSingleHopReceipt',
      'verifyComposite',
      'browserDriver',
      'dispatch',
      'applyCapabilityInjection',
      'executeTrackedBroker',
      'handleHttp',
      'handleRace',
      'handleOob',
      'handleBrowser',
      'handleCryptoHmacSign',
      'handleCryptoJwtSign',
      'handleCapabilitySeal',
      'handleAsyncAwaitResult',
      'handleCompositeVerify',
      'proveHost',
    ]) {
      assert.equal(owners.get(name)?.length, 1, `${name} must be defined on exactly one layer`)
    }
  })

  test('facade constructor seam wires grant, persona and broker secrets into both sanitizers', () => {
    const grantSecret = 'grant-secret-value-7f3a9c'
    const brokerSecret = 'broker-registered-secret-41d2e8'
    const grant = {
      canRead: () => true,
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      personas: new Map(),
      secrets: [{ value: grantSecret, placeholder: '[redacted:grant]' }],
    } as unknown as Grant
    const broker = {
      getRegisteredSecrets: () => [{ value: brokerSecret, placeholder: '[redacted:broker]' }],
    } as unknown as RequestBroker
    const rpc = new VerifyRpcServer({
      broker,
      grant,
      runId: 'run-split',
      assignmentId: 'a-split',
      nonce: 'nonce-split',
    })
    const probe = rpc as unknown as {
      scrub(text: string): string
      scrubKernel(text: string): string
    }
    const text = `a=${grantSecret} b=${brokerSecret}`
    for (const [plane, out] of [
      ['worker', probe.scrub(text)],
      ['kernel', probe.scrubKernel(text)],
    ] as const) {
      assert.equal(out.includes(grantSecret), false, `${plane} plane must scrub grant secrets`)
      assert.equal(
        out.includes(brokerSecret),
        false,
        `${plane} plane must scrub broker-registered secrets`,
      )
    }
    assert.equal(rpc.nonce, 'nonce-split')
    assert.deepEqual(rpc.buildHostSignedTranscript(), {
      entries: [],
      oobEvents: [],
      browserTraces: [],
      asyncPollRecords: [],
      runId: 'run-split',
    })
  })
})
