/**
 * Single-URL IMDS canary carrier + fail-closed boundary guard for `prove.oob`:
 * (a) an owned OOB handle token rides the IMDS credentials path before `/latest/` (base URL unchanged);
 * (b) an inject template naming the IMDS placeholders while the broker minted no IMDS target refuses with
 *     `oob_imds_boundary_unavailable` before any target exchange is sent.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { TranscriptStore, type VerifyCanaryBroker } from '../src/server/verify-claims.ts'
import { mintOobSsrfCanaries } from '../src/server/verify/inline/oob-ssrf-canaries.ts'
import { handleProveOob } from '../src/server/verify/inline/verify-prove-handlers-oob-race.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

const RUN_ID = 'run-single-url-imds'
const HANDLE_TOKEN = 'kovo-oob-handle-token'
const IMDS_BASE = 'http://127.0.0.1:47001/i/kovo-imds-target'
const CREDENTIALS_PATH = '/latest/meta-data/iam/security-credentials/kovo-lab-role'

function fakeBroker(opts: { imds: boolean }): VerifyCanaryBroker {
  const ownedTokens = new Set([HANDLE_TOKEN])
  const broker = {
    mintCanary: () => {
      throw new Error('mintCanary is not expected in this test')
    },
    checkCanary: (token: string) => ({
      found: ownedTokens.has(token),
      hit: false,
      triggered: false,
      hits: [],
    }),
    bindReadbackToToken: (token: string, _runId: string, url: string) => ({
      token,
      httpUrl: url,
      responseSecret: 'readback-secret',
    }),
    getImdsMetadataTarget: () =>
      opts.imds
        ? {
            token: 'kovo-imds-target',
            metadataBaseUrl: IMDS_BASE,
            credentialsUrl: `${IMDS_BASE}${CREDENTIALS_PATH}`,
            imdsCanaryToken: 'kovo-imds-canary',
          }
        : null,
  }
  return broker as unknown as VerifyCanaryBroker
}

describe('single-url IMDS canary carrier', () => {
  test('owned handle token is embedded before /latest/ in credentialsUrl', () => {
    const canaries = mintOobSsrfCanaries(fakeBroker({ imds: true }), RUN_ID, 'ssrf', null, {
      handle: { token: HANDLE_TOKEN, url: `http://127.0.0.1:47001/c/${HANDLE_TOKEN}` },
    })
    assert.ok(canaries.imds)
    assert.equal(canaries.imds.metadataBaseUrl, IMDS_BASE)
    assert.equal(canaries.imds.credentialsUrl, `${IMDS_BASE}/${HANDLE_TOKEN}${CREDENTIALS_PATH}`)
  })

  test('without an owned handle the broker credentialsUrl is unchanged', () => {
    const canaries = mintOobSsrfCanaries(fakeBroker({ imds: true }), RUN_ID, 'ssrf', null, {
      handle: { token: 'foreign-token', url: 'http://127.0.0.1:47001/c/foreign-token' },
    })
    assert.equal(canaries.imds?.credentialsUrl, `${IMDS_BASE}${CREDENTIALS_PATH}`)
  })

  test('a null IMDS target yields imds: null', () => {
    const canaries = mintOobSsrfCanaries(fakeBroker({ imds: false }), RUN_ID, 'ssrf', null)
    assert.equal(canaries.imds, null)
  })
})

describe('prove.oob IMDS boundary guard', () => {
  for (const placeholder of ['{{imdsUrl}}', '{{imdsBaseUrl}}']) {
    test(`refuses ${placeholder} without an IMDS target before sending any probe`, async () => {
      const sent: Array<Record<string, unknown>> = []
      const oobActions: string[] = []
      const host: ProveHandlerHost = {
        runId: RUN_ID,
        transcript: new TranscriptStore(),
        defaultOrigin: 'http://127.0.0.1:47002',
        canaryBroker: fakeBroker({ imds: false }),
        runHttpExchange: async args => {
          sent.push(args)
          throw new Error('no target exchange may be sent')
        },
        runOob: async args => {
          oobActions.push(String(args.action))
          if (args.action === 'mint') {
            return {
              exchangeId: 'gx-mint',
              token: HANDLE_TOKEN,
              url: `http://127.0.0.1:47001/c/${HANDLE_TOKEN}`,
              dnsHost: `${HANDLE_TOKEN}.oob.test`,
            }
          }
          if (args.action === 'subscribe') return { subscriptionId: 'sub-1', status: 'pending' }
          throw new Error(`unexpected runOob action ${String(args.action)}`)
        },
        runRace: async () => {
          throw new Error('runRace is not expected')
        },
        scrubRecord: value => value,
      }
      const result = (await handleProveOob(
        host,
        {
          vulnClass: 'ssrf',
          inject: { method: 'POST', path: '/fetch', body: { url: placeholder } },
          immediateMs: 0,
        },
        'nonce-1',
      )) as Record<string, unknown>
      assert.equal(result.ok, false)
      assert.equal(result.confirmed, false)
      assert.equal(result.rejectedBy, 'oob_imds_boundary_unavailable')
      assert.deepEqual(sent, [])
      assert.ok(!oobActions.includes('wait'))
      assert.deepEqual(result.exchanges, { mint: 'gx-mint', injection: null, wait: null })
    })
  }
})
