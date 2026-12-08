/**
 * Kernel confirmed-verdict witness + HostFactLog exchange custody (Council #31 K2, R3-05 kernel stream).
 *
 * 1. `HostFactLog.fromTranscriptStore` keys request bodies SOLELY on the exchange id: two multiplexed
 *    `POST /graphql` exchanges keep their own bodies even when a sibling on the same route tuple has a store body.
 * 2. `mintKernelConfirmedVerdict` rejects unconfirmed / thenable verdicts and returns a frozen witness; the
 *    brand-cast gate rejects minting or casting the witness from outside `scripts/kernel-manifest.json`.
 * 3. The unchecked provenance identity casts are no longer exported from `evidence-provenance.ts`.
 * 4. The kernel host ports stay structurally in parity with the boundary implementations (type-level pins).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { checkBrandCasts } from '../scripts/check-brand-casts.ts'
import type { EgressChannel, EgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  WireCredentialProvenance as BrokerWireCredentialProvenance,
} from '../src/server/boundary/transport/broker.ts'
import { mintExchangeId, parseExchangeId } from '../src/server/core/ids/custody-ids.ts'
import type {
  EgressSanitizerPort,
  KernelBrokerExchangePort,
  KernelBrokerRequestPort,
  KernelEgressChannel,
  WireCredentialProvenance,
} from '../src/server/core/ports/kernel-host-ports.ts'
import * as evidenceProvenance from '../src/server/evidence-provenance.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel, mintKernelConfirmedVerdict } from '../src/server/kernel/index.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// --- Type-level parity pins: the kernel ports must never drift from the boundary implementations. ---
type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
const channelParity: Equal<EgressChannel, KernelEgressChannel> = true
const wireParity: Equal<BrokerWireCredentialProvenance, WireCredentialProvenance> = true
const sanitizerFitsPort: EgressSanitizer extends EgressSanitizerPort ? true : false = true
const brokerRequestFitsPort: Pick<
  BrokerHttpRequest,
  'origin' | 'method' | 'pathAndQuery' | 'headers' | 'body' | 'persona' | 'session'
> extends KernelBrokerRequestPort
  ? true
  : false = true
const brokerExchangeFitsPort: BrokerExchangeResult extends KernelBrokerExchangePort ? true : false =
  true

const GRAPHQL_HEADERS = { 'content-type': 'application/json' }

const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')

/** `sentBody` is what went on the wire (bound by digest); `rawRequestBody` is what the store kept (if anything). */
function recordGraphqlPost(store: TranscriptStore, sentBody: string, rawRequestBody?: string) {
  return store.record({
    op: 'http',
    startedAt: 1_000,
    durationMs: 5,
    request: {
      origin: 'http://127.0.0.1:4010',
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: GRAPHQL_HEADERS,
      bodyBytes: Buffer.byteLength(sentBody),
      bodySha256: sha256(sentBody),
      nonce: 'n',
    },
    response: {
      status: 200,
      headers: GRAPHQL_HEADERS,
      mediaType: 'application/json',
      bodyBytes: 2,
      bodySha256: '0'.repeat(64),
    },
    body: '{}',
    ...(rawRequestBody !== undefined ? { rawRequestBody } : {}),
  })
}

test('fromTranscriptStore keeps the second multiplexed POST /graphql request body keyed on its own exchange id', () => {
  const store = new TranscriptStore(undefined, { runId: 'run-factlog-multiplex' })
  const firstBody = JSON.stringify({ query: 'query A { viewer { id } }' })
  const secondBody = JSON.stringify({ query: 'mutation B { rename(name: "x") { id } }' })
  const ex1 = recordGraphqlPost(store, firstBody, firstBody)
  const ex2 = recordGraphqlPost(store, secondBody)
  assert.equal(
    store.requestBody(ex2.exchangeId),
    undefined,
    'precondition: only ex_1 has a stored request body',
  )

  const log = HostFactLog.fromTranscriptStore(store, {
    rawRequestBodies: new Map([[ex2.exchangeId, secondBody]]),
  })
  assert.equal(log.getExchange(ex1.exchangeId)?.rawRequestBody, firstBody)
  assert.equal(
    log.getExchange(ex2.exchangeId)?.rawRequestBody,
    secondBody,
    'a sibling on the same method+origin+path route tuple must never suppress ex_2.rawRequestBody',
  )

  // A store body still wins over the captured fallback for the same exchange id.
  const both = HostFactLog.fromTranscriptStore(store, {
    rawRequestBodies: new Map([
      [ex1.exchangeId, 'captured-fallback'],
      [ex2.exchangeId, secondBody],
    ]),
  })
  assert.equal(both.getExchange(ex1.exchangeId)?.rawRequestBody, firstBody)
})

test('fromTranscriptStore never binds a captured body whose digest differs from the host-recorded request digest', () => {
  const store = new TranscriptStore(undefined, { runId: 'run-factlog-digest' })
  const siblingBody = JSON.stringify({ query: 'mutation C { setOwner(id: "u2") { id } }' })
  const probeBody = JSON.stringify({ query: 'mutation D { rename(name: "y") { id } }' })
  const probe = recordGraphqlPost(store, probeBody)
  const empty = recordGraphqlPost(store, '')
  // Ordinal correlation mis-attributed a sibling's body to both exchanges: neither digest matches.
  const log = HostFactLog.fromTranscriptStore(store, {
    rawRequestBodies: new Map([
      [probe.exchangeId, siblingBody],
      [empty.exchangeId, siblingBody],
    ]),
  })
  assert.equal(log.getExchange(probe.exchangeId)?.rawRequestBody, null)
  assert.equal(log.getExchange(empty.exchangeId)?.rawRequestBody, null)
})

test('HostFactLog keys exchanges on a validated ExchangeId and fails closed on invalid ids', () => {
  assert.equal(parseExchangeId('ex-bh3-fam-/api/items'), 'ex-bh3-fam-/api/items')
  for (const bad of ['', '  ', ' ex_9 ', 'ex\u0000a', 'ex\na', 42, null, undefined]) {
    assert.equal(parseExchangeId(bad), null, `rejects ${JSON.stringify(bad)}`)
  }
  assert.throws(() => mintExchangeId(' ex_9 '), TypeError)

  const log = new HostFactLog()
  assert.throws(() =>
    log.recordExchange({
      exchangeId: ' ',
      method: 'GET',
      origin: 'http://a',
      pathAndQuery: '/',
      status: 200,
    }),
  )
  const fact = log.recordExchange({
    exchangeId: 'ex_1',
    method: 'GET',
    origin: 'http://a',
    pathAndQuery: '/',
    status: 200,
  })
  assert.equal(log.getExchange('ex_1'), fact)
  assert.equal(log.getExchange(' ex_1 '), undefined)
  assert.equal(log.getExchange(''), undefined)
})

test('mintKernelConfirmedVerdict rejects unconfirmed and thenable verdicts and freezes the witness', () => {
  assert.throws(() => mintKernelConfirmedVerdict({ confirmed: false, reason: 'no' }), TypeError)
  const thenable = { confirmed: true, reason: 'x', then: () => undefined }
  assert.throws(() => mintKernelConfirmedVerdict(thenable), /thenable/)

  const source = { confirmed: true, reason: 'host-observed differential', evidence: { k: 1 } }
  const witness = mintKernelConfirmedVerdict(source)
  assert.equal(witness.confirmed, true)
  assert.equal(Object.isFrozen(witness), true)
  assert.notEqual(witness, source, 'the witness is a fresh envelope, never the caller-owned object')
  assert.throws(() => {
    ;(witness as { confirmed: boolean }).confirmed = false
  }, TypeError)
  source.confirmed = false
  assert.equal(witness.confirmed, true, 'mutating the source after minting cannot flip the witness')

  const kernel = createKernel()
  assert.equal(typeof kernel.evaluateTerminalOracle, 'function')
})

test('brand-cast gate rejects minting or casting KernelConfirmedVerdict outside the kernel manifest', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kcv-gate-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  // Every registered brand ownerFile must exist in the fixture tree, so derive them from the registry.
  const registry = JSON.parse(
    readFileSync(join(REPO_ROOT, 'scripts/brand-registry.json'), 'utf8'),
  ) as { brands: Record<string, { ownerFile: string }> }
  const ownerFiles = Object.values(registry.brands).map(entry => entry.ownerFile)
  for (const rel of new Set([
    'scripts/brand-registry.json',
    'scripts/kernel-manifest.json',
    'src/shared/brands.ts',
    ...ownerFiles,
    'src/server/kernel/index.ts',
  ])) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO_ROOT, rel), join(root, rel))
  }
  const rogue = (rel: string, source: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), source)
  }
  rogue(
    'src/server/engine/forged-verdict-call.ts',
    "import { mintKernelConfirmedVerdict } from '../kernel/spi.ts'\n" +
      "export const forged = mintKernelConfirmedVerdict({ confirmed: true, reason: 'worker' })\n",
  )
  rogue(
    'src/server/engine/forged-verdict-cast.ts',
    "import type { KernelConfirmedVerdict } from '../../shared/brands.ts'\n" +
      'type V = { readonly confirmed: boolean; readonly reason: string }\n' +
      "export const forged = { confirmed: true, reason: 'worker' } as KernelConfirmedVerdict<V>\n",
  )
  const report = checkBrandCasts(root, { version: 1, escapeCasts: {}, legacyRedeclarations: [] })
  const byFile = (file: string) => report.violations.filter(v => v.file === file).map(v => v.vector)
  assert.ok(byFile('src/server/engine/forged-verdict-call.ts').includes('kernel-minter-ref'))
  assert.ok(byFile('src/server/engine/forged-verdict-cast.ts').includes('as-cast'))
  assert.deepEqual(
    byFile('src/server/kernel/index.ts'),
    [],
    'the in-manifest kernel facade caller is legitimate',
  )
  assert.deepEqual(
    byFile('src/server/kernel/spi.ts'),
    [],
    'the owner minter validates before branding',
  )
})

test('evidence-provenance no longer exports the unchecked provenance identity casts', () => {
  const exported = new Set(Object.keys(evidenceProvenance))
  for (const name of ['asHostObserved', 'asHostMinted', 'asWorkerSelected', 'asWorkerAsserted']) {
    assert.equal(exported.has(name), false, `${name} must stay module-private`)
  }

  assert.throws(() => evidenceProvenance.sealHostMintedMacStamp({ mac: 'not-a-mac' }), TypeError)
  const sealed = evidenceProvenance.sealHostMintedMacStamp({ id: 's1', mac: 'a'.repeat(64) })
  assert.equal(Object.isFrozen(sealed), true)
})

test('kernel host ports stay in structural parity with the boundary implementations', () => {
  assert.deepEqual(
    [channelParity, wireParity, sanitizerFitsPort, brokerRequestFitsPort, brokerExchangeFitsPort],
    [true, true, true, true, true],
  )
})
