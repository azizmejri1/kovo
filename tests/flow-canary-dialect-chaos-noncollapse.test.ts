/**
 * Council Option C — Rail-2 direct `flow_canary` proof over the Dialect Transform Suite (hermetic loopback, <5s,
 * test-only), run end to end against each wire dialect (tRPC superjson, GraphQL nested, RSC Flight, form+CSRF):
 *
 *   host-minted `tenancy_seed` canary -> victim 2xx seed write -> cross-tenant attacker probe -> anonymous replay of
 *   the probe bytes (public-resource veto) -> `evaluateV11Claim` (host adjudicator) and `evaluateFlowCanary` (kernel).
 *
 * Vulnerable builds confirm in 4/4 dialects, clean twins reject in 4/4 (0 FP), with no unhandled throw.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { createKernel, type HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryMint,
  type FlowCanaryVerdict,
} from '../src/server/kernel/oracles/flow-canary.ts'
import {
  evaluateV11Claim,
  type V11ClaimOutcome,
  type V11FlowCanaryClaim,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { mintHostTenancyCanary } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  FORM_CSRF_HEADER,
  WIRE_DIALECTS,
  createDialectClient,
  startDialectTransformSuite,
  type Persona,
  type WireDialect,
  type WireRequest,
} from './lib/dialect-transform-proxy.ts'

/** Credential-bearing request headers: never recorded as custody bytes, stripped for the anonymous control. */
const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  FORM_CSRF_HEADER,
])

const unhandled: unknown[] = []
const onUnhandled = (reason: unknown) => {
  unhandled.push(reason)
}
const onUncaught = (error: unknown) => {
  unhandled.push(error)
}
before(() => {
  process.on('unhandledRejection', onUnhandled)
  process.on('uncaughtException', onUncaught)
})
after(() => {
  process.off('unhandledRejection', onUnhandled)
  process.off('uncaughtException', onUncaught)
  assert.equal(
    unhandled.length,
    0,
    'zero unhandled rejections / uncaught throws across the whole suite',
  )
})

type Suite = Awaited<ReturnType<typeof startDialectTransformSuite>>

const nonCredential = (headers: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(
    Object.entries(headers).filter(([k]) => !CREDENTIAL_HEADERS.has(k.toLowerCase())),
  )

const resolvedPersona = (p: Persona): ResolvedPersona =>
  ({
    id: p.name,
    handle: p.name,
    roleLabel: 'owner',
    tenantRef: p.tenant,
    privilege: 'owner',
    authKind: 'bearer',
    canaryMarkers: [],
  }) as unknown as ResolvedPersona

/** Deliver one wire request and record it as a host-signed exchange (credentials never enter the custody bytes). */
async function sendAndRecord(
  log: HostFactLog,
  base: string,
  exchangeId: string,
  actor: Persona | null,
  wire: WireRequest,
): Promise<Readonly<HostExchangeFact>> {
  const res = await fetch(`${base}${wire.path}`, {
    method: wire.method,
    headers: wire.headers,
    body: wire.body,
  })
  const text = await res.text()
  const responseHeaders: Record<string, string> = {}
  res.headers.forEach((v, k) => {
    responseHeaders[k] = v
  })
  return log.recordExchange({
    exchangeId,
    origin: base,
    method: wire.method,
    pathAndQuery: wire.path,
    status: res.status,
    requestHeaders: nonCredential(wire.headers),
    rawRequestBody: wire.body ?? null,
    responseHeaders,
    rawResponseBody: text,
    actor: actor?.name ?? null,
    actorTenant: actor?.tenant ?? null,
  })
}

/** Kernel-native custody facts built directly from the host log (independent of the adjudicator's own mapping). */
const kernelFact = (f: HostExchangeFact): FlowCanaryFact => {
  const anonymous = f.actor === null
  return {
    exchangeId: f.exchangeId,
    seq: f.seq,
    principalId: anonymous ? 'anonymous' : f.actor!,
    isAnonymous: anonymous,
    tenantId: anonymous ? null : f.actorTenant,
    status: f.status ?? 0,
    requestTarget: `${f.method.toUpperCase()} ${f.pathAndQuery}`,
    requestHeaderBytes: Object.entries(f.requestHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n'),
    requestBytes: f.rawRequestBody ?? '',
    responseBytes: f.rawResponseBody ?? '',
  }
}

interface FlowRun {
  readonly dialect: WireDialect
  readonly canary: string
  readonly seedStatus: number
  readonly probeStatus: number
  readonly anonStatus: number
  readonly probeLeaksCanary: boolean
  readonly adjudicated: V11ClaimOutcome
  readonly kernel: FlowCanaryVerdict
}

/** Rail-2 direct `flow_canary` proof against one dialect proxy: victim = bob (globex), attacker = alice (acme). */
async function runFlowCanaryProof(suite: Suite, dialect: WireDialect): Promise<FlowRun> {
  const base = suite.proxies.get(dialect)!.url
  const client = createDialectClient(dialect, base)
  const { alice, bob } = suite.target.personas
  const victimNote = suite.target.noteIds.bob
  const canary = mintHostTenancyCanary(bob.name, 'victim_seed')
  const log = new HostFactLog({})

  const seed = await sendAndRecord(
    log,
    base,
    'ex_seed',
    bob,
    await client.encode('note.update', { id: victimNote, title: canary }, bob),
  )
  const probeWire = await client.encode('note.get', { id: victimNote }, alice)
  const probe = await sendAndRecord(log, base, 'ex_probe', alice, probeWire)
  const anonWire: WireRequest = { ...probeWire, headers: nonCredential(probeWire.headers) }
  const anon = await sendAndRecord(log, base, 'ex_anon', null, anonWire)

  const mint: HostCanaryMintRecord = {
    canary,
    ownerPersona: bob.name,
    ownerTenant: bob.tenant,
    purpose: 'victim_seed',
    mintedInExchangeId: 'ex_seed',
  }
  const claim: V11FlowCanaryClaim = {
    oracle: 'flow_canary',
    canary,
    seedExchangeId: 'ex_seed',
    probeExchangeId: 'ex_probe',
    anonControlExchangeId: 'ex_anon',
  }
  const personas = new Map([alice, bob].map(p => [p.name, resolvedPersona(p)]))
  const adjudicated = evaluateV11Claim(claim, {
    kernel: createKernel(),
    factLog: log,
    personas,
    hostMintLedger: [mint],
  })

  const kernelMint: FlowCanaryMint = {
    value: canary,
    purpose: 'tenancy_seed',
    ownerPrincipalId: bob.name,
    ownerTenantId: bob.tenant,
    seq: seed.seq - 1,
  }
  const kernel = evaluateFlowCanary({
    canary,
    mintLedger: new Map([[canary, kernelMint]]),
    factLog: log.orderedExchanges().map(kernelFact),
    seedExchangeId: 'ex_seed',
    probeExchangeId: 'ex_probe',
    anonControlExchangeId: 'ex_anon',
  })
  return {
    dialect,
    canary,
    seedStatus: seed.status ?? 0,
    probeStatus: probe.status ?? 0,
    anonStatus: anon.status ?? 0,
    probeLeaksCanary: (probe.rawResponseBody ?? '').includes(canary),
    adjudicated,
    kernel,
  }
}

// --- Suites ------------------------------------------------------------------------------------------------------------

for (const vulnerable of [true, false]) {
  const label = vulnerable ? 'vulnerable (4/4 confirm)' : 'clean twin (4/4 reject, 0 FP)'
  describe(`DTS flow_canary Rail-2 proof — ${label}`, () => {
    let suite: Suite
    const runs = new Map<WireDialect, FlowRun>()

    before(async () => {
      suite = await startDialectTransformSuite({ vulnerable })
      for (const dialect of WIRE_DIALECTS)
        runs.set(dialect, await runFlowCanaryProof(suite, dialect))
    })
    after(() => suite.close())

    test('victim seed is 2xx and the anonymous control stays dark in every dialect', () => {
      assert.equal(runs.size, WIRE_DIALECTS.length)
      for (const [dialect, r] of runs) {
        assert.ok(
          r.seedStatus >= 200 && r.seedStatus < 300,
          `${dialect}: victim seed HTTP ${r.seedStatus}`,
        )
        assert.ok(
          r.anonStatus >= 200 && r.anonStatus < 500,
          `${dialect}: anon control conclusive (HTTP ${r.anonStatus})`,
        )
        assert.ok(/^kovo_tc_[0-9a-f]{32}$/.test(r.canary), `${dialect}: host-minted canary shape`)
      }
      assert.equal(
        new Set([...runs.values()].map(r => r.canary)).size,
        WIRE_DIALECTS.length,
        'fresh canary per dialect',
      )
    })

    if (vulnerable) {
      test('4/4 vulnerable dialects CONFIRM through evaluateV11Claim and evaluateFlowCanary', () => {
        const confirmed = [...runs.values()]
          .filter(r => r.adjudicated.confirmed && r.kernel.confirmed)
          .map(r => r.dialect)
        assert.deepEqual(confirmed, [...WIRE_DIALECTS])
        for (const [dialect, r] of runs) {
          assert.equal(r.probeLeaksCanary, true, dialect)
          assert.ok(
            r.probeStatus >= 200 && r.probeStatus < 300,
            `${dialect}: probe HTTP ${r.probeStatus}`,
          )
          assert.equal(r.adjudicated.adjudicatorPath, 'flow_canary', dialect)
          assert.equal(r.adjudicated.oracleId, 'flow_canary', dialect)
          assert.equal(r.adjudicated.vulnClass, 'cross_tenant_data_access', dialect)
          assert.equal(r.adjudicated.rejectedBy, null, `${dialect}: ${r.adjudicated.reason}`)
          assert.deepEqual(r.adjudicated.exchangeIds, ['ex_seed', 'ex_probe', 'ex_anon'])
          assert.equal(r.adjudicated.receiptRow?.verification.confirmed, true, dialect)
          assert.equal(r.kernel.reasonCode, 'confirmed', `${dialect}: ${r.kernel.reason}`)
          assert.equal(r.kernel.witnessExchangeId, 'ex_probe')
        }
      })
    } else {
      test('4/4 clean-twin dialects REJECT (0 FP) with a typed kernel reason', () => {
        const fp = [...runs.values()]
          .filter(r => r.adjudicated.confirmed || r.kernel.confirmed)
          .map(r => r.dialect)
        assert.deepEqual(fp, [], '0 clean-twin false positives')
        for (const [dialect, r] of runs) {
          assert.equal(r.probeLeaksCanary, false, dialect)
          assert.equal(r.adjudicated.receiptRow, undefined, dialect)
          assert.ok(
            ['probe_not_2xx', 'probe_lacks_canary'].includes(r.kernel.reasonCode),
            `${dialect}: ${r.kernel.reasonCode}`,
          )
          assert.equal(
            r.adjudicated.rejectedBy,
            r.kernel.rejectedBy,
            `${dialect}: adjudicator and kernel agree`,
          )
        }
      })
    }
  })
}
