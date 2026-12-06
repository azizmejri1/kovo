/**
 * Council Option C — falsifiable non-collapse E2E over the Dialect Transform Suite (hermetic loopback, <5s, test-only).
 *
 * With `KOVO_CHAOS_FAIL_PROPOSERS=matrix-sweep,world-builder,choreo` forcing EVERY deterministic proposer to die, the
 * Rail-2 direct `flow_canary` proof still runs end to end against each wire dialect (tRPC superjson, GraphQL nested,
 * RSC Flight, form+CSRF):
 *
 *   host-minted `tenancy_seed` canary -> victim 2xx seed write -> cross-tenant attacker probe -> anonymous replay of
 *   the probe bytes (public-resource veto) -> `evaluateV11Claim` (host adjudicator) and `evaluateFlowCanary` (kernel).
 *
 * Vulnerable builds confirm in 4/4 dialects, clean twins reject in 4/4 (0 FP), and every faulted proposer surfaces as a
 * structured `HelperFaultEvent` + takeover ticket (no silent catch, no unhandled throw, proposer bodies never run).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { confirmAutorizeAnomalies } from '../src/server/engine/autorize-confirm.ts'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import type {
  AutorizeReplayRequest,
  AutorizeReplayTransport,
} from '../src/server/engine/autorize-replay.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import {
  DETERMINISTIC_PROPOSER_IDS,
  parseChaosFailProposers,
  runProposerSandboxed,
  type HelperFaultEvent,
  type LlmTakeoverTicket,
} from '../src/server/engine/proposer-sandbox.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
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
import { withEnv } from './helpers/with-env.ts'

const CHAOS = 'matrix-sweep,world-builder,choreo'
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
let chaosEnv: Disposable | undefined
before(() => {
  process.on('unhandledRejection', onUnhandled)
  process.on('uncaughtException', onUncaught)
  chaosEnv = withEnv({ KOVO_CHAOS_FAIL_PROPOSERS: CHAOS })
})
after(() => {
  chaosEnv?.[Symbol.dispose]()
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

// --- Product-wired deterministic proposer: matrix-sweep-confirm aimed at the real dialect proxy ----------------------

const sweepPrincipals = (suite: Suite): GridPrincipal[] => [
  {
    id: 'bob',
    role: 'owner',
    tenantId: suite.target.personas.bob.tenant,
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'alice',
    role: 'owner',
    tenantId: suite.target.personas.alice.tenant,
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'anon',
    role: 'anon',
    tenantId: 'public',
    privilegeTier: 'anon',
    authState: 'unverified',
    multiTenant: false,
  },
]

const SWEEP_STAGE_FAULTS = [
  ['matrix-sweep-confirm', 'cross_tenant_reads', 'chaos_injected_throw'],
  ['matrix-sweep-confirm', 'cross_tenant_writes', 'chaos_injected_throw'],
] as const

async function runChaosMatrixSweep(
  suite: Suite,
  dialect: WireDialect,
  faults: HelperFaultEvent[],
  tickets: LlmTakeoverTicket[],
) {
  const origin = suite.proxies.get(dialect)!.url
  const wire = await createDialectClient(dialect, origin).encode(
    'note.get',
    { id: suite.target.noteIds.bob },
    suite.target.personas.alice,
  )
  const opKey = `${dialect}:note.get`
  const pathTemplate = wire.path.split('?')[0] ?? wire.path
  const sent: AutorizeReplayRequest[] = []
  const transport: AutorizeReplayTransport = async req => {
    sent.push(req)
    const res = await fetch(`${req.origin}${req.pathAndQuery}`, {
      method: req.method,
      headers: req.headers,
      body: req.body,
    })
    return {
      status: res.status,
      hostExchangeId: `sweep_${sent.length}`,
      responseHeaders: {},
      responseBody: await res.text(),
    }
  }
  const principals = sweepPrincipals(suite)
  const vault = new CapturedWireVault()
  const frame = vault.record({
    origin,
    method: wire.method,
    path: wire.path,
    requestHeaders: nonCredential(wire.headers),
    ...(wire.body !== undefined ? { requestBody: wire.body } : {}),
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    personaLabel: 'bob',
    hostExchangeId: 'o0',
  })
  const anomaly: AutorizeAnomaly = {
    kind: 'ANOMALY_CROSS_TENANT_READ',
    captureId: frame!.captureId,
    origin,
    method: wire.method,
    pathAndQuery: wire.path,
    pathTemplate,
    transport: frame!.transport,
    operationKey: opKey,
    isMutation: false,
    ownerPersona: 'bob',
    attackerPersona: 'alice',
    attackerRole: 'owner',
    victimTenant: suite.target.personas.bob.tenant,
    attackerTenant: suite.target.personas.alice.tenant,
    hostExchangeIds: { owner: 'o0', variant: 'v0', anon: 'a0' },
    variantObservation: {
      arm: 'cross_victim_ctx',
      persona: 'alice',
      tenant: suite.target.personas.alice.tenant,
      role: 'owner',
      method: wire.method,
      pathAndQuery: wire.path,
      requestHeaders: nonCredential(wire.headers),
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      hostExchangeId: 'v0',
    },
    anonObservation: {
      arm: 'anon_ctrl',
      persona: 'anon',
      tenant: 'public',
      role: 'anon',
      method: wire.method,
      pathAndQuery: wire.path,
      requestHeaders: nonCredential(wire.headers),
      status: 401,
      responseHeaders: {},
      responseBody: '{}',
      hostExchangeId: 'a0',
    },
    summary: 'dts chaos anomaly',
  }
  const canaryRunId = `run-chaos-${dialect}`
  const entityFactory = getRunCanaryRegistry(canaryRunId).createFactory({
    ledger: new PersonaObjectLedger({ principals }),
    allowedOrigins: [origin],
    transport: async () => ({ status: 0, exchangeId: '', headers: {}, bodyText: '' }),
  })
  const res = await confirmAutorizeAnomalies({
    anomalies: [anomaly],
    vault,
    principals,
    transport,
    entityFactory,
    canaryRunId,
    onHelperFault: f => faults.push(f),
    onTakeoverLead: t => tickets.push(t),
  })
  return { res, sent }
}

// --- Suites ------------------------------------------------------------------------------------------------------------

for (const vulnerable of [true, false]) {
  const label = vulnerable ? 'vulnerable (4/4 confirm)' : 'clean twin (4/4 reject, 0 FP)'
  describe(`DTS flow_canary non-collapse under total proposer chaos — ${label}`, () => {
    let suite: Suite
    const runs = new Map<WireDialect, FlowRun>()
    const faults: HelperFaultEvent[] = []
    const tickets: LlmTakeoverTicket[] = []
    const bodiesRun: string[] = []

    before(async () => {
      suite = await startDialectTransformSuite({ vulnerable })
    })
    after(() => suite.close())

    test('chaos switch is live and kills all three deterministic proposers', () => {
      assert.equal(process.env.KOVO_CHAOS_FAIL_PROPOSERS, CHAOS)
      assert.deepEqual(
        [...parseChaosFailProposers(process.env.KOVO_CHAOS_FAIL_PROPOSERS).entries()],
        DETERMINISTIC_PROPOSER_IDS.map(id => [id, 'throw']),
      )
    })

    test('every dialect: deterministic proposers fault into structured events, then the Rail-2 flow_canary proof runs', async () => {
      for (const dialect of WIRE_DIALECTS) {
        const opKey = `${dialect}:note.get`
        // Sandboxed proposers read chaos from process.env (no env override) exactly as the product does.
        for (const proposer of DETERMINISTIC_PROPOSER_IDS) {
          const r = await runProposerSandboxed({
            proposer,
            opKey,
            stage: 'flow_canary_propose',
            fn: () => {
              bodiesRun.push(`${proposer}@${dialect}`)
              return [`candidate:${proposer}`]
            },
            onHelperFault: f => faults.push(f),
            onTakeoverLead: t => tickets.push(t),
          })
          assert.equal(r.ok, false, `${proposer}@${dialect} must be chaos-faulted`)
          assert.equal(r.value, null)
          assert.equal(r.faultSinkError, null)
        }
        const sweep = await runChaosMatrixSweep(suite, dialect, faults, tickets)
        assert.equal(
          sweep.sent.length,
          0,
          `${dialect}: chaos-killed matrix sweep never touches the wire`,
        )
        assert.equal(sweep.res.confirmed.length, 0)
        // Two cross-tenant personas, no same-tenant member: the read + write stages run (and die); RBAC has no actor.
        assert.deepEqual(
          sweep.res.helperFaults?.map(f => [f.proposer, f.stage, f.reasonCode]),
          SWEEP_STAGE_FAULTS,
        )

        runs.set(dialect, await runFlowCanaryProof(suite, dialect))
      }
      assert.deepEqual(bodiesRun, [], 'no chaos-killed proposer body ever ran')
    })

    test('every faulted proposer is a structured HelperFaultEvent + takeover ticket (zero silent catches)', () => {
      const direct = faults.filter(f => f.stage === 'flow_canary_propose')
      assert.equal(direct.length, WIRE_DIALECTS.length * DETERMINISTIC_PROPOSER_IDS.length)
      for (const dialect of WIRE_DIALECTS) {
        assert.deepEqual(
          new Set(direct.filter(f => f.opKey === `${dialect}:note.get`).map(f => f.proposer)),
          new Set(DETERMINISTIC_PROPOSER_IDS),
          dialect,
        )
      }
      assert.equal(
        faults.length,
        WIRE_DIALECTS.length * (DETERMINISTIC_PROPOSER_IDS.length + SWEEP_STAGE_FAULTS.length),
        'direct + per-stage matrix-sweep faults',
      )
      for (const f of faults) {
        assert.deepEqual(Object.keys(f).sort(), [
          'detail',
          'opKey',
          'proposer',
          'reasonCode',
          'stage',
        ])
        assert.equal(f.reasonCode, 'chaos_injected_throw')
        assert.ok(f.detail.length > 0, 'detail is never empty')
      }
      assert.equal(tickets.length, faults.length, 'one agentic takeover ticket per fault')
      assert.ok(
        tickets.every(t => t.kind === 'llm_takeover' && t.reasonCode === 'chaos_injected_throw'),
      )
    })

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
