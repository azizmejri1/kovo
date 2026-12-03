// @kernel
/**
 * Stream W4-B1 — frozen `createKernel()` registry, D6=B `ObservationPort` SPI, and mutable-global retirement.
 *
 * Defensive QA verification covering:
 *  1. `createKernel()` returns a frozen facade binding the pure synchronous verdict core.
 *  2. `createKernel({ extraTerminalOracles })` isolates instance handlers (no shared-registry pollution).
 *  3. The default `TerminalOracleRegistry` is sealed; legacy exports keep their exact behavior.
 *  4. D6=B: a mock `ObservationPort` satisfies the narrow async contract while every kernel verdict
 *     method is synchronous and thenable results fail closed.
 *  5. `host-fact-log.ts` keeps host signing and non-auth placement header filtering intact (D1=A).
 *  6. `AppRuntime` exposes a frozen kernel wired through `createKernel()`.
 *  7. Governance: kernel purity reports zero verdict-core async and zero retired violations.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKernelPurity } from '../scripts/check-kernel-purity.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { verifyHostRecordSignature, type HostSignableRecord } from '../src/server/composite-receipt.ts'
import { HostFactLog, deriveCredentialPlacement } from '../src/server/host-fact-log.ts'
import {
  KERNEL_SPI_VERSION,
  assertSynchronousVerdict,
  createKernel,
  createKernelEnv,
  fixedKernelClock,
  type ObservationPort,
  type ObservationRequest,
  type ObservationResult,
} from '../src/server/kernel/index.ts'
import {
  TerminalOracleRegistry,
  UnregisteredTerminalOracleError,
  type V8FamilyHandler as V8FamilyHandlerLike,
  defaultTerminalOracleRegistry,
  evaluateTerminalOracle,
  registerDefaultTerminalOracleRegistry,
} from '../src/server/terminal-oracle-registry.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/oracles/sca-corroborated-cve.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const VERDICT_METHODS = ['verifyReceipt', 'verifyCompositeReceipt', 'evaluateClaims', 'evaluateTerminalOracle', 'classifyTerminalEffect', 'hasAuthorityInTenant'] as const
const SIGNING_KEY = 'w4b1-host-signing-key-0123456789abcdef'
const ORIGIN = 'http://127.0.0.1:4100'

function sentinelV8Handler(reason: string): V8FamilyHandlerLike {
  return (_factLog, family) => ({ family, required: true, satisfied: false, reason })
}

function signedFactLog(): HostFactLog {
  const log = new HostFactLog({ signingKey: SIGNING_KEY })
  log.recordExchange({
    exchangeId: 'w4b1-ctl',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/v1/reports/rep-41',
    status: 403,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"error":"forbidden"}',
  })
  return log
}

test('W4-B1.1: createKernel() returns a frozen facade binding the synchronous verdict core', () => {
  const kernel = createKernel()
  assert.equal(Object.isFrozen(kernel), true)
  assert.equal(Object.isFrozen(kernel.env), true)
  assert.equal(kernel.spiVersion, KERNEL_SPI_VERSION)
  for (const name of VERDICT_METHODS) assert.equal(typeof kernel[name], 'function', `kernel.${name} must be bound`)
  assert.equal(kernel.terminalOracles, defaultTerminalOracleRegistry, 'no extras -> sealed shared default (verdict-identical)')
  assert.throws(() => { (kernel as unknown as Record<string, unknown>).verifyReceipt = () => ({ confirmed: true }) }, TypeError)
  assert.throws(() => { (kernel as unknown as Record<string, unknown>).injected = true }, TypeError)
  assert.throws(() => { delete (kernel as unknown as Record<string, unknown>).evaluateClaims }, TypeError)

  // Verdict-identical to the legacy free function on a malformed receipt (fail-closed path).
  const log = signedFactLog()
  const viaKernel = kernel.evaluateTerminalOracle(log, { kind: 'single_hop', receipt: { not: 'a receipt' } })
  const viaLegacy = evaluateTerminalOracle(log, { kind: 'single_hop', receipt: { not: 'a receipt' } })
  assert.equal(viaKernel.confirmed, false)
  assert.deepEqual(viaKernel, viaLegacy)
  const effect = kernel.classifyTerminalEffect({ status: 403, method: 'GET', route: '/v1/reports/rep-41' })
  assert.equal(effect.isProtectedEffect, false)
  assert.equal(kernel.hasAuthorityInTenant({ actor: 'member_a', role: 'member' }, 'tenant-b').authorized, false)
})

test('W4-B1.2: extraTerminalOracles are isolated to the returned kernel instance', () => {
  const isolated = createKernel({ extraTerminalOracles: { v8Families: { economic_conservation: sentinelV8Handler('w4b1-instance-sentinel') } } })
  const sibling = createKernel()
  assert.notEqual(isolated.terminalOracles, defaultTerminalOracleRegistry)
  assert.equal(isolated.terminalOracles.sealed, true)
  const pointer = { kind: 'v8_family', family: 'economic_conservation', rawInput: {} } as const
  const log = signedFactLog()
  assert.equal(isolated.evaluateTerminalOracle(log, pointer).reason, 'w4b1-instance-sentinel')
  assert.notEqual(sibling.evaluateTerminalOracle(log, pointer).reason, 'w4b1-instance-sentinel')
  assert.notEqual(defaultTerminalOracleRegistry.evaluate(log, pointer).reason, 'w4b1-instance-sentinel')
  assert.notEqual(evaluateTerminalOracle(log, pointer).reason, 'w4b1-instance-sentinel')

  assert.deepEqual(isolated.resolveTerminalOracle('economic_conservation'), { id: 'economic_conservation', kind: 'v8_family', builtIn: false })
  assert.deepEqual(sibling.resolveTerminalOracle('economic_conservation'), { id: 'economic_conservation', kind: 'v8_family', builtIn: true })
  assert.equal(isolated.resolveTerminalOracle('not-an-oracle'), null)
  assert.deepEqual([...isolated.listTerminalOracleClasses()].sort(), [...sibling.listTerminalOracleClasses()].sort())
  assert.equal(Object.isFrozen(isolated.listTerminalOracleClasses()), true)
  assert.throws(() => isolated.terminalOracles.registerV8Family('economic_conservation', sentinelV8Handler('late')), TypeError)

  // Unknown extension ids fail closed instead of being silently ignored.
  assert.throws(() => createKernel({ extraTerminalOracles: { v8Families: { not_a_family: sentinelV8Handler('x') } as never } }), TypeError)
  assert.throws(() => createKernel({ extraTerminalOracles: { singleHopRules: { not_a_rule: () => ({}) } as never } }), TypeError)
})

test('W4-B1.3: default registry is sealed; legacy registry exports behave identically', () => {
  assert.equal(defaultTerminalOracleRegistry.sealed, true)
  assert.throws(() => defaultTerminalOracleRegistry.registerV8Family('economic_conservation', sentinelV8Handler('global')), TypeError)
  assert.throws(() => defaultTerminalOracleRegistry.registerSingleHopRule(defaultTerminalOracleRegistry.listRegisteredRules()[0]!, () => ({}) as never), TypeError)

  // Explicitly constructed registries stay mutable (back-compat for instance-scoped composition).
  const local = new TerminalOracleRegistry()
  assert.equal(local.sealed, false)
  assert.deepEqual(local.listRegisteredRules(), defaultTerminalOracleRegistry.listRegisteredRules())
  assert.deepEqual(local.listRegisteredV8Families(), defaultTerminalOracleRegistry.listRegisteredV8Families())
  local.registerV8Family('economic_conservation', sentinelV8Handler('local-only'))
  const log = signedFactLog()
  const pointer = { kind: 'v8_family', family: 'economic_conservation', rawInput: {} } as const
  assert.equal(local.evaluate(log, pointer).reason, 'local-only')
  assert.notEqual(evaluateTerminalOracle(log, pointer).reason, 'local-only')
  assert.deepEqual(new TerminalOracleRegistry({ registerDefaults: false }).listRegisteredRules(), [])

  // Fail-closed unbind / rebind of the process default keeps R3-16 semantics.
  try {
    assert.equal(registerDefaultTerminalOracleRegistry(null), null)
    assert.throws(() => evaluateTerminalOracle(log, pointer), UnregisteredTerminalOracleError)
  } finally {
    assert.equal(registerDefaultTerminalOracleRegistry(defaultTerminalOracleRegistry), defaultTerminalOracleRegistry)
  }
  assert.deepEqual(evaluateTerminalOracle(log, pointer), defaultTerminalOracleRegistry.evaluate(log, pointer))
})

test('W4-B1.4: D6=B ObservationPort is the only async contract; kernel verdicts stay synchronous', async () => {
  const seen: ObservationRequest[] = []
  const port: ObservationPort = {
    channels: ['replay'],
    observe: request => {
      seen.push(request)
      const result: ObservationResult = Object.freeze({ requestId: request.id, channel: request.channel, status: 'observed', observedAtMs: 1_000, exchangeIds: Object.freeze(['w4b1-ctl']), facts: Object.freeze({ status: 403 }) })
      return Promise.resolve(result)
    },
  }
  const observed = await port.observe({ id: 'obs-1', channel: 'replay', exchangeRef: 'w4b1-ctl' })
  assert.equal(observed.requestId, 'obs-1')
  assert.equal(Object.isFrozen(observed), true)
  assert.equal(seen.length, 1)

  const kernel = createKernel()
  const AsyncFunction = (async () => {}).constructor
  for (const name of VERDICT_METHODS) assert.equal(kernel[name] instanceof AsyncFunction, false, `kernel.${name} must not be async`)
  const result = kernel.evaluateTerminalOracle(signedFactLog(), { kind: 'single_hop', receipt: null })
  assert.equal(typeof (result as unknown as { then?: unknown }).then, 'undefined')

  assert.throws(() => assertSynchronousVerdict(Promise.resolve({ confirmed: true }), 'probe'), TypeError)
  assert.deepEqual(assertSynchronousVerdict({ confirmed: false, reason: 'sync' }, 'probe'), { confirmed: false, reason: 'sync' })
  const thenableHandler = (() => Promise.resolve({ required: true, satisfied: true, reason: 'async' })) as unknown as V8FamilyHandlerLike
  const smuggled = createKernel({ extraTerminalOracles: { v8Families: { economic_conservation: thenableHandler } } })
  assert.throws(() => smuggled.evaluateTerminalOracle(signedFactLog(), { kind: 'v8_family', family: 'economic_conservation', rawInput: {} }), TypeError)

  const env = createKernelEnv({ epochMs: 42, seed: 'w4b1', mode: 'test', metadata: { stream: 'W4-B1' } })
  assert.equal(env.clock.now(), 42)
  assert.equal(Object.isFrozen(env.metadata), true)
  assert.equal(createKernel({ env }).env.seed, 'w4b1')
  assert.equal(fixedKernelClock().now(), 0)
  assert.throws(() => createKernelEnv({ seed: '' }), TypeError)
  assert.throws(() => createKernelEnv({ mode: 'live' as never }), TypeError)
  assert.throws(() => fixedKernelClock(Number.NaN), TypeError)
})

test('W4-B1.5: host-fact-log keeps signing and non-auth placement header filtering (D1=A)', () => {
  const entry = signedFactLog().toHostSignedTranscript().entries?.[0] as HostSignableRecord | undefined
  assert.ok(entry, 'signed host entry')
  assert.equal(verifyHostRecordSignature(entry, SIGNING_KEY), true)
  assert.equal(verifyHostRecordSignature(entry, `${SIGNING_KEY}-tampered`), false)

  const placement = deriveCredentialPlacement(null, { headerNames: ['Cookie', 'X-CSRF-Token', 'x-xsrf-token', 'X-Tenant-Auth'] })
  assert.deepEqual(placement.headerNames, ['x-tenant-auth'])
  // Repeated derivation is stable (the filter set is never mutated by callers).
  assert.deepEqual(deriveCredentialPlacement(null, { headerNames: ['cookie'] }).headerNames ?? [], [])
})

test('W4-B1.6: AppRuntime exposes a frozen kernel wired via createKernel()', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w4b1-runtime-'))
  const runtime = new AppRuntime({ dataDir: dir, maintenance: false })
  t.after(async () => {
    await runtime.dispose()
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(Object.isFrozen(runtime.kernel), true)
  assert.equal(runtime.kernel.spiVersion, KERNEL_SPI_VERSION)
  assert.equal(runtime.kernel.terminalOracles, defaultTerminalOracleRegistry)
  for (const name of VERDICT_METHODS) assert.equal(typeof runtime.kernel[name], 'function')
  assert.notEqual(runtime.kernel, createKernel(), 'each runtime owns its own frozen facade instance')
})

test('W4-B1.7: kernel purity governance — zero verdict-core async and retired mutable globals', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  for (const file of ['src/server/kernel/spi.ts', 'src/server/kernel/index.ts', 'src/server/terminal-oracle-registry.ts', 'src/server/host-fact-log.ts']) {
    assert.equal(manifest.files.has(file), true, `${file} must be in the confirmation-kernel manifest`)
  }
  const report = runKernelPurity({ rootDir: REPO_ROOT })
  assert.equal(report.error, null)
  assert.equal(report.ok, true, `purity regressions: ${JSON.stringify(report.regressions)}`)
  assert.equal(report.totals['async-in-verdict-core'], 0)
  for (const file of ['src/server/kernel/spi.ts', 'src/server/kernel/index.ts', 'src/server/terminal-oracle-registry.ts']) {
    assert.deepEqual(report.violations.filter(v => v.file === file), [], `${file} must have zero purity violations`)
    assert.equal(report.roles[file], 'verdict-core')
  }
  assert.deepEqual(report.violations.filter(v => v.file === 'src/server/host-fact-log.ts' && v.category === 'module-level-mutable-state'), [])
})

test('W4-B1.8: R3-05 runtime immutability & ES private encapsulation of sealed TerminalOracleRegistry', () => {
  const isolated = createKernel({
    extraTerminalOracles: { v8Families: { economic_conservation: sentinelV8Handler('w4b1-encap-sentinel') } },
  })
  assert.equal(Object.isFrozen(defaultTerminalOracleRegistry), true)
  assert.equal(Object.isFrozen(isolated.terminalOracles), true)

  // Runtime tampering with `sealed` or `evaluate` must fail closed with TypeError.
  assert.throws(() => { (defaultTerminalOracleRegistry as unknown as Record<string, unknown>).sealed = false }, TypeError)
  assert.throws(() => { (defaultTerminalOracleRegistry as unknown as Record<string, unknown>).evaluate = () => ({ confirmed: true }) }, TypeError)
  assert.throws(() => { (isolated.terminalOracles as unknown as Record<string, unknown>).sealed = false }, TypeError)
  assert.equal(defaultTerminalOracleRegistry.sealed, true)
  assert.throws(() => defaultTerminalOracleRegistry.registerV8Family('economic_conservation', sentinelV8Handler('post-tamper')), TypeError)

  // Handler Maps and budget ledger are ES #private fields — never exposed via reflection.
  const ownNames = new Set(Object.getOwnPropertyNames(defaultTerminalOracleRegistry))
  assert.equal(ownNames.has('singleHopRules'), false)
  assert.equal(ownNames.has('v8Families'), false)
  assert.equal(ownNames.has('defaultPublicnessReplayBudget'), false)
  assert.equal((defaultTerminalOracleRegistry as unknown as Record<string, unknown>).singleHopRules, undefined)
  assert.equal((defaultTerminalOracleRegistry as unknown as Record<string, unknown>).v8Families, undefined)

  // Returned rule/family lists are frozen snapshots.
  const rules = defaultTerminalOracleRegistry.listRegisteredRules()
  const families = defaultTerminalOracleRegistry.listRegisteredV8Families()
  assert.equal(Object.isFrozen(rules), true)
  assert.equal(Object.isFrozen(families), true)
  assert.throws(() => { (rules as unknown as string[]).push('forged') }, TypeError)
  assert.throws(() => { (families as unknown as string[]).push('forged') }, TypeError)

  // Spoofed non-TerminalOracleRegistry objects cannot be bound via registerDefaultTerminalOracleRegistry.
  assert.throws(
    () => registerDefaultTerminalOracleRegistry({ evaluate: () => ({ confirmed: true }) } as unknown as TerminalOracleRegistry),
    TypeError,
  )

  // Unsealed registries still validate rule/family names and handler types fail-closed.
  const local = new TerminalOracleRegistry()
  assert.throws(() => local.registerSingleHopRule('not_a_rule' as never, () => ({}) as never), TypeError)
  assert.throws(() => local.registerV8Family('not_a_family' as never, sentinelV8Handler('bad')), TypeError)
  assert.throws(() => local.registerV8Family('economic_conservation', null as never), TypeError)
})

test('W4-B1.9: R3-05 monotonic guard blocks permissive extraTerminalOracles from overriding built-in rejections', () => {
  const log = signedFactLog()
  const v8Pointer = { kind: 'v8_family', family: 'economic_conservation', rawInput: {} } as const

  // Built-in rejects an empty economic_conservation input; a permissive extra handler MUST NOT flip it to confirmed.
  const permissiveV8 = createKernel({
    extraTerminalOracles: {
      v8Families: {
        economic_conservation: (_fl, family) => ({ family, required: true, satisfied: true, reason: 'forged-confirm' }),
      },
    },
  })
  const v8Blocked = permissiveV8.evaluateTerminalOracle(log, v8Pointer)
  assert.equal(v8Blocked.confirmed, false)
  assert.equal(v8Blocked.v8Decision?.required, true)
  assert.equal(v8Blocked.v8Decision?.satisfied, false)
  assert.equal(v8Blocked.evidence?.rejectedBy, 'builtin_oracle_monotonic_guard')

  // Downgrading `required: false` on a rejecting built-in v8 oracle must also fail closed.
  const downgradeV8 = createKernel({
    extraTerminalOracles: {
      v8Families: {
        economic_conservation: (_fl, family) => ({ family, required: false, satisfied: false, reason: 'downgrade-optional' }),
      },
    },
  })
  const v8Downgraded = downgradeV8.evaluateTerminalOracle(log, v8Pointer)
  assert.equal(v8Downgraded.confirmed, false)
  assert.equal(v8Downgraded.v8Decision?.required, true)
  assert.equal(v8Downgraded.evidence?.rejectedBy, 'builtin_oracle_monotonic_guard')

  // Permissive single-hop handler cannot override a built-in rejecting single-hop oracle.
  const RECEIPT_ORIGIN = 'https://app.example.test'
  const forgedSingleHopReceipt = {
    vulnClass: 'bola',
    target: { origin: RECEIPT_ORIGIN, method: 'GET', pathAndQuery: '/v1/reports/rep-41' },
    claimedDelta: 'forged single-hop claim',
    exchangeIds: ['w4b1-ctl'],
    oobEventIds: [],
    browserTraceIds: [],
  }
  const permissiveSingleHop = createKernel({
    extraTerminalOracles: {
      singleHopRules: {
        impact: () => ({
          confirmed: true,
          vulnClass: 'bola',
          rule: 'impact',
          reason: 'forged-single-hop-confirm',
          observed: '403',
          expected: '200',
        }),
      },
    },
  })
  const shBlocked = permissiveSingleHop.evaluateTerminalOracle(log, { kind: 'single_hop', receipt: forgedSingleHopReceipt })
  assert.equal(shBlocked.confirmed, false)
  assert.equal(shBlocked.singleHop?.confirmed, false)
  assert.equal(shBlocked.singleHop?.failureCode, 'oracle_disagreement')
  assert.equal(shBlocked.evidence?.rejectedBy, 'builtin_oracle_monotonic_guard')

  // Malformed handler return values fail closed with TypeError.
  const malformedKernel = createKernel({
    extraTerminalOracles: {
      v8Families: {
        economic_conservation: (() => ({ bad: true })) as unknown as V8FamilyHandlerLike,
      },
    },
  })
  assert.throws(() => malformedKernel.evaluateTerminalOracle(log, v8Pointer), TypeError)

  // Invalid extraTerminalOracles containers / unknown keys fail closed instead of falling back to default.
  assert.throws(() => createKernel(null as never), TypeError)
  assert.throws(() => createKernel({ extraTerminalOracles: null as never }), TypeError)
  assert.throws(() => createKernel({ extraTerminalOracles: { unknownKey: {} } as never }), TypeError)
  assert.throws(() => createKernel({ extraTerminalOracles: { v8Families: 'bad' } as never }), TypeError)
  assert.throws(() => createKernel({ extraTerminalOracles: { singleHopRules: [] } as never }), TypeError)
})

test('W4-B1.10: R3-05 composite oracleEvaluator cannot be hijacked and kernel instances isolate publicness budgets', () => {
  const log = signedFactLog()
  const transcript = log.toHostSignedTranscript()
  const kernel = createKernel()
  const spoofEvaluator = {
    evaluate: () => ({ confirmed: true, kind: 'v8_family' as const, familyOrRule: 'dual_tenant_abac', reason: 'spoofed' }),
  }

  // kernel.verifyCompositeReceipt rejects foreign oracleEvaluator overrides fail-closed.
  assert.throws(() => kernel.verifyCompositeReceipt({}, transcript, { oracleEvaluator: spoofEvaluator }), TypeError)
  assert.throws(() => kernel.verifyCompositeReceipt({}, transcript, null as never), TypeError)

  // Passing `{ oracleEvaluator: undefined }` still pins the kernel's bound registry even when global default is unbound.
  try {
    registerDefaultTerminalOracleRegistry(null)
    const res = kernel.verifyCompositeReceipt({}, transcript, { oracleEvaluator: undefined })
    assert.equal(res.confirmed, false)
  } finally {
    registerDefaultTerminalOracleRegistry(defaultTerminalOracleRegistry)
  }

  // TerminalOracleRegistry.evaluate rejects foreign compositeOptions.oracleEvaluator on composite & envelope paths.
  assert.throws(
    () => defaultTerminalOracleRegistry.evaluate(log, { kind: 'composite', receipt: {} }, { compositeOptions: { oracleEvaluator: spoofEvaluator } }),
    TypeError,
  )
  const RECEIPT_ORIGIN = 'https://app.example.test'
  const minimalReceipt = {
    vulnClass: 'bola',
    target: { origin: RECEIPT_ORIGIN, method: 'GET', pathAndQuery: '/v1/reports/rep-41' },
    claimedDelta: 'envelope spoof attempt',
    exchangeIds: ['w4b1-ctl'],
    oobEventIds: [],
    browserTraceIds: [],
  }
  assert.throws(
    () => defaultTerminalOracleRegistry.evaluate(
      log,
      { kind: 'single_hop', receipt: minimalReceipt, enforceCompositeEnvelope: true },
      { compositeOptions: { oracleEvaluator: spoofEvaluator } },
    ),
    TypeError,
  )

  // Two independent createKernel() instances sharing defaultTerminalOracleRegistry do not leak publicness replay counts.
  const k1 = createKernel()
  const k2 = createKernel()
  assert.equal(k1.terminalOracles, defaultTerminalOracleRegistry)
  assert.equal(k2.terminalOracles, defaultTerminalOracleRegistry)
  const pubLog = new HostFactLog({ signingKey: SIGNING_KEY })
  pubLog.recordExchange({
    exchangeId: 'pub-ctl',
    arm: 'control',
    actor: 'member_a',
    actorRole: 'member',
    actorTenant: 'tenant-a',
    method: 'GET',
    origin: RECEIPT_ORIGIN,
    pathAndQuery: '/v1/private/item-1',
    status: 403,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"error":"forbidden"}',
  })
  pubLog.recordExchange({
    exchangeId: 'pub-prb',
    arm: 'probe',
    actor: 'member_a',
    actorRole: 'member',
    actorTenant: 'tenant-a',
    method: 'GET',
    origin: RECEIPT_ORIGIN,
    pathAndQuery: '/v1/private/item-1',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: '{"id":"item-1","tenant":"tenant-b","secret":"s1"}',
  })
  const pubReceipt = {
    vulnClass: 'bola',
    target: { origin: RECEIPT_ORIGIN, method: 'GET', pathAndQuery: '/v1/private/item-1' },
    claimedDelta: 'publicness isolation test',
    exchangeIds: ['pub-ctl', 'pub-prb'],
    oobEventIds: [],
    browserTraceIds: [],
  }
  let k1Probes = 0
  let k2Probes = 0
  // Exhaust default per-route cap (default 2) on k1 for runId='shared-run', then verify k2 still executes its own probe.
  for (let i = 0; i < 4; i++) {
    k1.evaluateTerminalOracle(
      pubLog,
      { kind: 'single_hop', receipt: pubReceipt },
      {
        runId: 'w4b1-shared-run',
        publicnessReplayProbe: () => {
          k1Probes++
          return null
        },
      },
    )
  }
  k2.evaluateTerminalOracle(
    pubLog,
    { kind: 'single_hop', receipt: pubReceipt },
    {
      runId: 'w4b1-shared-run',
      publicnessReplayProbe: () => {
        k2Probes++
        return null
      },
    },
  )
  assert.ok(k1Probes >= 1, 'k1 should execute bounded publicness replay probes')
  assert.equal(k2Probes, 1, 'k2 must have its own isolated publicness replay budget independent of k1')
})

test('W4-B1.11: R3-05 createKernelEnv freezes custom clocks and rejects hostile metadata/clock inputs', () => {
  const mutableClock = { now: () => 1234 }
  const env = createKernelEnv({ clock: mutableClock })
  assert.equal(Object.isFrozen(env.clock), true)
  assert.equal(env.clock.now(), 1234)
  // Mutating the caller's object after createKernelEnv cannot alter the bound clock.
  mutableClock.now = () => 9999
  assert.equal(env.clock.now(), 1234)
  assert.throws(() => { (env.clock as { now: () => number }).now = () => 0 }, TypeError)

  // Hostile custom clocks returning non-finite or thenable values fail closed.
  const nanEnv = createKernelEnv({ clock: { now: () => Number.NaN } })
  assert.throws(() => nanEnv.clock.now(), TypeError)
  const asyncClockEnv = createKernelEnv({ clock: { now: (() => Promise.resolve(1)) as unknown as () => number } })
  assert.throws(() => asyncClockEnv.clock.now(), TypeError)

  // Invalid inputs & prototype-poisoning metadata keys fail closed.
  assert.throws(() => createKernelEnv(null as never), TypeError)
  assert.throws(() => createKernelEnv({ clock: null as never }), TypeError)
  assert.throws(() => createKernelEnv({ clock: { now: () => 1 }, epochMs: Number.NaN }), TypeError)
  assert.throws(() => createKernelEnv({ metadata: 'not-an-object' as never }), TypeError)
  assert.throws(() => createKernelEnv({ metadata: JSON.parse('{"__proto__":"evil"}') }), TypeError)
  assert.throws(() => createKernelEnv({ metadata: { constructor: 'evil' } }), TypeError)
  assert.throws(() => createKernelEnv({ metadata: { prototype: 'evil' } }), TypeError)
})

test('C5g: TerminalOracleRegistry prototype-safe extraOracles, composite binding, and modern_saas custody fail closed', () => {
  const log = signedFactLog()

  // Own-property-only extraOracles: prototype-inherited handlers are ignored and __proto__ keys throw TypeError.
  assert.throws(
    () => new TerminalOracleRegistry({ extraOracles: JSON.parse('{"__proto__":{}}') as never }),
    TypeError,
  )
  const inheritedExtra = Object.create({
    v8Families: { economic_conservation: sentinelV8Handler('inherited-proto-override') },
  })
  const regFromInherited = new TerminalOracleRegistry({ extraOracles: inheritedExtra })
  const v8Ptr = { kind: 'v8_family', family: 'economic_conservation', rawInput: {} } as const
  assert.notEqual(regFromInherited.evaluate(log, v8Ptr).reason, 'inherited-proto-override')

  // Composite embedded terminal proofReceipt class mismatch and cross-hop citation both fail closed.
  const embeddedBase = {
    vulnClass: 'sqli',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/reports/rep-41' },
    claimedDelta: 'mismatched class',
    exchangeIds: ['w4b1-ctl'],
    oobEventIds: [],
    browserTraceIds: [],
  }
  const classMismatch = defaultTerminalOracleRegistry.evaluate(log, {
    kind: 'composite',
    receipt: {
      terminalVulnClass: 'bola',
      hops: [{ hopId: 'h2', exchangeIds: ['w4b1-ctl'] }],
      terminalImpact: { terminalHopId: 'h2', proofReceipt: embeddedBase },
    },
  })
  assert.equal(classMismatch.confirmed, false)
  assert.match(classMismatch.reason, /does not match composite terminalVulnClass/)

  const crossHop = defaultTerminalOracleRegistry.evaluate(log, {
    kind: 'composite',
    receipt: {
      terminalVulnClass: 'bola',
      hops: [{ hopId: 'h1', exchangeIds: ['w4b1-ctl'] }, { hopId: 'h2', exchangeIds: ['other-ex'] }],
      terminalImpact: { terminalHopId: 'h2', proofReceipt: { ...embeddedBase, vulnClass: 'bola' } },
    },
  })
  assert.equal(crossHop.confirmed, false)
  assert.match(crossHop.reason, /outside terminal hop "h2"/)

  // modern_saas custody rejects absent exchange, field binding mismatch, and unknown oracle id.
  const fact = log.getExchange('w4b1-ctl')!
  const validDigest = computeHostExchangeContentDigest(fact)
  const missingEx = defaultTerminalOracleRegistry.evaluate(log, {
    kind: 'modern_saas',
    oracle: 'signed_url_upload_policy',
    input: {
      exchange: {
        hostWitness: createHostVerifiedExchangeWitness('absent-ex', 'broker_transcript', validDigest),
        pathAndQuery: '/v1/reports/rep-41',
        status: 403,
      },
    } as never,
  })
  assert.equal(missingEx.confirmed, false)
  assert.equal(missingEx.modernSaasVerdict?.rejectedBy, 'host_fact_log_missing_exchange')

  const fieldMismatch = defaultTerminalOracleRegistry.evaluate(log, {
    kind: 'modern_saas',
    oracle: 'signed_url_upload_policy',
    input: {
      exchange: {
        hostWitness: createHostVerifiedExchangeWitness('w4b1-ctl', 'broker_transcript', validDigest),
        pathAndQuery: '/v1/reports/rep-41',
        status: 200,
      },
    } as never,
  })
  assert.equal(fieldMismatch.confirmed, false)
  assert.equal(fieldMismatch.modernSaasVerdict?.rejectedBy, 'host_fact_log_field_mismatch')

  assert.throws(
    () => defaultTerminalOracleRegistry.evaluate(log, { kind: 'modern_saas', oracle: 'unknown_oracle', input: {} } as never),
    UnregisteredTerminalOracleError,
  )
})
