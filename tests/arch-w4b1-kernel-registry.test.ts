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
