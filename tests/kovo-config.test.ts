import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadKovoConfig } from '../src/server/app/config/index.ts'
import { createAppRuntime } from '../src/server/app-runtime.ts'
import { assertLocalLabAllowed } from '../src/server/lab-runner.ts'
import {
  bindRuntimeConfig,
  grantAllowsLocalLab,
  isLocalLabAllowed,
  readRuntimeConfig,
  resolveSafetyConfig,
  TARGET_LOAD_ENV_KEYS,
} from '../src/server/core/config/index.ts'
import type { ConfigKeyKind } from '../src/server/core/config/index.ts'
import {
  isLocalLabEnabled,
  isPortAllowed,
  operatorApprovedPorts,
  RequestAdmissionEngine,
} from '../src/server/boundary/transport/request-admission.ts'
import {
  resolveExternalApexRpsCap,
  resolveTargetLoadPolicy,
  TARGET_LOAD_POLICY_ENV_KEYS,
} from '../src/server/target-load-policy.ts'

const ORIGINAL_LOCAL_LAB = process.env.KOVO_ALLOW_LOCAL_LAB
const ORIGINAL_APEX = process.env.KOVO_EXTERNAL_APEX_MAX_RPS

afterEach(() => {
  if (ORIGINAL_LOCAL_LAB === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = ORIGINAL_LOCAL_LAB
  if (ORIGINAL_APEX === undefined) delete process.env.KOVO_EXTERNAL_APEX_MAX_RPS
  else process.env.KOVO_EXTERNAL_APEX_MAX_RPS = ORIGINAL_APEX
})

describe('KovoConfig schema', () => {
  it('loadKovoConfig builds a typed config from an injected env', () => {
    const config = loadKovoConfig({
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_ALLOWED_PORTS: '8443, 99999, x, 3000',
      KOVO_DATA_DIR: '/data',
      KOVO_EXTERNAL_IP_MAX_RPS: ' 12 ',
      KOVO_PHASE0_ORIGIN_CONCURRENCY: 'nope',
    })
    assert.deepEqual(config.safety, {
      allowLocalLab: true,
      allowedPorts: [8443, 3000],
      dataDir: '/data',
    })
    assert.deepEqual(config.operational.targetLoad, {
      externalIpMaxRps: 12,
      phase0OriginConcurrency: null,
    })
  })

  it('carries only fields with live production readers (no telemetry / NODE_ENV duplicates)', () => {
    const config = loadKovoConfig({ KOVO_TELEMETRY: '0', DO_NOT_TRACK: '1', NODE_ENV: 'test' })
    assert.deepEqual(Object.keys(config), ['safety', 'operational'])
    assert.deepEqual(Object.keys(config.operational), ['targetLoad'])
    assert.deepEqual(
      config,
      loadKovoConfig({}),
      'telemetry / NODE_ENV keys stay owned by telemetry.ts',
    )
  })

  it('target-load knobs keep per-knob legacy parse semantics', () => {
    const { targetLoad } = loadKovoConfig({
      KOVO_PHASE0_BROWSER_CONCURRENCY: '3abc',
      KOVO_EXTERNAL_APEX_MAX_RPS: '1e1',
      KOVO_PHASE_B_CONCURRENCY: '  ',
      KOVO_WORKER_CONCURRENCY: '5',
    }).operational
    assert.deepEqual(targetLoad, {
      externalApexMaxRps: 10,
      phase0BrowserConcurrency: 3,
      phaseBConcurrency: null,
      workerConcurrency: 5,
    })
    const lanes = resolveTargetLoadPolicy({
      env: { KOVO_PHASE_B_CONCURRENCY: '  ', KOVO_WORKER_CONCURRENCY: '5' },
    }).lanes
    assert.equal(
      lanes.phaseBConcurrencyOverride,
      null,
      'a set-but-blank Phase-B key blocks the worker fallback',
    )
  })

  it('defaults are fail-closed for an empty env', () => {
    const config = loadKovoConfig({})
    assert.equal(config.safety.allowLocalLab, false)
    assert.deepEqual(config.safety.allowedPorts, [])
    assert.equal(config.safety.dataDir, '.kovo')
    assert.deepEqual(config.operational.targetLoad, {})
  })

  it('is deeply frozen', () => {
    const config = loadKovoConfig({ KOVO_ALLOWED_PORTS: '8080' })
    for (const node of [
      config,
      config.safety,
      config.safety.allowedPorts,
      config.operational,
      config.operational.targetLoad,
    ]) {
      assert.ok(Object.isFrozen(node))
    }
    assert.throws(() => {
      ;(config.safety as { allowLocalLab: boolean }).allowLocalLab = true
    }, TypeError)
    assert.throws(() => {
      ;(config.safety.allowedPorts as number[]).push(1)
    }, TypeError)
  })

  it('admits only operational / safety key kinds (no pipeline flags)', () => {
    const allowed: readonly ConfigKeyKind[] = ['operational', 'safety']
    // @ts-expect-error — 'pipeline' is not a ConfigKeyKind (ZERO-FEATURE-FLAGS).
    const forbidden: ConfigKeyKind = 'pipeline'
    assert.equal(allowed.includes(forbidden), false)
    assert.equal(TARGET_LOAD_POLICY_ENV_KEYS, TARGET_LOAD_ENV_KEYS)
  })

  it('AppRuntime loads the frozen config once at the composition root (or accepts an injected one)', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-config-rt-'))
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const runtime = createAppRuntime({ dataDir, maintenance: false })
    const injected = loadKovoConfig({ KOVO_DATA_DIR: dataDir })
    const injectedRuntime = createAppRuntime({ maintenance: false, config: injected })
    try {
      assert.equal(runtime.config.safety.allowLocalLab, true)
      assert.ok(Object.isFrozen(runtime.config) && Object.isFrozen(runtime.config.safety))
      delete process.env.KOVO_ALLOW_LOCAL_LAB
      assert.equal(runtime.config.safety.allowLocalLab, true, 'config is a boot-time snapshot')
      assert.equal(injectedRuntime.config, injected)
      assert.equal(injectedRuntime.dataDir, dataDir, 'dataDir is read from the injected config')
    } finally {
      await runtime.dispose()
      await injectedRuntime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('canonical parsers', () => {
  it('safety flags accept exactly "1"', () => {
    const allow = (raw: string | undefined) =>
      resolveSafetyConfig({ KOVO_ALLOW_LOCAL_LAB: raw }).allowLocalLab
    assert.equal(allow('1'), true)
    for (const raw of [undefined, '', '0', 'true', 'yes', 'on', ' 1', '1 '])
      assert.equal(allow(raw), false, String(raw))
  })

  it('clamped target-load knobs keep the fallback on blank / invalid / below-min input', () => {
    const apex = (raw: string) => resolveExternalApexRpsCap({ KOVO_EXTERNAL_APEX_MAX_RPS: raw })
    for (const raw of ['  ', 'NaN', '0']) assert.equal(apex(raw), 45, raw)
    assert.equal(apex('4.9'), 4)
    assert.equal(apex('500'), 200)
  })

  it('port lists drop out-of-range and non-integer entries', () => {
    const ports = (raw: string | undefined) =>
      resolveSafetyConfig({ KOVO_ALLOWED_PORTS: raw }).allowedPorts
    assert.deepEqual(ports('80,0,65535,65536,1.5, 22 '), [80, 65535, 22])
    assert.deepEqual(ports(undefined), [])
  })
})

describe('local-lab gate routes through core/config', () => {
  const labGrant = { allowLocalLab: true }

  it('follows the live process env between cases (no memoized snapshot)', () => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    assert.equal(isLocalLabAllowed(), true)
    assert.equal(grantAllowsLocalLab(labGrant), true)
    assert.equal(isLocalLabEnabled(labGrant), true)
    assert.equal(readRuntimeConfig().safety.allowLocalLab, true)
    delete process.env.KOVO_ALLOW_LOCAL_LAB
    assert.equal(isLocalLabAllowed(), false)
    assert.equal(grantAllowsLocalLab(labGrant), false)
    assert.equal(isLocalLabEnabled(labGrant), false)
    assert.equal(readRuntimeConfig().safety.allowLocalLab, false)
  })

  it('stays fail-closed for non-canonical truthy spellings', () => {
    process.env.KOVO_ALLOW_LOCAL_LAB = 'true'
    assert.equal(isLocalLabEnabled(labGrant), false)
    assert.equal(grantAllowsLocalLab(labGrant), false)
  })

  it('injected config / env wins over the live process env', () => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    assert.equal(grantAllowsLocalLab(labGrant, loadKovoConfig({})), false)
    assert.equal(isLocalLabEnabled(labGrant, {}), false)
    delete process.env.KOVO_ALLOW_LOCAL_LAB
    assert.equal(grantAllowsLocalLab(labGrant, loadKovoConfig({ KOVO_ALLOW_LOCAL_LAB: '1' })), true)
    assert.equal(resolveSafetyConfig({ KOVO_ALLOW_LOCAL_LAB: '1' }).allowLocalLab, true)
  })

  it('requires the grant to request local-lab even when the operator opted in', () => {
    const config = loadKovoConfig({ KOVO_ALLOW_LOCAL_LAB: '1' })
    assert.equal(grantAllowsLocalLab({ allowLocalLab: false }, config), false)
    assert.equal(grantAllowsLocalLab(undefined, config), false)
  })

  it('RequestAdmissionEngine honours its injected env for loopback admission', () => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const origin = 'http://127.0.0.1:3000'
    const grant = {
      origin,
      tier: 3 as const,
      allowLocalLab: true,
      canRead: (o: string) => o === origin,
    }
    const request = { origin, method: 'GET', pathAndQuery: '/health' }
    assert.equal(
      new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }).admit(request, grant)
        .allowed,
      true,
    )
    assert.equal(new RequestAdmissionEngine({ env: {} }).admit(request, grant).allowed, false)
  })

  it('operator-approved ports come from the canonical port parser', () => {
    assert.equal(isPortAllowed('8443', 'https:', undefined, { KOVO_ALLOWED_PORTS: '8443' }), true)
    assert.equal(isPortAllowed('8443', 'https:', undefined, { KOVO_ALLOWED_PORTS: '8443x' }), false)
  })
})

describe('target-load policy reads knobs through core/config', () => {
  it('falls back to the live env and prefers an injected env', () => {
    process.env.KOVO_EXTERNAL_APEX_MAX_RPS = '9'
    assert.equal(resolveExternalApexRpsCap(), 9)
    assert.equal(resolveTargetLoadPolicy().broker.externalApexMaxRps, 9)
    assert.equal(
      resolveTargetLoadPolicy({ env: { KOVO_EXTERNAL_APEX_MAX_RPS: '11' } }).broker
        .externalApexMaxRps,
      11,
    )
    delete process.env.KOVO_EXTERNAL_APEX_MAX_RPS
    assert.equal(resolveExternalApexRpsCap(), 45)
  })
})

describe('AppRuntime-bound config flows into lower layers', () => {
  it('an injected AppRuntime config drives local-lab, ports, and target-load until dispose', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-config-bind-'))
    delete process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_EXTERNAL_APEX_MAX_RPS = '9'
    const config = loadKovoConfig({
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_ALLOWED_PORTS: '8443',
      KOVO_DATA_DIR: dataDir,
      KOVO_EXTERNAL_APEX_MAX_RPS: '17',
    })
    const runtime = createAppRuntime({ maintenance: false, config })
    try {
      assert.equal(readRuntimeConfig(), config)
      assert.equal(isLocalLabAllowed(), true)
      assert.equal(isLocalLabEnabled({ allowLocalLab: true }), true)
      assert.doesNotThrow(() => assertLocalLabAllowed('local-lab'))
      assert.deepEqual(operatorApprovedPorts(), [8443])
      assert.equal(isPortAllowed('8443', 'https:'), true)
      assert.equal(resolveExternalApexRpsCap(), 17)
      assert.equal(resolveTargetLoadPolicy().broker.externalApexMaxRps, 17)
      assert.equal(
        resolveTargetLoadPolicy({ env: {} }).broker.externalApexMaxRps,
        45,
        'an explicit env snapshot still wins over the bound config',
      )
    } finally {
      await runtime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
    }
    assert.equal(isLocalLabAllowed(), false, 'dispose unbinds; live env is read again')
    assert.throws(() => assertLocalLabAllowed('local-lab'), /KOVO_ALLOW_LOCAL_LAB=1/)
    assert.deepEqual(operatorApprovedPorts(), [])
    assert.equal(resolveExternalApexRpsCap(), 9)
  })

  it('a default (env-loaded) AppRuntime binds nothing, so live env mutations keep working', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-config-nobind-'))
    const runtime = createAppRuntime({ dataDir, maintenance: false })
    try {
      process.env.KOVO_ALLOW_LOCAL_LAB = '1'
      assert.equal(isLocalLabAllowed(), true)
      delete process.env.KOVO_ALLOW_LOCAL_LAB
      assert.equal(isLocalLabAllowed(), false)
    } finally {
      await runtime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  it('a stale release never clobbers a later binding', () => {
    const first = loadKovoConfig({})
    const second = loadKovoConfig({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const releaseFirst = bindRuntimeConfig(first)
    const releaseSecond = bindRuntimeConfig(second)
    try {
      releaseFirst()
      assert.equal(readRuntimeConfig(), second)
    } finally {
      releaseSecond()
    }
    assert.notEqual(readRuntimeConfig(), second)
  })
})
