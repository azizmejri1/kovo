import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadKovoConfig } from '../src/server/app/config/index.ts'
import { createAppRuntime } from '../src/server/app-runtime.ts'
import {
  grantAllowsLocalLab,
  isLocalLabAllowed,
  KOVO_CONFIG_KEYS,
  parseClampedInt,
  parsePortList,
  parseSafetyFlag,
  readRuntimeConfig,
  resolveSafetyConfig,
  TARGET_LOAD_ENV_KEYS,
} from '../src/server/core/config/index.ts'
import type { ConfigKeyKind } from '../src/server/core/config/index.ts'
import {
  isLocalLabEnabled,
  isPortAllowed,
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
      KOVO_OFFLINE: '1',
      KOVO_ALLOWED_PORTS: '8443, 99999, x, 3000',
      KOVO_DATA_DIR: '/data',
      KOVO_TELEMETRY: 'FALSE',
      KOVO_EXTERNAL_IP_MAX_RPS: ' 12 ',
      KOVO_PHASE0_ORIGIN_CONCURRENCY: 'nope',
      NODE_ENV: 'test',
    })
    assert.deepEqual(config.safety, {
      allowLocalLab: true,
      offline: true,
      allowLocalModel: false,
      allowedPorts: [8443, 3000],
      dataDir: '/data',
    })
    assert.equal(config.operational.telemetryKillSwitch, true)
    assert.deepEqual(config.operational.targetLoad, { externalIpMaxRps: 12 })
    assert.equal(config.testOnly.nodeEnvTest, true)
  })

  it('defaults are fail-closed for an empty env', () => {
    const config = loadKovoConfig({})
    assert.equal(config.safety.allowLocalLab, false)
    assert.equal(config.safety.offline, false)
    assert.deepEqual(config.safety.allowedPorts, [])
    assert.equal(config.safety.dataDir, '.kovo')
    assert.equal(config.operational.telemetryKillSwitch, false)
    assert.equal(config.testOnly.nodeEnvTest, false)
  })

  it('is deeply frozen', () => {
    const config = loadKovoConfig({ KOVO_ALLOWED_PORTS: '8080' })
    for (const node of [
      config,
      config.safety,
      config.safety.allowedPorts,
      config.operational,
      config.operational.targetLoad,
      config.testOnly,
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

  it('registers only operational / safety / test-only keys (no pipeline flags)', () => {
    const allowed: readonly ConfigKeyKind[] = ['operational', 'safety', 'test-only']
    // @ts-expect-error — 'pipeline' is not a ConfigKeyKind (ZERO-FEATURE-FLAGS).
    const forbidden: ConfigKeyKind = 'pipeline'
    assert.equal(allowed.includes(forbidden), false)
    for (const [key, descriptor] of Object.entries(KOVO_CONFIG_KEYS)) {
      assert.ok(allowed.includes(descriptor.kind), `${key} has kind ${descriptor.kind}`)
    }
    assert.equal(TARGET_LOAD_POLICY_ENV_KEYS, TARGET_LOAD_ENV_KEYS)
  })

  it('AppRuntime loads the frozen config once at the composition root (or accepts an injected one)', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-config-rt-'))
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const runtime = createAppRuntime({ dataDir, maintenance: false })
    const injected = loadKovoConfig({ KOVO_OFFLINE: '1' })
    const injectedRuntime = createAppRuntime({ dataDir, maintenance: false, config: injected })
    try {
      assert.equal(runtime.config.safety.allowLocalLab, true)
      assert.ok(Object.isFrozen(runtime.config) && Object.isFrozen(runtime.config.safety))
      delete process.env.KOVO_ALLOW_LOCAL_LAB
      assert.equal(runtime.config.safety.allowLocalLab, true, 'config is a boot-time snapshot')
      assert.equal(injectedRuntime.config, injected)
    } finally {
      await runtime.dispose()
      await injectedRuntime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('canonical parsers', () => {
  it('safety flags accept exactly "1"', () => {
    assert.equal(parseSafetyFlag('1'), true)
    for (const raw of [undefined, '', '0', 'true', 'yes', 'on', ' 1', '1 '])
      assert.equal(parseSafetyFlag(raw), false, String(raw))
  })

  it('clamped ints keep the fallback on blank / invalid / below-min input', () => {
    assert.equal(parseClampedInt(undefined, 7, 1, 10), 7)
    assert.equal(parseClampedInt('  ', 7, 1, 10), 7)
    assert.equal(parseClampedInt('NaN', 7, 1, 10), 7)
    assert.equal(parseClampedInt('0', 7, 1, 10), 7)
    assert.equal(parseClampedInt('4.9', 7, 1, 10), 4)
    assert.equal(parseClampedInt('500', 7, 1, 10), 10)
  })

  it('port lists drop out-of-range and non-integer entries', () => {
    assert.deepEqual(parsePortList('80,0,65535,65536,1.5, 22 '), [80, 65535, 22])
    assert.deepEqual(parsePortList(undefined), [])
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
