import assert from 'node:assert/strict'
import test from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { isPrivateOrInternalHost } from '../src/server/boundary/transport/canary-broker-listeners.ts'
import { canaryImdsListenerConfig } from '../src/server/core/config/canary-host.ts'
import '../src/server/storage/oob-relay.ts'

const ORIGIN = 'https://target.example'
const CREDS_PATH = '/latest/meta-data/iam/security-credentials/kovo-lab-role'

async function startBroker(
  t: test.TestContext,
  options: { publicBaseUrl?: string } = {},
): Promise<{ broker: CanaryBroker; base: string }> {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0, ...options })
  assert.ok(info.localBaseUrl)
  return { broker, base: info.localBaseUrl }
}

async function get(url: string): Promise<{ status: number; text: string }> {
  const res = await fetch(url, { signal: AbortSignal.timeout(5_000) })
  return { status: res.status, text: await res.text() }
}

const imdsHits = (broker: CanaryBroker, token: string): number =>
  broker.checkCanary(token).hits.filter(hit => hit.receiptKind === 'imds_hit').length

test('private/internal host classifier accepts only loopback, RFC1918, link-local, ULA, .internal', () => {
  const accepted = [
    '127.0.0.1',
    'localhost',
    '10.1.2.3',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.1.1',
    '169.254.169.254',
    '[::1]',
    'fd12:3456::1',
    'fe80::1',
    '[::ffff:7f00:1]',
    'host.docker.internal',
  ]
  const rejected = [
    '198.18.0.5',
    '198.19.255.1',
    '8.8.8.8',
    '172.32.0.1',
    '2001:db8::1',
    'relay.example',
    '',
  ]
  for (const host of accepted) assert.equal(isPrivateOrInternalHost(host), true, host)
  for (const host of rejected) assert.equal(isPrivateOrInternalHost(host), false, host)
})

test('external benchmark-range public base without an internal listener exposes no metadata route', async t => {
  const { broker, base } = await startBroker(t, { publicBaseUrl: 'http://198.18.0.5:8080' })
  assert.equal(broker.imdsBaseUrl(), null)
  assert.equal(broker.listenerInfo().imdsBaseUrl, null)
  assert.equal(broker.getImdsMetadataTarget('run-ext'), null)
  const canary = broker.mintCanary('run-ext', 'ssrf-probe', ORIGIN)
  for (const path of [`/i/${canary.token}${CREDS_PATH}`, CREDS_PATH]) {
    assert.equal((await get(`${base}${path}`)).status, 404, path)
  }
  assert.equal(imdsHits(broker, canary.token), 0)
  assert.equal(broker.checkCanary(canary.token).hit, false, 'gated metadata paths record no hit')
})

test('internal listener serves metadata and attributes a same-run carrier; external listener 404s', async t => {
  const { broker, base } = await startBroker(t)
  const info = await broker.startImdsListener({ host: '127.0.0.1', port: 0 })
  assert.equal(info.imdsRunning, true)
  const imdsBase = broker.imdsBaseUrl()
  assert.ok(imdsBase && imdsBase !== base)
  const target = broker.getImdsMetadataTarget('run-int')
  assert.ok(target)
  assert.ok(target.metadataBaseUrl.startsWith(`${imdsBase}/i/`))
  const carrier = broker.mintCanary('run-int', 'ssrf-probe', ORIGIN)

  const res = await get(`${target.metadataBaseUrl}/${carrier.token}${CREDS_PATH}`)
  assert.equal(res.status, 200)
  assert.equal(JSON.parse(res.text).Token, target.imdsCanaryToken)
  assert.equal(imdsHits(broker, target.token), 1)
  const carrierHits = broker.checkCanary(carrier.token, { runId: 'run-int' }).hits
  assert.equal(carrierHits.length, 1)
  assert.equal(carrierHits[0]?.receiptKind, undefined, 'carrier hit is a plain HTTP hit')

  for (const path of [
    `/i/${target.token}${CREDS_PATH}`,
    `/i/${target.token}/${carrier.token}${CREDS_PATH}`,
    CREDS_PATH,
  ]) {
    const external = await get(`${base}${path}`)
    assert.equal(external.status, 404, path)
    assert.ok(!external.text.includes(target.imdsCanaryToken), path)
  }
  assert.equal(imdsHits(broker, target.token), 1, 'external listener never emits imds_hit')
  assert.equal(broker.checkCanary(carrier.token).hits.length, 1)

  await broker.stopListener()
  assert.equal(broker.listenerInfo().imdsRunning, false)
})

test('internal listener ignores a carrier token minted for a different run', async t => {
  const { broker } = await startBroker(t)
  await broker.startImdsListener({ host: '127.0.0.1', port: 0 })
  const target = broker.getImdsMetadataTarget('run-own')
  assert.ok(target)
  const foreign = broker.mintCanary('run-foreign', 'ssrf-probe', ORIGIN)
  const res = await get(`${target.metadataBaseUrl}/${foreign.token}${CREDS_PATH}`)
  assert.equal(res.status, 200)
  assert.equal(imdsHits(broker, target.token), 1)
  assert.equal(broker.checkCanary(foreign.token).hit, false, 'cross-run carrier is not attributed')
})

test('startListener wires the internal metadata listener from options.imds (production seam)', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  const info = await broker.startListener({
    host: '127.0.0.1',
    port: 0,
    imds: { host: '127.0.0.1', port: 0 },
  })
  assert.equal(info.imdsRunning, true)
  const imdsBase = broker.imdsBaseUrl()
  assert.ok(imdsBase && info.localBaseUrl && imdsBase !== info.localBaseUrl)
  const target = broker.getImdsMetadataTarget('run-seam')
  assert.ok(target)
  assert.ok(target.metadataBaseUrl.startsWith(`${imdsBase}/i/`))
  const external = await get(`${info.localBaseUrl}/i/${target.token}${CREDS_PATH}`)
  assert.equal(external.status, 404)
  assert.equal(imdsHits(broker, target.token), 0)
})

test('canaryImdsListenerConfig: override wins, env knobs opt in, unset stays off, bad port fails fast', () => {
  assert.equal(canaryImdsListenerConfig(undefined, {}), null)
  assert.deepEqual(
    canaryImdsListenerConfig({ host: '10.0.0.5' }, { KOVO_OOB_IMDS_HOST: '127.0.0.1' }),
    {
      host: '10.0.0.5',
    },
  )
  assert.deepEqual(
    canaryImdsListenerConfig(undefined, {
      KOVO_OOB_IMDS_HOST: ' 127.0.0.1 ',
      KOVO_OOB_IMDS_PORT: '9180',
    }),
    {
      host: '127.0.0.1',
      port: 9180,
    },
  )
  assert.deepEqual(
    canaryImdsListenerConfig(undefined, { KOVO_OOB_IMDS_ADVERTISE_HOST: 'kovo-imds.internal' }),
    {
      port: 0,
      advertiseHost: 'kovo-imds.internal',
    },
  )
  assert.throws(
    () => canaryImdsListenerConfig(undefined, { KOVO_OOB_IMDS_PORT: 'nope' }),
    /KOVO_OOB_IMDS_PORT/,
  )
})

const IMDS_ENV_KEYS = [
  'KOVO_OOB_IMDS_HOST',
  'KOVO_OOB_IMDS_PORT',
  'KOVO_OOB_IMDS_BASE_URL',
] as const

async function startEnvBroker(
  t: test.TestContext,
  env: Record<(typeof IMDS_ENV_KEYS)[number], string>,
): Promise<{ broker: CanaryBroker; info: Awaited<ReturnType<CanaryBroker['startListener']>> }> {
  const saved = IMDS_ENV_KEYS.map(key => [key, process.env[key]] as const)
  t.after(() => {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  })
  Object.assign(process.env, env)
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stop()
    broker.closeOob()
  })
  const imds = canaryImdsListenerConfig()
  assert.ok(imds)
  const info = await broker.startListener({ host: '127.0.0.1', port: 0, imds })
  return { broker, info }
}

test('configured private IMDS base wins over the loopback-bound internal listener (container relay)', async t => {
  const { broker, info } = await startEnvBroker(t, {
    KOVO_OOB_IMDS_HOST: '127.0.0.1',
    KOVO_OOB_IMDS_PORT: '0',
    KOVO_OOB_IMDS_BASE_URL: 'http://172.19.0.5:8080',
  })
  assert.equal(info.imdsRunning, true)
  assert.ok(info.imdsPort && info.imdsPort > 0, 'internal listener still bound on loopback')
  assert.equal(broker.imdsBaseUrl(), 'http://172.19.0.5:8080')
  assert.equal(broker.listenerInfo().imdsBaseUrl, 'http://172.19.0.5:8080')
  const target = broker.getImdsMetadataTarget('run-relay')
  assert.ok(target)
  assert.ok(target.metadataBaseUrl.startsWith('http://172.19.0.5:8080/i/'))
  const direct = await get(`http://127.0.0.1:${info.imdsPort}/i/${target.token}${CREDS_PATH}`)
  assert.equal(direct.status, 200, 'relay forwards to the loopback-bound internal listener')
})

test('benchmark-range configured IMDS base fails closed instead of falling back to the local listener', async t => {
  const { broker, info } = await startEnvBroker(t, {
    KOVO_OOB_IMDS_HOST: '127.0.0.1',
    KOVO_OOB_IMDS_PORT: '0',
    KOVO_OOB_IMDS_BASE_URL: 'http://198.18.0.10:8080',
  })
  assert.equal(info.imdsRunning, true)
  assert.equal(broker.imdsBaseUrl(), null)
  assert.equal(broker.listenerInfo().imdsBaseUrl, null)
  assert.equal(broker.getImdsMetadataTarget('run-bench'), null)
})
