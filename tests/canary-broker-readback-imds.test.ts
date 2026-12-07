import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'

const ORIGIN = 'https://target.example'
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

async function startBroker(t: test.TestContext): Promise<{ broker: CanaryBroker; base: string }> {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
  assert.ok(info.localBaseUrl)
  return { broker, base: info.localBaseUrl }
}

async function get(url: string, init: RequestInit = {}): Promise<{ status: number; text: string }> {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(5_000) })
  return { status: res.status, text: await res.text() }
}

test('readback tokens serve isolated per-token 128-bit secrets with a hashed receipt', async t => {
  const { broker } = await startBroker(t)
  const a = broker.issueReadbackToken('run-readback-a', 'ssrf-readback', ORIGIN)
  const b = broker.issueReadbackToken('run-readback-b', 'ssrf-readback', ORIGIN)
  assert.match(a.responseSecret, /^[a-f0-9]{32}$/)
  assert.notEqual(a.responseSecret, b.responseSecret)
  assert.equal(a.responseBodyMode, 'secret_readback')
  assert.ok(a.httpUrl.endsWith(`/r/${a.token}`))

  assert.equal(broker.checkCanary(a.token).hit, false, 'no hit before the target fetches')
  const resA = await get(a.httpUrl)
  assert.deepEqual(resA, { status: 200, text: a.responseSecret })
  assert.ok(!resA.text.includes(b.responseSecret))
  const resB = await get(b.httpUrl)
  assert.equal(resB.text, b.responseSecret)

  const check = broker.checkCanary(a.token, { runId: 'run-readback-a' })
  assert.equal(check.hit, true)
  assert.equal(check.hits[0]?.receiptKind, 'readback_served')
  assert.equal(check.hits[0]?.responseBodyMode, 'secret_readback')
  assert.equal(check.hits[0]?.responseSecretSha256, sha256(a.responseSecret))
  assert.ok(
    !JSON.stringify(check.hits).includes(a.responseSecret),
    'raw secret never stored in receipts',
  )
})

test('unknown or unissued readback/IMDS paths return 404 and no secret', async t => {
  const { broker, base } = await startBroker(t)
  const issued = broker.issueReadbackToken('run-readback-unknown', 'ssrf-readback', ORIGIN)
  const legacy = broker.mintCanary('run-readback-unknown', 'oob', ORIGIN)
  const unknownPaths = [
    '/r/kovo-canary-000000000000000000000000',
    `/r/${legacy.token}`,
    '/i/none/latest/meta-data',
    '/latest/meta-data/iam/security-credentials/kovo-lab-role',
  ]
  for (const path of unknownPaths) {
    const res = await get(`${base}${path}`)
    assert.equal(res.status, 404, path)
    assert.ok(!res.text.includes(issued.responseSecret), path)
  }
  // Revoking the run drops the plan: the same URL no longer returns the secret.
  broker.unsubscribeRun('run-readback-unknown')
  const revoked = await get(issued.httpUrl)
  assert.equal(revoked.status, 404)
  assert.ok(!revoked.text.includes(issued.responseSecret))
})

test('air-gapped IMDS responder serves per-run synthetic credentials and records an imds_hit', async t => {
  const { broker, base } = await startBroker(t)
  const target = broker.getImdsMetadataTarget('run-imds-a')
  assert.ok(target, 'loopback listener without a public base serves the metadata tree')
  assert.equal(
    broker.getImdsMetadataTarget('run-imds-a')?.token,
    target.token,
    'one target per run',
  )
  assert.match(target.imdsCanaryToken, /^kovo-imds-[a-f0-9]{32}$/)
  assert.ok(target.credentialsUrl.startsWith(`${base}/i/${target.token}/latest/`))

  const v2 = await get(`${target.metadataBaseUrl}/latest/api/token`, { method: 'PUT' })
  assert.equal(v2.status, 200)
  assert.ok(v2.text.length > 0)
  const roles = await get(`${target.metadataBaseUrl}/latest/meta-data/iam/security-credentials/`)
  assert.equal(roles.text, target.roleName)
  assert.equal(
    broker.checkCanary(target.token).hits.some(hit => hit.receiptKind === 'imds_hit'),
    false,
  )

  const creds = await get(target.credentialsUrl)
  assert.equal(creds.status, 200)
  const json = JSON.parse(creds.text) as Record<string, string>
  assert.equal(json.Code, 'Success')
  assert.equal(json.Token, target.imdsCanaryToken)
  assert.ok(json.AccessKeyId && json.SecretAccessKey && json.Expiration)
  const imdsHit = broker.checkCanary(target.token).hits.find(hit => hit.receiptKind === 'imds_hit')
  assert.equal(imdsHit?.imdsCanaryTokenSha256, sha256(target.imdsCanaryToken))

  // Bare `/latest/...` resolves only while exactly one IMDS target is active.
  const bare = await get(`${base}/latest/meta-data/iam/security-credentials/${target.roleName}`)
  assert.equal(JSON.parse(bare.text).Token, target.imdsCanaryToken)
  const other = broker.getImdsMetadataTarget('run-imds-b')
  assert.ok(other)
  assert.notEqual(other.imdsCanaryToken, target.imdsCanaryToken)
  assert.equal(
    (await get(`${base}/latest/meta-data/iam/security-credentials/${target.roleName}`)).status,
    404,
  )
  assert.equal(JSON.parse((await get(other.credentialsUrl)).text).Token, other.imdsCanaryToken)
  assert.equal((await get(`${target.metadataBaseUrl}/latest/unknown`)).status, 404)
})

test('legacy OOB canaries keep the kovo-canary-ok callback contract', async t => {
  const { broker, base } = await startBroker(t)
  broker.issueReadbackToken('run-legacy', 'ssrf-readback', ORIGIN)
  const canary = broker.mintCanary('run-legacy', 'ssrf-probe', ORIGIN)
  assert.equal(canary.responseSecret, undefined)
  assert.deepEqual(await get(`${canary.httpUrl}?g_art=legacy`), {
    status: 200,
    text: 'kovo-canary-ok',
  })
  assert.deepEqual(await get(`${base}/anything`), { status: 200, text: 'kovo-canary-ok' })
  const check = broker.checkCanary(canary.token, { runId: 'run-legacy' })
  assert.equal(check.hit, true)
  assert.equal(check.hits[0]?.artifact, 'legacy')
  assert.equal(check.hits[0]?.receiptKind, undefined)
})
