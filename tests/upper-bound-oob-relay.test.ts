/**
 * Upper-Bound farm OOB relay contract (hermetic, 127.0.0.1 + a tmp AF_UNIX socket only).
 *
 * Egress-guarded farm apps (Label Studio `SSRF_PROTECTION_ENABLED`) reach the host canary only through the seeded
 * `ssrf-oob` relay container -> host AF_UNIX socket. The runner must resolve that relay from `farm.json`, bridge the
 * socket to the case's `127.0.0.1` canary port, advertise the relay URL, and restore the prior env afterwards; an
 * operator-pinned canary setting always disables the relay.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  FARM_OOB_RELAY_SOCKET,
  leaseCaseCanary,
  leaseEnv,
  operatorPinnedCanary,
  resolveFarmOobRelay,
} from '../scripts/lib/upper-bound-oob-relay.ts'

const farmWithRelay = (service: string, url: string) => ({
  personaSeed: { ssrf_canary: { oob_relay: { service, ip: '198.18.0.10', url } } },
})

function stateDirWith(service?: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'ub-oob-'))
  if (service) mkdirSync(join(dir, 'target', service), { recursive: true })
  return dir
}

test('resolveFarmOobRelay: farm.json relay + present socket dir -> socket path and relay origin', t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.deepEqual(
    resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080/')),
    {
      socketPath: join(dir, 'target', 'ssrf-oob', FARM_OOB_RELAY_SOCKET),
      publicUrl: 'http://198.18.0.10:8080',
    },
  )
})

test('resolveFarmOobRelay: no relay, missing dir, traversal, or non-http URL -> null', t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.equal(resolveFarmOobRelay(dir, { personaSeed: {} }), null)
  assert.equal(resolveFarmOobRelay(dir, null), null)
  assert.equal(
    resolveFarmOobRelay(null, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080')),
    null,
  )
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('other', 'http://198.18.0.10:8080')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('../x', 'http://198.18.0.10:8080')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'ftp://198.18.0.10')), null)
  assert.equal(resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'not a url')), null)
})

test('operatorPinnedCanary: any pinned canary key disables the relay', () => {
  assert.equal(operatorPinnedCanary({}), false)
  assert.equal(operatorPinnedCanary({ KOVO_CANARY_HOST: '  ' }), false)
  assert.equal(operatorPinnedCanary({ KOVO_CANARY_PORT: '9999' }), true)
  assert.equal(operatorPinnedCanary({ KOVO_CANARY_PUBLIC_URL: 'http://198.18.0.10:8080' }), true)
})

test('leaseEnv restores prior values and deletions', () => {
  const env: Record<string, string | undefined> = { A: '1' }
  const restore = leaseEnv(env, { A: '2', B: '3' })
  assert.deepEqual(env, { A: '2', B: '3' })
  restore()
  assert.deepEqual(env, { A: '1' })
})

test('leaseCaseCanary: bridges the AF_UNIX socket to the leased 127.0.0.1 canary port, then restores', async t => {
  const dir = stateDirWith('ssrf-oob')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const relay = resolveFarmOobRelay(dir, farmWithRelay('ssrf-oob', 'http://198.18.0.10:8080'))!
  const keys = ['KOVO_CANARY_HOST', 'KOVO_CANARY_PORT', 'KOVO_CANARY_PUBLIC_URL'] as const
  const before = keys.map(k => process.env[k])

  const inert = await leaseCaseCanary(undefined)
  assert.equal(inert.relayed, false)
  await inert.release()
  assert.deepEqual(
    keys.map(k => process.env[k]),
    before,
  )

  const lease = await leaseCaseCanary(relay)
  try {
    assert.equal(lease.relayed, true)
    assert.equal(process.env.KOVO_CANARY_HOST, '127.0.0.1')
    assert.equal(process.env.KOVO_CANARY_PUBLIC_URL, 'http://198.18.0.10:8080')
    assert.ok(statSync(relay.socketPath).isSocket(), 'bridge socket bound in the relay dir')
    assert.equal(statSync(relay.socketPath).mode & 0o777, 0o666, 'relay container user can connect')
    // Stand-in canary listener on the leased port; a request over the socket must reach it.
    const canary = createServer((req, res) => res.end(`seen ${req.url}`))
    await new Promise<void>(res =>
      canary.listen(Number(process.env.KOVO_CANARY_PORT), '127.0.0.1', () => res()),
    )
    t.after(() => canary.close())
    const body = await new Promise<string>((res, rej) => {
      const req = request(
        { socketPath: relay.socketPath, path: '/cb/token-1', agent: false },
        r => {
          let out = ''
          r.on('data', c => (out += String(c)))
          r.on('end', () => res(out))
        },
      )
      req.on('error', rej)
      req.end()
    })
    assert.equal(body, 'seen /cb/token-1')
  } finally {
    await lease.release()
  }
  assert.deepEqual(
    keys.map(k => process.env[k]),
    before,
    'prior canary env restored',
  )
  assert.equal(existsSync(relay.socketPath), false, 'bridge socket removed')
})
