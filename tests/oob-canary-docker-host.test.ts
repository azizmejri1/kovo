import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { NetworkInterfaceInfo } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import '../src/server/storage/oob-relay.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  applyCanaryHostResolution,
  DOCKER_DESKTOP_CANARY_HOST,
  LOOPBACK_CANARY_HOST,
  resolveCanaryHost,
} from '../src/server/core/config/canary-host.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

function iface(address: string, family: 'IPv4' | 'IPv6', internal = false): NetworkInterfaceInfo {
  const base = { address, netmask: '255.255.0.0', mac: '02:42:00:00:00:00', internal, cidr: null }
  return family === 'IPv4' ? { ...base, family } : { ...base, family, scopeid: 0 }
}

const bridged: NodeJS.Dict<NetworkInterfaceInfo[]> = {
  lo: [iface('127.0.0.1', 'IPv4', true)],
  eth0: [iface('192.168.1.20', 'IPv4')],
  docker0: [iface('fe80::42:1', 'IPv6'), iface('172.17.0.1', 'IPv4')],
}

test('explicit KOVO_CANARY_HOST always wins (and is never overwritten)', () => {
  const env: Record<string, string | undefined> = { KOVO_CANARY_HOST: ' 10.9.8.7 ' }
  const r = resolveCanaryHost({ env, dockerTargets: true, interfaces: bridged })
  assert.deepEqual(r, { bindHost: '10.9.8.7', advertiseHost: '10.9.8.7', source: 'explicit' })
  applyCanaryHostResolution(env, r)
  assert.equal(env.KOVO_CANARY_HOST, ' 10.9.8.7 ')
  assert.equal(env.KOVO_CANARY_ADVERTISE_HOST, undefined)
  const adv = resolveCanaryHost({
    env: { KOVO_CANARY_HOST: '0.0.0.0', KOVO_CANARY_ADVERTISE_HOST: 'canary.internal' },
    dockerTargets: false,
  })
  assert.equal(adv.advertiseHost, 'canary.internal')
})

test('Dockerized targets auto-detect the docker0 bridge IPv4 for bind + callback URLs', () => {
  const env: Record<string, string | undefined> = {}
  const r = resolveCanaryHost({ env, dockerTargets: true, interfaces: bridged })
  assert.deepEqual(r, { bindHost: '172.17.0.1', advertiseHost: '172.17.0.1', source: 'docker0' })
  applyCanaryHostResolution(env, r)
  assert.equal(env.KOVO_CANARY_HOST, '172.17.0.1')
  assert.equal(env.KOVO_CANARY_ADVERTISE_HOST, undefined)
  // Idempotent: a second resolution sees the pinned host and changes nothing.
  assert.equal(resolveCanaryHost({ env, dockerTargets: true, interfaces: {} }).source, 'explicit')
})

test('no docker0 bridge: wildcard bind advertising host.docker.internal', () => {
  const env: Record<string, string | undefined> = {}
  const r = resolveCanaryHost({ env, dockerTargets: true, interfaces: { eth0: bridged.eth0 } })
  assert.deepEqual(r, {
    bindHost: '0.0.0.0',
    advertiseHost: DOCKER_DESKTOP_CANARY_HOST,
    source: 'docker-desktop',
  })
  applyCanaryHostResolution(env, r)
  assert.equal(env.KOVO_CANARY_HOST, '0.0.0.0')
  assert.equal(env.KOVO_CANARY_ADVERTISE_HOST, DOCKER_DESKTOP_CANARY_HOST)
})

test('pure loopback / NODE_ENV=test keeps the strict 127.0.0.1 default and leaves env untouched', () => {
  for (const input of [
    { env: {}, dockerTargets: false, interfaces: bridged },
    { env: { NODE_ENV: 'test' }, dockerTargets: true, interfaces: bridged },
  ]) {
    const env: Record<string, string | undefined> = { ...input.env }
    const r = resolveCanaryHost({ ...input, env })
    assert.deepEqual(r, {
      bindHost: LOOPBACK_CANARY_HOST,
      advertiseHost: LOOPBACK_CANARY_HOST,
      source: 'loopback',
    })
    applyCanaryHostResolution(env, r)
    assert.equal(env.KOVO_CANARY_HOST, undefined)
  }
})

test('CanaryBroker mints the advertised host on a wildcard bind, and the bound address otherwise', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'oob-docker-host-'))
  const wildcard = new CanaryBroker({ oobDirectory: join(dir, 'a') })
  const loopback = new CanaryBroker({ oobDirectory: join(dir, 'b') })
  try {
    const info = await wildcard.startListener({
      host: '0.0.0.0',
      port: 0,
      advertiseHost: 'host.docker.internal',
    })
    assert.match(info.effectiveBaseUrl ?? '', /^http:\/\/host\.docker\.internal:\d+$/)
    const canary = wildcard.mintCanary('run-docker-host', 'ssrf-probe')
    assert.match(canary.url, /^http:\/\/host\.docker\.internal:\d+\//)
    // The advertise host only applies to wildcard binds; a concrete bind mints its own address.
    const plain = await loopback.startListener({
      host: '127.0.0.1',
      port: 0,
      advertiseHost: 'ignored.example',
    })
    assert.match(plain.effectiveBaseUrl ?? '', /^http:\/\/127\.0\.0\.1:\d+$/)
  } finally {
    await wildcard.stopListener()
    await loopback.stopListener()
    wildcard.closeOob()
    loopback.closeOob()
    rmSync(dir, { recursive: true, force: true })
  }
})
