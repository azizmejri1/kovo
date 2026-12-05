/**
 * Canary broker split: `canary-broker.ts` was decomposed into `canary-broker-*.ts` modules (listener
 * and hit-ledger class layers, DNS codec, callback parsing, second-order promotion, shared types).
 * These checks pin that the split stays invisible to callers: the facade exports the same runtime
 * objects, `CanaryBroker` is a linear base-first chain with one definition per method, and an HTTP
 * callback, a DNS query, and a second-order sighting still flow through every layer.
 */
import assert from 'node:assert/strict'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { test } from 'node:test'
// Import the layers before the facade: each must evaluate without a runtime import cycle.
import { CanaryBrokerListenerBase } from '../src/server/boundary/transport/canary-broker-listeners.ts'
import { CanaryBrokerLedgerBase } from '../src/server/boundary/transport/canary-broker-ledger.ts'
import {
  buildDnsResponse,
  parseDnsQuery,
} from '../src/server/boundary/transport/canary-broker-dns.ts'
import * as facade from '../src/server/boundary/transport/canary-broker.ts'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import {
  CanaryBroker,
  resetSecondOrderSurfaceTracking,
  scanSecondOrderMarkers,
  trackedSecondOrderSurfaceCount,
} from '../src/server/boundary/transport/canary-broker.ts'
import type {
  SecondOrderCanaryRecord,
  SecondOrderStore,
} from '../src/server/boundary/transport/canary-broker.ts'

const ORIGIN = 'https://app.split.example'

function dnsQuery(name: string, qtype: number): Buffer {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(0x1234, 0)
  header.writeUInt16BE(0x0100, 2)
  header.writeUInt16BE(1, 4)
  const labels = name.split('.').flatMap(l => [Buffer.from([l.length]), Buffer.from(l, 'ascii')])
  const question = Buffer.alloc(4)
  question.writeUInt16BE(qtype, 0)
  question.writeUInt16BE(1, 2)
  return Buffer.concat([header, ...labels, Buffer.from([0]), question])
}

function memorySecondOrderStore(): SecondOrderStore {
  const rows: SecondOrderCanaryRecord[] = []
  return {
    insertSecondOrderCanary(input) {
      const row: SecondOrderCanaryRecord = {
        id: `so-${rows.length + 1}`,
        ...input,
        injectedPersona: input.injectedPersona ?? null,
        surfacedOrigin: null,
        surfacedEndpoint: null,
        surfacedPersona: null,
        surfacedExchangeId: null,
        status: 'planted',
        createdAt: 1,
        surfacedAt: null,
      }
      rows.push(row)
      return row
    },
    markSecondOrderCanarySurfaced(id, details) {
      const row = rows.find(r => r.id === id)
      assert.ok(row, `unknown second-order canary ${id}`)
      Object.assign(row, {
        surfacedOrigin: details.surfacedOrigin,
        surfacedEndpoint: details.surfacedEndpoint,
        surfacedPersona: details.surfacedPersona ?? null,
        surfacedExchangeId: details.surfacedExchangeId ?? null,
        status: details.status ?? 'surfaced',
        surfacedAt: 2,
      })
      return row
    },
    listSecondOrderCanaries: runId => rows.filter(r => r.runId === runId),
  }
}

test('facade runtime exports are unchanged', () => {
  assert.deepEqual(Object.keys(facade).sort(), [
    'CanaryBroker',
    'evictSecondOrderSurfacesForRun',
    'resetSecondOrderSurfaceTracking',
    'scanSecondOrderMarkers',
    'trackedSecondOrderSurfaceCount',
  ])
})

test('CanaryBroker is a linear base-first chain with one definition per method', () => {
  assert.equal(Object.getPrototypeOf(CanaryBroker), CanaryBrokerLedgerBase)
  assert.equal(Object.getPrototypeOf(CanaryBrokerLedgerBase), CanaryBrokerListenerBase)
  assert.equal(Object.getPrototypeOf(CanaryBrokerListenerBase), Function.prototype)
  const owner = new Map<string, string>()
  for (const layer of [CanaryBrokerListenerBase, CanaryBrokerLedgerBase, CanaryBroker]) {
    const own = Object.getOwnPropertyNames(layer.prototype).filter(n => n !== 'constructor')
    assert.ok(own.length > 0, `${layer.name} contributes methods`)
    for (const name of own) {
      assert.equal(owner.get(name), undefined, `${name} is defined twice (${layer.name})`)
      owner.set(name, layer.name)
    }
  }
  assert.equal(owner.get('listenerInfo'), 'CanaryBrokerListenerBase')
  assert.equal(owner.get('mintSecondOrderCanary'), 'CanaryBrokerLedgerBase')
  assert.equal(owner.get('mintCanary'), 'CanaryBroker')
})

test('an HTTP callback reaches checkCanary through the listener and ledger layers', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
  const canary = broker.mintCanary('run-split-http', 'ssrf-probe', ORIGIN)
  assert.equal(canary.listenerActive, true)
  const res = await fetch(`${info.localBaseUrl}/c/${canary.token}?g_art=split-art`, {
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(await res.text(), 'kovo-canary-ok')
  const check = broker.checkCanary(canary.token, { runId: 'run-split-http' })
  assert.equal(check.hit, true)
  assert.equal(check.hits[0]?.protocol, 'http')
  assert.equal(check.hits[0]?.artifact, 'split-art')
  assert.equal(broker.checkCanary(canary.token, { runId: 'run-split-other' }).found, false)
})

test('a DNS query is answered by the codec and recorded as a hit', async t => {
  const broker = new CanaryBroker({ dnsDomain: 'split.canary.test' })
  const client = createSocket('udp4')
  t.after(async () => {
    client.close()
    await broker.stopListener()
    broker.closeOob()
  })
  const info = await broker.startDnsListener({
    dnsHost: '127.0.0.1',
    dnsPort: 0,
    dnsSinkIp: '127.0.0.9',
  })
  const canary = broker.mintCanary('run-split-dns', 'blind-ssrf')
  assert.equal(canary.dnsHost, `${canary.token}.split.canary.test`)
  client.send(dnsQuery(canary.dnsHost, 1), info.dnsPort ?? 0, '127.0.0.1')
  const [reply] = (await once(client, 'message')) as [Buffer]
  assert.equal(reply.readUInt16BE(0), 0x1234)
  assert.equal(reply.readUInt16BE(6), 1, 'one answer record')
  assert.deepEqual([...reply.subarray(reply.length - 4)], [127, 0, 0, 9])
  const hit = broker.checkCanary(canary.token).hits[0]
  assert.equal(hit?.protocol, 'dns')
  assert.equal(hit?.queryType, 'A')

  const unknown = dnsQuery('nothing.split.canary.test', 16)
  const parsed = parseDnsQuery(unknown)
  assert.ok(parsed)
  assert.equal(parsed.qname, 'nothing.split.canary.test')
  assert.equal(buildDnsResponse(unknown, parsed, false, '127.0.0.1').readUInt16BE(2) & 0x000f, 3)
})

test('a cross-persona second-order sighting is promoted once and evicted with its run', t => {
  resetSecondOrderSurfaceTracking()
  const store = memorySecondOrderStore()
  const broker = new CanaryBroker({ storage: store })
  t.after(() => broker.closeOob())
  const runId = 'run-split-second-order'
  const so = broker.mintSecondOrderCanary({
    runId,
    injectedOrigin: ORIGIN,
    injectedEndpoint: '/profile',
    injectedParam: 'bio',
    injectedPersona: 'user',
  })
  const sighting = {
    text: `<p>${so.marker}</p>`,
    runId,
    origin: ORIGIN,
    endpoint: '/admin/users',
    persona: 'admin',
    storage: store,
  }
  const surfaced = scanSecondOrderMarkers(sighting)
  assert.deepEqual(
    surfaced.map(r => [r.marker, r.status, r.surfacedPersona]),
    [[so.marker, 'surfaced', 'admin']],
  )
  assert.equal(scanSecondOrderMarkers(sighting).length, 0, 'an already-seen surface is deduped')
  assert.equal(trackedSecondOrderSurfaceCount(runId), 1)
  assert.equal(broker.unsubscribeRun(runId).evictedCanaries, 1)
  assert.equal(trackedSecondOrderSurfaceCount(runId), 0)
})
