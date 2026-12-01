import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { performance } from 'node:perf_hooks'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { ResourceIsolationLedger } from '../src/server/v9/resource-isolation.ts'
import {
  buildDuplicateKeyJsonBody,
  executeSynchronizedRaceBurst,
} from '../src/server/v9/tcp-race-barrier.ts'

async function startFixtureServer(handler: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(handler).listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') {
    throw new Error('Expected TCP address for loopback fixture server')
  }
  return {
    port: addr.port,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close(): Promise<void> {
      server.closeAllConnections()
      return new Promise(resolve => server.close(() => resolve()))
    },
  }
}

function readRawRequestBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.once('end', () => resolve(Buffer.concat(chunks)))
    req.once('error', reject)
  })
}

test('executeSynchronizedRaceBurst triggers duplicateSuccessCount >= 2 with tight arrival spread on TOCTOU endpoint', async () => {
  let balance = 100
  const arrivalTimestamps: number[] = []

  const fixture = await startFixtureServer(async (req, res) => {
    if (req.url === '/redeem-toctou' && req.method === 'POST') {
      await readRawRequestBody(req)
      arrivalTimestamps.push(performance.now())
      // Intentional 15ms async TOCTOU window between read and write.
      if (balance < 100) {
        res.writeHead(409, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ ok: false, reason: 'insufficient_balance' }))
        return
      }
      await delay(15)
      balance -= 100
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ ok: true, remaining: balance }))
      return
    }
    res.writeHead(404)
    res.end('not found')
  })

  try {
    const result = await executeSynchronizedRaceBurst(
      {
        url: `${fixture.baseUrl}/redeem-toctou`,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ voucher: 'SINGLE-USE-100' }),
      },
      { count: 8, timeoutMs: 5_000 },
    )

    assert.equal(result.count, 8)
    assert.equal(arrivalTimestamps.length, 8)
    const serverArrivalSpreadMs =
      Math.max(...arrivalTimestamps) - Math.min(...arrivalTimestamps)

    assert.ok(
      result.duplicateSuccessCount >= 2,
      `expected duplicateSuccessCount >= 2 on TOCTOU endpoint, got ${result.duplicateSuccessCount}`,
    )
    assert.equal(result.anomalyDetected, true)
    assert.ok(result.statusCounts[200]! >= 2)
    assert.ok(result.spreadMs < 20, `expected tight last-byte release spread, got ${result.spreadMs}ms`)
    assert.ok(
      serverArrivalSpreadMs < 100,
      `expected tight server arrival spread, got ${serverArrivalSpreadMs}ms`,
    )
    assert.ok(result.distinctBodyDigests.length >= 1)
    assert.ok(balance < 0, `expected TOCTOU over-redemption (negative balance), got ${balance}`)
  } finally {
    await fixture.close()
  }
})

test('executeSynchronizedRaceBurst reports exactly 1 success and anomalyDetected === false on mutex-hardened endpoint', async () => {
  let balance = 100
  let mutexTail: Promise<void> = Promise.resolve()

  const withMutex = async <T>(fn: () => Promise<T>): Promise<T> => {
    const prev = mutexTail
    let release!: () => void
    mutexTail = new Promise<void>(resolve => {
      release = resolve
    })
    await prev
    try {
      return await fn()
    } finally {
      release()
    }
  }

  const fixture = await startFixtureServer(async (req, res) => {
    if (req.url === '/redeem-hardened' && req.method === 'POST') {
      await readRawRequestBody(req)
      const outcome = await withMutex(async () => {
        if (balance < 100) {
          return { status: 409, payload: { ok: false, reason: 'already_redeemed' } }
        }
        await delay(5)
        balance -= 100
        return { status: 200, payload: { ok: true, remaining: balance } }
      })
      res.writeHead(outcome.status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(outcome.payload))
      return
    }
    res.writeHead(404)
    res.end('not found')
  })

  try {
    const result = await executeSynchronizedRaceBurst(
      {
        url: `${fixture.baseUrl}/redeem-hardened`,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ voucher: 'SINGLE-USE-100' }),
      },
      { count: 8, timeoutMs: 5_000 },
    )

    assert.equal(result.count, 8)
    assert.equal(result.statusCounts[200], 1)
    assert.equal(result.statusCounts[409], 7)
    assert.equal(result.successCount, 1)
    assert.equal(result.duplicateSuccessCount, 0)
    assert.equal(result.anomalyDetected, false)
    assert.equal(result.distinctBodyDigests.length, 2)
    assert.equal(balance, 0)
  } finally {
    await fixture.close()
  }
})

test('buildDuplicateKeyJsonBody preserves exact duplicate-key bytes end-to-end and decodes chunked responses', async () => {
  const rawJson = buildDuplicateKeyJsonBody([
    ['amount', 100],
    ['currency', 'USD'],
    ['amount', 1],
  ])
  assert.equal(rawJson, '{"amount":100,"currency":"USD","amount":1}')

  assert.throws(
    () => buildDuplicateKeyJsonBody([['bad', undefined]]),
    TypeError,
  )

  const receivedBodies: string[] = []
  const fixture = await startFixtureServer(async (req, res) => {
    if (req.url === '/raw-json' && req.method === 'POST') {
      const raw = await readRawRequestBody(req)
      const text = raw.toString('utf8')
      receivedBodies.push(text)
      // Explicitly reply using chunked transfer encoding (no Content-Length).
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Transfer-Encoding': 'chunked',
      })
      const mid = Math.floor(text.length / 2)
      res.write(text.slice(0, mid))
      await delay(2)
      res.end(text.slice(mid))
      return
    }
    res.writeHead(404)
    res.end('not found')
  })

  try {
    const result = await executeSynchronizedRaceBurst(
      {
        url: `${fixture.baseUrl}/raw-json`,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawJson,
      },
      { count: 3, timeoutMs: 5_000, expectSingleSuccess: false },
    )

    assert.equal(receivedBodies.length, 3)
    for (const received of receivedBodies) {
      assert.equal(received, rawJson)
    }
    assert.equal(result.statusCounts[200], 3)
    assert.equal(result.anomalyDetected, false)
    assert.equal(result.distinctBodyDigests.length, 1)
    for (const resp of result.responses) {
      assert.equal(resp.status, 200)
      assert.equal(resp.body, rawJson)
      assert.equal(resp.bodyTruncated, false)
    }
  } finally {
    await fixture.close()
  }
})

test('executeSynchronizedRaceBurst enforces per-socket timeouts, maxBodyBytes cap, and argument bounds', async () => {
  const fixture = await startFixtureServer((req, res) => {
    if (req.url === '/slow-hang') {
      // Never responds — tests per-socket timeout + teardown.
      return
    }
    if (req.url === '/large-body') {
      const payload = 'A'.repeat(2048)
      res.writeHead(200, {
        'Content-Type': 'text/plain',
        'Content-Length': String(Buffer.byteLength(payload)),
      })
      res.end(payload)
      return
    }
    res.writeHead(404)
    res.end('not found')
  })

  try {
    await assert.rejects(
      executeSynchronizedRaceBurst({ url: `${fixture.baseUrl}/large-body` }, { count: 1 }),
      RangeError,
    )
    await assert.rejects(
      executeSynchronizedRaceBurst({ url: `${fixture.baseUrl}/large-body` }, { count: 21 }),
      RangeError,
    )
    await assert.rejects(
      executeSynchronizedRaceBurst({ url: 'ftp://127.0.0.1/file' }, { count: 2 }),
      RangeError,
    )

    const t0 = performance.now()
    const hung = await executeSynchronizedRaceBurst(
      { url: `${fixture.baseUrl}/slow-hang`, method: 'POST', body: '{}' },
      { count: 3, timeoutMs: 120 },
    )
    const elapsedMs = performance.now() - t0
    assert.ok(elapsedMs < 2_000, `expected hung sockets to abort promptly, took ${elapsedMs}ms`)
    assert.equal(hung.responses.length, 3)
    for (const resp of hung.responses) {
      assert.equal(resp.status, 0)
      assert.ok(resp.error && resp.error.includes('timed out'))
    }

    const capped = await executeSynchronizedRaceBurst(
      { url: `${fixture.baseUrl}/large-body`, method: 'GET' },
      { count: 2, timeoutMs: 5_000, maxBodyBytes: 64 },
    )
    assert.equal(capped.statusCounts[200], 2)
    for (const resp of capped.responses) {
      assert.equal(resp.bodyTruncated, true)
      assert.equal(resp.bodyBytes, 64)
      assert.equal(resp.body.length, 64)
    }
  } finally {
    await fixture.close()
  }
})

test('ResourceIsolationLedger tracks owned ephemeral resources and prevents concurrent write collisions', () => {
  const ledger = new ResourceIsolationLedger()

  const r1 = ledger.registerResource({
    investigatorId: 'inv-alpha',
    resourceType: 'payout',
    resourceId: 'payout-101',
    origin: 'https://app.example.test',
    createdAt: 1000,
    cleanupEndpoint: '/api/payouts/payout-101',
    metadata: { amountCents: 5000 },
  })
  const r2 = ledger.registerResource({
    investigatorId: 'inv-alpha',
    resourceType: 'order',
    resourceId: 'order-202',
    origin: 'https://app.example.test',
    createdAt: 1005,
  })
  ledger.registerResource({
    investigatorId: 'inv-beta',
    resourceType: 'deployment',
    resourceId: 'deploy-303',
    origin: 'https://app.example.test',
    createdAt: 1002,
    cleanupEndpoint: '/api/deployments/deploy-303',
  })

  assert.equal(r1.cleanupEndpoint, '/api/payouts/payout-101')
  assert.equal(r2.cleanupEndpoint, undefined)

  const alphaOwned = ledger.listOwnedResources('inv-alpha')
  assert.deepEqual(
    alphaOwned.map(r => r.resourceId),
    ['payout-101', 'order-202'],
  )
  assert.deepEqual(
    ledger.listOwnedResources('inv-beta').map(r => r.resourceId),
    ['deploy-303'],
  )
  assert.deepEqual(
    ledger.listAllResources().map(r => r.resourceId),
    ['payout-101', 'deploy-303', 'order-202'],
  )

  // Exclusive write lease acquisition prevents double mutation across investigators.
  const firstLease = ledger.acquireResourceLease('inv-alpha', 'payout-101', { nowMs: 2000 })
  assert.equal(firstLease.acquired, true)
  assert.equal(ledger.getLeaseHolder('payout-101', 2000), 'inv-alpha')

  const conflict = ledger.acquireResourceLease('inv-beta', 'payout-101', { nowMs: 2005 })
  assert.equal(conflict.acquired, false)
  assert.equal(conflict.reason, 'held_by_other')
  assert.equal(conflict.holderInvestigatorId, 'inv-alpha')

  // Same investigator may re-acquire (re-entrant lease refresh) with TTL.
  const refreshed = ledger.acquireResourceLease('inv-alpha', 'payout-101', { nowMs: 2010, ttlMs: 500 })
  assert.equal(refreshed.acquired, true)
  assert.equal(refreshed.lease.expiresAt, 2510)

  // Non-holder cannot release another investigator's lease or unregister their resource.
  assert.equal(ledger.releaseResourceLease('inv-beta', 'payout-101'), false)
  assert.equal(ledger.unregisterResource('inv-beta', 'payout-101'), false)

  // Expired TTL lease can be reclaimed cleanly by another investigator.
  assert.equal(ledger.getLeaseHolder('payout-101', 2510), null)
  const reclaimed = ledger.acquireResourceLease('inv-beta', 'payout-101', { nowMs: 2510 })
  assert.equal(reclaimed.acquired, true)
  assert.equal(ledger.getLeaseHolder('payout-101', 2515), 'inv-beta')

  // Acquire multiple leases and release all for inv-beta cleanly.
  assert.equal(ledger.acquireResourceLease('inv-beta', 'deploy-303', { nowMs: 2520 }).acquired, true)
  assert.equal(ledger.releaseAllLeases('inv-beta'), 2)
  assert.equal(ledger.getLeaseHolder('payout-101', 2525), null)
  assert.equal(ledger.getLeaseHolder('deploy-303', 2525), null)

  // Owner can unregister their own resource.
  assert.equal(ledger.unregisterResource('inv-alpha', 'order-202'), true)
  assert.deepEqual(
    ledger.listOwnedResources('inv-alpha').map(r => r.resourceId),
    ['payout-101'],
  )

  // Disposing ledger clears all state and rejects further mutations/leases.
  ledger.dispose()
  assert.equal(ledger.isDisposed, true)
  assert.deepEqual(ledger.listAllResources(), [])
  const afterDispose = ledger.acquireResourceLease('inv-alpha', 'payout-101', { nowMs: 3000 })
  assert.equal(afterDispose.acquired, false)
  assert.equal(afterDispose.reason, 'disposed')
  assert.throws(
    () =>
      ledger.registerResource({
        investigatorId: 'inv-alpha',
        resourceType: 'payout',
        resourceId: 'payout-999',
        origin: 'https://app.example.test',
      }),
    /disposed/,
  )
})
