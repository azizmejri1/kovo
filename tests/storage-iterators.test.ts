/**
 * C7 storage iterators: keyset cursor walks (`iterateEndpoints`, `iterateFacts`) and the SQL-pushed
 * OOB carrier lookup (`findExchangesWithRequestCarrier`) must return 100% of matching rows past the
 * legacy implicit caps (listEndpoints 500, listFacts 100, searchExchanges 100) with zero silent drops.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://iter.example'
const OTHER = 'https://unapproved.example'

function makeStore(t: { after: (fn: () => void) => void }, label: string) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-c7-${label}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({ requestId: randomUUID(), name: `c7 ${label}`, seeds: [ORIGIN], environment: 'public' })
  const { id: runId } = store.createRun({
    requestId: randomUUID(), projectId, goal: 'Exercise keyset iterators.',
    sourceMode: 'public', capabilityTier: 2, budgetUsd: 5, budgetRequests: 10_000,
    maxRpsPerOrigin: 50, workerConcurrency: 2, workerMaxTurns: 20,
  })
  const run = store.run(runId)
  const asset = run.candidates.find(candidate => candidate.origin === ORIGIN) ?? run.candidates[0]!
  const worker = store.makeWorker(run, 'investigation', asset, 'Iter worker', 'Exercise the store.')
  return { store, runId, run, worker }
}

test('iterateEndpoints yields all 1,250 endpoints (beyond the old 500 cap) in deterministic risk order', t => {
  const { store, runId } = makeStore(t, 'endpoints')
  const total = 1250
  store.transaction(() => {
    for (let i = 0; i < total; i += 1) {
      const ep = store.upsertEndpoint({
        runId, origin: ORIGIN, method: 'GET', pathTemplate: `/api/c7/${i}/:id`, source: 'spa_crawl', riskScore: i % 37,
      })
      // Mixed null/explicit coverage exercises the coalesce(coverage, 0) tie-break in the keyset.
      if (i % 5 === 0) store.findingsRepo.updateEndpointCoverage(ep.id, (i * 7) % 100)
    }
  })
  assert.equal(store.listEndpoints(runId).length, 500, 'legacy implicit default still pages at 500 (UI/RPC compat)')

  const walked = [...store.findingsRepo.iterateEndpoints(runId, { pageSize: 97 })]
  assert.equal(walked.length, total, 'zero drops')
  assert.equal(new Set(walked.map(ep => ep.id)).size, total, 'zero duplicates across page boundaries')
  const reference = store.listEndpoints(runId, { limit: total + 1 }).map(ep => ep.id)
  assert.deepEqual(walked.map(ep => ep.id), reference, 'keyset order equals listEndpoints risk order')
  for (let i = 1; i < walked.length; i += 1) {
    const [a, b] = [walked[i - 1]!, walked[i]!]
    assert.ok(a.riskScore > b.riskScore || (a.riskScore === b.riskScore && (a.coveragePct ?? 0) <= (b.coveragePct ?? 0)), `risk order at ${i}`)
  }
  assert.deepEqual([...store.findingsRepo.iterateEndpoints(runId)].map(ep => ep.id), reference, 'default page size is deterministic')

  const filtered = [...store.findingsRepo.iterateEndpoints(runId, { minRiskScore: 30, pageSize: 50 })]
  assert.equal(filtered.length, store.listEndpoints(runId, { minRiskScore: 30, limit: total }).length)
  assert.ok(filtered.every(ep => ep.riskScore >= 30), 'filters are honored on every page')
})

test('iterateFacts yields all 350 facts (beyond the old 100 cap) with zero drops', t => {
  const { store, runId, run, worker } = makeStore(t, 'facts')
  const total = 350
  for (let i = 0; i < total; i += 1) {
    store.addFact(run, worker, {
      kind: 'endpoint', origin: ORIGIN, summary: `Discovered /api/c7/fact/${i}`, data: { path: `/api/c7/fact/${i}` },
    })
  }
  assert.equal(store.findingsRepo.listFacts(runId).length, 100, 'legacy implicit default still pages at 100 (UI/RPC compat)')

  const walked = [...store.findingsRepo.iterateFacts(runId, { pageSize: 33 })]
  assert.equal(walked.length, total, 'zero drops')
  assert.equal(new Set(walked.map(fact => fact.id)).size, total, 'zero duplicates across page boundaries (same-ms createdAt ties)')
  assert.deepEqual(
    walked.map(fact => fact.id),
    store.findingsRepo.listFacts(runId, { limit: total + 1 }).map(fact => fact.id),
    'keyset order equals listFacts order',
  )
  assert.equal([...store.findingsRepo.iterateFacts(runId, { kind: 'endpoint' })].length, total)
  assert.equal([...store.findingsRepo.iterateFacts(runId, { kind: 'credential' })].length, 0)
})

test('findExchangesWithRequestCarrier finds a request-side carrier at exchange #450 (beyond the old 100 window)', t => {
  const { store, runId, worker } = makeStore(t, 'carrier')
  const token = `c7tok${randomUUID().replaceAll('-', '')}`
  const headerToken = `c7hdr${randomUUID().replaceAll('-', '')}`
  const base = (i: number, origin = ORIGIN) => ({
    runId, assignmentId: worker.id, scopeRevision: 1, origin, finalOrigin: origin, redirectOrigins: [] as string[],
    method: 'GET', pathAndQuery: `/api/bulk/${i}`, personaHandle: 'persona_a', status: 200, mediaType: 'application/json',
    reqHeaders: { accept: 'application/json' } as Record<string, string>, respHeaders: { 'content-type': 'application/json' },
    body: '{"ok":true}', durationMs: 1,
  })
  let carrierId = ''
  let headerCarrierId = ''
  for (let i = 1; i <= 600; i += 1) {
    if (i === 450) carrierId = store.recordExchange({ ...base(i), pathAndQuery: `/api/fetch?url=https://cb.example/${token}` }).id
    else if (i === 451) headerCarrierId = store.recordExchange({ ...base(i), reqHeaders: { 'x-callback': `https://cb.example/${headerToken}` } }).id
    else if (i === 452) store.recordExchange({ ...base(i, OTHER), pathAndQuery: `/out-of-scope?u=${token}` })
    // Response-side echoes (never carriers) flood the window after the real carrier.
    else if (i > 452) store.recordExchange({ ...base(i), body: `{"echo":"${token} ${headerToken}"}` })
    else store.recordExchange(base(i))
  }
  store.flushNow()
  const approved = new Set([ORIGIN])

  const found = store.findingsRepo.findExchangesWithRequestCarrier(runId, token, { approvedOrigins: approved })
  assert.deepEqual(found.map(ex => ex.id), [carrierId], 'path carrier at #450 found; response echoes and unapproved origins excluded')
  const viaHeader = store.findingsRepo.findExchangesWithRequestCarrier(runId, headerToken, { approvedOrigins: approved, limit: 1 })
  assert.deepEqual(viaHeader.map(ex => ex.id), [headerCarrierId], 'request-header carrier found')

  const unscoped = store.findingsRepo.findExchangesWithRequestCarrier(runId, token, { limit: 5 })
  assert.equal(unscoped.length, 2, 'without approvedOrigins both request-side carriers match')
  assert.equal(unscoped[0]!.origin, OTHER, 'newest first')
  assert.deepEqual(store.findingsRepo.findExchangesWithRequestCarrier(runId, token, { approvedOrigins: new Set() }), [], 'empty approval set fails closed')
  assert.deepEqual(store.findingsRepo.findExchangesWithRequestCarrier(runId, '', {}), [], 'empty token matches nothing')
})
