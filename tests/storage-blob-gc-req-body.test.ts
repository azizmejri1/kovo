/**
 * Content-addressed blob GC must count request-body references (`req_body_artifact_id`) as
 * live references, exactly like response-body references (`body_artifact_id`):
 *  - retention pruning (`pruneExchanges`) must not unlink a blob a retained exchange still uses
 *    as its request body, and must GC the request-body blobs of pruned exchanges;
 *  - `deleteRun` must not unlink a tenant-partitioned blob a surviving sibling run of the same
 *    tenant still uses as a request body.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { artifactShardFile, tenantBlobFile } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://blob-gc.example.test'

function makeTempStore(t: test.TestContext): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-blob-gc-req-'))
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

function approvedRun(store: Store, projectId: string) {
  const created = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'Blob GC', capabilityTier: 2 }),
  )
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const discovered = store.run(created.id)
  store.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    saveProject: true,
    capabilityTier: 2,
  })
  const run = store.run(created.id)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'GC Worker', 'Blob GC')
  return { run, worker }
}

function newProj(store: Store, tenantId?: string) {
  const proj = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Blob GC App',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  if (tenantId) store.setProjectTenant(proj.id, tenantId)
  return proj
}

function exchange(
  store: Store,
  ctx: ReturnType<typeof approvedRun>,
  pathAndQuery: string,
  body: string,
  reqBody?: string,
) {
  const ex = store.recordExchange({
    runId: ctx.run.id,
    assignmentId: ctx.worker.id,
    scopeRevision: ctx.run.scopeRevision,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery,
    status: 200,
    mediaType: 'application/json',
    reqHeaders: { 'content-type': 'application/json' },
    respHeaders: { 'content-type': 'application/json' },
    body,
    durationMs: 3,
  })
  const req = reqBody ? store.recordExchangeRequestBody(ctx.run.id, ex.id, reqBody) : null
  return {
    id: ex.id,
    bodyArtifactId: ex.bodyArtifactId!,
    reqBodyArtifactId: req?.artifactId ?? null,
  }
}

test('retention prune keeps a blob still referenced as a retained exchange request body', t => {
  const { dir, store } = makeTempStore(t)
  const ctx = approvedRun(store, newProj(store).id)
  const shared = JSON.stringify({ shared: 'response-of-old-request-of-new' })
  const old = exchange(store, ctx, '/api/old', shared, JSON.stringify({ only: 'old-request' }))
  const kept = exchange(store, ctx, '/api/new', JSON.stringify({ fresh: 'response' }), shared)
  assert.equal(kept.reqBodyArtifactId, old.bodyArtifactId, 'content-addressed blob is shared')
  assert.ok(old.reqBodyArtifactId)
  const sharedFile = artifactShardFile(dir, ctx.run.id, old.bodyArtifactId, 'blobs')
  const oldReqFile = artifactShardFile(dir, ctx.run.id, old.reqBodyArtifactId, 'blobs')
  assert.ok(existsSync(sharedFile) && existsSync(oldReqFile))

  const result = store.pruneExchanges({ runId: ctx.run.id, keepLatest: 1 })
  assert.equal(result.exchanges, 1)
  assert.equal(
    existsSync(sharedFile),
    true,
    'blob referenced via req_body_artifact_id must survive',
  )
  assert.equal(store.readBlob(kept.reqBodyArtifactId!, ctx.run.id), shared)
  assert.equal(existsSync(oldReqFile), false, 'pruned exchange request-body blob is GC candidate')
  assert.equal(result.blobs, 1)
})

test('deleteRun keeps a tenant blob still referenced as a sibling run request body', t => {
  const { dir, store } = makeTempStore(t)
  const tenant = 'tenant-blob-gc'
  const proj = newProj(store, tenant)
  const runA = approvedRun(store, proj.id)
  const runB = approvedRun(store, proj.id)
  const shared = JSON.stringify({ shared: 'response-in-A-request-in-B' })
  const a = exchange(store, runA, '/api/a', shared, JSON.stringify({ only: 'run-a-request' }))
  const b = exchange(store, runB, '/api/b', JSON.stringify({ b: 'response' }), shared)
  assert.equal(b.reqBodyArtifactId, a.bodyArtifactId)
  const sharedFile = tenantBlobFile(dir, tenant, a.bodyArtifactId)
  const aReqFile = tenantBlobFile(dir, tenant, a.reqBodyArtifactId!)
  assert.ok(existsSync(sharedFile) && existsSync(aReqFile))

  assert.equal(store.deleteRun(runA.run.id).deleted, true)
  assert.equal(
    existsSync(sharedFile),
    true,
    'tenant blob referenced by surviving req body must survive',
  )
  assert.equal(store.readBlob(b.reqBodyArtifactId!, runB.run.id), shared)
  assert.equal(existsSync(aReqFile), false, 'deleted run request-body-only blob is reclaimed')
})
