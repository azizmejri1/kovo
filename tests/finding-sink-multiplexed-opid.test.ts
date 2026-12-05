/**
 * `FindingSink` multiplexed operation identity: distinct confirmed GraphQL operations / Next.js Server Actions on ONE
 * transport route keep distinct `fingerprintHash` + `operationKey` (never collapse into one row or supersede each
 * other's leads), the same operation stays idempotent, and plain REST keys stay byte-identical to the legacy shape.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { computeFindingFingerprint } from '../src/server/core/dedup/finding-fingerprint.ts'
import { Store } from '../src/server/store.ts'
import { createFindingSink, type ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const CWE = 'CWE-639'
const CATEGORY = 'broken-access-control'

async function sinkHarness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-finding-sink-opid-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'opid sink',
    'test',
  )
  const superseded: string[] = []
  const sink = createFindingSink({
    storage: {
      addArtifact: storage.addArtifact.bind(storage),
      createReplaySpec: storage.createReplaySpec.bind(storage),
      upsertChainFinding: storage.upsertChainFinding.bind(storage),
      queryFindings: storage.queryFindings.bind(storage),
      listEndpoints: storage.listEndpoints.bind(storage),
      upsertEndpoint: storage.upsertEndpoint.bind(storage),
      supersedeVerificationLeadByOperation: (runId, origin, operationKey, findingId) => {
        superseded.push(operationKey)
        return storage.supersedeVerificationLeadByOperation(runId, origin, operationKey, findingId)
      },
    },
    run,
    assignment,
    secrets: [],
  })
  const fingerprintOf = (findingId: string): string | undefined =>
    storage.queryFindings(run.id, { id: findingId, includeSuperseded: true, limit: 1 })[0]
      ?.fingerprintHash ?? undefined
  return { sink, superseded, fingerprintOf }
}

function outcome(method: string, path: string, opId?: string): ConfirmedOutcome {
  const receipt = {
    receipt: {
      vulnClass: 'bola',
      target: { origin: ORIGIN, method, pathAndQuery: path },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: '200',
    },
    verification: {
      confirmed: true,
      vulnClass: 'bola',
      rule: 'tenancy_canary',
      reason: 'confirmed',
      observed: '200',
      expected: '404',
    },
  } as unknown as ConfirmedOutcome['receipt']
  const cleanPath = path.split(/[?#]/, 1)[0]!
  return {
    kind: 'kernel',
    origin: ORIGIN,
    method,
    path,
    ...(opId ? { opId } : {}),
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: `kernel · ${method} ${cleanPath}`, payload: { opId: opId ?? null } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      category: CATEGORY,
      cwe: CWE,
      severity: 'medium',
      severityRationale: 'r',
      impact: 'r',
      remediation: 'r',
      recheckInstructions: 'r',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        {
          id: 'probe-1',
          role: 'probe',
          description: 'terminal',
          request: { origin: ORIGIN, method, pathAndQuery: cleanPath, followRedirects: false },
        },
      ],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: `Cross-tenant access on ${method} ${cleanPath}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: CATEGORY,
      cwe: CWE,
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  }
}

test('FindingSink: distinct GraphQL opIds on POST /graphql persist as distinct findings and operation keys', async t => {
  const { sink, superseded, fingerprintOf } = await sinkHarness(t)
  const a = sink.confirm(outcome('POST', '/graphql', 'gql:query:timelineActivities'))
  const b = sink.confirm(outcome('POST', '/graphql', 'gql:mutation:editSSOIdentityProvider'))
  assert.equal(a.created, true)
  assert.equal(b.created, true)
  assert.notEqual(a.findingId, b.findingId)
  assert.notEqual(fingerprintOf(a.findingId), fingerprintOf(b.findingId))
  assert.deepEqual(superseded, [
    'POST /graphql#gql:query:timelineActivities',
    'POST /graphql#gql:mutation:editSSOIdentityProvider',
  ])
  assert.equal(sink.confirmedPersisted, 2)
})

test('FindingSink: distinct Next-Action opIds on one page route persist distinctly (incl. path-suffix opIds)', async t => {
  const { sink, superseded, fingerprintOf } = await sinkHarness(t)
  const a = sink.confirm(outcome('POST', '/environments/42/edit', 'next-action:aaa'))
  // An opId carried only as a protocol `#<opId>` suffix on the terminal path is honored too.
  const b = sink.confirm(outcome('POST', '/environments/42/edit#next-action:bbb'))
  assert.equal(a.created, true)
  assert.equal(b.created, true)
  assert.notEqual(fingerprintOf(a.findingId), fingerprintOf(b.findingId))
  assert.equal(superseded.length, 2)
  assert.notEqual(superseded[0], superseded[1])
  assert.match(superseded[0]!, /#next-action:aaa$/)
  assert.match(superseded[1]!, /#next-action:bbb$/)
})

test('FindingSink: the same (POST /graphql, opId, CWE) confirmed twice dedupes idempotently', async t => {
  const { sink, superseded, fingerprintOf } = await sinkHarness(t)
  const first = sink.confirm(outcome('POST', '/graphql', 'gql:query:timelineActivities'))
  const second = sink.confirm(outcome('POST', '/graphql', 'gql:query:timelineActivities'))
  assert.equal(first.created, true)
  assert.equal(second.created, false)
  assert.equal(second.findingId, first.findingId)
  assert.equal(superseded[0], superseded[1])
  assert.ok(fingerprintOf(first.findingId))
  assert.equal(sink.confirmedPersisted, 1)
})

test('FindingSink: plain REST endpoints keep byte-identical fingerprint hashes and operation keys', async t => {
  const { sink, superseded, fingerprintOf } = await sinkHarness(t)
  // A non-protocol browser fragment never becomes part of the identity.
  const ref = sink.confirm(outcome('GET', '/api/notes/42?view=full#section'))
  assert.equal(ref.created, true)
  const legacy = computeFindingFingerprint({
    origin: ORIGIN,
    cwe: CWE,
    category: CATEGORY,
    endpoint: '/api/notes/:id',
    method: 'GET',
  }).hash
  assert.equal(fingerprintOf(ref.findingId), legacy)
  assert.deepEqual(superseded, ['GET /api/notes/:id'])
  // A REST-shaped (non-protocol) opId is ignored: same legacy identity, idempotent merge.
  const again = sink.confirm(outcome('GET', '/api/notes/42', 'getNote'))
  assert.equal(again.created, false)
  assert.equal(again.findingId, ref.findingId)
  assert.deepEqual(superseded, ['GET /api/notes/:id', 'GET /api/notes/:id'])
})
