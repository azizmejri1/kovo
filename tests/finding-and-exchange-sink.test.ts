/**
 * `FindingSink` + `ExchangeRecorder`: the ONE confirmed-finding persistence seam and the ONE canonical
 * `broker_exchanges` row shape shared by the agentic and `--no-llm` paths.
 *   1. idempotent kinds (deterministic matrix / corroborated ids) never re-count a repeat confirm;
 *   2. canonical (origin, template, method, cwe) dedupe returns the PERSISTED id and is never counted as created;
 *   3. every kind gets canonical endpoint attribution + repo-relative code locations + coverage report;
 *   4. the counter writes through to live metrics, refuses non-confirmed copies, and folds adopted confirms;
 *   5. wire exchanges normalize persona fallback, C10 credential fingerprint, final origin, method and latency.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { createFindingSink, type ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:4417'

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }) // loopback fixture origin must pass the replay-spec origin schema
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-finding-sink-'))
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
    'finding sink',
    'test',
  )
  return { storage, run, assignment }
}

type StoredFinding = ReturnType<Store['queryFindings']>[number] & {
  endpointId?: string
  endpoint?: string
  method?: string
}

function outcome(
  kind: ConfirmedOutcome['kind'],
  path: string,
  overrides: { findingId?: string; method?: string } = {},
): ConfirmedOutcome {
  const method = overrides.method ?? 'GET'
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
  const base = {
    origin: ORIGIN,
    method,
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN, ORIGIN],
    receipt,
    artifact: { title: `${kind} · ${method} ${path}`, payload: { kind } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      category: 'broken-access-control',
      cwe: 'CWE-639',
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
          request: { origin: ORIGIN, method, pathAndQuery: path, followRedirects: false },
        },
      ],
    } as unknown as ConfirmedOutcome['replaySpec'],
    finding: {
      title: `Cross-tenant read on ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  } satisfies Omit<ConfirmedOutcome, 'kind' | 'findingId'>
  return kind === 'matrix_tenancy' || kind === 'corroborated'
    ? { ...base, kind, findingId: overrides.findingId ?? `${kind}-fixed-id` }
    : { ...base, kind, ...(overrides.findingId ? { findingId: overrides.findingId } : {}) }
}

test('FindingSink: idempotent kinds, canonical attribution, coverage, and ONE write-through counter', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  const ep = storage.upsertEndpoint({
    runId: run.id,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/notes/:noteId',
    source: 'repo_ast',
    codeLocation: { repo: 'local', file: 'local/3f9a2c/src/notes.ts', startLine: 9, endLine: 20 },
  })
  const metrics = { confirmedPersisted: 0 },
    reports: { linkedFindingId: string; route: string }[] = []
  const sink = createFindingSink({
    storage,
    run,
    assignment,
    secrets: [],
    metrics,
    coverage: { report: e => reports.push(e) },
  })

  const first = sink.confirm(outcome('matrix_tenancy', '/api/notes/note_a_0?view=full'))
  assert.deepEqual(first, { findingId: 'matrix_tenancy-fixed-id', created: true })
  const repeat = sink.confirm(outcome('matrix_tenancy', '/api/notes/note_a_0?view=full'))
  assert.deepEqual(
    repeat,
    { findingId: 'matrix_tenancy-fixed-id', created: false },
    'repeat confirm of a deterministic id is a no-op',
  )
  const row = storage.queryFindings(run.id).find(f => f.id === first.findingId) as
    | StoredFinding
    | undefined
  assert.ok(row)
  assert.deepEqual(
    [row.endpointId, row.endpoint, row.method],
    [ep.id, '/api/notes/:noteId', 'GET'],
    'canonical template, never the concrete id',
  )
  assert.deepEqual(row.codeLocations, [
    { repo: 'local/3f9a2c', file: 'src/notes.ts', startLine: 9, endLine: 20 },
  ])
  assert.match(row.fingerprintHash ?? '', /^[0-9a-f]{64}$/)
  assert.equal(row.evidenceIds?.length, 1)
  assert.deepEqual(reports, [
    { ...reports[0]!, linkedFindingId: first.findingId, route: 'GET /api/notes/note_a_0' },
  ])

  // Same (origin, template, method, cwe) from a non-idempotent kind merges into the earlier row: persisted id, never counted.
  const merged = sink.confirm(outcome('kernel', '/api/notes/note_b_1'))
  assert.deepEqual(merged, { findingId: first.findingId, created: false })
  const fresh = sink.confirm(
    outcome('script_proof', '/api/users/42', { method: 'DELETE', findingId: 'pre-minted-id' }),
  )
  assert.deepEqual(fresh, { findingId: 'pre-minted-id', created: true })
  // Confirmed-only chokepoint: a non-confirmed copy (e.g. a vetoed claim) fails closed and persists nothing.
  const vetoedBase = outcome('script_proof', '/api/orgs/7', {
    method: 'PATCH',
    findingId: 'vetoed-id',
  })
  const vetoed = { ...vetoedBase, finding: { ...vetoedBase.finding, status: 'needs_review' } }
  assert.throws(
    () => sink.confirm(vetoed as unknown as ConfirmedOutcome),
    (err: Error & { code?: string }) => err.code === 'invariant.finding_sink_confirmed_only',
  )
  assert.equal(
    storage.queryFindings(run.id).some(f => f.id === 'vetoed-id'),
    false,
  )

  sink.adoptPersisted({ findingId: 'corr-adopted', created: true })
  sink.adoptPersisted({ findingId: 'corr-repeat', created: false })
  assert.equal(
    sink.confirmedPersisted,
    3,
    'matrix + script_proof + adopted corroborated; merges and repeats never count',
  )
  assert.equal(
    metrics.confirmedPersisted,
    sink.confirmedPersisted,
    'live metrics read the same counter',
  )
  assert.equal(
    reports.length,
    3,
    'every persisted (created or merged) confirm reports its route; repeats do not',
  )
})

test('recordWireExchange: one canonical broker_exchanges row shape for broker hops and transcript rows', async t => {
  const { storage, run, assignment } = await approvedRun(t)
  const secrets = [{ value: 'sekret-cookie-value-123', placeholder: '[REDACTED:session]' }]
  const brokered = recordWireExchange(storage, {
    run,
    assignmentId: assignment.id,
    secrets,
    requestedPersona: 'org_b_owner',
    exchange: {
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'get',
      pathAndQuery: '/api/notes/1',
      personaHandle: null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: { cookie: 'sid=sekret-cookie-value-123' },
      respHeaders: { 'content-type': 'application/json' },
      body: '{"leak":"sekret-cookie-value-123"}',
      durationMs: 12.6,
      principalCredentialFingerprint: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    },
  })
  const row = storage.getExchange(run.id, brokered.id)
  assert.equal(
    row.personaHandle,
    'org_b_owner',
    'requested persona attributed when the broker reported none',
  )
  assert.equal(
    row.credentialFingerprint,
    'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    'C10 alias-invariant fingerprint persisted',
  )
  assert.equal(row.method, 'GET')
  assert.equal(row.durationMs, 13)
  assert.ok(!row.body.includes('sekret-cookie-value-123'), 'write-time body redaction')

  const transcript = recordWireExchange(storage, {
    run,
    assignmentId: assignment.id,
    secrets: [],
    exchange: {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/notes',
      status: Number.NaN,
      body: '',
    },
  })
  const tRow = storage.getExchange(run.id, transcript.id)
  assert.deepEqual(
    [
      tRow.finalOrigin,
      tRow.status,
      tRow.personaHandle,
      tRow.credentialFingerprint,
      tRow.durationMs,
    ],
    [ORIGIN, 0, null, null, 0],
  )
})
