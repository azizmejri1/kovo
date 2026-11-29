/**
 * Golden characterization: isomorphic `src/shared/**` contracts (`D3=A`).
 *
 * Locks in, hermetically (no network / Docker / LLM / filesystem):
 *  1. `RunEventDto` (`v: 1`) shape + SSE frame discriminated union, with compile-time parity against
 *     the store `eventsAfter` row type and the UI `RunEvent` interface.
 *  2. `src/shared/run-status.ts` classification tables and predicate truth tables.
 *  3. `src/shared/curl-parse.ts` parsing outputs for benign synthetic QA credentials.
 *  4. `src/server/{run-status,curl-parse}.ts` are pure re-export shims (identical bindings).
 *  5. Compile-time structural parity of `src/shared` DTO mirrors vs. their server-owned sources.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RunEvent as UiRunEvent } from '../src/components/run/model.ts'
import type {
  GithubAppInstallationSummary as ServerGithubAppInstallationSummary,
  GithubAuthKind as ServerGithubAuthKind,
  GithubPatKind as ServerGithubPatKind,
} from '../src/server/remediation/github-connector.ts'
import type { ProjectMountedRepo as ServerProjectMountedRepo } from '../src/server/remediation/github-repo-sync.ts'
import type { RunsRepository } from '../src/server/storage/repos/runs.ts'
import type * as ServerWorkerSession from '../src/server/worker-session-reader.ts'
import * as serverCurlParse from '../src/server/curl-parse.ts'
import * as serverRunStatus from '../src/server/run-status.ts'
import * as sharedCurlParse from '../src/shared/curl-parse.ts'
import type {
  GithubAppInstallationSummary,
  GithubAuthKind,
  GithubPatKind,
  ProjectMountedRepo,
} from '../src/shared/github-types.ts'
import type {
  RunEventDto,
  RunEventDtoV1,
  RunEventDtoVersion,
  RunEventStreamFrame,
  RunEventV1,
  RunEventWireV1,
} from '../src/shared/run-events.ts'
import * as sharedRunStatus from '../src/shared/run-status.ts'
import type * as SharedWorkerSession from '../src/shared/worker-session.ts'
import { assertTrue, jsonRoundTrip, type Equal, type Parity } from './golden/type-parity.ts'

type StoreEventRow = ReturnType<RunsRepository['eventsAfter']>[number]

// ---------------------------------------------------------------------------
// Compile-time parity (fails `tsc --noEmit` on drift; runtime no-ops)
// ---------------------------------------------------------------------------

assertTrue<Parity<RunEventWireV1, StoreEventRow>>()
assertTrue<Parity<RunEventV1, UiRunEvent>>()
assertTrue<Parity<Omit<RunEventDtoV1, 'v'>, RunEventV1>>()
assertTrue<Equal<RunEventDtoVersion, 1>>()
assertTrue<Equal<RunEventDto['v'], RunEventDtoVersion>>()
assertTrue<Equal<RunEventStreamFrame['type'], 'retry' | 'keepalive' | 'event'>>()

assertTrue<Equal<GithubPatKind, ServerGithubPatKind>>()
assertTrue<Equal<GithubAuthKind, ServerGithubAuthKind>>()
assertTrue<Parity<GithubAppInstallationSummary, ServerGithubAppInstallationSummary>>()
assertTrue<Parity<ProjectMountedRepo, ServerProjectMountedRepo>>()
assertTrue<Parity<SharedWorkerSession.WorkerSessionData, ServerWorkerSession.WorkerSessionData>>()
assertTrue<Parity<SharedWorkerSession.WorkerSessionTurn, ServerWorkerSession.WorkerSessionTurn>>()
assertTrue<Parity<SharedWorkerSession.WorkerSessionToolCall, ServerWorkerSession.WorkerSessionToolCall>>()
assertTrue<Parity<SharedWorkerSession.WorkerShellArtifact, ServerWorkerSession.WorkerShellArtifact>>()

assertTrue<Equal<serverRunStatus.RunActivity, sharedRunStatus.RunActivity>>()
assertTrue<Equal<serverRunStatus.RunStatusCategory, sharedRunStatus.RunStatusCategory>>()
assertTrue<Equal<serverCurlParse.ParsedCurlCommand, sharedCurlParse.ParsedCurlCommand>>()

// ---------------------------------------------------------------------------
// 1. RunEventDto v1
// ---------------------------------------------------------------------------

const WIRE_ROW = {
  id: 42,
  kind: 'finding.confirmed',
  message: 'Differential probe confirmed on the control vs. variant pair.',
  detail: { findingId: '00000000-0000-4000-8000-000000000001', severity: 'medium', hops: 2 },
  createdAt: 1_764_000_000_000,
} satisfies RunEventWireV1

function toDto(row: RunEventWireV1, runId: string | null): RunEventDto {
  return { v: 1, ...row, runId }
}

function frameLabel(frame: RunEventStreamFrame): string {
  switch (frame.type) {
    case 'retry':
      return `retry:${frame.retryMs}`
    case 'keepalive':
      return 'keepalive'
    case 'event':
      return `event:${frame.id}:${frame.data.kind}`
    default:
      return sharedRunStatus.assertNever(frame, 'Unhandled RunEventStreamFrame')
  }
}

describe('golden: RunEventDto v1 contract', () => {
  test('wire row keys are exactly the store eventsAfter projection (no runId on the wire)', () => {
    assert.deepEqual(Object.keys(WIRE_ROW).sort(), ['createdAt', 'detail', 'id', 'kind', 'message'])
  })

  test('v1 DTO adds only the version tag and normalized runId', () => {
    const dto = toDto(WIRE_ROW, '00000000-0000-4000-8000-0000000000aa')
    assert.deepEqual(Object.keys(dto).sort(), ['createdAt', 'detail', 'id', 'kind', 'message', 'runId', 'v'])
    assert.equal(dto.v, 1)
    const orphan = toDto(WIRE_ROW, null)
    assert.equal(orphan.runId, null)
  })

  test('DTO survives the JSON wire round-trip unchanged', () => {
    const dto = toDto(WIRE_ROW, null)
    assert.deepEqual(jsonRoundTrip(dto), dto)
    assert.deepEqual(jsonRoundTrip(WIRE_ROW), WIRE_ROW)
  })

  test('SSE frame union is exhaustively discriminated by `type`', () => {
    const frames: RunEventStreamFrame[] = [
      { type: 'retry', retryMs: 700 },
      { type: 'event', id: WIRE_ROW.id, data: WIRE_ROW },
      { type: 'keepalive' },
    ]
    assert.deepEqual(frames.map(frameLabel), ['retry:700', 'event:42:finding.confirmed', 'keepalive'])
  })
})

// ---------------------------------------------------------------------------
// 2. run-status classification
// ---------------------------------------------------------------------------

describe('golden: shared run-status classification', () => {
  test('canonical status tables', () => {
    assert.deepEqual([...sharedRunStatus.RUN_STATUSES], ['waiting', 'running', 'paused', 'budget_paused', 'stopped', 'failed', 'complete'])
    assert.deepEqual([...sharedRunStatus.WORKER_STATUSES], ['queued', 'running', 'paused', 'waiting_approval', 'complete', 'canceled', 'failed'])
    assert.deepEqual({ ...sharedRunStatus.RUN_STATUS_CLASSIFICATION }, {
      waiting: 'resumable_non_terminal',
      running: 'actively_executing',
      paused: 'resumable_non_terminal',
      budget_paused: 'resumable_non_terminal',
      stopped: 'terminal',
      failed: 'terminal',
      complete: 'terminal',
    })
    for (const status of sharedRunStatus.RUN_STATUSES) {
      assert.equal(sharedRunStatus.classifyRunStatus(status), sharedRunStatus.RUN_STATUS_CLASSIFICATION[status])
    }
  })

  test('predicate truth table (canonical, terminal, active, resumable, non-terminal, canResume, ttl-purge)', () => {
    const inputs: Array<string | null | undefined> = [
      ...sharedRunStatus.RUN_STATUSES, 'completed', 'cancelled', 'canceled', 'queued', 'unknown_status', '', null, undefined,
    ]
    const bits = (s: string | null | undefined) => [
      sharedRunStatus.isCanonicalRunStatus(s),
      sharedRunStatus.isTerminalRunStatus(s),
      sharedRunStatus.isActivelyExecutingRunStatus(s),
      sharedRunStatus.isResumableNonTerminalRunStatus(s),
      sharedRunStatus.isNonTerminalRunStatus(s),
      sharedRunStatus.canResumeRunStatus(s),
      sharedRunStatus.isEligibleForArtifactTtlPurge(s),
    ].map(b => (b ? '1' : '0')).join('')
    assert.deepEqual(Object.fromEntries(inputs.map(s => [String(s), bits(s)])), {
      waiting: '1001100',
      running: '1010100',
      paused: '1001110',
      budget_paused: '1001110',
      stopped: '1100001',
      failed: '1100001',
      complete: '1100001',
      completed: '0100001',
      cancelled: '0100001',
      canceled: '0100001',
      queued: '0001100',
      unknown_status: '0000000',
      '': '0000000',
      null: '0000000',
      undefined: '0000000',
    })
  })

  test('resume button is offered only for paused runs not in the complete phase', () => {
    const offered = sharedRunStatus.RUN_STATUSES.filter(status => sharedRunStatus.canOfferResumeButton({ status }))
    assert.deepEqual(offered, ['paused'])
    assert.equal(sharedRunStatus.canOfferResumeButton({ status: 'paused', phase: 'complete' }), false)
    assert.equal(sharedRunStatus.canResumeRun({ status: 'budget_paused' }), true)
    assert.equal(sharedRunStatus.canResumeRun({ status: 'budget_paused', phase: 'complete' }), false)
  })

  test('live worker statuses', () => {
    const live = sharedRunStatus.WORKER_STATUSES.filter(status => sharedRunStatus.isLiveWorkerStatus(status))
    assert.deepEqual(live, ['running', 'paused', 'waiting_approval'])
    assert.equal(sharedRunStatus.isCanonicalWorkerStatus('waiting'), false)
  })

  test('deriveRunActivity: idle terminal run is neither in progress nor delete-blocked', () => {
    const activity = sharedRunStatus.deriveRunActivity({ status: 'complete' })
    assert.deepEqual(activity, { lifecycle: 'complete', hasLiveWork: false, hasParkedApprovals: false, blockingReasons: [] })
    assert.equal(sharedRunStatus.isRunDeleteBlocked(activity), false)
    assert.equal(sharedRunStatus.isRunInProgress(activity), false)
    assert.equal(sharedRunStatus.isRunEditable(activity), false)
  })

  test('deriveRunActivity: parked approvals on a paused run block delete without live work', () => {
    const activity = sharedRunStatus.deriveRunActivity({ status: 'paused', parkedApprovalAssignments: 1, pendingApprovals: 3 })
    assert.deepEqual(activity, {
      lifecycle: 'paused',
      hasLiveWork: false,
      hasParkedApprovals: true,
      blockingReasons: [{ code: 'parked_approvals', count: 3, message: '3 parked approval requests are awaiting operator decision.' }],
    })
    assert.equal(sharedRunStatus.isRunDeleteBlocked(activity), true)
    assert.equal(sharedRunStatus.isRunInProgress(activity), true)
    assert.equal(sharedRunStatus.isRunEditable(activity), true)
  })

  test('deriveRunActivity: running run lists blocking reasons in canonical order', () => {
    const activity = sharedRunStatus.deriveRunActivity({
      status: 'running',
      runningAssignments: 1,
      runningLabContainers: 2,
      oobDrainActive: true,
      trackedActiveTasks: true,
    })
    assert.equal(activity.hasLiveWork, true)
    assert.deepEqual(activity.blockingReasons.map(r => [r.code, r.count ?? null, r.message]), [
      ['run_running', null, 'This run is currently running.'],
      ['live_workers', 1, '1 active worker is still executing.'],
      ['running_lab_container', 2, '2 local lab containers are still running.'],
      ['oob_drain_active', null, 'Out-of-band callback drain is still active.'],
      ['tracked_active_tasks', null, 'In-flight runtime tasks are still draining.'],
    ])
  })

  test('deriveRunActivity normalizes legacy and unknown statuses', () => {
    const lifecycle = (status: string | null) => sharedRunStatus.deriveRunActivity({ status }).lifecycle
    assert.deepEqual(['completed', 'cancelled', 'canceled', 'queued', 'unknown_status', null].map(lifecycle), [
      'complete', 'stopped', 'stopped', 'waiting', 'stopped', 'stopped',
    ])
  })

  test('assertNever throws with its context label', () => {
    assert.throws(() => sharedRunStatus.assertNever('x' as never, 'Unhandled golden member'), /Unhandled golden member/)
  })
})

// ---------------------------------------------------------------------------
// 3. curl-parse (benign synthetic QA credentials only)
// ---------------------------------------------------------------------------

const parse = (raw: string) => jsonRoundTrip(sharedCurlParse.parseCurlOrHeaderInput(raw))

describe('golden: shared curl-parse', () => {
  test('cookie header from a copied curl command', () => {
    assert.deepEqual(parse("curl 'https://app.example.test/api/me' -H 'Cookie: session=abc123; theme=dark' -H 'Accept: application/json'"), {
      url: 'https://app.example.test/api/me',
      origin: 'https://app.example.test',
      cookie: 'session=abc123; theme=dark',
      cookies: { session: 'abc123', theme: 'dark' },
      customHeaders: {},
      allHeaders: [
        { name: 'Cookie', value: 'session=abc123; theme=dark' },
        { name: 'Accept', value: 'application/json' },
      ],
      recommended: { authKind: 'cookie', secret: 'session=abc123; theme=dark', summary: 'Extracted 2 cookies (session, theme) for https://app.example.test.' },
    })
  })

  test('bearer token with explicit method', () => {
    assert.deepEqual(parse("curl -X POST https://app.example.test/api/items -H 'Authorization: Bearer test-token-123'"), {
      url: 'https://app.example.test/api/items',
      origin: 'https://app.example.test',
      method: 'POST',
      cookies: {},
      authorization: 'Bearer test-token-123',
      bearerToken: 'test-token-123',
      customHeaders: {},
      allHeaders: [{ name: 'Authorization', value: 'Bearer test-token-123' }],
      recommended: { authKind: 'bearer', secret: 'test-token-123', summary: 'Extracted Bearer token for https://app.example.test.' },
    })
  })

  test('basic auth from -u is synthesized into an Authorization header', () => {
    const parsed = parse('curl -u qa-user:qa-pass https://app.example.test/')
    assert.equal(parsed?.authorization, 'Basic cWEtdXNlcjpxYS1wYXNz')
    assert.deepEqual(parsed?.recommended, {
      authKind: 'header',
      headerName: 'Authorization',
      secret: 'Basic cWEtdXNlcjpxYS1wYXNz',
      summary: 'Extracted Authorization header for https://app.example.test.',
    })
  })

  test('-b cookie jar value keeps a non-default port in the origin', () => {
    const parsed = parse("curl https://app.example.test:8443/x -b 'sid=xyz'")
    assert.equal(parsed?.origin, 'https://app.example.test:8443')
    assert.deepEqual(parsed?.cookies, { sid: 'xyz' })
    assert.deepEqual(parsed?.allHeaders, [])
    assert.equal(parsed?.recommended?.summary, 'Extracted 1 cookie (sid) for https://app.example.test:8443.')
  })

  test('custom auth header becomes the recommended credential', () => {
    const parsed = parse("curl https://app.example.test/ -H 'X-Api-Key: key-456'")
    assert.deepEqual(parsed?.customHeaders, { 'X-Api-Key': 'key-456' })
    assert.deepEqual(parsed?.recommended, { authKind: 'header', headerName: 'X-Api-Key', secret: 'key-456', summary: 'Extracted X-Api-Key header for https://app.example.test.' })
  })

  test('raw headers and bare cookie pairs without a curl prefix', () => {
    assert.equal(parse('Authorization: Bearer test-token-123')?.recommended?.summary, 'Extracted Bearer token.')
    assert.equal(parse('Cookie: session=abc123')?.recommended?.summary, 'Extracted 1 cookie (session).')
    assert.deepEqual(parse('session=abc123; csrf=tok'), {
      cookie: 'session=abc123; csrf=tok',
      cookies: { session: 'abc123', csrf: 'tok' },
      customHeaders: {},
      allHeaders: [],
      recommended: { authKind: 'cookie', secret: 'session=abc123; csrf=tok', summary: 'Extracted 2 cookies (session, csrf).' },
    })
  })

  test('empty, unrecognized and non-curl inputs return null', () => {
    assert.equal(parse('   '), null)
    assert.equal(parse('hello world'), null)
    assert.equal(sharedCurlParse.parseCurlCommand('wget https://app.example.test/'), null)
  })

  test('shell tokenizer honors single quotes, double quotes and backslash escapes', () => {
    assert.deepEqual(sharedCurlParse.tokenizeCurlArgs(`curl 'a b' "c d" e\\ f`), ['curl', 'a b', 'c d', 'e f'])
  })
})

// ---------------------------------------------------------------------------
// 4. Re-export shim identity
// ---------------------------------------------------------------------------

describe('golden: src/server re-export shims', () => {
  test('src/server/run-status.ts re-exports every shared binding by identity', () => {
    assert.deepEqual(Object.keys(serverRunStatus).sort(), Object.keys(sharedRunStatus).sort())
    for (const key of Object.keys(sharedRunStatus) as Array<keyof typeof sharedRunStatus>) {
      assert.equal(serverRunStatus[key], sharedRunStatus[key], `run-status export ${key} must be the shared binding`)
    }
  })

  test('src/server/curl-parse.ts re-exports every shared binding by identity', () => {
    assert.deepEqual(Object.keys(serverCurlParse).sort(), ['parseCurlCommand', 'parseCurlOrHeaderInput', 'tokenizeCurlArgs'])
    assert.deepEqual(Object.keys(serverCurlParse).sort(), Object.keys(sharedCurlParse).sort())
    for (const key of Object.keys(sharedCurlParse) as Array<keyof typeof sharedCurlParse>) {
      assert.equal(serverCurlParse[key], sharedCurlParse[key], `curl-parse export ${key} must be the shared binding`)
    }
  })
})
