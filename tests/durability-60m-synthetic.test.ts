/**
 * 30m–60m durability suite (synthetic, < 5s): bounded wind-down tail, duration-scaled run budgets, lossless compaction
 * anchors across folds, batched WAL transcript commits under concurrent workers, soft-200 RPC session-expiry reauth with
 * the `PersonaSessionKeeper`, and the `ScanContinuationLedger` SQLite round trip.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import {
  boundedWindDownFraction,
  resolveSwarmRunProgress,
  SWARM_WIND_DOWN_BUDGET_FRACTION,
  SWARM_WIND_DOWN_MAX_TAIL_MS,
  swarmWindDownTrigger,
} from '../src/server/engine/swarm-wind-down.ts'
import { COMPACTOR_ANCHOR_SCAN_DEPTH } from '../src/server/core/budgets/run-safety-budgets-run-scale.ts'
import {
  createContextCompactor,
  LOSSLESS_ANCHOR_FOLD_EVENT,
  workerCompactorSeams,
} from '../src/server/engine/context-compactor.ts'
import {
  createV9DurableTranscriptWriter,
  type Option7TurnEntry,
} from '../src/server/engine/live-transcript-writer.ts'
import { detectSessionExpiry } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaSessionKeeper } from '../src/server/boundary/auth/session-expiry.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { SOFT200_RPC_REAUTH_CHECKED_EVENT } from '../src/server/boundary/transport/broker-exchange-stages.ts'
import {
  classifyContinuationOutcome,
  scanContinuationLedgerFor,
} from '../src/server/engine/scan-continuation-ledger.ts'

const MIN = 60_000

describe('bounded wind-down tail', () => {
  it('never freezes exploration for more than the final 3 minutes on 30m / 60m runs', () => {
    for (const minutes of [30, 60]) {
      const window = minutes * MIN
      const progress = resolveSwarmRunProgress({
        nowMs: window - 200_000,
        runStartedAtMs: 0,
        deadlineMs: window,
      })
      assert.ok(progress.wallClockThreshold !== undefined)
      assert.equal(
        swarmWindDownTrigger(progress),
        null,
        `${minutes}m run still explores 200s before the deadline`,
      )
      const freezeAt = window * boundedWindDownFraction(window)
      assert.ok(window - freezeAt <= SWARM_WIND_DOWN_MAX_TAIL_MS)
      const late = resolveSwarmRunProgress({
        nowMs: window - 170_000,
        runStartedAtMs: 0,
        deadlineMs: window,
      })
      assert.equal(swarmWindDownTrigger(late)?.trigger, 'wall_clock')
    }
  })

  it('keeps the 0.8 fraction on short runs and for spend', () => {
    const progress = resolveSwarmRunProgress({
      nowMs: 12 * MIN,
      runStartedAtMs: 0,
      deadlineMs: 15 * MIN,
    })
    assert.equal(progress.wallClockThreshold, undefined)
    assert.equal(swarmWindDownTrigger(progress)?.threshold, SWARM_WIND_DOWN_BUDGET_FRACTION)
    const spend = swarmWindDownTrigger({ wallClock: 0.5, spend: 0.81, wallClockThreshold: 0.95 })
    assert.equal(spend?.trigger, 'spend')
  })
})

const entry = (
  callId: string,
  tool: string,
  args: Record<string, unknown>,
  result: unknown,
): Option7TurnEntry => ({
  callId,
  tool,
  arguments: args,
  result: typeof result === 'string' ? result : JSON.stringify(result),
})

describe('lossless compaction anchors', () => {
  it('preserves capture / exchange handles, victims, rejection tuples and read files across 5 folds', () => {
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const compactor = createContextCompactor({
      triggerTokens: 100_000,
      keepRecentFloorTurns: 1,
      ...workerCompactorSeams((kind, detail) => events.push([kind, detail]), 'swarm.compactor'),
    })
    const origin = 'http://app.test'
    compactor.push(1, 'baseline', [
      entry(
        'c1',
        'http_send',
        { origin, method: 'GET', path: '/api/items/41', persona: 'member' },
        {
          ok: true,
          exchangeId: 'hx-41',
          status: 200,
          captureId: 'cw-7',
        },
      ),
      entry(
        'c2',
        'read_source',
        { path: 'src/items/service.ts', startLine: 10, endLine: 90 },
        'export const x = 1',
      ),
    ])
    compactor.push(2, 'seed victim', [
      entry(
        'c3',
        'run_sandbox_script',
        {},
        {
          ok: true,
          scriptRunId: 'sr-2',
          result: { ok: true, entityId: 'item-9', createExchangeId: 'hx-50', kind: 'item' },
          exchanges: [
            { hostExchangeId: 'hx-50', origin, method: 'POST', path: '/api/items', status: 201 },
          ],
        },
      ),
    ])
    compactor.push(3, 'verify', [
      entry(
        'c4',
        'verify_finding',
        { oracle: 'tenancy_canary', exchangeIds: ['hx-50', 'hx-41'] },
        {
          verified: false,
          failureCode: 'probe_target_object_mismatch',
          rejectedBy: 'kernel:tenancy',
        },
      ),
    ])
    let folds = 0
    for (let round = 0, turn = 4; round < 5; round += 1) {
      for (let k = 0; k < 3; k += 1, turn += 1)
        compactor.push(turn, `turn ${turn}`, [
          entry(`c${turn + 10}`, 'grep_source', { pattern: `p${turn}` }, 'x'.repeat(400)),
        ])
      if (compactor.compactEmergency()) folds += 1
    }
    assert.equal(folds, 5)
    const summary = compactor.messages()[0]!.content
    for (const needle of [
      'cw-7',
      'hx-41',
      'sr-2',
      'item-9',
      'src/items/service.ts:10-90',
      'probe_target_object_mismatch',
    ])
      assert.ok(summary.includes(needle), `anchor ${needle} lost across folds`)
    const anchors = compactor.anchors().snapshot()
    assert.equal(anchors.rejections[0]?.opKey, `${origin} GET /api/items/:id`)
    assert.equal(compactor.anchors().opKeyOf({ scriptRunId: 'sr-2' }), `${origin} POST /api/items`)
    const anchorFolds = events.filter(([k]) => k === LOSSLESS_ANCHOR_FOLD_EVENT)
    assert.equal(anchorFolds.length, 5)
    assert.equal(events.filter(([k]) => k === 'swarm.compactor.folded').length, 5)
    assert.ok(compactor.stats().sourceCalls >= 10)
  })

  it('worker seams record pushed source calls, forget them on fold and emit amnesia rereads', () => {
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const compactor = createContextCompactor({
      triggerTokens: 100_000,
      keepRecentFloorTurns: 1,
      ...workerCompactorSeams((kind, detail) => events.push([kind, detail]), 'swarm.compactor'),
    })
    const read = { path: 'src/items/service.ts', startLine: 1, endLine: 40 }
    compactor.push(1, 'read', [entry('a1', 'read_source', read, 'x'.repeat(400))])
    compactor.push(2, 'tail', [entry('a2', 'grep_source', { pattern: 'q' }, 'x'.repeat(400))])
    assert.equal(compactor.stats().sourceCalls, 2)
    assert.equal(compactor.compactEmergency(), true)
    assert.ok(compactor.stats().compactionForgets >= 1, 'fold must forget the evicted read')
    compactor.push(3, 'reread', [entry('a3', 'read_source', read, 'x')])
    assert.equal(compactor.stats().amnesiaRereads, 1)
    assert.equal(events.filter(([k]) => k === 'swarm.compactor.amnesia_rereads').length, 1)
  })

  it('counts anchor-scan subtrees past COMPACTOR_ANCHOR_SCAN_DEPTH and surfaces them on the fold event', () => {
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const compactor = createContextCompactor({
      triggerTokens: 100_000,
      keepRecentFloorTurns: 1,
      ...workerCompactorSeams((kind, detail) => events.push([kind, detail]), 'swarm.compactor'),
    })
    let nested: Record<string, unknown> = { captureId: 'cw-deep' }
    for (let d = 0; d < COMPACTOR_ANCHOR_SCAN_DEPTH + 2; d += 1) nested = { inner: nested }
    compactor.push(1, 'deep', [
      entry('d1', 'http_send', {}, { ok: true, exchangeId: 'hx-top', nested }),
    ])
    compactor.push(2, 'tail', [entry('d2', 'grep_source', { pattern: 'p' }, 'x'.repeat(400))])
    assert.equal(compactor.compactEmergency(), true)
    const snap = compactor.anchors().snapshot()
    assert.ok(snap.depthTruncated > 0, 'depth truncation must be counted')
    assert.ok(snap.handles.some(h => h.id === 'hx-top'))
    assert.ok(!snap.handles.some(h => h.id === 'cw-deep'))
    const folded = events.find(([k]) => k === 'swarm.compactor.folded')?.[1] as
      | { anchors: { depthTruncated: number } }
      | undefined
    assert.ok((folded?.anchors.depthTruncated ?? 0) > 0)
  })
})

describe('batched WAL transcript commits', () => {
  it('persists 100% of 200 concurrent worker turns on close in batched transactions', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-wal-batch-'))
    try {
      const writer = createV9DurableTranscriptWriter({
        directory: dir,
        sessionId: 'session-wal-batch',
      })
      await Promise.all(
        Array.from({ length: 25 }, async (_, w) => {
          for (let turn = 1; turn <= 8; turn += 1) {
            writer.recordTurn({
              assetId: 'swarm:hunter',
              branchId: `w${w}`,
              turn,
              turnsExecuted: turn,
              text: `worker ${w} turn ${turn}`,
              entries: [entry(`w${w}_${turn}`, 'http_send', { method: 'GET' }, { ok: true })],
            })
            await Promise.resolve()
          }
        }),
      )
      await writer.close()
      assert.equal(writer.turnsWritten(), 200)
      const db = new DatabaseSync(writer.sessionPath, { readOnly: true })
      try {
        const tables = db
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all() as Array<{ name: string }>
        const entries = tables.find(t => /entries$/.test(t.name))!.name
        const row = db.prepare(`SELECT COUNT(*) AS n FROM ${entries}`).get() as { n: number }
        assert.equal(Number(row.n), 200)
      } finally {
        db.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('soft-200 RPC session expiry', () => {
  it('detects GraphQL / tRPC envelopes and a Next.js action redirect to the login page', () => {
    const json = { 'content-type': 'application/json' }
    const gql = JSON.stringify({
      data: null,
      errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }],
    })
    const trpc = JSON.stringify([
      { error: { json: { message: 'x', data: { code: 'UNAUTHORIZED', httpStatus: 401 } } } },
    ])
    assert.equal(
      detectSessionExpiry({ status: 200, headers: json, body: gql }).reason,
      'protocol_unauthenticated',
    )
    assert.equal(
      detectSessionExpiry({ status: 200, headers: json, body: trpc }).reason,
      'protocol_unauthenticated',
    )
    const action = { method: 'POST', pathAndQuery: '/dashboard', headers: { 'next-action': 'a1' } }
    const actionRedirect = { 'x-action-redirect': '/login;push' }
    assert.equal(
      detectSessionExpiry({ status: 200, headers: actionRedirect, body: '', request: action })
        .expired,
      true,
    )
    const rsc = { method: 'GET', pathAndQuery: '/dashboard', headers: { rsc: '1' } }
    const next = detectSessionExpiry({
      status: 200,
      headers: { 'x-nextjs-redirect': '/login' },
      body: '',
      request: rsc,
    })
    assert.equal(next.reason, 'rpc_login_redirect')
    assert.equal(
      detectSessionExpiry({ status: 200, headers: { 'x-nextjs-redirect': '/login' }, body: '' })
        .expired,
      false,
    )
    const elsewhere = detectSessionExpiry({
      status: 200,
      headers: { 'x-nextjs-redirect': '/items/3' },
      body: '',
      request: rsc,
    })
    assert.equal(elsewhere.expired, false)
  })

  it('keeper refreshes only unexpected soft-200 failures, paces them, and single-flights refreshes', async () => {
    let now = 0
    const keeper = new PersonaSessionKeeper({ now: () => now })
    assert.equal(keeper.gate('run\0p', 'T1', 'soft200').refresh, false)
    keeper.noteSuccess('run\0p', 'T2')
    assert.equal(keeper.gate('run\0p', 'T2', 'soft200').reason, 'known_good_template')
    now += 1_000
    assert.equal(keeper.gate('run\0p', 'T2', 'soft200').reason, 'paced')
    assert.equal(keeper.gate('run\0p', 'T9', 'status').refresh, true)
    let runs = 0
    const run = async () => {
      runs += 1
      await new Promise(r => setTimeout(r, 5))
      return { ok: true }
    }
    const joined = await Promise.all([
      keeper.refresh('run\0p', run),
      keeper.refresh('run\0p', run),
      keeper.refresh('run\0p', run),
    ])
    assert.equal(runs, 1)
    assert.equal(joined.filter(j => j.joined).length, 2)
  })

  it('broker re-authenticates on a soft-200 RSC redirect of a previously-2xx template only', async t => {
    const origin = 'https://app.durability.example'
    let validToken = 'tok_v1_abcdef1234567890'
    let reauthCalls = 0
    const events: string[] = []
    const persona: ResolvedPersona = {
      id: 'persona-member',
      handle: 'member',
      roleLabel: 'member',
      originAllowlist: [origin],
      authKind: 'login',
      headerName: 'Authorization',
      secret: 'pw',
      canaryMarkers: [],
      session: { headerType: 'bearer', value: validToken, adapterUsed: 'json' },
    }
    const broker = new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      reauth: async () => {
        reauthCalls += 1
        persona.session = {
          headerType: 'bearer',
          value: validToken,
          adapterUsed: 'json',
          updatedAt: Date.now(),
        }
        return true
      },
      transport: async (_url, _addr, _sig, opts) => {
        const auth = opts?.headers?.Authorization ?? opts?.headers?.authorization ?? ''
        if (auth === `Bearer ${validToken}`)
          return { status: 200, headers: { 'content-type': 'text/x-component' }, body: '0:{}' }
        return {
          status: 200,
          headers: { 'x-nextjs-redirect': '/login', 'content-type': 'text/x-component' },
          body: '',
        }
      },
    })
    t.after(() => broker.closeTransport())
    const grant: Grant = {
      origin,
      tier: 2,
      allowLocalLab: false,
      maxRpsPerOrigin: 50,
      canRead: o => o === origin,
      audit: () => {},
      personas: new Map([['member', persona]]),
      storage: {
        event: (_run: unknown, kind: string) => events.push(kind),
      } as unknown as Grant['storage'],
    }
    const send = (path: string) =>
      broker.executeHttp(
        { origin, method: 'GET', pathAndQuery: path, persona: 'member', headers: { rsc: '1' } },
        grant,
        AbortSignal.timeout(5_000),
      )
    const ok = await send('/dashboard')
    assert.equal(ok.body, '0:{}')
    validToken = 'tok_v2_abcdef1234567890'
    const firstSeen = await send('/settings')
    assert.equal(firstSeen.body, '', 'the expired soft-200 answer is returned unrefreshed')
    assert.equal(reauthCalls, 0, 'a first-seen template never triggers a soft-200 reauth')
    const retried = await send('/dashboard')
    assert.equal(reauthCalls, 1)
    assert.equal(retried.body, '0:{}', 'retried with the refreshed session')
    assert.ok(events.includes(SOFT200_RPC_REAUTH_CHECKED_EVENT))
  })
})

describe('ScanContinuationLedger', () => {
  it('round-trips outcomes through SQLite, deduplicates pairs, and never downgrades', () => {
    const runKey = {}
    const ledger = scanContinuationLedgerFor(runKey)
    assert.equal(scanContinuationLedgerFor(runKey), ledger, 'one ledger per run blackboard')
    const capped = JSON.stringify({
      ok: false,
      verified: false,
      error: 'verify_non_progress_budget_exhausted',
    })
    const exhausted = classifyContinuationOutcome(capped)!
    assert.equal(exhausted.outcome, 'exhausted_structural')
    ledger.record({
      operationKey: 'http://app.test POST /api/items',
      oracle: 'tenancy_canary',
      ...exhausted,
    })
    const kept = ledger.record({
      operationKey: 'HTTP://app.test POST /api/items',
      oracle: 'TENANCY_CANARY',
      outcome: 'transient_retryable',
    })
    assert.equal(kept.outcome, 'exhausted_structural')
    ledger.record({
      operationKey: 'http://app.test GET /api/items/{id}',
      oracle: 'auto',
      outcome: 'transient_retryable',
    })
    assert.equal(ledger.shouldSkip('http://app.test POST /api/items', 'tenancy_canary'), true)
    assert.equal(ledger.shouldSkip('http://app.test GET /api/items/{id}', 'auto'), false)
    assert.equal(
      classifyContinuationOutcome(JSON.stringify({ verified: true }))?.outcome,
      'confirmed',
    )
    ledger.record({
      operationKey: 'http://app.test POST /api/items',
      oracle: 'tenancy_canary',
      outcome: 'confirmed',
    })
    assert.equal(ledger.shouldSkip('http://app.test POST /api/items', 'tenancy_canary'), false)
    assert.equal(
      scanContinuationLedgerFor({}).shouldSkip('http://app.test POST /api/items', 'tenancy_canary'),
      false,
      'runs never share a ledger',
    )
  })
})

describe('PersonaSessionKeeper.disposeRun', () => {
  it('releases only the disposed run entries', async () => {
    const keeper = new PersonaSessionKeeper()
    keeper.noteSuccess('run-a\0member', 'GET /x')
    keeper.noteSuccess('run-b\0member', 'GET /x')
    keeper.disposeRun('run-a')
    const state = keeper as unknown as { knownGood: Map<string, true> }
    assert.deepEqual([...state.knownGood.keys()], ['run-b\0member\0GET /x'])
  })
})
