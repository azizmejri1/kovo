/**
 * Coverage-loop funnel ledger: the run session persists the secret-free Stage-0 static surface
 * (`static_surface_rows`, hashed `sink_key` / `line_key`) and the swarm coordinator persists every work unit's
 * Stage-1 lifecycle (`swarm_unit_ledger`), each with a live telemetry counter
 * (`session.static_surface.index_persisted`, `swarm.unit_ledger.flushed`). Hermetic (real Store, fake drivers), < 5s.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { newRun } from '../src/domain.ts'
import { lineKey, sinkKey } from '../src/server/discovery/audit/sink-digest.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import { SwarmUnitTelemetry } from '../src/server/engine/swarm-unit-telemetry.ts'
import type { SwarmWorkUnit } from '../src/server/engine/swarm-blackboard.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  FUNNEL_LEDGER_ROW_BUDGETS,
  resolveFunnelLedgerRowCap,
} from '../src/server/core/budgets/run-safety-budgets-storage.ts'
import {
  bindRunFunnelLedger,
  runFunnelLedger,
} from '../src/server/storage/repos/run-funnel-ledger.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://funnel.example.test'
const HEX64 = /^[0-9a-f]{64}$/
/** Unique body token: must never reach a ledger row or event. */
const BODY_TOKEN = 'funnelBodyMarker'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

function fixtureRepo(): string {
  const root = tmp('kovo-funnel-repo-')
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'svc', dependencies: { express: '4' } }),
    'server.ts': [
      "import express from 'express'",
      "import { exec } from 'node:child_process'",
      'const app = express()',
      "app.get('/api/tools/run', (req, res) => {",
      '  runTool(String(req.query.target), res)',
      '})',
      'function runTool(target: string, res: any) {',
      `  exec('${BODY_TOKEN} ' + target, (_e, out) => res.send(out))`,
      '}',
      "app.get('/api/items/:id', (req, res) => res.json({ id: req.params.id }))",
      'app.listen(3000)',
      '',
    ].join('\n'),
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function openRun(): { store: Store; runId: string } {
  const store = new Store(tmp('kovo-funnel-store-'), { ftsMode: 'preview' })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Funnel ledger target',
    seeds: [ORIGIN],
    environment: 'public',
    includeSubdomains: false,
  })
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Funnel ledger attribution',
      capabilityTier: 2,
    }),
  )
  return { store, runId: run.id }
}

const runEvents = (store: Store, runId: string, kind: string) =>
  (
    store.client
      .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id')
      .all(runId, kind) as Array<{ detail: string }>
  ).map(r => JSON.parse(r.detail) as Record<string, unknown>)

function buildSurface(store: Store, runId: string, repoDir: string | null) {
  const graph = { signal: new AbortController().signal, storage: store } as unknown as LiveRunGraph
  return buildSessionStaticSurface({
    graph,
    run: { id: runId } as never,
    assignmentId: 'asg_funnel',
    repoDir,
    approvedOrigins: [ORIGIN],
    livePaths: [],
    runtimeServerActions: [],
  })
}

function route(method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${ORIGIN}${pathTemplate}`,
    origin: ORIGIN,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

function memorySink(): SwarmTranscriptSink {
  let n = 0
  return { recordTurn: () => void (n += 1), flush: async () => undefined, turnsWritten: () => n }
}

describe('funnel ledger attribution', () => {
  it('persists hashed, secret-free static_surface_rows and emits index_persisted + sink digest', async () => {
    const { store, runId } = openRun()
    try {
      const repo = fixtureRepo()
      const surface = buildSurface(store, runId, repo)
      surface.release()
      assert.ok(surface.sinkHypotheses.length > 0, 'fixture compiles a sink hypothesis')
      const rows = store.client
        .prepare('SELECT * FROM static_surface_rows WHERE run_id = ? ORDER BY row_kind, sink_line')
        .all(runId) as Array<Record<string, unknown>>
      const routes = rows.filter(r => r.row_kind === 'route')
      const sinks = rows.filter(r => r.row_kind === 'sink_hypothesis')
      assert.ok(routes.length >= 2, 'one route row per route IR record')
      assert.equal(sinks.length, surface.sinkHypotheses.length)
      for (const r of rows) {
        assert.match(String(r.sink_key), HEX64)
        assert.match(String(r.line_key), HEX64)
      }
      const sink = sinks[0]!
      assert.equal(
        sink.sink_key,
        sinkKey('server.ts', 'runTool'),
        'sink_key = (file, enclosing function)',
      )
      assert.equal(sink.line_key, lineKey('server.ts', Number(sink.sink_line)))
      assert.equal(sink.family, 'high_impact')
      assert.equal(sink.method, 'GET')
      assert.equal(sink.path_template, '/api/tools/run')
      assert.equal(sink.truncated, 0)
      assert.ok(!JSON.stringify(rows).includes(BODY_TOKEN), 'zero raw source in any row')

      const [persisted] = runEvents(store, runId, 'session.static_surface.index_persisted')
      assert.ok(persisted, 'index_persisted counter emitted')
      assert.equal(persisted.storage, 'sqlite')
      assert.equal(persisted.persisted, rows.length)
      assert.ok(Number(persisted.persisted) > 0)
      assert.equal(persisted.truncated, false)
      const [digest] = runEvents(store, runId, 'session.sink_compiler.digest')
      assert.equal(digest?.distinctSinkKeys, 1)
      assert.match(String(digest?.sinkKeySetDigest), HEX64)
      const telemetry = JSON.stringify([persisted, digest])
      assert.ok(
        !telemetry.includes('server.ts') && !telemetry.includes('/api/'),
        'hashed keys only',
      )

      // Idempotent re-persist: the run's rows are replaced, never duplicated.
      buildSurface(store, runId, repo).release()
      const again = store.client
        .prepare('SELECT COUNT(*) AS n FROM static_surface_rows WHERE run_id = ?')
        .get(runId) as { n: number }
      assert.equal(again.n, rows.length)
      // The lazy tables stay schema-verified once created.
      Store.verifySchema(store.client)
      store.client.exec('ALTER TABLE static_surface_rows ADD COLUMN raw_slice TEXT')
      assert.throws(() => Store.verifySchema(store.client), /static_surface_rows\.raw_slice/)
    } finally {
      await disposeRunScope(runId)
      store.close()
    }
  })

  it('records every swarm unit lifecycle in swarm_unit_ledger and emits swarm.unit_ledger.flushed', async () => {
    const { store, runId } = openRun()
    try {
      const session = buildSurface(store, runId, null) // a black-box run session still binds the funnel ledger
      const routes = [
        route('GET', '/orders/{id}'),
        route('POST', '/invoices'),
        route('GET', '/users/{id}'),
      ]
      const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
      const result = await runSwarm({
        runId,
        origins: [ORIGIN],
        routes,
        knowledge: buildAppKnowledgeIndex({ routes }),
        driver: async () => ({ actions: [{ tool: 'complete', reason: 'done' }] }),
        executeTool: async () => '{"ok":true}',
        transcript: memorySink(),
        hunterPoolMin: 2,
        hunterPoolMax: 2,
        onEvent: (kind, detail) => events.push({ kind, detail }),
      })
      const rows = store.client
        .prepare('SELECT * FROM swarm_unit_ledger WHERE run_id = ?')
        .all(runId) as Array<Record<string, unknown>>
      assert.ok(rows.length > 0, 'planned units persisted')
      const completed = rows.filter(r => r.status === 'completed')
      assert.ok(completed.length > 0, 'claimed units reach completed')
      const hunters = new Set(result.workers.map(w => w.workerId))
      for (const r of completed) assert.ok(hunters.has(String(r.worker_id)), 'worker attribution')
      for (const r of rows) assert.match(String(r.unit_id), HEX64)
      assert.ok(
        !JSON.stringify(rows).includes('funnel.example.test'),
        'no target origin in the ledger',
      )

      assert.ok(runFunnelLedger(runId), 'bound for the life of the run session')
      session.release()
      assert.equal(
        runFunnelLedger(runId),
        null,
        'session close unbinds the run (no cross-run state)',
      )
      const flushed = events.filter(e => e.kind === 'swarm.unit_ledger.flushed')
      assert.equal(flushed.length, 1, 'flushed exactly once')
      const detail = flushed[0]!.detail
      assert.equal(detail.storage, 'sqlite')
      assert.ok(Number(detail.persisted) > 0)
      assert.equal(detail.persisted, rows.length)
      assert.equal((detail.byStatus as Record<string, number>).completed, completed.length)
      const rebound = buildSurface(store, runId, null)
      await disposeRunScope(runId)
      assert.equal(
        runFunnelLedger(runId),
        null,
        'run-scope teardown unbinds even without a session release',
      )
      rebound.release()
    } finally {
      await disposeRunScope(runId)
      store.close()
    }
  })

  it('classifies dropped vs starved units and reports workload-scaled cap truncation', async () => {
    const unit = (i: number, module = `api/m${i}`): SwarmWorkUnit => ({
      origin: ORIGIN,
      module,
      claimKey: `${ORIGIN}|${module}`,
    })
    const seen: Array<Record<string, unknown>> = []
    const ledger = new SwarmUnitTelemetry((_k, d) => seen.push(d))
    ledger.launch('run_unbound', [unit(0), unit(1), unit(2, 'hyp/high_impact/api/tools')])
    ledger.completed(ledger.claimed(unit(0), 'hunter-1'), { workerId: 'hunter-1', turnsUsed: 3 })
    ledger.flush() // unclaimed launch units drained without a stop: starved
    ledger.flush()
    assert.equal(seen.length, 1)
    assert.deepEqual(seen[0]!.byStatus, {
      planned: 0,
      claimed: 0,
      completed: 1,
      dropped: 0,
      starved: 2,
    })
    assert.equal(seen[0]!.turnsSpent, 3)
    assert.equal(seen[0]!.storage, 'unavailable', 'unbound run: explicit, never silent')

    const capped: Array<Record<string, unknown>> = []
    const big = new SwarmUnitTelemetry((_k, d) => capped.push(d))
    big.launch('run_unbound', [unit(0)])
    const cap = resolveFunnelLedgerRowCap(1)
    assert.equal(cap, FUNNEL_LEDGER_ROW_BUDGETS.floorRows)
    big.planned(Array.from({ length: cap + 5 }, (_, i) => unit(i + 1)))
    big.dropped() // a stop discards every still-queued unit
    big.flush()
    assert.equal(capped[0]!.units, cap)
    assert.equal(capped[0]!.untracked, 6, 'the launch unit holds one of the cap slots')
    assert.equal(capped[0]!.truncated, true)
    assert.equal((capped[0]!.byStatus as Record<string, number>).dropped, cap)
    assert.equal(
      resolveFunnelLedgerRowCap(Number.MAX_SAFE_INTEGER),
      FUNNEL_LEDGER_ROW_BUDGETS.hardCeilingRows,
    )
    const unbound = bindRunFunnelLedger('run_unbound', {})
    assert.equal(
      runFunnelLedger('run_unbound'),
      null,
      'storage without a SQLite handle binds no ledger',
    )
    unbound.release()
    await disposeRunScope('run_unbound')
  })
})
