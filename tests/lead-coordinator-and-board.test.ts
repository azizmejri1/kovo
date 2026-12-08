import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { validateExperimentsDir } from '../scripts/check-experiments.ts'
import { main as arenaMain } from '../scripts/arena-race.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  listExperimentEngines,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { FactsLeadsBoard } from '../src/server/experiments/lead-coordinator/facts-leads-board.ts'
import { LeadCoordinator } from '../src/server/experiments/lead-coordinator/lead-coordinator.ts'
import '../src/server/experiments/lead-coordinator/index.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const TARGET = 'http://app.test'
const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))

type Route = { status: number; body: string; headers?: Record<string, string> }
const json = (v: unknown, headers: Record<string, string> = {}): Route => ({
  status: 200,
  body: JSON.stringify(v),
  headers: { 'content-type': 'application/json', ...headers },
})

/** A tiny app: a JSON route index, a producer list, a consumer detail route, a mixed-auth area, and a cold area. */
const APP: Record<string, Route> = {
  '/': json(
    { routes: ['/uploads/list', '/render/{fileId}', '/admin/panel', '/admin/stats', '/cold/a'] },
    {
      'set-cookie': 'sid=srv-1; Path=/',
      'x-csrf-token': 'csrf-1',
    },
  ),
  '/uploads/list': json([{ fileId: 'f-1', size: 3 }]),
  '/render/f-1': { status: 200, body: '<html><title>render</title></html>' },
  '/admin/panel': { status: 403, body: 'denied' },
  '/admin/stats': json({ total: 3 }),
  '/cold/a': { status: 404, body: 'nope' },
}

function fakeFetch(
  seen: { url: string; method: string; headers: Record<string, string> }[],
): typeof fetch {
  return (async (input: URL | string, init?: RequestInit) => {
    const url = new URL(String(input))
    seen.push({
      url: url.pathname,
      method: String(init?.method),
      headers: { ...(init?.headers as Record<string, string>) },
    })
    const r = APP[url.pathname] ?? { status: 404, body: 'missing' }
    return new Response(r.body, { status: r.status, headers: r.headers ?? {} })
  }) as typeof fetch
}

describe('createKovoScanRuntime drives leadCoordinatorEngine end to end', () => {
  it('resolves through the registry and runs over the live runtime binding (kernel-only verdicts)', async () => {
    const seen: { url: string; method: string; headers: Record<string, string> }[] = []
    const rt = createKovoScanRuntime({
      target: TARGET,
      runId: 'run-e2e',
      fetchImpl: fakeFetch(seen),
    })
    try {
      const { engine, manifest } = resolveExperimentEngine('lead-coordinator')
      assert.deepEqual([engine.id, engine.experimental], ['lead-coordinator', true])
      assert.equal(manifest.owner, 'coordinator')
      const result = await engine.run(rt, { target: TARGET, budgetUsd: 1 })
      assert.equal(result.engineId, 'lead-coordinator')
      assert.equal(result.target, TARGET)
      assert.ok(result.turnsUsed > 0)
      // producer list, render detail (only reachable through the chain slice), admin stats
      assert.ok(result.distinct2xxOps >= 3, `distinct2xxOps=${result.distinct2xxOps}`)
      assert.ok(
        seen.some(s => s.url === '/render/f-1'),
        'chain slice filled the consumer path from the producer',
      )
      // the real kernel fails closed on chain evidence that does not satisfy the oracle spec — never forged
      assert.equal(result.confirmedCount, 0)
      assert.equal(rt.broker.factLogCount(), seen.length)
      const c = rt.counters()
      assert.ok((c['lead_coordinator.directive.spawn_chain_slice'] ?? 0) >= 1)
      assert.ok(
        (c['lead_coordinator.directive.reprioritize'] ?? 0) >= 1,
        'auth quirk in /admin reprioritized',
      )
      assert.ok((c['lead_coordinator.directive.retire_cold_area'] ?? 0) >= 1, '/cold retired')
      assert.ok((c['kernel.prove_calls'] ?? 0) >= 1)
      assert.equal(c['kernel.confirmed'], undefined)
      // cookie jar carries the server cookie on later requests
      assert.ok(seen.slice(2).every(s => s.headers.cookie === 'sid=srv-1'))
      assert.ok(rt.vault.listTemplates().length > 0)
      await assert.rejects(
        rt.broker.send('anonymous', { method: 'GET', url: 'http://other.test/' }),
        /off-scope/,
      )
    } finally {
      rt.dispose()
    }
    await assert.rejects(rt.broker.send('anonymous', { method: 'GET', url: '/' }), /disposed/)
  })

  it('binds persona headers/cookies/CSRF, browser fallback + injected page, and the repo jail', async () => {
    const seen: { url: string; method: string; headers: Record<string, string> }[] = []
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-rt-repo-'))
    tmpRoots.push(repoDir)
    writeFileSync(join(repoDir, 'a.ts'), 'l1\nl2\nl3\n')
    const outside = mkdtempSync(join(tmpdir(), 'kovo-rt-outside-'))
    tmpRoots.push(outside)
    writeFileSync(join(outside, 'secret.ts'), 'x\n')
    symlinkSync(join(outside, 'secret.ts'), join(repoDir, 'escape.ts'))
    const page = { goto: async () => ({ status: () => 201 }), title: async () => 'Paged' }
    const rt = createKovoScanRuntime({
      target: TARGET,
      fetchImpl: fakeFetch(seen),
      personas: {
        alice: { headers: { authorization: 'Bearer a' }, cookies: { sid: 's-a' }, tenant: 't1' },
      },
      browserPages: { bob: page },
      repoDir,
      spendMeter: () => 0.25,
    })
    try {
      assert.deepEqual(await rt.browser.navigate('alice', '/render/f-1'), {
        status: 200,
        title: 'render',
      })
      assert.equal(seen[0]!.headers.authorization, 'Bearer a')
      assert.equal(seen[0]!.headers.cookie, 'sid=s-a')
      assert.deepEqual(await rt.browser.navigate('bob', '/'), { status: 201, title: 'Paged' })
      await rt.broker.send('alice', { method: 'GET', url: '/' })
      await rt.broker.send('alice', { method: 'POST', url: '/admin/stats', body: '{}' })
      assert.equal(seen.at(-1)!.headers['x-csrf-token'], 'csrf-1')
      assert.match(seen.at(-1)!.headers.cookie!, /sid=srv-1/)
      assert.equal(await rt.repo!.readSlice('a.ts', 2, 3), 'l2\nl3')
      await assert.rejects(
        rt.repo!.readSlice(`../${basename(outside)}/secret.ts`, 1, 1),
        /outside the jail/,
      )
      await assert.rejects(
        rt.repo!.readSlice('escape.ts', 1, 1),
        /outside the jail/,
        'symlink escape refused',
      )
      await assert.rejects(rt.repo!.readSlice('a.ts', 0, 1), /1-based/)
      assert.equal(rt.telemetry.spendUsd(), 0.25)
      const proof = await rt.kernel.prove({
        oracle: 'cross_surface_pivot',
        hypothesis: 'h',
        evidenceRefs: ['forged-id'],
      })
      assert.deepEqual([proof.confirmed, proof.reasonCode], [false, 'evidence_not_in_fact_log'])
      const unknown = await rt.kernel.prove({
        oracle: 'self_asserted',
        hypothesis: 'h',
        evidenceRefs: [],
      })
      assert.deepEqual([unknown.confirmed, unknown.reasonCode], [false, 'oracle_not_routable'])
    } finally {
      rt.dispose()
    }
    assert.equal(createKovoScanRuntime({ target: TARGET, fetchImpl: fakeFetch([]) }).repo, null)
  })
})

describe('Lead Coordinator steering over the facts/leads board', () => {
  const leadCoordinatorEngine = resolveExperimentEngine('lead-coordinator').engine
  it('spawns a targeted chain slice when investigator A (producer) and B (consumer) share a link key', () => {
    const board = new FactsLeadsBoard()
    const coord = new LeadCoordinator(board, { budgetUsd: 4 })
    board.post({
      kind: 'chained_lead',
      sliceId: 'inv-A',
      area: '/uploads',
      opId: 'GET /uploads/list',
      role: 'produces',
      links: ['fileid'],
      bindings: { fileid: 'f-1' },
    })
    assert.deepEqual(coord.pump(0), [], 'a lone lead is not high-signal: no wake')
    assert.equal(coord.wakes, 0)
    board.post({
      kind: 'chained_lead',
      sliceId: 'inv-B',
      area: '/render',
      opId: 'GET /render/{fileId}',
      role: 'consumes',
      links: ['fileid'],
    })
    assert.deepEqual(coord.pump(0), [
      {
        kind: 'spawn_chain_slice',
        area: '/render',
        producerOp: 'GET /uploads/list',
        consumerOp: 'GET /render/{fileId}',
        via: 'fileid',
      },
    ])
    assert.equal(coord.wakes, 1)
    assert.deepEqual(coord.pump(0), [], 'no new event => no wake, no re-issued directive')
    coord.dispose()
    board.dispose()
  })

  it('confirmed_pattern => variant sweep + reprioritize, cold area retired, running slices keep a stable prefix', () => {
    const board = new FactsLeadsBoard()
    const coord = new LeadCoordinator(board, { budgetUsd: 2 })
    board.post({
      kind: 'global_middleware',
      sliceId: 'bootstrap',
      area: '/',
      note: 'entry_status=302',
    })
    const running = board.digest()
    const frozen = running.text
    board.post({ kind: 'dead_end', sliceId: 'inv-C', area: '/cold' })
    assert.deepEqual(
      coord.pump(0),
      [],
      'dead ends are read on the next wake, they never wake the coordinator',
    )
    board.post({
      kind: 'confirmed_pattern',
      sliceId: 'chain-1',
      area: '/render',
      opId: 'GET /render/{fileId}',
      note: 'cross_surface_pivot',
    })
    assert.deepEqual(coord.pump(0), [
      { kind: 'retire_cold_area', area: '/cold' },
      { kind: 'spawn_variant_sweep', area: '/render', seedOp: 'GET /render/{fileId}' },
      { kind: 'reprioritize', area: '/render' },
    ])
    // KV-cache prefix stability: the running slice's Turn-0 digest is untouched and is a prefix of the new digest
    assert.equal(running.text, frozen)
    const launched = board.digest()
    assert.ok(launched.text.startsWith(`${frozen}\n`))
    assert.deepEqual(
      board.readSince(running.throughSeq).map(e => e.kind),
      ['dead_end', 'confirmed_pattern'],
    )
    // duplicate observations are deduplicated and never re-wake
    board.post({
      kind: 'confirmed_pattern',
      sliceId: 'sweep-2',
      area: '/render',
      opId: 'GET /render/{fileId}',
      note: 'cross_surface_pivot',
    })
    assert.equal(board.headSeq, launched.throughSeq)
    assert.deepEqual(coord.pump(1), [], 'spend checkpoint below budget yields no new directive')
    assert.deepEqual(coord.pump(2), [{ kind: 'stop_early', reason: 'spend_budget_exhausted' }])
    coord.dispose()
    board.dispose()
  })

  it('engine sweeps variants of a kernel-confirmed operation and counts only kernel verdicts', async () => {
    const seen: { url: string; method: string; headers: Record<string, string> }[] = []
    const live = createKovoScanRuntime({ target: TARGET, fetchImpl: fakeFetch(seen) })
    let proveCalls = 0
    const rt: KovoScanRuntime = {
      ...live,
      kernel: {
        async prove(input) {
          proveCalls += 1
          return {
            confirmed: input.opId === 'GET /render/{fileId}',
            oracle: input.oracle,
            reasonCode: 'stub',
          }
        },
      },
    }
    try {
      const r = await leadCoordinatorEngine.run(rt, { target: TARGET, budgetUsd: 1 })
      assert.equal(r.confirmedCount, 1, 'the same operation is never double-counted by the sweep')
      assert.deepEqual(r.confirmedByOracle, { cross_surface_pivot: 1 })
      assert.ok(proveCalls >= 1)
      assert.ok((live.counters()['lead_coordinator.directive.spawn_variant_sweep'] ?? 0) >= 1)
      const capped = await leadCoordinatorEngine.run(rt, {
        target: TARGET,
        budgetUsd: 1,
        maxTurns: 1,
      })
      assert.equal(capped.turnsUsed, 1)
    } finally {
      live.dispose()
    }
  })
})

describe('quarantine + arena wiring', () => {
  it('validateExperimentsDir passes with lead-coordinator and reports its inventory', () => {
    const srcDir = join(ROOT, 'src/server')
    const r = validateExperimentsDir({
      experimentsDir: join(srcDir, 'experiments'),
      srcDir,
      nowMs: Date.parse('2026-12-08T00:00:00Z'),
    })
    assert.deepEqual(r.errors, [])
    const row = r.inventory.find(i => i.id === 'lead-coordinator')
    assert.ok(row)
    assert.deepEqual([row.status, row.ageDays], ['active', 1])
    assert.ok(row.loc > 0)
    assert.ok(listExperimentEngines().some(e => e.manifest.id === 'lead-coordinator'))
  })

  it('arena-race runs lead-coordinator live through createKovoScanRuntime (no host-binding throw)', async () => {
    const server = createServer((req, res) => {
      const r = APP[new URL(req.url ?? '/', 'http://x').pathname] ?? {
        status: 404,
        body: 'missing',
      }
      res.writeHead(r.status, r.headers ?? {}).end(r.body)
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const { port } = server.address() as AddressInfo
    const outDir = mkdtempSync(join(tmpdir(), 'kovo-arena-live-'))
    tmpRoots.push(outDir)
    try {
      const code = await arenaMain([
        '--engines',
        'lead-coordinator',
        '--apps',
        'app1',
        '--local',
        '--target-urls',
        `app1=http://127.0.0.1:${port}`,
        '--out',
        join(outDir, 'race.json'),
      ])
      assert.equal(code, 0)
      assert.equal(
        await arenaMain(['--engines', 'lead-coordinator', '--apps', 'app1', '--local']),
        2,
      )
    } finally {
      server.close()
    }
  })
})
