/**
 * Phase-B F1: separate benchmark *cell* concurrency from *in-run worker* concurrency.
 *
 * The harness used to pass `--concurrency` (parallel app/seed cells, default 1) into
 * `runs.worker_concurrency`, so an agentic cell ran 26 ready steps through a single worker slot.
 * These tests pin:
 *  - defaults (agentic 6, deterministic 1) and explicit `--worker-concurrency` overrides;
 *  - cell scheduling is unchanged by the worker flag;
 *  - cell meta records both values;
 *  - the det_lead funnel counts a verdict, not a queue event.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  DEFAULT_AGENTIC_WORKER_CONCURRENCY,
  DEFAULT_NO_LLM_WORKER_CONCURRENCY,
  MAX_RUN_WORKER_CONCURRENCY,
  defaultWorkerConcurrency,
  resolveWorkerConcurrency,
} from '../scripts/benchmark-env.ts'
import {
  cellKeys,
  concurrencyMeta,
  parseRealisticArgs,
  runWorkerConcurrency,
  shouldIsolateDataDir,
  summarizeLeadFunnel,
} from '../scripts/benchmark-realistic.ts'

// ---------------------------------------------------------------------------------------------
// Parsing and defaults
// ---------------------------------------------------------------------------------------------

test('concurrency: agentic default is 6 workers, deterministic default is 1', () => {
  assert.equal(DEFAULT_AGENTIC_WORKER_CONCURRENCY, 6)
  assert.equal(DEFAULT_NO_LLM_WORKER_CONCURRENCY, 1)
  assert.equal(defaultWorkerConcurrency(false), 6)
  assert.equal(defaultWorkerConcurrency(true), 1)

  const agentic = parseRealisticArgs([], {})
  assert.equal(agentic.concurrency, 1, 'cell concurrency keeps its historical default')
  assert.equal(agentic.workerConcurrency, 6)

  const deterministic = parseRealisticArgs(['--no-llm'], {})
  assert.equal(deterministic.concurrency, 1)
  assert.equal(deterministic.workerConcurrency, 1)
})

test('concurrency: cell --concurrency never sets the in-run worker count', () => {
  const parallel = parseRealisticArgs(['--concurrency', '3'], {})
  assert.equal(parallel.concurrency, 3)
  assert.equal(parallel.workerConcurrency, 6, 'three cells x one worker each is the old bug')

  const parallelFloor = parseRealisticArgs(['--concurrency', '4', '--no-llm'], {})
  assert.equal(parallelFloor.concurrency, 4)
  assert.equal(parallelFloor.workerConcurrency, 1)
})

test('concurrency: explicit --worker-concurrency overrides both modes', () => {
  const agentic = parseRealisticArgs(['--worker-concurrency', '4'], {})
  assert.equal(agentic.workerConcurrency, 4)
  assert.equal(agentic.concurrency, 1)

  const deterministic = parseRealisticArgs(['--no-llm', '--worker-concurrency', '3'], {})
  assert.equal(deterministic.workerConcurrency, 3)

  const single = parseRealisticArgs(['--worker-concurrency', '1'], {})
  assert.equal(single.workerConcurrency, 1, 'an explicit 1 is preserved for control runs')
})

test('concurrency: --worker-concurrency is bounded by the engine ceiling', () => {
  assert.throws(() => parseRealisticArgs(['--worker-concurrency', '0'], {}), /--worker-concurrency/)
  assert.throws(() => parseRealisticArgs(['--worker-concurrency', '-2'], {}), /--worker-concurrency/)
  assert.throws(() => parseRealisticArgs(['--worker-concurrency', '1.5'], {}), /--worker-concurrency/)
  assert.throws(
    () => parseRealisticArgs(['--worker-concurrency', String(MAX_RUN_WORKER_CONCURRENCY + 1)], {}),
    new RegExp(`between 1 and ${MAX_RUN_WORKER_CONCURRENCY}`),
  )
  assert.equal(
    parseRealisticArgs(['--worker-concurrency', String(MAX_RUN_WORKER_CONCURRENCY)], {}).workerConcurrency,
    MAX_RUN_WORKER_CONCURRENCY,
  )
})

test('concurrency: resolveWorkerConcurrency clamps without ever returning 0', () => {
  assert.equal(resolveWorkerConcurrency(undefined), 6)
  assert.equal(resolveWorkerConcurrency(undefined, { noLlm: true }), 1)
  assert.equal(resolveWorkerConcurrency(0), 1)
  assert.equal(resolveWorkerConcurrency(99), MAX_RUN_WORKER_CONCURRENCY)
  assert.equal(resolveWorkerConcurrency(4.9), 4)
  assert.equal(runWorkerConcurrency({ workerConcurrency: 5, noLlm: false }), 5)
})

// ---------------------------------------------------------------------------------------------
// Cell scheduling is untouched
// ---------------------------------------------------------------------------------------------

test('concurrency: worker slots do not change cell keys, cell parallelism or isolation', () => {
  const base = parseRealisticArgs(['--app', 'all', '--seeds', '1,2'], {})
  const workers = parseRealisticArgs(['--app', 'all', '--seeds', '1,2', '--worker-concurrency', '8'], {})
  assert.deepEqual(cellKeys(base), cellKeys(workers))
  assert.equal(cellKeys(workers).length, 6)
  assert.equal(base.concurrency, workers.concurrency)
  assert.equal(workers.concurrency, 1)

  // Data-dir isolation follows cell concurrency, not worker concurrency.
  assert.equal(shouldIsolateDataDir({ ...base, dataDir: '/tmp/data', concurrency: 1 }), false)
  assert.equal(shouldIsolateDataDir({ ...base, dataDir: '/tmp/data', concurrency: 2 }), true)
  assert.equal(shouldIsolateDataDir({ ...workers, dataDir: '/tmp/data', concurrency: 1 }), false)
})

test('concurrency: cell meta records both values independently', () => {
  const args = parseRealisticArgs(['--concurrency', '2', '--worker-concurrency', '6'], {})
  const meta = concurrencyMeta(args)
  assert.deepEqual(meta, { cellConcurrency: 2, workerConcurrency: 6 })

  const floor = concurrencyMeta(parseRealisticArgs(['--concurrency', '4', '--no-llm'], {}))
  assert.deepEqual(floor, { cellConcurrency: 4, workerConcurrency: 1 })
})

// ---------------------------------------------------------------------------------------------
// Corrected det_lead funnel
// ---------------------------------------------------------------------------------------------

test('lead funnel: investigated counts verdicts, not queue events', () => {
  const funnel = summarizeLeadFunnel({
    events: [
      { kind: 'deterministic_engine.lead', detail: { probeClass: 'authz_matrix' } },
      { kind: 'deterministic_engine.lead', detail: { probeClass: 'authz_matrix' } },
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-a', stepId: 'step-a' } },
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-b', stepId: 'step-b' } },
    ],
    assignments: [
      { stepId: 'step-a', status: 'complete' },
      // Killed assignment: dispatched but no verdict, so it must not count as investigated.
      { stepId: 'step-b', status: 'canceled' },
    ],
  })
  assert.deepEqual(funnel, {
    emitted: 2,
    queued: 2,
    dispatched: 2,
    investigated: 1,
    source: 'events',
  })
})

test('lead funnel: queued-but-never-dispatched leads report zero investigation', () => {
  const funnel = summarizeLeadFunnel({
    events: [
      { kind: 'deterministic_engine.lead', detail: {} },
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-only', stepId: 'step-ready' } },
    ],
    assignments: [],
  })
  assert.equal(funnel.emitted, 1)
  assert.equal(funnel.queued, 1)
  assert.equal(funnel.dispatched, 0)
  assert.equal(funnel.investigated, 0, 'a queued lead is not evidence of work')
})

test('lead funnel: repeated queue events for one fact are counted once', () => {
  const funnel = summarizeLeadFunnel({
    events: [
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-a', stepId: 'step-a' } },
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-a', stepId: 'step-a' } },
    ],
    assignments: [{ stepId: 'step-a', status: 'complete' }],
  })
  assert.equal(funnel.queued, 1)
  assert.equal(funnel.investigated, 1)
})

test('lead funnel: a re-queued multi-trial upgrade step still counts its verdict', () => {
  const funnel = summarizeLeadFunnel({
    events: [
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-invoice', stepId: 'step-original' } },
    ],
    assignments: [
      { stepId: 'step-original', status: 'canceled' },
      { stepId: 'step-trial2', status: 'complete' },
    ],
    steps: [
      { id: 'step-original', title: 'det_lead upgrade · authz_matrix DELETE /api/invoices', dependsOnFactIds: ['fact-invoice'] },
      { id: 'step-trial2', title: 'det_lead upgrade · authz_matrix DELETE /api/invoices [trial 2]', dependsOnFactIds: ['fact-invoice'] },
    ],
  })
  assert.equal(funnel.queued, 1)
  assert.equal(funnel.dispatched, 1)
  assert.equal(funnel.investigated, 1, 'the completed trial is the verdict for the same lead fact')
})

test('lead funnel: broad planner steps bound to a lead fact do not fake a verdict', () => {
  const funnel = summarizeLeadFunnel({
    events: [
      { kind: 'deterministic_lane.lead_consumed', detail: { factId: 'fact-invoice', stepId: 'step-original' } },
    ],
    assignments: [{ stepId: 'step-broad', status: 'complete' }],
    steps: [
      { id: 'step-original', title: 'det_lead upgrade · authz_matrix DELETE /api/invoices', dependsOnFactIds: ['fact-invoice'] },
      { id: 'step-broad', title: 'Cross-persona BOLA matrix', dependsOnFactIds: ['fact-invoice'] },
    ],
  })
  assert.equal(funnel.investigated, 0)
})
