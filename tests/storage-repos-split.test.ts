/**
 * Storage repo class-chain split: `RunsRepository` (`storage/repos/runs.ts`) and `FindingsRepository`
 * (`storage/repos/findings.ts`) are the most-derived classes of single-inheritance chains whose layers
 * live in per-aggregate modules. These checks pin the chain shape (one definition per method, every
 * abstract hook implemented by the facade) and prove that a real store dispatches through every layer.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as findingsFacade from '../src/server/storage/repos/findings.ts'
import { FindingsInventoryRepository } from '../src/server/storage/repos/findings-inventory.ts'
import { FindingsMutationsRepository } from '../src/server/storage/repos/findings-mutations.ts'
import { FindingsQueriesRepository } from '../src/server/storage/repos/findings-queries.ts'
import { FindingsRemediationRepository } from '../src/server/storage/repos/findings-remediation.ts'
import { FindingsRetentionRepository } from '../src/server/storage/repos/findings-retention.ts'
import { FindingsUpsertRepository } from '../src/server/storage/repos/findings-upsert.ts'
import { RunsApprovalPolicyRepository } from '../src/server/storage/repos/runs-approval-policy.ts'
import { RunsArtifactsRepository } from '../src/server/storage/repos/runs-artifacts.ts'
import { RunsEventsRepository } from '../src/server/storage/repos/runs-events.ts'
import { RunsExchangesRepository } from '../src/server/storage/repos/runs-exchanges.ts'
import { RunsLifecycleRepository } from '../src/server/storage/repos/runs-lifecycle.ts'
import { RunsScopeRepository } from '../src/server/storage/repos/runs-scope.ts'
import { RunsStateRepository } from '../src/server/storage/repos/runs-state.ts'
import { RunsStepsAuditRepository } from '../src/server/storage/repos/runs-steps-audit.ts'
import { RunsSurfaceRepository } from '../src/server/storage/repos/runs-surface.ts'
import * as runsFacade from '../src/server/storage/repos/runs.ts'
import { Store } from '../src/server/store.ts'

type Ctor = abstract new (...args: never[]) => unknown

/** Base-first constructor chain of `leaf`, stopping before `Object`. */
function chainOf(leaf: Ctor): Ctor[] {
  const out: Ctor[] = []
  for (let c: Ctor | null = leaf; c && c !== Object; c = Object.getPrototypeOf(c) as Ctor | null) {
    if (c === Function.prototype) break
    out.unshift(c)
  }
  return out
}

function ownMethods(c: Ctor): string[] {
  return Object.getOwnPropertyNames(c.prototype).filter(name => name !== 'constructor')
}

const RUNS_CHAIN = [
  RunsLifecycleRepository,
  RunsStateRepository,
  RunsEventsRepository,
  RunsStepsAuditRepository,
  RunsExchangesRepository,
  RunsSurfaceRepository,
  RunsApprovalPolicyRepository,
  RunsArtifactsRepository,
  RunsScopeRepository,
  runsFacade.RunsRepository,
]
const FINDINGS_CHAIN = [
  FindingsQueriesRepository,
  FindingsRetentionRepository,
  FindingsMutationsRepository,
  FindingsUpsertRepository,
  FindingsRemediationRepository,
  FindingsInventoryRepository,
  findingsFacade.FindingsRepository,
]

for (const [label, chain] of [
  ['RunsRepository', RUNS_CHAIN],
  ['FindingsRepository', FINDINGS_CHAIN],
] as const) {
  test(`${label} is a linear base-first class chain with one definition per method`, () => {
    assert.deepEqual(chainOf(chain[chain.length - 1]!), [...chain])
    const owner = new Map<string, string>()
    for (const layer of chain) {
      assert.ok(ownMethods(layer).length > 0, `${layer.name} contributes methods`)
      for (const name of ownMethods(layer)) {
        // Facade implementations of abstract hooks are the only legal cross-layer names; abstract
        // declarations are erased, so a duplicate here is a real shadowing override.
        assert.equal(
          owner.get(name),
          undefined,
          `${name} defined in both ${owner.get(name)} and ${layer.name}`,
        )
        owner.set(name, layer.name)
      }
    }
  })
}

test('abstract hooks of lower layers are implemented on the facade prototypes', () => {
  const runsHooks = ['run', 'syncProjectedPatterns', 'writeReport']
  for (const name of runsHooks) {
    assert.ok(
      Object.hasOwn(runsFacade.RunsRepository.prototype, name),
      `RunsRepository implements ${name}`,
    )
  }
  assert.ok(
    Object.hasOwn(findingsFacade.FindingsRepository.prototype, 'preserveMergedSecondaryReceipts'),
  )
  assert.equal(typeof findingsFacade.FindingsRepository.inspectCoverageExchangeEvidence, 'function')
})

test('facade modules keep their public runtime exports', () => {
  for (const name of ['RunsRepository', 'runsRepo'])
    assert.equal(typeof (runsFacade as Record<string, unknown>)[name], 'function', name)
  for (const name of [
    'FindingsRepository',
    'findingsRepo',
    'floorEnvelopeTrustForFinding',
    'isConfirmedFloorFinding',
    'listProtectedExchangeIdsForRun',
    'classifyCompositeChainOverlap',
    'sortChainDuplicateRows',
  ])
    assert.equal(typeof (findingsFacade as Record<string, unknown>)[name], 'function', name)
  assert.deepEqual(
    [...findingsFacade.patchProposalReviewStatuses],
    ['approved', 'rejected', 'pending'],
  )
  assert.ok(findingsFacade.operatorTriageStatuses.length > 0)
})

test('a real store dispatches through every runs and findings layer', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-repos-split-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const origin = 'https://split.example'
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'repos split',
    seeds: [origin],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Exercise every repository layer.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 100,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const runs = store.runsRepo
  const findings = store.findingsRepo
  assert.ok(
    runs instanceof RunsLifecycleRepository && findings instanceof FindingsQueriesRepository,
  )

  // runs.ts facade + lifecycle/state/events/steps-audit/exchanges/surface/approval-policy/artifacts
  // layers (runs-scope.ts only holds protected `command` helpers, pinned by the chain test above).
  const run = runs.run(runId)
  assert.equal(run.id, runId)
  assert.deepEqual(run.approvedEndpointPatterns, [])
  assert.ok(Array.isArray(runs.scopePolicy(run).targetOrigins))
  assert.ok(
    runs.listBoardMembers(runId).length > 0,
    'createRun seeds board members through the events layer',
  )
  assert.deepEqual(runs.listApprovalLeases(runId), [])
  assert.equal(runs.isOriginDeclined(runId, 'https://never.example'), false)
  assert.equal(runs.latestThreatModel(runId), null)
  assert.deepEqual(runs.listChainSteps(runId), [])
  assert.deepEqual(runs.setRouteDenylist(run, []).routeDenylist ?? [], [])
  assert.equal(runs.approveAllPending(run), 0)
  assert.equal(runs.runDetail(runId).run.id, runId)

  // findings.ts facade + queries/retention/mutations/upsert/remediation/inventory layers.
  assert.equal(findings.listProtectedExchangeIdsForRun(runId).size, 0)
  assert.deepEqual(findings.listFacts(runId), [])
  assert.deepEqual(findings.listGraphEdges(runId), [])
  assert.deepEqual(findings.listReplaySpecs(runId), [])
  assert.deepEqual(findings.listPatchProposals(runId), [])
  assert.equal(findings.confirmedFindingCount(runId), 0)
  assert.deepEqual(findings.listEndpointParams(runId), [])
  assert.deepEqual(findings.listResourceSamples(runId), [])
})
