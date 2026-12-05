/**
 * Review / Gate-6 / baseline stage split of `patch-workflow.ts`: the facade re-exports the moved stages
 * by identity and binds its ratchet-pinned helpers (focused context, sibling hints, caller-break
 * detector, baseline caller ranking, per-run trial lock) into the host port; the moved Gate-6
 * orchestration still serializes per run, fails closed, and restores the lab workspace.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import * as facade from '../src/server/remediation/patch-workflow.ts'
import type { PatchLabRetestContext } from '../src/server/remediation/patch-workflow.ts'
import * as gate6 from '../src/server/remediation/patch-workflow-gate6.ts'
import * as review from '../src/server/remediation/patch-workflow-review.ts'
import { patchWorkflowHost } from '../src/server/remediation/patch-workflow-types.ts'

const ORIGIN = 'http://127.0.0.1:4555'
const VULN_CODE =
  'export function downloadExport(ownerTenant: string, callerTenant: string) {\n  return { ok: true, ownerTenant }\n}\n'

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-pw-split-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeGrant(canRead = true): Grant {
  return {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: true,
    canRead: (o: string) => canRead && o === ORIGIN,
    audit: () => {},
  } as unknown as Grant
}

const stubBackend: WorkerBackend = {
  async run() {
    return {
      exitCode: 0,
      stdout: 'syntax-ok\n',
      stderr: '',
      outputs: {},
      durationMs: 1,
      timedOut: false,
    }
  },
  async openSession() {
    throw new Error('unused')
  },
} as unknown as WorkerBackend

const finding = {
  id: 'finding-split',
  origin: ORIGIN,
  title: 'Missing tenant check',
  cwe: 'CWE-639',
  category: 'broken-access-control',
  severity: 'high',
  status: 'confirmed',
  reason: 'Missing check.',
  remediation: 'Add check.',
  evidenceIds: [],
  scopeRevision: 1,
  codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
} as unknown as Finding & {
  codeLocations: Array<{ repo: string; file: string; startLine: number; endLine: number }>
}

const candidatePatch = {
  fixBefore: '  return { ok: true, ownerTenant }',
  fixAfter:
    '  if (ownerTenant !== callerTenant) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerTenant }',
  codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
  rationale: 'Add tenant check.',
}

function reviewerReturning(approved: boolean) {
  const enforcingLocation = 'src/export.ts:2'
  return async () =>
    JSON.stringify({
      approved,
      callerCompatibility: 'attacker_only',
      enforcingLocation,
      gates: {
        applicability: { passed: true, detail: 'Applies cleanly.' },
        security_closure: { passed: approved, detail: 'Enforces tenant check.', enforcingLocation },
        sibling_coverage: { passed: true, detail: 'Covered.' },
        caller_compatibility: { passed: true, detail: 'Preserved.' },
        repo_conventions: { passed: true, detail: 'Idiomatic.' },
      },
      reviewNotes: approved ? 'Approved.' : 'Rejected.',
    })
}

function makeRepos(t: { after: (fn: () => void) => void }) {
  const reposDir = makeTempDir(t, 'repos')
  const liveDir = makeTempDir(t, 'live')
  mkdirSync(join(reposDir, 'svc', 'src'), { recursive: true })
  mkdirSync(join(liveDir, 'src'), { recursive: true })
  writeFileSync(join(reposDir, 'svc', 'src/export.ts'), VULN_CODE)
  writeFileSync(join(liveDir, 'src/export.ts'), VULN_CODE)
  return { reposDir, liveDir }
}

function httpChainSpec(controlPath: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Cross-tenant export',
    steps: [
      {
        id: 'c1',
        role: 'control',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: controlPath, persona: 'alice' },
      },
      {
        id: 'p1',
        role: 'probe',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/v1/exports/9',
          persona: 'bob',
        },
      },
    ],
  } as unknown as DeclarativeReplaySpec
}

test('facade re-exports the moved review and Gate-6 stages by identity', () => {
  assert.strictEqual(facade.runPatchAuthor, review.runPatchAuthor)
  assert.strictEqual(facade.runPatchReviewer, review.runPatchReviewer)
  assert.strictEqual(facade.generateAndReviewPatch, gate6.generateAndReviewPatch)
  assert.strictEqual(facade.deriveGate6EnvelopeTrust, gate6.deriveGate6EnvelopeTrust)
})

test('loading the facade binds its pinned helpers into the host port', () => {
  const port = patchWorkflowHost()
  assert.strictEqual(port.extractFocusedFileContext, facade.extractFocusedFileContext)
  assert.strictEqual(port.detectUnconditionalCallerBreak, facade.detectUnconditionalCallerBreak)
  assert.strictEqual(port.synthesizeGate6BaselineCaller, facade.synthesizeGate6BaselineCaller)
  assert.equal(typeof port.collectSiblingHints, 'function')
  assert.equal(typeof port.withGate6RunLock, 'function')
})

test('host-port Gate-6 lock serializes trials per run and isolates distinct runs', async () => {
  const { withGate6RunLock } = patchWorkflowHost()
  const order: string[] = []
  let releaseFirst!: () => void
  const firstHeld = new Promise<void>(r => (releaseFirst = r))
  const first = withGate6RunLock('run-a', async () => {
    order.push('a1:start')
    await firstHeld
    order.push('a1:end')
  })
  const second = withGate6RunLock('run-a', async () => {
    order.push('a2')
  })
  const other = withGate6RunLock('run-b', async () => {
    order.push('b1')
  })
  await other
  assert.deepEqual(order, ['a1:start', 'b1'])
  releaseFirst()
  await Promise.all([first, second])
  assert.deepEqual(order, ['a1:start', 'b1', 'a1:end', 'a2'])
  await assert.rejects(
    withGate6RunLock('run-a', async () => {
      throw new Error('trial failed')
    }),
    /trial failed/,
  )
  assert.equal(await withGate6RunLock('run-a', async () => 'next'), 'next')
})

test('baseline synthesis composes recipe and spec control candidates from the split module', () => {
  const recipeSpec = {
    ...httpChainSpec('/api/v1/org/directory'),
    recipe: {
      recipeId: 'access_boundary',
      args: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/items/1',
        owner: { handle: 'alice' },
        headers: { Authorization: 'Bearer redact-me', 'x-tenant': 'acme' },
      },
    },
  } as unknown as DeclarativeReplaySpec
  assert.deepEqual(
    facade.synthesizeGate6BaselineCaller({ replaySpec: recipeSpec, grant: makeGrant() }),
    {
      caller: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/items/1',
        persona: 'alice',
        headers: { 'x-tenant': 'acme' },
      },
      expectStatus: [200, 201, 202, 204],
      source: 'recipe_control',
    },
  )

  const specOnly = facade.synthesizeGate6BaselineCaller({
    replaySpec: httpChainSpec('/api/v1/org/directory'),
    grant: makeGrant(),
  })
  assert.equal(specOnly?.source, 'spec_control')
  assert.equal(specOnly?.caller.pathAndQuery, '/api/v1/org/directory')

  assert.equal(
    facade.synthesizeGate6BaselineCaller({
      replaySpec: httpChainSpec('relative/path'),
      grant: makeGrant(),
    }),
    null,
  )
  assert.equal(
    facade.synthesizeGate6BaselineCaller({
      replaySpec: httpChainSpec('/api/v1/org/directory'),
      grant: makeGrant(false),
    }),
    null,
  )
})

test('moved Gate-6 orchestration skips the lab when static review is not approved', async t => {
  const { reposDir } = makeRepos(t)
  let rebuilds = 0
  const res = await facade.generateAndReviewPatch({
    runId: 'run-split-rejected',
    finding,
    repo: 'svc',
    reposDir,
    backend: stubBackend,
    candidatePatch,
    reviewerLlmCall: reviewerReturning(false),
    labRetest: {
      runId: 'run-split-rejected',
      labRunner: { rebuildWithPatch: async () => void (rebuilds += 1) } as unknown as LabRunner,
      replaySpec: httpChainSpec('/api/v1/org/directory'),
      grant: makeGrant(),
    } as unknown as PatchLabRetestContext,
  })
  assert.equal(res.status, 'rejected')
  assert.equal(rebuilds, 0)
  assert.equal(
    res.gates[5]?.detail,
    'Dynamic retest skipped because static review status was "rejected".',
  )
  assert.equal(res.dynamicRetestVerdict, 'skipped')
})

test('moved Gate-6 orchestration fails closed on a lab rebuild error and restores the workspace', async t => {
  const { reposDir, liveDir } = makeRepos(t)
  const lr = {
    runId: 'run-split-rebuild-error',
    sanitizedRepoDir: liveDir,
    labRunner: {
      rebuildWithPatch: async () => {
        throw new Error('lab rebuild unavailable')
      },
    } as unknown as LabRunner,
    replaySpec: httpChainSpec('/api/v1/org/directory'),
    grant: makeGrant(),
  } as unknown as PatchLabRetestContext
  const res = await facade.generateAndReviewPatch({
    runId: lr.runId,
    finding,
    repo: 'svc',
    reposDir,
    backend: stubBackend,
    candidatePatch,
    reviewerLlmCall: reviewerReturning(true),
    labRetest: lr,
  })
  assert.equal(res.status, 'withheld')
  assert.equal(res.dynamicRetestVerdict, 'skipped')
  assert.equal(res.dynamicRetestSummary, 'Dynamic fix retest failed: lab rebuild unavailable')
  assert.deepEqual(res.gates[5], {
    gate: 6,
    name: 'dynamic_retest',
    passed: false,
    detail: 'Dynamic fix retest failed: lab rebuild unavailable',
  })
  assert.ok(
    res.reviewNotes.endsWith(
      '\nDynamic retest (skipped): Dynamic fix retest failed: lab rebuild unavailable',
    ),
  )
  assert.equal(readFileSync(join(liveDir, 'src/export.ts'), 'utf8'), VULN_CODE)
  assert.equal(
    await patchWorkflowHost().withGate6RunLock(lr.runId, async () => 'released'),
    'released',
  )
})
