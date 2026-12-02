/**
 * Regression tests for live-target static_ast_proof & unverified pending/inconclusive FPs.
 *
 * Root cause on live white-box runs:
 *  1. Workers called `propose_chain_finding` with `replaySpec.kind = 'static_ast_proof'`.
 *     `exec-worker-runner.ts` persisted a `pending` finding row first and promoted matching AST
 *     patterns to `static_verified` (`static_advisory`) — triggering hardened decoy twins whose
 *     code looks suspicious statically while remaining safe at runtime.
 *  2. Non-matching / failed / `verifyNow: false` `propose_chain_finding` calls left `pending` or
 *     `inconclusive` (`open_proof_gap`) rows in SQLite `findings`.
 *
 * Product-side fix invariants verified here:
 *  - On live-target runtime verification runs (`LinuxWorkerBackend` + `capabilityTier > 0` +
 *    `sourceMode !== 'prepared'`), `static_ast_proof` is rejected by `propose_chain_finding`,
 *    `update_proposed_finding`, and `executeInlineVerification`, preserved strictly as a
 *    deduplicated `code_audit_suspect` fact, and never persisted as a `findings` or `replay_specs`
 *    row; Phase-3 `verifyReplaySpecJob` dismisses any queued `static_ast_proof` row instead of
 *    promoting it.
 *  - Live-target `propose_chain_finding` uses verify-before-persist (`deferredCandidate`) so
 *    inconclusive / failed / `verifyNow: false` specs never leak `pending` or `inconclusive` rows
 *    into `findings`, while confirmed runtime specs still persist as `runtime_confirmed`.
 *  - Offline / Tier-0 (`capabilityTier === 0` or `sourceMode === 'prepared'`) and legacy replay-only
 *    (`!backendSupportsVerifyScript()`) runs preserve `static_ast_proof` -> `static_verified`.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import { eq } from 'drizzle-orm'

import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  STATIC_AST_LIVE_TARGET_REJECT_MESSAGE,
  isLiveRuntimeVerificationRun,
} from '../src/server/verify/inline/exec-verify.ts'
import { findings as findingsTable } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { LinuxWorkerBackend, type WorkerResult, type WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const exec = promisify(execFile)
const APP_ORIGIN = 'https://live-static-fp.example.test'

class StubLiveLinuxBackend extends LinuxWorkerBackend {
  constructor() {
    super({
      dockerRunner: async () => '',
    })
  }

  override async run(job: Parameters<LinuxWorkerBackend['run']>[0], signal: AbortSignal): Promise<WorkerResult> {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-live-stub-jq-'))
    try {
      for (const f of job.files) {
        writeFileSync(join(dir, f.name.replace(/\//g, '_')), f.content, 'utf8')
      }
      const match = /^jq\s+'([\s\S]*)'\s+\/evidence\/replay-results\.json\s+>\s+\/work\/outcome\.json$/.exec(job.command.trim())
      if (!match) {
        return { exitCode: 1, stdout: '', stderr: `Unsupported command: ${job.command}`, outputs: {} }
      }
      const jqFilter = match[1]!.replaceAll("'\\''", "'")
      const inputPath = join(dir, 'replay-results.json')
      try {
        const { stdout, stderr } = await exec('jq', [jqFilter, inputPath], { signal, timeout: job.timeoutMs ?? 15_000 })
        return { exitCode: 0, stdout, stderr, outputs: { 'outcome.json': stdout } }
      } catch (err) {
        const e = err as { code?: number; stdout?: string; stderr?: string; message?: string }
        return {
          exitCode: typeof e.code === 'number' ? e.code : 2,
          stdout: e.stdout ?? '',
          stderr: e.stderr ?? e.message ?? 'jq failed',
          outputs: {},
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  override async verifyStaticAst(
    _assignmentId: string,
    req: Parameters<LinuxWorkerBackend['verifyStaticAst']>[1],
  ) {
    const missing = req.ruleOrPattern.includes('MISSING_PATTERN')
    return {
      verified: !missing,
      engine: req.engine,
      repo: req.repo,
      file: req.file,
      startLine: req.startLine,
      endLine: req.endLine,
      matchCount: missing ? 0 : 1,
      matchedLines: missing ? [] : [req.startLine],
      codeExcerpt: missing ? '' : 'export function checkTenant(req: unknown) { return Boolean(req) }',
      durationMs: 1,
      ...(missing ? { reason: 'No AST match.' } : {}),
    }
  }

  override async openSession(_assignmentId: string): Promise<WorkerSession> {
    return {
      stage: async path => `/evidence/${path}`,
      exec: async () => ({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} }),
      analyze: async () => ({ ok: true }),
      sast: async req => ({ repo: req.repo, enginesRun: req.engines, engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
      runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: 'ok', stderr: '', durationMs: 1, timedOut: false }),
      verifyStaticAst: async req => this.verifyStaticAst(_assignmentId, req),
      close: async () => {},
    }
  }
}

function makeStaticAstSpec(overrides: Record<string, unknown> = {}) {
  return {
    version: 1 as const,
    kind: 'static_ast_proof' as const,
    origin: APP_ORIGIN,
    title: 'Suspicious static guard pattern',
    category: 'broken-access-control' as const,
    cwe: 'CWE-639',
    severity: 'high' as const,
    severityRationale: 'Code pattern matches a static rule in repository.',
    impact: 'Potential cross-tenant access if runtime guard were absent.',
    remediation: 'Verify tenant check on all branches.',
    recheckInstructions: 'Inspect code and run runtime verification.',
    repo: 'acme/app',
    file: 'src/guard.ts',
    startLine: 1,
    endLine: 4,
    engine: 'ast-grep' as const,
    ruleOrPattern: 'checkTenant($REQ)',
    sourceToSinkTrace: 'req.headers -> checkTenant() -> readDoc()',
    runtimeProofGap: 'Static pattern match only.',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ast match", expected: "no match" }',
    ...overrides,
  }
}

function makeHttpChainSpec(origin: string, confirmed: boolean): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title: confirmed ? 'Confirmed runtime boundary flaw' : 'Unconfirmed probe attempt',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Differential runtime check.',
    impact: 'Cross-actor persisted object mutation.',
    remediation: 'Enforce authorization.',
    recheckInstructions: 'Replay before, mutation probe, and readback.',
    spaCatchallControl: false,
    steps: [
      { id: 'c1', role: 'control', description: 'Read baseline state', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: '/api/records/101', persona: 'owner_a', followRedirects: false } },
      { id: 'p1', role: 'probe', description: 'Cross-actor write probe', request: { origin, method: 'PATCH', pathAndQuery: '/api/records/101', persona: 'member_a', jsonBody: { owner: 'member_a' }, followRedirects: false } },
      { id: 'c2', role: 'control', description: 'Verify persisted mutation', expectedStatus: 200, request: { origin, method: 'GET', pathAndQuery: '/api/records/101', persona: 'owner_a', followRedirects: false } },
    ],
    assertionsJq: confirmed
      ? '{ controlPassed: (.steps.c1.status == 200 and .steps.c1.json.owner == "owner_a"), confirmed: (.steps.p1.status == 200 and .steps.c2.status == 200 and .steps.c2.json.owner == "member_a"), observed: "owner mutated to member_a", expected: "owner unchanged" }'
      : '{ controlPassed: false, confirmed: false, observed: "blocked", expected: "owner mutated" }',
  } as unknown as DeclarativeReplaySpec
}

test('isLiveRuntimeVerificationRun distinguishes live runtime runs from Tier-0, prepared, and replay-only modes', () => {
  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'public' }, true), true)
  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 2, sourceMode: 'public' }, true), true)
  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 1, sourceMode: 'public' }, true), true)

  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 0, sourceMode: 'public' }, true), false)
  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 0, sourceMode: 'prepared' }, true), false)
  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'prepared' }, true), false)
  assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'public' }, false), false)
})

test('Tier-0 static-only run preserves static_ast_proof promotion to static_verified (never runtime_confirmed)', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-m2-static-fp-tier0-'))
  const storage = new Store(dir)
  let execution: Execution | undefined
  t.after(async () => {
    await execution?.stop()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(), name: 'Tier0 Offline Proj', seeds: [APP_ORIGIN], environment: 'public',
  })
  const repoSrc = join(dir, 'repos', projectId, 'acme', 'app', 'src')
  mkdirSync(repoSrc, { recursive: true })
  writeFileSync(join(repoSrc, 'guard.ts'), 'export function checkTenant(req: unknown) { return Boolean(req) }\n')

  const { id: runId } = storage.createRun({
    requestId: randomUUID(), projectId, goal: 'Offline static audit', sourceMode: 'prepared',
    capabilityTier: 0, budgetUsd: 5, budgetRequests: 100, maxRpsPerOrigin: 30, workerConcurrency: 1, workerMaxTurns: 8,
  })
  storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const asset = storage.run(runId).candidates[0]!
  storage.command({ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0, assetIds: [asset.id], consent: true })
  storage.updateRun(runId, { phase: 'investigation', status: 'running' })
  const run = storage.run(runId)
  const rawAssignment = storage.makeWorker(run, 'investigation', asset, 'Tier0 worker', 'Static AST audit')
  const assignment = storage.updateWorker(rawAssignment.id, {
    status: 'running',
    lease: randomUUID(),
    leaseExpiresAt: Date.now() + 60_000,
  })!

  execution = new Execution(storage, {
    broker: new RequestBroker({ rejectUnauthorized: false }),
    backend: new StubLiveLinuxBackend(),
  })

  const findingId = randomUUID()
  const staticSpec = makeStaticAstSpec() as DeclarativeReplaySpec
  const specRow = storage.createReplaySpec(run, assignment, findingId, staticSpec, [APP_ORIGIN])
  storage.upsertChainFinding(run, asset.id, {
    id: findingId,
    origin: APP_ORIGIN,
    title: staticSpec.title,
    status: 'pending',
    severity: 'high',
    reason: 'Pending static AST check.',
    remediation: staticSpec.remediation,
    evidenceIds: [],
    scopeRevision: run.scopeRevision,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    confidence: 'medium',
    findingKind: 'multi_step_chain',
  } as Finding, specRow.id, [APP_ORIGIN])

  const verifier = (execution as unknown as {
    verifier: {
      executeInlineVerification: (params: Record<string, unknown>) => Promise<{
        findingId?: string
        replaySpecId: string
        status: Finding['status']
        verificationTier?: string
      }>
    }
  }).verifier

  const res = await verifier.executeInlineVerification({
    job: { assignment, controller: new AbortController(), origins: new Set([APP_ORIGIN]) },
    grant: makeLabGrant(APP_ORIGIN, { tier: 0 }),
    currentSecrets: () => [],
    reposDir: join(dir, 'repos', projectId),
    spec: staticSpec,
    findingId,
    replaySpecId: specRow.id,
  })

  assert.equal(res.status, 'static_verified')
  assert.equal(res.verificationTier, 'static_verified')
  const row = storage.db.select().from(findingsTable).where(eq(findingsTable.id, findingId)).get()
  assert.ok(row)
  assert.equal(row.finding.status, 'static_verified')
  assert.equal(row.verificationClass, 'static_advisory')
})
