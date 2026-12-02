/**
 * Move 3 class-level guardrails:
 *  1. Cross-round secret-free `workflowNotebook` in `HopCheckpointBrief` (`<= 2 KB` cap,
 *     secret scrubbing, `triedRecipes -> discoveredRoutes -> openHypotheses` trimming before
 *     dropping `verifiedHops` / `capabilityHandles`), `buildAssignmentBriefPacket` (`<= 4 KB`).
 *  2. Low-privilege-first persona ordering (`SF-C3`) across `sortPersonasLowPrivFirst`,
 *     `assignmentBriefForStep`, `personasPub`, and prompt directives.
 *  3. Anti-premature-`ruled_out` / `no_issue_found` guardrail (`SF-C2`, `SF-C4`) backed by
 *     `FindingsRepository.inspectCoverageExchangeEvidence` (`personaHandle` + `status`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  scenarioInstructions,
  workerInvestigationPrompt,
} from '../src/server/runtime/agent/agent-prompts.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  buildAssignmentBriefPacket,
  classifyPersonaPrivilege,
  fitHopCheckpointForBrief,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES,
  finalizeHopCheckpointBrief,
  type HopCheckpointBrief,
} from '../src/server/capability-ledger.ts'
import {
  sortPersonasLowPrivFirst,
  type ExecReconPlanner,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { Execution } from '../src/server/execution.ts'
import { FindingsRepository } from '../src/server/storage/repos/findings.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://move3-guard.example.invalid'
const OTHER_ORIGIN = 'https://move3-other.example.invalid'

function stubBackend(): WorkerBackend {
  return {
    async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
    async verifyStaticAst(_aid, req) {
      return {
        verified: false, engine: req.engine, repo: req.repo, file: req.file,
        startLine: req.startLine, endLine: req.endLine, matchedLines: [],
        codeExcerpt: '', matchCount: 0, durationMs: 1,
      }
    },
    async openSession(): Promise<WorkerSession> {
      return {
        stage: async name => `/evidence/${name}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async req => ({
          verified: false, engine: req.engine, repo: req.repo, file: req.file,
          startLine: req.startLine, endLine: req.endLine, matchedLines: [],
          codeExcerpt: '', matchCount: 0, durationMs: 1,
        }),
        close: async () => undefined,
      }
    },
  }
}

function internals(engine: Execution) {
  return engine as unknown as {
    reconPlanner: ExecReconPlanner
  }
}

function seedExchange(
  storage: ReturnType<typeof makeStore>['storage'],
  input: {
    runId: string
    assignmentId: string
    origin: string
    method?: string
    pathAndQuery?: string
    status?: number
    personaHandle?: string | null
  },
) {
  return storage.recordExchange({
    runId: input.runId,
    assignmentId: input.assignmentId,
    scopeRevision: 1,
    origin: input.origin,
    finalOrigin: input.origin,
    redirectOrigins: [input.origin],
    method: input.method ?? 'GET',
    pathAndQuery: input.pathAndQuery ?? '/api/workflows/1',
    personaHandle: input.personaHandle ?? null,
    status: input.status ?? 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: {},
    body: '{"ok":true}',
    durationMs: 8,
  })
}

// ============================================================================
// 1. Workflow Notebook scrubbing, 2 KB cap, trimming order & 4 KB brief fit
// ============================================================================

test('Move3.1: finalizeHopCheckpointBrief scrubs secrets, keeps cap:hop_* handles, and trims notebook before verifiedHops/capabilityHandles', () => {
  const rawJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.sig1234567890'
  const rawBrief: HopCheckpointBrief = {
    schema: 'v8.hop_checkpoint.v1',
    branchKey: 'cont:wf-1:d1',
    depth: 1,
    targetHop: 3,
    mode: 'pivot',
    evi: 0.9,
    verifiedHops: [
      {
        hop: 1,
        receiptId: 'hop:1',
        capId: 'cap:hop_1:tok',
        kind: 'scoped_token',
        surface: 'http',
        service: ORIGIN,
        tenant: 'tenant-b',
        actor: 'member_b',
        at: 'POST /api/drafts',
      },
    ],
    capabilityHandles: ['cap:hop_1:tok'],
    nextGoal: {
      targetSurfaceKey: `${ORIGIN}|http|/api/approvals`,
      surface: 'http',
      service: ORIGIN,
      endpoint: '/api/approvals',
      method: 'POST',
      hypothesisClass: 'workflow',
      goal: 'Advance approval transition with sealed handle',
    },
    workflowNotebook: {
      discoveredRoutes: [
        'POST /api/drafts',
        'GET /api/approvals',
        'POST /api/approvals/submit',
        'POST /api/approvals/finalize',
        'GET /api/audit-trail',
        'GET /api/export/status',
      ],
      verifiedHypotheses: [
        `Sealed cap:hop_1:tok from draft creation (ignored Authorization: Bearer ${rawJwt})`,
        'sessionid=supersecretcookievalue12345 must be redacted while keeping workflow state',
      ],
      triedRecipes: [
        'POST /api/drafts [member_b] -> 201',
        'POST /api/approvals/submit [member_b] -> 200',
        'POST /api/approvals/finalize [member_b] -> 403',
        'GET /api/audit-trail [member_b] -> 200',
        'GET /api/export/status [member_b] -> 202',
        'POST /api/approvals/reopen [member_b] -> 400',
      ],
      openHypotheses: [
        'Check whether approval skip works when reviewer token is replayed on finalize endpoint',
        'Test cross-tenant export status transition after draft state moves to pending_review',
        'Verify whether batch submit endpoint bypasses creator-approver separation invariant',
      ],
    },
    doNotRediscover: true,
  }

  // (a) Standard 2 KB cap preserves notebook, strips secrets, keeps opaque handle.
  const full = finalizeHopCheckpointBrief(rawBrief, DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES)
  assert.ok(full.checkpointBytes <= DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES)
  assert.ok(!full.checkpointJson.includes(rawJwt), 'raw JWT must never survive in workflowNotebook')
  assert.ok(!full.checkpointJson.includes('supersecretcookievalue12345'), 'raw cookie value must be scrubbed')
  assert.ok(full.checkpointJson.includes('cap:hop_1:tok'), 'opaque cap:hop_* handle must be preserved')
  assert.ok((full.brief.workflowNotebook?.discoveredRoutes?.length ?? 0) >= 5)

  // (b) Tight cap trims triedRecipes -> discoveredRoutes -> openHypotheses BEFORE dropping verifiedHops or capabilityHandles.
  const tightCap = 980
  const tight = finalizeHopCheckpointBrief(rawBrief, tightCap)
  assert.ok(tight.checkpointBytes <= tightCap, `expected <= ${tightCap} bytes, got ${tight.checkpointBytes}`)
  assert.equal(tight.brief.verifiedHops.length, 1, 'verifiedHops must remain intact while notebook trims first')
  assert.deepEqual(tight.brief.capabilityHandles, ['cap:hop_1:tok'], 'capabilityHandles must remain intact while notebook trims first')
  assert.ok(
    (tight.brief.workflowNotebook?.triedRecipes?.length ?? 0) < rawBrief.workflowNotebook!.triedRecipes!.length,
    'triedRecipes must trim first under tight budget',
  )

  // (c) Assignment brief surfaces workflowNotebook cleanly inside 4 KB cap.
  const fitted = fitHopCheckpointForBrief(full.brief, DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES)
  assert.ok(fitted.checkpoint.workflowNotebook?.discoveredRoutes?.includes('POST /api/drafts'))
  const packet = buildAssignmentBriefPacket({
    missionKind: 'workflow_skip',
    origin: ORIGIN,
    routes: [{ method: 'POST', path: '/api/approvals/finalize', params: ['draftId'] }],
    personas: [{ handle: 'member_b', role: 'member' }],
    hopCheckpoint: full.brief,
  })
  assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE)
  const parsed = JSON.parse(packet.text) as { hopCheckpoint?: { workflowNotebook?: { discoveredRoutes?: string[]; triedRecipes?: string[] } } }
  assert.ok(parsed.hopCheckpoint?.workflowNotebook?.discoveredRoutes?.includes('POST /api/drafts'))
  assert.ok(parsed.hopCheckpoint?.workflowNotebook?.triedRecipes?.includes('POST /api/drafts [member_b] -> 201'))
})

// ============================================================================
// 3. Low-Priv-First Exploration Guardrail (SF-C3)
// ============================================================================

test('Move3.3: low-privilege-first persona ordering beats alphabetical admin-first everywhere (SF-C3)', async t => {
  const inputPersonas = [
    { handle: 'admin_a', roleLabel: 'admin (org-a)', originAllowlist: [ORIGIN] },
    { handle: 'owner_root', roleLabel: 'owner (org-a)', originAllowlist: [ORIGIN] },
    { handle: 'editor_1', roleLabel: 'editor (org-a)', originAllowlist: [ORIGIN] },
    { handle: 'manager_1', roleLabel: 'manager (org-b)', originAllowlist: [ORIGIN] },
    { handle: 'member_b', roleLabel: 'member (org-b)', originAllowlist: [ORIGIN] },
    { handle: 'tenant_admin', roleLabel: 'tenant_admin (org-b)', originAllowlist: [ORIGIN] },
    { handle: 'guest_0', roleLabel: 'guest (public)', originAllowlist: [ORIGIN] },
    { handle: 'viewer_1', roleLabel: 'read_only viewer (org-c)', originAllowlist: [ORIGIN] },
  ]
  assert.equal(classifyPersonaPrivilege('viewer_1', 'readonly').rank, 0)
  // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
  assert.equal(classifyPersonaPrivilege('member_b', 'member').rank, 1)
  assert.equal(classifyPersonaPrivilege('manager_1', 'manager').rank, 1)
  assert.equal(classifyPersonaPrivilege('revoked_or_demoted', 'revoked member').rank, 3)
  assert.equal(classifyPersonaPrivilege('tenant_admin', 'tenant_admin').rank, 5)

  const sorted = sortPersonasLowPrivFirst(inputPersonas)
  assert.deepEqual(
    sorted.map(p => p.handle),
    ['guest_0', 'viewer_1', 'editor_1', 'manager_1', 'member_b', 'admin_a', 'owner_root', 'tenant_admin'],
  )

  // Verify assignmentBriefForStep picks lowest-privilege persona (NOT admin_a) as proofObligation.controlPersona.
  const { storage } = makeStore(t, 'kovo-move3-lowpriv-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  storage.updateRun(runId, { status: 'running', phase: 'investigation' })
  const engine = new Execution(storage, { backend: stubBackend() })
  t.after(() => engine.stop())
  const { reconPlanner } = internals(engine)

  const worker = storage.makeWorker(run, 'investigation', asset, 'Seed', 'Seed', { sourceOrigins: [ORIGIN] })
  // Persisted typed `chain_hop` fact (shape produced by workers / earlier rounds).
  const hop = {
    hopId: 'hop-move3-1', roundNo: 1, hopIndex: 1, artifactKind: 'leaked_id', artifactRef: 'order_123',
    origin: ORIGIN, endpoint: '/api/orders/123', method: 'GET', verified: true, evidenceIds: [], factIds: [],
    summary: 'Observed order_123 at GET /api/orders/123',
  }
  const hopFact = storage.addFact(run, worker, {
    kind: 'note',
    origin: ORIGIN,
    summary: `ChainHop r${hop.roundNo} (${hop.artifactKind}): ${hop.artifactRef} at ${hop.method} ${hop.endpoint}`,
    data: {
      kind: 'chain_hop', subkind: 'chain_hop', roundNo: hop.roundNo, hopId: hop.hopId,
      artifactKind: hop.artifactKind, artifactRef: hop.artifactRef, verified: hop.verified,
      endpoint: hop.endpoint, method: hop.method, hop,
    },
    sourceOrigins: [ORIGIN],
  })
  const step = storage.addChainStep(run, {
    title: 'BOLA cross-tenant read check',
    hypothesis: 'Verify GET /api/orders/123 enforces tenant boundary',
    category: 'broken-access-control',
    skills: ['bola-bfla'],
    dependsOnFactIds: [hopFact.id],
    targetAssetIds: [asset.id],
    sourceOrigins: [ORIGIN],
  })
  const briefJson = reconPlanner.assignmentBriefForStep({
    run,
    step,
    targetOrigins: [ORIGIN],
    personas: [
      { handle: 'admin_a', roleLabel: 'admin (org-a)' },
      { handle: 'member_b', roleLabel: 'member (org-b)' },
    ],
    parentFacts: [hopFact],
    confirmed: [],
    detLeads: [],
    maxTurns: 12,
  })
  assert.ok(briefJson)
  const parsedBrief = JSON.parse(briefJson!) as { proofObligation?: { controlPersona?: string; variantPersona?: string } }
  assert.equal(parsedBrief.proofObligation?.controlPersona, 'member_b', 'lowest-priv persona must be selected ahead of admin_a')
  assert.equal(parsedBrief.proofObligation?.variantPersona, 'admin_a')

  // Verify prompt guidance carries both SF-C3 low-priv-first and SF-C2/SF-C4 closure evidence directives.
  assert.match(scenarioInstructions['worker-investigation'], /lowest-privilege persona first/i)
  assert.match(scenarioInstructions['worker-investigation'], /single 403\/404 probe/i)
  const prompt = JSON.parse(workerInvestigationPrompt({
    goal: 'defensive authz review',
    step: { id: step.id, title: step.title, hypothesis: step.hypothesis, category: step.category, skills: step.skills },
    origins: [ORIGIN],
    capabilityTier: 2,
    maxTurns: 12,
    personas: sorted.slice(0, 2),
  })) as { explorationGuardrails?: { lowPrivFirst?: string; closureEvidence?: string } }
  assert.match(prompt.explorationGuardrails?.lowPrivFirst ?? '', /lowest-privilege persona first/i)
  assert.match(prompt.explorationGuardrails?.closureEvidence ?? '', /single 403\/404 probe/i)
})

// ============================================================================
// 4. Anti-Premature-[ruled_out] / no_issue_found Guardrail (SF-C2, SF-C4)
// ============================================================================

test('Move3.4: inspectCoverageExchangeEvidence returns distinctPersonas/distinctExchanges without weakening R2-14 ownership', async t => {
  const { storage } = makeStore(t, 'kovo-move3-cov-ev-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN, OTHER_ORIGIN], tier: 2 })
  const { runId: otherRunId, run: otherRun } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const asset = run.candidates.find(c => c.origin === ORIGIN && run.approved.includes(c.id))!
  const otherAsset = otherRun.candidates.find(c => c.origin === ORIGIN && otherRun.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Cov worker', 'Probe', { sourceOrigins: [ORIGIN] })
  const otherWorker = storage.makeWorker(otherRun, 'investigation', otherAsset, 'Other worker', 'Probe', { sourceOrigins: [ORIGIN] })

  const exMemberA = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, status: 403, personaHandle: 'member_a' })
  const exMemberB = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, status: 200, personaHandle: 'member_b' })
  const exUnauth = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, status: 401, personaHandle: null })
  const exWrongOrigin = seedExchange(storage, { runId, assignmentId: worker.id, origin: OTHER_ORIGIN, status: 200, personaHandle: 'admin_a' })
  const exOtherRun = seedExchange(storage, { runId: otherRunId, assignmentId: otherWorker.id, origin: ORIGIN, status: 200, personaHandle: 'admin_a' })

  const single403 = FindingsRepository.inspectCoverageExchangeEvidence(storage.db, runId, ORIGIN, [exMemberA.id, exWrongOrigin.id, exOtherRun.id])
  assert.deepEqual(single403.verifiedExchangeIds, [exMemberA.id], 'wrong-origin and cross-run exchanges must stay excluded')
  assert.equal(single403.distinctExchanges, 1)
  assert.deepEqual(single403.distinctPersonas, ['member_a'])
  assert.equal(single403.allDenial403Or404, true)

  const multiPersona = FindingsRepository.inspectCoverageExchangeEvidence(storage.db, runId, ORIGIN, [exMemberA.id, exMemberB.id])
  assert.equal(multiPersona.distinctExchanges, 2)
  assert.deepEqual(multiPersona.distinctPersonas.sort(), ['member_a', 'member_b'])
  assert.equal(multiPersona.allDenial403Or404, false)

  const authPlusUnauth = FindingsRepository.inspectCoverageExchangeEvidence(storage.db, runId, ORIGIN, [exMemberA.id, exUnauth.id])
  assert.equal(authPlusUnauth.distinctExchanges, 2)
  assert.deepEqual(authPlusUnauth.distinctPersonas.sort(), ['member_a', 'unauthenticated'])
})
