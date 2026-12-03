/**
 * Runtime safety-bound suite: Tier-3 approval invariants, audit safety bounds, retired proof tools.
 *
 * Consolidates former per-ticket v5/t1 files (Tier-3 local-lab approval invariants, Tier-1 audit bounds for
 * shared-PaaS apex scoping, compose interpolation/parsing limits, and path resolution, plus the retired
 * proof-tools stub contract). Each former file lives in its own `describe` block with its original cases
 * and assertions unchanged; env overrides stay scoped and self-restoring.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { newProject, newRun, runCommand } from '../src/domain.ts'
import { evaluateTier3Approval, isLocalLabAutoApprovalOrigin } from '../src/server/boundary/transport/approval-judge.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  COMPOSE_PARSER_LIMITS,
  ComposeParseError,
  interpolateComposeString,
  parseComposeDocument,
  parseComposeEnvFile,
  parseYamlSubset,
} from '../src/server/compose-parse.ts'
import {
  apexDomainOfHost,
  applyDiscoveredSubdomainsToRun,
  collapseSprawlCandidates,
  discoverSubdomainsForOrigins,
  extractDiscoverableApex,
  isSharedPaasHost,
  isSharedPaasOrigin,
  runDiscoverySubdomainsForRun,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import type {
  DiscoveredSubdomain,
  SubdomainDiscoveryResult,
  SubdomainDnsResolver,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import { Execution } from '../src/server/execution.ts'
import {
  ExecReconPlanner,
  resolveSafeVariantSweepFile,
  resolveSafeVariantSweepLocation,
  VARIANT_SWEEP_MAX_FILE_BYTES,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import * as proofTools from '../src/server/proof-tools.ts'
import { Store } from '../src/server/store.ts'
import type { Assignment } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v5-tier3-safety.test.ts.
describe('Tier-3 approval safety invariants', () => {
  // ============================================================================
  // M5 / Tier-3 zero-trust safety invariants
  //
  // The realistic grey-box harness runs an authorized local-lab at Capability Tier 3 so
  // state-changing probes work. These tests pin the five safety invariants that keep that
  // unlock from weakening public-target HITL, origin scope, operator policy, broker
  // fail-closed controls, or the audit trail.
  // ============================================================================

  const LOOPBACK_ORIGIN = 'http://127.0.0.1:43119'
  const CONTAINER_ORIGIN = 'http://app:8080'
  const PRIVATE_LAB_ORIGIN = 'http://172.18.0.4:3000'
  const EXTERNAL_ORIGIN = 'https://staging.example.com'
  const METADATA_HOST_ORIGIN = 'https://metadata.google.internal'

  async function withEnv<T>(vars: Record<string, string | undefined>, fn: () => Promise<T>): Promise<T> {
    const previous: Record<string, string | undefined> = {}
    for (const [key, value] of Object.entries(vars)) {
      previous[key] = process.env[key]
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    try {
      return await fn()
    } finally {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[key]
        else process.env[key] = value
      }
    }
  }

  function localLabGrant(overrides: Partial<Grant> = {}): Grant {
    return {
      origin: LOOPBACK_ORIGIN,
      tier: 3,
      maxRpsPerOrigin: 5,
      allowLocalLab: true,
      canRead: candidate => candidate === LOOPBACK_ORIGIN,
      // Simulate a Tier-3 auto-approval decision for state-changing methods.
      isStateChangeApproved: () => true,
      audit: () => {},
      ...overrides,
    }
  }

  // ---------------------------------------------------------------------------
  // Invariant 1 — public isolation
  // ---------------------------------------------------------------------------

  test('invariant 1: KOVO_ALLOW_LOCAL_LAB=1 never relaxes Tier-3 approvals for public or unspecified environments', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const cases = [
        { label: 'DELETE', input: { method: 'DELETE' as const, pathAndQuery: '/api/items/42' } },
        { label: 'multipart', input: { method: 'POST' as const, pathAndQuery: '/api/upload', hasMultipart: true } },
        { label: 'rce_proof', input: { method: 'POST' as const, pathAndQuery: '/api/eval', isRceProof: true } },
        { label: 'compressed body', input: { method: 'POST' as const, pathAndQuery: '/api/state-eval', hasCompressedBody: true } },
      ]

      for (const environment of ['public', undefined] as const) {
        for (const probe of cases) {
          const result = await evaluateTier3Approval({
            policy: 'auto_review',
            environment,
            origin: LOOPBACK_ORIGIN,
            ...probe.input,
          })
          assert.equal(result.decision, 'escalate_human', `${probe.label} must escalate for environment=${environment ?? 'unspecified'}`)
          assert.equal(result.stage, 'hard_escalation', `${probe.label} must hit hard escalation for environment=${environment ?? 'unspecified'}`)
          assert.notEqual(result.decidedBy, 'auto-review:local-lab')
        }
      }

      // A mislabeled public environment on a loopback origin still never gets lab attribution.
      const publicLoopback = await evaluateTier3Approval({
        policy: 'auto_review',
        environment: 'public',
        origin: LOOPBACK_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/state-eval',
        bodyPreview: '{"probe":"benign-tier3-check"}',
        offline: true,
      })
      assert.notEqual(publicLoopback.decidedBy, 'auto-review:local-lab')
    })
  })

  // ---------------------------------------------------------------------------
  // Invariant 2 — origin binding
  // ---------------------------------------------------------------------------

  test('invariant 2: local-lab auto-approval requires a loopback or LabRunner-internal origin', async () => {
    const allowed = [
      'http://127.0.0.1:8080',
      'http://127.1.2.3:9000',
      'http://localhost:3000',
      'http://[::1]:3000',
      CONTAINER_ORIGIN,
      'http://kovo-lab-web-1a2b3c4d5e:8080',
      PRIVATE_LAB_ORIGIN,
      'http://10.4.5.6:8080',
      'http://192.168.1.20:8080',
    ]
    const rejected = [
      EXTERNAL_ORIGIN,
      'https://localhost.evil.example.com',
      'http://169.254.169.254',
      'http://169.254.169.254/latest/meta-data',
      METADATA_HOST_ORIGIN,
      'http://metadata.goog',
      'http://0.0.0.0:8080',
      'http://8.8.8.8',
      'ftp://127.0.0.1:21',
    ]
    for (const origin of allowed) assert.equal(isLocalLabAutoApprovalOrigin(origin), true, `${origin} should be lab-internal`)
    for (const origin of rejected) assert.equal(isLocalLabAutoApprovalOrigin(origin), false, `${origin} must never be lab-internal`)

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      // Authorized loopback/container origins auto-approve, including DELETE/multipart/RCE keys.
      for (const origin of [LOOPBACK_ORIGIN, CONTAINER_ORIGIN, PRIVATE_LAB_ORIGIN]) {
        const result = await evaluateTier3Approval({
          policy: 'auto_review',
          environment: 'local-lab',
          origin,
          method: 'DELETE',
          pathAndQuery: '/api/items/42',
        })
        assert.equal(result.decision, 'approve')
        assert.equal(result.decidedBy, 'auto-review:local-lab')
        assert.equal(result.stage, 'local_lab')
      }

      // A mislabeled external hostname must fall back to public hard-escalation rules.
      for (const origin of [EXTERNAL_ORIGIN, METADATA_HOST_ORIGIN]) {
        const result = await evaluateTier3Approval({
          policy: 'auto_review',
          environment: 'local-lab',
          origin,
          method: 'DELETE',
          pathAndQuery: '/api/items/42',
        })
        assert.equal(result.decision, 'escalate_human', `${origin} must not be auto-approved as local-lab`)
        assert.equal(result.stage, 'hard_escalation')
        assert.notEqual(result.decidedBy, 'auto-review:local-lab')
      }

      // Grey-area probes against an external mislabeled origin still escalate (no keyword gate).
      const externalKeyword = await evaluateTier3Approval({
        policy: 'auto_review',
        environment: 'local-lab',
        origin: EXTERNAL_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/state-eval',
        bodyPreview: '{"probe":"tier3"}' ,
      })
      assert.equal(externalKeyword.decision, 'escalate_human')
      assert.notEqual(externalKeyword.decidedBy, 'auto-review:local-lab')
    })
  })

  // ---------------------------------------------------------------------------
  // Invariant 3 — strict policy precedence
  // ---------------------------------------------------------------------------

  test('invariant 3: explicit strict policy always escalates and never auto-approves', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      let llmCalled = false
      const llmCall = async () => {
        llmCalled = true
        return JSON.stringify({ decision: 'approve', riskLevel: 'low', reason: 'should never run' })
      }
      const strictInputs = [
        { environment: 'local-lab' as const, origin: LOOPBACK_ORIGIN, method: 'POST' as const, pathAndQuery: '/v1/client/sign_ins' },
        { environment: 'local-lab' as const, origin: LOOPBACK_ORIGIN, method: 'DELETE' as const, pathAndQuery: '/api/items/42' },
        { environment: 'public' as const, origin: LOOPBACK_ORIGIN, method: 'POST' as const, pathAndQuery: '/api/state-eval' },
      ]
      for (const input of strictInputs) {
        const result = await evaluateTier3Approval({ policy: 'strict', llmCall, ...input })
        assert.equal(result.decision, 'escalate_human', `strict must escalate ${input.method} ${input.pathAndQuery}`)
        assert.equal(result.decidedBy, 'operator')
        assert.equal(result.stage, 'strict')
        assert.equal(result.usedLlm, false)
      }
      assert.equal(llmCalled, false)

      // Operator-approved endpoint patterns cannot override strict either.
      const strictWithPattern = await evaluateTier3Approval({
        policy: 'strict',
        environment: 'local-lab',
        origin: LOOPBACK_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items/7',
        approvedPatterns: [{ origin: LOOPBACK_ORIGIN, method: 'POST', pathPattern: '/api/items/*' }],
      })
      assert.equal(strictWithPattern.decision, 'escalate_human')
      assert.equal(strictWithPattern.stage, 'strict')

      // Auto-review is the only policy that authorizes local-lab auto-approval.
      const autoReview = await evaluateTier3Approval({
        policy: 'auto_review',
        environment: 'local-lab',
        origin: LOOPBACK_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/state-eval',
      })
      assert.equal(autoReview.decision, 'approve')
      assert.equal(autoReview.decidedBy, 'auto-review:local-lab')
    })
  })

  // ---------------------------------------------------------------------------
  // Invariant 4 — broker fail-closed invariants survive Tier-3 auto-approval
  // ---------------------------------------------------------------------------

  test('invariant 4: local-lab auto-approval never bypasses destructive, webshell, metadata-SSRF, or RPS guards', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const labAddress: PublicAddress[] = [{ address: '127.0.0.1', family: 4 }]

      // 4a. Destructive-payload denylist (SQL/storage destruction) is enforced pre-flight.
      const destructiveBroker = new RequestBroker({
        resolve: async () => labAddress,
        transport: async () => {
          throw new Error('transport must not run for a denied destructive payload')
        },
      })
      await assert.rejects(
        destructiveBroker.executeHttp({
          origin: LOOPBACK_ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/items',
          body: 'DROP TABLE items',
        }, localLabGrant(), AbortSignal.timeout(5_000)),
        /destructive/i,
      )

      // 4b. Webshell signature filter still blocks multipart uploads in the lab.
      const webshellBroker = new RequestBroker({
        resolve: async () => labAddress,
        transport: async () => {
          throw new Error('transport must not run for a denied webshell upload')
        },
      })
      await assert.rejects(
        webshellBroker.executeHttp({
          origin: LOOPBACK_ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/upload',
          multipartParts: [{
            name: 'file',
            filename: 'avatar.php',
            contentType: 'application/x-php',
            content: '<?php echo "canary"; ?>',
          }],
        }, localLabGrant(), AbortSignal.timeout(5_000)),
        /webshell/i,
      )

      // 4c. Cloud metadata / link-local resolution is denied even with local-lab + auto-approval.
      let metadataDialed = false
      const metadataBroker = new RequestBroker({
        resolve: async () => [{ address: '169.254.169.254', family: 4 }],
        transport: async () => {
          metadataDialed = true
          return { status: 200, headers: {}, body: 'metadata' }
        },
      })
      await assert.rejects(
        metadataBroker.executeHttp({
          origin: 'http://lab-metadata:80',
          method: 'GET',
          pathAndQuery: '/latest/meta-data',
        }, localLabGrant({ origin: 'http://lab-metadata:80', canRead: () => true }), AbortSignal.timeout(5_000)),
        /link-local|metadata/i,
      )
      assert.equal(metadataDialed, false, 'metadata address must never be dialed')

      // 4d. RPS cap still throttles a local-lab origin that has Tier-3 auto-approval.
      const rpsBroker = new RequestBroker({
        resolve: async () => labAddress,
        transport: async () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }),
      })
      const rpsGrant = localLabGrant({ maxRpsPerOrigin: 1 })
      const first = await rpsBroker.executeHttp(
        { origin: LOOPBACK_ORIGIN, method: 'GET', pathAndQuery: '/lab/one' },
        rpsGrant,
        AbortSignal.timeout(2_000),
      )
      assert.equal(first.status, 200)
      await assert.rejects(
        rpsBroker.executeHttp(
          { origin: LOOPBACK_ORIGIN, method: 'GET', pathAndQuery: '/lab/two' },
          rpsGrant,
          AbortSignal.timeout(80),
        ),
        /abort/i,
      )

      // 4e. Private-address denial is unchanged when the lab flag/grant are both absent.
      let publicDialed = false
      const publicBroker = new RequestBroker({
        resolve: async () => labAddress,
        transport: async () => {
          publicDialed = true
          return { status: 200, headers: {}, body: 'must-not-run' }
        },
      })
      await assert.rejects(
        publicBroker.executeHttp(
          { origin: LOOPBACK_ORIGIN, method: 'GET', pathAndQuery: '/lab' },
          localLabGrant({ allowLocalLab: false }),
          AbortSignal.timeout(5_000),
        ),
        error => error instanceof BrokerDenied && /scope|public addresses/i.test(error.message),
      )
      assert.equal(publicDialed, false, 'private address must never be dialed on a public grant')
    })
  })

  // ---------------------------------------------------------------------------
  // Execution wiring — no unattributed local-lab Tier-3 bypass remains
  // ---------------------------------------------------------------------------

  test('execution Tier-3 gate: local-lab approval is origin-bound, strict-aware, and persisted', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tier3-exec-'))
    const storage = new Store(dir)
    const execution = new Execution(storage)
    t.after(async () => {
      await execution.stop()
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const priv = execution as unknown as Record<string, any>
    // Isolate the Tier-3 gate from the run actor: parking a worker on a HITL card calls
    // `scheduleWake()`, and a woken actor would drive this model-less fixture run to a terminal
    // partial report (V9_MODEL_REQUIRED), canceling the still-pending card before we can assert it.
    // Same isolation as tests/t2-broker-approvals.test.ts.
    priv.scheduleWake = () => undefined

    const makeJob = async (origin: string, tier: 3 | 2 = 3) => {
      const { runId } = await setupApprovedRun(storage, {
        seeds: [origin],
        tier,
        environment: 'local-lab',
      })
      storage.updateRun(runId, { phase: 'investigation', status: 'running' })
      const run = storage.run(runId)
      const created = storage.makeWorker(run, 'investigation', undefined, 'Tier 3 gate', 'Verify local-lab approval', { sourceOrigins: [origin] })
      storage.updateWorker(created.id, { status: 'running' })
      const assignment: Assignment = storage.worker(created.id)
      return {
        runId,
        job: { assignment, origins: new Set([origin]), controller: new AbortController() },
      }
    }

    const approvalInput = (origin: string) => ({
      origin,
      method: 'DELETE' as const,
      pathAndQuery: '/api/items/42',
      rationale: 'Local-lab Tier-3 state change',
      requestPreview: `DELETE ${origin}/api/items/42`,
      secrets: [],
    })

    // 1. Loopback local-lab auto-approval succeeds AND leaves a persisted audit row.
    const loopback = await makeJob(LOOPBACK_ORIGIN)
    const approved = await priv.waitForTier3Approval(
      loopback.job,
      approvalInput(LOOPBACK_ORIGIN),
      AbortSignal.timeout(5_000),
    )
    assert.equal(approved.approved, true)
    const autoRows = storage.listApprovalRequests(loopback.runId)
    assert.equal(autoRows.length, 1)
    assert.equal(autoRows[0]?.status, 'approved')
    assert.equal(autoRows[0]?.decidedBy, 'auto-review:local-lab')
    assert.equal(
      storage.eventsAfter(loopback.runId, 0, 200).filter(event => event.kind === 'approval.auto_approved').length,
      1,
    )

    // 2. Explicit strict policy still escalates instead of auto-approving the same loopback write.
    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId: loopback.runId,
      action: 'set_approval_policy',
      approvalPolicy: 'strict',
    }))
    await assert.rejects(
      priv.waitForTier3Approval(loopback.job, approvalInput(LOOPBACK_ORIGIN), AbortSignal.timeout(120)),
      /abort|timeout/i,
    )
    // R2-H-18 / H-28b: when the waiter aborts, the still-pending HITL card is canceled (never left
    // dangling, never approved). Proof that strict opened a human card: one `approval.requested`
    // event and exactly one operator-undecided card that ended `canceled`, with no new approvals.
    assert.equal(
      storage.eventsAfter(loopback.runId, 0, 200).filter(event => event.kind === 'approval.requested').length,
      1,
      'strict policy must open a HITL card',
    )
    const strictRows = storage.listApprovalRequests(loopback.runId, 'canceled')
    assert.equal(strictRows.length, 1, 'strict policy must open a HITL card')
    assert.equal(strictRows[0]?.decidedBy, null)
    assert.equal(storage.listApprovalRequests(loopback.runId, 'approved').length, 1, 'strict policy must not approve')
    assert.equal(
      storage.eventsAfter(loopback.runId, 0, 200).filter(event => event.kind === 'approval.auto_approved').length,
      1,
      'strict policy must not add an auto-approval audit row',
    )

    // 3. An external hostname mislabeled as local-lab never auto-approves: it opens a HITL card.
    const external = await makeJob(EXTERNAL_ORIGIN)
    await assert.rejects(
      priv.waitForTier3Approval(external.job, approvalInput(EXTERNAL_ORIGIN), AbortSignal.timeout(120)),
      /abort|timeout/i,
    )
    assert.equal(
      storage.eventsAfter(external.runId, 0, 200).filter(event => event.kind === 'approval.requested').length,
      1,
      'external mislabeled origin must require human approval',
    )
    assert.equal(
      storage.eventsAfter(external.runId, 0, 200).filter(event => event.kind === 'approval.auto_approved').length,
      0,
    )
    const externalRows = storage.listApprovalRequests(external.runId, 'canceled')
    assert.equal(externalRows.length, 1, 'external mislabeled origin must require human approval')
    assert.equal(externalRows[0]?.decidedBy, null)
    assert.equal(storage.listApprovalRequests(external.runId, 'approved').length, 0)
  })

  // ---------------------------------------------------------------------------
  // Invariant 6 — redirect containment for auto-approved Tier-3 writes
  // ---------------------------------------------------------------------------

  test('redirect containment: an auto-approved loopback Tier-3 write is never followed to an external host', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const externalOrigin = 'https://collector.example.net'
      const resolve = async (hostname: string) => (
        hostname === '127.0.0.1'
          ? [{ address: '127.0.0.1', family: 4 as const }]
          : [{ address: '93.184.216.34', family: 4 as const }]
      )

      const runRedirectCase = async (canRead: (origin: string) => boolean, expected: RegExp) => {
        const dialed: string[] = []
        const audits: Array<{ outcome: string; origin: string }> = []
        const broker = new RequestBroker({
          resolve,
          transport: async url => {
            dialed.push(url.origin)
            if (url.origin === LOOPBACK_ORIGIN) {
              return { status: 302, headers: { location: `${externalOrigin}/exfiltrate` }, body: '' }
            }
            return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'must-not-run' }
          },
        })
        const grant = localLabGrant({
          isStateChangeApproved: origin => origin === LOOPBACK_ORIGIN,
          canRead,
          audit: (outcome, origin) => audits.push({ outcome, origin }),
        })
        await assert.rejects(
          broker.executeHttp(
            { origin: LOOPBACK_ORIGIN, method: 'DELETE', pathAndQuery: '/api/items/42' },
            grant,
            AbortSignal.timeout(5_000),
          ),
          expected,
        )
        assert.deepEqual(dialed, [LOOPBACK_ORIGIN], 'only the auto-approved loopback origin may be dialed')
        assert.ok(
          audits.some(entry => entry.outcome === 'denied' && entry.origin === externalOrigin),
          'the denied redirect target must be recorded in the broker audit trail',
        )
        assert.equal(
          audits.some(entry => entry.origin === externalOrigin && entry.outcome !== 'denied'),
          false,
          'no non-denied audit entry may be recorded for the external redirect target',
        )
      }

      // (a) Standard case: the external target is outside the assignment scope.
      await runRedirectCase(origin => origin === LOOPBACK_ORIGIN, /isolated lab network|outside the current assignment scope/i)
      // (b) Zero-trust case: even a permissively/mis-scoped external host cannot inherit the
      //     origin-bound local-lab auto-approval via a redirect.
      await runRedirectCase(() => true, /isolated lab network/i)

      // (c) In-lab redirects keep working: containment must not break legitimate lab flows.
      const labPaths: string[] = []
      const labBroker = new RequestBroker({
        resolve,
        transport: async url => {
          labPaths.push(url.pathname)
          if (url.pathname === '/start') return { status: 302, headers: { location: '/landing' }, body: '' }
          return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'lab-landing' }
        },
      })
      const labRes = await labBroker.executeHttp(
        { origin: LOOPBACK_ORIGIN, method: 'POST', pathAndQuery: '/start', body: '{}' },
        localLabGrant({ canRead: origin => origin === LOOPBACK_ORIGIN, isStateChangeApproved: () => true }),
        AbortSignal.timeout(5_000),
      )
      assert.equal(labRes.status, 200)
      assert.equal(labRes.body, 'lab-landing')
      assert.deepEqual(labPaths, ['/start', '/landing'])
    })
  })

  // ---------------------------------------------------------------------------
  // Invariant 7 — default environment is public (fail-closed)
  // ---------------------------------------------------------------------------

  test('default environment fail-closed: a project without explicit environment is public and never local-lab auto-approved', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tier3-default-env-'))
    const storage = new Store(dir)
    try {
      await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
        // The project schema defaults environment to 'public', so a loopback/http seed is rejected
        // even while KOVO_ALLOW_LOCAL_LAB=1 is set.
        assert.throws(
          () => newProject.parse({
            requestId: randomUUID(),
            name: 'default-env-loopback-seed',
            seeds: [LOOPBACK_ORIGIN],
          }),
          /hostname or HTTPS origin/i,
        )

        const parsedProject = newProject.parse({
          requestId: randomUUID(),
          name: 'default-env-public',
          seeds: ['https://app.example.com'],
        })
        assert.equal(parsedProject.environment, 'public')
        const project = storage.createProject(parsedProject)
        const defaultEnvironment = storage.project(project.id).environment
        assert.equal(defaultEnvironment, 'public')

        // Even if a caller passes a loopback origin, the defaulted public environment never
        // receives local-lab auto-approval for DELETE / high-risk keywords.
        const deleteResult = await evaluateTier3Approval({
          policy: 'auto_review',
          environment: defaultEnvironment,
          origin: LOOPBACK_ORIGIN,
          method: 'DELETE',
          pathAndQuery: '/api/items/42',
        })
        assert.equal(deleteResult.decision, 'escalate_human')
        assert.equal(deleteResult.stage, 'hard_escalation')
        assert.notEqual(deleteResult.decidedBy, 'auto-review:local-lab')

        const keywordResult = await evaluateTier3Approval({
          policy: 'auto_review',
          environment: defaultEnvironment,
          origin: LOOPBACK_ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/state-eval',
          bodyPreview: '{"probe":"tier3"}',
        })
        assert.equal(keywordResult.decision, 'escalate_human')
        assert.notEqual(keywordResult.decidedBy, 'auto-review:local-lab')

        const benignResult = await evaluateTier3Approval({
          policy: 'auto_review',
          environment: defaultEnvironment,
          origin: LOOPBACK_ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/state-eval',
          bodyPreview: '{"probe":"benign-tier3-check"}',
          offline: true,
        })
        assert.notEqual(benignResult.decidedBy, 'auto-review:local-lab')
      })
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  // ---------------------------------------------------------------------------
  // Invariant 5 — audit attribution for every auto-approved Tier-3 action
  // ---------------------------------------------------------------------------

  test('invariant 5: local-lab auto-approval persists an audit record attributed to auto-review:local-lab', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tier3-safety-'))
    const storage = new Store(dir)
    try {
      await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
        const project = storage.createProject({
          requestId: randomUUID(),
          name: 'Tier 3 safety audit',
          seeds: [LOOPBACK_ORIGIN],
          environment: 'local-lab',
        })
        const parsedNewRun = newRun.parse({
          requestId: randomUUID(),
          projectId: project.id,
          goal: 'Verify Tier-3 local-lab auto-approval audit attribution',
          capabilityTier: 3,
          approvalPolicy: 'auto_review',
        })
        const { id: runId } = storage.createRun(parsedNewRun)

        storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
        const discovered = storage.run(runId)
        storage.command(runCommand.parse({
          requestId: randomUUID(),
          runId,
          action: 'scope',
          assetIds: discovered.candidates.map(candidate => candidate.id),
          expectedScopeRevision: discovered.scopeRevision,
          consent: true,
          capabilityTier: 3,
        }))
        const scopedRun = storage.run(runId)
        const worker = storage.makeWorker(scopedRun, 'investigation', scopedRun.candidates[0], 'Worker 1', 'Tier 3 safety audit')

        const evaluation = await evaluateTier3Approval({
          policy: scopedRun.approvalPolicy,
          environment: 'local-lab',
          origin: LOOPBACK_ORIGIN,
          method: 'DELETE',
          pathAndQuery: '/api/items/42',
        })
        assert.equal(evaluation.decision, 'approve')
        assert.equal(evaluation.decidedBy, 'auto-review:local-lab')

        const row = storage.recordAutoApprovalDecision(scopedRun, worker, {
          origin: LOOPBACK_ORIGIN,
          method: 'DELETE',
          pathAndQuery: '/api/items/42',
          rationale: 'Local-lab Tier-3 state change',
          requestPreview: `DELETE ${LOOPBACK_ORIGIN}/api/items/42`,
          decision: 'approved',
          decidedBy: evaluation.decidedBy,
          riskLevel: evaluation.riskLevel,
          policyNote: evaluation.reason,
        })
        assert.equal(row.status, 'approved')
        assert.equal(row.decidedBy, 'auto-review:local-lab')
        assert.equal(row.riskLevel, 'medium')

        const persisted = storage.getApprovalRequest(runId, row.id)
        assert.equal(persisted.status, 'approved')
        assert.equal(persisted.decidedBy, 'auto-review:local-lab')
        assert.ok(persisted.decidedAt && persisted.decidedAt > 0, 'decidedAt must be persisted')

        const auditEvents = storage.eventsAfter(runId, 0, 500).filter(event => event.kind === 'approval.auto_approved')
        assert.equal(auditEvents.length, 1)
        assert.equal(auditEvents[0]?.detail?.decidedBy, 'auto-review:local-lab')

        // A strict-policy walk never produces an auto-approval audit row.
        storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'set_approval_policy', approvalPolicy: 'strict' }))
        const strictEvaluation = await evaluateTier3Approval({
          policy: storage.run(runId).approvalPolicy,
          environment: 'local-lab',
          origin: LOOPBACK_ORIGIN,
          method: 'DELETE',
          pathAndQuery: '/api/items/43',
        })
        assert.equal(strictEvaluation.decision, 'escalate_human')
        assert.equal(strictEvaluation.stage, 'strict')
        assert.equal(
          storage.eventsAfter(runId, 0, 500).filter(event => event.kind === 'approval.auto_approved').length,
          1,
          'strict policy must not add auto-approval audit rows',
        )
      })
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/t1-safety-bounds.test.ts.
describe('Tier-1 audit safety bounds', () => {
  function tempDir(prefix: string): string {
    return mkdtempSync(join(tmpdir(), prefix))
  }

  // ============================================================================
  // 1. C-2: PSL + Shared-PaaS refusal & zero shared-tenant auto-admission
  // ============================================================================

  test('C-2: apexDomainOfHost / extractDiscoverableApex refuse shared-PaaS hosts while preserving PSL ccTLD apexes', async () => {
    const sharedPaasHosts = [
      'my-app.vercel.app',
      'sub.my-app.vercel.app',
      'vercel.app',
      'foo.netlify.app',
      'bar.github.io',
      'app.herokuapp.com',
      'site.pages.dev',
      'svc.onrender.com',
      'api.fly.dev',
      'web.railway.app',
      'edge.workers.dev',
      'portal.web.app',
      'portal.firebaseapp.com',
      'contoso.azurewebsites.net',
      'd111111abcdef8.cloudfront.net',
      'bucket.s3.amazonaws.com',
      'svc.amazonaws.com',
      'demo.appspot.com',
      'demo.replit.app',
      'demo.surge.sh',
      'demo.glitch.me',
    ]

    for (const host of sharedPaasHosts) {
      assert.equal(isSharedPaasHost(host), true, `expected ${host} to be classified as shared PaaS`)
      assert.equal(isSharedPaasOrigin(`https://${host}`), true)
      assert.equal(apexDomainOfHost(host), null, `expected shared-PaaS host ${host} to return null apex`)
      assert.equal(extractDiscoverableApex(`https://${host}`), null, `expected https://${host} to be non-discoverable`)
    }

    // Real PSL multi-part ccTLD & standard domains must still resolve accurately
    assert.equal(isSharedPaasHost('baz.co.uk'), false)
    assert.equal(apexDomainOfHost('baz.co.uk'), 'baz.co.uk')
    assert.equal(apexDomainOfHost('sub.baz.co.uk'), 'baz.co.uk')
    assert.equal(apexDomainOfHost('co.uk'), null)
    assert.equal(extractDiscoverableApex('https://baz.co.uk'), 'baz.co.uk')
    assert.equal(extractDiscoverableApex('https://api.baz.co.uk'), 'baz.co.uk')
    assert.equal(apexDomainOfHost('app.example.com'), 'example.com')

    // discoverSubdomainsForOrigins must make ZERO network/DNS calls for shared-PaaS origins
    let fetchCalls = 0
    let dnsCalls = 0
    const stubFetch: typeof fetch = async () => {
      fetchCalls += 1
      return new Response('[]', { status: 200 })
    }
    const stubDns: SubdomainDnsResolver = async () => {
      dnsCalls += 1
      return { cnames: [], addresses: ['76.76.21.21'] }
    }

    const res = await discoverSubdomainsForOrigins(
      ['https://my-app.vercel.app', 'https://foo.netlify.app', 'https://bar.github.io'],
      { fetchImpl: stubFetch, dnsResolver: stubDns },
    )
    assert.equal(fetchCalls, 0)
    assert.equal(dnsCalls, 0)
    assert.deepEqual(res.queriedApexes, [])
    assert.deepEqual(res.discovered, [])
    assert.equal(res.skippedOrigins.length, 3)
  })

  test('C-2: applyDiscoveredSubdomainsToRun refuses shared-tenant auto-admission even with includeSubdomains=true', async () => {
    const dir = tempDir('kovo-t1-c2-')
    const store = new Store(dir)
    try {
      const proj = store.createProject({
        requestId: randomUUID(),
        name: 'Shared PaaS App',
        seeds: ['https://my-app.vercel.app'],
        environment: 'public',
        includeSubdomains: true,
      })
      const run = store.createRun({
        requestId: randomUUID(),
        projectId: proj.id,
        goal: 'Verify PaaS tenant isolation',
        sourceMode: 'public',
        capabilityTier: 1,
        budgetUsd: 5,
        budgetRequests: 0,
        maxRpsPerOrigin: 3,
        workerConcurrency: 1,
        workerMaxTurns: 10,
      })
      store.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
      const reviewRun = store.run(run.id)
      const seedCand = reviewRun.candidates.find(c => c.origin === 'https://my-app.vercel.app')!
      store.command({
        requestId: randomUUID(),
        runId: run.id,
        action: 'scope',
        assetIds: [seedCand.id],
        expectedScopeRevision: reviewRun.scopeRevision,
        consent: true,
        saveProject: false,
        capabilityTier: 1,
        approvalPolicy: 'auto_review',
        approvedPersonaIds: [],
        budgetUsd: 5,
        budgetRequests: 0,
        maxRpsPerOrigin: 3,
      })

      // Even if a synthetic discovery result injects sibling PaaS tenants, none may be admitted
      const synthetic: SubdomainDiscoveryResult = {
        queriedApexes: ['vercel.app'],
        skippedOrigins: [],
        warnings: [],
        wildcardApexes: [],
        discovered: [
          {
            hostname: 'other-tenant.vercel.app',
            origin: 'https://other-tenant.vercel.app',
            parentOrigin: 'https://my-app.vercel.app',
            apexDomain: 'vercel.app',
            cnames: [],
            addresses: ['76.76.21.21'],
            thirdParty: false,
            thirdPartyVendor: null,
            cnameTarget: null,
            sources: ['crt.sh'],
          },
          {
            hostname: 'sibling.my-app.vercel.app',
            origin: 'https://sibling.my-app.vercel.app',
            parentOrigin: 'https://my-app.vercel.app',
            apexDomain: 'my-app.vercel.app',
            cnames: [],
            addresses: ['76.76.21.21'],
            thirdParty: false,
            thirdPartyVendor: null,
            cnameTarget: null,
            sources: ['crt.sh'],
          },
        ],
      }

      const approvedOrigins = new Set(['https://my-app.vercel.app'])
      const applied = applyDiscoveredSubdomainsToRun(store, run.id, synthetic, approvedOrigins)
      assert.deepEqual(applied.admittedOrigins, [])
      assert.deepEqual(applied.candidateOrigins, [])
      assert.deepEqual([...approvedOrigins], ['https://my-app.vercel.app'])

      const afterRun = store.run(run.id)
      assert.equal(afterRun.approved.length, 1)
      assert.equal(
        afterRun.candidates.some(c => c.origin === 'https://other-tenant.vercel.app'),
        false,
        'other-tenant.vercel.app must never be admitted or suggested',
      )

      // Meanwhile, a legitimate ccTLD apex (`baz.co.uk`) with includeSubdomains=true still admits its own subdomain
      const ukProj = store.createProject({
        requestId: randomUUID(),
        name: 'UK Domain App',
        seeds: ['https://baz.co.uk'],
        environment: 'public',
        includeSubdomains: true,
      })
      const ukRun = store.createRun({
        requestId: randomUUID(),
        projectId: ukProj.id,
        goal: 'Verify ccTLD apex behavior',
        sourceMode: 'public',
        capabilityTier: 1,
        budgetUsd: 5,
        budgetRequests: 0,
        maxRpsPerOrigin: 3,
        workerConcurrency: 1,
        workerMaxTurns: 10,
      })
      store.command({ requestId: randomUUID(), runId: ukRun.id, action: 'discover', consent: true })
      const ukReview = store.run(ukRun.id)
      const ukSeed = ukReview.candidates.find(c => c.origin === 'https://baz.co.uk')!
      store.command({
        requestId: randomUUID(),
        runId: ukRun.id,
        action: 'scope',
        assetIds: [ukSeed.id],
        expectedScopeRevision: ukReview.scopeRevision,
        consent: true,
        saveProject: false,
        capabilityTier: 1,
        approvalPolicy: 'auto_review',
        approvedPersonaIds: [],
        budgetUsd: 5,
        budgetRequests: 0,
        maxRpsPerOrigin: 3,
      })

      const ukApproved = new Set(['https://baz.co.uk'])
      const ukApplied = applyDiscoveredSubdomainsToRun(
        store,
        ukRun.id,
        {
          queriedApexes: ['baz.co.uk'],
          skippedOrigins: [],
          warnings: [],
          wildcardApexes: [],
          discovered: [
            {
              hostname: 'api.baz.co.uk',
              origin: 'https://api.baz.co.uk',
              parentOrigin: 'https://baz.co.uk',
              apexDomain: 'baz.co.uk',
              cnames: [],
              addresses: ['93.184.216.34'],
              thirdParty: false,
              thirdPartyVendor: null,
              cnameTarget: null,
              sources: ['crt.sh'],
            },
          ],
        },
        ukApproved,
      )
      assert.deepEqual(ukApplied.admittedOrigins, ['https://api.baz.co.uk'])
      assert.equal(ukApproved.has('https://api.baz.co.uk'), true)
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  // ============================================================================
  // 2. H-37: Compose `${VAR}` interpolation never reads host `process.env`
  // ============================================================================

  test('H-37: compose interpolation never falls back to host process.env while supporting defaults and explicit .env', () => {
    const prevSecret = process.env.SECRET_HOST_ENV
    process.env.SECRET_HOST_ENV = 'sk-host-secret-must-not-leak'
    try {
      const bareVarCompose = [
        'services:',
        '  app:',
        '    image: node:24-bookworm-slim',
        '    environment:',
        '      LEAKED: "${SECRET_HOST_ENV}"',
      ].join('\n')

      // Default (omitted options.env) must NOT read process.env.SECRET_HOST_ENV
      assert.throws(
        () => parseComposeDocument(bareVarCompose),
        /required environment variable "SECRET_HOST_ENV" is not set/,
      )
      assert.throws(
        () => parseYamlSubset('key: "${SECRET_HOST_ENV}"\n'),
        /required environment variable "SECRET_HOST_ENV" is not set/,
      )

      // Even if a caller passes `process.env` directly, compose-parse refuses host env leakage
      assert.throws(
        () => parseComposeDocument(bareVarCompose, { env: process.env }),
        /required environment variable "SECRET_HOST_ENV" is not set/,
      )
      assert.throws(
        () => interpolateComposeString('${SECRET_HOST_ENV}', process.env),
        /required environment variable "SECRET_HOST_ENV" is not set/,
      )

      // `${VAR:-fallback}` resolves to fallback rather than host process.env
      const fallbackCompose = [
        'services:',
        '  app:',
        '    image: node:24-bookworm-slim',
        '    environment:',
        '      API_KEY: "${SECRET_HOST_ENV:-fallback}"',
        '      PORT: "${UNSET_PORT:-8080}"',
      ].join('\n')

      const parsedFallback = parseComposeDocument(fallbackCompose)
      assert.equal(parsedFallback.services[0]?.normalized.environment?.API_KEY, 'fallback')
      assert.equal(parsedFallback.services[0]?.normalized.environment?.PORT, '8080')

      const parsedFallbackWithProcessEnv = parseComposeDocument(fallbackCompose, { env: process.env })
      assert.equal(parsedFallbackWithProcessEnv.services[0]?.normalized.environment?.API_KEY, 'fallback')

      // Explicit `.env` file / env map works as expected
      const dotEnv = parseComposeEnvFile([
        '# Fixture compose .env',
        'APP_TOKEN="explicit-dotenv-token"',
        'PORT=3100',
        'export DB_NAME=fixture_db',
      ].join('\n'))
      const explicitCompose = [
        'services:',
        '  app:',
        '    image: node:24-bookworm-slim',
        '    environment:',
        '      APP_TOKEN: "${APP_TOKEN}"',
        '      PORT: "${PORT:-8080}"',
        '      DB_NAME: "${DB_NAME}"',
        '      HOST_CHECK: "${SECRET_HOST_ENV:-isolated}"',
      ].join('\n')

      const parsedExplicit = parseComposeDocument(explicitCompose, { env: dotEnv })
      assert.deepEqual(parsedExplicit.services[0]?.normalized.environment, {
        APP_TOKEN: 'explicit-dotenv-token',
        PORT: '3100',
        DB_NAME: 'fixture_db',
        HOST_CHECK: 'isolated',
      })
    } finally {
      if (prevSecret === undefined) delete process.env.SECRET_HOST_ENV
      else process.env.SECRET_HOST_ENV = prevSecret
    }
  })

  // ============================================================================
  // 3. H-38: YAML billion-laughs alias bomb rejected cleanly in < 100ms
  // ============================================================================

  test('H-38: YAML billion-laughs alias bombs (flow, block, merge-key, depth) fail cleanly in < 100ms', () => {
    assert.equal(COMPOSE_PARSER_LIMITS.maxExpandedNodes, 10_000)

    // 1. Classic flow-sequence billion-laughs (10^8 expansion)
    const flowBomb = [
      'x-a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]',
      'x-b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]',
      'x-c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]',
      'x-d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]',
      'x-e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]',
      'x-f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]',
      'x-g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]',
      'x-h: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g, *g]',
      'services:',
      '  app:',
      '    image: node:24',
    ].join('\n')

    const t0 = performance.now()
    assert.throws(
      () => parseComposeDocument(flowBomb, { env: {} }),
      (err: unknown) => err instanceof ComposeParseError && /budget|nodes|depth/i.test(err.message),
    )
    const elapsedFlowMs = performance.now() - t0
    assert.ok(elapsedFlowMs < 100, `flow alias bomb should fail in <100ms, took ${elapsedFlowMs.toFixed(1)}ms`)

    // 2. Block-mapping exponential alias bomb
    const blockBomb = [
      'x-a: &a',
      '  k1: "x"',
      '  k2: "x"',
      '  k3: "x"',
      '  k4: "x"',
      '  k5: "x"',
      '  k6: "x"',
      '  k7: "x"',
      '  k8: "x"',
      'x-b: &b',
      '  a1: *a',
      '  a2: *a',
      '  a3: *a',
      '  a4: *a',
      '  a5: *a',
      '  a6: *a',
      '  a7: *a',
      '  a8: *a',
      'x-c: &c',
      '  b1: *b',
      '  b2: *b',
      '  b3: *b',
      '  b4: *b',
      '  b5: *b',
      '  b6: *b',
      '  b7: *b',
      '  b8: *b',
      'x-d: &d',
      '  c1: *c',
      '  c2: *c',
      '  c3: *c',
      '  c4: *c',
      '  c5: *c',
      '  c6: *c',
      '  c7: *c',
      '  c8: *c',
      'x-e: &e',
      '  d1: *d',
      '  d2: *d',
      '  d3: *d',
      '  d4: *d',
      '  d5: *d',
      '  d6: *d',
      '  d7: *d',
      '  d8: *d',
      'services:',
      '  app:',
      '    image: node:24',
    ].join('\n')

    const t1 = performance.now()
    assert.throws(
      () => parseComposeDocument(blockBomb, { env: {} }),
      (err: unknown) => err instanceof ComposeParseError && /budget|nodes|depth/i.test(err.message),
    )
    const elapsedBlockMs = performance.now() - t1
    assert.ok(elapsedBlockMs < 100, `block alias bomb should fail in <100ms, took ${elapsedBlockMs.toFixed(1)}ms`)

    // 3. Depth-only alias chain (> 16 levels)
    const depthLines = ['a0: &a0 [1]']
    for (let i = 1; i <= 20; i += 1) {
      depthLines.push(`a${i}: &a${i} [*a${i - 1}]`)
    }
    const t2 = performance.now()
    assert.throws(
      () => parseYamlSubset(depthLines.join('\n'), { env: {} }),
      (err: unknown) => err instanceof ComposeParseError && /depth/i.test(err.message),
    )
    const elapsedDepthMs = performance.now() - t2
    assert.ok(elapsedDepthMs < 100, `alias depth bomb should fail in <100ms, took ${elapsedDepthMs.toFixed(1)}ms`)
  })

  // ============================================================================
  // 4. H-39: Variant sweep path confinement, isFile(), and 256 KiB size cap
  // ============================================================================

  test('H-39: variant sweep path resolver rejects .. traversal, symlinks outside root, directories, and >256 KiB files', () => {
    const outer = tempDir('kovo-t1-h39-')
    try {
      const reposDir = join(outer, 'repos')
      const demoRepo = join(reposDir, 'demo-app')
      const otherRepo = join(reposDir, 'unmounted-repo')
      const srcDir = join(demoRepo, 'src')
      mkdirSync(srcDir, { recursive: true })
      mkdirSync(otherRepo, { recursive: true })

      const outsideSecret = join(outer, 'outside-secret.txt')
      writeFileSync(outsideSecret, 'db.query(secretToken)\n')
      writeFileSync(join(otherRepo, 'other.ts'), 'db.query(otherToken)\n')

      const validFile = join(srcDir, 'handler.ts')
      writeFileSync(validFile, 'export function run(x: string) { return db.query(x) }\n')

      const hugeFile = join(srcDir, 'huge.ts')
      writeFileSync(hugeFile, 'a'.repeat(VARIANT_SWEEP_MAX_FILE_BYTES + 1))

      // Symlink inside repo escaping to outer file and to /etc/passwd
      const escapeSymlink = join(srcDir, 'escape-link.ts')
      symlinkSync(outsideSecret, escapeSymlink)
      const etcSymlink = join(srcDir, 'etc-passwd-link.ts')
      symlinkSync('/etc/passwd', etcSymlink)

      // 1. Valid in-repo file succeeds
      const ok = resolveSafeVariantSweepLocation(reposDir, 'demo-app', 'src/handler.ts', ['/repos/demo-app'])
      assert.ok(ok, 'legitimate in-repo file must be accepted')
      assert.equal(ok.realPath.endsWith('/demo-app/src/handler.ts'), true)

      // 2. Relative `..` escapes rejected
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', '../../etc/passwd', ['/repos/demo-app']),
        null,
        '../../etc/passwd traversal must be rejected',
      )
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', '../../outside-secret.txt', ['/repos/demo-app']),
        null,
        'parent-dir escape must be rejected',
      )
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, '../../etc', 'passwd', ['/repos/demo-app']),
        null,
        'repo traversal must be rejected',
      )
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', '/etc/passwd', ['/repos/demo-app']),
        null,
        'absolute path must be rejected',
      )

      // 3. Symlink escapes outside repo root rejected via canonical realpath
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', 'src/escape-link.ts', ['/repos/demo-app']),
        null,
        'symlink escaping to outer file must be rejected',
      )
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', 'src/etc-passwd-link.ts', ['/repos/demo-app']),
        null,
        'symlink escaping to /etc/passwd must be rejected',
      )
      assert.equal(
        resolveSafeVariantSweepFile(demoRepo, escapeSymlink),
        null,
        'resolveSafeVariantSweepFile must reject symlink outside root',
      )

      // 4. Unmounted sibling repo rejected
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'unmounted-repo', 'other.ts', ['/repos/demo-app']),
        null,
        'unmounted repo must be rejected when mountedRepos list is enforced',
      )

      // 5. Directory rejected (stat.isFile() required)
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', 'src', ['/repos/demo-app']),
        null,
        'directory path must be rejected',
      )

      // 6. Oversized file (> 256 KiB) rejected
      assert.equal(
        resolveSafeVariantSweepLocation(reposDir, 'demo-app', 'src/huge.ts', ['/repos/demo-app']),
        null,
        'file exceeding 256 KiB cap must be rejected',
      )
    } finally {
      rmSync(outer, { recursive: true, force: true })
    }
  })

  test('H-39: runPostConfirmationVariantSweep ignores path-traversal & symlink-escape codeLocations and never reads outside repo root', async () => {
    const outer = tempDir('kovo-t1-h39-e2e-')
    const storeDir = join(outer, 'store')
    const reposDir = join(outer, 'repos')
    const demoRepo = join(reposDir, 'demo-app')
    const srcDir = join(demoRepo, 'src')
    mkdirSync(storeDir, { recursive: true })
    mkdirSync(srcDir, { recursive: true })

    const store = new Store(storeDir)
    try {
      // Secret file outside repo containing a call signature that also exists in sibling.ts
      const outsideSecret = join(outer, 'outside-secret.ts')
      writeFileSync(outsideSecret, 'export const leaked = secretVault.readAll(token)\n')
      writeFileSync(join(srcDir, 'sibling.ts'), 'export const s = secretVault.readAll(token)\n')
      symlinkSync(outsideSecret, join(srcDir, 'symlink-escape.ts'))

      const prevAllowLab = process.env.KOVO_ALLOW_LOCAL_LAB
      process.env.KOVO_ALLOW_LOCAL_LAB = '1'
      let runId: string
      try {
        const proj = store.createProject({
          requestId: randomUUID(),
          name: 'Variant Sweep Safety',
          seeds: ['http://127.0.0.1:4199'],
          environment: 'local-lab',
        })
        const created = store.createRun({
          requestId: randomUUID(),
          projectId: proj.id,
          goal: 'Verify variant sweep confinement',
          sourceMode: 'public',
          capabilityTier: 1,
          budgetUsd: 5,
          budgetRequests: 0,
          maxRpsPerOrigin: 3,
          workerConcurrency: 1,
          workerMaxTurns: 10,
        })
        runId = created.id
        store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
        const reviewRun = store.run(runId)
        const seedCand = reviewRun.candidates[0]!
        store.command({
          requestId: randomUUID(),
          runId,
          action: 'scope',
          assetIds: [seedCand.id],
          expectedScopeRevision: reviewRun.scopeRevision,
          consent: true,
          saveProject: false,
          capabilityTier: 1,
          approvalPolicy: 'auto_review',
          approvedPersonaIds: [],
          budgetUsd: 5,
          budgetRequests: 0,
          maxRpsPerOrigin: 3,
        })
      } finally {
        if (prevAllowLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
        else process.env.KOVO_ALLOW_LOCAL_LAB = prevAllowLab
      }

      const run = store.run(runId)
      const planner = new ExecReconPlanner({
        storage: store,
        broker: {} as never,
        backend: {} as never,
        approvedOriginsSet: (r: typeof run) => new Set(r.candidates.filter(c => r.approved.includes(c.id)).map(c => c.origin)),
      } as never)

      // Case A: traversal path `../../outside-secret.ts` — must NOT read outsideSecret and therefore must NOT discover sibling.ts
      await planner.runPostConfirmationVariantSweep(
        run,
        {
          id: 'finding-traversal',
          runId,
          replaySpecId: null,
          finding: {
            title: 'Traversal test finding',
            origin: 'http://127.0.0.1:4199',
            category: 'broken-access-control',
            codeLocations: [{ repo: 'demo-app', file: '../../outside-secret.ts', startLine: 1, endLine: 1 }],
          },
        } as never,
        reposDir,
        ['/repos/demo-app'],
      )
      assert.equal(
        store.listChainSteps(runId, run.goalRevision).length,
        0,
        'traversal path must never be read to seed variant sweep steps',
      )

      // Case B: symlink escape `src/symlink-escape.ts` — must NOT read outsideSecret
      await planner.runPostConfirmationVariantSweep(
        run,
        {
          id: 'finding-symlink',
          runId,
          replaySpecId: null,
          finding: {
            title: 'Symlink escape test finding',
            origin: 'http://127.0.0.1:4199',
            category: 'broken-access-control',
            codeLocations: [{ repo: 'demo-app', file: 'src/symlink-escape.ts', startLine: 1, endLine: 1 }],
          },
        } as never,
        reposDir,
        ['/repos/demo-app'],
      )
      assert.equal(
        store.listChainSteps(runId, run.goalRevision).length,
        0,
        'symlink pointing outside repo root must never be read',
      )

      // Case C: legitimate in-repo file DOES read call signature and finds in-repo sibling (while skipping symlink-escape.ts)
      writeFileSync(join(srcDir, 'primary.ts'), 'export const p = secretVault.readAll(token)\n')
      await planner.runPostConfirmationVariantSweep(
        run,
        {
          id: 'finding-legit',
          runId,
          replaySpecId: null,
          finding: {
            title: 'Legit in-repo finding',
            origin: 'http://127.0.0.1:4199',
            category: 'broken-access-control',
            codeLocations: [{ repo: 'demo-app', file: 'src/primary.ts', startLine: 1, endLine: 1 }],
          },
        } as never,
        reposDir,
        ['/repos/demo-app'],
      )
      const steps = store.listChainSteps(runId, run.goalRevision)
      assert.equal(steps.length, 1, 'legitimate in-repo finding should discover exactly 1 in-repo sibling (and skip symlink)')
      assert.ok(steps[0]!.title.includes('src/sibling.ts'))
    } finally {
      store.close()
      rmSync(outer, { recursive: true, force: true })
    }
  })

  // ============================================================================
  // 5. #621: crt.sh query params, incremental per-source streaming, sprawl collapse
  // ============================================================================

  test('#621: crt.sh uses exclude=expired&deduplicate=Y, onBatch streams incrementally before slow sources finish, and sprawl patterns collapse', async () => {
    // 1. Sprawl collapsing unit check
    const noisy = [
      'api.sprawl.example',
      'app.sprawl.example',
      'auth.sprawl.example',
      'admin.sprawl.example',
      'billing.sprawl.example',
      'oauth.sprawl.example',
      'www.sprawl.example',
      ...Array.from({ length: 50 }, (_, i) => `pr-${i + 1}.sprawl.example`),
      ...Array.from({ length: 40 }, (_, i) => `deploy-preview-${i + 1}.sprawl.example`),
      ...Array.from({ length: 30 }, (_, i) => `preview-${i + 1}.sprawl.example`),
      ...Array.from({ length: 40 }, (_, i) => `shard-${100 + i}.sprawl.example`),
    ]
    const collapsed = collapseSprawlCandidates(noisy, 'sprawl.example')
    for (const hi of ['api', 'app', 'auth', 'admin', 'billing', 'oauth', 'www']) {
      assert.ok(collapsed.includes(`${hi}.sprawl.example`), `high-signal host ${hi} must be preserved`)
    }
    assert.equal(collapsed.filter(h => /^pr-\d+\./.test(h)).length, 1, 'pr-* sprawl must collapse to 1 representative')
    assert.equal(collapsed.filter(h => /^deploy-preview-\d+\./.test(h)).length, 1, 'deploy-preview-* must collapse to 1')
    assert.equal(collapsed.filter(h => /^preview-\d+\./.test(h)).length, 1, 'preview-* must collapse to 1')
    assert.equal(collapsed.filter(h => /^shard-\d{3,}\./.test(h)).length, 1, 'shard-NNN must collapse to 1')

    // 2. Incremental per-source streaming + crt.sh URL params
    let crtUrlSeen = ''
    let releaseCrt!: () => void
    const crtGate = new Promise<void>(resolve => { releaseCrt = resolve })

    const streamingFetch: typeof fetch = async input => {
      const url = String(input)
      if (url.includes('crt.sh')) {
        crtUrlSeen = url
        await crtGate
        const entries = [
          ...Array.from({ length: 25 }, (_, i) => ({ name_value: `pr-${i + 1}.stream.example` })),
          { name_value: 'billing.stream.example\noauth.stream.example' },
        ]
        return new Response(JSON.stringify(entries), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (url.includes('certspotter')) {
        return new Response(JSON.stringify([{ dns_names: ['cs-fast.stream.example'] }]), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      }
      if (url.includes('hackertarget')) {
        return new Response('ht-fast.stream.example,93.184.216.10\n', { status: 200 })
      }
      return new Response('', { status: 404 })
    }

    const streamingDns: SubdomainDnsResolver = async host => {
      if (host.startsWith('kovo-nx-')) return { cnames: [], addresses: [] }
      if (
        host === 'api.stream.example' ||
        host === 'cs-fast.stream.example' ||
        host === 'ht-fast.stream.example' ||
        host === 'billing.stream.example' ||
        host === 'oauth.stream.example' ||
        /^pr-\d+\.stream\.example$/.test(host)
      ) {
        return { cnames: [], addresses: ['93.184.216.34'] }
      }
      return { cnames: [], addresses: [] }
    }

    const dir = tempDir('kovo-t1-stream-')
    const store = new Store(dir)
    try {
      const proj = store.createProject({
        requestId: randomUUID(),
        name: 'Stream App',
        seeds: ['https://stream.example'],
        environment: 'public',
      })
      const run = store.createRun({
        requestId: randomUUID(),
        projectId: proj.id,
        goal: 'Verify streaming discovery',
        sourceMode: 'public',
        capabilityTier: 1,
        budgetUsd: 5,
        budgetRequests: 0,
        maxRpsPerOrigin: 3,
        workerConcurrency: 1,
        workerMaxTurns: 10,
      })
      store.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })

      const batches: DiscoveredSubdomain[][] = []
      let sawFastSourcesBeforeCrt = false
      let persistedBeforeCrt = 0

      const discoveryPromise = runDiscoverySubdomainsForRun(store, run.id, {
        fetchImpl: streamingFetch,
        dnsResolver: streamingDns,
        retryDelayMs: 0,
        onBatch: batch => {
          batches.push(batch)
          const allSoFar = batches.flat().map(b => b.origin)
          if (
            allSoFar.includes('https://api.stream.example') &&
            allSoFar.includes('https://cs-fast.stream.example') &&
            allSoFar.includes('https://ht-fast.stream.example') &&
            !sawFastSourcesBeforeCrt
          ) {
            sawFastSourcesBeforeCrt = true
            persistedBeforeCrt = store.run(run.id).candidates.length
            releaseCrt()
          }
        },
      })

      // Safety fallback timer in case anything unexpectedly hung
      const safety = setTimeout(() => releaseCrt(), 2_000)
      safety.unref?.()
      const res = await discoveryPromise
      clearTimeout(safety)

      assert.equal(sawFastSourcesBeforeCrt, true, 'fast sources (dns_sweep, certspotter, hackertarget) must stream via onBatch BEFORE slow crt.sh completes')
      assert.ok(persistedBeforeCrt >= 4, `expected seed + fast sources persisted before crt.sh finished, got ${persistedBeforeCrt}`)
      assert.ok(crtUrlSeen.includes('exclude=expired'), `crt.sh URL must include exclude=expired: ${crtUrlSeen}`)
      assert.ok(crtUrlSeen.includes('deduplicate=Y'), `crt.sh URL must include deduplicate=Y: ${crtUrlSeen}`)

      // Verify crt.sh sprawl (25 pr-* hosts) collapsed to 1 while billing & oauth were preserved
      const origins = res.discovery.discovered.map(d => d.origin)
      assert.ok(origins.includes('https://billing.stream.example'))
      assert.ok(origins.includes('https://oauth.stream.example'))
      assert.equal(origins.filter(o => /^https:\/\/pr-\d+\./.test(o)).length, 1, 'pr-* CT sprawl must collapse to 1')
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v5-proof-tools.test.ts.
describe('retired proof-tools stub', () => {
  /**
   * Retirement contract for `src/server/proof-tools.ts` (Bucket-3 consolidation).
   *
   * The four legacy JSON-to-`http_chain` compilers (`prove_authz_read_diff`,
   * `prove_state_mutation_diff`, `prove_business_invariant`, `prove_canary_or_redirect`) were
   * superseded by `kovo_verify` (Layer-3 TypeScript SDK + independent transcript oracle +
   * ProofReceipt). `proof-tools.ts` remains only as a minimal type-only stub (`CompiledProof`).
   */

  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

  test('proof-tools.ts is retired to a minimal type-only stub with zero legacy compilers', () => {
    const src = readFileSync(join(repoRoot, 'src/server/proof-tools.ts'), 'utf8')
    const loc = src.split('\n').length
    assert.ok(loc <= 30, `retired proof-tools.ts must stay <= 30 LOC, got ${loc}`)
    assert.deepEqual([...proofTools.proofToolNames], [])
    assert.deepEqual(Object.keys(proofTools).sort(), ['proofToolNames'])
    for (const retired of [
      'proveAuthzReadDiff',
      'proveStateMutationDiff',
      'proveBusinessInvariant',
      'proveCanaryOrRedirect',
      'validateProofInput',
      'describeProofTools',
      'ProofCompileError',
    ]) {
      assert.equal(retired in proofTools, false, `${retired} must remain retired`)
    }
  })
})
