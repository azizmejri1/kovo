/**
 * Group suite: multi-hop briefs, grey-box discovery guidance, planner dedupe, and composite-receipt supersede.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-m2-brief-prompts.test.ts
 *   - tests/v8-m2-gb-discovery.test.ts
 *   - tests/v8-planner-dedupe.test.ts
 *   - tests/v8-supersede-and-grader.test.ts
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { translateFindings } from '../scripts/benchmark-realistic.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { CodeDataflowSlice } from '../src/server/discovery/graph/program-graph.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { Execution } from '../src/server/execution.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  type AssignmentBriefMultiHopContract,
  type AssignmentBriefRoute,
  buildAssignmentBriefPacket,
  buildMultiHopProofContract,
  isMultiHopBriefInput,
  MULTIHOP_MODE_A_TS_RECIPE,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  type ExecReconPlanner,
  normalizeConfirmedRouteTemplate,
  plannerDedupeTupleKey,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import {
  clearSkillsCache,
  loadSkill,
  MULTIHOP_CHAINS_SKILL,
  selectPreInjectionSkills,
} from '../src/server/runtime/tools/skills.ts'
import { findings, type ReplayProofReceiptRow } from '../src/server/storage/schema.ts'
import { type Assignment, type Run, Store } from '../src/server/store.ts'
import type {
  AgentScriptProofResult,
  V8CompositeProofBundle,
} from '../src/server/verify/script/agent-script-proof.ts'
import { extractCompositeReceipts } from './fixtures/multihop-compat/receipts.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'
import { eq } from 'drizzle-orm'

describe('multi-hop briefs, grey-box wiring, and prompt/skill recipe traps (formerly v8-m2-brief-prompts)', () => {
  /**
   * v8 M2 Stream C — Multi-Hop Briefs, Grey-Box Wiring & Prompt/Skill Recipe Trap Fixes.
   *
   * Pure behavioral regression suite (0 source-text regex assertions):
   *  1. Grey-Box Wave-1 `class_scan` / `business_logic` briefs receive the compact Mode-A
   *     `multiHopProofContract` whenever `codeSlice` (>= 2 hops or >= 2 mounts), multi-origin
   *     (`publicOrigins.length >= 2`), or CapabilityLedger sealed capabilities (`sealedCapabilityCount > 0`)
   *     are present, while single-origin single-hop briefs stay compact without it.
   *  2. `ExecReconPlanner.assignmentBriefForStep` wires multi-origin run candidates and live
   *     `CapabilityLedger` sealed capabilities into `buildAssignmentBrief` automatically.
   *  3. Recipe traps are eliminated across full/compact `buildMultiHopProofContract`, helper patterns,
   *     and `loadSkill('multihop-chains')`:
   *     - No hardcoded `terminalVulnClass: "dual_tenant_abac"` (explicit impact-class matching guidance).
   *     - No hardcoded benchmark/persona handles (`member_b`, `dual_member`, etc.); explicit SAME-actor
   *       ablation control requirement matching `toHop`.
   *     - All 4 `causalEdges.kind` enum literals present (`value_binding`, `derived_crypto_binding`,
   *       `state_transition_binding`, `async_pivot_binding`).
   *     - Single-script Mode-A rule (explore with `kovo_http`, never seal-only `kovo_verify`, run
   *       Hop 1..N + `ctx.chain(...).prove()` in ONE script) and low-privilege / dual-tenant persona rule.
   *  4. Zero v8 benchmark contamination across `src/server/**` and `src/skills/**`.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  function sampleCodeSlice(overrides: Partial<CodeDataflowSlice> = {}): CodeDataflowSlice {
    return {
      route: 'POST /api/v1/transfers',
      mounts: ['/api/v1'],
      methods: ['POST'],
      input: { body: ['amount', 'targetId'] },
      auth: 'guarded',
      guards: ['requireSession'],
      root: 'services/ledger/src/',
      hops: [
        { at: 'routes.ts:18', kind: 'route' },
        { at: 'services/transfer.ts:44' },
      ],
      sink: { at: 'services/transfer.ts:44', kind: 'db_query' },
      ...overrides,
    }
  }

  test('isMultiHopBriefInput unblocks Grey-Box class_scan/business_logic via codeSlice, multi-origin, or sealed capabilities', () => {
    // Single-origin single-hop class_scan stays non-multi-hop and omits multiHopProofContract.
    assert.equal(isMultiHopBriefInput({ missionKind: 'class_scan' }), false)
    assert.equal(
      isMultiHopBriefInput({
        missionKind: 'class_scan',
        publicOrigins: ['https://svc-a.example.test'],
        sealedCapabilityCount: 0,
        codeSlice: sampleCodeSlice({ hops: [{ at: 'routes.ts:10', kind: 'route' }] }),
      }),
      false,
    )
    const singlePacket = buildAssignmentBriefPacket({
      missionKind: 'class_scan',
      origin: 'https://svc-a.example.test',
      routes: [{ method: 'GET', path: '/api/items', riskScore: 50 }],
    })
    assert.ok(singlePacket.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
    assert.equal((JSON.parse(singlePacket.text) as { multiHopProofContract?: unknown }).multiHopProofContract, undefined)

    // Existing explicit multi-hop missions stay true.
    for (const missionKind of ['chain_step_2', 'multihop_chain', 'second_order'] as const) {
      assert.equal(isMultiHopBriefInput({ missionKind }), true)
    }

    // Trigger 1: Grey-Box codeSlice with >= 2 hops or >= 2 mounts.
    assert.equal(isMultiHopBriefInput({ missionKind: 'class_scan', codeSlice: sampleCodeSlice() }), true)
    assert.equal(
      isMultiHopBriefInput({
        missionKind: 'business_logic',
        codeSlice: sampleCodeSlice({ hops: [{ at: 'r.ts:1', kind: 'route' }], mounts: ['/v1', '/internal'] }),
      }),
      true,
    )

    // Multi-origin alone (>= 2 subdomains) MUST NOT auto-trigger multiHopProofContract on class_scan.
    assert.equal(
      isMultiHopBriefInput({
        missionKind: 'class_scan',
        publicOrigins: ['https://svc-a.example.test', 'https://svc-b.example.test'],
      }),
      false,
    )

    // Trigger 3: Run already has sealed capabilities in CapabilityLedger.
    assert.equal(
      isMultiHopBriefInput({
        missionKind: 'business_logic',
        sealedCapabilityCount: 1,
      }),
      true,
    )

    // Each Grey-Box trigger delivers compact multiHopProofContract within the 4 KB cap.
    const cases = [
      {
        label: 'class_scan + codeSlice',
        input: {
          missionKind: 'class_scan' as const,
          origin: 'https://svc-a.example.test',
          routes: [{ method: 'POST', path: '/api/v1/transfers', riskScore: 85 }],
          codeSlice: sampleCodeSlice(),
        },
        maxCap: ASSIGNMENT_BRIEF_MAX_BYTES,
      },
      {
        label: 'class_scan + sealedCapabilityCount',
        input: {
          missionKind: 'class_scan' as const,
          origin: 'https://svc-a.example.test',
          sealedCapabilityCount: 2,
          routes: [{ method: 'GET', path: '/api/v1/reports', riskScore: 80 }],
        },
        maxCap: ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
      },
    ]

    for (const c of cases) {
      const packet = buildAssignmentBriefPacket(c.input)
      assert.ok(packet.bytes <= c.maxCap, `${c.label}: ${packet.bytes} B exceeded ${c.maxCap} B`)
      const parsed = JSON.parse(packet.text) as { multiHopProofContract?: AssignmentBriefMultiHopContract }
      assert.ok(parsed.multiHopProofContract, `${c.label} must include multiHopProofContract`)
      assert.ok(parsed.multiHopProofContract.modeATsRecipe.length > 40)
      assert.ok(parsed.multiHopProofContract.continueChainRule.length > 20)
    }
  })

  test('Mode-A brief contracts and multihop-chains playbook eliminate dual_tenant_abac/member_b traps and teach all 4 edge kinds', () => {
    const full = buildMultiHopProofContract(false, {
      missionKind: 'multihop_chain',
      origin: 'https://svc.example.test',
      routes: [{ method: 'POST', path: '/api/exports/jobs', riskScore: 90 }],
    })
    const compact = buildMultiHopProofContract(true, {
      missionKind: 'class_scan',
      origin: 'https://svc.example.test',
      routes: [{ method: 'POST', path: '/api/exports/jobs', riskScore: 90 }],
      codeSlice: sampleCodeSlice(),
    })

    clearSkillsCache()
    const skill = loadSkill(MULTIHOP_CHAINS_SKILL)
    assert.ok(skill, 'multihop-chains skill must load')
    const playbook = skill!.content

    // Trap 1: Never hardcode terminalVulnClass: "dual_tenant_abac" or 'dual_tenant_abac' in recipes.
    assert.equal(MULTIHOP_MODE_A_TS_RECIPE.includes('terminalVulnClass: "dual_tenant_abac"'), false)
    assert.equal(compact.modeATsRecipe.includes('terminalVulnClass:"dual_tenant_abac"'), false)
    assert.equal(playbook.includes("terminalVulnClass: 'dual_tenant_abac'"), false)
    assert.equal(playbook.includes('terminalVulnClass: "dual_tenant_abac"'), false)
    for (const impactClass of [
      'broken_access_control',
      'privilege_escalation',
      'stale_privilege_use',
      'cross_tenant_export',
      'economic_conservation',
      'webhook_forgery',
    ]) {
      assert.ok(full.modeATsRecipe.includes(impactClass), `full recipe missing impact class ${impactClass}`)
      assert.ok(compact.modeATsRecipe.includes(impactClass), `compact recipe missing impact class ${impactClass}`)
    }

    // Trap 2: Zero hardcoded benchmark/real persona handles; ablation must use SAME actor as toHop.
    const combinedBriefText = [
      JSON.stringify(full),
      JSON.stringify(compact),
      playbook,
    ].join('\n')
    for (const forbidden of ['member_b', 'member_a', 'dual_member', 'revoked_or_demoted']) {
      assert.equal(combinedBriefText.includes(forbidden), false, `hardcoded persona "${forbidden}" leaked into brief/playbook`)
    }
    assert.ok(full.attackerOriginRule.includes('SAME actor'))
    assert.ok(compact.attackerOriginRule.includes('SAME actor'))
    assert.ok(playbook.toLowerCase().includes('same actor'))

    // Trap 3: All 4 valid causalEdges.kind literals appear in full recipe, compact recipe, and playbook.
    for (const edgeKind of [
      'value_binding',
      'derived_crypto_binding',
      'state_transition_binding',
      'async_pivot_binding',
    ]) {
      assert.ok(full.modeATsRecipe.includes(edgeKind), `full recipe missing causalEdges.kind ${edgeKind}`)
      assert.ok(compact.modeATsRecipe.includes(edgeKind), `compact recipe missing causalEdges.kind ${edgeKind}`)
      assert.ok(playbook.includes(edgeKind), `multihop-chains.md missing causalEdges.kind ${edgeKind}`)
    }

    // Trap 4: Single-script Mode-A rule + dual-tenant persona scope rule.
    assert.ok(full.continueChainRule.includes('kovo_http'))
    assert.ok(compact.continueChainRule.includes('kovo_http'))
    assert.ok(full.continueChainRule.includes('ctx.chain('))
    assert.ok(compact.continueChainRule.includes('ctx.chain('))
    assert.ok(full.attackerOriginRule.includes('non-admin tenant'))
    assert.ok(compact.attackerOriginRule.includes('non-admin tenant'))
    assert.ok(playbook.includes('kovo_http'))

    // Pre-injection excerpt stays strictly <= 1200 chars and includes key contract items.
    const preInjected = selectPreInjectionSkills({ lane: 'chain', limit: 2 })
    const mh = preInjected.find(s => s.name === MULTIHOP_CHAINS_SKILL)
    assert.ok(mh)
    assert.ok(mh!.excerpt.length <= 1200)
    assert.ok(mh!.excerpt.includes('CompositeProofReceipt'))
    assert.ok(mh!.excerpt.includes('kovo_http'))
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })

  test('buildAssignmentBriefPacket reduction preserves >= 2 personas and up to 2 linkedRoutes before last-resort trimming', () => {
    const input = {
      missionKind: 'class_scan' as const,
      origin: 'https://svc-a.example.test',
      routes: [
        { method: 'POST', path: '/api/v1/transfers', riskScore: 95 },
        { method: 'GET', path: '/api/v1/orders', riskScore: 80 },
        { method: 'GET', path: '/api/v1/health', riskScore: 10 },
      ],
      linkedRoutes: [
        { method: 'POST', path: '/api/v1/invites/redeem', riskScore: 92 },
        { method: 'POST', path: '/api/v1/admin/export', riskScore: 88 },
        { method: 'GET', path: '/api/v1/linked/extra-1', riskScore: 50 },
        { method: 'GET', path: '/api/v1/linked/extra-2', riskScore: 40 },
        { method: 'GET', path: '/api/v1/linked/extra-3', riskScore: 30 },
      ],
      personas: [
        { handle: 'actor_alpha', role: 'member (org_a)', harvestedIds: ['id-a-1', 'id-a-2', 'id-a-3', 'id-a-4', 'id-a-5'] },
        { handle: 'actor_beta', role: 'member (org_b)', harvestedIds: ['id-b-1', 'id-b-2', 'id-b-3', 'id-b-4'] },
        { handle: 'actor_gamma', role: 'viewer (org_c)', harvestedIds: ['id-c-1'] },
        { handle: 'actor_delta', role: 'guest (org_d)', harvestedIds: [] },
      ],
      baseline: {
        status: 200,
        topLevelKeys: Array.from({ length: 12 }, (_, i) => `baseline_field_key_${i}`),
        sampleNumericOrStateFields: Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`state_metric_${i}`, `val_${i}_padding`])),
      },
      alreadyConfirmedOnOrigin: Array.from({ length: 15 }, (_, i) => ({
        method: 'GET',
        path: `/api/v1/confirmed/route-${i}`,
        param: `param_${i}`,
        cwe: 'CWE-639',
        findingId: `fnd-${i}`,
      })),
      decoupledProofPipeline: true,
    }

    // Standard 1536B cap triggers reduction, shedding bulky baseline/confirmed/excess items while preserving >= 2 personas & 2 linkedRoutes.
    const standard = buildAssignmentBriefPacket(input, ASSIGNMENT_BRIEF_MAX_BYTES)
    assert.equal(standard.truncated, true)
    assert.ok(standard.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
    const parsedStd = JSON.parse(standard.text) as {
      linkedRoutes?: Array<{ path: string }>
      personas?: Array<{ handle: string }>
    }
    assert.equal(parsedStd.linkedRoutes?.length, 2, 'must preserve top 2 linkedRoutes under byte cap')
    assert.deepEqual(parsedStd.linkedRoutes?.map(r => r.path), ['/api/v1/invites/redeem', '/api/v1/admin/export'])
    assert.ok((parsedStd.personas?.length ?? 0) >= 2, 'must preserve at least 2 distinct personas under byte cap')

    // Extreme tight cap (320B) still obeys the hard byte cap by dropping linkedRoutes and trimming personas as a last resort.
    const extreme = buildAssignmentBriefPacket(input, 320)
    assert.equal(extreme.truncated, true)
    assert.ok(extreme.bytes <= 320, `expected <= 320 B, got ${extreme.bytes}`)
  })

  test('decoupledProofPipeline preserves hopCheckpoint continuity (verifiedHops, capabilityHandles, nextGoal, workflowNotebook) while omitting legacy contracts', () => {
    const packet = buildAssignmentBriefPacket({
      missionKind: 'chain_step_2',
      origin: 'https://svc-a.example.test',
      publicOrigins: ['https://svc-a.example.test', 'https://svc-b.example.test'],
      routes: [
        { method: 'POST', path: '/api/v1/tokens/exchange', riskScore: 95 },
        { method: 'GET', path: '/api/v1/exports/download', riskScore: 92 },
      ],
      hopCheckpoint: {
        schema: 'v8.hop_checkpoint.v1',
        branchKey: 'branch-decoupled-1',
        depth: 2,
        doNotRediscover: true,
        capabilityHandles: ['cap:hop_1:scoped_tok'],
        verifiedHops: [
          { hop: 1, receiptId: 'rcpt-1', capId: 'cap:hop_1:scoped_tok', service: 'svc-a', surface: '/api/v1/tokens/exchange' },
        ],
        nextGoal: {
          endpoint: '/api/v1/exports/download',
          method: 'GET',
          service: 'svc-b',
          goal: 'Redeem cap:hop_1:scoped_tok on svc-b export download',
        },
        workflowNotebook: {
          discoveredRoutes: ['POST /api/v1/tokens/exchange', 'GET /api/v1/exports/download'],
          triedRecipes: ['POST /api/v1/tokens/exchange [actor_low] -> 200'],
          verifiedHypotheses: ['Token exchange mints cross-service capability'],
        },
      },
      proofObligation: {
        route: 'GET /api/v1/exports/download',
        method: 'GET',
        deliverable: 'cross-tenant download proof',
      },
      sealedCapabilityCount: 1,
      decoupledProofPipeline: true,
    })

    assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE)
    const parsed = JSON.parse(packet.text) as {
      hopCheckpoint?: {
        schema?: string
        doNotRediscover?: boolean
        capabilityHandles?: string[]
        verifiedHops?: Array<{ hop: number; capId?: string }>
        nextGoal?: { endpoint?: string; goal?: string }
        workflowNotebook?: { discoveredRoutes?: string[]; triedRecipes?: string[]; verifiedHypotheses?: string[] }
      }
      multiHopProofContract?: unknown
      proofObligation?: unknown
      coverageContract?: unknown
    }

    assert.ok(parsed.hopCheckpoint, 'decoupled brief must preserve hopCheckpoint across rounds')
    assert.equal(parsed.hopCheckpoint.schema, 'v8.hop_checkpoint.v1')
    assert.equal(parsed.hopCheckpoint.doNotRediscover, true)
    assert.deepEqual(parsed.hopCheckpoint.capabilityHandles, ['cap:hop_1:scoped_tok'])
    assert.equal(parsed.hopCheckpoint.verifiedHops?.length, 1)
    assert.equal(parsed.hopCheckpoint.nextGoal?.endpoint, '/api/v1/exports/download')
    assert.ok(parsed.hopCheckpoint.workflowNotebook?.discoveredRoutes?.includes('POST /api/v1/tokens/exchange'))
    assert.ok(parsed.hopCheckpoint.workflowNotebook?.triedRecipes?.includes('POST /api/v1/tokens/exchange [actor_low] -> 200'))
    assert.equal(parsed.multiHopProofContract, undefined, 'legacy multiHopProofContract must stay omitted in decoupled mode')
    assert.equal(parsed.proofObligation, undefined, 'legacy proofObligation must stay omitted in decoupled mode')
    assert.equal(parsed.coverageContract, undefined, 'legacy coverageContract must stay omitted in decoupled mode')
  })
})

describe('grey-box discovery and multi-hop guidance (formerly v8-m2-gb-discovery)', () => {
  /**
   * v8 M2 Grey-Box Discovery & Multi-Hop Guidance Tests.
   *
   * Pure behavioral regression suite covering:
   *  1. Cross-origin `publicOrigins` + sibling routes + sibling `resourceSamples` rendered in
   *     Grey-Box `AssignmentBrief` (`assignment-brief.ts`, `exec-recon-planner.ts`), strictly
   *     within the 4 KB brief cap.
   *  3. Generic (zero v8 contamination) brief/playbook guidance enforcing:
   *     - Push to terminal impact (never stop at intermediate invite/token/metadata/role-write hops)
   *     - Attacker/low-priv persona ONLY for discovery & attack hops (no victim/owner/admin shortcuts)
   *     - Dual-tenant base persona class selection (`dual_tenant_abac`, never unmapped `cross_tenant_data_access`).
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  test('1a. buildAssignmentBriefPacket serializes publicOrigins and multi-origin routes within budget', () => {
    const originA = 'https://portal.example.test'
    const originB = 'https://idp.example.test'
    const originC = 'https://exports.example.test'

    // Single-origin brief omits publicOrigins and stays <= 1.5 KB.
    const single = buildAssignmentBriefPacket({
      missionKind: 'class_scan',
      origin: originA,
      publicOrigins: [originA],
      routes: [{ method: 'GET', path: '/api/items', riskScore: 60 }],
    })
    assert.ok(single.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
    const parsedSingle = JSON.parse(single.text) as { publicOrigins?: string[]; routes: AssignmentBriefRoute[] }
    assert.equal(parsedSingle.publicOrigins, undefined, 'single-origin brief must omit publicOrigins')

    // Multi-origin brief serializes publicOrigins and preserves routes across EVERY approved origin.
    const multiRoutes: AssignmentBriefRoute[] = []
    for (let i = 1; i <= 5; i += 1) {
      multiRoutes.push({ origin: originA, method: 'POST', path: `/api/a/route-${i}`, riskScore: 95 - i })
      multiRoutes.push({ origin: originB, method: 'POST', path: `/api/b/route-${i}`, riskScore: 80 - i })
      multiRoutes.push({ origin: originC, method: 'GET', path: `/api/c/route-${i}`, riskScore: 70 - i })
    }
    const multi = buildAssignmentBriefPacket({
      missionKind: 'class_scan',
      origin: originA,
      publicOrigins: [originA, originB, originC],
      routes: multiRoutes,
    })
    assert.ok(
      multi.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
      `multi-origin brief exceeded 4 KB cap: ${multi.bytes} B`,
    )
    const parsedMulti = JSON.parse(multi.text) as {
      origin: string
      publicOrigins?: string[]
      routes: AssignmentBriefRoute[]
    }
    assert.deepEqual(parsedMulti.publicOrigins, [originA, originB, originC])
    const representedOrigins = new Set(parsedMulti.routes.map(r => r.origin))
    assert.equal(representedOrigins.has(originA), true, 'must include routes for originA')
    assert.equal(representedOrigins.has(originB), true, 'must include routes for sibling originB')
    assert.equal(representedOrigins.has(originC), true, 'must include routes for sibling originC')
    // Round-robin interleaving places top route of each origin near the front.
    assert.deepEqual(
      parsedMulti.routes.slice(0, 3).map(r => r.origin),
      [originA, originB, originC],
    )
  })

  test('3. Brief contract and multihop-chains skill enforce terminal impact, attacker-only personas, dual-tenant classes, and zero v8 contamination', () => {
    const full = buildMultiHopProofContract(false, {
      missionKind: 'multihop_chain',
      origin: 'https://svc.example.test',
      routes: [{ method: 'POST', path: '/api/v1/exports', riskScore: 90 }],
    })
    const compact = buildMultiHopProofContract(true, {
      missionKind: 'class_scan',
      origin: 'https://svc.example.test',
      publicOrigins: ['https://svc.example.test', 'https://idp.example.test'],
    })
    clearSkillsCache()
    const skill = loadSkill(MULTIHOP_CHAINS_SKILL)
    assert.ok(skill, 'multihop-chains skill must load')

    const surfaces = [
      { name: 'full contract', text: JSON.stringify(full) },
      { name: 'compact contract', text: JSON.stringify(compact) },
      { name: 'multihop-chains.md', text: skill!.content },
    ]
    for (const surface of surfaces) {
      assert.match(surface.text, /terminalHopId/, `${surface.name} must instruct chaining to terminalHopId`)
      assert.match(surface.text, /privileged|victim\/owner\/admin/i, `${surface.name} must reserve privileged personas for controls`)
      assert.doesNotMatch(surface.text, /cross_tenant_data_access/, `${surface.name} must NOT mention unmapped cross_tenant_data_access`)
      assert.match(surface.text, /arm(?:\\?["'])?\s*:\s*\\?["']control\\?["']/, `${surface.name} must explicitly show { arm: "control" } for negative controls`)
    }
    for (const contractSurface of surfaces.slice(0, 2)) {
      assert.match(contractSurface.text, /dual_tenant_abac/, `${contractSurface.name} must mention dual_tenant_abac for dual-tenant chains`)
      assert.match(contractSurface.text, /own[- ]tenant/i, `${contractSurface.name} must forbid proving own-tenant resource reads`)
    }
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })

  test('4. Phase-0 discovery prefers low-privilege personas and never escalates to owner/admin on non-root seed/API endpoints', async t => {
    const requestsSeen: Array<{ path: string; auth: string }> = []
    const srv = createServer((req, res) => {
      const urlPath = (req.url ?? '/').split('?')[0] || '/'
      const auth = String(req.headers.authorization ?? '')
      requestsSeen.push({ path: urlPath, auth })
      if (urlPath === '/') {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end('<html><body><a href="/api/routes">Routes</a></body></html>')
        return
      }
      if (urlPath === '/api/routes' || urlPath === '/config.json' || urlPath === '/openapi.json') {
        if (auth === 'Bearer owner-tok' || auth === 'Bearer admin-tok') {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ secretAdminRoutes: ['/api/admin/export'] }))
          return
        }
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      res.writeHead(404, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'not found' }))
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(r => { srv.closeAllConnections(); srv.close(() => r()) }))
    await once(srv, 'listening')
    const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`

    const { storage } = makeStore(t, 'kovo-v8-m2-phase0-priv-')
    const setup = await setupApprovedRun(storage, { seeds: [origin], budgetRequests: 400 })
    const grant = makeLabGrant(origin, { tier: 2 })
    grant.personas = new Map([
      ['owner_a', { id: 'p-owner', handle: 'owner_a', roleLabel: 'owner (org_a)', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'owner-tok', canaryMarkers: [] }],
      ['admin_a', { id: 'p-admin', handle: 'admin_a', roleLabel: 'admin (org_a)', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'admin-tok', canaryMarkers: [] }],
      ['member_b', { id: 'p-member', handle: 'member_b', roleLabel: 'member (org_b)', originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: 'member-tok', canaryMarkers: [] }],
    ])

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
      storage,
      runId: setup.runId,
      scopeRevision: setup.run.scopeRevision,
      tier: 2,
      origins: [origin],
      // Intentionally pass high-priv personas first to verify Phase-0 sorts low-priv first internally.
      personas: ['owner_a', 'admin_a', 'member_b'],
      budgetRequests: 400,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      signal: AbortSignal.timeout(15_000),
    }))

    const nonRootPrivileged = requestsSeen.filter(
      r => r.path !== '/' && (r.auth === 'Bearer owner-tok' || r.auth === 'Bearer admin-tok'),
    )
    assert.deepEqual(
      nonRootPrivileged,
      [],
      `Phase-0 must never escalate to owner/admin personas on non-root endpoints, saw: ${JSON.stringify(nonRootPrivileged)}`,
    )
    assert.equal(
      requestsSeen.some(r => r.path === '/api/routes' && r.auth === 'Bearer member-tok'),
      true,
      'Phase-0 must probe non-root endpoints using low-privilege persona member_b',
    )
  })
})

describe('zero-recall-loss planner dedupe (formerly v8-planner-dedupe)', () => {
  /**
   * v8 planner dedupe — zero-recall-loss redundant planner suppression tests.
   *
   * Covers every positive suppression AND every negative zero-recall-loss invariant across:
   *   1. `alreadyConfirmedRefs` exposure of host-verified `CompositeProofReceipt` hop/terminal routes;
   *   2. `plannerDedupeTupleKey` normalization of concrete IDs and category families.
   *
   * All fixtures are 100% synthetic (no benchmark/app/route/seed literals).
   */

  const ORIGIN_A = 'https://alpha.example.invalid'
  const ORIGIN_B = 'https://beta.example.invalid'

  function plannerOf(execution: Execution): ExecReconPlanner {
    return (execution as unknown as { reconPlanner: ExecReconPlanner }).reconPlanner
  }

  function makeWorker(storage: Store, run: Run, origin = ORIGIN_A): Assignment {
    const asset = run.candidates.find(c => c.origin === origin) ?? run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'planner-dedupe-test', 'test worker', {
      sourceOrigins: [origin],
    })
    return storage.updateWorker(worker.id, { status: 'running', lease: randomUUID() })!
  }

  function addConfirmedFindingWithSpec(input: {
    storage: Store
    run: Run
    worker: Assignment
    origin: string
    endpoint: string
    method?: string
    category: Finding['category']
    cwe?: string
    title?: string
    proofReceipt?: Record<string, unknown> | null
  }): string {
    const findingId = `fnd-${randomUUID().slice(0, 8)}`
    const method = input.method ?? 'GET'
    const asset = input.run.candidates.find(c => c.origin === input.origin) ?? input.run.candidates[0]!
    const spec = {
      kind: 'http_chain',
      title: input.title ?? `Confirmed ${input.category} on ${input.endpoint}`,
      category: input.category,
      cwe: input.cwe ?? 'CWE-639',
      severity: 'high',
      severityRationale: 'Verified differential proof.',
      impact: 'Unauthorized cross-tenant access.',
      remediation: 'Enforce strict tenant authorization checks.',
      recheckInstructions: 'Replay the control vs. probe differential.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
      expectedImpactEvents: ['invariant_violation'],
      steps: [{
        id: 'probe',
        role: 'probe',
        description: 'Probe step',
        expectedStatus: 200,
        request: { origin: input.origin, method, pathAndQuery: input.endpoint, followRedirects: false },
      }],
    } as unknown as DeclarativeReplaySpec
    const specRow = input.storage.createReplaySpec(
      input.run,
      input.worker,
      findingId,
      spec,
      [input.origin],
      {
        initialAttemptCount: 1,
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          controlPassed: true,
          assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
          stepStatuses: [{ id: 'probe', role: 'probe', status: 200, bodyLen: 42 }],
          retriesRemaining: 0,
        },
        ...(input.proofReceipt
          ? {
              proof: {
                replaySpecId: '',
                findingId,
                verdict: 'confirmed',
                runtime: 'ts',
                scriptSha256: 'a'.repeat(64),
                artifactId: `art-${randomUUID().slice(0, 8)}`,
                receipt: input.proofReceipt as unknown as ReplayProofReceiptRow,
                createdAt: Date.now(),
              },
            }
          : {}),
      },
    )
    const finding: Finding = {
      id: findingId,
      title: input.title ?? `Confirmed ${input.category} on ${input.endpoint}`,
      severity: 'high',
      category: input.category,
      cwe: input.cwe ?? 'CWE-639',
      origin: input.origin,
      status: 'confirmed',
      reason: `Verified finding at ${method} ${input.endpoint}`,
      remediation: 'Enforce strict tenant authorization checks.',
      evidenceIds: [],
      replaySpecId: specRow.id,
      scopeRevision: input.run.scopeRevision,
      confidence: 'high',
      verification: 'Zero-LLM http_chain inline replay verdict: confirmed',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
    }
    const saved = input.storage.upsertChainFinding(input.run, asset.id, finding, specRow.id, [input.origin])
    assert.equal(saved.status, 'confirmed', 'fixture finding must persist as confirmed')
    return findingId
  }

  function makeCompositeProofReceipt(input: {
    origin: string
    hops: Array<{ hopId: string; origin?: string; method?: string; pathAndQuery: string; param?: string }>
    terminalHopId?: string
    terminalVulnClass?: string
    terminalEndpoint?: string
    verifiedMode?: 'confirmed_true' | 'ok_true' | 'confirmed_false' | 'ok_false'
  }): Record<string, unknown> {
    const terminalHopId = input.terminalHopId ?? input.hops[input.hops.length - 1]!.hopId
    const terminalHop = input.hops.find(h => h.hopId === terminalHopId) ?? input.hops[input.hops.length - 1]!
    const mode = input.verifiedMode ?? 'confirmed_true'
    const verified = mode === 'confirmed_true' || mode === 'ok_true'
    const verification = mode === 'ok_true' || mode === 'ok_false'
      ? { ok: verified, vulnClass: input.terminalVulnClass ?? 'cross_tenant_chain' }
      : {
          confirmed: verified,
          vulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
          rule: 'composite:fresh_clean_replay',
          reason: verified ? 'verified' : 'rejected',
          observed: '2-hop composite',
          expected: 'verified composite',
        }
    return {
      receipt: {
        vulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
        target: {
          origin: terminalHop.origin ?? input.origin,
          method: terminalHop.method ?? 'GET',
          pathAndQuery: terminalHop.pathAndQuery,
        },
        exchangeIds: ['ex-1', 'ex-2'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Multi-hop chain proven.',
      },
      verification,
      compositeReceipt: {
        chainId: `chain-${randomUUID().slice(0, 8)}`,
        terminalVulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
        hops: input.hops.map(h => ({
          hopId: h.hopId,
          surface: 'http',
          target: {
            origin: h.origin ?? input.origin,
            ...(h.method ? { method: h.method } : {}),
            pathAndQuery: h.pathAndQuery,
            ...(h.param ? { param: h.param } : {}),
          },
          exchangeIds: ['ex-1'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Hop ${h.hopId}`,
          producedCapabilities: [],
          consumedCapabilities: [],
        })),
        causalEdges: [],
        terminalImpact: {
          terminalHopId,
          claimedImpact: 'Cross-tenant impact proven.',
          preChainControlExchangeIds: [],
          postChainReadbackExchangeIds: [],
        },
        replayMode: 'fresh_clean_replay',
      },
      ...(mode === 'confirmed_true' || mode === 'confirmed_false'
        ? {
            compositeVerification: {
              confirmed: verified,
              chainId: 'chain-1',
              terminalVulnClass: input.terminalVulnClass ?? 'cross_tenant_chain',
              replayMode: 'fresh_clean_replay',
              modeBVerified: verified,
              hopCount: input.hops.length,
              verifiedEdges: [],
              reason: verified ? 'ok' : 'failed',
              ...(input.terminalEndpoint ? { terminalEndpoint: input.terminalEndpoint } : {}),
            },
          }
        : {}),
    }
  }

  // ============================================================================
  // 1. alreadyConfirmedRefs exposes verified CompositeProofReceipt hop/terminal routes
  // ============================================================================

  test('alreadyConfirmedRefs exposes verified CompositeProofReceipt hop & terminal endpoints with hasCompositeReceipt=true', async (t) => {
    const { storage } = makeStore(t, 'kovo-v8-dedupe-comp-')
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_A, ORIGIN_B], tier: 2 })
    const run = storage.run(runId)
    const worker = makeWorker(storage, run, ORIGIN_A)

    // 1a. Verified composite receipt (compositeVerification.confirmed === true) with 2 hops + terminalEndpoint
    addConfirmedFindingWithSpec({
      storage,
      run,
      worker,
      origin: ORIGIN_A,
      endpoint: '/api/v1/exports/exp_101',
      method: 'GET',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      proofReceipt: makeCompositeProofReceipt({
        origin: ORIGIN_A,
        hops: [
          { hopId: 'hop_1', origin: ORIGIN_A, method: 'POST', pathAndQuery: '/api/v1/notes/note_42', param: 'body' },
          { hopId: 'hop_2', origin: ORIGIN_B, method: 'GET', pathAndQuery: '/api/v1/render/rpt_77?view=full' },
        ],
        terminalHopId: 'hop_2',
        terminalEndpoint: 'GET /api/v1/downloads/dl_88',
        verifiedMode: 'confirmed_true',
      }),
    })

    // 1b. Verified composite receipt via `verification.ok === true`
    addConfirmedFindingWithSpec({
      storage,
      run,
      worker,
      origin: ORIGIN_A,
      endpoint: '/api/v1/webhooks/wh_55',
      method: 'POST',
      category: 'cors-client-side',
      cwe: 'CWE-79',
      proofReceipt: makeCompositeProofReceipt({
        origin: ORIGIN_A,
        hops: [
          { hopId: 'hop_a', origin: ORIGIN_A, method: 'POST', pathAndQuery: '/api/v1/comments/cmt_12' },
          { hopId: 'hop_b', origin: ORIGIN_A, method: 'GET', pathAndQuery: '/api/v1/preview/prv_19' },
        ],
        verifiedMode: 'ok_true',
      }),
    })

    // 1c. Unverified composite receipt (confirmed === false) -> MUST NOT set hasCompositeReceipt or leak hops
    addConfirmedFindingWithSpec({
      storage,
      run,
      worker,
      origin: ORIGIN_A,
      endpoint: '/api/v1/unverified/uv_1',
      method: 'GET',
      category: 'broken-access-control',
      proofReceipt: makeCompositeProofReceipt({
        origin: ORIGIN_A,
        hops: [
          { hopId: 'hop_u1', origin: ORIGIN_A, method: 'POST', pathAndQuery: '/api/v1/unverified-hop/uh_9' },
        ],
        verifiedMode: 'confirmed_false',
      }),
    })

    // 1d. Plain single-hop finding -> MUST NOT set hasCompositeReceipt
    addConfirmedFindingWithSpec({
      storage,
      run,
      worker,
      origin: ORIGIN_A,
      endpoint: '/api/v1/single/s_100',
      method: 'GET',
      category: 'broken-access-control',
      proofReceipt: null,
    })

    const execution = new Execution(storage)
    t.after(() => execution.stop())
    const refs = plannerOf(execution).alreadyConfirmedRefs(storage.run(runId), 100)

    const compRoutes = new Set(refs
      .filter(r => r.hasCompositeReceipt)
      .map(r => `${r.origin}\u0000${normalizeConfirmedRouteTemplate(r.path)}`))
    assert.ok(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/notes/:id`), 'hop 1 normalized route must be exposed as composite')
    assert.ok(compRoutes.has(`${ORIGIN_B}\u0000/api/v1/render/:id`), 'cross-origin hop 2 normalized route must be exposed as composite')
    assert.ok(compRoutes.has(`${ORIGIN_B}\u0000/api/v1/downloads/:id`), 'terminalEndpoint must be exposed as composite')
    assert.ok(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/comments/:id`), 'verification.ok===true hop must be exposed as composite')
    assert.ok(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/preview/:id`), 'verification.ok===true terminal hop must be exposed as composite')

    assert.equal(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/unverified/:id`), false, 'unverified composite must NOT mark route as composite')
    assert.equal(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/unverified-hop/:id`), false, 'unverified composite hops must NOT leak')
    assert.equal(compRoutes.has(`${ORIGIN_A}\u0000/api/v1/single/:id`), false, 'single-hop finding must NOT set hasCompositeReceipt')

    const singleRef = refs.find(r => normalizeConfirmedRouteTemplate(r.path) === '/api/v1/single/:id')
    assert.ok(singleRef, 'single-hop finding is still exposed in alreadyConfirmedRefs')
    assert.equal(singleRef.hasCompositeReceipt, undefined)
  })

  // ============================================================================
  // 2. Pure key normalization sanity check
  // ============================================================================

  test('plannerDedupeTupleKey normalizes concrete IDs and category families cleanly', () => {
    assert.equal(
      plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_123?expand=items', 'broken-access-control'),
      `${ORIGIN_A}\u0000/api/v1/orders/:id\u0000authz`,
    )
    assert.equal(
      plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_456', 'bola'),
      `${ORIGIN_A}\u0000/api/v1/orders/:id\u0000authz`,
    )
    assert.notEqual(
      plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_123', 'broken-access-control'),
      plannerDedupeTupleKey(ORIGIN_A, '/api/v1/orders/ord_123', 'injection-input'),
    )
    assert.equal(plannerDedupeTupleKey(ORIGIN_A, '/', 'broken-access-control'), null)
  })
})

describe('superset composite receipt supersedes partial-hop findings (formerly v8-supersede-and-grader)', () => {
  /**
   * P0 M2 Precision & Grader Accuracy tests:
   *  1. `src/server/exec-verify.ts`: Superseding earlier partial-hop / single-hop confirmed findings
   *     when a superset multi-hop `CompositeProofReceipt` confirms, while preserving unrelated,
   *     terminal-only, method-mismatched, cross-host, already-superseded, and floor-provenance rows.
   *  (The `benchmarks/multihop-saas/run.ts` grader guards were retired with the suite in Benchmarks v2 P2.)
   */

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-supersede-grader-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  type PersistFn = (input: {
    run: ReturnType<Store['run']>
    assignment: ReturnType<Store['makeWorker']>
    script: string
    runtime: 'ts'
    title?: string
    proof: AgentScriptProofResult
    secrets: readonly []
  }) => { findingId: string; replaySpecId: string; receiptId: string | null }

  function persistViaExecution(execution: Execution): PersistFn {
    const { verifier } = execution as unknown as { verifier: { persistAgentScriptProof: PersistFn } }
    return verifier.persistAgentScriptProof.bind(verifier)
  }

  function makeAttemptReport(attempt: 1 | 2, digest: string) {
    return {
      attempt,
      nonce: `nonce-${digest}`,
      exitCode: 0,
      durationMs: 10,
      oraclePassed: true,
      failures: [],
      claimCount: 1,
      exchangeCount: 2,
      transcriptDigest: digest,
      signaturesValid: true,
      causal: [],
      title: null,
      nonceMismatch: false,
      rejectedBy: null,
      missingEvidence: [],
      transcriptSummary: [],
    }
  }

  function makeSingleHopProof(opts: {
    origin: string
    endpoint: string
    method?: string
    vulnClass?: string
    exchangePrefix: string
    claimTitle: string
  }): AgentScriptProofResult {
    const method = opts.method ?? 'POST'
    const vulnClass = opts.vulnClass ?? 'authorization'
    const ctrlId = `${opts.exchangePrefix}-ctrl`
    const probeId = `${opts.exchangePrefix}-probe`
    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Two fresh runs confirmed the single-hop receipt.',
        attempts: [
          makeAttemptReport(1, `s1-${opts.exchangePrefix}`),
          makeAttemptReport(2, `s2-${opts.exchangePrefix}`),
        ],
        disagreements: [],
        claimTitle: opts.claimTitle,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: [
        {
          exchangeId: ctrlId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 403,
          durationMs: 3,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"error":"forbidden"}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
        {
          exchangeId: probeId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 200,
          durationMs: 5,
          personaHandle: 'member_a',
          sessionRole: 'probe',
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
      ],
      receipt: {
        receipt: {
          vulnClass,
          target: {
            origin: opts.origin,
            method,
            pathAndQuery: opts.endpoint,
          },
          exchangeIds: [ctrlId, probeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Single-hop control bypassed.',
        },
        verification: {
          confirmed: true,
          vulnClass,
          rule: 'auth_bypass',
          reason: 'Cross-tenant access succeeded.',
          observed: '200 OK',
          expected: '403 Forbidden',
        },
      },
      compositeReceipt: null,
      vulnClass,
      transcriptDigests: [`s1-${opts.exchangePrefix}`, `s2-${opts.exchangePrefix}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.claimTitle,
      severity: 'medium',
      description: 'Single-hop proof.',
    }
  }

  function makeCompositeProof(opts: {
    chainId: string
    terminalVulnClass?: string
    hops: Array<{ hopId: string; origin: string; method: string; pathAndQuery: string; exchangeId: string }>
    terminalHopId?: string
    claimTitle: string
    severity?: 'low' | 'medium' | 'high' | 'critical'
  }): AgentScriptProofResult {
    const terminalVulnClass = opts.terminalVulnClass ?? 'dual_tenant_abac'
    const terminalHop = opts.hops.find(h => h.hopId === opts.terminalHopId) ?? opts.hops[opts.hops.length - 1]!
    const ctrlId = `${opts.chainId}-ctrl`
    const readbackId = `${opts.chainId}-rb`

    const compositeReceipt: V8CompositeProofBundle = {
      receipt: {
        chainId: opts.chainId,
        terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        hops: opts.hops.map(h => ({
          hopId: h.hopId,
          surface: 'http',
          target: {
            origin: h.origin,
            method: h.method,
            pathAndQuery: h.pathAndQuery,
          },
          exchangeIds: [h.exchangeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Hop ${h.hopId} delta`,
          producedCapabilities: [],
          consumedCapabilities: [],
        })),
        causalEdges: [],
        terminalImpact: {
          terminalHopId: terminalHop.hopId,
          claimedImpact: 'Confirmed multi-hop terminal impact.',
          summary: 'Confirmed multi-hop terminal impact.',
          terminalExchangeId: terminalHop.exchangeId,
          oracleFamily: terminalVulnClass as V8CompositeProofBundle['receipt']['terminalImpact']['oracleFamily'],
          preChainControlExchangeIds: [ctrlId],
          postChainReadbackExchangeIds: [readbackId],
        },
      },
      verification: {
        confirmed: true,
        chainId: opts.chainId,
        terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        modeBVerified: false,
        hopCount: opts.hops.length,
        verifiedEdges: [],
        reason: 'Composite chain verified.',
        terminalOracleFamily: terminalVulnClass,
        terminalEndpoint: terminalHop.pathAndQuery,
      },
      hopActors: Object.fromEntries(opts.hops.map(h => [h.hopId, 'member_a'])),
    }

    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Two fresh script runs confirmed composite proof.',
        attempts: [
          makeAttemptReport(1, `c1-${opts.chainId}`),
          makeAttemptReport(2, `c2-${opts.chainId}`),
        ],
        disagreements: [],
        claimTitle: opts.claimTitle,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: [
        {
          exchangeId: ctrlId,
          op: 'http',
          method: terminalHop.method,
          pathAndQuery: terminalHop.pathAndQuery,
          origin: terminalHop.origin,
          status: 403,
          durationMs: 3,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"error":"forbidden"}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
        ...opts.hops.map((h, idx) => ({
          exchangeId: h.exchangeId,
          op: 'http' as const,
          method: h.method,
          pathAndQuery: h.pathAndQuery,
          origin: h.origin,
          status: 200,
          durationMs: 5 + idx,
          personaHandle: 'member_a',
          sessionRole: h.hopId === terminalHop.hopId ? 'probe' as const : 'control' as const,
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        })),
        {
          exchangeId: readbackId,
          op: 'http',
          method: 'GET',
          pathAndQuery: terminalHop.pathAndQuery,
          origin: terminalHop.origin,
          status: 200,
          durationMs: 2,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
      ],
      receipt: null,
      compositeReceipt,
      vulnClass: terminalVulnClass,
      transcriptDigests: [`c1-${opts.chainId}`, `c2-${opts.chainId}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.claimTitle,
      severity: opts.severity ?? 'high',
      description: 'Verified composite proof.',
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Supersession in src/server/exec-verify.ts
  // ---------------------------------------------------------------------------

  test('superset CompositeProofReceipt supersedes earlier single-hop and partial-hop findings via supersededByFindingId', async (t) => {
    const origin = 'http://127.0.0.1:4201'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Worker', 'Verify chain findings')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    // (a) Single-hop finding on upstream step 2 (POST /v1/tokens/exchange)
    const fSingle = persist({
      run,
      assignment: worker,
      script: '// single-hop proof',
      runtime: 'ts',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/tokens/exchange',
        method: 'POST',
        exchangePrefix: 'single-hop',
        claimTitle: 'Single-hop token exchange disclosure',
      }),
      secrets: [],
    })

    // (b) Partial 2-hop composite finding covering upstream steps 1 and 2
    const fPartial = persist({
      run,
      assignment: worker,
      script: '// partial 2-hop proof',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-partial-2hop',
        hops: [
          { hopId: 'h1', origin, method: 'GET', pathAndQuery: '/v1/accounts/acct_1', exchangeId: 'p2-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/tokens/exchange', exchangeId: 'p2-h2' },
        ],
        claimTitle: 'Partial 2-hop token derivation',
      }),
      secrets: [],
    })

    // (c) Unrelated finding on a route not in the superset chain
    const fUnrelated = persist({
      run,
      assignment: worker,
      script: '// unrelated proof',
      runtime: 'ts',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/audit/export',
        method: 'POST',
        exchangePrefix: 'unrelated',
        claimTitle: 'Unrelated export issue',
      }),
      secrets: [],
    })

    // (d) Confirmed finding on the terminal route itself (must NOT be superseded since it's not upstream)
    const fTerminalOnly = persist({
      run,
      assignment: worker,
      script: '// terminal-only proof',
      runtime: 'ts',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/transfers/tx_1/approve',
        method: 'POST',
        vulnClass: 'race_double_spend',
        exchangePrefix: 'term-only',
        claimTitle: 'Terminal route race condition',
      }),
      secrets: [],
    })

    // (e) Wrong HTTP method on upstream path (GET vs POST /v1/tokens/exchange) — must NOT be superseded
    const fWrongMethod = persist({
      run,
      assignment: worker,
      script: '// wrong-method proof',
      runtime: 'ts',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/tokens/exchange',
        method: 'GET',
        exchangePrefix: 'wrong-method',
        claimTitle: 'GET token exchange issue',
      }),
      secrets: [],
    })

    // Now persist the 3-hop superset composite chain ending at POST /v1/transfers/tx_99/approve
    const fSuperset = persist({
      run,
      assignment: worker,
      script: '// 3-hop superset proof',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-superset-3hop',
        hops: [
          { hopId: 'h1', origin, method: 'GET', pathAndQuery: '/v1/accounts/acct_99', exchangeId: 's3-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/tokens/exchange', exchangeId: 's3-h2' },
          { hopId: 'h3', origin, method: 'POST', pathAndQuery: '/v1/transfers/tx_99/approve', exchangeId: 's3-h3' },
        ],
        claimTitle: 'Full 3-hop unauthorized transfer approval',
        severity: 'critical',
      }),
      secrets: [],
    })

    const rows = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    const byId = new Map(rows.map(r => [r.id, r]))

    assert.equal(byId.get(fSingle.findingId)?.supersededByFindingId, fSuperset.findingId)
    assert.equal(byId.get(fSingle.findingId)?.finding.supersededByFindingId, fSuperset.findingId)
    assert.equal(byId.get(fPartial.findingId)?.supersededByFindingId, fSuperset.findingId)
    assert.equal(byId.get(fPartial.findingId)?.finding.supersededByFindingId, fSuperset.findingId)

    assert.equal(byId.get(fUnrelated.findingId)?.supersededByFindingId ?? null, null)
    assert.equal(byId.get(fTerminalOnly.findingId)?.supersededByFindingId ?? null, null)
    assert.equal(byId.get(fWrongMethod.findingId)?.supersededByFindingId ?? null, null)
    assert.equal(byId.get(fSuperset.findingId)?.supersededByFindingId ?? null, null)

    // Verify translateFindings drops superseded findings and extractCompositeReceipts skips superseded receipt
    const detail = storage.runDetail(runId)
    const translated = translateFindings({
      findings: detail.findings as Finding[],
      replaySpecs: detail.replaySpecs.map(r => ({ id: r.id, findingId: r.findingId, spec: r.spec, createdAt: r.createdAt })),
      endpoints: detail.endpoints,
      endpointParams: detail.endpointParams,
      exchanges: detail.exchangesSummary.map(ex => ({ id: ex.id, method: ex.method, pathAndQuery: ex.pathAndQuery })),
    })
    const translatedIds = new Set(translated.map(f => f.id))
    assert.equal(translatedIds.has(fSingle.findingId), false)
    assert.equal(translatedIds.has(fPartial.findingId), false)
    assert.equal(translatedIds.has(fSuperset.findingId), true)
    assert.equal(translatedIds.has(fUnrelated.findingId), true)
    assert.equal(translatedIds.has(fTerminalOnly.findingId), true)
    assert.equal(translatedIds.has(fWrongMethod.findingId), true)

    const extractedReceipts = extractCompositeReceipts({
      findings: detail.findings as Finding[],
      replaySpecs: detail.replaySpecs.map(r => ({ id: r.id, findingId: r.findingId, spec: r.spec, proofReceipt: r.proofReceipt })),
    })
    assert.deepEqual(extractedReceipts.map(r => r.findingId), [fSuperset.findingId])

    // Later chain must NOT overwrite an already-superseded finding's supersededByFindingId
    const fLater = persist({
      run,
      assignment: worker,
      script: '// later superset proof',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-later-4hop',
        hops: [
          { hopId: 'h1', origin, method: 'GET', pathAndQuery: '/v1/accounts/acct_100', exchangeId: 'l4-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/tokens/exchange', exchangeId: 'l4-h2' },
          { hopId: 'h3', origin, method: 'POST', pathAndQuery: '/v1/ledger/commit', exchangeId: 'l4-h3' },
        ],
        claimTitle: 'Later ledger commit chain',
      }),
      secrets: [],
    })
    const afterLater = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    const afterById = new Map(afterLater.map(r => [r.id, r]))
    assert.equal(afterById.get(fSingle.findingId)?.supersededByFindingId, fSuperset.findingId)
    assert.equal(afterById.get(fPartial.findingId)?.supersededByFindingId, fSuperset.findingId)
    assert.notEqual(fLater.findingId, fSuperset.findingId)
  })

  test('1-hop CompositeProofReceipt never supersedes and floor-provenance rows stay immutable', async (t) => {
    const origin = 'http://127.0.0.1:4202'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Worker', 'Verify floor immutability')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    // Persist a floor-provenance finding on /v1/step-one
    const floorFindingId = 'floor-finding-1'
    const specRow = storage.createReplaySpec(
      run,
      worker,
      floorFindingId,
      {
        version: 1,
        kind: 'http_chain',
        spaCatchallControl: false,
        origin,
        title: 'Floor confirmed upstream finding',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        severity: 'medium',
        severityRationale: 'Floor differential probe confirmed.',
        impact: 'Unauthorized read.',
        remediation: 'Enforce ownership.',
        recheckInstructions: 'Replay.',
        assertionsJq: '[.[] | select(.status == 200)]',
        steps: [
          {
            id: 'probe',
            role: 'probe',
            description: 'GET /v1/step-one',
            request: { origin, method: 'GET', pathAndQuery: '/v1/step-one', followRedirects: false },
          },
        ],
      },
      [origin],
      {
        initialAttemptCount: 1,
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          verificationTier: 'runtime_confirmed',
          controlPassed: true,
          assertionSummary: { observed: '200', expected: '200' },
          stepStatuses: [],
          retriesRemaining: 1,
        },
      },
    )
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: floorFindingId,
        origin,
        title: 'Floor confirmed upstream finding',
        status: 'confirmed',
        severity: 'medium',
        reason: 'Confirmed by floor.',
        remediation: 'Enforce ownership.',
        impact: 'Unauthorized read.',
        recheck: 'Replay.',
        category: 'broken-access-control',
        cwe: 'CWE-639',
        confidence: 'high',
        verification: 'Deterministic floor confirmation.',
        verificationTier: 'runtime_confirmed',
        findingKind: 'multi_step_chain',
        replaySpecId: specRow.id,
        exchangeIds: [],
        evidenceIds: [],
        scopeRevision: run.scopeRevision,
      },
      specRow.id,
      [origin],
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )

    // Persist 1-hop composite proof — must NOT supersede anything
    persist({
      run,
      assignment: worker,
      script: '// 1-hop composite',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-1hop',
        hops: [{ hopId: 'h1', origin, method: 'GET', pathAndQuery: '/v1/step-one', exchangeId: 'c1-h1' }],
        claimTitle: '1-hop composite',
      }),
      secrets: [],
    })

    // Persist 2-hop composite proof with /v1/step-one upstream — floor row must remain untouched
    persist({
      run,
      assignment: worker,
      script: '// 2-hop composite',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-2hop',
        hops: [
          { hopId: 'h1', origin, method: 'GET', pathAndQuery: '/v1/step-one', exchangeId: 'c2-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/step-two/commit', exchangeId: 'c2-h2' },
        ],
        claimTitle: '2-hop composite',
      }),
      secrets: [],
    })

    const floorRow = storage.db.select().from(findings).where(eq(findings.id, floorFindingId)).get()
    assert.equal(floorRow?.supersededByFindingId ?? null, null)
  })
})
