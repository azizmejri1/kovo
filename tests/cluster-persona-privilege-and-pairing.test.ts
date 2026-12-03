/**
 * Persona privilege classification, ranking, and control/variant pairing suite.
 *
 * Consolidates former per-ticket m2/p0 files (multi-tenant persona classification and low-priv tie-breaking,
 * revoked/stale persona ranking and race, phase-0 persona-privilege unification, grey-box trace-proof
 * compiler and assignment-brief persona ordering).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { Script } from 'node:vm'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  extractSiblingVerbCandidates,
  probeSiblingVerbCandidates,
} from '../src/server/discovery/providers/phase0-sibling-verbs.ts'
import {
  buildAssignmentBriefPacket,
  buildMultiHopProofContract,
  classifyPersonaPrivilege as classifyFromBrief,
  classifyPersonaPrivilege,
  isMultiHopBriefInput,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  classifyPersonaMetadata,
  classifyPersonaPrivilege as classifyPersonaPrivilegeCanonical,
} from '../src/server/persona-privilege.ts'
import { compileTraceToKovoVerifyScript } from '../src/server/trace-proof-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import { canonicalNonAuthQuery } from '../src/server/v8-oracle-hydrate.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

// Consolidated from tests/m2-r6-persona-cont.test.ts.
describe('multi-tenant persona classification and low-priv tie-breaking', () => {
  const API_ORIGIN = 'https://api.m2r6-lab.example'

  describe('M2 R6 Fix 1: multi-tenant persona classification', () => {
    test('classifyPersonaPrivilege classifies multi-tenant personas as multi_tenant (elevated: false, multiTenant: true) while keeping single-tenant elevated strictly elevated', () => {
      const membershipsMixed = classifyPersonaPrivilege('alice_cross', 'memberships=admin:org_a,viewer:org_b')
      assert.equal(membershipsMixed.tier, 'multi_tenant')
      assert.equal(membershipsMixed.elevated, false)
      assert.equal(membershipsMixed.multiTenant, true)

      const bracketMulti = classifyPersonaPrivilege('bob_shared', 'admin [org_alpha], member [org_beta]')
      assert.equal(bracketMulti.tier, 'multi_tenant')
      assert.equal(bracketMulti.elevated, false)
      assert.equal(bracketMulti.multiTenant, true)

      // Bare "dual" string without structured memberships/multi-tenant metadata is NOT classified as multi_tenant
      const bareDual = classifyPersonaPrivilege('dual_user', 'dual tenant')
      assert.equal(bareDual.tier, 'standard')
      assert.equal(bareDual.elevated, false)
      assert.equal(bareDual.multiTenant, false)

      const explicitMulti = classifyPersonaPrivilege('shared_user', 'multi-tenant')
      assert.equal(explicitMulti.tier, 'multi_tenant')
      assert.equal(explicitMulti.elevated, false)
      assert.equal(explicitMulti.multiTenant, true)

      // Multi-tenant where ALL memberships are admin/owner stays globally elevated
      const allAdminMulti = classifyPersonaPrivilege('global_ops', 'memberships=owner:org_a,admin:org_b')
      assert.equal(allAdminMulti.tier, 'elevated')
      assert.equal(allAdminMulti.elevated, true)
      assert.equal(allAdminMulti.multiTenant, false)

      // Single-tenant elevated roles remain strictly elevated
      for (const [handle, role] of [
        ['owner_a', 'owner'],
        ['admin_a', 'admin'],
        ['root_sys', 'superuser'],
        ['ops_root', 'root'],
        ['ci_bot', 'bot'],
        ['svc_sync', 'service'],
        ['mod_a', 'moderator'],
      ] as const) {
        const cls = classifyPersonaPrivilege(handle, role)
        assert.equal(cls.tier, 'elevated', `${handle}/${role} must stay elevated`)
        assert.equal(cls.elevated, true)
        assert.equal(cls.multiTenant, false)
      }

      // Standard member roles stay non-elevated and non-multiTenant.
      // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
      const low = classifyPersonaPrivilege('member_a', 'member')
      assert.equal(low.tier, 'standard')
      assert.equal(low.elevated, false)
      assert.equal(low.multiTenant, false)
    })

    test('assignment-brief preserves long memberships=... role classification before truncating display string', () => {
      const packet = buildAssignmentBriefPacket({
        missionKind: 'multihop_chain',
        origin: API_ORIGIN,
        routes: [{ method: 'GET', path: '/api/v1/cache/items', riskScore: 80 }],
        personas: [
          { handle: 'owner_a', role: 'owner' },
          { handle: 'shared_actor', role: 'memberships=admin:org_alpha_long,viewer:org_beta_long' },
          { handle: 'member_a', role: 'member' },
        ],
      })
      const parsed = JSON.parse(packet.text) as {
        personas: Array<{ handle: string; roleTier: string; multiTenant?: boolean; elevated?: boolean }>
      }
      assert.deepEqual(parsed.personas.map(p => p.handle), ['member_a', 'shared_actor', 'owner_a'])
      assert.equal(parsed.personas[1]!.roleTier, 'multi_tenant')
      assert.equal(parsed.personas[1]!.multiTenant, true)
      assert.equal(parsed.personas[1]!.elevated, undefined)
      assert.equal(parsed.personas[2]!.elevated, true)
    })
  })

  describe('M2 R6 Fix 2: configured-order primary low-priv tie-breaking and single-actor continuity', () => {
    test('assignment-brief preserves configIndex ASC within same tier over alphabetical or harvestedIds/observation frequency', () => {
      // 1. assignment-brief: member_z configured at index 0 with 0 harvestedIds beats member_a at index 1 with 3 harvestedIds
      const brief = JSON.parse(buildAssignmentBriefPacket({
        missionKind: 'multihop_chain',
        origin: API_ORIGIN,
        routes: [{ method: 'GET', path: '/api/v1/items', riskScore: 80 }],
        personas: [
          { handle: 'owner_a', role: 'owner', harvestedIds: ['o1', 'o2', 'o3', 'o4'] },
          { handle: 'member_z', role: 'member', harvestedIds: [] },
          { handle: 'member_a', role: 'member', harvestedIds: ['i1', 'i2', 'i3'] },
        ],
      }).text) as { personas: Array<{ handle: string }> }
      assert.deepEqual(brief.personas.map(p => p.handle), ['member_z', 'member_a', 'owner_a'])
    })
  })
})

// Consolidated from tests/m2-r7-persona-race.test.ts.
describe('revoked/stale persona ranking and active low-priv primacy', () => {
  describe('M2 R7 Fix 1: revoked_stale persona ranking and active low-priv primacy across all persona selectors', () => {
    test('classifyPersonaPrivilege ranks revoked/demoted/stale handles as revoked_stale (rank 3) strictly behind active low (0), standard (1), and multi_tenant (2)', () => {
      for (const [handle, role] of [
        ['revoked_or_demoted', 'revoked member'],
        ['demoted_user', 'demoted'],
        ['disabled_acct', 'disabled user'],
        ['suspended_member', 'suspended'],
        ['former_admin', 'former admin'],
        ['expired_session', 'expired token'],
      ] as const) {
        const cls = classifyPersonaPrivilege(handle, role)
        assert.equal(cls.tier, 'revoked_stale', `${handle} must be revoked_stale`)
        assert.equal(cls.revokedStale, true)
        assert.equal(cls.elevated, false)
        assert.equal(cls.multiTenant, false)
        assert.equal(cls.rank, 3)
      }

      const low = classifyPersonaPrivilege('viewer_a', 'viewer')
      const member = classifyPersonaPrivilege('member_a', 'member')
      const standard = classifyPersonaPrivilege('manager_a', 'manager')
      const multiTenant = classifyPersonaPrivilege('dual_user', 'memberships=admin:org_a,viewer:org_b')
      const revoked = classifyPersonaPrivilege('revoked_or_demoted', 'revoked member')
      const elevatedNonAdmin = classifyPersonaPrivilege('mod_ops', 'moderator')
      const elevatedAdmin = classifyPersonaPrivilege('owner_a', 'owner')

      assert.equal(low.rank, 0)
      // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
      assert.equal(member.rank, 1)
      assert.equal(standard.rank, 1)
      assert.equal(multiTenant.rank, 2)
      assert.equal(revoked.rank, 3)
      assert.equal(elevatedNonAdmin.rank, 4)
      assert.equal(elevatedAdmin.rank, 5)
      assert.equal(low.revokedStale, false)
      assert.equal(standard.revokedStale, false)
      assert.equal(multiTenant.revokedStale, false)
      assert.equal(elevatedAdmin.revokedStale, false)
    })

    test('phase0-sibling-verbs skips revoked_or_demoted and admin, selecting active low-priv persona in configured order', async (t: TestContext) => {
      const authHeaders: Array<string | undefined> = []
      const fx = await startHttpFixture(t, (req, _body, res) => {
        authHeaders.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
        if (req.url === '/api/payouts/456/rebind' && req.method === 'OPTIONS') {
          res.statusCode = 204
          res.setHeader('Allow', 'PATCH')
          res.end()
          return
        }
        res.statusCode = 404
        res.end()
      })

      const { storage } = makeStore(t, 'kovo-m2-r7-sibling-')
      const { runId, run } = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 200 })
      const broker = new RequestBroker({ rejectUnauthorized: false })
      const grant: Grant = {
        ...makeLabGrant(fx.origin),
        personas: new Map([
          ['admin_a', {
            id: 'p-admin', handle: 'admin_a', roleLabel: 'admin', privilege: 'admin' as const,
            originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'admin-token', canaryMarkers: [],
          }],
          ['revoked_or_demoted', {
            id: 'p-revoked', handle: 'revoked_or_demoted', roleLabel: 'revoked member', privilege: 'member' as const,
            originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'revoked-token', canaryMarkers: [],
          }],
          ['viewer_z', {
            id: 'p-viewer-z', handle: 'viewer_z', roleLabel: 'viewer', privilege: 'member' as const,
            originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'viewer-z-token', canaryMarkers: [],
          }],
          ['viewer_a', {
            id: 'p-viewer-a', handle: 'viewer_a', roleLabel: 'viewer', privilege: 'member' as const,
            originAllowlist: [fx.origin], authKind: 'bearer' as const, headerName: null, secret: 'viewer-a-token', canaryMarkers: [],
          }],
        ]),
      }

      const candidates = extractSiblingVerbCandidates({
        endpoints: [
          { origin: fx.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
          { origin: fx.origin, method: 'POST', path: '/api/payouts/456/approve' },
        ],
      })

      await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        broker,
        grant,
        signal: AbortSignal.timeout(10_000),
        candidates,
        personas: ['admin_a', 'revoked_or_demoted', 'viewer_a', 'viewer_z'],
      }))

      assert.ok(authHeaders.length > 0)
      assert.ok(
        authHeaders.every(h => h === 'Bearer viewer-z-token'),
        `expected configured active viewer_z token (never revoked_or_demoted or alphabetical viewer_a), got: ${authHeaders.join(', ')}`,
      )

      // When ONLY revoked_or_demoted + admin exist, fall back to unauthenticated (never use revoked or admin token)
      const revokedOnlyHeaders: Array<string | undefined> = []
      const fx2 = await startHttpFixture(t, (req, _body, res) => {
        revokedOnlyHeaders.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined)
        res.statusCode = 404
        res.end()
      })
      const { runId: runId2, run: run2 } = await setupApprovedRun(storage, { seeds: [fx2.origin], budgetRequests: 200 })
      const grantRevokedOnly: Grant = {
        ...makeLabGrant(fx2.origin),
        personas: new Map([
          ['admin_a', {
            id: 'p-admin2', handle: 'admin_a', roleLabel: 'admin', privilege: 'admin' as const,
            originAllowlist: [fx2.origin], authKind: 'bearer' as const, headerName: null, secret: 'admin-token', canaryMarkers: [],
          }],
          ['revoked_or_demoted', {
            id: 'p-revoked2', handle: 'revoked_or_demoted', roleLabel: 'revoked member', privilege: 'member' as const,
            originAllowlist: [fx2.origin], authKind: 'bearer' as const, headerName: null, secret: 'revoked-token', canaryMarkers: [],
          }],
        ]),
      }
      const cands2 = extractSiblingVerbCandidates({
        endpoints: [
          { origin: fx2.origin, method: 'PATCH', path: '/api/orders/123/rebind' },
          { origin: fx2.origin, method: 'POST', path: '/api/payouts/456/approve' },
        ],
      })
      await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => probeSiblingVerbCandidates({
        storage,
        runId: runId2,
        scopeRevision: run2.scopeRevision,
        broker,
        grant: grantRevokedOnly,
        signal: AbortSignal.timeout(10_000),
        candidates: cands2,
        personas: ['admin_a', 'revoked_or_demoted'],
      }))
      assert.ok(revokedOnlyHeaders.length > 0)
      assert.ok(revokedOnlyHeaders.every(h => h === undefined), `revoked/admin token must never be used: ${revokedOnlyHeaders.join(', ')}`)
    })
  })
})

// Consolidated from tests/p0-persona-unify.test.ts.
describe('persona-privilege unification and overfitting cleanup', () => {
  const classifyPersonaPrivilege = classifyPersonaPrivilegeCanonical

  const API_ORIGIN = 'https://api.saas.example'

  describe('Phase 0 persona-privilege unification & overfitting cleanup', () => {
    test('classifyPersonaMetadata prefers explicit structured config fields over handle substrings and never parses _a/_b or dual regexes', () => {
      assert.equal(classifyFromBrief, classifyPersonaPrivilege)

      // Real-world SaaS handles that old regexes misclassified
      const botFreeWithRole = classifyPersonaMetadata({ handle: 'support_bot_free', role: 'member', tenant: 'acme' })
      assert.equal(botFreeWithRole.privilege, 'low')
      assert.equal(botFreeWithRole.elevated, false)
      assert.deepEqual(botFreeWithRole.tenants, ['acme'])

      const botFreeNoRole = classifyPersonaMetadata({ handle: 'support_bot_free' })
      assert.equal(botFreeNoRole.privilege, 'low')
      assert.equal(botFreeNoRole.elevated, false)
      assert.deepEqual(botFreeNoRole.tenants, [])

      const realEmail = classifyPersonaMetadata({ handle: 'alice@dyad.sh', privilege: 'member', tenantRef: 'org-dyad' })
      assert.equal(realEmail.privilege, 'low')
      assert.equal(realEmail.elevated, false)
      assert.deepEqual(realEmail.tenants, ['org_dyad'])

      // Explicit privilege always beats handle keywords
      const explicitLowOverride = classifyPersonaMetadata({ handle: 'owner_test_sandbox', privilege: 'viewer', tenant: 'sandbox' })
      assert.equal(explicitLowOverride.privilege, 'low')
      assert.equal(explicitLowOverride.elevated, false)

      const explicitElevated = classifyPersonaMetadata({ handle: 'qa_user_1', privilege: 'admin', tenant: 'corp' })
      assert.equal(explicitElevated.privilege, 'elevated')
      assert.equal(explicitElevated.elevated, true)
      assert.deepEqual(explicitElevated.tenants, ['corp'])

      const explicitRevoked = classifyPersonaMetadata({ handle: 'alice', privilege: 'revoked', tenant: 'corp' })
      assert.equal(explicitRevoked.privilege, 'revoked')
      assert.equal(explicitRevoked.revokedStale, true)
      assert.equal(explicitRevoked.elevated, false)

      // No single-letter _a/_b suffix tenant parsing and no bare `dual` handle regex
      const suffixed = classifyPersonaMetadata({ handle: 'member_a', role: 'member' })
      assert.deepEqual(suffixed.tenants, [])

      const bareDual = classifyPersonaMetadata({ handle: 'dual_monitor_qa', role: 'member' })
      assert.equal(bareDual.privilege, 'low')
      assert.equal(bareDual.multiTenant, false)
      assert.deepEqual(bareDual.tenants, [])

      // Structured memberships produce multiTenant + normalized tenants list
      const multiMixed = classifyPersonaMetadata({
        handle: 'cross_user',
        memberships: [
          { tenant: 'tenant-alpha', role: 'admin' },
          { tenant: 'tenant-beta', role: 'viewer' },
        ],
      })
      assert.equal(multiMixed.privilege, 'low')
      assert.equal(multiMixed.multiTenant, true)
      assert.equal(multiMixed.elevated, false)
      assert.deepEqual(multiMixed.tenants, ['tenant_alpha', 'tenant_beta'])

      const multiAllAdmin = classifyPersonaMetadata({
        handle: 'global_ops',
        memberships: { 'tenant-alpha': 'owner', 'tenant-beta': 'admin' },
      })
      assert.equal(multiAllAdmin.privilege, 'elevated')
      assert.equal(multiAllAdmin.elevated, true)
      assert.equal(multiAllAdmin.multiTenant, false)
      assert.deepEqual(multiAllAdmin.tenants, ['tenant_alpha', 'tenant_beta'])
    })

    test('assignment-brief avoids 2-origin DSL flooding, fast_lab, hardenedTwinRule, and signal-regex helperPatterns', () => {
      // 2-subdomain SaaS running class_scan must NOT auto-trigger multiHopProofContract DSL flooding
      assert.equal(
        isMultiHopBriefInput({
          missionKind: 'class_scan',
          publicOrigins: ['https://app.saas.example', 'https://api.saas.example'],
        }),
        false,
      )
      const twoSubdomainBrief = JSON.parse(
        buildAssignmentBriefPacket({
          missionKind: 'class_scan',
          origin: 'https://app.saas.example',
          publicOrigins: ['https://app.saas.example', 'https://api.saas.example'],
          routes: [
            { origin: 'https://app.saas.example', method: 'GET', path: '/dashboard' },
            { origin: 'https://api.saas.example', method: 'GET', path: '/v1/items' },
          ],
        }).text,
      ) as { multiHopProofContract?: unknown }
      assert.equal(twoSubdomainBrief.multiHopProofContract, undefined)

      // Explicit multihop_chain contract stays clean without fast_lab, hardenedTwinRule, or helperPatterns
      const fullContract = buildMultiHopProofContract(false, {
        missionKind: 'multihop_chain',
        origin: API_ORIGIN,
        routes: [{ method: 'POST', path: '/api/webhooks/hmac/jobs/export' }],
      })
      const compactContract = buildMultiHopProofContract(true, {
        missionKind: 'multihop_chain',
        origin: API_ORIGIN,
        routes: [{ method: 'POST', path: '/api/webhooks/hmac/jobs/export' }],
      })
      assert.equal('hardenedTwinRule' in fullContract, false)
      assert.equal('helperPatterns' in fullContract, false)
      assert.equal('hardenedTwinRule' in compactContract, false)
      assert.equal('helperPatterns' in compactContract, false)
      assert.equal(JSON.stringify(fullContract).includes('fast_lab'), false)
      assert.equal(JSON.stringify(compactContract).includes('fast_lab'), false)
    })

    test('trace-proof-compiler uses ctx.await_async instead of 400ms setTimeout and avoids benchmark chain aliases / DUAL_PERSONA_RE', () => {
      const jobId = 'job_async_99112233'
      const exchanges: RecordedRequestExchange[] = [
        {
          exchangeId: 'a1',
          origin: 'https://app.example.test',
          method: 'POST',
          pathAndQuery: '/api/v1/jobs',
          persona: 'alice',
          status: 202,
          responseJson: { jobId },
          timestampMs: 100,
        },
        {
          exchangeId: 'a_poll',
          origin: 'https://app.example.test',
          method: 'GET',
          pathAndQuery: `/api/v1/jobs/${jobId}/status`,
          persona: 'alice',
          status: 200,
          responseJson: { status: 'ready' },
          timestampMs: 200,
        },
        {
          exchangeId: 'a2',
          origin: 'https://app.example.test',
          method: 'GET',
          pathAndQuery: `/api/v1/jobs/${jobId}/result`,
          persona: 'alice',
          status: 200,
          responseJson: { rows: 3 },
          timestampMs: 300,
        },
      ]

      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: 'Async job cross-tenant read',
          vulnClass: 'broken_access_control',
          exchangeIds: ['a1', 'a_poll', 'a2'],
          terminalExchangeId: 'a2',
          attackerPersona: 'alice',
        },
        exchanges,
        personaMetadata: [{ handle: 'alice', privilege: 'member', tenant: 'acme' }],
        runOrigin: 'https://app.example.test',
      })
      assert.equal(compiled.ok, true)
      assert.ok(compiled.script)
      assert.doesNotMatch(compiled.script, /setTimeout/)
      assert.match(compiled.script, /ctx\.await_async\(/)
      assert.match(compiled.script, /triggerExchangeId:\s*step_1\.exchangeId/)
      assert.match(compiled.script, /jsonPath:\s*"\$\.status"/)
      assert.match(compiled.script, /equals:\s*"ready"/)
      assert.doesNotMatch(compiled.script, /fast_lab/)

      // When a 202 step has no recorded poll exchange, do not emit any hardcoded setTimeout
      const compiledNoPoll = compileTraceToKovoVerifyScript({
        submission: {
          title: 'Async job without poll exchange',
          vulnClass: 'broken_access_control',
          exchangeIds: ['a1', 'a2'],
          terminalExchangeId: 'a2',
          attackerPersona: 'alice',
        },
        exchanges: [exchanges[0]!, exchanges[2]!],
        runOrigin: 'https://app.example.test',
      })
      assert.equal(compiledNoPoll.ok, true)
      assert.doesNotMatch(compiledNoPoll.script!, /setTimeout/)
      assert.doesNotMatch(compiledNoPoll.script!, /ctx\.await_async\(/)

      // Unrecognized benchmark alias settlement_forgery falls back generically instead of forged_settlement
      const aliasCheck = compileTraceToKovoVerifyScript({
        submission: {
          title: 'Settlement check',
          vulnClass: 'settlement_forgery',
          exchangeIds: ['a2'],
          terminalExchangeId: 'a2',
        },
        exchanges: [exchanges[2]!],
        runOrigin: 'https://app.example.test',
      })
      assert.equal(aliasCheck.ok, true)
      assert.equal(aliasCheck.terminalVulnClass, 'broken_access_control')

      // Handle containing "dual" without structured multi-tenant metadata is treated as ordinary low-priv persona
      const dualHandleTrace: RecordedRequestExchange[] = [
        { exchangeId: 'dh1', origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/items/1', persona: 'dual_qa_user', status: 200, responseJson: { ok: true }, timestampMs: 10 },
      ]
      const dualCompiled = compileTraceToKovoVerifyScript({
        submission: { title: 'Standard read', vulnClass: 'bola', exchangeIds: ['dh1'], terminalExchangeId: 'dh1' },
        exchanges: dualHandleTrace,
        allowedPersonas: ['dual_qa_user', 'viewer_other'],
        runOrigin: 'https://app.example.test',
      })
      assert.equal(dualCompiled.ok, true)
      assert.match(dualCompiled.script!, /as:\s*"dual_qa_user"/)
    })
  })
})

// Consolidated from tests/m2-r5-gb-compiler-tools.test.ts.
describe('grey-box trace-proof compiler and assignment-brief persona ordering', () => {
  const API_ORIGIN = 'https://api.m2r5-lab.example'
  const EDGE_ORIGIN = 'https://files.m2r5-lab.example'

  function loadCompiledScript(script: string): (ctx: Record<string, unknown>) => Promise<unknown> {
    const rewritten = script.replace(/^export default\s+/, 'return ')
    new Script(`(function(){ ${rewritten} })`)
    return (new Function(rewritten) as () => (ctx: Record<string, unknown>) => Promise<unknown>)()
  }

  describe('M2 R5: trace-proof-compiler fixes', () => {
    test('bindLeafValue always returns sealed handle expression and never sends %5Bredacted%3Acap under Layer-1 redaction', async () => {
      const jobId = 'job_exp_445566'
      const exchanges: RecordedRequestExchange[] = [
        {
          exchangeId: 't1',
          origin: API_ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/v1/exports',
          persona: 'member_a',
          status: 202,
          responseJson: { jobId },
          timestampMs: 100,
        },
        {
          exchangeId: 't2',
          origin: API_ORIGIN,
          method: 'POST',
          pathAndQuery: `/api/v1/exports/${jobId}/download?ref=${jobId}`,
          persona: 'member_a',
          requestJson: { targetJobId: jobId },
          status: 200,
          responseJson: { rows: 42 },
          timestampMs: 200,
        },
      ]

      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: 'Export job sealed handle binding',
          vulnClass: 'dual_tenant_abac',
          exchangeIds: ['t1', 't2'],
          terminalExchangeId: 't2',
          attackerPersona: 'member_a',
        },
        exchanges,
        runOrigin: API_ORIGIN,
      })
      assert.equal(compiled.ok, true)
      assert.ok(compiled.script)
      assert.doesNotMatch(compiled.script, /encodeURIComponent\(String\(v_/, 'must not URL-encode a sealed field variable')
      assert.match(compiled.script, /ch\.seal\(step_1,/)

      // Execute with a mock context that actively simulates Layer-1 redaction upon ch.seal()
      const sentPaths: string[] = []
      const sentBodies: unknown[] = []
      const responses = [
        { status: 403, json: { error: 'denied' } }, // control
        { status: 202, json: { jobId: 'job_live_999111' } }, // step_1
        { status: 200, json: { rows: 42 } }, // step_2
      ]
      let idx = 0
      const mockCtx = {
        chain() {
          const self = {
            control(target: string) {
              sentPaths.push(String(target))
              const r = responses[idx++]!
              return Promise.resolve({ exchangeId: `ex_${idx}`, status: r.status, json: r.json })
            },
            step(target: string, opts: { body?: unknown } = {}) {
              sentPaths.push(String(target))
              sentBodies.push(opts.body)
              const r = responses[idx++]!
              return Promise.resolve({ exchangeId: `ex_${idx}`, status: r.status, json: r.json })
            },
            seal(ex: { json?: Record<string, unknown> }, sel: { slot: string; jsonPath?: string }) {
              const handle = `cap:hop_step_1:${sel.slot}`
              // Simulate Layer-1 redaction mutating the sealed response field!
              if (ex.json && sel.jsonPath && sel.jsonPath in ex.json) {
                ex.json[sel.jsonPath] = `[redacted:${handle}]`
              }
              return Promise.resolve(handle)
            },
            edge() { return self },
            prove() { return Promise.resolve({ confirmed: true, reason: 'ok' }) },
          }
          return self
        },
        result(r: unknown) { return r },
      }
      await loadCompiledScript(compiled.script)(mockCtx)

      assert.equal(sentPaths[2], '/api/v1/exports/cap:hop_step_1:cap_1/download?ref=cap:hop_step_1:cap_1')
      assert.deepEqual(sentBodies[1], { targetJobId: 'cap:hop_step_1:cap_1' })
      for (const p of sentPaths) {
        assert.doesNotMatch(p, /%5Bredacted%3Acap|\[redacted:cap/i, 'wire path must never carry Layer-1 redacted placeholder')
      }
    })

    test('sanitizeControlPath replaces signature query keys with 0000000000000000 while stripping non-signature auth keys and preserving non-auth parity', async () => {
      const cases: Array<{ key: string; realSig: string; includeJwt?: boolean; checkHydrateParity: boolean }> = [
        { key: 'sig', realSig: 'realsig_abcdef123456', checkHydrateParity: true },
        { key: 'signature', realSig: 'realsignature_99887766', checkHydrateParity: true },
        { key: 'hmac', realSig: 'realhmac_1122334455', checkHydrateParity: true },
        { key: 'X-Amz-Signature', realSig: 'realamzsig_fedcba9876', includeJwt: true, checkHydrateParity: false },
      ]
      for (const { key, realSig, includeJwt, checkHydrateParity } of cases) {
        const terminalPq = `/v1/files/download?tenant=org_a&job=j_1&${key}=${realSig}&token=tok_strip_me${includeJwt ? '&jwt=jwt_strip_me' : ''}&access_token=at_strip_me&expires=999999`
        const exchanges: RecordedRequestExchange[] = [
          {
            exchangeId: 's1',
            origin: API_ORIGIN,
            method: 'POST',
            pathAndQuery: '/v1/exports/sign',
            persona: 'member_b',
            status: 200,
            responseJson: { signedUrl: `${EDGE_ORIGIN}${terminalPq}` },
            timestampMs: 100,
          },
          {
            exchangeId: 's2',
            origin: EDGE_ORIGIN,
            method: 'GET',
            pathAndQuery: terminalPq,
            persona: 'member_b',
            status: 200,
            responseBody: 'secret,1\n',
            timestampMs: 200,
          },
        ]
        const compiled = compileTraceToKovoVerifyScript({
          submission: {
            title: `Signed download control invalidates ${key}`,
            vulnClass: 'dual_tenant_abac',
            exchangeIds: ['s1', 's2'],
            terminalExchangeId: 's2',
            attackerPersona: 'member_b',
          },
          exchanges,
          runOrigin: API_ORIGIN,
        })
        assert.equal(compiled.ok, true)
        assert.ok(compiled.script)
        assert.doesNotMatch(compiled.script, new RegExp(realSig), `real ${key} must never leak into compiled script`)
        assert.doesNotMatch(compiled.script, /tok_strip_me|jwt_strip_me|at_strip_me|expires=999999/)
        const expectedCtrlPath = `/v1/files/download?tenant=org_a&job=j_1&${key}=0000000000000000`
        assert.ok(compiled.script.includes(expectedCtrlPath), `expected control path "${expectedCtrlPath}" in script`)
        if (checkHydrateParity) {
          assert.equal(canonicalNonAuthQuery(expectedCtrlPath), canonicalNonAuthQuery(terminalPq))
        }
      }
    })
  })

  describe('M2 R5: assignment-brief persona ordering', () => {
    test('assignment-brief sorts low-priv personas in configured order before multi-tenant and elevated owner/admin/bot/service personas even when elevated personas have more harvestedIds', () => {
      const packet = buildAssignmentBriefPacket({
        missionKind: 'multihop_chain',
        origin: API_ORIGIN,
        routes: [{ method: 'GET', path: '/api/v1/records', riskScore: 80 }],
        personas: [
          { handle: 'owner_a', role: 'owner', harvestedIds: ['id1', 'id2', 'id3', 'id4', 'id5'] },
          { handle: 'admin_a', role: 'admin', harvestedIds: ['id1', 'id2', 'id3', 'id4'] },
          { handle: 'dual_member', role: 'member [org_a], member [org_b]', harvestedIds: ['id1', 'id2', 'id3'] },
          { handle: 'sync_bot', role: 'service', harvestedIds: ['id1', 'id2'] },
          { handle: 'member_b', role: 'member', harvestedIds: [] },
          { handle: 'viewer_c', role: 'viewer', harvestedIds: ['id9'] },
        ],
      })
      const parsed = JSON.parse(packet.text) as {
        personas: Array<{ handle: string; roleTier: string; elevated?: boolean; multiTenant?: boolean; harvestedIds?: string[] }>
      }
      const handles = parsed.personas.map(p => p.handle)
      // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
      assert.deepEqual(handles.slice(0, 2), ['viewer_c', 'member_b'], 'low-priv personas must come first (rank, then configured order) before multi-tenant and elevated personas')
      assert.equal(parsed.personas[0]!.roleTier, 'low')
      assert.equal(parsed.personas[1]!.roleTier, 'standard')
      assert.equal(parsed.personas[0]!.elevated, undefined)
      assert.equal(parsed.personas[2]!.handle, 'dual_member')
      assert.equal(parsed.personas[2]!.roleTier, 'multi_tenant')
      assert.equal(parsed.personas[2]!.multiTenant, true)
      assert.equal(parsed.personas[2]!.elevated, undefined)
      for (const elev of parsed.personas.slice(3)) {
        assert.equal(elev.roleTier, 'elevated', `${elev.handle} must be tagged roleTier=elevated`)
        assert.equal(elev.elevated, true, `${elev.handle} must be tagged elevated=true`)
      }
      assert.equal(classifyPersonaPrivilege('moderator_x', 'moderator').elevated, true)
      assert.equal(classifyPersonaPrivilege('root_ops', 'superuser').elevated, true)
    })
  })
})
