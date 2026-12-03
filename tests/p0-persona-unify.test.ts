import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildAssignmentBriefPacket,
  buildMultiHopProofContract,
  classifyPersonaPrivilege as classifyFromBrief,
  isMultiHopBriefInput,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import { classifyPersonaMetadata, classifyPersonaPrivilege } from '../src/server/persona-privilege.ts'
import {
  compileTraceToKovoVerifyScript,
  type RecordedRequestExchange,
} from '../src/server/trace-proof-compiler.ts'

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
