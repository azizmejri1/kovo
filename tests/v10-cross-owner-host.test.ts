import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { PersonaMetadataInput } from '../src/server/persona-privilege.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { BrokerExchangeRecord } from '../src/server/engine/causal-autocompiler.ts'
import { isOwnerSetupHop, ownerSetupExchangeIds, selectStatefulPrerequisites } from '../src/server/engine/causal-autocompiler-emit.ts'
import { createBranchSecondPersonaTracker, renderCrossAccountIdorRecipe } from '../src/server/engine/idor-prompt-helpers.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import {
  allowedPersonasForV9Verify,
  buildCompositeVerifyOptionsFromGrant,
  isCrossTenantOwnerAuthzClass,
  isCrossTenantOwnerEligible,
  isCrossTenantOwnerPair,
  resolveSingleTenantOwner,
} from '../src/server/verify/script/agent-script-proof.ts'

const ORIGIN = 'https://saas.example.test'

function makeGrantPersona(
  handle: string,
  opts: { roleLabel?: string; tenantRef?: string | null; privilege?: string | null; originAllowlist?: string[] },
) {
  return {
    id: `p_${handle}`,
    handle,
    roleLabel: opts.roleLabel ?? '',
    tenantRef: opts.tenantRef ?? null,
    privilege: opts.privilege ?? null,
    originAllowlist: opts.originAllowlist ?? [ORIGIN],
    authKind: 'bearer' as const,
    headerName: 'authorization',
    secret: `tok-${handle}-secret`,
    canaryMarkers: [],
  }
}

function makeFourPersonaGrant(): Pick<Grant, 'personas'> {
  return {
    personas: new Map([
      ['org_a_owner', makeGrantPersona('org_a_owner', { roleLabel: 'owner (org-a)', tenantRef: 'org-a', privilege: 'owner' })],
      ['org_a_member', makeGrantPersona('org_a_member', { roleLabel: 'member (org-a)', tenantRef: 'org-a', privilege: 'member' })],
      ['org_b_owner', makeGrantPersona('org_b_owner', { roleLabel: 'owner (org-b)', tenantRef: 'org-b', privilege: 'owner' })],
      ['org_b_member', makeGrantPersona('org_b_member', { roleLabel: 'member (org-b)', tenantRef: 'org-b', privilege: 'member' })],
      ['superadmin', makeGrantPersona('superadmin', { roleLabel: 'superadmin (org-b)', tenantRef: 'org-b', privilege: 'owner' })],
      ['dual_member', makeGrantPersona('dual_member', { roleLabel: 'admin (org-a), member (org-b)', tenantRef: 'org-a', privilege: 'admin' })],
    ]) as unknown as NonNullable<Grant['personas']>,
  }
}

const FOUR_PERSONA_META: PersonaMetadataInput[] = [
  { handle: 'org_a_owner', roleLabel: 'owner (org-a)', tenantRef: 'org-a', privilege: 'owner' },
  { handle: 'org_a_member', roleLabel: 'member (org-a)', tenantRef: 'org-a', privilege: 'member' },
  { handle: 'org_b_owner', roleLabel: 'owner (org-b)', tenantRef: 'org-b', privilege: 'owner' },
  { handle: 'org_b_member', roleLabel: 'member (org-b)', tenantRef: 'org-b', privilege: 'member' },
  { handle: 'superadmin', roleLabel: 'superadmin (org-b)', tenantRef: 'org-b', privilege: 'owner' },
  { handle: 'dual_member', roleLabel: 'admin (org-a), member (org-b)', tenantRef: 'org-a', privilege: 'admin' },
]

function ex(partial: Partial<RecordedRequestExchange> & { exchangeId: string; method: string; pathAndQuery: string; status: number }): RecordedRequestExchange {
  return { origin: ORIGIN, timestampMs: 1000, ...partial }
}

function lineOf(script: string, prefix: string): string {
  return script.split('\n').find(l => l.includes(prefix)) ?? ''
}

describe('v10 cross-tenant single-tenant owner eligibility across host compilers & prompts', () => {
  describe('strict class allowlist & single-tenant authority invariants', () => {
    test('admits ONLY strict cross-tenant authz classes and rejects all excluded classes', () => {
      for (const cls of [
        'bola', 'bola_write', 'bola_read', 'idor', 'idor_write',
        'cross_tenant', 'cross_tenant_data_access', 'cross_tenant_read', 'cross_tenant_write',
        'broken_access_control',
      ]) {
        assert.equal(isCrossTenantOwnerAuthzClass(cls), true, `expected allowlisted class: ${cls}`)
      }
      for (const cls of [
        'bfla', 'privilege_escalation', 'authz_escalation', 'mass_assignment',
        'dual_tenant_abac', 'abac', 'abac_bypass', 'cross_tenant_abac', 'temporal_revocation',
        'stale', 'stale_token', 'bola_stale', 'cache_bleed', 'cache_poisoning', 'cross_tenant_cache_bleed',
        'presign', 'presigned_url_mint', 'cross_tenant_presign', 'export_leak', 'export_download', 'cross_tenant_export',
        'economic_conservation', 'injection', '',
      ]) {
        assert.equal(isCrossTenantOwnerAuthzClass(cls), false, `expected rejected class: ${cls}`)
      }
      assert.equal(isCrossTenantOwnerAuthzClass('bola', 'dual_tenant_abac'), false)
      assert.equal(isCrossTenantOwnerAuthzClass('cross_tenant_read', 'dual_tenant_abac'), false)
      assert.equal(isCrossTenantOwnerAuthzClass('broken_access_control', 'temporal_revocation'), false)
    })

    test('admits single-tenant org_b_owner against org-a and rejects same-tenant, global, dual, revoked, unscoped', () => {
      const orgBOwner = { handle: 'org_b_owner', privilege: 'owner', tenantRef: 'org-b', roleLabel: 'owner (org-b)' }
      const orgBAdmin = { handle: 'org_b_admin', privilege: 'admin', tenantRef: 'org-b', roleLabel: 'admin (org-b)' }
      const opaqueOwner = { handle: 'acct_3', privilege: 'owner', tenantRef: 'org-b', roleLabel: 'Account 3' }
      const orgAOwner = { handle: 'org_a_owner', privilege: 'owner', tenantRef: 'org-a', roleLabel: 'owner (org-a)' }

      assert.deepEqual(resolveSingleTenantOwner(orgBOwner), { eligible: true, tenant: 'org_b' })
      assert.deepEqual(resolveSingleTenantOwner(orgBAdmin), { eligible: true, tenant: 'org_b' })
      assert.deepEqual(resolveSingleTenantOwner(opaqueOwner), { eligible: true, tenant: 'org_b' })

      // Positive cross-tenant
      for (const vulnClass of ['bola', 'bola_write', 'idor', 'cross_tenant_data_access', 'broken_access_control']) {
        assert.equal(isCrossTenantOwnerEligible({ actor: orgBOwner, vulnClass, targetTenant: 'org-a' }), true, vulnClass)
        assert.equal(isCrossTenantOwnerEligible({ actor: orgBAdmin, vulnClass, targetTenant: 'org-a' }), true, vulnClass)
        assert.equal(isCrossTenantOwnerEligible({ actor: opaqueOwner, vulnClass, targetTenant: 'org-a' }), true, vulnClass)
      }

      // Negative same-tenant (including hyphen vs underscore normalization)
      assert.equal(isCrossTenantOwnerEligible({ actor: orgAOwner, vulnClass: 'bola', targetTenant: 'org-a' }), false)
      assert.equal(isCrossTenantOwnerEligible({ actor: orgAOwner, vulnClass: 'bola', targetTenant: 'org_a' }), false)
      assert.equal(isCrossTenantOwnerEligible({ actor: orgBOwner, vulnClass: 'bola', targetTenant: 'org-b' }), false)
      assert.equal(isCrossTenantOwnerEligible({ actor: orgBOwner, vulnClass: 'bola', targetTenant: 'unresolved' }), false)

      // Negative global/system/staff/operator/service/root authorities
      for (const bad of [
        { handle: 'superadmin', privilege: 'owner', tenantRef: 'org-b', roleLabel: 'superadmin (org-b)' },
        { handle: 'sysadmin', privilege: 'admin', tenantRef: 'org-b', roleLabel: 'sysadmin (org-b)' },
        { handle: 'global_admin', privilege: 'admin', tenantRef: 'org-b', roleLabel: 'global admin (org-b)' },
        { handle: 'system_admin', privilege: 'admin', tenantRef: 'org-b', roleLabel: 'system (org-b)' },
        { handle: 'org_b_staff', privilege: 'admin', tenantRef: 'org-b', roleLabel: 'staff (org-b)' },
        { handle: 'org_b_operator', privilege: 'admin', tenantRef: 'org-b', roleLabel: 'operator (org-b)' },
        { handle: 'svc_owner', privilege: 'owner', tenantRef: 'org-b', roleLabel: 'service owner (org-b)' },
        { handle: 'root', privilege: 'owner', tenantRef: 'org-b' },
        { handle: 'wildcard_owner', privilege: 'owner', tenantRef: 'org-b', roleLabel: 'owner@*' },
        { handle: 'mixed_unscoped_owner', privilege: 'owner', tenantRef: 'org-b', roleLabel: 'owner (org-b); admin' },
      ]) {
        assert.equal(isCrossTenantOwnerEligible({ actor: bad, vulnClass: 'bola', targetTenant: 'org-a' }), false, bad.handle)
      }

      // Negative dual-tenant, multi-tenant, revoked, unscoped
      for (const bad of [
        { handle: 'dual_member', privilege: 'admin', tenantRef: 'org-a', roleLabel: 'admin (org-a), member (org-b)' },
        { handle: 'owner_mix', roleLabel: 'owner (org-a), viewer (org-b)' },
        { handle: 'org_b_owner', privilege: 'owner', tenantRef: 'org-b', multiTenant: true },
        { handle: 'org_b_owner__alt', privilege: 'owner', tenantRef: 'org-b' },
        { handle: 'revoked_owner', privilege: 'owner', tenantRef: 'org-b', authState: 'revoked' },
        { handle: 'admin', privilege: 'admin', tenantRef: null, roleLabel: 'admin' },
        { handle: 'acct_mystery', privilege: null, tenantRef: null, roleLabel: 'Account Mystery' },
      ]) {
        assert.equal(isCrossTenantOwnerEligible({ actor: bad, vulnClass: 'bola', targetTenant: 'org-a' }), false, bad.handle)
      }

      // Negative disallowed classes even with valid cross-tenant org_b_owner -> org-a
      for (const badCls of ['bfla', 'privilege_escalation', 'dual_tenant_abac', 'temporal_revocation']) {
        assert.equal(isCrossTenantOwnerEligible({ actor: orgBOwner, vulnClass: badCls, targetTenant: 'org-a' }), false, badCls)
      }
    })
  })

  describe('agent-script-proof.ts grant derivation & v9 allowedPersonas expansion', () => {
    test('buildCompositeVerifyOptionsFromGrant preserves default forbiddenShortcutPersonas and only admits cross-tenant owner with explicit distinct targetTenant', () => {
      const grant = makeFourPersonaGrant()
      const base = buildCompositeVerifyOptionsFromGrant(grant)!
      assert.deepEqual(new Set(base.attackerPersonas), new Set(['org_a_member', 'org_b_member']))
      assert.deepEqual(new Set(base.forbiddenShortcutPersonas), new Set(['org_a_owner', 'org_b_owner', 'superadmin', 'dual_member']))
      assert.deepEqual(base.dualTenantAbacPersonas, ['dual_member'])

      // Without targetTenant, fails closed (keeps owners in forbiddenShortcutPersonas).
      const noTarget = buildCompositeVerifyOptionsFromGrant(grant, { vulnClass: 'bola' })!
      assert.deepEqual(new Set(noTarget.attackerPersonas), new Set(['org_a_member', 'org_b_member']))
      assert.ok(noTarget.forbiddenShortcutPersonas?.includes('org_b_owner'))

      // With distinct targetTenant='org-a' on cross-tenant authz class, admits org_b_owner ONLY.
      const crossOrgA = buildCompositeVerifyOptionsFromGrant(grant, { vulnClass: 'bola', targetTenant: 'org-a' })!
      assert.deepEqual(new Set(crossOrgA.attackerPersonas), new Set(['org_a_member', 'org_b_member', 'org_b_owner']))
      assert.deepEqual(new Set(crossOrgA.forbiddenShortcutPersonas), new Set(['org_a_owner', 'superadmin', 'dual_member']))

      // Disallowed class stays unchanged.
      const bfla = buildCompositeVerifyOptionsFromGrant(grant, { vulnClass: 'bfla', targetTenant: 'org-a' })!
      assert.deepEqual(new Set(bfla.attackerPersonas), new Set(['org_a_member', 'org_b_member']))
      assert.ok(bfla.forbiddenShortcutPersonas?.includes('org_b_owner'))
    })

    test('allowedPersonasForV9Verify adds org_b_owner ONLY on cross-tenant authz classes and excludes same-tenant/global/dual', () => {
      const grant = makeFourPersonaGrant()
      const base = ['org_a_member', 'org_b_member', 'dual_member']

      const bolaOrgA = allowedPersonasForV9Verify({ baseAllowedPersonas: base, grant, vulnClass: 'bola', ownerPersonaHandle: 'org_a_member' })
      assert.ok(bolaOrgA.includes('org_b_owner'), 'org_b_owner admitted against org-a owner setup')
      assert.equal(bolaOrgA.includes('org_a_owner'), false, 'same-tenant org_a_owner excluded')
      assert.equal(bolaOrgA.includes('superadmin'), false, 'global superadmin excluded')

      const pathOrgA = allowedPersonasForV9Verify({ baseAllowedPersonas: base, grant, vulnClass: 'cross_tenant_data_access', terminalPath: '/api/orgs/org-a/secrets' })
      assert.ok(pathOrgA.includes('org_b_owner'))
      assert.equal(pathOrgA.includes('org_a_owner'), false)
      assert.equal(pathOrgA.includes('superadmin'), false)

      for (const badCls of ['bfla', 'privilege_escalation', 'dual_tenant_abac', 'temporal_revocation']) {
        const res = allowedPersonasForV9Verify({ baseAllowedPersonas: base, grant, vulnClass: badCls, ownerPersonaHandle: 'org_a_member' })
        assert.equal(res.includes('org_b_owner'), false, `${badCls} must not admit org_b_owner`)
      }
    })
  })

  describe('trace-proof-compiler.ts cross-tenant owner compilation', () => {
    const ownerSetupTrace = (owner: string, attacker: string): RecordedRequestExchange[] => [
      ex({ exchangeId: 'e_bystander', method: 'GET', pathAndQuery: '/api/health', status: 200, persona: 'org_b_member', timestampMs: 500 }),
      ex({ exchangeId: 'e_create', method: 'POST', pathAndQuery: '/api/projects', status: 201, persona: owner, requestJson: { name: 'Alpha' }, responseJson: { id: 'proj_881', tenant_id: 'org-a' }, timestampMs: 1000 }),
      ex({ exchangeId: 'e_ctrl', method: 'GET', pathAndQuery: '/api/projects/proj_881', status: 401, timestampMs: 1500 }),
      ex({ exchangeId: 'e_read', method: 'GET', pathAndQuery: '/api/projects/proj_881', status: 200, persona: attacker, responseJson: { id: 'proj_881', tenant_id: 'org-a', secret: 'val' }, timestampMs: 2000 }),
    ]

    test('preserves org_b_owner as cross-tenant attacker on bola/bola_write/idor/cross_tenant_*/broken_access_control', () => {
      for (const vulnClass of ['bola', 'bola_write', 'idor', 'cross_tenant_data_access', 'broken_access_control']) {
        const compiled = compileTraceToKovoVerifyScript({
          submission: {
            title: `cross tenant ${vulnClass}`,
            vulnClass,
            exchangeIds: ['e_create', 'e_read'],
            terminalExchangeId: 'e_read',
            controlExchangeId: 'e_ctrl',
            attackerPersona: 'org_b_owner',
            ownerSetupExchangeIds: ['e_create'],
          },
          exchanges: ownerSetupTrace('org_a_member', 'org_b_owner'),
          allowedPersonas: ['org_a_member', 'org_b_member', 'org_b_owner'],
          personaMetadata: FOUR_PERSONA_META,
          runOrigin: ORIGIN,
        })
        assert.equal(compiled.ok, true, `${vulnClass}: ${compiled.uncompilableReasons.join('; ')}`)
        assert.match(lineOf(compiled.script!, 'const step_1 = await ch.step('), /as: "org_a_member".*role: "setup"/, vulnClass)
        assert.match(lineOf(compiled.script!, 'const step_2 = await ch.step('), /as: "org_b_owner".*role: "probe"/, vulnClass)
        if (vulnClass === 'cross_tenant_data_access') {
          assert.equal(compiled.terminalVulnClass, 'cross_tenant', 'single-tenant cross-tenant owner must not emit dual_tenant_abac')
        }
      }
    })

    test('supports org_a_owner victim setup -> org_b_owner cross-tenant attacker', () => {
      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: 'org_a_owner setup -> org_b_owner read',
          vulnClass: 'bola',
          exchangeIds: ['e_create', 'e_read'],
          terminalExchangeId: 'e_read',
          controlExchangeId: 'e_ctrl',
          attackerPersona: 'org_b_owner',
          ownerSetupExchangeIds: ['e_create'],
        },
        exchanges: ownerSetupTrace('org_a_owner', 'org_b_owner'),
        allowedPersonas: ['org_a_member', 'org_b_member', 'org_b_owner'],
        personaMetadata: FOUR_PERSONA_META,
        runOrigin: ORIGIN,
      })
      assert.equal(compiled.ok, true)
      assert.match(lineOf(compiled.script!, 'const step_1 = await ch.step('), /as: "org_a_owner".*role: "setup"/)
      assert.match(lineOf(compiled.script!, 'const step_2 = await ch.step('), /as: "org_b_owner".*role: "probe"/)
    })

    test('rejects same-tenant org_a_owner, global superadmin, and disallowed classes (bfla/privilege_escalation/dual_tenant_abac/temporal_revocation)', () => {
      // Same-tenant org_a_owner against org-a resource must be replaced and ownerSetup dropped.
      const sameTenant = compileTraceToKovoVerifyScript({
        submission: {
          title: 'same tenant owner',
          vulnClass: 'bola',
          exchangeIds: ['e_create', 'e_read'],
          terminalExchangeId: 'e_read',
          controlExchangeId: 'e_ctrl',
          attackerPersona: 'org_a_owner',
          ownerSetupExchangeIds: ['e_create'],
        },
        exchanges: ownerSetupTrace('org_a_member', 'org_a_owner'),
        allowedPersonas: ['org_a_member', 'org_b_member', 'org_a_owner'],
        personaMetadata: FOUR_PERSONA_META,
        runOrigin: ORIGIN,
      })
      assert.equal(sameTenant.ok, true)
      assert.doesNotMatch(lineOf(sameTenant.script!, 'const step_1 = await ch.step('), /role: "setup"/)
      assert.ok(sameTenant.warnings.some(w => w.includes('ownerSetup tag on exchange "e_create" ignored')))

      // Global superadmin against org-a route must be replaced.
      const superadmin = compileTraceToKovoVerifyScript({
        submission: {
          title: 'superadmin shortcut',
          vulnClass: 'bola',
          exchangeIds: ['e_term'],
          terminalExchangeId: 'e_term',
          attackerPersona: 'superadmin',
        },
        exchanges: [
          ex({ exchangeId: 'e_term', method: 'GET', pathAndQuery: '/api/orgs/org-a/secrets', status: 200, persona: 'superadmin', responseJson: { tenant_id: 'org-a', ok: true } }),
        ],
        allowedPersonas: ['org_b_member', 'superadmin'],
        personaMetadata: FOUR_PERSONA_META,
        runOrigin: ORIGIN,
      })
      assert.equal(superadmin.ok, true)
      assert.match(lineOf(superadmin.script!, 'const step_1 = await ch.step('), /as: "org_b_member"/)

      // Disallowed classes must replace org_b_owner even against org-a.
      for (const badCls of ['bfla', 'privilege_escalation', 'dual_tenant_abac', 'temporal_revocation']) {
        const res = compileTraceToKovoVerifyScript({
          submission: {
            title: `disallowed ${badCls}`,
            vulnClass: badCls,
            exchangeIds: ['e_term'],
            terminalExchangeId: 'e_term',
            attackerPersona: 'org_b_owner',
          },
          exchanges: [
            ex({ exchangeId: 'e_term', method: 'GET', pathAndQuery: '/api/orgs/org-a/admin', status: 200, persona: 'org_b_owner', responseJson: { tenant_id: 'org-a', ok: true } }),
          ],
          allowedPersonas: ['org_b_member', 'org_b_owner'],
          personaMetadata: FOUR_PERSONA_META,
          runOrigin: ORIGIN,
        })
        assert.equal(res.ok, true, badCls)
        assert.match(lineOf(res.script!, 'const step_1 = await ch.step('), /as: "org_b_member"/, `${badCls} must replace org_b_owner`)
      }
    })
  })

  describe('causal-autocompiler-emit.ts ownerSetup & stateful prereq provenance', () => {
    test('isOwnerSetupHop and ownerSetupExchangeIds allow cross-tenant owner pairs and reject same-tenant/global/unscoped/dual', () => {
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_member' }, 'org_b_owner'), true)
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_owner' }, 'org_b_owner'), true)
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_owner' }, 'org_b_member'), true)
      assert.deepEqual(
        ownerSetupExchangeIds([
          { exchangeId: 'h1', method: 'POST', status: 201, personaId: 'org_a_owner' },
          { exchangeId: 'h2', method: 'GET', status: 200, personaId: 'org_b_owner' },
        ]),
        ['h1'],
      )
      // Opaque handles with structured metadata
      const opaqueMeta: PersonaMetadataInput[] = [
        { handle: 'acct_1', tenantRef: 'org-a', privilege: 'member' },
        { handle: 'acct_3', tenantRef: 'org-b', privilege: 'owner' },
      ]
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'acct_1' }, 'acct_3', opaqueMeta), true)

      // Negative cases
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_member' }, 'org_a_owner'), false, 'same-tenant owner attacker')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_owner' }, 'org_a_member'), false, 'same-tenant owner setup')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_member' }, 'superadmin'), false, 'global superadmin')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'user-a' }, 'org_b_owner'), false, 'unknown victim tenant')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'admin' }, 'user-b'), false, 'unscoped admin')
      assert.equal(isOwnerSetupHop({ method: 'POST', status: 201, personaId: 'org_a_member' }, 'user-b__tenant2'), false, 'multi-tenant handle')
      assert.equal(isCrossTenantOwnerPair({ handle: 'org_a_owner' }, { handle: 'org_a_admin' }), false, 'same-tenant owner+admin')
    })

    test('selectStatefulPrerequisites links cross-tenant org_a_owner create into org_b_owner read, but rejects same-tenant owner', () => {
      const mkEx = (seq: number, id: string, method: string, path: string, personaId: string, responseJson?: unknown): BrokerExchangeRecord => ({
        exchangeId: id, seq, timestamp: seq * 1000, origin: ORIGIN, method, path, status: method === 'POST' ? 201 : 200,
        personaId, headers: {}, responseHeaders: {}, responseJson,
      })
      const createEx = mkEx(1, 'ex_create', 'POST', '/api/projects', 'org_a_owner', { id: 'proj_901' })
      const crossRead = mkEx(2, 'ex_cross', 'GET', '/api/projects/proj_901', 'org_b_owner', { id: 'proj_901' })
      const sameRead = mkEx(3, 'ex_same', 'GET', '/api/projects/proj_901', 'org_a_member', { id: 'proj_901' })
      const common = {
        excluded: new Set<string>(),
        depth: 0,
        maxCount: 4,
        resourceFamilyOf: (p: string) => p.split('/')[2] ?? '',
        chronologicalKey: (e: Pick<BrokerExchangeRecord, 'seq'>) => String(e.seq).padStart(6, '0'),
      }

      const crossPrereqs = selectStatefulPrerequisites({
        ...common,
        exchanges: [createEx, crossRead],
        target: crossRead,
        terminalPersonaId: 'org_b_owner',
        basePersonaId: 'org_b_owner',
      })
      assert.deepEqual(crossPrereqs.map(e => e.exchangeId), ['ex_create'])

      const samePrereqs = selectStatefulPrerequisites({
        ...common,
        exchanges: [createEx, sameRead],
        target: sameRead,
        terminalPersonaId: 'org_a_member',
        basePersonaId: 'org_a_member',
      })
      assert.deepEqual(samePrereqs.map(e => e.exchangeId), [])
    })
  })

  describe('idor-prompt-helpers.ts cross-tenant owner recipes & nudges', () => {
    const ANON: GridPrincipal = { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false }
    const ORG_A_MEMBER: GridPrincipal = { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] }
    const ORG_A_OWNER: GridPrincipal = { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] }
    const ORG_B_OWNER: GridPrincipal = { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] }
    const ORG_B_MEMBER: GridPrincipal = { id: 'org_b_member', tenantId: 'org-b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] }
    const SUPERADMIN: GridPrincipal = { id: 'superadmin', tenantId: 'org-b', role: 'superadmin', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] }
    const UNRESOLVED_USER: GridPrincipal = { id: 'user-a', tenantId: 'unresolved', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] }

    test('renders cross-tenant owner IDOR pairs and rejects same-tenant, global, and unresolved pairs', () => {
      const memToOwner = renderCrossAccountIdorRecipe([ANON, ORG_A_MEMBER, ORG_B_OWNER], [ORIGIN])
      assert.ok(memToOwner?.includes("Cross-Account IDOR pair ('org_a_member' -> 'org_b_owner')"), String(memToOwner))

      const ownerToOwner = renderCrossAccountIdorRecipe([ANON, ORG_A_OWNER, ORG_B_OWNER], [ORIGIN])
      assert.ok(ownerToOwner?.includes("Cross-Account IDOR pair ('org_a_owner' -> 'org_b_owner')"), String(ownerToOwner))

      assert.equal(renderCrossAccountIdorRecipe([ANON, ORG_A_MEMBER, ORG_A_OWNER], [ORIGIN]), undefined, 'same-tenant owner must not pair')
      assert.equal(renderCrossAccountIdorRecipe([ANON, ORG_A_MEMBER, SUPERADMIN], [ORIGIN]), undefined, 'superadmin must not pair')
      assert.equal(renderCrossAccountIdorRecipe([ANON, UNRESOLVED_USER, ORG_B_OWNER], [ORIGIN]), undefined, 'unresolved victim tenant must not pair with owner')
    })

    test('branch second-persona tracker nudges cross-tenant owner and never nudges same-tenant owner or superadmin', () => {
      // 4-persona scan: org_a_owner mutates -> skips same-tenant org_a_member, nudges cross-tenant org_b_member.
      const tracker4 = createBranchSecondPersonaTracker({
        principals: [ANON, ORG_A_OWNER, ORG_A_MEMBER, ORG_B_OWNER, ORG_B_MEMBER],
      })
      tracker4.observe(
        { tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'POST', path: '/api/projects' },
        JSON.stringify({ status: 201, wireSent: true, exchangeId: 'ex_1' }),
      )
      const nudge4 = tracker4.consumeNudge()
      assert.ok(nudge4?.includes("'org_a_owner'") && nudge4?.includes("'org_b_member'"), String(nudge4))

      // Cross-tenant member + owner: org_a_member mutates -> nudges org_b_owner.
      const trackerCross = createBranchSecondPersonaTracker({
        principals: [ANON, ORG_A_MEMBER, ORG_B_OWNER],
      })
      trackerCross.observe(
        { tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/projects' },
        JSON.stringify({ status: 201, wireSent: true, exchangeId: 'ex_2' }),
      )
      const nudgeCross = trackerCross.consumeNudge()
      assert.ok(nudgeCross?.includes("'org_a_member'") && nudgeCross?.includes("'org_b_owner'"), String(nudgeCross))

      // Same-tenant member + owner: stays silent.
      const trackerSame = createBranchSecondPersonaTracker({
        principals: [ANON, ORG_A_MEMBER, ORG_A_OWNER],
      })
      trackerSame.observe(
        { tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/projects' },
        JSON.stringify({ status: 201, wireSent: true, exchangeId: 'ex_3' }),
      )
      assert.equal(trackerSame.consumeNudge(), undefined)

      // Member + superadmin: stays silent.
      const trackerGlobal = createBranchSecondPersonaTracker({
        principals: [ANON, ORG_A_MEMBER, SUPERADMIN],
      })
      trackerGlobal.observe(
        { tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/projects' },
        JSON.stringify({ status: 201, wireSent: true, exchangeId: 'ex_4' }),
      )
      assert.equal(trackerGlobal.consumeNudge(), undefined)
    })
  })
})
