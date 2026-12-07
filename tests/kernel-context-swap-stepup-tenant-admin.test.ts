/**
 * C21 R3-05 confirmation-kernel pins (@kernel, pure + sync): tenant-context (header / arg) swapped collection baseline
 * disclosure with Next-Flight leaf decode (`tenancy_canary`), protocol-decoded mass-assign readbacks and the 5-arm
 * `step_up_bypass` sub-oracle (`protocol-state`), and the `tenant_resource_admin` lattice effect (`intra_tenant_rbac`).
 * Every capability ships a confirming control-vs-variant chain plus rejecting clean twins, and the
 * `tests/parity/corpus/c21-*.json` `c21Pins` entries replay against the real oracles.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateStepUpFactorBypass as kernelStepUp } from '../src/server/kernel/index.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type AuthorityTwinMassAssignInput,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app.example.test'
const clone = <T>(v: T): T => structuredClone(v)

// ------------------------------------------------------------------ 1. tenant-context swapped collection baseline

const VID = 'prj_7Hq2Lk9Xw4Rz'
const VICTIM_ROW = { id: VID, name: 'Roadmap', secretNote: 'Zq8-Kp3-Vw7-Lm2-Tx5' }
const ATTACKER_ROW = { id: 'prj_3Bn8Pd5Yc1Gs', name: 'Mine', secretNote: 'Ab4-Cd9-Ef2-Gh6-Jk1' }
const victim = {
  actorPersona: 'tenant-v:owner',
  actorTenant: 'tenant-v',
  credentialFingerprint: 'fp-victim',
}
const attacker = {
  actorPersona: 'tenant-a:member',
  actorTenant: 'tenant-a',
  credentialFingerprint: 'fp-attacker',
}
const anonActor = { actorPersona: null, actorTenant: null, credentialFingerprint: null }

function tx(
  exchangeId: string,
  seq: number,
  who: typeof victim | typeof attacker | typeof anonActor,
  tenantHeader: string | null,
  status: number,
  responseJson?: unknown,
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/projects',
    requestHeaders: {
      accept: 'application/json',
      ...(tenantHeader ? { 'x-tenant-id': tenantHeader } : {}),
    },
    status,
    ...(responseJson !== undefined ? { responseJson } : {}),
    ...who,
    ...extra,
  }
}

function headerSwapTp(): TenancyCanaryInput {
  return {
    mode: 'read',
    victimCanary: VID,
    hostMintLedger: [
      {
        canary: VID,
        ownerPersona: 'tenant-v:owner',
        ownerTenant: 'tenant-v',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: tx('setup', 1, victim, 'tenant-v', 200, { items: [VICTIM_ROW] }),
    attackerBaselineExchange: tx('baseline', 2, attacker, 'tenant-a', 200, {
      items: [ATTACKER_ROW],
    }),
    probeExchange: tx('probe', 3, attacker, 'tenant-v', 200, { items: [clone(VICTIM_ROW)] }),
    anonExchanges: [tx('anon', 4, anonActor, 'tenant-v', 401, { error: 'unauthenticated' })],
    transcript: [],
  }
}

describe('tenancy_canary tenant-context swapped collection baseline (@kernel)', () => {
  it('confirms a header-swapped collection read exposing the victim object with non-reflected attribution', () => {
    const v = evaluateTenancyCanary(headerSwapTp())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('confirms a GraphQL tenant-arg swap and a Next-Flight (text/x-component) collection payload', () => {
    const gql = (tenant: string) => ({
      method: 'POST',
      path: '/graphql',
      requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
      requestBody: {
        query: 'query Projects($orgId: ID!) { projects(orgId: $orgId) { id name secretNote } }',
        variables: { orgId: tenant },
      },
    })
    const i = headerSwapTp() as { -readonly [K in keyof TenancyCanaryInput]: any }
    for (const [k, t] of [
      ['victimSetupExchange', 'tenant-v'],
      ['attackerBaselineExchange', 'tenant-a'],
      ['probeExchange', 'tenant-v'],
    ] as const) {
      i[k] = { ...i[k], ...gql(t), responseJson: { data: { projects: i[k].responseJson.items } } }
    }
    i.anonExchanges = [{ ...i.anonExchanges[0], ...gql('tenant-v') }]
    const v = evaluateTenancyCanary(i)
    assert.equal(v.confirmed, true, `graphql arg swap: ${v.rejectedBy}: ${v.reason}`)
    // Arg swap plus any other variable drift is not a pure tenant-context swap.
    i.probeExchange.requestBody = {
      ...i.probeExchange.requestBody,
      variables: { orgId: 'tenant-v', first: 50 },
    }
    assert.equal(evaluateTenancyCanary(i).confirmed, false)

    const f = headerSwapTp() as { -readonly [K in keyof TenancyCanaryInput]: any }
    const flight = (rows: unknown) => `0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(rows)}\n`
    for (const k of ['victimSetupExchange', 'attackerBaselineExchange', 'probeExchange'] as const) {
      const { responseJson, ...rest } = f[k]
      f[k] = {
        ...rest,
        responseHeaders: { 'content-type': 'text/x-component' },
        responseBody: flight(responseJson),
      }
    }
    const vf = evaluateTenancyCanary(f)
    assert.equal(vf.confirmed, true, `flight: ${vf.rejectedBy}: ${vf.reason}`)
    // A Flight error frame never yields a data leaf: the anchor object is unverified.
    f.victimSetupExchange = {
      ...f.victimSetupExchange,
      responseBody: '0:{"a":"$@1"}\n1:E{"digest":"x","message":"boom"}\n',
    }
    assert.equal(evaluateTenancyCanary(f).confirmed, false)
  })

  it('FP: shared/public list returns the same item in the attacker baseline', () => {
    const i = headerSwapTp() as any
    i.attackerBaselineExchange.responseJson = { items: [ATTACKER_ROW, clone(VICTIM_ROW)] }
    assert.equal(evaluateTenancyCanary(i).rejectedBy, 'baseline_object_in_attacker_collection')
  })

  it('FP: no tenant header/arg difference between baseline and probe', () => {
    const i = headerSwapTp() as any
    i.attackerBaselineExchange.requestHeaders = { ...i.probeExchange.requestHeaders }
    assert.equal(evaluateTenancyCanary(i).rejectedBy, 'tenant_context_not_swapped')
    const j = headerSwapTp() as any
    j.probeExchange.requestHeaders = { ...j.probeExchange.requestHeaders, 'x-debug': '1' }
    assert.equal(evaluateTenancyCanary(j).rejectedBy, 'tenant_context_request_mismatch')
  })

  it('FP: anonymous control carrying the victim tenant header returns 2xx', () => {
    const i = headerSwapTp() as any
    i.anonExchanges = [tx('anon', 4, anonActor, 'tenant-v', 200, { items: [clone(VICTIM_ROW)] })]
    assert.equal(evaluateTenancyCanary(i).rejectedBy, 'public_route_or_anon_canary_leak')
    // Denied anon control WITHOUT the victim tenant context does not satisfy invariant 4.
    const j = headerSwapTp() as any
    j.anonExchanges = [tx('anon', 4, anonActor, null, 401, { error: 'unauthenticated' })]
    assert.equal(evaluateTenancyCanary(j).rejectedBy, 'tenant_context_anon_not_denied')
  })

  it('FP: persona / operation drift and a victim-reflected-only probe fail closed', () => {
    const p = headerSwapTp() as any
    p.attackerBaselineExchange = { ...p.attackerBaselineExchange, actorPersona: 'tenant-a:admin' }
    assert.equal(evaluateTenancyCanary(p).rejectedBy, 'tenant_context_actor_mismatch')
    const o = headerSwapTp() as any
    o.attackerBaselineExchange = { ...o.attackerBaselineExchange, seq: 5 }
    assert.equal(evaluateTenancyCanary(o).rejectedBy, 'tenant_context_operation_mismatch')
    // Probe object carries nothing private beyond the id + the (request-reflected) tenant: attribution fails.
    const r = headerSwapTp() as any
    r.victimSetupExchange.responseJson = { items: [{ id: VID, tenant: 'tenant-v' }] }
    r.probeExchange.responseJson = { items: [{ id: VID, tenant: 'tenant-v' }] }
    assert.equal(evaluateTenancyCanary(r).confirmed, false)
  })
})

// ------------------------------------------------------------------ 2. protocol-decoded mass-assign readbacks

type PEx = Record<string, unknown> & { exchangeId: string; seq: number }
const pex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: object = {},
): PEx => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  principalId: 'alice',
  credentialFingerprint: 'fp-alice',
  ...extra,
})
const gqlRead = (id: string, seq: number, data: unknown) =>
  pex(id, seq, 'POST', '/graphql', 200, {
    requestHeaders: { 'content-type': 'application/json' },
    requestJson: { query: 'query Me { me { id displayName isAdmin } }' },
    responseJson: { data: { me: data } },
  })

function massAssignGraphqlTp(): AuthorityTwinMassAssignInput {
  return {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['isAdmin'],
    restrictedReadPath: ['me', 'isAdmin'],
    attackerValue: true,
    benignFieldPath: ['displayName'],
    benignValue: 'Alice B',
    benignReadPath: ['me', 'displayName'],
    writerAuthority: {
      hostVerified: true,
      principalId: 'alice',
      privilege: 'low_priv',
      tenant: 'tenant-a',
    },
    restrictedFieldPremise: {
      kind: 'schema_read_only',
      hostVerified: true,
      target: { method: 'PATCH', pathTemplate: '/api/v1/profile' },
      fieldPath: ['isAdmin'],
      declaration: 'read_only',
      schemaRef: '#/components/schemas/ProfileInput',
      file: 'openapi.yaml',
      line: 7,
    },
    beforeReadback: gqlRead('before', 1, {
      id: 'u1',
      displayName: 'Alice',
      isAdmin: false,
    }) as never,
    benignControlWrite: pex('benign', 2, 'PATCH', '/api/v1/profile', 200, {
      requestJson: { displayName: 'Alice B' },
    }) as never,
    cleanTwinReadback: gqlRead('twin', 3, {
      id: 'u1',
      displayName: 'Alice B',
      isAdmin: false,
    }) as never,
    probeWrite: pex('probe', 4, 'PATCH', '/api/v1/profile', 200, {
      requestJson: { isAdmin: true },
    }) as never,
    afterReadback: gqlRead('after', 5, {
      id: 'u1',
      displayName: 'Alice B',
      isAdmin: true,
    }) as never,
  }
}

describe('authority_twin_mass_assign protocol-decoded readbacks (@kernel)', () => {
  it('confirms with GraphQL query readbacks (codec dataPayload) and tRPC query readbacks', () => {
    const v = evaluateAuthorityTwinMassAssign(massAssignGraphqlTp())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    const i = massAssignGraphqlTp() as any
    for (const k of ['beforeReadback', 'cleanTwinReadback', 'afterReadback']) {
      const me = i[k].responseJson.data.me
      i[k] = pex(i[k].exchangeId, i[k].seq, 'GET', '/api/trpc/user.me', 200, {
        responseJson: { result: { data: me } },
      })
    }
    i.restrictedReadPath = ['isAdmin']
    i.benignReadPath = ['displayName']
    const t = evaluateAuthorityTwinMassAssign(i)
    assert.equal(t.confirmed, true, `trpc: ${t.rejectedBy}: ${t.reason}`)
  })

  it('FP: GraphQL mutation readbacks, mixed operations, or an errors envelope never count as readbacks', () => {
    const m = massAssignGraphqlTp() as any
    m.afterReadback.requestJson = { query: 'mutation { touch { me { isAdmin } } }' }
    assert.equal(
      evaluateAuthorityTwinMassAssign(m).rejectedBy,
      'authority_twin_mass_assign_readback_mismatch',
    )
    const x = massAssignGraphqlTp() as any
    x.afterReadback.requestJson = { query: 'query Me { viewer { id displayName isAdmin } }' }
    assert.equal(
      evaluateAuthorityTwinMassAssign(x).rejectedBy,
      'authority_twin_mass_assign_readback_mismatch',
    )
    const e = massAssignGraphqlTp() as any
    e.afterReadback.responseJson = {
      data: { me: { isAdmin: true } },
      errors: [{ message: 'forbidden' }],
    }
    assert.equal(evaluateAuthorityTwinMassAssign(e).confirmed, false)
    // Server default still vetoes through the decoded payload.
    const d = massAssignGraphqlTp() as any
    d.cleanTwinReadback.responseJson.data.me.isAdmin = true
    assert.equal(
      evaluateAuthorityTwinMassAssign(d).rejectedBy,
      'authority_twin_mass_assign_server_defaulted',
    )
  })
})

// ------------------------------------------------------------------ 3. step_up_bypass

function stepUpTp(): StepUpFactorBypassInput {
  const read = (id: string, seq: number, active: boolean) =>
    pex(id, seq, 'GET', '/api/v1/account/security', 200, {
      responseJson: { mfa: { factorActive: active, kind: 'totp' } },
    })
  return {
    effect: 'factor_removal',
    statePath: ['mfa', 'factorActive'],
    wrongFactorControl: pex('wrong', 1, 'POST', '/api/v1/account/mfa/disable', 403, {
      stepUpFactor: 'invalid',
      requestJson: { code: '000000' },
      responseJson: { error: 'invalid_factor' },
    }) as never,
    unauthControl: pex('unauth', 2, 'POST', '/api/v1/account/mfa/disable', 401, {
      principalId: null,
      credentialFingerprint: null,
      responseJson: { error: 'unauthenticated' },
    }) as never,
    beforeStateReadback: read('before', 3, true) as never,
    factorlessProbe: pex('probe', 4, 'POST', '/api/v1/account/mfa/disable', 200, {
      stepUpFactor: 'omitted',
      requestJson: {},
      responseJson: { disabled: true },
    }) as never,
    afterStateReadback: read('after', 5, false) as never,
    transcript: [],
  }
}

describe('step_up_bypass 5-arm oracle (@kernel)', () => {
  it('confirms factor removal and account deletion (404 / same-credential 401 / null) without the factor', () => {
    const v = evaluateStepUpFactorBypass(stepUpTp())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.oracleId, 'step_up_bypass')
    assert.equal(kernelStepUp(stepUpTp()).confirmed, true)
    assert.equal(
      evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: stepUpTp() }).confirmed,
      true,
    )
    const del = (status: number, json: unknown) => {
      const i = stepUpTp() as any
      i.effect = 'resource_deletion'
      i.statePath = ['account']
      for (const k of ['wrongFactorControl', 'unauthControl', 'factorlessProbe'])
        i[k] = { ...i[k], method: 'DELETE', pathAndQuery: '/api/v1/account' }
      i.beforeStateReadback = pex('before', 3, 'GET', '/api/v1/account', 200, {
        responseJson: { account: { id: 'u1' } },
      })
      i.afterStateReadback = pex('after', 5, 'GET', '/api/v1/account', status, {
        responseJson: json,
      })
      return i
    }
    for (const [s, j] of [
      [404, { error: 'not_found' }],
      [401, { error: 'unauthenticated' }],
      [200, { account: null }],
    ] as const) {
      const r = evaluateStepUpFactorBypass(del(s, j))
      assert.equal(r.confirmed, true, `delete ${s}: ${r.rejectedBy}`)
    }
    // A 401 after-readback under a different credential is session churn, not deletion.
    const churn = del(401, { error: 'unauthenticated' })
    churn.afterStateReadback.credentialFingerprint = 'fp-rotated'
    assert.equal(evaluateStepUpFactorBypass(churn).rejectedBy, 'step_up_bypass_state_not_persisted')
  })

  it('FP: factor not active before, wrong factor not denied, effect not persisted', () => {
    const a = stepUpTp() as any
    a.beforeStateReadback.responseJson.mfa.factorActive = false
    assert.equal(evaluateStepUpFactorBypass(a).rejectedBy, 'step_up_bypass_before_not_active')
    const w = stepUpTp() as any
    w.wrongFactorControl.status = 200
    w.wrongFactorControl.responseJson = { disabled: true }
    assert.equal(evaluateStepUpFactorBypass(w).rejectedBy, 'step_up_bypass_wrong_factor_accepted')
    const n = stepUpTp() as any
    n.wrongFactorControl.status = 404
    assert.equal(evaluateStepUpFactorBypass(n).rejectedBy, 'step_up_bypass_wrong_factor_not_denied')
    const p = stepUpTp() as any
    p.afterStateReadback.responseJson.mfa.factorActive = true
    assert.equal(evaluateStepUpFactorBypass(p).rejectedBy, 'step_up_bypass_state_not_persisted')
  })

  it('FP: custody — unauth route, tags, ordering, intervening mutation, principal drift', () => {
    const u = stepUpTp() as any
    u.unauthControl.status = 200
    u.unauthControl.responseJson = { disabled: true }
    assert.equal(evaluateStepUpFactorBypass(u).rejectedBy, 'step_up_bypass_unauth_route')
    const t = stepUpTp() as any
    t.factorlessProbe.stepUpFactor = 'valid'
    assert.equal(evaluateStepUpFactorBypass(t).rejectedBy, 'step_up_bypass_factor_tags')
    const o = stepUpTp() as any
    o.wrongFactorControl.seq = 6
    assert.equal(evaluateStepUpFactorBypass(o).rejectedBy, 'step_up_bypass_ordering')
    const m = stepUpTp() as any
    m.factorlessProbe.seq = 5
    m.afterStateReadback.seq = 7
    m.transcript = [
      pex('other', 6, 'POST', '/api/v1/account/mfa/disable', 200, {
        requestJson: { code: '123456' },
      }),
    ]
    assert.equal(evaluateStepUpFactorBypass(m).rejectedBy, 'step_up_bypass_intervening_mutation')
    assert.equal(
      evaluateStepUpFactorBypass({ ...stepUpTp(), transcript: undefined as never }).rejectedBy,
      'step_up_bypass_missing_transcript',
    )
    const s = stepUpTp() as any
    s.afterStateReadback.principalId = 'mallory'
    assert.equal(evaluateStepUpFactorBypass(s).rejectedBy, 'step_up_bypass_session_custody')
    const r = stepUpTp() as any
    r.afterStateReadback.pathAndQuery = '/api/v1/account/other'
    assert.equal(evaluateStepUpFactorBypass(r).rejectedBy, 'step_up_bypass_readback_mismatch')
  })
})

// ------------------------------------------------------------------ 4. tenant_resource_admin lattice effect

const RB_ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_rb_c21a1b2c3d4e5f60718293a4b5c6d7e8'
const member = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
const owner = { actorPersona: 'org-a:owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const peer = { actorPersona: 'org-b:owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const opKey = (method: string, path: string): string =>
  decodeProtocolRequest({ origin: RB_ORIGIN, method, path }).operationKey
const rx = (
  id: string,
  seq: number,
  who: typeof member | typeof owner | typeof peer | null,
  method: string,
  path: string,
  status: number,
  requestBody?: unknown,
  responseJson?: unknown,
): IntraTenantRbacExchange => ({
  exchangeId: id,
  seq,
  origin: RB_ORIGIN,
  method,
  path,
  status,
  ...(requestBody !== undefined ? { requestBody } : {}),
  ...(responseJson !== undefined ? { responseJson } : {}),
  actorPersona: who?.actorPersona ?? null,
  actorTenant: who?.actorTenant ?? null,
  actorRole: who?.actorRole ?? null,
})

function tenantAdminTp(
  path = '/api/projects/p_4821/settings',
  targetSubject = 'p_4821',
  scope: 'sibling' | 'route' = 'sibling',
  routeTemplate = '/api/projects/:id',
): IntraTenantRbacInput {
  const readPath = path.replace(/\/[a-z-]+$/, '')
  const premise = {
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey: opKey('PATCH', path),
    file: 'src/routes/projects.ts',
    line: 12,
    symbol: 'projectsRouter',
    guardPattern: 'requireRole("admin")',
    requiredRole: 'admin',
    scope,
    routeTemplate,
    effectKind: 'tenant_resource_admin',
    targetSubject,
    actorSubject: 'u_member3',
  } as unknown as IntraTenantRolePremise
  return {
    probeExchange: rx(
      'probe',
      3,
      member,
      'PATCH',
      path,
      200,
      { retentionNote: MARK },
      { ok: true, id: targetSubject },
    ),
    premise,
    privilegedControlExchange: rx(
      'priv',
      1,
      owner,
      'PATCH',
      path,
      200,
      { retentionNote: 'owner-set' },
      { ok: true, id: targetSubject },
    ),
    beforeReadExchange: rx('before', 2, owner, 'GET', readPath, 200, undefined, {
      id: targetSubject,
      retentionNote: 'owner-set',
    }),
    afterReadExchange: rx('after', 4, owner, 'GET', readPath, 200, undefined, {
      id: targetSubject,
      retentionNote: MARK,
    }),
    anonExchanges: [rx('anon', 5, null, 'PATCH', path, 401, undefined, { error: 'unauthorized' })],
    controlExchanges: [rx('peer', 6, peer, 'PATCH', path, 404, undefined, { error: 'not_found' })],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'retentionNote',
  }
}

describe('intra_tenant_rbac tenant_resource_admin lattice effect (@kernel)', () => {
  it('confirms a member mutating shared tenant resource state guarded by an attested admin sibling / router guard', () => {
    const v = evaluateIntraTenantRbac(tenantAdminTp())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.evidence.readbackVerified, true)
    const r = evaluateIntraTenantRbac(
      tenantAdminTp(undefined, undefined, 'route', '/api/projects/:id'),
    )
    assert.equal(r.confirmed, true, `route: ${r.rejectedBy}: ${r.reason}`)
  })

  it('FP: member updates its own user profile / preferences (self subject)', () => {
    const v = evaluateIntraTenantRbac(
      tenantAdminTp('/api/users/u_member3/preferences', 'u_member3', 'sibling', '/api/users/:id'),
    )
    assert.equal(v.rejectedBy, 'invalid_whitebox_guard_premise')
  })

  it('FP: no verified admin sibling guard on the same resource / router', () => {
    const elsewhere = evaluateIntraTenantRbac(
      tenantAdminTp(undefined, undefined, 'sibling', '/api/billing/:id'),
    )
    assert.equal(elsewhere.rejectedBy, 'invalid_whitebox_guard_premise')
    const missing = tenantAdminTp() as any
    delete missing.premise.routeTemplate
    assert.equal(evaluateIntraTenantRbac(missing).rejectedBy, 'invalid_whitebox_guard_premise')
    const unverified = tenantAdminTp() as any
    unverified.premise.hostVerified = false
    assert.equal(evaluateIntraTenantRbac(unverified).confirmed, false)
    const editorGuard = tenantAdminTp() as any
    editorGuard.premise.requiredRole = 'editor'
    editorGuard.premise.guardPattern = 'requireRole("editor")'
    assert.equal(evaluateIntraTenantRbac(editorGuard).confirmed, false)
    // A router guard must be a segment prefix of the probe route.
    const route = evaluateIntraTenantRbac(
      tenantAdminTp(undefined, undefined, 'route', '/api/projects/:id/members'),
    )
    assert.equal(route.rejectedBy, 'invalid_whitebox_guard_premise')
  })

  it('FP: readback not bound to the shared resource subject, missing marker, or anon not denied', () => {
    const rb = tenantAdminTp() as any
    rb.beforeReadExchange = { ...rb.beforeReadExchange, path: '/api/users/u_member3' }
    rb.afterReadExchange = { ...rb.afterReadExchange, path: '/api/users/u_member3' }
    assert.equal(evaluateIntraTenantRbac(rb).rejectedBy, 'tenant_resource_readback_unbound')
    const nm = tenantAdminTp() as any
    delete nm.readbackMarker
    assert.equal(evaluateIntraTenantRbac(nm).rejectedBy, 'tenant_resource_readback_unbound')
    assert.equal(
      evaluateIntraTenantRbac({ ...tenantAdminTp(), anonExchanges: [] }).confirmed,
      false,
    )
  })
})

// ------------------------------------------------------------------ corpus pins

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
interface Pin {
  id: string
  side: 'tp' | 'fp'
  oracle: string
  expectedRejectedBy?: string
  input: unknown
}
const PIN_EVALUATORS: Record<
  string,
  (i: any) => { confirmed: boolean; rejectedBy: string | null; reason: string }
> = {
  tenancy_canary: evaluateTenancyCanary,
  step_up_bypass: evaluateStepUpFactorBypass,
  authority_twin_mass_assign: evaluateAuthorityTwinMassAssign,
  intra_tenant_rbac_bfla: evaluateIntraTenantRbac,
}

describe('c21 R3-05 corpus pins (@kernel)', () => {
  const cases = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('c21-') && f.endsWith('.json'))
    .sort()
    .map(
      f =>
        JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
          id: string
          side: string
          expected: { confirmed: boolean }
          c21Pins: Pin[]
        },
    )

  it('ships >= 8 rejecting FP cases with a confirming clean twin each, covering all four capabilities', () => {
    const fps = cases.filter(c => c.side === 'fp' && c.expected.confirmed === false)
    assert.ok(fps.length >= 8, `expected >= 8 c21 FP cases, found ${fps.length}`)
    for (const c of cases)
      assert.ok(c.c21Pins.some(p => p.side === 'fp') && c.c21Pins.some(p => p.side === 'tp'), c.id)
    assert.deepEqual(
      [...new Set(cases.flatMap(c => c.c21Pins.map(p => p.oracle)))].sort(),
      Object.keys(PIN_EVALUATORS).sort(),
    )
  })

  it('every FP pin rejects with its pinned rejectedBy and every clean twin confirms', () => {
    for (const c of cases) {
      for (const p of c.c21Pins) {
        const v = PIN_EVALUATORS[p.oracle]!(p.input)
        if (p.side === 'tp')
          assert.equal(v.confirmed, true, `${c.id}/${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${c.id}/${p.id}: ${v.reason}`)
      }
    }
  })
})
