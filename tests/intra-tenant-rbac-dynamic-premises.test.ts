/**
 * C32-W0-K1 (@kernel): Tier 1 (`server_page_gate`) and Tier 2 (`dynamic_sibling_denial`)
 * dynamic intra-tenant RBAC premises, 7 clean-twin anti-FP corpus pins + R3-05 review pins, and static premise parity.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1'
const OWNER_HDR = { cookie: 'sid=c32-unit-owner' }
const MEMBER_HDR = { cookie: 'sid=c32-unit-member' }
const MARK = 'kovo_rb_c32unit0a1b2c3d4e5f60718293a4'

interface C32Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'intra_tenant_rbac_bfla'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}

interface C32CorpusFile {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expected: { readonly confirmed: boolean }
  readonly covers?: { readonly files?: readonly string[] }
  readonly c32Pins: readonly C32Pin[]
}

function ex(
  overrides: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>,
): IntraTenantRbacExchange {
  return {
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...overrides,
  }
}

function ownerEx(
  overrides: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>,
): IntraTenantRbacExchange {
  return ex({
    actorPersona: 'org-a:owner',
    actorRole: 'owner',
    requestHeaders: OWNER_HDR,
    ...overrides,
  })
}

function anonEx(
  overrides: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>,
): IntraTenantRbacExchange {
  return ex({
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    ...overrides,
  })
}

function makePageGateInput(
  opts: {
    memberDeniedPage?: IntraTenantRbacExchange
    ownerPage?: IntraTenantRbacExchange
    memberAlive?: IntraTenantRbacExchange | null
    extraTranscript?: readonly IntraTenantRbacExchange[]
    premiseOverrides?: Partial<Extract<IntraTenantRolePremise, { kind: 'server_page_gate' }>>
    probeOverrides?: Partial<IntraTenantRbacExchange>
    beforeOverrides?: Partial<IntraTenantRbacExchange>
    afterOverrides?: Partial<IntraTenantRbacExchange>
    anonSeq?: number
    readbackMarker?: string
    readbackField?: string
  } = {},
): IntraTenantRbacInput {
  const actHdr = { 'next-action': 'act_admin_save_01' }
  const ownerPage =
    opts.ownerPage ??
    ownerEx({
      exchangeId: 'owner_page',
      seq: 1,
      method: 'GET',
      path: '/admin/settings',
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<html><body><main><h1>Admin Settings</h1></main></body></html>',
    })
  const memberDeniedPage =
    opts.memberDeniedPage ??
    ex({
      exchangeId: 'member_page',
      seq: 2,
      method: 'GET',
      path: '/admin/settings',
      status: 403,
      responseJson: { error: 'forbidden' },
    })
  const memberAlive =
    opts.memberAlive === null
      ? null
      : (opts.memberAlive ??
        ex({
          exchangeId: 'member_alive',
          seq: 3,
          method: 'GET',
          path: '/api/me',
          status: 200,
          responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
        }))
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 4,
    method: 'POST',
    path: '/admin/settings',
    requestHeaders: { ...OWNER_HDR, ...actHdr },
    requestBody: ['org_set_1', 'owner-set'],
    status: 200,
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1"}\n',
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 5,
    method: 'GET',
    path: '/api/settings/org_set_1',
    status: 200,
    responseJson: { id: 'org_set_1', note: 'owner-set' },
    ...opts.beforeOverrides,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 6,
    method: 'POST',
    path: '/admin/settings',
    requestHeaders: { ...MEMBER_HDR, ...actHdr },
    requestBody: ['org_set_1', MARK],
    status: 200,
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1"}\n',
    ...opts.probeOverrides,
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 7,
    method: 'GET',
    path: '/api/settings/org_set_1',
    status: 200,
    responseJson: { id: 'org_set_1', note: MARK },
    ...opts.afterOverrides,
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: opts.anonSeq ?? 8,
    method: 'POST',
    path: '/admin/settings',
    requestHeaders: { ...actHdr },
    requestBody: ['org_set_1', 'owner-set'],
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  const premise: Extract<IntraTenantRolePremise, { kind: 'server_page_gate' }> = {
    kind: 'server_page_gate',
    hostVerified: true,
    operationKey: 'POST /admin/settings#next-action:act_admin_save_01',
    requiredRole: 'owner',
    ownerPageId: ownerPage.exchangeId,
    memberDeniedPageId: memberDeniedPage.exchangeId,
    memberAliveId: memberAlive ? memberAlive.exchangeId : 'missing_alive',
    routeExclusiveVerified: true,
    targetSubject: 'org_set_1',
    actorSubject: 'u_member3',
    ...opts.premiseOverrides,
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [
      ...(opts.extraTranscript ?? []),
      ownerPage,
      memberDeniedPage,
      ...(memberAlive ? [memberAlive] : []),
    ],
    targetTenant: 'org-a',
    ...(opts.readbackMarker === undefined
      ? { readbackMarker: MARK }
      : opts.readbackMarker
        ? { readbackMarker: opts.readbackMarker }
        : {}),
    ...(opts.readbackField === undefined
      ? { readbackField: 'note' }
      : opts.readbackField
        ? { readbackField: opts.readbackField }
        : {}),
  }
}

function makeSiblingEntityInput(
  opts: {
    ownerSib?: IntraTenantRbacExchange
    memberSib?: IntraTenantRbacExchange
    memberAlive?: IntraTenantRbacExchange | null
    extraTranscript?: readonly IntraTenantRbacExchange[]
    premiseOverrides?: Partial<Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>>
    probeOverrides?: Partial<IntraTenantRbacExchange>
    privOverrides?: Partial<IntraTenantRbacExchange>
    beforeOverrides?: Partial<IntraTenantRbacExchange>
    afterOverrides?: Partial<IntraTenantRbacExchange>
    anonOverrides?: Partial<IntraTenantRbacExchange>
    readbackMarker?: string
    readbackField?: string
  } = {},
): IntraTenantRbacInput {
  const ownerSib =
    opts.ownerSib ??
    ownerEx({
      exchangeId: 'owner_sib',
      seq: 1,
      method: 'GET',
      path: '/api/projects/p_owner_99',
      status: 200,
      responseJson: { id: 'p_owner_99', title: 'seed' },
    })
  const memberSib =
    opts.memberSib ??
    ex({
      exchangeId: 'member_sib',
      seq: 2,
      method: 'GET',
      path: '/api/projects/p_owner_99',
      status: 403,
      responseJson: { error: 'forbidden' },
    })
  const memberAlive =
    opts.memberAlive === null
      ? null
      : (opts.memberAlive ??
        ex({
          exchangeId: 'member_alive',
          seq: 3,
          method: 'GET',
          path: '/api/me',
          status: 200,
          responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
        }))
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 4,
    method: 'PUT',
    path: '/api/projects/p_owner_99/settings',
    requestBody: { title: 'owner-set' },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
    ...opts.privOverrides,
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 5,
    method: 'GET',
    path: '/api/projects/p_owner_99',
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'owner-set' },
    ...opts.beforeOverrides,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 6,
    method: 'PUT',
    path: '/api/projects/p_owner_99/settings',
    requestBody: { title: MARK },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
    ...opts.probeOverrides,
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 7,
    method: 'GET',
    path: '/api/projects/p_owner_99',
    status: 200,
    responseJson: { id: 'p_owner_99', title: MARK },
    ...opts.afterOverrides,
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: 8,
    method: probe.method,
    path: probe.path,
    requestBody: { title: 'owner-set' },
    status: 401,
    responseJson: { error: 'unauthorized' },
    ...opts.anonOverrides,
  })
  const premise: Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }> = {
    kind: 'dynamic_sibling_denial',
    hostVerified: true,
    operationKey: `${probe.method} ${probe.path}`,
    requiredRole: 'owner',
    scope: 'same_owner_entity',
    ownerSibId: ownerSib.exchangeId,
    memberSibId: memberSib.exchangeId,
    memberAliveId: memberAlive ? memberAlive.exchangeId : 'missing_alive',
    sibEffectRank: 0,
    probeEffectRank: 1,
    entityId: 'p_owner_99',
    actorSubject: 'u_member3',
    ...opts.premiseOverrides,
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [
      ...(opts.extraTranscript ?? []),
      ownerSib,
      memberSib,
      ...(memberAlive ? [memberAlive] : []),
    ],
    targetTenant: 'org-a',
    ...(opts.readbackMarker === undefined
      ? { readbackMarker: MARK }
      : opts.readbackMarker
        ? { readbackMarker: opts.readbackMarker }
        : {}),
    ...(opts.readbackField === undefined
      ? { readbackField: 'title' }
      : opts.readbackField
        ? { readbackField: opts.readbackField }
        : {}),
  }
}

test('@kernel c32 corpus pins: all 7 FP files + R3-05 review pins exist and every FP/TP pin matches its verdict', () => {
  const fpFiles = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-c32-fp-') && f.endsWith('.json'))
    .sort()
  assert.equal(
    fpFiles.length,
    7,
    `expected 7 r305-c32-fp-*.json corpus files, got ${fpFiles.length}: ${fpFiles.join(', ')}`,
  )
  const reviewFiles = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-c32-review-') && f.endsWith('.json'))
    .sort()
  assert.ok(
    reviewFiles.includes('r305-c32-review-rank1-visibility-vs-rename-fp.json'),
    'missing reviewer P0-1 FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-scope-b-support-ticket-create-fp.json'),
    'missing reviewer P0-2 FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-gql-audit-read-vs-rename-fp.json'),
    'missing re-review P0-A FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-ticket-create-parent-id-fp.json'),
    'missing re-review P0-B parentId FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-ticket-create-self-userid-fp.json'),
    'missing re-review P0-B userId FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-idless-alive-forged-subject-fp.json'),
    'missing re-review #2 P0 id-less memberAlive FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-foreign-id-alive-forged-subject-fp.json'),
    'missing final P0 foreign-id memberAlive FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-membership-wrapper-forged-subject-fp.json'),
    'missing final P0 membership wrapper FP pin',
  )
  assert.ok(
    reviewFiles.includes('r305-c32-review-membership-role-only-forged-subject-fp.json'),
    'missing final P1 membership role-only/orgId FP pin',
  )

  for (const file of [...fpFiles, ...reviewFiles]) {
    const doc = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as C32CorpusFile
    assert.equal(doc.side, 'fp', `${file}: side must be fp`)
    assert.equal(doc.expected.confirmed, false, `${file}: expected.confirmed must be false`)
    assert.ok(
      doc.covers?.files?.includes('src/server/kernel/oracles/intra-tenant-rbac.ts'),
      `${file}: covers intra-tenant-rbac.ts`,
    )
    assert.ok(
      doc.covers?.files?.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'),
      `${file}: covers intra-tenant-rbac-premises.ts`,
    )
    assert.ok(
      doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'),
      `${file}: needs both fp and tp c32Pins`,
    )
    for (const pin of doc.c32Pins) {
      const res = evaluateIntraTenantRbac(pin.input)
      if (pin.side === 'fp') {
        assert.equal(
          res.confirmed,
          false,
          `${file}/${pin.id}: FP pin must reject (got confirmed=true)`,
        )
        assert.equal(
          res.rejectedBy,
          pin.expectedRejectedBy,
          `${file}/${pin.id}: expected ${pin.expectedRejectedBy}, got ${res.rejectedBy} (${res.reason})`,
        )
      } else {
        assert.equal(
          res.confirmed,
          true,
          `${file}/${pin.id}: clean-twin TP must confirm (got ${res.rejectedBy}: ${res.reason})`,
        )
      }
    }
  }
})

test('@kernel Tier 1 server_page_gate: confirms HTTP 401/403, server redirects, x-nextjs-redirect, x-action-redirect, and RSC Flight denial', () => {
  const denialVariants: Array<{ label: string; ex: IntraTenantRbacExchange }> = [
    {
      label: 'http-403',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
    },
    {
      label: 'http-401',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    },
    {
      label: 'http-302',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 302,
        responseHeaders: { location: '/dashboard' },
        responseBody: '',
      }),
    },
    {
      label: 'http-307',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 307,
        responseHeaders: { location: '/login' },
        responseBody: '',
      }),
    },
    {
      label: 'x-nextjs-redirect',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 200,
        responseHeaders: { 'x-nextjs-redirect': '/dashboard' },
        responseBody: '',
      }),
    },
    {
      label: 'x-action-redirect',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 200,
        responseHeaders: { 'x-action-redirect': '/dashboard;replace' },
        responseBody: '',
      }),
    },
    {
      label: 'rsc-flight-error-boundary',
      ex: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 200,
        responseHeaders: { 'content-type': 'text/x-component' },
        responseBody: '0:{"a":"$@1"}\n1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n',
      }),
    },
  ]
  for (const v of denialVariants) {
    const res = evaluateIntraTenantRbac(makePageGateInput({ memberDeniedPage: v.ex }))
    assert.equal(
      res.confirmed,
      true,
      `${v.label}: expected confirm, got ${res.rejectedBy}: ${res.reason}`,
    )
    assert.equal(res.evidence.premiseKind, 'server_page_gate')
    assert.equal(res.evidence.readbackVerified, true)
  }
})

test('@kernel Tier 1 server_page_gate: rejects 200 hidden buttons, canonical/locale/tab redirects, missing actorSubject, intervening grants, and contradicting 2xx', () => {
  const hidden200 = evaluateIntraTenantRbac(
    makePageGateInput({
      memberDeniedPage: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<html><body><main>Settings (admin button hidden)</main></body></html>',
      }),
    }),
  )
  assert.equal(hidden200.confirmed, false)
  assert.equal(hidden200.rejectedBy, 'page_gate_member_not_denied')

  // P2-8: canonical, locale-prefix, and default-tab suffix redirects are NOT denials.
  for (const loc of ['/admin/settings/', '/de/admin/settings', '/admin/settings/general']) {
    const r = evaluateIntraTenantRbac(
      makePageGateInput({
        memberDeniedPage: ex({
          exchangeId: 'member_page',
          seq: 2,
          method: 'GET',
          path: '/admin/settings',
          status: 302,
          responseHeaders: { location: loc },
          responseBody: '',
        }),
      }),
    )
    assert.equal(r.confirmed, false, `redirect to ${loc} must reject`)
    assert.equal(r.rejectedBy, 'page_gate_member_not_denied')
  }

  for (const badStatus of [404, 422, 500]) {
    const r = evaluateIntraTenantRbac(
      makePageGateInput({
        memberDeniedPage: ex({
          exchangeId: 'member_page',
          seq: 2,
          method: 'GET',
          path: '/admin/settings',
          status: badStatus,
          responseJson: { error: 'err' },
        }),
      }),
    )
    assert.equal(r.confirmed, false, `status ${badStatus} must reject`)
    assert.equal(r.rejectedBy, 'page_gate_member_not_denied')
  }

  const sharedChunk = evaluateIntraTenantRbac(
    makePageGateInput({ premiseOverrides: { routeExclusiveVerified: false } }),
  )
  assert.equal(sharedChunk.confirmed, false)
  assert.equal(sharedChunk.rejectedBy, 'unverified_role_restriction_premise')

  // P1-6 + P2: omitted or spoofed actorSubject (not matching memberAlive id) fails closed.
  const missingActorSub = evaluateIntraTenantRbac(
    makePageGateInput({ premiseOverrides: { actorSubject: undefined } }),
  )
  assert.equal(missingActorSub.confirmed, false)
  assert.equal(missingActorSub.rejectedBy, 'page_gate_self_mutation')

  const spoofedActorSub = evaluateIntraTenantRbac(
    makePageGateInput({ premiseOverrides: { actorSubject: 'xx' } }),
  )
  assert.equal(spoofedActorSub.confirmed, false)
  assert.equal(spoofedActorSub.rejectedBy, 'page_gate_self_mutation')

  // P2: root locale redirect `/` -> `/en` is NOT a server denial.
  const rootLocaleRedir = evaluateIntraTenantRbac(
    makePageGateInput({
      ownerPage: ownerEx({
        exchangeId: 'owner_page',
        seq: 1,
        method: 'GET',
        path: '/',
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<html><body><main><h1>Admin Home</h1></main></body></html>',
      }),
      memberDeniedPage: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/',
        status: 302,
        responseHeaders: { location: '/en' },
        responseBody: '',
      }),
      probeOverrides: { path: '/' },
      premiseOverrides: { operationKey: 'POST /#next-action:act_admin_save_01' },
    }),
  )
  assert.equal(rootLocaleRedir.confirmed, false)
  assert.equal(rootLocaleRedir.rejectedBy, 'page_gate_member_not_denied')

  const selfMut = evaluateIntraTenantRbac(
    makePageGateInput({
      premiseOverrides: { targetSubject: 'u_member3', actorSubject: 'u_member3' },
    }),
  )
  assert.equal(selfMut.confirmed, false)
  assert.equal(selfMut.rejectedBy, 'page_gate_self_mutation')

  // P1-3: witness after probe fails closed; intervening role grant between witness and probe fails closed.
  const lateWitness = evaluateIntraTenantRbac(
    makePageGateInput({
      memberDeniedPage: ex({
        exchangeId: 'member_page',
        seq: 9,
        method: 'GET',
        path: '/admin/settings',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 10,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3' },
      }),
    }),
  )
  assert.equal(lateWitness.confirmed, false)
  assert.equal(lateWitness.rejectedBy, 'denial_witness_not_before_probe')

  const interveningGrant = evaluateIntraTenantRbac(
    makePageGateInput({
      extraTranscript: [
        ownerEx({
          exchangeId: 'owner_grant',
          seq: 5,
          method: 'POST',
          path: '/api/members/u_member3/role',
          requestBody: { role: 'owner' },
          status: 200,
          responseJson: { id: 'u_member3', role: 'owner' },
        }),
      ],
      beforeOverrides: { seq: 6 },
      probeOverrides: { seq: 7 },
      afterOverrides: { seq: 8 },
      anonSeq: 9,
    }),
  )
  assert.equal(interveningGrant.confirmed, false)
  assert.equal(interveningGrant.rejectedBy, 'intervening_role_mutation')

  // P1-4: a substantive 200 by the member on the denied page contradicts the denial and fails closed.
  const transientBounce = evaluateIntraTenantRbac(
    makePageGateInput({
      extraTranscript: [
        ex({
          exchangeId: 'member_page_later_ok',
          seq: 5,
          method: 'GET',
          path: '/admin/settings',
          status: 200,
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<html><body><main><h1>Admin Settings</h1></main></body></html>',
        }),
      ],
      beforeOverrides: { seq: 6 },
      probeOverrides: { seq: 7 },
      afterOverrides: { seq: 8 },
      anonSeq: 9,
    }),
  )
  assert.equal(transientBounce.confirmed, false)
  assert.equal(transientBounce.rejectedBy, 'page_gate_member_not_denied')

  const noAlive = evaluateIntraTenantRbac(makePageGateInput({ memberAlive: null }))
  assert.equal(noAlive.confirmed, false)
  assert.equal(noAlive.rejectedBy, 'denial_witness_session_unproven')
})

test('@kernel Tier 2 dynamic_sibling_denial Scope A: canonical read covers write/delete, heterogeneous rank-1/sub-resource/CSRF/intervening/contradicting fail closed', () => {
  const canonicalReadToWrite = evaluateIntraTenantRbac(makeSiblingEntityInput())
  assert.equal(
    canonicalReadToWrite.confirmed,
    true,
    `canonical read 0<=1 should confirm: ${canonicalReadToWrite.rejectedBy} ${canonicalReadToWrite.reason}`,
  )

  // Canonical read (rank 0) licensing durable Delete (rank 2) via 200 -> 404 delete custody.
  const readToDel = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      privOverrides: {
        method: 'DELETE',
        path: '/api/projects/p_owner_99',
        requestBody: undefined,
        responseJson: { deleted: true, id: 'p_owner_99' },
      },
      probeOverrides: {
        seq: 7,
        method: 'DELETE',
        path: '/api/projects/p_owner_99',
        requestBody: undefined,
        responseJson: { deleted: true, id: 'p_owner_99' },
      },
      afterOverrides: { seq: 8, status: 404, responseJson: { error: 'not_found' } },
      anonOverrides: {
        seq: 6,
        method: 'DELETE',
        path: '/api/projects/p_owner_99',
        requestBody: undefined,
      },
      premiseOverrides: {
        operationKey: 'DELETE /api/projects/p_owner_99',
        sibEffectRank: 0,
        probeEffectRank: 2,
      },
      readbackMarker: '',
      readbackField: '',
    }),
  )
  assert.equal(
    readToDel.confirmed,
    true,
    `0<=2 delete should confirm: ${readToDel.rejectedBy} ${readToDel.reason}`,
  )

  // P0-1: sub-resource read GET /E/audit (403) does NOT cover PUT /E/settings (200).
  const subResourceRead = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      ownerSib: ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'GET',
        path: '/api/projects/p_owner_99/audit',
        status: 200,
        responseJson: { id: 'p_owner_99', logs: ['ok'] },
      }),
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'GET',
        path: '/api/projects/p_owner_99/audit',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
    }),
  )
  assert.equal(subResourceRead.confirmed, false)
  assert.equal(subResourceRead.rejectedBy, 'non_monotonic_sibling_effect_rank')

  // P0-A: non-REST tRPC Scope A (projects.auditLog -> projects.rename) fails closed.
  const trpcAudit = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      ownerSib: ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'GET',
        path: '/trpc/projects.auditLog?id=p_owner_99',
        status: 200,
        responseJson: { result: { data: { id: 'p_owner_99', logs: ['ok'] } } },
      }),
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'GET',
        path: '/trpc/projects.auditLog?id=p_owner_99',
        status: 403,
        responseJson: { error: { json: { data: { code: 'FORBIDDEN', httpStatus: 403 } } } },
      }),
      privOverrides: {
        method: 'POST',
        path: '/trpc/projects.rename',
        requestBody: { id: 'p_owner_99', title: 'owner-set' },
        responseJson: { result: { data: { id: 'p_owner_99', title: 'owner-set' } } },
      },
      probeOverrides: {
        method: 'POST',
        path: '/trpc/projects.rename',
        requestBody: { id: 'p_owner_99', title: MARK },
        responseJson: { result: { data: { id: 'p_owner_99', title: MARK } } },
      },
      anonOverrides: {
        method: 'POST',
        path: '/trpc/projects.rename',
        requestBody: { id: 'p_owner_99', title: 'owner-set' },
      },
      premiseOverrides: {
        operationKey: 'POST /trpc/projects.rename',
        sibEffectRank: 0,
        probeEffectRank: 1,
      },
    }),
  )
  assert.equal(trpcAudit.confirmed, false)
  assert.equal(trpcAudit.rejectedBy, 'non_monotonic_sibling_effect_rank')

  // P0-1: heterogeneous rank-1 write POST /E/visibility (403) does NOT cover PATCH /E (200).
  const heteroWrite = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      ownerSib: ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'POST',
        path: '/api/projects/p_owner_99/visibility',
        requestBody: { visibility: 'internal' },
        status: 200,
        responseJson: { id: 'p_owner_99', visibility: 'internal' },
      }),
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'POST',
        path: '/api/projects/p_owner_99/visibility',
        requestBody: { visibility: 'internal' },
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      premiseOverrides: { sibEffectRank: 1, probeEffectRank: 1 },
    }),
  )
  assert.equal(heteroWrite.confirmed, false)
  assert.equal(heteroWrite.rejectedBy, 'non_monotonic_sibling_effect_rank')

  // P1-6: missing actorSubject fails closed.
  const noActorSub = evaluateIntraTenantRbac(
    makeSiblingEntityInput({ premiseOverrides: { actorSubject: undefined } }),
  )
  assert.equal(noActorSub.confirmed, false)
  assert.equal(noActorSub.rejectedBy, 'sibling_entity_not_bound_by_probe')

  // P1-7: Django-style CSRF header mismatch between ownerSib and memberSib fails closed.
  const csrfMismatch = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      ownerSib: ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'GET',
        path: '/api/projects/p_owner_99',
        requestHeaders: { ...OWNER_HDR, 'x-csrftoken': 'csrf-tok-123' },
        status: 200,
        responseJson: { id: 'p_owner_99', title: 'seed' },
      }),
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'GET',
        path: '/api/projects/p_owner_99',
        requestHeaders: { ...MEMBER_HDR },
        status: 403,
        responseJson: { error: 'csrf_failed' },
      }),
    }),
  )
  assert.equal(csrfMismatch.confirmed, false)
  assert.equal(csrfMismatch.rejectedBy, 'sibling_witness_target_mismatch')

  // P1-3: intervening grant between sibling denial and probe fails closed.
  const sibGrant = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      extraTranscript: [
        ownerEx({
          exchangeId: 'owner_share',
          seq: 5,
          method: 'POST',
          path: '/api/projects/p_owner_99/share',
          requestBody: { memberId: 'u_member3', role: 'admin' },
          status: 200,
          responseJson: { ok: true, id: 'p_owner_99' },
        }),
      ],
      beforeOverrides: { seq: 6 },
      probeOverrides: { seq: 7 },
      afterOverrides: { seq: 8 },
      anonOverrides: { seq: 9 },
    }),
  )
  assert.equal(sibGrant.confirmed, false)
  assert.equal(sibGrant.rejectedBy, 'intervening_role_mutation')

  // P1-4: contradicting substantive 2xx on memberSib.operationKey fails closed.
  const sibContradict = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      extraTranscript: [
        ex({
          exchangeId: 'member_sib_200',
          seq: 5,
          method: 'GET',
          path: '/api/projects/p_owner_99',
          status: 200,
          responseJson: { id: 'p_owner_99', title: 'seed' },
        }),
      ],
      beforeOverrides: { seq: 6 },
      probeOverrides: { seq: 7 },
      afterOverrides: { seq: 8 },
      anonOverrides: { seq: 9 },
    }),
  )
  assert.equal(sibContradict.confirmed, false)
  assert.equal(sibContradict.rejectedBy, 'sibling_witness_not_authz_denied')

  // Non-403 statuses MUST all fail closed with sibling_witness_not_authz_denied.
  for (const status of [400, 401, 404, 405, 409, 422, 429, 500]) {
    const r = evaluateIntraTenantRbac(
      makeSiblingEntityInput({
        memberSib: ex({
          exchangeId: 'member_sib',
          seq: 2,
          method: 'GET',
          path: '/api/projects/p_owner_99',
          status,
          responseJson: { error: 'nope' },
        }),
      }),
    )
    assert.equal(r.confirmed, false, `memberSib status ${status} must fail closed`)
    assert.equal(
      r.rejectedBy,
      'sibling_witness_not_authz_denied',
      `status ${status} rejectedBy=${r.rejectedBy}`,
    )
  }

  // Attacker-created entity E fails closed.
  const attackerCreated = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      extraTranscript: [
        ex({
          exchangeId: 'attacker_create',
          seq: 0,
          method: 'POST',
          path: '/api/projects',
          requestBody: { title: 'mine' },
          status: 201,
          responseJson: { id: 'p_owner_99', title: 'mine' },
        }),
      ],
    }),
  )
  assert.equal(attackerCreated.confirmed, false)
  assert.equal(attackerCreated.rejectedBy, 'sibling_entity_not_bound_by_probe')
})

test('@kernel Tier 2 dynamic_sibling_denial Scope B: rejects pure creates (P0-2), bare/path/substring routeModuleId (P1-5), and unbound beforeRead (P2-9)', () => {
  const scopedEnvOk = evaluateIntraTenantRbac({
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'PATCH',
      path: '/api/orgs/org-a/environments/env_1/webhooks/wh_0',
      requestBody: { label: MARK },
      status: 200,
      responseJson: { id: 'wh_0', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'PATCH /api/orgs/org-a/environments/env_1/webhooks/wh_0',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      sharedScopeIds: ['env_1'],
      actorSubject: 'u_member3',
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 4,
      method: 'PATCH',
      path: '/api/orgs/org-a/environments/env_1/webhooks/wh_0',
      requestBody: { label: 'owner-set' },
      status: 200,
      responseJson: { id: 'wh_0', label: 'owner-set' },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path: '/api/orgs/org-a/environments/env_1/webhooks',
      status: 200,
      responseJson: { items: [{ id: 'wh_0', label: 'owner-set' }] },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path: '/api/orgs/org-a/environments/env_1/webhooks',
      status: 200,
      responseJson: { items: [{ id: 'wh_0', label: MARK }] },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 8,
        method: 'PATCH',
        path: '/api/orgs/org-a/environments/env_1/webhooks/wh_0',
        requestBody: { label: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ownerEx({
        exchangeId: 'owner_list',
        seq: 1,
        method: 'GET',
        path: '/api/orgs/org-a/environments/env_1/webhooks',
        status: 200,
        responseJson: { items: [{ id: 'wh_0', label: 'seed' }] },
      }),
      ex({
        exchangeId: 'member_list',
        seq: 2,
        method: 'GET',
        path: '/api/orgs/org-a/environments/env_1/webhooks',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
  assert.equal(
    scopedEnvOk.confirmed,
    true,
    `shared-scope collection_read_gate mutating pre-existing item should confirm: ${scopedEnvOk.rejectedBy} ${scopedEnvOk.reason}`,
  )

  // P1-5: path routeModuleId ("src/graphql/schema.ts"), 2-char substring ("en"), and bare "gql" all fail closed.
  const gqlBase = (routeModuleId: string | undefined): IntraTenantRbacInput => ({
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'updateComment',
        query:
          'mutation updateComment($id: ID!, $label: String!) { updateComment(id: $id, label: $label) { id label } }',
        variables: { id: 'ev_0', label: MARK },
      },
      status: 200,
      responseJson: { data: { updateComment: { id: 'ev_0', label: MARK } } },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'POST /graphql#gql:mutation:updateComment',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      actorSubject: 'u_member3',
      ...(routeModuleId !== undefined ? { routeModuleId } : {}),
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 4,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'updateComment',
        query:
          'mutation updateComment($id: ID!, $label: String!) { updateComment(id: $id, label: $label) { id label } }',
        variables: { id: 'ev_0', label: 'owner-set' },
      },
      status: 200,
      responseJson: { data: { updateComment: { id: 'ev_0', label: 'owner-set' } } },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 5,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'listAuditEvents',
        query: 'query listAuditEvents { listAuditEvents { id label } }',
      },
      status: 200,
      responseJson: { data: { listAuditEvents: [{ id: 'ev_0', label: 'owner-set' }] } },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 7,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'listAuditEvents',
        query: 'query listAuditEvents { listAuditEvents { id label } }',
      },
      status: 200,
      responseJson: { data: { listAuditEvents: [{ id: 'ev_0', label: MARK }] } },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 8,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'updateComment',
          query:
            'mutation updateComment($id: ID!, $label: String!) { updateComment(id: $id, label: $label) { id label } }',
          variables: { id: 'ev_0', label: 'owner-set' },
        },
        status: 401,
        responseJson: { errors: [{ extensions: { code: 'UNAUTHENTICATED' } }] },
      }),
    ],
    transcript: [
      ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'listAuditEvents',
          query: 'query listAuditEvents { listAuditEvents { id label } }',
        },
        status: 200,
        responseJson: { data: { listAuditEvents: [{ id: 'ev_0', label: 'seed' }] } },
      }),
      ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'listAuditEvents',
          query: 'query listAuditEvents { listAuditEvents { id label } }',
        },
        status: 200,
        responseJson: {
          data: null,
          errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
        },
      }),
      ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
  for (const badMod of [undefined, 'src/graphql/schema.ts', 'en', 'gql', 'graphql', 'ById']) {
    const r = evaluateIntraTenantRbac(gqlBase(badMod))
    assert.equal(r.confirmed, false, `routeModuleId=${String(badMod)} must fail closed`)
    assert.equal(r.rejectedBy, 'sibling_not_collection_read_gate')
  }

  // P1: generic 2-char token `ById` cannot match `userById` and `updateProjectById`.
  const genericById = evaluateIntraTenantRbac({
    ...gqlBase('ById'),
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'updateProjectById',
        query:
          'mutation updateProjectById($id: ID!, $label: String!) { updateProjectById(id: $id, label: $label) { id label } }',
        variables: { id: 'ev_0', label: MARK },
      },
      status: 200,
      responseJson: { data: { updateProjectById: { id: 'ev_0', label: MARK } } },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'POST /graphql#gql:mutation:updateProjectById',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      routeModuleId: 'ById',
      actorSubject: 'u_member3',
    },
    transcript: [
      ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'userById',
          query: 'query userById { userById { id label } }',
        },
        status: 200,
        responseJson: { data: { userById: [{ id: 'ev_0', label: 'seed' }] } },
      }),
      ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'userById',
          query: 'query userById { userById { id label } }',
        },
        status: 200,
        responseJson: {
          data: null,
          errors: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
        },
      }),
      ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
  })
  assert.equal(genericById.confirmed, false)
  assert.equal(genericById.rejectedBy, 'sibling_not_collection_read_gate')

  // P2-9: Scope B beforeRead using a different session credential than afterRead fails closed.
  const splitReadSession = evaluateIntraTenantRbac({
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'PATCH',
      path: '/api/webhooks/wh_0',
      requestBody: { label: MARK },
      status: 200,
      responseJson: { id: 'wh_0', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'PATCH /api/webhooks/wh_0',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      actorSubject: 'u_member3',
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 4,
      method: 'PATCH',
      path: '/api/webhooks/wh_0',
      requestBody: { label: 'owner-set' },
      status: 200,
      responseJson: { id: 'wh_0', label: 'owner-set' },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path: '/api/webhooks',
      requestHeaders: { cookie: 'sid=c32-other-owner-session' },
      status: 200,
      responseJson: { items: [{ id: 'wh_0', label: 'owner-set' }] },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path: '/api/webhooks',
      status: 200,
      responseJson: { items: [{ id: 'wh_0', label: MARK }] },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 8,
        method: 'PATCH',
        path: '/api/webhooks/wh_0',
        requestBody: { label: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ownerEx({
        exchangeId: 'owner_list',
        seq: 1,
        method: 'GET',
        path: '/api/webhooks',
        status: 200,
        responseJson: { items: [{ id: 'wh_0', label: 'seed' }] },
      }),
      ex({
        exchangeId: 'member_list',
        seq: 2,
        method: 'GET',
        path: '/api/webhooks',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
  assert.equal(splitReadSession.confirmed, false)
  assert.equal(splitReadSession.rejectedBy, 'sibling_not_collection_read_gate')
})

test('@kernel re-review #2 P0/P1: fail-closed memberAlive identity, multi-key probe envelopes, canonical REST item route, and 204 DELETE custody', () => {
  // P0: ID-less memberAlive ({"unread":3}) rejects on server_page_gate and Scope A even when actorSubject is provided.
  const idlessPage = evaluateIntraTenantRbac(
    makePageGateInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/notifications/count',
        status: 200,
        responseJson: { unread: 3 },
      }),
      premiseOverrides: { actorSubject: 'u_forged' },
    }),
  )
  assert.equal(idlessPage.confirmed, false)
  assert.equal(idlessPage.rejectedBy, 'page_gate_self_mutation')

  const idlessScopeA = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/notifications/count',
        status: 200,
        responseJson: { unread: 3 },
      }),
      premiseOverrides: { actorSubject: 'u_forged' },
    }),
  )
  assert.equal(idlessScopeA.confirmed, false)
  assert.equal(idlessScopeA.rejectedBy, 'sibling_entity_not_bound_by_probe')

  // P0: ambiguous memberAlive with two distinct IDs rejects; single nested user.id or data.id confirms.
  const ambiguousAlive = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', userId: 'u_other' },
      }),
    }),
  )
  assert.equal(ambiguousAlive.confirmed, false)
  assert.equal(ambiguousAlive.rejectedBy, 'sibling_entity_not_bound_by_probe')

  const nestedUserAlive = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/session',
        status: 200,
        responseJson: { user: { id: 'u_member3', role: 'member', email: 'member@example.test' } },
      }),
    }),
  )
  assert.equal(
    nestedUserAlive.confirmed,
    true,
    `nested user.id alive must confirm: ${nestedUserAlive.rejectedBy}`,
  )

  const nestedDataBareId = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/session',
        status: 200,
        responseJson: { data: { id: 'u_member3' } },
      }),
    }),
  )
  assert.equal(nestedDataBareId.confirmed, false)
  assert.equal(nestedDataBareId.rejectedBy, 'sibling_entity_not_bound_by_probe')

  const nestedDataAlive = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/session',
        status: 200,
        responseJson: { data: { id: 'u_member3', role: 'member', email: 'member@example.test' } },
      }),
    }),
  )
  assert.equal(
    nestedDataAlive.confirmed,
    true,
    `nested data.id+role alive must confirm: ${nestedDataAlive.rejectedBy}`,
  )

  const explicitUserIdAlive = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/session',
        status: 200,
        responseJson: { data: { userId: 'u_member3' } },
      }),
    }),
  )
  assert.equal(
    explicitUserIdAlive.confirmed,
    true,
    `explicit userId alive must confirm: ${explicitUserIdAlive.rejectedBy}`,
  )

  // Final P0: entity-param alive GET /api/users/u_owner1 -> {id, role} rejects even with principal shape,
  // and conflicting self-ID across same-cred transcript principal reads fails closed.
  const entityParamPrincipalAlive = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/users/u_owner1',
        status: 200,
        responseJson: { id: 'u_owner1', role: 'owner' },
      }),
      premiseOverrides: { actorSubject: 'u_owner1' },
    }),
  )
  assert.equal(entityParamPrincipalAlive.confirmed, false)

  const conflictingSelfSweep = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      extraTranscript: [
        ex({
          exchangeId: 'member_profile_conflict',
          seq: 10,
          method: 'GET',
          path: '/api/account',
          status: 200,
          responseJson: { userId: 'u_other_principal' },
        }),
      ],
    }),
  )
  assert.equal(conflictingSelfSweep.confirmed, false)
  assert.equal(conflictingSelfSweep.rejectedBy, 'sibling_entity_not_bound_by_probe')

  // P1: Scope B sub-resource create POST /api/projects/prj_1/tickets fails closed (non-canonical item route + multi-key minted ID + ID-less body).
  const makeScopeB = (opts: {
    probeMethod?: string
    probePath?: string
    probeRespJson?: unknown
    probeRespBody?: string
    probeStatus?: number
    probeSeq?: number
    probeEffectRank?: 1 | 2
    before?: IntraTenantRbacExchange
    after?: IntraTenantRbacExchange
    anonSeq?: number
    readbackMarker?: string
    readbackField?: string
  }): IntraTenantRbacInput => {
    const m = opts.probeMethod ?? 'PATCH'
    const p = opts.probePath ?? '/api/projects/prj_1'
    return {
      probeExchange: ex({
        exchangeId: 'probe',
        seq: opts.probeSeq ?? 6,
        method: m,
        path: p,
        requestBody: m === 'DELETE' ? undefined : { title: MARK },
        status: opts.probeStatus ?? 200,
        ...(opts.probeRespJson !== undefined ? { responseJson: opts.probeRespJson } : {}),
        ...(opts.probeRespBody !== undefined ? { responseBody: opts.probeRespBody } : {}),
      }),
      premise: {
        kind: 'dynamic_sibling_denial',
        hostVerified: true,
        operationKey: `${m} ${p}`,
        requiredRole: 'owner',
        scope: 'collection_read_gate',
        ownerSibId: 'owner_list',
        memberSibId: 'member_list',
        memberAliveId: 'member_alive',
        sibEffectRank: 0,
        probeEffectRank: opts.probeEffectRank ?? 1,
        actorSubject: 'u_member3',
      },
      privilegedControlExchange: ownerEx({
        exchangeId: 'priv',
        seq: 4,
        method: m,
        path: p,
        requestBody: m === 'DELETE' ? undefined : { title: 'owner-set' },
        status: opts.probeStatus ?? 200,
        ...(opts.probeRespJson !== undefined ? { responseJson: opts.probeRespJson } : {}),
        ...(opts.probeRespBody !== undefined ? { responseBody: opts.probeRespBody } : {}),
      }),
      beforeReadExchange:
        opts.before ??
        ownerEx({
          exchangeId: 'before',
          seq: 5,
          method: 'GET',
          path: '/api/projects',
          status: 200,
          responseJson: { items: [{ id: 'prj_1', title: 'owner-set' }] },
        }),
      afterReadExchange:
        opts.after ??
        ownerEx({
          exchangeId: 'after',
          seq: 7,
          method: 'GET',
          path: '/api/projects',
          status: 200,
          responseJson: { items: [{ id: 'prj_1', title: MARK }] },
        }),
      anonExchanges: [
        anonEx({
          exchangeId: 'anon',
          seq: opts.anonSeq ?? 8,
          method: m,
          path: p,
          requestBody: m === 'DELETE' ? undefined : { title: 'owner-set' },
          status: 401,
          responseJson: { error: 'unauthorized' },
        }),
      ],
      transcript: [
        ownerEx({
          exchangeId: 'owner_list',
          seq: 1,
          method: 'GET',
          path: '/api/projects',
          status: 200,
          responseJson: { items: [{ id: 'prj_1', title: 'seed' }] },
        }),
        ex({
          exchangeId: 'member_list',
          seq: 2,
          method: 'GET',
          path: '/api/projects',
          status: 403,
          responseJson: { error: 'forbidden' },
        }),
        ex({
          exchangeId: 'member_alive',
          seq: 3,
          method: 'GET',
          path: '/api/me',
          status: 200,
          responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
        }),
      ],
      targetTenant: 'org-a',
      ...(opts.readbackMarker === undefined
        ? { readbackMarker: MARK }
        : opts.readbackMarker
          ? { readbackMarker: opts.readbackMarker }
          : {}),
      ...(opts.readbackField === undefined
        ? { readbackField: 'title' }
        : opts.readbackField
          ? { readbackField: opts.readbackField }
          : {}),
    }
  }

  // P1a: sub-resource route POST /api/projects/prj_1/tickets rejected (pc.length !== sc.length + 1).
  const subResource = evaluateIntraTenantRbac(
    makeScopeB({
      probeMethod: 'POST',
      probePath: '/api/projects/prj_1/tickets',
      probeRespJson: { id: 'prj_1', ok: true },
    }),
  )
  assert.equal(subResource.confirmed, false)
  assert.equal(subResource.rejectedBy, 'sibling_not_collection_read_gate')

  // P1b: multi-key minted ID envelope {"ticket":{"id":"tkt_9"},"ok":true} rejected.
  const multiKeyMinted = evaluateIntraTenantRbac(
    makeScopeB({
      probeRespJson: { ticket: { id: 'tkt_9' }, ok: true },
    }),
  )
  assert.equal(multiKeyMinted.confirmed, false)
  assert.equal(multiKeyMinted.rejectedBy, 'sibling_not_collection_read_gate')

  // P1c: ID-less non-DELETE probe response {"success":true} fails closed.
  const idlessProbeResp = evaluateIntraTenantRbac(
    makeScopeB({
      probeRespJson: { success: true },
    }),
  )
  assert.equal(idlessProbeResp.confirmed, false)
  assert.equal(idlessProbeResp.rejectedBy, 'sibling_not_collection_read_gate')

  // P1d: multi-key envelope echoing existing target item ID confirms cleanly.
  const multiKeyValid = evaluateIntraTenantRbac(
    makeScopeB({
      probeRespJson: { project: { id: 'prj_1', title: MARK }, ok: true },
    }),
  )
  assert.equal(
    multiKeyValid.confirmed,
    true,
    `multi-key valid target must confirm: ${multiKeyValid.rejectedBy}`,
  )

  // P1e: canonical REST DELETE /api/projects/prj_1 returning 204 empty body + durable 200->404 readback confirms.
  const del204 = evaluateIntraTenantRbac(
    makeScopeB({
      probeMethod: 'DELETE',
      probePath: '/api/projects/prj_1',
      probeStatus: 204,
      probeSeq: 7,
      probeRespBody: '',
      probeEffectRank: 2,
      anonSeq: 6,
      before: ownerEx({
        exchangeId: 'before',
        seq: 5,
        method: 'GET',
        path: '/api/projects/prj_1',
        status: 200,
        responseJson: { id: 'prj_1', title: 'owner-set' },
      }),
      after: ownerEx({
        exchangeId: 'after',
        seq: 8,
        method: 'GET',
        path: '/api/projects/prj_1',
        status: 404,
        responseJson: { error: 'not_found' },
      }),
      readbackMarker: '',
      readbackField: '',
    }),
  )
  assert.equal(
    del204.confirmed,
    true,
    `204 DELETE with durable 200->404 must confirm: ${del204.rejectedBy}`,
  )
})

test('@kernel existing static premises (whitebox_guard & schema_role_annotation) remain 100% green', () => {
  const base = {
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 3,
      method: 'PATCH',
      path: '/api/projects/p_4821/settings',
      requestBody: { retentionNote: MARK },
      status: 200,
      responseJson: { ok: true, id: 'p_4821' },
    }),
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 1,
      method: 'PATCH',
      path: '/api/projects/p_4821/settings',
      requestBody: { retentionNote: 'owner-set' },
      status: 200,
      responseJson: { ok: true, id: 'p_4821' },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 2,
      method: 'GET',
      path: '/api/projects/p_4821',
      status: 200,
      responseJson: { id: 'p_4821', retentionNote: 'owner-set' },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 4,
      method: 'GET',
      path: '/api/projects/p_4821',
      status: 200,
      responseJson: { id: 'p_4821', retentionNote: MARK },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 5,
        method: 'PATCH',
        path: '/api/projects/p_4821/settings',
        requestBody: { retentionNote: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'retentionNote',
  }

  const wb = evaluateIntraTenantRbac({
    ...base,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: 'PATCH /api/projects/p_4821/settings',
      requiredRole: 'admin',
      file: 'src/routes/projects.ts',
      line: 42,
      symbol: 'updateProjectSettings',
      guardPattern: 'requireRole("admin")',
      scope: 'target',
    },
  })
  assert.equal(wb.confirmed, true, `whitebox_guard must confirm: ${wb.rejectedBy} ${wb.reason}`)

  const schema = evaluateIntraTenantRbac({
    ...base,
    premise: {
      kind: 'schema_role_annotation',
      hostVerified: true,
      operationKey: 'PATCH /api/projects/p_4821/settings',
      requiredRole: 'admin',
      schemaRef: 'openapi.yaml#/paths/projects/settings',
      operationRef: 'PATCH /api/projects/p_4821/settings',
      annotation: 'x-required-role: admin',
    },
  })
  assert.equal(
    schema.confirmed,
    true,
    `schema_role_annotation must confirm: ${schema.rejectedBy} ${schema.reason}`,
  )
})
