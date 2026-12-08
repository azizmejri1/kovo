/**
 * C32-W0-K1 (@kernel): Tier 1 (`server_page_gate`) and Tier 2 (`dynamic_sibling_denial`)
 * dynamic intra-tenant RBAC premises, 7 clean-twin anti-FP corpus pins, and static premise parity.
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
          responseJson: { id: 'u_member3', role: 'member' },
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
    transcript: [ownerPage, memberDeniedPage, ...(memberAlive ? [memberAlive] : [])],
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
      method: 'PATCH',
      path: '/api/projects/p_owner_99',
      requestBody: { mode: 'strict' },
      status: 200,
      responseJson: { id: 'p_owner_99', mode: 'strict' },
    })
  const memberSib =
    opts.memberSib ??
    ex({
      exchangeId: 'member_sib',
      seq: 2,
      method: 'PATCH',
      path: '/api/projects/p_owner_99',
      requestBody: { mode: 'strict' },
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
          responseJson: { id: 'u_member3', role: 'member' },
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
    sibEffectRank: 1,
    probeEffectRank: 1,
    entityId: 'p_owner_99',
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

test('@kernel c32 corpus pins: all 7 rejecting FP files exist and every FP/TP pin matches its verdict', () => {
  const files = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r305-c32-fp-') && f.endsWith('.json'))
    .sort()
  assert.equal(
    files.length,
    7,
    `expected 7 r305-c32-fp-*.json corpus files, got ${files.length}: ${files.join(', ')}`,
  )
  for (const file of files) {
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

test('@kernel Tier 1 server_page_gate: rejects 200 hidden buttons, canonical redirect, non-denial 404/422/500, unverified route, self-mutation, and unproven liveness', () => {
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

  const canonicalRedir = evaluateIntraTenantRbac(
    makePageGateInput({
      memberDeniedPage: ex({
        exchangeId: 'member_page',
        seq: 2,
        method: 'GET',
        path: '/admin/settings',
        status: 301,
        responseHeaders: { location: '/admin/settings/' },
        responseBody: '',
      }),
    }),
  )
  assert.equal(canonicalRedir.confirmed, false)
  assert.equal(canonicalRedir.rejectedBy, 'page_gate_member_not_denied')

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

  const selfMut = evaluateIntraTenantRbac(
    makePageGateInput({
      premiseOverrides: { targetSubject: 'u_member3', actorSubject: 'u_member3' },
    }),
  )
  assert.equal(selfMut.confirmed, false)
  assert.equal(selfMut.rejectedBy, 'page_gate_self_mutation')

  const noAlive = evaluateIntraTenantRbac(makePageGateInput({ memberAlive: null }))
  assert.equal(noAlive.confirmed, false)
  assert.equal(noAlive.rejectedBy, 'denial_witness_session_unproven')

  const wrongCredAlive = evaluateIntraTenantRbac(
    makePageGateInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        requestHeaders: { cookie: 'sid=other-session' },
        responseJson: { id: 'u_member3' },
      }),
    }),
  )
  assert.equal(wrongCredAlive.confirmed, false)
  assert.equal(wrongCredAlive.rejectedBy, 'denial_witness_session_unproven')

  const wrongOriginAlive = evaluateIntraTenantRbac(
    makePageGateInput({
      memberAlive: ex({
        exchangeId: 'member_alive',
        seq: 3,
        origin: 'http://other.example',
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3' },
      }),
    }),
  )
  assert.equal(wrongOriginAlive.confirmed, false)
  assert.equal(wrongOriginAlive.rejectedBy, 'denial_witness_session_unproven')

  const ownerRedirect = evaluateIntraTenantRbac(
    makePageGateInput({
      ownerPage: ownerEx({
        exchangeId: 'owner_page',
        seq: 1,
        method: 'GET',
        path: '/admin/settings',
        status: 302,
        responseHeaders: { location: '/other' },
        responseBody: '',
      }),
    }),
  )
  assert.equal(ownerRedirect.confirmed, false)
  assert.equal(ownerRedirect.rejectedBy, 'page_gate_owner_not_ok')
})

test('@kernel Tier 2 dynamic_sibling_denial Scope A: monotonic ranks confirm (0<=1, 1<=1, 2<=2 delete), non-monotonic & non-403 fail closed', () => {
  const readToWrite = evaluateIntraTenantRbac(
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
      premiseOverrides: { sibEffectRank: 0, probeEffectRank: 1 },
    }),
  )
  assert.equal(
    readToWrite.confirmed,
    true,
    `0<=1 should confirm: ${readToWrite.rejectedBy} ${readToWrite.reason}`,
  )

  const writeToWrite = evaluateIntraTenantRbac(makeSiblingEntityInput())
  assert.equal(
    writeToWrite.confirmed,
    true,
    `1<=1 should confirm: ${writeToWrite.rejectedBy} ${writeToWrite.reason}`,
  )

  // Delete (rank 2) sibling licensing durable Delete (rank 2) probe via 200 -> 404 delete custody.
  const delToDel = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      ownerSib: ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'DELETE',
        path: '/api/projects/p_owner_99/archive',
        status: 200,
        responseJson: { archived: true, id: 'p_owner_99' },
      }),
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'DELETE',
        path: '/api/projects/p_owner_99/archive',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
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
        sibEffectRank: 2,
        probeEffectRank: 2,
      },
      readbackMarker: '',
      readbackField: '',
    }),
  )
  assert.equal(
    delToDel.confirmed,
    true,
    `2<=2 delete should confirm: ${delToDel.rejectedBy} ${delToDel.reason}`,
  )

  // Non-403 statuses MUST all fail closed with sibling_witness_not_authz_denied.
  for (const status of [400, 401, 404, 405, 409, 422, 429, 500]) {
    const r = evaluateIntraTenantRbac(
      makeSiblingEntityInput({
        memberSib: ex({
          exchangeId: 'member_sib',
          seq: 2,
          method: 'PATCH',
          path: '/api/projects/p_owner_99',
          requestBody: { mode: 'strict' },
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

  // Tenant ID cannot masquerade as concrete entity E.
  const tenantAsEntity = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      ownerSib: ownerEx({
        exchangeId: 'owner_sib',
        seq: 1,
        method: 'PATCH',
        path: '/api/orgs/org-a/policy',
        requestBody: { mode: 'strict' },
        status: 200,
        responseJson: { id: 'org-a', mode: 'strict' },
      }),
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'PATCH',
        path: '/api/orgs/org-a/policy',
        requestBody: { mode: 'strict' },
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      premiseOverrides: { entityId: 'org-a' },
    }),
  )
  assert.equal(tenantAsEntity.confirmed, false)
  assert.equal(tenantAsEntity.rejectedBy, 'sibling_entity_not_bound_by_probe')

  // Body mismatch between ownerSib and memberSib fails closed.
  const bodyDrift = evaluateIntraTenantRbac(
    makeSiblingEntityInput({
      memberSib: ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'PATCH',
        path: '/api/projects/p_owner_99',
        requestBody: { mode: 'different' },
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
    }),
  )
  assert.equal(bodyDrift.confirmed, false)
  assert.equal(bodyDrift.rejectedBy, 'sibling_witness_target_mismatch')
})

test('@kernel Tier 2 dynamic_sibling_denial Scope B: collection_read_gate enforces ID-free read, narrow router/module, and owner collection afterRead', () => {
  const scopedEnvOk = evaluateIntraTenantRbac({
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'POST',
      path: '/api/orgs/org-a/environments/env_1/webhooks',
      requestBody: { label: MARK },
      status: 200,
      responseJson: { id: 'wh_2', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'POST /api/orgs/org-a/environments/env_1/webhooks',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      sharedScopeIds: ['env_1'],
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 4,
      method: 'POST',
      path: '/api/orgs/org-a/environments/env_1/webhooks',
      requestBody: { label: 'owner-set' },
      status: 200,
      responseJson: { id: 'wh_1', label: 'owner-set' },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path: '/api/orgs/org-a/environments/env_1/webhooks',
      status: 200,
      responseJson: { items: [{ id: 'wh_1', label: 'owner-set' }] },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path: '/api/orgs/org-a/environments/env_1/webhooks',
      status: 200,
      responseJson: {
        items: [
          { id: 'wh_1', label: 'owner-set' },
          { id: 'wh_2', label: MARK },
        ],
      },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 8,
        method: 'POST',
        path: '/api/orgs/org-a/environments/env_1/webhooks',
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
        responseJson: { id: 'u_member3', role: 'member' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
  assert.equal(
    scopedEnvOk.confirmed,
    true,
    `shared-scope collection_read_gate should confirm: ${scopedEnvOk.rejectedBy} ${scopedEnvOk.reason}`,
  )

  // Bare /graphql without narrow routeModuleId MUST fail closed.
  const bareGraphql = evaluateIntraTenantRbac({
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'createWebhook',
        query:
          'mutation createWebhook($label: String!) { createWebhook(label: $label) { id label } }',
        variables: { label: MARK },
      },
      status: 200,
      responseJson: { data: { createWebhook: { id: 'wh_2', label: MARK } } },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'POST /graphql#gql:mutation:createWebhook',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 4,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'createWebhook',
        query:
          'mutation createWebhook($label: String!) { createWebhook(label: $label) { id label } }',
        variables: { label: 'owner-set' },
      },
      status: 200,
      responseJson: { data: { createWebhook: { id: 'wh_1', label: 'owner-set' } } },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 5,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'listWebhooks',
        query: 'query listWebhooks { webhooks { id label } }',
      },
      status: 200,
      responseJson: { data: { webhooks: [{ id: 'wh_1', label: 'owner-set' }] } },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 7,
      method: 'POST',
      path: '/graphql',
      requestBody: {
        operationName: 'listWebhooks',
        query: 'query listWebhooks { webhooks { id label } }',
      },
      status: 200,
      responseJson: {
        data: {
          webhooks: [
            { id: 'wh_1', label: 'owner-set' },
            { id: 'wh_2', label: MARK },
          ],
        },
      },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 8,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'createWebhook',
          query:
            'mutation createWebhook($label: String!) { createWebhook(label: $label) { id label } }',
          variables: { label: 'owner-set' },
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
          operationName: 'listWebhooks',
          query: 'query listWebhooks { webhooks { id label } }',
        },
        status: 200,
        responseJson: { data: { webhooks: [{ id: 'wh_0', label: 'seed' }] } },
      }),
      ex({
        exchangeId: 'member_sib',
        seq: 2,
        method: 'POST',
        path: '/graphql',
        requestBody: {
          operationName: 'listWebhooks',
          query: 'query listWebhooks { webhooks { id label } }',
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
        responseJson: { id: 'u_member3', role: 'member' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
  assert.equal(bareGraphql.confirmed, false)
  assert.equal(bareGraphql.rejectedBy, 'sibling_not_collection_read_gate')

  // Unrelated REST router (/api/billing vs /api/webhooks) MUST fail closed.
  const crossRouter = evaluateIntraTenantRbac({
    probeExchange: ex({
      exchangeId: 'probe',
      seq: 6,
      method: 'POST',
      path: '/api/webhooks',
      requestBody: { label: MARK },
      status: 200,
      responseJson: { id: 'wh_2', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: true,
      operationKey: 'POST /api/webhooks',
      requiredRole: 'owner',
      scope: 'collection_read_gate',
      ownerSibId: 'owner_bill',
      memberSibId: 'member_bill',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
    },
    privilegedControlExchange: ownerEx({
      exchangeId: 'priv',
      seq: 4,
      method: 'POST',
      path: '/api/webhooks',
      requestBody: { label: 'owner-set' },
      status: 200,
      responseJson: { id: 'wh_1', label: 'owner-set' },
    }),
    beforeReadExchange: ownerEx({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path: '/api/webhooks',
      status: 200,
      responseJson: { items: [{ id: 'wh_1', label: 'owner-set' }] },
    }),
    afterReadExchange: ownerEx({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path: '/api/webhooks',
      status: 200,
      responseJson: {
        items: [
          { id: 'wh_1', label: 'owner-set' },
          { id: 'wh_2', label: MARK },
        ],
      },
    }),
    anonExchanges: [
      anonEx({
        exchangeId: 'anon',
        seq: 8,
        method: 'POST',
        path: '/api/webhooks',
        requestBody: { label: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ownerEx({
        exchangeId: 'owner_bill',
        seq: 1,
        method: 'GET',
        path: '/api/billing',
        status: 200,
        responseJson: { invoices: [{ id: 'inv_1', amount: 100 }] },
      }),
      ex({
        exchangeId: 'member_bill',
        seq: 2,
        method: 'GET',
        path: '/api/billing',
        status: 403,
        responseJson: { error: 'forbidden' },
      }),
      ex({
        exchangeId: 'member_alive',
        seq: 3,
        method: 'GET',
        path: '/api/me',
        status: 200,
        responseJson: { id: 'u_member3', role: 'member' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
  assert.equal(crossRouter.confirmed, false)
  assert.equal(crossRouter.rejectedBy, 'sibling_not_collection_read_gate')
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
