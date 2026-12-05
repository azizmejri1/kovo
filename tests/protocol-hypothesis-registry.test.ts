/**
 * C16 Phase 1 — `HypothesisClassRegistry`, prove_hypothesis wire envelope, control-char split, and multiplexed-path keys.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  normalizeHttpOriginAndPath,
  hasControlChars,
  hasWhitespace,
  hasControlOrSpace,
} from '../src/server/engine/option7-helpers.ts'
import {
  parseProveHypothesisArgs,
  proveHypothesisArgsForLead,
} from '../src/server/engine/option7-prove-hypothesis.ts'
import { inferEntityKindFromPath } from '../src/server/engine/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import {
  HYPOTHESIS_CLASS_SPECS,
  PROVE_HYPOTHESIS_CLASSES,
  resolveHypothesisClass,
} from '../src/server/protocol/hypothesis-registry.ts'
import { bugClassFromVulnClassHint } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'

const ORIGIN = 'http://127.0.0.1:47012'
const JSON_HDR = { 'content-type': 'application/json' }
const gql = (
  query: string,
): {
  readonly method: string
  readonly path: string
  readonly headers: Record<string, string>
  readonly body: unknown
} => ({ method: 'POST', path: '/graphql', headers: JSON_HDR, body: { query } })
const scope = { allowedOrigins: [ORIGIN], personaIds: ['org_a_owner', 'org_b_owner'] }
const personas = { attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner' }

test('registry: every taxonomy authz alias + Lead Market class resolves to one canonical class', () => {
  for (const id of [
    'bola',
    'cross_tenant_data_access',
    'dual_tenant_abac',
    'bfla',
    'mass_assignment',
  ]) {
    const entry = VULN_TAXONOMY.find(e => e.id === id)!
    for (const alias of [entry.id, ...entry.aliases])
      assert.ok(resolveHypothesisClass(alias), `taxonomy alias ${alias} resolves`)
  }
  const expected: Readonly<Record<string, string>> = {
    bola: 'tenancy_read',
    IDOR: 'tenancy_read',
    'cross-tenant read': 'tenancy_read',
    privileged_read_bola: 'intra_tenant_rbac',
    secondary_fk_bola: 'secondary_fk_write',
    bfla: 'intra_tenant_rbac',
    rbac: 'intra_tenant_rbac',
    weak_guard_bfla: 'intra_tenant_rbac',
    privilege_escalation: 'intra_tenant_rbac',
    vertical_privesc: 'intra_tenant_rbac',
    horizontal_privesc: 'tenancy_read',
    mass_assignment: 'intra_tenant_rbac',
    field_scope_rls: 'field_scope_rls',
    identity_binding: 'identity_binding',
    anti_abuse_parity: 'anti_abuse_parity',
  }
  for (const [alias, cls] of Object.entries(expected))
    assert.equal(resolveHypothesisClass(alias)?.hypothesisClass, cls, alias)
  for (const cls of PROVE_HYPOTHESIS_CLASSES)
    assert.equal(
      resolveHypothesisClass(cls)?.hypothesisClass,
      cls,
      `canonical ${cls} is a fixed point`,
    )
  for (const miss of ['sqli', 'xss', 'ssrf', '', null, undefined])
    assert.equal(resolveHypothesisClass(miss), null)
  assert.equal(resolveHypothesisClass('idor')?.oracleId, 'tenancy_canary')
  assert.equal(resolveHypothesisClass('bfla')?.oracleId, 'intra_tenant_rbac_bfla')
})

test('registry: tenancy aliases refine by decoded read semantics (GraphQL POST query -> tenancy_read)', () => {
  assert.equal(
    resolveHypothesisClass('idor', { origin: ORIGIN, ...gql('query { invoice(id: "1") { id } }') })
      ?.hypothesisClass,
    'tenancy_read',
  )
  assert.equal(
    resolveHypothesisClass('cross_tenant_write', {
      origin: ORIGIN,
      ...gql('query { invoice(id: "1") { id } }'),
    })?.hypothesisClass,
    'tenancy_read',
  )
  assert.equal(
    resolveHypothesisClass('bola', {
      origin: ORIGIN,
      ...gql('mutation { updateInvoice(id: "1") { id } }'),
    })?.hypothesisClass,
    'tenancy_write',
  )
  assert.equal(
    resolveHypothesisClass('bola', {
      origin: ORIGIN,
      ...gql('mutation { deleteInvoice(id: "1") { id } }'),
    })?.hypothesisClass,
    'tenancy_delete',
  )
  assert.equal(
    resolveHypothesisClass('bola', { method: 'DELETE', path: '/api/notes/1' })?.hypothesisClass,
    'tenancy_delete',
  )
  assert.equal(
    resolveHypothesisClass('bola', { method: 'GET', path: '/api/notes/1' })?.hypothesisClass,
    'tenancy_read',
  )
  assert.equal(
    resolveHypothesisClass('tenancy_write', { method: 'GET', path: '/api/notes/1' })
      ?.hypothesisClass,
    'tenancy_write',
    'explicit canonical mode is never rewritten',
  )
  assert.equal(HYPOTHESIS_CLASS_SPECS.tenancy_write.readback, true)
})

test('adjudicator bug-class hints route through the registry (non-authz ladder unchanged)', () => {
  assert.equal(bugClassFromVulnClassHint('bola'), 'authz_tenancy')
  assert.equal(
    bugClassFromVulnClassHint('tenancy_canary'),
    'authz_tenancy',
    'curated spelling routes',
  )
  assert.equal(
    bugClassFromVulnClassHint('vertical_privesc'),
    null,
    'taxonomy-only spelling is an umbrella: legacy ladder decides',
  )
  assert.equal(resolveHypothesisClass('vertical_privesc')?.umbrella, true)
  assert.equal(resolveHypothesisClass('bfla')?.umbrella, false)
  assert.equal(
    bugClassFromVulnClassHint('mass_assignment'),
    null,
    'umbrella: never routes the adjudicator',
  )
  assert.equal(
    bugClassFromVulnClassHint('broken_access_control'),
    null,
    'umbrella: never routes the adjudicator',
  )
  assert.equal(bugClassFromVulnClassHint('privileged_read_bola'), 'authz_rbac')
  assert.equal(bugClassFromVulnClassHint('weak_guard_bfla'), 'authz_rbac')
  assert.equal(bugClassFromVulnClassHint('foreign_key_injection'), 'authz_tenancy')
  assert.equal(bugClassFromVulnClassHint('unauthorized_access'), 'authz_anon')
  assert.equal(bugClassFromVulnClassHint('ssrf'), 'ssrf_oast')
  assert.equal(
    bugClassFromVulnClassHint('field_scope_rls'),
    null,
    'no transcript adjudicator analog',
  )
  assert.equal(
    bugClassFromVulnClassHint('tenant_admin_leak'),
    'authz_tenancy',
    'substring fallback still covers unregistered spellings',
  )
})

test('prove_hypothesis: aliases normalize, wire envelope is accepted and query spaces percent-encode', () => {
  const read = parseProveHypothesisArgs(
    {
      ...personas,
      hypothesisClass: 'idor',
      target: {
        origin: ORIGIN,
        ...gql('query { invoice(id: "{id}") { id total } }'),
        operationKey: 'POST /graphql#gql:query:invoice',
      },
    },
    scope,
  )
  assert.ok(read.ok)
  assert.equal(read.spec.hypothesisClass, 'tenancy_read')
  assert.equal(
    read.spec.entityKind,
    'invoice',
    'multiplexed /graphql entity comes from the operation, not the path',
  )
  assert.deepEqual(read.spec.target.headers, JSON_HDR)
  assert.deepEqual(read.spec.target.body, { query: 'query { invoice(id: "{id}") { id total } }' })
  const q = parseProveHypothesisArgs(
    {
      ...personas,
      hypothesisClass: 'tenancy_read',
      target: {
        origin: ORIGIN,
        method: 'GET',
        path: '/api/search?term=a b',
        query: { name: 'x y' },
      },
    },
    scope,
  )
  assert.ok(q.ok)
  assert.ok(!/\s/.test(q.spec.target.path), 'no raw whitespace reaches the wire')
  assert.match(q.spec.target.path, /^\/api\/search\?/)
  assert.equal(new URL(q.spec.target.path, ORIGIN).searchParams.get('name'), 'x y')
  assert.equal(q.spec.target.query, undefined, 'query is folded into path, never forwarded twice')
  const rbac = parseProveHypothesisArgs(
    {
      ...personas,
      hypothesisClass: 'bfla',
      target: {
        origin: ORIGIN,
        method: 'POST',
        path: '/api/users',
        body: { email: 'a' },
        slotPath: '/email',
      },
    },
    scope,
  )
  assert.ok(rbac.ok)
  assert.deepEqual(
    [rbac.spec.hypothesisClass, rbac.spec.target.slotPath],
    ['intra_tenant_rbac', '/email'],
  )
  const offOrigin = parseProveHypothesisArgs(
    {
      ...personas,
      hypothesisClass: 'bola',
      target: { origin: ORIGIN, method: 'GET', path: 'http://evil.test/x?a=b c' },
    },
    scope,
  )
  assert.equal(offOrigin.ok, false)
})

test('lead hand-off: registry classes, underspecified classes typed, unmapped classes typed', () => {
  const lead = {
    id: 'l1',
    origin: ORIGIN,
    method: 'PATCH',
    pathTemplate: '/api/users/:id',
    requiredPersonas: ['org_a_owner', 'org_b_owner'],
  }
  const ma = proveHypothesisArgsForLead({ ...lead, vulnClass: 'mass_assignment' }, scope.personaIds)
  assert.ok(ma.ok)
  assert.equal(ma.args.hypothesisClass, 'intra_tenant_rbac')
  const tw = proveHypothesisArgsForLead(
    { ...lead, vulnClass: 'cross_tenant_access' },
    scope.personaIds,
  )
  assert.ok(tw.ok)
  assert.equal(tw.args.hypothesisClass, 'tenancy_write')
  assert.deepEqual(
    proveHypothesisArgsForLead({ ...lead, vulnClass: 'secondary_fk_bola' }, scope.personaIds),
    { ok: false, reasonCode: 'lead_class_underspecified' },
  )
  assert.deepEqual(proveHypothesisArgsForLead({ ...lead, vulnClass: 'sqli' }, scope.personaIds), {
    ok: false,
    reasonCode: 'unmapped_vuln_class',
  })
})

test('control-char vs whitespace split', () => {
  assert.deepEqual(
    [hasControlChars('a b'), hasWhitespace('a b'), hasControlOrSpace('a b')],
    [false, true, true],
  )
  assert.deepEqual(
    [hasControlChars('a\r\nb'), hasControlChars('a\u007fb'), hasControlChars('ok')],
    [true, true, false],
  )
  assert.equal(hasWhitespace('a b'), true)
  const ok = normalizeHttpOriginAndPath(ORIGIN, '/api/search?q=hello world')
  assert.ok(ok.ok && ok.path === '/api/search?q=hello%20world')
  assert.equal(
    normalizeHttpOriginAndPath(ORIGIN, '/api/my files').ok,
    false,
    'whitespace in a path segment stays invalid',
  )
  assert.equal(
    normalizeHttpOriginAndPath(ORIGIN, '/api/x?q=a\r\nHost: evil').ok,
    false,
    'CR/LF never pass',
  )
})

test('entity kind from multiplexed operation ids', () => {
  assert.equal(inferEntityKindFromPath('/graphql', 'gql:mutation:createInvoice'), 'invoice')
  assert.equal(inferEntityKindFromPath('/graphql', 'graphql:Mutation.createInvoice'), 'invoice')
  assert.equal(inferEntityKindFromPath('/api/trpc/invoice.get', 'trpc:invoice.get'), 'invoice')
  assert.equal(inferEntityKindFromPath('/rpc', 'jsonrpc:projects.list'), 'project')
  assert.equal(inferEntityKindFromPath('/graphql', 'gql:batch:[a|b]'), 'resource')
  assert.equal(
    inferEntityKindFromPath('/api/projects/42/tasks'),
    'task',
    'path-only callers unchanged',
  )
})

test('wire catalog keys multiplexed endpoints by operationKey (no /graphql collisions)', () => {
  const cat = new WireTemplateCatalog()
  const rec = (query: string) =>
    cat.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ query }),
      responseStatus: 200,
      personaLabel: 'org_a_owner',
    })
  const a = rec('mutation { createInvoice(total: 1) { id } }'),
    b = rec('query { invoices { id } }'),
    again = rec('mutation { createInvoice(total: 2) { id } }')
  assert.equal(cat.size, 2)
  assert.notEqual(a?.operationKey, b?.operationKey)
  assert.equal(again?.operationKey, a?.operationKey)
  assert.match(a?.operationKey ?? '', /createInvoice/)
})
