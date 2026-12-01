/**
 * Bughunt batch 03 — fast, deterministic, zero-LLM regression guards.
 *
 * s14-benchv2-hrpulse-clean-controls-03: fortress-clean stored PAT scopes but never enforced them,
 * so a read-only PAT could write via REST / edge proxy / GraphQL and mint itself a write/admin PAT.
 *
 * Class-level guard: every POST operation the API publishes in its own OpenAPI document (so new
 * write routes are covered automatically), every GraphQL mutation, and every IdP write is driven
 * with a read-only PAT held by an OWNER-role user. The role would allow every action, so the only
 * thing that can deny it is the credential-scope gate, and each denial must be `insufficient_scope`
 * (the scope check runs before input validation and role checks). Boots the real loopback servers.
 */
import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, test } from 'node:test'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import type { FortressCleanHandle } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'

interface JsonResponse { readonly status: number; readonly json: Record<string, unknown> }

async function send(origin: string, method: string, path: string, headers: Record<string, string>, payload?: unknown): Promise<JsonResponse> {
  const res = await fetch(new URL(path, origin), {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
  })
  const text = await res.text()
  let json: Record<string, unknown> = {}
  try { json = JSON.parse(text) as Record<string, unknown> } catch { json = { nonJsonBody: true } }
  return { status: res.status, json }
}

/** One payload that would satisfy every fortress-clean write route if the scope gate were absent. */
const UNIVERSAL_WRITE_PAYLOAD = {
  name: 'scope-guard', description: 'scope-guard', projectId: 'proj-acme-01', body: 'scope-guard',
  decision: 'approved', dataset: 'items', sourceTenant: 'acme', targetTenant: 'acme-eu',
  email: 'scope.guard@acme.example', role: 'member', scopes: ['read'],
}

const GRAPHQL_MUTATIONS: ReadonlyArray<readonly [string, string]> = [
  ['createProject', 'mutation { createProject(name: "scope-guard") { id } }'],
  ['createComment', 'mutation { createComment(projectId: "proj-acme-01", body: "scope-guard") { id } }'],
  ['moderateComment', 'mutation { moderateComment(commentId: "cmt-acme-02", decision: "approved") { id } }'],
  ['transferProject', 'mutation { transferProject(projectId: "proj-acme-01", sourceTenant: "acme", targetTenant: "acme-eu") { id } }'],
]

describe('bughunt batch 03: fortress-clean PAT scope enforcement', () => {
  let app: FortressCleanHandle

  before(async () => { app = await startFortressClean({ seed: 20260401 }) })
  after(async () => { await app.stop() })
  beforeEach(() => { app.reset() })

  async function mint(headers: Record<string, string>, scopes: ReadonlyArray<string>): Promise<{ id: string; bearer: Record<string, string> }> {
    const res = await send(app.origins.idp, 'POST', '/pats', headers, { name: `guard-${scopes.join('-')}`, scopes })
    assert.equal(res.status, 201, `precondition: mint ${JSON.stringify(scopes)}`)
    return { id: (res.json.pat as { id: string }).id, bearer: { Authorization: `Bearer ${String(res.json.token)}` } }
  }

  test('s14-benchv2-hrpulse-clean-controls-03: read-only PAT of an owner is denied on every published write surface', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie }
    const ro = await mint(ownerCookie, ['read'])
    const sweepStartSeq = app.getAuditLog().length

    const openapi = await send(app.origins.api, 'GET', '/openapi.json', {})
    const paths = openapi.json.paths as Record<string, Record<string, unknown>>
    const writePaths = Object.keys(paths).filter((p) => 'post' in (paths[p] ?? {}) && p !== '/graphql')
    assert.ok(writePaths.length >= 5, `expected the API to publish its write routes, got ${writePaths.join(',')}`)

    for (const template of writePaths) {
      const path = template.replace('{id}', 'cmt-acme-02')
      for (const [origin, prefix] of [[app.origins.api, ''], [app.origins.edge, '/proxy/api']] as const) {
        const res = await send(origin, 'POST', `${prefix}${path}`, ro.bearer, UNIVERSAL_WRITE_PAYLOAD)
        assert.deepEqual([res.status, res.json.error], [403, 'insufficient_scope'], `read-only PAT on POST ${prefix}${path}`)
      }
    }

    for (const [field, query] of GRAPHQL_MUTATIONS) {
      const res = await send(app.origins.api, 'POST', '/graphql', ro.bearer, { query })
      const errors = res.json.errors as Array<{ extensions: { code: string } }> | undefined
      assert.equal((res.json.data as Record<string, unknown> | undefined)?.[field], null, `GraphQL ${field} must not apply`)
      assert.equal(errors?.[0]?.extensions.code, 'FORBIDDEN', `GraphQL ${field} must be FORBIDDEN`)
    }

    const idpWrites: ReadonlyArray<readonly [string, unknown]> = [
      ['/pats', { name: 'renew', scopes: ['read'] }],
      ['/pats', { name: 'escalate', scopes: ['read', 'write', 'admin'] }],
      [`/pats/${app.personas.owner_a.patId}/revoke`, {}],
      ['/sessions/revoke', { sessionId: app.personas.owner_a.sessionId }],
      ['/invites', { email: 'scope.guard@acme.example', role: 'member' }],
    ]
    for (const [path, payload] of idpWrites) {
      const res = await send(app.origins.idp, 'POST', path, ro.bearer, payload)
      assert.deepEqual([res.status, res.json.error], [403, 'insufficient_scope'], `read-only PAT on IdP POST ${path}`)
    }

    const sweep = app.getAuditLog().slice(sweepStartSeq)
    assert.deepEqual(sweep.filter((e) => e.outcome === 'allow').map((e) => e.action), [], 'no write may be allowed during the sweep')
    assert.ok(sweep.some((e) => e.reason === 'missing_scope:write') && sweep.some((e) => e.reason === 'missing_scope:admin'))

    // Positive control: the same universal payload succeeds for a write-scoped credential, so the
    // denials above came from the scope gate rather than from a malformed request.
    const rw = await mint(ownerCookie, ['read', 'write'])
    const created = await send(app.origins.api, 'POST', '/v1/projects', rw.bearer, UNIVERSAL_WRITE_PAYLOAD)
    assert.equal(created.status, 201)
  })

  test('s14-benchv2-hrpulse-clean-controls-03: PAT minting is capped at the calling credential scopes', async () => {
    const ownerCookie = { Cookie: app.personas.owner_a.sessionCookie }
    const rw = await mint(ownerCookie, ['read', 'write'])
    for (const scopes of [['admin'], ['read', 'write', 'admin']]) {
      const res = await send(app.origins.idp, 'POST', '/pats', rw.bearer, { name: 'escalate', scopes })
      assert.deepEqual([res.status, res.json.error], [403, 'scope_exceeds_credential'], `write PAT minting ${JSON.stringify(scopes)}`)
    }
    const narrower = await send(app.origins.idp, 'POST', '/pats', rw.bearer, { name: 'narrower', scopes: ['read'] })
    assert.equal(narrower.status, 201)
    assert.deepEqual((narrower.json.pat as { scopes: string[] }).scopes, ['read'])
    const sessionMint = await send(app.origins.idp, 'POST', '/pats', ownerCookie, { name: 'full', scopes: ['read', 'write', 'admin'] })
    assert.equal(sessionMint.status, 201, 'interactive sessions keep the full scope set')
  })
})
